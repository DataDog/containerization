// SPDX-License-Identifier: Apache-2.0
//
// connect.bpf.c — cgroup/connect4 + cgroup/connect6 hooks that rewrite
// VPN-bound TCP destinations to a localhost shim.
//
// The userspace agent installs CIDR ranges into `redirect_v4` / `redirect_v6`
// (LPM tries). When a process inside the attached cgroup issues connect(2)
// on a TCP socket whose dst_ip matches one of those ranges, we
//
//   1. record the original (family, addr, port) keyed by the kernel-assigned
//      socket cookie in `orig_dst`, and
//   2. rewrite the connect target to 127.0.0.1:<shim_port> (or [::1] for v6).
//
// The agent later receives the redirected connection on its localhost
// listener, retrieves the cookie via SO_COOKIE, looks up the original dst
// in `orig_dst`, and tunnels the bytes via SOCKS5 to the host.

#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define AF_INET  2
#define AF_INET6 10

#ifndef IPPROTO_TCP
#define IPPROTO_TCP 6
#endif

// LPM trie keys for IPv4 / IPv6 redirect CIDR sets.
struct lpm_v4_key {
	__u32 prefixlen;
	__u32 addr; // network byte order
};

struct lpm_v6_key {
	__u32 prefixlen;
	__u8  addr[16]; // network byte order
};

// Original destination, keyed by socket cookie.
//
// The port is stored in *host* byte order, so userspace can use it directly.
// IPs remain in network byte order (matches what userspace gets from netip).
struct orig_dst_v4 {
	__u32 ip;   // network byte order
	__u16 port; // host byte order
	__u16 _pad;
};

struct orig_dst_v6 {
	__u8  ip[16]; // network byte order
	__u16 port;   // host byte order
	__u16 _pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_v4_key);
	__type(value, __u8);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} redirect_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__type(key, struct lpm_v6_key);
	__type(value, __u8);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} redirect_v6 SEC(".maps");

// Transient: cgroup/connect4 stashes the original dst keyed by the *client*
// socket's cookie. The sock_ops handler immediately re-keys it under the
// chosen ephemeral source port (which userspace recovers from getpeername on
// the accepted socket) and deletes the cookie entry.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, struct orig_dst_v4);
	__uint(max_entries, 65536);
} orig_dst_v4_by_cookie SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, struct orig_dst_v6);
	__uint(max_entries, 65536);
} orig_dst_v6_by_cookie SEC(".maps");

// Persistent: keyed by the source port the kernel chose for the connect.
// Userspace looks up here using the peer port from the accepted socket.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, struct orig_dst_v4);
	__uint(max_entries, 65536);
} orig_dst_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u32);
	__type(value, struct orig_dst_v6);
	__uint(max_entries, 65536);
} orig_dst_v6 SEC(".maps");

// Configuration: shim port in host byte order. The BPF program converts to
// network byte order via bpf_htonl()>>16 when writing user_port (which is a
// __be32 with the port in the upper 16 bits in NBO).
struct cfg {
	__u32 shim_port_host;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct cfg);
	__uint(max_entries, 1);
} ctun_cfg SEC(".maps");

static __always_inline __u32 shim_port_user_port(void)
{
	__u32 zero = 0;
	struct cfg *c = bpf_map_lookup_elem(&ctun_cfg, &zero);
	if (!c)
		return 0;
	return bpf_htonl(c->shim_port_host) >> 16;
}

SEC("cgroup/connect4")
int ctun_connect4(struct bpf_sock_addr *ctx)
{
	if (ctx->user_family != AF_INET)
		return 1;
	if (ctx->protocol != IPPROTO_TCP)
		return 1;

	struct lpm_v4_key key = {
		.prefixlen = 32,
		.addr      = ctx->user_ip4,
	};

	if (!bpf_map_lookup_elem(&redirect_v4, &key))
		return 1;

	__u32 user_port = shim_port_user_port();
	if (!user_port)
		return 1;

	__u64 cookie = bpf_get_socket_cookie(ctx);
	struct orig_dst_v4 od = { .ip = ctx->user_ip4 };
	// user_port is a __be32 with the BE port in the upper 16 bits when
	// interpreted as bytes. bpf_ntohl()>>16 yields the host-order port.
	od.port = (__u16)(bpf_ntohl(ctx->user_port) >> 16);

	bpf_map_update_elem(&orig_dst_v4_by_cookie, &cookie, &od, BPF_ANY);

	// 127.0.0.1 in network byte order.
	ctx->user_ip4  = bpf_htonl(0x7f000001);
	ctx->user_port = user_port;

	return 1;
}

SEC("cgroup/connect6")
int ctun_connect6(struct bpf_sock_addr *ctx)
{
	if (ctx->user_family != AF_INET6)
		return 1;
	if (ctx->protocol != IPPROTO_TCP)
		return 1;

	// Check if this is an IPv4-mapped IPv6 address (::ffff:x.x.x.x).
	// glibc/musl resolve A-only names to ::ffff:IPv4 when the caller
	// uses AF_INET6 (e.g. getaddrinfo with AI_V4MAPPED). Match these
	// against the IPv4 redirect trie so RFC1918 traffic tunnels even
	// when the application uses an IPv6 socket.
	int is_v4mapped = (ctx->user_ip6[0] == 0 &&
			   ctx->user_ip6[1] == 0 &&
			   ctx->user_ip6[2] == bpf_htonl(0x0000FFFF));

	int should_redirect = 0;

	if (is_v4mapped) {
		struct lpm_v4_key v4key = {
			.prefixlen = 32,
			.addr      = ctx->user_ip6[3], // the IPv4 addr
		};
		if (bpf_map_lookup_elem(&redirect_v4, &v4key))
			should_redirect = 1;
	} else {
		struct lpm_v6_key key = { .prefixlen = 128 };
		__builtin_memcpy(&key.addr[0],  &ctx->user_ip6[0], 4);
		__builtin_memcpy(&key.addr[4],  &ctx->user_ip6[1], 4);
		__builtin_memcpy(&key.addr[8],  &ctx->user_ip6[2], 4);
		__builtin_memcpy(&key.addr[12], &ctx->user_ip6[3], 4);
		if (bpf_map_lookup_elem(&redirect_v6, &key))
			should_redirect = 1;
	}

	if (!should_redirect)
		return 1;

	__u32 user_port = shim_port_user_port();
	if (!user_port)
		return 1;

	__u64 cookie = bpf_get_socket_cookie(ctx);
	struct orig_dst_v6 od = {};
	__builtin_memcpy(&od.ip[0],  &ctx->user_ip6[0], 4);
	__builtin_memcpy(&od.ip[4],  &ctx->user_ip6[1], 4);
	__builtin_memcpy(&od.ip[8],  &ctx->user_ip6[2], 4);
	__builtin_memcpy(&od.ip[12], &ctx->user_ip6[3], 4);
	od.port = (__u16)(bpf_ntohl(ctx->user_port) >> 16);

	bpf_map_update_elem(&orig_dst_v6_by_cookie, &cookie, &od, BPF_ANY);

	// ::1 in network byte order.
	ctx->user_ip6[0] = 0;
	ctx->user_ip6[1] = 0;
	ctx->user_ip6[2] = 0;
	ctx->user_ip6[3] = bpf_htonl(1);
	ctx->user_port   = user_port;

	return 1;
}

// sock_ops fires on TCP state callbacks. We use it to learn the source port
// the kernel allocated for a redirected connect, then re-key the orig-dst
// from cookie → src_port. Userspace looks up by the peer port of the
// accepted socket (which equals the client's source port).
SEC("sockops")
int ctun_sockops(struct bpf_sock_ops *skops)
{
	if (skops->op != BPF_SOCK_OPS_TCP_CONNECT_CB &&
	    skops->op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB)
		return 1;

	__u64 cookie = bpf_get_socket_cookie(skops);
	__u32 sport = skops->local_port; // host byte order

	if (skops->family == AF_INET) {
		struct orig_dst_v4 *od =
			bpf_map_lookup_elem(&orig_dst_v4_by_cookie, &cookie);
		if (od) {
			bpf_map_update_elem(&orig_dst_v4, &sport, od, BPF_ANY);
			bpf_map_delete_elem(&orig_dst_v4_by_cookie, &cookie);
		}
	} else if (skops->family == AF_INET6) {
		struct orig_dst_v6 *od =
			bpf_map_lookup_elem(&orig_dst_v6_by_cookie, &cookie);
		if (od) {
			bpf_map_update_elem(&orig_dst_v6, &sport, od, BPF_ANY);
			bpf_map_delete_elem(&orig_dst_v6_by_cookie, &cookie);
		}
	}
	return 1;
}

char _license[] SEC("license") = "GPL";
