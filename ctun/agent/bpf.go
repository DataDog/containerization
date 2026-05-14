// Copyright © 2025-2026 Apple Inc. and the Containerization project authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"net/netip"
	"strconv"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

//go:embed internal/bpf/connect.bpf.o
var bpfObject []byte

type loaded struct {
	coll  *ebpf.Collection
	links []link.Link

	// Maps the userspace shim looks up to recover original destinations.
	OrigV4 *ebpf.Map
	OrigV6 *ebpf.Map
}

func (l *loaded) Close() {
	for _, lk := range l.links {
		_ = lk.Close()
	}
	if l.coll != nil {
		l.coll.Close()
	}
}

func loadAndAttach(cidrs []string, shimPortStr, cgroupPath string) (*loaded, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObject))
	if err != nil {
		return nil, fmt.Errorf("load collection spec: %w", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("instantiate collection: %w", err)
	}

	out := &loaded{coll: coll}

	v4 := coll.Maps["redirect_v4"]
	v6 := coll.Maps["redirect_v6"]
	cfg := coll.Maps["ctun_cfg"]
	origV4 := coll.Maps["orig_dst_v4"]
	origV6 := coll.Maps["orig_dst_v6"]
	if v4 == nil || v6 == nil || cfg == nil || origV4 == nil || origV6 == nil {
		coll.Close()
		return nil, fmt.Errorf("bpf object missing one of: redirect_v4 redirect_v6 ctun_cfg orig_dst_v4 orig_dst_v6")
	}

	if err := populateCIDRs(v4, v6, cidrs); err != nil {
		coll.Close()
		return nil, err
	}

	port, err := strconv.ParseUint(shimPortStr, 10, 16)
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("invalid shim port %q: %w", shimPortStr, err)
	}
	// BPF reads cfg.shim_port_host as a host-order u32 and converts to
	// network byte order itself.
	cfgVal := uint32(port)
	zero := uint32(0)
	if err := cfg.Update(&zero, &cfgVal, ebpf.UpdateAny); err != nil {
		coll.Close()
		return nil, fmt.Errorf("write ctun_cfg: %w", err)
	}

	prog4 := coll.Programs["ctun_connect4"]
	prog6 := coll.Programs["ctun_connect6"]
	progSockOps := coll.Programs["ctun_sockops"]
	if prog4 == nil || prog6 == nil || progSockOps == nil {
		coll.Close()
		return nil, fmt.Errorf("bpf programs ctun_connect4/connect6/sockops missing")
	}

	l4, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInet4Connect,
		Program: prog4,
	})
	if err != nil {
		coll.Close()
		return nil, fmt.Errorf("attach connect4: %w", err)
	}
	out.links = append(out.links, l4)

	l6, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInet6Connect,
		Program: prog6,
	})
	if err != nil {
		out.Close()
		return nil, fmt.Errorf("attach connect6: %w", err)
	}
	out.links = append(out.links, l6)

	lops, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupSockOps,
		Program: progSockOps,
	})
	if err != nil {
		out.Close()
		return nil, fmt.Errorf("attach sockops: %w", err)
	}
	out.links = append(out.links, lops)

	out.OrigV4 = origV4
	out.OrigV6 = origV6
	return out, nil
}

func populateCIDRs(v4, v6 *ebpf.Map, cidrs []string) error {
	one := uint8(1)
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q: %w", c, err)
		}
		if p.Addr().Is4() || p.Addr().Is4In6() {
			a := p.Addr().As4()
			key := struct {
				PrefixLen uint32
				Addr      [4]byte
			}{
				PrefixLen: uint32(p.Bits()),
				Addr:      a,
			}
			if err := v4.Update(&key, &one, ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update redirect_v4 %s: %w", c, err)
			}
		} else {
			a := p.Addr().As16()
			key := struct {
				PrefixLen uint32
				Addr      [16]byte
			}{
				PrefixLen: uint32(p.Bits()),
				Addr:      a,
			}
			if err := v6.Update(&key, &one, ebpf.UpdateAny); err != nil {
				return fmt.Errorf("update redirect_v6 %s: %w", c, err)
			}
		}
	}
	return nil
}

