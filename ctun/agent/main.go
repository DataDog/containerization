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

// ctun-agent is the in-guest userspace half of the host-tunnel egress path.
// It loads the cgroup/connect4 + cgroup/connect6 BPF programs, attaches them
// to the unified cgroup hierarchy, populates the redirect-CIDR map from the
// CTUN_CIDRS env var, listens on 127.0.0.1:<shimPort>, and tunnels each
// accepted connection to the host SOCKS5 endpoint specified by CTUN_HOST.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	var (
		shimAddr   = flag.String("shim", "127.0.0.1:18443", "address the in-guest shim listens on for redirected connections")
		cgroupPath = flag.String("cgroup", "/sys/fs/cgroup", "unified cgroup mount to attach BPF programs to")
		hostFlag   = flag.String("host", "", "host SOCKS5 endpoint host:port (defaults to $CTUN_HOST)")
		cidrsFlag  = flag.String("cidrs", "", "comma-separated CIDR list to redirect (defaults to $CTUN_CIDRS)")
		debugFlag  = flag.Bool("debug", false, "enable verbose logging")
	)
	flag.Parse()

	hostAddr := *hostFlag
	if hostAddr == "" {
		hostAddr = os.Getenv("CTUN_HOST")
	}
	if hostAddr == "" {
		log.Fatal("ctun-agent: CTUN_HOST not set and -host not provided")
	}

	cidrsStr := *cidrsFlag
	if cidrsStr == "" {
		cidrsStr = os.Getenv("CTUN_CIDRS")
	}
	cidrs := splitCIDRs(cidrsStr)
	if len(cidrs) == 0 {
		log.Fatal("ctun-agent: no redirect CIDRs configured (set CTUN_CIDRS or -cidrs)")
	}

	logger := log.New(os.Stderr, "ctun-agent: ", log.LstdFlags|log.Lmicroseconds)
	if *debugFlag {
		logger.Printf("starting host=%s shim=%s cidrs=%v cgroup=%s", hostAddr, *shimAddr, cidrs, *cgroupPath)
	}

	shimHost, shimPortStr, err := net.SplitHostPort(*shimAddr)
	if err != nil {
		logger.Fatalf("invalid -shim %q: %v", *shimAddr, err)
	}
	if shimHost != "127.0.0.1" {
		logger.Fatalf("shim host must be 127.0.0.1 (got %q)", shimHost)
	}

	loaded, err := loadAndAttach(cidrs, shimPortStr, *cgroupPath)
	if err != nil {
		logger.Fatalf("bpf load/attach failed: %v", err)
	}
	defer loaded.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Derive an IPv6 loopback listener address from the configured shim
	// address so that connections redirected by cgroup/connect6 (which
	// rewrites to [::1]:shimPort) also reach the shim.
	listen6Addr := ""
	if _, portStr, err := net.SplitHostPort(*shimAddr); err == nil {
		listen6Addr = net.JoinHostPort("::1", portStr)
	}

	srv := &shim{
		listenAddr:  *shimAddr,
		listen6Addr: listen6Addr,
		hostAddr:    hostAddr,
		v4:          loaded.OrigV4,
		v6:          loaded.OrigV6,
		logger:      logger,
		debug:       *debugFlag,
	}
	if err := srv.run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		logger.Fatalf("shim exited: %v", err)
	}
}

func splitCIDRs(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}
