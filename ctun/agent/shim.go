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
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/cilium/ebpf"
)

type shim struct {
	listenAddr  string
	listen6Addr string
	hostAddr    string
	v4          *ebpf.Map
	v6          *ebpf.Map
	logger      *log.Logger
	debug       bool
}

func (s *shim) run(ctx context.Context) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.listenAddr, err)
	}
	defer ln.Close()

	// Also listen on the IPv6 loopback so that connections redirected by
	// the cgroup/connect6 BPF hook (which rewrites to [::1]:shimPort)
	// reach the shim.
	var ln6 net.Listener
	if s.listen6Addr != "" {
		ln6, err = lc.Listen(ctx, "tcp6", s.listen6Addr)
		if err != nil {
			s.logger.Printf("warning: IPv6 listen %s failed: %v", s.listen6Addr, err)
		} else {
			defer ln6.Close()
		}
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		if ln6 != nil {
			_ = ln6.Close()
		}
	}()

	s.logger.Printf("shim listening on %s", s.listenAddr)
	if ln6 != nil {
		s.logger.Printf("shim listening on %s (IPv6)", s.listen6Addr)
		go s.acceptLoop(ctx, ln6)
	}

	s.acceptLoop(ctx, ln)
	return ctx.Err()
}

func (s *shim) acceptLoop(ctx context.Context, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.logger.Printf("accept: %v", err)
			continue
		}
		go s.handle(ctx, c.(*net.TCPConn))
	}
}

func (s *shim) handle(ctx context.Context, client *net.TCPConn) {
	defer client.Close()

	peer, ok := client.RemoteAddr().(*net.TCPAddr)
	if !ok {
		s.logger.Printf("non-tcp peer addr: %v", client.RemoteAddr())
		return
	}
	sport := uint32(peer.Port)

	dstIP, dstPort, isV6, err := s.lookupOriginal(sport)
	if err != nil {
		s.logger.Printf("sport %d: %v", sport, err)
		return
	}
	if s.debug {
		s.logger.Printf("redirect sport=%d -> %s:%d", sport, dstIP, dstPort)
	}

	dialer := net.Dialer{Timeout: 10 * time.Second}
	upstream, err := dialer.DialContext(ctx, "tcp", s.hostAddr)
	if err != nil {
		s.logger.Printf("dial host %s: %v", s.hostAddr, err)
		return
	}
	defer upstream.Close()

	if err := socks5Connect(upstream, dstIP, dstPort, isV6); err != nil {
		s.logger.Printf("socks5 to %s:%d via %s: %v", dstIP, dstPort, s.hostAddr, err)
		return
	}

	tcpUp, _ := upstream.(*net.TCPConn)
	splice(client, tcpUp)
}

// lookupOriginal removes the entry on success so the maps don't grow
// unboundedly. The BPF programs reinsert on the next connect.
//
// In the records, IP is in network byte order, port is in host byte order.
// Maps are keyed by the source port the kernel chose for the connect (which
// equals the peer port on the accepted socket).
func (s *shim) lookupOriginal(sport uint32) (net.IP, uint16, bool, error) {
	type v4 struct {
		IP   [4]byte
		Port uint16
		_    uint16
	}
	type v6 struct {
		IP   [16]byte
		Port uint16
		_    uint16
	}
	var rec4 v4
	if err := s.v4.Lookup(&sport, &rec4); err == nil {
		_ = s.v4.Delete(&sport)
		return net.IP(rec4.IP[:]), rec4.Port, false, nil
	}
	var rec6 v6
	if err := s.v6.Lookup(&sport, &rec6); err == nil {
		_ = s.v6.Delete(&sport)
		return net.IP(rec6.IP[:]), rec6.Port, true, nil
	}
	return nil, 0, false, fmt.Errorf("no original-dst record for sport")
}

// SOCKS5 client (RFC 1928), no auth, CONNECT only.
func socks5Connect(upstream net.Conn, ip net.IP, port uint16, isV6 bool) error {
	// Greeting: VER=5, NMETHODS=1, METHODS=[0].
	if _, err := upstream.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	var greet [2]byte
	if _, err := io.ReadFull(upstream, greet[:]); err != nil {
		return err
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		return fmt.Errorf("socks5 greeting rejected: %v", greet)
	}

	// Request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, ADDR, PORT.
	var req []byte
	if isV6 {
		req = make([]byte, 0, 4+16+2)
		req = append(req, 0x05, 0x01, 0x00, 0x04)
		req = append(req, ip.To16()...)
	} else {
		req = make([]byte, 0, 4+4+2)
		req = append(req, 0x05, 0x01, 0x00, 0x01)
		req = append(req, ip.To4()...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	req = append(req, p[:]...)
	if _, err := upstream.Write(req); err != nil {
		return err
	}

	// Reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT.
	var head [4]byte
	if _, err := io.ReadFull(upstream, head[:]); err != nil {
		return err
	}
	if head[0] != 0x05 {
		return fmt.Errorf("socks5 bad reply ver %d", head[0])
	}
	if head[1] != 0x00 {
		return fmt.Errorf("socks5 reply rep=%d", head[1])
	}
	// Drain the bound address (we don't use it).
	switch head[3] {
	case 0x01:
		var rest [4 + 2]byte
		if _, err := io.ReadFull(upstream, rest[:]); err != nil {
			return err
		}
	case 0x04:
		var rest [16 + 2]byte
		if _, err := io.ReadFull(upstream, rest[:]); err != nil {
			return err
		}
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(upstream, l[:]); err != nil {
			return err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(upstream, buf); err != nil {
			return err
		}
	default:
		return fmt.Errorf("socks5 bad ATYP %d", head[3])
	}
	return nil
}

// splice copies bytes between the two TCP connections, propagating half-close
// (CloseWrite) so that protocols which depend on EOF (HTTP/1.0 unframed,
// SMTP, etc.) terminate correctly.
func splice(a, b *net.TCPConn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		_ = b.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		_ = a.CloseWrite()
	}()
	wg.Wait()
}
