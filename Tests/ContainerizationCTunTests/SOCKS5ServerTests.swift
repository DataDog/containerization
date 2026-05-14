//===----------------------------------------------------------------------===//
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
//===----------------------------------------------------------------------===//

import Foundation
import NIO
import NIOCore
import NIOPosix
import Testing

@testable import ContainerizationCTun

@Suite("SOCKS5 server")
struct SOCKS5ServerTests {

    @Test func connectAndEcho() async throws {
        try await withFixture { fx in
            let echoChannel = try await echoServer(group: fx.group)
            defer { try? echoChannel.close().wait() }

            let client = try await connect(group: fx.group, host: "127.0.0.1", port: fx.bound.localAddress!.port!)
            let collector = ByteCollectorHandler()
            try await client.pipeline.addHandler(collector).get()

            // Greeting.
            try await client.writeAndFlush(ByteBuffer(bytes: [0x05, 0x01, 0x00])).get()
            let greeting = try await collector.readExactly(2)
            #expect(Array(greeting) == [0x05, 0x00])

            // CONNECT 127.0.0.1:<echoPort>.
            let echoPort = UInt16(echoChannel.localAddress!.port!)
            var req: [UInt8] = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1]
            req.append(UInt8(echoPort >> 8))
            req.append(UInt8(echoPort & 0xff))
            try await client.writeAndFlush(ByteBuffer(bytes: req)).get()
            let reply = try await collector.readExactly(10)
            #expect(reply[0] == 0x05)
            #expect(reply[1] == 0x00)

            // Send some payload, expect it back.
            let payload: [UInt8] = Array("hello-tun".utf8)
            try await client.writeAndFlush(ByteBuffer(bytes: payload)).get()
            let echoed = try await collector.readExactly(payload.count)
            #expect(echoed == payload)

            try await client.close().get()
        }
    }

    @Test func rejectsNonSocks5Greeting() async throws {
        try await withFixture { fx in
            let client = try await connect(group: fx.group, host: "127.0.0.1", port: fx.bound.localAddress!.port!)
            let collector = ByteCollectorHandler()
            try await client.pipeline.addHandler(collector).get()

            // The server closes immediately after sending the rejection;
            // writeAndFlush may race with that close, which is fine.
            try? await client.writeAndFlush(ByteBuffer(bytes: [0x04, 0x01, 0x00])).get()
            let reply = try await collector.readExactly(2)
            #expect(reply[0] == 0x05)
            #expect(reply[1] == 0xFF)

            try? await client.close().get()
        }
    }

    @Test func unsupportedCommandReturnsCode0x07() async throws {
        try await withFixture { fx in
            let client = try await connect(group: fx.group, host: "127.0.0.1", port: fx.bound.localAddress!.port!)
            let collector = ByteCollectorHandler()
            try await client.pipeline.addHandler(collector).get()

            try await client.writeAndFlush(ByteBuffer(bytes: [0x05, 0x01, 0x00])).get()
            _ = try await collector.readExactly(2)

            // BIND command (0x02). The server may close before the future
            // resolves, so swallow the write error.
            let req: [UInt8] = [0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50]
            try? await client.writeAndFlush(ByteBuffer(bytes: req)).get()
            let reply = try await collector.readExactly(10)
            #expect(reply[0] == 0x05)
            #expect(reply[1] == 0x07)

            try? await client.close().get()
        }
    }

    @Test func unsupportedAddressTypeReturns0x08() async throws {
        try await withFixture { fx in
            let client = try await connect(group: fx.group, host: "127.0.0.1", port: fx.bound.localAddress!.port!)
            let collector = ByteCollectorHandler()
            try await client.pipeline.addHandler(collector).get()

            try await client.writeAndFlush(ByteBuffer(bytes: [0x05, 0x01, 0x00])).get()
            _ = try await collector.readExactly(2)

            // ATYP 0x05 is not defined.
            let req: [UInt8] = [0x05, 0x01, 0x00, 0x05, 0x01, 0x02, 0x00, 0x50]
            try? await client.writeAndFlush(ByteBuffer(bytes: req)).get()
            let reply = try await collector.readExactly(10)
            #expect(reply[0] == 0x05)
            #expect(reply[1] == 0x08)

            try? await client.close().get()
        }
    }

    // MARK: helpers

    private struct Fixture {
        let group: EventLoopGroup
        let server: SOCKS5Server
        let bound: Channel
    }

    private func withFixture(_ body: (Fixture) async throws -> Void) async throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        let server = SOCKS5Server(
            configuration: SOCKS5Server.Configuration(bindHost: "127.0.0.1", bindPort: 0),
            group: group
        )
        let channels = try await server.start()
        let bound = channels[0]
        do {
            try await body(Fixture(group: group, server: server, bound: bound))
        } catch {
            for ch in channels { try? await ch.close().get() }
            try await group.shutdownGracefully()
            throw error
        }
        for ch in channels { try? await ch.close().get() }
        try await group.shutdownGracefully()
    }

    private func connect(group: EventLoopGroup, host: String, port: Int) async throws -> Channel {
        try await ClientBootstrap(group: group)
            .channelOption(ChannelOptions.tcpOption(.tcp_nodelay), value: 1)
            .connect(host: host, port: port).get()
    }

    private func echoServer(group: EventLoopGroup) async throws -> Channel {
        try await ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(EchoHandler())
            }
            .bind(host: "127.0.0.1", port: 0).get()
    }
}

private final class EchoHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let buf = self.unwrapInboundIn(data)
        context.writeAndFlush(self.wrapOutboundOut(buf), promise: nil)
    }
}

/// Accumulates inbound bytes and lets tests await N bytes.
final class ByteCollectorHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer

    private let lock = NSLock()
    private var pending = ByteBuffer()
    private var waiters: [(Int, CheckedContinuation<[UInt8], Error>)] = []
    private var closed = false

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buf = self.unwrapInboundIn(data)
        lock.lock()
        defer { lock.unlock() }
        pending.writeBuffer(&buf)
        drainLocked()
    }

    func channelInactive(context: ChannelHandlerContext) {
        failPending(error: ChannelError.alreadyClosed)
        context.fireChannelInactive()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        failPending(error: error)
    }

    func readExactly(_ n: Int) async throws -> [UInt8] {
        try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            defer { lock.unlock() }
            if closed {
                continuation.resume(throwing: ChannelError.alreadyClosed)
                return
            }
            waiters.append((n, continuation))
            drainLocked()
        }
    }

    private func failPending(error: Error) {
        lock.lock()
        let waiters = self.waiters
        self.waiters.removeAll()
        self.closed = true
        lock.unlock()
        for (_, c) in waiters {
            c.resume(throwing: error)
        }
    }

    private func drainLocked() {
        while !waiters.isEmpty {
            let (n, c) = waiters[0]
            guard pending.readableBytes >= n else { return }
            let bytes = pending.readBytes(length: n)!
            waiters.removeFirst()
            c.resume(returning: bytes)
        }
    }
}
