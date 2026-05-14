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
import Logging
import NIOCore
import NIOPosix

/// Drives the SOCKS5 negotiation on an inbound channel. Once CONNECT is
/// established, this handler installs `SOCKS5GlueHandler` on both channels so
/// they bidirectionally pipe bytes.
final class SOCKS5HandshakeHandler: ChannelInboundHandler, RemovableChannelHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private enum State {
        case awaitingGreeting
        case awaitingRequest
        case connecting
        case streaming
        case failed
    }

    private var state: State = .awaitingGreeting
    private var inboundBuffer = ByteBuffer()
    private let group: EventLoopGroup
    private let logger: Logger?

    init(group: EventLoopGroup, logger: Logger?) {
        self.group = group
        self.logger = logger
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buf = self.unwrapInboundIn(data)
        inboundBuffer.writeBuffer(&buf)
        process(context: context)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        logger?.debug("socks5 handshake error: \(error)")
        context.close(promise: nil)
    }

    private func process(context: ChannelHandlerContext) {
        loop: while true {
            switch state {
            case .awaitingGreeting:
                guard let parsed = parseGreeting(&inboundBuffer) else { break loop }
                if !parsed {
                    fail(context: context)
                    return
                }
                let resp = ByteBuffer(bytes: [SOCKS5.version, SOCKS5.Method.noAuth])
                context.writeAndFlush(self.wrapOutboundOut(resp), promise: nil)
                state = .awaitingRequest

            case .awaitingRequest:
                let outcome = parseRequest(&inboundBuffer)
                switch outcome {
                case .needMore:
                    break loop
                case .badRequest:
                    sendErrorAndClose(context: context, code: SOCKS5.Reply.generalFailure)
                    return
                case .unsupportedCommand:
                    sendErrorAndClose(context: context, code: SOCKS5.Reply.commandNotSupported)
                    return
                case .unsupportedAddress:
                    sendErrorAndClose(context: context, code: SOCKS5.Reply.addressTypeNotSupported)
                    return
                case .ok(let target):
                    state = .connecting
                    establishUpstream(channel: context.channel, target: target)
                    return
                }

            case .connecting, .streaming, .failed:
                break loop
            }
        }
    }

    /// Returns nil if more bytes needed, true if accepted, false if rejected.
    private func parseGreeting(_ buf: inout ByteBuffer) -> Bool? {
        let needed = 2
        guard buf.readableBytes >= needed else { return nil }
        let snap = buf.getBytes(at: buf.readerIndex, length: 2)!
        let nMethods = Int(snap[1])
        guard buf.readableBytes >= 2 + nMethods else { return nil }
        guard snap[0] == SOCKS5.version else { return false }
        let methods = buf.getBytes(at: buf.readerIndex + 2, length: nMethods)!
        buf.moveReaderIndex(forwardBy: 2 + nMethods)
        return methods.contains(SOCKS5.Method.noAuth)
    }

    private enum RequestOutcome {
        case needMore
        case badRequest
        case unsupportedCommand
        case unsupportedAddress
        case ok(SOCKS5.Target)
    }

    private func parseRequest(_ buf: inout ByteBuffer) -> RequestOutcome {
        // Header: VER, CMD, RSV, ATYP — 4 bytes.
        guard buf.readableBytes >= 4 else { return .needMore }
        let head = buf.getBytes(at: buf.readerIndex, length: 4)!
        guard head[0] == SOCKS5.version else { return .badRequest }
        guard head[2] == 0x00 else { return .badRequest }
        guard head[1] == SOCKS5.Command.connect else { return .unsupportedCommand }

        let atyp = head[3]
        let addrEnd: Int
        let address: SOCKS5.Target.Address
        switch atyp {
        case SOCKS5.AddressType.ipv4:
            guard buf.readableBytes >= 4 + 4 + 2 else { return .needMore }
            let bytes = buf.getBytes(at: buf.readerIndex + 4, length: 4)!
            address = .ipv4(bytes)
            addrEnd = 4 + 4
        case SOCKS5.AddressType.ipv6:
            guard buf.readableBytes >= 4 + 16 + 2 else { return .needMore }
            let bytes = buf.getBytes(at: buf.readerIndex + 4, length: 16)!
            address = .ipv6(bytes)
            addrEnd = 4 + 16
        case SOCKS5.AddressType.domain:
            guard buf.readableBytes >= 4 + 1 else { return .needMore }
            let len = Int(buf.getBytes(at: buf.readerIndex + 4, length: 1)![0])
            guard buf.readableBytes >= 4 + 1 + len + 2 else { return .needMore }
            let nameBytes = buf.getBytes(at: buf.readerIndex + 5, length: len)!
            guard let name = String(bytes: nameBytes, encoding: .ascii) else {
                return .badRequest
            }
            address = .domain(name)
            addrEnd = 4 + 1 + len
        default:
            return .unsupportedAddress
        }

        let portBytes = buf.getBytes(at: buf.readerIndex + addrEnd, length: 2)!
        let port = (UInt16(portBytes[0]) << 8) | UInt16(portBytes[1])
        buf.moveReaderIndex(forwardBy: addrEnd + 2)
        return .ok(SOCKS5.Target(address: address, port: port))
    }

    private func sendErrorAndClose(context: ChannelHandlerContext, code: UInt8) {
        let reply = ByteBuffer(bytes: SOCKS5.errorReply(code))
        state = .failed
        let channel = context.channel
        context.writeAndFlush(self.wrapOutboundOut(reply)).whenComplete { _ in
            channel.close(promise: nil)
        }
    }

    private func fail(context: ChannelHandlerContext) {
        logger?.debug("socks5 handshake failed: no acceptable methods")
        state = .failed
        let channel = context.channel
        let resp = ByteBuffer(bytes: [SOCKS5.version, SOCKS5.Method.noAcceptable])
        context.writeAndFlush(self.wrapOutboundOut(resp)).whenComplete { _ in
            channel.close(promise: nil)
        }
    }

    private func establishUpstream(channel inbound: Channel, target: SOCKS5.Target) {
        let host = target.hostString
        let port = Int(target.port)
        let logger = self.logger
        let leftover = self.inboundBuffer
        self.inboundBuffer = ByteBuffer()
        logger?.info("socks5 CONNECT → \(host):\(port) (leftover=\(leftover.readableBytes) bytes)")

        let bootstrap = ClientBootstrap(group: self.group)
            .channelOption(ChannelOptions.tcpOption(.tcp_nodelay), value: 1)

        bootstrap.connect(host: host, port: port).flatMap { upstream -> EventLoopFuture<Void> in
            logger?.info("socks5 upstream connected to \(host):\(port)")
            let reply = ByteBuffer(bytes: SOCKS5.successReply())
            return inbound.writeAndFlush(reply).flatMap {
                Self.installGlue(inbound: inbound, upstream: upstream, logger: logger, leftover: leftover)
            }
        }.whenFailure { error in
            logger?.info("socks5 upstream FAILED \(host):\(port): \(error)")
            let code = Self.replyCode(for: error)
            let reply = ByteBuffer(bytes: SOCKS5.errorReply(code))
            inbound.writeAndFlush(reply).whenComplete { _ in
                inbound.close(promise: nil)
            }
        }
    }

    static func installGlue(
        inbound: Channel,
        upstream: Channel,
        logger: Logger?,
        leftover: ByteBuffer
    ) -> EventLoopFuture<Void> {
        let inboundGlue = SOCKS5GlueHandler(peer: upstream, logger: logger)
        let upstreamGlue = SOCKS5GlueHandler(peer: inbound, logger: logger)

        // Remove the handshake handler from the inbound pipeline so the
        // glue handler is the sole consumer of incoming bytes.
        let removeHandshake = inbound.pipeline.handler(type: SOCKS5HandshakeHandler.self).flatMap { handler in
            inbound.pipeline.removeHandler(handler)
        }

        let inboundDone = removeHandshake.flatMap { _ in
            inbound.pipeline.addHandler(inboundGlue)
        }
        let upstreamDone = upstream.pipeline.addHandler(upstreamGlue)
        return EventLoopFuture.andAllSucceed([inboundDone, upstreamDone], on: inbound.eventLoop).flatMap {
            // Replay anything the client sent after the request bytes.
            if leftover.readableBytes > 0 {
                return upstream.writeAndFlush(leftover)
            }
            return inbound.eventLoop.makeSucceededVoidFuture()
        }
    }

    private static func replyCode(for error: Error) -> UInt8 {
        let nserr = error as NSError
        if nserr.domain == NSPOSIXErrorDomain {
            switch Int32(nserr.code) {
            case ECONNREFUSED:
                return SOCKS5.Reply.connectionRefused
            case ENETUNREACH:
                return SOCKS5.Reply.networkUnreachable
            case EHOSTUNREACH:
                return SOCKS5.Reply.hostUnreachable
            case ETIMEDOUT:
                return SOCKS5.Reply.ttlExpired
            default:
                return SOCKS5.Reply.generalFailure
            }
        }
        return SOCKS5.Reply.generalFailure
    }
}

/// Installed on each channel after CONNECT succeeds. Writes from peer→self
/// and propagates close in both directions.
final class SOCKS5GlueHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private let peer: Channel
    private let logger: Logger?

    init(peer: Channel, logger: Logger?) {
        self.peer = peer
        self.logger = logger
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let buf = self.unwrapInboundIn(data)
        peer.writeAndFlush(buf, promise: nil)
    }

    func channelInactive(context: ChannelHandlerContext) {
        peer.close(promise: nil)
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        logger?.debug("glue error: \(error)")
        context.close(promise: nil)
    }
}
