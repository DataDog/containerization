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

/// A no-auth SOCKS5 CONNECT server. Each accepted connection negotiates the
/// SOCKS5 greeting + CONNECT request, opens an outbound TCP channel via the
/// host's normal routing (so the host's VPN routes apply), then splices the
/// two channels.
public final class SOCKS5Server: Sendable {
    public struct Configuration: Sendable {
        public var bindHost: String
        public var bindPort: Int

        public init(bindHost: String = "127.0.0.1", bindPort: Int = 0) {
            self.bindHost = bindHost
            self.bindPort = bindPort
        }
    }

    private let configuration: Configuration
    private let group: EventLoopGroup
    private let logger: Logger?
    private let ownsGroup: Bool

    /// Initialize a server. Pass an existing `EventLoopGroup` to share threads
    /// with the rest of the app, otherwise the server will create and own one.
    public init(
        configuration: Configuration,
        group: EventLoopGroup? = nil,
        logger: Logger? = nil
    ) {
        self.configuration = configuration
        if let g = group {
            self.group = g
            self.ownsGroup = false
        } else {
            self.group = MultiThreadedEventLoopGroup(numberOfThreads: System.coreCount)
            self.ownsGroup = true
        }
        self.logger = logger
    }

    /// Start listening. Returns the bound channels (IPv4 and, when the bind
    /// host is a wildcard, IPv6). The first element is always the IPv4 channel
    /// whose `localAddress` carries the resolved port.
    public func start() async throws -> [Channel] {
        let logger = self.logger
        let group = self.group
        let bootstrap = ServerBootstrap(group: self.group)
            .serverChannelOption(ChannelOptions.backlog, value: 64)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelOption(ChannelOptions.tcpOption(.tcp_nodelay), value: 1)
            .childChannelInitializer { channel in
                channel.pipeline.addHandler(SOCKS5HandshakeHandler(group: group, logger: logger))
            }

        let v4 = try await bootstrap.bind(host: configuration.bindHost, port: configuration.bindPort).get()
        var channels: [Channel] = [v4]

        // When binding to a wildcard, also listen on IPv6. Use the resolved
        // port from the IPv4 bind so both listeners share the same port.
        let wildcards: Set<String> = ["0.0.0.0", ""]
        if wildcards.contains(configuration.bindHost) {
            let port = v4.localAddress?.port ?? configuration.bindPort
            do {
                let v6 = try await bootstrap.bind(host: "::", port: port).get()
                channels.append(v6)
            } catch {
                logger?.warning("failed to bind IPv6 SOCKS5 listener: \(error)")
            }
        }

        return channels
    }

    public func shutdown() async throws {
        if ownsGroup {
            try await group.shutdownGracefully()
        }
    }
}
