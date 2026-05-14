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

import ArgumentParser
import ContainerizationCTun
import Foundation
import Logging

@main
struct CTunHost: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "ctun-host",
        abstract: "Host-side SOCKS5 daemon for the apple/containerization VPN-egress tunnel."
    )

    @Option(name: .long, help: "Bind address.")
    var bindHost: String = "127.0.0.1"

    @Option(name: .long, help: "Bind port (0 to let the OS pick).")
    var bindPort: Int = 0

    @Flag(name: .long, help: "Enable verbose logging.")
    var verbose: Bool = false

    func run() async throws {
        var logger = Logger(label: "ctun-host")
        logger.logLevel = verbose ? .debug : .info

        let server = SOCKS5Server(
            configuration: SOCKS5Server.Configuration(bindHost: bindHost, bindPort: bindPort),
            logger: logger
        )
        let channels = try await server.start()
        for ch in channels {
            if let local = ch.localAddress {
                logger.info("ctun-host listening", metadata: ["address": "\(local)"])
                // Print the bound address to stdout so callers can pick up dynamic ports.
                FileHandle.standardOutput.write(Data("\(local)\n".utf8))
            }
        }

        // Keep running until all listener channels close (SIGINT/SIGTERM via parent).
        for ch in channels {
            try await ch.closeFuture.get()
        }
        try await server.shutdown()
    }
}
