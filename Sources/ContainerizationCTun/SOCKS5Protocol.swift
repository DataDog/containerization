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

/// SOCKS5 wire-format constants and small helpers shared between the server
/// pipeline and tests. See RFC 1928.
public enum SOCKS5 {
    public static let version: UInt8 = 0x05

    public enum Method {
        public static let noAuth: UInt8 = 0x00
        public static let noAcceptable: UInt8 = 0xFF
    }

    public enum Command {
        public static let connect: UInt8 = 0x01
        public static let bind: UInt8 = 0x02
        public static let udpAssociate: UInt8 = 0x03
    }

    public enum AddressType {
        public static let ipv4: UInt8 = 0x01
        public static let domain: UInt8 = 0x03
        public static let ipv6: UInt8 = 0x04
    }

    /// Reply codes used in the CONNECT response.
    public enum Reply {
        public static let succeeded: UInt8 = 0x00
        public static let generalFailure: UInt8 = 0x01
        public static let notAllowed: UInt8 = 0x02
        public static let networkUnreachable: UInt8 = 0x03
        public static let hostUnreachable: UInt8 = 0x04
        public static let connectionRefused: UInt8 = 0x05
        public static let ttlExpired: UInt8 = 0x06
        public static let commandNotSupported: UInt8 = 0x07
        public static let addressTypeNotSupported: UInt8 = 0x08
    }

    /// Target requested by a CONNECT.
    public struct Target: Sendable, Equatable {
        public enum Address: Sendable, Equatable {
            case ipv4([UInt8])  // 4 bytes, network order
            case ipv6([UInt8])  // 16 bytes, network order
            case domain(String)
        }
        public let address: Address
        public let port: UInt16

        public init(address: Address, port: UInt16) {
            self.address = address
            self.port = port
        }

        /// Render to the host:port string form expected by `Channel.connect`.
        public var hostString: String {
            switch address {
            case .ipv4(let b):
                return "\(b[0]).\(b[1]).\(b[2]).\(b[3])"
            case .ipv6(let b):
                // Render as compact-ish IPv6 string. SwiftNIO's connect method
                // accepts colon-separated hex without zero compression.
                var groups: [String] = []
                for i in stride(from: 0, to: 16, by: 2) {
                    let g = (UInt16(b[i]) << 8) | UInt16(b[i + 1])
                    groups.append(String(g, radix: 16))
                }
                return groups.joined(separator: ":")
            case .domain(let s):
                return s
            }
        }
    }

    /// Build the 10-byte success reply with a synthetic 0.0.0.0:0 BND.
    public static func successReply() -> [UInt8] {
        [
            version,
            Reply.succeeded,
            0x00,
            AddressType.ipv4,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ]
    }

    public static func errorReply(_ code: UInt8) -> [UInt8] {
        [
            version,
            code,
            0x00,
            AddressType.ipv4,
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ]
    }
}
