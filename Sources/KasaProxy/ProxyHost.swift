import Foundation

/// A host that has passed validation: a DNS name or an IP address literal.
///
/// Everything that ends up in a policy decision, a certificate, an SNI
/// extension or a name lookup goes through this type first, so that there is
/// one canonical spelling per host and no way to smuggle odd bytes into any
/// of those places.
struct ProxyHost: Hashable, Sendable {
    enum Kind: Hashable, Sendable {
        case dnsName
        /// Four bytes in network order.
        case ipv4([UInt8])
        /// Sixteen bytes in network order.
        case ipv6([UInt8])
    }

    /// Lowercased DNS name, or the canonical text of the address (IPv6
    /// without brackets).
    let name: String
    let kind: Kind

    /// Validates `text`, which must not include brackets or a port.
    init?(_ text: String) {
        let bytes = Array(text.utf8)
        guard !bytes.isEmpty, bytes.count <= 253 else { return nil }

        if bytes.contains(UInt8(ascii: ":")) {
            // Only an IPv6 literal may contain a colon. Zone identifiers are
            // not accepted.
            guard bytes.allSatisfy({ Self.isHexDigit($0) || $0 == UInt8(ascii: ":") || $0 == UInt8(ascii: ".") }),
                let address = Self.parseAddress(text, family: AF_INET6, length: 16),
                let canonical = Self.formatAddress(address, family: AF_INET6)
            else { return nil }
            self.name = canonical
            self.kind = .ipv6(address)
            return
        }

        if bytes.allSatisfy({ Self.isDigit($0) || $0 == UInt8(ascii: ".") }),
            let address = Self.parseAddress(text, family: AF_INET, length: 4),
            let canonical = Self.formatAddress(address, family: AF_INET)
        {
            self.name = canonical
            self.kind = .ipv4(address)
            return
        }

        var lowered: [UInt8] = []
        lowered.reserveCapacity(bytes.count)
        var labelLength = 0
        var lastLabelStart = 0
        for byte in bytes {
            switch byte {
            case UInt8(ascii: "."):
                guard labelLength > 0 else { return nil }
                labelLength = 0
                lowered.append(byte)
                lastLabelStart = lowered.count
            case UInt8(ascii: "A")...UInt8(ascii: "Z"):
                labelLength += 1
                lowered.append(byte | 0x20)
            case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "0")...UInt8(ascii: "9"),
                UInt8(ascii: "-"), UInt8(ascii: "_"):
                labelLength += 1
                lowered.append(byte)
            default:
                return nil
            }
            guard labelLength <= 63 else { return nil }
        }
        // No trailing dot, no empty labels.
        guard labelLength > 0 else { return nil }

        // A name whose last label is a number is not a DNS name: resolvers
        // read `127.1`, `2130706433` or `0x7f.1` as IPv4 addresses. Refusing
        // them keeps "what the policy saw" and "where we connect" the same.
        let lastLabel = lowered[lastLabelStart...]
        if lastLabel.allSatisfy(Self.isDigit) { return nil }
        if lastLabel.count >= 2, lastLabel.first == UInt8(ascii: "0"),
            lastLabel.dropFirst().first == UInt8(ascii: "x"),
            lastLabel.dropFirst(2).allSatisfy(Self.isHexDigit)
        {
            return nil
        }

        self.name = String(decoding: lowered, as: UTF8.self)
        self.kind = .dnsName
    }

    var isIPAddress: Bool {
        switch self.kind {
        case .dnsName: return false
        case .ipv4, .ipv6: return true
        }
    }

    /// The host as it appears in a URL authority or a `Host` header: IPv6
    /// addresses in brackets.
    var authorityForm: String {
        if case .ipv6 = self.kind { return "[\(self.name)]" }
        return self.name
    }

    private static func isDigit(_ byte: UInt8) -> Bool {
        byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")
    }

    private static func isHexDigit(_ byte: UInt8) -> Bool {
        isDigit(byte)
            || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "f"))
            || (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "F"))
    }

    private static func parseAddress(_ text: String, family: Int32, length: Int) -> [UInt8]? {
        var storage = [UInt8](repeating: 0, count: 16)
        let result = text.withCString { pointer in
            storage.withUnsafeMutableBytes { inet_pton(family, pointer, $0.baseAddress) }
        }
        guard result == 1 else { return nil }
        return Array(storage.prefix(length))
    }

    private static func formatAddress(_ address: [UInt8], family: Int32) -> String? {
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN) + 1)
        let result = address.withUnsafeBytes { bytes in
            inet_ntop(family, bytes.baseAddress, &text, socklen_t(text.count))
        }
        guard result != nil else { return nil }
        return String(cString: text)
    }
}

/// Where a connection or a request is going.
struct ProxyTarget: Hashable, Sendable {
    let host: ProxyHost
    let port: Int

    /// Parses `host:port`, `[v6]:port` and, when `defaultPort` is given, the
    /// same forms without a port. Anything else (user info, a path, an
    /// unbracketed IPv6 address, an empty or out-of-range port) is refused.
    init?(authority: String, defaultPort: Int?) {
        let hostText: Substring
        let portText: Substring?

        if authority.hasPrefix("[") {
            guard let close = authority.firstIndex(of: "]") else { return nil }
            hostText = authority[authority.index(after: authority.startIndex)..<close]
            let rest = authority[authority.index(after: close)...]
            if rest.isEmpty {
                portText = nil
            } else {
                guard rest.hasPrefix(":") else { return nil }
                portText = rest.dropFirst()
            }
            guard hostText.contains(":") else { return nil }
        } else if let colon = authority.firstIndex(of: ":") {
            hostText = authority[..<colon]
            portText = authority[authority.index(after: colon)...]
        } else {
            hostText = authority[...]
            portText = nil
        }

        let port: Int
        if let portText {
            let digits = Array(portText.utf8)
            guard (1...5).contains(digits.count),
                digits.allSatisfy({ $0 >= UInt8(ascii: "0") && $0 <= UInt8(ascii: "9") }),
                let value = Int(String(portText)), (1...65535).contains(value)
            else { return nil }
            port = value
        } else {
            guard let defaultPort else { return nil }
            port = defaultPort
        }

        guard let host = ProxyHost(String(hostText)) else { return nil }
        // An address in brackets must be IPv6, and IPv6 must be in brackets.
        if case .ipv6 = host.kind {
            guard authority.hasPrefix("[") else { return nil }
        } else {
            guard !authority.hasPrefix("[") else { return nil }
        }
        self.host = host
        self.port = port
    }

    init(host: ProxyHost, port: Int) {
        self.host = host
        self.port = port
    }

    /// `host` or `host:port`, the way a `Host` header spells this target for
    /// a scheme whose default port is `defaultPort`.
    func hostHeaderValue(defaultPort: Int) -> String {
        self.port == defaultPort ? self.host.authorityForm : "\(self.host.authorityForm):\(self.port)"
    }
}
