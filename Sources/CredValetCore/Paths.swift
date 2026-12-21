import Foundation

/// Where credvalet keeps its files.
///
/// Everything lives in one directory, so a test or a second profile only has
/// to point `CREDVALET_HOME` somewhere else.
public struct CredValetPaths: Sendable, Equatable {
    public let home: URL

    public init(home: URL) {
        self.home = home.standardizedFileURL
    }

    /// `$CREDVALET_HOME` if set, otherwise `~/Library/Application Support/credvalet`.
    public static func resolve(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> CredValetPaths {
        if let custom = environment["\(Brand.environmentPrefix)_HOME"], !custom.isEmpty {
            return CredValetPaths(home: URL(fileURLWithPath: (custom as NSString).expandingTildeInPath))
        }
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return CredValetPaths(home: support.appendingPathComponent(Brand.name))
    }

    /// The encrypted vault.
    public var vaultFile: URL { home.appendingPathComponent("vault.credvalet-vault") }
    /// The daemon's socket for clients.
    public var socket: URL { home.appendingPathComponent("credvalet.sock") }
    /// The socket that speaks the ssh-agent protocol.
    public var sshAgentSocket: URL { home.appendingPathComponent("ssh-agent.sock") }
    /// Append-only audit log, one JSON object per line.
    public var auditLog: URL { home.appendingPathComponent("audit.jsonl") }
    /// The authenticated tail of the audit log, to detect truncation.
    public var auditHead: URL { home.appendingPathComponent("audit.head") }
    /// Master key for the insecure file provider. Development only.
    public var keyFile: URL { home.appendingPathComponent("master.keyfile") }
    /// The proxy's certificate authority, sealed with the master key.
    public var proxyAuthority: URL { home.appendingPathComponent("proxy-ca.sealed") }
    /// System roots plus the proxy's CA, for child processes to trust.
    public var certificateBundle: URL { home.appendingPathComponent("ca-bundle.pem") }
    /// The proxy's CA certificate on its own.
    public var certificateFile: URL { home.appendingPathComponent("credvalet-ca.pem") }
    /// Held by the running daemon so two never share a vault.
    public var lockFile: URL { home.appendingPathComponent("daemon.lock") }
    /// What is known about newer releases, and whether to look for them.
    /// Nothing of the vault is in it.
    public var updateState: URL { home.appendingPathComponent("update.json") }

    /// Creates the directory with owner-only permissions.
    public func ensureHome() throws {
        do {
            try FileManager.default.createDirectory(
                at: home, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
            // An existing directory keeps its mode, so tighten it explicitly.
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: home.path)
        } catch {
            throw CredValetError.storage("cannot create \(home.path): \(error.localizedDescription)")
        }
    }

    /// A Unix socket path has to fit in `sockaddr_un`, which is small on macOS.
    public static let maximumSocketPathLength = 103

    public func validateSocketPaths() throws {
        for path in [socket.path, sshAgentSocket.path] where path.utf8.count > Self.maximumSocketPathLength {
            throw CredValetError.invalid(
                "socket path is too long (\(path.utf8.count) bytes, limit \(Self.maximumSocketPathLength)): "
                + "set \(Brand.environmentPrefix)_HOME to a shorter directory")
        }
    }
}
