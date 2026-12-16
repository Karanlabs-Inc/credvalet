import Foundation
import KasaCore

// Placeholders for the two services that plug into the daemon: the SSH
// agent (KasaSSH) and the intercepting proxy (KasaProxy). They let the rest
// of the daemon be written against their final shape. Until the modules are
// wired in, both report themselves unavailable and the daemon runs without
// them.

/// Serves SSH keys from the vault over the ssh-agent protocol.
final class SSHAgentService {
    let socketPath: String

    init(daemon: Daemon) throws {
        socketPath = daemon.paths.sshAgentSocket.path
        throw KasaError.unavailable("the ssh agent is not part of this build yet")
    }

    func start() throws {}
    func stop() {}
}

/// A secret that a proxied command refers to by placeholder.
struct ProxyBinding {
    var record: Record
    var placeholder: String
    var secret: String
}

/// What one proxied command needs in its environment, and the handle that
/// ends its access.
final class ProxySession {
    let environment: [String: String]
    private let onClose: () -> Void

    init(environment: [String: String], onClose: @escaping () -> Void) {
        self.environment = environment
        self.onClose = onClose
    }

    func close() { onClose() }
}

/// Replaces placeholders with secrets in requests a command makes.
final class ProxyService {
    var port: Int? { nil }

    init(daemon: Daemon) throws {
        throw KasaError.unavailable("the proxy is not part of this build yet")
    }

    func start() throws {}
    func stop() {}

    func openSession(bindings: [ProxyBinding], requester: Requester) throws -> ProxySession {
        throw KasaError.unavailable("the proxy is not part of this build yet")
    }

    /// A stand-in value for a record's secret. It starts the way the real
    /// key does, because some clients check a key's shape before using it.
    static func makePlaceholder(for record: Record) -> String {
        let prefix = record.service.flatMap { ServiceCatalog.definition(id: $0)?.placeholderPrefix } ?? ""
        return prefix + "kasa-placeholder-" + Data.random(count: 18).base64URLString
    }
}

/// SSH key generation, provided by KasaSSH once it is wired in.
enum SSHKeys {
    struct Generated {
        var privateKey: String
        var authorizedKey: String
        var fingerprint: String
    }

    static func generate(comment: String) throws -> Generated {
        throw KasaError.unavailable("ssh key generation is not part of this build yet")
    }
}
