import Foundation
import KasaCore

// Placeholder for the intercepting proxy (KasaProxy). It lets the rest of
// the daemon be written against the proxy's final shape. Until the module
// is wired in, it reports itself unavailable and the daemon runs without it.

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
