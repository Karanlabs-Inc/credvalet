import Foundation
import CredValetProxy

/// A policy whose answers a test supplies, and which remembers every call.
final class ScriptedPolicy: ProxyPolicy, @unchecked Sendable {
    struct Connect: Equatable {
        let host: String
        let port: Int
        let sessionToken: String?
    }

    struct Completion {
        let head: ProxyRequestHead
        let status: Int?
        let sessionToken: String?
    }

    private let lock = NSLock()
    private var connectHandler: @Sendable (Connect) -> ProxyConnectDecision = { _ in .intercept }
    private var requestHandler: @Sendable (ProxyRequestHead, ProxyConnection) async -> ProxyRequestVerdict = {
        head, _ in .forward(head, redact: [])
    }
    private var recordedConnects: [Connect] = []
    private var recordedRequests: [(head: ProxyRequestHead, sessionToken: String?)] = []
    private var recordedCompletions: [Completion] = []

    func onConnect(_ handler: @escaping @Sendable (Connect) -> ProxyConnectDecision) {
        self.lock.withLock { self.connectHandler = handler }
    }

    func onRequest(
        _ handler: @escaping @Sendable (ProxyRequestHead, ProxyConnection) async -> ProxyRequestVerdict
    ) {
        self.lock.withLock { self.requestHandler = handler }
    }

    var connects: [Connect] { self.lock.withLock { self.recordedConnects } }
    var requests: [(head: ProxyRequestHead, sessionToken: String?)] { self.lock.withLock { self.recordedRequests } }
    var completions: [Completion] { self.lock.withLock { self.recordedCompletions } }

    func decideConnect(host: String, port: Int, connection: ProxyConnection) async -> ProxyConnectDecision {
        let connect = Connect(host: host, port: port, sessionToken: connection.sessionToken)
        let handler = self.lock.withLock { () -> @Sendable (Connect) -> ProxyConnectDecision in
            self.recordedConnects.append(connect)
            return self.connectHandler
        }
        return handler(connect)
    }

    func evaluate(_ head: ProxyRequestHead, connection: ProxyConnection) async -> ProxyRequestVerdict {
        let handler = self.lock.withLock {
            () -> @Sendable (ProxyRequestHead, ProxyConnection) async -> ProxyRequestVerdict in
            self.recordedRequests.append((head: head, sessionToken: connection.sessionToken))
            return self.requestHandler
        }
        return await handler(head, connection)
    }

    func completed(_ head: ProxyRequestHead, status: Int?, connection: ProxyConnection) {
        self.lock.withLock {
            self.recordedCompletions.append(
                Completion(head: head, status: status, sessionToken: connection.sessionToken)
            )
        }
    }
}

extension ProxyRequestHead {
    /// The values of a header, compared without regard to case.
    func values(of name: String) -> [String] {
        self.headers.filter { $0.name.lowercased() == name.lowercased() }.map(\.value)
    }

    /// A copy with every value of `name` replaced by one value.
    func setting(_ name: String, to value: String) -> ProxyRequestHead {
        var copy = self
        copy.headers.removeAll { $0.name.lowercased() == name.lowercased() }
        copy.headers.append((name: name, value: value))
        return copy
    }
}
