import Foundation
import CredValetCore
import CredValetProxy

/// A secret that a proxied command refers to by placeholder.
struct ProxyBinding {
    /// The record as it was when the command was approved.
    var record: Record
    /// The secret field the placeholder stands for.
    var field: String
    var placeholder: String
}

/// One command's access to the proxy: what goes in its environment, which
/// placeholders it was given, and the handle that ends it.
final class ProxySession: @unchecked Sendable {
    let token: String
    let requester: Requester
    /// The command line, for prompts.
    let command: String
    let bindings: [ProxyBinding]
    let environment: [String: String]
    private let lock = NSLock()
    private var seen = 0
    private let onClose: @Sendable () -> Void

    init(
        token: String, requester: Requester, command: String, bindings: [ProxyBinding],
        environment: [String: String], onClose: @escaping @Sendable () -> Void
    ) {
        self.token = token
        self.requester = requester
        self.command = command
        self.bindings = bindings
        self.environment = environment
        self.onClose = onClose
    }

    /// How many requests reached the proxy with a placeholder in them,
    /// whether or not they were let through.
    var used: Int {
        lock.lock()
        defer { lock.unlock() }
        return seen
    }

    func noteUse() {
        lock.lock()
        seen += 1
        lock.unlock()
    }

    func close() { onClose() }
}

/// Runs the intercepting proxy for commands started by `run`.
///
/// A command in proxy mode gets a placeholder where it expects a secret,
/// and an environment that sends its HTTP traffic here. When a request to
/// one of the record's own hosts carries the placeholder where the
/// record's recipe puts the credential, the real value is put in its
/// place, after the record's rules have had their say. The command never
/// holds the secret, and an answer that echoes it is cleaned on the way
/// back.
///
/// CredValetProxy is the mechanism. Everything that needs to know about
/// records, rules or people is here.
final class ProxyService: @unchecked Sendable {
    private weak var daemon: Daemon?
    private let paths: CredValetPaths
    private let authority: CertificateAuthority
    private let trustRoots: [String]
    private let lock = NSLock()
    private var proxy: InterceptingProxy?
    private var boundPort: Int?
    private var sessions: [String: ProxySession] = [:]

    var port: Int? {
        lock.lock()
        defer { lock.unlock() }
        return boundPort
    }

    init(daemon: Daemon) throws {
        self.daemon = daemon
        paths = daemon.paths
        trustRoots = daemon.configuration.proxyTrustRoots
        do {
            // The authority's key signs certificates that the commands we
            // start will believe. It is kept sealed with the master key.
            authority = try CertificateAuthority(store: SealedAuthorityStore(
                file: paths.proxyAuthority,
                seal: SealedFile(masterKey: daemon.masterKey, purpose: .proxyAuthority)))
        } catch {
            throw CredValetError.unavailable("cannot set up the proxy's certificate authority: \(error)")
        }
    }

    func start() throws {
        try writeCertificates()
        var configuration = ProxyConfiguration()
        configuration.additionalTrustRootsPEM = trustRoots
        // The marker `credvalet http` and `credvalet run` leave, which agents are
        // told to expect.
        configuration.redactionMarker = String(decoding: Redactor.marker, as: UTF8.self)
        let proxy = InterceptingProxy(
            authority: authority, policy: VaultProxyPolicy(service: self), configuration: configuration)
        let port: Int
        do {
            port = try Self.wait { try await proxy.start() }
        } catch {
            throw CredValetError.unavailable("cannot start the proxy: \(error)")
        }
        lock.lock()
        self.proxy = proxy
        boundPort = port
        lock.unlock()
    }

    func stop() {
        lock.lock()
        let proxy = self.proxy
        self.proxy = nil
        boundPort = nil
        sessions = [:]
        lock.unlock()
        if let proxy { try? Self.wait { try await proxy.stop() } }
    }

    /// Runs async work from a plain thread and waits for it.
    private static func wait<T: Sendable>(_ body: @escaping @Sendable () async throws -> T) throws -> T {
        let result = Mailbox<Result<T, Error>>()
        Task.detached {
            do {
                result.put(.success(try await body()))
            } catch {
                result.put(.failure(error))
            }
        }
        guard let outcome = result.take(timeout: 30) else {
            throw CredValetError.unavailable("the proxy did not answer in time")
        }
        return try outcome.get()
    }

    // MARK: Certificates

    /// Writes the authority's certificate where commands can read it: on
    /// its own, for programs that add to their roots, and after the
    /// system's roots, for programs that replace them. It is never added
    /// to a trust store, so nothing but a command we start believes it.
    private func writeCertificates() throws {
        let own = authority.certificatePEM.hasSuffix("\n") ? authority.certificatePEM : authority.certificatePEM + "\n"
        var bundle = (try? String(contentsOfFile: "/etc/ssl/cert.pem", encoding: .utf8)) ?? ""
        if !bundle.isEmpty, !bundle.hasSuffix("\n") { bundle += "\n" }
        bundle += own
        do {
            try Vault.writeAtomically(Data(own.utf8), to: paths.certificateFile)
            try Vault.writeAtomically(Data(bundle.utf8), to: paths.certificateBundle)
        } catch {
            throw CredValetError.storage("cannot write the proxy's certificate: \(error)")
        }
    }

    // MARK: Sessions

    /// A stand-in value for a record's secret. It starts the way the real
    /// key does, because some clients check a key's shape before using it.
    static func makePlaceholder(for record: Record) -> String {
        let prefix = record.service.flatMap { ServiceCatalog.definition(id: $0)?.placeholderPrefix } ?? ""
        return prefix + "credvalet-placeholder-" + Data.random(count: 18).base64URLString
    }

    func openSession(bindings: [ProxyBinding], requester: Requester, command: String) throws -> ProxySession {
        guard let port else { throw CredValetError.unavailable("the proxy is not running") }
        let token = Data.random(count: 24).base64URLString
        let address = "http://\(Brand.name):\(token)@127.0.0.1:\(port)"
        let bundle = paths.certificateBundle.path
        let own = paths.certificateFile.path
        let environment = [
            "HTTPS_PROXY": address, "https_proxy": address, "HTTP_PROXY": address, "http_proxy": address,
            // Programs that replace their list of roots.
            "SSL_CERT_FILE": bundle, "REQUESTS_CA_BUNDLE": bundle, "CURL_CA_BUNDLE": bundle,
            "GIT_SSL_CAINFO": bundle, "AWS_CA_BUNDLE": bundle,
            // Programs that add to it.
            "NODE_EXTRA_CA_CERTS": own, "DENO_CERT": own,
            // Node only reads the proxy variables when told to.
            "NODE_USE_ENV_PROXY": "1",
        ]
        let session = ProxySession(
            token: token, requester: requester, command: command, bindings: bindings, environment: environment,
            onClose: { [weak self] in self?.endSession(token) })
        lock.lock()
        sessions[token] = session
        lock.unlock()
        return session
    }

    private func endSession(_ token: String) {
        lock.lock()
        sessions[token] = nil
        lock.unlock()
    }

    fileprivate func session(for token: String?) -> ProxySession? {
        guard let token else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return sessions[token]
    }

    // MARK: Deciding

    /// The answer for one request that carries a placeholder. Called on a
    /// thread of its own, since it may wait for a person.
    fileprivate func evaluate(_ original: ProxyRequestHead, session: ProxySession) -> ProxyRequestVerdict {
        guard let daemon else { return .deny(status: 503, reason: "\(Brand.name) is shutting down") }
        session.noteUse()
        // Records name IPv6 hosts the way URLs do.
        let host = original.host.contains(":") ? "[\(original.host)]" : original.host
        var head = original
        var redact: [Data] = []
        var uses: [IntendedUse] = []
        var summary = ""

        for binding in session.bindings where Self.mentions(binding.placeholder, in: original) {
            let ref = binding.record.ref
            func refuse(_ reason: String) -> ProxyRequestVerdict {
                let target = RequestShape(
                    scheme: original.scheme, host: host, port: original.port, method: original.method,
                    path: original.path
                ).summary
                daemon.state.record(AuditEntry(
                    requester: session.requester.summary, processID: session.requester.processID,
                    operation: "proxy", records: [ref.path], target: target, outcome: .denied, detail: reason))
                return .deny(status: 403, reason: "\(Brand.name): \(reason)\n")
            }

            // The record as it is now, not as it was when the command
            // started: it may have been changed or deleted since.
            let record: Record
            do {
                record = try daemon.current(binding.record)
            } catch let error as CredValetError {
                return refuse(error.message)
            } catch {
                return refuse("the record cannot be read")
            }
            guard record.allowsHost(scheme: original.scheme, host: host, port: original.port),
                  let recipe = record.auth else {
                return refuse("the placeholder for \(ref) was sent to a host its secret does not go to")
            }
            let secret: String
            do {
                secret = try Self.text(of: record, field: binding.field, daemon: daemon)
            } catch let error as CredValetError {
                return refuse(error.message)
            } catch {
                return refuse("the secret cannot be read")
            }

            // Rules judge the request as the client wrote it, with the
            // placeholder in it. The secret is never in a prompt or a log.
            let policyPath = Self.policyPath(original.path, recipe: recipe, record: record, placeholder: binding.placeholder)
            let shape = RequestShape(
                scheme: original.scheme, host: host, port: original.port, method: original.method, path: policyPath)
            guard Self.substitute(
                placeholder: binding.placeholder, secret: secret, recipe: recipe, record: record, in: &head)
            else {
                return refuse(
                    "the placeholder for \(ref) stands where its record does not put the credential "
                    + "(\(recipe.summary))")
            }
            uses.append(IntendedUse(record: record, use: .proxy, request: shape))
            redact += Redactor.forms(of: Data(secret.utf8))
            redact += Self.writtenForms(of: secret, recipe: recipe, in: head)
            summary = shape.summary
        }

        guard !uses.isEmpty else { return .forward(original, redact: []) }
        do {
            // The person approved the command with these records. What is
            // left to decide for each request is whether the rules allow it.
            try daemon.authorize(
                uses, requester: session.requester, operation: "proxy",
                action: "send \(summary) with \(uses.map(\.record.ref.path).joined(separator: ", "))",
                details: ["from the command: \(session.command)"], target: summary, levelSatisfied: true)
        } catch let error as CredValetError {
            return .deny(status: 403, reason: "\(Brand.name): \(error.message)\n")
        } catch {
            return .deny(status: 403, reason: "\(Brand.name): not allowed\n")
        }
        // The proxy asks for the response whole and uncompressed when it
        // has something to remove from it. Another character set would
        // hide an echo just as well.
        head.headers.removeAll { $0.name.lowercased() == "accept-charset" }
        return .forward(head, redact: redact)
    }

    /// The value of a field as it goes into a request.
    private static func text(of record: Record, field: String, daemon: Daemon) throws -> String {
        let value = try daemon.state.read { try $0.revealValue(of: record, field: field) }
        guard let whole = String(data: value, encoding: .utf8) else {
            throw CredValetError.invalid("the secret of \(record.ref) is not text")
        }
        let text = whole.withoutTrailingLineEnds
        guard !text.isEmpty, !text.contains(where: { $0.isNewline || $0 == "\0" }) else {
            throw CredValetError.invalid("the secret of \(record.ref) cannot be sent in a request")
        }
        return text
    }

    // MARK: Putting the secret in

    /// Whether a request head carries the placeholder anywhere, also inside
    /// a Basic credential.
    static func mentions(_ placeholder: String, in head: ProxyRequestHead) -> Bool {
        if head.path.contains(placeholder) { return true }
        return head.headers.contains { header in
            header.value.contains(placeholder) || Self.decodeBasic(header)?.contains(placeholder) == true
        }
    }

    /// The decoded `user:password` of an `Authorization: Basic` header.
    private static func decodeBasic(_ header: (name: String, value: String)) -> String? {
        guard header.name.lowercased() == "authorization" else { return nil }
        let words = header.value.split(separator: " ", omittingEmptySubsequences: true)
        guard words.count == 2, words[0].lowercased() == "basic", let data = Data(base64Encoded: String(words[1])) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    /// The record's path prefix with `value` where the secret goes, as it
    /// appears in a request path.
    private static func renderedPrefix(_ recipe: AuthRecipe, record: Record, secret value: String) -> String? {
        guard let prefix = recipe.pathPrefix, let template = try? Template(prefix) else { return nil }
        let rendered = try? template.render { name -> String in
            guard let name else { return value }
            guard let field = record.field(name), let plain = field.plainValue else {
                // Another secret field in the path is not something the
                // proxy fills in.
                throw CredValetError.invalid("unsupported")
            }
            return plain
        }
        return rendered?.addingPercentEncoding(withAllowedCharacters: pathAllowed)
    }

    /// The path rules are matched against: what the client asked for,
    /// without the part of it that carries the credential.
    static func policyPath(_ path: String, recipe: AuthRecipe, record: Record, placeholder: String) -> String {
        guard let prefix = renderedPrefix(recipe, record: record, secret: placeholder), path.hasPrefix(prefix) else {
            return path
        }
        let rest = String(path.dropFirst(prefix.count))
        return rest.hasPrefix("/") ? rest : "/" + rest
    }

    /// Puts `secret` where `placeholder` stands, in the places the recipe
    /// sends a credential and nowhere else. Returns false if the
    /// placeholder also stands somewhere else: the proxy does not put a
    /// secret where its record does not say it goes, because a service
    /// may pass on what it finds there.
    static func substitute(
        placeholder: String, secret: String, recipe: AuthRecipe, record: Record, in head: inout ProxyRequestHead
    ) -> Bool {
        var credentialHeaders = Set(recipe.headers.keys.map { $0.lowercased() })
        if recipe.basic != nil { credentialHeaders.insert("authorization") }

        for index in head.headers.indices {
            let header = head.headers[index]
            guard credentialHeaders.contains(header.name.lowercased()) else { continue }
            if header.value.contains(placeholder) {
                head.headers[index].value = header.value.replacingOccurrences(of: placeholder, with: secret)
            } else if recipe.basic != nil, let decoded = decodeBasic(header), decoded.contains(placeholder) {
                let replaced = decoded.replacingOccurrences(of: placeholder, with: secret)
                head.headers[index].value = "Basic " + Data(replaced.utf8).base64EncodedString()
            }
        }

        var path = head.path
        var query = ""
        if let mark = path.firstIndex(of: "?") {
            query = String(path[path.index(after: mark)...])
            path = String(path[..<mark])
        }
        if let prefix = renderedPrefix(recipe, record: record, secret: placeholder), path.hasPrefix(prefix),
           let real = renderedPrefix(recipe, record: record, secret: secret) {
            path = real + path.dropFirst(prefix.count)
        }
        if !recipe.query.isEmpty, !query.isEmpty,
           let encoded = secret.addingPercentEncoding(withAllowedCharacters: queryAllowed) {
            let names = Set(recipe.query.keys)
            query = query.split(separator: "&", omittingEmptySubsequences: false).map { pair -> String in
                let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                guard parts.count == 2, let name = String(parts[0]).removingPercentEncoding, names.contains(name) else {
                    return String(pair)
                }
                return parts[0] + "=" + parts[1].replacingOccurrences(of: placeholder, with: encoded)
            }.joined(separator: "&")
        }
        // A secret with a line break or a control character would not
        // survive as a request line. Do not try.
        guard !path.unicodeScalars.contains(where: { $0.value < 0x21 || $0.value == 0x7f }) else { return false }
        head.path = query.isEmpty && !head.path.contains("?") ? path : path + "?" + query

        // Anything left over stands where the recipe does not put it.
        return !mentions(placeholder, in: head)
    }

    /// The secret in the forms `substitute` wrote it in, where those are
    /// not forms the redactor works out by itself: in a path, which
    /// escapes fewer characters than a query, and inside a Basic
    /// credential, behind a user name. A service that repeats the request
    /// it was sent hands those back.
    static func writtenForms(of secret: String, recipe: AuthRecipe, in head: ProxyRequestHead) -> [Data] {
        var forms: [Data] = []
        if recipe.pathPrefix != nil {
            forms += Redactor.escapedForms(of: secret, allowing: pathAllowed)
        }
        if recipe.basic != nil {
            for header in head.headers where header.name.lowercased() == "authorization" {
                let words = header.value.split(separator: " ", omittingEmptySubsequences: true)
                if words.count == 2, words[0].lowercased() == "basic" { forms.append(Data(words[1].utf8)) }
            }
        }
        return forms.filter { $0.count >= Redactor.minimumSecretLength }
    }

    private static let pathAllowed: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~/:@!$&'()*+,;=")
        return set
    }()

    private static let queryAllowed: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~")
        return set
    }()
}

/// The proxy's questions, answered from the vault.
private struct VaultProxyPolicy: ProxyPolicy {
    let service: ProxyService

    func decideConnect(host: String, port: Int, connection: ProxyConnection) async -> ProxyConnectDecision {
        // Without a session this is nobody's proxy. It listens on the
        // loopback address, where any local program could find it.
        guard let session = service.session(for: connection.sessionToken) else {
            return .deny(status: 407, reason: "this proxy serves commands started by `\(Brand.cli) run`\n")
        }
        let name = host.contains(":") ? "[\(host)]" : host
        // Only connections to a record's own hosts are opened. Everything
        // else passes through unread.
        let ours = session.bindings.contains { $0.record.allowsHost(scheme: "https", host: name, port: port) }
        return ours ? .intercept : .tunnel
    }

    func evaluate(_ head: ProxyRequestHead, connection: ProxyConnection) async -> ProxyRequestVerdict {
        guard let session = service.session(for: connection.sessionToken) else {
            return .deny(status: 407, reason: "this proxy serves commands started by `\(Brand.cli) run`\n")
        }
        // Most requests carry no placeholder and are none of our business.
        guard session.bindings.contains(where: { ProxyService.mentions($0.placeholder, in: head) }) else {
            return .forward(head, redact: [])
        }
        // The rest may wait for a person, which must not hold up one of
        // the few threads async code shares.
        return await withCheckedContinuation { continuation in
            let thread = Thread { continuation.resume(returning: service.evaluate(head, session: session)) }
            thread.name = "credvalet.proxy.decide"
            thread.start()
        }
    }

    func completed(_ head: ProxyRequestHead, status: Int?, connection: ProxyConnection) {}
}

/// Keeps the proxy's certificate authority in a file sealed with the
/// master key.
private struct SealedAuthorityStore: CertificateAuthorityStore {
    let file: URL
    let seal: SealedFile

    func load() throws -> Data? {
        guard FileManager.default.fileExists(atPath: file.path) else { return nil }
        return try seal.open(try Data(contentsOf: file))
    }

    func save(_ blob: Data) throws {
        try Vault.writeAtomically(try seal.seal(blob), to: file)
    }
}
