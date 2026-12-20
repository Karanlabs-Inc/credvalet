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
    private var revoked = false
    /// The programs on this machine the person said yes to for this
    /// command, by record and address.
    private var listeners: [String: ApprovedListener] = [:]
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

    /// The program this command was approved for at one address of this
    /// machine, for one record's secret.
    ///
    /// A command is approved once, and its requests are not asked about
    /// again. For a plain-http host on this machine that holds only while
    /// the program on the port is the one the person was told about.
    func approvedListener(record: UUID, at address: String) -> ApprovedListener? {
        lock.lock()
        defer { lock.unlock() }
        return listeners["\(record.uuidString) \(address)"]
    }

    func approve(record: UUID, destination: LocalDestination) {
        guard let program = destination.program else { return }
        lock.lock()
        listeners["\(record.uuidString) \(destination.endpoint)"] = program.approved
        lock.unlock()
    }

    /// Whether the approval the command was started with has been taken
    /// back. Its placeholders are then worth nothing.
    var isRevoked: Bool {
        lock.lock()
        defer { lock.unlock() }
        return revoked
    }

    func revoke() {
        lock.lock()
        revoked = true
        lock.unlock()
    }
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

    /// Takes from running commands what an approval gave them.
    ///
    /// A command in proxy mode was approved once, when it started, and
    /// its requests are not asked about again. When the person takes
    /// approvals back, or changes a record an approval was given for,
    /// that has to reach the command that is already running too.
    ///
    /// - Parameter records: the records whose approvals ended, or nil for
    ///   all of them.
    func revoke(records: Set<UUID>?) {
        lock.lock()
        let affected = sessions.values.filter { session in
            guard let records else { return true }
            return session.bindings.contains { records.contains($0.record.id) }
        }
        lock.unlock()
        for session in affected { session.revoke() }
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
        guard !session.isRevoked else {
            let reason = "the approval this command was started with has been taken back. Start the command again."
            let records = session.bindings.filter { Self.mentions($0.placeholder, in: original) }.map(\.record.ref.path)
            daemon.state.record(AuditEntry(
                requester: session.requester.summary, processID: session.requester.processID,
                operation: "proxy", records: records, outcome: .denied, detail: reason))
            return .deny(status: 403, reason: "\(Brand.name): \(reason)\n")
        }
        // Records name IPv6 hosts the way URLs do.
        let host = original.host.contains(":") ? "[\(original.host)]" : original.host
        var head = original
        var redact: [Data] = []
        var uses: [IntendedUse] = []
        var summary = ""
        // What was put in, by record: the request is checked against each
        // record's recipe once all of its placeholders are filled in.
        var filled: [(record: Record, recipe: AuthRecipe, placeholders: [String], secrets: [String])] = []

        func deny(_ reason: String, for ref: Ref) -> ProxyRequestVerdict {
            let target = RequestShape(
                scheme: original.scheme, host: host, port: original.port, method: original.method,
                path: original.path
            ).summary
            daemon.state.record(AuditEntry(
                requester: session.requester.summary, processID: session.requester.processID,
                operation: "proxy", records: [ref.path], target: target, outcome: .denied, detail: reason))
            return .deny(status: 403, reason: "\(Brand.name): \(reason)\n")
        }

        for binding in session.bindings where Self.mentions(binding.placeholder, in: original) {
            let ref = binding.record.ref
            func refuse(_ reason: String) -> ProxyRequestVerdict { deny(reason, for: ref) }

            // The rules are checked against the first line of the request.
            // A header that has a server act on another method, path or
            // host would take the request out from under them, and a
            // fragment is a part of the target that servers and rules do
            // not agree on.
            if let rewriting = original.headers.first(where: { AuthRecipe.rewritingHeaders.contains($0.name.lowercased()) }) {
                return refuse(
                    "the '\(rewriting.name)' header cannot be sent with a credential: some servers act on it "
                    + "in place of the method, path or host that the rules were checked against")
            }
            guard !original.path.contains("#") else {
                return refuse("the request target has a '#' in it, which a request line does not have")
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
            // A value too short to be told from ordinary text cannot be
            // taken out of an answer. A service that repeats what it was
            // sent would hand it to the command.
            guard !Redactor.forms(of: Data(secret.utf8)).isEmpty else {
                return refuse(
                    "the secret of \(ref) is shorter than \(Redactor.minimumSecretLength) characters, too short to be "
                    + "recognised and removed if the service repeats it in its answer, so it is not sent")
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
            summary = shape.summary
            if let index = filled.firstIndex(where: { $0.record.id == record.id }) {
                filled[index].placeholders.append(binding.placeholder)
                filled[index].secrets.append(secret)
            } else {
                filled.append((record, recipe, [binding.placeholder], [secret]))
            }
        }

        guard !uses.isEmpty else { return .forward(original, redact: []) }
        // The placeholders stood in places the recipe names. Now the whole
        // of each credential has to be what the recipe writes there, no
        // more and no less.
        for item in filled {
            let record = item.record
            let settled = Self.settle(
                &head, original: original, placeholders: item.placeholders, recipe: item.recipe, record: record
            ) { name in
                let field = try record.resolveField(name)
                if field.isSecret { return try Self.text(of: record, field: field.name, daemon: daemon) }
                guard let plain = field.plainValue else { throw CredValetError.invalid("unsupported") }
                return plain
            }
            guard settled else {
                return deny(
                    "the credential of \(record.ref) is not written the way its record sends it "
                    + "(\(item.recipe.summary)), and it is sent in no other form", for: record.ref)
            }
            for secret in item.secrets {
                redact += Self.writtenForms(of: secret, recipe: item.recipe, in: head)
            }
        }
        let refs = uses.map(\.record.ref.path)
        let state = daemon.state
        let note: @Sendable (AuditEntry.Outcome, String) -> Void = { [summary] outcome, reason in
            state.record(AuditEntry(
                requester: session.requester.summary, processID: session.requester.processID,
                operation: "proxy", records: refs, target: summary, outcome: outcome, detail: reason))
        }
        // A plain-http host is on this machine, and is whichever program
        // holds the port. Which one that is has to be known before the
        // secret is on its way there.
        var local: LocalDestination?
        do {
            local = try LocalListener.look(
                at: RequestShape(
                    scheme: original.scheme, host: host, port: original.port, method: original.method, path: "/"),
                requester: session.requester, commands: daemon.commands)
        } catch let error as CredValetError {
            let refused = error.code == .denied
            note(refused ? .denied : .failed, error.message)
            return .deny(status: refused ? 403 : 502, reason: "\(Brand.name): \(error.message)\n")
        } catch {
            return .deny(status: 502, reason: "\(Brand.name): the destination could not be looked at\n")
        }
        if let local {
            for index in uses.indices {
                uses[index].local = local
                uses[index].approvedBefore = session.approvedListener(
                    record: uses[index].record.id, at: local.endpoint.description)
            }
        }
        do {
            // The person approved the command with these records. What is
            // left to decide for each request is whether the rules allow
            // it, and, where it goes to a program on this machine,
            // whether that is the program the command was approved for.
            // If it is another one, the person is asked about it.
            let verdict = try daemon.authorization(
                for: uses, requester: session.requester, operation: "proxy",
                action: "send \(summary) with \(refs.joined(separator: ", "))",
                details: ["from the command: \(session.command)"], target: summary,
                levelSatisfied: { use in
                    guard let local = use.local else { return true }
                    guard let program = local.program, let approved = use.approvedBefore else { return false }
                    return program.isSame(as: approved)
                })
            // A yes to the program holds for the rest of the command.
            for item in verdict.listeners { session.approve(record: item.record, destination: item.destination) }
        } catch let error as CredValetError {
            return .deny(status: 403, reason: "\(Brand.name): \(error.message)\n")
        } catch {
            return .deny(status: 403, reason: "\(Brand.name): not allowed\n")
        }
        // The proxy asks for the response whole and uncompressed when it
        // has something to remove from it. Another character set would
        // hide an echo just as well.
        head.headers.removeAll { $0.name.lowercased() == "accept-charset" }
        // The proxy connects to the address that was looked at, and shows
        // the connection here before it writes the request: the port may
        // have changed hands while a person was reading a prompt.
        let check = local.map { local in
            ProxyOriginCheck(
                address: local.endpoint.literal,
                identity: "\(local.endpoint) \(local.program.map { "\($0.pid) \($0.startTime)" } ?? "-")",
                confirm: { address, port in
                    do {
                        try LocalListener.confirm(local, source: (address, port))
                        return true
                    } catch {
                        note(.denied, CredValetError.wrap(error).message)
                        return false
                    }
                })
        }
        let watch = Self.watchForAnswer(
            redact: redact,
            forms: filled.map { item in
                (item.record, Set(item.secrets.flatMap {
                    Redactor.forms(of: Data($0.utf8)) + Self.writtenForms(of: $0, recipe: item.recipe, in: head)
                }))
            },
            requester: session.requester, target: summary,
            host: Daemon.hostLabel(scheme: original.scheme, host: host, port: original.port), daemon: daemon)
        return .forward(head, redact: redact, check: check, found: watch)
    }

    /// What the proxy calls when values it was to take out of the answer
    /// have turned up in it: the daemon is told whose secret came back.
    ///
    /// One request, one call to the daemon for each record, in however
    /// many places and forms its secret stood. The proxy calls this on an
    /// I/O thread and before it passes that part of the answer on, so an
    /// approval that ends here has ended by the time the command can
    /// send its next request.
    ///
    /// - Parameter forms: for each record of the request, the byte strings
    ///   that stand for its secret among `redact`.
    private static func watchForAnswer(
        redact: [Data], forms: [(record: Record, forms: Set<Data>)], requester: Requester, target: String,
        host: String, daemon: Daemon
    ) -> @Sendable ([Int]) -> Void {
        let reported = Reported()
        return { [weak daemon] places in
            guard let daemon else { return }
            let found = Set(places.filter { redact.indices.contains($0) }.map { redact[$0] })
            for item in forms where !item.forms.isDisjoint(with: found) && reported.insert(item.record.id) {
                daemon.answerHeldSecret(
                    of: item.record, requester: requester, operation: "proxy", target: target, host: host,
                    underCommand: true)
            }
        }
    }

    /// The records one request's answer has been reported for.
    private final class Reported: @unchecked Sendable {
        private let lock = NSLock()
        private var records = Set<UUID>()

        /// False if the record was there already.
        func insert(_ id: UUID) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return records.insert(id).inserted
        }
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
                // Compared byte for byte. To a string comparison the
                // Kelvin sign is a K, and to the service it is another
                // parameter, one it may well repeat in its answer.
                guard parts.count == 2, let name = String(parts[0]).removingPercentEncoding,
                      names.contains(where: { $0.utf8.elementsEqual(name.utf8) }) else {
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

    /// Checks that each credential `substitute` filled in is, as a whole,
    /// what the recipe writes in that place, and writes it that way.
    ///
    /// A placeholder may stand in a credential header with anything around
    /// it. Sent like that, the secret would reach the service in a shape
    /// the client chose: as the user name of a Basic credential, which
    /// services print in their errors, or with text after it that makes
    /// the service answer with a part of it. So the value that goes out is
    /// the recipe's own, and a request that had something else there is
    /// refused. One thing is not held against a client: the word in front
    /// of a token (`token` for `Bearer`), which libraries write as they
    /// please. The recipe's word is the one that is sent.
    ///
    /// - Parameter original: the request before any placeholder was filled in.
    /// - Parameter resolve: the value of a field of the record, nil for its
    ///   primary secret.
    static func settle(
        _ head: inout ProxyRequestHead, original: ProxyRequestHead, placeholders: [String],
        recipe: AuthRecipe, record: Record, resolve: (String?) throws -> String
    ) -> Bool {
        guard head.headers.count == original.headers.count else { return false }
        func carries(_ text: String) -> Bool { placeholders.contains { text.contains($0) } }

        for index in original.headers.indices {
            let header = original.headers[index]
            let lower = header.name.lowercased()
            guard carries(header.value) || decodeBasic(header).map(carries) == true else { continue }
            // Two headers of one name reach a service as a list, or as
            // whichever of the two it happens to read.
            guard original.headers.filter({ $0.name.lowercased() == lower }).count == 1 else { return false }
            let sent = head.headers[index].value

            if let template = recipe.headers.first(where: { $0.key.lowercased() == lower })?.value {
                guard let parsed = try? Template(template), let expected = try? parsed.render(resolve),
                      isWritten(sent, as: expected, template: parsed, resolve: resolve)
                else { return false }
                head.headers[index].value = expected
            } else if lower == "authorization", let basic = recipe.basic {
                guard let user = try? Template(basic.username).render(resolve),
                      let password = try? Template(basic.password).render(resolve),
                      let decoded = decodeBasic((name: header.name, value: sent)),
                      same(decoded, "\(user):\(password)")
                else { return false }
                head.headers[index].value = "Basic " + Data("\(user):\(password)".utf8).base64EncodedString()
            } else {
                return false
            }
        }

        // The query, pair by pair. Filling in does not add or remove a
        // pair, so the two lists line up.
        guard !recipe.query.isEmpty, let mark = original.path.firstIndex(of: "?"),
              let sentMark = head.path.firstIndex(of: "?")
        else { return true }
        let before = original.path[original.path.index(after: mark)...].split(separator: "&", omittingEmptySubsequences: false)
        var after = head.path[head.path.index(after: sentMark)...].split(separator: "&", omittingEmptySubsequences: false).map(String.init)
        guard before.count == after.count else { return false }
        func name(of pair: Substring) -> String? {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            return parts.count == 2 ? String(parts[0]).removingPercentEncoding : nil
        }
        for (index, pair) in before.enumerated() where carries(String(pair)) {
            guard let parameter = name(of: pair),
                  let template = recipe.query.first(where: { $0.key.utf8.elementsEqual(parameter.utf8) })?.value,
                  before.filter({ name(of: $0).map { $0.utf8.elementsEqual(parameter.utf8) } == true }).count == 1,
                  let expected = try? Template(template).render(resolve),
                  let encoded = expected.addingPercentEncoding(withAllowedCharacters: queryAllowed)
            else { return false }
            let parts = after[index].split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2, let sent = String(parts[1]).removingPercentEncoding, same(sent, expected) else {
                return false
            }
            after[index] = parts[0] + "=" + encoded
        }
        head.path = String(head.path[..<sentMark]) + "?" + after.joined(separator: "&")
        return true
    }

    /// Whether `sent` is the recipe's `expected` value, give or take the
    /// word in front of a token and the case of its letters.
    private static func isWritten(
        _ sent: String, as expected: String, template: Template, resolve: (String?) throws -> String
    ) -> Bool {
        if same(sent, expected) { return true }
        // `Bearer {secret}`, or `{secret}` alone: one value, with at most
        // a word and a space in front of it.
        var parts = template.parts
        guard let last = parts.popLast(), parts.count <= 1 else { return false }
        if case .literal = last { return false }
        if let first = parts.first {
            guard case .literal(let word) = first, word.hasSuffix(" "), isSchemeWord(word.dropLast()) else { return false }
        }
        guard let value = try? Template(parts: [last]).render(resolve) else { return false }
        if same(sent, value) { return true }
        guard let space = sent.firstIndex(of: " "), isSchemeWord(sent[..<space]) else { return false }
        let rest = sent[space...].drop(while: { $0 == " " })
        return same(String(rest), value)
    }

    /// The word in front of a token: `Bearer`, `token`, `Bot`.
    private static func isSchemeWord(_ text: Substring) -> Bool {
        !text.isEmpty && text.count <= 32 && text.unicodeScalars.allSatisfy { scalar in
            scalar.isASCII && (CharacterSet.alphanumerics.contains(scalar) || scalar == "-" || scalar == "_")
        }
    }

    /// Whether two texts are the same bytes, found out in a time that does
    /// not depend on where they first differ: one of the two is a secret,
    /// and the other may be a guess.
    private static func same(_ left: String, _ right: String) -> Bool {
        let a = Array(left.utf8)
        let b = Array(right.utf8)
        var difference = UInt8(a.count == b.count ? 0 : 1)
        for index in 0..<max(a.count, b.count) {
            difference |= (index < a.count ? a[index] : 0) ^ (index < b.count ? b[index] : 0)
        }
        return difference == 0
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

extension Daemon {
    /// Ends approvals by grant or session id, or all of them, and with
    /// them what commands that are still running were let do.
    func revokeApprovals(id: String?) -> Int {
        let records: Set<UUID>? = id.map { id in
            Set(state.activeGrants().filter { $0.id == id || $0.session == id }.map(\.recordID))
        }
        let count = state.revokeGrants(id: id)
        if records?.isEmpty != true { proxy?.revoke(records: records) }
        return count
    }

    /// Ends the approvals given for one record.
    func revokeApprovals(recordID: UUID) {
        state.revokeGrants(recordID: recordID)
        proxy?.revoke(records: [recordID])
    }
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
        // The rest may wait for a person, on a thread of its own. The
        // proxy cancels this task when the program gives up on its
        // request, and the wait ends with it.
        let service = self.service
        return await ClientLink.onOwnThread(named: "credvalet.proxy.decide") {
            service.evaluate(head, session: session)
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
