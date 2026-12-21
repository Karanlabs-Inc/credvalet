import Foundation
import CredValetCore

/// Makes HTTP requests with a record's credential, so the client that asked
/// never holds it.
///
/// The client describes a request. The broker checks that the URL's host is
/// one the record's secret may go to, applies the record's rules and level,
/// attaches the credential the way the record's recipe says, and sends the
/// request itself. Redirects are not followed: the next hop might be a host
/// the secret must not reach. Any echo of the secret in the response is
/// removed before the client sees it.
///
/// A plain-http host is on this machine, and is whichever program holds
/// the port. For such a request the broker first finds out which program
/// that is, so the person can be told, and sends only over a connection
/// that this program has taken (`LocalListener`, `LoopbackHTTP`).
struct HTTPBroker {
    let daemon: Daemon

    /// The largest response body returned to a client.
    static let maximumBodySize = 32 * 1024 * 1024
    static let defaultTimeout: TimeInterval = 60
    static let maximumTimeout: TimeInterval = 600

    struct ParsedURL {
        var components: URLComponents
        var shape: RequestShape
    }

    /// Parses and vets a client-supplied URL.
    static func parse(url text: String, method rawMethod: String) throws -> ParsedURL {
        let method = rawMethod.uppercased()
        guard !method.isEmpty, method.count <= 16, method.allSatisfy({ $0.isASCII && $0.isLetter }) else {
            throw CredValetError.invalid("'\(rawMethod)' is not an HTTP method")
        }
        guard !text.contains(where: { $0.isNewline || $0 == "\0" }),
              var components = URLComponents(string: text.trimmingCharacters(in: .whitespaces)) else {
            throw CredValetError.invalid("not a valid URL")
        }
        guard let scheme = components.scheme?.lowercased(), scheme == "https" || scheme == "http" else {
            throw CredValetError.invalid("the URL must start with https://")
        }
        // The host as it goes on the wire: an international name in its
        // ASCII form, and nothing percent-encoded, so the name the rules
        // see is the name the request is sent to.
        guard let host = components.encodedHost?.lowercased(), !host.isEmpty else {
            throw CredValetError.invalid("the URL has no host")
        }
        guard Self.isPlainHost(host) else {
            throw CredValetError.invalid("the URL's host must be a plain host name or IP address")
        }
        guard text.utf8.count <= Self.maximumURLLength else {
            throw CredValetError.invalid("the URL is too long")
        }
        // `https://api.example.com@evil.example/` reads as the first host
        // and goes to the second. Refuse anything with credentials in it.
        guard components.user == nil, components.password == nil else {
            throw CredValetError.invalid("a URL with a user name or password in it is not accepted")
        }
        components.scheme = scheme
        components.fragment = nil
        if components.percentEncodedPath.isEmpty { components.percentEncodedPath = "/" }

        var path = components.percentEncodedPath
        if let query = components.percentEncodedQuery { path += "?" + query }
        let shape = RequestShape(scheme: scheme, host: host, port: components.port, method: method, path: path)
        return ParsedURL(components: components, shape: shape)
    }

    static let maximumURLLength = 8 * 1024

    /// Letters, digits, dots and hyphens, or an IPv6 address in brackets.
    static func isPlainHost(_ host: String) -> Bool {
        var bytes = Array(host.utf8)
        var allowed = Array("abcdefghijklmnopqrstuvwxyz0123456789.-_".utf8)
        if bytes.first == UInt8(ascii: "["), bytes.last == UInt8(ascii: "]") {
            bytes = Array(bytes.dropFirst().dropLast())
            allowed = Array("abcdef0123456789:.".utf8)
        }
        return !bytes.isEmpty && bytes.allSatisfy(allowed.contains)
    }

    /// The one record set up for this destination.
    func recordCovering(_ shape: RequestShape) throws -> Record {
        let candidates = daemon.state.read { $0.records }.filter {
            $0.level != .offLimits && $0.supportsBrokeredHTTP
                && $0.allowsHost(scheme: shape.scheme, host: shape.host, port: shape.port)
        }
        switch candidates.count {
        case 1:
            return candidates[0]
        case 0:
            throw CredValetError.notFound(
                "no record is set up for \(shape.host). Name a record, or add one with its host and auth recipe.")
        default:
            let names = candidates.map(\.ref.path).joined(separator: ", ")
            throw CredValetError.invalid("several records cover \(shape.host): \(names). Name the one to use.")
        }
    }

    func perform(_ call: HTTPCall, requester: Requester) throws -> HTTPCall.Reply {
        let parsed = try Self.parse(url: call.url, method: call.method)
        let record = try call.ref.map { try daemon.visibleRecord($0) } ?? recordCovering(parsed.shape)
        guard record.kind.isSentInRequests else {
            // Telling the requester to add hosts would be advice that the
            // vault refuses to take.
            let instead = record.kind == .sshKey || record.kind == .server ? ". Use it with `\(Brand.cli) ssh`" : ""
            throw CredValetError.invalid(
                "\(record.ref) is a record of kind '\(record.kind.displayName)', which is never sent in a request\(instead)")
        }
        guard record.supportsBrokeredHTTP, let recipe = record.auth else {
            throw CredValetError.invalid(
                "\(record.ref) cannot be used for HTTP requests: it needs hosts and an auth recipe "
                + "(`\(Brand.cli) edit \(record.ref) --host … --auth …`)")
        }
        if let body = call.body, body.count > Self.maximumBodySize {
            throw CredValetError.invalid("the request body is too large")
        }

        func note(_ outcome: AuditEntry.Outcome, _ reason: String) {
            daemon.state.record(AuditEntry(
                requester: requester.summary, processID: requester.processID, operation: "http",
                records: [record.ref.path], target: parsed.shape.summary, outcome: outcome, detail: reason),
                about: [record])
        }

        // A plain-http host is on this machine, and is whichever program
        // holds the port. Who that is comes before anyone is asked: the
        // person is told, and a request that would go to nobody, or to
        // one of two programs, is not put to them at all. A host the
        // record does not list is refused below, as it always was, and
        // is not looked at.
        var local: LocalDestination?
        if record.allowsHost(scheme: parsed.shape.scheme, host: parsed.shape.host, port: parsed.shape.port) {
            do {
                local = try LocalListener.look(at: parsed.shape, requester: requester, commands: daemon.commands)
            } catch let error as CredValetError {
                note(error.code == .denied ? .denied : .failed, error.message)
                throw error
            }
        }

        try daemon.authorize(
            [IntendedUse(record: record, use: .http, request: parsed.shape, local: local)],
            requester: requester, operation: "http", action: "send \(parsed.shape.summary)",
            target: parsed.shape.summary)

        // A person may have taken a while to answer.
        let current = try daemon.current(record)
        let prepared = try prepare(call, parsed: parsed, record: current, recipe: recipe)
        let timeout = min(max(call.timeout ?? Self.defaultTimeout, 1), Self.maximumTimeout)
        // The port may have changed hands while the person read the
        // prompt. The connection is made to the address that was looked
        // at, and the request is written only once the program that was
        // named has taken it.
        var connection: Int32?
        if let local {
            do {
                connection = try LocalListener.connect(to: local, timeout: min(timeout, LocalListener.connectTimeout))
            } catch let error as CredValetError {
                note(error.code == .denied ? .denied : .failed, error.message)
                throw error
            }
        }
        defer { if let connection { close(connection) } }
        let outcome: Collector.Outcome
        do {
            if let connection {
                outcome = try LoopbackHTTP.exchange(
                    prepared.request, host: Self.hostHeader(parsed.shape), over: connection, timeout: timeout,
                    limit: Self.maximumBodySize)
            } else {
                outcome = try Self.send(prepared.request, timeout: timeout)
            }
        } catch {
            // Describe the failure without the request: its URL may hold
            // the secret as a query parameter or a path prefix.
            let text = (error as? CredValetError)?.message ?? (error as NSError).localizedDescription
            let reason = prepared.redactor.redacting(text)
            note(.failed, reason)
            throw CredValetError.failed("the request failed: \(reason)")
        }

        // The bytes that are searched must be the readable ones. What is
        // still packed when it gets here would carry an echo of the
        // credential past the search.
        guard outcome.body.isEmpty || !Self.isStillEncoded(outcome) else {
            let reason = "the response is encoded in a way \(Brand.name) cannot check for the credential, so it is not passed on"
            daemon.state.record(AuditEntry(
                requester: requester.summary, processID: requester.processID, operation: "http",
                records: [record.ref.path], target: parsed.shape.summary, outcome: .failed, detail: reason),
                about: [record])
            throw CredValetError.failed(reason)
        }

        // Nor is a part of a body passed on. No part was asked for: a
        // client may not send `Range`. A service that sends one anyway
        // could hand the credential back in two halves.
        guard outcome.status != 206, !outcome.headers.contains(where: { $0.0.lowercased() == "content-range" }) else {
            let reason = "the response is a part of a body, which \(Brand.name) cannot check for the credential, so it is not passed on"
            daemon.state.record(AuditEntry(
                requester: requester.summary, processID: requester.processID, operation: "http",
                records: [record.ref.path], target: parsed.shape.summary, outcome: .failed, detail: reason),
                about: [record])
            throw CredValetError.failed(reason)
        }

        // How many places of the answer held the credential. Taking it
        // out is not all there is to do about a service that sends it
        // back: see MaskedAnswers.
        var masked = 0
        var headers: [HeaderField] = []
        for (name, value) in outcome.headers {
            let lower = name.lowercased()
            // The body has been decoded by now, by URLSession or by
            // `LoopbackHTTP`, so these two no longer describe it.
            if lower == "content-encoding" || lower == "content-length" { continue }
            // A name can hold the credential as well as a value can. A
            // name with a marker in it would be no header a client knows,
            // so the header is left out, as the proxy leaves it out, and
            // counts as a place the credential was in.
            guard !prepared.holdsSecret(headerName: name) else {
                masked += 1
                continue
            }
            headers.append(HeaderField(name: name, value: prepared.redactor.redacting(value, replaced: &masked)))
        }
        var body = prepared.redactor.redacting(outcome.body, replaced: &masked)
        if masked > 0 {
            daemon.answerHeldSecret(
                of: current, requester: requester, operation: "http", target: parsed.shape.summary,
                host: Daemon.hostLabel(scheme: parsed.shape.scheme, host: parsed.shape.host, port: parsed.shape.port),
                underCommand: false)
        }
        if outcome.truncated {
            body = Data(body.dropLast(Self.cutOffTail(longestForm: prepared.longestForm)))
        }
        headers.append(HeaderField(name: "Content-Length", value: String(body.count)))
        return HTTPCall.Reply(
            status: outcome.status, headers: headers.sorted { $0.name.lowercased() < $1.name.lowercased() },
            body: body, truncated: outcome.truncated, ref: record.ref)
    }

    // MARK: Building the request

    struct Prepared {
        var request: URLRequest
        var redactor: Redactor
        /// The length of the longest form any of the secrets is searched
        /// for in.
        var longestForm = 0
        /// The forms the secrets are searched for in, in lower case: what
        /// the name of a response header is compared with.
        var nameForms: [Data] = []

        /// Whether the name of a response header holds one of the secrets.
        ///
        /// Case is not looked at. The name of a header has none, and
        /// HTTP/2 writes every name in lower case, so that is how a
        /// credential a service puts into one arrives here.
        func holdsSecret(headerName name: String) -> Bool {
            let bytes = Self.lowercased(Data(name.utf8))
            return nameForms.contains { bytes.range(of: $0) != nil }
        }

        /// `data` with its ASCII letters in lower case.
        static func lowercased(_ data: Data) -> Data {
            Data(data.map { (0x41...0x5a).contains($0) ? $0 + 0x20 : $0 })
        }
    }

    /// How much is taken off the end of a body that was cut at the size
    /// limit.
    ///
    /// Where a body is cut, a secret may have been cut with it, and half a
    /// secret is not recognised by the search. So the end is dropped: far
    /// enough back that no beginning of a secret can be left, by an amount
    /// that is the same whatever the bytes are (or the length of what was
    /// passed on would say whether a guess placed at the cut began like
    /// the secret). A match that was replaced takes up to four times the
    /// room in the result, hence the factor.
    static func cutOffTail(longestForm: Int) -> Int {
        let reach = 4 * longestForm + Redactor.marker.count
        return (reach / 256 + 1) * 256
    }

    /// Headers a client may not set.
    static var forbiddenHeaders: Set<String> { AuthRecipe.forbiddenHeaders }

    /// Headers that choose the form a response arrives in: compressed, in
    /// another character set, or in pieces. A client may not set them,
    /// because an echo of the credential has to reach the redactor whole
    /// and readable.
    static let representationHeaders: Set<String> = [
        "accept-encoding", "accept-charset", "range", "if-range", "request-range",
    ]

    /// The one content coding that is asked for.
    static let acceptedCoding = "gzip"

    /// Whether a response body is, or may be, still in a content coding.
    ///
    /// URLSession undoes gzip and leaves the header in place, and so does
    /// `LoopbackHTTP`, so the header alone does not say. This does not
    /// take its word for it: a body that is said to be gzip counts as
    /// decoded only if it no longer starts the way gzip data does. Any
    /// other coding was not asked for and cannot be told apart from its
    /// decoded form, so it always counts as encoded.
    static func isStillEncoded(_ outcome: Collector.Outcome) -> Bool {
        let codings = outcome.headers.filter { $0.0.lowercased() == "content-encoding" }
            .flatMap { $0.1.lowercased().split(separator: ",") }
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && $0 != "identity" }
        switch codings {
        case []:
            return false
        case ["gzip"], ["x-gzip"]:
            return outcome.body.starts(with: [0x1f, 0x8b])
        default:
            return true
        }
    }

    func prepare(_ call: HTTPCall, parsed: ParsedURL, record: Record, recipe: AuthRecipe) throws -> Prepared {
        // Values that must not come back to the client: every secret field
        // the recipe used, and the encoded forms we built from them.
        var sensitive: [Data] = []
        var secrets: [String] = []
        let resolve: (String?) throws -> String = { name in
            let field = try record.resolveField(name)
            let value = try self.daemon.state.read { try $0.revealValue(of: record, field: field.name) }
            guard let whole = String(data: value, encoding: .utf8) else {
                throw CredValetError.invalid("field '\(field.name)' of \(record.ref) is not text")
            }
            let text = whole.withoutTrailingLineEnds
            guard !text.contains(where: { $0.isNewline || $0 == "\0" }) else {
                throw CredValetError.invalid("field '\(field.name)' of \(record.ref) contains a line break and cannot be sent in a request")
            }
            if field.isSecret {
                // What cannot be told from ordinary text cannot be taken
                // out of the answer of a service that repeats it.
                guard !Redactor.forms(of: Data(text.utf8)).isEmpty else {
                    throw CredValetError.invalid(
                        "field '\(field.name)' of \(record.ref) is shorter than \(Redactor.minimumSecretLength) characters, "
                        + "too short to be recognised and removed if the service repeats it in its answer, so it is not sent")
                }
                sensitive.append(Data(text.utf8))
                secrets.append(text)
            }
            return text
        }

        var components = parsed.components
        if let prefix = recipe.pathPrefix {
            let rendered = try Template(prefix).render(resolve)
            guard let encoded = rendered.addingPercentEncoding(withAllowedCharacters: Self.pathAllowed) else {
                throw CredValetError.invalid("the path prefix cannot be encoded")
            }
            components.percentEncodedPath = encoded + components.percentEncodedPath
        }
        if !recipe.query.isEmpty {
            var items = components.percentEncodedQueryItems ?? []
            for (name, template) in recipe.query.sorted(by: { $0.key < $1.key }) {
                let rendered = try Template(template).render(resolve)
                guard let encodedName = name.addingPercentEncoding(withAllowedCharacters: Self.queryAllowed),
                      let encodedValue = rendered.addingPercentEncoding(withAllowedCharacters: Self.queryAllowed) else {
                    throw CredValetError.invalid("the query parameter '\(name)' cannot be encoded")
                }
                // The recipe's parameter replaces any the client sent.
                items.removeAll { $0.name == encodedName || $0.name.removingPercentEncoding == name }
                items.append(URLQueryItem(name: encodedName, value: encodedValue))
            }
            components.percentEncodedQueryItems = items
        }
        guard let url = components.url else { throw CredValetError.invalid("not a valid URL") }

        var request = URLRequest(url: url)
        request.httpMethod = parsed.shape.method
        request.httpBody = call.body
        request.setValue("\(Brand.name)/\(Brand.version)", forHTTPHeaderField: "User-Agent")
        // Only a coding that is undone before the response is searched.
        request.setValue(Self.acceptedCoding, forHTTPHeaderField: "Accept-Encoding")

        let reserved = recipe.reservedHeaderNames
        for header in call.headers {
            let lower = header.name.lowercased()
            guard AuthRecipe.isToken(header.name) else {
                throw CredValetError.invalid("'\(header.name)' is not a valid header name")
            }
            guard !header.value.contains(where: { $0.isNewline || $0 == "\0" }) else {
                throw CredValetError.invalid("the value of header '\(header.name)' contains a line break")
            }
            guard !Self.forbiddenHeaders.contains(lower) else {
                throw CredValetError.invalid("the '\(header.name)' header cannot be set")
            }
            guard !reserved.contains(lower) else {
                throw CredValetError.invalid(
                    "the '\(header.name)' header carries the credential of \(record.ref) and is set by \(Brand.name)")
            }
            guard !Self.representationHeaders.contains(lower) else {
                throw CredValetError.invalid(
                    "the '\(header.name)' header cannot be set: the response has to arrive whole and readable, "
                    + "so that the credential can be removed from it")
            }
            request.addValue(header.value, forHTTPHeaderField: header.name)
        }
        for (name, template) in recipe.headers.sorted(by: { $0.key < $1.key }) {
            request.setValue(try Template(template).render(resolve), forHTTPHeaderField: name)
        }
        if let basic = recipe.basic {
            let user = try Template(basic.username).render(resolve)
            let password = try Template(basic.password).render(resolve)
            let encoded = Data("\(user):\(password)".utf8).base64EncodedString()
            sensitive.append(Data(encoded.utf8))
            request.setValue("Basic \(encoded)", forHTTPHeaderField: "Authorization")
        }
        // A secret in the URL stands there in the form this code gave it,
        // and a server that repeats the URL hands that form back. The one
        // in a path is not a form the redactor knows by itself.
        for secret in secrets {
            for allowed in [Self.pathAllowed, Self.queryAllowed] {
                sensitive += Redactor.escapedForms(of: secret, allowing: allowed)
            }
        }
        let forms = sensitive.flatMap { Redactor.forms(of: $0) }
        let longest = forms.map(\.count).max() ?? 0
        return Prepared(
            request: request, redactor: Redactor(secrets: sensitive), longestForm: longest,
            nameForms: forms.map(Prepared.lowercased))
    }

    private static let pathAllowed: CharacterSet = {
        var set = CharacterSet.urlPathAllowed
        set.remove(charactersIn: "?#%")
        return set
    }()

    private static let queryAllowed: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~")
        return set
    }()

    // MARK: Sending

    /// The `Host` header of a request: the name the client wrote, with
    /// the port when it is not the scheme's own.
    static func hostHeader(_ shape: RequestShape) -> String {
        guard let port = shape.port, port != HostPattern.defaultPort(for: shape.scheme) else { return shape.host }
        return "\(shape.host):\(port)"
    }

    /// Sends a request and waits for the whole response.
    static func send(_ request: URLRequest, timeout: TimeInterval) throws -> Collector.Outcome {
        let configuration = URLSessionConfiguration.ephemeral
        // Nothing from one request may influence or leak into another: no
        // cookies, no cache, no stored credentials.
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.httpCookieAcceptPolicy = .never
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        configuration.waitsForConnectivity = false

        let collector = Collector(limit: maximumBodySize)
        let session = URLSession(configuration: configuration, delegate: collector, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        session.dataTask(with: request).resume()
        return try collector.wait(timeout: timeout + 5)
    }

    /// Gathers a response, refusing redirects and capping the body.
    final class Collector: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        struct Outcome {
            var status: Int
            var headers: [(String, String)]
            var body: Data
            var truncated: Bool
        }

        private let limit: Int
        private let lock = NSLock()
        private let done = DispatchSemaphore(value: 0)
        private var response: HTTPURLResponse?
        private var body = Data()
        private var truncated = false
        private var failure: Error?

        init(limit: Int) {
            self.limit = limit
        }

        func wait(timeout: TimeInterval) throws -> Outcome {
            guard done.wait(timeout: .now() + timeout) == .success else {
                throw CredValetError.failed("timed out")
            }
            lock.lock()
            defer { lock.unlock() }
            guard let response else {
                throw failure ?? CredValetError.failed("no response")
            }
            var headers: [(String, String)] = []
            for (name, value) in response.allHeaderFields {
                if let name = name as? String, let value = value as? String { headers.append((name, value)) }
            }
            return Outcome(status: response.statusCode, headers: headers, body: body, truncated: truncated)
        }

        func urlSession(
            _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
        ) {
            // Hand the redirect to the client as it is. Following it could
            // carry the credential to a host the record does not name.
            completionHandler(nil)
        }

        func urlSession(
            _ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
            completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
        ) {
            lock.lock()
            self.response = response as? HTTPURLResponse
            lock.unlock()
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
            lock.lock()
            let room = limit - body.count
            if data.count > room {
                body.append(data.prefix(max(room, 0)))
                truncated = true
            } else {
                body.append(data)
            }
            let stop = truncated
            lock.unlock()
            if stop { dataTask.cancel() }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            lock.lock()
            if !truncated { failure = error }
            lock.unlock()
            done.signal()
        }
    }
}
