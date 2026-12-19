import Foundation
import CredValetCore
import CredValetSSH

/// Serves the vault's SSH keys over the ssh-agent protocol.
///
/// `ssh` and `git` do not need a private key. They need something signed
/// with it. This service signs for them, so a key in the vault is used
/// without ever leaving the daemon, and each use goes through the same
/// decision as any other use of a secret: the record's level, the
/// requester's approvals, a prompt when one is due.
final class SSHAgentService: @unchecked Sendable {
    let socketPath: String
    private let server: SSHAgentServer

    init(daemon: Daemon) throws {
        socketPath = daemon.paths.sshAgentSocket.path
        server = SSHAgentServer(socketPath: socketPath, backend: VaultKeys(daemon: daemon))
    }

    func start() throws {
        do {
            try server.start()
        } catch {
            throw CredValetError.unavailable("cannot serve SSH keys on \(socketPath): \(error)")
        }
    }

    func stop() {
        server.stop()
    }
}

/// The vault as an ssh-agent sees it.
private final class VaultKeys: SSHAgentBackend, @unchecked Sendable {
    private weak var daemon: Daemon?

    init(daemon: Daemon) {
        self.daemon = daemon
    }

    /// Every SSH key a client may know about. Public keys are not secret,
    /// so listing them needs no approval.
    func identities(for peer: SSHAgentPeer) async -> [SSHAgentIdentity] {
        guard let daemon else { return [] }
        return daemon.state.read { $0.records }.compactMap { record in
            guard record.level != .offLimits, let key = SSHKeys.publicKey(of: record) else { return nil }
            return SSHAgentIdentity(publicKeyBlob: key.blob, comment: "\(Brand.name):\(record.ref.path)")
        }
    }

    func sign(data: Data, publicKeyBlob: Data, flags: UInt32, peer: SSHAgentPeer) async throws -> Data {
        guard let daemon else { throw CredValetError.unavailable("the daemon has stopped") }
        // Deciding can mean waiting for a person. That must not hold up
        // one of the few threads async code shares.
        return try await withCheckedThrowingContinuation { continuation in
            let thread = Thread {
                continuation.resume(with: Result {
                    try Self.sign(data: data, publicKeyBlob: publicKeyBlob, flags: flags, peer: peer, daemon: daemon)
                })
            }
            thread.name = "credvalet.ssh.sign"
            thread.start()
        }
    }

    private static func sign(
        data: Data, publicKeyBlob: Data, flags: UInt32, peer: SSHAgentPeer, daemon: Daemon
    ) throws -> Data {
        let candidates = daemon.state.read { $0.records }.filter { $0.level != .offLimits }
        guard let record = candidates.first(where: { SSHKeys.publicKey(of: $0)?.blob == publicKeyBlob }) else {
            throw CredValetError.notFound("no SSH key in the vault matches the one asked for")
        }

        // Sign what is understood and nothing else. An agent that signs any
        // bytes it is given lends the key to purposes nobody can describe
        // to the person who is asked.
        guard let purpose = SSHSigningPurpose(data) else {
            throw CredValetError.denied(
                "\(Brand.name) signs SSH logins and file signatures (such as git commits) only")
        }

        let requester: Requester
        var details: [String] = []
        if let pid = peer.processIdentifier, let token = peer.auditToken {
            // The connection may be much older than this request. The
            // process that made it has to be the one running under its id
            // now, or an approval given to whatever runs there would be
            // used by whoever held on to the connection.
            let command = ProcessInspector.info(pid)?.arguments ?? []
            requester = ProcessInspector.requester(
                for: pid, token: token, startedByDaemon: { daemon.commands.requester(for: $0) })
            if requester.canHoldApprovals, !command.isEmpty {
                details.append(SSHKeys.askedBy(command))
            }
        } else {
            requester = Requester(label: "unknown", isAgent: true, processID: 0, rootProcessID: 0)
        }
        details.append("the key stays in the vault; only the signature is given out")

        // An approval that is remembered is remembered for this purpose
        // only. Saying "always" to signing commits says nothing about
        // logging in to servers with the same key.
        try daemon.authorize(
            [IntendedUse(
                record: record, use: .ssh, request: nil, purpose: purpose.coverage,
                rememberable: purpose.coverage != nil)],
            requester: requester, operation: "ssh",
            action: "\(purpose.description) with the SSH key \(record.ref)", details: details,
            target: purpose.description)

        // A person may have taken a while to answer.
        let current = try daemon.current(record)
        let stored = try daemon.state.read { try $0.revealValue(of: current, field: SSHKeys.privateField) }
        let key: SSHPrivateKey
        do {
            key = try SSHPrivateKey(openSSH: String(decoding: stored, as: UTF8.self))
        } catch {
            throw CredValetError.failed("the private key of \(current.ref) cannot be used: \(error)")
        }
        // The record's public key is a plain field that can be edited. The
        // signature must come from the key that was asked for.
        guard key.publicKeyBlob == publicKeyBlob else {
            throw CredValetError.failed("the public key stored with \(current.ref) is not the one of its private key")
        }
        do {
            return try key.signature(for: data, flags: flags)
        } catch {
            throw CredValetError.failed("signing with \(current.ref) failed: \(error)")
        }
    }
}

/// What a client of the agent wants a signature for, worked out from the
/// bytes it asks to have signed.
enum SSHSigningPurpose: Equatable {
    /// Logging in to a server as this user.
    case login(user: String)
    /// Signing a file, a git commit or a tag. `namespace` says which:
    /// git uses `git`, `ssh-keygen -Y sign` uses what it is told.
    case signature(namespace: String)

    /// Reads the purpose. Returns nil for anything that is neither.
    init?(_ data: Data) {
        var reader = WireReader(data)
        if data.starts(with: Array("SSHSIG".utf8)) {
            // PROTOCOL.sshsig: magic, namespace, reserved, hash algorithm,
            // hash of the message.
            reader.skip(6)
            guard let namespace = reader.string(), !namespace.isEmpty, reader.string() != nil,
                  let hash = reader.string(), hash == "sha256" || hash == "sha512",
                  reader.bytes() != nil, reader.isAtEnd else { return nil }
            self = .signature(namespace: namespace)
            return
        }
        // RFC 4252, section 7: session identifier, SSH_MSG_USERAUTH_REQUEST,
        // user, service, method, TRUE, algorithm, key. OpenSSH's
        // host-bound variant adds the server's host key at the end.
        guard reader.bytes() != nil, reader.byte() == 50, let user = reader.string(),
              reader.string() == "ssh-connection", let method = reader.string(),
              method == "publickey" || method == "publickey-hostbound-v00@openssh.com",
              reader.byte() == 1, reader.string() != nil, reader.bytes() != nil else { return nil }
        if method != "publickey" {
            guard reader.bytes() != nil else { return nil }
        }
        guard reader.isAtEnd else { return nil }
        self = .login(user: user)
    }

    /// What a remembered approval for this purpose covers, in words that
    /// complete "allow for 4 hours for ...". Nil if the purpose carries a
    /// name too unusual to show a person as the limit of what they agree
    /// to; such a request is asked about every time.
    var coverage: String? {
        func isPlain(_ name: String) -> Bool {
            !name.isEmpty && name.utf8.count <= 64 && name.utf8.allSatisfy { byte in
                (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a)
                    || byte == UInt8(ascii: ".") || byte == UInt8(ascii: "_") || byte == UInt8(ascii: "-")
                    || byte == UInt8(ascii: "@")
            }
        }
        switch self {
        case .login(let user): return isPlain(user) ? "SSH logins as '\(user)'" : nil
        case .signature("git"): return "signing git commits and tags"
        case .signature("file"): return "signing files"
        case .signature(let namespace): return isPlain(namespace) ? "signatures for '\(namespace)'" : nil
        }
    }

    /// Completes "`<requester>` wants to ...".
    var description: String {
        switch self {
        case .login(let user): return "log in over SSH as '\(user)'"
        case .signature("git"): return "sign a git commit or tag"
        case .signature("file"): return "sign a file"
        case .signature(let namespace): return "sign data for '\(namespace)'"
        }
    }
}

/// Reads the length-prefixed fields of an SSH message.
private struct WireReader {
    private let data: [UInt8]
    private var offset = 0

    init(_ data: Data) {
        self.data = [UInt8](data)
    }

    var isAtEnd: Bool { offset == data.count }

    mutating func skip(_ count: Int) {
        offset = min(offset + count, data.count)
    }

    mutating func byte() -> UInt8? {
        guard offset < data.count else { return nil }
        defer { offset += 1 }
        return data[offset]
    }

    mutating func bytes() -> [UInt8]? {
        guard data.count - offset >= 4 else { return nil }
        let length = data[offset..<offset + 4].reduce(0) { $0 << 8 | Int($1) }
        guard length <= data.count - offset - 4 else { return nil }
        defer { offset += 4 + length }
        return Array(data[offset + 4..<offset + 4 + length])
    }

    mutating func string() -> String? {
        guard let bytes = bytes() else { return nil }
        return String(bytes: bytes, encoding: .utf8)
    }
}

/// SSH keys as records hold them.
enum SSHKeys {
    /// The secret field with the private key, in OpenSSH's format.
    static let privateField = "privateKey"
    /// The plain field with the public key, as one `authorized_keys` line.
    static let publicField = "publicKey"
    static let fingerprintField = "fingerprint"

    /// The public key of an SSH key record, if it has a usable one.
    static func publicKey(of record: Record) -> SSHPublicKey? {
        guard record.kind == .sshKey, record.field(privateField)?.isSecret == true,
              let line = record.field(publicField)?.plainValue else { return nil }
        return try? SSHPublicKey(authorizedKey: line)
    }

    /// A new Ed25519 private key, in OpenSSH's format.
    static func generate(comment: String) -> Data {
        Data(SSHPrivateKey.generateEd25519(comment: comment).openSSHRepresentation.utf8)
    }

    /// Makes `record` an SSH key record for the private key in `value`:
    /// checks that the agent can use the key and writes its public half
    /// into the record, so the two cannot disagree.
    /// How much of the asking program's command line a prompt shows.
    static let maximumCommandShown = 300

    /// The line of a prompt that says which program asks for a signature.
    ///
    /// It says who is asking. What a yes allows is in the lines around
    /// it, and those are never shortened. So a command line too long for
    /// a prompt is no reason to refuse the signature: `ssh host` followed
    /// by a long script is an ordinary thing to run. It is shortened
    /// here, and the line says by how much.
    static func askedBy(_ command: [String]) -> String {
        let line = command.joined(separator: " ").unicodeScalars
        guard line.count > maximumCommandShown else { return "asked by: \(String(line))" }
        let shown = String(String.UnicodeScalarView(line.prefix(maximumCommandShown)))
        return "asked by: \(shown) … (\(line.count - maximumCommandShown) more characters not shown)"
    }

    static func adopt(_ value: Data, into record: inout Record) throws {
        let key: SSHPrivateKey
        do {
            key = try SSHPrivateKey(openSSH: String(decoding: value, as: UTF8.self))
        } catch SSHKeyError.passphraseProtected {
            throw CredValetError.invalid(
                "this private key has a passphrase. The vault encrypts the key itself, so remove the "
                + "passphrase from a copy first (ssh-keygen -p -f <copy>) and add that")
        } catch {
            throw CredValetError.invalid("this is not a private key the SSH agent can use: \(error)")
        }
        record.kind = .sshKey
        record.setField(Field(name: publicField, value: .plain(key.authorizedKey)))
        record.setField(Field(name: fingerprintField, value: .plain(key.fingerprint)))
    }
}
