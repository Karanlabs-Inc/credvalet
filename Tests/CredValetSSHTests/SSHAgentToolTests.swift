import XCTest

@testable import CredValetSSH

/// The agent server as the OpenSSH tools see it: `ssh-add` and
/// `ssh-keygen` talk to it through `SSH_AUTH_SOCK`, with keys of every
/// supported type.
///
/// The tools run with an environment made for the test. They never see
/// the developer's agent, home directory or `~/.ssh`.
final class SSHAgentToolTests: XCTestCase {
    nonisolated(unsafe) private static var generated: GeneratedKeys?
    nonisolated(unsafe) private static var generationError: Error?

    override class func setUp() {
        super.setUp()
        guard FileManager.default.isExecutableFile(atPath: SSHTools.keygen) else {
            return
        }
        do {
            generated = try GeneratedKeys([.ed25519, .ecdsa256, .ecdsa384, .ecdsa521, .rsa3072])
        } catch {
            generationError = error
        }
    }

    override class func tearDown() {
        generated?.remove()
        generated = nil
        super.tearDown()
    }

    private var directory: TemporaryDirectory!
    private var socketPath: String!
    private var backend: TestBackend!
    private var server: SSHAgentServer!
    private var entries: [GeneratedKeys.Entry] = []
    private var keys: [SSHPrivateKey] = []

    override func setUpWithError() throws {
        try SSHTools.require()
        if let error = Self.generationError {
            throw error
        }
        entries = try XCTUnwrap(Self.generated).entries
        keys = try entries.map { try $0.parsed() }
        directory = try TemporaryDirectory()
        socketPath = directory.file("agent.sock")
        backend = TestBackend(keys: keys)
        server = SSHAgentServer(socketPath: socketPath, backend: backend)
        try server.start()
    }

    override func tearDown() {
        server?.stop()
        server = nil
        backend = nil
        entries = []
        keys = []
        directory?.remove()
        directory = nil
    }

    private func sshAdd(_ arguments: [String], socket: String? = nil) throws -> SSHTools.Output {
        try SSHTools.run(SSHTools.add, arguments, in: directory, agentSocket: socket ?? socketPath)
    }

    /// Runs `ssh-keygen -Y sign` on a file holding `message`, with nothing
    /// but the public key on disk, and returns the path of the message.
    ///
    /// Only the public key, because `ssh-keygen` quietly signs with a
    /// private key file of the same name when the agent does not have the
    /// key, and that would prove nothing about the agent.
    private func signThroughAgent(
        _ key: SSHPrivateKey, name: String, message: Data
    ) throws -> (output: SSHTools.Output, messagePath: String) {
        let publicKeyPath = try directory.write(Data((key.authorizedKey + "\n").utf8), to: "\(name).pub")
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.file(name)))
        let messagePath = try directory.write(message, to: "\(name).txt")
        let output = try SSHTools.run(
            SSHTools.keygen, ["-Y", "sign", "-f", publicKeyPath, "-n", "test", messagePath],
            in: directory, agentSocket: socketPath)
        return (output, messagePath)
    }

    private func check(signatureOf messagePath: String, against checkedPath: String) throws -> SSHTools.Output {
        try SSHTools.run(
            SSHTools.keygen, ["-Y", "check-novalidate", "-n", "test", "-s", messagePath + ".sig"],
            in: directory, inputFile: checkedPath)
    }

    // MARK: Listing

    func testSSHAddListsTheKeys() throws {
        let listed = try sshAdd(["-L"])
        XCTAssertTrue(listed.succeeded, listed.standardError)
        XCTAssertEqual(
            listed.standardOutput.split(separator: "\n").map(String.init), keys.map(\.authorizedKey))
        // The backend was told which process asked.
        XCTAssertEqual(backend.identityPeers.last?.processIdentifier, listed.processIdentifier)

        let fingerprints = try sshAdd(["-l", "-E", "sha256"])
        XCTAssertTrue(fingerprints.succeeded, fingerprints.standardError)
        let printed = fingerprints.standardOutput.split(separator: "\n").map { line -> String in
            let fields = line.split(separator: " ")
            return fields.count > 1 ? String(fields[1]) : ""
        }
        XCTAssertEqual(printed, keys.map(\.fingerprint))
    }

    func testSSHAddSeesAnAgentWithoutKeys() throws {
        let path = directory.file("empty.sock")
        let empty = SSHAgentServer(socketPath: path, backend: TestBackend())
        try empty.start()
        defer { empty.stop() }

        let listed = try sshAdd(["-L"], socket: path)
        // ssh-add exits with 1 for an agent that answers and has no keys,
        // and with 2 when it cannot talk to the agent.
        XCTAssertEqual(listed.status, 1, listed.standardError)
        XCTAssertTrue((listed.standardOutput + listed.standardError).contains("no identities"))
    }

    /// `ssh-add -L` prints comments as they are, and its output is what
    /// `ssh-copy-id` installs on servers. A label must not be able to add a
    /// line, and with it a key, to that output.
    func testCommentCannotAddALineToTheList() throws {
        let other = SSHPrivateKey.generateEd25519(comment: "")
        let smuggled = SSHPrivateKey.generateEd25519(comment: "smuggled")
        backend.setExtraIdentities([
            SSHAgentIdentity(
                publicKeyBlob: other.publicKeyBlob,
                comment: "label\n\(smuggled.authorizedKey)\r\nand more")
        ])
        let listed = try sshAdd(["-L"])
        XCTAssertTrue(listed.succeeded, listed.standardError)
        let lines = listed.standardOutput.split(separator: "\n").map(String.init)
        XCTAssertEqual(lines.count, keys.count + 1)
        XCTAssertEqual(Array(lines.dropLast()), keys.map(\.authorizedKey))
        XCTAssertEqual(
            lines.last, "\(other.authorizedKey) label \(smuggled.authorizedKey)  and more")
        XCTAssertFalse(lines.contains { $0.hasPrefix(smuggled.authorizedKey) })
    }

    // MARK: Signing

    func testSSHKeygenSignsThroughTheAgent() throws {
        for (entry, key) in zip(entries, keys) {
            let message = Data("message signed with \(entry.name)\n".utf8)
            let requestsBefore = backend.signRequests.count
            let (signed, messagePath) = try signThroughAgent(key, name: entry.name, message: message)
            XCTAssertTrue(signed.succeeded, "\(entry.name): \(signed.standardError)")

            // The signature was made here and not by a key file somewhere.
            let requests = backend.signRequests
            XCTAssertEqual(requests.count, requestsBefore + 1, entry.name)
            let request = try XCTUnwrap(requests.last)
            XCTAssertEqual(request.publicKeyBlob, key.publicKeyBlob, entry.name)
            XCTAssertEqual(request.data, SSHSIG.signedData(namespace: "test", message: message), entry.name)
            XCTAssertEqual(request.peer.processIdentifier, signed.processIdentifier, entry.name)
            if entry.algorithm == "ssh-rsa" {
                XCTAssertEqual(request.flags, SSHAgentSignatureFlags.rsaSHA512, "ssh-keygen asks for rsa-sha2-512")
            }

            let checked = try check(signatureOf: messagePath, against: messagePath)
            XCTAssertTrue(checked.succeeded, "\(entry.name): \(checked.standardError)")
            XCTAssertTrue(checked.standardOutput.contains(key.fingerprint), entry.name)

            // The signature is for this message and no other.
            let otherPath = try directory.write(Data("another message\n".utf8), to: "\(entry.name).other")
            XCTAssertFalse(try check(signatureOf: messagePath, against: otherPath).succeeded, entry.name)
        }
    }

    func testSSHAddTestsEveryKey() throws {
        // `ssh-add -T` has the agent sign something with each key and
        // verifies the result against the public key file.
        for (entry, key) in zip(entries, keys) {
            let publicKeyPath = try directory.write(
                Data((key.authorizedKey + "\n").utf8), to: "tested-\(entry.name).pub")
            let requestsBefore = backend.signRequests.count
            let tested = try sshAdd(["-T", publicKeyPath])
            XCTAssertTrue(tested.succeeded, "\(entry.name): \(tested.standardError)")
            XCTAssertGreaterThan(backend.signRequests.count, requestsBefore, entry.name)
        }
    }

    // MARK: Refusals

    func testRefusalReachesTheToolAndTheServerStaysUp() throws {
        backend.setRefusing(true)
        let message = Data("not to be signed\n".utf8)
        for (entry, key) in zip(entries, keys) {
            let (refused, messagePath) = try signThroughAgent(key, name: entry.name, message: message)
            XCTAssertFalse(refused.succeeded, entry.name)
            XCTAssertFalse(FileManager.default.fileExists(atPath: messagePath + ".sig"), entry.name)
        }
        XCTAssertEqual(backend.signRequests.count, keys.count, "the backend was asked each time")

        // Still serving: the list is there, and signing works once allowed.
        let listed = try sshAdd(["-L"])
        XCTAssertTrue(listed.succeeded, listed.standardError)
        XCTAssertEqual(listed.standardOutput.split(separator: "\n").count, keys.count)

        backend.setRefusing(false)
        let (signed, messagePath) = try signThroughAgent(keys[0], name: "allowed", message: message)
        XCTAssertTrue(signed.succeeded, signed.standardError)
        XCTAssertTrue(try check(signatureOf: messagePath, against: messagePath).succeeded)
    }

    func testKeysCannotBeAddedOrRemovedThroughTheSocket() throws {
        // A key the agent does not have, in a file ssh-add can read.
        let path = directory.file("new-key")
        let made = try SSHTools.run(
            SSHTools.keygen, ["-q", "-t", "ed25519", "-N", "", "-C", "new key", "-f", path], in: directory)
        XCTAssertTrue(made.succeeded, made.standardError)

        XCTAssertFalse(try sshAdd([path]).succeeded, "add")
        XCTAssertFalse(try sshAdd(["-d", entries[0].publicKeyPath]).succeeded, "remove one")
        XCTAssertFalse(try sshAdd(["-D"]).succeeded, "remove all")

        let listed = try sshAdd(["-L"])
        XCTAssertTrue(listed.succeeded, listed.standardError)
        XCTAssertEqual(
            listed.standardOutput.split(separator: "\n").map(String.init), keys.map(\.authorizedKey))
        XCTAssertTrue(backend.signRequests.isEmpty)
    }

    // MARK: Several tools at once

    func testSeveralToolsAtOnce() throws {
        let directory: TemporaryDirectory = directory
        let socketPath: String = socketPath
        let expected = keys.map(\.authorizedKey)
        let results = Results()
        DispatchQueue.concurrentPerform(iterations: 12) { _ in
            do {
                let listed = try SSHTools.run(SSHTools.add, ["-L"], in: directory, agentSocket: socketPath)
                results.add(
                    listed.succeeded
                        && listed.standardOutput.split(separator: "\n").map(String.init) == expected)
            } catch {
                results.add(false)
            }
        }
        XCTAssertEqual(results.all, [Bool](repeating: true, count: 12))
    }
}

private final class Results: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [Bool] = []

    func add(_ item: Bool) {
        lock.withLock { items.append(item) }
    }

    var all: [Bool] {
        lock.withLock { items }
    }
}
