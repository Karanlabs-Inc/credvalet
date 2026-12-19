import XCTest
import CredValetCore
@testable import CredValetDaemon
@testable import credvalet

/// SSH keys in the vault, used through the daemon's agent by the real
/// `ssh-add`, `ssh-keygen` and `git`. Every key here is made for the test
/// and thrown away with it.
final class SSHTests: XCTestCase {
    private var harness: Harness!
    private var scratch: URL!

    override func setUpWithError() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: "/usr/bin/ssh-keygen"), "needs ssh-keygen")
        harness = try Harness(sshAgent: true)
        scratch = harness.home.appendingPathComponent("scratch")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
    }

    override func tearDown() {
        harness?.stop()
    }

    private var socket: String { harness.paths.sshAgentSocket.path }

    /// Runs a tool with nothing of the person's in its environment.
    @discardableResult
    private func tool(
        _ path: String, _ arguments: [String], environment: [String: String] = [:], input: String? = nil,
        directory: URL? = nil
    ) throws -> (status: Int32, output: String, error: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        var merged = [
            "PATH": "/usr/bin:/bin", "HOME": scratch.path, "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C",
        ]
        for (name, value) in environment { merged[name] = value }
        process.environment = merged
        process.currentDirectoryURL = directory ?? scratch
        let stdin = Foundation.Pipe(), stdout = Foundation.Pipe(), stderr = Foundation.Pipe()
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr
        try process.run()
        if let input { stdin.fileHandleForWriting.write(Data(input.utf8)) }
        stdin.fileHandleForWriting.closeFile()
        let output = stdout.fileHandleForReading.readDataToEndOfFile()
        let error = stderr.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return (process.terminationStatus, String(decoding: output, as: UTF8.self), String(decoding: error, as: UTF8.self))
    }

    /// Adds a key generated in the vault and returns its public key line.
    private func generate(_ ref: String, level: SecurityLevel? = nil) throws -> String {
        let info = try harness.call(Add(
            record: RecordDraft(ref: try Ref(ref), level: level),
            secrets: [SecretInput(field: "privateKey", source: .generateSSHKey)]))
        return try XCTUnwrap(info.fields.first { $0.name == "publicKey" }?.value)
    }

    // MARK: Keys as records

    func testAGeneratedKeyStaysInTheVault() throws {
        let publicKey = try generate("keys/server")
        XCTAssertTrue(publicKey.hasPrefix("ssh-ed25519 "))
        let record = try harness.call(Describe(ref: try Ref("keys/server")))
        XCTAssertEqual(record.kind, .sshKey)
        XCTAssertFalse(record.allowEnvironment)
        XCTAssertEqual(record.uses, ["ssh"])
        XCTAssertTrue(try XCTUnwrap(record.fields.first { $0.name == "fingerprint" }?.value).hasPrefix("SHA256:"))
        XCTAssertNil(record.fields.first { $0.name == "privateKey" }?.value)
        // The person was told what kind of thing they were adding.
        XCTAssertTrue(harness.approver.requests[0].details.contains { $0.contains("stays in the vault") })

        // It is not something a program can be handed.
        let message = assertFails(.denied) {
            try harness.run(["/bin/sh", "-c", "true"], bindings: ["K": "keys/server#privateKey"])
        }
        XCTAssertTrue(message.contains("may not be handed to a program"), message)
        XCTAssertTrue(message.contains("\(Brand.cli) ssh"), message)
    }

    func testAnExistingKeyIsCheckedAndItsPublicHalfIsDerived() throws {
        let file = scratch.appendingPathComponent("id_test").path
        XCTAssertEqual(try tool("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", file]).status, 0)
        let privateKey = try Data(contentsOf: URL(fileURLWithPath: file))
        let expected = try String(contentsOfFile: file + ".pub", encoding: .utf8).split(separator: " ").prefix(2).joined(separator: " ")

        let info = try harness.call(Add(
            record: RecordDraft(ref: try Ref("keys/existing"), kind: .sshKey),
            secrets: [SecretInput(value: privateKey)]))
        let stored = try XCTUnwrap(info.fields.first { $0.name == "publicKey" }?.value)
        XCTAssertEqual(stored.split(separator: " ").prefix(2).joined(separator: " "), expected)

        // Replacing the key replaces its public half with it.
        let other = scratch.appendingPathComponent("id_other").path
        XCTAssertEqual(try tool("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", other]).status, 0)
        let replaced = try harness.call(SetSecret(
            ref: try Ref("keys/existing"), secret: SecretInput(value: try Data(contentsOf: URL(fileURLWithPath: other)))))
        XCTAssertNotEqual(replaced.fields.first { $0.name == "publicKey" }?.value, stored)
    }

    func testWhatIsNotAUsableKeyIsRefusedWithoutBeingQuoted() throws {
        let file = scratch.appendingPathComponent("id_locked").path
        XCTAssertEqual(try tool("/usr/bin/ssh-keygen", ["-q", "-t", "ed25519", "-N", "made-up passphrase", "-f", file]).status, 0)
        let locked = assertFails(.invalid) {
            try harness.call(Add(
                record: RecordDraft(ref: try Ref("keys/locked"), kind: .sshKey),
                secrets: [SecretInput(value: try Data(contentsOf: URL(fileURLWithPath: file)))]))
        }
        XCTAssertTrue(locked.contains("passphrase"), locked)

        let pasted = "sk-test-FAKE-pasted-into-the-wrong-box"
        let wrong = assertFails(.invalid) {
            try harness.call(Add(
                record: RecordDraft(ref: try Ref("keys/wrong"), kind: .sshKey),
                secrets: [SecretInput(value: Data(pasted.utf8))]))
        }
        XCTAssertFalse(wrong.contains("FAKE"), wrong)
        XCTAssertTrue(try harness.call(Find()).records.isEmpty)
    }

    // MARK: The agent

    func testTheAgentListsKeysAClientMaySee() throws {
        let visible = try generate("keys/visible")
        _ = try generate("keys/hidden", level: .offLimits)
        try harness.add("demo/not-a-key")

        let listed = try tool("/usr/bin/ssh-add", ["-L"], environment: ["SSH_AUTH_SOCK": socket])
        XCTAssertEqual(listed.status, 0, listed.error)
        let lines = listed.output.split(separator: "\n").map(String.init)
        XCTAssertEqual(lines.count, 1)
        XCTAssertTrue(lines[0].hasPrefix(visible.split(separator: " ").prefix(2).joined(separator: " ")))
        XCTAssertTrue(lines[0].hasSuffix("\(Brand.name):keys/visible"))
    }

    func testSigningAsksAndTheSignatureVerifies() throws {
        let publicKey = try generate("keys/signing")
        try signAndVerify(publicKey: publicKey, namespace: "file")

        let request = try XCTUnwrap(harness.approver.requests.last)
        XCTAssertEqual(request.kind, .use)
        XCTAssertEqual(request.action, "sign a file with the SSH key keys/signing")
        XCTAssertFalse(request.handsOver)
        XCTAssertTrue(request.details.contains { $0.hasPrefix("asked by: ") && $0.contains("ssh-keygen") })
        let entry = try XCTUnwrap(try harness.call(ReadAudit(limit: 1)).entries.last)
        XCTAssertEqual(entry.operation, "ssh")
        XCTAssertEqual(entry.records, ["keys/signing"])
    }

    func testARefusalMeansNoSignature() throws {
        let publicKey = try generate("keys/signing")
        harness.approver.denyAll()
        let message = scratch.appendingPathComponent("message.txt")
        try "hello".write(to: message, atomically: true, encoding: .utf8)
        let key = scratch.appendingPathComponent("signing.pub")
        try (publicKey + "\n").write(to: key, atomically: true, encoding: .utf8)
        let signed = try tool(
            "/usr/bin/ssh-keygen", ["-Y", "sign", "-n", "file", "-U", "-f", key.path, message.path],
            environment: ["SSH_AUTH_SOCK": socket])
        XCTAssertNotEqual(signed.status, 0)
        XCTAssertFalse(FileManager.default.fileExists(atPath: message.path + ".sig"))
        XCTAssertEqual(try harness.call(ReadAudit(limit: 1)).entries.last?.outcome, .denied)
    }

    func testAStrictKeyAsksEveryTime() throws {
        let publicKey = try generate("keys/careful", level: .strict)
        harness.approver.forget()
        try signAndVerify(publicKey: publicKey, namespace: "file")
        try signAndVerify(publicKey: publicKey, namespace: "file")
        XCTAssertEqual(harness.approver.requests.count, 2)
        XCTAssertTrue(harness.approver.requests.allSatisfy { !$0.rememberable })
    }

    func testOnlyLoginsAndFileSignaturesAreSigned() throws {
        let publicKey = try generate("keys/signing")
        harness.approver.forget()
        // An agent "sign request" for bytes that are neither.
        XCTAssertEqual(try agentSign(publicKey: publicKey, data: Data("pay 100 to mallory".utf8)), Self.agentFailure)
        // Nobody was bothered with a prompt.
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }

    func testAnApprovalIsRememberedForItsPurposeOnly() throws {
        let publicKey = try generate("keys/shared")
        harness.approver.approveAll()
        harness.approver.forget()

        // "Always" for signing commits.
        let commit = Data("SSHSIG".utf8) + Self.string("git") + Self.string("") + Self.string("sha512")
            + Self.string(String(repeating: "h", count: 64))
        XCTAssertEqual(try agentSign(publicKey: publicKey, data: commit), Self.agentSigned)
        XCTAssertEqual(try agentSign(publicKey: publicKey, data: commit), Self.agentSigned)
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests[0].rememberScope, "for signing git commits and tags")

        // That says nothing about logging in to a server with the key.
        func login(as user: String) -> Data {
            Self.string("0123456789abcdef0123456789abcdef") + Data([50]) + Self.string(user)
                + Self.string("ssh-connection") + Self.string("publickey") + Data([1])
                + Self.string("ssh-ed25519") + Self.string("key-blob")
        }
        XCTAssertEqual(try agentSign(publicKey: publicKey, data: login(as: "deploy")), Self.agentSigned)
        XCTAssertEqual(harness.approver.requests.count, 2)
        XCTAssertEqual(harness.approver.requests[1].action, "log in over SSH as 'deploy' with the SSH key keys/shared")
        XCTAssertEqual(harness.approver.requests[1].rememberScope, "for SSH logins as 'deploy'")
        // Nor does logging in as one user cover another.
        XCTAssertEqual(try agentSign(publicKey: publicKey, data: login(as: "deploy")), Self.agentSigned)
        XCTAssertEqual(harness.approver.requests.count, 2)
        XCTAssertEqual(try agentSign(publicKey: publicKey, data: login(as: "root")), Self.agentSigned)
        XCTAssertEqual(harness.approver.requests.count, 3)

        // A name too odd to state as the limit of an approval is asked
        // about every time.
        let odd = "root' and everything else '"
        XCTAssertEqual(try agentSign(publicKey: publicKey, data: login(as: odd)), Self.agentSigned)
        XCTAssertEqual(try agentSign(publicKey: publicKey, data: login(as: odd)), Self.agentSigned)
        XCTAssertEqual(harness.approver.requests.count, 5)
        XCTAssertFalse(harness.approver.requests[4].rememberable)

        let grants = try harness.call(ListGrants()).grants
        XCTAssertEqual(
            Set(grants.map(\.purpose)),
            ["signing git commits and tags", "SSH logins as 'deploy'", "SSH logins as 'root'"])
    }

    func testASessionCoversEveryUseOfAKeyAndSaysSo() throws {
        let publicKey = try generate("keys/task")
        harness.approver.approveAll()
        harness.approver.forget()

        _ = try harness.call(StartSession(refs: [try Ref("keys/task")], duration: 600))
        XCTAssertEqual(harness.approver.requests.count, 1)
        // A key that is never handed to a program is not described as one
        // that is.
        XCTAssertEqual(
            harness.approver.requests[0].details,
            ["For SSH keys it covers every login and every signature made with them."])

        let commit = Data("SSHSIG".utf8) + Self.string("git") + Self.string("") + Self.string("sha512")
            + Self.string(String(repeating: "h", count: 64))
        let login = Self.string("0123456789abcdef0123456789abcdef") + Data([50]) + Self.string("deploy")
            + Self.string("ssh-connection") + Self.string("publickey") + Data([1])
            + Self.string("ssh-ed25519") + Self.string("key-blob")
        XCTAssertEqual(try agentSign(publicKey: publicKey, data: commit), Self.agentSigned)
        XCTAssertEqual(try agentSign(publicKey: publicKey, data: login), Self.agentSigned)
        XCTAssertEqual(harness.approver.requests.count, 1, "the session should have covered both")
    }

    private static let agentFailure: UInt8 = 5
    private static let agentSigned: UInt8 = 14

    private static func string(_ data: Data) -> Data {
        var length = UInt32(data.count).bigEndian
        return Data(bytes: &length, count: 4) + data
    }

    private static func string(_ text: String) -> Data { string(Data(text.utf8)) }

    /// Asks the agent for a signature the way an SSH client does and
    /// returns the type of its answer.
    private func agentSign(publicKey: String, data: Data) throws -> UInt8 {
        let blob = try XCTUnwrap(Data(base64Encoded: String(publicKey.split(separator: " ")[1])))
        let body = Data([13]) + Self.string(blob) + Self.string(data) + Data([0, 0, 0, 0])
        let descriptor = try UnixSocket.connect(to: socket)
        defer { close(descriptor) }
        try Wire.writeAll(Self.string(body), to: descriptor)
        var reply = [UInt8](repeating: 0, count: 5)
        var filled = 0
        while filled < 5 {
            let count = reply.withUnsafeMutableBytes { read(descriptor, $0.baseAddress! + filled, 5 - filled) }
            guard count > 0 else { break }
            filled += count
        }
        XCTAssertEqual(filled, 5)
        return reply[4]
    }

    func testALongCommandLineOfTheAskingProgramIsShortenedNotRefused() throws {
        // `ssh host` with a long script after it. Who asks is a label;
        // what a yes allows is said in the other lines.
        let command = ["/usr/bin/ssh", "deploy@web1", String(repeating: "echo step; ", count: 4000)]
        let line = SSHKeys.askedBy(command)
        XCTAssertTrue(line.hasPrefix("asked by: /usr/bin/ssh deploy@web1 echo step; "))
        XCTAssertTrue(line.hasSuffix("more characters not shown)"), line)
        XCTAssertLessThan(line.unicodeScalars.count, SSHKeys.maximumCommandShown + 80)
        XCTAssertEqual(try Daemon.promptDetails([line]).count, 1)
        // A short one is shown whole.
        XCTAssertEqual(SSHKeys.askedBy(["/usr/bin/git", "commit"]), "asked by: /usr/bin/git commit")
        // Characters that take no room cannot be used to push the count
        // past what is shown: the count is of code points.
        let stacked = SSHKeys.askedBy(["ssh", "a" + String(repeating: "\u{301}", count: 5000)])
        XCTAssertLessThan(stacked.unicodeScalars.count, SSHKeys.maximumCommandShown + 80)
        XCTAssertNoThrow(try Daemon.promptDetails([stacked]))
    }

    func testWhatASignatureIsForIsReadFromTheRequest() {
        func string(_ text: String) -> Data {
            var length = UInt32(text.utf8.count).bigEndian
            return Data(bytes: &length, count: 4) + Data(text.utf8)
        }
        let session = string("0123456789abcdef0123456789abcdef")
        let key = string("key-blob")
        let login = session + Data([50]) + string("deploy") + string("ssh-connection") + string("publickey")
            + Data([1]) + string("ssh-ed25519") + key
        XCTAssertEqual(SSHSigningPurpose(login), .login(user: "deploy"))
        XCTAssertEqual(SSHSigningPurpose(login)?.description, "log in over SSH as 'deploy'")

        let bound = session + Data([50]) + string("root") + string("ssh-connection")
            + string("publickey-hostbound-v00@openssh.com") + Data([1]) + string("ssh-ed25519") + key + string("host-key")
        XCTAssertEqual(SSHSigningPurpose(bound), .login(user: "root"))

        let hash = string(String(repeating: "h", count: 64))
        let commit = Data("SSHSIG".utf8) + string("git") + string("") + string("sha512") + hash
        XCTAssertEqual(SSHSigningPurpose(commit), .signature(namespace: "git"))
        XCTAssertEqual(SSHSigningPurpose(commit)?.description, "sign a git commit or tag")

        // Anything else has no purpose the daemon can name.
        XCTAssertNil(SSHSigningPurpose(Data("anything".utf8)))
        XCTAssertNil(SSHSigningPurpose(login + Data([0])))
        XCTAssertNil(SSHSigningPurpose(session + Data([50]) + string("root") + string("other-service")
            + string("publickey") + Data([1]) + string("ssh-ed25519") + key))
        XCTAssertNil(SSHSigningPurpose(Data("SSHSIG".utf8) + string("") + string("") + string("sha512") + hash))
        XCTAssertNil(SSHSigningPurpose(Data()))
    }

    // MARK: Servers and git

    func testAServerRecordBecomesAnSSHCommand() throws {
        let publicKey = try generate("keys/hetzner")
        _ = try harness.call(Add(record: RecordDraft(
            ref: try Ref("hetzner/web1"), kind: .server,
            fields: ["host": "203.0.113.7", "user": "deploy", "port": "2222", "key": "credvalet://keys/hetzner"])))
        let server = try Ref("hetzner/web1")
        let info = try harness.call(SSHInfo(ref: server))
        XCTAssertEqual(info.host, "203.0.113.7")
        XCTAssertEqual(info.keyRef, try Ref("keys/hetzner"))
        XCTAssertEqual(info.publicKey, publicKey)
        XCTAssertEqual(info.agentSocket, socket)

        setenv("CREDVALET_HOME", harness.home.path, 1)
        defer { unsetenv("CREDVALET_HOME") }
        let arguments = try SSHCommand.arguments(for: info, rest: ["-v", "--", "uptime"], ref: server)
        XCTAssertEqual(Array(arguments.prefix(5)), ["ssh", "-o", "IdentityAgent=\(socket)", "-o", "IdentitiesOnly=yes"])
        XCTAssertEqual(Array(arguments.suffix(5)), ["-p", "2222", "-v", "deploy@203.0.113.7", "uptime"])
        // The file ssh is pointed at holds the public key only.
        let keyFile = arguments[arguments.firstIndex(of: "-i")! + 1]
        XCTAssertEqual(try String(contentsOfFile: keyFile, encoding: .utf8), publicKey + "\n")

        // A key on its own needs to be told where to go.
        let key = try Ref("keys/hetzner")
        let alone = try harness.call(SSHInfo(ref: key))
        XCTAssertEqual(alone.host, "")
        XCTAssertEqual(try SSHCommand.arguments(for: alone, rest: ["root@198.51.100.4"], ref: key).last, "root@198.51.100.4")
        assertFails(.invalid) { try SSHCommand.arguments(for: alone, rest: [], ref: key) }
        assertFails(.invalid) { try harness.call(SSHInfo(ref: try Ref(try harness.add("demo/api").ref.path))) }
    }

    func testGitSignsACommitWithAKeyItNeverHolds() throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: "/usr/bin/git"), "needs git")
        let publicKey = try generate("keys/commits")
        harness.approver.forget()

        let helper = harness.home.appendingPathComponent("bin/git-sign")
        try GitSigningCommand.writeHelper(agentSocket: socket, to: helper)
        let repository = scratch.appendingPathComponent("repo")
        try FileManager.default.createDirectory(at: repository, withIntermediateDirectories: true)
        func git(_ arguments: [String]) throws -> (status: Int32, output: String, error: String) {
            try tool("/usr/bin/git", arguments, directory: repository)
        }
        XCTAssertEqual(try git(["init", "-q"]).status, 0)
        for (name, value) in GitSigningCommand.settings(publicKey: publicKey, helper: helper.path)
            + [("user.name", "Test"), ("user.email", "test@example.com")] {
            XCTAssertEqual(try git(["config", "--local", name, value]).status, 0)
        }
        try "hello\n".write(to: repository.appendingPathComponent("file.txt"), atomically: true, encoding: .utf8)
        XCTAssertEqual(try git(["add", "file.txt"]).status, 0)
        let commit = try git(["commit", "-q", "-m", "signed"])
        XCTAssertEqual(commit.status, 0, commit.error)

        XCTAssertEqual(harness.approver.requests.last?.action, "sign a git commit or tag with the SSH key keys/commits")

        // git itself accepts the signature as made by that key.
        let signers = scratch.appendingPathComponent("allowed_signers")
        try "test@example.com \(publicKey)\n".write(to: signers, atomically: true, encoding: .utf8)
        XCTAssertEqual(try git(["config", "--local", "gpg.ssh.allowedSignersFile", signers.path]).status, 0)
        let verified = try git(["verify-commit", "HEAD"])
        XCTAssertEqual(verified.status, 0, verified.error)
        XCTAssertTrue((verified.output + verified.error).contains("Good \"git\" signature"), verified.error)
    }

    private func signAndVerify(publicKey: String, namespace: String) throws {
        let message = scratch.appendingPathComponent("message-\(UUID().uuidString.prefix(6)).txt")
        try "hello".write(to: message, atomically: true, encoding: .utf8)
        let key = scratch.appendingPathComponent("signing.pub")
        try (publicKey + "\n").write(to: key, atomically: true, encoding: .utf8)
        let signed = try tool(
            "/usr/bin/ssh-keygen", ["-Y", "sign", "-n", namespace, "-U", "-f", key.path, message.path],
            environment: ["SSH_AUTH_SOCK": socket])
        XCTAssertEqual(signed.status, 0, signed.error)

        let signers = scratch.appendingPathComponent("allowed_signers")
        try "someone@example.com \(publicKey)\n".write(to: signers, atomically: true, encoding: .utf8)
        let verified = try tool(
            "/usr/bin/ssh-keygen",
            ["-Y", "verify", "-f", signers.path, "-I", "someone@example.com", "-n", namespace, "-s", message.path + ".sig"],
            input: "hello")
        XCTAssertEqual(verified.status, 0, verified.output + verified.error)
    }
}
