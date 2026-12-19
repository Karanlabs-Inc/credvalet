import CryptoKit
import XCTest

@testable import CredValetSSH

/// What `ssh-keygen` makes of our keys and signatures, and what we make of
/// its keys. Every key here is generated when the tests run and lives in a
/// directory under `/tmp` that is removed afterwards.
final class OpenSSHCompatibilityTests: XCTestCase {
    // One set of keys for the whole class: RSA keys take a moment to make.
    nonisolated(unsafe) private static var keys: GeneratedKeys?
    nonisolated(unsafe) private static var generationError: Error?

    override class func setUp() {
        super.setUp()
        guard FileManager.default.isExecutableFile(atPath: SSHTools.keygen) else {
            return
        }
        do {
            keys = try GeneratedKeys([
                .ed25519, .ecdsa256, .ecdsa384, .ecdsa521, .rsa2048, .rsa3072, .rsa4096,
            ])
        } catch {
            generationError = error
        }
    }

    override class func tearDown() {
        keys?.remove()
        keys = nil
        super.tearDown()
    }

    private var directory: TemporaryDirectory!

    override func setUpWithError() throws {
        try SSHTools.require()
        directory = try TemporaryDirectory()
    }

    override func tearDown() {
        directory?.remove()
        directory = nil
    }

    private func generatedKeys() throws -> [GeneratedKeys.Entry] {
        if let error = Self.generationError {
            throw error
        }
        return try XCTUnwrap(Self.keys).entries
    }

    private func entry(_ name: String) throws -> GeneratedKeys.Entry {
        try XCTUnwrap(generatedKeys().first { $0.name == name })
    }

    @discardableResult
    private func keygen(
        _ arguments: [String], inputFile: String? = nil, file: StaticString = #filePath,
        line: UInt = #line
    ) throws -> SSHTools.Output {
        let output = try SSHTools.run(SSHTools.keygen, arguments, in: directory, inputFile: inputFile)
        XCTAssertTrue(
            output.succeeded,
            "ssh-keygen \(arguments.joined(separator: " ")) failed: \(output.standardError)",
            file: file, line: line)
        return output
    }

    /// The public key `ssh-keygen -y` derives from a private key file.
    private func publicKeyLine(ofPrivateKeyAt path: String) throws -> String {
        try keygen(["-y", "-f", path]).standardOutput.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// The fingerprint `ssh-keygen -l` prints for a key file.
    private func fingerprint(ofKeyAt path: String) throws -> String {
        let line = try keygen(["-l", "-E", "sha256", "-f", path]).standardOutput
        let fields = line.split(separator: " ")
        return fields.count > 1 ? String(fields[1]) : ""
    }

    // MARK: Reading their keys

    func testReadsKeysOfEveryType() throws {
        for entry in try generatedKeys() {
            let key = try entry.parsed()
            XCTAssertEqual(key.algorithm, entry.algorithm, entry.name)
            XCTAssertEqual(key.comment, entry.comment, entry.name)
        }
    }

    func testAuthorizedKeyIsWhatSSHKeygenPrints() throws {
        for entry in try generatedKeys() {
            let key = try entry.parsed()
            let publicKeyFile = try String(contentsOfFile: entry.publicKeyPath, encoding: .utf8)
            XCTAssertEqual(
                key.authorizedKey, publicKeyFile.trimmingCharacters(in: .whitespacesAndNewlines),
                entry.name)
            XCTAssertEqual(key.authorizedKey, try publicKeyLine(ofPrivateKeyAt: entry.privateKeyPath), entry.name)

            // And the line reads back as the same public key.
            let read = try SSHPublicKey(authorizedKey: publicKeyFile)
            XCTAssertEqual(read.blob, key.publicKeyBlob, entry.name)
            XCTAssertEqual(read.comment, entry.comment, entry.name)
        }
    }

    func testFingerprintIsWhatSSHKeygenPrints() throws {
        for entry in try generatedKeys() {
            let key = try entry.parsed()
            XCTAssertEqual(key.fingerprint, try fingerprint(ofKeyAt: entry.publicKeyPath), entry.name)
        }
    }

    func testWritesBackTheFileItRead() throws {
        for entry in try generatedKeys() {
            let original = try entry.privateKeyText()
            XCTAssertEqual(try SSHPrivateKey(openSSH: original).openSSHRepresentation, original, entry.name)
        }
    }

    func testReadsAKeyWithoutComment() throws {
        let path = directory.file("plain")
        try keygen(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", path])
        let key = try SSHPrivateKey(openSSH: String(contentsOfFile: path, encoding: .utf8))
        XCTAssertEqual(key.comment, "")
        XCTAssertEqual(key.authorizedKey, try publicKeyLine(ofPrivateKeyAt: path))
        XCTAssertEqual(key.openSSHRepresentation, try String(contentsOfFile: path, encoding: .utf8))
    }

    // MARK: Their reading of our keys

    func testSSHKeygenReadsWhatWeWrite() throws {
        var keys = try generatedKeys().map { ($0.name, try $0.parsed()) }
        keys.append(("generated", SSHPrivateKey.generateEd25519(comment: "made by credvalet")))
        keys.append(("generated-plain", SSHPrivateKey.generateEd25519(comment: "")))
        keys.append(("generated-unicode", SSHPrivateKey.generateEd25519(comment: "anahtar 🔑 şifre")))
        // Keys that never went through ssh-keygen at all.
        keys.append(("cryptokit-p256", try SSHPrivateKey(openSSH: KeyFileBuilder.p256().text)))
        keys.append(("cryptokit-p384", try SSHPrivateKey(openSSH: KeyFileBuilder.p384().text)))
        keys.append(("cryptokit-p521", try SSHPrivateKey(openSSH: KeyFileBuilder.p521().text)))

        for (name, key) in keys {
            let path = try directory.write(Data(key.openSSHRepresentation.utf8), to: "written-\(name)")
            XCTAssertEqual(try publicKeyLine(ofPrivateKeyAt: path), key.authorizedKey, name)
            XCTAssertEqual(try fingerprint(ofKeyAt: path), key.fingerprint, name)
        }
    }

    // MARK: Their opinion of our signatures

    /// Signs `message` in the `sshsig` format with `key` and asks
    /// `ssh-keygen -Y check-novalidate` whether the signature holds for
    /// `checked`.
    private func sshKeygenAccepts(
        signatureBy key: SSHPrivateKey, flags: UInt32, of message: Data, for checked: Data, name: String
    ) throws -> SSHTools.Output {
        let namespace = "test"
        let signature = try key.signature(
            for: SSHSIG.signedData(namespace: namespace, message: message), flags: flags)
        let signaturePath = try directory.write(
            SSHSIG.file(publicKeyBlob: key.publicKeyBlob, namespace: namespace, signature: signature),
            to: "\(name).sig")
        let messagePath = try directory.write(checked, to: "\(name).message")
        return try SSHTools.run(
            SSHTools.keygen, ["-Y", "check-novalidate", "-n", namespace, "-s", signaturePath],
            in: directory, inputFile: messagePath)
    }

    func testSSHKeygenAcceptsOurSignatures() throws {
        for entry in try generatedKeys() {
            let key = try entry.parsed()
            // The flags only matter for RSA, where they choose the hash.
            let flagChoices: [UInt32] = entry.algorithm == "ssh-rsa" ? [2, 4, 6] : [0]
            // Several messages: the two numbers of an ECDSA signature vary
            // in length, and each length is encoded differently.
            let rounds = entry.algorithm.hasPrefix("ecdsa") ? 6 : 1
            for flags in flagChoices {
                for round in 0..<rounds {
                    let message = Data("message \(round) for \(entry.name)\n".utf8)
                    let name = "\(entry.name)-\(flags)-\(round)"
                    let good = try sshKeygenAccepts(
                        signatureBy: key, flags: flags, of: message, for: message, name: name)
                    XCTAssertTrue(good.succeeded, "\(name): \(good.standardError)")
                    XCTAssertTrue(good.standardOutput.contains(key.fingerprint), name)
                }
            }

            // The same check has to fail for a message that was not signed.
            let message = Data("signed message".utf8)
            let bad = try sshKeygenAccepts(
                signatureBy: key, flags: 4, of: message, for: Data("another message".utf8),
                name: "\(entry.name)-tampered")
            XCTAssertFalse(bad.succeeded, entry.name)
        }
    }

    func testSSHKeygenAcceptsSignaturesOfAGeneratedKey() throws {
        let key = SSHPrivateKey.generateEd25519(comment: "made by credvalet")
        let restored = try SSHPrivateKey(openSSH: key.openSSHRepresentation)
        let message = Data("signed by a key that was stored and read back".utf8)
        let good = try sshKeygenAccepts(
            signatureBy: restored, flags: 0, of: message, for: message, name: "generated")
        XCTAssertTrue(good.succeeded, good.standardError)
        XCTAssertTrue(good.standardOutput.contains(key.fingerprint))
    }

    // MARK: RSA

    func testRSASignatures() throws {
        for name in ["rsa2048", "rsa3072", "rsa4096"] {
            let entry = try entry(name)
            let key = try entry.parsed()
            let modulusLength = try RSANumbers(openSSH: entry.privateKeyText()).n.count
            let data = Data("data to sign with \(name)".utf8)

            let expectations: [(flags: UInt32, algorithm: String)] = [
                (2, "rsa-sha2-256"), (4, "rsa-sha2-512"),
                (6, "rsa-sha2-256"),  // both: SHA-256, as OpenSSH's agent chooses
                (3, "rsa-sha2-256"), (5, "rsa-sha2-512"), (0xffff_ffff, "rsa-sha2-256"),
            ]
            for (flags, algorithm) in expectations {
                let signature = try key.signature(for: data, flags: flags)
                var reader = SSHWireReader(signature)
                XCTAssertEqual(try reader.readText(), algorithm, "\(name), flags \(flags)")
                XCTAssertEqual(try reader.readString().count, modulusLength, "\(name), flags \(flags)")
                XCTAssertTrue(reader.isAtEnd)
                XCTAssertTrue(
                    try SignatureCheck.isValid(
                        signature, for: data, publicKeyBlob: key.publicKeyBlob,
                        expectedAlgorithm: algorithm),
                    "\(name), flags \(flags)")
                XCTAssertFalse(
                    try SignatureCheck.isValid(
                        signature, for: Data("other data".utf8), publicKeyBlob: key.publicKeyBlob))
                // PKCS#1 v1.5 signatures have no random part.
                XCTAssertEqual(try key.signature(for: data, flags: flags), signature)
            }
        }
    }

    func testRSARefusesSHA1() throws {
        let key = try entry("rsa2048").parsed()
        for flags: UInt32 in [0, 1, 8, 0xffff_fff9] {
            XCTAssertThrowsError(try key.signature(for: Data("data".utf8), flags: flags), "flags \(flags)") {
                XCTAssertEqual($0 as? SSHKeyError, .sha1SignatureRefused)
            }
        }
        XCTAssertTrue(SSHKeyError.sha1SignatureRefused.localizedDescription.contains("SHA-1"))
    }

    /// The numbers of an RSA key have to belong together. Each of these
    /// files differs from a good one in a single number.
    func testRSAKeysWithNumbersThatDoNotBelongTogetherAreRejected() throws {
        let original = try entry("rsa2048").privateKeyText()
        let good = try RSANumbers(openSSH: original)

        // The builder itself makes a key that is accepted.
        let rebuilt = try SSHPrivateKey(openSSH: KeyFileBuilder.rsa(good).text)
        XCTAssertEqual(rebuilt.publicKeyBlob, try SSHPrivateKey(openSSH: original).publicKeyBlob)

        var cases: [(String, RSANumbers)] = []
        var changed = good
        changed.d = RSANumbers.nudged(good.d)
        cases.append(("private exponent", changed))
        changed = good
        changed.d = Data([1])
        cases.append(("private exponent of one", changed))
        changed = good
        changed.iqmp = RSANumbers.nudged(good.iqmp)
        cases.append(("coefficient", changed))
        changed = good
        changed.p = good.q
        changed.q = good.p
        cases.append(("primes in the other order", changed))
        changed = good
        changed.p = RSANumbers.nudged(good.p)
        cases.append(("first prime", changed))
        changed = good
        changed.q = RSANumbers.nudged(good.q)
        cases.append(("second prime", changed))
        changed = good
        changed.n = RSANumbers.nudged(good.n)
        cases.append(("modulus", changed))
        changed = good
        changed.e = Data([0x03])
        cases.append(("public exponent", changed))
        changed = good
        changed.q = good.p
        changed.n = RSANumbers.product(good.p, good.p)
        cases.append(("the same prime twice", changed))
        changed = good
        changed.p = Data([1])
        changed.q = good.n
        cases.append(("a prime of one", changed))

        for (name, numbers) in cases {
            XCTAssertThrowsError(try SSHPrivateKey(openSSH: KeyFileBuilder.rsa(numbers).text), name) { error in
                guard case SSHKeyError.inconsistentKey = error else {
                    return XCTFail("\(name): expected inconsistentKey, got \(error)")
                }
            }
        }

        // The private half of one key under the public key of another.
        var mixed = KeyFileBuilder.rsa(good)
        mixed.publicKeyBlob = try entry("rsa3072").parsed().publicKeyBlob
        XCTAssertThrowsError(try SSHPrivateKey(openSSH: mixed.text)) { error in
            guard case SSHKeyError.inconsistentKey = error else {
                return XCTFail("expected inconsistentKey, got \(error)")
            }
        }
    }

    // MARK: Keys we do not read

    func testPassphraseProtectedKeysAreReportedAsSuch() throws {
        let variants: [(name: String, arguments: [String])] = [
            ("ed25519", ["-t", "ed25519"]),
            ("ecdsa", ["-t", "ecdsa", "-Z", "aes256-gcm@openssh.com"]),
            ("rsa", ["-t", "rsa", "-b", "2048", "-Z", "aes128-cbc"]),
        ]
        for (name, arguments) in variants {
            let path = directory.file("locked-\(name)")
            try keygen(["-q", "-a", "1", "-N", "correct horse battery", "-C", "locked", "-f", path] + arguments)
            let text = try String(contentsOfFile: path, encoding: .utf8)
            XCTAssertThrowsError(try SSHPrivateKey(openSSH: text), name) {
                XCTAssertEqual($0 as? SSHKeyError, .passphraseProtected, name)
            }
        }
    }

    func testOlderKeyFormatsAreNamed() throws {
        let conversions: [(key: String, format: String, detected: String)] = [
            ("rsa2048", "PEM", "PEM RSA"),
            ("ecdsa256", "PEM", "PEM EC"),
            ("rsa2048", "PKCS8", "PKCS#8"),
            ("ecdsa384", "PKCS8", "PKCS#8"),
        ]
        for (key, format, detected) in conversions {
            // ssh-keygen converts a key file in place, so work on a copy.
            let text = try entry(key).privateKeyText()
            let path = try directory.write(Data(text.utf8), to: "\(key)-\(format)")
            try keygen(["-p", "-q", "-P", "", "-N", "", "-m", format, "-f", path])
            let converted = try String(contentsOfFile: path, encoding: .utf8)
            XCTAssertNotEqual(converted, text)
            XCTAssertThrowsError(try SSHPrivateKey(openSSH: converted), "\(key) as \(format)") {
                XCTAssertEqual($0 as? SSHKeyError, .notOpenSSHPrivateKey(detected: detected))
            }
        }
    }
}
