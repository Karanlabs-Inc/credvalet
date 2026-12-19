import CryptoKit
import XCTest

@testable import CredValetSSH

/// Private keys without help from the OpenSSH tools: keys made by this
/// module or by CryptoKit, and key files put together by hand. What
/// `ssh-keygen` thinks of our keys is in `OpenSSHCompatibilityTests`.
final class SSHPrivateKeyTests: XCTestCase {
    private func assertThrows(
        _ expected: SSHKeyError, _ text: String, file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertThrowsError(try SSHPrivateKey(openSSH: text), file: file, line: line) { error in
            XCTAssertEqual(error as? SSHKeyError, expected, file: file, line: line)
        }
    }

    private func assertInvalidFormat(
        _ text: String, _ message: String = "", file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertThrowsError(try SSHPrivateKey(openSSH: text), message, file: file, line: line) { error in
            guard case SSHKeyError.invalidFormat = error else {
                return XCTFail("expected invalidFormat, got \(error). \(message)", file: file, line: line)
            }
        }
    }

    private func assertInconsistent(
        _ text: String, file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertThrowsError(try SSHPrivateKey(openSSH: text), file: file, line: line) { error in
            guard case SSHKeyError.inconsistentKey = error else {
                return XCTFail("expected inconsistentKey, got \(error)", file: file, line: line)
            }
        }
    }

    // MARK: Generated keys

    func testGeneratedEd25519Key() throws {
        let key = SSHPrivateKey.generateEd25519(comment: "laptop")
        XCTAssertEqual(key.algorithm, "ssh-ed25519")
        XCTAssertEqual(key.comment, "laptop")
        XCTAssertEqual(key.publicKeyBlob.count, 4 + 11 + 4 + 32)
        XCTAssertEqual(key.publicKeyBlob, key.publicKey.blob)
        XCTAssertEqual(key.authorizedKey, "ssh-ed25519 \(key.publicKeyBlob.base64EncodedString()) laptop")
        XCTAssertTrue(key.fingerprint.hasPrefix("SHA256:"))
        XCTAssertEqual(key.fingerprint.count, 7 + 43)
        XCTAssertEqual(key.fingerprint, try SSHPublicKey(blob: key.publicKeyBlob).fingerprint)
    }

    func testGeneratedKeyIsWrittenTheWaySSHKeygenWritesKeys() throws {
        let key = SSHPrivateKey.generateEd25519(comment: "laptop")
        let text = key.openSSHRepresentation
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        XCTAssertEqual(lines.first, "-----BEGIN OPENSSH PRIVATE KEY-----")
        XCTAssertEqual(lines.last, "", "the text ends with a line feed")
        XCTAssertEqual(lines[lines.count - 2], "-----END OPENSSH PRIVATE KEY-----")
        let body = lines[1..<(lines.count - 2)]
        XCTAssertFalse(body.isEmpty)
        XCTAssertTrue(body.dropLast().allSatisfy { $0.count == 70 })
        XCTAssertTrue((1...70).contains(body.last?.count ?? 0))
    }

    func testGeneratedKeySurvivesStorage() throws {
        let key = SSHPrivateKey.generateEd25519(comment: "credvalet://layerten/build-server")
        let stored = key.openSSHRepresentation
        let restored = try SSHPrivateKey(openSSH: stored)
        XCTAssertEqual(restored.publicKeyBlob, key.publicKeyBlob)
        XCTAssertEqual(restored.comment, key.comment)
        XCTAssertEqual(restored.fingerprint, key.fingerprint)
        XCTAssertEqual(restored.openSSHRepresentation, stored)

        // The restored key signs for the same public key.
        let data = Data("challenge".utf8)
        let signature = try restored.signature(for: data, flags: 0)
        XCTAssertTrue(try SignatureCheck.isValid(signature, for: data, publicKeyBlob: key.publicKeyBlob))
    }

    func testGeneratedKeysDiffer() {
        let first = SSHPrivateKey.generateEd25519(comment: "")
        let second = SSHPrivateKey.generateEd25519(comment: "")
        XCTAssertNotEqual(first.publicKeyBlob, second.publicKeyBlob)
        XCTAssertNotEqual(first.openSSHRepresentation, second.openSSHRepresentation)
        XCTAssertEqual(first.comment, "")
        XCTAssertFalse(first.authorizedKey.hasSuffix(" "))
    }

    func testGeneratedKeyGetsAOneLineComment() throws {
        let key = SSHPrivateKey.generateEd25519(comment: "  build\nserver\u{0}\t ")
        XCTAssertEqual(key.comment, "build server")
        XCTAssertEqual(try SSHPrivateKey(openSSH: key.openSSHRepresentation).comment, "build server")

        let unicode = SSHPrivateKey.generateEd25519(comment: "anahtar 🔑 şifre")
        XCTAssertEqual(try SSHPrivateKey(openSSH: unicode.openSSHRepresentation).comment, "anahtar 🔑 şifre")
    }

    func testGeneratedKeyWithAnEndlessCommentCanStillBeReadBack() throws {
        // "é" is two bytes and the key four: 170 pairs and one more "é".
        let key = SSHPrivateKey.generateEd25519(comment: String(repeating: "é🔑", count: 400_000))
        XCTAssertEqual(key.comment.utf8.count, 1022)
        XCTAssertTrue(key.comment.hasPrefix("é🔑é🔑"))
        XCTAssertTrue(key.comment.hasSuffix("🔑é"), "no character is cut in half")
        let restored = try SSHPrivateKey(openSSH: key.openSSHRepresentation)
        XCTAssertEqual(restored.comment, key.comment)
        XCTAssertEqual(restored.publicKeyBlob, key.publicKeyBlob)

        let fits = String(repeating: "a", count: 1024)
        XCTAssertEqual(SSHPrivateKey.generateEd25519(comment: fits).comment, fits)
        XCTAssertEqual(SSHPrivateKey.generateEd25519(comment: fits + "b").comment, fits)
        XCTAssertEqual(SSHPrivateKey.generateEd25519(comment: "  " + fits + "  ").comment, fits)
    }

    // MARK: Signing

    func testEd25519Signature() throws {
        let key = SSHPrivateKey.generateEd25519(comment: "")
        let data = Data("data to sign".utf8)
        let signature = try key.signature(for: data, flags: 0)

        var reader = SSHWireReader(signature)
        XCTAssertEqual(try reader.readText(), "ssh-ed25519")
        XCTAssertEqual(try reader.readString().count, 64)
        XCTAssertTrue(reader.isAtEnd)

        XCTAssertTrue(try SignatureCheck.isValid(signature, for: data, publicKeyBlob: key.publicKeyBlob))
        XCTAssertFalse(
            try SignatureCheck.isValid(signature, for: Data("other data".utf8), publicKeyBlob: key.publicKeyBlob))
        let other = SSHPrivateKey.generateEd25519(comment: "")
        XCTAssertFalse(try SignatureCheck.isValid(signature, for: data, publicKeyBlob: other.publicKeyBlob))
    }

    func testFlagsDoNotMatterForKeysThatAreNotRSA() throws {
        let data = Data("data".utf8)
        let keys = [
            SSHPrivateKey.generateEd25519(comment: ""),
            try SSHPrivateKey(openSSH: KeyFileBuilder.p256().text),
        ]
        for key in keys {
            for flags: UInt32 in [0, 1, 2, 4, 6, 0xffff_ffff] {
                let signature = try key.signature(for: data, flags: flags)
                XCTAssertTrue(
                    try SignatureCheck.isValid(
                        signature, for: data, publicKeyBlob: key.publicKeyBlob,
                        expectedAlgorithm: key.algorithm))
            }
        }
    }

    func testSignsEmptyAndLargeData() throws {
        let keys = [
            SSHPrivateKey.generateEd25519(comment: ""),
            try SSHPrivateKey(openSSH: KeyFileBuilder.p384().text),
        ]
        for key in keys {
            for data in [Data(), Data(repeating: 0x5a, count: 300_000)] {
                let signature = try key.signature(for: data, flags: 0)
                XCTAssertTrue(
                    try SignatureCheck.isValid(signature, for: data, publicKeyBlob: key.publicKeyBlob))
            }
        }
    }

    func testSignatureFlagConstants() {
        XCTAssertEqual(SSHAgentSignatureFlags.rsaSHA256, 2)
        XCTAssertEqual(SSHAgentSignatureFlags.rsaSHA512, 4)
    }

    // MARK: Key files made by hand

    func testReadsKeysOfEveryCurveMadeByCryptoKit() throws {
        let builders: [(KeyFileBuilder, String)] = [
            (.ed25519(), "ssh-ed25519"),
            (.p256(), "ecdsa-sha2-nistp256"),
            (.p384(), "ecdsa-sha2-nistp384"),
            (.p521(), "ecdsa-sha2-nistp521"),
        ]
        for (builder, algorithm) in builders {
            let key = try SSHPrivateKey(openSSH: builder.text)
            XCTAssertEqual(key.algorithm, algorithm)
            XCTAssertEqual(key.publicKeyBlob, builder.publicKeyBlob)
            XCTAssertEqual(key.comment, "made by hand")

            // Several signatures: r and s vary in length from one to the next.
            for round in 0..<16 {
                let data = Data("message \(round)".utf8)
                let signature = try key.signature(for: data, flags: 0)
                XCTAssertTrue(
                    try SignatureCheck.isValid(
                        signature, for: data, publicKeyBlob: builder.publicKeyBlob,
                        expectedAlgorithm: algorithm),
                    "\(algorithm), round \(round)")
                XCTAssertFalse(
                    try SignatureCheck.isValid(
                        signature, for: Data("tampered".utf8), publicKeyBlob: builder.publicKeyBlob))
            }

            // Written back in our own layout and read again.
            let written = key.openSSHRepresentation
            let again = try SSHPrivateKey(openSSH: written)
            XCTAssertEqual(again.publicKeyBlob, builder.publicKeyBlob)
            XCTAssertEqual(again.comment, "made by hand")
            XCTAssertEqual(again.openSSHRepresentation, written)
            // The file body is the same bytes; only the line length differs.
            XCTAssertEqual(try OpenSSHArmor.decode(written), builder.binary)
        }
    }

    /// A private scalar that starts with zero bytes is shorter on disk than
    /// the field of its curve and has to be padded again.
    func testECDSAScalarWithLeadingZeroByte() throws {
        var found: P256.Signing.PrivateKey?
        for _ in 0..<100_000 {
            let candidate = P256.Signing.PrivateKey()
            if candidate.rawRepresentation.first == 0 {
                found = candidate
                break
            }
        }
        let source = try XCTUnwrap(found, "no scalar with a leading zero byte turned up")
        let builder = KeyFileBuilder.p256(source)
        let key = try SSHPrivateKey(openSSH: builder.text)
        XCTAssertEqual(key.publicKeyBlob, builder.publicKeyBlob)
        let data = Data("short scalar".utf8)
        XCTAssertTrue(
            try SignatureCheck.isValid(
                key.signature(for: data, flags: 0), for: data, publicKeyBlob: builder.publicKeyBlob))
        XCTAssertEqual(try OpenSSHArmor.decode(key.openSSHRepresentation), builder.binary)
    }

    // MARK: Passphrases and other formats

    func testPassphraseProtectedKeyIsReportedAsSuch() {
        for cipher in ["aes256-ctr", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "3des-cbc"] {
            var builder = KeyFileBuilder.ed25519()
            builder.cipher = cipher
            builder.kdf = "bcrypt"
            builder.kdfOptions = [0, 0, 0, 16] + [UInt8](repeating: 9, count: 16) + [0, 0, 0, 24]
            assertThrows(.passphraseProtected, builder.text)
        }
    }

    func testPassphraseIsReportedBeforeAnythingElseIsLookedAt() {
        // An encrypted key of a type we do not support, with a private
        // section that is noise, as ciphertext is.
        var builder = KeyFileBuilder.ed25519()
        builder.cipher = "aes256-ctr"
        builder.kdf = "bcrypt"
        builder.publicKeyBlob = KeyFileBuilder.publicBlob(type: "ssh-dss") { $0.writeString([UInt8]([1])) }
        builder.privateFields = (0..<97).map { UInt8(truncatingIfNeeded: $0 &* 31) }
        builder.padding = []
        assertThrows(.passphraseProtected, builder.text)
    }

    func testPassphraseErrorSaysWhatToDo() {
        let message = SSHKeyError.passphraseProtected.localizedDescription
        XCTAssertTrue(message.contains("passphrase"))
        XCTAssertNotEqual(message, SSHKeyError.invalidFormat("x").localizedDescription)
    }

    func testOtherPrivateKeyFormatsAreNamed() {
        let formats: [(String, String)] = [
            ("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n", "PEM RSA"),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nMIIE\n-----END RSA PRIVATE KEY-----\n",
                "PEM RSA"
            ),
            ("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\n-----END EC PRIVATE KEY-----\n", "PEM EC"),
            ("-----BEGIN DSA PRIVATE KEY-----\nMIIBuwIB\n-----END DSA PRIVATE KEY-----\n", "PEM DSA"),
            ("-----BEGIN PRIVATE KEY-----\nMC4CAQAw\n-----END PRIVATE KEY-----\n", "PKCS#8"),
            (
                "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHDBO\n-----END ENCRYPTED PRIVATE KEY-----\n",
                "encrypted PKCS#8"
            ),
            ("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: x\n", "PuTTY"),
            ("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nComment: \"x\"\nP2/56wAA\n", "ssh.com"),
        ]
        for (text, name) in formats {
            assertThrows(.notOpenSSHPrivateKey(detected: name), text)
        }
    }

    func testTextThatIsNoKeyAtAllIsNotRepeatedInTheError() {
        let texts = [
            "", "   \n\n", "hunter2", "sk-live-0123456789abcdefSECRET",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGC8D+EeZB92FSp8CLCs4DCzGnEgVz32kM9LqRLOPz3D comment",
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
            "-----BEGIN OPENSSH PRIVATE KEY----",
        ]
        for text in texts {
            XCTAssertThrowsError(try SSHPrivateKey(openSSH: text)) { error in
                XCTAssertEqual(error as? SSHKeyError, .notOpenSSHPrivateKey(detected: nil))
                let shown = "\(error) \(error.localizedDescription) \(String(reflecting: error))"
                for word in text.split(whereSeparator: \.isWhitespace) where word.count > 5 {
                    XCTAssertFalse(shown.contains(word))
                }
            }
        }
    }

    func testUnsupportedKeyTypeIsNamed() {
        var builder = KeyFileBuilder.ed25519()
        builder.publicKeyBlob = KeyFileBuilder.publicBlob(type: "ssh-dss") { writer in
            for _ in 0..<4 {
                writer.writePositiveInteger([UInt8]([0x7f, 0x01]))
            }
        }
        builder.privateKeyType = "ssh-dss"
        assertThrows(.unsupportedKeyType("ssh-dss"), builder.text)
    }

    // MARK: Text layout

    func testTextLayoutIsTolerant() throws {
        let builder = KeyFileBuilder.ed25519()
        let expected = builder.publicKeyBlob
        let base64 = builder.binary.base64EncodedString()
        let begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
        let end = "-----END OPENSSH PRIVATE KEY-----"
        let variants = [
            builder.text,
            builder.text.replacingOccurrences(of: "\n", with: "\r\n"),
            "\n\n  " + builder.text.replacingOccurrences(of: "\n", with: "  \n\t") + "\n\n",
            "\(begin)\n\(base64)\n\(end)",
            "\(begin)\n\n\(base64.prefix(10))\n\(base64.dropFirst(10))\n\n\(end)\n",
        ]
        for variant in variants {
            XCTAssertEqual(try SSHPrivateKey(openSSH: variant).publicKeyBlob, expected)
        }
    }

    func testBrokenTextIsRejected() {
        let builder = KeyFileBuilder.ed25519()
        let begin = "-----BEGIN OPENSSH PRIVATE KEY-----"
        let end = "-----END OPENSSH PRIVATE KEY-----"
        let base64 = builder.binary.base64EncodedString()
        assertInvalidFormat("\(begin)\n\(base64)\n", "the END line is missing")
        assertInvalidFormat("\(begin)\n", "nothing follows the BEGIN line")
        assertInvalidFormat("\(begin)\n\(end)\n", "no contents")
        assertInvalidFormat("\(begin)\n\(base64)\n\(end)\nsomething else\n", "text after the END line")
        assertInvalidFormat(builder.text + builder.text, "two keys in one text")
        assertInvalidFormat("\(begin)\n\(base64.dropLast(3))\n\(end)\n", "base64 cut short")
        assertInvalidFormat("\(begin)\n\(base64.prefix(20))*\(base64.dropFirst(21))\n\(end)\n", "not base64")
        assertInvalidFormat("\(begin)\nAAAA\n\(end)\n", "too short to be a key")
    }

    func testOversizedTextIsRejectedBeforeItIsDecoded() {
        let huge = "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + String(repeating: "A", count: (1 << 20) + 1) + "\n-----END OPENSSH PRIVATE KEY-----\n"
        assertInvalidFormat(huge)
    }

    // MARK: Structure

    func testEnvelopeErrors() {
        var wrongMagic = KeyFileBuilder.ed25519()
        wrongMagic.magic = Array("openssh-key-v2".utf8) + [0]
        assertInvalidFormat(wrongMagic.text, "magic")

        var noTerminator = KeyFileBuilder.ed25519()
        noTerminator.magic = Array("openssh-key-v1".utf8)
        assertInvalidFormat(noTerminator.text, "magic without its NUL")

        var kdfWithoutCipher = KeyFileBuilder.ed25519()
        kdfWithoutCipher.kdf = "bcrypt"
        assertInvalidFormat(kdfWithoutCipher.text, "KDF without cipher")

        var optionsWithoutKDF = KeyFileBuilder.ed25519()
        optionsWithoutKDF.kdfOptions = [1, 2, 3]
        assertInvalidFormat(optionsWithoutKDF.text, "KDF options without KDF")

        for count: UInt32 in [0, 2, 0xffff_ffff] {
            var builder = KeyFileBuilder.ed25519()
            builder.keyCount = count
            assertInvalidFormat(builder.text, "\(count) keys")
        }

        var trailing = KeyFileBuilder.ed25519()
        trailing.trailing = [0]
        assertInvalidFormat(trailing.text, "bytes after the private section")
    }

    func testPrivateSectionErrors() {
        var checkMismatch = KeyFileBuilder.ed25519()
        checkMismatch.check2 = checkMismatch.check1 &+ 1
        assertInvalidFormat(checkMismatch.text, "check values")

        // A comment of two bytes leaves this section three bytes short of a
        // block, which gives the padding something to get wrong.
        var short = KeyFileBuilder.ed25519()
        short.comment = Array("ab".utf8)
        XCTAssertEqual(short.correctPadding, [1, 2, 3])

        var unaligned = short
        unaligned.padding = []
        assertInvalidFormat(unaligned.text, "length not a multiple of the block size")
        unaligned.padding = [1, 2]
        assertInvalidFormat(unaligned.text, "length not a multiple of the block size")

        let wrongPaddings: [[UInt8]] = [
            [0, 0, 0], [1, 2, 4], [2, 3, 4], [3, 2, 1], [1, 1, 1],
            [1, 2, 3, 4, 5, 6, 7, 8, 10, 10, 11],
            [1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0],
        ]
        for padding in wrongPaddings {
            var builder = short
            builder.padding = padding
            XCTAssertThrowsError(try SSHPrivateKey(openSSH: builder.text), "padding \(padding)") { error in
                XCTAssertEqual(
                    error as? SSHKeyError, .invalidFormat("private key: the padding is wrong"),
                    "padding \(padding)")
            }
        }

        var wrongType = KeyFileBuilder.ed25519()
        wrongType.privateKeyType = "ssh-rsa"
        assertInvalidFormat(wrongType.text, "type differs from the public key")
    }

    func testLongerPaddingIsAcceptedAsOpenSSHDoes() throws {
        var builder = KeyFileBuilder.ed25519()
        // One more block of padding than needed, still counting 1, 2, 3…
        builder.padding = (1...(builder.correctPadding.count + 8)).map { UInt8($0) }
        let key = try SSHPrivateKey(openSSH: builder.text)
        XCTAssertEqual(key.publicKeyBlob, builder.publicKeyBlob)
        // Written back with the shortest padding.
        var minimal = builder
        minimal.padding = nil
        XCTAssertEqual(try OpenSSHArmor.decode(key.openSSHRepresentation), minimal.binary)
    }

    func testEveryTruncationOfAKeyFileIsRejected() {
        for builder in [KeyFileBuilder.ed25519(), .p256(), .p521()] {
            let binary = builder.binary
            for length in 0..<binary.count {
                XCTAssertThrowsError(
                    try SSHPrivateKey(openSSH: KeyFileBuilder.armor(binary.prefix(length))),
                    "cut to \(length) of \(binary.count) bytes")
            }
        }
    }

    /// Flipping bytes of a good file must give a key or an `SSHKeyError`,
    /// never a crash and never an error of some other kind.
    func testDamagedKeyFilesFailCleanly() {
        var generator = SystemRandomNumberGenerator()
        for builder in [KeyFileBuilder.ed25519(), .p256(), .p384(), .p521()] {
            let binary = [UInt8](builder.binary)
            for _ in 0..<400 {
                var damaged = binary
                for _ in 0..<Int.random(in: 1...3, using: &generator) {
                    let index = Int.random(in: 0..<damaged.count, using: &generator)
                    damaged[index] = UInt8.random(in: 0...255, using: &generator)
                }
                do {
                    let key = try SSHPrivateKey(openSSH: KeyFileBuilder.armor(Data(damaged)))
                    // Only the comment, the check values or a byte that was
                    // replaced by itself can change without being noticed.
                    XCTAssertEqual(key.publicKeyBlob, builder.publicKeyBlob)
                } catch {
                    XCTAssertTrue(error is SSHKeyError, "unexpected error \(type(of: error)): \(error)")
                }
            }
        }
    }

    // MARK: Keys whose halves do not belong together

    func testPublicKeyOfAnotherKeyIsRejected() {
        var builder = KeyFileBuilder.ed25519()
        builder.publicKeyBlob = KeyFileBuilder.ed25519().publicKeyBlob
        assertInconsistent(builder.text)

        var ecdsa = KeyFileBuilder.p256()
        ecdsa.publicKeyBlob = KeyFileBuilder.p256().publicKeyBlob
        assertInconsistent(ecdsa.text)
    }

    func testEd25519SeedHasToMatchThePublicKey() {
        let key = Curve25519.Signing.PrivateKey()
        let other = Curve25519.Signing.PrivateKey()
        let publicKey = key.publicKey.rawRepresentation
        let blob = KeyFileBuilder.publicBlob(type: "ssh-ed25519") { $0.writeString(publicKey) }

        // The seed of another key, with the right public key appended.
        var wrongSeed = SSHWireWriter()
        wrongSeed.writeString(publicKey)
        wrongSeed.writeString(other.rawRepresentation + publicKey)
        assertInconsistent(
            KeyFileBuilder(publicKeyBlob: blob, privateKeyType: "ssh-ed25519", privateFields: wrongSeed.bytes).text)

        // The right seed, with another public key appended to it.
        var wrongCopy = SSHWireWriter()
        wrongCopy.writeString(publicKey)
        wrongCopy.writeString(key.rawRepresentation + other.publicKey.rawRepresentation)
        assertInconsistent(
            KeyFileBuilder(publicKeyBlob: blob, privateKeyType: "ssh-ed25519", privateFields: wrongCopy.bytes).text)

        // A secret of the wrong length.
        var short = SSHWireWriter()
        short.writeString(publicKey)
        short.writeString(key.rawRepresentation)
        assertInvalidFormat(
            KeyFileBuilder(publicKeyBlob: blob, privateKeyType: "ssh-ed25519", privateFields: short.bytes).text)
    }

    func testECDSAScalarHasToMatchThePoint() {
        let key = P256.Signing.PrivateKey()
        let point = key.publicKey.x963Representation

        assertInconsistent(
            KeyFileBuilder.ecdsa(
                curve: "nistp256", point: point, scalar: P256.Signing.PrivateKey().rawRepresentation
            ).text)
        // Zero and numbers beyond the order of the curve are no scalars.
        assertInvalidFormat(
            KeyFileBuilder.ecdsa(curve: "nistp256", point: point, scalar: Data()).text, "zero")
        var beyondOrder = KeyFileBuilder.ecdsa(curve: "nistp256", point: point, scalar: Data())
        var fields = SSHWireWriter()
        fields.writeText("nistp256")
        fields.writeString(point)
        fields.writeString([0x00] + [UInt8](repeating: 0xff, count: 32))
        beyondOrder.privateFields = fields.bytes
        assertInvalidFormat(beyondOrder.text, "beyond the order")
        // Longer than the field.
        assertInvalidFormat(
            KeyFileBuilder.ecdsa(
                curve: "nistp256", point: point, scalar: Data([0x01]) + key.rawRepresentation
            ).text, "too long")
        // A scalar of another curve.
        assertInvalidFormat(
            KeyFileBuilder.ecdsa(
                curve: "nistp256", point: point, scalar: P384.Signing.PrivateKey().rawRepresentation
            ).text, "another curve")
    }

    // MARK: Comments

    func testCommentBytes() throws {
        var empty = KeyFileBuilder.ed25519()
        empty.comment = []
        XCTAssertEqual(try SSHPrivateKey(openSSH: empty.text).comment, "")

        var multiline = KeyFileBuilder.ed25519()
        multiline.comment = Array("first\nsecond".utf8)
        let key = try SSHPrivateKey(openSSH: multiline.text)
        XCTAssertEqual(key.comment, "first\nsecond", "the comment is kept as it is in the file")
        XCTAssertFalse(key.authorizedKey.contains("\n"))
        XCTAssertTrue(key.authorizedKey.hasSuffix(" first second"))
        XCTAssertEqual(try OpenSSHArmor.decode(key.openSSHRepresentation), multiline.binary)

        // Not UTF-8: readable, with the offending bytes replaced.
        var latin1 = KeyFileBuilder.ed25519()
        latin1.comment = [0x63, 0x61, 0x66, 0xe9]
        XCTAssertEqual(try SSHPrivateKey(openSSH: latin1.text).comment, "caf\u{fffd}")

        var withNUL = KeyFileBuilder.ed25519()
        withNUL.comment = [0x61, 0x00, 0x62]
        assertInvalidFormat(withNUL.text, "NUL in the comment")
    }

    // MARK: Keeping the secret out of sight

    func testPrintingAKeyShowsNoSecret() throws {
        let source = Curve25519.Signing.PrivateKey()
        let key = try SSHPrivateKey(openSSH: KeyFileBuilder.ed25519(source).text)
        let expected = "SSHPrivateKey(ssh-ed25519 \(key.fingerprint))"
        XCTAssertEqual(String(describing: key), expected)
        XCTAssertEqual(String(reflecting: key), expected)
        XCTAssertEqual("\(key)", expected)

        var dumped = ""
        dump(key, to: &dumped)
        XCTAssertEqual(Mirror(reflecting: key).children.compactMap(\.label), ["algorithm", "fingerprint"])

        let seed = source.rawRepresentation
        let secrets = [
            seed.base64EncodedString(),
            seed.map { String(format: "%02x", $0) }.joined(),
            String(describing: Array(seed)),
            "seed", "scalar", "32 bytes",
        ]
        for shown in [String(describing: key), String(reflecting: key), dumped, "\([key])", "\(Optional(key) as Any)"] {
            for secret in secrets {
                XCTAssertFalse(shown.contains(secret), "\"\(secret)\" appears in: \(shown)")
            }
        }
    }

    func testErrorsShowNothingOfTheKey() {
        let builder = KeyFileBuilder.ed25519()
        let lines = builder.text.split(separator: "\n").filter { !$0.hasPrefix("-----") }
        var damaged: [String] = []
        var badCheck = builder
        badCheck.check2 = 1
        damaged.append(badCheck.text)
        var badPadding = builder
        badPadding.padding = builder.correctPadding.map { _ in 9 }
        XCTAssertFalse(builder.correctPadding.isEmpty)
        damaged.append(badPadding.text)
        var otherPublic = builder
        otherPublic.publicKeyBlob = KeyFileBuilder.ed25519().publicKeyBlob
        damaged.append(otherPublic.text)
        damaged.append(KeyFileBuilder.armor(builder.binary.dropLast(9)))
        damaged.append(builder.text + "trailing")

        for text in damaged {
            XCTAssertThrowsError(try SSHPrivateKey(openSSH: text)) { error in
                let shown = "\(error) \(error.localizedDescription) \(String(reflecting: error))"
                for line in lines {
                    XCTAssertFalse(shown.contains(line))
                    XCTAssertFalse(shown.contains(line.prefix(12)))
                }
            }
        }
    }
}
