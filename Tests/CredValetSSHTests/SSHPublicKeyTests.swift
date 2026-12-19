import CryptoKit
import XCTest

@testable import CredValetSSH

final class SSHPublicKeyTests: XCTestCase {
    /// Public keys of throwaway keys, with the fingerprints `ssh-keygen -l`
    /// printed for them. Their private halves were never kept.
    private let known: [(line: String, algorithm: String, comment: String, fingerprint: String)] = [
        (
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGC8D+EeZB92FSp8CLCs4DCzGnEgVz32kM9LqRLOPz3D ed test comment",
            "ssh-ed25519", "ed test comment", "SHA256:HMGX3pJrFlvavJYDP/b6Nqdjt0i79V1Bqho8aw1jA5g"
        ),
        (
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBKwHVqWGHY554XpUgVBfezDKB4qemduiWLojZFK+gBqrWeyBpmM/SrwxlJixbxdqh1SAmtg5WjanQtx2H7ts53Y= p256",
            "ecdsa-sha2-nistp256", "p256", "SHA256:FfR3D5QDiaAkn5YPMBqRuNigooNhlqRiVPoBFWk7nQw"
        ),
        (
            "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBD4qwgAKsX5iilD9sxxYuPgGOgcGd7YvmyvXHMccGIEVlfeYEgb97eGEFd+5rCJGckgf1Q5DM6A56l0PJmlOSSs2CUHoiBJsv77YRGtJ9OPdIqti3IXyzfRJM3w3k3dMKw== user@host with spaces",
            "ecdsa-sha2-nistp384", "user@host with spaces",
            "SHA256:Uxe0FxzY2LvBAnNU6OuKUXbw+hKBmpJBzb+Iq0kfWoo"
        ),
        (
            "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBACISDxxBdVZOr6tpHDSfqfiW14kCdiSd7C1p9vYjBdc7+Qzg2aT/qI+O5Q2AhoEnlBMgWBB4s+fkI4G9+rqd+V6nAH1bkFrWPPMpyeodxPfBmyvU2N4WNTaBXZC/ol3ZCbzqQL+cs6j1LDXLybaCbfcEnYl3hjpmGm1F90O+W7jf0SwsA==",
            "ecdsa-sha2-nistp521", "", "SHA256:/z+GXd80ZromjcChBCctHYFk4HJqdH/31Cm5AfLfS5U"
        ),
        (
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQD1E4wzeVyMv+WCad3I2VL/YrUuFBnoeQKLzBPl7nBo1032QU35+RdPuPUswEF/6HBK30E7VNF8qLrcTQCnLI5bQxf1NAumAY6oz4ploq6Uri7L6MisEpJwEBD45G3KgH2JaXGj+G3Cguj/W89PeSIa27m8B7ug7AJ/rY+DnMS0ZvMUyYlFuqwJL5t30leGMT2eEqiE9tTZw11A1qByl3NXIiNIUo6LrbW8Kq83Yn1a5seoTB1I/Gddo1dFfmy3ESQYcD0vmKwbs8gh1SzSfotjc1TYJKxVdCGGcoy+KxuhDhDBrBYo0zC0o6qFq3NUPw5X4h2hQgnT0ch5V//KWmnN rsa 2048",
            "ssh-rsa", "rsa 2048", "SHA256:rIJBCdzHW831rPoyketLT5H58fat/MzD1eVQBq1skCg"
        ),
    ]

    private func assertInvalidFormat(
        _ expression: @autoclosure () throws -> SSHPublicKey, file: StaticString = #filePath,
        line: UInt = #line
    ) {
        XCTAssertThrowsError(try expression(), file: file, line: line) { error in
            guard case SSHKeyError.invalidFormat = error else {
                return XCTFail("expected invalidFormat, got \(error)", file: file, line: line)
            }
        }
    }

    private func rsaBlob(exponent: [UInt8], modulus: [UInt8]) -> Data {
        var writer = SSHWireWriter()
        writer.writeText("ssh-rsa")
        writer.writePositiveInteger(exponent)
        writer.writePositiveInteger(modulus)
        return writer.data
    }

    /// A modulus of `bits` bits. Not a product of two primes, which a
    /// public key cannot be checked for anyway.
    private func modulus(bits: Int) -> [UInt8] {
        var bytes = [UInt8](repeating: 0xa5, count: (bits + 7) / 8)
        let topBits = bits % 8 == 0 ? 8 : bits % 8
        bytes[0] = UInt8(1) << UInt8(topBits - 1)
        bytes[bytes.count - 1] |= 1
        return bytes
    }

    // MARK: Known answers

    func testReadsAuthorizedKeyLinesOfEveryType() throws {
        for expected in known {
            let key = try SSHPublicKey(authorizedKey: expected.line)
            XCTAssertEqual(key.algorithm, expected.algorithm)
            XCTAssertEqual(key.comment, expected.comment)
            XCTAssertEqual(key.fingerprint, expected.fingerprint)
            XCTAssertEqual(key.authorizedKey, expected.line, "the line is written back as it was read")
            XCTAssertEqual(key.description, "SSHPublicKey(\(expected.algorithm) \(expected.fingerprint))")

            let fields = expected.line.split(separator: " ")
            XCTAssertEqual(key.blob, Data(base64Encoded: String(fields[1])))

            // The same key from its wire format alone.
            let fromBlob = try SSHPublicKey(blob: key.blob)
            XCTAssertEqual(fromBlob.blob, key.blob)
            XCTAssertEqual(fromBlob.algorithm, expected.algorithm)
            XCTAssertEqual(fromBlob.comment, "")
            XCTAssertEqual(fromBlob.fingerprint, expected.fingerprint)
            XCTAssertEqual(fromBlob.authorizedKey, fields[0] + " " + fields[1])
        }
    }

    func testFingerprintIsTheUnpaddedBase64OfSHA256() throws {
        let key = try SSHPublicKey(authorizedKey: known[0].line)
        let digest = Data(SHA256.hash(data: key.blob)).base64EncodedString()
        XCTAssertTrue(digest.hasSuffix("="))
        XCTAssertEqual(key.fingerprint, "SHA256:" + digest.dropLast())
    }

    // MARK: Lines

    func testLineLayoutIsTolerant() throws {
        let parts = known[0].line.split(separator: " ", maxSplits: 2).map(String.init)
        let variants = [
            "\(parts[0]) \(parts[1]) \(parts[2])\n",
            "\(parts[0]) \(parts[1]) \(parts[2])\r\n",
            "  \(parts[0])\t\(parts[1])   \(parts[2])  ",
            "\n\(parts[0]) \(parts[1])\t\(parts[2])\n\n",
        ]
        for variant in variants {
            let key = try SSHPublicKey(authorizedKey: variant)
            XCTAssertEqual(key.comment, "ed test comment")
            XCTAssertEqual(key.fingerprint, known[0].fingerprint)
        }
        // Blanks inside the comment are part of it.
        let spaced = try SSHPublicKey(authorizedKey: "\(parts[0]) \(parts[1]) a  b\tc")
        XCTAssertEqual(spaced.comment, "a  b\tc")
        XCTAssertEqual(try SSHPublicKey(authorizedKey: "\(parts[0]) \(parts[1])").comment, "")
    }

    func testRejectsLinesThatAreNotOnePublicKey() {
        let parts = known[0].line.split(separator: " ").map(String.init)
        assertInvalidFormat(try SSHPublicKey(authorizedKey: ""))
        assertInvalidFormat(try SSHPublicKey(authorizedKey: "  \n"))
        assertInvalidFormat(try SSHPublicKey(authorizedKey: parts[0]))
        assertInvalidFormat(try SSHPublicKey(authorizedKey: "\(parts[0]) "))
        assertInvalidFormat(try SSHPublicKey(authorizedKey: "\(parts[0]) not*base64"))
        assertInvalidFormat(try SSHPublicKey(authorizedKey: "\(parts[0]) \(parts[1].dropLast(2))"))
        assertInvalidFormat(try SSHPublicKey(authorizedKey: known[0].line + "\n" + known[1].line))
        // Options in front of the key, as authorized_keys allows.
        assertInvalidFormat(try SSHPublicKey(authorizedKey: "command=\"date\" " + known[0].line))
        assertInvalidFormat(try SSHPublicKey(authorizedKey: "-----BEGIN OPENSSH PRIVATE KEY-----"))
    }

    func testRejectsALineWhoseTypeDoesNotMatchItsData() {
        let ed25519 = known[0].line.split(separator: " ").map(String.init)
        assertInvalidFormat(try SSHPublicKey(authorizedKey: "ssh-rsa \(ed25519[1])"))
        assertInvalidFormat(try SSHPublicKey(authorizedKey: "ecdsa-sha2-nistp256 \(ed25519[1])"))
    }

    func testNamesUnsupportedKeyTypes() {
        for type in [
            "ssh-dss", "sk-ssh-ed25519@openssh.com", "ssh-ed25519-cert-v01@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
        ] {
            var writer = SSHWireWriter()
            writer.writeText(type)
            writer.writeString([UInt8](repeating: 1, count: 32))
            XCTAssertThrowsError(try SSHPublicKey(blob: writer.data)) { error in
                XCTAssertEqual(error as? SSHKeyError, .unsupportedKeyType(type))
            }
            let line = "\(type) \(writer.data.base64EncodedString()) somebody@example"
            XCTAssertThrowsError(try SSHPublicKey(authorizedKey: line)) { error in
                XCTAssertEqual(error as? SSHKeyError, .unsupportedKeyType(type))
            }
        }
    }

    /// Somebody pastes the wrong thing where a public key belongs. The
    /// error must not repeat it: it may be a secret.
    func testErrorsDoNotRepeatTextThatIsNotAPublicKey() {
        let pasted = [
            "sk-live-0123456789abcdefSECRET",
            "sk-live-0123456789abcdefSECRET more words",
            "hunter2",
            "ssh-ed25519 hunter2",
            "password: correct-horse-battery-staple",
            "c2VjcmV0LXZhbHVl c2VjcmV0LXZhbHVl",
        ]
        for text in pasted {
            XCTAssertThrowsError(try SSHPublicKey(authorizedKey: text)) { error in
                let shown = "\(error) \(error.localizedDescription) \(String(reflecting: error))"
                for word in text.split(separator: " ") where word != "ssh-ed25519" {
                    XCTAssertFalse(shown.contains(word), "the error repeats \"\(word)\"")
                }
            }
        }
    }

    func testAuthorizedKeyIsAlwaysOneLine() throws {
        let blob = try SSHPublicKey(authorizedKey: known[0].line).blob
        let hostile = "me@host\nssh-ed25519 AAAAinjected attacker\r\n\u{2028}x\u{0}y\tz"
        let key = try SSHPublicKey(blob: blob, comment: hostile)
        XCTAssertEqual(key.comment, hostile, "the comment itself is kept as given")
        let line = key.authorizedKey
        XCTAssertFalse(line.contains(where: \.isNewline))
        XCTAssertFalse(line.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7f })
        XCTAssertEqual(line.split(separator: "\n").count, 1)
        XCTAssertTrue(line.hasPrefix(known[0].line.split(separator: " ")[0...1].joined(separator: " ")))
        XCTAssertTrue(line.hasSuffix("me@host ssh-ed25519 AAAAinjected attacker   x y z"))

        // Reading the line back gives the same key and a tidy comment.
        let again = try SSHPublicKey(authorizedKey: line)
        XCTAssertEqual(again.blob, blob)

        XCTAssertEqual(try SSHPublicKey(blob: blob, comment: " \n ").authorizedKey.last, "D")
    }

    // MARK: Wire format

    func testEveryTruncationOfAKeyIsRejected() throws {
        for expected in known {
            let blob = try SSHPublicKey(authorizedKey: expected.line).blob
            for length in 0..<blob.count {
                XCTAssertThrowsError(
                    try SSHPublicKey(blob: blob.prefix(length)),
                    "\(expected.algorithm) cut to \(length) bytes")
            }
        }
    }

    func testTrailingBytesAreRejected() throws {
        for expected in known {
            let blob = try SSHPublicKey(authorizedKey: expected.line).blob
            assertInvalidFormat(try SSHPublicKey(blob: blob + Data([0])))
            assertInvalidFormat(try SSHPublicKey(blob: blob + blob))
        }
    }

    func testRejectsAnOversizedBlobAndGarbage() {
        assertInvalidFormat(try SSHPublicKey(blob: Data(repeating: 0, count: 1 << 20)))
        assertInvalidFormat(try SSHPublicKey(blob: Data()))
        assertInvalidFormat(try SSHPublicKey(blob: Data([0xff, 0xff, 0xff, 0xff])))
        // A type name that is not printable text.
        assertInvalidFormat(try SSHPublicKey(blob: Data([0, 0, 0, 3, 0x01, 0x02, 0x03, 0, 0, 0, 0])))
        assertInvalidFormat(try SSHPublicKey(blob: Data([0, 0, 0, 0])))
        // A type name longer than any real one.
        var writer = SSHWireWriter()
        writer.writeText(String(repeating: "a", count: 65))
        assertInvalidFormat(try SSHPublicKey(blob: writer.data))
    }

    func testEd25519KeyHasToBe32Bytes() {
        for length in [0, 31, 33, 64] {
            var writer = SSHWireWriter()
            writer.writeText("ssh-ed25519")
            writer.writeString([UInt8](repeating: 7, count: length))
            assertInvalidFormat(try SSHPublicKey(blob: writer.data))
        }
    }

    func testECDSAPointHasToBeOnItsCurve() throws {
        let key = P256.Signing.PrivateKey().publicKey
        func blob(type: String = "ecdsa-sha2-nistp256", curve: String = "nistp256", point: Data) -> Data {
            var writer = SSHWireWriter()
            writer.writeText(type)
            writer.writeText(curve)
            writer.writeString(point)
            return writer.data
        }
        let point = key.x963Representation
        XCTAssertEqual(try SSHPublicKey(blob: blob(point: point)).algorithm, "ecdsa-sha2-nistp256")

        // The curve named twice has to agree.
        assertInvalidFormat(try SSHPublicKey(blob: blob(curve: "nistp384", point: point)))
        assertInvalidFormat(try SSHPublicKey(blob: blob(type: "ecdsa-sha2-nistp384", point: point)))
        // Not on the curve.
        var moved = point
        moved[moved.index(before: moved.endIndex)] ^= 0x01
        assertInvalidFormat(try SSHPublicKey(blob: blob(point: moved)))
        // Compressed points are not accepted, as in OpenSSH.
        let compressed = Data([0x02]) + point.dropFirst().prefix(32)
        assertInvalidFormat(try SSHPublicKey(blob: blob(point: compressed)))
        var wrongMarker = point
        wrongMarker[wrongMarker.startIndex] = 0x02
        assertInvalidFormat(try SSHPublicKey(blob: blob(point: wrongMarker)))
        // Wrong length, and the point at infinity.
        assertInvalidFormat(try SSHPublicKey(blob: blob(point: point.dropLast())))
        assertInvalidFormat(try SSHPublicKey(blob: blob(point: point + Data([0]))))
        assertInvalidFormat(try SSHPublicKey(blob: blob(point: Data([0x00]))))
        assertInvalidFormat(try SSHPublicKey(blob: blob(point: Data())))
        assertInvalidFormat(try SSHPublicKey(blob: blob(point: Data([0x04]) + Data(repeating: 0, count: 64))))
    }

    func testAcceptsCryptoKitKeysOnAllThreeCurves() throws {
        func blob(curve: String, point: Data) -> Data {
            var writer = SSHWireWriter()
            writer.writeText("ecdsa-sha2-" + curve)
            writer.writeText(curve)
            writer.writeString(point)
            return writer.data
        }
        let p256 = blob(curve: "nistp256", point: P256.Signing.PrivateKey().publicKey.x963Representation)
        let p384 = blob(curve: "nistp384", point: P384.Signing.PrivateKey().publicKey.x963Representation)
        let p521 = blob(curve: "nistp521", point: P521.Signing.PrivateKey().publicKey.x963Representation)
        XCTAssertEqual(try SSHPublicKey(blob: p256).blob, p256)
        XCTAssertEqual(try SSHPublicKey(blob: p384).blob, p384)
        XCTAssertEqual(try SSHPublicKey(blob: p521).blob, p521)
        XCTAssertEqual(try SSHPublicKey(blob: p521).algorithm, "ecdsa-sha2-nistp521")
    }

    func testRSAKeySizeLimits() throws {
        let exponent: [UInt8] = [0x01, 0x00, 0x01]
        XCTAssertEqual(
            try SSHPublicKey(blob: rsaBlob(exponent: exponent, modulus: modulus(bits: 1024))).algorithm,
            "ssh-rsa")
        XCTAssertNoThrow(try SSHPublicKey(blob: rsaBlob(exponent: exponent, modulus: modulus(bits: 16384))))
        assertInvalidFormat(try SSHPublicKey(blob: rsaBlob(exponent: exponent, modulus: modulus(bits: 1023))))
        assertInvalidFormat(try SSHPublicKey(blob: rsaBlob(exponent: exponent, modulus: modulus(bits: 512))))
        assertInvalidFormat(try SSHPublicKey(blob: rsaBlob(exponent: exponent, modulus: modulus(bits: 16385))))
        assertInvalidFormat(try SSHPublicKey(blob: rsaBlob(exponent: exponent, modulus: [])))
    }

    func testRSANumbersHaveToBeUsable() {
        let good = modulus(bits: 2048)
        var even = good
        even[even.count - 1] &= 0xfe
        assertInvalidFormat(try SSHPublicKey(blob: rsaBlob(exponent: [0x01, 0x00, 0x01], modulus: even)))
        assertInvalidFormat(try SSHPublicKey(blob: rsaBlob(exponent: [], modulus: good)))
        assertInvalidFormat(try SSHPublicKey(blob: rsaBlob(exponent: [0x01], modulus: good)))
        assertInvalidFormat(try SSHPublicKey(blob: rsaBlob(exponent: [0x01, 0x00, 0x00], modulus: good)))
        // An exponent as long as the modulus.
        assertInvalidFormat(try SSHPublicKey(blob: rsaBlob(exponent: good, modulus: good)))
        XCTAssertNoThrow(try SSHPublicKey(blob: rsaBlob(exponent: [0x03], modulus: good)))
    }

    func testNegativeRSANumbersAreRejected() {
        var writer = SSHWireWriter()
        writer.writeText("ssh-rsa")
        writer.writeString([UInt8]([0x01, 0x00, 0x01]))
        // The top bit is set and no zero byte precedes it: a negative number.
        writer.writeString(modulus(bits: 2048))
        assertInvalidFormat(try SSHPublicKey(blob: writer.data))
    }

    func testBlobIsCanonicalEvenIfTheInputWasNot() throws {
        let modulus = modulus(bits: 2048)
        let canonical = rsaBlob(exponent: [0x01, 0x00, 0x01], modulus: modulus)
        // The same numbers with redundant zero bytes in front.
        var writer = SSHWireWriter()
        writer.writeText("ssh-rsa")
        writer.writeString([UInt8]([0x00, 0x00, 0x01, 0x00, 0x01]))
        writer.writeString([0x00, 0x00, 0x00] + modulus)
        XCTAssertNotEqual(writer.data, canonical)

        let key = try SSHPublicKey(blob: writer.data)
        XCTAssertEqual(key.blob, canonical)
        XCTAssertEqual(key.fingerprint, try SSHPublicKey(blob: canonical).fingerprint)
    }
}
