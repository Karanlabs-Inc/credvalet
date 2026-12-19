import CryptoKit
import Foundation
import Security
import XCTest

@testable import CredValetSSH

// MARK: - Keys made by ssh-keygen

/// Keys made by `ssh-keygen` when a test first asks for them.
final class GeneratedKeys {
    struct Specification {
        let name: String
        let arguments: [String]
        let algorithm: String

        static let ed25519 = Specification(
            name: "ed25519", arguments: ["-t", "ed25519"], algorithm: "ssh-ed25519")
        static let ecdsa256 = Specification(
            name: "ecdsa256", arguments: ["-t", "ecdsa", "-b", "256"],
            algorithm: "ecdsa-sha2-nistp256")
        static let ecdsa384 = Specification(
            name: "ecdsa384", arguments: ["-t", "ecdsa", "-b", "384"],
            algorithm: "ecdsa-sha2-nistp384")
        static let ecdsa521 = Specification(
            name: "ecdsa521", arguments: ["-t", "ecdsa", "-b", "521"],
            algorithm: "ecdsa-sha2-nistp521")
        static let rsa2048 = Specification(
            name: "rsa2048", arguments: ["-t", "rsa", "-b", "2048"], algorithm: "ssh-rsa")
        static let rsa3072 = Specification(
            name: "rsa3072", arguments: ["-t", "rsa", "-b", "3072"], algorithm: "ssh-rsa")
        static let rsa4096 = Specification(
            name: "rsa4096", arguments: ["-t", "rsa", "-b", "4096"], algorithm: "ssh-rsa")
    }

    struct Entry {
        let name: String
        let algorithm: String
        let comment: String
        let privateKeyPath: String
        let publicKeyPath: String

        func privateKeyText() throws -> String {
            try String(contentsOfFile: privateKeyPath, encoding: .utf8)
        }

        func parsed() throws -> SSHPrivateKey {
            try SSHPrivateKey(openSSH: privateKeyText())
        }
    }

    let directory: TemporaryDirectory
    private(set) var entries: [Entry] = []

    init(_ specifications: [Specification]) throws {
        directory = try TemporaryDirectory()
        do {
            for specification in specifications {
                let path = directory.file(specification.name)
                let comment = "credvalet test \(specification.name)"
                let result = try SSHTools.run(
                    SSHTools.keygen,
                    ["-q"] + specification.arguments + ["-N", "", "-C", comment, "-f", path],
                    in: directory)
                guard result.succeeded else {
                    throw CocoaError(.fileWriteUnknown, userInfo: [NSDebugDescriptionErrorKey: result.standardError])
                }
                entries.append(
                    Entry(
                        name: specification.name, algorithm: specification.algorithm,
                        comment: comment, privateKeyPath: path, publicKeyPath: path + ".pub"))
            }
        } catch {
            directory.remove()
            throw error
        }
    }

    func remove() {
        directory.remove()
    }
}

// MARK: - Checking signatures

/// Verifies SSH signatures with CryptoKit and Security directly, sharing
/// only the wire reader with the code under test.
enum SignatureCheck {
    struct Unsupported: Error {}

    /// Whether `signature` (an SSH signature blob) is a signature of `data`
    /// by the key in `publicKeyBlob`. `expectedAlgorithm`, if given, must
    /// be the algorithm named in the signature.
    static func isValid(
        _ signature: Data, for data: Data, publicKeyBlob: Data, expectedAlgorithm: String? = nil
    ) throws -> Bool {
        var signatureReader = SSHWireReader(signature)
        let signatureAlgorithm = try signatureReader.readText()
        let rawSignature = try signatureReader.readString()
        try signatureReader.expectEnd()
        if let expectedAlgorithm, expectedAlgorithm != signatureAlgorithm {
            return false
        }

        var keyReader = SSHWireReader(publicKeyBlob)
        let keyType = try keyReader.readText()
        switch keyType {
        case "ssh-ed25519":
            guard signatureAlgorithm == keyType, rawSignature.count == 64 else { return false }
            let key = try Curve25519.Signing.PublicKey(rawRepresentation: keyReader.readString())
            return key.isValidSignature(rawSignature, for: data)

        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            guard signatureAlgorithm == keyType else { return false }
            _ = try keyReader.readText()
            let point = try keyReader.readString()
            var numbers = SSHWireReader(rawSignature)
            let r = try numbers.readPositiveInteger()
            let s = try numbers.readPositiveInteger()
            try numbers.expectEnd()
            func padded(_ value: Data, to length: Int) -> Data {
                Data(repeating: 0, count: max(0, length - value.count)) + value
            }
            switch keyType {
            case "ecdsa-sha2-nistp256":
                let raw = padded(r, to: 32) + padded(s, to: 32)
                return try P256.Signing.PublicKey(x963Representation: point)
                    .isValidSignature(P256.Signing.ECDSASignature(rawRepresentation: raw), for: data)
            case "ecdsa-sha2-nistp384":
                let raw = padded(r, to: 48) + padded(s, to: 48)
                return try P384.Signing.PublicKey(x963Representation: point)
                    .isValidSignature(P384.Signing.ECDSASignature(rawRepresentation: raw), for: data)
            default:
                let raw = padded(r, to: 66) + padded(s, to: 66)
                return try P521.Signing.PublicKey(x963Representation: point)
                    .isValidSignature(P521.Signing.ECDSASignature(rawRepresentation: raw), for: data)
            }

        case "ssh-rsa":
            let algorithm: SecKeyAlgorithm
            switch signatureAlgorithm {
            case "rsa-sha2-256": algorithm = .rsaSignatureMessagePKCS1v15SHA256
            case "rsa-sha2-512": algorithm = .rsaSignatureMessagePKCS1v15SHA512
            default: return false
            }
            let exponent = try keyReader.readPositiveInteger()
            let modulus = try keyReader.readPositiveInteger()
            guard rawSignature.count == modulus.count else { return false }
            let der = DER.sequence([DER.integer(modulus), DER.integer(exponent)])
            let attributes: [CFString: Any] = [
                kSecAttrKeyType: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass: kSecAttrKeyClassPublic,
            ]
            guard
                let key = SecKeyCreateWithData(Data(der) as CFData, attributes as CFDictionary, nil)
            else {
                throw Unsupported()
            }
            return SecKeyVerifySignature(key, algorithm, data as CFData, rawSignature as CFData, nil)

        default:
            throw Unsupported()
        }
    }
}

/// The signature file format of `ssh-keygen -Y` (OpenSSH's
/// `PROTOCOL.sshsig`), so that `ssh-keygen` can judge a signature this
/// module made without an agent in between.
enum SSHSIG {
    private static let magic = Array("SSHSIG".utf8)

    /// What gets signed for `message`.
    static func signedData(namespace: String, message: Data) -> Data {
        var writer = SSHWireWriter()
        writer.writeBytes(magic)
        writer.writeText(namespace)
        writer.writeString([UInt8]())
        writer.writeText("sha512")
        writer.writeString(Data(SHA512.hash(data: message)))
        return writer.data
    }

    /// The signature file for a signature of `signedData(namespace:message:)`.
    static func file(publicKeyBlob: Data, namespace: String, signature: Data) -> Data {
        var writer = SSHWireWriter()
        writer.writeBytes(magic)
        writer.writeUInt32(1)
        writer.writeString(publicKeyBlob)
        writer.writeText(namespace)
        writer.writeString([UInt8]())
        writer.writeText("sha512")
        writer.writeString(signature)
        let encoded = writer.data.base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed])
        return Data(("-----BEGIN SSH SIGNATURE-----\n" + encoded + "\n-----END SSH SIGNATURE-----\n").utf8)
    }
}

// MARK: - Key files made by hand

/// Builds `openssh-key-v1` text piece by piece, so that tests can make
/// files that are wrong in one specific way.
struct KeyFileBuilder {
    var magic = Array("openssh-key-v1".utf8) + [0]
    var cipher = "none"
    var kdf = "none"
    var kdfOptions: [UInt8] = []
    var keyCount: UInt32 = 1
    var publicKeyBlob: Data
    var check1: UInt32 = 0x1234_5678
    var check2: UInt32 = 0x1234_5678
    /// The key type as it appears in the private section.
    var privateKeyType: String
    /// The key-specific fields of the private section.
    var privateFields: [UInt8]
    var comment: [UInt8] = Array("made by hand".utf8)
    /// Nil for correct padding.
    var padding: [UInt8]?
    var trailing: [UInt8] = []

    /// The private section up to and including the comment.
    private var unpaddedSection: [UInt8] {
        var section = SSHWireWriter()
        section.writeUInt32(check1)
        section.writeUInt32(check2)
        section.writeText(privateKeyType)
        section.writeBytes(privateFields)
        section.writeString(comment)
        return section.bytes
    }

    /// The padding a correct file ends with: 1, 2, 3 and so on, up to a
    /// multiple of eight bytes.
    var correctPadding: [UInt8] {
        let missing = (8 - unpaddedSection.count % 8) % 8
        return (0..<missing).map { UInt8($0 + 1) }
    }

    var binary: Data {
        let section = unpaddedSection + (padding ?? correctPadding)
        var file = SSHWireWriter()
        file.writeBytes(magic)
        file.writeText(cipher)
        file.writeText(kdf)
        file.writeString(kdfOptions)
        file.writeUInt32(keyCount)
        file.writeString(publicKeyBlob)
        file.writeString(section)
        file.writeBytes(trailing)
        return file.data
    }

    var text: String {
        KeyFileBuilder.armor(binary)
    }

    static func armor(_ binary: Data) -> String {
        let encoded = binary.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + encoded + "\n-----END OPENSSH PRIVATE KEY-----\n"
    }

    static func publicBlob(type: String, _ fields: (inout SSHWireWriter) -> Void) -> Data {
        var writer = SSHWireWriter()
        writer.writeText(type)
        fields(&writer)
        return writer.data
    }

    /// A correct Ed25519 key file for a key made by CryptoKit.
    static func ed25519(_ key: Curve25519.Signing.PrivateKey = .init()) -> KeyFileBuilder {
        let publicKey = key.publicKey.rawRepresentation
        var fields = SSHWireWriter()
        fields.writeString(publicKey)
        fields.writeString(key.rawRepresentation + publicKey)
        return KeyFileBuilder(
            publicKeyBlob: publicBlob(type: "ssh-ed25519") { $0.writeString(publicKey) },
            privateKeyType: "ssh-ed25519", privateFields: fields.bytes)
    }

    /// A correct ECDSA key file from a curve name, an uncompressed point
    /// and a private scalar.
    static func ecdsa(curve: String, point: Data, scalar: Data) -> KeyFileBuilder {
        let type = "ecdsa-sha2-" + curve
        var fields = SSHWireWriter()
        fields.writeText(curve)
        fields.writeString(point)
        fields.writePositiveInteger(scalar)
        return KeyFileBuilder(
            publicKeyBlob: publicBlob(type: type) {
                $0.writeText(curve)
                $0.writeString(point)
            },
            privateKeyType: type, privateFields: fields.bytes)
    }

    /// A correct RSA key file, if the numbers are those of one key.
    static func rsa(_ numbers: RSANumbers) -> KeyFileBuilder {
        var fields = SSHWireWriter()
        for number in [numbers.n, numbers.e, numbers.d, numbers.iqmp, numbers.p, numbers.q] {
            fields.writePositiveInteger(number)
        }
        return KeyFileBuilder(
            publicKeyBlob: publicBlob(type: "ssh-rsa") {
                $0.writePositiveInteger(numbers.e)
                $0.writePositiveInteger(numbers.n)
            },
            privateKeyType: "ssh-rsa", privateFields: fields.bytes)
    }

    static func p256(_ key: P256.Signing.PrivateKey = .init()) -> KeyFileBuilder {
        ecdsa(curve: "nistp256", point: key.publicKey.x963Representation, scalar: key.rawRepresentation)
    }

    static func p384(_ key: P384.Signing.PrivateKey = .init()) -> KeyFileBuilder {
        ecdsa(curve: "nistp384", point: key.publicKey.x963Representation, scalar: key.rawRepresentation)
    }

    static func p521(_ key: P521.Signing.PrivateKey = .init()) -> KeyFileBuilder {
        ecdsa(curve: "nistp521", point: key.publicKey.x963Representation, scalar: key.rawRepresentation)
    }
}

/// The numbers of an RSA private key, each a magnitude, most significant
/// byte first. Tests change one of them and expect the key to be refused.
struct RSANumbers {
    var n: Data
    var e: Data
    var d: Data
    var iqmp: Data
    var p: Data
    var q: Data

    /// Takes the numbers out of an unencrypted key file.
    init(openSSH text: String) throws {
        let envelope = try OpenSSHKeyEnvelope(OpenSSHArmor.decode(text))
        var reader = SSHWireReader(envelope.privateSection)
        _ = try reader.readUInt32()
        _ = try reader.readUInt32()
        _ = try reader.readText()
        n = try reader.readPositiveInteger()
        e = try reader.readPositiveInteger()
        d = try reader.readPositiveInteger()
        iqmp = try reader.readPositiveInteger()
        p = try reader.readPositiveInteger()
        q = try reader.readPositiveInteger()
    }

    /// `number` with its lowest bit but one flipped: still odd if it was.
    static func nudged(_ number: Data) -> Data {
        var bytes = [UInt8](number)
        guard let last = bytes.indices.last else { return Data([2]) }
        bytes[last] ^= 0x02
        return Data(bytes)
    }

    static func product(_ a: Data, _ b: Data) -> Data {
        Data(BigUInt(bigEndian: a).multiplied(by: BigUInt(bigEndian: b)).bigEndianBytes)
    }
}
