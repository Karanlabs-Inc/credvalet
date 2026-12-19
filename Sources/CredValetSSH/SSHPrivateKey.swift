import CryptoKit
import Foundation

/// Flag bits of an ssh-agent sign request (`SSH_AGENT_RSA_SHA2_*`). They
/// choose the hash of an RSA signature and mean nothing for other key types.
public enum SSHAgentSignatureFlags {
    /// Sign with `rsa-sha2-256`.
    public static let rsaSHA256: UInt32 = RSASignatureHash.sha256Flag
    /// Sign with `rsa-sha2-512`.
    public static let rsaSHA512: UInt32 = RSASignatureHash.sha512Flag
}

/// A parsed SSH private key that can sign.
///
/// Supported types are `ssh-ed25519`, `ecdsa-sha2-nistp256`,
/// `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521` and `ssh-rsa`.
///
/// The only way to get the secret out of a value is
/// `openSSHRepresentation`, which exists so the vault can store the key.
/// Printing or dumping a value shows the key type and fingerprint only.
public struct SSHPrivateKey: Sendable {
    /// Both halves of a key pair. One case per key type, so a public half
    /// can never be combined with the secret of another type.
    fileprivate enum KeyPair: Sendable {
        /// `publicKey` and `seed` are 32 bytes each.
        case ed25519(publicKey: Data, seed: Data)
        /// `scalar` has the length of the curve's field.
        case ecdsa(curve: SSHECDSACurve, point: Data, scalar: Data)
        case rsa(parameters: RSAPrivateKeyParameters, signer: RSASigner)
    }

    private let keyPair: KeyPair

    /// Two copies of this number open the private section of the file. It
    /// carries no meaning for an unencrypted key and is kept so that a key
    /// written back is the same text it was read from.
    private let checkValue: UInt32

    /// The public half of the key, with the key's comment.
    public let publicKey: SSHPublicKey

    private init(keyPair: KeyPair, comment: String, checkValue: UInt32) {
        self.keyPair = keyPair
        self.checkValue = checkValue
        self.publicKey = SSHPublicKey(material: keyPair.publicMaterial, comment: comment)
    }

    /// Reads an unencrypted private key in OpenSSH's own format, the one
    /// `ssh-keygen` writes: `-----BEGIN OPENSSH PRIVATE KEY-----`.
    ///
    /// The key is checked as well as parsed: the public key stored in the
    /// file has to be the public key of the private key.
    ///
    /// - Throws: `SSHKeyError.passphraseProtected` for an encrypted key,
    ///   `SSHKeyError.notOpenSSHPrivateKey` for other formats,
    ///   `SSHKeyError.unsupportedKeyType`, `SSHKeyError.invalidFormat` or
    ///   `SSHKeyError.inconsistentKey` otherwise. No error contains any
    ///   part of the key.
    public init(openSSH text: String) throws {
        let envelope = try OpenSSHKeyEnvelope(OpenSSHArmor.decode(text))
        let declared = try SSHPublicKeyMaterial(blob: envelope.publicKeyBlob)
        self = try SSHWireError.asKeyError("private key") {
            var reader = SSHWireReader(envelope.privateSection)
            let checkValue = try reader.readUInt32()
            guard try reader.readUInt32() == checkValue else {
                throw SSHKeyError.invalidFormat("private key: the check values differ")
            }
            // Compared, not quoted: these bytes are from the secret part.
            let type = try reader.readString(maximumLength: SSHLimits.maximumNameLength)
            guard type.elementsEqual(declared.algorithm.utf8) else {
                throw SSHKeyError.invalidFormat("private key: the key type differs from the public key")
            }
            let keyPair = try KeyPair.read(like: declared, from: &reader)
            let comment = try reader.readString()
            guard !comment.contains(0) else {
                throw SSHKeyError.invalidFormat("private key: the comment contains a NUL byte")
            }
            try SSHPrivateKey.readPadding(from: &reader)
            guard keyPair.publicMaterial == declared else {
                throw SSHKeyError.inconsistentKey(
                    "the public key in the file does not belong to the private key")
            }
            return SSHPrivateKey(
                keyPair: keyPair,
                comment: String(decoding: comment, as: UTF8.self),
                checkValue: checkValue)
        }
    }

    /// Creates a new Ed25519 key.
    ///
    /// The comment is stored as one line of at most 1024 bytes of UTF-8:
    /// control characters become spaces, blanks at either end are dropped,
    /// and what does not fit is cut off.
    public static func generateEd25519(comment: String) -> SSHPrivateKey {
        let key = Curve25519.Signing.PrivateKey()
        return SSHPrivateKey(
            keyPair: .ed25519(
                publicKey: key.publicKey.rawRepresentation, seed: key.rawRepresentation),
            comment: SSHKeyComment.label(
                comment, maximumLength: SSHLimits.maximumGeneratedCommentLength),
            checkValue: UInt32.random(in: UInt32.min...UInt32.max))
    }

    /// Name of the key type: `"ssh-ed25519"`, `"ecdsa-sha2-nistp256"`,
    /// `"ecdsa-sha2-nistp384"`, `"ecdsa-sha2-nistp521"` or `"ssh-rsa"`.
    public var algorithm: String { publicKey.algorithm }

    /// The label stored with the key.
    public var comment: String { publicKey.comment }

    /// The public key in SSH wire format, as an agent lists it.
    public var publicKeyBlob: Data { publicKey.blob }

    /// The public key as one line for `authorized_keys`:
    /// `"ssh-ed25519 AAAA… comment"`.
    public var authorizedKey: String { publicKey.authorizedKey }

    /// The SHA-256 fingerprint of the public key: `"SHA256:…"`.
    public var fingerprint: String { publicKey.fingerprint }

    /// The key as unencrypted OpenSSH private key text, for storage in the
    /// vault. This is the secret: never log it, never return it to a client.
    ///
    /// Reading the result gives back the same key, and a key that was read
    /// from a file `ssh-keygen` wrote is written back identically.
    public var openSSHRepresentation: String {
        var section = SSHWireWriter()
        section.writeUInt32(checkValue)
        section.writeUInt32(checkValue)
        section.writeText(algorithm)
        switch keyPair {
        case .ed25519(let publicKey, let seed):
            section.writeString(publicKey)
            section.writeString(seed + publicKey)
        case .ecdsa(let curve, let point, let scalar):
            section.writeText(curve.rawValue)
            section.writeString(point)
            section.writePositiveInteger(scalar)
        case .rsa(let parameters, _):
            section.writePositiveInteger(parameters.modulus)
            section.writePositiveInteger(parameters.publicExponent)
            section.writePositiveInteger(parameters.privateExponent)
            section.writePositiveInteger(parameters.coefficient)
            section.writePositiveInteger(parameters.prime1)
            section.writePositiveInteger(parameters.prime2)
        }
        section.writeText(comment)
        var padding: UInt8 = 0
        while section.count % OpenSSHKeyEnvelope.blockSize != 0 {
            padding += 1
            section.writeByte(padding)
        }
        let envelope = OpenSSHKeyEnvelope(
            publicKeyBlob: publicKey.blob, privateSection: section.data)
        return OpenSSHArmor.encode(envelope.encoded)
    }

    /// Signs `data` and returns the SSH signature blob: the name of the
    /// signature algorithm and the signature, as an agent returns it.
    ///
    /// `flags` are the flags of the agent's sign request. They matter for
    /// RSA keys only, where `SSHAgentSignatureFlags.rsaSHA256` asks for
    /// `rsa-sha2-256` and `SSHAgentSignatureFlags.rsaSHA512` for
    /// `rsa-sha2-512`. With both set, SHA-256 is used, as OpenSSH does.
    ///
    /// - Throws: `SSHKeyError.sha1SignatureRefused` for an RSA key when
    ///   neither flag is set, `SSHKeyError.signingFailed` if the signature
    ///   cannot be computed.
    public func signature(for data: Data, flags: UInt32) throws -> Data {
        var blob = SSHWireWriter()
        do {
            switch keyPair {
            case .ed25519(_, let seed):
                let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
                blob.writeText(algorithm)
                blob.writeString(try key.signature(for: data))
            case .ecdsa(let curve, _, let scalar):
                // The signature is r and s, each as long as the field. SSH
                // wants them as two integers inside one string (RFC 5656).
                let raw = try curve.rawSignature(of: data, scalar: scalar)
                guard raw.count == 2 * curve.fieldLength else {
                    throw SSHKeyError.signingFailed("the ECDSA signature has an unexpected length")
                }
                var numbers = SSHWireWriter()
                numbers.writePositiveInteger(raw.prefix(curve.fieldLength))
                numbers.writePositiveInteger(raw.suffix(curve.fieldLength))
                blob.writeText(algorithm)
                blob.writeString(numbers.bytes)
            case .rsa(_, let signer):
                guard let hash = RSASignatureHash(flags: flags) else {
                    throw SSHKeyError.sha1SignatureRefused
                }
                blob.writeText(hash.signatureAlgorithm)
                blob.writeString(try signer.signature(for: data, hash: hash))
            }
        } catch let error as SSHKeyError {
            throw error
        } catch {
            throw SSHKeyError.signingFailed("the signature could not be computed")
        }
        return blob.data
    }

    /// Reads the padding that ends the private section: the bytes 1, 2, 3
    /// and so on, up to the end.
    private static func readPadding(from reader: inout SSHWireReader) throws {
        var expected: UInt8 = 0
        while !reader.isAtEnd {
            expected &+= 1
            guard try reader.readByte() == expected else {
                throw SSHKeyError.invalidFormat("private key: the padding is wrong")
            }
        }
    }
}

extension SSHPrivateKey.KeyPair {
    var publicMaterial: SSHPublicKeyMaterial {
        switch self {
        case .ed25519(let publicKey, _):
            return .ed25519(publicKey: publicKey)
        case .ecdsa(let curve, let point, _):
            return .ecdsa(curve: curve, point: point)
        case .rsa(let parameters, _):
            return .rsa(
                publicExponent: parameters.publicExponent, modulus: parameters.modulus)
        }
    }

    /// Reads the key-specific fields of the private section for a key of
    /// the same type as `declared`, and checks that the public and the
    /// secret numbers found there belong together.
    static func read(
        like declared: SSHPublicKeyMaterial, from reader: inout SSHWireReader
    ) throws -> SSHPrivateKey.KeyPair {
        switch declared {
        case .ed25519:
            // string public key, string seed followed by the public key
            let publicKey = try reader.readString(maximumLength: 32)
            let secret = try reader.readString(maximumLength: 64)
            _ = try SSHPublicKeyMaterial.checkedEd25519(publicKey: publicKey)
            guard secret.count == 64 else {
                throw SSHKeyError.invalidFormat("an Ed25519 private key has 64 bytes")
            }
            let seed = Data(secret.prefix(32))
            let derived = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed)
                .publicKey.rawRepresentation
            guard Data(secret.suffix(32)) == publicKey, derived == publicKey else {
                throw SSHKeyError.inconsistentKey(
                    "the Ed25519 public key does not belong to the private key")
            }
            return .ed25519(publicKey: publicKey, seed: seed)

        case .ecdsa(let curve, _):
            // string curve, string point, mpint scalar
            let point = try SSHPublicKeyMaterial.readECDSAPoint(curve: curve, from: &reader)
            let magnitude = try reader.readPositiveInteger(maximumLength: curve.fieldLength)
            let scalar = Data(repeating: 0, count: curve.fieldLength - magnitude.count) + magnitude
            guard let derived = try? curve.publicPoint(scalar: scalar) else {
                throw SSHKeyError.invalidFormat("the ECDSA private key is not valid for its curve")
            }
            guard derived == point else {
                throw SSHKeyError.inconsistentKey(
                    "the ECDSA public key does not belong to the private key")
            }
            return .ecdsa(curve: curve, point: point, scalar: scalar)

        case .rsa:
            // mpint n, e, d, iqmp, p, q
            let modulus = try reader.readPositiveInteger()
            let publicExponent = try reader.readPositiveInteger()
            let privateExponent = try reader.readPositiveInteger()
            let coefficient = try reader.readPositiveInteger()
            let prime1 = try reader.readPositiveInteger()
            let prime2 = try reader.readPositiveInteger()
            _ = try SSHPublicKeyMaterial.checkedRSA(
                publicExponent: publicExponent, modulus: modulus)
            let parameters = RSAPrivateKeyParameters(
                modulus: modulus, publicExponent: publicExponent,
                privateExponent: privateExponent, coefficient: coefficient,
                prime1: prime1, prime2: prime2)
            return .rsa(parameters: parameters, signer: try RSASigner(parameters: parameters))
        }
    }
}

extension SSHECDSACurve {
    /// The public point of a private scalar, uncompressed.
    func publicPoint(scalar: Data) throws -> Data {
        switch self {
        case .nistp256:
            return try P256.Signing.PrivateKey(rawRepresentation: scalar).publicKey.x963Representation
        case .nistp384:
            return try P384.Signing.PrivateKey(rawRepresentation: scalar).publicKey.x963Representation
        case .nistp521:
            return try P521.Signing.PrivateKey(rawRepresentation: scalar).publicKey.x963Representation
        }
    }

    /// Signs with the hash RFC 5656 assigns to the curve (SHA-256, SHA-384
    /// and SHA-512, which are also CryptoKit's choices) and returns r
    /// followed by s, each as long as the field.
    func rawSignature(of data: Data, scalar: Data) throws -> Data {
        switch self {
        case .nistp256:
            return try P256.Signing.PrivateKey(rawRepresentation: scalar)
                .signature(for: data).rawRepresentation
        case .nistp384:
            return try P384.Signing.PrivateKey(rawRepresentation: scalar)
                .signature(for: data).rawRepresentation
        case .nistp521:
            return try P521.Signing.PrivateKey(rawRepresentation: scalar)
                .signature(for: data).rawRepresentation
        }
    }
}

// Keep the secret out of logs: `print`, string interpolation, `dump` and
// the debugger's summary all go through these.
extension SSHPrivateKey: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// The key type and the fingerprint. Never the secret.
    public var description: String { "SSHPrivateKey(\(algorithm) \(fingerprint))" }

    /// The same text as `description`.
    public var debugDescription: String { description }

    /// Shows the key type and the fingerprint to `dump` and the debugger,
    /// in place of the stored properties.
    public var customMirror: Mirror {
        Mirror(
            self,
            children: ["algorithm": algorithm, "fingerprint": fingerprint],
            displayStyle: .struct)
    }
}
