import CryptoKit
import Foundation

/// An SSH public key: the part of a key pair that may be shown, stored in
/// plain fields and installed on servers.
///
/// Supported types are `ssh-ed25519`, `ecdsa-sha2-nistp256`,
/// `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521` and `ssh-rsa`.
///
/// Two values describe the same key when their `blob`s are equal. The
/// comment is a label and not part of the key.
public struct SSHPublicKey: Sendable {
    let material: SSHPublicKeyMaterial

    /// The key in SSH wire format: the bytes an agent lists, a server
    /// compares, and a fingerprint is computed from. Always in canonical
    /// form, whatever form the key was read from.
    public let blob: Data

    /// The label that travels with the key. Empty if there is none.
    public let comment: String

    init(material: SSHPublicKeyMaterial, comment: String) {
        self.material = material
        self.blob = material.blob
        self.comment = comment
    }

    /// Reads a key from SSH wire format, for example the key blob of an
    /// agent request.
    ///
    /// - Throws: `SSHKeyError.unsupportedKeyType` for a well-formed key of a
    ///   type this module does not implement, `SSHKeyError.invalidFormat`
    ///   for anything else that is wrong with it.
    public init(blob: Data, comment: String = "") throws {
        self.init(material: try SSHPublicKeyMaterial(blob: blob), comment: comment)
    }

    /// Reads a key from one line in the format of a `.pub` file or of
    /// `authorized_keys`: type, base64 data and an optional comment.
    ///
    /// Lines that start with `authorized_keys` options are not accepted.
    ///
    /// An error names the key type only when the key data confirms it. Text
    /// that merely sits where a key type would be is never repeated, since
    /// it may be something else that was pasted by mistake.
    public init(authorizedKey line: String) throws {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains(where: \.isNewline) else {
            throw SSHKeyError.invalidFormat("public key: expected one line")
        }
        let isBlank: (Character) -> Bool = { $0 == " " || $0 == "\t" }

        let typeEnd = trimmed.firstIndex(where: isBlank) ?? trimmed.endIndex
        let type = trimmed[..<typeEnd]
        let afterType = trimmed[typeEnd...].drop(while: isBlank)
        let encodedEnd = afterType.firstIndex(where: isBlank) ?? afterType.endIndex
        let encoded = afterType[..<encodedEnd]
        let comment = afterType[encodedEnd...].drop(while: isBlank)

        guard !encoded.isEmpty, let blob = Data(base64Encoded: String(encoded)) else {
            throw SSHKeyError.invalidFormat("public key: expected a key type and base64 key data")
        }
        let material = try SSHPublicKeyMaterial(blob: blob)
        guard material.algorithm == type else {
            throw SSHKeyError.invalidFormat("public key: the key type does not match the key data")
        }
        self.init(material: material, comment: String(comment))
    }

    /// Name of the key type, such as `"ssh-ed25519"`.
    public var algorithm: String { material.algorithm }

    /// The key as one line for a `.pub` file or `authorized_keys`:
    /// `"ssh-ed25519 AAAA… comment"`.
    ///
    /// The result is always a single line. Line breaks and other control
    /// characters in the comment are written as spaces, so a comment cannot
    /// smuggle a second key into a file the line is appended to.
    public var authorizedKey: String {
        let key = algorithm + " " + blob.base64EncodedString()
        let label = SSHKeyComment.singleLine(comment)
        return label.isEmpty ? key : key + " " + label
    }

    /// The SHA-256 fingerprint as OpenSSH prints it: `"SHA256:"` followed by
    /// the unpadded base64 of the hash of `blob`.
    public var fingerprint: String {
        let digest = Data(SHA256.hash(data: blob)).base64EncodedString()
        return "SHA256:" + digest.trimmingCharacters(in: CharacterSet(charactersIn: "="))
    }
}

extension SSHPublicKey: CustomStringConvertible {
    /// The key type and the fingerprint.
    public var description: String { "SSHPublicKey(\(algorithm) \(fingerprint))" }
}

/// The NIST curves SSH uses for ECDSA keys (RFC 5656).
enum SSHECDSACurve: String, Sendable, CaseIterable {
    case nistp256
    case nistp384
    case nistp521

    /// Name of the key type. Signatures carry the same name.
    var keyType: String { "ecdsa-sha2-" + rawValue }

    /// Length in bytes of a coordinate, and of the private scalar.
    var fieldLength: Int {
        switch self {
        case .nistp256: return 32
        case .nistp384: return 48
        case .nistp521: return 66
        }
    }

    /// Length of an uncompressed point: a marker byte and two coordinates.
    var pointLength: Int { 1 + 2 * fieldLength }

    init?(keyType: String) {
        guard let curve = SSHECDSACurve.allCases.first(where: { $0.keyType == keyType }) else {
            return nil
        }
        self = curve
    }
}

/// The contents of a public key, checked when it is created.
enum SSHPublicKeyMaterial: Sendable, Equatable {
    /// 32 bytes.
    case ed25519(publicKey: Data)
    /// An uncompressed point on `curve`.
    case ecdsa(curve: SSHECDSACurve, point: Data)
    /// Magnitudes: bytes, most significant first, without leading zeros.
    case rsa(publicExponent: Data, modulus: Data)

    static let ed25519KeyType = "ssh-ed25519"
    static let rsaKeyType = "ssh-rsa"

    var algorithm: String {
        switch self {
        case .ed25519: return SSHPublicKeyMaterial.ed25519KeyType
        case .ecdsa(let curve, _): return curve.keyType
        case .rsa: return SSHPublicKeyMaterial.rsaKeyType
        }
    }

    /// The key in SSH wire format.
    var blob: Data {
        var writer = SSHWireWriter()
        writer.writeText(algorithm)
        switch self {
        case .ed25519(let publicKey):
            writer.writeString(publicKey)
        case .ecdsa(let curve, let point):
            writer.writeText(curve.rawValue)
            writer.writeString(point)
        case .rsa(let publicExponent, let modulus):
            writer.writePositiveInteger(publicExponent)
            writer.writePositiveInteger(modulus)
        }
        return writer.data
    }

    init(blob: Data) throws {
        guard blob.count <= SSHLimits.maximumPublicKeyBlobLength else {
            throw SSHKeyError.invalidFormat("public key: longer than allowed")
        }
        self = try SSHWireError.asKeyError("public key") {
            var reader = SSHWireReader(blob)
            let type = try SSHPublicKeyMaterial.readKeyType(from: &reader)
            let material: SSHPublicKeyMaterial
            if type == SSHPublicKeyMaterial.ed25519KeyType {
                material = try .checkedEd25519(publicKey: reader.readString(maximumLength: 32))
            } else if type == SSHPublicKeyMaterial.rsaKeyType {
                let publicExponent = try reader.readPositiveInteger()
                let modulus = try reader.readPositiveInteger()
                material = try .checkedRSA(publicExponent: publicExponent, modulus: modulus)
            } else if let curve = SSHECDSACurve(keyType: type) {
                let point = try SSHPublicKeyMaterial.readECDSAPoint(curve: curve, from: &reader)
                material = .ecdsa(curve: curve, point: point)
            } else {
                throw SSHKeyError.unsupportedKeyType(type)
            }
            try reader.expectEnd()
            return material
        }
    }

    /// Reads the name of a key type and makes sure it looks like one, so
    /// that it can be quoted in an error. It is the first field of a public
    /// key, which is not secret.
    static func readKeyType(from reader: inout SSHWireReader) throws -> String {
        let name = try reader.readText(maximumLength: SSHLimits.maximumNameLength)
        guard isValidName(name) else {
            throw SSHKeyError.invalidFormat("the key type is not a valid name")
        }
        return name
    }

    /// Whether `name` could be an algorithm name: printable ASCII from the
    /// set OpenSSH uses for them, and not too long.
    static func isValidName(_ name: String) -> Bool {
        let allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.@+"
        return !name.isEmpty
            && name.utf8.count <= SSHLimits.maximumNameLength
            && name.allSatisfy { allowed.contains($0) }
    }

    /// Reads the curve name and the point that follow the type of an ECDSA
    /// key, in a public key and in a private key alike. Returns the point
    /// after checking that it is an uncompressed point on the curve.
    static func readECDSAPoint(
        curve: SSHECDSACurve, from reader: inout SSHWireReader
    ) throws -> Data {
        let identifier = try reader.readText(maximumLength: SSHLimits.maximumNameLength)
        guard identifier == curve.rawValue else {
            throw SSHKeyError.invalidFormat("the ECDSA curve does not match the key type")
        }
        let point = try reader.readString(maximumLength: curve.pointLength)
        guard point.count == curve.pointLength, point.first == 0x04 else {
            throw SSHKeyError.invalidFormat("the ECDSA public key is not an uncompressed point")
        }
        do {
            switch curve {
            case .nistp256: _ = try P256.Signing.PublicKey(x963Representation: point)
            case .nistp384: _ = try P384.Signing.PublicKey(x963Representation: point)
            case .nistp521: _ = try P521.Signing.PublicKey(x963Representation: point)
            }
        } catch {
            throw SSHKeyError.invalidFormat("the ECDSA public key is not a point on its curve")
        }
        return point
    }

    static func checkedEd25519(publicKey: Data) throws -> SSHPublicKeyMaterial {
        guard publicKey.count == 32 else {
            throw SSHKeyError.invalidFormat("an Ed25519 public key has 32 bytes")
        }
        return .ed25519(publicKey: publicKey)
    }

    /// Accepts an RSA public key of a usable size and returns it with its
    /// numbers in minimal form.
    static func checkedRSA(publicExponent: Data, modulus: Data) throws -> SSHPublicKeyMaterial {
        let exponent = BigUInt(bigEndian: publicExponent)
        let product = BigUInt(bigEndian: modulus)
        guard product.bitWidth >= SSHLimits.minimumRSAModulusBits else {
            throw SSHKeyError.invalidFormat(
                "the RSA key is shorter than \(SSHLimits.minimumRSAModulusBits) bits")
        }
        guard product.bitWidth <= SSHLimits.maximumRSAModulusBits else {
            throw SSHKeyError.invalidFormat(
                "the RSA key is longer than \(SSHLimits.maximumRSAModulusBits) bits")
        }
        guard product.isOdd, exponent.isOdd, exponent != .one, exponent.bitWidth < product.bitWidth
        else {
            throw SSHKeyError.invalidFormat("the RSA public exponent or modulus is not usable")
        }
        return .rsa(publicExponent: exponent.bigEndianBytes, modulus: product.bigEndianBytes)
    }
}

/// Handling of the free-text label of a key.
enum SSHKeyComment {
    /// Returns the comment on one line: line breaks and other control
    /// characters become spaces, and blanks at either end are dropped.
    static func singleLine(_ comment: String) -> String {
        var scalars = String.UnicodeScalarView()
        for scalar in comment.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .control, .lineSeparator, .paragraphSeparator:
                scalars.append(" ")
            default:
                scalars.append(scalar)
            }
        }
        return String(scalars).trimmingCharacters(in: .whitespaces)
    }

    /// `singleLine`, cut to at most `maximumLength` bytes of UTF-8 without
    /// splitting a character.
    static func label(_ comment: String, maximumLength: Int) -> String {
        let line = singleLine(comment)
        guard line.utf8.count > maximumLength else {
            return line
        }
        var label = ""
        var length = 0
        for character in line {
            length += character.utf8.count
            if length > maximumLength {
                break
            }
            label.append(character)
        }
        return label.trimmingCharacters(in: .whitespaces)
    }
}
