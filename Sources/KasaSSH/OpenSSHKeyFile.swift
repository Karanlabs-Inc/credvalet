import Foundation

/// The text wrapping of an OpenSSH private key: a BEGIN line, base64 in
/// lines of 70 characters, an END line.
enum OpenSSHArmor {
    static let beginLine = "-----BEGIN OPENSSH PRIVATE KEY-----"
    static let endLine = "-----END OPENSSH PRIVATE KEY-----"

    /// Other private key formats people are likely to paste, by the start
    /// of their first line. Named in the error so the app can tell the
    /// person how to convert the key. The name comes from this table, never
    /// from the input: the input may be a secret in some unexpected shape.
    private static let foreignFormats: [(prefix: String, name: String)] = [
        ("-----BEGIN RSA PRIVATE KEY-----", "PEM RSA"),
        ("-----BEGIN EC PRIVATE KEY-----", "PEM EC"),
        ("-----BEGIN DSA PRIVATE KEY-----", "PEM DSA"),
        ("-----BEGIN PRIVATE KEY-----", "PKCS#8"),
        ("-----BEGIN ENCRYPTED PRIVATE KEY-----", "encrypted PKCS#8"),
        ("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----", "ssh.com"),
        ("PuTTY-User-Key-File-", "PuTTY"),
    ]

    /// Returns the bytes inside the armor.
    ///
    /// Line endings may be LF or CRLF, and blank lines and blanks around a
    /// line are ignored, because keys get pasted. Anything after the END
    /// line is refused rather than dropped.
    static func decode(_ text: String) throws -> Data {
        guard text.utf8.count <= SSHLimits.maximumKeyTextLength else {
            throw SSHKeyError.invalidFormat("private key: longer than allowed")
        }
        let lines = text.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        guard let first = lines.first else {
            throw SSHKeyError.notOpenSSHPrivateKey(detected: nil)
        }
        guard first == beginLine else {
            let foreign = foreignFormats.first { first.hasPrefix($0.prefix) }
            throw SSHKeyError.notOpenSSHPrivateKey(detected: foreign?.name)
        }
        guard let end = lines.firstIndex(of: endLine) else {
            throw SSHKeyError.invalidFormat("private key: the END line is missing")
        }
        guard end == lines.count - 1 else {
            throw SSHKeyError.invalidFormat("private key: unexpected text after the END line")
        }
        guard let data = Data(base64Encoded: lines[1..<end].joined()), !data.isEmpty else {
            throw SSHKeyError.invalidFormat("private key: the contents are not valid base64")
        }
        return data
    }

    /// Wraps bytes the way `ssh-keygen` writes them.
    static func encode(_ data: Data) -> String {
        let encoded = Array(data.base64EncodedString().utf8)
        var text = beginLine + "\n"
        var start = 0
        while start < encoded.count {
            let end = min(start + 70, encoded.count)
            text += String(decoding: encoded[start..<end], as: UTF8.self)
            text += "\n"
            start = end
        }
        text += endLine + "\n"
        return text
    }
}

/// The outer structure of an `openssh-key-v1` file, as described in
/// OpenSSH's `PROTOCOL.key`:
///
///     "openssh-key-v1" 0x00
///     string  cipher name
///     string  KDF name
///     string  KDF options
///     uint32  number of keys
///     string  public key
///     string  private section (encrypted unless the cipher is "none")
struct OpenSSHKeyEnvelope {
    static let magic = Array("openssh-key-v1".utf8) + [0]
    static let none = "none"
    /// The private section is padded to the block size of the cipher. For
    /// "none" that is 8.
    static let blockSize = 8

    let publicKeyBlob: Data
    let privateSection: Data

    init(publicKeyBlob: Data, privateSection: Data) {
        self.publicKeyBlob = publicKeyBlob
        self.privateSection = privateSection
    }

    /// Reads the envelope of an unencrypted key.
    ///
    /// - Throws: `SSHKeyError.passphraseProtected` when the file names a
    ///   cipher, before anything else about the key is looked at.
    init(_ data: Data) throws {
        self = try SSHWireError.asKeyError("private key") {
            var reader = SSHWireReader(data)
            guard
                reader.remainingCount >= OpenSSHKeyEnvelope.magic.count,
                try Array(reader.readBytes(count: OpenSSHKeyEnvelope.magic.count))
                    == OpenSSHKeyEnvelope.magic
            else {
                throw SSHKeyError.invalidFormat("private key: not in the openssh-key-v1 format")
            }
            let cipher = try reader.readText(maximumLength: SSHLimits.maximumNameLength)
            let kdf = try reader.readText(maximumLength: SSHLimits.maximumNameLength)
            let kdfOptions = try reader.readString()
            guard cipher == OpenSSHKeyEnvelope.none else {
                throw SSHKeyError.passphraseProtected
            }
            guard kdf == OpenSSHKeyEnvelope.none, kdfOptions.isEmpty else {
                throw SSHKeyError.invalidFormat("private key: a key derivation is named without a cipher")
            }
            guard try reader.readUInt32() == 1 else {
                throw SSHKeyError.invalidFormat("private key: the file does not hold exactly one key")
            }
            let publicKeyBlob = try reader.readString(
                maximumLength: SSHLimits.maximumPublicKeyBlobLength)
            let privateSection = try reader.readString()
            try reader.expectEnd()
            guard
                !privateSection.isEmpty,
                privateSection.count % OpenSSHKeyEnvelope.blockSize == 0
            else {
                throw SSHKeyError.invalidFormat("private key: the private section has the wrong length")
            }
            return OpenSSHKeyEnvelope(publicKeyBlob: publicKeyBlob, privateSection: privateSection)
        }
    }

    /// The envelope of an unencrypted key, ready for `OpenSSHArmor.encode`.
    var encoded: Data {
        var writer = SSHWireWriter()
        writer.writeBytes(OpenSSHKeyEnvelope.magic)
        writer.writeText(OpenSSHKeyEnvelope.none)
        writer.writeText(OpenSSHKeyEnvelope.none)
        writer.writeString([UInt8]())
        writer.writeUInt32(1)
        writer.writeString(publicKeyBlob)
        writer.writeString(privateSection)
        return writer.data
    }
}
