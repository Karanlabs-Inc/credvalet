import Foundation

/// Errors thrown while reading, validating or using SSH keys.
///
/// No case carries key material. An associated string is either a fixed
/// description written in this module or an algorithm name taken from the
/// public half of a key, so the errors are safe to log and to show.
public enum SSHKeyError: Error, Equatable, Sendable {
    /// The text is not an `openssh-key-v1` private key. `detected` names the
    /// format when it is a well-known one, for example `"PKCS#8"`, so that a
    /// caller can suggest converting it with `ssh-keygen -p`.
    case notOpenSSHPrivateKey(detected: String?)

    /// The private key is encrypted with a passphrase.
    ///
    /// This module only reads unencrypted keys: credvalet encrypts them in its own
    /// vault. Remove the passphrase from a copy of the key first, for example
    /// with `ssh-keygen -p -N "" -f <copy>`.
    case passphraseProtected

    /// The key type is not one this module implements. The string is the
    /// algorithm name, such as `"ssh-dss"`.
    case unsupportedKeyType(String)

    /// The input is truncated, oversized or otherwise not well-formed.
    case invalidFormat(String)

    /// The input is well-formed, but its parts contradict each other: the
    /// public key does not belong to the private key, or the numbers of an
    /// RSA key do not fit together.
    case inconsistentKey(String)

    /// A signature with SHA-1 was requested for an RSA key, that is plain
    /// `ssh-rsa` with neither SHA-2 flag set. It is refused: SHA-1 signatures
    /// are no longer accepted by current servers and should not be produced.
    case sha1SignatureRefused

    /// The underlying cryptographic operation failed.
    case signingFailed(String)
}

extension SSHKeyError: LocalizedError, CustomStringConvertible {
    /// The same text as `description`.
    public var errorDescription: String? { description }

    /// One sentence saying what is wrong with the key, safe to log and to
    /// show: it is fixed text, plus at most the name of a key type or format.
    public var description: String {
        switch self {
        case .notOpenSSHPrivateKey(let detected):
            if let detected {
                return "Not an OpenSSH private key (found \(detected)). Convert it with ssh-keygen -p."
            }
            return "Not an OpenSSH private key."
        case .passphraseProtected:
            return "The private key is protected by a passphrase. Remove the passphrase from a copy of the key first."
        case .unsupportedKeyType(let name):
            return "Unsupported SSH key type: \(name)."
        case .invalidFormat(let reason):
            return "Malformed SSH key: \(reason)."
        case .inconsistentKey(let reason):
            return "Inconsistent SSH key: \(reason)."
        case .sha1SignatureRefused:
            return "Refusing to sign with ssh-rsa (SHA-1). The client has to ask for rsa-sha2-256 or rsa-sha2-512."
        case .signingFailed(let reason):
            return "Signing failed: \(reason)."
        }
    }
}

/// Size limits applied to everything this module parses.
enum SSHLimits {
    /// Longest private key text accepted. OpenSSH refuses key files above
    /// 1 MiB as well.
    static let maximumKeyTextLength = 1 << 20

    /// Longest public key blob accepted. A 16384-bit RSA key needs a little
    /// over 2 KiB.
    static let maximumPublicKeyBlobLength = 1 << 14

    /// Longest algorithm name accepted.
    static let maximumNameLength = 64

    /// Longest comment given to a key this module generates, in bytes of
    /// UTF-8. Without a limit, a long enough comment would make a key whose
    /// text is too long to be read back. Keys read from a file keep the
    /// comment they have.
    static let maximumGeneratedCommentLength = 1024

    /// Largest magnitude of a multiple precision integer, in bytes. Matches
    /// OpenSSH's limit of 16384 bits.
    static let maximumIntegerLength = 2048

    /// Smallest RSA modulus accepted, in bits. Same as OpenSSH.
    static let minimumRSAModulusBits = 1024

    /// Largest RSA modulus accepted, in bits.
    static let maximumRSAModulusBits = 16384
}
