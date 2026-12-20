import CryptoKit
import Foundation

/// The 256-bit key everything else is derived from.
///
/// It never encrypts anything directly. Each use gets its own key through
/// HKDF, so the vault file, each secret field and the audit log are
/// cryptographically separate.
public struct MasterKey: Sendable {
    public static let byteCount = 32

    private let key: SymmetricKey

    public init(rawRepresentation data: Data) throws {
        guard data.count == Self.byteCount else {
            throw CredValetError.storage("a master key must be \(Self.byteCount) bytes, got \(data.count)")
        }
        key = SymmetricKey(data: data)
    }

    public static func generate() -> MasterKey {
        MasterKey(key: SymmetricKey(size: .bits256))
    }

    private init(key: SymmetricKey) {
        self.key = key
    }

    /// The raw key, for a provider to store. Nothing else should call this.
    public var rawRepresentation: Data {
        key.withUnsafeBytes { Data($0) }
    }

    /// A key for one purpose. Different purposes or salts give unrelated keys.
    public func derive(_ purpose: Purpose, salt: Data = Data()) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: key, salt: salt,
            info: Data("credvalet/v1/\(purpose.rawValue)".utf8), outputByteCount: 32)
    }

    public enum Purpose: String, Sendable {
        /// Encrypts the vault file as a whole.
        case vaultFile = "vault-file"
        /// Encrypts one secret field. Used with the field's random salt.
        case field
        /// Authenticates audit log entries.
        case audit
        /// Seals what an audit log entry says about a record that is
        /// closed to agents. A key of its own: the one that vouches for
        /// the log is not the one that keeps part of it from being read.
        case auditClosed = "audit-closed"
        /// Encrypts the proxy's certificate authority key.
        case proxyAuthority = "proxy-authority"
    }
}

/// Authenticated encryption with ChaCha20-Poly1305.
enum Sealing {
    static func seal(_ plaintext: Data, key: SymmetricKey, authenticating context: Data) throws -> Data {
        do {
            return try ChaChaPoly.seal(plaintext, using: key, authenticating: context).combined
        } catch {
            throw CredValetError.storage("encryption failed")
        }
    }

    static func open(_ box: Data, key: SymmetricKey, authenticating context: Data) throws -> Data {
        do {
            return try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: box), using: key, authenticating: context)
        } catch {
            throw CredValetError.storage("decryption failed: wrong key or damaged data")
        }
    }
}

/// Seals and opens blobs under a purpose-specific key. The proxy stores its
/// certificate authority through this.
public struct SealedFile: Sendable {
    private let key: SymmetricKey
    private let context: Data

    public init(masterKey: MasterKey, purpose: MasterKey.Purpose) {
        key = masterKey.derive(purpose)
        context = Data("credvalet/v1/\(purpose.rawValue)".utf8)
    }

    public func seal(_ plaintext: Data) throws -> Data {
        try Sealing.seal(plaintext, key: key, authenticating: context)
    }

    public func open(_ box: Data) throws -> Data {
        try Sealing.open(box, key: key, authenticating: context)
    }
}
