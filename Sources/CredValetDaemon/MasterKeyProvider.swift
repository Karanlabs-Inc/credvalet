import Foundation
import CredValetCore
import Security

/// Where the master key is kept between runs.
public protocol MasterKeyProvider: Sendable {
    /// `keychain` or `file`, for display.
    var name: String { get }
    /// True if the key is kept where other programs running as the same
    /// user cannot simply read it. False for a key in a file.
    ///
    /// A daemon with a guarded key refuses to run with its checks turned
    /// off: see `Daemon.checkGuards`.
    var guardsKey: Bool { get }
    /// The stored key, or nil if there is none yet.
    func load() throws -> MasterKey?
    func store(_ key: MasterKey) throws
    /// Whether a key is stored, found out without reading it.
    func hasKey() throws -> Bool
    /// Where a person finds the stored key, to remove it by hand.
    var location: String { get }
}

extension MasterKeyProvider {
    public func hasKey() throws -> Bool { try load() != nil }
    public var location: String { "the \(name) provider" }

    /// Returns the stored key, creating one for a new vault.
    ///
    /// If a vault exists and its key does not, this fails instead of making
    /// a new key: a fresh key could never open the existing vault, and
    /// carrying on would look like data loss.
    ///
    /// If there is no vault and a guarded key is already there, this fails
    /// too. A new vault gets a key made for it. One that was waiting for
    /// it may have been put there by a program that kept a copy, and that
    /// program could read everything the vault will ever hold. Nor is the
    /// waiting key removed here: it may be the only key of a vault that
    /// was moved aside and will be put back.
    public func loadOrCreate(vaultExists: Bool) throws -> MasterKey {
        if vaultExists {
            if let key = try load() { return key }
            throw CredValetError.storage(
                "a vault exists but its master key was not found in the \(name) provider. "
                + "Restore the key, or move the vault aside and remove what is left of its key to start a new one.")
        }
        if guardsKey {
            guard try !hasKey() else {
                throw CredValetError.storage(
                    "there is no vault yet, but a master key for one is already stored: \(location). "
                    + "\(Brand.displayName) does not start a vault with a key it did not just make, because whoever "
                    + "put that key there may have kept a copy. If you have the vault this key belongs to, put it "
                    + "back. If you removed that vault for good or never had one, delete the item and start again.")
            }
        } else if let key = try load() {
            // A key in a file is readable by every program anyway.
            return key
        }
        let key = MasterKey.generate()
        try store(key)
        return key
    }
}

/// Keeps the master key in a file next to the vault.
///
/// The key is protected by file permissions only, which any process running
/// as the same user can get past. That includes the agents credvalet exists to
/// keep secrets from. Use it for development, tests and machines without a
/// keychain; never for real secrets on a desktop.
public struct FileKeyProvider: MasterKeyProvider {
    public let file: URL
    public let name = "file"
    public let guardsKey = false

    public init(file: URL) {
        self.file = file
    }

    public func load() throws -> MasterKey? {
        guard FileManager.default.fileExists(atPath: file.path) else { return nil }
        let text: String
        do {
            text = try String(contentsOf: file, encoding: .utf8)
        } catch {
            throw CredValetError.storage("cannot read the key file \(file.path): \(error.localizedDescription)")
        }
        guard let data = Data(hexString: text.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw CredValetError.storage("the key file \(file.path) is not valid")
        }
        return try MasterKey(rawRepresentation: data)
    }

    public func store(_ key: MasterKey) throws {
        try Vault.writeAtomically(Data((key.rawRepresentation.hexString + "\n").utf8), to: file)
    }
}

/// Keeps the master key in the login keychain.
///
/// The item's access list names the program that created it. Another
/// program asking for the item makes macOS show a password prompt to the
/// person at the keyboard, which an agent cannot answer. How well this holds
/// depends on the program having a stable code signature: with a Developer
/// ID the access list survives updates, while an ad-hoc signed build is a
/// different program after every rebuild and will be prompted for.
public struct KeychainKeyProvider: MasterKeyProvider {
    public let service: String
    public let account: String
    public let name = "keychain"
    public let guardsKey = true

    /// - Parameter vaultPath: distinguishes vaults, so a second profile in
    ///   another directory gets its own key.
    public init(service: String = Brand.bundleIdentifier, vaultPath: String) {
        self.service = service
        self.account = "master-key:" + vaultPath
    }

    private var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    public var location: String {
        "the item '\(Self.label)' in the login keychain (Keychain Access, account '\(account)')"
    }

    static var label: String { "\(Brand.displayName) master key" }

    /// Asks for the item's attributes and not its data, which the keychain
    /// gives without asking the person anything.
    public func hasKey() throws -> Bool {
        var query = baseQuery
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess: return true
        case errSecItemNotFound: return false
        default:
            throw CredValetError.storage("cannot look for the master key in the keychain: \(Self.describe(status))")
        }
    }

    public func load() throws -> MasterKey? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else {
                throw CredValetError.storage("the keychain returned something that is not a key")
            }
            return try MasterKey(rawRepresentation: data)
        case errSecItemNotFound:
            return nil
        default:
            throw CredValetError.storage("cannot read the master key from the keychain: \(Self.describe(status))")
        }
    }

    public func store(_ key: MasterKey) throws {
        var attributes = baseQuery
        attributes[kSecValueData as String] = key.rawRepresentation
        attributes[kSecAttrLabel as String] = Self.label
        attributes[kSecAttrDescription as String] = "Encrypts the \(Brand.displayName) vault. Deleting it makes the vault unreadable."
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw CredValetError.storage("cannot save the master key to the keychain: \(Self.describe(status))")
        }
    }

    /// Removes the key. Used by tests of the provider itself.
    public func delete() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw CredValetError.storage("cannot delete the master key: \(Self.describe(status))")
        }
    }

    private static func describe(_ status: OSStatus) -> String {
        let message = SecCopyErrorMessageString(status, nil) as String?
        return message.map { "\($0) (\(status))" } ?? "error \(status)"
    }
}
