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
    /// Looks at what is stored without asking the person anything.
    ///
    /// This is what a running daemon checks its key with, every few
    /// seconds and for as long as it runs. It must never bring up a
    /// dialog and never wait for one: nobody may be at the keyboard, and
    /// a dialog that comes up by itself teaches a person to type their
    /// password into it.
    func peek() -> StoredKey
    /// Removes what is stored and stores `key` anew, without asking the
    /// person anything. For a daemon that holds the key and found that
    /// what is stored is no longer its own.
    func replace(with key: MasterKey) throws
}

/// What is stored where the master key is kept, as far as it can be
/// found out without asking the person anything.
public enum StoredKey: Sendable {
    /// A key, which this program is given without anybody being asked.
    case key(MasterKey)
    /// Nothing.
    case missing
    /// Something that is not a key.
    case damaged(String)
    /// Something this program is not given unless the person is asked:
    /// the keychain would bring up its password dialog. The text is the
    /// keychain's own.
    case needsPerson(String)
    /// It could not be found out now, because the keychain is locked for
    /// instance. Nothing is concluded from this.
    case unknown(String)
}

extension MasterKeyProvider {
    public func hasKey() throws -> Bool { try load() != nil }
    public var location: String { "the \(name) provider" }

    /// True if reading the key now would have the person asked for their
    /// password. Found out without asking.
    public var readingAsksPerson: Bool {
        if case .needsPerson = peek() { return true }
        return false
    }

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

    /// More than a key file ever holds: 64 digits and a line end.
    private static let mostBytes = 4096

    /// Reads the file as a running daemon looks at it: whatever is there
    /// now was perhaps put there by another program. A link is not
    /// followed, a pipe is not waited on, and a file that goes on for
    /// ever is not read to its end.
    public func peek() -> StoredKey {
        var info = stat()
        guard lstat(file.path, &info) == 0 else {
            return errno == ENOENT || errno == ENOTDIR
                ? .missing : .unknown("cannot look at \(file.path): \(String(cString: strerror(errno)))")
        }
        guard info.st_mode & S_IFMT == S_IFREG else { return .damaged("it is not a file") }
        guard info.st_size <= Self.mostBytes else { return .damaged("it is too long for a key") }
        let descriptor = open(file.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else {
            return errno == ENOENT ? .missing : .damaged("it cannot be read: \(String(cString: strerror(errno)))")
        }
        defer { close(descriptor) }
        var buffer = [UInt8](repeating: 0, count: Self.mostBytes)
        var count = 0
        while count < buffer.count {
            let got = buffer.withUnsafeMutableBytes { read(descriptor, $0.baseAddress! + count, $0.count - count) }
            if got < 0, errno == EINTR { continue }
            guard got >= 0 else { return .damaged("it cannot be read: \(String(cString: strerror(errno)))") }
            if got == 0 { break }
            count += got
        }
        let text = String(decoding: buffer[0..<count], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        guard let data = Data(hexString: text), let key = try? MasterKey(rawRepresentation: data) else {
            return .damaged("it does not hold a key")
        }
        return .key(key)
    }

    public func replace(with key: MasterKey) throws {
        // The whole folder may be gone.
        try? FileManager.default.createDirectory(
            at: file.deletingLastPathComponent(), withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        try store(key)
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
    let keychain: any KeychainItems

    /// - Parameter vaultPath: distinguishes vaults, so a second profile in
    ///   another directory gets its own key.
    public init(service: String = Brand.bundleIdentifier, vaultPath: String) {
        self.init(service: service, vaultPath: vaultPath, keychain: LoginKeychain())
    }

    /// - Parameter keychain: what stands in for the login keychain in a
    ///   test.
    init(service: String = Brand.bundleIdentifier, vaultPath: String, keychain: any KeychainItems) {
        self.service = service
        self.account = "master-key:" + vaultPath
        self.keychain = keychain
    }

    public var location: String {
        "the item '\(Self.label)' in the login keychain (Keychain Access, account '\(account)')"
    }

    static var label: String { "\(Brand.displayName) master key" }

    static var comment: String {
        "Encrypts the \(Brand.displayName) vault. Deleting it makes the vault unreadable."
    }

    /// Asks for the item's attributes and not its data, which the keychain
    /// gives without asking the person anything.
    public func hasKey() throws -> Bool {
        try keychain.exists(service: service, account: account)
    }

    /// Reads the key. This is the one read that may ask the person: if
    /// the item's access list does not name this program, macOS brings up
    /// its password dialog and this waits for the answer.
    public func load() throws -> MasterKey? {
        switch keychain.read(service: service, account: account, asking: true) {
        case .data(let data):
            return try MasterKey(rawRepresentation: data)
        case .missing:
            return nil
        case .needsPerson(let reason), .failed(let reason):
            throw CredValetError.storage("cannot read the master key from the keychain: \(reason)")
        case .locked:
            throw CredValetError.storage("cannot read the master key from the keychain: the keychain is locked")
        }
    }

    public func store(_ key: MasterKey) throws {
        try keychain.add(
            key.rawRepresentation, service: service, account: account, label: Self.label, comment: Self.comment,
            asking: true)
    }

    public func peek() -> StoredKey {
        switch keychain.read(service: service, account: account, asking: false) {
        case .data(let data):
            guard let key = try? MasterKey(rawRepresentation: data) else {
                return .damaged("the item does not hold a key")
            }
            return .key(key)
        case .missing:
            return .missing
        case .needsPerson(let reason):
            return .needsPerson(reason)
        case .locked:
            // Its items are all out of reach then, this program's own
            // included. That says nothing about the item.
            return .unknown("the login keychain is locked")
        case .failed(let reason):
            return .unknown(reason)
        }
    }

    /// Removes the item and adds it anew, which makes this program the
    /// one its access list names. The keychain asks nothing for either
    /// step, and neither is allowed to ask here.
    public func replace(with key: MasterKey) throws {
        try keychain.delete(service: service, account: account)
        try keychain.add(
            key.rawRepresentation, service: service, account: account, label: Self.label, comment: Self.comment,
            asking: false)
    }

    /// Removes the key. Used by tests of the provider itself.
    public func delete() throws {
        try keychain.delete(service: service, account: account)
    }
}

/// What the keychain says when it is asked for the data of an item.
enum KeychainReading: Equatable, Sendable {
    case data(Data)
    /// There is no such item.
    case missing
    /// The item is there, and its data is not given to this program
    /// unless the person is asked. Only a read that may not ask says
    /// this. The text is the keychain's own.
    case needsPerson(String)
    /// The keychain is locked. Only a read that may not ask says this.
    case locked
    /// Anything else, in the keychain's own words.
    case failed(String)
}

/// The few things the key provider asks of a keychain.
///
/// They are behind a protocol so that what the provider and the daemon
/// make of the answers can be tested with a stand-in: no test should need
/// a person's keychain, and none should be able to bring up its dialog.
protocol KeychainItems: Sendable {
    /// Whether an item is there, found out from its attributes. Never
    /// asks the person.
    func exists(service: String, account: String) throws -> Bool
    /// The data of an item.
    ///
    /// - Parameter asking: whether the keychain may bring up a dialog and
    ///   wait for the person. Without it, a read that would need one
    ///   comes back at once and says so.
    func read(service: String, account: String, asking: Bool) -> KeychainReading
    /// Adds an item whose access list names this program. Fails if one
    /// is there already.
    ///
    /// - Parameter asking: whether the keychain may ask the person to
    ///   unlock it.
    func add(_ data: Data, service: String, account: String, label: String, comment: String, asking: Bool) throws
    /// Removes the item if there is one. Never asks the person.
    func delete(service: String, account: String) throws
}

/// The login keychain.
///
/// An item here has an access list. A program that the list does not name
/// gets the item's data only after the person has typed their login
/// password into the system's dialog. The same program can delete the
/// item, or put other data in its place, without anybody being asked:
/// measured on macOS 27.2 with a throwaway item, and the reason why a
/// running daemon checks its key.
struct LoginKeychain: KeychainItems {
    private static func query(_ service: String, _ account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    func exists(service: String, account: String) throws -> Bool {
        var query = Self.query(service, account)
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

    func read(service: String, account: String, asking: Bool) -> KeychainReading {
        var query = Self.query(service, account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = Self.calling(asking: asking) { SecItemCopyMatching(query as CFDictionary, &item) }
        switch status {
        case errSecSuccess:
            guard let data = item as? Data else { return .failed("the keychain returned something that is not a key") }
            return .data(data)
        case errSecItemNotFound:
            return .missing
        case nil:
            return .failed("the keychain's dialogs could not be switched off, so the item was not read")
        case let status?:
            guard !asking else { return .failed(Self.describe(status)) }
            // A locked keychain refuses in the same words as an item
            // that is not this program's to read. Ask which it is.
            if Self.isLocked { return .locked }
            return Self.refusalsForWantOfAPerson.contains(status)
                ? .needsPerson(Self.describe(status)) : .failed(Self.describe(status))
        }
    }

    /// What a read says when the answer would have been the password
    /// dialog and no dialog may come up. The first is what macOS 27.2
    /// answers for an item whose access list does not name this program.
    private static let refusalsForWantOfAPerson: Set<OSStatus> = [
        errSecAuthFailed, errSecInteractionNotAllowed, errSecInteractionRequired,
    ]

    func add(_ data: Data, service: String, account: String, label: String, comment: String, asking: Bool) throws {
        var attributes = Self.query(service, account)
        attributes[kSecValueData as String] = data
        attributes[kSecAttrLabel as String] = label
        attributes[kSecAttrDescription as String] = comment
        let status = Self.calling(asking: asking) { SecItemAdd(attributes as CFDictionary, nil) }
        guard status == errSecSuccess else {
            let reason = status.map(Self.describe) ?? "the keychain's dialogs could not be switched off"
            throw CredValetError.storage("cannot save the master key to the keychain: \(reason)")
        }
    }

    func delete(service: String, account: String) throws {
        let query = Self.query(service, account)
        let status = Self.calling(asking: false) { SecItemDelete(query as CFDictionary) }
        guard status == errSecSuccess || status == errSecItemNotFound else {
            let reason = status.map(Self.describe) ?? "the keychain's dialogs could not be switched off"
            throw CredValetError.storage("cannot delete the master key: \(reason)")
        }
    }

    // MARK: Without dialogs

    // The login keychain does not honour `kSecUseAuthenticationUI`: a read
    // that asks for no dialog gets one all the same. What does switch the
    // dialogs off is `SecKeychainSetUserInteractionAllowed`, and that
    // switch is one for the whole process. So it is turned off for the
    // length of one call and put back, and every call of this type takes
    // its turn: a read that may ask never runs while the switch is off,
    // and one that may not never runs while it is on.

    private static let turn = NSLock()

    /// Makes one call to the keychain.
    ///
    /// - Returns: what the call returned, or nil if it was not made
    ///   because the dialogs could not be switched off for it.
    private static func calling(asking: Bool, _ call: () -> OSStatus) -> OSStatus? {
        turn.lock()
        defer { turn.unlock() }
        if asking { return call() }

        var allowed: DarwinBoolean = true
        let known = older.getUserInteractionAllowed(&allowed) == errSecSuccess
        guard older.setUserInteractionAllowed(false) == errSecSuccess else { return nil }
        // Back the way it was. A process that had them off keeps them off.
        defer { if !known || allowed.boolValue { _ = older.setUserInteractionAllowed(true) } }
        var now: DarwinBoolean = true
        guard older.getUserInteractionAllowed(&now) == errSecSuccess, !now.boolValue else { return nil }
        return call()
    }

    private static var isLocked: Bool {
        var status: SecKeychainStatus = 0
        guard older.getDefaultKeychainStatus(&status) == errSecSuccess else { return false }
        return status & kSecUnlockStateStatus == 0
    }

    static func describe(_ status: OSStatus) -> String {
        let message = SecCopyErrorMessageString(status, nil) as String?
        return message.map { "\($0) (\(status))" } ?? "error \(status)"
    }
}

/// The calls of the older keychain interface that have no newer
/// counterpart for the login keychain.
///
/// They are marked as deprecated, together with all of that interface.
/// Reaching them through a protocol keeps the build free of a warning
/// that nothing can be done about, and keeps them in one place.
private protocol OlderKeychainCalls {
    static func getUserInteractionAllowed(_ allowed: UnsafeMutablePointer<DarwinBoolean>) -> OSStatus
    static func setUserInteractionAllowed(_ allowed: Bool) -> OSStatus
    static func getDefaultKeychainStatus(_ status: UnsafeMutablePointer<SecKeychainStatus>) -> OSStatus
}

private enum OlderKeychain: OlderKeychainCalls {
    @available(macOS, deprecated: 10.10)
    static func getUserInteractionAllowed(_ allowed: UnsafeMutablePointer<DarwinBoolean>) -> OSStatus {
        SecKeychainGetUserInteractionAllowed(allowed)
    }

    @available(macOS, deprecated: 10.10)
    static func setUserInteractionAllowed(_ allowed: Bool) -> OSStatus {
        SecKeychainSetUserInteractionAllowed(allowed)
    }

    @available(macOS, deprecated: 10.10)
    static func getDefaultKeychainStatus(_ status: UnsafeMutablePointer<SecKeychainStatus>) -> OSStatus {
        SecKeychainGetStatus(nil, status)
    }
}

private let older: any OlderKeychainCalls.Type = OlderKeychain.self
