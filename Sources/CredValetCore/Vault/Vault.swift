import CryptoKit
import Foundation

/// Everything the vault file holds once decrypted.
public struct VaultContents: Codable, Sendable, Equatable {
    public static let currentFormat = 1

    public var format: Int
    public var records: [Record]
    public var settings: VaultSettings

    public init(format: Int = VaultContents.currentFormat, records: [Record] = [], settings: VaultSettings = VaultSettings()) {
        self.format = format
        self.records = records
        self.settings = settings
    }
}

/// Settings that travel with the vault.
public struct VaultSettings: Codable, Sendable, Equatable {
    /// How long an approval for a `standard` record lasts, in seconds.
    public var grantDuration: TimeInterval
    /// Rules that apply to every record.
    public var rules: [GlobalRule]
    /// True once the records' last uses have been filled in from the
    /// audit log. A vault written before records kept that time has it
    /// nowhere else.
    public var lastUsesFilledIn: Bool

    public static let defaultGrantDuration: TimeInterval = 4 * 60 * 60

    public init(
        grantDuration: TimeInterval = VaultSettings.defaultGrantDuration, rules: [GlobalRule] = [],
        lastUsesFilledIn: Bool = false
    ) {
        self.grantDuration = grantDuration
        self.rules = rules
        self.lastUsesFilledIn = lastUsesFilledIn
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        grantDuration = try container.decodeIfPresent(TimeInterval.self, forKey: .grantDuration)
            ?? Self.defaultGrantDuration
        rules = try container.decodeIfPresent([GlobalRule].self, forKey: .rules) ?? []
        lastUsesFilledIn = try container.decodeIfPresent(Bool.self, forKey: .lastUsesFilledIn) ?? false
    }
}

/// The encrypted store of records.
///
/// The file is encrypted as a whole. Inside it every secret field is sealed
/// again under its own key, so what this object keeps in memory is still
/// ciphertext. `reveal` is the single place a secret becomes plaintext, and
/// only the daemon's brokers and the app's authenticated reveal call it.
///
/// A `Vault` is not thread-safe. The daemon serializes access to it.
public final class Vault {
    /// File layout: this magic, then one ChaCha20-Poly1305 box whose
    /// plaintext is the JSON of `VaultContents`.
    static let magic = Data("CREDVLT1".utf8)

    public let file: URL
    private let masterKey: MasterKey
    public private(set) var contents: VaultContents
    /// What the file was when this object last read or wrote it. Nil for
    /// a new vault that has not been saved yet.
    public private(set) var fingerprint: FileFingerprint?

    /// Opens the vault at `file`, or starts an empty one if there is none.
    public init(file: URL, masterKey: MasterKey) throws {
        self.file = file
        self.masterKey = masterKey
        if FileManager.default.fileExists(atPath: file.path) {
            let data: Data
            do {
                data = try Data(contentsOf: file)
            } catch {
                throw CredValetError.storage("cannot read the vault at \(file.path): \(error.localizedDescription)")
            }
            contents = try Self.decode(data, from: file, masterKey: masterKey)
            // Of the bytes that were decrypted, not of a second reading:
            // the file could be another one by then.
            fingerprint = FileFingerprint(of: data)
        } else {
            contents = VaultContents()
        }
    }

    public static func exists(at file: URL) -> Bool {
        FileManager.default.fileExists(atPath: file.path)
    }

    private static func decode(_ data: Data, from file: URL, masterKey: MasterKey) throws -> VaultContents {
        guard data.count > magic.count, data.prefix(magic.count) == magic else {
            throw CredValetError.storage("\(file.path) is not a credvalet vault")
        }
        let plaintext: Data
        do {
            plaintext = try Sealing.open(
                Data(data.dropFirst(magic.count)), key: masterKey.derive(.vaultFile), authenticating: magic)
        } catch {
            throw CredValetError.storage("cannot open the vault: the master key does not match, or the file is damaged")
        }
        let contents: VaultContents
        do {
            contents = try CredValetJSON.decode(VaultContents.self, from: plaintext)
        } catch {
            throw CredValetError.storage("the vault decrypted but its contents are not readable: \(error)")
        }
        guard contents.format <= VaultContents.currentFormat else {
            throw CredValetError.storage(
                "the vault was written by a newer version of \(Brand.name) (format \(contents.format))")
        }
        return contents
    }

    /// Writes the vault atomically: a reader sees the old file or the new
    /// one, never a partial write.
    public func save() throws {
        let plaintext = try CredValetJSON.encode(contents)
        let box = try Sealing.seal(plaintext, key: masterKey.derive(.vaultFile), authenticating: Self.magic)
        let data = Self.magic + box
        try Self.writeAtomically(data, to: file)
        fingerprint = FileFingerprint(of: data)
    }

    // MARK: The file, while the vault is open

    /// Whether the file is still the one this object last read or wrote.
    ///
    /// A file that any other program wrote is `.different`, and that
    /// includes an older copy of this very vault, which opens with the
    /// vault's key like the latest one does.
    public func fileFinding() -> FileFingerprint.Finding {
        if let fingerprint { return fingerprint.compare(with: file) }
        var info = stat()
        return lstat(file.path, &info) == 0 ? .different : .missing
    }

    /// The most files that are kept of what was found in the vault's
    /// place.
    public static let maximumKeptAside = 10

    /// How a file that was found in the vault's place is named: the
    /// vault's own name, this, and the time.
    public static let keptAsideMark = ".found-"

    /// Writes the vault again, in place of whatever is at its path now.
    ///
    /// For a file that another program deleted or replaced while this
    /// object held the vault. What that program left is not thrown away:
    /// it gets another name in the same folder. It may be a backup that a
    /// person moved here, and the only copy of it. Up to
    /// `maximumKeptAside` files are kept that way. This never removes
    /// one, so past that number what is found is written over.
    ///
    /// - Returns: the name of the file that was kept, if one was.
    @discardableResult
    public func putBack(at date: Date = Date()) throws -> String? {
        let folder = file.deletingLastPathComponent()
        do {
            // The whole folder may be gone.
            try FileManager.default.createDirectory(
                at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch {
            throw CredValetError.storage("cannot create \(folder.path): \(error.localizedDescription)")
        }
        let kept = keepAside(at: date)
        try save()
        return kept
    }

    /// Gives what is at the vault's path another name, if it can.
    private func keepAside(at date: Date) -> String? {
        var info = stat()
        guard lstat(file.path, &info) == 0 else { return nil }
        let folder = file.deletingLastPathComponent()
        let prefix = file.lastPathComponent + Self.keptAsideMark
        let isFile = info.st_mode & S_IFMT == S_IFREG
        if isFile {
            let kept = (try? FileManager.default.contentsOfDirectory(atPath: folder.path))?
                .filter { $0.hasPrefix(prefix) }.count
            guard let kept, kept < Self.maximumKeptAside else { return nil }
        }
        let stamp = Timestamp.string(from: date)
            .replacingOccurrences(of: ":", with: "").replacingOccurrences(of: ".", with: "")
        for attempt in 1...5 {
            let name = prefix + stamp + (attempt == 1 ? "" : "-\(attempt)")
            let aside = folder.appendingPathComponent(name).path
            // A file gets a second name and keeps its first, which the
            // vault then takes in one step: at no moment is there no
            // vault at its path. Anything else, a folder or a link, has
            // to be out of the way before a file can be written there.
            let done = isFile ? link(file.path, aside) : rename(file.path, aside)
            if done == 0 { return name }
            guard errno == EEXIST else { return nil }
        }
        return nil
    }

    /// Writes `data` to a temporary file with owner-only permissions and
    /// renames it over `file`.
    public static func writeAtomically(_ data: Data, to file: URL) throws {
        let directory = file.deletingLastPathComponent()
        let temporary = directory.appendingPathComponent(".\(file.lastPathComponent).\(UUID().uuidString).tmp")
        let descriptor = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else {
            throw CredValetError.storage("cannot write to \(directory.path): \(String(cString: strerror(errno)))")
        }
        var failure: String?
        data.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            var offset = 0
            while offset < buffer.count {
                let written = write(descriptor, base + offset, buffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    failure = String(cString: strerror(errno))
                    return
                }
                offset += written
            }
        }
        if failure == nil, fsync(descriptor) != 0 { failure = String(cString: strerror(errno)) }
        close(descriptor)
        if failure == nil, rename(temporary.path, file.path) != 0 { failure = String(cString: strerror(errno)) }
        if let failure {
            unlink(temporary.path)
            throw CredValetError.storage("cannot write \(file.path): \(failure)")
        }
    }

    // MARK: Records

    public var records: [Record] { contents.records }

    public func record(_ ref: Ref) -> Record? {
        contents.records.first { $0.ref == ref }
    }

    public func record(id: UUID) -> Record? {
        contents.records.first { $0.id == id }
    }

    /// Adds a record. Fails if the ref is taken.
    public func insert(_ record: Record) throws {
        try record.validate()
        guard self.record(record.ref) == nil else {
            throw CredValetError.exists("a record named \(record.ref) already exists")
        }
        guard self.record(id: record.id) == nil else {
            throw CredValetError.internal("duplicate record id")
        }
        contents.records.append(record)
        contents.records.sort { $0.ref < $1.ref }
    }

    /// Replaces the record with the same id. The ref may change, as long as
    /// the new one is free.
    public func update(_ record: Record) throws {
        try record.validate()
        guard let index = contents.records.firstIndex(where: { $0.id == record.id }) else {
            throw CredValetError.notFound("record \(record.ref) no longer exists")
        }
        if let other = self.record(record.ref), other.id != record.id {
            throw CredValetError.exists("a record named \(record.ref) already exists")
        }
        contents.records[index] = record
        contents.records.sort { $0.ref < $1.ref }
    }

    @discardableResult
    public func remove(_ ref: Ref) throws -> Record {
        guard let index = contents.records.firstIndex(where: { $0.ref == ref }) else {
            throw CredValetError.notFound("no record named \(ref)")
        }
        return contents.records.remove(at: index)
    }

    public func updateSettings(_ change: (inout VaultSettings) throws -> Void) rethrows {
        try change(&contents.settings)
    }

    // MARK: Last use

    /// Notes that these records' secrets were put to work at `date`.
    ///
    /// - Returns: true if a record's stored time was further behind than
    ///   `Record.lastUsePrecision`, which is when the vault is worth
    ///   writing for it.
    @discardableResult
    public func noteUse(of ids: [UUID], at date: Date = Date()) -> Bool {
        var worthSaving = false
        for index in contents.records.indices where ids.contains(contents.records[index].id) {
            let before = contents.records[index].lastUsedAt
            if let before, before >= date { continue }
            if before.map({ date.timeIntervalSince($0) >= Record.lastUsePrecision }) ?? true { worthSaving = true }
            contents.records[index].lastUsedAt = date
        }
        return worthSaving
    }

    /// Fills in the last use of records that have none, from times found
    /// elsewhere, by ref. Done once: afterwards the records keep it.
    ///
    /// - Returns: true if the vault changed.
    @discardableResult
    public func fillInLastUses(_ times: [String: Date]) -> Bool {
        guard !contents.settings.lastUsesFilledIn else { return false }
        for index in contents.records.indices where contents.records[index].lastUsedAt == nil {
            contents.records[index].lastUsedAt = times[contents.records[index].ref.path]
        }
        contents.settings.lastUsesFilledIn = true
        return true
    }

    /// Puts back an earlier snapshot of the contents, to undo changes that
    /// could not be saved.
    public func restore(_ snapshot: VaultContents) {
        contents = snapshot
    }

    // MARK: Secrets

    /// The most a single secret may hold. Large enough for a certificate
    /// chain or a service-account file.
    public static let maximumSecretSize = 256 * 1024

    /// Seals a value for one field of one record.
    public func seal(_ value: Data, recordID: UUID, field: String, at date: Date = Date()) throws -> SealedSecret {
        guard !value.isEmpty else { throw CredValetError.invalid("a secret cannot be empty") }
        guard value.count <= Self.maximumSecretSize else {
            throw CredValetError.invalid("a secret cannot be larger than \(Self.maximumSecretSize / 1024) KB")
        }
        let salt = Data.random(count: 16)
        let box = try Sealing.seal(
            value, key: masterKey.derive(.field, salt: salt),
            authenticating: Self.fieldContext(recordID: recordID, field: field))
        return SealedSecret(salt: salt, box: box, updatedAt: date)
    }

    /// Decrypts a sealed value. The record id and field name must be the
    /// ones it was sealed for.
    ///
    /// This is the only place in credvalet where a stored secret becomes
    /// plaintext. Callers hand the result to a destination (a child's
    /// environment, an outgoing request, a signature) and never to a client.
    public func reveal(_ sealed: SealedSecret, recordID: UUID, field: String) throws -> Data {
        try Sealing.open(
            sealed.box, key: masterKey.derive(.field, salt: sealed.salt),
            authenticating: Self.fieldContext(recordID: recordID, field: field))
    }

    /// Decrypts a field of a record, where nil means the primary secret.
    /// Plain fields are returned as they are.
    public func revealValue(of record: Record, field name: String?) throws -> Data {
        let field = try record.resolveField(name)
        switch field.value {
        case .plain(let text): return Data(text.utf8)
        case .secret(let sealed): return try reveal(sealed, recordID: record.id, field: field.name)
        }
    }

    /// Sets a secret field on a record already in the vault.
    public func setSecret(_ value: Data, ref: Ref, field: String) throws {
        guard var record = record(ref) else { throw CredValetError.notFound("no record named \(ref)") }
        try Field.validateName(field)
        let sealed = try seal(value, recordID: record.id, field: field)
        record.setField(Field(name: field, value: .secret(sealed)))
        record.updatedAt = Date()
        try update(record)
    }

    private static func fieldContext(recordID: UUID, field: String) -> Data {
        Data("credvalet/v1/field|\(recordID.uuidString.lowercased())|\(field)".utf8)
    }
}
