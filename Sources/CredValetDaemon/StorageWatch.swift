import Foundation
import CredValetCore

// What the daemon keeps outside its own memory belongs to the person, and
// so every program running as them can get at it: the vault file can be
// deleted or swapped for an older copy, and the keychain lets any program
// delete an item or put other data in its place without asking anybody.
// None of that gives a secret away. It can take the vault away, though,
// and a key and a vault swapped as a pair would have the person type new
// secrets into a vault somebody else can read.
//
// While the daemon runs it holds both the vault and its key. So it looks,
// every few seconds and before each write, whether what is stored is still
// its own, and puts its own back if not. `OutsideChange` is what it found
// and did, `KeyWatch` the part about the key. The part about the file is in
// `VaultState.checkStorage`.
//
// With the daemon not running there is nothing to compare with. SECURITY.md
// says what that leaves open.

/// Something that happened, while the daemon ran, to what the daemon keeps
/// on disk or in the keychain, and what the daemon did about it.
public struct OutsideChange: Sendable, Equatable, Identifiable {
    public enum Subject: String, Sendable, Equatable {
        /// The vault file.
        case vault
        /// The master key, in the keychain or in its file.
        case key
    }

    /// What was found where the daemon's own should have been.
    public enum Finding: String, Sendable, Equatable {
        /// Nothing.
        case deleted
        /// Something else: another file, another key.
        case replaced
        /// A keychain item that this program is no longer given without
        /// the person being asked. Whether its data is still the key
        /// cannot be seen without asking.
        case unreadable
    }

    public let id: UUID
    public var time: Date
    public var subject: Subject
    public var finding: Finding
    /// Where the key is kept, `keychain` or `file`. Nil for the vault
    /// file.
    public var keyStore: String?
    /// The name of the file that holds what was found in the vault's
    /// place, if it was kept.
    public var kept: String?
    /// Why the daemon's own could not be put back, or nil if it was.
    public var problem: String?

    public init(
        id: UUID = UUID(), time: Date = Date(), subject: Subject, finding: Finding, keyStore: String? = nil,
        kept: String? = nil, problem: String? = nil
    ) {
        self.id = id
        self.time = time
        self.subject = subject
        self.finding = finding
        self.keyStore = keyStore
        self.kept = kept
        self.problem = problem
    }

    /// True if the daemon's own is in place again.
    public var isPutBack: Bool { problem == nil }

    /// What was found, in half a sentence. It does not say who did it:
    /// the daemon cannot know.
    public var found: String {
        switch (subject, keyStore, finding) {
        case (.vault, _, .deleted): return "the vault file was deleted while the daemon ran"
        case (.vault, _, _): return "the vault file was replaced while the daemon ran"
        case (.key, "file"?, .deleted): return "the key file was deleted while the daemon ran"
        case (.key, "file"?, _): return "the key file was replaced while the daemon ran"
        case (.key, _, .deleted): return "the vault's key was deleted from the keychain while the daemon ran"
        case (.key, _, .replaced): return "the vault's key in the keychain was replaced while the daemon ran"
        case (.key, _, .unreadable):
            return "the keychain item of the vault's key was changed while the daemon ran, "
                + "and was no longer given to this program without asking"
        }
    }

    /// What the daemon did about it, in the other half.
    public var done: String {
        if let problem { return "the daemon could not put its own back: \(problem)" }
        switch (subject, keyStore, finding) {
        case (.vault, _, .deleted): return "the daemon wrote it again from what it holds"
        case (.vault, _, _):
            return "the daemon put its own back and "
                + (kept.map { "kept what it found as \($0)" } ?? "wrote over what it found")
        case (.key, "file"?, _): return "the daemon wrote its own key again"
        case (.key, _, _): return "the daemon stored its own key again"
        }
    }

    /// One sentence for the log and the audit log. No secret is in it.
    public var summary: String { "\(found): \(done)" }
}

/// Keeps the stored master key the daemon's own for as long as the daemon
/// runs.
///
/// Nothing here ever asks the person for anything. It looks with
/// `MasterKeyProvider.peek`, which cannot bring up a dialog, and it writes
/// with `replace`, which cannot either.
///
/// Not thread-safe. `VaultState` calls it under its lock.
final class KeyWatch {
    let provider: any MasterKeyProvider
    private let key: MasterKey
    private let log: @Sendable (String) -> Void
    /// True once a key this program stored anew was still not given to
    /// it without asking. Storing it again and again would not change
    /// that, so an item that cannot be read is left alone from then on.
    private(set) var hasGivenUpReading = false
    /// The failure that was reported last. The same one is said once,
    /// not at every look.
    private var lastFailure: String?
    /// Why the stored key could not be looked at, as it was logged last.
    private var lastUnknown: String?

    init(provider: any MasterKeyProvider, key: MasterKey, log: @escaping @Sendable (String) -> Void) {
        self.provider = provider
        self.key = key
        self.log = log
    }

    private enum Stored {
        /// The daemon's key, readable without asking.
        case own
        case missing
        /// Another key, or something that is not a key.
        case other
        case needsPerson
        case unknown(String)
    }

    private func look() -> Stored {
        switch provider.peek() {
        case .key(let stored): return stored.rawRepresentation == key.rawRepresentation ? .own : .other
        case .missing: return .missing
        case .damaged: return .other
        case .needsPerson: return .needsPerson
        case .unknown(let reason): return .unknown(reason)
        }
    }

    /// What `takeOwnership` did.
    struct Takeover: Equatable {
        var succeeded: Bool
        var detail: String
    }

    /// Makes the stored key this program's own after a start for which
    /// the person was asked for their password.
    ///
    /// The keychain asks when the item's access list does not name this
    /// program, which is the case after every rebuild and every update
    /// that changes the signature. The person can answer "Always Allow",
    /// which adds this program to the list, or "Allow", which lets this
    /// one read through and changes nothing. After "Allow" every later
    /// read would ask again. A watch that may never ask could then not
    /// tell its own key from one that was put in its place: both are an
    /// item it is not given.
    ///
    /// So after such a start the item is written anew, once and on
    /// purpose. Removing and adding ask nothing, and the program that
    /// adds an item is the one its access list names. Nothing is given up
    /// by it: the person has just typed their password to let this very
    /// program have the key. After "Always Allow" nothing is written,
    /// because the item is given without asking already.
    ///
    /// - Returns: what was done, or nil if nothing had to be.
    func takeOwnership() -> Takeover? {
        guard case .needsPerson = look() else { return nil }
        do {
            try provider.replace(with: key)
        } catch {
            // What is missing now is put back by the next look.
            return Takeover(
                succeeded: false,
                detail: "the vault's key could not be stored anew after the \(provider.name) gave it for this once: "
                    + CredValetError.wrap(error).message)
        }
        if case .needsPerson = look() {
            hasGivenUpReading = true
            return Takeover(
                succeeded: false,
                detail: "the vault's key was stored anew and is still not given to this program without asking, "
                    + "so the item in the \(provider.name) is not checked while the daemon runs")
        }
        return Takeover(
            succeeded: true,
            detail: "the \(provider.name) gave the vault's key to this program for this once, so the daemon stored "
                + "it anew: the item now names this program, and it can be checked without asking")
    }

    /// Looks at the stored key and puts the daemon's own back if it is
    /// not that.
    ///
    /// - Returns: what was found and done, or nil if there is nothing to
    ///   say: the key is the daemon's own, it could not be looked at, or
    ///   the same failure was said before.
    func check(at date: Date = Date()) -> OutsideChange? {
        let finding: OutsideChange.Finding
        switch look() {
        case .own:
            if lastUnknown != nil {
                log("the stored master key can be checked again")
                lastUnknown = nil
            }
            lastFailure = nil
            return nil
        case .unknown(let reason):
            // A locked keychain is not a change, and not a reason to
            // write anything.
            if lastUnknown != reason {
                log("the stored master key cannot be checked now: \(reason)")
                lastUnknown = reason
            }
            return nil
        case .missing:
            finding = .deleted
        case .other:
            finding = .replaced
        case .needsPerson:
            guard !hasGivenUpReading else { return nil }
            finding = .unreadable
        }
        lastUnknown = nil

        var change = OutsideChange(time: date, subject: .key, finding: finding, keyStore: provider.name)
        do {
            try provider.replace(with: key)
            switch look() {
            case .own, .unknown:
                break
            case .needsPerson:
                // Not a second time: see `hasGivenUpReading`.
                hasGivenUpReading = true
                change.problem = "the key it stored anew is not given to it without asking either, "
                    + "so it stops checking the item until it is started again"
            case .missing, .other:
                change.problem = "what it stored did not stay. It tries again"
            }
        } catch {
            change.problem = CredValetError.wrap(error).message
                + ". It tries again, and until then the key is only in the running daemon"
        }

        guard let problem = change.problem else {
            lastFailure = nil
            return change
        }
        let failure = "\(finding.rawValue): \(problem)"
        guard failure != lastFailure else { return nil }
        lastFailure = failure
        return change
    }
}
