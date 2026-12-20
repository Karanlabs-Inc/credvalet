import CryptoKit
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
        /// The daemon's key is where the daemon keeps it, in a second
        /// item of its own. What is new is the item in the key's own
        /// place, which another program made: another key that this
        /// program would be given, or a change of what stood there.
        case placeTaken
    }

    public let id: UUID
    public var time: Date
    public var subject: Subject
    public var finding: Finding
    /// Where the key is kept, `keychain` or `file`. Nil for the vault
    /// file.
    public var keyStore: String?
    /// The name of what was found in the daemon's own place, if it is
    /// still there. For the vault file, the file next to the vault that
    /// holds it now. For the key, the account of the keychain item that
    /// the daemon could not remove, so that it stored its key beside it.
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
        // Not "while the daemon ran": the first look after a start can
        // find it too.
        case (.key, _, .placeTaken):
            return "another program's item was found in the place of the vault's key in the keychain"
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
        case (.key, _, .placeTaken):
            guard let kept else { return "the daemon removed it and stored its own key there again" }
            return "the daemon's own key is untouched, in the second item it keeps it in. The item it found is "
                + "not the daemon's to remove without asking: it is still in the keychain, with the account "
                + "'\(kept)'"
        case (.key, _, _):
            guard let kept else { return "the daemon stored its own key again" }
            return "the daemon stored its own key again, in a second item. The item it found is another "
                + "program's, which the daemon cannot remove without asking: it is still in the keychain, "
                + "with the account '\(kept)'"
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
    /// What stood in the key's own place at the last look, while the key
    /// was kept beside it. Nil while the key is not kept beside anything.
    ///
    /// The daemon's key being safe in its second item is no reason to
    /// stop looking at the first. A program that wants the person to end
    /// up in a vault of its own needs a key there that this program is
    /// given, and can put it there long before it swaps the file. So what
    /// stands there is compared from look to look, and a change is said.
    private var inTheWay: String?

    init(provider: any MasterKeyProvider, key: MasterKey, log: @escaping @Sendable (String) -> Void) {
        self.provider = provider
        self.key = key
        self.log = log
    }

    private enum Stored {
        /// The daemon's key, in its own place and given without asking.
        case own
        /// The daemon's key, given without asking, in a second place:
        /// the first is taken by an item the daemon cannot remove. The
        /// text is what stands in the first, see `sight`.
        case beside(String)
        /// The same, with the first place empty again.
        case besideAndFree
        case missing
        /// Another key, or something that is not a key.
        case other
        case needsPerson
        case unknown(String)
    }

    private func look() -> Stored {
        let first = provider.peek()
        switch first {
        case .key(let stored) where stored.rawRepresentation == key.rawRepresentation:
            return .own
        case .unknown(let reason):
            // With the keychain locked nothing in it can be looked at,
            // the second place included.
            return .unknown(reason)
        default:
            break
        }
        if provider.keysWithoutAsking().contains(where: { $0.rawRepresentation == key.rawRepresentation }) {
            if case .missing = first { return .besideAndFree }
            return .beside(Self.sight(of: first))
        }
        switch first {
        case .missing: return .missing
        case .needsPerson: return .needsPerson
        case .key, .damaged, .unknown: return .other
        }
    }

    /// What an item that is not given without asking looks like from
    /// here. One such item cannot be told from another.
    private static let notGiven = "not given"

    /// What stands in the key's own place, as a text that is the same
    /// for the same thing at the next look. Another program's key is
    /// kept as its hash: this program has no use for the key itself.
    private static func sight(of stored: StoredKey) -> String {
        switch stored {
        case .key(let other): return "key " + Data(SHA256.hash(data: other.rawRepresentation)).hexString
        case .damaged(let reason): return "no key: " + reason
        case .needsPerson, .missing, .unknown: return notGiven
        }
    }

    /// What `takeOwnership` did.
    struct Takeover: Equatable {
        var succeeded: Bool
        var detail: String
    }

    /// Stores the key where this program is given it without asking,
    /// after a start for which the person was asked for their password.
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
    /// So after such a start the key is stored a second time, once and
    /// on purpose, in an item this program makes. Adding an item asks
    /// nothing, and the program that adds it is the one its access list
    /// names. The older item belongs to the build from before, which
    /// makes it another program's: it cannot be removed without asking,
    /// so it stays as it is. Nothing is given up by this: the person has
    /// just typed their password to let this very program have the key.
    /// The next start of this build finds the key in the second item
    /// and asks nobody. After "Always Allow" nothing is written, because
    /// the item is given without asking already.
    ///
    /// - Returns: what was done, or nil if nothing had to be.
    func takeOwnership() -> Takeover? {
        guard case .needsPerson = look() else { return nil }
        let stillThere: String?
        do {
            stillThere = try provider.replace(with: key)
        } catch {
            // What is missing now is put back by the next look.
            return Takeover(
                succeeded: false,
                detail: "the vault's key could not be stored anew after the \(provider.name) gave it for this once: "
                    + CredValetError.wrap(error).message)
        }
        switch look() {
        case .beside(let sight):
            inTheWay = sight
        case .own, .besideAndFree, .unknown:
            break
        case .needsPerson, .missing, .other:
            hasGivenUpReading = true
            return Takeover(
                succeeded: false,
                detail: "the vault's key was stored anew and is still not given to this program without asking, "
                    + "so the item in the \(provider.name) is not checked while the daemon runs")
        }
        let start = "the \(provider.name) gave the vault's key to this program for this once, so the daemon stored it "
        return Takeover(
            succeeded: true,
            detail: stillThere == nil
                ? start + "anew: the item now names this program, and it can be checked without asking"
                : start + "a second time, in an item of its own: that one it is given without asking, now and "
                    + "at the next start. The older item is not this program's to remove and stays as it is")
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
            inTheWay = nil
            settled()
            return nil
        case .beside(let sight):
            // An item this program is not given, there at the first
            // look, is what an "Allow" leaves: the item of the build
            // from before. Anything else that is new is said.
            if sight == inTheWay || (inTheWay == nil && sight == Self.notGiven) {
                inTheWay = sight
                settled()
                return nil
            }
            finding = .placeTaken
        case .besideAndFree:
            // The item that was in the way is gone, which is what the
            // person was asked to see to. Not a change to report.
            inTheWay = nil
            lastUnknown = nil
            lastFailure = nil
            do {
                if try provider.replace(with: key) == nil {
                    log("the place of the vault's key in the \(provider.name) is free again, so the key is stored there again")
                }
            } catch {
                // The key is stored either way. The next look tries again.
            }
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
            change.kept = try provider.replace(with: key)
            switch look() {
            case .beside(let sight):
                inTheWay = sight
            case .own, .besideAndFree:
                inTheWay = nil
            case .unknown:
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
                + (finding == .placeTaken
                    ? ". It tries again. Its own key is still in its second item"
                    : ". It tries again, and until then the key is only in the running daemon")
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

    /// The stored key is the daemon's own and given without asking.
    private func settled() {
        if lastUnknown != nil {
            log("the stored master key can be checked again")
            lastUnknown = nil
        }
        lastFailure = nil
    }
}
