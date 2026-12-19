import AppKit
import CryptoKit
import Foundation

/// The system clipboard, as a way to get a secret into the vault without it
/// passing through a client, and out of it for a person to paste.
public enum Clipboard {
    /// Marks clipboard contents as sensitive. Clipboard managers that follow
    /// the nspasteboard.org convention do not record items carrying it.
    static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")

    /// Marks clipboard contents as there for a moment only, which a copied
    /// secret is. Managers that follow the same convention keep such items
    /// out of their history too, and some know only one of the two marks.
    static let transientType = NSPasteboard.PasteboardType("org.nspasteboard.TransientType")

    /// The secret this program last put on the system clipboard.
    private static let copied = CopiedSecret(board: NSPasteboard.general)

    public static func readString() -> String? {
        NSPasteboard.general.string(forType: .string)
    }

    /// Whether the clipboard holds text. This asks what kind of thing is
    /// there and does not read it.
    public static var holdsText: Bool {
        NSPasteboard.general.availableType(from: [.string]) != nil
    }

    /// Clears the clipboard if it still holds `text`. If the person copied
    /// something else in the meantime, it is left alone.
    public static func clear(ifStillContains text: String) {
        let pasteboard = NSPasteboard.general
        if pasteboard.string(forType: .string) == text {
            pasteboard.clearContents()
        }
    }

    /// Puts a secret on the clipboard for a person to paste, and removes
    /// it again after `lifetime` seconds unless something else has taken
    /// its place.
    ///
    /// The value stays on this Mac: it is not offered to the person's
    /// other devices. It is marked so that clipboard managers do not keep
    /// it.
    public static func copyConcealed(_ text: String, lifetime: TimeInterval = 30) {
        copied.copy(text, lifetime: lifetime)
    }

    /// Takes a secret that `copyConcealed` put on the clipboard off it
    /// again, if it is still there. Whatever else is there is left alone.
    ///
    /// For a program that is about to stop. The timer that would have
    /// cleared the clipboard stops with the program, and the secret would
    /// stay behind for whatever runs next.
    public static func clearCopiedSecret() {
        copied.clear()
    }
}

/// What `Clipboard` asks of a pasteboard. The system's is one. Tests bring
/// one of their own, so that nobody's clipboard is read or changed.
protocol ClipboardBoard: AnyObject {
    /// Goes up each time anybody writes to the pasteboard.
    var changeCount: Int { get }
    /// The first of `types` the pasteboard holds. Says what kind of thing
    /// is there without reading it.
    func availableType(from types: [NSPasteboard.PasteboardType]) -> NSPasteboard.PasteboardType?
    func string(forType dataType: NSPasteboard.PasteboardType) -> String?
    /// Empties the pasteboard for what is written next, and gives the
    /// change count that this write will have.
    @discardableResult
    func prepareForNewContents(with options: NSPasteboard.ContentsOptions) -> Int
    @discardableResult
    func setString(_ string: String, forType dataType: NSPasteboard.PasteboardType) -> Bool
    @discardableResult
    func clearContents() -> Int
}

extension NSPasteboard: ClipboardBoard {}

/// Follows whether the clipboard holds text, for a button that offers to
/// take what is there.
///
/// A person usually copies a value after the button has come up, so the
/// answer from that moment is soon out of date. Whoever shows the button
/// looks again every `interval`.
///
/// What is on the clipboard is never read here. The change count says
/// whether anybody has written, and only then is the pasteboard asked
/// what kind of thing it holds.
public struct ClipboardWatch {
    /// How long to leave between two looks while the button is on screen.
    public static let interval: Duration = .milliseconds(400)

    private let board: any ClipboardBoard
    /// The change count at the last look.
    private var seen: Int?
    /// The answer of the last look.
    public private(set) var holdsText = false

    /// Watches the system clipboard.
    public init() {
        self.init(board: NSPasteboard.general)
    }

    init(board: any ClipboardBoard) {
        self.board = board
    }

    /// Looks again, and says whether the clipboard holds text now.
    @discardableResult
    public mutating func look() -> Bool {
        let count = board.changeCount
        if count != seen {
            seen = count
            holdsText = board.availableType(from: [.string]) != nil
        }
        return holdsText
    }
}

/// A secret that was put on a pasteboard for a person to paste, and the
/// taking away of it: when its time is up, and when the program stops.
///
/// It is taken away only while it is still there. What the person, or
/// anything else, has put on the pasteboard since is not ours to remove.
final class CopiedSecret: @unchecked Sendable {
    /// Runs `work` once, `delay` seconds from now.
    typealias Timer = (_ delay: TimeInterval, _ work: @escaping @Sendable () -> Void) -> Void

    /// What is remembered of a copy. Enough to recognise the value on the
    /// pasteboard, and not the value itself: a second copy of a secret in
    /// memory for half a minute would be one more place to read it from.
    private struct Mark {
        /// Which copy this is, so that the timer of an earlier copy does
        /// not cut a later one short.
        let number: UInt64
        /// The pasteboard's change count for our write.
        let changeCount: Int
        /// SHA-256 of the text that was written.
        let digest: SHA256.Digest
    }

    private let board: any ClipboardBoard
    private let after: Timer
    private let lock = NSLock()
    private var mark: Mark?
    private var copies: UInt64 = 0

    /// - Parameters:
    ///   - board: the pasteboard to write to.
    ///   - after: how to wait. The main queue, unless a test would rather
    ///     not wait at all.
    init(
        board: any ClipboardBoard,
        after: @escaping Timer = { delay, work in
            DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
        }
    ) {
        self.board = board
        self.after = after
    }

    /// Writes `text` to the pasteboard and takes it off again after
    /// `lifetime` seconds, if it is still there then.
    func copy(_ text: String, lifetime: TimeInterval) {
        lock.lock()
        // For this Mac only. Without this the system offers what is copied
        // to the person's other devices, and a secret would leave the
        // machine.
        let changeCount = board.prepareForNewContents(with: .currentHostOnly)
        board.setString(text, forType: .string)
        board.setString("", forType: Clipboard.concealedType)
        board.setString("", forType: Clipboard.transientType)
        copies += 1
        let number = copies
        mark = Mark(number: number, changeCount: changeCount, digest: Self.digest(of: text))
        lock.unlock()
        after(lifetime) { self.clear(copy: number) }
    }

    /// Takes the copied secret off the pasteboard now, if it is still
    /// there.
    func clear() {
        clear(copy: nil)
    }

    /// - Parameter number: the copy whose time is up, or nil for whichever
    ///   is the latest.
    private func clear(copy number: UInt64?) {
        lock.lock()
        guard let mark, number == nil || number == mark.number else {
            lock.unlock()
            return
        }
        self.mark = nil
        lock.unlock()
        if stillHolds(mark) { board.clearContents() }
    }

    /// Whether the pasteboard holds what we put there.
    private func stillHolds(_ mark: Mark) -> Bool {
        // Nobody has written since. What is there is what we wrote, and
        // there is no need to read it.
        if board.changeCount == mark.changeCount { return true }
        // Somebody has. That does not mean the secret is gone: a clipboard
        // manager, or a program that wants the value to stay, may have
        // written the same text again. So look at what is there now, and
        // only if it is text at all.
        guard board.availableType(from: [.string]) != nil,
              let current = board.string(forType: .string) else { return false }
        return Self.digest(of: current) == mark.digest
    }

    private static func digest(of text: String) -> SHA256.Digest {
        SHA256.hash(data: Data(text.utf8))
    }
}
