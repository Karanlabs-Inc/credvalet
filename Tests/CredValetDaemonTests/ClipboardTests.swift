import AppKit
import XCTest
@testable import CredValetDaemon

/// A pasteboard that exists only inside a test. It counts changes the way
/// the system's does, and remembers what it was asked.
final class StandInBoard: ClipboardBoard {
    private(set) var changeCount = 0
    private(set) var contents: [NSPasteboard.PasteboardType: String] = [:]
    /// What the contents that are there now were written with.
    private(set) var options: NSPasteboard.ContentsOptions = []
    /// How often the text itself was read.
    private(set) var reads = 0
    /// How often it was asked what kind of thing it holds.
    private(set) var questions = 0

    var text: String? { contents[.string] }

    func availableType(from types: [NSPasteboard.PasteboardType]) -> NSPasteboard.PasteboardType? {
        questions += 1
        return types.first { contents[$0] != nil }
    }

    func string(forType dataType: NSPasteboard.PasteboardType) -> String? {
        reads += 1
        return contents[dataType]
    }

    @discardableResult
    func prepareForNewContents(with options: NSPasteboard.ContentsOptions) -> Int {
        contents = [:]
        self.options = options
        changeCount += 1
        return changeCount
    }

    @discardableResult
    func setString(_ string: String, forType dataType: NSPasteboard.PasteboardType) -> Bool {
        contents[dataType] = string
        return true
    }

    @discardableResult
    func clearContents() -> Int {
        prepareForNewContents(with: [])
    }

    /// What it looks like from here when the person, or a program, copies
    /// some text.
    func somebodyCopies(_ text: String) {
        clearContents()
        setString(text, forType: .string)
    }

    /// The same for something that is not text.
    func somebodyCopiesAPicture() {
        clearContents()
        setString("not really a picture", forType: .png)
    }
}

/// Timers that go off when a test says so.
final class HeldTimers: @unchecked Sendable {
    private(set) var delays: [TimeInterval] = []
    private var work: [@Sendable () -> Void] = []

    func hold(_ delay: TimeInterval, _ work: @escaping @Sendable () -> Void) {
        delays.append(delay)
        self.work.append(work)
    }

    /// The time of the timer that was set `index`-th is up.
    func fire(_ index: Int = 0) {
        work[index]()
    }
}

/// Copying a secret for a person to paste: where the copy may go, and
/// when it is taken away again.
///
/// The clipboard of whoever runs the tests is not involved. The tests use
/// a pasteboard of their own, and the one that talks to the system uses a
/// pasteboard with a name nobody else knows.
final class ClipboardTests: XCTestCase {
    /// Made up, and put together here so that nothing in this file looks
    /// like a key to a scanner.
    private let secret = "made-up-" + UUID().uuidString
    private let board = StandInBoard()
    private let timers = HeldTimers()
    private lazy var copied = CopiedSecret(board: board, after: timers.hold)

    func testACopiedSecretStaysOnThisMacAndIsMarkedForClipboardManagers() {
        copied.copy(secret, lifetime: 30)

        XCTAssertEqual(board.text, secret)
        XCTAssertEqual(board.options, .currentHostOnly, "not offered to the person's other devices")
        XCTAssertNotNil(board.contents[Clipboard.concealedType])
        XCTAssertNotNil(board.contents[Clipboard.transientType])
        XCTAssertEqual(Clipboard.concealedType.rawValue, "org.nspasteboard.ConcealedType")
        XCTAssertEqual(Clipboard.transientType.rawValue, "org.nspasteboard.TransientType")
        XCTAssertEqual(timers.delays, [30])
    }

    func testItIsTakenAwayWhenItsTimeIsUp() {
        copied.copy(secret, lifetime: 30)
        timers.fire()

        XCTAssertTrue(board.contents.isEmpty)
        XCTAssertEqual(board.reads, 0, "nobody wrote in between, so there was nothing to read")
    }

    func testWhatThePersonCopiedSinceIsLeftAlone() {
        copied.copy(secret, lifetime: 30)
        board.somebodyCopies("a line from a document")
        timers.fire()

        XCTAssertEqual(board.text, "a line from a document")
    }

    func testAPictureCopiedSinceIsLeftAloneAndNotRead() {
        copied.copy(secret, lifetime: 30)
        board.somebodyCopiesAPicture()
        timers.fire()

        XCTAssertNotNil(board.contents[.png])
        XCTAssertEqual(board.reads, 0, "what is there is not text, so it cannot be the secret")
    }

    /// A change count that moved does not mean the secret is gone. A
    /// program that writes the same text again must not be able to keep
    /// it on the clipboard for good.
    func testTheSameTextWrittenAgainByAnotherProgramIsTakenAway() {
        copied.copy(secret, lifetime: 30)
        let ours = board.changeCount
        board.somebodyCopies(secret)
        XCTAssertNotEqual(board.changeCount, ours)
        timers.fire()

        XCTAssertTrue(board.contents.isEmpty)
    }

    func testTextThatOnlyResemblesTheSecretIsLeftAlone() {
        copied.copy(secret, lifetime: 30)
        board.somebodyCopies(secret + " ")
        timers.fire()

        XCTAssertEqual(board.text, secret + " ")
    }

    // MARK: When the program stops

    func testStoppingTakesAwayASecretThatIsStillThere() {
        copied.copy(secret, lifetime: 30)
        copied.clear()

        XCTAssertTrue(board.contents.isEmpty)
    }

    func testStoppingTakesAwayASecretSomebodyWroteAgain() {
        copied.copy(secret, lifetime: 30)
        board.somebodyCopies(secret)
        copied.clear()

        XCTAssertTrue(board.contents.isEmpty)
    }

    func testStoppingLeavesWhatThePersonCopiedSince() {
        copied.copy(secret, lifetime: 30)
        board.somebodyCopies("https://example.com/docs")
        copied.clear()

        XCTAssertEqual(board.text, "https://example.com/docs")
    }

    func testStoppingWithNothingCopiedTouchesNothing() {
        board.somebodyCopies("the person's own")
        let before = board.changeCount
        copied.clear()

        XCTAssertEqual(board.text, "the person's own")
        XCTAssertEqual(board.changeCount, before)
        XCTAssertEqual(board.reads, 0)
    }

    /// Once the secret has been taken away, the same text on the
    /// clipboard later is the person's business: they got it from
    /// somewhere else.
    func testTheSameTextCopiedAfterItsTimeWasUpIsLeftAlone() {
        copied.copy(secret, lifetime: 30)
        timers.fire()
        board.somebodyCopies(secret)
        copied.clear()
        timers.fire()

        XCTAssertEqual(board.text, secret)
    }

    // MARK: One copy after another

    func testASecondCopyIsNotCutShortByTheTimerOfTheFirst() {
        copied.copy(secret, lifetime: 30)
        copied.copy(secret, lifetime: 30)
        timers.fire(0)
        XCTAssertEqual(board.text, secret, "the second copy has its own thirty seconds")

        timers.fire(1)
        XCTAssertTrue(board.contents.isEmpty)
    }

    func testOnlyTheLatestCopyIsLookedFor() {
        let other = "made-up-" + UUID().uuidString
        copied.copy(secret, lifetime: 30)
        copied.copy(other, lifetime: 30)
        // The first value again, from somewhere else. It is no longer the
        // one this program is answerable for.
        board.somebodyCopies(secret)
        timers.fire(0)
        timers.fire(1)

        XCTAssertEqual(board.text, secret)
    }

    // MARK: What is kept

    /// The value is recognised by its hash. A copy of it kept in memory
    /// to compare with would be one more place to read it from.
    func testTheValueItselfIsNotKept() {
        copied.copy(secret, lifetime: 30)
        board.somebodyCopies("something else")

        var kept = ""
        dump(copied, to: &kept)
        XCTAssertTrue(kept.contains("something else"), "the dump shows what the stand-in holds")
        XCTAssertFalse(kept.contains(secret))
    }

    // MARK: A button that offers to take what is on the clipboard

    /// The usual order of events. The prompt comes up, and then the
    /// person goes and copies the key it asks for.
    func testTextCopiedAfterTheWatchBeganIsSeen() {
        var watch = ClipboardWatch(board: board)
        XCTAssertFalse(watch.look())
        XCTAssertFalse(watch.holdsText)

        board.somebodyCopies(secret)
        XCTAssertTrue(watch.look())
        XCTAssertTrue(watch.holdsText)
    }

    func testTextThatWasThereBeforeIsSeenAtTheFirstLook() {
        board.somebodyCopies(secret)
        var watch = ClipboardWatch(board: board)
        XCTAssertFalse(watch.holdsText, "nothing is known before the first look")

        XCTAssertTrue(watch.look())
    }

    func testTheButtonGoesOffAgainWhenTheTextIsGone() {
        var watch = ClipboardWatch(board: board)
        board.somebodyCopies(secret)
        XCTAssertTrue(watch.look())

        board.somebodyCopiesAPicture()
        XCTAssertFalse(watch.look())

        board.somebodyCopies(secret)
        XCTAssertTrue(watch.look())

        board.clearContents()
        XCTAssertFalse(watch.look())
    }

    /// The value is the person's until they click the button. Watching
    /// only ever asks what kind of thing is there.
    func testWatchingNeverReadsWhatIsOnTheClipboard() {
        var watch = ClipboardWatch(board: board)
        watch.look()
        board.somebodyCopies(secret)
        watch.look()
        board.somebodyCopies("something else")
        watch.look()
        board.somebodyCopiesAPicture()
        watch.look()

        XCTAssertEqual(board.reads, 0)
    }

    func testTheClipboardIsAskedOnlyWhenSomebodyHasWritten() {
        var watch = ClipboardWatch(board: board)
        for _ in 0..<5 { watch.look() }
        XCTAssertEqual(board.questions, 1)

        board.somebodyCopies(secret)
        for _ in 0..<5 { watch.look() }
        XCTAssertEqual(board.questions, 2)
    }

    // MARK: The system's own pasteboard

    /// The same on a pasteboard of the system's, to see that it takes the
    /// calls the way the stand-in does. It has a name of its own and is
    /// not the clipboard: nothing a person copied is read or replaced.
    func testAPasteboardOfTheSystemsBehavesLikeTheStandIn() throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        XCTAssertNotEqual(board.name, NSPasteboard.general.name)
        let copied = CopiedSecret(board: board, after: timers.hold)

        copied.copy(secret, lifetime: 30)
        try XCTSkipUnless(board.string(forType: .string) == secret, "no pasteboard server to talk to here")
        let types = board.types ?? []
        XCTAssertTrue(types.contains(Clipboard.concealedType), "\(types)")
        XCTAssertTrue(types.contains(Clipboard.transientType), "\(types)")

        // Written again by somebody else: the count moves, the text is
        // the same.
        let ours = board.changeCount
        board.clearContents()
        board.setString(secret, forType: .string)
        XCTAssertNotEqual(board.changeCount, ours)
        timers.fire(0)
        XCTAssertNil(board.string(forType: .string))

        // Replaced by something else: left alone.
        copied.copy(secret, lifetime: 30)
        board.clearContents()
        board.setString("something else", forType: .string)
        timers.fire(1)
        XCTAssertEqual(board.string(forType: .string), "something else")

        // Untouched: taken away without a look at it.
        copied.copy(secret, lifetime: 30)
        var watch = ClipboardWatch(board: board)
        XCTAssertTrue(watch.look())
        copied.clear()
        XCTAssertNil(board.string(forType: .string))
        XCTAssertFalse(watch.look())
    }
}
