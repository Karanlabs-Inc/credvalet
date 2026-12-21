import CoreFoundation
import CoreGraphics
import Foundation
import CredValetCore

/// One window with a question in it, as the system draws it.
struct Dialog: Equatable, Sendable {
    /// The line in bold at the top.
    var title: String
    /// What stands under it. Lines are separated by line feeds.
    var text: String
    /// What the buttons say, one to three of them. The first is the one
    /// the Return key presses.
    var buttons: [String]
    /// The label of a field that hides what is typed into it, for a
    /// dialog that asks for a value.
    var hiddenField: String?
    /// Whether it carries the sign for caution.
    var caution = false
}

/// What came of showing a dialog.
enum DialogAnswer: Equatable, Sendable {
    /// The button with this index in `Dialog.buttons` was pressed.
    /// `typed` is what the hidden field held, for a dialog that has one.
    case button(Int, typed: String?)
    /// It went away without an answer: it was taken back, nobody answered
    /// for as long as it stays, or it was closed with Escape.
    case closed
    /// It could not be shown, for the reason given.
    case failed(String)
}

/// Shows dialogs: the system for a daemon, a script for a test.
protocol DialogPresenter: Sendable {
    /// How many lines of text a dialog has room for, title and all, on
    /// the screen as it is now. See `DialogApprover.fits`.
    var room: Int { get }
    /// Shows a dialog and waits on the calling thread for as long as a
    /// person takes. Returns `.closed` soon after `withdrawal` happens,
    /// with the dialog off the screen.
    func show(_ dialog: Dialog, unless withdrawal: DialogWithdrawal) -> DialogAnswer
}

/// Set when the daemon takes a question back, and knows how to take the
/// dialog that asks it off the screen.
final class DialogWithdrawal: @unchecked Sendable {
    private let lock = NSLock()
    private var withdrawn = false
    private var takeDown: (() -> Void)?

    var happened: Bool { lock.withLock { withdrawn } }

    /// Nobody waits for the answer any more.
    func happen() {
        let action: (() -> Void)? = lock.withLock {
            withdrawn = true
            defer { takeDown = nil }
            return takeDown
        }
        action?()
    }

    /// Says how to take down the dialog that is on screen from now on.
    /// Runs it at once if the question was already taken back.
    func whenItHappens(_ action: @escaping () -> Void) {
        let late = lock.withLock {
            if !withdrawn { takeDown = action }
            return withdrawn
        }
        if late { action() }
    }

    /// The dialog is gone. There is nothing left to take down.
    func nothingShown() {
        lock.withLock { takeDown = nil }
    }
}

/// The alert the system shows for a program that has no windows of its
/// own (`CFUserNotification`). It is drawn by a program of the system, in
/// front of everything else.
///
/// It does not scroll. A text that is too long makes a window taller than
/// the screen, with its end and its buttons out of sight, so what is shown
/// here has been measured first: see `DialogApprover.fits`.
struct SystemDialogs: DialogPresenter {
    /// The room on the lowest screen that is in use: the dialog comes up
    /// on one of them, and which is the system's choice.
    var room: Int {
        var count: UInt32 = 0
        guard CGGetActiveDisplayList(0, nil, &count) == .success, count > 0 else { return DialogApprover.roomUnknown }
        var displays = [CGDirectDisplayID](repeating: 0, count: Int(count))
        guard CGGetActiveDisplayList(count, &displays, &count) == .success else { return DialogApprover.roomUnknown }
        let heights = displays.prefix(Int(count)).map { Double(CGDisplayBounds($0).height) }.filter { $0 > 0 }
        guard let lowest = heights.min() else { return DialogApprover.roomUnknown }
        return DialogApprover.room(onScreenOfHeight: lowest)
    }

    /// How long a dialog stays up if nothing takes it down, in seconds.
    ///
    /// The daemon takes a question back when it stops waiting for the
    /// answer, well before this. A daemon that is killed takes nothing
    /// back, and its dialog would otherwise stay for good, asking a
    /// question whose answer goes nowhere.
    static let longestStay: TimeInterval = Daemon.approvalTimeout + 30

    /// How long the dialogs this one shows stay up. Longer only for one
    /// that asks about no request: see `DialogApprover.tell`.
    var stay: TimeInterval = SystemDialogs.longestStay

    func show(_ dialog: Dialog, unless withdrawal: DialogWithdrawal) -> DialogAnswer {
        guard !dialog.buttons.isEmpty, dialog.buttons.count <= 3 else {
            return .failed("a dialog has one to three buttons")
        }
        guard !withdrawal.happened else { return .closed }

        var entries: [CFString: Any] = [
            kCFUserNotificationAlertHeaderKey: dialog.title,
            kCFUserNotificationAlertMessageKey: dialog.text,
            kCFUserNotificationDefaultButtonTitleKey: dialog.buttons[0],
        ]
        if dialog.buttons.count > 1 { entries[kCFUserNotificationAlternateButtonTitleKey] = dialog.buttons[1] }
        if dialog.buttons.count > 2 { entries[kCFUserNotificationOtherButtonTitleKey] = dialog.buttons[2] }
        var flags = CFOptionFlags(dialog.caution ? kCFUserNotificationCautionAlertLevel : kCFUserNotificationNoteAlertLevel)
        if let field = dialog.hiddenField {
            entries[kCFUserNotificationTextFieldTitlesKey] = [field]
            flags |= CFUserNotificationSecureTextField(0)
        }

        var error: Int32 = 0
        guard let alert = CFUserNotificationCreate(
            kCFAllocatorDefault, stay, flags, &error, entries as CFDictionary), error == 0
        else {
            return .failed("the system showed no dialog (error \(error)). There may be no screen to show one on")
        }
        Self.shown.add(alert)
        defer { Self.shown.remove(alert) }
        withdrawal.whenItHappens { CFUserNotificationCancel(alert) }
        defer { withdrawal.nothingShown() }

        var response: CFOptionFlags = 0
        // The dialog leaves by itself after `stay`. The wait is a little
        // longer, so that it ends with an answer either way.
        let status = CFUserNotificationReceiveResponse(alert, stay + 10, &response)
        guard status == 0 else {
            CFUserNotificationCancel(alert)
            return .closed
        }
        // An answer to a question that was taken back is not one.
        guard !withdrawal.happened else { return .closed }

        // The two lowest bits say which button: 0 to 2 in the order of
        // `buttons`, and 3 for a dialog that was closed, taken back or
        // left alone until it went away.
        let pressed = Int(response & 0x3)
        guard pressed < dialog.buttons.count else { return .closed }
        var typed: String?
        if dialog.hiddenField != nil {
            typed = CFUserNotificationGetResponseValue(alert, kCFUserNotificationTextFieldValuesKey, 0) as String?
        }
        return .button(pressed, typed: typed)
    }

    /// The dialogs that are on screen for this process.
    private static let shown = Shown()

    /// Takes down every dialog this process has on screen. For a daemon
    /// that stops: a dialog outlives the program that asked.
    static func takeDownAll() {
        shown.cancelAll()
    }

    private final class Shown: @unchecked Sendable {
        private let lock = NSLock()
        private var alerts: [CFUserNotification] = []

        func add(_ alert: CFUserNotification) {
            lock.withLock { alerts.append(alert) }
        }

        func remove(_ alert: CFUserNotification) {
            lock.withLock { alerts.removeAll { $0 === alert } }
        }

        func cancelAll() {
            for alert in lock.withLock({ alerts }) { CFUserNotificationCancel(alert) }
        }
    }
}

/// Asks in a dialog of the system, for a daemon that has no terminal and
/// no app around it: one that was started in the background at login.
///
/// A dialog shows the whole request, as the terminal prompt does, and has
/// a button for each answer. Its yes is a click, and a program can click.
/// So this is on its own what the terminal prompt is on its own: good for
/// a vault whose key is in a file. For a key in the keychain, `credvaletd`
/// puts a `PresenceBackedApprover` around it, and the click says what is
/// wanted while the fingerprint says who wants it.
public final class DialogApprover: Approver, @unchecked Sendable {
    public let name = "dialog"
    public let confirmsPresence = false
    /// One dialog at a time, and off the cooperative thread pool: a
    /// dialog is waited for as long as a person takes to answer.
    private let queue = DispatchQueue(label: "credvalet.dialog-approver")
    private let dialogs: any DialogPresenter
    private let armingDelay: TimeInterval

    /// How long after a dialog has come up a yes is not taken, in
    /// seconds: the time the app keeps its buttons off for. A dialog
    /// appears over whatever a person is doing, and a click or a key
    /// that was on its way to something else is not an answer to it.
    public static let armingDelay: TimeInterval = 0.7

    /// How often a dialog is shown again because its yes came too soon,
    /// before the answer is taken to be no.
    static let mostEarlyAnswers = 3

    public init() {
        dialogs = SystemDialogs()
        armingDelay = Self.armingDelay
    }

    /// For tests, which answer in the place of a person, and at once.
    init(dialogs: any DialogPresenter, armingDelay: TimeInterval = 0) {
        self.dialogs = dialogs
        self.armingDelay = armingDelay
    }

    /// Shows a dialog and waits for its answer. A yes that comes sooner
    /// than a person could have read the dialog is not taken, and the
    /// dialog is shown again. A no is taken whenever it comes.
    ///
    /// The system's dialog has no way to keep a button off, so the
    /// answer is weighed here.
    private func show(
        _ dialog: Dialog, unless withdrawal: DialogWithdrawal, isYes: (DialogAnswer) -> Bool
    ) -> DialogAnswer {
        for _ in 0...Self.mostEarlyAnswers {
            let shown = ProcessInfo.processInfo.systemUptime
            let answer = dialogs.show(dialog, unless: withdrawal)
            guard isYes(answer), ProcessInfo.processInfo.systemUptime - shown < armingDelay else { return answer }
        }
        return .closed
    }

    /// Says why macOS is about to ask for the login password, before it
    /// does, and lets the person have the daemon leave instead.
    ///
    /// A daemon that was started in the background has nowhere else to
    /// say it, and the system's own dialog names a program and a keychain
    /// item and nothing more. Whether a password belongs in it depends on
    /// whether the person has just built or updated the daemon, which
    /// only they know: see `Daemon.keyPromptExplanation`.
    ///
    /// - Returns: false if the daemon should not go on. That is the
    ///   answer too if the dialog could not be shown or was closed.
    public static func announceKeyPrompt() -> Bool {
        let dialog = Dialog(
            title: "\(Brand.displayName): macOS is about to ask for your login password",
            text: Daemon.keyPromptExplanation, buttons: [keyPromptStop, keyPromptGoOn], caution: true)
        return SystemDialogs().show(dialog, unless: DialogWithdrawal()) == .button(1, typed: nil)
    }

    static let keyPromptGoOn = "Continue"
    static let keyPromptStop = "Do Not Start"

    /// Tells the person something in a dialog, and waits on the calling
    /// thread until they have answered it or it has gone.
    ///
    /// For what a daemon in the background has to say that is no
    /// question about a request, such as that there is a newer release.
    /// Nothing is decided by the answer, so the dialog may stay up for
    /// long. It is taken down with the others by `takeDownAll`.
    ///
    /// - Parameters:
    ///   - buttons: One to three of them. The first is the one the Return
    ///     key presses.
    ///   - stay: How long it stays up if nobody answers, in seconds.
    /// - Returns: the index of the button that was pressed, or nil if the
    ///   dialog went away without one.
    /// - Throws: `CredValetError.unavailable` if it could not be shown.
    public static func tell(title: String, text: String, buttons: [String], stay: TimeInterval) throws -> Int? {
        let dialog = Dialog(title: title, text: text, buttons: buttons)
        switch SystemDialogs(stay: stay).show(dialog, unless: DialogWithdrawal()) {
        case .button(let index, _): return index
        case .closed: return nil
        case .failed(let reason): throw CredValetError.unavailable(reason)
        }
    }

    /// Takes down the dialogs of this process that are still on screen.
    /// A program that hosts a daemon with this approver calls it when it
    /// stops.
    public static func takeDownAll() {
        SystemDialogs.takeDownAll()
    }

    public func decide(_ request: ApprovalRequest) async -> ApprovalDecision {
        let withdrawal = DialogWithdrawal()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                queue.async { continuation.resume(returning: self.decideBlocking(request, unless: withdrawal)) }
            }
        } onCancel: {
            withdrawal.happen()
        }
    }

    public func promptForSecret(_ prompt: SecretPrompt) async -> Data? {
        let withdrawal = DialogWithdrawal()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                queue.async { continuation.resume(returning: self.promptBlocking(prompt, unless: withdrawal)) }
            }
        } onCancel: {
            withdrawal.happen()
        }
    }

    // MARK: A request

    /// What the requester is told when a request has more to it than a
    /// dialog shows in full.
    static let tooLong =
        "it is too long to show in full in an approval dialog. Ask for it in smaller steps, or have it approved "
        + "in the \(Brand.displayName) app or on the terminal of `\(Brand.cli)d`"

    static let deny = "Deny"
    static let allow = "Allow Once"
    static let dismiss = "Dismiss"

    /// The button that says yes for a while.
    static func allowForAWhile(_ request: ApprovalRequest) -> String {
        "Allow for \(TerminalApprover.describe(request.duration))"
    }

    private func decideBlocking(_ request: ApprovalRequest, unless withdrawal: DialogWithdrawal) -> ApprovalDecision {
        // Taken back while it waited for its turn: it is never shown.
        guard !withdrawal.happened else { return .denied(reason: Daemon.requesterGone) }
        let dialog = Self.dialog(for: request)
        // A dialog that would be cut off is not shown at all.
        guard Self.fits(dialog, room: dialogs.room) else { return .denied(reason: Self.tooLong) }

        let answer = show(dialog, unless: withdrawal) { answer in
            if case .button(let pressed, _) = answer { return pressed > 0 }
            return false
        }
        switch answer {
        case .failed(let why):
            return .denied(reason: "there is no dialog to ask for approval in: \(why)")
        case .closed:
            return .denied(reason: withdrawal.happened ? Daemon.requesterGone : Daemon.declined)
        case .button(let pressed, _):
            // Nothing to say yes to. Whatever was pressed, the answer is no.
            guard request.notice == nil else { return .denied(reason: Daemon.declined) }
            switch pressed {
            case 1: return .approved(remember: false)
            case 2 where request.rememberable: return .approved(remember: true)
            default: return .denied(reason: Daemon.declined)
            }
        }
    }

    /// The dialog that puts a request to a person.
    ///
    /// The first button, which Return presses, is the one that refuses. A
    /// dialog comes up over whatever a person is doing, and a key meant
    /// for something else must not be a yes.
    ///
    /// The text is plain, and the details quote what a client sent. So
    /// what the daemon says itself comes first, each statement a
    /// paragraph of its own: a client cannot make a line break, and
    /// nothing it wrote can stand above the daemon's own words or pass
    /// for the first of them. Each detail starts with a mark, so that
    /// the end of a long one that runs on is not taken for the next.
    static func dialog(for request: ApprovalRequest) -> Dialog {
        var paragraphs: [String] = []
        if !request.records.isEmpty {
            let records = request.records.map(\.path).joined(separator: ", ")
            paragraphs.append("\(request.records.count == 1 ? "Record" : "Records"): \(records)")
        }
        if let warning = request.handOverWarning { paragraphs.append("WARNING: \(warning)") }

        var buttons = [deny, allow]
        if let notice = request.notice {
            paragraphs.append("This cannot be approved: \(notice)")
            buttons = [dismiss]
        } else if request.rememberable {
            let longer = allowForAWhile(request)
            paragraphs.append("\"\(longer)\" allows this again without asking, \(request.rememberScope).")
            buttons.append(longer)
        }
        if !request.details.isEmpty { paragraphs.append(marked(request.details)) }
        return Dialog(
            title: "\(Brand.displayName): \(request.requester.summary) wants to \(request.action)",
            text: paragraphs.joined(separator: "\n\n"), buttons: buttons,
            caution: request.handsOver || request.notice != nil)
    }

    /// Details as a dialog lists them, a line each with a mark in front.
    static func marked(_ details: [String]) -> String {
        details.map { "\u{2022} \($0)" }.joined(separator: "\n")
    }

    // MARK: A value

    static let store = "Store"
    static let cancel = "Cancel"
    static let storeAnyway = "Store Anyway"

    private func promptBlocking(_ prompt: SecretPrompt, unless withdrawal: DialogWithdrawal) -> Data? {
        guard !withdrawal.happened else { return nil }
        let dialog = Self.dialog(for: prompt)
        guard Self.fits(dialog, room: dialogs.room) else { return nil }
        let answer = show(dialog, unless: withdrawal, isYes: Self.stores)
        guard case .button(let pressed, let typed) = answer else { return nil }
        // No value is asked for, so none is taken as one.
        guard prompt.notice == nil, pressed == 0, let typed else { return nil }
        // Spaces and line ends around a value come from copying it.
        let value = Data(typed.trimmingCharacters(in: .whitespacesAndNewlines).utf8)
        guard !value.isEmpty else { return nil }

        // Said here, to the person, now that the value is there. The
        // requester gets the same answer either way.
        if let note = prompt.note(about: value) {
            let warning = Dialog(
                title: "\(Brand.displayName): the value for \(prompt.ref.path) is short", text: note,
                buttons: [Self.cancel, Self.storeAnyway], caution: true)
            let stores = DialogAnswer.button(1, typed: nil)
            guard show(warning, unless: withdrawal, isYes: { $0 == stores }) == stores else { return nil }
        }
        return value
    }

    /// Whether an answer to a prompt for a value is the one that stores.
    private static func stores(_ answer: DialogAnswer) -> Bool {
        if case .button(0, _) = answer { return true }
        return false
    }

    /// The dialog that asks a person to type a value.
    ///
    /// Return stores what was typed: that is what Return means in a field.
    /// An empty field stores nothing. As in a request, the daemon's own
    /// words come before what a client had a hand in.
    static func dialog(for prompt: SecretPrompt) -> Dialog {
        let title = "\(Brand.displayName): \(prompt.requester.summary) asks you to enter '\(prompt.field)' for \(prompt.ref.path)"
        var paragraphs: [String] = []
        if let notice = prompt.notice {
            paragraphs.append("No value will be stored: \(notice)")
        } else {
            paragraphs.append(
                "The value goes into the vault, and the program that asked does not see it. The field takes one "
                + "line: a value with line breaks, such as a private key, cannot be entered here.")
        }
        if !prompt.details.isEmpty { paragraphs.append(marked(prompt.details)) }
        let text = paragraphs.joined(separator: "\n\n")
        guard prompt.notice == nil else {
            return Dialog(title: title, text: text, buttons: [dismiss], caution: true)
        }
        return Dialog(title: title, text: text, buttons: [store, cancel], hiddenField: "Value")
    }

    // MARK: What fits

    /// The height of one line of a dialog's text, in points, rounded up.
    static let lineHeight = 17.0

    /// The height of a screen that a dialog's text cannot have: the menu
    /// bar, the dialog's sign, its field and its buttons, and the room
    /// around them. Measured on macOS 27, where the taller of the two
    /// forms a dialog takes has 210 points that are not text.
    static let heightNotForText = 290.0

    /// The most lines a dialog is given, however tall the screen. More
    /// than a person reads before they press a button.
    static let mostLines = 40

    /// The room that is assumed when the screens cannot be asked about.
    static let roomUnknown = 24

    /// How many lines of text a dialog has room for on a screen of this
    /// height in points.
    ///
    /// The system's dialog grows with its text and does not scroll. What
    /// goes past the edge of the screen is not shown, and the buttons are
    /// the first to go.
    static func room(onScreenOfHeight height: Double) -> Int {
        max(0, min(mostLines, Int((height - heightNotForText) / lineHeight)))
    }

    /// How much one line of a dialog's text holds, in the units of
    /// `width`.
    ///
    /// The system draws a dialog in one of two forms, and which one is
    /// its choice. Measured on macOS 27, a line holds 59 lower-case
    /// letters in the wide form and between 32 and 37 in the narrow one.
    /// Twenty-eight leaves room for a line that is broken before a long
    /// word.
    static let lineWidth = 28

    /// The same for the title, which is set in bold: 30 lower-case
    /// letters in the narrow form.
    static let titleWidth = 24

    /// Whether a dialog is shown in full where there is room for `room`
    /// lines: none of its text, and neither of its buttons, ends up past
    /// the edge of the screen.
    static func fits(_ dialog: Dialog, room: Int) -> Bool {
        lines(of: dialog.title, holding: titleWidth) + lines(of: dialog.text) <= room
    }

    /// How many lines a text takes up once the dialog has broken it.
    /// An estimate that errs on the side of more.
    ///
    /// - Parameter holding: how much one line holds.
    static func lines(of text: String, holding: Int = lineWidth) -> Int {
        text.split(separator: "\n", omittingEmptySubsequences: false).reduce(0) { count, line in
            count + max(1, (width(of: line) + holding - 1) / holding)
        }
    }

    /// The room a line takes, where a lower-case letter takes one unit.
    /// Capitals, and everything outside ASCII, are counted as two: a W is
    /// nearly twice as wide as an x, and so is a character of Chinese.
    static func width(of line: Substring) -> Int {
        line.unicodeScalars.reduce(0) { total, scalar in
            let narrow = scalar.isASCII && !(scalar.value >= 0x41 && scalar.value <= 0x5a)
            return total + (narrow ? 1 : 2)
        }
    }
}
