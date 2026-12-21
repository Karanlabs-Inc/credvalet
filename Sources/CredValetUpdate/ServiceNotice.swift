import Foundation
import CredValetCore

/// Tells of a newer release for the daemon that runs in the background.
///
/// That daemon has no window and no terminal, and the person who installed
/// it may never run the command line tool at a terminal again: their
/// agents do. So it looks once a day itself, and says what it found in the
/// two places it has: a line in its log, and one dialog of the system.
///
/// The dialog comes up once for each release. Its buttons do nothing to
/// the installation: the update is `credvalet update`, run by the person,
/// which may need their password.
public actor ServiceNotice {
    /// What the dialog says.
    public struct Words: Equatable, Sendable {
        public var title: String
        public var text: String
        /// The first is the one the Return key presses.
        public var buttons: [String]
    }

    /// What came of showing the dialog.
    public enum Answer: Equatable, Sendable {
        /// The button with this index in `Words.buttons` was pressed.
        case button(Int)
        /// It went away without one: closed with Escape, or left alone
        /// for as long as it stays.
        case closed
        /// It could not be shown. There may be no screen to show it on.
        case notShown
    }

    /// How long the dialog stays up if nobody answers, in seconds.
    public static let stay: TimeInterval = 24 * 3600
    /// How long after a dialog that was closed without a button it comes
    /// up again.
    public static let again: TimeInterval = 24 * 3600
    /// How long after the daemon started the first look is made, and how
    /// long after each look the next. Most of them ask GitHub nothing:
    /// that is due once a day.
    static let firstLook: TimeInterval = 60
    static let pace: TimeInterval = 3600

    static let done = "OK"
    static let changes = "What Changed"

    public static func words(_ latest: ReleaseVersion, current: ReleaseVersion = .current) -> Words {
        Words(
            title: "\(Brand.displayName) \(latest) is available",
            text: """
                This is \(Brand.displayName) \(current). To update, run this in a terminal:

                    \(UpdateWording.command)

                This is said once for each release. To stop the daily look for new releases:

                    \(UpdateWording.command) --auto-check off
                """,
            buttons: [done, changes])
    }

    /// The line for the log.
    public static func line(_ latest: ReleaseVersion, current: ReleaseVersion = .current) -> String {
        "\(UpdateWording.available(latest, current: current)) To update: \(UpdateWording.command)"
    }

    private let check: UpdateCheck
    private let current: ReleaseVersion
    private let log: @Sendable (String) -> Void
    private let show: @Sendable (Words) async -> Answer
    private let open: @Sendable (URL) -> Void
    private var logged: ReleaseVersion?
    private var closedAt: Date?

    /// - Parameters:
    ///   - show: Shows the dialog and waits for as long as a person takes.
    ///   - open: Opens the page of a release in the browser.
    public init(
        check: UpdateCheck, current: ReleaseVersion = .current, log: @escaping @Sendable (String) -> Void,
        show: @escaping @Sendable (Words) async -> Answer, open: @escaping @Sendable (URL) -> Void
    ) {
        self.check = check
        self.current = current
        self.log = log
        self.show = show
        self.open = open
    }

    /// Looks from time to time, for as long as the daemon runs.
    public func run() async {
        try? await Task.sleep(nanoseconds: UInt64(Self.firstLook * 1_000_000_000))
        while !Task.isCancelled {
            await pass()
            try? await Task.sleep(nanoseconds: UInt64(Self.pace * 1_000_000_000))
        }
    }

    /// One look: asks GitHub if that is due, and tells of a newer release
    /// that has not been told of.
    ///
    /// With the daily look switched off, nothing is asked and nothing is
    /// said, whatever was found before.
    public func pass() async {
        let state = await check.runIfDue()
        guard state.automatic, let latest = state.newer(than: current) else { return }
        if logged != latest {
            logged = latest
            log(Self.line(latest, current: current))
        }
        guard state.announced != latest.description else { return }
        if let closedAt {
            let since = check.now().timeIntervalSince(closedAt)
            // A clock that was set back must not keep the dialog away for good.
            guard since < 0 || since >= Self.again else { return }
        }

        switch await show(Self.words(latest, current: current)) {
        case .button(let index):
            check.store.change { $0.announced = latest.description }
            if index == 1 { open(check.source.page(for: latest)) }
        case .closed:
            // Nobody said they read it. It comes up again, a day later.
            closedAt = check.now()
        case .notShown:
            // The next look tries again: there may be a screen by then.
            break
        }
    }
}
