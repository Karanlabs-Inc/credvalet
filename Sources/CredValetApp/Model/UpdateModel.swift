import AppKit
import CredValetCore
import CredValetUpdate
import Foundation
import Observation

/// What the app knows about newer releases, and the work of installing
/// one: the look once a day, the notice, and the update itself.
///
/// The notice is not a question the app needs answered, and nothing in
/// it concerns the vault. So it is quiet: a band in the windows a person
/// opens anyway and a dot on the menu bar item, both of which "Later"
/// puts away until the next release. Nothing comes up by itself.
@MainActor
@Observable
final class UpdateModel {
    enum Activity: Equatable {
        case idle
        /// GitHub is being asked, because the person asked.
        case checking
        /// The release is on its way, this far from 0 to 1.
        case downloading(Double)
        /// Its checksum, its signatures and its version.
        case verifying
        /// In place. The app is about to quit and start anew.
        case restarting

        /// Whether an update is under way.
        var isInstalling: Bool {
            switch self {
            case .idle, .checking: return false
            case .downloading, .verifying, .restarting: return true
            }
        }
    }

    /// How this copy gets a newer release.
    enum Method: Equatable {
        /// It replaces itself: it was installed from a release.
        case itself(bundle: URL)
        /// It was built on this Mac. What would take its place is signed
        /// by somebody else, so it is left to the person: the notice
        /// leads to the release's page.
        case source
    }

    /// What a look that the person asked for came to.
    enum Answer: Equatable {
        case latest
        case unreachable(String)
    }

    /// Downloads a release, checks it, puts it in the place of the app at
    /// `bundle` and arranges for it to be opened once this one has quit.
    typealias Installer = @Sendable (
        _ version: ReleaseVersion, _ bundle: URL, _ progress: @escaping @Sendable (ReleaseFetcher.Step) -> Void
    ) async throws -> Void

    private(set) var state: UpdateState
    private(set) var activity: Activity = .idle
    /// Why the last update was not installed, until it is tried again or
    /// put away.
    private(set) var problem: String?
    private(set) var answer: Answer?

    let current: ReleaseVersion
    let method: Method
    let source: ReleaseSource

    /// Asks the person before the app restarts. The controller shows an
    /// alert here.
    @ObservationIgnored var confirm: (ReleaseVersion) -> Bool = { _ in true }
    /// Quits the app, once the new one is in place.
    @ObservationIgnored var restart: () -> Void = {}
    @ObservationIgnored var open: (URL) -> Void = { NSWorkspace.shared.open($0) }

    @ObservationIgnored private let check: UpdateCheck
    @ObservationIgnored private let installer: Installer
    @ObservationIgnored private var timer: Timer?
    @ObservationIgnored private var firstLook: Task<Void, Never>?

    init(
        check: UpdateCheck = UpdateCheck(), current: ReleaseVersion = .current,
        method: Method = UpdateModel.methodOfThisCopy(), installer: @escaping Installer = UpdateModel.install
    ) {
        self.check = check
        self.current = current
        self.method = method
        self.installer = installer
        source = check.source
        state = check.store.read()
    }

    // MARK: What there is to say

    /// The release to tell the person about.
    var available: ReleaseVersion? { state.newer(than: current) }

    /// Whether the band is shown: there is a newer release that the
    /// person has not put away, or one is being installed, or was not.
    var showsNotice: Bool {
        guard let available else { return false }
        return activity.isInstalling || problem != nil || state.dismissed != available.description
    }

    /// The page of a release, for a person to read what changed.
    func page(for version: ReleaseVersion) -> URL { source.page(for: version) }

    // MARK: Looking

    /// How often the app sees whether a look is due, in seconds. The look
    /// itself is once a day: see `UpdateState.isDue`.
    static let pace: TimeInterval = 30 * 60
    /// How long after its start the app looks for the first time.
    static let firstLookDelay: Duration = .seconds(20)

    /// Starts looking by itself, for as long as the app runs.
    func start() {
        guard timer == nil else { return }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: Self.pace, repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.lookIfDue() }
        }
        firstLook = Task { [weak self] in
            try? await Task.sleep(for: Self.firstLookDelay)
            guard !Task.isCancelled else { return }
            await self?.lookIfDue()
        }
    }

    func stop() {
        timer?.invalidate()
        timer = nil
        firstLook?.cancel()
        firstLook = nil
    }

    /// Reads the file again: the command line tool writes it as well.
    func refresh() {
        let read = check.store.read()
        if read != state { state = read }
    }

    /// Asks GitHub if a day has gone by since the last time, and the
    /// looks are not switched off.
    func lookIfDue() async {
        guard activity == .idle else { return }
        let check = self.check
        let read = await check.runIfDue()
        if read != state { state = read }
    }

    /// Asks GitHub now, because the person asked.
    func checkNow() async {
        guard activity == .idle else { return }
        activity = .checking
        answer = nil
        let check = self.check
        do {
            let latest = try await check.run()
            if latest > current {
                // They asked: what was put away is shown again.
                check.store.change { $0.dismissed = nil }
            } else {
                answer = .latest
            }
        } catch {
            answer = .unreachable(CredValetError.wrap(error).message)
        }
        state = check.store.read()
        activity = .idle
    }

    func setAutomatic(_ automatic: Bool) {
        state = check.store.change { $0.automatic = automatic }
    }

    /// Puts the notice away until there is a release newer than this one.
    func dismiss() {
        guard let available, !activity.isInstalling else { return }
        problem = nil
        state = check.store.change { $0.dismissed = available.description }
    }

    // MARK: Updating

    /// What the button in the notice does: installs the release, after
    /// the person has agreed to the restart, or opens its page for a copy
    /// that does not replace itself.
    func requestInstall() {
        guard let available, activity == .idle else { return }
        guard case .itself(let bundle) = method else {
            open(page(for: available))
            return
        }
        guard confirm(available) else { return }
        Task { await install(available, over: bundle) }
    }

    func install(_ version: ReleaseVersion, over bundle: URL) async {
        guard activity == .idle else { return }
        problem = nil
        activity = .downloading(0)
        do {
            try await installer(version, bundle) { [weak self] step in
                Task { @MainActor in self?.note(step) }
            }
            activity = .restarting
            restart()
        } catch {
            activity = .idle
            problem = CredValetError.wrap(error).message
        }
    }

    private func note(_ step: ReleaseFetcher.Step) {
        // A step that arrives after the work has ended says nothing new.
        guard activity.isInstalling, activity != .restarting else { return }
        switch step {
        case .downloading(let fraction): activity = .downloading(fraction)
        case .checking: activity = .verifying
        }
    }

    // MARK: This copy

    /// How the app that is running can be updated.
    nonisolated static func methodOfThisCopy() -> Method {
        guard let program = Bundle.main.executableURL?.resolvingSymlinksInPath(),
              case .app(let bundle) = InstalledLayout(program: program),
              CodeSignature.runningProgramIsRelease() else { return .source }
        return .itself(bundle: bundle)
    }

    /// Set before the app quits for an update, and read by the one that
    /// starts in its place: the version it was updated from.
    nonisolated static let updatedFromKey = "updatedFrom"

    /// The version this app was updated from, if it is the one that was
    /// started in the place of an older one. Says so once: the note the
    /// old app left is taken away.
    ///
    /// - Returns: nil if no update came before this start, or one that
    ///   changed nothing: the old app left its note and the new one never
    ///   arrived.
    nonisolated static func takeUpdatedFrom(
        _ defaults: UserDefaults = .standard, current: ReleaseVersion = .current
    ) -> ReleaseVersion? {
        guard let note = defaults.string(forKey: updatedFromKey) else { return nil }
        defaults.removeObject(forKey: updatedFromKey)
        guard let before = ReleaseVersion(note), before < current else { return nil }
        return before
    }

    /// The update as it is done outside of tests.
    ///
    /// GitHub is asked once more, so that what is installed is the
    /// newest release at this moment. What the file next to the vault
    /// says decides nothing here: it can be written by any program.
    nonisolated static let install: Installer = { version, bundle, progress in
        let source = ReleaseSource.standard
        let latest = (try? await UpdateCheck(source: source).run()) ?? version
        let wanted = max(latest, version)
        let staged = try await ReleaseFetcher().stage(
            .app, from: source.files(for: wanted), expecting: wanted, beside: bundle, progress: progress)
        defer { staged.discard() }
        try AppInstall.replace(bundle, with: staged)
        UserDefaults.standard.set(Brand.version, forKey: updatedFromKey)
        try AppInstall.relaunch(bundle, afterExitOf: getpid())
    }
}

/// The words of the notice about a newer release, kept apart from the
/// view so that they can be tested.
struct UpdateNoticeText: Equatable {
    var title: String
    var detail: String?
    /// How far a download is, from 0 to 1, while there is one.
    var progress: Double?
    /// What the button that acts says. Nil while there is nothing to do.
    var action: String?
    /// Whether the notice can be put away, and the page of the release
    /// opened from it.
    var canDismiss: Bool
    var linksToChanges: Bool
    /// True if it tells of something that went wrong.
    var isProblem = false

    /// Nil if there is nothing to say.
    init?(
        available: ReleaseVersion?, current: ReleaseVersion, activity: UpdateModel.Activity, problem: String?,
        method: UpdateModel.Method
    ) {
        guard let available else { return nil }
        let name = "\(Brand.displayName) \(available)"
        canDismiss = false
        linksToChanges = false
        switch activity {
        case .downloading(let fraction):
            title = "Downloading \(name)…"
            progress = min(max(fraction, 0), 1)
        case .verifying:
            title = "Checking \(name)…"
            detail = "Its checksum, and that it is signed by this project."
        case .restarting:
            title = "Restarting to finish the update…"
        case .idle, .checking:
            canDismiss = true
            if let problem {
                title = "\(name) was not installed"
                detail = problem
                action = "Try Again"
                isProblem = true
                return
            }
            title = "\(name) is available"
            detail = "This is \(current)."
            switch method {
            case .itself:
                action = "Update Now"
                linksToChanges = true
            case .source:
                action = "View Release"
            }
        }
    }

    @MainActor
    init?(_ model: UpdateModel) {
        guard model.showsNotice else { return nil }
        self.init(
            available: model.available, current: model.current, activity: model.activity, problem: model.problem,
            method: model.method)
    }

    /// What the menu bar item says to someone who cannot see its dot.
    static func menuBarLabel(_ version: ReleaseVersion) -> String {
        "\(Brand.displayName): version \(version) is available"
    }

    /// What the alert asks before the app restarts for an update.
    static func confirmation(_ version: ReleaseVersion, current: ReleaseVersion) -> (title: String, text: String) {
        (
            "Update \(Brand.displayName) to \(version)?",
            "\(Brand.displayName) \(version) is downloaded, checked against the signature of this project, and put in "
                + "the place of \(current). Then \(Brand.displayName) restarts: for a moment agents cannot use "
                + "your records, commands that are running through it are stopped, and the approvals in effect end. "
                + "Your vault and its key are not touched."
        )
    }

    static let confirm = "Update and Restart"
    static let notNow = "Not Now"

    /// The line under the version in Settings.
    @MainActor
    static func standing(_ model: UpdateModel, now: Date = Date()) -> String {
        if model.activity == .checking { return "Asking GitHub…" }
        if let available = model.available { return "Version \(available) is available." }
        switch model.answer {
        case .unreachable(let reason):
            return "Could not find out: \(Shown.line(reason, limit: 200))"
        case .latest, nil:
            guard let checked = model.state.checkedAt else {
                return model.state.automatic ? "Not looked for a newer release yet." : "Not looked for a newer release."
            }
            return "This is the latest release. Looked \(Formatting.relative(checked, to: now))."
        }
    }

    /// What the switch in Settings is about. It names what is sent.
    static let automaticTitle = "Look for new releases"
    static let automaticDetail =
        "Once a day, \(Brand.displayName) asks GitHub for the number of the latest release. The request names "
        + "this app and its version, and nothing about you or your vault."

    /// What a copy that does not replace itself says in Settings.
    static let sourceNote =
        "This copy was built on this Mac, so it does not replace itself. Update it from its source: "
        + "git pull, then ./install.sh --build --app"
}
