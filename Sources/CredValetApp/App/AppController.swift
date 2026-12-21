import AppKit
import CredValetCore
import CredValetDaemon
import CredValetUpdate
import Observation
import SwiftUI

/// Runs the daemon for the life of the app and owns everything that is
/// not a view: the approval queue, the panels, the main window and the
/// global shortcut.
@MainActor
final class AppController {
    static let shared = AppController()

    let options: LaunchOptions
    let store: AppStore
    let approvals: ApprovalCenter
    let hotkeys = HotkeyController()
    let appearance = AppearanceController()
    let navigation = MainNavigation()
    /// What is known about newer releases, and the update itself.
    let updates: UpdateModel

    private let presence: any PresenceChecker
    private var daemon: Daemon?
    private var approvalPanel: ApprovalPanelController?
    private var quickPanel: QuickAccessPanelController?
    private var mainWindow: NSWindow?
    private var failureWindow: NSWindow?
    private var signalSources: [DispatchSourceSignal] = []
    /// The work of stopping, once it has begun.
    private var stopping: Task<Void, Never>?
    /// True once the daemon has stopped and the app can go.
    private(set) var hasStopped = false

    init(options: LaunchOptions = LaunchOptions(arguments: CommandLine.arguments)) {
        self.options = options
        store = AppStore(options: options)
        presence = DaemonHost.presence(for: options)
        approvals = ApprovalCenter(presence: presence)
        updates = UpdateModel()
        appearance.onChange = { [weak self] _ in self?.applyAppearance() }
        updates.confirm = { [weak self] version in self?.confirmUpdate(to: version) ?? false }
        updates.restart = { [weak self] in self?.quit() }
    }

    // MARK: Life cycle

    /// Opens the vault and starts serving it. Returns at once: the vault
    /// is opened off the main thread, because reading the key from the
    /// keychain can wait on a password prompt.
    func start() {
        approvalPanel = ApprovalPanelController(center: approvals, options: options, appearance: appearance)
        quickPanel = QuickAccessPanelController(controller: self)
        hotkeys.onPress = { [weak self] in self?.quickPanel?.toggle() }
        installSignalHandlers()
        for warning in options.warnings { DaemonHost.log("warning: \(warning)") }

        let paths = CredValetPaths.resolve()
        let options = self.options
        if let refusal = options.refusal {
            // Before the keychain is asked for anything.
            finishStarting(.failure(CredValetError.invalid(refusal)), home: paths.home.path)
            return
        }
        let presence = self.presence
        let approver = AppApprover(center: approvals, log: DaemonHost.log)
        let keys = DaemonHost.keyProvider(for: options, paths: paths)
        Task.detached(priority: .userInitiated) { [weak self] in
            // A look that asks nobody. If macOS is about to bring up its
            // password dialog, the app says why first.
            if Daemon.startAsksForPassword(paths: paths, keyProvider: keys) {
                guard await self?.explainPasswordDialog() == true else { return }
            }
            let result = Result {
                try DaemonHost.start(
                    paths: paths, options: options, approver: approver, presence: presence, log: DaemonHost.log)
            }
            await self?.finishStarting(result, home: paths.home.path)
        }
    }

    /// Says why macOS is about to ask for the login password, before it
    /// does, and lets the person quit instead.
    ///
    /// The system's dialog names the app and the keychain item and
    /// nothing else. It looks the same after an update, when it is
    /// expected, and after another program put an item of its own in the
    /// key's place, when the password must not be typed. Only the person
    /// knows whether they have just rebuilt or updated the app, so they
    /// are told that this is the question.
    ///
    /// - Returns: false if the app is quitting instead.
    private func explainPasswordDialog() -> Bool {
        guard stopping == nil else { return false }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = KeyPromptNote.title
        alert.informativeText = Daemon.keyPromptExplanation
        alert.addButton(withTitle: KeyPromptNote.goOn)
        alert.addButton(withTitle: KeyPromptNote.quit)
        alert.window.appearance = appearance.setting.nsAppearance
        // An app without a Dock icon is not activated by the system.
        NSApp.activate()
        if alert.runModal() == .alertFirstButtonReturn { return true }
        // The person chose to quit, or the app was told to while the
        // note was up.
        if stopping == nil { quit() }
        return false
    }

    private func finishStarting(_ result: Result<Daemon, Error>, home: String) {
        switch result {
        case .success(let daemon):
            guard stopping == nil else {
                // The app was quit while the vault was being opened.
                daemon.stop()
                return
            }
            self.daemon = daemon
            store.attach(daemon)
            hotkeys.activate()
            finishUpdate()
            // An app that was started with a development switch asks
            // GitHub nothing by itself. The button in Settings still does.
            if !options.isDevelopment { updates.start() }
            // A vault with nothing in it is a first start. With no Dock
            // icon and no window, the app would seem not to have opened.
            if store.records.isEmpty { openMainWindow() }
        case .failure(let error):
            // The daemon's own words. They say what to do about it.
            let message = CredValetError.wrap(error).message
            DaemonHost.log("could not start: \(message)")
            store.fail(message)
            showFailure(message, home: home)
        }
    }

    // MARK: Updates

    /// Asks before the app restarts for an update. Agents may be in the
    /// middle of something, and only the person knows whether this is a
    /// good moment.
    ///
    /// - Returns: false if the update is not to be installed now.
    private func confirmUpdate(to version: ReleaseVersion) -> Bool {
        guard stopping == nil else { return false }
        let words = UpdateNoticeText.confirmation(version, current: updates.current)
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = words.title
        alert.informativeText = words.text
        alert.addButton(withTitle: UpdateNoticeText.confirm)
        alert.addButton(withTitle: UpdateNoticeText.notNow)
        alert.window.appearance = appearance.setting.nsAppearance
        // An app without a Dock icon is not activated by the system.
        NSApp.activate()
        return alert.runModal() == .alertFirstButtonReturn
    }

    /// What is left to do after an update, by the app that was started
    /// in the place of the old one: the old one is removed, and the
    /// person is shown what changed.
    private func finishUpdate() {
        if case .itself(let bundle) = updates.method { AppInstall.removePrevious(of: bundle) }
        guard let before = UpdateModel.takeUpdatedFrom() else { return }
        open(.changelog)
        store.say(.done, "Updated \(Brand.displayName) from \(before) to \(Brand.version).")
    }

    /// Stops serving. The app may quit when this returns.
    ///
    /// Requests that wait for a person are refused, so no client is left
    /// waiting, and the daemon stops once their clients have been told.
    /// However often this is called, the work is done once.
    ///
    /// A value the person copied a moment ago is taken off the clipboard
    /// first. The timer that would have done it stops with the app.
    func stop() async {
        if let stopping {
            await stopping.value
            return
        }
        let work = Task { @MainActor in
            // Before anything that can take a while. What the person has
            // copied since is not touched.
            Clipboard.clearCopiedSecret()
            approvals.shutDown()
            hotkeys.deactivate()
            updates.stop()
            store.detach()
            if let daemon {
                self.daemon = nil
                await DaemonHost.stop(daemon)
            }
            DaemonHost.log("stopped")
            hasStopped = true
        }
        stopping = work
        await work.value
    }

    /// Quits the app once the daemon has stopped.
    ///
    /// This returns at once and the rest happens later, on purpose.
    /// Stopping needs the main queue, to carry the refusals to the clients
    /// that wait. `NSApp.terminate` called first would wait for the
    /// stopping from inside whatever called it, and a caller that is itself
    /// a block of the main queue, as the signal handler is, would then
    /// wait for itself.
    func quit() {
        Task { @MainActor in
            await stop()
            // AppKit does not quit while a window has a sheet up, such as
            // the question before a rule is removed: `terminate` returns
            // and says nothing.
            closeSheets()
            NSApp.terminate(nil)
            // Still here, so it was refused all the same. The daemon has
            // stopped and its clients were told, so an app that stayed
            // would look alive in the menu bar and answer nobody.
            exit(0)
        }
    }

    /// Ends every sheet and every modal session, so that nothing is left
    /// that holds the app open.
    private func closeSheets() {
        for window in NSApp.windows {
            for sheet in window.sheets { window.endSheet(sheet) }
        }
        if NSApp.modalWindow != nil { NSApp.abortModal() }
    }

    /// Quits cleanly on Ctrl-C and on `kill`, so the socket file is
    /// removed and nobody is left waiting.
    private func installSignalHandlers() {
        for number in [SIGINT, SIGTERM] {
            signal(number, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: number, queue: .main)
            source.setEventHandler {
                MainActor.assumeIsolated { AppController.shared.quit() }
            }
            source.resume()
            signalSources.append(source)
        }
    }

    // MARK: Windows

    /// Brings up the main window, on a page or at a record if given.
    func openMainWindow(section: MainSection? = nil, record: Ref? = nil) {
        if case .failed(let message) = store.phase {
            showFailure(message, home: CredValetPaths.resolve().home.path)
            return
        }
        if let section { navigation.section = section }
        if let record { navigation.show(record) }
        // The command line tool may have looked since.
        updates.refresh()

        let window = mainWindow ?? makeMainWindow()
        mainWindow = window
        bringForward(window)
    }

    /// Goes where the search panel sends the person.
    func open(_ destination: QuickAccessDestination) {
        switch destination {
        case .main:
            openMainWindow()
        case .record(let ref):
            openMainWindow(record: ref)
        case .newRecord:
            openMainWindow(section: .records)
            // Only a vault that is open can take a record.
            if store.phase == .running { navigation.isAdding = true }
        case .approvals:
            openMainWindow(section: .approvals)
        case .settings:
            openMainWindow(section: .settings)
        case .changelog:
            openMainWindow(section: .settings)
            if store.phase == .running { navigation.isShowingChangelog = true }
        case .updates:
            openMainWindow(section: .settings)
            Task { await updates.checkNow() }
        }
    }

    func toggleQuickAccess() {
        quickPanel?.toggle()
    }

    private func bringForward(_ window: NSWindow) {
        // An app without a Dock icon is not activated by the system. Ask,
        // and put the window in front either way.
        NSApp.activate()
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
    }

    /// Applies the chosen appearance to every window the app owns, leaving
    /// `NSApp.appearance` alone so the menu bar item stays the system's to colour.
    func applyAppearance() {
        let resolved = appearance.setting.nsAppearance
        mainWindow?.appearance = resolved
        mainWindow?.sheets.forEach { $0.appearance = resolved }
        failureWindow?.appearance = resolved
        approvalPanel?.apply(appearance: resolved)
        quickPanel?.apply(appearance: resolved)
    }

    private func makeMainWindow() -> NSWindow {
        let host = NSHostingController(
            rootView: MainView(
                store: store, navigation: navigation, hotkeys: hotkeys, appearance: appearance, updates: updates))

        let size = NSSize(width: 1080, height: 700)
        let window = MainWindow(
            contentRect: NSRect(origin: .zero, size: size),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered, defer: false)
        window.identifier = MainWindow.identifier
        window.title = Brand.displayName
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.appearance = appearance.setting.nsAppearance
        window.contentViewController = host
        window.setContentSize(size)
        window.contentMinSize = NSSize(width: 880, height: 540)
        window.isReleasedWhenClosed = false
        window.isRestorable = false
        window.center()
        return window
    }

    private func showFailure(_ message: String, home: String) {
        if failureWindow == nil {
            let host = NSHostingController(
                rootView: StartupFailureView(message: message, home: home, options: options))
            let window = NSWindow(
                contentRect: .zero,
                styleMask: [.titled, .closable, .fullSizeContentView],
                backing: .buffered, defer: false)
            window.title = Brand.displayName
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            window.isMovableByWindowBackground = true
            window.appearance = appearance.setting.nsAppearance
            window.contentViewController = host
            window.isReleasedWhenClosed = false
            window.isRestorable = false
            window.center()
            failureWindow = window
        }
        if let failureWindow { bringForward(failureWindow) }
    }
}

/// The words of the note that comes before the system's password dialog.
/// What it explains is the daemon's own sentence, `Daemon.keyPromptExplanation`,
/// which `credvaletd` writes to its log at the same moment.
enum KeyPromptNote {
    static let title = "macOS is about to ask for your login password"
    static let goOn = "Continue"
    static let quit = "Quit \(Brand.displayName)"
}

/// The main window.
final class MainWindow: NSWindow {
    static let identifier = NSUserInterfaceItemIdentifier("\(Brand.bundleIdentifier).main")

    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        // An app that has only a menu bar item gets no File menu, so
        // nothing else answers Command-W.
        if event.type == .keyDown,
           event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .command,
           event.charactersIgnoringModifiers == "w" {
            performClose(nil)
            return true
        }
        return super.performKeyEquivalent(with: event)
    }
}

/// What is shown when the daemon could not start.
struct StartupFailureView: View {
    let message: String
    let home: String
    let options: LaunchOptions

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            DevelopmentBanner(options: options)
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .center, spacing: 12) {
                    IconBadge(icon: .warningTriangle, tone: .caution, size: 40, iconSize: 21)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("\(Brand.displayName) could not start")
                            .font(.system(size: 16, weight: .semibold))
                            .foregroundStyle(Theme.textPrimary)
                        Text("The vault was not opened and nothing was changed.")
                            .font(.system(size: 12.5))
                            .foregroundStyle(Theme.textSecondary)
                    }
                }
                .padding(.top, 36)

                Text(verbatim: message)
                    .font(.system(size: 12.5, design: .monospaced))
                    .foregroundStyle(Theme.textPrimary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Theme.codeWellBg, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(Theme.cardBorder, lineWidth: 1)
                    )

                HStack(spacing: 8) {
                    Text("Vault folder")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Theme.textSecondary)
                    Spacer(minLength: 8)
                    Text(verbatim: home)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundStyle(Theme.textPrimary)
                        .textSelection(.enabled)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                HStack {
                    Spacer()
                    Button("Quit \(Brand.displayName)") { AppController.shared.quit() }
                        .credValetButton(.primary, size: .regular)
                        .keyboardShortcut(.defaultAction)
                }
                .padding(.top, 2)
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 20)
        }
        .frame(width: 520)
        .background(Theme.panelBg)
        .ignoresSafeArea(.all, edges: .top)
    }
}
