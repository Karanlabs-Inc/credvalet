import AppKit
import SwiftUI
import XCTest
import CredValetCore
import CredValetDaemon
import CredValetUpdate
@testable import CredValetApp

/// Draws the app's windows into PNG files, so that they can be looked at
/// without clicking through the app: after a change to a view, for a pull
/// request, or on a machine nobody sits at.
///
/// It tests nothing, and it runs only when it is asked to:
///
///     CREDVALET_PICTURES=/tmp/credvalet-pictures swift test --filter WindowPictures
///
/// The windows are filled from a throwaway vault with made-up records and
/// are drawn off screen. Nothing appears on the display and nothing is
/// captured from it.
@MainActor
final class WindowPictures: XCTestCase {
    func testDrawTheWindows() async throws {
        guard let path = ProcessInfo.processInfo.environment["CREDVALET_PICTURES"], !path.isEmpty else {
            throw XCTSkip("set CREDVALET_PICTURES to a folder to have the app's windows drawn into it")
        }
        let folder = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)

        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 600)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }
        try fill(vault)

        let store = AppStore()
        store.attach(vault.daemon)
        defer { store.detach() }
        // Its own defaults, so the picture does not depend on the machine
        // and nothing is written to a person's settings. Never activated:
        // no shortcut is registered.
        let settings = TestSettings()
        defer { settings.remove() }
        let defaults = settings.defaults
        let hotkeys = HotkeyController(defaults: defaults)
        let appearance = AppearanceController(defaults: defaults)
        appearance.change(to: .light)

        // An agent asks to use a record: the approval panel. The request
        // is written out here, because the daemon names a requester after
        // the program it finds, and what it finds here is this test.
        let requester = Requester(label: "claude-code", isAgent: true, processID: 4243, rootProcessID: 4242)
        let asking = Task {
            await center.decide(ApprovalRequest(
                kind: .use, requester: requester, action: "run `npm run deploy`",
                details: ["in /Users/sam/Projects/shop"],
                records: [try Ref("myapp/stripe")], rememberable: true, duration: 4 * 3600, handsOver: true,
                handedNames: ["STRIPE_SECRET_KEY"]))
        }
        await eventually("the request reaches the panel") { center.current != nil }
        try await draw(
            ApprovalRootView(center: center, options: store.options), size: Self.panel,
            to: "approval-panel", frameless: true, settle: Self.armed, in: folder)
        try await draw(
            ApprovalRootView(center: center, options: store.options), size: Self.panel,
            to: "approval-panel-dark", frameless: true, settle: Self.armed, appearance: .dark, in: folder)
        center.denyShown()
        _ = try await asking.value

        // Real requests, so that there are uses in the log for the pages
        // below and for the records the search panel lists first. The
        // last is answered with "for a while", which leaves an approval
        // in effect.
        for (name, ref, remember) in [
            ("GITHUB_TOKEN", "shop/github", false), ("ANTHROPIC_API_KEY", "myapp/anthropic", false),
            ("STRIPE_SECRET_KEY", "myapp/stripe", true),
        ] {
            let running = inBackground { try vault.run(["/usr/bin/true"], binding: name, to: ref) }
            await eventually("the request reaches the panel") { center.current != nil }
            center.allowShown(remember: remember)
            _ = try await running.value
            await eventually("the panel is put away") { center.current == nil }
        }
        store.refresh()

        // A program asks the person to type a value.
        let asked = SecretPrompt(
            requester: requester, ref: try Ref("myapp/openai"), field: "key",
            details: ["kind: API key, service: openai", "its secret may be sent to: api.openai.com"])
        let prompting = Task { await center.promptForSecret(asked) }
        await eventually("the prompt reaches the panel") { center.current != nil }
        try await draw(
            ApprovalRootView(center: center, options: store.options), size: Self.panel,
            to: "secret-prompt", frameless: true, settle: Self.armed, in: folder)
        center.denyShown()
        _ = await prompting.value

        // A request the daemon will not grant, and says why: a client
        // asked for a name that a record closed to agents has. Both
        // panels can only be dismissed.
        let closedName = "A record named vault/root-password already exists, and it is closed to agents. "
            + "Nothing will be added. The requester is not told why: it gets the answer a no gets."
        let refused = Task {
            await center.decide(ApprovalRequest(
                kind: .change, requester: requester, action: "add the record vault/root-password",
                details: ["kind: API key", "no hosts: its secret can be handed to programs, not sent in requests",
                          "the secret: a value sent by the requester"],
                records: [try Ref("vault/root-password")], rememberable: false, duration: 0, notice: closedName))
        }
        await eventually("the request reaches the panel") { center.current != nil }
        try await draw(
            ApprovalRootView(center: center, options: store.options), size: Self.panel,
            to: "approval-panel-closed-name", frameless: true, settle: Self.armed, in: folder)
        center.denyShown()
        _ = try await refused.value
        let unstored = Task {
            await center.promptForSecret(SecretPrompt(
                requester: requester, ref: try Ref("vault/root-password"), field: "key",
                details: ["kind: API key"], notice: closedName))
        }
        await eventually("the prompt reaches the panel") { center.current != nil }
        try await draw(
            ApprovalRootView(center: center, options: store.options), size: Self.panel,
            to: "secret-prompt-closed-name", frameless: true, settle: Self.armed, in: folder)
        center.denyShown()
        _ = try await unstored.value

        // The main window, page by page.
        let records = MainNavigation()
        records.show(try Ref("myapp/stripe"))
        try await draw(
            MainView(store: store, navigation: records, hotkeys: hotkeys, appearance: appearance), size: Self.main,
            to: "records", mainWindow: true, in: folder)
        for (section, name) in [
            (MainSection.approvals, "approvals"), (.activity, "activity"), (.rules, "rules"), (.settings, "settings"),
        ] {
            let navigation = MainNavigation()
            navigation.section = section
            try await draw(
                MainView(store: store, navigation: navigation, hotkeys: hotkeys, appearance: appearance),
                size: Self.main, to: name, mainWindow: true, settle: .milliseconds(1500), in: folder)
        }
        for name in ["ops/web1", "keys/deploy", "blog/admin"] {
            let navigation = MainNavigation()
            navigation.show(try Ref(name))
            try await draw(
                MainView(store: store, navigation: navigation, hotkeys: hotkeys, appearance: appearance),
                size: Self.main, to: "record-" + name.replacingOccurrences(of: "/", with: "-"),
                mainWindow: true, in: folder)
        }
        // A record's page to its end, in a window tall enough to show
        // what is said about its dates.
        let dated = MainNavigation()
        dated.show(try Ref("shop/github"))
        try await draw(
            MainView(store: store, navigation: dated, hotkeys: hotkeys, appearance: appearance),
            size: NSSize(width: Self.main.width, height: 1040), to: "record-shop-github", mainWindow: true, in: folder)
        // An entry of the log read in full, as under the table when a row
        // is picked.
        try await draw(
            ActivityDetail(row: ActivityRow(
                id: "1", time: "Dec 17, 12:22:04", moment: "Dec 17, 2026 at 12:22:04", outcome: .denied,
                operation: "http", who: "claude-code (pid 4242)", records: "myapp/stripe",
                what: "DELETE https://api.stripe.com/v1/customers/cus_made_up_for_the_picture"
                    + " — a rule for all records denies DELETE /** on api.stripe.com")),
            size: NSSize(width: 870, height: 170), to: "activity-entry", in: folder)
        let empty = MainNavigation()
        try await draw(
            MainView(store: store, navigation: empty, hotkeys: hotkeys, appearance: appearance), size: Self.main,
            to: "records-nothing-selected", mainWindow: true, in: folder)

        // Key pages in dark mode.
        appearance.change(to: .dark)
        try await draw(
            MainView(store: store, navigation: records, hotkeys: hotkeys, appearance: appearance), size: Self.main,
            to: "records-dark", mainWindow: true, appearance: .dark, in: folder)
        for (section, name) in [
            (MainSection.settings, "settings-dark"), (.activity, "activity-dark"), (.rules, "rules-dark"),
        ] {
            let navigation = MainNavigation()
            navigation.section = section
            try await draw(
                MainView(store: store, navigation: navigation, hotkeys: hotkeys, appearance: appearance),
                size: Self.main, to: name, mainWindow: true, settle: .milliseconds(1500),
                appearance: .dark, in: folder)
        }
        appearance.change(to: .light)

        // The forms.
        let stripe = try XCTUnwrap(store.record(try Ref("myapp/stripe")))
        try await draw(
            RecordEditorView(record: stripe) { _ in }.environment(store),
            size: NSSize(width: 640, height: 1100), to: "edit-record", in: folder)
        try await draw(
            AddRecordSheet { _ in }.environment(store),
            size: NSSize(width: 580, height: 660), to: "add-record", in: folder)
        try await draw(
            ChangelogSheet(),
            size: NSSize(width: 620, height: 540), to: "changelog", in: folder)
        try await draw(
            ChangelogSheet(),
            size: NSSize(width: 620, height: 540), to: "changelog-dark", appearance: .dark, in: folder)

        // Search and copy: under the menu bar, and in the panel the
        // shortcut opens.
        await eventually("the uses are read from the log") { !store.recentlyUsed.isEmpty }
        let quick = QuickAccessModel(search: { store.search($0) }, recent: { store.recentlyUsed })
        quick.opened()
        let menuBar = NSSize(
            width: QuickAccessStyle.menuBar.width,
            height: 44 + 43 + QuickAccessLayout.menuListHeight(
                records: store.records.count, listsRecent: quick.listsRecent) + 42)
        let palette = NSSize(width: QuickAccessStyle.palette.width, height: 430)
        try await draw(
            QuickAccessView(store: store, model: quick, style: .menuBar, onClose: {}, onOpen: { _ in }),
            size: menuBar, to: "quick-access", frameless: true, in: folder)
        try await draw(
            QuickAccessView(store: store, model: quick, style: .menuBar, onClose: {}, onOpen: { _ in }),
            size: menuBar, to: "quick-access-dark", frameless: true, appearance: .dark, in: folder)
        try await draw(
            QuickAccessView(store: store, model: quick, style: .palette, onClose: {}, onOpen: { _ in }),
            size: palette, to: "quick-access-palette", frameless: true, in: folder)
        try await draw(
            QuickAccessView(store: store, model: quick, style: .palette, onClose: {}, onOpen: { _ in }),
            size: palette, to: "quick-access-palette-dark", frameless: true, appearance: .dark, in: folder)
        // The panel starts over each time it comes up, so the search is
        // typed once it is there.
        try await draw(
            QuickAccessView(store: store, model: quick, style: .menuBar, onClose: {}, onOpen: { _ in }),
            size: menuBar, to: "quick-access-search",
            frameless: true, then: { quick.query = "stripe" }, in: folder)
        try await draw(
            QuickAccessView(store: store, model: quick, style: .menuBar, onClose: {}, onOpen: { _ in }),
            size: menuBar, to: "quick-access-no-match",
            frameless: true, then: { quick.query = "nothing like this" }, in: folder)

        // What the development switches look like, and a failed start.
        let unsafe = LaunchOptions(insecureFileKey: true, noPresence: true)
        let unsafeStore = AppStore(options: unsafe)
        unsafeStore.attach(vault.daemon)
        defer { unsafeStore.detach() }
        let navigation = MainNavigation()
        navigation.show(try Ref("myapp/anthropic"))
        try await draw(
            MainView(store: unsafeStore, navigation: navigation, hotkeys: hotkeys, appearance: appearance),
            size: Self.main, to: "records-development-mode", mainWindow: true, in: folder)
        try await draw(
            StartupFailureView(
                message: "another credvalet daemon is already serving \(vault.home.path)", home: vault.home.path,
                options: LaunchOptions()),
            size: NSSize(width: 520, height: 270), to: "startup-failure", mainWindow: true, in: folder)

        // The notice after the vault file was changed from outside: a
        // daemon of its own, which looks at its file many times a second,
        // and a file that is swapped and then deleted under it.
        let watched = try TestVault(storageCheckInterval: 0.02)
        defer { watched.stop() }
        try fill(watched)
        let watchedStore = AppStore()
        watchedStore.attach(watched.daemon)
        defer { watchedStore.detach() }
        try Data("not a vault".utf8).write(to: watched.paths.vaultFile)
        await eventually("the daemon puts its file back") { watchedStore.outsideChanges.count == 1 }
        try FileManager.default.removeItem(at: watched.paths.vaultFile)
        await eventually("the daemon writes its file again") { watchedStore.outsideChanges.count == 2 }
        let changed = MainNavigation()
        changed.show(try Ref("myapp/stripe"))
        try await draw(
            MainView(store: watchedStore, navigation: changed, hotkeys: hotkeys, appearance: appearance),
            size: Self.main, to: "records-changed-from-outside", mainWindow: true, in: folder)
        try await draw(
            MainView(store: watchedStore, navigation: changed, hotkeys: hotkeys, appearance: appearance),
            size: Self.main, to: "records-changed-from-outside-dark", mainWindow: true, appearance: .dark, in: folder)
        let watchedQuick = QuickAccessModel(search: { watchedStore.search($0) }, recent: { watchedStore.recentlyUsed })
        watchedQuick.opened()
        try await draw(
            QuickAccessView(store: watchedStore, model: watchedQuick, style: .menuBar, onClose: {}, onOpen: { _ in }),
            size: NSSize(width: menuBar.width, height: menuBar.height + 70), to: "quick-access-changed-from-outside",
            frameless: true, in: folder)

        // The notice about a newer release: as it is found, while it is
        // downloaded, after an update that did not go through, for a copy
        // that was built here, and the part of Settings about it. GitHub
        // is made up, and nothing is downloaded.
        let made = try MadeUpUpdates()
        defer { made.remove() }
        let found = made.model(latest: "0.3.0")
        await found.checkNow()
        let listed = MainNavigation()
        listed.show(try Ref("myapp/stripe"))
        for (name, look) in [("update-available", AppAppearance.light), ("update-available-dark", .dark)] {
            try await draw(
                MainView(store: store, navigation: listed, hotkeys: hotkeys, appearance: appearance, updates: found),
                size: Self.main, to: name, mainWindow: true, appearance: look, in: folder)
        }
        for (name, look) in [("quick-access-update-available", AppAppearance.light), ("quick-access-update-available-dark", .dark)] {
            try await draw(
                QuickAccessView(
                    store: store, model: quick, style: .menuBar, updates: found, onClose: {}, onOpen: { _ in }),
                size: NSSize(width: menuBar.width, height: menuBar.height + 40), to: name,
                frameless: true, appearance: look, then: { quick.query = "" }, in: folder)
        }
        let settingsPage = MainNavigation()
        settingsPage.section = .settings
        for (name, look) in [("settings-update-available", AppAppearance.light), ("settings-update-available-dark", .dark)] {
            try await draw(
                MainView(store: store, navigation: settingsPage, hotkeys: hotkeys, appearance: appearance, updates: found),
                size: NSSize(width: Self.main.width, height: 1500), to: name, mainWindow: true, appearance: look,
                in: folder)
        }

        let onItsWay = made.model(latest: "0.3.0") { _, _, progress in
            progress(.downloading(0.42))
            try await Task.sleep(for: .seconds(600))
        }
        await onItsWay.checkNow()
        let downloading = Task { await onItsWay.install(ReleaseVersion(0, 3, 0), over: made.bundle) }
        await eventually("the download is under way") { onItsWay.activity == .downloading(0.42) }
        try await draw(
            MainView(store: store, navigation: listed, hotkeys: hotkeys, appearance: appearance, updates: onItsWay),
            size: Self.main, to: "update-downloading", mainWindow: true, in: folder)
        try await draw(
            QuickAccessView(
                store: store, model: quick, style: .menuBar, updates: onItsWay, onClose: {}, onOpen: { _ in }),
            size: NSSize(width: menuBar.width, height: menuBar.height + 50), to: "quick-access-update-downloading",
            frameless: true, in: folder)
        downloading.cancel()
        await downloading.value

        let notInstalled = made.model(latest: "0.3.0") { _, _, _ in
            throw CredValetError.denied(
                "CredValet.app is not signed by the \(Brand.displayName) project. Nothing was installed.")
        }
        await notInstalled.checkNow()
        await notInstalled.install(ReleaseVersion(0, 3, 0), over: made.bundle)
        for (name, look) in [("update-not-installed", AppAppearance.light), ("update-not-installed-dark", .dark)] {
            try await draw(
                MainView(store: store, navigation: listed, hotkeys: hotkeys, appearance: appearance, updates: notInstalled),
                size: Self.main, to: name, mainWindow: true, appearance: look, in: folder)
        }
        try await draw(
            QuickAccessView(
                store: store, model: quick, style: .menuBar, updates: notInstalled, onClose: {}, onOpen: { _ in }),
            size: NSSize(width: menuBar.width, height: menuBar.height + 90), to: "quick-access-update-not-installed",
            frameless: true, in: folder)

        let builtHere = made.model(latest: "0.3.0", builtHere: true)
        await builtHere.checkNow()
        try await draw(
            MainView(store: store, navigation: listed, hotkeys: hotkeys, appearance: appearance, updates: builtHere),
            size: Self.main, to: "update-available-built-here", mainWindow: true, in: folder)
        try await draw(
            MainView(store: store, navigation: settingsPage, hotkeys: hotkeys, appearance: appearance, updates: builtHere),
            size: NSSize(width: Self.main.width, height: 1500), to: "settings-update-built-here", mainWindow: true,
            in: folder)

        made.store.change { $0 = UpdateState() }
        let upToDate = made.model(latest: "0.2.0")
        await upToDate.checkNow()
        try await draw(
            MainView(store: store, navigation: settingsPage, hotkeys: hotkeys, appearance: appearance, updates: upToDate),
            size: NSSize(width: Self.main.width, height: 1500), to: "settings-update-latest", mainWindow: true,
            in: folder)

        // The item in the menu bar in each of its states, on a light and
        // on a dark bar: the system colours the pictures, as it does here.
        let states = [
            MenuBarIcon.key, MenuBarIcon.waiting, MenuBarIcon.done, MenuBarIcon.failed, MenuBarIcon.warning,
            MenuBarIcon.update,
        ]
        try await draw(
            VStack(spacing: 0) {
                ForEach([false, true], id: \.self) { dark in
                    HStack(spacing: 18) {
                        ForEach(Array(states.enumerated()), id: \.offset) { state in
                            Image(nsImage: state.element).renderingMode(.template)
                        }
                    }
                    .foregroundStyle(dark ? Color.white : Color.black)
                    .frame(width: 260, height: 28)
                    .background(dark ? Color(white: 0.16) : Color(white: 0.93))
                }
            },
            size: NSSize(width: 260, height: 56), to: "menu-bar-icons", frameless: true, in: folder)

        // Every logo there is, and after them the letters of services
        // that have none: to look them over after one was added.
        for (name, look) in [("service-logos", AppAppearance.light), ("service-logos-dark", .dark)] {
            try await draw(
                ServiceLogoSheet(), size: ServiceLogoSheet.size, to: name, frameless: true, appearance: look,
                in: folder)
        }

        let drawn = try FileManager.default.contentsOfDirectory(atPath: folder.path).filter { $0.hasSuffix(".png") }
        print("Drew \(drawn.count) pictures into \(folder.path)")
    }

    static let main = NSSize(width: 1080, height: 700)
    static let panel = NSSize(width: ApprovalLayout.width, height: ApprovalLayout.height)
    /// Long enough for the panel's buttons to have come on. For a moment
    /// after a request appears they do nothing, and a picture taken then
    /// shows a panel nobody could answer.
    static let armed = ApprovalLayout.armingDelay + .milliseconds(500)

    // MARK: The vault the pictures show

    /// Records of every kind, with made-up values.
    private func fill(_ vault: TestVault) throws {
        // The three that commands are run with below are handed to them:
        // this vault has no proxy to put them into requests.
        let stripe = try vault.add("myapp/stripe", title: "Stripe, test mode", allowEnvironment: true)
        var changes = RecordChanges()
        changes.environment = "dev"
        changes.tags = ["billing"]
        changes.notes = "Restricted key of the test account.\nRotated every quarter."
        changes.rules = try ["ask POST /v1/charges", "allow GET"].map { try AccessRule(parsing: $0) }
        try vault.settled { [changes] in try await $0.edit(stripe.ref, changes) }

        try vault.add("myapp/anthropic", level: .strict, allowEnvironment: true)
        // A token that ends soon, for the mark in the list and on its page.
        let token = try vault.add("shop/github", title: "CI token for the shop repository", allowEnvironment: true)
        var dated = RecordChanges()
        dated.expiresAt = Date().addingTimeInterval(12 * Lifecycle.day)
        try vault.settled { [dated] in try await $0.edit(token.ref, dated) }
        try vault.add(
            "internal/metrics", hosts: ["metrics.internal.example.com"], auth: .header("X-Api-Key"))
        try vault.add(
            "blog/admin", kind: .login, level: .offLimits,
            fields: ["username": "editor", "url": "https://blog.example.com/admin"])
        try vault.settled {
            try await $0.add(
                RecordDraft(ref: try Ref("keys/deploy")),
                secrets: [SecretInput(field: RecordKind.sshKey.primarySecretName, source: .generateSSHKey)])
            try await $0.add(RecordDraft(
                ref: try Ref("ops/web1"), kind: .server,
                fields: ["host": "203.0.113.7", "user": "deploy", "key": "credvalet://keys/deploy"]))

            try await $0.addRule(host: "api.stripe.com", rule: try AccessRule(parsing: "deny DELETE"))
            try await $0.addRule(host: "*", rule: try AccessRule(parsing: "limit * /** 120/min"))
        }
    }

    // MARK: Drawing

    /// Puts a view into a window that is never shown, lets it settle, and
    /// writes what the window would look like to `<name>.png`.
    func draw<Content: View>(
        _ view: Content, size: NSSize, title: String? = nil, to name: String,
        mainWindow: Bool = false, frameless: Bool = false, settle: Duration = .milliseconds(700),
        appearance: AppAppearance = .light,
        then act: (() -> Void)? = nil, in folder: URL
    ) async throws {
        let host = NSHostingController(rootView: view)
        var style: NSWindow.StyleMask = [.titled, .closable]
        if mainWindow {
            style.formUnion([.miniaturizable, .resizable, .fullSizeContentView])
        } else if frameless {
            style = [.titled, .fullSizeContentView]
            host.safeAreaRegions = []
            host.sizingOptions = []
        }
        let window = NSWindow(
            contentRect: NSRect(origin: .zero, size: size), styleMask: style, backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = appearance.nsAppearance
        window.title = title ?? Brand.displayName
        if mainWindow || frameless {
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
        }
        if frameless {
            for button in [NSWindow.ButtonType.closeButton, .miniaturizeButton, .zoomButton] {
                window.standardWindowButton(button)?.isHidden = true
            }
        }
        window.contentViewController = host
        if frameless {
            window.setFrame(NSRect(origin: .zero, size: size), display: false)
        } else {
            window.setContentSize(size)
        }
        defer { window.close() }

        // Views load what they show after they appear.
        window.layoutIfNeeded()
        try await Task.sleep(for: settle)
        if let act {
            // What a person would do next, once the view is there.
            act()
            try await Task.sleep(for: settle)
        }
        window.layoutIfNeeded()

        // The frame view: the content with the title bar and the toolbar.
        let whole = try XCTUnwrap(window.contentView?.superview ?? window.contentView)
        let bitmap = try XCTUnwrap(whole.bitmapImageRepForCachingDisplay(in: whole.bounds))
        whole.cacheDisplay(in: whole.bounds, to: bitmap)
        let png = try XCTUnwrap(bitmap.representation(using: .png, properties: [:]))
        try png.write(to: folder.appendingPathComponent(name + ".png"))
    }
}

/// The logos side by side, at the sizes the app shows them in: a list, a
/// record's page and the search panel.
private struct ServiceLogoSheet: View {
    private static let columns = 10
    private static let lettered = ["pinecone", "serper", "apify", "dataforseo", "polar", "postmark", "openweather", "acme"]
    static var size: NSSize {
        let rows = (ServiceLogo.allCases.count + lettered.count + columns - 1) / columns
        return NSSize(width: CGFloat(columns) * 92 + 32, height: CGFloat(rows) * 78 + 32 + 84 + 48)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            LazyVGrid(columns: Array(repeating: GridItem(.fixed(92), spacing: 0), count: Self.columns), spacing: 14) {
                ForEach(ServiceLogo.allCases, id: \.self) { logo in
                    cell(logo.rawValue) { ServiceLogoBadge(logo: logo, size: 34) }
                }
                ForEach(Self.lettered, id: \.self) { service in
                    cell(service) {
                        if case .monogram(let letter, let tone) = RecordEmblem.of(service: service) {
                            MonogramBadge(letter: letter, tone: tone, size: 34)
                        }
                    }
                }
            }
            HStack(spacing: 14) {
                ForEach([ServiceLogo.github, .openai, .stripe, .supabase, .huggingface, .azure, .slack], id: \.self) { logo in
                    ServiceLogoBadge(logo: logo, size: 52)
                    ServiceLogoBadge(logo: logo, size: 22)
                    Image(nsImage: logo.picture(size: 16))
                }
            }
            // The entries of the list of services in the form for a new
            // record, as the closed list shows the chosen one.
            HStack(spacing: 14) {
                ForEach(["stripe", "github", "huggingface", "pinecone"], id: \.self) { id in
                    Picker("", selection: .constant(Optional(id))) {
                        NoServiceMenuLabel(kind: .apiKey).tag(String?.none)
                        if let service = ServiceCatalog.definition(id: id) {
                            ServiceMenuLabel(service: service).tag(Optional(id))
                        }
                    }
                    .labelsHidden()
                    .frame(width: 180)
                }
                Picker("", selection: .constant(String?.none)) {
                    NoServiceMenuLabel(kind: .apiKey).tag(String?.none)
                }
                .labelsHidden()
                .frame(width: 180)
            }
        }
        .padding(16)
        .frame(width: Self.size.width, height: Self.size.height, alignment: .topLeading)
        .background(Theme.listBg)
    }

    private func cell<Badge: View>(_ name: String, @ViewBuilder badge: () -> Badge) -> some View {
        VStack(spacing: 5) {
            badge()
            Text(verbatim: name)
                .font(.system(size: 10))
                .foregroundStyle(Theme.textSecondary)
                .lineLimit(1)
        }
        .frame(width: 92, height: 64)
    }
}
