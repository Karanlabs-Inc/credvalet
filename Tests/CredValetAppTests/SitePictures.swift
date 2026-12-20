import AppKit
import SwiftUI
import XCTest
import CredValetCore
@testable import CredValetApp
@testable import CredValetDaemon

/// The pictures on the website: the app with the keys of a small project
/// in it, and an agent at work with them.
///
/// Like `testDrawTheWindows`, it tests nothing and runs only when asked:
///
///     CREDVALET_SITE_PICTURES=/tmp/credvalet-site swift test --filter testDrawTheSitePictures
///
/// What the agent asks for is put to the daemon as the daemon puts it to
/// itself before a request is sent or a command is started: the rules,
/// the panel, the approvals that are kept and the log are the real ones.
/// The use itself is left out. Nothing is sent to a service, and no
/// program is started. The requester is written out, because the daemon
/// names one after the program it finds, and what it finds here is this
/// test.
extension WindowPictures {
    func testDrawTheSitePictures() async throws {
        guard let path = ProcessInfo.processInfo.environment["CREDVALET_SITE_PICTURES"], !path.isEmpty else {
            throw XCTSkip("set CREDVALET_SITE_PICTURES to a folder to have the website's pictures drawn into it")
        }
        let folder = URL(fileURLWithPath: (path as NSString).expandingTildeInPath)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)

        let center = ApprovalCenter(presence: FixedPresence(present: true), timeout: 600)
        let vault = try TestVault(approver: AppApprover(center: center))
        defer { vault.stop() }
        try fillForTheSite(vault)

        let store = AppStore()
        store.attach(vault.daemon)
        defer { store.detach() }
        let settings = TestSettings()
        defer { settings.remove() }
        let hotkeys = HotkeyController(defaults: settings.defaults)
        let appearance = AppearanceController(defaults: settings.defaults)
        appearance.change(to: .light)

        // Two agents, each a session of its own.
        let started = Date().timeIntervalSince1970 - 40 * 60
        let claude = Requester(
            label: "claude-code", isAgent: true, processID: 4243, rootProcessID: 4242, rootStartTime: started,
            executable: "/opt/homebrew/bin/claude")
        let codex = Requester(
            label: "codex", isAgent: true, processID: 5131, rootProcessID: 5130, rootStartTime: started + 600,
            executable: "/opt/homebrew/bin/codex")
        let project = "/Users/sam/Projects/storefront"
        let store2026 = "https://sample-store.myshopify.com/admin/api/2026-10"

        /// The panel as it stands, with its buttons on.
        func drawPanel(to name: String) async throws {
            await eventually("the request reaches the panel") { center.current != nil }
            try await draw(
                ApprovalRootView(center: center, options: store.options), size: Self.panel,
                to: name, frameless: true, settle: Self.armed, in: folder)
        }

        // A command that gets a value: the panel says what a yes means.
        let deploy = start(
            ["wrangler", "deploy"], handing: "CLOUDFLARE_API_TOKEN", of: "infra/cloudflare", in: project,
            as: claude, on: vault)
        try await drawPanel(to: "approval-command")
        await settle(deploy, with: .allowForAWhile, at: center)

        // A key the agent does not have: it asks for the record, and the
        // person types the value into the panel.
        let saving = inBackground {
            try vault.daemon.add(
                Add(record: RecordDraft(ref: try Ref("media/fal"), title: "fal, image models"),
                    secrets: [SecretInput(source: .prompt)]),
                requester: claude)
        }
        try await drawPanel(to: "secret-prompt")
        center.submitShown(Data(TestVault.madeUpSecret("f41a9c0e7b2d4a6f").utf8))
        _ = try await saving.value
        await eventually("the panel is put away") { center.current == nil }

        // Requests the daemon sends itself. The first use of a record
        // asks, and a yes for a while covers the ones after it.
        await settle(
            send("POST", "https://queue.fal.run/fal-ai/flux/dev", with: "media/fal", as: claude, on: vault),
            with: .allowForAWhile, at: center)
        await settle(
            send("POST", "https://api.anthropic.com/v1/messages", with: "ai/claude", as: claude, on: vault),
            with: .allowForAWhile, at: center)
        await settle(
            send("POST", "https://api.openai.com/v1/responses", with: "ai/openai", as: codex, on: vault),
            with: .allowForAWhile, at: center)
        let speech = send(
            "POST", "https://api.elevenlabs.io/v1/text-to-speech/voice_made_up", with: "media/elevenlabs",
            as: claude, on: vault)
        try await drawPanel(to: "approval-request")
        await settle(speech, with: .allowForAWhile, at: center)
        // A no.
        await settle(
            send("POST", "https://api.x.ai/v1/chat/completions", with: "ai/xai", as: claude, on: vault),
            with: .deny, at: center)

        // What the rules settle without anybody being asked, and what
        // they ask about every time.
        await settle(
            send("GET", "https://api.cloudflare.com/client/v4/zones", with: "infra/cloudflare", as: claude, on: vault),
            with: .nobodyAsked, at: center)
        await settle(
            send("DELETE", "https://api.cloudflare.com/client/v4/zones/zone_made_up", with: "infra/cloudflare",
                 as: claude, on: vault),
            with: .nobodyAsked, at: center)
        await settle(
            send("GET", store2026 + "/products.json", with: "shop/shopify", as: claude, on: vault),
            with: .nobodyAsked, at: center)
        let product = send("POST", store2026 + "/products.json", with: "shop/shopify", as: claude, on: vault)
        try await drawPanel(to: "approval-rule")
        await settle(product, with: .allow, at: center)
        // A record that asks every time.
        await settle(
            send("GET", "https://api.hetzner.cloud/v1/servers", with: "infra/hetzner", as: claude, on: vault),
            with: .allow, at: center)
        await settle(
            send("DELETE", "https://api.hetzner.cloud/v1/servers/48211937", with: "infra/hetzner", as: claude, on: vault),
            with: .nobodyAsked, at: center)

        // Uses the approvals above cover.
        await settle(
            send("POST", "https://api.anthropic.com/v1/messages", with: "ai/claude", as: claude, on: vault),
            with: .nobodyAsked, at: center)
        await settle(
            send("POST", "https://api.elevenlabs.io/v1/text-to-speech/voice_made_up", with: "media/elevenlabs",
                 as: claude, on: vault),
            with: .nobodyAsked, at: center)
        await settle(
            send("GET", "https://queue.fal.run/fal-ai/flux/dev/requests/req_made_up/status", with: "media/fal",
                 as: claude, on: vault),
            with: .nobodyAsked, at: center)
        await settle(
            send("POST", "https://api.openai.com/v1/responses", with: "ai/openai", as: codex, on: vault),
            with: .nobodyAsked, at: center)
        await settle(
            start(["wrangler", "deploy"], handing: "CLOUDFLARE_API_TOKEN", of: "infra/cloudflare", in: project,
                  as: claude, on: vault),
            with: .nobodyAsked, at: center)
        store.refresh()

        // The main window, page by page.
        let records = MainNavigation()
        records.show(try Ref("infra/cloudflare"))
        try await draw(
            MainView(store: store, navigation: records, hotkeys: hotkeys, appearance: appearance), size: Self.main,
            to: "records", mainWindow: true, in: folder)
        for (section, name) in [(MainSection.approvals, "approvals"), (.activity, "activity"), (.rules, "rules")] {
            let navigation = MainNavigation()
            navigation.section = section
            try await draw(
                MainView(store: store, navigation: navigation, hotkeys: hotkeys, appearance: appearance),
                size: Self.main, to: name, mainWindow: true, settle: .milliseconds(1500), in: folder)
        }

        let drawn = try FileManager.default.contentsOfDirectory(atPath: folder.path).filter { $0.hasSuffix(".png") }
        print("Drew \(drawn.count) pictures into \(folder.path)")
    }

    // MARK: What the agent asks for

    private enum Answer {
        case allow, allowForAWhile, deny
        /// A rule or an approval settles it: the panel does not come up.
        case nobodyAsked
    }

    /// A request for the daemon to send, taken as far as the decision.
    private func send(
        _ method: String, _ url: String, with ref: String, as requester: Requester, on vault: TestVault
    ) -> Task<AuditEntry.Outcome, Error> {
        inBackground {
            let shape = try HTTPBroker.parse(url: url, method: method).shape
            let record = try vault.daemon.visibleRecord(try Ref(ref))
            return try vault.daemon.authorize(
                [IntendedUse(record: record, use: .http, request: shape)], requester: requester,
                operation: "http", action: "send \(shape.summary)", target: shape.summary)
        }
    }

    /// A command that would get a value in its environment, taken as far
    /// as the decision.
    private func start(
        _ arguments: [String], handing name: String, of ref: String, in directory: String,
        as requester: Requester, on vault: TestVault
    ) -> Task<AuditEntry.Outcome, Error> {
        inBackground {
            let record = try vault.daemon.visibleRecord(try Ref(ref))
            let line = RunBroker.display(arguments)
            return try vault.daemon.authorize(
                [IntendedUse(record: record, use: .environment)], requester: requester, operation: "run",
                action: "run `\(line)`", details: ["in \(directory)"], handedNames: [name], target: line)
        }
    }

    /// Answers the panel as a person would, and waits for the daemon to
    /// have written down what came of it.
    private func settle(
        _ asking: Task<AuditEntry.Outcome, Error>, with answer: Answer, at center: ApprovalCenter
    ) async {
        if answer != .nobodyAsked {
            await eventually("the request reaches the panel") { center.current != nil }
            switch answer {
            case .allow: center.allowShown(remember: false)
            case .allowForAWhile: center.allowShown(remember: true)
            case .deny, .nobodyAsked: center.denyShown()
            }
        }
        // A no comes back as an error, from a rule as from a person.
        _ = try? await asking.value
        await eventually("the panel is put away") { center.current == nil }
    }

    // MARK: The vault the pictures show

    /// The keys of a storefront project: model providers, media services,
    /// the infrastructure and the shop. Made-up values, real services.
    private func fillForTheSite(_ vault: TestVault) throws {
        let claude = try vault.add("ai/claude", title: "Claude API", service: "anthropic")
        var changes = RecordChanges()
        changes.environment = "prod"
        changes.tags = ["models"]
        try vault.settled { [changes] in try await $0.edit(claude.ref, changes) }

        let openai = try vault.add("ai/openai", title: "OpenAI, project key")
        changes = RecordChanges()
        changes.tags = ["models"]
        try vault.settled { [changes] in try await $0.edit(openai.ref, changes) }

        let xai = try vault.add("ai/xai", title: "xAI, Grok")
        changes = RecordChanges()
        changes.tags = ["models"]
        try vault.settled { [changes] in try await $0.edit(xai.ref, changes) }

        let voices = try vault.add("media/elevenlabs", title: "ElevenLabs, voice-overs")
        changes = RecordChanges()
        changes.tags = ["audio"]
        try vault.settled { [changes] in try await $0.edit(voices.ref, changes) }

        let cloudflare = try vault.add("infra/cloudflare", title: "Cloudflare, DNS and Workers")
        changes = RecordChanges()
        changes.environment = "prod"
        changes.tags = ["dns", "workers"]
        changes.notes = "Scoped token: edit DNS and deploy Workers for the storefront zone.\nRotated every quarter."
        changes.expiresAt = Date().addingTimeInterval(75 * Lifecycle.day)
        try vault.settled { [changes] in try await $0.edit(cloudflare.ref, changes) }

        // Asks every time: servers cost money, and are not put back.
        let hetzner = try vault.add("infra/hetzner", title: "Hetzner Cloud, production", level: .strict)
        changes = RecordChanges()
        changes.environment = "prod"
        changes.tags = ["servers"]
        try vault.settled { [changes] in try await $0.edit(hetzner.ref, changes) }

        // Every shop has a host of its own, so the record names it.
        let shop = try vault.add(
            "shop/shopify", title: "Shopify Admin, sample store", service: "shopify",
            hosts: ["sample-store.myshopify.com"])
        changes = RecordChanges()
        changes.environment = "dev"
        changes.tags = ["orders", "products"]
        changes.rules = try ["ask POST", "ask PUT", "allow GET"].map { try AccessRule(parsing: $0) }
        try vault.settled { [changes] in try await $0.edit(shop.ref, changes) }

        try vault.settled {
            try await $0.addRule(host: "api.hetzner.cloud", rule: try AccessRule(parsing: "deny DELETE"))
            try await $0.addRule(host: "api.cloudflare.com", rule: try AccessRule(parsing: "deny DELETE"))
            try await $0.addRule(
                host: "api.cloudflare.com", rule: try AccessRule(parsing: "ask POST /client/v4/zones/*/purge_cache"))
            try await $0.addRule(host: "*", rule: try AccessRule(parsing: "limit * /** 120/min"))
        }
    }
}
