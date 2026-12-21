import AppKit
import CredValetCore
import SwiftUI

/// The app: a key in the menu bar, and no Dock icon.
///
/// Its one scene is the menu bar item. The main window and the panels are
/// AppKit windows opened by `AppController`, because nothing may appear on
/// screen at launch and a request for approval has to be able to come up
/// in front of whatever else is there.
struct CredValetApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        MenuBarExtra {
            MenuBarContent(controller: AppController.shared)
        } label: {
            MenuBarLabel(
                store: AppController.shared.store, approvals: AppController.shared.approvals,
                updates: AppController.shared.updates)
        }
        .menuBarExtraStyle(.window)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationWillFinishLaunching(_ notification: Notification) {
        // Started as a bare executable the app would otherwise have no
        // presence at all. In a bundle, LSUIElement says the same.
        NSApp.setActivationPolicy(.accessory)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        AppController.shared.start()
    }

    /// Opening the app again, from the Finder or Spotlight, is how a person
    /// asks for its window: there is no Dock icon to click.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        AppController.shared.openMainWindow()
        return false
    }

    /// The daemon serves for as long as the app runs, windows or not.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    /// Quitting takes a moment: clients that wait for an answer are told
    /// that there will be none before the daemon goes away.
    ///
    /// The app's own ways to quit stop the daemon first and arrive here
    /// with nothing left to do. The system's ways, such as logging out,
    /// arrive here first and are asked to wait.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let controller = AppController.shared
        guard !controller.hasStopped else { return .terminateNow }
        Task { @MainActor in
            await controller.stop()
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }

    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
        true
    }
}
