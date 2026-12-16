import SwiftUI

@main
struct KasaApp: App {
    var body: some Scene {
        MenuBarExtra("Kasa", systemImage: "key.fill") {
            Button("Quit Kasa") { NSApplication.shared.terminate(nil) }
        }
    }
}
