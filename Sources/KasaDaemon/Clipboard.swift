import AppKit
import Foundation

/// The system clipboard, as a way to get a secret into the vault without it
/// passing through a client, and out of it for a person to paste.
public enum Clipboard {
    /// Marks clipboard contents as sensitive. Clipboard managers that follow
    /// the nspasteboard.org convention do not record items carrying it.
    private static let concealedType = NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")

    public static func readString() -> String? {
        NSPasteboard.general.string(forType: .string)
    }

    /// Clears the clipboard if it still holds `text`. If the person copied
    /// something else in the meantime, it is left alone.
    public static func clear(ifStillContains text: String) {
        let pasteboard = NSPasteboard.general
        if pasteboard.string(forType: .string) == text {
            pasteboard.clearContents()
        }
    }

    /// Puts a secret on the clipboard, marked as concealed, and removes it
    /// again after `lifetime` seconds unless it was replaced first.
    public static func copyConcealed(_ text: String, lifetime: TimeInterval = 30) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(text, forType: .string)
        pasteboard.setString("", forType: concealedType)
        let change = pasteboard.changeCount
        DispatchQueue.main.asyncAfter(deadline: .now() + lifetime) {
            if NSPasteboard.general.changeCount == change {
                NSPasteboard.general.clearContents()
            }
        }
    }
}
