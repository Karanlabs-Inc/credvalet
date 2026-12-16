import Darwin
import Foundation

/// The small program between the daemon and a command it starts.
///
/// The daemon cannot `fork` (it is multithreaded, and Swift does not offer
/// it), and `posix_spawn` cannot give the child a controlling terminal. So
/// the daemon spawns its own executable with a marker argument, and that
/// copy does the few things that have to happen inside the new process
/// before it turns into the command: start a session, adopt the terminal,
/// change directory, `exec`.
///
/// Every executable that hosts a daemon must call `runIfRequested()` before
/// anything else in `main`.
public enum Trampoline {
    static let marker = "__kasa-trampoline"

    /// `TIOCSCTTY` from `<sys/ttycom.h>`. The macro is not visible to Swift.
    private static let setControllingTerminal: UInt = 0x2000_7461

    /// If this process was started as a trampoline, becomes the command and
    /// never returns. Otherwise returns immediately.
    ///
    /// Arguments:
    /// `<executable> __kasa-trampoline <tty|pipe> <umask|-> <directory> <command> [arguments...]`
    public static func runIfRequested() {
        let arguments = CommandLine.arguments
        guard arguments.count >= 6, arguments[1] == marker else { return }

        // A session of its own: signals meant for the daemon's process
        // group do not reach the command, and the daemon can signal the
        // command's whole group.
        _ = setsid()
        if arguments[2] == "tty" {
            // Standard input is the pseudo-terminal. Make it the controlling
            // terminal so job control, Ctrl-C and /dev/tty work.
            _ = ioctl(0, setControllingTerminal, 0 as CInt)
        }
        // Files the command creates get the permissions they would have
        // had if the client had run it, not the daemon's.
        if let mask = mode_t(arguments[3], radix: 8) { umask(mask & 0o777) }
        guard chdir(arguments[4]) == 0 else {
            fail("cannot enter \(arguments[4]): \(String(cString: strerror(errno)))", status: 126)
        }

        let command = Array(arguments[5...])
        var argv: [UnsafeMutablePointer<CChar>?] = command.map { strdup($0) }
        argv.append(nil)
        execvp(command[0], argv)

        let status: Int32 = errno == ENOENT ? 127 : 126
        fail("\(command[0]): \(String(cString: strerror(errno)))", status: status)
    }

    private static func fail(_ message: String, status: Int32) -> Never {
        let line = "kasa: \(message)\n"
        _ = line.withCString { write(2, $0, strlen($0)) }
        _exit(status)
    }
}
