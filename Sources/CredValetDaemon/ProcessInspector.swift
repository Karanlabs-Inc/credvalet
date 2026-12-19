import Darwin
import Foundation
import CredValetCore

/// Works out who is on the other end of a socket.
///
/// The answer labels prompts and log entries and scopes approvals. It is
/// advisory: a process can detach from its parents and look like something
/// else. Nothing is granted on the strength of it.
enum ProcessInspector {
    struct ProcessInfo {
        var pid: pid_t
        var parent: pid_t
        var startTime: Double
        var path: String
        var arguments: [String]

        var name: String { (path as NSString).lastPathComponent }
    }

    /// The process connected to a Unix socket, and the user it runs as.
    static func peer(of socket: Int32) -> (pid: pid_t, uid: uid_t)? {
        var pid: pid_t = 0
        var size = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(socket, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0, pid > 0 else { return nil }
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(socket, &uid, &gid) == 0 else { return nil }
        return (pid, uid)
    }

    static func info(_ pid: pid_t) -> ProcessInfo? {
        var bsd = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, size) == size else { return nil }
        var buffer = [CChar](repeating: 0, count: 4096)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        let path = length > 0 ? String(cString: buffer) : ""
        return ProcessInfo(
            pid: pid, parent: pid_t(bsd.pbi_ppid),
            startTime: Double(bsd.pbi_start_tvsec) + Double(bsd.pbi_start_tvusec) / 1_000_000,
            path: path, arguments: arguments(of: pid))
    }

    /// The command line of a process, from `KERN_PROCARGS2`.
    static func arguments(of pid: pid_t) -> [String] {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return [] }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return [] }
        buffer = Array(buffer.prefix(size))

        // Layout: argc, the executable path, padding NULs, then argc
        // NUL-terminated strings, then the environment (which we skip).
        let count = buffer.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) }
        guard count > 0, count < 4096 else { return [] }
        var index = MemoryLayout<Int32>.size
        while index < buffer.count, buffer[index] != 0 { index += 1 }
        while index < buffer.count, buffer[index] == 0 { index += 1 }
        var result: [String] = []
        while result.count < Int(count), index < buffer.count {
            var end = index
            while end < buffer.count, buffer[end] != 0 { end += 1 }
            result.append(String(decoding: buffer[index..<end], as: UTF8.self))
            index = end + 1
        }
        return result
    }

    /// Programs recognized as agents, by what their command line looks like.
    private static let agents: [(label: String, matches: (ProcessInfo) -> Bool)] = [
        ("claude-code", { named($0, "claude") || mentions($0, "claude-code") }),
        ("codex", { named($0, "codex") || mentions($0, "@openai/codex") }),
        ("gemini-cli", { named($0, "gemini") || mentions($0, "gemini-cli") }),
        ("cursor-agent", { named($0, "cursor-agent") || $0.path.contains("/Cursor.app/") }),
        ("opencode", { named($0, "opencode") }),
        ("aider", { named($0, "aider") }),
        ("amp", { named($0, "amp") || mentions($0, "@sourcegraph/amp") }),
        ("goose", { named($0, "goose") }),
        ("copilot", { named($0, "copilot") || mentions($0, "@github/copilot") }),
        ("windsurf", { $0.path.contains("/Windsurf.app/") }),
    ]

    /// True if the executable, or the script an interpreter is running, has
    /// this name.
    private static func named(_ process: ProcessInfo, _ name: String) -> Bool {
        if process.name == name { return true }
        // `node /path/to/claude ...` and friends.
        return process.arguments.prefix(2).contains { ($0 as NSString).lastPathComponent == name }
    }

    private static func mentions(_ process: ProcessInfo, _ text: String) -> Bool {
        process.path.contains(text) || process.arguments.prefix(3).contains { $0.contains(text) }
    }

    /// Shells, by executable name.
    private static let shells: Set<String> = [
        "sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "csh", "nu", "pwsh", "xonsh", "elvish",
    ]

    /// Walks up from `pid` and describes the requester.
    ///
    /// - Parameter startedByDaemon: returns who asked for a command this
    ///   daemon started, given the command's process id.
    static func requester(for pid: pid_t, startedByDaemon: (pid_t) -> Requester? = { _ in nil }) -> Requester {
        var chain: [ProcessInfo] = []
        var current = pid
        var seen = Set<pid_t>()
        let daemon = getpid()
        while current > 1, seen.insert(current).inserted, chain.count < 64 {
            if current == daemon {
                // The process descends from a command this daemon started
                // with `run`. Its ancestors end here, not at the agent
                // that asked for the command, so without this an agent
                // could shed its identity by wrapping a request in `run`.
                // It acts for whoever asked for that command.
                if let command = chain.last, var original = startedByDaemon(command.pid) {
                    original.processID = pid
                    original.executable = chain.first?.path
                    return original
                }
                // A child of the daemon that nobody is on record for. It
                // gets a name that says so, is taken for an agent, and has
                // a scope of its own, so it starts with no approvals.
                // (With an empty chain the caller is the daemon's own
                // process, as when a test talks to a daemon it hosts.)
                let client = chain.first ?? info(pid)
                return Requester(
                    label: "unattributed", isAgent: true, processID: pid,
                    rootProcessID: pid, rootStartTime: client?.startTime, executable: client?.path)
            }
            guard let info = info(current) else { break }
            chain.append(info)
            current = info.parent
        }
        let executable = chain.first?.path

        for process in chain {
            if let agent = agents.first(where: { $0.matches(process) }) {
                return Requester(
                    label: agent.label, isAgent: true, processID: pid, rootProcessID: process.pid,
                    rootStartTime: process.startTime, executable: executable)
            }
        }
        // No agent among the ancestors: a person at a terminal, a script,
        // or a program we do not know. It is named after its topmost
        // process, usually the terminal application.
        //
        // Approvals are scoped much more narrowly than that: to the nearest
        // shell above the client. A terminal application hosts many tabs,
        // and an approval given in one must not cover a program running in
        // another. A program that is not started from a shell gets a scope
        // of its own, so nothing it is granted outlives it.
        guard let top = chain.last, let client = chain.first else {
            // The process could not be looked at. Whatever it is, it is
            // not known to be a person.
            return Requester(label: "unknown", isAgent: true, processID: pid, rootProcessID: pid, executable: executable)
        }
        let root = chain.dropFirst().first(where: { shells.contains($0.name) }) ?? client
        let label = Ref.slug(top.name.replacingOccurrences(of: ".app", with: ""))
        return Requester(
            label: label.isEmpty ? "unknown" : label, isAgent: false, processID: pid,
            rootProcessID: root.pid, rootStartTime: root.startTime, executable: executable)
    }
}
