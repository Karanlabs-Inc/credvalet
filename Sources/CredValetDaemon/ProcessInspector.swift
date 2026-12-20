import Darwin
import Foundation
import CredValetCore

/// Works out who is on the other end of a socket.
///
/// The answer labels prompts and log entries and scopes approvals. As a
/// label it is advisory: a process can detach from its parents and look
/// like something else, and nothing is granted on the strength of a name.
///
/// As a scope it has to hold: an approval a person gave to one program
/// must not be usable by another. A process id alone does not do that. It
/// is a number, given out again once its process has gone, so a program
/// could connect, go away, and be looked up here as whatever runs under
/// its number by then. Two things stand against that. The process that
/// connected is known by the kernel's token for it, which is not given
/// out twice, and has to be still running once it has been looked at. And
/// no process further up may be younger than the look itself.
enum ProcessInspector {
    struct ProcessInfo {
        var pid: pid_t
        var parent: pid_t
        var startTime: Double
        var path: String
        var arguments: [String]

        var name: String { (path as NSString).lastPathComponent }
    }

    /// The process connected to a Unix socket, the user it runs as, and
    /// the kernel's token for that process.
    static func peer(of socket: Int32) -> (pid: pid_t, uid: uid_t, token: audit_token_t)? {
        guard let token = token(ofPeerOn: socket) else { return nil }
        let pid = pid_t(bitPattern: token.val.5)
        guard pid > 0 else { return nil }
        var uid: uid_t = 0
        var gid: gid_t = 0
        guard getpeereid(socket, &uid, &gid) == 0 else { return nil }
        return (pid, uid, token)
    }

    /// `LOCAL_PEERTOKEN`, which the Swift overlay does not name.
    private static let localPeerToken: Int32 = 0x006

    /// The kernel's token for the process that connected. It names the
    /// process by its id and by a counter that changes whenever the id is
    /// given out again.
    static func token(ofPeerOn socket: Int32) -> audit_token_t? {
        var token = audit_token_t()
        var size = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(socket, SOL_LOCAL, localPeerToken, &token, &size) == 0,
              size == socklen_t(MemoryLayout<audit_token_t>.size) else { return nil }
        return token
    }

    /// Whether the process a token was made for is still running.
    static func isRunning(_ token: audit_token_t) -> Bool {
        var token = token
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN))
        return proc_pidpath_audittoken(&token, &buffer, UInt32(buffer.count)) > 0
    }

    /// The token of a process that is running now. For tests.
    static func token(ofProcess pid: pid_t) -> audit_token_t? {
        var name: mach_port_name_t = 0
        guard task_name_for_pid(mach_task_self_, pid, &name) == KERN_SUCCESS else { return nil }
        defer { mach_port_deallocate(mach_task_self_, name) }
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(name, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? token : nil
    }

    /// Someone whose process could not be pinned down. Taken for an agent,
    /// and given a scope that holds no approvals.
    static func unknown(_ pid: pid_t) -> Requester {
        Requester(label: "unknown", isAgent: true, processID: pid, rootProcessID: pid)
    }

    /// - Parameter withArguments: false leaves the command line out, for
    ///   a caller that asks about many processes and wants only who they
    ///   are and where they come from.
    static func info(_ pid: pid_t, withArguments: Bool = true) -> ProcessInfo? {
        var bsd = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, size) == size else { return nil }
        var buffer = [CChar](repeating: 0, count: 4096)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        let path = length > 0 ? String(cString: buffer) : ""
        return ProcessInfo(
            pid: pid, parent: pid_t(bsd.pbi_ppid),
            startTime: Double(bsd.pbi_start_tvsec) + Double(bsd.pbi_start_tvusec) / 1_000_000,
            path: path, arguments: withArguments ? arguments(of: pid) : [])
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
    /// - Parameter token: the kernel's token for the process that
    ///   connected, when the caller has it from the socket. The process
    ///   has to be running still once it has been looked at. Otherwise
    ///   what was looked at may have been another process under its id,
    ///   and the answer is that nobody is known.
    /// - Parameter startedByDaemon: returns who asked for a command this
    ///   daemon started, given the command's process id.
    static func requester(
        for pid: pid_t, token: audit_token_t? = nil, startedByDaemon: (pid_t) -> Requester? = { _ in nil }
    ) -> Requester {
        if let token, pid_t(bitPattern: token.val.5) != pid { return unknown(pid) }
        let requester = describe(pid, startedByDaemon: startedByDaemon)
        if let token, !isRunning(token) { return unknown(pid) }
        return requester
    }

    private static func describe(_ pid: pid_t, startedByDaemon: (pid_t) -> Requester?) -> Requester {
        var chain: [ProcessInfo] = []
        var current = pid
        var seen = Set<pid_t>()
        let daemon = getpid()
        // A parent's id is read from a child that is running, so the
        // parent was running at that moment too. A process found under
        // that id which started after this look began is not that parent:
        // the parent went away in between and its number was given out
        // again.
        let began = Date().timeIntervalSince1970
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
            if !chain.isEmpty, info.startTime > began { return unknown(pid) }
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
            return unknown(pid)
        }
        let root = chain.dropFirst().first(where: { shells.contains($0.name) }) ?? client
        let label = Ref.slug(top.name.replacingOccurrences(of: ".app", with: ""))
        return Requester(
            label: label.isEmpty ? "unknown" : label, isAgent: false, processID: pid,
            rootProcessID: root.pid, rootStartTime: root.startTime, executable: executable)
    }
}
