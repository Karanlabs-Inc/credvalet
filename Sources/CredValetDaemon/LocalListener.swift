import Darwin
import Foundation
import CredValetCore

/// One loopback address and a port on it.
///
/// `localhost` is two of these, `127.0.0.1` and `::1`, and a different
/// program can hold each.
struct LoopbackEndpoint: Hashable, Sendable, CustomStringConvertible {
    /// The address as it goes on the wire: four bytes, or sixteen.
    let address: [UInt8]
    let port: Int

    var isIPv6: Bool { address.count == 16 }

    /// The address as a URL writes it: `127.0.0.1`, `[::1]`.
    var host: String {
        isIPv6 ? "[::1]" : address.map { String($0) }.joined(separator: ".")
    }

    /// `127.0.0.1:3000`, `[::1]:3000`. An approval keeps the program it
    /// was given for under this.
    var description: String { "\(host):\(port)" }

    /// The address alone, as a connection is asked for it: `127.0.0.1`,
    /// `::1`.
    var literal: String { isIPv6 ? "::1" : host }

    static func ipv6(port: Int) -> LoopbackEndpoint {
        LoopbackEndpoint(address: [UInt8](repeating: 0, count: 15) + [1], port: port)
    }

    /// The addresses the host of a plain-http pattern stands for. Empty
    /// for a host that is not this machine.
    static func sides(of host: String, port: Int) -> [LoopbackEndpoint] {
        var name = host.lowercased()
        if name.hasPrefix("["), name.hasSuffix("]") { name = String(name.dropFirst().dropLast()) }
        while name.hasSuffix(".") { name.removeLast() }
        guard HostPattern.isLoopback(name), (1...65535).contains(port) else { return [] }
        switch name {
        case "localhost":
            return [LoopbackEndpoint(address: [127, 0, 0, 1], port: port), .ipv6(port: port)]
        case "::1":
            return [.ipv6(port: port)]
        default:
            let bytes = name.split(separator: ".").compactMap { UInt8($0) }
            return bytes.count == 4 ? [LoopbackEndpoint(address: bytes, port: port)] : []
        }
    }

    /// Calls `body` with the address in the form the socket calls take.
    func withSocketAddress<T>(_ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        if isIPv6 {
            var value = sockaddr_in6()
            value.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            value.sin6_family = sa_family_t(AF_INET6)
            value.sin6_port = in_port_t(port).bigEndian
            withUnsafeMutableBytes(of: &value.sin6_addr) { $0.copyBytes(from: address) }
            return withUnsafePointer(to: &value) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    body($0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                }
            }
        }
        var value = sockaddr_in()
        value.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        value.sin_family = sa_family_t(AF_INET)
        value.sin_port = in_port_t(port).bigEndian
        withUnsafeMutableBytes(of: &value.sin_addr) { $0.copyBytes(from: address) }
        return withUnsafePointer(to: &value) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }
}

/// A TCP socket in some process's hands, as the kernel describes it.
struct HeldSocket {
    var pid: pid_t
    /// The kernel's own name for the socket. A server and the workers it
    /// forked hold one socket between them, and each reports this number.
    var handle: UInt64
    var isListening: Bool
    var localPort: Int
    var foreignPort: Int
    /// The addresses in each family the socket speaks, and nil in a family
    /// it does not speak. A socket bound to every address has zeros here.
    var local4: [UInt8]?
    var foreign4: [UInt8]?
    var local6: [UInt8]?
    var foreign6: [UInt8]?
}

/// The TCP sockets of the processes this user may look at.
enum SocketTable {
    /// Every socket with this local port: the ones that listen on it, and
    /// the connections that were accepted from them.
    ///
    /// Processes of other users, and of the system, do not show theirs. A
    /// port one of those holds looks empty from here.
    static func sockets(onLocalPort port: Int) -> [HeldSocket] {
        var result: [HeldSocket] = []
        for pid in processes() {
            let wanted = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard wanted > 0 else { continue }
            let stride = MemoryLayout<proc_fdinfo>.stride
            // Room for the descriptors opened since the size was asked for.
            var descriptors = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(wanted) / stride + 16)
            let filled = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &descriptors, Int32(descriptors.count * stride))
            guard filled > 0 else { continue }
            for descriptor in descriptors.prefix(Int(filled) / stride)
            where descriptor.proc_fdtype == UInt32(PROX_FDTYPE_SOCKET) {
                var info = socket_fdinfo()
                let size = Int32(MemoryLayout<socket_fdinfo>.size)
                guard proc_pidfdinfo(pid, descriptor.proc_fd, PROC_PIDFDSOCKETINFO, &info, size) == size,
                      info.psi.soi_kind == SOCKINFO_TCP else { continue }
                let tcp = info.psi.soi_proto.pri_tcp
                let ends = tcp.tcpsi_ini
                // Ports are kept the way the network writes them.
                let local = Int(UInt16(truncatingIfNeeded: ends.insi_lport).bigEndian)
                guard local == port else { continue }
                var socket = HeldSocket(
                    pid: pid, handle: info.psi.soi_so, isListening: tcp.tcpsi_state == TSI_S_LISTEN,
                    localPort: local, foreignPort: Int(UInt16(truncatingIfNeeded: ends.insi_fport).bigEndian))
                // An IPv6 socket that also takes IPv4 says so here, and a
                // connection it accepted over IPv4 says only that.
                if ends.insi_vflag & UInt8(INI_IPV4) != 0 {
                    socket.local4 = bytes(of: ends.insi_laddr.ina_46.i46a_addr4)
                    socket.foreign4 = bytes(of: ends.insi_faddr.ina_46.i46a_addr4)
                }
                if ends.insi_vflag & UInt8(INI_IPV6) != 0 {
                    socket.local6 = bytes(of: ends.insi_laddr.ina_6)
                    socket.foreign6 = bytes(of: ends.insi_faddr.ina_6)
                }
                result.append(socket)
            }
        }
        return result
    }

    private static func processes() -> [pid_t] {
        let wanted = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        guard wanted > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(wanted) / MemoryLayout<pid_t>.size + 64)
        let filled = proc_listpids(UInt32(PROC_ALL_PIDS), 0, &pids, Int32(pids.count * MemoryLayout<pid_t>.size))
        guard filled > 0 else { return [] }
        return pids.prefix(Int(filled) / MemoryLayout<pid_t>.size).filter { $0 > 0 }
    }

    private static func bytes<T>(of value: T) -> [UInt8] {
        withUnsafeBytes(of: value) { Array($0) }
    }
}

/// A program found listening on a port of this machine.
struct ListeningProgram: Equatable, Sendable {
    /// How the program relates to whoever asked for the request.
    enum Relation: Sendable {
        /// It is the requester's own process.
        case requester
        /// The requester started it, or something the requester started
        /// did.
        case startedByRequester
        /// Neither, as far as can be seen. A program can cut itself loose
        /// from what started it, so this says nothing for the program.
        case other
    }

    var pid: pid_t
    var startTime: Double
    var path: String
    var relation: Relation

    /// What an approval keeps of it.
    var approved: ApprovedListener {
        ApprovedListener(processID: pid, startTime: startTime, executable: path)
    }

    func isSame(as other: ListeningProgram) -> Bool {
        pid == other.pid && startTime == other.startTime
    }

    func isSame(as other: ApprovedListener) -> Bool {
        pid == other.processID && startTime == other.startTime
    }

    /// `/usr/bin/python3 (pid 4242)`, for messages.
    var name: String { approved.summary }

    /// The program as a prompt names it: where it is, which process, how
    /// long it has been running, and whether the requester started it.
    /// The last is said only when it is so.
    func described(now: Date = Date()) -> String {
        let age = LocalListener.duration(now.timeIntervalSince1970 - startTime)
        var text = "\(ApprovedListener.shown(path)) (pid \(pid), running for \(age))"
        switch relation {
        case .requester: text += ", which is the requester itself"
        case .startedByRequester: text += ", started by the requester itself"
        case .other: break
        }
        return text
    }
}

/// What holds one loopback address of a port.
enum PortHolder: Equatable {
    case nobody
    case program(ListeningProgram)
    /// More than one program, each of which could take a connection.
    case several([ListeningProgram])
    /// Something takes connections there and cannot be looked at: it runs
    /// as another user, or keeps its socket where none of its descriptors
    /// show it.
    case hidden
}

/// Where a request to a plain-http host on this machine goes: one
/// address, and the program that was found listening on it.
struct LocalDestination: Sendable {
    /// The destination as the request names it: `http://localhost:3000`.
    var origin: String
    /// The one address the connection is made to.
    var endpoint: LoopbackEndpoint
    /// Nil for a listener that cannot be looked at.
    var program: ListeningProgram?

    /// The line of a prompt that says who gets the secret.
    var line: String {
        "listening on \(endpoint): " + (program?.described() ?? LocalListener.hiddenName)
    }
}

/// Finds out which program holds a port on this machine, and makes sure a
/// connection there ended up with that program.
///
/// A record may list a plain-http host on this machine, for a development
/// server. Nothing about such a destination says who is there. A port
/// belongs to the program that bound it, on each of the two loopback
/// addresses separately, and any program running as the same user can
/// take one that is free: while the server is down, or the IPv6 side of a
/// server that listens on IPv4 only. So the daemon looks before it sends.
/// The person is told which program holds the port, an approval they
/// give is for that program, and once the connection stands the daemon
/// checks that this program is the one that took it.
enum LocalListener {
    /// How long the program that was named has to take a connection the
    /// daemon made to it. A server that is busy takes a moment, and one
    /// that never gets to it was not going to answer either.
    static let acceptWait: TimeInterval = 5

    /// How long a connection to a listener that cannot be looked at is
    /// watched for a program that can be.
    static let hiddenWait: TimeInterval = 0.25

    static let connectTimeout: TimeInterval = 5

    static let hiddenName = "a program that cannot be looked at (it runs as another user, or keeps its socket out of sight)"

    // MARK: Looking

    /// Looks at where a request would go.
    ///
    /// - Returns: nil for a destination that is not a plain-http host on
    ///   this machine. Those are not looked at: https says who answers by
    ///   its certificate.
    /// - Throws: `CredValetError.failed` if nothing listens there, and
    ///   `CredValetError.denied` if more than one program does. Nobody is
    ///   asked about either.
    static func look(
        at shape: RequestShape, requester: Requester, commands: CommandRegistry?
    ) throws -> LocalDestination? {
        guard shape.scheme == "http" else { return nil }
        let port = shape.port ?? HostPattern.defaultPort(for: "http")
        let sides = LoopbackEndpoint.sides(of: shape.host, port: port)
        guard !sides.isEmpty else { return nil }

        let table = SocketTable.sockets(onLocalPort: port)
        let found = sides.map { (side: $0, holder: holder(of: $0, in: table, requester: requester, commands: commands)) }

        for (side, holder) in found {
            if case .several(let programs) = holder {
                throw CredValetError.denied(
                    "\(side) is held by more than one program: \(programs.map(\.name).joined(separator: ", ")). "
                    + "A connection there can reach any of them, so nothing was sent. Stop the ones that should not be there.")
            }
        }
        let taken = found.filter { $0.holder != .nobody }
        switch taken.count {
        case 0:
            let where_ = sides.count > 1 ? " (\(sides.map(\.description).joined(separator: " or ")))" : ""
            throw CredValetError.failed(
                "nothing is listening on \(shape.origin)\(where_), so nothing was sent. Start the server first.")
        case 1:
            return destination(shape.origin, taken[0].side, taken[0].holder)
        default:
            // A server that listens on both addresses is one program, and
            // it does not matter which of the two it is reached on.
            if case .program(let first) = taken[0].holder, case .program(let second) = taken[1].holder,
               first.isSame(as: second) {
                return destination(shape.origin, taken[0].side, taken[0].holder)
            }
            // Two programs under one name. A prompt can be answered with
            // yes or no, not with "the first one", and a name that stands
            // for both is what a program that took the other address
            // counts on. So the daemon does not choose.
            func named(_ holder: PortHolder) -> String {
                if case .program(let program) = holder { return program.name }
                return hiddenName
            }
            throw CredValetError.denied(
                "\(shape.origin) is two programs: \(taken[0].side) is \(named(taken[0].holder)), and \(taken[1].side) is "
                + "\(named(taken[1].holder)). \(Brand.name) does not pick one, so nothing was sent. Stop the one that "
                + "should not be there, or have the record list one of the two addresses in place of the name.")
        }
    }

    private static func destination(_ origin: String, _ side: LoopbackEndpoint, _ holder: PortHolder) -> LocalDestination {
        if case .program(let program) = holder {
            return LocalDestination(origin: origin, endpoint: side, program: program)
        }
        return LocalDestination(origin: origin, endpoint: side, program: nil)
    }

    /// What holds one address of a port.
    static func holder(
        of endpoint: LoopbackEndpoint, in table: [HeldSocket], requester: Requester, commands: CommandRegistry?
    ) -> PortHolder {
        let sockets = listening(on: endpoint, in: table)
        // One socket can be in several hands: a server and its workers.
        // The process that has been running longest stands for it, which
        // is the server and not a worker it started later.
        var programs: [ListeningProgram] = []
        for handle in Set(sockets.map(\.handle)).sorted() {
            let holders = sockets.filter { $0.handle == handle }
                .compactMap { ProcessInspector.info($0.pid, withArguments: false) }
            guard let first = holders.min(by: { ($0.startTime, $0.pid) < ($1.startTime, $1.pid) }) else { continue }
            guard !programs.contains(where: { $0.pid == first.pid && $0.startTime == first.startTime }) else { continue }
            programs.append(ListeningProgram(
                pid: first.pid, startTime: first.startTime, path: first.path,
                relation: relation(of: first, to: requester, commands: commands)))
        }
        switch programs.count {
        case 0:
            // Nothing that can be seen. Whether anything is there at all
            // is found out by asking for a connection, which is closed
            // again without a byte.
            return answers(endpoint) ? .hidden : .nobody
        case 1:
            return .program(programs[0])
        default:
            return .several(programs.sorted { $0.pid < $1.pid })
        }
    }

    /// The listening sockets a connection to `endpoint` can arrive on.
    ///
    /// A socket bound to the address itself takes a connection before one
    /// bound to every address does. That is how a program gets in front
    /// of a server that listens on every address, so the more exact ones
    /// are the ones that count when there are any.
    static func listening(on endpoint: LoopbackEndpoint, in table: [HeldSocket]) -> [HeldSocket] {
        let sockets = table.filter { $0.isListening && $0.localPort == endpoint.port }
        let every = [UInt8](repeating: 0, count: endpoint.address.count)
        func bound(to address: [UInt8]) -> [HeldSocket] {
            sockets.filter { (endpoint.isIPv6 ? $0.local6 : $0.local4) == address }
        }
        let exact = bound(to: endpoint.address)
        return exact.isEmpty ? bound(to: every) : exact
    }

    /// How a listening process relates to the requester.
    ///
    /// The agent that starts a development server and then calls it is the
    /// ordinary case, and the person is told that this is what they are
    /// looking at. It is told from the process tree: the requester is
    /// among the listener's ancestors, or a command the daemon runs for
    /// the requester is.
    static func relation(
        of listener: ProcessInspector.ProcessInfo, to requester: Requester, commands: CommandRegistry?
    ) -> ListeningProgram.Relation {
        // A requester without a start time is a process id that may have
        // been given out again. Nothing is said about it.
        guard let rootStart = requester.rootStartTime else { return .other }
        func isRoot(_ process: ProcessInspector.ProcessInfo) -> Bool {
            process.pid == requester.rootProcessID && process.startTime == rootStart
        }
        if isRoot(listener) { return .requester }
        let began = Date().timeIntervalSince1970
        var current = listener
        var seen: Set<pid_t> = [listener.pid]
        while seen.count < 64 {
            // Started with `run` on the requester's behalf.
            if let owner = commands?.requester(for: current.pid), owner.scope == requester.scope {
                return .startedByRequester
            }
            guard current.parent > 1, seen.insert(current.parent).inserted,
                  let parent = ProcessInspector.info(current.parent, withArguments: false) else { return .other }
            // A parent is older than its child. One that is not has been
            // given the number of a parent that went away.
            guard parent.startTime <= current.startTime, parent.startTime <= began else { return .other }
            if isRoot(parent) { return .startedByRequester }
            current = parent
        }
        return .other
    }

    /// A length of time for a prompt: `12 s`, `3 min`, `5 h`, `2 days`.
    static func duration(_ seconds: Double) -> String {
        let whole = Int(max(0, seconds.isFinite ? seconds : 0))
        if whole < 60 { return "\(whole) s" }
        if whole < 3600 { return "\(whole / 60) min" }
        if whole < 2 * 86_400 { return "\(whole / 3600) h" }
        return "\(whole / 86_400) days"
    }

    // MARK: Connecting

    /// Opens a connection to exactly this address. The descriptor does not
    /// block, raises no signal when the other side is gone, and is not
    /// passed on to programs the daemon starts.
    static func open(_ endpoint: LoopbackEndpoint, timeout: TimeInterval) -> Int32? {
        let descriptor = socket(endpoint.isIPv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0)
        guard descriptor >= 0 else { return nil }
        var on: Int32 = 1
        _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(descriptor, IPPROTO_TCP, TCP_NODELAY, &on, socklen_t(MemoryLayout<Int32>.size))

        let result = endpoint.withSocketAddress { Darwin.connect(descriptor, $0, $1) }
        if result != 0 {
            guard errno == EINPROGRESS, waitUntil(descriptor, events: Int16(POLLOUT), timeout: timeout) else {
                close(descriptor)
                return nil
            }
            var failure: Int32 = 0
            var size = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &failure, &size) == 0, failure == 0 else {
                close(descriptor)
                return nil
            }
        }
        return descriptor
    }

    /// Waits until a descriptor can be read from or written to. False if
    /// the time runs out first.
    static func waitUntil(_ descriptor: Int32, events: Int16, timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            let left = deadline.timeIntervalSinceNow
            guard left > 0 else { return false }
            var entry = pollfd(fd: descriptor, events: events, revents: 0)
            let ready = poll(&entry, 1, Int32(min(left * 1000, 60_000).rounded(.up)))
            if ready > 0 { return true }
            if ready < 0, errno != EINTR { return false }
        }
    }

    /// Whether anything takes a connection there.
    private static func answers(_ endpoint: LoopbackEndpoint) -> Bool {
        guard let descriptor = open(endpoint, timeout: 1) else { return false }
        close(descriptor)
        return true
    }

    /// Connects to the address that was looked at, and returns the
    /// connection once the program that was named has taken it.
    ///
    /// A person may take minutes to answer a prompt, and a port changes
    /// hands in less than that. So the look alone does not decide where
    /// the secret goes. This does: the connection is made first, with
    /// nothing written to it, and the secret follows only if the socket
    /// on the other end of it is in the hands of the program the person
    /// was told about.
    ///
    /// - Throws: `CredValetError.failed` if no connection can be made, and
    ///   `CredValetError.denied` if another program took it, or the named
    ///   one did not in time. The connection is closed without a byte
    ///   having been written.
    static func connect(
        to destination: LocalDestination, timeout: TimeInterval = connectTimeout, acceptWait: TimeInterval = acceptWait
    ) throws -> Int32 {
        guard let descriptor = open(destination.endpoint, timeout: timeout) else {
            let was = destination.program.map { ", \($0.name)," } ?? ""
            throw CredValetError.failed(
                "the program that was listening on \(destination.endpoint)\(was) is not there any more, so nothing was sent")
        }
        do {
            guard let source = localAddress(of: descriptor) else {
                throw CredValetError.failed(
                    "the connection to \(destination.endpoint) broke before it was used, so nothing was sent")
            }
            try confirm(destination, source: source, wait: acceptWait)
        } catch {
            close(descriptor)
            throw error
        }
        return descriptor
    }

    /// Checks that a connection the daemon made was taken by the program
    /// the destination names.
    ///
    /// The kernel shows which processes hold a socket. The one that
    /// belongs to this connection is the one whose own port is the
    /// destination's and whose far end is the port the daemon connected
    /// from. It appears among a program's descriptors when the program
    /// accepts the connection, not before, so the daemon waits for it.
    ///
    /// - Parameter source: the address and port the connection has on
    ///   the side that made it.
    /// - Parameter wait: how long the program that was named has to
    ///   take the connection.
    static func confirm(
        _ destination: LocalDestination, source: (address: [UInt8], port: Int), wait: TimeInterval = acceptWait
    ) throws {
        let endpoint = destination.endpoint
        let deadline = Date().addingTimeInterval(destination.program == nil ? min(hiddenWait, wait) : wait)
        var pause: useconds_t = 500
        while true {
            let table = SocketTable.sockets(onLocalPort: endpoint.port)
            let takers = Set(table.filter { socket in
                guard !socket.isListening, socket.foreignPort == source.port else { return false }
                return endpoint.isIPv6
                    ? socket.local6 == endpoint.address && socket.foreign6 == source.address
                    : socket.local4 == endpoint.address && socket.foreign4 == source.address
            }.map(\.pid))

            if let program = destination.program {
                if !takers.isEmpty {
                    let own = processes(of: program, on: endpoint, in: table)
                    if let stranger = takers.sorted().first(where: { !own.contains($0) && !descends($0, from: program) }) {
                        let name = ProcessInspector.info(stranger, withArguments: false)
                            .map { ApprovedListener(processID: $0.pid, startTime: $0.startTime, executable: $0.path).summary }
                            ?? "pid \(stranger)"
                        throw CredValetError.denied(
                            "the connection to \(endpoint) was taken by \(name) and not by \(program.name), the program "
                            + "that was found listening there, so nothing was sent")
                    }
                    return
                }
            } else {
                // Nothing could be seen there before. A program that can
                // be seen now is not what the person was told about.
                let visible = takers.sorted().first ?? listening(on: endpoint, in: table).map(\.pid).sorted().first
                if let visible {
                    let name = ProcessInspector.info(visible, withArguments: false)
                        .map { ApprovedListener(processID: $0.pid, startTime: $0.startTime, executable: $0.path).summary }
                        ?? "pid \(visible)"
                    throw CredValetError.denied(
                        "\(endpoint) is now held by \(name), which is not what was found listening there, so nothing was sent")
                }
            }

            guard Date() < deadline else { break }
            usleep(pause)
            pause = min(pause * 2, 50_000)
        }
        guard let program = destination.program else {
            // A listener that cannot be looked at cannot be confirmed
            // either. The person was told that much.
            return
        }
        throw CredValetError.denied(
            "\(program.name), the program that was found listening on \(endpoint), did not take the connection within "
            + "\(duration(wait)), so nothing was sent")
    }

    /// The processes that count as the program: itself while it is still
    /// the process that was looked at, and the ones that hold a socket it
    /// listens on, which a server shares with the workers it forks.
    private static func processes(
        of program: ListeningProgram, on endpoint: LoopbackEndpoint, in table: [HeldSocket]
    ) -> Set<pid_t> {
        guard ProcessInspector.info(program.pid, withArguments: false)?.startTime == program.startTime else { return [] }
        let sockets = listening(on: endpoint, in: table)
        let shared = Set(sockets.filter { $0.pid == program.pid }.map(\.handle))
        return Set(sockets.filter { shared.contains($0.handle) }.map(\.pid)).union([program.pid])
    }

    /// Whether a process was started by the program, or by something the
    /// program started: a server that accepts in one process and serves
    /// in another.
    private static func descends(_ pid: pid_t, from program: ListeningProgram) -> Bool {
        guard var current = ProcessInspector.info(pid, withArguments: false) else { return false }
        var seen: Set<pid_t> = [pid]
        while seen.count < 64 {
            guard current.parent > 1, seen.insert(current.parent).inserted,
                  let parent = ProcessInspector.info(current.parent, withArguments: false),
                  parent.startTime <= current.startTime else { return false }
            if parent.pid == program.pid { return parent.startTime == program.startTime }
            current = parent
        }
        return false
    }

    /// The address and port a connected socket has on this side.
    static func localAddress(of descriptor: Int32) -> (address: [UInt8], port: Int)? {
        var storage = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let named = withUnsafeMutablePointer(to: &storage) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(descriptor, $0, &length) }
        }
        guard named == 0 else { return nil }
        return withUnsafePointer(to: &storage) { pointer -> (address: [UInt8], port: Int)? in
            switch Int32(pointer.pointee.ss_family) {
            case AF_INET:
                return pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    (withUnsafeBytes(of: $0.pointee.sin_addr) { Array($0) }, Int(UInt16(bigEndian: $0.pointee.sin_port)))
                }
            case AF_INET6:
                return pointer.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                    (withUnsafeBytes(of: $0.pointee.sin6_addr) { Array($0) }, Int(UInt16(bigEndian: $0.pointee.sin6_port)))
                }
            default:
                return nil
            }
        }
    }
}
