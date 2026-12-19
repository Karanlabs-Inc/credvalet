import Darwin
import Foundation

/// Serves the ssh-agent protocol on a Unix domain socket.
///
/// The server knows nothing about keys. It frames messages, answers
/// `SSH_AGENTC_REQUEST_IDENTITIES` and `SSH_AGENTC_SIGN_REQUEST` by asking
/// the backend, and answers `SSH_AGENT_FAILURE` to every other message,
/// extensions included. Keys cannot be added, removed or locked through the
/// socket.
///
/// What it guarantees by itself, whatever the backend does:
///
/// - The socket file has mode `0600` before the first connection can be
///   made, and only processes of the same user (or root) are served.
/// - A message is at most 256 KiB. A client that announces more, or a
///   message of no bytes, is disconnected.
/// - Bytes from the socket are never trusted: malformed requests are
///   answered with failure and cannot crash the server.
/// - The comment of a listed key is one line, so that a label cannot add a
///   line to the output of `ssh-add -L`.
/// - A slow or silent client, and a backend call that takes long, hold up
///   nobody else.
///
/// Put the socket in a directory only its owner can write to. The mode of
/// the socket file protects the socket, not its name.
public final class SSHAgentServer: @unchecked Sendable {
    private let socketPath: String
    private let backend: SSHAgentBackend
    private let limits: SSHAgentLimits

    private let lock = NSLock()
    /// Non-nil while the server is running. Guarded by `lock`.
    private var reactor: SSHAgentReactor?

    /// Creates a server. Nothing is opened until `start()`.
    ///
    /// - Parameters:
    ///   - socketPath: Where to create the socket. Use an absolute path. A
    ///     socket address holds 103 bytes on macOS, so keep it short.
    ///   - backend: Supplies the keys and the signatures.
    public convenience init(socketPath: String, backend: SSHAgentBackend) {
        self.init(socketPath: socketPath, backend: backend, limits: SSHAgentLimits())
    }

    init(socketPath: String, backend: SSHAgentBackend, limits: SSHAgentLimits) {
        self.socketPath = socketPath
        self.backend = backend
        self.limits = limits
    }

    deinit {
        stop()
    }

    /// Creates the socket and starts serving clients on a thread of its own.
    ///
    /// A socket file left behind by a server that is gone is replaced. If a
    /// server still answers on the path, or the path is taken by something
    /// that is not a socket, nothing is touched and an error is thrown.
    ///
    /// - Throws: `SSHAgentServerError`.
    public func start() throws {
        lock.lock()
        defer { lock.unlock() }
        guard reactor == nil else {
            throw SSHAgentServerError.alreadyRunning
        }
        let listener = try SSHAgentListener.open(path: socketPath)
        do {
            reactor = try SSHAgentReactor.launch(listener: listener, backend: backend, limits: limits)
        } catch {
            listener.close()
            throw error
        }
    }

    /// Stops serving: closes the listening socket and every client
    /// connection, cancels backend calls that are still running, and removes
    /// the socket file. When this returns, all of that has happened.
    ///
    /// Does nothing if the server is not running. A stopped server can be
    /// started again.
    public func stop() {
        lock.lock()
        defer { lock.unlock() }
        guard let running = reactor else {
            return
        }
        reactor = nil
        running.stop()
    }
}

/// Reasons `SSHAgentServer.start()` fails.
public enum SSHAgentServerError: Error, Equatable, Sendable {
    /// `start()` was called on a server that is running.
    case alreadyRunning
    /// The socket path is empty, contains a NUL byte, or does not fit in a
    /// socket address. `maximumLength` is the limit in UTF-8 bytes.
    case invalidSocketPath(maximumLength: Int)
    /// Another server is listening on the socket path. Nothing was touched.
    case addressInUse
    /// Something that is not a socket exists at the socket path. It was
    /// left alone.
    case pathIsNotASocket
    /// A system call failed. `code` is the `errno` value.
    case system(operation: String, code: Int32)
}

extension SSHAgentServerError: LocalizedError, CustomStringConvertible {
    /// The same text as `description`.
    public var errorDescription: String? { description }

    /// One sentence saying what went wrong, for a log or an alert.
    public var description: String {
        switch self {
        case .alreadyRunning:
            return "The SSH agent server is already running."
        case .invalidSocketPath(let maximumLength):
            return "The SSH agent socket path is empty or longer than \(maximumLength) bytes."
        case .addressInUse:
            return "Another SSH agent is already listening on the socket path."
        case .pathIsNotASocket:
            return "The SSH agent socket path exists and is not a socket."
        case .system(let operation, let code):
            return "The SSH agent could not \(operation): \(String(cString: strerror(code)))."
        }
    }
}

// MARK: - Sockets

/// Small wrappers around the socket calls used here.
enum SSHAgentSocket {
    /// Longest socket path in UTF-8 bytes, leaving room for the final NUL.
    static var maximumPathLength: Int {
        MemoryLayout.size(ofValue: sockaddr_un().sun_path) - 1
    }

    static func address(path: String) throws -> sockaddr_un {
        let bytes = Array(path.utf8)
        guard !bytes.isEmpty, bytes.count <= maximumPathLength, !bytes.contains(0) else {
            throw SSHAgentServerError.invalidSocketPath(maximumLength: maximumPathLength)
        }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        return address
    }

    static func withAddress<Result>(
        _ address: sockaddr_un, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Result
    ) -> Result {
        var address = address
        return withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                body($0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
    }

    /// Makes a descriptor non-blocking and keeps it out of child processes.
    static func prepare(_ descriptor: Int32) -> Bool {
        let status = fcntl(descriptor, F_GETFL)
        guard status >= 0, fcntl(descriptor, F_SETFL, status | O_NONBLOCK) == 0 else {
            return false
        }
        let flags = fcntl(descriptor, F_GETFD)
        return flags >= 0 && fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC) == 0
    }

    /// Writing to a socket whose peer has gone raises SIGPIPE, which would
    /// end the process. Ask for an error instead.
    static func disableSIGPIPE(_ descriptor: Int32) -> Bool {
        var enabled: Int32 = 1
        return setsockopt(
            descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled,
            socklen_t(MemoryLayout<Int32>.size)) == 0
    }

    /// Room for the descriptors of one message. The system sends at most
    /// 254 with one `sendmsg`, and all of them have to fit: of the ones
    /// that do not, the kernel opens every one and tells nobody its number.
    static let controlCapacity = MemoryLayout<cmsghdr>.size + 512 * MemoryLayout<Int32>.size

    /// Reads as `read` does, and closes every descriptor that came with
    /// the bytes.
    ///
    /// Descriptors can be sent along with any bytes on a Unix socket, and
    /// the kernel opens them in the receiving process whether or not it
    /// asks for them: after a plain `read` they are open here and nobody
    /// knows their numbers. A client could use up every descriptor this
    /// process may have that way, 254 with each byte. An agent is never
    /// sent one, so they are taken here only to be closed.
    ///
    /// - Returns: what `read` returns, `errno` if that is negative, and
    ///   whether descriptors came along.
    static func receive(
        _ descriptor: Int32, into buffer: UnsafeMutableRawPointer?, count: Int, control: inout [UInt8]
    ) -> (count: Int, code: Int32, broughtDescriptors: Bool) {
        let capacity = control.count
        var controlLength = 0
        var flags: Int32 = 0
        var code: Int32 = 0
        let received: Int = control.withUnsafeMutableBytes { controlBytes in
            var vector = iovec(iov_base: buffer, iov_len: count)
            return withUnsafeMutablePointer(to: &vector) { vectorPointer in
                var message = msghdr()
                message.msg_iov = vectorPointer
                message.msg_iovlen = 1
                message.msg_control = controlBytes.baseAddress
                message.msg_controllen = socklen_t(capacity)
                let result = recvmsg(descriptor, &message, 0)
                code = errno
                controlLength = min(Int(message.msg_controllen), capacity)
                flags = message.msg_flags
                return result
            }
        }
        guard received >= 0 else {
            return (received, code, false)
        }
        var brought = flags & MSG_CTRUNC != 0
        let headerSize = MemoryLayout<cmsghdr>.size
        control.withUnsafeBytes { raw in
            var offset = 0
            while offset + headerSize <= controlLength {
                let header = raw.loadUnaligned(fromByteOffset: offset, as: cmsghdr.self)
                let length = Int(header.cmsg_len)
                guard length >= headerSize else { break }
                // A message that was cut short still says its full length.
                let end = min(offset + length, controlLength)
                if header.cmsg_level == SOL_SOCKET, header.cmsg_type == SCM_RIGHTS {
                    var position = offset + headerSize
                    while position + MemoryLayout<Int32>.size <= end {
                        Darwin.close(raw.loadUnaligned(fromByteOffset: position, as: Int32.self))
                        brought = true
                        position += MemoryLayout<Int32>.size
                    }
                }
                guard offset + length <= controlLength else { break }
                offset += (length + 3) & ~3
            }
        }
        return (received, 0, brought)
    }

    /// Who is at the other end. Nil if the kernel cannot tell or if the
    /// peer is another user: the mode of the socket file already keeps other
    /// users out, and this holds even if somebody changes that mode. Root
    /// is let in, as OpenSSH's agent does; root can read our memory anyway.
    static func peer(of descriptor: Int32) -> SSHAgentPeer? {
        var user: uid_t = 0
        var group: gid_t = 0
        guard getpeereid(descriptor, &user, &group) == 0, user == geteuid() || user == 0 else {
            return nil
        }
        var process: pid_t = 0
        var size = socklen_t(MemoryLayout<pid_t>.size)
        let known = getsockopt(descriptor, SOL_LOCAL, LOCAL_PEERPID, &process, &size) == 0
        // `LOCAL_PEERTOKEN`, which the Swift overlay does not name.
        var token = audit_token_t()
        var tokenSize = socklen_t(MemoryLayout<audit_token_t>.size)
        let hasToken = getsockopt(descriptor, SOL_LOCAL, 0x006, &token, &tokenSize) == 0
            && tokenSize == socklen_t(MemoryLayout<audit_token_t>.size)
        return SSHAgentPeer(
            processIdentifier: known && process > 0 ? process : nil, auditToken: hasToken ? token : nil)
    }

    static func isSocket(_ status: stat) -> Bool {
        status.st_mode & S_IFMT == S_IFSOCK
    }
}

/// The listening socket and the file it is bound to.
struct SSHAgentListener {
    let descriptor: Int32
    let path: String
    /// Identity of the socket file, to recognise it again when removing it.
    private let device: dev_t
    private let inode: ino_t

    /// Binds a listening socket at `path`, with mode `0600`.
    static func open(path: String) throws -> SSHAgentListener {
        let address = try SSHAgentSocket.address(path: path)
        try removeStaleSocket(at: path, address: address)

        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else {
            throw SSHAgentServerError.system(operation: "create a socket", code: errno)
        }
        var bound = false
        do {
            guard SSHAgentSocket.prepare(descriptor) else {
                throw SSHAgentServerError.system(operation: "configure the socket", code: errno)
            }
            guard SSHAgentSocket.withAddress(address, { bind(descriptor, $0, $1) }) == 0 else {
                let code = errno
                throw code == EADDRINUSE
                    ? SSHAgentServerError.addressInUse
                    : SSHAgentServerError.system(operation: "bind the socket", code: code)
            }
            bound = true

            // bind() created the file with whatever mode the umask allows.
            // That is harmless at this point: a socket that is not yet
            // listening refuses every connection. Restrict it first, listen
            // second. Changing the umask instead would be simpler, but the
            // umask belongs to the whole process, and another thread
            // creating a file at that moment would get the wrong mode.
            guard lchmod(path, 0o600) == 0 else {
                throw SSHAgentServerError.system(operation: "restrict the socket", code: errno)
            }
            var status = stat()
            guard lstat(path, &status) == 0 else {
                throw SSHAgentServerError.system(operation: "inspect the socket", code: errno)
            }
            guard
                SSHAgentSocket.isSocket(status), status.st_mode & 0o777 == 0o600,
                status.st_uid == geteuid()
            else {
                throw SSHAgentServerError.system(operation: "restrict the socket", code: EPERM)
            }
            guard listen(descriptor, SOMAXCONN) == 0 else {
                throw SSHAgentServerError.system(operation: "listen on the socket", code: errno)
            }
            return SSHAgentListener(
                descriptor: descriptor, path: path, device: status.st_dev, inode: status.st_ino)
        } catch {
            if bound {
                unlink(path)
            }
            Darwin.close(descriptor)
            throw error
        }
    }

    /// Removes the socket file and closes the socket.
    func close() {
        // Only remove the file if it is still ours. If somebody replaced
        // it, it is theirs to clean up.
        var status = stat()
        if lstat(path, &status) == 0, SSHAgentSocket.isSocket(status),
            status.st_dev == device, status.st_ino == inode
        {
            unlink(path)
        }
        Darwin.close(descriptor)
    }

    /// Makes room at `path`: removes a socket file nobody listens on, and
    /// throws if a server answers there or the path holds something else.
    private static func removeStaleSocket(at path: String, address: sockaddr_un) throws {
        var status = stat()
        guard lstat(path, &status) == 0 else {
            let code = errno
            if code == ENOENT {
                return
            }
            throw SSHAgentServerError.system(operation: "inspect the socket path", code: code)
        }
        guard SSHAgentSocket.isSocket(status) else {
            throw SSHAgentServerError.pathIsNotASocket
        }

        let probe = socket(AF_UNIX, SOCK_STREAM, 0)
        guard probe >= 0 else {
            throw SSHAgentServerError.system(operation: "create a socket", code: errno)
        }
        defer { Darwin.close(probe) }
        // Non-blocking, so that probing can never hold up start().
        guard SSHAgentSocket.prepare(probe) else {
            throw SSHAgentServerError.system(operation: "configure the socket", code: errno)
        }
        let connected = SSHAgentSocket.withAddress(address) { connect(probe, $0, $1) } == 0
        let code = errno
        if connected || code == EINPROGRESS {
            throw SSHAgentServerError.addressInUse
        }
        switch code {
        case ECONNREFUSED:
            // The file is there and nobody is listening: a leftover. Make
            // sure it is still the file that was probed before removing
            // it. If it changed, another server is starting on this path
            // right now, and its socket is not ours to remove.
            var current = stat()
            guard lstat(path, &current) == 0 else {
                if errno == ENOENT {
                    return
                }
                throw SSHAgentServerError.system(operation: "inspect the socket path", code: errno)
            }
            guard current.st_dev == status.st_dev, current.st_ino == status.st_ino else {
                throw SSHAgentServerError.addressInUse
            }
            if unlink(path) != 0, errno != ENOENT {
                throw SSHAgentServerError.system(operation: "remove the stale socket", code: errno)
            }
        case ENOENT:
            break
        default:
            throw SSHAgentServerError.system(operation: "probe the existing socket", code: code)
        }
    }
}

// MARK: - Event loop

/// The reply to one request, on its way from a backend task to the loop.
private struct SSHAgentCompletion: Sendable {
    let connection: UInt64
    let reply: [UInt8]
}

/// How backend tasks and `stop()` reach the event loop: a locked list and
/// a pipe that makes `poll` return.
private final class SSHAgentMailbox: @unchecked Sendable {
    private let lock = NSLock()
    private var completions: [SSHAgentCompletion] = []
    private var stopRequested = false
    /// Write end of the wake-up pipe, or -1 once closed. Written to only
    /// under `lock`, so a late task can never write to a descriptor number
    /// that has been closed and handed to somebody else.
    private var wakeDescriptor: Int32

    init(wakeDescriptor: Int32) {
        self.wakeDescriptor = wakeDescriptor
    }

    func post(_ completion: SSHAgentCompletion) {
        lock.withLock {
            guard wakeDescriptor >= 0 else {
                return
            }
            completions.append(completion)
            wake()
        }
    }

    func requestStop() {
        lock.withLock {
            stopRequested = true
            wake()
        }
    }

    func take() -> (completions: [SSHAgentCompletion], stopRequested: Bool) {
        lock.withLock {
            let taken = completions
            completions.removeAll()
            return (taken, stopRequested)
        }
    }

    func close() {
        lock.withLock {
            if wakeDescriptor >= 0 {
                Darwin.close(wakeDescriptor)
                wakeDescriptor = -1
            }
            completions.removeAll()
        }
    }

    /// Call with `lock` held.
    private func wake() {
        guard wakeDescriptor >= 0 else {
            return
        }
        // The pipe is non-blocking. If it is full, plenty of wake-ups are
        // pending already and this one is not needed.
        var byte: UInt8 = 1
        _ = Darwin.write(wakeDescriptor, &byte, 1)
    }
}

/// One client connection. Touched by the event loop thread only.
private final class SSHAgentConnection {
    let id: UInt64
    let descriptor: Int32
    let peer: SSHAgentPeer
    var input = SSHAgentFrameBuffer()
    var output: [UInt8] = []
    var outputOffset = 0
    /// The backend call answering the current request, if one is running.
    var request: Task<Void, Never>?

    init(id: UInt64, descriptor: Int32, peer: SSHAgentPeer) {
        self.id = id
        self.descriptor = descriptor
        self.peer = peer
    }

    var hasPendingOutput: Bool { outputOffset < output.count }

    func send(_ reply: [UInt8]) {
        if hasPendingOutput {
            output.append(contentsOf: reply)
        } else {
            output = reply
            outputOffset = 0
        }
    }
}

/// The event loop: one thread that owns the listening socket and every
/// connection, and waits in `poll`.
///
/// All sockets are non-blocking, so no client can stall the loop. Requests
/// are handed to the backend in tasks; their replies come back through the
/// mailbox. A connection has at most one request in the works and one reply
/// on its way out, and nothing more is read from it than one message of
/// the largest size, so the memory a client can make us hold is bounded.
private final class SSHAgentReactor: @unchecked Sendable {
    private let listener: SSHAgentListener
    private let backend: SSHAgentBackend
    private let limits: SSHAgentLimits
    private let mailbox: SSHAgentMailbox
    private let wakeDescriptor: Int32
    private let finished = DispatchSemaphore(value: 0)

    // Everything below belongs to the loop thread.
    private var connections: [UInt64: SSHAgentConnection] = [:]
    private var nextConnectionID: UInt64 = 1
    /// Connections that still hold complete requests after using up their
    /// turn. They are served again before the loop waits.
    private var unfinished: [UInt64] = []
    /// Set after `accept` failed for lack of resources: the time, in
    /// nanoseconds of uptime, before which we do not try again.
    private var acceptResumeTime: UInt64?
    private var readBuffer = [UInt8](repeating: 0, count: 64 * 1024)
    private var controlBuffer = [UInt8](repeating: 0, count: SSHAgentSocket.controlCapacity)

    private init(
        listener: SSHAgentListener, backend: SSHAgentBackend, limits: SSHAgentLimits,
        mailbox: SSHAgentMailbox, wakeDescriptor: Int32
    ) {
        self.listener = listener
        self.backend = backend
        self.limits = limits
        self.mailbox = mailbox
        self.wakeDescriptor = wakeDescriptor
    }

    /// Starts the loop on a new thread. On failure the listener is left to
    /// the caller.
    static func launch(
        listener: SSHAgentListener, backend: SSHAgentBackend, limits: SSHAgentLimits
    ) throws -> SSHAgentReactor {
        var ends: [Int32] = [-1, -1]
        guard pipe(&ends) == 0 else {
            throw SSHAgentServerError.system(operation: "create a pipe", code: errno)
        }
        guard SSHAgentSocket.prepare(ends[0]), SSHAgentSocket.prepare(ends[1]) else {
            let code = errno
            Darwin.close(ends[0])
            Darwin.close(ends[1])
            throw SSHAgentServerError.system(operation: "configure a pipe", code: code)
        }
        _ = fcntl(ends[1], F_SETNOSIGPIPE, 1)

        let reactor = SSHAgentReactor(
            listener: listener, backend: backend, limits: limits,
            mailbox: SSHAgentMailbox(wakeDescriptor: ends[1]), wakeDescriptor: ends[0])
        let thread = Thread { reactor.run() }
        thread.name = "credvalet.ssh-agent"
        thread.qualityOfService = .userInitiated
        thread.start()
        return reactor
    }

    /// Asks the loop to end and waits until it has closed everything.
    func stop() {
        mailbox.requestStop()
        finished.wait()
    }

    // MARK: Loop

    private func run() {
        var descriptors: [pollfd] = []
        var polled: [UInt64] = []
        let readable = Int16(POLLIN)

        while true {
            let (completions, stopRequested) = mailbox.take()
            if stopRequested {
                break
            }
            for completion in completions {
                finish(completion)
            }
            let waiting = unfinished
            unfinished.removeAll()
            for id in waiting {
                if let connection = connections[id] {
                    serveRequests(of: connection)
                }
            }

            descriptors.removeAll(keepingCapacity: true)
            polled.removeAll(keepingCapacity: true)
            descriptors.append(pollfd(fd: wakeDescriptor, events: readable, revents: 0))

            // Do not sleep while a connection is waiting for its next turn.
            var timeout: Int32 = unfinished.isEmpty ? -1 : 0
            if let resumeTime = acceptResumeTime {
                let now = DispatchTime.now().uptimeNanoseconds
                if now >= resumeTime {
                    acceptResumeTime = nil
                } else if timeout != 0 {
                    timeout = Int32(clamping: (resumeTime - now) / 1_000_000 + 1)
                }
            }
            let accepting = acceptResumeTime == nil
            if accepting {
                descriptors.append(pollfd(fd: listener.descriptor, events: readable, revents: 0))
            }
            let firstConnection = descriptors.count
            for connection in connections.values {
                var events: Int16 = 0
                if connection.input.count < limits.inputBufferLimit {
                    events |= readable
                }
                if connection.hasPendingOutput {
                    events |= Int16(POLLOUT)
                }
                if events != 0 {
                    descriptors.append(
                        pollfd(fd: connection.descriptor, events: events, revents: 0))
                    polled.append(connection.id)
                }
            }

            let ready = poll(&descriptors, nfds_t(descriptors.count), timeout)
            if ready < 0 {
                if errno != EINTR {
                    // Not expected. Do not spin if it keeps happening.
                    usleep(10_000)
                }
                continue
            }
            if ready == 0 {
                continue
            }
            if descriptors[0].revents != 0 {
                drainWakePipe()
            }
            if accepting, descriptors[1].revents != 0 {
                acceptClients()
            }
            for index in firstConnection..<descriptors.count where descriptors[index].revents != 0 {
                // Looked up by ID, not by descriptor: a connection closed
                // earlier in this round may have had its descriptor number
                // reused by one accepted in the same round.
                if let connection = connections[polled[index - firstConnection]] {
                    service(connection, events: descriptors[index].revents)
                }
            }
        }

        for connection in Array(connections.values) {
            drop(connection)
        }
        listener.close()
        mailbox.close()
        Darwin.close(wakeDescriptor)
        finished.signal()
    }

    private func drainWakePipe() {
        var scratch = [UInt8](repeating: 0, count: 256)
        while Darwin.read(wakeDescriptor, &scratch, scratch.count) > 0 {}
    }

    // MARK: Connections

    private func acceptClients() {
        for _ in 0..<limits.acceptsPerTurn {
            let descriptor = accept(listener.descriptor, nil, nil)
            if descriptor < 0 {
                switch errno {
                case EINTR, ECONNABORTED:
                    continue
                case EAGAIN, EWOULDBLOCK:
                    return
                default:
                    // Most likely out of descriptors. The pending connection
                    // keeps the socket readable, so waiting in poll would
                    // spin. Look away for a moment instead.
                    acceptResumeTime = DispatchTime.now().uptimeNanoseconds + 100_000_000
                    return
                }
            }
            guard
                connections.count < limits.maximumClients,
                SSHAgentSocket.prepare(descriptor),
                SSHAgentSocket.disableSIGPIPE(descriptor),
                let peer = SSHAgentSocket.peer(of: descriptor)
            else {
                Darwin.close(descriptor)
                continue
            }
            let connection = SSHAgentConnection(
                id: nextConnectionID, descriptor: descriptor, peer: peer)
            nextConnectionID += 1
            connections[connection.id] = connection
        }
    }

    private func drop(_ connection: SSHAgentConnection) {
        guard connections.removeValue(forKey: connection.id) != nil else {
            return
        }
        // Nobody is left to read the answer. Let the backend know, so that
        // it can withdraw an approval prompt.
        connection.request?.cancel()
        connection.request = nil
        Darwin.close(connection.descriptor)
    }

    private func service(_ connection: SSHAgentConnection, events: Int16) {
        if events & Int16(POLLERR | POLLNVAL) != 0 {
            drop(connection)
            return
        }
        if events & Int16(POLLIN) != 0 {
            guard receive(from: connection) else {
                drop(connection)
                return
            }
        } else if events & Int16(POLLHUP) != 0, events & Int16(POLLOUT) == 0 {
            drop(connection)
            return
        }
        serveRequests(of: connection)
    }

    /// Reads what is there, up to the room left in the buffer. Returns
    /// false when the connection is over: the peer closed its end, or the
    /// read failed. A request still running for it is abandoned then, like
    /// OpenSSH's agent does.
    private func receive(from connection: SSHAgentConnection) -> Bool {
        let room = limits.inputBufferLimit - connection.input.count
        guard room > 0 else {
            return true
        }
        let descriptor = connection.descriptor
        return readBuffer.withUnsafeMutableBytes { buffer -> Bool in
            let (count, code, broughtDescriptors) = SSHAgentSocket.receive(
                descriptor, into: buffer.baseAddress, count: min(buffer.count, room), control: &controlBuffer)
            // Nobody who speaks the agent protocol sends descriptors. They
            // are closed by now, and whoever sent them is not served.
            if broughtDescriptors {
                return false
            }
            if count > 0 {
                connection.input.append(UnsafeRawBufferPointer(rebasing: buffer[0..<count]))
                return true
            }
            if count == 0 {
                return false
            }
            return code == EAGAIN || code == EWOULDBLOCK || code == EINTR
        }
    }

    private enum FlushResult {
        case done
        case blocked
        case failed
    }

    private func flush(_ connection: SSHAgentConnection) -> FlushResult {
        while connection.hasPendingOutput {
            let offset = connection.outputOffset
            let descriptor = connection.descriptor
            let (written, code) = connection.output.withUnsafeBytes { buffer -> (Int, Int32) in
                let pending = UnsafeRawBufferPointer(rebasing: buffer[offset...])
                let count = Darwin.write(descriptor, pending.baseAddress, pending.count)
                return (count, errno)
            }
            if written > 0 {
                connection.outputOffset += written
            } else if written < 0, code == EINTR {
                continue
            } else if written < 0, code == EAGAIN || code == EWOULDBLOCK {
                return .blocked
            } else {
                return .failed
            }
        }
        connection.output.removeAll()
        connection.outputOffset = 0
        return .done
    }

    // MARK: Requests

    /// Moves a connection forward as far as it goes without waiting: sends
    /// what is pending, then takes requests off its buffer.
    ///
    /// The next request is only looked at once the reply to the previous
    /// one has been written out in full. A client that sends requests and
    /// never reads the replies fills its own socket and nothing of ours.
    private func serveRequests(of connection: SSHAgentConnection) {
        var turn = limits.requestsPerTurn
        while connections[connection.id] != nil {
            if connection.hasPendingOutput {
                switch flush(connection) {
                case .done:
                    break
                case .blocked:
                    return
                case .failed:
                    drop(connection)
                    return
                }
            }
            if connection.request != nil {
                return
            }
            if turn == 0 {
                if connection.input.count > 0 {
                    unfinished.append(connection.id)
                }
                return
            }
            switch connection.input.next(maximumLength: limits.maximumMessageLength) {
            case .incomplete:
                return
            case .invalid:
                drop(connection)
                return
            case .message(let body):
                turn -= 1
                handle(body, from: connection)
            }
        }
    }

    private func handle(_ body: Data, from connection: SSHAgentConnection) {
        guard let request = try? SSHAgentRequest(body: body) else {
            connection.send(SSHAgentReply.failure)
            return
        }
        let backend = backend
        let peer = connection.peer
        let maximumLength = limits.maximumMessageLength
        switch request {
        case .requestIdentities:
            begin(for: connection) {
                let identities = await backend.identities(for: peer)
                return SSHAgentReply.identities(identities, maximumLength: maximumLength)
            }
        case .sign(let publicKeyBlob, let data, let flags):
            begin(for: connection) {
                do {
                    let signature = try await backend.sign(
                        data: data, publicKeyBlob: publicKeyBlob, flags: flags, peer: peer)
                    return SSHAgentReply.signature(signature, maximumLength: maximumLength)
                } catch {
                    // The reason stays with the backend. The protocol has
                    // one answer for "no".
                    return SSHAgentReply.failure
                }
            }
        case .unsupported:
            connection.send(SSHAgentReply.failure)
        }
    }

    /// Runs `work` in a task and delivers its reply to the connection.
    private func begin(
        for connection: SSHAgentConnection, _ work: @escaping @Sendable () async -> [UInt8]
    ) {
        let id = connection.id
        let mailbox = mailbox
        connection.request = Task {
            let reply = await work()
            mailbox.post(SSHAgentCompletion(connection: id, reply: reply))
        }
    }

    private func finish(_ completion: SSHAgentCompletion) {
        // No connection: it was dropped while the backend was working.
        guard let connection = connections[completion.connection] else {
            return
        }
        connection.request = nil
        connection.send(completion.reply)
        serveRequests(of: connection)
    }
}
