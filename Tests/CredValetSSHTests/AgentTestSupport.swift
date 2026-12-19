import Foundation
import XCTest

@testable import CredValetSSH

// MARK: - A backend for tests

/// Lets a test hold a backend call until it says so.
final class Gate: @unchecked Sendable {
    private let lock = NSLock()
    private var isOpen = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        await withCheckedContinuation { continuation in
            let resumeNow = lock.withLock { () -> Bool in
                if isOpen {
                    return true
                }
                waiters.append(continuation)
                return false
            }
            if resumeNow {
                continuation.resume()
            }
        }
    }

    func open() {
        let waiting = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
            isOpen = true
            let waiting = waiters
            waiters = []
            return waiting
        }
        for continuation in waiting {
            continuation.resume()
        }
    }
}

/// An agent backend that keeps keys in memory and records what it is asked.
final class TestBackend: SSHAgentBackend, @unchecked Sendable {
    struct Refused: Error {}

    struct SignRequest {
        let publicKeyBlob: Data
        let data: Data
        let flags: UInt32
        let peer: SSHAgentPeer
    }

    private let lock = NSLock()
    private var keys: [SSHPrivateKey]
    private var extraIdentities: [SSHAgentIdentity] = []
    private var refusing = false
    private var signatureOverride: Data?
    private var signGate: Gate?
    private var identityPeerLog: [SSHAgentPeer] = []
    private var signLog: [SignRequest] = []
    private var cancellations = 0
    private var started = 0

    /// Fulfilled every time a sign call has started, before it waits.
    var onSignStarted: (@Sendable () -> Void)?
    /// Fulfilled when a sign call notices that it was cancelled.
    var onSignCancelled: (@Sendable () -> Void)?

    init(keys: [SSHPrivateKey] = []) {
        self.keys = keys
    }

    /// Makes `sign` throw.
    func setRefusing(_ value: Bool) { lock.withLock { refusing = value } }
    /// Makes `sign` wait at `gate` before it answers.
    func setSignGate(_ gate: Gate?) { lock.withLock { signGate = gate } }
    /// Makes `sign` return these bytes instead of a signature.
    func setSignatureOverride(_ value: Data?) { lock.withLock { signatureOverride = value } }
    /// Identities listed in addition to those of the keys.
    func setExtraIdentities(_ value: [SSHAgentIdentity]) { lock.withLock { extraIdentities = value } }

    var identityPeers: [SSHAgentPeer] { lock.withLock { identityPeerLog } }
    var signRequests: [SignRequest] { lock.withLock { signLog } }
    var cancellationCount: Int { lock.withLock { cancellations } }
    var signStartedCount: Int { lock.withLock { started } }

    func identities(for peer: SSHAgentPeer) async -> [SSHAgentIdentity] {
        lock.withLock {
            identityPeerLog.append(peer)
            return keys.map { SSHAgentIdentity(publicKeyBlob: $0.publicKeyBlob, comment: $0.comment) }
                + extraIdentities
        }
    }

    func sign(data: Data, publicKeyBlob: Data, flags: UInt32, peer: SSHAgentPeer) async throws -> Data {
        let (gate, refuse, override, key) = lock.withLock {
            signLog.append(
                SignRequest(publicKeyBlob: publicKeyBlob, data: data, flags: flags, peer: peer))
            started += 1
            return (
                signGate, refusing, signatureOverride,
                keys.first { $0.publicKeyBlob == publicKeyBlob }
            )
        }
        onSignStarted?()
        if let gate {
            await withTaskCancellationHandler {
                await gate.wait()
            } onCancel: {
                self.lock.withLock { self.cancellations += 1 }
                self.onSignCancelled?()
            }
        }
        if refuse {
            throw Refused()
        }
        if let override {
            return override
        }
        guard let key else {
            throw Refused()
        }
        return try key.signature(for: data, flags: flags)
    }
}

// MARK: - A client for tests

/// A blocking ssh-agent client on a bare socket, for sending exactly the
/// bytes a test wants to send. Every wait has a timeout, so a server that
/// does not answer fails the test instead of hanging it.
final class AgentClient {
    enum Failure: Error, Equatable {
        case timedOut
        case closedByPeer
        case system(Int32)
    }

    private var descriptor: Int32

    init(path: String, timeout: TimeInterval = 30) throws {
        descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else {
            throw Failure.system(errno)
        }
        // Without this, writing to a connection the server has dropped
        // would kill the test process with SIGPIPE.
        var enabled: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        var interval = timeval(tv_sec: Int(timeout), tv_usec: 0)
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &interval, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &interval, socklen_t(MemoryLayout<timeval>.size))

        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        precondition(bytes.count < MemoryLayout.size(ofValue: address.sun_path))
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        let result = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard result == 0 else {
            let code = errno
            Darwin.close(descriptor)
            descriptor = -1
            throw Failure.system(code)
        }
    }

    deinit {
        close()
    }

    /// Sends `bytes` with `count` copies of a descriptor attached, which
    /// no client of an agent has a reason to do. Returns what `sendmsg`
    /// returns.
    func send(_ bytes: [UInt8], withDescriptors count: Int) -> Int {
        let null = open("/dev/null", O_RDONLY)
        defer { Darwin.close(null) }
        let controlLength = MemoryLayout<cmsghdr>.size + count * MemoryLayout<Int32>.size
        var control = [UInt8](repeating: 0, count: controlLength)
        control.withUnsafeMutableBytes { raw in
            let header = raw.baseAddress!.assumingMemoryBound(to: cmsghdr.self)
            header.pointee.cmsg_len = socklen_t(controlLength)
            header.pointee.cmsg_level = SOL_SOCKET
            header.pointee.cmsg_type = SCM_RIGHTS
            for index in 0..<count {
                raw.storeBytes(of: null, toByteOffset: MemoryLayout<cmsghdr>.size + index * 4, as: Int32.self)
            }
        }
        var bytes = bytes
        let socket = descriptor
        return bytes.withUnsafeMutableBytes { data in
            control.withUnsafeMutableBytes { controlBytes in
                var vector = iovec(iov_base: data.baseAddress, iov_len: data.count)
                return withUnsafeMutablePointer(to: &vector) { pointer in
                    var message = msghdr()
                    message.msg_iov = pointer
                    message.msg_iovlen = 1
                    message.msg_control = controlBytes.baseAddress
                    message.msg_controllen = socklen_t(controlLength)
                    return sendmsg(socket, &message, 0)
                }
            }
        }
    }

    func close() {
        if descriptor >= 0 {
            Darwin.close(descriptor)
            descriptor = -1
        }
    }

    /// Roughly how many bytes the kernel holds for this connection, both
    /// directions together.
    var bufferSize: Int {
        var total = 0
        for option in [SO_SNDBUF, SO_RCVBUF] {
            var size: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            if getsockopt(descriptor, SOL_SOCKET, option, &size, &length) == 0 {
                total += Int(size)
            }
        }
        return total
    }

    /// Changes how long a read waits.
    func setReceiveTimeout(_ timeout: TimeInterval) {
        let seconds = Int(timeout)
        var interval = timeval(
            tv_sec: seconds, tv_usec: Int32((timeout - Double(seconds)) * 1_000_000))
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &interval, socklen_t(MemoryLayout<timeval>.size))
    }

    /// Sends bytes as they are.
    func send(_ bytes: [UInt8]) throws {
        var offset = 0
        while offset < bytes.count {
            let written = bytes.withUnsafeBytes { buffer in
                Darwin.write(descriptor, buffer.baseAddress! + offset, bytes.count - offset)
            }
            if written > 0 {
                offset += written
            } else if errno == EINTR {
                continue
            } else if errno == EAGAIN {
                throw Failure.timedOut
            } else if errno == EPIPE || errno == ECONNRESET || errno == ENOTCONN {
                // All three say the server hung up. Which one a write
                // gets depends on how far the closing had come when it
                // was made: macOS answers "not connected" for a Unix
                // socket whose other end is already gone.
                throw Failure.closedByPeer
            } else {
                throw Failure.system(errno)
            }
        }
    }

    /// Sends one message: length, type, contents.
    func send(type: UInt8, contents: [UInt8] = []) throws {
        try send(AgentClient.frame(type: type, contents: contents))
    }

    static func frame(type: UInt8, contents: [UInt8] = []) -> [UInt8] {
        var writer = SSHWireWriter()
        writer.writeUInt32(UInt32(contents.count + 1))
        writer.writeByte(type)
        writer.writeBytes(contents)
        return writer.bytes
    }

    /// Reads exactly `count` bytes. Nil if the server closed the connection
    /// before the first of them.
    func receive(count: Int) throws -> [UInt8]? {
        var bytes = [UInt8](repeating: 0, count: count)
        var offset = 0
        while offset < count {
            let received = bytes.withUnsafeMutableBytes { buffer in
                Darwin.read(descriptor, buffer.baseAddress! + offset, count - offset)
            }
            if received > 0 {
                offset += received
            } else if received == 0 {
                if offset == 0 {
                    return nil
                }
                throw Failure.closedByPeer
            } else if errno == EINTR {
                continue
            } else if errno == EAGAIN {
                throw Failure.timedOut
            } else if errno == ECONNRESET {
                if offset == 0 {
                    return nil
                }
                throw Failure.closedByPeer
            } else {
                throw Failure.system(errno)
            }
        }
        return bytes
    }

    /// Reads one message. Nil if the server closed the connection instead.
    func receiveMessage() throws -> (type: UInt8, contents: Data)? {
        guard let header = try receive(count: 4) else {
            return nil
        }
        let length = header.reduce(0) { ($0 << 8) | Int($1) }
        guard length >= 1, length <= 1 << 20 else {
            throw Failure.system(EPROTO)
        }
        guard let body = try receive(count: length) else {
            throw Failure.closedByPeer
        }
        return (body[0], Data(body.dropFirst()))
    }

    /// Sends a message and reads the answer.
    func request(type: UInt8, contents: [UInt8] = []) throws -> (type: UInt8, contents: Data) {
        try send(type: type, contents: contents)
        guard let answer = try receiveMessage() else {
            throw Failure.closedByPeer
        }
        return answer
    }

    /// True if the server closes the connection within `timeout` without
    /// sending anything first.
    func isClosedByServer(within timeout: TimeInterval = 20) -> Bool {
        setReceiveTimeout(timeout)
        do {
            return try receive(count: 1) == nil
        } catch Failure.closedByPeer {
            return true
        } catch {
            return false
        }
    }
}

/// The messages of the agent protocol, built and taken apart by hand.
enum AgentMessages {
    static let failure: UInt8 = 5
    static let requestIdentities: UInt8 = 11
    static let identitiesAnswer: UInt8 = 12
    static let signRequest: UInt8 = 13
    static let signResponse: UInt8 = 14

    static func signRequestContents(publicKeyBlob: Data, data: Data, flags: UInt32) -> [UInt8] {
        var writer = SSHWireWriter()
        writer.writeString(publicKeyBlob)
        writer.writeString(data)
        writer.writeUInt32(flags)
        return writer.bytes
    }

    static func identities(in contents: Data) throws -> [(publicKeyBlob: Data, comment: String)] {
        var reader = SSHWireReader(contents)
        let count = try reader.readUInt32()
        var identities: [(Data, String)] = []
        for _ in 0..<count {
            let blob = try reader.readString()
            let comment = try reader.readText()
            identities.append((blob, comment))
        }
        try reader.expectEnd()
        return identities
    }

    /// The signature blob inside a sign response.
    static func signature(in contents: Data) throws -> Data {
        var reader = SSHWireReader(contents)
        let signature = try reader.readString()
        try reader.expectEnd()
        return signature
    }
}
