import Foundation

/// Framing for the daemon's socket: a 4-byte big-endian length, then that
/// many bytes of JSON. File descriptors can ride along with a frame.
public enum Wire {
    /// The largest frame either side accepts. An HTTP body travels inside a
    /// frame, Base64-encoded, so this bounds request and response sizes.
    public static let maximumFrameSize = 64 * 1024 * 1024
    /// The most descriptors accepted with one frame.
    public static let maximumDescriptors = 8

    /// Sends one frame. `descriptors` are duplicated into the receiving
    /// process; the caller keeps its own copies.
    public static func send(_ payload: Data, on socket: Int32, descriptors: [Int32] = []) throws {
        guard payload.count <= maximumFrameSize else {
            throw CredValetError.invalid("message too large (\(payload.count) bytes)")
        }
        guard descriptors.count <= maximumDescriptors else {
            throw CredValetError.invalid("too many descriptors")
        }
        var header = [UInt8](repeating: 0, count: 4)
        let length = UInt32(payload.count)
        header[0] = UInt8(truncatingIfNeeded: length >> 24)
        header[1] = UInt8(truncatingIfNeeded: length >> 16)
        header[2] = UInt8(truncatingIfNeeded: length >> 8)
        header[3] = UInt8(truncatingIfNeeded: length)

        if descriptors.isEmpty {
            try writeAll(Data(header) + payload, to: socket)
            return
        }
        // Descriptors travel as ancillary data on the header bytes.
        try sendWithDescriptors(header, descriptors: descriptors, on: socket)
        try writeAll(payload, to: socket)
    }

    /// Receives one frame. Returns nil if the peer closed the connection
    /// between frames.
    public static func receive(on socket: Int32) throws -> (payload: Data, descriptors: [Int32])? {
        var header = [UInt8]()
        var descriptors: [Int32] = []
        do {
            while header.count < 4 {
                guard let (bytes, received) = try receiveWithDescriptors(on: socket, count: 4 - header.count) else {
                    if header.isEmpty { return nil }
                    throw CredValetError.failed("connection closed in the middle of a message")
                }
                header += bytes
                descriptors += received
                guard descriptors.count <= maximumDescriptors else {
                    throw CredValetError.invalid("too many descriptors")
                }
            }
            let length = Int(header[0]) << 24 | Int(header[1]) << 16 | Int(header[2]) << 8 | Int(header[3])
            guard length <= maximumFrameSize else {
                throw CredValetError.invalid("message too large (\(length) bytes)")
            }
            let payload = try readExactly(length, from: socket)
            return (payload, descriptors)
        } catch {
            for descriptor in descriptors { close(descriptor) }
            throw error
        }
    }

    /// Writes all of `data`, retrying on short writes and interrupts.
    public static func writeAll(_ data: Data, to descriptor: Int32) throws {
        try data.withUnsafeBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            var offset = 0
            while offset < buffer.count {
                let written = write(descriptor, base + offset, buffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    throw CredValetError.failed("write failed: \(String(cString: strerror(errno)))")
                }
                offset += written
            }
        }
    }

    /// Reads `count` bytes of a frame's payload.
    ///
    /// Not with `read`. Descriptors can be sent along with any bytes on a
    /// Unix socket, and the kernel opens them in the receiving process
    /// whether or not it asks for them: after a plain `read` they are
    /// open here and nobody knows their numbers. A client could use up
    /// every descriptor the daemon may have that way. So every read takes
    /// what came with it, and what came where nothing belongs is closed
    /// and ends the frame.
    static func readExactly(_ count: Int, from descriptor: Int32) throws -> Data {
        var data = Data(count: count)
        var offset = 0
        try data.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            while offset < count {
                let (received, descriptors) = try receive(into: base + offset, count: count - offset, on: descriptor)
                guard descriptors.isEmpty else {
                    for unwanted in descriptors { close(unwanted) }
                    throw CredValetError.invalid("descriptors arrived in the middle of a message")
                }
                if received == 0 {
                    throw CredValetError.failed("connection closed in the middle of a message")
                }
                offset += received
            }
        }
        return data
    }

    // MARK: Descriptor passing

    // On Darwin a control message is a 12-byte `cmsghdr` followed by its
    // data, both aligned to 4 bytes, so a message carrying n descriptors is
    // exactly 12 + 4n bytes. The C macros that compute this are not
    // available in Swift.
    private static let controlHeaderSize = MemoryLayout<cmsghdr>.size
    private static let descriptorSize = MemoryLayout<Int32>.size

    private static func sendWithDescriptors(_ bytes: [UInt8], descriptors: [Int32], on socket: Int32) throws {
        let controlLength = controlHeaderSize + descriptors.count * descriptorSize
        var control = [UInt8](repeating: 0, count: controlLength)
        control.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            let header = base.assumingMemoryBound(to: cmsghdr.self)
            header.pointee.cmsg_len = socklen_t(controlLength)
            header.pointee.cmsg_level = SOL_SOCKET
            header.pointee.cmsg_type = SCM_RIGHTS
            for (index, descriptor) in descriptors.enumerated() {
                base.storeBytes(of: descriptor, toByteOffset: controlHeaderSize + index * descriptorSize, as: Int32.self)
            }
        }
        var bytes = bytes
        let sent: Int = bytes.withUnsafeMutableBytes { data in
            control.withUnsafeMutableBytes { controlBytes in
                var vector = iovec(iov_base: data.baseAddress, iov_len: data.count)
                return withUnsafeMutablePointer(to: &vector) { vectorPointer in
                    var message = msghdr()
                    message.msg_iov = vectorPointer
                    message.msg_iovlen = 1
                    message.msg_control = controlBytes.baseAddress
                    message.msg_controllen = socklen_t(controlLength)
                    while true {
                        let result = sendmsg(socket, &message, 0)
                        if result < 0, errno == EINTR { continue }
                        return result
                    }
                }
            }
        }
        guard sent == bytes.count else {
            throw CredValetError.failed("could not send descriptors: \(String(cString: strerror(errno)))")
        }
    }

    /// Room for the descriptors of one message. The system sends at most
    /// 254 with one `sendmsg`, and all of them have to fit here: of the
    /// ones that do not fit, the kernel opens every one and tells nobody
    /// its number.
    private static let controlCapacity = controlHeaderSize + 512 * descriptorSize

    /// Reads up to `count` bytes and any descriptors that arrive with them.
    /// Returns nil at end of stream.
    private static func receiveWithDescriptors(on socket: Int32, count: Int) throws -> ([UInt8], [Int32])? {
        var bytes = [UInt8](repeating: 0, count: count)
        let (received, descriptors) = try bytes.withUnsafeMutableBytes {
            try receive(into: $0.baseAddress, count: $0.count, on: socket)
        }
        if received == 0 {
            for descriptor in descriptors { close(descriptor) }
            return nil
        }
        return (Array(bytes.prefix(received)), descriptors)
    }

    /// One `recvmsg`: up to `count` bytes into `buffer`, and every
    /// descriptor that came with them, for the caller to keep or close.
    private static func receive(
        into buffer: UnsafeMutableRawPointer?, count: Int, on socket: Int32
    ) throws -> (count: Int, descriptors: [Int32]) {
        var control = [UInt8](repeating: 0, count: controlCapacity)
        var controlLength = 0
        var flags: Int32 = 0

        let received: Int = control.withUnsafeMutableBytes { controlBytes in
            var vector = iovec(iov_base: buffer, iov_len: count)
            return withUnsafeMutablePointer(to: &vector) { vectorPointer in
                var message = msghdr()
                message.msg_iov = vectorPointer
                message.msg_iovlen = 1
                message.msg_control = controlBytes.baseAddress
                message.msg_controllen = socklen_t(controlCapacity)
                while true {
                    let result = recvmsg(socket, &message, 0)
                    if result < 0, errno == EINTR { continue }
                    controlLength = min(Int(message.msg_controllen), controlCapacity)
                    flags = message.msg_flags
                    return result
                }
            }
        }
        if received < 0 {
            throw CredValetError.failed("read failed: \(String(cString: strerror(errno)))")
        }

        var descriptors: [Int32] = []
        var offset = 0
        control.withUnsafeBytes { raw in
            while offset + controlHeaderSize <= controlLength {
                let header = raw.loadUnaligned(fromByteOffset: offset, as: cmsghdr.self)
                let length = Int(header.cmsg_len)
                guard length >= controlHeaderSize else { break }
                // A message that was cut short still says its full
                // length. What did arrive of it is read all the same: those
                // descriptors are open, and have to be closed by someone.
                let end = min(offset + length, controlLength)
                if header.cmsg_level == SOL_SOCKET, header.cmsg_type == SCM_RIGHTS {
                    var position = offset + controlHeaderSize
                    while position + descriptorSize <= end {
                        descriptors.append(raw.loadUnaligned(fromByteOffset: position, as: Int32.self))
                        position += descriptorSize
                    }
                }
                guard offset + length <= controlLength else { break }
                offset += (length + 3) & ~3
            }
        }
        for descriptor in descriptors {
            _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
        }
        if flags & MSG_CTRUNC != 0 {
            // More descriptors than there is room for. Refuse them all.
            for descriptor in descriptors { close(descriptor) }
            throw CredValetError.invalid("too many descriptors")
        }
        return (received, descriptors)
    }
}

/// Helpers for Unix domain sockets.
public enum UnixSocket {
    /// Fills in a `sockaddr_un` for `path` and calls `body` with it.
    public static func withAddress<T>(_ path: String, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) throws -> T {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard bytes.count < capacity else {
            throw CredValetError.invalid("socket path is too long: \(path)")
        }
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            for (index, byte) in bytes.enumerated() { buffer[index] = byte }
            buffer[bytes.count] = 0
        }
        let length = socklen_t(MemoryLayout<sockaddr_un>.size)
        return withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, length) }
        }
    }

    /// Connects to the socket at `path`.
    public static func connect(to path: String) throws -> Int32 {
        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else {
            throw CredValetError.unavailable("cannot create a socket: \(String(cString: strerror(errno)))")
        }
        configure(descriptor)
        let result = try withAddress(path) { address, length in
            Darwin.connect(descriptor, address, length)
        }
        guard result == 0 else {
            let reason = String(cString: strerror(errno))
            close(descriptor)
            throw CredValetError.unavailable(reason)
        }
        return descriptor
    }

    /// Settings every credvalet socket gets: closed on exec, and a write to a
    /// closed peer is an error instead of a fatal signal.
    public static func configure(_ descriptor: Int32) {
        _ = fcntl(descriptor, F_SETFD, FD_CLOEXEC)
        var on: Int32 = 1
        _ = setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
    }
}
