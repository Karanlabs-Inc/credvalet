import Foundation

/// A connection to the daemon.
///
/// One request at a time: `call` sends an operation and waits for its
/// reply. While a `run` is in progress, `control` may be called from another
/// thread to forward a signal or a resize.
public final class CredValetClient: @unchecked Sendable {
    private let descriptor: Int32
    private let writeLock = NSLock()
    private var closed = false

    /// Connects to the daemon that serves `paths`.
    public init(paths: CredValetPaths = .resolve()) throws {
        do {
            descriptor = try UnixSocket.connect(to: paths.socket.path)
        } catch {
            throw CredValetError.unavailable(
                "\(Brand.displayName) is not running (no daemon at \(paths.socket.path)). "
                + "Open the \(Brand.displayName) app, or start `\(Brand.cli)d`.")
        }
    }

    deinit {
        if !closed { Darwin.close(descriptor) }
    }

    public func close() {
        writeLock.lock()
        defer { writeLock.unlock() }
        if !closed {
            closed = true
            Darwin.close(descriptor)
        }
    }

    /// Sends an operation and waits for its reply.
    ///
    /// - Parameters:
    ///   - descriptors: file descriptors to hand to the daemon with the
    ///     request (`run` sends the terminal this way).
    ///   - onStart: called if the daemon reports that a command has started.
    public func call<Op: Request>(
        _ operation: Op, descriptors: [Int32] = [], onStart: ((RunStarted) -> Void)? = nil
    ) throws -> Op.Reply {
        let request = try CredValetJSON.encode(RequestEnvelope(operation))
        writeLock.lock()
        do {
            try Wire.send(request, on: descriptor, descriptors: descriptors)
            writeLock.unlock()
        } catch {
            writeLock.unlock()
            throw CredValetError.unavailable("lost the connection to the daemon")
        }

        while true {
            guard let (payload, received) = try Wire.receive(on: descriptor) else {
                throw CredValetError.unavailable("the daemon closed the connection")
            }
            // The daemon never sends descriptors. Do not keep any.
            for descriptor in received { Darwin.close(descriptor) }

            let reply: ReplyEnvelope<Op.Reply>
            do {
                reply = try CredValetJSON.decode(ReplyEnvelope<Op.Reply>.self, from: payload)
            } catch {
                throw CredValetError.failed("the daemon sent a reply this version does not understand: \(error)")
            }
            if let event = reply.event {
                onStart?(event)
                continue
            }
            if let error = reply.error { throw error }
            guard let result = reply.result else {
                throw CredValetError.failed("the daemon sent an empty reply")
            }
            return result
        }
    }

    /// Sends a control message for the command in progress.
    public func control(_ message: RunControl) {
        guard let payload = try? CredValetJSON.encode(message) else { return }
        writeLock.lock()
        defer { writeLock.unlock() }
        if !closed { try? Wire.send(payload, on: descriptor) }
    }
}
