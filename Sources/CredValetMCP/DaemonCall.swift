import Foundation
import CredValetCore

/// One request to the daemon that the caller can walk away from.
///
/// `CredValetClient.call` blocks until the daemon answers, and an answer can be
/// minutes away while a person decides. A tool call must stay cancellable
/// all that time, so the request is sent from a thread of its own and the
/// tool waits here, where a cancellation or a deadline can reach it.
final class DaemonCall<Op: Request>: @unchecked Sendable {
    private let client: CredValetClient
    private let condition = NSCondition()
    // Guarded by `condition`.
    private var outcome: Result<Op.Reply, Error>?
    private var startEvent: RunStarted?
    private var woken = false

    init(client: CredValetClient) {
        self.client = client
    }

    /// Sends the request.
    ///
    /// - Parameter handedOver: called once the daemon has taken the
    ///   descriptors that went with the request, or will never take them.
    ///   The caller closes its own copies there.
    func start(_ operation: Op, descriptors: [Int32] = [], handedOver: @escaping @Sendable () -> Void = {}) {
        Thread.detachNewThread { [self] in
            let result: Result<Op.Reply, Error>
            do {
                let reply = try client.call(operation, descriptors: descriptors) { [self] event in
                    handedOver()
                    condition.lock()
                    startEvent = event
                    condition.broadcast()
                    condition.unlock()
                }
                result = .success(reply)
            } catch {
                result = .failure(error)
            }
            handedOver()
            // Nobody reads this connection any more, so closing it here
            // cannot pull a descriptor from under a reader.
            client.close()
            condition.lock()
            outcome = result
            condition.broadcast()
            condition.unlock()
        }
    }

    /// The reply or the error, once there is one.
    var result: Result<Op.Reply, Error>? {
        condition.lock()
        defer { condition.unlock() }
        return outcome
    }

    /// What the daemon said when the command started, for a `run`.
    var started: RunStarted? {
        condition.lock()
        defer { condition.unlock() }
        return startEvent
    }

    /// Waits for the reply. Returns true when it is in, false when the
    /// deadline passed, the command started (if asked) or `wake` was called.
    func wait(until deadline: Date?, orStarted: Bool = false) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        while outcome == nil, !woken, !(orStarted && startEvent != nil) {
            if let deadline {
                if !condition.wait(until: deadline) { break }
            } else {
                condition.wait()
            }
        }
        woken = false
        return outcome != nil
    }

    /// Makes a `wait` in progress return.
    func wake() {
        condition.lock()
        woken = true
        condition.broadcast()
        condition.unlock()
    }

    /// Forwards a signal to the command of a `run`.
    func signal(_ number: Int32) {
        client.control(RunControl(signal: number))
    }

    /// Closes the connection while the request may still be waiting on it.
    /// The daemon takes that as the client being gone: it stops asking, and
    /// it kills a command that is running.
    func hangUp() {
        // See `Descriptors`: the number must not be reused before the
        // thread that reads the connection has noticed it is closed.
        Descriptors.lock.lock()
        client.close()
        condition.lock()
        let deadline = Date().addingTimeInterval(2)
        while outcome == nil, condition.wait(until: deadline) {}
        condition.unlock()
        Descriptors.lock.unlock()
    }
}
