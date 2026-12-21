import Foundation
import XCTest
import CredValetCore
import CredValetDaemon
@testable import CredValetApp

/// A daemon on a throwaway vault.
///
/// Nothing here touches the keychain, the clipboard or a person's own
/// vault, and nobody is asked for a fingerprint: the key is in a file, the
/// directory is made for the test and removed after it, and the presence
/// check is a stand-in that a test steers.
final class TestVault: @unchecked Sendable {
    let home: URL
    let paths: CredValetPaths
    let daemon: Daemon
    /// What the daemon asks when it checks that the person is there.
    let presence: ScriptedPresence

    var owner: OwnerAccess { daemon.owner }

    /// - Parameters:
    ///   - approver: how requests from clients are answered. By default
    ///     every one of them is refused.
    ///   - present: what the daemon is told when it checks that the
    ///     person is there.
    ///   - storageCheckInterval: how often the daemon looks at its file
    ///     and its key, for a test that cannot wait half a minute.
    init(
        approver: any Approver = FixedApprover(.none), present: Bool = true,
        storageCheckInterval: TimeInterval? = nil
    ) throws {
        // Short, because a Unix socket path is limited to 103 bytes.
        home = URL(fileURLWithPath: "/tmp/credvalet-t-" + UUID().uuidString.prefix(8).lowercased())
        try FileManager.default.createDirectory(
            at: home, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        paths = CredValetPaths(home: home)
        presence = ScriptedPresence(always: present)
        var configuration = DaemonConfiguration(
            paths: paths, keyProvider: FileKeyProvider(file: paths.keyFile), approver: approver,
            presence: presence,
            trampolineExecutable: Self.trampoline, enableSSHAgent: false, enableProxy: false)
        if let storageCheckInterval { configuration.storageCheckInterval = storageCheckInterval }
        daemon = try Daemon(configuration: configuration)
        try daemon.start()
    }

    /// Makes one of the owner's changes and waits here until it is made.
    ///
    /// A change is asynchronous because it waits for a person. Here the
    /// person is a stand-in that answers at once, and most tests set up
    /// their records from plain code. Not for a stand-in that holds its
    /// answer back: this would wait with it.
    @discardableResult
    func settled<Value: Sendable>(_ change: @escaping @Sendable (OwnerAccess) async throws -> Value) throws -> Value {
        let owner = self.owner
        let done = DispatchSemaphore(value: 0)
        let outcome = Box<Result<Value, Error>>()
        Task.detached {
            do {
                outcome.set(.success(try await change(owner)))
            } catch {
                outcome.set(.failure(error))
            }
            done.signal()
        }
        done.wait()
        guard let result = outcome.value else { throw CredValetError.failed("the change gave no result") }
        return try result.get()
    }

    /// Stops the daemon and removes its folder.
    ///
    /// A request that a test lets go of in its last line is still being
    /// answered at this point, on a thread of the daemon's. Its entry in
    /// the log, written while the folder is being removed, would put the
    /// file back and leave the folder behind. So the daemon is given a
    /// moment to finish first.
    func stop() {
        daemon.stop(grace: 2)
        try? FileManager.default.removeItem(at: home)
    }

    /// The test runner cannot act as the trampoline, so commands are
    /// started through the `credvaletd` built next to it.
    static var trampoline: String {
        Bundle(for: TestVault.self).bundleURL.deletingLastPathComponent().appendingPathComponent("credvaletd").path
    }

    /// One request from a client, on a connection of its own.
    func call<Op: Request>(_ operation: Op) throws -> Op.Reply {
        let client = try CredValetClient(paths: paths)
        defer { client.close() }
        return try client.call(operation)
    }

    /// Adds a record as the person in the app would, with a made-up secret.
    @discardableResult
    func add(
        _ ref: String, secret: String = TestVault.madeUpSecret(), kind: RecordKind? = nil,
        title: String? = nil, service: String? = nil, hosts: [String]? = nil, auth: AuthRecipe? = nil,
        envName: String? = nil, level: SecurityLevel? = nil, fields: [String: String]? = nil,
        writeOnce: Bool? = nil, allowEnvironment: Bool? = nil
    ) throws -> RecordInfo {
        let draft = RecordDraft(
            ref: try Ref(ref), kind: kind, title: title, service: service, fields: fields, hosts: hosts,
            auth: auth, envName: envName, level: level, writeOnce: writeOnce, allowEnvironment: allowEnvironment)
        return try settled { try await $0.add(draft, secrets: [SecretInput(value: Data(secret.utf8))]) }
    }

    /// Something shaped like a key, put together at run time so that no
    /// literal in this repository looks like one.
    static func madeUpSecret(_ tail: String = "0123456789abcdef") -> String {
        ["sk", "test", "FAKE", tail].joined(separator: "-")
    }

    /// Starts a command through the daemon with one secret in its
    /// environment, the way `credvalet run` does, and returns its exit status.
    /// The command gets no input, and what it prints is not read: use one
    /// that prints next to nothing.
    func run(_ arguments: [String], binding name: String, to ref: String) throws -> Int32 {
        var descriptors: [Int32] = []
        defer { descriptors.forEach { close($0) } }
        func makePipe() throws -> (read: Int32, write: Int32) {
            var ends: [Int32] = [0, 0]
            guard pipe(&ends) == 0 else { throw CredValetError.failed("pipe: \(String(cString: strerror(errno)))") }
            descriptors += ends
            return (ends[0], ends[1])
        }
        let input = try makePipe()
        let output = try makePipe()
        let error = try makePipe()
        // Nothing to say on standard input: the command reads end of file.
        close(input.write)
        descriptors.removeAll { $0 == input.write }

        let client = try CredValetClient(paths: paths)
        defer { client.close() }
        let reply = try client.call(
            Run(
                arguments: arguments, directory: "/tmp", environment: ["PATH": "/usr/bin:/bin"],
                bindings: [EnvBinding(name: name, pointer: try SecretPointer(ref))], mode: .environment),
            descriptors: [input.read, output.write, error.write])
        return reply.exitCode
    }
}

/// Runs work that blocks, such as a client's call to the daemon, on a
/// thread of its own, so a test can answer the request it waits on.
func inBackground<Value: Sendable>(_ work: @escaping @Sendable () throws -> Value) -> Task<Value, Error> {
    Task.detached {
        try await withCheckedThrowingContinuation { continuation in
            Thread.detachNewThread {
                continuation.resume(with: Result { try work() })
            }
        }
    }
}

/// Collects lines written from any thread.
final class Lines: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [String] = []

    var all: [String] { lock.withLock { lines } }

    func add(_ line: String) {
        lock.withLock { lines.append(line) }
    }
}

/// A presence check that a test steers: it can hold its answer back, as a
/// person does while the system's dialog is up, and it remembers what it
/// was asked.
final class ScriptedPresence: PresenceChecker, @unchecked Sendable {
    let asksPerson: Bool
    private let lock = NSLock()
    private var answers: [Bool]
    private var fallback: Bool
    private var holding: Bool
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var seenReasons: [String] = []
    private var cancelled = 0

    /// - Parameters:
    ///   - answers: what each check in turn says. Once they run out the
    ///     answer is `always`.
    ///   - always: what a check says when no answer is scripted for it.
    ///   - holding: if true, a check does not answer until `release()`.
    ///   - asksPerson: what the check says of itself. A test's stand-in
    ///     asks nobody, and says so unless the test is about the other
    ///     case.
    init(answers: [Bool] = [], always: Bool = true, holding: Bool = false, asksPerson: Bool = false) {
        self.answers = answers
        self.fallback = always
        self.holding = holding
        self.asksPerson = asksPerson
    }

    var reasons: [String] { lock.withLock { seenReasons } }

    /// How many checks were called off while they waited: the system's
    /// dialog would have been taken down.
    var cancellations: Int { lock.withLock { cancelled } }

    /// What a check says from now on, once the scripted answers run out.
    func answer(always present: Bool) {
        lock.withLock { fallback = present }
    }

    /// Makes every check from now on wait for `release()`.
    func hold() {
        lock.withLock { holding = true }
    }

    /// Lets every held check answer, and later ones answer at once.
    func release() {
        let waiting = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
            holding = false
            defer { waiters = [] }
            return waiters
        }
        waiting.forEach { $0.resume() }
    }

    func confirm(reason: String) async throws {
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let held = lock.withLock { () -> Bool in
                    seenReasons.append(reason)
                    if holding { waiters.append(continuation) }
                    return holding
                }
                if !held { continuation.resume() }
            }
        } onCancel: {
            lock.withLock { cancelled += 1 }
        }
        let answer = lock.withLock { answers.isEmpty ? fallback : answers.removeFirst() }
        guard answer else { throw CredValetError.denied("not confirmed: the person cancelled") }
    }
}

extension ApprovalCenter {
    // The panel answers for the request its buttons were drawn for. These
    // answer for whatever is on screen at the moment they are called,
    // which is the same thing in a test that has just looked.

    func denyShown() {
        if let id = current?.id { deny(id) }
    }

    func allowShown(remember: Bool) {
        if let id = current?.id { allow(id, remember: remember) }
    }

    func submitShown(_ value: Data, fromClipboard: Bool = false, then handedOver: (@MainActor () -> Void)? = nil) {
        if let id = current?.id { submitSecret(value, for: id, fromClipboard: fromClipboard, then: handedOver) }
    }
}

/// Keeps a value a background task produced.
final class Box<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value?

    var value: Value? { lock.withLock { stored } }

    func set(_ value: Value) {
        lock.withLock { stored = value }
    }
}

extension XCTestCase {
    /// Waits until `condition` holds, looking every few milliseconds.
    @MainActor
    func eventually(
        _ what: String = "the condition", timeout: TimeInterval = 5, file: StaticString = #filePath,
        line: UInt = #line, _ condition: @MainActor () -> Bool
    ) async {
        let deadline = Date().addingTimeInterval(timeout)
        while !condition() {
            guard Date() < deadline else {
                XCTFail("\(what) did not come true within \(timeout) s", file: file, line: line)
                return
            }
            try? await Task.sleep(for: .milliseconds(5))
        }
    }

    /// Asserts that `body` throws a `CredValetError` with the given code and
    /// returns its message. For work that waits.
    @discardableResult
    func assertFailsAsync<T>(
        _ code: CredValetError.Code, file: StaticString = #filePath, line: UInt = #line, _ body: () async throws -> T
    ) async -> String {
        do {
            _ = try await body()
            XCTFail("expected a '\(code)' error", file: file, line: line)
            return ""
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, code, error.message, file: file, line: line)
            return error.message
        } catch {
            XCTFail("unexpected error: \(error)", file: file, line: line)
            return ""
        }
    }

    /// Asserts that `body` throws a `CredValetError` with the given code and
    /// returns its message.
    @discardableResult
    func assertFails<T>(
        _ code: CredValetError.Code, file: StaticString = #filePath, line: UInt = #line, _ body: () throws -> T
    ) -> String {
        do {
            _ = try body()
            XCTFail("expected a '\(code)' error", file: file, line: line)
            return ""
        } catch let error as CredValetError {
            XCTAssertEqual(error.code, code, error.message, file: file, line: line)
            return error.message
        } catch {
            XCTFail("unexpected error: \(error)", file: file, line: line)
            return ""
        }
    }
}

/// A request as a client's use of a record would raise it.
func makeRequest(
    _ action: String = "run `deploy`", kind: ApprovalRequest.Kind = .use, label: String = "claude-code",
    agent: Bool = true, records: [String] = ["myapp/stripe"], details: [String] = [],
    rememberable: Bool = true, duration: TimeInterval = 4 * 3600, handsOver: Bool = false,
    scope: String? = nil
) -> ApprovalRequest {
    ApprovalRequest(
        kind: kind,
        requester: Requester(label: label, isAgent: agent, processID: 4243, rootProcessID: 4242),
        action: action, details: details, records: records.compactMap { try? Ref($0) },
        rememberable: rememberable, duration: duration, handsOver: handsOver, rememberScope: scope)
}
