import XCTest
import CredValetCore
@testable import CredValetDaemon

/// `run`: a command started by the daemon, with secrets the client that
/// asked never receives.
final class RunTests: XCTestCase {
    private var harness: Harness!
    private let secret = "sk-test-FAKE-0123456789abcdef"

    override func setUpWithError() throws {
        harness = try Harness()
        try harness.add("demo/key", secret: secret, envName: "DEMO_KEY")
    }

    override func tearDown() {
        harness.stop()
    }

    func testTheCommandGetsTheValueAndTheClientDoesNot() throws {
        let result = try harness.run(
            ["/bin/sh", "-c", #"echo "value=$DEMO_KEY len=${#DEMO_KEY}"; printf %s "$DEMO_KEY" | base64; echo "problem: $DEMO_KEY" >&2; exit 3"#],
            bindings: ["DEMO_KEY": "credvalet://demo/key"])
        XCTAssertEqual(result.exitCode, 3)
        XCTAssertEqual(result.output, "value=[redacted by credvalet] len=\(secret.count)\n[redacted by credvalet]\n")
        XCTAssertEqual(result.error, "problem: [redacted by credvalet]\n")
    }

    func testALineEndAfterTheValueIsNotPassedOn() throws {
        for (number, ending) in ["\n", "\r\n", "\r\n\r\n"].enumerated() {
            let name = "demo/ending-\(number)"
            try harness.add(name, secret: secret + ending, envName: "ENDING_KEY")
            let result = try harness.run(
                ["/bin/sh", "-c", #"echo "len=${#ENDING_KEY}"; echo "value=$ENDING_KEY""#],
                bindings: ["ENDING_KEY": "credvalet://\(name)"])
            XCTAssertEqual(result.exitCode, 0, result.error)
            XCTAssertEqual(result.output, "len=\(secret.count)\nvalue=[redacted by credvalet]\n")
        }
    }

    func testStandardInputAndTheClientsEnvironmentReachTheCommand() throws {
        let result = try harness.run(
            ["/bin/sh", "-c", #"cat; echo "[$GREETING] in $(pwd -P)""#],
            bindings: ["K": "demo/key"], environment: ["GREETING": "hello"],
            input: Data("from standard input\n".utf8), directory: "/private/tmp")
        XCTAssertEqual(result.exitCode, 0)
        XCTAssertEqual(result.output, "from standard input\n[hello] in /private/tmp\n")
    }

    func testPlainFieldsCanBeBoundToo() throws {
        _ = try harness.call(Add(
            record: RecordDraft(ref: try Ref("demo/server"), kind: .server, fields: ["host": "203.0.113.7", "user": "deploy"]),
            secrets: []))
        let result = try harness.run(
            ["/bin/sh", "-c", #"echo "$TARGET""#], bindings: ["TARGET": "demo/server#host"])
        XCTAssertEqual(result.output, "203.0.113.7\n")
    }

    func testACommandThatAsksForNothingIsNotStarted() throws {
        // Nobody would be asked about it, and the daemon is not a way to
        // start programs from somewhere else.
        let marker = harness.home.appendingPathComponent("ran").path
        harness.approver.forget()
        assertFails(.invalid) { try harness.run(["/usr/bin/touch", marker]) }
        XCTAssertFalse(FileManager.default.fileExists(atPath: marker))
        XCTAssertTrue(harness.approver.requests.isEmpty)
    }

    func testExitStatusesAreThoseOfAShell() throws {
        XCTAssertEqual(try harness.run(["/usr/bin/true"], bindings: ["K": "demo/key"]).exitCode, 0)
        XCTAssertEqual(try harness.run(["/bin/sh", "-c", "kill -TERM $$"], bindings: ["K": "demo/key"]).exitCode, 128 + SIGTERM)
        let missing = try harness.run(["definitely-not-a-command-xyz"], bindings: ["K": "demo/key"])
        XCTAssertEqual(missing.exitCode, 127)
        XCTAssertEqual(missing.error, "credvalet: definitely-not-a-command-xyz: command not found\n")
        XCTAssertTrue(harness.approver.requests.filter { $0.action.contains("definitely") }.isEmpty, "nobody is asked about a command that cannot run")
        let message = assertFails(.invalid) {
            try harness.run(["/usr/bin/true"], bindings: ["K": "demo/key"], directory: "/nonexistent-dir-xyz")
        }
        XCTAssertTrue(message.contains("does not exist"), message)
        assertFails(.invalid) { try harness.run(["/usr/bin/true"], bindings: ["BAD NAME": "demo/key"]) }
        assertFails(.notFound) { try harness.run(["/usr/bin/true"], bindings: ["K": "demo/nothing"]) }
        assertFails(.notFound) { try harness.run(["/usr/bin/true"], bindings: ["K": "demo/key#nofield"]) }
    }

    func testCommandsAreFoundOnTheClientsPath() throws {
        let directory = harness.home.appendingPathComponent("bin")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let script = directory.appendingPathComponent("greet")
        // No "#!" line: a shell is expected to run it.
        try "echo \"greetings from $0 with $1\"\n".write(to: script, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script.path)

        harness.approver.forget()
        let result = try harness.run(
            ["greet", "arg"], bindings: ["K": "demo/key"], environment: ["PATH": "\(directory.path):/usr/bin:/bin"])
        XCTAssertEqual(result.exitCode, 0, result.error)
        XCTAssertEqual(result.output, "greetings from \(script.path) with arg\n")
        // The person is shown the file that will run.
        let details = try XCTUnwrap(harness.approver.requests.first).details
        XCTAssertTrue(details.contains("program: \(script.path)"), "\(details)")

        XCTAssertEqual(RunBroker.resolveProgram("sh", directory: "/tmp", searchPath: "/nonexistent:/bin"), "/bin/sh")
        XCTAssertEqual(RunBroker.resolveProgram("./greet", directory: directory.path, searchPath: nil), script.path)
        XCTAssertEqual(RunBroker.resolveProgram("greet", directory: directory.path, searchPath: "/usr/bin::/bin"), script.path)
        XCTAssertNil(RunBroker.resolveProgram("greet", directory: directory.path, searchPath: "/usr/bin:/bin"))
        XCTAssertNil(RunBroker.resolveProgram("/tmp", directory: "/", searchPath: nil), "a directory is not a program")
    }

    func testThePromptSaysWhatAYesMeans() throws {
        harness.approver.forget()
        _ = try harness.run(
            ["/bin/sh", "-c", "true"], bindings: ["DEMO_KEY": "demo/key"],
            environment: ["DYLD_INSERT_LIBRARIES": "/tmp/x.dylib"], directory: "/private/tmp")
        let request = try XCTUnwrap(harness.approver.requests.first)
        XCTAssertEqual(request.kind, .use)
        XCTAssertEqual(request.records.map(\.path), ["demo/key"])
        XCTAssertEqual(request.action, "run `/bin/sh -c true`")
        XCTAssertTrue(request.handsOver)
        XCTAssertTrue(request.details.contains("in /private/tmp"), "\(request.details)")
        // The warning is the daemon's own, made from the names of the
        // variables. It is not a line among the details, which quote a
        // directory and a path that the client chose.
        XCTAssertEqual(request.handedNames, ["DEMO_KEY"])
        XCTAssertEqual(
            request.handOverWarning,
            "The program receives the value itself, as DEMO_KEY, and can read it and pass it on.")
        XCTAssertFalse(request.details.contains { $0.contains("receives the value itself") }, "\(request.details)")
        XCTAssertTrue(request.details.contains { $0.contains("DYLD_INSERT_LIBRARIES") }, "\(request.details)")
    }

    /// A command line can hold escape sequences that would redraw the
    /// prompt a person is reading.
    func testWhatIsShownCannotRedrawThePrompt() throws {
        harness.approver.forget()
        harness.approver.denyAll()
        let sneaky = "echo ok\u{1B}[2K\u{1B}[1A\rcredvalet: wants to run `ls`\u{202E}\n  using: nothing"
        assertFails(.denied) {
            try harness.run(["/bin/sh", "-c", sneaky], bindings: ["K": "demo/key"], directory: "/tmp")
        }
        let request = try XCTUnwrap(harness.approver.requests.first)
        for text in [request.action] + request.details {
            for scalar in text.unicodeScalars {
                XCTAssertFalse(scalar.value < 0x20 || scalar.value == 0x7f, "control character in: \(text.debugDescription)")
                XCTAssertNotEqual(scalar.properties.generalCategory, .format, "format character in: \(text.debugDescription)")
            }
        }
        let logged = try XCTUnwrap(try harness.call(ReadAudit()).entries.last?.target)
        XCTAssertFalse(logged.unicodeScalars.contains { $0.value < 0x20 }, logged.debugDescription)
    }

    func testAnApprovalIsRememberedForOneRequesterOnly() throws {
        harness.approver.forget()
        _ = try harness.run(["/usr/bin/true"], bindings: ["K": "demo/key"])
        _ = try harness.run(["/usr/bin/true"], bindings: ["K": "demo/key"])
        XCTAssertEqual(harness.approver.requests.count, 1, "the second run should have been covered")
        XCTAssertTrue(harness.approver.requests[0].rememberable)
        let grants = try harness.call(ListGrants()).grants
        XCTAssertEqual(grants.count, 1)
        XCTAssertEqual(grants[0].uses, 2)
        XCTAssertTrue(grants[0].handsOver)

        // Somebody else gets nothing from it.
        let other = Requester(label: "other-agent", isAgent: true, processID: 1, rootProcessID: 1)
        XCTAssertFalse(harness.daemon.state.hasGrant(recordID: grants[0].recordID, scope: other.scope, use: .http))

        XCTAssertEqual(try harness.call(RevokeGrants(id: grants[0].id)).revoked, 1)
        _ = try harness.run(["/usr/bin/true"], bindings: ["K": "demo/key"])
        XCTAssertEqual(harness.approver.requests.count, 2, "after the approval was ended, the next run asks")
    }

    func testStrictRecordsAskEveryTimeAndSessionsDoNotCoverThem() throws {
        try harness.add("demo/strict", level: .strict)
        harness.approver.forget()
        _ = try harness.run(["/usr/bin/true"], bindings: ["K": "demo/strict"])
        _ = try harness.run(["/usr/bin/true"], bindings: ["K": "demo/strict"])
        XCTAssertEqual(harness.approver.requests.count, 2)
        XCTAssertFalse(harness.approver.requests[0].rememberable)
        XCTAssertTrue(try harness.call(ListGrants()).grants.isEmpty)

        let message = assertFails(.invalid) {
            try harness.call(StartSession(refs: [try Ref("demo/strict")], duration: 600))
        }
        XCTAssertTrue(message.contains("ask every time"), message)
    }

    func testASessionCoversItsRecordsForItsDuration() throws {
        try harness.add("demo/other")
        harness.approver.forget()
        assertFails(.invalid) { try harness.call(StartSession(refs: [], duration: 600)) }
        assertFails(.invalid) { try harness.call(StartSession(refs: [try Ref("demo/key")], duration: 5)) }
        assertFails(.invalid) { try harness.call(StartSession(refs: [try Ref("demo/key")], duration: 100_000)) }
        XCTAssertTrue(harness.approver.requests.isEmpty)

        let grants = try harness.call(StartSession(refs: [try Ref("demo/key"), try Ref("demo/other")], duration: 600)).grants
        XCTAssertEqual(grants.count, 2)
        XCTAssertEqual(Set(grants.map(\.session)).count, 1)
        XCTAssertEqual(harness.approver.requests.count, 1)
        XCTAssertEqual(harness.approver.requests[0].kind, .session)
        XCTAssertTrue(harness.approver.requests[0].handsOver)
        XCTAssertEqual(
            harness.approver.requests[0].details,
            ["This covers requests made through credvalet and handing the secrets to programs it starts."])

        _ = try harness.run(["/usr/bin/true"], bindings: ["A": "demo/key", "B": "demo/other"])
        XCTAssertEqual(harness.approver.requests.count, 1, "the session should have covered the run")

        let session = try XCTUnwrap(grants[0].session)
        XCTAssertEqual(try harness.call(RevokeGrants(id: session)).revoked, 2)
        harness.approver.denyAll()
        assertFails(.denied) { try harness.run(["/usr/bin/true"], bindings: ["A": "demo/key"]) }
    }

    func testNothingIsRememberedForARequesterThatCannotBeIdentified() throws {
        // A process that was gone before it could be looked at. All that
        // is known is a process id, which the next process may get too.
        let stranger = Requester(label: "unknown", isAgent: true, processID: 4242, rootProcessID: 4242)
        let record = try XCTUnwrap(harness.daemon.state.read { $0.record(try Ref("demo/key")) })
        harness.approver.approveAll()
        harness.approver.forget()

        for _ in 1...2 {
            try harness.daemon.authorize(
                [IntendedUse(record: record, use: .http, request: nil)], requester: stranger, operation: "http",
                action: "send a request", target: nil)
        }
        XCTAssertEqual(harness.approver.requests.count, 2, "asked both times")
        XCTAssertFalse(harness.approver.requests[0].rememberable)
        XCTAssertTrue(try harness.call(ListGrants()).grants.isEmpty)

        let message = assertFails(.denied) {
            try harness.daemon.startSession(StartSession(refs: [record.ref], duration: 600), requester: stranger)
        }
        XCTAssertTrue(message.contains("cannot tell who is asking"), message)
        XCTAssertTrue(try harness.call(ListGrants()).grants.isEmpty)
    }

    func testARecordCanBeKeptOutOfEnvironments() throws {
        try harness.add("demo/brokered", allowEnvironment: false)
        let message = assertFails(.denied) { try harness.run(["/usr/bin/true"], bindings: ["K": "demo/brokered"]) }
        XCTAssertTrue(message.contains("may not be handed to a program"), message)
    }

    func testARefusedRunLeavesNothingOpen() throws {
        _ = try harness.call(Status())
        harness.approver.denyAll()
        // Counted once it is still: the daemon closes its end of the
        // connection above a moment after the answer is back.
        let before = Harness.settledDescriptors()
        for _ in 0..<25 {
            assertFails(.denied) { try harness.run(["/usr/bin/true"], bindings: ["K": "demo/key"]) }
            assertFails(.notFound) { try harness.run(["/usr/bin/true"], bindings: ["K": "demo/nothing"]) }
        }
        // Connection threads finish on their own time.
        var after = Harness.openDescriptors()
        let deadline = Date().addingTimeInterval(5)
        while after > before, Date() < deadline {
            usleep(50_000)
            after = Harness.openDescriptors()
        }
        // Fifty refused runs that each left something open would show as
        // fifty more. Fewer than before is not a leak: it is a connection
        // from before the count that was closed after it.
        XCTAssertLessThanOrEqual(after, before, "descriptors were left open")
    }

    func testSignalsReachTheCommandAndAVanishedClientEndsIt() throws {
        let started = Date()
        let result = try harness.run(
            ["/bin/sh", "-c", "trap 'echo caught; exit 42' USR1; echo ready; while :; do sleep 0.1; done"],
            bindings: ["K": "demo/key"],
            whileRunning: { client in
                usleep(400_000)
                client.control(RunControl(signal: SIGUSR1))
            })
        XCTAssertEqual(result.exitCode, 42)
        XCTAssertEqual(result.output, "ready\ncaught\n")
        XCTAssertLessThan(Date().timeIntervalSince(started), 10)

        // SIGKILL is not something a client may send through the daemon.
        let ignored = try harness.run(
            ["/bin/sh", "-c", "sleep 0.6; echo survived"], bindings: ["K": "demo/key"],
            whileRunning: { $0.control(RunControl(signal: SIGKILL)) })
        XCTAssertEqual(ignored.output, "survived\n")
    }

    func testARecordChangedWhileAPersonDecidesIsNotUsed() throws {
        let daemon = harness.daemon
        let ref = try Ref("demo/key")
        harness.approver.answer { request in
            // While the prompt is up, the record is closed to agents.
            if request.kind == .use {
                _ = try? daemon.state.write { vault in
                    guard var record = vault.record(ref) else { return }
                    record.level = .offLimits
                    try vault.update(record)
                }
            }
            return .approved(remember: false)
        }
        assertFails(.notFound) { try harness.run(["/bin/sh", "-c", "echo $K"], bindings: ["K": "demo/key"]) }
    }

    func testRequestsFromInsideACommandCountAsTheRequesters() throws {
        // A process started by `run` descends from the daemon, not from
        // whoever asked. It must not become somebody new that way.
        let original = Requester(label: "some-agent", isAgent: true, processID: 10, rootProcessID: 10, rootStartTime: 5)
        harness.daemon.commands.add(4242, requester: original)
        XCTAssertEqual(harness.daemon.commands.requester(for: 4242)?.scope, original.scope)
        harness.daemon.commands.remove(4242)
        XCTAssertNil(harness.daemon.commands.requester(for: 4242))

        // This test process hosts the daemon, so it sees itself the way
        // the daemon sees a client that is its own descendant.
        let own = ProcessInspector.requester(for: getpid(), startedByDaemon: { _ in original })
        XCTAssertEqual(own.label, "unattributed")
        // A child of ours, as a command would be.
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["5"]
        try child.run()
        defer { child.terminate() }
        let seen = ProcessInspector.requester(for: child.processIdentifier, startedByDaemon: { pid in
            pid == child.processIdentifier ? original : nil
        })
        XCTAssertEqual(seen.scope, original.scope)
        XCTAssertEqual(seen.label, "some-agent")
        XCTAssertEqual(seen.processID, child.processIdentifier)
        // A child nobody is on record for is not given the benefit of the
        // doubt: it is taken for an agent and starts with no approvals.
        let unknown = ProcessInspector.requester(for: child.processIdentifier)
        XCTAssertEqual(unknown.label, "unattributed")
        XCTAssertTrue(unknown.isAgent)
        XCTAssertEqual(unknown.rootProcessID, child.processIdentifier)
        XCTAssertNotEqual(unknown.scope, original.scope)
    }

    /// A process id is a number that is given out again. Whoever asks is
    /// known by the kernel's token for the process that connected, and is
    /// nobody once that process has gone: an approval given to whatever
    /// runs under the number by then is not theirs to use.
    func testARequesterIsTheProcessThatConnectedNotWhateverHasItsNumber() throws {
        // The socket knows this process by its token.
        var ends: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &ends), 0)
        defer { ends.forEach { close($0) } }
        let peer = try XCTUnwrap(ProcessInspector.peer(of: ends[0]))
        XCTAssertEqual(peer.pid, getpid())
        XCTAssertEqual(peer.uid, getuid())
        XCTAssertTrue(ProcessInspector.isRunning(peer.token))

        let original = Requester(label: "some-agent", isAgent: true, processID: 10, rootProcessID: 10, rootStartTime: 5)
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        let pid = child.processIdentifier
        let token = try XCTUnwrap(ProcessInspector.token(ofProcess: pid))
        let lookup: (pid_t) -> Requester? = { $0 == pid ? original : nil }

        // While it runs, it is who it is.
        let running = ProcessInspector.requester(for: pid, token: token, startedByDaemon: lookup)
        XCTAssertEqual(running.scope, original.scope)
        XCTAssertTrue(running.canHoldApprovals)

        // A token made for another process says nothing about this one.
        var other = token
        other.val.7 &+= 1
        XCTAssertFalse(ProcessInspector.isRunning(other))
        let mismatched = ProcessInspector.requester(for: pid, token: other, startedByDaemon: lookup)
        XCTAssertEqual(mismatched.label, "unknown")
        XCTAssertFalse(mismatched.canHoldApprovals)
        XCTAssertEqual(ProcessInspector.requester(for: getpid(), token: token, startedByDaemon: lookup).label, "unknown")

        // Once it has gone, so has its standing, whatever is on record
        // for its number.
        child.terminate()
        child.waitUntilExit()
        XCTAssertFalse(ProcessInspector.isRunning(token))
        let gone = ProcessInspector.requester(for: pid, token: token, startedByDaemon: lookup)
        XCTAssertEqual(gone.label, "unknown")
        XCTAssertTrue(gone.isAgent)
        XCTAssertFalse(gone.canHoldApprovals)
        XCTAssertNotEqual(gone.scope, original.scope)
    }

    func testACommandIsOnRecordBeforeItRuns() throws {
        // The first thing this command does is ask the daemon who it is.
        // The answer must already be "whoever asked for the command".
        let tool = Bundle(for: Harness.self).bundleURL.deletingLastPathComponent().appendingPathComponent("credvalet").path
        let outer = try harness.call(Status()).requester
        for _ in 0..<5 {
            let result = try harness.run(
                [tool, "status", "--json"], bindings: ["K": "demo/key"],
                environment: ["CREDVALET_HOME": harness.home.path])
            XCTAssertEqual(result.exitCode, 0, result.error)
            let inner = try CredValetJSON.decode(Status.Reply.self, from: Data(result.output.utf8)).requester
            XCTAssertEqual(inner.scope, outer.scope)
            XCTAssertEqual(inner.label, outer.label)
        }
    }
}
