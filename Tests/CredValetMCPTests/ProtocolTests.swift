import XCTest
import CredValetCore
@testable import CredValetMCP

/// Tools that do what a protocol test needs and nothing else. No daemon.
final class FakeTools: @unchecked Sendable {
    private let lock = NSLock()
    private var startedCount = 0
    private var cancelledCount = 0
    private var countedCalls = 0
    private var released = false

    /// How many `slow` calls have begun.
    var started: Int { lock.withLock { startedCount } }
    /// How many `slow` calls were told they are cancelled.
    var cancelled: Int { lock.withLock { cancelledCount } }
    /// How many times `count` ran.
    var counted: Int { lock.withLock { countedCalls } }

    /// Lets every `slow` call finish, now and from here on.
    func release() {
        lock.withLock { released = true }
    }

    func waitForStarted(_ count: Int) -> Bool {
        eventually { self.started >= count }
    }

    struct Unexpected: Error {}

    private func tool(_ name: String, _ run: @escaping (ToolArguments, CallContext) throws -> ToolOutput) -> MCPTool {
        MCPTool(
            name: name, title: name, description: "A tool for tests.",
            inputSchema: ["type": "object"], readOnly: true, run: run)
    }

    var all: [MCPTool] {
        [
            tool("echo") { arguments, _ in ToolOutput(payload: arguments.json) },
            tool("text") { _, _ in ToolOutput(payload: "plain words\nsecond line") },
            tool("count") { [self] _, _ in
                lock.withLock { countedCalls += 1 }
                return ToolOutput(payload: "counted")
            },
            tool("fail") { _, _ in throw ToolFailure("that did not work") },
            tool("refused") { _, _ in throw CredValetError.denied("not approved: declined") },
            tool("missing") { _, _ in throw CredValetError.notFound("no record named demo/nothing") },
            tool("offline") { _, _ in throw CredValetError.unavailable("CredValet is not running") },
            tool("broken") { _, _ in throw Unexpected() },
            tool("flagged") { _, _ in ToolOutput(payload: ["note": "half done"], isError: true) },
            tool("brief") { _, _ in
                Thread.sleep(forTimeInterval: 0.3)
                return ToolOutput(payload: "finished")
            },
            // Runs until a test lets it go or the call is cancelled.
            tool("slow") { [self] _, context in
                context.onCancel { [self] in lock.withLock { cancelledCount += 1 } }
                lock.withLock { startedCount += 1 }
                while !lock.withLock({ released }), !context.isCancelled { usleep(5_000) }
                return ToolOutput(payload: "done")
            },
        ]
    }
}

/// The JSON-RPC layer: what goes over the two pipes, whatever the tools are.
///
/// The names and numbers in these tests are written out as the
/// specification has them, not taken from the code, so that a slip in the
/// code's constants shows up here.
final class ProtocolTests: XCTestCase {
    private var tools: FakeTools!
    private var session: MCPSession!

    override func setUpWithError() throws {
        tools = FakeTools()
        session = try MCPSession(tools: tools.all)
    }

    override func tearDown() {
        tools.release()
        XCTAssertTrue(session.finish(), "the server did not return when its input ended")
        XCTAssertEqual(session.protocolViolations, [], "something other than a protocol message was written")
        XCTAssertEqual(session.log, [])
    }

    /// Params for the revision in which every request names its version.
    private func stateless(_ version: String = "2026-07-28", _ params: JSON = [:]) -> JSON {
        var members = params.members ?? []
        members.append(JSON.Member("_meta", [
            "io.modelcontextprotocol/protocolVersion": .string(version),
            "io.modelcontextprotocol/clientCapabilities": [:],
        ]))
        return .object(members)
    }

    private func initialize(_ version: String) -> JSON {
        session.request("initialize", [
            "protocolVersion": .string(version), "capabilities": [:],
            "clientInfo": ["name": "test-client", "version": "1.0.0"],
        ])
    }

    private func code(_ reply: JSON?) -> Int? { reply?["error"]?["code"]?.int }

    // MARK: Handshake and versions

    func testTheHandshakeOfEachRevisionThatHasOne() {
        for version in ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"] {
            let reply = initialize(version)
            XCTAssertEqual(reply["jsonrpc"]?.string, "2.0")
            let result = reply["result"]
            XCTAssertEqual(result?["protocolVersion"]?.string, version)
            XCTAssertEqual(result?["serverInfo"]?["name"]?.string, "credvalet")
            XCTAssertEqual(result?["serverInfo"]?["version"]?.string, Brand.version)
            XCTAssertNotNil(result?["capabilities"]?["tools"]?.members, "the server has tools and says so")
            XCTAssertNil(result?["capabilities"]?["resources"])
            XCTAssertNil(result?["capabilities"]?["prompts"])
            XCTAssertNil(result?["resultType"], "that member belongs to the revision without a handshake")
            let instructions = result?["instructions"]?.string ?? ""
            for word in ["credvalet_find", "credvalet_run", "credvalet_http", "credvalet_save", "credvalet://", "[redacted by credvalet]"] {
                XCTAssertTrue(instructions.contains(word), "the instructions do not mention \(word)")
            }
            XCTAssertLessThan(instructions.count, 1200, "instructions are read on every start: keep them short")
        }
        session.notify("notifications/initialized")
        XCTAssertEqual(session.request("ping")["result"], [:])
        let listed = session.request("tools/list")["result"]
        XCTAssertEqual(listed?["tools"]?.array?.compactMap { $0["name"]?.string }, tools.all.map(\.name))
        XCTAssertNil(listed?["nextCursor"])
        XCTAssertNil(listed?["resultType"])
        XCTAssertEqual(session.unclaimed(), [])
    }

    func testAnUnknownRevisionIsAnsweredWithTheNewestThatHasAHandshake() {
        // The client then decides whether that will do.
        for requested in ["1999-01-01", "2099-12-31", "2026-07-28", "", "latest"] {
            XCTAssertEqual(initialize(requested)["result"]?["protocolVersion"]?.string, "2025-11-25", requested)
        }
        XCTAssertEqual(code(session.request("initialize", ["capabilities": [:]])), -32602)
        XCTAssertEqual(code(session.request("initialize", ["protocolVersion": 20_251_125])), -32602)
        XCTAssertEqual(code(session.request("initialize")), -32602)
    }

    func testTheRevisionWithoutAHandshake() {
        let discovered = session.request("server/discover", stateless())["result"]
        XCTAssertEqual(discovered?["resultType"]?.string, "complete")
        let versions = discovered?["supportedVersions"]?.array?.compactMap(\.string) ?? []
        XCTAssertEqual(versions.first, "2026-07-28")
        XCTAssertTrue(versions.contains("2025-11-25"), "\(versions)")
        XCTAssertNotNil(discovered?["capabilities"]?["tools"]?.members)
        XCTAssertTrue((discovered?["instructions"]?.string ?? "").contains("credvalet_run"))
        XCTAssertEqual(discovered?["ttlMs"]?.int, 3_600_000)
        XCTAssertEqual(discovered?["cacheScope"]?.string, "public")
        XCTAssertEqual(discovered?["_meta"]?["io.modelcontextprotocol/serverInfo"]?["name"]?.string, "credvalet")
        XCTAssertEqual(discovered?["_meta"]?["io.modelcontextprotocol/serverInfo"]?["version"]?.string, Brand.version)

        let listed = session.request("tools/list", stateless())["result"]
        XCTAssertEqual(listed?["resultType"]?.string, "complete")
        XCTAssertEqual(listed?["tools"]?.array?.count, tools.all.count)
        XCTAssertNotNil(listed?["ttlMs"]?.int)
        XCTAssertEqual(listed?["cacheScope"]?.string, "public")

        let called = session.request("tools/call", stateless("2026-07-28", ["name": "echo", "arguments": ["n": 1]]))["result"]
        XCTAssertEqual(called?["resultType"]?.string, "complete")
        XCTAssertEqual(called?["isError"]?.bool, false)
        XCTAssertEqual(called?["content"]?.array?.first?["type"]?.string, "text")
        XCTAssertNil(called?["ttlMs"], "what a tool did is not for keeping")
        XCTAssertNotNil(called?["_meta"]?["io.modelcontextprotocol/serverInfo"])

        // No handshake was needed, and none exists in this revision.
        XCTAssertEqual(code(session.request("initialize", stateless("2026-07-28", ["protocolVersion": "2026-07-28"]))), -32601)
    }

    func testARevisionThisServerDoesNotSpeakIsNamedAsSuch() {
        let reply = session.request("tools/list", stateless("2027-01-01"))
        XCTAssertEqual(code(reply), -32022)
        XCTAssertEqual(reply["error"]?["data"]?["requested"]?.string, "2027-01-01")
        let supported = reply["error"]?["data"]?["supported"]?.array?.compactMap(\.string) ?? []
        XCTAssertTrue(supported.contains("2026-07-28"), "\(supported)")
        XCTAssertTrue(supported.contains("2025-11-25"), "\(supported)")
        // A revision that starts with a handshake cannot be spoken without it.
        XCTAssertEqual(code(session.request("tools/list", stateless("2025-11-25"))), -32022)
        XCTAssertEqual(code(session.request("server/discover", stateless("1.0"))), -32022)

        // What each request of the new revision has to carry.
        let versionOnly: JSON = ["_meta": ["io.modelcontextprotocol/protocolVersion": "2026-07-28"]]
        XCTAssertEqual(code(session.request("tools/list", versionOnly)), -32602)
        let wrongType: JSON = ["_meta": ["io.modelcontextprotocol/protocolVersion": 20_260_728, "io.modelcontextprotocol/clientCapabilities": [:]]]
        XCTAssertEqual(code(session.request("tools/list", wrongType)), -32602)
        XCTAssertEqual(code(session.request("server/discover")), -32602)
        XCTAssertEqual(code(session.request("server/discover", ["_meta": [:]])), -32602)
    }

    // MARK: Requests that are wrong

    func testUnknownMethodsAndRequestsThatAreNotRequests() {
        let unknown = session.request("resources/list")
        XCTAssertEqual(code(unknown), -32601)
        XCTAssertEqual(unknown["error"]?["message"]?.string, "Method not found: resources/list")
        XCTAssertNil(unknown["result"])

        // An id comes back exactly as it was written.
        XCTAssertEqual(session.request("nope", id: "abc-1")["id"], "abc-1")
        XCTAssertEqual(session.request("nope", id: "")["id"], "")
        session.send(#"{"jsonrpc":"2.0","id":  7.0  ,"method":"nope"}"#)
        XCTAssertEqual(code(session.reply(to: .number("7.0"))), -32601)
        session.send(#"{"method":"ping","id":12345678901234567890,"jsonrpc":"2.0"}"#)
        XCTAssertEqual(session.reply(to: .number("12345678901234567890"))?["result"], [:])

        func refused(_ line: String, _ expected: Int, id: JSON = .null, message: String? = nil, sourceLine: UInt = #line) {
            session.send(line)
            let reply = session.next()
            XCTAssertEqual(code(reply), expected, line, line: sourceLine)
            XCTAssertEqual(reply?["id"], id, line, line: sourceLine)
            if let message { XCTAssertEqual(reply?["error"]?["message"]?.string, message, line: sourceLine) }
        }
        refused(#"{"id":1,"method":"ping"}"#, -32600, id: 1)
        refused(#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#, -32600, id: 1)
        refused(#"{"jsonrpc":2.0,"id":1,"method":"ping"}"#, -32600, id: 1)
        refused(#"{"jsonrpc":"2.0","id":2,"method":7}"#, -32600, id: 2)
        refused(#"{"jsonrpc":"2.0","id":2}"#, -32600, id: 2)
        refused(#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, -32600)
        refused(#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#, -32600)
        refused(#"{"jsonrpc":"2.0","id":[1],"method":"ping"}"#, -32600)
        refused(#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#, -32600)
        refused(#""hello""#, -32600)
        refused("42", -32600)
        refused("null", -32600)
        refused(#"{"jsonrpc":"2.0","id":3,"method":"ping","params":[1]}"#, -32602, id: 3)
        refused(#"{"jsonrpc":"2.0","id":3,"method":"ping","params":"text"}"#, -32602, id: 3)
        refused(#"{"jsonrpc":"2.0","id":4,"method":"tools/call"}"#, -32602, id: 4)
        refused(#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":7}}"#, -32602, id: 4)
        refused(
            #"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nope","arguments":{}}}"#, -32602, id: 5,
            message: "Unknown tool: nope")
        refused(#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo","arguments":"text"}}"#, -32602, id: 6)
        refused(#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo","arguments":[1]}}"#, -32602, id: 6)
        refused(#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{"cursor":"page-2"}}"#, -32602, id: 7)

        XCTAssertEqual(session.request("ping")["result"], [:], "the server should still be there")
        XCTAssertEqual(session.unclaimed(), [])
    }

    /// A client with nothing to say may leave `params` and `arguments`
    /// out, and some write `null` in their place. Both mean none.
    func testNullStandsForParamsAndArgumentsThatAreLeftOut() {
        session.send(#"{"jsonrpc":"2.0","id":1,"method":"ping","params":null}"#)
        XCTAssertEqual(session.reply(to: 1)?["result"], [:])
        session.send(#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":null}"#)
        XCTAssertNotNil(session.reply(to: 2)?["result"]?["tools"]?.array)
        session.send(#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":null}}"#)
        let reply = MCPSession.toolReply(session.reply(to: 3) ?? .null)
        XCTAssertFalse(reply.isError, reply.text)
        XCTAssertEqual(reply.json, [:])
        // A tool still needs its name.
        session.send(#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":null}"#)
        XCTAssertEqual(code(session.reply(to: 4)), -32602)
        XCTAssertEqual(session.unclaimed(), [])
    }

    func testMalformedInputGetsAParseErrorAndServiceGoesOn() {
        for line in [#"{"jsonrpc": "2.0", "method""#, "not json at all", "{]", #"{"jsonrpc":"2.0","id":1,"method":"ping"} trailing"#, "{\"a\":1,}"] {
            session.send(line)
            let reply = session.next()
            XCTAssertEqual(code(reply), -32700, line)
            XCTAssertEqual(reply?["id"], JSON.null, line)
            XCTAssertEqual(reply?["jsonrpc"]?.string, "2.0", line)
            XCTAssertTrue(reply?["error"]?["message"]?.string?.hasPrefix("Parse error") ?? false, line)
        }
        // Bytes that are not text.
        session.write(Data([0xFF, 0xFE, 0xFD, 0x0A]))
        XCTAssertEqual(code(session.next()), -32700)
        session.write(Data([0x7B, 0x00, 0x7D, 0x0A]))
        XCTAssertEqual(code(session.next()), -32700)

        // Blank lines and the other kind of line ending are harmless.
        session.write(Data("\n\r\n   \n\t\n".utf8))
        session.write(Data("{\"jsonrpc\":\"2.0\",\"id\":\"crlf\",\"method\":\"ping\"}\r\n".utf8))
        XCTAssertEqual(session.next()?["id"], "crlf")
        XCTAssertEqual(session.unclaimed(), [])

        // Two messages in one write, and one message in two.
        let whole = #"{"jsonrpc":"2.0","id":"a","method":"ping"}"#
        let half = #"{"jsonrpc":"2.0","id":"b","meth"#
        session.write(Data((whole + "\n" + half).utf8))
        XCTAssertEqual(session.next()?["id"], "a")
        XCTAssertEqual(session.unclaimed(after: 0.2), [])
        session.write(Data((#"od":"ping"}"# + "\n").utf8))
        XCTAssertEqual(session.next()?["id"], "b")
    }

    func testNotificationsAreNeverAnswered() {
        session.notify("notifications/initialized")
        session.notify("notifications/cancelled", ["requestId": 99, "reason": "changed my mind"])
        session.notify("notifications/cancelled")
        session.notify("notifications/cancelled", ["requestId": ["odd": true]])
        session.notify("notifications/progress", ["progressToken": 1, "progress": 5])
        session.notify("notifications/roots/list_changed")
        session.notify("no/such/notification")
        // Methods that have an answer, sent without an id: still none.
        session.notify("ping")
        session.notify("tools/list")
        session.notify("initialize", ["protocolVersion": "2025-11-25"])
        session.notify("tools/call", ["name": "count"])
        // Answers to questions this server never asked.
        session.send(#"{"jsonrpc":"2.0","id":7,"result":{}}"#)
        session.send(#"{"jsonrpc":"2.0","id":8,"error":{"code":-1,"message":"no"}}"#)

        XCTAssertEqual(session.unclaimed(), [])
        XCTAssertEqual(session.request("ping")["result"], [:])
        XCTAssertEqual(tools.counted, 0, "a call sent as a notification must not run the tool")
    }

    func testBatchesAreAnsweredAsOne() {
        // Revision 2025-03-26 allows several messages in one array.
        session.send("""
        [{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},\
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"n":1}}},\
        {"jsonrpc":"2.0","id":3,"method":"nope"},7]
        """)
        let batch = session.next()?.array ?? []
        XCTAssertEqual(batch.map { $0["id"] ?? "missing" }, [1, 2, 3, JSON.null])
        guard batch.count == 4 else { return }
        XCTAssertEqual(batch[0]["result"], [:])
        XCTAssertEqual(batch[1]["result"]?["isError"]?.bool, false)
        XCTAssertEqual(code(batch[2]), -32601)
        XCTAssertEqual(code(batch[3]), -32600)

        session.send(#"[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","method":"ping"}]"#)
        XCTAssertEqual(session.unclaimed(), [], "a batch of notifications has no answer")

        session.send("[]")
        let empty = session.next()
        XCTAssertEqual(code(empty), -32600)
        XCTAssertEqual(empty?["id"], JSON.null)
        XCTAssertEqual(session.unclaimed(), [])
    }

    // MARK: Tool calls

    func testResultsAreText() {
        let echoed = session.request("tools/call", ["name": "echo", "arguments": ["zeta": 1, "alpha": ["x", true]]])["result"]
        XCTAssertEqual(echoed?["isError"]?.bool, false)
        XCTAssertEqual(echoed?["content"]?.array?.count, 1)
        XCTAssertEqual(echoed?["content"]?.array?.first?["type"]?.string, "text")
        // Indented, for a reader, and in the order it was put together.
        XCTAssertEqual(echoed?["content"]?.array?.first?["text"]?.string, "{\n  \"zeta\": 1,\n  \"alpha\": [\n    \"x\",\n    true\n  ]\n}")

        let plain = session.call("text")
        XCTAssertFalse(plain.isError)
        XCTAssertEqual(plain.text, "plain words\nsecond line")
        // Arguments may be left out when a tool takes none.
        XCTAssertEqual(MCPSession.toolReply(session.request("tools/call", ["name": "text"])).text, "plain words\nsecond line")
    }

    func testAToolThatFailsAnswersWithAResultNotAProtocolError() {
        var reply = session.call("fail")
        XCTAssertTrue(reply.isError)
        XCTAssertEqual(reply.text, "that did not work")

        // A refusal says to stop, not to try another way round.
        reply = session.call("refused")
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.hasPrefix("not approved: declined\n"), reply.text)
        XCTAssertTrue(reply.text.contains("Stop here and tell the person"), reply.text)
        XCTAssertTrue(reply.text.contains("Do not look for another way to get this secret"), reply.text)

        reply = session.call("missing")
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("no record named demo/nothing"), reply.text)
        XCTAssertTrue(reply.text.contains("credvalet_find"), reply.text)

        reply = session.call("offline")
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("Ask the person to start it"), reply.text)

        reply = session.call("broken")
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.hasPrefix("CredValet could not do this"), reply.text)

        // A tool can also hand back what it has and say it did not work.
        reply = session.call("flagged")
        XCTAssertTrue(reply.isError)
        XCTAssertEqual(reply["note"], "half done")
    }

    func testASlowToolCallDoesNotHoldUpAnythingElse() {
        let slow = session.post("tools/call", ["name": "slow"])
        XCTAssertTrue(tools.waitForStarted(1))

        XCTAssertEqual(session.request("ping", within: 5)["result"], [:])
        XCTAssertNotNil(session.request("tools/list", within: 5)["result"]?["tools"])
        XCTAssertEqual(session.call("echo", ["while": "waiting"], within: 5).json, ["while": "waiting"])
        let second = session.post("tools/call", ["name": "slow"])
        XCTAssertTrue(tools.waitForStarted(2))
        XCTAssertEqual(session.request("ping", within: 5)["result"], [:])
        XCTAssertNil(session.reply(to: slow, within: 0.3), "the slow call answered before it was done")

        tools.release()
        XCTAssertEqual(MCPSession.toolReply(session.reply(to: slow) ?? .null).text, "done")
        XCTAssertEqual(MCPSession.toolReply(session.reply(to: second) ?? .null).text, "done")
    }

    func testACancelledCallIsToldAndSendsNoReply() {
        let first = session.post("tools/call", ["name": "slow"], id: "call-1")
        let second = session.post("tools/call", ["name": "slow"], id: 2)
        let third = session.post("tools/call", ["name": "slow"], id: "3")
        XCTAssertTrue(tools.waitForStarted(3))

        session.notify("notifications/cancelled", ["requestId": "call-1", "reason": "the person pressed escape"])
        XCTAssertTrue(eventually { self.tools.cancelled == 1 })
        XCTAssertNil(session.reply(to: first, within: 0.4), "a cancelled request gets no reply")

        session.notify("notifications/cancelled", ["requestId": 2])
        XCTAssertTrue(eventually { self.tools.cancelled == 2 })
        XCTAssertNil(session.reply(to: second, within: 0.4))

        // The number 3 is not the string "3".
        session.notify("notifications/cancelled", ["requestId": 3])
        // Nor does cancelling what is over, or never was, do anything.
        session.notify("notifications/cancelled", ["requestId": "call-1"])
        session.notify("notifications/cancelled", ["requestId": "never-sent"])
        XCTAssertEqual(session.request("ping")["result"], [:])
        XCTAssertEqual(tools.cancelled, 2)
        XCTAssertNil(session.reply(to: third, within: 0.2))

        tools.release()
        XCTAssertEqual(MCPSession.toolReply(session.reply(to: third) ?? .null).text, "done")
        // An id that was cancelled can be used again.
        XCTAssertEqual(session.request("ping", id: "call-1")["result"], [:])
        XCTAssertEqual(session.unclaimed(), [])
    }

    /// Two calls under one id could not be told apart by a cancellation,
    /// nor by the client when they answer. The second is refused, and
    /// the first is still the one a cancellation reaches.
    func testAnIdThatIsInUseIsNotTakenTwice() {
        let first = session.post("tools/call", ["name": "slow"], id: "same")
        XCTAssertTrue(tools.waitForStarted(1))

        session.post("tools/call", ["name": "slow"], id: "same")
        let refusal = session.reply(to: "same", within: 5)
        XCTAssertEqual(code(refusal), -32600)
        XCTAssertEqual(refusal?["error"]?["message"]?.string, "Invalid Request: a call with this id is still in progress")
        XCTAssertEqual(tools.started, 1, "the second call ran")
        // In a batch as well.
        session.send(#"[{"jsonrpc":"2.0","id":"same","method":"tools/call","params":{"name":"count"}}]"#)
        let batch = session.next(within: 5)?.array ?? []
        XCTAssertEqual(batch.map { code($0) }, [-32600])
        XCTAssertEqual(tools.counted, 0)

        session.notify("notifications/cancelled", ["requestId": "same"])
        XCTAssertTrue(eventually { self.tools.cancelled == 1 }, "the first call could no longer be cancelled")
        XCTAssertNil(session.reply(to: first, within: 0.3))
        // Cancelled, the id is free again.
        let again = session.request("tools/call", ["name": "echo", "arguments": ["n": 1]], id: "same")
        XCTAssertEqual(MCPSession.toolReply(again).json, ["n": 1])
        XCTAssertEqual(session.unclaimed(), [])
    }

    /// A batch waits for the calls in it. It is not a call more.
    func testABatchDoesNotCountAsACall() {
        let limit = MCPServer.maximumConcurrentCalls
        let ids = (0..<(limit - 1)).map { _ in session.post("tools/call", ["name": "slow"]) }
        XCTAssertTrue(tools.waitForStarted(limit - 1))

        session.send(#"[{"jsonrpc":"2.0","id":"in-a-batch","method":"tools/call","params":{"name":"echo","arguments":{"n":1}}}]"#)
        let batch = session.next(within: 5)?.array ?? []
        XCTAssertEqual(batch.count, 1)
        let reply = MCPSession.toolReply(batch.first ?? .null)
        XCTAssertFalse(reply.isError, reply.text)

        tools.release()
        for id in ids {
            XCTAssertEqual(MCPSession.toolReply(session.reply(to: id) ?? .null).text, "done")
        }
    }

    func testOnlySoManyBatchesRunAtOnce() {
        let limit = MCPServer.maximumConcurrentCalls
        // Each of these waits for a call that will not end yet.
        for number in 0..<limit {
            session.send(#"[{"jsonrpc":"2.0","id":"batch-\#(number)","method":"tools/call","params":{"name":"slow"}}]"#)
        }
        XCTAssertTrue(tools.waitForStarted(limit))

        session.send(#"[{"jsonrpc":"2.0","id":"one-more","method":"ping"}]"#)
        let refusal = session.next(within: 5)
        XCTAssertEqual(code(refusal), -32000)
        XCTAssertEqual(refusal?["id"], JSON.null)
        XCTAssertEqual(session.request("ping", within: 5)["result"], [:])

        tools.release()
        var answers = 0
        while answers < limit, let batch = session.next(within: 5)?.array {
            for reply in batch { XCTAssertEqual(MCPSession.toolReply(reply).text, "done") }
            answers += batch.count
        }
        XCTAssertEqual(answers, limit)
        XCTAssertEqual(session.unclaimed(), [])
    }

    func testOnlySoManyCallsRunAtOnce() {
        let limit = MCPServer.maximumConcurrentCalls
        let ids = (0..<limit).map { _ in session.post("tools/call", ["name": "slow"]) }
        XCTAssertTrue(tools.waitForStarted(limit))

        let extra = session.call("echo", ["one": "more"], within: 5)
        XCTAssertTrue(extra.isError)
        XCTAssertTrue(extra.text.contains("Too many calls"), extra.text)
        XCTAssertEqual(session.request("ping", within: 5)["result"], [:])

        tools.release()
        for id in ids {
            XCTAssertEqual(MCPSession.toolReply(session.reply(to: id) ?? .null).text, "done")
        }
        XCTAssertFalse(session.call("echo", ["one": "more"]).isError)
    }

    // MARK: The end of the input

    func testACallInProgressStillAnswersWhenTheInputEnds() {
        // Somebody piping one request in wants its reply.
        let id = session.post("tools/call", ["name": "brief"])
        session.closeInput()
        XCTAssertEqual(MCPSession.toolReply(session.reply(to: id, within: 5) ?? .null).text, "finished")
        XCTAssertTrue(session.finish(within: 5))
    }

    func testABatchInProgressStillAnswersWhenTheInputEnds() {
        session.send(#"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"brief"}},{"jsonrpc":"2.0","id":2,"method":"ping"}]"#)
        session.closeInput()
        let batch = session.next(within: 5)?.array ?? []
        XCTAssertEqual(batch.map { $0["id"] ?? "missing" }, [1, 2])
        XCTAssertTrue(session.finish(within: 5))
    }

    func testACallThatWouldNotEndIsCancelledWhenTheInputEnds() throws {
        let tools = FakeTools()
        let session = try MCPSession(tools: tools.all, closingGrace: 0.3)
        let id = session.post("tools/call", ["name": "slow"])
        XCTAssertTrue(tools.waitForStarted(1))
        let closed = Date()
        XCTAssertTrue(session.finish(within: 5), "the server waited for a call that was never going to end")
        XCTAssertGreaterThan(Date().timeIntervalSince(closed), 0.25, "the call was not given its moment")
        XCTAssertEqual(tools.cancelled, 1)
        XCTAssertNil(session.reply(to: id, within: 0.1))
        XCTAssertEqual(session.protocolViolations, [])
    }

    /// Once the calls in progress have been stopped, a batch does not go
    /// on to its next call: nobody would be left to stop that one.
    func testABatchStartsNoCallOnceTheOthersWereStopped() throws {
        let tools = FakeTools()
        let session = try MCPSession(tools: tools.all, closingGrace: 0.3)
        session.send(
            #"[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow"}},"#
                + #"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"count"}}]"#)
        XCTAssertTrue(tools.waitForStarted(1))
        XCTAssertTrue(session.finish(within: 5))
        XCTAssertEqual(tools.cancelled, 1)
        XCTAssertEqual(tools.counted, 0, "a call began after the calls in progress were stopped")
        // The stopped call has no answer. The one that never began says so.
        let batch = session.next(within: 1)?.array ?? []
        XCTAssertEqual(batch.map { $0["id"] ?? "missing" }, [2])
        let reply = MCPSession.toolReply(batch.first ?? .null)
        XCTAssertTrue(reply.isError)
        XCTAssertTrue(reply.text.contains("closing"), reply.text)
        XCTAssertEqual(session.protocolViolations, [])
        XCTAssertEqual(session.log, [])
    }

    func testALastLineWithoutANewlineStillCounts() {
        session.write(Data(#"{"jsonrpc":"2.0","id":"last","method":"ping"}"#.utf8))
        XCTAssertEqual(session.unclaimed(after: 0.2), [], "the line is not complete yet")
        session.closeInput()
        XCTAssertEqual(session.next(within: 5)?["id"], "last")
    }

    // MARK: Reading lines

    func testLinesAreReadOneAtATimeAndLongOnesAreSkipped() throws {
        var ends: [Int32] = [0, 0]
        XCTAssertEqual(pipe(&ends), 0)
        defer { close(ends[0]) }
        let long = String(repeating: "x", count: 100)
        let input = "one\ntwo\r\n\n\(long)\nafter\n\(long)\(long)\nlast without a newline"
        try Wire.writeAll(Data(input.utf8), to: ends[1])
        close(ends[1])

        var reader = LineReader(descriptor: ends[0], maximumLength: 32)
        var seen: [String] = []
        while let line = reader.next() {
            switch line {
            case .text(let bytes): seen.append(String(decoding: bytes, as: UTF8.self))
            case .tooLong: seen.append("<too long>")
            }
        }
        XCTAssertEqual(seen, ["one", "two", "", "<too long>", "after", "<too long>", "last without a newline"])
        XCTAssertNil(reader.next())
    }

    func testALongLineThatArrivesInPiecesIsSkippedToo() throws {
        var ends: [Int32] = [0, 0]
        XCTAssertEqual(pipe(&ends), 0)
        defer { close(ends[0]) }
        let writer = ends[1]
        Thread.detachNewThread {
            // More than a pipe holds, so the reader sees it in pieces.
            let piece = Data(repeating: UInt8(ascii: "y"), count: 50_000)
            for _ in 0..<6 { try? Wire.writeAll(piece, to: writer) }
            try? Wire.writeAll(Data("\nsmall\n".utf8), to: writer)
            close(writer)
        }
        var reader = LineReader(descriptor: ends[0], maximumLength: 100_000)
        var seen: [String] = []
        while let line = reader.next() {
            switch line {
            case .text(let bytes): seen.append(String(decoding: bytes, as: UTF8.self))
            case .tooLong: seen.append("<too long>")
            }
        }
        XCTAssertEqual(seen, ["<too long>", "small"])
    }
}
