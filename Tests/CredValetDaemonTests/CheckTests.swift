import XCTest
import CredValetCore
@testable import CredValetDaemon

/// `check` says what a use would come to without doing it. What it says
/// has to be what the use itself comes to: an "ask" or an "allow" for a
/// use the daemon is going to refuse sends an agent down a road that ends
/// in an error.
final class CheckTests: XCTestCase {
    private var harness: Harness!
    private let host = "https://api.check.example"

    override func setUpWithError() throws {
        harness = try Harness(sshAgent: true, proxy: true)
    }

    override func tearDown() {
        harness.stop()
    }

    private func check(_ use: SecretUse, _ ref: String?, url: String? = nil, method: String? = nil) throws -> Check.Reply {
        try harness.call(Check(ref: try ref.map { try Ref($0) }, use: use, method: method, url: url))
    }

    /// A record without hosts and a recipe is not used for requests,
    /// whoever approves. The request fails, and so `check` says "deny".
    func testARecordThatCannotBeSentInRequestsIsRefusedForThem() throws {
        try harness.add("demo/nohosts")
        try harness.add("demo/hostsonly", hosts: [host])

        for (ref, url) in [("demo/nohosts", nil), ("demo/nohosts", host + "/v1"), ("demo/hostsonly", host + "/v1")] {
            let http = try check(.http, ref, url: url)
            XCTAssertEqual(http.decision, "deny", "\(ref) \(url ?? "")")
            XCTAssertTrue(http.reason?.contains("cannot be used for HTTP requests: it needs hosts and an auth recipe") ?? false, http.reason ?? "")
            XCTAssertEqual(http.ref?.path, ref)
            let proxy = try check(.proxy, ref, url: url)
            XCTAssertEqual(proxy.decision, "deny", "\(ref) \(url ?? "")")
            XCTAssertTrue(proxy.reason?.contains("cannot be used through the proxy") ?? false, proxy.reason ?? "")
        }
        // What the request itself says.
        let message = assertFails(.invalid) {
            try harness.call(HTTPCall(ref: try Ref("demo/hostsonly"), method: "GET", url: host + "/v1"))
        }
        XCTAssertTrue(message.contains("cannot be used for HTTP requests: it needs hosts and an auth recipe"), message)
        XCTAssertTrue(harness.approver.requests.filter { $0.kind != .change }.isEmpty, "nobody is asked about a use that cannot be")

        // One that can be is asked about, as before.
        try harness.add("demo/whole", hosts: [host], auth: .bearer)
        XCTAssertEqual(try check(.http, "demo/whole", url: host + "/v1").decision, "ask")
        XCTAssertEqual(try check(.http, "demo/whole").decision, "ask")
        XCTAssertEqual(try check(.proxy, "demo/whole").decision, "ask")
    }

    /// A key that is not an SSH key signs nothing.
    func testOnlyAServerOrAnSSHKeyIsCheckedForSSH() throws {
        try harness.add("demo/api", level: .open)
        let api = try check(.ssh, "demo/api")
        XCTAssertEqual(api.decision, "deny")
        XCTAssertEqual(api.reason, "demo/api is not a server or an SSH key")
        assertFails(.invalid) { try harness.call(SSHInfo(ref: try Ref("demo/api"))) }

        _ = try harness.call(Add(
            record: RecordDraft(ref: try Ref("keys/box")),
            secrets: [SecretInput(field: "privateKey", source: .generateSSHKey)]))
        XCTAssertEqual(try check(.ssh, "keys/box").decision, "ask")

        // For a server it is the key that is asked about.
        _ = try harness.call(Add(record: RecordDraft(
            ref: try Ref("servers/box"), kind: .server,
            fields: ["host": "203.0.113.7", "key": "credvalet://keys/box"], level: .open)))
        let server = try check(.ssh, "servers/box")
        XCTAssertEqual(server.decision, "ask")
        XCTAssertEqual(server.ref?.path, "servers/box")
        var changes = RecordChanges()
        changes.level = .open
        _ = try harness.call(Edit(ref: try Ref("keys/box"), changes: changes))
        XCTAssertEqual(try check(.ssh, "servers/box").decision, "allow")

        _ = try harness.call(Add(record: RecordDraft(
            ref: try Ref("servers/lost"), kind: .server, fields: ["host": "203.0.113.8", "key": "credvalet://keys/gone"])))
        XCTAssertEqual(try check(.ssh, "servers/lost").decision, "deny")
        // A URL says nothing about a signature.
        XCTAssertEqual(try check(.ssh, "keys/box", url: "https://elsewhere.example/").decision, "allow")
    }

    /// A command that is handed the value makes its requests itself, so a
    /// URL does not change what is said about handing it over.
    func testAURLIsNotLookedAtForACommandThatIsHandedTheValue() throws {
        try harness.add("demo/nohosts")
        XCTAssertEqual(try check(.environment, "demo/nohosts").decision, "ask")
        let withURL = try check(.environment, "demo/nohosts", url: "https://anywhere.example/v1", method: "DELETE")
        XCTAssertEqual(withURL.decision, "ask")
        XCTAssertEqual(withURL.reason, "demo/nohosts needs approval")

        // A server record has nothing to hand over.
        _ = try harness.call(Add(record: RecordDraft(ref: try Ref("servers/bare"), kind: .server, fields: ["host": "203.0.113.9"])))
        XCTAssertEqual(try check(.environment, "servers/bare").decision, "deny")
    }
}
