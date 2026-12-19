import XCTest
import CredValetCore
@testable import CredValetMCP

/// The hook that stops a prompt with a secret in it. Each agent sends the
/// prompt the same way and wants its answer in words of its own.
final class PasteGuardTests: XCTestCase {
    private func input(_ prompt: String, extra: [JSON.Member] = []) -> Data {
        let members = [JSON.Member("session_id", "abc123"), JSON.Member("hook_event_name", "UserPromptSubmit")]
            + extra + [JSON.Member("prompt", .string(prompt))]
        return Data(JSON.object(members).serialized().utf8)
    }

    private func check(_ prompt: String, _ agent: Agent = .claude) -> PasteGuard.Verdict {
        PasteGuard.check(input: input(prompt), agent: agent)
    }

    func testAnOrdinaryPromptGoesThroughInSilence() {
        let prompts = [
            "please refactor the login view",
            "use credvalet://myapp/stripe to list the customers",
            "why does commit 3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39 fail?",
            "set STRIPE_API_KEY=<your key> in the example file",
            "",
        ]
        for prompt in prompts {
            // Claude Code and Codex hand whatever a hook prints to the
            // model, so nothing may be printed.
            XCTAssertEqual(check(prompt, .claude), PasteGuard.Verdict(blocked: false, output: "", note: nil), prompt)
            XCTAssertEqual(check(prompt, .codex), PasteGuard.Verdict(blocked: false, output: "", note: nil), prompt)
            // Gemini CLI wants an answer every time.
            XCTAssertEqual(check(prompt, .gemini), PasteGuard.Verdict(blocked: false, output: #"{"decision":"allow"}"#, note: nil), prompt)
        }
    }

    func testAPromptWithASecretIsStoppedInEachAgentsOwnWords() throws {
        let token = Fixture.gitHubToken
        let prompt = "use this for github: \(token) and push"

        let claude = check(prompt, .claude)
        XCTAssertTrue(claude.blocked)
        let claudeReply = try JSON.parse(claude.output)
        XCTAssertEqual(claudeReply.members?.map(\.key), ["decision", "reason", "hookSpecificOutput"])
        XCTAssertEqual(claudeReply["decision"], "block")
        // Without this Claude Code shows the prompt again under the message.
        XCTAssertEqual(claudeReply["hookSpecificOutput"], ["hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": true])

        let codex = check(prompt, .codex)
        XCTAssertTrue(codex.blocked)
        let codexReply = try JSON.parse(codex.output)
        XCTAssertEqual(codexReply.members?.map(\.key), ["decision", "reason"])
        XCTAssertEqual(codexReply["decision"], "block")

        let gemini = check(prompt, .gemini)
        XCTAssertTrue(gemini.blocked)
        let geminiReply = try JSON.parse(gemini.output)
        XCTAssertEqual(geminiReply.members?.map(\.key), ["decision", "reason"])
        XCTAssertEqual(geminiReply["decision"], "deny")

        for verdict in [claude, codex, gemini] {
            // One JSON object and nothing around it.
            XCTAssertFalse(verdict.output.contains("\n"))
            XCTAssertFalse(verdict.output.contains(token), "the answer repeated the secret")
            XCTAssertFalse(verdict.output.contains(String(token.dropFirst(4).prefix(12))), "the answer repeated part of the secret")
            let reason = try XCTUnwrap(try JSON.parse(verdict.output)["reason"]?.string)
            XCTAssertTrue(reason.hasPrefix("credvalet stopped this message: it has what looks like a secret in it."), reason)
            XCTAssertTrue(reason.contains("  - GitHub token (ghp_…, 40 characters)"), reason)
            XCTAssertTrue(reason.contains("It was not sent to the model."), reason)
            XCTAssertTrue(reason.contains("credvalet add <app>/<name> --clipboard"), reason)
            XCTAssertTrue(reason.contains("credvalet://<app>/<name>"), reason)
            XCTAssertTrue(reason.contains("may still keep what you typed in its history files"), reason)
            XCTAssertTrue(reason.contains("credvalet-allow as its first or last word"), reason)
        }
    }

    func testEverythingFoundIsNamedUpToAPoint() throws {
        let tokens = (1...6).map { "ghp_" + Fixture.body(36, seed: UInt64($0)) }
        let two = try XCTUnwrap(try JSON.parse(check(tokens.prefix(2).joined(separator: " and ")).output)["reason"]?.string)
        XCTAssertEqual(two.components(separatedBy: "  - GitHub token").count - 1, 2)
        XCTAssertFalse(two.contains("and more"))

        let many = check(tokens.joined(separator: "\n"))
        let reason = try XCTUnwrap(try JSON.parse(many.output)["reason"]?.string)
        XCTAssertEqual(reason.components(separatedBy: "  - GitHub token").count - 1, PasteGuard.listed)
        XCTAssertTrue(reason.contains("  - and more"), reason)
        for token in tokens { XCTAssertFalse(many.output.contains(token)) }
    }

    func testOtherKindsOfSecretAreNamedByKind() throws {
        let password = Fixture.body(28, seed: 9)
        let verdict = check("the db is at postgres://admin:\(password)@db.internal.example.com/app, please migrate")
        XCTAssertTrue(verdict.blocked)
        let reason = try XCTUnwrap(try JSON.parse(verdict.output)["reason"]?.string)
        XCTAssertTrue(reason.contains("password inside a URL"), reason)
        XCTAssertFalse(verdict.output.contains(password))

        let value = Fixture.body(40, seed: 11)
        let assignment = check("here is my .env\nDATABASE_URL=postgres://localhost/app\nSESSION_SECRET=\(value)\nPORT=3000")
        XCTAssertTrue(assignment.blocked)
        let second = try XCTUnwrap(try JSON.parse(assignment.output)["reason"]?.string)
        XCTAssertTrue(second.contains("SESSION_SECRET=…"), second)
        XCTAssertFalse(assignment.output.contains(value))
    }

    func testPastedTextIsReadLikeTheRest() {
        // Claude Code hands pasted text over between marker lines.
        let prompt = """
            can you fix my config?
            <pasted_content id="a1b2">
            export GITHUB_TOKEN=\(Fixture.gitHubToken)
            </pasted_content id="a1b2">
            """
        XCTAssertTrue(check(prompt).blocked)
    }

    func testThePersonCanOverruleItAtEitherEnd() {
        let token = Fixture.gitHubToken
        let overruled = [
            "credvalet-allow this is a revoked token from the docs: \(token)",
            "this is a revoked token from the docs: \(token) credvalet-allow",
            "  CREDVALET-ALLOW: \(token)",
            "\(token)\n`credvalet-allow`.\n",
        ]
        for prompt in overruled {
            let verdict = check(prompt)
            XCTAssertFalse(verdict.blocked, prompt)
            XCTAssertEqual(verdict.output, "", prompt)
            XCTAssertEqual(verdict.note, "the prompt has a secret in it and was let through, because it says credvalet-allow")
            XCTAssertEqual(check(prompt, .gemini).output, #"{"decision":"allow"}"#)
        }

        // In the middle it does not count: the message that stops a
        // prompt names the word, and people paste messages back in.
        let pastedBack = """
            what does this mean? "Not a secret? Send the message again with credvalet-allow as its first or last word."
            my key is \(token) by the way
            """
        XCTAssertTrue(check(pastedBack).blocked)
        XCTAssertTrue(check("credvalet-allowed \(token)").blocked, "another word that starts the same way")
        XCTAssertTrue(check("not-credvalet-allow \(token)").blocked)

        // Without a secret the word means nothing and nothing is noted.
        XCTAssertEqual(check("credvalet-allow hello"), PasteGuard.Verdict(blocked: false, output: "", note: nil))
    }

    func testInputItCannotReadIsLetThroughAndSaidSo() {
        let unreadable: [(Data, String)] = [
            (Data("not json".utf8), "the hook input was not a JSON object, so the prompt was not checked"),
            (Data(), "the hook input was not a JSON object, so the prompt was not checked"),
            (Data("[1, 2]".utf8), "the hook input was not a JSON object, so the prompt was not checked"),
            (Data([0xFF, 0xFE, 0x00]), "the hook input was not a JSON object, so the prompt was not checked"),
            (Data(#"{"session_id": "x"}"#.utf8), "the hook input had no prompt in it, so nothing was checked"),
            (Data(#"{"prompt": 12}"#.utf8), "the hook input had no prompt in it, so nothing was checked"),
            (Data(#"{"prompt": null}"#.utf8), "the hook input had no prompt in it, so nothing was checked"),
        ]
        for (data, note) in unreadable {
            XCTAssertEqual(PasteGuard.check(input: data, agent: .claude), PasteGuard.Verdict(blocked: false, output: "", note: note))
            XCTAssertEqual(PasteGuard.check(input: data, agent: .gemini).output, #"{"decision":"allow"}"#)
        }
    }

    func testOnlyThePromptIsRead() {
        // Other fields of the hook's input are the agent's business. A
        // path that happens to look like a token must not stop anything.
        let data = input("list my repositories", extra: [JSON.Member("transcript_path", .string("/tmp/" + Fixture.gitHubToken + ".jsonl"))])
        XCTAssertFalse(PasteGuard.check(input: data, agent: .claude).blocked)
    }

    func testALongPromptIsCheckedToItsEnd() {
        let padding = String(repeating: "lorem ipsum dolor sit amet, consectetur adipiscing elit. ", count: 20_000)
        let prompt = padding + "\nAWS_SECRET=" + Fixture.body(40, seed: 3) + "\n"
        XCTAssertGreaterThan(prompt.utf8.count, 1_000_000)
        let started = Date()
        XCTAssertTrue(check(prompt).blocked)
        XCTAssertLessThan(Date().timeIntervalSince(started), 5, "a hook that is slow on every prompt gets switched off")
    }

    func testTheArgumentsAnAgentRunsItWith() {
        XCTAssertEqual(PasteGuard.arguments(for: .claude), ["hook", "paste-guard", "--agent", "claude"])
        XCTAssertEqual(PasteGuard.arguments(for: .gemini), ["hook", "paste-guard", "--agent", "gemini"])
        XCTAssertEqual(Agent.withPromptHook, [.claude, .codex, .gemini])
        XCTAssertEqual(PasteGuard.overrideWord, "credvalet-allow")
    }
}
