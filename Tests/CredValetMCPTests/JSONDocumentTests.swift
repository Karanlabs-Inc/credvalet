import XCTest
@testable import CredValetMCP

/// Changes to a settings file that is not credvalet's. One place changes, and
/// the rest of the file stays as it was, byte for byte.
final class JSONDocumentTests: XCTestCase {
    private let handler: JSON = ["type": "command", "command": "/opt/credvalet hook paste-guard --agent claude", "timeout": 10]

    private func isOurs(_ command: String) -> Bool {
        command.hasSuffix("hook paste-guard --agent claude")
    }

    private func install(in text: String?, _ handler: JSON? = nil) throws -> String? {
        try HookSettings.install(handler ?? self.handler, event: "UserPromptSubmit", in: text, isOurs: isOurs)
    }

    private func remove(from text: String) throws -> String? {
        try HookSettings.remove(event: "UserPromptSubmit", from: text, isOurs: isOurs)
    }

    // MARK: - A list of hooks

    func testAFileThatIsNotThereIsWrittenWhole() throws {
        let expected = """
            {
              "hooks": {
                "UserPromptSubmit": [
                  {
                    "hooks": [
                      {
                        "type": "command",
                        "command": "/opt/credvalet hook paste-guard --agent claude",
                        "timeout": 10
                      }
                    ]
                  }
                ]
              }
            }

            """
        XCTAssertEqual(try install(in: nil), expected)
        XCTAssertEqual(try install(in: ""), expected)
        XCTAssertEqual(try install(in: " \n"), expected)
    }

    func testOneMemberIsAddedAndNothingElseMoves() throws {
        let original = """
            {
              "model": "opus",
              "permissions": {
                "allow": ["Bash(ls:*)"]
              },
              "env": {"A": "1"}
            }

            """
        let changed = try XCTUnwrap(install(in: original))
        XCTAssertEqual(changed, """
            {
              "model": "opus",
              "permissions": {
                "allow": ["Bash(ls:*)"]
              },
              "env": {"A": "1"},
              "hooks": {
                "UserPromptSubmit": [
                  {
                    "hooks": [
                      {
                        "type": "command",
                        "command": "/opt/credvalet hook paste-guard --agent claude",
                        "timeout": 10
                      }
                    ]
                  }
                ]
              }
            }

            """)
        XCTAssertNil(try install(in: changed), "a second run has nothing to add")
        XCTAssertEqual(try remove(from: changed), original)
    }

    func testTheFilesOwnIndentationIsUsed() throws {
        let fourSpaces = "{\n    \"a\": 1\n}\n"
        let wide = try XCTUnwrap(install(in: fourSpaces))
        XCTAssertTrue(wide.hasPrefix("{\n    \"a\": 1,\n    \"hooks\": {\n        \"UserPromptSubmit\": [\n            {\n"), wide)
        XCTAssertEqual(try remove(from: wide), fourSpaces)

        let tabs = "{\n\t\"a\": 1\n}\n"
        let tabbed = try XCTUnwrap(install(in: tabs))
        XCTAssertTrue(tabbed.hasPrefix("{\n\t\"a\": 1,\n\t\"hooks\": {\n\t\t\"UserPromptSubmit\": [\n\t\t\t{\n"), tabbed)
        XCTAssertEqual(try remove(from: tabbed), tabs)

        let windows = "{\r\n  \"a\": 1\r\n}\r\n"
        let returned = try XCTUnwrap(install(in: windows))
        XCTAssertFalse(returned.replacingOccurrences(of: "\r\n", with: "").contains("\n"), "every line should end the way the file's lines do")
        XCTAssertEqual(try remove(from: returned), windows)
    }

    func testAFileOnOneLineStaysOnOneLine() throws {
        let original = #"{"a":1}"#
        let changed = try XCTUnwrap(install(in: original))
        XCTAssertEqual(
            changed,
            #"{"a":1, "hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "/opt/credvalet hook paste-guard --agent claude", "timeout": 10}]}]}}"#)
        XCTAssertEqual(try remove(from: changed), original)

        let empty = "{}\n"
        let filled = try XCTUnwrap(install(in: empty))
        XCTAssertEqual(try JSON.parse(filled)["hooks"]?["UserPromptSubmit"]?.array?.count, 1)
        XCTAssertEqual(try remove(from: filled), empty)
    }

    func testItJoinsTheHooksThatAreThere() throws {
        let original = """
            {
              "hooks": {
                "PreToolUse": [
                  {
                    "matcher": "Bash",
                    "hooks": [
                      { "type": "command", "command": "~/bin/check.sh" }
                    ]
                  }
                ]
              }
            }
            """
        let changed = try XCTUnwrap(install(in: original))
        XCTAssertEqual(changed, """
            {
              "hooks": {
                "PreToolUse": [
                  {
                    "matcher": "Bash",
                    "hooks": [
                      { "type": "command", "command": "~/bin/check.sh" }
                    ]
                  }
                ],
                "UserPromptSubmit": [
                  {
                    "hooks": [
                      {
                        "type": "command",
                        "command": "/opt/credvalet hook paste-guard --agent claude",
                        "timeout": 10
                      }
                    ]
                  }
                ]
              }
            }
            """)
        XCTAssertEqual(try remove(from: changed), original)
    }

    func testItJoinsAnEventThatHasHooksAlready() throws {
        let original = """
            {
              "hooks": {
                "UserPromptSubmit": [
                  {
                    "hooks": [
                      {"type": "command", "command": "~/bin/log-prompt.sh"}
                    ]
                  }
                ]
              }
            }
            """
        let changed = try XCTUnwrap(install(in: original))
        XCTAssertEqual(changed, """
            {
              "hooks": {
                "UserPromptSubmit": [
                  {
                    "hooks": [
                      {"type": "command", "command": "~/bin/log-prompt.sh"}
                    ]
                  },
                  {
                    "hooks": [
                      {
                        "type": "command",
                        "command": "/opt/credvalet hook paste-guard --agent claude",
                        "timeout": 10
                      }
                    ]
                  }
                ]
              }
            }
            """)
        XCTAssertNil(try install(in: changed))
        XCTAssertEqual(try remove(from: changed), original)
    }

    func testACommandThatMovedIsCorrectedInPlace() throws {
        let installed = try XCTUnwrap(install(in: "{\n  \"a\": 1\n}\n"))
        let moved: JSON = ["type": "command", "command": "/usr/local/bin/credvalet hook paste-guard --agent claude", "timeout": 10]
        let corrected = try XCTUnwrap(install(in: installed, moved))
        XCTAssertEqual(corrected, installed.replacingOccurrences(of: "/opt/credvalet", with: "/usr/local/bin/credvalet"))
        XCTAssertNil(try install(in: corrected, moved))
        // One entry, not two.
        XCTAssertEqual(try JSON.parse(corrected)["hooks"]?["UserPromptSubmit"]?.array?.count, 1)
    }

    func testRemovingTakesOnlyWhatIsOurs() throws {
        // In a group with somebody else's hook: theirs stays where it is.
        let shared = """
            {
              "hooks": {
                "UserPromptSubmit": [
                  {
                    "hooks": [
                      {"type": "command", "command": "/opt/credvalet hook paste-guard --agent claude"},
                      {"type": "command", "command": "~/bin/log-prompt.sh"}
                    ]
                  }
                ]
              },
              "model": "opus"
            }
            """
        XCTAssertEqual(try remove(from: shared), """
            {
              "hooks": {
                "UserPromptSubmit": [
                  {
                    "hooks": [
                      {"type": "command", "command": "~/bin/log-prompt.sh"}
                    ]
                  }
                ]
              },
              "model": "opus"
            }
            """)

        let last = #"{"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "a"}, {"type": "command", "command": "/opt/credvalet hook paste-guard --agent claude"}]}]}}"#
        XCTAssertEqual(try remove(from: last), #"{"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "a"}]}]}}"#)

        // The event goes when it is empty, and the other events stay.
        let otherEvents = #"{"hooks": {"Stop": [], "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "/opt/credvalet hook paste-guard --agent claude"}]}]}}"#
        XCTAssertEqual(try remove(from: otherEvents), #"{"hooks": {"Stop": []}}"#)

        // Put in twice by hand: both go.
        let twice = #"{"hooks": {"UserPromptSubmit": [{"hooks": [{"command": "/opt/credvalet hook paste-guard --agent claude"}]}, {"hooks": [{"command": "/x/credvalet hook paste-guard --agent claude"}]}]}, "a": 1}"#
        XCTAssertEqual(try remove(from: twice), #"{"a": 1}"#)

        // Nothing of ours: nothing to do.
        XCTAssertNil(try remove(from: #"{"hooks": {"UserPromptSubmit": [{"hooks": [{"type": "command", "command": "a"}]}]}}"#))
        XCTAssertNil(try remove(from: "{}"))
        XCTAssertNil(try remove(from: "[]"))
    }

    func testWhatHeldOnlyOurHookIsLeftEmpty() throws {
        let installed = try XCTUnwrap(install(in: nil))
        let removed = try XCTUnwrap(remove(from: installed))
        XCTAssertEqual(removed, "{}\n")
        XCTAssertTrue(HookSettings.isEmptyObject(removed))
        XCTAssertFalse(HookSettings.isEmptyObject(#"{"a":1}"#))
        XCTAssertFalse(HookSettings.isEmptyObject("[]"))
        XCTAssertFalse(HookSettings.isEmptyObject("not json"))
    }

    func testAFileItCannotBeSureOfIsRefused() {
        // Some agents accept comments and trailing commas. A strict reader
        // cannot place a change in such a file, so it makes none.
        for text in ["{\n  // mine\n  \"a\": 1\n}", "{\"a\": 1,}", "{\"a\": 1", "nonsense"] {
            XCTAssertThrowsError(try install(in: text), text) { XCTAssertTrue($0 is JSONParseError, "\($0)") }
            XCTAssertThrowsError(try remove(from: text), text) { XCTAssertTrue($0 is JSONParseError, "\($0)") }
        }
        let shapes: [(String, String)] = [
            ("[]", "it does not hold a JSON object"),
            (#"{"hooks": []}"#, "its \"hooks\" is not an object"),
            (#"{"hooks": {"UserPromptSubmit": {}}}"#, "its \"hooks.UserPromptSubmit\" is not a list"),
        ]
        for (text, message) in shapes {
            XCTAssertThrowsError(try install(in: text), text) { error in
                XCTAssertEqual((error as? HookSettings.ShapeError)?.description, message)
            }
        }
    }

    // MARK: - The document underneath

    func testAddingAndRemovingByPath() throws {
        var document = try JSONDocument("{\n  \"list\": [\n    1,\n    2\n  ],\n  \"inline\": [1, 2],\n  \"none\": []\n}")
        try document.append(3, toArrayAt: [.key("list")])
        try document.append(3, toArrayAt: [.key("inline")])
        try document.append("x", toArrayAt: [.key("none")])
        XCTAssertEqual(document.text, "{\n  \"list\": [\n    1,\n    2,\n    3\n  ],\n  \"inline\": [1, 2, 3],\n  \"none\": [\n    \"x\"\n  ]\n}")

        try document.remove(at: [.key("list"), .index(0)])
        try document.remove(at: [.key("inline"), .index(1)])
        try document.remove(at: [.key("none"), .index(0)])
        XCTAssertEqual(document.text, "{\n  \"list\": [\n    2,\n    3\n  ],\n  \"inline\": [1, 3],\n  \"none\": []\n}")

        try document.set(["a": true], at: [.key("inline")])
        XCTAssertEqual(document.node(at: [.key("inline"), .key("a")])?.json, true)
        try document.remove(at: [.key("inline")])
        XCTAssertEqual(document.text, "{\n  \"list\": [\n    2,\n    3\n  ],\n  \"none\": []\n}")

        try document.add("last", ["k": nil], toObjectAt: [])
        XCTAssertEqual(document.text, "{\n  \"list\": [\n    2,\n    3\n  ],\n  \"none\": [],\n  \"last\": {\n    \"k\": null\n  }\n}")
        try document.remove(at: [.key("last")])
        try document.remove(at: [.key("list")])
        try document.remove(at: [.key("none")])
        XCTAssertEqual(document.text, "{}")
    }

    func testWhatIsNotThereCannotBeChanged() throws {
        var document = try JSONDocument(#"{"list": [1], "text": "x"}"#)
        XCTAssertThrowsError(try document.remove(at: [.key("missing")]))
        XCTAssertThrowsError(try document.remove(at: [.key("list"), .index(9)]))
        XCTAssertThrowsError(try document.remove(at: [.key("text"), .index(0)]))
        XCTAssertThrowsError(try document.remove(at: []))
        XCTAssertThrowsError(try document.append(1, toArrayAt: [.key("missing")]))
        XCTAssertThrowsError(try document.append(1, toArrayAt: [.key("text")]))
        XCTAssertThrowsError(try document.add("k", 1, toObjectAt: [.key("list")]))
        XCTAssertThrowsError(try document.set(1, at: [.key("missing")]))
        XCTAssertEqual(document.text, #"{"list": [1], "text": "x"}"#, "a change that is refused leaves the text alone")
        XCTAssertNil(document.node(at: [.key("list"), .index(3)]))
        XCTAssertEqual(document.node(at: [.key("list"), .index(0)])?.json, 1)
    }

    func testNamesAndValuesAreWrittenAsJSON() throws {
        var document = try JSONDocument("{\n  \"a\": 1\n}")
        try document.add("quote \" and \\ and\nline", .string("tab\there \u{1B}[31m é"), toObjectAt: [])
        let parsed = try JSON.parse(document.text)
        XCTAssertEqual(parsed["quote \" and \\ and\nline"], .string("tab\there \u{1B}[31m é"))
        XCTAssertEqual(document.text.split(separator: "\n").count, 4, "a line break in a name must not break the line")
    }
}
