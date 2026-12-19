import XCTest
@testable import CredValetMCP

/// The JSON reader and writer the server and the setup both stand on. It
/// keeps what Foundation's drops: member order, the text of numbers, and
/// where each value stood.
final class JSONTests: XCTestCase {
    private func parse(_ text: String) throws -> JSON {
        try JSON.parse(text)
    }

    func testMembersKeepTheirOrderAndNumbersTheirText() throws {
        let text = #"{"zeta":1,"alpha":2.50,"mid":1e9,"id":12345678901234567890,"neg":-0.0,"list":[3,2,1],"nested":{"b":true,"a":null}}"#
        let value = try parse(text)
        XCTAssertEqual(value.serialized(), text)
        XCTAssertEqual(value.members?.map(\.key), ["zeta", "alpha", "mid", "id", "neg", "list", "nested"])
        XCTAssertEqual(value["alpha"], .number("2.50"))
        XCTAssertEqual(value["id"]?.serialized(), "12345678901234567890")
        // The first of two members with one name is the one that is read.
        XCTAssertEqual(try parse(#"{"a":1,"a":2}"#)["a"], 1)
        XCTAssertEqual(try parse(#"{"a":1,"a":2}"#).serialized(), #"{"a":1,"a":2}"#)
    }

    func testStringsAreReadAsWritten() throws {
        XCTAssertEqual(try parse(#""plain""#), "plain")
        XCTAssertEqual(try parse(#""a\"b\\c\/d\b\f\n\r\t""#).string, "a\"b\\c/d\u{08}\u{0C}\n\r\t")
        XCTAssertEqual(try parse(#""\u00e9\u00E9é""#).string, "ééé")
        XCTAssertEqual(try parse(#""\ud83d\ude00""#).string, "😀")
        XCTAssertEqual(try parse("\"😀 ünï\"").string, "😀 ünï")
        // Half a surrogate pair is not a character.
        XCTAssertEqual(try parse(#""\ud83d""#).string, "\u{FFFD}")
        XCTAssertEqual(try parse(#""\ud83dx""#).string, "\u{FFFD}x")
        XCTAssertEqual(try parse(#""\ude00""#).string, "\u{FFFD}")
        XCTAssertEqual(try parse(#""\ud83d\u0041""#).string, "\u{FFFD}A")
        XCTAssertEqual(try parse(#""""#).string, "")
    }

    func testWhatIsWrittenIsOneLineAndReadsBackTheSame() throws {
        let awkward = "line one\nline two\r\ttab \"quoted\" back\\slash \u{0}\u{1}\u{1F}\u{7F}\u{2028}\u{2029} 😀 é"
        let written = JSON.string(awkward).serialized()
        for scalar in written.unicodeScalars {
            XCTAssertFalse(scalar.value < 0x20 || scalar.value == 0x7F || scalar.value == 0x2028 || scalar.value == 0x2029,
                           "a raw control character in \(written.debugDescription)")
        }
        XCTAssertEqual(try parse(written).string, awkward)
        // Foundation agrees about what it says.
        let viaFoundation = try JSONSerialization.jsonObject(with: Data(written.utf8), options: [.fragmentsAllowed]) as? String
        XCTAssertEqual(viaFoundation, awkward)

        let value: JSON = ["text": .string(awkward), "list": [1, "two", nil, true, ["deep": [false]]], "empty": [:], "none": []]
        XCTAssertFalse(value.serialized().contains("\n"))
        XCTAssertEqual(try parse(value.serialized()), value)
        XCTAssertEqual(try parse(value.serialized(.oneLine)), value)
        XCTAssertEqual(try parse(value.serialized(.pretty(indent: "", unit: "  "))), value)
    }

    func testFoundationReadsTheSameThing() throws {
        let documents = [
            #"{"a":[1,2,{"b":"c"}],"d":-12.5e-3,"e":"\u00fc\n","f":null,"g":true,"h":{}}"#,
            #"[[],[[]],{"":""},0,-0,1E5,"\ud83d\ude00"]"#,
            #"  {  "spaced"  :  [ 1 , 2 ]  }  "#,
        ]
        for document in documents {
            let mine = try parse(document).serialized()
            let expected = try JSONSerialization.jsonObject(with: Data(document.utf8)) as? NSObject
            let actual = try JSONSerialization.jsonObject(with: Data(mine.utf8)) as? NSObject
            XCTAssertEqual(actual, expected, document)
        }
    }

    func testWhatIsNotJSONIsRefused() {
        let wrong = [
            "", "   ", "{", "}", "[", "]", "{\"a\":1,}", "[1,]", "[,1]", "{'a':1}", "{a:1}", "// note\n{}", "{} // note",
            "/* note */ {}", "{\"a\":01}", "1.", ".5", "-", "+1", "1e", "1e+", "0x10", "\"open", "\"bad \\x escape\"",
            "\"\\u12G4\"", "\"\\u12\"", "tru", "nul", "True", "NaN", "Infinity", "{} {}", "{\"a\" 1}", "{\"a\":}", "[1 2]",
            "\"tab\tinside\"", "\"line\ninside\"", "{\"a\":1}]", "[1}", "{\"a\":[}",
        ]
        for text in wrong {
            XCTAssertThrowsError(try parse(text), "should not parse: \(text.debugDescription)") { error in
                XCTAssertTrue(error is JSONParseError, "\(error)")
            }
        }
        // Bytes that are not text at all.
        XCTAssertThrowsError(try JSON.parse(Data([0xFF, 0xFE, 0x7B, 0x7D])))
        XCTAssertThrowsError(try JSON.parse(Data([0x00])))

        // The error says where.
        XCTAssertThrowsError(try parse(#"{"a": 1, "b": }"#)) { error in
            XCTAssertEqual((error as? JSONParseError)?.offset, 14)
            XCTAssertEqual("\(error)", "unexpected character at byte 14")
        }
    }

    func testWhiteSpaceAndAByteOrderMarkAreFine() throws {
        XCTAssertEqual(try JSON.parse(Data([0xEF, 0xBB, 0xBF] + Array("\r\n\t {\"a\": 1}\n".utf8))), ["a": 1])
        XCTAssertEqual(try parse(" [ ] "), [])
        XCTAssertEqual(try parse("\n{\n}\n"), [:])
        XCTAssertEqual(try parse("0"), JSON.number("0"))
        XCTAssertEqual(try parse("null"), JSON.null)
    }

    func testDeepNestingIsRefusedAndDoesNotCrash() throws {
        let deepest = String(repeating: "[", count: JSONParser.maximumDepth) + String(repeating: "]", count: JSONParser.maximumDepth)
        XCTAssertNoThrow(try parse(deepest))
        let tooDeep = "[" + deepest + "]"
        XCTAssertThrowsError(try parse(tooDeep)) { error in
            XCTAssertEqual((error as? JSONParseError)?.message, "nested too deeply")
        }
        XCTAssertThrowsError(try parse(String(repeating: "[", count: 200_000)))
        XCTAssertThrowsError(try parse(String(repeating: "{\"a\":", count: 200_000)))
    }

    func testNumbers() throws {
        XCTAssertEqual(try parse("2").int, 2)
        XCTAssertEqual(try parse("-17").int, -17)
        XCTAssertEqual(try parse("2.0").int, 2)
        XCTAssertEqual(try parse("2e3").int, 2000)
        XCTAssertNil(try parse("2.5").int)
        XCTAssertNil(try parse("1e40").int)
        XCTAssertNil(try parse("\"2\"").int)
        XCTAssertEqual(try parse("2.5").double, 2.5)
        XCTAssertEqual(try parse("-1e-2").double, -0.01)
        XCTAssertNil(try parse("1e999").double, "not a number a computer can hold")
        XCTAssertEqual(JSON.number(42), .number("42"))
        XCTAssertEqual(JSON.number(42).serialized(), "42")
    }

    func testTheThreeWaysOfWriting() {
        let value: JSON = ["name": "credvalet", "list": [1, ["a": true]], "empty": [:], "none": []]
        XCTAssertEqual(value.serialized(), #"{"name":"credvalet","list":[1,{"a":true}],"empty":{},"none":[]}"#)
        XCTAssertEqual(value.serialized(.oneLine), #"{"name": "credvalet", "list": [1, {"a": true}], "empty": {}, "none": []}"#)
        XCTAssertEqual(value.serialized(.pretty(indent: "", unit: "  ")), """
        {
          "name": "credvalet",
          "list": [
            1,
            {
              "a": true
            }
          ],
          "empty": {},
          "none": []
        }
        """)
        // Indented further, as when it is put inside a file that already
        // has some depth. The first line is not indented: it follows a key.
        XCTAssertEqual(JSON.array(["x"]).serialized(.pretty(indent: "\t\t", unit: "\t")), "[\n\t\t\t\"x\"\n\t\t]")
    }

    func testEveryValueKnowsWhereItStood() throws {
        let text = "{\n  \"first\": [1, {\"in\": \"é\"}],\n  \"second\" : \"x\\ny\" ,\n  \"third\": {}\n}\n"
        let bytes = Array(text.utf8)
        let root = try JSONParser.parse(bytes)
        func slice(_ range: Range<Int>) -> String { String(decoding: bytes[range], as: UTF8.self) }

        XCTAssertEqual(slice(root.range), String(text.dropLast()))
        let entries = try XCTUnwrap(root.entries)
        XCTAssertEqual(entries.map(\.key), ["first", "second", "third"])
        XCTAssertEqual(entries.map { slice($0.keyRange) }, ["\"first\"", "\"second\"", "\"third\""])
        XCTAssertEqual(entries.map { slice($0.value.range) }, ["[1, {\"in\": \"é\"}]", "\"x\\ny\"", "{}"])
        let elements = try XCTUnwrap(entries[0].value.elements)
        XCTAssertEqual(elements.map { slice($0.range) }, ["1", "{\"in\": \"é\"}"])
        XCTAssertEqual(slice(try XCTUnwrap(elements[1].entry("in")).value.range), "\"é\"")
        XCTAssertNil(root.entry("missing"))
        XCTAssertNil(root.elements)
        XCTAssertEqual(root.json, try parse(text))

        // After a byte order mark, positions still count from the start.
        let marked = [0xEF, 0xBB, 0xBF] + Array("[7]".utf8)
        XCTAssertEqual(try JSONParser.parse(marked).range, 3..<6)
    }

    func testReadingValuesOut() throws {
        let value = try parse(#"{"s":"text","b":false,"n":null,"a":[1],"o":{"k":"v"}}"#)
        XCTAssertEqual(value["s"]?.string, "text")
        XCTAssertEqual(value["b"]?.bool, false)
        XCTAssertEqual(value["n"]?.isNull, true)
        XCTAssertEqual(value["a"]?.array, [1])
        XCTAssertEqual(value["o"]?["k"], "v")
        XCTAssertNil(value["missing"])
        XCTAssertNil(value["s"]?["k"], "a string has no members")
        XCTAssertNil(value["s"]?.bool)
        XCTAssertEqual(value["s"]?.typeName, "a string")
        XCTAssertEqual(value["a"]?.typeName, "an array")
        XCTAssertEqual(value["n"]?.typeName, "null")
    }

    func testAllTheTextInsideAValue() throws {
        let value = try parse(#"{"a":"one","b":["two",3,["three"]],"c":{"d":{"e":"four"}},"f":null,"g":true}"#)
        XCTAssertEqual(value.allStrings, ["a", "one", "b", "two", "three", "c", "d", "e", "four", "f", "g"])
        XCTAssertEqual(try parse("12").allStrings, [])
        XCTAssertEqual(try parse(#""alone""#).allStrings, ["alone"])
    }
}
