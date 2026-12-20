import XCTest
@testable import CredValetCore

/// Which values count as ones that could be found by trying.
final class GuessableValueTests: XCTestCase {
    func testAShortValueCanBeGuessed() {
        XCTAssertTrue(GuessableValue.isGuessable("7"))
        XCTAssertTrue(GuessableValue.isGuessable("hunter2"))
        XCTAssertTrue(GuessableValue.isGuessable("Tr0ub4dor&3"), "eleven characters")
        XCTAssertFalse(GuessableValue.isGuessable("Tr0ub4dor&3x"), "twelve characters")
        XCTAssertFalse(GuessableValue.isGuessable("sk-test-MADEUP-0123456789abcdef"))
    }

    func testDigitsNeedMoreOfThem() {
        XCTAssertTrue(GuessableValue.isGuessable("4921"))
        XCTAssertTrue(GuessableValue.isGuessable("123456789012"), "twelve digits")
        XCTAssertTrue(GuessableValue.isGuessable("12345678901234567"), "seventeen digits")
        XCTAssertFalse(GuessableValue.isGuessable("123456789012345678"), "eighteen digits")
        // One character that is not a digit, and the length rule alone decides.
        XCTAssertFalse(GuessableValue.isGuessable("12345678901x"))
    }

    func testLineEndsAfterTheValueDoNotCount() {
        XCTAssertTrue(GuessableValue.isGuessable("hunter2\n\n\n\n\n\n\n\n"))
        XCTAssertTrue(GuessableValue.isGuessable("12345678901\r\n"))
        XCTAssertFalse(GuessableValue.isGuessable("Tr0ub4dor&3x\n"))
    }

    func testNothingIsNotAValue() {
        XCTAssertFalse(GuessableValue.isGuessable(""))
        XCTAssertFalse(GuessableValue.isGuessable("\n"))
        XCTAssertFalse(GuessableValue.isGuessable(Data()))
    }

    func testCharactersAreCountedAsAPersonCountsThem() {
        // Eleven letters that take two bytes each: twenty-two bytes, and
        // still eleven characters to whoever typed them.
        XCTAssertTrue(GuessableValue.isGuessable(String(repeating: "ü", count: 11)))
        XCTAssertFalse(GuessableValue.isGuessable(String(repeating: "ü", count: 12)))
    }

    func testWhatIsNotTextIsCountedInBytes() {
        XCTAssertTrue(GuessableValue.isGuessable(Data(repeating: 0xff, count: 11)))
        XCTAssertFalse(GuessableValue.isGuessable(Data(repeating: 0xff, count: 12)))
    }

    func testTheNoteSaysWhatIsWrongAndWhatIsNot() {
        XCTAssertEqual(
            GuessableValue.note,
            "This value is short enough to be guessed. A service that sends back what it is sent lets an agent "
                + "test guesses, many in one request. A long random key does not have this problem.")
        XCTAssertTrue(GuessableValue.sentence(about: "The value of 'password' is").hasPrefix("The value of 'password' is short"))
    }
}
