import Foundation

/// Whether a value could be found by trying.
///
/// A program that never holds a secret can still test a guess of it,
/// where the secret is sent to a service that sends back what it is
/// sent: the program puts its guess in the request, and the answer comes
/// back with the guess masked if it was right. Many guesses fit in one
/// request. This cannot be closed (see "Known limits" in SECURITY.md), so
/// what is left is to tell the person who stores such a value.
///
/// The person is told, and nobody else. To an agent the length of a
/// secret is unknown and stays so: nothing derived from this goes into a
/// reply, an error or the audit log.
public enum GuessableValue {
    /// A value with fewer characters than this counts as one that can be
    /// guessed, whatever the characters are.
    ///
    /// The rule has to be one a person can check by looking, so it counts
    /// characters and does not try to measure how random they are. Twelve
    /// is where counting is enough. One request can carry millions of
    /// guesses and a patient program sends a great many requests, so a
    /// value is out of reach only when its candidates are counted in
    /// billions of billions: twelve characters from the smallest alphabet
    /// keys are made of, lower-case letters and digits, are 36^12, about
    /// 5 × 10^18. Below that length a value is seldom a generated key at
    /// all. It is a password or a PIN somebody chose, and those are tried
    /// from lists, not one character at a time. Keys that services hand
    /// out are twenty characters and more, so none of them is touched.
    public static let minimumLength = 12

    /// A value of digits only needs this many of them: ten candidates a
    /// position and not thirty-six, so 10^18 takes eighteen positions.
    public static let minimumDigits = 18

    /// What the person is told. One text, wherever it is shown.
    public static let note = sentence(about: "This value is")

    /// The same about something that is named: "the value of 'password'
    /// is", "the values of a/b, c/d are".
    public static func sentence(about subject: String) -> String {
        "\(subject) short enough to be guessed. A service that sends back what it is sent lets an agent "
            + "test guesses, many in one request. A long random key does not have this problem."
    }

    /// Whether `value` is short enough to be found by trying.
    ///
    /// Line ends after the value do not count: they are left out when it
    /// is sent. An empty value is not one that was stored.
    public static func isGuessable(_ value: Data) -> Bool {
        var bytes = [UInt8](value)
        while let last = bytes.last, last == 0x0a || last == 0x0d { bytes.removeLast() }
        guard !bytes.isEmpty else { return false }
        // Counted as a person counts them where that can be done. What is
        // not text has at least as many characters as it would have here.
        let length = String(data: Data(bytes), encoding: .utf8)?.unicodeScalars.count ?? bytes.count
        if length < minimumLength { return true }
        return length < minimumDigits && bytes.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
    }

    public static func isGuessable(_ text: String) -> Bool {
        isGuessable(Data(text.utf8))
    }
}
