import CryptoKit
import XCTest
import CredValetCore
@testable import CredValetDaemon
@testable import credvalet

/// A terminal that is no window, held from the side where the person
/// sits: what is sent here is what they type or paste, and what is read
/// here is what they would see.
final class PseudoTerminal {
    /// The person's side.
    let keyboard: Int32
    /// The side a program has as its terminal.
    let terminal: Int32
    let path: String
    private var shown = [UInt8]()

    static let pasteOn = "\u{1B}[?2004h"
    static let pasteOff = "\u{1B}[?2004l"

    init() throws {
        var first: Int32 = -1, second: Int32 = -1
        var name = [CChar](repeating: 0, count: 1024)
        guard openpty(&first, &second, &name, nil, nil) == 0 else {
            throw CredValetError.failed("no pseudo-terminal: \(String(cString: strerror(errno)))")
        }
        keyboard = first
        terminal = second
        path = String(cString: name)
    }

    deinit {
        close(keyboard)
        close(terminal)
    }

    /// Types or pastes. Waits while the terminal is full, as a real one
    /// makes its sender wait.
    func send(_ bytes: [UInt8]) {
        var sent = 0
        while sent < bytes.count {
            let count = bytes[sent...].withUnsafeBytes { write(keyboard, $0.baseAddress, $0.count) }
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return }
            sent += count
        }
    }

    func send(_ text: String) { send(Array(text.utf8)) }

    /// A paste as a terminal sends it when it was asked to mark pastes:
    /// between two marks, with a return for every line break.
    func paste(_ text: String, lineBreak: String = "\r") {
        send("\u{1B}[200~" + text.replacingOccurrences(of: "\n", with: lineBreak) + "\u{1B}[201~")
    }

    /// Takes in what has been written to the screen, waiting no longer
    /// than this for more.
    private func look(for seconds: Double) {
        var set = fd_set()
        withUnsafeMutableBytes(of: &set) { $0[Int(keyboard) / 8] |= UInt8(1) << UInt8(keyboard % 8) }
        var limit = timeval(tv_sec: Int(seconds), tv_usec: Int32((seconds - seconds.rounded(.down)) * 1_000_000))
        guard select(keyboard + 1, &set, nil, nil, &limit) > 0 else { return }
        var buffer = [UInt8](repeating: 0, count: 16384)
        let count = read(keyboard, &buffer, buffer.count)
        if count > 0 { shown += buffer[..<count] }
    }

    /// Everything the screen has shown so far.
    var screen: String {
        look(for: 0)
        return String(decoding: shown, as: UTF8.self)
    }

    /// Waits until the screen shows this text. False if it does not come.
    func wait(for text: String, seconds: Double = 15) -> Bool {
        let end = Date().addingTimeInterval(seconds)
        while !String(decoding: shown, as: UTF8.self).contains(text) {
            guard Date() < end else { return false }
            look(for: 0.05)
        }
        return true
    }

    /// How the terminal is set: whether it shows what is typed, whether
    /// it hands over whole lines, and the rest. Asked on the person's
    /// side, which still answers after the program that had the terminal
    /// has ended and taken its side with it.
    var settings: termios {
        var settings = termios()
        tcgetattr(keyboard, &settings)
        return settings
    }

    var showsWhatIsTyped: Bool { settings.c_lflag & tcflag_t(ECHO) != 0 }

    static func same(_ one: termios, _ other: termios) -> Bool {
        var one = one, other = other
        let keys = withUnsafeBytes(of: &one.c_cc) { Array($0) } == withUnsafeBytes(of: &other.c_cc) { Array($0) }
        return keys && one.c_iflag == other.c_iflag && one.c_oflag == other.c_oflag && one.c_cflag == other.c_cflag
            && one.c_lflag == other.c_lflag
    }

    /// What was typed or pasted and has not been read by any program: the
    /// next program on this terminal, a shell for one, would get it.
    ///
    /// Only while the terminal's other side is still in use. Once the
    /// program that had it as its own has ended, there is nothing to ask.
    func unread() -> [UInt8] {
        var before = termios()
        tcgetattr(terminal, &before)
        var now = before
        // Without waiting for a whole line, or for anything at all.
        now.c_lflag &= ~tcflag_t(ICANON | ECHO)
        withUnsafeMutableBytes(of: &now.c_cc) { keys in
            keys[Int(VMIN)] = 0
            keys[Int(VTIME)] = 0
        }
        tcsetattr(terminal, TCSANOW, &now)
        defer { tcsetattr(terminal, TCSANOW, &before) }
        var buffer = [UInt8](repeating: 0, count: 4096)
        let count = read(terminal, &buffer, buffer.count)
        return count > 0 ? Array(buffer[..<count]) : []
    }

    /// Starts a program with this terminal as its own, the way a shell
    /// in a window does: a session of its own, and all three of input,
    /// output and errors on the terminal.
    func start(_ arguments: [String], environment: [String: String]) throws -> pid_t {
        var attributes: posix_spawnattr_t?
        posix_spawnattr_init(&attributes)
        defer { posix_spawnattr_destroy(&attributes) }
        // A new session, so that the terminal it opens becomes its own.
        // And nothing of the test's is left open in it.
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT))
        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        defer { posix_spawn_file_actions_destroy(&actions) }
        posix_spawn_file_actions_addopen(&actions, 0, path, O_RDWR, 0)
        posix_spawn_file_actions_adddup2(&actions, 0, 1)
        posix_spawn_file_actions_adddup2(&actions, 0, 2)

        // Through a shell that becomes the program at once. A terminal
        // opened while a process is being started is not yet that
        // process's own: `/dev/tty` would not open, and Ctrl-C would
        // interrupt nobody. The shell, on its way in, takes the terminal
        // it finds on its input as its own, and the program keeps it.
        let command = ["/bin/sh", "-c", "exec \"$@\"", "sh"] + arguments
        var argv: [UnsafeMutablePointer<CChar>?] = command.map { strdup($0) } + [nil]
        var envp: [UnsafeMutablePointer<CChar>?] = environment.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { (argv + envp).forEach { free($0) } }
        var pid: pid_t = 0
        let status = posix_spawn(&pid, command[0], &actions, &attributes, &argv, &envp)
        guard status == 0 else { throw CredValetError.failed("cannot start \(arguments[0]): \(String(cString: strerror(status)))") }
        return pid
    }

    enum Ending: Equatable {
        case exited(Int32)
        case killed(by: Int32)
        case stillRunning
    }

    /// Waits for a program started here to end, reading the screen the
    /// while so that it is never kept waiting by a full one.
    func end(of pid: pid_t, seconds: Double = 30) -> Ending {
        let end = Date().addingTimeInterval(seconds)
        var status: Int32 = 0
        while true {
            let done = waitpid(pid, &status, WNOHANG)
            if done == pid { break }
            if done < 0, errno != EINTR { return .stillRunning }
            guard Date() < end else {
                kill(pid, SIGKILL)
                waitpid(pid, &status, 0)
                return .stillRunning
            }
            look(for: 0.02)
        }
        look(for: 0.1)
        return status & 0x7F == 0 ? .exited((status >> 8) & 0xFF) : .killed(by: status & 0x7F)
    }
}

/// The question `credvalet add` and `credvalet set` ask for a value.
final class HiddenPromptTests: XCTestCase {
    private final class Answer: @unchecked Sendable {
        var result: Result<[UInt8], Error>?
    }

    /// Asks on a terminal of its own, and lets `person` answer.
    private func ask(
        marksPastes: Bool = true, file: StaticString = #filePath, line: UInt = #line, _ person: (PseudoTerminal) -> Void
    ) throws -> (answer: Result<[UInt8], Error>, terminal: PseudoTerminal) {
        let terminal = try PseudoTerminal()
        let before = terminal.settings
        let answer = Answer()
        let done = DispatchSemaphore(value: 0)
        Thread.detachNewThread {
            answer.result = Result { try HiddenPrompt.read(prompt: "Value: ", terminal: terminal.terminal, marksPastes: marksPastes) }
            done.signal()
        }
        XCTAssertTrue(terminal.wait(for: marksPastes ? "Value: " + PseudoTerminal.pasteOn : "Value: "), file: file, line: line)
        XCTAssertFalse(terminal.showsWhatIsTyped, file: file, line: line)
        person(terminal)
        if done.wait(timeout: .now() + 20) == .timedOut {
            XCTFail("the question was never answered", file: file, line: line)
            // Ctrl-D, so that the thread does not stay behind.
            terminal.send([0x04])
            done.wait()
        }
        // However it ended, the terminal is as it was.
        XCTAssertTrue(PseudoTerminal.same(terminal.settings, before), "the terminal was not put back", file: file, line: line)
        return (try XCTUnwrap(answer.result), terminal)
    }

    private func value(_ person: (PseudoTerminal) -> Void, file: StaticString = #filePath, line: UInt = #line) throws -> String {
        String(decoding: try ask(file: file, line: line, person).answer.get(), as: UTF8.self)
    }

    func testWhatIsTypedIsTakenAndNeverShown() throws {
        let (answer, terminal) = try ask { $0.send("hunter2-FAKE-typed\r") }
        XCTAssertEqual(String(decoding: try answer.get(), as: UTF8.self), "hunter2-FAKE-typed")
        // The question, the request to mark pastes, its end, and the line
        // break Enter did not show. Nothing of the value.
        XCTAssertEqual(terminal.screen, "Value: " + PseudoTerminal.pasteOn + PseudoTerminal.pasteOff + "\r\n")
        XCTAssertEqual(terminal.unread(), [])
    }

    func testAPasteOfSeveralLinesIsOneValue() throws {
        // What happened before: the first line was stored as the value,
        // and the lines after it went to the shell as commands.
        let key = "-----BEGIN FAKE PRIVATE KEY-----\nAAAAfakefakefake0000\nBBBBfakefakefake1111\n-----END FAKE PRIVATE KEY-----"
        for lineBreak in ["\r", "\n", "\r\n"] {
            let (answer, terminal) = try ask { terminal in
                terminal.paste(key + "\n", lineBreak: lineBreak)
                // The person looks at nothing, since nothing is shown, and presses Enter.
                Thread.sleep(forTimeInterval: 0.2)
                terminal.send("\r")
            }
            XCTAssertEqual(String(decoding: try answer.get(), as: UTF8.self), key, "line break \(Array(lineBreak.utf8))")
            XCTAssertFalse(terminal.screen.contains("fakefake"))
            XCTAssertEqual(terminal.unread(), [])
        }
        // Typed before and after a paste: all of it is the value.
        XCTAssertEqual(
            try value { terminal in
                terminal.send("ab")
                terminal.paste("one\ntwo")
                terminal.send("cd\r")
            }, "abone\ntwocd")
        // Something in a paste that begins like the mark at its end.
        XCTAssertEqual(
            try value { terminal in
                terminal.paste("x\u{1B}[201y\u{1B}\u{1B}[20z")
                terminal.send("\r")
            }, "x\u{1B}[201y\u{1B}\u{1B}[20z")
    }

    func testAValueLongerThanALineOfTheTerminal() throws {
        // A terminal that hands over whole lines takes none of 1024 bytes or more.
        let long = String(repeating: "0123456789abcdef-FAKE-", count: 400)
        XCTAssertEqual(long.utf8.count, 8800)
        XCTAssertEqual(try value { $0.send(long + "\r") }, long)
        XCTAssertEqual(
            try value { terminal in
                terminal.paste(long)
                terminal.send("\n")
            }, long)
    }

    func testSeveralLinesFromATerminalThatDoesNotMarkPastesAreRefused() throws {
        for lineBreak in ["\r", "\n", "\r\n"] {
            let (answer, terminal) = try ask { terminal in
                terminal.send(["line-one-FAKE", "line-two-FAKE", "line-three-FAKE", ""].joined(separator: lineBreak))
            }
            XCTAssertThrowsError(try answer.get(), "line break \(Array(lineBreak.utf8))") { error in
                guard let refusal = error as? CredValetError, refusal.code == .invalid else { return XCTFail("\(error)") }
                let message = refusal.message
                XCTAssertTrue(message.contains("more than one line"), message)
                XCTAssertTrue(message.contains("--from-file"), message)
                XCTAssertTrue(message.contains("--stdin"), message)
                XCTAssertFalse(message.contains("FAKE"), message)
            }
            // The lines after the first are not left for the shell.
            XCTAssertEqual(terminal.unread(), [])
            XCTAssertFalse(terminal.screen.contains("FAKE"))
        }
        // One line with its line break is what Enter sends, however it is spelled.
        XCTAssertEqual(try value { $0.send("one-line-FAKE\r\n") }, "one-line-FAKE")
        XCTAssertEqual(try value { $0.send("one-line-FAKE\n") }, "one-line-FAKE")
    }

    func testCorrectionsAndKeysThatAreNoCharacters() throws {
        // Backspace, in both of its spellings.
        XCTAssertEqual(try value { $0.send("abcx\u{7F}d\u{08}e\r") }, "abce")
        // It takes a whole character, however many bytes that has.
        XCTAssertEqual(try value { $0.send("aé€😀\u{7F}\u{7F}b\r") }, "aéb")
        // And does nothing where nothing is.
        XCTAssertEqual(try value { $0.send("\u{7F}\u{7F}a\r") }, "a")
        // Ctrl-U starts again.
        XCTAssertEqual(try value { $0.send("wrong-FAKE\u{15}right-FAKE\r") }, "right-FAKE")
        // Ctrl-D ends the input like Enter.
        XCTAssertEqual(try value { $0.send("abc\u{04}") }, "abc")
        // Arrow keys, function keys and other control keys are no part of the value.
        XCTAssertEqual(try value { $0.send("a\u{1B}[Ab\u{1B}OPc\u{1B}[1;5Dd\u{01}\u{17}e\r") }, "abcde")
        // A tab is.
        XCTAssertEqual(try value { $0.send("a\tb\r") }, "a\tb")
        // Nothing typed is no value.
        XCTAssertEqual(try value { $0.send("\r") }, "")
        XCTAssertEqual(try value { $0.send("\u{04}") }, "")
    }

    func testAValueOverTheLimitIsRefused() throws {
        let most = String(repeating: "f", count: HiddenPrompt.maximumLength)
        XCTAssertEqual(
            try value { terminal in
                terminal.paste(most)
                terminal.send("\r")
            }.utf8.count, HiddenPrompt.maximumLength)
        let (answer, terminal) = try ask { terminal in
            terminal.paste(most + "ff")
            terminal.send("\r")
        }
        XCTAssertThrowsError(try answer.get()) { error in
            guard let refusal = error as? CredValetError, refusal.code == .invalid else { return XCTFail("\(error)") }
            let message = refusal.message
            XCTAssertTrue(message.contains("--from-file"), message)
        }
        XCTAssertEqual(terminal.unread(), [])
    }

    func testATerminalWithoutEscapeSequencesIsSentNone() throws {
        let (answer, terminal) = try ask(marksPastes: false) { $0.send("plain-FAKE\r") }
        XCTAssertEqual(String(decoding: try answer.get(), as: UTF8.self), "plain-FAKE")
        XCTAssertEqual(terminal.screen, "Value: \r\n")
    }

    func testHowMuchWasStoredIsSaidWithoutTheValue() {
        XCTAssertEqual(SecretSourceOptions.size(of: Data("sk-test-FAKE".utf8)), "12 characters")
        XCTAssertEqual(SecretSourceOptions.size(of: Data("x".utf8)), "1 character")
        XCTAssertEqual(SecretSourceOptions.size(of: Data("aé€😀".utf8)), "4 characters")
        XCTAssertEqual(SecretSourceOptions.size(of: Data("one\ntwo\nthree".utf8)), "13 characters in 3 lines")
        XCTAssertEqual(SecretSourceOptions.size(of: Data([0xFF, 0xFE, 0x00])), "3 bytes")
    }
}

/// `credvalet add` and `credvalet set` as a person meets them: started in
/// a terminal, asking there.
final class PromptCommandTests: XCTestCase {
    private var harness: Harness!
    private var tool: CommandLineTool!

    override func setUpWithError() throws {
        harness = try Harness()
        let scratch = harness.home.appendingPathComponent("scratch")
        try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: true)
        tool = CommandLineTool(vault: harness.home, directory: scratch)
    }

    override func tearDown() {
        harness?.stop()
    }

    /// The fingerprint of a record's value, learned without seeing the
    /// value: a command is handed it and prints its digest.
    private func digest(of ref: String) throws -> String {
        let result = try harness.run(
            ["/bin/sh", "-c", "printf %s \"$VALUE\" | /usr/bin/shasum -a 256"], bindings: ["VALUE": ref], mode: .environment)
        return String(result.output.prefix(64))
    }

    private func digest(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Starts the command in a terminal and waits for its question.
    private func start(
        _ arguments: [String], file: StaticString = #filePath, line: UInt = #line
    ) throws -> (terminal: PseudoTerminal, pid: pid_t, before: termios) {
        let terminal = try PseudoTerminal()
        let before = terminal.settings
        let pid = try terminal.start(
            [CommandLineTool.path] + arguments, environment: tool.environment.merging(["TERM": "xterm-256color"]) { $1 })
        // The question is there, and from here on nothing typed is shown.
        let asked = terminal.wait(for: "(hidden")
        XCTAssertTrue(asked, terminal.screen, file: file, line: line)
        let end = Date().addingTimeInterval(10)
        while asked, terminal.showsWhatIsTyped, Date() < end { Thread.sleep(forTimeInterval: 0.01) }
        XCTAssertFalse(terminal.showsWhatIsTyped, file: file, line: line)
        return (terminal, pid, before)
    }

    func testAPastedKeyIsStoredWhole() throws {
        let key = "-----BEGIN FAKE PRIVATE KEY-----\nAAAAfakefakefake0000\nBBBBfakefakefake1111\n-----END FAKE PRIVATE KEY-----"
        let (terminal, pid, before) = try start(["add", "myapp/deploy"])
        XCTAssertTrue(terminal.wait(for: PseudoTerminal.pasteOn), terminal.screen)
        terminal.paste(key + "\n")
        Thread.sleep(forTimeInterval: 0.2)
        terminal.send("\r")
        XCTAssertEqual(terminal.end(of: pid), .exited(0), terminal.screen)

        // All four lines are the value. Before, the first one was, and
        // the other three were left for the shell to run.
        XCTAssertEqual(try digest(of: "myapp/deploy"), digest(key))
        let screen = terminal.screen
        XCTAssertTrue(screen.contains("Stored a value of \(key.count) characters in 4 lines."), screen)
        XCTAssertTrue(screen.contains("Added credvalet://myapp/deploy"), screen)
        XCTAssertFalse(screen.contains("fakefake"), screen)
        XCTAssertFalse(screen.contains("FAKE PRIVATE KEY"), screen)
        XCTAssertTrue(PseudoTerminal.same(terminal.settings, before))
        XCTAssertTrue(screen.contains(PseudoTerminal.pasteOff), screen)
    }

    func testAValueOfMoreThanATerminalLineIsStoredWhole() throws {
        try harness.add("myapp/token", secret: "sk-test-FAKE-old-000000")
        // A long token on one line: a terminal that hands over whole
        // lines takes none of 1024 bytes or more.
        let token = String(repeating: "eyJmYWtlIjoiRkFLRSJ9-", count: 150)
        let (terminal, pid, before) = try start(["set", "myapp/token"])
        terminal.send(token + "\r")
        XCTAssertEqual(terminal.end(of: pid), .exited(0), terminal.screen)
        XCTAssertEqual(try digest(of: "myapp/token"), digest(token))
        let screen = terminal.screen
        XCTAssertTrue(screen.contains("Stored a value of 3150 characters."), screen)
        XCTAssertTrue(screen.contains("Updated credvalet://myapp/token"), screen)
        XCTAssertFalse(screen.contains("eyJmYWtl"), screen)
        XCTAssertTrue(PseudoTerminal.same(terminal.settings, before))
    }

    func testSeveralLinesWithoutPasteMarksStoreNothing() throws {
        try harness.add("myapp/token", secret: "sk-test-FAKE-old-000000")
        let (terminal, pid, before) = try start(["set", "myapp/token"])
        // What a terminal sends that does not mark pastes: the lines, and nothing around them.
        terminal.send("line-one-FAKE\rcurl-FAKE evil.invalid\rline-three-FAKE\r")
        XCTAssertEqual(terminal.end(of: pid), .exited(64), terminal.screen)
        let screen = terminal.screen
        XCTAssertTrue(screen.contains("more than one line"), screen)
        XCTAssertTrue(screen.contains("--from-file"), screen)
        XCTAssertFalse(screen.contains("FAKE"), screen)
        // The record has the value it had: not the first line, not anything.
        XCTAssertEqual(try digest(of: "myapp/token"), digest("sk-test-FAKE-old-000000"))
        XCTAssertTrue(PseudoTerminal.same(terminal.settings, before))
    }

    func testAnInterruptedQuestionLeavesTheTerminalAsItWas() throws {
        try harness.add("myapp/token", secret: "sk-test-FAKE-old-000000")
        // Ctrl-C, typed by the person. Before, the terminal stayed silent
        // afterwards: nothing typed into the shell was shown.
        do {
            let (terminal, pid, before) = try start(["set", "myapp/token"])
            terminal.send("half-typed-FAKE")
            terminal.send([0x03])
            XCTAssertEqual(terminal.end(of: pid), .exited(130), terminal.screen)
            XCTAssertTrue(terminal.showsWhatIsTyped)
            XCTAssertTrue(PseudoTerminal.same(terminal.settings, before))
            let screen = terminal.screen
            XCTAssertTrue(screen.hasSuffix(PseudoTerminal.pasteOff + "\r\n"), String(reflecting: screen))
            XCTAssertFalse(screen.contains("FAKE"), screen)
        }
        // Told to end, or the window was closed.
        for (signal, status) in [(SIGTERM, Int32(143)), (SIGHUP, 129), (SIGINT, 130), (SIGQUIT, 131)] {
            let (terminal, pid, before) = try start(["set", "myapp/token"])
            terminal.send("half-typed-FAKE")
            kill(pid, signal)
            XCTAssertEqual(terminal.end(of: pid), .exited(status), "signal \(signal)")
            XCTAssertTrue(PseudoTerminal.same(terminal.settings, before), "signal \(signal)")
            XCTAssertTrue(terminal.screen.hasSuffix(PseudoTerminal.pasteOff + "\r\n"), "signal \(signal)")
        }
        // Nothing was stored by any of them.
        XCTAssertEqual(try digest(of: "myapp/token"), digest("sk-test-FAKE-old-000000"))
    }

    func testWithoutATerminalNothingIsAsked() throws {
        try harness.add("myapp/token", secret: "sk-test-FAKE-old-000000")
        // As before: standard input that is no terminal is not read
        // unless --stdin says so.
        let result = try tool.run(["set", "myapp/token"], input: "sk-test-FAKE-piped\n")
        XCTAssertEqual(result.status, 64)
        XCTAssertTrue(result.error.contains("no value given"), result.error)
        XCTAssertEqual(try digest(of: "myapp/token"), digest("sk-test-FAKE-old-000000"))

        let piped = try tool.run(["set", "myapp/token", "--stdin"], input: "sk-test-FAKE-piped\n")
        XCTAssertEqual(piped.status, 0, piped.error)
        XCTAssertEqual(try digest(of: "myapp/token"), digest("sk-test-FAKE-piped"))
        // The count is for a person who typed blind. A pipe is not told.
        XCTAssertFalse(piped.error.contains("Stored a value"), piped.error)
    }
}
