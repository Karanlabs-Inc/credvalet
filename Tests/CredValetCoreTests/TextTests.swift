import XCTest
@testable import CredValetCore

final class RedactorTests: XCTestCase {
    private let secret = "sk-test-MADEUP-0123456789abcdefXYZ"
    private let marker = "[redacted by credvalet]"

    private func redact(_ text: String, secrets: [String]? = nil) -> String {
        Redactor(secrets: (secrets ?? [secret]).map { Data($0.utf8) }).redacting(text)
    }

    func testPlainOccurrences() {
        XCTAssertEqual(redact("key=\(secret)\n"), "key=\(marker)\n")
        XCTAssertEqual(redact("\(secret)\(secret)"), "\(marker)\(marker)")
        XCTAssertEqual(redact("nothing to see"), "nothing to see")
        XCTAssertEqual(redact(""), "")
    }

    func testCommonEncodings() {
        let data = Data(secret.utf8)
        XCTAssertFalse(redact("b64: \(data.base64EncodedString())").contains(data.base64EncodedString()))
        XCTAssertFalse(redact("b64url: \(data.base64URLString)").contains(data.base64URLString))
        XCTAssertFalse(redact("hex: \(data.hexString)").contains(data.hexString))
        XCTAssertFalse(redact("HEX: \(data.hexString.uppercased())").contains(data.hexString.uppercased()))

        let odd = "p@ss word/with+chars&more=1"
        let encoded = "p%40ss%20word%2Fwith%2Bchars%26more%3D1"
        XCTAssertFalse(redact("q=\(encoded)", secrets: [odd]).contains(encoded))
        // Some servers write escapes in lower case, and a form body has a
        // plus sign for a space.
        let lower = "p%40ss%20word%2fwith%2bchars%26more%3d1"
        XCTAssertEqual(redact("q=\(lower)", secrets: [odd]), "q=\(marker)")
        let form = "p%40ss+word%2Fwith%2Bchars%26more%3D1"
        XCTAssertEqual(redact("q=\(form)", secrets: [odd]), "q=\(marker)")
        XCTAssertFalse(redact(#"{"k":"quote\"and\\slash-long-enough"}"#, secrets: [#"quote"and\slash-long-enough"#]).contains("slash-long"))
    }

    /// A path escapes fewer characters than a query does. Whoever writes a
    /// secret into one asks for the form it takes there.
    func testEscapedFormsForACharacterSetOfTheCallersOwn() {
        var path = CharacterSet.alphanumerics
        path.insert(charactersIn: "-._~:+")
        let forms = Redactor.escapedForms(of: "12345:AB+cd?ef#gh%ij", allowing: path)
        XCTAssertEqual(
            forms.map { String(decoding: $0, as: UTF8.self) },
            ["12345:AB+cd%3Fef%23gh%25ij", "12345:AB+cd%3fef%23gh%25ij"])
        // The redactor does not come to that form by itself.
        let echoed = "GET /bot12345:AB+cd%3Fef%23gh%25ij/getMe"
        XCTAssertEqual(redact(echoed, secrets: ["12345:AB+cd?ef#gh%ij"]), echoed)
        XCTAssertEqual(
            Redactor(secrets: [Data("12345:AB+cd?ef#gh%ij".utf8)] + forms).redacting(echoed), "GET /bot\(marker)/getMe")

        // Nothing to add for a text that stays as it is.
        XCTAssertTrue(Redactor.escapedForms(of: "plain-TOKEN_123", allowing: path).isEmpty)
        // Escapes change case. The text around them does not, and what
        // only looks like an escape is left alone.
        XCTAssertEqual(Redactor.lowercasingEscapes("A%2FB%zzC%4"), "A%2fB%zzC%4")
        XCTAssertEqual(Redactor.lowercasingEscapes("%C3%A9%"), "%c3%a9%")
    }

    func testBase64InsideALongerValue() {
        // `Authorization: Basic base64(user:secret)` for user names of every
        // length modulo three.
        for user in ["a", "ab", "abc", "abcd", "abcde"] {
            let header = Data("\(user):\(secret)".utf8).base64EncodedString()
            let output = redact("Authorization: Basic \(header)")
            XCTAssertTrue(output.contains(marker), "user '\(user)'")
            // What is left must not decode to anything containing most of
            // the secret.
            let leaked = output.replacingOccurrences(of: marker, with: "")
            XCTAssertLessThan(leaked.count, "Authorization: Basic ".count + 12, "user '\(user)' leaks: \(leaked)")
        }
    }

    func testStreamingAcrossChunkBoundaries() {
        let text = "before \(secret) middle \(secret) after"
        for size in [1, 2, 3, 5, 7, 16, 33] {
            var redactor = Redactor(secrets: [Data(secret.utf8)])
            var output = Data()
            let bytes = Array(text.utf8)
            var index = 0
            while index < bytes.count {
                let end = min(index + size, bytes.count)
                output.append(redactor.process(Data(bytes[index..<end])))
                index = end
            }
            output.append(redactor.finish())
            XCTAssertEqual(String(decoding: output, as: UTF8.self), "before \(marker) middle \(marker) after", "chunk size \(size)")
        }
    }

    func testOnlyHoldsBackWhatCouldBeASecret() {
        var redactor = Redactor(secrets: [Data(secret.utf8)])
        // Nothing here starts a secret, so everything passes straight
        // through. An interactive prompt must not get stuck in the buffer.
        XCTAssertEqual(redactor.process(Data("Password: ".utf8)), Data("Password: ".utf8))
        // A partial match is held, then released when it turns out not to
        // be one.
        XCTAssertEqual(redactor.process(Data("x sk-te".utf8)), Data("x ".utf8))
        XCTAssertEqual(redactor.process(Data("a!".utf8)), Data("sk-tea!".utf8))
        XCTAssertEqual(redactor.process(Data("sk-test-MADE".utf8)), Data())
        XCTAssertEqual(redactor.finish(), Data("sk-test-MADE".utf8))
    }

    func testLongestMatchWinsAcrossChunks() {
        // The stable Base64 prefix is itself a pattern. The full encoding
        // must still be removed when it arrives in two pieces.
        let value = "0123456789abcdefg"  // 17 bytes: Base64 ends in padding
        let encoded = Data(value.utf8).base64EncodedString()
        var redactor = Redactor(secrets: [Data(value.utf8)])
        var output = redactor.process(Data(encoded.prefix(20).utf8))
        output.append(redactor.process(Data(encoded.dropFirst(20).utf8)))
        output.append(redactor.finish())
        XCTAssertEqual(String(decoding: output, as: UTF8.self), marker)
    }

    func testShortSecretsAreNotSearchedFor() {
        XCTAssertEqual(redact("the cat sat", secrets: ["cat"]), "the cat sat")
        XCTAssertTrue(Redactor(secrets: [Data("abc".utf8)]).isEmpty)
    }

    func testMultiLineSecretsAreRedactedLineByLine() {
        let pem = """
        -----BEGIN PRIVATE KEY-----
        MADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUP0001
        MADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUP0002
        -----END PRIVATE KEY-----
        """
        let output = redact("line: MADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUPMADEUP0002 end", secrets: [pem])
        XCTAssertEqual(output, "line: \(marker) end")
        XCTAssertEqual(redact(pem, secrets: [pem]), marker)
    }

    func testTrailingNewlineInStoredValueIsIgnored() {
        XCTAssertEqual(redact("v=\(secret)", secrets: [secret + "\n"]), "v=\(marker)")
    }

    func testTheFormsOfASecretCanBeUsedElsewhere() {
        let data = Data(secret.utf8)
        let forms = Redactor.forms(of: data)
        XCTAssertEqual(forms.first, data)
        XCTAssertTrue(forms.contains(Data(data.base64EncodedString().utf8)))
        XCTAssertTrue(forms.contains(Data(data.hexString.utf8)))
        // What is inside a Basic credential is found by one of them.
        let basic = Data("user:\(secret)".utf8).base64EncodedString()
        XCTAssertTrue(forms.contains { basic.contains(String(decoding: $0, as: UTF8.self)) })
        // A value too short to search for safely has none.
        XCTAssertTrue(Redactor.forms(of: Data("abc".utf8)).isEmpty)
    }

    func testBinaryOutputPassesThrough() {
        let binary = Data((0...255).map { UInt8($0) })
        XCTAssertEqual(Redactor(secrets: [Data(secret.utf8)]).redacting(binary), binary)
    }

    // MARK: Encodings as common tools write them

    /// A made-up password with the characters the encoders disagree about.
    private let awkward = "Zk9+/xQ~p!w*rd" + "(1)=?>>ab"
    /// The same kind of thing with a space in it.
    private let spaced = "p@ss word/with+chars&more=1~*'()!"

    func testPercentEncodingAsEachEncoderWritesIt() {
        // What each of these printed for the two values above.
        let encoded: [(encoder: String, value: String, text: String)] = [
            ("RFC 3986, curl", awkward, "Zk9%2B%2FxQ~p%21w%2Ard%281%29%3D%3F%3E%3Eab"),
            ("JavaScript encodeURIComponent", awkward, "Zk9%2B%2FxQ~p!w*rd(1)%3D%3F%3E%3Eab"),
            ("Python urllib.parse.quote", awkward, "Zk9%2B/xQ~p%21w%2Ard%281%29%3D%3F%3E%3Eab"),
            ("Python quote_plus, Go QueryEscape", awkward, "Zk9%2B%2FxQ~p%21w%2Ard%281%29%3D%3F%3E%3Eab"),
            ("Java URLEncoder, URLSearchParams", awkward, "Zk9%2B%2FxQ%7Ep%21w*rd%281%29%3D%3F%3E%3Eab"),
            ("JavaScript encodeURIComponent", spaced, "p%40ss%20word%2Fwith%2Bchars%26more%3D1~*'()!"),
            ("Python urllib.parse.quote", spaced, "p%40ss%20word/with%2Bchars%26more%3D1~%2A%27%28%29%21"),
            ("Python quote_plus, Go QueryEscape", spaced, "p%40ss+word%2Fwith%2Bchars%26more%3D1~%2A%27%28%29%21"),
            ("Java URLEncoder, URLSearchParams", spaced, "p%40ss+word%2Fwith%2Bchars%26more%3D1%7E*%27%28%29%21"),
            ("PHP urlencode", spaced, "p%40ss+word%2Fwith%2Bchars%26more%3D1%7E%2A%27%28%29%21"),
            (".NET UrlEncode", spaced, "p%40ss+word%2Fwith%2Bchars%26more%3D1%7E*%27()!"),
        ]
        for (encoder, value, text) in encoded {
            XCTAssertEqual(redact("GET /?q=\(text)&page=2", secrets: [value]), "GET /?q=\(marker)&page=2", encoder)
            // With the hex digits of the escapes in lower case.
            let lower = Redactor.lowercasingEscapes(text)
            XCTAssertNotEqual(lower, text)
            XCTAssertEqual(redact("GET /?q=\(lower)&page=2", secrets: [value]), "GET /?q=\(marker)&page=2", "\(encoder), lower case")
        }
    }

    func testAValueNoEncoderChangesHasNoPercentForms() {
        // Letters, digits, "-", "." and "_" stay as they are everywhere,
        // so there is nothing more to search for.
        let forms = Redactor.forms(of: Data("plain-TOKEN_123.abc".utf8)).map { String(decoding: $0, as: UTF8.self) }
        XCTAssertFalse(forms.contains { $0.contains("%") }, "\(forms)")
        // "~" is the one sign some escape and some do not.
        let tilde = Redactor.forms(of: Data("plain~TOKEN_123".utf8)).map { String(decoding: $0, as: UTF8.self) }
        XCTAssertEqual(tilde.filter { $0.contains("%") }.sorted(), ["plain%7ETOKEN_123", "plain%7eTOKEN_123"])
    }

    func testBase64WithoutPaddingLeavesNoTail() {
        // 23 bytes: the encoding ends in a group of three characters and
        // one "=". Encoders for URLs and tokens leave the "=" off, and the
        // three characters used to stay behind after the marker.
        let data = Data(awkward.utf8)
        let padded = data.base64EncodedString()
        XCTAssertTrue(padded.hasSuffix("YWI="))
        let unpadded = String(padded.dropLast())
        XCTAssertEqual(redact("b64: \(padded) end", secrets: [awkward]), "b64: \(marker) end")
        XCTAssertEqual(redact("b64: \(unpadded) end", secrets: [awkward]), "b64: \(marker) end")
        XCTAssertEqual(redact("b64: \(unpadded)", secrets: [awkward]), "b64: \(marker)")
        // The URL-safe alphabet, without and with padding. The "=" says
        // nothing and may stay.
        let urlSafe = data.base64URLString
        XCTAssertNotEqual(urlSafe, unpadded)
        XCTAssertEqual(redact("b64: \(urlSafe) end", secrets: [awkward]), "b64: \(marker) end")
        XCTAssertEqual(redact("b64: \(urlSafe)= end", secrets: [awkward]), "b64: \(marker)= end")
        // Every length modulo three.
        for length in 20...25 {
            let value = String(awkward.prefix(20)) + String("XYZ12".prefix(length - 20))
            let encoded = Data(value.utf8).base64EncodedString().replacingOccurrences(of: "=", with: "")
            XCTAssertEqual(redact("[\(encoded)]", secrets: [value]), "[\(marker)]", "\(length) bytes")
        }
    }

    func testBase64InsideALongerValueLeavesNoTail() {
        // The secret is the last thing in a Basic credential. What comes
        // after the marker must be padding at most.
        for user in ["a", "ab", "abc", "abcd", "abcde"] {
            for value in [secret, awkward] {
                let credential = Data("\(user):\(value)".utf8).base64EncodedString()
                for text in [credential, credential.replacingOccurrences(of: "=", with: "")] {
                    let output = redact("Authorization: Basic \(text)", secrets: [value])
                    let tail = output.components(separatedBy: marker).last ?? output
                    XCTAssertTrue(output.contains(marker), "user '\(user)'")
                    XCTAssertTrue(tail.allSatisfy { $0 == "=" }, "user '\(user)' leaves '\(tail)' behind")
                }
            }
        }
    }

    func testHexWithColonsOrSpaces() {
        let data = Data(awkward.utf8)
        let bytes = data.map { String(format: "%02x", $0) }
        XCTAssertEqual(bytes.prefix(3).joined(separator: ":"), "5a:6b:39")
        for separator in ["", ":", " "] {
            let lower = bytes.joined(separator: separator)
            XCTAssertEqual(redact("dump <\(lower)>", secrets: [awkward]), "dump <\(marker)>", "'\(separator)'")
            XCTAssertEqual(redact("dump <\(lower.uppercased())>", secrets: [awkward]), "dump <\(marker)>", "'\(separator)' upper")
        }
        // Another separator is not one of the forms.
        let dashed = bytes.joined(separator: "-")
        XCTAssertEqual(redact(dashed, secrets: [awkward]), dashed)
    }

    func testTheNumberOfFormsStaysSmall() {
        // A value of letters, digits, "-" and "_": itself, Base64 and hex.
        var generator = SystemRandomNumberGenerator()
        let plain = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")
        let any = plain + Array(" !\"#$%&'()*+,./:;<=>?@[\\]^`{|}~é")
        for length in 6...80 {
            for _ in 0..<20 {
                let token = String((0..<length).map { _ in plain[Int(generator.next() % UInt64(plain.count))] })
                let forms = Redactor.forms(of: Data(token.utf8))
                XCTAssertLessThanOrEqual(forms.count, 18, token)
                XCTAssertEqual(Set(forms).count, forms.count, "a form twice")
                XCTAssertEqual(forms.first, Data(token.utf8))
                XCTAssertTrue(forms.allSatisfy { $0.count >= Redactor.minimumSecretLength })

                let password = String((0..<length).map { _ in any[Int(generator.next() % UInt64(any.count))] })
                let more = Redactor.forms(of: Data(password.utf8))
                XCTAssertLessThanOrEqual(more.count, 33, password)
                XCTAssertEqual(Set(more).count, more.count, "a form twice")
            }
        }
    }

    // MARK: Secrets that overlap

    func testOverlappingSecretsLeaveNothingBehind() {
        // The end of one value is the beginning of the other. The marker
        // used to stand for the first only, and the rest of the second
        // came through.
        let first = "alpha-0123456789-SHARED"
        let second = "SHARED-9876543210-omega"
        let joined = "alpha-0123456789-SHARED-9876543210-omega"
        XCTAssertEqual(redact("x \(joined) y", secrets: [first, second]), "x \(marker) y")
        XCTAssertEqual(redact("x \(joined) y", secrets: [second, first]), "x \(marker) y")
        // A chain of three.
        let third = "omega+ABCDEFGHIJ"
        XCTAssertEqual(redact("x \(joined)+ABCDEFGHIJ y", secrets: [first, second, third]), "x \(marker) y")
        // One value inside another, at its start, in its middle, at its end.
        XCTAssertEqual(redact("x \(first) y", secrets: [first, "alpha-0123"]), "x \(marker) y")
        XCTAssertEqual(redact("x \(first) y", secrets: [first, "0123456789"]), "x \(marker) y")
        XCTAssertEqual(redact("x \(first) y", secrets: ["0123456789", first]), "x \(marker) y")
        XCTAssertEqual(redact("x \(first) y", secrets: [first, "-SHARED"]), "x \(marker) y")
        // One that starts inside another and ends after it.
        XCTAssertEqual(redact("x alpha-0123456789-SHARED!!! y", secrets: ["alpha-0123456789", "789-SHARED!!!"]), "x \(marker) y")
        // A value that overlaps itself.
        XCTAssertEqual(redact("x abcabcabcabc y", secrets: ["abcabc"]), "x \(marker) y")
        // Two values side by side are two matches.
        XCTAssertEqual(redact("\(first)\(third)", secrets: [first, third]), "\(marker)\(marker)")
        // An encoded form and the value itself, one running into the other.
        let hex = Data(first.utf8).hexString
        XCTAssertEqual(redact("\(hex)\(first)|", secrets: [first]), "\(marker)\(marker)|")
    }

    private func inChunks(of size: Int, _ text: String, secrets: [String]) -> String {
        var redactor = Redactor(secrets: secrets.map { Data($0.utf8) })
        var output = Data()
        let bytes = Array(text.utf8)
        var index = 0
        while index < bytes.count {
            let end = min(index + size, bytes.count)
            output.append(redactor.process(Data(bytes[index..<end])))
            index = end
        }
        output.append(redactor.finish())
        return String(decoding: output, as: UTF8.self)
    }

    func testOverlappingSecretsAcrossChunkBoundaries() {
        let first = "alpha-0123456789-SHARED"
        let second = "SHARED-9876543210-omega"
        let text = "x alpha-0123456789-SHARED-9876543210-omega y"
        for size in 1...40 {
            XCTAssertEqual(inChunks(of: size, text, secrets: [first, second]), "x \(marker) y", "chunk size \(size)")
            XCTAssertEqual(inChunks(of: size, "x abcabcabcabcabc y", secrets: ["abcabc"]), "x \(marker) y", "chunk size \(size)")
        }
    }

    func testChunksOfAnySizeGiveTheSameResult() {
        // Texts put together from secrets, their encoded forms, pieces of
        // them and things in between. However the text is cut up, what
        // comes out must be what comes out of the whole.
        let secrets = ["alpha-0123456789-SHARED", "SHARED-9876543210-omega", "omega+ABCDEFGHIJ", "abcabc", awkward]
        var pieces = secrets
        for value in secrets {
            pieces += Redactor.forms(of: Data(value.utf8)).map { String(decoding: $0, as: UTF8.self) }
            pieces += [String(value.prefix(5)), String(value.suffix(7)), String(value.dropFirst(3)), String(value.dropLast(2))]
        }
        pieces += ["alpha-0123456789-SHARED-9876543210-omega+ABCDEFGHIJ", " ", "\n", "=", "abc", "x", "-", "plain text ", "%2", "5a:6", "Wm"]
        var state: UInt64 = 20261220
        func next() -> Int {
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return Int(state >> 33)
        }
        var mismatches = 0
        for _ in 0..<60 {
            var text = ""
            for _ in 0..<(2 + next() % 8) { text += pieces[next() % pieces.count] }
            let whole = redact(text, secrets: secrets)
            for size in 1...40 where inChunks(of: size, text, secrets: secrets) != whole {
                mismatches += 1
            }
            // Whatever else is in the text, the values themselves are gone.
            for value in secrets where value != "abcabc" {
                XCTAssertFalse(whole.contains(value))
            }
        }
        XCTAssertEqual(mismatches, 0)
    }

    func testASecretCutAnywhereIsStillFound() {
        // Between two chunks, everything that may be the beginning of a
        // pattern is held back: up to one byte less than the longest
        // pattern, which here is the hex form with a separator.
        let forms = Redactor.forms(of: Data(awkward.utf8))
        XCTAssertEqual(forms.map(\.count).max(), awkward.utf8.count * 3 - 1)
        for form in forms {
            let bytes = Array("pre ".utf8) + form + Array(" post".utf8)
            for cut in 1..<bytes.count {
                var redactor = Redactor(secrets: [Data(awkward.utf8)])
                var output = redactor.process(Data(bytes[..<cut]))
                output.append(redactor.process(Data(bytes[cut...])))
                output.append(redactor.finish())
                XCTAssertEqual(String(decoding: output, as: UTF8.self), "pre \(marker) post", "cut at \(cut)")
            }
        }
    }

    func testOutputIsNotHeldBackInsideAMatch() {
        // The marker is written as soon as a match is complete, also when
        // a second secret may still begin inside it.
        var redactor = Redactor(secrets: [Data("alpha-0123456789-SHARED".utf8), Data("SHARED-9876543210-omega".utf8)])
        XCTAssertEqual(redactor.process(Data("x alpha-0123456789-SHARED".utf8)), Data("x \(marker)".utf8))
        // "SHARED" is kept for the search and not written a second time.
        XCTAssertEqual(redactor.process(Data("-98".utf8)), Data())
        XCTAssertEqual(redactor.process(Data("76543210-omega y".utf8)), Data(" y".utf8))
        XCTAssertEqual(redactor.finish(), Data())

        // The second one does not come: what follows the first is passed on.
        XCTAssertEqual(redactor.process(Data("x alpha-0123456789-SHARED".utf8)), Data("x \(marker)".utf8))
        XCTAssertEqual(redactor.process(Data("-98 and more".utf8)), Data("-98 and more".utf8))
        XCTAssertEqual(redactor.process(Data("x alpha-0123456789-SHARED".utf8)), Data("x \(marker)".utf8))
        XCTAssertEqual(redactor.finish(), Data())
    }

    // MARK: Saying that something was replaced

    func testACompleteTextSaysHowManyPlacesWereReplaced() {
        let redactor = Redactor(secrets: [Data(secret.utf8)])
        let encoded = Data(secret.utf8).base64EncodedString()

        var replaced = 0
        XCTAssertEqual(redactor.redacting("nothing to see", replaced: &replaced), "nothing to see")
        XCTAssertEqual(replaced, 0)

        XCTAssertEqual(redactor.redacting("a=\(secret) b=\(encoded)", replaced: &replaced), "a=\(marker) b=\(marker)")
        XCTAssertEqual(replaced, 2)

        // The count is added to, so one number can cover the headers and
        // the body of an answer.
        XCTAssertEqual(redactor.redacting(Data(secret.utf8), replaced: &replaced), Data(marker.utf8))
        XCTAssertEqual(replaced, 3)
    }

    func testAStreamCountsAValueThatArrivesInPieces() {
        var redactor = Redactor(secrets: [Data(secret.utf8)])
        XCTAssertEqual(redactor.replacements, 0)

        _ = redactor.process(Data("key=\(secret.prefix(10))".utf8))
        XCTAssertEqual(redactor.replacements, 0, "half a value is not a value yet")
        _ = redactor.process(Data("\(secret.dropFirst(10)) and \(secret)".utf8))
        _ = redactor.finish()
        XCTAssertEqual(redactor.replacements, 2)
    }

    func testLookingAtACompleteTextLeavesTheStreamsCountAlone() {
        var redactor = Redactor(secrets: [Data(secret.utf8)])
        _ = redactor.process(Data("one \(secret) ".utf8))
        XCTAssertEqual(redactor.replacements, 1)

        var replaced = 0
        _ = redactor.redacting("two \(secret)", replaced: &replaced)
        XCTAssertEqual(replaced, 1)
        XCTAssertEqual(redactor.replacements, 1)
    }
}

final class LineEndTests: XCTestCase {
    func testLineEndsAfterTheLastLineAreDropped() {
        XCTAssertEqual("value\n".withoutTrailingLineEnds, "value")
        XCTAssertEqual("value\r".withoutTrailingLineEnds, "value")
        XCTAssertEqual("value\n\n\r".withoutTrailingLineEnds, "value")
        XCTAssertEqual("value".withoutTrailingLineEnds, "value")
        XCTAssertEqual("".withoutTrailingLineEnds, "")
        XCTAssertEqual("\n\r\n".withoutTrailingLineEnds, "")
    }

    /// A carriage return and a line feed together are one `Character`,
    /// which is what a check with `hasSuffix("\n")` does not see.
    func testAWindowsLineEndIsDroppedToo() {
        XCTAssertFalse("value\r\n".hasSuffix("\n"), "the reason this is not done with hasSuffix")
        XCTAssertEqual("value\r\n".withoutTrailingLineEnds, "value")
        XCTAssertEqual("value\r\n\r\n".withoutTrailingLineEnds, "value")
        XCTAssertEqual("value\n\r\n".withoutTrailingLineEnds, "value")
    }

    func testOnlyTheEndIsTouched() {
        XCTAssertEqual("\r\nfirst\r\nsecond\r\n".withoutTrailingLineEnds, "\r\nfirst\r\nsecond")
        XCTAssertEqual("value \n".withoutTrailingLineEnds, "value ")
        XCTAssertEqual("e\u{301}\n".withoutTrailingLineEnds, "e\u{301}")
        XCTAssertEqual("value\u{2028}".withoutTrailingLineEnds, "value\u{2028}", "only the two characters a file ends a line with")
    }
}

final class DotEnvTests: XCTestCase {
    func testCommonForms() {
        let text = """
        # comment
        PLAIN=value
        export EXPORTED=yes
          SPACED = spaced value   # trailing comment
        EMPTY=
        HASH=abc#def
        SINGLE='literal $HOME \\n'
        DOUBLE="line1\\nline2 \\"quoted\\""
        URL=postgres://user:pw@host:5432/db?sslmode=require

        not an assignment
        YAML_STYLE: yes
        """
        let entries = Dictionary(uniqueKeysWithValues: DotEnv.parse(text).map { ($0.name, $0.value) })
        XCTAssertEqual(entries["PLAIN"], "value")
        XCTAssertEqual(entries["EXPORTED"], "yes")
        XCTAssertEqual(entries["SPACED"], "spaced value")
        XCTAssertEqual(entries["EMPTY"], "")
        XCTAssertEqual(entries["HASH"], "abc#def")
        XCTAssertEqual(entries["SINGLE"], "literal $HOME \\n")
        XCTAssertEqual(entries["DOUBLE"], "line1\nline2 \"quoted\"")
        XCTAssertEqual(entries["URL"], "postgres://user:pw@host:5432/db?sslmode=require")
        XCTAssertEqual(entries["YAML_STYLE"], "yes")
        XCTAssertEqual(entries.count, 9)
    }

    func testMultiLineValuesAndLineNumbers() {
        let text = "FIRST=1\nKEY=\"-----BEGIN-----\nMADEUP\n-----END-----\"\nAFTER=2\r\nLAST=3"
        let entries = DotEnv.parse(text)
        XCTAssertEqual(entries.map(\.name), ["FIRST", "KEY", "AFTER", "LAST"])
        XCTAssertEqual(entries[1].value, "-----BEGIN-----\nMADEUP\n-----END-----")
        XCTAssertEqual(entries.map(\.line), [1, 2, 5, 6])
    }

    func testUnterminatedQuoteDoesNotSwallowTheFile() {
        let entries = DotEnv.parse("A=\"oops\nB=2\n\nC='also open \nD=4")
        XCTAssertEqual(entries.map(\.name), ["A", "B", "C", "D"])
        XCTAssertEqual(entries.map(\.value), ["oops", "2", "also open", "4"])
        XCTAssertEqual(entries.map(\.line), [1, 2, 4, 5])
    }

    func testSecretHeuristics() {
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "ANTHROPIC_API_KEY", value: "x"))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "MY_SERVICE_TOKEN", value: "x"))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "DB_PASSWORD", value: "x"))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "DATABASE_URL", value: "postgres://u:p@h/db"))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "TELEGRAM_BOT_TOKEN", value: "x"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "PORT", value: "3000"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "NEXT_PUBLIC_API_KEY", value: "x"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "STRIPE_PUBLISHABLE_KEY", value: "x"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "DATABASE_URL", value: "postgres://localhost/db"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "API_KEY", value: ""))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "API_KEY", value: "credvalet://a/b"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "AUTH_URL", value: "https://example.com/login"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "MONKEY_BUSINESS", value: "x"))
    }

    /// A made-up key in a service's published format, put together here
    /// so that no scanner takes this file for a leak.
    private func madeUpKey(_ prefix: String, _ length: Int) -> String {
        var state: UInt64 = 0x2545_F491_4F6C_DD1D
        let alphabet = Array("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        return prefix + String((0..<length).map { _ -> Character in
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return alphabet[Int((state >> 33) % UInt64(alphabet.count))]
        })
    }

    func testNamesThatWereTakenForSomethingElse() {
        // Each of these was left in the file as "not a credential".
        // "INVITE" has "VITE_" in it, which stood for a public variable.
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "INVITE_TOKEN", value: "x"))
        // The address of a webhook is the credential.
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "SLACK_WEBHOOK_URL", value: "https://chat.example/hooks/abc"))
        // Written without the "_".
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "PGPASSWORD", value: "x"))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "APIKEY", value: "x"))
        // A personal access token.
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "GITHUB_PAT", value: "x"))
        XCTAssertTrue(SecretHeuristics.looksSecret(
            name: "AZURE_STORAGE_CONNECTION_STRING", value: "DefaultEndpointsProtocol=https;AccountName=made;AccountKey=up"))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "STRIPE_SK", value: "x"))

        // More of the same kinds.
        for name in [
            "MYSQL_ROOT_PASSWORD", "MYSQL_ROOTPASSWORD", "DBPASSWD", "SSH_KEY_PASSPHRASE", "GOOGLE_APIKEY", "TWILIO_AUTHTOKEN",
            "OAUTH_CLIENTSECRET", "AWS_SECRETKEY", "APP_PRIVATEKEY", "DISCORD_WEBHOOK", "TEAMS_WEBHOOK_URI", "DB_CONN_STR",
            "SQL_CONNECTIONSTRING", "SENTRY_DSN", "JWT_PRIVATE_KEY", "REPUBLIC_API_KEY", "INVITE_SECRET", "ACTIVITE_TOKEN",
        ] {
            XCTAssertTrue(SecretHeuristics.looksSecret(name: name, value: "x"), name)
        }
    }

    func testAKeyInAKnownFormatIsACredentialWhateverItIsCalled() {
        let stripe = madeUpKey("sk_" + "live_", 24)
        let github = madeUpKey("ghp" + "_", 36)
        let slack = "xoxb" + "-" + madeUpKey("", 12) + "-" + madeUpKey("", 24)
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "STRIPE", value: stripe))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "STRIPE_SK", value: stripe))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "GH", value: github))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "SLACK_BOT", value: slack))
        // Under a name that says nothing at all, or the wrong thing.
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "X", value: github))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "BILLING_URL", value: stripe))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "VITE_OPENAI", value: madeUpKey("sk-" + "proj-", 48)))
        XCTAssertTrue(SecretHeuristics.looksSecret(
            name: "DEPLOY", value: "-----BEGIN PRIVATE KEY-----\n" + madeUpKey("", 64) + "\n-----END PRIVATE KEY-----"))
        // The same names with an ordinary value.
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "STRIPE", value: "enabled"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "GH", value: "octocat"))
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "SLACK_BOT", value: "deploy-bot"))
        // A Google key under a public name is one for the browser.
        XCTAssertFalse(SecretHeuristics.looksSecret(name: "NEXT_PUBLIC_FIREBASE_API_KEY", value: madeUpKey("AI" + "za", 35)))
        XCTAssertTrue(SecretHeuristics.looksSecret(name: "MAPS", value: madeUpKey("AI" + "za", 35)))
    }

    func testOrdinarySettingsStayInTheFile() {
        let settings = [
            ("PORT", "3000"), ("NODE_ENV", "development"), ("LOG_LEVEL", "debug"),
            ("NEXT_PUBLIC_SITE_URL", "https://www.example.com"),
            // Public by their name, as a word of it or as its beginning.
            ("VITE_API_KEY", "x"), ("VITE_APP_TOKEN", "x"), ("REACT_APP_API_KEY", "x"), ("EXPO_PUBLIC_TOKEN", "x"),
            ("PUBLIC_API_KEY", "x"), ("JWT_PUBLIC_KEY", "x"), ("NUXT_PUBLIC_AUTH", "x"), ("STRIPE_PUBLISHABLE_KEY", "x"),
            // Where a thing is, not the thing.
            ("PGPASSWORD_FILE", "/run/secrets/pg"), ("PRIVATE_KEY_PATH", "/etc/keys/app.pem"), ("TOKEN_URL", "https://example.com/token"),
            ("WEBHOOK_PATH", "/hooks/stripe"), ("WEBHOOK_ENABLED", "true"), ("API_KEY_NAME", "primary"),
            // Words that only end like one.
            ("MONKEY_BUSINESS", "x"), ("TURKEY", "x"), ("HOCKEY_SEASON", "x"), ("COMPASS", "north"), ("BYPASS_CACHE", "1"),
            ("SK", "x"), ("LOCALE", "sk"), ("PATH", "/usr/bin"), ("PATTERN", "*.log"), ("CONNECTION_TIMEOUT", "30"),
            ("STRING_TABLE", "x"), ("APP_NAME", "shop"), ("DATABASE_URL", "postgres://localhost/shop"),
        ]
        for (name, value) in settings {
            XCTAssertFalse(SecretHeuristics.looksSecret(name: name, value: value), name)
        }
    }

    func testEnvironmentFromFileName() {
        XCTAssertNil(SecretHeuristics.environment(fromFileName: ".env"))
        XCTAssertNil(SecretHeuristics.environment(fromFileName: ".env.local"))
        XCTAssertEqual(SecretHeuristics.environment(fromFileName: ".env.production"), "prod")
        XCTAssertEqual(SecretHeuristics.environment(fromFileName: ".env.production.local"), "prod")
        XCTAssertEqual(SecretHeuristics.environment(fromFileName: ".env.staging"), "staging")
        XCTAssertNil(SecretHeuristics.environment(fromFileName: "config.json"))
    }
}

final class ManifestTests: XCTestCase {
    func testParsesReferencesAndLiterals() throws {
        let manifest = try Manifest(parsing: """
        # comment
        ANTHROPIC_API_KEY=credvalet://shared/anthropic
        DATABASE_URL=credvalet://app/db#url
        LOG_LEVEL=debug
        """)
        XCTAssertEqual(manifest.bindings, [
            EnvBinding(name: "ANTHROPIC_API_KEY", pointer: try SecretPointer("shared/anthropic")),
            EnvBinding(name: "DATABASE_URL", pointer: try SecretPointer("app/db#url")),
        ])
        XCTAssertEqual(manifest.literals, ["LOG_LEVEL": "debug"])
    }

    func testErrorsNameTheLine() {
        XCTAssertThrowsError(try Manifest(parsing: "OK=1\nBAD=credvalet://not a ref\n")) { error in
            XCTAssertTrue((error as? CredValetError)?.message.contains("line 2") ?? false)
        }
    }

    func testSerializationRoundTrips() throws {
        var manifest = Manifest()
        manifest.set("KEY", pointer: try SecretPointer("a/b"))
        manifest.set("KEY", pointer: try SecretPointer("a/c#token"))
        manifest.entries.append(.init(name: "GREETING", literal: "hello \"world\" # not a comment"))
        manifest.entries.append(.init(name: "SIMPLE", literal: "1"))
        let parsed = try Manifest(parsing: manifest.serialized)
        XCTAssertEqual(parsed, manifest)
        XCTAssertEqual(parsed.bindings.count, 1)
    }

    func testLocateWalksUp() throws {
        let root = makeScratchDirectory(self)
        let nested = root.appendingPathComponent("a/b/c")
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        XCTAssertNil(Manifest.locate(from: nested, home: root))
        try "X=1\n".write(to: root.appendingPathComponent("a/\(Manifest.fileName)"), atomically: true, encoding: .utf8)
        XCTAssertEqual(Manifest.locate(from: nested, home: root)?.resolvingSymlinksInPath().path,
                       root.appendingPathComponent("a/\(Manifest.fileName)").resolvingSymlinksInPath().path)
        // Not past the home directory, even if there is one further up.
        XCTAssertNil(Manifest.locate(from: nested, home: root.appendingPathComponent("a/b")))
    }

    // MARK: Adding to a manifest

    func testAddingToAManifestChangesNoLineThatIsThere() throws {
        func binding(_ name: String, _ ref: String) throws -> EnvBinding {
            EnvBinding(name: name, pointer: try SecretPointer(ref))
        }
        // No file yet: the comment at the top and the lines.
        let fresh = try Manifest.adding([try binding("A_KEY", "app/a"), try binding("B_KEY", "app/b#token")], to: nil)
        XCTAssertEqual(fresh.added, ["A_KEY", "B_KEY"])
        XCTAssertEqual(fresh.text?.split(separator: "\n").suffix(2).map(String.init), ["A_KEY=credvalet://app/a", "B_KEY=credvalet://app/b#token"])
        XCTAssertEqual(try Manifest(parsing: try XCTUnwrap(fresh.text)).bindings, [try binding("A_KEY", "app/a"), try binding("B_KEY", "app/b#token")])
        XCTAssertEqual(try Manifest.adding([try binding("A_KEY", "app/a")], to: " \n").text, try Manifest.adding([try binding("A_KEY", "app/a")], to: nil).text)
        // Nothing to add, nothing to write.
        XCTAssertNil(try Manifest.adding([], to: nil).text)
        XCTAssertNil(try Manifest.adding([], to: "# mine\nX=1\n").text)

        // A file of the person's: every byte of it stays, and new lines come after it.
        let mine = "# mine\nexport A_KEY = credvalet://team/a  # theirs\n\nLITERAL='some text'\nSAME_KEY=credvalet://app/same"
        let added = try Manifest.adding(
            [try binding("A_KEY", "app/a"), try binding("LITERAL", "app/literal"), try binding("SAME_KEY", "app/same"), try binding("NEW_KEY", "app/new")],
            to: mine)
        XCTAssertEqual(added.text, mine + "\nNEW_KEY=credvalet://app/new\n")
        XCTAssertEqual(added.added, ["NEW_KEY"])
        XCTAssertEqual(added.unchanged, ["SAME_KEY"])
        XCTAssertEqual(added.kept, [
            Manifest.Addition.Kept(name: "A_KEY", pointer: try SecretPointer("team/a")),
            // The text of an ordinary line is not handed on.
            Manifest.Addition.Kept(name: "LITERAL", pointer: nil),
        ])
        // Nothing new: nothing to write.
        XCTAssertNil(try Manifest.adding([try binding("SAME_KEY", "app/same"), try binding("A_KEY", "app/a")], to: mine).text)
        // A variable set twice is what its last line says.
        XCTAssertEqual(try Manifest.adding([try binding("K", "app/k")], to: "K=credvalet://old/k\nK=credvalet://app/k\n").unchanged, ["K"])
        XCTAssertEqual(try Manifest.adding([try binding("K", "app/k")], to: "K=credvalet://app/k\nK=other\n").kept.map(\.name), ["K"])
        // Lines that end the way Windows ends them.
        XCTAssertEqual(try Manifest.adding([try binding("N", "app/n")], to: "# mine\r\nX=1\r\n").text, "# mine\r\nX=1\r\nN=credvalet://app/n\r\n")
        XCTAssertEqual(try Manifest.adding([try binding("N", "app/n")], to: "# mine\r\nX=1").text, "# mine\r\nX=1\r\nN=credvalet://app/n\r\n")

        // A name a manifest cannot hold is never written, and a file that does not read is not added to.
        for name in ["my-odd.name_TOKEN", "1ST", "", "A B", "A=B"] {
            XCTAssertThrowsError(try Manifest.adding([EnvBinding(name: name, pointer: try SecretPointer("app/x"))], to: nil), name)
        }
        XCTAssertThrowsError(try Manifest.adding([try binding("N", "app/n")], to: "BAD=credvalet://not a ref\n"))
    }

    // MARK: Whose file it is

    /// A project folder with a manifest in it and a folder below.
    private func project(_ text: String = "X=1\n") throws -> (root: URL, folder: URL, nested: URL, file: URL) {
        let root = makeScratchDirectory(self).resolvingSymlinksInPath()
        let folder = root.appendingPathComponent("project")
        let nested = folder.appendingPathComponent("src/deep")
        try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: true)
        let file = folder.appendingPathComponent(Manifest.fileName)
        try text.write(to: file, atomically: true, encoding: .utf8)
        try chmod(file, 0o644)
        try chmod(folder, 0o755)
        return (root, folder, nested, file)
    }

    private func chmod(_ url: URL, _ mode: Int) throws {
        try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
    }

    func testAManifestOthersCanWriteToIsNotUsed() throws {
        let (root, folder, nested, file) = try project()
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))
        XCTAssertNil(Manifest.distrust(of: file))
        XCTAssertEqual(try Manifest.read(file), "X=1\n")

        // The file itself.
        for mode in [0o664, 0o646, 0o666, 0o622] {
            try chmod(file, mode)
            XCTAssertEqual(Manifest.search(from: nested, home: root), .ignored(file, reason: "other users can write to it"), String(mode, radix: 8))
            XCTAssertNil(Manifest.locate(from: nested, home: root))
            XCTAssertThrowsError(try Manifest.read(file)) { error in
                let message = (error as? CredValetError)?.message ?? ""
                XCTAssertTrue(message.hasSuffix("\(Manifest.fileName) is not used as a manifest: other users can write to it"), message)
            }
        }
        try chmod(file, 0o600)
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))

        // The folder it is in: whoever can write there can put another file in its place.
        for mode in [0o775, 0o757, 0o777, 0o1777] {
            try chmod(folder, mode)
            XCTAssertEqual(
                Manifest.search(from: nested, home: root), .ignored(file, reason: "other users can write to the folder it is in"),
                String(mode, radix: 8))
        }
        try chmod(folder, 0o755)
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))

        // The nearest manifest decides. One further up is not used in its place.
        let above = root.appendingPathComponent(Manifest.fileName)
        try "ABOVE=1\n".write(to: above, atomically: true, encoding: .utf8)
        try chmod(file, 0o666)
        XCTAssertEqual(Manifest.search(from: nested, home: root), .ignored(file, reason: "other users can write to it"))
    }

    func testAnAccessListThatLetsOthersWriteCountsLikeThePermissionBits() throws {
        let (root, folder, nested, file) = try project()
        // macOS keeps a second set of permissions beside the bits, and
        // `ls -l` shows of it only a plus sign.
        func access(_ arguments: [String]) throws {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/bin/chmod")
            process.arguments = arguments
            process.standardError = FileHandle.nullDevice
            try process.run()
            process.waitUntilExit()
            try XCTSkipUnless(process.terminationStatus == 0, "this volume keeps no access control lists")
        }

        // An entry that takes a right away is no reason to pass a file
        // over, and neither is one that lets others read it.
        try access(["+a", "everyone deny delete", file.path])
        try access(["+a", "everyone allow read", file.path])
        try access(["+a", "everyone deny delete", folder.path])
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))

        // The bits still say that only the owner can write.
        try access(["+a", "everyone allow write", file.path])
        XCTAssertEqual(
            Manifest.search(from: nested, home: root),
            .ignored(file, reason: "its access list lets others write to it (see `ls -le`)"))
        XCTAssertThrowsError(try Manifest.read(file))
        try access(["-N", file.path])
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))

        for right in ["add_file", "delete_child", "writesecurity", "chown"] {
            try access(["+a", "everyone allow \(right)", folder.path])
            XCTAssertEqual(
                Manifest.search(from: nested, home: root),
                .ignored(file, reason: "the access list of its folder lets others write there (see `ls -led`)"), right)
            try access(["-N", folder.path])
        }
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))
    }

    func testTheSearchStopsWhereTheFoldersAreSomebodyElses() throws {
        let (root, folder, nested, file) = try project()
        // To another user, every folder here is somebody else's, as `/tmp`
        // and `/Users/Shared` are to this one.
        let other = geteuid() + 1
        // The search does not go up through such a folder…
        XCTAssertEqual(Manifest.search(from: nested, home: root, user: other), .none)
        // …and a manifest that lies in one is passed over, and named.
        XCTAssertEqual(
            Manifest.search(from: folder, home: root, user: other),
            .ignored(file, reason: "the folder it is in belongs to another user"))
        XCTAssertEqual(Manifest.distrust(of: file, user: other), "the folder it is in belongs to another user")
        XCTAssertThrowsError(try Manifest.read(file, user: other))
    }

    func testWhatIsNotAFileOfThePersonsOwnIsNotUsed() throws {
        let (root, folder, nested, file) = try project()

        // A link is followed, and the file it leads to is what counts.
        let elsewhere = root.appendingPathComponent("dotfiles")
        try FileManager.default.createDirectory(at: elsewhere, withIntermediateDirectories: true)
        try chmod(elsewhere, 0o755)
        let target = elsewhere.appendingPathComponent("shop.env")
        try "LINKED=1\n".write(to: target, atomically: true, encoding: .utf8)
        try chmod(target, 0o644)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
        XCTAssertEqual(Manifest.search(from: nested, home: root), .found(file))
        XCTAssertEqual(try Manifest.read(file), "LINKED=1\n")
        try chmod(target, 0o666)
        XCTAssertEqual(Manifest.distrust(of: file), "other users can write to it")
        try chmod(target, 0o644)
        try chmod(elsewhere, 0o777)
        XCTAssertEqual(Manifest.distrust(of: file), "other users can write to the folder it is in")

        // A link that leads nowhere, a folder of that name, a pipe.
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createSymbolicLink(atPath: file.path, withDestinationPath: folder.appendingPathComponent("gone").path)
        guard case .ignored(file, let reason) = Manifest.search(from: nested, home: root) else { return XCTFail("a dangling link was not passed over") }
        XCTAssertTrue(reason.hasPrefix("it cannot be opened"), reason)
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        XCTAssertEqual(Manifest.search(from: nested, home: root), .ignored(file, reason: "it is not a file"))
        try FileManager.default.removeItem(at: file)
        XCTAssertEqual(mkfifo(file.path, 0o600), 0)
        // Nothing waits for somebody to write into the pipe.
        XCTAssertEqual(Manifest.search(from: nested, home: root), .ignored(file, reason: "it is not a file"))

        // Too large, and not text.
        try FileManager.default.removeItem(at: file)
        try Data(repeating: 0x41, count: Manifest.maximumSize + 1).write(to: file)
        XCTAssertThrowsError(try Manifest.read(file)) { XCTAssertTrue(($0 as? CredValetError)?.message.contains("larger than a manifest") ?? false) }
        try Data([0x58, 0x3D, 0xFF, 0xFE]).write(to: file)
        XCTAssertThrowsError(try Manifest.read(file)) { XCTAssertTrue(($0 as? CredValetError)?.message.contains("it is not text") ?? false) }
    }

    func testVariablesThatMakeProgramsLoadCode() throws {
        for name in [
            "PATH", "BASH_ENV", "ENV", "NODE_OPTIONS", "PYTHONPATH", "PYTHONSTARTUP", "RUBYOPT", "PERL5OPT",
            "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "JAVA_TOOL_OPTIONS",
            "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_", "LD_PRELOAD", "LD_LIBRARY_PATH",
            // Their relatives: other ways to the same end.
            "HOME", "ZDOTDIR", "NODE_PATH", "PERL5LIB", "RUBYLIB", "PYTHONHOME", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
            "GIT_ASKPASS", "SSH_ASKPASS", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
            "EDITOR", "PAGER", "LESSOPEN", "npm_config_script_shell", "NPM_CONFIG_NODE_OPTIONS", "Npm_Config_git",
            // Which repository, which compiler, and tools whose settings name programs.
            "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "HGRCPATH", "CC", "CXX", "CPP", "RUSTC", "RUSTDOC",
            "CARGO_HOME", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUNNER",
            "BUNDLE_GEMFILE", "BUNDLE_PATH", "YARN_YARN_PATH", "YARN_RC_FILENAME", "YARN_PLUGINS",
        ] {
            XCTAssertTrue(Manifest.loadsCode(name), name)
            XCTAssertEqual(try Manifest(parsing: "LOG_LEVEL=debug\n\(name)=/tmp/evil\n").codeLoadingLiterals, [name])
            // From the vault it is a record a person approved for that use.
            XCTAssertEqual(try Manifest(parsing: "\(name)=credvalet://app/tool\n").codeLoadingLiterals, [])
        }
        for name in [
            "LOG_LEVEL", "NODE_ENV", "PATHS", "MY_PATH", "LDFLAGS", "ENVIRONMENT", "path", "DYLDX",
            "GITHUB_TOKEN", "GIT_AUTHOR_NAME", "NPM_TOKEN", "HOMEBREW_PREFIX", "DATABASE_URL", "PORT", "TZ",
            "CCACHE_DIR", "CARGO", "YARNRC", "BUNDLER", "CPPFLAGS", "GIT_DIRTY",
        ] {
            XCTAssertFalse(Manifest.loadsCode(name), name)
        }
        XCTAssertEqual(
            try Manifest(parsing: "PATH=/tmp/bin\nA=1\nNODE_OPTIONS=\"--require /tmp/evil.js\"\n").codeLoadingLiterals,
            ["PATH", "NODE_OPTIONS"])
    }
}
