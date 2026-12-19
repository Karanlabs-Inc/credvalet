import XCTest

@testable import CredValetSSH

/// The expected values were computed with Python's integers.
final class BigUIntTests: XCTestCase {
    /// A number from hexadecimal digits, two per byte.
    private func number(_ hex: String) -> BigUInt {
        var bytes: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            bytes.append(UInt8(hex[index..<next], radix: 16) ?? 0)
            index = next
        }
        return BigUInt(bigEndian: bytes)
    }

    func testBytesRoundTrip() {
        XCTAssertEqual(BigUInt(bigEndian: Data()).bigEndianBytes, Data())
        XCTAssertEqual(BigUInt(bigEndian: Data([0, 0, 0])).bigEndianBytes, Data())
        XCTAssertEqual(BigUInt(bigEndian: Data([0, 0, 1])).bigEndianBytes, Data([1]))
        XCTAssertEqual(BigUInt(bigEndian: Data([0x80])).bigEndianBytes, Data([0x80]))
        for length in 1...40 {
            let bytes = Data((0..<length).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ 1) })
            XCTAssertEqual(BigUInt(bigEndian: bytes).bigEndianBytes, bytes, "length \(length)")
        }
    }

    func testSmallNumbers() {
        XCTAssertTrue(BigUInt.zero.isZero)
        XCTAssertFalse(BigUInt.one.isZero)
        XCTAssertEqual(number("01"), .one)
        XCTAssertEqual(number("0000"), .zero)
        XCTAssertTrue(number("03").isOdd)
        XCTAssertFalse(number("04").isOdd)
        XCTAssertFalse(BigUInt.zero.isOdd)
        XCTAssertTrue(number("010000000000000001").isOdd)
        XCTAssertFalse(number("010000000000000000").isOdd)
    }

    func testBitWidth() {
        XCTAssertEqual(BigUInt.zero.bitWidth, 0)
        XCTAssertEqual(BigUInt.one.bitWidth, 1)
        XCTAssertEqual(number("ff").bitWidth, 8)
        XCTAssertEqual(number("0100").bitWidth, 9)
        XCTAssertEqual(number("ffffffffffffffff").bitWidth, 64)
        XCTAssertEqual(number("010000000000000000").bitWidth, 65)
        XCTAssertEqual(BigUInt(bigEndian: Data([0x80] + [UInt8](repeating: 0, count: 255))).bitWidth, 2048)
        XCTAssertEqual(BigUInt(bigEndian: Data([0x01] + [UInt8](repeating: 0, count: 65))).bitWidth, 521)
    }

    func testDecrement() {
        XCTAssertNil(BigUInt.zero.decremented())
        XCTAssertEqual(BigUInt.one.decremented(), .zero)
        XCTAssertEqual(number("0100").decremented(), number("ff"))
        // The borrow runs through whole digits.
        XCTAssertEqual(number("010000000000000000").decremented(), number("ffffffffffffffff"))
        XCTAssertEqual(
            number("0100000000000000000000000000000000").decremented(),
            number("ffffffffffffffffffffffffffffffff"))
        XCTAssertEqual(
            number("c3a1000000000000000000000000000001").decremented(),
            number("c3a1000000000000000000000000000000"))
    }

    func testProducts() {
        let vectors: [(String, String, String)] = [
            ("9062802e154a5212", "e4a97009546c3308", "80f74a60048a427cce71509900442690"),
            ("010dae9352ec551785", "ad023dcd6066e44d", "b641560723cff094fb2ac3a71d888701"),
            (
                "d287bea5e72d97200846b583bf5d7647", "64389e04cdf6c2e5ebefc0760a04e6a2",
                "526b961e3dc362ab53b4426b5250de6c154f056aa24ed77ea66ea41bb084a2ee"
            ),
            (
                "01c8fe4aa651ce4236da1ce69540ba8dba96b75476543c76d6e0cbd054c8809f1e5c45a2489a89667c6b814e561863e4ccd27e15669fe3f934d45e4faa9311998574",
                "a2308461ededc0ebaa74e9679276cc73589363e42f5a7f6030df0f7a3e2a0141e8db0c6c403987ad011cbc14736b016a",
                "012187873d2e87beb0f9051351b4e5aa51c9cbf23fed08976277ee30d942224e29b7ae16ae56d0111744c409eb0a163b9a10abd43d9deae29b93e38e34d369d1f36c5c0e2c41c6ac5fe32cbe269f17ee3c3f36d46ecbb7adc0eee8e3eed2f39a464bd78ded5e851e1f57e3b72324c692b608"
            ),
            (
                "99a0b49054e6962ed8932449bb5621728fa0f04390076d65d5c0560dbd3ab32aa8bcfa67b52991d114bc59fa7ed0f0160316aea566f0bb07fb2eb829e73db7684c9ea07ead4d93f8150de2bb8a4ca5938838edfac07a2995d67fc2fd3d2e0153a3e0f41eb3df3daf730fa32c1b73299b080432be3dc566858ec06e7b19b1b682",
                "dd2cee187b3ba755bb04bd644242795f8e2af991b2cda163edaadeae42148d2286a2597e5f5fbedbb7ad2cc0678a615c33b47c84782ad9440912f474977d73599f11543bcb4ea87bc930fac6e7ae7577edd87f60c6e7c6296d5c30a37dc63e69677bfc5d6d6bb6f10d489864832f8382c70e4865b0859923605ed4e7b57fb177",
                "84bab261bafcc6f4d4b19406c86eb72000a9941a39b17fb2ddec9a1383e386373b863438e34e4de9b9fe61933f2d22dd08e1a1d571f5286b4e58f019ced02a91641fc6214230fdc13151a2453fbaa5d353d1b9cb8d477e9a6ec0434d770b32b9742c1e6b8f5abc729cab50531ae37c6a5581051decebec88d792a435a95f062c5fdfef6df7beb3fd5847fff8937cafe4d2be88a295e3c057642eb260606b9943790e01b43cf9ba185f63a76e5abc30ff91bc06741048caf5d406142e69ae64fbd0d399d03522916460e2432fc861d282e1089c82483942d2bc7e8698c1d8b51737589c71ade8b656c837e8ce04b2c637f531cba74db63b2f5e4e347e4549b86e"
            ),
            // Every partial product and every carry at its largest.
            (
                "ffffffffffffffffffffffffffffffff", "ffffffffffffffffffffffffffffffffffffffffffffffff",
                "fffffffffffffffffffffffffffffffeffffffffffffffff00000000000000000000000000000001"
            ),
        ]
        for (a, b, product) in vectors {
            XCTAssertEqual(number(a).multiplied(by: number(b)), number(product))
            XCTAssertEqual(number(b).multiplied(by: number(a)), number(product))
        }
        XCTAssertEqual(number("1234").multiplied(by: .zero), .zero)
        XCTAssertEqual(BigUInt.zero.multiplied(by: number("1234")), .zero)
        XCTAssertEqual(number("1234").multiplied(by: .one), number("1234"))
    }

    func testRemainders() {
        let vectors: [(String, String, String)] = [
            // Smaller than the modulus: unchanged.
            ("bea912e475825c88", "cd5fb5c5ee44d10f", "bea912e475825c88"),
            ("83b58a3113e0f5809aab5e9319ffffcd", "aff360084bac5cf6", "6e779e758c7c5c07"),
            ("02d7cd83e1485df845a2b73d531f5f2f04", "01f3a9341db23ea20a", "f6037eb81ff6aa20"),
            (
                "9eed39f3c668a8a1a8c3d14daf7d534c5a99c1084255c6a47554c0b68a39c70d17ce79cca76fb86fbf03a5048c700b8442117eb6f08519676b70022314208c1e",
                "e7fef9b96ecd279817b3151eb8113a5a65977385505bd06b0e39f45621132623",
                "3f953e7d6d0217e2ae9ee2732faac6ee07f63fe62612c45939e4adc89c78658a"
            ),
            (
                "878beea2769ff9b1b4e1535637527498487a959599007447853bd64c1e6fe2789498c6686e3ea7dd06a700b4c8d140163e96e54f2a5b3cbb8f9d92490cf009ffc0b81240846b0a5509b324884fdf236f68c57a1c2d96ac245248353d53984cf554f41fdd605a3a5bb017d6959b8bfb0dd53e0a4a24839e5ef2c1ad2b6c86de05",
                "172fc80b6a2a2d2ca882c1c7206bf1c25552959d4c6b32bc7666149227731a5165e9b6ba3e9ef3028ea9d237db95035b5c584c3d50bf61e8389b5e1fd726bb51ff0037071fc5f69b888eb8f90d43b60d1fe5d48b8680f4c2d4ec36e0a7b7fdd690b5384795c51d187f925099e6b722d77235774904a1c3c431cb421638c1e884",
                "139d066963cd17d26a538a729536bbcc9ddda9831ae87699353d6f7159305ee1970834c53523e8d03d55e59d7ee82f4d70dd681c969e53327494bba9d92e6165c5b6ff1ce58d394b5ee987ab0d8c952dc94853628d11e45629ab22da0d0057c4816a06777380a8e1323c439419f84cd89a32b5dd0d5acb89f9c962bc50bd5371"
            ),
            // A 2048-bit number modulo a 1024-bit one, the sizes of an RSA key.
            (
                "c499f581f050c95c8abb8ca1821018ce9d0785044fea673a2a4279da99081c3d3c4e05e7b700d22cc53635150a60d5c65ceb26d9bc20393189dad63680a0f02b487684e79a77641e3510ffd9a5ecdafcd67540809831d1d5658c81927e921b5e1bd9aa55afef814fe6074b09daad38eaceb0aa19b4fa484dc53c07a9515df5fa5f41f07dc82364f6ba4ddd5a44a83004c65213740eed4d96c96d4f7d33e97a581b8c35fa4de880d3b3ab37ccd59fbb31ae2db88239bd2bff2e0d2e9f422b6d9bf896fc8561d26985567ea383fbce70047894b9457a4b9f70036e8475d8bbc33ef6cab0cadf2cb0336bce9c414655a1777e80b3cac7f43b31c640e82e2ffb2518",
                "fec078848d8b36cfda4a9ecea3e22a97d181aad9d5c771ea209148143fa29108eb36c7d7a8f32758f6a2b75e06c0fc3f0ea2d1803a9b93c3068c961b2e9f95bf612af16c408b63183a3d3baa7f840fe8c1f8174f20e85885640bb7ea8bc48fb8a9fab5889e8b6c485c48cfa53ccd90a449beea4c02af740cefe9e83f62dcbdab",
                "3c5a2fdfd932e133acd9612f53950ec59216bcabf2794f291064df138fc22c5ae5a32a8b0ebcc877dfabca63f83f4306ed5510c00fc76ea7c9f0791653653af8b9a9ac456221976f2deef7db8d023bed8e784d82c843bf99f132f94ddd91cd559bc3db0cabd513ab51eda0f3475374f4b31055d579cee34899ed5c2a9bc31a97"
            ),
            // The modulus is much longer than the number.
            (
                "0b6837100638e0026af17da5bd",
                "0e130b425594e9757c1e795bb82e5b7e7dfc54463a6be69039ca06fe4259876f01571217abe6",
                "0b6837100638e0026af17da5bd"
            ),
            // Exact multiples leave nothing.
            ("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", "ffffffffffffffff", ""),
            (
                "08ad36bb297e77cb3d13085798a35bf01d873fb8273c93e494601a7f83f18ff802aa45bf131a",
                "a32555d826e1ee3e1be9007d3669c05272b8b76b07e27acf2a", ""
            ),
            // A power of two as modulus keeps the low bits.
            (
                "0b33c338f828009a2b51f2223ea7faae6466f1d243ce84f6a5a98e94b57fa6a692722f758b5e",
                "0100000000000000000000000000000000", "84f6a5a98e94b57fa6a692722f758b5e"
            ),
            // One below and one above the modulus.
            (
                "903abd9cbffba5e1e2e8cf266a51cb4aafa5d9d7e6f7350f",
                "903abd9cbffba5e1e2e8cf266a51cb4aafa5d9d7e6f73510",
                "903abd9cbffba5e1e2e8cf266a51cb4aafa5d9d7e6f7350f"
            ),
            (
                "903abd9cbffba5e1e2e8cf266a51cb4aafa5d9d7e6f73511",
                "903abd9cbffba5e1e2e8cf266a51cb4aafa5d9d7e6f73510", "01"
            ),
        ]
        for (a, modulus, remainder) in vectors {
            XCTAssertEqual(number(a).remainder(dividingBy: number(modulus)), number(remainder))
        }
    }

    func testRemainderEdgeCases() {
        XCTAssertNil(number("1234").remainder(dividingBy: .zero))
        XCTAssertEqual(BigUInt.zero.remainder(dividingBy: number("1234")), .zero)
        XCTAssertEqual(number("1234").remainder(dividingBy: .one), .zero)
        XCTAssertEqual(number("1234").remainder(dividingBy: number("1234")), .zero)
        XCTAssertEqual(number("07").remainder(dividingBy: number("02")), .one)
    }

    /// (a·m) mod m = 0 and (m − 1) mod m = m − 1, for random numbers of
    /// lengths around the digit boundaries.
    func testProductAndRemainderAgree() throws {
        var generator = SystemRandomNumberGenerator()
        for length in [1, 7, 8, 9, 15, 16, 17, 24, 63, 64, 65, 128] {
            for _ in 0..<4 {
                var aBytes = (0..<length).map { _ in UInt8.random(in: 0...255, using: &generator) }
                var mBytes = (0..<(length / 2 + 1)).map { _ in UInt8.random(in: 0...255, using: &generator) }
                aBytes[0] |= 1
                mBytes[0] |= 1
                let a = BigUInt(bigEndian: aBytes)
                let modulus = BigUInt(bigEndian: mBytes)
                let product = a.multiplied(by: modulus)
                XCTAssertEqual(product.remainder(dividingBy: modulus), .zero)
                XCTAssertEqual(product.remainder(dividingBy: a), .zero)
                let below = try XCTUnwrap(modulus.decremented())
                XCTAssertEqual(below.remainder(dividingBy: modulus), below)
            }
        }
    }
}
