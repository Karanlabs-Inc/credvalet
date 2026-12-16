import Foundation
import Security

/// The numbers of an RSA private key as OpenSSH stores them. Each is a
/// magnitude: bytes, most significant first, without leading zeros.
struct RSAPrivateKeyParameters: Sendable {
    /// n
    let modulus: Data
    /// e
    let publicExponent: Data
    /// d
    let privateExponent: Data
    /// The inverse of q modulo p, which OpenSSH calls `iqmp`.
    let coefficient: Data
    /// p
    let prime1: Data
    /// q
    let prime2: Data
}

/// The hash of an RSA signature, chosen by the flags of a sign request.
enum RSASignatureHash: Sendable {
    case sha256
    case sha512

    /// Flag bit asking for `rsa-sha2-256` (`SSH_AGENT_RSA_SHA2_256`).
    static let sha256Flag: UInt32 = 0x02
    /// Flag bit asking for `rsa-sha2-512` (`SSH_AGENT_RSA_SHA2_512`).
    static let sha512Flag: UInt32 = 0x04

    /// Picks the hash the way OpenSSH's agent does: SHA-256 wins when both
    /// bits are set. Nil when neither is, which would mean SHA-1.
    init?(flags: UInt32) {
        if flags & RSASignatureHash.sha256Flag != 0 {
            self = .sha256
        } else if flags & RSASignatureHash.sha512Flag != 0 {
            self = .sha512
        } else {
            return nil
        }
    }

    /// Name of the signature algorithm, as it appears in the signature blob.
    var signatureAlgorithm: String {
        switch self {
        case .sha256: return "rsa-sha2-256"
        case .sha512: return "rsa-sha2-512"
        }
    }

    fileprivate var secKeyAlgorithm: SecKeyAlgorithm {
        switch self {
        case .sha256: return .rsaSignatureMessagePKCS1v15SHA256
        case .sha512: return .rsaSignatureMessagePKCS1v15SHA512
        }
    }
}

/// Signs with an RSA key through the Security framework.
///
/// The key is created from data and lives in this process only. Nothing is
/// written to or read from a keychain.
final class RSASigner: @unchecked Sendable {
    // SecKey is immutable and may be used from any thread.
    private let privateKey: SecKey
    private let publicKey: SecKey
    private let modulusLength: Int

    /// Checks that the numbers form one RSA key and prepares it for signing.
    ///
    /// The checks catch a damaged or mixed-up key when it is added rather
    /// than when it is first used: n = p·q, the private exponent undoes the
    /// public one modulo p−1 and q−1, and the stored coefficient is the
    /// inverse of q modulo p. Whether p and q are prime is not checked.
    init(parameters: RSAPrivateKeyParameters) throws {
        let modulus = BigUInt(bigEndian: parameters.modulus)
        let publicExponent = BigUInt(bigEndian: parameters.publicExponent)
        let privateExponent = BigUInt(bigEndian: parameters.privateExponent)
        let coefficient = BigUInt(bigEndian: parameters.coefficient)
        let prime1 = BigUInt(bigEndian: parameters.prime1)
        let prime2 = BigUInt(bigEndian: parameters.prime2)

        guard prime1.isOdd, prime2.isOdd, prime1 != .one, prime2 != .one, prime1 != prime2 else {
            throw SSHKeyError.inconsistentKey("the RSA primes are not usable")
        }
        guard prime1.multiplied(by: prime2) == modulus else {
            throw SSHKeyError.inconsistentKey("the RSA modulus is not the product of the primes")
        }
        guard
            let prime1Minus1 = prime1.decremented(),
            let prime2Minus1 = prime2.decremented(),
            let exponent1 = privateExponent.remainder(dividingBy: prime1Minus1),
            let exponent2 = privateExponent.remainder(dividingBy: prime2Minus1),
            publicExponent.multiplied(by: exponent1).remainder(dividingBy: prime1Minus1) == .one,
            publicExponent.multiplied(by: exponent2).remainder(dividingBy: prime2Minus1) == .one
        else {
            throw SSHKeyError.inconsistentKey("the RSA private exponent does not match the public exponent")
        }
        guard
            coefficient.bitWidth <= prime1.bitWidth,
            coefficient.multiplied(by: prime2).remainder(dividingBy: prime1) == .one
        else {
            throw SSHKeyError.inconsistentKey("the RSA coefficient does not match the primes")
        }

        // RSAPrivateKey of PKCS#1 (RFC 8017, appendix A.1.2), two-prime form.
        let privateDER = DER.sequence([
            DER.integer([UInt8]()),  // version 0
            DER.integer(parameters.modulus),
            DER.integer(parameters.publicExponent),
            DER.integer(parameters.privateExponent),
            DER.integer(parameters.prime1),
            DER.integer(parameters.prime2),
            DER.integer(exponent1.bigEndianBytes),
            DER.integer(exponent2.bigEndianBytes),
            DER.integer(parameters.coefficient),
        ])
        // RSAPublicKey of PKCS#1 (RFC 8017, appendix A.1.1).
        let publicDER = DER.sequence([
            DER.integer(parameters.modulus),
            DER.integer(parameters.publicExponent),
        ])

        privateKey = try RSASigner.makeKey(privateDER, keyClass: kSecAttrKeyClassPrivate)
        publicKey = try RSASigner.makeKey(publicDER, keyClass: kSecAttrKeyClassPublic)
        modulusLength = parameters.modulus.count
    }

    /// Returns the RSASSA-PKCS1-v1_5 signature of `data`, as long as the
    /// modulus.
    func signature(for data: Data, hash: RSASignatureHash) throws -> Data {
        var error: Unmanaged<CFError>?
        guard
            let created = SecKeyCreateSignature(
                privateKey, hash.secKeyAlgorithm, data as CFData, &error)
        else {
            throw SSHKeyError.signingFailed(
                "the system could not sign with the RSA key (\(RSASigner.describe(error)))")
        }
        let signature = created as Data

        // A signature computed with the Chinese remainder theorem from
        // faulty numbers can give away a prime. Never hand one out without
        // checking it against the public key; verifying is cheap.
        var verifyError: Unmanaged<CFError>?
        let verified = SecKeyVerifySignature(
            publicKey, hash.secKeyAlgorithm, data as CFData, created, &verifyError)
        _ = verifyError?.takeRetainedValue()
        guard verified, signature.count <= modulusLength else {
            throw SSHKeyError.signingFailed("the RSA signature did not verify against the public key")
        }

        // RFC 8332 wants the signature to have the length of the modulus.
        return Data(repeating: 0, count: modulusLength - signature.count) + signature
    }

    private static func makeKey(_ der: [UInt8], keyClass: CFString) throws -> SecKey {
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: keyClass,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(Data(der) as CFData, attributes as CFDictionary, &error)
        else {
            throw SSHKeyError.invalidFormat(
                "the system did not accept the RSA key (\(describe(error)))")
        }
        return key
    }

    /// Domain and code of a Security error. Its own description is left out
    /// so that nothing it might say about the key reaches a log.
    private static func describe(_ error: Unmanaged<CFError>?) -> String {
        guard let error = error?.takeRetainedValue() else {
            return "no error given"
        }
        let bridged = error as Error as NSError
        return "\(bridged.domain) \(bridged.code)"
    }
}
