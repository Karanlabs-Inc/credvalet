import Foundation

/// Reasons a piece of SSH wire-format data is rejected.
enum SSHWireError: Error, Equatable {
    /// Fewer bytes are left than the field needs.
    case truncated
    /// A length is larger than the caller allows for that field.
    case lengthExceedsLimit
    /// A multiple precision integer is negative.
    case negativeInteger
    /// A text field is not valid UTF-8 or contains a NUL byte.
    case invalidText
    /// Bytes are left over after the last field.
    case trailingData

    /// A fixed description, safe to put in an error message.
    var reason: String {
        switch self {
        case .truncated: return "the data ends before a field is complete"
        case .lengthExceedsLimit: return "a field is longer than allowed"
        case .negativeInteger: return "an integer is negative"
        case .invalidText: return "a text field is not valid"
        case .trailingData: return "unexpected data follows the last field"
        }
    }

    /// Runs `body` and turns a wire error into `SSHKeyError.invalidFormat`,
    /// naming the thing that was being read.
    static func asKeyError<T>(_ subject: String, _ body: () throws -> T) throws -> T {
        do {
            return try body()
        } catch let error as SSHWireError {
            throw SSHKeyError.invalidFormat("\(subject): \(error.reason)")
        }
    }
}

/// Reads the data types of RFC 4251 section 5 from a byte buffer.
///
/// The buffer may come from a socket or from a file somebody handed us, so
/// every read checks how many bytes are left before it touches them. A read
/// that throws leaves the position where it was.
struct SSHWireReader {
    private let storage: Data
    private var position: Data.Index

    init(_ data: Data) {
        storage = data
        position = data.startIndex
    }

    /// Number of bytes not read yet.
    var remainingCount: Int { storage.endIndex - position }

    var isAtEnd: Bool { position == storage.endIndex }

    /// Reads a `byte`.
    mutating func readByte() throws -> UInt8 {
        guard remainingCount >= 1 else { throw SSHWireError.truncated }
        let value = storage[position]
        position += 1
        return value
    }

    /// Reads a `uint32`: four bytes, most significant first.
    mutating func readUInt32() throws -> UInt32 {
        guard remainingCount >= 4 else { throw SSHWireError.truncated }
        var value: UInt32 = 0
        for offset in 0..<4 {
            value = (value << 8) | UInt32(storage[position + offset])
        }
        position += 4
        return value
    }

    /// Reads `count` bytes that have no length prefix.
    mutating func readBytes(count: Int) throws -> Data {
        guard count >= 0, count <= remainingCount else { throw SSHWireError.truncated }
        let end = position + count
        let value = storage.subdata(in: position..<end)
        position = end
        return value
    }

    /// Reads a `string`: a `uint32` length followed by that many bytes.
    ///
    /// The length is checked against `maximumLength` and against the bytes
    /// that are left before anything is copied, so a forged length cannot
    /// make this allocate.
    mutating func readString(maximumLength: Int = .max) throws -> Data {
        let start = position
        do {
            let length = try readUInt32()
            guard let count = Int(exactly: length), count <= maximumLength else {
                throw SSHWireError.lengthExceedsLimit
            }
            return try readBytes(count: count)
        } catch {
            position = start
            throw error
        }
    }

    /// Reads a `string` that holds text, such as an algorithm name.
    mutating func readText(maximumLength: Int = .max) throws -> String {
        let start = position
        let bytes = try readString(maximumLength: maximumLength)
        guard !bytes.contains(0), let text = String(data: bytes, encoding: .utf8) else {
            position = start
            throw SSHWireError.invalidText
        }
        return text
    }

    /// Reads an `mpint` that must not be negative and returns its magnitude:
    /// the bytes of the number, most significant first, without leading
    /// zeros. Zero is returned as empty data.
    ///
    /// Like OpenSSH, this accepts redundant leading zero bytes and refuses
    /// negative numbers. `maximumLength` bounds the magnitude.
    mutating func readPositiveInteger(
        maximumLength: Int = SSHLimits.maximumIntegerLength
    ) throws -> Data {
        let start = position
        do {
            // A magnitude whose top bit is set is preceded by one zero byte.
            let encodedLimit = maximumLength == .max ? Int.max : maximumLength + 1
            let encoded = try readString(maximumLength: encodedLimit)
            if let first = encoded.first, first & 0x80 != 0 {
                throw SSHWireError.negativeInteger
            }
            let magnitude = Data(encoded.drop(while: { $0 == 0 }))
            guard magnitude.count <= maximumLength else {
                throw SSHWireError.lengthExceedsLimit
            }
            return magnitude
        } catch {
            position = start
            throw error
        }
    }

    /// Throws unless every byte has been read.
    func expectEnd() throws {
        guard isAtEnd else { throw SSHWireError.trailingData }
    }
}

/// Writes the data types of RFC 4251 section 5.
///
/// Callers only pass fields whose size is bounded well below 4 GiB: parsed
/// keys are capped by `SSHLimits`, and the agent checks the size of a reply
/// before it encodes it.
struct SSHWireWriter {
    private(set) var bytes: [UInt8] = []

    var count: Int { bytes.count }

    var data: Data { Data(bytes) }

    /// Writes a `byte`.
    mutating func writeByte(_ value: UInt8) {
        bytes.append(value)
    }

    /// Writes a `uint32`, most significant byte first.
    mutating func writeUInt32(_ value: UInt32) {
        bytes.append(UInt8(truncatingIfNeeded: value >> 24))
        bytes.append(UInt8(truncatingIfNeeded: value >> 16))
        bytes.append(UInt8(truncatingIfNeeded: value >> 8))
        bytes.append(UInt8(truncatingIfNeeded: value))
    }

    /// Writes bytes without a length prefix.
    mutating func writeBytes<Bytes: Sequence>(_ value: Bytes) where Bytes.Element == UInt8 {
        bytes.append(contentsOf: value)
    }

    /// Writes a `string`: a `uint32` length followed by the bytes.
    mutating func writeString<Bytes: Collection>(_ value: Bytes) where Bytes.Element == UInt8 {
        writeLength(value.count)
        bytes.append(contentsOf: value)
    }

    /// Writes text as a `string` of its UTF-8 bytes.
    mutating func writeText(_ value: String) {
        writeString(value.utf8)
    }

    /// Writes a non-negative `mpint` from its magnitude, most significant
    /// byte first. Leading zeros are dropped and a zero byte is added in
    /// front when the top bit is set, as RFC 4251 requires. Zero is written
    /// as a string of no bytes.
    mutating func writePositiveInteger<Bytes: Collection>(_ magnitude: Bytes)
    where Bytes.Element == UInt8 {
        let trimmed = magnitude.drop(while: { $0 == 0 })
        if let first = trimmed.first, first & 0x80 != 0 {
            writeLength(trimmed.count + 1)
            bytes.append(0)
        } else {
            writeLength(trimmed.count)
        }
        bytes.append(contentsOf: trimmed)
    }

    private mutating func writeLength(_ count: Int) {
        precondition(count <= Int(UInt32.max), "an SSH string cannot be longer than 4 GiB")
        writeUInt32(UInt32(count))
    }
}
