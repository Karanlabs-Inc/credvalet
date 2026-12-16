import Foundation

/// The error every layer of kasa reports.
///
/// It crosses the socket as JSON, so the code is a stable string a client can
/// branch on and the message is text meant for a person. A message never
/// contains a value that came from a secret field.
public struct KasaError: Error, Codable, Sendable, Equatable, CustomStringConvertible {
    public enum Code: String, Codable, Sendable {
        /// The request was malformed or named something that makes no sense.
        case invalid
        /// No record, field or grant with that name.
        case notFound
        /// A record with that ref already exists.
        case exists
        /// Policy refused, or a person declined the approval.
        case denied
        /// The daemon is not running or could not be reached.
        case unavailable
        /// The vault could not be opened or written.
        case storage
        /// The operation started and then failed.
        case failed
        /// A bug: something that should not be possible.
        case `internal`
    }

    public var code: Code
    public var message: String

    public init(_ code: Code, _ message: String) {
        self.code = code
        self.message = message
    }

    public var description: String { message }

    public static func invalid(_ message: String) -> KasaError { KasaError(.invalid, message) }
    public static func notFound(_ message: String) -> KasaError { KasaError(.notFound, message) }
    public static func exists(_ message: String) -> KasaError { KasaError(.exists, message) }
    public static func denied(_ message: String) -> KasaError { KasaError(.denied, message) }
    public static func unavailable(_ message: String) -> KasaError { KasaError(.unavailable, message) }
    public static func storage(_ message: String) -> KasaError { KasaError(.storage, message) }
    public static func failed(_ message: String) -> KasaError { KasaError(.failed, message) }
    public static func `internal`(_ message: String) -> KasaError { KasaError(.internal, message) }

    /// Wraps any error, keeping a `KasaError` as it is.
    public static func wrap(_ error: Error) -> KasaError {
        if let error = error as? KasaError { return error }
        return KasaError(.failed, String(describing: error))
    }
}

extension KasaError: LocalizedError {
    public var errorDescription: String? { message }
}
