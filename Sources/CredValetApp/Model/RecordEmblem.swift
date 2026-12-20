import Foundation
import CredValetCore

/// What stands in front of a record in a list: the logo of its service,
/// the first letter of the service in a colour of that service's own, or
/// a picture of the record's kind.
///
/// Most records are API keys. With a key drawn in front of every one of
/// them the pictures say nothing, and a list has to be read name by name.
/// A logo is found at a glance. Where the app has none, a letter and a
/// colour that stay the same for a service still are.
enum RecordEmblem: Equatable {
    /// The service's own mark.
    case logo(ServiceLogo)
    /// A letter, and which of the `tones` it is drawn in.
    case monogram(String, tone: Int)
    /// The record has no service to name: the picture of its kind.
    case kind

    /// How many colours there are to give out.
    static let tones = 8

    static func of(_ record: RecordInfo) -> RecordEmblem {
        let service = record.service?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !service.isEmpty { return of(service: service) ?? .kind }
        // A record need not name its service for its name to say it:
        // `infra/aws`. The last part that has a logo, which is how the
        // catalog reads a name as well.
        if let logo = record.ref.segments.reversed().lazy.compactMap({ ServiceLogo.of(service: $0) }).first {
            return .logo(logo)
        }
        return .kind
    }

    /// What stands for a service wherever it is named: its logo, or its
    /// letter. Nothing for a name without a letter in it.
    static func of(service: String) -> RecordEmblem? {
        let service = service.trimmingCharacters(in: .whitespacesAndNewlines)
        if let logo = ServiceLogo.of(service: service) { return .logo(logo) }
        let name = ServiceCatalog.definition(id: service)?.name ?? service
        guard let letter = name.first(where: { $0.isLetter || $0.isNumber }) else { return nil }
        return .monogram(String(letter).uppercased(), tone: tone(of: service))
    }

    /// The same number for the same service on every run and every
    /// machine, which the hashes of the standard library are not.
    static func tone(of service: String) -> Int {
        var hash: UInt32 = 2_166_136_261
        for byte in service.lowercased().utf8 {
            hash = (hash ^ UInt32(byte)) &* 16_777_619
        }
        return Int(hash % UInt32(tones))
    }
}
