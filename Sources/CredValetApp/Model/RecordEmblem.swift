import Foundation
import CredValetCore

/// What stands in front of a record in a list: the first letter of its
/// service in a colour of that service's own, or a picture of its kind.
///
/// Most records are API keys. With a key drawn in front of every one of
/// them the pictures say nothing, and a list has to be read name by name.
/// A letter and a colour that stay the same for a service can be found
/// at a glance.
enum RecordEmblem: Equatable {
    /// A letter, and which of the `tones` it is drawn in.
    case monogram(String, tone: Int)
    /// The record has no service to name: the picture of its kind.
    case kind

    /// How many colours there are to give out.
    static let tones = 8

    static func of(_ record: RecordInfo) -> RecordEmblem {
        guard let service = record.service?.trimmingCharacters(in: .whitespacesAndNewlines), !service.isEmpty
        else { return .kind }
        let name = ServiceCatalog.definition(id: service)?.name ?? service
        guard let letter = name.first(where: { $0.isLetter || $0.isNumber }) else { return .kind }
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
