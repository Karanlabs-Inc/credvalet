import AppKit
import CredValetCore
import SwiftUI
import XCTest
@testable import CredValetApp

/// The logos of services, which the app draws itself from the paths in
/// `ServiceLogoDrawings.swift`.
@MainActor
final class ServiceLogoTests: XCTestCase {
    func testEveryLogoHasADrawingInsideItsBox() {
        // A mark may touch the sides of its box, and as its makers drew
        // it, be a hair over: a tile has room around the box.
        let box = CGRect(x: 0, y: 0, width: IconDrawing.box, height: IconDrawing.box).insetBy(dx: -0.1, dy: -0.1)
        for logo in ServiceLogo.allCases {
            let drawing = logo.drawing
            XCTAssertFalse(drawing.shapes.isEmpty, "\(logo.rawValue) is empty")
            for shape in drawing.shapes {
                XCTAssertFalse(shape.path.isEmpty, "\(logo.rawValue) has a shape that is nothing")
                XCTAssertTrue(shape.opacity > 0 && shape.opacity <= 1, "\(logo.rawValue) has a shape that is not seen")
                // Where the shape is, not where the points that bend its
                // curves are: those may lie outside.
                let bounds = shape.path.cgPath.boundingBoxOfPath
                XCTAssertTrue(box.contains(bounds), "\(logo.rawValue) leaves its box: \(bounds)")
            }
        }
    }

    func testALogoFillsMostOfItsBox() {
        // A mark drawn small in a corner of its box would be a speck on
        // its tile.
        for logo in ServiceLogo.allCases {
            let bounds = logo.drawing.shapes.reduce(CGRect.null) { $0.union($1.path.cgPath.boundingBoxOfPath) }
            XCTAssertGreaterThan(max(bounds.width, bounds.height), 16, "\(logo.rawValue) is small: \(bounds)")
            XCTAssertEqual(bounds.midX, 12, accuracy: 2.5, "\(logo.rawValue) is off to a side")
            XCTAssertEqual(bounds.midY, 12, accuracy: 2.5, "\(logo.rawValue) is off to the top or the bottom")
        }
    }

    func testNoTwoLogosAreTheSameDrawing() {
        let sources = ServiceLogo.allCases.map { $0.source.shapes.map(\.path).joined(separator: "|") }
        XCTAssertEqual(Set(sources).count, ServiceLogo.allCases.count)
    }

    func testEveryLogoHasANameAndEveryNameIsWrittenAsItIsLookedUp() {
        XCTAssertEqual(Set(ServiceLogo.names.values), Set(ServiceLogo.allCases), "a logo no service is shown by")
        for name in ServiceLogo.names.keys {
            XCTAssertFalse(name.isEmpty)
            XCTAssertEqual(ServiceLogo.folded(name), name, "\(name) would never be found")
        }
    }

    func testAServiceIsFoundHoweverItIsWritten() {
        XCTAssertEqual(ServiceLogo.of(service: "stripe"), .stripe)
        XCTAssertEqual(ServiceLogo.of(service: "Stripe"), .stripe)
        XCTAssertEqual(ServiceLogo.of(service: "google-maps"), .googleMaps)
        XCTAssertEqual(ServiceLogo.of(service: "Google Maps"), .googleMaps)
        XCTAssertEqual(ServiceLogo.of(service: "Fly.io"), .fly)
        XCTAssertEqual(ServiceLogo.of(service: "app_store_connect"), .appStore)
        XCTAssertEqual(ServiceLogo.of(service: "twitter"), .x)
        XCTAssertNil(ServiceLogo.of(service: ""))
        XCTAssertNil(ServiceLogo.of(service: "--"))
        XCTAssertNil(ServiceLogo.of(service: "acme-internal"))
        // Letters the table is not written in are not letters of a name
        // in it, and are not taken for ones that are.
        XCTAssertNil(ServiceLogo.of(service: "strıpe"))
        XCTAssertNil(ServiceLogo.of(service: "şx"))
        XCTAssertNil(ServiceLogo.of(service: "x٣"))
        XCTAssertEqual(ServiceLogo.folded("Hugging  Face!"), "huggingface")
        XCTAssertEqual(ServiceLogo.folded("şx"), "")
    }

    func testEveryServiceOfTheCatalogueHasItsLogoUnderItsNameToo() {
        for definition in ServiceCatalog.all {
            XCTAssertEqual(
                ServiceLogo.of(service: definition.name), ServiceLogo.of(service: definition.id),
                "\(definition.id) and \(definition.name) are one service")
        }
    }

    func testTheServicesOfTheCatalogueWithoutALogoAreTheOnesKnownToHaveNone() {
        // A service new to the catalogue gets a logo, in
        // scripts/icons/services, or is named here as one whose mark was
        // not to be had in one colour.
        let without = ServiceCatalog.all.map(\.id).filter { ServiceLogo.of(service: $0) == nil }
        XCTAssertEqual(
            Set(without),
            ["pinecone", "serper", "serpapi", "apify", "dataforseo", "polar", "postmark", "openweather"])
    }

    func testAMarkCanBeSeenOnItsColour() {
        XCTAssertFalse(ServiceLogo.github.hasDarkInk)
        XCTAssertFalse(ServiceLogo.stripe.hasDarkInk)
        XCTAssertFalse(ServiceLogo.telegram.hasDarkInk)
        XCTAssertTrue(ServiceLogo.huggingface.hasDarkInk, "white on yellow is not seen")
        XCTAssertTrue(ServiceLogo.deepgram.hasDarkInk, "nor on a bright green")
        let dark = 0.0015
        for logo in ServiceLogo.allCases {
            XCTAssertTrue((0...1).contains(logo.luminance), logo.rawValue)
            let ink = logo.hasDarkInk ? dark : 1
            let contrast = (max(ink, logo.luminance) + 0.05) / (min(ink, logo.luminance) + 0.05)
            XCTAssertGreaterThan(contrast, 2, "\(logo.rawValue) is hard to see on its colour")
        }
    }

    func testAPictureIsAsLargeAsAskedAndHasTheTileInIt() throws {
        let logo = ServiceLogo.stripe.picture(size: 16)
        XCTAssertEqual(logo.size, NSSize(width: 16, height: 16))
        XCTAssertGreaterThan(try Self.alpha(of: logo, at: CGPoint(x: 8, y: 2)), 0.9, "the tile")

        // In a menu: the emblem, and room before the name.
        let wide = NSSize(width: 16 + ServicePictures.gap, height: 16)
        for picture in [
            ServicePictures.picture(of: "stripe", scheme: .light),
            ServicePictures.picture(of: "pinecone", scheme: .dark),
            // No service at all is shown by the picture of the record's kind.
            ServicePictures.picture(of: RecordKind.apiKey, scheme: .light),
        ] {
            XCTAssertEqual(picture.size, wide)
            XCTAssertGreaterThan(try Self.alpha(of: picture, at: CGPoint(x: 8, y: 2)), 0.9, "the tile")
            XCTAssertEqual(try Self.alpha(of: picture, at: CGPoint(x: 18, y: 8)), 0, "the room after it")
        }
        // The same picture is handed out again: a menu asks for it each
        // time it is put together.
        XCTAssertTrue(
            ServicePictures.picture(of: "stripe", scheme: .light) === ServicePictures.picture(of: "stripe", scheme: .light))
        XCTAssertFalse(
            ServicePictures.picture(of: RecordKind.apiKey, scheme: .light)
                === ServicePictures.picture(of: RecordKind.sshKey, scheme: .light))
    }

    /// How opaque a picture is at a point, counted from its top left.
    private static func alpha(of picture: NSImage, at point: CGPoint) throws -> CGFloat {
        let bitmap = try XCTUnwrap(NSBitmapImageRep(
            bitmapDataPlanes: nil, pixelsWide: Int(picture.size.width), pixelsHigh: Int(picture.size.height),
            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
            bytesPerRow: 0, bitsPerPixel: 0))
        let context = try XCTUnwrap(NSGraphicsContext(bitmapImageRep: bitmap))
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = context
        picture.draw(in: NSRect(origin: .zero, size: picture.size))
        NSGraphicsContext.restoreGraphicsState()
        return try XCTUnwrap(bitmap.colorAt(x: Int(point.x), y: Int(point.y))).alphaComponent
    }
}
