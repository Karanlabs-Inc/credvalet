import Foundation
import NIOCore
import NIOPosix
import XCTest

@testable import CredValetProxy

/// The relay on its own, between two connections the test makes itself.
final class TunnelHandlerTests: XCTestCase {
    func testAnEndThatIsBeingClosedKeepsReading() throws {
        let group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        defer { try? group.syncShutdownGracefully() }

        // A listener whose first two connections become the two ends of a
        // tunnel. The first end closes the way a connection under TLS does.
        let ends = Ends()
        let server = try ServerBootstrap(group: group)
            .serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                channel.eventLoop.makeCompletedFuture {
                    let end = TunnelHandler()
                    if ends.count == 0 {
                        try channel.pipeline.syncOperations.addHandler(ClosesOnlyAfterHearingFromThePeer())
                    }
                    try channel.pipeline.syncOperations.addHandler(end)
                    ends.append(end, channel)
                }
            }
            .bind(host: "127.0.0.1", port: 0)
            .wait()
        defer { try? server.close().wait() }
        let port = try XCTUnwrap(server.localAddress?.port)

        let sender = try RawClient(port: port, readTimeout: 20)
        XCTAssertTrue(eventually { ends.count == 1 })
        var receiver: RawClient? = try RawClient(port: port)
        XCTAssertTrue(eventually { ends.count == 2 })
        XCTAssertNotNil(receiver)
        let (first, second) = (ends.handler(0), ends.handler(1))
        try server.eventLoop.submit { TunnelHandler.link(first, second) }.wait()

        // One side sends far more than fits into the buffers on the way, and
        // the other side reads nothing. The relay has to stop reading.
        let sending = DispatchGroup()
        DispatchQueue.global().async(group: sending) {
            sender.send(String(repeating: "x", count: 16 * 1024 * 1024))
        }
        XCTAssertTrue(eventually { !ends.channel(1).isWritable }, "the end that is not read from fills up")
        Thread.sleep(forTimeInterval: 0.2)

        // The side that was not reading goes away. Its partner is closed,
        // and that close completes only if the partner still reads.
        let started = Date()
        receiver = nil
        XCTAssertEqual(sender.readToEnd(), "")
        XCTAssertLessThan(Date().timeIntervalSince(started), 10, "the remaining end was not closed")
        XCTAssertEqual(sending.wait(timeout: .now() + 10), .success)
    }
}

/// The ends of the tunnel under test, in the order they were accepted.
private final class Ends: @unchecked Sendable {
    private let lock = NSLock()
    private var accepted: [(handler: TunnelHandler, channel: Channel)] = []

    var count: Int { self.lock.withLock { self.accepted.count } }

    func append(_ handler: TunnelHandler, _ channel: Channel) {
        self.lock.withLock { self.accepted.append((handler, channel)) }
    }

    func handler(_ index: Int) -> TunnelHandler { self.lock.withLock { self.accepted[index].handler } }
    func channel(_ index: Int) -> Channel { self.lock.withLock { self.accepted[index].channel } }
}

/// Stands in for a TLS layer, which closes in two steps: it sends its
/// closing message and then waits for the peer's. Here the close is held
/// back until something has been read from the peer, which only happens on a
/// channel that keeps reading.
private final class ClosesOnlyAfterHearingFromThePeer: ChannelDuplexHandler {
    typealias InboundIn = ByteBuffer
    typealias OutboundIn = ByteBuffer

    private var waiting: (mode: CloseMode, promise: EventLoopPromise<Void>?)?

    func close(context: ChannelHandlerContext, mode: CloseMode, promise: EventLoopPromise<Void>?) {
        if self.waiting == nil {
            self.waiting = (mode, promise)
        } else {
            context.close(mode: mode, promise: promise)
        }
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        context.fireChannelRead(data)
        if let waiting = self.waiting {
            self.waiting = nil
            context.close(mode: waiting.mode, promise: waiting.promise)
        }
    }
}
