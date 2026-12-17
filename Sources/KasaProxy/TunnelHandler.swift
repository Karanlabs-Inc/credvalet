import NIOCore

/// One end of a blind tunnel. Two of them, linked, relay bytes between the
/// client and the origin without looking at them.
///
/// Each end reads only while the other can write, so a slow side slows the
/// fast one down instead of filling memory. When one side stops sending, the
/// other side's output is shut down after everything has been delivered, and
/// the tunnel is gone once both directions are.
final class TunnelHandler: ChannelDuplexHandler {
    typealias InboundIn = ByteBuffer
    typealias OutboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    private var partner: TunnelHandler?
    private var context: ChannelHandlerContext?
    private var readPending = false
    /// This end's peer has stopped sending.
    private var inputClosed = false
    /// Shutting down this end's output has been asked for.
    private var outputClosing = false
    /// This end's output has been shut down.
    private var outputClosed = false
    /// This end is being closed for good.
    private var closing = false

    /// Connects two ends and starts the flow in both directions.
    static func link(_ first: TunnelHandler, _ second: TunnelHandler) {
        first.forward(to: second)
        second.forward(to: first)
    }

    /// Makes this end pass on what it reads to `sink` and tell it when this
    /// end is gone. A tunnel is two ends that forward to each other; the two
    /// directions can be started one after the other.
    func forward(to sink: TunnelHandler) {
        guard let context = self.context, context.channel.isActive else {
            // This end went away before it was connected: there will be
            // nothing for `sink` to pass on.
            sink.closeAfterPendingWrites()
            return
        }
        self.partner = sink
        self.resumeReading()
    }

    func handlerAdded(context: ChannelHandlerContext) {
        self.context = context
    }

    func handlerRemoved(context: ChannelHandlerContext) {
        self.context = nil
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        self.partner?.context?.write(data, promise: nil)
    }

    func channelReadComplete(context: ChannelHandlerContext) {
        self.partner?.context?.flush()
    }

    /// Sends on what this end has passed to its partner so far. For bytes
    /// that arrived outside a normal read, such as those a departing parser
    /// was still holding: no read-complete follows them on its own.
    func flushPartner() {
        self.partner?.context?.flush()
    }

    func channelWritabilityChanged(context: ChannelHandlerContext) {
        if context.channel.isWritable { self.partner?.resumeReading() }
    }

    func read(context: ChannelHandlerContext) {
        // Without a partner there is nowhere to put what would be read.
        // While this end is being closed reading goes on all the same: a TLS
        // layer underneath waits for the peer's closing message.
        if self.closing || (self.partner?.context?.channel.isWritable ?? false) {
            context.read()
        } else {
            self.readPending = true
        }
    }

    func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
        guard case .some(.inputClosed) = event as? ChannelEvent else {
            return context.fireUserInboundEventTriggered(event)
        }
        self.inputClosed = true
        self.partner?.closeOutput()
        if self.outputClosed { context.close(promise: nil) }
    }

    func channelInactive(context: ChannelHandlerContext) {
        let partner = self.partner
        self.partner = nil
        if partner?.partner === self { partner?.partner = nil }
        partner?.closeAfterPendingWrites()
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        context.close(promise: nil)
    }

    private func resumeReading() {
        guard self.readPending, let context = self.context else { return }
        self.readPending = false
        context.read()
    }

    /// Runs `body` once everything written to this end so far has left.
    private func afterPendingWrites(_ body: @escaping (ChannelHandlerContext) -> Void) {
        guard let context = self.context else { return }
        let flushed = context.eventLoop.makePromise(of: Void.self)
        flushed.futureResult.assumeIsolated().whenComplete { _ in body(context) }
        context.writeAndFlush(self.wrapOutboundOut(context.channel.allocator.buffer(capacity: 0)), promise: flushed)
    }

    /// Passes on the other side's end of stream.
    private func closeOutput() {
        guard !self.outputClosing else { return }
        self.outputClosing = true
        self.afterPendingWrites { context in
            self.outputClosed = true
            if self.inputClosed {
                context.close(promise: nil)
            } else {
                context.close(mode: .output, promise: nil)
            }
        }
    }

    private func closeAfterPendingWrites() {
        self.closing = true
        self.afterPendingWrites { context in context.close(promise: nil) }
        self.resumeReading()
    }
}
