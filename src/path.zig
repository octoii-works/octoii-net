// Internal packet boundary. A logical QUIC address is scoped to a UDP port.
// Only the loopback experiment installs a prearranged alternate carrier.
// A packet never creates a mapping or changes the selected route.
const std = @import("std");
const openssl = @import("openssl.zig");
const Address = std.Io.net.IpAddress;

pub const Route = struct {
    logical: Address,
    bridge: Address,
    active: enum { direct, relay } = .direct,

    fn destination(self: Route, logical: Address) ?Address {
        if (logical.eql(&self.bridge)) return null;
        if (logical.eql(&self.logical) and self.active == .relay) return self.bridge;
        return logical;
    }

    fn source(self: Route, physical: Address) ?Address {
        if (physical.eql(&self.bridge)) return if (self.active == .relay) self.logical else null;
        if (physical.eql(&self.logical) and self.active == .relay) return null;
        return physical;
    }
};

/// Routing and BIO operations run under the owning engine's mutex.
/// The socket itself remains stable during receive and route changes.
pub const Port = struct {
    socket: std.Io.net.Socket,
    closed: bool = false,
    route: ?Route = null,

    pub fn close(self: *Port, io: std.Io) void {
        if (!self.closed) self.socket.close(io);
        self.closed = true;
    }

    pub fn flush(self: *const Port, io: std.Io, pair: *openssl.DgramPair) void {
        if (self.closed) return;
        var buf: [2048]u8 = undefined;
        while (pair.drainDatagram(&buf)) |packet| {
            const logical = packet.dest orelse continue;
            const dst = if (self.route) |route| route.destination(logical) orelse continue else logical;
            // UDP failure is packet loss. Never retry via a disallowed route.
            self.socket.send(io, &dst, buf[0..packet.len]) catch {};
        }
    }

    pub fn inject(self: *const Port, pair: *openssl.DgramPair, msg: std.Io.net.IncomingMessage) void {
        if (self.closed) return;
        const src = if (self.route) |route| route.source(msg.from) orelse return else msg.from;
        _ = pair.injectDatagram(msg.data, src) catch {};
    }
};

test "route selection rejects stale traffic without redirecting unrelated peers" {
    const peer = Address{ .ip4 = .loopback(1000) };
    const other = Address{ .ip4 = .loopback(2000) };
    const bridge = Address{ .ip4 = .loopback(3000) };
    var route = Route{ .logical = peer, .bridge = bridge };
    try std.testing.expect(route.destination(peer).?.eql(&peer));
    try std.testing.expect(route.source(bridge) == null);
    route.active = .relay;
    try std.testing.expect(route.destination(peer).?.eql(&bridge));
    try std.testing.expect(route.source(bridge).?.eql(&peer));
    try std.testing.expect(route.source(peer) == null);
    try std.testing.expect(route.destination(bridge) == null);
    try std.testing.expect(route.destination(other).?.eql(&other));
    try std.testing.expect(route.source(other).?.eql(&other));
    route.active = .direct;
    try std.testing.expect(route.source(bridge) == null);
    try std.testing.expect(route.source(peer).?.eql(&peer));
}
