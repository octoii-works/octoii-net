// One externally selected carrier for a dedicated peer. Routing and queue
// access are serialized by the engine mutex. No network I/O on the WSS
// connection runs under that lock.
const std = @import("std");
const openssl = @import("openssl.zig");
const Address = std.Io.net.IpAddress;
const PeerId = @import("identity.zig").PeerId;
const Tracker = @import("budget.zig").BudgetTracker;

pub const Kind = enum { direct, relay };
pub const Packet = struct {
    bytes: [2048]u8 = undefined,
    len: usize,
    expires: i96,
};

pub const Route = struct {
    logical: Address,
    peer: PeerId,
    active: Kind,
    tracker: *Tracker,
    opening: bool = true,
    failed: bool = false,
    packets: [32]Packet = undefined,
    head: usize = 0,
    count: usize = 0,

    pub fn accepts(self: *const Route, peer: PeerId) bool {
        return self.peer.eql(peer) and (self.active != .relay or !self.failed);
    }

    fn enqueue(self: *Route, io: std.Io, bytes: []const u8) void {
        if (self.failed or self.count == self.packets.len or !self.tracker.tryReservePacket(bytes.len)) return;
        const p = &self.packets[(self.head + self.count) % self.packets.len];
        @memcpy(p.bytes[0..bytes.len], bytes);
        p.len = bytes.len;
        p.expires = std.Io.Clock.awake.now(io).nanoseconds + std.time.ns_per_s;
        self.count += 1;
    }

    pub fn pop(self: *Route) ?Packet {
        if (self.count == 0) return null;
        const p = self.packets[self.head];
        self.head = (self.head + 1) % self.packets.len;
        self.count -= 1;
        self.tracker.releasePacket(p.len);
        return p;
    }

    pub fn clear(self: *Route) void {
        while (self.pop()) |_| {}
    }
};

pub const Port = struct {
    socket: std.Io.net.Socket,
    closed: bool = false,
    route: ?*Route = null,

    pub fn close(self: *Port, io: std.Io) void {
        if (!self.closed) self.socket.close(io);
        self.closed = true;
    }

    pub fn flush(self: *const Port, io: std.Io, pair: *openssl.DgramPair) void {
        if (self.closed) return;
        var buf: [2048]u8 = undefined;
        while (pair.drainDatagram(&buf)) |packet| {
            const dst = packet.dest orelse continue;
            if (self.route) |route| {
                if (!route.logical.eql(&dst)) continue;
                if (route.active == .relay) {
                    route.enqueue(io, buf[0..packet.len]);
                    continue;
                }
            }
            self.socket.send(io, &dst, buf[0..packet.len]) catch {};
        }
    }

    pub fn inject(self: *const Port, pair: *openssl.DgramPair, msg: std.Io.net.IncomingMessage) void {
        if (self.closed) return;
        if (self.route) |route| {
            if (route.active != .direct or !route.logical.eql(&msg.from)) return;
        }
        _ = pair.injectDatagram(msg.data, msg.from) catch {};
    }
};

test "relay queue drops whole datagrams and refunds shared budget on path change" {
    var tracker = Tracker.init(.{ .max_queued_bytes = 5 }, std.testing.io);
    var r = Route{ .logical = .{ .ip4 = .loopback(1234) }, .peer = .{ .bytes = @splat(1) }, .tracker = &tracker, .active = .relay };
    r.enqueue(std.testing.io, "1234");
    r.enqueue(std.testing.io, "5678");
    try std.testing.expectEqual(4, tracker.snapshot().queued_bytes);
    const p = r.pop().?;
    try std.testing.expectEqualStrings("1234", p.bytes[0..p.len]);
    try std.testing.expect(r.pop() == null);
    r.enqueue(std.testing.io, "12345");
    r.clear();
    try std.testing.expectEqual(0, tracker.snapshot().queued_bytes);
    r.failed = true;
    try std.testing.expect(!r.accepts(r.peer));
    r.active = .direct;
    try std.testing.expect(r.accepts(r.peer));
    try std.testing.expect(!r.accepts(.{ .bytes = @splat(2) }));
}
