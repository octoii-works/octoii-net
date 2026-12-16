// Single producer (one libjuice agent) and one SDK engine per queue.
// The callback only copies into bounded storage. It never takes an SDK lock.
const std = @import("std");
const probe = @import("src/routing/probe.zig");
const path = @import("src/routing/path.zig");
const packets = @import("src/ice/packets.zig");
const capacity = packets.capacity;
pub const Queue = struct {
    inbox: packets.Inbox = .{},
    agent: ?*anyopaque = null,
    ready: std.atomic.Value(bool) = .init(false),
    outage: std.atomic.Value(bool) = .init(false),
    dropped: std.atomic.Value(usize) = .init(0),
    delivered: std.atomic.Value(usize) = .init(0),

    pub fn binding(self: *Queue) path.Carrier {
        return .{ .context = self, .send = send, .receive = receive };
    }

    fn transmit(self: *Queue, data: []const u8) bool {
        if (self == &single) {
            sendIce(data.ptr, data.len);
            return true;
        }
        if (!self.ready.load(.acquire)) return false;
        const agent = self.agent orelse return false;
        if (self.outage.load(.acquire)) {
            if (data[0] & 0x40 != 0) _ = self.dropped.fetchAdd(1, .monotonic);
            return true;
        }
        return juice_send(agent, data.ptr, data.len) == 0;
    }
};

var single: Queue = .{};
extern fn juice_send(agent: *anyopaque, bytes: [*]const u8, len: usize) c_int;
extern fn sendIce(bytes: [*]const u8, len: usize) void;

fn send(ctx: *anyopaque, data: []const u8) bool {
    const q: *Queue = @ptrCast(@alignCast(ctx));
    var packet: [probe.size]u8 = undefined;
    return q.transmit(packets.encode(data, &packet));
}

export fn queueIce(bytes: [*]const u8, len: usize) c_int {
    return enqueueIce(&single, bytes, len);
}

export fn enqueueIce(q: *Queue, bytes: [*]const u8, len: usize) c_int {
    if (q.inbox.push(bytes[0..len]) != .quic) return 0;
    _ = q.delivered.fetchAdd(1, .monotonic);
    return 1;
}

fn receive(ctx: *anyopaque, buf: []u8) ?usize {
    const q: *Queue = @ptrCast(@alignCast(ctx));
    return q.inbox.pop(buf);
}

// Private test wiring before any connection or probe is started.
pub fn install(engine: anytype, io: std.Io) void {
    engine.mutex.lockUncancelable(io);
    defer engine.mutex.unlock(io);
    std.debug.assert(engine.port.routes.len == 1);
    engine.port.routes[0].carrier = single.binding();
}

test "fixed length, authenticated probe and bounded FIFO" {
    const key: probe.Key = @splat(7);
    var wire: [probe.size]u8 = undefined;
    probe.request(&wire, @splat(3), key);
    const original = wire;
    _ = packets.encode(&original, &wire);
    var buf: [2048]u8 = undefined;
    _ = queueIce(&wire, wire.len - 1);
    _ = queueIce(&original, original.len);
    try std.testing.expect(receive(&single, &buf) == null);
    _ = queueIce(&wire, wire.len);
    const n = receive(&single, &buf).?;
    try std.testing.expectEqual(@as(usize, 1200), n);
    try std.testing.expectEqualSlices(u8, &original, buf[0..n]);
    try std.testing.expect(probe.verify(buf[0..n], key) != null);
    wire[wire.len - 1] ^= 1;
    _ = queueIce(&wire, wire.len);
    try std.testing.expect(probe.verify(buf[0..receive(&single, &buf).?], key) == null);

    for (0..capacity) |i| {
        try std.testing.expectEqual(1, queueIce(&.{ 0x40, @intCast(i) }, 2));
    }
    try std.testing.expectEqual(0, queueIce(&.{0xc0}, 1));
    for (0..capacity) |i| {
        try std.testing.expectEqual(2, receive(&single, &buf).?);
        try std.testing.expectEqualSlices(u8, &.{ 0x40, @intCast(i) }, buf[0..2]);
    }
    try std.testing.expect(receive(&single, &buf) == null);
}

test "bounded FIFO memory is reserved before agent creation and refunded on teardown" {
    const budget = @import("src/runtime/budget.zig");
    var tracker = budget.BudgetTracker.init(.{ .max_tracked_memory = @sizeOf(Queue) }, std.testing.io);
    var storage = budget.BudgetedAllocator{ .backing = std.testing.allocator, .tracker = &tracker };
    const alloc = storage.allocator();
    {
        const first = try alloc.create(Queue);
        defer alloc.destroy(first);
        try std.testing.expectEqual(@sizeOf(Queue), tracker.snapshot().tracked_memory_bytes);
        try std.testing.expectError(error.OutOfMemory, alloc.create(Queue));
    }
    try std.testing.expectEqual(0, tracker.snapshot().tracked_memory_bytes);
    const reused = try alloc.create(Queue);
    alloc.destroy(reused);
}
