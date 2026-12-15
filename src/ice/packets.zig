// Single libjuice producer and one SDK engine consumer. Never take SDK locks
// in the callback. Restore the probe cookie before SDK authentication.
const std = @import("std");
const probe = @import("../routing/probe.zig");
const Packet = struct { data: [2048]u8, len: usize };
const CheckPacket = struct { data: [probe.size]u8 };
pub const capacity = 32;
pub const check_capacity = 4;
pub const tag = "OCP1";

pub fn encode(data: []const u8, scratch: *[probe.size]u8) []const u8 {
    if (!probe.isProbe(data)) return data;
    @memcpy(scratch, data);
    @memcpy(scratch[4..8], tag);
    return scratch;
}

pub const Inbox = struct {
    packets: [capacity]Packet = undefined,
    head: std.atomic.Value(usize) = .init(0),
    tail: std.atomic.Value(usize) = .init(0),
    /// Dedicated bounded ring for authenticated path probes (`OCP1`) so heavy
    /// QUIC bulk bursts on a shared ICE route cannot starve or drop path checks.
    checks: [check_capacity]CheckPacket = undefined,
    check_head: std.atomic.Value(usize) = .init(0),
    check_tail: std.atomic.Value(usize) = .init(0),

    pub fn push(self: *Inbox, data: []const u8) enum { dropped, check, quic } {
        if (data.len == 0 or data.len > 2048) return .dropped;
        const tagged = data[0] & 0xc0 == 0;
        if (tagged) {
            if (data.len != probe.size or !std.mem.eql(u8, data[4..8], tag)) return .dropped;
            const cw = self.check_tail.load(.monotonic);
            if (cw -% self.check_head.load(.acquire) >= check_capacity) return .dropped;
            const slot = &self.checks[cw % check_capacity];
            @memcpy(&slot.data, data);
            @memcpy(slot.data[4..8], "\x21\x12\xa4\x42");
            if (!probe.isProbe(&slot.data)) return .dropped;
            self.check_tail.store(cw +% 1, .release);
            return .check;
        }
        const w = self.tail.load(.monotonic);
        if (w -% self.head.load(.acquire) >= capacity) return .dropped;
        const slot = &self.packets[w % capacity];
        @memcpy(slot.data[0..data.len], data);
        slot.len = data.len;
        self.tail.store(w +% 1, .release);
        return .quic;
    }

    pub fn pop(self: *Inbox, buf: []u8) ?usize {
        // Prioritize authenticated path probes ahead of queued bulk QUIC data.
        const cr = self.check_head.load(.monotonic);
        if (cr != self.check_tail.load(.acquire)) {
            defer self.check_head.store(cr +% 1, .release);
            const slot = &self.checks[cr % check_capacity];
            if (slot.data.len > buf.len) return null;
            @memcpy(buf[0..slot.data.len], &slot.data);
            return slot.data.len;
        }
        const r = self.head.load(.monotonic);
        if (r == self.tail.load(.acquire)) return null;
        defer self.head.store(r +% 1, .release);
        const slot = &self.packets[r % capacity];
        if (slot.len > buf.len) return null;
        @memcpy(buf[0..slot.len], slot.data[0..slot.len]);
        return slot.len;
    }
};

test "dedicated check ring prevents full QUIC bulk inbox from dropping path probes" {
    var inbox = Inbox{};
    for (0..capacity) |i| {
        try std.testing.expectEqual(.quic, inbox.push(&.{ 0x40, @intCast(i) }));
    }
    try std.testing.expectEqual(.dropped, inbox.push(&.{ 0x40, 0xFF }));

    const key: probe.Key = @splat(0x55);
    var wire: [probe.size]u8 = undefined;
    probe.request(&wire, @splat(0x22), key);
    var encoded: [probe.size]u8 = undefined;
    _ = encode(&wire, &encoded);
    try std.testing.expectEqual(.check, inbox.push(&encoded));

    var out: [2048]u8 = undefined;
    const first_len = inbox.pop(&out).?;
    try std.testing.expectEqual(@as(usize, probe.size), first_len);
    try std.testing.expect(probe.verify(out[0..first_len], key) != null);
    for (0..capacity) |i| {
        const len = inbox.pop(&out).?;
        try std.testing.expectEqual(@as(usize, 2), len);
        try std.testing.expectEqualSlices(u8, &.{ 0x40, @intCast(i) }, out[0..len]);
    }
    try std.testing.expect(inbox.pop(&out) == null);
}
