// Single libjuice producer and one SDK engine consumer. Never take SDK locks
// in the callback. Restore the probe cookie before SDK authentication.
const std = @import("std");
const probe = @import("probe.zig");
const Packet = struct { data: [2048]u8, len: usize };
pub const capacity = 32;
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

    pub fn push(self: *Inbox, data: []const u8) enum { dropped, check, quic } {
        if (data.len == 0 or data.len > 2048) return .dropped;
        const w = self.tail.load(.monotonic);
        if (w -% self.head.load(.acquire) >= capacity) return .dropped;
        const slot = &self.packets[w % capacity];
        @memcpy(slot.data[0..data.len], data);
        slot.len = data.len;
        const tagged = data[0] & 0xc0 == 0;
        if (tagged) {
            if (data.len != probe.size or !std.mem.eql(u8, slot.data[4..8], tag)) return .dropped;
            @memcpy(slot.data[4..8], "\x21\x12\xa4\x42");
            if (!probe.isProbe(slot.data[0..data.len])) return .dropped;
        }
        self.tail.store(w +% 1, .release);
        return if (tagged) .check else .quic;
    }

    pub fn pop(self: *Inbox, buf: []u8) ?usize {
        const r = self.head.load(.monotonic);
        if (r == self.tail.load(.acquire)) return null;
        defer self.head.store(r +% 1, .release);
        const slot = &self.packets[r % capacity];
        if (slot.len > buf.len) return null;
        @memcpy(buf[0..slot.len], slot.data[0..slot.len]);
        return slot.len;
    }
};
