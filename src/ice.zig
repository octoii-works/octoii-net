// Optional host-only ICE adapter. The callback owns no endpoint references.
const std = @import("std");
const c = @import("c_openssl");
const path = @import("path.zig");
const control = @import("ice_control.zig");
const probe = @import("probe.zig");
pub const enabled = @hasDecl(c, "juice_create");

pub const Agent = if (enabled) Juice else opaque {};
const packets = @import("ice_packets.zig");

const Juice = struct {
    handle: *c.juice_agent_t,
    next: ?*Juice = null,
    inbox: packets.Inbox = .{},

    pub fn create(storage: *@import("budget.zig").BudgetedAllocator) !*Juice {
        const self = try storage.createTracked(Juice);
        errdefer storage.allocator().destroy(self);
        self.* = .{ .handle = undefined };
        const cfg = c.juice_config_t{
            .bind_address = "127.0.0.1",
            .concurrency_mode = c.JUICE_CONCURRENCY_MODE_POLL,
            .cb_recv = enqueue,
            .user_ptr = self,
        };
        self.handle = c.juice_create(&cfg) orelse return error.IceUnavailable;
        return self;
    }

    pub fn destroy(self: *Juice, alloc: std.mem.Allocator) void {
        c.juice_destroy(self.handle);
        alloc.destroy(self);
    }

    pub fn exchange(self: *Juice, ch: *control.Channel, dialer: bool) !void {
        var buf: control.Buffer = undefined;
        defer std.crypto.secureZero(u8, &buf);
        for ([_]bool{ !dialer, dialer }) |sending| {
            _ = try ch.remaining();
            if (sending) {
                @memset(&buf, 0);
                if (c.juice_gather_candidates(self.handle) != 0 or
                    c.juice_get_local_description(self.handle, &buf, buf.len) != 0) return error.IceGatherFailed;
                const local = std.mem.sliceTo(&buf, 0);
                try checkLoopback(local);
                try ch.writeDescription(local);
            } else {
                const remote = try ch.readDescription(&buf);
                try checkLoopback(remote);
                if (c.juice_set_remote_description(self.handle, remote.ptr) != 0) return error.InvalidDescription;
            }
        }
    }

    pub fn complete(self: *Juice) !bool {
        return switch (c.juice_get_state(self.handle)) {
            c.JUICE_STATE_COMPLETED => true,
            c.JUICE_STATE_FAILED => error.IceFailed,
            else => false,
        };
    }

    pub fn binding(self: *Juice) path.Carrier {
        return .{ .context = self, .send = send, .receive = receive };
    }

    fn send(ctx: *anyopaque, data: []const u8) void {
        const self: *Juice = @ptrCast(@alignCast(ctx));
        var scratch: [probe.size]u8 = undefined;
        const packet = packets.encode(data, &scratch);
        _ = c.juice_send(self.handle, packet.ptr, packet.len);
    }

    fn enqueue(_: ?*c.juice_agent_t, data: [*c]const u8, len: usize, ctx: ?*anyopaque) callconv(.c) void {
        const self: *Juice = @ptrCast(@alignCast(ctx.?));
        if (data != null) _ = self.inbox.push(data[0..len]);
    }

    fn receive(ctx: *anyopaque, buf: []u8) ?usize {
        const self: *Juice = @ptrCast(@alignCast(ctx));
        return self.inbox.pop(buf);
    }
};

// Accept only the pinned backend's complete, single-candidate loopback profile.
// Never pass hostnames, additional candidates or unknown attributes to libjuice.
fn checkLoopback(body: []const u8) !void {
    var lines = std.mem.splitSequence(u8, body, "\r\n");
    inline for (.{ "a=ice-ufrag:", "a=ice-pwd:" }, .{ 4, 22 }) |prefix, size| {
        const line = lines.next() orelse return error.InvalidDescription;
        if (!std.mem.startsWith(u8, line, prefix) or line.len != prefix.len + size) return error.InvalidDescription;
        for (line[prefix.len..]) |b| {
            if (!std.ascii.isAlphanumeric(b) and b != '+' and b != '/') return error.InvalidDescription;
        }
    }
    var fields = std.mem.splitScalar(u8, lines.next() orelse return error.InvalidDescription, ' ');
    const tokens = [_][]const u8{ "a=candidate:1", "1", "UDP", "", "127.0.0.1", "", "typ", "host" };
    for (tokens, 0..) |token, i| {
        const field = fields.next() orelse return error.InvalidDescription;
        if (i == 3 or i == 5) {
            for (field) |b| if (!std.ascii.isDigit(b)) return error.InvalidDescription;
            const n = std.fmt.parseInt(u32, field, 10) catch return error.InvalidDescription;
            if (n == 0 or (i == 5 and n > 65535)) return error.InvalidDescription;
        } else if (!std.mem.eql(u8, field, token)) return error.InvalidDescription;
    }
    if (fields.next() != null) return error.InvalidDescription;
    for ([_][]const u8{ "a=end-of-candidates", "a=ice-options:ice2", "" }) |expected| {
        if (!std.mem.eql(u8, lines.next() orelse return error.InvalidDescription, expected)) return error.InvalidDescription;
    }
    if (lines.next() != null) return error.InvalidDescription;
}

test "ICE restricts descriptions to a single UDP loopback candidate" {
    const prefix = "a=ice-ufrag:test\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\na=candidate:1 1 UDP 123 ";
    const suffix = " typ host\r\na=end-of-candidates\r\na=ice-options:ice2\r\n";
    try checkLoopback(prefix ++ "127.0.0.1 1024" ++ suffix);
    for ([_][]const u8{ prefix ++ "192.0.2.1 1024" ++ suffix, prefix ++ "localhost 1024" ++ suffix, prefix ++ "127.0.0.1 0" ++ suffix, prefix ++ "127.0.0.1 1024" ++ suffix ++ "a=candidate:2" }) |bad| {
        try std.testing.expectError(error.InvalidDescription, checkLoopback(bad));
    }
}

test "ICE callback before old agent destruction stays out of the replacement queue" {
    if (!enabled) return error.SkipZigTest;
    const budget = @import("budget.zig");
    var tracker = budget.BudgetTracker.init(.{}, std.testing.io);
    defer tracker.deinit(std.testing.allocator);
    var storage = budget.BudgetedAllocator{ .tracker = &tracker, .backing = std.testing.allocator };
    {
        const current = try Agent.create(&storage);
        defer current.destroy(storage.allocator());
        var buf: [16]u8 = undefined;
        {
            const old = try Agent.create(&storage);
            defer old.destroy(storage.allocator());
            // Model a delayed callback after detachment but before juice_destroy
            // joins the old producer. No callback may outlive its queue.
            Juice.enqueue(old.handle, "\x40old", 4, old);
            try std.testing.expect(current.inbox.pop(&buf) == null);
            try std.testing.expectEqual(4, old.inbox.pop(&buf).?);
            try std.testing.expectEqualSlices(u8, "\x40old", buf[0..4]);
        }
        try std.testing.expectEqual(@sizeOf(Agent), tracker.snapshot().tracked_memory_bytes);
        Juice.enqueue(current.handle, "\x40new", 4, current);
        try std.testing.expectEqual(4, current.inbox.pop(&buf).?);
        try std.testing.expectEqualSlices(u8, "\x40new", buf[0..4]);
    }
    try std.testing.expectEqual(0, tracker.snapshot().tracked_memory_bytes);
}
