// Per UDP tuple. The owning engine's mutex serializes all state transitions.
const std = @import("std");
const probe = @import("probe.zig");
const Tracker = @import("../runtime/budget.zig").BudgetTracker;
const ms = std.time.ns_per_ms;

pub const Config = struct {
    interval_ms: u32 = 2000,
    timeout_ms: u32 = 750,
    min_dwell_ms: u32 = 5000,
    promote_after: u8 = 3,
    fail_after: u8 = 2,

    pub fn validate(self: Config) !void {
        if (self.interval_ms < 100 or self.timeout_ms == 0 or self.timeout_ms > self.interval_ms or
            self.promote_after < 2 or self.fail_after == 0 or self.min_dwell_ms == 0) return error.InvalidRoute;
    }
};

pub const Reason = enum { initial, manual, direct_validated, direct_timeout, address_changed };
pub const Action = enum { wait, send, fallback };

pub const State = struct {
    config: Config,
    next: i96 = 0,
    promote_at: i96 = 0,
    respond_at: i96 = 0,
    peer_check_until: i96 = 0,
    challenge: ?struct { tx: probe.Tx, sent: i96, expires: i96 } = null,
    hits: u8 = 0,
    misses: u8 = 0,
    rtt_ns: ?u64 = null,

    pub fn cancel(self: *State, tracker: *Tracker) void {
        if (self.challenge != null) tracker.releaseTimer();
        self.challenge = null;
    }

    pub fn networkChanged(self: *State, tracker: *Tracker) void {
        self.cancel(tracker);
        self.* = .{ .config = self.config, .promote_at = self.promote_at };
    }

    pub fn tick(self: *State, now: i96, direct: bool, tracker: *Tracker) Action {
        if (self.challenge) |c| {
            if (now < c.expires) return .wait;
            self.cancel(tracker);
            self.hits = 0;
            self.misses +|= 1;
            if (direct and self.misses >= self.config.fail_after) {
                self.promote_at = now + @as(i96, self.config.min_dwell_ms) * ms;
                self.misses = 0;
                return .fallback;
            }
        }
        return if (now >= self.next) .send else .wait;
    }

    pub fn start(self: *State, now: i96, tx: probe.Tx, tracker: *Tracker) bool {
        const interval = @as(i96, self.config.interval_ms) * ms;
        // Back off on unreachable candidates, with up to 12.5% jitter.
        const delay = interval << @intCast(@min(self.misses, 3));
        self.next = now + delay + @divTrunc(delay * tx[0], 2048);
        tracker.reserveTimer() catch return false;
        self.challenge = .{ .tx = tx, .sent = now, .expires = now + @as(i96, self.config.timeout_ms) * ms };
        return true;
    }

    pub fn reply(self: *State, now: i96, tx: probe.Tx, tracker: *Tracker) bool {
        const c = self.challenge orelse return false;
        if (now < c.sent or now >= c.expires or !std.mem.eql(u8, &c.tx, &tx)) return false;
        self.cancel(tracker);
        self.rtt_ns = @intCast(now - c.sent);
        self.misses = 0;
        self.hits +|= 1;
        return self.hits >= self.config.promote_after and now >= self.promote_at;
    }
};

test "one fresh reply per challenge, missed probes and dwell time" {
    var tracker = Tracker.init(.{}, std.testing.io);
    var s = State{ .config = .{ .interval_ms = 100, .timeout_ms = 50, .min_dwell_ms = 1000, .promote_after = 2, .fail_after = 2 } };
    const first: probe.Tx = @splat(0);
    const second: probe.Tx = @splat(1);
    try std.testing.expect(s.start(0, first, &tracker));
    try std.testing.expect(!s.reply(ms, second, &tracker));
    try std.testing.expect(!s.reply(ms, first, &tracker));
    try std.testing.expect(!s.reply(2 * ms, first, &tracker));
    try std.testing.expect(s.start(110 * ms, second, &tracker));
    try std.testing.expect(s.reply(111 * ms, second, &tracker));
    try std.testing.expect(s.start(220 * ms, first, &tracker));
    try std.testing.expect(!s.reply(270 * ms, first, &tracker));
    try std.testing.expectEqual(Action.wait, s.tick(270 * ms, true, &tracker));
    try std.testing.expect(s.start(330 * ms, second, &tracker));
    try std.testing.expectEqual(Action.fallback, s.tick(380 * ms, true, &tracker));
    for ([_]i96{ 600, 710, 1400 }) |t| {
        try std.testing.expect(s.start(t * ms, first, &tracker));
        try std.testing.expectEqual(t == 1400, s.reply((t + 1) * ms, first, &tracker));
    }
    try std.testing.expectEqual(0, tracker.snapshot().active_timers);
}

test "wake invalidates outstanding checks and the earlier receive window" {
    var tracker = Tracker.init(.{}, std.testing.io);
    var s = State{ .config = .{}, .peer_check_until = 1000, .hits = 2, .promote_at = 800 };
    const tx: probe.Tx = @splat(77);
    try std.testing.expect(s.start(10, tx, &tracker));
    s.networkChanged(&tracker);
    try std.testing.expect(!s.reply(20, tx, &tracker));
    try std.testing.expectEqual(0, tracker.snapshot().active_timers);
    try std.testing.expectEqual(0, s.peer_check_until);
    try std.testing.expectEqual(0, s.hits);
    try std.testing.expectEqual(800, s.promote_at);
    try std.testing.expectEqual(Action.send, s.tick(20, false, &tracker));
}
