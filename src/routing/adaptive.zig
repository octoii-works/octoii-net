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
pub const SendFailOutcome = enum { retry_later, fallback_local_unavailable };

pub const State = struct {
    config: Config,
    next: i96 = 0,
    promote_at: i96 = 0,
    respond_at: i96 = 0,
    peer_check_until: i96 = 0,
    challenge: ?struct { tx: probe.Tx, sent: i96, expires: i96 } = null,
    hits: u8 = 0,
    misses: u8 = 0,
    /// Consecutive local-submission failures (socket error / carrier rejected send),
    /// tracked separately from remote probe timeout `misses`.
    local_send_failures: u8 = 0,
    rtt_ns: ?u64 = null,
    /// Monotonic generation incremented on every `networkChanged` so stale path evidence
    /// is explicitly fenced across network transitions.
    path_gen: u64 = 0,

    pub fn cancel(self: *State, tracker: *Tracker) void {
        if (self.challenge != null) tracker.releaseTimer();
        self.challenge = null;
    }

    pub fn networkChanged(self: *State, tracker: *Tracker) void {
        self.cancel(tracker);
        const next_gen = self.path_gen +% 1;
        self.* = .{ .config = self.config, .promote_at = self.promote_at, .path_gen = next_gen };
    }

    /// Exact nearest deadline for the Reactor / simulator sleep loop.
    pub fn nextDeadlineNs(self: *const State) i96 {
        if (self.challenge) |ch| return ch.expires;
        return self.next;
    }

    /// Pure inbound probe-request decision: rate-limits replies (50 ms) and extends the
    /// peer direct receive window (`3 * interval_ms`). Returns `true` iff caller should
    /// transmit a signed `probe.success` reply.
    pub fn handleRequest(self: *State, now: i96) bool {
        if (now < self.respond_at) return false;
        self.respond_at = now +| 50 * ms;
        self.peer_check_until = now +| @as(i96, self.config.interval_ms) * 3 * ms;
        return true;
    }

    /// Returns `true` while a peer's authenticated probe request keeps direct receive open.
    pub fn isPeerDirectReceiveAllowed(self: *const State, now: i96) bool {
        return now < self.peer_check_until;
    }

    /// Back off polling when no live connection holds exporter keys yet.
    pub fn deferIdle(self: *State, now: i96) void {
        self.next = now +| 100 * ms;
    }

    /// Record that the transport/carrier backend accepted the probe packet locally.
    pub fn onSendSucceeded(self: *State) void {
        self.local_send_failures = 0;
    }

    /// Record that local socket/carrier submission explicitly failed (`sendDirect == false`):
    /// - Releases the probe timer immediately without incrementing remote `misses` (RFC-0009 §S2).
    /// - Transient failures back off cleanly (preventing busy-spin).
    /// - Persistent local unavailability (`>= max(3, config.fail_after)` consecutive failures)
    ///   while `direct == true` triggers `.fallback_local_unavailable` with `min_dwell_ms` armed.
    pub fn onSendFailed(self: *State, now: i96, direct: bool, tracker: *Tracker) SendFailOutcome {
        self.cancel(tracker);
        self.local_send_failures +|= 1;
        const threshold: u8 = @max(@as(u8, 3), self.config.fail_after);
        if (direct and self.local_send_failures >= threshold) {
            self.hits = 0;
            self.local_send_failures = 0;
            self.promote_at = now +| @as(i96, self.config.min_dwell_ms) * ms;
            self.next = now +| @as(i96, self.config.interval_ms) * ms;
            return .fallback_local_unavailable;
        }
        const base_ns: i96 = @min(@as(i96, 100) * ms, @as(i96, self.config.interval_ms) * ms);
        if (direct) {
            self.next = now +| base_ns;
        } else {
            const max_ns: i96 = @as(i96, self.config.interval_ms) * ms << 3;
            const shift: u3 = @intCast(@min(self.local_send_failures - 1, 3));
            self.next = now +| @min(base_ns << shift, max_ns);
        }
        return .retry_later;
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
        self.local_send_failures = 0;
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
    try std.testing.expectEqual(@as(u64, 1), s.path_gen);
    try std.testing.expect(!s.isPeerDirectReceiveAllowed(20));
    try std.testing.expectEqual(Action.send, s.tick(20, false, &tracker));
}

test "onSendFailed distinguishes transient vs persistent local send failures and handleRequest rate-limits" {
    var tracker = Tracker.init(.{}, std.testing.io);
    var s = State{ .config = .{ .interval_ms = 200, .timeout_ms = 50, .min_dwell_ms = 500, .promote_after = 2, .fail_after = 2 } };
    const tx: probe.Tx = @splat(9);

    // Transient local send failures #1 and #2: release timer immediately, keep remote `misses == 0`,
    // back off 100ms (zero busy-spin), do NOT prematurely trigger fallback!
    try std.testing.expect(s.start(100 * ms, tx, &tracker));
    try std.testing.expectEqual(@as(usize, 1), tracker.snapshot().active_timers);
    try std.testing.expectEqual(150 * ms, s.nextDeadlineNs());
    try std.testing.expectEqual(SendFailOutcome.retry_later, s.onSendFailed(100 * ms, true, &tracker));
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
    try std.testing.expectEqual(@as(u8, 0), s.misses);
    try std.testing.expectEqual(@as(u8, 1), s.local_send_failures);
    try std.testing.expectEqual(200 * ms, s.nextDeadlineNs());
    try std.testing.expectEqual(Action.wait, s.tick(199 * ms, true, &tracker));
    try std.testing.expectEqual(Action.send, s.tick(200 * ms, true, &tracker));

    // Success resets `local_send_failures` streak cleanly!
    try std.testing.expect(s.start(200 * ms, tx, &tracker));
    s.onSendSucceeded();
    try std.testing.expectEqual(@as(u8, 0), s.local_send_failures);
    s.cancel(&tracker);

    // Persistent local unavailability while `direct == true` (3 consecutive failures >= max(3, fail_after)):
    // returns `.fallback_local_unavailable`, clears timer & hits, arms `promote_at` dwell!
    for (0..3) |attempt| {
        const t = (300 + @as(i96, @intCast(attempt)) * 100) * ms;
        try std.testing.expect(s.start(t, tx, &tracker));
        const outcome = s.onSendFailed(t, true, &tracker);
        try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
        try std.testing.expectEqual(@as(u8, 0), s.misses);
        if (attempt < 2) {
            try std.testing.expectEqual(SendFailOutcome.retry_later, outcome);
        } else {
            try std.testing.expectEqual(SendFailOutcome.fallback_local_unavailable, outcome);
            try std.testing.expectEqual(t + 500 * ms, s.promote_at);
        }
    }

    // While already on Relay (`direct == false`), local send failures back off exponentially without fallback.
    try std.testing.expect(s.start(700 * ms, tx, &tracker));
    try std.testing.expectEqual(SendFailOutcome.retry_later, s.onSendFailed(700 * ms, false, &tracker));
    try std.testing.expectEqual(800 * ms, s.nextDeadlineNs());
    try std.testing.expect(s.start(800 * ms, tx, &tracker));
    try std.testing.expectEqual(SendFailOutcome.retry_later, s.onSendFailed(800 * ms, false, &tracker));
    try std.testing.expectEqual(1000 * ms, s.nextDeadlineNs());

    // Inbound request rate-limit (50ms) and peer receive window (3 * interval_ms = 600ms).
    try std.testing.expect(s.handleRequest(1100 * ms));
    try std.testing.expect(!s.handleRequest(1149 * ms));
    try std.testing.expect(s.handleRequest(1150 * ms));
    try std.testing.expect(s.isPeerDirectReceiveAllowed(1749 * ms));
    try std.testing.expect(!s.isPeerDirectReceiveAllowed(1750 * ms));
}
