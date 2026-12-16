//! RFC-0009 S3 deterministic virtual clock, bounded `(time_ns, seq)` ordered event
//! queue, streaming SHA-256 trace digest, zero-progress guard, and fixed-seed
//! simulated network medium (`SimLink`).
//!
//! Boundary: EVERYTHING in this file is **simulated environment** infrastructure.
//! Protocol decisions MUST execute the exact production modules (`recovery.Machine`,
//! `adaptive.State`, `probe`, `ws`, `BudgetTracker`, `BufferPool`, `OpSlotTable`,
//! `EventQueue`) — never a duplicate state machine.
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const ns_per_ms: i96 = std.time.ns_per_ms;
pub const ns_per_s: i96 = std.time.ns_per_s;
pub const ns_per_min: i96 = 60 * ns_per_s;
pub const ns_per_hour: i96 = 60 * ns_per_min;
pub const ns_per_day: i96 = 24 * ns_per_hour;

/// Deterministic virtual monotonic clock starting at 0 ns.
/// Models OS suspend/resume (`suspendJump`) separately from ordinary elapsed time
/// (`advanceTo`) so callers can verify both intermediate deadline firing during
/// ordinary time jumps and post-wake catchup / network revalidation on resume.
pub const VirtualClock = struct {
    now_ns: i96 = 0,
    total_suspended_ns: i96 = 0,
    suspend_count: u64 = 0,

    pub fn init() VirtualClock {
        return .{};
    }

    pub fn advanceTo(self: *VirtualClock, target_ns: i96) error{NonMonotonicClock}!void {
        if (target_ns < self.now_ns) return error.NonMonotonicClock;
        self.now_ns = target_ns;
    }

    /// Jump the monotonic clock across a host sleep/suspend interval without
    /// stepping timers during sleep. Callers deliver expired deadlines and a
    /// wake/resume notification at the new `now_ns`.
    pub fn suspendJump(self: *VirtualClock, duration_ns: i96) error{NonMonotonicClock}!void {
        if (duration_ns < 0) return error.NonMonotonicClock;
        self.now_ns +|= duration_ns;
        self.total_suspended_ns +|= duration_ns;
        self.suspend_count += 1;
    }
};

/// Bounded binary min-heap event queue ordered strictly by `(at_ns ASC, seq ASC)`.
/// Zero heap allocations; fails closed with `error.EventQueueFull` on overflow.
pub fn EventQueue(comptime Payload: type, comptime cap: usize) type {
    return struct {
        const Self = @This();

        pub const Item = struct {
            at_ns: i96,
            seq: u64,
            payload: Payload,
        };

        items: [cap]Item = undefined,
        len: usize = 0,
        next_seq: u64 = 0,
        peak_len: usize = 0,

        pub fn init() Self {
            return .{};
        }

        pub fn push(self: *Self, at_ns: i96, payload: Payload) error{EventQueueFull}!u64 {
            if (self.len >= cap) return error.EventQueueFull;
            const seq = self.next_seq;
            self.next_seq += 1;
            const idx = self.len;
            self.items[idx] = .{ .at_ns = at_ns, .seq = seq, .payload = payload };
            self.len += 1;
            if (self.len > self.peak_len) self.peak_len = self.len;
            self.siftUp(idx);
            return seq;
        }

        pub fn peek(self: *const Self) ?Item {
            if (self.len == 0) return null;
            return self.items[0];
        }

        pub fn pop(self: *Self) ?Item {
            if (self.len == 0) return null;
            const top = self.items[0];
            self.len -= 1;
            if (self.len > 0) {
                self.items[0] = self.items[self.len];
                self.siftDown(0);
            }
            return top;
        }

        pub fn clear(self: *Self) void {
            self.len = 0;
        }

        fn lessThan(a: Item, b: Item) bool {
            if (a.at_ns != b.at_ns) return a.at_ns < b.at_ns;
            return a.seq < b.seq;
        }

        fn siftUp(self: *Self, start: usize) void {
            var i = start;
            while (i > 0) {
                const parent = (i - 1) / 2;
                if (!lessThan(self.items[i], self.items[parent])) break;
                std.mem.swap(Item, &self.items[i], &self.items[parent]);
                i = parent;
            }
        }

        fn siftDown(self: *Self, start: usize) void {
            var i = start;
            while (true) {
                const left = 2 * i + 1;
                const right = left + 1;
                var smallest = i;
                if (left < self.len and lessThan(self.items[left], self.items[smallest])) {
                    smallest = left;
                }
                if (right < self.len and lessThan(self.items[right], self.items[smallest])) {
                    smallest = right;
                }
                if (smallest == i) break;
                std.mem.swap(Item, &self.items[i], &self.items[smallest]);
                i = smallest;
            }
        }
    };
}

/// Compact trace entry recorded for every observable input or production action.
pub const TraceEntry = struct {
    step: u64,
    now_ns: i96,
    seq: u64,
    tag: u16,
    arg0: u64 = 0,
    arg1: u64 = 0,
};

/// Bounded ring-buffer trace recorder paired with a streaming SHA-256 digest over
/// the ENTIRE run (even millions of steps across 30 days of virtual time).
pub const TraceRecorder = struct {
    pub const ring_cap: usize = 256;

    seed: u64,
    hasher: Sha256,
    total_records: u64 = 0,
    ring: [ring_cap]TraceEntry = undefined,
    ring_head: usize = 0,
    ring_len: usize = 0,

    pub fn init(seed: u64) TraceRecorder {
        var h = Sha256.init(.{});
        var seed_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &seed_le, seed, .little);
        h.update("octoii-sim-trace-v1");
        h.update(&seed_le);
        return .{
            .seed = seed,
            .hasher = h,
        };
    }

    pub fn record(self: *TraceRecorder, now_ns: i96, seq: u64, tag: u16, arg0: u64, arg1: u64) void {
        const entry = TraceEntry{
            .step = self.total_records,
            .now_ns = now_ns,
            .seq = seq,
            .tag = tag,
            .arg0 = arg0,
            .arg1 = arg1,
        };
        self.total_records += 1;

        var raw: [42]u8 = undefined;
        std.mem.writeInt(i96, raw[0..12], now_ns, .little);
        std.mem.writeInt(u64, raw[12..20], seq, .little);
        std.mem.writeInt(u16, raw[20..22], tag, .little);
        std.mem.writeInt(u64, raw[22..30], arg0, .little);
        std.mem.writeInt(u64, raw[30..38], arg1, .little);
        std.mem.writeInt(u32, raw[38..42], @truncate(entry.step), .little);
        self.hasher.update(&raw);

        self.ring[self.ring_head] = entry;
        self.ring_head = (self.ring_head + 1) % ring_cap;
        if (self.ring_len < ring_cap) self.ring_len += 1;
    }

    /// Compute the current cumulative SHA-256 digest without mutating the running hasher.
    pub fn digest(self: *const TraceRecorder) [32]u8 {
        var copy = self.hasher;
        var out: [32]u8 = undefined;
        copy.final(&out);
        return out;
    }

    pub fn formatFailureSummary(self: *const TraceRecorder, buf: []u8, reason: []const u8) []const u8 {
        var w: std.Io.Writer = .fixed(buf);
        const dig = self.digest();
        w.print("SIM_FAILURE seed=0x{x} records={d} digest={x} reason={s}", .{
            self.seed,
            self.total_records,
            dig[0..8],
            reason,
        }) catch {};
        if (self.ring_len > 0) {
            const last_idx = (self.ring_head + ring_cap - 1) % ring_cap;
            const last = self.ring[last_idx];
            w.print(" last=(step={d} t_ms={d} seq={d} tag={d} a0={d} a1={d})", .{
                last.step,
                @divTrunc(last.now_ns, ns_per_ms),
                last.seq,
                last.tag,
                last.arg0,
                last.arg1,
            }) catch {};
        }
        return w.buffered();
    }
};

/// Finite busy-loop detector (RFC-0009 S3): aborts with `error.ZeroProgressDetected`
/// if more than `max_stagnant_turns` consecutive turns execute with neither virtual
/// clock advancement nor observable state transition.
pub const ZeroProgressGuard = struct {
    max_stagnant_turns: u32 = 16,
    stagnant_turns: u32 = 0,
    max_observed_stagnant: u32 = 0,
    prev_now_ns: ?i96 = null,
    prev_state_hash: ?u64 = null,
    total_turns: u64 = 0,

    pub fn observe(self: *ZeroProgressGuard, now_ns: i96, state_hash: u64) error{ZeroProgressDetected}!void {
        self.total_turns += 1;
        if (self.prev_now_ns != null and self.prev_now_ns.? == now_ns and self.prev_state_hash.? == state_hash) {
            self.stagnant_turns += 1;
            if (self.stagnant_turns > self.max_observed_stagnant) {
                self.max_observed_stagnant = self.stagnant_turns;
            }
            if (self.stagnant_turns >= self.max_stagnant_turns) {
                return error.ZeroProgressDetected;
            }
        } else {
            self.stagnant_turns = 0;
            self.prev_now_ns = now_ns;
            self.prev_state_hash = state_hash;
        }
    }
};

/// Simulated network impairment parameters (loss, variable latency causing reordering,
/// duplication, and explicit blackhole/outage toggle).
pub const LinkProfile = struct {
    blackhole: bool = false,
    min_delay_ms: u32 = 10,
    max_delay_ms: u32 = 30,
    /// Packet drop probability in parts-per-million (0..1_000_000).
    loss_ppm: u32 = 0,
    /// Duplicate-delivery probability in parts-per-million (0..1_000_000).
    dup_ppm: u32 = 0,
    dup_extra_delay_ms: u32 = 15,
};

pub const DeliveryPlan = struct {
    count: u8 = 0,
    deliver_at_ns: [2]i96 = .{ 0, 0 },
};

/// Deterministic PRNG-driven link simulator producing 0 (dropped), 1 (normal/reordered),
/// or 2 (duplicated) delivery timestamps for each transmitted packet/attempt.
pub const SimLink = struct {
    prng: std.Random.DefaultPrng,
    profile: LinkProfile = .{},
    sent_count: u64 = 0,
    dropped_count: u64 = 0,
    duplicated_count: u64 = 0,

    pub fn init(seed: u64, profile: LinkProfile) SimLink {
        return .{
            .prng = std.Random.DefaultPrng.init(seed),
            .profile = profile,
        };
    }

    pub fn nextJitterByte(self: *SimLink) u8 {
        return self.prng.random().int(u8);
    }

    pub fn planDelivery(self: *SimLink, now_ns: i96) DeliveryPlan {
        self.sent_count += 1;
        if (self.profile.blackhole) {
            self.dropped_count += 1;
            return .{};
        }
        const rng = self.prng.random();
        if (self.profile.loss_ppm > 0 and rng.uintLessThan(u32, 1_000_000) < self.profile.loss_ppm) {
            self.dropped_count += 1;
            return .{};
        }
        const span = if (self.profile.max_delay_ms > self.profile.min_delay_ms)
            self.profile.max_delay_ms - self.profile.min_delay_ms
        else
            0;
        const d1_ms: u32 = self.profile.min_delay_ms + if (span > 0) rng.uintLessThan(u32, span + 1) else 0;
        var plan = DeliveryPlan{
            .count = 1,
            .deliver_at_ns = .{ now_ns + @as(i96, d1_ms) * ns_per_ms, 0 },
        };
        if (self.profile.dup_ppm > 0 and rng.uintLessThan(u32, 1_000_000) < self.profile.dup_ppm) {
            const extra = if (self.profile.dup_extra_delay_ms > 0)
                rng.uintLessThan(u32, self.profile.dup_extra_delay_ms + 1)
            else
                0;
            plan.count = 2;
            plan.deliver_at_ns[1] = plan.deliver_at_ns[0] + @as(i96, extra) * ns_per_ms;
            self.duplicated_count += 1;
        }
        return plan;
    }
};

test "S3 engine: VirtualClock monotonicity, suspend accounting, (at_ns, seq) ordering, and ZeroProgressGuard" {
    var clock = VirtualClock.init();
    try std.testing.expectEqual(@as(i96, 0), clock.now_ns);
    try clock.advanceTo(100 * ns_per_ms);
    try std.testing.expectError(error.NonMonotonicClock, clock.advanceTo(50 * ns_per_ms));
    try clock.suspendJump(15 * ns_per_min);
    try std.testing.expectEqual(@as(u64, 1), clock.suspend_count);
    try std.testing.expectEqual(15 * ns_per_min, clock.total_suspended_ns);
    try std.testing.expectEqual(100 * ns_per_ms + 15 * ns_per_min, clock.now_ns);

    // Priority queue strictly orders by (at_ns ASC, seq ASC).
    var q = EventQueue(u8, 8).init();
    const s0 = try q.push(200, 10);
    const s1 = try q.push(100, 20);
    const s2 = try q.push(100, 30);
    const s3 = try q.push(200, 40);
    try std.testing.expectEqual(@as(u64, 0), s0);
    try std.testing.expectEqual(@as(u64, 1), s1);
    try std.testing.expectEqual(@as(u64, 2), s2);
    try std.testing.expectEqual(@as(u64, 3), s3);

    try std.testing.expectEqual(@as(u8, 20), q.pop().?.payload);
    try std.testing.expectEqual(@as(u8, 30), q.pop().?.payload);
    try std.testing.expectEqual(@as(u8, 10), q.pop().?.payload);
    try std.testing.expectEqual(@as(u8, 40), q.pop().?.payload);
    try std.testing.expectEqual(@as(?EventQueue(u8, 8).Item, null), q.pop());

    // ZeroProgressGuard aborts a synthetic zero-progress busy loop deterministically.
    var guard = ZeroProgressGuard{ .max_stagnant_turns = 8 };
    var recorder = TraceRecorder.init(0xC0FFEE);
    var tripped = false;
    for (0..20) |i| {
        recorder.record(500 * ns_per_ms, i, 99, 0, 0);
        guard.observe(500 * ns_per_ms, 0xDEAD_BEEF) catch |err| {
            try std.testing.expectEqual(error.ZeroProgressDetected, err);
            tripped = true;
            break;
        };
    }
    try std.testing.expect(tripped);
    try std.testing.expectEqual(@as(u32, 8), guard.stagnant_turns);
    var report_buf: [256]u8 = undefined;
    const report = recorder.formatFailureSummary(&report_buf, "synthetic_busy_loop");
    try std.testing.expect(std.mem.indexOf(u8, report, "seed=0xc0ffee") != null);
    try std.testing.expect(std.mem.indexOf(u8, report, "synthetic_busy_loop") != null);
}
