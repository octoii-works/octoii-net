//! Pure-Zig ephemeral Relay liveness probe timing machine shared identically by:
//!   - `EphemeralRelayRoute` (`src/core/ephemeral.zig`)
//!   - Reactor nearest-deadline scheduling (`src/runtime/reactor.zig`, `src/core/relay_session.zig`)
//!   - deterministic virtual-clock replay (`src/sim/admission_probe_sim.zig`)
//!
//! Enforces RFC-0009 §S2: a probe response timeout starts ONLY upon confirmed WSS
//! transmission (`confirmSent`), NEVER when locally queued (`onInitialQueued`), so local
//! budget pressure or pre-transmission queue expiry never triggers false disconnects.
//!
//! Strictly ZERO I/O, ZERO OS clocks, ZERO locks, and ZERO heap allocations.

const std = @import("std");
const identity = @import("../identity.zig");
const probe = @import("probe.zig");
const PeerId = identity.PeerId;
const ms = std.time.ns_per_ms;

pub const Phase = enum {
    /// Quiet period not reached yet (or last probe succeeded / could not enqueue locally).
    idle,
    /// Probe packet is queued awaiting actual WSS write; peer reply deadline has NOT started.
    queued,
    /// Probe packet was written to WSS; awaiting authenticated `probe.success` before `deadline_ns`.
    sent,
};

pub const Config = struct {
    quiet_ms: u32 = 5_000,
    timeout_ms: u32 = 2_500,
    retry_backoff_ms: u32 = 50,
    max_attempts: u8 = 2,
};

pub const Action = enum {
    wait,
    send_initial,
    send_retry,
    expired_queued,
    dead_timeout,
};

pub const Machine = struct {
    phase: Phase = .idle,
    tx: probe.Tx = @splat(0),
    next_ns: i96 = 0,
    deadline_ns: i96 = 0,
    attempts: u8 = 0,

    pub fn reset(self: *Machine) void {
        self.* = .{};
    }

    /// Evaluate the liveness machine at `now_ns`.
    /// - `pending_pkt_expires_ns`: expiration timestamp of the queued control packet if still
    ///   buffered locally, or `null` if no control packet is buffered (including while popped
    ///   and in-flight to WSS).
    pub fn tick(
        self: *Machine,
        now_ns: i96,
        last_activity_ns: i96,
        has_keys: bool,
        pending_pkt_expires_ns: ?i96,
        cfg: Config,
    ) Action {
        const quiet_ns: i96 = @as(i96, cfg.quiet_ms) * ms;
        const backoff_ns: i96 = @as(i96, cfg.retry_backoff_ms) * ms;

        if (!has_keys) {
            if (self.phase == .idle and (now_ns - last_activity_ns) >= quiet_ns and now_ns >= self.next_ns) {
                self.next_ns = now_ns +| backoff_ns;
            }
            return .wait;
        }

        switch (self.phase) {
            .idle => {
                const quiet_at = last_activity_ns +| quiet_ns;
                const due_at = @max(quiet_at, self.next_ns);
                if (now_ns >= due_at) return .send_initial;
                return .wait;
            },
            .queued => {
                // Waiting for Relay link to transmit on WSS; peer timeout has NOT started.
                // If the queued probe expired before WSS write, reset to `.idle` (zero false close).
                if (pending_pkt_expires_ns) |exp| {
                    if (now_ns >= exp) {
                        self.reset();
                        return .expired_queued;
                    }
                }
                return .wait;
            },
            .sent => {
                if (now_ns >= self.deadline_ns) return .dead_timeout;
                if (self.attempts < cfg.max_attempts and now_ns >= self.next_ns and pending_pkt_expires_ns == null) {
                    return .send_retry;
                }
                return .wait;
            },
        }
    }

    /// Record that the initial probe was admitted into the local control slot.
    /// Does NOT start `deadline_ns` (RFC-0009 §S2).
    pub fn onInitialQueued(self: *Machine, tx: probe.Tx) void {
        self.phase = .queued;
        self.tx = tx;
        self.attempts = 0;
        self.deadline_ns = 0;
        self.next_ns = 0;
    }

    /// Record that local budget/queue rejected enqueuing a probe at `now_ns`.
    /// Backs off `next_ns` so nearest-deadline sleeps never busy-spin, while preserving
    /// `.idle` (never falsely starting remote timeout) or clamping within `deadline_ns` in `.sent`.
    pub fn onEnqueueRejected(self: *Machine, now_ns: i96, cfg: Config) void {
        const backoff_ns: i96 = @as(i96, cfg.retry_backoff_ms) * ms;
        switch (self.phase) {
            .idle => self.next_ns = now_ns +| backoff_ns,
            .sent => self.next_ns = @min(now_ns +| backoff_ns, self.deadline_ns),
            .queued => {},
        }
    }

    /// Record that a retry probe was enqueued while already in `.sent`.
    pub fn onRetryQueued(self: *Machine) void {
        self.attempts +|= 1;
        self.next_ns = self.deadline_ns;
    }

    /// Start the remote reply timeout ONLY after actual WSS transmission is confirmed.
    /// Returns `true` iff this transitioned `.queued -> .sent` for the matching `tx`.
    pub fn confirmSent(self: *Machine, tx: probe.Tx, sent_ns: i96, timeout_ns: i96) bool {
        if (self.phase != .queued) return false;
        if (!std.crypto.timing_safe.eql(probe.Tx, self.tx, tx)) return false;
        self.phase = .sent;
        self.attempts = 1;
        self.next_ns = sent_ns +| @divTrunc(timeout_ns, 2);
        self.deadline_ns = sent_ns +| timeout_ns;
        return true;
    }

    /// Cancel a queued probe that expired or could not be transmitted before WSS write.
    /// Never starts a remote timeout.
    pub fn cancelQueued(self: *Machine, tx: probe.Tx) bool {
        if (self.phase != .queued) return false;
        if (!std.crypto.timing_safe.eql(probe.Tx, self.tx, tx)) return false;
        self.reset();
        return true;
    }

    /// Accept an authenticated `probe.success` reply matching the active `tx` (in `.queued`
    /// or `.sent`), resetting liveness to `.idle`. Returns `true` iff matched.
    pub fn verifyReply(self: *Machine, tx: probe.Tx) bool {
        if (self.phase == .idle) return false;
        if (!std.crypto.timing_safe.eql(probe.Tx, self.tx, tx)) return false;
        self.reset();
        return true;
    }

    /// Exact nearest deadline needed by the Reactor / simulator sleep loop.
    /// In `.sent`, includes the half-timeout retry instant (`next_ns`) when another retry
    /// attempt remains eligible, so a quiet Reactor wakes on time to send attempt #2.
    pub fn nextDeadlineNs(
        self: *const Machine,
        last_activity_ns: i96,
        pending_pkt_expires_ns: ?i96,
        cfg: Config,
    ) ?i96 {
        const quiet_ns: i96 = @as(i96, cfg.quiet_ms) * ms;
        return switch (self.phase) {
            .idle => @max(last_activity_ns +| quiet_ns, self.next_ns),
            .queued => pending_pkt_expires_ns,
            .sent => if (self.attempts < cfg.max_attempts and pending_pkt_expires_ns == null)
                @min(self.next_ns, self.deadline_ns)
            else
                self.deadline_ns,
        };
    }
};

/// Bounded zero-allocation tracker mapping a queued ephemeral liveness probe frame to
/// the exact cumulative local TCP byte watermark (`end_tcp_offset`) at which its final
/// ciphertext byte has been handed to the local TCP socket.
///
/// Shared identically by production `RelaySession` and deterministic replay so a partial
/// TCP write or `EAGAIN` stall never prematurely starts the remote liveness reply timer,
/// and subsequent unrelated frames (such as deferred WebSocket Pongs) can neither block
/// nor impersonate this frame's completion.
pub const PendingFlushEntry = struct {
    peer: PeerId,
    route_id: u64,
    wss_gen: u64,
    tx: probe.Tx,
    timeout_ns: i96,
    end_tcp_offset: u64,
};

pub const PendingFlushQueue = struct {
    pub const capacity: usize = 8;

    entries: [capacity]PendingFlushEntry = undefined,
    len: usize = 0,

    pub fn clear(self: *PendingFlushQueue) void {
        self.len = 0;
    }

    pub fn hasSpace(self: *const PendingFlushQueue) bool {
        return self.len < capacity;
    }

    pub fn push(self: *PendingFlushQueue, entry: PendingFlushEntry) bool {
        if (self.len >= capacity) return false;
        self.entries[self.len] = entry;
        self.len += 1;
        return true;
    }

    /// Pop the next entry whose final ciphertext byte has been handed to local TCP
    /// (`tcp_bytes_sent >= entry.end_tcp_offset`) AND belongs to `active_wss_gen`.
    /// Stale entries from superseded WSS generations are discarded automatically.
    pub fn popFlushed(self: *PendingFlushQueue, tcp_bytes_sent: u64, active_wss_gen: u64) ?PendingFlushEntry {
        var i: usize = 0;
        while (i < self.len) {
            const e = self.entries[i];
            if (active_wss_gen == 0 or e.wss_gen != active_wss_gen) {
                self.removeAt(i);
                continue;
            }
            if (tcp_bytes_sent >= e.end_tcp_offset) {
                self.removeAt(i);
                return e;
            }
            i += 1;
        }
        return null;
    }

    fn removeAt(self: *PendingFlushQueue, idx: usize) void {
        var j = idx;
        while (j + 1 < self.len) : (j += 1) {
            self.entries[j] = self.entries[j + 1];
        }
        self.len -= 1;
    }
};

// ---------------------------------------------------------------------------
// Deterministic unit tests (zero I/O, zero clocks, zero locks)
// ---------------------------------------------------------------------------

test "liveness starts remote timeout only on confirmSent and wakes at half-timeout retry" {
    const cfg = Config{ .quiet_ms = 5_000, .timeout_ms = 2_000, .retry_backoff_ms = 50, .max_attempts = 2 };
    var m: Machine = .{};
    const tx: probe.Tx = @splat(0x42);

    // Before quiet period: wait, nextDeadline == 5000ms.
    try std.testing.expectEqual(Action.wait, m.tick(4_999 * ms, 0, true, null, cfg));
    try std.testing.expectEqual(@as(?i96, 5_000 * ms), m.nextDeadlineNs(0, null, cfg));

    // At quiet boundary: local budget full -> stays .idle, backs off 50ms, never starts timeout!
    try std.testing.expectEqual(Action.send_initial, m.tick(5_000 * ms, 0, true, null, cfg));
    m.onEnqueueRejected(5_000 * ms, cfg);
    try std.testing.expectEqual(Phase.idle, m.phase);
    try std.testing.expectEqual(@as(i96, 0), m.deadline_ns);
    try std.testing.expectEqual(@as(?i96, 5_050 * ms), m.nextDeadlineNs(0, null, cfg));
    try std.testing.expectEqual(Action.wait, m.tick(5_049 * ms, 0, true, null, cfg));

    // At 5050ms: enqueued locally -> .queued, still NO remote timeout!
    try std.testing.expectEqual(Action.send_initial, m.tick(5_050 * ms, 0, true, null, cfg));
    m.onInitialQueued(tx);
    try std.testing.expectEqual(Phase.queued, m.phase);
    try std.testing.expectEqual(@as(i96, 0), m.deadline_ns);
    // Queued packet expires at 6050ms without WSS transmission -> resets to .idle (zero false close!).
    try std.testing.expectEqual(@as(?i96, 6_050 * ms), m.nextDeadlineNs(0, 6_050 * ms, cfg));
    try std.testing.expectEqual(Action.expired_queued, m.tick(6_050 * ms, 0, true, 6_050 * ms, cfg));
    try std.testing.expectEqual(Phase.idle, m.phase);

    // Re-queue and confirm WSS transmission at 6100ms -> timeout starts at 6100 + 2000 = 8100ms,
    // half-timeout retry wake scheduled at 6100 + 1000 = 7100ms!
    try std.testing.expectEqual(Action.send_initial, m.tick(6_100 * ms, 0, true, null, cfg));
    m.onInitialQueued(tx);
    // Wrong tx cannot confirm send.
    try std.testing.expect(!m.confirmSent(@splat(0x99), 6_100 * ms, 2_000 * ms));
    try std.testing.expect(m.confirmSent(tx, 6_100 * ms, 2_000 * ms));
    try std.testing.expectEqual(Phase.sent, m.phase);
    try std.testing.expectEqual(@as(?i96, 7_100 * ms), m.nextDeadlineNs(0, null, cfg));

    // At 7100ms: triggers attempt #2 retry, next deadline advances to 8100ms.
    try std.testing.expectEqual(Action.send_retry, m.tick(7_100 * ms, 0, true, null, cfg));
    m.onRetryQueued();
    try std.testing.expectEqual(@as(u8, 2), m.attempts);
    try std.testing.expectEqual(@as(?i96, 8_100 * ms), m.nextDeadlineNs(0, null, cfg));

    // Wrong tx reply ignored; at 8100ms dead_timeout fires!
    try std.testing.expect(!m.verifyReply(@splat(0x77)));
    try std.testing.expectEqual(Action.wait, m.tick(8_099 * ms, 0, true, null, cfg));
    try std.testing.expectEqual(Action.dead_timeout, m.tick(8_100 * ms, 0, true, null, cfg));
}

test "liveness cancelQueued and valid reply reset cleanly" {
    const cfg = Config{ .quiet_ms = 1_000, .timeout_ms = 500, .retry_backoff_ms = 50, .max_attempts = 2 };
    var m: Machine = .{};
    const tx1: probe.Tx = @splat(0x11);
    const tx2: probe.Tx = @splat(0x22);

    m.onInitialQueued(tx1);
    try std.testing.expect(!m.cancelQueued(tx2));
    try std.testing.expect(m.cancelQueued(tx1));
    try std.testing.expectEqual(Phase.idle, m.phase);

    m.onInitialQueued(tx2);
    try std.testing.expect(m.confirmSent(tx2, 2_000 * ms, 500 * ms));
    try std.testing.expect(!m.verifyReply(tx1));
    try std.testing.expect(m.verifyReply(tx2));
    try std.testing.expectEqual(Phase.idle, m.phase);
    try std.testing.expectEqual(@as(?i96, 3_100 * ms), m.nextDeadlineNs(2_100 * ms, null, cfg));
}

test "PendingFlushQueue enforces exact tail-byte watermark and WSS generation fencing" {
    var q: PendingFlushQueue = .{};
    const peer = PeerId{ .bytes = @splat(0x33) };
    const tx1: probe.Tx = @splat(0xaa);
    const tx2: probe.Tx = @splat(0xbb);

    try std.testing.expect(q.push(.{
        .peer = peer,
        .route_id = 7,
        .wss_gen = 1,
        .tx = tx1,
        .timeout_ns = 2_000 * ms,
        .end_tcp_offset = 1280,
    }));
    // Partial write (1279/1280 bytes): NOT flushed yet!
    try std.testing.expect(q.popFlushed(1279, 1) == null);
    try std.testing.expectEqual(@as(usize, 1), q.len);

    // Exact tail byte accepted (1280/1280): pops immediately!
    const flushed = q.popFlushed(1280, 1) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 7), flushed.route_id);
    try std.testing.expectEqualSlices(u8, &tx1, &flushed.tx);
    try std.testing.expectEqual(@as(usize, 0), q.len);

    // Superseded WSS generation (gen 1 -> gen 2): stale entry discarded without confirming!
    try std.testing.expect(q.push(.{
        .peer = peer,
        .route_id = 7,
        .wss_gen = 1,
        .tx = tx2,
        .timeout_ns = 2_000 * ms,
        .end_tcp_offset = 2560,
    }));
    try std.testing.expect(q.popFlushed(9999, 2) == null);
    try std.testing.expectEqual(@as(usize, 0), q.len);
}
