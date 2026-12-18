//! Pure Sans-I/O coalesced one-shot Direct connection health probe decision machine
//! and bounded remote-tuple demultiplexing table (0.6.2 P0 feasibility prototype).
//!
//! Strictly ZERO I/O, ZERO OS clocks, ZERO sleeps, ZERO locks, and ZERO heap allocations.
//!
//! Key invariants enforced by construction:
//! 1. **Physical-connection coalescing**: 1..N (up to `max_waiters = 32`) concurrent callers
//!    on one physical connection coalesce into ONE bounded challenge (`probe.Tx`) and ONE
//!    timer reservation (`BudgetTracker`).
//! 2. **Independent cancellation & exact-once completion**: canceling waiter A completes ONLY
//!    waiter A with `.canceled` while keeping the shared challenge alive for waiter B. The
//!    underlying challenge & timer cancel only when the final active waiter leaves.
//! 3. **Separate local-send wait vs remote response budget**: peer response timeout `R`
//!    starts ONLY on confirmed local UDP submission (`onLocalSendConfirmed`). Local backlog
//!    or send failure reports `.local_deferred` / `.local_send_failed`, NEVER `.suspect`.
//! 4. **Capability-gated suspicion**: NEVER reports `.suspect` unless responder capability is
//!    known `.supported` on both ends. When capability is `.unknown` or `.unsupported`,
//!    timeout reports `.unsupported_or_unknown` (never classifying an unsupported peer as dead).
//! 5. **Strict epoch/generation fencing**: every challenge is bound to `(tx, path_gen,
//!    revocation_epoch)`. `networkChanged()` increments `path_gen`, invalidates outstanding
//!    evidence, and coalesces one immediate foreground recheck; close/revoke permanently
//!    fences the machine so stale/late replies never revive a revoked generation.
//! 6. **Zero idle overhead**: `nextDeadlineNs()` returns `null` when idle (0 idle wakes).
//! 7. **Bounded demux**: fixed-size tuple table maps remote UDP `IpAddress` to at most
//!    `max_conns_per_tuple` connection handles, plus bounded responder rate-limiting and
//!    cold-scan budgets so untrusted UDP packets cannot cause O(N) HMAC amplification.

const std = @import("std");
const probe = @import("probe.zig");
const Tracker = @import("../runtime/budget.zig").BudgetTracker;
const peer_address = @import("../peer_address.zig");
const IpAddress = std.Io.net.IpAddress;
const ms = std.time.ns_per_ms;

pub const max_waiters: usize = 32;

pub const Capability = enum(u8) {
    /// Responder support has neither been negotiated nor observed on this connection.
    /// Timeout MUST yield `.unsupported_or_unknown`, NEVER `.suspect`.
    unknown,
    /// Both ends are confirmed to support ordinary Direct probes (either via explicit
    /// handshake signal or an authenticated round-trip observed on this connection).
    supported,
    /// Explicitly known unsupported (e.g., local responder disabled, peer signaled
    /// absence, or connection owned by an incompatible path mode such as `route.auto`).
    unsupported,
};

pub const Options = struct {
    /// Maximum local wait (ms) for UDP transport submission before reporting `.local_deferred`.
    local_wait_ms: u32 = 250,
    /// Remote round-trip response budget (ms) starting ONLY after confirmed local send.
    response_budget_ms: u32 = 1_000,

    pub fn validate(self: Options) error{InvalidOptions}!void {
        if (self.local_wait_ms == 0 or self.response_budget_ms == 0) {
            return error.InvalidOptions;
        }
    }
};

pub const Outcome = enum(u8) {
    /// Fresh authenticated `probe.success` verified for the exact connection, challenge,
    /// path generation, and revocation epoch (connection was not previously suspect).
    reachable,
    /// Fresh authenticated `probe.success` verified after the connection was previously suspect.
    recovered,
    /// Local transport send was confirmed AND responder capability is `.supported`, yet no
    /// valid reply arrived before `response_budget_ms`. Suspicion alone NEVER closes/migrates.
    suspect,
    /// Responder capability is `.unknown` or `.unsupported` (no reply while unconfirmed, or
    /// known unsupported). NEVER indicates transport loss.
    unsupported_or_unknown,
    /// Local send could not be submitted before `local_wait_ms` expired (local congestion /
    /// backpressure). Does NOT count as a remote miss.
    local_deferred,
    /// Local transport explicitly rejected submission (e.g. policy/interface/socket failure).
    local_send_failed,
    /// This waiter was canceled via `cancelWaiter` before completion.
    canceled,
    /// Invalidated by connection close, replacement, peer revocation, or `networkChanged`.
    invalidated,
};

pub const WaiterId = u64;

pub const Completion = struct {
    waiter_id: WaiterId,
    outcome: Outcome,
    rtt_ns: ?u64 = null,
    path_gen: u64,
    revocation_epoch: u64,
};

pub const CompletionBatch = struct {
    items: [max_waiters]Completion = undefined,
    len: usize = 0,

    pub fn slice(self: *const CompletionBatch) []const Completion {
        return self.items[0..self.len];
    }

    fn push(self: *CompletionBatch, comp: Completion) void {
        std.debug.assert(self.len < max_waiters);
        self.items[self.len] = comp;
        self.len += 1;
    }
};

pub const SubmitAction = union(enum) {
    /// Waiter accepted and coalesced into an already-running challenge (0 new packets!).
    coalesced,
    /// Waiter accepted and started a new challenge; runtime should submit a 1,200 B probe
    /// request using `tx` and call `onLocalSendConfirmed` or `onLocalSendFailed`.
    start_send: struct {
        tx: probe.Tx,
        path_gen: u64,
        revocation_epoch: u64,
    },
    /// Completed synchronously without sending any packet (e.g., unsupported/fenced).
    immediate: Completion,
    /// Rejected without registering a waiter.
    rejected: enum { invalid_options, capacity_full, duplicate_waiter, timer_budget_exhausted },
};

pub const Phase = enum(u8) {
    idle,
    /// Challenge created; waiting for local UDP submission confirmation (`local_wait_deadline_ns`).
    waiting_local_send,
    /// Local UDP submission confirmed; awaiting authenticated `probe.success` (`response_deadline_ns`).
    in_flight,
};

const WaiterSlot = struct {
    active: bool = false,
    id: WaiterId = 0,
};

pub const ProbeMachine = struct {
    capability: Capability = .unknown,
    phase: Phase = .idle,
    fenced: bool = false,
    was_suspect: bool = false,
    /// Set by `onNetworkChanged` when a foreground check was interrupted or invalidated,
    /// allowing the next foreground submission to coalesce cleanly into one fresh recheck.
    recheck_pending: bool = false,

    path_gen: u64 = 0,
    revocation_epoch: u64 = 0,

    // Active challenge metadata (valid iff `phase != .idle`).
    tx: probe.Tx = @splat(0),
    challenge_path_gen: u64 = 0,
    challenge_rev_epoch: u64 = 0,
    local_wait_deadline_ns: i96 = 0,
    sent_at_ns: i96 = 0,
    response_budget_ns: i96 = 0,
    response_deadline_ns: i96 = 0,
    timer_held: bool = false,

    waiters: [max_waiters]WaiterSlot = @splat(.{}),
    active_waiters: usize = 0,
    last_rtt_ns: ?u64 = null,

    // Diagnostics counters (pure, zero-I/O)
    challenges_started: u64 = 0,
    waiters_coalesced: u64 = 0,
    stale_replies_ignored: u64 = 0,

    pub fn init(capability: Capability, path_gen: u64, revocation_epoch: u64) ProbeMachine {
        return .{
            .capability = capability,
            .path_gen = path_gen,
            .revocation_epoch = revocation_epoch,
        };
    }

    /// Submit a one-shot probe waiter on this physical connection.
    /// `fresh_tx` is caller-supplied (CSPRNG in Reactor, deterministic PRNG in replay)
    /// and is consumed ONLY when returning `.start_send`.
    pub fn submit(
        self: *ProbeMachine,
        now_ns: i96,
        waiter_id: WaiterId,
        opts: Options,
        fresh_tx: probe.Tx,
        tracker: *Tracker,
    ) SubmitAction {
        opts.validate() catch return .{ .rejected = .invalid_options };

        if (self.fenced) {
            return .{ .immediate = .{
                .waiter_id = waiter_id,
                .outcome = .invalidated,
                .path_gen = self.path_gen,
                .revocation_epoch = self.revocation_epoch,
            } };
        }
        if (self.capability == .unsupported) {
            return .{ .immediate = .{
                .waiter_id = waiter_id,
                .outcome = .unsupported_or_unknown,
                .path_gen = self.path_gen,
                .revocation_epoch = self.revocation_epoch,
            } };
        }
        if (self.findWaiter(waiter_id) != null) {
            return .{ .rejected = .duplicate_waiter };
        }
        const free_idx = self.findFreeSlot() orelse return .{ .rejected = .capacity_full };

        if (self.phase != .idle) {
            // Coalesce into existing in-flight or locally-waiting challenge (0 extra packets!).
            self.waiters[free_idx] = .{ .active = true, .id = waiter_id };
            self.active_waiters += 1;
            self.waiters_coalesced += 1;
            return .coalesced;
        }

        // Start a brand-new bounded challenge with 1 timer reservation.
        tracker.reserveTimer() catch return .{ .rejected = .timer_budget_exhausted };
        self.timer_held = true;
        self.phase = .waiting_local_send;
        self.recheck_pending = false;
        self.tx = fresh_tx;
        self.challenge_path_gen = self.path_gen;
        self.challenge_rev_epoch = self.revocation_epoch;
        self.local_wait_deadline_ns = now_ns +| @as(i96, opts.local_wait_ms) * ms;
        self.sent_at_ns = 0;
        self.response_budget_ns = @as(i96, opts.response_budget_ms) * ms;
        self.response_deadline_ns = 0;
        self.waiters[free_idx] = .{ .active = true, .id = waiter_id };
        self.active_waiters = 1;
        self.challenges_started += 1;

        return .{ .start_send = .{
            .tx = self.tx,
            .path_gen = self.challenge_path_gen,
            .revocation_epoch = self.challenge_rev_epoch,
        } };
    }

    /// Cancel one specific waiter without affecting any other coalesced waiters.
    /// Releases the shared challenge & timer ONLY if this was the last active waiter.
    pub fn cancelWaiter(self: *ProbeMachine, waiter_id: WaiterId, tracker: *Tracker) ?Completion {
        const idx = self.findWaiter(waiter_id) orelse return null;
        self.waiters[idx] = .{};
        self.active_waiters -= 1;
        if (self.active_waiters == 0) {
            self.clearChallenge(tracker);
        }
        return .{
            .waiter_id = waiter_id,
            .outcome = .canceled,
            .path_gen = self.path_gen,
            .revocation_epoch = self.revocation_epoch,
        };
    }

    /// Record confirmed local UDP socket submission of `tx` at `sent_ns`.
    /// Peer response timer `response_deadline_ns` starts ONLY here!
    /// Returns `true` iff this transitioned `.waiting_local_send -> .in_flight`.
    pub fn onLocalSendConfirmed(
        self: *ProbeMachine,
        sent_ns: i96,
        tx: probe.Tx,
        path_gen: u64,
        rev_epoch: u64,
    ) bool {
        if (self.fenced or self.phase != .waiting_local_send) return false;
        if (path_gen != self.challenge_path_gen or rev_epoch != self.challenge_rev_epoch) return false;
        if (!std.crypto.timing_safe.eql(probe.Tx, self.tx, tx)) return false;
        // Equal-timestamp rule: if `sent_ns >= local_wait_deadline_ns`, local wait already expired.
        if (sent_ns >= self.local_wait_deadline_ns) return false;

        self.phase = .in_flight;
        self.sent_at_ns = sent_ns;
        self.response_deadline_ns = sent_ns +| self.response_budget_ns;
        return true;
    }

    /// Record explicit local transport submission failure (`send` rejected or EAGAIN).
    /// - If `is_transient == true`: remains in `.waiting_local_send` until `local_wait_deadline_ns`
    ///   (caller may retry send before deadline; if it never sends, `tick` emits `.local_deferred`).
    /// - If `is_transient == false`: immediately completes all waiters with `.local_send_failed`.
    /// NEVER produces `.suspect`.
    pub fn onLocalSendFailed(
        self: *ProbeMachine,
        tx: probe.Tx,
        is_transient: bool,
        tracker: *Tracker,
    ) CompletionBatch {
        var out = CompletionBatch{};
        if (self.fenced or self.phase != .waiting_local_send) return out;
        if (!std.crypto.timing_safe.eql(probe.Tx, self.tx, tx)) return out;
        if (is_transient) return out;
        self.finishAll(&out, .local_send_failed, null, tracker);
        return out;
    }

    /// Process a cryptographically verified `probe.success` reply for this exact connection.
    /// Verifies `tx`, `path_gen`, `revocation_epoch`, non-fenced state, and strict deadline
    /// (`now_ns < response_deadline_ns`). Latches `.unknown -> .supported`.
    pub fn onReply(
        self: *ProbeMachine,
        now_ns: i96,
        tx: probe.Tx,
        reply_path_gen: u64,
        reply_rev_epoch: u64,
        tracker: *Tracker,
    ) CompletionBatch {
        var out = CompletionBatch{};
        if (self.fenced or self.phase != .in_flight) {
            self.stale_replies_ignored += 1;
            return out;
        }
        if (reply_path_gen != self.challenge_path_gen or reply_rev_epoch != self.challenge_rev_epoch) {
            self.stale_replies_ignored += 1;
            return out;
        }
        if (!std.crypto.timing_safe.eql(probe.Tx, self.tx, tx)) {
            self.stale_replies_ignored += 1;
            return out;
        }
        if (now_ns < self.sent_at_ns or now_ns >= self.response_deadline_ns) {
            self.stale_replies_ignored += 1;
            return out;
        }

        // Valid authenticated round trip proves peer responder support!
        self.capability = .supported;
        const rtt: u64 = @intCast(now_ns - self.sent_at_ns);
        self.last_rtt_ns = rtt;
        const outcome: Outcome = if (self.was_suspect) .recovered else .reachable;
        self.was_suspect = false;
        self.finishAll(&out, outcome, rtt, tracker);
        return out;
    }

    /// Evaluate deadlines at `now_ns`.
    /// - `.waiting_local_send` at `now_ns >= local_wait_deadline_ns` -> `.local_deferred` (NEVER `.suspect`!).
    /// - `.in_flight` at `now_ns >= response_deadline_ns`:
    ///   - if `capability == .supported` -> `.suspect` (and sets `was_suspect = true`).
    ///   - if `capability != .supported` -> `.unsupported_or_unknown` (NEVER `.suspect`!).
    pub fn tick(self: *ProbeMachine, now_ns: i96, tracker: *Tracker) CompletionBatch {
        var out = CompletionBatch{};
        switch (self.phase) {
            .idle => return out,
            .waiting_local_send => {
                if (now_ns >= self.local_wait_deadline_ns) {
                    self.finishAll(&out, .local_deferred, null, tracker);
                }
                return out;
            },
            .in_flight => {
                if (now_ns >= self.response_deadline_ns) {
                    if (self.capability == .supported) {
                        self.was_suspect = true;
                        self.finishAll(&out, .suspect, null, tracker);
                    } else {
                        self.finishAll(&out, .unsupported_or_unknown, null, tracker);
                    }
                }
                return out;
            },
        }
    }

    /// Handle OS network change: increments `path_gen`, invalidates any outstanding challenge
    /// & waiters, and sets `recheck_pending` for a coalesced immediate foreground recheck.
    pub fn onNetworkChanged(self: *ProbeMachine, tracker: *Tracker) CompletionBatch {
        var out = CompletionBatch{};
        self.path_gen +%= 1;
        if (!self.fenced) {
            self.recheck_pending = true;
        }
        if (self.phase != .idle) {
            self.finishAll(&out, .invalidated, null, tracker);
        }
        return out;
    }

    /// Permanently fence this physical connection on close, replacement, or peer revocation.
    /// A revoked generation can NEVER regain access even if the peer is later re-enrolled.
    pub fn onClosedOrRevoked(self: *ProbeMachine, is_revocation: bool, tracker: *Tracker) CompletionBatch {
        var out = CompletionBatch{};
        if (is_revocation) {
            self.revocation_epoch +%= 1;
        }
        self.fenced = true;
        self.recheck_pending = false;
        if (self.phase != .idle) {
            self.finishAll(&out, .invalidated, null, tracker);
        }
        return out;
    }

    /// Exact nearest deadline for the Reactor / simulator sleep loop.
    /// Returns `null` when idle -> strictly ZERO idle wakes!
    pub fn nextDeadlineNs(self: *const ProbeMachine) ?i96 {
        return switch (self.phase) {
            .idle => null,
            .waiting_local_send => self.local_wait_deadline_ns,
            .in_flight => self.response_deadline_ns,
        };
    }

    fn findWaiter(self: *const ProbeMachine, id: WaiterId) ?usize {
        for (self.waiters, 0..) |slot, i| {
            if (slot.active and slot.id == id) return i;
        }
        return null;
    }

    fn findFreeSlot(self: *const ProbeMachine) ?usize {
        for (self.waiters, 0..) |slot, i| {
            if (!slot.active) return i;
        }
        return null;
    }

    fn finishAll(
        self: *ProbeMachine,
        out: *CompletionBatch,
        outcome: Outcome,
        rtt_ns: ?u64,
        tracker: *Tracker,
    ) void {
        for (&self.waiters) |*slot| {
            if (slot.active) {
                out.push(.{
                    .waiter_id = slot.id,
                    .outcome = outcome,
                    .rtt_ns = rtt_ns,
                    .path_gen = self.path_gen,
                    .revocation_epoch = self.revocation_epoch,
                });
                slot.* = .{};
            }
        }
        self.active_waiters = 0;
        self.clearChallenge(tracker);
    }

    fn clearChallenge(self: *ProbeMachine, tracker: *Tracker) void {
        if (self.timer_held) {
            tracker.releaseTimer();
            self.timer_held = false;
        }
        self.phase = .idle;
        self.tx = @splat(0);
        self.local_wait_deadline_ns = 0;
        self.sent_at_ns = 0;
        self.response_deadline_ns = 0;
    }
};

// ===========================================================================
// Bounded Remote-Tuple Demux Table & Responder Rate Limiter (Zero Alloc)
// ===========================================================================

pub const ConnHandle = u64;

/// Fixed-capacity bounded demux index mapping remote UDP `IpAddress` -> up to
/// `max_conns_per_tuple` active ordinary Direct connection handles.
///
/// Guarantees:
/// - O(1) bounded lookup on bound tuples (at most `max_conns_per_tuple` HMAC verifies/pkt).
/// - Bounded per-tuple reply rate limit (`min_reply_interval_ns`, default 50 ms).
/// - Bounded cold-scan budget (`cold_scan_interval_ns`, `max_cold_scan_conns`) for
///   first-packet / NAT-rebind learning on server listeners where OpenSSL 3.5 lacks
///   `SSL_get_peer_addr(SSL*)`, preventing CPU amplification under spoofed UDP floods.
pub const BoundedDemuxTable = struct {
    pub const bucket_count: usize = 64; // power of 2
    pub const max_conns_per_tuple: usize = 4;
    pub const max_probe_distance: usize = 8;
    pub const min_reply_interval_ns: i96 = 50 * ms;
    pub const cold_scan_interval_ns: i96 = 50 * ms;
    pub const max_cold_scan_conns: usize = 8;

    const Bucket = struct {
        occupied: bool = false,
        addr: IpAddress = .{ .ip4 = .loopback(0) },
        conns: [max_conns_per_tuple]ConnHandle = @splat(0),
        conn_len: u8 = 0,
        next_reply_allowed_ns: i96 = 0,
    };

    buckets: [bucket_count]Bucket = @splat(.{}),
    active_tuples: usize = 0,
    next_cold_scan_ns: i96 = 0,
    // Diagnostics
    fast_hits: u64 = 0,
    cold_scans_allowed: u64 = 0,
    cold_scans_throttled: u64 = 0,
    replies_rate_limited: u64 = 0,

    fn hashAddr(addr: IpAddress) usize {
        var h: u64 = 0xcbf29ce484222325;
        switch (addr) {
            .ip4 => |v4| {
                for (v4.bytes) |b| h = (h ^ b) *% 0x100000001b3;
                h = (h ^ @as(u8, @truncate(v4.port))) *% 0x100000001b3;
                h = (h ^ @as(u8, @truncate(v4.port >> 8))) *% 0x100000001b3;
            },
            .ip6 => |v6| {
                for (v6.bytes) |b| h = (h ^ b) *% 0x100000001b3;
                h = (h ^ @as(u8, @truncate(v6.port))) *% 0x100000001b3;
                h = (h ^ @as(u8, @truncate(v6.port >> 8))) *% 0x100000001b3;
            },
        }
        return @intCast(h & (bucket_count - 1));
    }

    fn findBucketIndex(self: *const BoundedDemuxTable, addr: IpAddress) ?usize {
        const start = hashAddr(addr);
        for (0..max_probe_distance) |step| {
            const idx = (start + step) & (bucket_count - 1);
            if (self.buckets[idx].occupied and peer_address.eqlNumericAddress(self.buckets[idx].addr, addr)) {
                return idx;
            }
        }
        return null;
    }

    /// Bind `(addr -> conn)` into the O(1) bounded tuple table.
    /// Idempotent if already bound. Returns `false` if bucket or per-tuple cap is full.
    pub fn bind(self: *BoundedDemuxTable, addr: IpAddress, conn: ConnHandle) bool {
        if (self.findBucketIndex(addr)) |idx| {
            const b = &self.buckets[idx];
            for (b.conns[0..b.conn_len]) |existing| {
                if (existing == conn) return true;
            }
            if (b.conn_len >= max_conns_per_tuple) return false;
            b.conns[b.conn_len] = conn;
            b.conn_len += 1;
            return true;
        }
        const start = hashAddr(addr);
        for (0..max_probe_distance) |step| {
            const idx = (start + step) & (bucket_count - 1);
            if (!self.buckets[idx].occupied) {
                self.buckets[idx] = .{
                    .occupied = true,
                    .addr = addr,
                    .conn_len = 1,
                };
                self.buckets[idx].conns[0] = conn;
                self.active_tuples += 1;
                return true;
            }
        }
        return false;
    }

    /// Remove `conn` from every tuple entry it occupies (called on close/revoke/rebind).
    pub fn unbindConn(self: *BoundedDemuxTable, conn: ConnHandle) void {
        for (&self.buckets) |*b| {
            if (!b.occupied) continue;
            var i: usize = 0;
            while (i < b.conn_len) {
                if (b.conns[i] == conn) {
                    var j = i;
                    while (j + 1 < b.conn_len) : (j += 1) {
                        b.conns[j] = b.conns[j + 1];
                    }
                    b.conn_len -= 1;
                    b.conns[b.conn_len] = 0;
                    if (b.conn_len == 0) {
                        b.* = .{};
                        self.active_tuples -= 1;
                    }
                } else {
                    i += 1;
                }
            }
        }
    }

    /// Lookup candidate connection handles bound to `from` (bounded to `<= max_conns_per_tuple`).
    pub fn lookup(self: *BoundedDemuxTable, from: IpAddress) []const ConnHandle {
        const idx = self.findBucketIndex(from) orelse return &.{};
        self.fast_hits += 1;
        return self.buckets[idx].conns[0..self.buckets[idx].conn_len];
    }

    /// Per-tuple inbound probe reply rate limiter (`min_reply_interval_ns = 50 ms`).
    /// Returns `true` iff a reply to `from` is permitted at `now_ns`.
    pub fn allowReply(self: *BoundedDemuxTable, from: IpAddress, now_ns: i96) bool {
        const idx = self.findBucketIndex(from) orelse return false;
        const b = &self.buckets[idx];
        if (now_ns < b.next_reply_allowed_ns) {
            self.replies_rate_limited += 1;
            return false;
        }
        b.next_reply_allowed_ns = now_ns +| min_reply_interval_ns;
        return true;
    }

    /// Gate a bounded cold-scan (at most `max_cold_scan_conns` unbound connections per
    /// `cold_scan_interval_ns`) when an inbound probe arrives from an unbound UDP tuple.
    pub fn allowColdScan(self: *BoundedDemuxTable, now_ns: i96) bool {
        if (now_ns < self.next_cold_scan_ns) {
            self.cold_scans_throttled += 1;
            return false;
        }
        self.next_cold_scan_ns = now_ns +| cold_scan_interval_ns;
        self.cold_scans_allowed += 1;
        return true;
    }
};

// ===========================================================================
// Deterministic Unit Tests (ZERO OS clocks, ZERO sleeps, ZERO locks, ZERO I/O)
// ===========================================================================

test "direct_probe: 32 concurrent waiters coalesce into 1 challenge with independent cancellation" {
    var tracker = Tracker.init(.{}, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    var m = ProbeMachine.init(.supported, 1, 1);
    const tx: probe.Tx = @splat(0xA1);
    const opts = Options{ .local_wait_ms = 200, .response_budget_ms = 1000 };

    // Idle has null deadline (0 idle timer wakes!).
    try std.testing.expectEqual(@as(?i96, null), m.nextDeadlineNs());

    // Waiter #1 starts the single shared challenge; waiters #2..#32 coalesce (0 extra packets/timers).
    const first = m.submit(100 * ms, 1, opts, tx, &tracker);
    try std.testing.expect(first == .start_send);
    try std.testing.expectEqual(@as(usize, 1), tracker.snapshot().active_timers);

    var w: u64 = 2;
    while (w <= max_waiters) : (w += 1) {
        const res = m.submit(100 * ms, w, opts, @splat(0xFF), &tracker);
        try std.testing.expect(res == .coalesced);
    }
    try std.testing.expectEqual(@as(u64, 1), m.challenges_started);
    try std.testing.expectEqual(@as(u64, 31), m.waiters_coalesced);
    try std.testing.expectEqual(@as(usize, 1), tracker.snapshot().active_timers);

    // 33rd waiter hits explicit capacity bound cleanly.
    const overflow = m.submit(100 * ms, 33, opts, @splat(0xEE), &tracker);
    try std.testing.expect(overflow == .rejected and overflow.rejected == .capacity_full);

    // Local send confirmed at 110ms -> peer response deadline = 1110ms.
    try std.testing.expect(m.onLocalSendConfirmed(110 * ms, tx, 1, 1));
    try std.testing.expectEqual(@as(?i96, 1110 * ms), m.nextDeadlineNs());

    // Cancel 16 odd waiters independently: remaining 16 stay alive on the SAME challenge!
    var cw: u64 = 1;
    while (cw <= max_waiters) : (cw += 2) {
        const comp = m.cancelWaiter(cw, &tracker).?;
        try std.testing.expectEqual(cw, comp.waiter_id);
        try std.testing.expectEqual(Outcome.canceled, comp.outcome);
    }
    try std.testing.expectEqual(@as(usize, 16), m.active_waiters);
    try std.testing.expectEqual(@as(usize, 1), tracker.snapshot().active_timers);

    // Single authenticated reply at 135ms completes all remaining 16 even waiters with exact RTT=25ms!
    const batch = m.onReply(135 * ms, tx, 1, 1, &tracker);
    try std.testing.expectEqual(@as(usize, 16), batch.len);
    for (batch.slice()) |comp| {
        try std.testing.expect(comp.waiter_id % 2 == 0);
        try std.testing.expectEqual(Outcome.reachable, comp.outcome);
        try std.testing.expectEqual(@as(?u64, 25 * ms), comp.rtt_ns);
    }
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
    try std.testing.expectEqual(@as(?i96, null), m.nextDeadlineNs());

    // Duplicate reply ignored cleanly.
    const dup = m.onReply(136 * ms, tx, 1, 1, &tracker);
    try std.testing.expectEqual(@as(usize, 0), dup.len);
    try std.testing.expectEqual(@as(u64, 1), m.stale_replies_ignored);

    // Canceling all waiters releases timer immediately without waiting for timeout.
    const tx2: probe.Tx = @splat(0xA2);
    try std.testing.expect(m.submit(200 * ms, 100, opts, tx2, &tracker) == .start_send);
    try std.testing.expectEqual(@as(usize, 1), tracker.snapshot().active_timers);
    try std.testing.expectEqual(Outcome.canceled, m.cancelWaiter(100, &tracker).?.outcome);
    try std.testing.expectEqual(Phase.idle, m.phase);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
}

test "direct_probe: capability unknown/unsupported NEVER reports suspect; latches supported on valid reply" {
    var tracker = Tracker.init(.{}, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    const opts = Options{ .local_wait_ms = 100, .response_budget_ms = 500 };

    // 1. Explicitly unsupported -> immediate `.unsupported_or_unknown`, 0 packets, 0 timers.
    var u = ProbeMachine.init(.unsupported, 0, 0);
    const ures = u.submit(0, 1, opts, @splat(0x11), &tracker);
    try std.testing.expect(ures == .immediate);
    try std.testing.expectEqual(Outcome.unsupported_or_unknown, ures.immediate.outcome);
    try std.testing.expectEqual(@as(u64, 0), u.challenges_started);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);

    // 2. Capability `.unknown` + no reply by response deadline -> `.unsupported_or_unknown` (NEVER `.suspect`!).
    var m = ProbeMachine.init(.unknown, 0, 0);
    const tx1: probe.Tx = @splat(0x21);
    try std.testing.expect(m.submit(10 * ms, 1, opts, tx1, &tracker) == .start_send);
    try std.testing.expect(m.onLocalSendConfirmed(15 * ms, tx1, 0, 0));
    try std.testing.expectEqual(@as(usize, 0), m.tick(514 * ms, &tracker).len); // deadline - 1ms
    const timeout_unk = m.tick(515 * ms, &tracker); // exact deadline
    try std.testing.expectEqual(@as(usize, 1), timeout_unk.len);
    try std.testing.expectEqual(Outcome.unsupported_or_unknown, timeout_unk.items[0].outcome);
    try std.testing.expect(!m.was_suspect);
    try std.testing.expectEqual(Capability.unknown, m.capability);

    // 3. Valid authenticated reply while `.unknown` latches `.supported` and returns `.reachable`!
    const tx2: probe.Tx = @splat(0x22);
    try std.testing.expect(m.submit(600 * ms, 2, opts, tx2, &tracker) == .start_send);
    try std.testing.expect(m.onLocalSendConfirmed(605 * ms, tx2, 0, 0));
    const ok_batch = m.onReply(620 * ms, tx2, 0, 0, &tracker);
    try std.testing.expectEqual(@as(usize, 1), ok_batch.len);
    try std.testing.expectEqual(Outcome.reachable, ok_batch.items[0].outcome);
    try std.testing.expectEqual(Capability.supported, m.capability);

    // 4. Now that capability IS `.supported`, timeout yields `.suspect`, and next valid reply yields `.recovered`!
    const tx3: probe.Tx = @splat(0x23);
    try std.testing.expect(m.submit(700 * ms, 3, opts, tx3, &tracker) == .start_send);
    try std.testing.expect(m.onLocalSendConfirmed(705 * ms, tx3, 0, 0));
    const susp_batch = m.tick(1205 * ms, &tracker);
    try std.testing.expectEqual(@as(usize, 1), susp_batch.len);
    try std.testing.expectEqual(Outcome.suspect, susp_batch.items[0].outcome);
    try std.testing.expect(m.was_suspect);

    const tx4: probe.Tx = @splat(0x24);
    try std.testing.expect(m.submit(1300 * ms, 4, opts, tx4, &tracker) == .start_send);
    try std.testing.expect(m.onLocalSendConfirmed(1305 * ms, tx4, 0, 0));
    const rec_batch = m.onReply(1325 * ms, tx4, 0, 0, &tracker);
    try std.testing.expectEqual(@as(usize, 1), rec_batch.len);
    try std.testing.expectEqual(Outcome.recovered, rec_batch.items[0].outcome);
    try std.testing.expect(!m.was_suspect);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
}

test "direct_probe: local send deferral/failure never counts as remote suspect" {
    var tracker = Tracker.init(.{}, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    var m = ProbeMachine.init(.supported, 0, 0);
    const opts = Options{ .local_wait_ms = 100, .response_budget_ms = 500 };

    // Transient local backlog: send never confirmed before local_wait_ms (100ms) -> `.local_deferred`, NOT `.suspect`!
    const tx1: probe.Tx = @splat(0x31);
    try std.testing.expect(m.submit(1000 * ms, 1, opts, tx1, &tracker) == .start_send);
    try std.testing.expectEqual(@as(usize, 0), m.onLocalSendFailed(tx1, true, &tracker).len);
    try std.testing.expectEqual(@as(usize, 0), m.tick(1099 * ms, &tracker).len); // deadline - 1ms
    const def_batch = m.tick(1100 * ms, &tracker); // exact local_wait_deadline
    try std.testing.expectEqual(@as(usize, 1), def_batch.len);
    try std.testing.expectEqual(Outcome.local_deferred, def_batch.items[0].outcome);
    try std.testing.expect(!m.was_suspect);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);

    // Non-transient local transport failure -> `.local_send_failed`, NOT `.suspect`!
    const tx2: probe.Tx = @splat(0x32);
    try std.testing.expect(m.submit(1200 * ms, 2, opts, tx2, &tracker) == .start_send);
    const fail_batch = m.onLocalSendFailed(tx2, false, &tracker);
    try std.testing.expectEqual(@as(usize, 1), fail_batch.len);
    try std.testing.expectEqual(Outcome.local_send_failed, fail_batch.items[0].outcome);
    try std.testing.expect(!m.was_suspect);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
}

test "direct_probe: equal-timestamp dual orderings (deadline-1, exact deadline, cancel/reply, timeout/reply, send/local_wait, netchange/reply, revoke/reply)" {
    var tracker = Tracker.init(.{}, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    const opts = Options{ .local_wait_ms = 100, .response_budget_ms = 500 };

    // 1. Deadline - 1 tick (reply wins) vs Exact deadline (timeout wins in BOTH event orders).
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x41);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1)); // response_deadline = 10 + 500ms
        const deadline = 10 + 500 * ms;
        const ok = m.onReply(deadline - 1, tx, 1, 1, &tracker);
        try std.testing.expectEqual(@as(usize, 1), ok.len);
        try std.testing.expectEqual(Outcome.reachable, ok.items[0].outcome);
    }
    {
        // Order A at exact deadline T: reply first -> rejected (now_ns >= deadline), then tick -> `.suspect`.
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x42);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        const deadline = 10 + 500 * ms;
        try std.testing.expectEqual(@as(usize, 0), m.onReply(deadline, tx, 1, 1, &tracker).len);
        const tb = m.tick(deadline, &tracker);
        try std.testing.expectEqual(@as(usize, 1), tb.len);
        try std.testing.expectEqual(Outcome.suspect, tb.items[0].outcome);
    }
    {
        // Order B at exact deadline T: tick first -> `.suspect`, then late reply -> ignored.
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x43);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        const deadline = 10 + 500 * ms;
        const tb = m.tick(deadline, &tracker);
        try std.testing.expectEqual(@as(usize, 1), tb.len);
        try std.testing.expectEqual(Outcome.suspect, tb.items[0].outcome);
        try std.testing.expectEqual(@as(usize, 0), m.onReply(deadline, tx, 1, 1, &tracker).len);
    }

    // 2. Equal-timestamp cancel vs reply at T < deadline (BOTH orders produce exact-once completion!).
    {
        // Order A: cancel first -> `.canceled`, reply arrives same instant -> ignored (0 completions).
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x44);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        try std.testing.expectEqual(Outcome.canceled, m.cancelWaiter(1, &tracker).?.outcome);
        try std.testing.expectEqual(@as(usize, 0), m.onReply(20 * ms, tx, 1, 1, &tracker).len);
    }
    {
        // Order B: reply first -> `.reachable`, cancel same instant -> `null` (already completed!).
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x45);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        const rb = m.onReply(20 * ms, tx, 1, 1, &tracker);
        try std.testing.expectEqual(@as(usize, 1), rb.len);
        try std.testing.expectEqual(Outcome.reachable, rb.items[0].outcome);
        try std.testing.expect(m.cancelWaiter(1, &tracker) == null);
    }

    // 3. Equal-timestamp local_send_confirmed vs local_wait_deadline at exact T = 100ms (BOTH orders -> `.local_deferred`).
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x46);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker) == .start_send);
        // Order A: confirm at exact local_wait_deadline -> false, tick -> `.local_deferred`.
        try std.testing.expect(!m.onLocalSendConfirmed(100 * ms, tx, 1, 1));
        const tb = m.tick(100 * ms, &tracker);
        try std.testing.expectEqual(Outcome.local_deferred, tb.items[0].outcome);
    }
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x47);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker) == .start_send);
        // Order B: tick at exact local_wait_deadline -> `.local_deferred`, confirm -> false.
        const tb = m.tick(100 * ms, &tracker);
        try std.testing.expectEqual(Outcome.local_deferred, tb.items[0].outcome);
        try std.testing.expect(!m.onLocalSendConfirmed(100 * ms, tx, 1, 1));
    }

    // 4. Equal-timestamp networkChanged vs reply at T (BOTH orders clean; recheck_pending set, stale epoch rejected!).
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x48);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        // Order A: networkChanged first -> `.invalidated`, path_gen=2, recheck_pending=true; reply for gen=1 ignored!
        const nb = m.onNetworkChanged(&tracker);
        try std.testing.expectEqual(Outcome.invalidated, nb.items[0].outcome);
        try std.testing.expectEqual(@as(u64, 2), m.path_gen);
        try std.testing.expect(m.recheck_pending);
        try std.testing.expectEqual(@as(usize, 0), m.onReply(20 * ms, tx, 1, 1, &tracker).len);
        // Next foreground recheck coalesces cleanly on path_gen=2 and clears recheck_pending!
        const next_tx: probe.Tx = @splat(0x49);
        const sub = m.submit(20 * ms, 2, opts, next_tx, &tracker);
        try std.testing.expect(sub == .start_send and sub.start_send.path_gen == 2);
        try std.testing.expect(!m.recheck_pending);
        _ = m.cancelWaiter(2, &tracker);
    }
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x4A);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        // Order B: reply first -> `.reachable`, then networkChanged -> 0 duplicate completions, path_gen=2, recheck_pending=true.
        const rb = m.onReply(20 * ms, tx, 1, 1, &tracker);
        try std.testing.expectEqual(Outcome.reachable, rb.items[0].outcome);
        const nb = m.onNetworkChanged(&tracker);
        try std.testing.expectEqual(@as(usize, 0), nb.len);
        try std.testing.expectEqual(@as(u64, 2), m.path_gen);
        try std.testing.expect(m.recheck_pending);
    }

    // 5. Revocation permanently fences the physical connection (even if peer is re-enrolled later!).
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x4B);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        const rev = m.onClosedOrRevoked(true, &tracker);
        try std.testing.expectEqual(@as(usize, 1), rev.len);
        try std.testing.expectEqual(Outcome.invalidated, rev.items[0].outcome);
        try std.testing.expectEqual(@as(u64, 2), m.revocation_epoch);
        // Late reply ignored; any subsequent submit returns immediate `.invalidated` with 0 packets/timers.
        try std.testing.expectEqual(@as(usize, 0), m.onReply(20 * ms, tx, 1, 1, &tracker).len);
        const post_rev = m.submit(30 * ms, 2, opts, @splat(0x4C), &tracker);
        try std.testing.expect(post_rev == .immediate and post_rev.immediate.outcome == .invalidated);
    }

    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
}

test "direct_probe: bounded demux O(1) lookup, per-tuple cap, rate-limit, cold-scan throttle, and cleanup" {
    var tbl = BoundedDemuxTable{};
    const a1 = IpAddress{ .ip4 = .loopback(4001) };
    const a2 = IpAddress{ .ip4 = .loopback(4002) };

    // Bind up to max_conns_per_tuple (4) connections on the same tuple; 5th rejected cleanly.
    try std.testing.expect(tbl.bind(a1, 101));
    try std.testing.expect(tbl.bind(a1, 101)); // idempotent
    try std.testing.expect(tbl.bind(a1, 102));
    try std.testing.expect(tbl.bind(a1, 103));
    try std.testing.expect(tbl.bind(a1, 104));
    try std.testing.expect(!tbl.bind(a1, 105));
    try std.testing.expectEqual(@as(usize, 4), tbl.lookup(a1).len);

    // Reply rate limit per tuple (50ms) independent per address.
    try std.testing.expect(tbl.bind(a2, 201));
    try std.testing.expect(tbl.allowReply(a1, 100 * ms));
    try std.testing.expect(!tbl.allowReply(a1, 149 * ms));
    try std.testing.expect(tbl.allowReply(a2, 100 * ms)); // independent tuple!
    try std.testing.expect(tbl.allowReply(a1, 150 * ms));
    try std.testing.expectEqual(@as(u64, 1), tbl.replies_rate_limited);

    // Cold scan throttle (50ms window) caps CPU amplification on spoofed unbound tuples.
    try std.testing.expect(tbl.allowColdScan(100 * ms));
    try std.testing.expect(!tbl.allowColdScan(120 * ms));
    try std.testing.expect(tbl.allowColdScan(150 * ms));
    try std.testing.expectEqual(@as(u64, 1), tbl.cold_scans_throttled);

    // Unbind frees tuple slots cleanly back to 0 active tuples.
    tbl.unbindConn(101);
    tbl.unbindConn(102);
    tbl.unbindConn(103);
    tbl.unbindConn(104);
    tbl.unbindConn(201);
    try std.testing.expectEqual(@as(usize, 0), tbl.active_tuples);
    try std.testing.expectEqual(@as(usize, 0), tbl.lookup(a1).len);
}
