//! Pure Sans-I/O coalesced one-shot Direct connection health probe decision machine
//! and non-lossy bounded remote-tuple demultiplexing index (0.6.2 internal Reactor slice).
//!
//! Strictly ZERO I/O, ZERO OS clocks, ZERO sleeps, ZERO locks, and ZERO heap allocations.
//!
//! Key invariants enforced by construction:
//! 1. **Explicit bidirectional capability**: requires `capability == .supported` (established
//!    via explicit bidirectional TLS 1.3 capability negotiation) before sending probes or
//!    ever reporting `.suspect`. Unconfirmed/unsupported connections return
//!    `.unsupported_or_unknown` immediately with 0 wire packets and 0 timers (no downgrade).
//! 2. **Same-connection, same-round consistent budget**: an active round commits `active_opts`
//!    (`local_wait_ms`, `response_budget_ms`). Expired rounds MUST be settled BEFORE admitting
//!    or coalescing a new caller. A joiner matching `active_opts` coalesces (0 extra packets,
//!    0 extra timers); a joiner with different budgets is explicitly rejected with
//!    `.conflicting_options` without disturbing existing waiters.
//! 3. **Independent cancellation & exact-once completion**: canceling waiter A completes ONLY
//!    waiter A with `.canceled` while keeping the shared challenge alive for remaining waiters.
//!    The underlying challenge & timer release only when the final waiter leaves.
//! 4. **Separate local-send wait vs remote response budget**: peer response timeout `R`
//!    starts ONLY on confirmed local UDP submission (`onLocalSendConfirmed`). Slow local
//!    send / backpressure reports `.local_deferred` or `.local_send_failed`, NEVER `.suspect`.
//! 5. **Strict binding**: every challenge is bound to `(physical_conn_exporter_key, tx,
//!    path_gen, revocation_epoch)`. `networkChanged()` increments `path_gen`, invalidates
//!    outstanding evidence, and marks `recheck_pending`; close/revoke permanently fences the
//!    connection so late replies never revive a revoked generation.
//! 6. **Zero idle overhead**: `nextDeadlineNs()` returns `null` when idle (0 idle wakes).
//! 7. **Non-lossy bounded demux**: `BoundedDemuxIndex` pre-allocates one slot per admitted
//!    connection (`capacity >= limits.max_connections`) with intrusive hash-bucket chains,
//!    guaranteeing it NEVER silently drops a promised responder capability (even under hash
//!    collisions or N connections sharing one UDP tuple), while keeping lookup O(1) per tuple
//!    and bounding spoofed/unauthenticated HMAC work.

const std = @import("std");
const probe = @import("probe.zig");
const Tracker = @import("../runtime/budget.zig").BudgetTracker;
const peer_address = @import("../peer_address.zig");
const IpAddress = std.Io.net.IpAddress;
const ms = std.time.ns_per_ms;

pub const max_waiters: usize = 32;

pub const Capability = enum(u8) {
    /// Responder support was NOT confirmed via bidirectional TLS negotiation.
    /// NEVER sends probes and NEVER yields `.suspect`.
    unknown,
    /// Both ends explicitly confirmed ordinary Direct probe capability during TLS handshake
    /// AND the connection is an eligible ordinary Direct-only connection.
    supported,
    /// Explicitly unsupported (local feature disabled, peer lacks capability, Relay/auto-path
    /// connection, or disallowed by `PathPolicy`).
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

    pub fn eql(a: Options, b: Options) bool {
        return a.local_wait_ms == b.local_wait_ms and a.response_budget_ms == b.response_budget_ms;
    }
};

pub const Outcome = enum(u8) {
    /// Fresh authenticated `probe.success` verified for exact connection, tx, path_gen, rev_epoch.
    reachable,
    /// Fresh authenticated `probe.success` verified after the connection was previously suspect.
    recovered,
    /// Local transport send confirmed AND capability `.supported`, yet no valid reply before `R`.
    /// Suspicion alone NEVER closes, migrates, or revokes.
    suspect,
    /// Capability `.unknown` or `.unsupported` (0 packets sent, NEVER indicates transport loss).
    unsupported_or_unknown,
    /// Local UDP send could not complete before `local_wait_ms` expired (slow send / backlog).
    /// NEVER counts as a remote miss.
    local_deferred,
    /// Local transport explicitly rejected submission (policy/interface pin/socket failure).
    local_send_failed,
    /// Invalidated by a path generation change (`Endpoint.networkChanged()`).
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

    pub fn push(self: *CompletionBatch, comp: Completion) void {
        std.debug.assert(self.len < max_waiters);
        self.items[self.len] = comp;
        self.len += 1;
    }
};

pub const RejectReason = enum(u8) {
    invalid_options,
    conflicting_options,
    capacity_full,
    duplicate_waiter,
    timer_budget_exhausted,
};

pub const SubmitAction = union(enum) {
    /// Waiter accepted and coalesced into the active round (matching `active_opts`, 0 new packets).
    coalesced,
    /// Waiter accepted and started a new round; runtime should transmit `tx` over UDP and call
    /// `onLocalSendConfirmed` or `onLocalSendFailed`.
    start_send: struct {
        tx: probe.Tx,
        path_gen: u64,
        revocation_epoch: u64,
    },
    /// Completed synchronously without sending any packet (e.g., unsupported/unknown/fenced).
    immediate: Completion,
    /// Rejected explicitly without modifying any active round or existing waiters.
    rejected: RejectReason,
};

pub const Phase = enum(u8) {
    idle,
    /// Round created; awaiting local UDP socket submission confirmation (`local_wait_deadline_ns`).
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
    /// Set by `onNetworkChanged` so the next foreground submission coalesces cleanly into
    /// one immediate recheck on the new `path_gen`.
    recheck_pending: bool = false,

    path_gen: u64 = 0,
    revocation_epoch: u64 = 0,

    // Active round metadata (valid iff `phase != .idle`).
    active_opts: Options = .{},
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

    // Pure diagnostics counters
    challenges_started: u64 = 0,
    waiters_coalesced: u64 = 0,
    conflicts_rejected: u64 = 0,
    stale_replies_ignored: u64 = 0,

    pub fn init(capability: Capability, path_gen: u64, revocation_epoch: u64) ProbeMachine {
        return .{
            .capability = capability,
            .path_gen = path_gen,
            .revocation_epoch = revocation_epoch,
        };
    }

    /// Submit a one-shot probe waiter on this physical connection.
    ///
    /// Ordering invariants:
    /// 1. Any already-expired active round at `now_ns` is settled FIRST into `settled_out`
    ///    BEFORE evaluating coalescing or option conflicts for the new caller!
    /// 2. If `capability != .supported`, immediately returns `.unsupported_or_unknown`
    ///    with 0 wire packets and 0 timers (no downgrade to unconfirmed probing).
    /// 3. If a non-expired round is active:
    ///    - matching `opts.eql(active_opts)` -> coalesces cleanly;
    ///    - differing `opts` -> explicitly rejects with `.conflicting_options` without
    ///      silently ignoring the joiner's timeout settings or disturbing existing waiters.
    pub fn submit(
        self: *ProbeMachine,
        now_ns: i96,
        waiter_id: WaiterId,
        opts: Options,
        fresh_tx: probe.Tx,
        tracker: *Tracker,
        settled_out: *CompletionBatch,
    ) SubmitAction {
        opts.validate() catch return .{ .rejected = .invalid_options };

        // Always settle an expired active round FIRST before admitting/coalescing a new round!
        self.settleExpiredInto(now_ns, tracker, settled_out);

        if (self.fenced) {
            return .{ .immediate = .{
                .waiter_id = waiter_id,
                .outcome = .invalidated,
                .path_gen = self.path_gen,
                .revocation_epoch = self.revocation_epoch,
            } };
        }
        if (self.capability != .supported) {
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

        if (self.phase != .idle) {
            if (!opts.eql(self.active_opts)) {
                self.conflicts_rejected += 1;
                return .{ .rejected = .conflicting_options };
            }
            const free_idx = self.findFreeSlot() orelse return .{ .rejected = .capacity_full };
            self.waiters[free_idx] = .{ .active = true, .id = waiter_id };
            self.active_waiters += 1;
            self.waiters_coalesced += 1;
            return .coalesced;
        }

        const free_idx = self.findFreeSlot() orelse return .{ .rejected = .capacity_full };
        tracker.reserveTimer() catch return .{ .rejected = .timer_budget_exhausted };
        self.timer_held = true;
        self.phase = .waiting_local_send;
        self.recheck_pending = false;
        self.active_opts = opts;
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

    /// Cancel one specific waiter without affecting sibling waiters in the active round.
    /// Returns `true` iff the waiter was active and removed; releases the shared challenge
    /// & timer ONLY when the final active waiter leaves. Callers settle the canceled waiter
    /// with `error.Canceled` per the M2 async op contract.
    pub fn cancelWaiter(self: *ProbeMachine, waiter_id: WaiterId, tracker: *Tracker) bool {
        const idx = self.findWaiter(waiter_id) orelse return false;
        self.waiters[idx] = .{};
        self.active_waiters -= 1;
        if (self.active_waiters == 0) {
            self.clearChallenge(tracker);
        }
        return true;
    }

    /// Record confirmed local UDP socket submission of `tx` at `sent_ns`.
    /// Peer response deadline `response_deadline_ns` starts ONLY here!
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
        if (sent_ns >= self.local_wait_deadline_ns) return false;

        self.phase = .in_flight;
        self.sent_at_ns = sent_ns;
        self.response_deadline_ns = sent_ns +| self.response_budget_ns;
        return true;
    }

    /// Record a real non-blocking UDP transmission that was admitted strictly before
    /// `local_wait_deadline_ns` and confirmed dispatched by the OS at `confirmed_ns`.
    /// Peer response timing (`sent_at_ns`, `response_deadline_ns`) starts at `confirmed_ns`,
    /// and an already-transmitted datagram is NEVER misreported as `.local_deferred` even if
    /// syscall latency caused `confirmed_ns` to cross `local_wait_deadline_ns`.
    pub fn onLocalSendDispatched(
        self: *ProbeMachine,
        confirmed_ns: i96,
        tx: probe.Tx,
        path_gen: u64,
        rev_epoch: u64,
    ) bool {
        if (self.fenced or self.phase != .waiting_local_send) return false;
        if (path_gen != self.challenge_path_gen or rev_epoch != self.challenge_rev_epoch) return false;
        if (!std.crypto.timing_safe.eql(probe.Tx, self.tx, tx)) return false;

        self.phase = .in_flight;
        self.sent_at_ns = confirmed_ns;
        self.response_deadline_ns = confirmed_ns +| self.response_budget_ns;
        return true;
    }

    /// Record local transport submission failure (`send` rejected or EAGAIN).
    /// - `is_transient == true`: stays in `.waiting_local_send` until `local_wait_deadline_ns`
    ///   (caller may retry; expiry emits `.local_deferred`).
    /// - `is_transient == false`: immediately emits `.local_send_failed`.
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

    /// Process a cryptographically verified `probe.success` reply bound to this exact connection.
    /// Verifies `tx`, `path_gen`, `revocation_epoch`, non-fenced state, and strict deadline
    /// (`sent_at_ns <= now_ns < response_deadline_ns`).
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

        const rtt: u64 = @intCast(now_ns - self.sent_at_ns);
        self.last_rtt_ns = rtt;
        const outcome: Outcome = if (self.was_suspect) .recovered else .reachable;
        self.was_suspect = false;
        self.finishAll(&out, outcome, rtt, tracker);
        return out;
    }

    /// Evaluate deadlines at `now_ns`.
    pub fn tick(self: *ProbeMachine, now_ns: i96, tracker: *Tracker) CompletionBatch {
        var out = CompletionBatch{};
        self.settleExpiredInto(now_ns, tracker, &out);
        return out;
    }

    fn settleExpiredInto(self: *ProbeMachine, now_ns: i96, tracker: *Tracker, out: *CompletionBatch) void {
        switch (self.phase) {
            .idle => {},
            .waiting_local_send => {
                if (now_ns >= self.local_wait_deadline_ns) {
                    self.finishAll(out, .local_deferred, null, tracker);
                }
            },
            .in_flight => {
                if (now_ns >= self.response_deadline_ns) {
                    if (self.capability == .supported) {
                        self.was_suspect = true;
                        self.finishAll(out, .suspect, null, tracker);
                    } else {
                        self.finishAll(out, .unsupported_or_unknown, null, tracker);
                    }
                }
            },
        }
    }

    /// Handle OS network change: increments `path_gen`, invalidates any outstanding round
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

    /// Exact nearest deadline for the Reactor / simulator sleep loop (`null` when idle -> 0 wakes!).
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
        self.active_opts = .{};
        self.tx = @splat(0);
        self.local_wait_deadline_ns = 0;
        self.sent_at_ns = 0;
        self.response_deadline_ns = 0;
    }
};

// ===========================================================================
// Per-Connection Bounded Reply Rate Limiter (2-token burst, 50 ms refill)
// ===========================================================================

/// Per-connection reply limiter so multiple connections sharing the exact same client
/// UDP socket / NAT tuple NEVER starve each other's responder replies, AND an immediate
/// foreground recheck after `networkChanged` is not dropped behind an invalidated probe.
pub const ConnReplyLimiter = struct {
    pub const burst_cap: u8 = 8;
    pub const refill_interval_ns: i96 = 20 * ms;

    tokens: u8 = burst_cap,
    last_refill_ns: i96 = 0,
    initialized: bool = false,
    limited_count: u64 = 0,

    pub fn allow(self: *ConnReplyLimiter, now_ns: i96) bool {
        if (!self.initialized) {
            self.initialized = true;
            self.last_refill_ns = now_ns;
            self.tokens = burst_cap - 1;
            return true;
        }
        if (now_ns > self.last_refill_ns) {
            const elapsed = now_ns - self.last_refill_ns;
            const gained = @divTrunc(elapsed, refill_interval_ns);
            if (gained > 0) {
                const new_tokens: i96 = @min(@as(i96, burst_cap), @as(i96, self.tokens) + gained);
                self.tokens = @intCast(new_tokens);
                self.last_refill_ns += gained * refill_interval_ns;
                if (self.tokens == burst_cap) {
                    self.last_refill_ns = now_ns;
                }
            }
        }
        if (self.tokens == 0) {
            self.limited_count += 1;
            return false;
        }
        self.tokens -= 1;
        return true;
    }
};

// ===========================================================================
// Non-Lossy Bounded Remote-Tuple Demux Index (Zero Runtime Alloc, Zero Silent Drop)
// ===========================================================================

pub const ConnHandle = u64;

/// Slot stored in a caller-owned slice sized `>= limits.max_connections`.
pub const DemuxSlot = struct {
    in_use: bool = false,
    handle: ConnHandle = 0,
    bound: bool = false,
    addr: IpAddress = .{ .ip4 = .loopback(0) },
    bucket_idx: u16 = 0,
    next_in_bucket: ?u32 = null,
    next_unbound: ?u32 = null,
};

/// Non-lossy O(1) tuple demux index using intrusive chaining over a caller-owned slot pool
/// sized `>= limits.max_connections`.
///
/// Guarantees:
/// - **NEVER silently drops a promised responder capability**: because slot capacity matches
///   `limits.max_connections` and buckets use intrusive chains, neither hash collisions nor
///   `M` connections sharing the same `(ip, port)` tuple can ever evict or reject a registered
///   connection!
/// - **Zero runtime allocations**: `register`, `bindTuple`, and `unregister` are pure O(1)
///   index manipulations over pre-allocated slots.
/// - **Zero spoof amplification when steady**: when all probe-capable connections are bound
///   (`unbound_count == 0`), spoofed probes from unknown tuples hit an empty bucket and skip
///   unbound scanning completely; unauthenticated failures and NAT-rebind scans are strictly
///   token-bucket bounded.
pub const BoundedDemuxIndex = struct {
    pub const bucket_count: usize = 64; // power of 2
    pub const invalid_auth_burst: u8 = 8;
    pub const invalid_auth_refill_ns: i96 = 50 * ms;
    pub const rebind_scan_interval_ns: i96 = 50 * ms;

    slots: []DemuxSlot = &.{},
    buckets: [bucket_count]?u32 = @splat(null),
    unbound_head: ?u32 = null,
    registered_count: usize = 0,
    bound_count: usize = 0,
    unbound_count: usize = 0,

    // Bounded unauthenticated failure / NAT-rebind scan gates
    auth_fail_tokens: u8 = invalid_auth_burst,
    auth_fail_refill_ns: i96 = 0,
    auth_fail_init: bool = false,
    next_rebind_scan_ns: i96 = 0,

    // Pure diagnostics
    fast_lookups: u64 = 0,
    unbound_scans: u64 = 0,
    rebind_scans: u64 = 0,
    spoof_throttled: u64 = 0,

    pub fn init(slots: []DemuxSlot) BoundedDemuxIndex {
        for (slots) |*s| s.* = .{};
        return .{ .slots = slots };
    }

    pub fn hashAddr(addr: IpAddress) u16 {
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

    /// Register a probe-capable connection with optional initial `remote_addr`.
    /// Returns the guaranteed slot index (only `null` if caller misconfigured `slots.len < max_connections`).
    pub fn register(self: *BoundedDemuxIndex, handle: ConnHandle, initial_addr: ?IpAddress) ?u32 {
        var free_idx: ?u32 = null;
        for (self.slots, 0..) |slot, i| {
            if (!slot.in_use) {
                free_idx = @intCast(i);
                break;
            }
        }
        const idx = free_idx orelse return null;
        self.slots[idx] = .{
            .in_use = true,
            .handle = handle,
        };
        self.registered_count += 1;
        if (initial_addr) |addr| {
            self.linkToBucket(idx, addr);
        } else {
            self.slots[idx].next_unbound = self.unbound_head;
            self.unbound_head = idx;
            self.unbound_count += 1;
        }
        return idx;
    }

    /// Bind (or rebind on authenticated NAT port change) slot `idx` to `addr` in O(1).
    /// Guaranteed infallible — NEVER drops a registered connection!
    pub fn bindTuple(self: *BoundedDemuxIndex, idx: u32, addr: IpAddress) void {
        std.debug.assert(idx < self.slots.len and self.slots[idx].in_use);
        if (self.slots[idx].bound) {
            if (peer_address.eqlNumericAddress(self.slots[idx].addr, addr)) return;
            self.unlinkFromBucket(idx);
        } else {
            self.unlinkFromUnbound(idx);
        }
        self.linkToBucket(idx, addr);
    }

    /// Unregister slot `idx` on connection close or peer revocation.
    pub fn unregister(self: *BoundedDemuxIndex, idx: u32) void {
        if (idx >= self.slots.len or !self.slots[idx].in_use) return;
        if (self.slots[idx].bound) {
            self.unlinkFromBucket(idx);
        } else {
            self.unlinkFromUnbound(idx);
        }
        self.slots[idx] = .{};
        self.registered_count -= 1;
    }

    /// Iterator over every registered slot bound to `from` (O(1) hash bucket lookup,
    /// visiting ONLY exact `addr == from` matches — zero unrelated peers checked!).
    pub const TupleIter = struct {
        index: *const BoundedDemuxIndex,
        from: IpAddress,
        cur: ?u32,

        pub fn next(self: *TupleIter) ?struct { slot_idx: u32, handle: ConnHandle } {
            while (self.cur) |idx| {
                const slot = &self.index.slots[idx];
                self.cur = slot.next_in_bucket;
                if (slot.in_use and slot.bound and peer_address.eqlNumericAddress(slot.addr, self.from)) {
                    return .{ .slot_idx = idx, .handle = slot.handle };
                }
            }
            return null;
        }
    };

    pub fn iterateTuple(self: *BoundedDemuxIndex, from: IpAddress) TupleIter {
        self.fast_lookups += 1;
        const b = hashAddr(from);
        return .{ .index = self, .from = from, .cur = self.buckets[b] };
    }

    pub const UnboundIter = struct {
        index: *const BoundedDemuxIndex,
        cur: ?u32,

        pub fn next(self: *UnboundIter) ?struct { slot_idx: u32, handle: ConnHandle } {
            const idx = self.cur orelse return null;
            const slot = &self.index.slots[idx];
            self.cur = slot.next_unbound;
            return .{ .slot_idx = idx, .handle = slot.handle };
        }
    };

    pub fn hasUnbound(self: *const BoundedDemuxIndex) bool {
        return self.unbound_count > 0;
    }

    /// Gate scanning `unbound_head` (newly accepted server connections awaiting their first
    /// authenticated probe). Uses the failed-auth token bucket so spoofed floods are throttled
    /// while valid authentications do NOT burn budget (caller calls `noteAuthFailure` only on miss).
    pub fn canScanUnbound(self: *BoundedDemuxIndex, now_ns: i96) bool {
        if (self.unbound_count == 0) return false;
        self.refillAuthFail(now_ns);
        if (self.auth_fail_tokens == 0) {
            self.spoof_throttled += 1;
            return false;
        }
        self.unbound_scans += 1;
        return true;
    }

    pub fn iterateUnbound(self: *const BoundedDemuxIndex) UnboundIter {
        return .{ .index = self, .cur = self.unbound_head };
    }

    /// Gate a bounded NAT-rebind scan when an unknown source port sends a probe while all
    /// connections are already bound.
    pub fn allowRebindScan(self: *BoundedDemuxIndex, now_ns: i96) bool {
        if (self.bound_count == 0) return false;
        self.refillAuthFail(now_ns);
        if (self.auth_fail_tokens == 0 or now_ns < self.next_rebind_scan_ns) {
            self.spoof_throttled += 1;
            return false;
        }
        self.next_rebind_scan_ns = now_ns +| rebind_scan_interval_ns;
        self.rebind_scans += 1;
        return true;
    }

    /// Consume 1 unauthenticated-failure token when an unknown-tuple probe fails HMAC verification.
    pub fn noteAuthFailure(self: *BoundedDemuxIndex, now_ns: i96) void {
        self.refillAuthFail(now_ns);
        if (self.auth_fail_tokens > 0) self.auth_fail_tokens -= 1;
    }

    fn refillAuthFail(self: *BoundedDemuxIndex, now_ns: i96) void {
        if (!self.auth_fail_init) {
            self.auth_fail_init = true;
            self.auth_fail_refill_ns = now_ns;
            self.auth_fail_tokens = invalid_auth_burst;
            return;
        }
        if (now_ns > self.auth_fail_refill_ns) {
            const elapsed = now_ns - self.auth_fail_refill_ns;
            const gained = @divTrunc(elapsed, invalid_auth_refill_ns);
            if (gained > 0) {
                const nt: i96 = @min(@as(i96, invalid_auth_burst), @as(i96, self.auth_fail_tokens) + gained);
                self.auth_fail_tokens = @intCast(nt);
                self.auth_fail_refill_ns += gained * invalid_auth_refill_ns;
                if (self.auth_fail_tokens == invalid_auth_burst) self.auth_fail_refill_ns = now_ns;
            }
        }
    }

    fn linkToBucket(self: *BoundedDemuxIndex, idx: u32, addr: IpAddress) void {
        const b = hashAddr(addr);
        self.slots[idx].bound = true;
        self.slots[idx].addr = addr;
        self.slots[idx].bucket_idx = b;
        self.slots[idx].next_in_bucket = self.buckets[b];
        self.buckets[b] = idx;
        self.bound_count += 1;
    }

    fn unlinkFromBucket(self: *BoundedDemuxIndex, idx: u32) void {
        const b = self.slots[idx].bucket_idx;
        var prev: ?u32 = null;
        var cur = self.buckets[b];
        while (cur) |c_idx| {
            if (c_idx == idx) {
                if (prev) |p| {
                    self.slots[p].next_in_bucket = self.slots[idx].next_in_bucket;
                } else {
                    self.buckets[b] = self.slots[idx].next_in_bucket;
                }
                self.slots[idx].next_in_bucket = null;
                self.slots[idx].bound = false;
                self.bound_count -= 1;
                return;
            }
            prev = c_idx;
            cur = self.slots[c_idx].next_in_bucket;
        }
    }

    fn unlinkFromUnbound(self: *BoundedDemuxIndex, idx: u32) void {
        var prev: ?u32 = null;
        var cur = self.unbound_head;
        while (cur) |c_idx| {
            if (c_idx == idx) {
                if (prev) |p| {
                    self.slots[p].next_unbound = self.slots[idx].next_unbound;
                } else {
                    self.unbound_head = self.slots[idx].next_unbound;
                }
                self.slots[idx].next_unbound = null;
                self.unbound_count -= 1;
                return;
            }
            prev = c_idx;
            cur = self.slots[c_idx].next_unbound;
        }
    }
};

// ===========================================================================
// Deterministic Unit Tests (ZERO OS clocks, ZERO sleeps, ZERO locks, ZERO I/O)
// ===========================================================================

test "direct_probe: matching budgets coalesce (32 views -> 1 challenge), conflicting budgets reject explicitly, expired round settles first" {
    var tracker = Tracker.init(.{}, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    var m = ProbeMachine.init(.supported, 1, 1);
    const tx1: probe.Tx = @splat(0xA1);
    const opts_a = Options{ .local_wait_ms = 200, .response_budget_ms = 1000 };
    const opts_b_resp = Options{ .local_wait_ms = 200, .response_budget_ms = 500 };
    const opts_b_local = Options{ .local_wait_ms = 100, .response_budget_ms = 1000 };

    try std.testing.expectEqual(@as(?i96, null), m.nextDeadlineNs());

    // Waiter #1 starts round 1 with opts_a.
    var settled = CompletionBatch{};
    const first = m.submit(100 * ms, 1, opts_a, tx1, &tracker, &settled);
    try std.testing.expect(first == .start_send);
    try std.testing.expectEqual(@as(usize, 0), settled.len);
    try std.testing.expectEqual(@as(usize, 1), tracker.snapshot().active_timers);

    // Conflicting response_budget_ms or local_wait_ms MUST be explicitly rejected without touching active round!
    const c1 = m.submit(105 * ms, 9001, opts_b_resp, @splat(0xEE), &tracker, &settled);
    try std.testing.expect(c1 == .rejected and c1.rejected == .conflicting_options);
    const c2 = m.submit(105 * ms, 9002, opts_b_local, @splat(0xEE), &tracker, &settled);
    try std.testing.expect(c2 == .rejected and c2.rejected == .conflicting_options);
    try std.testing.expectEqual(@as(u64, 2), m.conflicts_rejected);
    try std.testing.expectEqual(@as(usize, 1), m.active_waiters);

    // Matching budgets (#2..#32) coalesce into the exact same challenge (0 extra packets/timers!).
    var w: u64 = 2;
    while (w <= max_waiters) : (w += 1) {
        const res = m.submit(105 * ms, w, opts_a, @splat(0xFF), &tracker, &settled);
        try std.testing.expect(res == .coalesced);
        try std.testing.expectEqual(@as(usize, 0), settled.len);
    }
    try std.testing.expectEqual(@as(u64, 1), m.challenges_started);
    try std.testing.expectEqual(@as(u64, 31), m.waiters_coalesced);
    try std.testing.expectEqual(@as(usize, 1), tracker.snapshot().active_timers);

    // 33rd matching waiter hits capacity bound cleanly.
    const overflow = m.submit(105 * ms, 33, opts_a, @splat(0xEE), &tracker, &settled);
    try std.testing.expect(overflow == .rejected and overflow.rejected == .capacity_full);

    // Confirm local send at 110ms -> response_deadline = 1110ms.
    try std.testing.expect(m.onLocalSendConfirmed(110 * ms, tx1, 1, 1));
    try std.testing.expectEqual(@as(?i96, 1110 * ms), m.nextDeadlineNs());

    // Independent cancel of 16 odd waiters leaves 16 even waiters alive on the SAME round!
    var cw: u64 = 1;
    while (cw <= max_waiters) : (cw += 2) {
        try std.testing.expect(m.cancelWaiter(cw, &tracker));
    }
    try std.testing.expectEqual(@as(usize, 16), m.active_waiters);
    try std.testing.expectEqual(@as(usize, 1), tracker.snapshot().active_timers);

    // At EXACT deadline 1110ms, a new caller submits with DIFFERENT budget `opts_b_resp`:
    // Expired round 1 MUST settle FIRST (all 16 remaining waiters -> `.suspect`), THEN round 2 starts with `opts_b_resp`!
    var settled_exp = CompletionBatch{};
    const tx2: probe.Tx = @splat(0xA2);
    const next_round = m.submit(1110 * ms, 500, opts_b_resp, tx2, &tracker, &settled_exp);
    try std.testing.expectEqual(@as(usize, 16), settled_exp.len);
    for (settled_exp.slice()) |comp| {
        try std.testing.expect(comp.waiter_id % 2 == 0);
        try std.testing.expectEqual(Outcome.suspect, comp.outcome);
    }
    try std.testing.expect(next_round == .start_send);
    try std.testing.expectEqual(@as(u64, 2), m.challenges_started);
    try std.testing.expect(m.active_opts.eql(opts_b_resp));
    try std.testing.expectEqual(@as(usize, 1), tracker.snapshot().active_timers);

    // Round 2 succeeds -> `.recovered`!
    try std.testing.expect(m.onLocalSendConfirmed(1115 * ms, tx2, 1, 1));
    const rec = m.onReply(1130 * ms, tx2, 1, 1, &tracker);
    try std.testing.expectEqual(@as(usize, 1), rec.len);
    try std.testing.expectEqual(Outcome.recovered, rec.items[0].outcome);
    try std.testing.expectEqual(@as(?u64, 15 * ms), rec.items[0].rtt_ns);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
    try std.testing.expectEqual(@as(?i96, null), m.nextDeadlineNs());
}

test "direct_probe: unconfirmed or unsupported capability NEVER sends packets and NEVER yields suspect" {
    var tracker = Tracker.init(.{}, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    const opts = Options{ .local_wait_ms = 100, .response_budget_ms = 500 };

    for ([_]Capability{ .unknown, .unsupported }) |cap| {
        var m = ProbeMachine.init(cap, 0, 0);
        var settled = CompletionBatch{};
        const res = m.submit(10 * ms, 1, opts, @splat(0x11), &tracker, &settled);
        try std.testing.expect(res == .immediate);
        try std.testing.expectEqual(Outcome.unsupported_or_unknown, res.immediate.outcome);
        try std.testing.expectEqual(@as(u64, 0), m.challenges_started);
        try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
        try std.testing.expect(!m.was_suspect);
    }
}

test "direct_probe: slow local send and local failure never trigger suspect" {
    var tracker = Tracker.init(.{}, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    var m = ProbeMachine.init(.supported, 0, 0);
    const opts = Options{ .local_wait_ms = 100, .response_budget_ms = 500 };
    var settled = CompletionBatch{};

    // 1. Slow local send confirmed at 99ms (just before local_wait_ms=100ms):
    //    response deadline MUST be 99 + 500 = 599ms (NOT 0 + 500 = 500ms)!
    const tx_slow: probe.Tx = @splat(0x30);
    try std.testing.expect(m.submit(0, 1, opts, tx_slow, &tracker, &settled) == .start_send);
    try std.testing.expectEqual(@as(usize, 0), m.onLocalSendFailed(tx_slow, true, &tracker).len);
    try std.testing.expect(m.onLocalSendConfirmed(99 * ms, tx_slow, 0, 0));
    try std.testing.expectEqual(@as(?i96, 599 * ms), m.nextDeadlineNs());
    const ok = m.onReply(550 * ms, tx_slow, 0, 0, &tracker);
    try std.testing.expectEqual(@as(usize, 1), ok.len);
    try std.testing.expectEqual(Outcome.reachable, ok.items[0].outcome);
    try std.testing.expectEqual(@as(?u64, 451 * ms), ok.items[0].rtt_ns);

    // 2. Sustained slow send exceeding local_wait_ms -> `.local_deferred`, NOT `.suspect`!
    const tx1: probe.Tx = @splat(0x31);
    try std.testing.expect(m.submit(1000 * ms, 2, opts, tx1, &tracker, &settled) == .start_send);
    try std.testing.expectEqual(@as(usize, 0), m.onLocalSendFailed(tx1, true, &tracker).len);
    try std.testing.expectEqual(@as(usize, 0), m.tick(1099 * ms, &tracker).len);
    const def_batch = m.tick(1100 * ms, &tracker);
    try std.testing.expectEqual(Outcome.local_deferred, def_batch.items[0].outcome);
    try std.testing.expect(!m.was_suspect);

    // 3. Hard local failure -> `.local_send_failed`, NOT `.suspect`!
    const tx2: probe.Tx = @splat(0x32);
    try std.testing.expect(m.submit(1200 * ms, 3, opts, tx2, &tracker, &settled) == .start_send);
    const fail_batch = m.onLocalSendFailed(tx2, false, &tracker);
    try std.testing.expectEqual(Outcome.local_send_failed, fail_batch.items[0].outcome);
    try std.testing.expect(!m.was_suspect);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
}

test "direct_probe: equal-timestamp dual orderings across deadline, cancel, local_wait, netchange, revoke" {
    var tracker = Tracker.init(.{}, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    const opts = Options{ .local_wait_ms = 100, .response_budget_ms = 500 };
    var settled = CompletionBatch{};

    // 1. Deadline - 1 tick (reply wins) vs exact deadline T (timeout wins in BOTH event orders).
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x41);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        const dl = 10 + 500 * ms;
        const ok = m.onReply(dl - 1, tx, 1, 1, &tracker);
        try std.testing.expectEqual(Outcome.reachable, ok.items[0].outcome);
    }
    {
        // Order A at exact deadline T: reply first -> ignored, then tick -> `.suspect`.
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x42);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        const dl = 10 + 500 * ms;
        try std.testing.expectEqual(@as(usize, 0), m.onReply(dl, tx, 1, 1, &tracker).len);
        try std.testing.expectEqual(Outcome.suspect, m.tick(dl, &tracker).items[0].outcome);
    }
    {
        // Order B at exact deadline T: tick first -> `.suspect`, then late reply -> ignored.
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x43);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        const dl = 10 + 500 * ms;
        try std.testing.expectEqual(Outcome.suspect, m.tick(dl, &tracker).items[0].outcome);
        try std.testing.expectEqual(@as(usize, 0), m.onReply(dl, tx, 1, 1, &tracker).len);
    }

    // 2. Equal-timestamp cancel vs reply at T < deadline (BOTH orders exact-once).
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x44);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        try std.testing.expect(m.cancelWaiter(1, &tracker));
        try std.testing.expectEqual(@as(usize, 0), m.onReply(20 * ms, tx, 1, 1, &tracker).len);
    }
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x45);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        try std.testing.expectEqual(Outcome.reachable, m.onReply(20 * ms, tx, 1, 1, &tracker).items[0].outcome);
        try std.testing.expect(!m.cancelWaiter(1, &tracker));
    }

    // 3. Equal-timestamp local_send_confirmed vs local_wait_deadline at exact T = 100ms (BOTH orders -> `.local_deferred`).
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x46);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expect(!m.onLocalSendConfirmed(100 * ms, tx, 1, 1));
        try std.testing.expectEqual(Outcome.local_deferred, m.tick(100 * ms, &tracker).items[0].outcome);
    }
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x47);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expectEqual(Outcome.local_deferred, m.tick(100 * ms, &tracker).items[0].outcome);
        try std.testing.expect(!m.onLocalSendConfirmed(100 * ms, tx, 1, 1));
    }

    // 3b. Real send admitted strictly before local_wait_deadline_ns whose OS send confirmation
    //     timestamp lands at/past local_wait_deadline_ns MUST transition to `.in_flight` starting
    //     from `confirmed_ns` and NEVER misreport an already-sent packet as `.local_deferred`!
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x4C);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expectEqual(@as(usize, 0), m.tick(100 * ms - 1, &tracker).len);
        const confirmed_ns: i96 = 100 * ms + 2 * ms;
        try std.testing.expect(m.onLocalSendDispatched(confirmed_ns, tx, 1, 1));
        try std.testing.expectEqual(Phase.in_flight, m.phase);
        try std.testing.expectEqual(confirmed_ns, m.sent_at_ns);
        try std.testing.expectEqual(@as(?i96, confirmed_ns + 500 * ms), m.nextDeadlineNs());
        try std.testing.expectEqual(@as(usize, 0), m.tick(confirmed_ns, &tracker).len);
        const ok = m.onReply(confirmed_ns + 15 * ms, tx, 1, 1, &tracker);
        try std.testing.expectEqual(@as(usize, 1), ok.len);
        try std.testing.expectEqual(Outcome.reachable, ok.items[0].outcome);
        try std.testing.expectEqual(@as(?u64, 15 * ms), ok.items[0].rtt_ns);
    }

    // 4. Equal-timestamp networkChanged vs reply at T (BOTH orders clean; stale path_gen rejected).
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x48);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        try std.testing.expectEqual(Outcome.invalidated, m.onNetworkChanged(&tracker).items[0].outcome);
        try std.testing.expectEqual(@as(u64, 2), m.path_gen);
        try std.testing.expect(m.recheck_pending);
        try std.testing.expectEqual(@as(usize, 0), m.onReply(20 * ms, tx, 1, 1, &tracker).len);
    }
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x49);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        try std.testing.expectEqual(Outcome.reachable, m.onReply(20 * ms, tx, 1, 1, &tracker).items[0].outcome);
        try std.testing.expectEqual(@as(usize, 0), m.onNetworkChanged(&tracker).len);
        try std.testing.expectEqual(@as(u64, 2), m.path_gen);
    }

    // 5. Revocation permanently fences the physical connection (even if peer re-enrolled later).
    {
        var m = ProbeMachine.init(.supported, 1, 1);
        const tx: probe.Tx = @splat(0x4A);
        try std.testing.expect(m.submit(0, 1, opts, tx, &tracker, &settled) == .start_send);
        try std.testing.expect(m.onLocalSendConfirmed(10, tx, 1, 1));
        try std.testing.expectEqual(Outcome.invalidated, m.onClosedOrRevoked(true, &tracker).items[0].outcome);
        try std.testing.expectEqual(@as(u64, 2), m.revocation_epoch);
        try std.testing.expectEqual(@as(usize, 0), m.onReply(20 * ms, tx, 1, 1, &tracker).len);
        const post_rev = m.submit(30 * ms, 2, opts, @splat(0x4B), &tracker, &settled);
        try std.testing.expect(post_rev == .immediate and post_rev.immediate.outcome == .invalidated);
    }

    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().active_timers);
}

test "direct_probe: non-lossy BoundedDemuxIndex supports 8 connections on same tuple with zero drops, per-conn rate limit, and spoof bound" {
    var slots: [16]DemuxSlot = undefined;
    var demux = BoundedDemuxIndex.init(&slots);

    // 8 connections sharing the EXACT SAME remote UDP tuple (e.g. same ClientEngine socket / NAT):
    // ALL 8 MUST be registered and returned by `iterateTuple` (NEVER silently dropped!).
    const shared_tuple = IpAddress{ .ip4 = .loopback(4001) };
    var slot_ids: [8]u32 = undefined;
    for (0..8) |i| {
        slot_ids[i] = demux.register(100 + i, shared_tuple).?;
    }
    try std.testing.expectEqual(@as(usize, 8), demux.registered_count);
    try std.testing.expectEqual(@as(usize, 8), demux.bound_count);
    try std.testing.expectEqual(@as(usize, 0), demux.unbound_count);

    var seen: u8 = 0;
    var it = demux.iterateTuple(shared_tuple);
    while (it.next()) |entry| {
        try std.testing.expect(entry.handle >= 100 and entry.handle < 108);
        seen |= @as(u8, 1) << @intCast(entry.handle - 100);
    }
    try std.testing.expectEqual(@as(u8, 0xFF), seen);

    // Unbound server connection transitions cleanly unbound -> bound -> NAT-rebound without loss!
    const srv_slot = demux.register(200, null).?;
    try std.testing.expectEqual(@as(usize, 1), demux.unbound_count);
    try std.testing.expect(demux.canScanUnbound(100 * ms));
    const addr_orig = IpAddress{ .ip4 = .loopback(5001) };
    const addr_rebound = IpAddress{ .ip4 = .loopback(5002) };
    demux.bindTuple(srv_slot, addr_orig);
    try std.testing.expectEqual(@as(usize, 0), demux.unbound_count);
    try std.testing.expectEqual(@as(usize, 9), demux.bound_count);

    // Authenticated NAT rebind moves slot cleanly from addr_orig -> addr_rebound!
    demux.bindTuple(srv_slot, addr_rebound);
    var old_it = demux.iterateTuple(addr_orig);
    try std.testing.expect(old_it.next() == null);
    var new_it = demux.iterateTuple(addr_rebound);
    try std.testing.expectEqual(@as(ConnHandle, 200), new_it.next().?.handle);

    // Spoof flood of 50 unauthenticated packets exhausts burst (8) and throttles the remaining 42!
    for (0..50) |_| {
        if (demux.allowRebindScan(200 * ms)) {
            demux.noteAuthFailure(200 * ms);
        }
    }
    try std.testing.expectEqual(@as(u64, 1), demux.rebind_scans);
    try std.testing.expectEqual(@as(u64, 49), demux.spoof_throttled);

    // Per-connection reply limiter: bounded burst + steady refill; two connections on same tuple never starve each other!
    var lim_a = ConnReplyLimiter{};
    var lim_b = ConnReplyLimiter{};
    for (0..ConnReplyLimiter.burst_cap) |_| {
        try std.testing.expect(lim_a.allow(1000 * ms));
    }
    try std.testing.expect(!lim_a.allow(1000 * ms)); // burst exhausted -> throttled
    try std.testing.expect(lim_b.allow(1000 * ms)); // sibling on SAME tuple completely unaffected!
    try std.testing.expect(lim_a.allow(1000 * ms + ConnReplyLimiter.refill_interval_ns)); // 1 token refilled!

    // Clean unregister releases every slot back to 0.
    for (slot_ids) |sid| demux.unregister(sid);
    demux.unregister(srv_slot);
    try std.testing.expectEqual(@as(usize, 0), demux.registered_count);
    try std.testing.expectEqual(@as(usize, 0), demux.bound_count);
    try std.testing.expectEqual(@as(usize, 0), demux.unbound_count);
}
