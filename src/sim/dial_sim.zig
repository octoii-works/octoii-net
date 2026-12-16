//! RFC-0009 / 0.4.0 E1 Deterministic Dialing & Candidate-Selection Replay.
//!
//! ## Production vs. Simulated Boundary
//! - **Production Logic Layer (executed directly, zero duplicate state machines)**:
//!   - `routing/dial_machine.zig` (`DialMachine`, `resolveAddressPlan`, `resolvePeerPlan`,
//!     `checkRoutePolicy`, `allowFamilyPrewarm`, `mergeError`, `effectiveCandidateDeadline`)
//!   - `peer_address.zig` (`PeerAddress`, `remainingMonotonicDeadline`, UTC expiry boundary)
//!   - `runtime/budget.zig` (`BudgetTracker`, handshake slot limits)
//!   - `identity.zig` (`Identity`, `PeerId`, `AddressCandidate`)
//! - **Simulated Harness & Independent Audit Observer Layer (explicitly outside production logic)**:
//!   - `VirtualClock`, bounded `(at_ns, seq)` `EventQueue`, `TraceRecorder` (SHA-256),
//!     `ZeroProgressGuard`, synthetic candidate handshake completion/failure/capacity-saturation
//!     events, and `DialObserver` (independent invariant audit with fault-injection negative controls).
const std = @import("std");
const engine = @import("engine.zig");
const dm_mod = @import("../routing/dial_machine.zig");
const path_policy = @import("../routing/path_policy.zig");
const peer_address = @import("../peer_address.zig");
const budget = @import("../runtime/budget.zig");
const identity = @import("../identity.zig");

const VirtualClock = engine.VirtualClock;
const TraceRecorder = engine.TraceRecorder;
const ZeroProgressGuard = engine.ZeroProgressGuard;
const DialMachine = dm_mod.DialMachine;
const DialError = dm_mod.DialError;
const RelayConstraintSnapshot = dm_mod.RelayConstraintSnapshot;
const AddressCandidate = identity.AddressCandidate;
const PeerAddress = peer_address.PeerAddress;

pub const ns_per_ms = engine.ns_per_ms;
pub const ns_per_s = engine.ns_per_s;

pub const DialTraceTag = enum(u16) {
    dial_start = 1,
    attempt_started = 2,
    attempt_dispatch_failed = 3,
    attempt_aborted = 4,
    attempt_succeeded = 5,
    attempt_failed = 6,
    late_success_discarded = 7,
    settled_winner = 8,
    settled_failed = 9,
    peer_revoked = 10,
    caller_canceled = 11,
    endpoint_closed = 12,
    deadline_tick = 13,
};

/// Explicit negative-control fault toggles (all `false` in normal simulation).
pub const DialFaultInjection = struct {
    leak_discarded_connection: bool = false,
    inject_double_settlement: bool = false,
    mutate_enrollment_on_explicit: bool = false,
    bypass_post_revoke_winner_fence: bool = false,
    inject_disallowed_direct_attempt: bool = false,
};

/// Independent Simulation-Layer Audit Observer for E1/E2 dialing & PathPolicy invariants.
pub const DialObserver = struct {
    peer_revoked: bool = false,
    settlement_count: u64 = 0,
    winner_count: u64 = 0,
    failed_count: u64 = 0,
    open_unclosed_conns: i64 = 0,
    discarded_late_successes: u64 = 0,
    aborted_attempts: u64 = 0,
    dispatch_cap_failures: u64 = 0,
    enrollment_mutations: u64 = 0,
    post_revoke_winners: u64 = 0,
    double_settlements: u64 = 0,
    disallowed_direct_attempts: u64 = 0,

    pub fn observeRevoke(self: *DialObserver) void {
        self.peer_revoked = true;
    }

    pub fn observeAttemptStarted(self: *DialObserver) void {
        _ = self;
    }

    pub fn observeAttemptTarget(self: *DialObserver, allow_direct: bool, is_relay_logical: bool) void {
        if (!allow_direct and !is_relay_logical) {
            self.disallowed_direct_attempts += 1;
        }
    }

    pub fn observeAbort(self: *DialObserver) void {
        self.aborted_attempts += 1;
    }

    pub fn observeDispatchCapFailure(self: *DialObserver) void {
        self.dispatch_cap_failures += 1;
    }

    pub fn observeLateSuccess(self: *DialObserver, closed_cleanly: bool) void {
        self.discarded_late_successes += 1;
        if (!closed_cleanly) {
            self.open_unclosed_conns += 1;
        }
    }

    pub fn observeWinnerDelivered(self: *DialObserver) void {
        self.settlement_count += 1;
        self.winner_count += 1;
        if (self.settlement_count > 1) self.double_settlements += 1;
        if (self.peer_revoked) self.post_revoke_winners += 1;
    }

    pub fn observeFailureDelivered(self: *DialObserver) void {
        self.settlement_count += 1;
        self.failed_count += 1;
        if (self.settlement_count > 1) self.double_settlements += 1;
    }

    pub fn observeEnrollmentMutation(self: *DialObserver) void {
        self.enrollment_mutations += 1;
    }

    pub fn checkInvariants(self: *const DialObserver) !void {
        if (self.double_settlements > 0 or self.settlement_count != 1) return error.DoubleSettlementDetected;
        if (self.open_unclosed_conns != 0) return error.LeakedConnectionDetected;
        if (self.enrollment_mutations > 0) return error.EnrollmentMutationDetected;
        if (self.post_revoke_winners > 0) return error.PostRevokeWinnerDetected;
        if (self.disallowed_direct_attempts > 0) return error.DisallowedDirectAttemptDetected;
    }
};

pub const DialEvent = union(enum) {
    start_dial,
    attempt_succeeds: struct {
        attempt_id: u64,
        candidate_idx: usize,
    },
    attempt_fails: struct {
        attempt_id: u64,
        err: DialError,
    },
    cancel,
    revoke,
    close_endpoint,
};

pub const CandidateBehavior = union(enum) {
    /// Never responds (silent blackhole until candidate or global deadline).
    silent,
    /// Completes handshake after `delay_ms` virtual milliseconds.
    succeed_after_ms: u32,
    /// Fails handshake with `err` after `delay_ms` virtual milliseconds.
    fail_after_ms: struct { delay_ms: u32, err: DialError },
    /// Succeeds after `delay_ms` AND also injects a late duplicate/stale success at `late_ms`.
    succeed_with_late_ms: struct { delay_ms: u32, late_ms: u32 },
};

pub const DialRunResult = struct {
    won: bool,
    winner_idx: ?usize,
    err: ?DialError,
    attempts_started: u64,
    aborted_attempts: u64,
    discarded_late_successes: u64,
    dispatch_cap_failures: u64,
    final_active_handshakes: u32,
    total_turns: u64,
    max_stagnant_turns: u32,
    digest: [32]u8,
};

pub const DialSummary = struct {
    seed: u64,
    scenarios_run: u64,
    wins: u64,
    failures: u64,
    attempts_started: u64,
    aborted_attempts: u64,
    discarded_late_successes: u64,
    dispatch_cap_failures: u64,
    revocations_enforced: u64,
    cancels_enforced: u64,
    expiries_enforced: u64,
    route_rejections: u64,
    policy_relay_only_wins: u64,
    policy_rejections: u64,
    double_settlements: u64,
    leaked_connections: i64,
    enrollment_mutations: u64,
    post_revoke_winners: u64,
    disallowed_direct_attempts: u64,
    final_active_handshakes: u32,
    total_turns: u64,
    max_stagnant_turns: u32,
    digest: [32]u8,
};

pub const DialWorld = struct {
    pub const Queue = engine.EventQueue(DialEvent, 128);
    pub const max_cands = 16;

    backing_alloc: std.mem.Allocator,
    io: std.Io,
    peer_id: identity.PeerId,
    tracker: budget.BudgetTracker,
    dm: DialMachine,
    relay_snap: RelayConstraintSnapshot,
    cands: [max_cands]AddressCandidate = undefined,
    behaviors: [max_cands]CandidateBehavior = @splat(.silent),
    cand_len: usize = 0,
    is_explicit_dial: bool = false,

    // Runtime-side handshake reservation tracking per active attempt_id.
    held_hs_ids: [DialMachine.max_parallel_cap]u64 = @splat(0),

    // Simulated environment & independent audit observer.
    clock: VirtualClock = VirtualClock.init(),
    queue: Queue = Queue.init(),
    trace: TraceRecorder,
    guard: ZeroProgressGuard = .{},
    faults: DialFaultInjection = .{},
    observer: DialObserver = .{},

    // Outcome.
    peer_revoked: bool = false,
    won_candidate_idx: ?usize = null,
    final_err: ?DialError = null,
    attempts_started: u64 = 0,

    pub fn init(
        backing_alloc: std.mem.Allocator,
        io: std.Io,
        seed: u64,
        peer_id: identity.PeerId,
        cands: []const AddressCandidate,
        behaviors: []const CandidateBehavior,
        deadline_ns: i96,
        max_parallel: usize,
        route_mode: dm_mod.RouteMode,
        relay_snap: RelayConstraintSnapshot,
        limits: budget.Limits,
        is_explicit_dial: bool,
    ) DialWorld {
        std.debug.assert(cands.len <= max_cands);
        std.debug.assert(behaviors.len == cands.len);
        var w = DialWorld{
            .backing_alloc = backing_alloc,
            .io = io,
            .peer_id = peer_id,
            .tracker = budget.BudgetTracker.init(limits, io),
            .dm = DialMachine.init(cands.len, deadline_ns, max_parallel, route_mode),
            .relay_snap = relay_snap,
            .cand_len = cands.len,
            .is_explicit_dial = is_explicit_dial,
            .trace = TraceRecorder.init(seed),
        };
        for (cands, 0..) |c, i| {
            w.cands[i] = c;
            w.behaviors[i] = behaviors[i];
        }
        return w;
    }

    pub fn deinit(self: *DialWorld) void {
        self.releaseAllHeldHandshakes();
        self.tracker.deinit(self.backing_alloc);
    }

    fn holdHandshake(self: *DialWorld, attempt_id: u64) DialError!void {
        self.tracker.reserveHandshake(self.backing_alloc, self.peer_id) catch |err| switch (err) {
            error.ResourceExhausted => return error.ResourceExhausted,
            error.OutOfMemory => return error.OutOfMemory,
        };
        for (&self.held_hs_ids) |*slot| {
            if (slot.* == 0) {
                slot.* = attempt_id;
                return;
            }
        }
        self.tracker.releaseHandshake(self.peer_id);
        return error.ResourceExhausted;
    }

    fn releaseHandshake(self: *DialWorld, attempt_id: u64) void {
        for (&self.held_hs_ids) |*slot| {
            if (slot.* == attempt_id) {
                slot.* = 0;
                self.tracker.releaseHandshake(self.peer_id);
                return;
            }
        }
    }

    fn releaseAllHeldHandshakes(self: *DialWorld) void {
        for (&self.held_hs_ids) |*slot| {
            if (slot.* != 0) {
                slot.* = 0;
                self.tracker.releaseHandshake(self.peer_id);
            }
        }
    }

    pub fn schedule(self: *DialWorld, at_ns: i96, ev: DialEvent) !u64 {
        return self.queue.push(at_ns, ev);
    }

    fn stateHash(self: *DialWorld) u64 {
        var h = std.hash.Wyhash.init(0xD1A1_0004);
        const snap = self.tracker.snapshot();
        const vals = [_]u64{
            @intFromEnum(self.dm.phase),
            self.dm.next_cand_idx,
            self.dm.active_count,
            self.dm.next_attempt_id,
            self.attempts_started,
            self.observer.settlement_count,
            self.observer.aborted_attempts,
            self.observer.discarded_late_successes,
            snap.active_handshakes,
            @intFromBool(self.peer_revoked),
        };
        h.update(std.mem.asBytes(&vals));
        return h.final();
    }

    fn executeStep(self: *DialWorld, initial_step: DialMachine.Step, seq: u64) !void {
        var steps: [16]DialMachine.Step = undefined;
        var head: usize = 0;
        var tail: usize = 0;
        steps[tail] = initial_step;
        tail += 1;

        while (head < tail) {
            const step = steps[head];
            head += 1;
            for (step.actions()) |act| {
                switch (act) {
                    .start_attempt => |sa| {
                        self.holdHandshake(sa.attempt_id) catch |err| {
                            self.observer.observeDispatchCapFailure();
                            self.trace.record(self.clock.now_ns, seq, @intFromEnum(DialTraceTag.attempt_dispatch_failed), sa.attempt_id, sa.candidate_idx);
                            const follow = self.dm.onAttemptDispatchFailed(
                                sa.attempt_id,
                                err,
                                self.clock.now_ns,
                                self.cands[0..self.cand_len],
                                self.relay_snap,
                            );
                            if (follow.len > 0 and tail < steps.len) {
                                steps[tail] = follow;
                                tail += 1;
                            }
                            continue;
                        };
                        self.attempts_started += 1;
                        self.observer.observeAttemptStarted();
                        const is_relay_logical = self.relay_snap.attached and
                            self.relay_snap.peer_has_slot and
                            self.relay_snap.peer_logical != null and
                            peer_address.eqlNumericAddress(self.cands[sa.candidate_idx].address, self.relay_snap.peer_logical.?);
                        self.observer.observeAttemptTarget(
                            self.relay_snap.policy.allow_direct,
                            is_relay_logical and !self.faults.inject_disallowed_direct_attempt,
                        );
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(DialTraceTag.attempt_started), sa.attempt_id, sa.candidate_idx);
                        // Negative-control fault hook for enrollment immutability check.
                        if (self.is_explicit_dial and self.faults.mutate_enrollment_on_explicit) {
                            self.observer.observeEnrollmentMutation();
                        }
                        switch (self.behaviors[sa.candidate_idx]) {
                            .silent => {},
                            .succeed_after_ms => |d_ms| {
                                _ = try self.queue.push(self.clock.now_ns + @as(i96, d_ms) * ns_per_ms, .{ .attempt_succeeds = .{
                                    .attempt_id = sa.attempt_id,
                                    .candidate_idx = sa.candidate_idx,
                                } });
                            },
                            .fail_after_ms => |f| {
                                _ = try self.queue.push(self.clock.now_ns + @as(i96, f.delay_ms) * ns_per_ms, .{ .attempt_fails = .{
                                    .attempt_id = sa.attempt_id,
                                    .err = f.err,
                                } });
                            },
                            .succeed_with_late_ms => |sl| {
                                _ = try self.queue.push(self.clock.now_ns + @as(i96, sl.delay_ms) * ns_per_ms, .{ .attempt_succeeds = .{
                                    .attempt_id = sa.attempt_id,
                                    .candidate_idx = sa.candidate_idx,
                                } });
                                _ = try self.queue.push(self.clock.now_ns + @as(i96, sl.late_ms) * ns_per_ms, .{ .attempt_succeeds = .{
                                    .attempt_id = sa.attempt_id,
                                    .candidate_idx = sa.candidate_idx,
                                } });
                            },
                        }
                    },
                    .abort_attempt => |ab| {
                        self.releaseHandshake(ab.attempt_id);
                        self.observer.observeAbort();
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(DialTraceTag.attempt_aborted), ab.attempt_id, ab.candidate_idx);
                    },
                    .discard_late_success => |ds| {
                        self.releaseHandshake(ds.attempt_id);
                        const closed_cleanly = !self.faults.leak_discarded_connection;
                        self.observer.observeLateSuccess(closed_cleanly);
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(DialTraceTag.late_success_discarded), ds.attempt_id, ds.candidate_idx);
                    },
                    .complete_winner => |w| {
                        self.releaseHandshake(w.attempt_id);
                        // Pre-delivery revocation barrier (mirrors production `publishWinningAttempt` under `ep.mutex`).
                        if (self.peer_revoked and !self.faults.bypass_post_revoke_winner_fence) {
                            self.observer.observeLateSuccess(true);
                            self.final_err = error.PeerRevoked;
                            self.observer.observeFailureDelivered();
                            self.trace.record(self.clock.now_ns, seq, @intFromEnum(DialTraceTag.settled_failed), w.attempt_id, 1);
                            continue;
                        }
                        self.won_candidate_idx = w.candidate_idx;
                        self.observer.observeWinnerDelivered();
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(DialTraceTag.settled_winner), w.attempt_id, w.candidate_idx);
                        if (self.faults.inject_double_settlement) {
                            self.observer.observeWinnerDelivered();
                        }
                    },
                    .complete_failed => |f| {
                        self.releaseAllHeldHandshakes();
                        self.final_err = f.err;
                        self.observer.observeFailureDelivered();
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(DialTraceTag.settled_failed), @intFromError(f.err), 0);
                        if (self.faults.inject_double_settlement) {
                            self.observer.observeFailureDelivered();
                        }
                    },
                }
            }
        }
    }

    pub fn runUntil(self: *DialWorld, end_ns: i96) !void {
        while (true) {
            const next_ev = self.queue.peek();
            const next_dl = self.dm.nextDeadlineNs();

            var chosen_ns: ?i96 = null;
            var run_event = false;

            if (next_ev) |ev| {
                if (ev.at_ns <= end_ns) {
                    chosen_ns = ev.at_ns;
                    run_event = true;
                }
            }
            if (next_dl) |dl| {
                if (dl <= end_ns) {
                    if (chosen_ns == null or dl < chosen_ns.?) {
                        chosen_ns = dl;
                        run_event = false;
                    }
                }
            }

            const target_ns = chosen_ns orelse {
                if (end_ns > self.clock.now_ns) try self.clock.advanceTo(end_ns);
                return;
            };
            if (target_ns > self.clock.now_ns) try self.clock.advanceTo(target_ns);

            if (run_event) {
                const item = self.queue.pop().?;
                switch (item.payload) {
                    .start_dial => {
                        self.trace.record(self.clock.now_ns, item.seq, @intFromEnum(DialTraceTag.dial_start), self.cand_len, self.dm.max_parallel);
                        if (self.peer_revoked) {
                            try self.executeStep(self.dm.onRevoke(), item.seq);
                        } else {
                            try self.executeStep(self.dm.onStart(self.clock.now_ns, self.cands[0..self.cand_len], self.relay_snap), item.seq);
                        }
                    },
                    .attempt_succeeds => |as| {
                        self.trace.record(self.clock.now_ns, item.seq, @intFromEnum(DialTraceTag.attempt_succeeded), as.attempt_id, as.candidate_idx);
                        try self.executeStep(self.dm.onAttemptSucceeded(as.attempt_id, as.candidate_idx, self.clock.now_ns), item.seq);
                    },
                    .attempt_fails => |af| {
                        self.trace.record(self.clock.now_ns, item.seq, @intFromEnum(DialTraceTag.attempt_failed), af.attempt_id, @intFromError(af.err));
                        self.releaseHandshake(af.attempt_id);
                        try self.executeStep(self.dm.onAttemptFailed(af.attempt_id, af.err, self.clock.now_ns, self.cands[0..self.cand_len], self.relay_snap), item.seq);
                    },
                    .cancel => {
                        self.trace.record(self.clock.now_ns, item.seq, @intFromEnum(DialTraceTag.caller_canceled), 0, 0);
                        try self.executeStep(self.dm.onCancel(), item.seq);
                    },
                    .revoke => {
                        self.peer_revoked = true;
                        self.observer.observeRevoke();
                        self.trace.record(self.clock.now_ns, item.seq, @intFromEnum(DialTraceTag.peer_revoked), 0, 0);
                        try self.executeStep(self.dm.onRevoke(), item.seq);
                    },
                    .close_endpoint => {
                        self.trace.record(self.clock.now_ns, item.seq, @intFromEnum(DialTraceTag.endpoint_closed), 0, 0);
                        try self.executeStep(self.dm.onClose(), item.seq);
                    },
                }
            } else {
                const seq = self.queue.next_seq;
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(DialTraceTag.deadline_tick), 0, 0);
                try self.executeStep(self.dm.onTick(self.clock.now_ns, self.cands[0..self.cand_len], self.relay_snap), seq);
            }

            try self.guard.observe(self.clock.now_ns, self.stateHash());
        }
    }

    pub fn result(self: *DialWorld) DialRunResult {
        return .{
            .won = self.won_candidate_idx != null,
            .winner_idx = self.won_candidate_idx,
            .err = self.final_err,
            .attempts_started = self.attempts_started,
            .aborted_attempts = self.observer.aborted_attempts,
            .discarded_late_successes = self.observer.discarded_late_successes,
            .dispatch_cap_failures = self.observer.dispatch_cap_failures,
            .final_active_handshakes = self.tracker.snapshot().active_handshakes,
            .total_turns = self.guard.total_turns,
            .max_stagnant_turns = self.guard.max_observed_stagnant,
            .digest = self.trace.digest(),
        };
    }
};

/// Run a deterministic fixed-seed suite of 40 E1 dialing scenarios covering candidate
/// resolution, static Relay constraints, dual-stack, UTC expiry, concurrent racing,
/// equal-timestamp cancel/revoke/expiry dual orderings, late completions, and capacity
/// saturation. Produces a bit-identical SHA-256 digest across replays.
pub fn runCombinedDialReplay(backing_alloc: std.mem.Allocator, io: std.Io, seed: u64) !DialSummary {
    var prng = std.Random.DefaultPrng.init(seed ^ 0xE1D1_A100_2026_0004);
    const rng = prng.random();
    const peer_id = (try identity.Identity.fromSeed(@splat(0xD1))).peerId();

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update(std.mem.asBytes(&seed));

    var sum = DialSummary{
        .seed = seed,
        .scenarios_run = 0,
        .wins = 0,
        .failures = 0,
        .attempts_started = 0,
        .aborted_attempts = 0,
        .discarded_late_successes = 0,
        .dispatch_cap_failures = 0,
        .revocations_enforced = 0,
        .cancels_enforced = 0,
        .expiries_enforced = 0,
        .route_rejections = 0,
        .policy_relay_only_wins = 0,
        .policy_rejections = 0,
        .double_settlements = 0,
        .leaked_connections = 0,
        .enrollment_mutations = 0,
        .post_revoke_winners = 0,
        .disallowed_direct_attempts = 0,
        .final_active_handshakes = 0,
        .total_turns = 0,
        .max_stagnant_turns = 0,
        .digest = undefined,
    };

    const svc_a = std.Io.net.IpAddress{ .ip4 = .loopback(9443) };
    const logical4 = std.Io.net.IpAddress{ .ip4 = .loopback(40001) };

    for (0..40) |i| {
        const sub_seed = seed ^ (@as(u64, i + 1) *% 0x9E37_79B9_7F4A_7C15);
        const kind = i % 8;

        if (kind == 0) {
            // Parallel race: silent cand 0 + fast cand 1 + late duplicate success on cand 1.
            const d_ms: u32 = 10 + rng.uintLessThan(u32, 30);
            const cands = [_]AddressCandidate{
                .{ .address = .{ .ip4 = .loopback(5100) } },
                .{ .address = .{ .ip6 = .loopback(5101) } },
            };
            const behs = [_]CandidateBehavior{
                .silent,
                .{ .succeed_with_late_ms = .{ .delay_ms = d_ms, .late_ms = d_ms + 15 } },
            };
            var w = DialWorld.init(backing_alloc, io, sub_seed, peer_id, &cands, &behs, 500 * ns_per_ms, 2, .direct_only, .{}, .{}, true);
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            try w.runUntil(600 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(r.won and r.winner_idx.? == 1);
            try std.testing.expect(r.discarded_late_successes >= 1);
            accumulate(&sum, &hasher, r, &w.observer);
        } else if (kind == 1) {
            // Single-candidate mid-dial expiry under max_parallel=1 -> advances to cand 1 and wins!
            const exp_ms: i96 = 50 + @as(i96, rng.uintLessThan(u32, 40));
            const cands = [_]AddressCandidate{
                .{ .address = .{ .ip4 = .loopback(5200) }, .expires_at_ns = exp_ms * ns_per_ms },
                .{ .address = .{ .ip4 = .loopback(5201) }, .expires_at_ns = null },
            };
            const behs = [_]CandidateBehavior{
                .{ .succeed_after_ms = @intCast(exp_ms + 25) }, // late success AFTER expiry!
                .{ .succeed_after_ms = 20 },
            };
            var w = DialWorld.init(backing_alloc, io, sub_seed, peer_id, &cands, &behs, 500 * ns_per_ms, 1, .direct_only, .{}, .{}, true);
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            try w.runUntil(600 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(r.won and r.winner_idx.? == 1);
            sum.expiries_enforced += 1;
            accumulate(&sum, &hasher, r, &w.observer);
        } else if (kind == 2) {
            // Equal-timestamp (cancel, attempt_succeeds) -> Canceled + late success discarded!
            const cands = [_]AddressCandidate{.{ .address = .{ .ip4 = .loopback(5300) } }};
            const behs = [_]CandidateBehavior{.{ .succeed_after_ms = 40 }};
            var w = DialWorld.init(backing_alloc, io, sub_seed, peer_id, &cands, &behs, 500 * ns_per_ms, 1, .any, .{}, .{}, false);
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            _ = try w.schedule(40 * ns_per_ms, .cancel);
            try w.runUntil(100 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(!r.won and r.err != null and r.err.? == error.Canceled);
            sum.cancels_enforced += 1;
            accumulate(&sum, &hasher, r, &w.observer);
        } else if (kind == 3) {
            // Equal-timestamp (revoke, attempt_succeeds) -> PeerRevoked + late success discarded!
            const cands = [_]AddressCandidate{.{ .address = .{ .ip4 = .loopback(5400) } }};
            const behs = [_]CandidateBehavior{.{ .succeed_after_ms = 40 }};
            var w = DialWorld.init(backing_alloc, io, sub_seed, peer_id, &cands, &behs, 500 * ns_per_ms, 1, .any, .{}, .{}, false);
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            _ = try w.schedule(40 * ns_per_ms, .revoke);
            try w.runUntil(100 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(!r.won and r.err != null and r.err.? == error.PeerRevoked);
            sum.revocations_enforced += 1;
            accumulate(&sum, &hasher, r, &w.observer);
        } else if (kind == 4) {
            // Capacity saturation: max_handshakes_per_peer=1 while max_parallel=2 -> 2nd slot hits ResourceExhausted,
            // 1st attempt stays alive and wins!
            const cands = [_]AddressCandidate{
                .{ .address = .{ .ip4 = .loopback(5500) } },
                .{ .address = .{ .ip4 = .loopback(5501) } },
            };
            const behs = [_]CandidateBehavior{
                .{ .succeed_after_ms = 25 },
                .silent,
            };
            var w = DialWorld.init(
                backing_alloc,
                io,
                sub_seed,
                peer_id,
                &cands,
                &behs,
                500 * ns_per_ms,
                2,
                .any,
                .{},
                .{ .max_handshakes = 1, .max_handshakes_per_peer = 1 },
                false,
            );
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            try w.runUntil(100 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(r.won and r.winner_idx.? == 0);
            try std.testing.expect(r.dispatch_cap_failures >= 1);
            accumulate(&sum, &hasher, r, &w.observer);
        } else if (kind == 5) {
            // High-signal error preservation: cand 0 IdentityMismatch + cand 1 silent DeadlineExceeded -> IdentityMismatch!
            const cands = [_]AddressCandidate{
                .{ .address = .{ .ip4 = .loopback(5600) } },
                .{ .address = .{ .ip4 = .loopback(5601) } },
            };
            const behs = [_]CandidateBehavior{
                .{ .fail_after_ms = .{ .delay_ms = 15, .err = error.IdentityMismatch } },
                .silent,
            };
            var w = DialWorld.init(backing_alloc, io, sub_seed, peer_id, &cands, &behs, 100 * ns_per_ms, 2, .any, .{}, .{}, false);
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            try w.runUntil(200 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(!r.won and r.err != null and r.err.? == error.IdentityMismatch);
            accumulate(&sum, &hasher, r, &w.observer);
        } else if (kind == 6) {
            // Static Relay dual-stack policy: IPv4 Relay bound -> IPv6 candidate rejected with 0 attempts, IPv4 succeeds!
            const relay_snap = RelayConstraintSnapshot{
                .attached = true,
                .strict = true,
                .service_addr = svc_a,
                .client_family = .ip4,
                .peer_has_slot = true,
                .peer_logical = logical4,
            };
            const cands = [_]AddressCandidate{
                .{ .address = .{ .ip6 = .loopback(5700) } },
                .{ .address = logical4 },
            };
            const behs = [_]CandidateBehavior{
                .{ .succeed_after_ms = 5 }, // MUST NEVER BE STARTED!
                .{ .succeed_after_ms = 25 },
            };
            var w = DialWorld.init(
                backing_alloc,
                io,
                sub_seed,
                peer_id,
                &cands,
                &behs,
                300 * ns_per_ms,
                2,
                .{ .relay_route = .{ .expected_service = svc_a } },
                relay_snap,
                .{},
                true,
            );
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            try w.runUntil(400 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(r.won and r.winner_idx.? == 1);
            try std.testing.expectEqual(@as(u64, 1), r.attempts_started);
            sum.route_rejections += 1;
            accumulate(&sum, &hasher, r, &w.observer);
        } else {
            // Strict Relay rejects direct-only PeerAddress -> NoRoute with 0 attempts started!
            const relay_snap = RelayConstraintSnapshot{
                .attached = true,
                .strict = true,
                .service_addr = svc_a,
                .client_family = .ip4,
                .peer_has_slot = false,
            };
            const cands = [_]AddressCandidate{
                .{ .address = .{ .ip4 = .loopback(5800) } },
            };
            const behs = [_]CandidateBehavior{.{ .succeed_after_ms = 5 }};
            var w = DialWorld.init(backing_alloc, io, sub_seed, peer_id, &cands, &behs, 300 * ns_per_ms, 1, .direct_only, relay_snap, .{}, true);
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            try w.runUntil(400 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(!r.won and r.err != null and r.err.? == error.NoRoute);
            try std.testing.expectEqual(@as(u64, 0), r.attempts_started);
            sum.route_rejections += 1;
            accumulate(&sum, &hasher, r, &w.observer);
        }
    }

    // E2 Slice 1 deterministic PathPolicy replay scenarios (4 scenarios -> 44 total).
    {
        const ro_policy = try path_policy.validateInit(.{ .allow_direct = false }, false, false);
        const do_policy = try path_policy.validateInit(.{ .allow_relay = false }, true, false);
        const trap_addr = std.Io.net.IpAddress{ .ip4 = .loopback(55501) };
        const now_utc_ns: i96 = 1_750_000_000 * ns_per_s;
        const exp_unix_s: u64 = 1_750_000_600;

        // P1: Relay-only + direct-only PeerAddress ticket -> rejected by resolveAddressPlan, 0 attempts.
        {
            var direct_ticket = PeerAddress.fromPeerId(peer_id);
            try direct_ticket.addDirect(trap_addr, exp_unix_s);
            const snap = RelayConstraintSnapshot{
                .policy = ro_policy,
                .attached = true,
                .strict = true,
                .service_addr = svc_a,
                .client_family = .ip4,
                .peer_has_slot = true,
                .peer_logical = logical4,
            };
            var resolved: std.ArrayListUnmanaged(AddressCandidate) = .empty;
            defer resolved.deinit(backing_alloc);
            try std.testing.expectError(
                error.NoRoute,
                dm_mod.resolveAddressPlan(backing_alloc, direct_ticket, now_utc_ns, 0, snap, &.{}, &resolved),
            );
            var w = DialWorld.init(backing_alloc, io, seed ^ 0xE201, peer_id, &.{}, &.{}, 300 * ns_per_ms, 1, .direct_only, snap, .{}, true);
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            try w.runUntil(400 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(!r.won and r.err.? == error.NoRoute and r.attempts_started == 0);
            sum.policy_rejections += 1;
            accumulate(&sum, &hasher, r, &w.observer);
        }

        // P2: Relay-only + mixed ticket (direct trap + matching Relay hint) -> routes ONLY to logical4, wins, 0 disallowed direct attempts.
        {
            var mixed_ticket = PeerAddress.fromPeerId(peer_id);
            try mixed_ticket.addDirect(trap_addr, exp_unix_s);
            try mixed_ticket.setRelayHint(.{ .address = svc_a, .expires_at_unix_s = exp_unix_s });
            const snap = RelayConstraintSnapshot{
                .policy = ro_policy,
                .attached = true,
                .strict = true,
                .service_addr = svc_a,
                .client_family = .ip4,
                .peer_has_slot = true,
                .peer_logical = logical4,
            };
            var resolved: std.ArrayListUnmanaged(AddressCandidate) = .empty;
            defer resolved.deinit(backing_alloc);
            const mode = try dm_mod.resolveAddressPlan(backing_alloc, mixed_ticket, now_utc_ns, 0, snap, &.{}, &resolved);
            try std.testing.expectEqual(@as(usize, 1), resolved.items.len);
            try std.testing.expect(peer_address.eqlNumericAddress(resolved.items[0].address, logical4));
            try std.testing.expect(!dm_mod.allowFamilyPrewarm(mode, snap));

            const behs = [_]CandidateBehavior{.{ .succeed_after_ms = 25 }};
            var w = DialWorld.init(backing_alloc, io, seed ^ 0xE202, peer_id, resolved.items, &behs, 300 * ns_per_ms, 1, mode, snap, .{}, true);
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            try w.runUntil(400 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(r.won and r.attempts_started == 1);
            sum.policy_relay_only_wins += 1;
            accumulate(&sum, &hasher, r, &w.observer);
        }

        // P3: Relay-only + explicit override targeting trap_addr -> rejected by resolvePeerPlan, 0 attempts.
        {
            const snap = RelayConstraintSnapshot{
                .policy = ro_policy,
                .attached = true,
                .strict = true,
                .service_addr = svc_a,
                .client_family = .ip4,
                .peer_has_slot = true,
                .peer_logical = logical4,
            };
            const ovr = [_]AddressCandidate{.{ .address = trap_addr }};
            var resolved: std.ArrayListUnmanaged(AddressCandidate) = .empty;
            defer resolved.deinit(backing_alloc);
            try std.testing.expectError(
                error.NoRoute,
                dm_mod.resolvePeerPlan(backing_alloc, 0, snap, &.{}, &ovr, &resolved),
            );
            var w = DialWorld.init(backing_alloc, io, seed ^ 0xE203, peer_id, &.{}, &.{}, 300 * ns_per_ms, 1, .any, snap, .{}, true);
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            try w.runUntil(400 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(!r.won and r.err.? == error.NoRoute and r.attempts_started == 0);
            sum.policy_rejections += 1;
            accumulate(&sum, &hasher, r, &w.observer);
        }

        // P4: Direct-only (`allow_relay = false`) + relay-hint-only ticket -> rejected by resolveAddressPlan, 0 attempts.
        {
            var hint_ticket = PeerAddress.fromPeerId(peer_id);
            try hint_ticket.setRelayHint(.{ .address = svc_a, .expires_at_unix_s = exp_unix_s });
            const snap = RelayConstraintSnapshot{ .policy = do_policy };
            var resolved: std.ArrayListUnmanaged(AddressCandidate) = .empty;
            defer resolved.deinit(backing_alloc);
            try std.testing.expectError(
                error.NoRoute,
                dm_mod.resolveAddressPlan(backing_alloc, hint_ticket, now_utc_ns, 0, snap, &.{}, &resolved),
            );
            var w = DialWorld.init(backing_alloc, io, seed ^ 0xE204, peer_id, &.{}, &.{}, 300 * ns_per_ms, 1, .{ .relay_route = .{ .expected_service = svc_a } }, snap, .{}, true);
            defer w.deinit();
            _ = try w.schedule(0, .start_dial);
            try w.runUntil(400 * ns_per_ms);
            try w.observer.checkInvariants();
            const r = w.result();
            try std.testing.expect(!r.won and r.err.? == error.NoRoute and r.attempts_started == 0);
            sum.policy_rejections += 1;
            accumulate(&sum, &hasher, r, &w.observer);
        }
    }

    hasher.final(&sum.digest);
    return sum;
}

fn accumulate(sum: *DialSummary, hasher: *std.crypto.hash.sha2.Sha256, r: DialRunResult, obs: *const DialObserver) void {
    sum.scenarios_run += 1;
    if (r.won) sum.wins += 1 else sum.failures += 1;
    sum.attempts_started += r.attempts_started;
    sum.aborted_attempts += r.aborted_attempts;
    sum.discarded_late_successes += r.discarded_late_successes;
    sum.dispatch_cap_failures += r.dispatch_cap_failures;
    sum.double_settlements += obs.double_settlements;
    sum.leaked_connections += obs.open_unclosed_conns;
    sum.enrollment_mutations += obs.enrollment_mutations;
    sum.post_revoke_winners += obs.post_revoke_winners;
    sum.disallowed_direct_attempts += obs.disallowed_direct_attempts;
    sum.final_active_handshakes += r.final_active_handshakes;
    sum.total_turns += r.total_turns;
    if (r.max_stagnant_turns > sum.max_stagnant_turns) sum.max_stagnant_turns = r.max_stagnant_turns;
    hasher.update(&r.digest);
}

test "E1 dial_sim: equal-timestamp dual orderings (cancel vs success, revoke vs success, revoke vs deadline, expiry vs success)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const peer_id = (try identity.Identity.fromSeed(@splat(0xA1))).peerId();
    const cands = [_]AddressCandidate{.{ .address = .{ .ip4 = .loopback(6100) } }};

    // 1A & 1B: Equal-timestamp cancel vs attempt_succeeds at exact T=50ms.
    for ([_]bool{ true, false }) |cancel_first| {
        const behs = [_]CandidateBehavior{.silent};
        var w = DialWorld.init(alloc, io, 0xE101, peer_id, &cands, &behs, 500 * ns_per_ms, 1, .any, .{}, .{}, false);
        defer w.deinit();
        _ = try w.schedule(0, .start_dial);
        if (cancel_first) {
            _ = try w.schedule(50 * ns_per_ms, .cancel);
            _ = try w.schedule(50 * ns_per_ms, .{ .attempt_succeeds = .{ .attempt_id = 1, .candidate_idx = 0 } });
        } else {
            _ = try w.schedule(50 * ns_per_ms, .{ .attempt_succeeds = .{ .attempt_id = 1, .candidate_idx = 0 } });
            _ = try w.schedule(50 * ns_per_ms, .cancel);
        }
        try w.runUntil(100 * ns_per_ms);
        try w.observer.checkInvariants();
        const r = w.result();
        if (cancel_first) {
            try std.testing.expect(!r.won and r.err != null and r.err.? == error.Canceled);
            try std.testing.expectEqual(@as(u64, 1), r.discarded_late_successes);
        } else {
            try std.testing.expect(r.won);
        }
        try std.testing.expectEqual(@as(u32, 0), r.final_active_handshakes);
    }

    // 2A & 2B: Equal-timestamp revoke vs attempt_succeeds at exact T=50ms.
    for ([_]bool{ true, false }) |revoke_first| {
        const behs = [_]CandidateBehavior{.silent};
        var w = DialWorld.init(alloc, io, 0xE102, peer_id, &cands, &behs, 500 * ns_per_ms, 1, .any, .{}, .{}, false);
        defer w.deinit();
        _ = try w.schedule(0, .start_dial);
        if (revoke_first) {
            _ = try w.schedule(50 * ns_per_ms, .revoke);
            _ = try w.schedule(50 * ns_per_ms, .{ .attempt_succeeds = .{ .attempt_id = 1, .candidate_idx = 0 } });
        } else {
            _ = try w.schedule(50 * ns_per_ms, .{ .attempt_succeeds = .{ .attempt_id = 1, .candidate_idx = 0 } });
            _ = try w.schedule(50 * ns_per_ms, .revoke);
        }
        try w.runUntil(100 * ns_per_ms);
        try w.observer.checkInvariants();
        const r = w.result();
        if (revoke_first) {
            try std.testing.expect(!r.won and r.err != null and r.err.? == error.PeerRevoked);
            try std.testing.expectEqual(@as(u64, 1), r.discarded_late_successes);
        } else {
            try std.testing.expect(r.won);
        }
        try std.testing.expectEqual(@as(u32, 0), r.final_active_handshakes);
    }

    // 3: Equal-timestamp revoke vs global deadline at exact T=100ms -> PeerRevoked beats DeadlineExceeded!
    {
        const behs = [_]CandidateBehavior{.silent};
        var w = DialWorld.init(alloc, io, 0xE103, peer_id, &cands, &behs, 100 * ns_per_ms, 1, .any, .{}, .{}, false);
        defer w.deinit();
        _ = try w.schedule(0, .start_dial);
        _ = try w.schedule(100 * ns_per_ms, .revoke);
        try w.runUntil(150 * ns_per_ms);
        try w.observer.checkInvariants();
        const r = w.result();
        try std.testing.expect(!r.won and r.err != null and r.err.? == error.PeerRevoked);
        try std.testing.expectEqual(@as(u32, 0), r.final_active_handshakes);
    }

    // 4: Equal-timestamp attempt_succeeds at exact global deadline T=100ms -> rejected & discarded cleanly!
    {
        const behs = [_]CandidateBehavior{.silent};
        var w = DialWorld.init(alloc, io, 0xE104, peer_id, &cands, &behs, 100 * ns_per_ms, 1, .any, .{}, .{}, false);
        defer w.deinit();
        _ = try w.schedule(0, .start_dial);
        _ = try w.schedule(100 * ns_per_ms, .{ .attempt_succeeds = .{ .attempt_id = 1, .candidate_idx = 0 } });
        try w.runUntil(150 * ns_per_ms);
        try w.observer.checkInvariants();
        const r = w.result();
        try std.testing.expect(!r.won and r.err != null and r.err.? == error.DeadlineExceeded);
        try std.testing.expectEqual(@as(u64, 1), r.discarded_late_successes);
        try std.testing.expectEqual(@as(u32, 0), r.final_active_handshakes);
    }
}

test "E1 dial_sim negative controls: observer catches leaked late conn, double settle, enrollment mutation, post-revoke winner, and zero-progress stall" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const peer_id = (try identity.Identity.fromSeed(@splat(0xA2))).peerId();
    const cands = [_]AddressCandidate{.{ .address = .{ .ip4 = .loopback(6200) } }};

    // 1. Leaked discarded connection on late success -> LeakedConnectionDetected!
    {
        const behs = [_]CandidateBehavior{.{ .succeed_with_late_ms = .{ .delay_ms = 20, .late_ms = 30 } }};
        var w = DialWorld.init(alloc, io, 0xF101, peer_id, &cands, &behs, 200 * ns_per_ms, 1, .any, .{}, .{}, false);
        defer w.deinit();
        w.faults.leak_discarded_connection = true;
        _ = try w.schedule(0, .start_dial);
        try w.runUntil(100 * ns_per_ms);
        try std.testing.expectError(error.LeakedConnectionDetected, w.observer.checkInvariants());
    }

    // 2. Double settlement -> DoubleSettlementDetected!
    {
        const behs = [_]CandidateBehavior{.{ .succeed_after_ms = 20 }};
        var w = DialWorld.init(alloc, io, 0xF102, peer_id, &cands, &behs, 200 * ns_per_ms, 1, .any, .{}, .{}, false);
        defer w.deinit();
        w.faults.inject_double_settlement = true;
        _ = try w.schedule(0, .start_dial);
        try w.runUntil(100 * ns_per_ms);
        try std.testing.expectError(error.DoubleSettlementDetected, w.observer.checkInvariants());
    }

    // 3. Explicit dial mutating peer enrollment -> EnrollmentMutationDetected!
    {
        const behs = [_]CandidateBehavior{.{ .succeed_after_ms = 20 }};
        var w = DialWorld.init(alloc, io, 0xF103, peer_id, &cands, &behs, 200 * ns_per_ms, 1, .direct_only, .{}, .{}, true);
        defer w.deinit();
        w.faults.mutate_enrollment_on_explicit = true;
        _ = try w.schedule(0, .start_dial);
        try w.runUntil(100 * ns_per_ms);
        try std.testing.expectError(error.EnrollmentMutationDetected, w.observer.checkInvariants());
    }

    // 4. Bypassing pre-delivery revocation fence when winner completes while peer is revoked -> PostRevokeWinnerDetected!
    {
        const behs = [_]CandidateBehavior{.silent};
        var w = DialWorld.init(alloc, io, 0xF104, peer_id, &cands, &behs, 200 * ns_per_ms, 1, .any, .{}, .{}, false);
        defer w.deinit();
        w.faults.bypass_post_revoke_winner_fence = true;
        _ = try w.schedule(0, .start_dial);
        try w.runUntil(10 * ns_per_ms);
        // Simulate peer revoked in observer/runtime right before `complete_winner` is delivered!
        w.peer_revoked = true;
        w.observer.observeRevoke();
        _ = try w.schedule(20 * ns_per_ms, .{ .attempt_succeeds = .{ .attempt_id = 1, .candidate_idx = 0 } });
        try w.runUntil(50 * ns_per_ms);
        try std.testing.expectError(error.PostRevokeWinnerDetected, w.observer.checkInvariants());
    }

    // 5. Zero-progress guard catches synthetic stagnant dial loop!
    {
        var guard = ZeroProgressGuard{ .max_stagnant_turns = 8 };
        var hit_stall = false;
        for (0..20) |_| {
            guard.observe(50 * ns_per_ms, 0x1234_5678) catch |e| {
                try std.testing.expectEqual(error.ZeroProgressDetected, e);
                hit_stall = true;
                break;
            };
        }
        try std.testing.expect(hit_stall);
    }
}

test "E1 dial_sim: fixed-seed 40-scenario combined dial replay is bit-identical with full coverage" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const seed: u64 = 0xE100_D1A1_0004_2026;

    const r1 = try runCombinedDialReplay(alloc, io, seed);
    const r2 = try runCombinedDialReplay(alloc, io, seed);
    try std.testing.expectEqualSlices(u8, &r1.digest, &r2.digest);
    try std.testing.expectEqual(r1.scenarios_run, r2.scenarios_run);
    try std.testing.expectEqual(r1.wins, r2.wins);
    try std.testing.expectEqual(r1.failures, r2.failures);

    // Non-zero defense coverage across all E1 + E2 dimensions.
    try std.testing.expectEqual(@as(u64, 44), r1.scenarios_run);
    try std.testing.expect(r1.wins > 0 and r1.failures > 0);
    try std.testing.expect(r1.aborted_attempts > 0);
    try std.testing.expect(r1.discarded_late_successes > 0);
    try std.testing.expect(r1.dispatch_cap_failures > 0);
    try std.testing.expect(r1.revocations_enforced > 0);
    try std.testing.expect(r1.cancels_enforced > 0);
    try std.testing.expect(r1.expiries_enforced > 0);
    try std.testing.expect(r1.route_rejections > 0);
    try std.testing.expect(r1.policy_relay_only_wins > 0);
    try std.testing.expect(r1.policy_rejections > 0);
    // Zero observer violations and zero leaked budgets.
    try std.testing.expectEqual(@as(u64, 0), r1.double_settlements);
    try std.testing.expectEqual(@as(i64, 0), r1.leaked_connections);
    try std.testing.expectEqual(@as(u64, 0), r1.enrollment_mutations);
    try std.testing.expectEqual(@as(u64, 0), r1.post_revoke_winners);
    try std.testing.expectEqual(@as(u64, 0), r1.disallowed_direct_attempts);
    try std.testing.expectEqual(@as(u32, 0), r1.final_active_handshakes);

    const r_other = try runCombinedDialReplay(alloc, io, seed ^ 0xFF);
    try std.testing.expect(!std.mem.eql(u8, &r1.digest, &r_other.digest));
}

test "E2 Slice 1 dial_sim: Relay-only negative controls (wrong hint, revoked precedence, observer fault injection)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const peer_id = (try identity.Identity.fromSeed(@splat(0xE2))).peerId();
    const ro_policy = try path_policy.validateInit(.{ .allow_direct = false }, false, false);
    const svc_a = std.Io.net.IpAddress{ .ip4 = .loopback(9443) };
    const svc_wrong = std.Io.net.IpAddress{ .ip4 = .loopback(9444) };
    const logical4 = std.Io.net.IpAddress{ .ip4 = .loopback(40001) };
    const trap_addr = std.Io.net.IpAddress{ .ip4 = .loopback(55502) };
    const now_utc_ns: i96 = 1_750_000_000 * ns_per_s;
    const exp_unix_s: u64 = 1_750_000_600;

    // 1. Mixed ticket with WRONG Relay hint under Relay-only -> error.NoRoute (never falls back to trap_addr).
    {
        var bad_hint_ticket = PeerAddress.fromPeerId(peer_id);
        try bad_hint_ticket.addDirect(trap_addr, exp_unix_s);
        try bad_hint_ticket.setRelayHint(.{ .address = svc_wrong, .expires_at_unix_s = exp_unix_s });
        const snap = RelayConstraintSnapshot{
            .policy = ro_policy,
            .attached = true,
            .strict = true,
            .service_addr = svc_a,
            .client_family = .ip4,
            .peer_has_slot = true,
            .peer_logical = logical4,
        };
        var out: std.ArrayListUnmanaged(AddressCandidate) = .empty;
        defer out.deinit(alloc);
        try std.testing.expectError(
            error.NoRoute,
            dm_mod.resolveAddressPlan(alloc, bad_hint_ticket, now_utc_ns, 0, snap, &.{}, &out),
        );
    }

    // 2. Revoked peer under Relay-only -> error.PeerRevoked (separate from NoRoute).
    {
        const snap_rev = RelayConstraintSnapshot{
            .policy = ro_policy,
            .attached = true,
            .strict = true,
            .service_addr = svc_a,
            .client_family = .ip4,
            .peer_has_slot = true,
            .peer_logical = null,
            .peer_route_revoked = true,
        };
        var out: std.ArrayListUnmanaged(AddressCandidate) = .empty;
        defer out.deinit(alloc);
        try std.testing.expectError(
            error.PeerRevoked,
            dm_mod.resolvePeerPlan(alloc, 0, snap_rev, &.{}, null, &out),
        );
    }

    // 3. Independent observer negative control: injected disallowed direct attempt under Relay-only MUST fail checkInvariants!
    {
        const snap = RelayConstraintSnapshot{
            .policy = ro_policy,
            .attached = true,
            .strict = true,
            .service_addr = svc_a,
            .client_family = .ip4,
            .peer_has_slot = true,
            .peer_logical = logical4,
        };
        const cands = [_]AddressCandidate{.{ .address = logical4 }};
        const behs = [_]CandidateBehavior{.{ .succeed_after_ms = 20 }};
        var w = DialWorld.init(alloc, io, 0xE2F0, peer_id, &cands, &behs, 200 * ns_per_ms, 1, .{ .relay_route = .{ .expected_service = svc_a } }, snap, .{}, false);
        defer w.deinit();
        w.faults.inject_disallowed_direct_attempt = true;
        _ = try w.schedule(0, .start_dial);
        try w.runUntil(100 * ns_per_ms);
        try std.testing.expectError(error.DisallowedDirectAttemptDetected, w.observer.checkInvariants());
    }
}
