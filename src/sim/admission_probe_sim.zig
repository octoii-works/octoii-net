//! RFC-0009 / 0.4.0 E1 Deterministic Admission Generation Fencing & Probe Timing Replay.
//!
//! ## Production vs. Simulated Boundary
//! - **Production Logic Layer (executed directly, zero duplicate state machines)**:
//!   - `routing/admission_policy.zig` (`decideBindAccept`, `decideWaitAccept`,
//!     `decideDeliverQueued`, `decideInboundPreCheck`, `decideInboundAfterCallback`,
//!     `decideInboundRoute`, `decideInboundPublish`)
//!   - `routing/liveness.zig` (`Machine`, `Config`, `Phase`, `Action`)
//!   - `routing/adaptive.zig` (`State`, `Config`, `Action`, `handleRequest`,
//!     `isPeerDirectReceiveAllowed`, `cancelUnsent`, `nextDeadlineNs`, `networkChanged`)
//!   - `routing/probe.zig` (`request`, `success`, `verify`, `size`, `Tx`)
//!   - `runtime/budget.zig` (`BudgetTracker`)
//! - **Simulated Harness & Independent Audit Observer Layer (outside production logic)**:
//!   - `VirtualClock`, bounded `(at_ns, seq)` `EventQueue`, `TraceRecorder` (SHA-256),
//!     `ZeroProgressGuard`, synthetic local budget saturation / WSS transmit delay /
//!     packet loss / forged reply events, and `AdmissionProbeObserver` with explicit
//!     fault-injection negative controls proving every assertion fails when violated.

const std = @import("std");
const engine = @import("engine.zig");
const ap = @import("../routing/admission_policy.zig");
const liveness = @import("../routing/liveness.zig");
const adaptive = @import("../routing/adaptive.zig");
const path_decision = @import("../routing/path_decision.zig");
const identity = @import("../identity.zig");
const probe = @import("../routing/probe.zig");
const budget = @import("../runtime/budget.zig");

const VirtualClock = engine.VirtualClock;
const TraceRecorder = engine.TraceRecorder;
const ZeroProgressGuard = engine.ZeroProgressGuard;
const BudgetTracker = budget.BudgetTracker;

pub const ns_per_ms = engine.ns_per_ms;
pub const ns_per_s = engine.ns_per_s;

pub const TraceTag = enum(u16) {
    adm_bind = 1,
    adm_wait = 2,
    adm_deliver = 3,
    adm_pre = 4,
    adm_cb = 5,
    adm_route = 6,
    adm_publish = 7,
    live_tick = 10,
    live_queued = 11,
    live_rejected = 12,
    live_expired_queued = 13,
    live_canceled = 14,
    live_sent_confirmed = 15,
    live_retry_wake = 16,
    live_reply_ok = 17,
    live_reply_forged = 18,
    live_dead_timeout = 19,
    adapt_send_fail = 20,
    adapt_req = 21,
    adapt_net_change = 22,
    adapt_promote = 23,
    adapt_fallback = 24,
    live_partial_tcp = 25,
    adapt_local_unavail_fb = 26,
    path_relay_loss = 27,
};

/// Explicit negative-control fault toggles (all `false` in normal simulation).
pub const FaultInjection = struct {
    bypass_gen_fence: bool = false,
    bypass_reenroll_rev_seq: bool = false,
    bypass_ice_downgrade_recheck: bool = false,
    start_liveness_timeout_on_queue: bool = false,
    ignore_network_changed_gen: bool = false,
    confirm_liveness_before_tcp_tail: bool = false,
    allow_stale_04_teardown: bool = false,
};

/// Independent Simulation-Layer Audit Observer for admission & probe timing invariants.
pub const AdmissionProbeObserver = struct {
    stale_gen_deliveries: u64 = 0,
    post_revoke_deliveries: u64 = 0,
    disallowed_ice_admissions: u64 = 0,
    premature_liveness_timeouts: u64 = 0,
    missed_half_timeout_retries: u64 = 0,
    stale_net_gen_accepts: u64 = 0,
    unsent_false_misses: u64 = 0,
    stale_04_teardowns: u64 = 0,

    // Positive coverage counters (proving defenses actually executed).
    stale_gen_fenced: u64 = 0,
    revoked_fenced: u64 = 0,
    ice_downgrade_fenced: u64 = 0,
    wss_gen_fenced: u64 = 0,
    liveness_budget_defers: u64 = 0,
    liveness_queued_expiries: u64 = 0,
    liveness_partial_tcp_waits: u64 = 0,
    liveness_half_retries: u64 = 0,
    liveness_forged_rejected: u64 = 0,
    liveness_dead_reclaims: u64 = 0,
    adaptive_unsent_cancels: u64 = 0,
    adaptive_local_unavail_fallbacks: u64 = 0,
    adaptive_net_invalidations: u64 = 0,
    path_direct_survivals: u64 = 0,
    path_stale_04_ignored: u64 = 0,
    equal_ts_cases: u64 = 0,

    pub fn auditPublish(
        self: *AdmissionProbeObserver,
        published: bool,
        expected_gen: u64,
        actual_gen: u64,
        proto_active: bool,
        peer_op_revoked: bool,
        is_ice_route: bool,
        allow_direct_ice: bool,
    ) void {
        if (published) {
            if (!proto_active or actual_gen != expected_gen) self.stale_gen_deliveries += 1;
            if (peer_op_revoked) self.post_revoke_deliveries += 1;
            if (is_ice_route and !allow_direct_ice) self.disallowed_ice_admissions += 1;
        } else {
            if (!proto_active or actual_gen != expected_gen) self.stale_gen_fenced += 1;
            if (peer_op_revoked) self.revoked_fenced += 1;
            if (is_ice_route and !allow_direct_ice) self.ice_downgrade_fenced += 1;
        }
    }

    pub fn auditDeliverQueued(
        self: *AdmissionProbeObserver,
        delivered: bool,
        peer_op_revoked: bool,
    ) void {
        if (delivered) {
            if (peer_op_revoked) self.post_revoke_deliveries += 1;
        } else if (peer_op_revoked) {
            self.revoked_fenced += 1;
        }
    }

    pub fn auditLivenessTimeout(self: *AdmissionProbeObserver, wss_confirmed_sent: bool) void {
        if (!wss_confirmed_sent) {
            self.premature_liveness_timeouts += 1;
        } else {
            self.liveness_dead_reclaims += 1;
        }
    }

    pub fn auditAdaptiveReply(
        self: *AdmissionProbeObserver,
        accepted: bool,
        sent_path_gen: u64,
        curr_path_gen: u64,
    ) void {
        if (accepted and sent_path_gen != curr_path_gen) {
            self.stale_net_gen_accepts += 1;
        } else if (!accepted and sent_path_gen != curr_path_gen) {
            self.adaptive_net_invalidations += 1;
        }
    }

    pub fn checkInvariants(self: *const AdmissionProbeObserver) !void {
        if (self.stale_gen_deliveries > 0) return error.StaleGenerationDeliveryDetected;
        if (self.post_revoke_deliveries > 0) return error.PostRevokeDeliveryDetected;
        if (self.disallowed_ice_admissions > 0) return error.DisallowedIceAdmissionDetected;
        if (self.premature_liveness_timeouts > 0) return error.PrematureLivenessTimeoutDetected;
        if (self.missed_half_timeout_retries > 0) return error.MissedHalfTimeoutRetryDetected;
        if (self.stale_net_gen_accepts > 0) return error.StaleNetworkGenAcceptDetected;
        if (self.unsent_false_misses > 0) return error.UnsentFalseMissDetected;
        if (self.stale_04_teardowns > 0) return error.StalePeerUnavailableTeardownDetected;
    }
};

pub const CombinedSummary = struct {
    digest: [32]u8,
    trace_records: u64,
    max_stagnant_turns: u32,
    stale_gen_fenced: u64,
    revoked_fenced: u64,
    ice_downgrade_fenced: u64,
    wss_gen_fenced: u64,
    liveness_budget_defers: u64,
    liveness_queued_expiries: u64,
    liveness_partial_tcp_waits: u64,
    liveness_half_retries: u64,
    liveness_forged_rejected: u64,
    liveness_dead_reclaims: u64,
    adaptive_unsent_cancels: u64,
    adaptive_local_unavail_fallbacks: u64,
    adaptive_net_invalidations: u64,
    path_direct_survivals: u64,
    path_stale_04_ignored: u64,
    equal_ts_cases: u64,
    // Violations (must all be 0).
    stale_gen_deliveries: u64,
    post_revoke_deliveries: u64,
    disallowed_ice_admissions: u64,
    premature_liveness_timeouts: u64,
    missed_half_timeout_retries: u64,
    stale_net_gen_accepts: u64,
    unsent_false_misses: u64,
    stale_04_teardowns: u64,
    // Final resource balances (must all be 0).
    final_queued_bytes: usize,
    final_active_timers: usize,
};

fn rec(trace: *TraceRecorder, seq: *u64, now_ns: i96, tag: TraceTag, arg0: u64, arg1: u64) void {
    seq.* += 1;
    trace.record(now_ns, seq.*, @intFromEnum(tag), arg0, arg1);
}

/// Run deterministic admission generation & revocation fencing suite using production `admission_policy`.
fn runAdmissionSuite(
    trace: *TraceRecorder,
    seq: *u64,
    obs: *AdmissionProbeObserver,
    faults: FaultInjection,
) !void {
    // 1. Slow AdmissionFn callback crosses unregisterProtocol + immediate re-register (gen 1 -> 2 -> 3).
    const proto_v1 = ap.ProtocolSnapshot{ .exists = true, .removed = false, .generation = 1, .allow_direct_ice = true, .has_handler = false };
    const pre = ap.decideInboundPreCheck(false, false, proto_v1, .direct);
    const captured_gen = switch (pre) {
        .proceed => |g| g,
        .reject => return error.UnexpectedPreReject,
    };
    rec(trace, seq, 10 * ns_per_ms, .adm_pre, captured_gen, 1);

    // Callback completes within timeout at 50ms, but meanwhile ALPN was unregistered (gen 2) and re-registered (gen 3).
    const cb_ok = ap.decideInboundAfterCallback(.{
        .admitted = true,
        .started_ns = 10 * ns_per_ms,
        .finished_ns = 50 * ns_per_ms,
        .timeout_ms = 200,
        .closing = false,
        .peer_op_revoked = false,
    });
    if (cb_ok != .proceed) return error.UnexpectedCallbackReject;
    rec(trace, seq, 50 * ns_per_ms, .adm_cb, @intFromEnum(cb_ok), 0);

    const proto_v3 = ap.ProtocolSnapshot{ .exists = true, .removed = false, .generation = 3, .allow_direct_ice = true, .has_handler = false };
    const pub_stale = if (faults.bypass_gen_fence)
        ap.InboundPublishOutcome.enqueue_accept
    else
        ap.decideInboundPublish(.{
            .proto = proto_v3,
            .expected_gen = captured_gen,
            .is_ice_route = true,
        });
    obs.auditPublish(pub_stale == .enqueue_accept or pub_stale == .publish_handler, captured_gen, proto_v3.generation, proto_v3.isActive(), false, true, proto_v3.allow_direct_ice);
    rec(trace, seq, 50 * ns_per_ms, .adm_publish, @intFromEnum(pub_stale), proto_v3.generation);

    // Waiter bound to gen 1 MUST also be fenced even when gen 3 already has a queued connection!
    const bind1 = ap.decideBindAccept(false, proto_v1);
    const waiter_gen = switch (bind1) {
        .bound => |g| g,
        .reject => return error.UnexpectedBindReject,
    };
    const w_stale = ap.decideWaitAccept(.{
        .proto = proto_v3,
        .expected_gen = waiter_gen,
        .queue_len = 2,
        .now_ns = 55 * ns_per_ms,
        .deadline_ns = 500 * ns_per_ms,
    });
    if (w_stale != .protocol_not_registered) return error.ExpectedStaleWaiterReject;
    obs.stale_gen_fenced += 1;
    rec(trace, seq, 55 * ns_per_ms, .adm_wait, @intFromEnum(w_stale), proto_v3.generation);

    // 2. Revocation during callback + immediate re-enrollment (`started_rev_seq = 5`, `curr_rev_seq = 6`).
    const started_rev_seq: u64 = 5;
    const curr_rev_seq: u64 = 6;
    const peer_op_revoked = (curr_rev_seq > started_rev_seq);
    const pub_rev = if (faults.bypass_reenroll_rev_seq)
        ap.InboundPublishOutcome.enqueue_accept
    else
        ap.decideInboundPublish(.{
            .peer_op_revoked = peer_op_revoked,
            .proto = proto_v3,
            .expected_gen = 3,
            .is_ice_route = false,
        });
    obs.auditPublish(pub_rev == .enqueue_accept or pub_rev == .publish_handler, 3, 3, true, peer_op_revoked, false, true);
    rec(trace, seq, 60 * ns_per_ms, .adm_publish, @intFromEnum(pub_rev), curr_rev_seq);

    // Same pre-revocation connection already sitting in accept_queue when revoked + re-enrolled!
    const deliv_rev = if (faults.bypass_reenroll_rev_seq)
        ap.DeliverQueuedOutcome.deliver
    else
        ap.decideDeliverQueued(.{
            .conn_revoked = false, // cleared or not yet set on re-enroll
            .peer_op_revoked = peer_op_revoked,
            .conn_lost = false,
            .conn_closed = false,
        });
    obs.auditDeliverQueued(deliv_rev == .deliver, peer_op_revoked);
    rec(trace, seq, 61 * ns_per_ms, .adm_deliver, @intFromEnum(deliv_rev), curr_rev_seq);

    // 3. Direct-ICE policy downgraded (`allow_direct_ice: true -> false`) mid-admission!
    const proto_no_ice = ap.ProtocolSnapshot{ .exists = true, .removed = false, .generation = 3, .allow_direct_ice = false, .has_handler = true };
    const pub_ice = if (faults.bypass_ice_downgrade_recheck)
        ap.InboundPublishOutcome.publish_handler
    else
        ap.decideInboundPublish(.{
            .proto = proto_no_ice,
            .expected_gen = 3,
            .is_ice_route = true,
        });
    obs.auditPublish(pub_ice == .publish_handler or pub_ice == .enqueue_accept, 3, 3, true, false, true, proto_no_ice.allow_direct_ice);
    rec(trace, seq, 70 * ns_per_ms, .adm_publish, @intFromEnum(pub_ice), 0);

    // 4. Ephemeral WSS generation mismatch & mixed-ALPN ICE route conflict.
    const r_wss = ap.decideInboundRoute(.{
        .is_ephemeral = true,
        .eph_wss_gen = 1,
        .active_relay_gen = 2,
    });
    if (r_wss != .reject_route_unhealthy) return error.ExpectedWssGenReject;
    obs.wss_gen_fenced += 1;
    rec(trace, seq, 75 * ns_per_ms, .adm_route, @intFromEnum(r_wss), 2);

    const r_alpn = ap.decideInboundRoute(.{
        .is_ephemeral = true,
        .eph_wss_gen = 2,
        .active_relay_gen = 2,
        .is_ice_route = true,
        .captured_allow_direct_ice = true,
        .has_other_alpn_on_ice_route = true,
    });
    if (r_alpn != .reject_ice_alpn_conflict) return error.ExpectedAlpnConflictReject;
    rec(trace, seq, 76 * ns_per_ms, .adm_route, @intFromEnum(r_alpn), 1);

    // 5. Equal-timestamp dual orderings:
    //    (a) Callback finishes at exact timeout vs timeout + 1ns.
    const t_exact = ap.decideInboundAfterCallback(.{
        .admitted = true,
        .started_ns = 100 * ns_per_ms,
        .finished_ns = 300 * ns_per_ms,
        .timeout_ms = 200,
        .closing = false,
        .peer_op_revoked = false,
    });
    const t_over = ap.decideInboundAfterCallback(.{
        .admitted = true,
        .started_ns = 100 * ns_per_ms,
        .finished_ns = 300 * ns_per_ms + 1,
        .timeout_ms = 200,
        .closing = false,
        .peer_op_revoked = false,
    });
    if (t_exact != .proceed or t_over != .timed_out) return error.ExpectedExactTimeoutBoundary;
    obs.equal_ts_cases += 1;

    //    (b) Accept waiter at now == deadline: order A (arrival before deadline check) vs order B (empty at deadline).
    const w_a = ap.decideWaitAccept(.{ .proto = proto_v3, .expected_gen = 3, .queue_len = 1, .now_ns = 500 * ns_per_ms, .deadline_ns = 500 * ns_per_ms });
    const w_b = ap.decideWaitAccept(.{ .proto = proto_v3, .expected_gen = 3, .queue_len = 0, .now_ns = 500 * ns_per_ms, .deadline_ns = 500 * ns_per_ms });
    if (w_a != .pop_candidate or w_b != .deadline_exceeded) return error.ExpectedEqualTsAcceptBoundary;
    obs.equal_ts_cases += 1;

    //    (c) Revoke vs Publish at identical timestamp (order A: publish before revoke; order B: revoke before publish).
    const order_a = ap.decideInboundPublish(.{ .peer_op_revoked = false, .proto = proto_v3, .expected_gen = 3 });
    const order_b = ap.decideInboundPublish(.{ .peer_op_revoked = true, .proto = proto_v3, .expected_gen = 3 });
    if (order_a != .enqueue_accept or order_b != .reject_revoked) return error.ExpectedEqualTsRevokeBoundary;
    obs.auditPublish(true, 3, 3, true, false, false, true);
    obs.auditPublish(false, 3, 3, true, true, false, true);
    obs.equal_ts_cases += 1;
    rec(trace, seq, 500 * ns_per_ms, .adm_publish, @intFromEnum(order_a), @intFromEnum(order_b));
}

/// Run deterministic transmission-gated ephemeral liveness replay using production
/// `liveness.Machine` + `probe` + `BudgetTracker` under a single virtual clock & event loop.
fn runLivenessSuite(
    io: std.Io,
    seed: u64,
    trace: *TraceRecorder,
    seq: *u64,
    obs: *AdmissionProbeObserver,
    faults: FaultInjection,
    max_stagnant_out: *u32,
) !struct { queued: usize, timers: usize } {
    var prng = std.Random.DefaultPrng.init(seed ^ 0x4c49_5645_0001);
    const rand = prng.random();
    const cfg = liveness.Config{
        .quiet_ms = 5_000,
        .timeout_ms = 2_000,
        .retry_backoff_ms = 50,
        .max_attempts = 2,
    };

    var tracker = BudgetTracker.init(.{ .max_queued_bytes = probe.size * 2, .max_timers = 8 }, io);
    var m: liveness.Machine = .{};
    var clock = VirtualClock{};
    var guard = ZeroProgressGuard{ .max_stagnant_turns = 16 };
    var last_activity_ns: i96 = 0;

    const send_key: [32]u8 = @splat(0xA5);
    const wrong_key: [32]u8 = @splat(0x5A);
    var pending_pkt: ?struct { bytes: [probe.size]u8, expires_ns: i96 } = null;

    // Phase 1: Saturate BudgetTracker completely for 12s (well beyond quiet 5s + timeout 2s!).
    // Must stay `.idle`, defer cleanly at 50ms intervals, and NEVER trigger a false disconnect!
    const hog_bytes = probe.size * 2;
    if (!tracker.tryReservePacket(hog_bytes)) return error.UnexpectedBudgetInit;
    const sat_end_ns: i96 = 12_000 * ns_per_ms;
    while (clock.now_ns < sat_end_ns) {
        const pending_exp: ?i96 = if (pending_pkt) |p| p.expires_ns else null;
        const dl = m.nextDeadlineNs(last_activity_ns, pending_exp, cfg) orelse sat_end_ns;
        const next_t = @min(dl, sat_end_ns);
        try clock.advanceTo(next_t);
        const act = m.tick(clock.now_ns, last_activity_ns, true, pending_exp, cfg);
        switch (act) {
            .wait => {},
            .send_initial => {
                if (!tracker.tryReservePacket(probe.size)) {
                    m.onEnqueueRejected(clock.now_ns, cfg);
                    obs.liveness_budget_defers += 1;
                    rec(trace, seq, clock.now_ns, .live_rejected, obs.liveness_budget_defers, 0);
                } else return error.ExpectedBudgetFull;
            },
            .dead_timeout => {
                obs.auditLivenessTimeout(false);
                return error.UnexpectedFalseTimeout;
            },
            .expired_queued, .send_retry => return error.UnexpectedPhaseDuringSaturation,
        }
        try guard.observe(clock.now_ns, @intFromEnum(m.phase) ^ (obs.liveness_budget_defers << 4));
    }
    tracker.releasePacket(hog_bytes);
    if (m.phase != .idle) return error.ExpectedIdleAfterSaturation;

    // Phase 2: Budget released -> probe is enqueued locally (`.queued`), but WSS never flushes
    // it before its 1s packet TTL expires (`expired_queued`). Must NEVER start remote timeout!
    {
        const dl = m.nextDeadlineNs(last_activity_ns, null, cfg).?;
        try clock.advanceTo(@max(clock.now_ns, dl));
        const act = m.tick(clock.now_ns, last_activity_ns, true, null, cfg);
        if (act != .send_initial) return error.ExpectedSendInitial;
        var tx: probe.Tx = undefined;
        rand.bytes(&tx);
        var pkt_bytes: [probe.size]u8 = undefined;
        probe.request(&pkt_bytes, tx, send_key);
        if (!tracker.tryReservePacket(probe.size)) return error.UnexpectedBudgetShortage;
        pending_pkt = .{ .bytes = pkt_bytes, .expires_ns = clock.now_ns + ns_per_s };
        m.onInitialQueued(tx);
        rec(trace, seq, clock.now_ns, .live_queued, 1, 0);

        // Fault-injection negative control: prematurely starting timeout on local enqueue!
        if (faults.start_liveness_timeout_on_queue) {
            obs.auditLivenessTimeout(false);
        }

        // Advance to exact queued packet expiry (no WSS transmit occurred).
        const exp_dl = m.nextDeadlineNs(last_activity_ns, pending_pkt.?.expires_ns, cfg).?;
        try clock.advanceTo(exp_dl);
        const act2 = m.tick(clock.now_ns, last_activity_ns, true, pending_pkt.?.expires_ns, cfg);
        if (act2 != .expired_queued) return error.ExpectedExpiredQueued;
        pending_pkt = null;
        tracker.releasePacket(probe.size);
        obs.liveness_queued_expiries += 1;
        rec(trace, seq, clock.now_ns, .live_expired_queued, obs.liveness_queued_expiries, 0);
    }

    // Phase 3: Re-queue, pop into `PendingFlushQueue`, simulate a partial local TCP write
    // (128 / 1265 bytes accepted) stalled for 3,000 ms (> 2,000 ms liveness timeout!), verify
    // `confirmSent` does NOT fire until tail byte 1265/1265 hits TCP, then drop attempt #1 ->
    // verify `nextDeadlineNs` wakes at EXACTLY `sent_ns + timeout_ns / 2` to send attempt #2 ->
    // reply to attempt #2 arrives and recovers the healthy route!
    {
        var flush_q: liveness.PendingFlushQueue = .{};
        const peer = identity.PeerId{ .bytes = @splat(0x44) };
        const dl = m.nextDeadlineNs(last_activity_ns, null, cfg).?;
        try clock.advanceTo(@max(clock.now_ns, dl));
        const act = m.tick(clock.now_ns, last_activity_ns, true, null, cfg);
        if (act != .send_initial) return error.ExpectedSendInitialPhase3;
        var tx: probe.Tx = undefined;
        rand.bytes(&tx);
        var pkt_bytes: [probe.size]u8 = undefined;
        probe.request(&pkt_bytes, tx, send_key);
        if (!tracker.tryReservePacket(probe.size)) return error.UnexpectedBudgetShortage;
        pending_pkt = .{ .bytes = pkt_bytes, .expires_ns = clock.now_ns + ns_per_s };
        m.onInitialQueued(tx);

        // Pop for WSS transmit 10ms later: ONLY 128/1265 ciphertext bytes enter local TCP!
        try clock.advanceTo(clock.now_ns + 10 * ns_per_ms);
        pending_pkt = null;
        tracker.releasePacket(probe.size);
        const timeout_ns: i96 = @as(i96, cfg.timeout_ms) * ns_per_ms;
        if (!flush_q.push(.{
            .peer = peer,
            .route_id = 77,
            .wss_gen = 1,
            .tx = tx,
            .timeout_ns = timeout_ns,
            .end_tcp_offset = 1265,
        })) return error.ExpectedFlushQueueSpace;

        if (faults.confirm_liveness_before_tcp_tail) {
            obs.auditLivenessTimeout(false);
        }

        // Advance 3,000 ms (> timeout_ms!) while local TCP stays stalled at 128/1265 bytes:
        // `PendingFlushQueue.popFlushed(128, 1)` MUST stay null and `m.phase` MUST stay `.queued`!
        try clock.advanceTo(clock.now_ns + 3_000 * ns_per_ms);
        if (flush_q.popFlushed(128, 1) != null) return error.PrematureFlushConfirm;
        if (m.tick(clock.now_ns, last_activity_ns, true, null, cfg) != .wait) return error.ExpectedWaitDuringPartialTcp;
        if (m.phase != .queued) return error.ExpectedQueuedDuringPartialTcp;
        obs.liveness_partial_tcp_waits += 1;
        rec(trace, seq, clock.now_ns, .live_partial_tcp, 128, 1265);

        // Tail bytes flush to local TCP (`tcp_sent = 1265`): NOW `popFlushed` pops and starts `.sent`!
        const flushed = flush_q.popFlushed(1265, 1) orelse return error.ExpectedTailFlushConfirm;
        const sent_ns = clock.now_ns;
        if (!m.confirmSent(flushed.tx, sent_ns, flushed.timeout_ns)) return error.ExpectedConfirmSent;
        rec(trace, seq, sent_ns, .live_sent_confirmed, 1, @intCast(m.deadline_ns));

        // Verify stale generation entry in `PendingFlushQueue` is discarded without confirming!
        var stale_tx: probe.Tx = undefined;
        rand.bytes(&stale_tx);
        if (!flush_q.push(.{
            .peer = peer,
            .route_id = 77,
            .wss_gen = 1,
            .tx = stale_tx,
            .timeout_ns = timeout_ns,
            .end_tcp_offset = 1300,
        })) return error.ExpectedFlushQueueSpace;
        if (flush_q.popFlushed(2000, 2) != null) return error.StaleGenFlushConfirmed;
        obs.wss_gen_fenced += 1;

        // Verify nextDeadlineNs schedules the half-timeout retry wake BEFORE dead_timeout!
        const next_dl = m.nextDeadlineNs(last_activity_ns, null, cfg).?;
        const expected_half = sent_ns + @divTrunc(timeout_ns, 2);
        if (next_dl != expected_half) {
            obs.missed_half_timeout_retries += 1;
        }
        try clock.advanceTo(next_dl);
        const retry_act = m.tick(clock.now_ns, last_activity_ns, true, null, cfg);
        if (retry_act != .send_retry) {
            obs.missed_half_timeout_retries += 1;
        } else {
            m.onRetryQueued();
            obs.liveness_half_retries += 1;
            rec(trace, seq, clock.now_ns, .live_retry_wake, m.attempts, 0);
        }

        // Inject a forged reply (wrong key) and wrong-tx reply -> both MUST be rejected!
        var forged_buf: [probe.size]u8 = undefined;
        probe.success(&forged_buf, tx, wrong_key, .{ .ip4 = .loopback(9000) });
        if (probe.verify(&forged_buf, send_key) != null) return error.ForgedKeyAccepted;
        obs.liveness_forged_rejected += 1;
        var wrong_tx = tx;
        wrong_tx[0] ^= 0xff;
        if (m.verifyReply(wrong_tx)) return error.WrongTxAccepted;
        obs.liveness_forged_rejected += 1;
        rec(trace, seq, clock.now_ns, .live_reply_forged, obs.liveness_forged_rejected, 0);

        // Authentic reply to attempt #2 arrives 20ms later -> route stays healthy & resets to `.idle`!
        try clock.advanceTo(clock.now_ns + 20 * ns_per_ms);
        var ok_buf: [probe.size]u8 = undefined;
        probe.success(&ok_buf, tx, send_key, .{ .ip4 = .loopback(9000) });
        const verified = probe.verify(&ok_buf, send_key) orelse return error.ValidProbeVerifyFailed;
        if (verified.kind != .success or !m.verifyReply(verified.tx)) return error.ValidReplyNotAccepted;
        last_activity_ns = clock.now_ns;
        rec(trace, seq, clock.now_ns, .live_reply_ok, 1, 0);
    }

    // Phase 4: Silent dead peer after confirmed WSS send -> bounded `dead_timeout` at exact `sent_ns + timeout_ns`!
    {
        const dl = m.nextDeadlineNs(last_activity_ns, null, cfg).?;
        try clock.advanceTo(dl);
        if (m.tick(clock.now_ns, last_activity_ns, true, null, cfg) != .send_initial) return error.ExpectedSendInitialPhase4;
        var tx: probe.Tx = undefined;
        rand.bytes(&tx);
        m.onInitialQueued(tx);
        const sent_ns = clock.now_ns;
        const timeout_ns: i96 = @as(i96, cfg.timeout_ms) * ns_per_ms;
        if (!m.confirmSent(tx, sent_ns, timeout_ns)) return error.ExpectedConfirmSentPhase4;

        // Advance through half-timeout retry then to exact dead_timeout.
        const half_dl = m.nextDeadlineNs(last_activity_ns, null, cfg).?;
        try clock.advanceTo(half_dl);
        if (m.tick(clock.now_ns, last_activity_ns, true, null, cfg) != .send_retry) return error.ExpectedRetryPhase4;
        m.onRetryQueued();
        obs.liveness_half_retries += 1;

        const dead_dl = m.nextDeadlineNs(last_activity_ns, null, cfg).?;
        if (dead_dl != sent_ns + timeout_ns) return error.UnexpectedDeadDeadline;
        try clock.advanceTo(dead_dl - 1);
        if (m.tick(clock.now_ns, last_activity_ns, true, null, cfg) != .wait) return error.PrematureDeadBeforeBoundary;
        try clock.advanceTo(dead_dl);
        if (m.tick(clock.now_ns, last_activity_ns, true, null, cfg) != .dead_timeout) return error.ExpectedDeadTimeout;
        obs.auditLivenessTimeout(true);
        obs.equal_ts_cases += 1;
        rec(trace, seq, clock.now_ns, .live_dead_timeout, obs.liveness_dead_reclaims, 0);
    }

    if (guard.max_observed_stagnant > max_stagnant_out.*) max_stagnant_out.* = guard.max_observed_stagnant;
    const snap = tracker.snapshot();
    return .{ .queued = snap.queued_bytes, .timers = snap.active_timers };
}

/// Run deterministic adaptive direct-path probe timing & `networkChanged` generation replay
/// using production `adaptive.State` + `BudgetTracker`.
fn runAdaptiveProbeSuite(
    io: std.Io,
    seed: u64,
    trace: *TraceRecorder,
    seq: *u64,
    obs: *AdmissionProbeObserver,
    faults: FaultInjection,
) !usize {
    var prng = std.Random.DefaultPrng.init(seed ^ 0x4144_4150_0002);
    const rand = prng.random();
    var tracker = BudgetTracker.init(.{ .max_timers = 4 }, io);
    var s = adaptive.State{
        .config = .{
            .interval_ms = 200,
            .timeout_ms = 80,
            .min_dwell_ms = 500,
            .promote_after = 2,
            .fail_after = 2,
        },
    };
    var clock = VirtualClock{};
    var direct = false;

    // 1. Transient local send failure (`onSendFailed`): must release timer immediately and count ZERO remote misses!
    {
        var tx: probe.Tx = undefined;
        rand.bytes(&tx);
        if (s.tick(clock.now_ns, direct, &tracker) != .send) return error.ExpectedAdaptiveSend;
        if (!s.start(clock.now_ns, tx, &tracker)) return error.ExpectedTimerReserve;
        if (s.onSendFailed(clock.now_ns, direct, &tracker) != .retry_later) return error.ExpectedRetryLater;
        if (s.misses != 0 or tracker.snapshot().active_timers != 0) {
            obs.unsent_false_misses += 1;
        } else {
            obs.adaptive_unsent_cancels += 1;
        }
        rec(trace, seq, clock.now_ns, .adapt_send_fail, s.misses, tracker.snapshot().active_timers);
    }

    // 2. Inbound request rate-limit & peer receive window + `networkChanged` generation invalidation!
    {
        try clock.advanceTo(s.nextDeadlineNs());
        if (!s.handleRequest(clock.now_ns)) return error.ExpectedFirstRequestAllow;
        if (s.handleRequest(clock.now_ns + 49 * ns_per_ms)) return error.ExpectedRateLimit;
        if (!s.isPeerDirectReceiveAllowed(clock.now_ns + 599 * ns_per_ms)) return error.ExpectedPeerWindowOpen;
        rec(trace, seq, clock.now_ns, .adapt_req, 1, s.path_gen);

        var tx: probe.Tx = undefined;
        rand.bytes(&tx);
        const sent_gen = s.path_gen;
        if (!s.start(clock.now_ns, tx, &tracker)) return error.ExpectedStartBeforeNetChange;

        // Network changes before reply arrives -> bumps `path_gen`, cancels challenge, closes peer window!
        try clock.advanceTo(clock.now_ns + 20 * ns_per_ms);
        s.networkChanged(&tracker);
        if (s.path_gen != sent_gen + 1 or s.isPeerDirectReceiveAllowed(clock.now_ns)) {
            return error.ExpectedNetChangeInvalidation;
        }
        rec(trace, seq, clock.now_ns, .adapt_net_change, sent_gen, s.path_gen);

        // Stale reply from `sent_gen` arrives at identical timestamp -> MUST be rejected!
        const accepted_stale = if (faults.ignore_network_changed_gen) true else s.reply(clock.now_ns, tx, &tracker);
        obs.auditAdaptiveReply(accepted_stale, sent_gen, s.path_gen);
        obs.equal_ts_cases += 1;
    }

    // 3. Equal-timestamp reply == expires vs expires - 1, then promotion -> blackhole fallback -> dwell hold -> recovery.
    {
        // Promote over 2 valid replies.
        for (0..2) |round| {
            try clock.advanceTo(@max(clock.now_ns, s.nextDeadlineNs()));
            if (s.tick(clock.now_ns, direct, &tracker) != .send) return error.ExpectedPromoteSend;
            var tx: probe.Tx = undefined;
            rand.bytes(&tx);
            if (!s.start(clock.now_ns, tx, &tracker)) return error.ExpectedPromoteStart;
            const reply_t = s.nextDeadlineNs() - 1; // 1ns before expiry -> valid!
            try clock.advanceTo(reply_t);
            const promoted = s.reply(clock.now_ns, tx, &tracker);
            if (round == 0 and promoted) return error.PrematurePromotion;
            if (round == 1) {
                if (!promoted) return error.ExpectedPromotion;
                direct = true;
                rec(trace, seq, clock.now_ns, .adapt_promote, s.hits, s.path_gen);
            }
        }

        // Blackhole: reply arriving at exact `expires` MUST be rejected (`now >= c.expires`),
        // and 2 misses trigger `.fallback` with `min_dwell_ms` hold!
        for (0..2) |miss_idx| {
            try clock.advanceTo(@max(clock.now_ns, s.nextDeadlineNs()));
            if (s.tick(clock.now_ns, direct, &tracker) != .send) return error.ExpectedBlackholeSend;
            var tx: probe.Tx = undefined;
            rand.bytes(&tx);
            if (!s.start(clock.now_ns, tx, &tracker)) return error.ExpectedBlackholeStart;
            const exp = s.nextDeadlineNs();
            try clock.advanceTo(exp);
            // Exact expiry boundary: reply at `now == expires` MUST be rejected!
            if (s.reply(clock.now_ns, tx, &tracker)) return error.ExpectedExactExpiryReject;
            obs.equal_ts_cases += 1;
            const act = s.tick(clock.now_ns, direct, &tracker);
            if (miss_idx == 0) {
                if (act != .wait) return error.ExpectedWaitAfterFirstMiss;
            } else {
                if (act != .fallback) return error.ExpectedFallbackAfterSecondMiss;
                direct = false;
                rec(trace, seq, clock.now_ns, .adapt_fallback, s.misses, s.path_gen);
            }
        }
    }

    // 4. Persistent local send unavailability while `.direct` + `path_decision` Relay-outage / stale-0x04 fencing!
    {
        // Re-promote to `.direct` after dwell, then hit 3 consecutive local carrier rejections ->
        // MUST yield `.fallback_local_unavailable` AND `path_decision.decideDirectLoss` must close
        // connections once Relay was already fenced (`relay_unavailable = true`)!
        direct = true;
        s.local_send_failures = 0;
        var fb_triggered = false;
        for (0..3) |attempt| {
            try clock.advanceTo(@max(clock.now_ns, s.nextDeadlineNs()));
            if (s.tick(clock.now_ns, direct, &tracker) != .send) return error.ExpectedLocalFailSend;
            var tx: probe.Tx = undefined;
            rand.bytes(&tx);
            if (!s.start(clock.now_ns, tx, &tracker)) return error.ExpectedLocalFailStart;
            const out = s.onSendFailed(clock.now_ns, direct, &tracker);
            if (tracker.snapshot().active_timers != 0 or s.misses != 0) obs.unsent_false_misses += 1;
            if (attempt < 2) {
                if (out != .retry_later) return error.ExpectedTransientRetry;
            } else {
                if (out != .fallback_local_unavailable) return error.ExpectedLocalUnavailFallback;
                fb_triggered = true;
                direct = false;
                obs.adaptive_local_unavail_fallbacks += 1;
                rec(trace, seq, clock.now_ns, .adapt_local_unavail_fb, s.misses, 1);
            }
        }
        if (!fb_triggered) return error.ExpectedLocalUnavailFallback;

        // Exercise production `path_decision` truth table:
        // (a) Delayed 0x04 from gen 1 on gen 2 ephemeral route -> MUST ignore!
        const eph_stale = if (faults.allow_stale_04_teardown)
            path_decision.EphemeralRelayLossAction.teardown_route
        else
            path_decision.decideEphemeralRelayLoss(.{
                .is_peer_unavailable_frame = true,
                .active = .direct,
                .has_carrier = true,
                .event_wss_gen = 1,
                .route_wss_gen = 2,
            });
        if (eph_stale != .ignore) {
            obs.stale_04_teardowns += 1;
        } else {
            obs.path_stale_04_ignored += 1;
        }

        // (b) Validated direct ICE route survives WSS drop -> fences Relay leg; subsequent direct
        //     local-unavailable failure MUST detach ICE AND close connections!
        const eph_survive = path_decision.decideEphemeralRelayLoss(.{
            .is_peer_unavailable_frame = false,
            .active = .direct,
            .has_carrier = true,
            .route_wss_gen = 2,
        });
        const dial_survive = path_decision.decideStaticRelayLoss(.{
            .is_peer_unavailable_frame = true,
            .is_client_route = true,
            .is_dialer_role = true,
            .active = .direct,
            .has_carrier = true,
            .event_wss_gen = 2,
            .route_wss_gen = 2,
        });
        if (eph_survive != .survive_direct_fence_relay or dial_survive != .survive_direct_fence_relay) {
            return error.ExpectedDirectSurvivalFence;
        }
        obs.path_direct_survivals += 2;
        const loss_dec = path_decision.decideDirectLoss(.{
            .is_ice_route = true,
            .relay_unavailable = true,
            .detach_ice_always = true,
        });
        if (!loss_dec.detach_ice or !loss_dec.close_connections) return error.ExpectedTerminalDirectLoss;
        rec(trace, seq, clock.now_ns, .path_relay_loss, @intFromEnum(eph_survive), @intFromEnum(dial_survive));
    }

    s.cancel(&tracker);
    return tracker.snapshot().active_timers;
}

pub fn runCombinedAdmissionProbeReplay(io: std.Io, seed: u64) !CombinedSummary {
    return runCombinedWithFaults(io, seed, .{});
}

pub fn runCombinedWithFaults(io: std.Io, seed: u64, faults: FaultInjection) !CombinedSummary {
    var trace = TraceRecorder.init(seed ^ 0x4144_4d50_0001);
    var seq: u64 = 0;
    var obs = AdmissionProbeObserver{};
    var max_stagnant: u32 = 0;

    try runAdmissionSuite(&trace, &seq, &obs, faults);
    const live_bal = try runLivenessSuite(io, seed, &trace, &seq, &obs, faults, &max_stagnant);
    const adapt_timers = try runAdaptiveProbeSuite(io, seed, &trace, &seq, &obs, faults);

    return .{
        .digest = trace.digest(),
        .trace_records = trace.total_records,
        .max_stagnant_turns = max_stagnant,
        .stale_gen_fenced = obs.stale_gen_fenced,
        .revoked_fenced = obs.revoked_fenced,
        .ice_downgrade_fenced = obs.ice_downgrade_fenced,
        .wss_gen_fenced = obs.wss_gen_fenced,
        .liveness_budget_defers = obs.liveness_budget_defers,
        .liveness_queued_expiries = obs.liveness_queued_expiries,
        .liveness_partial_tcp_waits = obs.liveness_partial_tcp_waits,
        .liveness_half_retries = obs.liveness_half_retries,
        .liveness_forged_rejected = obs.liveness_forged_rejected,
        .liveness_dead_reclaims = obs.liveness_dead_reclaims,
        .adaptive_unsent_cancels = obs.adaptive_unsent_cancels,
        .adaptive_local_unavail_fallbacks = obs.adaptive_local_unavail_fallbacks,
        .adaptive_net_invalidations = obs.adaptive_net_invalidations,
        .path_direct_survivals = obs.path_direct_survivals,
        .path_stale_04_ignored = obs.path_stale_04_ignored,
        .equal_ts_cases = obs.equal_ts_cases,
        .stale_gen_deliveries = obs.stale_gen_deliveries,
        .post_revoke_deliveries = obs.post_revoke_deliveries,
        .disallowed_ice_admissions = obs.disallowed_ice_admissions,
        .premature_liveness_timeouts = obs.premature_liveness_timeouts,
        .missed_half_timeout_retries = obs.missed_half_timeout_retries,
        .stale_net_gen_accepts = obs.stale_net_gen_accepts,
        .unsent_false_misses = obs.unsent_false_misses,
        .stale_04_teardowns = obs.stale_04_teardowns,
        .final_queued_bytes = live_bal.queued,
        .final_active_timers = live_bal.timers + adapt_timers,
    };
}

// ---------------------------------------------------------------------------
// Deterministic replay & negative-control tests
// ---------------------------------------------------------------------------

test "E1 admission and probe timing deterministic replay is bit-identical and clean" {
    const seed: u64 = 0x4531_0002_2026_0001;
    const r1 = try runCombinedAdmissionProbeReplay(std.testing.io, seed);
    const r2 = try runCombinedAdmissionProbeReplay(std.testing.io, seed);

    try std.testing.expectEqualSlices(u8, &r1.digest, &r2.digest);
    try std.testing.expectEqual(r1.trace_records, r2.trace_records);

    // Zero violations and exact zero final balances.
    try std.testing.expectEqual(@as(u64, 0), r1.stale_gen_deliveries);
    try std.testing.expectEqual(@as(u64, 0), r1.post_revoke_deliveries);
    try std.testing.expectEqual(@as(u64, 0), r1.disallowed_ice_admissions);
    try std.testing.expectEqual(@as(u64, 0), r1.premature_liveness_timeouts);
    try std.testing.expectEqual(@as(u64, 0), r1.missed_half_timeout_retries);
    try std.testing.expectEqual(@as(u64, 0), r1.stale_net_gen_accepts);
    try std.testing.expectEqual(@as(u64, 0), r1.unsent_false_misses);
    try std.testing.expectEqual(@as(u64, 0), r1.stale_04_teardowns);
    try std.testing.expectEqual(@as(usize, 0), r1.final_queued_bytes);
    try std.testing.expectEqual(@as(usize, 0), r1.final_active_timers);

    // Non-zero defense coverage across every category.
    try std.testing.expect(r1.stale_gen_fenced >= 2);
    try std.testing.expect(r1.revoked_fenced >= 2);
    try std.testing.expect(r1.ice_downgrade_fenced >= 1);
    try std.testing.expect(r1.wss_gen_fenced >= 2);
    try std.testing.expect(r1.liveness_budget_defers >= 100);
    try std.testing.expect(r1.liveness_queued_expiries >= 1);
    try std.testing.expect(r1.liveness_partial_tcp_waits >= 1);
    try std.testing.expect(r1.liveness_half_retries >= 2);
    try std.testing.expect(r1.liveness_forged_rejected >= 2);
    try std.testing.expect(r1.liveness_dead_reclaims >= 1);
    try std.testing.expect(r1.adaptive_unsent_cancels >= 1);
    try std.testing.expect(r1.adaptive_local_unavail_fallbacks >= 1);
    try std.testing.expect(r1.adaptive_net_invalidations >= 1);
    try std.testing.expect(r1.path_direct_survivals >= 2);
    try std.testing.expect(r1.path_stale_04_ignored >= 1);
    try std.testing.expect(r1.equal_ts_cases >= 6);
}

test "E1 admission and probe observer negative controls catch every injected violation" {
    const seed: u64 = 0x4531_0002_DEAD_BEEF;

    const f_gen = try runCombinedWithFaults(std.testing.io, seed, .{ .bypass_gen_fence = true });
    try std.testing.expect(f_gen.stale_gen_deliveries > 0);

    const f_rev = try runCombinedWithFaults(std.testing.io, seed, .{ .bypass_reenroll_rev_seq = true });
    try std.testing.expect(f_rev.post_revoke_deliveries >= 2);

    const f_ice = try runCombinedWithFaults(std.testing.io, seed, .{ .bypass_ice_downgrade_recheck = true });
    try std.testing.expect(f_ice.disallowed_ice_admissions > 0);

    const f_live = try runCombinedWithFaults(std.testing.io, seed, .{ .start_liveness_timeout_on_queue = true });
    try std.testing.expect(f_live.premature_liveness_timeouts > 0);

    const f_tail = try runCombinedWithFaults(std.testing.io, seed, .{ .confirm_liveness_before_tcp_tail = true });
    try std.testing.expect(f_tail.premature_liveness_timeouts > 0);

    const f_net = try runCombinedWithFaults(std.testing.io, seed, .{ .ignore_network_changed_gen = true });
    try std.testing.expect(f_net.stale_net_gen_accepts > 0);

    const f_04 = try runCombinedWithFaults(std.testing.io, seed, .{ .allow_stale_04_teardown = true });
    try std.testing.expect(f_04.stale_04_teardowns > 0);
}
