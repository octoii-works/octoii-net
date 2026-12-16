//! RFC-0009 S3 First Reproducible Slice: Deterministic Virtual-Clock Driver & Replay
//! over Production `recovery.Machine`, `adaptive.State`, `probe`, `ws`, and `BudgetTracker`.
//!
//! ## Production vs. Simulated Boundary
//! - **Production Logic Layer (executed directly, zero duplicate state machines)**:
//!   - `routing/recovery.zig` (`Machine`, `Policy`, `Status`, `Action`, `Step`, `retryable`)
//!   - `routing/adaptive.zig` (`State`, `Config`, `Action`, `Reason`)
//!   - `routing/probe.zig` (`request`, `success`, `verify`, `isProbe`, 1,200 B HMAC-SHA256 probes)
//!   - `transport/ws.zig` (`encodeSendMessage`, `decodeRelayMessage`, `octoii-relay.v1` framing)
//!   - `runtime/budget.zig` (`BudgetTracker`, `Limits`, worker/timer/packet reservations)
//!   - `identity.zig` (`Identity`, `PeerId`)
//! - **Simulated Harness & Audit Observer Layer (explicitly outside production logic)**:
//!   - `VirtualClock`, bounded `(time_ns, seq)` `EventQueue`, `SimLink` (loss, variable delay,
//!     reordering, duplication, blackholes), simulated off-Reactor registration completion
//!     latency, simulated worker/timer saturation toggles, simulated OS suspend/resume,
//!     structured `octoii-relay.v1` test-application payload envelope (`req_id`, `send_generation`,
//!     `tx_seq`), and `RecoveryObserver` (an independent audit observer that inspects actual
//!     emitted/accepted records against generation, revocation epoch, and approved identity).
const std = @import("std");
const engine = @import("engine.zig");
const recovery = @import("../routing/recovery.zig");
const adaptive = @import("../routing/adaptive.zig");
const probe = @import("../routing/probe.zig");
const ws = @import("../transport/ws.zig");
const budget = @import("../runtime/budget.zig");
const identity = @import("../identity.zig");

const VirtualClock = engine.VirtualClock;
const TraceRecorder = engine.TraceRecorder;
const ZeroProgressGuard = engine.ZeroProgressGuard;
const SimLink = engine.SimLink;
const LinkProfile = engine.LinkProfile;

pub const ns_per_ms = engine.ns_per_ms;
pub const ns_per_s = engine.ns_per_s;
pub const ns_per_min = engine.ns_per_min;
pub const ns_per_hour = engine.ns_per_hour;
pub const ns_per_day = engine.ns_per_day;

pub const TraceTag = enum(u16) {
    init = 1,
    link_lost = 2,
    network_changed = 3,
    backoff_deadline = 4,
    start_attempt = 5,
    dispatch_failed = 6,
    attempt_succeeded = 7,
    attempt_failed = 8,
    install_client = 9,
    discard_client = 10,
    backoff_timer_unavail = 11,
    suspend_resume = 12,
    probe_sent = 13,
    probe_reply_recv = 14,
    probe_promoted = 15,
    probe_fallback = 16,
    probe_forged_rejected = 17,
    relay_frame_delivered = 18,
    app_request_sent = 19,
    app_request_failed_no_replay = 20,
    peer_revoked = 21,
    shutdown = 22,
    peer_reenrolled = 23,
    stale_relay_frame_dropped = 24,
    revoked_frame_fenced = 25,
    wrong_identity_rejected = 26,
    link_duplicate_dropped = 27,
    observer_violation = 28,
};

/// 25-byte test-application payload carried inside real `octoii-relay.v1` (`ws`) frames so
/// receivers and the independent observer can verify exact `(req_id, send_generation, tx_seq)`
/// and distinguish link-level wire duplicates (same `tx_seq`) from application replays (new `tx_seq`).
const app_payload_len: usize = 25;
const wire_frame_cap: usize = 96;

const AppEnvelope = struct {
    req_id: u64,
    send_generation: u64,
    tx_seq: u64,
    payload_byte: u8,

    fn encode(self: AppEnvelope) [app_payload_len]u8 {
        var out: [app_payload_len]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], self.req_id, .little);
        std.mem.writeInt(u64, out[8..16], self.send_generation, .little);
        std.mem.writeInt(u64, out[16..24], self.tx_seq, .little);
        out[24] = self.payload_byte;
        return out;
    }

    fn decode(bytes: []const u8) !AppEnvelope {
        if (bytes.len != app_payload_len) return error.InvalidAppPayload;
        return .{
            .req_id = std.mem.readInt(u64, bytes[0..8], .little),
            .send_generation = std.mem.readInt(u64, bytes[8..16], .little),
            .tx_seq = std.mem.readInt(u64, bytes[16..24], .little),
            .payload_byte = bytes[24],
        };
    }
};

/// Explicit negative-control fault toggles (all `false` in normal simulation).
/// Used ONLY by negative-control tests to prove `RecoveryObserver` actually fails
/// when a receiver or sender violates an invariant.
pub const FaultInjection = struct {
    bypass_generation_fence: bool = false,
    bypass_revocation_fence: bool = false,
    bypass_identity_check: bool = false,
};

/// Independent Simulation-Layer Audit Observer.
///
/// Observes raw sender emissions, link losses, generation installs, peer revocation/re-enroll
/// epochs, and ACTUAL receiver-accepted deliveries without sharing receiver gate logic.
/// Proves that `app_requests_replayed`, `post_revoke_deliveries`, `wrong_identity_deliveries`,
/// `cross_gen_misdeliveries`, and `duplicate_app_deliveries` are computed from real traffic
/// rather than hardcoded zeros.
pub const RecoveryObserver = struct {
    // The CLI accepts up to 365 days, with at most six application requests per day.
    pub const max_audited_reqs = 365 * 6;

    const SentReqAudit = struct {
        used: bool = false,
        req_id: u64 = 0,
        first_tx_seq: u64 = 0,
        last_tx_seq: u64 = 0,
        tx_count: u32 = 0,
        send_generation: u64 = 0,
        origin_revoke_epoch: u64 = 0,
        delivered_count: u32 = 0,
        failed_lost: bool = false,
    };

    approved_peer: identity.PeerId,
    active_generation: u64 = 0,
    peer_revoked: bool = false,
    revoke_epoch: u64 = 0,
    sent_reqs: [max_audited_reqs]SentReqAudit = @splat(.{}),
    audit_overflow: bool = false,

    // Real audited violation counters (MUST all be 0 on healthy runs; proven non-zero by negative controls).
    app_requests_replayed: u64 = 0,
    post_revoke_deliveries: u64 = 0,
    wrong_identity_deliveries: u64 = 0,
    cross_gen_misdeliveries: u64 = 0,
    duplicate_app_deliveries: u64 = 0,
    identity_preserved: bool = true,

    // Audited activity counters (proving real coverage rather than vacuous pass).
    audited_emits: u64 = 0,
    audited_accepts: u64 = 0,

    pub fn init(approved_peer: identity.PeerId) RecoveryObserver {
        return .{ .approved_peer = approved_peer };
    }

    fn findReq(self: *RecoveryObserver, req_id: u64) ?*SentReqAudit {
        for (&self.sent_reqs) |*r| {
            if (r.used and r.req_id == req_id) return r;
        }
        return null;
    }

    /// Record an actual sender-level transmission of `req_id` with a fresh `tx_seq`.
    /// Link-level wire duplicates copy the same `tx_seq` without calling `observeEmit`.
    pub fn observeEmit(
        self: *RecoveryObserver,
        req_id: u64,
        tx_seq: u64,
        send_gen: u64,
        origin_revoke_epoch: u64,
    ) void {
        self.audited_emits += 1;
        if (self.findReq(req_id)) |existing| {
            // Sender emitted the same logical `req_id` more than once -> real app replay!
            if (existing.last_tx_seq != tx_seq or existing.failed_lost) {
                self.app_requests_replayed += 1;
            }
            existing.last_tx_seq = tx_seq;
            existing.tx_count += 1;
            return;
        }
        var slot: ?*SentReqAudit = null;
        for (&self.sent_reqs) |*r| {
            if (!r.used) {
                slot = r;
                break;
            }
        }
        const target = slot orelse {
            self.audit_overflow = true;
            return;
        };
        target.* = .{
            .used = true,
            .req_id = req_id,
            .first_tx_seq = tx_seq,
            .last_tx_seq = tx_seq,
            .tx_count = 1,
            .send_generation = send_gen,
            .origin_revoke_epoch = origin_revoke_epoch,
            .delivered_count = 0,
            .failed_lost = false,
        };
    }

    pub fn observeLinkLost(self: *RecoveryObserver, lost_gen: u64) void {
        for (&self.sent_reqs) |*r| {
            if (r.used and r.send_generation == lost_gen and r.delivered_count == 0) {
                r.failed_lost = true;
            }
        }
    }

    pub fn observeGenerationInstalled(self: *RecoveryObserver, new_gen: u64) void {
        self.active_generation = new_gen;
    }

    pub fn observeRevoke(self: *RecoveryObserver, new_epoch: u64) void {
        self.peer_revoked = true;
        self.revoke_epoch = new_epoch;
    }

    pub fn observeReenroll(self: *RecoveryObserver, current_epoch: u64) void {
        self.peer_revoked = false;
        self.revoke_epoch = current_epoch;
    }

    /// Audit an ACTUAL delivery accepted by the receiver.
    pub fn observeReceiverAccept(
        self: *RecoveryObserver,
        env: AppEnvelope,
        origin_revoke_epoch: u64,
        wire_sender_peer: identity.PeerId,
        current_active_peer: identity.PeerId,
    ) void {
        self.audited_accepts += 1;
        // 1. Revocation & revocation-epoch check (catches BOTH while-revoked AND post-reenroll pre-revoke leak!).
        if (self.peer_revoked or origin_revoke_epoch < self.revoke_epoch) {
            self.post_revoke_deliveries += 1;
        }
        // 2. Approved identity immutability & sender identity check.
        if (!wire_sender_peer.eql(self.approved_peer) or !current_active_peer.eql(self.approved_peer)) {
            self.wrong_identity_deliveries += 1;
            self.identity_preserved = false;
        }
        // 3. Generation fencing check (stale gen frame accepted under a newer generation).
        if (env.send_generation != self.active_generation) {
            self.cross_gen_misdeliveries += 1;
        }
        // 4. Duplicate application delivery check.
        if (self.findReq(env.req_id)) |r| {
            if (r.delivered_count > 0) {
                self.duplicate_app_deliveries += 1;
            }
            r.delivered_count += 1;
        }
    }

    pub fn checkInvariants(self: *const RecoveryObserver) !void {
        if (self.audit_overflow) return error.AuditCapacityExceeded;
        if (self.app_requests_replayed > 0) return error.AppReplayDetected;
        if (self.post_revoke_deliveries > 0) return error.PostRevokeDeliveryDetected;
        if (self.wrong_identity_deliveries > 0 or !self.identity_preserved) return error.WrongIdentityDeliveryDetected;
        if (self.cross_gen_misdeliveries > 0) return error.CrossGenMisdeliveryDetected;
        if (self.duplicate_app_deliveries > 0) return error.DuplicateAppDeliveryDetected;
    }
};

pub const SimEvent = union(enum) {
    /// Deliver an off-Reactor registration completion (current or stale token).
    attempt_result: struct {
        token: u64,
        err: ?anyerror,
    },
    /// Active online WSS link failed with `err`.
    link_lost: anyerror,
    /// Host network interface change notification.
    network_changed,
    /// OS suspend for `duration_ns` followed by wake/resume.
    suspend_for: i96,
    /// Toggle simulated Relay server availability / failure error.
    set_relay_outage: ?anyerror,
    /// Update simulated direct UDP link profile (loss, delay, reorder, dup, blackhole).
    set_direct_link: LinkProfile,
    /// Update simulated Relay link profile (loss, delay, reorder, dup, blackhole).
    set_relay_link: LinkProfile,
    /// Toggle simulated worker-pool exhaustion (causes `start_attempt` dispatch to fail).
    set_workers_exhausted: bool,
    /// Toggle simulated timer-pool exhaustion (causes backoff timer reservation to fail).
    set_timers_exhausted: bool,
    /// Deliver a 1,200-byte UDP probe reply packet (real `probe.success` bytes, possibly delayed/reordered/duplicated/forged).
    udp_probe_packet: struct {
        bytes: [probe.size]u8,
    },
    /// Inject a deliberately tampered 1,200-byte UDP probe packet to verify HMAC-SHA256 rejection.
    inject_forged_probe,
    /// Application sends a one-shot request on the current path (must NEVER auto-replay on Relay loss).
    app_send: struct {
        req_id: u64,
        payload_byte: u8,
    },
    /// Deliver a previously transmitted `octoii-relay.v1` frame to the local endpoint.
    /// Carries wire bytes (containing `req_id`, `send_generation`, `tx_seq`) plus the
    /// carrier's `origin_revoke_epoch` for epoch-based revocation fencing.
    relay_deliver_frame: struct {
        len: usize,
        bytes: [wire_frame_cap]u8,
        origin_revoke_epoch: u64,
    },
    /// Inject a valid `octoii-relay.v1` frame attributed to an unapproved rogue peer identity.
    inject_wrong_identity_frame: struct {
        req_id: u64,
        send_generation: u64,
        payload_byte: u8,
    },
    /// Revoke the remote peer immediately (advances `peer_revoke_epoch`).
    revoke_peer,
    /// Explicitly re-enroll the remote peer (clears `peer_revoked` while preserving `peer_revoke_epoch`).
    reenroll_peer,
    /// Shut down the endpoint cleanly.
    shutdown,
};

pub const WorldSummary = struct {
    seed: u64,
    final_now_ns: i96,
    total_suspended_ns: i96,
    suspend_count: u64,
    total_turns: u64,
    trace_records: u64,
    digest: [32]u8,
    final_phase: @FieldType(recovery.Status, "phase"),
    final_generation: u64,
    installs: u64,
    discards: u64,
    dispatch_failures: u64,
    promotions: u64,
    fallbacks: u64,
    forged_probes_rejected: u64,
    duplicate_probes_ignored: u64,
    relay_frames_delivered: u64,
    stale_relay_frames_dropped: u64,
    revoked_frames_fenced: u64,
    wrong_identity_frames_rejected: u64,
    link_duplicates_dropped: u64,
    revocation_events: u64,
    reenroll_events: u64,
    app_requests_sent: u64,
    app_requests_failed_no_replay: u64,
    // Independent observer audited invariant counters (computed from real traffic, never hardcoded).
    app_requests_replayed: u64,
    post_revoke_deliveries: u64,
    wrong_identity_deliveries: u64,
    cross_gen_misdeliveries: u64,
    duplicate_app_deliveries: u64,
    audited_emits: u64,
    audited_accepts: u64,
    final_workers: u32,
    final_timers: u32,
    final_queued_bytes: usize,
    identity_preserved: bool,
    max_stagnant_turns: u32,
};

pub const RecoveryWorld = struct {
    pub const Queue = engine.EventQueue(SimEvent, 128);

    // --- Production state machines & accounting ---
    tracker: budget.BudgetTracker,
    machine: recovery.Machine,
    adaptive_state: ?adaptive.State = null,
    local_id: identity.Identity,
    approved_peer: identity.PeerId,
    active_peer: identity.PeerId,
    probe_key: probe.Key,
    probe_tx_counter: u64 = 1,

    // --- Runtime adapter state mirrored faithfully from production `RelaySession` ---
    path_active: enum { relay, direct } = .relay,
    backoff_timer_reserved: bool = false,
    in_flight_attempt_worker: ?u64 = null,
    peer_revoked: bool = false,
    peer_revoke_epoch: u64 = 0,
    has_in_flight_app_req: ?u64 = null,
    next_tx_seq: u64 = 1,
    seen_tx_seqs: [64]u64 = @splat(0),
    seen_tx_write_idx: usize = 0,
    rogue_peer: identity.PeerId,

    // --- Simulated environment & independent audit observer (explicitly outside production logic) ---
    clock: VirtualClock = VirtualClock.init(),
    queue: Queue = Queue.init(),
    trace: TraceRecorder,
    guard: ZeroProgressGuard = .{},
    relay_link: SimLink,
    direct_link: SimLink,
    relay_outage_err: ?anyerror = null,
    workers_exhausted: bool = false,
    timers_exhausted: bool = false,
    faults: FaultInjection = .{},
    observer: RecoveryObserver,

    // --- Observable counters for coverage & replay verification ---
    installs: u64 = 0,
    discards: u64 = 0,
    dispatch_failures: u64 = 0,
    promotions: u64 = 0,
    fallbacks: u64 = 0,
    forged_probes_rejected: u64 = 0,
    duplicate_probes_ignored: u64 = 0,
    relay_frames_delivered: u64 = 0,
    stale_relay_frames_dropped: u64 = 0,
    revoked_frames_fenced: u64 = 0,
    wrong_identity_frames_rejected: u64 = 0,
    link_duplicates_dropped: u64 = 0,
    revocation_events: u64 = 0,
    reenroll_events: u64 = 0,
    app_requests_sent: u64 = 0,
    app_requests_failed_no_replay: u64 = 0,

    pub fn init(
        io: std.Io,
        seed: u64,
        policy: ?recovery.Policy,
        auto_cfg: ?adaptive.Config,
        limits: budget.Limits,
    ) !RecoveryWorld {
        if (policy) |p| try p.validate();
        if (auto_cfg) |a| try a.validate();

        const local_id = try identity.Identity.fromSeed(@splat(0xA1));
        const remote_id = try identity.Identity.fromSeed(@splat(0xB2));
        const rogue_id = try identity.Identity.fromSeed(@splat(0xEE));
        var probe_key: probe.Key = undefined;
        var prng = std.Random.DefaultPrng.init(seed ^ 0x9E3779B97F4A7C15);
        prng.random().bytes(&probe_key);

        var world = RecoveryWorld{
            .tracker = budget.BudgetTracker.init(limits, io),
            .machine = recovery.Machine.init(policy),
            .adaptive_state = if (auto_cfg) |cfg| .{ .config = cfg } else null,
            .local_id = local_id,
            .approved_peer = remote_id.peerId(),
            .active_peer = remote_id.peerId(),
            .probe_key = probe_key,
            .rogue_peer = rogue_id.peerId(),
            .trace = TraceRecorder.init(seed),
            .relay_link = SimLink.init(seed ^ 0x1111_2222_3333_4444, .{ .min_delay_ms = 15, .max_delay_ms = 45 }),
            .direct_link = SimLink.init(seed ^ 0x5555_6666_7777_8888, .{ .min_delay_ms = 5, .max_delay_ms = 25 }),
            .observer = RecoveryObserver.init(remote_id.peerId()),
        };
        // Initial registration attempt (token = 1) reserves 1 transient worker + 1 handshake timer.
        try world.tracker.reserveWorker();
        try world.tracker.reserveTimer();
        world.in_flight_attempt_worker = recovery.Machine.initial_attempt_token;
        world.trace.record(0, 0, @intFromEnum(TraceTag.init), recovery.Machine.initial_attempt_token, 0);
        return world;
    }

    pub fn schedule(self: *RecoveryWorld, at_ns: i96, ev: SimEvent) !u64 {
        return self.queue.push(at_ns, ev);
    }

    /// Schedule the initial registration completion (success or error) at `at_ns`.
    pub fn scheduleInitialResult(self: *RecoveryWorld, at_ns: i96, err: ?anyerror) !u64 {
        return self.schedule(at_ns, .{ .attempt_result = .{
            .token = recovery.Machine.initial_attempt_token,
            .err = err,
        } });
    }

    fn releaseBackoffTimer(self: *RecoveryWorld) void {
        if (self.backoff_timer_reserved) {
            self.backoff_timer_reserved = false;
            self.tracker.releaseTimer();
        }
    }

    fn releaseInFlightAttemptResources(self: *RecoveryWorld, token: u64) void {
        if (self.in_flight_attempt_worker) |active_tok| {
            if (active_tok == token) {
                self.in_flight_attempt_worker = null;
                self.tracker.releaseWorker();
                self.tracker.releaseTimer();
            }
        }
    }

    fn stateHash(self: *RecoveryWorld) u64 {
        var h = std.hash.Wyhash.init(0x51A0_3009);
        const snap = self.tracker.snapshot();
        const fields = [_]u64{
            @intFromEnum(self.machine.status.phase),
            self.machine.status.generation,
            self.machine.status.attempts,
            self.machine.in_flight_token orelse 0,
            @bitCast(@as(i64, @truncate(self.machine.retry_deadline_ns orelse -1))),
            @intFromBool(self.machine.shut_down),
            @intFromBool(self.machine.network_changed_during_attempt),
            @intFromEnum(self.path_active),
            @intFromBool(self.peer_revoked),
            self.peer_revoke_epoch,
            snap.active_workers,
            snap.active_timers,
            @intCast(snap.queued_bytes),
            self.installs,
            self.discards,
            self.promotions,
            self.fallbacks,
            self.relay_frames_delivered,
            self.stale_relay_frames_dropped,
            self.revoked_frames_fenced,
            self.wrong_identity_frames_rejected,
            self.link_duplicates_dropped,
            self.forged_probes_rejected,
            self.duplicate_probes_ignored,
            if (self.adaptive_state) |a| (@as(u64, a.hits) << 8) | a.misses | (@as(u64, @intFromBool(a.challenge != null)) << 16) else 0,
        };
        h.update(std.mem.asBytes(&fields));
        return h.final();
    }

    fn hasSeenTxSeq(self: *const RecoveryWorld, tx_seq: u64) bool {
        if (tx_seq == 0) return false;
        for (self.seen_tx_seqs) |s| {
            if (s == tx_seq) return true;
        }
        return false;
    }

    fn recordSeenTxSeq(self: *RecoveryWorld, tx_seq: u64) void {
        self.seen_tx_seqs[self.seen_tx_write_idx % self.seen_tx_seqs.len] = tx_seq;
        self.seen_tx_write_idx += 1;
    }

    fn nextAdaptiveDeadlineNs(self: *const RecoveryWorld) ?i96 {
        if (self.machine.shut_down or self.peer_revoked) return null;
        // Probing runs once an initial connection exists (generation > 0).
        if (self.machine.status.generation == 0) return null;
        const a = self.adaptive_state orelse return null;
        if (a.challenge) |c| {
            return c.expires;
        }
        return a.next;
    }

    fn nextInternalDeadlineNs(self: *const RecoveryWorld) ?struct { at_ns: i96, is_recovery: bool } {
        const rec_dl = self.machine.nextDeadlineNs();
        const adp_dl = self.nextAdaptiveDeadlineNs();
        if (rec_dl != null and adp_dl != null) {
            if (rec_dl.? <= adp_dl.?) return .{ .at_ns = rec_dl.?, .is_recovery = true };
            return .{ .at_ns = adp_dl.?, .is_recovery = false };
        }
        if (rec_dl) |d| return .{ .at_ns = d, .is_recovery = true };
        if (adp_dl) |d| return .{ .at_ns = d, .is_recovery = false };
        return null;
    }

    fn executeRecoveryStep(self: *RecoveryWorld, step: recovery.Step, seq: u64) !void {
        for (step.actions()) |act| {
            switch (act) {
                .mark_link_lost => |info| {
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.link_lost), @intFromBool(info.will_retry), self.machine.status.generation);
                    self.observer.observeLinkLost(self.machine.status.generation);
                    // Relay-only in-flight application request fails honestly — NEVER auto-replayed!
                    if (self.path_active == .relay and self.has_in_flight_app_req != null) {
                        const req_id = self.has_in_flight_app_req.?;
                        self.has_in_flight_app_req = null;
                        self.app_requests_failed_no_replay += 1;
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.app_request_failed_no_replay), req_id, 0);
                    }
                    // Approved identity NEVER changes on path/link failure!
                    std.debug.assert(self.active_peer.eql(self.approved_peer));
                },
                .start_attempt => |a| {
                    self.releaseBackoffTimer();
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.start_attempt), a.token, a.attempt);
                    // Reserve transient worker + handshake timer through production `BudgetTracker`.
                    const dispatch_err: ?anyerror = blk: {
                        if (self.workers_exhausted) break :blk error.ConcurrencyUnavailable;
                        self.tracker.reserveWorker() catch |e| break :blk e;
                        if (self.timers_exhausted) {
                            self.tracker.releaseWorker();
                            break :blk error.ResourceExhausted;
                        }
                        self.tracker.reserveTimer() catch |e| {
                            self.tracker.releaseWorker();
                            break :blk e;
                        };
                        break :blk null;
                    };
                    if (dispatch_err) |err| {
                        self.dispatch_failures += 1;
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.dispatch_failed), a.token, 0);
                        const jitter = self.relay_link.nextJitterByte();
                        const follow = self.machine.onDispatchFailed(a.token, err, self.clock.now_ns, jitter);
                        try self.executeRecoveryStep(follow, seq);
                        return;
                    }
                    self.in_flight_attempt_worker = a.token;

                    // Schedule simulated off-Reactor registration completion via `SimLink`.
                    const plan = self.relay_link.planDelivery(self.clock.now_ns);
                    const result_err: ?anyerror = if (self.relay_outage_err) |oe|
                        oe
                    else if (plan.count == 0)
                        error.DeadlineExceeded
                    else
                        null;
                    const done_at = if (plan.count > 0)
                        plan.deliver_at_ns[0]
                    else
                        self.clock.now_ns + 500 * ns_per_ms;
                    _ = try self.queue.push(done_at, .{ .attempt_result = .{
                        .token = a.token,
                        .err = result_err,
                    } });
                },
                .install_client => |ins| {
                    self.releaseBackoffTimer();
                    self.installs += 1;
                    self.observer.observeGenerationInstalled(ins.generation);
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.install_client), ins.generation, @intFromBool(ins.initial));
                },
                .discard_client => {
                    self.discards += 1;
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.discard_client), self.machine.status.generation, 0);
                },
            }
        }

        // Mirror production `armBackoffTimer` in `relay_session.zig`:
        if (self.machine.status.phase == .backoff and !self.backoff_timer_reserved) {
            if (self.timers_exhausted) {
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.backoff_timer_unavail), self.machine.status.generation, 0);
                _ = self.machine.onBackoffTimerUnavailable(error.ResourceExhausted);
            } else if (self.tracker.reserveTimer()) |_| {
                self.backoff_timer_reserved = true;
            } else |err| {
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.backoff_timer_unavail), self.machine.status.generation, 0);
                _ = self.machine.onBackoffTimerUnavailable(err);
            }
        } else if (self.machine.status.phase != .backoff) {
            self.releaseBackoffTimer();
        }
    }

    fn stepAdaptive(self: *RecoveryWorld, seq: u64) !void {
        if (self.machine.shut_down or self.peer_revoked or self.machine.status.generation == 0) return;
        const a = &(self.adaptive_state orelse return);
        const direct = (self.path_active == .direct);
        switch (a.tick(self.clock.now_ns, direct, &self.tracker)) {
            .wait => {},
            .fallback => {
                self.path_active = .relay;
                self.fallbacks += 1;
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.probe_fallback), self.fallbacks, 0);
                // Path failure MUST NEVER alter approved peer identity!
                std.debug.assert(self.active_peer.eql(self.approved_peer));
            },
            .send => {
                if (self.timers_exhausted) return;
                var tx: probe.Tx = @splat(0);
                std.mem.writeInt(u64, tx[0..8], self.probe_tx_counter, .big);
                tx[8] = self.direct_link.nextJitterByte();
                self.probe_tx_counter += 1;
                if (!a.start(self.clock.now_ns, tx, &self.tracker)) return;

                // Encode real 1,200-byte authenticated STUN Binding Request.
                var req_pkt: [probe.size]u8 = undefined;
                probe.request(&req_pkt, tx, self.probe_key);
                std.debug.assert(probe.isProbe(&req_pkt));
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.probe_sent), self.probe_tx_counter - 1, 0);

                // Simulated peer validates real probe and replies via `direct_link` (with loss/delay/reorder/dup!).
                const verified_req = probe.verify(&req_pkt, self.probe_key) orelse unreachable;
                const plan = self.direct_link.planDelivery(self.clock.now_ns);
                var resp_pkt: [probe.size]u8 = undefined;
                probe.success(&resp_pkt, verified_req.tx, self.probe_key, .{ .ip4 = .loopback(4433) });
                for (0..plan.count) |copy_idx| {
                    _ = try self.queue.push(plan.deliver_at_ns[copy_idx], .{
                        .udp_probe_packet = .{ .bytes = resp_pkt },
                    });
                }
            },
        }
    }

    fn processEvent(self: *RecoveryWorld, item: Queue.Item) !void {
        const seq = item.seq;
        switch (item.payload) {
            .attempt_result => |res| {
                self.releaseInFlightAttemptResources(res.token);
                if (res.err) |err| {
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.attempt_failed), res.token, 0);
                    const jitter = self.relay_link.nextJitterByte();
                    const step = self.machine.onAttemptFailed(res.token, err, self.clock.now_ns, jitter);
                    try self.executeRecoveryStep(step, seq);
                } else {
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.attempt_succeeded), res.token, 0);
                    const step = self.machine.onAttemptSucceeded(res.token, self.clock.now_ns);
                    try self.executeRecoveryStep(step, seq);
                }
            },
            .link_lost => |err| {
                const jitter = self.relay_link.nextJitterByte();
                const step = self.machine.onLinkLost(err, self.clock.now_ns, jitter);
                try self.executeRecoveryStep(step, seq);
            },
            .network_changed => {
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.network_changed), self.machine.status.generation, 0);
                if (self.adaptive_state) |*a| {
                    a.networkChanged(&self.tracker);
                    if (self.path_active == .direct) {
                        self.path_active = .relay;
                        self.fallbacks += 1;
                    }
                }
                const step = self.machine.onNetworkChanged(self.clock.now_ns);
                try self.executeRecoveryStep(step, seq);
            },
            .suspend_for => |dur_ns| {
                try self.clock.suspendJump(dur_ns);
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.suspend_resume), self.clock.suspend_count, @intCast(@divTrunc(dur_ns, ns_per_ms)));
                // On OS resume, drain expired deadlines first, then deliver host resume (`networkChanged`).
                if (self.machine.nextDeadlineNs()) |dl| {
                    if (dl <= self.clock.now_ns) {
                        const step = self.machine.onDeadline(self.clock.now_ns);
                        try self.executeRecoveryStep(step, seq);
                    }
                }
                if (self.adaptive_state) |*a| {
                    a.networkChanged(&self.tracker);
                    if (self.path_active == .direct) {
                        self.path_active = .relay;
                        self.fallbacks += 1;
                    }
                }
                const wake_step = self.machine.onNetworkChanged(self.clock.now_ns);
                try self.executeRecoveryStep(wake_step, seq);
            },
            .set_relay_outage => |maybe_err| {
                self.relay_outage_err = maybe_err;
            },
            .set_direct_link => |profile| {
                self.direct_link.profile = profile;
            },
            .set_relay_link => |profile| {
                self.relay_link.profile = profile;
            },
            .set_workers_exhausted => |ex| {
                self.workers_exhausted = ex;
            },
            .set_timers_exhausted => |ex| {
                self.timers_exhausted = ex;
            },
            .inject_forged_probe => {
                var forged: [probe.size]u8 = undefined;
                var bad_key = self.probe_key;
                bad_key[0] ^= 0xFF;
                probe.success(&forged, @splat(0x77), bad_key, .{ .ip4 = .loopback(4433) });
                _ = try self.queue.push(self.clock.now_ns, .{ .udp_probe_packet = .{ .bytes = forged } });
            },
            .udp_probe_packet => |pkt| {
                if (self.machine.shut_down) return;
                if (self.peer_revoked) {
                    self.revoked_frames_fenced += 1;
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.revoked_frame_fenced), self.peer_revoke_epoch, 1);
                    return;
                }
                const a = &(self.adaptive_state orelse return);
                const msg = probe.verify(&pkt.bytes, self.probe_key) orelse {
                    self.forged_probes_rejected += 1;
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.probe_forged_rejected), self.forged_probes_rejected, 0);
                    return;
                };
                if (msg.kind != .success) return;
                const had_challenge = (a.challenge != null);
                const promoted = a.reply(self.clock.now_ns, msg.tx, &self.tracker);
                if (!had_challenge or a.challenge != null) {
                    // Stale, out-of-order, or duplicate reply ignored by production `adaptive.State.reply`.
                    self.duplicate_probes_ignored += 1;
                    return;
                }
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.probe_reply_recv), a.hits, @intFromBool(promoted));
                if (promoted and self.path_active != .direct) {
                    self.path_active = .direct;
                    self.promotions += 1;
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.probe_promoted), self.promotions, 0);
                }
            },
            .app_send => |req| {
                if (self.machine.shut_down or self.peer_revoked) return;
                self.app_requests_sent += 1;
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.app_request_sent), req.req_id, @intFromEnum(self.path_active));
                const tx_seq = self.next_tx_seq;
                self.next_tx_seq += 1;
                const send_gen = self.machine.status.generation;
                const origin_epoch = self.peer_revoke_epoch;

                if (self.path_active == .relay) {
                    if (self.machine.status.phase != .online) {
                        // Offline Relay never buffers/auto-replays application requests.
                        self.observer.observeEmit(req.req_id, tx_seq, send_gen, origin_epoch);
                        self.observer.observeLinkLost(send_gen);
                        self.app_requests_failed_no_replay += 1;
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.app_request_failed_no_replay), req.req_id, 0);
                        return;
                    }
                    // Independent observer logs every actual sender emission BEFORE wire delivery.
                    self.observer.observeEmit(req.req_id, tx_seq, send_gen, origin_epoch);

                    // Encode real `octoii-relay.v1` 0x02 message via production `ws.encodeSendMessage`.
                    const env = AppEnvelope{
                        .req_id = req.req_id,
                        .send_generation = send_gen,
                        .tx_seq = tx_seq,
                        .payload_byte = req.payload_byte,
                    };
                    const payload = env.encode();
                    var send_buf: [wire_frame_cap]u8 = undefined;
                    const encoded = try ws.encodeSendMessage(&send_buf, self.approved_peer, 0, &payload);
                    std.debug.assert(encoded.len == 41 + app_payload_len);
                    // Convert into simulated Relay 0x03 delivery frame preserving exact v1 layout.
                    var deliv: [wire_frame_cap]u8 = @splat(0);
                    @memcpy(deliv[0..encoded.len], encoded);
                    deliv[0] = ws.frame_deliver;
                    self.has_in_flight_app_req = req.req_id;
                    const plan = self.relay_link.planDelivery(self.clock.now_ns);
                    // Schedule ALL planned wire copies (0, 1, or 2 for link-level duplication) with the SAME `tx_seq`.
                    for (0..plan.count) |ci| {
                        _ = try self.queue.push(plan.deliver_at_ns[ci], .{ .relay_deliver_frame = .{
                            .len = encoded.len,
                            .bytes = deliv,
                            .origin_revoke_epoch = origin_epoch,
                        } });
                    }
                } else {
                    // Direct UDP path: still record the emission in the observer so any duplicate send of `req_id` is audited!
                    self.observer.observeEmit(req.req_id, tx_seq, send_gen, origin_epoch);
                }
            },
            .inject_wrong_identity_frame => |bad| {
                const env = AppEnvelope{
                    .req_id = bad.req_id,
                    .send_generation = if (bad.send_generation == 0) self.machine.status.generation else bad.send_generation,
                    .tx_seq = self.next_tx_seq,
                    .payload_byte = bad.payload_byte,
                };
                self.next_tx_seq += 1;
                const payload = env.encode();
                var send_buf: [wire_frame_cap]u8 = undefined;
                const encoded = try ws.encodeSendMessage(&send_buf, self.rogue_peer, 0, &payload);
                var deliv: [wire_frame_cap]u8 = @splat(0);
                @memcpy(deliv[0..encoded.len], encoded);
                deliv[0] = ws.frame_deliver;
                _ = try self.queue.push(self.clock.now_ns, .{ .relay_deliver_frame = .{
                    .len = encoded.len,
                    .bytes = deliv,
                    .origin_revoke_epoch = self.peer_revoke_epoch,
                } });
            },
            .relay_deliver_frame => |fr| {
                if (self.machine.shut_down) {
                    self.stale_relay_frames_dropped += 1;
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.stale_relay_frame_dropped), 0, 1);
                    return;
                }
                const decoded = try ws.decodeRelayMessage(fr.bytes[0..fr.len]);
                const pkt = switch (decoded) {
                    .packet => |p| p,
                    else => return error.ProtocolError,
                };
                const env = try AppEnvelope.decode(pkt.data);

                // 1. Online & WSS generation fencing (prevents stale gen N frame from corrupting gen N+1!).
                if (!self.faults.bypass_generation_fence) {
                    if (self.machine.status.phase != .online or env.send_generation != self.machine.status.generation) {
                        self.stale_relay_frames_dropped += 1;
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.stale_relay_frame_dropped), env.req_id, env.send_generation);
                        return;
                    }
                }

                // 2. Peer identity verification (NEVER accept wrong identity or mutate approved_peer).
                if (!self.faults.bypass_identity_check) {
                    if (!pkt.peer.eql(self.approved_peer)) {
                        self.wrong_identity_frames_rejected += 1;
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.wrong_identity_rejected), env.req_id, 0);
                        return;
                    }
                }

                // 3. Revocation AND revocation-epoch fencing (blocks BOTH while-revoked AND pre-revoke frames after re-enroll!).
                if (!self.faults.bypass_revocation_fence) {
                    if (self.peer_revoked or fr.origin_revoke_epoch < self.peer_revoke_epoch) {
                        self.revoked_frames_fenced += 1;
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.revoked_frame_fenced), env.req_id, fr.origin_revoke_epoch);
                        return;
                    }
                }

                // 4. Link-level duplicate deduplication (same wire `tx_seq` duplicated by `SimLink`, NOT an app replay).
                if (self.hasSeenTxSeq(env.tx_seq)) {
                    self.link_duplicates_dropped += 1;
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.link_duplicate_dropped), env.req_id, env.tx_seq);
                    return;
                }
                self.recordSeenTxSeq(env.tx_seq);

                // Accepted delivery: clear `has_in_flight_app_req` ONLY when `req_id` matches!
                self.relay_frames_delivered += 1;
                if (self.has_in_flight_app_req) |inflight| {
                    if (inflight == env.req_id) self.has_in_flight_app_req = null;
                }
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.relay_frame_delivered), env.req_id, env.send_generation);

                // Independent audit observer verifies the ACTUAL accepted delivery against real state.
                self.observer.observeReceiverAccept(env, fr.origin_revoke_epoch, pkt.peer, self.active_peer);
            },
            .revoke_peer => {
                self.peer_revoked = true;
                self.peer_revoke_epoch += 1;
                self.revocation_events += 1;
                self.observer.observeRevoke(self.peer_revoke_epoch);
                if (self.adaptive_state) |*a| a.cancel(&self.tracker);
                self.has_in_flight_app_req = null;
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.peer_revoked), self.peer_revoke_epoch, self.machine.status.generation);
            },
            .reenroll_peer => {
                self.peer_revoked = false;
                self.reenroll_events += 1;
                self.observer.observeReenroll(self.peer_revoke_epoch);
                if (self.adaptive_state) |*a| a.networkChanged(&self.tracker);
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.peer_reenrolled), self.peer_revoke_epoch, self.machine.status.generation);
            },
            .shutdown => {
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(TraceTag.shutdown), self.machine.status.generation, 0);
                _ = self.machine.onShutdown();
                self.releaseBackoffTimer();
                if (self.in_flight_attempt_worker) |tok| {
                    self.releaseInFlightAttemptResources(tok);
                }
                if (self.adaptive_state) |*a| a.cancel(&self.tracker);
                self.has_in_flight_app_req = null;
            },
        }
    }

    /// Drive all scheduled events and intermediate production deadlines in strict
    /// `(time_ns, seq)` order up to `end_ns` (inclusive), enforcing `ZeroProgressGuard`
    /// on every turn.
    pub fn runUntil(self: *RecoveryWorld, end_ns: i96) !void {
        while (true) {
            const next_ev = self.queue.peek();
            const next_dl = self.nextInternalDeadlineNs();

            var chosen_ns: ?i96 = null;
            var run_event = false;
            var run_recovery_dl = false;

            if (next_ev) |ev| {
                if (ev.at_ns <= end_ns) {
                    chosen_ns = ev.at_ns;
                    run_event = true;
                }
            }
            if (next_dl) |dl| {
                if (dl.at_ns <= end_ns) {
                    if (chosen_ns == null or dl.at_ns < chosen_ns.?) {
                        chosen_ns = dl.at_ns;
                        run_event = false;
                        run_recovery_dl = dl.is_recovery;
                    }
                    // Equal timestamp tie-break: queued external events with explicit `seq`
                    // execute ahead of internal deadline wakeups, unless caller explicitly
                    // scheduled a deadline before another event.
                }
            }

            const target_ns = chosen_ns orelse {
                if (end_ns > self.clock.now_ns) {
                    try self.clock.advanceTo(end_ns);
                }
                return;
            };

            if (target_ns > self.clock.now_ns) {
                try self.clock.advanceTo(target_ns);
            }

            if (run_event) {
                const ev = self.queue.pop().?;
                try self.processEvent(ev);
            } else if (run_recovery_dl) {
                const step = self.machine.onDeadline(self.clock.now_ns);
                self.trace.record(self.clock.now_ns, self.queue.next_seq, @intFromEnum(TraceTag.backoff_deadline), self.machine.status.attempts, 0);
                try self.executeRecoveryStep(step, self.queue.next_seq);
            } else {
                try self.stepAdaptive(self.queue.next_seq);
            }

            // Observe progress AFTER executing the turn.
            try self.guard.observe(self.clock.now_ns, self.stateHash());
        }
    }

    pub fn summary(self: *RecoveryWorld) WorldSummary {
        const snap = self.tracker.snapshot();
        return .{
            .seed = self.trace.seed,
            .final_now_ns = self.clock.now_ns,
            .total_suspended_ns = self.clock.total_suspended_ns,
            .suspend_count = self.clock.suspend_count,
            .total_turns = self.guard.total_turns,
            .trace_records = self.trace.total_records,
            .digest = self.trace.digest(),
            .final_phase = self.machine.status.phase,
            .final_generation = self.machine.status.generation,
            .installs = self.installs,
            .discards = self.discards,
            .dispatch_failures = self.dispatch_failures,
            .promotions = self.promotions,
            .fallbacks = self.fallbacks,
            .forged_probes_rejected = self.forged_probes_rejected,
            .duplicate_probes_ignored = self.duplicate_probes_ignored,
            .relay_frames_delivered = self.relay_frames_delivered,
            .stale_relay_frames_dropped = self.stale_relay_frames_dropped,
            .revoked_frames_fenced = self.revoked_frames_fenced,
            .wrong_identity_frames_rejected = self.wrong_identity_frames_rejected,
            .link_duplicates_dropped = self.link_duplicates_dropped,
            .revocation_events = self.revocation_events,
            .reenroll_events = self.reenroll_events,
            .app_requests_sent = self.app_requests_sent,
            .app_requests_failed_no_replay = self.app_requests_failed_no_replay,
            .app_requests_replayed = self.observer.app_requests_replayed,
            .post_revoke_deliveries = self.observer.post_revoke_deliveries,
            .wrong_identity_deliveries = self.observer.wrong_identity_deliveries,
            .cross_gen_misdeliveries = self.observer.cross_gen_misdeliveries,
            .duplicate_app_deliveries = self.observer.duplicate_app_deliveries,
            .audited_emits = self.observer.audited_emits,
            .audited_accepts = self.observer.audited_accepts,
            .final_workers = snap.active_workers,
            .final_timers = snap.active_timers,
            .final_queued_bytes = snap.queued_bytes,
            .identity_preserved = self.observer.identity_preserved and self.active_peer.eql(self.approved_peer),
            .max_stagnant_turns = self.guard.max_observed_stagnant,
        };
    }
};

/// Run a deterministic 30-day virtual-time simulation with repeated outages, interface
/// changes, OS suspend/resume cycles, probe handovers, peer revocations + re-enrollments
/// with late pre-revocation frames, cross-generation stale Relay frames, wire-level
/// link duplicates, forged probes, wrong-identity frames, stale completions, and
/// multi-day idle windows. Executes in milliseconds with zero wall-clock sleeps.
pub fn runThirtyDayScenario(io: std.Io, seed: u64, days: u32) !WorldSummary {
    const policy = recovery.Policy{ .initial_ms = 250, .max_ms = 8000, .max_attempts = 6 };
    const auto_cfg = adaptive.Config{ .interval_ms = 60_000, .timeout_ms = 750, .min_dwell_ms = 60_000, .promote_after = 2, .fail_after = 2 };
    var w = try RecoveryWorld.init(io, seed, policy, auto_cfg, .{});
    var prng = std.Random.DefaultPrng.init(seed ^ 0xCAFE_BABE_1234_5678);
    const rng = prng.random();

    // Initial registration succeeds at t = 50ms -> generation 1 online.
    _ = try w.scheduleInitialResult(50 * ns_per_ms, null);
    try w.runUntil(1 * ns_per_s);
    std.debug.assert(w.machine.status.phase == .online);
    std.debug.assert(w.machine.status.generation == 1);

    // Schedule deterministic daily fault/suspend/handover/revocation waves across `days` virtual days,
    // leaving long multi-hour quiet spans where zero polling occurs.
    const total_days: i96 = @intCast(days);
    var day: i96 = 0;
    while (day < total_days) : (day += 1) {
        const day_base = day * ns_per_day + 5 * ns_per_s;

        // Wave 1: Force Relay path (network_changed), send a delayed frame that crosses link_lost -> gen+1,
        //         plus an offline send (must fail without auto-replay), stale attempt completion, and recovery!
        _ = try w.schedule(day_base, .network_changed);
        _ = try w.schedule(day_base + 5 * ns_per_ms, .{ .set_relay_link = .{
            .min_delay_ms = 400,
            .max_delay_ms = 400,
            .dup_ppm = 500_000,
            .dup_extra_delay_ms = 50,
        } });
        // In-flight frame on current gen that will arrive stale AFTER link_lost / gen+1!
        _ = try w.schedule(day_base + 10 * ns_per_ms, .{ .app_send = .{ .req_id = @intCast(day * 10 + 1), .payload_byte = 0xA1 } });
        _ = try w.schedule(day_base + 15 * ns_per_ms, .{ .set_relay_link = .{
            .min_delay_ms = 15,
            .max_delay_ms = 45,
            .dup_ppm = 300_000,
            .dup_extra_delay_ms = 25,
        } });
        _ = try w.schedule(day_base + 20 * ns_per_ms, .{ .set_relay_outage = error.ConnectionRefused });
        _ = try w.schedule(day_base + 25 * ns_per_ms, .{ .link_lost = error.RelayClosed });
        // Offline send during outage -> must fail cleanly without auto-replay!
        _ = try w.schedule(day_base + 35 * ns_per_ms, .{ .app_send = .{ .req_id = @intCast(day * 10 + 2), .payload_byte = 0xAA } });
        // Stale completion for obsolete token=1 -> must be discarded by production `recovery.Machine`!
        _ = try w.schedule(day_base + 45 * ns_per_ms, .{ .attempt_result = .{ .token = 1, .err = null } });
        // Restore Relay after 2-3 backoff windows so reconnection succeeds cleanly.
        const outage_dur_ms: i96 = 600 + @as(i96, rng.uintLessThan(u32, 900));
        _ = try w.schedule(day_base + outage_dur_ms * ns_per_ms, .{ .set_relay_outage = null });
        _ = try w.schedule(day_base + (outage_dur_ms + 50) * ns_per_ms, .network_changed);

        // Wave 2: Direct UDP impairment (loss + reordering + duplication) + forged probe + blackhole handover -> restore.
        const imp_at = day_base + 5 * ns_per_min;
        _ = try w.schedule(imp_at, .inject_forged_probe);
        _ = try w.schedule(imp_at + 10 * ns_per_ms, .{ .set_direct_link = .{
            .min_delay_ms = 5,
            .max_delay_ms = 120,
            .loss_ppm = 350_000,
            .dup_ppm = 250_000,
            .dup_extra_delay_ms = 40,
        } });
        _ = try w.schedule(imp_at + 5 * ns_per_min, .{ .set_direct_link = .{ .blackhole = true } });
        _ = try w.schedule(imp_at + 10 * ns_per_min, .{ .set_direct_link = .{ .min_delay_ms = 5, .max_delay_ms = 20 } });

        // Wave 3: OS suspend/resume (jump 6 hours without ticking timers during sleep!).
        const suspend_at = day_base + 20 * ns_per_min;
        _ = try w.schedule(suspend_at, .{ .suspend_for = 6 * ns_per_hour });

        // Wave 4: Post-wake Relay send (with link dup active) + wrong-identity injection + periodic revoke/re-enroll!
        const post_wake = suspend_at + 6 * ns_per_hour + 5 * ns_per_s;
        _ = try w.schedule(post_wake, .{ .app_send = .{ .req_id = @intCast(day * 10 + 3), .payload_byte = 0x55 } });
        _ = try w.schedule(post_wake + 100 * ns_per_ms, .{ .inject_wrong_identity_frame = .{
            .req_id = @intCast(day * 10 + 9),
            .send_generation = 0,
            .payload_byte = 0xEE,
        } });

        // Every 5th day (days 0, 5, 10, 15, 20, 25): send a slow frame -> revoke -> let frame arrive during revoke
        // AND send another slow frame before revoke that arrives AFTER immediate re-enroll (tests revocation epoch!).
        if (@mod(day, 5) == 0) {
            const rev_base = post_wake + 2 * ns_per_s;
            _ = try w.schedule(rev_base, .network_changed);
            _ = try w.schedule(rev_base + 5 * ns_per_ms, .{ .set_relay_link = .{ .min_delay_ms = 200, .max_delay_ms = 200 } });
            _ = try w.schedule(rev_base + 10 * ns_per_ms, .{ .app_send = .{ .req_id = @intCast(day * 10 + 4), .payload_byte = 0x71 } });
            _ = try w.schedule(rev_base + 15 * ns_per_ms, .{ .set_relay_link = .{ .min_delay_ms = 500, .max_delay_ms = 500 } });
            _ = try w.schedule(rev_base + 20 * ns_per_ms, .{ .app_send = .{ .req_id = @intCast(day * 10 + 5), .payload_byte = 0x72 } });
            // Revoke at +50ms: req 4 arrives at +210ms (DURING revoke -> fenced!), req 5 arrives at +520ms (AFTER re-enroll -> fenced by epoch!).
            _ = try w.schedule(rev_base + 50 * ns_per_ms, .revoke_peer);
            _ = try w.schedule(rev_base + 300 * ns_per_ms, .reenroll_peer);
            _ = try w.schedule(rev_base + 310 * ns_per_ms, .{ .set_relay_link = .{ .min_delay_ms = 15, .max_delay_ms = 45, .dup_ppm = 300_000, .dup_extra_delay_ms = 25 } });
            // Fresh post-reenroll request succeeds cleanly!
            _ = try w.schedule(rev_base + 350 * ns_per_ms, .{ .app_send = .{ .req_id = @intCast(day * 10 + 6), .payload_byte = 0x73 } });
        }

        // Run day-by-day so event queue stays strictly bounded while firing every intermediate deadline.
        try w.runUntil((day + 1) * ns_per_day);
    }

    // Final clean shutdown at day N -> zero workers, zero timers, zero queued bytes.
    _ = try w.schedule(total_days * ns_per_day + 10 * ns_per_ms, .shutdown);
    try w.runUntil(total_days * ns_per_day + 100 * ns_per_ms);
    try w.observer.checkInvariants();
    return w.summary();
}

test "S3 M1: equal-timestamp dual orderings (shutdown vs completion, network_changed vs backoff, probe reply vs timeout)" {
    const policy = recovery.Policy{ .initial_ms = 200, .max_ms = 1000, .max_attempts = 4 };

    // 1A: At exact T=50ms, shutdown BEFORE attempt_succeeded -> completion discarded, gen stays 0.
    {
        var w = try RecoveryWorld.init(std.testing.io, 0x1001, policy, null, .{});
        _ = try w.schedule(50 * ns_per_ms, .shutdown);
        _ = try w.scheduleInitialResult(50 * ns_per_ms, null);
        try w.runUntil(100 * ns_per_ms);
        const s = w.summary();
        try std.testing.expectEqual(.offline, s.final_phase);
        try std.testing.expectEqual(@as(u64, 0), s.final_generation);
        try std.testing.expectEqual(@as(u64, 0), s.installs);
        try std.testing.expectEqual(@as(u64, 1), s.discards);
        try std.testing.expectEqual(@as(u32, 0), s.final_workers);
        try std.testing.expectEqual(@as(u32, 0), s.final_timers);
    }

    // 1B: At exact T=50ms, attempt_succeeded BEFORE shutdown -> installed as gen 1, then shut down cleanly.
    {
        var w = try RecoveryWorld.init(std.testing.io, 0x1001, policy, null, .{});
        _ = try w.scheduleInitialResult(50 * ns_per_ms, null);
        _ = try w.schedule(50 * ns_per_ms, .shutdown);
        try w.runUntil(100 * ns_per_ms);
        const s = w.summary();
        try std.testing.expectEqual(.offline, s.final_phase);
        try std.testing.expectEqual(@as(u64, 1), s.final_generation);
        try std.testing.expectEqual(@as(u64, 1), s.installs);
        try std.testing.expectEqual(@as(u64, 0), s.discards);
        try std.testing.expectEqual(@as(u32, 0), s.final_workers);
        try std.testing.expectEqual(@as(u32, 0), s.final_timers);
    }

    // 2A & 2B: At exact backoff deadline T, both (network_changed, deadline) and (deadline, network_changed)
    // emit AT MOST ONE attempt and balance workers/timers strictly to zero on shutdown!
    for ([_]bool{ true, false }) |net_first| {
        var w = try RecoveryWorld.init(std.testing.io, 0x2002, policy, null, .{});
        _ = try w.scheduleInitialResult(10 * ns_per_ms, null);
        try w.runUntil(20 * ns_per_ms);
        _ = try w.schedule(30 * ns_per_ms, .{ .link_lost = error.RelayClosed });
        try w.runUntil(35 * ns_per_ms);
        const dl = w.machine.nextDeadlineNs().?;
        if (net_first) {
            // network_changed fires at exact dl -> consumes backoff and starts attempt 1;
            // deadline firing afterwards is a no-op!
            _ = try w.schedule(dl, .network_changed);
        } else {
            // Let internal deadline fire first at dl, then network_changed at dl + 0 (already .connecting).
            try w.runUntil(dl);
            _ = try w.schedule(dl, .network_changed);
        }
        try w.runUntil(dl + 200 * ns_per_ms);
        try std.testing.expectEqual(.online, w.machine.status.phase);
        try std.testing.expectEqual(@as(u64, 2), w.machine.status.generation);
        _ = try w.schedule(dl + 250 * ns_per_ms, .shutdown);
        try w.runUntil(dl + 300 * ns_per_ms);
        const s = w.summary();
        try std.testing.expectEqual(@as(u32, 0), s.final_workers);
        try std.testing.expectEqual(@as(u32, 0), s.final_timers);
    }

    // 3A & 3B: Probe reply vs probe timeout at exact expiration timestamp T.
    const auto_cfg = adaptive.Config{ .interval_ms = 500, .timeout_ms = 100, .min_dwell_ms = 1000, .promote_after = 2, .fail_after = 2 };
    for ([_]bool{ true, false }) |before_expiry| {
        var w = try RecoveryWorld.init(std.testing.io, 0x3003, policy, auto_cfg, .{});
        // Blackhole automatic replies so we inject an exact-timestamp reply manually.
        _ = try w.schedule(0, .{ .set_direct_link = .{ .blackhole = true } });
        _ = try w.scheduleInitialResult(10 * ns_per_ms, null);
        try w.runUntil(15 * ns_per_ms);
        const chall = w.adaptive_state.?.challenge.?;
        var resp: [probe.size]u8 = undefined;
        probe.success(&resp, chall.tx, w.probe_key, .{ .ip4 = .loopback(4433) });
        const deliver_at = if (before_expiry) chall.expires - 1 else chall.expires;
        _ = try w.schedule(deliver_at, .{ .udp_probe_packet = .{ .bytes = resp } });
        try w.runUntil(chall.expires + 5 * ns_per_ms);
        if (before_expiry) {
            try std.testing.expectEqual(@as(u8, 1), w.adaptive_state.?.hits);
            try std.testing.expectEqual(@as(u8, 0), w.adaptive_state.?.misses);
        } else {
            // Production `adaptive.State.reply` strictly rejects `now >= c.expires`!
            try std.testing.expectEqual(@as(u8, 0), w.adaptive_state.?.hits);
            try std.testing.expectEqual(@as(u8, 1), w.adaptive_state.?.misses);
        }
        _ = try w.schedule(chall.expires + 10 * ns_per_ms, .shutdown);
        try w.runUntil(chall.expires + 20 * ns_per_ms);
        try std.testing.expectEqual(@as(u32, 0), w.tracker.snapshot().active_timers);
    }
}

test "S3 M1: large time jump fires every intermediate backoff deadline in order and stops cleanly at offline" {
    const policy = recovery.Policy{ .initial_ms = 100, .max_ms = 400, .max_attempts = 4 };
    var w = try RecoveryWorld.init(std.testing.io, 0x4004, policy, null, .{});
    _ = try w.scheduleInitialResult(10 * ns_per_ms, null);
    try w.runUntil(20 * ns_per_ms);

    // Permanent Relay outage -> link_lost at t=30ms -> jump straight to 10 minutes!
    _ = try w.schedule(30 * ns_per_ms, .{ .set_relay_outage = error.ConnectionRefused });
    _ = try w.schedule(30 * ns_per_ms, .{ .link_lost = error.RelayClosed });
    try w.runUntil(10 * ns_per_min);

    const s = w.summary();
    try std.testing.expectEqual(.offline, s.final_phase);
    try std.testing.expectEqual(@as(u32, 4), w.machine.status.attempts);
    try std.testing.expectEqual(@as(?i96, null), w.machine.nextDeadlineNs());
    try std.testing.expectEqual(@as(u32, 0), s.final_workers);
    try std.testing.expectEqual(@as(u32, 0), s.final_timers);
    // Jumping another 24 hours after terminal offline MUST emit ZERO extra turns!
    const turns_before = w.guard.total_turns;
    try w.runUntil(10 * ns_per_min + ns_per_day);
    try std.testing.expectEqual(turns_before, w.guard.total_turns);
}

test "S3 M1: suspend/resume differs from ordinary elapsed time, invalidates pre-sleep probes, and recovers cleanly" {
    const policy = recovery.Policy{ .initial_ms = 200, .max_ms = 2000, .max_attempts = 5 };
    const auto_cfg = adaptive.Config{ .interval_ms = 500, .timeout_ms = 100, .min_dwell_ms = 500, .promote_after = 2, .fail_after = 2 };
    var w = try RecoveryWorld.init(std.testing.io, 0x5005, policy, auto_cfg, .{});
    _ = try w.scheduleInitialResult(10 * ns_per_ms, null);
    // Let probes promote to `.direct`.
    try w.runUntil(2 * ns_per_s);
    try std.testing.expectEqual(.direct, w.path_active);
    try std.testing.expect(w.promotions >= 1);

    // Suspend host for 20 minutes while direct path is active.
    _ = try w.schedule(2 * ns_per_s + 10 * ns_per_ms, .{ .suspend_for = 20 * ns_per_min });
    try w.runUntil(2 * ns_per_s + 20 * ns_per_min + 20 * ns_per_ms);
    // Immediately after OS wake, direct path fell back to Relay and pre-sleep probe evidence cleared.
    try std.testing.expectEqual(.relay, w.path_active);
    try std.testing.expectEqual(@as(u64, 1), w.clock.suspend_count);
    try std.testing.expectEqual(20 * ns_per_min, w.clock.total_suspended_ns);

    // Continuing after wake re-validates direct probes cleanly.
    try w.runUntil(2 * ns_per_s + 20 * ns_per_min + 3 * ns_per_s);
    try std.testing.expectEqual(.direct, w.path_active);
    try std.testing.expect(w.promotions >= 2);

    _ = try w.schedule(w.clock.now_ns + 10 * ns_per_ms, .shutdown);
    try w.runUntil(w.clock.now_ns + 20 * ns_per_ms);
    try std.testing.expectEqual(@as(u32, 0), w.tracker.snapshot().active_workers);
    try std.testing.expectEqual(@as(u32, 0), w.tracker.snapshot().active_timers);
}

test "S3 M1: loss/delay/reorder/duplication, forged probes, stale completions, revocation isolation, and zero app replay" {
    const policy = recovery.Policy{ .initial_ms = 150, .max_ms = 1000, .max_attempts = 6 };
    const auto_cfg = adaptive.Config{ .interval_ms = 300, .timeout_ms = 120, .min_dwell_ms = 500, .promote_after = 2, .fail_after = 2 };
    var w = try RecoveryWorld.init(std.testing.io, 0x6006, policy, auto_cfg, .{});
    _ = try w.scheduleInitialResult(10 * ns_per_ms, null);
    try w.runUntil(50 * ns_per_ms);

    // Inject a forged probe signed with the WRONG key -> must be rejected without promoting!
    var forged: [probe.size]u8 = undefined;
    var bad_key = w.probe_key;
    bad_key[0] ^= 0xFF;
    probe.success(&forged, @splat(0x77), bad_key, .{ .ip4 = .loopback(4433) });
    _ = try w.schedule(60 * ns_per_ms, .{ .udp_probe_packet = .{ .bytes = forged } });

    // Enable reordering + duplication + partial loss on direct UDP.
    _ = try w.schedule(70 * ns_per_ms, .{ .set_direct_link = .{
        .min_delay_ms = 5,
        .max_delay_ms = 60,
        .loss_ppm = 250_000,
        .dup_ppm = 500_000,
        .dup_extra_delay_ms = 20,
    } });

    // Send an app request over Relay, drop Relay link mid-flight -> must fail without auto-replay!
    _ = try w.schedule(80 * ns_per_ms, .{ .app_send = .{ .req_id = 42, .payload_byte = 0xEE } });
    _ = try w.schedule(85 * ns_per_ms, .{ .link_lost = error.RelayClosed });
    // Inject a stale/late completion for old token=1 after link lost -> must be discarded!
    _ = try w.schedule(100 * ns_per_ms, .{ .attempt_result = .{ .token = 1, .err = null } });
    // Inject temporary worker exhaustion + timer exhaustion window, then recover.
    _ = try w.schedule(110 * ns_per_ms, .{ .set_workers_exhausted = true });
    _ = try w.schedule(400 * ns_per_ms, .{ .set_workers_exhausted = false });

    try w.runUntil(4 * ns_per_s);
    try std.testing.expect(w.forged_probes_rejected == 1);
    try std.testing.expect(w.discards >= 1);
    try std.testing.expect(w.dispatch_failures >= 1);
    try std.testing.expectEqual(@as(u64, 0), w.observer.app_requests_replayed);
    try std.testing.expect(w.app_requests_failed_no_replay >= 1);
    try std.testing.expect(w.active_peer.eql(w.approved_peer));

    // Revoke peer -> late Relay delivery scheduled right after revoke MUST be fenced (NOT delivered)!
    const pre_revoke_epoch = w.peer_revoke_epoch;
    _ = try w.schedule(4 * ns_per_s + 10 * ns_per_ms, .revoke_peer);
    const late_env = AppEnvelope{
        .req_id = 99,
        .send_generation = w.machine.status.generation,
        .tx_seq = 999,
        .payload_byte = 0x99,
    };
    const late_payload = late_env.encode();
    var send_buf: [wire_frame_cap]u8 = undefined;
    const enc = try ws.encodeSendMessage(&send_buf, w.approved_peer, 0, &late_payload);
    var raw_deliv: [wire_frame_cap]u8 = @splat(0);
    @memcpy(raw_deliv[0..enc.len], enc);
    raw_deliv[0] = ws.frame_deliver;
    const delivered_before = w.relay_frames_delivered;
    _ = try w.schedule(4 * ns_per_s + 20 * ns_per_ms, .{ .relay_deliver_frame = .{
        .len = enc.len,
        .bytes = raw_deliv,
        .origin_revoke_epoch = pre_revoke_epoch,
    } });
    _ = try w.schedule(4 * ns_per_s + 50 * ns_per_ms, .shutdown);
    try w.runUntil(4 * ns_per_s + 100 * ns_per_ms);

    try w.observer.checkInvariants();
    const s = w.summary();
    try std.testing.expectEqual(delivered_before, s.relay_frames_delivered);
    try std.testing.expect(s.revoked_frames_fenced >= 1);
    try std.testing.expectEqual(@as(u64, 0), s.post_revoke_deliveries);
    try std.testing.expectEqual(@as(u32, 0), s.final_workers);
    try std.testing.expectEqual(@as(u32, 0), s.final_timers);
    try std.testing.expect(s.identity_preserved);
}

test "S3 M1: 30-day virtual-time simulation and bit-identical fixed-seed replay" {
    const seed: u64 = 0x0C70_1100_0003_0030;
    const run1 = try runThirtyDayScenario(std.testing.io, seed, 30);
    const run2 = try runThirtyDayScenario(std.testing.io, seed, 30);

    // Bit-for-bit replay determinism across 30 full virtual days!
    try std.testing.expectEqualSlices(u8, &run1.digest, &run2.digest);
    try std.testing.expectEqual(run1.total_turns, run2.total_turns);
    try std.testing.expectEqual(run1.trace_records, run2.trace_records);
    try std.testing.expectEqual(run1.final_generation, run2.final_generation);
    try std.testing.expectEqual(run1.promotions, run2.promotions);
    try std.testing.expectEqual(run1.fallbacks, run2.fallbacks);
    try std.testing.expectEqual(run1.revoked_frames_fenced, run2.revoked_frames_fenced);
    try std.testing.expectEqual(run1.stale_relay_frames_dropped, run2.stale_relay_frames_dropped);

    // Different seed produces a distinct trace digest while preserving all invariants.
    const run_other = try runThirtyDayScenario(std.testing.io, seed ^ 0x1, 30);
    try std.testing.expect(!std.mem.eql(u8, &run1.digest, &run_other.digest));

    // Verify 30-day virtual span AND active non-zero coverage of every defense (never vacuously zero!).
    try std.testing.expect(run1.final_now_ns >= 30 * ns_per_day);
    try std.testing.expectEqual(@as(u64, 30), run1.suspend_count);
    try std.testing.expect(run1.final_generation >= 30);
    try std.testing.expect(run1.promotions >= 20);
    try std.testing.expect(run1.fallbacks >= 20);
    try std.testing.expectEqual(@as(u64, 6), run1.revocation_events);
    try std.testing.expectEqual(@as(u64, 6), run1.reenroll_events);
    try std.testing.expect(run1.revoked_frames_fenced >= 12);
    try std.testing.expect(run1.stale_relay_frames_dropped >= 30);
    try std.testing.expect(run1.wrong_identity_frames_rejected >= 30);
    try std.testing.expect(run1.forged_probes_rejected >= 30);
    try std.testing.expect(run1.link_duplicates_dropped > 0);
    try std.testing.expect(run1.discards >= 30);
    try std.testing.expect(run1.audited_emits >= 90);
    try std.testing.expect(run1.audited_accepts > 0);
    // Audited violation counters MUST be 0.
    try std.testing.expectEqual(@as(u64, 0), run1.app_requests_replayed);
    try std.testing.expectEqual(@as(u64, 0), run1.post_revoke_deliveries);
    try std.testing.expectEqual(@as(u64, 0), run1.wrong_identity_deliveries);
    try std.testing.expectEqual(@as(u64, 0), run1.cross_gen_misdeliveries);
    try std.testing.expectEqual(@as(u64, 0), run1.duplicate_app_deliveries);
    try std.testing.expectEqual(@as(u32, 0), run1.final_workers);
    try std.testing.expectEqual(@as(u32, 0), run1.final_timers);
    try std.testing.expectEqual(@as(usize, 0), run1.final_queued_bytes);
    try std.testing.expect(run1.identity_preserved);
    try std.testing.expect(run1.max_stagnant_turns < 16);
}

test "S3 M1 regression: stale gen=1 relay_deliver_frame arriving during gen=2 must NOT satisfy or clear gen=2 req" {
    const policy = recovery.Policy{ .initial_ms = 50, .max_ms = 200, .max_attempts = 4 };
    var w = try RecoveryWorld.init(std.testing.io, 0xDEAD_0001, policy, null, .{});

    // 1. Register gen=1 at T=50ms.
    _ = try w.scheduleInitialResult(50 * ns_per_ms, null);
    try w.runUntil(55 * ns_per_ms);
    try std.testing.expectEqual(@as(u64, 1), w.machine.status.generation);

    // 2. Send req_id=101 on gen=1 with 500ms relay delay -> arrives at T=560ms!
    w.relay_link.profile = .{ .min_delay_ms = 500, .max_delay_ms = 500 };
    _ = try w.schedule(60 * ns_per_ms, .{ .app_send = .{ .req_id = 101, .payload_byte = 0x11 } });
    try w.runUntil(65 * ns_per_ms);
    // Restore fast relay RTT so gen=2 reconnects well before the stale gen=1 frame arrives at T=560ms.
    w.relay_link.profile = .{ .min_delay_ms = 20, .max_delay_ms = 20 };

    // 3. Lose link at T=80ms -> reconnects cleanly to gen=2 before T=400ms.
    _ = try w.schedule(80 * ns_per_ms, .{ .link_lost = error.ConnectionResetByPeer });
    try w.runUntil(400 * ns_per_ms);
    try std.testing.expectEqual(@as(u64, 2), w.machine.status.generation);
    try std.testing.expectEqual(.online, w.machine.status.phase);

    // 4. Send fresh req_id=202 on gen=2 with 200ms relay delay -> arrives at T=650ms.
    w.relay_link.profile = .{ .min_delay_ms = 200, .max_delay_ms = 200 };
    _ = try w.schedule(450 * ns_per_ms, .{ .app_send = .{ .req_id = 202, .payload_byte = 0x22 } });

    // 5. Advance to T=580ms (AFTER stale gen=1 frame arrives at T=560ms, BEFORE gen=2 frame at T=650ms).
    try w.runUntil(580 * ns_per_ms);
    // Stale gen=1 frame MUST be dropped: zero deliveries so far, stale counter=1, AND req_id=202 MUST still be in flight!
    try std.testing.expectEqual(@as(u64, 0), w.relay_frames_delivered);
    try std.testing.expectEqual(@as(u64, 1), w.stale_relay_frames_dropped);
    try std.testing.expectEqual(@as(?u64, 202), w.has_in_flight_app_req);

    // 6. Advance to T=700ms: only gen=2 req_id=202 is delivered (count=1), observer clean!
    try w.runUntil(700 * ns_per_ms);
    try std.testing.expectEqual(@as(u64, 1), w.relay_frames_delivered);
    try std.testing.expectEqual(@as(?u64, null), w.has_in_flight_app_req);
    try w.observer.checkInvariants();
}

test "S3 M1 negative control 1: link-level duplicate != app replay; re-emitting failed req_id fails with AppReplayDetected" {
    const policy = recovery.Policy{ .initial_ms = 50, .max_ms = 200, .max_attempts = 4 };

    // Positive contrast: 100% link-level wire duplication of ONE send -> link_duplicates_dropped=1, app_requests_replayed=0!
    {
        var w = try RecoveryWorld.init(std.testing.io, 0xF001, policy, null, .{});
        _ = try w.scheduleInitialResult(20 * ns_per_ms, null);
        _ = try w.schedule(30 * ns_per_ms, .{ .set_relay_link = .{
            .min_delay_ms = 10,
            .max_delay_ms = 10,
            .dup_ppm = 1_000_000, // 100% wire-level duplication
            .dup_extra_delay_ms = 15,
        } });
        _ = try w.schedule(40 * ns_per_ms, .{ .app_send = .{ .req_id = 500, .payload_byte = 0x10 } });
        try w.runUntil(120 * ns_per_ms);
        try std.testing.expectEqual(@as(u64, 1), w.relay_frames_delivered);
        try std.testing.expectEqual(@as(u64, 1), w.link_duplicates_dropped);
        try std.testing.expectEqual(@as(u64, 0), w.observer.app_requests_replayed);
        try w.observer.checkInvariants();
    }

    // Negative control: deliberately re-emitting failed req_id=501 on gen=2 MUST fail observer with AppReplayDetected!
    {
        var w = try RecoveryWorld.init(std.testing.io, 0xF002, policy, null, .{});
        _ = try w.scheduleInitialResult(20 * ns_per_ms, null);
        _ = try w.schedule(30 * ns_per_ms, .{ .set_relay_link = .{ .min_delay_ms = 10, .max_delay_ms = 10 } });
        _ = try w.schedule(40 * ns_per_ms, .{ .app_send = .{ .req_id = 501, .payload_byte = 0x11 } });
        _ = try w.schedule(45 * ns_per_ms, .{ .link_lost = error.RelayClosed });
        try w.runUntil(300 * ns_per_ms);
        try std.testing.expectEqual(@as(u64, 2), w.machine.status.generation);
        // Deliberately inject an illegal application replay of req_id=501 on gen=2!
        _ = try w.schedule(310 * ns_per_ms, .{ .app_send = .{ .req_id = 501, .payload_byte = 0x11 } });
        try w.runUntil(350 * ns_per_ms);
        try std.testing.expectEqual(@as(u64, 1), w.observer.app_requests_replayed);
        try std.testing.expectError(error.AppReplayDetected, w.observer.checkInvariants());
    }
}

test "S3 M1 negative control 2: bypassed revocation fence fails with PostRevokeDeliveryDetected (while revoked AND post-reenroll)" {
    const policy = recovery.Policy{ .initial_ms = 50, .max_ms = 200, .max_attempts = 4 };
    var w = try RecoveryWorld.init(std.testing.io, 0xF003, policy, null, .{});
    w.faults.bypass_revocation_fence = true;
    _ = try w.scheduleInitialResult(20 * ns_per_ms, null);
    _ = try w.schedule(30 * ns_per_ms, .{ .set_relay_link = .{ .min_delay_ms = 100, .max_delay_ms = 100 } });
    _ = try w.schedule(40 * ns_per_ms, .{ .app_send = .{ .req_id = 601, .payload_byte = 0x21 } });
    _ = try w.schedule(45 * ns_per_ms, .{ .set_relay_link = .{ .min_delay_ms = 300, .max_delay_ms = 300 } });
    _ = try w.schedule(50 * ns_per_ms, .{ .app_send = .{ .req_id = 602, .payload_byte = 0x22 } });
    // Revoke at T=60ms; req 601 arrives at T=140ms (while revoked), re-enroll at T=200ms, req 602 arrives at T=350ms (after re-enroll!).
    _ = try w.schedule(60 * ns_per_ms, .revoke_peer);
    _ = try w.schedule(200 * ns_per_ms, .reenroll_peer);
    try w.runUntil(400 * ns_per_ms);
    try std.testing.expectEqual(false, w.peer_revoked);
    try std.testing.expectEqual(@as(u64, 2), w.observer.post_revoke_deliveries);
    try std.testing.expectError(error.PostRevokeDeliveryDetected, w.observer.checkInvariants());
}

test "S3 M1 negative control 3: bypassed identity check fails with WrongIdentityDeliveryDetected" {
    const policy = recovery.Policy{ .initial_ms = 50, .max_ms = 200, .max_attempts = 4 };
    var w = try RecoveryWorld.init(std.testing.io, 0xF004, policy, null, .{});
    w.faults.bypass_identity_check = true;
    _ = try w.scheduleInitialResult(20 * ns_per_ms, null);
    _ = try w.schedule(40 * ns_per_ms, .{ .inject_wrong_identity_frame = .{
        .req_id = 701,
        .send_generation = 1,
        .payload_byte = 0x31,
    } });
    try w.runUntil(80 * ns_per_ms);
    try std.testing.expectEqual(@as(u64, 1), w.observer.wrong_identity_deliveries);
    try std.testing.expectEqual(false, w.observer.identity_preserved);
    try std.testing.expectError(error.WrongIdentityDeliveryDetected, w.observer.checkInvariants());
}

test "S3 M1 negative control 4: bypassed generation fence fails with CrossGenMisdeliveryDetected" {
    const policy = recovery.Policy{ .initial_ms = 50, .max_ms = 200, .max_attempts = 4 };
    var w = try RecoveryWorld.init(std.testing.io, 0xF005, policy, null, .{});
    w.faults.bypass_generation_fence = true;
    _ = try w.scheduleInitialResult(20 * ns_per_ms, null);
    _ = try w.schedule(30 * ns_per_ms, .{ .set_relay_link = .{ .min_delay_ms = 400, .max_delay_ms = 400 } });
    _ = try w.schedule(40 * ns_per_ms, .{ .app_send = .{ .req_id = 801, .payload_byte = 0x41 } });
    _ = try w.schedule(45 * ns_per_ms, .{ .set_relay_link = .{ .min_delay_ms = 10, .max_delay_ms = 10 } });
    _ = try w.schedule(50 * ns_per_ms, .{ .link_lost = error.RelayClosed });
    try w.runUntil(500 * ns_per_ms);
    try std.testing.expectEqual(@as(u64, 2), w.machine.status.generation);
    try std.testing.expectEqual(@as(u64, 1), w.observer.cross_gen_misdeliveries);
    try std.testing.expectError(error.CrossGenMisdeliveryDetected, w.observer.checkInvariants());
}

test "full audit history catches a late duplicate and fails closed on overflow" {
    const peer = (try identity.Identity.fromSeed(@splat(0xB2))).peerId();
    var audit = RecoveryObserver.init(peer);
    audit.observeGenerationInstalled(1);
    const first = AppEnvelope{ .req_id = 1, .send_generation = 1, .tx_seq = 1, .payload_byte = 42 };
    audit.observeEmit(1, 1, 1, 0);
    audit.observeReceiverAccept(first, 0, peer, peer);
    for (2..RecoveryObserver.max_audited_reqs + 1) |id| audit.observeEmit(id, id, 1, 0);
    try audit.checkInvariants();
    audit.observeReceiverAccept(first, 0, peer, peer);
    try std.testing.expectError(error.DuplicateAppDeliveryDetected, audit.checkInvariants());
    audit.observeEmit(99999, 99999, 1, 0);
    try std.testing.expectError(error.AuditCapacityExceeded, audit.checkInvariants());
}
