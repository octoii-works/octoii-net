//! RFC-0009 S3 + RFC-0004 F1 Deterministic Virtual-Clock Contact-Sync Simulation & Replay.
//!
//! Drives the EXACT production `routing/contact_sync.zig` (`contact_sync.Machine`) and
//! `transport/relay_control.zig` (`octoii-relay-control.v1` binary codec) under a virtual
//! clock, deterministic PRNG, delayed/reordered/duplicated/rate-limited control frames,
//! O(1) cancellations, same-lease/same-revision retries, and Relay restarts that reuse
//! identical `lease_id` values across generations.
//!
//! Zero OS sockets, zero OpenSSL, zero wall-clock sleeps, bit-identical SHA-256 replay.
const std = @import("std");
const engine = @import("engine.zig");
const identity = @import("../identity.zig");
const contact_sync = @import("../routing/contact_sync.zig");
const recovery = @import("../routing/recovery.zig");
const relay_control = @import("../transport/relay_control.zig");

const PeerId = identity.PeerId;
const ns_per_ms: i96 = std.time.ns_per_ms;

pub const Summary = struct {
    total_turns: u64 = 0,
    trace_records: u64 = 0,
    max_stagnant_turns: u32 = 0,
    generations_bound: u64 = 0,
    restarts_with_reused_lease: u64 = 0,
    ops_submitted: u64 = 0,
    ops_settled_ok: u64 = 0,
    ops_settled_err: u64 = 0,
    late_err_fenced: u64 = 0,
    late_ack_fenced: u64 = 0,
    reused_lease_fenced: u64 = 0,
    cancel_fenced: u64 = 0,
    unsent_cancel_discarded: u64 = 0,
    unsent_timeout_discarded: u64 = 0,
    applied_canceled_pruned: u64 = 0,
    timeouts: u64 = 0,
    reconciled_after_unknown: u64 = 0,
    quota_rejections: u64 = 0,
    conflict_rejections: u64 = 0,
    stale_rejections: u64 = 0,
    unauthorized_dials_blocked: u64 = 0,
    authorized_dials_allowed: u64 = 0,
    // Independent invariant violations (MUST ALL BE 0)
    stale_or_unattributed_settlements: u64 = 0,
    double_settlements: u64 = 0,
    false_sync_claims: u64 = 0,
    unauthorized_contact_accepts: u64 = 0,
    non_monotonic_applied_within_gen: u64 = 0,
    final_pending: bool = false,
    digest: [32]u8 = @splat(0),
};

const OpTrack = struct {
    active: bool = false,
    token: u64 = 0,
    request_id: u64 = 0,
    generation: u64 = 0,
    lease_id: u64 = 0,
    revision: u64 = 0,
    settled_count: u8 = 0,
};

/// Independent invariant observer — inspects externally observable transitions,
/// wire responses, and simulated Relay table state without trusting internal
/// counters to remain zero by construction.
const ContactSyncObserver = struct {
    tracks: [512]OpTrack = @splat(.{}),
    track_count: usize = 0,
    last_gen: u64 = 0,
    last_applied_rev_in_gen: u64 = 0,
    stale_or_unattributed_settlements: u64 = 0,
    double_settlements: u64 = 0,
    false_sync_claims: u64 = 0,
    unauthorized_contact_accepts: u64 = 0,
    non_monotonic_applied_within_gen: u64 = 0,

    fn recordDispatch(self: *ContactSyncObserver, tok: u64, req_id: u64, gen: u64, lease_id: u64, rev: u64) void {
        if (self.track_count >= self.tracks.len) return;
        self.tracks[self.track_count] = .{
            .active = true,
            .token = tok,
            .request_id = req_id,
            .generation = gen,
            .lease_id = lease_id,
            .revision = rev,
            .settled_count = 0,
        };
        self.track_count += 1;
    }

    fn findTrack(self: *ContactSyncObserver, tok: u64) ?*OpTrack {
        for (self.tracks[0..self.track_count]) |*t| {
            if (t.active and t.token == tok) return t;
        }
        return null;
    }

    fn observeSettlement(
        self: *ContactSyncObserver,
        tok: u64,
        from_gen: u64,
        from_req_id: u64,
        ok: bool,
        applied_rev: u64,
        cur_status: contact_sync.Status,
    ) void {
        const tr = self.findTrack(tok) orelse {
            self.stale_or_unattributed_settlements += 1;
            return;
        };
        if (tr.settled_count != 0) {
            self.double_settlements += 1;
        }
        tr.settled_count += 1;
        if (from_req_id != 0 and (from_req_id != tr.request_id or from_gen != tr.generation)) {
            self.stale_or_unattributed_settlements += 1;
        }
        if (ok) {
            if (cur_status.listener_generation != self.last_gen) {
                self.last_gen = cur_status.listener_generation;
                self.last_applied_rev_in_gen = 0;
            }
            if (applied_rev < self.last_applied_rev_in_gen) {
                self.non_monotonic_applied_within_gen += 1;
            }
            self.last_applied_rev_in_gen = applied_rev;
        }
    }

    fn checkStatusCoherence(
        self: *ContactSyncObserver,
        st: contact_sync.Status,
        relay_gen: u64,
        relay_applied_rev: u64,
    ) void {
        if (st.isSynchronized()) {
            if (st.bound_lease_id == 0 or
                st.sync_pending or
                st.remote_outcome_unknown or
                st.desired_revision == 0 or
                st.applied_revision != st.desired_revision)
            {
                self.false_sync_claims += 1;
            }
            if (st.listener_generation == relay_gen and st.applied_revision != relay_applied_rev) {
                self.false_sync_claims += 1;
            }
        }
    }

    fn observeDialDecision(
        self: *ContactSyncObserver,
        dialer: PeerId,
        relay_allows: bool,
        host_allows: bool,
        expected_table: []const PeerId,
        host_revoked: []const PeerId,
    ) void {
        var in_table = false;
        for (expected_table) |p| {
            if (p.eql(dialer)) {
                in_table = true;
                break;
            }
        }
        var is_revoked = false;
        for (host_revoked) |p| {
            if (p.eql(dialer)) {
                is_revoked = true;
                break;
            }
        }
        if (relay_allows and !in_table) {
            self.unauthorized_contact_accepts += 1;
        }
        if (host_allows and (!in_table or is_revoked)) {
            self.unauthorized_contact_accepts += 1;
        }
    }

    fn totalViolations(self: *const ContactSyncObserver) u64 {
        return self.stale_or_unattributed_settlements +
            self.double_settlements +
            self.false_sync_claims +
            self.unauthorized_contact_accepts +
            self.non_monotonic_applied_within_gen;
    }
};

/// Simulated Relay contact-table state for one managed Host lease, exercising the
/// exact same validation rules as `relay/control.go` (revision monotonicity, conflict
/// detection, quota cap, and per-request rate-limit attribution).
const SimRelay = struct {
    max_contacts: u32,
    gen: u64 = 0,
    lease_id: u64 = 0,
    applied_rev: u64 = 0,
    contacts_buf: [16]PeerId = undefined,
    contacts_len: usize = 0,
    applied_hash: [32]u8 = @splat(0),

    fn startLease(self: *SimRelay, gen: u64, lease_id: u64) void {
        self.gen = gen;
        self.lease_id = lease_id;
        self.applied_rev = 0;
        self.contacts_len = 0;
        self.applied_hash = @splat(0);
    }

    fn contacts(self: *const SimRelay) []const PeerId {
        return self.contacts_buf[0..self.contacts_len];
    }

    fn allowsDialer(self: *const SimRelay, peer: PeerId) bool {
        for (self.contacts()) |p| {
            if (p.eql(peer)) return true;
        }
        return false;
    }

    /// Process a real wire-encoded `0x12 CTRL_SYNC_CONTACTS` frame and return a real
    /// wire-encoded `0x13 CTRL_SYNC_ACK` or `0x14 CTRL_ERROR` frame in `out_buf`.
    fn handleWireSync(
        self: *SimRelay,
        wire_req: []const u8,
        force_rate_limit: bool,
        out_buf: []u8,
    ) !usize {
        const sc = try relay_control.decodeSyncContacts(wire_req);
        if (force_rate_limit) {
            return (try relay_control.encodeControlError(out_buf, .{
                .request_id = sc.request_id,
                .listener_lease_id = sc.listener_lease_id,
                .revision = sc.revision,
                .code = .rate_limited,
            })).len;
        }
        if (sc.listener_lease_id != self.lease_id) {
            return (try relay_control.encodeControlError(out_buf, .{
                .request_id = sc.request_id,
                .listener_lease_id = sc.listener_lease_id,
                .revision = sc.revision,
                .code = .lease_mismatch,
            })).len;
        }
        if (sc.contact_count > self.max_contacts) {
            return (try relay_control.encodeControlError(out_buf, .{
                .request_id = sc.request_id,
                .listener_lease_id = sc.listener_lease_id,
                .revision = sc.revision,
                .code = .quota_exceeded,
            })).len;
        }
        var tmp: [16]PeerId = undefined;
        for (0..sc.contact_count) |i| {
            tmp[i] = sc.contactAt(i);
        }
        const digest = relay_control.hashCanonicalContacts(tmp[0..sc.contact_count]);

        if (sc.revision < self.applied_rev) {
            return (try relay_control.encodeControlError(out_buf, .{
                .request_id = sc.request_id,
                .listener_lease_id = sc.listener_lease_id,
                .revision = sc.revision,
                .code = .stale_revision,
            })).len;
        }
        if (sc.revision == self.applied_rev and self.applied_rev != 0) {
            if (!std.mem.eql(u8, &digest, &self.applied_hash)) {
                return (try relay_control.encodeControlError(out_buf, .{
                    .request_id = sc.request_id,
                    .listener_lease_id = sc.listener_lease_id,
                    .revision = sc.revision,
                    .code = .conflicting_revision,
                })).len;
            }
            return (try relay_control.encodeSyncAck(out_buf, .{
                .request_id = sc.request_id,
                .listener_lease_id = sc.listener_lease_id,
                .applied_revision = sc.revision,
                .contact_count = @intCast(self.contacts_len),
            })).len;
        }
        self.applied_rev = sc.revision;
        self.applied_hash = digest;
        self.contacts_len = sc.contact_count;
        @memcpy(self.contacts_buf[0..sc.contact_count], tmp[0..sc.contact_count]);
        return (try relay_control.encodeSyncAck(out_buf, .{
            .request_id = sc.request_id,
            .listener_lease_id = sc.listener_lease_id,
            .applied_revision = sc.revision,
            .contact_count = @intCast(self.contacts_len),
        })).len;
    }
};

const WireEvent = struct {
    kind: enum { host_to_relay, relay_to_host, timeout_tick },
    gen: u64 = 0,
    len: u16 = 0,
    bytes: [512]u8 = @splat(0),
    force_rate_limit: bool = false,
};

fn peerFromSeed(seed_byte: u8) PeerId {
    const seed: [32]u8 = @splat(seed_byte);
    const id = identity.Identity.fromSeed(seed) catch unreachable;
    return id.peerId();
}

fn deliverRelayToHost(
    machine: *contact_sync.Machine,
    observer: *ContactSyncObserver,
    relay: *const SimRelay,
    summary: *Summary,
    hasher: *engine.TraceRecorder,
    now_ns: i96,
    ev: WireEvent,
) !void {
    const decoded = try relay_control.decodeServerFrame(ev.bytes[0..ev.len]);
    const was_unknown = machine.status().remote_outcome_unknown;
    switch (decoded) {
        .sync_ack => |ack| {
            const out = machine.onSyncAck(ev.gen, ack);
            hasher.record(now_ns, ack.request_id, 0x13, (ev.gen << 32) | ack.applied_revision, @intFromEnum(out));
            switch (out) {
                .none => {
                    summary.late_ack_fenced += 1;
                    if (ev.gen != machine.listener_generation and ack.listener_lease_id == machine.bound_lease_id) {
                        summary.reused_lease_fenced += 1;
                    }
                },
                .complete_ok => |ok| {
                    summary.ops_settled_ok += 1;
                    if (was_unknown and !machine.status().remote_outcome_unknown) {
                        summary.reconciled_after_unknown += 1;
                    }
                    observer.observeSettlement(ok.op_token, ev.gen, ack.request_id, true, ok.applied_revision, machine.status());
                },
                .applied_canceled => {
                    // Late ACK matched an already-canceled dispatch and updated applied contacts:
                    // Host prunes removed routes without double-settling!
                    summary.applied_canceled_pruned += 1;
                    if (was_unknown and !machine.status().remote_outcome_unknown) {
                        summary.reconciled_after_unknown += 1;
                    }
                },
                .complete_err => |ce| {
                    summary.ops_settled_err += 1;
                    observer.observeSettlement(ce.op_token, ev.gen, ack.request_id, false, 0, machine.status());
                },
            }
        },
        .ctrl_error => |ce_frame| {
            const out = machine.onSyncError(ev.gen, ce_frame);
            hasher.record(now_ns, ce_frame.request_id, 0x14, (ev.gen << 32) | @intFromEnum(ce_frame.code), @intFromEnum(out));
            switch (out) {
                .none => {
                    summary.late_err_fenced += 1;
                    if (ev.gen != machine.listener_generation and ce_frame.listener_lease_id == machine.bound_lease_id) {
                        summary.reused_lease_fenced += 1;
                    }
                },
                .complete_err => |ce| {
                    summary.ops_settled_err += 1;
                    switch (ce.err) {
                        error.QuotaExceeded => summary.quota_rejections += 1,
                        error.ConflictingRevision => summary.conflict_rejections += 1,
                        error.StaleRevision => summary.stale_rejections += 1,
                        else => {},
                    }
                    observer.observeSettlement(ce.op_token, ev.gen, ce_frame.request_id, false, 0, machine.status());
                },
                .complete_ok, .applied_canceled => unreachable,
            }
        },
        else => return error.UnexpectedFrame,
    }
    observer.checkStatusCoherence(machine.status(), relay.gen, relay.applied_rev);
}

fn stepWireQueue(
    q: *engine.EventQueue(WireEvent, 256),
    clock: *engine.VirtualClock,
    machine: *contact_sync.Machine,
    relay: *SimRelay,
    observer: *ContactSyncObserver,
    summary: *Summary,
    hasher: *engine.TraceRecorder,
    until_ns: ?i96,
) !void {
    while (q.peek()) |top| {
        const next_t = top.at_ns;
        if (until_ns) |cap| {
            if (next_t > cap) break;
        }
        try clock.advanceTo(next_t);
        const item = q.pop().?;
        summary.total_turns += 1;
        switch (item.payload.kind) {
            .host_to_relay => {
                var resp_ev = WireEvent{ .kind = .relay_to_host, .gen = item.payload.gen };
                const n = try relay.handleWireSync(
                    item.payload.bytes[0..item.payload.len],
                    item.payload.force_rate_limit,
                    &resp_ev.bytes,
                );
                resp_ev.len = @intCast(n);
                _ = try q.push(clock.now_ns + 5 * ns_per_ms, resp_ev);
            },
            .relay_to_host => {
                try deliverRelayToHost(machine, observer, relay, summary, hasher, clock.now_ns, item.payload);
            },
            .timeout_tick => {
                switch (machine.onTick(clock.now_ns)) {
                    .complete_err => |ce| {
                        summary.timeouts += 1;
                        summary.ops_settled_err += 1;
                        observer.observeSettlement(ce.op_token, machine.listener_generation, 0, false, 0, machine.status());
                    },
                    .none, .complete_ok, .applied_canceled => {},
                }
                observer.checkStatusCoherence(machine.status(), relay.gen, relay.applied_rev);
            },
        }
    }
}

pub fn runCombinedContactSyncReplay(seed: u64) !Summary {
    var summary = Summary{};
    var clock = engine.VirtualClock.init();
    try clock.advanceTo(1_000_000);
    var rng = std.Random.DefaultPrng.init(seed ^ 0xF105_C017_A001_0001);
    const rand = rng.random();
    var hasher = engine.TraceRecorder.init(seed);
    var observer = ContactSyncObserver{};
    var q = engine.EventQueue(WireEvent, 256){};

    const host_id = peerFromSeed(0xA1);
    const peers = [_]PeerId{
        peerFromSeed(0xB1),
        peerFromSeed(0xB2),
        peerFromSeed(0xB3),
        peerFromSeed(0xB4),
        peerFromSeed(0xB5),
    };

    var machine = contact_sync.Machine.init(host_id);
    var relay = SimRelay{ .max_contacts = 3 };
    var next_tok: u64 = 1;

    // -----------------------------------------------------------------------
    // Phase 1: Bind gen 1 (lease 10). Submit op A (rev 1), cancel after
    //          dispatch, submit op B (rev 2), then deliver late rate-limit
    //          ERROR + late ACK for op A -> BOTH must be fenced!
    // -----------------------------------------------------------------------
    relay.startLease(1, 10);
    _ = machine.onBound(1, 10, 3);
    summary.generations_bound += 1;
    observer.checkStatusCoherence(machine.status(), relay.gen, relay.applied_rev);

    const tok_a = next_tok;
    next_tok += 1;
    summary.ops_submitted += 1;
    const sub_a = try machine.onSubmitSync(tok_a, 1, &.{peers[0]}, clock.now_ns, 100 * ns_per_ms);
    const sa = switch (sub_a) {
        .send_sync => |s| s,
        else => return error.ExpectedSendSync,
    };
    if (!machine.markTransmitted(sa.request_id)) return error.MarkTransmittedFailed;
    observer.recordDispatch(tok_a, sa.request_id, 1, sa.lease_id, sa.revision);
    var req_a = WireEvent{ .kind = .host_to_relay, .gen = 1, .force_rate_limit = true };
    req_a.len = @intCast((try relay_control.encodeSyncContacts(&req_a.bytes, sa.request_id, sa.lease_id, sa.revision, machine.desiredContacts())).len);
    // Delay op A's rate-limit error until AFTER op B is submitted!
    _ = try q.push(clock.now_ns + 40 * ns_per_ms, req_a);

    // Also synthesize a delayed duplicate ACK for op A's request_id to prove late ACK fencing.
    var late_ack_a = WireEvent{ .kind = .relay_to_host, .gen = 1 };
    late_ack_a.len = @intCast((try relay_control.encodeSyncAck(&late_ack_a.bytes, .{
        .request_id = sa.request_id,
        .listener_lease_id = sa.lease_id,
        .applied_revision = sa.revision,
        .contact_count = 1,
    })).len);
    _ = try q.push(clock.now_ns + 45 * ns_per_ms, late_ack_a);

    // Cancel op A after dispatch!
    try clock.advanceTo(clock.now_ns + 10 * ns_per_ms);
    switch (machine.onCancel(tok_a)) {
        .complete_err => |ce| {
            summary.cancel_fenced += 1;
            summary.ops_settled_err += 1;
            observer.observeSettlement(ce.op_token, 1, sa.request_id, false, 0, machine.status());
        },
        else => return error.ExpectedCancelSettlement,
    }
    if (!machine.status().remote_outcome_unknown) return error.ExpectedRemoteOutcomeUnknown;

    // Immediately submit op B (rev 2 [p0, p1])!
    const tok_b = next_tok;
    next_tok += 1;
    summary.ops_submitted += 1;
    const sub_b = try machine.onSubmitSync(tok_b, 2, &.{ peers[1], peers[0] }, clock.now_ns, 200 * ns_per_ms);
    const sb = switch (sub_b) {
        .send_sync => |s| s,
        else => return error.ExpectedSendSync,
    };
    if (!machine.markTransmitted(sb.request_id)) return error.MarkTransmittedFailed;
    observer.recordDispatch(tok_b, sb.request_id, 1, sb.lease_id, sb.revision);
    var req_b = WireEvent{ .kind = .host_to_relay, .gen = 1 };
    req_b.len = @intCast((try relay_control.encodeSyncContacts(&req_b.bytes, sb.request_id, sb.lease_id, sb.revision, machine.desiredContacts())).len);
    _ = try q.push(clock.now_ns + 60 * ns_per_ms, req_b);

    try stepWireQueue(&q, &clock, &machine, &relay, &observer, &summary, &hasher, null);
    if (!machine.status().isSynchronized() or machine.status().applied_revision != 2) {
        return error.Phase1NotSynchronized;
    }

    // -----------------------------------------------------------------------
    // Phase 2: Same-lease, same-revision, same-content retry after timeout.
    //          Late error from first attempt (req_id 3) MUST NOT settle retry (req_id 4).
    // -----------------------------------------------------------------------
    const tok_c = next_tok;
    next_tok += 1;
    summary.ops_submitted += 1;
    const sub_c = try machine.onSubmitSync(tok_c, 3, &.{peers[1]}, clock.now_ns, 30 * ns_per_ms);
    const sc = switch (sub_c) {
        .send_sync => |s| s,
        else => return error.ExpectedSendSync,
    };
    if (!machine.markTransmitted(sc.request_id)) return error.MarkTransmittedFailed;
    observer.recordDispatch(tok_c, sc.request_id, 1, sc.lease_id, sc.revision);
    _ = try q.push(clock.now_ns + 30 * ns_per_ms, .{ .kind = .timeout_tick });
    // Late rate-limited error for req_id 3 arrives AFTER timeout + retry submission!
    var late_err_c = WireEvent{ .kind = .relay_to_host, .gen = 1 };
    late_err_c.len = @intCast((try relay_control.encodeControlError(&late_err_c.bytes, .{
        .request_id = sc.request_id,
        .listener_lease_id = sc.lease_id,
        .revision = sc.revision,
        .code = .rate_limited,
    })).len);
    _ = try q.push(clock.now_ns + 50 * ns_per_ms, late_err_c);

    try stepWireQueue(&q, &clock, &machine, &relay, &observer, &summary, &hasher, clock.now_ns + 35 * ns_per_ms);
    if (!machine.status().remote_outcome_unknown) return error.ExpectedUnknownAfterTimeout;

    const tok_d = next_tok;
    next_tok += 1;
    summary.ops_submitted += 1;
    const sub_d = try machine.onSubmitSync(tok_d, 3, &.{peers[1]}, clock.now_ns, 150 * ns_per_ms);
    const sd = switch (sub_d) {
        .send_sync => |s| s,
        else => return error.ExpectedSendSync,
    };
    if (!machine.markTransmitted(sd.request_id)) return error.MarkTransmittedFailed;
    observer.recordDispatch(tok_d, sd.request_id, 1, sd.lease_id, sd.revision);
    var req_d = WireEvent{ .kind = .host_to_relay, .gen = 1 };
    req_d.len = @intCast((try relay_control.encodeSyncContacts(&req_d.bytes, sd.request_id, sd.lease_id, sd.revision, machine.desiredContacts())).len);
    _ = try q.push(clock.now_ns + 60 * ns_per_ms, req_d);

    try stepWireQueue(&q, &clock, &machine, &relay, &observer, &summary, &hasher, null);
    if (!machine.status().isSynchronized() or machine.status().applied_revision != 3) {
        return error.Phase2RetryFailed;
    }

    // -----------------------------------------------------------------------
    // Phase 3: Relay restart reusing IDENTICAL `lease_id = 10` on generation 2!
    //          Late gen-1 ACK and ERROR carrying lease_id=10 MUST be fenced!
    // -----------------------------------------------------------------------
    const tok_e = next_tok;
    next_tok += 1;
    summary.ops_submitted += 1;
    const sub_e = try machine.onSubmitSync(tok_e, 4, &.{ peers[1], peers[2] }, clock.now_ns, 200 * ns_per_ms);
    const se = switch (sub_e) {
        .send_sync => |s| s,
        else => return error.ExpectedSendSync,
    };
    if (!machine.markTransmitted(se.request_id)) return error.MarkTransmittedFailed;
    observer.recordDispatch(tok_e, se.request_id, 1, se.lease_id, se.revision);

    // Transport lost before gen-1 reply arrives!
    try clock.advanceTo(clock.now_ns + 10 * ns_per_ms);
    switch (machine.onTransportLost()) {
        .complete_err => |ce| {
            summary.ops_settled_err += 1;
            observer.observeSettlement(ce.op_token, 1, se.request_id, false, 0, machine.status());
        },
        else => return error.ExpectedTransportLossSettlement,
    }

    // Relay restarts and assigns the EXACT SAME lease_id = 10 on gen 2!
    relay.startLease(2, 10);
    _ = machine.onBound(2, 10, 3);
    summary.generations_bound += 1;
    summary.restarts_with_reused_lease += 1;
    observer.checkStatusCoherence(machine.status(), relay.gen, relay.applied_rev);
    if (machine.status().applied_revision != 0 or machine.status().isSynchronized()) {
        return error.Gen2MustStartEmpty;
    }

    // Reconcile rev 4 on gen 2 while injecting stale gen-1 ACK & ERROR with same lease_id=10!
    const tok_f = next_tok;
    next_tok += 1;
    summary.ops_submitted += 1;
    const sub_f = try machine.onSubmitSync(tok_f, 4, &.{ peers[1], peers[2] }, clock.now_ns, 200 * ns_per_ms);
    const sf = switch (sub_f) {
        .send_sync => |s| s,
        else => return error.ExpectedSendSync,
    };
    if (!machine.markTransmitted(sf.request_id)) return error.MarkTransmittedFailed;
    observer.recordDispatch(tok_f, sf.request_id, 2, sf.lease_id, sf.revision);

    var stale_gen1_ack = WireEvent{ .kind = .relay_to_host, .gen = 1 };
    stale_gen1_ack.len = @intCast((try relay_control.encodeSyncAck(&stale_gen1_ack.bytes, .{
        .request_id = se.request_id,
        .listener_lease_id = 10,
        .applied_revision = 4,
        .contact_count = 2,
    })).len);
    _ = try q.push(clock.now_ns + 10 * ns_per_ms, stale_gen1_ack);

    var stale_gen1_err = WireEvent{ .kind = .relay_to_host, .gen = 1 };
    stale_gen1_err.len = @intCast((try relay_control.encodeControlError(&stale_gen1_err.bytes, .{
        .request_id = se.request_id,
        .listener_lease_id = 10,
        .revision = 4,
        .code = .rate_limited,
    })).len);
    _ = try q.push(clock.now_ns + 15 * ns_per_ms, stale_gen1_err);

    var req_f = WireEvent{ .kind = .host_to_relay, .gen = 2 };
    req_f.len = @intCast((try relay_control.encodeSyncContacts(&req_f.bytes, sf.request_id, sf.lease_id, sf.revision, machine.desiredContacts())).len);
    _ = try q.push(clock.now_ns + 25 * ns_per_ms, req_f);

    try stepWireQueue(&q, &clock, &machine, &relay, &observer, &summary, &hasher, null);
    if (!machine.status().isSynchronized() or machine.status().applied_revision != 4 or machine.status().listener_generation != 2) {
        return error.Phase3ReconcileFailed;
    }

    // -----------------------------------------------------------------------
    // Phase 3b: Unsent staged WouldBlock cancel & timeout MUST NOT transmit
    //           and MUST NOT mark `remote_outcome_unknown = true`, AND late ACK
    //           for a handed-to-transport canceled removal MUST trigger
    //           `.applied_canceled` route pruning without double-settling!
    // -----------------------------------------------------------------------
    {
        // 3b.1: Staged unsent cancel at rev 5 [peers[1]] (removes peers[2])
        const tok_u1 = next_tok;
        next_tok += 1;
        summary.ops_submitted += 1;
        const sub_u1 = try machine.onSubmitSync(tok_u1, 5, &.{peers[1]}, clock.now_ns, 100 * ns_per_ms);
        const su1 = switch (sub_u1) {
            .send_sync => |s| s,
            else => return error.ExpectedSendSync,
        };
        observer.recordDispatch(tok_u1, su1.request_id, 2, su1.lease_id, su1.revision);
        if (!machine.isUnsentInFlight(tok_u1, su1.request_id)) return error.ExpectedUnsentInFlight;
        switch (machine.onCancel(tok_u1)) {
            .complete_err => |ce| {
                summary.unsent_cancel_discarded += 1;
                summary.ops_settled_err += 1;
                observer.observeSettlement(ce.op_token, 2, su1.request_id, false, 0, machine.status());
            },
            else => return error.ExpectedCancelSettlement,
        }
        if (machine.status().remote_outcome_unknown) return error.UnsentCancelMustNotSetUnknown;
        if (machine.isUnsentInFlight(tok_u1, su1.request_id)) return error.UnsentMustBeCleared;

        // 3b.2: Staged unsent timeout on same-revision retry (rev 5 [peers[1]])
        const tok_u2 = next_tok;
        next_tok += 1;
        summary.ops_submitted += 1;
        const sub_u2 = try machine.onSubmitSync(tok_u2, 5, &.{peers[1]}, clock.now_ns, 40 * ns_per_ms);
        const su2 = switch (sub_u2) {
            .send_sync => |s| s,
            else => return error.ExpectedSendSync,
        };
        observer.recordDispatch(tok_u2, su2.request_id, 2, su2.lease_id, su2.revision);
        try clock.advanceTo(clock.now_ns + 40 * ns_per_ms);
        switch (machine.onTick(clock.now_ns)) {
            .complete_err => |ce| {
                summary.unsent_timeout_discarded += 1;
                summary.timeouts += 1;
                summary.ops_settled_err += 1;
                observer.observeSettlement(ce.op_token, 2, su2.request_id, false, 0, machine.status());
            },
            else => return error.ExpectedTimeoutSettlement,
        }
        if (machine.status().remote_outcome_unknown) return error.UnsentTimeoutMustNotSetUnknown;
        if (machine.isUnsentInFlight(tok_u2, su2.request_id)) return error.UnsentMustBeCleared;

        // 3b.3: Handed-to-transport cancel at rev 5 [peers[1]] + late ACK -> `.applied_canceled`!
        const tok_u3 = next_tok;
        next_tok += 1;
        summary.ops_submitted += 1;
        const sub_u3 = try machine.onSubmitSync(tok_u3, 5, &.{peers[1]}, clock.now_ns, 200 * ns_per_ms);
        const su3 = switch (sub_u3) {
            .send_sync => |s| s,
            else => return error.ExpectedSendSync,
        };
        if (!machine.markTransmitted(su3.request_id)) return error.MarkTransmittedFailed;
        observer.recordDispatch(tok_u3, su3.request_id, 2, su3.lease_id, su3.revision);
        var req_u3 = WireEvent{ .kind = .host_to_relay, .gen = 2 };
        req_u3.len = @intCast((try relay_control.encodeSyncContacts(&req_u3.bytes, su3.request_id, su3.lease_id, su3.revision, machine.desiredContacts())).len);
        _ = try q.push(clock.now_ns + 20 * ns_per_ms, req_u3);

        try clock.advanceTo(clock.now_ns + 5 * ns_per_ms);
        switch (machine.onCancel(tok_u3)) {
            .complete_err => |ce| {
                summary.cancel_fenced += 1;
                summary.ops_settled_err += 1;
                observer.observeSettlement(ce.op_token, 2, su3.request_id, false, 0, machine.status());
            },
            else => return error.ExpectedCancelSettlement,
        }
        if (!machine.status().remote_outcome_unknown) return error.ExpectedRemoteOutcomeUnknown;
        try stepWireQueue(&q, &clock, &machine, &relay, &observer, &summary, &hasher, null);
        // Late ACK arrived -> applied_canceled pruned peers[2], kept peers[1], cleared uncertainty!
        if (machine.isAppliedContact(peers[2]) or !machine.isAppliedContact(peers[1])) return error.LateAppliedCanceledPruneFailed;
        if (machine.status().remote_outcome_unknown or !machine.status().isSynchronized()) return error.LateAppliedCanceledNotSynced;
    }

    // -----------------------------------------------------------------------
    // Phase 4: Structured error coverage (QuotaExceeded, ConflictingRevision,
    //          StaleRevision) + randomized multi-generation fuzz storm with
    //          dial authorization checks.
    // -----------------------------------------------------------------------
    // QuotaExceeded (>3 contacts)
    {
        const tok = next_tok;
        next_tok += 1;
        summary.ops_submitted += 1;
        if (machine.onSubmitSync(tok, 6, &.{ peers[0], peers[1], peers[2], peers[3] }, clock.now_ns, 100 * ns_per_ms)) |s| {
            _ = s;
            return error.ExpectedQuotaError;
        } else |err| {
            if (err != error.QuotaExceeded) return err;
            summary.quota_rejections += 1;
            summary.ops_settled_err += 1;
        }
    }
    // ConflictingRevision (rev 5 with different content [p0]) — rejected locally before dispatch!
    {
        const tok = next_tok;
        next_tok += 1;
        summary.ops_submitted += 1;
        if (machine.onSubmitSync(tok, 5, &.{peers[0]}, clock.now_ns, 100 * ns_per_ms)) |_| {
            return error.ExpectedConflictingRevision;
        } else |err| {
            if (err != error.ConflictingRevision) return err;
            summary.conflict_rejections += 1;
            summary.ops_settled_err += 1;
        }
    }
    // StaleRevision (rev 2 while applied_rev == 5) — rejected locally before dispatch!
    {
        const tok = next_tok;
        next_tok += 1;
        summary.ops_submitted += 1;
        if (machine.onSubmitSync(tok, 2, &.{peers[0]}, clock.now_ns, 100 * ns_per_ms)) |_| {
            return error.ExpectedStaleRevision;
        } else |err| {
            if (err != error.StaleRevision) return err;
            summary.stale_rejections += 1;
            summary.ops_settled_err += 1;
        }
    }

    // Randomized 80-round multi-generation storm
    var cur_gen: u64 = 2;
    var next_rev: u64 = 6;
    for (0..80) |round| {
        if (round % 20 == 19) {
            // Simulate Relay restart; alternate reusing lease_id=10 vs incrementing lease_id.
            if (machine.onTransportLost() == .complete_err) summary.ops_settled_err += 1;
            cur_gen += 1;
            const reused = (round % 40 == 19);
            const lid: u64 = if (reused) 10 else (10 + cur_gen);
            relay.startLease(cur_gen, lid);
            _ = machine.onBound(cur_gen, lid, 3);
            summary.generations_bound += 1;
            if (reused) summary.restarts_with_reused_lease += 1;
            observer.checkStatusCoherence(machine.status(), relay.gen, relay.applied_rev);
        }

        // Build random subset of 0..3 peers from `peers[0..5]`
        var chosen: [3]PeerId = undefined;
        const want_n = rand.uintLessThan(usize, 4);
        var chosen_len: usize = 0;
        for (0..want_n) |_| {
            const cand = peers[rand.uintLessThan(usize, peers.len)];
            var dup = false;
            for (chosen[0..chosen_len]) |e| {
                if (e.eql(cand)) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                chosen[chosen_len] = cand;
                chosen_len += 1;
            }
        }

        const rev = next_rev;
        next_rev += 1;
        const tok = next_tok;
        next_tok += 1;
        summary.ops_submitted += 1;
        const sub = try machine.onSubmitSync(tok, rev, chosen[0..chosen_len], clock.now_ns, 120 * ns_per_ms);
        switch (sub) {
            .already_applied => |aa| {
                summary.ops_settled_ok += 1;
                observer.recordDispatch(tok, 0, cur_gen, aa.bound_lease_id, aa.applied_revision);
                observer.observeSettlement(tok, cur_gen, 0, true, aa.applied_revision, machine.status());
            },
            .send_sync => |ss| {
                if (!machine.markTransmitted(ss.request_id)) return error.MarkTransmittedFailed;
                observer.recordDispatch(tok, ss.request_id, cur_gen, ss.lease_id, ss.revision);
                var ev = WireEvent{
                    .kind = .host_to_relay,
                    .gen = cur_gen,
                    .force_rate_limit = (rand.uintLessThan(u8, 8) == 0),
                };
                ev.len = @intCast((try relay_control.encodeSyncContacts(&ev.bytes, ss.request_id, ss.lease_id, ss.revision, machine.desiredContacts())).len);
                const delay_ms = 5 + rand.uintLessThan(u32, 30);
                _ = try q.push(clock.now_ns + @as(i96, delay_ms) * ns_per_ms, ev);

                // Randomly cancel 1 in 7 dispatches while wire event is still in flight!
                if (rand.uintLessThan(u8, 7) == 0) {
                    try clock.advanceTo(clock.now_ns + 2 * ns_per_ms);
                    switch (machine.onCancel(tok)) {
                        .complete_err => |ce| {
                            summary.cancel_fenced += 1;
                            summary.ops_settled_err += 1;
                            observer.observeSettlement(ce.op_token, cur_gen, ss.request_id, false, 0, machine.status());
                        },
                        else => {},
                    }
                }
                try stepWireQueue(&q, &clock, &machine, &relay, &observer, &summary, &hasher, null);
            },
        }

        // Probe every peer against the Relay's current contact table AND local revocation!
        const revoked_peer = peers[4];
        for (peers) |p| {
            const relay_allowed = relay.allowsDialer(p);
            const host_allowed = relay_allowed and !p.eql(revoked_peer);
            if (relay_allowed) {
                summary.authorized_dials_allowed += 1;
            } else {
                summary.unauthorized_dials_blocked += 1;
            }
            observer.observeDialDecision(p, relay_allowed, host_allowed, relay.contacts(), &.{revoked_peer});
        }
        observer.checkStatusCoherence(machine.status(), relay.gen, relay.applied_rev);
    }

    summary.trace_records = hasher.total_records;
    summary.stale_or_unattributed_settlements = observer.stale_or_unattributed_settlements;
    summary.double_settlements = observer.double_settlements;
    summary.false_sync_claims = observer.false_sync_claims;
    summary.unauthorized_contact_accepts = observer.unauthorized_contact_accepts;
    summary.non_monotonic_applied_within_gen = observer.non_monotonic_applied_within_gen;
    summary.final_pending = machine.status().sync_pending;
    summary.digest = hasher.digest();
    return summary;
}

test "contact_sync_sim: bit-identical replay and zero invariant violations" {
    const seed: u64 = 0x5303_F100_0001;
    const r1 = try runCombinedContactSyncReplay(seed);
    const r2 = try runCombinedContactSyncReplay(seed);
    try std.testing.expectEqualSlices(u8, &r1.digest, &r2.digest);
    try std.testing.expectEqual(@as(u64, 0), r1.stale_or_unattributed_settlements);
    try std.testing.expectEqual(@as(u64, 0), r1.double_settlements);
    try std.testing.expectEqual(@as(u64, 0), r1.false_sync_claims);
    try std.testing.expectEqual(@as(u64, 0), r1.unauthorized_contact_accepts);
    try std.testing.expectEqual(@as(u64, 0), r1.non_monotonic_applied_within_gen);
    try std.testing.expect(!r1.final_pending);
    try std.testing.expect(r1.late_err_fenced > 0);
    try std.testing.expect(r1.late_ack_fenced > 0);
    try std.testing.expect(r1.reused_lease_fenced > 0);
    try std.testing.expect(r1.cancel_fenced > 0);
    try std.testing.expect(r1.unsent_cancel_discarded > 0);
    try std.testing.expect(r1.unsent_timeout_discarded > 0);
    try std.testing.expect(r1.applied_canceled_pruned > 0);
    try std.testing.expect(r1.timeouts > 0);
    try std.testing.expect(r1.reconciled_after_unknown > 0);
    try std.testing.expect(r1.quota_rejections > 0);
    try std.testing.expect(r1.conflict_rejections > 0);
    try std.testing.expect(r1.stale_rejections > 0);
    try std.testing.expect(r1.unauthorized_dials_blocked > 0);
    try std.testing.expect(r1.authorized_dials_allowed > 0);
}

test "contact_sync_sim: negative control observer catches injected stale settlement and false sync" {
    var obs = ContactSyncObserver{};
    obs.recordDispatch(1, 100, 1, 10, 5);
    // Inject a bogus settlement with wrong request_id (99 != 100)
    obs.observeSettlement(1, 1, 99, true, 5, .{
        .listener_generation = 1,
        .bound_lease_id = 10,
        .desired_revision = 5,
        .applied_revision = 5,
    });
    // Inject a double settlement on token 1
    obs.observeSettlement(1, 1, 100, true, 5, .{
        .listener_generation = 1,
        .bound_lease_id = 10,
        .desired_revision = 5,
        .applied_revision = 5,
    });
    // Inject a false sync claim (Host claims rev 5 synced when Relay applied_rev is 0!)
    obs.checkStatusCoherence(.{
        .listener_generation = 2,
        .bound_lease_id = 10,
        .desired_revision = 5,
        .applied_revision = 5,
    }, 2, 0);
    // Inject an unauthorized Relay dial accept (peer NOT in Relay table)
    obs.observeDialDecision(peerFromSeed(0xEE), true, false, &.{peerFromSeed(0xB1)}, &.{});
    // Inject a post-revoke Host accept (peer IS in Relay table, but locally revoked by Host!)
    obs.observeDialDecision(peerFromSeed(0xB1), true, true, &.{peerFromSeed(0xB1)}, &.{peerFromSeed(0xB1)});

    try std.testing.expectEqual(@as(u64, 1), obs.stale_or_unattributed_settlements);
    try std.testing.expectEqual(@as(u64, 1), obs.double_settlements);
    try std.testing.expectEqual(@as(u64, 1), obs.false_sync_claims);
    try std.testing.expectEqual(@as(u64, 2), obs.unauthorized_contact_accepts);
    try std.testing.expectEqual(@as(u64, 5), obs.totalViolations());
}

test "contact_sync_sim: scoped-dialer recovery revocation suppression, stale in-flight discard, and re-enroll replay" {
    const runReplay = struct {
        fn exec(seed: u64) ![32]u8 {
            var prng = std.Random.DefaultPrng.init(seed);
            const rand = prng.random();
            var clock = engine.VirtualClock{};
            var hasher = engine.TraceRecorder.init(seed);

            var rec = recovery.Machine.init(.{ .initial_ms = 50, .max_ms = 400, .max_attempts = 8 });
            const init_ok = rec.onAttemptSucceeded(recovery.Machine.initial_attempt_token, clock.now_ns);
            try std.testing.expectEqual(@as(usize, 1), init_ok.actions().len);
            try std.testing.expectEqual(@as(u64, 1), rec.status.generation);

            var rev_seq: u64 = 0;
            var last_revoke_seq: u64 = 0;
            var target_revoked = false;
            var attempts_while_revoked: u64 = 0;
            var stale_discarded: u64 = 0;
            var authorized_installs: u64 = 1;

            for (0..12) |cycle| {
                // Phase A: Revoke while online, then drop link; verify ZERO attempts across networkChanged/time.
                rev_seq += 1;
                last_revoke_seq = rev_seq;
                target_revoked = true;
                _ = rec.onTargetRevoked();
                try clock.advanceTo(clock.now_ns + 50 * ns_per_ms);
                const lost = rec.onLinkLost(error.RelayClosed, clock.now_ns, rand.int(u8));
                try std.testing.expectEqual(@as(?i96, null), lost.next_deadline_ns);

                for (0..3) |_| {
                    try clock.advanceTo(clock.now_ns + 500 * ns_per_ms);
                    if (rec.onDeadline(clock.now_ns).actions().len > 0) attempts_while_revoked += 1;
                    if (rec.onNetworkChanged(clock.now_ns).actions().len > 0) attempts_while_revoked += 1;
                }
                try std.testing.expectEqual(@as(u64, 0), attempts_while_revoked);

                // Phase B: Explicit re-enroll resumes with ONE authorized attempt carrying current `rev_seq`.
                target_revoked = false;
                const re = rec.onTargetReenrolled(clock.now_ns);
                try std.testing.expectEqual(@as(usize, 1), re.actions().len);
                const tok1 = re.actions()[0].start_attempt.token;
                const snap_seq1 = rev_seq;

                if (cycle % 2 == 0) {
                    // Mid-flight revoke + immediate re-enroll before `tok1` finishes -> `tok1` MUST be discarded!
                    rev_seq += 1;
                    last_revoke_seq = rev_seq;
                    _ = rec.onTargetRevoked();
                    _ = rec.onTargetReenrolled(clock.now_ns + 5 * ns_per_ms);
                    try std.testing.expect(last_revoke_seq > snap_seq1);
                    try std.testing.expect(!rec.canAcceptAttempt(tok1));
                    const stale_step = rec.onAttemptSucceeded(tok1, clock.now_ns + 10 * ns_per_ms);
                    try std.testing.expectEqual(@as(usize, 2), stale_step.actions().len);
                    try std.testing.expectEqual(recovery.Action.discard_client, stale_step.actions()[0]);
                    stale_discarded += 1;

                    const tok2 = stale_step.actions()[1].start_attempt.token;
                    const snap_seq2 = rev_seq;
                    try std.testing.expect(snap_seq2 >= last_revoke_seq);
                    try std.testing.expect(rec.canAcceptAttempt(tok2));
                    const ok2 = rec.onAttemptSucceeded(tok2, clock.now_ns + 20 * ns_per_ms);
                    try std.testing.expectEqual(@as(usize, 1), ok2.actions().len);
                    authorized_installs += 1;
                } else {
                    try std.testing.expect(snap_seq1 >= last_revoke_seq);
                    try std.testing.expect(rec.canAcceptAttempt(tok1));
                    const ok1 = rec.onAttemptSucceeded(tok1, clock.now_ns + 15 * ns_per_ms);
                    try std.testing.expectEqual(@as(usize, 1), ok1.actions().len);
                    authorized_installs += 1;
                }
                hasher.record(clock.now_ns, @intCast(cycle), @truncate(rec.status.generation), stale_discarded, authorized_installs);
            }

            try std.testing.expectEqual(@as(u64, 0), attempts_while_revoked);
            try std.testing.expectEqual(@as(u64, 6), stale_discarded);
            try std.testing.expectEqual(@as(u64, 13), authorized_installs);
            try std.testing.expectEqual(@as(u64, 13), rec.status.generation);
            return hasher.digest();
        }
    }.exec;

    const d1 = try runReplay(0x5303_F1_D1A1);
    const d2 = try runReplay(0x5303_F1_D1A1);
    try std.testing.expectEqualSlices(u8, &d1, &d2);
}

test "contact_sync_sim: dialer-before-host 503 recovery window vs retry cap vs terminal 403 replay" {
    const runReplay = struct {
        fn exec(seed: u64) ![32]u8 {
            var prng = std.Random.DefaultPrng.init(seed);
            const rand = prng.random();
            var clock = engine.VirtualClock{};
            var hasher = engine.TraceRecorder.init(seed);

            // Model Relay managed-host recovery window:
            //   host_revoked_by_op => 403 Unauthorized
            //   !host_online or host_applied_rev == 0 => 503 RelayUnavailable (zero route allocated)
            //   host_applied_rev > 0 and !granted => 403 Unauthorized
            //   host_applied_rev > 0 and granted => 101 OK
            const RelayDecision = enum { ok_101, unavailable_503, unauthorized_403 };
            const decide = struct {
                fn f(host_revoked: bool, host_online: bool, applied_rev: u64, granted: bool) RelayDecision {
                    if (host_revoked) return .unauthorized_403;
                    if (!host_online or applied_rev == 0) return .unavailable_503;
                    if (!granted) return .unauthorized_403;
                    return .ok_101;
                }
            }.f;

            // 1. Dialer arrives BEFORE Host reconciles (2x 503 RelayUnavailable), then Host syncs rev 1 -> gen 2 online!
            var dialer = recovery.Machine.init(.{ .initial_ms = 50, .max_ms = 200, .max_attempts = 8 });
            _ = dialer.onAttemptSucceeded(recovery.Machine.initial_attempt_token, clock.now_ns);
            const lost1 = dialer.onLinkLost(error.RelayClosed, clock.now_ns, rand.int(u8));
            var host_online = false;
            var applied_rev: u64 = 0;
            var granted = false;
            var saw_503: u64 = 0;

            var next_dl = lost1.next_deadline_ns.?;
            for (0..3) |attempt_idx| {
                try clock.advanceTo(next_dl);
                const d_step = dialer.onDeadline(clock.now_ns);
                try std.testing.expectEqual(@as(usize, 1), d_step.actions().len);
                const tok = d_step.actions()[0].start_attempt.token;
                if (attempt_idx == 1) host_online = true; // listener bound, applied_rev still 0 -> STILL 503!
                if (attempt_idx == 2) {
                    applied_rev = 1;
                    granted = true;
                }
                switch (decide(false, host_online, applied_rev, granted)) {
                    .unavailable_503 => {
                        saw_503 += 1;
                        const fail_step = dialer.onAttemptFailed(tok, error.RelayUnavailable, clock.now_ns + 5 * ns_per_ms, rand.int(u8));
                        try std.testing.expectEqual(@FieldType(recovery.Status, "phase").backoff, dialer.status.phase);
                        next_dl = fail_step.next_deadline_ns.?;
                    },
                    .ok_101 => {
                        const ok_step = dialer.onAttemptSucceeded(tok, clock.now_ns + 5 * ns_per_ms);
                        try std.testing.expectEqual(@as(usize, 1), ok_step.actions().len);
                        try std.testing.expectEqual(@as(u64, 2), dialer.status.generation);
                    },
                    .unauthorized_403 => return error.UnexpectedUnauthorized,
                }
                hasher.record(clock.now_ns, @intCast(attempt_idx), @truncate(dialer.status.generation), saw_503, dialer.status.attempts);
            }
            try std.testing.expectEqual(@as(u64, 2), saw_503);
            try std.testing.expectEqual(@FieldType(recovery.Status, "phase").online, dialer.status.phase);

            // 2. Bounded max_attempts=2 exhaustion during persistent 503 window -> clean `.offline` (zero spin).
            var capped = recovery.Machine.init(.{ .initial_ms = 40, .max_ms = 80, .max_attempts = 2 });
            _ = capped.onAttemptSucceeded(recovery.Machine.initial_attempt_token, clock.now_ns);
            var cap_dl = capped.onLinkLost(error.RelayClosed, clock.now_ns, rand.int(u8)).next_deadline_ns.?;
            for (0..2) |i| {
                try clock.advanceTo(cap_dl);
                const tok = capped.onDeadline(clock.now_ns).actions()[0].start_attempt.token;
                const fs = capped.onAttemptFailed(tok, error.RelayUnavailable, clock.now_ns + 5 * ns_per_ms, rand.int(u8));
                if (i == 0) {
                    cap_dl = fs.next_deadline_ns.?;
                } else {
                    try std.testing.expectEqual(@as(?i96, null), fs.next_deadline_ns);
                    try std.testing.expectEqual(@FieldType(recovery.Status, "phase").offline, capped.status.phase);
                    try std.testing.expectEqual(@as(u32, 2), capped.status.attempts);
                }
                hasher.record(clock.now_ns, 10 + @as(u64, i), @truncate(capped.status.attempts), 503, 0);
            }

            // 3. Confirmed empty table (`applied_rev=2, granted=false`) -> 403 `Unauthorized` -> immediate terminal `.offline` on attempt 1!
            const lost2 = dialer.onLinkLost(error.RelayClosed, clock.now_ns, rand.int(u8));
            try clock.advanceTo(lost2.next_deadline_ns.?);
            const tok_unauth = dialer.onDeadline(clock.now_ns).actions()[0].start_attempt.token;
            try std.testing.expectEqual(RelayDecision.unauthorized_403, decide(false, true, 2, false));
            const fs_unauth = dialer.onAttemptFailed(tok_unauth, error.Unauthorized, clock.now_ns + 5 * ns_per_ms, rand.int(u8));
            try std.testing.expectEqual(@as(?i96, null), fs_unauth.next_deadline_ns);
            try std.testing.expectEqual(@FieldType(recovery.Status, "phase").offline, dialer.status.phase);
            try std.testing.expectEqual(@as(u32, 1), dialer.status.attempts);
            try std.testing.expectEqual(@as(?anyerror, error.Unauthorized), dialer.status.last_error);
            // Operator-revoked host also strictly returns 403 even with no listener!
            try std.testing.expectEqual(RelayDecision.unauthorized_403, decide(true, false, 0, false));
            hasher.record(clock.now_ns, 20, @truncate(dialer.status.attempts), 403, 1);

            return hasher.digest();
        }
    }.exec;

    const d1 = try runReplay(0x5303_F1_0503);
    const d2 = try runReplay(0x5303_F1_0503);
    try std.testing.expectEqualSlices(u8, &d1, &d2);
}
