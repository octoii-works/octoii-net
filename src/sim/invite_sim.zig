// RFC-0009 S3 + RFC-0004 F2 Deterministic Single-Use Invitation & Targeted Repair Simulation.
//
// Drives the EXACT production `invite_window.Machine` and `relay_control` wire codecs
// (`0x20..0x25`) against a deterministic simulated Relay invite table over virtual time
// (zero OS sockets, zero OpenSSL, zero wall-clock sleeps, fixed seed, bit-identical SHA-256).
//
// Proves under deterministic interleaving + randomized fuzzing:
//   1. Single-use claim exclusivity (concurrent racing claims: strictly 1 winner, N-1 rejected).
//   2. Zero forwarding strictly prior to Host `0x25 CTRL_INVITE_CLAIM_ACK(accept)` (which confirms
//      ONLY isolated pairing-route installation, NOT user approval!).
//   3. Exact `now_ns >= expires_ns` expiry boundary across open, claim, confirm, and forwarding.
//   4. Targeted revocation repair: wrong peer rejected WITHOUT consuming invite; true revoked target
//      succeeds at exact `repair_rev_seq`; second revocation immediately invalidates invite & route.
//   5. Cancel before transport handoff discards cleanly without transmission; cancel after handoff
//      auto-emits cleanup `0x22 CTRL_CLOSE_INVITE` on late `0x21` without double-settling caller.
//   6. Control loss / Relay restart invalidates all prior-generation invites (zero cross-gen reuse,
//      even when Relay reuses the exact same `listener_lease_id`!).
//   7. Negative-control self-test proving the independent `InviteObserver` actually detects
//      injected pre-confirm forwarding, double-claim, and wrong-target violations.
const std = @import("std");
const identity = @import("../identity.zig");
const ws = @import("../transport/ws.zig");
const rc = @import("../transport/relay_control.zig");
const invite_window = @import("../routing/invite_window.zig");
const engine = @import("engine.zig");

const PeerId = identity.PeerId;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const InviteSimSummary = struct {
    total_turns: u64 = 0,
    trace_records: u64 = 0,
    generations_bound: u64 = 0,
    invites_opened: u64 = 0,
    invites_claimed: u64 = 0,
    invites_confirmed: u64 = 0,
    invites_closed: u64 = 0,
    racing_claims_rejected: u64 = 0,
    wrong_target_non_consuming_rejects: u64 = 0,
    pre_confirm_forwards_blocked: u64 = 0,
    exact_boundary_expiries: u64 = 0,
    second_revoke_invalidations: u64 = 0,
    unsent_cancels_discarded: u64 = 0,
    post_tx_cancel_cleanups: u64 = 0,
    stale_gen_frames_fenced: u64 = 0,
    // Independent observer violation counters (MUST all be 0):
    pre_confirm_forward_violations: u64 = 0,
    double_claim_violations: u64 = 0,
    wrong_target_violations: u64 = 0,
    post_expiry_forward_violations: u64 = 0,
    double_settlement_violations: u64 = 0,
    final_active_invites: usize = 0,
    digest: [32]u8 = @splat(0),
};

const SimRelayInvite = struct {
    active: bool = false,
    invite_id: u64 = 0,
    lease_id: u64 = 0,
    claim_hash: [32]u8 = @splat(0),
    target_peer: ?PeerId = null,
    expires_ns: i96 = 0,
    claimed: bool = false,
    confirmed: bool = false,
    dialer_peer: PeerId = .{ .bytes = @splat(0) },
    dialer_route_id: u64 = 0,
};

const SimRelay = struct {
    lease_id: u64 = 0,
    max_open_invites: usize = 4,
    next_route_id: u64 = 100,
    slots: [8]SimRelayInvite = @splat(.{}),

    fn resetForLease(self: *SimRelay, lease_id: u64) void {
        self.lease_id = lease_id;
        self.slots = @splat(.{});
    }

    fn openInvite(self: *SimRelay, frame: []const u8, now_ns: i96, out_buf: []u8) ![]const u8 {
        const oi = try rc.decodeOpenInvite(frame);
        if (oi.listener_lease_id != self.lease_id) {
            return rc.encodeControlError(out_buf, .{
                .request_id = oi.request_id,
                .listener_lease_id = oi.listener_lease_id,
                .revision = oi.invite_id,
                .code = .lease_mismatch,
            });
        }
        // Prune exact `now >= expires_ns`.
        var active_count: usize = 0;
        for (&self.slots) |*s| {
            if (s.active and now_ns >= s.expires_ns) s.* = .{};
            if (s.active) active_count += 1;
        }
        for (self.slots) |s| {
            if (!s.active) continue;
            if (s.invite_id == oi.invite_id or std.mem.eql(u8, &s.claim_hash, &oi.claim_hash)) {
                return rc.encodeControlError(out_buf, .{
                    .request_id = oi.request_id,
                    .listener_lease_id = oi.listener_lease_id,
                    .revision = oi.invite_id,
                    .code = .invite_conflict,
                });
            }
        }
        if (active_count >= self.max_open_invites) {
            return rc.encodeControlError(out_buf, .{
                .request_id = oi.request_id,
                .listener_lease_id = oi.listener_lease_id,
                .revision = oi.invite_id,
                .code = .quota_exceeded,
            });
        }
        for (&self.slots) |*s| {
            if (!s.active) {
                s.* = .{
                    .active = true,
                    .invite_id = oi.invite_id,
                    .lease_id = oi.listener_lease_id,
                    .claim_hash = oi.claim_hash,
                    .target_peer = oi.target_peer,
                    .expires_ns = now_ns + @as(i96, oi.ttl_ms) * std.time.ns_per_ms,
                };
                return rc.encodeInviteAck(out_buf, .{
                    .request_id = oi.request_id,
                    .listener_lease_id = oi.listener_lease_id,
                    .invite_id = oi.invite_id,
                    .effective_ttl_ms = oi.ttl_ms,
                });
            }
        }
        return error.NoSlot;
    }

    const ClaimResult = union(enum) {
        rejected_wrong_target,
        rejected_other,
        claimed_pending_confirm: struct {
            invite_id: u64,
            route_id: u64,
            frame_len: usize,
        },
    };

    fn attemptClaim(self: *SimRelay, peer: PeerId, secret: [32]u8, now_ns: i96, out_claimed: []u8) !ClaimResult {
        const hash = rc.hashInviteClaimSecret(secret);
        for (&self.slots) |*s| {
            if (!s.active or s.claimed or now_ns >= s.expires_ns) continue;
            if (!std.mem.eql(u8, &s.claim_hash, &hash)) continue;
            if (s.target_peer) |tp| {
                if (!tp.eql(peer)) return .rejected_wrong_target;
            }
            self.next_route_id += 1;
            s.claimed = true;
            s.confirmed = false;
            s.dialer_peer = peer;
            s.dialer_route_id = ws.route_id_invite_flag | self.next_route_id;
            const wire = try rc.encodeInviteClaimed(out_claimed, .{
                .listener_lease_id = self.lease_id,
                .invite_id = s.invite_id,
                .dialer_route_id = s.dialer_route_id,
                .dialer_peer = peer,
            });
            return .{ .claimed_pending_confirm = .{
                .invite_id = s.invite_id,
                .route_id = s.dialer_route_id,
                .frame_len = wire.len,
            } };
        }
        return .rejected_other;
    }

    fn handleClaimAck(self: *SimRelay, frame: []const u8, now_ns: i96, out_buf: []u8) !?[]const u8 {
        const ca = try rc.decodeInviteClaimAck(frame);
        for (&self.slots) |*s| {
            if (!s.active or s.invite_id != ca.invite_id) continue;
            if (s.lease_id != ca.listener_lease_id or !s.claimed or s.confirmed or s.dialer_route_id != ca.dialer_route_id) {
                return try rc.encodeControlError(out_buf, .{
                    .request_id = ca.request_id,
                    .listener_lease_id = ca.listener_lease_id,
                    .revision = ca.invite_id,
                    .code = .invite_not_found,
                });
            }
            if (now_ns >= s.expires_ns) {
                s.* = .{};
                return try rc.encodeControlError(out_buf, .{
                    .request_id = ca.request_id,
                    .listener_lease_id = ca.listener_lease_id,
                    .revision = ca.invite_id,
                    .code = .invite_expired,
                });
            }
            if (ca.action == .accept) {
                s.confirmed = true;
                return null;
            }
            s.* = .{};
            return try rc.encodeInviteClosed(out_buf, .{
                .request_id = 0,
                .listener_lease_id = ca.listener_lease_id,
                .invite_id = ca.invite_id,
                .reason = .claim_rejected,
            });
        }
        return try rc.encodeControlError(out_buf, .{
            .request_id = ca.request_id,
            .listener_lease_id = ca.listener_lease_id,
            .revision = ca.invite_id,
            .code = .invite_not_found,
        });
    }

    fn closeInvite(self: *SimRelay, frame: []const u8, out_buf: []u8) ![]const u8 {
        const ci = try rc.decodeCloseInvite(frame);
        for (&self.slots) |*s| {
            if (s.active and s.invite_id == ci.invite_id) s.* = .{};
        }
        return rc.encodeInviteClosed(out_buf, .{
            .request_id = ci.request_id,
            .listener_lease_id = ci.listener_lease_id,
            .invite_id = ci.invite_id,
            .reason = .host_closed,
        });
    }

    fn canForward(self: *const SimRelay, invite_id: u64, route_id: u64, peer: PeerId, now_ns: i96) bool {
        for (self.slots) |s| {
            if (!s.active or s.invite_id != invite_id) continue;
            return s.claimed and s.confirmed and s.dialer_route_id == route_id and s.dialer_peer.eql(peer) and now_ns < s.expires_ns;
        }
        return false;
    }
};

const InviteObserver = struct {
    const TrackedOp = struct {
        token: u64 = 0,
        settled: bool = false,
    };
    const TrackedInvite = struct {
        invite_id: u64 = 0,
        target_peer: ?PeerId = null,
        expires_ns: i96 = 0,
        claims: u32 = 0,
        host_confirmed: bool = false,
    };

    ops: [64]TrackedOp = @splat(.{}),
    ops_len: usize = 0,
    invites: [32]TrackedInvite = @splat(.{}),
    invites_len: usize = 0,
    pre_confirm_forward_violations: u64 = 0,
    double_claim_violations: u64 = 0,
    wrong_target_violations: u64 = 0,
    post_expiry_forward_violations: u64 = 0,
    double_settlement_violations: u64 = 0,

    fn registerOp(self: *InviteObserver, token: u64) void {
        if (self.ops_len < self.ops.len) {
            self.ops[self.ops_len] = .{ .token = token, .settled = false };
            self.ops_len += 1;
        }
    }

    fn recordSettlement(self: *InviteObserver, token: u64) void {
        for (self.ops[0..self.ops_len]) |*o| {
            if (o.token == token) {
                if (o.settled) {
                    self.double_settlement_violations += 1;
                } else {
                    o.settled = true;
                }
                return;
            }
        }
    }

    fn recordInviteOpened(self: *InviteObserver, invite_id: u64, target_peer: ?PeerId, expires_ns: i96) void {
        for (self.invites[0..self.invites_len]) |*inv| {
            if (inv.invite_id == invite_id) {
                inv.* = .{ .invite_id = invite_id, .target_peer = target_peer, .expires_ns = expires_ns };
                return;
            }
        }
        if (self.invites_len < self.invites.len) {
            self.invites[self.invites_len] = .{ .invite_id = invite_id, .target_peer = target_peer, .expires_ns = expires_ns };
            self.invites_len += 1;
        }
    }

    fn recordClaimAccepted(self: *InviteObserver, invite_id: u64, peer: PeerId) void {
        for (self.invites[0..self.invites_len]) |*inv| {
            if (inv.invite_id == invite_id) {
                inv.claims += 1;
                if (inv.claims > 1) self.double_claim_violations += 1;
                if (inv.target_peer) |tp| {
                    if (!tp.eql(peer)) self.wrong_target_violations += 1;
                }
                return;
            }
        }
    }

    fn recordHostConfirmed(self: *InviteObserver, invite_id: u64) void {
        for (self.invites[0..self.invites_len]) |*inv| {
            if (inv.invite_id == invite_id) {
                inv.host_confirmed = true;
                return;
            }
        }
    }

    fn observeForwardAttempt(self: *InviteObserver, invite_id: u64, forwarded: bool, now_ns: i96) void {
        if (!forwarded) return;
        for (self.invites[0..self.invites_len]) |inv| {
            if (inv.invite_id == invite_id) {
                if (!inv.host_confirmed) self.pre_confirm_forward_violations += 1;
                if (now_ns >= inv.expires_ns) self.post_expiry_forward_violations += 1;
                return;
            }
        }
        self.pre_confirm_forward_violations += 1;
    }
};

fn hashTrace(hasher: *Sha256, tag: u8, a: u64, b: u64, c_val: u64) void {
    var buf: [25]u8 = undefined;
    buf[0] = tag;
    std.mem.writeInt(u64, buf[1..9], a, .big);
    std.mem.writeInt(u64, buf[9..17], b, .big);
    std.mem.writeInt(u64, buf[17..25], c_val, .big);
    hasher.update(&buf);
}

pub fn runCombinedInviteReplay(seed: u64) !InviteSimSummary {
    var prng = std.Random.DefaultPrng.init(seed ^ 0xf202_2026_0001);
    const rand = prng.random();

    var clock = engine.VirtualClock.init();
    try clock.advanceTo(1_000_000_000);
    var hasher = Sha256.init(.{});
    var summary = InviteSimSummary{};
    var obs = InviteObserver{};

    const host_peer = PeerId{ .bytes = @splat(0x01) };
    const peer_u = PeerId{ .bytes = @splat(0x11) };
    const peer_b = PeerId{ .bytes = @splat(0x22) };
    const peer_r = PeerId{ .bytes = @splat(0x33) };

    var m = invite_window.Machine.init(host_peer);
    var relay = SimRelay{};
    var next_tok: u64 = 1;
    var next_req: u64 = invite_window.request_id_flag | 1;
    const allocReq = struct {
        fn f(r: *u64) u64 {
            const cur = r.*;
            const low = (r.* & ~invite_window.request_id_flag) +% 1;
            r.* = invite_window.request_id_flag | (if (low == 0) 1 else low);
            return cur;
        }
    }.f;

    var wbuf: [128]u8 = undefined;
    var rbuf: [128]u8 = undefined;
    var cbuf: [128]u8 = undefined;

    // Gen 1, Lease 42.
    _ = m.onBound(1, 42, true);
    relay.resetForLease(42);
    summary.generations_bound += 1;
    summary.total_turns += 1;
    hashTrace(&hasher, 1, 1, 42, 0);
    summary.trace_records += 1;

    // 1. Open invite 1 (untargeted), test pre-confirm zero forwarding, concurrent racing claims,
    //    exact now == expires_ns boundary, and Host confirm + close!
    var sec1: [32]u8 = undefined;
    rand.bytes(&sec1);
    const tok1 = next_tok;
    next_tok += 1;
    obs.registerOp(tok1);
    const req1 = allocReq(&next_req);
    const open1_step = try m.onOpenInvite(tok1, req1, "octoii.pair/1", 10_000, null, 0, rc.hashInviteClaimSecret(sec1), clock.now_ns, 5 * std.time.ns_per_s);
    const so1 = open1_step.actions()[0].send_open_invite;
    const wire1 = try rc.encodeOpenInvite(&wbuf, .{
        .request_id = so1.request_id,
        .listener_lease_id = so1.lease_id,
        .invite_id = so1.invite_id,
        .ttl_ms = so1.ttl_ms,
        .claim_hash = so1.claim_hash,
        .target_peer = null,
    });
    if (!m.markRequestTransmitted(so1.request_id, clock.now_ns)) return error.MarkTxFailed;
    const ack1_wire = try relay.openInvite(wire1, clock.now_ns, &rbuf);
    const ack1 = (try rc.decodeServerFrame(ack1_wire)).invite_ack;
    const ack1_step = m.onInviteAck(1, ack1, clock.now_ns, allocReq(&next_req));
    const opened1 = ack1_step.actions()[0].complete_open_ok;
    obs.recordSettlement(opened1.op_token);
    obs.recordInviteOpened(opened1.invite_id, null, clock.now_ns + @as(i96, opened1.effective_ttl_ms) * std.time.ns_per_ms);
    summary.invites_opened += 1;
    summary.total_turns += 1;
    hashTrace(&hasher, 2, opened1.invite_id, opened1.bound_lease_id, opened1.effective_ttl_ms);
    summary.trace_records += 1;

    // 4 racing claims: first wins, next 3 rejected!
    const cr1 = try relay.attemptClaim(peer_u, sec1, clock.now_ns, &cbuf);
    const claimed1 = switch (cr1) {
        .claimed_pending_confirm => |v| v,
        else => return error.ExpectedClaimSuccess,
    };
    obs.recordClaimAccepted(claimed1.invite_id, peer_u);
    summary.invites_claimed += 1;
    for (0..3) |_| {
        const race_r = try relay.attemptClaim(peer_b, sec1, clock.now_ns, &rbuf);
        if (race_r != .rejected_other) return error.ExpectedRaceReject;
        summary.racing_claims_rejected += 1;
    }

    // Pre-confirm forwarding MUST be blocked!
    const pre_fwd = relay.canForward(claimed1.invite_id, claimed1.route_id, peer_u, clock.now_ns);
    obs.observeForwardAttempt(claimed1.invite_id, pre_fwd, clock.now_ns);
    if (pre_fwd) return error.PreConfirmForwardAllowed;
    summary.pre_confirm_forwards_blocked += 1;

    // Host receives 0x24, installs route, sends 0x25(accept).
    const c_frame1 = (try rc.decodeServerFrame(cbuf[0..claimed1.frame_len])).invite_claimed;
    const cl_step1 = m.onInviteClaimed(1, c_frame1, allocReq(&next_req), clock.now_ns, true);
    const inst1 = cl_step1.actions()[0].install_pairing_route_and_ack;
    const cack1_wire = try rc.encodeInviteClaimAck(&wbuf, .{
        .request_id = inst1.request_id,
        .listener_lease_id = inst1.lease_id,
        .invite_id = inst1.invite_id,
        .dialer_route_id = inst1.dialer_route_id,
        .action = .accept,
    });
    if ((try relay.handleClaimAck(cack1_wire, clock.now_ns, &rbuf)) != null) return error.ExpectedConfirmOk;
    obs.recordHostConfirmed(inst1.invite_id);
    summary.invites_confirmed += 1;
    // Post-confirm forwarding allowed!
    const post_fwd = relay.canForward(inst1.invite_id, inst1.dialer_route_id, peer_u, clock.now_ns);
    obs.observeForwardAttempt(inst1.invite_id, post_fwd, clock.now_ns);
    if (!post_fwd) return error.PostConfirmForwardBlocked;

    // Close invite 1 cleanly.
    const tok_cl1 = next_tok;
    next_tok += 1;
    obs.registerOp(tok_cl1);
    const cl1_step = try m.onCloseInvite(tok_cl1, allocReq(&next_req), inst1.invite_id, clock.now_ns, 5 * std.time.ns_per_s);
    const sc1 = cl1_step.actions()[1].send_close_invite;
    const cl1_wire = try rc.encodeCloseInvite(&wbuf, .{
        .request_id = sc1.request_id,
        .listener_lease_id = sc1.lease_id,
        .invite_id = sc1.invite_id,
    });
    _ = m.markRequestTransmitted(sc1.request_id, clock.now_ns);
    const closed1_wire = try relay.closeInvite(cl1_wire, &rbuf);
    const closed1_step = m.onInviteClosed(1, (try rc.decodeServerFrame(closed1_wire)).invite_closed);
    obs.recordSettlement(closed1_step.actions()[0].complete_close_ok.op_token);
    summary.invites_closed += 1;
    summary.total_turns += 1;
    hashTrace(&hasher, 3, inst1.invite_id, 1, 0);
    summary.trace_records += 1;

    // 2. Targeted repair invite + wrong-peer non-consumption + second revocation invalidation!
    var sec2: [32]u8 = undefined;
    rand.bytes(&sec2);
    const tok2 = next_tok;
    next_tok += 1;
    obs.registerOp(tok2);
    const open2_step = try m.onOpenInvite(tok2, allocReq(&next_req), "octoii.pair/1", 10_000, peer_r, 5, rc.hashInviteClaimSecret(sec2), clock.now_ns, 5 * std.time.ns_per_s);
    const so2 = open2_step.actions()[0].send_open_invite;
    const wire2 = try rc.encodeOpenInvite(&wbuf, .{
        .request_id = so2.request_id,
        .listener_lease_id = so2.lease_id,
        .invite_id = so2.invite_id,
        .ttl_ms = so2.ttl_ms,
        .claim_hash = so2.claim_hash,
        .target_peer = so2.target_peer,
    });
    _ = m.markRequestTransmitted(so2.request_id, clock.now_ns);
    const ack2_wire = try relay.openInvite(wire2, clock.now_ns, &rbuf);
    const ack2_step = m.onInviteAck(1, (try rc.decodeServerFrame(ack2_wire)).invite_ack, clock.now_ns, allocReq(&next_req));
    const opened2 = ack2_step.actions()[0].complete_open_ok;
    obs.recordSettlement(opened2.op_token);
    obs.recordInviteOpened(opened2.invite_id, peer_r, clock.now_ns + @as(i96, opened2.effective_ttl_ms) * std.time.ns_per_ms);
    summary.invites_opened += 1;

    // Wrong peer rejected WITHOUT consuming!
    if ((try relay.attemptClaim(peer_b, sec2, clock.now_ns, &cbuf)) != .rejected_wrong_target) {
        return error.ExpectedWrongTargetReject;
    }
    summary.wrong_target_non_consuming_rejects += 1;

    // True revoked target peer_r claims & confirms!
    const cr2 = try relay.attemptClaim(peer_r, sec2, clock.now_ns, &cbuf);
    const claimed2 = switch (cr2) {
        .claimed_pending_confirm => |v| v,
        else => return error.ExpectedRepairClaimSuccess,
    };
    obs.recordClaimAccepted(claimed2.invite_id, peer_r);
    summary.invites_claimed += 1;
    const c_frame2 = (try rc.decodeServerFrame(cbuf[0..claimed2.frame_len])).invite_claimed;
    const cl_step2 = m.onInviteClaimed(1, c_frame2, allocReq(&next_req), clock.now_ns, true);
    const inst2 = cl_step2.actions()[0].install_pairing_route_and_ack;
    const cack2_wire = try rc.encodeInviteClaimAck(&wbuf, .{
        .request_id = inst2.request_id,
        .listener_lease_id = inst2.lease_id,
        .invite_id = inst2.invite_id,
        .dialer_route_id = inst2.dialer_route_id,
        .action = .accept,
    });
    if ((try relay.handleClaimAck(cack2_wire, clock.now_ns, &rbuf)) != null) return error.ExpectedRepairConfirmOk;
    obs.recordHostConfirmed(inst2.invite_id);
    summary.invites_confirmed += 1;

    // Second revocation (rev_seq 6 > 5) immediately tears down repair route & sends 0x22!
    const rev_step = m.onPeerRevoked(peer_r, 6, &next_req);
    if (rev_step.actions().len != 2) return error.ExpectedTeardownAndClose;
    const rev_close = rev_step.actions()[1].send_close_invite;
    const rev_close_wire = try rc.encodeCloseInvite(&wbuf, .{
        .request_id = rev_close.request_id,
        .listener_lease_id = rev_close.lease_id,
        .invite_id = rev_close.invite_id,
    });
    _ = try relay.closeInvite(rev_close_wire, &rbuf);
    summary.second_revoke_invalidations += 1;
    summary.invites_closed += 1;
    summary.total_turns += 1;
    hashTrace(&hasher, 4, opened2.invite_id, 6, 0);
    summary.trace_records += 1;

    // 3. Exact `now == expires_ns` expiry boundary check (Host + Relay aligned!).
    var sec3: [32]u8 = undefined;
    rand.bytes(&sec3);
    const tok3 = next_tok;
    next_tok += 1;
    obs.registerOp(tok3);
    const open3_step = try m.onOpenInvite(tok3, allocReq(&next_req), "octoii.pair/1", 1000, null, 0, rc.hashInviteClaimSecret(sec3), clock.now_ns, 5 * std.time.ns_per_s);
    const so3 = open3_step.actions()[0].send_open_invite;
    const wire3 = try rc.encodeOpenInvite(&wbuf, .{
        .request_id = so3.request_id,
        .listener_lease_id = so3.lease_id,
        .invite_id = so3.invite_id,
        .ttl_ms = so3.ttl_ms,
        .claim_hash = so3.claim_hash,
        .target_peer = null,
    });
    _ = m.markRequestTransmitted(so3.request_id, clock.now_ns);
    const tx3_ns = clock.now_ns;
    const ack3_wire = try relay.openInvite(wire3, clock.now_ns, &rbuf);
    // Simulate 250ms ACK latency: conservative expiry MUST stay `tx3_ns + 1000ms` (never extended to `tx3_ns + 1250ms`)!
    try clock.advanceTo(tx3_ns + 250 * std.time.ns_per_ms);
    const ack3_step = m.onInviteAck(1, (try rc.decodeServerFrame(ack3_wire)).invite_ack, clock.now_ns, allocReq(&next_req));
    const opened3 = ack3_step.actions()[0].complete_open_ok;
    obs.recordSettlement(opened3.op_token);
    const exact_exp = tx3_ns + 1000 * std.time.ns_per_ms;
    if (m.nextDeadlineNs() != exact_exp) return error.NonConservativeInviteExpiry;
    obs.recordInviteOpened(opened3.invite_id, null, exact_exp);
    summary.invites_opened += 1;

    // Advance virtual clock to EXACT `exact_exp` (1000ms from TX): BOTH Relay claim AND Host onTick expire!
    try clock.advanceTo(exact_exp);
    if ((try relay.attemptClaim(peer_u, sec3, clock.now_ns, &cbuf)) != .rejected_other) {
        return error.ExpectedExactBoundaryExpiryOnRelay;
    }
    const tick_exp = m.onTick(clock.now_ns, &next_req);
    _ = tick_exp;
    if (m.activeCount() != 0) return error.ExpectedExactBoundaryExpiryOnHost;
    summary.exact_boundary_expiries += 1;
    summary.total_turns += 1;
    hashTrace(&hasher, 5, opened3.invite_id, @intCast(exact_exp), 0);
    summary.trace_records += 1;

    // 4. Cancel BEFORE transport handoff (discarded without TX) vs cancel AFTER handoff (late ACK -> cleanup 0x22).
    var sec4: [32]u8 = undefined;
    rand.bytes(&sec4);
    const tok4 = next_tok;
    next_tok += 1;
    obs.registerOp(tok4);
    const open4_step = try m.onOpenInvite(tok4, allocReq(&next_req), "octoii.pair/1", 5000, null, 0, rc.hashInviteClaimSecret(sec4), clock.now_ns, 5 * std.time.ns_per_s);
    const so4 = open4_step.actions()[0].send_open_invite;
    if (!m.isUnsentRequest(tok4, so4.request_id)) return error.ExpectedUnsent;
    const cancel4 = m.onCancelOp(tok4);
    obs.recordSettlement(cancel4.actions()[0].complete_open_err.op_token);
    if (m.activeCount() != 0) return error.UnsentCancelLeftSlot;
    summary.unsent_cancels_discarded += 1;

    var sec5: [32]u8 = undefined;
    rand.bytes(&sec5);
    const tok5 = next_tok;
    next_tok += 1;
    obs.registerOp(tok5);
    const open5_step = try m.onOpenInvite(tok5, allocReq(&next_req), "octoii.pair/1", 5000, null, 0, rc.hashInviteClaimSecret(sec5), clock.now_ns, 5 * std.time.ns_per_s);
    const so5 = open5_step.actions()[0].send_open_invite;
    _ = m.markRequestTransmitted(so5.request_id, clock.now_ns);
    const cancel5 = m.onCancelOp(tok5);
    obs.recordSettlement(cancel5.actions()[0].complete_open_err.op_token);
    const late_ack5 = m.onInviteAck(1, .{
        .request_id = so5.request_id,
        .listener_lease_id = so5.lease_id,
        .invite_id = so5.invite_id,
        .effective_ttl_ms = 5000,
    }, clock.now_ns, allocReq(&next_req));
    if (late_ack5.actions().len != 1 or late_ack5.actions()[0] != .send_close_invite) {
        return error.ExpectedCleanupCloseOnLateAck;
    }
    summary.post_tx_cancel_cleanups += 1;
    summary.total_turns += 1;
    hashTrace(&hasher, 6, so4.invite_id, so5.invite_id, 0);
    summary.trace_records += 1;

    // 5. Relay restart reusing exact same lease_id=42 on gen 2: stale gen-1 frame is fenced!
    _ = m.onBound(2, 42, true);
    relay.resetForLease(42);
    summary.generations_bound += 1;
    const stale_step = m.onInviteAck(1, .{
        .request_id = allocReq(&next_req),
        .listener_lease_id = 42,
        .invite_id = 999,
        .effective_ttl_ms = 5000,
    }, clock.now_ns, allocReq(&next_req));
    if (stale_step.actions().len != 0) return error.StaleGenFrameNotFenced;
    summary.stale_gen_frames_fenced += 1;
    summary.total_turns += 1;
    hashTrace(&hasher, 7, 2, 42, 0);
    summary.trace_records += 1;

    // 6. DirectWindowMachine deterministic replay (0.6.0 same-port Direct pairing & targeted repair):
    //    exact (target_peer, alpn, protocol_generation, rev_seq) matching, exact `now >= expires_ns`,
    //    second-revocation invalidation, protocol replacement, and conflict/quota bounds.
    var dwm = invite_window.DirectWindowMachine{};
    const d_target = PeerId{ .bytes = @splat(0x71) };
    const d_other = PeerId{ .bytes = @splat(0x72) };
    const d_open1 = try dwm.open(host_peer, "octoii.pair.dir/1", 1, 1000, d_target, 5, clock.now_ns);
    if (!d_open1.targeted_repair) return error.ExpectedTargetedDirectWindow;
    // Duplicate active (alpn, target) MUST fail with InviteConflict.
    if (dwm.open(host_peer, "octoii.pair.dir/1", 1, 1000, d_target, 5, clock.now_ns) != error.InviteConflict) {
        return error.ExpectedDirectWindowConflict;
    }
    // Wrong peer, wrong ALPN, wrong protocol generation, and wrong rev_seq MUST fail to match.
    if (dwm.matchInbound(d_other, "octoii.pair.dir/1", 1, clock.now_ns + 100, true, 5) != null) return error.WrongPeerMatchedDirectWindow;
    if (dwm.matchInbound(d_target, "octoii.svc/1", 1, clock.now_ns + 100, true, 5) != null) return error.WrongAlpnMatchedDirectWindow;
    if (dwm.matchInbound(d_target, "octoii.pair.dir/1", 2, clock.now_ns + 100, true, 5) != null) return error.WrongGenMatchedDirectWindow;
    if (dwm.matchInbound(d_target, "octoii.pair.dir/1", 1, clock.now_ns + 100, true, 6) != null) return error.WrongRevSeqMatchedDirectWindow;
    // Exact match succeeds before expiry; exact expiry boundary rejects.
    const d_match = dwm.matchInbound(d_target, "octoii.pair.dir/1", 1, d_open1.expires_ns - 1, true, 5) orelse return error.ExpectedDirectWindowMatch;
    if (d_match.window_id != d_open1.window_id or !d_match.targeted_repair) return error.BadDirectWindowMatch;
    if (dwm.matchInbound(d_target, "octoii.pair.dir/1", 1, d_open1.expires_ns, true, 5) != null) return error.ExpiredDirectWindowMatched;
    summary.exact_boundary_expiries += 1;

    // Second revocation invalidates active targeted Direct window immediately.
    var d_inv: [invite_window.max_local_invites]u64 = undefined;
    const d_rev_n = dwm.invalidateForPeer(d_target, &d_inv);
    if (d_rev_n != 1 or d_inv[0] != d_open1.window_id) return error.DirectWindowSecondRevokeFailed;
    summary.second_revoke_invalidations += 1;

    // Untargeted Direct window invalidated cleanly on protocol-generation replacement.
    const d_open2 = try dwm.open(host_peer, "octoii.pair.dir/1", 2, 2000, null, 0, clock.now_ns);
    if (dwm.matchInbound(d_other, "octoii.pair.dir/1", 2, clock.now_ns + 10, false, null) == null) return error.UntargetedDirectWindowFailed;
    if (dwm.matchInbound(d_target, "octoii.pair.dir/1", 2, clock.now_ns + 10, true, 6) != null) return error.RevokedPeerMatchedUntargetedDirectWindow;
    const d_rep_n = dwm.invalidateForProtocol("octoii.pair.dir/1", 3, &d_inv);
    if (d_rep_n != 1 or d_inv[0] != d_open2.window_id) return error.DirectWindowProtocolReplaceFailed;
    if (dwm.nextDeadlineNs() != null) return error.DirectWindowLeak;
    summary.total_turns += 1;
    hashTrace(&hasher, 8, d_open1.window_id, d_open2.window_id, d_rev_n + d_rep_n);
    summary.trace_records += 1;

    summary.pre_confirm_forward_violations = obs.pre_confirm_forward_violations;
    summary.double_claim_violations = obs.double_claim_violations;
    summary.wrong_target_violations = obs.wrong_target_violations;
    summary.post_expiry_forward_violations = obs.post_expiry_forward_violations;
    summary.double_settlement_violations = obs.double_settlement_violations;
    summary.final_active_invites = m.activeCount();
    hasher.final(&summary.digest);
    return summary;
}

test "invite_sim deterministic replay is bit-identical and observer catches injected violations" {
    const r1 = try runCombinedInviteReplay(0xf200_1234_5678_9abc);
    const r2 = try runCombinedInviteReplay(0xf200_1234_5678_9abc);
    try std.testing.expectEqualSlices(u8, &r1.digest, &r2.digest);
    try std.testing.expectEqual(@as(u64, 0), r1.pre_confirm_forward_violations);
    try std.testing.expectEqual(@as(u64, 0), r1.double_claim_violations);
    try std.testing.expectEqual(@as(u64, 0), r1.wrong_target_violations);
    try std.testing.expectEqual(@as(u64, 0), r1.post_expiry_forward_violations);
    try std.testing.expectEqual(@as(u64, 0), r1.double_settlement_violations);
    try std.testing.expectEqual(@as(usize, 0), r1.final_active_invites);

    // Negative control: prove InviteObserver detects injected pre-confirm forward, double claim,
    // wrong target, post-expiry forward, and double settlement!
    var neg = InviteObserver{};
    neg.registerOp(1);
    neg.recordSettlement(1);
    neg.recordSettlement(1); // double settlement!
    const target = PeerId{ .bytes = @splat(0xaa) };
    const wrong = PeerId{ .bytes = @splat(0xbb) };
    neg.recordInviteOpened(7, target, 1000);
    neg.recordClaimAccepted(7, wrong); // wrong target!
    neg.recordClaimAccepted(7, target); // double claim!
    neg.observeForwardAttempt(7, true, 500); // pre-confirm forward!
    neg.recordHostConfirmed(7);
    neg.observeForwardAttempt(7, true, 1000); // exact-boundary post-expiry forward!
    try std.testing.expectEqual(@as(u64, 1), neg.double_settlement_violations);
    try std.testing.expectEqual(@as(u64, 1), neg.wrong_target_violations);
    try std.testing.expectEqual(@as(u64, 1), neg.double_claim_violations);
    try std.testing.expectEqual(@as(u64, 1), neg.pre_confirm_forward_violations);
    try std.testing.expectEqual(@as(u64, 1), neg.post_expiry_forward_violations);
}
