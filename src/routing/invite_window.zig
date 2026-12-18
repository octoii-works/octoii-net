// Pure Sans-I/O Host-side F2 single-use invitation & targeted-repair window state machine
// (RFC-0004 F2 + RFC-0009). Zero sockets, zero OpenSSL, zero heap allocation, explicit
// monotonic timestamps (`now_ns`), bounded actions, and exact nearest deadline.
//
// The exact same implementation drives production managed-Host `RelaySession` invite
// lifecycle on the single per-Endpoint Reactor, unit tests, and S3 deterministic replay.
const std = @import("std");
const identity = @import("../identity.zig");
const ws = @import("../transport/ws.zig");
const rc = @import("../transport/relay_control.zig");

const PeerId = identity.PeerId;

pub const max_local_invites: usize = 8;
pub const max_pairing_alpn_bytes: usize = 64;
/// High bit partitioning invite control `request_id`s cleanly from F1 `contact_sync` IDs
/// on the shared `octoii-relay-control.v1` channel (`contact_sync`: bit 63 == 0; `invite_window`: bit 63 == 1).
pub const request_id_flag: u64 = @as(u64, 1) << 63;

pub fn isInviteRequestId(request_id: u64) bool {
    return (request_id & request_id_flag) != 0;
}

pub const InviteError = error{
    UnsupportedCapability,
    NotBound,
    LeaseMismatch,
    QuotaExceeded,
    InvalidConfig,
    InvalidInviteId,
    InvalidInviteTtl,
    InviteConflict,
    InviteNotFound,
    InviteExpired,
    RateLimited,
    ConnectionLost,
    Canceled,
    DeadlineExceeded,
};

pub const SlotState = enum {
    empty,
    /// `0x20 CTRL_OPEN_INVITE` queued/sent; waiting for `0x21 CTRL_INVITE_ACK`.
    opening,
    /// Relay confirmed invite is open; awaiting at most one single-use claim or expiry/close.
    open,
    /// Single-use claim received (`0x24`), Host installed isolated pairing route & sent `0x25(accept)`.
    claimed_active,
    /// `0x22 CTRL_CLOSE_INVITE` queued/sent; local route already torn down, waiting for `0x23`.
    closing,
};

pub const InviteSlot = struct {
    state: SlotState = .empty,
    invite_id: u64 = 0,
    generation: u64 = 0,
    lease_id: u64 = 0,
    ttl_ms: u32 = 0,
    expires_ns: i96 = 0,
    claim_hash: [32]u8 = @splat(0),
    /// Non-null only for targeted repair of a specific revoked PeerId at `repair_rev_seq`.
    target_peer: ?PeerId = null,
    repair_rev_seq: u64 = 0,
    pairing_alpn_buf: [max_pairing_alpn_bytes]u8 = undefined,
    pairing_alpn_len: u8 = 0,

    // Claimed single-use dialer binding (valid only in `.claimed_active`).
    claimed_peer: ?PeerId = null,
    claimed_route_id: u64 = 0,

    // Pending `open` op correlation (`open_op_token != 0` while unsettled).
    open_op_token: u64 = 0,
    open_request_id: u64 = 0,
    /// Monotonic timestamp when `0x20 CTRL_OPEN_INVITE` was handed to transport (initialized
    /// at submit time and updated in `markRequestTransmitted`). Used to compute a strictly
    /// conservative local expiry (`open_tx_ns + min(req_ttl, effective_ttl)`) so delayed ACKs
    /// NEVER extend an invite past Relay's true expiry.
    open_tx_ns: i96 = 0,
    open_deadline_ns: i96 = 0,
    open_handed_to_transport: bool = false,
    open_canceled: bool = false,

    // Pending `close` op correlation (`close_op_token != 0` while unsettled).
    close_op_token: u64 = 0,
    close_request_id: u64 = 0,
    close_deadline_ns: i96 = 0,
    close_handed_to_transport: bool = false,
    close_canceled: bool = false,

    pub fn pairingAlpn(self: *const InviteSlot) []const u8 {
        return self.pairing_alpn_buf[0..self.pairing_alpn_len];
    }
};

pub const OpenedResult = struct {
    op_token: u64,
    invite_id: u64,
    listener_generation: u64,
    bound_lease_id: u64,
    effective_ttl_ms: u32,
};

pub const Action = union(enum) {
    send_open_invite: struct {
        op_token: u64,
        request_id: u64,
        lease_id: u64,
        invite_id: u64,
        ttl_ms: u32,
        claim_hash: [32]u8,
        target_peer: ?PeerId,
    },
    send_close_invite: struct {
        op_token: u64,
        request_id: u64,
        lease_id: u64,
        invite_id: u64,
    },
    install_pairing_route_and_ack: struct {
        request_id: u64,
        lease_id: u64,
        invite_id: u64,
        dialer_route_id: u64,
        dialer_peer: PeerId,
        pairing_alpn_buf: [max_pairing_alpn_bytes]u8,
        pairing_alpn_len: u8,
        repair_rev_seq: u64,
        expires_ns: i96,
    },
    send_claim_reject: struct {
        request_id: u64,
        lease_id: u64,
        invite_id: u64,
        dialer_route_id: u64,
    },
    teardown_pairing_route: struct {
        invite_id: u64,
        dialer_route_id: u64,
    },
    complete_open_ok: OpenedResult,
    complete_open_err: struct {
        op_token: u64,
        err: InviteError,
    },
    complete_close_ok: struct {
        op_token: u64,
        invite_id: u64,
    },
    complete_close_err: struct {
        op_token: u64,
        err: InviteError,
    },
};

pub const max_step_actions: usize = max_local_invites * 3 + 4;

pub const Step = struct {
    buf: [max_step_actions]Action = undefined,
    len: usize = 0,

    pub fn actions(self: *const Step) []const Action {
        return self.buf[0..self.len];
    }

    pub fn push(self: *Step, act: Action) void {
        std.debug.assert(self.len < self.buf.len);
        self.buf[self.len] = act;
        self.len += 1;
    }
};

/// Local bounded Direct UDP pairing / targeted revocation-repair window slot
/// sharing the exact TTL bounds (`min_invite_ttl_ms..max_invite_ttl_ms`), ALPN length cap,
/// `now_ns >= expires_ns` expiry boundary, and targeted `repair_rev_seq` semantics as F2
/// Relay invitations—without minting any Relay credential or introducing persistent storage.
pub const DirectWindowSlot = struct {
    active: bool = false,
    window_id: u64 = 0,
    alpn_buf: [max_pairing_alpn_bytes]u8 = undefined,
    alpn_len: u8 = 0,
    protocol_generation: u64 = 0,
    expires_ns: i96 = 0,
    target_peer: ?PeerId = null,
    repair_rev_seq: u64 = 0,

    pub fn alpn(self: *const DirectWindowSlot) []const u8 {
        return self.alpn_buf[0..self.alpn_len];
    }

    pub fn isExpired(self: *const DirectWindowSlot, now_ns: i96) bool {
        return self.expires_ns <= 0 or now_ns >= self.expires_ns;
    }
};

pub const DirectWindowOpened = struct {
    window_id: u64,
    protocol_generation: u64,
    ttl_ms: u32,
    targeted_repair: bool,
    expires_ns: i96,
};

pub const DirectWindowMatch = struct {
    window_id: u64,
    protocol_generation: u64,
    targeted_repair: bool,
    repair_rev_seq: u64,
    expires_ns: i96,
};

/// Pure Sans-I/O local Direct pairing & targeted revocation-repair window table
/// (zero sockets, zero OpenSSL, zero heap allocations, explicit monotonic `now_ns`).
pub const DirectWindowMachine = struct {
    next_window_id: u64 = 1,
    slots: [max_local_invites]DirectWindowSlot = @splat(.{}),

    pub fn activeCount(self: *const DirectWindowMachine, now_ns: i96) usize {
        var n: usize = 0;
        for (self.slots) |s| {
            if (s.active and !s.isExpired(now_ns)) n += 1;
        }
        return n;
    }

    pub fn nextDeadlineNs(self: *const DirectWindowMachine) ?i96 {
        var nearest: ?i96 = null;
        for (self.slots) |s| {
            if (!s.active or s.expires_ns <= 0) continue;
            nearest = if (nearest) |cur| @min(cur, s.expires_ns) else s.expires_ns;
        }
        return nearest;
    }

    pub fn open(
        self: *DirectWindowMachine,
        host_peer: PeerId,
        alpn: []const u8,
        protocol_generation: u64,
        ttl_ms: u32,
        target_peer: ?PeerId,
        repair_rev_seq: u64,
        now_ns: i96,
    ) error{ InvalidConfig, InvalidInviteTtl, InviteConflict, QuotaExceeded }!DirectWindowOpened {
        if (alpn.len == 0 or alpn.len > max_pairing_alpn_bytes or protocol_generation == 0) {
            return error.InvalidConfig;
        }
        if (ttl_ms < rc.min_invite_ttl_ms or ttl_ms > rc.max_invite_ttl_ms) {
            return error.InvalidInviteTtl;
        }
        if (target_peer) |tp| {
            if (tp.eql(host_peer) or repair_rev_seq == 0) return error.InvalidConfig;
        } else if (repair_rev_seq != 0) {
            return error.InvalidConfig;
        }

        // Reject duplicate active non-expired window for the same (alpn, target_peer).
        var free_idx: ?usize = null;
        for (self.slots, 0..) |s, idx| {
            if (!s.active) {
                if (free_idx == null) free_idx = idx;
                continue;
            }
            if (s.isExpired(now_ns)) continue;
            const same_alpn = std.mem.eql(u8, s.alpn(), alpn);
            const same_target = if (s.target_peer) |st|
                (if (target_peer) |tp| st.eql(tp) else false)
            else
                (target_peer == null);
            if (same_alpn and same_target) return error.InviteConflict;
        }
        const idx = free_idx orelse return error.QuotaExceeded;

        const wid = self.next_window_id;
        self.next_window_id +%= 1;
        if (self.next_window_id == 0) self.next_window_id = 1;

        const expires_ns: i96 = now_ns + @as(i96, ttl_ms) * std.time.ns_per_ms;
        var slot = DirectWindowSlot{
            .active = true,
            .window_id = wid,
            .alpn_len = @intCast(alpn.len),
            .protocol_generation = protocol_generation,
            .expires_ns = expires_ns,
            .target_peer = target_peer,
            .repair_rev_seq = repair_rev_seq,
        };
        @memcpy(slot.alpn_buf[0..alpn.len], alpn);
        self.slots[idx] = slot;

        return .{
            .window_id = wid,
            .protocol_generation = protocol_generation,
            .ttl_ms = ttl_ms,
            .targeted_repair = (target_peer != null),
            .expires_ns = expires_ns,
        };
    }

    pub fn close(self: *DirectWindowMachine, window_id: u64) error{ InvalidInviteId, InviteNotFound }!DirectWindowSlot {
        if (window_id == 0) return error.InvalidInviteId;
        for (&self.slots) |*s| {
            if (s.active and s.window_id == window_id) {
                const copy = s.*;
                s.* = .{};
                return copy;
            }
        }
        return error.InviteNotFound;
    }

    /// Match an inbound Direct UDP handshake against active non-expired local windows.
    /// - Revoked peers match ONLY a targeted repair window with exact `(target_peer, alpn, protocol_generation, current_rev_seq)`.
    /// - Non-revoked peers match ONLY an untargeted window with exact `(alpn, protocol_generation)`.
    pub fn matchInbound(
        self: *const DirectWindowMachine,
        peer_id: PeerId,
        alpn: []const u8,
        protocol_generation: u64,
        now_ns: i96,
        is_revoked: bool,
        current_rev_seq: ?u64,
    ) ?DirectWindowMatch {
        for (self.slots) |s| {
            if (!s.active or s.isExpired(now_ns)) continue;
            if (s.protocol_generation != protocol_generation) continue;
            if (!std.mem.eql(u8, s.alpn(), alpn)) continue;
            if (is_revoked) {
                const tp = s.target_peer orelse continue;
                const rev = current_rev_seq orelse continue;
                if (!tp.eql(peer_id) or s.repair_rev_seq == 0 or s.repair_rev_seq != rev) continue;
                return .{
                    .window_id = s.window_id,
                    .protocol_generation = s.protocol_generation,
                    .targeted_repair = true,
                    .repair_rev_seq = s.repair_rev_seq,
                    .expires_ns = s.expires_ns,
                };
            } else {
                if (s.target_peer != null) continue;
                return .{
                    .window_id = s.window_id,
                    .protocol_generation = s.protocol_generation,
                    .targeted_repair = false,
                    .repair_rev_seq = 0,
                    .expires_ns = s.expires_ns,
                };
            }
        }
        return null;
    }

    pub fn isWindowValid(
        self: *const DirectWindowMachine,
        window_id: u64,
        peer_id: PeerId,
        alpn: []const u8,
        protocol_generation: u64,
        now_ns: i96,
        is_revoked: bool,
        current_rev_seq: ?u64,
    ) bool {
        if (window_id == 0) return false;
        for (self.slots) |s| {
            if (!s.active or s.window_id != window_id) continue;
            if (s.isExpired(now_ns)) return false;
            if (s.protocol_generation != protocol_generation) return false;
            if (!std.mem.eql(u8, s.alpn(), alpn)) return false;
            if (s.target_peer) |tp| {
                if (!tp.eql(peer_id) or s.repair_rev_seq == 0) return false;
                if (is_revoked) {
                    const rev = current_rev_seq orelse return false;
                    return rev == s.repair_rev_seq;
                }
                // After durable approval + `enrollPeer` clears revocation, the repair window
                // remains usable until explicitly closed/expired (ordinary service ALPNs still
                // require a brand-new connection).
                return true;
            }
            return !is_revoked;
        }
        return false;
    }

    pub fn invalidateExpired(self: *DirectWindowMachine, now_ns: i96, out_ids: *[max_local_invites]u64) usize {
        var n: usize = 0;
        for (&self.slots) |*s| {
            if (s.active and s.isExpired(now_ns)) {
                out_ids[n] = s.window_id;
                n += 1;
                s.* = .{};
            }
        }
        return n;
    }

    pub fn invalidateForPeer(self: *DirectWindowMachine, peer_id: PeerId, out_ids: *[max_local_invites]u64) usize {
        var n: usize = 0;
        for (&self.slots) |*s| {
            if (!s.active) continue;
            if (s.target_peer) |tp| {
                if (tp.eql(peer_id)) {
                    out_ids[n] = s.window_id;
                    n += 1;
                    s.* = .{};
                }
            }
        }
        return n;
    }

    pub fn invalidateForProtocol(self: *DirectWindowMachine, alpn: []const u8, keep_generation: ?u64, out_ids: *[max_local_invites]u64) usize {
        var n: usize = 0;
        for (&self.slots) |*s| {
            if (!s.active) continue;
            if (!std.mem.eql(u8, s.alpn(), alpn)) continue;
            if (keep_generation) |kg| {
                if (s.protocol_generation == kg) continue;
            }
            out_ids[n] = s.window_id;
            n += 1;
            s.* = .{};
        }
        return n;
    }

    pub fn invalidateAll(self: *DirectWindowMachine, out_ids: *[max_local_invites]u64) usize {
        var n: usize = 0;
        for (&self.slots) |*s| {
            if (s.active) {
                out_ids[n] = s.window_id;
                n += 1;
                s.* = .{};
            }
        }
        return n;
    }
};

test "DirectWindowMachine enforces TTL bounds, targeted revocation generation, protocol generation, and exact expiry" {
    const ns_ms: i96 = std.time.ns_per_ms;
    const host = PeerId{ .bytes = @splat(0x01) };
    const peer_a = PeerId{ .bytes = @splat(0xaa) };
    const peer_b = PeerId{ .bytes = @splat(0xbb) };

    var m = DirectWindowMachine{};
    try std.testing.expectError(error.InvalidInviteTtl, m.open(host, "pair/1", 1, 50, null, 0, 1000 * ns_ms));
    try std.testing.expectError(error.InvalidInviteTtl, m.open(host, "pair/1", 1, 300_001, null, 0, 1000 * ns_ms));
    try std.testing.expectError(error.InvalidConfig, m.open(host, "pair/1", 1, 5_000, host, 1, 1000 * ns_ms));
    try std.testing.expectError(error.InvalidConfig, m.open(host, "pair/1", 1, 5_000, peer_a, 0, 1000 * ns_ms));

    // Open targeted repair window for revoked `peer_a` at rev_seq=3 on protocol_generation=2.
    const w1 = try m.open(host, "pair/1", 2, 1_000, peer_a, 3, 1000 * ns_ms);
    try std.testing.expect(w1.targeted_repair);
    try std.testing.expectEqual(@as(?i96, 2000 * ns_ms), m.nextDeadlineNs());
    // Duplicate active window for same (alpn, target) rejected.
    try std.testing.expectError(error.InviteConflict, m.open(host, "pair/1", 2, 1_000, peer_a, 3, 1010 * ns_ms));

    // Exact match succeeds; wrong peer, wrong ALPN, wrong protocol_gen, wrong rev_seq, or exact expiry fail.
    try std.testing.expect(m.matchInbound(peer_a, "pair/1", 2, 1999 * ns_ms, true, 3) != null);
    try std.testing.expect(m.matchInbound(peer_b, "pair/1", 2, 1500 * ns_ms, true, 3) == null);
    try std.testing.expect(m.matchInbound(peer_b, "pair/1", 2, 1500 * ns_ms, false, null) == null);
    try std.testing.expect(m.matchInbound(peer_a, "svc/1", 2, 1500 * ns_ms, true, 3) == null);
    try std.testing.expect(m.matchInbound(peer_a, "pair/1", 3, 1500 * ns_ms, true, 3) == null);
    try std.testing.expect(m.matchInbound(peer_a, "pair/1", 2, 1500 * ns_ms, true, 4) == null);
    try std.testing.expect(m.matchInbound(peer_a, "pair/1", 2, 2000 * ns_ms, true, 3) == null);

    // Second revocation (`invalidateForPeer`) immediately clears slot.
    var ids: [max_local_invites]u64 = undefined;
    try std.testing.expectEqual(@as(usize, 1), m.invalidateForPeer(peer_a, &ids));
    try std.testing.expectEqual(w1.window_id, ids[0]);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount(1500 * ns_ms));

    // Untargeted first-contact window rejects revoked peers and invalidates on protocol replacement & exact expiry.
    const w2 = try m.open(host, "pair/1", 4, 500, null, 0, 3000 * ns_ms);
    try std.testing.expect(!w2.targeted_repair);
    try std.testing.expect(m.matchInbound(peer_b, "pair/1", 4, 3499 * ns_ms, false, null) != null);
    try std.testing.expect(m.matchInbound(peer_a, "pair/1", 4, 3499 * ns_ms, true, 4) == null);
    try std.testing.expectEqual(@as(usize, 1), m.invalidateExpired(3500 * ns_ms, &ids));
    try std.testing.expectEqual(w2.window_id, ids[0]);

    const w3 = try m.open(host, "pair/1", 5, 5_000, null, 0, 4000 * ns_ms);
    try std.testing.expectEqual(@as(usize, 1), m.invalidateForProtocol("pair/1", 6, &ids));
    try std.testing.expectEqual(w3.window_id, ids[0]);
    try std.testing.expectError(error.InviteNotFound, m.close(w3.window_id));
    try std.testing.expectError(error.InvalidInviteId, m.close(0));
}

pub const Machine = struct {
    host_peer: PeerId,
    supports_invites: bool = false,
    listener_generation: u64 = 0,
    bound_lease_id: u64 = 0,
    next_invite_id: u64 = 1,
    slots: [max_local_invites]InviteSlot = @splat(.{}),

    pub fn init(host_peer: PeerId) Machine {
        return .{ .host_peer = host_peer };
    }

    pub fn activeCount(self: *const Machine) usize {
        var n: usize = 0;
        for (self.slots) |s| {
            if (s.state != .empty) n += 1;
        }
        return n;
    }

    /// Nearest monotonic deadline across all active open/close op deadlines and invite TTLs.
    pub fn nextDeadlineNs(self: *const Machine) ?i96 {
        var nearest: ?i96 = null;
        for (self.slots) |s| {
            if (s.state == .empty) continue;
            if (s.open_op_token != 0 and s.open_deadline_ns != 0) {
                nearest = if (nearest) |cur| @min(cur, s.open_deadline_ns) else s.open_deadline_ns;
            }
            if (s.close_op_token != 0 and s.close_deadline_ns != 0) {
                nearest = if (nearest) |cur| @min(cur, s.close_deadline_ns) else s.close_deadline_ns;
            }
            if ((s.state == .open or s.state == .claimed_active) and s.expires_ns != 0) {
                nearest = if (nearest) |cur| @min(cur, s.expires_ns) else s.expires_ns;
            }
        }
        return nearest;
    }

    /// Bind a fresh managed listener generation; immediately tears down any leftover invites
    /// from any prior generation (invites NEVER survive Relay restarts or control loss).
    pub fn onBound(self: *Machine, generation: u64, lease_id: u64, supports_invites: bool) Step {
        var step = self.clearAll(error.ConnectionLost);
        self.listener_generation = generation;
        self.bound_lease_id = lease_id;
        self.supports_invites = supports_invites;
        _ = &step;
        return step;
    }

    /// Control or bound listener dropped: immediately tear down every active invite route and
    /// fail all unsettled open/close operations with `error.ConnectionLost`.
    pub fn onTransportLost(self: *Machine) Step {
        const step = self.clearAll(error.ConnectionLost);
        self.bound_lease_id = 0;
        self.supports_invites = false;
        return step;
    }

    /// Open a bounded single-use Relay invitation (or targeted repair invite for `target_peer`).
    pub fn onOpenInvite(
        self: *Machine,
        op_token: u64,
        request_id: u64,
        pairing_alpn: []const u8,
        ttl_ms: u32,
        target_peer: ?PeerId,
        repair_rev_seq: u64,
        claim_hash: [32]u8,
        now_ns: i96,
        timeout_ns: i96,
    ) InviteError!Step {
        if (op_token == 0 or request_id == 0) return error.InvalidConfig;
        if (pairing_alpn.len == 0 or pairing_alpn.len > max_pairing_alpn_bytes) return error.InvalidConfig;
        if (ttl_ms < rc.min_invite_ttl_ms or ttl_ms > rc.max_invite_ttl_ms) return error.InvalidInviteTtl;
        if (rc.isAllZero32(claim_hash)) return error.InvalidConfig;
        if (target_peer) |tp| {
            if (tp.eql(self.host_peer)) return error.InvalidConfig;
        }
        if (self.bound_lease_id == 0) return error.NotBound;
        if (!self.supports_invites) return error.UnsupportedCapability;

        // Enforce unique claim hash and bounded local slot capacity.
        var free_idx: ?usize = null;
        for (&self.slots, 0..) |*s, idx| {
            if (s.state == .empty) {
                if (free_idx == null) free_idx = idx;
                continue;
            }
            if (std.mem.eql(u8, &s.claim_hash, &claim_hash)) return error.InviteConflict;
        }
        const idx = free_idx orelse return error.QuotaExceeded;

        const invite_id = self.next_invite_id;
        self.next_invite_id +%= 1;
        if (self.next_invite_id == 0) self.next_invite_id = 1;

        const effective_timeout: i96 = if (timeout_ns > 0) timeout_ns else 5 * std.time.ns_per_s;
        var slot = InviteSlot{
            .state = .opening,
            .invite_id = invite_id,
            .generation = self.listener_generation,
            .lease_id = self.bound_lease_id,
            .ttl_ms = ttl_ms,
            .expires_ns = now_ns + @as(i96, ttl_ms) * std.time.ns_per_ms,
            .claim_hash = claim_hash,
            .target_peer = target_peer,
            .repair_rev_seq = repair_rev_seq,
            .pairing_alpn_len = @intCast(pairing_alpn.len),
            .open_op_token = op_token,
            .open_request_id = request_id,
            .open_tx_ns = now_ns,
            .open_deadline_ns = now_ns + effective_timeout,
        };
        @memcpy(slot.pairing_alpn_buf[0..pairing_alpn.len], pairing_alpn);
        self.slots[idx] = slot;

        var step: Step = .{};
        step.push(.{ .send_open_invite = .{
            .op_token = op_token,
            .request_id = request_id,
            .lease_id = self.bound_lease_id,
            .invite_id = invite_id,
            .ttl_ms = ttl_ms,
            .claim_hash = claim_hash,
            .target_peer = target_peer,
        } });
        return step;
    }

    pub fn markRequestTransmitted(self: *Machine, request_id: u64, tx_now_ns: i96) bool {
        if (request_id == 0) return false;
        for (&self.slots) |*s| {
            if (s.state == .empty) continue;
            if (s.open_request_id == request_id and !s.open_canceled) {
                s.open_handed_to_transport = true;
                if (tx_now_ns >= s.open_tx_ns) s.open_tx_ns = tx_now_ns;
                return true;
            }
            if (s.close_request_id == request_id and !s.close_canceled) {
                s.close_handed_to_transport = true;
                return true;
            }
        }
        return false;
    }

    pub fn isUnsentRequest(self: *const Machine, op_token: u64, request_id: u64) bool {
        if (op_token == 0 or request_id == 0) return false;
        for (self.slots) |s| {
            if (s.state == .empty) continue;
            if (s.open_op_token == op_token and s.open_request_id == request_id) {
                return !s.open_canceled and !s.open_handed_to_transport;
            }
            if (s.close_op_token == op_token and s.close_request_id == request_id) {
                return !s.close_canceled and !s.close_handed_to_transport;
            }
        }
        return false;
    }

    /// Process `0x21 CTRL_INVITE_ACK` strictly correlated by `(gen, lease_id, request_id, invite_id)`.
    /// If the open op was already canceled after dispatch, automatically issues `0x22 CTRL_CLOSE_INVITE`
    /// to close the zombie Relay invite without double-settling the canceled caller!
    pub fn onInviteAck(self: *Machine, recv_gen: u64, ack: rc.InviteAck, now_ns: i96, cleanup_req_id: u64) Step {
        var step: Step = .{};
        if (self.bound_lease_id == 0 or recv_gen != self.listener_generation) return step;
        if (ack.listener_lease_id != self.bound_lease_id) return step;

        for (&self.slots) |*s| {
            if (s.state != .opening) continue;
            if (s.generation != recv_gen or
                s.lease_id != ack.listener_lease_id or
                s.invite_id != ack.invite_id or
                s.open_request_id != ack.request_id or
                !s.open_handed_to_transport)
            {
                continue;
            }

            if (s.open_canceled) {
                // Caller already received Canceled after open was transmitted; immediately close
                // the opened Relay window so it never lingers open as an orphan!
                const iid = s.invite_id;
                const lid = s.lease_id;
                s.* = .{};
                if (cleanup_req_id != 0) {
                    step.push(.{ .send_close_invite = .{
                        .op_token = 0,
                        .request_id = cleanup_req_id,
                        .lease_id = lid,
                        .invite_id = iid,
                    } });
                }
                return step;
            }

            const tok = s.open_op_token;
            const effective_ttl_ms = @min(s.ttl_ms, ack.effective_ttl_ms);
            // Strictly conservative expiry anchored to actual transmit time (`open_tx_ns <= Relay_recv_time`):
            // delayed `0x21 CTRL_INVITE_ACK` NEVER extends the invite window past Relay's true expiry,
            // and any operator-tightened `effective_ttl_ms` is honored immediately.
            const conservative_expires_ns = s.open_tx_ns + @as(i96, effective_ttl_ms) * std.time.ns_per_ms;
            if (now_ns >= conservative_expires_ns) {
                const iid = s.invite_id;
                const lid = s.lease_id;
                s.* = .{};
                step.push(.{ .complete_open_err = .{ .op_token = tok, .err = error.InviteExpired } });
                if (cleanup_req_id != 0) {
                    step.push(.{ .send_close_invite = .{
                        .op_token = 0,
                        .request_id = cleanup_req_id,
                        .lease_id = lid,
                        .invite_id = iid,
                    } });
                }
                return step;
            }

            s.state = .open;
            s.ttl_ms = effective_ttl_ms;
            s.expires_ns = conservative_expires_ns;
            s.open_op_token = 0;
            s.open_request_id = 0;
            s.open_deadline_ns = 0;
            s.open_handed_to_transport = false;

            step.push(.{ .complete_open_ok = .{
                .op_token = tok,
                .invite_id = s.invite_id,
                .listener_generation = s.generation,
                .bound_lease_id = s.lease_id,
                .effective_ttl_ms = effective_ttl_ms,
            } });
            return step;
        }
        return step;
    }

    /// Process `0x24 CTRL_INVITE_CLAIMED` from Relay.
    /// Authorizes pairing-route installation ONLY if the invite is `.open` on this exact
    /// `(generation, lease_id)`, not expired, matches `target_peer` (when targeted repair),
    /// and `repair_target_still_valid` confirms the peer's revocation generation has not changed.
    /// Always emits either `.install_pairing_route_and_ack` (accept) or `.send_claim_reject` (reject).
    pub fn onInviteClaimed(
        self: *Machine,
        recv_gen: u64,
        claim: rc.InviteClaimed,
        ack_request_id: u64,
        now_ns: i96,
        repair_target_still_valid: bool,
    ) Step {
        var step: Step = .{};
        if (self.bound_lease_id == 0 or recv_gen != self.listener_generation) return step;
        if (claim.listener_lease_id != self.bound_lease_id) return step;

        for (&self.slots) |*s| {
            if (s.state == .empty or s.invite_id != claim.invite_id) continue;
            if (s.state != .open or
                s.generation != recv_gen or
                s.lease_id != claim.listener_lease_id or
                now_ns >= s.expires_ns)
            {
                step.push(.{ .send_claim_reject = .{
                    .request_id = ack_request_id,
                    .lease_id = claim.listener_lease_id,
                    .invite_id = claim.invite_id,
                    .dialer_route_id = claim.dialer_route_id,
                } });
                return step;
            }
            if (s.target_peer) |expected_target| {
                if (!claim.dialer_peer.eql(expected_target) or !repair_target_still_valid) {
                    step.push(.{ .send_claim_reject = .{
                        .request_id = ack_request_id,
                        .lease_id = claim.listener_lease_id,
                        .invite_id = claim.invite_id,
                        .dialer_route_id = claim.dialer_route_id,
                    } });
                    return step;
                }
            } else if (claim.dialer_peer.eql(self.host_peer)) {
                step.push(.{ .send_claim_reject = .{
                    .request_id = ack_request_id,
                    .lease_id = claim.listener_lease_id,
                    .invite_id = claim.invite_id,
                    .dialer_route_id = claim.dialer_route_id,
                } });
                return step;
            }

            // Single-use claim accepted: transition `.open -> .claimed_active` and instruct
            // Host Reactor to install the isolated pairing-only route BEFORE sending `0x25(accept)`!
            if (!ws.isInviteRouteId(claim.dialer_route_id)) {
                step.push(.{ .send_claim_reject = .{
                    .request_id = ack_request_id,
                    .lease_id = claim.listener_lease_id,
                    .invite_id = claim.invite_id,
                    .dialer_route_id = claim.dialer_route_id,
                } });
                return step;
            }
            s.state = .claimed_active;
            s.claimed_peer = claim.dialer_peer;
            s.claimed_route_id = claim.dialer_route_id;
            step.push(.{ .install_pairing_route_and_ack = .{
                .request_id = ack_request_id,
                .lease_id = s.lease_id,
                .invite_id = s.invite_id,
                .dialer_route_id = claim.dialer_route_id,
                .dialer_peer = claim.dialer_peer,
                .pairing_alpn_buf = s.pairing_alpn_buf,
                .pairing_alpn_len = s.pairing_alpn_len,
                .repair_rev_seq = s.repair_rev_seq,
                .expires_ns = s.expires_ns,
            } });
            return step;
        }

        // Unknown/already-closed invite: reject explicitly so Relay closes the dialer immediately.
        step.push(.{ .send_claim_reject = .{
            .request_id = ack_request_id,
            .lease_id = claim.listener_lease_id,
            .invite_id = claim.invite_id,
            .dialer_route_id = claim.dialer_route_id,
        } });
        return step;
    }

    /// Close an invite window immediately on Host (tearing down any isolated pairing route
    /// right away) and transmit `0x22 CTRL_CLOSE_INVITE` to the Relay.
    pub fn onCloseInvite(
        self: *Machine,
        op_token: u64,
        request_id: u64,
        invite_id: u64,
        now_ns: i96,
        timeout_ns: i96,
    ) InviteError!Step {
        if (op_token == 0 or request_id == 0) return error.InvalidConfig;
        if (invite_id == 0) return error.InvalidInviteId;
        if (self.bound_lease_id == 0) return error.NotBound;
        if (!self.supports_invites) return error.UnsupportedCapability;

        var step: Step = .{};
        for (&self.slots) |*s| {
            if (s.state == .empty or s.invite_id != invite_id) continue;
            if (s.close_op_token != 0) return error.InviteConflict;

            if (s.claimed_route_id != 0) {
                step.push(.{ .teardown_pairing_route = .{
                    .invite_id = s.invite_id,
                    .dialer_route_id = s.claimed_route_id,
                } });
                s.claimed_route_id = 0;
            }
            if (s.open_op_token != 0 and !s.open_canceled) {
                const ot = s.open_op_token;
                s.open_op_token = 0;
                s.open_canceled = true;
                step.push(.{ .complete_open_err = .{ .op_token = ot, .err = error.Canceled } });
            }

            const effective_timeout: i96 = if (timeout_ns > 0) timeout_ns else 5 * std.time.ns_per_s;
            s.state = .closing;
            s.close_op_token = op_token;
            s.close_request_id = request_id;
            s.close_deadline_ns = now_ns + effective_timeout;
            s.close_handed_to_transport = false;
            s.close_canceled = false;

            step.push(.{ .send_close_invite = .{
                .op_token = op_token,
                .request_id = request_id,
                .lease_id = self.bound_lease_id,
                .invite_id = invite_id,
            } });
            return step;
        }
        // Idempotent close of an already-expired/unknown invite: still complete cleanly via Relay
        // or return InviteNotFound? Returning `error.InviteNotFound` makes stale IDs explicit.
        return error.InviteNotFound;
    }

    /// Returns true iff `(invite_id, peer, route_id)` currently corresponds to an active,
    /// Host-confirmed, non-expired invite on this bound lease.
    pub fn isActiveClaimedRoute(self: *const Machine, invite_id: u64, peer: PeerId, route_id: u64, now_ns: i96) bool {
        if (self.bound_lease_id == 0 or invite_id == 0 or route_id == 0) return false;
        for (self.slots) |s| {
            if (s.state != .claimed_active) continue;
            if (s.invite_id == invite_id and
                s.lease_id == self.bound_lease_id and
                s.claimed_route_id == route_id and
                s.claimed_peer != null and
                s.claimed_peer.?.eql(peer) and
                now_ns < s.expires_ns)
            {
                return true;
            }
        }
        return false;
    }

    /// Roll back a `.claimed_active` slot cleanly if Host failed to install its local isolated
    /// pairing route (e.g. OOM, route cap reached, or pairing ALPN unregistered) right before
    /// sending `0x25 CTRL_INVITE_CLAIM_ACK(reject)`.
    pub fn onInstallRouteFailed(self: *Machine, invite_id: u64) void {
        for (&self.slots) |*s| {
            if (s.state == .claimed_active and s.invite_id == invite_id) {
                s.* = .{};
                return;
            }
        }
    }

    /// Look up the targeted-repair revocation generation for `invite_id` (0 if untargeted or unknown).
    pub fn repairRevSeqForInvite(self: *const Machine, invite_id: u64) u64 {
        for (self.slots) |s| {
            if (s.state != .empty and s.invite_id == invite_id) {
                return s.repair_rev_seq;
            }
        }
        return 0;
    }

    /// Immediately invalidate any targeted-repair invite whose target peer was revoked AGAIN
    /// (new revocation sequence > `repair_rev_seq`), OR any active untargeted invite claimed
    /// by the newly revoked peer, tearing down its isolated pairing route and sending
    /// `0x22 CTRL_CLOSE_INVITE` to the Relay so the stale window cannot be reused!
    pub fn onPeerRevoked(self: *Machine, peer: PeerId, new_rev_seq: u64, cleanup_req_id_base: *u64) Step {
        var step: Step = .{};
        for (&self.slots) |*s| {
            if (s.state == .empty) continue;
            const matches_targeted = if (s.target_peer) |tp| (tp.eql(peer) and new_rev_seq > s.repair_rev_seq) else false;
            const matches_claimed_untargeted = (s.target_peer == null and s.state == .claimed_active and s.claimed_peer != null and s.claimed_peer.?.eql(peer));
            if (!matches_targeted and !matches_claimed_untargeted) continue;

            if (s.claimed_route_id != 0) {
                step.push(.{ .teardown_pairing_route = .{
                    .invite_id = s.invite_id,
                    .dialer_route_id = s.claimed_route_id,
                } });
            }
            if (s.open_op_token != 0 and !s.open_canceled) {
                step.push(.{ .complete_open_err = .{ .op_token = s.open_op_token, .err = error.Canceled } });
            }
            if (s.close_op_token != 0 and !s.close_canceled) {
                step.push(.{ .complete_close_ok = .{ .op_token = s.close_op_token, .invite_id = s.invite_id } });
            }
            const iid = s.invite_id;
            const lid = s.lease_id;
            s.* = .{};
            if (self.bound_lease_id != 0 and lid == self.bound_lease_id) {
                const req_id = cleanup_req_id_base.*;
                const next_low = (cleanup_req_id_base.* & ~request_id_flag) +% 1;
                cleanup_req_id_base.* = request_id_flag | (if (next_low == 0) 1 else next_low);
                step.push(.{ .send_close_invite = .{
                    .op_token = 0,
                    .request_id = req_id,
                    .lease_id = lid,
                    .invite_id = iid,
                } });
            }
        }
        return step;
    }

    /// Process `0x23 CTRL_INVITE_CLOSED` (either explicit close ACK with `request_id != 0`
    /// or unsolicited Relay expiry/dialer-gone notification with `request_id == 0`).
    pub fn onInviteClosed(self: *Machine, recv_gen: u64, closed: rc.InviteClosed) Step {
        var step: Step = .{};
        if (self.bound_lease_id == 0 or recv_gen != self.listener_generation) return step;
        if (closed.listener_lease_id != self.bound_lease_id) return step;

        for (&self.slots) |*s| {
            if (s.state == .empty or s.invite_id != closed.invite_id) continue;
            if (s.generation != recv_gen or s.lease_id != closed.listener_lease_id) continue;

            if (closed.request_id != 0) {
                // Explicit ACK for `0x22 CTRL_CLOSE_INVITE`: MUST match exact `close_request_id`!
                if (s.state != .closing or s.close_request_id != closed.request_id or !s.close_handed_to_transport) {
                    return step;
                }
                const ctok = s.close_op_token;
                const iid = s.invite_id;
                const canceled = s.close_canceled;
                s.* = .{};
                if (ctok != 0 and !canceled) {
                    step.push(.{ .complete_close_ok = .{ .op_token = ctok, .invite_id = iid } });
                }
                return step;
            }

            // Unsolicited Relay notification (`request_id == 0`): NEVER settles a pending explicit
            // `close_op` with non-zero `close_request_id`; tears down local route on expiry/disconnect.
            if (s.state == .closing) return step;
            if (s.claimed_route_id != 0) {
                step.push(.{ .teardown_pairing_route = .{
                    .invite_id = s.invite_id,
                    .dialer_route_id = s.claimed_route_id,
                } });
            }
            if (s.open_op_token != 0 and !s.open_canceled) {
                step.push(.{ .complete_open_err = .{ .op_token = s.open_op_token, .err = error.InviteExpired } });
            }
            s.* = .{};
            return step;
        }
        return step;
    }

    /// Process `0x14 CTRL_ERROR` strictly matching a transmitted in-flight invite `request_id`.
    pub fn onControlError(self: *Machine, recv_gen: u64, ef: rc.ControlErrorFrame) Step {
        var step: Step = .{};
        if (self.bound_lease_id == 0 or recv_gen != self.listener_generation) return step;
        if (ef.request_id == 0) return step;

        for (&self.slots) |*s| {
            if (s.state == .empty or s.generation != recv_gen) continue;
            if (s.open_request_id == ef.request_id and s.open_handed_to_transport) {
                const tok = s.open_op_token;
                const canceled = s.open_canceled;
                s.* = .{};
                if (tok != 0 and !canceled) {
                    step.push(.{ .complete_open_err = .{ .op_token = tok, .err = mapError(ef.code) } });
                }
                return step;
            }
            if (s.close_request_id == ef.request_id and s.close_handed_to_transport) {
                const tok = s.close_op_token;
                const canceled = s.close_canceled;
                s.* = .{};
                if (tok != 0 and !canceled) {
                    step.push(.{ .complete_close_err = .{ .op_token = tok, .err = mapError(ef.code) } });
                }
                return step;
            }
        }
        return step;
    }

    /// O(1) cancellation of an in-flight `open` or `close` operation by `op_token`.
    pub fn onCancelOp(self: *Machine, op_token: u64) Step {
        var step: Step = .{};
        if (op_token == 0) return step;
        for (&self.slots) |*s| {
            if (s.state == .empty) continue;
            if (s.open_op_token == op_token and !s.open_canceled) {
                if (!s.open_handed_to_transport) {
                    s.* = .{};
                } else {
                    s.open_canceled = true;
                    s.open_op_token = 0;
                }
                step.push(.{ .complete_open_err = .{ .op_token = op_token, .err = error.Canceled } });
                return step;
            }
            if (s.close_op_token == op_token and !s.close_canceled) {
                if (!s.close_handed_to_transport) {
                    s.* = .{};
                } else {
                    s.close_canceled = true;
                    s.close_op_token = 0;
                }
                step.push(.{ .complete_close_err = .{ .op_token = op_token, .err = error.Canceled } });
                return step;
            }
        }
        return step;
    }

    /// Advance explicit monotonic time: expires pending open/close op timeouts AND active invite TTLs.
    /// If a transmitted `0x20 CTRL_OPEN_INVITE` timed out (lost ACK) and `cleanup_req_id_base` is
    /// provided, proactively emits `0x22 CTRL_CLOSE_INVITE` (`op_token = 0`) so Relay frees the slot.
    pub fn onTick(self: *Machine, now_ns: i96, cleanup_req_id_base: ?*u64) Step {
        var step: Step = .{};
        for (&self.slots) |*s| {
            if (s.state == .empty) continue;
            if (s.state == .opening and s.open_deadline_ns != 0 and now_ns >= s.open_deadline_ns) {
                const tok = s.open_op_token;
                const canceled = s.open_canceled;
                const was_sent = s.open_handed_to_transport;
                const iid = s.invite_id;
                const lid = s.lease_id;
                s.* = .{};
                if (tok != 0 and !canceled) {
                    step.push(.{ .complete_open_err = .{ .op_token = tok, .err = error.DeadlineExceeded } });
                }
                if (was_sent and self.bound_lease_id != 0 and lid == self.bound_lease_id) {
                    if (cleanup_req_id_base) |base| {
                        const req_id = base.*;
                        const next_low = (base.* & ~request_id_flag) +% 1;
                        base.* = request_id_flag | (if (next_low == 0) 1 else next_low);
                        step.push(.{ .send_close_invite = .{
                            .op_token = 0,
                            .request_id = req_id,
                            .lease_id = lid,
                            .invite_id = iid,
                        } });
                    }
                }
                continue;
            }
            if (s.state == .closing and s.close_deadline_ns != 0 and now_ns >= s.close_deadline_ns) {
                const tok = s.close_op_token;
                const canceled = s.close_canceled;
                s.* = .{};
                if (tok != 0 and !canceled) {
                    step.push(.{ .complete_close_err = .{ .op_token = tok, .err = error.DeadlineExceeded } });
                }
                continue;
            }
            if ((s.state == .open or s.state == .claimed_active) and s.expires_ns != 0 and now_ns >= s.expires_ns) {
                if (s.claimed_route_id != 0) {
                    step.push(.{ .teardown_pairing_route = .{
                        .invite_id = s.invite_id,
                        .dialer_route_id = s.claimed_route_id,
                    } });
                }
                s.* = .{};
            }
        }
        return step;
    }

    fn clearAll(self: *Machine, err: InviteError) Step {
        var step: Step = .{};
        for (&self.slots) |*s| {
            if (s.state == .empty) continue;
            if (s.claimed_route_id != 0) {
                step.push(.{ .teardown_pairing_route = .{
                    .invite_id = s.invite_id,
                    .dialer_route_id = s.claimed_route_id,
                } });
            }
            if (s.open_op_token != 0 and !s.open_canceled) {
                step.push(.{ .complete_open_err = .{ .op_token = s.open_op_token, .err = err } });
            }
            if (s.close_op_token != 0 and !s.close_canceled) {
                step.push(.{ .complete_close_err = .{ .op_token = s.close_op_token, .err = err } });
            }
            s.* = .{};
        }
        return step;
    }
};

fn mapError(code: rc.ControlErrorCode) InviteError {
    return switch (code) {
        .not_bound => error.NotBound,
        .lease_mismatch => error.LeaseMismatch,
        .quota_exceeded => error.QuotaExceeded,
        .rate_limited => error.RateLimited,
        .invite_conflict => error.InviteConflict,
        .invite_not_found => error.InviteNotFound,
        .invite_expired => error.InviteExpired,
        .stale_revision, .conflicting_revision, .invalid_contact => error.InvalidConfig,
    };
}

// ===========================================================================
// Pure Sans-I/O Unit Tests
// ===========================================================================

test "F2 invite_window.Machine: open, ack, single-use claim, targeted repair, TTL expiry, cancel, and gen loss" {
    const host = PeerId{ .bytes = @splat(0x51) };
    const peer_a = PeerId{ .bytes = @splat(0x61) };
    const peer_b = PeerId{ .bytes = @splat(0x62) };
    const hash1 = rc.hashInviteClaimSecret(@splat(0xaa));
    const hash2 = rc.hashInviteClaimSecret(@splat(0xbb));
    const ns_ms: i96 = std.time.ns_per_ms;

    var m = Machine.init(host);
    // Reject when unbound or when Relay lacks F2 capability.
    try std.testing.expectError(error.NotBound, m.onOpenInvite(1, 1, "pair/1", 10_000, null, 0, hash1, 0, 5000 * ns_ms));
    _ = m.onBound(1, 100, false);
    try std.testing.expectError(error.UnsupportedCapability, m.onOpenInvite(1, 1, "pair/1", 10_000, null, 0, hash1, 0, 5000 * ns_ms));

    // Bind F2-capable gen 1, lease 100.
    _ = m.onBound(1, 100, true);
    const s_open = try m.onOpenInvite(10, 101, "pair/1", 5_000, null, 0, hash1, 1000 * ns_ms, 2000 * ns_ms);
    try std.testing.expectEqual(@as(usize, 1), s_open.actions().len);
    const inv1 = s_open.actions()[0].send_open_invite.invite_id;
    try std.testing.expect(m.isUnsentRequest(10, 101));
    try std.testing.expect(m.markRequestTransmitted(101, 1000 * ns_ms));
    try std.testing.expect(!m.isUnsentRequest(10, 101));

    // Wrong-gen or wrong-request_id ACK is ignored cleanly.
    try std.testing.expectEqual(@as(usize, 0), m.onInviteAck(2, .{ .request_id = 101, .listener_lease_id = 100, .invite_id = inv1, .effective_ttl_ms = 5_000 }, 1010 * ns_ms, 999).actions().len);
    try std.testing.expectEqual(@as(usize, 0), m.onInviteAck(1, .{ .request_id = 102, .listener_lease_id = 100, .invite_id = inv1, .effective_ttl_ms = 5_000 }, 1010 * ns_ms, 999).actions().len);

    // Matching ACK transitions `.opening -> .open` and settles open op once.
    const s_ack = m.onInviteAck(1, .{ .request_id = 101, .listener_lease_id = 100, .invite_id = inv1, .effective_ttl_ms = 5_000 }, 1010 * ns_ms, 999);
    try std.testing.expectEqual(@as(usize, 1), s_ack.actions().len);
    try std.testing.expectEqual(@as(u64, 10), s_ack.actions()[0].complete_open_ok.op_token);

    // Single-use claim by peer_a installs isolated pairing route and emits accept;
    // a second claim on the same invite_id MUST be rejected!
    const r77: u64 = ws.route_id_invite_flag | 77;
    const r78: u64 = ws.route_id_invite_flag | 78;
    const s_claim1 = m.onInviteClaimed(1, .{ .listener_lease_id = 100, .invite_id = inv1, .dialer_route_id = r77, .dialer_peer = peer_a }, 102, 1100 * ns_ms, true);
    try std.testing.expectEqual(@as(usize, 1), s_claim1.actions().len);
    try std.testing.expectEqual(r77, s_claim1.actions()[0].install_pairing_route_and_ack.dialer_route_id);
    const s_claim_dup = m.onInviteClaimed(1, .{ .listener_lease_id = 100, .invite_id = inv1, .dialer_route_id = r78, .dialer_peer = peer_b }, 103, 1105 * ns_ms, true);
    try std.testing.expectEqual(@as(usize, 1), s_claim_dup.actions().len);
    try std.testing.expectEqual(r78, s_claim_dup.actions()[0].send_claim_reject.dialer_route_id);

    // Explicit close tears down pairing route immediately and sends 0x22.
    const s_close = try m.onCloseInvite(20, 104, inv1, 1200 * ns_ms, 2000 * ns_ms);
    try std.testing.expectEqual(@as(usize, 2), s_close.actions().len);
    try std.testing.expectEqual(r77, s_close.actions()[0].teardown_pairing_route.dialer_route_id);
    try std.testing.expectEqual(@as(u64, 104), s_close.actions()[1].send_close_invite.request_id);
    try std.testing.expect(m.markRequestTransmitted(104, 1200 * ns_ms));
    // Unsolicited request_id=0 closed frame MUST NOT settle explicit close op 20!
    try std.testing.expectEqual(@as(usize, 0), m.onInviteClosed(1, .{ .request_id = 0, .listener_lease_id = 100, .invite_id = inv1, .reason = .expired }).actions().len);
    // Exact request_id=104 ACK settles close op 20 and frees slot.
    const s_cdone = m.onInviteClosed(1, .{ .request_id = 104, .listener_lease_id = 100, .invite_id = inv1, .reason = .host_closed });
    try std.testing.expectEqual(@as(u64, 20), s_cdone.actions()[0].complete_close_ok.op_token);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount());

    // Targeted repair invite for peer_a at repair_rev_seq=3:
    // - wrong peer_b rejected WITHOUT consuming invite
    // - new revocation seq 4 invalidates the targeted repair invite immediately!
    const s_rep = try m.onOpenInvite(30, 105, "repair/1", 2_000, peer_a, 3, hash2, 2000 * ns_ms, 2000 * ns_ms);
    const inv2 = s_rep.actions()[0].send_open_invite.invite_id;
    try std.testing.expect(m.markRequestTransmitted(105, 2000 * ns_ms));
    _ = m.onInviteAck(1, .{ .request_id = 105, .listener_lease_id = 100, .invite_id = inv2, .effective_ttl_ms = 2_000 }, 2010 * ns_ms, 999);
    const r88: u64 = ws.route_id_invite_flag | 88;
    const s_wrong = m.onInviteClaimed(1, .{ .listener_lease_id = 100, .invite_id = inv2, .dialer_route_id = r88, .dialer_peer = peer_b }, 106, 2050 * ns_ms, true);
    try std.testing.expectEqual(r88, s_wrong.actions()[0].send_claim_reject.dialer_route_id);
    try std.testing.expectEqual(@as(usize, 1), m.activeCount()); // invite STILL open for peer_a!

    var next_cleanup: u64 = 500;
    const s_rev = m.onPeerRevoked(peer_a, 4, &next_cleanup);
    try std.testing.expectEqual(@as(usize, 1), s_rev.actions().len);
    try std.testing.expectEqual(@as(u64, inv2), s_rev.actions()[0].send_close_invite.invite_id);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount());

    // Canceled after transmission -> late ACK triggers automatic cleanup close without double-settling!
    const s_copen = try m.onOpenInvite(40, 107, "pair/1", 5_000, null, 0, hash1, 3000 * ns_ms, 2000 * ns_ms);
    const inv3 = s_copen.actions()[0].send_open_invite.invite_id;
    try std.testing.expect(m.markRequestTransmitted(107, 3000 * ns_ms));
    const s_cancel = m.onCancelOp(40);
    try std.testing.expectEqual(error.Canceled, s_cancel.actions()[0].complete_open_err.err);
    const s_late = m.onInviteAck(1, .{ .request_id = 107, .listener_lease_id = 100, .invite_id = inv3, .effective_ttl_ms = 5_000 }, 3050 * ns_ms, 600);
    try std.testing.expectEqual(@as(usize, 1), s_late.actions().len);
    try std.testing.expectEqual(@as(u64, 600), s_late.actions()[0].send_close_invite.request_id);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount());
}

test "F2 invite_window.Machine: conservative expiry from TX time, expired ACK rejection, congestion, lost ACK, and transport loss" {
    const host = PeerId{ .bytes = @splat(0x71) };
    const peer_a = PeerId{ .bytes = @splat(0x72) };
    const hash1 = rc.hashInviteClaimSecret(@splat(0x11));
    const hash2 = rc.hashInviteClaimSecret(@splat(0x22));
    const hash3 = rc.hashInviteClaimSecret(@splat(0x33));
    const hash4 = rc.hashInviteClaimSecret(@splat(0x44));
    const ns_ms: i96 = std.time.ns_per_ms;

    var m = Machine.init(host);
    _ = m.onBound(1, 200, true);
    var cleanup_seq: u64 = request_id_flag | 900;

    // 1. Delayed ACK: transmitted at t=1000ms with ttl=1000ms, ACK arrives at t=1400ms.
    //    Expiry MUST stay anchored at 1000+1000=2000ms (NEVER 1400+1000=2400ms!).
    const s1 = try m.onOpenInvite(1, request_id_flag | 1, "pair/1", 1_000, null, 0, hash1, 1000 * ns_ms, 5000 * ns_ms);
    const inv1 = s1.actions()[0].send_open_invite.invite_id;
    try std.testing.expect(m.markRequestTransmitted(request_id_flag | 1, 1000 * ns_ms));
    const ack1 = m.onInviteAck(1, .{
        .request_id = request_id_flag | 1,
        .listener_lease_id = 200,
        .invite_id = inv1,
        .effective_ttl_ms = 1_000,
    }, 1400 * ns_ms, request_id_flag | 800);
    try std.testing.expectEqual(@as(usize, 1), ack1.actions().len);
    try std.testing.expectEqual(@as(u64, 1), ack1.actions()[0].complete_open_ok.op_token);
    try std.testing.expectEqual(@as(?i96, 2000 * ns_ms), m.nextDeadlineNs());

    // Claim at t=1999ms succeeds with exact `expires_ns == 2000ms`; exact boundary t=2000ms tears down!
    const r1: u64 = ws.route_id_invite_flag | 1;
    const c1 = m.onInviteClaimed(1, .{ .listener_lease_id = 200, .invite_id = inv1, .dialer_route_id = r1, .dialer_peer = peer_a }, request_id_flag | 2, 1999 * ns_ms, true);
    try std.testing.expectEqual(@as(i96, 2000 * ns_ms), c1.actions()[0].install_pairing_route_and_ack.expires_ns);
    try std.testing.expect(m.isActiveClaimedRoute(inv1, peer_a, r1, 1999 * ns_ms));
    try std.testing.expect(!m.isActiveClaimedRoute(inv1, peer_a, r1, 2000 * ns_ms));
    const t1 = m.onTick(2000 * ns_ms, &cleanup_seq);
    try std.testing.expectEqual(@as(usize, 1), t1.actions().len);
    try std.testing.expectEqual(inv1, t1.actions()[0].teardown_pairing_route.invite_id);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount());

    // 2. Operator-tightened TTL + control congestion pre-TX wait:
    //    Submitted at t=3000ms, staged due to WouldBlock until TX at t=3300ms, Relay tightens
    //    effective_ttl_ms from 5000ms to 400ms, ACK arrives at t=3450ms -> expires_ns = 3300+400 = 3700ms!
    const s2 = try m.onOpenInvite(2, request_id_flag | 3, "pair/1", 5_000, null, 0, hash2, 3000 * ns_ms, 5000 * ns_ms);
    const inv2 = s2.actions()[0].send_open_invite.invite_id;
    try std.testing.expect(m.markRequestTransmitted(request_id_flag | 3, 3300 * ns_ms));
    const ack2 = m.onInviteAck(1, .{
        .request_id = request_id_flag | 3,
        .listener_lease_id = 200,
        .invite_id = inv2,
        .effective_ttl_ms = 400,
    }, 3450 * ns_ms, request_id_flag | 801);
    try std.testing.expectEqual(@as(u32, 400), ack2.actions()[0].complete_open_ok.effective_ttl_ms);
    try std.testing.expectEqual(@as(?i96, 3700 * ns_ms), m.nextDeadlineNs());
    // Claim at exact conservative boundary t=3700ms MUST be rejected!
    const r2: u64 = ws.route_id_invite_flag | 2;
    const c2 = m.onInviteClaimed(1, .{ .listener_lease_id = 200, .invite_id = inv2, .dialer_route_id = r2, .dialer_peer = peer_a }, request_id_flag | 4, 3700 * ns_ms, true);
    try std.testing.expectEqual(r2, c2.actions()[0].send_claim_reject.dialer_route_id);
    _ = m.onTick(3700 * ns_ms, &cleanup_seq);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount());

    // 3. Expired ACK at exact `now_ns == open_tx_ns + effective_ttl_ms` AND strictly after:
    //    MUST NOT report available; MUST fail with error.InviteExpired + emit cleanup 0x22 + clear slot!
    const s3 = try m.onOpenInvite(3, request_id_flag | 5, "pair/1", 1_000, null, 0, hash3, 4000 * ns_ms, 5000 * ns_ms);
    const inv3 = s3.actions()[0].send_open_invite.invite_id;
    try std.testing.expect(m.markRequestTransmitted(request_id_flag | 5, 4000 * ns_ms));
    const ack3 = m.onInviteAck(1, .{
        .request_id = request_id_flag | 5,
        .listener_lease_id = 200,
        .invite_id = inv3,
        .effective_ttl_ms = 500, // tightened to 500ms -> conservative expiry = 4500ms
    }, 4500 * ns_ms, request_id_flag | 802); // arrives at exact 4500ms!
    try std.testing.expectEqual(@as(usize, 2), ack3.actions().len);
    try std.testing.expectEqual(error.InviteExpired, ack3.actions()[0].complete_open_err.err);
    try std.testing.expectEqual(inv3, ack3.actions()[1].send_close_invite.invite_id);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount());

    // 4. Lost ACK -> open timeout after TX emits DeadlineExceeded + cleanup 0x22 + late 0x24 rejected!
    const s4 = try m.onOpenInvite(4, request_id_flag | 6, "pair/1", 5_000, null, 0, hash4, 5000 * ns_ms, 1000 * ns_ms);
    const inv4 = s4.actions()[0].send_open_invite.invite_id;
    try std.testing.expect(m.markRequestTransmitted(request_id_flag | 6, 5000 * ns_ms));
    const t4 = m.onTick(6000 * ns_ms, &cleanup_seq);
    try std.testing.expectEqual(@as(usize, 2), t4.actions().len);
    try std.testing.expectEqual(error.DeadlineExceeded, t4.actions()[0].complete_open_err.err);
    try std.testing.expectEqual(inv4, t4.actions()[1].send_close_invite.invite_id);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount());
    const late_c4 = m.onInviteClaimed(1, .{ .listener_lease_id = 200, .invite_id = inv4, .dialer_route_id = ws.route_id_invite_flag | 4, .dialer_peer = peer_a }, request_id_flag | 7, 6010 * ns_ms, true);
    try std.testing.expectEqual(ws.route_id_invite_flag | 4, late_c4.actions()[0].send_claim_reject.dialer_route_id);

    // 5. Close cancel before TX vs after TX, close timeout, and control disconnect (`onTransportLost`).
    const s5 = try m.onOpenInvite(5, request_id_flag | 8, "pair/1", 5_000, null, 0, hash1, 7000 * ns_ms, 2000 * ns_ms);
    const inv5 = s5.actions()[0].send_open_invite.invite_id;
    try std.testing.expect(m.markRequestTransmitted(request_id_flag | 8, 7000 * ns_ms));
    _ = m.onInviteAck(1, .{ .request_id = request_id_flag | 8, .listener_lease_id = 200, .invite_id = inv5, .effective_ttl_ms = 5_000 }, 7010 * ns_ms, 0);
    const sc5 = try m.onCloseInvite(50, request_id_flag | 9, inv5, 7100 * ns_ms, 1000 * ns_ms);
    try std.testing.expectEqual(@as(usize, 1), sc5.actions().len);
    // Cancel close BEFORE TX -> slot freed immediately, Canceled delivered once.
    const sc5_can = m.onCancelOp(50);
    try std.testing.expectEqual(error.Canceled, sc5_can.actions()[0].complete_close_err.err);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount());

    // Open + claim + close timeout -> DeadlineExceeded and zero leftover slots.
    const s6 = try m.onOpenInvite(6, request_id_flag | 10, "pair/1", 5_000, null, 0, hash2, 8000 * ns_ms, 2000 * ns_ms);
    const inv6 = s6.actions()[0].send_open_invite.invite_id;
    try std.testing.expect(m.markRequestTransmitted(request_id_flag | 10, 8000 * ns_ms));
    _ = m.onInviteAck(1, .{ .request_id = request_id_flag | 10, .listener_lease_id = 200, .invite_id = inv6, .effective_ttl_ms = 5_000 }, 8010 * ns_ms, 0);
    _ = try m.onCloseInvite(60, request_id_flag | 11, inv6, 8100 * ns_ms, 500 * ns_ms);
    try std.testing.expect(m.markRequestTransmitted(request_id_flag | 11, 8100 * ns_ms));
    const tc6 = m.onTick(8600 * ns_ms, &cleanup_seq);
    try std.testing.expectEqual(error.DeadlineExceeded, tc6.actions()[0].complete_close_err.err);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount());

    // Open + claim + control disconnect (`onTransportLost`) -> tears down active route & fails pending open!
    const s7 = try m.onOpenInvite(7, request_id_flag | 12, "pair/1", 5_000, null, 0, hash3, 9000 * ns_ms, 2000 * ns_ms);
    const inv7 = s7.actions()[0].send_open_invite.invite_id;
    try std.testing.expect(m.markRequestTransmitted(request_id_flag | 12, 9000 * ns_ms));
    _ = m.onInviteAck(1, .{ .request_id = request_id_flag | 12, .listener_lease_id = 200, .invite_id = inv7, .effective_ttl_ms = 5_000 }, 9010 * ns_ms, 0);
    _ = m.onInviteClaimed(1, .{ .listener_lease_id = 200, .invite_id = inv7, .dialer_route_id = ws.route_id_invite_flag | 7, .dialer_peer = peer_a }, request_id_flag | 13, 9020 * ns_ms, true);
    _ = try m.onOpenInvite(8, request_id_flag | 14, "pair/1", 5_000, null, 0, hash4, 9030 * ns_ms, 2000 * ns_ms);
    const lost = m.onTransportLost();
    try std.testing.expectEqual(@as(usize, 2), lost.actions().len);
    try std.testing.expectEqual(inv7, lost.actions()[0].teardown_pairing_route.invite_id);
    try std.testing.expectEqual(error.ConnectionLost, lost.actions()[1].complete_open_err.err);
    try std.testing.expectEqual(@as(usize, 0), m.activeCount());
}

test "Sans-I/O virtual clock: exact TTL expiry boundary (exp-1 vs exp) and same-instant dual orderings" {
    const ns_ms = std.time.ns_per_ms;
    const host = PeerId{ .bytes = @splat(0x81) };
    const peer_a = PeerId{ .bytes = @splat(0x82) };
    const hash_a = rc.hashInviteClaimSecret(@splat(0xa1));
    const hash_b = rc.hashInviteClaimSecret(@splat(0xa2));
    const hash_c = rc.hashInviteClaimSecret(@splat(0xa3));
    var cleanup_seq: u64 = request_id_flag | 900;

    // 1. Relay invite `Machine`: exact boundary `exp - 1` active vs `exp` expired,
    //    plus same-instant Order A (tick before close/revoke) and Order B (revoke before tick),
    //    plus claim arriving at exact `exp` rejected.
    {
        // Order A: onTick(exp) BEFORE close/revoke -> tears down once, subsequent close/revoke are no-ops.
        var m = Machine.init(host);
        _ = m.onBound(1, 300, true);
        const t0: i96 = 10_000 * ns_ms;
        const s = try m.onOpenInvite(1, request_id_flag | 1, "pair/1", 500, peer_a, 1, hash_a, t0, 2000 * ns_ms);
        const iid = s.actions()[0].send_open_invite.invite_id;
        try std.testing.expect(m.markRequestTransmitted(request_id_flag | 1, t0));
        _ = m.onInviteAck(1, .{ .request_id = request_id_flag | 1, .listener_lease_id = 300, .invite_id = iid, .effective_ttl_ms = 500 }, t0 + 10 * ns_ms, 0);
        const rid = ws.route_id_invite_flag | 11;
        const cl = m.onInviteClaimed(1, .{ .listener_lease_id = 300, .invite_id = iid, .dialer_route_id = rid, .dialer_peer = peer_a }, request_id_flag | 2, t0 + 20 * ns_ms, true);
        const exp = cl.actions()[0].install_pairing_route_and_ack.expires_ns;
        try std.testing.expectEqual(t0 + 500 * ns_ms, exp);

        // At `exp - 1`: still active, zero teardown.
        try std.testing.expect(m.isActiveClaimedRoute(iid, peer_a, rid, exp - 1));
        try std.testing.expectEqual(@as(usize, 0), m.onTick(exp - 1, &cleanup_seq).actions().len);

        // At exact `exp`: `isActiveClaimedRoute` is false and `onTick(exp)` tears down once!
        try std.testing.expect(!m.isActiveClaimedRoute(iid, peer_a, rid, exp));
        const tk = m.onTick(exp, &cleanup_seq);
        try std.testing.expectEqual(@as(usize, 1), tk.actions().len);
        try std.testing.expectEqual(iid, tk.actions()[0].teardown_pairing_route.invite_id);
        try std.testing.expectEqual(rid, tk.actions()[0].teardown_pairing_route.dialer_route_id);
        try std.testing.expectEqual(@as(usize, 0), m.activeCount());
        // Same-instant follow-up close / second revoke cannot double-teardown or resurrect.
        try std.testing.expectError(error.InviteNotFound, m.onCloseInvite(2, request_id_flag | 3, iid, exp, 1000 * ns_ms));
        try std.testing.expectEqual(@as(usize, 0), m.onPeerRevoked(peer_a, 2, &cleanup_seq).actions().len);
    }
    {
        // Order B: second `onPeerRevoked` BEFORE `onTick(exp)` at exact `exp` -> revokes once, tick is no-op!
        var m = Machine.init(host);
        _ = m.onBound(1, 300, true);
        const t0: i96 = 20_000 * ns_ms;
        const s = try m.onOpenInvite(1, request_id_flag | 1, "pair/1", 500, peer_a, 1, hash_b, t0, 2000 * ns_ms);
        const iid = s.actions()[0].send_open_invite.invite_id;
        try std.testing.expect(m.markRequestTransmitted(request_id_flag | 1, t0));
        _ = m.onInviteAck(1, .{ .request_id = request_id_flag | 1, .listener_lease_id = 300, .invite_id = iid, .effective_ttl_ms = 500 }, t0 + 10 * ns_ms, 0);
        const rid = ws.route_id_invite_flag | 12;
        const cl = m.onInviteClaimed(1, .{ .listener_lease_id = 300, .invite_id = iid, .dialer_route_id = rid, .dialer_peer = peer_a }, request_id_flag | 2, t0 + 20 * ns_ms, true);
        const exp = cl.actions()[0].install_pairing_route_and_ack.expires_ns;

        const rv = m.onPeerRevoked(peer_a, 2, &cleanup_seq);
        try std.testing.expectEqual(@as(usize, 2), rv.actions().len);
        try std.testing.expectEqual(iid, rv.actions()[0].teardown_pairing_route.invite_id);
        try std.testing.expectEqual(iid, rv.actions()[1].send_close_invite.invite_id);
        try std.testing.expectEqual(@as(usize, 0), m.activeCount());
        try std.testing.expectEqual(@as(usize, 0), m.onTick(exp, &cleanup_seq).actions().len);
    }
    {
        // Order C: unclaimed invite receiving `0x24` claim at exact `now == exp` MUST reject!
        var m = Machine.init(host);
        _ = m.onBound(1, 300, true);
        const t0: i96 = 30_000 * ns_ms;
        const s = try m.onOpenInvite(1, request_id_flag | 1, "pair/1", 500, null, 0, hash_c, t0, 2000 * ns_ms);
        const iid = s.actions()[0].send_open_invite.invite_id;
        try std.testing.expect(m.markRequestTransmitted(request_id_flag | 1, t0));
        _ = m.onInviteAck(1, .{ .request_id = request_id_flag | 1, .listener_lease_id = 300, .invite_id = iid, .effective_ttl_ms = 500 }, t0 + 10 * ns_ms, 0);
        const exp = t0 + 500 * ns_ms;
        const rej = m.onInviteClaimed(1, .{ .listener_lease_id = 300, .invite_id = iid, .dialer_route_id = ws.route_id_invite_flag | 13, .dialer_peer = peer_a }, request_id_flag | 2, exp, true);
        try std.testing.expectEqual(@as(usize, 1), rej.actions().len);
        try std.testing.expectEqual(ws.route_id_invite_flag | 13, rej.actions()[0].send_claim_reject.dialer_route_id);
    }

    // 2. Direct pairing window `DirectWindowMachine`: exact `exp - 1` vs `exp` and dual orderings (expire vs close).
    {
        var dm = DirectWindowMachine{};
        const t0: i96 = 40_000 * ns_ms;
        const w = try dm.open(host, "pair/1", 1, 500, peer_a, 1, t0);
        const exp = w.expires_ns;
        try std.testing.expectEqual(t0 + 500 * ns_ms, exp);
        try std.testing.expect(dm.matchInbound(peer_a, "pair/1", 1, exp - 1, true, 1) != null);
        try std.testing.expect(dm.matchInbound(peer_a, "pair/1", 1, exp, true, 1) == null);

        var ids: [max_local_invites]u64 = undefined;
        try std.testing.expectEqual(@as(usize, 0), dm.invalidateExpired(exp - 1, &ids));
        // Order A: invalidateExpired(exp) BEFORE close(w) -> expires once, close returns InviteNotFound.
        try std.testing.expectEqual(@as(usize, 1), dm.invalidateExpired(exp, &ids));
        try std.testing.expectEqual(w.window_id, ids[0]);
        try std.testing.expectError(error.InviteNotFound, dm.close(w.window_id));

        // Order B: close(w2) BEFORE invalidateExpired(exp2) -> closes once, expire returns 0.
        const w2 = try dm.open(host, "pair/1", 1, 500, peer_a, 1, exp);
        const exp2 = w2.expires_ns;
        const closed_w2 = try dm.close(w2.window_id);
        try std.testing.expectEqual(w2.window_id, closed_w2.window_id);
        try std.testing.expectEqual(@as(usize, 0), dm.invalidateExpired(exp2, &ids));
        try std.testing.expect(dm.matchInbound(peer_a, "pair/1", 1, exp2 - 1, true, 1) == null);
    }
}
