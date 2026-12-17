//! Dual-ALPN First-Pairing, Invitation Closure, and Same-Identity Re-Pairing Isolation.
//!
//! Public-API-only application fixture importing ONLY `@import("octoii_net")` and `std`.
//! Exercises real local loopback QUIC (`127.0.0.1`), `PeerAddress` ticket
//! encode/decode (simulating QR/copy-paste scan), separate bounded single-use application
//! invitations, fresh per-attempt challenges, and simulated Host user approval — with
//! zero Ark business logic and zero custom production cryptographic protocols.
//!
//! Explicit boundaries (simulated vs real-measured):
//! - REAL measured transport/SDK: loopback QUIC + TLS 1.3 mutual Ed25519 authentication,
//!   dual-ALPN dispatch (`ark/v1` + `ark-pair/v1`) on one Host Endpoint & port, SDK ALPN
//!   registration generation fencing (`unregisterProtocol`/`registerProtocol`), `PeerAddress`
//!   encoding/decoding/dialing, `revokePeer`/`enrollPeer`, short-lived separate pairing
//!   `Endpoint` reusing Host `Identity`, and host allocator + SDK budget zero-leak checks.
//! - SIMULATED application layer: QR scan transport (in-memory string handoff), out-of-band
//!   invitation token delivery, user approval callbacks, and side-effect-free sequenced echo.
//! - NOT covered here: strict network/interface policy enforcement, dynamic
//!   Relay pairing / UDP-blocked Relay re-pairing, real LAN/VPN/WAN, or Ark business logic.
const std = @import("std");
const net = @import("octoii_net");

const exec_alpn = "ark/v1";
const pair_alpn = "ark-pair/v1";
const io_timeout = net.IoOptions{ .timeout_ms = 4000 };

// ============================================================================
// Counting Host Allocator (verifies zero residual host bytes/allocations)
// ============================================================================

const CountingAllocator = struct {
    backing: std.mem.Allocator,
    live_bytes: std.atomic.Value(usize) = .init(0),
    live_allocs: std.atomic.Value(usize) = .init(0),

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = allocFn,
                .resize = resizeFn,
                .remap = remapFn,
                .free = freeFn,
            },
        };
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.backing.rawAlloc(len, alignment, ret_addr) orelse return null;
        _ = self.live_bytes.fetchAdd(len, .acq_rel);
        _ = self.live_allocs.fetchAdd(1, .acq_rel);
        return ptr;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        if (!self.backing.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (new_len >= memory.len) {
            _ = self.live_bytes.fetchAdd(new_len - memory.len, .acq_rel);
        } else {
            _ = self.live_bytes.fetchSub(memory.len - new_len, .acq_rel);
        }
        return true;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.backing.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len >= memory.len) {
            _ = self.live_bytes.fetchAdd(new_len - memory.len, .acq_rel);
        } else {
            _ = self.live_bytes.fetchSub(memory.len - new_len, .acq_rel);
        }
        return ptr;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.backing.rawFree(memory, alignment, ret_addr);
        _ = self.live_bytes.fetchSub(memory.len, .acq_rel);
        _ = self.live_allocs.fetchSub(1, .acq_rel);
    }
};

// ============================================================================
// Invitation, Host Service Endpoint, and Short-Lived Re-Pairing Endpoint
// ============================================================================

const InviteState = enum {
    closed,
    open,
    claimed,
    approved,
};

const ApprovalOutcome = enum {
    approve,
    deny,
};

const ApprovalFn = *const fn (ctx: ?*anyopaque, peer: net.PeerId, invite_id: u64, challenge: [16]u8) ApprovalOutcome;

/// Bounded, expiring, single-use application invitation held SEPARATELY from `PeerAddress`.
/// Defaults to fail-closed (`alwaysDeny`); callers must supply an explicit verification callback.
const PairingInvitation = struct {
    id: u64 = 0,
    token: [16]u8 = @splat(0),
    expires_at_ns: i96 = 0,
    state: InviteState = .closed,
    claimed_peer: ?net.PeerId = null,
    approve_fn: ApprovalFn = alwaysDeny,
    approve_ctx: ?*anyopaque = null,

    /// TEST-ONLY fixture callback simulating explicit Host user approval.
    /// Production applications MUST display/verify the authenticated PeerId and
    /// fresh challenge out-of-band before approving.
    fn testOnlyAutoApprove(_: ?*anyopaque, _: net.PeerId, _: u64, _: [16]u8) ApprovalOutcome {
        return .approve;
    }

    fn alwaysDeny(_: ?*anyopaque, _: net.PeerId, _: u64, _: [16]u8) ApprovalOutcome {
        return .deny;
    }
};

const IssuedInvitation = struct {
    id: u64,
    token: [16]u8,
    ticket_buf: [net.PeerAddress.max_encoded_len]u8,
    ticket_len: usize,

    fn ticket(self: *const IssuedInvitation) []const u8 {
        return self.ticket_buf[0..self.ticket_len];
    }
};

const ActivePairSlot = struct {
    in_use: bool = false,
    invite_id: u64 = 0,
    cancel: net.CancelToken = .{},
};

const max_approved_peers: usize = 16;
const max_revoked_peers: usize = 64;
const max_active_pair_conns: usize = 8;

const RevokedEntry = struct {
    peer: net.PeerId,
    revoked_at_gen: u64,
};

/// Simulated application-layer Host owning one primary Service `Endpoint`
/// (serving `ark/v1` and temporarily `ark-pair/v1` on the same listening port).
const DemoHost = struct {
    io: std.Io,
    id: net.Identity,
    endpoint: net.Endpoint,

    mu: std.Io.Mutex = .init,
    approved: [max_approved_peers]net.PeerId = undefined,
    approved_len: usize = 0,
    revoked: [max_revoked_peers]RevokedEntry = undefined,
    revoked_len: usize = 0,

    /// Serializes trust mutations (`revokeDevice`, normal pairing approval commit, and
    /// re-pairing approval + `endpoint.enrollPeer` commit) WITHOUT holding `self.mu` or
    /// `repair_ep.mu` across SDK calls (`admitExec`/`admitPair` only acquire `self.mu`,
    /// `ShortLivedRepairEndpoint` only acquires `repair_ep.mu`).
    /// Strict globally acyclic lock order: `trust_commit_mu -> self.mu -> repair_ep.mu`.
    trust_commit_mu: std.Io.Mutex = .init,
    revoke_gen: std.atomic.Value(u64) = .init(0),
    /// Deterministic test-only hooks for reproducing simulated enroll/rollback failures,
    /// pre-commit races, and post-enroll final-publish races.
    /// Note: `inject_enroll_fail` and `inject_rollback_fail` simulate SDK error returns in
    /// the experiment harness (distinct from real SDK allocator OOM tested in `src/core/internal_tests.zig`).
    inject_enroll_fail: std.atomic.Value(bool) = .init(false),
    inject_rollback_fail: std.atomic.Value(bool) = .init(false),
    repair_commits: std.atomic.Value(u32) = .init(0),
    repair_rollbacks: std.atomic.Value(u32) = .init(0),
    rollback_failures: std.atomic.Value(u32) = .init(0),
    pre_commit_hook: ?*const fn (ctx: ?*anyopaque, peer: net.PeerId) void = null,
    pre_commit_hook_ctx: ?*anyopaque = null,
    post_enroll_hook: ?*const fn (ctx: ?*anyopaque, peer: net.PeerId) void = null,
    post_enroll_hook_ctx: ?*anyopaque = null,

    invite_seq: u64 = 0,
    invite: PairingInvitation = .{},
    pair_slots: [max_active_pair_conns]ActivePairSlot = @splat(.{}),
    /// Serializes `registerProtocol(pair_alpn)` / `unregisterProtocol(pair_alpn)` across
    /// `openInvitation`, `closeInvitation`, and non-blocking post-approval retirement (`tryLock`)
    /// so a delayed ACK from an old invitation can never unregister a newly reopened invitation.
    pair_mgmt_mu: std.Io.Mutex = .init,
    active_invite_gen: std.atomic.Value(u64) = .init(0),

    // Observable application-layer counters (never rely solely on client connect() return!).
    exec_admitted: std.atomic.Value(u32) = .init(0),
    exec_denied: std.atomic.Value(u32) = .init(0),
    exec_handler_entries: std.atomic.Value(u32) = .init(0),
    exec_echoes_served: std.atomic.Value(u32) = .init(0),
    pair_admitted: std.atomic.Value(u32) = .init(0),
    pair_denied: std.atomic.Value(u32) = .init(0),
    pair_approvals: std.atomic.Value(u32) = .init(0),
    pair_rejections: std.atomic.Value(u32) = .init(0),

    // Optional deterministic admission hook for late-admission race tests.
    pair_admission_hook: ?*const fn (ctx: ?*anyopaque, peer: net.PeerId) void = null,
    pair_admission_hook_ctx: ?*anyopaque = null,

    exec_group: std.Io.Group = .init,
    pair_group: std.Io.Group = .init,
    pair_loop_running: bool = false,

    fn init(alloc: std.mem.Allocator, io: std.Io, id: net.Identity) !*DemoHost {
        const self = try alloc.create(DemoHost);
        errdefer alloc.destroy(self);

        const ep = try net.Endpoint.initWithRuntime(
            .{ .allocator = alloc, .io = io },
            .{
                .identity = id,
                .listen_address = .{ .ip4 = .loopback(0) },
                .limits = .{
                    .max_workers = 32,
                    .max_connections = 24,
                    .max_connections_per_peer = 8,
                    .max_handshakes = 16,
                    .max_handshakes_per_peer = 4,
                    .dial_timeout_ms = 3000,
                },
            },
        );

        self.* = .{
            .io = io,
            .id = id,
            .endpoint = ep,
        };
        errdefer self.endpoint.deinit();

        // Default posture: ONLY execution ALPN (`ark/v1`) is registered; pairing (`ark-pair/v1`) is CLOSED!
        try self.endpoint.registerProtocol(exec_alpn, .{
            .admission_fn = admitExec,
            .admission_ctx = self,
        });
        try self.exec_group.concurrent(io, execAcceptLoop, .{self});
        return self;
    }

    fn deinit(self: *DemoHost, alloc: std.mem.Allocator) void {
        self.closeInvitation();
        self.endpoint.shutdown();
        self.exec_group.cancel(self.io);
        const snap = self.endpoint.budgetSnapshot();
        std.debug.assert(snap.active_connections == 0 and
            snap.active_streams == 0 and
            snap.active_handshakes == 0 and
            snap.queued_bytes == 0 and
            snap.active_timers == 0);
        self.endpoint.deinit();
        alloc.destroy(self);
    }

    fn isApprovedLocked(self: *const DemoHost, peer: net.PeerId) bool {
        for (self.approved[0..self.approved_len]) |p| {
            if (p.eql(peer)) return true;
        }
        return false;
    }

    fn isApproved(self: *DemoHost, peer: net.PeerId) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.isApprovedLocked(peer);
    }

    fn hasApprovalCapacityLocked(self: *const DemoHost, peer: net.PeerId) bool {
        if (self.isApprovedLocked(peer)) return true;
        return self.approved_len < max_approved_peers;
    }

    fn addApprovedLocked(self: *DemoHost, peer: net.PeerId) !void {
        if (self.isApprovedLocked(peer)) {
            self.removeRevokedLocked(peer);
            return;
        }
        if (self.approved_len >= max_approved_peers) return error.TooManyApprovedPeers;
        self.approved[self.approved_len] = peer;
        self.approved_len += 1;
        self.removeRevokedLocked(peer);
    }

    fn removeApprovedLocked(self: *DemoHost, peer: net.PeerId) void {
        for (self.approved[0..self.approved_len], 0..) |p, idx| {
            if (p.eql(peer)) {
                self.approved_len -= 1;
                self.approved[idx] = self.approved[self.approved_len];
                return;
            }
        }
    }

    fn lookupRevokedGenLocked(self: *const DemoHost, peer: net.PeerId) ?u64 {
        if (self.isApprovedLocked(peer)) return null;
        for (self.revoked[0..self.revoked_len]) |entry| {
            if (entry.peer.eql(peer)) return entry.revoked_at_gen;
        }
        return null;
    }

    fn setRevokedLocked(self: *DemoHost, peer: net.PeerId, gen: u64) !void {
        for (self.revoked[0..self.revoked_len]) |*entry| {
            if (entry.peer.eql(peer)) {
                entry.revoked_at_gen = gen;
                return;
            }
        }
        if (self.revoked_len >= max_revoked_peers) return error.TooManyRevokedPeers;
        self.revoked[self.revoked_len] = .{ .peer = peer, .revoked_at_gen = gen };
        self.revoked_len += 1;
    }

    fn removeRevokedLocked(self: *DemoHost, peer: net.PeerId) void {
        for (self.revoked[0..self.revoked_len], 0..) |entry, idx| {
            if (entry.peer.eql(peer)) {
                self.revoked_len -= 1;
                self.revoked[idx] = self.revoked[self.revoked_len];
                return;
            }
        }
    }

    fn isRevokedAtGen(self: *DemoHost, peer: net.PeerId, expected_gen: u64) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const cur = self.lookupRevokedGenLocked(peer) orelse return false;
        return cur == expected_gen;
    }

    /// Validates that `target_peer` is currently revoked (and unapproved) on this Host fixture
    /// and returns its exact revocation generation to pin into the short-lived re-pairing endpoint.
    fn verifyRepairTargetForIssue(self: *DemoHost, target_peer: net.PeerId) !u64 {
        self.trust_commit_mu.lockUncancelable(self.io);
        defer self.trust_commit_mu.unlock(self.io);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.lookupRevokedGenLocked(target_peer) orelse error.TargetPeerNotRevoked;
    }

    fn approveDirectForFixture(self: *DemoHost, peer: net.PeerId) !void {
        self.trust_commit_mu.lockUncancelable(self.io);
        defer self.trust_commit_mu.unlock(self.io);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        try self.addApprovedLocked(peer);
    }

    /// Controlled single commit point on the primary Service Host for target-bound re-pairing approval:
    /// - Strict lock order: `trust_commit_mu -> self.mu -> repair_ep.mu` (zero reverse lock order).
    /// - Re-pairing is explicitly bound to `repair_ep.target_peer` AND `repair_ep.issued_revoke_gen`:
    ///   only that exact transport-authenticated revoked peer at that exact revocation generation may
    ///   commit, so never-enrolled peers, other revoked peers, stale tickets from before a newer
    ///   revocation, and already-approved peers are strictly rejected (and rollback can never revoke
    ///   an already-approved same identity).
    /// - All SDK calls (`enrollPeer` / rollback `revokePeer`) execute outside both `self.mu` and `repair_ep.mu`.
    /// - Final publication acquires BOTH `self.mu` and `repair_ep.mu` simultaneously, re-reads monotonic
    ///   clock, cancel token, target revocation generation, and invitation/approval state, and atomically
    ///   writes BOTH `self.approved` AND `repair_ep.invite.state = .approved` in the same critical section.
    /// - Rollback errors are never silently swallowed (`catch {}` is forbidden).
    fn commitRepairApproval(
        self: *DemoHost,
        repair_ep: *ShortLivedRepairEndpoint,
        peer: net.PeerId,
        inv_id: u64,
        exp_ns: i96,
        issued_revoke_gen: u64,
    ) !void {
        if (self.pre_commit_hook) |hook| {
            hook(self.pre_commit_hook_ctx, peer);
        }

        self.trust_commit_mu.lockUncancelable(self.io);
        defer self.trust_commit_mu.unlock(self.io);

        // 1. Pre-enroll check under `self.mu -> repair_ep.mu` (both released BEFORE SDK `enrollPeer`).
        const pre_err: ?anyerror = blk: {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            repair_ep.mu.lockUncancelable(self.io);
            defer repair_ep.mu.unlock(self.io);

            if (!peer.eql(repair_ep.target_peer)) {
                break :blk error.WrongRepairPeer;
            }
            const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (repair_ep.cancel_tok.isCanceled() or
                repair_ep.invite.id != inv_id or
                repair_ep.invite.state != .claimed or
                repair_ep.invite.claimed_peer == null or
                !repair_ep.invite.claimed_peer.?.eql(peer))
            {
                if (repair_ep.invite.id == inv_id and repair_ep.invite.state == .claimed) {
                    repair_ep.invite.state = .closed;
                }
                break :blk error.CanceledOrClosed;
            }
            if (now_ns >= exp_ns) {
                repair_ep.invite.state = .closed;
                break :blk error.Expired;
            }
            if (self.isApprovedLocked(peer)) {
                repair_ep.invite.state = .closed;
                break :blk error.PeerAlreadyApproved;
            }
            const cur_rev_gen = self.lookupRevokedGenLocked(peer) orelse {
                repair_ep.invite.state = .closed;
                break :blk error.TargetPeerNotRevoked;
            };
            if (cur_rev_gen != issued_revoke_gen) {
                repair_ep.invite.state = .closed;
                break :blk error.RevokedDuringRepair;
            }
            if (!self.hasApprovalCapacityLocked(peer)) {
                repair_ep.invite.state = .closed;
                break :blk error.TooManyApprovedPeers;
            }
            break :blk null;
        };
        if (pre_err) |err| return err;

        // 2. Re-enroll on main Service Endpoint OUTSIDE `self.mu` and `repair_ep.mu` (zero deadlock,
        //    zero half-approval, zero premature execution window because `self.approved` excludes `peer`).
        if (self.inject_enroll_fail.load(.acquire)) {
            repair_ep.closeClaimed(inv_id);
            return error.OutOfMemory;
        }
        self.endpoint.enrollPeer(peer, &.{}) catch |err| {
            repair_ep.closeClaimed(inv_id);
            return err;
        };

        if (self.post_enroll_hook) |hook| {
            hook(self.post_enroll_hook_ctx, peer);
        }

        // 3. Single atomic final linearization critical section (`trust_commit_mu -> self.mu -> repair_ep.mu`):
        //    re-read monotonic clock, cancel token, target revocation generation, approval/capacity state,
        //    and invitation state; atomically publish BOTH `self.approved` AND `repair_ep.invite.state = .approved`.
        const rollback_cause: ?anyerror = blk: {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            repair_ep.mu.lockUncancelable(self.io);
            defer repair_ep.mu.unlock(self.io);

            if (!peer.eql(repair_ep.target_peer)) {
                break :blk error.WrongRepairPeer;
            }
            const final_now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (repair_ep.cancel_tok.isCanceled() or
                repair_ep.invite.id != inv_id or
                repair_ep.invite.state != .claimed or
                repair_ep.invite.claimed_peer == null or
                !repair_ep.invite.claimed_peer.?.eql(peer))
            {
                if (repair_ep.invite.id == inv_id and repair_ep.invite.state == .claimed) {
                    repair_ep.invite.state = .closed;
                }
                break :blk error.CanceledOrClosed;
            }
            if (final_now >= exp_ns) {
                repair_ep.invite.state = .closed;
                break :blk error.Expired;
            }
            if (self.isApprovedLocked(peer)) {
                repair_ep.invite.state = .closed;
                break :blk error.PeerAlreadyApproved;
            }
            const cur_rev_gen = self.lookupRevokedGenLocked(peer) orelse {
                repair_ep.invite.state = .closed;
                break :blk error.TargetPeerNotRevoked;
            };
            if (cur_rev_gen != issued_revoke_gen) {
                repair_ep.invite.state = .closed;
                break :blk error.RevokedDuringRepair;
            }
            self.addApprovedLocked(peer) catch |err| {
                repair_ep.invite.state = .closed;
                break :blk err;
            };
            repair_ep.invite.state = .approved;
            _ = self.repair_commits.fetchAdd(1, .acq_rel);
            break :blk null;
        };

        // 4. Explicit rollback outside state locks if final linearization rejected the commit.
        //    Safe because step 1 & step 3 verified `peer` is the revoked target (`!isApprovedLocked`).
        //    Never swallows errors!
        if (rollback_cause) |cause| {
            if (self.inject_rollback_fail.load(.acquire)) {
                _ = self.rollback_failures.fetchAdd(1, .acq_rel);
                return error.RollbackFailed;
            }
            self.endpoint.revokePeer(peer) catch {
                _ = self.rollback_failures.fetchAdd(1, .acq_rel);
                return error.RollbackFailed;
            };
            _ = self.repair_rollbacks.fetchAdd(1, .acq_rel);
            return cause;
        }
    }

    fn revokeDevice(self: *DemoHost, peer: net.PeerId) !void {
        // RFC 0005 §6 / RFC 0003: serialize against approval commits via `trust_commit_mu`,
        // advance `revoke_gen`, record `(peer, new_gen)` in revoked fixture table, and remove
        // app approval FIRST under `self.mu`, then revoke on SDK Endpoint outside `self.mu`.
        self.trust_commit_mu.lockUncancelable(self.io);
        defer self.trust_commit_mu.unlock(self.io);
        const record_result = blk: {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            const new_gen = self.revoke_gen.fetchAdd(1, .acq_rel) + 1;
            self.removeApprovedLocked(peer);
            break :blk self.setRevokedLocked(peer, new_gen);
        };
        // A full repair history must not keep an already-admitted stream alive.
        // Report the history error only after transport revocation succeeds.
        try self.endpoint.revokePeer(peer);
        try record_result;
    }

    fn exportServiceTicket(self: *const DemoHost, out: *[net.PeerAddress.max_encoded_len]u8) ![]const u8 {
        const addr = try self.endpoint.address();
        return addr.encode(out);
    }

    /// Open a bounded, expiring, single-use pairing invitation on the SAME Host Endpoint
    /// by temporarily registering `ark-pair/v1` (without touching `ark/v1`).
    fn openInvitation(
        self: *DemoHost,
        ttl_ms: u32,
        approve_fn: ApprovalFn,
        approve_ctx: ?*anyopaque,
    ) !IssuedInvitation {
        self.pair_mgmt_mu.lockUncancelable(self.io);
        defer self.pair_mgmt_mu.unlock(self.io);
        self.closeInvitationLocked();

        var token: [16]u8 = undefined;
        self.io.random(&token);
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        const exp_ns = now_ns + @as(i96, ttl_ms) * std.time.ns_per_ms;

        var inv_id: u64 = 0;
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            self.invite_seq += 1;
            inv_id = self.invite_seq;
            self.invite = .{
                .id = inv_id,
                .token = token,
                .expires_at_ns = exp_ns,
                .state = .open,
                .claimed_peer = null,
                .approve_fn = approve_fn,
                .approve_ctx = approve_ctx,
            };
        }

        // Register temporary pairing ALPN on the same Host Endpoint & port.
        self.active_invite_gen.store(inv_id, .release);
        try self.endpoint.registerProtocol(pair_alpn, .{
            .admission_fn = admitPair,
            .admission_ctx = self,
        });
        try self.pair_group.concurrent(self.io, pairAcceptLoop, .{ self, inv_id });
        self.pair_loop_running = true;

        var issued = IssuedInvitation{
            .id = inv_id,
            .token = token,
            .ticket_buf = undefined,
            .ticket_len = 0,
        };
        const t = try self.exportServiceTicket(&issued.ticket_buf);
        issued.ticket_len = t.len;
        return issued;
    }

    /// Close/cancel the active pairing invitation:
    /// 1. Mark invitation closed and cancel every active delivered pairing slot under mutex.
    /// 2. Unregister `ark-pair/v1` (drains queued accepts & fences in-flight admissions; leaves `ark/v1` untouched!).
    /// 3. Join pairing accept & handler tasks — each handler immediately wakes with `error.Canceled`
    ///    and closes its owned pairing `Connection` (actively sending QUIC `CONNECTION_CLOSE`) before return.
    fn closeInvitation(self: *DemoHost) void {
        self.pair_mgmt_mu.lockUncancelable(self.io);
        defer self.pair_mgmt_mu.unlock(self.io);
        self.closeInvitationLocked();
    }

    fn closeInvitationLocked(self: *DemoHost) void {
        self.active_invite_gen.store(0, .release);
        {
            self.mu.lockUncancelable(self.io);
            self.invite.state = .closed;
            for (&self.pair_slots) |*slot| {
                if (slot.in_use) {
                    slot.cancel.cancel();
                }
            }
            self.mu.unlock(self.io);
        }

        self.endpoint.unregisterProtocol(pair_alpn);
        if (self.pair_loop_running) {
            self.pair_group.cancel(self.io);
            self.pair_loop_running = false;
        }
    }

    /// Re-open a fresh invitation WITHOUT cancelling still-finishing ACK waits from the previous
    /// already-approved invitation, proving stale post-approval handlers cannot unregister the new generation.
    fn reopenWithoutDrainingOldAck(
        self: *DemoHost,
        ttl_ms: u32,
        approve_fn: ApprovalFn,
        approve_ctx: ?*anyopaque,
    ) !IssuedInvitation {
        self.pair_mgmt_mu.lockUncancelable(self.io);
        defer self.pair_mgmt_mu.unlock(self.io);

        var token: [16]u8 = undefined;
        self.io.random(&token);
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        const exp_ns = now_ns + @as(i96, ttl_ms) * std.time.ns_per_ms;

        var inv_id: u64 = 0;
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            self.invite_seq += 1;
            inv_id = self.invite_seq;
            self.invite = .{
                .id = inv_id,
                .token = token,
                .expires_at_ns = exp_ns,
                .state = .open,
                .claimed_peer = null,
                .approve_fn = approve_fn,
                .approve_ctx = approve_ctx,
            };
        }

        self.active_invite_gen.store(inv_id, .release);
        try self.endpoint.registerProtocol(pair_alpn, .{
            .admission_fn = admitPair,
            .admission_ctx = self,
        });
        try self.pair_group.concurrent(self.io, pairAcceptLoop, .{ self, inv_id });
        self.pair_loop_running = true;

        var issued = IssuedInvitation{
            .id = inv_id,
            .token = token,
            .ticket_buf = undefined,
            .ticket_len = 0,
        };
        const t = try self.exportServiceTicket(&issued.ticket_buf);
        issued.ticket_len = t.len;
        return issued;
    }

    fn admitExec(ctx_ptr: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id; const proto = info.alpn;
        const self: *DemoHost = @ptrCast(@alignCast(ctx_ptr.?));
        if (!std.mem.eql(u8, proto, exec_alpn)) {
            _ = self.exec_denied.fetchAdd(1, .acq_rel);
            return .deny;
        }
        self.mu.lockUncancelable(self.io);
        const ok = self.isApprovedLocked(peer);
        self.mu.unlock(self.io);
        if (ok) {
            _ = self.exec_admitted.fetchAdd(1, .acq_rel);
            return .admit;
        }
        _ = self.exec_denied.fetchAdd(1, .acq_rel);
        return .deny;
    }

    fn admitPair(ctx_ptr: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id; const proto = info.alpn;
        const self: *DemoHost = @ptrCast(@alignCast(ctx_ptr.?));
        if (!std.mem.eql(u8, proto, pair_alpn)) {
            _ = self.pair_denied.fetchAdd(1, .acq_rel);
            return .deny;
        }
        if (self.pair_admission_hook) |hook| {
            hook(self.pair_admission_hook_ctx, peer);
        }
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        self.mu.lockUncancelable(self.io);
        const open_ok = (self.invite.state == .open) and (now_ns < self.invite.expires_at_ns);
        self.mu.unlock(self.io);
        if (open_ok) {
            _ = self.pair_admitted.fetchAdd(1, .acq_rel);
            return .admit;
        }
        _ = self.pair_denied.fetchAdd(1, .acq_rel);
        return .deny;
    }

    fn execAcceptLoop(self: *DemoHost) void {
        var workers: std.Io.Group = .init;
        defer workers.cancel(self.io);
        while (true) {
            const conn = self.endpoint.acceptConnectionWithOptions(exec_alpn, .{ .timeout_ms = 50 }) catch |err| switch (err) {
                error.DeadlineExceeded => continue,
                else => break,
            };
            workers.concurrent(self.io, handleExecConn, .{ self, conn }) catch {
                var c = conn;
                c.close();
            };
        }
    }

    fn handleExecConn(self: *DemoHost, conn_in: net.Connection) void {
        var conn = conn_in;
        defer conn.close();
        _ = self.exec_handler_entries.fetchAdd(1, .acq_rel);

        var st = acceptStreamIdleSafe(&conn) catch return;
        defer st.close();

        var line_buf: [512]u8 = undefined;
        while (true) {
            const maybe_line = readLineIdleSafe(&conn, &st, &line_buf) catch break;
            const line = maybe_line orelse break;
            if (!std.mem.startsWith(u8, line, "SEQ:")) break;
            // Side-effect-free sequenced echo: `SEQ:<n>:<payload>` -> `ACK:<n>:<payload>\n`
            var resp_buf: [528]u8 = undefined;
            const resp = std.fmt.bufPrint(&resp_buf, "ACK:{s}\n", .{line[4..]}) catch break;
            st.writeAllWithOptions(resp, io_timeout) catch break;
            _ = self.exec_echoes_served.fetchAdd(1, .acq_rel);
        }
    }

    fn acquirePairSlot(self: *DemoHost, invite_id: u64) ?usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.invite.id != invite_id or self.invite.state == .closed) return null;
        for (&self.pair_slots, 0..) |*slot, idx| {
            if (!slot.in_use) {
                slot.* = .{ .in_use = true, .invite_id = invite_id, .cancel = .{} };
                return idx;
            }
        }
        return null;
    }

    fn releasePairSlot(self: *DemoHost, idx: usize) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.pair_slots[idx].in_use = false;
    }

    fn pairAcceptLoop(self: *DemoHost, invite_id: u64) void {
        var workers: std.Io.Group = .init;
        // Wait for already-accepted `handlePairConn` workers to finish sending `PAIR_APPROVED`
        // and draining any delayed `PAIR_ACK` instead of cancelling them abruptly when the
        // accept loop exits (explicit `closeInvitation` still cancels via per-slot `CancelToken`).
        defer workers.await(self.io) catch workers.cancel(self.io);
        while (true) {
            const conn = self.endpoint.acceptConnectionWithOptions(pair_alpn, .{ .timeout_ms = 50 }) catch |err| switch (err) {
                error.DeadlineExceeded => {
                    self.mu.lockUncancelable(self.io);
                    const done = self.invite.id != invite_id or self.invite.state == .closed or self.invite.state == .approved;
                    self.mu.unlock(self.io);
                    if (done) break;
                    continue;
                },
                else => break,
            };
            const slot_idx = self.acquirePairSlot(invite_id) orelse {
                var c = conn;
                c.close();
                continue;
            };
            workers.concurrent(self.io, handlePairConn, .{ self, invite_id, slot_idx, conn }) catch {
                self.releasePairSlot(slot_idx);
                var c = conn;
                c.close();
            };
        }
    }

    fn handlePairConn(self: *DemoHost, invite_id: u64, slot_idx: usize, conn_in: net.Connection) void {
        var conn = conn_in;
        defer {
            conn.close();
            self.releasePairSlot(slot_idx);
        }
        const cancel_tok = &self.pair_slots[slot_idx].cancel;
        const pair_io = net.IoOptions{ .timeout_ms = 3000, .cancel = cancel_tok };
        const peer = conn.peerId();
        var st = conn.acceptStreamWithOptions(pair_io) catch return;
        defer st.close();

        var buf: [512]u8 = undefined;
        const req_line = (readLineCancelable(self.io, &st, &buf, std.Io.Clock.awake.now(self.io).nanoseconds + 3 * std.time.ns_per_s, cancel_tok) catch return) orelse return;
        if (!std.mem.startsWith(u8, req_line, "PAIR_REQ:")) {
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_req\n", pair_io) catch {};
            return;
        }
        const rest = req_line["PAIR_REQ:".len..];
        const sep = std.mem.indexOfScalar(u8, rest, ':') orelse {
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_req\n", pair_io) catch {};
            return;
        };
        const token_hex = rest[0..sep];
        var presented_token: [16]u8 = undefined;
        if (token_hex.len != 32) {
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_token\n", pair_io) catch {};
            return;
        }
        _ = std.fmt.hexToBytes(&presented_token, token_hex) catch {
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_token\n", pair_io) catch {};
            return;
        };

        // Atomically claim the single-use invitation for this transport-authenticated `peer`.
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        var approve_fn: ApprovalFn = undefined;
        var approve_ctx: ?*anyopaque = null;
        var expires_at_ns: i96 = 0;
        var start_revoke_gen: u64 = 0;
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.invite.id != invite_id or self.invite.state != .open) {
                _ = self.pair_rejections.fetchAdd(1, .acq_rel);
                st.writeAllWithOptions("PAIR_DENY:not_open\n", pair_io) catch {};
                return;
            }
            if (now_ns >= self.invite.expires_at_ns) {
                self.invite.state = .closed;
                _ = self.pair_rejections.fetchAdd(1, .acq_rel);
                st.writeAllWithOptions("PAIR_DENY:expired\n", pair_io) catch {};
                return;
            }
            if (!std.crypto.timing_safe.eql([16]u8, self.invite.token, presented_token)) {
                _ = self.pair_rejections.fetchAdd(1, .acq_rel);
                st.writeAllWithOptions("PAIR_DENY:bad_token\n", pair_io) catch {};
                return;
            }
            self.invite.state = .claimed;
            self.invite.claimed_peer = peer;
            approve_fn = self.invite.approve_fn;
            approve_ctx = self.invite.approve_ctx;
            expires_at_ns = self.invite.expires_at_ns;
            start_revoke_gen = self.revoke_gen.load(.acquire);
        }

        // Issue fresh per-connection challenge bound to invitation ID + Host's PeerId.
        var challenge: [16]u8 = undefined;
        self.io.random(&challenge);
        const chall_hex = std.fmt.bytesToHex(challenge, .lower);
        const host_hex = self.id.peerId().toHex();
        var ch_buf: [256]u8 = undefined;
        const ch_line = std.fmt.bufPrint(&ch_buf, "CHALLENGE:{d}:{s}:{s}\n", .{ invite_id, &chall_hex, &host_hex }) catch return;
        st.writeAllWithOptions(ch_line, pair_io) catch {
            self.retireClaimed(invite_id);
            return;
        };

        // Read client proof bound to exact invitation ID, fresh challenge, and authenticated `peer`.
        const proof_dl = @min(expires_at_ns, std.Io.Clock.awake.now(self.io).nanoseconds + 3 * std.time.ns_per_s);
        const proof_line = (readLineCancelable(self.io, &st, &buf, proof_dl, cancel_tok) catch {
            self.retireClaimed(invite_id);
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            return;
        }) orelse {
            self.retireClaimed(invite_id);
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            return;
        };

        const peer_hex = peer.toHex();
        var exp_proof_buf: [256]u8 = undefined;
        const exp_proof = std.fmt.bufPrint(&exp_proof_buf, "PROOF:{d}:{s}:{s}", .{ invite_id, &chall_hex, &peer_hex }) catch return;
        if (!std.mem.eql(u8, proof_line, exp_proof)) {
            self.retireClaimed(invite_id);
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_proof\n", pair_io) catch {};
            return;
        }

        // Invoke simulated Host user verification & approval outside all locks.
        const decision = approve_fn(approve_ctx, peer, invite_id, challenge);
        if (decision == .approve) {
            if (self.pre_commit_hook) |hook| {
                hook(self.pre_commit_hook_ctx, peer);
            }
        }

        var approved_ok = false;
        var deny_reason: []const u8 = "rejected_or_closed";
        {
            // Serialize commit against concurrent `revokeDevice` via `trust_commit_mu -> self.mu`.
            self.trust_commit_mu.lockUncancelable(self.io);
            defer self.trust_commit_mu.unlock(self.io);
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            // Read monotonic time AFTER acquiring locks so lock contention cannot cross expiry!
            const commit_now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (decision == .approve and
                !cancel_tok.isCanceled() and
                self.revoke_gen.load(.acquire) == start_revoke_gen and
                self.invite.id == invite_id and
                self.invite.state == .claimed and
                self.invite.claimed_peer != null and
                self.invite.claimed_peer.?.eql(peer) and
                commit_now < self.invite.expires_at_ns)
            {
                if (self.addApprovedLocked(peer)) |_| {
                    self.invite.state = .approved;
                    approved_ok = true;
                } else |_| {
                    // Approved-peer table full: fail closed, never claim approval or send PAIR_APPROVED!
                    self.invite.state = .closed;
                    deny_reason = "capacity_full";
                }
            } else if (self.invite.id == invite_id and self.invite.state == .claimed) {
                self.invite.state = .closed;
                if (self.revoke_gen.load(.acquire) != start_revoke_gen) {
                    deny_reason = "revoked";
                } else if (commit_now >= self.invite.expires_at_ns) {
                    deny_reason = "expired";
                }
            }
        }

        if (approved_ok) {
            st.writeAllWithOptions("PAIR_APPROVED\n", pair_io) catch {};
            st.finishWrite() catch {};
            _ = self.pair_approvals.fetchAdd(1, .acq_rel);
            var ack_buf: [32]u8 = undefined;
            _ = readLineCancelable(self.io, &st, &ack_buf, std.Io.Clock.awake.now(self.io).nanoseconds + 500 * std.time.ns_per_ms, cancel_tok) catch {};
            // Retire `pair_alpn` ONLY if this invitation generation is still active (never clobber
            // a newly reopened invitation generation and never block `closeInvitation`!).
            if (self.pair_mgmt_mu.tryLock()) {
                defer self.pair_mgmt_mu.unlock(self.io);
                if (self.active_invite_gen.load(.acquire) == invite_id) {
                    self.active_invite_gen.store(0, .release);
                    self.endpoint.unregisterProtocol(pair_alpn);
                }
            }
        } else {
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            var dbuf: [96]u8 = undefined;
            const dline = std.fmt.bufPrint(&dbuf, "PAIR_DENY:{s}\n", .{deny_reason}) catch "PAIR_DENY:rejected\n";
            st.writeAllWithOptions(dline, pair_io) catch {};
            st.finishWrite() catch {};
            // Give peer a brief window to read PAIR_DENY before rapid CONNECTION_CLOSE.
            var drain_buf: [16]u8 = undefined;
            _ = readLineCancelable(self.io, &st, &drain_buf, std.Io.Clock.awake.now(self.io).nanoseconds + 150 * std.time.ns_per_ms, cancel_tok) catch {};
        }
    }

    fn retireClaimed(self: *DemoHost, invite_id: u64) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.invite.id == invite_id and self.invite.state == .claimed) {
            self.invite.state = .closed;
        }
    }
};

/// Short-lived separate pairing `Endpoint` reusing Host's `Identity` on a distinct ephemeral
/// loopback port for re-pairing ONE explicitly bound, previously revoked `target_peer` (pinned to
/// its exact `issued_revoke_gen`) WITHOUT lifting `revokePeer` on the primary Service `Endpoint`
/// prematurely and WITHOUT stealing any Relay listener!
/// Registers ONLY `ark-pair/v1` (NEVER `ark/v1`). Non-target peers are denied at TLS admission
/// using transport-authenticated `PeerId` (never self-reported payload) without consuming the
/// invitation, writing approval, or triggering rollback.
const ShortLivedRepairEndpoint = struct {
    io: std.Io,
    target_host: *DemoHost,
    target_peer: net.PeerId,
    issued_revoke_gen: u64,
    endpoint: net.Endpoint,

    mu: std.Io.Mutex = .init,
    invite: PairingInvitation = .{},
    cancel_tok: net.CancelToken = .{},
    group: std.Io.Group = .init,
    approvals: std.atomic.Value(u32) = .init(0),
    rejections: std.atomic.Value(u32) = .init(0),
    non_target_denied: std.atomic.Value(u32) = .init(0),

    fn start(
        alloc: std.mem.Allocator,
        io: std.Io,
        target_host: *DemoHost,
        target_peer: net.PeerId,
        ttl_ms: u32,
        approve_fn: ApprovalFn,
        approve_ctx: ?*anyopaque,
    ) !struct { handle: *ShortLivedRepairEndpoint, issued: IssuedInvitation } {
        // Bind strictly to an actually revoked, currently unapproved peer at its current revoke gen!
        const issued_revoke_gen = try target_host.verifyRepairTargetForIssue(target_peer);

        const self = try alloc.create(ShortLivedRepairEndpoint);
        errdefer alloc.destroy(self);

        const ep = try net.Endpoint.initWithRuntime(
            .{ .allocator = alloc, .io = io },
            .{
                .identity = target_host.id, // Reuses exact Host Identity!
                .listen_address = .{ .ip4 = .loopback(0) }, // Fresh direct loopback port; never touches Relay!
                .limits = .{
                    .max_workers = 8,
                    .max_connections = 4,
                    .max_connections_per_peer = 2,
                    .max_handshakes = 4,
                    .dial_timeout_ms = 3000,
                },
            },
        );

        var token: [16]u8 = undefined;
        io.random(&token);
        const exp_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, ttl_ms) * std.time.ns_per_ms;
        const inv_id: u64 = 1000 + target_host.invite_seq + 1;

        self.* = .{
            .io = io,
            .target_host = target_host,
            .target_peer = target_peer,
            .issued_revoke_gen = issued_revoke_gen,
            .endpoint = ep,
            .invite = .{
                .id = inv_id,
                .token = token,
                .expires_at_ns = exp_ns,
                .state = .open,
                .approve_fn = approve_fn,
                .approve_ctx = approve_ctx,
            },
        };
        errdefer self.endpoint.deinit();

        // Register ONLY `ark-pair/v1` — `ark/v1` is NEVER registered on this short-lived Endpoint!
        try self.endpoint.registerProtocol(pair_alpn, .{
            .admission_fn = admitRepair,
            .admission_ctx = self,
        });
        try self.group.concurrent(io, acceptLoop, .{self});

        var issued = IssuedInvitation{
            .id = inv_id,
            .token = token,
            .ticket_buf = undefined,
            .ticket_len = 0,
        };
        const addr = try self.endpoint.address();
        const t = try addr.encode(&issued.ticket_buf);
        issued.ticket_len = t.len;
        return .{ .handle = self, .issued = issued };
    }

    fn stopAndDeinit(self: *ShortLivedRepairEndpoint, alloc: std.mem.Allocator) !void {
        return self.stopAndDeinitWithNotify(alloc, null);
    }

    fn stopAndDeinitWithNotify(self: *ShortLivedRepairEndpoint, alloc: std.mem.Allocator, on_canceled: ?*std.Io.Event) !void {
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            self.cancel_tok.cancel();
            self.invite.state = .closed;
        }
        // Signal caller-owned stack event BEFORE teardown/destroy so callers never dereference `self`
        // concurrently with `alloc.destroy(self)`.
        if (on_canceled) |ev| ev.set(self.io);
        self.endpoint.shutdown();
        self.group.cancel(self.io);
        const snap = self.endpoint.budgetSnapshot();
        self.endpoint.deinit();
        alloc.destroy(self);
        if (snap.active_connections != 0 or snap.active_streams != 0 or snap.active_handshakes != 0 or snap.queued_bytes != 0 or snap.active_timers != 0) {
            return error.RepairEndpointBudgetLeak;
        }
    }

    fn admitRepair(ctx_ptr: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id; const proto = info.alpn;
        const self: *ShortLivedRepairEndpoint = @ptrCast(@alignCast(ctx_ptr.?));
        if (!std.mem.eql(u8, proto, pair_alpn)) return .deny;
        // Enforce target-PeerId binding via transport-authenticated `peer` (never self-reported payload).
        if (!peer.eql(self.target_peer)) {
            _ = self.non_target_denied.fetchAdd(1, .acq_rel);
            return .deny;
        }
        // Reject stale ticket immediately if a newer revocation invalidated `issued_revoke_gen` (no lock nesting!).
        if (!self.target_host.isRevokedAtGen(self.target_peer, self.issued_revoke_gen)) {
            _ = self.rejections.fetchAdd(1, .acq_rel);
            return .deny;
        }
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        self.mu.lockUncancelable(self.io);
        const ok = self.invite.state == .open and now_ns < self.invite.expires_at_ns;
        self.mu.unlock(self.io);
        return if (ok) .admit else .deny;
    }

    fn acceptLoop(self: *ShortLivedRepairEndpoint) void {
        while (true) {
            const conn_in = self.endpoint.acceptConnectionWithOptions(pair_alpn, .{ .timeout_ms = 50, .cancel = &self.cancel_tok }) catch |err| switch (err) {
                error.DeadlineExceeded => {
                    self.mu.lockUncancelable(self.io);
                    const done = self.invite.state != .open;
                    self.mu.unlock(self.io);
                    if (done) break;
                    continue;
                },
                else => break,
            };
            if (self.handleRepairConn(conn_in)) {
                break; // Single-use short-lived pairing Endpoint consumed by target peer!
            }
        }
    }

    fn closeClaimed(self: *ShortLivedRepairEndpoint, inv_id: u64) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.invite.id == inv_id and self.invite.state == .claimed) {
            self.invite.state = .closed;
        }
    }

    /// Returns `true` if the invitation was consumed by the bound target peer; `false` if a
    /// non-target peer was rejected without consuming the invitation.
    fn handleRepairConn(self: *ShortLivedRepairEndpoint, conn_in: net.Connection) bool {
        var conn = conn_in;
        defer conn.close();
        const pair_io = net.IoOptions{ .timeout_ms = 3000, .cancel = &self.cancel_tok };
        const peer = conn.peerId();
        // Defense-in-depth: check transport-authenticated `peer` BEFORE reading payload or claiming!
        if (!peer.eql(self.target_peer)) {
            _ = self.non_target_denied.fetchAdd(1, .acq_rel);
            return false;
        }
        var st = conn.acceptStreamWithOptions(pair_io) catch return true;
        defer st.close();

        var buf: [512]u8 = undefined;
        const req_line = (readLineCancelable(self.io, &st, &buf, std.Io.Clock.awake.now(self.io).nanoseconds + 3 * std.time.ns_per_s, &self.cancel_tok) catch return true) orelse return true;
        if (!std.mem.startsWith(u8, req_line, "PAIR_REQ:")) return true;
        const rest = req_line["PAIR_REQ:".len..];
        const sep = std.mem.indexOfScalar(u8, rest, ':') orelse return true;
        if (sep != 32) return true;
        var presented: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&presented, rest[0..sep]) catch return true;

        var approve_fn: ApprovalFn = undefined;
        var approve_ctx: ?*anyopaque = null;
        var inv_id: u64 = 0;
        var exp_ns: i96 = 0;
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.invite.state != .open or std.Io.Clock.awake.now(self.io).nanoseconds >= self.invite.expires_at_ns) {
                _ = self.rejections.fetchAdd(1, .acq_rel);
                st.writeAllWithOptions("PAIR_DENY:closed\n", pair_io) catch {};
                return true;
            }
            if (!std.crypto.timing_safe.eql([16]u8, self.invite.token, presented)) {
                _ = self.rejections.fetchAdd(1, .acq_rel);
                st.writeAllWithOptions("PAIR_DENY:bad_token\n", pair_io) catch {};
                return true;
            }
            self.invite.state = .claimed;
            self.invite.claimed_peer = peer;
            approve_fn = self.invite.approve_fn;
            approve_ctx = self.invite.approve_ctx;
            inv_id = self.invite.id;
            exp_ns = self.invite.expires_at_ns;
        }

        var challenge: [16]u8 = undefined;
        self.io.random(&challenge);
        const chall_hex = std.fmt.bytesToHex(challenge, .lower);
        const host_hex = self.target_host.id.peerId().toHex();
        var ch_buf: [256]u8 = undefined;
        const ch_line = std.fmt.bufPrint(&ch_buf, "CHALLENGE:{d}:{s}:{s}\n", .{ inv_id, &chall_hex, &host_hex }) catch return true;
        st.writeAllWithOptions(ch_line, pair_io) catch return true;

        const proof_dl = @min(exp_ns, std.Io.Clock.awake.now(self.io).nanoseconds + 3 * std.time.ns_per_s);
        const proof_line = (readLineCancelable(self.io, &st, &buf, proof_dl, &self.cancel_tok) catch return true) orelse return true;
        const peer_hex = peer.toHex();
        var exp_buf: [256]u8 = undefined;
        const exp_proof = std.fmt.bufPrint(&exp_buf, "PROOF:{d}:{s}:{s}", .{ inv_id, &chall_hex, &peer_hex }) catch return true;
        if (!std.mem.eql(u8, proof_line, exp_proof)) {
            self.closeClaimed(inv_id);
            _ = self.rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_proof\n", pair_io) catch {};
            return true;
        }

        // Simulated Host user verification & approval — target_host STILL holds `revokePeer(peer)`!
        const decision = approve_fn(approve_ctx, peer, inv_id, challenge);
        var approved_ok = false;
        var deny_reason: []const u8 = "rejected";
        if (decision == .approve) {
            // Single serialized commit point on `target_host` (`trust_commit_mu -> self.mu -> repair_ep.mu`):
            // verifies bound `target_peer`, `issued_revoke_gen`, cancel, TTL, and approved capacity,
            // runs `enrollPeer` outside state locks, and rolls back explicitly if stale!
            if (self.target_host.commitRepairApproval(self, peer, inv_id, exp_ns, self.issued_revoke_gen)) |_| {
                approved_ok = true;
            } else |err| {
                deny_reason = switch (err) {
                    error.TooManyApprovedPeers => "capacity_full",
                    error.PeerAlreadyApproved => "already_approved",
                    error.TargetPeerNotRevoked => "not_revoked",
                    error.WrongRepairPeer => "wrong_peer",
                    error.RevokedDuringRepair => "revoked",
                    error.Expired => "expired",
                    error.CanceledOrClosed => "canceled",
                    error.RollbackFailed => "rollback_failed",
                    error.OutOfMemory, error.EndpointClosed => "enroll_failed",
                    else => "rejected",
                };
            }
        } else {
            self.closeClaimed(inv_id);
        }

        if (approved_ok) {
            _ = self.approvals.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_APPROVED\n", pair_io) catch {};
            st.finishWrite() catch {};
            var ack_buf: [32]u8 = undefined;
            _ = readLineCancelable(self.io, &st, &ack_buf, std.Io.Clock.awake.now(self.io).nanoseconds + 500 * std.time.ns_per_ms, &self.cancel_tok) catch {};
        } else {
            _ = self.rejections.fetchAdd(1, .acq_rel);
            var dbuf: [96]u8 = undefined;
            const dline = std.fmt.bufPrint(&dbuf, "PAIR_DENY:{s}\n", .{deny_reason}) catch "PAIR_DENY:rejected\n";
            st.writeAllWithOptions(dline, pair_io) catch {};
            st.finishWrite() catch {};
            var drain_buf: [16]u8 = undefined;
            _ = readLineCancelable(self.io, &st, &drain_buf, std.Io.Clock.awake.now(self.io).nanoseconds + 150 * std.time.ns_per_ms, &self.cancel_tok) catch {};
        }
        return true;
    }
};

// ============================================================================
// Stream & Client Helpers (Public SDK Only)
// ============================================================================

fn waitEventBounded(ev: *std.Io.Event, io: std.Io, timeout_ms: u32) !void {
    const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    ev.waitTimeout(io, .{ .deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = dl } } }) catch |err| switch (err) {
        error.Timeout => return error.TestGateTimeout,
        else => return err,
    };
}

fn acceptStreamIdleSafe(conn: *net.Connection) !net.Stream {
    while (true) {
        return conn.acceptStreamWithOptions(.{ .timeout_ms = 100 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (conn.isClosed()) return error.ConnectionLost;
                continue;
            },
            else => return err,
        };
    }
}

fn readLineIdleSafe(conn: *const net.Connection, stream: *net.Stream, buf: []u8) !?[]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        var one: [1]u8 = undefined;
        const n = stream.readWithOptions(&one, .{ .timeout_ms = 100 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (conn.isClosed()) return error.ConnectionLost;
                continue;
            },
            else => return err,
        };
        if (n == 0) return if (len == 0) null else buf[0..len];
        if (one[0] == '\n') return buf[0..len];
        buf[len] = one[0];
        len += 1;
    }
    return error.LineTooLong;
}

fn readLineDeadline(io: std.Io, stream: *net.Stream, buf: []u8, deadline_ns: i96) !?[]const u8 {
    return readLineCancelable(io, stream, buf, deadline_ns, null);
}

fn readLineCancelable(io: std.Io, stream: *net.Stream, buf: []u8, deadline_ns: i96, cancel: ?*net.CancelToken) !?[]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (now >= deadline_ns) return error.DeadlineExceeded;
        const rem_ms: u32 = @intCast(@max(@as(i96, 1), @divTrunc(deadline_ns - now + std.time.ns_per_ms - 1, std.time.ns_per_ms)));
        var one: [1]u8 = undefined;
        const n = try stream.readWithOptions(&one, .{ .timeout_ms = rem_ms, .cancel = cancel });
        if (n == 0) return if (len == 0) null else buf[0..len];
        if (one[0] == '\n') return buf[0..len];
        buf[len] = one[0];
        len += 1;
    }
    return error.LineTooLong;
}

fn execEchoOnce(io: std.Io, stream: *net.Stream, seq: u64, payload: []const u8) !void {
    var req_buf: [256]u8 = undefined;
    const req = try std.fmt.bufPrint(&req_buf, "SEQ:{d}:{s}\n", .{ seq, payload });
    try stream.writeAllWithOptions(req, io_timeout);
    var rep_buf: [256]u8 = undefined;
    const rep = (try readLineDeadline(io, stream, &rep_buf, std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s)) orelse return error.UnexpectedEof;
    var exp_buf: [256]u8 = undefined;
    const exp = try std.fmt.bufPrint(&exp_buf, "ACK:{d}:{s}", .{ seq, payload });
    if (!std.mem.eql(u8, rep, exp)) return error.BadEchoReply;
}

/// Verify an unauthorized client CANNOT execute on `exec_alpn` — never relies solely on
/// `connectAddress` returning an error, because a local QUIC handshake
/// completion can race with server-side `AdmissionDenied` `CONNECTION_CLOSE`!
fn assertExecBlocked(io: std.Io, client: *net.Endpoint, peer_addr: net.PeerAddress, host: *const DemoHost) !void {
    const entries_before = host.exec_handler_entries.load(.acquire);
    const echoes_before = host.exec_echoes_served.load(.acquire);

    if (client.connectAddressWithOptions(peer_addr, exec_alpn, .{ .timeout_ms = 1200 })) |c_in| {
        var conn = c_in;
        defer conn.close();
        if (conn.openStream()) |s_in| {
            var st = s_in;
            defer st.close();
            if (execEchoOnce(io, &st, 999, "unauthorized")) |_| {
                return error.UnauthorizedExecutionSucceeded;
            } else |_| {}
        } else |_| {}
    } else |_| {}

    try io.sleep(.fromMilliseconds(25), .awake);
    if (host.exec_handler_entries.load(.acquire) != entries_before) return error.UnauthorizedHandlerEntered;
    if (host.exec_echoes_served.load(.acquire) != echoes_before) return error.UnauthorizedEchoServed;
}

/// Client-side pairing over `ark-pair/v1` using decoded `PeerAddress` + separate invitation token.
fn runClientPairingWithAckDelay(
    io: std.Io,
    client: *net.Endpoint,
    ticket: []const u8,
    token: [16]u8,
    spoof_peer_in_proof: ?net.PeerId,
    corrupt_challenge: bool,
    ack_delay_ms: u32,
) !net.PeerAddress {
    const peer = try net.PeerAddress.decode(ticket);
    var conn = try client.connectAddressWithOptions(peer, pair_alpn, .{ .timeout_ms = 3000 });
    defer conn.close();
    if (!conn.peerId().eql(peer.peer_id)) return error.HostIdentityMismatch;

    var st = try conn.openStream();
    defer st.close();

    const tok_hex = std.fmt.bytesToHex(token, .lower);
    var req_buf: [128]u8 = undefined;
    const req = try std.fmt.bufPrint(&req_buf, "PAIR_REQ:{s}:demo-client\n", .{&tok_hex});
    try st.writeAllWithOptions(req, io_timeout);

    var line_buf: [256]u8 = undefined;
    const dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    const ch_line = (try readLineDeadline(io, &st, &line_buf, dl)) orelse return error.PairingRejected;
    if (std.mem.startsWith(u8, ch_line, "PAIR_DENY:")) return error.PairingDenied;
    if (!std.mem.startsWith(u8, ch_line, "CHALLENGE:")) return error.BadChallenge;

    var it = std.mem.splitScalar(u8, ch_line["CHALLENGE:".len..], ':');
    const inv_id_s = it.next() orelse return error.BadChallenge;
    const chall_hex_in = it.next() orelse return error.BadChallenge;
    const host_hex_in = it.next() orelse return error.BadChallenge;
    const expected_host_hex = conn.peerId().toHex();
    if (!std.mem.eql(u8, host_hex_in, &expected_host_hex)) return error.HostIdentityMismatch;

    var chall_mut: [32]u8 = undefined;
    if (chall_hex_in.len != 32) return error.BadChallenge;
    @memcpy(&chall_mut, chall_hex_in);
    if (corrupt_challenge) chall_mut[0] = if (chall_mut[0] == 'a') 'b' else 'a';

    const claimed_peer = spoof_peer_in_proof orelse client.peerId();
    const claimed_hex = claimed_peer.toHex();
    var proof_buf: [256]u8 = undefined;
    const proof = try std.fmt.bufPrint(&proof_buf, "PROOF:{s}:{s}:{s}\n", .{ inv_id_s, &chall_mut, &claimed_hex });
    try st.writeAllWithOptions(proof, io_timeout);

    const res_line = (try readLineDeadline(io, &st, &line_buf, dl)) orelse return error.PairingRejected;
    if (!std.mem.eql(u8, res_line, "PAIR_APPROVED")) return error.PairingDenied;
    if (ack_delay_ms > 0) {
        try io.sleep(.fromMilliseconds(ack_delay_ms), .awake);
    }
    st.writeAllWithOptions("PAIR_ACK\n", io_timeout) catch {};
    st.finishWrite() catch {};
    return peer;
}

fn runClientPairing(
    io: std.Io,
    client: *net.Endpoint,
    ticket: []const u8,
    token: [16]u8,
    spoof_peer_in_proof: ?net.PeerId,
    corrupt_challenge: bool,
) !net.PeerAddress {
    return runClientPairingWithAckDelay(io, client, ticket, token, spoof_peer_in_proof, corrupt_challenge, 0);
}

fn assertZeroBudget(ep: *const net.Endpoint) !void {
    const s = ep.budgetSnapshot();
    if (s.active_connections != 0 or s.active_streams != 0 or s.active_handshakes != 0 or s.queued_bytes != 0 or s.active_timers != 0) {
        return error.SdkBudgetLeak;
    }
}

// ============================================================================
// S1: Minimal Dual-ALPN First-Pairing Closed Loop
// ============================================================================

fn runScenario1MinimalClosedLoop(alloc: std.mem.Allocator, io: std.Io) !void {
    const host_id = try net.Identity.fromSeed(@splat(0x6B));
    const client_seed: [32]u8 = @splat(0x6C);
    const client_id = try net.Identity.fromSeed(client_seed);

    var host = try DemoHost.init(alloc, io, host_id);
    defer host.deinit(alloc);

    var client = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = client_id });
    defer client.deinit();

    var srv_tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const srv_ticket = try host.exportServiceTicket(&srv_tbuf);
    const srv_peer_addr = try net.PeerAddress.decode(srv_ticket);

    // Default state: pairing ALPN is CLOSED and unknown client is denied on BOTH ALPNs.
    try assertExecBlocked(io, &client, srv_peer_addr, host);
    if (client.connectAddressWithOptions(srv_peer_addr, pair_alpn, .{ .timeout_ms = 1000 })) |c| {
        var uc = c;
        uc.close();
        return error.PairingShouldBeClosedByDefault;
    } else |err| {
        if (err != error.ProtocolMismatch) return err;
    }

    // Open bounded single-use invitation (separate from PeerAddress ticket); scan alone grants NO execution!
    const inv = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
    try assertExecBlocked(io, &client, try net.PeerAddress.decode(inv.ticket()), host);

    // Pair on `ark-pair/v1` with fresh challenge + simulated user approval.
    const approved_host = try runClientPairing(io, &client, inv.ticket(), inv.token, null, false);
    if (!approved_host.peer_id.eql(host_id.peerId())) return error.HostIdentityMismatch;
    if (host.pair_approvals.load(.acquire) != 1) return error.ExpectedOneApproval;
    host.closeInvitation();

    // Fresh `ark/v1` connection succeeds after approval.
    {
        var conn = try client.connectAddressWithOptions(approved_host, exec_alpn, .{ .timeout_ms = 3000 });
        defer conn.close();
        var st = try conn.openStream();
        defer st.close();
        try execEchoOnce(io, &st, 1, "first-exec-after-pair");
        try execEchoOnce(io, &st, 2, "second-exec-after-pair");
    }

    // Rebuild client Endpoint with same long-term Identity: reconnects to `ark/v1` WITHOUT old invitation!
    {
        var rebuilt = try net.Endpoint.initWithRuntime(
            .{ .allocator = alloc, .io = io },
            .{ .identity = try net.Identity.fromSeed(client_seed) },
        );
        defer rebuilt.deinit();
        var conn = try rebuilt.connectAddressWithOptions(srv_peer_addr, exec_alpn, .{ .timeout_ms = 3000 });
        defer conn.close();
        var st = try conn.openStream();
        defer st.close();
        try execEchoOnce(io, &st, 3, "rebuilt-client-no-invite");
        st.close();
        conn.close();
        try assertZeroBudget(&rebuilt);
    }

    try assertZeroBudget(&client);
    std.debug.print("[PASS] S1 minimal dual-ALPN first-pairing closed loop (default-closed, ticket+separate-invite, fresh exec, rebuilt client no-invite)\n", .{});
}

// ============================================================================
// S2: Negative Cases + Single-Use Replay + Sibling Continuous Stream Across Open/Close/Reopen
// ============================================================================

fn runScenario2NegativesAndSiblingContinuity(alloc: std.mem.Allocator, io: std.Io) !void {
    const host_id = try net.Identity.fromSeed(@splat(0x70));
    const sibling_id = try net.Identity.fromSeed(@splat(0x71));
    const rogue_id = try net.Identity.fromSeed(@splat(0x72));
    const leg_id = try net.Identity.fromSeed(@splat(0x73));

    var host = try DemoHost.init(alloc, io, host_id);
    defer host.deinit(alloc);
    try host.approveDirectForFixture(sibling_id.peerId());

    var sibling = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = sibling_id });
    defer sibling.deinit();
    var rogue = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = rogue_id });
    defer rogue.deinit();
    var legit = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = leg_id });
    defer legit.deinit();

    var srv_tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const srv_addr = try net.PeerAddress.decode(try host.exportServiceTicket(&srv_tbuf));

    // Keep sibling `ark/v1` connection + stream open continuously across EVERY open/close/reopen!
    var sib_conn = try sibling.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
    defer sib_conn.close();
    var sib_st = try sib_conn.openStream();
    defer sib_st.close();
    var sib_seq: u64 = 1;
    try execEchoOnce(io, &sib_st, sib_seq, "sib-baseline");
    sib_seq += 1;

    // 1. Wrong token rejected; sibling uninterrupted.
    const inv1 = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
    try execEchoOnce(io, &sib_st, sib_seq, "sib-after-open1");
    sib_seq += 1;
    var bad_tok = inv1.token;
    bad_tok[0] ^= 0xff;
    if (runClientPairing(io, &rogue, inv1.ticket(), bad_tok, null, false)) |_| {
        return error.WrongTokenAccepted;
    } else |_| {}
    try assertExecBlocked(io, &rogue, srv_addr, host);

    // 2. Corrupted fresh challenge in PROOF rejected; invitation retired!
    const inv2 = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
    if (runClientPairing(io, &rogue, inv2.ticket(), inv2.token, null, true)) |_| {
        return error.CorruptChallengeAccepted;
    } else |_| {}
    try assertExecBlocked(io, &rogue, srv_addr, host);

    // 3. Spoofed self-reported PeerId (claiming sibling's PeerId inside PROOF!) rejected!
    const inv3 = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
    if (runClientPairing(io, &rogue, inv3.ticket(), inv3.token, sibling_id.peerId(), false)) |_| {
        return error.SpoofedIdentityAccepted;
    } else |_| {}
    try assertExecBlocked(io, &rogue, srv_addr, host);

    // 4. Expired invitation rejected!
    const inv4 = try host.openInvitation(40, PairingInvitation.testOnlyAutoApprove, null);
    try io.sleep(.fromMilliseconds(80), .awake);
    if (runClientPairing(io, &rogue, inv4.ticket(), inv4.token, null, false)) |_| {
        return error.ExpiredInviteAccepted;
    } else |_| {}
    try assertExecBlocked(io, &rogue, srv_addr, host);

    // 5. Host user denies approval -> no execution right granted!
    const inv5 = try host.openInvitation(5000, PairingInvitation.alwaysDeny, null);
    if (runClientPairing(io, &rogue, inv5.ticket(), inv5.token, null, false)) |_| {
        return error.DeniedUserAccepted;
    } else |_| {}
    try assertExecBlocked(io, &rogue, srv_addr, host);

    // Verify sibling continuous across close -> reopen -> close!
    host.closeInvitation();
    try execEchoOnce(io, &sib_st, sib_seq, "sib-after-close");
    sib_seq += 1;

    // 6. Single-use approval for `legit`, then replay of old `inv6` token MUST fail even after reopening `inv7`!
    const inv6 = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
    try execEchoOnce(io, &sib_st, sib_seq, "sib-after-reopen");
    sib_seq += 1;
    _ = try runClientPairing(io, &legit, inv6.ticket(), inv6.token, null, false);
    host.closeInvitation();

    // Replay spent token while closed -> ProtocolMismatch.
    if (runClientPairing(io, &rogue, inv6.ticket(), inv6.token, null, false)) |_| {
        return error.SpentTokenAcceptedClosed;
    } else |_| {}

    // Reopen fresh invitation `inv7`, try replaying OLD `inv6.token` -> MUST fail!
    const inv7 = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
    _ = inv7;
    if (runClientPairing(io, &rogue, inv6.ticket(), inv6.token, null, false)) |_| {
        return error.OldTokenRevivedOnNewInvite;
    } else |_| {}
    try assertExecBlocked(io, &rogue, srv_addr, host);
    host.closeInvitation();

    // Sibling original stream STILL alive and byte-continuous after all open/close/reopen cycles!
    try execEchoOnce(io, &sib_st, sib_seq, "sib-final-continuous");
    if (sib_conn.isClosed()) return error.SiblingConnDisrupted;
    if (host.pair_approvals.load(.acquire) != 1) return error.UnexpectedApprovalCount;

    sib_st.close();
    sib_conn.close();
    try assertZeroBudget(&sibling);
    try assertZeroBudget(&rogue);
    try assertZeroBudget(&legit);
    std.debug.print("[PASS] S2 negative cases (bad token/challenge/spoof/expired/deny/replay) + sibling continuous across open/close/reopen (seq=1..{d})\n", .{sib_seq});
}

// ============================================================================
// S3: Two Distinct Devices Racing One Single-Use Invitation (At Most One Approval)
// ============================================================================

fn runScenario3ConcurrentInvitationContention(alloc: std.mem.Allocator, io: std.Io) !void {
    const host_id = try net.Identity.fromSeed(@splat(0x74));
    var host = try DemoHost.init(alloc, io, host_id);
    defer host.deinit(alloc);

    var srv_tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const srv_addr = try net.PeerAddress.decode(try host.exportServiceTicket(&srv_tbuf));

    const RaceWorker = struct {
        io: std.Io,
        ep: *net.Endpoint,
        ticket: []const u8,
        token: [16]u8,
        ready: *std.atomic.Value(u32),
        go: *std.Io.Event,
        won: bool = false,

        fn run(self: *@This()) void {
            _ = self.ready.fetchAdd(1, .acq_rel);
            waitEventBounded(self.go, self.io, 10_000) catch return;
            if (runClientPairing(self.io, self.ep, self.ticket, self.token, null, false)) |_| {
                self.won = true;
            } else |_| {
                self.won = false;
            }
        }
    };

    for (0..3) |round| {
        const s1: u8 = @intCast(0x80 + round * 2);
        const s2: u8 = @intCast(0x81 + round * 2);
        var c1 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = try net.Identity.fromSeed(@splat(s1)) });
        defer c1.deinit();
        var c2 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = try net.Identity.fromSeed(@splat(s2)) });
        defer c2.deinit();

        const approvals_before = host.pair_approvals.load(.acquire);
        const inv = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);

        var ready = std.atomic.Value(u32).init(0);
        var go = std.Io.Event.unset;
        var w1 = RaceWorker{ .io = io, .ep = &c1, .ticket = inv.ticket(), .token = inv.token, .ready = &ready, .go = &go };
        var w2 = RaceWorker{ .io = io, .ep = &c2, .ticket = inv.ticket(), .token = inv.token, .ready = &ready, .go = &go };

        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer go.set(io);
        try g.concurrent(io, RaceWorker.run, .{&w1});
        try g.concurrent(io, RaceWorker.run, .{&w2});
        while (ready.load(.acquire) < 2) {
            try io.sleep(.fromMilliseconds(2), .awake);
        }
        go.set(io);
        try g.await(io);
        host.closeInvitation();

        const new_approvals = host.pair_approvals.load(.acquire) - approvals_before;
        if (new_approvals != 1) return error.ExpectedExactlyOneContentionApproval;
        if (w1.won == w2.won) return error.ExpectedExactlyOneWinner;

        const winner_ep: *net.Endpoint = if (w1.won) &c1 else &c2;
        const loser_ep: *net.Endpoint = if (w1.won) &c2 else &c1;

        // Winner executes on `ark/v1`; loser is strictly blocked on `ark/v1`!
        {
            var wc = try winner_ep.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
            defer wc.close();
            var ws = try wc.openStream();
            defer ws.close();
            try execEchoOnce(io, &ws, round + 1, "contention-winner");
        }
        try assertExecBlocked(io, loser_ep, srv_addr, host);
        try assertZeroBudget(&c1);
        try assertZeroBudget(&c2);
    }

    std.debug.print("[PASS] S3 concurrent invitation contention (3 rounds x 2 devices -> exactly 1 approval, loser exec blocked)\n", .{});
}

// ============================================================================
// S4: Active Delivered Pairing Teardown on Close + Late Blocked Admission Fencing
// ============================================================================

fn runScenario4ActiveCloseAndLateAdmission(alloc: std.mem.Allocator, io: std.Io) !void {
    const host_id = try net.Identity.fromSeed(@splat(0x75));
    const sib_id = try net.Identity.fromSeed(@splat(0x76));
    const active_id = try net.Identity.fromSeed(@splat(0x77));
    const late_id = try net.Identity.fromSeed(@splat(0x78));
    const fresh_id = try net.Identity.fromSeed(@splat(0x79));

    var host = try DemoHost.init(alloc, io, host_id);
    defer host.deinit(alloc);
    try host.approveDirectForFixture(sib_id.peerId());

    var sibling = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = sib_id });
    defer sibling.deinit();
    var c_active = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = active_id });
    defer c_active.deinit();
    var c_late = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = late_id });
    defer c_late.deinit();
    var c_fresh = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = fresh_id });
    defer c_fresh.deinit();

    var srv_tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const srv_addr = try net.PeerAddress.decode(try host.exportServiceTicket(&srv_tbuf));

    var sib_conn = try sibling.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
    defer sib_conn.close();
    var sib_st = try sib_conn.openStream();
    defer sib_st.close();
    try execEchoOnce(io, &sib_st, 1, "s4-sib-init");

    // 4A. Closing invitation actively terminates an ALREADY-DELIVERED pairing connection blocked in approval!
    {
        const Gate = struct {
            io: std.Io,
            entered: std.Io.Event = .unset,
            release: std.Io.Event = .unset,

            fn approve(ctx_ptr: ?*anyopaque, _: net.PeerId, _: u64, _: [16]u8) ApprovalOutcome {
                const g: *@This() = @ptrCast(@alignCast(ctx_ptr.?));
                g.entered.set(g.io);
                waitEventBounded(&g.release, g.io, 10_000) catch {};
                return .approve; // Even if callback returns .approve AFTER closeInvitation, must NOT approve!
            }
        };
        var gate = Gate{ .io = io };
        const inv = try host.openInvitation(5000, Gate.approve, &gate);
        defer host.closeInvitation();

        var cli_done = std.atomic.Value(bool).init(false);
        var cli_approved = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer gate.release.set(io);
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, done: *std.atomic.Value(bool), ok: *std.atomic.Value(bool)) void {
                defer done.store(true, .release);
                if (runClientPairing(cio, ep, ticket, tok, null, false)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &c_active, inv.ticket(), inv.token, &cli_done, &cli_approved });

        // Wait until the delivered pairing connection is inside Host's approval gate!
        try waitEventBounded(&gate.entered, io, 3000);
        // Close invitation -> cancels slot + unregisters `ark-pair/v1`; release gate so handler exits and closes conn!
        var close_g: std.Io.Group = .init;
        defer close_g.cancel(io);
        defer gate.release.set(io);
        try close_g.concurrent(io, DemoHost.closeInvitation, .{host});
        try io.sleep(.fromMilliseconds(20), .awake);
        gate.release.set(io);
        try close_g.await(io);
        try g.await(io);

        if (cli_approved.load(.acquire)) return error.ClosedInviteApprovedClient;
        if (host.isApproved(active_id.peerId())) return error.ClosedInvitePersistedApproval;
        try assertExecBlocked(io, &c_active, srv_addr, host);
        try execEchoOnce(io, &sib_st, 2, "s4a-sib-unaffected");
    }

    // 4B. Late blocked `admission_fn` fenced across closeInvitation() + reopen openInvitation()!
    {
        const AdmGate = struct {
            io: std.Io,
            target: net.PeerId,
            entered: std.Io.Event = .unset,
            release: std.Io.Event = .unset,

            fn hook(ctx_ptr: ?*anyopaque, peer: net.PeerId) void {
                const g: *@This() = @ptrCast(@alignCast(ctx_ptr.?));
                if (peer.eql(g.target)) {
                    g.entered.set(g.io);
                    waitEventBounded(&g.release, g.io, 10_000) catch {};
                }
            }
        };
        var ag = AdmGate{ .io = io, .target = late_id.peerId() };
        host.pair_admission_hook = AdmGate.hook;
        host.pair_admission_hook_ctx = &ag;
        defer {
            host.pair_admission_hook = null;
            host.pair_admission_hook_ctx = null;
        }

        const inv_old = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
        defer host.closeInvitation();

        var late_approved = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer ag.release.set(io);
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, ok: *std.atomic.Value(bool)) void {
                if (runClientPairing(cio, ep, ticket, tok, null, false)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &c_late, inv_old.ticket(), inv_old.token, &late_approved });

        // Wait until `c_late` is deterministically blocked inside `admitPair` under `inv_old`!
        try waitEventBounded(&ag.entered, io, 3000);

        // Close `inv_old` AND reopen a fresh `inv_new` (advancing SDK ALPN generation)!
        host.closeInvitation();
        const inv_new = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);

        // Now release `c_late`'s stale `admitPair` callback (even though `inv_new` is open!).
        // SDK registration generation fencing MUST reject publication of `c_late`!
        ag.release.set(io);
        try g.await(io);

        if (late_approved.load(.acquire) or host.isApproved(late_id.peerId())) {
            return error.LateAdmissionRevivedOldInvite;
        }
        try assertExecBlocked(io, &c_late, srv_addr, host);

        // Legitimate fresh client using `inv_new` succeeds cleanly!
        _ = try runClientPairing(io, &c_fresh, inv_new.ticket(), inv_new.token, null, false);
        host.closeInvitation();
        {
            var fc = try c_fresh.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
            defer fc.close();
            var fs = try fc.openStream();
            defer fs.close();
            try execEchoOnce(io, &fs, 1, "s4b-fresh-ok");
        }
        try execEchoOnce(io, &sib_st, 3, "s4b-sib-unaffected");
    }

    sib_st.close();
    sib_conn.close();
    try assertZeroBudget(&sibling);
    try assertZeroBudget(&c_active);
    try assertZeroBudget(&c_late);
    try assertZeroBudget(&c_fresh);
    std.debug.print("[PASS] S4 active pairing teardown on close + late admission fenced across close/reopen + sibling intact\n", .{});
}

// ============================================================================
// S5: Device Revocation vs Invitation Closure + Same-Identity Re-Pairing via
//     Short-Lived Separate Pairing Endpoint Reusing Host Identity
// ============================================================================

fn runScenario5RevokeAndSameIdentityRepairing(alloc: std.mem.Allocator, io: std.Io) !void {
    const host_id = try net.Identity.fromSeed(@splat(0x7A));
    const dev_a_seed: [32]u8 = @splat(0x7B);
    const dev_a_id = try net.Identity.fromSeed(dev_a_seed);
    const dev_s_id = try net.Identity.fromSeed(@splat(0x7C));

    var host = try DemoHost.init(alloc, io, host_id);
    defer host.deinit(alloc);
    try host.approveDirectForFixture(dev_a_id.peerId());
    try host.approveDirectForFixture(dev_s_id.peerId());

    var dev_a = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = dev_a_id });
    defer dev_a.deinit();
    var dev_s = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = dev_s_id });
    defer dev_s.deinit();

    var srv_tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const srv_addr = try net.PeerAddress.decode(try host.exportServiceTicket(&srv_tbuf));

    // Both `dev_a` and sibling `dev_s` establish active `ark/v1` streams.
    var conn_a = try dev_a.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
    defer conn_a.close();
    var st_a = try conn_a.openStream();
    defer st_a.close();
    try execEchoOnce(io, &st_a, 1, "a-before-revoke");

    var conn_s = try dev_s.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
    defer conn_s.close();
    var st_s = try conn_s.openStream();
    defer st_s.close();
    var s_seq: u64 = 1;
    try execEchoOnce(io, &st_s, s_seq, "s-before-revoke");
    s_seq += 1;

    // 5A. Opening and closing an invitation MUST NOT revoke or affect `dev_a` or `dev_s`!
    _ = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
    host.closeInvitation();
    try execEchoOnce(io, &st_a, 2, "a-unaffected-by-invite-close");
    try execEchoOnce(io, &st_s, s_seq, "s-unaffected-by-invite-close");
    s_seq += 1;

    // 5B. Device-level `revokeDevice(dev_a)`:
    //     - Tears down `dev_a`'s existing `ark/v1` connection immediately.
    //     - Fresh ticket exported from `host` STILL cannot execute.
    //     - Even opening `ark-pair/v1` on `host` STILL blocks `dev_a` on BOTH ALPNs!
    //     - Sibling `dev_s` stays 100% byte-continuous.
    try host.revokeDevice(dev_a_id.peerId());
    if (execEchoOnce(io, &st_a, 3, "a-must-fail-after-revoke")) |_| {
        return error.RevokedOldStreamStillWorked;
    } else |_| {}
    st_a.close();
    conn_a.close();

    var fresh_tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const fresh_srv_addr = try net.PeerAddress.decode(try host.exportServiceTicket(&fresh_tbuf));
    try assertExecBlocked(io, &dev_a, fresh_srv_addr, host);

    // Confirm `revokePeer` on `host` ALSO blocks `dev_a` on `host`'s `ark-pair/v1`!
    const host_inv = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
    if (runClientPairing(io, &dev_a, host_inv.ticket(), host_inv.token, null, false)) |_| {
        return error.RevokedPeerBypassedHostPairingAlpn;
    } else |_| {}
    host.closeInvitation();
    try assertExecBlocked(io, &dev_a, fresh_srv_addr, host);
    try execEchoOnce(io, &st_s, s_seq, "s-after-a-revoked");
    s_seq += 1;

    // 5C-1. Short-lived separate pairing Endpoint reusing Host's Identity: DENIED re-pairing keeps `host` revoked!
    {
        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, PairingInvitation.alwaysDeny, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };
        // Must NEVER accept `ark/v1` on the short-lived pairing Endpoint!
        const rp_addr = try net.PeerAddress.decode(rp.issued.ticket());
        if (!rp_addr.peer_id.eql(host_id.peerId())) return error.RepairHostIdentityMismatch;
        if (dev_a.connectAddressWithOptions(rp_addr, exec_alpn, .{ .timeout_ms = 1000 })) |c| {
            var uc = c;
            uc.close();
            return error.RepairEndpointAcceptedExecAlpn;
        } else |err| {
            if (err != error.ProtocolMismatch) return err;
        }

        if (runClientPairing(io, &dev_a, rp.issued.ticket(), rp.issued.token, null, false)) |_| {
            return error.DeniedRepairApproved;
        } else |_| {}
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);
        // `host` MUST STILL reject `dev_a`!
        try assertExecBlocked(io, &dev_a, fresh_srv_addr, host);
    }

    // 5C-2. Short-lived separate pairing Endpoint: APPROVED re-pairing proves ZERO premature un-revoke window!
    {
        const MidRepairGate = struct {
            io: std.Io,
            entered: std.Io.Event = .unset,
            release: std.Io.Event = .unset,
            observed_peer: net.PeerId = .{ .bytes = @splat(0) },

            fn approve(ctx_ptr: ?*anyopaque, peer: net.PeerId, _: u64, _: [16]u8) ApprovalOutcome {
                const g: *@This() = @ptrCast(@alignCast(ctx_ptr.?));
                g.observed_peer = peer;
                g.entered.set(g.io);
                waitEventBounded(&g.release, g.io, 10_000) catch {};
                return .approve;
            }
        };
        var mg = MidRepairGate{ .io = io };
        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, MidRepairGate.approve, &mg);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        var repair_ok = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer mg.release.set(io);
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, ok: *std.atomic.Value(bool)) void {
                if (runClientPairing(cio, ep, ticket, tok, null, false)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &dev_a, rp.issued.ticket(), rp.issued.token, &repair_ok });

        // Wait until `dev_a` is inside Host's verification/approval gate on `rp` (BEFORE approval)!
        try waitEventBounded(&mg.entered, io, 3000);
        if (!mg.observed_peer.eql(dev_a_id.peerId())) return error.WrongRepairPeerObserved;

        // CRITICAL CHECK: while re-pairing is in progress BEFORE Host approval, `host` STILL blocks `dev_a`!
        try assertExecBlocked(io, &dev_a, fresh_srv_addr, host);
        try execEchoOnce(io, &st_s, s_seq, "s-mid-repair-unaffected");
        s_seq += 1;

        // Now Host user approves -> `rp` explicitly re-enrolls `dev_a` on `host`!
        mg.release.set(io);
        try g.await(io);
        if (!repair_ok.load(.acquire)) return error.ApprovedRepairFailed;
        if (rp.handle.approvals.load(.acquire) != 1) return error.ExpectedOneRepairApproval;
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);
    }

    // 5C-3. After approved re-pairing + explicit re-enrollment, `dev_a` connects fresh to `host` on `ark/v1`!
    {
        var conn_a2 = try dev_a.connectAddressWithOptions(fresh_srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
        defer conn_a2.close();
        var st_a2 = try conn_a2.openStream();
        defer st_a2.close();
        try execEchoOnce(io, &st_a2, 10, "a-repaired-exec-ok");
    }
    // Rebuilt `dev_a` Endpoint with same long-term Identity also reconnects without invitation!
    {
        var dev_a_rebuilt = try net.Endpoint.initWithRuntime(
            .{ .allocator = alloc, .io = io },
            .{ .identity = try net.Identity.fromSeed(dev_a_seed) },
        );
        defer dev_a_rebuilt.deinit();
        var conn_r = try dev_a_rebuilt.connectAddressWithOptions(fresh_srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
        defer conn_r.close();
        var st_r = try conn_r.openStream();
        defer st_r.close();
        try execEchoOnce(io, &st_r, 11, "a-rebuilt-after-repair");
        st_r.close();
        conn_r.close();
        try assertZeroBudget(&dev_a_rebuilt);
    }

    // Sibling `dev_s` remained byte-continuous across the ENTIRE revoke + reject + re-pair lifecycle!
    try execEchoOnce(io, &st_s, s_seq, "s-final-after-repair");
    if (conn_s.isClosed()) return error.SiblingDisruptedDuringRepair;

    st_s.close();
    conn_s.close();
    try assertZeroBudget(&dev_a);
    try assertZeroBudget(&dev_s);
    std.debug.print("[PASS] S5 revokePeer vs invite-close separation + same-identity re-pairing via short-lived separate Endpoint (zero premature exec window, sibling seq=1..{d})\n", .{s_seq});
}

// ============================================================================
// S6: Review Hardening Regressions:
//     (A) Approved-table capacity exhaustion fails closed without disrupting existing devices
//     (B) Late approval callback completing after TTL expiry fails closed
//     (C) Delayed PAIR_ACK from old invitation + immediate reopen never clobbers new generation
// ============================================================================

fn runScenario6CapacityLateApprovalAndDelayedAckReopen(alloc: std.mem.Allocator, io: std.Io) !void {
    // 6A. Full approved table (16/16) rejects 17th pairing cleanly without sending PAIR_APPROVED
    //     and without disrupting an existing approved device!
    {
        const host_id = try net.Identity.fromSeed(@splat(0x90));
        var host = try DemoHost.init(alloc, io, host_id);
        defer host.deinit(alloc);

        const existing_id = try net.Identity.fromSeed(@splat(0x91));
        try host.approveDirectForFixture(existing_id.peerId());
        for (1..max_approved_peers) |i| {
            const fill_id = try net.Identity.fromSeed(@splat(@intCast(0xa0 + i)));
            try host.approveDirectForFixture(fill_id.peerId());
        }

        var existing_cli = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = existing_id });
        defer existing_cli.deinit();
        var overflow_cli = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = try net.Identity.fromSeed(@splat(0x92)) });
        defer overflow_cli.deinit();

        var tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
        const srv_addr = try net.PeerAddress.decode(try host.exportServiceTicket(&tbuf));

        var ex_conn = try existing_cli.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
        defer ex_conn.close();
        var ex_st = try ex_conn.openStream();
        defer ex_st.close();
        try execEchoOnce(io, &ex_st, 1, "cap-existing-before");

        const inv = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
        if (runClientPairing(io, &overflow_cli, inv.ticket(), inv.token, null, false)) |_| {
            return error.OverflowPeerApproved;
        } else |err| switch (err) {
            error.PairingDenied, error.ConnectionLost, error.PairingRejected => {},
            else => return err,
        }
        host.closeInvitation();

        if (host.pair_approvals.load(.acquire) != 0) return error.UnexpectedOverflowApprovalCount;
        if (host.pair_rejections.load(.acquire) != 1) return error.ExpectedOverflowRejectionCount;
        if (host.isApproved(overflow_cli.peerId())) return error.OverflowPeerStored;
        try assertExecBlocked(io, &overflow_cli, srv_addr, host);
        try execEchoOnce(io, &ex_st, 2, "cap-existing-after");

        ex_st.close();
        ex_conn.close();
        try assertZeroBudget(&existing_cli);
        try assertZeroBudget(&overflow_cli);
    }

    // 6B. Late approval callback returning `.approve` AFTER invitation TTL expires MUST fail closed!
    {
        const host_id = try net.Identity.fromSeed(@splat(0x93));
        var host = try DemoHost.init(alloc, io, host_id);
        defer host.deinit(alloc);

        var cli = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = try net.Identity.fromSeed(@splat(0x94)) });
        defer cli.deinit();

        const SlowApprove = struct {
            io: std.Io,
            fn approve(ctx_ptr: ?*anyopaque, _: net.PeerId, _: u64, _: [16]u8) ApprovalOutcome {
                const s: *const @This() = @ptrCast(@alignCast(ctx_ptr.?));
                // Sleep past the 120ms invitation TTL before returning `.approve`.
                s.io.sleep(.fromMilliseconds(180), .awake) catch {};
                return .approve;
            }
        };
        var slow = SlowApprove{ .io = io };
        const inv = try host.openInvitation(120, SlowApprove.approve, &slow);
        if (runClientPairing(io, &cli, inv.ticket(), inv.token, null, false)) |_| {
            return error.LateExpiredApprovalSucceeded;
        } else |_| {}
        host.closeInvitation();

        if (host.pair_approvals.load(.acquire) != 0 or host.isApproved(cli.peerId())) {
            return error.LateExpiredApprovalPersisted;
        }
        var tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
        try assertExecBlocked(io, &cli, try net.PeerAddress.decode(try host.exportServiceTicket(&tbuf)), host);
        try assertZeroBudget(&cli);
    }

    // 6C. Delayed PAIR_ACK from old invitation + immediate reopen of new invitation MUST NOT
    //     unregister or disrupt the new invitation!
    {
        const host_id = try net.Identity.fromSeed(@splat(0x95));
        var host = try DemoHost.init(alloc, io, host_id);
        defer host.deinit(alloc);

        var cli1 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = try net.Identity.fromSeed(@splat(0x96)) });
        defer cli1.deinit();
        var cli2 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = try net.Identity.fromSeed(@splat(0x97)) });
        defer cli2.deinit();

        const inv1 = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);

        var c1_ok = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        // Client 1 holds PAIR_ACK for 220ms after receiving PAIR_APPROVED so inv1's handler
        // stays in its post-approval ACK wait while Host immediately reopens inv2!
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, ok: *std.atomic.Value(bool)) void {
                if (runClientPairingWithAckDelay(cio, ep, ticket, tok, null, false, 220)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &cli1, inv1.ticket(), inv1.token, &c1_ok });

        // Wait until inv1 is approved on Host (handler is now blocked waiting for cli1's delayed PAIR_ACK).
        while (host.pair_approvals.load(.acquire) < 1) {
            try io.sleep(.fromMilliseconds(5), .awake);
        }

        // Immediately reopen fresh `inv2` while `inv1`'s handler is still waiting for delayed PAIR_ACK!
        const inv2 = try host.reopenWithoutDrainingOldAck(5000, PairingInvitation.testOnlyAutoApprove, null);

        // Wait until `cli1` finishes sending its delayed PAIR_ACK and `inv1`'s handler exits!
        try g.await(io);
        if (!c1_ok.load(.acquire)) return error.DelayedAckClient1Failed;
        try io.sleep(.fromMilliseconds(30), .awake);

        // `inv2` MUST still be registered and usable by `cli2` (not clobbered by `inv1` cleanup)!
        _ = try runClientPairing(io, &cli2, inv2.ticket(), inv2.token, null, false);
        host.closeInvitation();

        if (host.pair_approvals.load(.acquire) != 2) return error.ExpectedBothApprovals;
        var tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
        const srv_addr = try net.PeerAddress.decode(try host.exportServiceTicket(&tbuf));
        for ([_]*net.Endpoint{ &cli1, &cli2 }) |ep| {
            var c = try ep.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
            defer c.close();
            var s = try c.openStream();
            defer s.close();
            try execEchoOnce(io, &s, 1, "post-delayed-ack-reopen");
        }
        try assertZeroBudget(&cli1);
        try assertZeroBudget(&cli2);
    }

    std.debug.print("[PASS] S6 capacity-full rejection + late post-TTL approval rejection + delayed PAIR_ACK reopen isolation\n", .{});
}

// ============================================================================
// S7: Re-Pairing Failure Isolation & Serialized Commit-Point Races:
//     (A) Re-pairing on 16/16 full approved table -> fails closed, lock remains usable, sibling continuous
//     (B) Re-pairing when `enrollPeer` fails -> zero half-approval, primary still blocks target, sibling continuous
//     (C) Deterministic pre-commit `revokeDevice` race during re-pairing -> fails closed, never overrides revoke
//     (D) Deterministic pre-commit TTL expiry & cancellation races during re-pairing -> fail closed
//     (E) Deterministic pre-commit `revokeDevice` race during normal pairing -> no stale approval left behind
// ============================================================================

fn runScenario7RepairFailureAndCommitRaces(alloc: std.mem.Allocator, io: std.Io) !void {
    const host_id = try net.Identity.fromSeed(@splat(0xb0));
    const dev_a_id = try net.Identity.fromSeed(@splat(0xb1));
    const dev_s_id = try net.Identity.fromSeed(@splat(0xb2));
    const dev_b_id = try net.Identity.fromSeed(@splat(0xb3));

    var host = try DemoHost.init(alloc, io, host_id);
    defer host.deinit(alloc);
    try host.approveDirectForFixture(dev_a_id.peerId());
    try host.approveDirectForFixture(dev_s_id.peerId());

    var dev_a = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = dev_a_id });
    defer dev_a.deinit();
    var dev_s = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = dev_s_id });
    defer dev_s.deinit();
    var dev_b = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = dev_b_id });
    defer dev_b.deinit();

    var srv_tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const srv_addr = try net.PeerAddress.decode(try host.exportServiceTicket(&srv_tbuf));

    var conn_a = try dev_a.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
    defer conn_a.close();
    var st_a = try conn_a.openStream();
    defer st_a.close();
    try execEchoOnce(io, &st_a, 1, "s7-a-init");

    var conn_s = try dev_s.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
    defer conn_s.close();
    var st_s = try conn_s.openStream();
    defer st_s.close();
    var s_seq: u64 = 1;
    try execEchoOnce(io, &st_s, s_seq, "s7-s-init");
    s_seq += 1;

    // Revoke `dev_a` on primary Host.
    try host.revokeDevice(dev_a_id.peerId());
    if (execEchoOnce(io, &st_a, 2, "s7-a-must-fail")) |_| {
        return error.RevokedStreamWorkedInS7;
    } else |_| {}
    st_a.close();
    conn_a.close();
    try assertExecBlocked(io, &dev_a, srv_addr, host);

    // Fill remaining 15 slots (16/16 total including `dev_s`, excluding `dev_a`).
    var last_filler_id: net.PeerId = undefined;
    for (1..max_approved_peers) |i| {
        const fid = try net.Identity.fromSeed(@splat(@intCast(0xc0 + i)));
        last_filler_id = fid.peerId();
        try host.approveDirectForFixture(last_filler_id);
    }

    // 7A. Re-pairing on 16/16 full approved table -> fails closed, `host.mu` remains unlocked & usable,
    //     primary still rejects `dev_a`, sibling `dev_s` continues uninterrupted!
    {
        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        if (runClientPairing(io, &dev_a, rp.issued.ticket(), rp.issued.token, null, false)) |_| {
            return error.RepairOverflowApproved;
        } else |err| switch (err) {
            error.PairingDenied, error.ConnectionLost, error.PairingRejected => {},
            else => return err,
        }
        if (rp.handle.approvals.load(.acquire) != 0) return error.UnexpectedRepairOverflowApproval;
        if (rp.handle.rejections.load(.acquire) != 1) return error.ExpectedRepairOverflowRejection;
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);

        // Lock usability + zero false approval + primary rejection + sibling continuity!
        if (host.isApproved(dev_a_id.peerId())) return error.RepairOverflowStoredApproval;
        if (!host.isApproved(dev_s_id.peerId())) return error.RepairOverflowBrokeSibling;
        try assertExecBlocked(io, &dev_a, srv_addr, host);
        try execEchoOnce(io, &st_s, s_seq, "s7a-sibling-ok");
        s_seq += 1;
        // Prove `admitExec` (`host.mu`) is completely unblocked for fresh connections too.
        {
            var probe_s = try dev_s.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
            defer probe_s.close();
            var ps = try probe_s.openStream();
            defer ps.close();
            try execEchoOnce(io, &ps, 1, "s7a-lock-usable");
        }
    }

    // Free 1 slot (15/16) so 7B-7E pass capacity check and reach `enrollPeer` / commit races!
    try host.revokeDevice(last_filler_id);

    // 7B. Re-pairing when `enrollPeer` fails -> ZERO half-approval, primary still rejects `dev_a`, sibling continuous!
    {
        host.inject_enroll_fail.store(true, .release);
        defer host.inject_enroll_fail.store(false, .release);

        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        if (runClientPairing(io, &dev_a, rp.issued.ticket(), rp.issued.token, null, false)) |_| {
            return error.EnrollFailureStillApproved;
        } else |err| switch (err) {
            error.PairingDenied, error.ConnectionLost, error.PairingRejected => {},
            else => return err,
        }
        if (rp.handle.approvals.load(.acquire) != 0) return error.UnexpectedEnrollFailApproval;
        if (rp.handle.rejections.load(.acquire) != 1) return error.ExpectedEnrollFailRejection;
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);

        host.inject_enroll_fail.store(false, .release);
        if (host.isApproved(dev_a_id.peerId())) return error.EnrollFailLeftHalfApproval;
        try assertExecBlocked(io, &dev_a, srv_addr, host);
        try execEchoOnce(io, &st_s, s_seq, "s7b-sibling-ok");
        s_seq += 1;
    }

    const PreCommitGate = struct {
        io: std.Io,
        target: net.PeerId,
        entered: std.Io.Event = .unset,
        release_ev: std.Io.Event = .unset,
        released: std.atomic.Value(bool) = .init(false),

        fn releaseNow(self: *@This()) void {
            self.released.store(true, .release);
            self.release_ev.set(self.io);
        }

        fn hook(ctx_ptr: ?*anyopaque, peer: net.PeerId) void {
            const g: *@This() = @ptrCast(@alignCast(ctx_ptr.?));
            if (peer.eql(g.target)) {
                g.entered.set(g.io);
                // Stay paused across concurrent task cancellation (e.g. `stopAndDeinit`
                // calling `group.cancel`) until explicitly released, while enforcing a hard
                // 5s monotonic upper bound so unexpected failure unwinds can never hang.
                const safety_dl = std.Io.Clock.awake.now(g.io).nanoseconds + 5 * std.time.ns_per_s;
                while (!g.released.load(.acquire)) {
                    const now_ns = std.Io.Clock.awake.now(g.io).nanoseconds;
                    if (now_ns >= safety_dl) break;
                    const step_dl = @min(safety_dl, now_ns + 20 * std.time.ns_per_ms);
                    g.release_ev.waitTimeout(g.io, .{ .deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = step_dl } } }) catch |err| switch (err) {
                        error.Timeout => continue,
                        error.Canceled => {
                            if (@import("builtin").os.tag != .windows) {
                                var ts: std.c.timespec = .{ .sec = 0, .nsec = 2 * std.time.ns_per_ms };
                                _ = std.c.nanosleep(&ts, null);
                            } else {
                                std.Thread.yield() catch {};
                            }
                            continue;
                        },
                    };
                }
            }
        }
    };

    // 7C. Deterministic pre-commit `revokeDevice(dev_a)` race during re-pairing:
    //     `approve_fn` already returned `.approve`, paused right before Host commit point;
    //     a newer `revokeDevice(dev_a)` runs -> stale commit MUST fail closed (`revoked`)!
    {
        var pg = PreCommitGate{ .io = io, .target = dev_a_id.peerId() };
        host.pre_commit_hook = PreCommitGate.hook;
        host.pre_commit_hook_ctx = &pg;
        defer {
            host.pre_commit_hook = null;
            host.pre_commit_hook_ctx = null;
        }

        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        var repair_ok = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer pg.releaseNow();
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, ok: *std.atomic.Value(bool)) void {
                if (runClientPairing(cio, ep, ticket, tok, null, false)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &dev_a, rp.issued.ticket(), rp.issued.token, &repair_ok });

        try waitEventBounded(&pg.entered, io, 3000);
        // Newer revocation arrives AFTER `approve_fn` returned `.approve`, BEFORE commit!
        try host.revokeDevice(dev_a_id.peerId());
        pg.releaseNow();
        try g.await(io);

        if (repair_ok.load(.acquire) or rp.handle.approvals.load(.acquire) != 0) {
            return error.StaleRepairOverrodeNewRevoke;
        }
        if (rp.handle.rejections.load(.acquire) != 1) return error.ExpectedRevokeRaceRejection;
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);

        if (host.isApproved(dev_a_id.peerId())) return error.StaleRepairPersistedAfterRevoke;
        try assertExecBlocked(io, &dev_a, srv_addr, host);
        try execEchoOnce(io, &st_s, s_seq, "s7c-sibling-ok");
        s_seq += 1;
    }

    // 7D-1. Deterministic pre-commit TTL expiry race during re-pairing:
    //       `approve_fn` returned `.approve` before TTL, paused at Host commit point until TTL expires!
    {
        var pg = PreCommitGate{ .io = io, .target = dev_a_id.peerId() };
        host.pre_commit_hook = PreCommitGate.hook;
        host.pre_commit_hook_ctx = &pg;
        defer {
            host.pre_commit_hook = null;
            host.pre_commit_hook_ctx = null;
        }

        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 120, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        var repair_ok = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer pg.releaseNow();
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, ok: *std.atomic.Value(bool)) void {
                if (runClientPairing(cio, ep, ticket, tok, null, false)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &dev_a, rp.issued.ticket(), rp.issued.token, &repair_ok });

        try waitEventBounded(&pg.entered, io, 3000);
        // Sleep past the 120ms TTL while waiting to commit on primary Host!
        try io.sleep(.fromMilliseconds(170), .awake);
        pg.releaseNow();
        try g.await(io);

        if (repair_ok.load(.acquire) or rp.handle.approvals.load(.acquire) != 0) {
            return error.ExpiredRepairCommitted;
        }
        if (rp.handle.rejections.load(.acquire) != 1) return error.ExpectedExpiryRaceRejection;
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);

        if (host.isApproved(dev_a_id.peerId())) return error.ExpiredRepairPersisted;
        try assertExecBlocked(io, &dev_a, srv_addr, host);
        try execEchoOnce(io, &st_s, s_seq, "s7d1-sibling-ok");
        s_seq += 1;
    }

    // 7D-2. Deterministic pre-commit cancellation race during re-pairing:
    //       `approve_fn` returned `.approve`, repair invitation canceled at Host commit point!
    {
        var pg = PreCommitGate{ .io = io, .target = dev_a_id.peerId() };
        host.pre_commit_hook = PreCommitGate.hook;
        host.pre_commit_hook_ctx = &pg;
        defer {
            host.pre_commit_hook = null;
            host.pre_commit_hook_ctx = null;
        }

        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        var repair_ok = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer pg.releaseNow();
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, ok: *std.atomic.Value(bool)) void {
                if (runClientPairing(cio, ep, ticket, tok, null, false)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &dev_a, rp.issued.ticket(), rp.issued.token, &repair_ok });

        try waitEventBounded(&pg.entered, io, 3000);
        rp.handle.cancel_tok.cancel();
        pg.releaseNow();
        try g.await(io);

        if (repair_ok.load(.acquire) or rp.handle.approvals.load(.acquire) != 0) {
            return error.CanceledRepairCommitted;
        }
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);

        if (host.isApproved(dev_a_id.peerId())) return error.CanceledRepairPersisted;
        try assertExecBlocked(io, &dev_a, srv_addr, host);
        try execEchoOnce(io, &st_s, s_seq, "s7d2-sibling-ok");
        s_seq += 1;
    }

    // 7E. Normal pairing stale-approval vs concurrent `revokeDevice(dev_b)`:
    //     `approve_fn` already returned `.approve` on main Host, paused right before commit;
    //     concurrent `revokeDevice(dev_b)` runs -> normal pairing MUST fail closed with zero stale approval!
    {
        var pg = PreCommitGate{ .io = io, .target = dev_b_id.peerId() };
        host.pre_commit_hook = PreCommitGate.hook;
        host.pre_commit_hook_ctx = &pg;
        defer {
            host.pre_commit_hook = null;
            host.pre_commit_hook_ctx = null;
        }

        const inv = try host.openInvitation(5000, PairingInvitation.testOnlyAutoApprove, null);
        defer host.closeInvitation();

        var pair_ok = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer pg.releaseNow();
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, ok: *std.atomic.Value(bool)) void {
                if (runClientPairing(cio, ep, ticket, tok, null, false)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &dev_b, inv.ticket(), inv.token, &pair_ok });

        try waitEventBounded(&pg.entered, io, 3000);
        try host.revokeDevice(dev_b_id.peerId());
        pg.releaseNow();
        try g.await(io);
        host.closeInvitation();

        if (pair_ok.load(.acquire) or host.pair_approvals.load(.acquire) != 0) {
            return error.NormalPairingOverrodeConcurrentRevoke;
        }
        if (host.isApproved(dev_b_id.peerId())) return error.NormalPairingLeftStaleApproval;
        try assertExecBlocked(io, &dev_b, srv_addr, host);
        try execEchoOnce(io, &st_s, s_seq, "s7e-sibling-ok");
        s_seq += 1;
    }

    // 7G-1. Deterministic post-enroll TTL expiry race:
    //       SDK `enrollPeer` succeeded, then TTL expires BEFORE final linearization critical section!
    {
        const commits_before = host.repair_commits.load(.acquire);
        const rollbacks_before = host.repair_rollbacks.load(.acquire);
        var pg = PreCommitGate{ .io = io, .target = dev_a_id.peerId() };
        host.post_enroll_hook = PreCommitGate.hook;
        host.post_enroll_hook_ctx = &pg;
        defer {
            host.post_enroll_hook = null;
            host.post_enroll_hook_ctx = null;
        }

        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 120, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        var repair_ok = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer pg.releaseNow();
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, ok: *std.atomic.Value(bool)) void {
                if (runClientPairing(cio, ep, ticket, tok, null, false)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &dev_a, rp.issued.ticket(), rp.issued.token, &repair_ok });

        try waitEventBounded(&pg.entered, io, 3000);
        try io.sleep(.fromMilliseconds(170), .awake);
        pg.releaseNow();
        try g.await(io);

        if (repair_ok.load(.acquire) or rp.handle.approvals.load(.acquire) != 0) {
            return error.PostEnrollExpiredRepairCommitted;
        }
        if (host.repair_commits.load(.acquire) != commits_before) return error.UnexpectedPostEnrollCommit;
        if (host.repair_rollbacks.load(.acquire) != rollbacks_before + 1) return error.ExpectedPostEnrollRollback;
        if (host.isApproved(dev_a_id.peerId())) return error.PostEnrollExpiredLeftApproval;
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);
        try assertExecBlocked(io, &dev_a, srv_addr, host);
        try execEchoOnce(io, &st_s, s_seq, "s7g1-sibling-ok");
        s_seq += 1;
    }

    // 7G-2. Deterministic post-enroll real concurrent `stopAndDeinit` race:
    //       SDK `enrollPeer` succeeded, then `stopAndDeinit` cancels/closes under `repair_ep.mu`
    //       BEFORE the final linearization critical section!
    {
        const commits_before = host.repair_commits.load(.acquire);
        const rollbacks_before = host.repair_rollbacks.load(.acquire);
        var pg = PreCommitGate{ .io = io, .target = dev_a_id.peerId() };
        host.post_enroll_hook = PreCommitGate.hook;
        host.post_enroll_hook_ctx = &pg;
        defer {
            host.post_enroll_hook = null;
            host.post_enroll_hook_ctx = null;
        }

        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        var repair_ok = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer pg.releaseNow();
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, ok: *std.atomic.Value(bool)) void {
                if (runClientPairing(cio, ep, ticket, tok, null, false)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &dev_a, rp.issued.ticket(), rp.issued.token, &repair_ok });

        try waitEventBounded(&pg.entered, io, 3000);
        // Invoke real `stopAndDeinitWithNotify` concurrently while paused post-enroll,
        // waiting strictly on stack-local `stop_canceled` so `h` is NEVER dereferenced after handoff!
        const h = rp_handle.?;
        rp_handle = null;
        var stop_canceled = std.Io.Event.unset;
        var stop_err: ?anyerror = null;
        var stop_g: std.Io.Group = .init;
        defer stop_g.cancel(io);
        defer pg.releaseNow();
        try stop_g.concurrent(io, struct {
            fn run(ep_h: *ShortLivedRepairEndpoint, a: std.mem.Allocator, canceled_ev: *std.Io.Event, out_err: *?anyerror) void {
                ep_h.stopAndDeinitWithNotify(a, canceled_ev) catch |err| {
                    out_err.* = err;
                };
            }
        }.run, .{ h, alloc, &stop_canceled, &stop_err });

        // Wait on stack-local `stop_canceled` (zero reads of heap-owned `h`) before releasing `pg`.
        waitEventBounded(&stop_canceled, io, 2000) catch return error.StopDidNotCancel;
        pg.releaseNow();
        try stop_g.await(io);
        try g.await(io);
        if (stop_err) |err| return err;

        if (repair_ok.load(.acquire)) return error.PostEnrollClosedRepairCommitted;
        if (host.repair_commits.load(.acquire) != commits_before) return error.PostEnrollClosedUnexpectedCommit;
        if (host.repair_rollbacks.load(.acquire) != rollbacks_before + 1) return error.ExpectedPostEnrollCloseRollback;
        if (host.isApproved(dev_a_id.peerId())) return error.PostEnrollClosedLeftApproval;
        try assertExecBlocked(io, &dev_a, srv_addr, host);
        try execEchoOnce(io, &st_s, s_seq, "s7g2-sibling-ok");
        s_seq += 1;
    }

    // 7G-3. Post-enroll rollback error propagation (NO silent `catch {}`):
    //       Simulated rollback failure records `rollback_failures`, never approves, and fails closed!
    {
        const rb_fail_before = host.rollback_failures.load(.acquire);
        host.inject_rollback_fail.store(true, .release);
        defer host.inject_rollback_fail.store(false, .release);

        var pg = PreCommitGate{ .io = io, .target = dev_a_id.peerId() };
        host.post_enroll_hook = PreCommitGate.hook;
        host.post_enroll_hook_ctx = &pg;
        defer {
            host.post_enroll_hook = null;
            host.post_enroll_hook_ctx = null;
        }

        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 120, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        var repair_ok = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        defer pg.releaseNow();
        try g.concurrent(io, struct {
            fn run(cio: std.Io, ep: *net.Endpoint, ticket: []const u8, tok: [16]u8, ok: *std.atomic.Value(bool)) void {
                if (runClientPairing(cio, ep, ticket, tok, null, false)) |_| {
                    ok.store(true, .release);
                } else |_| {}
            }
        }.run, .{ io, &dev_a, rp.issued.ticket(), rp.issued.token, &repair_ok });

        try waitEventBounded(&pg.entered, io, 3000);
        try io.sleep(.fromMilliseconds(170), .awake);
        pg.releaseNow();
        try g.await(io);

        if (repair_ok.load(.acquire) or rp.handle.approvals.load(.acquire) != 0) {
            return error.RollbackFailureStillApproved;
        }
        if (host.rollback_failures.load(.acquire) != rb_fail_before + 1) {
            return error.RollbackFailureWasSwallowed;
        }
        if (host.isApproved(dev_a_id.peerId())) return error.RollbackFailureLeftApproval;
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);

        // Re-apply explicit SDK revocation cleanly after simulated rollback failure, then verify blocked.
        host.inject_rollback_fail.store(false, .release);
        try host.revokeDevice(dev_a_id.peerId());
        try assertExecBlocked(io, &dev_a, srv_addr, host);
    }

    // 7G-4. Already-approved peer (`dev_s`) CANNOT be issued a repair endpoint AND dialing `dev_a`'s
    //       repair endpoint is denied at TLS admission without consuming the invitation or triggering rollback!
    {
        if (ShortLivedRepairEndpoint.start(alloc, io, host, dev_s_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null)) |bad_rp| {
            bad_rp.handle.stopAndDeinit(alloc) catch {};
            return error.IssuedRepairForApprovedPeer;
        } else |err| {
            if (err != error.TargetPeerNotRevoked) return err;
        }

        const rollbacks_before = host.repair_rollbacks.load(.acquire);
        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        if (runClientPairing(io, &dev_s, rp.issued.ticket(), rp.issued.token, null, false)) |_| {
            return error.AlreadyApprovedPeerRepaired;
        } else |_| {}
        if (rp.handle.approvals.load(.acquire) != 0) return error.UnexpectedAlreadyApprovedCommit;
        if (rp.handle.non_target_denied.load(.acquire) < 1) return error.ExpectedNonTargetAdmissionDeny;
        if (host.repair_rollbacks.load(.acquire) != rollbacks_before) return error.AlreadyApprovedTriggeredRollback;
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);

        // Existing approval, active stream, AND fresh `ark/v1` connection for `dev_s` remain 100% intact!
        if (!host.isApproved(dev_s_id.peerId())) return error.AlreadyApprovedPeerLostApproval;
        try execEchoOnce(io, &st_s, s_seq, "s7g4-sibling-still-approved");
        s_seq += 1;
        {
            var probe_s = try dev_s.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
            defer probe_s.close();
            var ps = try probe_s.openStream();
            defer ps.close();
            try execEchoOnce(io, &ps, 2, "s7g4-fresh-conn-ok");
        }
    }

    // 7H. Target-bound re-pairing isolation negatives (15/16 slots occupied; 1 slot remaining for `dev_a`):
    //     - Unregistered never-revoked `fresh_cli` (with valid token, both normal & spoofing `dev_a`'s PeerId)
    //       MUST be rejected without consuming the invitation, occupying the last slot, or triggering rollback.
    //     - Another revoked peer `dev_c` (with valid token) MUST be rejected without consuming the invitation.
    //     - Original bound target `dev_a` MUST STILL succeed on that exact SAME unconsumed invitation!
    //     - Re-revoking `dev_a` MUST invalidate an already-issued older repair ticket (`issued_revoke_gen`),
    //       while a fresh ticket issued after the newer revocation restores `dev_a` cleanly (7F).
    {
        const fresh_id = try net.Identity.fromSeed(@splat(0xd4));
        const dev_c_id = try net.Identity.fromSeed(@splat(0xd5));
        var fresh_cli = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = fresh_id });
        defer fresh_cli.deinit();
        var dev_c = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = dev_c_id });
        defer dev_c.deinit();

        // Prepare `dev_c` as ANOTHER explicitly revoked peer (approve into slot 16/16, then revoke back to 15/16).
        try host.approveDirectForFixture(dev_c_id.peerId());
        try host.revokeDevice(dev_c_id.peerId());
        try assertExecBlocked(io, &dev_c, srv_addr, host);

        // Issuing a repair endpoint for never-revoked `fresh_id` MUST fail immediately!
        if (ShortLivedRepairEndpoint.start(alloc, io, host, fresh_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null)) |bad_rp| {
            bad_rp.handle.stopAndDeinit(alloc) catch {};
            return error.IssuedRepairForUnrevokedPeer;
        } else |err| {
            if (err != error.TargetPeerNotRevoked) return err;
        }

        // Issue ONE valid repair endpoint bound specifically to `dev_a_id.peerId()` with 15/16 slots full.
        const rollbacks_before = host.repair_rollbacks.load(.acquire);
        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };

        // 7H-1a: Unregistered `fresh_cli` holding valid token -> DENIED without consuming invitation or last slot!
        if (runClientPairing(io, &fresh_cli, rp.issued.ticket(), rp.issued.token, null, false)) |_| {
            return error.UnregisteredPeerHijackedRepair;
        } else |_| {}
        // 7H-1b: Unregistered `fresh_cli` spoofing `dev_a`'s self-reported PeerId -> DENIED by transport-auth PeerId!
        if (runClientPairing(io, &fresh_cli, rp.issued.ticket(), rp.issued.token, dev_a_id.peerId(), false)) |_| {
            return error.SpoofedUnregisteredPeerHijackedRepair;
        } else |_| {}
        if (host.isApproved(fresh_id.peerId())) return error.UnregisteredPeerApprovedViaRepair;
        try assertExecBlocked(io, &fresh_cli, srv_addr, host);

        // 7H-2: Another revoked peer `dev_c` holding valid token -> DENIED without consuming invitation!
        if (runClientPairing(io, &dev_c, rp.issued.ticket(), rp.issued.token, null, false)) |_| {
            return error.OtherRevokedPeerHijackedRepair;
        } else |_| {}
        if (host.isApproved(dev_c_id.peerId())) return error.OtherRevokedPeerApprovedViaRepair;
        try assertExecBlocked(io, &dev_c, srv_addr, host);

        if (rp.handle.approvals.load(.acquire) != 0) return error.NonTargetCreatedRepairApproval;
        if (rp.handle.non_target_denied.load(.acquire) < 3) return error.ExpectedAllNonTargetsDenied;
        if (host.repair_rollbacks.load(.acquire) != rollbacks_before) return error.NonTargetTriggeredRollback;

        // 7H-3: Original bound target `dev_a` STILL succeeds on that EXACT SAME unconsumed invitation
        //       and takes the 16th/16 slot cleanly!
        _ = try runClientPairing(io, &dev_a, rp.issued.ticket(), rp.issued.token, null, false);
        if (rp.handle.approvals.load(.acquire) != 1) return error.TargetPeerFailedAfterNonTargetRejections;
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);

        {
            var conn_a1 = try dev_a.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
            defer conn_a1.close();
            var st_a1 = try conn_a1.openStream();
            defer st_a1.close();
            try execEchoOnce(io, &st_a1, 98, "s7h-target-succeeded-same-invite");
        }

        // 7H-4: Revoke `dev_a` -> issue old repair ticket `rp_old` -> revoke `dev_a` AGAIN ->
        //       `dev_a` trying to reuse `rp_old` MUST fail (`issued_revoke_gen` invalidated)!
        try host.revokeDevice(dev_a_id.peerId());
        const rp_old = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null);
        var rp_old_handle: ?*ShortLivedRepairEndpoint = rp_old.handle;
        defer if (rp_old_handle) |oh| {
            oh.stopAndDeinit(alloc) catch {};
        };
        // Newer revocation invalidates `rp_old`!
        try host.revokeDevice(dev_a_id.peerId());
        if (runClientPairing(io, &dev_a, rp_old.issued.ticket(), rp_old.issued.token, null, false)) |_| {
            return error.OldRepairTicketSurvivedNewRevoke;
        } else |_| {}
        if (rp_old.handle.approvals.load(.acquire) != 0) return error.OldRepairTicketRecordedApproval;
        const oh = rp_old_handle.?;
        rp_old_handle = null;
        try oh.stopAndDeinit(alloc);
        if (host.isApproved(dev_a_id.peerId())) return error.OldRepairTicketLeftApproval;
        try assertExecBlocked(io, &dev_a, srv_addr, host);

        try assertZeroBudget(&fresh_cli);
        try assertZeroBudget(&dev_c);
        try execEchoOnce(io, &st_s, s_seq, "s7h-sibling-ok");
        s_seq += 1;
    }

    // 7F. Clean recovery check: after all failure, race, and re-revocation scenarios, a fresh valid
    //     repair ticket issued at the latest revocation generation restores `dev_a` cleanly!
    {
        const rp = try ShortLivedRepairEndpoint.start(alloc, io, host, dev_a_id.peerId(), 5000, PairingInvitation.testOnlyAutoApprove, null);
        var rp_handle: ?*ShortLivedRepairEndpoint = rp.handle;
        defer if (rp_handle) |h| {
            h.stopAndDeinit(alloc) catch {};
        };
        _ = try runClientPairing(io, &dev_a, rp.issued.ticket(), rp.issued.token, null, false);
        if (rp.handle.approvals.load(.acquire) != 1) return error.ExpectedRecoveryApproval;
        const h = rp_handle.?;
        rp_handle = null;
        try h.stopAndDeinit(alloc);

        var conn_a2 = try dev_a.connectAddressWithOptions(srv_addr, exec_alpn, .{ .timeout_ms = 3000 });
        defer conn_a2.close();
        var st_a2 = try conn_a2.openStream();
        defer st_a2.close();
        try execEchoOnce(io, &st_a2, 99, "s7f-recovered-ok");
    }

    try execEchoOnce(io, &st_s, s_seq, "s7-final-sibling-ok");
    if (conn_s.isClosed()) return error.SiblingDisruptedInS7;
    st_s.close();
    conn_s.close();
    try assertZeroBudget(&dev_a);
    try assertZeroBudget(&dev_s);
    try assertZeroBudget(&dev_b);
    std.debug.print("[PASS] S7 target-bound re-pairing (16/16 cap + simulated enroll/rollback fail + pre/post-enroll races + fresh/other-revoked/already-approved/re-revoked negatives + recovery, sibling seq=1..{d})\n", .{s_seq});
}

// S8: Exhaust application history while a device has an active execution stream.
fn runScenario8FullRevocationHistory(alloc: std.mem.Allocator, io: std.Io) !void {
    const host = try DemoHost.init(alloc, io, net.Identity.generate(io));
    defer host.deinit(alloc);
    var client = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{});
    defer client.deinit();
    const peer = client.peerId();
    try host.approveDirectForFixture(peer);
    const addr = try host.endpoint.address();
    var conn = try client.connectAddressWithOptions(addr, exec_alpn, .{ .timeout_ms = 3000 });
    defer conn.close();
    var stream = try conn.openStream();
    defer stream.close();
    try execEchoOnce(io, &stream, 1, "before-revoke");

    for (0..max_revoked_peers) |idx| {
        const filler = try net.Identity.fromSeed(@splat(@intCast(idx + 1)));
        try host.revokeDevice(filler.peerId());
    }
    if (host.revokeDevice(peer)) |_| return error.ExpectedHistoryFull else |err| {
        if (err != error.TooManyRevokedPeers) return err;
    }
    if (host.isApproved(peer)) return error.ApprovalStillPresent;
    if (host.endpoint.budgetSnapshot().active_connections != 0) return error.RevokedConnectionAlive;
    const echoes = host.exec_echoes_served.load(.acquire);
    if (execEchoOnce(io, &stream, 2, "after-revoke")) |_| {
        return error.RevokedStreamStillUsable;
    } else |err| switch (err) {
        error.ConnectionLost, error.ConnectionClosed, error.StreamClosed, error.StreamReset, error.UnexpectedEof => {},
        else => return err,
    }
    if (host.exec_echoes_served.load(.acquire) != echoes) return error.UnauthorizedEchoServed;
    stream.close();
    conn.close();
    try assertExecBlocked(io, &client, addr, host);
    try assertZeroBudget(&client);
    std.debug.print("[PASS] S8 full application revocation history still closes active stream and denies fresh admission\n", .{});
}

pub fn main(init: std.process.Init) !void {
    var counting = CountingAllocator{ .backing = init.gpa };
    const alloc = counting.allocator();

    try runScenario1MinimalClosedLoop(alloc, init.io);
    try runScenario2NegativesAndSiblingContinuity(alloc, init.io);
    try runScenario3ConcurrentInvitationContention(alloc, init.io);
    try runScenario4ActiveCloseAndLateAdmission(alloc, init.io);
    try runScenario5RevokeAndSameIdentityRepairing(alloc, init.io);
    try runScenario6CapacityLateApprovalAndDelayedAckReopen(alloc, init.io);
    try runScenario7RepairFailureAndCommitRaces(alloc, init.io);
    try runScenario8FullRevocationHistory(alloc, init.io);

    const live_b = counting.live_bytes.load(.acquire);
    const live_a = counting.live_allocs.load(.acquire);
    if (live_b != 0 or live_a != 0) {
        std.debug.print("LEAK: live_bytes={d} live_allocs={d}\n", .{ live_b, live_a });
        return error.HostAllocatorLeak;
    }
    std.debug.print("PASS: dual-ALPN pairing & re-pairing isolation suite complete (8/8 scenarios, host_residual=0/0)\n", .{});
}
