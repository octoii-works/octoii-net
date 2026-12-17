// Per-instance `octoii-relay.v1` ephemeral route state, liveness probing, and ICE isolation.
const std = @import("std");
const path = @import("../routing/path.zig");
const path_decision = @import("../routing/path_decision.zig");
const probe = @import("../routing/probe.zig");
const adaptive = @import("../routing/adaptive.zig");
const liveness_mod = @import("../routing/liveness.zig");
const ice = @import("../ice/agent.zig");
const cmd = @import("../runtime/cmd.zig");
const openssl = @import("../transport/openssl.zig");
const ws = @import("../transport/ws.zig");
const identity = @import("../identity.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const endpoint_state = @import("endpoint_state.zig");
const connection_mod = @import("connection.zig");
const c = openssl.c;
const PeerId = identity.PeerId;
const ListenerEngine = engines.ListenerEngine;
const TransportOwner = engines.TransportOwner;
const ProbeKeys = engines.ProbeKeys;
const closeAndFreeQuicSsl = engines.closeAndFreeQuicSsl;
const EndpointState = endpoint_state.EndpointState;
const ConnectionState = connection_mod.ConnectionState;

pub const max_ephemeral_routes_cap: usize = 64;
pub const default_ephemeral_liveness_quiet_ms: u32 = 5_000;
pub const default_ephemeral_liveness_timeout_ms: u32 = 2_500;
pub const default_ephemeral_idle_ttl_ms: u32 = 2_000;

pub const LivenessState = liveness_mod.Phase;

/// Isolated per-instance server-side QUIC receive/send context for one `octoii-relay.v1`
/// ephemeral dialer `(peer, route_id != 0)` bound to a specific WSS session generation.
/// Each ephemeral route owns its own `DgramPair` and `SSL_new_listener` (sharing `l.server_ctx`),
/// giving provably exact QUIC attribution without heuristics and zero UDP socket leakage.
pub const EphemeralRelayRoute = struct {
    refs: std.atomic.Value(u32) = .init(1),
    endpoint: *EndpointState,
    peer: PeerId,
    route_id: u64,
    wss_gen: u64,
    /// Relay listener lease identifier (`0` for static Relay, non-zero for managed Host).
    listener_lease_id: u64 = 0,
    dgram_pair: openssl.DgramPair,
    listener_ssl: ?*c.SSL,
    logical: std.Io.net.IpAddress,
    created_ns: i96,
    last_activity_ns: i96,
    ever_connected: bool = false,
    revoked: bool = false,
    failed: bool = false,
    detached: bool = false,
    /// Number of active PendingInbound, in-flight admissions, and non-closed ConnectionState
    /// instances bound to this ephemeral route (protected by `l.mutex`).
    active_refs: u32 = 0,
    /// Per-instance ICE configuration & carrier state (protected by `l.mutex`).
    /// Strictly owned by this `(peer, route_id, wss_gen)` instance — never shared
    /// across sibling ephemeral routes or the stable `route_id = 0` listener route.
    carrier: ?path.Carrier = null,
    ice_agent: ?*anyopaque = null,
    ice_checks: ?adaptive.Config = null,
    ice_policy: path.IcePolicy = path.IcePolicy.loopback(.ip4),
    ice_epoch: u64 = 0,
    ice_negotiating: bool = false,
    active: path.Kind = .relay,
    auto: ?adaptive.State = null,
    reason: adaptive.Reason = .initial,
    switches: u64 = 0,
    probe_cursor: usize = 0,
    /// True once this route's underlying Relay WSS generation or return-route (`0x04`)
    /// was lost while a validated `.direct` ICE carrier was active. Prevents any Relay
    /// traffic or silent re-attachment to a new WSS generation while letting the already
    /// validated `.direct` connection continue until direct fails or closes.
    relay_failed: bool = false,
    /// Authenticated liveness probe state machine (protected by `l.mutex`) used to reclaim
    /// silently vanished peers even without FIN or Relay `0x04`, while keeping healthy
    /// idle streams alive. Strictly separates local enqueue, queued-in-memory, and
    /// WSS-sent states via pure-Zig `liveness.Machine` so local budget pressure never
    /// causes false disconnects.
    liveness: liveness_mod.Machine = .{},
    liveness_conn: ?*ConnectionState = null,
    /// Pre-reserved `probe.size` bytes accounted inside `endpoint.tracker.queued_bytes`
    /// while this ephemeral route is attached so normal data saturation cannot starve
    /// liveness probes. Released immediately on detach / release.
    control_reserved_bytes: usize = 0,
    /// Non-zero when this ephemeral route was explicitly installed for an F2 single-use
    /// Relay invite (`0x24 CTRL_INVITE_CLAIMED`) prior to sending `0x25(accept)`.
    /// Strictly isolated to `inviteAlpn()`, zero ICE/direct UDP, never auto-created by packets.
    invite_id: u64 = 0,
    invite_alpn_buf: [64]u8 = undefined,
    invite_alpn_len: u8 = 0,
    /// Non-zero ONLY for targeted revocation repair invites: records the exact `last_revoke_seq`
    /// captured when the repair invite was opened so the revoked peer may reach `inviteAlpn()`
    /// without early `enrollPeer`, while any newer revocation invalidates it immediately.
    invite_repair_rev_seq: u64 = 0,
    /// Conservative absolute monotonic expiry timestamp for F2 invite routes (`now_ns >= invite_expires_ns`
    /// is expired). Immutable after creation so admission/accept checks are data-race free.
    invite_expires_ns: i96 = 0,
    /// Cross-thread atomic close/detach/revoke fence for F2 invite routes (set with `.release`
    /// on teardown/expiry so worker admission callbacks and sync/async accept paths fail closed
    /// immediately without needing `l.mutex`).
    invite_closed_atomic: std.atomic.Value(bool) = .init(false),
    liveness_pending_pkt: ?path.Packet = null,
    packets: [32]path.Packet = undefined,
    head: usize = 0,
    count: usize = 0,

    pub fn isInviteRoute(self: *const EphemeralRelayRoute) bool {
        return self.invite_id != 0;
    }

    pub fn isInviteExpired(self: *const EphemeralRelayRoute, now_ns: i96) bool {
        return self.invite_id != 0 and (self.invite_expires_ns <= 0 or now_ns >= self.invite_expires_ns);
    }

    pub fn markInviteClosed(self: *EphemeralRelayRoute) void {
        self.invite_closed_atomic.store(true, .release);
    }

    pub fn inviteAlpn(self: *const EphemeralRelayRoute) []const u8 {
        return self.invite_alpn_buf[0..self.invite_alpn_len];
    }

    pub fn isTargetedRepair(self: *const EphemeralRelayRoute) bool {
        return self.invite_id != 0 and self.invite_repair_rev_seq != 0;
    }

    pub fn retain(self: *EphemeralRelayRoute) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    pub fn release(self: *EphemeralRelayRoute) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const ep = self.endpoint;
            if (self.ice_agent != null) {
                detachEphemeralIceLocked(ep, self, .address_changed);
            }
            self.stopProbing();
            self.clearPackets();
            self.releaseControlBudget();
            if (self.listener_ssl != null) {
                const FreeEphSslOp = struct {
                    node: cmd.CmdNode,
                    ep: *EndpointState,
                    r: *EphemeralRelayRoute,
                    fn exec(node: *cmd.CmdNode) void {
                        const op: *@This() = @fieldParentPtr("node", node);
                        op.ep.assertReactorWriter();
                        if (op.r.listener_ssl) |lssl| {
                            c.SSL_free(lssl);
                            op.r.listener_ssl = null;
                        }
                    }
                };
                var op = FreeEphSslOp{
                    .node = .{ .exec = FreeEphSslOp.exec },
                    .ep = ep,
                    .r = self,
                };
                if (!ep.submitReactorCmd(&op.node)) {
                    if (self.listener_ssl) |lssl| {
                        c.SSL_free(lssl);
                        self.listener_ssl = null;
                    }
                }
            }
            self.dgram_pair.deinit();
            ep.allocator().destroy(self);
        }
    }

    pub fn status(self: *const EphemeralRelayRoute) path.Status {
        return .{
            .active = self.active,
            .automatic = self.auto != null,
            .reason = self.reason,
            .last_direct_rtt_ns = if (self.auto) |a| a.rtt_ns else null,
            .switches = self.switches,
        };
    }

    pub fn choose(self: *EphemeralRelayRoute, kind: path.Kind, reason: adaptive.Reason) void {
        if (kind != self.active) {
            self.clearPackets();
            self.switches +|= 1;
        }
        self.active = kind;
        self.reason = reason;
    }

    pub fn stopProbing(self: *EphemeralRelayRoute) void {
        if (self.auto) |*a| a.cancel(&self.endpoint.tracker);
        self.auto = null;
    }

    pub fn isDirectSurviving(self: *const EphemeralRelayRoute) bool {
        return self.relay_failed and self.active == .direct and self.carrier != null and !self.revoked and !self.failed and !self.detached;
    }

    pub fn isAliveForGen(self: *const EphemeralRelayRoute, active_relay_gen: u64) bool {
        if (self.revoked or self.failed or self.detached) return false;
        if (self.isDirectSurviving()) return true;
        return !self.relay_failed and active_relay_gen != 0 and self.wss_gen == active_relay_gen;
    }

    pub fn receiveRelay(self: *const EphemeralRelayRoute) bool {
        return !self.revoked and !self.failed and !self.detached and !self.relay_failed and (self.active == .relay or self.auto != null);
    }

    pub fn receiveDirect(self: *const EphemeralRelayRoute, now_ns: i96) bool {
        if (self.revoked or self.failed or self.detached or self.carrier == null) return false;
        if (self.active == .direct) return true;
        if (self.auto) |state| return state.isPeerDirectReceiveAllowed(now_ns);
        return false;
    }

    pub fn releaseControlBudget(self: *EphemeralRelayRoute) void {
        self.clearControlPacket();
        if (self.control_reserved_bytes > 0) {
            self.endpoint.tracker.releasePacket(self.control_reserved_bytes);
            self.control_reserved_bytes = 0;
        }
    }

    pub fn enqueueControlPacket(self: *EphemeralRelayRoute, io: std.Io, bytes: []const u8) bool {
        if (self.failed or self.relay_failed or self.revoked or self.detached or bytes.len == 0 or bytes.len > 2048) return false;
        if (self.control_reserved_bytes >= bytes.len) {
            var p = path.Packet{
                .len = bytes.len,
                .expires = std.Io.Clock.awake.now(io).nanoseconds + std.time.ns_per_s,
            };
            @memcpy(p.bytes[0..bytes.len], bytes);
            self.liveness_pending_pkt = p;
            self.endpoint.signalRelayWake();
            return true;
        }
        self.clearControlPacket();
        if (!self.endpoint.tracker.tryReservePacket(bytes.len)) return false;
        var p = path.Packet{
            .len = bytes.len,
            .expires = std.Io.Clock.awake.now(io).nanoseconds + std.time.ns_per_s,
        };
        @memcpy(p.bytes[0..bytes.len], bytes);
        self.liveness_pending_pkt = p;
        self.endpoint.signalRelayWake();
        return true;
    }

    pub fn popControlPacket(self: *EphemeralRelayRoute) ?path.Packet {
        const p = self.liveness_pending_pkt orelse return null;
        self.liveness_pending_pkt = null;
        if (self.control_reserved_bytes < p.len) {
            self.endpoint.tracker.releasePacket(p.len);
        }
        return p;
    }

    pub fn clearControlPacket(self: *EphemeralRelayRoute) void {
        if (self.popControlPacket()) |_| {}
    }

    pub fn livenessConfig(l: *const ListenerEngine) liveness_mod.Config {
        return .{
            .quiet_ms = l.ephemeral_liveness_quiet_ms,
            .timeout_ms = l.ephemeral_liveness_timeout_ms,
        };
    }

    pub fn nextLivenessDeadlineNs(self: *const EphemeralRelayRoute, l: *const ListenerEngine) ?i96 {
        const pending_exp: ?i96 = if (self.liveness_pending_pkt) |cp| cp.expires else null;
        return self.liveness.nextDeadlineNs(self.last_activity_ns, pending_exp, livenessConfig(l));
    }

    pub fn confirmLivenessSentLocked(self: *EphemeralRelayRoute, tx: probe.Tx, sent_ns: i96, timeout_ns: i96) void {
        if (self.failed or self.relay_failed or self.revoked or self.detached or self.active != .relay) return;
        _ = self.liveness.confirmSent(tx, sent_ns, timeout_ns);
    }

    pub fn cancelQueuedLivenessLocked(self: *EphemeralRelayRoute, tx: probe.Tx) void {
        if (self.liveness.cancelQueued(tx)) {
            self.clearControlPacket();
            self.liveness_conn = null;
        }
    }

    pub fn resetLivenessLocked(self: *EphemeralRelayRoute) void {
        self.clearControlPacket();
        self.liveness.reset();
        self.liveness_conn = null;
    }

    pub fn enqueuePacket(self: *EphemeralRelayRoute, io: std.Io, bytes: []const u8) void {
        if (self.failed or self.relay_failed or self.revoked or self.detached or self.count == self.packets.len) return;
        if (!self.endpoint.tracker.tryReservePacket(bytes.len)) return;
        const p = &self.packets[(self.head + self.count) % self.packets.len];
        @memcpy(p.bytes[0..bytes.len], bytes);
        p.len = bytes.len;
        p.expires = std.Io.Clock.awake.now(io).nanoseconds + std.time.ns_per_s;
        self.count += 1;
        self.endpoint.signalRelayWake();
    }

    pub fn popPacket(self: *EphemeralRelayRoute) ?path.Packet {
        if (self.count == 0) return null;
        const p = self.packets[self.head];
        self.head = (self.head + 1) % self.packets.len;
        self.count -= 1;
        self.endpoint.tracker.releasePacket(p.len);
        return p;
    }

    pub fn clearPackets(self: *EphemeralRelayRoute) void {
        self.clearControlPacket();
        while (self.popPacket()) |_| {}
    }

    pub fn flushOutgoingLocked(self: *EphemeralRelayRoute, io: std.Io) usize {
        var buf: [2048]u8 = undefined;
        var count: usize = 0;
        while (self.dgram_pair.drainDatagram(&buf)) |pkt| {
            count += 1;
            // Ephemeral routes NEVER send on `l.port.socket` (zero UDP leakage).
            if (self.failed or self.revoked or self.detached) continue;
            if (self.active == .direct) {
                if (self.carrier) |car| {
                    _ = car.send(car.context, buf[0..pkt.len]);
                }
                continue;
            }
            if (self.relay_failed) continue;
            self.enqueuePacket(io, buf[0..pkt.len]);
        }
        return count;
    }
};

/// Authoritative inbound revocation + invite ALPN isolation predicate (caller holds `ep.mutex`).
/// - Ordinary routes (`ephemeral_route == null` or `invite_id == 0`): standard strict revocation check.
/// - Untargeted first-contact invites (`invite_id != 0`, `invite_repair_rev_seq == 0`):
///   strictly requires `peer_id == r.peer` and `alpn == r.inviteAlpn()`, plus non-revoked peer.
/// - Targeted revocation repair invites (`invite_id != 0`, `invite_repair_rev_seq != 0`):
///   strictly requires `peer_id == r.peer`, `alpn == r.inviteAlpn()`, and unchanged revocation
///   generation (`ep.isRepairRevocationGenerationValidLocked(peer_id, r.invite_repair_rev_seq)`),
///   permitting ONLY the repair ALPN without early `enrollPeer` while keeping all ordinary service
///   ALPNs strictly blocked and failing closed immediately on any subsequent `revokePeer`.
pub fn isInboundConnRevokedLocked(
    ep: *const EndpointState,
    peer_id: PeerId,
    started_rev_seq: u64,
    ephemeral_route: ?*const EphemeralRelayRoute,
    alpn: []const u8,
    origin: types.ConnectionOrigin,
    pre_link: bool,
    now_ns: i96,
) bool {
    if (ephemeral_route) |r| {
        if (r.isInviteRoute()) {
            if (r.invite_closed_atomic.load(.acquire) or r.isInviteExpired(now_ns)) return true;
            if (!peer_id.eql(r.peer) or !std.mem.eql(u8, alpn, r.inviteAlpn())) return true;
            if (r.invite_repair_rev_seq != 0) {
                return !ep.isRepairRevocationGenerationValidLocked(peer_id, r.invite_repair_rev_seq);
            }
        }
    }
    if (origin == .direct_window) {
        const dw = origin.direct_window;
        const pentry = ep.protocols.get(alpn) orelse return true;
        if (pentry.removed or pentry.generation != dw.protocol_generation) return true;
        const cur_rev = ep.currentRevokeSeqLocked(peer_id);
        const is_rev = cur_rev != null;
        if (!ep.direct_windows.isWindowValid(dw.window_id, peer_id, alpn, dw.protocol_generation, now_ns, is_rev, cur_rev)) {
            return true;
        }
        if (dw.targeted_repair) {
            return false;
        }
    }
    return if (pre_link)
        ep.isPreLinkInboundRevokedLocked(peer_id, started_rev_seq)
    else
        ep.isPeerOpRevokedLocked(peer_id, started_rev_seq);
}

/// Authoritative connection-level trust & invite-route/direct-window lifecycle fence (safe
/// to call from either the single-writer Reactor or synchronous `Connection` helpers; acquires
/// `ep.mutex` briefly and never acquires `l.mutex`).
pub fn connFenceError(ep: *EndpointState, cs: *const ConnectionState, now_ns: i96) ?anyerror {
    if (cs.revoked_atomic.load(.acquire)) return error.PeerRevoked;
    if (cs.ephemeral_route) |r| {
        if (r.isInviteRoute()) {
            if (!cs.peer_id.eql(r.peer) or !std.mem.eql(u8, cs.alpnSlice(), r.inviteAlpn())) {
                return error.PeerRevoked;
            }
            ep.mutex.lockUncancelable(ep.io);
            const rev_ok = if (r.invite_repair_rev_seq != 0)
                ep.isRepairRevocationGenerationValidLocked(cs.peer_id, r.invite_repair_rev_seq)
            else
                !ep.isPeerOpRevokedLocked(cs.peer_id, cs.started_rev_seq);
            ep.mutex.unlock(ep.io);
            if (!rev_ok) return error.PeerRevoked;
            if (r.invite_closed_atomic.load(.acquire) or r.isInviteExpired(now_ns)) {
                return error.ConnectionLost;
            }
            return null;
        }
    }
    if (cs.origin == .direct_window) {
        const dw = cs.origin.direct_window;
        ep.mutex.lockUncancelable(ep.io);
        const cur_rev = ep.currentRevokeSeqLocked(cs.peer_id);
        const is_rev = cur_rev != null;
        const pentry = ep.protocols.get(cs.alpnSlice());
        const gen_ok = (pentry != null and !pentry.?.removed and pentry.?.generation == dw.protocol_generation);
        const win_ok = gen_ok and ep.direct_windows.isWindowValid(
            dw.window_id,
            cs.peer_id,
            cs.alpnSlice(),
            dw.protocol_generation,
            now_ns,
            is_rev,
            cur_rev,
        );
        const second_revoked = if (dw.targeted_repair)
            (if (cur_rev) |cr| cr > cs.started_rev_seq else false)
        else
            ep.isPeerOpRevokedLocked(cs.peer_id, cs.started_rev_seq);
        ep.mutex.unlock(ep.io);
        if (second_revoked) return error.PeerRevoked;
        if (!win_ok or cs.isDirectWindowClosedOrExpired(now_ns)) return error.ConnectionLost;
        return null;
    }
    if (ep.isPeerOpRevoked(cs.peer_id, cs.started_rev_seq, null)) return error.PeerRevoked;
    return null;
}

pub fn closePendingForEphemeralLocked(ep: *EndpointState, l: *ListenerEngine, target: *EphemeralRelayRoute) void {
    ep.assertReactorWriter();
    var pi: usize = 0;
    while (pi < l.pending.items.len) {
        const p = l.pending.items[pi];
        if (p.ephemeral_route == target) {
            _ = l.pending.swapRemove(pi);
            ep.tracker.releaseHandshake(null);
            c.SSL_free(p.ssl);
            if (target.active_refs > 0) target.active_refs -= 1;
            target.release();
        } else {
            pi += 1;
        }
    }
}

pub fn findExistingEphemeralRouteLocked(
    l: *ListenerEngine,
    peer: PeerId,
    route_id: u64,
    wss_gen: u64,
) ?*EphemeralRelayRoute {
    if (wss_gen == 0) return null;
    for (l.ephemeral_routes.items) |r| {
        if (r.route_id == route_id and r.peer.eql(peer) and r.wss_gen == wss_gen and !r.relay_failed and !r.revoked and !r.failed and !r.detached) {
            return r;
        }
    }
    return null;
}

pub fn findOrCreateEphemeralRouteLocked(
    ep: *EndpointState,
    l: *ListenerEngine,
    peer: PeerId,
    route_id: u64,
    wss_gen: u64,
    logical: std.Io.net.IpAddress,
    now_ns: i96,
) error{ CapacityReached, ResourceExhausted, OutOfMemory, OpenSslError, InvalidConfig }!*EphemeralRelayRoute {
    ep.assertReactorWriter();
    // F2 invite route_ids live in a strictly disjoint namespace (bit 63 set) and may NEVER
    // be auto-created or looked up as ordinary contact routes.
    if (route_id == 0 or ws.isInviteRouteId(route_id)) return error.InvalidConfig;
    if (findExistingEphemeralRouteLocked(l, peer, route_id, wss_gen)) |existing| {
        if (existing.isInviteRoute()) return error.InvalidConfig;
        return existing;
    }

    const max_eph = @min(
        @as(usize, ep.limits.max_connections) + @as(usize, ep.limits.max_handshakes),
        max_ephemeral_routes_cap,
    );
    if (l.ephemeral_routes.items.len >= max_eph) {
        // Reclaim the oldest idle ORDINARY route (`!isInviteRoute()`, `active_refs == 0`)
        // before rejecting new dialers; active invite routes are governed solely by invite TTL/close.
        var oldest_idx: ?usize = null;
        var oldest_ns: i96 = std.math.maxInt(i96);
        for (l.ephemeral_routes.items, 0..) |cand, idx| {
            if (!cand.isInviteRoute() and cand.active_refs == 0 and !cand.ice_negotiating and cand.last_activity_ns < oldest_ns) {
                oldest_ns = cand.last_activity_ns;
                oldest_idx = idx;
            }
        }
        if (oldest_idx) |idx| {
            const victim = l.ephemeral_routes.swapRemove(idx);
            if (victim.ice_checks != null) detachEphemeralIceLocked(ep, victim, .address_changed);
            victim.stopProbing();
            victim.detached = true;
            victim.clearPackets();
            victim.releaseControlBudget();
            victim.release();
        } else {
            return error.CapacityReached;
        }
    }

    // Pre-reserve bounded 1-slot liveness control budget inside BudgetTracker so normal
    // data saturation cannot prevent probing this route; fails cleanly if total budget is insufficient.
    if (!ep.tracker.tryReservePacket(probe.size)) return error.ResourceExhausted;
    errdefer ep.tracker.releasePacket(probe.size);

    const alloc = ep.allocator();
    const r = try alloc.create(EphemeralRelayRoute);
    errdefer alloc.destroy(r);

    var dgram_pair = try openssl.DgramPair.init(64 * 1024);
    errdefer dgram_pair.deinit();

    const lssl = c.SSL_new_listener(l.server_ctx, 0) orelse return error.OpenSslError;
    errdefer c.SSL_free(lssl);

    // Ownership of `dgram_pair.ssl_bio` transfers to `lssl` (`dgram_pair.ssl_bio = null`).
    // On any error below (including `l.ephemeral_routes.append` OOM), LIFO `errdefer` runs in
    // exact reverse ownership order: `SSL_free(lssl)` -> `dgram_pair.deinit()` -> `alloc.destroy(r)` -> `releasePacket`.
    dgram_pair.attachToSsl(lssl);
    if (c.SSL_set_blocking_mode(lssl, 0) != 1) return error.OpenSslError;
    if (c.SSL_listen(lssl) != 1) return error.OpenSslError;

    const inherited_route = l.port.findRouteByPeer(peer);
    r.* = .{
        .refs = .init(1),
        .endpoint = ep,
        .peer = peer,
        .route_id = route_id,
        .wss_gen = wss_gen,
        .dgram_pair = dgram_pair,
        .listener_ssl = lssl,
        .logical = logical,
        .created_ns = now_ns,
        .last_activity_ns = now_ns,
        .ice_checks = if (inherited_route) |lr| lr.ice_checks else null,
        .ice_policy = if (inherited_route) |lr| lr.ice_policy else path.IcePolicy.loopback(.ip4),
        .control_reserved_bytes = probe.size,
    };

    try l.ephemeral_routes.append(alloc, r);
    return r;
}

/// Explicitly install an isolated F2 single-use invite pairing/repair route on the Host's
/// single stable `ListenerEngine` BEFORE transmitting `0x25 CTRL_INVITE_CLAIM_ACK(accept)`.
/// Never auto-created by incoming packets, never inherits ordinary contact routes or ICE/UDP,
/// and strictly fences inbound handshakes to `pairing_alpn` only.
pub fn createInviteEphemeralRouteLocked(
    ep: *EndpointState,
    l: *ListenerEngine,
    peer: PeerId,
    route_id: u64,
    wss_gen: u64,
    invite_id: u64,
    pairing_alpn: []const u8,
    repair_rev_seq: u64,
    invite_expires_ns: i96,
    logical: std.Io.net.IpAddress,
    now_ns: i96,
) error{ CapacityReached, ResourceExhausted, OutOfMemory, OpenSslError, InvalidConfig }!*EphemeralRelayRoute {
    ep.assertReactorWriter();
    if (invite_id == 0 or !ws.isInviteRouteId(route_id) or wss_gen == 0 or pairing_alpn.len == 0 or pairing_alpn.len > 64 or invite_expires_ns <= now_ns) {
        return error.InvalidConfig;
    }
    for (l.ephemeral_routes.items) |existing| {
        if (existing.invite_id == invite_id) return error.InvalidConfig;
        if (existing.route_id == route_id and existing.peer.eql(peer) and existing.wss_gen == wss_gen and !existing.detached) {
            return error.InvalidConfig;
        }
    }

    const max_eph = @min(
        @as(usize, ep.limits.max_connections) + @as(usize, ep.limits.max_handshakes),
        max_ephemeral_routes_cap,
    );
    if (l.ephemeral_routes.items.len >= max_eph) {
        var oldest_idx: ?usize = null;
        var oldest_ns: i96 = std.math.maxInt(i96);
        for (l.ephemeral_routes.items, 0..) |cand, idx| {
            if (!cand.isInviteRoute() and cand.active_refs == 0 and !cand.ice_negotiating and cand.last_activity_ns < oldest_ns) {
                oldest_ns = cand.last_activity_ns;
                oldest_idx = idx;
            }
        }
        if (oldest_idx) |idx| {
            const victim = l.ephemeral_routes.swapRemove(idx);
            if (victim.ice_checks != null) detachEphemeralIceLocked(ep, victim, .address_changed);
            victim.stopProbing();
            victim.detached = true;
            victim.clearPackets();
            victim.releaseControlBudget();
            victim.release();
        } else {
            return error.CapacityReached;
        }
    }

    if (!ep.tracker.tryReservePacket(probe.size)) return error.ResourceExhausted;
    errdefer ep.tracker.releasePacket(probe.size);

    const alloc = ep.allocator();
    const r = try alloc.create(EphemeralRelayRoute);
    errdefer alloc.destroy(r);

    var dgram_pair = try openssl.DgramPair.init(64 * 1024);
    errdefer dgram_pair.deinit();

    const lssl = c.SSL_new_listener(l.server_ctx, 0) orelse return error.OpenSslError;
    errdefer c.SSL_free(lssl);

    dgram_pair.attachToSsl(lssl);
    if (c.SSL_set_blocking_mode(lssl, 0) != 1) return error.OpenSslError;
    if (c.SSL_listen(lssl) != 1) return error.OpenSslError;

    r.* = .{
        .refs = .init(1),
        .endpoint = ep,
        .peer = peer,
        .route_id = route_id,
        .wss_gen = wss_gen,
        .dgram_pair = dgram_pair,
        .listener_ssl = lssl,
        .logical = logical,
        .created_ns = now_ns,
        .last_activity_ns = now_ns,
        .ice_checks = null,
        .auto = null,
        .active = .relay,
        .control_reserved_bytes = probe.size,
        .invite_id = invite_id,
        .invite_alpn_len = @intCast(pairing_alpn.len),
        .invite_repair_rev_seq = repair_rev_seq,
        .invite_expires_ns = invite_expires_ns,
    };
    @memcpy(r.invite_alpn_buf[0..pairing_alpn.len], pairing_alpn);

    try l.ephemeral_routes.append(alloc, r);
    return r;
}

/// Immediately detach and close ONLY the ephemeral invite route matching `invite_id`,
/// closing its pending handshakes and established pairing connections with `term_err` while
/// leaving all ordinary contact routes and sibling invites completely untouched.
/// Caller MUST release the returned `*EphemeralRelayRoute` (if non-null) after unlocking `l.mutex`.
pub fn teardownInviteEphemeralRouteLocked(
    ep: *EndpointState,
    l: *ListenerEngine,
    invite_id: u64,
    term_err: anyerror,
) ?*EphemeralRelayRoute {
    ep.assertReactorWriter();
    if (invite_id == 0) return null;
    for (l.ephemeral_routes.items, 0..) |r, idx| {
        if (r.invite_id != invite_id) continue;
        _ = l.ephemeral_routes.swapRemove(idx);
        r.stopProbing();
        r.markInviteClosed();
        r.detached = true;
        r.failed = true;
        if (term_err == error.PeerRevoked) r.revoked = true;
        r.clearPackets();
        r.releaseControlBudget();
        closePendingForEphemeralLocked(ep, l, r);
        for (l.connections.items) |conn| {
            if (conn.ephemeral_route == r) {
                conn.lost.store(true, .release);
                if (term_err == error.PeerRevoked) conn.revoked_atomic.store(true, .release);
                conn.closeLocked(term_err, false);
            }
        }
        l.io_progress_seq +%= 1;
        l.cond.broadcast(ep.io);
        ep.reactor_wake.signal();
        return r;
    }
    return null;
}

/// Bounded list of expired/torn-down F2 invite routes collected under `l.mutex` so
/// `stepListenerLocked` can purge unclaimed `accept_queue` connections and drop the final
/// route reference strictly AFTER unlocking `l.mutex` (preserving `l.mutex -> ep.mutex` order).
pub const TornInviteList = struct {
    items: [16]*EphemeralRelayRoute = undefined,
    len: usize = 0,

    pub fn push(self: *TornInviteList, r: *EphemeralRelayRoute) bool {
        if (self.len >= self.items.len) return false;
        self.items[self.len] = r;
        self.len += 1;
        return true;
    }
};

/// Immediately purge any unpublished connections bound to a closed/expired F2 invite route
/// from all protocol `accept_queue`s, `ep.all_connections`, AND any un-drained `EventRing`
/// completion entries (called on the Reactor writer strictly outside `l.mutex`). Guarantees
/// zero post-close/post-expiry handle or byte escape and prompt reclamation of `ConnectionState`,
/// `StreamState`, `EventBuffer`, and `EphemeralRelayRoute`.
pub fn purgeUnclaimedInviteConnectionsOnWriter(ep: *EndpointState, r: *EphemeralRelayRoute, term_err: anyerror) void {
    ep.assertReactorWriter();
    if (ep.async_state_atomic.load(.acquire)) |as| {
        as.scrubInviteRouteEventsOnReactor(ep, r, term_err);
    }
    while (true) {
        var batch: [16]*ConnectionState = undefined;
        var drops: [16]u8 = undefined;
        var batch_len: usize = 0;

        ep.mutex.lockUncancelable(ep.io);
        var proto_it = ep.protocols.valueIterator();
        outer: while (proto_it.next()) |pptr| {
            const p = pptr.*;
            var i: usize = 0;
            while (i < p.accept_queue.items.len) {
                const queued = p.accept_queue.items[i];
                if (queued.ephemeral_route == r) {
                    const dropped = p.accept_queue.orderedRemove(i);
                    dropped.lost.store(true, .release);
                    var ref_drops: u8 = 1; // accept_queue ref
                    for (ep.all_connections.items, 0..) |ac, ai| {
                        if (ac == dropped) {
                            _ = ep.all_connections.swapRemove(ai);
                            ref_drops += 1; // all_connections ref
                            break;
                        }
                    }
                    batch[batch_len] = dropped;
                    drops[batch_len] = ref_drops;
                    batch_len += 1;
                    if (batch_len == batch.len) break :outer;
                } else {
                    i += 1;
                }
            }
        }
        if (batch_len > 0) ep.cond.broadcast(ep.io);
        ep.mutex.unlock(ep.io);

        if (batch_len == 0) break;
        for (batch[0..batch_len], drops[0..batch_len]) |conn, ref_drops| {
            if (!conn.closed_atomic.load(.acquire)) {
                connection_mod.closeStateOnWriter(ep, conn);
            }
            var d: u8 = 0;
            while (d < ref_drops) : (d += 1) conn.release();
        }
    }
}

pub fn handleEphemeralProbeLocked(l: *ListenerEngine, r: *EphemeralRelayRoute, data: []const u8, now_ns: i96) void {
    if (r.liveness.phase == .idle) return;
    for (l.connections.items) |conn| {
        if (conn.closed or conn.ephemeral_route != r) continue;
        const keys = conn.probeKeys() orelse continue;
        const msg = probe.verify(data, keys.receive) orelse continue;
        if (msg.kind == .success and r.liveness.verifyReply(msg.tx)) {
            r.clearControlPacket();
            r.liveness_conn = null;
            r.last_activity_ns = now_ns;
            return;
        }
    }
}

///   and `ephemeral_liveness_timeout_ms` (decoupled from `dial_timeout_ms`), starting the
///   reply timeout ONLY after `runRelayLink` confirms actual WSS transmission so local
///   budget pressure or queue expiry never causes false disconnects of healthy idle streams.
pub fn tickEphemeralRoutesLocked(
    ep: *EndpointState,
    l: *ListenerEngine,
    now_ns: i96,
    torn_invites: ?*TornInviteList,
) bool {
    const idle_ttl_ns: i96 = @as(i96, l.ephemeral_idle_ttl_ms) * std.time.ns_per_ms;
    const max_unconnected_ns: i96 = @as(i96, ep.limits.dial_timeout_ms) * std.time.ns_per_ms;
    const liveness_cfg = EphemeralRelayRoute.livenessConfig(l);
    var did_work = false;

    var i: usize = 0;
    while (i < l.ephemeral_routes.items.len) {
        const r = l.ephemeral_routes.items[i];
        const is_inv = r.isInviteRoute();
        var stale_or_bad = !r.isAliveForGen(l.active_relay_gen) or (is_inv and r.isInviteExpired(now_ns));
        // F2 invite routes are governed solely by their explicit invite TTL / close lifecycle —
        // NEVER evicted early by ordinary idle TTL (`2s`) or unconnected handshake timeout.
        const idle_expired = !is_inv and r.active_refs == 0 and !r.ice_negotiating and (now_ns - r.last_activity_ns) >= idle_ttl_ns;
        const unconnected_expired = !is_inv and r.active_refs == 0 and !r.ice_negotiating and !r.ever_connected and (now_ns - r.created_ns) >= max_unconnected_ns;

        // Relay liveness probes ONLY run while this ephemeral route's active path is `.relay`
        // and Relay is healthy. When `.direct` is active, direct ICE path probes monitor liveness
        // exclusively over the ICE carrier without cross-talking with Relay.
        if (!stale_or_bad and r.active == .relay and !r.relay_failed and r.active_refs > 0) {
            // Find a live connection on `r` with valid TLS exporter keys to drive liveness.
            var live_conn: ?*ConnectionState = null;
            var live_keys: ?*const ProbeKeys = null;
            if (r.liveness_conn) |preferred| {
                if (!preferred.closed and preferred.ephemeral_route == r) {
                    if (preferred.probeKeys()) |k| {
                        live_conn = preferred;
                        live_keys = k;
                    }
                }
            }
            if (live_keys == null) {
                for (l.connections.items) |conn| {
                    if (conn.closed or conn.ephemeral_route != r) continue;
                    if (conn.probeKeys()) |k| {
                        live_conn = conn;
                        live_keys = k;
                        break;
                    }
                }
            }
            const pending_exp: ?i96 = if (r.liveness_pending_pkt) |p| p.expires else null;
            switch (r.liveness.tick(now_ns, r.last_activity_ns, live_keys != null, pending_exp, liveness_cfg)) {
                .wait => {},
                .send_initial => {
                    const keys = live_keys.?;
                    var tx: probe.Tx = undefined;
                    ep.io.random(&tx);
                    var pkt: [probe.size]u8 = undefined;
                    probe.request(&pkt, tx, keys.send);
                    // Only transition to `.queued` if BudgetTracker admits the control packet.
                    // Under local queue saturation we stay `.idle` and retry later (zero false close).
                    if (r.enqueueControlPacket(ep.io, &pkt)) {
                        r.liveness.onInitialQueued(tx);
                        r.liveness_conn = live_conn;
                        did_work = true;
                    } else {
                        r.liveness.onEnqueueRejected(now_ns, liveness_cfg);
                    }
                },
                .expired_queued => {
                    r.clearControlPacket();
                    r.liveness_conn = null;
                    did_work = true;
                },
                .send_retry => {
                    const keys = live_keys.?;
                    var pkt: [probe.size]u8 = undefined;
                    probe.request(&pkt, r.liveness.tx, keys.send);
                    if (r.enqueueControlPacket(ep.io, &pkt)) {
                        r.liveness.onRetryQueued();
                        did_work = true;
                    } else {
                        r.liveness.onEnqueueRejected(now_ns, liveness_cfg);
                    }
                },
                .dead_timeout => {
                    r.failed = true;
                    stale_or_bad = true;
                    did_work = true;
                },
            }
        }

        if (stale_or_bad or idle_expired or unconnected_expired) {
            did_work = true;
            _ = l.ephemeral_routes.swapRemove(i);
            if (r.ice_checks != null) {
                r.ice_epoch +%= 1;
                detachEphemeralIceLocked(ep, r, .address_changed);
            }
            r.stopProbing();
            if (is_inv) r.markInviteClosed();
            r.detached = true;
            if (stale_or_bad) {
                r.failed = true;
                r.clearPackets();
                r.releaseControlBudget();
                closePendingForEphemeralLocked(ep, l, r);
                const err_code: anyerror = if (r.revoked) error.PeerRevoked else error.ConnectionLost;
                for (l.connections.items) |conn| {
                    if (conn.ephemeral_route == r) {
                        if (is_inv) conn.lost.store(true, .release);
                        conn.closeLocked(err_code, false);
                    }
                }
            } else {
                r.clearPackets();
                r.releaseControlBudget();
            }
            if (is_inv) {
                if (torn_invites) |tl| {
                    if (!tl.push(r)) r.release();
                } else {
                    r.release();
                }
            } else {
                r.release();
            }
        } else {
            i += 1;
        }
    }
    return did_work;
}

pub fn ephemeralIceAgent(r: *const EphemeralRelayRoute) ?*ice.Agent {
    if (!ice.enabled) return null;
    const raw = r.ice_agent orelse return null;
    return @ptrCast(@alignCast(raw));
}

pub fn detachEphemeralIceLocked(ep: *EndpointState, r: *EphemeralRelayRoute, reason: adaptive.Reason) void {
    if (!ice.enabled) return;
    const agent = ephemeralIceAgent(r) orelse return;
    agent.invalidate();
    r.ice_agent = null;
    r.carrier = null;
    r.stopProbing();
    r.choose(.relay, reason);
    r.last_activity_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    const retired = &ep.ice_retired;
    agent.next = retired.load(.acquire);
    while (retired.cmpxchgWeak(agent.next, agent, .acq_rel, .acquire)) |prev| agent.next = prev;
}

pub fn receiveEphemeralDirectLocked(ep: *EndpointState, l: *ListenerEngine, r: *EphemeralRelayRoute, data: []const u8, now_ns: i96) void {
    if (!probe.isProbe(data)) {
        if (r.receiveDirect(now_ns)) {
            r.last_activity_ns = now_ns;
            _ = r.dgram_pair.injectDatagram(data, r.logical) catch {};
        }
        return;
    }
    if (r.revoked or r.failed or r.detached) return;
    const state = if (r.auto) |*a| a else return;
    for (l.connections.items) |conn| {
        if (conn.closed or conn.ephemeral_route != r) continue;
        const keys = conn.probeKeys() orelse continue;
        const message = probe.verify(data, keys.receive) orelse continue;
        switch (message.kind) {
            .request => {
                if (!state.handleRequest(now_ns)) return;
                var buf: [probe.size]u8 = undefined;
                probe.success(&buf, message.tx, keys.send, r.logical);
                if (r.carrier) |car| _ = car.send(car.context, &buf);
            },
            .success => {
                if (state.reply(now_ns, message.tx, &ep.tracker) and r.active == .relay) {
                    r.resetLivenessLocked();
                    r.choose(.direct, .direct_validated);
                }
            },
        }
        return;
    }
}

pub const IceTickResult = struct {
    did_work: bool = false,
    hit_burst_cap: bool = false,
};

pub fn tickEphemeralIceLocked(ep: *EndpointState, l: *ListenerEngine, now_ns: i96) IceTickResult {
    var out: IceTickResult = .{};
    if (l.ephemeral_routes.items.len == 0 or ep.isClosing()) return out;
    for (l.ephemeral_routes.items) |r| {
        if (r.revoked or r.failed or r.detached) continue;
        if (ice.enabled and r.ice_checks != null and r.carrier != null) {
            if (ephemeralIceAgent(r)) |agent| {
                if (!agent.isPolicyValid()) {
                    out.did_work = true;
                    r.ice_epoch +%= 1;
                    detachEphemeralIceLocked(ep, r, .address_changed);
                    if (r.relay_failed) {
                        r.failed = true;
                        for (l.connections.items) |conn| {
                            if (!conn.closed and conn.ephemeral_route == r) conn.closeLocked(error.ConnectionLost, false);
                        }
                        continue;
                    }
                }
            }
        }
        if (r.carrier) |carrier| {
            var buffer: [2048]u8 = undefined;
            var drained: usize = 0;
            while (drained < 32) : (drained += 1) {
                const len = carrier.receive(carrier.context, &buffer) orelse break;
                out.did_work = true;
                if (len == 0 or len > buffer.len) continue;
                receiveEphemeralDirectLocked(ep, l, r, buffer[0..len], now_ns);
            }
            if (drained == 32) out.hit_burst_cap = true;
        }
        const state = if (r.auto) |*a| a else continue;
        if (state.challenge == null and now_ns < state.next) continue;
        const action = state.tick(now_ns, r.active == .direct, &ep.tracker);
        switch (action) {
            .wait => continue,
            .fallback => {
                out.did_work = true;
                r.choose(.relay, .direct_timeout);
                r.last_activity_ns = now_ns;
                const d = path_decision.decideDirectLoss(.{
                    .is_ice_route = r.ice_checks != null,
                    .relay_unavailable = r.relay_failed,
                    .detach_ice_always = false,
                });
                if (d.detach_ice) {
                    r.ice_epoch +%= 1;
                    detachEphemeralIceLocked(ep, r, .direct_timeout);
                }
                if (d.close_connections) {
                    r.failed = true;
                    for (l.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == r) conn.closeLocked(error.ConnectionLost, false);
                    }
                }
            },
            .send => {
                const conns = l.connections.items;
                var sent = false;
                var send_failed = false;
                if (conns.len > 0) {
                    if (state.misses > 0) r.probe_cursor +%= 1;
                    const start_idx = r.probe_cursor % conns.len;
                    for (0..conns.len) |offset| {
                        const idx = (start_idx + offset) % conns.len;
                        const conn = conns[idx];
                        if (conn.closed or conn.ephemeral_route != r) continue;
                        const keys = conn.probeKeys() orelse continue;
                        var tx: probe.Tx = undefined;
                        ep.io.random(&tx);
                        if (!state.start(now_ns, tx, &ep.tracker)) break;
                        var packet: [probe.size]u8 = undefined;
                        probe.request(&packet, tx, keys.send);
                        const send_ok = if (r.carrier) |car| car.send(car.context, &packet) else false;
                        if (!send_ok) {
                            send_failed = true;
                            out.did_work = true;
                            switch (state.onSendFailed(now_ns, r.active == .direct, &ep.tracker)) {
                                .retry_later => {},
                                .fallback_local_unavailable => {
                                    r.choose(.relay, .address_changed);
                                    r.last_activity_ns = now_ns;
                                    const d = path_decision.decideDirectLoss(.{
                                        .is_ice_route = r.ice_checks != null,
                                        .relay_unavailable = r.relay_failed,
                                        .detach_ice_always = true,
                                    });
                                    if (d.detach_ice) {
                                        r.ice_epoch +%= 1;
                                        detachEphemeralIceLocked(ep, r, .address_changed);
                                    }
                                    if (d.close_connections) {
                                        r.failed = true;
                                        for (l.connections.items) |c_item| {
                                            if (!c_item.closed and c_item.ephemeral_route == r) {
                                                c_item.closeLocked(error.ConnectionLost, false);
                                            }
                                        }
                                    }
                                },
                            }
                            break;
                        }
                        state.onSendSucceeded();
                        r.probe_cursor = idx;
                        sent = true;
                        out.did_work = true;
                        break;
                    }
                }
                if (!sent and !send_failed and state.challenge == null) {
                    state.deferIdle(now_ns);
                }
            },
        }
    }
    return out;
}
