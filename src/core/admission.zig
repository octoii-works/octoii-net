// Protocol ALPN registration, generation fencing, accept queue waiting, and off-Reactor admission.
const std = @import("std");
const identity = @import("../identity.zig");
const path = @import("../routing/path.zig");
const cmd = @import("../runtime/cmd.zig");
const openssl = @import("../transport/openssl.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const ephemeral = @import("ephemeral.zig");
const endpoint_state = @import("endpoint_state.zig");
const connection_mod = @import("connection.zig");
const c = openssl.c;
const PeerId = identity.PeerId;
const IoOptions = types.IoOptions;
const AcceptError = types.AcceptError;
const ProtocolConfig = endpoint_state.ProtocolConfig;
const ProtocolEntry = endpoint_state.ProtocolEntry;
const InboundAdmissionSlot = engines.InboundAdmissionSlot;
const EndpointState = endpoint_state.EndpointState;
const ListenerEngine = engines.ListenerEngine;
const closeAndFreeQuicSsl = engines.closeAndFreeQuicSsl;
const EphemeralRelayRoute = ephemeral.EphemeralRelayRoute;
const max_ephemeral_routes_cap = ephemeral.max_ephemeral_routes_cap;
const detachEphemeralIceLocked = ephemeral.detachEphemeralIceLocked;
const Connection = connection_mod.Connection;
const ConnectionState = connection_mod.ConnectionState;

fn closeRawSslViaReactor(ep: *EndpointState, l: *ListenerEngine, ssl: *c.SSL) void {
    const CloseSslOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        l: *ListenerEngine,
        ssl: *c.SSL,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @fieldParentPtr("node", node);
            op.ep.assertReactorWriter();
            op.l.mutex.lockUncancelable(op.ep.io);
            closeAndFreeQuicSsl(op.ssl, .{ .listener = op.l }, op.ep.io);
            op.l.mutex.unlock(op.ep.io);
        }
    };
    var op = CloseSslOp{
        .node = .{ .exec = CloseSslOp.exec },
        .ep = ep,
        .l = l,
        .ssl = ssl,
    };
    if (!ep.submitReactorCmd(&op.node)) {
        // Reactor has already exited and left `writer_guard`; safe to free directly.
        l.mutex.lockUncancelable(ep.io);
        closeAndFreeQuicSsl(ssl, .{ .listener = l }, ep.io);
        l.mutex.unlock(ep.io);
    }
}

fn closeConnViaReactor(ep: *EndpointState, conn: *ConnectionState, term_err: anyerror, rapid: bool, detach_streams: bool) void {
    const CloseConnOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        conn: *ConnectionState,
        term_err: anyerror,
        rapid: bool,
        detach_streams: bool,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @fieldParentPtr("node", node);
            op.ep.assertReactorWriter();
            const m = op.conn.owner.mutex();
            m.lockUncancelable(op.ep.io);
            op.conn.closeLocked(op.term_err, op.rapid);
            if (op.detach_streams) op.conn.detachStreamsLocked();
            m.unlock(op.ep.io);
        }
    };
    var op = CloseConnOp{
        .node = .{ .exec = CloseConnOp.exec },
        .ep = ep,
        .conn = conn,
        .term_err = term_err,
        .rapid = rapid,
        .detach_streams = detach_streams,
    };
    if (!ep.submitReactorCmd(&op.node)) {
        if (!ep.writer_guard.isActive()) {
            const m = conn.owner.mutex();
            m.lockUncancelable(ep.io);
            conn.closeLocked(term_err, rapid);
            if (detach_streams) conn.detachStreamsLocked();
            m.unlock(ep.io);
        }
    }
}

/// Atomically detach any active ICE carrier serving live connections of `alpn`
/// back to authenticated Relay when policy forbids direct ICE for `alpn`.
/// Strict lock order: `client_init_mutex -> engine.mutex -> st.mutex` (zero alloc).
/// Already-established connections remain alive over authenticated Relay.
fn detachActiveIceForDisallowedProtocol(self: *EndpointState, alpn: []const u8) void {
    defer self.drainIce();
    const DetachIceOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        alpn: []const u8,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @fieldParentPtr("node", node);
            op.ep.assertReactorWriter();
            detachActiveIceForDisallowedProtocolOnWriter(op.ep, op.alpn);
        }
    };
    var op = DetachIceOp{
        .node = .{ .exec = DetachIceOp.exec },
        .ep = self,
        .alpn = alpn,
    };
    if (!self.submitReactorCmd(&op.node)) {
        if (!self.writer_guard.isActive()) {
            detachActiveIceForDisallowedProtocolOnWriter(self, alpn);
        }
    }
}

fn detachActiveIceForDisallowedProtocolOnWriter(self: *EndpointState, alpn: []const u8) void {
    self.assertReactorWriter();
    self.client_init_mutex.lockUncancelable(self.io);
    defer self.client_init_mutex.unlock(self.io);
    const session = self.relay_session orelse return;
    inline for (.{ session.listener, session.client }) |maybe_engine| {
        if (maybe_engine) |engine| {
            engine.mutex.lockUncancelable(self.io);
            defer engine.mutex.unlock(self.io);
            var close_static_routes: [64]*path.Route = undefined;
            var close_static_len: usize = 0;
            var close_eph_routes: [max_ephemeral_routes_cap]*EphemeralRelayRoute = undefined;
            var close_eph_len: usize = 0;

            self.mutex.lockUncancelable(self.io);
            const disallowed = !self.isProtocolDirectIceAllowedLocked(alpn);
            if (disallowed) {
                for (engine.port.routes) |route| {
                    if (route.ice_checks == null) continue;
                    var serves_alpn = false;
                    for (engine.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == null and conn.peer_id.eql(route.peer) and std.mem.eql(u8, conn.alpnSlice(), alpn)) {
                            serves_alpn = true;
                            break;
                        }
                    }
                    if (serves_alpn) {
                        route.ice_epoch +%= 1;
                        self.detachRouteIceLocked(route, .address_changed);
                        if (route.failed or route.direct_relay_lost) {
                            route.direct_relay_lost = false;
                            if (close_static_len < close_static_routes.len) {
                                close_static_routes[close_static_len] = route;
                                close_static_len += 1;
                            }
                        }
                    }
                }
                if (@TypeOf(engine) == *ListenerEngine) {
                    for (engine.ephemeral_routes.items) |r| {
                        if (r.ice_checks == null or r.revoked or r.failed or r.detached) continue;
                        var serves_alpn = false;
                        for (engine.connections.items) |conn| {
                            if (!conn.closed and conn.ephemeral_route == r and std.mem.eql(u8, conn.alpnSlice(), alpn)) {
                                serves_alpn = true;
                                break;
                            }
                        }
                        if (serves_alpn) {
                            r.ice_epoch +%= 1;
                            detachEphemeralIceLocked(self, r, .address_changed);
                            if (r.relay_failed) {
                                r.failed = true;
                                if (close_eph_len < close_eph_routes.len) {
                                    close_eph_routes[close_eph_len] = r;
                                    close_eph_len += 1;
                                }
                            }
                        }
                    }
                }
            }
            self.mutex.unlock(self.io);

            for (close_static_routes[0..close_static_len]) |route| {
                for (engine.connections.items) |conn| {
                    if (!conn.closed and conn.ephemeral_route == null and conn.peer_id.eql(route.peer)) {
                        conn.closeLocked(error.ConnectionLost, false);
                    }
                }
            }
            if (@TypeOf(engine) == *ListenerEngine) {
                for (close_eph_routes[0..close_eph_len]) |r| {
                    for (engine.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == r) {
                            conn.closeLocked(error.ConnectionLost, false);
                        }
                    }
                }
            }
            if (disallowed) engine.cond.broadcast(self.io);
        }
    }
}

fn drainDetachedAcceptQueue(st: *EndpointState, detached: *std.ArrayListUnmanaged(*ConnectionState)) void {
    for (detached.items) |conn| {
        closeConnViaReactor(st, conn, error.ConnectionClosed, true, true);
        if (st.unregisterConnection(conn)) conn.release();
        conn.release();
    }
    detached.deinit(st.allocator());
}

/// RFC 0001 §2 & RFC 0004 §1: Register or update an application protocol (ALPN) with its
/// own independent admission policy and optional handler callback.
///
/// If updating an existing protocol sets `allow_direct_ice = false`, new/in-flight ICE
/// admissions and `negotiateIce` installs for `alpn` are atomically rejected under
/// `ep.mutex`, and any active ICE carrier serving live connections of `alpn` is detached
/// back to authenticated Relay (without closing already-established connections).
pub fn registerProtocol(st: *EndpointState, alpn: []const u8, protocol: ProtocolConfig) error{ InvalidAlpn, EndpointClosed, OutOfMemory }!void {
    try identity.validateAlpn(alpn);
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();

    var detached: std.ArrayListUnmanaged(*ConnectionState) = .empty;
    {
        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;

        const alloc = st.allocator();
        if (st.protocols.get(alpn)) |existing| {
            existing.config = protocol;
            existing.removed = false;
            existing.generation +%= 1;
            detached = existing.accept_queue;
            existing.accept_queue = .empty;
            st.cond.broadcast(st.io);
        } else {
            const owned_alpn = try alloc.dupe(u8, alpn);
            errdefer alloc.free(owned_alpn);
            const entry = try alloc.create(ProtocolEntry);
            errdefer alloc.destroy(entry);
            entry.* = .{
                .alpn = owned_alpn,
                .config = protocol,
            };
            try st.protocols.put(alloc, owned_alpn, entry);
        }
    }

    if (detached.items.len > 0 or detached.capacity > 0) {
        drainDetachedAcceptQueue(st, &detached);
    }

    // An outbound-only ALPN can already have a direct route before first registration.
    if (!protocol.allow_direct_ice) {
        detachActiveIceForDisallowedProtocol(st, alpn);
    }
}

pub fn unregisterProtocol(st: *EndpointState, alpn: []const u8) void {
    if (!st.beginOp()) return;
    defer st.endOp();

    var removed_any = false;
    var detached: std.ArrayListUnmanaged(*ConnectionState) = .empty;
    {
        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.protocols.get(alpn)) |entry| {
            if (!entry.removed or entry.accept_queue.items.len > 0) {
                entry.removed = true;
                entry.generation +%= 1;
                detached = entry.accept_queue;
                entry.accept_queue = .empty;
                removed_any = true;
                st.cond.broadcast(st.io);
                st.reactor_wake.signal();
            }
        }
    }
    if (detached.items.len > 0 or detached.capacity > 0) {
        drainDetachedAcceptQueue(st, &detached);
    }
    if (removed_any) {
        detachActiveIceForDisallowedProtocol(st, alpn);
    }
}

pub fn acceptConnectionWithOptions(st: *EndpointState, alpn: []const u8, opts: IoOptions) AcceptError!Connection {
    try identity.validateAlpn(alpn);
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();

    const deadline_ns: ?i96 = if (opts.timeout_ms) |ms|
        std.Io.Clock.awake.now(st.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
    else
        null;

    st.mutex.lockUncancelable(st.io);
    defer st.mutex.unlock(st.io);

    const initial_entry = st.protocols.get(alpn) orelse return error.ProtocolNotRegistered;
    if (initial_entry.removed) return error.ProtocolNotRegistered;
    const expected_gen = initial_entry.generation;

    while (true) {
        if (st.isClosing()) return error.EndpointClosed;
        if (opts.cancel) |tok| {
            if (tok.isCanceled()) return error.Canceled;
        }
        st.io.checkCancel() catch return error.Canceled;

        const entry = st.protocols.get(alpn) orelse return error.ProtocolNotRegistered;
        if (entry.removed or entry.generation != expected_gen) return error.ProtocolNotRegistered;

        if (entry.accept_queue.items.len > 0) {
            const conn = entry.accept_queue.orderedRemove(0);
            // A restored WSS registration or revocation (even across re-enrollment) must not
            // publish an old pre-revocation or already-closed connection from the accept queue.
            const revoked = st.isPeerOpRevokedLocked(conn.peer_id, conn.started_rev_seq);
            if (revoked or conn.lost.load(.acquire) or conn.closed_atomic.load(.acquire)) {
                st.mutex.unlock(st.io);
                closeConnViaReactor(st, conn, if (revoked) error.PeerRevoked else error.ConnectionLost, true, true);
                if (st.unregisterConnection(conn)) conn.release();
                conn.release();
                st.mutex.lockUncancelable(st.io);
                continue;
            }
            conn.published = true;
            // Queue's ref transfers directly to the returned `Connection` handle!
            return .{ .state = conn };
        }

        if (deadline_ns) |dl| {
            const now = std.Io.Clock.awake.now(st.io).nanoseconds;
            if (now >= dl) return error.DeadlineExceeded;
        }
        _ = try st.cond.waitCancelable(st.io, &st.mutex, deadline_ns, opts.cancel, null, &st.reactor_wake, &st.sync_wait_timeouts);
    }
}

pub const ReadyInbound = struct {
    started_at_ns: i96,
    started_rev_seq: u64,
    ssl: *c.SSL,
    peer_id: PeerId,
    slot: *InboundAdmissionSlot,
    ephemeral_route: ?*EphemeralRelayRoute,
    alpn_buf: [255]u8,
    alpn_len: u8,
};

pub fn rejectUnspawnedInbound(ep: *EndpointState, l: *ListenerEngine, item: ReadyInbound) void {
    ep.mutex.lockUncancelable(ep.io);
    ep.releaseInboundSlotLocked(item.slot);
    ep.mutex.unlock(ep.io);

    l.mutex.lockUncancelable(ep.io);
    closeAndFreeQuicSsl(item.ssl, .{ .listener = l }, ep.io);
    if (item.ephemeral_route) |r| {
        if (r.active_refs > 0) r.active_refs -= 1;
    }
    l.mutex.unlock(ep.io);

    ep.tracker.releaseHandshake(null);
    if (item.ephemeral_route) |r| r.release();
}

pub fn completeInboundAdmission(ep: *EndpointState, ssl: *c.SSL, peer_id: PeerId, alpn: []const u8, started_at_ns: i96, started_rev_seq: u64, slot: *InboundAdmissionSlot, ephemeral_route: ?*EphemeralRelayRoute) void {
    const l = ep.listener orelse {
        ep.mutex.lockUncancelable(ep.io);
        ep.releaseInboundSlotLocked(slot);
        ep.mutex.unlock(ep.io);
        ep.tracker.releaseHandshake(null);
        c.SSL_free(ssl);
        if (ephemeral_route) |r| r.release();
        return;
    };

    // LIFO defer order: `slot_held` releases `InboundAdmissionSlot` FIRST,
    // THEN `hs_held` releases the handshake slot, THEN `eph_held` releases any
    // untransferred ephemeral route ref (after `ssl` has already been freed).
    var eph_held = (ephemeral_route != null);
    defer if (eph_held) {
        if (ephemeral_route) |r| {
            l.mutex.lockUncancelable(ep.io);
            if (r.active_refs > 0) r.active_refs -= 1;
            l.mutex.unlock(ep.io);
            r.release();
        }
    };

    var hs_held = true;
    defer if (hs_held) ep.tracker.releaseHandshake(null);

    var slot_held = true;
    defer if (slot_held) {
        ep.mutex.lockUncancelable(ep.io);
        ep.releaseInboundSlotLocked(slot);
        slot_held = false;
        ep.mutex.unlock(ep.io);
    };

    if (!ep.beginOp()) {
        closeRawSslViaReactor(ep, l, ssl);
        return;
    }
    defer ep.endOp();

    // The listener may acquire ep.mutex from its ALPN callback. Drop
    // ep.mutex before freeing a rejected connection under the listener lock.
    const PolicySnap = struct {
        config: ProtocolConfig,
        generation: u64,
    };
    const policy: ?PolicySnap = blk: {
        ep.mutex.lockUncancelable(ep.io);
        defer ep.mutex.unlock(ep.io);
        if (ep.isClosing()) break :blk null;
        if (slot.op.revoked or ep.isPeerOpRevokedLocked(peer_id, started_rev_seq)) break :blk null;
        const entry = ep.protocols.get(alpn) orelse break :blk null;
        if (entry.removed) break :blk null;
        break :blk .{ .config = entry.config, .generation = entry.generation };
    };
    const policy_snap = policy orelse {
        closeRawSslViaReactor(ep, l, ssl);
        return;
    };
    const proto_cfg = policy_snap.config;
    const policy_gen = policy_snap.generation;

    // Invoke application admission callback outside all SDK locks.
    const start_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    const decision = proto_cfg.admission_fn(proto_cfg.admission_ctx, peer_id, alpn);
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(ep.io).nanoseconds - start_ns, std.time.ns_per_ms);

    // Fail closed on denial, timeout, shutdown, or revocation race (RFC 0001 §2, §4).
    if (decision != .admit or
        elapsed_ms > ep.limits.admission_timeout_ms or
        ep.isClosing() or
        ep.isPeerOpRevoked(peer_id, started_rev_seq, &slot.op))
    {
        closeRawSslViaReactor(ep, l, ssl);
        return;
    }

    // Reserve connection budget BEFORE publishing.
    ep.tracker.reserveConnection(ep.backing_allocator, peer_id) catch {
        closeRawSslViaReactor(ep, l, ssl);
        return;
    };

    const alloc = ep.allocator();
    const conn = alloc.create(ConnectionState) catch {
        ep.tracker.releaseConnection(peer_id);
        closeRawSslViaReactor(ep, l, ssl);
        return;
    };
    // 1 ref for `ep.all_connections` + 1 ref for either `handler` or `accept_queue`.
    conn.* = .{
        .refs = .init(2),
        .endpoint = ep,
        .owner = .{ .listener = l },
        .ssl = ssl,
        .peer_id = peer_id,
        .alpn_len = @intCast(alpn.len),
        .started_rev_seq = started_rev_seq,
        .ephemeral_route = ephemeral_route,
        .ephemeral_active_counted = (ephemeral_route != null),
    };
    eph_held = false;
    @memcpy(conn.alpn_buf[0..alpn.len], alpn);

    ep.registerOwnedConnection(conn) catch {
        conn.freeResources();
        return;
    };

    // Atomically validate ephemeral WSS generation / route policy and publish under
    // strict lock order `l.mutex -> ep.mutex` (zero window for concurrent `markRelayLost`
    // or `handlePeerUnavailable` to fence a surviving `.direct` route without fencing this
    // unpublished inbound connection).
    l.mutex.lockUncancelable(ep.io);
    var is_ice_route = false;
    if (ephemeral_route) |r| {
        const outer_ok = peer_id.eql(r.peer) and !r.revoked and !r.failed and !r.detached and !r.relay_failed and l.active_relay_gen != 0 and r.wss_gen == l.active_relay_gen;
        const port_ok = if (l.port.routes.len > 0) blk: {
            if (l.port.findRouteByPeer(peer_id)) |route| {
                break :blk !route.revoked and !route.opening and !route.failed;
            }
            break :blk !l.port.strict_routes;
        } else true;
        if (!outer_ok or !port_ok) {
            l.mutex.unlock(ep.io);
            conn.release();
            conn.release();
            return;
        }
        if (r.ice_checks != null) {
            is_ice_route = true;
            if (!proto_cfg.allow_direct_ice) {
                l.mutex.unlock(ep.io);
                conn.release();
                conn.release();
                return;
            }
            for (l.connections.items) |other| {
                if (other.closed or other.ephemeral_route != r) continue;
                if (!std.mem.eql(u8, other.alpnSlice(), alpn)) {
                    l.mutex.unlock(ep.io);
                    conn.release();
                    conn.release();
                    return;
                }
            }
        }
    } else {
        if (l.port.routes.len > 0) {
            const allowed_on_port = if (l.port.findRouteByPeer(peer_id)) |route|
                route.admitsHandshake(peer_id, started_at_ns)
            else
                !l.port.strict_routes;
            if (!allowed_on_port) {
                l.mutex.unlock(ep.io);
                conn.release();
                conn.release();
                return;
            }
        }
        if (l.port.findRouteByPeer(peer_id)) |route| {
            if (route.ice_checks != null) {
                is_ice_route = true;
                // Fast-path reject if captured policy already forbids direct ICE; the
                // authoritative recheck happens atomically under `ep.mutex` at publish time.
                if (!proto_cfg.allow_direct_ice) {
                    l.mutex.unlock(ep.io);
                    conn.release();
                    conn.release();
                    return;
                }
                for (l.connections.items) |other| {
                    if (other.closed or other.ephemeral_route != null or !other.peer_id.eql(peer_id)) continue;
                    if (!std.mem.eql(u8, other.alpnSlice(), alpn)) {
                        l.mutex.unlock(ep.io);
                        conn.release();
                        conn.release();
                        return;
                    }
                }
            }
        }
    }
    l.connections.ensureUnusedCapacity(alloc, 1) catch {
        l.mutex.unlock(ep.io);
        conn.release();
        conn.release();
        return;
    };

    ep.mutex.lockUncancelable(ep.io);
    const fence_rev = slot.op.revoked or ep.isPeerOpRevokedLocked(peer_id, started_rev_seq);
    const pentry = ep.protocols.get(alpn);
    const policy_ok = if (pentry) |pe|
        (!pe.removed and pe.generation == policy_gen and (!is_ice_route or pe.config.allow_direct_ice))
    else
        false;
    if (ep.isClosing() or conn.lost.load(.acquire) or fence_rev or !policy_ok) {
        ep.releaseInboundSlotLocked(slot);
        slot_held = false;
        ep.mutex.unlock(ep.io);
        l.mutex.unlock(ep.io);
        closeConnViaReactor(ep, conn, if (fence_rev) error.PeerRevoked else error.ConnectionClosed, true, false);
        conn.release();
        conn.release();
        return;
    }

    ep.all_connections.ensureUnusedCapacity(alloc, 1) catch {
        ep.releaseInboundSlotLocked(slot);
        slot_held = false;
        ep.mutex.unlock(ep.io);
        l.mutex.unlock(ep.io);
        closeConnViaReactor(ep, conn, error.ConnectionClosed, true, false);
        conn.release();
        conn.release();
        return;
    };
    if (proto_cfg.handler_fn == null) {
        pentry.?.accept_queue.ensureUnusedCapacity(alloc, 1) catch {
            ep.releaseInboundSlotLocked(slot);
            slot_held = false;
            ep.mutex.unlock(ep.io);
            l.mutex.unlock(ep.io);
            closeConnViaReactor(ep, conn, error.ConnectionClosed, true, false);
            conn.release();
            conn.release();
            return;
        };
    }

    // Zero-fail atomic commit across `l.connections`, `ep.all_connections`, and delivery target.
    l.connections.appendAssumeCapacity(conn);
    if (ephemeral_route) |r| r.ever_connected = true;
    ep.all_connections.appendAssumeCapacity(conn);
    ep.releaseInboundSlotLocked(slot);
    slot_held = false;
    hs_held = false;
    ep.tracker.releaseHandshake(null);

    if (proto_cfg.handler_fn) |handler| {
        conn.published = true;
        ep.mutex.unlock(ep.io);
        l.mutex.unlock(ep.io);
        // Handler receives ownership of the second ref and must call `conn.close()`.
        handler(proto_cfg.handler_ctx, .{ .state = conn });
        return;
    }

    pentry.?.accept_queue.appendAssumeCapacity(conn);
    ep.cond.broadcast(ep.io);
    ep.mutex.unlock(ep.io);
    l.mutex.unlock(ep.io);
    ep.reactor_wake.signal();
}
