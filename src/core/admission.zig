// Protocol ALPN registration, generation fencing, accept queue waiting, and off-Reactor admission.
const std = @import("std");
const identity = @import("../identity.zig");
const admission_policy = @import("../routing/admission_policy.zig");
const invite_window = @import("../routing/invite_window.zig");
const path = @import("../routing/path.zig");
const relay_control = @import("../transport/relay_control.zig");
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

/// Immediately tear down all pending/queued/live/undrained connections belonging to a
/// specific local Direct pairing/repair `window_id` on the single-writer Reactor, leaving
/// all sibling connections (ordinary service ALPNs, other windows, ordinary contacts) intact.
pub fn teardownDirectWindowOnWriter(ep: *EndpointState, window_id: u64, term_err: anyerror) void {
    ep.assertReactorWriter();
    if (window_id == 0) return;

    if (ep.async_state_atomic.load(.acquire)) |as| {
        as.scrubDirectWindowEventsOnReactor(ep, window_id, term_err);
    }

    // 1. Mark all matching connections closed atomically & purge unclaimed accept_queue entries.
    while (true) {
        var batch: [16]*ConnectionState = undefined;
        var drops: [16]u8 = undefined;
        var batch_len: usize = 0;

        ep.mutex.lockUncancelable(ep.io);
        for (ep.all_connections.items) |conn| {
            if (conn.origin == .direct_window and conn.origin.direct_window.window_id == window_id) {
                conn.direct_window_closed_atomic.store(true, .release);
                if (term_err == error.PeerRevoked) conn.revoked_atomic.store(true, .release);
            }
        }
        var proto_it = ep.protocols.valueIterator();
        outer: while (proto_it.next()) |pptr| {
            const p = pptr.*;
            var i: usize = 0;
            while (i < p.accept_queue.items.len) {
                const queued = p.accept_queue.items[i];
                if (queued.origin == .direct_window and queued.origin.direct_window.window_id == window_id) {
                    if (batch_len >= batch.len) break :outer;
                    const dropped = p.accept_queue.orderedRemove(i);
                    dropped.direct_window_closed_atomic.store(true, .release);
                    var drop_count: u8 = 1;
                    var j: usize = 0;
                    while (j < ep.all_connections.items.len) : (j += 1) {
                        if (ep.all_connections.items[j] == dropped) {
                            _ = ep.all_connections.swapRemove(j);
                            drop_count += 1;
                            break;
                        }
                    }
                    batch[batch_len] = dropped;
                    drops[batch_len] = drop_count;
                    batch_len += 1;
                } else {
                    i += 1;
                }
            }
        }
        ep.cond.broadcast(ep.io);
        ep.mutex.unlock(ep.io);

        if (batch_len == 0) break;
        for (batch[0..batch_len], drops[0..batch_len]) |conn, dcount| {
            const m = conn.owner.mutex();
            m.lockUncancelable(ep.io);
            conn.closeLocked(term_err, true);
            conn.detachStreamsLocked();
            m.unlock(ep.io);
            var k: u8 = 0;
            while (k < dcount) : (k += 1) conn.release();
        }
    }

    // 2. Close all live connections bound to `window_id` on the listener engine.
    if (ep.listener_atomic.load(.acquire)) |l| {
        l.mutex.lockUncancelable(ep.io);
        var any_closed = false;
        for (l.connections.items) |conn| {
            if (!conn.closed and conn.origin == .direct_window and conn.origin.direct_window.window_id == window_id) {
                conn.direct_window_closed_atomic.store(true, .release);
                conn.closeLocked(term_err, true);
                conn.detachStreamsLocked();
                any_closed = true;
            }
        }
        if (any_closed) l.cond.broadcast(ep.io);
        l.mutex.unlock(ep.io);
    }
}

fn teardownDirectWindowsViaReactor(ep: *EndpointState, window_ids: []const u64, term_err: anyerror) void {
    if (window_ids.len == 0) return;
    if (ep.writer_guard.isCurrentThread()) {
        for (window_ids) |wid| teardownDirectWindowOnWriter(ep, wid, term_err);
        return;
    }
    const Op = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        wids: []const u64,
        term_err: anyerror,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @fieldParentPtr("node", node);
            for (op.wids) |wid| teardownDirectWindowOnWriter(op.ep, wid, op.term_err);
        }
    };
    var op = Op{
        .node = .{ .exec = Op.exec },
        .ep = ep,
        .wids = window_ids,
        .term_err = term_err,
    };
    if (!ep.submitReactorCmd(&op.node)) {
        if (!ep.writer_guard.isActive()) {
            for (window_ids) |wid| teardownDirectWindowOnWriter(ep, wid, term_err);
        }
    }
}

/// Reactor-thread timer tick for local Direct pairing/repair windows: invalidates and tears
/// down any expired window (`now_ns >= expires_ns`) and returns the exact next monotonic deadline.
pub fn stepDirectWindowsOnReactor(ep: *EndpointState, now_ns: i96) ?i96 {
    ep.assertReactorWriter();
    if (!ep.has_direct_windows.load(.acquire)) return null;
    var expired: [invite_window.max_local_invites]u64 = undefined;
    var exp_len: usize = 0;
    var next_dl: ?i96 = null;
    {
        ep.mutex.lockUncancelable(ep.io);
        defer ep.mutex.unlock(ep.io);
        exp_len = ep.direct_windows.invalidateExpired(now_ns, &expired);
        next_dl = ep.direct_windows.nextDeadlineNs();
        ep.has_direct_windows.store(next_dl != null, .release);
    }
    for (expired[0..exp_len]) |wid| {
        teardownDirectWindowOnWriter(ep, wid, error.ConnectionLost);
    }
    return next_dl;
}

/// Core local Direct pairing/repair window opener shared by both synchronous
/// `openDirectPairingWindow` and Reactor-driven `submitOpenDirectPairingWindow`.
pub fn openDirectPairingWindowInternal(
    st: *EndpointState,
    opts: types.DirectPairingWindowOptions,
    expected_repair_seq: ?u64,
) !types.DirectPairingWindowOpened {
    try identity.validateAlpn(opts.alpn);
    if (opts.alpn.len > invite_window.max_pairing_alpn_bytes) return error.InvalidAlpn;
    if (opts.ttl_ms < relay_control.min_invite_ttl_ms or opts.ttl_ms > relay_control.max_invite_ttl_ms) {
        return error.InvalidInviteTtl;
    }
    if (!st.path_policy.allow_direct) return error.PathPolicyDenied;
    const l = st.listener_atomic.load(.acquire) orelse return error.PathPolicyDenied;
    if (l.port.socket == null or l.port.direct_disabled) return error.PathPolicyDenied;
    if (opts.target_peer) |tp| {
        if (tp.eql(st.id.peerId())) return error.InvalidConfig;
    }

    const now_ns = std.Io.Clock.awake.now(st.io).nanoseconds;
    var expired: [invite_window.max_local_invites]u64 = undefined;
    var exp_len: usize = 0;
    const opened = blk: {
        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;

        exp_len = st.direct_windows.invalidateExpired(now_ns, &expired);

        const pentry = st.protocols.get(opts.alpn);
        if (pentry == null or pentry.?.removed) return error.ProtocolNotRegistered;
        const allowed = pentry.?.config.allowed_origin;
        if (allowed != .any and allowed != .direct_window_only) return error.InvalidConfig;

        var repair_rev_seq: u64 = 0;
        if (opts.target_peer) |tp| {
            const cur_rev = st.currentRevokeSeqLocked(tp) orelse return error.PeerNotRevoked;
            if (expected_repair_seq) |exp_seq| {
                if (cur_rev != exp_seq) return error.PeerRevoked;
            }
            repair_rev_seq = cur_rev;
        }
        const res_open = try st.direct_windows.open(
            st.id.peerId(),
            opts.alpn,
            pentry.?.generation,
            opts.ttl_ms,
            opts.target_peer,
            repair_rev_seq,
            now_ns,
        );
        st.has_direct_windows.store(true, .release);
        break :blk res_open;
    };
    if (exp_len > 0) {
        teardownDirectWindowsViaReactor(st, expired[0..exp_len], error.ConnectionLost);
    }
    // Wake the Reactor immediately so it arms the exact `expires_ns` deadline without polling.
    st.reactor_wake.signal();
    return .{
        .window_id = opened.window_id,
        .protocol_generation = opened.protocol_generation,
        .ttl_ms = opened.ttl_ms,
        .targeted_repair = opened.targeted_repair,
    };
}

pub fn openDirectPairingWindow(st: *EndpointState, opts: types.DirectPairingWindowOptions) !types.DirectPairingWindowOpened {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    return openDirectPairingWindowInternal(st, opts, null);
}

pub fn closeDirectPairingWindowInternal(st: *EndpointState, window_id: u64) !void {
    if (window_id == 0) return error.InvalidInviteId;
    {
        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;
        _ = try st.direct_windows.close(window_id);
        st.has_direct_windows.store(st.direct_windows.nextDeadlineNs() != null, .release);
        // Mark matching connections closed atomically BEFORE releasing `st.mutex` so
        // concurrent `drainEvents` and `connFenceError` fail closed immediately.
        for (st.all_connections.items) |conn| {
            if (conn.origin == .direct_window and conn.origin.direct_window.window_id == window_id) {
                conn.direct_window_closed_atomic.store(true, .release);
            }
        }
    }
    teardownDirectWindowsViaReactor(st, &.{window_id}, error.ConnectionLost);
}

pub fn closeDirectPairingWindow(st: *EndpointState, window_id: u64) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    return closeDirectPairingWindowInternal(st, window_id);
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
    var inv_wids: [invite_window.max_local_invites]u64 = undefined;
    var inv_wid_len: usize = 0;
    {
        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;

        const alloc = st.allocator();
        if (st.protocols.get(alpn)) |existing| {
            existing.config = protocol;
            existing.removed = false;
            existing.generation +%= 1;
            inv_wid_len = st.direct_windows.invalidateForProtocol(alpn, existing.generation, &inv_wids);
            for (inv_wids[0..inv_wid_len]) |wid| {
                for (st.all_connections.items) |conn| {
                    if (conn.origin == .direct_window and conn.origin.direct_window.window_id == wid) {
                        conn.direct_window_closed_atomic.store(true, .release);
                    }
                }
            }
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

    if (inv_wid_len > 0) {
        teardownDirectWindowsViaReactor(st, inv_wids[0..inv_wid_len], error.ConnectionLost);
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
    var inv_wids: [invite_window.max_local_invites]u64 = undefined;
    var inv_wid_len: usize = 0;
    {
        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.protocols.get(alpn)) |entry| {
            if (!entry.removed or entry.accept_queue.items.len > 0) {
                entry.removed = true;
                entry.generation +%= 1;
                inv_wid_len = st.direct_windows.invalidateForProtocol(alpn, null, &inv_wids);
                for (inv_wids[0..inv_wid_len]) |wid| {
                    for (st.all_connections.items) |conn| {
                        if (conn.origin == .direct_window and conn.origin.direct_window.window_id == wid) {
                            conn.direct_window_closed_atomic.store(true, .release);
                        }
                    }
                }
                detached = entry.accept_queue;
                entry.accept_queue = .empty;
                removed_any = true;
                st.cond.broadcast(st.io);
                st.reactor_wake.signal();
            }
        }
    }
    if (inv_wid_len > 0) {
        teardownDirectWindowsViaReactor(st, inv_wids[0..inv_wid_len], error.ConnectionLost);
    }
    if (detached.items.len > 0 or detached.capacity > 0) {
        drainDetachedAcceptQueue(st, &detached);
    }
    if (removed_any) {
        detachActiveIceForDisallowedProtocol(st, alpn);
    }
}

fn protocolSnapshot(entry: ?*const ProtocolEntry) admission_policy.ProtocolSnapshot {
    const e = entry orelse return .{};
    return .{
        .exists = true,
        .removed = e.removed,
        .generation = e.generation,
        .allow_direct_ice = e.config.allow_direct_ice,
        .has_handler = e.config.handler_fn != null,
        .allowed_origin = e.config.allowed_origin,
    };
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

    const expected_gen = switch (admission_policy.decideBindAccept(st.isClosing(), protocolSnapshot(st.protocols.get(alpn)))) {
        .bound => |gen| gen,
        .reject => |r| return switch (r) {
            .endpoint_closed => error.EndpointClosed,
            .protocol_not_registered => error.ProtocolNotRegistered,
        },
    };

    while (true) {
        const canceled = (if (opts.cancel) |tok| tok.isCanceled() else false) or
            blk: {
                st.io.checkCancel() catch break :blk true;
                break :blk false;
            };
        const entry = st.protocols.get(alpn);
        const queue_len: usize = if (entry) |e| e.accept_queue.items.len else 0;
        const now_ns: i96 = if (deadline_ns != null and queue_len == 0)
            std.Io.Clock.awake.now(st.io).nanoseconds
        else
            0;

        switch (admission_policy.decideWaitAccept(.{
            .closing = st.isClosing(),
            .canceled = canceled,
            .proto = protocolSnapshot(entry),
            .expected_gen = expected_gen,
            .queue_len = queue_len,
            .now_ns = now_ns,
            .deadline_ns = deadline_ns,
        })) {
            .endpoint_closed => return error.EndpointClosed,
            .canceled => return error.Canceled,
            .protocol_not_registered => return error.ProtocolNotRegistered,
            .deadline_exceeded => return error.DeadlineExceeded,
            .pop_candidate => {
                const conn = entry.?.accept_queue.orderedRemove(0);
                // A restored WSS registration or revocation (even across re-enrollment) must not
                // publish an old pre-revocation or already-closed connection from the accept queue.
                const pop_now_ns = if (now_ns != 0) now_ns else std.Io.Clock.awake.now(st.io).nanoseconds;
                switch (admission_policy.decideDeliverQueued(.{
                    .conn_revoked = conn.revoked_atomic.load(.acquire),
                    .peer_op_revoked = ephemeral.isInboundConnRevokedLocked(st, conn.peer_id, conn.started_rev_seq, conn.ephemeral_route, conn.alpnSlice(), conn.origin, false, pop_now_ns),
                    .conn_lost = conn.lost.load(.acquire) or conn.isDirectWindowClosedOrExpired(pop_now_ns),
                    .conn_closed = conn.closed_atomic.load(.acquire),
                    .origin_allowed = admission_policy.originMatches(entry.?.config.allowed_origin, conn.origin.kind()),
                })) {
                    .deliver => {
                        conn.published = true;
                        // Queue's ref transfers directly to the returned `Connection` handle!
                        return .{ .state = conn };
                    },
                    .discard_revoked => {
                        st.mutex.unlock(st.io);
                        closeConnViaReactor(st, conn, error.PeerRevoked, true, true);
                        if (st.unregisterConnection(conn)) conn.release();
                        conn.release();
                        st.mutex.lockUncancelable(st.io);
                        continue;
                    },
                    .discard_lost => {
                        st.mutex.unlock(st.io);
                        closeConnViaReactor(st, conn, error.ConnectionLost, true, true);
                        if (st.unregisterConnection(conn)) conn.release();
                        conn.release();
                        st.mutex.lockUncancelable(st.io);
                        continue;
                    },
                }
            },
            .wait => {
                _ = try st.cond.waitCancelable(st.io, &st.mutex, deadline_ns, opts.cancel, null, &st.reactor_wake, &st.sync_wait_timeouts);
            },
        }
    }
}

pub const ReadyInbound = struct {
    started_at_ns: i96,
    started_rev_seq: u64,
    ssl: *c.SSL,
    peer_id: PeerId,
    slot: *InboundAdmissionSlot,
    ephemeral_route: ?*EphemeralRelayRoute,
    origin: types.ConnectionOrigin,
    direct_window_expires_ns: i96 = 0,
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

pub fn completeInboundAdmission(ep: *EndpointState, ssl: *c.SSL, peer_id: PeerId, alpn: []const u8, started_at_ns: i96, started_rev_seq: u64, slot: *InboundAdmissionSlot, ephemeral_route: ?*EphemeralRelayRoute, origin: types.ConnectionOrigin, direct_window_expires_ns: i96) void {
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
        const entry = ep.protocols.get(alpn);
        const pre_now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
        const pre = admission_policy.decideInboundPreCheck(
            ep.isClosing(),
            slot.op.revoked or ephemeral.isInboundConnRevokedLocked(ep, peer_id, started_rev_seq, ephemeral_route, alpn, origin, false, pre_now_ns),
            protocolSnapshot(entry),
            origin.kind(),
        );
        switch (pre) {
            .proceed => |gen| break :blk .{ .config = entry.?.config, .generation = gen },
            .reject => break :blk null,
        }
    };
    const policy_snap = policy orelse {
        closeRawSslViaReactor(ep, l, ssl);
        return;
    };
    const proto_cfg = policy_snap.config;
    const policy_gen = policy_snap.generation;

    // Invoke application admission callback outside all SDK locks.
    const start_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    const decision = proto_cfg.admission_fn(proto_cfg.admission_ctx, .{
        .peer_id = peer_id,
        .alpn = alpn,
        .origin = origin,
    });
    const finish_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;

    // Fail closed on denial, timeout, shutdown, or revocation race (RFC 0001 §2, §4).
    const post_cb_revoked = blk: {
        ep.mutex.lockUncancelable(ep.io);
        defer ep.mutex.unlock(ep.io);
        break :blk slot.op.revoked or ephemeral.isInboundConnRevokedLocked(ep, peer_id, started_rev_seq, ephemeral_route, alpn, origin, false, finish_ns);
    };
    if (admission_policy.decideInboundAfterCallback(.{
        .admitted = decision == .admit,
        .started_ns = start_ns,
        .finished_ns = finish_ns,
        .timeout_ms = ep.limits.admission_timeout_ms,
        .closing = ep.isClosing(),
        .peer_op_revoked = post_cb_revoked,
    }) != .proceed) {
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
        .origin = origin,
        .direct_window_expires_ns = direct_window_expires_ns,
        .direct_probe_peer_supported = openssl.peerSupportsDirectProbe(ssl),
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
    const port_route = l.port.findRouteByPeer(peer_id);
    var is_ice_route = false;
    var has_other_alpn_on_ice = false;
    var route_in = admission_policy.InboundRouteInput{
        .is_ephemeral = (ephemeral_route != null),
        .has_port_routes = (l.port.routes.len > 0),
        .strict_routes = l.port.strict_routes,
        .port_route_found = (port_route != null),
        .captured_allow_direct_ice = proto_cfg.allow_direct_ice,
    };
    const pub_now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    if (ephemeral_route) |r| {
        route_in.eph_peer_matches = peer_id.eql(r.peer);
        route_in.eph_revoked = r.revoked;
        route_in.eph_failed = r.failed;
        route_in.eph_detached = r.detached or r.invite_closed_atomic.load(.acquire) or r.isInviteExpired(pub_now_ns);
        route_in.eph_relay_failed = r.relay_failed;
        route_in.eph_wss_gen = r.wss_gen;
        route_in.active_relay_gen = l.active_relay_gen;
        if (port_route) |pr| {
            route_in.port_route_healthy = !pr.revoked and !pr.opening and !pr.failed;
        }
        if (r.ice_checks != null) {
            is_ice_route = true;
            for (l.connections.items) |other| {
                if (other.closed or other.ephemeral_route != r) continue;
                if (!std.mem.eql(u8, other.alpnSlice(), alpn)) {
                    has_other_alpn_on_ice = true;
                    break;
                }
            }
        }
    } else {
        if (port_route) |pr| {
            route_in.port_route_healthy = pr.admitsHandshake(peer_id, started_at_ns);
            if (pr.ice_checks != null) {
                is_ice_route = true;
                for (l.connections.items) |other| {
                    if (other.closed or other.ephemeral_route != null or !other.peer_id.eql(peer_id)) continue;
                    if (!std.mem.eql(u8, other.alpnSlice(), alpn)) {
                        has_other_alpn_on_ice = true;
                        break;
                    }
                }
            }
        }
    }
    route_in.is_ice_route = is_ice_route;
    route_in.has_other_alpn_on_ice_route = has_other_alpn_on_ice;
    if (admission_policy.decideInboundRoute(route_in) != .allow) {
        l.mutex.unlock(ep.io);
        conn.release();
        conn.release();
        return;
    }
    l.connections.ensureUnusedCapacity(alloc, 1) catch {
        l.mutex.unlock(ep.io);
        conn.release();
        conn.release();
        return;
    };

    ep.mutex.lockUncancelable(ep.io);
    const fence_rev = slot.op.revoked or ephemeral.isInboundConnRevokedLocked(ep, peer_id, started_rev_seq, ephemeral_route, alpn, origin, false, pub_now_ns);
    const pentry = ep.protocols.get(alpn);
    const publish_decision = admission_policy.decideInboundPublish(.{
        .closing = ep.isClosing(),
        .conn_lost = conn.lost.load(.acquire),
        .peer_op_revoked = fence_rev,
        .proto = protocolSnapshot(pentry),
        .expected_gen = policy_gen,
        .is_ice_route = is_ice_route,
        .origin_kind = origin.kind(),
    });
    switch (publish_decision) {
        .publish_handler, .enqueue_accept => {},
        .reject_revoked, .reject_stale_generation, .reject_origin_not_allowed, .reject_direct_ice_disallowed, .reject_closed => {
            ep.releaseInboundSlotLocked(slot);
            slot_held = false;
            ep.mutex.unlock(ep.io);
            l.mutex.unlock(ep.io);
            const term_err: anyerror = if (publish_decision == .reject_revoked) error.PeerRevoked else error.ConnectionClosed;
            closeConnViaReactor(ep, conn, term_err, true, false);
            conn.release();
            conn.release();
            return;
        },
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
    conn.initDirectProbeLocked();
    conn.publishPathStatusLocked();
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
