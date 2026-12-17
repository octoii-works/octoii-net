// Peer trust, privacy-conservative address export, enrollment, candidate updates, and revocation.
const std = @import("std");
const identity = @import("../identity.zig");
const peer_address = @import("../peer_address.zig");
const path = @import("../routing/path.zig");
const path_policy = @import("../routing/path_policy.zig");
const invite_window = @import("../routing/invite_window.zig");
const cmd = @import("../runtime/cmd.zig");
const engines = @import("engines.zig");
const ephemeral = @import("ephemeral.zig");
const endpoint_state = @import("endpoint_state.zig");
const connection_mod = @import("connection.zig");
const relay_session = @import("relay_session.zig");
const PeerId = identity.PeerId;
const AddressCandidate = identity.AddressCandidate;
const PeerAddress = peer_address.PeerAddress;
const ConnectionState = connection_mod.ConnectionState;
const EndpointState = endpoint_state.EndpointState;
const closePendingForEphemeralLocked = ephemeral.closePendingForEphemeralLocked;
const detachEphemeralIceLocked = ephemeral.detachEphemeralIceLocked;
const EphemeralRelayRoute = ephemeral.EphemeralRelayRoute;
const max_ephemeral_routes_cap = ephemeral.max_ephemeral_routes_cap;

pub fn exportAddress(st: *EndpointState) error{EndpointClosed}!PeerAddress {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();

    var out = PeerAddress.fromPeerId(st.id.peerId());
    const l = st.listener orelse return out;

    st.client_init_mutex.lockUncancelable(st.io);
    defer st.client_init_mutex.unlock(st.io);
    if (st.isClosing()) return error.EndpointClosed;

    l.mutex.lockUncancelable(st.io);
    const strict_relay_listener = l.port.strict_routes;
    const maybe_bound_addr: ?std.Io.net.IpAddress = if (l.port.socket) |s| s.address else null;
    l.mutex.unlock(st.io);

    if (path_policy.allowDirectAddressExport(st.path_policy, strict_relay_listener)) {
        if (maybe_bound_addr) |bound_addr| {
            out.addDirect(bound_addr, null) catch {};
        }
    }
    return out;
}

/// Strong exception guarantee: any allocation failure leaves peer existence, existing
/// candidates, revocation state, and revocation epoch completely unchanged.
///
/// On a Relay-attached endpoint, explicit successful re-enrollment atomically restores
/// previously revoked relay routes bound to `peer_id` without requiring relay rebinding.
pub fn enrollPeer(st: *EndpointState, peer_id: PeerId, candidates: []const AddressCandidate) error{ EndpointClosed, OutOfMemory }!void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();

    {
        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;

        const alloc = st.allocator();
        var new_candidates: std.ArrayListUnmanaged(AddressCandidate) = .empty;
        errdefer new_candidates.deinit(alloc);
        try new_candidates.appendSlice(alloc, candidates);

        if (st.peers.getPtr(peer_id.bytes)) |entry| {
            entry.candidates.deinit(alloc);
            entry.candidates = new_candidates;
            entry.revoked = false;
        } else {
            try st.peers.put(alloc, peer_id.bytes, .{
                .candidates = new_candidates,
                .revoked = false,
                // Only pre-link handshakes consult the global eviction watermark.
                // Linked operations already carry exact per-peer invalidation.
                .last_revoke_seq = st.latestOomRevokeSeqLocked(peer_id),
            });
        }
    }

    // Zero-allocation atomic relay route restoration under strict lock order
    // `client_init_mutex -> owner.mutex() -> st.mutex`. Serializes cleanly with
    // concurrent/delayed `revokePeer` Phase 3 so stale revocations never pollute
    // re-enrolled routes and concurrent revocations are never undone.
    {
        st.client_init_mutex.lockUncancelable(st.io);
        defer st.client_init_mutex.unlock(st.io);
        if (st.relay_session) |session| {
            if (session.findPeerSlot(peer_id)) |slot| {
                if (slot.listener_route) |lr| {
                    const l = session.listener.?;
                    l.mutex.lockUncancelable(st.io);
                    defer l.mutex.unlock(st.io);
                    st.mutex.lockUncancelable(st.io);
                    const restore = if (st.peers.get(peer_id.bytes)) |entry| !entry.revoked and lr.revoked else false;
                    if (restore) {
                        lr.clear();
                        lr.revoked = false;
                        lr.active = slot.initial;
                        lr.reason = .initial;
                        lr.ice_epoch += 1;
                        if (slot.automatic) |cfg| lr.auto = .{ .config = cfg };
                    }
                    st.mutex.unlock(st.io);
                    if (restore) l.cond.broadcast(st.io);
                }
                if (slot.client_route) |cr| {
                    const cl = session.client.?;
                    cl.mutex.lockUncancelable(st.io);
                    defer cl.mutex.unlock(st.io);
                    st.mutex.lockUncancelable(st.io);
                    const restore = if (st.peers.get(peer_id.bytes)) |entry| !entry.revoked and cr.revoked else false;
                    if (restore) {
                        cr.clear();
                        cr.revoked = false;
                        cr.direct_relay_lost = false;
                        cr.active = slot.initial;
                        cr.reason = .initial;
                        cr.ice_epoch += 1;
                        if (slot.automatic) |cfg| cr.auto = .{ .config = cfg };
                    }
                    st.mutex.unlock(st.io);
                    if (restore) cl.cond.broadcast(st.io);
                }
            }
            switch (session.mode) {
                .scoped_dialer => |target| if (target.eql(peer_id)) {
                    _ = session.reenroll_epoch.fetchAdd(1, .release);
                    st.reactor_wake.signal();
                },
                .static, .managed_host, .invite_dialer => {},
            }
        }
    }
}

/// Update address candidates for an already-enrolled peer without changing trust or revocation epoch.
/// Strong exception guarantee: any allocation failure leaves existing candidates and trust unchanged.
pub fn updatePeerCandidates(st: *EndpointState, peer_id: PeerId, candidates: []const AddressCandidate) error{ EndpointClosed, PeerNotEnrolled, OutOfMemory }!void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();

    st.mutex.lockUncancelable(st.io);
    defer st.mutex.unlock(st.io);
    if (st.isClosing()) return error.EndpointClosed;

    const entry = st.peers.getPtr(peer_id.bytes) orelse return error.PeerNotEnrolled;
    const alloc = st.allocator();
    var new_candidates: std.ArrayListUnmanaged(AddressCandidate) = .empty;
    errdefer new_candidates.deinit(alloc);
    try new_candidates.appendSlice(alloc, candidates);

    entry.candidates.deinit(alloc);
    entry.candidates = new_candidates;
}

pub const RevokeFenceResult = struct {
    target_seq: u64 = 0,
    persist_err: ?error{OutOfMemory} = null,
    closing: bool = false,
};

/// Phase 1 (synchronous logical fencing): advances `revocation_seq`, persists tombstone
/// (or records OOM revocation watermark), invalidates all in-flight admissions/dials,
/// removes pre-revocation queued connections from accept queues, and wakes waiters.
/// Never blocks on Reactor or worker tasks.
pub fn fencePeerRevocationSync(st: *EndpointState, peer_id: PeerId) RevokeFenceResult {
    st.mutex.lockUncancelable(st.io);
    defer st.mutex.unlock(st.io);
    return fencePeerRevocationLocked(st, peer_id);
}

/// Same as `fencePeerRevocationSync`, with caller ALREADY holding `st.mutex`.
pub fn fencePeerRevocationLocked(st: *EndpointState, peer_id: PeerId) RevokeFenceResult {
    if (st.isClosing()) return .{ .closing = true };

    const target_seq = st.revocation_seq.fetchAdd(1, .acq_rel) + 1;
    var persist_err: ?error{OutOfMemory} = null;
    if (st.peers.getPtr(peer_id.bytes)) |entry| {
        entry.revoked = true;
        entry.last_revoke_seq = target_seq;
    } else {
        st.peers.put(st.allocator(), peer_id.bytes, .{
            .revoked = true,
            .last_revoke_seq = target_seq,
        }) catch {
            persist_err = error.OutOfMemory;
            st.recordOomRevokeLocked(peer_id, target_seq);
        };
    }

    // Invalidate every in-flight inbound admission and outbound dial for this peer.
    var op_node = st.inflight_peer_ops;
    while (op_node) |node| {
        if (node.peer_id.eql(peer_id)) {
            node.revoked = true;
        }
        op_node = node.next;
    }

    // Invalidate any active targeted-repair Direct pairing window for `peer_id` so a second
    // `revokePeer` terminates the repair window immediately and prevents reuse.
    var inv_direct_wids: [invite_window.max_local_invites]u64 = undefined;
    const inv_direct_len = st.direct_windows.invalidateForPeer(peer_id, &inv_direct_wids);
    if (inv_direct_len > 0) {
        st.has_direct_windows.store(st.direct_windows.nextDeadlineNs() != null, .release);
    }

    // Mark every pre-revocation live/queued connection revoked synchronously so
    // lock-free host submitters and `drainEvents` observe revocation immediately
    // even before Reactor teardown runs and even across immediate `enrollPeer`.
    for (st.all_connections.items) |conn| {
        if (conn.peer_id.eql(peer_id) and conn.started_rev_seq < target_seq) {
            conn.revoked_atomic.store(true, .release);
            if (conn.origin == .direct_window) {
                conn.direct_window_closed_atomic.store(true, .release);
            }
        } else if (inv_direct_len > 0 and conn.origin == .direct_window) {
            for (inv_direct_wids[0..inv_direct_len]) |wid| {
                if (conn.origin.direct_window.window_id == wid) {
                    conn.direct_window_closed_atomic.store(true, .release);
                    conn.revoked_atomic.store(true, .release);
                    break;
                }
            }
        }
    }

    // Remove any queued-but-unpublished pre-revocation connections from accept queues.
    // Each queued connection also holds a ref in `st.all_connections`, so dropping the
    // queue ref here cannot drop refs to zero while holding `st.mutex`.
    var proto_it = st.protocols.valueIterator();
    while (proto_it.next()) |pptr| {
        const p = pptr.*;
        var i: usize = 0;
        while (i < p.accept_queue.items.len) {
            const queued = p.accept_queue.items[i];
            if (queued.peer_id.eql(peer_id) and queued.started_rev_seq < target_seq) {
                const dropped = p.accept_queue.orderedRemove(i);
                dropped.release();
            } else {
                i += 1;
            }
        }
    }

    st.cond.broadcast(st.io);
    return .{
        .target_seq = target_seq,
        .persist_err = persist_err,
        .closing = false,
    };
}

/// Phase 2 (single-writer Reactor teardown): closes all pre-revocation live connections
/// with zero heap allocation, revokes relay/ephemeral routes atomically without polluting
/// newer re-enrolled generations, schedules off-Reactor ICE drain, and wakes engines.
pub fn teardownRevokedPeerOnWriter(st: *EndpointState, peer_id: PeerId, target_seq: u64, persist_failed: bool) void {
    st.assertReactorWriter();

    const BatchItem = struct {
        conn: *ConnectionState,
        published: bool,
    };
    while (true) {
        var batch: [16]BatchItem = undefined;
        var batch_len: usize = 0;

        st.mutex.lockUncancelable(st.io);
        for (st.all_connections.items) |conn| {
            if (conn.peer_id.eql(peer_id) and
                conn.started_rev_seq < target_seq and
                !conn.closed_atomic.load(.acquire))
            {
                conn.retain();
                batch[batch_len] = .{
                    .conn = conn,
                    .published = conn.published,
                };
                batch_len += 1;
                if (batch_len == batch.len) break;
            }
        }
        st.mutex.unlock(st.io);

        if (batch_len == 0) break;

        for (batch[0..batch_len]) |item| {
            const conn = item.conn;
            const m = conn.owner.mutex();
            m.lockUncancelable(st.io);
            conn.closeLocked(error.PeerRevoked, true);
            if (!item.published) {
                conn.detachStreamsLocked();
            }
            m.unlock(st.io);
        }

        for (batch[0..batch_len]) |item| {
            const conn = item.conn;
            if (!item.published) {
                if (st.unregisterConnection(conn)) conn.release();
            }
            conn.release();
        }
    }

    revokeRelayRoutesOnWriter(st, peer_id, target_seq, persist_failed);
    relay_session.onPeerRevokedOnWriter(st, peer_id, target_seq);
    st.scheduleDrainIceOffReactor();

    for (st.clientEngines()) |maybe_cl| {
        if (maybe_cl) |cl| {
            cl.mutex.lockUncancelable(st.io);
            cl.cond.broadcast(st.io);
            cl.mutex.unlock(st.io);
        }
    }
    if (st.listener) |l| {
        l.mutex.lockUncancelable(st.io);
        l.cond.broadcast(st.io);
        l.mutex.unlock(st.io);
    }
}

/// RFC 0001 §4 & RFC 0003 §2.5: Revoke a peer. Invalidates in-flight admissions/dials,
/// clears queued connections and relay routes, terminates all matching live connections
/// with zero heap allocation, and wakes waiters.
///
/// - Closed/closing endpoint: idempotent no-op.
/// - Existing peer entry: updates tombstone in place with zero allocation (cannot fail).
/// - Missing peer entry: persists a tombstone for this Endpoint's lifetime until explicit
///   successful `enrollPeer`. If inserting the tombstone fails with `error.OutOfMemory`,
///   all in-flight operations, live connections, queues, and relay routes are still torn
///   down and waiters are woken, and `error.OutOfMemory` is returned to indicate future
///   reconnections are not guaranteed to be blocked.
pub fn revokePeer(st: *EndpointState, peer_id: PeerId) error{OutOfMemory}!void {
    _ = try revokePeerReturningSeq(st, peer_id);
}

pub fn revokePeerReturningSeq(st: *EndpointState, peer_id: PeerId) error{OutOfMemory}!u64 {
    if (!st.beginOp()) return 0;
    defer st.endOp();

    const fence = fencePeerRevocationSync(st, peer_id);
    if (fence.closing) return 0;
    const persist_err = fence.persist_err;
    const target_seq = fence.target_seq;

    // Close all matching pre-revocation live connections with zero heap allocation using
    // a fixed stack batch loop, strictly unlocking `st.mutex` before `conn.owner.mutex()`.
    const BatchItem = struct {
        conn: *ConnectionState,
        published: bool,
    };
    while (true) {
        var batch: [16]BatchItem = undefined;
        var batch_len: usize = 0;

        st.mutex.lockUncancelable(st.io);
        for (st.all_connections.items) |conn| {
            if (conn.peer_id.eql(peer_id) and
                conn.started_rev_seq < target_seq and
                !conn.closed_atomic.load(.acquire))
            {
                conn.retain();
                batch[batch_len] = .{
                    .conn = conn,
                    .published = conn.published,
                };
                batch_len += 1;
                if (batch_len == batch.len) break;
            }
        }
        st.mutex.unlock(st.io);

        if (batch_len == 0) break;

        const CloseBatchOp = struct {
            node: cmd.CmdNode,
            st: *EndpointState,
            items: []const BatchItem,
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.st.assertReactorWriter();
                for (op.items) |item| {
                    const conn = item.conn;
                    const m = conn.owner.mutex();
                    m.lockUncancelable(op.st.io);
                    conn.closeLocked(error.PeerRevoked, true);
                    if (!item.published) {
                        conn.detachStreamsLocked();
                    }
                    m.unlock(op.st.io);
                }
            }
        };
        var batch_op = CloseBatchOp{
            .node = .{ .exec = CloseBatchOp.exec },
            .st = st,
            .items = batch[0..batch_len],
        };
        if (!st.submitReactorCmd(&batch_op.node)) {
            if (!st.writer_guard.isActive()) {
                for (batch[0..batch_len]) |item| {
                    const conn = item.conn;
                    const m = conn.owner.mutex();
                    m.lockUncancelable(st.io);
                    conn.closeLocked(error.PeerRevoked, true);
                    if (!item.published) {
                        conn.detachStreamsLocked();
                    }
                    m.unlock(st.io);
                }
            }
        }

        for (batch[0..batch_len]) |item| {
            const conn = item.conn;
            if (!item.published) {
                if (st.unregisterConnection(conn)) conn.release();
            }
            conn.release();
        }
    }

    // Atomically check current trust state and revoke/clear this peer's relay routes
    // under strict lock order `client_init_mutex -> owner.mutex() -> st.mutex` (zero
    // allocation) on the owning Reactor thread. Stale/delayed revocations observe
    // `entry.revoked == false` after explicit re-enrollment and never pollute the new
    // generation's routes.
    {
        const RevokeRoutesOp = struct {
            node: cmd.CmdNode,
            st: *EndpointState,
            peer_id: PeerId,
            target_seq: u64,
            persist_failed: bool,
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.st.assertReactorWriter();
                revokeRelayRoutesOnWriter(op.st, op.peer_id, op.target_seq, op.persist_failed);
                relay_session.onPeerRevokedOnWriter(op.st, op.peer_id, op.target_seq);
            }
        };
        var routes_op = RevokeRoutesOp{
            .node = .{ .exec = RevokeRoutesOp.exec },
            .st = st,
            .peer_id = peer_id,
            .target_seq = target_seq,
            .persist_failed = (persist_err != null),
        };
        if (!st.submitReactorCmd(&routes_op.node)) {
            if (!st.writer_guard.isActive()) {
                revokeRelayRoutesOnWriter(st, peer_id, target_seq, persist_err != null);
            }
        }
    }
    st.drainIce();
    // Wake any pending outbound dials on shared client engines so they observe revocation promptly.
    for (st.clientEngines()) |maybe_cl| {
        if (maybe_cl) |cl| {
            cl.mutex.lockUncancelable(st.io);
            cl.cond.broadcast(st.io);
            cl.mutex.unlock(st.io);
        }
    }
    if (st.listener) |l| {
        l.mutex.lockUncancelable(st.io);
        l.cond.broadcast(st.io);
        l.mutex.unlock(st.io);
    }

    if (persist_err) |err| return err;
    return target_seq;
}

fn revokeRelayRoutesOnWriter(st: *EndpointState, peer_id: PeerId, target_seq: u64, persist_failed: bool) void {
    st.assertReactorWriter();
    st.client_init_mutex.lockUncancelable(st.io);
    defer st.client_init_mutex.unlock(st.io);
    if (st.relay_session) |session| {
        const slot_opt = session.findPeerSlot(peer_id);
        if (session.listener) |l| {
            var revoked_eph: [max_ephemeral_routes_cap]*EphemeralRelayRoute = undefined;
            var revoked_eph_len: usize = 0;

            l.mutex.lockUncancelable(st.io);
            st.mutex.lockUncancelable(st.io);
            const apply = st.shouldRevokeRouteLocked(peer_id, persist_failed);
            if (apply) {
                if (slot_opt) |slot| {
                    if (slot.listener_route) |lr| {
                        if (lr.ice_checks != null) {
                            lr.ice_epoch +%= 1;
                            st.detachRouteIceLocked(lr, .address_changed);
                        }
                        lr.stopProbing();
                        lr.revoked = true;
                        lr.clear();
                    }
                }
                var ei: usize = 0;
                while (ei < l.ephemeral_routes.items.len) {
                    const r = l.ephemeral_routes.items[ei];
                    const revoke_this = r.peer.eql(peer_id) and (!r.isTargetedRepair() or target_seq > r.invite_repair_rev_seq);
                    if (revoke_this) {
                        if (r.ice_checks != null) {
                            r.ice_epoch +%= 1;
                            detachEphemeralIceLocked(st, r, .address_changed);
                        }
                        r.stopProbing();
                        r.revoked = true;
                        r.detached = true;
                        r.clearPackets();
                        r.releaseControlBudget();
                        _ = l.ephemeral_routes.swapRemove(ei);
                        if (revoked_eph_len < revoked_eph.len) {
                            revoked_eph[revoked_eph_len] = r;
                            revoked_eph_len += 1;
                        } else {
                            r.release();
                        }
                    } else {
                        ei += 1;
                    }
                }
            }
            st.mutex.unlock(st.io);

            if (apply and revoked_eph_len > 0) {
                for (revoked_eph[0..revoked_eph_len]) |r| {
                    closePendingForEphemeralLocked(st, l, r);
                }
            }
            if (apply) {
                l.io_progress_seq +%= 1;
                l.cond.broadcast(st.io);
            }
            l.mutex.unlock(st.io);

            for (revoked_eph[0..revoked_eph_len]) |r| {
                r.release();
            }
        }
        if (slot_opt) |slot| {
            if (slot.client_route) |cr| {
                const cl = session.client.?;
                cl.mutex.lockUncancelable(st.io);
                defer cl.mutex.unlock(st.io);
                st.mutex.lockUncancelable(st.io);
                const apply = st.shouldRevokeRouteLocked(peer_id, persist_failed);
                if (apply) {
                    if (cr.ice_checks != null) {
                        cr.ice_epoch +%= 1;
                        st.detachRouteIceLocked(cr, .address_changed);
                    }
                    cr.stopProbing();
                    cr.revoked = true;
                    cr.direct_relay_lost = false;
                    cr.clear();
                }
                st.mutex.unlock(st.io);
                if (apply) {
                    cl.io_progress_seq +%= 1;
                    cl.cond.broadcast(st.io);
                    switch (session.mode) {
                        .scoped_dialer => |target| if (target.eql(peer_id)) {
                            st.reactor_wake.signal();
                        },
                        .invite_dialer => |ic| if (ic.target.eql(peer_id)) {
                            st.reactor_wake.signal();
                        },
                        .static, .managed_host => {},
                    }
                }
            }
        }
    }
}
