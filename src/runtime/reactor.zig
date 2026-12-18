// Single per-Endpoint Reactor executor (RFC-0006): multi-socket wait, round-robin stepping, exact deadlines.
const std = @import("std");
const wake = @import("wake.zig");
const sync = @import("sync.zig");
const cmd = @import("cmd.zig");
const admission_policy = @import("../routing/admission_policy.zig");
const path = @import("../routing/path.zig");
const adaptive = @import("../routing/adaptive.zig");
const openssl = @import("../transport/openssl.zig");
const types = @import("../core/types.zig");
const engines = @import("../core/engines.zig");
const ephemeral = @import("../core/ephemeral.zig");
const endpoint_state = @import("../core/endpoint_state.zig");
const admission = @import("../core/admission.zig");
const datapath = @import("../core/datapath.zig");
const relay_session = @import("../core/relay_session.zig");
const async_api = @import("../core/async_api.zig");
const c = openssl.c;
const Port = path.Port;
const AtomicEngineWakeStats = sync.AtomicEngineWakeStats;
const ListenerEngine = engines.ListenerEngine;
const ClientEngine = engines.ClientEngine;
const TransportOwner = engines.TransportOwner;
const InboundAdmissionSlot = engines.InboundAdmissionSlot;
const closeAndFreeQuicSsl = engines.closeAndFreeQuicSsl;
const classifySharedClientHandshakeFailure = engines.classifySharedClientHandshakeFailure;
const EphemeralRelayRoute = ephemeral.EphemeralRelayRoute;
const tickEphemeralRoutesLocked = ephemeral.tickEphemeralRoutesLocked;
const tickEphemeralIceLocked = ephemeral.tickEphemeralIceLocked;
const EndpointState = endpoint_state.EndpointState;
const ReadyInbound = admission.ReadyInbound;
const rejectUnspawnedInbound = admission.rejectUnspawnedInbound;
const completeInboundAdmission = admission.completeInboundAdmission;
const receiveUdp = datapath.receiveUdp;
const tickPaths = datapath.tickPaths;

/// Sole owner of per-Endpoint Reactor lifecycle (wake handle, task startup,
/// worker budget accounting, and teardown).
pub fn initWake() error{ResourceExhausted}!wake.WakeSignal {
    return wake.WakeSignal.init() catch return error.ResourceExhausted;
}

/// Start the single per-Endpoint Reactor task on first listener or outbound bind.
/// Caller MUST hold `ep.client_init_mutex`. Never spawns more than one Reactor task.
pub fn startLocked(ep: *EndpointState) error{ ResourceExhausted, ConcurrencyUnavailable }!void {
    if (ep.reactor_started) {
        ep.reactor_wake.signal();
        return;
    }
    try ep.tracker.reserveWorker();
    errdefer ep.tracker.releaseWorker();
    ep.cmd_queue.markStarting(ep.io);
    errdefer ep.cmd_queue.abortStart(ep.io);
    ep.reactor_group.concurrent(ep.io, reactorLoop, .{ep}) catch |err| switch (err) {
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
    };
    ep.reactor_started = true;
    ep.reactor_started_atomic.store(true, .release);
    ep.reactor_worker_reserved = true;
    ep.reactor_wake.signal();
}

/// Reclaim Reactor worker budget after `ep.reactor_group.cancel(ep.io)` has joined the Reactor.
pub fn onGroupStopped(ep: *EndpointState) void {
    ep.writer_guard.leave();
    ep.cmd_queue.markStoppedAndAbortAll(ep.io);
    releaseReactorBudgetOnly(ep);
}

/// Reclaim Reactor worker budget and reset running flags (safe to call idempotently from
/// either `shutdownFromReactor` or `onGroupStopped`).
pub fn releaseReactorBudgetOnly(ep: *EndpointState) void {
    ep.client_init_mutex.lockUncancelable(ep.io);
    defer ep.client_init_mutex.unlock(ep.io);
    if (ep.reactor_worker_reserved) {
        ep.tracker.releaseWorker();
        ep.reactor_worker_reserved = false;
    }
    ep.reactor_started = false;
    ep.reactor_started_atomic.store(false, .release);
}

/// Close the Reactor wake primitive after all engines and connections are destroyed.
pub fn deinitWake(ep: *EndpointState) void {
    ep.reactor_wake.deinit();
}

pub fn mergeDeadline(a: ?i96, b: ?i96) ?i96 {
    if (a == null) return b;
    if (b == null) return a;
    return @min(a.?, b.?);
}

/// Query OpenSSL's exact next QUIC timer event without artificial 20ms caps.
/// Returns `null` when OpenSSL reports `is_infinite != 0` (true infinite OS sleep).
pub fn sslNextDeadlineNs(domain: *c.SSL, now_ns: i96, sched: *AtomicEngineWakeStats) ?i96 {
    var tv: c.struct_timeval = undefined;
    var infinite: c_int = 0;
    if (c.SSL_get_event_timeout(domain, &tv, &infinite) != 1) {
        return now_ns + 5 * std.time.ns_per_ms;
    }
    if (infinite != 0) {
        _ = sched.ssl_timeout_infinite.fetchAdd(1, .monotonic);
        return null;
    }
    if (tv.tv_sec > 0 or tv.tv_usec > 20_000) {
        _ = sched.ssl_timeout_gt20ms.fetchAdd(1, .monotonic);
    }
    const sec_ns: i128 = @as(i128, @max(tv.tv_sec, 0)) * std.time.ns_per_s;
    const usec_ns: i128 = @as(i128, @max(tv.tv_usec, 0)) * std.time.ns_per_us;
    const span_ns: i96 = @intCast(@min(sec_ns + usec_ns, std.math.maxInt(i64)));
    return now_ns +| span_ns;
}

pub fn nextAutoDeadlineNs(state: *const adaptive.State) i96 {
    return state.nextDeadlineNs();
}

pub fn nextPortDeadlineNs(port: *const Port, now_ns: i96) ?i96 {
    var next_dl: ?i96 = null;
    for (port.routes) |route| {
        if (route.revoked or route.opening) continue;
        if (route.auto) |*a| {
            next_dl = mergeDeadline(next_dl, nextAutoDeadlineNs(a));
        }
        // ICE agents wake the Reactor directly via `rx_wake`/`state_wake` callbacks;
        // keep a coarse safety poll only if a custom non-wake carrier is active.
        if (route.carrier != null and route.ice_agent == null) {
            next_dl = mergeDeadline(next_dl, now_ns + 10 * std.time.ns_per_ms);
        }
    }
    return next_dl;
}

pub fn nextEphemeralRouteDeadlineNs(
    ep: *EndpointState,
    l: *const ListenerEngine,
    r: *const EphemeralRelayRoute,
    now_ns: i96,
) ?i96 {
    var next_dl: ?i96 = null;
    if (r.isAliveForGen(l.active_relay_gen)) {
        if (r.listener_ssl) |rssl| {
            next_dl = mergeDeadline(next_dl, sslNextDeadlineNs(rssl, now_ns, &ep.reactor_sched));
        }
    }
    if (!r.revoked and !r.failed and !r.detached) {
        if (r.auto) |*a| {
            next_dl = mergeDeadline(next_dl, nextAutoDeadlineNs(a));
        }
        if (r.carrier != null and r.ice_agent == null) {
            next_dl = mergeDeadline(next_dl, now_ns + 5 * std.time.ns_per_ms);
        }
        if (r.isInviteRoute()) {
            // Invite routes stay usable across idle gaps strictly until `invite_expires_ns`
            // (zero ordinary idle/dial-timeout eviction, zero busy-spin).
            if (r.invite_expires_ns > 0) {
                next_dl = mergeDeadline(next_dl, r.invite_expires_ns);
            }
            if (r.active_refs > 0 and r.ever_connected and !r.relay_failed and r.active == .relay) {
                if (r.nextLivenessDeadlineNs(l)) |dl| {
                    next_dl = mergeDeadline(next_dl, dl);
                }
            }
        } else {
            const idle_ttl_ns: i96 = @as(i96, l.ephemeral_idle_ttl_ms) * std.time.ns_per_ms;
            if (r.active_refs > 0 and r.ever_connected and !r.relay_failed and r.active == .relay) {
                if (r.nextLivenessDeadlineNs(l)) |dl| {
                    next_dl = mergeDeadline(next_dl, dl);
                }
            } else if (r.active_refs == 0) {
                if (!r.ever_connected) {
                    const hs_ttl = @as(i96, ep.limits.dial_timeout_ms) * std.time.ns_per_ms;
                    next_dl = mergeDeadline(next_dl, r.created_ns +| hs_ttl);
                } else {
                    next_dl = mergeDeadline(next_dl, r.last_activity_ns +| idle_ttl_ns);
                }
            }
        }
    }
    return next_dl;
}

pub const StepResult = struct {
    did_work: bool = false,
    udp_packets: usize = 0,
    next_deadline_ns: ?i96 = null,
};

/// Reject an authenticated inbound handshake immediately without ever falling back to
/// inline `AdmissionFn` or `ConnectionHandlerFn` execution inside the Reactor (RFC-0006 §4.1).
pub fn stepClientLocked(
    ep: *EndpointState,
    eng: *ClientEngine,
    sock_readable: bool,
    control_ready: bool,
    now_ns: i96,
    rx_buf: []u8,
) StepResult {
    ep.assertReactorWriter();
    var res: StepResult = .{};
    eng.mutex.lockUncancelable(ep.io);
    defer eng.mutex.unlock(ep.io);

    if (ep.isClosing()) return res;
    const domain_ssl = eng.domain_ssl orelse return res;

    if (sock_readable) {
        if (eng.port.socket) |sock| {
            // Bounded non-blocking burst drain (32 packets/turn fairness cap, zero timeout spin).
            var burst: usize = 0;
            while (burst < 32) : (burst += 1) {
                const msg = wake.tryRecvUdpNonBlock(sock.handle, rx_buf) orelse break;
                res.did_work = true;
                res.udp_packets += 1;
                receiveUdp(ep, eng, msg);
            }
            // If we hit the fairness cap, schedule an immediate continuation without sleeping.
            if (burst == 32) res.next_deadline_ns = now_ns;
        }
    }

    // Drain direct ICE/carrier packets and process path probes BEFORE `SSL_handle_events`
    // so incoming UDP, Relay, and ICE datagrams all advance QUIC streams and ACKs on the same turn.
    const path_tick = tickPaths(ep, eng);
    const dp_tick = datapath.tickDirectProbesLocked(ep, eng, now_ns);
    if (path_tick.did_work or dp_tick.did_work) res.did_work = true;
    if (path_tick.hit_burst_cap) res.next_deadline_ns = now_ns;
    res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, dp_tick.next_deadline_ns);

    if (eng.dgram_pair.consumePendingRx(domain_ssl) or eng.dgram_pair.hasPendingTx()) res.did_work = true;
    _ = c.SSL_handle_events(domain_ssl);
    if (eng.dgram_pair.hasPendingTx()) res.did_work = true;

    // Advance pending outbound handshakes in round-robin order.
    const dial_len = eng.pending_dials.items.len;
    if (dial_len > 0) {
        const start = eng.rr_cursor % dial_len;
        var offset: usize = 0;
        while (offset < dial_len) : (offset += 1) {
            const d = eng.pending_dials.items[(start + offset) % dial_len];
            if (d.state != .handshaking) continue;
            const s = d.ssl orelse continue;
            const rc = c.SSL_connect(s);
            if (rc == 1) {
                d.state = .connected;
                res.did_work = true;
            } else {
                const ec = c.SSL_get_error(s, rc);
                if (ec != c.SSL_ERROR_WANT_READ and ec != c.SSL_ERROR_WANT_WRITE) {
                    d.state = .failed;
                    d.err = classifySharedClientHandshakeFailure(s);
                    res.did_work = true;
                }
            }
        }
    }

    // Advance active outbound connections in round-robin order for fairness.
    const conn_len = eng.connections.items.len;
    if (conn_len > 0) {
        const start = eng.rr_cursor % conn_len;
        var offset: usize = 0;
        while (offset < conn_len) : (offset += 1) {
            const conn = eng.connections.items[(start + offset) % conn_len];
            if (conn.closed) continue;
            if (conn.ssl != null) {
                const before_in = conn.incoming_streams.items.len;
                conn.checkRemoteCloseLocked();
                if (conn.closed) {
                    res.did_work = true;
                } else {
                    conn.pollIncomingStreamsLocked();
                    if (conn.incoming_streams.items.len != before_in) res.did_work = true;
                    for (conn.streams.items) |st| {
                        const before_q = st.tracked_queued_bytes;
                        conn.syncStreamWriteUsageLocked(st);
                        if (st.tracked_queued_bytes != before_q) res.did_work = true;
                    }
                }
            }
        }
    }

    eng.rr_cursor +%= 1;
    if (eng.dgram_pair.consumePendingRx(domain_ssl)) {
        res.did_work = true;
        _ = c.SSL_handle_events(domain_ssl);
    }
    if (eng.dgram_pair.hasPendingTx()) res.did_work = true;
    const flushed = (TransportOwner{ .client = eng }).flushOutgoingLocked(ep.io);
    if (flushed > 0) res.did_work = true;

    const ssl_dl = sslNextDeadlineNs(domain_ssl, now_ns, &ep.client_sched);
    res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, ssl_dl);
    res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, nextPortDeadlineNs(&eng.port, now_ns));

    if (eng.class_upgrade_wake.swap(false, .acq_rel)) res.did_work = true;
    for (eng.connections.items) |conn| conn.publishPathStatusLocked();
    _ = control_ready;
    if (res.did_work) {
        eng.io_progress_seq +%= 1;
        eng.cond.broadcast(ep.io);
    }
    return res;
}

pub fn stepListenerLocked(
    ep: *EndpointState,
    l: *ListenerEngine,
    sock_readable: bool,
    control_ready: bool,
    now_ns: i96,
    rx_buf: []u8,
    newly_ready: *[16]ReadyInbound,
    newly_ready_count: *usize,
) StepResult {
    ep.assertReactorWriter();
    var res: StepResult = .{};
    var torn_invites: ephemeral.TornInviteList = .{};
    defer {
        for (torn_invites.items[0..torn_invites.len]) |r| {
            const te: anyerror = if (r.revoked) error.PeerRevoked else error.ConnectionLost;
            ephemeral.purgeUnclaimedInviteConnectionsOnWriter(ep, r, te);
            r.release();
        }
    }
    l.mutex.lockUncancelable(ep.io);
    defer l.mutex.unlock(ep.io);

    if (ep.isClosing()) return res;
    const lssl = l.listener_ssl orelse return res;

    if (sock_readable) {
        if (l.port.socket) |sock| {
            // Bounded non-blocking burst drain (32 packets/turn fairness cap, zero timeout spin).
            var burst: usize = 0;
            while (burst < 32) : (burst += 1) {
                const msg = wake.tryRecvUdpNonBlock(sock.handle, rx_buf) orelse break;
                res.did_work = true;
                res.udp_packets += 1;
                receiveUdp(ep, l, msg);
            }
            if (burst == 32) res.next_deadline_ns = now_ns;
        }
    }

    // Drain direct ICE/carrier packets and process path probes BEFORE `SSL_handle_events`
    // so incoming UDP, Relay, and ICE datagrams all advance QUIC streams and ACKs on the same turn.
    const path_tick = tickPaths(ep, l);
    const dp_tick = datapath.tickDirectProbesLocked(ep, l, now_ns);
    const eph_ice_tick = tickEphemeralIceLocked(ep, l, now_ns);
    if (path_tick.did_work or dp_tick.did_work or eph_ice_tick.did_work) res.did_work = true;
    if (path_tick.hit_burst_cap or eph_ice_tick.hit_burst_cap) res.next_deadline_ns = now_ns;
    res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, dp_tick.next_deadline_ns);

    if (l.dgram_pair.consumePendingRx(lssl) or l.dgram_pair.hasPendingTx()) res.did_work = true;
    _ = c.SSL_handle_events(lssl);
    if (l.dgram_pair.hasPendingTx()) res.did_work = true;

    // Accept any new inbound QUIC connections from the main listener.
    while (c.SSL_accept_connection(lssl, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |accepted| {
        res.did_work = true;
        _ = c.SSL_set_blocking_mode(accepted, 0);
        _ = c.SSL_set_default_stream_mode(accepted, c.SSL_DEFAULT_STREAM_MODE_NONE);

        ep.tracker.reserveHandshake(ep.backing_allocator, null) catch {
            closeAndFreeQuicSsl(accepted, .{ .listener = l }, ep.io);
            continue;
        };
        l.pending.append(ep.allocator(), .{
            .ssl = accepted,
            .started_at_ns = now_ns,
            .started_rev_seq = ep.revocation_seq.load(.acquire),
            .ephemeral_route = null,
        }) catch {
            ep.tracker.releaseHandshake(null);
            closeAndFreeQuicSsl(accepted, .{ .listener = l }, ep.io);
            continue;
        };
    }
    openssl.drainOpenSslErrors();

    // Drive each isolated `octoii-relay.v1` ephemeral route listener and bind accepted
    // QUIC handshakes directly to their owning `EphemeralRelayRoute`.
    for (l.ephemeral_routes.items) |r| {
        if (!r.isAliveForGen(l.active_relay_gen)) continue;
        const rssl = r.listener_ssl orelse continue;
        if (r.dgram_pair.consumePendingRx(rssl) or r.dgram_pair.hasPendingTx()) res.did_work = true;
        _ = c.SSL_handle_events(rssl);
        if (r.dgram_pair.hasPendingTx()) res.did_work = true;
        if (r.relay_failed or l.active_relay_gen == 0 or r.wss_gen != l.active_relay_gen) continue;
        while (c.SSL_accept_connection(rssl, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |accepted| {
            res.did_work = true;
            _ = c.SSL_set_blocking_mode(accepted, 0);
            _ = c.SSL_set_default_stream_mode(accepted, c.SSL_DEFAULT_STREAM_MODE_NONE);

            ep.tracker.reserveHandshake(ep.backing_allocator, null) catch {
                closeAndFreeQuicSsl(accepted, .{ .listener = l }, ep.io);
                continue;
            };
            r.retain();
            r.active_refs += 1;
            l.pending.append(ep.allocator(), .{
                .ssl = accepted,
                .started_at_ns = now_ns,
                .started_rev_seq = ep.revocation_seq.load(.acquire),
                .ephemeral_route = r,
            }) catch {
                ep.tracker.releaseHandshake(null);
                closeAndFreeQuicSsl(accepted, .{ .listener = l }, ep.io);
                if (r.active_refs > 0) r.active_refs -= 1;
                r.release();
                continue;
            };
        }
        openssl.drainOpenSslErrors();
    }

    // Advance pending inbound handshakes.
    const dial_timeout_ns: i96 = @as(i96, ep.limits.dial_timeout_ms) * std.time.ns_per_ms;
    var pi: usize = 0;
    while (pi < l.pending.items.len) {
        const p = l.pending.items[pi];
        const elapsed_ms = @divTrunc(now_ns - p.started_at_ns, std.time.ns_per_ms);
        const eph_invalid = if (p.ephemeral_route) |r|
            (r.revoked or r.failed or r.detached or r.relay_failed or l.active_relay_gen == 0 or r.wss_gen != l.active_relay_gen)
        else
            false;
        if (elapsed_ms > ep.limits.dial_timeout_ms or eph_invalid) {
            res.did_work = true;
            _ = l.pending.swapRemove(pi);
            ep.tracker.releaseHandshake(null);
            closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
            if (p.ephemeral_route) |r| {
                if (r.active_refs > 0) r.active_refs -= 1;
                r.release();
            }
            continue;
        }

        const rc = c.SSL_accept(p.ssl);
        if (rc == 1) {
            res.did_work = true;
            _ = l.pending.swapRemove(pi);
            var keep_eph_ref = false;
            defer if (!keep_eph_ref) {
                if (p.ephemeral_route) |r| {
                    if (r.active_refs > 0) r.active_refs -= 1;
                    r.release();
                }
            };
            const peer_cert = c.SSL_get1_peer_certificate(p.ssl);
            if (peer_cert == null) {
                ep.tracker.releaseHandshake(null);
                closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                continue;
            }
            defer c.X509_free(peer_cert.?);

            const peer_id = switch (openssl.validatePeerCert(peer_cert.?, .client, null)) {
                .ok => |pid| pid,
                .err => {
                    ep.tracker.releaseHandshake(null);
                    closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                    continue;
                },
            };

            if (p.ephemeral_route) |r| {
                const outer_ok = peer_id.eql(r.peer) and !r.revoked and !r.failed and !r.detached and !r.relay_failed and l.active_relay_gen != 0 and r.wss_gen == l.active_relay_gen;
                const port_ok = if (l.port.routes.len > 0) blk: {
                    if (l.port.findRouteByPeer(peer_id)) |route| {
                        break :blk !route.revoked and !route.opening and !route.failed;
                    }
                    break :blk !l.port.strict_routes;
                } else true;
                if (!outer_ok or !port_ok) {
                    ep.tracker.releaseHandshake(null);
                    closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                    continue;
                }
            } else if (l.port.routes.len > 0) {
                const allowed_on_port = if (l.port.findRouteByPeer(peer_id)) |route|
                    route.admitsHandshake(peer_id, p.started_at_ns)
                else
                    !l.port.strict_routes;
                if (!allowed_on_port) {
                    ep.tracker.releaseHandshake(null);
                    closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                    continue;
                }
            }
            const sel_alpn = openssl.getSelectedAlpn(p.ssl) orelse {
                ep.tracker.releaseHandshake(null);
                closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                continue;
            };

            // F2 invite routes strictly restrict accepted ALPNs to the invite's dedicated
            // pairing/repair ALPN — ordinary service ALPNs are rejected immediately before admission!
            if (p.ephemeral_route) |r| {
                if (r.isInviteRoute() and !std.mem.eql(u8, sel_alpn, r.inviteAlpn())) {
                    ep.tracker.releaseHandshake(null);
                    closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                    continue;
                }
            }

            // Derive immutable connection provenance strictly from actual ingress before
            // invoking any admission callback or queueing.
            var inbound_origin: types.ConnectionOrigin = if (p.ephemeral_route) |r|
                if (r.isInviteRoute())
                    .{ .relay_invite = .{
                        .invite_id = r.invite_id,
                        .listener_generation = r.wss_gen,
                        .listener_lease_id = r.listener_lease_id,
                        .targeted_repair = r.isTargetedRepair(),
                    } }
                else
                    .{ .relay = .{
                        .listener_generation = r.wss_gen,
                        .listener_lease_id = r.listener_lease_id,
                    } }
            else blk_orig: {
                if (l.port.routes.len > 0) {
                    if (l.port.findRouteByPeer(peer_id)) |route| {
                        if (route.active == .relay and l.active_relay_gen != 0) {
                            break :blk_orig .{ .relay = .{
                                .listener_generation = l.active_relay_gen,
                                .listener_lease_id = 0,
                            } };
                        }
                    }
                }
                break :blk_orig .{ .direct = {} };
            };
            var direct_window_expires_ns: i96 = 0;

            if (newly_ready_count.* < newly_ready.len) {
                const maybe_slot: ?*InboundAdmissionSlot = blk: {
                    ep.mutex.lockUncancelable(ep.io);
                    defer ep.mutex.unlock(ep.io);
                    if (ep.isClosing()) break :blk null;
                    const pentry = ep.protocols.get(sel_alpn) orelse break :blk null;
                    if (pentry.removed) break :blk null;

                    // On ordinary Direct UDP ingress, check whether a local short-lived Direct
                    // pairing or targeted revocation-repair window matches `(peer_id, sel_alpn, gen)`.
                    if (p.ephemeral_route == null and inbound_origin == .direct) {
                        const cur_rev = ep.currentRevokeSeqLocked(peer_id);
                        const is_rev = cur_rev != null;
                        if (ep.direct_windows.matchInbound(peer_id, sel_alpn, pentry.generation, now_ns, is_rev, cur_rev)) |wm| {
                            inbound_origin = .{ .direct_window = .{
                                .window_id = wm.window_id,
                                .protocol_generation = wm.protocol_generation,
                                .targeted_repair = wm.targeted_repair,
                            } };
                            direct_window_expires_ns = wm.expires_ns;
                        }
                    }

                    if (!admission_policy.originMatches(pentry.config.allowed_origin, inbound_origin.kind())) {
                        break :blk null;
                    }
                    if (ephemeral.isInboundConnRevokedLocked(ep, peer_id, p.started_rev_seq, p.ephemeral_route, sel_alpn, inbound_origin, true, now_ns)) {
                        break :blk null;
                    }
                    break :blk ep.acquireInboundSlotLocked(l, peer_id);
                };
                const slot = maybe_slot orelse {
                    ep.tracker.releaseHandshake(null);
                    closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                    continue;
                };
                var item = ReadyInbound{
                    .started_at_ns = p.started_at_ns,
                    .started_rev_seq = p.started_rev_seq,
                    .ssl = p.ssl,
                    .peer_id = peer_id,
                    .slot = slot,
                    .ephemeral_route = p.ephemeral_route,
                    .origin = inbound_origin,
                    .direct_window_expires_ns = direct_window_expires_ns,
                    .alpn_buf = undefined,
                    .alpn_len = @intCast(sel_alpn.len),
                };
                @memcpy(item.alpn_buf[0..sel_alpn.len], sel_alpn);
                newly_ready[newly_ready_count.*] = item;
                newly_ready_count.* += 1;
                keep_eph_ref = true;
            } else {
                ep.tracker.releaseHandshake(null);
                closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
            }
        } else {
            const err_code = c.SSL_get_error(p.ssl, rc);
            if (err_code != c.SSL_ERROR_WANT_READ and err_code != c.SSL_ERROR_WANT_WRITE) {
                res.did_work = true;
                _ = l.pending.swapRemove(pi);
                ep.tracker.releaseHandshake(null);
                closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                if (p.ephemeral_route) |r| {
                    if (r.active_refs > 0) r.active_refs -= 1;
                    r.release();
                }
                continue;
            }
            // Exact handshake deadline for this pending connection.
            res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, p.started_at_ns +| dial_timeout_ns);
            pi += 1;
        }
    }

    // Advance active server connections in round-robin order for fairness.
    const conn_len = l.connections.items.len;
    if (conn_len > 0) {
        const start = l.rr_cursor % conn_len;
        var offset: usize = 0;
        while (offset < conn_len) : (offset += 1) {
            const conn = l.connections.items[(start + offset) % conn_len];
            if (conn.closed) continue;
            if (conn.ssl != null) {
                const before_in = conn.incoming_streams.items.len;
                conn.checkRemoteCloseLocked();
                if (conn.closed) {
                    res.did_work = true;
                } else {
                    conn.pollIncomingStreamsLocked();
                    if (conn.incoming_streams.items.len != before_in) res.did_work = true;
                    for (conn.streams.items) |st| {
                        const before_q = st.tracked_queued_bytes;
                        conn.syncStreamWriteUsageLocked(st);
                        if (st.tracked_queued_bytes != before_q) res.did_work = true;
                    }
                }
            }
        }
        l.rr_cursor +%= 1;
    }

    if (l.dgram_pair.consumePendingRx(lssl)) {
        res.did_work = true;
        _ = c.SSL_handle_events(lssl);
    }
    for (l.ephemeral_routes.items) |r| {
        if (!r.isAliveForGen(l.active_relay_gen)) continue;
        if (r.listener_ssl) |rssl| {
            if (r.dgram_pair.consumePendingRx(rssl)) {
                res.did_work = true;
                _ = c.SSL_handle_events(rssl);
            }
        }
    }
    if (l.dgram_pair.hasPendingTx()) res.did_work = true;
    const owner = TransportOwner{ .listener = l };
    if (owner.flushOutgoingLocked(ep.io) > 0) res.did_work = true;
    if (tickEphemeralRoutesLocked(ep, l, now_ns, &torn_invites)) res.did_work = true;

    // Exact nearest monotonic deadline across main listener, pending handshakes,
    // all active ephemeral route listeners/liveness timers, and path probes.
    const lssl_dl = sslNextDeadlineNs(lssl, now_ns, &ep.listener_sched);
    res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, lssl_dl);
    res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, nextPortDeadlineNs(&l.port, now_ns));
    for (l.ephemeral_routes.items) |r| {
        res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, nextEphemeralRouteDeadlineNs(ep, l, r, now_ns));
    }

    if (l.class_upgrade_wake.swap(false, .acq_rel)) res.did_work = true;
    for (l.connections.items) |conn| conn.publishPathStatusLocked();
    _ = control_ready;
    if (res.did_work) {
        l.io_progress_seq +%= 1;
        l.cond.broadcast(ep.io);
    }
    return res;
}

/// Single per-Endpoint Reactor executor (RFC-0006): uniformly drives inbound listener,
/// outbound IPv4 and IPv6 client domains, single-writer command queue, control wakeups,
/// and nearest true deadline in one OS multiplexer loop with zero fixed-interval polling.
fn reactorLoop(ep: *EndpointState) void {
    defer openssl.threadStop();
    ep.writer_guard.enter();
    ep.cmd_queue.markRunning(ep.io);
    defer {
        ep.writer_guard.leave();
        ep.cmd_queue.markStoppedAndAbortAll(ep.io);
    }

    var rx_buf: [2048]u8 = undefined;
    var next_deadline_ns: ?i96 = 0; // Run one immediate initial step on startup.
    var rr_turn: usize = 0;

    while (!ep.isClosing()) {
        if (async_api.isShutdownPending(ep)) {
            if (ep.on_reactor_shutdown) |sd_fn| sd_fn(ep);
            break;
        }
        const l_opt = ep.listener_atomic.load(.acquire);
        const cv4_opt = ep.client_v4_atomic.load(.acquire);
        const cv6_opt = ep.client_v6_atomic.load(.acquire);
        if (ep.relay_session_atomic.load(.acquire)) |rs| {
            const pre_now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
            const rec_pre = relay_session.stepRelayRecoveryOnReactor(ep, rs, pre_now_ns);
            if (rec_pre.needs_immediate_next) {
                next_deadline_ns = 0;
            } else {
                next_deadline_ns = mergeDeadline(next_deadline_ns, rec_pre.next_deadline_ns);
            }
        }
        // Flush coalesced status wakeups strictly outside all SDK locks before sleeping.
        ep.flushStatusWake();
        // Re-load after `stepRelayRecoveryOnReactor` in case a canceled attach detached & freed `rs`.
        const relay_opt = ep.relay_session_atomic.load(.acquire);

        var interests: [wake.max_wait_sockets]wake.SocketInterest = undefined;
        var n_socks: usize = 0;
        var l_idx: ?usize = null;
        var cv4_idx: ?usize = null;
        var cv6_idx: ?usize = null;
        var relay_idx: ?usize = null;
        var relay_ctrl_idx: ?usize = null;

        if (l_opt) |l| {
            if (l.port.socket) |sock| {
                l_idx = n_socks;
                interests[n_socks] = .{ .fd = sock.handle, .want_read = true };
                n_socks += 1;
            }
        }
        if (cv4_opt) |cl| {
            if (cl.port.socket) |sock| {
                cv4_idx = n_socks;
                interests[n_socks] = .{ .fd = sock.handle, .want_read = true };
                n_socks += 1;
            }
        }
        if (cv6_opt) |cl| {
            if (cl.port.socket) |sock| {
                cv6_idx = n_socks;
                interests[n_socks] = .{ .fd = sock.handle, .want_read = true };
                n_socks += 1;
            }
        }
        if (relay_opt) |rs| {
            if (rs.active_client) |rc| {
                relay_idx = n_socks;
                interests[n_socks] = .{
                    .fd = rc.socketHandle(),
                    .want_read = rc.wantsRead(),
                    .want_write = rc.wantsWrite(),
                };
                n_socks += 1;
                if (rc.hasBufferedInput()) next_deadline_ns = 0;
            }
            if (rs.active_control) |ctrl| {
                relay_ctrl_idx = n_socks;
                interests[n_socks] = .{
                    .fd = ctrl.socketHandle(),
                    .want_read = ctrl.wantsRead(),
                    .want_write = ctrl.wantsWrite() or !rs.pending_ctrl_tx.isEmpty(),
                };
                n_socks += 1;
                if (ctrl.hasBufferedInput()) next_deadline_ns = 0;
            }
        }

        const wait_start_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
        const wait_ms_opt: ?u32 = if (next_deadline_ns) |dl| blk: {
            if (dl <= wait_start_ns) break :blk 0;
            const rem = @divTrunc((dl - wait_start_ns) + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
            break :blk @intCast(@min(rem, std.math.maxInt(u32)));
        } else null;
        ep.reactor_sched.recordWait(wait_ms_opt);
        if (l_opt != null) ep.listener_sched.recordWait(wait_ms_opt);
        if (cv4_opt != null or cv6_opt != null) ep.client_sched.recordWait(wait_ms_opt);
        if (relay_idx != null) ep.relay_sched.recordWait(wait_ms_opt);

        const wait_out = ep.reactor_wake.waitMulti(ep.io, interests[0..n_socks], next_deadline_ns);
        _ = ep.reactor_sched.turns.fetchAdd(1, .monotonic);
        if (l_opt != null) _ = ep.listener_sched.turns.fetchAdd(1, .monotonic);
        if (cv4_opt != null or cv6_opt != null) _ = ep.client_sched.turns.fetchAdd(1, .monotonic);

        if (ep.isClosing()) {
            _ = ep.reactor_sched.cancel_wakes.fetchAdd(1, .monotonic);
            if (l_opt != null) _ = ep.listener_sched.cancel_wakes.fetchAdd(1, .monotonic);
            if (cv4_opt != null or cv6_opt != null) _ = ep.client_sched.cancel_wakes.fetchAdd(1, .monotonic);
            if (relay_idx != null) _ = ep.relay_sched.cancel_wakes.fetchAdd(1, .monotonic);
            break;
        }
        if (async_api.isShutdownPending(ep)) {
            if (ep.on_reactor_shutdown) |sd_fn| sd_fn(ep);
            break;
        }

        if (wait_out.control_ready) {
            _ = ep.reactor_sched.control_wakes.fetchAdd(1, .monotonic);
            if (l_opt != null) _ = ep.listener_sched.control_wakes.fetchAdd(1, .monotonic);
            if (cv4_opt != null or cv6_opt != null) _ = ep.client_sched.control_wakes.fetchAdd(1, .monotonic);
        }
        if (wait_out.anySocketReady()) {
            _ = ep.reactor_sched.udp_rx_wakes.fetchAdd(1, .monotonic);
        }

        // Drain bounded per-turn batch of single-writer Reactor commands BEFORE stepping
        // engines so command bursts never starve sockets, timers, or sibling streams.
        const drained_pre = ep.cmd_queue.drainBatch(ep.io, cmd.default_drain_batch_limit);
        if (ep.isClosing()) break;

        const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
        var newly_ready: [16]ReadyInbound = undefined;
        var newly_ready_count: usize = 0;

        // Re-load domain & relay pointers after wait so newly attached domains or
        // newly handshook Relay clients signaled via `reactor_wake` activate immediately.
        const l_cur = ep.listener_atomic.load(.acquire);
        const cv4_cur = ep.client_v4_atomic.load(.acquire);
        const cv6_cur = ep.client_v6_atomic.load(.acquire);
        var relay_rec_work = false;
        var relay_rec_dl: ?i96 = null;
        if (ep.relay_session_atomic.load(.acquire)) |rs| {
            const rec_post = relay_session.stepRelayRecoveryOnReactor(ep, rs, now_ns);
            relay_rec_work = rec_post.did_work;
            relay_rec_dl = rec_post.next_deadline_ns;
        }

        const l_readable = if (l_idx) |idx| wait_out.isReadable(idx) else false;
        const cv4_readable = if (cv4_idx) |idx| wait_out.isReadable(idx) else false;
        const cv6_readable = if (cv6_idx) |idx| wait_out.isReadable(idx) else false;
        const relay_readable = if (relay_idx) |idx| wait_out.isReadable(idx) else false;
        const relay_writable = if (relay_idx) |idx| wait_out.isWritable(idx) else false;
        const relay_err = if (relay_idx) |idx| wait_out.hasError(idx) else false;
        const ctrl_readable = if (relay_ctrl_idx) |idx| wait_out.isReadable(idx) else false;
        const ctrl_writable = if (relay_ctrl_idx) |idx| wait_out.isWritable(idx) else false;
        const ctrl_err = if (relay_ctrl_idx) |idx| wait_out.hasError(idx) else false;
        if (l_readable) _ = ep.listener_sched.udp_rx_wakes.fetchAdd(1, .monotonic);
        if (cv4_readable or cv6_readable) _ = ep.client_sched.udp_rx_wakes.fetchAdd(1, .monotonic);

        var any_work = drained_pre.drained > 0 or relay_rec_work;
        var l_work = false;
        var c_work = false;
        var relay_work = relay_rec_work;
        var relay_needs_immediate = false;
        var merged_dl: ?i96 = relay_rec_dl;

        // Step steady-state WSS Relay control & ingress BEFORE QUIC stepping so newly synced
        // contact grants and incoming Relay QUIC datagrams advance on this exact same turn.
        // Re-load `relay_session_atomic` after `stepRelayRecoveryOnReactor` in case a canceled
        // attach detached & freed the session on this turn!
        if (ep.relay_session_atomic.load(.acquire)) |rs| {
            const c_step = relay_session.stepRelayControlOnReactor(ep, rs, ctrl_readable, ctrl_writable, ctrl_err, now_ns);
            if (c_step.did_work) {
                any_work = true;
                relay_work = true;
            }
            if (c_step.needs_immediate_next) relay_needs_immediate = true;
            merged_dl = mergeDeadline(merged_dl, c_step.next_deadline_ns);

            const r_in = relay_session.stepRelayIngressOnReactor(ep, rs, relay_readable, relay_writable, relay_err, now_ns);
            if (r_in.did_work) {
                any_work = true;
                relay_work = true;
            }
            if (r_in.needs_immediate_next) relay_needs_immediate = true;
            merged_dl = mergeDeadline(merged_dl, r_in.next_deadline_ns);
        }

        // Service inbound listener, outbound IPv4, and outbound IPv6 in round-robin order.
        for (0..3) |slot_off| {
            switch ((rr_turn + slot_off) % 3) {
                0 => if (l_cur) |l| {
                    const r = stepListenerLocked(ep, l, l_readable, wait_out.control_ready, now_ns, &rx_buf, &newly_ready, &newly_ready_count);
                    if (r.did_work) {
                        any_work = true;
                        l_work = true;
                    }
                    merged_dl = mergeDeadline(merged_dl, r.next_deadline_ns);
                },
                1 => if (cv4_cur) |cl| {
                    const r = stepClientLocked(ep, cl, cv4_readable, wait_out.control_ready, now_ns, &rx_buf);
                    if (r.did_work) {
                        any_work = true;
                        c_work = true;
                    }
                    merged_dl = mergeDeadline(merged_dl, r.next_deadline_ns);
                },
                2 => if (cv6_cur) |cl| {
                    const r = stepClientLocked(ep, cl, cv6_readable, wait_out.control_ready, now_ns, &rx_buf);
                    if (r.did_work) {
                        any_work = true;
                        c_work = true;
                    }
                    merged_dl = mergeDeadline(merged_dl, r.next_deadline_ns);
                },
                else => unreachable,
            }
        }
        rr_turn +%= 1;

        const async_step = async_api.stepOnReactor(ep, cmd.default_drain_batch_limit);
        if (async_step.did_work) any_work = true;
        merged_dl = mergeDeadline(merged_dl, async_api.nextDeadlineNs(ep));

        const dw_dl = admission.stepDirectWindowsOnReactor(ep, now_ns);
        merged_dl = mergeDeadline(merged_dl, dw_dl);

        const drained_post = ep.cmd_queue.drainBatch(ep.io, cmd.default_drain_batch_limit);
        if (drained_post.drained > 0) any_work = true;
        if (async_api.flushPendingProbeSettlementsOnReactor(ep)) any_work = true;

        // Flush outgoing Relay QUIC/control packets generated by QUIC stepping and
        // `drained_post` commands on this very same Reactor turn!
        // Re-load `relay_session_atomic` after `async_api.stepOnReactor` in case `cancelOp`
        // detached & freed an in-flight attach session on this turn!
        if (ep.relay_session_atomic.load(.acquire)) |rs| {
            const c_post = relay_session.stepRelayControlOnReactor(ep, rs, false, false, false, now_ns);
            if (c_post.did_work) {
                any_work = true;
                relay_work = true;
            }
            if (c_post.needs_immediate_next) relay_needs_immediate = true;
            merged_dl = mergeDeadline(merged_dl, c_post.next_deadline_ns);

            const r_out = relay_session.flushRelayEgressOnReactor(ep, rs, now_ns);
            if (r_out.did_work) {
                any_work = true;
                relay_work = true;
            }
            if (r_out.needs_immediate_next) relay_needs_immediate = true;
            merged_dl = mergeDeadline(merged_dl, r_out.next_deadline_ns);
        }

        if (relay_readable or relay_writable or relay_err or relay_work) {
            _ = ep.relay_sched.turns.fetchAdd(1, .monotonic);
            if (wait_out.control_ready and !relay_readable and !relay_writable and !relay_err) {
                _ = ep.relay_sched.control_wakes.fetchAdd(1, .monotonic);
            }
        }

        if (wait_out.timed_out) {
            if (any_work) {
                _ = ep.reactor_sched.timeout_work_wakes.fetchAdd(1, .monotonic);
            } else {
                _ = ep.reactor_sched.timeout_empty_wakes.fetchAdd(1, .monotonic);
                _ = ep.reactor_sched.empty_turns.fetchAdd(1, .monotonic);
            }
            if (l_cur != null) {
                if (l_work) {
                    _ = ep.listener_sched.timeout_work_wakes.fetchAdd(1, .monotonic);
                } else {
                    _ = ep.listener_sched.timeout_empty_wakes.fetchAdd(1, .monotonic);
                    _ = ep.listener_sched.empty_turns.fetchAdd(1, .monotonic);
                }
            }
            if (cv4_cur != null or cv6_cur != null) {
                if (c_work) {
                    _ = ep.client_sched.timeout_work_wakes.fetchAdd(1, .monotonic);
                } else {
                    _ = ep.client_sched.timeout_empty_wakes.fetchAdd(1, .monotonic);
                    _ = ep.client_sched.empty_turns.fetchAdd(1, .monotonic);
                }
            }
            if (relay_idx != null and relay_work) {
                _ = ep.relay_sched.timeout_work_wakes.fetchAdd(1, .monotonic);
            }
        }

        // Flush coalesced non-blocking status wakeups strictly outside all SDK locks.
        ep.flushStatusWake();
        next_deadline_ns = if (drained_pre.has_more or drained_post.has_more or drained_post.drained > 0 or async_step.has_more or async_step.did_work or relay_needs_immediate) 0 else merged_dl;
        ep.scheduleDrainIceOffReactor();

        // Dispatch authenticated inbound handshakes strictly to bounded worker tasks.
        // RFC-0006 §4.1: NEVER fall back to inline execution inside the Reactor on worker
        // quota exhaustion; fail closed cleanly so sibling streams and timers never stall.
        if (l_cur) |l| {
            for (newly_ready[0..newly_ready_count]) |item| {
                const Args = struct { ep: *EndpointState, ready: ReadyInbound };
                const args = Args{ .ep = ep, .ready = item };
                if (ep.tracker.reserveWorker()) |_| {
                    ep.group.concurrent(ep.io, struct {
                        fn run(a: Args) void {
                            defer if (@import("builtin").is_test) {
                                if (a.ep.test_admission_worker_done_ev) |ev| ev.set(a.ep.io);
                            };
                            defer openssl.threadStop();
                            defer a.ep.tracker.releaseWorker();
                            completeInboundAdmission(
                                a.ep,
                                a.ready.ssl,
                                a.ready.peer_id,
                                a.ready.alpn_buf[0..a.ready.alpn_len],
                                a.ready.started_at_ns,
                                a.ready.started_rev_seq,
                                a.ready.slot,
                                a.ready.ephemeral_route,
                                a.ready.origin,
                                a.ready.direct_window_expires_ns,
                            );
                        }
                    }.run, .{args}) catch {
                        ep.tracker.releaseWorker();
                        rejectUnspawnedInbound(ep, l, item);
                    };
                } else |_| {
                    rejectUnspawnedInbound(ep, l, item);
                }
            }
        }
    }
}
