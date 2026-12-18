// UDP/direct datagram dispatch and adaptive path ticks.
const std = @import("std");
const peer_address = @import("../peer_address.zig");
const path = @import("../routing/path.zig");
const path_decision = @import("../routing/path_decision.zig");
const probe = @import("../routing/probe.zig");
const direct_probe = @import("../routing/direct_probe.zig");
const wake = @import("../runtime/wake.zig");
const ice = @import("../ice/agent.zig");
const endpoint_state = @import("endpoint_state.zig");
const connection_mod = @import("connection.zig");
const async_api = @import("async_api.zig");
const EndpointState = endpoint_state.EndpointState;
const ConnectionState = connection_mod.ConnectionState;

fn isLoopbackAddr(addr: std.Io.net.IpAddress) bool {
    return switch (addr) {
        .ip4 => |v4| v4.bytes[0] == 127,
        .ip6 => |v6| blk: {
            for (v6.bytes[0..15]) |b| if (b != 0) break :blk false;
            break :blk v6.bytes[15] == 1;
        },
    };
}

// Only an admitted connection may authenticate a check. Neither the UDP
// source nor a relay's sender assertion authorizes a route change.
pub fn receiveUdp(ep: *EndpointState, engine: anytype, msg: std.Io.net.IncomingMessage) void {
    const port = &engine.port;
    // A carrier's logical tuple must not admit packets from the UDP socket.
    const source = port.findDirect(msg.from);
    if (source) |route| {
        if (route.ice_checks != null or route.carrier != null) return;
    }
    receiveDirect(ep, engine, msg, source);
}

pub fn receiveDirect(ep: *EndpointState, engine: anytype, msg: std.Io.net.IncomingMessage, source: ?*path.Route) void {
    const port = &engine.port;
    if (!probe.isProbe(msg.data)) return port.inject(&engine.dgram_pair, msg, source);
    const route = source orelse {
        if (ep.enable_direct_probe) {
            receiveOrdinaryDirectProbeLocked(ep, engine, msg);
        }
        return;
    };
    if (route.revoked or route.opening) return;
    const state = if (route.auto) |*a| a else return;
    const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
    for (engine.connections.items) |conn| {
        if (conn.closed or conn.ephemeral_route != null or !conn.peer_id.eql(route.peer)) continue;
        const keys = conn.probeKeys() orelse continue;
        const message = probe.verify(msg.data, keys.receive) orelse continue;
        switch (message.kind) {
            .request => {
                // A valid request permits receiving inner QUIC on this tuple
                // while our own challenges still travel with asymmetric loss.
                // Only our own fresh replies can change the transmit route.
                if (!state.handleRequest(now)) return;
                var buf: [probe.size]u8 = undefined;
                probe.success(&buf, message.tx, keys.send, msg.from);
                const sock_ptr: ?*const std.Io.net.Socket = if (port.socket) |*s| s else null;
                _ = route.sendDirect(sock_ptr, ep.io, &buf);
            },
            .success => {
                if (state.reply(now, message.tx, route.tracker) and route.active == .relay)
                    route.choose(.direct, .direct_validated);
            },
        }
        return;
    }
}

pub const TickResult = struct {
    did_work: bool = false,
    hit_burst_cap: bool = false,
};

pub fn tickPaths(ep: *EndpointState, engine: anytype) TickResult {
    var out: TickResult = .{};
    const port = &engine.port;
    if (port.routes.len == 0 or ep.isClosing()) return out;
    const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
    for (port.routes) |route| {
        if (route.revoked or route.opening) continue;
        if (ice.enabled and route.ice_checks != null and route.carrier != null) {
            if (ep.routeIceAgent(route)) |agent| {
                if (!agent.isPolicyValid()) {
                    out.did_work = true;
                    route.ice_epoch +%= 1;
                    ep.detachRouteIceLocked(route, .address_changed);
                    if (route.failed or route.direct_relay_lost) {
                        route.direct_relay_lost = false;
                        for (engine.connections.items) |conn| {
                            if (!conn.closed and conn.ephemeral_route == null and conn.peer_id.eql(route.peer)) conn.closeLocked(error.ConnectionLost, false);
                        }
                    }
                }
            }
        }
        if (route.carrier) |carrier| {
            var buffer: [2048]u8 = undefined;
            var drained: usize = 0;
            while (drained < 32) : (drained += 1) {
                const len = carrier.receive(carrier.context, &buffer) orelse break;
                out.did_work = true;
                if (len == 0 or len > buffer.len) continue;
                var msg: std.Io.net.IncomingMessage = .init;
                msg.from = route.direct();
                msg.data = buffer[0..len];
                receiveDirect(ep, engine, msg, route);
            }
            if (drained == 32) out.hit_burst_cap = true;
        }
        const state = if (route.auto) |*a| a else continue;
        if (state.challenge == null and now < state.next) continue;
        const action = state.tick(now, route.active == .direct, route.tracker);
        switch (action) {
            .wait => continue,
            .fallback => {
                out.did_work = true;
                route.choose(.relay, .direct_timeout);
                const d = path_decision.decideDirectLoss(.{
                    .is_ice_route = route.ice_checks != null,
                    .relay_unavailable = route.failed or route.direct_relay_lost,
                    .detach_ice_always = false,
                });
                if (d.detach_ice) {
                    route.ice_epoch +%= 1;
                    ep.detachRouteIceLocked(route, .direct_timeout);
                }
                if (d.close_connections) {
                    route.direct_relay_lost = false;
                    for (engine.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == null and conn.peer_id.eql(route.peer)) conn.closeLocked(error.ConnectionLost, false);
                    }
                }
            },
            .send => {
                const conns = engine.connections.items;
                var sent = false;
                var send_failed = false;
                if (conns.len > 0) {
                    if (state.misses > 0) route.probe_cursor +%= 1;
                    const start_idx = route.probe_cursor % conns.len;
                    for (0..conns.len) |offset| {
                        const idx = (start_idx + offset) % conns.len;
                        const conn = conns[idx];
                        if (conn.closed or conn.ephemeral_route != null or !conn.peer_id.eql(route.peer)) continue;
                        const keys = conn.probeKeys() orelse continue;
                        var tx: probe.Tx = undefined;
                        ep.io.random(&tx);
                        if (!state.start(now, tx, route.tracker)) break;
                        var packet: [probe.size]u8 = undefined;
                        probe.request(&packet, tx, keys.send);
                        const sock_ptr: ?*const std.Io.net.Socket = if (port.socket) |*s| s else null;
                        if (!route.sendDirect(sock_ptr, ep.io, &packet)) {
                            send_failed = true;
                            out.did_work = true;
                            switch (state.onSendFailed(now, route.active == .direct, route.tracker)) {
                                .retry_later => {},
                                .fallback_local_unavailable => {
                                    route.choose(.relay, .address_changed);
                                    const d = path_decision.decideDirectLoss(.{
                                        .is_ice_route = route.ice_checks != null,
                                        .relay_unavailable = route.failed or route.direct_relay_lost,
                                        .detach_ice_always = true,
                                    });
                                    if (d.detach_ice) {
                                        route.ice_epoch +%= 1;
                                        ep.detachRouteIceLocked(route, .address_changed);
                                    }
                                    if (d.close_connections) {
                                        route.direct_relay_lost = false;
                                        for (engine.connections.items) |c_item| {
                                            if (!c_item.closed and c_item.ephemeral_route == null and c_item.peer_id.eql(route.peer)) {
                                                c_item.closeLocked(error.ConnectionLost, false);
                                            }
                                        }
                                    }
                                },
                            }
                            break;
                        }
                        state.onSendSucceeded();
                        route.probe_cursor = idx;
                        sent = true;
                        out.did_work = true;
                        break;
                    }
                }
                if (!sent and !send_failed and state.challenge == null) {
                    // Idle bindings generate no network traffic.
                    state.deferIdle(now);
                }
            },
        }
    }
    return out;
}

// ===========================================================================
// Experimental 0.6.2 Ordinary Direct-Only Coalesced Probe Datapath
// Strictly isolated from `route.auto` (`EXPORTER-octoii-net-conn-probe-v1`).
// ===========================================================================

fn portAllowsDirectProbeTo(port: *const path.Port, dest: std.Io.net.IpAddress) bool {
    if (port.closed or port.direct_disabled or port.pin_failed) return false;
    if (port.socket == null) return false;
    if (port.pinned_non_loopback and isLoopbackAddr(dest)) return false;
    return true;
}

/// Process an authenticated Direct probe message on `conn`.
/// Returns `true` iff the message was accepted as fresh/valid for `conn` and may
/// bind/rebind `conn.direct_remote_addr` and the demux tuple to `from`.
/// Expired, wrong-tx, or stale-epoch `.success` replies return `false` so they
/// NEVER overwrite `direct_remote_addr` or the demux tuple.
fn handleAuthenticatedDirectProbeLocked(
    ep: *EndpointState,
    engine: anytype,
    conn: *ConnectionState,
    keys: *const @import("engines.zig").ProbeKeys,
    message: probe.Message,
    from: std.Io.net.IpAddress,
    now_ns: i96,
) bool {
    switch (message.kind) {
        .request => {
            if (!portAllowsDirectProbeTo(&engine.port, from)) return false;
            if (!conn.direct_probe_reply_limiter.allow(now_ns)) return false;
            const sock = engine.port.socket orelse return false;
            var reply_buf: [probe.size]u8 = undefined;
            probe.success(&reply_buf, message.tx, keys.send, from);
            _ = wake.trySendUdpNonBlock(sock.handle, from, &reply_buf);
            return true;
        },
        .success => {
            _ = syncDirectProbeNetworkEpochLocked(ep, conn);
            const batch = conn.direct_probe_machine.onReply(
                now_ns,
                message.tx,
                conn.direct_probe_machine.path_gen,
                conn.direct_probe_machine.revocation_epoch,
                &ep.tracker,
            );
            if (batch.len > 0) {
                async_api.queueDirectProbeCompletionBatchOnReactor(ep, &batch);
                return true;
            }
            return false;
        },
    }
}

fn receiveOrdinaryDirectProbeLocked(ep: *EndpointState, engine: anytype, msg: std.Io.net.IncomingMessage) void {
    const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    receiveOrdinaryDirectProbeAtLocked(ep, engine, msg, now_ns);
}

pub fn receiveOrdinaryDirectProbeAtLocked(
    ep: *EndpointState,
    engine: anytype,
    msg: std.Io.net.IncomingMessage,
    now_ns: i96,
) void {
    ep.assertReactorWriter();
    const port = &engine.port;
    if (!portAllowsDirectProbeTo(port, msg.from)) return;
    const demux = &engine.direct_probe_demux;
    if (demux.registered_count == 0) return;

    // 1. O(1) bounded tuple lookup (checks ONLY connections bound to `msg.from`).
    var it = demux.iterateTuple(msg.from);
    while (it.next()) |entry| {
        const conn: *ConnectionState = @ptrFromInt(entry.handle);
        if (conn.closed or conn.revoked_atomic.load(.acquire)) continue;
        if (conn.direct_probe_machine.capability != .supported) continue;
        const keys = conn.connProbeKeys() orelse continue;
        const message = probe.verify(msg.data, keys.receive) orelse continue;
        _ = handleAuthenticatedDirectProbeLocked(ep, engine, conn, keys, message, msg.from, now_ns);
        return;
    }

    var did_fallback_scan = false;

    // 2. Bounded unbound-connection lookup (newly accepted server connections awaiting
    //    their first cryptographically authenticated Direct probe to bind `msg.from`).
    //    A miss here falls through to step 3 so an unrelated unbound connection NEVER
    //    blocks NAT rebind for already-bound connections; failure accounting happens once.
    if (demux.hasUnbound()) {
        if (!demux.canScanUnbound(now_ns)) return;
        did_fallback_scan = true;
        var uit = demux.iterateUnbound();
        while (uit.next()) |entry| {
            const conn: *ConnectionState = @ptrFromInt(entry.handle);
            if (conn.closed or conn.revoked_atomic.load(.acquire)) continue;
            if (conn.direct_probe_machine.capability != .supported) continue;
            const keys = conn.connProbeKeys() orelse continue;
            const message = probe.verify(msg.data, keys.receive) orelse continue;
            if (handleAuthenticatedDirectProbeLocked(ep, engine, conn, keys, message, msg.from, now_ns)) {
                demux.bindTuple(entry.slot_idx, msg.from);
                conn.direct_remote_addr = msg.from;
            } else {
                demux.noteAuthFailure(now_ns);
            }
            return;
        }
    }

    // 3. Gated bounded NAT-rebind scan when an already-bound connection changes UDP port.
    //    Slots already bound to `msg.from` were checked in step 1 and are skipped here, so
    //    every slot is inspected at most once across steps 1..3.
    if (demux.allowRebindScan(now_ns)) {
        did_fallback_scan = true;
        for (demux.slots, 0..) |slot, sidx| {
            if (!slot.in_use or !slot.bound) continue;
            if (peer_address.eqlNumericAddress(slot.addr, msg.from)) continue;
            const conn: *ConnectionState = @ptrFromInt(slot.handle);
            if (conn.closed or conn.revoked_atomic.load(.acquire)) continue;
            if (conn.direct_probe_machine.capability != .supported) continue;
            const keys = conn.connProbeKeys() orelse continue;
            const message = probe.verify(msg.data, keys.receive) orelse continue;
            if (handleAuthenticatedDirectProbeLocked(ep, engine, conn, keys, message, msg.from, now_ns)) {
                demux.bindTuple(@intCast(sidx), msg.from);
                conn.direct_remote_addr = msg.from;
            } else {
                demux.noteAuthFailure(now_ns);
            }
            return;
        }
    }

    if (did_fallback_scan) {
        demux.noteAuthFailure(now_ns);
    }
}

pub fn syncDirectProbeNetworkEpochLocked(ep: *EndpointState, conn: *ConnectionState) bool {
    const cur_epoch = ep.direct_network_epoch.load(.acquire);
    if (conn.direct_probe_synced_net_epoch == cur_epoch) return false;
    conn.direct_probe_synced_net_epoch = cur_epoch;
    const inv = conn.direct_probe_machine.onNetworkChanged(&ep.tracker);
    conn.direct_probe_machine.path_gen = cur_epoch;
    if (inv.len > 0) {
        async_api.queueDirectProbeCompletionBatchOnReactor(ep, &inv);
    }
    return true;
}

/// Attempt non-blocking UDP transmission for a connection in `.waiting_local_send`.
/// Always re-checks closed/revoked/network-epoch and real monotonic expiry BEFORE touching
/// the UDP socket so an already-expired EAGAIN round NEVER emits a packet on the wire.
/// Once the OS accepts a packet, peer timing starts at real send confirmation (`confirmed_ns`)
/// and NEVER misreports an already-sent packet as `.local_deferred`.
pub fn trySendDirectProbeLocked(ep: *EndpointState, conn: *ConnectionState, now_ns: i96) bool {
    ep.assertReactorWriter();
    if (conn.closed) return false;
    if (conn.revoked_atomic.load(.acquire)) {
        if (conn.direct_probe_machine.phase != .idle) {
            const b = conn.direct_probe_machine.onClosedOrRevoked(true, &ep.tracker);
            if (b.len > 0) {
                async_api.queueDirectProbeErrorBatchOnReactor(ep, &b, error.PeerRevoked);
                return true;
            }
        }
        return false;
    }
    if (conn.direct_probe_machine.fenced) return false;
    if (syncDirectProbeNetworkEpochLocked(ep, conn)) return true;
    if (conn.direct_probe_machine.phase != .waiting_local_send) return false;

    const pre_send_ns = @max(now_ns, std.Io.Clock.awake.now(ep.io).nanoseconds);
    const exp_batch = conn.direct_probe_machine.tick(pre_send_ns, &ep.tracker);
    if (exp_batch.len > 0) {
        async_api.queueDirectProbeCompletionBatchOnReactor(ep, &exp_batch);
        return true;
    }
    if (conn.direct_probe_machine.phase != .waiting_local_send) return false;

    const port = conn.owner.port();
    const tx = conn.direct_probe_machine.tx;
    const dest = conn.direct_remote_addr orelse {
        const b = conn.direct_probe_machine.onLocalSendFailed(tx, false, &ep.tracker);
        if (b.len > 0) async_api.queueDirectProbeCompletionBatchOnReactor(ep, &b);
        return true;
    };
    if (!portAllowsDirectProbeTo(port, dest)) {
        const b = conn.direct_probe_machine.onLocalSendFailed(tx, false, &ep.tracker);
        if (b.len > 0) async_api.queueDirectProbeCompletionBatchOnReactor(ep, &b);
        return true;
    }
    const sock = port.socket orelse {
        const b = conn.direct_probe_machine.onLocalSendFailed(tx, false, &ep.tracker);
        if (b.len > 0) async_api.queueDirectProbeCompletionBatchOnReactor(ep, &b);
        return true;
    };
    const keys = conn.connProbeKeys() orelse {
        const b = conn.direct_probe_machine.onLocalSendFailed(tx, false, &ep.tracker);
        if (b.len > 0) async_api.queueDirectProbeCompletionBatchOnReactor(ep, &b);
        return true;
    };

    const fault_mode: u8 = if (@import("builtin").is_test) ep.test_direct_probe_send_mode.load(.acquire) else 0;
    const send_status: wake.UdpSendStatus = switch (fault_mode) {
        1 => .would_block,
        2 => .failed,
        else => blk: {
            var pkt: [probe.size]u8 = undefined;
            probe.request(&pkt, tx, keys.send);
            break :blk wake.trySendUdpNonBlock(sock.handle, dest, &pkt);
        },
    };
    switch (send_status) {
        .sent => {
            const confirmed_ns = @max(pre_send_ns, std.Io.Clock.awake.now(ep.io).nanoseconds);
            _ = conn.direct_probe_machine.onLocalSendDispatched(
                confirmed_ns,
                tx,
                conn.direct_probe_machine.challenge_path_gen,
                conn.direct_probe_machine.challenge_rev_epoch,
            );
            return true;
        },
        .would_block => {
            _ = conn.direct_probe_machine.onLocalSendFailed(tx, true, &ep.tracker);
            const post_ns = @max(pre_send_ns, std.Io.Clock.awake.now(ep.io).nanoseconds);
            const post_exp = conn.direct_probe_machine.tick(post_ns, &ep.tracker);
            if (post_exp.len > 0) {
                async_api.queueDirectProbeCompletionBatchOnReactor(ep, &post_exp);
                return true;
            }
            return false;
        },
        .failed => {
            const b = conn.direct_probe_machine.onLocalSendFailed(tx, false, &ep.tracker);
            if (b.len > 0) async_api.queueDirectProbeCompletionBatchOnReactor(ep, &b);
            return true;
        },
    }
}

pub const DirectProbeTickResult = struct {
    did_work: bool = false,
    next_deadline_ns: ?i96 = null,
};

pub fn tickDirectProbesLocked(ep: *EndpointState, engine: anytype, now_ns: i96) DirectProbeTickResult {
    var out: DirectProbeTickResult = .{};
    if (!ep.enable_direct_probe) return out;
    for (engine.connections.items) |conn| {
        if (conn.closed) continue;
        if (conn.revoked_atomic.load(.acquire)) {
            if (conn.direct_probe_machine.phase != .idle) {
                const b = conn.direct_probe_machine.onClosedOrRevoked(true, &ep.tracker);
                if (b.len > 0) {
                    async_api.queueDirectProbeErrorBatchOnReactor(ep, &b, error.PeerRevoked);
                    out.did_work = true;
                }
            }
            continue;
        }
        if (syncDirectProbeNetworkEpochLocked(ep, conn)) out.did_work = true;
        if (conn.direct_probe_machine.phase == .idle) continue;

        // Always settle expired deadlines against fresh monotonic time BEFORE attempting
        // a retry send so an expired EAGAIN round NEVER emits a packet on the wire.
        const step_ns = @max(now_ns, std.Io.Clock.awake.now(ep.io).nanoseconds);
        const batch = conn.direct_probe_machine.tick(step_ns, &ep.tracker);
        if (batch.len > 0) {
            async_api.queueDirectProbeCompletionBatchOnReactor(ep, &batch);
            out.did_work = true;
        }
        if (conn.direct_probe_machine.phase == .waiting_local_send) {
            if (trySendDirectProbeLocked(ep, conn, step_ns)) out.did_work = true;
        }
        if (conn.direct_probe_machine.nextDeadlineNs()) |dl| {
            // While transiently blocked on local EAGAIN (`waiting_local_send`), schedule a
            // bounded 5 ms retry wake (clamped to `dl`) so slow sends recover promptly without spinning.
            const sched_ns = @max(step_ns, std.Io.Clock.awake.now(ep.io).nanoseconds);
            const eff_dl = if (conn.direct_probe_machine.phase == .waiting_local_send)
                @min(dl, sched_ns +| 5 * std.time.ns_per_ms)
            else
                dl;
            out.next_deadline_ns = if (out.next_deadline_ns) |cur| @min(cur, eff_dl) else eff_dl;
        }
    }
    return out;
}
