// UDP/direct datagram dispatch and adaptive path ticks.
const std = @import("std");
const path = @import("../routing/path.zig");
const path_decision = @import("../routing/path_decision.zig");
const probe = @import("../routing/probe.zig");
const ice = @import("../ice/agent.zig");
const endpoint_state = @import("endpoint_state.zig");
const EndpointState = endpoint_state.EndpointState;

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
    const route = source orelse return;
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
