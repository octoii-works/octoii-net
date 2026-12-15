// UDP/direct datagram dispatch, TLS exporter probe keys, ICE route detach, and adaptive path ticks.
const std = @import("std");
const path = @import("../routing/path.zig");
const probe = @import("../routing/probe.zig");
const adaptive = @import("../routing/adaptive.zig");
const ice = @import("../ice/agent.zig");
const openssl = @import("../transport/openssl.zig");
const engines = @import("engines.zig");
const endpoint_state = @import("endpoint_state.zig");
const connection_mod = @import("connection.zig");
const c = openssl.c;
const ProbeKeys = engines.ProbeKeys;
const EndpointState = endpoint_state.EndpointState;
const ConnectionState = connection_mod.ConnectionState;

pub fn keysFor(conn: *ConnectionState) ?*const ProbeKeys {
    if (conn.closed) return null;
    if (conn.probe_keys == null) {
        const ssl = conn.ssl orelse return null;
        const label = "EXPORTER-octoii-net-direct-check-v1";
        var material: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &material);
        if (c.SSL_export_keying_material(ssl, &material, material.len, label, label.len, null, 0, 1) != 1) {
            openssl.drainOpenSslErrors();
            return null;
        }
        const client = conn.owner == .client;
        conn.probe_keys = .{
            .send = if (client) material[0..32].* else material[32..64].*,
            .receive = if (client) material[32..64].* else material[0..32].*,
        };
    }
    return &conn.probe_keys.?;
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
    const route = source orelse return;
    if (route.revoked or route.opening) return;
    const state = if (route.auto) |*a| a else return;
    const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
    for (engine.connections.items) |conn| {
        if (conn.closed or conn.ephemeral_route != null or !conn.peer_id.eql(route.peer)) continue;
        const keys = keysFor(conn) orelse continue;
        const message = probe.verify(msg.data, keys.receive) orelse continue;
        switch (message.kind) {
            .request => {
                if (now < state.respond_at) return;
                state.respond_at = now + 50 * std.time.ns_per_ms;
                // A valid request permits receiving inner QUIC on this tuple
                // while our own challenges still travel with asymmetric loss.
                // Only our own fresh replies can change the transmit route.
                state.peer_check_until = now + @as(i96, state.config.interval_ms) * 3 * std.time.ns_per_ms;
                var buf: [probe.size]u8 = undefined;
                probe.success(&buf, message.tx, keys.send, msg.from);
                route.sendDirect(&port.socket, ep.io, &buf);
            },
            .success => {
                if (state.reply(now, message.tx, route.tracker) and route.active == .relay)
                    route.choose(.direct, .direct_validated);
            },
        }
        return;
    }
}

pub fn routeIceAgent(route: *const path.Route) ?*ice.Agent {
    if (!ice.enabled) return null;
    const raw = route.ice_agent orelse return null;
    return @ptrCast(@alignCast(raw));
}

pub fn detachRouteIceLocked(ep: *EndpointState, route: *path.Route, reason: adaptive.Reason) void {
    if (!ice.enabled) return;
    const agent = routeIceAgent(route) orelse return;
    agent.invalidate();
    route.ice_agent = null;
    route.carrier = null;
    route.stopProbing();
    route.choose(.relay, reason);
    const retired = &ep.ice_retired;
    agent.next = retired.load(.acquire);
    while (retired.cmpxchgWeak(agent.next, agent, .acq_rel, .acquire)) |prev| agent.next = prev;
}

pub fn tickPaths(ep: *EndpointState, engine: anytype) void {
    const port = &engine.port;
    if (port.routes.len == 0 or ep.isClosing()) return;
    const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
    for (port.routes) |route| {
        if (route.revoked or route.opening) continue;
        if (ice.enabled and route.ice_checks != null and route.carrier != null) {
            if (routeIceAgent(route)) |agent| {
                if (!agent.isPolicyValid()) {
                    route.ice_epoch +%= 1;
                    detachRouteIceLocked(ep, route, .address_changed);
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
            for (0..32) |_| {
                const len = carrier.receive(carrier.context, &buffer) orelse break;
                if (len == 0 or len > buffer.len) continue;
                var msg: std.Io.net.IncomingMessage = .init;
                msg.from = route.direct();
                msg.data = buffer[0..len];
                receiveDirect(ep, engine, msg, route);
            }
        }
        const state = if (route.auto) |*a| a else continue;
        if (state.challenge == null and now < state.next) continue;
        const action = state.tick(now, route.active == .direct, route.tracker);
        switch (action) {
            .wait => continue,
            .fallback => {
                route.choose(.relay, .direct_timeout);
                if (route.failed or route.direct_relay_lost) {
                    route.direct_relay_lost = false;
                    if (route.ice_checks != null) {
                        route.ice_epoch +%= 1;
                        detachRouteIceLocked(ep, route, .direct_timeout);
                    }
                    for (engine.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == null and conn.peer_id.eql(route.peer)) conn.closeLocked(error.ConnectionLost, false);
                    }
                }
            },
            .send => {
                const conns = engine.connections.items;
                var sent = false;
                if (conns.len > 0) {
                    const start_idx = route.probe_cursor % conns.len;
                    for (0..conns.len) |offset| {
                        const idx = (start_idx + offset) % conns.len;
                        const conn = conns[idx];
                        if (conn.closed or conn.ephemeral_route != null or !conn.peer_id.eql(route.peer)) continue;
                        const keys = keysFor(conn) orelse continue;
                        var tx: probe.Tx = undefined;
                        ep.io.random(&tx);
                        if (!state.start(now, tx, route.tracker)) break;
                        var packet: [probe.size]u8 = undefined;
                        probe.request(&packet, tx, keys.send);
                        route.sendDirect(&port.socket, ep.io, &packet);
                        route.probe_cursor = idx + 1;
                        sent = true;
                        break;
                    }
                }
                if (!sent) {
                    // Idle bindings generate no network traffic.
                    state.next = now + 100 * std.time.ns_per_ms;
                }
            },
        }
    }
}
