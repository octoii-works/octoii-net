// Standalone Relay session attachment, reconnect loop, octoii-relay.v1 frame routing, and path control.
const std = @import("std");
const identity = @import("../identity.zig");
const path = @import("../routing/path.zig");
const path_decision = @import("../routing/path_decision.zig");
const path_policy = @import("../routing/path_policy.zig");
const probe = @import("../routing/probe.zig");
const adaptive = @import("../routing/adaptive.zig");
const liveness_mod = @import("../routing/liveness.zig");
const recovery = @import("../routing/recovery.zig");
const contact_sync = @import("../routing/contact_sync.zig");
const invite_window = @import("../routing/invite_window.zig");
const cmd = @import("../runtime/cmd.zig");
const async_ops = @import("../runtime/async_ops.zig");
const relay = @import("../transport/relay_client.zig");
const relay_control = @import("../transport/relay_control.zig");
const ws = @import("../transport/ws.zig");
const openssl = @import("../transport/openssl.zig");
const net_if = @import("../transport/net_if.zig");
const ice = @import("../ice/agent.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const ephemeral = @import("ephemeral.zig");
const endpoint_state = @import("endpoint_state.zig");
const lifecycle = @import("lifecycle.zig");
const dial = @import("dial.zig");
const PeerId = identity.PeerId;
const RelayBinding = types.RelayBinding;
const RelayPeer = types.RelayPeer;
const ListenerEngine = engines.ListenerEngine;
const ClientEngine = engines.ClientEngine;
const TransportOwner = engines.TransportOwner;
const EndpointState = endpoint_state.EndpointState;
const ensureClientEngine = dial.ensureClientEngine;
const findExistingEphemeralRouteLocked = ephemeral.findExistingEphemeralRouteLocked;
const findOrCreateEphemeralRouteLocked = ephemeral.findOrCreateEphemeralRouteLocked;
const createInviteEphemeralRouteLocked = ephemeral.createInviteEphemeralRouteLocked;
const teardownInviteEphemeralRouteLocked = ephemeral.teardownInviteEphemeralRouteLocked;
const closePendingForEphemeralLocked = ephemeral.closePendingForEphemeralLocked;
const handleEphemeralProbeLocked = ephemeral.handleEphemeralProbeLocked;
const detachEphemeralIceLocked = ephemeral.detachEphemeralIceLocked;
const EphemeralRelayRoute = ephemeral.EphemeralRelayRoute;
const max_ephemeral_routes_cap = ephemeral.max_ephemeral_routes_cap;

pub fn attachRelay(st: *EndpointState, config: relay.Config, binding: RelayBinding) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    var relay_cfg = config;
    if (relay_cfg.backend == .cloudflare) return error.UnsupportedCapability;
    const expected_role: relay.Role = switch (binding.role) {
        .listener => .listener,
        .dialer => .dialer,
    };
    if (relay_cfg.role) |r| {
        if (r != expected_role) return error.InvalidConfig;
    }
    relay_cfg.role = expected_role;
    try path_policy.checkRelayAttach(
        st.path_policy,
        binding.initial == .direct,
        binding.automatic != null,
        binding.ice != null,
    );
    var resolved_ice_policy = path.IcePolicy.loopback(.ip4);
    if (binding.ice) |cfg| {
        if (!ice.enabled) return error.IceUnavailable;
        if (binding.automatic != null or binding.initial != .relay) return error.InvalidRoute;
        try cfg.checks.validate();
        resolved_ice_policy = try ice.buildPolicy(
            cfg.loopback_family,
            cfg.bind_address,
            cfg.stun,
            cfg.allow_srflx,
            cfg.allowed_prefixes,
        );
    }
    if (binding.automatic) |config_auto| {
        try config_auto.validate();
        if (binding.initial != .relay) return error.InvalidRoute;
    }
    // Ephemeral v1 dialers (`route_id >= 1`) have no static direct UDP tuple;
    // direct upgrades must opt into ICE (`binding.ice`) rather than static
    // `binding.automatic` or `binding.initial == .direct`.
    if (expected_role == .dialer and (binding.automatic != null or binding.initial != .relay)) {
        return error.InvalidRoute;
    }
    if (st.isPeerRevoked(binding.remote)) return error.PeerRevoked;
    if (binding.remote.eql(st.id.peerId()) or binding.logical.getPort() == 0) return error.InvalidRoute;
    const family = std.meta.activeTag(binding.logical);
    const owner = switch (binding.role) {
        .listener => TransportOwner{ .listener = st.listener orelse if (!st.path_policy.allow_direct)
            try lifecycle.startRelayOnlyListener(st, family)
        else
            return error.NotListening },
        .dialer => TransportOwner{ .client = try ensureClientEngine(st, family) },
    };
    if (owner.port().family != family) return error.InvalidRoute;

    if (relay_cfg.reconnect) |policy| try policy.validate();
    var registration = RelayRegistration{ .config = relay_cfg };
    {
        st.client_init_mutex.lockUncancelable(st.io);
        defer st.client_init_mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;
        if (st.relay_session != null) return error.RelayAlreadyAttached;
        if (binding.role == .dialer and st.client_v4 != null and st.client_v6 != null) return error.PortBusy;

        owner.mutex().lockUncancelable(st.io);
        defer owner.mutex().unlock(st.io);
        switch (owner) {
            .client => |eng| if (eng.connections.items.len != 0 or eng.pending_dials.items.len != 0) return error.PortBusy,
            .listener => |eng| if (eng.connections.items.len != 0 or eng.pending.items.len != 0) return error.PortBusy,
        }

        const alloc = st.allocator();
        const session = try alloc.create(RelaySession);
        errdefer alloc.destroy(session);

        const route_storage = try alloc.alloc(path.Route, 1);
        errdefer alloc.free(route_storage);
        route_storage[0] = .{
            .logical = binding.logical,
            .ice_checks = if (binding.ice) |cfg| cfg.checks else null,
            .ice_policy = resolved_ice_policy,
            .auto = if (binding.automatic) |cfg| .{ .config = cfg } else null,
            .peer = binding.remote,
            .active = .relay,
            .failed = true,
            .tracker = &st.tracker,
        };
        // Pre-reserve bounded liveness-reply control budget for v1 ephemeral dialers
        // inside BudgetTracker so normal data saturation cannot starve server liveness checks.
        // Fails with ResourceExhausted if budget is too small.
        if (binding.role == .dialer) {
            if (!route_storage[0].reserveControlBudget(probe.size)) return error.ResourceExhausted;
        }
        errdefer route_storage[0].releaseControlBudget();

        const ptrs = try alloc.alloc(*path.Route, 1);
        errdefer alloc.free(ptrs);
        ptrs[0] = &route_storage[0];

        const peer_slots = try alloc.alloc(RelayPeerSlot, 1);
        errdefer alloc.free(peer_slots);
        peer_slots[0] = .{
            .peer = binding.remote,
            .initial = binding.initial,
            .automatic = binding.automatic,
            .listener_route = if (binding.role == .listener) &route_storage[0] else null,
            .client_route = if (binding.role == .dialer) &route_storage[0] else null,
        };

        session.* = .{
            .service_address = relay_cfg.address,
            .role = expected_role,
            .recovery_machine = recovery.Machine.init(relay_cfg.reconnect),
            .listener = if (owner == .listener) owner.listener else null,
            .client = if (owner == .client) owner.client else null,
            .strict_routes = true,
            .listener_routes = if (binding.role == .listener) ptrs else &.{},
            .client_routes = if (binding.role == .dialer) ptrs else &.{},
            .route_storage = route_storage,
            .peers = peer_slots,
        };

        // Transient off-Reactor initial connect worker + TCP connect helper + handshake timer.
        // All three are released immediately upon handoff to the single per-Endpoint Reactor.
        try st.tracker.reserveWorker();
        errdefer st.tracker.releaseWorker();
        try st.tracker.reserveWorker();
        errdefer st.tracker.releaseWorker();
        try st.tracker.reserveTimer();
        errdefer st.tracker.releaseTimer();

        owner.port().routes = ptrs;
        owner.port().strict_routes = true;
        owner.port().relay_wake.store(&st.reactor_wake, .release);
        st.relay_wake_sig.store(&st.reactor_wake, .release);
        errdefer {
            st.relay_wake_sig.store(null, .release);
            owner.port().relay_wake.store(null, .release);
            owner.port().routes = &.{};
            owner.port().strict_routes = !st.path_policy.allow_direct;
        }

        try st.group.concurrent(st.io, relayConnectInitialWorker, .{ st, session, &registration });
        session.ports_installed = true;
        st.relay_session = session;
        st.publishRelayStatus(session.status);
        owner.wakeSignal().signal();
    }
    st.flushStatusWake();
    registration.ready.waitUncancelable(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    if (registration.failure) |err| return err;
}

/// Attach one WSS relay session serving multiple peers in both listener and
/// outbound dialer directions simultaneously. Rejects empty slices, self-routing,
/// duplicate peers, zero ports, mismatched address families, and same-role
/// address collisions with `error.InvalidRoute`.
pub fn attachRelayPeers(st: *EndpointState, config: relay.Config, peers: []const RelayPeer) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();

    var relay_cfg = config;
    if (relay_cfg.backend == .cloudflare) return error.UnsupportedCapability;
    if (relay_cfg.role) |r| {
        if (r != .listener) return error.InvalidConfig;
    }
    relay_cfg.role = .listener;
    if (peers.len == 0) return error.InvalidRoute;
    for (peers) |p| {
        try path_policy.checkRelayAttach(
            st.path_policy,
            p.initial == .direct,
            p.automatic != null,
            p.ice != null,
        );
    }
    const listener_family = if (st.listener) |l| l.port.family else std.meta.activeTag(peers[0].dial_address);
    const client_family = std.meta.activeTag(peers[0].listen_address);

    for (peers, 0..) |p, i| {
        if (p.ice) |cfg| {
            if (!ice.enabled) return error.IceUnavailable;
            if (p.automatic != null or p.initial != .relay) return error.InvalidRoute;
            try cfg.checks.validate();
            _ = try ice.buildPolicy(
                cfg.loopback_family,
                cfg.bind_address,
                cfg.stun,
                cfg.allow_srflx,
                cfg.allowed_prefixes,
            );
        }
        if (p.automatic) |config_auto| {
            try config_auto.validate();
            if (p.initial != .relay) return error.InvalidRoute;
        }
        if (p.remote.eql(st.id.peerId())) return error.InvalidRoute;
        if (st.isPeerRevoked(p.remote)) return error.PeerRevoked;
        if (p.listen_address.getPort() == 0 or p.dial_address.getPort() == 0) return error.InvalidRoute;
        if (std.meta.activeTag(p.dial_address) != listener_family) return error.InvalidRoute;
        if (std.meta.activeTag(p.listen_address) != client_family) return error.InvalidRoute;
        for (peers[0..i]) |prev| {
            if (p.remote.eql(prev.remote)) return error.InvalidRoute;
            if (p.listen_address.eql(&prev.listen_address)) return error.InvalidRoute;
            if (p.dial_address.eql(&prev.dial_address)) return error.InvalidRoute;
        }
    }

    const listener_eng = st.listener orelse if (!st.path_policy.allow_direct)
        try lifecycle.startRelayOnlyListener(st, listener_family)
    else
        return error.NotListening;
    const client_eng = try ensureClientEngine(st, client_family);

    if (relay_cfg.reconnect) |policy| try policy.validate();
    var registration = RelayRegistration{ .config = relay_cfg };
    {
        st.client_init_mutex.lockUncancelable(st.io);
        defer st.client_init_mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;
        if (st.relay_session != null) return error.RelayAlreadyAttached;

        const alloc = st.allocator();
        const session = try alloc.create(RelaySession);
        errdefer alloc.destroy(session);

        const route_storage = try alloc.alloc(path.Route, peers.len * 2);
        errdefer alloc.free(route_storage);
        const listener_ptrs = try alloc.alloc(*path.Route, peers.len);
        errdefer alloc.free(listener_ptrs);
        const client_ptrs = try alloc.alloc(*path.Route, peers.len);
        errdefer alloc.free(client_ptrs);
        const peer_slots = try alloc.alloc(RelayPeerSlot, peers.len);
        errdefer alloc.free(peer_slots);

        for (peers, 0..) |p, idx| {
            const lr = &route_storage[idx * 2];
            const cr = &route_storage[idx * 2 + 1];
            const resolved_ice_policy = if (p.ice) |cfg|
                ice.buildPolicy(
                    cfg.loopback_family,
                    cfg.bind_address,
                    cfg.stun,
                    cfg.allow_srflx,
                    cfg.allowed_prefixes,
                ) catch unreachable
            else
                path.IcePolicy.loopback(.ip4);
            const ice_checks = if (p.ice) |cfg| cfg.checks else null;
            lr.* = .{
                .logical = p.dial_address,
                .ice_checks = ice_checks,
                .ice_policy = resolved_ice_policy,
                .auto = if (p.automatic) |cfg| .{ .config = cfg } else null,
                .peer = p.remote,
                .active = .relay,
                .failed = true,
                .tracker = &st.tracker,
            };
            cr.* = .{
                .logical = p.listen_address,
                .ice_checks = ice_checks,
                .ice_policy = resolved_ice_policy,
                .auto = if (p.automatic) |cfg| .{ .config = cfg } else null,
                .peer = p.remote,
                .active = .relay,
                .failed = true,
                .tracker = &st.tracker,
            };
            listener_ptrs[idx] = lr;
            client_ptrs[idx] = cr;
            peer_slots[idx] = .{
                .peer = p.remote,
                .initial = p.initial,
                .automatic = p.automatic,
                .listener_route = lr,
                .client_route = cr,
            };
        }

        const relay_only = !st.path_policy.allow_direct;
        session.* = .{
            .service_address = relay_cfg.address,
            .role = .listener,
            .recovery_machine = recovery.Machine.init(relay_cfg.reconnect),
            .listener = listener_eng,
            .client = client_eng,
            .strict_routes = relay_only,
            .listener_routes = listener_ptrs,
            .client_routes = client_ptrs,
            .route_storage = route_storage,
            .peers = peer_slots,
        };

        // Transient off-Reactor initial connect worker + TCP connect helper + handshake timer.
        // All three are released immediately upon handoff to the single per-Endpoint Reactor.
        try st.tracker.reserveWorker();
        errdefer st.tracker.releaseWorker();
        try st.tracker.reserveWorker();
        errdefer st.tracker.releaseWorker();
        try st.tracker.reserveTimer();
        errdefer st.tracker.releaseTimer();

        // Install routes on both ports one mutex at a time.
        {
            listener_eng.mutex.lockUncancelable(st.io);
            defer listener_eng.mutex.unlock(st.io);
            if (listener_eng.connections.items.len != 0 or listener_eng.pending.items.len != 0) return error.PortBusy;
            listener_eng.port.routes = listener_ptrs;
            listener_eng.port.strict_routes = relay_only;
            listener_eng.port.relay_wake.store(&st.reactor_wake, .release);
        }
        errdefer {
            listener_eng.mutex.lockUncancelable(st.io);
            listener_eng.port.relay_wake.store(null, .release);
            listener_eng.port.routes = &.{};
            listener_eng.port.strict_routes = relay_only;
            listener_eng.mutex.unlock(st.io);
        }
        {
            client_eng.mutex.lockUncancelable(st.io);
            defer client_eng.mutex.unlock(st.io);
            if (client_eng.connections.items.len != 0 or client_eng.pending_dials.items.len != 0) return error.PortBusy;
            client_eng.port.routes = client_ptrs;
            client_eng.port.strict_routes = relay_only;
            client_eng.port.relay_wake.store(&st.reactor_wake, .release);
        }
        errdefer {
            client_eng.mutex.lockUncancelable(st.io);
            client_eng.port.relay_wake.store(null, .release);
            client_eng.port.routes = &.{};
            client_eng.port.strict_routes = relay_only;
            client_eng.mutex.unlock(st.io);
        }
        st.relay_wake_sig.store(&st.reactor_wake, .release);
        errdefer st.relay_wake_sig.store(null, .release);

        try st.group.concurrent(st.io, relayConnectInitialWorker, .{ st, session, &registration });
        session.ports_installed = true;
        st.relay_session = session;
        st.publishRelayStatus(session.status);
        st.reactor_wake.signal();
    }
    st.flushStatusWake();
    registration.ready.waitUncancelable(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    if (registration.failure) |err| return err;
}

/// Explicit host selection for a specific peer in an attached relay session.
/// Switches both listener and dialer routes for `peer` without disturbing
/// other peers. A dead relay never allows selecting `.relay`.
pub fn selectPeerPath(st: *EndpointState, peer: PeerId, kind: path.Kind) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    if (kind == .direct) {
        try path_policy.checkDirectControlAction(st.path_policy, .select_direct);
    }
    if (st.isPeerRevoked(peer)) return error.PeerRevoked;

    st.client_init_mutex.lockUncancelable(st.io);
    // Keep the registration alive and serialize both directions with
    // competing path selections, failed registration and WSS teardown.
    defer st.client_init_mutex.unlock(st.io);
    const session = st.relay_session orelse return error.NoRoute;
    const slot = session.findPeerSlot(peer) orelse return error.NoRoute;

    if (slot.listener_route) |r| if (r.ice_checks != null) return error.InvalidRoute;
    if (slot.client_route) |r| if (r.ice_checks != null) return error.InvalidRoute;
    if (session.role == .dialer and kind == .direct) return error.InvalidRoute;
    // Validate registration/health state before mutating either direction.
    if (slot.listener_route) |lr| {
        const l = session.listener.?;
        l.mutex.lockUncancelable(st.io);
        const opening = lr.opening;
        const failed = lr.failed;
        const revoked = lr.revoked;
        l.mutex.unlock(st.io);
        if (revoked) return error.PeerRevoked;
        if (opening) return error.RegistrationPending;
        if (kind == .relay and failed) return error.ConnectionLost;
    }
    if (slot.client_route) |cr| {
        const cl = session.client.?;
        cl.mutex.lockUncancelable(st.io);
        const opening = cr.opening;
        const failed = cr.failed;
        const revoked = cr.revoked;
        cl.mutex.unlock(st.io);
        if (revoked) return error.PeerRevoked;
        if (opening) return error.RegistrationPending;
        if (kind == .relay and failed) return error.ConnectionLost;
    }

    if (slot.listener_route) |lr| {
        const l = session.listener.?;
        l.mutex.lockUncancelable(st.io);
        lr.choose(kind, .manual);
        for (l.connections.items) |conn| conn.publishPathStatusLocked();
        l.mutex.unlock(st.io);
    }
    if (slot.client_route) |cr| {
        const cl = session.client.?;
        cl.mutex.lockUncancelable(st.io);
        cr.choose(kind, .manual);
        for (cl.connections.items) |conn| conn.publishPathStatusLocked();
        cl.mutex.unlock(st.io);
    }
    st.flushStatusWake();
}

/// Explicit host selection for a single-peer relay binding.
/// Returns `error.AmbiguousPeer` when more than one peer is bound.
pub fn selectPath(st: *EndpointState, kind: path.Kind) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    if (kind == .direct) {
        try path_policy.checkDirectControlAction(st.path_policy, .select_direct);
    }
    const only_peer = blk: {
        st.client_init_mutex.lockUncancelable(st.io);
        defer st.client_init_mutex.unlock(st.io);
        const session = st.relay_session orelse return error.NoRoute;
        if (session.peers.len != 1) return error.AmbiguousPeer;
        break :blk session.peers[0].peer;
    };
    return selectPeerPath(st, only_peer, kind);
}

pub fn relayStatus(st: *EndpointState) ?recovery.Status {
    if (!st.beginOp()) return null;
    defer st.endOp();
    st.client_init_mutex.lockUncancelable(st.io);
    defer st.client_init_mutex.unlock(st.io);
    const session = st.relay_session orelse return null;
    return session.status;
}

/// Host notification after wake or a network change. Do not discard live
/// connections just because an interface changed.
pub fn networkChanged(st: *EndpointState) void {
    if (!st.beginOp()) return;
    defer st.endOp();
    defer st.drainIce();
    st.client_init_mutex.lockUncancelable(st.io);
    defer st.client_init_mutex.unlock(st.io);
    // Re-validate and re-pin every open direct UDP socket when `required_interface` is active,
    // even on endpoints without an attached Relay session. Fails closed (`port.pin_failed = true`)
    // if the required interface disappeared, and recovers cleanly once it reappears.
    if (st.path_policy.requiredInterface()) |iface| {
        if (st.listener) |l| {
            l.mutex.lockUncancelable(st.io);
            lifecycle.repinPortLocked(&l.port, iface) catch {};
            l.cond.broadcast(st.io);
            l.mutex.unlock(st.io);
        }
        inline for (.{ st.client_v4, st.client_v6 }) |maybe_cl| {
            if (maybe_cl) |cl| {
                cl.mutex.lockUncancelable(st.io);
                lifecycle.repinPortLocked(&cl.port, iface) catch {};
                cl.cond.broadcast(st.io);
                cl.mutex.unlock(st.io);
            }
        }
        st.reactor_wake.signal();
    }
    // Bump monotonic Direct network-change generation even on Direct-only endpoints with no
    // attached Relay session so active ordinary Direct probes invalidate & fence stale replies!
    _ = st.direct_network_epoch.fetchAdd(1, .acq_rel);
    if (st.enable_direct_probe_experimental) {
        st.reactor_wake.signal();
    }
    const session = st.relay_session orelse return;
    _ = session.network_epoch.fetchAdd(1, .release);
    st.reactor_wake.signal();
    inline for (.{ session.listener, session.client }) |maybe_engine| {
        if (maybe_engine) |engine| {
            engine.mutex.lockUncancelable(st.io);
            defer engine.mutex.unlock(st.io);
            engine.reactor_wake.signal();
            for (engine.port.routes) |route| {
                if (route.ice_checks != null) {
                    route.ice_epoch +%= 1;
                    engine.cond.broadcast(st.io);
                    if (!route.failed and !route.direct_relay_lost) {
                        st.detachRouteIceLocked(route, .address_changed);
                    }
                }
                if (route.auto) |*state| state.networkChanged(route.tracker);
            }
            if (@TypeOf(engine) == *ListenerEngine) {
                for (engine.ephemeral_routes.items) |r| {
                    if (r.revoked or r.failed or r.detached) continue;
                    if (r.ice_checks != null) {
                        r.ice_epoch +%= 1;
                        engine.cond.broadcast(st.io);
                        if (!r.relay_failed) {
                            detachEphemeralIceLocked(st, r, .address_changed);
                        }
                    }
                    if (r.auto) |*state| state.networkChanged(&st.tracker);
                }
            }
        }
    }
}

/// Replace the remote physical UDP tuple for one local engine. The
/// host provides a permitted candidate. QUIC keeps its logical address.
pub fn updateDirectAddress(st: *EndpointState, peer: PeerId, role: @FieldType(RelayBinding, "role"), direct_addr: std.Io.net.IpAddress) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    try path_policy.checkDirectControlAction(st.path_policy, .update_direct_address);
    st.client_init_mutex.lockUncancelable(st.io);
    defer st.client_init_mutex.unlock(st.io);
    const session = st.relay_session orelse return error.NoRoute;
    const owner: TransportOwner = switch (role) {
        .listener => .{ .listener = session.listener orelse return error.NoRoute },
        .dialer => .{ .client = session.client orelse return error.NoRoute },
    };
    owner.mutex().lockUncancelable(st.io);
    defer owner.mutex().unlock(st.io);
    const port = owner.port();
    const route = port.findRouteByPeer(peer) orelse return error.NoRoute;
    if (route.revoked) return error.PeerRevoked;
    if (route.opening) return error.RegistrationPending;
    if (route.ice_checks != null) return error.InvalidRoute;
    const checks = if (route.auto) |*a| a else return error.ManualPath;
    if (direct_addr.getPort() == 0 or std.meta.activeTag(direct_addr) != std.meta.activeTag(route.logical)) return error.InvalidRoute;
    if (port.findDirect(direct_addr)) |bound| {
        if (bound != route) return error.InvalidRoute;
        checks.networkChanged(route.tracker);
        return;
    }
    if (port.findRouteByAddress(direct_addr)) |bound| if (bound != route) return error.InvalidRoute;
    // Never strand an existing direct connection without an available carrier.
    if (route.failed) return error.ConnectionLost;
    checks.networkChanged(route.tracker);
    route.direct_address = direct_addr;
    route.choose(.relay, .address_changed);
}

pub const SessionMode = union(enum) {
    static: void,
    managed_host: void,
    scoped_dialer: PeerId,
    invite_dialer: struct {
        target: PeerId,
        claim_secret: [relay_control.invite_secret_bytes]u8,
    },
};

pub const AttachKind = union(enum) {
    managed_host: void,
    scoped_dialer: PeerId,
    invite_dialer: struct {
        target: PeerId,
        claim_secret: [relay_control.invite_secret_bytes]u8,
    },
};

pub const RelayContactsSyncResult = struct {
    listener_generation: u64,
    bound_lease_id: u64,
    applied_revision: u64,
    contact_count: u16,
};

pub const RelayInviteOptions = struct {
    /// Dedicated pairing/repair ALPN permitted on this single-use invite route.
    /// Must already be registered via `registerProtocol` on the Host; ordinary service ALPNs
    /// are strictly forbidden on invite routes.
    alpn: []const u8,
    /// Bounded invitation lifetime on the Relay in milliseconds (`[100, 300_000]`).
    ttl_ms: u32 = relay_control.default_invite_ttl_ms,
    /// Optional targeted revocation repair peer. When non-null, ONLY this exact currently-revoked
    /// `PeerId` at its current revocation generation may claim and connect on `alpn` without
    /// early `enrollPeer`; ordinary service remains strictly closed until fresh durable approval.
    target_peer: ?PeerId = null,
    /// Optional control-channel round-trip timeout for opening the invite.
    timeout_ms: ?u32 = null,
    /// Optional cooperative cancellation token (sync API only; M2 async API uses `cancelOp`).
    cancel: ?*types.CancelToken = null,
};

pub const RelayInviteOpened = struct {
    listener_generation: u64,
    bound_lease_id: u64,
    invite_id: u64,
    effective_ttl_ms: u32,
    /// Single-use 32-byte Relay reachability claim secret generated locally by the Host.
    /// Pass out-of-band alongside an INDEPENDENT application pairing proof; never embed in
    /// `PeerAddress`, never log, and never reuse after claim, close, expiry, or restart.
    claim_secret: [relay_control.invite_secret_bytes]u8,
};

pub const SyncDoneFn = *const fn (*EndpointState, async_ops.OpId, ?RelayContactsSyncResult, ?anyerror) void;
pub const SyncIsCanceledFn = *const fn (*EndpointState, async_ops.OpId) bool;
pub const InviteOpenDoneFn = *const fn (*EndpointState, async_ops.OpId, ?RelayInviteOpened, ?anyerror) void;
pub const InviteCloseDoneFn = *const fn (*EndpointState, async_ops.OpId, ?anyerror) void;

pub const SyncWaiter = struct {
    ready: std.Io.Event = .unset,
    result: ?RelayContactsSyncResult = null,
    failure: ?anyerror = null,
    cancel_token: ?*types.CancelToken = null,
};

pub const InviteOpenWaiter = struct {
    ready: std.Io.Event = .unset,
    result: ?RelayInviteOpened = null,
    failure: ?anyerror = null,
    cancel_token: ?*types.CancelToken = null,
};

pub const InviteCloseWaiter = struct {
    ready: std.Io.Event = .unset,
    failure: ?anyerror = null,
    cancel_token: ?*types.CancelToken = null,
};

pub const SyncTarget = union(enum) {
    none,
    sync: *SyncWaiter,
    async_op: struct {
        op_id: async_ops.OpId,
        done_fn: SyncDoneFn,
        is_canceled_fn: SyncIsCanceledFn,
    },
};

pub const InviteOpenTarget = union(enum) {
    none,
    sync: *InviteOpenWaiter,
    async_op: struct {
        op_id: async_ops.OpId,
        done_fn: InviteOpenDoneFn,
        is_canceled_fn: SyncIsCanceledFn,
    },
};

pub const InviteCloseTarget = union(enum) {
    none,
    sync: *InviteCloseWaiter,
    async_op: struct {
        op_id: async_ops.OpId,
        done_fn: InviteCloseDoneFn,
        is_canceled_fn: SyncIsCanceledFn,
    },
};

const PendingInviteOpenOp = struct {
    op_token: u64 = 0,
    claim_secret: [relay_control.invite_secret_bytes]u8 = @splat(0),
    target: InviteOpenTarget = .none,
};

const PendingInviteCloseOp = struct {
    op_token: u64 = 0,
    target: InviteCloseTarget = .none,
};

fn isSyncTargetCanceled(ep: *EndpointState, target: SyncTarget) bool {
    return switch (target) {
        .none => false,
        .sync => |w| if (w.cancel_token) |tok| tok.isCanceled() else false,
        .async_op => |ao| ao.is_canceled_fn(ep, ao.op_id),
    };
}

fn isInviteOpenTargetCanceled(ep: *EndpointState, target: InviteOpenTarget) bool {
    return switch (target) {
        .none => false,
        .sync => |w| if (w.cancel_token) |tok| tok.isCanceled() else false,
        .async_op => |ao| ao.is_canceled_fn(ep, ao.op_id),
    };
}

fn isInviteCloseTargetCanceled(ep: *EndpointState, target: InviteCloseTarget) bool {
    return switch (target) {
        .none => false,
        .sync => |w| if (w.cancel_token) |tok| tok.isCanceled() else false,
        .async_op => |ao| ao.is_canceled_fn(ep, ao.op_id),
    };
}

fn isScopedDialerRevoked(ep: *EndpointState, mode: SessionMode, start_rev_seq: u64) bool {
    return switch (mode) {
        .scoped_dialer => |target| ep.isPeerOpRevoked(target, start_rev_seq, null),
        .invite_dialer => |ic| ep.isPeerOpRevoked(ic.target, start_rev_seq, null),
        .static, .managed_host => false,
    };
}

pub const RelayPeerSlot = struct {
    peer: PeerId,
    initial: path.Kind,
    automatic: ?adaptive.Config = null,
    listener_route: ?*path.Route = null,
    client_route: ?*path.Route = null,
};

pub const PendingAttemptResult = union(enum) {
    none,
    succeeded: struct {
        token: u64,
        client: *relay.Client,
        control: ?*relay.Client = null,
        bound_lease_id: u64 = 0,
        max_contacts: u32 = 0,
        supports_invites: bool = false,
        attempt_rev_seq: u64 = 0,
        registration: ?*RelayRegistration = null,
    },
    failed: struct {
        token: u64,
        err: anyerror,
    },
};

pub const PendingCtrlTxKind = enum(u8) {
    contact_sync,
    invite_open,
    invite_close,
    invite_claim_ack,
};

pub const PendingCtrlTx = struct {
    buf: []u8,
    kind: PendingCtrlTxKind,
    op_token: u64,
    request_id: u64,
    wss_gen: u64,
    lease_id: u64,
};

/// Bounded FIFO staging ring for non-blocking `octoii-relay-control.v1` TX frames under
/// TCP backpressure (`0x12`, `0x20`, `0x22`, `0x25`). Fixed capacity 16 prevents any
/// control frame type from clobbering another while maintaining strict per-op cancel and
/// deadline fencing prior to first transport handoff.
pub const PendingCtrlTxQueue = struct {
    pub const cap: usize = 16;
    items: [cap]PendingCtrlTx = undefined,
    head: usize = 0,
    len: usize = 0,

    pub fn isEmpty(self: *const PendingCtrlTxQueue) bool {
        return self.len == 0;
    }

    pub fn peek(self: *const PendingCtrlTxQueue) ?PendingCtrlTx {
        if (self.len == 0) return null;
        return self.items[self.head];
    }

    pub fn push(self: *PendingCtrlTxQueue, item: PendingCtrlTx) bool {
        if (self.len >= cap) return false;
        self.items[(self.head + self.len) % cap] = item;
        self.len += 1;
        return true;
    }

    pub fn pop(self: *PendingCtrlTxQueue) ?PendingCtrlTx {
        if (self.len == 0) return null;
        const item = self.items[self.head];
        self.head = (self.head + 1) % cap;
        self.len -= 1;
        return item;
    }

    pub fn discardForToken(self: *PendingCtrlTxQueue, alloc: std.mem.Allocator, kind: PendingCtrlTxKind, op_token: u64) void {
        if (op_token == 0 or self.len == 0) return;
        var out: [cap]PendingCtrlTx = undefined;
        var out_len: usize = 0;
        var i: usize = 0;
        while (i < self.len) : (i += 1) {
            const item = self.items[(self.head + i) % cap];
            if (item.kind == kind and item.op_token == op_token) {
                alloc.free(item.buf);
            } else {
                out[out_len] = item;
                out_len += 1;
            }
        }
        for (0..out_len) |j| self.items[j] = out[j];
        self.head = 0;
        self.len = out_len;
    }

    pub fn clear(self: *PendingCtrlTxQueue, alloc: std.mem.Allocator) void {
        while (self.pop()) |item| {
            alloc.free(item.buf);
        }
    }
};

pub const RelaySession = struct {
    // Protected by client_init_mutex, except for atomics & Reactor-owned steady-state fields.
    service_address: std.Io.net.IpAddress = .{ .ip4 = .unspecified(0) },
    mode: SessionMode = .{ .static = {} },
    status: recovery.Status = .{},
    network_epoch: std.atomic.Value(u64) = .init(0),
    reenroll_epoch: std.atomic.Value(u64) = .init(0),
    role: relay.Role = .listener,
    listener: ?*ListenerEngine = null,
    client: ?*ClientEngine = null,
    ports_installed: bool = false,
    strict_routes: bool = false,
    listener_routes: []*path.Route = &.{},
    client_routes: []*path.Route = &.{},
    route_storage: []path.Route = &.{},
    peers: []RelayPeerSlot = &.{},

    // Off-Reactor handshake/reconnect handoff (protected by `ep.client_init_mutex`):
    saved: ?SavedRelay = null,
    has_pending_recovery_event: std.atomic.Value(bool) = .init(false),
    pending_result: PendingAttemptResult = .none,

    // Reactor-exclusive steady-state WSS link & Sans-I/O recovery state (accessed ONLY
    // on the Reactor thread while running, and torn down in `detachAndFree` after Reactor stops):
    recovery_machine: recovery.Machine = recovery.Machine.init(null),
    recovery_network_epoch: u64 = 0,
    recovery_reenroll_epoch: u64 = 0,
    backoff_timer_reserved: bool = false,
    active_client: ?*relay.Client = null,
    active_control: ?*relay.Client = null,
    contact_sync: ?contact_sync.Machine = null,
    invite_window: ?invite_window.Machine = null,
    next_sync_token: u64 = 1,
    active_sync_token: u64 = 0,
    active_sync_target: SyncTarget = .none,
    next_invite_req_id: u64 = invite_window.request_id_flag | 1,
    next_invite_op_token: u64 = 1,
    invite_open_ops: [invite_window.max_local_invites]PendingInviteOpenOp = @splat(.{}),
    invite_close_ops: [invite_window.max_local_invites]PendingInviteCloseOp = @splat(.{}),
    pending_ctrl_tx: PendingCtrlTxQueue = .{},
    reactor_wss_gen: u64 = 0,
    reactor_epoch: u64 = 0,
    ping_deadline_ns: i96 = 0,
    tx_stall_deadline_ns: i96 = 0,
    ctrl_tx_stall_deadline_ns: i96 = 0,
    rr_cursor: usize = 0,
    /// Bounded Reactor-exclusive tracker confirming ephemeral liveness probes ONLY when
    /// their final ciphertext byte has actually been handed to local TCP.
    pending_liveness_flushes: liveness_mod.PendingFlushQueue = .{},
    // Arm a single initial probe on the writer so unrelated QUIC traffic
    // cannot consume the test's partial-write budget.
    test_probe_budget: if (@import("builtin").is_test) ?i64 else void = if (@import("builtin").is_test) null else {},

    pub fn findPeerSlot(self: *const RelaySession, peer: PeerId) ?*const RelayPeerSlot {
        for (self.peers) |*slot| {
            if (slot.peer.eql(peer)) return slot;
        }
        return null;
    }

    pub fn clearPendingCtrlTx(self: *RelaySession, alloc: std.mem.Allocator) void {
        self.pending_ctrl_tx.clear(alloc);
    }

    pub fn allocInviteRequestId(self: *RelaySession) u64 {
        const req = self.next_invite_req_id;
        const next_low = (self.next_invite_req_id & ~invite_window.request_id_flag) +% 1;
        self.next_invite_req_id = invite_window.request_id_flag | (if (next_low == 0) 1 else next_low);
        return req;
    }

    pub fn allocInviteOpToken(self: *RelaySession) u64 {
        const tok = self.next_invite_op_token;
        self.next_invite_op_token +%= 1;
        if (self.next_invite_op_token == 0) self.next_invite_op_token = 1;
        return tok;
    }

    pub fn registerInviteOpenOp(self: *RelaySession, op_token: u64, claim_secret: [relay_control.invite_secret_bytes]u8, target: InviteOpenTarget) bool {
        for (&self.invite_open_ops) |*slot| {
            if (slot.op_token == 0) {
                slot.* = .{ .op_token = op_token, .claim_secret = claim_secret, .target = target };
                return true;
            }
        }
        return false;
    }

    pub fn registerInviteCloseOp(self: *RelaySession, op_token: u64, target: InviteCloseTarget) bool {
        for (&self.invite_close_ops) |*slot| {
            if (slot.op_token == 0) {
                slot.* = .{ .op_token = op_token, .target = target };
                return true;
            }
        }
        return false;
    }

    pub fn isInviteOpenOpCanceled(self: *const RelaySession, ep: *EndpointState, op_token: u64) bool {
        for (self.invite_open_ops) |slot| {
            if (slot.op_token == op_token) return isInviteOpenTargetCanceled(ep, slot.target);
        }
        return false;
    }

    pub fn isInviteCloseOpCanceled(self: *const RelaySession, ep: *EndpointState, op_token: u64) bool {
        for (self.invite_close_ops) |slot| {
            if (slot.op_token == op_token) return isInviteCloseTargetCanceled(ep, slot.target);
        }
        return false;
    }

    pub fn settleInviteOpen(self: *RelaySession, ep: *EndpointState, op_token: u64, res: ?invite_window.OpenedResult, err: ?anyerror) void {
        if (op_token == 0) return;
        for (&self.invite_open_ops) |*slot| {
            if (slot.op_token != op_token) continue;
            const target = slot.target;
            const secret = slot.claim_secret;
            std.crypto.secureZero(u8, &slot.claim_secret);
            slot.* = .{};
            const opened: ?RelayInviteOpened = if (res) |r| .{
                .listener_generation = r.listener_generation,
                .bound_lease_id = r.bound_lease_id,
                .invite_id = r.invite_id,
                .effective_ttl_ms = r.effective_ttl_ms,
                .claim_secret = secret,
            } else null;
            switch (target) {
                .none => {},
                .sync => |w| {
                    w.result = opened;
                    w.failure = err;
                    w.ready.set(ep.io);
                },
                .async_op => |ao| ao.done_fn(ep, ao.op_id, opened, err),
            }
            return;
        }
    }

    pub fn settleInviteClose(self: *RelaySession, ep: *EndpointState, op_token: u64, err: ?anyerror) void {
        if (op_token == 0) return;
        for (&self.invite_close_ops) |*slot| {
            if (slot.op_token != op_token) continue;
            const target = slot.target;
            slot.* = .{};
            switch (target) {
                .none => {},
                .sync => |w| {
                    w.failure = err;
                    w.ready.set(ep.io);
                },
                .async_op => |ao| ao.done_fn(ep, ao.op_id, err),
            }
            return;
        }
    }

    pub fn settleAllPendingInviteOps(self: *RelaySession, ep: *EndpointState, err: anyerror) void {
        for (&self.invite_open_ops) |*slot| {
            if (slot.op_token != 0) {
                const tok = slot.op_token;
                self.settleInviteOpen(ep, tok, null, err);
            }
        }
        for (&self.invite_close_ops) |*slot| {
            if (slot.op_token != 0) {
                const tok = slot.op_token;
                self.settleInviteClose(ep, tok, err);
            }
        }
    }

    pub fn isActiveSyncCanceled(self: *const RelaySession, ep: *EndpointState) bool {
        return isSyncTargetCanceled(ep, self.active_sync_target);
    }

    pub fn settleActiveSync(self: *RelaySession, ep: *EndpointState, res: ?RelayContactsSyncResult, err: ?anyerror) void {
        const target = self.active_sync_target;
        self.active_sync_target = .none;
        self.active_sync_token = 0;
        switch (target) {
            .none => {},
            .sync => |w| {
                w.result = res;
                w.failure = err;
                w.ready.set(ep.io);
            },
            .async_op => |ao| ao.done_fn(ep, ao.op_id, res, err),
        }
    }

    /// Detach this session from `ep.relay_session_atomic`, `ep.relay_wake_sig`, and its
    /// listener/client ports ONLY if `self.ports_installed == true`. Idempotent so a canceled
    /// unwinding worker can NEVER clobber a newly retried `RelaySession` on the same `Endpoint`.
    pub fn uninstallPortsLocked(self: *RelaySession, ep: *EndpointState) void {
        if (!self.ports_installed) return;
        self.ports_installed = false;
        if (ep.relay_session_atomic.load(.acquire) == self) {
            ep.relay_session_atomic.store(null, .release);
        }
        ep.relay_wake_sig.store(null, .release);
        if (self.listener) |l| {
            var detached_eph: [max_ephemeral_routes_cap]*EphemeralRelayRoute = undefined;
            var detached_len: usize = 0;

            l.mutex.lockUncancelable(ep.io);
            l.active_relay_gen = 0;
            l.port.relay_wake.store(null, .release);
            for (l.ephemeral_routes.items) |r| {
                if (r.ice_checks != null) detachEphemeralIceLocked(ep, r, .address_changed);
                r.stopProbing();
                r.detached = true;
                r.failed = true;
                r.clearPackets();
                r.releaseControlBudget();
                closePendingForEphemeralLocked(ep, l, r);
                if (detached_len < detached_eph.len) {
                    detached_eph[detached_len] = r;
                    detached_len += 1;
                } else {
                    r.release();
                }
            }
            l.ephemeral_routes.clearRetainingCapacity();
            for (self.listener_routes) |r| {
                if (r.ice_checks != null) ep.detachRouteIceLocked(r, .address_changed);
                r.stopProbing();
                r.clear();
                r.releaseControlBudget();
            }
            l.port.routes = &.{};
            l.port.strict_routes = !ep.path_policy.allow_direct;
            l.mutex.unlock(ep.io);

            for (detached_eph[0..detached_len]) |r| r.release();
        }
        if (self.client) |cl| {
            cl.mutex.lockUncancelable(ep.io);
            cl.port.relay_wake.store(null, .release);
            for (self.client_routes) |r| {
                if (r.ice_checks != null) ep.detachRouteIceLocked(r, .address_changed);
                r.stopProbing();
                r.clear();
                r.releaseControlBudget();
            }
            cl.port.routes = &.{};
            cl.port.strict_routes = !ep.path_policy.allow_direct;
            cl.mutex.unlock(ep.io);
        }
    }

    pub fn detachAndFree(self: *RelaySession, ep: *EndpointState) void {
        const alloc = ep.allocator();
        self.uninstallPortsLocked(ep);
        if (self.ping_deadline_ns != 0) {
            self.ping_deadline_ns = 0;
            ep.tracker.releaseTimer();
        }
        if (self.backoff_timer_reserved) {
            self.backoff_timer_reserved = false;
            ep.tracker.releaseTimer();
        }
        if (self.contact_sync) |*cs| {
            _ = cs.onTransportLost();
        }
        if (self.invite_window) |*iw| {
            _ = iw.onTransportLost();
        }
        self.settleActiveSync(ep, null, error.EndpointClosed);
        self.settleAllPendingInviteOps(ep, error.EndpointClosed);
        switch (self.mode) {
            .invite_dialer => |*ic| std.crypto.secureZero(u8, &ic.claim_secret),
            else => {},
        }
        self.clearPendingCtrlTx(alloc);
        self.ctrl_tx_stall_deadline_ns = 0;
        _ = self.recovery_machine.onShutdown();
        self.status = self.recovery_machine.status;
        if (self.contact_sync) |*cs| self.status.managed_contacts = cs.status();
        ep.publishRelayStatus(null);
        self.pending_liveness_flushes.clear();
        if (self.active_control) |ctrl| {
            self.active_control = null;
            ctrl.close();
        }
        if (self.active_client) |cli| {
            self.active_client = null;
            cli.close();
        }
        switch (self.pending_result) {
            .succeeded => |res| {
                self.pending_result = .none;
                self.has_pending_recovery_event.store(false, .release);
                if (res.control) |ctrl| ctrl.close();
                res.client.close();
                if (res.registration) |reg| {
                    if (reg.async_op_id == null) reg.finishSync(ep, error.EndpointClosed);
                }
            },
            .failed => {
                self.pending_result = .none;
                self.has_pending_recovery_event.store(false, .release);
            },
            .none => {},
        }
        if (self.saved) |copy| {
            self.saved = null;
            copy.deinit(alloc);
        }
        // Always release route control budgets even if ports were already uninstalled.
        for (self.route_storage) |*r| {
            r.clear();
            r.releaseControlBudget();
        }
        if (ep.writer_guard.isCurrentThread()) {
            ep.scheduleDrainIceOffReactor();
        } else {
            ep.drainIce();
        }
        if (self.listener_routes.len > 0) alloc.free(self.listener_routes);
        if (self.client_routes.len > 0) alloc.free(self.client_routes);
        if (self.route_storage.len > 0) alloc.free(self.route_storage);
        if (self.peers.len > 0) alloc.free(self.peers);
        alloc.destroy(self);
    }
};

pub fn handleClientRelayProbeLocked(cl: *ClientEngine, cr: *path.Route, peer: PeerId, data: []const u8, io: std.Io) void {
    if (cr.revoked or cr.opening or cr.failed) return;
    for (cl.connections.items) |conn| {
        if (conn.closed or !conn.peer_id.eql(peer)) continue;
        const keys = conn.probeKeys() orelse continue;
        const msg = probe.verify(data, keys.receive) orelse continue;
        if (msg.kind == .request) {
            var reply: [probe.size]u8 = undefined;
            probe.success(&reply, msg.tx, keys.send, cr.logical);
            // Dedicated bounded 1-slot control queue strictly accounted in BudgetTracker;
            // never bypasses `max_queued_bytes`, drained ahead of data packets.
            if (cr.enqueueControl(io, &reply)) {
                if (cl.port.relay_wake.load(.acquire)) |w| w.signal();
            }
            return;
        }
    }
}

/// Bounded reclamation of dynamic `octoii-relay.v1` ephemeral routes without relying on `0x04`:
/// - immediately retires revoked/failed/detached/stale-generation routes,
/// - reclaims idle routes (`active_refs == 0`) after `ephemeral_idle_ttl_ms`,
/// - reclaims routes that never established a connection after `Limits.dial_timeout_ms`,
/// - probes quiet established routes (`active_refs > 0`) using `ephemeral_liveness_quiet_ms`
pub const RelayAttachDoneFn = *const fn (*EndpointState, async_ops.OpId, anyerror) void;
pub const RelayAttachIsCanceledFn = *const fn (*EndpointState, async_ops.OpId) bool;
pub const RelayAttachSettleOnReactorFn = *const fn (*EndpointState, async_ops.OpId, ?anyerror) void;

pub const RegistrationState = enum {
    pending,
    adopted_ok,
    canceled_or_failed,
};

pub const CancelAttachResult = enum {
    canceled,
    already_adopted_ok,
};

pub const RelayRegistration = struct {
    config: relay.Config,
    /// Revocation generation snapshot captured when this attach was submitted (`scoped_dialer`).
    /// Re-verified at worker handoff and Reactor adoption so a concurrent `revokePeer(target)`
    /// + immediate `enrollPeer(target)` during a slow handshake can NEVER mount a stale attach.
    start_rev_seq: u64 = 0,
    ready: std.Io.Event = .unset,
    failure: ?anyerror = null,
    /// Per-attempt cancel flag checked during connect/TLS/WS/hello/bound handshakes.
    cancel_flag: std.atomic.Value(bool) = .init(false),
    // Async-only lifecycle fields (synchronized under `ep.client_init_mutex`):
    async_op_id: ?async_ops.OpId = null,
    async_done: ?RelayAttachDoneFn = null,
    async_is_canceled: ?RelayAttachIsCanceledFn = null,
    async_settle: ?RelayAttachSettleOnReactorFn = null,
    owned_config: ?SavedRelay = null,
    state: RegistrationState = .pending,
    session: ?*RelaySession = null,
    worker_done: bool = false,
    reactor_done: bool = false,

    pub fn finishSync(self: *RelayRegistration, ep: *EndpointState, err: ?anyerror) void {
        std.debug.assert(self.async_op_id == null);
        self.failure = err;
        self.ready.set(ep.io);
    }

    pub fn destroyOwned(self: *RelayRegistration, alloc: std.mem.Allocator) void {
        if (self.owned_config) |oc| oc.deinit(alloc);
        alloc.destroy(self);
    }
};

pub fn matchesActiveClientCidLocked(cl: *const ClientEngine, peer: PeerId, hdr: path.QuicHeader) bool {
    // Retry packets (Long Header type 3) are exclusively Server -> Client.
    switch (hdr) {
        .long => |lh| if (lh.pkt_type == 3) return true,
        .short => {},
    }
    for (cl.pending_dials.items) |d| {
        if (d.peer_id.eql(peer) and d.local_cid.matchesIncomingHeader(hdr)) return true;
    }
    for (cl.connections.items) |conn| {
        if (!conn.closed and conn.peer_id.eql(peer) and conn.local_cid.matchesIncomingHeader(hdr)) return true;
    }
    return false;
}

pub fn handlePeerUnavailable(ep: *EndpointState, session: *RelaySession, peer: PeerId, route_id: u64, wss_gen: u64) void {
    const PeerUnavailOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        session: *RelaySession,
        peer: PeerId,
        route_id: u64,
        wss_gen: u64,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @fieldParentPtr("node", node);
            op.ep.assertReactorWriter();
            handlePeerUnavailableOnWriter(op.ep, op.session, op.peer, op.route_id, op.wss_gen);
        }
    };
    var op = PeerUnavailOp{
        .node = .{ .exec = PeerUnavailOp.exec },
        .ep = ep,
        .session = session,
        .peer = peer,
        .route_id = route_id,
        .wss_gen = wss_gen,
    };
    if (!ep.submitReactorCmd(&op.node)) {
        if (!ep.writer_guard.isActive()) {
            handlePeerUnavailableOnWriter(ep, session, peer, route_id, wss_gen);
        }
    }
    ep.drainIce();
}

fn handlePeerUnavailableOnWriter(ep: *EndpointState, session: *RelaySession, peer: PeerId, route_id: u64, wss_gen: u64) void {
    ep.assertReactorWriter();
    const io = ep.io;

    if (route_id != 0) {
        const l = session.listener orelse return;
        var detached: ?*EphemeralRelayRoute = null;
        l.mutex.lockUncancelable(io);
        for (l.ephemeral_routes.items, 0..) |r, idx| {
            if (r.route_id != route_id or !r.peer.eql(peer)) continue;
            switch (path_decision.decideEphemeralRelayLoss(.{
                .is_peer_unavailable_frame = true,
                .closing = ep.isClosing(),
                .active = r.active,
                .has_carrier = r.carrier != null,
                .revoked = r.revoked,
                .failed = r.failed,
                .detached = r.detached,
                .relay_failed = r.relay_failed,
                .event_wss_gen = wss_gen,
                .route_wss_gen = r.wss_gen,
            })) {
                .ignore => continue,
                .survive_direct_fence_relay => {
                    // Validated direct ICE route survives Relay 0x04; permanently fence
                    // its Relay leg so it never touches Relay again or re-attaches later,
                    // and reject any unpublished/queued connections from the lost lease.
                    r.relay_failed = true;
                    r.wss_gen = 0;
                    r.clearPackets();
                    r.resetLivenessLocked();
                    r.releaseControlBudget();
                    closePendingForEphemeralLocked(ep, l, r);
                    ep.mutex.lockUncancelable(io);
                    for (l.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == r and !conn.published) {
                            conn.lost.store(true, .release);
                        }
                    }
                    ep.mutex.unlock(io);
                    for (l.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == r and conn.lost.load(.acquire)) {
                            conn.closeLocked(error.ConnectionLost, false);
                        }
                    }
                    l.cond.broadcast(io);
                    break;
                },
                .teardown_route => {
                    _ = l.ephemeral_routes.swapRemove(idx);
                    if (r.ice_checks != null) {
                        r.ice_epoch +%= 1;
                        detachEphemeralIceLocked(ep, r, .address_changed);
                    }
                    r.stopProbing();
                    r.failed = true;
                    r.detached = true;
                    r.clearPackets();
                    r.releaseControlBudget();
                    closePendingForEphemeralLocked(ep, l, r);
                    for (l.connections.items) |conn| {
                        if (conn.ephemeral_route == r) conn.closeLocked(error.ConnectionLost, false);
                    }
                    detached = r;
                    l.cond.broadcast(io);
                    break;
                },
            }
        }
        l.mutex.unlock(io);
        if (detached) |r| r.release();
        return;
    }

    const slot = session.findPeerSlot(peer) orelse return;

    if (slot.client_route) |cr| {
        const cl = session.client.?;
        cl.mutex.lockUncancelable(io);
        switch (path_decision.decideStaticRelayLoss(.{
            .is_peer_unavailable_frame = true,
            .is_client_route = true,
            .is_dialer_role = session.role == .dialer,
            .closing = ep.isClosing(),
            .active = cr.active,
            .has_carrier = cr.carrier != null,
            .has_ice_agent = cr.ice_agent != null,
            .event_wss_gen = wss_gen,
            .route_wss_gen = cr.wss_gen,
        })) {
            .ignore_stale_gen, .noop_survive_direct => {},
            .close_relay_connections => {
                if (session.role == .dialer and cr.ice_agent != null) {
                    cr.ice_epoch +%= 1;
                    ep.detachRouteIceLocked(cr, .address_changed);
                }
                cr.clear();
                for (cl.connections.items) |conn| {
                    if (conn.peer_id.eql(peer)) conn.closeLocked(error.ConnectionLost, false);
                }
                for (cl.pending_dials.items) |d| {
                    if (d.peer_id.eql(peer)) {
                        d.state = .failed;
                        d.err = error.NoRoute;
                    }
                }
                cl.cond.broadcast(io);
            },
            .survive_direct_fence_relay => {
                // Validated direct ICE on a v1 ephemeral dialer survives 0x04(target, 0);
                // fence its Relay leg so any subsequent direct failure terminates with
                // `ConnectionLost` instead of falling back onto a missing/replaced listener lease.
                cr.direct_relay_lost = true;
                cr.clear();
                cl.cond.broadcast(io);
            },
        }
        cl.mutex.unlock(io);
    }
    if (slot.listener_route) |lr| {
        const l = session.listener.?;
        l.mutex.lockUncancelable(io);
        switch (path_decision.decideStaticRelayLoss(.{
            .is_peer_unavailable_frame = true,
            .is_client_route = false,
            .is_dialer_role = session.role == .dialer,
            .closing = ep.isClosing(),
            .active = lr.active,
            .has_carrier = lr.carrier != null,
            .has_ice_agent = lr.ice_agent != null,
            .event_wss_gen = wss_gen,
            .route_wss_gen = lr.wss_gen,
        })) {
            .close_relay_connections => {
                lr.last_loss_ns = std.Io.Clock.awake.now(io).nanoseconds;
                lr.clear();
                for (l.connections.items) |conn| {
                    if (conn.ephemeral_route == null and conn.peer_id.eql(peer)) conn.closeLocked(error.ConnectionLost, false);
                }
                l.cond.broadcast(io);
            },
            .ignore_stale_gen, .survive_direct_fence_relay, .noop_survive_direct => {},
        }
        l.mutex.unlock(io);
    }
}

// Only the relay worker owns copies. Never expose a destructor on the
// caller's borrowed RelayConfig.
pub const SavedRelay = struct {
    config: relay.Config,

    pub fn init(alloc: std.mem.Allocator, cfg: relay.Config) !SavedRelay {
        var copy = cfg;
        copy.server_name = try alloc.dupeSentinel(u8, cfg.server_name, 0);
        errdefer alloc.free(copy.server_name);
        copy.path = try alloc.dupe(u8, cfg.path);
        errdefer alloc.free(copy.path);
        if (cfg.ca_file) |file| copy.ca_file = try alloc.dupeSentinel(u8, file, 0);
        return .{ .config = copy };
    }

    pub fn deinit(self: SavedRelay, alloc: std.mem.Allocator) void {
        alloc.free(self.config.server_name);
        alloc.free(self.config.path);
        if (self.config.ca_file) |file| alloc.free(file);
    }
};

test "relay configuration copy unwinds every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(alloc: std.mem.Allocator) !void {
            const saved = try SavedRelay.init(alloc, .{
                .address = .{ .ip4 = .loopback(443) },
                .server_name = "relay.example.org",
                .ca_file = "example.pem",
            });
            defer saved.deinit(alloc);
        }
    }.run, .{});
}

const OpenedAttempt = struct {
    client: *relay.Client,
    control: ?*relay.Client = null,
    bound_lease_id: u64 = 0,
    max_contacts: u32 = 0,
    supports_invites: bool = false,
};

fn openAttemptForMode(
    ep: *EndpointState,
    mode: SessionMode,
    config: relay.Config,
    attempt_cancel: ?*const std.atomic.Value(bool),
) !OpenedAttempt {
    const req_if = ep.path_policy.requiredInterface();
    return switch (mode) {
        .static => .{
            .client = try relay.Client.openWithModeCancelablePinned(ep.allocator(), ep.io, config, &ep.cert_bundle, &ep.closing, attempt_cancel, req_if, .{ .static = {} }, null),
        },
        .managed_host => blk: {
            const pair = try relay.Client.openManagedHostPairCancelablePinned(ep.allocator(), ep.io, config, &ep.cert_bundle, &ep.closing, attempt_cancel, req_if);
            break :blk .{
                .client = pair.data,
                .control = pair.control,
                .bound_lease_id = pair.bound_lease_id,
                .max_contacts = pair.max_contacts,
                .supports_invites = pair.supports_invites,
            };
        },
        .scoped_dialer => |target| .{
            .client = try relay.Client.openWithModeCancelablePinned(ep.allocator(), ep.io, config, &ep.cert_bundle, &ep.closing, attempt_cancel, req_if, .{ .scoped_dialer = target }, null),
        },
        .invite_dialer => |ic| .{
            .client = try relay.Client.openWithModeCancelablePinned(ep.allocator(), ep.io, config, &ep.cert_bundle, &ep.closing, attempt_cancel, req_if, .{ .invite_dialer = .{
                .target = ic.target,
                .claim_secret = ic.claim_secret,
            } }, null),
        },
    };
}

// The first registration borrows its caller's strings only until ready.
// Retries own a budgeted copy and execute serially on the original worker.
fn openFirstRelayForMode(
    ep: *EndpointState,
    mode: SessionMode,
    config: relay.Config,
    attempt_cancel: ?*const std.atomic.Value(bool),
    saved: *?SavedRelay,
) !OpenedAttempt {
    defer ep.tracker.releaseTimer();
    defer ep.tracker.releaseWorker();
    if (config.reconnect != null) saved.* = try SavedRelay.init(ep.allocator(), config);
    return openAttemptForMode(ep, mode, config, attempt_cancel);
}

/// Wake any caller blocked in `attachRelay`/`attachRelayPeers`/`attachRelayHost`/`attachRelayDialer`
/// waiting for the Reactor to adopt a pending registration result if shutdown stopped the Reactor
/// before adoption ran. Must be called after `reactor_group.cancel` and `group.cancel` have joined.
pub fn abortPendingRegistrationOnShutdown(ep: *EndpointState) void {
    ep.client_init_mutex.lockUncancelable(ep.io);
    defer ep.client_init_mutex.unlock(ep.io);
    const session = ep.relay_session orelse return;
    if (session.contact_sync) |*cs| {
        _ = cs.onTransportLost();
    }
    session.settleActiveSync(ep, null, error.EndpointClosed);
    _ = session.recovery_machine.onShutdown();
    session.status = session.recovery_machine.status;
    if (session.contact_sync) |*cs| session.status.managed_contacts = cs.status();
    ep.publishRelayStatus(session.status);
    if (session.backoff_timer_reserved) {
        session.backoff_timer_reserved = false;
        ep.tracker.releaseTimer();
    }
    switch (session.pending_result) {
        .succeeded => |res| {
            session.pending_result = .none;
            session.has_pending_recovery_event.store(false, .release);
            if (res.control) |ctrl| ctrl.close();
            res.client.close();
            if (res.registration) |reg| {
                reg.state = .canceled_or_failed;
                reg.session = null;
                if (reg.async_op_id == null) {
                    reg.finishSync(ep, error.EndpointClosed);
                }
                // For async ops, `async_api.abortAllOnShutdown` releases `reg` and settles
                // the op exactly once with `error.EndpointClosed`.
            }
        },
        .failed => {
            session.pending_result = .none;
            session.has_pending_recovery_event.store(false, .release);
        },
        .none => {},
    }
}

/// Short-lived off-Reactor worker for the initial WSS TCP+TLS+WS handshake & `0x01`
/// (or managed `0x10`/`0x01`/`0x11`) registration. Hands the registered `*relay.Client`
/// (and optional `*relay.Client` control channel) to the single per-Endpoint Reactor
/// and exits immediately (zero steady-state relay worker thread).
pub fn relayConnectInitialWorker(ep: *EndpointState, session: *RelaySession, registration: *RelayRegistration) void {
    const io = ep.io;
    // LIFO defer order: signals ONLY after `tracker.releaseWorker()` and `openssl.threadStop()` complete.
    defer if (@import("builtin").is_test) {
        if (ep.test_relay_init_worker_done_ev) |ev| ev.set(io);
    };
    defer openssl.threadStop();
    defer ep.tracker.releaseWorker();

    var saved: ?SavedRelay = null;
    const opened = openFirstRelayForMode(ep, session.mode, registration.config, &registration.cancel_flag, &saved) catch |err| {
        if (registration.async_op_id) |op_id| {
            const done_cb = registration.async_done.?;
            ep.client_init_mutex.lockUncancelable(io);
            registration.worker_done = true;
            const was_pending = (registration.state == .pending);
            if (was_pending) {
                if (ep.relay_session == session) ep.relay_session = null;
                session.uninstallPortsLocked(ep);
                registration.state = .canceled_or_failed;
                registration.session = null;
            } else {
                registration.session = null;
            }
            const free_reg = registration.reactor_done;
            const notify_reactor = was_pending and !registration.reactor_done;
            ep.client_init_mutex.unlock(io);

            session.detachAndFree(ep);
            if (saved) |copy| copy.deinit(ep.allocator());
            if (free_reg) registration.destroyOwned(ep.allocator());
            if (notify_reactor) done_cb(ep, op_id, err);
            return;
        }

        ep.client_init_mutex.lockUncancelable(io);
        if (ep.relay_session == session) ep.relay_session = null;
        session.detachAndFree(ep);
        ep.client_init_mutex.unlock(io);
        if (saved) |copy| copy.deinit(ep.allocator());
        registration.finishSync(ep, err);
        return;
    };

    ep.client_init_mutex.lockUncancelable(io);
    registration.worker_done = true;
    const revoked_now = isScopedDialerRevoked(ep, session.mode, registration.start_rev_seq);
    const canceled_or_closing = ep.isClosing() or
        registration.state != .pending or
        registration.cancel_flag.load(.acquire) or
        revoked_now;
    if (canceled_or_closing) {
        const was_pending = (registration.state == .pending);
        if (ep.relay_session == session) ep.relay_session = null;
        session.uninstallPortsLocked(ep);
        registration.state = .canceled_or_failed;
        registration.session = null;
        const async_op = registration.async_op_id;
        const done_cb = registration.async_done;
        const free_reg = (async_op != null) and registration.reactor_done;
        const notify_reactor = (async_op != null) and was_pending and !registration.reactor_done;
        const abort_err: anyerror = if (ep.isClosing())
            error.EndpointClosed
        else if (revoked_now)
            error.PeerRevoked
        else
            error.Canceled;
        ep.client_init_mutex.unlock(io);

        if (opened.control) |ctrl| ctrl.close();
        opened.client.close();
        session.detachAndFree(ep);
        if (saved) |copy| copy.deinit(ep.allocator());
        if (async_op) |op_id| {
            if (free_reg) registration.destroyOwned(ep.allocator());
            if (notify_reactor) {
                done_cb.?(ep, op_id, abort_err);
            }
        } else {
            registration.finishSync(ep, if (ep.isClosing()) error.EndpointClosed else if (revoked_now) error.PeerRevoked else error.EndpointClosed);
        }
        return;
    }
    session.saved = saved;
    switch (session.mode) {
        .invite_dialer => |*ic| std.crypto.secureZero(u8, &ic.claim_secret),
        else => {},
    }
    session.pending_result = .{ .succeeded = .{
        .token = recovery.Machine.initial_attempt_token,
        .client = opened.client,
        .control = opened.control,
        .bound_lease_id = opened.bound_lease_id,
        .max_contacts = opened.max_contacts,
        .supports_invites = opened.supports_invites,
        .registration = registration,
    } };
    session.has_pending_recovery_event.store(true, .release);
    // Publish `relay_session_atomic` ONLY after initial handshake succeeds so `session`
    // is never concurrently freed while visible to the Reactor.
    ep.relay_session_atomic.store(session, .release);
    ep.client_init_mutex.unlock(io);
    ep.reactor_wake.signal();
}

/// Short-lived off-Reactor worker executing ONE single registration attempt tagged with `token`
/// and its per-attempt revocation generation `attempt_rev_seq` (zero sleep/retry loop; backoff
/// timing and retry decisions live strictly in `recovery.Machine` driven by the single Reactor).
fn relayReconnectAttemptWorker(ep: *EndpointState, session: *RelaySession, token: u64, cfg: relay.Config, attempt_rev_seq: u64) void {
    const io = ep.io;
    defer openssl.threadStop();
    defer ep.tracker.releaseTimer();
    defer ep.tracker.releaseWorker(); // TCP connect helper budget
    defer ep.tracker.releaseWorker(); // this worker task budget

    const opened = openAttemptForMode(ep, session.mode, cfg, null) catch |err| {
        ep.client_init_mutex.lockUncancelable(io);
        if (!ep.isClosing()) {
            switch (session.pending_result) {
                .succeeded => |old| {
                    if (old.control) |ctrl| ctrl.close();
                    old.client.close();
                },
                .failed, .none => {},
            }
            session.pending_result = .{ .failed = .{ .token = token, .err = err } };
            session.has_pending_recovery_event.store(true, .release);
        }
        ep.client_init_mutex.unlock(io);
        ep.reactor_wake.signal();
        return;
    };

    ep.client_init_mutex.lockUncancelable(io);
    if (ep.isClosing()) {
        ep.client_init_mutex.unlock(io);
        if (opened.control) |ctrl| ctrl.close();
        opened.client.close();
        return;
    }
    if (isScopedDialerRevoked(ep, session.mode, attempt_rev_seq)) {
        switch (session.pending_result) {
            .succeeded => |old| {
                if (old.control) |ctrl| ctrl.close();
                old.client.close();
            },
            .failed, .none => {},
        }
        session.pending_result = .{ .failed = .{ .token = token, .err = error.PeerRevoked } };
        session.has_pending_recovery_event.store(true, .release);
        ep.client_init_mutex.unlock(io);
        if (opened.control) |ctrl| ctrl.close();
        opened.client.close();
        ep.reactor_wake.signal();
        return;
    }
    switch (session.pending_result) {
        .succeeded => |old| {
            if (old.control) |ctrl| ctrl.close();
            old.client.close();
        },
        .failed, .none => {},
    }
    session.pending_result = .{ .succeeded = .{
        .token = token,
        .client = opened.client,
        .control = opened.control,
        .bound_lease_id = opened.bound_lease_id,
        .max_contacts = opened.max_contacts,
        .supports_invites = opened.supports_invites,
        .attempt_rev_seq = attempt_rev_seq,
        .registration = null,
    } };
    session.has_pending_recovery_event.store(true, .release);
    ep.client_init_mutex.unlock(io);
    ep.reactor_wake.signal();
}

pub fn activateRelay(ep: *EndpointState, session: *RelaySession, initial: bool, wss_gen: u64) void {
    const io = ep.io;
    if (session.listener) |l| {
        l.mutex.lockUncancelable(io);
        l.active_relay_gen = wss_gen;
        for (l.port.routes, session.peers) |route, slot| {
            route.opening = false;
            route.failed = false;
            route.wss_gen = wss_gen;
            if (initial) route.active = slot.initial;
        }
        l.cond.broadcast(io);
        l.mutex.unlock(io);
    }
    if (session.client) |cl| {
        cl.mutex.lockUncancelable(io);
        for (cl.port.routes, session.peers) |route, slot| {
            route.opening = false;
            route.failed = false;
            route.wss_gen = wss_gen;
            if (initial) route.active = slot.initial;
        }
        cl.cond.broadcast(io);
        cl.mutex.unlock(io);
    }
}

pub fn markRelayLost(ep: *EndpointState, session: *RelaySession, failure: anyerror, retry: bool) void {
    const MarkLostOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        session: *RelaySession,
        failure: anyerror,
        retry: bool,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @fieldParentPtr("node", node);
            op.ep.assertReactorWriter();
            markRelayLostOnWriter(op.ep, op.session, op.failure, op.retry);
        }
    };
    var op = MarkLostOp{
        .node = .{ .exec = MarkLostOp.exec },
        .ep = ep,
        .session = session,
        .failure = failure,
        .retry = retry,
    };
    if (!ep.submitReactorCmd(&op.node)) {
        if (!ep.writer_guard.isActive()) {
            markRelayLostOnWriter(ep, session, failure, retry);
        }
    }
    ep.drainIce();
}

fn markRelayLostOnWriter(ep: *EndpointState, session: *RelaySession, failure: anyerror, retry: bool) void {
    ep.assertReactorWriter();
    const io = ep.io;
    // Serialize route failure with host selection. Direct routes survive; all ephemeral
    // Relay-only routes from the lost WSS generation are cleared immediately (Ruling 1).
    ep.client_init_mutex.lockUncancelable(io);
    defer ep.client_init_mutex.unlock(io);
    session.status.phase = if (retry) .backoff else .offline;
    session.status.last_error = failure;
    if (session.listener) |l| {
        var detached_eph: [max_ephemeral_routes_cap]*EphemeralRelayRoute = undefined;
        var detached_len: usize = 0;

        l.mutex.lockUncancelable(io);
        l.active_relay_gen = 0;
        var ei: usize = 0;
        while (ei < l.ephemeral_routes.items.len) {
            const r = l.ephemeral_routes.items[ei];
            if (path_decision.decideEphemeralRelayLoss(.{
                .is_peer_unavailable_frame = false,
                .closing = ep.isClosing(),
                .active = r.active,
                .has_carrier = r.carrier != null,
                .revoked = r.revoked,
                .failed = r.failed,
                .detached = r.detached,
                .relay_failed = r.relay_failed,
                .route_wss_gen = r.wss_gen,
            }) == .survive_direct_fence_relay) {
                // Validated direct ICE route survives Relay WSS disconnect/restart.
                // Permanently fence its Relay leg (`relay_failed = true`, `wss_gen = 0`)
                // so it never re-attaches to a future WSS generation; close any pending
                // or undelivered/queued connections from the lost generation while keeping
                // already-delivered (`published == true`) direct connections intact.
                r.relay_failed = true;
                r.wss_gen = 0;
                r.clearPackets();
                r.resetLivenessLocked();
                r.releaseControlBudget();
                closePendingForEphemeralLocked(ep, l, r);
                ep.mutex.lockUncancelable(io);
                for (l.connections.items) |conn| {
                    if (!conn.closed and conn.ephemeral_route == r and !conn.published) {
                        conn.lost.store(true, .release);
                    }
                }
                ep.mutex.unlock(io);
                for (l.connections.items) |conn| {
                    if (!conn.closed and conn.ephemeral_route == r and conn.lost.load(.acquire)) {
                        conn.closeLocked(error.ConnectionLost, false);
                    }
                }
                ei += 1;
                continue;
            }
            _ = l.ephemeral_routes.swapRemove(ei);
            if (r.ice_checks != null) {
                r.ice_epoch +%= 1;
                detachEphemeralIceLocked(ep, r, .address_changed);
            }
            r.stopProbing();
            r.failed = true;
            r.detached = true;
            r.clearPackets();
            r.releaseControlBudget();
            closePendingForEphemeralLocked(ep, l, r);
            if (!ep.isClosing()) {
                for (l.connections.items) |conn| {
                    if (conn.ephemeral_route == r) conn.closeLocked(error.ConnectionLost, false);
                }
            }
            if (detached_len < detached_eph.len) {
                detached_eph[detached_len] = r;
                detached_len += 1;
            } else {
                r.release();
            }
        }

        for (session.peers) |slot| {
            if (slot.listener_route) |lr| {
                lr.failed = true;
                lr.wss_gen = 0;
                lr.clear();
                if (!ep.isClosing() and lr.active == .relay) {
                    lr.last_loss_ns = std.Io.Clock.awake.now(io).nanoseconds;
                    for (l.connections.items) |conn| {
                        if (conn.ephemeral_route == null and conn.peer_id.eql(slot.peer)) {
                            conn.closeLocked(error.ConnectionLost, false);
                        }
                    }
                }
            }
        }
        l.cond.broadcast(io);
        l.mutex.unlock(io);

        for (detached_eph[0..detached_len]) |r| r.release();
    }
    if (session.client) |cl| {
        cl.mutex.lockUncancelable(io);
        for (session.peers) |slot| {
            if (slot.client_route) |cr| {
                cr.failed = true;
                cr.wss_gen = 0;
                cr.clear();
                switch (path_decision.decideStaticRelayLoss(.{
                    .is_peer_unavailable_frame = false,
                    .is_client_route = true,
                    .is_dialer_role = session.role == .dialer,
                    .closing = ep.isClosing(),
                    .active = cr.active,
                    .has_carrier = cr.carrier != null,
                    .has_ice_agent = cr.ice_agent != null,
                })) {
                    .survive_direct_fence_relay => {
                        // Validated direct ICE route survives Relay WSS outage; fence it from
                        // silently re-attaching to a future v1 WSS generation on fallback.
                        cr.direct_relay_lost = true;
                    },
                    .close_relay_connections => {
                        if (session.role == .dialer and cr.ice_agent != null) {
                            cr.ice_epoch +%= 1;
                            ep.detachRouteIceLocked(cr, .address_changed);
                        }
                        for (cl.connections.items) |conn| {
                            if (conn.peer_id.eql(slot.peer)) conn.closeLocked(error.ConnectionLost, false);
                        }
                        for (cl.pending_dials.items) |d| {
                            if (d.peer_id.eql(slot.peer)) {
                                d.state = .failed;
                                d.err = error.ConnectionLost;
                            }
                        }
                    },
                    .ignore_stale_gen, .noop_survive_direct => {},
                }
            }
        }
        cl.cond.broadcast(io);
        cl.mutex.unlock(io);
    }
}

pub const ReactorRelayStep = struct {
    did_work: bool = false,
    needs_immediate_next: bool = false,
    next_deadline_ns: ?i96 = null,
};

fn mergeDeadlineOpt(a: ?i96, b: ?i96) ?i96 {
    if (a == null) return b;
    if (b == null) return a;
    return @min(a.?, b.?);
}

fn drawJitterByte(ep: *EndpointState) u8 {
    var random: [1]u8 = undefined;
    ep.io.random(&random);
    return random[0];
}

fn syncRecoveryStatus(ep: *EndpointState, session: *RelaySession) void {
    ep.client_init_mutex.lockUncancelable(ep.io);
    session.status = session.recovery_machine.status;
    session.status.managed_contacts = if (session.contact_sync) |*cs| cs.status() else null;
    const snap = session.status;
    ep.client_init_mutex.unlock(ep.io);
    ep.publishRelayStatus(snap);
}

fn syncBackoffTimerBudget(ep: *EndpointState, session: *RelaySession) void {
    const need_timer = session.recovery_machine.nextDeadlineNs() != null;
    if (need_timer and !session.backoff_timer_reserved) {
        if (ep.tracker.reserveTimer()) |_| {
            session.backoff_timer_reserved = true;
        } else |err| {
            _ = session.recovery_machine.onBackoffTimerUnavailable(err);
            syncRecoveryStatus(ep, session);
        }
    } else if (!need_timer and session.backoff_timer_reserved) {
        session.backoff_timer_reserved = false;
        ep.tracker.releaseTimer();
    }
}

fn dispatchRecoveryAttemptOnReactor(ep: *EndpointState, session: *RelaySession, token: u64, now_ns: i96) void {
    ep.assertReactorWriter();
    syncRecoveryStatus(ep, session);

    if (ep.isClosing()) {
        _ = session.recovery_machine.onShutdown();
        syncRecoveryStatus(ep, session);
        syncBackoffTimerBudget(ep, session);
        return;
    }

    // For scoped dialers, verify the target Host is NOT currently revoked BEFORE spawning any
    // reconnect worker and snapshot the fresh per-attempt `attempt_rev_seq` atomically under
    // `ep.mutex`. Zero network contact occurs while target is locally revoked.
    var attempt_rev_seq: u64 = 0;
    switch (session.mode) {
        .scoped_dialer => |target| {
            ep.mutex.lockUncancelable(ep.io);
            const target_revoked = ep.isPeerCurrentlyRevokedLocked(target);
            if (!target_revoked) {
                attempt_rev_seq = ep.revocation_seq.load(.acquire);
            }
            ep.mutex.unlock(ep.io);
            if (target_revoked) {
                _ = session.recovery_machine.onAttemptTargetRevoked(token);
                syncRecoveryStatus(ep, session);
                syncBackoffTimerBudget(ep, session);
                return;
            }
        },
        .static, .managed_host, .invite_dialer => {},
    }

    const maybe_cfg: ?relay.Config = blk: {
        ep.client_init_mutex.lockUncancelable(ep.io);
        defer ep.client_init_mutex.unlock(ep.io);
        if (session.saved) |s| break :blk s.config;
        _ = session.recovery_machine.onDispatchFailed(token, error.InvalidConfig, now_ns, 0);
        session.status = session.recovery_machine.status;
        ep.publishRelayStatus(session.status);
        break :blk null;
    };
    const cfg = maybe_cfg orelse {
        syncBackoffTimerBudget(ep, session);
        return;
    };

    // Reserve bounded off-Reactor attempt budgets (worker + TCP helper + handshake timer).
    // If a backoff timer slot is already held by `session.backoff_timer_reserved`, retain it
    // across worker reservation so a worker-exhaustion reschedule cannot lose its timer slot,
    // and transfer that single timer slot to `relayReconnectAttemptWorker` upon spawn success.
    // On attempt-dispatch failure, feed `onDispatchFailed` back to `recovery.Machine` to
    // reschedule under the retry policy (zero busy-spin); if no backoff timer slot can be
    // reserved at all (`Limits.max_timers` fully exhausted), `syncBackoffTimerBudget` invokes
    // `onBackoffTimerUnavailable` and fails closed to terminal `.offline`.
    ep.tracker.reserveWorker() catch |err| {
        _ = session.recovery_machine.onDispatchFailed(token, err, now_ns, drawJitterByte(ep));
        syncRecoveryStatus(ep, session);
        syncBackoffTimerBudget(ep, session);
        return;
    };
    ep.tracker.reserveWorker() catch |err| {
        ep.tracker.releaseWorker();
        _ = session.recovery_machine.onDispatchFailed(token, err, now_ns, drawJitterByte(ep));
        syncRecoveryStatus(ep, session);
        syncBackoffTimerBudget(ep, session);
        return;
    };
    const borrowed_backoff_timer = session.backoff_timer_reserved;
    if (!borrowed_backoff_timer) {
        ep.tracker.reserveTimer() catch |err| {
            ep.tracker.releaseWorker();
            ep.tracker.releaseWorker();
            _ = session.recovery_machine.onDispatchFailed(token, err, now_ns, drawJitterByte(ep));
            syncRecoveryStatus(ep, session);
            syncBackoffTimerBudget(ep, session);
            return;
        };
    }

    ep.group.concurrent(ep.io, relayReconnectAttemptWorker, .{ ep, session, token, cfg, attempt_rev_seq }) catch {
        if (!borrowed_backoff_timer) ep.tracker.releaseTimer();
        ep.tracker.releaseWorker();
        ep.tracker.releaseWorker();
        _ = session.recovery_machine.onDispatchFailed(token, error.ConcurrencyUnavailable, now_ns, drawJitterByte(ep));
        syncRecoveryStatus(ep, session);
        syncBackoffTimerBudget(ep, session);
        return;
    };
    // Ownership of the reserved timer slot now belongs to `relayReconnectAttemptWorker`.
    if (borrowed_backoff_timer) session.backoff_timer_reserved = false;
}

/// Drive the pure Sans-I/O `recovery.Machine` on the single per-Endpoint Reactor writer:
/// 1) Drain any completed off-Reactor registration attempt (success or failure), installing
///    only a current, authorized result and discarding stale/post-shutdown clients.
/// 2) Forward `networkChanged` wakes to cut `.backoff` short (or record during `.connecting`).
/// 3) Fire due `.backoff` deadlines and dispatch at most one bounded off-Reactor attempt.
/// Returns `did_work = true` when a state transition ran and `next_deadline_ns` for the OS wait.
pub fn stepRelayRecoveryOnReactor(ep: *EndpointState, session: *RelaySession, now_ns: i96) ReactorRelayStep {
    ep.assertReactorWriter();
    var out: ReactorRelayStep = .{};
    const io = ep.io;

    if (ep.isClosing()) {
        _ = session.recovery_machine.onShutdown();
        syncRecoveryStatus(ep, session);
        syncBackoffTimerBudget(ep, session);
        return out;
    }

    // 0. For post-mount scoped dialers (`generation > 0`), synchronize local target revocation
    //    suppression and explicit `enrollPeer` resumption before processing timers or network wakes:
    //    - While target is revoked: zero backoff timer held, zero reconnect attempts dispatched.
    //    - On explicit re-enrollment: clears suppression and resumes recovery if paused in backoff.
    if (session.recovery_machine.status.generation > 0) {
        switch (session.mode) {
            .scoped_dialer => |target| {
                const target_revoked_now = ep.isPeerCurrentlyRevoked(target);
                const latest_re_epoch = session.reenroll_epoch.load(.acquire);
                const reenroll_bumped = (latest_re_epoch != session.recovery_reenroll_epoch);
                if (reenroll_bumped) session.recovery_reenroll_epoch = latest_re_epoch;

                if (target_revoked_now) {
                    if (!session.recovery_machine.target_revoked) {
                        _ = session.recovery_machine.onTargetRevoked();
                        syncRecoveryStatus(ep, session);
                        syncBackoffTimerBudget(ep, session);
                        out.did_work = true;
                    }
                } else if (session.recovery_machine.target_revoked or reenroll_bumped) {
                    const re_step = session.recovery_machine.onTargetReenrolled(now_ns);
                    syncRecoveryStatus(ep, session);
                    syncBackoffTimerBudget(ep, session);
                    if (re_step.actions().len > 0) {
                        out.did_work = true;
                        for (re_step.actions()) |act| switch (act) {
                            .start_attempt => |sa| dispatchRecoveryAttemptOnReactor(ep, session, sa.token, now_ns),
                            else => unreachable,
                        };
                    }
                }
            },
            .static, .managed_host, .invite_dialer => {},
        }
    }

    // 1. Drain any completed off-Reactor registration attempt (initial or reconnect).
    if (session.has_pending_recovery_event.load(.acquire)) {
        ep.client_init_mutex.lockUncancelable(io);
        const pending = session.pending_result;
        session.pending_result = .none;
        session.has_pending_recovery_event.store(false, .release);
        ep.client_init_mutex.unlock(io);

        switch (pending) {
            .none => {},
            .succeeded => |res| {
                out.did_work = true;
                // Scoped dialer adoption (BOTH initial attach AND post-mount reconnect) uses a
                // single atomic linearization point under strict global lock order:
                //   `ep.client_init_mutex -> cl.mutex -> ep.mutex`
                // Because `revokePeer` / `submitRevokePeer` / `enrollPeer` all linearize under
                // `ep.mutex`, checking `isPeerOpRevokedLocked(target, attempt_rev_seq)` and
                // activating the route + publishing `active_client` + `adopted_ok` while holding
                // all three locks eliminates any gap between revocation check and activation.
                if (session.mode == .scoped_dialer or session.mode == .invite_dialer) {
                    const target: PeerId = switch (session.mode) {
                        .scoped_dialer => |t| t,
                        .invite_dialer => |ic| ic.target,
                        else => unreachable,
                    };
                    const attempt_rev_seq = if (res.registration) |reg| reg.start_rev_seq else res.attempt_rev_seq;
                    res.client.prepareNonBlockForReactor();
                    if (res.control) |ctrl| ctrl.prepareNonBlockForReactor();

                    if (@import("builtin").is_test) {
                        if (ep.test_before_relay_adopt_fn) |hook| {
                            hook(ep.test_before_relay_adopt_ctx, res.registration != null);
                        }
                    }

                    const cl = session.client.?;
                    ep.client_init_mutex.lockUncancelable(io);
                    cl.mutex.lockUncancelable(io);
                    ep.mutex.lockUncancelable(io);

                    const closing_now = ep.isClosing();
                    const revoked_now = ep.isPeerOpRevokedLocked(target, attempt_rev_seq);
                    const currently_revoked = ep.isPeerCurrentlyRevokedLocked(target);
                    const canceled_now = if (res.registration) |reg|
                        (if (reg.async_op_id) |op_id|
                            (reg.async_is_canceled != null and reg.async_is_canceled.?(ep, op_id)) or reg.cancel_flag.load(.acquire)
                        else
                            false)
                    else
                        false;
                    const reg_not_pending = if (res.registration) |reg| reg.state != .pending else false;
                    const machine_can_accept = session.recovery_machine.canAcceptAttempt(res.token);

                    if (closing_now or revoked_now or canceled_now or reg_not_pending or !machine_can_accept) {
                        ep.mutex.unlock(io);
                        cl.mutex.unlock(io);
                        if (res.registration) |reg| {
                            const was_pending = (reg.state == .pending);
                            if (ep.relay_session == session) ep.relay_session = null;
                            session.uninstallPortsLocked(ep);
                            reg.state = .canceled_or_failed;
                            reg.session = null;
                            const async_op = reg.async_op_id;
                            const settle_inline = (async_op != null) and was_pending and !reg.reactor_done;
                            if (settle_inline) reg.reactor_done = true;
                            const settle_cb = reg.async_settle;
                            const free_reg = (async_op != null) and reg.reactor_done and reg.worker_done;
                            ep.client_init_mutex.unlock(io);

                            if (res.control) |ctrl| ctrl.close();
                            res.client.close();
                            session.detachAndFree(ep);
                            if (async_op) |op_id| {
                                if (free_reg) reg.destroyOwned(ep.allocator());
                                if (settle_inline) {
                                    const abort_err: anyerror = if (closing_now)
                                        error.EndpointClosed
                                    else if (canceled_now)
                                        error.Canceled
                                    else if (revoked_now)
                                        error.PeerRevoked
                                    else
                                        error.EndpointClosed;
                                    settle_cb.?(ep, op_id, abort_err);
                                }
                            } else {
                                reg.finishSync(ep, if (closing_now) error.EndpointClosed else if (revoked_now) error.PeerRevoked else error.EndpointClosed);
                            }
                            return out;
                        }
                        // Post-mount reconnect rejected/stale: unlock and transition recovery
                        // cleanly without bricking a re-enrolled session offline!
                        ep.client_init_mutex.unlock(io);
                        if (res.control) |ctrl| ctrl.close();
                        res.client.close();
                        if (closing_now) {
                            _ = session.recovery_machine.onShutdown();
                            syncRecoveryStatus(ep, session);
                            syncBackoffTimerBudget(ep, session);
                        } else if (currently_revoked) {
                            _ = session.recovery_machine.onAttemptTargetRevoked(res.token);
                            syncRecoveryStatus(ep, session);
                            syncBackoffTimerBudget(ep, session);
                        } else if (revoked_now) {
                            const sup_step = session.recovery_machine.onAttemptSupersededByReenroll(res.token, now_ns, drawJitterByte(ep));
                            syncRecoveryStatus(ep, session);
                            syncBackoffTimerBudget(ep, session);
                            for (sup_step.actions()) |act| switch (act) {
                                .start_attempt => |sa| dispatchRecoveryAttemptOnReactor(ep, session, sa.token, now_ns),
                                else => unreachable,
                            };
                        } else {
                            // Machine itself rejected `res.token` (e.g. `in_flight_revoked` or stale token).
                            const rej_step = session.recovery_machine.onAttemptSucceeded(res.token, now_ns);
                            syncRecoveryStatus(ep, session);
                            syncBackoffTimerBudget(ep, session);
                            for (rej_step.actions()) |act| switch (act) {
                                .discard_client => {},
                                .start_attempt => |sa| dispatchRecoveryAttemptOnReactor(ep, session, sa.token, now_ns),
                                else => unreachable,
                            };
                        }
                        out.next_deadline_ns = session.recovery_machine.nextDeadlineNs();
                        return out;
                    }

                    // ATOMIC ADOPTION COMMIT while holding `client_init_mutex -> cl.mutex -> ep.mutex`!
                    const step = session.recovery_machine.onAttemptSucceeded(res.token, now_ns);
                    const ic = step.actions()[0].install_client;
                    for (cl.port.routes, session.peers) |route, slot| {
                        route.opening = false;
                        route.failed = false;
                        route.revoked = false;
                        route.wss_gen = ic.generation;
                        if (ic.initial) route.active = slot.initial;
                    }
                    const old_control = session.active_control;
                    const old_client = session.active_client;
                    const epoch = session.network_epoch.load(.acquire);
                    session.status = session.recovery_machine.status;
                    session.status.managed_contacts = null;
                    const adopted_snap = session.status;
                    session.active_client = res.client;
                    session.active_control = res.control;
                    session.reactor_wss_gen = ic.generation;
                    session.reactor_epoch = epoch;
                    session.recovery_network_epoch = epoch;
                    session.tx_stall_deadline_ns = 0;
                    session.ctrl_tx_stall_deadline_ns = 0;
                    session.pending_liveness_flushes.clear();
                    var adopted_async: ?struct { op_id: async_ops.OpId, cb: RelayAttachSettleOnReactorFn, free_reg: bool, reg: *RelayRegistration } = null;
                    if (res.registration) |reg| {
                        if (reg.async_op_id) |op_id| {
                            reg.state = .adopted_ok;
                            reg.reactor_done = true;
                            reg.session = null;
                            adopted_async = .{
                                .op_id = op_id,
                                .cb = reg.async_settle.?,
                                .free_reg = reg.worker_done,
                                .reg = reg,
                            };
                        }
                    }
                    ep.mutex.unlock(io);
                    cl.cond.broadcast(io);
                    cl.mutex.unlock(io);
                    ep.client_init_mutex.unlock(io);
                    ep.publishRelayStatus(adopted_snap);

                    if (@import("builtin").is_test) {
                        if (ep.test_after_relay_adopt_fn) |hook| {
                            hook(ep.test_after_relay_adopt_ctx, res.registration != null);
                        }
                    }

                    out.needs_immediate_next = true;
                    if (old_control) |oc| oc.close();
                    if (old_client) |oc| oc.close();
                    session.clearPendingCtrlTx(ep.allocator());
                    if (session.ping_deadline_ns != 0) {
                        session.ping_deadline_ns = 0;
                        ep.tracker.releaseTimer();
                    }
                    syncBackoffTimerBudget(ep, session);
                    if (adopted_async) |aa| {
                        if (aa.free_reg) aa.reg.destroyOwned(ep.allocator());
                        aa.cb(ep, aa.op_id, null);
                    } else if (res.registration) |reg| {
                        reg.finishSync(ep, null);
                    }
                } else {
                    // Static / Managed Host adoption path.
                    if (@import("builtin").is_test) {
                        if (ep.test_before_relay_adopt_fn) |hook| {
                            hook(ep.test_before_relay_adopt_ctx, res.registration != null);
                        }
                    }
                    if (res.registration) |reg| {
                        if (reg.async_op_id) |op_id| {
                            const canceled_now = (reg.async_is_canceled != null and reg.async_is_canceled.?(ep, op_id)) or
                                reg.cancel_flag.load(.acquire);
                            ep.client_init_mutex.lockUncancelable(io);
                            const was_pending = (reg.state == .pending);
                            const still_pending = was_pending and !canceled_now and !ep.isClosing();
                            if (!still_pending) {
                                if (ep.relay_session == session) ep.relay_session = null;
                                session.uninstallPortsLocked(ep);
                                reg.state = .canceled_or_failed;
                                reg.session = null;
                                const settle_inline = was_pending and !reg.reactor_done;
                                if (settle_inline) reg.reactor_done = true;
                                const settle_cb = reg.async_settle;
                                const free_reg = reg.reactor_done and reg.worker_done;
                                ep.client_init_mutex.unlock(io);
                                if (res.control) |ctrl| ctrl.close();
                                res.client.close();
                                session.detachAndFree(ep);
                                if (free_reg) reg.destroyOwned(ep.allocator());
                                if (settle_inline) {
                                    settle_cb.?(ep, op_id, if (ep.isClosing()) error.EndpointClosed else error.Canceled);
                                }
                                return out;
                            }
                            ep.client_init_mutex.unlock(io);
                        }
                    }
                    const step = session.recovery_machine.onAttemptSucceeded(res.token, now_ns);
                    var installed = false;
                    for (step.actions()) |act| switch (act) {
                        .install_client => |ic| {
                            installed = true;
                            out.needs_immediate_next = true;
                            if (session.active_control) |old_ctrl| {
                                session.active_control = null;
                                old_ctrl.close();
                            }
                            if (session.active_client) |old| old.close();
                            session.clearPendingCtrlTx(ep.allocator());
                            if (session.ping_deadline_ns != 0) {
                                session.ping_deadline_ns = 0;
                                ep.tracker.releaseTimer();
                            }
                            syncBackoffTimerBudget(ep, session);
                            res.client.prepareNonBlockForReactor();
                            if (res.control) |ctrl| ctrl.prepareNonBlockForReactor();
                            if (session.contact_sync) |*cs| {
                                switch (cs.onBound(ic.generation, res.bound_lease_id, res.max_contacts)) {
                                    .complete_err => |ce| {
                                        if (ce.op_token == session.active_sync_token) {
                                            session.settleActiveSync(ep, null, ce.err);
                                        }
                                    },
                                    .complete_ok, .applied_canceled, .none => {},
                                }
                            }
                            if (session.invite_window) |*iw| {
                                const iw_step = iw.onBound(ic.generation, res.bound_lease_id, res.supports_invites);
                                executeInviteActionsOnReactor(ep, session, &iw_step, now_ns, error.ConnectionLost);
                            }
                            session.clearPendingCtrlTx(ep.allocator());
                            ep.client_init_mutex.lockUncancelable(io);
                            if (res.registration) |reg| {
                                const canceled_final = if (reg.async_op_id) |op_id|
                                    (reg.async_is_canceled != null and reg.async_is_canceled.?(ep, op_id)) or reg.cancel_flag.load(.acquire)
                                else
                                    false;
                                if (ep.isClosing() or canceled_final or reg.state != .pending) {
                                    const was_pending = (reg.state == .pending);
                                    if (ep.relay_session == session) ep.relay_session = null;
                                    session.uninstallPortsLocked(ep);
                                    reg.state = .canceled_or_failed;
                                    reg.session = null;
                                    const async_op = reg.async_op_id;
                                    const settle_inline = (async_op != null) and was_pending and !reg.reactor_done;
                                    if (settle_inline) reg.reactor_done = true;
                                    const settle_cb = reg.async_settle;
                                    const free_reg = (async_op != null) and reg.reactor_done and reg.worker_done;
                                    ep.client_init_mutex.unlock(io);
                                    if (res.control) |ctrl| ctrl.close();
                                    res.client.close();
                                    session.detachAndFree(ep);
                                    if (async_op) |op_id| {
                                        if (free_reg) reg.destroyOwned(ep.allocator());
                                        if (settle_inline) {
                                            settle_cb.?(ep, op_id, if (ep.isClosing()) error.EndpointClosed else error.Canceled);
                                        }
                                    } else {
                                        reg.finishSync(ep, error.EndpointClosed);
                                    }
                                    out.needs_immediate_next = false;
                                    return out;
                                }
                            }
                            activateRelay(ep, session, ic.initial, ic.generation);
                            const epoch = session.network_epoch.load(.acquire);
                            session.status = session.recovery_machine.status;
                            session.status.managed_contacts = if (session.contact_sync) |*cs| cs.status() else null;
                            ep.publishRelayStatus(session.status);
                            session.active_client = res.client;
                            session.active_control = res.control;
                            session.reactor_wss_gen = ic.generation;
                            session.reactor_epoch = epoch;
                            session.recovery_network_epoch = epoch;
                            session.tx_stall_deadline_ns = 0;
                            session.ctrl_tx_stall_deadline_ns = 0;
                            session.pending_liveness_flushes.clear();
                            var adopted_async: ?struct { op_id: async_ops.OpId, cb: RelayAttachSettleOnReactorFn, free_reg: bool, reg: *RelayRegistration } = null;
                            if (res.registration) |reg| {
                                if (reg.async_op_id) |op_id| {
                                    reg.state = .adopted_ok;
                                    reg.reactor_done = true;
                                    reg.session = null;
                                    adopted_async = .{
                                        .op_id = op_id,
                                        .cb = reg.async_settle.?,
                                        .free_reg = reg.worker_done,
                                        .reg = reg,
                                    };
                                }
                            }
                            ep.client_init_mutex.unlock(io);
                            if (adopted_async) |aa| {
                                if (aa.free_reg) aa.reg.destroyOwned(ep.allocator());
                                aa.cb(ep, aa.op_id, null);
                            } else if (res.registration) |reg| {
                                reg.finishSync(ep, null);
                            }
                        },
                        .discard_client => {
                            if (res.control) |ctrl| ctrl.close();
                            res.client.close();
                            if (res.registration) |reg| {
                                if (reg.async_op_id) |op_id| {
                                    const done_cb = reg.async_done.?;
                                    ep.client_init_mutex.lockUncancelable(io);
                                    reg.state = .canceled_or_failed;
                                    reg.session = null;
                                    ep.client_init_mutex.unlock(io);
                                    done_cb(ep, op_id, error.EndpointClosed);
                                } else {
                                    reg.finishSync(ep, error.EndpointClosed);
                                }
                            }
                        },
                        .mark_link_lost, .start_attempt => unreachable,
                    };
                    if (!installed) {
                        syncRecoveryStatus(ep, session);
                        syncBackoffTimerBudget(ep, session);
                    }
                }
            },
            .failed => |res| {
                out.did_work = true;
                const step = blk: {
                    if (session.mode == .scoped_dialer and res.err == error.PeerRevoked) {
                        const target = session.mode.scoped_dialer;
                        if (ep.isPeerCurrentlyRevoked(target)) {
                            break :blk session.recovery_machine.onAttemptTargetRevoked(res.token);
                        } else {
                            break :blk session.recovery_machine.onAttemptSupersededByReenroll(res.token, now_ns, drawJitterByte(ep));
                        }
                    }
                    break :blk session.recovery_machine.onAttemptFailed(res.token, res.err, now_ns, drawJitterByte(ep));
                };
                syncRecoveryStatus(ep, session);
                syncBackoffTimerBudget(ep, session);
                for (step.actions()) |act| switch (act) {
                    .start_attempt => |sa| dispatchRecoveryAttemptOnReactor(ep, session, sa.token, now_ns),
                    else => unreachable,
                };
            },
        }
    }

    // 2. Observe host `networkChanged()` transitions without polling.
    const latest_epoch = session.network_epoch.load(.acquire);
    if (latest_epoch != session.recovery_network_epoch) {
        session.recovery_network_epoch = latest_epoch;
        const step = session.recovery_machine.onNetworkChanged(now_ns);
        if (step.actions().len > 0) {
            out.did_work = true;
            for (step.actions()) |act| switch (act) {
                .start_attempt => |sa| dispatchRecoveryAttemptOnReactor(ep, session, sa.token, now_ns),
                else => unreachable,
            };
        }
    }

    // 3. Fire due `.backoff` deadline (spurious early wakes are pure no-ops).
    if (session.recovery_machine.nextDeadlineNs()) |dl| {
        if (now_ns >= dl) {
            const step = session.recovery_machine.onDeadline(now_ns);
            if (step.actions().len > 0) {
                out.did_work = true;
                for (step.actions()) |act| switch (act) {
                    .start_attempt => |sa| dispatchRecoveryAttemptOnReactor(ep, session, sa.token, now_ns),
                    else => unreachable,
                };
            }
        }
    }

    out.next_deadline_ns = session.recovery_machine.nextDeadlineNs();
    return out;
}

/// Handle steady-state WSS link failure directly on the Reactor writer: close the failed
/// client, release any active ping timer, drive `recovery.Machine.onLinkLost`, fence/fail
/// routes, schedule off-Reactor ICE cleanup, and return the next backoff deadline (if any).
pub fn handleRelayLinkFailureOnReactor(ep: *EndpointState, session: *RelaySession, failure: anyerror, now_ns: i96) ?i96 {
    ep.assertReactorWriter();
    if (session.active_control) |ctrl| {
        session.active_control = null;
        ctrl.close();
    }
    session.clearPendingCtrlTx(ep.allocator());
    session.ctrl_tx_stall_deadline_ns = 0;
    if (session.contact_sync) |*cs| {
        switch (cs.onTransportLost()) {
            .complete_err => |ce| {
                if (ce.op_token == session.active_sync_token) {
                    session.settleActiveSync(ep, null, ce.err);
                }
            },
            .complete_ok, .applied_canceled, .none => {},
        }
    }
    if (session.invite_window) |*iw| {
        const iw_step = iw.onTransportLost();
        executeInviteActionsOnReactor(ep, session, &iw_step, now_ns, error.ConnectionLost);
    }
    if (session.active_client) |cli| {
        session.active_client = null;
        cli.close();
    }
    if (session.ping_deadline_ns != 0) {
        session.ping_deadline_ns = 0;
        ep.tracker.releaseTimer();
    }
    session.tx_stall_deadline_ns = 0;
    session.pending_liveness_flushes.clear();

    // Synchronize `recovery_network_epoch` before entering `.backoff` so an already-processed
    // pre-outage `networkChanged` cannot falsely cut the fresh backoff window short.
    session.recovery_network_epoch = session.network_epoch.load(.acquire);
    if (ep.isClosing()) _ = session.recovery_machine.onShutdown();

    const step = session.recovery_machine.onLinkLost(failure, now_ns, drawJitterByte(ep));
    // Reserve the backoff timer BEFORE publishing status/tearing down routes so complete
    // `Limits.max_timers` exhaustion transitions atomically to terminal `.offline` without
    // transiently flashing `.backoff`.
    syncBackoffTimerBudget(ep, session);
    for (step.actions()) |act| switch (act) {
        .mark_link_lost => |ml| {
            const effective_retry = (session.recovery_machine.status.phase == .backoff);
            const effective_err = session.recovery_machine.status.last_error orelse ml.err;
            markRelayLostOnWriter(ep, session, effective_err, effective_retry);
        },
        else => unreachable,
    };
    ep.scheduleDrainIceOffReactor();

    syncRecoveryStatus(ep, session);
    return session.recovery_machine.nextDeadlineNs();
}

fn updateCtrlTxStallDeadline(session: *RelaySession, ctrl: *const relay.Client, now_ns: i96) error{DeadlineExceeded}!void {
    if (ctrl.wantsWrite() or !session.pending_ctrl_tx.isEmpty()) {
        if (session.ctrl_tx_stall_deadline_ns == 0) {
            session.ctrl_tx_stall_deadline_ns = now_ns + @as(i96, ctrl.io_timeout_ms) * std.time.ns_per_ms;
        } else if (now_ns >= session.ctrl_tx_stall_deadline_ns) {
            return error.DeadlineExceeded;
        }
    } else {
        session.ctrl_tx_stall_deadline_ns = 0;
    }
}

fn updateTxStallDeadline(session: *RelaySession, client: *const relay.Client, now_ns: i96) error{DeadlineExceeded}!void {
    if (client.wantsWrite()) {
        if (session.tx_stall_deadline_ns == 0) {
            session.tx_stall_deadline_ns = now_ns + @as(i96, client.io_timeout_ms) * std.time.ns_per_ms;
        } else if (now_ns >= session.tx_stall_deadline_ns) {
            return error.DeadlineExceeded;
        }
    } else {
        session.tx_stall_deadline_ns = 0;
    }
}

/// Confirm any queued ephemeral liveness probes whose final ciphertext byte has now been
/// handed to local TCP (`client.txTcpBytesSent() >= entry.end_tcp_offset`). Discards stale
/// entries from superseded WSS generations automatically.
fn reconcilePendingLivenessFlushes(
    ep: *EndpointState,
    session: *RelaySession,
    client: *const relay.Client,
    next_dl: *?i96,
) bool {
    if (session.pending_liveness_flushes.len == 0) return false;
    const l = session.listener orelse {
        session.pending_liveness_flushes.clear();
        return false;
    };
    const wss_gen = session.reactor_wss_gen;
    const tcp_sent = client.txTcpBytesSent();
    var confirmed_any = false;
    while (session.pending_liveness_flushes.popFlushed(tcp_sent, wss_gen)) |entry| {
        const sent_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
        l.mutex.lockUncancelable(ep.io);
        if (l.active_relay_gen == entry.wss_gen) {
            if (findExistingEphemeralRouteLocked(l, entry.peer, entry.route_id, entry.wss_gen)) |r| {
                r.confirmLivenessSentLocked(entry.tx, sent_ns, entry.timeout_ns);
                if (r.nextLivenessDeadlineNs(l)) |dl| {
                    next_dl.* = mergeDeadlineOpt(next_dl.*, dl);
                }
                confirmed_any = true;
            }
        }
        l.mutex.unlock(ep.io);
    }
    return confirmed_any;
}

/// Steady-state Reactor ingress step for an active WSS Relay link:
/// 1) Flush any staged non-blocking TLS ciphertext on `POLLOUT`.
/// 2) Check `networkChanged` ping / timeout deadline.
/// 3) Drain up to 16 incoming RFC 0002 WebSocket events inline directly into QUIC `DgramPair`s
///    BEFORE `stepListenerLocked`/`stepClientLocked` run on this very same Reactor turn!
pub fn stepRelayIngressOnReactor(
    ep: *EndpointState,
    session: *RelaySession,
    sock_readable: bool,
    sock_writable: bool,
    sock_err: bool,
    now_ns: i96,
) ReactorRelayStep {
    ep.assertReactorWriter();
    var out: ReactorRelayStep = .{};
    const client = session.active_client orelse return out;
    if (ep.isClosing()) return out;

    if (sock_err) {
        out.did_work = true;
        out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, error.ConnectionLost, now_ns);
        return out;
    }

    var unblocked_from_write = false;
    if (sock_writable or client.wantsWrite()) {
        const was_want_write = !client.wantsRead();
        const progressed = client.flushTxNonBlock() catch |err| {
            out.did_work = true;
            out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
            return out;
        };
        if (progressed) {
            out.did_work = true;
            session.tx_stall_deadline_ns = 0;
            if (was_want_write and client.wantsRead()) unblocked_from_write = true;
            _ = reconcilePendingLivenessFlushes(ep, session, client, &out.next_deadline_ns);
        }
        updateTxStallDeadline(session, client, now_ns) catch |err| {
            out.did_work = true;
            out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
            return out;
        };
    }

    const latest = session.network_epoch.load(.acquire);
    if (session.ping_deadline_ns != 0) {
        if (client.ping_token == null) {
            session.ping_deadline_ns = 0;
            ep.tracker.releaseTimer();
        } else if (now_ns >= session.ping_deadline_ns) {
            out.did_work = true;
            out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, error.DeadlineExceeded, now_ns);
            return out;
        }
    }
    if (latest != session.reactor_epoch) {
        if (ep.path_policy.requiredInterface()) |iface| {
            const cur_idx = net_if.resolveInterfaceIndex(iface) catch 0;
            if (cur_idx == 0 or (client.bound_ifindex != 0 and cur_idx != client.bound_ifindex)) {
                session.reactor_epoch = latest;
                out.did_work = true;
                out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, error.InterfaceNotFound, now_ns);
                return out;
            }
        }
    }
    if (latest != session.reactor_epoch and session.ping_deadline_ns == 0 and !client.wantsWrite()) {
        // Coalesce interface changes. A reachable link need not be torn down.
        if (ep.tracker.reserveTimer()) |_| {
            session.reactor_epoch = latest;
            session.ping_deadline_ns = now_ns + @as(i96, client.io_timeout_ms) * std.time.ns_per_ms;
            client.queuePingNonBlock() catch |err| {
                out.did_work = true;
                out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
                return out;
            };
            out.did_work = true;
            updateTxStallDeadline(session, client, now_ns) catch |err| {
                out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
                return out;
            };
        } else |_| {}
    }

    // Bounded non-blocking RX drain (16 WebSocket items/turn fairness cap, counting data,
    // matching Pong, AND server Ping / unmatched Pong control frames identically).
    var allow_sock_read = sock_readable or unblocked_from_write;
    var rx_count: usize = 0;
    while (rx_count < 16) : (rx_count += 1) {
        if (!allow_sock_read and !client.hasBufferedInput()) break;
        const step = client.stepRecvNonBlock(allow_sock_read) catch |err| {
            out.did_work = true;
            out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
            return out;
        };
        allow_sock_read = false;
        switch (step) {
            .event => |ev| {
                out.did_work = true;
                _ = ep.relay_sched.udp_rx_wakes.fetchAdd(1, .monotonic);
                dispatchRelayEventOnReactor(ep, session, ev, session.reactor_wss_gen, now_ns);
            },
            .pong => {
                out.did_work = true;
                _ = ep.relay_sched.pong_wakes.fetchAdd(1, .monotonic);
                if (session.ping_deadline_ns != 0) {
                    session.ping_deadline_ns = 0;
                    ep.tracker.releaseTimer();
                }
            },
            .control => {
                out.did_work = true;
                _ = ep.relay_sched.control_wakes.fetchAdd(1, .monotonic);
            },
            .need_more => break,
        }
    }

    // Emit at most one coalesced Cloudflare `0x83` flow-control credit receipt for the
    // `0x03 DELIVER` payload bytes consumed in this turn (strictly non-blocking, single-slot,
    // only queued when TX is otherwise drained so probe flush offsets stay exact).
    if (client.cfNeedsCreditFlush()) {
        const progressed = client.flushTxNonBlock() catch |err| {
            out.did_work = true;
            out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
            return out;
        };
        if (progressed) {
            out.did_work = true;
            session.tx_stall_deadline_ns = 0;
        }
    }

    // `stepRecvNonBlock` may flush pending ciphertext while servicing RX; reconcile any
    // liveness probe whose tail byte just completed local TCP delivery.
    if (reconcilePendingLivenessFlushes(ep, session, client, &out.next_deadline_ns)) {
        out.did_work = true;
    }

    if ((rx_count == 16 and !client.isRxBlocked()) or client.hasBufferedInput()) {
        out.needs_immediate_next = true;
    }
    updateTxStallDeadline(session, client, now_ns) catch |err| {
        out.did_work = true;
        out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
        return out;
    };
    if (session.ping_deadline_ns != 0) {
        out.next_deadline_ns = mergeDeadlineOpt(out.next_deadline_ns, session.ping_deadline_ns);
    }
    if (session.tx_stall_deadline_ns != 0) {
        out.next_deadline_ns = mergeDeadlineOpt(out.next_deadline_ns, session.tx_stall_deadline_ns);
    }
    return out;
}

/// Steady-state Reactor egress step for an active WSS Relay link: drains up to 8 static +
/// 8 ephemeral queued packets into `client`'s non-blocking TLS `wbio` right after QUIC
/// stepping & command execution on the same turn (keeping `wbio` O(1) bounded under TCP
/// backpressure via `client.wantsWrite()`).
pub fn flushRelayEgressOnReactor(ep: *EndpointState, session: *RelaySession, now_ns: i96) ReactorRelayStep {
    ep.assertReactorWriter();
    var out: ReactorRelayStep = .{};
    const client = session.active_client orelse return out;
    if (ep.isClosing()) return out;

    const io = ep.io;
    const wss_gen = session.reactor_wss_gen;
    const peer_count = session.peers.len;

    if (client.wantsWrite()) {
        const progressed = client.flushTxNonBlock() catch |err| {
            out.did_work = true;
            out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
            return out;
        };
        if (progressed) {
            out.did_work = true;
            session.tx_stall_deadline_ns = 0;
            _ = reconcilePendingLivenessFlushes(ep, session, client, &out.next_deadline_ns);
        }
    }

    // Fair round-robin outbound drain across all static peers & directions (up to 8 packets/turn).
    var sent_static: usize = 0;
    if (peer_count > 0 and !client.wantsWrite()) {
        const max_slots = peer_count * 2;
        var empty_streak: usize = 0;
        while (sent_static < 8 and empty_streak < max_slots and !client.wantsWrite()) {
            const idx = session.rr_cursor % max_slots;
            session.rr_cursor = (idx + 1) % max_slots;
            const slot = &session.peers[idx / 2];
            const is_client_dir = (idx % 2) == 1;

            var maybe_pkt: ?path.Packet = null;
            if (is_client_dir) {
                if (slot.client_route) |cr| {
                    const cl = session.client.?;
                    cl.mutex.lockUncancelable(io);
                    maybe_pkt = cr.popControl() orelse cr.pop();
                    cl.mutex.unlock(io);
                }
            } else {
                if (slot.listener_route) |lr| {
                    const l = session.listener.?;
                    l.mutex.lockUncancelable(io);
                    maybe_pkt = lr.popControl() orelse lr.pop();
                    l.mutex.unlock(io);
                }
            }

            const pkt = maybe_pkt orelse {
                empty_streak += 1;
                continue;
            };
            empty_streak = 0;
            if (now_ns >= pkt.expires) continue;
            _ = client.queueSendToRouteNonBlock(slot.peer, 0, pkt.bytes[0..pkt.len]) catch |err| {
                out.did_work = true;
                out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
                return out;
            };
            out.did_work = true;
            sent_static += 1;
        }
    }

    // Fair round-robin outbound drain across dynamic v1 ephemeral routes (up to 8 packets/turn).
    // Dedicated control packets drain ahead of data packets; initial liveness probes transition
    // `.queued -> .sent` ONLY once `client.txTcpBytesSent()` reaches the frame's final ciphertext
    // byte watermark (`end_tcp_offset`), never merely when queued into `wbio`/`tx_out_buf`.
    var eph_sent: usize = 0;
    if (session.role == .listener and !client.wantsWrite()) {
        if (session.listener) |l| {
            while (eph_sent < 8 and !client.wantsWrite()) {
                const Popped = struct {
                    peer: PeerId,
                    route_id: u64,
                    is_initial_liveness: bool,
                    liveness_tx: probe.Tx,
                    liveness_timeout_ns: i96,
                    pkt: path.Packet,
                };
                const can_track_flush = session.pending_liveness_flushes.hasSpace();
                const maybe_popped: ?Popped = blk: {
                    l.mutex.lockUncancelable(io);
                    defer l.mutex.unlock(io);
                    const n = l.ephemeral_routes.items.len;
                    if (n == 0) break :blk null;
                    const timeout_ns: i96 = @as(i96, l.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms;
                    var scanned: usize = 0;
                    while (scanned < n) : (scanned += 1) {
                        const r = l.ephemeral_routes.items[l.eph_rr_cursor % n];
                        l.eph_rr_cursor = (l.eph_rr_cursor + 1) % n;
                        if (r.wss_gen != wss_gen or r.relay_failed or r.revoked or r.failed or r.detached) continue;
                        const is_initial = (r.liveness.phase == .queued);
                        if (!is_initial or can_track_flush) {
                            if (r.popControlPacket()) |cp| {
                                break :blk .{
                                    .peer = r.peer,
                                    .route_id = r.route_id,
                                    .is_initial_liveness = is_initial,
                                    .liveness_tx = r.liveness.tx,
                                    .liveness_timeout_ns = timeout_ns,
                                    .pkt = cp,
                                };
                            }
                        }
                        if (r.popPacket()) |p| {
                            break :blk .{
                                .peer = r.peer,
                                .route_id = r.route_id,
                                .is_initial_liveness = false,
                                .liveness_tx = @splat(0),
                                .liveness_timeout_ns = 0,
                                .pkt = p,
                            };
                        }
                    }
                    break :blk null;
                };
                const item = maybe_popped orelse break;
                if (now_ns >= item.pkt.expires) {
                    if (item.is_initial_liveness) {
                        l.mutex.lockUncancelable(io);
                        if (l.active_relay_gen == wss_gen) {
                            if (findExistingEphemeralRouteLocked(l, item.peer, item.route_id, wss_gen)) |r| {
                                r.cancelQueuedLivenessLocked(item.liveness_tx);
                            }
                        }
                        l.mutex.unlock(io);
                    }
                    continue;
                }
                if (@import("builtin").is_test and item.is_initial_liveness) {
                    if (session.test_probe_budget) |limit| {
                        client.test_tx_byte_budget.store(limit, .release);
                        session.test_probe_budget = null;
                    }
                }
                const end_tcp_offset = client.queueSendToRouteNonBlock(item.peer, item.route_id, item.pkt.bytes[0..item.pkt.len]) catch |err| {
                    out.did_work = true;
                    out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
                    return out;
                };
                out.did_work = true;
                if (item.is_initial_liveness) {
                    _ = session.pending_liveness_flushes.push(.{
                        .peer = item.peer,
                        .route_id = item.route_id,
                        .wss_gen = wss_gen,
                        .tx = item.liveness_tx,
                        .timeout_ns = item.liveness_timeout_ns,
                        .end_tcp_offset = end_tcp_offset,
                    });
                    _ = reconcilePendingLivenessFlushes(ep, session, client, &out.next_deadline_ns);
                }
                eph_sent += 1;
            }
        }
    }

    updateTxStallDeadline(session, client, now_ns) catch |err| {
        out.did_work = true;
        out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
        return out;
    };
    if ((sent_static >= 8 or eph_sent >= 8) and !client.wantsWrite()) {
        out.needs_immediate_next = true;
    }
    if (client.hasBufferedInput()) {
        out.needs_immediate_next = true;
    }
    if (session.ping_deadline_ns != 0) {
        out.next_deadline_ns = mergeDeadlineOpt(out.next_deadline_ns, session.ping_deadline_ns);
    }
    if (session.tx_stall_deadline_ns != 0) {
        out.next_deadline_ns = mergeDeadlineOpt(out.next_deadline_ns, session.tx_stall_deadline_ns);
    }
    return out;
}

/// Dispatch one decoded RFC 0002 event inline on the single per-Endpoint Reactor writer.
pub fn dispatchRelayEventOnReactor(
    ep: *EndpointState,
    session: *RelaySession,
    event: relay.Event,
    wss_gen: u64,
    now_ns: i96,
) void {
    ep.assertReactorWriter();
    const io = ep.io;
    switch (event) {
        .packet => |pkt| {
            if (pkt.data.len > 2048) return;
            // Managed Host dynamic ephemeral ingress (`octoii-relay-control.v1` + `octoii-relay.v1`):
            // Strict disjoint `route_id` namespace partitioning (`ws.isInviteRouteId`):
            // 1) Invite-flagged `route_id` (bit 63 set): ONLY delivered to an ALREADY-INSTALLED
            //    isolated F2 invite route (`existing.isInviteRoute()`) while `invite_window`
            //    confirms `.claimed_active` and `!existing.isInviteExpired(now_ns)` (plus
            //    revocation-gen validity for targeted repair or non-revoked for first-contact).
            //    NEVER falls through to `cs.isAppliedContact` and NEVER auto-creates an ordinary
            //    route — even if the peer is simultaneously an applied contact!
            // 2) Ordinary unflagged `route_id` (bit 63 clear, non-zero): ONLY permitted for
            //    currently applied non-revoked ordinary contacts (`cs.isAppliedContact`).
            // Contact/invite grant permits QUIC handshake delivery only; ALPN & application admission still apply.
            if (session.mode == .managed_host) {
                if (pkt.route_id == 0 or session.role != .listener) return;
                const l = session.listener orelse return;
                l.mutex.lockUncancelable(io);
                defer l.mutex.unlock(io);
                if (ep.isClosing() or l.active_relay_gen != wss_gen) return;

                if (ws.isInviteRouteId(pkt.route_id)) {
                    const existing = findExistingEphemeralRouteLocked(l, pkt.peer, pkt.route_id, wss_gen) orelse return;
                    if (!existing.isInviteRoute() or existing.isInviteExpired(now_ns)) return;
                    const iw = &(session.invite_window orelse return);
                    if (!iw.isActiveClaimedRoute(existing.invite_id, pkt.peer, pkt.route_id, now_ns)) return;
                    if (existing.isTargetedRepair()) {
                        if (!ep.isRepairRevocationGenerationValid(pkt.peer, existing.invite_repair_rev_seq)) return;
                    } else {
                        if (ep.isPeerCurrentlyRevoked(pkt.peer)) return;
                    }
                    if (probe.isProbe(pkt.data)) {
                        handleEphemeralProbeLocked(l, existing, pkt.data, now_ns);
                        return;
                    }
                    if (existing.receiveRelay()) {
                        if (existing.liveness.phase == .idle) existing.last_activity_ns = now_ns;
                        _ = existing.dgram_pair.injectDatagram(pkt.data, existing.logical) catch {};
                        l.io_progress_seq +%= 1;
                        l.cond.broadcast(io);
                    }
                    return;
                }

                // Ordinary unflagged `route_id` path: strictly ordinary applied contacts only.
                const cs = &(session.contact_sync orelse return);
                if (!cs.isAppliedContact(pkt.peer) or ep.isPeerCurrentlyRevoked(pkt.peer)) return;
                if (findExistingEphemeralRouteLocked(l, pkt.peer, pkt.route_id, wss_gen)) |existing| {
                    if (existing.isInviteRoute()) return;
                    if (probe.isProbe(pkt.data)) {
                        handleEphemeralProbeLocked(l, existing, pkt.data, now_ns);
                        return;
                    }
                    if (existing.receiveRelay()) {
                        if (existing.liveness.phase == .idle) existing.last_activity_ns = now_ns;
                        _ = existing.dgram_pair.injectDatagram(pkt.data, existing.logical) catch {};
                        l.io_progress_seq +%= 1;
                        l.cond.broadcast(io);
                    }
                    return;
                }

                // Auto-create ephemeral routes ONLY for applied non-revoked ordinary contacts.
                if (probe.isProbe(pkt.data)) return;
                const managed_logical: std.Io.net.IpAddress = if (l.port.family == .ip6)
                    .{ .ip6 = .loopback(2) }
                else
                    .{ .ip4 = .loopback(2) };
                const maybe_r: ?*EphemeralRelayRoute = findOrCreateEphemeralRouteLocked(ep, l, pkt.peer, pkt.route_id, wss_gen, managed_logical, now_ns) catch null;
                if (maybe_r) |r| {
                    if (r.listener_lease_id == 0) r.listener_lease_id = cs.bound_lease_id;
                    if (r.receiveRelay()) {
                        if (r.liveness.phase == .idle) r.last_activity_ns = now_ns;
                        _ = r.dgram_pair.injectDatagram(pkt.data, r.logical) catch {};
                        l.io_progress_seq +%= 1;
                        l.cond.broadcast(io);
                    }
                }
                return;
            }
            const slot = session.findPeerSlot(pkt.peer) orelse return;

            // Dynamic v1 ephemeral dialer route (`src_route_id != 0`):
            // isolated per-instance ListenerEngine receive context; never allowed on dialer sessions
            // and never accepts invite-flagged route IDs on static/unmanaged listeners.
            if (pkt.route_id != 0) {
                if (session.role != .listener or ws.isInviteRouteId(pkt.route_id)) return;
                const lr = slot.listener_route orelse return;
                const l = session.listener orelse return;
                l.mutex.lockUncancelable(io);
                defer l.mutex.unlock(io);
                if (ep.isClosing() or l.active_relay_gen != wss_gen or lr.revoked or lr.opening or lr.failed) return;
                if (probe.isProbe(pkt.data)) {
                    if (findExistingEphemeralRouteLocked(l, pkt.peer, pkt.route_id, wss_gen)) |r| {
                        handleEphemeralProbeLocked(l, r, pkt.data, now_ns);
                    }
                    return;
                }
                const maybe_r: ?*EphemeralRelayRoute = findExistingEphemeralRouteLocked(l, pkt.peer, pkt.route_id, wss_gen) orelse
                    (findOrCreateEphemeralRouteLocked(ep, l, pkt.peer, pkt.route_id, wss_gen, lr.logical, now_ns) catch null);
                if (maybe_r) |r| {
                    if (r.receiveRelay()) {
                        if (r.liveness.phase == .idle) r.last_activity_ns = now_ns;
                        _ = r.dgram_pair.injectDatagram(pkt.data, r.logical) catch {};
                        l.io_progress_seq +%= 1;
                        l.cond.broadcast(io);
                    }
                }
                return;
            }

            // Single-role legacy binding: inject directly into the sole bound engine.
            if (slot.client_route == null) {
                if (slot.listener_route) |lr| {
                    const l = session.listener.?;
                    l.mutex.lockUncancelable(io);
                    if (lr.receiveRelay() and !ep.isClosing()) {
                        _ = l.dgram_pair.injectDatagram(pkt.data, lr.logical) catch {};
                    }
                    l.mutex.unlock(io);
                }
                return;
            }
            if (slot.listener_route == null) {
                const cr = slot.client_route.?;
                const cl = session.client.?;
                cl.mutex.lockUncancelable(io);
                if (cr.receiveRelay() and !ep.isClosing()) {
                    if (probe.isProbe(pkt.data)) {
                        handleClientRelayProbeLocked(cl, cr, slot.peer, pkt.data, io);
                    } else {
                        _ = cl.dgram_pair.injectDatagram(pkt.data, cr.logical) catch {};
                    }
                }
                cl.mutex.unlock(io);
                return;
            }

            // Dual-role multi-peer demux: handle v1 authenticated liveness probes first,
            // then route QUIC packets via active outbound client CIDs (zero wire fields,
            // zero blind packet duplication).
            if (probe.isProbe(pkt.data)) {
                const cr = slot.client_route.?;
                const cl = session.client.?;
                cl.mutex.lockUncancelable(io);
                if (cr.receiveRelay() and !ep.isClosing()) {
                    handleClientRelayProbeLocked(cl, cr, slot.peer, pkt.data, io);
                }
                cl.mutex.unlock(io);
                return;
            }
            const hdr = path.parseQuicHeader(pkt.data) orelse return;
            const cr = slot.client_route.?;
            const cl = session.client.?;
            var handled_by_client = false;
            {
                cl.mutex.lockUncancelable(io);
                if (matchesActiveClientCidLocked(cl, slot.peer, hdr)) {
                    handled_by_client = true;
                    if (cr.receiveRelay() and !ep.isClosing()) {
                        _ = cl.dgram_pair.injectDatagram(pkt.data, cr.logical) catch {};
                    }
                }
                cl.mutex.unlock(io);
            }
            if (!handled_by_client) {
                const lr = slot.listener_route.?;
                const l = session.listener.?;
                l.mutex.lockUncancelable(io);
                if (lr.receiveRelay() and !ep.isClosing()) {
                    _ = l.dgram_pair.injectDatagram(pkt.data, lr.logical) catch {};
                }
                l.mutex.unlock(io);
            }
        },
        .unavailable => |peer| {
            handlePeerUnavailableOnWriter(ep, session, peer, 0, wss_gen);
            ep.scheduleDrainIceOffReactor();
        },
        .unavailable_route => |u| {
            handlePeerUnavailableOnWriter(ep, session, u.peer, u.route_id, wss_gen);
            ep.scheduleDrainIceOffReactor();
        },
    }
}

// ===========================================================================
// RFC-0004 F1: Host-Managed Contact Control & Scoped Dialer Runtime
// ===========================================================================

/// Synchronously attach a managed Host (`octoii-relay-control.v1` + bound `octoii-relay.v1`
/// listener) with ZERO initial peer tuples and ZERO initial contacts.
pub fn attachRelayHost(st: *EndpointState, config: relay.Config) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    var relay_cfg = config;
    if (relay_cfg.role) |r| {
        if (r != .listener) return error.InvalidConfig;
    }
    if (relay_cfg.backend == .cloudflare) try relay.validateBackendConfig(relay_cfg);
    relay_cfg.role = .listener;
    var registration = RelayRegistration{ .config = relay_cfg };
    try startManagedHostSession(st, relay_cfg, &registration);
    registration.ready.waitUncancelable(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    if (registration.failure) |err| return err;
}

/// Reactor-thread start for non-blocking `submitAttachRelayHost` / `submitAttachRelayDialer` /
/// `submitAttachRelayDialerInvite`. Takes ownership of `owned_cfg` (frees it on error); never
/// blocks on network I/O (TCP/TLS/WS handshake executes off-Reactor in `relayConnectInitialWorker`).
pub fn startAsyncAttachOnReactor(
    ep: *EndpointState,
    kind: AttachKind,
    owned_cfg: SavedRelay,
    start_rev_seq: u64,
    op_id: async_ops.OpId,
    done_fn: RelayAttachDoneFn,
    is_canceled_fn: RelayAttachIsCanceledFn,
    settle_fn: RelayAttachSettleOnReactorFn,
) !*RelayRegistration {
    ep.assertReactorWriter();
    const alloc = ep.allocator();
    errdefer owned_cfg.deinit(alloc);

    switch (kind) {
        .managed_host => {},
        .scoped_dialer => |target| {
            if (ep.isPeerOpRevoked(target, start_rev_seq, null)) return error.PeerRevoked;
        },
        .invite_dialer => |ic| {
            if (ep.isPeerOpRevoked(ic.target, start_rev_seq, null)) return error.PeerRevoked;
        },
    }

    const reg = try alloc.create(RelayRegistration);
    errdefer alloc.destroy(reg);
    reg.* = .{
        .config = owned_cfg.config,
        .start_rev_seq = start_rev_seq,
        .async_op_id = op_id,
        .async_done = done_fn,
        .async_is_canceled = is_canceled_fn,
        .async_settle = settle_fn,
        .owned_config = owned_cfg,
    };
    switch (kind) {
        .managed_host => try startManagedHostSession(ep, owned_cfg.config, reg),
        .scoped_dialer => |target| try startScopedDialerSession(ep, owned_cfg.config, .{ .scoped_dialer = target }, target, reg),
        .invite_dialer => |ic| try startScopedDialerSession(ep, owned_cfg.config, .{ .invite_dialer = .{
            .target = ic.target,
            .claim_secret = ic.claim_secret,
        } }, ic.target, reg),
    }
    return reg;
}

/// Atomically cancel an in-flight async Relay attach on the Reactor thread.
/// Guarantees zero late mount, zero residual listener/control lease, and immediate
/// same-Endpoint retry eligibility when cancel wins; returns `.already_adopted_ok` if
/// adoption already published success.
pub fn cancelAsyncAttachOnReactor(ep: *EndpointState, reg: *RelayRegistration) CancelAttachResult {
    ep.assertReactorWriter();
    const io = ep.io;
    ep.client_init_mutex.lockUncancelable(io);
    if (reg.state == .adopted_ok) {
        reg.reactor_done = true;
        const free_reg = reg.worker_done;
        ep.client_init_mutex.unlock(io);
        if (free_reg) reg.destroyOwned(ep.allocator());
        return .already_adopted_ok;
    }

    reg.cancel_flag.store(true, .release);
    reg.state = .canceled_or_failed;
    reg.reactor_done = true;

    const sess_opt = reg.session;
    reg.session = null;
    var pending_to_close: PendingAttemptResult = .none;
    var free_sess: ?*RelaySession = null;
    if (sess_opt) |sess| {
        if (ep.relay_session == sess) ep.relay_session = null;
        sess.uninstallPortsLocked(ep);
        pending_to_close = sess.pending_result;
        sess.pending_result = .none;
        sess.has_pending_recovery_event.store(false, .release);
        if (reg.worker_done) {
            free_sess = sess;
        }
    }
    const free_reg = reg.worker_done;
    ep.client_init_mutex.unlock(io);

    switch (pending_to_close) {
        .succeeded => |res| {
            if (res.control) |ctrl| ctrl.close();
            res.client.close();
        },
        .failed, .none => {},
    }
    if (free_sess) |sess| sess.detachAndFree(ep);
    if (free_reg) reg.destroyOwned(ep.allocator());
    return .canceled;
}

/// Release Reactor ownership of an async `RelayRegistration` after receiving a worker failure
/// (or during shutdown teardown after all workers have joined).
pub fn releaseAsyncRegistrationOnReactor(ep: *EndpointState, reg: *RelayRegistration) void {
    ep.client_init_mutex.lockUncancelable(ep.io);
    reg.reactor_done = true;
    const free_reg = reg.worker_done;
    ep.client_init_mutex.unlock(ep.io);
    if (free_reg) reg.destroyOwned(ep.allocator());
}

fn startManagedHostSession(st: *EndpointState, relay_cfg: relay.Config, registration: *RelayRegistration) !void {
    try path_policy.checkRelayAttach(st.path_policy, false, false, false);
    if (relay_cfg.reconnect) |policy| try policy.validate();
    const family = std.meta.activeTag(relay_cfg.address);
    const listener = st.listener orelse try lifecycle.startRelayOnlyListener(st, family);

    st.client_init_mutex.lockUncancelable(st.io);
    defer st.client_init_mutex.unlock(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    if (st.relay_session != null) return error.RelayAlreadyAttached;

    listener.mutex.lockUncancelable(st.io);
    defer listener.mutex.unlock(st.io);
    if (listener.connections.items.len != 0 or listener.pending.items.len != 0) return error.PortBusy;

    const alloc = st.allocator();
    const session = try alloc.create(RelaySession);
    errdefer alloc.destroy(session);

    session.* = .{
        .service_address = relay_cfg.address,
        .mode = .{ .managed_host = {} },
        .role = .listener,
        .recovery_machine = recovery.Machine.init(relay_cfg.reconnect),
        .contact_sync = contact_sync.Machine.init(st.id.peerId()),
        .invite_window = invite_window.Machine.init(st.id.peerId()),
        .listener = listener,
        .client = null,
        .strict_routes = !st.path_policy.allow_direct,
        .listener_routes = &.{},
        .client_routes = &.{},
        .route_storage = &.{},
        .peers = &.{},
    };
    session.status.managed_contacts = session.contact_sync.?.status();

    try st.tracker.reserveWorker();
    errdefer st.tracker.releaseWorker();
    try st.tracker.reserveWorker();
    errdefer st.tracker.releaseWorker();
    try st.tracker.reserveTimer();
    errdefer st.tracker.releaseTimer();

    listener.port.routes = &.{};
    listener.port.strict_routes = !st.path_policy.allow_direct;
    listener.port.relay_wake.store(&st.reactor_wake, .release);
    st.relay_wake_sig.store(&st.reactor_wake, .release);
    errdefer {
        st.relay_wake_sig.store(null, .release);
        listener.port.relay_wake.store(null, .release);
        listener.port.strict_routes = !st.path_policy.allow_direct;
    }

    try st.group.concurrent(st.io, relayConnectInitialWorker, .{ st, session, registration });
    session.ports_installed = true;
    registration.session = session;
    st.relay_session = session;
    st.publishRelayStatus(session.status);
    st.reactor_wake.signal();
}

/// Synchronously attach a scoped managed dialer (`X-Octoii-Relay-Target` + mandatory
/// `X-Octoii-Relay-Scope` confirmation on 101) targeting a single Host `PeerId`.
pub fn attachRelayDialer(st: *EndpointState, config: relay.Config, target: PeerId) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    var relay_cfg = config;
    if (relay_cfg.role) |r| {
        if (r != .dialer) return error.InvalidConfig;
    }
    if (relay_cfg.backend == .cloudflare) try relay.validateBackendConfig(relay_cfg);
    relay_cfg.role = .dialer;
    const start_rev_seq: u64 = blk: {
        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;
        if (st.peers.get(target.bytes)) |entry| {
            if (entry.revoked) return error.PeerRevoked;
        }
        break :blk st.revocation_seq.load(.acquire);
    };
    var registration = RelayRegistration{
        .config = relay_cfg,
        .start_rev_seq = start_rev_seq,
    };
    try startScopedDialerSession(st, relay_cfg, .{ .scoped_dialer = target }, target, &registration);
    registration.ready.waitUncancelable(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    if (registration.failure) |err| return err;
}

/// Synchronously attach a single-use F2 invite dialer (`X-Octoii-Relay-Target` +
/// `X-Octoii-Relay-Invite-Claim` + mandatory `X-Octoii-Relay-Scope` confirmation on 101).
/// Strictly forbids auto-reconnect (`config.reconnect != null` -> `error.InvalidConfig`) so
/// single-use claim secrets are never replayed after disconnect or restart.
pub fn attachRelayDialerInvite(
    st: *EndpointState,
    config: relay.Config,
    target: PeerId,
    claim_secret: [relay_control.invite_secret_bytes]u8,
) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    var relay_cfg = config;
    if (relay_cfg.role) |r| {
        if (r != .dialer) return error.InvalidConfig;
    }
    if (relay_cfg.reconnect != null) return error.InvalidConfig;
    if (relay_control.isAllZero32(claim_secret)) return error.InvalidConfig;
    if (relay_cfg.backend == .cloudflare) try relay.validateBackendConfig(relay_cfg);
    relay_cfg.role = .dialer;
    const start_rev_seq: u64 = blk: {
        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;
        if (st.peers.get(target.bytes)) |entry| {
            if (entry.revoked) return error.PeerRevoked;
        }
        break :blk st.revocation_seq.load(.acquire);
    };
    var registration = RelayRegistration{
        .config = relay_cfg,
        .start_rev_seq = start_rev_seq,
    };
    try startScopedDialerSession(st, relay_cfg, .{ .invite_dialer = .{
        .target = target,
        .claim_secret = claim_secret,
    } }, target, &registration);
    registration.ready.waitUncancelable(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    if (registration.failure) |err| return err;
}

fn startScopedDialerSession(
    st: *EndpointState,
    relay_cfg: relay.Config,
    session_mode: SessionMode,
    target: PeerId,
    registration: *RelayRegistration,
) !void {
    try path_policy.checkRelayAttach(st.path_policy, false, false, false);
    if (session_mode == .invite_dialer and relay_cfg.reconnect != null) return error.InvalidConfig;
    if (relay_cfg.reconnect) |policy| try policy.validate();
    if (st.isPeerOpRevoked(target, registration.start_rev_seq, null)) return error.PeerRevoked;
    if (target.eql(st.id.peerId())) return error.InvalidRoute;

    const family = std.meta.activeTag(relay_cfg.address);
    const logical: std.Io.net.IpAddress = if (family == .ip6)
        .{ .ip6 = .loopback(1) }
    else
        .{ .ip4 = .loopback(1) };
    const eng = try ensureClientEngine(st, family);

    st.client_init_mutex.lockUncancelable(st.io);
    defer st.client_init_mutex.unlock(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    if (st.isPeerOpRevoked(target, registration.start_rev_seq, null)) return error.PeerRevoked;
    if (st.relay_session != null) return error.RelayAlreadyAttached;
    if (st.client_v4 != null and st.client_v6 != null) return error.PortBusy;

    eng.mutex.lockUncancelable(st.io);
    defer eng.mutex.unlock(st.io);
    if (eng.connections.items.len != 0 or eng.pending_dials.items.len != 0) return error.PortBusy;

    const alloc = st.allocator();
    const session = try alloc.create(RelaySession);
    errdefer alloc.destroy(session);

    const route_storage = try alloc.alloc(path.Route, 1);
    errdefer alloc.free(route_storage);
    route_storage[0] = .{
        .logical = logical,
        .peer = target,
        .active = .relay,
        .failed = true,
        .tracker = &st.tracker,
    };
    if (!route_storage[0].reserveControlBudget(probe.size)) return error.ResourceExhausted;
    errdefer route_storage[0].releaseControlBudget();

    const ptrs = try alloc.alloc(*path.Route, 1);
    errdefer alloc.free(ptrs);
    ptrs[0] = &route_storage[0];

    const peer_slots = try alloc.alloc(RelayPeerSlot, 1);
    errdefer alloc.free(peer_slots);
    peer_slots[0] = .{
        .peer = target,
        .initial = .relay,
        .listener_route = null,
        .client_route = &route_storage[0],
    };

    session.* = .{
        .service_address = relay_cfg.address,
        .mode = session_mode,
        .role = .dialer,
        .recovery_machine = recovery.Machine.init(relay_cfg.reconnect),
        .listener = null,
        .client = eng,
        .strict_routes = true,
        .listener_routes = &.{},
        .client_routes = ptrs,
        .route_storage = route_storage,
        .peers = peer_slots,
    };

    try st.tracker.reserveWorker();
    errdefer st.tracker.releaseWorker();
    try st.tracker.reserveWorker();
    errdefer st.tracker.releaseWorker();
    try st.tracker.reserveTimer();
    errdefer st.tracker.releaseTimer();

    eng.port.routes = ptrs;
    eng.port.strict_routes = true;
    eng.port.relay_wake.store(&st.reactor_wake, .release);
    st.relay_wake_sig.store(&st.reactor_wake, .release);
    errdefer {
        st.relay_wake_sig.store(null, .release);
        eng.port.relay_wake.store(null, .release);
        eng.port.routes = &.{};
        eng.port.strict_routes = !st.path_policy.allow_direct;
    }

    try st.group.concurrent(st.io, relayConnectInitialWorker, .{ st, session, registration });
    session.ports_installed = true;
    registration.session = session;
    st.relay_session = session;
    st.publishRelayStatus(session.status);
    st.reactor_wake.signal();
}

/// Synchronously reconcile a bounded desired contact snapshot on a managed Host.
/// Runs the exact same `contact_sync.Machine` transition on the single per-Endpoint Reactor.
pub fn syncRelayContacts(
    st: *EndpointState,
    revision: u64,
    contacts: []const PeerId,
    opts: types.IoOptions,
) !RelayContactsSyncResult {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    if (opts.cancel) |tok| {
        if (tok.isCanceled()) return error.Canceled;
    }
    if (revision == 0) return error.InvalidRevision;
    if (contacts.len > contact_sync.max_local_contacts) return error.QuotaExceeded;
    if (st.relay_session_atomic.load(.acquire) == null) return error.RelayNotAttached;
    const timeout_ns: i96 = @as(i96, opts.timeout_ms orelse 5000) * std.time.ns_per_ms;

    var waiter = SyncWaiter{ .cancel_token = opts.cancel };
    const SubmitSyncCmd = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        revision: u64,
        contacts: []const PeerId,
        timeout_ns: i96,
        waiter: *SyncWaiter,
        token_out: u64 = 0,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @alignCast(@fieldParentPtr("node", node));
            op.token_out = submitSyncContactsInternalOnReactor(
                op.ep,
                op.revision,
                op.contacts,
                op.timeout_ns,
                .{ .sync = op.waiter },
            );
        }
    };
    var sc = SubmitSyncCmd{
        .node = .{ .exec = SubmitSyncCmd.exec },
        .ep = st,
        .revision = revision,
        .contacts = contacts,
        .timeout_ns = timeout_ns,
        .waiter = &waiter,
    };
    if (!st.submitReactorCmd(&sc.node)) return error.EndpointClosed;

    while (!waiter.ready.isSet()) {
        if (opts.cancel) |tok| {
            if (tok.isCanceled()) {
                const CancelSyncCmd = struct {
                    node: cmd.CmdNode,
                    ep: *EndpointState,
                    token: u64,
                    fn exec(node: *cmd.CmdNode) void {
                        const op: *@This() = @fieldParentPtr("node", node);
                        cancelSyncTokenOnReactor(op.ep, op.token);
                    }
                };
                var cc = CancelSyncCmd{
                    .node = .{ .exec = CancelSyncCmd.exec },
                    .ep = st,
                    .token = sc.token_out,
                };
                _ = st.submitReactorCmd(&cc.node);
                waiter.ready.waitUncancelable(st.io);
                break;
            }
        }
        waiter.ready.waitTimeout(st.io, .{ .duration = .{ .raw = .fromMilliseconds(10), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            error.Canceled => {
                const CancelSyncCmd = struct {
                    node: cmd.CmdNode,
                    ep: *EndpointState,
                    token: u64,
                    fn exec(node: *cmd.CmdNode) void {
                        const op: *@This() = @fieldParentPtr("node", node);
                        cancelSyncTokenOnReactor(op.ep, op.token);
                    }
                };
                var cc = CancelSyncCmd{
                    .node = .{ .exec = CancelSyncCmd.exec },
                    .ep = st,
                    .token = sc.token_out,
                };
                _ = st.submitReactorCmd(&cc.node);
                waiter.ready.waitUncancelable(st.io);
                return error.Canceled;
            },
        };
    }
    if (waiter.failure) |err| return err;
    return waiter.result orelse error.ConnectionLost;
}

/// Reactor-only entrypoint for `async_api.submitSyncRelayContacts`.
/// Returns the internal `op_token` (`0` if settled immediately) for later `cancelSyncTokenOnReactor`.
pub fn submitSyncContactsOnReactor(
    ep: *EndpointState,
    op_id: async_ops.OpId,
    revision: u64,
    contacts: []const PeerId,
    timeout_ns: i96,
    done_fn: SyncDoneFn,
    is_canceled_fn: SyncIsCanceledFn,
) u64 {
    return submitSyncContactsInternalOnReactor(
        ep,
        revision,
        contacts,
        timeout_ns,
        .{ .async_op = .{
            .op_id = op_id,
            .done_fn = done_fn,
            .is_canceled_fn = is_canceled_fn,
        } },
    );
}

fn settleTargetDirect(ep: *EndpointState, target: SyncTarget, res: ?RelayContactsSyncResult, err: ?anyerror) void {
    switch (target) {
        .none => {},
        .sync => |w| {
            w.result = res;
            w.failure = err;
            w.ready.set(ep.io);
        },
        .async_op => |ao| ao.done_fn(ep, ao.op_id, res, err),
    }
}

fn submitSyncContactsInternalOnReactor(
    ep: *EndpointState,
    revision: u64,
    contacts: []const PeerId,
    timeout_ns: i96,
    target: SyncTarget,
) u64 {
    ep.assertReactorWriter();
    if (isSyncTargetCanceled(ep, target)) {
        settleTargetDirect(ep, target, null, error.Canceled);
        return 0;
    }
    const session = ep.relay_session_atomic.load(.acquire) orelse {
        settleTargetDirect(ep, target, null, error.NotBound);
        return 0;
    };
    const cs = &(session.contact_sync orelse {
        settleTargetDirect(ep, target, null, error.UnsupportedCapability);
        return 0;
    });
    const ctrl = session.active_control orelse {
        settleTargetDirect(ep, target, null, error.NotBound);
        return 0;
    };
    const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    const token = session.next_sync_token;
    session.next_sync_token +%= 1;
    if (session.next_sync_token == 0) session.next_sync_token = 1;

    const outcome = cs.onSubmitSync(token, revision, contacts, now_ns, timeout_ns) catch |err| {
        syncRecoveryStatus(ep, session);
        settleTargetDirect(ep, target, null, err);
        return 0;
    };
    syncRecoveryStatus(ep, session);

    switch (outcome) {
        .already_applied => |aa| {
            settleTargetDirect(ep, target, .{
                .listener_generation = aa.listener_generation,
                .bound_lease_id = aa.bound_lease_id,
                .applied_revision = aa.applied_revision,
                .contact_count = aa.contact_count,
            }, null);
            return 0;
        },
        .send_sync => |ss| {
            session.active_sync_token = token;
            session.active_sync_target = target;
            // Encode 0x12 CTRL_SYNC_CONTACTS into bounded frame buffer and queue non-blockingly.
            const desired = cs.desiredContacts();
            const frame_len = relay_control.sync_header_bytes + desired.len * 32;
            const alloc = ep.allocator();
            const buf = alloc.alloc(u8, frame_len) catch {
                _ = cs.onCancel(token);
                syncRecoveryStatus(ep, session);
                session.settleActiveSync(ep, null, error.OutOfMemory);
                return 0;
            };
            const wire = relay_control.encodeSyncContacts(buf, ss.request_id, ss.lease_id, ss.revision, desired) catch |err| {
                alloc.free(buf);
                _ = cs.onCancel(token);
                syncRecoveryStatus(ep, session);
                session.settleActiveSync(ep, null, err);
                return 0;
            };
            session.pending_ctrl_tx.discardForToken(alloc, .contact_sync, session.active_sync_token);
            if (session.isActiveSyncCanceled(ep)) {
                alloc.free(buf);
                _ = cs.onCancel(token);
                syncRecoveryStatus(ep, session);
                session.settleActiveSync(ep, null, error.Canceled);
                return 0;
            }
            if (session.pending_ctrl_tx.isEmpty()) {
                if (ctrl.queueControlFrameNonBlock(wire)) |_| {
                    alloc.free(buf);
                    _ = cs.markTransmitted(ss.request_id);
                    syncRecoveryStatus(ep, session);
                    updateCtrlTxStallDeadline(session, ctrl, now_ns) catch |err| {
                        _ = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
                        return 0;
                    };
                    return token;
                } else |err| switch (err) {
                    error.WouldBlock => {},
                    else => {
                        alloc.free(buf);
                        _ = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
                        return 0;
                    },
                }
            }
            // Stage in bounded FIFO ring tagged with exact `(kind, op_token, request_id, wss_gen, lease_id)`.
            // `handed_to_transport` stays `false` until flushed, so cancel/timeout discards it cleanly
            // without marking `remote_outcome_unknown`.
            if (!session.pending_ctrl_tx.push(.{
                .buf = buf,
                .kind = .contact_sync,
                .op_token = token,
                .request_id = ss.request_id,
                .wss_gen = session.reactor_wss_gen,
                .lease_id = ss.lease_id,
            })) {
                alloc.free(buf);
                _ = cs.onCancel(token);
                syncRecoveryStatus(ep, session);
                session.settleActiveSync(ep, null, error.ResourceExhausted);
                return 0;
            }
            updateCtrlTxStallDeadline(session, ctrl, now_ns) catch |stall_err| {
                _ = handleRelayLinkFailureOnReactor(ep, session, stall_err, now_ns);
                return 0;
            };
            return token;
        },
    }
}

pub fn cancelSyncTokenOnReactor(ep: *EndpointState, token: u64) void {
    ep.assertReactorWriter();
    if (token == 0) return;
    const session = ep.relay_session_atomic.load(.acquire) orelse return;
    const cs = &(session.contact_sync orelse return);
    // Discard any unsent staged frame belonging to this canceled op immediately so it can
    // NEVER be transmitted on a future POLLOUT flush.
    session.pending_ctrl_tx.discardForToken(ep.allocator(), .contact_sync, token);
    switch (cs.onCancel(token)) {
        .complete_err => |ce| {
            syncRecoveryStatus(ep, session);
            if (ce.op_token == session.active_sync_token) {
                session.settleActiveSync(ep, null, ce.err);
            }
        },
        .complete_ok, .applied_canceled, .none => {},
    }
}

/// Immediately detach and close ephemeral Relay routes belonging to peers no longer present
/// in the Host's confirmed applied contact set, preserving all kept contacts and sibling
/// multi-dialer routes untouched!
fn pruneRemovedContactsOnHost(ep: *EndpointState, session: *RelaySession, cs: *const contact_sync.Machine) void {
    const l = session.listener orelse return;
    const io = ep.io;
    var detached_eph: [max_ephemeral_routes_cap]*EphemeralRelayRoute = undefined;
    var detached_len: usize = 0;

    l.mutex.lockUncancelable(io);
    var ei: usize = 0;
    while (ei < l.ephemeral_routes.items.len) {
        const r = l.ephemeral_routes.items[ei];
        // Invite routes (`r.isInviteRoute()`) have their own isolated F2 lifecycle owned by
        // `invite_window`; ordinary contact snapshots NEVER prune active invite routes!
        if (!r.isInviteRoute() and !cs.isAppliedContact(r.peer)) {
            if (r.ice_checks != null) detachEphemeralIceLocked(ep, r, .address_changed);
            r.stopProbing();
            r.detached = true;
            r.failed = true;
            r.clearPackets();
            r.releaseControlBudget();
            closePendingForEphemeralLocked(ep, l, r);
            if (!ep.isClosing()) {
                for (l.connections.items) |conn| {
                    if (conn.ephemeral_route == r) conn.closeLocked(error.ConnectionLost, false);
                }
            }
            _ = l.ephemeral_routes.swapRemove(ei);
            if (detached_len < detached_eph.len) {
                detached_eph[detached_len] = r;
                detached_len += 1;
            } else {
                r.release();
            }
        } else {
            ei += 1;
        }
    }
    if (detached_len > 0) {
        l.io_progress_seq +%= 1;
        l.cond.broadcast(io);
    }
    l.mutex.unlock(io);

    for (detached_eph[0..detached_len]) |r| r.release();
}

/// Helper: send a freshly encoded control frame immediately if the FIFO staging queue is empty
/// and `ctrl` is writable, otherwise stage it in `session.pending_ctrl_tx` (freeing `buf` on
/// direct send or on fatal error). Returns `true` if immediately handed to transport, `false` if
/// staged or failed.
fn sendOrStageControlFrameOnReactor(
    ep: *EndpointState,
    session: *RelaySession,
    kind: PendingCtrlTxKind,
    op_token: u64,
    request_id: u64,
    lease_id: u64,
    buf: []u8,
    now_ns: i96,
) bool {
    const alloc = ep.allocator();
    const ctrl = session.active_control orelse {
        alloc.free(buf);
        return false;
    };
    if (session.pending_ctrl_tx.isEmpty()) {
        if (ctrl.queueControlFrameNonBlock(buf)) |_| {
            alloc.free(buf);
            if (kind == .invite_open or kind == .invite_close) {
                if (session.invite_window) |*iw| _ = iw.markRequestTransmitted(request_id, now_ns);
            }
            updateCtrlTxStallDeadline(session, ctrl, now_ns) catch |err| {
                _ = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
            };
            return true;
        } else |err| switch (err) {
            error.WouldBlock => {},
            else => {
                alloc.free(buf);
                _ = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
                return false;
            },
        }
    }
    if (!session.pending_ctrl_tx.push(.{
        .buf = buf,
        .kind = kind,
        .op_token = op_token,
        .request_id = request_id,
        .wss_gen = session.reactor_wss_gen,
        .lease_id = lease_id,
    })) {
        alloc.free(buf);
        _ = handleRelayLinkFailureOnReactor(ep, session, error.ResourceExhausted, now_ns);
        return false;
    }
    updateCtrlTxStallDeadline(session, ctrl, now_ns) catch |err| {
        _ = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
    };
    return false;
}

fn executeInviteActionsOnReactor(
    ep: *EndpointState,
    session: *RelaySession,
    step: *const invite_window.Step,
    now_ns: i96,
    teardown_err: anyerror,
) void {
    ep.assertReactorWriter();
    const alloc = ep.allocator();
    for (step.actions()) |act| switch (act) {
        .send_open_invite => |so| {
            const frame_len: usize = if (so.target_peer != null)
                relay_control.open_invite_targeted_bytes
            else
                relay_control.open_invite_base_bytes;
            const buf = alloc.alloc(u8, frame_len) catch {
                if (session.invite_window) |*iw| _ = iw.onCancelOp(so.op_token);
                session.settleInviteOpen(ep, so.op_token, null, error.OutOfMemory);
                continue;
            };
            _ = relay_control.encodeOpenInvite(buf, .{
                .request_id = so.request_id,
                .listener_lease_id = so.lease_id,
                .invite_id = so.invite_id,
                .ttl_ms = so.ttl_ms,
                .claim_hash = so.claim_hash,
                .target_peer = so.target_peer,
            }) catch |err| {
                alloc.free(buf);
                if (session.invite_window) |*iw| _ = iw.onCancelOp(so.op_token);
                session.settleInviteOpen(ep, so.op_token, null, err);
                continue;
            };
            _ = sendOrStageControlFrameOnReactor(ep, session, .invite_open, so.op_token, so.request_id, so.lease_id, buf, now_ns);
        },
        .send_close_invite => |sc| {
            const buf = alloc.alloc(u8, relay_control.close_invite_frame_bytes) catch {
                if (sc.op_token != 0) {
                    if (session.invite_window) |*iw| _ = iw.onCancelOp(sc.op_token);
                    session.settleInviteClose(ep, sc.op_token, error.OutOfMemory);
                }
                continue;
            };
            _ = relay_control.encodeCloseInvite(buf, .{
                .request_id = sc.request_id,
                .listener_lease_id = sc.lease_id,
                .invite_id = sc.invite_id,
            }) catch |err| {
                alloc.free(buf);
                if (sc.op_token != 0) {
                    if (session.invite_window) |*iw| _ = iw.onCancelOp(sc.op_token);
                    session.settleInviteClose(ep, sc.op_token, err);
                }
                continue;
            };
            _ = sendOrStageControlFrameOnReactor(ep, session, .invite_close, sc.op_token, sc.request_id, sc.lease_id, buf, now_ns);
        },
        .install_pairing_route_and_ack => |inst| {
            const alpn = inst.pairing_alpn_buf[0..inst.pairing_alpn_len];
            // Re-verify pairing ALPN registration and revocation generation atomically under `ep.mutex`
            // BEFORE installing the isolated pairing route or transmitting `0x25(accept)`.
            const pre_ok = blk: {
                ep.mutex.lockUncancelable(ep.io);
                defer ep.mutex.unlock(ep.io);
                if (ep.isClosing()) break :blk false;
                const pentry = ep.protocols.get(alpn) orelse break :blk false;
                if (pentry.removed) break :blk false;
                if (inst.repair_rev_seq != 0) {
                    break :blk ep.isRepairRevocationGenerationValidLocked(inst.dialer_peer, inst.repair_rev_seq);
                }
                break :blk !ep.isPeerCurrentlyRevokedLocked(inst.dialer_peer);
            };
            var installed = false;
            if (pre_ok) {
                if (session.listener) |l| {
                    const logical: std.Io.net.IpAddress = if (l.port.family == .ip6)
                        .{ .ip6 = .loopback(2) }
                    else
                        .{ .ip4 = .loopback(2) };
                    l.mutex.lockUncancelable(ep.io);
                    if (!ep.isClosing() and l.active_relay_gen == session.reactor_wss_gen and l.active_relay_gen != 0) {
                        if (createInviteEphemeralRouteLocked(
                            ep,
                            l,
                            inst.dialer_peer,
                            inst.dialer_route_id,
                            session.reactor_wss_gen,
                            inst.invite_id,
                            alpn,
                            inst.repair_rev_seq,
                            inst.expires_ns,
                            logical,
                            now_ns,
                        )) |inv_route| {
                            inv_route.listener_lease_id = inst.lease_id;
                            installed = true;
                        } else |_| {}
                    }
                    l.mutex.unlock(ep.io);
                }
            }
            if (!installed) {
                if (session.invite_window) |*iw| iw.onInstallRouteFailed(inst.invite_id);
            }
            const action: relay_control.InviteClaimAction = if (installed) .accept else .reject;
            const buf = alloc.alloc(u8, relay_control.invite_claim_ack_frame_bytes) catch {
                if (installed) {
                    if (session.listener) |l| {
                        l.mutex.lockUncancelable(ep.io);
                        const det = teardownInviteEphemeralRouteLocked(ep, l, inst.invite_id, error.ConnectionLost);
                        l.mutex.unlock(ep.io);
                        if (det) |r| {
                            ephemeral.purgeUnclaimedInviteConnectionsOnWriter(ep, r, error.ConnectionLost);
                            r.release();
                        }
                    }
                    if (session.invite_window) |*iw| iw.onInstallRouteFailed(inst.invite_id);
                }
                continue;
            };
            _ = relay_control.encodeInviteClaimAck(buf, .{
                .request_id = inst.request_id,
                .listener_lease_id = inst.lease_id,
                .invite_id = inst.invite_id,
                .dialer_route_id = inst.dialer_route_id,
                .action = action,
            }) catch {
                alloc.free(buf);
                continue;
            };
            _ = sendOrStageControlFrameOnReactor(ep, session, .invite_claim_ack, 0, inst.request_id, inst.lease_id, buf, now_ns);
        },
        .send_claim_reject => |rej| {
            const buf = alloc.alloc(u8, relay_control.invite_claim_ack_frame_bytes) catch continue;
            _ = relay_control.encodeInviteClaimAck(buf, .{
                .request_id = rej.request_id,
                .listener_lease_id = rej.lease_id,
                .invite_id = rej.invite_id,
                .dialer_route_id = rej.dialer_route_id,
                .action = .reject,
            }) catch {
                alloc.free(buf);
                continue;
            };
            _ = sendOrStageControlFrameOnReactor(ep, session, .invite_claim_ack, 0, rej.request_id, rej.lease_id, buf, now_ns);
        },
        .teardown_pairing_route => |td| {
            if (session.listener) |l| {
                l.mutex.lockUncancelable(ep.io);
                const det = teardownInviteEphemeralRouteLocked(ep, l, td.invite_id, teardown_err);
                l.mutex.unlock(ep.io);
                if (det) |r| {
                    ephemeral.purgeUnclaimedInviteConnectionsOnWriter(ep, r, teardown_err);
                    r.release();
                }
            }
        },
        .complete_open_ok => |ok| {
            session.settleInviteOpen(ep, ok.op_token, ok, null);
        },
        .complete_open_err => |ce| {
            session.pending_ctrl_tx.discardForToken(alloc, .invite_open, ce.op_token);
            session.settleInviteOpen(ep, ce.op_token, null, ce.err);
        },
        .complete_close_ok => |ok| {
            session.settleInviteClose(ep, ok.op_token, null);
        },
        .complete_close_err => |ce| {
            session.pending_ctrl_tx.discardForToken(alloc, .invite_close, ce.op_token);
            session.settleInviteClose(ep, ce.op_token, ce.err);
        },
    };
}

/// Steady-state Reactor step for the managed Host `octoii-relay-control.v1` channel:
/// 1) Flushes pending control ciphertext and any staged FIFO control frames (`0x12`, `0x20`, `0x22`, `0x25`)
///    with strict per-op cancel & deadline fencing BEFORE first transport handoff.
/// 2) Drains up to 8 incoming control frames into `contact_sync.Machine` and `invite_window.Machine`.
/// 3) Advances `contact_sync.onTick(now_ns)` and `invite_window.onTick(now_ns)` for exact deadlines.
/// 4) Tears down BOTH control and data sockets cleanly on control loss/protocol error.
pub fn stepRelayControlOnReactor(
    ep: *EndpointState,
    session: *RelaySession,
    ctrl_readable: bool,
    ctrl_writable: bool,
    ctrl_err: bool,
    now_ns: i96,
) ReactorRelayStep {
    ep.assertReactorWriter();
    var out: ReactorRelayStep = .{};
    const ctrl = session.active_control orelse return out;
    const cs = &(session.contact_sync orelse return out);
    if (ep.isClosing()) return out;

    if (ctrl_err) {
        out.did_work = true;
        out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, error.ConnectionLost, now_ns);
        return out;
    }

    var unblocked_from_write = false;
    if (ctrl_writable or ctrl.wantsWrite()) {
        const was_want_write = !ctrl.wantsRead();
        const progressed = ctrl.flushTxNonBlock() catch |err| {
            out.did_work = true;
            out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
            return out;
        };
        if (progressed) {
            out.did_work = true;
            session.ctrl_tx_stall_deadline_ns = 0;
            if (was_want_write and ctrl.wantsRead()) unblocked_from_write = true;
        }
    }

    // Expire due sync and invite deadlines BEFORE attempting to flush any unsent staged frame
    // so a timed-out operation can NEVER be transmitted for the first time after its deadline!
    switch (cs.onTick(now_ns)) {
        .complete_err => |ce| {
            out.did_work = true;
            session.pending_ctrl_tx.discardForToken(ep.allocator(), .contact_sync, ce.op_token);
            syncRecoveryStatus(ep, session);
            if (ce.op_token == session.active_sync_token) {
                session.settleActiveSync(ep, null, ce.err);
            }
        },
        .complete_ok, .applied_canceled, .none => {},
    }
    if (session.invite_window) |*iw| {
        const tick_step = iw.onTick(now_ns, &session.next_invite_req_id);
        if (tick_step.actions().len > 0) {
            out.did_work = true;
            executeInviteActionsOnReactor(ep, session, &tick_step, now_ns, error.ConnectionLost);
            if (session.active_control == null) {
                out.next_deadline_ns = session.recovery_machine.nextDeadlineNs();
                return out;
            }
        }
    }

    // Drain staged FIFO control frames with strict pre-handoff cancel/deadline/stale fencing.
    const alloc = ep.allocator();
    while (session.pending_ctrl_tx.peek()) |staged| {
        if (staged.wss_gen != session.reactor_wss_gen or staged.lease_id != cs.bound_lease_id) {
            _ = session.pending_ctrl_tx.pop();
            alloc.free(staged.buf);
            out.did_work = true;
            continue;
        }
        switch (staged.kind) {
            .contact_sync => {
                if (!cs.isUnsentInFlight(staged.op_token, staged.request_id)) {
                    _ = session.pending_ctrl_tx.pop();
                    alloc.free(staged.buf);
                    out.did_work = true;
                    continue;
                }
                if (staged.op_token == session.active_sync_token and session.isActiveSyncCanceled(ep)) {
                    _ = session.pending_ctrl_tx.pop();
                    alloc.free(staged.buf);
                    switch (cs.onCancel(staged.op_token)) {
                        .complete_err => |ce| {
                            syncRecoveryStatus(ep, session);
                            if (ce.op_token == session.active_sync_token) {
                                session.settleActiveSync(ep, null, ce.err);
                            }
                        },
                        .complete_ok, .applied_canceled, .none => syncRecoveryStatus(ep, session),
                    }
                    out.did_work = true;
                    continue;
                }
                const send_now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
                switch (cs.onTick(send_now_ns)) {
                    .complete_err => |ce| {
                        _ = session.pending_ctrl_tx.pop();
                        alloc.free(staged.buf);
                        syncRecoveryStatus(ep, session);
                        if (ce.op_token == session.active_sync_token) {
                            session.settleActiveSync(ep, null, ce.err);
                        }
                        out.did_work = true;
                        continue;
                    },
                    .complete_ok, .applied_canceled, .none => {},
                }
                if (ctrl.wantsWrite()) break;
                if (staged.op_token == session.active_sync_token and session.isActiveSyncCanceled(ep)) {
                    _ = session.pending_ctrl_tx.pop();
                    alloc.free(staged.buf);
                    switch (cs.onCancel(staged.op_token)) {
                        .complete_err => |ce| {
                            syncRecoveryStatus(ep, session);
                            if (ce.op_token == session.active_sync_token) {
                                session.settleActiveSync(ep, null, ce.err);
                            }
                        },
                        .complete_ok, .applied_canceled, .none => syncRecoveryStatus(ep, session),
                    }
                    out.did_work = true;
                    continue;
                }
                if (ctrl.queueControlFrameNonBlock(staged.buf)) |_| {
                    _ = session.pending_ctrl_tx.pop();
                    alloc.free(staged.buf);
                    _ = cs.markTransmitted(staged.request_id);
                    syncRecoveryStatus(ep, session);
                    out.did_work = true;
                } else |err| switch (err) {
                    error.WouldBlock => break,
                    else => {
                        out.did_work = true;
                        out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, send_now_ns);
                        return out;
                    },
                }
            },
            .invite_open, .invite_close => {
                const iw = &(session.invite_window orelse {
                    _ = session.pending_ctrl_tx.pop();
                    alloc.free(staged.buf);
                    continue;
                });
                if (staged.op_token != 0) {
                    if (!iw.isUnsentRequest(staged.op_token, staged.request_id)) {
                        _ = session.pending_ctrl_tx.pop();
                        alloc.free(staged.buf);
                        out.did_work = true;
                        continue;
                    }
                    const canceled_now = if (staged.kind == .invite_open)
                        session.isInviteOpenOpCanceled(ep, staged.op_token)
                    else
                        session.isInviteCloseOpCanceled(ep, staged.op_token);
                    if (canceled_now) {
                        _ = session.pending_ctrl_tx.pop();
                        alloc.free(staged.buf);
                        const cstep = iw.onCancelOp(staged.op_token);
                        executeInviteActionsOnReactor(ep, session, &cstep, now_ns, error.ConnectionLost);
                        out.did_work = true;
                        continue;
                    }
                    const send_now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
                    const tstep = iw.onTick(send_now_ns, &session.next_invite_req_id);
                    if (tstep.actions().len > 0) {
                        executeInviteActionsOnReactor(ep, session, &tstep, send_now_ns, error.ConnectionLost);
                        out.did_work = true;
                        if (session.active_control == null) {
                            out.next_deadline_ns = session.recovery_machine.nextDeadlineNs();
                            return out;
                        }
                        if (!iw.isUnsentRequest(staged.op_token, staged.request_id)) {
                            // Timed out right before handoff; discard without sending!
                            if (session.pending_ctrl_tx.peek()) |cur| {
                                if (cur.request_id == staged.request_id) {
                                    _ = session.pending_ctrl_tx.pop();
                                    alloc.free(cur.buf);
                                }
                            }
                            continue;
                        }
                    }
                }
                if (ctrl.wantsWrite()) break;
                if (ctrl.queueControlFrameNonBlock(staged.buf)) |_| {
                    _ = session.pending_ctrl_tx.pop();
                    alloc.free(staged.buf);
                    if (staged.op_token != 0) _ = iw.markRequestTransmitted(staged.request_id, std.Io.Clock.awake.now(ep.io).nanoseconds);
                    out.did_work = true;
                } else |err| switch (err) {
                    error.WouldBlock => break,
                    else => {
                        out.did_work = true;
                        out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
                        return out;
                    },
                }
            },
            .invite_claim_ack => {
                if (ctrl.wantsWrite()) break;
                if (ctrl.queueControlFrameNonBlock(staged.buf)) |_| {
                    _ = session.pending_ctrl_tx.pop();
                    alloc.free(staged.buf);
                    out.did_work = true;
                } else |err| switch (err) {
                    error.WouldBlock => break,
                    else => {
                        out.did_work = true;
                        out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
                        return out;
                    },
                }
            },
        }
    }

    // Independent bounded write-stall deadline on the control channel (zero busy-spin).
    updateCtrlTxStallDeadline(session, ctrl, now_ns) catch |err| {
        out.did_work = true;
        out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
        return out;
    };

    var allow_read = ctrl_readable or unblocked_from_write;
    var rx_count: usize = 0;
    while (rx_count < 8) : (rx_count += 1) {
        if (session.active_control == null) {
            out.next_deadline_ns = session.recovery_machine.nextDeadlineNs();
            return out;
        }
        if (!allow_read and !ctrl.hasBufferedInput()) break;
        const step = ctrl.stepControlRecvNonBlock(allow_read) catch |err| {
            out.did_work = true;
            out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, err, now_ns);
            return out;
        };
        allow_read = false;
        switch (step) {
            .frame => |srv_frame| {
                out.did_work = true;
                switch (srv_frame) {
                    .sync_ack => |ack| {
                        switch (cs.onSyncAck(session.reactor_wss_gen, ack)) {
                            .complete_ok => |ok| {
                                pruneRemovedContactsOnHost(ep, session, cs);
                                syncRecoveryStatus(ep, session);
                                if (ok.op_token == session.active_sync_token) {
                                    session.settleActiveSync(ep, .{
                                        .listener_generation = ok.listener_generation,
                                        .bound_lease_id = ok.bound_lease_id,
                                        .applied_revision = ok.applied_revision,
                                        .contact_count = ok.contact_count,
                                    }, null);
                                }
                            },
                            .applied_canceled => {
                                pruneRemovedContactsOnHost(ep, session, cs);
                                syncRecoveryStatus(ep, session);
                            },
                            .none => syncRecoveryStatus(ep, session),
                            .complete_err => unreachable,
                        }
                    },
                    .ctrl_error => |ef| {
                        if (invite_window.isInviteRequestId(ef.request_id)) {
                            if (session.invite_window) |*iw| {
                                const iw_step = iw.onControlError(session.reactor_wss_gen, ef);
                                executeInviteActionsOnReactor(ep, session, &iw_step, now_ns, error.ConnectionLost);
                            }
                        } else {
                            switch (cs.onSyncError(session.reactor_wss_gen, ef)) {
                                .complete_err => |ce| {
                                    syncRecoveryStatus(ep, session);
                                    if (ce.op_token == session.active_sync_token) {
                                        session.settleActiveSync(ep, null, ce.err);
                                    }
                                },
                                .none => syncRecoveryStatus(ep, session),
                                .complete_ok, .applied_canceled => unreachable,
                            }
                        }
                    },
                    .invite_ack => |ack| {
                        if (session.invite_window) |*iw| {
                            const cleanup_req = session.allocInviteRequestId();
                            const iw_step = iw.onInviteAck(session.reactor_wss_gen, ack, now_ns, cleanup_req);
                            executeInviteActionsOnReactor(ep, session, &iw_step, now_ns, error.ConnectionLost);
                        }
                    },
                    .invite_closed => |closed| {
                        if (session.invite_window) |*iw| {
                            const iw_step = iw.onInviteClosed(session.reactor_wss_gen, closed);
                            executeInviteActionsOnReactor(ep, session, &iw_step, now_ns, error.ConnectionLost);
                        }
                    },
                    .invite_claimed => |claimed| {
                        if (session.invite_window) |*iw| {
                            const ack_req = session.allocInviteRequestId();
                            const repair_seq = iw.repairRevSeqForInvite(claimed.invite_id);
                            const repair_valid = if (repair_seq != 0)
                                ep.isRepairRevocationGenerationValid(claimed.dialer_peer, repair_seq)
                            else
                                !ep.isPeerCurrentlyRevoked(claimed.dialer_peer);
                            const iw_step = iw.onInviteClaimed(session.reactor_wss_gen, claimed, ack_req, now_ns, repair_valid);
                            executeInviteActionsOnReactor(ep, session, &iw_step, now_ns, error.ConnectionLost);
                        }
                    },
                    .hello, .bound => {
                        out.next_deadline_ns = handleRelayLinkFailureOnReactor(ep, session, error.ProtocolError, now_ns);
                        return out;
                    },
                }
            },
            .pong, .control => {
                out.did_work = true;
            },
            .need_more => break,
        }
    }

    if (session.active_control == null) {
        out.next_deadline_ns = session.recovery_machine.nextDeadlineNs();
        return out;
    }

    // Re-check exact lost-ACK and invite expiry deadlines after RX drain.
    switch (cs.onTick(now_ns)) {
        .complete_err => |ce| {
            out.did_work = true;
            session.pending_ctrl_tx.discardForToken(ep.allocator(), .contact_sync, ce.op_token);
            syncRecoveryStatus(ep, session);
            if (ce.op_token == session.active_sync_token) {
                session.settleActiveSync(ep, null, ce.err);
            }
        },
        .complete_ok, .applied_canceled, .none => {},
    }
    if (session.invite_window) |*iw| {
        const tick_step = iw.onTick(now_ns, &session.next_invite_req_id);
        if (tick_step.actions().len > 0) {
            out.did_work = true;
            executeInviteActionsOnReactor(ep, session, &tick_step, now_ns, error.ConnectionLost);
            if (session.active_control == null) {
                out.next_deadline_ns = session.recovery_machine.nextDeadlineNs();
                return out;
            }
        }
        if (iw.nextDeadlineNs()) |idl| {
            out.next_deadline_ns = mergeDeadlineOpt(out.next_deadline_ns, idl);
        }
    }

    if ((rx_count == 8 and !ctrl.isRxBlocked()) or ctrl.hasBufferedInput()) {
        out.needs_immediate_next = true;
    }
    if (cs.nextDeadlineNs()) |dl| {
        out.next_deadline_ns = mergeDeadlineOpt(out.next_deadline_ns, dl);
    }
    if (session.ctrl_tx_stall_deadline_ns != 0) {
        out.next_deadline_ns = mergeDeadlineOpt(out.next_deadline_ns, session.ctrl_tx_stall_deadline_ns);
    }
    return out;
}

// ===========================================================================
// RFC-0004 F2: Host Single-Use Invite & Targeted Repair Runtime APIs
// ===========================================================================

fn settleInviteOpenDirect(ep: *EndpointState, target: InviteOpenTarget, res: ?RelayInviteOpened, err: ?anyerror) void {
    switch (target) {
        .none => {},
        .sync => |w| {
            w.result = res;
            w.failure = err;
            w.ready.set(ep.io);
        },
        .async_op => |ao| ao.done_fn(ep, ao.op_id, res, err),
    }
}

fn settleInviteCloseDirect(ep: *EndpointState, target: InviteCloseTarget, err: ?anyerror) void {
    switch (target) {
        .none => {},
        .sync => |w| {
            w.failure = err;
            w.ready.set(ep.io);
        },
        .async_op => |ao| ao.done_fn(ep, ao.op_id, err),
    }
}

/// Synchronously open a single-use Relay invitation (or targeted revocation repair window when
/// `opts.target_peer != null`) on the managed Host's single stable listener.
pub fn openRelayInvite(st: *EndpointState, opts: RelayInviteOptions) !RelayInviteOpened {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    if (opts.cancel) |tok| {
        if (tok.isCanceled()) return error.Canceled;
    }
    try identity.validateAlpn(opts.alpn);
    if (opts.alpn.len > invite_window.max_pairing_alpn_bytes) return error.InvalidAlpn;
    if (opts.ttl_ms < relay_control.min_invite_ttl_ms or opts.ttl_ms > relay_control.max_invite_ttl_ms) {
        return error.InvalidInviteTtl;
    }
    if (opts.target_peer) |tp| {
        if (tp.eql(st.id.peerId())) return error.InvalidRoute;
    }
    if (st.relay_session_atomic.load(.acquire) == null) return error.RelayNotAttached;
    const timeout_ns: i96 = @as(i96, opts.timeout_ms orelse 5000) * std.time.ns_per_ms;

    var waiter = InviteOpenWaiter{ .cancel_token = opts.cancel };
    const SubmitOpenCmd = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        alpn: []const u8,
        ttl_ms: u32,
        target_peer: ?PeerId,
        timeout_ns: i96,
        waiter: *InviteOpenWaiter,
        token_out: u64 = 0,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @alignCast(@fieldParentPtr("node", node));
            op.token_out = submitOpenInviteInternalOnReactor(
                op.ep,
                op.alpn,
                op.ttl_ms,
                op.target_peer,
                null,
                op.timeout_ns,
                .{ .sync = op.waiter },
            );
        }
    };
    var sc = SubmitOpenCmd{
        .node = .{ .exec = SubmitOpenCmd.exec },
        .ep = st,
        .alpn = opts.alpn,
        .ttl_ms = opts.ttl_ms,
        .target_peer = opts.target_peer,
        .timeout_ns = timeout_ns,
        .waiter = &waiter,
    };
    if (!st.submitReactorCmd(&sc.node)) return error.EndpointClosed;

    while (!waiter.ready.isSet()) {
        if (opts.cancel) |tok| {
            if (tok.isCanceled()) {
                const CancelOpenCmd = struct {
                    node: cmd.CmdNode,
                    ep: *EndpointState,
                    token: u64,
                    fn exec(node: *cmd.CmdNode) void {
                        const op: *@This() = @fieldParentPtr("node", node);
                        cancelInviteOpenTokenOnReactor(op.ep, op.token);
                    }
                };
                var cc = CancelOpenCmd{
                    .node = .{ .exec = CancelOpenCmd.exec },
                    .ep = st,
                    .token = sc.token_out,
                };
                _ = st.submitReactorCmd(&cc.node);
                waiter.ready.waitUncancelable(st.io);
                break;
            }
        }
        waiter.ready.waitTimeout(st.io, .{ .duration = .{ .raw = .fromMilliseconds(10), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            error.Canceled => {
                const CancelOpenCmd = struct {
                    node: cmd.CmdNode,
                    ep: *EndpointState,
                    token: u64,
                    fn exec(node: *cmd.CmdNode) void {
                        const op: *@This() = @fieldParentPtr("node", node);
                        cancelInviteOpenTokenOnReactor(op.ep, op.token);
                    }
                };
                var cc = CancelOpenCmd{
                    .node = .{ .exec = CancelOpenCmd.exec },
                    .ep = st,
                    .token = sc.token_out,
                };
                _ = st.submitReactorCmd(&cc.node);
                waiter.ready.waitUncancelable(st.io);
                return error.Canceled;
            },
        };
    }
    if (waiter.failure) |err| return err;
    return waiter.result orelse error.ConnectionLost;
}

/// Synchronously close an open or active single-use Relay invite, immediately tearing down
/// any isolated pairing route bound to `invite_id` without disturbing ordinary sibling connections.
pub fn closeRelayInvite(st: *EndpointState, invite_id: u64, opts: types.IoOptions) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    if (opts.cancel) |tok| {
        if (tok.isCanceled()) return error.Canceled;
    }
    if (invite_id == 0) return error.InvalidInviteId;
    if (st.relay_session_atomic.load(.acquire) == null) return error.RelayNotAttached;
    const timeout_ns: i96 = @as(i96, opts.timeout_ms orelse 5000) * std.time.ns_per_ms;

    var waiter = InviteCloseWaiter{ .cancel_token = opts.cancel };
    const SubmitCloseCmd = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        invite_id: u64,
        timeout_ns: i96,
        waiter: *InviteCloseWaiter,
        token_out: u64 = 0,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @alignCast(@fieldParentPtr("node", node));
            op.token_out = submitCloseInviteInternalOnReactor(
                op.ep,
                op.invite_id,
                op.timeout_ns,
                .{ .sync = op.waiter },
            );
        }
    };
    var sc = SubmitCloseCmd{
        .node = .{ .exec = SubmitCloseCmd.exec },
        .ep = st,
        .invite_id = invite_id,
        .timeout_ns = timeout_ns,
        .waiter = &waiter,
    };
    if (!st.submitReactorCmd(&sc.node)) return error.EndpointClosed;

    while (!waiter.ready.isSet()) {
        if (opts.cancel) |tok| {
            if (tok.isCanceled()) {
                const CancelCloseCmd = struct {
                    node: cmd.CmdNode,
                    ep: *EndpointState,
                    token: u64,
                    fn exec(node: *cmd.CmdNode) void {
                        const op: *@This() = @fieldParentPtr("node", node);
                        cancelInviteCloseTokenOnReactor(op.ep, op.token);
                    }
                };
                var cc = CancelCloseCmd{
                    .node = .{ .exec = CancelCloseCmd.exec },
                    .ep = st,
                    .token = sc.token_out,
                };
                _ = st.submitReactorCmd(&cc.node);
                waiter.ready.waitUncancelable(st.io);
                break;
            }
        }
        waiter.ready.waitTimeout(st.io, .{ .duration = .{ .raw = .fromMilliseconds(10), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => continue,
            error.Canceled => {
                const CancelCloseCmd = struct {
                    node: cmd.CmdNode,
                    ep: *EndpointState,
                    token: u64,
                    fn exec(node: *cmd.CmdNode) void {
                        const op: *@This() = @fieldParentPtr("node", node);
                        cancelInviteCloseTokenOnReactor(op.ep, op.token);
                    }
                };
                var cc = CancelCloseCmd{
                    .node = .{ .exec = CancelCloseCmd.exec },
                    .ep = st,
                    .token = sc.token_out,
                };
                _ = st.submitReactorCmd(&cc.node);
                waiter.ready.waitUncancelable(st.io);
                return error.Canceled;
            },
        };
    }
    if (waiter.failure) |err| return err;
}

pub fn submitOpenInviteOnReactor(
    ep: *EndpointState,
    op_id: async_ops.OpId,
    alpn: []const u8,
    ttl_ms: u32,
    target_peer: ?PeerId,
    expected_repair_rev_seq: ?u64,
    timeout_ns: i96,
    done_fn: InviteOpenDoneFn,
    is_canceled_fn: SyncIsCanceledFn,
) u64 {
    return submitOpenInviteInternalOnReactor(
        ep,
        alpn,
        ttl_ms,
        target_peer,
        expected_repair_rev_seq,
        timeout_ns,
        .{ .async_op = .{
            .op_id = op_id,
            .done_fn = done_fn,
            .is_canceled_fn = is_canceled_fn,
        } },
    );
}

pub fn submitCloseInviteOnReactor(
    ep: *EndpointState,
    op_id: async_ops.OpId,
    invite_id: u64,
    timeout_ns: i96,
    done_fn: InviteCloseDoneFn,
    is_canceled_fn: SyncIsCanceledFn,
) u64 {
    return submitCloseInviteInternalOnReactor(
        ep,
        invite_id,
        timeout_ns,
        .{ .async_op = .{
            .op_id = op_id,
            .done_fn = done_fn,
            .is_canceled_fn = is_canceled_fn,
        } },
    );
}

fn submitOpenInviteInternalOnReactor(
    ep: *EndpointState,
    alpn: []const u8,
    ttl_ms: u32,
    target_peer: ?PeerId,
    expected_repair_rev_seq: ?u64,
    timeout_ns: i96,
    target: InviteOpenTarget,
) u64 {
    ep.assertReactorWriter();
    if (isInviteOpenTargetCanceled(ep, target)) {
        settleInviteOpenDirect(ep, target, null, error.Canceled);
        return 0;
    }
    const session = ep.relay_session_atomic.load(.acquire) orelse {
        settleInviteOpenDirect(ep, target, null, error.NotBound);
        return 0;
    };
    const iw = &(session.invite_window orelse {
        settleInviteOpenDirect(ep, target, null, error.UnsupportedCapability);
        return 0;
    });
    if (session.active_control == null) {
        settleInviteOpenDirect(ep, target, null, error.NotBound);
        return 0;
    }

    // Verify `alpn` is currently registered on `ep`, and for targeted repair verify `target_peer`
    // is currently revoked at the exact expected revocation generation (zero early `enrollPeer`!).
    var repair_rev_seq: u64 = 0;
    {
        ep.mutex.lockUncancelable(ep.io);
        defer ep.mutex.unlock(ep.io);
        if (ep.isClosing()) {
            settleInviteOpenDirect(ep, target, null, error.EndpointClosed);
            return 0;
        }
        const pentry = ep.protocols.get(alpn);
        if (pentry == null or pentry.?.removed) {
            settleInviteOpenDirect(ep, target, null, error.ProtocolNotRegistered);
            return 0;
        }
        if (pentry.?.config.allowed_origin != .any and pentry.?.config.allowed_origin != .relay_invite_only) {
            settleInviteOpenDirect(ep, target, null, error.InvalidConfig);
            return 0;
        }
        if (target_peer) |tp| {
            const cur_rev = ep.currentRevokeSeqLocked(tp) orelse {
                settleInviteOpenDirect(ep, target, null, error.PeerNotRevoked);
                return 0;
            };
            if (expected_repair_rev_seq) |exp_seq| {
                if (cur_rev != exp_seq) {
                    settleInviteOpenDirect(ep, target, null, error.PeerRevoked);
                    return 0;
                }
            }
            repair_rev_seq = cur_rev;
        }
    }

    var claim_secret: [relay_control.invite_secret_bytes]u8 = undefined;
    ep.io.random(&claim_secret);
    if (relay_control.isAllZero32(claim_secret)) claim_secret[0] = 1;
    const claim_hash = relay_control.hashInviteClaimSecret(claim_secret);

    const token = session.allocInviteOpToken();
    const req_id = session.allocInviteRequestId();
    const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;

    if (!session.registerInviteOpenOp(token, claim_secret, target)) {
        std.crypto.secureZero(u8, &claim_secret);
        settleInviteOpenDirect(ep, target, null, error.QuotaExceeded);
        return 0;
    }
    std.crypto.secureZero(u8, &claim_secret);

    const step = iw.onOpenInvite(token, req_id, alpn, ttl_ms, target_peer, repair_rev_seq, claim_hash, now_ns, timeout_ns) catch |err| {
        session.settleInviteOpen(ep, token, null, err);
        return 0;
    };
    executeInviteActionsOnReactor(ep, session, &step, now_ns, error.ConnectionLost);
    return token;
}

fn submitCloseInviteInternalOnReactor(
    ep: *EndpointState,
    invite_id: u64,
    timeout_ns: i96,
    target: InviteCloseTarget,
) u64 {
    ep.assertReactorWriter();
    if (isInviteCloseTargetCanceled(ep, target)) {
        settleInviteCloseDirect(ep, target, error.Canceled);
        return 0;
    }
    const session = ep.relay_session_atomic.load(.acquire) orelse {
        settleInviteCloseDirect(ep, target, error.NotBound);
        return 0;
    };
    const iw = &(session.invite_window orelse {
        settleInviteCloseDirect(ep, target, error.UnsupportedCapability);
        return 0;
    });
    if (session.active_control == null) {
        settleInviteCloseDirect(ep, target, error.NotBound);
        return 0;
    }

    const token = session.allocInviteOpToken();
    const req_id = session.allocInviteRequestId();
    const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;

    if (!session.registerInviteCloseOp(token, target)) {
        settleInviteCloseDirect(ep, target, error.QuotaExceeded);
        return 0;
    }

    const step = iw.onCloseInvite(token, req_id, invite_id, now_ns, timeout_ns) catch |err| {
        session.settleInviteClose(ep, token, err);
        return 0;
    };
    executeInviteActionsOnReactor(ep, session, &step, now_ns, error.ConnectionClosed);
    return token;
}

pub fn cancelInviteOpenTokenOnReactor(ep: *EndpointState, token: u64) void {
    ep.assertReactorWriter();
    if (token == 0) return;
    const session = ep.relay_session_atomic.load(.acquire) orelse return;
    const iw = &(session.invite_window orelse return);
    session.pending_ctrl_tx.discardForToken(ep.allocator(), .invite_open, token);
    const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    const step = iw.onCancelOp(token);
    executeInviteActionsOnReactor(ep, session, &step, now_ns, error.ConnectionLost);
}

pub fn cancelInviteCloseTokenOnReactor(ep: *EndpointState, token: u64) void {
    ep.assertReactorWriter();
    if (token == 0) return;
    const session = ep.relay_session_atomic.load(.acquire) orelse return;
    const iw = &(session.invite_window orelse return);
    session.pending_ctrl_tx.discardForToken(ep.allocator(), .invite_close, token);
    const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    const step = iw.onCancelOp(token);
    executeInviteActionsOnReactor(ep, session, &step, now_ns, error.ConnectionClosed);
}

/// Immediately invalidate any targeted-repair invite (with `repair_rev_seq < new_rev_seq`) or
/// active untargeted invite claimed by `peer_id` when `revokePeer` / `submitRevokePeer` fires.
pub fn onPeerRevokedOnWriter(ep: *EndpointState, peer_id: PeerId, new_rev_seq: u64) void {
    ep.assertReactorWriter();
    const session = ep.relay_session_atomic.load(.acquire) orelse return;
    const iw = &(session.invite_window orelse return);
    const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    const step = iw.onPeerRevoked(peer_id, new_rev_seq, &session.next_invite_req_id);
    if (step.actions().len > 0) {
        executeInviteActionsOnReactor(ep, session, &step, now_ns, error.PeerRevoked);
    }
}

// Derive independent directional STUN credentials from a completed inner TLS
