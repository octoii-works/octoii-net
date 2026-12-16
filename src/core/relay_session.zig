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
const cmd = @import("../runtime/cmd.zig");
const relay = @import("../transport/relay_client.zig");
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
const closePendingForEphemeralLocked = ephemeral.closePendingForEphemeralLocked;
const handleEphemeralProbeLocked = ephemeral.handleEphemeralProbeLocked;
const detachEphemeralIceLocked = ephemeral.detachEphemeralIceLocked;
const EphemeralRelayRoute = ephemeral.EphemeralRelayRoute;
const max_ephemeral_routes_cap = ephemeral.max_ephemeral_routes_cap;

pub fn attachRelay(st: *EndpointState, config: relay.Config, binding: RelayBinding) !void {
    if (!st.beginOp()) return error.EndpointClosed;
    defer st.endOp();
    var relay_cfg = config;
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
        st.relay_session = session;
        owner.wakeSignal().signal();
    }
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
        st.relay_session = session;
        st.reactor_wake.signal();
    }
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
        l.mutex.unlock(st.io);
    }
    if (slot.client_route) |cr| {
        const cl = session.client.?;
        cl.mutex.lockUncancelable(st.io);
        cr.choose(kind, .manual);
        cl.mutex.unlock(st.io);
    }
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
        registration: ?*RelayRegistration = null,
    },
    failed: struct {
        token: u64,
        err: anyerror,
    },
};

pub const RelaySession = struct {
    // Protected by client_init_mutex, except for atomics & Reactor-owned steady-state fields.
    service_address: std.Io.net.IpAddress = .{ .ip4 = .unspecified(0) },
    status: recovery.Status = .{},
    network_epoch: std.atomic.Value(u64) = .init(0),
    role: relay.Role = .listener,
    listener: ?*ListenerEngine = null,
    client: ?*ClientEngine = null,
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
    backoff_timer_reserved: bool = false,
    active_client: ?*relay.Client = null,
    reactor_wss_gen: u64 = 0,
    reactor_epoch: u64 = 0,
    ping_deadline_ns: i96 = 0,
    tx_stall_deadline_ns: i96 = 0,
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

    pub fn detachAndFree(self: *RelaySession, ep: *EndpointState) void {
        const alloc = ep.allocator();
        ep.relay_session_atomic.store(null, .release);
        ep.relay_wake_sig.store(null, .release);
        if (self.ping_deadline_ns != 0) {
            self.ping_deadline_ns = 0;
            ep.tracker.releaseTimer();
        }
        if (self.backoff_timer_reserved) {
            self.backoff_timer_reserved = false;
            ep.tracker.releaseTimer();
        }
        _ = self.recovery_machine.onShutdown();
        self.status = self.recovery_machine.status;
        self.pending_liveness_flushes.clear();
        if (self.active_client) |cli| {
            self.active_client = null;
            cli.close();
        }
        switch (self.pending_result) {
            .succeeded => |res| {
                self.pending_result = .none;
                self.has_pending_recovery_event.store(false, .release);
                res.client.close();
                if (res.registration) |reg| {
                    reg.failure = error.EndpointClosed;
                    reg.ready.set(ep.io);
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
        ep.drainIce();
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
pub const RelayRegistration = struct {
    config: relay.Config,
    ready: std.Io.Event = .unset,
    failure: ?anyerror = null,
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

// The first registration borrows its caller's strings only until ready.
// Retries own a budgeted copy and execute serially on the original worker.
pub fn openFirstRelay(ep: *EndpointState, config: relay.Config, saved: *?SavedRelay) !*relay.Client {
    defer ep.tracker.releaseTimer();
    defer ep.tracker.releaseWorker();
    if (config.reconnect != null) saved.* = try SavedRelay.init(ep.allocator(), config);
    return relay.Client.openCancelablePinned(ep.allocator(), ep.io, config, &ep.cert_bundle, &ep.closing, ep.path_policy.requiredInterface());
}

/// Wake any caller blocked in `attachRelay`/`attachRelayPeers` waiting for the Reactor to
/// adopt a pending registration result if shutdown stopped the Reactor before adoption ran.
/// Must be called after `reactor_group.cancel` and `group.cancel` have joined.
pub fn abortPendingRegistrationOnShutdown(ep: *EndpointState) void {
    ep.client_init_mutex.lockUncancelable(ep.io);
    defer ep.client_init_mutex.unlock(ep.io);
    const session = ep.relay_session orelse return;
    _ = session.recovery_machine.onShutdown();
    session.status = session.recovery_machine.status;
    if (session.backoff_timer_reserved) {
        session.backoff_timer_reserved = false;
        ep.tracker.releaseTimer();
    }
    switch (session.pending_result) {
        .succeeded => |res| {
            session.pending_result = .none;
            session.has_pending_recovery_event.store(false, .release);
            res.client.close();
            if (res.registration) |reg| {
                reg.failure = error.EndpointClosed;
                reg.ready.set(ep.io);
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
/// registration. Hands the registered `*relay.Client` to the single per-Endpoint Reactor
/// and exits immediately (zero steady-state relay worker thread).
pub fn relayConnectInitialWorker(ep: *EndpointState, session: *RelaySession, registration: *RelayRegistration) void {
    const io = ep.io;
    defer openssl.threadStop();
    defer ep.tracker.releaseWorker();

    var saved: ?SavedRelay = null;
    const client = openFirstRelay(ep, registration.config, &saved) catch |err| {
        ep.client_init_mutex.lockUncancelable(io);
        if (ep.relay_session == session) ep.relay_session = null;
        session.detachAndFree(ep);
        ep.client_init_mutex.unlock(io);
        if (saved) |copy| copy.deinit(ep.allocator());
        registration.failure = err;
        registration.ready.set(io);
        return;
    };

    ep.client_init_mutex.lockUncancelable(io);
    if (ep.isClosing()) {
        if (ep.relay_session == session) ep.relay_session = null;
        session.detachAndFree(ep);
        ep.client_init_mutex.unlock(io);
        client.close();
        if (saved) |copy| copy.deinit(ep.allocator());
        registration.failure = error.EndpointClosed;
        registration.ready.set(io);
        return;
    }
    session.saved = saved;
    session.pending_result = .{ .succeeded = .{
        .token = recovery.Machine.initial_attempt_token,
        .client = client,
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
/// (zero sleep/retry loop; backoff timing and retry decisions live strictly in `recovery.Machine`
/// driven by the single per-Endpoint Reactor).
fn relayReconnectAttemptWorker(ep: *EndpointState, session: *RelaySession, token: u64, cfg: relay.Config) void {
    const io = ep.io;
    defer openssl.threadStop();
    defer ep.tracker.releaseTimer();
    defer ep.tracker.releaseWorker(); // TCP connect helper budget
    defer ep.tracker.releaseWorker(); // this worker task budget

    const maybe_client = relay.Client.openCancelablePinned(ep.allocator(), io, cfg, &ep.cert_bundle, &ep.closing, ep.path_policy.requiredInterface()) catch |err| {
        ep.client_init_mutex.lockUncancelable(io);
        if (!ep.isClosing()) {
            switch (session.pending_result) {
                .succeeded => |old| old.client.close(),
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
        maybe_client.close();
        return;
    }
    switch (session.pending_result) {
        .succeeded => |old| old.client.close(),
        .failed, .none => {},
    }
    session.pending_result = .{ .succeeded = .{
        .token = token,
        .client = maybe_client,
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
    ep.client_init_mutex.unlock(ep.io);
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

    const maybe_cfg: ?relay.Config = blk: {
        ep.client_init_mutex.lockUncancelable(ep.io);
        defer ep.client_init_mutex.unlock(ep.io);
        if (session.saved) |s| break :blk s.config;
        _ = session.recovery_machine.onDispatchFailed(token, error.InvalidConfig, now_ns, 0);
        session.status = session.recovery_machine.status;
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

    ep.group.concurrent(ep.io, relayReconnectAttemptWorker, .{ ep, session, token, cfg }) catch {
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
                const step = session.recovery_machine.onAttemptSucceeded(res.token, now_ns);
                var installed = false;
                for (step.actions()) |act| switch (act) {
                    .install_client => |ic| {
                        installed = true;
                        out.needs_immediate_next = true;
                        if (session.active_client) |old| old.close();
                        if (session.ping_deadline_ns != 0) {
                            session.ping_deadline_ns = 0;
                            ep.tracker.releaseTimer();
                        }
                        syncBackoffTimerBudget(ep, session);
                        res.client.prepareNonBlockForReactor();
                        ep.client_init_mutex.lockUncancelable(io);
                        activateRelay(ep, session, ic.initial, ic.generation);
                        const epoch = session.network_epoch.load(.acquire);
                        session.status = session.recovery_machine.status;
                        session.active_client = res.client;
                        session.reactor_wss_gen = ic.generation;
                        session.reactor_epoch = epoch;
                        session.recovery_network_epoch = epoch;
                        session.tx_stall_deadline_ns = 0;
                        session.pending_liveness_flushes.clear();
                        ep.client_init_mutex.unlock(io);
                        if (res.registration) |reg| reg.ready.set(io);
                    },
                    .discard_client => {
                        res.client.close();
                        if (res.registration) |reg| {
                            reg.failure = error.EndpointClosed;
                            reg.ready.set(io);
                        }
                    },
                    .mark_link_lost, .start_attempt => unreachable,
                };
                if (!installed) {
                    syncRecoveryStatus(ep, session);
                    syncBackoffTimerBudget(ep, session);
                }
            },
            .failed => |res| {
                out.did_work = true;
                const step = session.recovery_machine.onAttemptFailed(res.token, res.err, now_ns, drawJitterByte(ep));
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
fn dispatchRelayEventOnReactor(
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
            const slot = session.findPeerSlot(pkt.peer) orelse return;

            // Dynamic v1 ephemeral dialer route (`src_route_id != 0`):
            // isolated per-instance ListenerEngine receive context; never allowed on dialer sessions.
            if (pkt.route_id != 0) {
                if (session.role != .listener) return;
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

// Derive independent directional STUN credentials from a completed inner TLS
