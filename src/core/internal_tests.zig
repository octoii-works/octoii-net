// White-box unit tests covering revocation OOM rings, ephemeral octoii-relay.v1 routes, liveness, ICE, and cancellation.
const std = @import("std");
const endpoint = @import("../endpoint.zig");
const identity = @import("../identity.zig");
const peer_address = @import("../peer_address.zig");
const budget = @import("../runtime/budget.zig");
const wake = @import("../runtime/wake.zig");
const cmd = @import("../runtime/cmd.zig");
const sync = @import("../runtime/sync.zig");
const path = @import("../routing/path.zig");
const probe = @import("../routing/probe.zig");
const adaptive = @import("../routing/adaptive.zig");
const ice = @import("../ice/agent.zig");
const openssl = @import("../transport/openssl.zig");
const engines = @import("engines.zig");
const ephemeral = @import("ephemeral.zig");
const endpoint_state = @import("endpoint_state.zig");
const connection_mod = @import("connection.zig");
const dial = @import("dial.zig");
const relay_session = @import("relay_session.zig");
const datapath = @import("datapath.zig");
const c = openssl.c;
const Endpoint = endpoint.Endpoint;
const Connection = endpoint.Connection;
const ConnectionState = connection_mod.ConnectionState;
const Stream = endpoint.Stream;
const CancelToken = endpoint.CancelToken;
const AdmissionDecision = endpoint.AdmissionDecision;
const AdmissionInfo = endpoint.AdmissionInfo;
const ConnectionOrigin = endpoint.ConnectionOrigin;
const AllowedOrigin = endpoint.AllowedOrigin;
const AcceptError = endpoint.AcceptError;
const PeerId = identity.PeerId;
const Identity = identity.Identity;
const PeerAddress = peer_address.PeerAddress;
const Limits = budget.Limits;
const EndpointState = endpoint_state.EndpointState;
const ListenerEngine = engines.ListenerEngine;
const ClientEngine = engines.ClientEngine;
const InFlightPeerOp = engines.InFlightPeerOp;
const EphemeralRelayRoute = ephemeral.EphemeralRelayRoute;
const default_ephemeral_liveness_quiet_ms = ephemeral.default_ephemeral_liveness_quiet_ms;
const default_ephemeral_liveness_timeout_ms = ephemeral.default_ephemeral_liveness_timeout_ms;
const findExistingEphemeralRouteLocked = ephemeral.findExistingEphemeralRouteLocked;
const handleClientRelayProbeLocked = relay_session.handleClientRelayProbeLocked;
const handlePeerUnavailable = relay_session.handlePeerUnavailable;
const activateRelay = relay_session.activateRelay;
const markRelayLost = relay_session.markRelayLost;
const RelaySession = relay_session.RelaySession;
const RelayPeerSlot = relay_session.RelayPeerSlot;
const ensureClientEngine = dial.ensureClientEngine;
const dialSingleCandidateMode = dial.dialSingleCandidateMode;

fn findOrCreateEphemeralRouteLocked(
    ep: *EndpointState,
    l: *ListenerEngine,
    peer: PeerId,
    route_id: u64,
    wss_gen: u64,
    logical: std.Io.net.IpAddress,
    now_ns: i96,
) error{ CapacityReached, ResourceExhausted, OutOfMemory, OpenSslError, InvalidConfig }!*EphemeralRelayRoute {
    // White-box tests hold `l.mutex` around this helper; drop across `submitReactorCmd` and re-acquire.
    l.mutex.unlock(ep.io);
    defer l.mutex.lockUncancelable(ep.io);
    const Op = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        l: *ListenerEngine,
        peer: PeerId,
        route_id: u64,
        wss_gen: u64,
        logical: std.Io.net.IpAddress,
        now_ns: i96,
        res: error{ CapacityReached, ResourceExhausted, OutOfMemory, OpenSslError, InvalidConfig }!*EphemeralRelayRoute = error.OpenSslError,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @alignCast(@fieldParentPtr("node", node));
            op.l.mutex.lockUncancelable(op.ep.io);
            defer op.l.mutex.unlock(op.ep.io);
            op.res = ephemeral.findOrCreateEphemeralRouteLocked(op.ep, op.l, op.peer, op.route_id, op.wss_gen, op.logical, op.now_ns);
        }
    };
    var op = Op{
        .node = .{ .exec = Op.exec },
        .ep = ep,
        .l = l,
        .peer = peer,
        .route_id = route_id,
        .wss_gen = wss_gen,
        .logical = logical,
        .now_ns = now_ns,
    };
    if (!ep.submitReactorCmd(&op.node)) {
        l.mutex.lockUncancelable(ep.io);
        defer l.mutex.unlock(ep.io);
        return ephemeral.findOrCreateEphemeralRouteLocked(ep, l, peer, route_id, wss_gen, logical, now_ns);
    }
    return op.res;
}

fn handleEphemeralProbeLocked(l: *ListenerEngine, r: *EphemeralRelayRoute, data: []const u8, now_ns: i96) void {
    const ep = r.endpoint;
    l.mutex.unlock(ep.io);
    defer l.mutex.lockUncancelable(ep.io);
    const Op = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        l: *ListenerEngine,
        r: *EphemeralRelayRoute,
        data: []const u8,
        now_ns: i96,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @alignCast(@fieldParentPtr("node", node));
            op.l.mutex.lockUncancelable(op.ep.io);
            defer op.l.mutex.unlock(op.ep.io);
            ephemeral.handleEphemeralProbeLocked(op.l, op.r, op.data, op.now_ns);
        }
    };
    var op = Op{ .node = .{ .exec = Op.exec }, .ep = ep, .l = l, .r = r, .data = data, .now_ns = now_ns };
    if (!ep.submitReactorCmd(&op.node)) {
        l.mutex.lockUncancelable(ep.io);
        defer l.mutex.unlock(ep.io);
        ephemeral.handleEphemeralProbeLocked(l, r, data, now_ns);
    }
}

fn tickPaths(ep: *EndpointState, engine: *ListenerEngine) void {
    engine.mutex.unlock(ep.io);
    defer engine.mutex.lockUncancelable(ep.io);
    const Op = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        engine: *ListenerEngine,
        fn exec(node: *cmd.CmdNode) void {
            const op: *@This() = @fieldParentPtr("node", node);
            op.engine.mutex.lockUncancelable(op.ep.io);
            _ = datapath.tickPaths(op.ep, op.engine);
            op.engine.mutex.unlock(op.ep.io);
        }
    };
    var op = Op{ .node = .{ .exec = Op.exec }, .ep = ep, .engine = engine };
    if (!ep.submitReactorCmd(&op.node)) {
        engine.mutex.lockUncancelable(ep.io);
        defer engine.mutex.unlock(ep.io);
        _ = datapath.tickPaths(ep, engine);
    }
}

test "ICE binding rejects unavailable or conflicting policies before registration" {
    var ep = try Endpoint.init(.{ .identity = try Identity.fromSeed(@splat(3)) });
    defer ep.deinit();
    const ip = std.Io.net.IpAddress{ .ip4 = .loopback(1) };
    try std.testing.expectError(if (ice.enabled) error.InvalidRoute else error.IceUnavailable, ep.attachRelay(.{ .address = ip, .server_name = "localhost" }, .{
        .remote = (try Identity.fromSeed(@splat(4))).peerId(),
        .logical = ip,
        .role = .dialer,
        .automatic = if (ice.enabled) .{} else null,
        .ice = .{},
    }));
    try std.testing.expect(ep.relayStatus() == null);
}

test "pre-link eviction watermark fails closed for old unknown-identity handshake without harming linked ops or newer handshakes" {
    const srv_id = try Identity.fromSeed(@splat(0xA1));
    const target_id = try Identity.fromSeed(@splat(0xA2));
    const unrelated_id = try Identity.fromSeed(@splat(0xA3));

    const Failing = struct {
        backing: std.mem.Allocator,
        fail: std.atomic.Value(bool) = .init(false),
        fn alloc(ctx: *anyopaque, len: usize, align_val: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail.load(.acquire)) return null;
            return self.backing.rawAlloc(len, align_val, ret_addr);
        }
        fn resize(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail.load(.acquire) and new_len > memory.len) return false;
            return self.backing.rawResize(memory, align_val, new_len, ret_addr);
        }
        fn remap(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail.load(.acquire) and new_len > memory.len) return null;
            return self.backing.rawRemap(memory, align_val, new_len, ret_addr);
        }
        fn free(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(memory, align_val, ret_addr);
        }
        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
    };

    var fa = Failing{ .backing = std.testing.allocator };
    var ep = try Endpoint.initWithRuntime(.{ .allocator = fa.allocator(), .io = std.testing.io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        fa.fail.store(false, .release);
        ep.deinit();
    }
    const st = ep.state.?;
    const l = st.listener.?;
    const started_before = st.revocation_seq.load(.acquire);

    // Link two stable InboundAdmissionSlots (one for target, one for unrelated) before OOM revokes.
    st.mutex.lockUncancelable(st.io);
    const target_slot = st.acquireInboundSlotLocked(l, target_id.peerId()).?;
    const unrelated_slot = st.acquireInboundSlotLocked(l, unrelated_id.peerId()).?;
    st.mutex.unlock(st.io);
    defer {
        st.mutex.lockUncancelable(st.io);
        st.releaseInboundSlotLocked(target_slot);
        st.releaseInboundSlotLocked(unrelated_slot);
        st.mutex.unlock(st.io);
    }

    // Target peer (missing in st.peers) revoked under OOM, followed by 16 unrelated OOM revokes
    // that completely wrap and evict target_id from the 16-slot `oom_revoked` ring.
    fa.fail.store(true, .release);
    try std.testing.expectError(error.OutOfMemory, ep.revokePeer(target_id.peerId()));
    for (0..16) |i| {
        var seed: [32]u8 = @splat(0xB0);
        seed[0] = @intCast(i + 1);
        const other = try Identity.fromSeed(seed);
        try std.testing.expectError(error.OutOfMemory, ep.revokePeer(other.peerId()));
    }
    fa.fail.store(false, .release);
    const started_after = st.revocation_seq.load(.acquire);

    // First enrollment after unrelated evictions must not revoke a linked admission.
    try ep.enrollPeer(unrelated_id.peerId(), &.{});

    st.mutex.lockUncancelable(st.io);
    defer st.mutex.unlock(st.io);
    // 1. Old unknown-identity PendingInbound (unlinked before eviction) MUST fail closed.
    try std.testing.expect(st.isPreLinkInboundRevokedLocked(target_id.peerId(), started_before));
    // 2. Stable linked slot for target MUST stay revoked even after 16 evictions.
    try std.testing.expect(target_slot.op.revoked);
    // 3. Stable linked slot for unrelated peer MUST NOT be revoked or harmed by eviction.
    try std.testing.expect(!unrelated_slot.op.revoked);
    try std.testing.expect(!st.isPeerOpRevokedLocked(unrelated_id.peerId(), started_before));
    // 4. Newer handshakes started after the OOM revokes MUST NOT be falsely rejected.
    try std.testing.expect(!st.isPreLinkInboundRevokedLocked(unrelated_id.peerId(), started_after));
}

test "stale revokePeer after second revoke and explicit enrollPeer does not pollute route" {
    const srv_id = try Identity.fromSeed(@splat(0xA4));
    const peer_id = (try Identity.fromSeed(@splat(0xA5))).peerId();
    const unreg_id = (try Identity.fromSeed(@splat(0xA6))).peerId();

    var ep = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = std.testing.io }, .{
        .identity = srv_id,
    });
    defer ep.deinit();
    const st = ep.state.?;

    // Sequence: enroll -> revoke #1 (delayed) -> revoke #2 -> explicit enrollPeer.
    try ep.enrollPeer(peer_id, &.{});
    try ep.revokePeer(peer_id);
    try ep.revokePeer(peer_id);
    try ep.enrollPeer(peer_id, &.{});

    st.mutex.lockUncancelable(st.io);
    // Authoritative route predicate MUST be false for both normal and delayed-OOM revokes
    // once explicit re-enrollment has cleared `entry.revoked`.
    try std.testing.expect(!st.shouldRevokeRouteLocked(peer_id, false));
    try std.testing.expect(!st.shouldRevokeRouteLocked(peer_id, true));
    // Unregistered peer whose tombstone OOM-failed (still absent from st.peers) MUST still revoke route.
    try std.testing.expect(st.shouldRevokeRouteLocked(unreg_id, true));
    try std.testing.expect(!st.shouldRevokeRouteLocked(unreg_id, false));
    st.mutex.unlock(st.io);

    // Explicit enrollPeer for previously unregistered peer prevents delayed OOM revoke from polluting route.
    try ep.enrollPeer(unreg_id, &.{});
    st.mutex.lockUncancelable(st.io);
    try std.testing.expect(!st.shouldRevokeRouteLocked(unreg_id, true));
    st.mutex.unlock(st.io);
}

test "protocol allow_direct_ice policy enforcement and unregister isolation" {
    const srv_id = try Identity.fromSeed(@splat(0xA7));
    var ep = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = std.testing.io }, .{
        .identity = srv_id,
    });
    defer ep.deinit();
    const st = ep.state.?;

    const dummyAdmit = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.admit;

    // Unregistered ALPN (e.g. outbound-only dialer) defaults to allowed.
    try std.testing.expect(st.isProtocolDirectIceAllowed("dialer-only/v1"));

    try ep.registerProtocol("ice-ok/v1", .{ .admission_fn = dummyAdmit });
    try ep.registerProtocol("relay-only/v1", .{ .admission_fn = dummyAdmit, .allow_direct_ice = false });

    try std.testing.expect(st.isProtocolDirectIceAllowed("ice-ok/v1"));
    try std.testing.expect(!st.isProtocolDirectIceAllowed("relay-only/v1"));

    // Updating policy to disallow direct ICE takes effect immediately.
    try ep.registerProtocol("ice-ok/v1", .{ .admission_fn = dummyAdmit, .allow_direct_ice = false });
    try std.testing.expect(!st.isProtocolDirectIceAllowed("ice-ok/v1"));

    // Unregistering a protocol also forbids direct ICE negotiation for it.
    try ep.registerProtocol("ice-ok/v1", .{ .admission_fn = dummyAdmit, .allow_direct_ice = true });
    try std.testing.expect(st.isProtocolDirectIceAllowed("ice-ok/v1"));
    ep.unregisterProtocol("ice-ok/v1");
    try std.testing.expect(!st.isProtocolDirectIceAllowed("ice-ok/v1"));
}

test "ICE route detaches cleanly when surviving connection lacks valid probe keys and on policy drift" {
    if (!ice.enabled) return error.SkipZigTest;
    const srv_id = try Identity.fromSeed(@splat(0xA8));
    const peer_id = (try Identity.fromSeed(@splat(0xA9))).peerId();
    var ep = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = std.testing.io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer ep.deinit();
    const st = ep.state.?;
    const l = st.listener.?;

    // Pre-size `l.connections` so `baseline_mem` isolates ICE agent tracked memory to the byte.
    l.mutex.lockUncancelable(st.io);
    try l.connections.ensureTotalCapacity(st.allocator(), 2);
    l.mutex.unlock(st.io);
    const baseline_mem = st.tracker.snapshot().tracked_memory_bytes;
    var route = path.Route{
        .logical = .{ .ip4 = .loopback(43210) },
        .peer = peer_id,
        .active = .direct,
        .opening = false,
        .failed = false,
        .tracker = &st.tracker,
        .ice_checks = .{},
        .ice_policy = path.IcePolicy.loopback(.ip4),
        .auto = .{ .config = .{} },
    };
    var routes = [_]*path.Route{&route};

    // Case 1: Negotiator `c1` closes while sibling `c2` has `ssl == null` (cannot safely derive
    // independent probe keys -> `surviving_with_keys == 0`). Route MUST detach ICE, bump epoch,
    // fall back to authenticated `.relay`, and refund the retired ICE agent's tracked memory.
    {
        const agent = try ice.Agent.create(&st.budget_alloc, .ip4);
        var c1 = ConnectionState{
            .endpoint = st,
            .owner = .{ .listener = l },
            .ssl = null,
            .peer_id = peer_id,
            .alpn_len = 3,
            .budget_held = false,
        };
        @memcpy(c1.alpn_buf[0..3], "p/1");
        var c2 = ConnectionState{
            .endpoint = st,
            .owner = .{ .listener = l },
            .ssl = null,
            .peer_id = peer_id,
            .alpn_len = 3,
            .budget_held = false,
        };
        @memcpy(c2.alpn_buf[0..3], "p/1");

        l.mutex.lockUncancelable(st.io);
        l.port.routes = &routes;
        try l.connections.append(st.allocator(), &c1);
        try l.connections.append(st.allocator(), &c2);
        route.ice_agent = agent;
        route.carrier = agent.binding();
        route.active = .direct;
        const epoch_before = route.ice_epoch;

        {
            l.mutex.unlock(st.io);
            defer l.mutex.lockUncancelable(st.io);
            const CloseOp = struct {
                node: cmd.CmdNode,
                st: *EndpointState,
                l: *ListenerEngine,
                conn: *ConnectionState,
                fn exec(node: *cmd.CmdNode) void {
                    const op: *@This() = @fieldParentPtr("node", node);
                    op.l.mutex.lockUncancelable(op.st.io);
                    op.conn.closeLocked(error.ConnectionClosed, false);
                    op.l.mutex.unlock(op.st.io);
                }
            };
            var op = CloseOp{ .node = .{ .exec = CloseOp.exec }, .st = st, .l = l, .conn = &c1 };
            _ = st.submitReactorCmd(&op.node);
        }

        try std.testing.expect(route.ice_agent == null);
        try std.testing.expect(route.carrier == null);
        try std.testing.expectEqual(path.Kind.relay, route.active);
        try std.testing.expect(route.ice_epoch != epoch_before);
        try std.testing.expect(!c2.closed);

        // Clean up test stack connections from listener before unlock.
        _ = l.connections.pop();
        _ = l.connections.pop();
        l.port.routes = &.{};
        l.mutex.unlock(st.io);

        st.drainIce();
        try std.testing.expectEqual(baseline_mem, st.tracker.snapshot().tracked_memory_bytes);
        try std.testing.expectEqual(@as(u32, 0), st.tracker.snapshot().active_timers);
    }

    // Case 2: Runtime policy drift (`agent.invalidate()` -> `!agent.isPolicyValid()`) on a shared
    // ICE route detaches the agent once, bumps `ice_epoch`, falls back to `.relay`, and refunds budget.
    {
        const agent = try ice.Agent.create(&st.budget_alloc, .ip4);
        agent.invalidate();
        var dummy_buf: [64]u8 = undefined;
        try std.testing.expect(agent.binding().receive(agent, &dummy_buf) == null);

        l.mutex.lockUncancelable(st.io);
        l.port.routes = &routes;
        route.ice_agent = agent;
        route.carrier = agent.binding();
        route.active = .direct;
        route.auto = .{ .config = .{} };
        const epoch_before = route.ice_epoch;

        tickPaths(st, l);

        try std.testing.expect(route.ice_agent == null);
        try std.testing.expect(route.carrier == null);
        try std.testing.expectEqual(path.Kind.relay, route.active);
        try std.testing.expect(route.ice_epoch != epoch_before);
        l.port.routes = &.{};
        l.mutex.unlock(st.io);

        st.drainIce();
        try std.testing.expectEqual(baseline_mem, st.tracker.snapshot().tracked_memory_bytes);
        try std.testing.expectEqual(@as(u32, 0), st.tracker.snapshot().active_timers);
    }

    // Case 3: Dynamic `registerProtocol(alpn, .allow_direct_ice = false)` and `unregisterProtocol(alpn)`
    // detach an active ICE carrier serving that ALPN back to authenticated `.relay` without closing
    // the established connection, bump `ice_epoch`, and refund the retired agent's tracked memory.
    {
        const dummyAdmit = struct {
            fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
                return .admit;
            }
        }.admit;
        const alpn = "pol-toggle/v1";
        try ep.registerProtocol(alpn, .{ .admission_fn = dummyAdmit, .allow_direct_ice = true });

        var session = RelaySession{
            .listener = l,
            .listener_routes = &routes,
        };
        var conn = ConnectionState{
            .endpoint = st,
            .owner = .{ .listener = l },
            .ssl = null,
            .peer_id = peer_id,
            .alpn_len = alpn.len,
            .budget_held = false,
        };
        @memcpy(conn.alpn_buf[0..alpn.len], alpn);

        l.mutex.lockUncancelable(st.io);
        l.port.routes = &routes;
        try l.connections.append(st.allocator(), &conn);
        l.mutex.unlock(st.io);
        st.client_init_mutex.lockUncancelable(st.io);
        st.relay_session = &session;
        st.client_init_mutex.unlock(st.io);
        defer {
            st.client_init_mutex.lockUncancelable(st.io);
            st.relay_session = null;
            st.client_init_mutex.unlock(st.io);
            l.mutex.lockUncancelable(st.io);
            _ = l.connections.pop();
            l.port.routes = &.{};
            l.mutex.unlock(st.io);
        }

        const mem_before = st.tracker.snapshot().tracked_memory_bytes;

        // 3a. Downgrade `allow_direct_ice: true -> false`: detaches active ICE to `.relay`, conn stays live.
        const agent1 = try ice.Agent.create(&st.budget_alloc, .ip4);
        l.mutex.lockUncancelable(st.io);
        route.ice_agent = agent1;
        route.carrier = agent1.binding();
        route.active = .direct;
        route.auto = .{ .config = .{} };
        const epoch1 = route.ice_epoch;
        l.mutex.unlock(st.io);

        try ep.registerProtocol(alpn, .{ .admission_fn = dummyAdmit, .allow_direct_ice = false });

        l.mutex.lockUncancelable(st.io);
        try std.testing.expect(route.ice_agent == null);
        try std.testing.expect(route.carrier == null);
        try std.testing.expectEqual(path.Kind.relay, route.active);
        try std.testing.expect(route.ice_epoch != epoch1);
        try std.testing.expect(!conn.closed);
        l.mutex.unlock(st.io);
        try std.testing.expectEqual(mem_before, st.tracker.snapshot().tracked_memory_bytes);
        try std.testing.expect(!st.isProtocolDirectIceAllowed(alpn));

        // 3b. Re-enable `allow_direct_ice: false -> true`, then `unregisterProtocol`: also detaches cleanly.
        try ep.registerProtocol(alpn, .{ .admission_fn = dummyAdmit, .allow_direct_ice = true });
        try std.testing.expect(st.isProtocolDirectIceAllowed(alpn));

        const agent2 = try ice.Agent.create(&st.budget_alloc, .ip4);
        l.mutex.lockUncancelable(st.io);
        route.ice_agent = agent2;
        route.carrier = agent2.binding();
        route.active = .direct;
        route.auto = .{ .config = .{} };
        const epoch2 = route.ice_epoch;
        l.mutex.unlock(st.io);

        ep.unregisterProtocol(alpn);

        l.mutex.lockUncancelable(st.io);
        try std.testing.expect(route.ice_agent == null);
        try std.testing.expect(route.carrier == null);
        try std.testing.expectEqual(path.Kind.relay, route.active);
        try std.testing.expect(route.ice_epoch != epoch2);
        try std.testing.expect(!conn.closed);
        l.mutex.unlock(st.io);
        try std.testing.expectEqual(mem_before, st.tracker.snapshot().tracked_memory_bytes);
        try std.testing.expect(!st.isProtocolDirectIceAllowed(alpn));
    }
}

test "octoii-relay.v1 config rejects incompatible role and static direct/automatic probing on ephemeral dialers" {
    const id_a = try Identity.fromSeed(@splat(0xD1));
    const id_b = (try Identity.fromSeed(@splat(0xD2))).peerId();
    var ep = try Endpoint.init(.{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer ep.deinit();

    const ip = std.Io.net.IpAddress{ .ip4 = .loopback(1) };

    // RelayConfig must NOT expose a protocol selector (sole octoii-relay.v1).
    try std.testing.expect(!@hasField(@import("../transport/relay_client.zig").Config, "protocol"));

    // Mismatched role must fail closed.
    try std.testing.expectError(error.InvalidConfig, ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .role = .listener },
        .{ .remote = id_b, .logical = ip, .role = .dialer },
    ));
    try std.testing.expectError(error.InvalidConfig, ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .role = .dialer },
        .{ .remote = id_b, .logical = ip, .role = .listener },
    ));
    // Ephemeral dialer rejects static automatic path probing and initial=.direct (no static direct UDP tuple).
    try std.testing.expectError(error.InvalidRoute, ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .role = .dialer },
        .{ .remote = id_b, .logical = ip, .role = .dialer, .automatic = .{} },
    ));
    try std.testing.expectError(error.InvalidRoute, ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .role = .dialer },
        .{ .remote = id_b, .logical = ip, .role = .dialer, .initial = .direct },
    ));
    // Ephemeral dialer ICE opt-in: IceUnavailable without ICE backend, and rejects
    // initial=.direct or automatic!=null when ICE backend is enabled.
    if (!ice.enabled) {
        try std.testing.expectError(error.IceUnavailable, ep.attachRelay(
            .{ .address = ip, .server_name = "localhost", .role = null },
            .{ .remote = id_b, .logical = ip, .role = .dialer, .ice = .{} },
        ));
        try std.testing.expectError(error.IceUnavailable, ep.attachRelayPeers(
            .{ .address = ip, .server_name = "localhost", .role = .listener },
            &.{.{ .remote = id_b, .listen_address = ip, .dial_address = ip, .ice = .{} }},
        ));
    } else {
        try std.testing.expectError(error.InvalidRoute, ep.attachRelay(
            .{ .address = ip, .server_name = "localhost", .role = .dialer },
            .{ .remote = id_b, .logical = ip, .role = .dialer, .initial = .direct, .ice = .{} },
        ));
        try std.testing.expectError(error.InvalidRoute, ep.attachRelayPeers(
            .{ .address = ip, .server_name = "localhost", .role = .listener },
            &.{.{ .remote = id_b, .listen_address = ip, .dial_address = ip, .initial = .direct, .ice = .{} }},
        ));
        try std.testing.expectError(error.InvalidRoute, ep.attachRelayPeers(
            .{ .address = ip, .server_name = "localhost", .role = .listener },
            &.{.{ .remote = id_b, .listen_address = ip, .dial_address = ip, .automatic = .{}, .ice = .{} }},
        ));
    }
    // attachRelayPeers binds a stable listener; explicit dialer role is rejected.
    try std.testing.expectError(error.InvalidConfig, ep.attachRelayPeers(
        .{ .address = ip, .server_name = "localhost", .role = .dialer },
        &.{.{ .remote = id_b, .listen_address = ip, .dial_address = ip }},
    ));
    try std.testing.expect(ep.relayStatus() == null);

    // Truly insufficient max_queued_bytes (< probe.size = 1200) fails dialer attach
    // with ResourceExhausted and zero leaked budget (without bypassing Limits.max_queued_bytes).
    var tiny_ep = try Endpoint.init(.{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_queued_bytes = 512, .max_queued_bytes_per_stream = 512 },
    });
    defer tiny_ep.deinit();
    try std.testing.expectError(error.ResourceExhausted, tiny_ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .role = .dialer },
        .{ .remote = id_b, .logical = ip, .role = .dialer },
    ));
    try std.testing.expectEqual(@as(usize, 0), tiny_ep.budgetSnapshot().queued_bytes);
    try std.testing.expect(tiny_ep.relayStatus() == null);

    // Server-side ephemeral route creation also fails closed with ResourceExhausted when
    // total queue budget cannot cover its pre-reserved control slot.
    const tiny_st = tiny_ep.state.?;
    const tiny_l = tiny_st.listener.?;
    tiny_l.mutex.lockUncancelable(tiny_st.io);
    defer tiny_l.mutex.unlock(tiny_st.io);
    tiny_l.active_relay_gen = 1;
    try std.testing.expectError(
        error.ResourceExhausted,
        findOrCreateEphemeralRouteLocked(tiny_st, tiny_l, id_b, 9, 1, ip, std.Io.Clock.awake.now(tiny_st.io).nanoseconds),
    );
    try std.testing.expectEqual(@as(usize, 0), tiny_ep.budgetSnapshot().queued_bytes);
    try std.testing.expectEqual(@as(usize, 0), tiny_l.ephemeral_routes.items.len);
}

test "ephemeral routes isolate interleaved delayed admissions, verify inner-vs-outer identity, prevent UDP leakage, and clear on WSS gen loss" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const srv_id = try Identity.fromSeed(@splat(0xE1));
    const dev_id = try Identity.fromSeed(@splat(0xE2));
    const rogue_id = try Identity.fromSeed(@splat(0xE3));
    const alpn = "eph-iso/v1";

    // Bind a real loopback UDP canary socket at `logical_canary`: no packet from
    // any EphemeralRelayRoute may EVER be emitted on `l.port.socket` to this address!
    const canary_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{
        .mode = .dgram,
        .protocol = .udp,
    });
    defer canary_sock.close(io);
    const logical_canary = canary_sock.address;

    const Gate = struct {
        io: std.Io,
        calls: std.atomic.Value(u32) = .init(0),
        timed_out: std.atomic.Value(bool) = .init(false),
        first_entered: std.Io.Event = .unset,
        release_first: std.Io.Event = .unset,

        fn admit(ctx: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const n = self.calls.fetchAdd(1, .acq_rel);
            if (n == 0) {
                self.first_entered.set(self.io);
                self.release_first.waitTimeout(self.io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| {
                    if (err == error.Timeout) self.timed_out.store(true, .release);
                    return .deny;
                };
            }
            return .admit;
        }
    };
    var gate = Gate{ .io = io };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .dial_timeout_ms = 3000 },
    });
    defer srv_ep.deinit();
    defer gate.release_first.set(io);
    try srv_ep.registerProtocol(alpn, .{
        .admission_fn = Gate.admit,
        .admission_ctx = &gate,
    });

    const st = srv_ep.state.?;
    const l = st.listener.?;
    const srv_peer = srv_id.peerId();
    const dev_peer = dev_id.peerId();

    // Helper: create a standalone client QUIC SSL + DgramPair for driving handshakes directly
    // into a chosen `EphemeralRelayRoute` on `srv_ep` (simulating Relay frames with route_id=1, 2, 7).
    const ClientSim = struct {
        bundle: openssl.CertBundle,
        ctx: *c.SSL_CTX,
        pair: openssl.DgramPair,
        domain: *c.SSL,
        ssl: *c.SSL,
        peer_addr: std.Io.net.IpAddress,

        fn init(id: Identity, target: PeerId, proto: []const u8, addr: std.Io.net.IpAddress) !@This() {
            var bundle = try openssl.createSelfSignedCert(id, .{});
            errdefer bundle.deinit();
            const ctx = try openssl.createSharedClientCtx(&bundle, .{});
            errdefer c.SSL_CTX_free(ctx);
            var pair = try openssl.DgramPair.init(64 * 1024);
            errdefer pair.deinit();
            const domain = c.SSL_new_listener(ctx, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(domain);
            pair.attachToSsl(domain);
            if (c.SSL_set_blocking_mode(domain, 0) != 1) return error.OpenSslError;
            const ssl = c.SSL_new_from_listener(domain, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(ssl);
            if (c.SSL_set_blocking_mode(ssl, 0) != 1) return error.OpenSslError;
            if (c.SSL_set_default_stream_mode(ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) return error.OpenSslError;
            try openssl.setClientAlpn(ssl, proto);
            try openssl.setClientExpectedPeer(ssl, target);
            const bio_addr = try openssl.ipAddressToBioAddr(addr);
            defer c.BIO_ADDR_free(bio_addr);
            if (c.SSL_set1_initial_peer_addr(ssl, bio_addr) != 1) return error.OpenSslError;
            return .{ .bundle = bundle, .ctx = ctx, .pair = pair, .domain = domain, .ssl = ssl, .peer_addr = addr };
        }

        fn deinit(self: *@This()) void {
            c.SSL_free(self.ssl);
            c.SSL_free(self.domain);
            self.pair.deinit();
            c.SSL_CTX_free(self.ctx);
            self.bundle.deinit();
        }

        fn pumpToRoute(self: *@This(), eng: *ListenerEngine, route: *EphemeralRelayRoute, my_io: std.Io) bool {
            const rc = c.SSL_connect(self.ssl);
            _ = c.SSL_handle_events(self.domain);
            var buf: [2048]u8 = undefined;
            while (self.pair.drainDatagram(&buf)) |pkt| {
                eng.mutex.lockUncancelable(my_io);
                if (!route.detached and !route.failed and !route.revoked) {
                    route.last_activity_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                    _ = route.dgram_pair.injectDatagram(buf[0..pkt.len], route.logical) catch {};
                    eng.cond.broadcast(my_io);
                    eng.reactor_wake.signal();
                }
                eng.mutex.unlock(my_io);
            }
            while (true) {
                eng.mutex.lockUncancelable(my_io);
                const maybe_p = route.popPacket();
                eng.mutex.unlock(my_io);
                const p = maybe_p orelse break;
                _ = self.pair.injectDatagram(p.bytes[0..p.len], self.peer_addr) catch {};
            }
            return rc == 1;
        }
    };

    // Activate WSS generation 1 on listener.
    const now0 = std.Io.Clock.awake.now(io).nanoseconds;
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const r1 = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 1, 1, logical_canary, now0);
    const r2 = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 2, 1, logical_canary, now0);
    // Route 7 is owned by `dev_peer`, but `rogue_id` will attempt a handshake on it -> MUST fail closed!
    const r_mismatch = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 7, 1, logical_canary, now0);
    r1.retain();
    r2.retain();
    r_mismatch.retain();
    l.mutex.unlock(io);
    defer {
        r1.release();
        r2.release();
        r_mismatch.release();
    }

    var cli_a = try ClientSim.init(dev_id, srv_peer, alpn, logical_canary);
    defer cli_a.deinit();
    var cli_b = try ClientSim.init(dev_id, srv_peer, alpn, logical_canary);
    defer cli_b.deinit();
    var cli_rogue = try ClientSim.init(rogue_id, srv_peer, alpn, logical_canary);
    defer cli_rogue.deinit();

    // 1. Start A on route 1 FIRST so A enters the blocking admission gate; interleave B on route 2
    //    and Rogue on route 7 while A is paused in admission!
    const dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    var a_done = false;
    while (!a_done) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        a_done = cli_a.pumpToRoute(l, r1, io);
        if (!a_done) a_done = cli_a.pumpToRoute(l, r1, io);
        if (a_done) break;
        try testWaitListenerProgress(io, l, seq_before, dl);
    }
    gate.first_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };
    try std.testing.expectEqual(@as(u32, 1), gate.calls.load(.acquire));

    var b_done = false;
    while (!b_done) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        b_done = cli_b.pumpToRoute(l, r2, io);
        if (!b_done) b_done = cli_b.pumpToRoute(l, r2, io);
        if (b_done) break;
        try testWaitListenerProgress(io, l, seq_before, dl);
    }
    var rogue_rejected = false;
    while (!rogue_rejected) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        _ = cli_rogue.pumpToRoute(l, r_mismatch, io);
        var ci: c.SSL_CONN_CLOSE_INFO = std.mem.zeroes(c.SSL_CONN_CLOSE_INFO);
        if (c.SSL_get_conn_close_info(cli_rogue.ssl, &ci, @sizeOf(c.SSL_CONN_CLOSE_INFO)) != 1) {
            _ = cli_rogue.pumpToRoute(l, r_mismatch, io);
            if (c.SSL_get_conn_close_info(cli_rogue.ssl, &ci, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1) {
                rogue_rejected = true;
                break;
            }
        } else {
            rogue_rejected = true;
            break;
        }
        try testWaitListenerProgress(io, l, seq_before, dl);
    }
    try std.testing.expect(a_done);
    try std.testing.expect(b_done);
    try std.testing.expect(rogue_rejected);

    // B (route 2) MUST be accepted while A (route 1) is STILL blocked in admission!
    var conn_b = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer conn_b.close();
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r2), conn_b.state.?.ephemeral_route);
    // Ruling 3: ephemeral route forbids ICE and reports `.relay`.
    try std.testing.expectEqual(path.Kind.relay, conn_b.pathStatus().?.active);

    // Release A's admission gate; A MUST arrive bound strictly to `r1` (never swapped with `r2`)!
    gate.release_first.set(io);
    var conn_a = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer conn_a.close();
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r1), conn_a.state.?.ephemeral_route);

    // Rogue was rejected before admission -> only 2 admission calls ever occurred (A and B).
    try std.testing.expectEqual(@as(u32, 2), gate.calls.load(.acquire));
    try std.testing.expect(!gate.timed_out.load(.acquire));

    // Verify per-instance return routing: writing on `conn_a` drains ONLY into `r1.packets`,
    // writing on `conn_b` drains ONLY into `r2.packets`, and ZERO packets leak to UDP `canary_sock`!
    var sa = try conn_a.openStream();
    defer sa.close();
    try sa.writeAllWithOptions("from-server-to-A", .{ .timeout_ms = 1000 });

    var sb = try conn_b.openStream();
    defer sb.close();
    try sb.writeAllWithOptions("from-server-to-B", .{ .timeout_ms = 1000 });

    var r1_out_pkts: usize = 0;
    var r2_out_pkts: usize = 0;
    l.mutex.lockUncancelable(io);
    while (r1.popPacket() != null) r1_out_pkts += 1;
    while (r2.popPacket() != null) r2_out_pkts += 1;
    l.mutex.unlock(io);
    try std.testing.expect(r1_out_pkts > 0);
    try std.testing.expect(r2_out_pkts > 0);

    // Trigger WSS generation loss (`markRelayLost`): MUST detach all ephemeral routes,
    // close `conn_a` and `conn_b` with `ConnectionLost`, and emit ZERO UDP packets to `canary_sock`.
    var dummy_session = RelaySession{
        .role = .listener,
        .listener = l,
    };
    markRelayLost(st, &dummy_session, error.ConnectionLost, false);

    l.mutex.lockUncancelable(io);
    try std.testing.expectEqual(@as(usize, 0), l.ephemeral_routes.items.len);
    try std.testing.expectEqual(@as(u64, 0), l.active_relay_gen);
    l.mutex.unlock(io);
    try std.testing.expect(conn_a.isClosed());
    try std.testing.expect(conn_b.isClosed());

    // Zero UDP leakage check (both during active traffic and after route detachment/close).
    var udp_buf: [2048]u8 = undefined;
    const leaked = canary_sock.receiveTimeout(io, &udp_buf, .{
        .duration = .{ .clock = .awake, .raw = .fromMilliseconds(30) },
    });
    try std.testing.expectError(error.Timeout, leaked);
}

test "ephemeral routes reclaim garbage and uncompleted handshakes without receiving 0x04" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const srv_id = try Identity.fromSeed(@splat(0xE4));
    const dev_id = try Identity.fromSeed(@splat(0xE5));
    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .dial_timeout_ms = 120 },
    });
    defer srv_ep.deinit();

    const st = srv_ep.state.?;
    const l = st.listener.?;
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(54321) };
    const now0 = std.Io.Clock.awake.now(io).nanoseconds;

    // 1. Garbage-only ephemeral route (no valid QUIC handshake ever starts).
    // 2. Uncompleted Initial ephemeral route (client sends Initial, then disappears silently without 0x04).
    l.mutex.lockUncancelable(io);
    l.ephemeral_idle_ttl_ms = 120;
    l.active_relay_gen = 1;
    const r_garbage = try findOrCreateEphemeralRouteLocked(st, l, dev_id.peerId(), 10, 1, logical, now0);
    _ = r_garbage.dgram_pair.injectDatagram("not-a-quic-packet", logical) catch {};
    const r_quiet = try findOrCreateEphemeralRouteLocked(st, l, dev_id.peerId(), 11, 1, logical, now0);
    l.mutex.unlock(io);

    // Inject a single ClientHello Initial into `r_quiet` and never respond again.
    {
        var cli_bundle = try openssl.createSelfSignedCert(dev_id, .{});
        defer cli_bundle.deinit();
        const cli_ctx = try openssl.createSharedClientCtx(&cli_bundle, .{});
        defer c.SSL_CTX_free(cli_ctx);
        var cli_pair = try openssl.DgramPair.init(64 * 1024);
        defer cli_pair.deinit();
        const dom = c.SSL_new_listener(cli_ctx, 0).?;
        defer c.SSL_free(dom);
        cli_pair.attachToSsl(dom);
        _ = c.SSL_set_blocking_mode(dom, 0);
        const ssl = c.SSL_new_from_listener(dom, 0).?;
        defer c.SSL_free(ssl);
        _ = c.SSL_set_blocking_mode(ssl, 0);
        try openssl.setClientAlpn(ssl, "quiet/v1");
        try openssl.setClientExpectedPeer(ssl, srv_id.peerId());
        const bio_addr = try openssl.ipAddressToBioAddr(logical);
        defer c.BIO_ADDR_free(bio_addr);
        _ = c.SSL_set1_initial_peer_addr(ssl, bio_addr);
        _ = c.SSL_connect(ssl);
        _ = c.SSL_handle_events(dom);

        var buf: [2048]u8 = undefined;
        l.mutex.lockUncancelable(io);
        while (cli_pair.drainDatagram(&buf)) |pkt| {
            _ = r_quiet.dgram_pair.injectDatagram(buf[0..pkt.len], logical) catch {};
        }
        l.cond.broadcast(io);
        l.mutex.unlock(io);
    }

    // Without ever sending `0x04`, both routes MUST be reclaimed within bounded time!
    var reclaimed = false;
    const reclaim_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        const remaining = l.ephemeral_routes.items.len;
        const pending_n = l.pending.items.len;
        l.mutex.unlock(io);
        if (remaining == 0 and pending_n == 0) {
            reclaimed = true;
            break;
        }
        try testWaitListenerProgress(io, l, seq_before, reclaim_dl);
    }
    try std.testing.expect(reclaimed);
    const snap = srv_ep.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_handshakes);
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

test "findOrCreateEphemeralRouteLocked unwinds append OOM with zero leak and preserves subsequent route creation" {
    const io = std.testing.io;
    const srv_id = try Identity.fromSeed(@splat(0xE6));
    const dev_id = (try Identity.fromSeed(@splat(0xE7))).peerId();

    const CountingFailAlloc = struct {
        backing: std.mem.Allocator,
        fail_on_call: std.atomic.Value(usize) = .init(0), // 0 = disabled; 1 = fail 1st alloc; 2 = fail 2nd alloc
        calls: std.atomic.Value(usize) = .init(0),

        fn shouldFail(self: *@This()) bool {
            const target = self.fail_on_call.load(.acquire);
            if (target == 0) return false;
            const n = self.calls.fetchAdd(1, .acq_rel) + 1;
            return n == target;
        }
        fn alloc(ctx: *anyopaque, len: usize, align_val: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.shouldFail()) return null;
            return self.backing.rawAlloc(len, align_val, ret_addr);
        }
        fn resize(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (new_len > memory.len and self.shouldFail()) return false;
            return self.backing.rawResize(memory, align_val, new_len, ret_addr);
        }
        fn remap(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (new_len > memory.len and self.shouldFail()) return null;
            return self.backing.rawRemap(memory, align_val, new_len, ret_addr);
        }
        fn free(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(memory, align_val, ret_addr);
        }
        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
    };

    var fa = CountingFailAlloc{ .backing = std.testing.allocator };
    var ep = try Endpoint.initWithRuntime(.{ .allocator = fa.allocator(), .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        fa.fail_on_call.store(0, .release);
        ep.deinit();
    }

    const st = ep.state.?;
    const l = st.listener.?;
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(55555) };
    const now0 = std.Io.Clock.awake.now(io).nanoseconds;

    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const base_mem = st.tracker.snapshot().tracked_memory_bytes;

    // 1. Fail on allocation #1 (`alloc.create(EphemeralRelayRoute)`): exact zero leak (memory + queued_bytes).
    fa.calls.store(0, .release);
    fa.fail_on_call.store(1, .release);
    try std.testing.expectError(error.OutOfMemory, findOrCreateEphemeralRouteLocked(st, l, dev_id, 1, 1, logical, now0));
    try std.testing.expectEqual(@as(usize, 0), l.ephemeral_routes.items.len);
    try std.testing.expectEqual(base_mem, st.tracker.snapshot().tracked_memory_bytes);
    try std.testing.expectEqual(@as(usize, 0), st.tracker.snapshot().queued_bytes);

    // 2. Fail on allocation #2 (`l.ephemeral_routes.append` AFTER `r`, `DgramPair`, and `SSL_new_listener`
    //    all succeeded and `attachToSsl` transferred `ssl_bio`!): LIFO errdefer MUST free lssl, dgram_pair, r, and queued_bytes.
    fa.calls.store(0, .release);
    fa.fail_on_call.store(2, .release);
    try std.testing.expectError(error.OutOfMemory, findOrCreateEphemeralRouteLocked(st, l, dev_id, 2, 1, logical, now0));
    try std.testing.expectEqual(@as(usize, 0), l.ephemeral_routes.items.len);
    try std.testing.expectEqual(base_mem, st.tracker.snapshot().tracked_memory_bytes);
    try std.testing.expectEqual(@as(usize, 0), st.tracker.snapshot().queued_bytes);

    // 3. Lift fault: subsequent route creation MUST succeed cleanly, account control budget, and release cleanly on deinit.
    fa.fail_on_call.store(0, .release);
    const created = try findOrCreateEphemeralRouteLocked(st, l, dev_id, 42, 1, logical, now0);
    try std.testing.expectEqual(@as(u64, 42), created.route_id);
    try std.testing.expectEqual(@as(usize, 1), l.ephemeral_routes.items.len);
    try std.testing.expectEqual(probe.size, st.tracker.snapshot().queued_bytes);
    l.mutex.unlock(io);
}

test "ephemeral liveness reclaims silently vanished established client without FIN or 0x04 while keeping healthy idle stream alive" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const srv_id = try Identity.fromSeed(@splat(0xE8));
    const dev_id = try Identity.fromSeed(@splat(0xE9));
    const alpn = "eph-live/v1";
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(56789) };

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .dial_timeout_ms = 120 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    const st = srv_ep.state.?;
    const l = st.listener.?;
    // Shortening `Limits.dial_timeout_ms` MUST NOT arbitrarily shorten established ephemeral liveness!
    try std.testing.expectEqual(default_ephemeral_liveness_quiet_ms, l.ephemeral_liveness_quiet_ms);
    try std.testing.expectEqual(default_ephemeral_liveness_timeout_ms, l.ephemeral_liveness_timeout_ms);
    const srv_peer = srv_id.peerId();
    const dev_peer = dev_id.peerId();

    const LiveClientSim = struct {
        bundle: openssl.CertBundle,
        ctx: *c.SSL_CTX,
        pair: openssl.DgramPair,
        domain: *c.SSL,
        ssl: *c.SSL,
        peer_addr: std.Io.net.IpAddress,
        send_key: ?probe.Key = null,
        recv_key: ?probe.Key = null,
        probe_replies: usize = 0,

        fn init(id: Identity, target: PeerId, proto: []const u8, addr: std.Io.net.IpAddress) !@This() {
            var bundle = try openssl.createSelfSignedCert(id, .{});
            errdefer bundle.deinit();
            const ctx = try openssl.createSharedClientCtx(&bundle, .{});
            errdefer c.SSL_CTX_free(ctx);
            var pair = try openssl.DgramPair.init(64 * 1024);
            errdefer pair.deinit();
            const domain = c.SSL_new_listener(ctx, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(domain);
            pair.attachToSsl(domain);
            if (c.SSL_set_blocking_mode(domain, 0) != 1) return error.OpenSslError;
            const ssl = c.SSL_new_from_listener(domain, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(ssl);
            if (c.SSL_set_blocking_mode(ssl, 0) != 1) return error.OpenSslError;
            if (c.SSL_set_default_stream_mode(ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) return error.OpenSslError;
            try openssl.setClientAlpn(ssl, proto);
            try openssl.setClientExpectedPeer(ssl, target);
            const bio_addr = try openssl.ipAddressToBioAddr(addr);
            defer c.BIO_ADDR_free(bio_addr);
            if (c.SSL_set1_initial_peer_addr(ssl, bio_addr) != 1) return error.OpenSslError;
            return .{ .bundle = bundle, .ctx = ctx, .pair = pair, .domain = domain, .ssl = ssl, .peer_addr = addr };
        }

        fn deinit(self: *@This()) void {
            c.SSL_free(self.ssl);
            c.SSL_free(self.domain);
            self.pair.deinit();
            c.SSL_CTX_free(self.ctx);
            self.bundle.deinit();
        }

        fn ensureKeys(self: *@This()) void {
            if (self.send_key != null) return;
            const label = "EXPORTER-octoii-net-direct-check-v1";
            var mat: [64]u8 = undefined;
            if (c.SSL_export_keying_material(self.ssl, &mat, mat.len, label, label.len, null, 0, 1) == 1) {
                self.send_key = mat[0..32].*;
                self.recv_key = mat[32..64].*;
            }
        }

        fn nextEventDeadlineNs(self: *const @This(), now_ns: i96) ?i96 {
            var next: ?i96 = null;
            inline for (.{ self.domain, self.ssl }) |ssl_obj| {
                var tv: c.struct_timeval = undefined;
                var infinite: c_int = 0;
                if (c.SSL_get_event_timeout(ssl_obj, &tv, &infinite) != 1) {
                    const fallback = now_ns + 5 * std.time.ns_per_ms;
                    next = if (next) |n| @min(n, fallback) else fallback;
                } else if (infinite == 0) {
                    const span: i96 = @as(i96, @max(tv.tv_sec, 0)) * std.time.ns_per_s +
                        @as(i96, @max(tv.tv_usec, 0)) * std.time.ns_per_us;
                    const dl = now_ns +| span;
                    next = if (next) |n| @min(n, dl) else dl;
                }
            }
            return next;
        }

        fn pump(self: *@This(), eng: *ListenerEngine, route: *EphemeralRelayRoute, my_io: std.Io, respond_probes: bool) bool {
            var buf: [2048]u8 = undefined;
            var handshook = false;
            var guard: usize = 0;
            while (guard < 1024) : (guard += 1) {
                var moved = false;
                _ = c.SSL_handle_events(self.domain);
                _ = c.SSL_handle_events(self.ssl);
                if (!handshook) {
                    const rc = c.SSL_connect(self.ssl);
                    if (rc == 1) {
                        handshook = true;
                        self.ensureKeys();
                    } else {
                        const ec = c.SSL_get_error(self.ssl, rc);
                        if (ec != c.SSL_ERROR_WANT_READ and ec != c.SSL_ERROR_WANT_WRITE) return false;
                    }
                }
                while (self.pair.drainDatagram(&buf)) |pkt| {
                    moved = true;
                    const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                    eng.mutex.lockUncancelable(my_io);
                    if (!route.detached and !route.failed and !route.revoked) {
                        if (route.liveness.phase == .idle) route.last_activity_ns = now_ns;
                        _ = route.dgram_pair.injectDatagram(buf[0..pkt.len], route.logical) catch {};
                        eng.cond.broadcast(my_io);
                        eng.reactor_wake.signal();
                    }
                    eng.mutex.unlock(my_io);
                }
                while (true) {
                    var is_ctrl = false;
                    var ctrl_tx: probe.Tx = @splat(0);
                    var timeout_ns: i96 = 0;
                    eng.mutex.lockUncancelable(my_io);
                    const maybe_p: ?path.Packet = if (route.popControlPacket()) |cp| blk: {
                        is_ctrl = true;
                        ctrl_tx = route.liveness.tx;
                        timeout_ns = @as(i96, eng.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms;
                        break :blk cp;
                    } else route.popPacket();
                    eng.mutex.unlock(my_io);
                    const p = maybe_p orelse break;
                    moved = true;
                    const now_send = std.Io.Clock.awake.now(my_io).nanoseconds;
                    if (is_ctrl) {
                        eng.mutex.lockUncancelable(my_io);
                        if (now_send >= p.expires) {
                            route.cancelQueuedLivenessLocked(ctrl_tx);
                        } else {
                            route.confirmLivenessSentLocked(ctrl_tx, now_send, timeout_ns);
                        }
                        eng.reactor_wake.signal();
                        eng.mutex.unlock(my_io);
                        if (now_send >= p.expires) continue;
                    }
                    const data = p.bytes[0..p.len];
                    if (probe.isProbe(data)) {
                        if (respond_probes) {
                            if (self.recv_key) |rk| {
                                if (probe.verify(data, rk)) |msg| {
                                    if (msg.kind == .request) {
                                        var reply: [probe.size]u8 = undefined;
                                        probe.success(&reply, msg.tx, self.send_key.?, self.peer_addr);
                                        const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                                        eng.mutex.lockUncancelable(my_io);
                                        handleEphemeralProbeLocked(eng, route, &reply, now_ns);
                                        eng.reactor_wake.signal();
                                        eng.mutex.unlock(my_io);
                                        self.probe_replies += 1;
                                    }
                                }
                            }
                        }
                        continue;
                    }
                    _ = self.pair.injectDatagram(data, self.peer_addr) catch {};
                }
                if (handshook) return true;
                if (!moved) break;
            }
            return handshook;
        }
    };

    const now0 = std.Io.Clock.awake.now(io).nanoseconds;
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const r_idle = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 101, 1, logical, now0);
    const r_dead = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 102, 1, logical, now0);
    r_idle.retain();
    r_dead.retain();
    l.mutex.unlock(io);
    defer {
        r_idle.release();
        r_dead.release();
    }

    var cli_idle = try LiveClientSim.init(dev_id, srv_peer, alpn, logical);
    defer cli_idle.deinit();
    var cli_dead = try LiveClientSim.init(dev_id, srv_peer, alpn, logical);
    defer cli_dead.deinit();

    // Wait for either a listener side effect or the next real OpenSSL client timer deadline.
    // The standalone client has no Reactor driving its QUIC ACK/timer events, so waiting only
    // on `l.cond` would miss its own due timer; waking at the exact `SSL_get_event_timeout`
    // deadline keeps the manual client event-driven with zero fixed sleep or busy polling.
    const waitProgress = struct {
        fn call(
            my_io: std.Io,
            my_l: *ListenerEngine,
            seq_before: u64,
            overall_dl: i96,
            c1: ?*LiveClientSim,
            c2: ?*LiveClientSim,
        ) !void {
            const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
            if (now_ns >= overall_dl) return error.DeadlineExceeded;
            var wake_dl = overall_dl;
            if (c1) |cl| {
                if (cl.nextEventDeadlineNs(now_ns)) |dl| wake_dl = @min(wake_dl, dl);
            }
            if (c2) |cl| {
                if (cl.nextEventDeadlineNs(now_ns)) |dl| wake_dl = @min(wake_dl, dl);
            }
            const timed_out = try testWaitListenerProgressUntil(my_io, my_l, seq_before, wake_dl);
            if (timed_out and std.Io.Clock.awake.now(my_io).nanoseconds >= overall_dl) return error.DeadlineExceeded;
            if (std.Io.Clock.awake.now(my_io).nanoseconds >= overall_dl) return error.DeadlineExceeded;
        }
    }.call;

    // Handshake both clients on route 101 (healthy idle) and route 102 (will silently vanish).
    var idle_ok = false;
    var dead_ok = false;
    const hs_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (!idle_ok or !dead_ok) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        if (!idle_ok) idle_ok = cli_idle.pump(l, r_idle, io, true);
        if (!dead_ok) dead_ok = cli_dead.pump(l, r_dead, io, true);
        if (idle_ok and dead_ok) break;
        try waitProgress(io, l, seq_before, hs_dl, &cli_idle, &cli_dead);
    }
    try std.testing.expect(idle_ok and dead_ok);

    var c1 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer c1.close();
    var c2 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer c2.close();
    const conn_idle = if (c1.state.?.ephemeral_route == r_idle) &c1 else &c2;
    const conn_dead = if (c1.state.?.ephemeral_route == r_dead) &c1 else &c2;

    // Open a stream on the healthy idle client (no application traffic during the idle window!).
    const cli_idle_stream = c.SSL_new_stream(cli_idle.ssl, c.SSL_STREAM_FLAG_NO_BLOCK).?;
    defer c.SSL_free(cli_idle_stream);
    var wrote: usize = 0;
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_write_ex(cli_idle_stream, "hi", 2, &wrote));
    _ = cli_idle.pump(l, r_idle, io, true);
    var srv_idle_stream = try conn_idle.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer srv_idle_stream.close();
    const hi_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (!try testStreamPendingAtLeast(st, &srv_idle_stream, 2)) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        _ = cli_idle.pump(l, r_idle, io, true);
        if (try testStreamPendingAtLeast(st, &srv_idle_stream, 2)) break;
        _ = cli_idle.pump(l, r_idle, io, true);
        if (try testStreamPendingAtLeast(st, &srv_idle_stream, 2)) break;
        try waitProgress(io, l, seq_before, hi_dl, &cli_idle, null);
    }
    var init_buf: [2]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 2), try srv_idle_stream.readWithOptions(&init_buf, .{ .timeout_ms = 1000 }));
    try std.testing.expectEqualStrings("hi", &init_buf);

    // Configure short test liveness cadence on ListenerEngine (independent of dial_timeout_ms).
    l.mutex.lockUncancelable(io);
    l.ephemeral_liveness_quiet_ms = 120;
    l.ephemeral_liveness_timeout_ms = 140;
    l.mutex.unlock(io);

    // Phase A (Saturated data budget regression):
    // Both `r_idle` and `r_dead` hold pre-reserved `probe.size` (1200B) control slots accounted in
    // `st.tracker.queued_bytes`. Saturating 100% of ALL remaining `max_queued_bytes` for 90 rounds * 5ms
    // (450ms >> quiet + timeout) MUST NOT block `r_idle`'s pre-reserved control probes or falsely kill `conn_idle`!
    try std.testing.expect(st.tracker.snapshot().queued_bytes >= 2 * probe.size);
    const room = st.limits.max_queued_bytes - st.tracker.snapshot().queued_bytes;
    try std.testing.expect(st.tracker.tryReservePacket(room));
    var room_held = true;
    defer if (room_held) st.tracker.releasePacket(room);

    const phase_a_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (cli_idle.probe_replies < 2) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        _ = cli_idle.pump(l, r_idle, io, true);
        if (cli_idle.probe_replies >= 2) break;
        _ = cli_idle.pump(l, r_idle, io, true);
        if (cli_idle.probe_replies >= 2) break;
        try waitProgress(io, l, seq_before, phase_a_dl, &cli_idle, null);
    }
    try std.testing.expect(!conn_idle.isClosed());
    // Pre-reserved control slot enabled live probing even while data budget was 100% saturated!
    try std.testing.expect(cli_idle.probe_replies >= 2);

    // Release saturated data budget.
    st.tracker.releasePacket(room);
    room_held = false;

    // Phase B (Queued-in-memory expiry BEFORE WSS write):
    // Wait until a control probe is queued, force it expired before draining to WSS, and verify
    // the next probe replaces it without starting a remote timeout or closing `conn_idle`.
    var expired_tx: probe.Tx = undefined;
    var saw_queued = false;
    const phase_b_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (!saw_queued) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        if (r_idle.liveness.phase == .queued and r_idle.liveness_pending_pkt != null) {
            expired_tx = r_idle.liveness.tx;
            r_idle.liveness_pending_pkt.?.expires = std.Io.Clock.awake.now(io).nanoseconds - 1;
            l.reactor_wake.signal();
            saw_queued = true;
            l.mutex.unlock(io);
            break;
        }
        l.mutex.unlock(io);
        try testWaitListenerProgress(io, l, seq_before, phase_b_dl);
    }
    try std.testing.expect(saw_queued);
    // The Reactor can immediately requeue after expiry, so .idle is not a stable
    // observation. Wait for a distinct authenticated request and try a late
    // send confirmation for the expired one before allowing the client to pump.
    const expire_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        if (r_idle.liveness_pending_pkt) |pkt| {
            if (!std.mem.eql(u8, &expired_tx, &r_idle.liveness.tx)) {
                defer l.mutex.unlock(io);
                const replacement = probe.verify(pkt.bytes[0..pkt.len], cli_idle.recv_key.?) orelse return error.InvalidProbe;
                try std.testing.expect(replacement.kind == .request);
                try std.testing.expectEqual(r_idle.liveness.tx, replacement.tx);
                r_idle.confirmLivenessSentLocked(expired_tx, std.Io.Clock.awake.now(io).nanoseconds, @as(i96, l.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms);
                try std.testing.expectEqual(.queued, r_idle.liveness.phase);
                try std.testing.expectEqual(@as(i96, 0), r_idle.liveness.deadline_ns);
                break;
            }
        }
        l.mutex.unlock(io);
        try testWaitListenerProgress(io, l, seq_before, expire_dl);
    }
    try std.testing.expect(!conn_idle.isClosed());

    // Phase C (Actual WSS transmission):
    // - `cli_dead` silently vanishes (NO FIN, NO CONNECTION_CLOSE, ZERO 0x04); its control probes
    //   are drained to WSS (`confirmLivenessSentLocked`), dropped at the dead peer, and a forged
    //   wrong-key probe reply is injected -> `r_dead` MUST be reclaimed in bounded time and refund its 1200B slot!
    // - `cli_idle` sends ZERO application bytes while answering probes -> stays 100% alive!
    const replies_before_c = cli_idle.probe_replies;
    var dead_reclaimed = false;
    var injected_forged = false;
    const phase_c_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (!(injected_forged and dead_reclaimed and cli_idle.probe_replies >= replies_before_c + 2)) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        _ = cli_idle.pump(l, r_idle, io, true);
        _ = cli_idle.pump(l, r_idle, io, true);

        // Simulate `runRelayLink` writing `r_dead`'s control probe to WSS (without any reply or 0x04).
        l.mutex.lockUncancelable(io);
        if (r_dead.popControlPacket()) |cp| {
            const now_s = std.Io.Clock.awake.now(io).nanoseconds;
            if (now_s < cp.expires) {
                r_dead.confirmLivenessSentLocked(r_dead.liveness.tx, now_s, @as(i96, l.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms);
                l.reactor_wake.signal();
            }
        }
        if (!injected_forged and r_dead.liveness.phase == .sent) {
            var forged: [probe.size]u8 = undefined;
            const wrong_key: probe.Key = @splat(0xFF);
            probe.success(&forged, r_dead.liveness.tx, wrong_key, logical);
            handleEphemeralProbeLocked(l, r_dead, &forged, std.Io.Clock.awake.now(io).nanoseconds);
            injected_forged = true;
        }
        const eph_count = l.ephemeral_routes.items.len;
        l.mutex.unlock(io);

        if (eph_count == 1 and conn_dead.isClosed()) {
            dead_reclaimed = true;
        }
        if (injected_forged and dead_reclaimed and cli_idle.probe_replies >= replies_before_c + 2) break;
        try waitProgress(io, l, seq_before, phase_c_dl, &cli_idle, null);
    }

    try std.testing.expect(injected_forged);
    try std.testing.expect(dead_reclaimed);
    try std.testing.expect(cli_idle.probe_replies >= replies_before_c + 2);
    try std.testing.expect(conn_dead.isClosed());
    try std.testing.expect(!conn_idle.isClosed());
    // Reclaiming `r_dead` immediately refunded its 1200B pre-reserved control slot, leaving only `r_idle`'s 1200B.
    try std.testing.expectEqual(@as(usize, 0), r_dead.control_reserved_bytes);
    try std.testing.expectEqual(probe.size, st.tracker.snapshot().queued_bytes);

    // Prove the healthy idle stream still delivers application bytes cleanly after saturation,
    // queue expiry, and > 700ms of silence!
    try srv_idle_stream.writeAllWithOptions("still-alive", .{ .timeout_ms = 1000 });
    var got_buf: [11]u8 = undefined;
    var got_len: usize = 0;
    const tail_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (got_len < got_buf.len) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        _ = cli_idle.pump(l, r_idle, io, true);
        var rbytes: usize = 0;
        if (c.SSL_read_ex(cli_idle_stream, got_buf[got_len..].ptr, got_buf.len - got_len, &rbytes) == 1 and rbytes > 0) {
            got_len += rbytes;
            if (got_len == got_buf.len) break;
        }
        _ = cli_idle.pump(l, r_idle, io, true);
        rbytes = 0;
        if (c.SSL_read_ex(cli_idle_stream, got_buf[got_len..].ptr, got_buf.len - got_len, &rbytes) == 1 and rbytes > 0) {
            got_len += rbytes;
            if (got_len == got_buf.len) break;
        }
        try waitProgress(io, l, seq_before, tail_dl, &cli_idle, null);
    }
    try std.testing.expectEqualStrings("still-alive", got_buf[0..got_len]);
}

test "ephemeral route with multiple connections keeps survivor alive on close and refunds queued control slot on gen loss" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const srv_id = try Identity.fromSeed(@splat(0xEA));
    const dev_id = try Identity.fromSeed(@splat(0xEB));
    const alpn = "eph-multi/v1";
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(57890) };

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    const st = srv_ep.state.?;
    const l = st.listener.?;
    const now0 = std.Io.Clock.awake.now(io).nanoseconds;
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    l.ephemeral_liveness_quiet_ms = 100;
    l.ephemeral_liveness_timeout_ms = 150;
    const r = try findOrCreateEphemeralRouteLocked(st, l, dev_id.peerId(), 201, 1, logical, now0);
    r.retain();
    l.mutex.unlock(io);
    defer r.release();

    // Two distinct QUIC connections from the same ephemeral dialer sharing route `r`.
    var bundle = try openssl.createSelfSignedCert(dev_id, .{});
    defer bundle.deinit();
    const ctx = try openssl.createSharedClientCtx(&bundle, .{});
    defer c.SSL_CTX_free(ctx);
    var pair = try openssl.DgramPair.init(128 * 1024);
    defer pair.deinit();
    const dom = c.SSL_new_listener(ctx, 0).?;
    defer c.SSL_free(dom);
    pair.attachToSsl(dom);
    _ = c.SSL_set_blocking_mode(dom, 0);

    var ssls: [2]*c.SSL = undefined;
    const bio_addr = try openssl.ipAddressToBioAddr(logical);
    defer c.BIO_ADDR_free(bio_addr);
    for (0..2) |idx| {
        ssls[idx] = c.SSL_new_from_listener(dom, 0).?;
        _ = c.SSL_set_blocking_mode(ssls[idx], 0);
        _ = c.SSL_set_default_stream_mode(ssls[idx], c.SSL_DEFAULT_STREAM_MODE_NONE);
        try openssl.setClientAlpn(ssls[idx], alpn);
        try openssl.setClientExpectedPeer(ssls[idx], srv_id.peerId());
        _ = c.SSL_set1_initial_peer_addr(ssls[idx], bio_addr);
    }
    defer {
        c.SSL_free(ssls[0]);
        c.SSL_free(ssls[1]);
    }

    var done = [2]bool{ false, false };
    var keys_s: [2]?probe.Key = .{ null, null };
    var keys_r: [2]?probe.Key = .{ null, null };
    const pumpBoth = struct {
        fn run(
            my_io: std.Io,
            eng: *ListenerEngine,
            route: *EphemeralRelayRoute,
            d_ssl: *c.SSL,
            p: *openssl.DgramPair,
            c_ssls: [2]*c.SSL,
            d_done: *[2]bool,
            ks: *[2]?probe.Key,
            kr: *[2]?probe.Key,
            addr: std.Io.net.IpAddress,
            answer_probes: bool,
        ) usize {
            var replies: usize = 0;
            for (0..2) |i| {
                if (!d_done[i]) {
                    if (c.SSL_connect(c_ssls[i]) == 1) {
                        d_done[i] = true;
                        const label = "EXPORTER-octoii-net-direct-check-v1";
                        var mat: [64]u8 = undefined;
                        if (c.SSL_export_keying_material(c_ssls[i], &mat, mat.len, label, label.len, null, 0, 1) == 1) {
                            ks[i] = mat[0..32].*;
                            kr[i] = mat[32..64].*;
                        }
                    }
                }
            }
            _ = c.SSL_handle_events(d_ssl);
            var buf: [2048]u8 = undefined;
            while (p.drainDatagram(&buf)) |pkt| {
                const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                eng.mutex.lockUncancelable(my_io);
                if (!route.detached and !route.failed and !route.revoked) {
                    if (route.liveness.phase == .idle) route.last_activity_ns = now_ns;
                    _ = route.dgram_pair.injectDatagram(buf[0..pkt.len], route.logical) catch {};
                    eng.cond.broadcast(my_io);
                    eng.reactor_wake.signal();
                }
                eng.mutex.unlock(my_io);
            }
            while (true) {
                var is_ctrl = false;
                var ctrl_tx: probe.Tx = @splat(0);
                var timeout_ns: i96 = 0;
                eng.mutex.lockUncancelable(my_io);
                const maybe_p: ?path.Packet = if (route.popControlPacket()) |cp| blk: {
                    is_ctrl = true;
                    ctrl_tx = route.liveness.tx;
                    timeout_ns = @as(i96, eng.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms;
                    break :blk cp;
                } else route.popPacket();
                eng.mutex.unlock(my_io);
                const pkt = maybe_p orelse break;
                const data = pkt.bytes[0..pkt.len];
                if (is_ctrl) {
                    const now_s = std.Io.Clock.awake.now(my_io).nanoseconds;
                    eng.mutex.lockUncancelable(my_io);
                    route.confirmLivenessSentLocked(ctrl_tx, now_s, timeout_ns);
                    eng.mutex.unlock(my_io);
                    if (answer_probes) {
                        for (0..2) |ai| {
                            if (kr[ai]) |rk| {
                                if (probe.verify(data, rk)) |msg| {
                                    if (msg.kind == .request) {
                                        var reply: [probe.size]u8 = undefined;
                                        probe.success(&reply, msg.tx, ks[ai].?, addr);
                                        eng.mutex.lockUncancelable(my_io);
                                        handleEphemeralProbeLocked(eng, route, &reply, std.Io.Clock.awake.now(my_io).nanoseconds);
                                        eng.mutex.unlock(my_io);
                                        replies += 1;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                _ = p.injectDatagram(data, addr) catch {};
            }
            return replies;
        }
    }.run;

    const hs_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (!done[0] or !done[1]) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        _ = pumpBoth(io, l, r, dom, &pair, ssls, &done, &keys_s, &keys_r, logical, false);
        if (!(done[0] and done[1])) _ = pumpBoth(io, l, r, dom, &pair, ssls, &done, &keys_s, &keys_r, logical, false);
        if (done[0] and done[1]) break;
        try testWaitListenerProgress(io, l, seq_before, hs_dl);
    }
    try std.testing.expect(done[0] and done[1]);

    var conn1 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer conn1.close();
    var conn2 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer conn2.close();

    // Wait until a liveness probe is queued on `r`, record which connection signed it, and close THAT connection!
    var closing_first = true;
    var queued = false;
    const queued_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (!queued) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        if (r.liveness.phase == .queued and r.liveness_pending_pkt != null) {
            closing_first = (r.liveness_conn == conn1.state.?);
            queued = true;
            l.mutex.unlock(io);
            break;
        }
        l.mutex.unlock(io);
        try testWaitListenerProgress(io, l, seq_before, queued_dl);
    }
    try std.testing.expect(queued);
    try std.testing.expect(st.tracker.snapshot().queued_bytes >= probe.size);

    const closed_ptr = if (closing_first) conn1.state.? else conn2.state.?;
    const survivor = if (closing_first) &conn2 else &conn1;
    if (closing_first) conn1.close() else conn2.close();

    // Closing the signing connection must reset & refund its control slot while keeping survivor alive!
    // (`listenerLoop` may immediately re-queue a fresh probe signed by `survivor`.)
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expect(r.liveness_conn != closed_ptr);
        if (r.liveness.phase != .idle) {
            try std.testing.expectEqual(survivor.state.?, r.liveness_conn.?);
        } else {
            try std.testing.expect(r.liveness_pending_pkt == null);
        }
    }
    try std.testing.expect(!survivor.isClosed());

    // Survivor takes over liveness probes using its OWN TLS keys across multiple intervals!
    var survivor_replies: usize = 0;
    const surv_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (survivor_replies == 0) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        survivor_replies += pumpBoth(io, l, r, dom, &pair, ssls, &done, &keys_s, &keys_r, logical, true);
        if (survivor_replies >= 1) break;
        survivor_replies += pumpBoth(io, l, r, dom, &pair, ssls, &done, &keys_s, &keys_r, logical, true);
        if (survivor_replies >= 1) break;
        try testWaitListenerProgress(io, l, seq_before, surv_dl);
    }
    try std.testing.expect(survivor_replies >= 1);
    try std.testing.expect(!survivor.isClosed());

    // Finally, wait for a queued control slot and trigger WSS generation loss -> queued_bytes MUST return to 0!
    var has_ctrl = false;
    const ctrl_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (!has_ctrl) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        has_ctrl = (r.liveness_pending_pkt != null);
        l.mutex.unlock(io);
        if (has_ctrl) break;
        try testWaitListenerProgress(io, l, seq_before, ctrl_dl);
    }
    var dummy_session = RelaySession{
        .role = .listener,
        .listener = l,
    };
    markRelayLost(st, &dummy_session, error.ConnectionLost, false);

    try std.testing.expect(survivor.isClosed());
    try std.testing.expectEqual(@as(usize, 0), st.tracker.snapshot().queued_bytes);
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 0), l.ephemeral_routes.items.len);
    }
}

test "ephemeral ICE per-instance isolation: A direct + B relay, cross-key rejection, probe separation, WSS loss survival without gen-2 reattach, and direct-failure ConnectionLost" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xE1));
    const dev_id = try Identity.fromSeed(@splat(0xE2));
    const alpn = "/octoii/eph-ice-iso/1";

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    const st = srv_ep.state.?;
    const l = st.listener.?;
    const dev_peer = dev_id.peerId();
    const srv_peer = srv_id.peerId();
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(47111) };

    const MemPipe = struct {
        const Slot = struct { buf: [2048]u8 = undefined, len: usize = 0 };
        const QueueSnap = struct { count: usize, head: usize, total_pushed: usize };
        const Queue = struct {
            mu: std.Io.Mutex = .init,
            items: [32]Slot = undefined,
            head: usize = 0,
            count: usize = 0,
            total_pushed: usize = 0,

            fn push(self: *@This(), my_io: std.Io, data: []const u8) void {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                if (data.len == 0 or data.len > 2048 or self.count == self.items.len) return;
                const s = &self.items[(self.head + self.count) % self.items.len];
                @memcpy(s.buf[0..data.len], data);
                s.len = data.len;
                self.count += 1;
                self.total_pushed += 1;
            }

            fn pop(self: *@This(), my_io: std.Io, out: []u8) ?usize {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                if (self.count == 0) return null;
                const s = &self.items[self.head];
                self.head = (self.head + 1) % self.items.len;
                self.count -= 1;
                @memcpy(out[0..s.len], s.buf[0..s.len]);
                return s.len;
            }

            fn snapshot(self: *@This(), my_io: std.Io) QueueSnap {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                return .{ .count = self.count, .head = self.head, .total_pushed = self.total_pushed };
            }
        };

        io: std.Io,
        srv_to_cli: Queue = .{},
        cli_to_srv: Queue = .{},
        blackhole: std.atomic.Value(bool) = .init(false),

        fn sendFromServer(raw: *anyopaque, data: []const u8) bool {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (self.blackhole.load(.acquire)) return true; // Simulates network drop after local submit.
            self.srv_to_cli.push(self.io, data);
            return true;
        }
        fn recvAtServer(raw: *anyopaque, out: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            return self.cli_to_srv.pop(self.io, out);
        }
        fn serverCarrier(self: *@This()) path.Carrier {
            return .{ .context = self, .send = sendFromServer, .receive = recvAtServer };
        }
    };

    const SimCli = struct {
        bundle: openssl.CertBundle,
        ctx: *c.SSL_CTX,
        pair: openssl.DgramPair,
        domain: *c.SSL,
        ssl: *c.SSL,
        addr: std.Io.net.IpAddress,
        send_key: ?probe.Key = null,
        recv_key: ?probe.Key = null,
        use_direct: bool = false,
        pipe: ?*MemPipe = null,
        direct_probes_rx: usize = 0,
        relay_probes_rx: usize = 0,

        fn init(id: Identity, target: PeerId, proto: []const u8, addr: std.Io.net.IpAddress) !@This() {
            var bundle = try openssl.createSelfSignedCert(id, .{});
            errdefer bundle.deinit();
            const ctx = try openssl.createSharedClientCtx(&bundle, .{});
            errdefer c.SSL_CTX_free(ctx);
            var pair = try openssl.DgramPair.init(64 * 1024);
            errdefer pair.deinit();
            const domain = c.SSL_new_listener(ctx, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(domain);
            pair.attachToSsl(domain);
            if (c.SSL_set_blocking_mode(domain, 0) != 1) return error.OpenSslError;
            const ssl = c.SSL_new_from_listener(domain, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(ssl);
            if (c.SSL_set_blocking_mode(ssl, 0) != 1) return error.OpenSslError;
            if (c.SSL_set_default_stream_mode(ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) return error.OpenSslError;
            try openssl.setClientAlpn(ssl, proto);
            try openssl.setClientExpectedPeer(ssl, target);
            const bio_addr = try openssl.ipAddressToBioAddr(addr);
            defer c.BIO_ADDR_free(bio_addr);
            if (c.SSL_set1_initial_peer_addr(ssl, bio_addr) != 1) return error.OpenSslError;
            return .{ .bundle = bundle, .ctx = ctx, .pair = pair, .domain = domain, .ssl = ssl, .addr = addr };
        }

        fn deinit(self: *@This()) void {
            c.SSL_free(self.ssl);
            c.SSL_free(self.domain);
            self.pair.deinit();
            c.SSL_CTX_free(self.ctx);
            self.bundle.deinit();
        }

        fn ensureKeys(self: *@This()) void {
            if (self.send_key != null) return;
            const label = "EXPORTER-octoii-net-direct-check-v1";
            var mat: [64]u8 = undefined;
            if (c.SSL_export_keying_material(self.ssl, &mat, mat.len, label, label.len, null, 0, 1) == 1) {
                self.send_key = mat[0..32].*;
                self.recv_key = mat[32..64].*;
            }
        }

        fn nextEventDeadlineNs(self: *const @This(), now_ns: i96) ?i96 {
            var next: ?i96 = null;
            inline for (.{ self.domain, self.ssl }) |ssl_obj| {
                var tv: c.struct_timeval = undefined;
                var infinite: c_int = 0;
                if (c.SSL_get_event_timeout(ssl_obj, &tv, &infinite) != 1) {
                    const fallback = now_ns + 5 * std.time.ns_per_ms;
                    next = if (next) |n| @min(n, fallback) else fallback;
                } else if (infinite == 0) {
                    const span: i96 = @as(i96, @max(tv.tv_sec, 0)) * std.time.ns_per_s +
                        @as(i96, @max(tv.tv_usec, 0)) * std.time.ns_per_us;
                    const dl = now_ns +| span;
                    next = if (next) |n| @min(n, dl) else dl;
                }
            }
            return next;
        }

        fn pump(self: *@This(), eng: *ListenerEngine, route: *EphemeralRelayRoute, my_io: std.Io, relay_up: bool) bool {
            const rc = c.SSL_connect(self.ssl);
            if (rc == 1) self.ensureKeys();
            _ = c.SSL_handle_events(self.domain);
            _ = c.SSL_handle_events(self.ssl);

            // Outgoing client -> server
            var buf: [2048]u8 = undefined;
            while (self.pair.drainDatagram(&buf)) |pkt| {
                if (self.use_direct) {
                    if (self.pipe) |p| {
                        if (!p.blackhole.load(.acquire)) {
                            p.cli_to_srv.push(my_io, buf[0..pkt.len]);
                            eng.reactor_wake.signal();
                        }
                    }
                } else if (relay_up) {
                    const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                    eng.mutex.lockUncancelable(my_io);
                    if (route.receiveRelay()) {
                        if (route.liveness.phase == .idle) route.last_activity_ns = now_ns;
                        _ = route.dgram_pair.injectDatagram(buf[0..pkt.len], route.logical) catch {};
                        eng.cond.broadcast(my_io);
                        eng.reactor_wake.signal();
                    }
                    eng.mutex.unlock(my_io);
                }
            }

            // Incoming server -> client via direct pipe
            if (self.pipe) |p| {
                while (p.srv_to_cli.pop(my_io, &buf)) |n| {
                    const data = buf[0..n];
                    if (probe.isProbe(data)) {
                        self.direct_probes_rx += 1;
                        if (self.recv_key) |rk| {
                            if (probe.verify(data, rk)) |msg| {
                                if (msg.kind == .request and !p.blackhole.load(.acquire)) {
                                    var rep: [probe.size]u8 = undefined;
                                    probe.success(&rep, msg.tx, self.send_key.?, self.addr);
                                    p.cli_to_srv.push(my_io, &rep);
                                }
                            }
                        }
                    } else {
                        _ = self.pair.injectDatagram(data, self.addr) catch {};
                    }
                }
            }

            // Incoming server -> client via Relay
            if (relay_up) {
                while (true) {
                    var is_ctrl = false;
                    var ctrl_tx: probe.Tx = @splat(0);
                    var timeout_ns: i96 = 0;
                    eng.mutex.lockUncancelable(my_io);
                    const maybe_p: ?path.Packet = if (route.popControlPacket()) |cp| blk: {
                        is_ctrl = true;
                        ctrl_tx = route.liveness.tx;
                        timeout_ns = @as(i96, eng.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms;
                        break :blk cp;
                    } else route.popPacket();
                    eng.mutex.unlock(my_io);
                    const pkt = maybe_p orelse break;
                    if (is_ctrl) {
                        eng.mutex.lockUncancelable(my_io);
                        route.confirmLivenessSentLocked(ctrl_tx, std.Io.Clock.awake.now(my_io).nanoseconds, timeout_ns);
                        eng.mutex.unlock(my_io);
                    }
                    const data = pkt.bytes[0..pkt.len];
                    if (probe.isProbe(data)) {
                        self.relay_probes_rx += 1;
                        if (self.recv_key) |rk| {
                            if (probe.verify(data, rk)) |msg| {
                                if (msg.kind == .request) {
                                    var rep: [probe.size]u8 = undefined;
                                    probe.success(&rep, msg.tx, self.send_key.?, self.addr);
                                    eng.mutex.lockUncancelable(my_io);
                                    handleEphemeralProbeLocked(eng, route, &rep, std.Io.Clock.awake.now(my_io).nanoseconds);
                                    eng.mutex.unlock(my_io);
                                }
                            }
                        }
                    } else {
                        _ = self.pair.injectDatagram(data, self.addr) catch {};
                    }
                }
            }
            return rc == 1;
        }
    };

    const Test5Diag = struct {
        io: std.Io,
        l: *ListenerEngine,
        phase: []const u8 = "setup",
        r_a: ?*EphemeralRelayRoute = null,
        r_b: ?*EphemeralRelayRoute = null,
        cli_a: ?*SimCli = null,
        cli_b: ?*SimCli = null,
        pipe: ?*MemPipe = null,
        conn_a: ?*Connection = null,
        conn_b: ?*Connection = null,
        srv_stream: ?*Stream = null,
        wrote_cli: usize = 0,
        got: usize = 0,

        fn dump(self: *@This(), side: []const u8, err: anyerror) void {
            const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            std.debug.print("TEST5_DIAG phase={s} side={s} err={s} now_ns={d}\n", .{ self.phase, side, @errorName(err), now_ns });
            self.l.mutex.lockUncancelable(self.io);
            std.debug.print("TEST5_DIAG listener seq={d} pending={d} conns={d} eph={d} gen={d}\n", .{
                self.l.io_progress_seq,
                self.l.pending.items.len,
                self.l.connections.items.len,
                self.l.ephemeral_routes.items.len,
                self.l.active_relay_gen,
            });
            if (self.r_a) |r| std.debug.print("TEST5_DIAG route_a active={s} reason={s} failed={} relay_failed={} wss={d} count={d} live={s} pending_ctrl={} carrier={} auto={}\n", .{
                @tagName(r.active),         @tagName(r.reason),             r.failed,          r.relay_failed, r.wss_gen, r.count,
                @tagName(r.liveness.phase), r.liveness_pending_pkt != null, r.carrier != null, r.auto != null,
            });
            if (self.r_b) |r| std.debug.print("TEST5_DIAG route_b active={s} reason={s} failed={} relay_failed={} wss={d} count={d} live={s} pending_ctrl={} carrier={} auto={}\n", .{
                @tagName(r.active),         @tagName(r.reason),             r.failed,          r.relay_failed, r.wss_gen, r.count,
                @tagName(r.liveness.phase), r.liveness_pending_pkt != null, r.carrier != null, r.auto != null,
            });
            self.l.mutex.unlock(self.io);
            if (self.cli_a) |cl| std.debug.print("TEST5_DIAG cli_a direct_rx={d} relay_rx={d} pair_rx={} pair_tx={} event_dl={any}\n", .{
                cl.direct_probes_rx, cl.relay_probes_rx, cl.pair.pending_rx, cl.pair.hasPendingTx(), cl.nextEventDeadlineNs(now_ns),
            });
            if (self.cli_b) |cl| std.debug.print("TEST5_DIAG cli_b direct_rx={d} relay_rx={d} pair_rx={} pair_tx={} event_dl={any}\n", .{
                cl.direct_probes_rx, cl.relay_probes_rx, cl.pair.pending_rx, cl.pair.hasPendingTx(), cl.nextEventDeadlineNs(now_ns),
            });
            if (self.pipe) |p| {
                const s2c = p.srv_to_cli.snapshot(self.io);
                const c2s = p.cli_to_srv.snapshot(self.io);
                std.debug.print("TEST5_DIAG pipe s2c(count={d},head={d},pushed={d}) c2s(count={d},head={d},pushed={d}) blackhole={}\n", .{
                    s2c.count, s2c.head, s2c.total_pushed, c2s.count, c2s.head, c2s.total_pushed, p.blackhole.load(.acquire),
                });
            }
            if (self.conn_a) |conn| {
                const ps = conn.pathStatus();
                std.debug.print("TEST5_DIAG conn_a closed={} path={any} term={any}\n", .{
                    conn.isClosed(), ps, if (conn.state) |cs| cs.terminal_err else @as(?anyerror, null),
                });
            }
            if (self.conn_b) |conn| {
                const ps = conn.pathStatus();
                std.debug.print("TEST5_DIAG conn_b closed={} path={any} term={any}\n", .{
                    conn.isClosed(), ps, if (conn.state) |cs| cs.terminal_err else @as(?anyerror, null),
                });
            }
            std.debug.print("TEST5_DIAG stream wrote={d} got={d} srv_stream={}\n", .{ self.wrote_cli, self.got, self.srv_stream != null });
        }
    };

    // Create two isolated ephemeral routes for the SAME PeerId (`dev_peer`) on wss_gen = 1.
    const checks = adaptive.Config{
        .interval_ms = 50,
        .timeout_ms = 50,
        .min_dwell_ms = 50,
        .promote_after = 2,
        .fail_after = 2,
    };
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    l.ephemeral_liveness_quiet_ms = 80;
    l.ephemeral_liveness_timeout_ms = 300;
    const now0 = std.Io.Clock.awake.now(io).nanoseconds;
    const r_a = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 10, 1, logical, now0);
    r_a.ice_checks = checks;
    const r_b = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 20, 1, logical, now0);
    r_b.ice_checks = checks;
    l.mutex.unlock(io);

    var diag = Test5Diag{ .io = io, .l = l, .r_a = r_a, .r_b = r_b };
    var cli_a = try SimCli.init(dev_id, srv_peer, alpn, logical);
    defer cli_a.deinit();
    var cli_b = try SimCli.init(dev_id, srv_peer, alpn, logical);
    defer cli_b.deinit();
    diag.cli_a = &cli_a;
    diag.cli_b = &cli_b;

    const waitProgress = struct {
        fn call(
            my_io: std.Io,
            my_l: *ListenerEngine,
            seq_before: u64,
            overall_dl: i96,
            c1: ?*SimCli,
            c2: ?*SimCli,
        ) !void {
            const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
            if (now_ns >= overall_dl) return error.DeadlineExceeded;
            var wake_dl = overall_dl;
            if (c1) |cl| {
                if (cl.nextEventDeadlineNs(now_ns)) |dl| wake_dl = @min(wake_dl, dl);
            }
            if (c2) |cl| {
                if (cl.nextEventDeadlineNs(now_ns)) |dl| wake_dl = @min(wake_dl, dl);
            }
            const timed_out = try testWaitListenerProgressUntil(my_io, my_l, seq_before, wake_dl);
            if (timed_out and std.Io.Clock.awake.now(my_io).nanoseconds >= overall_dl) return error.DeadlineExceeded;
            if (std.Io.Clock.awake.now(my_io).nanoseconds >= overall_dl) return error.DeadlineExceeded;
        }
    }.call;

    var a_done = false;
    var b_done = false;
    const hs_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    diag.phase = "handshake(a_done&&b_done)";
    while (!a_done or !b_done) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        if (!a_done) a_done = cli_a.pump(l, r_a, io, true);
        if (!b_done) b_done = cli_b.pump(l, r_b, io, true);
        if (a_done and b_done) break;
        waitProgress(io, l, seq_before, hs_dl, &cli_a, &cli_b) catch |err| {
            diag.dump("waitProgress", err);
            return err;
        };
    }
    try std.testing.expect(a_done and b_done);

    diag.phase = "accept_c1";
    var c1 = srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 }) catch |err| {
        diag.dump("accept_c1", err);
        return err;
    };
    defer c1.close();
    diag.phase = "accept_c2";
    var c2 = srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 }) catch |err| {
        diag.dump("accept_c2", err);
        return err;
    };
    defer c2.close();
    const conn_a = if (c1.state.?.ephemeral_route == r_a) &c1 else &c2;
    const conn_b = if (c1.state.?.ephemeral_route == r_b) &c1 else &c2;
    diag.conn_a = conn_a;
    diag.conn_b = conn_b;
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r_a), conn_a.state.?.ephemeral_route);
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r_b), conn_b.state.?.ephemeral_route);

    // 1. Cross-key rejection test: install direct pipe ONLY on `r_a`, inject a probe signed by `cli_b`'s keys
    //    into `r_a`'s direct carrier -> `r_a` MUST ignore it (zero replies, stays `.relay`)!
    var pipe_a = MemPipe{ .io = io };
    diag.pipe = &pipe_a;
    cli_a.pipe = &pipe_a;
    l.mutex.lockUncancelable(io);
    r_a.carrier = pipe_a.serverCarrier();
    r_a.auto = .{ .config = checks };
    l.mutex.unlock(io);

    {
        const forged_tx: probe.Tx = @splat(0x77);
        var forged_req: [probe.size]u8 = undefined;
        probe.request(&forged_req, forged_tx, cli_b.send_key.?);
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        diag.phase = "cross_key_fence";
        pipe_a.cli_to_srv.push(io, &forged_req);
        l.reactor_wake.signal();
        // Deterministically fence one Reactor ingress turn that drains `r_a`'s direct carrier.
        testWaitListenerProgress(io, l, seq_before, std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s) catch |err| {
            diag.dump("cross_key_wait", err);
            return err;
        };
        // `r_a` MUST NOT reply to `cli_b`'s probe (zero cross-instance key reuse).
        var tmp: [2048]u8 = undefined;
        while (pipe_a.srv_to_cli.pop(io, &tmp)) |n| {
            if (probe.isProbe(tmp[0..n])) {
                if (probe.verify(tmp[0..n], cli_b.recv_key.?)) |m| {
                    try std.testing.expect(!std.crypto.timing_safe.eql(probe.Tx, m.tx, forged_tx));
                }
            }
        }
    }

    // 2. Drive `r_a` direct probes to promotion while `r_b` stays on `.relay`!
    const promote_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    diag.phase = "promote(conn_a.direct)";
    while (conn_a.pathStatus().?.active != .direct) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        _ = cli_a.pump(l, r_a, io, true);
        _ = cli_b.pump(l, r_b, io, true);
        if (conn_a.pathStatus().?.active == .direct) break;
        waitProgress(io, l, seq_before, promote_dl, &cli_a, &cli_b) catch |err| {
            diag.dump("promote_wait", err);
            return err;
        };
    }
    const st_a = conn_a.pathStatus().?;
    const st_b = conn_b.pathStatus().?;
    try std.testing.expectEqual(path.Kind.direct, st_a.active);
    try std.testing.expectEqual(adaptive.Reason.direct_validated, st_a.reason);
    try std.testing.expectEqual(@as(u64, 1), st_a.switches);
    try std.testing.expectEqual(path.Kind.relay, st_b.active);
    try std.testing.expectEqual(@as(u64, 0), st_b.switches);
    try std.testing.expect(cli_a.direct_probes_rx >= 2);

    // 3. Switch `cli_a` outgoing to direct and verify Relay liveness probes ONLY run on `r_b`,
    //    NEVER on `r_a` while `r_a` is `.direct`!
    cli_a.use_direct = true;
    const a_relay_probes_before = cli_a.relay_probes_rx;
    const b_relay_probes_before = cli_b.relay_probes_rx;
    const probe_sep_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    diag.phase = "probe_separation(b_relay_probe,a_no_relay_probe)";
    while (cli_b.relay_probes_rx <= b_relay_probes_before and cli_a.relay_probes_rx == a_relay_probes_before) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        _ = cli_a.pump(l, r_a, io, true);
        _ = cli_b.pump(l, r_b, io, true);
        if (cli_b.relay_probes_rx > b_relay_probes_before or cli_a.relay_probes_rx != a_relay_probes_before) break;
        waitProgress(io, l, seq_before, probe_sep_dl, &cli_a, &cli_b) catch |err| {
            diag.dump("probe_separation_wait", err);
            return err;
        };
    }
    try std.testing.expectEqual(a_relay_probes_before, cli_a.relay_probes_rx);
    try std.testing.expect(cli_b.relay_probes_rx > b_relay_probes_before);

    // 4. Relay WSS disconnect (`markRelayLost`):
    //    - `r_b` (`.relay`) MUST close immediately with ConnectionLost and be removed.
    //    - `r_a` (validated `.direct`) MUST SURVIVE with `relay_failed = true`, `wss_gen = 0`,
    //      `control_reserved_bytes = 0`, and continue exchanging QUIC stream data over `pipe_a`!
    var dummy_session = RelaySession{
        .role = .listener,
        .listener = l,
    };
    markRelayLost(st, &dummy_session, error.ConnectionLost, false);

    try std.testing.expect(conn_b.isClosed());
    try std.testing.expect(!conn_a.isClosed());
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 1), l.ephemeral_routes.items.len);
        try std.testing.expectEqual(r_a, l.ephemeral_routes.items[0]);
        try std.testing.expect(r_a.relay_failed);
        try std.testing.expectEqual(@as(u64, 0), r_a.wss_gen);
        try std.testing.expectEqual(@as(usize, 0), r_a.control_reserved_bytes);
    }

    // Simulate Relay restart (`active_relay_gen = 2`): old `r_a` MUST NOT match gen 2,
    // and creating `(dev_peer, route_id = 10, wss_gen = 2)` creates a brand-new distinct route!
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        l.active_relay_gen = 2;
        try std.testing.expect(findExistingEphemeralRouteLocked(l, dev_peer, 10, 2) == null);
        const r_a_gen2 = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 10, 2, logical, std.Io.Clock.awake.now(io).nanoseconds);
        try std.testing.expect(r_a_gen2 != r_a);
        // Clean up `r_a_gen2` before checking final budget later.
        r_a_gen2.failed = true;
    }

    // Exchange real QUIC stream data on surviving direct `conn_a` while Relay is down / restarted!
    const cli_stream = c.SSL_new_stream(cli_a.ssl, c.SSL_STREAM_FLAG_NO_BLOCK) orelse return error.OpenSslError;
    defer c.SSL_free(cli_stream);
    const payload = "direct-survives-wss-loss!";
    var wrote_cli: usize = 0;
    const write_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    diag.phase = "write_direct_stream";
    while (wrote_cli < payload.len) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        if (wrote_cli == 0) {
            var w: usize = 0;
            if (c.SSL_write_ex(cli_stream, payload.ptr, payload.len, &w) == 1) wrote_cli = w;
            diag.wrote_cli = wrote_cli;
        }
        _ = cli_a.pump(l, r_a, io, false);
        if (wrote_cli == payload.len) break;
        waitProgress(io, l, seq_before, write_dl, &cli_a, null) catch |err| {
            diag.dump("write_wait", err);
            return err;
        };
    }
    try std.testing.expectEqual(payload.len, wrote_cli);
    diag.phase = "accept_srv_stream";
    var srv_stream = conn_a.acceptStreamWithOptions(.{ .timeout_ms = 2000 }) catch |err| {
        diag.dump("accept_srv_stream", err);
        return err;
    };
    defer srv_stream.close();
    diag.srv_stream = &srv_stream;
    var rbuf: [64]u8 = undefined;
    var got: usize = 0;
    const read_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    diag.phase = "read_direct_stream";
    while (got < payload.len) {
        diag.got = got;
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        _ = cli_a.pump(l, r_a, io, false);
        if (try testStreamPendingAtLeast(st, &srv_stream, payload.len - got)) {
            diag.phase = "read_stream_chunk";
            got += srv_stream.readWithOptions(rbuf[got..], .{ .timeout_ms = 1000 }) catch |err| {
                diag.got = got;
                diag.dump("read_stream", err);
                return err;
            };
            diag.got = got;
            diag.phase = "read_direct_stream";
            continue;
        }
        waitProgress(io, l, seq_before, read_dl, &cli_a, null) catch |err| {
            diag.dump("read_wait", err);
            return err;
        };
    }
    try std.testing.expectEqualStrings(payload, rbuf[0..got]);

    // 5. Break direct carrier (`pipe_a.blackhole = true`) while `r_a.relay_failed == true`:
    //    `r_a` MUST hit `.fallback`, terminate `conn_a` with `error.ConnectionLost` (NO replay
    //    onto gen-2 Relay!), reap `r_a`, and refund all timers & queue budget to 0!
    pipe_a.blackhole.store(true, .release);
    const close_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    diag.phase = "fallback_close(conn_a.isClosed)";
    while (!conn_a.isClosed()) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);
        if (conn_a.isClosed()) break;
        testWaitListenerProgress(io, l, seq_before, close_dl) catch |err| {
            diag.dump("fallback_close_wait", err);
            return err;
        };
    }
    try std.testing.expect(conn_a.isClosed());
    try std.testing.expectEqual(@as(?anyerror, error.ConnectionLost), conn_a.state.?.terminal_err);

    // Wait via Reactor progress for `tickEphemeralRoutesLocked` to reap both `r_a` and `r_a_gen2`.
    const reap_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    diag.phase = "reap_routes(rem==0)";
    while (true) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        const rem = l.ephemeral_routes.items.len;
        l.mutex.unlock(io);
        if (rem == 0) break;
        testWaitListenerProgress(io, l, seq_before, reap_dl) catch |err| {
            diag.dump("reap_wait", err);
            return err;
        };
    }
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 0), l.ephemeral_routes.items.len);
    }
    try std.testing.expectEqual(@as(usize, 0), st.tracker.snapshot().queued_bytes);
    try std.testing.expectEqual(@as(u32, 0), st.tracker.snapshot().active_timers);
}

test "ephemeral ICE real libjuice: Stage 4B multi-conn policy, dynamic registerProtocol detach, single-side networkChanged renegotiation, and revokePeer isolation" {
    if (!ice.enabled) return error.SkipZigTest;
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xF1));
    const dev_id = try Identity.fromSeed(@splat(0xF2));
    const other_id = try Identity.fromSeed(@splat(0xF3));
    const alpn_main = "/octoii/eph-ice-main/1";
    const alpn_alt = "/octoii/eph-ice-alt/1";

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 12, .max_connections = 12, .max_timers = 32 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn_main, .{ .admission_fn = AdmitAll.admit, .allow_direct_ice = true });
    try srv_ep.registerProtocol(alpn_alt, .{ .admission_fn = AdmitAll.admit, .allow_direct_ice = true });

    var cli_a_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = dev_id,
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer cli_a_ep.deinit();
    var cli_b_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = dev_id,
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer cli_b_ep.deinit();
    var cli_u_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = other_id,
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer cli_u_ep.deinit();

    // Event-driven path-status waits via HostWaker (coalesced status wakeups);
    // no fixed-interval polling for ICE promotion/fallback/negotiation.
    var wake_gate = TestWakeGate{ .io = io };
    try srv_ep.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer srv_ep.setHostWaker(null) catch {};
    try cli_a_ep.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer cli_a_ep.setHostWaker(null) catch {};
    try cli_b_ep.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer cli_b_ep.setHostWaker(null) catch {};
    try cli_u_ep.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer cli_u_ep.setHostWaker(null) catch {};

    const StatusWaiter = struct {
        io: std.Io,
        gate: *TestWakeGate,
        eps: []const *Endpoint,

        fn wait(self: *@This(), pred: *const fn (*const anyopaque) bool, ctx: *const anyopaque, dl_ns: i96) !void {
            var events: [32]endpoint.EndpointEvent = undefined;
            while (!pred(ctx)) {
                self.gate.ev.reset();
                for (self.eps) |ep| _ = ep.drainEvents(&events);
                var armed = true;
                for (self.eps) |ep| {
                    if (!ep.rearmHostWaker()) armed = false;
                }
                if (pred(ctx)) return;
                const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                if (now_ns >= dl_ns) return error.DeadlineExceeded;
                if (!armed) continue;
                const rem_ns: u64 = @intCast(dl_ns - now_ns);
                self.gate.ev.waitTimeout(self.io, .{ .duration = .{ .raw = .fromNanoseconds(rem_ns), .clock = .awake } }) catch |err| switch (err) {
                    error.Timeout => return error.DeadlineExceeded,
                    error.Canceled => return error.Canceled,
                };
            }
        }
    };
    const PathExpect = struct {
        c: ?*const Connection = null,
        s: ?*const Connection = null,
        want_c: ?path.Kind = null,
        want_s: ?path.Kind = null,
        want_s_reason: ?adaptive.Reason = null,
    };
    const PathCheck = struct {
        items: []const PathExpect,
        fn ok(raw: *const anyopaque) bool {
            const self: *const @This() = @ptrCast(@alignCast(raw));
            for (self.items) |item| {
                if (item.c) |conn| {
                    if (item.want_c) |want| {
                        const st = conn.pathStatus() orelse return false;
                        if (st.active != want) return false;
                    }
                }
                if (item.s) |conn| {
                    const st = conn.pathStatus() orelse return false;
                    if (item.want_s) |want| {
                        if (st.active != want) return false;
                    }
                    if (item.want_s_reason) |reason| {
                        if (st.reason != reason) return false;
                    }
                }
            }
            return true;
        }
    };
    const waker_eps = [_]*Endpoint{ &srv_ep, &cli_a_ep, &cli_b_ep, &cli_u_ep };
    var status_waiter = StatusWaiter{ .io = io, .gate = &wake_gate, .eps = &waker_eps };

    const srv_peer = srv_id.peerId();
    const dev_peer = dev_id.peerId();
    const u_peer = other_id.peerId();
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(47222) };
    const checks = adaptive.Config{
        .interval_ms = 60,
        .timeout_ms = 60,
        .min_dwell_ms = 60,
        .promote_after = 2,
        .fail_after = 2,
    };

    // Wire synthetic in-memory Relay routes on client endpoints + server ephemeral routes (no external relay needed).
    const st_srv = srv_ep.state.?;
    const l = st_srv.listener.?;
    const cl_a = try ensureClientEngine(cli_a_ep.state.?, .ip4);
    const cl_b = try ensureClientEngine(cli_b_ep.state.?, .ip4);
    const cl_u = try ensureClientEngine(cli_u_ep.state.?, .ip4);

    var route_a = path.Route{
        .logical = logical,
        .peer = srv_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .ice_checks = checks,
        .ice_policy = path.IcePolicy.loopback(.ip4),
        .tracker = &cli_a_ep.state.?.tracker,
    };
    var route_b = path.Route{
        .logical = logical,
        .peer = srv_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .ice_checks = checks,
        .ice_policy = path.IcePolicy.loopback(.ip4),
        .tracker = &cli_b_ep.state.?.tracker,
    };
    var route_u = path.Route{
        .logical = logical,
        .peer = srv_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .ice_checks = checks,
        .ice_policy = path.IcePolicy.loopback(.ip4),
        .tracker = &cli_u_ep.state.?.tracker,
    };
    var ptrs_a = [_]*path.Route{&route_a};
    var ptrs_b = [_]*path.Route{&route_b};
    var ptrs_u = [_]*path.Route{&route_u};

    var sess_a = RelaySession{ .role = .dialer, .client = cl_a, .client_routes = &ptrs_a };
    var sess_b = RelaySession{ .role = .dialer, .client = cl_b, .client_routes = &ptrs_b };
    var sess_u = RelaySession{ .role = .dialer, .client = cl_u, .client_routes = &ptrs_u };
    var sess_srv = RelaySession{ .role = .listener, .listener = l };

    cl_a.mutex.lockUncancelable(io);
    cl_a.port.routes = &ptrs_a;
    cl_a.port.strict_routes = true;
    cl_a.mutex.unlock(io);
    cl_b.mutex.lockUncancelable(io);
    cl_b.port.routes = &ptrs_b;
    cl_b.port.strict_routes = true;
    cl_b.mutex.unlock(io);
    cl_u.mutex.lockUncancelable(io);
    cl_u.port.routes = &ptrs_u;
    cl_u.port.strict_routes = true;
    cl_u.mutex.unlock(io);

    cli_a_ep.state.?.relay_session = &sess_a;
    cli_b_ep.state.?.relay_session = &sess_b;
    cli_u_ep.state.?.relay_session = &sess_u;
    st_srv.relay_session = &sess_srv;
    defer {
        // Detach stack-local mock sessions before Endpoint.deinit frees heap RelaySessions!
        inline for (.{
            .{ cli_a_ep.state.?, cl_a, &route_a },
            .{ cli_b_ep.state.?, cl_b, &route_b },
            .{ cli_u_ep.state.?, cl_u, &route_u },
        }) |tup| {
            tup[0].relay_session = null;
            tup[1].mutex.lockUncancelable(io);
            tup[0].detachRouteIceLocked(tup[2], .address_changed);
            tup[2].stopProbing();
            tup[2].clear();
            tup[1].port.routes = &.{};
            tup[1].port.strict_routes = false;
            tup[1].mutex.unlock(io);
            tup[0].drainIce();
        }
        st_srv.relay_session = null;
    }

    const now0 = std.Io.Clock.awake.now(io).nanoseconds;
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const r_a = try findOrCreateEphemeralRouteLocked(st_srv, l, dev_peer, 1, 1, logical, now0);
    r_a.ice_checks = checks;
    r_a.ice_policy = path.IcePolicy.loopback(.ip4);
    r_a.retain();
    const r_b = try findOrCreateEphemeralRouteLocked(st_srv, l, dev_peer, 2, 1, logical, now0);
    r_b.ice_checks = checks;
    r_b.ice_policy = path.IcePolicy.loopback(.ip4);
    r_b.retain();
    const r_u = try findOrCreateEphemeralRouteLocked(st_srv, l, u_peer, 3, 1, logical, now0);
    r_u.ice_checks = checks;
    r_u.ice_policy = path.IcePolicy.loopback(.ip4);
    r_u.retain();
    l.mutex.unlock(io);
    defer {
        r_a.release();
        r_b.release();
        r_u.release();
    }

    try cli_a_ep.enrollPeer(srv_peer, &.{.{ .address = logical }});
    try cli_b_ep.enrollPeer(srv_peer, &.{.{ .address = logical }});
    try cli_u_ep.enrollPeer(srv_peer, &.{.{ .address = logical }});

    // Background in-memory relay bridge forwarding packets between (cl_a <-> r_a), (cl_b <-> r_b), (cl_u <-> r_u).
    // Wired to production relay wake hooks so idle forwarding blocks on a kernel wake descriptor
    // (zero fixed-interval polling sleeps).
    var bridge_wake = try wake.WakeSignal.init();
    defer bridge_wake.deinit();
    st_srv.relay_wake_sig.store(&bridge_wake, .release);
    cl_a.port.relay_wake.store(&bridge_wake, .release);
    cl_b.port.relay_wake.store(&bridge_wake, .release);
    cl_u.port.relay_wake.store(&bridge_wake, .release);
    var stop_bridge = std.atomic.Value(bool).init(false);
    const Bridge = struct {
        io: std.Io,
        stop: *std.atomic.Value(bool),
        wake_sig: *wake.WakeSignal,
        l: *ListenerEngine,
        links: [3]struct { cl: *ClientEngine, cr: *path.Route, r: *EphemeralRelayRoute },

        fn run(self: *@This()) void {
            while (!self.stop.load(.acquire)) {
                var moved = false;
                for (self.links) |link| {
                    // Client -> Server
                    while (true) {
                        link.cl.mutex.lockUncancelable(self.io);
                        const mp = link.cr.popControl() orelse link.cr.pop();
                        link.cl.mutex.unlock(self.io);
                        const pkt = mp orelse break;
                        moved = true;
                        self.l.mutex.lockUncancelable(self.io);
                        if (link.r.receiveRelay()) {
                            _ = link.r.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], link.r.logical) catch {};
                            self.l.cond.broadcast(self.io);
                            self.l.reactor_wake.signal();
                        }
                        self.l.mutex.unlock(self.io);
                    }
                    // Server -> Client
                    while (true) {
                        self.l.mutex.lockUncancelable(self.io);
                        const mp = link.r.popPacket();
                        self.l.mutex.unlock(self.io);
                        const pkt = mp orelse break;
                        moved = true;
                        link.cl.mutex.lockUncancelable(self.io);
                        if (link.cr.receiveRelay()) {
                            _ = link.cl.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], link.cr.logical) catch {};
                            link.cl.cond.broadcast(self.io);
                            link.cl.reactor_wake.signal();
                        }
                        link.cl.mutex.unlock(self.io);
                    }
                }
                if (!moved and !self.stop.load(.acquire)) {
                    _ = self.wake_sig.waitControl(self.io, 4000);
                }
            }
        }
    };
    var bridge = Bridge{
        .io = io,
        .stop = &stop_bridge,
        .wake_sig = &bridge_wake,
        .l = l,
        .links = .{
            .{ .cl = cl_a, .cr = &route_a, .r = r_a },
            .{ .cl = cl_b, .cr = &route_b, .r = r_b },
            .{ .cl = cl_u, .cr = &route_u, .r = r_u },
        },
    };
    var bg_group: std.Io.Group = .init;
    try bg_group.concurrent(io, Bridge.run, .{&bridge});
    defer {
        // Detach wake hooks and quiesce both Reactors before stopping/joining the bridge
        // and closing `bridge_wake` (prevents post-deinit signals).
        st_srv.relay_wake_sig.store(null, .release);
        cl_a.port.relay_wake.store(null, .release);
        cl_b.port.relay_wake.store(null, .release);
        cl_u.port.relay_wake.store(null, .release);
        testReactorFullTurnBarrier(cli_a_ep.state.?) catch {};
        testReactorFullTurnBarrier(cli_b_ep.state.?) catch {};
        testReactorFullTurnBarrier(cli_u_ep.state.?) catch {};
        stop_bridge.store(true, .release);
        bridge_wake.signal();
        bg_group.await(io) catch {};
    }

    // Connect A (`alpn_main`), B (`alpn_alt` — proves sibling ephemeral routes can use different ALPNs!), and U (`alpn_main`).
    var c_a = try cli_a_ep.connectWithOptions(srv_peer, alpn_main, .{ .timeout_ms = 4000 });
    defer c_a.close();
    var s_a = try srv_ep.acceptConnectionWithOptions(alpn_main, .{ .timeout_ms = 4000 });
    defer s_a.close();
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r_a), s_a.state.?.ephemeral_route);

    var c_b = try cli_b_ep.connectWithOptions(srv_peer, alpn_alt, .{ .timeout_ms = 4000 });
    defer c_b.close();
    var s_b = try srv_ep.acceptConnectionWithOptions(alpn_alt, .{ .timeout_ms = 4000 });
    defer s_b.close();
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r_b), s_b.state.?.ephemeral_route);

    var c_u = try cli_u_ep.connectWithOptions(srv_peer, alpn_main, .{ .timeout_ms = 4000 });
    defer c_u.close();
    var s_u = try srv_ep.acceptConnectionWithOptions(alpn_main, .{ .timeout_ms = 4000 });
    defer s_u.close();

    // Stage 4B rule on SAME ephemeral route `r_a`:
    // - Mismatched ALPN (`alpn_alt`) on `cli_a_ep` is rejected with `ProtocolMismatch`!
    try std.testing.expectError(error.ProtocolMismatch, cli_a_ep.connectWithOptions(srv_peer, alpn_alt, .{ .timeout_ms = 1000 }));
    // - Same ALPN (`alpn_main`) bulk connection on `cli_a_ep` shares `r_a`!
    var c_a_bulk = try cli_a_ep.connectWithOptions(srv_peer, alpn_main, .{ .timeout_ms = 4000 });
    defer c_a_bulk.close();
    var s_a_bulk = try srv_ep.acceptConnectionWithOptions(alpn_main, .{ .timeout_ms = 4000 });
    defer s_a_bulk.close();
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r_a), s_a_bulk.state.?.ephemeral_route);

    // Helper to run real `negotiateIce` concurrently on both sides.
    const negPair = struct {
        fn run(my_io: std.Io, client_c: *Connection, server_c: *Connection) !void {
            var cs = try client_c.openStream();
            defer cs.close();
            var srv_err: ?anyerror = null;
            var grp: std.Io.Group = .init;
            try grp.concurrent(my_io, struct {
                fn go(sc: *Connection, out: *?anyerror) void {
                    var ss = sc.acceptStreamWithOptions(.{ .timeout_ms = 4000 }) catch |e| {
                        out.* = e;
                        return;
                    };
                    defer ss.close();
                    sc.negotiateIce(&ss, .{ .timeout_ms = 4000 }) catch |e| {
                        out.* = e;
                    };
                }
            }.go, .{ server_c, &srv_err });
            const cli_res = client_c.negotiateIce(&cs, .{ .timeout_ms = 4000 });
            grp.await(my_io) catch {};
            try cli_res;
            if (srv_err) |e| return e;
        }
    }.run;

    // 1. Real libjuice ICE negotiation on A (both sides promote to `.direct`), while B stays `.relay`!
    try negPair(io, &c_a, &s_a);
    {
        const expects = [_]PathExpect{.{ .c = &c_a, .s = &s_a, .want_c = .direct, .want_s = .direct }};
        var check = PathCheck{ .items = &expects };
        try status_waiter.wait(PathCheck.ok, &check, std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s);
    }
    try std.testing.expectEqual(path.Kind.direct, c_a.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, s_a.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, s_a_bulk.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.relay, s_b.pathStatus().?.active);

    // 2. Dynamic `registerProtocol(alpn_main, .{ .allow_direct_ice = false })` atomically detaches
    //    `r_a`'s ICE back to `.relay` without closing `s_a` or `s_a_bulk`!
    try srv_ep.registerProtocol(alpn_main, .{ .admission_fn = AdmitAll.admit, .allow_direct_ice = false });
    try std.testing.expectEqual(path.Kind.relay, s_a.pathStatus().?.active);
    try std.testing.expect(!s_a.isClosed());
    try std.testing.expect(!s_a_bulk.isClosed());

    // Wait for client A to also observe direct timeout fallback to `.relay`.
    {
        const expects = [_]PathExpect{.{ .c = &c_a, .want_c = .relay }};
        var check = PathCheck{ .items = &expects };
        try status_waiter.wait(PathCheck.ok, &check, std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s);
    }
    try std.testing.expectEqual(path.Kind.relay, c_a.pathStatus().?.active);

    // Re-enable `allow_direct_ice = true`, negotiate ICE on BOTH A and B simultaneously!
    try srv_ep.registerProtocol(alpn_main, .{ .admission_fn = AdmitAll.admit, .allow_direct_ice = true });
    try negPair(io, &c_a, &s_a);
    try negPair(io, &c_b, &s_b);
    {
        const expects = [_]PathExpect{
            .{ .c = &c_a, .s = &s_a, .want_c = .direct, .want_s = .direct },
            .{ .c = &c_b, .s = &s_b, .want_c = .direct, .want_s = .direct },
        };
        var check = PathCheck{ .items = &expects };
        try status_waiter.wait(PathCheck.ok, &check, std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s);
    }
    try std.testing.expectEqual(path.Kind.direct, s_a.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, s_b.pathStatus().?.active);

    // 3. Single-side `cli_a_ep.networkChanged()` ONLY:
    //    - A falls back to `.relay` on BOTH ends (`s_a` via `.direct_timeout`) while B stays `.direct`!
    //    - Fresh stream `negotiateIce` on A replaces timed-out agent on `r_a` and promotes back to `.direct`!
    cli_a_ep.networkChanged();
    try std.testing.expectEqual(path.Kind.relay, c_a.pathStatus().?.active);
    {
        const expects = [_]PathExpect{.{ .s = &s_a, .want_s = .relay, .want_s_reason = .direct_timeout }};
        var check = PathCheck{ .items = &expects };
        try status_waiter.wait(PathCheck.ok, &check, std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s);
    }
    try std.testing.expectEqual(path.Kind.relay, s_a.pathStatus().?.active);
    try std.testing.expectEqual(adaptive.Reason.direct_timeout, s_a.pathStatus().?.reason);
    try std.testing.expectEqual(path.Kind.direct, s_b.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, c_b.pathStatus().?.active);

    try negPair(io, &c_a, &s_a);
    {
        const expects = [_]PathExpect{.{ .c = &c_a, .s = &s_a, .want_c = .direct, .want_s = .direct }};
        var check = PathCheck{ .items = &expects };
        try status_waiter.wait(PathCheck.ok, &check, std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s);
    }
    try std.testing.expectEqual(path.Kind.direct, c_a.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, s_a.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, s_b.pathStatus().?.active);

    // 4. `srv_ep.revokePeer(dev_peer)` tears down ALL `dev_peer` ephemeral routes (A primary, A bulk, B)
    //    and detaches their ICE agents, while unrelated `u_peer` stays alive and unaffected!
    try srv_ep.revokePeer(dev_peer);
    try std.testing.expect(s_a.isClosed());
    try std.testing.expect(s_a_bulk.isClosed());
    try std.testing.expect(s_b.isClosed());
    try std.testing.expect(!s_u.isClosed());
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 1), l.ephemeral_routes.items.len);
        try std.testing.expectEqual(r_u, l.ephemeral_routes.items[0]);
    }

    // Close U and verify clean zero-timer / zero-queue teardown.
    c_u.close();
    s_u.close();
    {
        l.mutex.lockUncancelable(io);
        r_u.failed = true;
        l.reactor_wake.signal();
        l.mutex.unlock(io);
    }
    const reap_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        const rem = l.ephemeral_routes.items.len;
        l.mutex.unlock(io);
        if (rem == 0) break;
        try testWaitListenerProgress(io, l, seq_before, reap_dl);
    }
    try std.testing.expectEqual(@as(u32, 0), st_srv.tracker.snapshot().active_timers);
    try std.testing.expectEqual(@as(usize, 0), st_srv.tracker.snapshot().queued_bytes);
}

test "octoii-relay.v1 dialer 0x04(target, 0) fences direct_relay_lost on active direct, terminates with ConnectionLost on direct failure without gen-2 replay, and ignores stale-gen 0x04" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xB1));
    const cli_id = try Identity.fromSeed(@splat(0xB2));
    const alpn = "/octoii/dialer-04/1";

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer cli_ep.deinit();

    var wake_gate = TestWakeGate{ .io = io };
    try srv_ep.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer srv_ep.setHostWaker(null) catch {};
    try cli_ep.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer cli_ep.setHostWaker(null) catch {};
    const waker_eps = [_]*Endpoint{ &srv_ep, &cli_ep };

    const srv_peer = srv_id.peerId();
    const cli_peer = cli_id.peerId();
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(47333) };
    const checks = adaptive.Config{
        .interval_ms = 50,
        .timeout_ms = 50,
        .min_dwell_ms = 50,
        .promote_after = 2,
        .fail_after = 2,
    };

    const st_srv = srv_ep.state.?;
    const l = st_srv.listener.?;
    const st_cli = cli_ep.state.?;
    const cl = try ensureClientEngine(st_cli, .ip4);

    const BiPipe = struct {
        const Slot = struct { buf: [2048]u8 = undefined, len: usize = 0 };
        const Q = struct {
            mu: std.Io.Mutex = .init,
            items: [32]Slot = undefined,
            head: usize = 0,
            count: usize = 0,
            fn push(self: *@This(), my_io: std.Io, data: []const u8) void {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                if (data.len == 0 or data.len > 2048 or self.count == self.items.len) return;
                const s = &self.items[(self.head + self.count) % self.items.len];
                @memcpy(s.buf[0..data.len], data);
                s.len = data.len;
                self.count += 1;
            }
            fn pop(self: *@This(), my_io: std.Io, out: []u8) ?usize {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                if (self.count == 0) return null;
                const s = &self.items[self.head];
                self.head = (self.head + 1) % self.items.len;
                self.count -= 1;
                @memcpy(out[0..s.len], s.buf[0..s.len]);
                return s.len;
            }
        };
        io: std.Io,
        c2s: Q = .{},
        s2c: Q = .{},
        blackhole: std.atomic.Value(bool) = .init(false),
        fn cliSend(raw: *anyopaque, data: []const u8) bool {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (self.blackhole.load(.acquire)) return true;
            self.c2s.push(self.io, data);
            return true;
        }
        fn cliRecv(raw: *anyopaque, out: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            return self.s2c.pop(self.io, out);
        }
        fn srvSend(raw: *anyopaque, data: []const u8) bool {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (self.blackhole.load(.acquire)) return true;
            self.s2c.push(self.io, data);
            return true;
        }
        fn srvRecv(raw: *anyopaque, out: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            return self.c2s.pop(self.io, out);
        }
    };
    var pipe = BiPipe{ .io = io };

    var cr = path.Route{
        .logical = logical,
        .peer = srv_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .wss_gen = 1,
        .ice_checks = checks,
        .tracker = &st_cli.tracker,
    };
    var cr_ptrs = [_]*path.Route{&cr};
    var cli_slots = [_]RelayPeerSlot{.{
        .peer = srv_peer,
        .initial = .relay,
        .client_route = &cr,
    }};
    var cli_sess = RelaySession{
        .role = .dialer,
        .client = cl,
        .client_routes = &cr_ptrs,
        .peers = &cli_slots,
    };
    cl.mutex.lockUncancelable(io);
    cl.port.routes = &cr_ptrs;
    cl.port.strict_routes = true;
    cl.mutex.unlock(io);
    st_cli.relay_session = &cli_sess;
    defer {
        st_cli.relay_session = null;
        cl.mutex.lockUncancelable(io);
        cr.stopProbing();
        cr.clear();
        cl.port.routes = &.{};
        cl.port.strict_routes = false;
        cl.mutex.unlock(io);
    }

    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const r = try findOrCreateEphemeralRouteLocked(st_srv, l, cli_peer, 77, 1, logical, std.Io.Clock.awake.now(io).nanoseconds);
    r.ice_checks = checks;
    r.retain();
    l.mutex.unlock(io);
    defer r.release();

    try cli_ep.enrollPeer(srv_peer, &.{.{ .address = logical }});

    var bridge_wake = try wake.WakeSignal.init();
    defer bridge_wake.deinit();
    st_srv.relay_wake_sig.store(&bridge_wake, .release);
    cl.port.relay_wake.store(&bridge_wake, .release);
    var stop_bridge = std.atomic.Value(bool).init(false);
    var active_r = std.atomic.Value(*EphemeralRelayRoute).init(r);
    var relay_c2s_sent = std.atomic.Value(usize).init(0);
    const Bridge = struct {
        io: std.Io,
        stop: *std.atomic.Value(bool),
        wake_sig: *wake.WakeSignal,
        cl: *ClientEngine,
        cr: *path.Route,
        l: *ListenerEngine,
        active_r: *std.atomic.Value(*EphemeralRelayRoute),
        c2s_count: *std.atomic.Value(usize),

        fn run(self: *@This()) void {
            while (!self.stop.load(.acquire)) {
                var moved = false;
                const cur_r = self.active_r.load(.acquire);
                while (true) {
                    self.cl.mutex.lockUncancelable(self.io);
                    const mp = self.cr.popControl() orelse self.cr.pop();
                    self.cl.mutex.unlock(self.io);
                    const pkt = mp orelse break;
                    moved = true;
                    _ = self.c2s_count.fetchAdd(1, .acq_rel);
                    self.l.mutex.lockUncancelable(self.io);
                    if (cur_r.receiveRelay()) {
                        _ = cur_r.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], cur_r.logical) catch {};
                        self.l.cond.broadcast(self.io);
                        self.l.reactor_wake.signal();
                    }
                    self.l.mutex.unlock(self.io);
                }
                while (true) {
                    self.l.mutex.lockUncancelable(self.io);
                    const mp = cur_r.popPacket();
                    self.l.mutex.unlock(self.io);
                    const pkt = mp orelse break;
                    moved = true;
                    self.cl.mutex.lockUncancelable(self.io);
                    if (self.cr.receiveRelay()) {
                        _ = self.cl.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], self.cr.logical) catch {};
                        self.cl.cond.broadcast(self.io);
                        self.cl.reactor_wake.signal();
                    }
                    self.cl.mutex.unlock(self.io);
                }
                if (!moved and !self.stop.load(.acquire)) {
                    _ = self.wake_sig.waitControl(self.io, 4000);
                }
            }
        }
    };
    var bridge = Bridge{ .io = io, .stop = &stop_bridge, .wake_sig = &bridge_wake, .cl = cl, .cr = &cr, .l = l, .active_r = &active_r, .c2s_count = &relay_c2s_sent };
    var bg: std.Io.Group = .init;
    try bg.concurrent(io, Bridge.run, .{&bridge});
    defer {
        st_srv.relay_wake_sig.store(null, .release);
        cl.port.relay_wake.store(null, .release);
        testReactorFullTurnBarrier(cli_ep.state.?) catch {};
        stop_bridge.store(true, .release);
        bridge_wake.signal();
        bg.await(io) catch {};
    }

    var cli_conn = try cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 4000 });
    defer cli_conn.close();
    var srv_conn = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 4000 });
    defer srv_conn.close();

    // Install direct carrier on both ends and wait for validated `.direct` on wss_gen = 1.
    cl.mutex.lockUncancelable(io);
    cr.carrier = .{ .context = &pipe, .send = BiPipe.cliSend, .receive = BiPipe.cliRecv };
    cr.auto = .{ .config = checks };
    cl.reactor_wake.signal();
    cl.mutex.unlock(io);
    l.mutex.lockUncancelable(io);
    r.carrier = .{ .context = &pipe, .send = BiPipe.srvSend, .receive = BiPipe.srvRecv };
    r.auto = .{ .config = checks };
    l.reactor_wake.signal();
    l.mutex.unlock(io);

    {
        const expects = [_]TestPathExpect{.{ .c = &cli_conn, .s = &srv_conn, .want_c = .direct, .want_s = .direct }};
        try testWaitPathStatus(io, &wake_gate, &waker_eps, &expects, std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s);
    }
    try std.testing.expectEqual(path.Kind.direct, cli_conn.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, srv_conn.pathStatus().?.active);

    // 1. Deliver `0x04(srv_peer, route_id = 0)` on wss_gen = 1 while `cr.active == .direct`!
    handlePeerUnavailable(st_cli, &cli_sess, srv_peer, 0, 1);
    {
        cl.mutex.lockUncancelable(io);
        defer cl.mutex.unlock(io);
        try std.testing.expect(cr.direct_relay_lost);
        try std.testing.expectEqual(path.Kind.direct, cr.active);
    }
    try std.testing.expect(!cli_conn.isClosed());

    // While old direct connection is fenced (`direct_relay_lost = true`), a new dial on this
    // same Endpoint is explicitly rejected with `error.NoRoute`, while old direct stream stays live!
    try std.testing.expectError(error.NoRoute, cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 1000 }));
    var cs = try cli_conn.openStream();
    defer cs.close();
    try cs.writeAllWithOptions("direct-after-04", .{ .timeout_ms = 2000 });
    var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer ss.close();
    var rbuf: [32]u8 = undefined;
    const rn = try ss.readWithOptions(&rbuf, .{ .timeout_ms = 2000 });
    try std.testing.expectEqualStrings("direct-after-04", rbuf[0..rn]);

    // 2. Simulate dialer Endpoint reconnecting to WSS generation 2 (`cr.failed = false, cr.wss_gen = 2`)
    //    while old gen-1 direct is STILL active, then break direct carrier (`blackhole = true`).
    //    Old connection MUST close with `ConnectionLost` and send ZERO packets onto gen-2 Relay!
    activateRelay(st_cli, &cli_sess, false, 2);
    const c2s_before_fail = relay_c2s_sent.load(.acquire);
    pipe.blackhole.store(true, .release);
    {
        const expects = [_]TestPathExpect{.{ .closed = &cli_conn }};
        try testWaitPathStatus(io, &wake_gate, &waker_eps, &expects, std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s);
    }
    try std.testing.expect(cli_conn.isClosed());
    try std.testing.expectEqual(@as(?anyerror, error.ConnectionLost), cli_conn.state.?.terminal_err);
    try std.testing.expectEqual(c2s_before_fail, relay_c2s_sent.load(.acquire));
    {
        cl.mutex.lockUncancelable(io);
        defer cl.mutex.unlock(io);
        try std.testing.expect(!cr.direct_relay_lost);
        try std.testing.expectEqual(@as(u64, 2), cr.wss_gen);
    }

    // 3. Clean up old handles, establish fresh gen-2 connection on SAME Endpoint, and verify a
    //    stale/late `0x04(srv_peer, 0)` from gen 1 is completely ignored and cannot pollute gen 2!
    cs.close();
    cli_conn.close();
    ss.close();
    srv_conn.close();
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 2;
    const r2 = try findOrCreateEphemeralRouteLocked(st_srv, l, cli_peer, 88, 2, logical, std.Io.Clock.awake.now(io).nanoseconds);
    r2.retain();
    l.mutex.unlock(io);
    defer r2.release();
    active_r.store(r2, .release);

    var cli_conn2 = try cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 4000 });
    defer cli_conn2.close();
    var srv_conn2 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 4000 });
    defer srv_conn2.close();

    // Inject stale gen-1 `0x04(srv_peer, 0)` onto gen-2 client route -> MUST be ignored!
    handlePeerUnavailable(st_cli, &cli_sess, srv_peer, 0, 1);
    try std.testing.expect(!cli_conn2.isClosed());
    {
        cl.mutex.lockUncancelable(io);
        defer cl.mutex.unlock(io);
        try std.testing.expect(!cr.direct_relay_lost);
        try std.testing.expectEqual(@as(u64, 2), cr.wss_gen);
    }
    var cs2 = try cli_conn2.openStream();
    defer cs2.close();
    try cs2.writeAllWithOptions("gen2-ok", .{ .timeout_ms = 2000 });
    var ss2 = try srv_conn2.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer ss2.close();
    const rn2 = try ss2.readWithOptions(&rbuf, .{ .timeout_ms = 2000 });
    try std.testing.expectEqualStrings("gen2-ok", rbuf[0..rn2]);
}

test "delayed inbound admission and unaccepted queued connection from lost WSS gen are fenced while already-delivered direct connection survives" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xC1));
    const cli_id = try Identity.fromSeed(@splat(0xC2));
    const alpn = "/octoii/gen-fence/1";

    const Gate = struct {
        io: std.Io,
        call_num: std.atomic.Value(u32) = .init(0),
        timed_out: std.atomic.Value(bool) = .init(false),
        entered_delayed: std.Io.Event = .unset,
        release_delayed: std.Io.Event = .unset,

        fn admit(raw: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            const n = self.call_num.fetchAdd(1, .acq_rel) + 1;
            if (n == 3) {
                // 3rd inbound connection blocks in admission_fn across WSS gen loss + restart!
                self.entered_delayed.set(self.io);
                self.release_delayed.waitTimeout(self.io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| {
                    if (err == error.Timeout) self.timed_out.store(true, .release);
                    return .deny;
                };
            }
            return .admit;
        }
    };
    var gate = Gate{ .io = io };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_timers = 32, .admission_timeout_ms = 5000 },
    });
    defer srv_ep.deinit();
    defer gate.release_delayed.set(io);
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = Gate.admit, .admission_ctx = &gate });

    var cli_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer cli_ep.deinit();

    var wake_gate = TestWakeGate{ .io = io };
    try srv_ep.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer srv_ep.setHostWaker(null) catch {};
    try cli_ep.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer cli_ep.setHostWaker(null) catch {};
    const waker_eps = [_]*Endpoint{ &srv_ep, &cli_ep };

    const srv_peer = srv_id.peerId();
    const cli_peer = cli_id.peerId();
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(47444) };
    const checks = adaptive.Config{
        .interval_ms = 50,
        .timeout_ms = 50,
        .min_dwell_ms = 50,
        .promote_after = 2,
        .fail_after = 2,
    };

    const st_srv = srv_ep.state.?;
    const l = st_srv.listener.?;
    const st_cli = cli_ep.state.?;
    const cl = try ensureClientEngine(st_cli, .ip4);

    const BiPipe = struct {
        const Slot = struct { buf: [2048]u8 = undefined, len: usize = 0 };
        const Q = struct {
            mu: std.Io.Mutex = .init,
            items: [32]Slot = undefined,
            head: usize = 0,
            count: usize = 0,
            fn push(self: *@This(), my_io: std.Io, data: []const u8) void {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                if (data.len == 0 or data.len > 2048 or self.count == self.items.len) return;
                const s = &self.items[(self.head + self.count) % self.items.len];
                @memcpy(s.buf[0..data.len], data);
                s.len = data.len;
                self.count += 1;
            }
            fn pop(self: *@This(), my_io: std.Io, out: []u8) ?usize {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                if (self.count == 0) return null;
                const s = &self.items[self.head];
                self.head = (self.head + 1) % self.items.len;
                self.count -= 1;
                @memcpy(out[0..s.len], s.buf[0..s.len]);
                return s.len;
            }
        };
        io: std.Io,
        cli_wake: *wake.WakeSignal,
        srv_wake: *wake.WakeSignal,
        c2s: Q = .{},
        s2c: Q = .{},
        fn cliSend(raw: *anyopaque, data: []const u8) bool {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.c2s.push(self.io, data);
            self.srv_wake.signal();
            return true;
        }
        fn cliRecv(raw: *anyopaque, out: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            return self.s2c.pop(self.io, out);
        }
        fn srvSend(raw: *anyopaque, data: []const u8) bool {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.s2c.push(self.io, data);
            self.cli_wake.signal();
            return true;
        }
        fn srvRecv(raw: *anyopaque, out: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            return self.c2s.pop(self.io, out);
        }
    };
    var pipe = BiPipe{ .io = io, .cli_wake = &st_cli.reactor_wake, .srv_wake = &st_srv.reactor_wake };

    var cr = path.Route{
        .logical = logical,
        .peer = srv_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .wss_gen = 1,
        .ice_checks = checks,
        .tracker = &st_cli.tracker,
    };
    var cr_ptrs = [_]*path.Route{&cr};
    cl.mutex.lockUncancelable(io);
    cl.port.routes = &cr_ptrs;
    cl.port.strict_routes = true;
    cl.mutex.unlock(io);
    defer {
        cl.mutex.lockUncancelable(io);
        cr.stopProbing();
        cr.clear();
        cl.port.routes = &.{};
        cl.port.strict_routes = false;
        cl.mutex.unlock(io);
    }

    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const r = try findOrCreateEphemeralRouteLocked(st_srv, l, cli_peer, 99, 1, logical, std.Io.Clock.awake.now(io).nanoseconds);
    r.ice_checks = checks;
    r.retain();
    l.mutex.unlock(io);
    defer r.release();

    try cli_ep.enrollPeer(srv_peer, &.{.{ .address = logical }});

    var bridge_wake = try wake.WakeSignal.init();
    defer bridge_wake.deinit();
    st_srv.relay_wake_sig.store(&bridge_wake, .release);
    cl.port.relay_wake.store(&bridge_wake, .release);
    var stop_bridge = std.atomic.Value(bool).init(false);
    const Bridge = struct {
        io: std.Io,
        stop: *std.atomic.Value(bool),
        wake_sig: *wake.WakeSignal,
        cl: *ClientEngine,
        cr: *path.Route,
        l: *ListenerEngine,
        r: *EphemeralRelayRoute,
        fn run(self: *@This()) void {
            while (!self.stop.load(.acquire)) {
                var moved = false;
                while (true) {
                    self.cl.mutex.lockUncancelable(self.io);
                    const mp = self.cr.popControl() orelse self.cr.pop();
                    self.cl.mutex.unlock(self.io);
                    const pkt = mp orelse break;
                    moved = true;
                    self.l.mutex.lockUncancelable(self.io);
                    if (self.r.receiveRelay()) {
                        _ = self.r.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], self.r.logical) catch {};
                        self.l.cond.broadcast(self.io);
                        self.l.reactor_wake.signal();
                    }
                    self.l.mutex.unlock(self.io);
                }
                while (true) {
                    self.l.mutex.lockUncancelable(self.io);
                    const mp = self.r.popPacket();
                    self.l.mutex.unlock(self.io);
                    const pkt = mp orelse break;
                    moved = true;
                    self.cl.mutex.lockUncancelable(self.io);
                    if (self.cr.receiveRelay()) {
                        _ = self.cl.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], self.cr.logical) catch {};
                        self.cl.cond.broadcast(self.io);
                        self.cl.reactor_wake.signal();
                    }
                    self.cl.mutex.unlock(self.io);
                }
                if (!moved and !self.stop.load(.acquire)) {
                    _ = self.wake_sig.waitControl(self.io, 4000);
                }
            }
        }
    };
    var bridge = Bridge{ .io = io, .stop = &stop_bridge, .wake_sig = &bridge_wake, .cl = cl, .cr = &cr, .l = l, .r = r };
    var bg: std.Io.Group = .init;
    try bg.concurrent(io, Bridge.run, .{&bridge});
    defer {
        st_srv.relay_wake_sig.store(null, .release);
        cl.port.relay_wake.store(null, .release);
        testReactorFullTurnBarrier(cli_ep.state.?) catch {};
        testReactorFullTurnBarrier(srv_ep.state.?) catch {};
        stop_bridge.store(true, .release);
        bridge_wake.signal();
        bg.await(io) catch {};
    }

    // 1. Connection 1 is accepted (`published == true`) and promotes `r` to validated `.direct`.
    var c1 = try cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 4000 });
    defer c1.close();
    var s1 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 4000 });
    defer s1.close();
    try std.testing.expect(s1.state.?.published);

    cl.mutex.lockUncancelable(io);
    cr.carrier = .{ .context = &pipe, .send = BiPipe.cliSend, .receive = BiPipe.cliRecv };
    cr.auto = .{ .config = checks };
    cl.reactor_wake.signal();
    cl.mutex.unlock(io);
    l.mutex.lockUncancelable(io);
    r.carrier = .{ .context = &pipe, .send = BiPipe.srvSend, .receive = BiPipe.srvRecv };
    r.auto = .{ .config = checks };
    l.reactor_wake.signal();
    l.mutex.unlock(io);

    {
        const expects = [_]TestPathExpect{.{ .c = &c1, .s = &s1, .want_c = .direct, .want_s = .direct }};
        try testWaitPathStatus(io, &wake_gate, &waker_eps, &expects, std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s);
    }
    try std.testing.expectEqual(path.Kind.direct, s1.pathStatus().?.active);

    // 2. Connection 2 completes admission and sits UNACCEPTED (`published == false`) in `accept_queue`.
    var c2 = try cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 4000 });
    defer c2.close();
    {
        const queue_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        var events: [16]endpoint.EndpointEvent = undefined;
        while (true) {
            st_srv.mutex.lockUncancelable(io);
            const qlen = st_srv.protocols.get(alpn).?.accept_queue.items.len;
            st_srv.mutex.unlock(io);
            if (qlen >= 1) break;
            wake_gate.ev.reset();
            _ = srv_ep.drainEvents(&events);
            const armed = srv_ep.rearmHostWaker();
            st_srv.mutex.lockUncancelable(io);
            const qlen2 = st_srv.protocols.get(alpn).?.accept_queue.items.len;
            st_srv.mutex.unlock(io);
            if (qlen2 >= 1) break;
            const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            if (now_ns >= queue_dl) return error.DeadlineExceeded;
            if (!armed) continue;
            const rem_ns: u64 = @intCast(queue_dl - now_ns);
            wake_gate.ev.waitTimeout(io, .{ .duration = .{ .raw = .fromNanoseconds(rem_ns), .clock = .awake } }) catch |err| switch (err) {
                error.Timeout => return error.DeadlineExceeded,
                error.Canceled => return error.Canceled,
            };
        }
    }
    {
        st_srv.mutex.lockUncancelable(io);
        defer st_srv.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 1), st_srv.protocols.get(alpn).?.accept_queue.items.len);
    }

    // 3. Connection 3 enters `admission_fn` and blocks on `gate` (delayed in-flight admission!).
    var delayed_worker_done: std.Io.Event = .unset;
    st_srv.test_admission_worker_done_ev = &delayed_worker_done;
    defer st_srv.test_admission_worker_done_ev = null;
    var c3 = try cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 4000 });
    defer c3.close();
    gate.entered_delayed.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };
    try std.testing.expect(!gate.timed_out.load(.acquire));

    // 4. Trigger `markRelayLost` while `r.active == .direct`, then advance Server S to gen 2!
    var srv_sess = RelaySession{ .role = .listener, .listener = l };
    markRelayLost(st_srv, &srv_sess, error.ConnectionLost, true);

    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 2;
    l.mutex.unlock(io);

    // Release delayed admission for Connection 3 AFTER gen 1 died and gen 2 started,
    // then causally wait for its admission worker to finish (zero fixed settle delay).
    gate.release_delayed.set(io);
    delayed_worker_done.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };

    // NEITHER unaccepted queued `c2` NOR delayed-admission `c3` may be published on gen 2!
    try std.testing.expectError(error.DeadlineExceeded, srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 120 }));

    // Already-delivered direct Connection 1 (`s1`) MUST survive and keep transferring bytes over `pipe`!
    try std.testing.expect(!s1.isClosed());
    var st_c1 = try c1.openStream();
    defer st_c1.close();
    try st_c1.writeAllWithOptions("delivered-direct-survives", .{ .timeout_ms = 2000 });
    var st_s1 = try s1.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer st_s1.close();
    var rbuf: [32]u8 = undefined;
    const got = try st_s1.readWithOptions(&rbuf, .{ .timeout_ms = 2000 });
    try std.testing.expectEqualStrings("delivered-direct-survives", rbuf[0..got]);

    // Clean teardown verifies zero leaked handshakes, connections, timers, or queued bytes.
    st_c1.close();
    st_s1.close();
    c1.close();
    c2.close();
    c3.close();
    s1.close();
    const reap_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        const rem = l.ephemeral_routes.items.len;
        l.mutex.unlock(io);
        if (rem == 0) break;
        try testWaitListenerProgress(io, l, seq_before, reap_dl);
    }
    const snap = st_srv.tracker.snapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_handshakes);
    try std.testing.expectEqual(@as(u32, 0), snap.active_timers);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

fn checkUdpTrapEmpty(io: std.Io, trap: *const std.Io.net.Socket) !bool {
    var msg_buf: [64]u8 = undefined;
    const res = trap.receiveTimeout(io, &msg_buf, .{
        .duration = .{ .clock = .awake, .raw = .fromMilliseconds(40) },
    }) catch |err| switch (err) {
        error.Timeout => return true,
        else => return err,
    };
    _ = res;
    return false;
}

test "Stage 6A: single-candidate mid-dial expiry under max_workers=1 still dials live second candidate" {
    const io = std.testing.io;
    const srv_id = try Identity.fromSeed(@splat(0x61));
    const cli_id = try Identity.fromSeed(@splat(0x62));
    const alpn = "addr6a-race/v1";

    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;

    var srv = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    // Single worker + single in-flight handshake per peer forces serial candidate attempts.
    var cli = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = cli_id,
        .limits = .{
            .max_workers = 1,
            .max_handshakes_per_peer = 1,
        },
    });
    defer cli.deinit();

    // Silent UDP sink for candidate 0 (absorbs Initial without replying).
    const sink = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sink.close(io);

    // Deterministic UTC clock: now_utc = 1_800_000_000.880s so exp = 1_800_000_001s gives
    // exact 120 ms lifetime for candidate 0 while candidate 1 has no expiry and global dial
    // timeout is 3000 ms.
    const exp_s: u64 = 1_800_000_001;
    const fake_now_utc_ns: i96 = @as(i96, exp_s) * std.time.ns_per_s - 120 * std.time.ns_per_ms;

    var pa = PeerAddress.fromPeerId(srv_id.peerId());
    try pa.addDirect(sink.address, exp_s);
    try pa.addDirect(srv.listenAddress().?, null);

    var conn = try dial.connectAddressAt(cli.state.?, pa, alpn, .{ .timeout_ms = 3000 }, fake_now_utc_ns);
    defer conn.close();
    var sconn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer sconn.close();
    try std.testing.expect(conn.peerId().eql(srv_id.peerId()));
}

test "Stage 6A: candidate expiring while waiting for dial slot is skipped with zero UDP packets" {
    const io = std.testing.io;
    const srv_id = try Identity.fromSeed(@splat(0x63));
    const cli_id = try Identity.fromSeed(@splat(0x64));
    const alpn = "addr6a-skip/v1";

    var cli = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = cli_id,
        .limits = .{
            .max_workers = 1,
            .max_handshakes_per_peer = 1,
        },
    });
    defer cli.deinit();

    const sink0 = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sink0.close(io);
    const trap1 = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap1.close(io);

    // Deterministic UTC timestamps:
    //   now_utc = 1_800_000_000.960s
    //   cand 0 expires at 1_800_000_002s (1040 ms remaining? too long) -> use 1_800_000_002 vs 1_800_000_001:
    //   now_utc = 1_800_000_000.950s => cand 1 (exp = +1s => 50 ms) expires while cand 0 (exp = +2s => 1050 ms? No, put cand 0 = 200ms? Can't sub-second in u64!)
    //   Better: cand 0 has exp = T+2 with 200ms global? Wait: u64 expiry is 1-second resolution:
    //   Set now_utc_ns = T*1e9 + 940ms:
    //     cand 1 exp = T+1 => 60 ms remaining!
    //     cand 0 exp = T+2 => 1060 ms remaining (wait 1060ms? Too slow? No, 1.06s is fine? Even faster:
    //     set cand 0 to a CLOSED port or fast-fail? No, we want cand 0 to HOLD the slot for > 60ms!)
    //     Wait: cand 0 with exp = T+1 => 60 ms? No, cand 0 must hold slot LONGER than cand 1's lifetime!
    //     With 1s resolution: now_utc_ns = T*1e9 + 950ms => cand 1 exp = T+1 (50ms), cand 0 exp = T+2 (1050ms? Or global dial timeout = 250ms, cand 0 = 150ms? No, cand 0 needs to finish before global timeout so worker moves to cand 1!).
    //     Wait: if now_utc_ns = T*1e9 + 960ms:
    //       cand 1 exp = T+1 -> 40ms remaining
    //       cand 0 exp = T+2 -> 1040ms remaining
    //       global timeout_ms = 1500ms -> cand 0 holds slot for 1040ms, then expires; at t=1040ms cand 1 (exp=40ms) is ALREADY expired and skipped with 0 UDP packets!
    const base_s: u64 = 1_800_000_000;
    const fake_now_utc_ns: i96 = @as(i96, base_s) * std.time.ns_per_s + 960 * std.time.ns_per_ms;

    var pa = PeerAddress.fromPeerId(srv_id.peerId());
    try pa.addDirect(sink0.address, base_s + 2); // 1040 ms remaining
    try pa.addDirect(trap1.address, base_s + 1); // 40 ms remaining -> expires while cand 0 holds sole slot!

    const res = dial.connectAddressAt(cli.state.?, pa, alpn, .{ .timeout_ms = 1600 }, fake_now_utc_ns);
    try std.testing.expectError(error.DeadlineExceeded, res);
    // Candidate 1 expired while waiting for the dial slot and MUST receive zero UDP packets!
    try std.testing.expect(try checkUdpTrapEmpty(io, &trap1));
}

test "Stage 6A: synthetic relay listener privacy, service-swap rejection, and detached-route logical UDP trap" {
    const io = std.testing.io;
    const srv_id = try Identity.fromSeed(@splat(0x65));
    const cli_id = try Identity.fromSeed(@splat(0x66));
    const alpn = "addr6a-trap/v1";

    // 1. Dedicated synthetic Relay listener (`strict_routes = true`) exports identity-only PeerAddress.
    var srv = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    const st_srv = srv.state.?;
    const l = st_srv.listener.?;
    l.mutex.lockUncancelable(io);
    l.port.strict_routes = true;
    l.mutex.unlock(io);
    const srv_exported = try srv.address();
    try std.testing.expect(srv_exported.peer_id.eql(srv_id.peerId()));
    try std.testing.expect(srv_exported.isIdentityOnly());
    l.mutex.lockUncancelable(io);
    l.port.strict_routes = false;
    l.mutex.unlock(io);

    // 2. Client with a bound RelaySession on logical UDP trap port:
    var cli = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = cli_id,
    });
    defer cli.deinit();
    const st_cli = cli.state.?;
    const cl = try ensureClientEngine(st_cli, .ip4);

    const trap_logical = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_logical.close(io);
    const trap_direct = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_direct.close(io);

    const svc_a = std.Io.net.IpAddress{ .ip4 = .loopback(14443) };
    const svc_b = std.Io.net.IpAddress{ .ip4 = .loopback(14444) };

    var route = path.Route{
        .logical = trap_logical.address,
        .peer = srv_id.peerId(),
        .active = .relay,
        .failed = false,
        .opening = false,
        .tracker = &st_cli.tracker,
    };
    var ptrs = [_]*path.Route{&route};
    var slots = [_]RelayPeerSlot{.{
        .peer = srv_id.peerId(),
        .initial = .relay,
        .client_route = &route,
    }};
    var sess = RelaySession{
        .service_address = svc_a,
        .role = .dialer,
        .client = cl,
        .strict_routes = true,
        .client_routes = &ptrs,
        .peers = &slots,
    };

    st_cli.client_init_mutex.lockUncancelable(io);
    cl.mutex.lockUncancelable(io);
    cl.port.routes = &ptrs;
    cl.port.strict_routes = true;
    st_cli.relay_session = &sess;
    cl.mutex.unlock(io);
    st_cli.client_init_mutex.unlock(io);
    defer {
        st_cli.client_init_mutex.lockUncancelable(io);
        cl.mutex.lockUncancelable(io);
        cl.port.routes = &.{};
        cl.port.strict_routes = false;
        st_cli.relay_session = null;
        cl.mutex.unlock(io);
        st_cli.client_init_mutex.unlock(io);
    }

    // 2a. Mismatched relay service hint -> NoRoute, 0 UDP datagrams.
    var pa_wrong_svc = PeerAddress.fromPeerId(srv_id.peerId());
    try pa_wrong_svc.setRelayHint(.{ .address = svc_b });
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(pa_wrong_svc, alpn, .{ .timeout_ms = 200 }));

    // 2b. Direct-only ticket containing synthetic logical address -> NoRoute, 0 UDP datagrams.
    var pa_logical_trap = PeerAddress.fromPeerId(srv_id.peerId());
    try pa_logical_trap.addDirect(trap_logical.address, null);
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(pa_logical_trap, alpn, .{ .timeout_ms = 200 }));

    // 2c. Direct + mismatched relay hint -> fails closed NoRoute (no bypass to trap_direct!).
    var pa_mixed_bad = PeerAddress.fromPeerId(srv_id.peerId());
    try pa_mixed_bad.addDirect(trap_direct.address, null);
    try pa_mixed_bad.setRelayHint(.{ .address = svc_b });
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(pa_mixed_bad, alpn, .{ .timeout_ms = 200 }));

    // 2d. Disallowed IPv6 family -> NoRoute, never creates client_v6.
    var pa_v6 = PeerAddress.fromPeerId(srv_id.peerId());
    try pa_v6.addDirect(.{ .ip6 = .loopback(4433) }, null);
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(pa_v6, alpn, .{ .timeout_ms = 200 }));
    try std.testing.expect(st_cli.client_v6 == null);

    // 2e. Service-swap window: if RelaySession on same logical address was replaced by `svc_b`
    //     while a dial expected `svc_a`, `dialSingleCandidateMode` MUST reject under `client_init_mutex -> eng.mutex`
    //     without sending any packet!
    sess.service_address = svc_b;
    var inflight = InFlightPeerOp{ .peer_id = srv_id.peerId() };
    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(
        error.NoRoute,
        dialSingleCandidateMode(
            st_cli,
            srv_id.peerId(),
            alpn,
            trap_logical.address,
            now_ns + 500 * std.time.ns_per_ms,
            st_cli.revocation_seq.load(.acquire),
            &inflight,
            null,
            .{ .relay_route = .{ .expected_service = svc_a } },
        ),
    );

    // 2f. Detached / failed-registration window: routes cleared -> `.relay_route` MUST fail closed
    //     with `error.NoRoute` and NEVER send synthetic `trap_logical` to the unconstrained UDP socket!
    st_cli.client_init_mutex.lockUncancelable(io);
    cl.mutex.lockUncancelable(io);
    cl.port.routes = &.{};
    cl.port.strict_routes = false;
    st_cli.relay_session = null;
    cl.mutex.unlock(io);
    st_cli.client_init_mutex.unlock(io);

    try std.testing.expectError(
        error.NoRoute,
        dialSingleCandidateMode(
            st_cli,
            srv_id.peerId(),
            alpn,
            trap_logical.address,
            now_ns + 500 * std.time.ns_per_ms,
            st_cli.revocation_seq.load(.acquire),
            &inflight,
            null,
            .{ .relay_route = .{ .expected_service = svc_a } },
        ),
    );

    try std.testing.expect(try checkUdpTrapEmpty(io, &trap_logical));
    try std.testing.expect(try checkUdpTrapEmpty(io, &trap_direct));
    const csnap = st_cli.tracker.snapshot();
    try std.testing.expectEqual(@as(u32, 0), csnap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), csnap.active_handshakes);
    try std.testing.expectEqual(@as(usize, 0), csnap.queued_bytes);
}

test "RFC-0006 M1: CancelToken.cancel() is strictly non-blocking while Endpoint and Listener locks are held" {
    const io = std.testing.io;
    const srv_id = try Identity.fromSeed(@splat(0x71));
    const alpn = "m1-cancel-noblock/v1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    try srv.registerProtocol(alpn, .{ .admission_fn = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f });

    var tok = CancelToken{};
    var waiter_err: ?AcceptError = null;
    const st = srv.state.?;
    const l = st.listener.?;
    var accept_wait_ev: std.Io.Event = .unset;
    st.cond.test_wait_registered_ev = &accept_wait_ev;
    defer st.cond.test_wait_registered_ev = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn run(ep: *Endpoint, t: *CancelToken, out: *?AcceptError) void {
            if (ep.acceptConnectionWithOptions(alpn, .{ .cancel = t })) |conn_ok| {
                var cc = conn_ok;
                cc.close();
            } else |err| {
                out.* = err;
            }
        }
    }.run, .{ &srv, &tok, &waiter_err });

    // Wait until acceptConnection has registered its cancel link and entered the event-driven wait.
    accept_wait_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };
    st.cond.test_wait_registered_ev = null;

    // Hold BOTH `l.mutex` and `st.mutex` on another task for 150ms (strict lock order `l.mutex -> st.mutex`).
    // Under the old `CancelWaiter.broadcastToken` path that acquired `w.mutex`, `tok.cancel()` would block 150ms!
    var lock_ready_ev: std.Io.Event = .unset;
    try g.concurrent(io, struct {
        fn hold(my_io: std.Io, listener: *ListenerEngine, ep_st: *EndpointState, ready: *std.Io.Event) void {
            listener.mutex.lockUncancelable(my_io);
            defer listener.mutex.unlock(my_io);
            ep_st.mutex.lockUncancelable(my_io);
            defer ep_st.mutex.unlock(my_io);
            ready.set(my_io);
            my_io.sleep(.fromMilliseconds(150), .awake) catch {};
        }
    }.hold, .{ io, l, st, &lock_ready_ev });

    lock_ready_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };

    const c0 = std.Io.Clock.awake.now(io).nanoseconds;
    tok.cancel();
    const c1 = std.Io.Clock.awake.now(io).nanoseconds;
    const cancel_us = @divTrunc(c1 - c0, std.time.ns_per_us);

    try g.await(io);

    // Cancel call MUST return immediately without waiting on the 150ms held mutexes.
    try std.testing.expect(cancel_us < 20_000);
    try std.testing.expectEqual(@as(?AcceptError, error.Canceled), waiter_err);
    try std.testing.expectEqual(@as(u64, 0), endpoint.unstable_diagnostics.scheduleSnapshot(&srv).sync_wait_timeouts);
}

test "single-writer Reactor enforces thread ownership across cascading close, revoke, late admission, and late handler" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn_main = "m21-main/v1";
    const alpn_late = "m21-late/v1";
    const alpn_handler = "m21-handler/v1";

    const srv_id = try Identity.fromSeed(@splat(0x71));
    const cli_id = try Identity.fromSeed(@splat(0x72));

    const LateGate = struct {
        io: std.Io,
        timed_out: std.atomic.Value(bool) = .init(false),
        entered: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        fn admit(ctx: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.entered.set(self.io);
            self.release.waitTimeout(self.io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| {
                if (err == error.Timeout) self.timed_out.store(true, .release);
                return .deny;
            };
            return .admit;
        }
    };
    const HandlerGate = struct {
        io: std.Io,
        ready: std.Io.Event = .unset,
        exited: std.atomic.Value(bool) = .init(false),
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
        fn handle(ctx: ?*anyopaque, conn_val: Connection) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            var conn = conn_val;
            defer {
                conn.close();
                self.exited.store(true, .release);
            }
            var st = conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 }) catch return;
            defer st.close();
            self.ready.set(self.io);
            var buf: [64]u8 = undefined;
            // Block until Endpoint.shutdown() interrupts this read; then drop Stream + Connection
            // refs in `defer` during/after shutdown to exercise late handler teardown.
            _ = st.readWithOptions(&buf, .{ .timeout_ms = 5000 }) catch {};
        }
    };
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var late_gate = LateGate{ .io = io };
    var handler_gate = HandlerGate{ .io = io };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 12, .max_connections = 16, .max_streams_per_connection = 16 },
    });
    defer srv.deinit();
    defer late_gate.release.set(io);
    try srv.registerProtocol(alpn_main, .{ .admission_fn = AdmitAll.admit });
    try srv.registerProtocol(alpn_late, .{ .admission_fn = LateGate.admit, .admission_ctx = &late_gate });
    try srv.registerProtocol(alpn_handler, .{
        .admission_fn = HandlerGate.admit,
        .handler_fn = HandlerGate.handle,
        .handler_ctx = &handler_gate,
    });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .limits = .{ .max_workers = 12, .max_connections = 16, .max_streams_per_connection = 16 },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    // 1. Exercise full single-writer QUIC path (dial, openStream, write, read, finishWrite,
    //    resetWrite, stopRead, close) and verify both cmd_queue & writer_guard fired.
    {
        var c_main = try cli.connect(srv.peerId(), alpn_main);
        defer c_main.close();
        var s = try srv.acceptConnectionWithOptions(alpn_main, .{ .timeout_ms = 3000 });
        defer s.close();

        var st_c = try c_main.openStream();
        defer st_c.close();
        try st_c.writeAllWithOptions("single-writer-ok", .{ .timeout_ms = 2000 });
        try st_c.finishWrite();

        var st_s = try s.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer st_s.close();
        var buf: [32]u8 = undefined;
        const n = try st_s.readWithOptions(&buf, .{ .timeout_ms = 2000 });
        try std.testing.expectEqualStrings("single-writer-ok", buf[0..n]);
        try std.testing.expectEqual(@as(usize, 0), try st_s.readWithOptions(&buf, .{ .timeout_ms = 2000 }));
        try st_s.resetWrite(7);
        try st_c.stopRead(0);
    }
    try std.testing.expect(srv.state.?.cmd_queue.drained_count.load(.acquire) > 0);
    try std.testing.expect(cli.state.?.cmd_queue.drained_count.load(.acquire) > 0);
    try std.testing.expect(srv.state.?.writer_guard.checked_calls.load(.acquire) > 0);
    try std.testing.expect(cli.state.?.writer_guard.checked_calls.load(.acquire) > 0);

    // 2. Late admission callback fenced by unregisterProtocol while Reactor is active:
    //    rejected inbound SSL must be closed strictly on the Reactor thread with zero leak.
    var c_late = try cli.connect(srv.peerId(), alpn_late);
    defer c_late.close();
    late_gate.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };
    try std.testing.expect(!late_gate.timed_out.load(.acquire));
    var late_worker_done: std.Io.Event = .unset;
    srv.state.?.test_admission_worker_done_ev = &late_worker_done;
    defer srv.state.?.test_admission_worker_done_ev = null;
    srv.unregisterProtocol(alpn_late);
    late_gate.release.set(io);
    late_worker_done.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };
    try std.testing.expect(!late_gate.timed_out.load(.acquire));
    srv.state.?.test_admission_worker_done_ev = null;

    // 3. Concurrent cascading close: race `Stream.close()`, `Connection.close()`, and `revokePeer()`
    //    simultaneously across multiple streams and connections without duplicate cleanup or recursion.
    var c_race_1 = try cli.connect(srv.peerId(), alpn_main);
    var s_race_1 = try srv.acceptConnectionWithOptions(alpn_main, .{ .timeout_ms = 3000 });
    var st_r1_a = try c_race_1.openStream();
    var st_r1_b = try c_race_1.openStream();
    try st_r1_a.writeAllWithOptions("a", .{ .timeout_ms = 2000 });
    try st_r1_b.writeAllWithOptions("b", .{ .timeout_ms = 2000 });
    var st_s1_a = try s_race_1.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    var st_s1_b = try s_race_1.acceptStreamWithOptions(.{ .timeout_ms = 2000 });

    var race_g: std.Io.Group = .init;
    try race_g.concurrent(io, struct {
        fn go(st: *Stream) void {
            st.close();
        }
    }.go, .{&st_r1_a});
    try race_g.concurrent(io, struct {
        fn go(conn: *Connection) void {
            conn.close();
        }
    }.go, .{&c_race_1});
    try race_g.concurrent(io, struct {
        fn go(ep: *Endpoint, peer: PeerId) void {
            ep.revokePeer(peer) catch {};
        }
    }.go, .{ &srv, cli.peerId() });
    try race_g.concurrent(io, struct {
        fn go(st: *Stream) void {
            st.close();
        }
    }.go, .{&st_s1_a});
    try race_g.concurrent(io, struct {
        fn go(conn: *Connection) void {
            conn.close();
        }
    }.go, .{&s_race_1});
    try race_g.await(io);
    st_r1_b.close();
    st_s1_b.close();

    // Re-enroll cli on srv, open a handler connection whose handler holds Connection + Stream
    // across `srv.shutdown()`, proving late handler teardown does not double-free or race.
    try srv.enrollPeer(cli.peerId(), &.{});
    var c_h = try cli.connect(srv.peerId(), alpn_handler);
    defer c_h.close();
    var st_ch = try c_h.openStream();
    defer st_ch.close();
    try st_ch.writeAllWithOptions("hold-open", .{ .timeout_ms = 2000 });
    handler_gate.ready.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };

    srv.shutdown();
    try std.testing.expect(handler_gate.exited.load(.acquire));

    const snap = srv.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(u32, 0), snap.active_handshakes);
}

test "sustained Reactor command burst does not starve sibling stream or real deadline" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "m22-burst-fairness/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x81)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x82)),
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    var c_stream = try c_conn.openStream();
    defer c_stream.close();
    try c_stream.writeAllWithOptions("init", .{ .timeout_ms = 2000 });
    var s_stream = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_stream.close();
    var ibuf: [8]u8 = undefined;
    _ = try s_stream.readWithOptions(&ibuf, .{ .timeout_ms = 2000 });

    // Flood `srv`'s command queue continuously across 4 concurrent submitters (exceeding
    // the 32-cmd per-turn `drainBatch` cap) while a sibling stream echoes 20 times AND a
    // real 40ms read deadline runs concurrently.
    var stop_flood = std.atomic.Value(bool).init(false);
    var flood_cmds = std.atomic.Value(u64).init(0);
    var g: std.Io.Group = .init;
    const srv_st = srv.state.?;
    for (0..4) |_| {
        try g.concurrent(io, struct {
            fn flood(ep_st: *EndpointState, stop: *std.atomic.Value(bool), ctr: *std.atomic.Value(u64)) void {
                const Noop = struct {
                    node: cmd.CmdNode,
                    fn exec(_: *cmd.CmdNode) void {}
                };
                while (!stop.load(.acquire)) {
                    var op = Noop{ .node = .{ .exec = Noop.exec } };
                    if (!ep_st.submitReactorCmd(&op.node)) break;
                    _ = ctr.fetchAdd(1, .monotonic);
                }
            }
        }.flood, .{ srv_st, &stop_flood, &flood_cmds });
    }

    // Echo server task for sibling stream.
    var echo_err: ?anyerror = null;
    try g.concurrent(io, struct {
        fn serve(st: *Stream, out_err: *?anyerror) void {
            var buf: [64]u8 = undefined;
            for (0..20) |_| {
                const n = st.readWithOptions(&buf, .{ .timeout_ms = 2000 }) catch |e| {
                    out_err.* = e;
                    return;
                };
                if (n == 0) {
                    out_err.* = error.UnexpectedEof;
                    return;
                }
                st.writeAllWithOptions(buf[0..n], .{ .timeout_ms = 2000 }) catch |e| {
                    out_err.* = e;
                    return;
                };
            }
        }
    }.serve, .{ &s_stream, &echo_err });

    // Real 40ms deadline waiter on a second idle stream while flood is active.
    var c_idle = try c_conn.openStream();
    defer c_idle.close();
    try c_idle.writeAllWithOptions("x", .{ .timeout_ms = 2000 });
    var s_idle = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_idle.close();
    var one: [1]u8 = undefined;
    _ = try s_idle.readWithOptions(&one, .{ .timeout_ms = 2000 });

    const dl0 = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.DeadlineExceeded, s_idle.readWithOptions(&one, .{ .timeout_ms = 40 }));
    const dl_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - dl0, std.time.ns_per_ms);

    // Sibling stream completes all 20 round-trips under sustained command flood.
    var msg: [16]u8 = undefined;
    var rep: [16]u8 = undefined;
    for (0..20) |i| {
        const s = std.fmt.bufPrint(&msg, "ping-{d:0>4}", .{i}) catch unreachable;
        try c_stream.writeAllWithOptions(s, .{ .timeout_ms = 2000 });
        var got: usize = 0;
        while (got < s.len) {
            const n = try c_stream.readWithOptions(rep[got..s.len], .{ .timeout_ms = 2000 });
            try std.testing.expect(n > 0);
            got += n;
        }
        try std.testing.expectEqualStrings(s, rep[0..s.len]);
    }

    stop_flood.store(true, .release);
    try g.await(io);
    try std.testing.expect(echo_err == null);
    try std.testing.expect(flood_cmds.load(.acquire) >= 100);
    // 40ms deadline fired promptly (well under 500ms even under heavy command flood).
    try std.testing.expect(dl_ms >= 30 and dl_ms < 500);
}

test "Reactor keepalive-spanning idle window wakes on exact ephemeral liveness deadline without polling" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "m23-keepalive-idle/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    const srv_id = try Identity.fromSeed(@splat(0x83));
    const cli_id = try Identity.fromSeed(@splat(0x84));
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(49200) };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
    });
    defer cli.deinit();
    try cli.enrollPeer(srv_id.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv_id.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    // Let handshake settle through a bounded Reactor turn barrier so the Reactor is idle.
    try testReactorFullTurnBarrier(srv.state.?);

    const st = srv.state.?;
    const l = st.listener.?;
    const s_conn_st = s_conn.state.?;

    // Install an ephemeral route on the Reactor thread itself (honoring single-writer guard)
    // linked to `s_conn_st` (for real TLS exporter probe keys) with a 150ms quiet period
    // and 400ms liveness timeout.
    const Setup = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        l: *ListenerEngine,
        peer: PeerId,
        logical: std.Io.net.IpAddress,
        conn: *ConnectionState,
        route: ?*EphemeralRelayRoute = null,
        err: ?anyerror = null,

        fn exec(node: *cmd.CmdNode) void {
            const self: *@This() = @alignCast(@fieldParentPtr("node", node));
            self.l.mutex.lockUncancelable(self.ep.io);
            defer self.l.mutex.unlock(self.ep.io);
            const now = std.Io.Clock.awake.now(self.ep.io).nanoseconds;
            self.l.active_relay_gen = 1;
            self.l.ephemeral_liveness_quiet_ms = 150;
            self.l.ephemeral_liveness_timeout_ms = 400;
            const r = findOrCreateEphemeralRouteLocked(self.ep, self.l, self.peer, 42, 1, self.logical, now) catch |e| {
                self.err = e;
                return;
            };
            r.active_refs = 1;
            r.ever_connected = true;
            r.active = .relay;
            r.last_activity_ns = now;
            r.liveness.phase = .idle;
            self.conn.ephemeral_route = r;
            self.route = r;
        }
    };
    var setup = Setup{
        .node = .{ .exec = Setup.exec },
        .ep = st,
        .l = l,
        .peer = cli_id.peerId(),
        .logical = logical,
        .conn = s_conn_st,
    };
    endpoint.unstable_diagnostics.resetScheduleStats(&srv);
    try std.testing.expect(st.submitReactorCmd(&setup.node));
    if (setup.err) |e| return e;
    const r = setup.route.?;

    // Event-driven wait until the exact 150ms liveness quiet period expires and the
    // authenticated probe is queued (well before the 150+400ms expiry).
    const wait_queued_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        const queued = (r.liveness.phase == .queued and r.liveness_pending_pkt != null);
        l.mutex.unlock(io);
        if (queued) break;
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        while (l.io_progress_seq == seq_before) {
            const timed_out = try l.cond.waitCancelable(io, &l.mutex, wait_queued_dl, null, null, null, null);
            if (timed_out) return error.DeadlineExceeded;
        }
    }
    const snap = endpoint.unstable_diagnostics.scheduleSnapshot(&srv);

    // Detach synthetic link on the Reactor thread before `s_conn.close()`.
    const Teardown = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        l: *ListenerEngine,
        conn: *ConnectionState,
        r: *EphemeralRelayRoute,
        saw_queued: bool = false,

        fn exec(node: *cmd.CmdNode) void {
            const self: *@This() = @alignCast(@fieldParentPtr("node", node));
            self.l.mutex.lockUncancelable(self.ep.io);
            defer self.l.mutex.unlock(self.ep.io);
            self.saw_queued = (self.r.liveness.phase == .queued and self.r.liveness_pending_pkt != null);
            self.conn.ephemeral_route = null;
            self.r.active_refs = 0;
            self.r.clearPackets();
            self.r.resetLivenessLocked();
        }
    };
    var td = Teardown{
        .node = .{ .exec = Teardown.exec },
        .ep = st,
        .l = l,
        .conn = s_conn_st,
        .r = r,
    };
    try std.testing.expect(st.submitReactorCmd(&td.node));

    // Prove the Reactor slept in one long wait up to the 150ms liveness deadline, woke
    // right on deadline to queue the authenticated liveness probe, and did NOT poll.
    try std.testing.expect(td.saw_queued);
    try std.testing.expect(snap.reactor.max_wait_ms >= 100);
    try std.testing.expect(snap.reactor.turns <= 6);
    try std.testing.expect(snap.reactor.timeout_empty_wakes <= 2);
}

test "P0-2: zero-drain multi-wave normal ops + >16 lifecycle revokes + shutdown deliver exact-once and cleanup undrained resources" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "p02-zero-drain/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x91)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_streams_per_connection = 16, .max_total_streams = 32 },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x92)),
        .limits = .{ .max_workers = 32, .max_connections = 8, .max_streams_per_connection = 16, .max_total_streams = 32 },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    var c_st = try c_conn.openStream();
    defer c_st.close();
    try c_st.writeAllWithOptions("seed", .{ .timeout_ms = 2000 });
    var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_st.close();
    var seed_buf: [4]u8 = undefined;
    _ = try s_st.readWithOptions(&seed_buf, .{ .timeout_ms = 2000 });

    // Part A: Zero-drain multi-wave normal ops + 20 (>16) lifecycle revokes + shutdown.
    // Submit 8 waves of 32 writes (= 256 ordinary slots, staying within ordinary BufferPool
    // headroom per wave) WITHOUT draining any completions, letting each wave complete on
    // the Reactor (releasing its pooled write buffers while retaining its pre-reserved
    // completion slot until host drain!).
    // Switch `c_st` to `.bulk` so wave submissions exercise the exact 256-slot ordinary lane.
    c_st.setClass(.bulk);
    var cli_gate = TestWakeGate{ .io = io };
    try cli.setHostWaker(.{ .ctx = &cli_gate, .wake_fn = TestWakeGate.wake });
    defer cli.setHostWaker(null) catch {};
    var normal_ids: std.ArrayListUnmanaged(u128) = .empty;
    defer normal_ids.deinit(alloc);
    for (0..8) |_| {
        const ring_before = testEventRingCount(cli.state.?);
        for (0..32) |_| {
            const wave_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
            const oid = while (true) {
                if (cli.submitWrite(&c_st, "w")) |id| break id else |err| switch (err) {
                    error.Busy, error.CapacityUnavailable => {
                        try cli_gate.waitUntil(&cli, wave_dl);
                    },
                    else => return err,
                }
            };
            try normal_ids.append(alloc, oid.toInt());
        }
        // Wait (bounded, event-driven) until all 32 completions sit undrained in EventRing:
        // their pooled write buffers have been released while their completion slots stay held.
        try testWaitEventRingCount(cli.state.?, ring_before + 32, 3000);
    }
    // Completed-but-undrained ops MUST hold their completion capacity so Wave 5 cannot
    // exceed the 256-slot ordinary cap and cause drops!
    try std.testing.expectEqual(@as(usize, 256), normal_ids.items.len);
    const overflow_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        if (cli.submitWrite(&c_st, "overflow")) |_| {
            return error.ExpectedCapacityUnavailable;
        } else |err| switch (err) {
            error.Busy => try cli_gate.waitUntil(&cli, overflow_dl),
            error.CapacityUnavailable => break,
            else => return err,
        }
    }

    // Submit 20 (>16) lifecycle revokes with ZERO drain (even while all 256 normal slots are full!).
    var revoke_ids: [20]u128 = undefined;
    for (0..20) |i| {
        const dummy_peer = PeerId{ .bytes = @splat(@as(u8, @intCast(0xA0 + i))) };
        const rev_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        const rid = while (true) {
            if (try testRetryBusy(&cli_gate, &cli, rev_dl, cli.submitRevokePeer(dummy_peer))) |id| break id;
        };
        revoke_ids[i] = rid.toInt();
    }

    // Submit non-blocking shutdown with ZERO drain!
    const sd_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    const sd_id = (while (true) {
        if (try testRetryBusy(&cli_gate, &cli, sd_dl, cli.submitShutdown())) |id| break id;
    }).toInt();

    // Drain EVERY completion in small batches (batch=7) and verify exact-once delivery of ALL
    // 256 normal ops + 20 revokes + 1 shutdown = 277 unique completions, zero drops, zero duplicates!
    var seen_normal: [256]u8 = @splat(0);
    var seen_revoke: [20]u8 = @splat(0);
    var seen_shutdown: u8 = 0;
    var total_drained: usize = 0;

    const dl = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
    var batch: [7]endpoint.EndpointEvent = undefined;
    while (total_drained < normal_ids.items.len + revoke_ids.len + 1) {
        const dr = try testDrainWait(&cli, &batch, dl);
        for (batch[0..dr.count]) |ev| {
            total_drained += 1;
            const oid = ev.op_completed.op_id.toInt();
            var matched = false;
            for (normal_ids.items, 0..) |nid, idx| {
                if (nid == oid) {
                    seen_normal[idx] += 1;
                    matched = true;
                    break;
                }
            }
            if (!matched) {
                for (revoke_ids, 0..) |rid, idx| {
                    if (rid == oid) {
                        seen_revoke[idx] += 1;
                        switch (ev.op_completed.result) {
                            .peer_revoked => |r| try r,
                            else => return error.UnexpectedEventType,
                        }
                        matched = true;
                        break;
                    }
                }
            }
            if (!matched and oid == sd_id) {
                seen_shutdown += 1;
                try std.testing.expectEqual(endpoint.OpResult.shutdown_complete, ev.op_completed.result);
                matched = true;
            }
            try std.testing.expect(matched);
        }
    }
    for (seen_normal) |cnt| try std.testing.expectEqual(@as(u8, 1), cnt);
    for (seen_revoke) |cnt| try std.testing.expectEqual(@as(u8, 1), cnt);
    try std.testing.expectEqual(@as(u8, 1), seen_shutdown);

    // Part B: Undrained `.stream_opened` and `.stream_read` pooled `EventBuffer` MUST be
    // cleaned up cleanly on `deinit()` with ZERO leaks in `std.testing.allocator`!
    var cli2 = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x93)),
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_streams_per_connection = 8 },
    });
    defer cli2.deinit();
    try cli2.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c2 = try cli2.connect(srv.peerId(), alpn);
    defer c2.close();
    var s2 = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s2.close();

    var c2_st = try c2.openStream();
    defer c2_st.close();
    try c2_st.writeAllWithOptions("hi", .{ .timeout_ms = 2000 });
    var s2_st = try s2.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s2_st.close();
    var hi_buf: [2]u8 = undefined;
    _ = try s2_st.readWithOptions(&hi_buf, .{ .timeout_ms = 2000 });
    try s2_st.writeAllWithOptions("payload-for-undrained-read-buffer", .{ .timeout_ms = 2000 });

    // Submit BOTH an async openStream AND an async read, let them complete into EventRing,
    // and NEVER drain them before `shutdown` + `deinit`!
    const op_open = try cli2.submitOpenStream(&c2, .{});
    const op_read = try cli2.submitRead(&c2_st, 1024);
    try testWaitEventRingOp(cli2.state.?, op_open, 3000);
    try testWaitEventRingOp(cli2.state.?, op_read, 3000);
    const op_sd = try cli2.submitShutdown();
    try testWaitEventRingOp(cli2.state.?, op_sd, 3000);
}

test "P0-3: submitRevokePeer fences synchronously under worker+slot exhaustion, scrubs queued reads/handles, survives re-enroll, and reports OOM reliably" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "p03-revoke-sync/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x94)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 4, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });
    var srv_gate = TestWakeGate{ .io = io };
    try srv.setHostWaker(.{ .ctx = &srv_gate, .wake_fn = TestWakeGate.wake });
    defer srv.setHostWaker(null) catch {};

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x95)),
        .limits = .{ .max_workers = 4, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    var c_st = try c_conn.openStream();
    defer c_st.close();
    try c_st.writeAllWithOptions("secret-before-revoke", .{ .timeout_ms = 2000 });
    var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_st.close();

    // Queue a completed `.stream_read` (with pooled EventBuffer) AND a completed `.stream_opened`
    // in `srv`'s EventRing without draining them!
    const op_read_queued = try srv.submitRead(&s_st, 1024);
    const op_open_queued = try srv.submitOpenStream(&s_conn, .{});
    try testWaitEventRingOp(srv.state.?, op_read_queued, 3000);
    try testWaitEventRingOp(srv.state.?, op_open_queued, 3000);

    // Exhaust ALL remaining worker budget on `srv` (so `reserveWorker()` returns ResourceExhausted)
    // AND exhaust ALL ordinary op slots (256/256 full via `.bulk` empty writes)!
    s_st.setClass(.bulk);
    const srv_st = srv.state.?;
    var held_workers: usize = 0;
    while (srv_st.tracker.reserveWorker()) |_| {
        held_workers += 1;
    } else |_| {}
    defer for (0..held_workers) |_| srv_st.tracker.releaseWorker();

    var filler_ids: std.ArrayListUnmanaged(u128) = .empty;
    defer filler_ids.deinit(alloc);
    const fill_dl = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
    while (true) {
        if (srv.submitWrite(&s_st, "")) |fid| {
            try filler_ids.append(alloc, fid.toInt());
        } else |err| switch (err) {
            error.Busy => try srv_gate.waitUntil(&srv, fill_dl),
            error.CapacityUnavailable => break,
            else => return err,
        }
    }
    try std.testing.expectEqual(@as(usize, 256), filler_ids.items.len);

    // 1. `submitRevokePeer` MUST succeed even when ALL workers AND ALL normal op slots are exhausted!
    const rev_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    const op_rev = while (true) {
        if (try testRetryBusy(&srv_gate, &srv, rev_dl, srv.submitRevokePeer(cli.peerId()))) |id| break id;
    };

    // 2. BEFORE any drain or Reactor turn: logical fencing MUST ALREADY BE ACTIVE!
    try std.testing.expect(srv_st.isPeerRevoked(cli.peerId()));
    try std.testing.expectError(error.PeerRevoked, srv.submitOpenStream(&s_conn, .{}));
    try std.testing.expectError(error.PeerRevoked, srv.submitRead(&s_st, 64));
    try std.testing.expectError(error.PeerRevoked, srv.submitWrite(&s_st, "x"));

    // 3. Re-enroll `cli` IMMEDIATELY (before draining or waiting for teardown):
    //    pre-revocation `s_conn` MUST stay fenced (`PeerRevoked`), never revived!
    try srv.enrollPeer(cli.peerId(), &.{});
    try std.testing.expectError(error.PeerRevoked, srv.submitOpenStream(&s_conn, .{}));
    try std.testing.expectError(error.PeerRevoked, srv.submitRead(&s_st, 64));
    try std.testing.expectError(error.PeerRevoked, srv.submitWrite(&s_st, "x"));

    // Release held workers so new connection admission works later, then drain all events.
    for (0..held_workers) |_| srv_st.tracker.releaseWorker();
    held_workers = 0;

    var saw_read_scrubbed = false;
    var saw_open_scrubbed = false;
    var saw_revoked_ok = false;
    const dl = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
    var ev_buf: [16]endpoint.EndpointEvent = undefined;
    while (!saw_read_scrubbed or !saw_open_scrubbed or !saw_revoked_ok) {
        const dr = try testDrainWait(&srv, &ev_buf, dl);
        for (ev_buf[0..dr.count]) |ev| {
            const oid = ev.op_completed.op_id.toInt();
            if (oid == op_read_queued.toInt()) {
                saw_read_scrubbed = true;
                switch (ev.op_completed.result) {
                    .err => |e| try std.testing.expectEqual(error.PeerRevoked, e),
                    else => return error.StaleReadDeliveredAfterRevoke,
                }
            } else if (oid == op_open_queued.toInt()) {
                saw_open_scrubbed = true;
                switch (ev.op_completed.result) {
                    .err => |e| try std.testing.expectEqual(error.PeerRevoked, e),
                    .stream_opened => |s_val| {
                        var s = s_val;
                        s.close();
                        return error.StaleStreamHandleDeliveredAfterRevoke;
                    },
                    else => return error.StaleStreamHandleDeliveredAfterRevoke,
                }
            } else if (oid == op_rev.toInt()) {
                saw_revoked_ok = true;
                switch (ev.op_completed.result) {
                    .peer_revoked => |r| try r,
                    else => return error.ExpectedPeerRevoked,
                }
            } else {
                // Cleanup any unexpected stream/buffer from filler ops if needed.
                switch (ev.op_completed.result) {
                    .stream_opened => |s_val| {
                        var s = s_val;
                        s.close();
                    },
                    .stream_read => |rd| srv.releaseEventBuffer(rd.buf),
                    else => {},
                }
            }
        }
    }
    try std.testing.expect(s_conn.isClosed());

    // Brand-new connection AFTER re-enroll succeeds cleanly!
    var c_new = try cli.connect(srv.peerId(), alpn);
    defer c_new.close();
    var s_new = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_new.close();

    // 4. Reliable OOM persistence failure result: fill `st.peers` to its current hashmap
    //    capacity so the next insert MUST allocate, then fill `tracked_memory_bytes` to
    //    ceiling and verify `submitRevokePeer` still delivers `.peer_revoked = error.OutOfMemory`!
    {
        var pad_i: u8 = 0;
        while (true) : (pad_i += 1) {
            srv_st.mutex.lockUncancelable(io);
            const full = srv_st.peers.count() > 0 and srv_st.peers.count() >= (srv_st.peers.capacity() * 4) / 5;
            srv_st.mutex.unlock(io);
            if (full) break;
            try srv.enrollPeer(.{ .bytes = @splat(0xB0 +% pad_i) }, &.{});
        }
    }
    const snap_before = srv_st.tracker.snapshot();
    const fill_bytes = srv_st.limits.max_tracked_memory - snap_before.tracked_memory_bytes;
    const hog = try srv_st.allocator().alloc(u8, fill_bytes);
    defer srv_st.allocator().free(hog);

    const unknown_peer = PeerId{ .bytes = @splat(0xEE) };
    const op_rev_oom = try srv.submitRevokePeer(unknown_peer);
    var saw_oom = false;
    const dl2 = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (!saw_oom) {
        const dr = try testDrainWait(&srv, &ev_buf, dl2);
        for (ev_buf[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.toInt() == op_rev_oom.toInt()) {
                saw_oom = true;
                switch (ev.op_completed.result) {
                    .peer_revoked => |r| try std.testing.expectError(error.OutOfMemory, r),
                    else => return error.ExpectedPeerRevokedOom,
                }
            }
        }
    }
}

test "P0-4: host async hot path does not stall on ep.mutex/client_init_mutex holds and setHostWaker(null) enforces callback barrier" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "p04-hotpath-barrier/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x96)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x97)),
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    var c_st = try c_conn.openStream();
    defer c_st.close();
    try c_st.writeAllWithOptions("hi", .{ .timeout_ms = 2000 });
    var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_st.close();
    var hi_buf: [2]u8 = undefined;
    _ = try s_st.readWithOptions(&hi_buf, .{ .timeout_ms = 2000 });

    // Part A: Pause BOTH `ep.mutex` AND `ep.client_init_mutex` for 80ms while the host
    // executes async hot-path calls (`submitOpenStream`, `submitRead`, `submitWrite`,
    // `cancelOp`, `drainEvents`, `rearmHostWaker`). None may stall on those locks!
    const srv_st = srv.state.?;
    var locks_ready_ev: std.Io.Event = .unset;
    var g: std.Io.Group = .init;
    try g.concurrent(io, struct {
        fn hold(my_io: std.Io, ep_st: *EndpointState, ready: *std.Io.Event) void {
            ep_st.client_init_mutex.lockUncancelable(my_io);
            defer ep_st.client_init_mutex.unlock(my_io);
            ep_st.mutex.lockUncancelable(my_io);
            defer ep_st.mutex.unlock(my_io);
            ready.set(my_io);
            my_io.sleep(.fromMilliseconds(80), .awake) catch {};
        }
    }.hold, .{ io, srv_st, &locks_ready_ev });
    locks_ready_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };

    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    const op_r = try srv.submitRead(&s_st, 64);
    const op_w = try srv.submitWrite(&s_st, "ok");
    const op_o = try srv.submitOpenStream(&s_conn, .{});
    srv.cancelOp(op_r);
    var scratch: [8]endpoint.EndpointEvent = undefined;
    _ = srv.drainEvents(&scratch);
    _ = srv.rearmHostWaker();
    const hot_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
    try g.await(io);

    // Must complete well under the 80ms paused lock window!
    try std.testing.expect(hot_us < 25_000);
    _ = op_w;
    _ = op_o;

    // Drain Part A completions cleanly before Part B.
    const dl_a = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    var drained_a: usize = 0;
    while (drained_a < 3) {
        const dr = try testDrainWait(&srv, &scratch, dl_a);
        for (scratch[0..dr.count]) |ev| {
            drained_a += 1;
            switch (ev.op_completed.result) {
                .stream_opened => |sv| {
                    var s = sv;
                    s.close();
                },
                .stream_read => |rd| srv.releaseEventBuffer(rd.buf),
                else => {},
            }
        }
    }

    // Part B: Waker unregister callback barrier.
    // Install a HostWaker that sleeps 60ms inside `wake_fn`; once `wake_fn` has started,
    // `setHostWaker(null)` MUST wait until `wake_fn` returns so freeing `ctx` cannot UAF!
    const BarrierCtx = struct {
        io: std.Io,
        entered_ev: std.Io.Event = .unset,
        exited: std.atomic.Value(bool) = .init(false),
        fn wakeFn(raw: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.entered_ev.set(self.io);
            self.io.sleep(.fromMilliseconds(60), .awake) catch {};
            self.exited.store(true, .release);
        }
    };
    var bctx = BarrierCtx{ .io = io };
    try srv.setHostWaker(.{ .ctx = &bctx, .wake_fn = BarrierCtx.wakeFn });

    // Trigger a completion on `srv` so the Reactor invokes `BarrierCtx.wakeFn`.
    _ = try srv.submitWrite(&s_st, "trigger-waker");
    bctx.entered_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };

    // Unregistering while `wake_fn` is in-flight MUST block until `wake_fn` has returned!
    try srv.setHostWaker(null);
    try std.testing.expect(bctx.exited.load(.acquire));
}

test "P0-3b: deterministic publish-vs-revoke gate blocks stale read and stream_opened even across immediate re-enroll" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "p03b-publish-gate/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x98)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x99)),
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    var c_st = try c_conn.openStream();
    defer c_st.close();
    try c_st.writeAllWithOptions("gated-secret-payload", .{ .timeout_ms = 2000 });
    var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_st.close();

    // Ensure AsyncState exists and install a deterministic gate that pauses the Reactor
    // AFTER its `isPeerOpRevoked` check and right BEFORE `events.pushGuaranteed`!
    const Gate = struct {
        io: std.Io,
        mu: std.Io.Mutex = .init,
        target_op: ?endpoint.OpId = null,
        paused_ev: std.Io.Event = .unset,
        release_ev: std.Io.Event = .unset,
        timed_out: std.atomic.Value(bool) = .init(false),
        fn beforePublish(raw: ?*anyopaque, op_id: endpoint.OpId) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            self.mu.lockUncancelable(self.io);
            const target = self.target_op;
            self.mu.unlock(self.io);
            const t = target orelse return;
            if (!op_id.eql(t)) return;
            self.paused_ev.set(self.io);
            self.release_ev.waitTimeout(self.io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| {
                if (err == error.Timeout) self.timed_out.store(true, .release);
            };
        }
    };
    try srv.setHostWaker(null);
    const as = srv.state.?.async_state.?;

    // Test BOTH `.read` AND `.open_stream` across the exact pause window + immediate re-enroll!
    inline for (.{ true, false }) |is_read_case| {
        if (!is_read_case) {
            // Re-establish fresh connection for the second sub-case after first revoke+re-enroll.
            c_st.close();
            s_st.close();
            c_conn.close();
            s_conn.close();
            c_conn = try cli.connect(srv.peerId(), alpn);
            s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
            c_st = try c_conn.openStream();
            try c_st.writeAllWithOptions("x", .{ .timeout_ms = 2000 });
            s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
            var xb: [1]u8 = undefined;
            _ = try s_st.readWithOptions(&xb, .{ .timeout_ms = 2000 });
        }

        var gate = Gate{ .io = io };
        as.test_before_publish_ctx = &gate;
        as.test_before_publish_fn = Gate.beforePublish;
        defer {
            gate.release_ev.set(io);
            as.test_before_publish_fn = null;
            as.test_before_publish_ctx = null;
        }

        // Hold `gate.mu` across submission so `beforePublish` cannot observe `target_op == null`
        // if the Reactor steps the op immediately before we publish `gated_op`.
        gate.mu.lockUncancelable(io);
        const gated_op = blk: {
            errdefer gate.mu.unlock(io);
            break :blk if (is_read_case)
                try srv.submitRead(&s_st, 1024)
            else
                try srv.submitOpenStream(&s_conn, .{});
        };
        gate.target_op = gated_op;
        gate.mu.unlock(io);

        // Wait until Reactor has passed its `isPeerOpRevoked` check and paused right BEFORE `pushGuaranteed`!
        gate.paused_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => return error.DeadlineExceeded,
            error.Canceled => return error.Canceled,
        };

        // While Reactor is paused AFTER its check and BEFORE `pushGuaranteed`:
        // 1) Host calls `submitRevokePeer` (synchronous fence + first scrub see empty ring!)
        const op_rev = try srv.submitRevokePeer(cli.peerId());
        // 2) Host immediately re-enrolls `cli`!
        try srv.enrollPeer(cli.peerId(), &.{});
        // 3) Unpause Reactor so it executes `pushGuaranteed`, and IMMEDIATELY drain
        //    to grab `gated_op` BEFORE Reactor's next turn can run `.revoke_peer`!
        gate.release_ev.set(io);

        var saw_gated = false;
        var saw_rev = false;
        var ev_buf: [8]endpoint.EndpointEvent = undefined;
        const dl_d = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        while (!saw_gated or !saw_rev) {
            const dr = try testDrainWait(&srv, &ev_buf, dl_d);
            for (ev_buf[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.toInt() == gated_op.toInt()) {
                    saw_gated = true;
                    switch (ev.op_completed.result) {
                        .err => |e| try std.testing.expectEqual(error.PeerRevoked, e),
                        .stream_read => |rd| {
                            srv.releaseEventBuffer(rd.buf);
                            return error.StaleReadEscapedPublishGate;
                        },
                        .stream_opened => |sv| {
                            var s = sv;
                            s.close();
                            return error.StaleStreamEscapedPublishGate;
                        },
                        else => return error.UnexpectedGatedResult,
                    }
                } else if (ev.op_completed.op_id.toInt() == op_rev.toInt()) {
                    saw_rev = true;
                    switch (ev.op_completed.result) {
                        .peer_revoked => |r| try r,
                        else => return error.ExpectedPeerRevoked,
                    }
                }
            }
        }
        try std.testing.expect(!gate.timed_out.load(.acquire));
    }
}

test "M2-4: SSL_new_stream null distinguishes remote MAX_STREAMS credit exhaustion from OOM, closed, and permanent errors" {
    const async_api_mod = @import("async_api.zig");
    const c_ssl = openssl.c;
    const oom_err: c_ulong = @intCast((@as(u64, @intCast(c_ssl.ERR_LIB_SSL)) << c_ssl.ERR_LIB_OFFSET) | @as(u64, @intCast(c_ssl.ERR_R_MALLOC_FAILURE)));
    const limited_err: c_ulong = @intCast((@as(u64, @intCast(c_ssl.ERR_LIB_SSL)) << c_ssl.ERR_LIB_OFFSET) | @as(u64, @intCast(c_ssl.SSL_R_STREAM_COUNT_LIMITED)));
    const perm_err: c_ulong = @intCast((@as(u64, @intCast(c_ssl.ERR_LIB_SSL)) << c_ssl.ERR_LIB_OFFSET) | @as(u64, @intCast(c_ssl.SSL_R_NO_STREAM)));

    // 1. Classification matrix: ONLY `(open, got_avail && avail==0, 0|STREAM_COUNT_LIMITED)` may park (`null`).
    try std.testing.expectEqual(@as(?anyerror, null), async_api_mod.classifyNewStreamNull(false, true, 0, limited_err));
    try std.testing.expectEqual(@as(?anyerror, null), async_api_mod.classifyNewStreamNull(false, true, 0, 0));
    try std.testing.expectEqual(@as(?anyerror, error.ConnectionLost), async_api_mod.classifyNewStreamNull(true, true, 0, limited_err));
    try std.testing.expectEqual(@as(?anyerror, error.OutOfMemory), async_api_mod.classifyNewStreamNull(false, true, 0, oom_err));
    try std.testing.expectEqual(@as(?anyerror, error.OpenSslError), async_api_mod.classifyNewStreamNull(false, true, 5, limited_err));
    try std.testing.expectEqual(@as(?anyerror, error.OpenSslError), async_api_mod.classifyNewStreamNull(false, true, 5, 0));
    try std.testing.expectEqual(@as(?anyerror, error.OpenSslError), async_api_mod.classifyNewStreamNull(false, false, 0, 0));
    try std.testing.expectEqual(@as(?anyerror, error.OpenSslError), async_api_mod.classifyNewStreamNull(false, true, 0, perm_err));

    // 2. Live connection fault injection: OOM and permanent errors on `SSL_new_stream` MUST
    //    fail immediately (never park forever even when connection is alive!).
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "m2-4-new-stream/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };
    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xA1)),
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xA2)),
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    try cli.setHostWaker(null);
    const as = cli.state.?.async_state.?;
    defer as.test_force_new_stream_null_reason.store(0, .release);

    // Fault A: OOM reason -> immediate `error.OutOfMemory`
    as.test_force_new_stream_null_reason.store(c_ssl.ERR_R_MALLOC_FAILURE, .release);
    const op_oom = try cli.submitOpenStream(&c_conn, .{});
    var ev_buf: [4]endpoint.EndpointEvent = undefined;
    var got_oom = false;
    const dl1 = std.Io.Clock.awake.now(io).nanoseconds + 1 * std.time.ns_per_s;
    while (!got_oom) {
        const dr = try testDrainWait(&cli, &ev_buf, dl1);
        for (ev_buf[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_oom)) {
                got_oom = true;
                switch (ev.op_completed.result) {
                    .err => |e| try std.testing.expectEqual(error.OutOfMemory, e),
                    else => return error.ExpectedOomOnNewStream,
                }
            }
        }
    }

    // Fault B: Permanent SSL error (`SSL_R_NO_STREAM`) -> immediate `error.OpenSslError`
    as.test_force_new_stream_null_reason.store(c_ssl.SSL_R_NO_STREAM, .release);
    const op_perm = try cli.submitOpenStream(&c_conn, .{});
    var got_perm = false;
    const dl2 = std.Io.Clock.awake.now(io).nanoseconds + 1 * std.time.ns_per_s;
    while (!got_perm) {
        const dr = try testDrainWait(&cli, &ev_buf, dl2);
        for (ev_buf[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_perm)) {
                got_perm = true;
                switch (ev.op_completed.result) {
                    .err => |e| try std.testing.expectEqual(error.OpenSslError, e),
                    else => return error.ExpectedOpenSslErrOnNewStream,
                }
            }
        }
    }
}

test "M2-2: submitAcceptConnection binds protocol_gen and submitConnect binds start_rev_seq at submission time" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "m2-2-submit-gen/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xA3)),
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });
    var srv_gate = TestWakeGate{ .io = io };
    try srv.setHostWaker(.{ .ctx = &srv_gate, .wake_fn = TestWakeGate.wake });
    defer srv.setHostWaker(null) catch {};

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xA4)),
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});
    try cli.setHostWaker(null);
    // Start client Reactor so we can pause it deterministically.
    try dial.ensureReactorStarted(cli.state.?);

    // Part A: Suspend `srv`'s async stepping -> submitAcceptConnection (gen 1) -> unregister + re-register (gen 2)
    //         -> resume async stepping -> connect on gen 2. Old accept MUST fail `ProtocolNotRegistered`,
    //         NOT steal the gen-2 connection!
    const srv_as = srv.state.?.async_state.?;
    srv_as.test_pause_step.store(true, .release);
    defer srv_as.test_pause_step.store(false, .release);
    const op_old_acc = try srv.submitAcceptConnection(alpn);
    srv.unregisterProtocol(alpn);
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });
    srv_as.test_pause_step.store(false, .release);
    srv.state.?.reactor_wake.signal();

    var c_gen2 = try cli.connect(srv.peerId(), alpn);
    defer c_gen2.close();

    var ev_buf: [8]endpoint.EndpointEvent = undefined;
    var saw_old_acc = false;
    const dl_a = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (!saw_old_acc) {
        const dr = try testDrainWait(&srv, &ev_buf, dl_a);
        for (ev_buf[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_old_acc)) {
                saw_old_acc = true;
                switch (ev.op_completed.result) {
                    .err => |e| try std.testing.expectEqual(error.ProtocolNotRegistered, e),
                    .connection_accepted => |cn| {
                        var cc = cn;
                        cc.close();
                        return error.OldAcceptStoleNewGenConnection;
                    },
                    else => return error.UnexpectedOldAcceptResult,
                }
            }
        }
    }
    // Fresh gen-2 accept receives the gen-2 connection cleanly (bounded retry on transient Busy)!
    const dl_sub = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    const op_new_acc = while (true) {
        if (try testRetryBusy(&srv_gate, &srv, dl_sub, srv.submitAcceptConnection(alpn))) |id| break id;
    };
    var s_gen2: ?Connection = null;
    defer if (s_gen2) |*sc| sc.close();
    const dl_a2 = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (s_gen2 == null) {
        const dr = try testDrainWait(&srv, &ev_buf, dl_a2);
        for (ev_buf[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_new_acc)) {
                switch (ev.op_completed.result) {
                    .connection_accepted => |cn| s_gen2 = cn,
                    else => return error.ExpectedGen2Accept,
                }
            }
        }
    }

    // Part B: Suspend `cli`'s async stepping -> submitConnect (before revoke) -> revokePeer + re-enroll
    //         -> resume async stepping. Old pre-revoke `submitConnect` MUST fail `PeerRevoked` (NOT connect!),
    //         while a fresh post-reenroll `submitConnect` succeeds!
    const cli_as = cli.state.?.async_state.?;
    cli_as.test_pause_step.store(true, .release);
    defer cli_as.test_pause_step.store(false, .release);
    const op_old_dial = try cli.submitConnect(srv.peerId(), alpn, .{ .timeout_ms = 3000 });
    try cli.revokePeer(srv.peerId());
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});
    cli_as.test_pause_step.store(false, .release);
    cli.state.?.reactor_wake.signal();

    var saw_old_dial = false;
    const dl_b = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (!saw_old_dial) {
        const dr = try testDrainWait(&cli, &ev_buf, dl_b);
        for (ev_buf[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_old_dial)) {
                saw_old_dial = true;
                switch (ev.op_completed.result) {
                    .err => |e| try std.testing.expectEqual(error.PeerRevoked, e),
                    .connected => |cn| {
                        var cc = cn;
                        cc.close();
                        return error.PreRevokeDialRevivedAcrossReenroll;
                    },
                    else => return error.UnexpectedOldDialResult,
                }
            }
        }
    }
}

test "M2-1: async submitConnect/submitConnectAddress parity (pre-cancel, override candidates, silent->good expiry, pure Relay, wrong hint, dual-family trap 0 packets)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "m2-1-dial-parity/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xA5)),
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xA6)),
    });
    defer cli.deinit();
    var cli_gate = TestWakeGate{ .io = io };
    try cli.setHostWaker(.{ .ctx = &cli_gate, .wake_fn = TestWakeGate.wake });
    defer cli.setHostWaker(null) catch {};

    const srv_addr_udp = srv.listenAddress().?;
    var pa_real = PeerAddress.fromPeerId(srv.peerId());
    try pa_real.addDirect(srv_addr_udp, null);

    // 1. Uniform O(1) lock-free `cancelOp` MUST wake the Reactor and abort a 5s parked
    //    `submitConnect` and `submitConnectAddress` promptly with zero `CancelToken` pointer lifetime!
    const live_sink = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer live_sink.close(io);
    var pa_silent = PeerAddress.fromPeerId(srv.peerId());
    try pa_silent.addDirect(live_sink.address, null);
    const op_live_cancel_addr = try cli.submitConnectAddress(pa_silent, alpn, .{ .timeout_ms = 5000 });
    const op_live_cancel_peer = try cli.submitConnect(srv.peerId(), alpn, .{
        .candidates = &.{.{ .address = live_sink.address }},
        .timeout_ms = 5000,
    });
    try testReactorFullTurnBarrier(cli.state.?);
    try std.testing.expectEqual(@as(u32, 2), cli.budgetSnapshot().active_handshakes);
    const cancel_t0 = std.Io.Clock.awake.now(io).nanoseconds;
    cli.cancelOp(op_live_cancel_addr);
    cli.cancelOp(op_live_cancel_peer);
    var cancel_ev_buf: [8]endpoint.EndpointEvent = undefined;
    var saw_cancel_addr = false;
    var saw_cancel_peer = false;
    while (!saw_cancel_addr or !saw_cancel_peer) {
        const dr = testDrainWait(&cli, &cancel_ev_buf, cancel_t0 + 500 * std.time.ns_per_ms) catch |err| switch (err) {
            error.DeadlineExceeded => return error.LiveCancelTooSlow,
            else => return err,
        };
        for (cancel_ev_buf[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_live_cancel_addr)) {
                try std.testing.expectEqual(endpoint.OpResult{ .err = error.Canceled }, ev.op_completed.result);
                saw_cancel_addr = true;
            } else if (ev.op_completed.op_id.eql(op_live_cancel_peer)) {
                try std.testing.expectEqual(endpoint.OpResult{ .err = error.Canceled }, ev.op_completed.result);
                saw_cancel_peer = true;
            }
        }
    }
    try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - cancel_t0 < 250 * std.time.ns_per_ms);

    // 2. Explicit `opts.candidates` override (owned copy — mutate caller slice immediately after submit!)
    //    Peer is enrolled with a silent trap; override points at real server; trap receives 0 UDP packets!
    const trap_enrolled = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_enrolled.close(io);
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = trap_enrolled.address }});

    var override_buf = [_]identity.AddressCandidate{.{ .address = srv_addr_udp }};
    const op_ovr = try cli.submitConnect(srv.peerId(), alpn, .{
        .candidates = &override_buf,
        .timeout_ms = 3000,
    });
    // Clobber caller stack slice right after submit to verify `AsyncDialMachine` owns its copy!
    override_buf[0] = .{ .address = trap_enrolled.address };

    var ev_buf: [8]endpoint.EndpointEvent = undefined;
    var conn_ovr: ?Connection = null;
    defer if (conn_ovr) |*c_h| c_h.close();
    const dl_ovr = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (conn_ovr == null) {
        const dr = try testDrainWait(&cli, &ev_buf, dl_ovr);
        for (ev_buf[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_ovr)) {
                switch (ev.op_completed.result) {
                    .connected => |cn| conn_ovr = cn,
                    else => return error.ExpectedOverrideConnectSuccess,
                }
            }
        }
    }
    var s_ovr = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer s_ovr.close();
    try std.testing.expect(try checkUdpTrapEmpty(io, &trap_enrolled));

    // 3. First silent candidate expires (120ms) -> automatically advances to second good candidate and succeeds!
    const silent_sink = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer silent_sink.close(io);
    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
    const seq_cands = [_]identity.AddressCandidate{
        .{ .address = silent_sink.address, .expires_at_ns = now_ns + 120 * std.time.ns_per_ms },
        .{ .address = srv_addr_udp, .expires_at_ns = null },
    };
    const op_fb = try cli.submitConnect(srv.peerId(), alpn, .{
        .candidates = &seq_cands,
        .timeout_ms = 3000,
    });
    var conn_fb: ?Connection = null;
    defer if (conn_fb) |*c_h| c_h.close();
    const dl_fb = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (conn_fb == null) {
        const dr = try testDrainWait(&cli, &ev_buf, dl_fb);
        for (ev_buf[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_fb)) {
                switch (ev.op_completed.result) {
                    .connected => |cn| conn_fb = cn,
                    else => return error.ExpectedSecondCandidateFallbackSuccess,
                }
            }
        }
    }
    var s_fb = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer s_fb.close();

    // 4. Relay-bound client parity: pure Relay hint, direct + wrong relay hint, and dual-family traps (0 UDP packets!).
    var rcli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xA7)),
    });
    defer rcli.deinit();
    var rcli_gate = TestWakeGate{ .io = io };
    try rcli.setHostWaker(.{ .ctx = &rcli_gate, .wake_fn = TestWakeGate.wake });
    defer rcli.setHostWaker(null) catch {};

    const st_r = rcli.state.?;
    const cl_r = try ensureClientEngine(st_r, .ip4);
    const trap_logical = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_logical.close(io);
    const trap_dir4 = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_dir4.close(io);
    const trap_dir6 = try (std.Io.net.IpAddress{ .ip6 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp, .ip6_only = true });
    defer trap_dir6.close(io);

    const svc_a = std.Io.net.IpAddress{ .ip4 = .loopback(14553) };
    const svc_b = std.Io.net.IpAddress{ .ip4 = .loopback(14554) };
    var route = path.Route{
        .logical = trap_logical.address,
        .peer = srv.peerId(),
        .active = .relay,
        .failed = false,
        .opening = false,
        .tracker = &st_r.tracker,
    };
    var ptrs = [_]*path.Route{&route};
    var slots = [_]RelayPeerSlot{.{
        .peer = srv.peerId(),
        .initial = .relay,
        .client_route = &route,
    }};
    var sess = RelaySession{
        .service_address = svc_a,
        .client = cl_r,
        .strict_routes = true,
        .client_routes = &ptrs,
        .peers = &slots,
    };
    cl_r.mutex.lockUncancelable(io);
    cl_r.port.routes = &ptrs;
    cl_r.port.strict_routes = true;
    cl_r.mutex.unlock(io);
    st_r.client_init_mutex.lockUncancelable(io);
    st_r.relay_session = &sess;
    st_r.client_init_mutex.unlock(io);
    defer {
        st_r.client_init_mutex.lockUncancelable(io);
        st_r.relay_session = null;
        st_r.client_init_mutex.unlock(io);
        cl_r.mutex.lockUncancelable(io);
        route.clear();
        cl_r.port.routes = &.{};
        cl_r.port.strict_routes = false;
        cl_r.mutex.unlock(io);
    }

    const awaitAsyncErr = struct {
        fn wait(ep: *Endpoint, my_io: std.Io, op_id: endpoint.OpId) anyerror!void {
            var buf: [4]endpoint.EndpointEvent = undefined;
            const dl = std.Io.Clock.awake.now(my_io).nanoseconds + 3 * std.time.ns_per_s;
            while (true) {
                const dr = try testDrainWait(ep, &buf, dl);
                for (buf[0..dr.count]) |ev| {
                    if (ev.op_completed.op_id.eql(op_id)) {
                        return switch (ev.op_completed.result) {
                            .err => |e| e,
                            .connected => |cn| blk: {
                                var cc = cn;
                                cc.close();
                                break :blk error.UnexpectedConnected;
                            },
                            else => error.UnexpectedEvent,
                        };
                    }
                }
            }
        }
    }.wait;

    // 4a. Direct (both IPv4 + IPv6 traps) + wrong relay_hint (`svc_b`) -> MUST fail `NoRoute` with 0 UDP packets!
    var pa_wrong_hint = PeerAddress.fromPeerId(srv.peerId());
    try pa_wrong_hint.addDirect(trap_dir4.address, null);
    try pa_wrong_hint.addDirect(trap_dir6.address, null);
    try pa_wrong_hint.setRelayHint(.{ .address = svc_b });
    const dl_wh = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    const op_wh = while (true) {
        if (try testRetryBusy(&rcli_gate, &rcli, dl_wh, rcli.submitConnectAddress(pa_wrong_hint, alpn, .{ .timeout_ms = 500 }))) |id| break id;
    };
    try std.testing.expectError(error.NoRoute, awaitAsyncErr(&rcli, io, op_wh));
    try std.testing.expect(try checkUdpTrapEmpty(io, &trap_dir4));
    try std.testing.expect(try checkUdpTrapEmpty(io, &trap_dir6));
    try std.testing.expect(try checkUdpTrapEmpty(io, &trap_logical));

    // 4b. Pure Relay-hint-only PeerAddress with matching `svc_a` -> routes strictly via Relay queue (0 UDP on trap_logical)!
    var pa_pure_relay = PeerAddress.fromPeerId(srv.peerId());
    try pa_pure_relay.setRelayHint(.{ .address = svc_a });
    const dl_pr = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    const op_pr = while (true) {
        if (try testRetryBusy(&rcli_gate, &rcli, dl_pr, rcli.submitConnectAddress(pa_pure_relay, alpn, .{ .timeout_ms = 120 }))) |id| break id;
    };
    try std.testing.expectError(error.DeadlineExceeded, awaitAsyncErr(&rcli, io, op_pr));
    cl_r.mutex.lockUncancelable(io);
    const queued_on_relay = route.pop() != null;
    route.clear();
    cl_r.mutex.unlock(io);
    try std.testing.expect(queued_on_relay);
    try std.testing.expect(try checkUdpTrapEmpty(io, &trap_logical));
}

test "M2-3: host async steps are bounded, retryable, and wake-on-unlock under lock contention while preserving revocation linearization" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "m2-3-lock-contention/v1";
    const AsyncStateType = @import("async_api.zig").AsyncState;
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv_waker = TestWakeGate{ .io = io };
    var cli_waker = TestWakeGate{ .io = io };
    const awaitReady = struct {
        fn wait(my_io: std.Io, ev: *std.Io.Event) !void {
            ev.waitTimeout(my_io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
                error.Timeout => return error.DeadlineExceeded,
                error.Canceled => return error.Canceled,
            };
        }
    }.wait;

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xA8)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });
    try srv.setHostWaker(.{ .ctx = &srv_waker, .wake_fn = TestWakeGate.wake });
    defer srv.setHostWaker(null) catch {};

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xA9)),
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer cli.deinit();
    try cli.setHostWaker(.{ .ctx = &cli_waker, .wake_fn = TestWakeGate.wake });
    defer cli.setHostWaker(null) catch {};
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();
    var c_st = try c_conn.openStream();
    defer c_st.close();
    try c_st.writeAllWithOptions("m23", .{ .timeout_ms = 2000 });
    var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_st.close();
    var rx_init: [3]u8 = undefined;
    _ = try s_st.readWithOptions(&rx_init, .{ .timeout_ms = 2000 });

    const srv_st = srv.state.?;
    const cli_st = cli.state.?;
    const srv_as = srv_st.async_state_atomic.load(.acquire).?;
    const cli_as = cli_st.async_state_atomic.load(.acquire).?;

    var pa_srv = PeerAddress.fromPeerId(srv.peerId());
    try pa_srv.addDirect(srv.listenAddress().?, null);

    // 1. Hold `ep.mutex` on `srv` (80ms) and `cli` (80ms):
    //    `submitAcceptConnection`, `submitRevokePeer`, `submitConnect`, `submitConnectAddress`
    //    MUST return `error.Busy` in < 25ms with ZERO partial fence, AND unlock MUST fire HostWaker!
    {
        const before_srv_wakes = srv_waker.count.load(.acquire);
        const before_cli_wakes = cli_waker.count.load(.acquire);
        var ready_ev: std.Io.Event = .unset;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn hold(my_io: std.Io, a: *EndpointState, b: *EndpointState, ready: *std.Io.Event) void {
                a.mutex.lockUncancelable(my_io);
                defer a.mutex.unlock(my_io);
                b.mutex.lockUncancelable(my_io);
                defer b.mutex.unlock(my_io);
                ready.set(my_io);
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            }
        }.hold, .{ io, srv_st, cli_st, &ready_ev });
        try awaitReady(io, &ready_ev);

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try std.testing.expectError(error.Busy, srv.submitAcceptConnection(alpn));
        try std.testing.expectError(error.Busy, srv.submitRevokePeer(cli.peerId()));
        try std.testing.expectError(error.Busy, cli.submitConnect(srv.peerId(), alpn, .{}));
        try std.testing.expectError(error.Busy, cli.submitConnectAddress(pa_srv, alpn, .{}));
        const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);

        // Busy `submitRevokePeer` MUST NOT have partially fenced `s_conn`!
        try std.testing.expect(!s_conn.state.?.revoked_atomic.load(.acquire));
        try std.testing.expect(dt_us < 25_000);
        try g.await(io);

        // Unlocking `ep.mutex` MUST have fired BOTH HostWakers and made `rearmHostWaker()` report retry!
        try std.testing.expect(srv_waker.count.load(.acquire) > before_srv_wakes);
        try std.testing.expect(cli_waker.count.load(.acquire) > before_cli_wakes);
        try std.testing.expect(!srv.rearmHostWaker());
        try std.testing.expect(!cli.rearmHostWaker());
    }

    // 2. Hold `client_init_mutex` (80ms):
    //    2a. On `cli` (which called `setHostWaker(waker)` setup barrier), Reactor is ALREADY started,
    //        so `submitConnect` + `submitAcceptConnection` on `srv` MUST NOT stall and succeed immediately!
    {
        var ready_ev: std.Io.Event = .unset;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn hold(my_io: std.Io, a: *EndpointState, b: *EndpointState, ready: *std.Io.Event) void {
                a.client_init_mutex.lockUncancelable(my_io);
                defer a.client_init_mutex.unlock(my_io);
                b.client_init_mutex.lockUncancelable(my_io);
                defer b.client_init_mutex.unlock(my_io);
                ready.set(my_io);
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            }
        }.hold, .{ io, srv_st, cli_st, &ready_ev });
        try awaitReady(io, &ready_ev);

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        const op_acc = try srv.submitAcceptConnection(alpn);
        const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
        srv.cancelOp(op_acc);
        try g.await(io);
        try std.testing.expect(dt_us < 25_000);
        var tmp_ev: [4]endpoint.EndpointEvent = undefined;
        const dl_c = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        try std.testing.expectEqual(@as(usize, 1), (try testDrainWait(&srv, &tmp_ev, dl_c)).count);
    }

    //    2b. On a fresh client WITHOUT `setHostWaker(non_null)` (Reactor not yet started),
    //        holding `client_init_mutex` (80ms) MUST make `submitConnect` and `submitRevokePeer`
    //        return `error.Busy` in < 25ms (never block!) and succeed cleanly after unlock.
    {
        var cold = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = try Identity.fromSeed(@splat(0xAA)),
        });
        defer cold.deinit();
        try cold.setHostWaker(null);
        const cold_st = cold.state.?;
        var ready_ev: std.Io.Event = .unset;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn hold(my_io: std.Io, st: *EndpointState, ready: *std.Io.Event) void {
                st.client_init_mutex.lockUncancelable(my_io);
                defer st.client_init_mutex.unlock(my_io);
                ready.set(my_io);
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            }
        }.hold, .{ io, cold_st, &ready_ev });
        try awaitReady(io, &ready_ev);

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try std.testing.expectError(error.Busy, cold.submitConnectAddress(pa_srv, alpn, .{}));
        try std.testing.expectError(error.Busy, cold.submitRevokePeer(srv.peerId()));
        const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
        try g.await(io);
        try std.testing.expect(dt_us < 25_000);

        // Retry after unlock succeeds!
        const rev_op = try cold.submitRevokePeer(srv.peerId());
        var evs: [4]endpoint.EndpointEvent = undefined;
        const dr = cold.drainEvents(&evs);
        try std.testing.expectEqual(@as(usize, 1), dr.count);
        try std.testing.expect(evs[0].op_completed.op_id.eql(rev_op));
    }

    // 3. Hold `as.events.mu` (80ms): `drainEvents` returns `{0, has_more=false, contended=true}`,
    //    `rearmHostWaker` returns `true` (unlock-wake ALREADY armed -> safe to sleep without busy-spinning!),
    //    both in < 25ms, AND unlock fires HostWaker!
    {
        const before_wakes = cli_waker.count.load(.acquire);
        var ready_ev: std.Io.Event = .unset;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn hold(my_io: std.Io, as_ptr: *AsyncStateType, ready: *std.Io.Event) void {
                as_ptr.events.mu.lockUncancelable(my_io);
                defer as_ptr.events.mu.unlock(my_io);
                ready.set(my_io);
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            }
        }.hold, .{ io, cli_as, &ready_ev });
        try awaitReady(io, &ready_ev);

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        var ev_buf: [4]endpoint.EndpointEvent = undefined;
        const dr = cli.drainEvents(&ev_buf);
        const rearmed = cli.rearmHostWaker();
        const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
        try g.await(io);
        try std.testing.expect(dt_us < 25_000);
        try std.testing.expectEqual(@as(usize, 0), dr.count);
        try std.testing.expect(!dr.has_more);
        try std.testing.expect(dr.contended);
        try std.testing.expect(rearmed);
        try std.testing.expect(cli_waker.count.load(.acquire) > before_wakes);
    }

    // 4. Hold `as.slots.mu` (80ms): `submitRead` returns `error.Busy` in < 25ms, `drainEvents`
    //    STILL drains a completed event without blocking (lock-free `releaseSlot`), and unlock wakes!
    {
        const op_w = try cli.submitWrite(&c_st, "slot-drain");
        try testWaitEventRingCount(cli.state.?, 1, 2000);

        const before_wakes = cli_waker.count.load(.acquire);
        var ready_ev: std.Io.Event = .unset;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn hold(my_io: std.Io, as_ptr: *AsyncStateType, ready: *std.Io.Event) void {
                as_ptr.slots.mu.lockUncancelable(my_io);
                defer as_ptr.slots.mu.unlock(my_io);
                ready.set(my_io);
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            }
        }.hold, .{ io, cli_as, &ready_ev });
        try awaitReady(io, &ready_ev);

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try std.testing.expectError(error.Busy, cli.submitRead(&c_st, 64));
        var ev_buf: [4]endpoint.EndpointEvent = undefined;
        const dr = cli.drainEvents(&ev_buf);
        const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
        try g.await(io);
        try std.testing.expect(dt_us < 25_000);
        try std.testing.expectEqual(@as(usize, 1), dr.count);
        try std.testing.expect(evsMatchOp(ev_buf[0], op_w));
        try std.testing.expect(cli_waker.count.load(.acquire) > before_wakes);
    }

    // 5. Hold `as.inbox_mu` (80ms) -> `.bulk` `submitWrite` returns `error.Busy` in < 25ms
    //    (0 leaked slots/pool bufs) & wakes; hold `as.protected_inbox.mu` (80ms) -> short
    //    `.interactive` `submitWrite` returns `error.Busy` in < 25ms & wakes!
    {
        c_st.setClass(.bulk);
        const before_slots = cli_as.slots.active_count.load(.acquire);
        const before_wakes = cli_waker.count.load(.acquire);
        var ready_ev: std.Io.Event = .unset;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn hold(my_io: std.Io, as_ptr: *AsyncStateType, ready: *std.Io.Event) void {
                as_ptr.inbox_mu.lockUncancelable(my_io);
                defer as_ptr.inbox_mu.unlock(my_io);
                ready.set(my_io);
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            }
        }.hold, .{ io, cli_as, &ready_ev });
        try awaitReady(io, &ready_ev);

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try std.testing.expectError(error.Busy, cli.submitWrite(&c_st, "inbox-busy"));
        const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
        try g.await(io);
        try std.testing.expect(dt_us < 25_000);
        try std.testing.expectEqual(before_slots, cli_as.slots.active_count.load(.acquire));
        try std.testing.expect(cli_waker.count.load(.acquire) > before_wakes);

        c_st.setClass(.interactive);
        const before_slots_p = cli_as.slots.active_count.load(.acquire);
        const before_wakes_p = cli_waker.count.load(.acquire);
        var ready_ev_p: std.Io.Event = .unset;
        try g.concurrent(io, struct {
            fn holdP(my_io: std.Io, as_ptr: *AsyncStateType, ready: *std.Io.Event) void {
                as_ptr.protected_inbox.mu.lockUncancelable(my_io);
                defer as_ptr.protected_inbox.mu.unlock(my_io);
                ready.set(my_io);
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            }
        }.holdP, .{ io, cli_as, &ready_ev_p });
        try awaitReady(io, &ready_ev_p);

        const tp0 = std.Io.Clock.awake.now(io).nanoseconds;
        try std.testing.expectError(error.Busy, cli.submitWrite(&c_st, "prot-busy"));
        const dtp_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - tp0, std.time.ns_per_us);
        try g.await(io);
        try std.testing.expect(dtp_us < 25_000);
        try std.testing.expectEqual(before_slots_p, cli_as.slots.active_count.load(.acquire));
        try std.testing.expect(cli_waker.count.load(.acquire) > before_wakes_p);
    }

    // 6. Hold `as.pool.mu` (80ms): `submitWrite("x")` returns `error.Busy`, AND `releaseEventBuffer`
    //    returns in < 25ms via lock-free deferred return with ZERO leak; unlock fires HostWaker!
    {
        // Read the "slot-drain" bytes on `srv` to obtain a real pooled `EventBuffer`.
        const op_rd = try srv.submitRead(&s_st, 64);
        var ev_buf: [4]endpoint.EndpointEvent = undefined;
        var held_buf: endpoint.EventBuffer = .{};
        const dl_r = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        while (held_buf.isEmpty()) {
            const dr = try testDrainWait(&srv, &ev_buf, dl_r);
            for (ev_buf[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(op_rd)) {
                    held_buf = ev.op_completed.result.stream_read.buf;
                }
            }
        }

        const before_wakes = srv_waker.count.load(.acquire);
        var ready_ev: std.Io.Event = .unset;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn hold(my_io: std.Io, as_ptr: *AsyncStateType, ready: *std.Io.Event) void {
                as_ptr.pool.mu.lockUncancelable(my_io);
                defer as_ptr.pool.mu.unlock(my_io);
                ready.set(my_io);
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            }
        }.hold, .{ io, srv_as, &ready_ev });
        try awaitReady(io, &ready_ev);

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try std.testing.expectError(error.Busy, srv.submitWrite(&s_st, "pool-busy"));
        srv.releaseEventBuffer(held_buf);
        const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
        try g.await(io);
        try std.testing.expect(dt_us < 25_000);
        try std.testing.expect(srv_waker.count.load(.acquire) > before_wakes);
    }

    // 7. Hold `as.revoke_inbox_mu` (80ms) -> `submitRevokePeer` returns `error.Busy` in < 25ms with
    //    ZERO partial fence, unlock wakes, AND retry `submitRevokePeer` synchronously linearizes!
    {
        const before_wakes = srv_waker.count.load(.acquire);
        var ready_ev: std.Io.Event = .unset;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn hold(my_io: std.Io, as_ptr: *AsyncStateType, ready: *std.Io.Event) void {
                as_ptr.revoke_inbox_mu.lockUncancelable(my_io);
                defer as_ptr.revoke_inbox_mu.unlock(my_io);
                ready.set(my_io);
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            }
        }.hold, .{ io, srv_as, &ready_ev });
        try awaitReady(io, &ready_ev);

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try std.testing.expectError(error.Busy, srv.submitRevokePeer(cli.peerId()));
        const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
        try std.testing.expect(!s_conn.state.?.revoked_atomic.load(.acquire));
        try g.await(io);
        try std.testing.expect(dt_us < 25_000);
        try std.testing.expect(srv_waker.count.load(.acquire) > before_wakes);

        // Pause Reactor step BEFORE retrying `submitRevokePeer` to prove synchronous linearization!
        srv_as.test_pause_step.store(true, .release);
        const rev_op = try srv.submitRevokePeer(cli.peerId());
        try std.testing.expect(s_conn.state.?.revoked_atomic.load(.acquire));
        try std.testing.expectError(error.PeerRevoked, srv.submitRead(&s_st, 16));
        try std.testing.expectError(error.PeerRevoked, srv.submitWrite(&s_st, "x"));
        srv_as.test_pause_step.store(false, .release);
        srv_st.reactor_wake.signal();

        var ev_buf: [4]endpoint.EndpointEvent = undefined;
        var saw_rev = false;
        const dl_rev = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        while (!saw_rev) {
            const dr = try testDrainWait(&srv, &ev_buf, dl_rev);
            for (ev_buf[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(rev_op)) saw_rev = true;
            }
        }
    }

    // 8. Hold `as.shutdown_mu` (80ms) -> `submitShutdown` returns `error.Busy` in < 25ms, unlock wakes, retry succeeds!
    {
        const before_wakes = cli_waker.count.load(.acquire);
        var ready_ev: std.Io.Event = .unset;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn hold(my_io: std.Io, as_ptr: *AsyncStateType, ready: *std.Io.Event) void {
                as_ptr.shutdown_mu.lockUncancelable(my_io);
                defer as_ptr.shutdown_mu.unlock(my_io);
                ready.set(my_io);
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            }
        }.hold, .{ io, cli_as, &ready_ev });
        try awaitReady(io, &ready_ev);

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try std.testing.expectError(error.Busy, cli.submitShutdown());
        const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
        try g.await(io);
        try std.testing.expect(dt_us < 25_000);
        try std.testing.expect(cli_waker.count.load(.acquire) > before_wakes);

        const sd_op = try cli.submitShutdown();
        var ev_buf: [4]endpoint.EndpointEvent = undefined;
        var saw_sd = false;
        const dl_sd = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        while (!saw_sd) {
            const dr = try testDrainWait(&cli, &ev_buf, dl_sd);
            for (ev_buf[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(sd_op)) saw_sd = true;
            }
        }
    }
}

fn evsMatchOp(ev: endpoint.EndpointEvent, id: endpoint.OpId) bool {
    return ev.op_completed.op_id.eql(id);
}

test "M2-3c: real OS mux (kqueue/epoll) sleeps without busy-spin while events.mu held 80ms, keeps sibling progressing, wakes on unlock, and yields under sustained readiness" {
    const builtin = @import("builtin");
    const is_linux = builtin.os.tag == .linux;
    const is_darwin_or_bsd = builtin.os.tag == .macos or builtin.os.tag == .freebsd or
        builtin.os.tag == .netbsd or builtin.os.tag == .openbsd or builtin.os.tag == .dragonfly;
    if (!is_linux and !is_darwin_or_bsd) return error.SkipZigTest;

    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "m2-3c-real-mux/v1";
    const AsyncStateType = @import("async_api.zig").AsyncState;
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    const TestMux = struct {
        mux_fd: std.posix.fd_t,
        wake_rd: std.posix.fd_t,
        wake_wr: std.posix.fd_t,
        waits: u64 = 0,
        fn init() !@This() {
            if (is_linux) {
                const epfd = std.c.epoll_create1(std.os.linux.EPOLL.CLOEXEC);
                if (epfd < 0) return error.MuxInitFailed;
                errdefer _ = std.c.close(epfd);
                const efd = std.c.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
                if (efd < 0) return error.MuxInitFailed;
                errdefer _ = std.c.close(efd);
                var ev = std.os.linux.epoll_event{ .events = std.os.linux.EPOLL.IN, .data = .{ .fd = efd } };
                if (std.c.epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, efd, &ev) != 0) return error.MuxInitFailed;
                return .{ .mux_fd = epfd, .wake_rd = efd, .wake_wr = efd };
            } else {
                const kq = std.c.kqueue();
                if (kq < 0) return error.MuxInitFailed;
                errdefer _ = std.c.close(kq);
                var fds: [2]std.posix.fd_t = .{ -1, -1 };
                if (std.c.pipe(&fds) != 0) return error.MuxInitFailed;
                const nb: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
                for (fds) |fd| {
                    const fl = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
                    _ = std.c.fcntl(fd, std.c.F.SETFL, fl | nb);
                }
                const kev = [_]std.c.Kevent{.{
                    .ident = @intCast(fds[0]),
                    .filter = std.c.EVFILT.READ,
                    .flags = std.c.EV.ADD | std.c.EV.ENABLE,
                    .fflags = 0,
                    .data = 0,
                    .udata = 0,
                }};
                var empty: [0]std.c.Kevent = .{};
                if (std.c.kevent(kq, &kev, 1, &empty, 0, null) < 0) return error.MuxInitFailed;
                return .{ .mux_fd = kq, .wake_rd = fds[0], .wake_wr = fds[1] };
            }
        }
        fn deinit(self: *@This()) void {
            _ = std.c.close(self.mux_fd);
            _ = std.c.close(self.wake_rd);
            if (self.wake_wr != self.wake_rd) _ = std.c.close(self.wake_wr);
        }
        fn wakeCb(raw: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (is_linux) {
                var one: u64 = 1;
                _ = std.c.write(self.wake_wr, std.mem.asBytes(&one).ptr, @sizeOf(u64));
            } else {
                var b: [1]u8 = .{1};
                _ = std.c.write(self.wake_wr, &b, 1);
            }
        }
        fn waker(self: *@This()) endpoint.HostWaker {
            return .{ .ctx = self, .wake_fn = wakeCb };
        }
        fn waitOnce(self: *@This(), timeout_ms: i32) !bool {
            self.waits += 1;
            if (is_linux) {
                var evs: [4]std.os.linux.epoll_event = undefined;
                const rc = std.c.epoll_wait(self.mux_fd, &evs, evs.len, timeout_ms);
                if (rc <= 0) return false;
                var cnt: u64 = 0;
                while (std.c.read(self.wake_rd, std.mem.asBytes(&cnt).ptr, @sizeOf(u64)) > 0) {}
                return true;
            } else {
                var ts = std.c.timespec{
                    .sec = @divTrunc(timeout_ms, 1000),
                    .nsec = @as(isize, @rem(timeout_ms, 1000)) * 1_000_000,
                };
                var empty: [0]std.c.Kevent = .{};
                var out: [4]std.c.Kevent = undefined;
                const rc = std.c.kevent(self.mux_fd, &empty, 0, &out, out.len, &ts);
                if (rc <= 0) return false;
                var buf: [64]u8 = undefined;
                while (std.c.read(self.wake_rd, &buf, buf.len) > 0) {}
                return true;
            }
        }
    };

    var mux = try TestMux.init();
    defer mux.deinit();

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xB1)),
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });
    try srv.setHostWaker(mux.waker());
    defer srv.setHostWaker(null) catch {};

    var cli_a = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xB2)),
    });
    defer cli_a.deinit();
    try cli_a.setHostWaker(mux.waker());
    defer cli_a.setHostWaker(null) catch {};
    try cli_a.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var cli_b = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xB3)),
    });
    defer cli_b.deinit();
    try cli_b.setHostWaker(mux.waker());
    defer cli_b.setHostWaker(null) catch {};
    try cli_b.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    // Establish two independent connections + streams (`a` and `b`).
    var conn_a = try cli_a.connect(srv.peerId(), alpn);
    defer conn_a.close();
    var srv_a = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer srv_a.close();
    var st_a = try conn_a.openStream();
    defer st_a.close();
    try st_a.writeAllWithOptions("a", .{ .timeout_ms = 2000 });
    var srv_st_a = try srv_a.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer srv_st_a.close();
    var tmp1: [1]u8 = undefined;
    _ = try srv_st_a.readWithOptions(&tmp1, .{ .timeout_ms = 2000 });

    var conn_b = try cli_b.connect(srv.peerId(), alpn);
    defer conn_b.close();
    var srv_b = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer srv_b.close();
    var st_b = try conn_b.openStream();
    defer st_b.close();
    try st_b.writeAllWithOptions("b", .{ .timeout_ms = 2000 });
    var srv_st_b = try srv_b.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer srv_st_b.close();
    _ = try srv_st_b.readWithOptions(&tmp1, .{ .timeout_ms = 2000 });

    // Queue a completion on `cli_a` first so `cli_a`'s ring has a real unread event!
    const op_a = try cli_a.submitWrite(&st_a, "held-a");
    try testWaitEventRingCount(cli_a.state.?, 1, 2000);
    const cli_a_as = cli_a.state.?.async_state_atomic.load(.acquire).?;

    // Hold `cli_a.events.mu` for 80ms while the real OS mux loop:
    //  1) drives sibling `cli_b` + `srv` write/read completion DURING the 80ms hold,
    //  2) sleeps in kernel `kqueue`/`epoll` WITHOUT busy-spinning during the rest of the 80ms hold,
    //  3) wakes IMMEDIATELY upon unlock (zero 50ms timeout!) and drains `op_a`!
    var ready_ev: std.Io.Event = .unset;
    var unlocked = std.atomic.Value(bool).init(false);
    var unlock_ns = std.atomic.Value(i64).init(0);
    var g: std.Io.Group = .init;
    try g.concurrent(io, struct {
        fn hold(
            my_io: std.Io,
            as_ptr: *AsyncStateType,
            ready: *std.Io.Event,
            done: *std.atomic.Value(bool),
            done_ts: *std.atomic.Value(i64),
        ) void {
            as_ptr.events.mu.lockUncancelable(my_io);
            ready.set(my_io);
            my_io.sleep(.fromMilliseconds(80), .awake) catch {};
            done_ts.store(@intCast(std.Io.Clock.awake.now(my_io).nanoseconds), .release);
            done.store(true, .release);
            as_ptr.events.mu.unlock(my_io);
        }
    }.hold, .{ io, cli_a_as, &ready_ev, &unlocked, &unlock_ns });
    ready_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };

    // Submit sibling work on `cli_b` & `srv` during the 80ms hold!
    const op_b_w = try cli_b.submitWrite(&st_b, "sib-ok");
    const op_b_r = try srv.submitRead(&srv_st_b, 32);

    var saw_a = false;
    var saw_b_w = false;
    var saw_b_r = false;
    var sibling_completed_during_hold = false;
    var saw_a_contended = false;
    var loop_turns_during_hold: u64 = 0;
    const watchdog_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    var ev_buf: [4]endpoint.EndpointEvent = undefined;

    while (!saw_a or !saw_b_w or !saw_b_r) {
        const still_held = !unlocked.load(.acquire);
        if (still_held) loop_turns_during_hold += 1;

        const dr_a = cli_a.drainEvents(&ev_buf);
        if (dr_a.contended) saw_a_contended = true;
        for (ev_buf[0..dr_a.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_a)) saw_a = true;
        }
        const dr_b = cli_b.drainEvents(&ev_buf);
        for (ev_buf[0..dr_b.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_b_w)) saw_b_w = true;
        }
        const dr_s = srv.drainEvents(&ev_buf);
        for (ev_buf[0..dr_s.count]) |ev| {
            if (ev.op_completed.op_id.eql(op_b_r)) {
                saw_b_r = true;
                srv.releaseEventBuffer(ev.op_completed.result.stream_read.buf);
                if (!unlocked.load(.acquire)) sibling_completed_during_hold = true;
            }
        }
        if (saw_a and saw_b_w and saw_b_r) break;
        if (dr_a.has_more or dr_b.has_more or dr_s.has_more) continue;

        const arm_a = cli_a.rearmHostWaker();
        const arm_b = cli_b.rearmHostWaker();
        const arm_s = srv.rearmHostWaker();
        if (arm_a and arm_b and arm_s) {
            const now = std.Io.Clock.awake.now(io).nanoseconds;
            if (now >= watchdog_dl) return error.WaitTimeout;
            const rem_ms: i32 = @intCast(@max(@as(i96, 1), @divTrunc(watchdog_dl - now, std.time.ns_per_ms)));
            if (!try mux.waitOnce(rem_ms)) return error.WaitTimeout;
        }
    }
    const wake_after_unlock_us = @divTrunc(
        @as(i64, @intCast(std.Io.Clock.awake.now(io).nanoseconds)) - unlock_ns.load(.acquire),
        std.time.ns_per_us,
    );
    try g.await(io);

    try std.testing.expect(saw_a_contended);
    try std.testing.expect(sibling_completed_during_hold);
    // Zero busy-spinning during the 80ms hold (a spin loop would run 10,000+ turns!).
    try std.testing.expect(loop_turns_during_hold <= 25);
    // Unlock wake must arrive promptly via HostWaker (not a timeout!).
    try std.testing.expect(wake_after_unlock_us < 100_000);

    // Part 2: Sustained readiness budgeted yielding (`batch=2` across 10 writes -> host task yields >= 5 times!).
    var burst_ops: [10]endpoint.OpId = undefined;
    for (0..10) |i| {
        const sub_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        burst_ops[i] = while (true) {
            break cli_b.submitWrite(&st_b, "y") catch |err| switch (err) {
                error.Busy => {
                    if (std.Io.Clock.awake.now(io).nanoseconds >= sub_dl) return error.DeadlineExceeded;
                    if (cli_b.rearmHostWaker()) {
                        _ = try mux.waitOnce(50);
                    }
                    continue;
                },
                else => return err,
            };
        };
    }
    // Let all 10 complete in `cli_b`'s ring so `has_more` stays true across 5 budgeted batches.
    try testWaitEventRingCount(cli_b.state.?, 10, 2000);
    var drained_burst: usize = 0;
    var host_yield_ticks: usize = 0;
    var small_buf: [2]endpoint.EndpointEvent = undefined;
    while (drained_burst < 10) {
        const dr = cli_b.drainEvents(&small_buf);
        try std.testing.expect(dr.count <= 2);
        try std.testing.expect(!dr.contended);
        drained_burst += dr.count;
        if (drained_burst < 10) try std.testing.expect(dr.has_more);
        // Sibling host task executes between every budgeted batch!
        host_yield_ticks += 1;
    }
    try std.testing.expectEqual(@as(usize, 5), host_yield_ticks);
}

test "M2-3d: drainEvents never drops last ConnectionState ref on host thread (owned_mutex hold 80ms) and submitShutdown spawns zero OS threads" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "m2-3d-lastref-shutdown/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xB4)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 4, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });
    try srv.setHostWaker(null);

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xB5)),
        .limits = .{ .max_workers = 4, .max_connections = 8, .max_streams_per_connection = 16 },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    var c_st = try c_conn.openStream();
    defer c_st.close();
    try c_st.writeAllWithOptions("last-ref-payload", .{ .timeout_ms = 2000 });
    var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });

    // Queue a completed `.stream_read` in `srv`'s EventRing so `qev.conn` retains `cs`.
    const op_rd = try srv.submitRead(&s_st, 64);
    const srv_st = srv.state.?;
    const cs_ptr = s_conn.state.?;
    try testWaitEventRingCount(srv_st, 1, 2000);

    // Close `s_st` and `s_conn` so `qev.conn` inside `srv`'s EventRing is now the VERY LAST ref (`refs == 1`)!
    s_st.close();
    s_conn.close();
    try std.testing.expectEqual(@as(usize, 1), cs_ptr.refs.load(.acquire));

    // Hold `srv.owned_mutex` for 80ms: `drainEvents` MUST NOT call `cs.release()` (`1 -> 0`) on host thread!
    var ready_ev: std.Io.Event = .unset;
    var g: std.Io.Group = .init;
    try g.concurrent(io, struct {
        fn hold(my_io: std.Io, st: *EndpointState, ready: *std.Io.Event) void {
            st.owned_mutex.lockUncancelable(my_io);
            defer st.owned_mutex.unlock(my_io);
            ready.set(my_io);
            my_io.sleep(.fromMilliseconds(80), .awake) catch {};
        }
    }.hold, .{ io, srv_st, &ready_ev });
    ready_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };

    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    var ev_buf: [4]endpoint.EndpointEvent = undefined;
    const dr = srv.drainEvents(&ev_buf);
    const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
    try g.await(io);

    try std.testing.expectEqual(@as(usize, 1), dr.count);
    try std.testing.expect(ev_buf[0].op_completed.op_id.eql(op_rd));
    srv.releaseEventBuffer(ev_buf[0].op_completed.result.stream_read.buf);
    // MUST complete well under the 80ms `owned_mutex` hold!
    try std.testing.expect(dt_us < 25_000);

    // Part B: `submitShutdown` runs on the Reactor (zero `std.Thread.spawn`, zero extra worker budget!)
    // Exhaust ALL remaining worker budget on `srv` before calling `submitShutdown`.
    var held_workers: usize = 0;
    while (srv_st.tracker.reserveWorker()) |_| {
        held_workers += 1;
    } else |_| {}
    defer for (0..held_workers) |_| srv_st.tracker.releaseWorker();

    const sd_t0 = std.Io.Clock.awake.now(io).nanoseconds;
    const sd_op = try srv.submitShutdown();
    const sd_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - sd_t0, std.time.ns_per_us);
    try std.testing.expect(sd_us < 10_000);

    var saw_sd = false;
    const sd_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (!saw_sd) {
        const dr2 = try testDrainWait(&srv, &ev_buf, sd_dl);
        for (ev_buf[0..dr2.count]) |ev| {
            if (ev.op_completed.op_id.eql(sd_op)) {
                try std.testing.expectEqual(endpoint.OpResult.shutdown_complete, ev.op_completed.result);
                saw_sd = true;
            }
        }
    }
}

test "M2 concurrent multi-waiter submitAcceptConnection cancel vs arrival loses zero connections" {
    const io = std.testing.io;
    const alpn = "octoii-multi-accept-race/v1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xE1)),
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    const allowAll = struct {
        fn admit(_: ?*anyopaque, _: endpoint.AdmissionInfo) endpoint.AdmissionDecision {
            return .admit;
        }
    }.admit;
    try srv.registerProtocol(alpn, .{ .admission_fn = allowAll });
    const srv_addr = try srv.address();

    var cli_a = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xE2)),
    });
    defer {
        cli_a.shutdown();
        cli_a.deinit();
    }
    var cli_b = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xE3)),
    });
    defer {
        cli_b.shutdown();
        cli_b.deinit();
    }

    var wake_gate = TestWakeGate{ .io = io };
    try srv.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer srv.setHostWaker(null) catch {};
    try cli_a.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer cli_a.setHostWaker(null) catch {};
    try cli_b.setHostWaker(.{ .ctx = &wake_gate, .wake_fn = TestWakeGate.wake });
    defer cli_b.setHostWaker(null) catch {};

    const submitAcceptRetry = struct {
        fn call(ep: *Endpoint, proto: []const u8, gate: *TestWakeGate, my_io: std.Io) !endpoint.OpId {
            const dl = std.Io.Clock.awake.now(my_io).nanoseconds + 3 * std.time.ns_per_s;
            while (true) {
                if (try testRetryBusy(gate, ep, dl, ep.submitAcceptConnection(proto))) |id| return id;
            }
        }
    }.call;

    const submitDialRetry = struct {
        fn call(ep: *Endpoint, addr: anytype, proto: []const u8, gate: *TestWakeGate, my_io: std.Io) !endpoint.OpId {
            const dl = std.Io.Clock.awake.now(my_io).nanoseconds + 3 * std.time.ns_per_s;
            while (true) {
                if (try testRetryBusy(gate, ep, dl, ep.submitConnectAddress(addr, proto, .{ .timeout_ms = 3000 }))) |id| return id;
            }
        }
    }.call;

    // Run 6 rounds canceling waiter 0, 1, and 2 in rotation while two peers connect concurrently.
    // Every connection MUST be delivered exact-once to some valid waiter, zero connections dropped.
    for (0..6) |round| {
        const cancel_idx = round % 3;
        const acc_ops = [3]endpoint.OpId{
            try submitAcceptRetry(&srv, alpn, &wake_gate, io),
            try submitAcceptRetry(&srv, alpn, &wake_gate, io),
            try submitAcceptRetry(&srv, alpn, &wake_gate, io),
        };
        const dial_a = try submitDialRetry(&cli_a, srv_addr, alpn, &wake_gate, io);
        const dial_b = try submitDialRetry(&cli_b, srv_addr, alpn, &wake_gate, io);
        srv.cancelOp(acc_ops[cancel_idx]);

        var ca: ?endpoint.Connection = null;
        var cb: ?endpoint.Connection = null;
        var sa: ?endpoint.Connection = null;
        var sb: ?endpoint.Connection = null;
        defer {
            if (ca) |*conn| conn.close();
            if (cb) |*conn| conn.close();
            if (sa) |*conn| conn.close();
            if (sb) |*conn| conn.close();
        }
        var acc_done = [3]bool{ false, false, false };
        var accepted_n: usize = 0;
        var canceled_n: usize = 0;
        var canceled_extra = false;

        const dl = std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s;
        var ev_buf: [8]endpoint.EndpointEvent = undefined;
        var wake_seq = wake_gate.count.load(.acquire);
        while (ca == null or cb == null or accepted_n < 2 or (accepted_n + canceled_n) < 3) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) {
                std.debug.print(
                    "multi-accept timeout: round={d} cancel_idx={d} ca={} cb={} accepted={d} canceled={d} done={any}\n",
                    .{ round, cancel_idx, ca != null, cb != null, accepted_n, canceled_n, acc_done },
                );
                return error.DeadlineExceeded;
            }

            const dra = cli_a.drainEvents(&ev_buf);
            for (ev_buf[0..dra.count]) |ev| {
                if (ev.op_completed.op_id.eql(dial_a)) {
                    switch (ev.op_completed.result) {
                        .connected => |conn| ca = conn,
                        .err => |e| {
                            std.debug.print("multi-accept dial_a err round={d}: {s}\n", .{ round, @errorName(e) });
                            return e;
                        },
                        else => return error.TestUnexpectedResult,
                    }
                }
            }
            const drb = cli_b.drainEvents(&ev_buf);
            for (ev_buf[0..drb.count]) |ev| {
                if (ev.op_completed.op_id.eql(dial_b)) {
                    switch (ev.op_completed.result) {
                        .connected => |conn| cb = conn,
                        .err => |e| {
                            std.debug.print("multi-accept dial_b err round={d}: {s}\n", .{ round, @errorName(e) });
                            return e;
                        },
                        else => return error.TestUnexpectedResult,
                    }
                }
            }
            const drs = srv.drainEvents(&ev_buf);
            for (ev_buf[0..drs.count]) |ev| {
                for (acc_ops, 0..) |aid, i| {
                    if (ev.op_completed.op_id.eql(aid)) {
                        try std.testing.expect(!acc_done[i]);
                        acc_done[i] = true;
                        switch (ev.op_completed.result) {
                            .connection_accepted => |conn| {
                                accepted_n += 1;
                                if (conn.peerId().eql(cli_a.peerId())) {
                                    try std.testing.expect(sa == null);
                                    sa = conn;
                                } else if (conn.peerId().eql(cli_b.peerId())) {
                                    try std.testing.expect(sb == null);
                                    sb = conn;
                                } else {
                                    return error.TestUnexpectedResult;
                                }
                            },
                            .err => |e| {
                                try std.testing.expectEqual(error.Canceled, e);
                                canceled_n += 1;
                            },
                            else => return error.TestUnexpectedResult,
                        }
                    }
                }
            }
            // If `acc_ops[cancel_idx]` already won a connection before `cancelOp` took effect,
            // both connections are delivered and the single remaining idle waiter can be canceled.
            if (accepted_n == 2 and canceled_n == 0 and !canceled_extra) {
                for (0..3) |i| {
                    if (!acc_done[i]) {
                        srv.cancelOp(acc_ops[i]);
                        canceled_extra = true;
                        break;
                    }
                }
            }
            if (dra.count > 0 or drb.count > 0 or drs.count > 0 or dra.has_more or drb.has_more or drs.has_more) {
                wake_seq = wake_gate.count.load(.acquire);
                continue;
            }
            const cur_seq = wake_gate.count.load(.acquire);
            if (cur_seq == wake_seq) {
                wake_gate.waitCountAfter(cur_seq, dl) catch |err| switch (err) {
                    error.DeadlineExceeded => {
                        std.debug.print(
                            "multi-accept timeout: round={d} cancel_idx={d} ca={} cb={} accepted={d} canceled={d} done={any}\n",
                            .{ round, cancel_idx, ca != null, cb != null, accepted_n, canceled_n, acc_done },
                        );
                        return error.DeadlineExceeded;
                    },
                    else => return err,
                };
            }
            wake_seq = wake_gate.count.load(.acquire);
        }
        try std.testing.expectEqual(@as(usize, 2), accepted_n);
        try std.testing.expectEqual(@as(usize, 1), canceled_n);
    }
}

const PhaseCFault = enum {
    none,
    exit_before_phase1_tail,
    exit_before_phase2_first_ping,
    exit_after_partial_pongs,
    abort_before_phase1_gate,
};

fn runPhaseCTest(io: std.Io, alloc: std.mem.Allocator, fault: PhaseCFault) !void {
    const builtin = @import("builtin");
    const relay_ws = @import("../transport/ws.zig");
    const relay_client = @import("../transport/relay_client.zig");
    const phase_c_milestone_timeout_ns: i96 = 5 * std.time.ns_per_s;
    const server_gate_timeout_ns: i96 = 5 * std.time.ns_per_s;

    const PhaseMilestone = enum(u8) { pending, success, worker_exited };
    const PhaseWaitOutcome = enum { success, worker_exited, timeout };
    const PhaseCtl = struct {
        io: std.Io,
        mu: std.Io.Mutex = .init,
        accepted_active: bool = false,
        accepted_stream: std.Io.net.Stream = undefined,
        abort: std.atomic.Value(bool) = .init(false),
        phase1_tail_status: std.atomic.Value(PhaseMilestone) = .init(.pending),
        phase2_first_ping_status: std.atomic.Value(PhaseMilestone) = .init(.pending),
        all_pongs_status: std.atomic.Value(PhaseMilestone) = .init(.pending),
        p1_go: std.Io.Event = .unset,
        p1_tail_written: std.Io.Event = .unset,
        p2_go: std.Io.Event = .unset,
        p2_first_written: std.Io.Event = .unset,
        resume_read: std.Io.Event = .unset,
        all_pongs_seen: std.Io.Event = .unset,
        close_ev: std.Io.Event = .unset,
        worker_done: std.Io.Event = .unset,

        fn registerAccepted(self: *@This(), stream: std.Io.net.Stream) void {
            self.mu.lockUncancelable(self.io);
            self.accepted_stream = stream;
            self.accepted_active = true;
            self.mu.unlock(self.io);
        }
        fn unregisterAndClose(self: *@This(), stream: *const std.Io.net.Stream) void {
            self.mu.lockUncancelable(self.io);
            self.accepted_active = false;
            stream.close(self.io);
            self.mu.unlock(self.io);
        }
        fn abortIo(self: *@This(), listener: *std.Io.net.Server) void {
            var listen_stream = std.Io.net.Stream{ .socket = listener.socket };
            listen_stream.shutdown(self.io, .both) catch {};
            self.mu.lockUncancelable(self.io);
            if (self.accepted_active) self.accepted_stream.shutdown(self.io, .both) catch {};
            self.mu.unlock(self.io);
        }
        fn waitGate(self: *@This(), ev: *std.Io.Event, timeout_ns: i96) !void {
            if (self.abort.load(.acquire)) return error.PhaseServerAborted;
            if (!ev.isSet()) {
                ev.waitTimeout(self.io, .{ .duration = .{ .raw = .fromNanoseconds(@intCast(timeout_ns)), .clock = .awake } }) catch |err| switch (err) {
                    error.Timeout => return if (self.abort.load(.acquire)) error.PhaseServerAborted else error.PhaseServerGateTimeout,
                    error.Canceled => return error.Canceled,
                };
            }
            if (self.abort.load(.acquire)) return error.PhaseServerAborted;
        }
        fn setSuccess(self: *@This(), status: *std.atomic.Value(PhaseMilestone), ev: *std.Io.Event) void {
            status.store(.success, .release);
            ev.set(self.io);
        }
        fn failPending(self: *@This(), status: *std.atomic.Value(PhaseMilestone), ev: *std.Io.Event) void {
            if (status.cmpxchgStrong(.pending, .worker_exited, .acq_rel, .acquire) == null) ev.set(self.io);
        }
        fn workerExit(self: *@This()) void {
            self.failPending(&self.phase1_tail_status, &self.p1_tail_written);
            self.failPending(&self.phase2_first_ping_status, &self.p2_first_written);
            self.failPending(&self.all_pongs_status, &self.all_pongs_seen);
            self.worker_done.set(self.io);
        }
    };
    const waitMilestone = struct {
        fn call(
            my_io: std.Io,
            status: *std.atomic.Value(PhaseMilestone),
            ev: *std.Io.Event,
            deadline_ns: i96,
        ) !PhaseWaitOutcome {
            while (true) {
                switch (status.load(.acquire)) {
                    .success => return .success,
                    .worker_exited => return .worker_exited,
                    .pending => {},
                }
                const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                if (now_ns >= deadline_ns) return .timeout;
                const rem_ns: u64 = @intCast(deadline_ns - now_ns);
                ev.waitTimeout(my_io, .{ .duration = .{ .raw = .fromNanoseconds(rem_ns), .clock = .awake } }) catch |err| switch (err) {
                    error.Timeout => {
                        return switch (status.load(.acquire)) {
                            .success => .success,
                            .worker_exited => .worker_exited,
                            .pending => .timeout,
                        };
                    },
                    error.Canceled => return error.Canceled,
                };
            }
        }
    }.call;
    const serverCleanup = struct {
        fn call(my_io: std.Io, ctl: *PhaseCtl, group: *std.Io.Group, listener: *std.Io.net.Server) !void {
            ctl.abort.store(true, .release);
            ctl.p1_go.set(my_io);
            ctl.p2_go.set(my_io);
            ctl.resume_read.set(my_io);
            ctl.close_ev.set(my_io);
            ctl.abortIo(listener);
            if (!ctl.worker_done.isSet()) {
                ctl.worker_done.waitTimeout(my_io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } }) catch |err| {
                    group.cancel(my_io);
                    return switch (err) {
                        error.Timeout => error.PhaseServerCleanupTimeout,
                        error.Canceled => error.Canceled,
                    };
                };
            }
            group.cancel(my_io);
        }
    }.call;

    // 1. Self-signed TLS 1.3 cert for loopback mock WSS Relay (SAN = DNS:localhost).
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const seed: [32]u8 = @splat(0x6D);
    const pkey = c.EVP_PKEY_new_raw_private_key(c.EVP_PKEY_ED25519, null, &seed, seed.len) orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    if (c.X509_set_version(cert, 2) != 1) return error.OpenSslError;
    if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 77) != 1) return error.OpenSslError;
    if (c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -300) == null) return error.OpenSslError;
    if (c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600) == null) return error.OpenSslError;
    if (c.X509_set_pubkey(cert, pkey) != 1) return error.OpenSslError;
    const subj = c.X509_get_subject_name(cert) orelse return error.OpenSslError;
    if (c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0) != 1) return error.OpenSslError;
    if (c.X509_set_issuer_name(cert, subj) != 1) return error.OpenSslError;
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [*:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, @constCast(val)) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    const bind_addr = std.Io.net.IpAddress{ .ip4 = .loopback(0) };
    var tcp_srv = try bind_addr.listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    if (wake.is_posix) {
        var rcv_sz: c_int = 4096;
        _ = std.c.setsockopt(tcp_srv.socket.handle, std.c.SOL.SOCKET, std.c.SO.RCVBUF, @ptrCast(&rcv_sz), @sizeOf(c_int));
    }
    const srv_addr = tcp_srv.socket.address;

    const id_a = try Identity.fromSeed(@splat(0xA7));
    const id_b = try Identity.fromSeed(@splat(0xB7));
    const id_relay_peer = try Identity.fromSeed(@splat(0xC7));
    const alpn_direct = "/octoii/fair-sibling/1";
    const alpn_timer = "/octoii/fair-timer/1";

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var phase_ctl: PhaseCtl = .{ .io = io };
    var server_pongs_seen = std.atomic.Value(usize).init(0);

    const buildWsFrame = struct {
        fn build(out: []u8, opcode: u4, payload: []const u8) []const u8 {
            out[0] = 0x80 | @as(u8, opcode);
            var off: usize = 2;
            if (payload.len < 126) {
                out[1] = @intCast(payload.len);
            } else {
                out[1] = 126;
                std.mem.writeInt(u16, out[2..4], @intCast(payload.len), .big);
                off = 4;
            }
            @memcpy(out[off .. off + payload.len], payload);
            return out[0 .. off + payload.len];
        }
        fn tlsWrite(ssl: *c.SSL, data: []const u8) !void {
            var off: usize = 0;
            while (off < data.len) {
                var w: usize = 0;
                if (c.SSL_write_ex(ssl, data.ptr + off, data.len - off, &w) != 1 or w == 0) return error.WriteFailed;
                off += w;
            }
        }
        fn tlsReadExact(ssl: *c.SSL, dst: []u8) !void {
            var off: usize = 0;
            while (off < dst.len) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl, dst.ptr + off, dst.len - off, &r) != 1 or r == 0) return error.ReadFailed;
                off += r;
            }
        }
    };

    var srv_group: std.Io.Group = .init;
    try srv_group.concurrent(io, struct {
        fn run(
            ts: *std.Io.net.Server,
            my_io: std.Io,
            ctx: *c.SSL_CTX,
            relay_peer: PeerId,
            ctl: *PhaseCtl,
            fault_mode: PhaseCFault,
            pongs_seen: *std.atomic.Value(usize),
        ) void {
            defer ctl.workerExit();
            const conn = ts.accept(my_io) catch return;
            ctl.registerAccepted(conn);
            defer ctl.unregisterAndClose(&conn);
            if (wake.is_posix) {
                var rcv_sz: c_int = 4096;
                _ = std.c.setsockopt(conn.socket.handle, std.c.SOL.SOCKET, std.c.SO.RCVBUF, @ptrCast(&rcv_sz), @sizeOf(c_int));
            }
            const ssl = c.SSL_new(ctx) orelse return;
            defer c.SSL_free(ssl);
            const sock_fd: c_int = if (builtin.os.tag == .windows)
                @intCast(@intFromPtr(conn.socket.handle))
            else
                conn.socket.handle;
            if (c.SSL_set_fd(ssl, sock_fd) != 1) return;
            if (c.SSL_accept(ssl) != 1) return;

            var req: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return;
                req_len += r;
            }
            var ws_key: []const u8 = "";
            var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
            while (lines.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                    ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                    break;
                }
            }
            const accept_key = relay_ws.computeAcceptKey(ws_key);
            var resp_buf: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&resp_buf);
            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ relay_ws.subprotocol ++ "\r\n\r\n",
                .{accept_key},
            ) catch return;
            buildWsFrame.tlsWrite(ssl, w.buffered()) catch return;

            var fbuf: [512]u8 = undefined;
            var reg: [9]u8 = undefined;
            reg[0] = relay_ws.frame_registered;
            std.mem.writeInt(u64, reg[1..9], 0, .big);
            buildWsFrame.tlsWrite(ssl, buildWsFrame.build(&fbuf, relay_ws.opcode_binary, &reg)) catch return;

            // Phase 1: Split a 160-byte 0x02 frame header across 3 delayed TLS records!
            ctl.waitGate(&ctl.p1_go, server_gate_timeout_ns) catch return;
            if (fault_mode == .exit_before_phase1_tail) return;
            var body: [41 + 160]u8 = undefined;
            body[0] = relay_ws.frame_deliver;
            @memcpy(body[1..33], &relay_peer.bytes);
            std.mem.writeInt(u64, body[33..41], 0, .big);
            @memset(body[41..], 'S');
            const frame = buildWsFrame.build(&fbuf, relay_ws.opcode_binary, &body);
            buildWsFrame.tlsWrite(ssl, frame[0..1]) catch return;
            my_io.sleep(.fromMilliseconds(90), .awake) catch {};
            buildWsFrame.tlsWrite(ssl, frame[1..3]) catch return;
            my_io.sleep(.fromMilliseconds(90), .awake) catch {};
            buildWsFrame.tlsWrite(ssl, frame[3..]) catch return;
            if (ctl.abort.load(.acquire)) return;
            ctl.setSuccess(&ctl.phase1_tail_status, &ctl.p1_tail_written);

            // Phase 2: Wait until client TCP TX is backed up, then blast 1024 max-size Pings
            // + 40 unmatched Pongs while STILL pausing server reads!
            ctl.waitGate(&ctl.p2_go, server_gate_timeout_ns) catch return;
            if (fault_mode == .exit_before_phase2_first_ping) return;
            const ping_payload: [125]u8 = @splat('Q');
            for (0..1024) |i| {
                buildWsFrame.tlsWrite(ssl, buildWsFrame.build(&fbuf, relay_ws.opcode_ping, &ping_payload)) catch return;
                if (i == 0) {
                    if (ctl.abort.load(.acquire)) return;
                    ctl.setSuccess(&ctl.phase2_first_ping_status, &ctl.p2_first_written);
                }
            }
            for (0..40) |_| {
                buildWsFrame.tlsWrite(ssl, buildWsFrame.build(&fbuf, relay_ws.opcode_pong, "noise")) catch return;
            }

            ctl.waitGate(&ctl.resume_read, server_gate_timeout_ns) catch return;
            var pongs_complete = false;
            while (!pongs_complete) {
                var hdr: [2]u8 = undefined;
                buildWsFrame.tlsReadExact(ssl, &hdr) catch break;
                const op: u4 = @truncate(hdr[0] & 0x0F);
                const len7: usize = hdr[1] & 0x7F;
                var plen: usize = len7;
                if (len7 == 126) {
                    var ext: [2]u8 = undefined;
                    buildWsFrame.tlsReadExact(ssl, &ext) catch break;
                    plen = std.mem.readInt(u16, &ext, .big);
                }
                var mask_k: [4]u8 = undefined;
                buildWsFrame.tlsReadExact(ssl, &mask_k) catch break;
                var left: usize = plen;
                var scratch: [2048]u8 = undefined;
                while (left > 0) {
                    const take = @min(left, scratch.len);
                    buildWsFrame.tlsReadExact(ssl, scratch[0..take]) catch break;
                    left -= take;
                }
                if (left > 0) break;
                if (op == relay_ws.opcode_pong) {
                    const seen = pongs_seen.fetchAdd(1, .release) + 1;
                    if (fault_mode == .exit_after_partial_pongs and seen >= 4) return;
                    if (seen >= 1024) {
                        if (ctl.abort.load(.acquire)) return;
                        ctl.setSuccess(&ctl.all_pongs_status, &ctl.all_pongs_seen);
                        pongs_complete = true;
                    }
                }
            }
            if (!pongs_complete) return;
            ctl.waitGate(&ctl.close_ev, server_gate_timeout_ns) catch return;
        }
    }.run, .{ &tcp_srv, io, sctx, id_relay_peer.peerId(), &phase_ctl, fault, &server_pongs_seen });
    var server_cleaned = false;
    defer if (!server_cleaned) {
        serverCleanup(io, &phase_ctl, &srv_group, &tcp_srv) catch |cleanup_err| {
            std.debug.print("Phase C server cleanup failed: {s}\n", .{@errorName(cleanup_err)});
        };
    };

    var ep_a = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer ep_a.deinit();
    try ep_a.registerProtocol(alpn_direct, .{ .admission_fn = AdmitAll.admit });
    try ep_a.registerProtocol(alpn_timer, .{ .admission_fn = AdmitAll.admit });

    const relay_peers = [_]endpoint.RelayPeer{.{
        .remote = id_relay_peer.peerId(),
        .dial_address = .{ .ip4 = .loopback(49100) },
        .listen_address = .{ .ip4 = .loopback(49101) },
        .initial = .relay,
    }};
    try ep_a.attachRelayPeers(.{
        .address = srv_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .role = .listener,
        .timeout_ms = 5000,
    }, &relay_peers);

    // Phase 1: Split WS header across 2 × 90ms delays on the live Reactor -> ZERO busy-spin!
    const s1_before = endpoint.unstable_diagnostics.scheduleSnapshot(&ep_a);
    const d1_before = s1_before.reactor;
    const r1_before = s1_before.relay_link;
    if (fault == .abort_before_phase1_gate) return error.PhaseAbortBeforeGateInjected;
    phase_ctl.p1_go.set(io);
    switch (try waitMilestone(io, &phase_ctl.phase1_tail_status, &phase_ctl.p1_tail_written, std.Io.Clock.awake.now(io).nanoseconds + phase_c_milestone_timeout_ns)) {
        .success => {},
        .worker_exited => return error.PhaseServerExitedBeforePhase1Tail,
        .timeout => return error.PhasePhase1TailTimeout,
    }
    // Give Reactor up to 300ms to deliver the completed tail frame.
    const p1_dl = std.Io.Clock.awake.now(io).nanoseconds + 300 * std.time.ns_per_ms;
    const l_a = ep_a.state.?.listener.?;
    while (true) {
        l_a.mutex.lockUncancelable(io);
        const seq_before = l_a.io_progress_seq;
        l_a.mutex.unlock(io);
        if (endpoint.unstable_diagnostics.scheduleSnapshot(&ep_a).relay_link.udp_rx_wakes > r1_before.udp_rx_wakes) break;
        if (std.Io.Clock.awake.now(io).nanoseconds >= p1_dl) return error.DeadlineExceeded;
        try testWaitListenerProgress(io, l_a, seq_before, p1_dl);
    }
    const d1_after = endpoint.unstable_diagnostics.scheduleSnapshot(&ep_a).reactor;
    try std.testing.expectEqual(@as(u64, 0), d1_after.empty_turns - d1_before.empty_turns);
    try std.testing.expect(d1_after.turns - d1_before.turns <= 24);

    // Phase 2: Establish a sibling direct UDP connection + stream on Endpoint A's SAME Reactor!
    var ep_b = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = id_b,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer ep_b.deinit();
    try ep_b.enrollPeer(id_a.peerId(), &.{.{ .address = ep_a.listenAddress().? }});
    try ep_a.enrollPeer(id_b.peerId(), &.{.{ .address = ep_b.listenAddress().? }});

    const readExactStream = struct {
        fn call(s: *Stream, dst: []u8) !void {
            var off: usize = 0;
            while (off < dst.len) {
                const n = try s.read(dst[off..]);
                if (n == 0) return error.UnexpectedEof;
                off += n;
            }
        }
    }.call;

    var echo_group: std.Io.Group = .init;
    var conn_b = try ep_b.connect(id_a.peerId(), alpn_direct);
    defer conn_b.close();
    var conn_a = try ep_a.acceptConnectionWithOptions(alpn_direct, .{ .timeout_ms = 2000 });
    defer conn_a.close();
    var sb = try conn_b.openStream();
    defer sb.close();
    try sb.writeAll("init");
    var sa = try conn_a.acceptStream();
    defer sa.close();
    var init_buf: [4]u8 = undefined;
    try readExactStream(&sa, &init_buf);
    try std.testing.expectEqualStrings("init", &init_buf);

    const RelayClientSnap = struct {
        fd: std.Io.net.Socket.Handle = undefined,
        sent: u64 = 0,
        has_client: bool = false,
        wants_write: bool = false,
        wants_read: bool = true,
        has_buffered: bool = false,
        tx_pending: usize = 0,
    };
    const inspectRelayClient = struct {
        fn query(ep_st: *EndpointState, set_small_sndbuf: bool) RelayClientSnap {
            const Ctx = struct {
                node: cmd.CmdNode,
                st: *EndpointState,
                set_snd: bool,
                out: RelayClientSnap = .{},
                fn run(n: *cmd.CmdNode) void {
                    const self: *@This() = @fieldParentPtr("node", n);
                    const rs = self.st.relay_session orelse return;
                    const rc = rs.active_client orelse return;
                    if (self.set_snd and wake.is_posix) {
                        var snd_sz: c_int = 4096;
                        _ = std.c.setsockopt(rc.socketHandle(), std.c.SOL.SOCKET, std.c.SO.SNDBUF, @ptrCast(&snd_sz), @sizeOf(c_int));
                    }
                    self.out = .{
                        .has_client = true,
                        .fd = rc.socketHandle(),
                        .sent = rc.txTcpBytesSent(),
                        .wants_write = rc.wantsWrite(),
                        .wants_read = rc.wantsRead(),
                        .has_buffered = rc.hasBufferedInput(),
                        .tx_pending = rc.txPendingBytes(),
                    };
                }
            };
            var ctx = Ctx{
                .node = .{ .exec = Ctx.run },
                .st = ep_st,
                .set_snd = set_small_sndbuf,
            };
            _ = ep_st.submitReactorCmd(&ctx.node);
            return ctx.out;
        }
    }.query;

    // Fill Endpoint A's Relay TCP send buffer via the Reactor's client route while mock server
    // is NOT reading, so real O_NONBLOCK EAGAIN partial writes + TX backpressure engage!
    const st_a = ep_a.state.?;
    const rs_a = st_a.relay_session.?;
    _ = inspectRelayClient(st_a, true);
    const cr_a = rs_a.peers[0].client_route.?;
    const cl_a = rs_a.client.?;
    var payload_fill: [2048]u8 = @splat(0xEF);
    const fill_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    var capacity = try wake.WakeSignal.init();
    defer capacity.deinit();
    while (true) {
        const snap = inspectRelayClient(st_a, false);
        if (std.Io.Clock.awake.now(io).nanoseconds >= fill_dl) return error.DeadlineExceeded;
        try std.testing.expect(snap.has_client);
        if (!snap.wants_write) {
            cl_a.mutex.lockUncancelable(io);
            for (0..24) |_| cr_a.enqueue(io, &payload_fill);
            cl_a.mutex.unlock(io);
            st_a.reactor_wake.signal();
            try testReactorFullTurnBarrier(st_a);
            continue;
        }
        // A burst of Reactor commands can finish before the next TCP ACK.
        // Establish sustained backpressure over the original 120 ms window.
        // A competing writer may drain readiness, so also check the byte counter.
        const quiet_end = std.Io.Clock.awake.now(io).nanoseconds + 120 * std.time.ns_per_ms;
        if (quiet_end > fill_dl) return error.DeadlineExceeded;
        const ready = capacity.waitMulti(io, &.{.{ .fd = snap.fd, .want_read = false, .want_write = true }}, quiet_end);
        if (ready.hasError(0)) return error.RelayClosed;
        const after = inspectRelayClient(st_a, false);
        try std.testing.expect(after.has_client);
        if (ready.timed_out and after.wants_write and after.sent == snap.sent) break;
    }
    try std.testing.expect(inspectRelayClient(st_a, false).tx_pending <= relay_client.Client.max_tx_pending_bytes);

    // Trigger the 1024-Ping + 40-Pong flood from the slow-reading Relay server and wait until
    // at least one frame is actually on the wire before fencing Reactor turns.
    phase_ctl.p2_go.set(io);
    switch (try waitMilestone(io, &phase_ctl.phase2_first_ping_status, &phase_ctl.p2_first_written, std.Io.Clock.awake.now(io).nanoseconds + phase_c_milestone_timeout_ns)) {
        .success => {},
        .worker_exited => return error.PhaseServerExitedBeforePhase2FirstPing,
        .timeout => return error.PhasePhase2FirstPingTimeout,
    }

    // Wait until `rx_blocked == .want_write` (`!wantsRead()`) engages on the Reactor.
    const stall_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        const snap = inspectRelayClient(st_a, false);
        try std.testing.expect(snap.tx_pending <= relay_client.Client.max_tx_pending_bytes);
        if (!snap.wants_read) break;
        if (std.Io.Clock.awake.now(io).nanoseconds >= stall_dl) return error.DeadlineExceeded;
        try testReactorFullTurnBarrier(st_a);
    }
    const paused_snap = inspectRelayClient(st_a, false);
    try std.testing.expect(!paused_snap.wants_read);
    try std.testing.expect(!paused_snap.has_buffered);
    try std.testing.expect(paused_snap.tx_pending <= relay_client.Client.max_tx_pending_bytes);

    // Verify ZERO POLLIN busy-spin while Relay is paused on WANT_WRITE (80ms quiet window).
    const spin_before = endpoint.unstable_diagnostics.scheduleSnapshot(&ep_a).reactor;
    try io.sleep(.fromMilliseconds(80), .awake);
    const spin_after = endpoint.unstable_diagnostics.scheduleSnapshot(&ep_a).reactor;
    try std.testing.expectEqual(@as(u64, 0), spin_after.empty_turns - spin_before.empty_turns);
    try std.testing.expect(spin_after.turns - spin_before.turns <= 12);

    // While Relay is STILL stalled on WANT_WRITE with 100+ unread control frames waiting in TCP:
    // 1) Run 10 round-trip echoes on sibling direct UDP stream on the SAME Endpoint A Reactor!
    try echo_group.concurrent(io, struct {
        fn echoServer(s: *Stream) void {
            var buf: [16]u8 = undefined;
            for (0..10) |_| {
                var off: usize = 0;
                while (off < buf.len) {
                    const n = s.read(buf[off..]) catch return;
                    if (n == 0) return;
                    off += n;
                }
                s.writeAll(&buf) catch return;
            }
        }
    }.echoServer, .{&sa});
    const sib_start = std.Io.Clock.awake.now(io).nanoseconds;
    for (0..10) |i| {
        var req_b: [16]u8 = undefined;
        _ = std.fmt.bufPrint(&req_b, "sibling-msg-{d:0>4}", .{i}) catch unreachable;
        try sb.writeAll(&req_b);
        var rep_b: [16]u8 = undefined;
        try readExactStream(&sb, &rep_b);
        try std.testing.expectEqualStrings(&req_b, &rep_b);
        try std.testing.expect(inspectRelayClient(st_a, false).tx_pending <= relay_client.Client.max_tx_pending_bytes);
    }
    try echo_group.await(io);
    const sib_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - sib_start, std.time.ns_per_ms);
    try std.testing.expect(sib_ms < 1000);

    // 2) Verify a 35ms timer on the SAME Endpoint A Reactor fires cleanly on time!
    const t_start = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(
        error.DeadlineExceeded,
        ep_a.acceptConnectionWithOptions(alpn_timer, .{ .timeout_ms = 35 }),
    );
    const t_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t_start, std.time.ns_per_ms);
    try std.testing.expect(t_ms >= 20 and t_ms < 400);

    // Resume the slow-reading Relay server -> all 1024 Pongs flush cleanly & Relay stays online!
    phase_ctl.resume_read.set(io);
    switch (try waitMilestone(io, &phase_ctl.all_pongs_status, &phase_ctl.all_pongs_seen, std.Io.Clock.awake.now(io).nanoseconds + phase_c_milestone_timeout_ns)) {
        .success => {},
        .worker_exited => return error.PhaseServerExitedBeforeAllPongs,
        .timeout => return error.PhaseAllPongsTimeout,
    }
    try std.testing.expectEqual(@as(usize, 1024), server_pongs_seen.load(.acquire));
    const final_st = ep_a.relayStatus().?;
    try std.testing.expectEqual(@TypeOf(final_st.phase).online, final_st.phase);
    try serverCleanup(io, &phase_ctl, &srv_group, &tcp_srv);
    server_cleaned = true;
}

test "Phase C Reactor WSS split-header non-spin and control-flood + slow-reader TX backpressure fairness with sibling direct UDP and timers" {
    try runPhaseCTest(std.testing.io, std.testing.allocator, .none);
}

test "Phase C bounded fault injection diagnoses worker exit, gate wakeup, and task join" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    try std.testing.expectError(error.PhaseServerExitedBeforePhase1Tail, runPhaseCTest(io, alloc, .exit_before_phase1_tail));
    try std.testing.expectError(error.PhaseServerExitedBeforePhase2FirstPing, runPhaseCTest(io, alloc, .exit_before_phase2_first_ping));
    try std.testing.expectError(error.PhaseServerExitedBeforeAllPongs, runPhaseCTest(io, alloc, .exit_after_partial_pongs));
    try std.testing.expectError(error.PhaseAbortBeforeGateInjected, runPhaseCTest(io, alloc, .abort_before_phase1_gate));
}

test "D1-C2: real certificate profile negative cases (CA:TRUE, expired, tampered, missing KU/EKU, critical ext) and 5-way ClientEngine isolation" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const alpn = "octoii-d1-cert/v1";

    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;

    // 1. Owned-runtime `CA:TRUE` server is rejected with `error.CertificateInvalid`.
    {
        const bad_id = try Identity.fromSeed(@splat(0xC1));
        const cli_id = try Identity.fromSeed(@splat(0xC2));
        var bad_srv = try endpoint.initOwnedWithCertSpecForTest(.{
            .identity = bad_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        }, .{ .is_ca = true });
        defer bad_srv.deinit();
        defer bad_srv.shutdown();
        try bad_srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        var cli = try Endpoint.init(.{ .identity = cli_id });
        defer cli.deinit();
        defer cli.shutdown();
        try cli.enrollPeer(bad_id.peerId(), &.{.{ .address = bad_srv.listenAddress().? }});
        try std.testing.expectError(
            error.CertificateInvalid,
            cli.connectWithOptions(bad_id.peerId(), alpn, .{ .timeout_ms = 2000 }),
        );
    }

    // 2. Borrowed-runtime matrix covering every profile violation over live QUIC loopback.
    const bad_specs = [_]openssl.CertSpec{
        .{ .is_ca = true },
        .{ .not_before_offset_sec = -7200, .not_after_offset_sec = -60 },
        .{ .tamper_signature = true },
        .{ .include_digital_signature_ku = false },
        .{ .eku = "" },
        .{ .add_unsupported_critical_ext = true },
    };
    const cli_id = try Identity.fromSeed(@splat(0xC3));
    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = cli_id });
    defer cli.deinit();
    defer cli.shutdown();

    for (bad_specs, 0..) |spec, idx| {
        var seed: [32]u8 = @splat(0xD0);
        seed[0] = @intCast(idx + 1);
        const srv_id = try Identity.fromSeed(seed);
        var srv = try endpoint.initWithCertSpecForTest(.{ .allocator = alloc, .io = io }, .{
            .identity = srv_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        }, spec);
        defer srv.deinit();
        defer srv.shutdown();
        try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        try cli.enrollPeer(srv_id.peerId(), &.{.{ .address = srv.listenAddress().? }});
        try std.testing.expectError(
            error.CertificateInvalid,
            cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 2000 }),
        );
    }

    // 3. 5-way concurrent shared ClientEngine isolation: healthy peer + wrong identity +
    //    wrong ALPN + denied admission + bad `CA:TRUE` cert concurrently on ONE client Endpoint.
    {
        const good_id = try Identity.fromSeed(@splat(0xC4));
        const other_id = try Identity.fromSeed(@splat(0xC8));
        const deny_id = try Identity.fromSeed(@splat(0xC5));
        const ca_id = try Identity.fromSeed(@splat(0xC6));
        const fake_id = try Identity.fromSeed(@splat(0xC7));

        const denyAll = struct {
            fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
                return .deny;
            }
        }.f;

        var good_srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = good_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer good_srv.deinit();
        defer good_srv.shutdown();
        try good_srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        var other_srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = other_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer other_srv.deinit();
        defer other_srv.shutdown();
        try other_srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        var deny_srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = deny_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer deny_srv.deinit();
        defer deny_srv.shutdown();
        try deny_srv.registerProtocol(alpn, .{ .admission_fn = denyAll });

        var ca_srv = try endpoint.initWithCertSpecForTest(.{ .allocator = alloc, .io = io }, .{
            .identity = ca_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        }, .{ .is_ca = true });
        defer ca_srv.deinit();
        defer ca_srv.shutdown();
        try ca_srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        try cli.enrollPeer(good_id.peerId(), &.{.{ .address = good_srv.listenAddress().? }});
        try cli.enrollPeer(fake_id.peerId(), &.{.{ .address = other_srv.listenAddress().? }});
        try cli.enrollPeer(deny_id.peerId(), &.{.{ .address = deny_srv.listenAddress().? }});
        try cli.enrollPeer(ca_id.peerId(), &.{.{ .address = ca_srv.listenAddress().? }});

        var good_ok = std.atomic.Value(bool).init(false);
        var mismatch_ok = std.atomic.Value(bool).init(false);
        var proto_ok = std.atomic.Value(bool).init(false);
        var deny_ok = std.atomic.Value(bool).init(false);
        var cert_ok = std.atomic.Value(bool).init(false);

        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn acceptAndEcho(ep: *Endpoint, proto: []const u8) void {
                var sc = ep.acceptConnectionWithOptions(proto, .{ .timeout_ms = 3000 }) catch return;
                defer sc.close();
                var ss = sc.acceptStreamWithOptions(.{ .timeout_ms = 2000 }) catch return;
                defer ss.close();
                var b: [16]u8 = undefined;
                var got: usize = 0;
                while (got < "5way-ok".len) {
                    const n = ss.readWithOptions(b[got..], .{ .timeout_ms = 2000 }) catch return;
                    if (n == 0) return;
                    got += n;
                }
                ss.writeAllWithOptions(b[0..got], .{ .timeout_ms = 2000 }) catch return;
                ss.finishWrite() catch {};
                // Wait for client FIN before closing `sc` so we never race CONNECTION_CLOSE against reply delivery.
                var eof_b: [8]u8 = undefined;
                _ = ss.readWithOptions(&eof_b, .{ .timeout_ms = 2000 }) catch {};
            }
        }.acceptAndEcho, .{ &good_srv, alpn });
        try g.concurrent(io, struct {
            fn run(ep: *Endpoint, pid: PeerId, proto: []const u8, ok: *std.atomic.Value(bool)) void {
                var c_h = ep.connectWithOptions(pid, proto, .{ .timeout_ms = 3000 }) catch return;
                defer c_h.close();
                var s_h = c_h.openStream() catch return;
                defer s_h.close();
                s_h.writeAllWithOptions("5way-ok", .{ .timeout_ms = 2000 }) catch return;
                var b: [16]u8 = undefined;
                var got: usize = 0;
                while (got < "5way-ok".len) {
                    const n = s_h.readWithOptions(b[got..], .{ .timeout_ms = 2000 }) catch return;
                    if (n == 0) break;
                    got += n;
                }
                s_h.finishWrite() catch {};
                if (std.mem.eql(u8, b[0..got], "5way-ok")) ok.store(true, .release);
            }
        }.run, .{ &cli, good_id.peerId(), alpn, &good_ok });
        try g.concurrent(io, struct {
            fn run(ep: *Endpoint, pid: PeerId, proto: []const u8, ok: *std.atomic.Value(bool)) void {
                if (ep.connectWithOptions(pid, proto, .{ .timeout_ms = 2000 })) |*c_h| {
                    var tmp = c_h.*;
                    tmp.close();
                } else |err| {
                    if (err == error.IdentityMismatch) ok.store(true, .release);
                }
            }
        }.run, .{ &cli, fake_id.peerId(), alpn, &mismatch_ok });
        try g.concurrent(io, struct {
            fn run(ep: *Endpoint, pid: PeerId, ok: *std.atomic.Value(bool)) void {
                if (ep.connectWithOptions(pid, "wrong/alpn/v9", .{ .timeout_ms = 2000 })) |*c_h| {
                    var tmp = c_h.*;
                    tmp.close();
                } else |err| {
                    if (err == error.ProtocolMismatch) ok.store(true, .release);
                }
            }
        }.run, .{ &cli, good_id.peerId(), &proto_ok });
        try g.concurrent(io, struct {
            fn run(ep: *Endpoint, pid: PeerId, proto: []const u8, ok: *std.atomic.Value(bool)) void {
                if (ep.connectWithOptions(pid, proto, .{ .timeout_ms = 2000 })) |*c_h| {
                    var tmp = c_h.*;
                    defer tmp.close();
                    // Transport handshake may complete before server AdmissionFn denies;
                    // first stream operation must then fail with ConnectionLost/AdmissionDenied.
                    var s_h = tmp.openStream() catch {
                        ok.store(true, .release);
                        return;
                    };
                    defer s_h.close();
                    s_h.writeAllWithOptions("probe", .{ .timeout_ms = 1000 }) catch {
                        ok.store(true, .release);
                        return;
                    };
                    var b: [8]u8 = undefined;
                    if (s_h.readWithOptions(&b, .{ .timeout_ms = 1500 })) |_| {} else |_| {
                        ok.store(true, .release);
                    }
                } else |err| {
                    if (err == error.AdmissionDenied or err == error.ConnectionLost) ok.store(true, .release);
                }
            }
        }.run, .{ &cli, deny_id.peerId(), alpn, &deny_ok });
        try g.concurrent(io, struct {
            fn run(ep: *Endpoint, pid: PeerId, proto: []const u8, ok: *std.atomic.Value(bool)) void {
                if (ep.connectWithOptions(pid, proto, .{ .timeout_ms = 2000 })) |*c_h| {
                    var tmp = c_h.*;
                    tmp.close();
                } else |err| {
                    if (err == error.CertificateInvalid) ok.store(true, .release);
                }
            }
        }.run, .{ &cli, ca_id.peerId(), alpn, &cert_ok });
        try g.await(io);

        try std.testing.expect(good_ok.load(.acquire));
        try std.testing.expect(mismatch_ok.load(.acquire));
        try std.testing.expect(proto_ok.load(.acquire));
        try std.testing.expect(deny_ok.load(.acquire));
        try std.testing.expect(cert_ok.load(.acquire));
    }

    const snap = cli.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_handshakes);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
}

test "D1-B1: submitWrite bounded single-write (<=16KiB & small quota), empty-slice checks, late-cancel prefix preservation, and WANT_WRITE setClass/cancel/reset" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const alpn = "octoii-d1-b1/v1";

    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;

    const NoopWaker = struct {
        fn wakeFn(_: ?*anyopaque) void {}
    };

    const awaitOp = struct {
        fn wait(my_io: std.Io, ep: *Endpoint, target: endpoint.OpId, timeout_ms: i64) !endpoint.OpResult {
            var evs: [8]endpoint.EndpointEvent = undefined;
            const dl = std.Io.Clock.awake.now(my_io).nanoseconds + timeout_ms * std.time.ns_per_ms;
            while (true) {
                const dr = try testDrainWait(ep, &evs, dl);
                for (evs[0..dr.count]) |ev| {
                    if (ev.op_completed.op_id.eql(target)) return ev.op_completed.result;
                }
            }
        }
    }.wait;

    // ---- Part 1: Multi-chunk >40KiB with small 2KiB per-stream quota + empty-slice validation ----
    {
        const srv_id = try Identity.fromSeed(@splat(0xE1));
        const cli_id = try Identity.fromSeed(@splat(0xE2));

        var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = srv_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer srv.deinit();
        defer srv.shutdown();
        try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = cli_id,
            .limits = .{
                .max_queued_bytes = 8 * 1024,
                .max_queued_bytes_per_stream = 2 * 1024,
                .reserved_control_bytes = 1024,
            },
        });
        defer cli.deinit();
        defer cli.shutdown();
        try cli.setHostWaker(.{ .ctx = null, .wake_fn = NoopWaker.wakeFn });
        defer cli.setHostWaker(null) catch {};

        try cli.enrollPeer(srv_id.peerId(), &.{.{ .address = srv.listenAddress().? }});

        var c_conn = try cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 3000 });
        defer c_conn.close();
        var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer s_conn.close();

        var c_st = try c_conn.openStream();
        defer c_st.close();

        const total_len: usize = 40 * 1024 + 137;
        const payload = try alloc.alloc(u8, total_len);
        defer alloc.free(payload);
        for (payload, 0..) |*b, i| b.* = @intCast((i * 37 + 11) & 0xff);

        const rx_buf = try alloc.alloc(u8, total_len);
        defer alloc.free(rx_buf);
        var rx_ok = std.atomic.Value(bool).init(false);

        var srv_g: std.Io.Group = .init;
        try srv_g.concurrent(io, struct {
            fn reader(sc: *Connection, dst: []u8, expected: []const u8, ok: *std.atomic.Value(bool)) void {
                var ss = sc.acceptStreamWithOptions(.{ .timeout_ms = 3000 }) catch return;
                defer ss.close();
                var got: usize = 0;
                while (got < dst.len) {
                    const n = ss.readWithOptions(dst[got..], .{ .timeout_ms = 3000 }) catch return;
                    if (n == 0) return;
                    got += n;
                }
                // Wait for orderly client FIN (EOF == 0) after empty-slice check + finishWrite.
                var eof_b: [8]u8 = undefined;
                const eof_n = ss.readWithOptions(&eof_b, .{ .timeout_ms = 3000 }) catch return;
                if (eof_n == 0 and std.mem.eql(u8, dst[0..got], expected)) ok.store(true, .release);
            }
        }.reader, .{ &s_conn, rx_buf, payload, &rx_ok });

        var offset: usize = 0;
        var chunks: usize = 0;
        while (offset < payload.len) {
            const op_w = try cli.submitWrite(&c_st, payload[offset..]);
            const res = try awaitOp(io, &cli, op_w, 3000);
            const n = switch (res) {
                .stream_written => |w| w,
                .err => |e| return e,
                else => return error.UnexpectedOpResult,
            };
            // B1 invariant: strictly positive, <= 16 KiB, and <= 2 KiB per-stream quota.
            try std.testing.expect(n >= 1 and n <= 2 * 1024);
            try std.testing.expect(offset + n <= payload.len);
            offset += n;
            chunks += 1;
        }
        try std.testing.expect(chunks >= 20);

        // Empty-slice validation on active stream (before FIN) -> 0 bytes.
        {
            const op_e = try cli.submitWrite(&c_st, "");
            const res_e = try awaitOp(io, &cli, op_e, 2000);
            try std.testing.expectEqual(@as(usize, 0), res_e.stream_written);
        }
        // Empty-slice validation after finishWrite -> error.StreamClosed, and peer sees exact EOF.
        {
            const op_f = try cli.submitFinishWrite(&c_st);
            const res_f = try awaitOp(io, &cli, op_f, 2000);
            try std.testing.expectEqual(std.meta.Tag(endpoint.OpResult).stream_finished, std.meta.activeTag(res_f));
            const op_e2 = try cli.submitWrite(&c_st, "");
            const res_e2 = try awaitOp(io, &cli, op_e2, 2000);
            try std.testing.expectError(error.StreamClosed, @as(anyerror!void, res_e2.err));
        }
        try srv_g.await(io);
        try std.testing.expect(rx_ok.load(.acquire));
        // Empty-slice validation after resetWrite -> error.StreamReset.
        {
            var c_rst = try c_conn.openStream();
            defer c_rst.close();
            const op_r = try cli.submitResetWrite(&c_rst, 77);
            const res_r = try awaitOp(io, &cli, op_r, 2000);
            try std.testing.expectEqual(std.meta.Tag(endpoint.OpResult).stream_reset, std.meta.activeTag(res_r));
            const op_e3 = try cli.submitWrite(&c_rst, "");
            const res_e3 = try awaitOp(io, &cli, op_e3, 2000);
            try std.testing.expectError(error.StreamReset, @as(anyerror!void, res_e3.err));
        }
        // WrongDirection on peer-initiated unidirectional stream -> immediate submit error.WrongDirection.
        {
            var s_uni = try s_conn.openUniStream();
            defer s_uni.close();
            try s_uni.writeAllWithOptions("u", .{ .timeout_ms = 2000 });
            var c_uni = try c_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
            defer c_uni.close();
            try std.testing.expectError(error.WrongDirection, cli.submitWrite(&c_uni, ""));
        }
    }

    // ---- Part 2: Late `cancelOp` after `SSL_write_ex` commit MUST NOT erase committed prefix ----
    {
        const srv_id = try Identity.fromSeed(@splat(0xE3));
        const cli_id = try Identity.fromSeed(@splat(0xE4));

        var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = srv_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer srv.deinit();
        defer srv.shutdown();
        try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = cli_id });
        defer cli.deinit();
        defer cli.shutdown();
        try cli.setHostWaker(.{ .ctx = null, .wake_fn = NoopWaker.wakeFn });
        defer cli.setHostWaker(null) catch {};
        try cli.enrollPeer(srv_id.peerId(), &.{.{ .address = srv.listenAddress().? }});

        var c_conn = try cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 3000 });
        defer c_conn.close();
        var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer s_conn.close();

        var c_st = try c_conn.openStream();
        defer c_st.close();

        const HookCtx = struct {
            ep: *Endpoint,
            hook_ran: std.atomic.Value(bool) = .init(false),
            fn onBeforePublish(raw: ?*anyopaque, op_id: endpoint.OpId) void {
                const self: *@This() = @ptrCast(@alignCast(raw.?));
                self.ep.cancelOp(op_id);
                self.hook_ran.store(true, .release);
            }
        };
        var hctx = HookCtx{ .ep = &cli };
        const cli_as = cli.state.?.async_state_atomic.load(.acquire).?;
        cli_as.test_before_publish_ctx = &hctx;
        cli_as.test_before_publish_fn = HookCtx.onBeforePublish;
        defer {
            cli_as.test_before_publish_fn = null;
            cli_as.test_before_publish_ctx = null;
        }

        const msg = "committed-prefix-must-survive-late-cancel";
        const op_w = try cli.submitWrite(&c_st, msg);
        const res = try awaitOp(io, &cli, op_w, 3000);
        try std.testing.expect(hctx.hook_ran.load(.acquire));
        const written = res.stream_written;
        try std.testing.expect(written >= 1 and written <= msg.len);

        var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer s_st.close();
        var rx: [64]u8 = undefined;
        var got: usize = 0;
        while (got < written) {
            const n = try s_st.readWithOptions(rx[got..written], .{ .timeout_ms = 3000 });
            if (n == 0) return error.UnexpectedEof;
            got += n;
        }
        try std.testing.expectEqualStrings(msg[0..written], rx[0..written]);
    }

    // ---- Part 3: WANT_WRITE + setClass(.bulk) downgrade retry + pre-commit cancelOp / StreamReset / ConnectionLost ----
    {
        const srv_id = try Identity.fromSeed(@splat(0xE5));
        const cli_id = try Identity.fromSeed(@splat(0xE6));

        var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = srv_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer srv.deinit();
        defer srv.shutdown();
        try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = cli_id,
            .limits = .{
                .max_queued_bytes = 2 * 1024 * 1024,
                .max_queued_bytes_per_stream = 2 * 1024 * 1024,
                .reserved_control_bytes = 1024 * 1024,
            },
        });
        defer cli.deinit();
        defer cli.shutdown();
        try cli.setHostWaker(.{ .ctx = null, .wake_fn = NoopWaker.wakeFn });
        defer cli.setHostWaker(null) catch {};
        try cli.enrollPeer(srv_id.peerId(), &.{.{ .address = srv.listenAddress().? }});

        var c_conn = try cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 3000 });
        defer c_conn.close();
        var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer s_conn.close();

        var chunk: [16 * 1024]u8 = undefined;
        for (&chunk, 0..) |*b, i| b.* = @intCast((i * 13 + 7) & 0xff);

        // 3a. Fill a `.control` stream until a 16KiB `submitWrite` parks on OpenSSL `WANT_WRITE`
        //     (`retry_len != null` & `pinned_class == .control`), downgrade via `setClass(.bulk)`,
        //     then drain from peer -> parked write MUST complete cleanly without deadlocking!
        {
            var c_st = try c_conn.openStreamWithOptions(.{ .class = .control });
            defer c_st.close();
            // Send 1 byte first so peer can accept the stream, then keep peer idle to induce backpressure.
            const op_init = try cli.submitWrite(&c_st, "!");
            _ = try awaitOp(io, &cli, op_init, 2000);
            var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
            defer s_st.close();

            var parked_op: ?endpoint.OpId = null;
            var committed_bytes: usize = 1;
            var attempts: usize = 0;
            while (attempts < 128) : (attempts += 1) {
                const op_w = try cli.submitWrite(&c_st, &chunk);
                if (awaitOp(io, &cli, op_w, 40)) |res| {
                    committed_bytes += res.stream_written;
                } else |err| {
                    if (err == error.DeadlineExceeded) {
                        parked_op = op_w;
                        break;
                    }
                    return err;
                }
            }
            const op_p = parked_op orelse return error.ExpectedBackpressure;

            // Inspect op record on Reactor to confirm WANT_WRITE pinned_class == .control.
            const QueryOp = struct {
                node: cmd.CmdNode,
                st: *EndpointState,
                idx: u16,
                saw_retry: bool = false,
                saw_pinned_control: bool = false,
                fn run(n: *cmd.CmdNode) void {
                    const self: *@This() = @fieldParentPtr("node", n);
                    const as = self.st.async_state_atomic.load(.acquire) orelse return;
                    const rec = &as.ops[self.idx];
                    self.saw_retry = rec.retry_len != null;
                    self.saw_pinned_control = rec.pinned_class == .control;
                }
            };
            var q = QueryOp{ .node = .{ .exec = QueryOp.run }, .st = cli.state.?, .idx = op_p.index };
            try std.testing.expect(cli.state.?.submitReactorCmd(&q.node));
            try std.testing.expect(q.saw_retry);
            try std.testing.expect(q.saw_pinned_control);

            // Downgrade class while WANT_WRITE retry is pending.
            c_st.setClass(.bulk);
            try std.testing.expectEqual(budget.StreamClass.bulk, c_st.class());

            // Now drain on peer so the pinned `.control` retry finishes!
            var total_drained = std.atomic.Value(usize).init(0);
            var stop_drain = std.atomic.Value(bool).init(false);
            var dg: std.Io.Group = .init;
            try dg.concurrent(io, struct {
                fn drain(ss: *Stream, cnt: *std.atomic.Value(usize), stop: *std.atomic.Value(bool)) void {
                    var b: [16 * 1024]u8 = undefined;
                    while (!stop.load(.acquire)) {
                        const n = ss.readWithOptions(&b, .{ .timeout_ms = 50 }) catch |e| {
                            if (e == error.DeadlineExceeded) continue;
                            break;
                        };
                        if (n == 0) break;
                        _ = cnt.fetchAdd(n, .acq_rel);
                    }
                }
            }.drain, .{ &s_st, &total_drained, &stop_drain });

            const res_p = try awaitOp(io, &cli, op_p, 3000);
            const nw = res_p.stream_written;
            try std.testing.expect(nw >= 1 and nw <= chunk.len);
            committed_bytes += nw;
            try c_st.finishWrite();
            stop_drain.store(true, .release);
            try dg.await(io);
            // Finish draining any remaining bytes to EOF to confirm total integrity.
            var tail: [16 * 1024]u8 = undefined;
            while (true) {
                const n = try s_st.readWithOptions(&tail, .{ .timeout_ms = 3000 });
                if (n == 0) break;
                _ = total_drained.fetchAdd(n, .acq_rel);
            }
            try std.testing.expectEqual(committed_bytes, total_drained.load(.acquire));
        }

        // 3b. Pre-commit `cancelOp` on parked `submitWrite` -> `error.Canceled`, releases `write_in_progress`.
        {
            var c_st = try c_conn.openStream();
            defer c_st.close();
            const op0 = try cli.submitWrite(&c_st, "!");
            _ = try awaitOp(io, &cli, op0, 2000);
            var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
            defer s_st.close();

            var parked_op: ?endpoint.OpId = null;
            var attempts: usize = 0;
            while (attempts < 128) : (attempts += 1) {
                const op_w = try cli.submitWrite(&c_st, &chunk);
                if (awaitOp(io, &cli, op_w, 40)) |_| {} else |err| {
                    if (err == error.DeadlineExceeded) {
                        parked_op = op_w;
                        break;
                    }
                    return err;
                }
            }
            const op_c = parked_op orelse return error.ExpectedBackpressure;
            cli.cancelOp(op_c);
            const res_c = try awaitOp(io, &cli, op_c, 2000);
            try std.testing.expectError(error.Canceled, @as(anyerror!void, res_c.err));

            // Drain peer and prove `write_in_progress` was released so a new write succeeds!
            var dg: std.Io.Group = .init;
            var stop_d = std.atomic.Value(bool).init(false);
            try dg.concurrent(io, struct {
                fn drain(ss: *Stream, stop: *std.atomic.Value(bool)) void {
                    var b: [16 * 1024]u8 = undefined;
                    while (!stop.load(.acquire)) {
                        const n = ss.readWithOptions(&b, .{ .timeout_ms = 50 }) catch |e| {
                            if (e == error.DeadlineExceeded) continue;
                            break;
                        };
                        if (n == 0) break;
                    }
                }
            }.drain, .{ &s_st, &stop_d });
            const op_after = try cli.submitWrite(&c_st, "after-cancel");
            const res_after = try awaitOp(io, &cli, op_after, 3000);
            try std.testing.expect(res_after.stream_written >= 1);
            stop_d.store(true, .release);
            try dg.await(io);
        }

        // 3c. Peer `stopRead` on unidirectional stream while `submitWrite` is parked -> `error.StreamReset`.
        {
            var c_uni = try c_conn.openUniStream();
            defer c_uni.close();
            const op0 = try cli.submitWrite(&c_uni, "!");
            _ = try awaitOp(io, &cli, op0, 2000);
            var s_uni = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
            defer s_uni.close();

            var parked_op: ?endpoint.OpId = null;
            var attempts: usize = 0;
            while (attempts < 128) : (attempts += 1) {
                const op_w = try cli.submitWrite(&c_uni, &chunk);
                if (awaitOp(io, &cli, op_w, 40)) |_| {} else |err| {
                    if (err == error.DeadlineExceeded) {
                        parked_op = op_w;
                        break;
                    }
                    return err;
                }
            }
            const op_rst = parked_op orelse return error.ExpectedBackpressure;
            try s_uni.stopRead(0);
            const res_rst = try awaitOp(io, &cli, op_rst, 3000);
            switch (res_rst) {
                .err => |e| try std.testing.expectEqual(error.StreamReset, e),
                else => return error.ExpectedStreamReset,
            }
        }

        // 3d. Peer connection close while `submitWrite` is parked -> `error.ConnectionLost`, 0 leaks.
        // Use a dedicated fresh connection so 3c's exhausted connection-level MAX_DATA window
        // cannot block the initial stream frame before 3d's backpressure loop begins.
        {
            var c_conn_d = try cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 3000 });
            defer c_conn_d.close();
            var s_conn_d = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
            defer s_conn_d.close();

            var c_st = try c_conn_d.openStream();
            defer c_st.close();
            const op0 = try cli.submitWrite(&c_st, "!");
            _ = try awaitOp(io, &cli, op0, 2000);
            var s_st = try s_conn_d.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
            defer s_st.close();

            var parked_op: ?endpoint.OpId = null;
            var attempts: usize = 0;
            while (attempts < 128) : (attempts += 1) {
                const op_w = try cli.submitWrite(&c_st, &chunk);
                if (awaitOp(io, &cli, op_w, 40)) |_| {} else |err| {
                    if (err == error.DeadlineExceeded) {
                        parked_op = op_w;
                        break;
                    }
                    return err;
                }
            }
            const op_lost = parked_op orelse return error.ExpectedBackpressure;
            s_st.close();
            s_conn_d.close();
            const res_lost = try awaitOp(io, &cli, op_lost, 3000);
            switch (res_lost) {
                .err => |e| try std.testing.expect(e == error.ConnectionLost or e == error.StreamReset),
                else => return error.ExpectedTerminalWriteError,
            }
        }
    }
}

test "D1: sync writeWithOptions forced-parked cancel under pinned queue ceiling commits zero bytes" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const alpn = "octoii-d1-sync-cancel/v1";

    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;

    const srv_id = try Identity.fromSeed(@splat(0xF1));
    const cli_id = try Identity.fromSeed(@splat(0xF2));

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    defer srv.shutdown();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .limits = .{
            .max_queued_bytes = 64 * 1024,
            .max_queued_bytes_per_stream = 32 * 1024,
            .reserved_control_bytes = 8 * 1024,
        },
    });
    defer cli.deinit();
    defer cli.shutdown();
    try cli.enrollPeer(srv_id.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 3000 });
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    var c_st = try c_conn.openStreamWithOptions(.{ .class = .bulk });
    defer c_st.close();
    try c_st.writeAllWithOptions("HEAD", .{ .timeout_ms = 2000 });
    var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer s_st.close();
    var head: [4]u8 = undefined;
    var hgot: usize = 0;
    while (hgot < head.len) {
        const n = try s_st.readWithOptions(head[hgot..], .{ .timeout_ms = 2000 });
        if (n == 0) return error.UnexpectedEof;
        hgot += n;
    }
    try std.testing.expectEqualStrings("HEAD", &head);

    // Deterministically pin the client's endpoint queue budget at 100% so
    // `availableQueueBytesForClass == 0` mathematically (zero dependence on QUIC window timing).
    const cli_st = cli.state.?;
    const room = cli_st.limits.max_queued_bytes - cli_st.tracker.snapshot().queued_bytes;
    try std.testing.expect(room > 0);
    try std.testing.expect(cli_st.tracker.tryReservePacket(room));
    var pinned = true;
    defer if (pinned) cli_st.tracker.releasePacket(room);

    const WriteRes = union(enum) { pending, written: usize, err: anyerror };
    var tok: CancelToken = .{};
    var res: WriteRes = .pending;
    const st_ptr = c_st.state.?;
    var parked_ev: std.Io.Event = .unset;
    st_ptr.test_write_wait_ev = &parked_ev;
    defer st_ptr.test_write_wait_ev = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    try g.concurrent(io, struct {
        fn run(s: *Stream, ctok: *CancelToken, out: *WriteRes) void {
            if (s.writeWithOptions("must-not-commit-on-cancel", .{ .timeout_ms = 5000, .cancel = ctok })) |n| {
                out.* = .{ .written = n };
            } else |e| {
                out.* = .{ .err = e };
            }
        }
    }.run, .{ &c_st, &tok, &res });

    // Wait deterministically until the writer holds `write_in_progress` and is parked in the
    // synchronous backpressure wait (bounded event set under `owner.mutex`).
    parked_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };
    const m = st_ptr.conn.owner.mutex();
    m.lockUncancelable(io);
    try std.testing.expect(st_ptr.write_in_progress);
    m.unlock(io);

    // Empty-slice write MUST still return 0 immediately while the non-empty writer is forced-parked.
    try std.testing.expectEqual(@as(usize, 0), try c_st.writeWithOptions("", .{ .timeout_ms = 200 }));

    // Cancel forced-parked writer -> MUST return `error.Canceled` with 0 committed bytes!
    tok.cancel();
    try g.await(io);
    switch (res) {
        .err => |e| try std.testing.expectEqual(error.Canceled, e),
        .written => return error.UnexpectedWriteWhileBudgetPinned,
        .pending => return error.UnexpectedPending,
    }

    // Release pinned budget and prove ZERO bytes from the canceled write leaked onto the stream.
    cli_st.tracker.releasePacket(room);
    pinned = false;

    try c_st.writeAllWithOptions("TAIL-OK", .{ .timeout_ms = 2000 });
    try c_st.finishWrite();
    var tail_buf: [32]u8 = undefined;
    var tgot: usize = 0;
    while (true) {
        const n = try s_st.readWithOptions(tail_buf[tgot..], .{ .timeout_ms = 2000 });
        if (n == 0) break;
        tgot += n;
    }
    try std.testing.expectEqualStrings("TAIL-OK", tail_buf[0..tgot]);
}

test "S1+S2: production Reactor Relay recovery reschedules under worker capacity exhaustion without spinning and ignores stale completions" {
    const builtin = @import("builtin");
    const relay_ws = @import("../transport/ws.zig");
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Generate loopback TLS 1.3 server cert for SAN=DNS:localhost.
    const seed: [32]u8 = @splat(0x7D);
    const pkey = c.EVP_PKEY_new_raw_private_key(c.EVP_PKEY_ED25519, null, &seed, seed.len) orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    if (c.X509_set_version(cert, 2) != 1) return error.OpenSslError;
    if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 2) != 1) return error.OpenSslError;
    if (c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -300) == null) return error.OpenSslError;
    if (c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600) == null) return error.OpenSslError;
    if (c.X509_set_pubkey(cert, pkey) != 1) return error.OpenSslError;
    const subj = c.X509_get_subject_name(cert) orelse return error.OpenSslError;
    if (c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0) != 1) return error.OpenSslError;
    if (c.X509_set_issuer_name(cert, subj) != 1) return error.OpenSslError;
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [*:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, @constCast(val)) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    const bind_addr = std.Io.net.IpAddress{ .ip4 = .loopback(0) };
    var tcp_srv = try bind_addr.listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const srv_addr = tcp_srv.socket.address;

    var drop_gen1 = std.Io.Event.unset;
    var close_gen2 = std.Io.Event.unset;
    var server_ctl: TestServerAbortCtl = .{ .io = io };

    const WsHelper = struct {
        fn handshakeAndRegister(ssl: *c.SSL) !void {
            var req: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return error.ReadFailed;
                req_len += r;
            }
            var ws_key: []const u8 = "";
            var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
            while (lines.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                    ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                    break;
                }
            }
            const accept_key = relay_ws.computeAcceptKey(ws_key);
            var resp_buf: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&resp_buf);
            try w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ relay_ws.subprotocol ++ "\r\n\r\n",
                .{accept_key},
            );
            const hdr = w.buffered();
            var off: usize = 0;
            while (off < hdr.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl, hdr.ptr + off, hdr.len - off, &nw) != 1 or nw == 0) return error.WriteFailed;
                off += nw;
            }
            var frame: [11]u8 = undefined;
            frame[0] = 0x80 | @as(u8, relay_ws.opcode_binary);
            frame[1] = 9;
            frame[2] = relay_ws.frame_registered;
            std.mem.writeInt(u64, frame[3..11], 0, .big);
            off = 0;
            while (off < frame.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl, frame[off..].ptr, frame.len - off, &nw) != 1 or nw == 0) return error.WriteFailed;
                off += nw;
            }
        }
    };

    var srv_group: std.Io.Group = .init;
    try srv_group.concurrent(io, struct {
        fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX, ctl: *TestServerAbortCtl, ev_drop1: *std.Io.Event, ev_close2: *std.Io.Event) void {
            defer ctl.worker_done.set(my_io);
            // Connection 1 (generation 1): register, wait for drop trigger, then close socket.
            {
                const conn1 = ts.accept(my_io) catch return;
                if (!ctl.register(0, conn1)) {
                    conn1.close(my_io);
                    return;
                }
                defer ctl.unregisterAndClose(0, &conn1);
                const ssl1 = c.SSL_new(ctx) orelse return;
                defer c.SSL_free(ssl1);
                const fd1: c_int = if (builtin.os.tag == .windows) @intCast(@intFromPtr(conn1.socket.handle)) else conn1.socket.handle;
                if (c.SSL_set_fd(ssl1, fd1) != 1) return;
                if (c.SSL_accept(ssl1) != 1) return;
                WsHelper.handshakeAndRegister(ssl1) catch return;
                ctl.waitGate(ev_drop1, 5 * std.time.ns_per_s) catch return;
                _ = c.SSL_shutdown(ssl1);
            }
            // Connection 2 (generation 2): accept reconnect once capacity is restored.
            {
                const conn2 = ts.accept(my_io) catch return;
                if (!ctl.register(1, conn2)) {
                    conn2.close(my_io);
                    return;
                }
                defer ctl.unregisterAndClose(1, &conn2);
                const ssl2 = c.SSL_new(ctx) orelse return;
                defer c.SSL_free(ssl2);
                const fd2: c_int = if (builtin.os.tag == .windows) @intCast(@intFromPtr(conn2.socket.handle)) else conn2.socket.handle;
                if (c.SSL_set_fd(ssl2, fd2) != 1) return;
                if (c.SSL_accept(ssl2) != 1) return;
                WsHelper.handshakeAndRegister(ssl2) catch return;
                ctl.waitGate(ev_close2, 5 * std.time.ns_per_s) catch return;
                _ = c.SSL_shutdown(ssl2);
            }
        }
    }.run, .{ &tcp_srv, io, sctx, &server_ctl, &drop_gen1, &close_gen2 });
    const cleanupMockServer = struct {
        fn call(my_io: std.Io, ctl: *TestServerAbortCtl, group: *std.Io.Group, listener: *std.Io.net.Server, g1: *std.Io.Event, g2: *std.Io.Event) !void {
            ctl.abortIo(listener);
            g1.set(my_io);
            g2.set(my_io);
            if (!ctl.worker_done.isSet()) {
                ctl.worker_done.waitTimeout(my_io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } }) catch |err| {
                    group.cancel(my_io);
                    return switch (err) {
                        error.Timeout => error.TestServerCleanupTimeout,
                        error.Canceled => error.Canceled,
                    };
                };
            }
            group.cancel(my_io);
        }
    }.call;
    var server_cleaned = false;
    defer if (!server_cleaned) {
        cleanupMockServer(io, &server_ctl, &srv_group, &tcp_srv, &drop_gen1, &close_gen2) catch |cleanup_err| {
            std.debug.print("S1+S2 mock server cleanup failed: {s}\n", .{@errorName(cleanup_err)});
        };
    };

    const id_a = try Identity.fromSeed(@splat(0xA9));
    const id_peer = try Identity.fromSeed(@splat(0xB9));

    // Exact worker cap = 3 (1 Reactor + 2 transient connect workers during openCancelable).
    var ep_a = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 3, .max_timers = 8 },
    });
    defer ep_a.deinit();

    const peers_list = [_]endpoint.RelayPeer{.{
        .remote = id_peer.peerId(),
        .dial_address = .{ .ip4 = .loopback(49200) },
        .listen_address = .{ .ip4 = .loopback(49201) },
        .initial = .relay,
    }};
    try ep_a.attachRelayPeers(.{
        .address = srv_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .role = .listener,
        .timeout_ms = 5000,
        .reconnect = .{ .initial_ms = 40, .max_ms = 200, .max_attempts = 6 },
    }, &peers_list);

    const st0 = ep_a.relayStatus().?;
    try std.testing.expectEqual(@TypeOf(st0.phase).online, st0.phase);
    try std.testing.expectEqual(@as(u64, 1), st0.generation);
    try std.testing.expectEqual(@as(u32, 1), ep_a.budgetSnapshot().active_workers);
    try std.testing.expectEqual(@as(u32, 0), ep_a.budgetSnapshot().active_timers);

    // Pin 1 worker slot so only 1 slot remains (< 2 required for off-Reactor reconnect attempt).
    const st_a = ep_a.state.?;
    try st_a.tracker.reserveWorker();
    var worker_pinned = true;
    defer if (worker_pinned) st_a.tracker.releaseWorker();

    var host_evs: [8]endpoint.EndpointEvent = undefined;
    _ = ep_a.drainEvents(&host_evs);
    var ep_gate = TestWakeGate{ .io = io };
    try ep_a.setHostWaker(.{ .ctx = &ep_gate, .wake_fn = TestWakeGate.wake });
    defer ep_a.setHostWaker(null) catch {};
    endpoint.unstable_diagnostics.resetScheduleStats(&ep_a);
    drop_gen1.set(io);

    // Wait until Reactor detects WSS drop, fires the 40ms backoff deadline, hits worker
    // exhaustion (`ResourceExhausted`), and reschedules into `.backoff` (NOT `.offline`!).
    const dl_exhaust = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        _ = ep_a.drainEvents(&host_evs);
        const cur = ep_a.relayStatus().?;
        if (cur.phase == .backoff and cur.attempts >= 1 and cur.last_error == @as(?anyerror, error.ResourceExhausted)) break;
        try std.testing.expect(cur.phase != .offline);
        try ep_gate.waitUntil(&ep_a, dl_exhaust);
    }
    // Verify ZERO sleeping reconnect worker thread and ZERO empty-turn busy-spin during backoff!
    try std.testing.expectEqual(@as(u32, 2), ep_a.budgetSnapshot().active_workers); // 1 Reactor + 1 pin
    try std.testing.expectEqual(@as(u32, 1), ep_a.budgetSnapshot().active_timers); // 1 backoff timer
    const snap_bp = endpoint.unstable_diagnostics.scheduleSnapshot(&ep_a).reactor;
    try std.testing.expectEqual(@as(u64, 0), snap_bp.empty_turns);
    try std.testing.expect(snap_bp.turns <= 20);

    // Restore worker capacity and notify `networkChanged()` -> cuts backoff short & reaches gen 2 online!
    st_a.tracker.releaseWorker();
    worker_pinned = false;
    ep_a.networkChanged();

    const dl_rec = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (true) {
        _ = ep_a.drainEvents(&host_evs);
        const cur = ep_a.relayStatus().?;
        if (cur.phase == .online and cur.generation == 2) break;
        try std.testing.expect(cur.phase != .offline);
        try ep_gate.waitUntil(&ep_a, dl_rec);
    }
    const st2 = ep_a.relayStatus().?;
    try std.testing.expectEqual(@as(u32, 0), st2.attempts);
    try std.testing.expectEqual(@as(?anyerror, null), st2.last_error);
    try std.testing.expectEqual(@as(u32, 1), ep_a.budgetSnapshot().active_workers);
    try std.testing.expectEqual(@as(u32, 0), ep_a.budgetSnapshot().active_timers);

    // Inject a stale late failure for initial token 1 while gen 2 is online -> MUST be ignored!
    {
        st_a.client_init_mutex.lockUncancelable(io);
        const rs = st_a.relay_session.?;
        rs.pending_result = .{ .failed = .{ .token = 1, .err = error.Unauthorized } };
        rs.has_pending_recovery_event.store(true, .release);
        st_a.client_init_mutex.unlock(io);
        st_a.reactor_wake.signal();
        try testReactorFullTurnBarrier(st_a);
        try std.testing.expect(!st_a.relay_session.?.has_pending_recovery_event.load(.acquire));
        const st_after = ep_a.relayStatus().?;
        try std.testing.expectEqual(@TypeOf(st_after.phase).online, st_after.phase);
        try std.testing.expectEqual(@as(u64, 2), st_after.generation);
        try std.testing.expectEqual(@as(?anyerror, null), st_after.last_error);
    }

    close_gen2.set(io);
    ep_a.shutdown();
    try std.testing.expectEqual(@as(u32, 0), ep_a.budgetSnapshot().active_workers);
    try std.testing.expectEqual(@as(u32, 0), ep_a.budgetSnapshot().active_timers);
    try cleanupMockServer(io, &server_ctl, &srv_group, &tcp_srv, &drop_gen1, &close_gen2);
    server_cleaned = true;
}

test "S1+S2: production Reactor Relay total timer exhaustion fails closed to terminal offline and initial failure never retries" {
    const builtin = @import("builtin");
    const relay_ws = @import("../transport/ws.zig");
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // 1. Initial attachment failure (generation == 0) with a configured reconnect policy and a
    //    retryable transport error (`ConnectionRefused`) MUST fail directly without retrying,
    //    leave `relayStatus() == null`, and restore all budgets.
    {
        // Reserve an ephemeral port and close it immediately so TCP connect fails promptly.
        const dead_addr = blk: {
            var tmp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
            const a = tmp_srv.socket.address;
            tmp_srv.deinit(io);
            break :blk a;
        };
        var ep_init = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = try Identity.fromSeed(@splat(0x7E)),
            .listen_address = .{ .ip4 = .loopback(0) },
            .limits = .{ .max_workers = 4, .max_timers = 4 },
        });
        defer ep_init.deinit();
        var init_worker_done: std.Io.Event = .unset;
        ep_init.state.?.test_relay_init_worker_done_ev = &init_worker_done;

        const peer_b = (try Identity.fromSeed(@splat(0x7F))).peerId();
        const peers_init = [_]endpoint.RelayPeer{.{
            .remote = peer_b,
            .dial_address = .{ .ip4 = .loopback(49210) },
            .listen_address = .{ .ip4 = .loopback(49211) },
            .initial = .relay,
        }};
        const init_res = ep_init.attachRelayPeers(.{
            .address = dead_addr,
            .server_name = "localhost",
            .role = .listener,
            .timeout_ms = 1000,
            .reconnect = .{ .initial_ms = 20, .max_ms = 100, .max_attempts = 4 },
        }, &peers_init);
        try std.testing.expect(std.meta.isError(init_res));
        try std.testing.expectEqual(@as(?@TypeOf(ep_init.relayStatus().?), null), ep_init.relayStatus());
        init_worker_done.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => return error.DeadlineExceeded,
            error.Canceled => return error.Canceled,
        };
        ep_init.state.?.test_relay_init_worker_done_ev = null;
        try std.testing.expectEqual(@as(u32, 1), ep_init.budgetSnapshot().active_workers);
        try std.testing.expectEqual(@as(u32, 0), ep_init.budgetSnapshot().active_timers);
    }

    // 2. Complete `Limits.max_timers` exhaustion when an established Relay link drops MUST
    //    invoke `onBackoffTimerUnavailable` and transition explicitly to terminal `.offline`
    //    with `last_error == error.ResourceExhausted`, zero spinning, and no resurrection on
    //    `networkChanged()`.
    const seed: [32]u8 = @splat(0x8D);
    const pkey = c.EVP_PKEY_new_raw_private_key(c.EVP_PKEY_ED25519, null, &seed, seed.len) orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    if (c.X509_set_version(cert, 2) != 1) return error.OpenSslError;
    if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 3) != 1) return error.OpenSslError;
    if (c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -300) == null) return error.OpenSslError;
    if (c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600) == null) return error.OpenSslError;
    if (c.X509_set_pubkey(cert, pkey) != 1) return error.OpenSslError;
    const subj = c.X509_get_subject_name(cert) orelse return error.OpenSslError;
    if (c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0) != 1) return error.OpenSslError;
    if (c.X509_set_issuer_name(cert, subj) != 1) return error.OpenSslError;
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [*:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, @constCast(val)) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca_timer.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca_timer.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const srv_addr = tcp_srv.socket.address;

    var drop_gen1 = std.Io.Event.unset;
    var server_ctl: TestServerAbortCtl = .{ .io = io };
    var srv_group: std.Io.Group = .init;
    try srv_group.concurrent(io, struct {
        fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX, ctl: *TestServerAbortCtl, ev_drop: *std.Io.Event) void {
            defer ctl.worker_done.set(my_io);
            const conn1 = ts.accept(my_io) catch return;
            if (!ctl.register(0, conn1)) {
                conn1.close(my_io);
                return;
            }
            defer ctl.unregisterAndClose(0, &conn1);
            const ssl1 = c.SSL_new(ctx) orelse return;
            defer c.SSL_free(ssl1);
            const fd1: c_int = if (builtin.os.tag == .windows) @intCast(@intFromPtr(conn1.socket.handle)) else conn1.socket.handle;
            if (c.SSL_set_fd(ssl1, fd1) != 1) return;
            if (c.SSL_accept(ssl1) != 1) return;
            var req: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl1, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return;
                req_len += r;
            }
            var ws_key: []const u8 = "";
            var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
            while (lines.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                    ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                    break;
                }
            }
            const accept_key = relay_ws.computeAcceptKey(ws_key);
            var resp_buf: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&resp_buf);
            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ relay_ws.subprotocol ++ "\r\n\r\n",
                .{accept_key},
            ) catch return;
            const hdr = w.buffered();
            var off: usize = 0;
            while (off < hdr.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl1, hdr.ptr + off, hdr.len - off, &nw) != 1 or nw == 0) return;
                off += nw;
            }
            var frame: [11]u8 = undefined;
            frame[0] = 0x80 | @as(u8, relay_ws.opcode_binary);
            frame[1] = 9;
            frame[2] = relay_ws.frame_registered;
            std.mem.writeInt(u64, frame[3..11], 0, .big);
            off = 0;
            while (off < frame.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl1, frame[off..].ptr, frame.len - off, &nw) != 1 or nw == 0) return;
                off += nw;
            }
            ctl.waitGate(ev_drop, 5 * std.time.ns_per_s) catch return;
            _ = c.SSL_shutdown(ssl1);
        }
    }.run, .{ &tcp_srv, io, sctx, &server_ctl, &drop_gen1 });
    const cleanupMockServer2 = struct {
        fn call(my_io: std.Io, ctl: *TestServerAbortCtl, group: *std.Io.Group, listener: *std.Io.net.Server, g1: *std.Io.Event) !void {
            ctl.abortIo(listener);
            g1.set(my_io);
            if (!ctl.worker_done.isSet()) {
                ctl.worker_done.waitTimeout(my_io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } }) catch |err| {
                    group.cancel(my_io);
                    return switch (err) {
                        error.Timeout => error.TestServerCleanupTimeout,
                        error.Canceled => error.Canceled,
                    };
                };
            }
            group.cancel(my_io);
        }
    }.call;
    var server_cleaned = false;
    defer if (!server_cleaned) {
        cleanupMockServer2(io, &server_ctl, &srv_group, &tcp_srv, &drop_gen1) catch |cleanup_err| {
            std.debug.print("S1+S2 timer mock server cleanup failed: {s}\n", .{@errorName(cleanup_err)});
        };
    };

    var ep_t = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0x8E)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 4, .max_timers = 2 },
    });
    defer ep_t.deinit();

    const peers_t = [_]endpoint.RelayPeer{.{
        .remote = (try Identity.fromSeed(@splat(0x8F))).peerId(),
        .dial_address = .{ .ip4 = .loopback(49220) },
        .listen_address = .{ .ip4 = .loopback(49221) },
        .initial = .relay,
    }};
    try ep_t.attachRelayPeers(.{
        .address = srv_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .role = .listener,
        .timeout_ms = 5000,
        .reconnect = .{ .initial_ms = 30, .max_ms = 120, .max_attempts = 4 },
    }, &peers_t);

    const st_t = ep_t.state.?;
    try std.testing.expectEqual(@as(u32, 0), ep_t.budgetSnapshot().active_timers);

    // Exhaust ALL `Limits.max_timers` slots (2/2) so backoff timer reservation MUST fail.
    var pinned_timers: u32 = 0;
    while (st_t.tracker.reserveTimer()) |_| {
        pinned_timers += 1;
    } else |_| {}
    try std.testing.expectEqual(@as(u32, 2), pinned_timers);
    defer while (pinned_timers > 0) : (pinned_timers -= 1) st_t.tracker.releaseTimer();

    var timer_host_evs: [8]endpoint.EndpointEvent = undefined;
    _ = ep_t.drainEvents(&timer_host_evs);
    var ep_t_gate = TestWakeGate{ .io = io };
    try ep_t.setHostWaker(.{ .ctx = &ep_t_gate, .wake_fn = TestWakeGate.wake });
    defer ep_t.setHostWaker(null) catch {};
    endpoint.unstable_diagnostics.resetScheduleStats(&ep_t);
    drop_gen1.set(io);

    const dl_off = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        _ = ep_t.drainEvents(&timer_host_evs);
        const cur = ep_t.relayStatus().?;
        if (cur.phase == .offline) break;
        try ep_t_gate.waitUntil(&ep_t, dl_off);
    }
    const off_st = ep_t.relayStatus().?;
    try std.testing.expectEqual(@TypeOf(off_st.phase).offline, off_st.phase);
    try std.testing.expectEqual(@as(u64, 1), off_st.generation);
    try std.testing.expectEqual(@as(u32, 0), off_st.attempts);
    try std.testing.expectEqual(@as(?anyerror, error.ResourceExhausted), off_st.last_error);

    // Release timers and call `networkChanged()`: terminal `.offline` MUST NOT resurrect or spin!
    while (pinned_timers > 0) : (pinned_timers -= 1) st_t.tracker.releaseTimer();
    ep_t.networkChanged();
    try io.sleep(.fromMilliseconds(80), .awake);
    const still_off = ep_t.relayStatus().?;
    try std.testing.expectEqual(@TypeOf(still_off.phase).offline, still_off.phase);
    try std.testing.expectEqual(@as(u32, 0), still_off.attempts);
    try std.testing.expectEqual(@as(u32, 0), ep_t.budgetSnapshot().active_timers);
    const snap_off = endpoint.unstable_diagnostics.scheduleSnapshot(&ep_t).reactor;
    try std.testing.expectEqual(@as(u64, 0), snap_off.empty_turns);
    try std.testing.expect(snap_off.turns <= 20);

    ep_t.shutdown();
    try std.testing.expectEqual(@as(u32, 0), ep_t.budgetSnapshot().active_workers);
    try std.testing.expectEqual(@as(u32, 0), ep_t.budgetSnapshot().active_timers);
    try cleanupMockServer2(io, &server_ctl, &srv_group, &tcp_srv, &drop_gen1);
    server_cleaned = true;
}

test "S2.1: Stream.setClass, Stream.class, and Connection.isClosed are lock-free nonblocking under owner.mutex hold" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const alpn = "s21-nonblock/v1";

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xE4)),
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xE5)),
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    var c_st = try c_conn.openStream();
    defer c_st.close();
    try c_st.writeAllWithOptions("hi", .{ .timeout_ms = 2000 });
    var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_st.close();

    // Newly accepted peer-initiated stream starts with 4 KiB initial-read prefix budget.
    try std.testing.expectEqual(@as(u16, 4096), s_st.state.?.initial_read_budget.load(.acquire));
    try std.testing.expectEqual(@as(u16, 0), c_st.state.?.initial_read_budget.load(.acquire));

    var held_ev: std.Io.Event = .unset;
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    const owner_m = s_st.state.?.conn.owner.mutex();
    try g.concurrent(io, struct {
        fn hold(my_io: std.Io, m: *std.Io.Mutex, ready: *std.Io.Event) void {
            m.lockUncancelable(my_io);
            defer m.unlock(my_io);
            ready.set(my_io);
            my_io.sleep(.fromMilliseconds(80), .awake) catch {};
        }
    }.hold, .{ io, owner_m, &held_ev });
    held_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };

    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expect(!s_conn.isClosed());
    try std.testing.expectEqual(budget.StreamClass.interactive, s_st.class());
    s_st.setClass(.control);
    try std.testing.expectEqual(budget.StreamClass.control, s_st.class());
    // Explicit classification retires initial_read_budget and never refreshes it.
    try std.testing.expectEqual(@as(u16, 0), s_st.state.?.initial_read_budget.load(.acquire));
    s_st.setClass(.bulk);
    try std.testing.expectEqual(budget.StreamClass.bulk, s_st.class());
    try std.testing.expectEqual(@as(u16, 0), s_st.state.?.initial_read_budget.load(.acquire));
    const dt_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);

    try g.await(io);
    try std.testing.expect(dt_us < 10_000);
}

test "S2.1: cross-connection progress under BufferPool, OpSlotTable, and combined saturation with zero-traffic capacity wakes" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const alpn = "s21-progress/v1";

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };
    const Helper = struct {
        fn waitOp(
            my_io: std.Io,
            ep: *Endpoint,
            target: endpoint.OpId,
            timeout_ms: i64,
        ) !endpoint.OpResult {
            var evs: [32]endpoint.EndpointEvent = undefined;
            const dl = std.Io.Clock.awake.now(my_io).nanoseconds + timeout_ms * std.time.ns_per_ms;
            while (true) {
                const dr = try testDrainWait(ep, &evs, dl);
                for (evs[0..dr.count]) |ev| {
                    if (ev.op_completed.op_id.eql(target)) return ev.op_completed.result;
                }
                if (dr.has_more) continue;
            }
        }
        fn retryBusyOp(
            gate: *TestWakeGate,
            ep: *Endpoint,
            dl_ns: i96,
            call_res: anytype,
        ) !?@typeInfo(@TypeOf(call_res)).error_union.payload {
            if (call_res) |v| return v else |err| switch (err) {
                error.Busy => {
                    try gate.waitUntil(ep, dl_ns);
                    return null;
                },
                else => return err,
            }
        }
    };

    var srv_gate = TestWakeGate{ .io = io };
    // Small deterministic limits: max_tracked_memory = 1 MiB -> pool_cap = 16 (ordinary = 12, protected = 4, per-owner = 2).
    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xE6)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{
            .max_tracked_memory = 1 * 1024 * 1024,
            .max_connections = 8,
            .max_connections_per_peer = 8,
            .max_streams_per_connection = 64,
            .max_total_streams = 128,
            .max_queued_bytes = 512 * 1024,
            .max_queued_bytes_per_stream = 64 * 1024,
            .max_workers = 8,
        },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });
    try srv.setHostWaker(.{ .ctx = &srv_gate, .wake_fn = TestWakeGate.wake });
    defer srv.setHostWaker(null) catch {};
    const retry_dl = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;

    // Two separate client endpoints sharing the same server Endpoint (and testing same peer identity too).
    var cli_a = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xE7)),
        .limits = .{ .max_streams_per_connection = 64, .max_total_streams = 128 },
    });
    defer cli_a.deinit();
    try cli_a.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var cli_b = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xE7)), // same peer identity, separate process/endpoint!
        .limits = .{ .max_streams_per_connection = 64, .max_total_streams = 128 },
    });
    defer cli_b.deinit();
    try cli_b.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn_a = try cli_a.connect(srv.peerId(), alpn);
    defer c_conn_a.close();
    var s_conn_a = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn_a.close();

    var c_conn_b = try cli_b.connect(srv.peerId(), alpn);
    defer c_conn_b.close();
    var s_conn_b = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn_b.close();

    const srv_st = srv.state.?;
    const srv_as = srv_st.async_state_atomic.load(.acquire).?;
    const ord_pool_cap = srv_as.pool.ordinaryCap();
    try std.testing.expectEqual(@as(usize, 12), ord_pool_cap);
    try std.testing.expectEqual(@as(usize, 4), srv_as.pool.protected_reserve);
    try std.testing.expectEqual(@as(usize, 2), srv_as.pool.max_protected_per_owner);

    // =========================================================================
    // PHASE 1: BufferPool ordinary saturation ONLY (12/12 ordinary buffers held)
    // =========================================================================
    {
        var bulk_c: [12]endpoint.Stream = undefined;
        var bulk_s: [12]endpoint.Stream = undefined;
        var held_bufs: [12]endpoint.EventBuffer = undefined;
        var n_open: usize = 0;
        var n_held: usize = 0;
        defer for (0..n_held) |i| srv.releaseEventBuffer(held_bufs[i]);
        defer for (0..n_open) |i| {
            bulk_c[i].close();
            bulk_s[i].close();
        };

        for (0..ord_pool_cap) |i| {
            bulk_c[i] = try c_conn_a.openStreamWithOptions(.{ .class = .bulk });
            try bulk_c[i].writeAllWithOptions("BULK-FILL", .{ .timeout_ms = 2000 });
            bulk_s[i] = try s_conn_a.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
            bulk_s[i].setClass(.bulk);
            n_open += 1;

            const rop = while (true) {
                if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&bulk_s[i], 64))) |id| break id;
            };
            const res = try Helper.waitOp(io, &srv, rop, 2000);
            held_bufs[n_held] = res.stream_read.buf;
            n_held += 1;
        }
        try std.testing.expectEqual(ord_pool_cap, srv_as.pool.ordinary_live);

        // 1a. Verify pressure ACTUALLY occurred: Conn A bulk write gets `CapacityUnavailable` (NOT ResourceExhausted)!
        const sat_w_err = while (true) {
            if (srv.submitWrite(&bulk_s[0], "should-backpressure")) |_| unreachable else |e| switch (e) {
                error.Busy => try srv_gate.waitUntil(&srv, retry_dl),
                else => break e,
            }
        };
        try std.testing.expectEqual(error.CapacityUnavailable, sat_w_err);

        // 1b. Per-connection protected cap: Conn A opens 2 unclassified streams and holds 2 protected
        //     read buffers (its per-conn cap = 2). Conn A's 3rd unclassified stream CANNOT steal the
        //     remaining 2 protected buffers from Conn B!
        var hog_c: [2]endpoint.Stream = undefined;
        var hog_s: [2]endpoint.Stream = undefined;
        var hog_bufs: [2]endpoint.EventBuffer = undefined;
        var n_hog: usize = 0;
        var n_hog_bufs: usize = 0;
        defer for (0..n_hog_bufs) |i| srv.releaseEventBuffer(hog_bufs[i]);
        defer for (0..n_hog) |i| {
            hog_c[i].close();
            hog_s[i].close();
        };
        for (0..2) |i| {
            hog_c[i] = try c_conn_a.openStream();
            try hog_c[i].writeAllWithOptions("HOG", .{ .timeout_ms = 2000 });
            hog_s[i] = try s_conn_a.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
            n_hog += 1;
            const hr = while (true) {
                if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&hog_s[i], 64))) |id| break id;
            };
            const hres = try Helper.waitOp(io, &srv, hr, 2000);
            hog_bufs[n_hog_bufs] = hres.stream_read.buf;
            n_hog_bufs += 1;
        }
        try std.testing.expectEqual(@as(usize, 2), srv_as.pool.protected_live);

        // 1c. BEFORE draining Conn A: Conn B accepts a new stream, reads a FRAGMENTED first frame
        //     ("A" + "BCD" + "EFGH-CTRL") within the 4 KiB cumulative initial-read prefix,
        //     verifies empty read & cancel do NOT burn prefix, classifies `.control`, sends reply,
        //     AND opens a new `.interactive` stream from server to Conn B!
        var ctrl_c = try c_conn_b.openStreamWithOptions(.{ .class = .control });
        defer ctrl_c.close();
        try ctrl_c.writeAllWithOptions("A", .{ .timeout_ms = 2000 });

        const acc_b_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitAcceptStream(&s_conn_b))) |id| break id;
        };
        var ctrl_s = (try Helper.waitOp(io, &srv, acc_b_op, 2000)).stream_accepted;
        defer ctrl_s.close();
        try std.testing.expectEqual(@as(u16, 4096), ctrl_s.state.?.initial_read_budget.load(.acquire));

        // Empty read (max_bytes = 0) does NOT burn initial-read prefix!
        const empty_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&ctrl_s, 0))) |id| break id;
        };
        const empty_res = try Helper.waitOp(io, &srv, empty_op, 2000);
        try std.testing.expectEqual(@as(usize, 0), empty_res.stream_read.buf.len);
        try std.testing.expectEqual(@as(u16, 4096), ctrl_s.state.?.initial_read_budget.load(.acquire));

        // Fragment 1: 1 byte ("A") -> deducts EXACTLY 1 byte (4096 -> 4095)!
        const f1_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&ctrl_s, 64))) |id| break id;
        };
        const f1_res = (try Helper.waitOp(io, &srv, f1_op, 2000)).stream_read;
        try std.testing.expectEqualStrings("A", f1_res.buf.slice());
        srv.releaseEventBuffer(f1_res.buf);
        try std.testing.expectEqual(@as(u16, 4095), ctrl_s.state.?.initial_read_budget.load(.acquire));

        // Fragment 2 ("BCD") + Fragment 3 ("EFGH-CTRL") -> cumulative deduction!
        try ctrl_c.writeAllWithOptions("BCD", .{ .timeout_ms = 2000 });
        const f2_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&ctrl_s, 64))) |id| break id;
        };
        const f2_res = (try Helper.waitOp(io, &srv, f2_op, 2000)).stream_read;
        try std.testing.expectEqualStrings("BCD", f2_res.buf.slice());
        srv.releaseEventBuffer(f2_res.buf);
        try std.testing.expectEqual(@as(u16, 4092), ctrl_s.state.?.initial_read_budget.load(.acquire));

        try ctrl_c.writeAllWithOptions("EFGH-CTRL", .{ .timeout_ms = 2000 });
        const f3_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&ctrl_s, 64))) |id| break id;
        };
        const f3_res = (try Helper.waitOp(io, &srv, f3_op, 2000)).stream_read;
        try std.testing.expectEqualStrings("EFGH-CTRL", f3_res.buf.slice());
        srv.releaseEventBuffer(f3_res.buf);
        try std.testing.expectEqual(@as(u16, 4083), ctrl_s.state.?.initial_read_budget.load(.acquire));

        // Classify non-blockingly and send short control reply while Conn A STILL holds 12/12 ordinary + 2 hog buffers!
        ctrl_s.setClass(.control);
        const rep_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitWrite(&ctrl_s, "CTRL-OK"))) |id| break id;
        };
        const rep_n = (try Helper.waitOp(io, &srv, rep_op, 2000)).stream_written;
        try std.testing.expectEqual(@as(usize, 7), rep_n);
        var cli_rx: [16]u8 = undefined;
        const rn = try ctrl_c.readWithOptions(cli_rx[0..7], .{ .timeout_ms = 2000 });
        try std.testing.expectEqualStrings("CTRL-OK", cli_rx[0..rn]);

        // Server initiates a new `.interactive` stream on Conn B while ordinary pool is saturated!
        const open_int_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitOpenStream(&s_conn_b, .{ .class = .interactive }))) |id| break id;
        };
        var int_s = (try Helper.waitOp(io, &srv, open_int_op, 2000)).stream_opened;
        defer int_s.close();
        const int_w = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitWrite(&int_s, "INT-PUSH"))) |id| break id;
        };
        try std.testing.expectEqual(@as(usize, 8), (try Helper.waitOp(io, &srv, int_w, 2000)).stream_written);
        var int_c = try c_conn_b.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer int_c.close();
        const irn = try int_c.readWithOptions(cli_rx[0..8], .{ .timeout_ms = 2000 });
        try std.testing.expectEqualStrings("INT-PUSH", cli_rx[0..irn]);

        // 1d. Zero-traffic capacity-return wake: park an ordinary read on Conn A (data already arrived!)
        //     AND register host write interest (`CapacityUnavailable`), then call `releaseEventBuffer`
        //     with ZERO unrelated traffic -> BOTH HostWaker AND parked Reactor read wake immediately!
        try bulk_c[0].writeAllWithOptions("WAKE-ME", .{ .timeout_ms = 2000 });
        try testWaitStreamPending(srv_st, &bulk_s[0], "WAKE-ME".len, 2000);
        const parked_ord_read = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&bulk_s[0], 64))) |id| break id;
        };
        // Causal barrier: the parked read has been stepped by the Reactor while ordinary
        // buffers remain saturated, so it can only complete after the capacity release below.
        try testReactorFullTurnBarrier(srv_st);
        var tmp_evs: [8]endpoint.EndpointEvent = undefined;
        try std.testing.expectEqual(@as(usize, 0), srv.drainEvents(&tmp_evs).count);
        // Re-arm host write interest + rearmHostWaker.
        try std.testing.expectError(error.CapacityUnavailable, srv.submitWrite(&bulk_s[0], "HOST-WAKE"));
        _ = srv.rearmHostWaker();
        const wakes_before = srv_gate.count.load(.acquire);

        // Release ONE ordinary buffer with ZERO unrelated packets -> wakes BOTH HostWaker & parked read!
        n_held -= 1;
        srv.releaseEventBuffer(held_bufs[n_held]);
        const dl_wake = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        try srv_gate.waitCountAfter(wakes_before, dl_wake);
        const parked_res = (try Helper.waitOp(io, &srv, parked_ord_read, 2000)).stream_read;
        try std.testing.expectEqualStrings("WAKE-ME", parked_res.buf.slice());
        srv.releaseEventBuffer(parked_res.buf);

        // Retrying the previously rejected host write now succeeds immediately!
        const retry_w = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitWrite(&bulk_s[0], "HOST-WAKE"))) |id| break id;
        };
        try std.testing.expectEqual(@as(usize, 9), (try Helper.waitOp(io, &srv, retry_w, 2000)).stream_written);
    }

    // =========================================================================
    // PHASE 2: Ordinary OpSlotTable saturation ONLY (256/256) + Combined saturation
    // =========================================================================
    {
        var idle_c = try c_conn_a.openStreamWithOptions(.{ .class = .bulk });
        defer idle_c.close();
        try idle_c.writeAllWithOptions("x", .{ .timeout_ms = 2000 });
        var idle_s = try s_conn_a.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer idle_s.close();
        var one: [1]u8 = undefined;
        _ = try idle_s.readWithOptions(&one, .{ .timeout_ms = 2000 });
        idle_s.setClass(.bulk);

        // Fill ALL 256 ordinary slots with pending bulk reads on Conn A.
        var sat_ops: [256]endpoint.OpId = undefined;
        for (0..srv_as.normal_cap) |i| {
            sat_ops[i] = while (true) {
                if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&idle_s, 64))) |id| break id;
            };
        }
        // Verify ordinary slot pressure returns `CapacityUnavailable` (NOT ResourceExhausted).
        const slot_err = while (true) {
            if (srv.submitRead(&idle_s, 64)) |_| unreachable else |e| switch (e) {
                error.Busy => try srv_gate.waitUntil(&srv, retry_dl),
                else => break e,
            }
        };
        try std.testing.expectEqual(error.CapacityUnavailable, slot_err);

        // BEFORE draining Conn A: Conn B STILL succeeds with:
        // - submitAcceptConnection (new Conn C connects & is accepted!)
        // - submitAcceptStream + initial read + short `.control` write
        // - submitOpenStream(.interactive) + short interactive write
        // - submitCloseStream + submitCloseConnection!
        const acc_c_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitAcceptConnection(alpn))) |id| break id;
        };
        var c_conn_c = try cli_b.connect(srv.peerId(), alpn);
        defer c_conn_c.close();
        var s_conn_c = (try Helper.waitOp(io, &srv, acc_c_op, 3000)).connection_accepted;

        var c_st_c = try c_conn_c.openStreamWithOptions(.{ .class = .control });
        defer c_st_c.close();
        try c_st_c.writeAllWithOptions("PING-UNDER-SLOT-SAT", .{ .timeout_ms = 2000 });

        const acc_st_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitAcceptStream(&s_conn_c))) |id| break id;
        };
        var s_st_c = (try Helper.waitOp(io, &srv, acc_st_op, 2000)).stream_accepted;
        const rd_c_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&s_st_c, 64))) |id| break id;
        };
        const rd_c = (try Helper.waitOp(io, &srv, rd_c_op, 2000)).stream_read;
        try std.testing.expectEqualStrings("PING-UNDER-SLOT-SAT", rd_c.buf.slice());
        srv.releaseEventBuffer(rd_c.buf);

        s_st_c.setClass(.control);
        const wr_c_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitWrite(&s_st_c, "PONG-OK"))) |id| break id;
        };
        try std.testing.expectEqual(@as(usize, 7), (try Helper.waitOp(io, &srv, wr_c_op, 2000)).stream_written);
        var pbuf: [16]u8 = undefined;
        const pn = try c_st_c.readWithOptions(pbuf[0..7], .{ .timeout_ms = 2000 });
        try std.testing.expectEqualStrings("PONG-OK", pbuf[0..pn]);

        // Close stream & connection via dedicated `close` lane while ALL 256 ordinary slots remain full!
        const cls_st_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitCloseStream(&s_st_c))) |id| break id;
        };
        try std.testing.expect(s_st_c.state == null);
        _ = try Helper.waitOp(io, &srv, cls_st_op, 2000);

        const cls_cn_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitCloseConnection(&s_conn_c))) |id| break id;
        };
        try std.testing.expect(s_conn_c.state == null);
        _ = try Helper.waitOp(io, &srv, cls_cn_op, 2000);

        // Slot capacity-return wake: arm ordinary slot wait, cancel + drain 1 ordinary op -> HostWaker fires!
        try std.testing.expectError(error.CapacityUnavailable, srv.submitRead(&idle_s, 64));
        _ = srv.rearmHostWaker();
        srv.cancelOp(sat_ops[0]);
        _ = try Helper.waitOp(io, &srv, sat_ops[0], 2000);
        // After draining sat_ops[0], `releaseSlotWithWake` freed slot 0 and armed retry wake!
        try std.testing.expect(!srv.rearmHostWaker());
        const freed_op = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&idle_s, 64))) |id| break id;
        };
        sat_ops[0] = freed_op;

        // Clean up all 256 ordinary ops.
        for (sat_ops) |op_id| srv.cancelOp(op_id);
        var drained: usize = 0;
        var evs: [32]endpoint.EndpointEvent = undefined;
        const dl_d = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        while (drained < srv_as.normal_cap) {
            const dr = try testDrainWait(&srv, &evs, dl_d);
            drained += dr.count;
        }
    }

    // =========================================================================
    // PHASE 2B: COMBINED saturation (BOTH ordinary BufferPool 12/12 AND ordinary OpSlots 256/256!)
    //           + weighted Reactor fairness (ordinary ops still progress under sustained protected load)
    // =========================================================================
    {
        var c_bulk: [12]endpoint.Stream = undefined;
        var s_bulk: [12]endpoint.Stream = undefined;
        var c_held: [12]endpoint.EventBuffer = undefined;
        var n_cb: usize = 0;
        var n_ch: usize = 0;
        defer for (0..n_ch) |i| srv.releaseEventBuffer(c_held[i]);
        defer for (0..n_cb) |i| {
            c_bulk[i].close();
            s_bulk[i].close();
        };

        for (0..ord_pool_cap) |i| {
            c_bulk[i] = try c_conn_a.openStreamWithOptions(.{ .class = .bulk });
            try c_bulk[i].writeAllWithOptions("COMB", .{ .timeout_ms = 2000 });
            s_bulk[i] = try s_conn_a.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
            s_bulk[i].setClass(.bulk);
            n_cb += 1;
            const rop = while (true) {
                if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&s_bulk[i], 64))) |id| break id;
            };
            c_held[n_ch] = (try Helper.waitOp(io, &srv, rop, 2000)).stream_read.buf;
            n_ch += 1;
        }
        var comb_slots: [256]endpoint.OpId = undefined;
        for (0..srv_as.normal_cap) |i| {
            comb_slots[i] = while (true) {
                if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&s_bulk[0], 64))) |id| break id;
            };
        }
        try std.testing.expectEqual(ord_pool_cap, srv_as.pool.ordinary_live);
        // Additional ordinary write and read MUST fail with CapacityUnavailable (retrying transient lock Busy).
        while (true) {
            if (srv.submitWrite(&s_bulk[0], "blocked")) |_| return error.TestUnexpectedResult else |err| switch (err) {
                error.Busy => try srv_gate.waitUntil(&srv, retry_dl),
                error.CapacityUnavailable => break,
                else => return err,
            }
        }
        while (true) {
            if (srv.submitRead(&s_bulk[0], 64)) |_| return error.TestUnexpectedResult else |err| switch (err) {
                error.Busy => try srv_gate.waitUntil(&srv, retry_dl),
                error.CapacityUnavailable => break,
                else => return err,
            }
        }

        // Also fill ALL `accept_conn_cap` (16/16) slots with long-lived `submitAcceptConnection` ops
        // simultaneously while ALL 256 ordinary slots are full! An existing connection (`s_conn_b`)
        // MUST STILL complete `submitAcceptStream`, initial read, short `.control` write, and close!
        var acc_conn_fillers: [16]endpoint.OpId = undefined;
        for (0..srv_as.accept_conn_cap) |i| {
            acc_conn_fillers[i] = while (true) {
                if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitAcceptConnection(alpn))) |id| break id;
            };
        }
        while (true) {
            if (srv.submitAcceptConnection(alpn)) |_| return error.TestUnexpectedResult else |err| switch (err) {
                error.Busy => try srv_gate.waitUntil(&srv, retry_dl),
                error.CapacityUnavailable => break,
                else => return err,
            }
        }

        var mb_c = try c_conn_b.openStreamWithOptions(.{ .class = .control });
        defer mb_c.close();
        try mb_c.writeAllWithOptions("BOTH-SAT", .{ .timeout_ms = 2000 });
        const acc_m = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitAcceptStream(&s_conn_b))) |id| break id;
        };
        var mb_s = (try Helper.waitOp(io, &srv, acc_m, 2000)).stream_accepted;
        const rd_m = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitRead(&mb_s, 64))) |id| break id;
        };
        const rd_m_res = (try Helper.waitOp(io, &srv, rd_m, 2000)).stream_read;
        try std.testing.expectEqualStrings("BOTH-SAT", rd_m_res.buf.slice());
        srv.releaseEventBuffer(rd_m_res.buf);
        mb_s.setClass(.control);
        const wr_m = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitWrite(&mb_s, "BOTH-OK"))) |id| break id;
        };
        try std.testing.expectEqual(@as(usize, 7), (try Helper.waitOp(io, &srv, wr_m, 2000)).stream_written);
        var mb_rx: [16]u8 = undefined;
        const mn = try mb_c.readWithOptions(mb_rx[0..7], .{ .timeout_ms = 2000 });
        try std.testing.expectEqualStrings("BOTH-OK", mb_rx[0..mn]);
        const cls_m = while (true) {
            if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitCloseStream(&mb_s))) |id| break id;
        };
        _ = try Helper.waitOp(io, &srv, cls_m, 2000);

        // Cleanup long-lived `submitAcceptConnection` fillers and combined ordinary slot fillers
        for (acc_conn_fillers[0..srv_as.accept_conn_cap]) |op_id| srv.cancelOp(op_id);
        for (comb_slots) |op_id| srv.cancelOp(op_id);
        var drained_cm: usize = 0;
        var evs_cm: [32]endpoint.EndpointEvent = undefined;
        const dl_cm = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        while (drained_cm < srv_as.normal_cap + srv_as.accept_conn_cap) {
            const dr = try testDrainWait(&srv, &evs_cm, dl_cm);
            drained_cm += dr.count;
        }
    }

    // =========================================================================
    // PHASE 3: Handle preservation on rejected close + Small-memory scaling check
    // =========================================================================
    {
        var st_keep_c = try c_conn_b.openStream();
        defer st_keep_c.close();
        try st_keep_c.writeAllWithOptions("k", .{ .timeout_ms = 2000 });
        var st_keep_s = try s_conn_b.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer st_keep_s.close();

        // Pause Reactor stepping & fill all `close_cap` slots with stop_read ops -> next submitCloseStream
        // MUST return `CapacityUnavailable` AND leave `st_keep_s.state` intact with caller!
        srv_as.test_pause_step.store(true, .release);
        defer srv_as.test_pause_step.store(false, .release);
        var close_fillers: [32]endpoint.OpId = undefined;
        for (0..srv_as.close_cap) |i| {
            close_fillers[i] = while (true) {
                if (try Helper.retryBusyOp(&srv_gate, &srv, retry_dl, srv.submitStopRead(&st_keep_s, 0))) |id| break id;
            };
        }
        try std.testing.expectError(error.CapacityUnavailable, srv.submitCloseStream(&st_keep_s));
        try std.testing.expect(st_keep_s.state != null);

        srv_as.test_pause_step.store(false, .release);
        srv_st.reactor_wake.signal();
        var drained_c: usize = 0;
        var evs: [32]endpoint.EndpointEvent = undefined;
        const dl_c = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        while (drained_c < srv_as.close_cap) {
            const dr = try testDrainWait(&srv, &evs, dl_c);
            drained_c += dr.count;
        }
    }

    // Verify small-memory Endpoint (`384 KiB`) scales disjoint pools cleanly without OOM.
    {
        var tiny = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = try Identity.fromSeed(@splat(0xE8)),
            .listen_address = .{ .ip4 = .loopback(0) },
            .limits = .{
                .max_tracked_memory = 384 * 1024,
                .max_connections = 4,
                .max_connections_per_peer = 4,
                .max_streams_per_connection = 8,
                .max_total_streams = 16,
            },
        });
        defer tiny.deinit();
        var tiny_gate = TestWakeGate{ .io = io };
        try tiny.setHostWaker(.{ .ctx = &tiny_gate, .wake_fn = TestWakeGate.wake });
        defer tiny.setHostWaker(null) catch {};
        const tas = tiny.state.?.async_state_atomic.load(.acquire).?;
        try std.testing.expect(tas.normal_cap >= 16);
        try std.testing.expect(tas.protected_cap >= 8);
        try std.testing.expect(tas.accept_conn_cap >= 4);
        try std.testing.expect(tas.accept_stream_cap >= 8);
        try std.testing.expect(tas.close_cap >= 8);
        try std.testing.expect(tas.pool.protected_reserve >= 2);
    }

    // Final resource balance check.
    s_conn_a.close();
    s_conn_b.close();
    c_conn_a.close();
    c_conn_b.close();
    srv.shutdown();
    try std.testing.expectEqual(@as(usize, 0), srv_as.pool.live_buffers);
    try std.testing.expectEqual(@as(usize, 0), srv_as.slots.active_count.load(.acquire));
    const snap = srv.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
    try std.testing.expectEqual(@as(u32, 0), snap.active_workers);
    try std.testing.expectEqual(@as(u32, 0), snap.active_timers);
}

test "S2.1: one-shot non-consuming submitWatchConnection and submitWatchStream across directional states and ordinary saturation" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const alpn = "s21-watch/v1";

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };
    const Helper = struct {
        fn retryBusy(
            gate: *TestWakeGate,
            ep: *Endpoint,
            dl_ns: i96,
            call_res: anytype,
        ) !?@typeInfo(@TypeOf(call_res)).error_union.payload {
            if (call_res) |v| return v else |err| switch (err) {
                error.Busy => {
                    try gate.waitUntil(ep, dl_ns);
                    return null;
                },
                else => return err,
            }
        }

        fn waitStreamPending(
            my_io: std.Io,
            srv_ep: *EndpointState,
            s_st: *endpoint.Stream,
            want_bytes: c_int,
            timeout_ms: i64,
        ) !void {
            const l = srv_ep.listener.?;
            const CheckPendingCmd = struct {
                node: cmd.CmdNode = .{ .exec = exec },
                st: *@import("stream.zig").StreamState,
                pending: c_int = 0,
                fn exec(n: *cmd.CmdNode) void {
                    const self: *@This() = @fieldParentPtr("node", n);
                    self.pending = if (self.st.ssl) |ssl| c.SSL_pending(ssl) else -1;
                }
            };
            const dl = std.Io.Clock.awake.now(my_io).nanoseconds + timeout_ms * std.time.ns_per_ms;
            while (true) {
                l.mutex.lockUncancelable(my_io);
                const seq_before = l.io_progress_seq;
                l.mutex.unlock(my_io);

                var chk = CheckPendingCmd{ .st = s_st.state.? };
                if (!srv_ep.submitReactorCmd(&chk.node)) return error.ReactorStopped;
                if (chk.pending >= want_bytes) return;

                l.mutex.lockUncancelable(my_io);
                defer l.mutex.unlock(my_io);
                while (l.io_progress_seq == seq_before) {
                    const timed_out = try l.cond.waitCancelable(my_io, &l.mutex, dl, null, null, null, null);
                    if (timed_out) return error.DeadlineExceeded;
                }
            }
        }
    };

    var srv_gate = TestWakeGate{ .io = io };
    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xF1)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_connections = 8, .max_connections_per_peer = 8, .max_streams_per_connection = 32, .max_total_streams = 64 },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });
    try srv.setHostWaker(.{ .ctx = &srv_gate, .wake_fn = TestWakeGate.wake });
    defer srv.setHostWaker(null) catch {};

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xF2)),
        .limits = .{ .max_connections = 8, .max_connections_per_peer = 8, .max_streams_per_connection = 32, .max_total_streams = 64 },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connect(srv.peerId(), alpn);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    // 1. Directional RESET_STREAM (zero new data) -> `.read_reset_remote`
    {
        var c_st = try c_conn.openStream();
        defer c_st.close();
        try c_st.writeAllWithOptions("r", .{ .timeout_ms = 2000 });
        var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer s_st.close();
        var one: [1]u8 = undefined;
        _ = try s_st.readWithOptions(&one, .{ .timeout_ms = 2000 });

        const sub_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        const w_op = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitWatchStream(&s_st))) |id| break id;
        };
        try c_st.resetWrite(42);
        const res = try srv_gate.awaitOp(&srv, w_op, 2000);
        try std.testing.expectEqual(endpoint.StreamWatchEvent.read_reset_remote, res.stream_watch);

        // Registration recheck: registering a new watch AFTER reset already occurred fires immediately!
        const w_recheck = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitWatchStream(&s_st))) |id| break id;
        };
        const res2 = try srv_gate.awaitOp(&srv, w_recheck, 2000);
        try std.testing.expectEqual(endpoint.StreamWatchEvent.read_reset_remote, res2.stream_watch);
    }

    // 2. Directional STOP_SENDING (zero data on unidirectional stream) -> `.write_stopped_remote`
    {
        var s_uni = try s_conn.openUniStream();
        defer s_uni.close();
        try s_uni.writeAllWithOptions("s", .{ .timeout_ms = 2000 });
        var c_uni = try c_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer c_uni.close();
        var one: [1]u8 = undefined;
        _ = try c_uni.readWithOptions(&one, .{ .timeout_ms = 2000 });

        const sub_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        const w_op = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitWatchStream(&s_uni))) |id| break id;
        };
        try c_uni.stopRead(7);
        const res = try srv_gate.awaitOp(&srv, w_op, 2000);
        try std.testing.expectEqual(endpoint.StreamWatchEvent.write_stopped_remote, res.stream_watch);
    }

    // 3. Remote data WITHOUT FIN must NOT falsely trigger `.read_finished`; FIN behind unread
    //    payload preserves every byte untouched, then fires `.read_finished` non-consumingly
    //    once unread bytes are drained without stealing EOF from subsequent `submitRead`!
    {
        var c_st = try c_conn.openStream();
        defer c_st.close();
        try c_st.writeAllWithOptions("i", .{ .timeout_ms = 2000 });
        var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer s_st.close();
        var one: [1]u8 = undefined;
        _ = try s_st.readWithOptions(&one, .{ .timeout_ms = 2000 });

        const sub_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        const w_op = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitWatchStream(&s_st))) |id| break id;
        };
        const payload = "KEEP-ME-INTACT";
        try c_st.writeAllWithOptions(payload, .{ .timeout_ms = 2000 });
        // Causal barrier: wait until all 14 payload bytes are buffered in OpenSSL on `srv`'s Reactor,
        // then run a full Reactor turn so `w_op` is guaranteed to have observed them without firing.
        try Helper.waitStreamPending(io, srv.state.?, &s_st, @intCast(payload.len), 2000);
        try testReactorFullTurnBarrier(srv.state.?);
        var no_ev: [4]endpoint.EndpointEvent = undefined;
        // Data without FIN must NOT falsely trigger watch!
        try std.testing.expectEqual(@as(usize, 0), srv.drainEvents(&no_ev).count);

        // Peer now sends FIN behind the 14 unread bytes; `finishWrite()` flushes the FIN datagram
        // synchronously before returning. Follow with a sibling-stream causal fence on the same QUIC
        // connection + Reactor barrier so `srv` is guaranteed to have processed the FIN datagram
        // and stepped `w_op` while OpenSSL keeps `SSL_pending == 14` untouched.
        try c_st.finishWrite();
        {
            var fence_c = try c_conn.openStream();
            defer fence_c.close();
            try fence_c.writeAllWithOptions("F", .{ .timeout_ms = 2000 });
            var fence_s = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
            defer fence_s.close();
            _ = try fence_s.readWithOptions(&one, .{ .timeout_ms = 2000 });
            try std.testing.expectEqual(@as(u8, 'F'), one[0]);
        }
        try testReactorFullTurnBarrier(srv.state.?);
        try Helper.waitStreamPending(io, srv.state.?, &s_st, @intCast(payload.len), 2000);
        try std.testing.expectEqual(@as(usize, 0), srv.drainEvents(&no_ev).count);

        // `submitRead` receives all 14 unread bytes intact; draining them exposes the head FIN
        // so `w_op` fires `.read_finished` non-consumingly right away!
        const rd1 = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitRead(&s_st, 64))) |id| break id;
        };
        var got_r1 = false;
        var got_w = false;
        var evs: [8]endpoint.EndpointEvent = undefined;
        const dl_rw = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        while (!got_r1 or !got_w) {
            const dr = srv.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(rd1)) {
                    const r1 = ev.op_completed.result.stream_read;
                    try std.testing.expect(!r1.eof);
                    try std.testing.expectEqualStrings("KEEP-ME-INTACT", r1.buf.slice());
                    srv.releaseEventBuffer(r1.buf);
                    got_r1 = true;
                } else if (ev.op_completed.op_id.eql(w_op)) {
                    try std.testing.expectEqual(endpoint.StreamWatchEvent.read_finished, ev.op_completed.result.stream_watch);
                    got_w = true;
                }
            }
            if (!got_r1 or !got_w) {
                if (dr.has_more) continue;
                try srv_gate.waitUntil(&srv, dl_rw);
            }
        }

        // Subsequent `submitRead` STILL observes EOF (watch did NOT steal EOF!).
        const rd2 = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitRead(&s_st, 64))) |id| break id;
        };
        const r2 = (try srv_gate.awaitOp(&srv, rd2, 2000)).stream_read;
        try std.testing.expect(r2.eof);
        try std.testing.expectEqual(@as(usize, 0), r2.buf.len);
    }

    // 4. Remote empty FIN (zero unread bytes) -> immediately fires `.read_finished` non-consumingly
    //    AND subsequent `submitRead` still observes EOF!
    {
        var c_st = try c_conn.openStream();
        defer c_st.close();
        try c_st.writeAllWithOptions("e", .{ .timeout_ms = 2000 });
        var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer s_st.close();
        var one: [1]u8 = undefined;
        _ = try s_st.readWithOptions(&one, .{ .timeout_ms = 2000 });

        const sub_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        const w_op = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitWatchStream(&s_st))) |id| break id;
        };
        try c_st.finishWrite();
        const res = try srv_gate.awaitOp(&srv, w_op, 2000);
        try std.testing.expectEqual(endpoint.StreamWatchEvent.read_finished, res.stream_watch);

        const rd_eof = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitRead(&s_st, 64))) |id| break id;
        };
        const r_eof = (try srv_gate.awaitOp(&srv, rd_eof, 2000)).stream_read;
        try std.testing.expect(r_eof.eof);
    }

    // 5. Cancel watch (`cancelOp`) settles exact-once with `error.Canceled`; local close settles `.closed_local`.
    {
        var c_st = try c_conn.openStream();
        defer c_st.close();
        try c_st.writeAllWithOptions("c", .{ .timeout_ms = 2000 });
        var s_st = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        var one: [1]u8 = undefined;
        _ = try s_st.readWithOptions(&one, .{ .timeout_ms = 2000 });

        const sub_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        const w_cancel = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitWatchStream(&s_st))) |id| break id;
        };
        srv.cancelOp(w_cancel);
        const rc = try srv_gate.awaitOp(&srv, w_cancel, 2000);
        try std.testing.expectEqual(@as(anyerror, error.Canceled), rc.err);

        const w_loc = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitWatchStream(&s_st))) |id| break id;
        };
        const cls_op = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitCloseStream(&s_st))) |id| break id;
        };
        var got_w = false;
        var got_cls = false;
        var evs: [8]endpoint.EndpointEvent = undefined;
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        while (!got_w or !got_cls) {
            const dr = srv.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(w_loc)) {
                    try std.testing.expectEqual(endpoint.StreamWatchEvent.closed_local, ev.op_completed.result.stream_watch);
                    got_w = true;
                } else if (ev.op_completed.op_id.eql(cls_op)) {
                    got_cls = true;
                }
            }
            if (!got_w or !got_cls) {
                if (dr.has_more) continue;
                try srv_gate.waitUntil(&srv, dl);
            }
        }
    }

    // 6. Idle connection remote close + registered watch delivery under FULL ordinary slot saturation!
    {
        var c_conn2 = try cli.connect(srv.peerId(), alpn);
        var s_conn2 = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer s_conn2.close();

        const sub_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        // Register connection watch FIRST, then saturate ALL remaining 255 ordinary slots!
        const w_conn = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitWatchConnection(&s_conn2))) |id| break id;
        };

        var sat_c = try c_conn.openStreamWithOptions(.{ .class = .bulk });
        defer sat_c.close();
        try sat_c.writeAllWithOptions("b", .{ .timeout_ms = 2000 });
        var sat_s = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer sat_s.close();
        var one: [1]u8 = undefined;
        _ = try sat_s.readWithOptions(&one, .{ .timeout_ms = 2000 });
        sat_s.setClass(.bulk);

        const srv_as = srv.state.?.async_state_atomic.load(.acquire).?;
        var fillers: [255]endpoint.OpId = undefined;
        for (0..srv_as.normal_cap - 1) |i| {
            fillers[i] = while (true) {
                if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitRead(&sat_s, 64))) |id| break id;
            };
        }
        // New watch under ordinary saturation MUST return CapacityUnavailable (does NOT steal protected pool!).
        try std.testing.expectError(error.CapacityUnavailable, srv.submitWatchConnection(&s_conn));

        // Close remote `c_conn2` (zero streams, zero app traffic) -> registered `w_conn` MUST still deliver `.connection_lost`!
        c_conn2.close();
        const res_w = try srv_gate.awaitOp(&srv, w_conn, 3000);
        try std.testing.expectEqual(endpoint.ConnectionWatchEvent.connection_lost, res_w.connection_watch);

        // Cancel & drain the 255 fillers
        for (fillers[0 .. srv_as.normal_cap - 1]) |fid| srv.cancelOp(fid);
        var drained: usize = 0;
        var evs: [32]endpoint.EndpointEvent = undefined;
        const dl_f = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        while (drained < srv_as.normal_cap - 1) {
            const dr = srv.drainEvents(&evs);
            drained += dr.count;
            if (drained < srv_as.normal_cap - 1) {
                if (dr.has_more) continue;
                try srv_gate.waitUntil(&srv, dl_f);
            }
        }
    }

    // 7. Revocation delivers `.peer_revoked` to active connection watch; shutdown delivers `.endpoint_closed`.
    {
        const sub_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        const w_rev = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitWatchConnection(&s_conn))) |id| break id;
        };
        const rev_op = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitRevokePeer(cli.peerId()))) |id| break id;
        };
        var got_w = false;
        var got_r = false;
        var evs: [8]endpoint.EndpointEvent = undefined;
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        while (!got_w or !got_r) {
            const dr = srv.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(w_rev)) {
                    try std.testing.expectEqual(endpoint.ConnectionWatchEvent.peer_revoked, ev.op_completed.result.connection_watch);
                    got_w = true;
                } else if (ev.op_completed.op_id.eql(rev_op)) {
                    got_r = true;
                }
            }
            if (!got_w or !got_r) {
                if (dr.has_more) continue;
                try srv_gate.waitUntil(&srv, dl);
            }
        }
    }

    // Shutdown settles active watch on a fresh peer with `.endpoint_closed`.
    {
        var cli_sd = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = try Identity.fromSeed(@splat(0xF3)),
        });
        defer cli_sd.deinit();
        try cli_sd.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});
        var c_sd = try cli_sd.connect(srv.peerId(), alpn);
        defer c_sd.close();
        var s_sd = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer s_sd.close();

        const sub_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        const w_sd = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitWatchConnection(&s_sd))) |id| break id;
        };
        const sd_op = while (true) {
            if (try Helper.retryBusy(&srv_gate, &srv, sub_dl, srv.submitShutdown())) |id| break id;
        };
        var got_w = false;
        var got_sd = false;
        var evs: [8]endpoint.EndpointEvent = undefined;
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        while (!got_w or !got_sd) {
            const dr = srv.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(w_sd)) {
                    try std.testing.expectEqual(endpoint.ConnectionWatchEvent.endpoint_closed, ev.op_completed.result.connection_watch);
                    got_w = true;
                } else if (ev.op_completed.op_id.eql(sd_op)) {
                    got_sd = true;
                }
            }
            if (!got_w or !got_sd) {
                if (dr.has_more) continue;
                try srv_gate.waitUntil(&srv, dl);
            }
        }
    }

    const snap = srv.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_workers);
    try std.testing.expectEqual(@as(u32, 0), snap.active_timers);
}

test "E1: shared DialMachine sync/async parity (concurrent racing with 0 extra workers, high-signal error preservation, revocation > deadline, no enrollment write)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "e1-dial-parity/v1";
    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    };

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xE1)),
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    try srv.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = try Identity.fromSeed(@splat(0xE2)),
    });
    defer {
        cli.shutdown();
        cli.deinit();
    }
    var wc_cli = TestWakeGate{ .io = io };
    try cli.setHostWaker(.{ .ctx = &wc_cli, .wake_fn = TestWakeGate.wake });

    const silent_sink = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer silent_sink.close(io);

    // 1. Async concurrent racing: Candidate 0 is a blackholed non-expiring sink (timeout=5000ms),
    //    Candidate 1 is the live server -> wins in < 1500ms on the single Reactor with ZERO extra worker threads,
    //    cleans up loser handshake slot cleanly, and NEVER writes peer enrollment!
    var pa_race = PeerAddress.fromPeerId(srv.peerId());
    try pa_race.addDirect(silent_sink.address, null);
    try pa_race.addDirect(srv.listenAddress().?, null);

    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    const op_race = try cli.submitConnectAddress(pa_race, alpn, .{ .timeout_ms = 5000 });
    var won_conn: ?Connection = null;
    defer if (won_conn) |*c_h| c_h.close();
    const race_res = try wc_cli.awaitOp(&cli, op_race, 2000);
    switch (race_res) {
        .connected => |cn| won_conn = cn,
        else => return error.ExpectedConcurrentRaceWinner,
    }
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 1500);
    var srv_c = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    srv_c.close();
    won_conn.?.close();
    won_conn = null;
    // Steady-state single Reactor worker only (`active_workers == 1`) and 0 leaked handshakes!
    const snap_after_race = cli.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 1), snap_after_race.active_workers);
    try std.testing.expectEqual(@as(u32, 0), snap_after_race.active_handshakes);
    // Explicit `submitConnectAddress` MUST NOT enroll the peer (`connect` by PeerId alone -> `NoRoute`).
    try std.testing.expectError(error.NoRoute, cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 300 }));

    // 2. Async high-signal error preservation: Candidate 0 hits live server with WRONG PeerId
    //    (`IdentityMismatch`), Candidate 1 is a short-expiring silent sink (`DeadlineExceeded`)
    //    -> MUST return `IdentityMismatch` (NOT clobbered by `DeadlineExceeded`)!
    const wrong_peer = (try Identity.fromSeed(@splat(0xE9))).peerId();
    const now_hi = std.Io.Clock.awake.now(io).nanoseconds;
    const hi_cands = [_]identity.AddressCandidate{
        .{ .address = srv.listenAddress().?, .expires_at_ns = null },
        .{ .address = silent_sink.address, .expires_at_ns = now_hi + 80 * std.time.ns_per_ms },
    };
    const op_hi = try cli.submitConnect(wrong_peer, alpn, .{
        .candidates = &hi_cands,
        .timeout_ms = 1000,
    });
    const hi_res = try wc_cli.awaitOp(&cli, op_hi, 2000);
    switch (hi_res) {
        .err => |e| try std.testing.expectEqual(@as(anyerror, error.IdentityMismatch), e),
        .connected => |cn| {
            var cc = cn;
            cc.close();
            return error.UnexpectedConnected;
        },
        else => return error.UnexpectedEvent,
    }
    // Explicit `opts.candidates` override MUST NOT enroll `wrong_peer`.
    try std.testing.expectError(error.NoRoute, cli.connectWithOptions(wrong_peer, alpn, .{ .timeout_ms = 300 }));

    const cli_st = cli.state.?;
    const cli_as = cli_st.async_state_atomic.load(.acquire).?;
    var stray_evs: [8]endpoint.EndpointEvent = undefined;

    // 3A. In-flight revocation BEFORE deadline settles: wait causally via Reactor full-turn
    //     barrier until the handshake is actively registered (`active_handshakes == 1`), then
    //     revoke -> MUST settle exact-once `PeerRevoked` with 0 leaked handshakes!
    {
        const rev_peer_a = (try Identity.fromSeed(@splat(0xEA))).peerId();
        var pa_rev_a = PeerAddress.fromPeerId(rev_peer_a);
        try pa_rev_a.addDirect(silent_sink.address, null);
        const op_rev_a = try cli.submitConnectAddress(pa_rev_a, alpn, .{ .timeout_ms = 3000 });
        try testReactorFullTurnBarrier(cli_st);
        try std.testing.expectEqual(@as(u32, 1), cli.budgetSnapshot().active_handshakes);

        try cli.revokePeer(rev_peer_a);
        const r_a = try wc_cli.awaitOp(&cli, op_rev_a, 2000);
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(r_a));
        try std.testing.expectEqual(@as(anyerror, error.PeerRevoked), r_a.err);
        try testReactorFullTurnBarrier(cli_st);
        try std.testing.expectEqual(@as(usize, 0), cli.drainEvents(&stray_evs).count);
        try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_handshakes);
    }

    // 3B. Timeout ALREADY settled BEFORE late revocation: dial expires first with `DeadlineExceeded`,
    //     then subsequent `revokePeer` MUST NOT emit any duplicate event or leak handshakes.
    {
        const rev_peer_b = (try Identity.fromSeed(@splat(0xEB))).peerId();
        var pa_rev_b = PeerAddress.fromPeerId(rev_peer_b);
        try pa_rev_b.addDirect(silent_sink.address, null);
        const op_rev_b = try cli.submitConnectAddress(pa_rev_b, alpn, .{ .timeout_ms = 20 });
        const r_b = try wc_cli.awaitOp(&cli, op_rev_b, 2000);
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(r_b));
        try std.testing.expectEqual(@as(anyerror, error.DeadlineExceeded), r_b.err);
        try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_handshakes);

        try cli.revokePeer(rev_peer_b);
        try testReactorFullTurnBarrier(cli_st);
        try std.testing.expectEqual(@as(usize, 0), cli.drainEvents(&stray_evs).count);
        try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_handshakes);
    }

    // 3C. Controlled same-decision-point interleaving (in-flight): pause async stepping while the
    //     handshake is active (`active_handshakes == 1`), revoke the peer, and expire `deadline_ns`
    //     on the single-writer Reactor so BOTH revocation AND `now_ns >= deadline_ns` are
    //     simultaneously visible at the very same `stepOnReactor` decision point -> revocation MUST
    //     win (`PeerRevoked`, NEVER `DeadlineExceeded`), with ZERO sleep and ZERO CI timing flakiness!
    {
        const rev_peer_c = (try Identity.fromSeed(@splat(0xEC))).peerId();
        var pa_rev_c = PeerAddress.fromPeerId(rev_peer_c);
        try pa_rev_c.addDirect(silent_sink.address, null);
        const op_rev_c = try cli.submitConnectAddress(pa_rev_c, alpn, .{ .timeout_ms = 3000 });
        try testReactorFullTurnBarrier(cli_st);
        cli_as.test_pause_step.store(true, .release);
        defer cli_as.test_pause_step.store(false, .release);
        try testReactorFullTurnBarrier(cli_st);
        // Causal check: handshake is still live & paused well before its 3s deadline.
        try std.testing.expectEqual(@as(u32, 1), cli.budgetSnapshot().active_handshakes);

        // Expire the op's deadline on the Reactor writer AND revoke the peer while stepping is paused.
        const ExpireCmd = struct {
            node: cmd.CmdNode,
            as: *@TypeOf(cli_as.*),
            op_idx: u16,
            now_ns: i96,
            fn exec(n: *cmd.CmdNode) void {
                const self: *@This() = @alignCast(@fieldParentPtr("node", n));
                const dm = self.as.ops[self.op_idx].dial_machine orelse return;
                self.as.ops[self.op_idx].deadline_ns = self.now_ns;
                dm.deadline_ns = self.now_ns;
                dm.dm.deadline_ns = self.now_ns;
            }
        };
        var exp_c = ExpireCmd{
            .node = .{ .exec = ExpireCmd.exec },
            .as = cli_as,
            .op_idx = op_rev_c.index,
            .now_ns = std.Io.Clock.awake.now(io).nanoseconds,
        };
        try std.testing.expect(cli_st.submitReactorCmd(&exp_c.node));
        try cli.revokePeer(rev_peer_c);

        // Release async stepping: BOTH revocation AND `now_ns >= deadline_ns` are visible simultaneously!
        cli_as.test_pause_step.store(false, .release);
        cli_st.reactor_wake.signal();

        const r_c = try wc_cli.awaitOp(&cli, op_rev_c, 2000);
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(r_c));
        try std.testing.expectEqual(@as(anyerror, error.PeerRevoked), r_c.err);
        try testReactorFullTurnBarrier(cli_st);
        try std.testing.expectEqual(@as(usize, 0), cli.drainEvents(&stray_evs).count);
        try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_handshakes);
    }

    // 3D. Controlled same-decision-point interleaving (pre-init): pause async stepping BEFORE submit,
    //     submit, expire `deadline_ns` on Reactor writer, revoke peer, then release -> `initCandidates`
    //     sees BOTH `isPeerOpRevokedLocked` AND `now_ns >= deadline_ns` -> MUST settle `PeerRevoked`!
    {
        const rev_peer_d = (try Identity.fromSeed(@splat(0xED))).peerId();
        var pa_rev_d = PeerAddress.fromPeerId(rev_peer_d);
        try pa_rev_d.addDirect(silent_sink.address, null);
        cli_as.test_pause_step.store(true, .release);
        defer cli_as.test_pause_step.store(false, .release);
        try testReactorFullTurnBarrier(cli_st);

        const op_rev_d = try cli.submitConnectAddress(pa_rev_d, alpn, .{ .timeout_ms = 3000 });
        const ExpirePreCmd = struct {
            node: cmd.CmdNode,
            as: *@TypeOf(cli_as.*),
            op_idx: u16,
            now_ns: i96,
            fn exec(n: *cmd.CmdNode) void {
                const self: *@This() = @alignCast(@fieldParentPtr("node", n));
                const dm = self.as.ops[self.op_idx].dial_machine orelse return;
                self.as.ops[self.op_idx].deadline_ns = self.now_ns;
                dm.deadline_ns = self.now_ns;
            }
        };
        var exp_d = ExpirePreCmd{
            .node = .{ .exec = ExpirePreCmd.exec },
            .as = cli_as,
            .op_idx = op_rev_d.index,
            .now_ns = std.Io.Clock.awake.now(io).nanoseconds,
        };
        try std.testing.expect(cli_st.submitReactorCmd(&exp_d.node));
        try cli.revokePeer(rev_peer_d);

        cli_as.test_pause_step.store(false, .release);
        cli_st.reactor_wake.signal();

        const r_d = try wc_cli.awaitOp(&cli, op_rev_d, 2000);
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(r_d));
        try std.testing.expectEqual(@as(anyerror, error.PeerRevoked), r_d.err);
        try testReactorFullTurnBarrier(cli_st);
        try std.testing.expectEqual(@as(usize, 0), cli.drainEvents(&stray_evs).count);
        try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_handshakes);
    }

    try std.testing.expectEqual(@as(u32, 1), cli.budgetSnapshot().active_workers);
    try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_timers);
}

test "E1 ephemeral liveness waits for local TCP tail-byte flush across partial write stall, then half-timeout retries and reclaims dead peer" {
    const builtin = @import("builtin");
    const relay_ws = @import("../transport/ws.zig");
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Generate self-signed localhost TLS server cert/CA for the loopback mock WSS relay.
    const seed: [32]u8 = @splat(0x91);
    const pkey = c.EVP_PKEY_new_raw_private_key(c.EVP_PKEY_ED25519, null, &seed, seed.len) orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    if (c.X509_set_version(cert, 2) != 1) return error.OpenSslError;
    if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 9) != 1) return error.OpenSslError;
    if (c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -300) == null) return error.OpenSslError;
    if (c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600) == null) return error.OpenSslError;
    if (c.X509_set_pubkey(cert, pkey) != 1) return error.OpenSslError;
    const subj = c.X509_get_subject_name(cert) orelse return error.OpenSslError;
    if (c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0) != 1) return error.OpenSslError;
    if (c.X509_set_issuer_name(cert, subj) != 1) return error.OpenSslError;
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [*:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, @constCast(val)) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca_flush.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca_flush.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const relay_addr = tcp_srv.socket.address;

    const srv_id = try Identity.fromSeed(@splat(0x92));
    const cli_id = try Identity.fromSeed(@splat(0x93));
    const srv_peer = srv_id.peerId();
    const cli_peer = cli_id.peerId();
    const dialer_route_id: u64 = 77;

    const MockRelay = struct {
        ts: *std.Io.net.Server,
        io: std.Io,
        ctx: *c.SSL_CTX,
        srv_peer: PeerId,
        cli_peer: PeerId,
        route_id: u64,
        stop: std.atomic.Value(bool) = .init(false),
        drop_next_probes: std.atomic.Value(u32) = .init(0),
        srv_probes_seen: std.atomic.Value(u32) = .init(0),
        srv_write_mu: std.Io.Mutex = .init,
        cli_write_mu: std.Io.Mutex = .init,
        srv_ssl: ?*c.SSL = null,
        cli_ssl: ?*c.SSL = null,
        both_ready: std.Io.Event = .unset,
        mu: std.Io.Mutex = .init,
        abort: std.atomic.Value(bool) = .init(false),
        active_streams: [2]?std.Io.net.Stream = .{ null, null },
        done_ev: std.Io.Event = .unset,
        probe_reply_acked: std.atomic.Value(bool) = .init(false),
        probe_reply_acked_ev: std.Io.Event = .unset,

        fn registerStream(self: *@This(), slot: usize, stream: std.Io.net.Stream) bool {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.abort.load(.acquire)) return false;
            self.active_streams[slot] = stream;
            return true;
        }
        fn unregisterAndClose(self: *@This(), slot: usize, stream: *const std.Io.net.Stream) void {
            self.mu.lockUncancelable(self.io);
            self.active_streams[slot] = null;
            stream.close(self.io);
            self.mu.unlock(self.io);
        }
        fn abortStreams(self: *@This(), listener: *std.Io.net.Server) void {
            self.abort.store(true, .release);
            self.stop.store(true, .release);
            self.both_ready.set(self.io);
            var listen_stream = std.Io.net.Stream{ .socket = listener.socket };
            listen_stream.shutdown(self.io, .both) catch {};
            self.mu.lockUncancelable(self.io);
            for (self.active_streams) |maybe_stream| {
                if (maybe_stream) |s| {
                    var stream = s;
                    stream.shutdown(self.io, .both) catch {};
                }
            }
            self.mu.unlock(self.io);
        }

        fn tlsWriteAll(ssl: *c.SSL, data: []const u8) bool {
            var off: usize = 0;
            while (off < data.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl, data.ptr + off, data.len - off, &nw) != 1 or nw == 0) return false;
                off += nw;
            }
            return true;
        }

        fn sendServerWsFrame(ssl: *c.SSL, mu: *std.Io.Mutex, my_io: std.Io, opcode: u4, payload: []const u8) bool {
            var hdr: [4]u8 = undefined;
            var hlen: usize = 2;
            hdr[0] = 0x80 | @as(u8, opcode);
            if (payload.len < 126) {
                hdr[1] = @intCast(payload.len);
            } else {
                hdr[1] = 126;
                std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
                hlen = 4;
            }
            mu.lockUncancelable(my_io);
            defer mu.unlock(my_io);
            return tlsWriteAll(ssl, hdr[0..hlen]) and tlsWriteAll(ssl, payload);
        }

        fn sendServerWsBinary(ssl: *c.SSL, mu: *std.Io.Mutex, my_io: std.Io, payload: []const u8) bool {
            return sendServerWsFrame(ssl, mu, my_io, relay_ws.opcode_binary, payload);
        }

        fn tlsReadExact(ssl: *c.SSL, out: []u8) bool {
            var off: usize = 0;
            while (off < out.len) {
                var nr: usize = 0;
                if (c.SSL_read_ex(ssl, out.ptr + off, out.len - off, &nr) != 1 or nr == 0) return false;
                off += nr;
            }
            return true;
        }

        fn acceptAndUpgrade(self: *@This(), assigned_route_id: u64, slot: usize) ?struct { conn: std.Io.net.Stream, ssl: *c.SSL } {
            const conn = self.ts.accept(self.io) catch return null;
            if (!self.registerStream(slot, conn)) {
                conn.close(self.io);
                return null;
            }
            var keep_stream = false;
            defer if (!keep_stream) self.unregisterAndClose(slot, &conn);
            const ssl = c.SSL_new(self.ctx) orelse return null;
            var keep_ssl = false;
            defer if (!keep_ssl) c.SSL_free(ssl);
            const fd: c_int = if (builtin.os.tag == .windows) @intCast(@intFromPtr(conn.socket.handle)) else conn.socket.handle;
            if (c.SSL_set_fd(ssl, fd) != 1 or c.SSL_accept(ssl) != 1) return null;
            var req: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return null;
                req_len += r;
            }
            var ws_key: []const u8 = "";
            var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
            while (lines.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                    ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                    break;
                }
            }
            const accept_key = relay_ws.computeAcceptKey(ws_key);
            var resp_buf: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&resp_buf);
            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ relay_ws.subprotocol ++ "\r\n\r\n",
                .{accept_key},
            ) catch return null;
            if (!tlsWriteAll(ssl, w.buffered())) return null;
            var reg: [9]u8 = undefined;
            reg[0] = relay_ws.frame_registered;
            std.mem.writeInt(u64, reg[1..9], assigned_route_id, .big);
            var dummy_mu: std.Io.Mutex = .init;
            if (!sendServerWsBinary(ssl, &dummy_mu, self.io, &reg)) return null;
            keep_stream = true;
            keep_ssl = true;
            return .{ .conn = conn, .ssl = ssl };
        }

        fn pumpFrom(self: *@This(), src_ssl: *c.SSL, from_srv: bool) void {
            self.both_ready.waitTimeout(self.io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch return;
            if (self.abort.load(.acquire) or self.stop.load(.acquire)) return;
            var payload_buf: [4096]u8 = undefined;
            var deliver_buf: [4096]u8 = undefined;
            while (!self.stop.load(.acquire)) {
                var hdr2: [2]u8 = undefined;
                if (!tlsReadExact(src_ssl, &hdr2)) return;
                const opcode: u4 = @truncate(hdr2[0] & 0x0f);
                const masked = (hdr2[1] & 0x80) != 0;
                var plen: usize = hdr2[1] & 0x7f;
                if (plen == 126) {
                    var ext: [2]u8 = undefined;
                    if (!tlsReadExact(src_ssl, &ext)) return;
                    plen = std.mem.readInt(u16, &ext, .big);
                } else if (plen == 127) {
                    var ext8: [8]u8 = undefined;
                    if (!tlsReadExact(src_ssl, &ext8)) return;
                    plen = @intCast(std.mem.readInt(u64, &ext8, .big));
                }
                var mask: [4]u8 = @splat(0);
                if (masked and !tlsReadExact(src_ssl, &mask)) return;
                if (plen > payload_buf.len) return;
                if (plen > 0 and !tlsReadExact(src_ssl, payload_buf[0..plen])) return;
                if (masked) {
                    for (payload_buf[0..plen], 0..) |*b, idx| b.* ^= mask[idx & 3];
                }
                if (opcode == relay_ws.opcode_close) return;
                if (from_srv and opcode == relay_ws.opcode_pong and plen == 4 and std.mem.eql(u8, payload_buf[0..4], "rply")) {
                    self.probe_reply_acked.store(true, .release);
                    self.probe_reply_acked_ev.set(self.io);
                    continue;
                }
                if (opcode != relay_ws.opcode_binary or plen < 41 or payload_buf[0] != relay_ws.frame_send) continue;

                const data = payload_buf[41..plen];
                if (from_srv and probe.isProbe(data)) {
                    _ = self.srv_probes_seen.fetchAdd(1, .acq_rel);
                    var cur = self.drop_next_probes.load(.acquire);
                    var dropped = false;
                    while (cur > 0) {
                        if (self.drop_next_probes.cmpxchgWeak(cur, cur - 1, .acq_rel, .acquire)) |prev| {
                            cur = prev;
                        } else {
                            dropped = true;
                            break;
                        }
                    }
                    if (dropped) continue;
                }

                // Rewrite `0x02(dst, dst_route_id, data)` -> `0x03(src_peer, src_route_id, data)`.
                deliver_buf[0] = relay_ws.frame_deliver;
                const src_peer = if (from_srv) self.srv_peer else self.cli_peer;
                const src_rid: u64 = if (from_srv) 0 else self.route_id;
                @memcpy(deliver_buf[1..33], &src_peer.bytes);
                std.mem.writeInt(u64, deliver_buf[33..41], src_rid, .big);
                @memcpy(deliver_buf[41 .. 41 + data.len], data);

                if (from_srv) {
                    if (self.cli_ssl) |dst| {
                        _ = sendServerWsBinary(dst, &self.cli_write_mu, self.io, deliver_buf[0 .. 41 + data.len]);
                    }
                } else {
                    if (self.srv_ssl) |dst| {
                        const ok = sendServerWsBinary(dst, &self.srv_write_mu, self.io, deliver_buf[0 .. 41 + data.len]);
                        // Follow forwarded probe reply #2+ with a FIFO WebSocket PING fence on the
                        // same WSS stream: `ep_srv` MUST process the probe reply (`phase = .idle`)
                        // before replying `PONG("rply")`, giving an exact causal completion barrier.
                        if (ok and probe.isProbe(data) and self.srv_probes_seen.load(.acquire) >= 2 and !self.probe_reply_acked.load(.acquire)) {
                            _ = sendServerWsFrame(dst, &self.srv_write_mu, self.io, relay_ws.opcode_ping, "rply");
                        }
                    }
                }
            }
        }

        fn run(self: *@This()) void {
            defer {
                self.done_ev.set(self.io);
                self.probe_reply_acked_ev.set(self.io);
            }
            const s1 = self.acceptAndUpgrade(0, 0) orelse return;
            defer {
                _ = c.SSL_shutdown(s1.ssl);
                c.SSL_free(s1.ssl);
                self.unregisterAndClose(0, &s1.conn);
            }
            self.srv_ssl = s1.ssl;

            const s2 = self.acceptAndUpgrade(self.route_id, 1) orelse return;
            defer {
                _ = c.SSL_shutdown(s2.ssl);
                c.SSL_free(s2.ssl);
                self.unregisterAndClose(1, &s2.conn);
            }
            self.cli_ssl = s2.ssl;
            self.both_ready.set(self.io);

            var g: std.Io.Group = .init;
            g.concurrent(self.io, pumpFrom, .{ self, s1.ssl, true }) catch return;
            self.pumpFrom(s2.ssl, false);
            self.stop.store(true, .release);
            g.cancel(self.io);
        }
    };

    var mock = MockRelay{
        .ts = &tcp_srv,
        .io = io,
        .ctx = sctx,
        .srv_peer = srv_peer,
        .cli_peer = cli_peer,
        .route_id = dialer_route_id,
    };
    var relay_grp: std.Io.Group = .init;
    try relay_grp.concurrent(io, MockRelay.run, .{&mock});
    const cleanupMockRelay = struct {
        fn call(my_io: std.Io, m: *MockRelay, group: *std.Io.Group, listener: *std.Io.net.Server) !void {
            m.abortStreams(listener);
            if (!m.done_ev.isSet()) {
                m.done_ev.waitTimeout(my_io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } }) catch |err| {
                    group.cancel(my_io);
                    return switch (err) {
                        error.Timeout => error.TestServerCleanupTimeout,
                        error.Canceled => error.Canceled,
                    };
                };
            }
            group.cancel(my_io);
        }
    }.call;
    var relay_cleaned = false;
    defer if (!relay_cleaned) {
        cleanupMockRelay(io, &mock, &relay_grp, &tcp_srv) catch |cleanup_err| {
            std.debug.print("E1 mock relay cleanup failed: {s}\n", .{@errorName(cleanup_err)});
        };
    };

    const alpn = "octoii.e1.liveness-flush/1";
    var ep_srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer ep_srv.deinit();
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: endpoint.AdmissionInfo) endpoint.AdmissionDecision {
            return .admit;
        }
    }.f;
    try ep_srv.registerProtocol(alpn, .{ .admission_fn = admitAll });
    try ep_srv.attachRelay(.{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .role = .listener,
        .timeout_ms = 2500,
    }, .{
        .role = .listener,
        .remote = cli_peer,
        .logical = .{ .ip4 = .loopback(49401) },
        .initial = .relay,
    });

    var ep_cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
    });
    defer ep_cli.deinit();
    try ep_cli.attachRelay(.{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .role = .dialer,
        .timeout_ms = 2500,
    }, .{
        .role = .dialer,
        .remote = srv_peer,
        .logical = .{ .ip4 = .loopback(49402) },
        .initial = .relay,
    });

    var cli_conn = try ep_cli.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 3000 });
    defer cli_conn.close();
    var srv_conn = try ep_srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    var cli_st = try cli_conn.openStream();
    defer cli_st.close();
    try cli_st.writeAll("before-stall");
    var srv_st = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer srv_st.close();
    const readExactStream = struct {
        fn f(st: *endpoint.Stream, out: []u8) !void {
            var off: usize = 0;
            while (off < out.len) {
                const n = try st.readWithOptions(out[off..], .{ .timeout_ms = 2000 });
                if (n == 0) return error.EndOfStream;
                off += n;
            }
        }
    }.f;
    var rbuf: [64]u8 = undefined;
    try readExactStream(&srv_st, rbuf[0.."before-stall".len]);
    try std.testing.expectEqualStrings("before-stall", rbuf[0.."before-stall".len]);
    try srv_st.writeAll("ok-before");
    try readExactStream(&cli_st, rbuf[0.."ok-before".len]);
    try std.testing.expectEqualStrings("ok-before", rbuf[0.."ok-before".len]);

    // Configure short liveness thresholds on `ep_srv`'s ListenerEngine and arm a deterministic
    // 128-byte TCP write budget so the upcoming 1,200B liveness probe is PARTIALLY written to TCP
    // and remains buffered in `tx_out_buf`/`wbio` across > `ephemeral_liveness_timeout_ms`!
    const st_srv = ep_srv.state.?;
    const l = st_srv.listener.?;
    const session = st_srv.relay_session.?;
    // Inspect and release the connection's partial write on its owning reactor.
    // A session-wide cap set from this thread can stall an earlier ACK instead.
    const ProbeControl = struct {
        node: cmd.CmdNode = .{ .exec = run },
        session: *relay_session.RelaySession,
        action: enum { arm, inspect, release },
        stalled: bool = false,

        fn run(n: *cmd.CmdNode) void {
            const self: *@This() = @fieldParentPtr("node", n);
            const client = self.session.active_client orelse return;
            switch (self.action) {
                .arm => self.session.test_probe_budget = 128,
                .inspect => self.stalled = self.session.pending_liveness_flushes.len == 1 and
                    client.test_tx_byte_budget.load(.acquire) == 0 and client.wantsWrite(),
                .release => client.test_tx_byte_budget.store(-1, .release),
            }
        }
    };
    var arm = ProbeControl{ .session = session, .action = .arm };
    try std.testing.expect(st_srv.submitReactorCmd(&arm.node));
    {
        l.mutex.lockUncancelable(io);
        l.ephemeral_liveness_quiet_ms = 60;
        l.ephemeral_liveness_timeout_ms = 200;
        l.mutex.unlock(io);
    }
    st_srv.reactor_wake.signal();

    const wait_part_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        l.mutex.lockUncancelable(io);
        const seq_before = l.io_progress_seq;
        l.mutex.unlock(io);

        var q = ProbeControl{ .session = session, .action = .inspect };
        try std.testing.expect(st_srv.submitReactorCmd(&q.node));
        if (q.stalled) break;

        // Event-driven wait on `l.cond` until `stepListenerLocked` ticks `quiet_ms = 60`
        // and queues the liveness probe (same Reactor turn pops & stalls it in `stepRelaySession`).
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        while (l.io_progress_seq == seq_before) {
            const timed_out = try l.cond.waitCancelable(io, &l.mutex, wait_part_dl, null, null, null, null);
            if (timed_out) return error.ProbeDidNotStall;
        }
    }

    // Genuine real-clock fault-injection hold: intentionally keep the partially written TCP
    // frame stalled for 320 ms (> 200 ms liveness reply timeout, < WSS tx_stall timeout) to
    // prove the live Reactor does NOT start the reply clock before the tail byte flushes.
    try io.sleep(.fromMilliseconds(320), .awake);
    {
        var q = ProbeControl{ .session = session, .action = .inspect };
        try std.testing.expect(st_srv.submitReactorCmd(&q.node));
        try std.testing.expect(q.stalled);
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 1), l.ephemeral_routes.items.len);
        const r = l.ephemeral_routes.items[0];
        try std.testing.expectEqual(ephemeral.LivenessState.queued, r.liveness.phase);
        try std.testing.expect(r.liveness_pending_pkt == null);
        try std.testing.expect(!r.failed);
    }
    try std.testing.expectEqual(@as(u32, 0), mock.srv_probes_seen.load(.acquire));

    // Only the tail flush starts the reply clock. Drop the first attempt and require a retry.
    mock.drop_next_probes.store(1, .release);
    var unblock = ProbeControl{ .session = session, .action = .release };
    try std.testing.expect(st_srv.submitReactorCmd(&unblock.node));
    st_srv.signalRelayWake();

    // Event-driven causal wait: MockRelay follows the forwarded retry reply with a FIFO WS PING
    // fence (`"rply"`), so `PONG("rply")` proves `ep_srv` has processed probe #2's reply.
    mock.probe_reply_acked_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } }) catch |err| switch (err) {
        error.Timeout => return if (mock.done_ev.isSet()) error.MockRelayExitedBeforeProbeAck else error.DeadlineExceeded,
        error.Canceled => return error.Canceled,
    };
    if (!mock.probe_reply_acked.load(.acquire)) {
        if (mock.done_ev.isSet()) return error.MockRelayExitedBeforeProbeAck;
        return error.DeadlineExceeded;
    }
    try std.testing.expect(mock.probe_reply_acked.load(.acquire));
    try std.testing.expect(mock.srv_probes_seen.load(.acquire) >= 2);
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 1), l.ephemeral_routes.items.len);
        try std.testing.expectEqual(ephemeral.LivenessState.idle, l.ephemeral_routes.items[0].liveness.phase);
        try std.testing.expect(!l.ephemeral_routes.items[0].failed);
    }

    // Verify existing QUIC stream stayed completely intact across partial-write stall + retry recovery!
    try cli_st.writeAll("after-stall");
    try readExactStream(&srv_st, rbuf[0.."after-stall".len]);
    try std.testing.expectEqualStrings("after-stall", rbuf[0.."after-stall".len]);

    // 4. Now simulate true silent dead peer AFTER local TCP flush (`drop_next_probes = 99`):
    //    route MUST be reclaimed within bounded timeout (`~quiet 60ms + timeout 200ms`).
    mock.drop_next_probes.store(99, .release);
    const dead_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        while (l.ephemeral_routes.items.len != 0) {
            const timed_out = try l.cond.waitCancelable(io, &l.mutex, dead_dl, null, null, null, null);
            if (timed_out) return error.DeadlineExceeded;
        }
    }
    try std.testing.expect(srv_conn.isClosed());
    try std.testing.expectEqual(@as(usize, 0), ep_srv.budgetSnapshot().queued_bytes);
    try std.testing.expectEqual(@as(u32, 0), ep_srv.budgetSnapshot().active_timers);
    try cleanupMockRelay(io, &mock, &relay_grp, &tcp_srv);
    relay_cleaned = true;
}

test "E1 carrier local send rejection distinguishes transient retry vs persistent local-unavailable fallback on static and ephemeral routes" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const alpn = "octoii.e1.carrier-send-fail/1";

    const srv_id = try Identity.fromSeed(@splat(0x94));
    const cli_id = try Identity.fromSeed(@splat(0x95));
    const cli_peer = cli_id.peerId();

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv_ep.deinit();
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: endpoint.AdmissionInfo) endpoint.AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = admitAll, .allow_direct_ice = true });

    var cli_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
    });
    defer cli_ep.deinit();

    // Establish a real QUIC connection on `srv_ep` so `conn.probeKeys()` returns valid TLS exporter keys.
    var cli_conn = try cli_ep.connectWithOptions(srv_id.peerId(), alpn, .{
        .timeout_ms = 2000,
        .candidates = &.{.{ .address = srv_ep.listenAddress().? }},
    });
    defer cli_conn.close();
    var srv_conn = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer srv_conn.close();

    const ControllableCarrier = struct {
        accept_send: std.atomic.Value(bool) = .init(false),
        send_calls: std.atomic.Value(u32) = .init(0),

        fn sendFn(raw: *anyopaque, _: []const u8) bool {
            const self: *@This() = @ptrCast(@alignCast(raw));
            _ = self.send_calls.fetchAdd(1, .acq_rel);
            return self.accept_send.load(.acquire);
        }
        fn recvFn(_: *anyopaque, _: []u8) ?usize {
            return null;
        }
        fn carrier(self: *@This()) path.Carrier {
            return .{ .context = self, .send = sendFn, .receive = recvFn };
        }
    };

    const st = srv_ep.state.?;
    const l = st.listener.?;
    const cfg = adaptive.Config{
        .interval_ms = 100,
        .timeout_ms = 50,
        .min_dwell_ms = 400,
        .promote_after = 2,
        .fail_after = 2,
    };

    // Part A: Static route (`datapath.tickPaths`) — transient local send failure vs persistent local unavailability.
    {
        var car = ControllableCarrier{};
        var static_route = path.Route{
            .logical = .{ .ip4 = .loopback(49501) },
            .peer = cli_peer,
            .active = .direct,
            .opening = false,
            .tracker = &st.tracker,
            .carrier = car.carrier(),
            .auto = .{ .config = cfg },
            .reason = .direct_validated,
        };
        var route_ptrs = [_]*path.Route{&static_route};

        l.mutex.lockUncancelable(io);
        const saved_routes = l.port.routes;
        l.port.routes = &route_ptrs;
        defer {
            l.port.routes = saved_routes;
            static_route.stopProbing();
            l.mutex.unlock(io);
        }

        // 1. Transient local rejection #1: timer returned immediately, remote `misses == 0`,
        //    route stays `.direct`, `next` backed off (> now, no busy-spin!).
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        static_route.auto.?.next = t0 - 1;
        tickPaths(st, l);
        try std.testing.expectEqual(@as(u32, 1), car.send_calls.load(.acquire));
        try std.testing.expectEqual(@as(u32, 0), st.tracker.snapshot().active_timers);
        try std.testing.expectEqual(@as(u8, 0), static_route.auto.?.misses);
        try std.testing.expectEqual(@as(u8, 1), static_route.auto.?.local_send_failures);
        try std.testing.expectEqual(path.Kind.direct, static_route.active);
        try std.testing.expect(static_route.auto.?.next > t0);

        // 2. Backend recovers on next probe: accepted send resets `local_send_failures == 0` and reserves 1 timer!
        car.accept_send.store(true, .release);
        static_route.auto.?.next = std.Io.Clock.awake.now(io).nanoseconds - 1;
        tickPaths(st, l);
        try std.testing.expectEqual(@as(u8, 0), static_route.auto.?.local_send_failures);
        try std.testing.expectEqual(@as(u32, 1), st.tracker.snapshot().active_timers);
        static_route.auto.?.cancel(&st.tracker);

        // 3. Persistent local unavailability (3 consecutive rejections while `.direct`):
        //    falls back explicitly to `.relay` (`.address_changed`), releases timer, `misses == 0`!
        car.accept_send.store(false, .release);
        for (0..3) |attempt| {
            static_route.auto.?.next = std.Io.Clock.awake.now(io).nanoseconds - 1;
            tickPaths(st, l);
            try std.testing.expectEqual(@as(u32, 0), st.tracker.snapshot().active_timers);
            try std.testing.expectEqual(@as(u8, 0), static_route.auto.?.misses);
            if (attempt < 2) {
                try std.testing.expectEqual(path.Kind.direct, static_route.active);
            } else {
                try std.testing.expectEqual(path.Kind.relay, static_route.active);
                try std.testing.expectEqual(adaptive.Reason.address_changed, static_route.reason);
                try std.testing.expectEqual(@as(u64, 1), static_route.switches);
            }
        }
    }

    // Part B: Ephemeral route (`ephemeral.tickEphemeralIceLocked`) with `relay_failed = true`:
    //         transient failure stays `.direct`; persistent local carrier failure falls back AND
    //         closes the surviving-direct connection with `ConnectionLost` (zero leaked timers)!
    {
        const tickEphOnReactor = struct {
            fn f(ep_st: *EndpointState, eng: *ListenerEngine) void {
                const Op = struct {
                    node: cmd.CmdNode,
                    ep: *EndpointState,
                    engine: *ListenerEngine,
                    fn exec(node: *cmd.CmdNode) void {
                        const op: *@This() = @fieldParentPtr("node", node);
                        op.engine.mutex.lockUncancelable(op.ep.io);
                        const now = std.Io.Clock.awake.now(op.ep.io).nanoseconds;
                        _ = ephemeral.tickEphemeralIceLocked(op.ep, op.engine, now);
                        op.engine.mutex.unlock(op.ep.io);
                    }
                };
                var op = Op{ .node = .{ .exec = Op.exec }, .ep = ep_st, .engine = eng };
                if (!ep_st.submitReactorCmd(&op.node)) {
                    eng.mutex.lockUncancelable(ep_st.io);
                    defer eng.mutex.unlock(ep_st.io);
                    _ = ephemeral.tickEphemeralIceLocked(ep_st, eng, std.Io.Clock.awake.now(ep_st.io).nanoseconds);
                }
            }
        }.f;

        var car = ControllableCarrier{};
        const cs = srv_conn.state.?;
        const eph = try st.allocator().create(ephemeral.EphemeralRelayRoute);
        eph.* = .{
            .refs = .init(2), // 1 ref held by `l.ephemeral_routes` + 1 ref held by this test
            .endpoint = st,
            .peer = cli_peer,
            .route_id = 88,
            .wss_gen = 1,
            .dgram_pair = try openssl.DgramPair.init(8192),
            .listener_ssl = null,
            .logical = .{ .ip4 = .loopback(49502) },
            .created_ns = 0,
            .last_activity_ns = 0,
            .active_refs = 1,
            .carrier = car.carrier(),
            .active = .direct,
            .auto = .{ .config = cfg },
            .reason = .direct_validated,
            .relay_failed = true,
        };
        defer {
            var removed_from_list = false;
            l.mutex.lockUncancelable(io);
            cs.ephemeral_route = null;
            for (l.ephemeral_routes.items, 0..) |item, idx| {
                if (item == eph) {
                    _ = l.ephemeral_routes.swapRemove(idx);
                    removed_from_list = true;
                    break;
                }
            }
            l.mutex.unlock(io);
            if (removed_from_list) eph.release();
            eph.release();
        }

        l.mutex.lockUncancelable(io);
        try l.ephemeral_routes.append(st.allocator(), eph);
        cs.ephemeral_route = eph;
        l.mutex.unlock(io);

        // 2 transient local rejections: stay `.direct`, connection still open, 0 timers, 0 remote misses.
        for (0..2) |_| {
            l.mutex.lockUncancelable(io);
            eph.auto.?.next = std.Io.Clock.awake.now(io).nanoseconds - 1;
            l.mutex.unlock(io);
            tickEphOnReactor(st, l);
            l.mutex.lockUncancelable(io);
            try std.testing.expectEqual(path.Kind.direct, eph.active);
            try std.testing.expect(!eph.failed);
            try std.testing.expect(!cs.closed);
            try std.testing.expectEqual(@as(u8, 0), eph.auto.?.misses);
            try std.testing.expectEqual(@as(u32, 0), st.tracker.snapshot().active_timers);
            l.mutex.unlock(io);
        }

        // 3rd consecutive local rejection (persistent local unavailability while `relay_failed = true`):
        // falls back to `.relay`, marks `eph.failed = true`, and terminates `cs` with `ConnectionLost`!
        l.mutex.lockUncancelable(io);
        eph.auto.?.next = std.Io.Clock.awake.now(io).nanoseconds - 1;
        l.mutex.unlock(io);
        tickEphOnReactor(st, l);
        l.mutex.lockUncancelable(io);
        try std.testing.expectEqual(path.Kind.relay, eph.active);
        try std.testing.expectEqual(adaptive.Reason.address_changed, eph.reason);
        try std.testing.expect(eph.failed);
        try std.testing.expect(cs.closed);
        try std.testing.expectEqual(@as(?anyerror, error.ConnectionLost), cs.terminal_err);
        try std.testing.expectEqual(@as(u32, 0), st.tracker.snapshot().active_timers);
        l.mutex.unlock(io);
    }
}

test "E2 Slice 1: PathPolicy init validation, zero-UDP Relay-only socket invariants, and direct-only Relay rejection" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt = endpoint.Runtime{ .io = io, .allocator = alloc };

    const id_a = try Identity.fromSeed(@splat(0xe1));
    const id_b = try Identity.fromSeed(@splat(0xe2));
    const relay_client = @import("../transport/relay_client.zig");
    const dummy_relay_cfg = relay_client.Config{
        .address = .{ .ip4 = .loopback(19443) },
        .server_name = "localhost",
        .ca_file = "/nonexistent-ca.pem",
    };

    // 1. Fail-closed invalid / unsupported policies at Endpoint.initWithRuntime.
    try std.testing.expectError(error.InvalidPathPolicy, Endpoint.initWithRuntime(rt, .{
        .identity = id_a,
        .path_policy = .{ .allow_direct = false, .allow_relay = false },
    }));
    try std.testing.expectError(error.InvalidPathPolicy, Endpoint.initWithRuntime(rt, .{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
        .path_policy = .{ .allow_direct = false },
    }));
    try std.testing.expectError(error.InvalidPathPolicy, Endpoint.initWithRuntime(rt, .{
        .identity = id_a,
        .path_policy = .{ .required_interface = "" },
    }));
    try std.testing.expectError(error.InvalidPathPolicy, Endpoint.initWithRuntime(rt, .{
        .identity = id_a,
        .path_policy = .{ .required_interface = "lo0\x00bad" },
    }));
    const net_if = @import("../transport/net_if.zig");
    if (net_if.supports_interface_pinning) {
        try std.testing.expectError(error.InterfaceNotFound, Endpoint.initWithRuntime(rt, .{
            .identity = id_a,
            .listen_address = .{ .ip4 = .loopback(0) },
            .path_policy = .{ .required_interface = "no_such_if99" },
        }));
    } else {
        try std.testing.expectError(error.UnsupportedPathPolicy, Endpoint.initWithRuntime(rt, .{
            .identity = id_a,
            .path_policy = .{ .required_interface = "lo0" },
        }));
    }

    // 2. Relay-only Endpoint invariants: zero UDP sockets, identity-only export, direct control rejected.
    {
        var ro = try Endpoint.initWithRuntime(rt, .{
            .identity = id_a,
            .path_policy = .{ .allow_direct = false },
        });
        defer ro.deinit();

        try std.testing.expectEqual(@as(?std.Io.net.IpAddress, null), ro.listenAddress());
        const addr0 = try ro.address();
        try std.testing.expect(addr0.isIdentityOnly());
        try std.testing.expect(addr0.peer_id.eql(ro.peerId()));

        try std.testing.expectError(error.NoRoute, ro.prepareOutbound(.ip4));
        try std.testing.expectError(error.NoRoute, ro.prepareOutbound(.ip6));
        try std.testing.expectEqual(@as(?*ClientEngine, null), ro.state.?.client_v4);
        try std.testing.expectEqual(@as(?*ClientEngine, null), ro.state.?.client_v6);

        // Reject direct-path control actions before and after engine creation.
        try std.testing.expectError(error.PathPolicyDenied, ro.selectPath(.direct));
        try std.testing.expectError(error.PathPolicyDenied, ro.selectPeerPath(id_b.peerId(), .direct));
        try std.testing.expectError(error.PathPolicyDenied, ro.updateDirectAddress(id_b.peerId(), .dialer, .{ .ip4 = .loopback(9000) }));

        // Reject attachRelay / attachRelayPeers whenever direct initial, automatic probes, or ICE are requested.
        try std.testing.expectError(error.PathPolicyDenied, ro.attachRelay(dummy_relay_cfg, .{
            .remote = id_b.peerId(),
            .logical = .{ .ip4 = .loopback(1) },
            .role = .listener,
            .initial = .direct,
        }));
        try std.testing.expectError(error.PathPolicyDenied, ro.attachRelay(dummy_relay_cfg, .{
            .remote = id_b.peerId(),
            .logical = .{ .ip4 = .loopback(1) },
            .role = .listener,
            .automatic = .{},
        }));
        try std.testing.expectError(error.PathPolicyDenied, ro.attachRelay(dummy_relay_cfg, .{
            .remote = id_b.peerId(),
            .logical = .{ .ip4 = .loopback(1) },
            .role = .listener,
            .ice = .{},
        }));
        try std.testing.expectError(error.PathPolicyDenied, ro.attachRelayPeers(dummy_relay_cfg, &.{.{
            .remote = id_b.peerId(),
            .listen_address = .{ .ip4 = .loopback(1) },
            .dial_address = .{ .ip4 = .loopback(2) },
            .initial = .direct,
        }}));
        try std.testing.expectError(error.PathPolicyDenied, ro.attachRelayPeers(dummy_relay_cfg, &.{.{
            .remote = id_b.peerId(),
            .listen_address = .{ .ip4 = .loopback(1) },
            .dial_address = .{ .ip4 = .loopback(2) },
            .automatic = .{},
        }}));
        try std.testing.expectError(error.PathPolicyDenied, ro.attachRelayPeers(dummy_relay_cfg, &.{.{
            .remote = id_b.peerId(),
            .listen_address = .{ .ip4 = .loopback(1) },
            .dial_address = .{ .ip4 = .loopback(2) },
            .ice = .{},
        }}));

        // Even when socketless listener + client engines are initialized for Relay-only operation,
        // ZERO UDP sockets exist in the OS kernel and address() remains strictly identity-only.
        const lifecycle_mod = @import("lifecycle.zig");
        const l_eng = try lifecycle_mod.startRelayOnlyListener(ro.state.?, .ip4);
        const c_eng = try dial.ensureClientEngine(ro.state.?, .ip4);
        try std.testing.expectEqual(@as(?std.Io.net.Socket, null), l_eng.port.socket);
        try std.testing.expectEqual(@as(?std.Io.net.Socket, null), c_eng.port.socket);
        try std.testing.expect(l_eng.port.direct_disabled);
        try std.testing.expect(c_eng.port.direct_disabled);
        try std.testing.expectEqual(@as(?std.Io.net.IpAddress, null), ro.listenAddress());
        try std.testing.expect((try ro.address()).isIdentityOnly());
    }

    // 3. Direct-only Endpoint (`allow_relay = false`): rejects Relay attachment while allowing direct UDP.
    {
        var srv = try Endpoint.initWithRuntime(rt, .{
            .identity = id_a,
            .listen_address = .{ .ip4 = .loopback(0) },
            .path_policy = .{ .allow_relay = false },
        });
        defer srv.deinit();
        const admitAll = struct {
            fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
                return .admit;
            }
        }.f;
        try srv.registerProtocol("e2.direct/v1", .{ .admission_fn = admitAll });

        var cli = try Endpoint.initWithRuntime(rt, .{
            .identity = id_b,
            .path_policy = .{ .allow_relay = false },
        });
        defer cli.deinit();

        try std.testing.expectError(error.PathPolicyDenied, srv.attachRelay(dummy_relay_cfg, .{
            .remote = cli.peerId(),
            .logical = .{ .ip4 = .loopback(1) },
            .role = .listener,
        }));
        try std.testing.expectError(error.PathPolicyDenied, cli.attachRelayPeers(dummy_relay_cfg, &.{.{
            .remote = srv.peerId(),
            .listen_address = .{ .ip4 = .loopback(1) },
            .dial_address = .{ .ip4 = .loopback(2) },
        }}));

        const srv_pa = try srv.address();
        try std.testing.expectEqual(@as(usize, 1), srv_pa.directEndpoints().len);
        var c_conn = try cli.connectAddressWithOptions(srv_pa, "e2.direct/v1", .{ .timeout_ms = 3000 });
        defer c_conn.close();
        var s_conn = try srv.acceptConnectionWithOptions("e2.direct/v1", .{ .timeout_ms = 3000 });
        defer s_conn.close();
        try std.testing.expectEqual(path.Kind.direct, c_conn.pathStatus().?.active);
    }
}

test "E2 Slice 1: Relay-only forbidden UDP trap receives zero packets across sync, async, enrolled, override, and PeerAddress bypasses" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt = endpoint.Runtime{ .io = io, .allocator = alloc };
    const alpn = "e2.trap/v1";

    // Bind a real loopback UDP trap socket and verify our observation mechanism works with a positive control probe.
    const trap_bind = std.Io.net.IpAddress{ .ip4 = .loopback(0) };
    const trap_sock = try trap_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_sock.close(io);
    const trap_addr = trap_sock.address;

    // Positive control: prove trap_sock actually receives loopback UDP packets and drain it cleanly.
    {
        const probe_sock = try trap_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer probe_sock.close(io);
        try probe_sock.send(io, &trap_addr, "trap-self-check");
        var pfd = [1]std.posix.pollfd{.{ .fd = trap_sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        const ready = try std.posix.poll(&pfd, 500);
        try std.testing.expect(ready == 1);
        var drain_buf: [64]u8 = undefined;
        _ = try trap_sock.receive(io, &drain_buf);
    }

    const cli_id = try Identity.fromSeed(@splat(0xe3));
    const srv_id = try Identity.fromSeed(@splat(0xe4));

    var cli = try Endpoint.initWithRuntime(rt, .{
        .identity = cli_id,
        .path_policy = .{ .allow_direct = false },
    });
    defer cli.deinit();

    // Enroll target with the forbidden UDP trap address.
    try cli.enrollPeer(srv_id.peerId(), &.{.{ .address = trap_addr }});

    const now_s: u64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    var direct_only_ticket = PeerAddress.fromPeerId(srv_id.peerId());
    try direct_only_ticket.addDirect(trap_addr, now_s + 300);
    var direct_plus_hint_ticket = PeerAddress.fromPeerId(srv_id.peerId());
    try direct_plus_hint_ticket.addDirect(trap_addr, now_s + 300);
    try direct_plus_hint_ticket.setRelayHint(.{ .address = .{ .ip4 = .loopback(19443) }, .expires_at_unix_s = now_s + 300 });

    var cli_gate = TestWakeGate{ .io = io };
    try cli.setHostWaker(.{ .ctx = &cli_gate, .wake_fn = TestWakeGate.wake });
    defer cli.setHostWaker(null) catch {};

    // Sync bypass attempts: ALL must fail with error.NoRoute.
    try std.testing.expectError(error.NoRoute, cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 500 }));
    try std.testing.expectError(error.NoRoute, cli.connectWithOptions(srv_id.peerId(), alpn, .{
        .timeout_ms = 500,
        .candidates = &.{.{ .address = trap_addr }},
    }));
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(direct_only_ticket, alpn, .{ .timeout_ms = 500 }));
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(direct_plus_hint_ticket, alpn, .{ .timeout_ms = 500 }));

    // Async bypass attempts: ALL must fail with error.NoRoute.
    {
        const op1 = try cli.submitConnect(srv_id.peerId(), alpn, .{ .timeout_ms = 500 });
        const r1 = try cli_gate.awaitOp(&cli, op1, 2000);
        try std.testing.expectError(error.NoRoute, @as(anyerror!void, r1.err));

        const op2 = try cli.submitConnect(srv_id.peerId(), alpn, .{
            .timeout_ms = 500,
            .candidates = &.{.{ .address = trap_addr }},
        });
        const r2 = try cli_gate.awaitOp(&cli, op2, 2000);
        try std.testing.expectError(error.NoRoute, @as(anyerror!void, r2.err));

        const op3 = try cli.submitConnectAddress(direct_only_ticket, alpn, .{ .timeout_ms = 500 });
        const r3 = try cli_gate.awaitOp(&cli, op3, 2000);
        try std.testing.expectError(error.NoRoute, @as(anyerror!void, r3.err));

        const op4 = try cli.submitConnectAddress(direct_plus_hint_ticket, alpn, .{ .timeout_ms = 500 });
        const r4 = try cli_gate.awaitOp(&cli, op4, 2000);
        try std.testing.expectError(error.NoRoute, @as(anyerror!void, r4.err));
    }

    // Separate contact revocation from local PathPolicy: revoking peer returns PeerRevoked (not NoRoute),
    // and PeerAddress tickets never clear revocation or widen PathPolicy.
    try cli.revokePeer(srv_id.peerId());
    try std.testing.expectError(error.PeerRevoked, cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 500 }));
    try std.testing.expectError(error.PeerRevoked, cli.connectAddressWithOptions(direct_only_ticket, alpn, .{ .timeout_ms = 500 }));

    // Verify ZERO client UDP engines/sockets were opened and trap_sock received ZERO packets!
    try std.testing.expectEqual(@as(?*ClientEngine, null), cli.state.?.client_v4);
    try std.testing.expectEqual(@as(?*ClientEngine, null), cli.state.?.client_v6);
    var pfd = [1]std.posix.pollfd{.{ .fd = trap_sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    const after = try std.posix.poll(&pfd, 50);
    try std.testing.expectEqual(@as(usize, 0), after);
}

test "E2 Slice 1: Relay-only live QUIC route transfers zero-UDP-socket traffic and rejects negotiateIce with PathPolicyDenied" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt = endpoint.Runtime{ .io = io, .allocator = alloc };
    const alpn = "e2.live-ro/v1";

    const srv_id = try Identity.fromSeed(@splat(0xe5));
    const cli_id = try Identity.fromSeed(@splat(0xe6));

    var srv = try Endpoint.initWithRuntime(rt, .{
        .identity = srv_id,
        .path_policy = .{ .allow_direct = false },
    });
    defer srv.deinit();
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try Endpoint.initWithRuntime(rt, .{
        .identity = cli_id,
        .path_policy = .{ .allow_direct = false },
    });
    defer cli.deinit();

    // Wire a pure in-memory socketless Relay route between two Relay-only endpoints (0 UDP FDs!).
    const lifecycle_mod = @import("lifecycle.zig");
    const l_eng = try lifecycle_mod.startRelayOnlyListener(srv.state.?, .ip4);
    const c_eng = try dial.ensureClientEngine(cli.state.?, .ip4);
    try std.testing.expectEqual(@as(?std.Io.net.Socket, null), l_eng.port.socket);
    try std.testing.expectEqual(@as(?std.Io.net.Socket, null), c_eng.port.socket);

    const logical_srv = std.Io.net.IpAddress{ .ip4 = .loopback(50101) };
    const logical_cli = std.Io.net.IpAddress{ .ip4 = .loopback(50102) };
    const fake_relay_svc = std.Io.net.IpAddress{ .ip4 = .loopback(19444) };

    var srv_route = path.Route{
        .logical = logical_cli,
        .peer = cli.peerId(),
        .active = .relay,
        .failed = false,
        .opening = false,
        .tracker = &srv.state.?.tracker,
    };
    var cli_route = path.Route{
        .logical = logical_srv,
        .peer = srv.peerId(),
        .active = .relay,
        .failed = false,
        .opening = false,
        .tracker = &cli.state.?.tracker,
    };
    var srv_ptrs = [1]*path.Route{&srv_route};
    var cli_ptrs = [1]*path.Route{&cli_route};
    var cli_slots = [1]relay_session.RelayPeerSlot{.{
        .peer = srv.peerId(),
        .initial = .relay,
        .client_route = &cli_route,
    }};
    var cli_sess = RelaySession{
        .service_address = fake_relay_svc,
        .role = .dialer,
        .recovery_machine = @import("../routing/recovery.zig").Machine.init(null),
        .client = c_eng,
        .strict_routes = true,
        .client_routes = &cli_ptrs,
        .peers = &cli_slots,
    };

    l_eng.mutex.lockUncancelable(io);
    l_eng.port.routes = &srv_ptrs;
    l_eng.port.strict_routes = true;
    l_eng.mutex.unlock(io);

    cli.state.?.client_init_mutex.lockUncancelable(io);
    cli.state.?.relay_session = &cli_sess;
    cli.state.?.client_init_mutex.unlock(io);
    c_eng.mutex.lockUncancelable(io);
    c_eng.port.routes = &cli_ptrs;
    c_eng.port.strict_routes = true;
    c_eng.mutex.unlock(io);
    defer {
        l_eng.mutex.lockUncancelable(io);
        l_eng.port.routes = &.{};
        srv_route.clear();
        l_eng.mutex.unlock(io);

        cli.state.?.client_init_mutex.lockUncancelable(io);
        cli.state.?.relay_session = null;
        cli.state.?.client_init_mutex.unlock(io);
        c_eng.mutex.lockUncancelable(io);
        c_eng.port.routes = &.{};
        cli_route.clear();
        c_eng.mutex.unlock(io);
    }

    // Event-driven in-memory bidirectional relay pump wired to production `port.relay_wake`
    // hooks with RCU-clean Reactor quiescent teardown (zero 2ms polling sleeps).
    var pump_wake = try wake.WakeSignal.init();
    defer pump_wake.deinit();
    l_eng.port.relay_wake.store(&pump_wake, .release);
    c_eng.port.relay_wake.store(&pump_wake, .release);
    defer {
        l_eng.port.relay_wake.store(null, .release);
        c_eng.port.relay_wake.store(null, .release);
        testReactorFullTurnBarrier(srv.state.?) catch {};
        testReactorFullTurnBarrier(cli.state.?) catch {};
    }
    var stop_pump = std.atomic.Value(bool).init(false);
    var pump_group: std.Io.Group = .init;
    try pump_group.concurrent(io, struct {
        fn pump(
            p_io: std.Io,
            s_eng: *ListenerEngine,
            s_r: *path.Route,
            cl_eng: *ClientEngine,
            cl_r: *path.Route,
            stop: *std.atomic.Value(bool),
            p_wake: *wake.WakeSignal,
        ) void {
            while (!stop.load(.acquire)) {
                var moved = false;
                // Client -> Server
                while (true) {
                    cl_eng.mutex.lockUncancelable(p_io);
                    const maybe_pkt = cl_r.pop();
                    cl_eng.mutex.unlock(p_io);
                    const pkt = maybe_pkt orelse break;
                    s_eng.mutex.lockUncancelable(p_io);
                    _ = s_eng.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], s_r.logical) catch {};
                    s_eng.reactor_wake.signal();
                    s_eng.mutex.unlock(p_io);
                    moved = true;
                }
                // Server -> Client
                while (true) {
                    s_eng.mutex.lockUncancelable(p_io);
                    const maybe_pkt = s_r.pop();
                    s_eng.mutex.unlock(p_io);
                    const pkt = maybe_pkt orelse break;
                    cl_eng.mutex.lockUncancelable(p_io);
                    _ = cl_eng.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], cl_r.logical) catch {};
                    cl_eng.reactor_wake.signal();
                    cl_eng.mutex.unlock(p_io);
                    moved = true;
                }
                if (!moved) {
                    if (!p_wake.waitControl(p_io, 4000)) break;
                }
            }
        }
    }.pump, .{ io, l_eng, &srv_route, c_eng, &cli_route, &stop_pump, &pump_wake });
    defer {
        stop_pump.store(true, .release);
        pump_wake.signal();
        pump_group.await(io) catch {};
    }

    // Bind a UDP trap socket and enroll srv with the trap address; dial via ticket carrying BOTH trap + matching Relay hint!
    const trap_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_sock.close(io);
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = trap_sock.address }});

    const now_s: u64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    var mixed_ticket = PeerAddress.fromPeerId(srv.peerId());
    try mixed_ticket.addDirect(trap_sock.address, now_s + 300);
    try mixed_ticket.setRelayHint(.{ .address = fake_relay_svc, .expires_at_unix_s = now_s + 300 });

    // Direct-override targeting trap_sock MUST fail with NoRoute even while Relay route is live!
    try std.testing.expectError(error.NoRoute, cli.connectWithOptions(srv.peerId(), alpn, .{
        .timeout_ms = 500,
        .candidates = &.{.{ .address = trap_sock.address }},
    }));

    // Mixed ticket (direct trap + matching Relay hint) succeeds strictly over Relay with 0 UDP sockets!
    var c_conn = try cli.connectAddressWithOptions(mixed_ticket, alpn, .{ .timeout_ms = 4000 });
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 4000 });
    defer s_conn.close();

    try std.testing.expectEqual(path.Kind.relay, c_conn.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.relay, s_conn.pathStatus().?.active);

    // Verify negotiateIce fails closed with error.PathPolicyDenied (even in zero-ICE builds!)
    // and real QUIC payload flows cleanly over the zero-UDP-socket Relay route.
    var cs = try c_conn.openStream();
    defer cs.close();
    try std.testing.expectError(error.PathPolicyDenied, c_conn.negotiateIce(&cs, .{ .timeout_ms = 100 }));
    try cs.writeAllWithOptions("relay-only-payload", .{ .timeout_ms = 3000 });
    try cs.finishWrite();
    var ss = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer ss.close();
    var rx: [32]u8 = undefined;
    const got = try ss.readWithOptions(&rx, .{ .timeout_ms = 3000 });
    try std.testing.expectEqualStrings("relay-only-payload", rx[0..got]);

    // Trap socket MUST have received ZERO packets.
    var pfd = [1]std.posix.pollfd{.{ .fd = trap_sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    try std.testing.expectEqual(@as(usize, 0), try std.posix.poll(&pfd, 30));

    // Close connections before deferred route teardown.
    cs.close();
    ss.close();
    c_conn.close();
    s_conn.close();
}

test "E2 Slice 2: Strict OS interface pinning on direct UDP IPv4/IPv6, kernel getsockopt check, missing/disappeared interface refusal, networkChanged recovery, and ICE rejection" {
    const net_if = @import("../transport/net_if.zig");
    if (!net_if.supports_interface_pinning) return;

    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt = endpoint.Runtime{ .io = io, .allocator = alloc };
    const lo_name: []const u8 = if (net_if.is_darwin) "lo0" else "lo";
    const lo_idx = try net_if.resolveInterfaceIndex(lo_name);
    const alpn = "e2.pin/v1";
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;

    // 1. Direct UDP IPv4 & IPv6 strictly pinned to loopback interface:
    //    verify kernel getsockopt index + real QUIC handshake + stream data + ICE rejected.
    for ([_]std.Io.net.IpAddress{ .{ .ip4 = .loopback(0) }, .{ .ip6 = .loopback(0) } }) |bind_addr| {
        const fam = std.meta.activeTag(bind_addr);
        var srv = try Endpoint.initWithRuntime(rt, .{
            .identity = try Identity.fromSeed(@splat(if (fam == .ip4) @as(u8, 0xf1) else @as(u8, 0xf3))),
            .listen_address = bind_addr,
            .path_policy = .{ .required_interface = lo_name },
        });
        defer srv.deinit();
        try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        var cli = try Endpoint.initWithRuntime(rt, .{
            .identity = try Identity.fromSeed(@splat(if (fam == .ip4) @as(u8, 0xf2) else @as(u8, 0xf4))),
            .path_policy = .{ .required_interface = lo_name },
        });
        defer cli.deinit();

        const l_eng = srv.state.?.listener.?;
        try std.testing.expectEqual(lo_idx, l_eng.port.bound_ifindex);
        if (net_if.is_darwin) {
            try std.testing.expectEqual(@as(?u32, lo_idx), net_if.queryBoundIfIndex(l_eng.port.socket.?.handle, fam));
        }

        const srv_pa = try srv.address();
        var c_conn = try cli.connectAddressWithOptions(srv_pa, alpn, .{ .timeout_ms = 4000 });
        defer c_conn.close();
        var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 4000 });
        defer s_conn.close();

        const c_eng = if (fam == .ip4) cli.state.?.client_v4.? else cli.state.?.client_v6.?;
        try std.testing.expectEqual(lo_idx, c_eng.port.bound_ifindex);
        if (net_if.is_darwin) {
            try std.testing.expectEqual(@as(?u32, lo_idx), net_if.queryBoundIfIndex(c_eng.port.socket.?.handle, fam));
        }

        // Unmodified libjuice cannot be interface-pinned -> negotiateIce MUST return PathPolicyDenied!
        var cs = try c_conn.openStream();
        defer cs.close();
        try std.testing.expectError(error.PathPolicyDenied, c_conn.negotiateIce(&cs, .{ .timeout_ms = 100 }));
        try cs.writeAllWithOptions("pinned-quic-ok", .{ .timeout_ms = 3000 });
        try cs.finishWrite();
        var ss = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer ss.close();
        var rx: [32]u8 = undefined;
        const n = try ss.readWithOptions(&rx, .{ .timeout_ms = 3000 });
        try std.testing.expectEqualStrings("pinned-quic-ok", rx[0..n]);

        // Unmodified libjuice ICE attachment also rejected when required_interface != null!
        const relay_client = @import("../transport/relay_client.zig");
        const dummy_rc = relay_client.Config{
            .address = .{ .ip4 = .loopback(19445) },
            .server_name = "localhost",
            .ca_file = "/nonexistent-ca.pem",
        };
        try std.testing.expectError(error.PathPolicyDenied, srv.attachRelay(dummy_rc, .{
            .remote = cli.peerId(),
            .logical = .{ .ip4 = .loopback(1) },
            .role = .listener,
            .ice = .{},
        }));

        cs.close();
        ss.close();
        c_conn.close();
        s_conn.close();

        // 2. Simulated interface disappearance + networkChanged() re-pin + recovery (IPv4 case):
        if (fam == .ip4) {
            // Bind a trap socket to prove zero UDP packets escape while the interface is absent.
            const trap_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
            defer trap_sock.close(io);
            var trap_pa = PeerAddress.fromPeerId(srv.peerId());
            try trap_pa.addDirect(trap_sock.address, null);

            // Repeated `networkChanged()` on BOTH listener and dialer while the pinned interface
            // remains unchanged MUST preserve valid kernel binding without spurious `EPERM` / `pin_failed`
            // (critical for unprivileged Linux 5.7+ where redundant `SO_BINDTODEVICE` returns `EPERM`).
            for (0..3) |_| {
                srv.networkChanged();
                cli.networkChanged();
                try std.testing.expect(!l_eng.port.pin_failed);
                try std.testing.expect(!c_eng.port.pin_failed);
                try std.testing.expectEqual(lo_idx, l_eng.port.bound_ifindex);
                try std.testing.expectEqual(lo_idx, c_eng.port.bound_ifindex);
            }

            // Simulate interface disappearing from OS (policy name now absent) -> networkChanged() sets pin_failed!
            const absent = "no_such_if99";
            @memcpy(cli.state.?.path_policy.iface_buf[0..absent.len], absent);
            cli.state.?.path_policy.iface_len = absent.len;
            cli.networkChanged();
            try std.testing.expect(c_eng.port.pin_failed);

            // Dialing while pinned interface is missing MUST fail with InterfaceNotFound and send 0 packets!
            try std.testing.expectError(error.InterfaceNotFound, cli.connectAddressWithOptions(trap_pa, alpn, .{ .timeout_ms = 500 }));
            var pfd = [1]std.posix.pollfd{.{ .fd = trap_sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
            try std.testing.expectEqual(@as(usize, 0), try std.posix.poll(&pfd, 30));

            // Restore policy to live `lo` -> kernel still confirms socket is bound to `lo` at `lo_idx`!
            @memcpy(cli.state.?.path_policy.iface_buf[0..lo_name.len], lo_name);
            cli.state.?.path_policy.iface_len = @intCast(lo_name.len);
            cli.networkChanged();
            try std.testing.expect(!c_eng.port.pin_failed);
            try std.testing.expectEqual(lo_idx, c_eng.port.bound_ifindex);

            var c2 = try cli.connectAddressWithOptions(srv_pa, alpn, .{ .timeout_ms = 4000 });
            defer c2.close();
            var s2 = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 4000 });
            defer s2.close();
            c2.close();
            s2.close();

            // Simulate a REAL interface generation/index change (`bound_ifindex` stale != `lo_idx`):
            // - On Darwin or privileged Linux (`CAP_NET_RAW`): `setsockopt` genuinely re-pins to `lo_idx`.
            // - On unprivileged Linux (`EPERM` when re-binding an already-bound socket): MUST fail closed
            //   (`pin_failed == true`, `error.InterfacePinDenied`) and send ZERO trap packets!
            c_eng.mutex.lockUncancelable(io);
            const saved_idx = c_eng.port.bound_ifindex;
            c_eng.port.bound_ifindex = lo_idx + 9999;
            const repin_res = @import("lifecycle.zig").repinPortLocked(&c_eng.port, lo_name);
            c_eng.mutex.unlock(io);
            if (repin_res) |_| {
                try std.testing.expect(!c_eng.port.pin_failed);
                try std.testing.expectEqual(lo_idx, c_eng.port.bound_ifindex);
            } else |err| {
                // Unprivileged Linux refuses second `SO_BINDTODEVICE` with `EPERM` -> must stay fail-closed!
                try std.testing.expectEqual(error.InterfacePinDenied, err);
                try std.testing.expect(c_eng.port.pin_failed);
                try std.testing.expectError(error.InterfacePinDenied, cli.connectAddressWithOptions(trap_pa, alpn, .{ .timeout_ms = 500 }));
                var pfd2 = [1]std.posix.pollfd{.{ .fd = trap_sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
                try std.testing.expectEqual(@as(usize, 0), try std.posix.poll(&pfd2, 30));
                c_eng.mutex.lockUncancelable(io);
                c_eng.port.bound_ifindex = saved_idx;
                c_eng.mutex.unlock(io);
            }
        }
    }

    // 3. Nonexistent interface on dialer-only Endpoint (`listen_address == null`):
    //    fails closed on prepareOutbound, sync connect, async submitConnectAddress, and attachRelay with 0 trap packets!
    {
        const trap_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer trap_sock.close(io);
        const target_id = (try Identity.fromSeed(@splat(0xf5))).peerId();
        var trap_pa = PeerAddress.fromPeerId(target_id);
        try trap_pa.addDirect(trap_sock.address, null);

        var cli_missing = try Endpoint.initWithRuntime(rt, .{
            .identity = try Identity.fromSeed(@splat(0xf6)),
            .path_policy = .{ .required_interface = "no_such_if99" },
        });
        defer cli_missing.deinit();
        var missing_gate = TestWakeGate{ .io = io };
        try cli_missing.setHostWaker(.{ .ctx = &missing_gate, .wake_fn = TestWakeGate.wake });
        defer cli_missing.setHostWaker(null) catch {};

        try std.testing.expectError(error.InterfaceNotFound, cli_missing.prepareOutbound(.ip4));
        try std.testing.expectError(error.InterfaceNotFound, cli_missing.prepareOutbound(.ip6));
        try std.testing.expectError(error.InterfaceNotFound, cli_missing.connectAddressWithOptions(trap_pa, alpn, .{ .timeout_ms = 500 }));
        const op = try cli_missing.submitConnectAddress(trap_pa, alpn, .{ .timeout_ms = 500 });
        const op_res = try missing_gate.awaitOp(&cli_missing, op, 2000);
        try std.testing.expectEqual(@as(anyerror, error.InterfaceNotFound), op_res.err);

        // Relay TCP attach on nonexistent interface also fails with InterfaceNotFound!
        var lo_tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
        defer lo_tcp_srv.deinit(io);
        try std.testing.expectError(error.InterfaceNotFound, cli_missing.attachRelay(.{
            .address = lo_tcp_srv.socket.address,
            .server_name = "localhost",
            .ca_file = "/nonexistent-ca.pem",
            .timeout_ms = 500,
        }, .{
            .remote = target_id,
            .logical = .{ .ip4 = .loopback(1) },
            .role = .dialer,
        }));

        try std.testing.expectEqual(@as(?*ClientEngine, null), cli_missing.state.?.client_v4);
        var pfd = [1]std.posix.pollfd{.{ .fd = trap_sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        try std.testing.expectEqual(@as(usize, 0), try std.posix.poll(&pfd, 30));
    }

    // 4. Cross-interface confinement negative control (Darwin `gif0` -> loopback UDP trap):
    //    If `gif0` exists on host, pinning a client Endpoint to `gif0` and dialing a live `127.0.0.1`
    //    UDP trap socket MUST deliver 0 packets to `127.0.0.1`!
    if (net_if.is_darwin) {
        if (net_if.resolveInterfaceIndex("gif0")) |_| {
            const trap_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
            defer trap_sock.close(io);
            const target_id = (try Identity.fromSeed(@splat(0xf7))).peerId();
            var trap_pa = PeerAddress.fromPeerId(target_id);
            try trap_pa.addDirect(trap_sock.address, null);

            var cli_gif = try Endpoint.initWithRuntime(rt, .{
                .identity = try Identity.fromSeed(@splat(0xf8)),
                .path_policy = .{ .required_interface = "gif0" },
            });
            defer cli_gif.deinit();

            if (cli_gif.connectAddressWithOptions(trap_pa, alpn, .{ .timeout_ms = 300 })) |u| {
                var c_u = u;
                c_u.close();
                return error.UnexpectedCrossInterfaceUdpConnect;
            } else |_| {}

            var pfd = [1]std.posix.pollfd{.{ .fd = trap_sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
            try std.testing.expectEqual(@as(usize, 0), try std.posix.poll(&pfd, 40));
        } else |_| {}
    }
}

const TestBoundedRelease = struct {
    io: std.Io,
    ev: std.Io.Event = .unset,
    timed_out: std.atomic.Value(bool) = .init(false),

    fn waitRelease(self: *@This(), timeout_s: i64) bool {
        self.ev.waitTimeout(self.io, .{ .duration = .{ .raw = .fromSeconds(timeout_s), .clock = .awake } }) catch |err| {
            if (err == error.Timeout) self.timed_out.store(true, .release);
            return false;
        };
        return true;
    }
    fn release(self: *@This()) void {
        self.ev.set(self.io);
    }
    fn check(self: *const @This()) !void {
        if (self.timed_out.load(.acquire)) return error.TestReleaseWaitTimedOut;
    }
};

fn testWakeBlockedAccept(address: std.Io.net.IpAddress) void {
    const ip4 = switch (address) {
        .ip4 => |v| v,
        else => return,
    };
    const fd = std.c.socket(std.posix.AF.INET, std.posix.SOCK.STREAM, 0);
    if (fd < 0) return;
    defer _ = std.c.close(fd);
    var sa: std.c.sockaddr.in = .{
        .family = std.posix.AF.INET,
        .port = std.mem.nativeToBig(u16, ip4.port),
        .addr = @bitCast(ip4.bytes),
    };
    if (@hasField(std.c.sockaddr.in, "len")) sa.len = @sizeOf(std.c.sockaddr.in);
    // A full accept queue must not block cleanup before its watchdog starts.
    const flags = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
    const nonblock: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
    if (flags < 0 or std.c.fcntl(fd, std.c.F.SETFL, flags | nonblock) < 0) return;
    if (std.c.connect(fd, @ptrCast(&sa), @sizeOf(std.c.sockaddr.in)) == 0) return;
    switch (std.posix.errno(-1)) {
        .INPROGRESS, .INTR => {
            var pfd = [1]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.OUT, .revents = 0 }};
            _ = std.posix.poll(&pfd, 250) catch return;
        },
        else => return,
    }
}

const TestServerAbortCtl = struct {
    io: std.Io,
    mu: std.Io.Mutex = .init,
    abort: std.atomic.Value(bool) = .init(false),
    streams: [4]?std.Io.net.Stream = .{ null, null, null, null },
    worker_done: std.Io.Event = .unset,

    fn register(self: *@This(), slot: usize, stream: std.Io.net.Stream) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.abort.load(.acquire)) return false;
        if (self.streams[slot] != null) return false;
        self.streams[slot] = stream;
        return true;
    }
    fn unregisterAndClose(self: *@This(), slot: usize, stream: *const std.Io.net.Stream) void {
        self.mu.lockUncancelable(self.io);
        if (self.streams[slot]) |registered| {
            std.debug.assert(registered.socket.handle == stream.socket.handle);
            self.streams[slot] = null;
            stream.close(self.io);
        }
        self.mu.unlock(self.io);
    }
    fn abortIo(self: *@This(), listener: *std.Io.net.Server) void {
        self.abort.store(true, .release);
        var listen_stream = std.Io.net.Stream{ .socket = listener.socket };
        listen_stream.shutdown(self.io, .both) catch {};
        self.mu.lockUncancelable(self.io);
        for (self.streams) |maybe_stream| {
            if (maybe_stream) |s| {
                var stream = s;
                stream.shutdown(self.io, .both) catch {};
            }
        }
        self.mu.unlock(self.io);
        // macOS rejects `shutdown` on a listening socket and blocking `accept` does
        // not observe cancelation; a loopback wake connection unblocks accept so the
        // worker observes `abort` in `register` and closes the wake stream exactly once.
        // Use the raw socket API so an interrupted connect retry (`EISCONN`) is treated
        // as the already-established wake connection instead of panicking in the Io layer.
        if (@import("builtin").os.tag == .windows) {
            if (listener.socket.address.connect(self.io, .{ .mode = .stream })) |wake_conn| {
                var stream = wake_conn;
                stream.close(self.io);
            } else |_| {}
        } else {
            testWakeBlockedAccept(listener.socket.address);
        }
    }
    fn waitGate(self: *@This(), ev: *std.Io.Event, timeout_ns: i96) error{ TestServerAborted, TestServerGateTimeout }!void {
        if (self.abort.load(.acquire)) return error.TestServerAborted;
        if (!ev.isSet()) {
            ev.waitTimeout(self.io, .{ .duration = .{ .raw = .fromNanoseconds(@intCast(timeout_ns)), .clock = .awake } }) catch |err| switch (err) {
                error.Timeout => return if (self.abort.load(.acquire)) error.TestServerAborted else error.TestServerGateTimeout,
                error.Canceled => return error.TestServerAborted,
            };
        }
        if (self.abort.load(.acquire)) return error.TestServerAborted;
    }
};

test "test server abort gate distinguishes success, abort, and bounded timeout" {
    const io = std.testing.io;
    var ctl: TestServerAbortCtl = .{ .io = io };
    var gate_ev: std.Io.Event = .unset;
    try std.testing.expectError(error.TestServerGateTimeout, ctl.waitGate(&gate_ev, 20 * std.time.ns_per_ms));
    gate_ev.set(io);
    try ctl.waitGate(&gate_ev, 100 * std.time.ns_per_ms);
    var abort_ev: std.Io.Event = .unset;
    ctl.abort.store(true, .release);
    abort_ev.set(io);
    try std.testing.expectError(error.TestServerAborted, ctl.waitGate(&abort_ev, 100 * std.time.ns_per_ms));
}

fn testAbortServerAndJoin(
    io: std.Io,
    ctl: *TestServerAbortCtl,
    group: *std.Io.Group,
    listener: *std.Io.net.Server,
    releases: []const *TestBoundedRelease,
) !void {
    ctl.abortIo(listener);
    for (releases) |r| r.release();
    if (!ctl.worker_done.isSet()) {
        ctl.worker_done.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } }) catch |err| {
            group.cancel(io);
            return switch (err) {
                error.Timeout => error.TestServerCleanupTimeout,
                error.Canceled => error.Canceled,
            };
        };
    }
    group.cancel(io);
}

const TestAbortFault = enum {
    early_exit,
    stuck_accept,
    stuck_handshake,
    stuck_read,
    stuck_write,
    ignore_abort,
};

const TestAbortFaultArgs = struct {
    listener: *std.Io.net.Server,
    io: std.Io,
    ctx: *c.SSL_CTX,
    ctl: *TestServerAbortCtl,
    mode: TestAbortFault,
    accepted_ev: *std.Io.Event,
    handshake_ev: *std.Io.Event,
    write_loop_ev: *std.Io.Event,
    big: []const u8,
};

fn runTestAbortFaultWorker(args: TestAbortFaultArgs) void {
    defer args.ctl.worker_done.set(args.io);
    if (args.mode == .ignore_abort) {
        var never: std.Io.Event = .unset;
        never.waitTimeout(args.io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout, error.Canceled => return,
        };
        return;
    }
    const conn = args.listener.accept(args.io) catch return;
    if (!args.ctl.register(0, conn)) {
        conn.close(args.io);
        return;
    }
    defer args.ctl.unregisterAndClose(0, &conn);
    if (args.mode == .stuck_accept or args.mode == .early_exit) {
        if (args.mode == .early_exit) args.accepted_ev.set(args.io);
        return;
    }
    if (args.mode == .stuck_write and @import("builtin").os.tag != .windows) {
        var snd_sz: c_int = 4096;
        _ = std.c.setsockopt(conn.socket.handle, std.c.SOL.SOCKET, std.c.SO.SNDBUF, @ptrCast(&snd_sz), @sizeOf(c_int));
    }
    const ssl = c.SSL_new(args.ctx) orelse return;
    defer c.SSL_free(ssl);
    const fd: c_int = if (@import("builtin").os.tag == .windows) @intCast(@intFromPtr(conn.socket.handle)) else conn.socket.handle;
    if (c.SSL_set_fd(ssl, fd) != 1) return;
    args.accepted_ev.set(args.io);
    if (c.SSL_accept(ssl) != 1) return;
    args.handshake_ev.set(args.io);
    if (args.mode == .stuck_read) {
        var buf: [64]u8 = undefined;
        var nr: usize = 0;
        _ = c.SSL_read_ex(ssl, &buf, buf.len, &nr);
        return;
    }
    if (args.mode == .stuck_write) {
        if (c.SSL_write(ssl, "x", 1) <= 0) return;
        args.write_loop_ev.set(args.io);
        _ = c.SSL_write(ssl, args.big.ptr, @intCast(args.big.len));
        return;
    }
}

const TestOuterWatchdog = struct {
    io: std.Io,
    done_ev: std.Io.Event = .unset,
    fired: std.atomic.Value(bool) = .init(false),
    group: std.Io.Group = .init,

    fn start(self: *@This(), io: std.Io) !void {
        self.io = io;
        try self.group.concurrent(io, run, .{self});
    }
    fn run(self: *@This()) void {
        self.done_ev.waitTimeout(self.io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => {
                self.fired.store(true, .release);
                std.debug.print("OUTER_WATCHDOG: negative cleanup test exceeded 5s bound\n", .{});
                std.process.exit(124);
            },
            error.Canceled => return,
        };
    }
    fn finish(self: *@This()) void {
        self.done_ev.set(self.io);
        self.group.await(self.io) catch {};
    }
};

test "TestServerAbortCtl bounded cleanup handles early exit, stuck accept/TLS I/O, and stuck worker timeout" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const pkey = c.EVP_PKEY_Q_keygen(null, null, "ED25519") orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    _ = c.X509_set_version(cert, 2);
    _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600);
    _ = c.X509_set_pubkey(cert, pkey);
    const subj = c.X509_get_subject_name(cert);
    _ = c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0);
    _ = c.X509_set_issuer_name(cert, subj);
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    const cctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(cctx);
    if (c.SSL_CTX_set_min_proto_version(cctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    c.SSL_CTX_set_verify(cctx, 0, null);

    const big = try alloc.alloc(u8, 4 * 1024 * 1024);
    defer alloc.free(big);
    @memset(big, 0x5a);

    var watchdog = TestOuterWatchdog{ .io = io };
    try watchdog.start(io);
    defer watchdog.finish();

    const runCase = struct {
        fn f(
            my_io: std.Io,
            server_ctx: *c.SSL_CTX,
            client_ctx: *c.SSL_CTX,
            mode: TestAbortFault,
            big_buf: []const u8,
        ) !void {
            var listener = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(my_io, .{ .reuse_address = true });
            defer listener.deinit(my_io);
            var ctl: TestServerAbortCtl = .{ .io = my_io };
            var accepted_ev: std.Io.Event = .unset;
            var handshake_ev: std.Io.Event = .unset;
            var write_loop_ev: std.Io.Event = .unset;
            var grp: std.Io.Group = .init;
            try grp.concurrent(my_io, runTestAbortFaultWorker, .{TestAbortFaultArgs{
                .listener = &listener,
                .io = my_io,
                .ctx = server_ctx,
                .ctl = &ctl,
                .mode = mode,
                .accepted_ev = &accepted_ev,
                .handshake_ev = &handshake_ev,
                .write_loop_ev = &write_loop_ev,
                .big = big_buf,
            }});
            var cleaned = false;
            defer if (!cleaned) {
                testAbortServerAndJoin(my_io, &ctl, &grp, &listener, &.{}) catch |err| {
                    std.debug.print("TestAbortFault cleanup failed: {s}\n", .{@errorName(err)});
                };
            };
            switch (mode) {
                .stuck_accept => {},
                .ignore_abort => {},
                .early_exit, .stuck_handshake, .stuck_read, .stuck_write => {
                    var client = try listener.socket.address.connect(my_io, .{ .mode = .stream });
                    defer client.close(my_io);
                    if (mode == .early_exit or mode == .stuck_handshake) {
                        try accepted_ev.waitTimeout(my_io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
                    } else {
                        try accepted_ev.waitTimeout(my_io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
                        const cssl = c.SSL_new(client_ctx) orelse return error.OpenSslError;
                        defer c.SSL_free(cssl);
                        const client_fd: c_int = if (@import("builtin").os.tag == .windows) @intCast(@intFromPtr(client.socket.handle)) else client.socket.handle;
                        if (c.SSL_set_fd(cssl, client_fd) != 1) return error.OpenSslError;
                        if (c.SSL_connect(cssl) != 1) return error.OpenSslError;
                        try handshake_ev.waitTimeout(my_io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
                        if (mode == .stuck_write) {
                            try write_loop_ev.waitTimeout(my_io, .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } });
                        }
                    }
                    // Keep the peer open until the server has actually stopped. Closing it
                    // first could unblock SSL I/O even if abortIo were broken.
                    if (mode != .early_exit) try std.testing.expect(!ctl.worker_done.isSet());
                    try testAbortServerAndJoin(my_io, &ctl, &grp, &listener, &.{});
                    cleaned = true;
                    try std.testing.expect(ctl.worker_done.isSet());
                    try std.testing.expect(ctl.streams[0] == null);
                    if (mode == .early_exit) {
                        var buf: [1]u8 = undefined;
                        var bufs = [_][]u8{buf[0..]};
                        try std.testing.expectEqual(@as(usize, 0), try client.read(my_io, &bufs));
                    }
                    return;
                },
            }
            if (mode == .ignore_abort) {
                try std.testing.expectError(error.TestServerCleanupTimeout, testAbortServerAndJoin(my_io, &ctl, &grp, &listener, &.{}));
                cleaned = true;
            } else {
                try testAbortServerAndJoin(my_io, &ctl, &grp, &listener, &.{});
                cleaned = true;
            }
            try std.testing.expect(ctl.worker_done.isSet());
            if (mode != .ignore_abort) try std.testing.expect(ctl.streams[0] == null);
        }
    }.f;

    try runCase(io, sctx, cctx, .early_exit, big);
    try runCase(io, sctx, cctx, .stuck_accept, big);
    try runCase(io, sctx, cctx, .stuck_handshake, big);
    try runCase(io, sctx, cctx, .stuck_read, big);
    try runCase(io, sctx, cctx, .stuck_write, big);
    try runCase(io, sctx, cctx, .ignore_abort, big);
    // Recovery: after the timeout diagnostic, a fresh mock server cleans up and joins normally.
    try runCase(io, sctx, cctx, .stuck_accept, big);
    try std.testing.expect(!watchdog.fired.load(.acquire));
}

const TestPathExpect = struct {
    c: ?*const Connection = null,
    s: ?*const Connection = null,
    want_c: ?path.Kind = null,
    want_s: ?path.Kind = null,
    want_s_reason: ?adaptive.Reason = null,
    closed: ?*const Connection = null,
};

fn testPathExpectsMet(expects: []const TestPathExpect) bool {
    for (expects) |item| {
        if (item.c) |conn| {
            if (item.want_c) |want| {
                const st = conn.pathStatus() orelse return false;
                if (st.active != want) return false;
            }
        }
        if (item.s) |conn| {
            const st = conn.pathStatus() orelse return false;
            if (item.want_s) |want| {
                if (st.active != want) return false;
            }
            if (item.want_s_reason) |reason| {
                if (st.reason != reason) return false;
            }
        }
        if (item.closed) |conn| {
            if (!conn.isClosed()) return false;
        }
    }
    return true;
}

fn testWaitPathStatus(
    io: std.Io,
    gate: *TestWakeGate,
    eps: []const *Endpoint,
    expects: []const TestPathExpect,
    deadline_ns: i96,
) !void {
    var events: [32]endpoint.EndpointEvent = undefined;
    while (!testPathExpectsMet(expects)) {
        gate.ev.reset();
        for (eps) |ep| _ = ep.drainEvents(&events);
        var armed = true;
        for (eps) |ep| {
            if (!ep.rearmHostWaker()) armed = false;
        }
        if (testPathExpectsMet(expects)) return;
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        if (now_ns >= deadline_ns) return error.DeadlineExceeded;
        if (!armed) continue;
        const rem_ns: u64 = @intCast(deadline_ns - now_ns);
        gate.ev.waitTimeout(io, .{ .duration = .{ .raw = .fromNanoseconds(rem_ns), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => return error.DeadlineExceeded,
            error.Canceled => return error.Canceled,
        };
    }
}

const TestWakeGate = struct {
    io: std.Io,
    count: std.atomic.Value(u32) = .init(0),
    ev: std.Io.Event = .unset,

    fn wake(ctx: ?*anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        _ = self.count.fetchAdd(1, .acq_rel);
        self.ev.set(self.io);
    }

    fn waitUntil(self: *@This(), ep: *Endpoint, dl_ns: i96) !void {
        const before_now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (before_now >= dl_ns) return error.DeadlineExceeded;
        self.ev.reset();
        if (!ep.rearmHostWaker()) return;
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= dl_ns) return error.DeadlineExceeded;
        const rem_ns: u64 = @intCast(dl_ns - now);
        self.ev.waitTimeout(self.io, .{ .duration = .{ .raw = .fromNanoseconds(rem_ns), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => return error.DeadlineExceeded,
            error.Canceled => return error.Canceled,
        };
    }

    fn waitCountAfter(self: *@This(), prev_count: u32, dl_ns: i96) !void {
        while (self.count.load(.acquire) == prev_count) {
            self.ev.reset();
            if (self.count.load(.acquire) != prev_count) return;
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= dl_ns) return error.DeadlineExceeded;
            const rem_ns: u64 = @intCast(dl_ns - now);
            self.ev.waitTimeout(self.io, .{ .duration = .{ .raw = .fromNanoseconds(rem_ns), .clock = .awake } }) catch |err| switch (err) {
                error.Timeout => return error.DeadlineExceeded,
                error.Canceled => return error.Canceled,
            };
        }
    }

    fn awaitOp(self: *@This(), ep: *Endpoint, op_id: endpoint.OpId, timeout_ms: u32) !endpoint.OpResult {
        const dl = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
        var evs: [16]endpoint.EndpointEvent = undefined;
        while (true) {
            if (std.Io.Clock.awake.now(self.io).nanoseconds >= dl) return error.DeadlineExceeded;
            const dr = ep.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| switch (ev) {
                .op_completed => |done| if (done.op_id.eql(op_id)) return done.result,
            };
            if (dr.has_more) continue;
            try self.waitUntil(ep, dl);
        }
    }
};

fn testRetryBusy(
    gate: *TestWakeGate,
    ep: *Endpoint,
    dl_ns: i96,
    call_res: anytype,
) !?@typeInfo(@TypeOf(call_res)).error_union.payload {
    if (call_res) |v| return v else |err| switch (err) {
        error.Busy => {
            try gate.waitUntil(ep, dl_ns);
            return null;
        },
        else => return err,
    }
}

fn testEventRingCount(ep: *EndpointState) usize {
    const as = ep.async_state_atomic.load(.acquire) orelse return 0;
    as.events.mu.lockUncancelable(ep.io);
    defer as.events.mu.unlock(ep.io);
    return as.events.count;
}

fn testWaitEventRingNonEmpty(ep: *EndpointState, dl_ns: i96) !void {
    const as = ep.async_state_atomic.load(.acquire) orelse return error.MissingAsyncState;
    as.events.mu.lockUncancelable(ep.io);
    defer as.events.mu.unlock(ep.io);
    while (as.events.count == 0) {
        const timed_out = try as.events.test_push_cond.waitCancelable(ep.io, &as.events.mu, dl_ns, null, null, null, null);
        if (timed_out) return error.DeadlineExceeded;
    }
}

fn testDrainWait(ep: *Endpoint, out: []endpoint.EndpointEvent, dl_ns: i96) !endpoint.DrainResult {
    while (true) {
        if (std.Io.Clock.awake.now(ep.state.?.io).nanoseconds >= dl_ns) return error.DeadlineExceeded;
        const dr = ep.drainEvents(out);
        if (dr.count > 0 or dr.has_more) return dr;
        try testWaitEventRingNonEmpty(ep.state.?, dl_ns);
    }
}

fn testEventRingHasOpLocked(as: *@import("async_api.zig").AsyncState, op_id: endpoint.OpId) bool {
    const cap = as.events.buf.len;
    var i: usize = 0;
    while (i < as.events.count) : (i += 1) {
        const queued = as.events.buf[(as.events.head + i) % cap];
        if (queued.event.op_completed.op_id.eql(op_id)) return true;
    }
    return false;
}

fn testWaitEventRingOp(ep: *EndpointState, op_id: endpoint.OpId, timeout_ms: u32) !void {
    const as = ep.async_state_atomic.load(.acquire) orelse return error.MissingAsyncState;
    const dl = std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    as.events.mu.lockUncancelable(ep.io);
    defer as.events.mu.unlock(ep.io);
    while (!testEventRingHasOpLocked(as, op_id)) {
        const timed_out = try as.events.test_push_cond.waitCancelable(ep.io, &as.events.mu, dl, null, null, null, null);
        if (timed_out) return error.DeadlineExceeded;
    }
}

fn testWaitListenerProgressUntil(io: std.Io, l: *ListenerEngine, seq_before: u64, dl_ns: i96) !bool {
    l.mutex.lockUncancelable(io);
    defer l.mutex.unlock(io);
    while (l.io_progress_seq == seq_before) {
        const timed_out = try l.cond.waitCancelable(io, &l.mutex, dl_ns, null, null, null, null);
        if (timed_out) return true;
    }
    return false;
}

fn testWaitListenerProgress(io: std.Io, l: *ListenerEngine, seq_before: u64, dl_ns: i96) !void {
    if (std.Io.Clock.awake.now(io).nanoseconds >= dl_ns) return error.DeadlineExceeded;
    if (try testWaitListenerProgressUntil(io, l, seq_before, dl_ns)) return error.DeadlineExceeded;
}

fn testStreamPendingAtLeast(ep: *EndpointState, stream: *endpoint.Stream, want_bytes: usize) !bool {
    const stream_mod = @import("stream.zig");
    const st_stream = stream.state orelse return error.StreamClosed;
    const CheckPendingCmd = struct {
        node: cmd.CmdNode = .{ .exec = exec },
        st: *stream_mod.StreamState,
        pending: c_int = -1,
        fn exec(n: *cmd.CmdNode) void {
            const self: *@This() = @fieldParentPtr("node", n);
            self.pending = if (self.st.ssl) |ssl| c.SSL_pending(ssl) else -1;
        }
    };
    var chk = CheckPendingCmd{ .st = st_stream };
    if (!ep.submitReactorCmd(&chk.node)) return error.ReactorStopped;
    return chk.pending >= @as(c_int, @intCast(want_bytes));
}

fn testWaitStreamPending(ep: *EndpointState, stream: *endpoint.Stream, want_bytes: usize, timeout_ms: u32) !void {
    const stream_mod = @import("stream.zig");
    const st_stream = stream.state orelse return error.StreamClosed;
    const owner = st_stream.conn.owner;
    const mu = owner.mutex();
    const dl = std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    const CheckPendingCmd = struct {
        node: cmd.CmdNode = .{ .exec = exec },
        st: *stream_mod.StreamState,
        pending: c_int = -1,
        fn exec(n: *cmd.CmdNode) void {
            const self: *@This() = @fieldParentPtr("node", n);
            self.pending = if (self.st.ssl) |ssl| c.SSL_pending(ssl) else -1;
        }
    };
    const want: c_int = @intCast(want_bytes);
    while (true) {
        if (std.Io.Clock.awake.now(ep.io).nanoseconds >= dl) return error.DeadlineExceeded;
        mu.lockUncancelable(ep.io);
        const seq_before = owner.ioProgressSeqLocked();
        mu.unlock(ep.io);
        var chk = CheckPendingCmd{ .st = st_stream };
        if (!ep.submitReactorCmd(&chk.node)) return error.ReactorStopped;
        if (chk.pending >= want) return;
        mu.lockUncancelable(ep.io);
        defer mu.unlock(ep.io);
        while (owner.ioProgressSeqLocked() == seq_before) {
            const timed_out = try owner.cond().waitCancelable(ep.io, mu, dl, null, null, null, null);
            if (timed_out) return error.DeadlineExceeded;
        }
    }
}

fn testReactorFullTurnBarrier(st: *EndpointState) !void {
    const Noop = struct {
        fn exec(_: *cmd.CmdNode) void {}
    };
    for (0..4) |_| {
        var node: cmd.CmdNode = .{ .exec = Noop.exec };
        if (!st.submitReactorCmd(&node)) return error.ReactorStopped;
    }
}

fn testWaitEventRingCount(ep: *EndpointState, want: usize, timeout_ms: u32) !void {
    const as = ep.async_state_atomic.load(.acquire) orelse return error.MissingAsyncState;
    const dl = std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    as.events.mu.lockUncancelable(ep.io);
    defer as.events.mu.unlock(ep.io);
    while (as.events.count < want) {
        const timed_out = try as.events.test_push_cond.waitCancelable(ep.io, &as.events.mu, dl, null, null, null, null);
        if (timed_out) return error.DeadlineExceeded;
    }
}

/// Event-driven in-memory Relay packet bridge for white-box F2 invite tests:
/// wires the production `srv_ep.relay_wake_sig` and `c_eng.port.relay_wake` hooks to a
/// dedicated `wake.WakeSignal` so idle waits block in the kernel (`pipe`/`eventfd`) with
/// zero 1ms polling sleeps, zero busy-spin, and RCU-clean Reactor quiescent teardown.
const TestMemBridge = struct {
    io: std.Io,
    stop: std.atomic.Value(bool) = .init(false),
    wake_sig: wake.WakeSignal,
    srv_ep: *EndpointState,
    l: *ListenerEngine,
    r: *EphemeralRelayRoute,
    cli_ep: *EndpointState,
    ce: *ClientEngine,
    c_route: *path.Route,
    thread: ?std.Thread = null,
    stopped: bool = false,

    fn start(
        self: *TestMemBridge,
        io_v: std.Io,
        srv_ep: *EndpointState,
        l: *ListenerEngine,
        r: *EphemeralRelayRoute,
        cli_ep: *EndpointState,
        ce: *ClientEngine,
        c_route: *path.Route,
    ) !void {
        self.* = .{
            .io = io_v,
            .wake_sig = try wake.WakeSignal.init(),
            .srv_ep = srv_ep,
            .l = l,
            .r = r,
            .cli_ep = cli_ep,
            .ce = ce,
            .c_route = c_route,
        };
        errdefer self.wake_sig.deinit();
        srv_ep.relay_wake_sig.store(&self.wake_sig, .release);
        ce.port.relay_wake.store(&self.wake_sig, .release);
        errdefer {
            srv_ep.relay_wake_sig.store(null, .release);
            ce.port.relay_wake.store(null, .release);
            testReactorFullTurnBarrier(srv_ep) catch {};
            testReactorFullTurnBarrier(cli_ep) catch {};
        }
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn run(self: *TestMemBridge) void {
        const io_v = self.io;
        while (!self.stop.load(.acquire)) {
            var moved = false;
            self.ce.mutex.lockUncancelable(io_v);
            if (self.c_route.pop()) |p| {
                self.ce.mutex.unlock(io_v);
                self.l.mutex.lockUncancelable(io_v);
                if (self.r.receiveRelay()) {
                    _ = self.r.dgram_pair.injectDatagram(p.bytes[0..p.len], self.r.logical) catch {};
                    self.l.io_progress_seq +%= 1;
                    self.l.cond.broadcast(io_v);
                }
                self.l.mutex.unlock(io_v);
                self.srv_ep.reactor_wake.signal();
                moved = true;
            } else {
                self.ce.mutex.unlock(io_v);
            }
            self.l.mutex.lockUncancelable(io_v);
            if (self.r.popPacket()) |p| {
                self.l.mutex.unlock(io_v);
                self.ce.mutex.lockUncancelable(io_v);
                if (self.c_route.receiveRelay()) {
                    _ = self.ce.dgram_pair.injectDatagram(p.bytes[0..p.len], self.c_route.logical) catch {};
                    self.ce.io_progress_seq +%= 1;
                    self.ce.cond.broadcast(io_v);
                }
                self.ce.mutex.unlock(io_v);
                self.cli_ep.reactor_wake.signal();
                moved = true;
            } else {
                self.l.mutex.unlock(io_v);
            }
            if (!moved and !self.stop.load(.acquire)) {
                _ = self.wake_sig.waitControl(io_v, 4000);
            }
        }
    }

    fn stopAndJoin(self: *TestMemBridge) void {
        if (self.stopped) return;
        self.stopped = true;
        // Detach production wake pointers and quiesce both Reactors BEFORE closing `wake_sig`.
        self.srv_ep.relay_wake_sig.store(null, .release);
        self.ce.port.relay_wake.store(null, .release);
        testReactorFullTurnBarrier(self.srv_ep) catch {};
        testReactorFullTurnBarrier(self.cli_ep) catch {};
        self.stop.store(true, .release);
        self.wake_sig.signal();
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.wake_sig.deinit();
    }
};

/// Causal TCP+TLS FIFO wire-flush fence for `active_control`:
/// 1. Executes `testReactorFullTurnBarrier` so any control-channel egress scheduled before this
///    call has already been queued/flushed on the Reactor.
/// 2. Queues a fresh random-token WS PING strictly AFTER step 1 and waits (bounded) until the
///    peer's WS reader observes that exact 8-byte ping tag. Because TCP+TLS is strictly FIFO,
///    any erroneously transmitted control frame would have been parsed BEFORE this sentinel PING.
fn testAwaitControlWireFlush(
    st: *EndpointState,
    sess: *RelaySession,
    io: std.Io,
    last_ping_tag: *std.atomic.Value(u64),
    ping_ev: *std.Io.Event,
    timeout_ms: u32,
) !void {
    const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    try testReactorFullTurnBarrier(st);

    const QueuePingCmd = struct {
        node: cmd.CmdNode,
        sess: *RelaySession,
        queued: bool = false,
        tag: u64 = 0,
        fn exec(n: *cmd.CmdNode) void {
            const self: *@This() = @fieldParentPtr("node", n);
            const ctrl = self.sess.active_control orelse return;
            ctrl.queuePingNonBlock() catch return;
            self.tag = std.mem.readInt(u64, ctrl.ping_token.?[0..8], .big);
            self.queued = true;
        }
    };

    var tag: u64 = 0;
    while (true) {
        var qp = QueuePingCmd{ .node = .{ .exec = QueuePingCmd.exec }, .sess = sess };
        if (!st.submitReactorCmd(&qp.node)) return error.EndpointClosed;
        if (qp.queued) {
            tag = qp.tag;
            break;
        }
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
        try testReactorFullTurnBarrier(st);
    }
    st.reactor_wake.signal();

    while (last_ping_tag.load(.acquire) != tag) {
        ping_ev.reset();
        if (last_ping_tag.load(.acquire) == tag) break;
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (now >= dl) return error.DeadlineExceeded;
        const rem_ns: u64 = @intCast(dl - now);
        ping_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromNanoseconds(rem_ns), .clock = .awake } }) catch |err| switch (err) {
            error.Timeout => return error.DeadlineExceeded,
            error.Canceled => return error.Canceled,
        };
    }
}

test "F1 control TX staging: unsent cancel/timeout never transmits, late ACK prunes removed routes, and write stall reconnects" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const relay_ws = @import("../transport/ws.zig");
    const relay_control = @import("../transport/relay_control.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const pkey = c.EVP_PKEY_Q_keygen(null, null, "ED25519") orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    _ = c.X509_set_version(cert, 2);
    _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600);
    _ = c.X509_set_pubkey(cert, pkey);
    const subj = c.X509_get_subject_name(cert);
    _ = c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0);
    _ = c.X509_set_issuer_name(cert, subj);
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, val.ptr) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca_f1_ctrl.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca_f1_ctrl.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const relay_addr = tcp_srv.socket.address;

    const MiniManagedServer = struct {
        ts: *std.Io.net.Server,
        io: std.Io,
        ctx: *c.SSL_CTX,
        ctl: TestServerAbortCtl,
        stop: std.atomic.Value(bool) = .init(false),
        hold_ack: std.atomic.Value(bool) = .init(false),
        release_ack: TestBoundedRelease,
        rx_rev3_ev: std.Io.Event = .unset,
        last_ping_tag: std.atomic.Value(u64) = .init(0),
        ping_ev: std.Io.Event = .unset,
        rx_sync_count: std.atomic.Value(u32) = .init(0),
        last_rx_rev: std.atomic.Value(u64) = .init(0),
        sessions_bound: std.atomic.Value(u32) = .init(0),

        fn tlsWriteAll(ssl: *c.SSL, data: []const u8) bool {
            var off: usize = 0;
            while (off < data.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl, data.ptr + off, data.len - off, &nw) != 1 or nw == 0) return false;
                off += nw;
            }
            return true;
        }

        fn sendWsBinary(ssl: *c.SSL, payload: []const u8) bool {
            var hdr: [4]u8 = undefined;
            var hlen: usize = 2;
            hdr[0] = 0x80 | @as(u8, relay_ws.opcode_binary);
            if (payload.len < 126) {
                hdr[1] = @intCast(payload.len);
            } else {
                hdr[1] = 126;
                std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
                hlen = 4;
            }
            return tlsWriteAll(ssl, hdr[0..hlen]) and tlsWriteAll(ssl, payload);
        }

        fn tlsReadExact(ssl: *c.SSL, out: []u8) bool {
            var off: usize = 0;
            while (off < out.len) {
                var nr: usize = 0;
                if (c.SSL_read_ex(ssl, out.ptr + off, out.len - off, &nr) != 1 or nr == 0) return false;
                off += nr;
            }
            return true;
        }

        fn acceptWs(self: *@This(), expected_proto: []const u8, slot: usize) ?struct { conn: std.Io.net.Stream, ssl: *c.SSL } {
            const conn = self.ts.accept(self.io) catch return null;
            if (!self.ctl.register(slot, conn)) {
                conn.close(self.io);
                return null;
            }
            var keep_stream = false;
            defer if (!keep_stream) self.ctl.unregisterAndClose(slot, &conn);
            const ssl = c.SSL_new(self.ctx) orelse return null;
            var keep_ssl = false;
            defer if (!keep_ssl) c.SSL_free(ssl);
            const fd: c_int = if (@import("builtin").os.tag == .windows) @intCast(@intFromPtr(conn.socket.handle)) else conn.socket.handle;
            if (c.SSL_set_fd(ssl, fd) != 1 or c.SSL_accept(ssl) != 1) return null;
            var req: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return null;
                req_len += r;
            }
            var ws_key: []const u8 = "";
            var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
            while (lines.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                    ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                    break;
                }
            }
            const accept_key = relay_ws.computeAcceptKey(ws_key);
            var resp_buf: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&resp_buf);
            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: {s}\r\n\r\n",
                .{ accept_key, expected_proto },
            ) catch return null;
            if (!tlsWriteAll(ssl, w.buffered())) return null;
            keep_ssl = true;
            keep_stream = true;
            return .{ .conn = conn, .ssl = ssl };
        }

        fn serveOneGeneration(self: *@This(), lease_id: u64, ctrl_slot: usize, data_slot: usize) void {
            const ctrl = self.acceptWs(relay_control.control_subprotocol, ctrl_slot) orelse return;
            defer {
                _ = c.SSL_shutdown(ctrl.ssl);
                c.SSL_free(ctrl.ssl);
                self.ctl.unregisterAndClose(ctrl_slot, &ctrl.conn);
            }
            var hello_buf: [relay_control.hello_frame_bytes]u8 = undefined;
            const hello = relay_control.encodeHello(&hello_buf, .{
                .flags = relay_control.cap_required_f1,
                .max_contacts = 8,
                .binding_nonce = @splat(0x42),
            }) catch return;
            if (!sendWsBinary(ctrl.ssl, hello)) return;

            const data = self.acceptWs(relay_ws.subprotocol, data_slot) orelse return;
            defer {
                _ = c.SSL_shutdown(data.ssl);
                c.SSL_free(data.ssl);
                self.ctl.unregisterAndClose(data_slot, &data.conn);
            }
            var reg_buf: [9]u8 = undefined;
            reg_buf[0] = relay_ws.frame_registered;
            std.mem.writeInt(u64, reg_buf[1..9], 0, .big);
            if (!sendWsBinary(data.ssl, &reg_buf)) return;

            var bound_buf: [relay_control.bound_frame_bytes]u8 = undefined;
            const bound = relay_control.encodeBound(&bound_buf, lease_id) catch return;
            if (!sendWsBinary(ctrl.ssl, bound)) return;
            _ = self.sessions_bound.fetchAdd(1, .acq_rel);

            var payload_buf: [4096]u8 = undefined;
            while (!self.stop.load(.acquire)) {
                var hdr2: [2]u8 = undefined;
                if (!tlsReadExact(ctrl.ssl, &hdr2)) return;
                const opcode: u4 = @truncate(hdr2[0] & 0x0f);
                const masked = (hdr2[1] & 0x80) != 0;
                var plen: usize = hdr2[1] & 0x7f;
                if (plen == 126) {
                    var ext: [2]u8 = undefined;
                    if (!tlsReadExact(ctrl.ssl, &ext)) return;
                    plen = std.mem.readInt(u16, &ext, .big);
                } else if (plen == 127) {
                    var ext8: [8]u8 = undefined;
                    if (!tlsReadExact(ctrl.ssl, &ext8)) return;
                    plen = @intCast(std.mem.readInt(u64, &ext8, .big));
                }
                var mask: [4]u8 = @splat(0);
                if (masked and !tlsReadExact(ctrl.ssl, &mask)) return;
                if (plen > payload_buf.len) return;
                if (plen > 0 and !tlsReadExact(ctrl.ssl, payload_buf[0..plen])) return;
                if (masked) {
                    for (payload_buf[0..plen], 0..) |*b, idx| b.* ^= mask[idx & 3];
                }
                if (opcode == relay_ws.opcode_close) return;
                if (opcode == relay_ws.opcode_ping) {
                    if (plen >= 8) {
                        self.last_ping_tag.store(std.mem.readInt(u64, payload_buf[0..8], .big), .release);
                        self.ping_ev.set(self.io);
                    }
                    // Reply with Pong.
                    var phdr: [2]u8 = .{ 0x80 | @as(u8, relay_ws.opcode_pong), @intCast(plen) };
                    _ = tlsWriteAll(ctrl.ssl, &phdr);
                    if (plen > 0) _ = tlsWriteAll(ctrl.ssl, payload_buf[0..plen]);
                    continue;
                }
                if (opcode != relay_ws.opcode_binary) continue;
                const sc = relay_control.decodeSyncContacts(payload_buf[0..plen]) catch return;
                self.last_rx_rev.store(sc.revision, .release);
                _ = self.rx_sync_count.fetchAdd(1, .acq_rel);
                if (sc.revision >= 3) self.rx_rev3_ev.set(self.io);

                if (self.hold_ack.load(.acquire) and !self.stop.load(.acquire)) {
                    if (!self.release_ack.waitRelease(10)) return;
                }
                if (self.stop.load(.acquire)) return;

                var ack_buf: [relay_control.sync_ack_frame_bytes]u8 = undefined;
                const ack = relay_control.encodeSyncAck(&ack_buf, .{
                    .request_id = sc.request_id,
                    .listener_lease_id = sc.listener_lease_id,
                    .applied_revision = sc.revision,
                    .contact_count = sc.contact_count,
                }) catch return;
                if (!sendWsBinary(ctrl.ssl, ack)) return;
            }
        }

        fn run(self: *@This()) void {
            defer self.ctl.worker_done.set(self.io);
            self.serveOneGeneration(10, 0, 1);
            if (!self.stop.load(.acquire)) {
                self.serveOneGeneration(10, 2, 3); // Reuse same lease_id=10 on gen 2!
            }
        }
    };

    var srv = MiniManagedServer{
        .ts = &tcp_srv,
        .io = io,
        .ctx = sctx,
        .ctl = .{ .io = io },
        .release_ack = .{ .io = io },
    };
    var srv_grp: std.Io.Group = .init;
    try srv_grp.concurrent(io, MiniManagedServer.run, .{&srv});
    defer {
        srv.stop.store(true, .release);
        srv.hold_ack.store(false, .release);
        testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{&srv.release_ack}) catch |e| {
            std.debug.print("F1 control MiniManagedServer cleanup failed: {s}\n", .{@errorName(e)});
        };
    }

    const host_id = try Identity.fromSeed(@splat(0xd1));
    const peer_a = (try Identity.fromSeed(@splat(0xd2))).peerId();
    const peer_b = (try Identity.fromSeed(@splat(0xd3))).peerId();

    var h1 = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host_id,
        .path_policy = .{ .allow_direct = false, .allow_relay = true },
    });
    defer {
        h1.shutdown();
        h1.deinit();
    }
    var wc = TestWakeGate{ .io = io };
    try h1.setHostWaker(.{ .ctx = &wc, .wake_fn = TestWakeGate.wake });

    try h1.attachRelayHost(.{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .timeout_ms = 140,
        .reconnect = .{ .initial_ms = 30, .max_ms = 80, .max_attempts = 8 },
    });

    // Baseline sync rev 1 [A] -> succeeds cleanly.
    const op1 = try h1.submitSyncRelayContacts(1, &.{peer_a}, .{ .timeout_ms = 2000 });
    const r1 = try wc.awaitOp(&h1, op1, 2500);
    try std.testing.expectEqual(@as(u64, 1), r1.relay_contacts_synced.applied_revision);
    try std.testing.expectEqual(@as(u32, 1), srv.rx_sync_count.load(.acquire));

    const ep_st = h1.state.?;
    const rs = ep_st.relay_session_atomic.load(.acquire).?;

    // Helper: run a closure on the Reactor writer to freeze/unfreeze active_control TX and stage a ping.
    const CtrlTestAction = enum { freeze_and_ping, unfreeze, check_no_pending };
    const runCtrlAction = struct {
        fn f(ep: *EndpointState, sess: *RelaySession, act: CtrlTestAction) !bool {
            const Cmd = struct {
                node: cmd.CmdNode,
                sess: *RelaySession,
                act: CtrlTestAction,
                ok: bool = false,
                fn exec(n: *cmd.CmdNode) void {
                    const self: *@This() = @fieldParentPtr("node", n);
                    const ctrl = self.sess.active_control orelse return;
                    switch (self.act) {
                        .freeze_and_ping => {
                            ctrl.test_tx_byte_budget.store(0, .release);
                            ctrl.queuePingNonBlock() catch {};
                            self.ok = ctrl.wantsWrite();
                        },
                        .unfreeze => {
                            ctrl.test_tx_byte_budget.store(-1, .release);
                            self.ok = true;
                        },
                        .check_no_pending => {
                            self.ok = self.sess.pending_ctrl_tx.isEmpty();
                        },
                    }
                }
            };
            var c_op = Cmd{ .node = .{ .exec = Cmd.exec }, .sess = sess, .act = act };
            if (!ep.submitReactorCmd(&c_op.node)) return error.EndpointClosed;
            return c_op.ok;
        }
    }.f;

    // 1a. Unsent WouldBlock-staged cancel: MUST NOT send on wire and MUST NOT set remote_outcome_unknown!
    try std.testing.expect(try runCtrlAction(ep_st, rs, .freeze_and_ping));
    const op2_cancel = try h1.submitSyncRelayContacts(2, &.{ peer_a, peer_b }, .{ .timeout_ms = 2000 });
    // Causal barrier: guarantees Reactor drained inbox and staged rev 2 into pending_ctrl_tx.
    try testReactorFullTurnBarrier(ep_st);
    try std.testing.expect(h1.relayStatus().?.managed_contacts.?.sync_pending);
    h1.cancelOp(op2_cancel);
    const r2_can = try wc.awaitOp(&h1, op2_cancel, 2000);
    try std.testing.expectEqual(@as(anyerror, error.Canceled), r2_can.err);
    try std.testing.expect(try runCtrlAction(ep_st, rs, .check_no_pending));
    try std.testing.expect(!h1.relayStatus().?.managed_contacts.?.remote_outcome_unknown);
    // Unfreeze TX + TCP FIFO sentinel-ping fence -> server parsed past sentinel and saw ZERO rev 2!
    _ = try runCtrlAction(ep_st, rs, .unfreeze);
    try testAwaitControlWireFlush(ep_st, rs, io, &srv.last_ping_tag, &srv.ping_ev, 4000);
    try std.testing.expectEqual(@as(u32, 1), srv.rx_sync_count.load(.acquire));

    // 1b. Unsent WouldBlock-staged timeout (same rev 2 retry!): MUST NOT transmit after deadline!
    try std.testing.expect(try runCtrlAction(ep_st, rs, .freeze_and_ping));
    const op2_to = try h1.submitSyncRelayContacts(2, &.{ peer_a, peer_b }, .{ .timeout_ms = 40 });
    const r2_to = try wc.awaitOp(&h1, op2_to, 2000);
    try std.testing.expectEqual(@as(anyerror, error.DeadlineExceeded), r2_to.err);
    try std.testing.expect(try runCtrlAction(ep_st, rs, .check_no_pending));
    try std.testing.expect(!h1.relayStatus().?.managed_contacts.?.remote_outcome_unknown);
    _ = try runCtrlAction(ep_st, rs, .unfreeze);
    try testAwaitControlWireFlush(ep_st, rs, io, &srv.last_ping_tag, &srv.ping_ev, 4000);
    try std.testing.expectEqual(@as(u32, 1), srv.rx_sync_count.load(.acquire));

    // 1c. Same-revision retry (rev 2 [A, B]) now transmits cleanly and succeeds!
    const op2_ok = try h1.submitSyncRelayContacts(2, &.{ peer_a, peer_b }, .{ .timeout_ms = 2000 });
    const r2_ok = try wc.awaitOp(&h1, op2_ok, 2500);
    try std.testing.expectEqual(@as(u64, 2), r2_ok.relay_contacts_synced.applied_revision);
    try std.testing.expectEqual(@as(u32, 2), srv.rx_sync_count.load(.acquire));

    // 2. Handed-to-transport cancel + late ACK -> MUST prune removed peer_a route while keeping peer_b!
    const l = ep_st.listener.?;
    l.mutex.lockUncancelable(io);
    const r_a = try findOrCreateEphemeralRouteLocked(ep_st, l, peer_a, 11, 1, .{ .ip4 = .loopback(11011) }, std.Io.Clock.awake.now(io).nanoseconds);
    const r_b = try findOrCreateEphemeralRouteLocked(ep_st, l, peer_b, 22, 1, .{ .ip4 = .loopback(11022) }, std.Io.Clock.awake.now(io).nanoseconds);
    _ = r_a;
    _ = r_b;
    try std.testing.expectEqual(@as(usize, 2), l.ephemeral_routes.items.len);
    l.mutex.unlock(io);

    srv.hold_ack.store(true, .release);
    const op3 = try h1.submitSyncRelayContacts(3, &.{peer_b}, .{ .timeout_ms = 2000 });
    // Wait (bounded Event) until server actually received rev 3 on the wire (proving handed_to_transport == true!).
    try srv.rx_rev3_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
    h1.cancelOp(op3);
    const r3_can = try wc.awaitOp(&h1, op3, 2000);
    try std.testing.expectEqual(@as(anyerror, error.Canceled), r3_can.err);
    try std.testing.expect(h1.relayStatus().?.managed_contacts.?.remote_outcome_unknown);

    // Release late ACK -> Reactor receives `.applied_canceled`, prunes peer_a, keeps peer_b, zero double-settle!
    srv.hold_ack.store(false, .release);
    srv.release_ack.release();
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
        var evs: [8]endpoint.EndpointEvent = undefined;
        while (h1.relayStatus().?.managed_contacts.?.applied_revision < 3) {
            try std.testing.expectEqual(@as(usize, 0), h1.drainEvents(&evs).count);
            try wc.waitUntil(&h1, dl);
        }
    }
    try std.testing.expect(!h1.relayStatus().?.managed_contacts.?.remote_outcome_unknown);
    try std.testing.expect(h1.relayStatus().?.managed_contacts.?.isSynchronized());
    l.mutex.lockUncancelable(io);
    try std.testing.expect(findExistingEphemeralRouteLocked(l, peer_a, 11, 1) == null);
    try std.testing.expect(findExistingEphemeralRouteLocked(l, peer_b, 22, 1) != null);
    l.mutex.unlock(io);
    // Verify ZERO stray/double-settlement events arrived for op3!
    try testReactorFullTurnBarrier(ep_st);
    {
        var evs: [8]endpoint.EndpointEvent = undefined;
        try std.testing.expectEqual(@as(usize, 0), h1.drainEvents(&evs).count);
    }

    // 3. Sustained control write stall -> independent `ctrl_tx_stall_deadline_ns` (140ms) fires,
    //    tears down gen 1, settles active sync with ConnectionLost, and reconnects cleanly to gen 2!
    try std.testing.expect(try runCtrlAction(ep_st, rs, .freeze_and_ping));
    const op4_stall = try h1.submitSyncRelayContacts(4, &.{}, .{ .timeout_ms = 5000 });
    const r4_stall = try wc.awaitOp(&h1, op4_stall, 3000);
    try std.testing.expectEqual(@as(anyerror, error.ConnectionLost), r4_stall.err);

    // Wait via HostWaker for automatic reconnect to generation 2 (starting empty with reused lease_id=10!).
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
        var evs: [8]endpoint.EndpointEvent = undefined;
        while (true) {
            const st = h1.relayStatus().?;
            if (st.phase == .online and st.generation >= 2) break;
            _ = h1.drainEvents(&evs);
            try wc.waitUntil(&h1, dl);
        }
    }
    const gen2_mc = h1.relayStatus().?.managed_contacts.?;
    try std.testing.expectEqual(@as(u64, 2), gen2_mc.listener_generation);
    try std.testing.expectEqual(@as(u64, 0), gen2_mc.applied_revision);
    try std.testing.expect(!gen2_mc.isSynchronized());

    h1.shutdown();
    const snap = h1.budgetSnapshot();
    try std.testing.expectEqual(@as(usize, 0), snap.active_connections);
    try std.testing.expectEqual(@as(usize, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
    try std.testing.expectEqual(@as(usize, 0), snap.active_workers);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
    srv.stop.store(true, .release);
    srv.hold_ack.store(false, .release);
    try testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{&srv.release_ack});
    try srv.release_ack.check();
}

test "F1 async submitAttachRelayHost/Dialer M2 non-blocking, cancel-vs-slow-handshake retry, adoption race, and shutdown exact-once" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const relay_ws = @import("../transport/ws.zig");
    const relay_control = @import("../transport/relay_control.zig");
    const async_api = @import("async_api.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const pkey = c.EVP_PKEY_Q_keygen(null, null, "ED25519") orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    _ = c.X509_set_version(cert, 2);
    _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600);
    _ = c.X509_set_pubkey(cert, pkey);
    const subj = c.X509_get_subject_name(cert);
    _ = c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0);
    _ = c.X509_set_issuer_name(cert, subj);
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, val.ptr) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca_f1_m2.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca_f1_m2.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    const WakeGate = struct {
        io: std.Io,
        count: std.atomic.Value(u32) = .init(0),
        ev: std.Io.Event = .unset,

        fn wake(ctx: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.count.fetchAdd(1, .acq_rel);
            self.ev.set(self.io);
        }

        fn waitUntil(self: *@This(), ep: *Endpoint, dl_ns: i96) !void {
            self.ev.reset();
            if (!ep.rearmHostWaker()) return;
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= dl_ns) return error.DeadlineExceeded;
            const rem_ns: u64 = @intCast(dl_ns - now);
            self.ev.waitTimeout(self.io, .{ .duration = .{ .raw = .fromNanoseconds(rem_ns), .clock = .awake } }) catch |err| switch (err) {
                error.Timeout => return error.DeadlineExceeded,
                error.Canceled => return error.Canceled,
            };
        }
    };

    const awaitOp = struct {
        fn f(ep: *Endpoint, gate: *WakeGate, op_id: endpoint.OpId, timeout_ms: u32) !endpoint.OpResult {
            const dl = std.Io.Clock.awake.now(gate.io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
            var evs: [16]endpoint.EndpointEvent = undefined;
            while (true) {
                const dr = ep.drainEvents(&evs);
                for (evs[0..dr.count]) |ev| switch (ev) {
                    .op_completed => |done| if (done.op_id.eql(op_id)) return done.result,
                };
                if (dr.has_more) continue;
                try gate.waitUntil(ep, dl);
            }
        }
    }.f;

    // 4 consecutive single-writer Reactor command barriers guarantee at least one complete
    // Reactor turn (pre/post `stepRelayRecoveryOnReactor`, `stepRelayControlOnReactor`,
    // `stepRelayIngressOnReactor`, QUIC step, `async_api.stepOnReactor`, `flushRelayEgressOnReactor`)
    // executed strictly AFTER this call began, regardless of whether barrier #1 landed in
    // `drained_pre` or `drained_post`.
    const reactorFullTurnBarrier = struct {
        fn noop(_: *cmd.CmdNode) void {}
        fn f(st: *EndpointState) !void {
            for (0..4) |_| {
                var node: cmd.CmdNode = .{ .exec = noop };
                if (!st.submitReactorCmd(&node)) return error.ReactorStopped;
            }
        }
    }.f;

    const MockWs = struct {
        fn tlsWriteAll(ssl: *c.SSL, data: []const u8) bool {
            var off: usize = 0;
            while (off < data.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl, data.ptr + off, data.len - off, &nw) != 1 or nw == 0) return false;
                off += nw;
            }
            return true;
        }
        fn sendWsBinary(ssl: *c.SSL, payload: []const u8) bool {
            var hdr: [4]u8 = undefined;
            var hlen: usize = 2;
            hdr[0] = 0x80 | @as(u8, relay_ws.opcode_binary);
            if (payload.len < 126) {
                hdr[1] = @intCast(payload.len);
            } else {
                hdr[1] = 126;
                std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
                hlen = 4;
            }
            return tlsWriteAll(ssl, hdr[0..hlen]) and tlsWriteAll(ssl, payload);
        }
        fn acceptWs(
            ts: *std.Io.net.Server,
            my_io: std.Io,
            ctx: *c.SSL_CTX,
            proto: []const u8,
            ctl: *TestServerAbortCtl,
            slot: usize,
        ) ?struct { conn: std.Io.net.Stream, ssl: *c.SSL } {
            const conn = ts.accept(my_io) catch return null;
            if (!ctl.register(slot, conn)) {
                conn.close(my_io);
                return null;
            }
            var keep_stream = false;
            defer if (!keep_stream) ctl.unregisterAndClose(slot, &conn);
            const ssl = c.SSL_new(ctx) orelse return null;
            var keep_ssl = false;
            defer if (!keep_ssl) c.SSL_free(ssl);
            const fd: c_int = if (@import("builtin").os.tag == .windows) @intCast(@intFromPtr(conn.socket.handle)) else conn.socket.handle;
            if (c.SSL_set_fd(ssl, fd) != 1 or c.SSL_accept(ssl) != 1) return null;
            var req: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return null;
                req_len += r;
            }
            var ws_key: []const u8 = "";
            var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
            while (lines.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                    ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                    break;
                }
            }
            const accept_key = relay_ws.computeAcceptKey(ws_key);
            var resp_buf: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&resp_buf);
            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: {s}\r\n\r\n",
                .{ accept_key, proto },
            ) catch return null;
            if (!tlsWriteAll(ssl, w.buffered())) return null;
            keep_ssl = true;
            keep_stream = true;
            return .{ .conn = conn, .ssl = ssl };
        }
    };

    const host_id = try Identity.fromSeed(@splat(0xe5));
    const peer_a = (try Identity.fromSeed(@splat(0xe6))).peerId();

    // -----------------------------------------------------------------------
    // 1. M2 Non-Blocking Host Submission: Lock-held `Busy` + unlock wake +
    //    capacity saturation `CapacityUnavailable` + zero partial state!
    // -----------------------------------------------------------------------
    {
        var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true },
        });
        defer {
            ep.shutdown();
            ep.deinit();
        }
        var wc = WakeGate{ .io = io };
        try ep.setHostWaker(.{ .ctx = &wc, .wake_fn = WakeGate.wake });
        const st = ep.state.?;
        const as = st.async_state_atomic.load(.acquire).?;
        const relay_client = @import("../transport/relay_client.zig");
        const dummy_cfg = relay_client.Config{
            .address = .{ .ip4 = .loopback(1) },
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .timeout_ms = 500,
        };

        // 1d. Hold `st.client_init_mutex` BEFORE Reactor starts on a fresh Endpoint ->
        //     `submitAttachRelayHost` / `submitAttachRelayDialer` MUST return `error.Busy`
        //     immediately (< 20ms) with zero partial state!
        {
            var ep_pre = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
                .identity = host_id,
                .path_policy = .{ .allow_direct = false, .allow_relay = true },
            });
            defer {
                ep_pre.shutdown();
                ep_pre.deinit();
            }
            const pre_st = ep_pre.state.?;
            var held: std.Io.Event = .unset;
            var release_gate = TestBoundedRelease{ .io = io };
            var grp: std.Io.Group = .init;
            try grp.concurrent(io, struct {
                fn run(s: *EndpointState, my_io: std.Io, h: *std.Io.Event, r: *TestBoundedRelease) void {
                    s.client_init_mutex.lockUncancelable(my_io);
                    defer s.client_init_mutex.unlock(my_io);
                    h.set(my_io);
                    _ = r.waitRelease(4);
                }
            }.run, .{ pre_st, io, &held, &release_gate });
            defer {
                release_gate.release();
                grp.await(io) catch {};
            }
            try held.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });

            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            try std.testing.expectError(error.Busy, ep_pre.submitAttachRelayHost(dummy_cfg));
            try std.testing.expectError(error.Busy, ep_pre.submitAttachRelayDialer(dummy_cfg, peer_a));
            const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
            try std.testing.expect(elapsed_ms < 20);
            try std.testing.expect(pre_st.relay_session == null);
            release_gate.release();
            try grp.await(io);
            try release_gate.check();
        }

        // 1a. Hold `as.inbox_mu` on another thread -> BOTH host & dialer submit MUST return
        //     `error.Busy` immediately (< 20ms), arm unlock wake, and leave ZERO partial state!
        {
            var held: std.Io.Event = .unset;
            var release_gate = TestBoundedRelease{ .io = io };
            var grp: std.Io.Group = .init;
            try grp.concurrent(io, struct {
                fn run(a: *async_api.AsyncState, my_io: std.Io, h: *std.Io.Event, r: *TestBoundedRelease) void {
                    a.inbox_mu.lockUncancelable(my_io);
                    defer a.inbox_mu.unlock(my_io);
                    h.set(my_io);
                    _ = r.waitRelease(4);
                }
            }.run, .{ as, io, &held, &release_gate });
            defer {
                release_gate.release();
                grp.await(io) catch {};
            }
            try held.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });

            const before_wake = wc.count.load(.acquire);
            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            try std.testing.expectError(error.Busy, ep.submitAttachRelayHost(dummy_cfg));
            try std.testing.expectError(error.Busy, ep.submitAttachRelayDialer(dummy_cfg, peer_a));
            const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
            try std.testing.expect(elapsed_ms < 20);
            try std.testing.expect(st.relay_session == null);

            release_gate.release();
            try grp.await(io);
            try release_gate.check();
            try std.testing.expect(wc.count.load(.acquire) > before_wake);
        }

        // 1b. Hold `st.mutex` -> `submitAttachRelayDialer` MUST return `error.Busy` immediately!
        {
            var held: std.Io.Event = .unset;
            var release_gate = TestBoundedRelease{ .io = io };
            var grp: std.Io.Group = .init;
            try grp.concurrent(io, struct {
                fn run(s: *EndpointState, my_io: std.Io, h: *std.Io.Event, r: *TestBoundedRelease) void {
                    s.mutex.lockUncancelable(my_io);
                    defer s.mutex.unlock(my_io);
                    h.set(my_io);
                    _ = r.waitRelease(4);
                }
            }.run, .{ st, io, &held, &release_gate });
            defer {
                release_gate.release();
                grp.await(io) catch {};
            }
            try held.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });

            const before_wake = wc.count.load(.acquire);
            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            try std.testing.expectError(error.Busy, ep.submitAttachRelayDialer(dummy_cfg, peer_a));
            const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
            try std.testing.expect(elapsed_ms < 20);
            try std.testing.expect(st.relay_session == null);

            release_gate.release();
            try grp.await(io);
            try release_gate.check();
            try std.testing.expect(wc.count.load(.acquire) > before_wake);
        }

        // 1c. Saturate all ordinary op slots -> `submitAttachRelayHost` & `submitAttachRelayDialer`
        //     return `error.CapacityUnavailable` with zero partial state and arm capacity-return wake!
        {
            as.test_pause_step.store(true, .release);
            defer as.test_pause_step.store(false, .release);

            var filled: [512]endpoint.OpId = undefined;
            var filled_n: usize = 0;
            while (filled_n < filled.len) {
                const op = ep.submitSyncRelayContacts(1, &.{}, .{ .timeout_ms = 5000 }) catch |err| switch (err) {
                    error.CapacityUnavailable => break,
                    else => return err,
                };
                filled[filled_n] = op;
                filled_n += 1;
            }
            try std.testing.expect(filled_n > 0);
            const before_wake = wc.count.load(.acquire);
            try std.testing.expectError(error.CapacityUnavailable, ep.submitAttachRelayHost(dummy_cfg));
            try std.testing.expectError(error.CapacityUnavailable, ep.submitAttachRelayDialer(dummy_cfg, peer_a));
            try std.testing.expect(st.relay_session == null);

            // Cancel all filled ops and unpause Reactor -> capacity wake fires & drains cleanly via HostWaker!
            for (filled[0..filled_n]) |op| ep.cancelOp(op);
            as.test_pause_step.store(false, .release);
            st.reactor_wake.signal();
            var drained: usize = 0;
            var evs: [32]endpoint.EndpointEvent = undefined;
            const dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
            while (drained < filled_n) {
                const dr = ep.drainEvents(&evs);
                drained += dr.count;
                if (drained >= filled_n) break;
                if (dr.has_more) continue;
                try wc.waitUntil(&ep, dl);
            }
            try std.testing.expectEqual(filled_n, drained);
            try std.testing.expect(wc.count.load(.acquire) > before_wake);
        }
    }

    // -----------------------------------------------------------------------
    // 2. Slow-handshake cancel wins -> ZERO late mount, ZERO residual state,
    //    IMMEDIATE retry on the EXACT SAME Endpoint succeeds, AND post-adoption
    //    cancel delivers ONLY success!
    // -----------------------------------------------------------------------
    var slow_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer slow_srv.deinit(io);
    const slow_addr = slow_srv.socket.address;
    var slow_accepted: std.Io.Event = .unset;
    var slow_release = TestBoundedRelease{ .io = io };
    var slow_ctl: TestServerAbortCtl = .{ .io = io };
    var slow_grp: std.Io.Group = .init;
    try slow_grp.concurrent(io, struct {
        fn run(ts: *std.Io.net.Server, my_io: std.Io, ctl: *TestServerAbortCtl, acc: *std.Io.Event, rel: *TestBoundedRelease) void {
            defer ctl.worker_done.set(my_io);
            const conn = ts.accept(my_io) catch return;
            if (!ctl.register(0, conn)) {
                conn.close(my_io);
                return;
            }
            defer ctl.unregisterAndClose(0, &conn);
            acc.set(my_io);
            _ = rel.waitRelease(10);
        }
    }.run, .{ &slow_srv, io, &slow_ctl, &slow_accepted, &slow_release });
    defer {
        testAbortServerAndJoin(io, &slow_ctl, &slow_grp, &slow_srv, &[_]*TestBoundedRelease{&slow_release}) catch |e| {
            std.debug.print("F1 slow_srv cleanup failed: {s}\n", .{@errorName(e)});
        };
    }

    // Good local managed TLS/WS server for immediate same-Endpoint retry.
    var good_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer good_srv.deinit(io);
    const good_addr = good_srv.socket.address;
    var good_stop = TestBoundedRelease{ .io = io };
    var good_ctl: TestServerAbortCtl = .{ .io = io };
    var good_grp: std.Io.Group = .init;
    try good_grp.concurrent(io, struct {
        fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX, ctl: *TestServerAbortCtl, stop_ev: *TestBoundedRelease) void {
            defer ctl.worker_done.set(my_io);
            const ctrl = MockWs.acceptWs(ts, my_io, ctx, relay_control.control_subprotocol, ctl, 0) orelse return;
            defer {
                _ = c.SSL_shutdown(ctrl.ssl);
                c.SSL_free(ctrl.ssl);
                ctl.unregisterAndClose(0, &ctrl.conn);
            }
            var hbuf: [relay_control.hello_frame_bytes]u8 = undefined;
            const hello = relay_control.encodeHello(&hbuf, .{
                .flags = relay_control.cap_required_f1,
                .max_contacts = 8,
                .binding_nonce = @splat(0x77),
            }) catch return;
            if (!MockWs.sendWsBinary(ctrl.ssl, hello)) return;

            const data = MockWs.acceptWs(ts, my_io, ctx, relay_ws.subprotocol, ctl, 1) orelse return;
            defer {
                _ = c.SSL_shutdown(data.ssl);
                c.SSL_free(data.ssl);
                ctl.unregisterAndClose(1, &data.conn);
            }
            var rbuf: [9]u8 = undefined;
            rbuf[0] = relay_ws.frame_registered;
            std.mem.writeInt(u64, rbuf[1..9], 0, .big);
            if (!MockWs.sendWsBinary(data.ssl, &rbuf)) return;

            var bbuf: [relay_control.bound_frame_bytes]u8 = undefined;
            const bound = relay_control.encodeBound(&bbuf, 55) catch return;
            if (!MockWs.sendWsBinary(ctrl.ssl, bound)) return;

            _ = stop_ev.waitRelease(10);
        }
    }.run, .{ &good_srv, io, sctx, &good_ctl, &good_stop });
    defer {
        testAbortServerAndJoin(io, &good_ctl, &good_grp, &good_srv, &[_]*TestBoundedRelease{&good_stop}) catch |e| {
            std.debug.print("F1 good_srv cleanup failed: {s}\n", .{@errorName(e)});
        };
    }

    {
        var worker_done_2a: std.Io.Event = .unset;
        var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true },
        });
        defer {
            ep.shutdown();
            ep.deinit();
        }
        var wc = WakeGate{ .io = io };
        try ep.setHostWaker(.{ .ctx = &wc, .wake_fn = WakeGate.wake });
        const st = ep.state.?;
        const base_workers = ep.budgetSnapshot().active_workers;
        st.test_relay_init_worker_done_ev = &worker_done_2a;

        // 2a. Start slow attach -> wait (bounded) until TCP accepted -> cancelOp(op1)!
        const op1 = try ep.submitAttachRelayHost(.{
            .address = slow_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .timeout_ms = 5000,
        });
        try slow_accepted.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        ep.cancelOp(op1);
        const r1 = try awaitOp(&ep, &wc, op1, 2000);
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(r1));
        try std.testing.expectEqual(@as(anyerror, error.Canceled), r1.err);
        // Zero residual relay_session immediately after cancel settles!
        try std.testing.expect(ep.relayStatus() == null);
        // Unblock slow server, wait causally for the canceled worker to finish unwinding
        // (budget released + session freed), then step a full Reactor turn to prove ZERO late mount!
        slow_release.release();
        try worker_done_2a.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        try reactorFullTurnBarrier(st);
        var evs_2a: [8]endpoint.EndpointEvent = undefined;
        try std.testing.expectEqual(@as(usize, 0), ep.drainEvents(&evs_2a).count);
        try std.testing.expect(ep.relayStatus() == null);
        const snap_2a = ep.budgetSnapshot();
        try std.testing.expectEqual(base_workers, snap_2a.active_workers);
        try std.testing.expectEqual(@as(usize, 0), snap_2a.active_timers);
        st.test_relay_init_worker_done_ev = null;

        // 2b. Immediate retry on the EXACT SAME Endpoint succeeds cleanly!
        const op2 = try ep.submitAttachRelayHost(.{
            .address = good_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .timeout_ms = 3000,
        });
        const r2 = try awaitOp(&ep, &wc, op2, 3000);
        try std.testing.expect(r2 == .relay_host_attached);
        try std.testing.expectEqual(@as(u64, 1), ep.relayStatus().?.generation);

        // 2c. Late cancelOp(op2) AFTER adoption published MUST be a pure no-op (no Canceled, no teardown)!
        //     Full Reactor turn barrier proves the cancel inbox and relay loops processed it cleanly.
        ep.cancelOp(op2);
        try reactorFullTurnBarrier(st);
        var evs: [8]endpoint.EndpointEvent = undefined;
        try std.testing.expectEqual(@as(usize, 0), ep.drainEvents(&evs).count);
        try std.testing.expectEqual(.online, ep.relayStatus().?.phase);
        try std.testing.expectEqual(@as(u64, 1), ep.relayStatus().?.generation);

        // 2e-A. Pre-adoption cancel — Order A (Reactor cancel wins `client_init_mutex` BEFORE worker
        //       receives `0x11 CTRL_BOUND` and enters `client_init_mutex`):
        //       cancel settles `Canceled` immediately, then `CTRL_BOUND` arrives at the already-canceled
        //       worker which MUST unwind cleanly with ZERO late mount, ZERO stray events, ZERO leaks!
        {
            var race_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
            defer race_srv.deinit(io);
            const race_addr = race_srv.socket.address;
            var ready_to_bind: std.Io.Event = .unset;
            var release_bound = TestBoundedRelease{ .io = io };
            var bound_sent: std.Io.Event = .unset;
            var race_stop_ev = TestBoundedRelease{ .io = io };
            var race_stop = std.atomic.Value(bool).init(false);
            var race_ctl: TestServerAbortCtl = .{ .io = io };
            var race_grp: std.Io.Group = .init;
            try race_grp.concurrent(io, struct {
                fn run(
                    ts: *std.Io.net.Server,
                    my_io: std.Io,
                    ctx: *c.SSL_CTX,
                    ctl: *TestServerAbortCtl,
                    ready_ev: *std.Io.Event,
                    release_ev: *TestBoundedRelease,
                    sent_ev: *std.Io.Event,
                    stop_ev: *TestBoundedRelease,
                    stop: *std.atomic.Value(bool),
                ) void {
                    defer ctl.worker_done.set(my_io);
                    const ctrl = MockWs.acceptWs(ts, my_io, ctx, relay_control.control_subprotocol, ctl, 0) orelse return;
                    defer {
                        _ = c.SSL_shutdown(ctrl.ssl);
                        c.SSL_free(ctrl.ssl);
                        ctl.unregisterAndClose(0, &ctrl.conn);
                    }
                    var hbuf: [relay_control.hello_frame_bytes]u8 = undefined;
                    const hello = relay_control.encodeHello(&hbuf, .{
                        .flags = relay_control.cap_required_f1,
                        .max_contacts = 8,
                        .binding_nonce = @splat(0x88),
                    }) catch return;
                    if (!MockWs.sendWsBinary(ctrl.ssl, hello)) return;

                    const data = MockWs.acceptWs(ts, my_io, ctx, relay_ws.subprotocol, ctl, 1) orelse return;
                    defer {
                        _ = c.SSL_shutdown(data.ssl);
                        c.SSL_free(data.ssl);
                        ctl.unregisterAndClose(1, &data.conn);
                    }
                    var rbuf: [9]u8 = undefined;
                    rbuf[0] = relay_ws.frame_registered;
                    std.mem.writeInt(u64, rbuf[1..9], 0, .big);
                    if (!MockWs.sendWsBinary(data.ssl, &rbuf)) return;

                    // Pause deterministically BEFORE sending `0x11 CTRL_BOUND` so Reactor cancel
                    // runs and settles while the worker is parked in `waitForControlBound`.
                    ready_ev.set(my_io);
                    if (!release_ev.waitRelease(10)) return;
                    if (stop.load(.acquire)) return;

                    var bbuf: [relay_control.bound_frame_bytes]u8 = undefined;
                    const bound = relay_control.encodeBound(&bbuf, 99) catch return;
                    if (!MockWs.sendWsBinary(ctrl.ssl, bound)) return;
                    sent_ev.set(my_io);

                    _ = stop_ev.waitRelease(10);
                }
            }.run, .{ &race_srv, io, sctx, &race_ctl, &ready_to_bind, &release_bound, &bound_sent, &race_stop_ev, &race_stop });
            defer {
                race_stop.store(true, .release);
                testAbortServerAndJoin(io, &race_ctl, &race_grp, &race_srv, &[_]*TestBoundedRelease{ &release_bound, &race_stop_ev }) catch |e| {
                    std.debug.print("F1 race_srv cleanup failed: {s}\n", .{@errorName(e)});
                };
            }

            var worker_done_a: std.Io.Event = .unset;
            var ep_race = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
                .identity = host_id,
                .path_policy = .{ .allow_direct = false, .allow_relay = true },
            });
            defer {
                ep_race.shutdown();
                ep_race.deinit();
            }
            var wc_r = WakeGate{ .io = io };
            try ep_race.setHostWaker(.{ .ctx = &wc_r, .wake_fn = WakeGate.wake });
            const st_r = ep_race.state.?;
            const base_workers_a = ep_race.budgetSnapshot().active_workers;
            st_r.test_relay_init_worker_done_ev = &worker_done_a;

            const op_r = try ep_race.submitAttachRelayHost(.{
                .address = race_addr,
                .server_name = "localhost",
                .ca_file = ca_path_z,
                .timeout_ms = 3000,
            });
            // Wait (bounded) until mock sent `0x01 REGISTERED` and paused BEFORE `0x11 CTRL_BOUND`.
            try ready_to_bind.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
            // Cancel BEFORE releasing `CTRL_BOUND` so Reactor deterministically wins `client_init_mutex`
            // and settles `op_r` with `Canceled` first.
            ep_race.cancelOp(op_r);
            const r_res = try awaitOp(&ep_race, &wc_r, op_r, 3000);
            try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(r_res));
            try std.testing.expectEqual(@as(anyerror, error.Canceled), r_res.err);

            // Now deliver `0x11 CTRL_BOUND` to the already-canceled worker and wait causally for
            // worker exit + full Reactor turn to prove ZERO late mount and ZERO stray events!
            release_bound.release();
            try bound_sent.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
            try worker_done_a.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
            try reactorFullTurnBarrier(st_r);

            try std.testing.expect(ep_race.relayStatus() == null);
            var evs_r: [8]endpoint.EndpointEvent = undefined;
            try std.testing.expectEqual(@as(usize, 0), ep_race.drainEvents(&evs_r).count);
            try std.testing.expectEqual(base_workers_a, ep_race.budgetSnapshot().active_workers);
            try std.testing.expectEqual(@as(usize, 0), ep_race.budgetSnapshot().active_timers);
            ep_race.shutdown();
            const snap_r = ep_race.budgetSnapshot();
            try std.testing.expectEqual(@as(usize, 0), snap_r.active_workers);
            try std.testing.expectEqual(@as(usize, 0), snap_r.active_timers);
            race_stop.store(true, .release);
            try testAbortServerAndJoin(io, &race_ctl, &race_grp, &race_srv, &[_]*TestBoundedRelease{ &release_bound, &race_stop_ev });
            try release_bound.check();
            try race_stop_ev.check();
        }

        // 2e-B. Pre-adoption cancel — Order B (Worker wins `client_init_mutex`, publishes
        //       `pending_result = .succeeded` & exits BEFORE Reactor processes cancel / adopts):
        //       `test_before_relay_adopt_fn` deterministically pauses Reactor after popping `.succeeded`
        //       and strictly before adoption; cancel MUST abort adoption, close control+data sockets,
        //       free session/reg, and settle exact-once `Canceled` with ZERO late mount!
        {
            var race_b_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
            defer race_b_srv.deinit(io);
            const race_b_addr = race_b_srv.socket.address;
            var race_b_stop = TestBoundedRelease{ .io = io };
            var race_b_ctl: TestServerAbortCtl = .{ .io = io };
            var race_b_grp: std.Io.Group = .init;
            try race_b_grp.concurrent(io, struct {
                fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX, ctl: *TestServerAbortCtl, stop_ev: *TestBoundedRelease) void {
                    defer ctl.worker_done.set(my_io);
                    const ctrl = MockWs.acceptWs(ts, my_io, ctx, relay_control.control_subprotocol, ctl, 0) orelse return;
                    defer {
                        _ = c.SSL_shutdown(ctrl.ssl);
                        c.SSL_free(ctrl.ssl);
                        ctl.unregisterAndClose(0, &ctrl.conn);
                    }
                    var hbuf: [relay_control.hello_frame_bytes]u8 = undefined;
                    const hello = relay_control.encodeHello(&hbuf, .{
                        .flags = relay_control.cap_required_f1,
                        .max_contacts = 8,
                        .binding_nonce = @splat(0x89),
                    }) catch return;
                    if (!MockWs.sendWsBinary(ctrl.ssl, hello)) return;

                    const data = MockWs.acceptWs(ts, my_io, ctx, relay_ws.subprotocol, ctl, 1) orelse return;
                    defer {
                        _ = c.SSL_shutdown(data.ssl);
                        c.SSL_free(data.ssl);
                        ctl.unregisterAndClose(1, &data.conn);
                    }
                    var rbuf: [9]u8 = undefined;
                    rbuf[0] = relay_ws.frame_registered;
                    std.mem.writeInt(u64, rbuf[1..9], 0, .big);
                    if (!MockWs.sendWsBinary(data.ssl, &rbuf)) return;

                    var bbuf: [relay_control.bound_frame_bytes]u8 = undefined;
                    const bound = relay_control.encodeBound(&bbuf, 100) catch return;
                    if (!MockWs.sendWsBinary(ctrl.ssl, bound)) return;

                    _ = stop_ev.waitRelease(10);
                }
            }.run, .{ &race_b_srv, io, sctx, &race_b_ctl, &race_b_stop });
            defer {
                testAbortServerAndJoin(io, &race_b_ctl, &race_b_grp, &race_b_srv, &[_]*TestBoundedRelease{&race_b_stop}) catch |e| {
                    std.debug.print("F1 race_b_srv cleanup failed: {s}\n", .{@errorName(e)});
                };
            }

            const BeforeAdoptGate = struct {
                io: std.Io,
                entered: std.Io.Event = .unset,
                release: TestBoundedRelease,
                fn hook(ctx: ?*anyopaque, is_initial: bool) void {
                    const self: *@This() = @ptrCast(@alignCast(ctx.?));
                    if (!is_initial) return;
                    self.entered.set(self.io);
                    _ = self.release.waitRelease(4);
                }
            };
            var worker_done_b: std.Io.Event = .unset;
            var adopt_gate = BeforeAdoptGate{ .io = io, .release = .{ .io = io } };
            var ep_race_b = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
                .identity = host_id,
                .path_policy = .{ .allow_direct = false, .allow_relay = true },
            });
            defer {
                ep_race_b.shutdown();
                ep_race_b.deinit();
            }
            // LIFO defer: unblocks Reactor BEFORE `ep_race_b.shutdown()` joins it on any error path.
            defer adopt_gate.release.release();
            var wc_rb = WakeGate{ .io = io };
            try ep_race_b.setHostWaker(.{ .ctx = &wc_rb, .wake_fn = WakeGate.wake });
            const st_rb = ep_race_b.state.?;
            const base_workers_b = ep_race_b.budgetSnapshot().active_workers;
            st_rb.test_relay_init_worker_done_ev = &worker_done_b;
            st_rb.test_before_relay_adopt_fn = BeforeAdoptGate.hook;
            st_rb.test_before_relay_adopt_ctx = &adopt_gate;

            const op_rb = try ep_race_b.submitAttachRelayHost(.{
                .address = race_b_addr,
                .server_name = "localhost",
                .ca_file = ca_path_z,
                .timeout_ms = 3000,
            });
            // Causal proof of Order B: Worker ALREADY won `client_init_mutex`, published `.succeeded`,
            // and exited; Reactor popped `.succeeded` and is paused strictly BEFORE adoption!
            try adopt_gate.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
            try worker_done_b.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
            ep_race_b.cancelOp(op_rb);
            adopt_gate.release.release();

            const rb_res = try awaitOp(&ep_race_b, &wc_rb, op_rb, 3000);
            try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(rb_res));
            try std.testing.expectEqual(@as(anyerror, error.Canceled), rb_res.err);
            try reactorFullTurnBarrier(st_rb);
            try adopt_gate.release.check();

            try std.testing.expect(ep_race_b.relayStatus() == null);
            var evs_rb: [8]endpoint.EndpointEvent = undefined;
            try std.testing.expectEqual(@as(usize, 0), ep_race_b.drainEvents(&evs_rb).count);
            try std.testing.expectEqual(base_workers_b, ep_race_b.budgetSnapshot().active_workers);
            try std.testing.expectEqual(@as(usize, 0), ep_race_b.budgetSnapshot().active_timers);
            ep_race_b.shutdown();
            const snap_rb = ep_race_b.budgetSnapshot();
            try std.testing.expectEqual(@as(usize, 0), snap_rb.active_workers);
            try std.testing.expectEqual(@as(usize, 0), snap_rb.active_timers);
            try testAbortServerAndJoin(io, &race_b_ctl, &race_b_grp, &race_b_srv, &[_]*TestBoundedRelease{&race_b_stop});
            try race_b_stop.check();
        }

        // 2d. Non-blocking submitShutdown settles cleanly with zero leaks!
        const sd_op = try ep.submitShutdown();
        const sd_res = try awaitOp(&ep, &wc, sd_op, 3000);
        try std.testing.expect(sd_res == .shutdown_complete);
        ep.shutdown();
        const snap = ep.budgetSnapshot();
        try std.testing.expectEqual(@as(usize, 0), snap.active_connections);
        try std.testing.expectEqual(@as(usize, 0), snap.active_streams);
        try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
        try std.testing.expectEqual(@as(usize, 0), snap.active_workers);
        try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
    }
    try testAbortServerAndJoin(io, &good_ctl, &good_grp, &good_srv, &[_]*TestBoundedRelease{&good_stop});
    try good_stop.check();
    try testAbortServerAndJoin(io, &slow_ctl, &slow_grp, &slow_srv, &[_]*TestBoundedRelease{&slow_release});
    try slow_release.check();

    // -----------------------------------------------------------------------
    // 3. Shutdown during slow sync AND slow async attach -> EXACT-ONCE
    //    `error.EndpointClosed` settlement and ZERO leaked workers/timers!
    // -----------------------------------------------------------------------
    var stall2 = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer stall2.deinit(io);
    const stall2_addr = stall2.socket.address;
    var stall2_acc1: std.Io.Event = .unset;
    var stall2_acc2: std.Io.Event = .unset;
    var stall2_rel = TestBoundedRelease{ .io = io };
    var stall2_ctl: TestServerAbortCtl = .{ .io = io };
    var stall2_grp: std.Io.Group = .init;
    try stall2_grp.concurrent(io, struct {
        fn run(ts: *std.Io.net.Server, my_io: std.Io, ctl: *TestServerAbortCtl, a1: *std.Io.Event, a2: *std.Io.Event, rel: *TestBoundedRelease) void {
            defer ctl.worker_done.set(my_io);
            const c1 = ts.accept(my_io) catch return;
            if (!ctl.register(0, c1)) {
                c1.close(my_io);
                return;
            }
            defer ctl.unregisterAndClose(0, &c1);
            a1.set(my_io);
            const c2 = ts.accept(my_io) catch {
                _ = rel.waitRelease(10);
                return;
            };
            if (!ctl.register(1, c2)) {
                c2.close(my_io);
                return;
            }
            defer ctl.unregisterAndClose(1, &c2);
            a2.set(my_io);
            _ = rel.waitRelease(10);
        }
    }.run, .{ &stall2, io, &stall2_ctl, &stall2_acc1, &stall2_acc2, &stall2_rel });
    defer {
        testAbortServerAndJoin(io, &stall2_ctl, &stall2_grp, &stall2, &[_]*TestBoundedRelease{&stall2_rel}) catch |e| {
            std.debug.print("F1 stall2 cleanup failed: {s}\n", .{@errorName(e)});
        };
    }

    // 3a. Sync `attachRelayHost` interrupted by concurrent `shutdown()`.
    {
        var ep_sync = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true },
        });
        defer ep_sync.deinit();

        var sync_err: ?anyerror = null;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(ep: *Endpoint, addr: std.Io.net.IpAddress, ca: [:0]const u8, out_err: *?anyerror) void {
                if (ep.attachRelayHost(.{
                    .address = addr,
                    .server_name = "localhost",
                    .ca_file = ca,
                    .timeout_ms = 5000,
                })) |_| {
                    out_err.* = null;
                } else |e| {
                    out_err.* = e;
                }
            }
        }.run, .{ &ep_sync, stall2_addr, ca_path_z, &sync_err });
        defer {
            ep_sync.shutdown();
            g.await(io) catch {};
        }

        try stall2_acc1.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        ep_sync.shutdown();
        g.await(io) catch {};
        try std.testing.expectEqual(@as(?anyerror, error.EndpointClosed), sync_err);
        const snap = ep_sync.budgetSnapshot();
        try std.testing.expectEqual(@as(usize, 0), snap.active_workers);
        try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
    }

    // 3b. Async `submitAttachRelayHost` interrupted by `submitShutdown()` -> EXACT-ONCE settlement!
    {
        var worker_done_3b: std.Io.Event = .unset;
        var ep_async = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true },
        });
        defer {
            ep_async.shutdown();
            ep_async.deinit();
        }
        var wc_3b = WakeGate{ .io = io };
        try ep_async.setHostWaker(.{ .ctx = &wc_3b, .wake_fn = WakeGate.wake });
        ep_async.state.?.test_relay_init_worker_done_ev = &worker_done_3b;

        const op_a = try ep_async.submitAttachRelayHost(.{
            .address = stall2_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .timeout_ms = 5000,
        });
        try stall2_acc2.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        const sd_op = try ep_async.submitShutdown();

        var op_a_count: usize = 0;
        var op_a_err: ?anyerror = null;
        var sd_count: usize = 0;
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
        var evs: [16]endpoint.EndpointEvent = undefined;
        while (op_a_count == 0 or sd_count == 0) {
            const dr = ep_async.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| switch (ev) {
                .op_completed => |done| {
                    if (done.op_id.eql(op_a)) {
                        op_a_count += 1;
                        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(done.result));
                        op_a_err = done.result.err;
                    } else if (done.op_id.eql(sd_op)) {
                        sd_count += 1;
                        try std.testing.expect(done.result == .shutdown_complete);
                    }
                },
            };
            if (op_a_count > 0 and sd_count > 0) break;
            if (dr.has_more) continue;
            try wc_3b.waitUntil(&ep_async, dl);
        }
        try std.testing.expectEqual(@as(usize, 1), op_a_count);
        try std.testing.expectEqual(@as(?anyerror, error.EndpointClosed), op_a_err);
        try std.testing.expectEqual(@as(usize, 1), sd_count);
        // Causal proof of full teardown: worker joined before `.shutdown_complete`, and
        // idempotent `ep_async.shutdown()` joins `reactor_group` so no producer remains alive!
        try worker_done_3b.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        ep_async.shutdown();
        try std.testing.expectEqual(@as(usize, 0), ep_async.drainEvents(&evs).count);
        const snap = ep_async.budgetSnapshot();
        try std.testing.expectEqual(@as(usize, 0), snap.active_workers);
        try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
    }
    try testAbortServerAndJoin(io, &stall2_ctl, &stall2_grp, &stall2, &[_]*TestBoundedRelease{&stall2_rel});
    try stall2_rel.check();
}

test "F1 race 1: pending_ctrl_tx canceled before same-turn POLLOUT and under async lane backlog never transmits" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const relay_ws = @import("../transport/ws.zig");
    const relay_control = @import("../transport/relay_control.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const pkey = c.EVP_PKEY_Q_keygen(null, null, "ED25519") orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    _ = c.X509_set_version(cert, 2);
    _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600);
    _ = c.X509_set_pubkey(cert, pkey);
    const subj = c.X509_get_subject_name(cert);
    _ = c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0);
    _ = c.X509_set_issuer_name(cert, subj);
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, val.ptr) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca_f1_race1.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca_f1_race1.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const relay_addr = tcp_srv.socket.address;

    const RaceCtrlServer = struct {
        ts: *std.Io.net.Server,
        io: std.Io,
        ctx: *c.SSL_CTX,
        ctl: TestServerAbortCtl,
        stop: std.atomic.Value(bool) = .init(false),
        last_ping_tag: std.atomic.Value(u64) = .init(0),
        ping_ev: std.Io.Event = .unset,
        rx_sync_count: std.atomic.Value(u32) = .init(0),
        last_rx_rev: std.atomic.Value(u64) = .init(0),

        fn tlsWriteAll(ssl: *c.SSL, data: []const u8) bool {
            var off: usize = 0;
            while (off < data.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl, data.ptr + off, data.len - off, &nw) != 1 or nw == 0) return false;
                off += nw;
            }
            return true;
        }
        fn sendWsBinary(ssl: *c.SSL, payload: []const u8) bool {
            var hdr: [4]u8 = undefined;
            var hlen: usize = 2;
            hdr[0] = 0x80 | @as(u8, relay_ws.opcode_binary);
            if (payload.len < 126) {
                hdr[1] = @intCast(payload.len);
            } else {
                hdr[1] = 126;
                std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
                hlen = 4;
            }
            return tlsWriteAll(ssl, hdr[0..hlen]) and tlsWriteAll(ssl, payload);
        }
        fn tlsReadExact(ssl: *c.SSL, out: []u8) bool {
            var off: usize = 0;
            while (off < out.len) {
                var nr: usize = 0;
                if (c.SSL_read_ex(ssl, out.ptr + off, out.len - off, &nr) != 1 or nr == 0) return false;
                off += nr;
            }
            return true;
        }
        fn acceptWs(self: *@This(), expected_proto: []const u8, slot: usize) ?struct { conn: std.Io.net.Stream, ssl: *c.SSL } {
            const conn = self.ts.accept(self.io) catch return null;
            if (!self.ctl.register(slot, conn)) {
                conn.close(self.io);
                return null;
            }
            var keep_stream = false;
            defer if (!keep_stream) self.ctl.unregisterAndClose(slot, &conn);
            const ssl = c.SSL_new(self.ctx) orelse return null;
            var keep_ssl = false;
            defer if (!keep_ssl) c.SSL_free(ssl);
            const fd: c_int = if (@import("builtin").os.tag == .windows) @intCast(@intFromPtr(conn.socket.handle)) else conn.socket.handle;
            if (c.SSL_set_fd(ssl, fd) != 1 or c.SSL_accept(ssl) != 1) return null;
            var req: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return null;
                req_len += r;
            }
            var ws_key: []const u8 = "";
            var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
            while (lines.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                    ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                    break;
                }
            }
            const accept_key = relay_ws.computeAcceptKey(ws_key);
            var resp_buf: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&resp_buf);
            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: {s}\r\n\r\n",
                .{ accept_key, expected_proto },
            ) catch return null;
            if (!tlsWriteAll(ssl, w.buffered())) return null;
            keep_ssl = true;
            keep_stream = true;
            return .{ .conn = conn, .ssl = ssl };
        }
        fn run(self: *@This()) void {
            defer self.ctl.worker_done.set(self.io);
            const ctrl = self.acceptWs(relay_control.control_subprotocol, 0) orelse return;
            defer {
                _ = c.SSL_shutdown(ctrl.ssl);
                c.SSL_free(ctrl.ssl);
                self.ctl.unregisterAndClose(0, &ctrl.conn);
            }
            var hello_buf: [relay_control.hello_frame_bytes]u8 = undefined;
            const hello = relay_control.encodeHello(&hello_buf, .{
                .flags = relay_control.cap_required_f1,
                .max_contacts = 8,
                .binding_nonce = @splat(0x31),
            }) catch return;
            if (!sendWsBinary(ctrl.ssl, hello)) return;

            const data = self.acceptWs(relay_ws.subprotocol, 1) orelse return;
            defer {
                _ = c.SSL_shutdown(data.ssl);
                c.SSL_free(data.ssl);
                self.ctl.unregisterAndClose(1, &data.conn);
            }
            var reg_buf: [9]u8 = undefined;
            reg_buf[0] = relay_ws.frame_registered;
            std.mem.writeInt(u64, reg_buf[1..9], 0, .big);
            if (!sendWsBinary(data.ssl, &reg_buf)) return;

            var bound_buf: [relay_control.bound_frame_bytes]u8 = undefined;
            const bound = relay_control.encodeBound(&bound_buf, 11) catch return;
            if (!sendWsBinary(ctrl.ssl, bound)) return;

            var payload_buf: [4096]u8 = undefined;
            while (!self.stop.load(.acquire)) {
                var hdr2: [2]u8 = undefined;
                if (!tlsReadExact(ctrl.ssl, &hdr2)) return;
                const opcode: u4 = @truncate(hdr2[0] & 0x0f);
                const masked = (hdr2[1] & 0x80) != 0;
                var plen: usize = hdr2[1] & 0x7f;
                if (plen == 126) {
                    var ext: [2]u8 = undefined;
                    if (!tlsReadExact(ctrl.ssl, &ext)) return;
                    plen = std.mem.readInt(u16, &ext, .big);
                } else if (plen == 127) {
                    var ext8: [8]u8 = undefined;
                    if (!tlsReadExact(ctrl.ssl, &ext8)) return;
                    plen = @intCast(std.mem.readInt(u64, &ext8, .big));
                }
                var mask: [4]u8 = @splat(0);
                if (masked and !tlsReadExact(ctrl.ssl, &mask)) return;
                if (plen > payload_buf.len) return;
                if (plen > 0 and !tlsReadExact(ctrl.ssl, payload_buf[0..plen])) return;
                if (masked) {
                    for (payload_buf[0..plen], 0..) |*b, idx| b.* ^= mask[idx & 3];
                }
                if (opcode == relay_ws.opcode_close) return;
                if (opcode == relay_ws.opcode_ping) {
                    if (plen >= 8) {
                        self.last_ping_tag.store(std.mem.readInt(u64, payload_buf[0..8], .big), .release);
                        self.ping_ev.set(self.io);
                    }
                    var phdr: [2]u8 = .{ 0x80 | @as(u8, relay_ws.opcode_pong), @intCast(plen) };
                    _ = tlsWriteAll(ctrl.ssl, &phdr);
                    if (plen > 0) _ = tlsWriteAll(ctrl.ssl, payload_buf[0..plen]);
                    continue;
                }
                if (opcode != relay_ws.opcode_binary) continue;
                const sc = relay_control.decodeSyncContacts(payload_buf[0..plen]) catch return;
                self.last_rx_rev.store(sc.revision, .release);
                _ = self.rx_sync_count.fetchAdd(1, .acq_rel);

                var ack_buf: [relay_control.sync_ack_frame_bytes]u8 = undefined;
                const ack = relay_control.encodeSyncAck(&ack_buf, .{
                    .request_id = sc.request_id,
                    .listener_lease_id = sc.listener_lease_id,
                    .applied_revision = sc.revision,
                    .contact_count = sc.contact_count,
                }) catch return;
                if (!sendWsBinary(ctrl.ssl, ack)) return;
            }
        }
    };

    var srv = RaceCtrlServer{ .ts = &tcp_srv, .io = io, .ctx = sctx, .ctl = .{ .io = io } };
    var srv_grp: std.Io.Group = .init;
    try srv_grp.concurrent(io, RaceCtrlServer.run, .{&srv});
    defer {
        srv.stop.store(true, .release);
        testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{}) catch |e| {
            std.debug.print("F1 race1 server cleanup failed: {s}\n", .{@errorName(e)});
        };
    }

    const host_id = try Identity.fromSeed(@splat(0xd4));
    const peer_a = (try Identity.fromSeed(@splat(0xd5))).peerId();
    const peer_b = (try Identity.fromSeed(@splat(0xd6))).peerId();

    var h1 = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host_id,
        .path_policy = .{ .allow_direct = false, .allow_relay = true },
    });
    defer {
        h1.shutdown();
        h1.deinit();
    }
    var wc = TestWakeGate{ .io = io };
    try h1.setHostWaker(.{ .ctx = &wc, .wake_fn = TestWakeGate.wake });

    try h1.attachRelayHost(.{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .timeout_ms = 2000,
    });

    // Baseline rev 1 [A] -> succeeds cleanly (`rx_sync_count == 1`).
    const op1 = try h1.submitSyncRelayContacts(1, &.{peer_a}, .{ .timeout_ms = 2000 });
    const r1 = try wc.awaitOp(&h1, op1, 2000);
    try std.testing.expectEqual(@as(u64, 1), r1.relay_contacts_synced.applied_revision);
    try std.testing.expectEqual(@as(u32, 1), srv.rx_sync_count.load(.acquire));

    const ep_st = h1.state.?;
    const rs = ep_st.relay_session_atomic.load(.acquire).?;
    const as = ep_st.async_state_atomic.load(.acquire).?;

    const freezeAndPing = struct {
        fn f(ep: *EndpointState, sess: *RelaySession) !void {
            const Cmd = struct {
                node: cmd.CmdNode,
                sess: *RelaySession,
                fn exec(n: *cmd.CmdNode) void {
                    const self: *@This() = @fieldParentPtr("node", n);
                    const ctrl = self.sess.active_control orelse return;
                    ctrl.test_tx_byte_budget.store(0, .release);
                    ctrl.queuePingNonBlock() catch {};
                }
            };
            var c_op = Cmd{ .node = .{ .exec = Cmd.exec }, .sess = sess };
            if (!ep.submitReactorCmd(&c_op.node)) return error.EndpointClosed;
        }
    }.f;

    const PauseCmd = struct {
        node: cmd.CmdNode,
        my_io: std.Io,
        entered: *std.Io.Event,
        release: *TestBoundedRelease,
        fn exec(n: *cmd.CmdNode) void {
            const self: *@This() = @fieldParentPtr("node", n);
            self.entered.set(self.my_io);
            _ = self.release.waitRelease(4);
        }
    };

    // -----------------------------------------------------------------------
    // 1A. Same-turn POLLOUT race: stage `pending_ctrl_tx` at rev 2, pause Reactor
    //     at `drained_pre` (BEFORE `stepRelayControlOnReactor` and `async_api.stepOnReactor`),
    //     call `cancelOp` (WITHOUT awaiting settlement!), unfreeze TX, and release the
    //     VERY SAME Reactor turn -> Relay MUST NEVER receive rev 2!
    // -----------------------------------------------------------------------
    try freezeAndPing(ep_st, rs);
    const op2a = try h1.submitSyncRelayContacts(2, &.{ peer_a, peer_b }, .{ .timeout_ms = 2000 });
    try testReactorFullTurnBarrier(ep_st);
    try std.testing.expect(h1.relayStatus().?.managed_contacts.?.sync_pending);

    {
        var gate_entered: std.Io.Event = .unset;
        var gate_release = TestBoundedRelease{ .io = io };
        var pause_grp: std.Io.Group = .init;
        try pause_grp.concurrent(io, struct {
            fn run(ep: *EndpointState, my_io: std.Io, ent: *std.Io.Event, rel: *TestBoundedRelease) void {
                var pc = PauseCmd{
                    .node = .{ .exec = PauseCmd.exec },
                    .my_io = my_io,
                    .entered = ent,
                    .release = rel,
                };
                _ = ep.submitReactorCmd(&pc.node);
            }
        }.run, .{ ep_st, io, &gate_entered, &gate_release });
        defer {
            gate_release.release();
            pause_grp.await(io) catch {};
        }
        try gate_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });

        // Reactor is now paused right BEFORE `stepRelayControlOnReactor` on this turn!
        // Cancel op2a (returns immediately, NOT awaited!), restore TX writability, and release turn!
        h1.cancelOp(op2a);
        rs.active_control.?.test_tx_byte_budget.store(-1, .release);
        gate_release.release();
        try pause_grp.await(io);
        try gate_release.check();
    }

    const r2a = try wc.awaitOp(&h1, op2a, 2000);
    try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(r2a));
    try std.testing.expectEqual(@as(anyerror, error.Canceled), r2a.err);
    try testAwaitControlWireFlush(ep_st, rs, io, &srv.last_ping_tag, &srv.ping_ev, 4000);
    // CRITICAL ASSERTIONS: Relay received ZERO rev-2 frames, exact-once settlement,
    // and `remote_outcome_unknown` remains FALSE because frame never hit transport!
    try std.testing.expectEqual(@as(u32, 1), srv.rx_sync_count.load(.acquire));
    try std.testing.expect(!h1.relayStatus().?.managed_contacts.?.remote_outcome_unknown);
    {
        var evs: [8]endpoint.EndpointEvent = undefined;
        try std.testing.expectEqual(@as(usize, 0), h1.drainEvents(&evs).count);
    }

    // -----------------------------------------------------------------------
    // 1B. Async lane backlog + same-revision retry: stage rev 2 again, hold
    //     `as.test_pause_step = true` (simulating heavy async lane backlog so
    //     `stepLaneRange` doesn't visit `op2b`), call `cancelOp(op2b)`, unfreeze TX,
    //     let `stepRelayControlOnReactor` run multiple turns + flush wire -> STILL 0 rev-2 frames!
    // -----------------------------------------------------------------------
    try freezeAndPing(ep_st, rs);
    const op2b = try h1.submitSyncRelayContacts(2, &.{ peer_a, peer_b }, .{ .timeout_ms = 2000 });
    try testReactorFullTurnBarrier(ep_st);
    try std.testing.expect(h1.relayStatus().?.managed_contacts.?.sync_pending);
    {
        as.test_pause_step.store(true, .release);
        defer as.test_pause_step.store(false, .release);
        h1.cancelOp(op2b);
        rs.active_control.?.test_tx_byte_budget.store(-1, .release);
        // Causal proof: multiple full Reactor control-step turns + wire flush past sentinel PING
        // ran while `as.test_pause_step == true`, yet ZERO rev-2 frame hit the wire!
        try testAwaitControlWireFlush(ep_st, rs, io, &srv.last_ping_tag, &srv.ping_ev, 4000);
    }
    ep_st.reactor_wake.signal();

    const r2b = try wc.awaitOp(&h1, op2b, 2000);
    try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(r2b));
    try std.testing.expectEqual(@as(anyerror, error.Canceled), r2b.err);
    try std.testing.expectEqual(@as(u32, 1), srv.rx_sync_count.load(.acquire));
    try std.testing.expect(!h1.relayStatus().?.managed_contacts.?.remote_outcome_unknown);
    {
        var evs: [8]endpoint.EndpointEvent = undefined;
        try std.testing.expectEqual(@as(usize, 0), h1.drainEvents(&evs).count);
    }

    // -----------------------------------------------------------------------
    // 1C. Same-revision retry (rev 2 [A, B]) now transmits ONCE and succeeds!
    // -----------------------------------------------------------------------
    const op2_ok = try h1.submitSyncRelayContacts(2, &.{ peer_a, peer_b }, .{ .timeout_ms = 2000 });
    const r2_ok = try wc.awaitOp(&h1, op2_ok, 2000);
    try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .relay_contacts_synced), std.meta.activeTag(r2_ok));
    try std.testing.expectEqual(@as(u64, 2), r2_ok.relay_contacts_synced.applied_revision);
    try std.testing.expectEqual(@as(u32, 2), srv.rx_sync_count.load(.acquire));
    try std.testing.expect(h1.relayStatus().?.managed_contacts.?.isSynchronized());

    // -----------------------------------------------------------------------
    // 1D. Deadline expiration right before same-turn POLLOUT: stage rev 3 with
    //     short 25ms timeout, pause Reactor at `drained_pre` across deadline,
    //     unfreeze TX, release turn -> `DeadlineExceeded`, 0 rev-3 frames sent,
    //     and `remote_outcome_unknown` remains FALSE!
    // -----------------------------------------------------------------------
    try freezeAndPing(ep_st, rs);
    const op3_exp = try h1.submitSyncRelayContacts(3, &.{peer_a}, .{ .timeout_ms = 25 });
    try testReactorFullTurnBarrier(ep_st);
    try std.testing.expect(h1.relayStatus().?.managed_contacts.?.sync_pending);
    {
        var exp_entered: std.Io.Event = .unset;
        var exp_release = TestBoundedRelease{ .io = io };
        var exp_grp: std.Io.Group = .init;
        try exp_grp.concurrent(io, struct {
            fn run(ep: *EndpointState, my_io: std.Io, ent: *std.Io.Event, rel: *TestBoundedRelease) void {
                var pc = PauseCmd{
                    .node = .{ .exec = PauseCmd.exec },
                    .my_io = my_io,
                    .entered = ent,
                    .release = rel,
                };
                _ = ep.submitReactorCmd(&pc.node);
            }
        }.run, .{ ep_st, io, &exp_entered, &exp_release });
        defer {
            exp_release.release();
            exp_grp.await(io) catch {};
        }
        try exp_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        // Genuine real-clock deadline-expiry wait: advance Clock.awake past op3_exp's 25ms timeout while Reactor is paused.
        io.sleep(.fromMilliseconds(40), .awake) catch {};
        rs.active_control.?.test_tx_byte_budget.store(-1, .release);
        exp_release.release();
        try exp_grp.await(io);
        try exp_release.check();
    }

    const r3_exp = try wc.awaitOp(&h1, op3_exp, 2000);
    try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(r3_exp));
    try std.testing.expectEqual(@as(anyerror, error.DeadlineExceeded), r3_exp.err);
    try testAwaitControlWireFlush(ep_st, rs, io, &srv.last_ping_tag, &srv.ping_ev, 4000);
    try std.testing.expectEqual(@as(u32, 2), srv.rx_sync_count.load(.acquire));
    try std.testing.expect(!h1.relayStatus().?.managed_contacts.?.remote_outcome_unknown);

    // -----------------------------------------------------------------------
    // 1E. Sync `syncRelayContacts` with `CancelToken` before same-turn POLLOUT:
    //     stage rev 3 via sync API, pause Reactor, cancel token, unfreeze TX,
    //     release -> `Canceled`, 0 rev-3 frames sent, `remote_outcome_unknown == false`.
    // -----------------------------------------------------------------------
    try freezeAndPing(ep_st, rs);
    var sync_tok: endpoint.CancelToken = .{};
    var sync_res_err: ?anyerror = null;
    var sync_grp: std.Io.Group = .init;
    try sync_grp.concurrent(io, struct {
        fn run(ep: *Endpoint, target_peer: PeerId, tok: *endpoint.CancelToken, out_err: *?anyerror) void {
            if (ep.syncRelayContacts(3, &.{target_peer}, .{ .timeout_ms = 2000, .cancel = tok })) |_| {
                out_err.* = null;
            } else |err| {
                out_err.* = err;
            }
        }
    }.run, .{ &h1, peer_a, &sync_tok, &sync_res_err });
    defer {
        sync_tok.cancel();
        sync_grp.await(io) catch {};
    }
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
        var evs: [8]endpoint.EndpointEvent = undefined;
        while (!h1.relayStatus().?.managed_contacts.?.sync_pending) {
            _ = h1.drainEvents(&evs);
            try wc.waitUntil(&h1, dl);
        }
    }
    {
        var sc_entered: std.Io.Event = .unset;
        var sc_release = TestBoundedRelease{ .io = io };
        var sc_grp: std.Io.Group = .init;
        try sc_grp.concurrent(io, struct {
            fn run(ep: *EndpointState, my_io: std.Io, ent: *std.Io.Event, rel: *TestBoundedRelease) void {
                var pc = PauseCmd{
                    .node = .{ .exec = PauseCmd.exec },
                    .my_io = my_io,
                    .entered = ent,
                    .release = rel,
                };
                _ = ep.submitReactorCmd(&pc.node);
            }
        }.run, .{ ep_st, io, &sc_entered, &sc_release });
        defer {
            sc_release.release();
            sc_grp.await(io) catch {};
        }
        try sc_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        sync_tok.cancel();
        rs.active_control.?.test_tx_byte_budget.store(-1, .release);
        sc_release.release();
        try sc_grp.await(io);
        try sc_release.check();
    }
    sync_grp.await(io) catch {};

    try std.testing.expectEqual(@as(?anyerror, error.Canceled), sync_res_err);
    try testAwaitControlWireFlush(ep_st, rs, io, &srv.last_ping_tag, &srv.ping_ev, 4000);
    try std.testing.expectEqual(@as(u32, 2), srv.rx_sync_count.load(.acquire));
    try std.testing.expect(!h1.relayStatus().?.managed_contacts.?.remote_outcome_unknown);

    // 1F. Same-revision retry (rev 3 [A]) now transmits ONCE and succeeds!
    const r3_ok = try h1.syncRelayContacts(3, &.{peer_a}, .{ .timeout_ms = 2000 });
    try std.testing.expectEqual(@as(u64, 3), r3_ok.applied_revision);
    try std.testing.expectEqual(@as(u32, 3), srv.rx_sync_count.load(.acquire));
    try std.testing.expect(h1.relayStatus().?.managed_contacts.?.isSynchronized());
    srv.stop.store(true, .release);
    try testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{});
}

test "F1 race 2: scoped dialer target revoke + immediate re-enroll during slow handshake fences stale attach (async + sync)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const relay_ws = @import("../transport/ws.zig");
    const relay_control = @import("../transport/relay_control.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const pkey = c.EVP_PKEY_Q_keygen(null, null, "ED25519") orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    _ = c.X509_set_version(cert, 2);
    _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600);
    _ = c.X509_set_pubkey(cert, pkey);
    const subj = c.X509_get_subject_name(cert);
    _ = c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0);
    _ = c.X509_set_issuer_name(cert, subj);
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, val.ptr) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca_f1_race2.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca_f1_race2.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    const target_peer = (try Identity.fromSeed(@splat(0xe8))).peerId();
    const other_peer = (try Identity.fromSeed(@splat(0xe9))).peerId();
    const dialer_id = try Identity.fromSeed(@splat(0xea));
    var target_hex_buf: [64]u8 = undefined;
    const target_hex = relay_control.formatHex32Lower(target_peer.bytes, &target_hex_buf);

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const relay_addr = tcp_srv.socket.address;

    const ScopedDialerServer = struct {
        ts: *std.Io.net.Server,
        io: std.Io,
        ctx: *c.SSL_CTX,
        ctl: TestServerAbortCtl,
        scope_hex: []const u8,
        mu: std.Io.Mutex = .init,
        cond: sync.NotifyCond = .{},
        ctrl_wake: wake.WakeSignal,
        stop: std.atomic.Value(bool) = .init(false),
        hold_reg: bool = false,
        upgraded_count: u32 = 0,
        next_route_id: u64 = 7,

        fn setHoldReg(self: *@This(), v: bool) void {
            self.mu.lockUncancelable(self.io);
            self.hold_reg = v;
            self.cond.broadcast(self.io);
            self.mu.unlock(self.io);
        }

        fn requestStop(self: *@This()) void {
            self.stop.store(true, .release);
            self.mu.lockUncancelable(self.io);
            self.hold_reg = false;
            self.cond.broadcast(self.io);
            self.mu.unlock(self.io);
            self.ctrl_wake.signal();
        }

        fn waitUpgraded(self: *@This(), target: u32, timeout_ms: u32) !void {
            const dl = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            while (self.upgraded_count < target) {
                const timed_out = try self.cond.waitCancelable(self.io, &self.mu, dl, null, null, null, null);
                if (timed_out) return error.DeadlineExceeded;
            }
        }

        fn tlsWriteAll(ssl: *c.SSL, data: []const u8) bool {
            var off: usize = 0;
            while (off < data.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl, data.ptr + off, data.len - off, &nw) != 1 or nw == 0) return false;
                off += nw;
            }
            return true;
        }
        fn sendWsBinary(ssl: *c.SSL, payload: []const u8) bool {
            var hdr: [2]u8 = .{ 0x80 | @as(u8, relay_ws.opcode_binary), @intCast(payload.len) };
            return tlsWriteAll(ssl, &hdr) and tlsWriteAll(ssl, payload);
        }
        fn serveOne(self: *@This()) void {
            const conn = self.ts.accept(self.io) catch return;
            if (!self.ctl.register(0, conn)) {
                conn.close(self.io);
                return;
            }
            defer self.ctl.unregisterAndClose(0, &conn);
            const ssl = c.SSL_new(self.ctx) orelse return;
            defer {
                _ = c.SSL_shutdown(ssl);
                c.SSL_free(ssl);
            }
            const fd: c_int = if (@import("builtin").os.tag == .windows) @intCast(@intFromPtr(conn.socket.handle)) else conn.socket.handle;
            if (c.SSL_set_fd(ssl, fd) != 1 or c.SSL_accept(ssl) != 1) return;

            var req: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return;
                req_len += r;
            }
            var ws_key: []const u8 = "";
            var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
            while (lines.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                    ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                    break;
                }
            }
            const accept_key = relay_ws.computeAcceptKey(ws_key);
            var resp_buf: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&resp_buf);
            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ relay_ws.subprotocol ++ "\r\n" ++ relay_control.scope_response_header ++ ": {s}\r\n\r\n",
                .{ accept_key, self.scope_hex },
            ) catch return;
            if (!tlsWriteAll(ssl, w.buffered())) return;

            {
                const hold_dl = std.Io.Clock.awake.now(self.io).nanoseconds + 10 * std.time.ns_per_s;
                self.mu.lockUncancelable(self.io);
                defer self.mu.unlock(self.io);
                self.upgraded_count += 1;
                self.cond.broadcast(self.io);
                while (self.hold_reg and !self.stop.load(.acquire)) {
                    const timed_out = self.cond.waitCancelable(self.io, &self.mu, hold_dl, null, null, null, null) catch return;
                    if (timed_out) return;
                }
            }
            if (self.stop.load(.acquire)) return;

            var reg_buf: [9]u8 = undefined;
            reg_buf[0] = relay_ws.frame_registered;
            std.mem.writeInt(u64, reg_buf[1..9], self.next_route_id, .big);
            self.next_route_id += 1;
            if (!sendWsBinary(ssl, &reg_buf)) return;

            // Event-driven wait on client socket readiness or server stop (bounded 10s, zero 10ms poll).
            var drain: [64]u8 = undefined;
            const idle_dl = std.Io.Clock.awake.now(self.io).nanoseconds + 10 * std.time.ns_per_s;
            while (!self.stop.load(.acquire)) {
                const wout = self.ctrl_wake.waitMulti(self.io, &.{.{ .fd = conn.socket.handle, .want_read = true }}, idle_dl);
                if (wout.timed_out or self.stop.load(.acquire)) return;
                if (wout.isReadable(0) or wout.hasError(0)) {
                    var nr: usize = 0;
                    if (c.SSL_read_ex(ssl, &drain, drain.len, &nr) != 1 or nr == 0) return;
                }
            }
        }
        fn run(self: *@This()) void {
            defer self.ctl.worker_done.set(self.io);
            // Serve 6 sequential connections: 2A stale/retry, 2B stale/retry, 2C stale/retry.
            for (0..6) |_| {
                if (self.stop.load(.acquire)) return;
                self.serveOne();
            }
        }
    };

    var srv = ScopedDialerServer{
        .ts = &tcp_srv,
        .io = io,
        .ctx = sctx,
        .ctl = .{ .io = io },
        .scope_hex = target_hex,
        .ctrl_wake = try wake.WakeSignal.init(),
    };
    defer srv.ctrl_wake.deinit();
    var srv_grp: std.Io.Group = .init;
    try srv_grp.concurrent(io, ScopedDialerServer.run, .{&srv});
    defer {
        srv.requestStop();
        testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{}) catch |e| {
            std.debug.print("F1 scoped mock server cleanup failed: {s}\n", .{@errorName(e)});
        };
    }

    const dial_cfg = @import("../transport/relay_client.zig").Config{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .timeout_ms = 3000,
    };

    // -----------------------------------------------------------------------
    // 2A. Async `submitAttachRelayDialer`: target revoked + immediately re-enrolled
    //     during slow handshake -> stale attach MUST fail `PeerRevoked` (NEVER mount!),
    //     `other_peer` unaffected, and fresh submit on SAME Endpoint recovers cleanly!
    // -----------------------------------------------------------------------
    {
        var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = dialer_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true },
        });
        defer {
            ep.shutdown();
            ep.deinit();
        }
        var wc_2a = TestWakeGate{ .io = io };
        try ep.setHostWaker(.{ .ctx = &wc_2a, .wake_fn = TestWakeGate.wake });
        try ep.enrollPeer(target_peer, &.{});
        try ep.enrollPeer(other_peer, &.{});

        srv.setHoldReg(true);
        defer srv.setHoldReg(false);
        const op1 = try ep.submitAttachRelayDialer(dial_cfg, target_peer);
        try srv.waitUpgraded(1, 2000);

        // Revoke target AND immediately re-enroll target BEFORE 0x01 REGISTERED arrives!
        try ep.revokePeer(target_peer);
        try ep.enrollPeer(target_peer, &.{});
        srv.setHoldReg(false);

        const r1 = try wc_2a.awaitOp(&ep, op1, 3000);
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(r1));
        try std.testing.expectEqual(@as(anyerror, error.PeerRevoked), r1.err);
        try std.testing.expect(ep.relayStatus() == null);
        // Unrelated `other_peer` MUST remain enrolled & unrevoked!
        try std.testing.expect(!ep.state.?.isPeerRevoked(other_peer));

        // Fresh retry on the EXACT SAME Endpoint (post-re-enroll generation) succeeds cleanly!
        const op2 = try ep.submitAttachRelayDialer(dial_cfg, target_peer);
        const r2 = try wc_2a.awaitOp(&ep, op2, 3000);
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .relay_dialer_attached), std.meta.activeTag(r2));
        try std.testing.expectEqual(@as(u64, 1), ep.relayStatus().?.generation);

        ep.shutdown();
        const snap = ep.budgetSnapshot();
        try std.testing.expectEqual(@as(usize, 0), snap.active_workers);
        try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
    }

    // -----------------------------------------------------------------------
    // 2B. Sync `attachRelayDialer`: exact same revoke + immediate re-enroll race
    //     during slow handshake -> returns `PeerRevoked`, zero stale mount, retry succeeds!
    // -----------------------------------------------------------------------
    {
        var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = dialer_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true },
        });
        defer {
            ep.shutdown();
            ep.deinit();
        }
        try ep.enrollPeer(target_peer, &.{});
        try ep.enrollPeer(other_peer, &.{});

        srv.setHoldReg(true);
        defer srv.setHoldReg(false);
        var sync_err: ?anyerror = null;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(e: *Endpoint, cfg: @TypeOf(dial_cfg), t: PeerId, out: *?anyerror) void {
                if (e.attachRelayDialer(cfg, t)) |_| {
                    out.* = null;
                } else |err| {
                    out.* = err;
                }
            }
        }.run, .{ &ep, dial_cfg, target_peer, &sync_err });
        defer {
            srv.setHoldReg(false);
            ep.shutdown();
            g.await(io) catch {};
        }

        try srv.waitUpgraded(3, 2000);

        try ep.revokePeer(target_peer);
        try ep.enrollPeer(target_peer, &.{});
        srv.setHoldReg(false);

        g.await(io) catch {};
        try std.testing.expectEqual(@as(?anyerror, error.PeerRevoked), sync_err);
        try std.testing.expect(ep.relayStatus() == null);
        try std.testing.expect(!ep.state.?.isPeerRevoked(other_peer));

        // Fresh sync retry on the EXACT SAME Endpoint succeeds cleanly!
        try ep.attachRelayDialer(dial_cfg, target_peer);
        try std.testing.expectEqual(@as(u64, 1), ep.relayStatus().?.generation);

        ep.shutdown();
        const snap = ep.budgetSnapshot();
        try std.testing.expectEqual(@as(usize, 0), snap.active_workers);
        try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
    }

    // -----------------------------------------------------------------------
    // 2C. Reactor-adoption-time revoke + immediate re-enroll: worker ALREADY
    //     finished 0x01 and handed `pending_result = .succeeded` to the paused
    //     Reactor BEFORE `revokePeer(target)` + `enrollPeer(target)` run!
    //     `stepRelayRecoveryOnReactor` MUST fence at adoption with `PeerRevoked`,
    //     leave `relayStatus() == null`, and allow fresh retry on same Endpoint!
    // -----------------------------------------------------------------------
    {
        var worker_done_2c: std.Io.Event = .unset;
        var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = dialer_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true },
        });
        defer {
            ep.shutdown();
            ep.deinit();
        }
        var wc_2c = TestWakeGate{ .io = io };
        try ep.setHostWaker(.{ .ctx = &wc_2c, .wake_fn = TestWakeGate.wake });
        ep.state.?.test_relay_init_worker_done_ev = &worker_done_2c;
        try ep.enrollPeer(target_peer, &.{});
        try ep.enrollPeer(other_peer, &.{});

        srv.setHoldReg(true);
        defer srv.setHoldReg(false);
        const op1 = try ep.submitAttachRelayDialer(dial_cfg, target_peer);
        try srv.waitUpgraded(5, 2000);

        // Pause Reactor right BEFORE `stepRelayRecoveryOnReactor`, then let 0x01 complete
        // so `relayConnectInitialWorker` publishes `relay_session_atomic` + `pending_result`!
        var gate_entered: std.Io.Event = .unset;
        var gate_release = TestBoundedRelease{ .io = io };
        const PauseCmd = struct {
            node: cmd.CmdNode,
            my_io: std.Io,
            entered: *std.Io.Event,
            release: *TestBoundedRelease,
            fn exec(n: *cmd.CmdNode) void {
                const self: *@This() = @fieldParentPtr("node", n);
                self.entered.set(self.my_io);
                _ = self.release.waitRelease(4);
            }
        };
        var pause_grp: std.Io.Group = .init;
        try pause_grp.concurrent(io, struct {
            fn run(st: *EndpointState, my_io: std.Io, ent: *std.Io.Event, rel: *TestBoundedRelease) void {
                var pc = PauseCmd{
                    .node = .{ .exec = PauseCmd.exec },
                    .my_io = my_io,
                    .entered = ent,
                    .release = rel,
                };
                _ = st.submitReactorCmd(&pc.node);
            }
        }.run, .{ ep.state.?, io, &gate_entered, &gate_release });
        defer {
            gate_release.release();
            pause_grp.await(io) catch {};
        }
        try gate_entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });

        srv.setHoldReg(false);
        // Causal proof: worker finished 0x01, published `relay_session_atomic` + `.succeeded`, and exited!
        try worker_done_2c.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        try std.testing.expect(ep.state.?.relay_session_atomic.load(.acquire) != null);
        ep.state.?.test_relay_init_worker_done_ev = null;

        // Now worker has ALREADY handed `.succeeded` to Reactor! Revoke + immediately re-enroll
        // target BEFORE releasing `stepRelayRecoveryOnReactor`!
        const rev_op = try ep.submitRevokePeer(target_peer);
        try ep.enrollPeer(target_peer, &.{});
        gate_release.release();
        try pause_grp.await(io);
        try gate_release.check();

        var got_op1: ?endpoint.OpResult = null;
        var got_rev = false;
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
        var evs: [16]endpoint.EndpointEvent = undefined;
        while (got_op1 == null or !got_rev) {
            const dr = ep.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| switch (ev) {
                .op_completed => |done| {
                    if (done.op_id.eql(op1)) {
                        try std.testing.expect(got_op1 == null);
                        got_op1 = done.result;
                    } else if (done.op_id.eql(rev_op)) {
                        got_rev = true;
                    }
                },
            };
            if (got_op1 != null and got_rev) break;
            if (dr.has_more) continue;
            try wc_2c.waitUntil(&ep, dl);
        }
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(got_op1.?));
        try std.testing.expectEqual(@as(anyerror, error.PeerRevoked), got_op1.?.err);
        try std.testing.expect(ep.relayStatus() == null);
        try std.testing.expect(!ep.state.?.isPeerRevoked(other_peer));
        try testReactorFullTurnBarrier(ep.state.?);
        {
            var extra: [8]endpoint.EndpointEvent = undefined;
            try std.testing.expectEqual(@as(usize, 0), ep.drainEvents(&extra).count);
        }

        // Fresh retry on the EXACT SAME Endpoint succeeds cleanly!
        const op2 = try ep.submitAttachRelayDialer(dial_cfg, target_peer);
        const r2 = try wc_2c.awaitOp(&ep, op2, 3000);
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .relay_dialer_attached), std.meta.activeTag(r2));
        try std.testing.expectEqual(@as(u64, 1), ep.relayStatus().?.generation);

        ep.shutdown();
        const snap = ep.budgetSnapshot();
        try std.testing.expectEqual(@as(usize, 0), snap.active_workers);
        try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
    }
    srv.requestStop();
    try testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{});
}

test "F1 race 3: post-mount scoped dialer revocation suppresses reconnects, fences stale in-flight attempt, and resumes cleanly after re-enroll" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const relay_ws = @import("../transport/ws.zig");
    const relay_control = @import("../transport/relay_control.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const pkey = c.EVP_PKEY_Q_keygen(null, null, "ED25519") orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    _ = c.X509_set_version(cert, 2);
    _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600);
    _ = c.X509_set_pubkey(cert, pkey);
    const subj = c.X509_get_subject_name(cert);
    _ = c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0);
    _ = c.X509_set_issuer_name(cert, subj);
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, val.ptr) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca_f1_race3.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca_f1_race3.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    const target_peer = (try Identity.fromSeed(@splat(0xec))).peerId();
    const dialer_id = try Identity.fromSeed(@splat(0xed));
    var target_hex_buf: [64]u8 = undefined;
    const target_hex = relay_control.formatHex32Lower(target_peer.bytes, &target_hex_buf);

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const relay_addr = tcp_srv.socket.address;

    const ReconnServer = struct {
        ts: *std.Io.net.Server,
        io: std.Io,
        ctx: *c.SSL_CTX,
        ctl: TestServerAbortCtl,
        scope_hex: []const u8,
        mu: std.Io.Mutex = .init,
        cond: sync.NotifyCond = .{},
        ctrl_wake: wake.WakeSignal,
        stop: std.atomic.Value(bool) = .init(false),
        drop_epoch: std.atomic.Value(u32) = .init(0),
        hold_reg: bool = false,
        upgraded_count: u32 = 0,
        next_route_id: u64 = 10,

        fn dropCurrent(self: *@This()) void {
            _ = self.drop_epoch.fetchAdd(1, .acq_rel);
            self.ctrl_wake.signal();
        }

        fn setHoldReg(self: *@This(), v: bool) void {
            self.mu.lockUncancelable(self.io);
            self.hold_reg = v;
            self.cond.broadcast(self.io);
            self.mu.unlock(self.io);
        }

        fn upgradedCount(self: *@This()) u32 {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            return self.upgraded_count;
        }

        fn requestStop(self: *@This()) void {
            self.stop.store(true, .release);
            _ = self.drop_epoch.fetchAdd(1, .acq_rel);
            self.mu.lockUncancelable(self.io);
            self.hold_reg = false;
            self.cond.broadcast(self.io);
            self.mu.unlock(self.io);
            self.ctrl_wake.signal();
        }

        fn waitUpgraded(self: *@This(), target: u32, timeout_ms: u32) !void {
            const dl = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            while (self.upgraded_count < target) {
                const timed_out = try self.cond.waitCancelable(self.io, &self.mu, dl, null, null, null, null);
                if (timed_out) return error.DeadlineExceeded;
            }
        }

        fn tlsWriteAll(ssl: *c.SSL, data: []const u8) bool {
            var off: usize = 0;
            while (off < data.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl, data.ptr + off, data.len - off, &nw) != 1 or nw == 0) return false;
                off += nw;
            }
            return true;
        }
        fn sendWsBinary(ssl: *c.SSL, payload: []const u8) bool {
            var hdr: [2]u8 = .{ 0x80 | @as(u8, relay_ws.opcode_binary), @intCast(payload.len) };
            return tlsWriteAll(ssl, &hdr) and tlsWriteAll(ssl, payload);
        }
        fn serveOne(self: *@This()) void {
            const conn = self.ts.accept(self.io) catch return;
            if (!self.ctl.register(0, conn)) {
                conn.close(self.io);
                return;
            }
            defer self.ctl.unregisterAndClose(0, &conn);
            const ssl = c.SSL_new(self.ctx) orelse return;
            defer {
                _ = c.SSL_shutdown(ssl);
                c.SSL_free(ssl);
            }
            const fd: c_int = if (@import("builtin").os.tag == .windows) @intCast(@intFromPtr(conn.socket.handle)) else conn.socket.handle;
            if (c.SSL_set_fd(ssl, fd) != 1 or c.SSL_accept(ssl) != 1) return;

            var req: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return;
                req_len += r;
            }
            var ws_key: []const u8 = "";
            var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
            while (lines.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                    ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                    break;
                }
            }
            const accept_key = relay_ws.computeAcceptKey(ws_key);
            var resp_buf: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&resp_buf);
            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ relay_ws.subprotocol ++ "\r\n" ++ relay_control.scope_response_header ++ ": {s}\r\n\r\n",
                .{ accept_key, self.scope_hex },
            ) catch return;
            if (!tlsWriteAll(ssl, w.buffered())) return;

            const my_drop = self.drop_epoch.load(.acquire);
            {
                const hold_dl = std.Io.Clock.awake.now(self.io).nanoseconds + 10 * std.time.ns_per_s;
                self.mu.lockUncancelable(self.io);
                defer self.mu.unlock(self.io);
                self.upgraded_count += 1;
                self.cond.broadcast(self.io);
                while (self.hold_reg and !self.stop.load(.acquire)) {
                    const timed_out = self.cond.waitCancelable(self.io, &self.mu, hold_dl, null, null, null, null) catch return;
                    if (timed_out) return;
                }
            }
            if (self.stop.load(.acquire)) return;

            var reg_buf: [9]u8 = undefined;
            reg_buf[0] = relay_ws.frame_registered;
            std.mem.writeInt(u64, reg_buf[1..9], self.next_route_id, .big);
            self.next_route_id += 1;
            if (!sendWsBinary(ssl, &reg_buf)) return;

            // Event-driven wait on client socket readiness, dropCurrent(), or stop (bounded 10s, zero 5ms poll).
            var drain: [64]u8 = undefined;
            const idle_dl = std.Io.Clock.awake.now(self.io).nanoseconds + 10 * std.time.ns_per_s;
            while (!self.stop.load(.acquire) and self.drop_epoch.load(.acquire) == my_drop) {
                const wout = self.ctrl_wake.waitMulti(self.io, &.{.{ .fd = conn.socket.handle, .want_read = true }}, idle_dl);
                if (wout.timed_out or self.stop.load(.acquire) or self.drop_epoch.load(.acquire) != my_drop) return;
                if (wout.isReadable(0) or wout.hasError(0)) {
                    var nr: usize = 0;
                    if (c.SSL_read_ex(ssl, &drain, drain.len, &nr) != 1 or nr == 0) return;
                }
            }
        }
        fn run(self: *@This()) void {
            defer self.ctl.worker_done.set(self.io);
            for (0..8) |_| {
                if (self.stop.load(.acquire)) return;
                self.serveOne();
            }
        }
    };

    var srv = ReconnServer{
        .ts = &tcp_srv,
        .io = io,
        .ctx = sctx,
        .ctl = .{ .io = io },
        .scope_hex = target_hex,
        .ctrl_wake = try wake.WakeSignal.init(),
    };
    defer srv.ctrl_wake.deinit();
    var srv_grp: std.Io.Group = .init;
    try srv_grp.concurrent(io, ReconnServer.run, .{&srv});
    defer {
        srv.requestStop();
        testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{}) catch |e| {
            std.debug.print("F1 scoped mock server cleanup failed: {s}\n", .{@errorName(e)});
        };
    }

    var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = dialer_id,
        .path_policy = .{ .allow_direct = false, .allow_relay = true },
    });
    defer {
        ep.shutdown();
        ep.deinit();
    }
    var wc = TestWakeGate{ .io = io };
    try ep.setHostWaker(.{ .ctx = &wc, .wake_fn = TestWakeGate.wake });
    try ep.enrollPeer(target_peer, &.{});

    const dial_cfg = @import("../transport/relay_client.zig").Config{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .timeout_ms = 3000,
        .reconnect = .{ .initial_ms = 25, .max_ms = 50, .max_attempts = 10 },
    };
    try ep.attachRelayDialer(dial_cfg, target_peer);
    try std.testing.expectEqual(@as(u64, 1), ep.relayStatus().?.generation);
    try std.testing.expectEqual(@as(u32, 1), srv.upgradedCount());

    // -----------------------------------------------------------------------
    // 3A. Local revokePeer(target) while online -> drop WSS link + networkChanged:
    //     MUST suppress ALL reconnect attempts & backoff timers while target is
    //     revoked! Explicit enrollPeer(target) resumes reconnect -> gen 2 online!
    // -----------------------------------------------------------------------
    try ep.revokePeer(target_peer);
    srv.dropCurrent();
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
        var evs: [8]endpoint.EndpointEvent = undefined;
        while (ep.relayStatus().?.phase != .backoff) {
            _ = ep.drainEvents(&evs);
            try wc.waitUntil(&ep, dl);
        }
    }
    // Fire networkChanged repeatedly, synchronize Reactor turns, and hold across > 120ms (>4x initial_ms=25ms):
    // genuine backoff-suppression timing window verifying ZERO new WSS upgrades hit Relay while revoked!
    ep.networkChanged();
    try testReactorFullTurnBarrier(ep.state.?);
    io.sleep(.fromMilliseconds(60), .awake) catch {};
    ep.networkChanged();
    try testReactorFullTurnBarrier(ep.state.?);
    io.sleep(.fromMilliseconds(60), .awake) catch {};
    try std.testing.expectEqual(@as(u32, 1), srv.upgradedCount());
    try std.testing.expectEqual(@as(usize, 0), ep.budgetSnapshot().active_timers);
    try std.testing.expectEqual(@as(?anyerror, error.PeerRevoked), ep.relayStatus().?.last_error);

    // Explicit re-enrollment immediately resumes reconnect onto generation 2!
    try ep.enrollPeer(target_peer, &.{});
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
        var evs: [8]endpoint.EndpointEvent = undefined;
        while (true) {
            const st = ep.relayStatus().?;
            if (st.phase == .online and st.generation == 2) break;
            try std.testing.expect(st.phase != .offline);
            _ = ep.drainEvents(&evs);
            try wc.waitUntil(&ep, dl);
        }
    }
    try std.testing.expectEqual(@as(u32, 2), srv.upgradedCount());

    // -----------------------------------------------------------------------
    // 3B. Stale in-flight reconnect attempt during revokePeer + immediate enrollPeer:
    //     Drop gen 2 -> hold attempt #3 before 0x01 -> revoke + enroll target ->
    //     release attempt #3 -> attempt #3 MUST be discarded (NOT installed as gen 3!)
    //     and fresh post-re-enroll attempt #4 automatically installs gen 3!
    // -----------------------------------------------------------------------
    srv.setHoldReg(true);
    defer srv.setHoldReg(false);
    srv.dropCurrent();
    try srv.waitUpgraded(3, 3000);
    // Attempt #3 was started BEFORE this revoke+re-enroll!
    try ep.revokePeer(target_peer);
    try ep.enrollPeer(target_peer, &.{});
    srv.setHoldReg(false);

    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
        var evs: [8]endpoint.EndpointEvent = undefined;
        while (true) {
            const st = ep.relayStatus().?;
            if (st.phase == .online and st.generation == 3) break;
            try std.testing.expect(st.phase != .offline);
            _ = ep.drainEvents(&evs);
            try wc.waitUntil(&ep, dl);
        }
    }
    // Attempt #3 MUST have been discarded and Attempt #4 installed gen 3!
    try std.testing.expectEqual(@as(u32, 4), srv.upgradedCount());

    ep.shutdown();
    const snap = ep.budgetSnapshot();
    try std.testing.expectEqual(@as(usize, 0), snap.active_workers);
    try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
    srv.requestStop();
    try testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{});
}

test "F1 race 4: atomic client_init_mutex->cl.mutex->ep.mutex linearization point at initial attach and reconnect adoption" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const relay_ws = @import("../transport/ws.zig");
    const relay_control = @import("../transport/relay_control.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const pkey = c.EVP_PKEY_Q_keygen(null, null, "ED25519") orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    _ = c.X509_set_version(cert, 2);
    _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600);
    _ = c.X509_set_pubkey(cert, pkey);
    const subj = c.X509_get_subject_name(cert);
    _ = c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0);
    _ = c.X509_set_issuer_name(cert, subj);
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, val.ptr) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca_f1_race4.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca_f1_race4.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    const target_peer = (try Identity.fromSeed(@splat(0xee))).peerId();
    const dialer_id = try Identity.fromSeed(@splat(0xef));
    var target_hex_buf: [64]u8 = undefined;
    const target_hex = relay_control.formatHex32Lower(target_peer.bytes, &target_hex_buf);

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const relay_addr = tcp_srv.socket.address;

    const LinServer = struct {
        ts: *std.Io.net.Server,
        io: std.Io,
        ctx: *c.SSL_CTX,
        ctl: TestServerAbortCtl,
        scope_hex: []const u8,
        ctrl_wake: wake.WakeSignal,
        stop: std.atomic.Value(bool) = .init(false),
        drop_epoch: std.atomic.Value(u32) = .init(0),
        upgraded_count: std.atomic.Value(u32) = .init(0),
        next_route_id: u64 = 20,

        fn dropCurrent(self: *@This()) void {
            _ = self.drop_epoch.fetchAdd(1, .acq_rel);
            self.ctrl_wake.signal();
        }

        fn requestStop(self: *@This()) void {
            self.stop.store(true, .release);
            _ = self.drop_epoch.fetchAdd(1, .acq_rel);
            self.ctrl_wake.signal();
        }

        fn tlsWriteAll(ssl: *c.SSL, data: []const u8) bool {
            var off: usize = 0;
            while (off < data.len) {
                var nw: usize = 0;
                if (c.SSL_write_ex(ssl, data.ptr + off, data.len - off, &nw) != 1 or nw == 0) return false;
                off += nw;
            }
            return true;
        }
        fn sendWsBinary(ssl: *c.SSL, payload: []const u8) bool {
            var hdr: [2]u8 = .{ 0x80 | @as(u8, relay_ws.opcode_binary), @intCast(payload.len) };
            return tlsWriteAll(ssl, &hdr) and tlsWriteAll(ssl, payload);
        }
        fn serveOne(self: *@This()) void {
            const conn = self.ts.accept(self.io) catch return;
            if (!self.ctl.register(0, conn)) {
                conn.close(self.io);
                return;
            }
            defer self.ctl.unregisterAndClose(0, &conn);
            const ssl = c.SSL_new(self.ctx) orelse return;
            defer {
                _ = c.SSL_shutdown(ssl);
                c.SSL_free(ssl);
            }
            const fd: c_int = if (@import("builtin").os.tag == .windows) @intCast(@intFromPtr(conn.socket.handle)) else conn.socket.handle;
            if (c.SSL_set_fd(ssl, fd) != 1 or c.SSL_accept(ssl) != 1) return;

            var req: [4096]u8 = undefined;
            var req_len: usize = 0;
            while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                var r: usize = 0;
                if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return;
                req_len += r;
            }
            var ws_key: []const u8 = "";
            var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
            while (lines.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                    ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                    break;
                }
            }
            const accept_key = relay_ws.computeAcceptKey(ws_key);
            var resp_buf: [512]u8 = undefined;
            var w: std.Io.Writer = .fixed(&resp_buf);
            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ relay_ws.subprotocol ++ "\r\n" ++ relay_control.scope_response_header ++ ": {s}\r\n\r\n",
                .{ accept_key, self.scope_hex },
            ) catch return;
            if (!tlsWriteAll(ssl, w.buffered())) return;

            const my_drop = self.drop_epoch.load(.acquire);
            _ = self.upgraded_count.fetchAdd(1, .acq_rel);

            var reg_buf: [9]u8 = undefined;
            reg_buf[0] = relay_ws.frame_registered;
            std.mem.writeInt(u64, reg_buf[1..9], self.next_route_id, .big);
            self.next_route_id += 1;
            if (!sendWsBinary(ssl, &reg_buf)) return;

            // Event-driven wait on client socket readiness, dropCurrent(), or stop (bounded 10s, zero 5ms poll).
            var drain: [64]u8 = undefined;
            const idle_dl = std.Io.Clock.awake.now(self.io).nanoseconds + 10 * std.time.ns_per_s;
            while (!self.stop.load(.acquire) and self.drop_epoch.load(.acquire) == my_drop) {
                const wout = self.ctrl_wake.waitMulti(self.io, &.{.{ .fd = conn.socket.handle, .want_read = true }}, idle_dl);
                if (wout.timed_out or self.stop.load(.acquire) or self.drop_epoch.load(.acquire) != my_drop) return;
                if (wout.isReadable(0) or wout.hasError(0)) {
                    var nr: usize = 0;
                    if (c.SSL_read_ex(ssl, &drain, drain.len, &nr) != 1 or nr == 0) return;
                }
            }
        }
        fn run(self: *@This()) void {
            defer self.ctl.worker_done.set(self.io);
            for (0..8) |_| {
                if (self.stop.load(.acquire)) return;
                self.serveOne();
            }
        }
    };

    var srv = LinServer{
        .ts = &tcp_srv,
        .io = io,
        .ctx = sctx,
        .ctl = .{ .io = io },
        .scope_hex = target_hex,
        .ctrl_wake = try wake.WakeSignal.init(),
    };
    defer srv.ctrl_wake.deinit();
    var srv_grp: std.Io.Group = .init;
    try srv_grp.concurrent(io, LinServer.run, .{&srv});
    defer {
        srv.requestStop();
        testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{}) catch |e| {
            std.debug.print("F1 scoped mock server cleanup failed: {s}\n", .{@errorName(e)});
        };
    }

    const HookGate = struct {
        my_io: std.Io,
        fired: std.atomic.Value(bool) = .init(false),
        entered: std.Io.Event = .unset,
        release: TestBoundedRelease,
        saw_initial: bool = false,

        fn onHook(ctx: ?*anyopaque, is_initial: bool) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.fired.swap(true, .acq_rel)) return;
            self.saw_initial = is_initial;
            self.entered.set(self.my_io);
            _ = self.release.waitRelease(4);
        }
    };

    const dial_cfg = @import("../transport/relay_client.zig").Config{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .timeout_ms = 3000,
        .reconnect = .{ .initial_ms = 25, .max_ms = 50, .max_attempts = 10 },
    };

    // -----------------------------------------------------------------------
    // Order 1A (Initial attach): concurrent host `submitRevokePeer` + `enrollPeer`
    // linearizes RIGHT BEFORE adoption acquires `client_init_mutex->cl.mutex->ep.mutex`
    // -> initial attach MUST fail `PeerRevoked` and NEVER mount!
    // -----------------------------------------------------------------------
    {
        var gate = HookGate{ .my_io = io, .release = .{ .io = io } };
        var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = dialer_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true },
        });
        defer {
            ep.shutdown();
            ep.deinit();
        }
        defer gate.release.release();
        var wc = TestWakeGate{ .io = io };
        try ep.setHostWaker(.{ .ctx = &wc, .wake_fn = TestWakeGate.wake });
        try ep.enrollPeer(target_peer, &.{});
        ep.state.?.test_before_relay_adopt_ctx = &gate;
        ep.state.?.test_before_relay_adopt_fn = HookGate.onHook;

        const op1 = try ep.submitAttachRelayDialer(dial_cfg, target_peer);
        try gate.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        try std.testing.expect(gate.saw_initial);

        // Concurrent host thread linearizes revoke + immediate re-enroll BEFORE `ep.mutex`!
        const rev_op = try ep.submitRevokePeer(target_peer);
        try ep.enrollPeer(target_peer, &.{});
        ep.state.?.test_before_relay_adopt_fn = null;
        gate.release.release();

        var got_op1: ?endpoint.OpResult = null;
        var got_rev = false;
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
        var evs: [16]endpoint.EndpointEvent = undefined;
        while (got_op1 == null or !got_rev) {
            const dr = ep.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| switch (ev) {
                .op_completed => |done| {
                    if (done.op_id.eql(op1)) got_op1 = done.result else if (done.op_id.eql(rev_op)) got_rev = true;
                },
            };
            if (got_op1 != null and got_rev) break;
            if (dr.has_more) continue;
            try wc.waitUntil(&ep, dl);
        }
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(got_op1.?));
        try std.testing.expectEqual(@as(anyerror, error.PeerRevoked), got_op1.?.err);
        try std.testing.expect(ep.relayStatus() == null);
        try gate.release.check();
    }

    // -----------------------------------------------------------------------
    // Order 1B (Initial attach): adoption commits atomically BEFORE `submitRevokePeer`
    // -> initial attach succeeds (`relay_dialer_attached`), AND subsequent
    //    `submitRevokePeer` deterministically revokes the newly active route!
    // Then Order 2A & 2B prove BOTH orders at RECONNECT adoption on the SAME Endpoint!
    // -----------------------------------------------------------------------
    {
        var after_init_gate = HookGate{ .my_io = io, .release = .{ .io = io } };
        var before_reconn_gate = HookGate{ .my_io = io, .release = .{ .io = io } };
        var after_reconn_gate = HookGate{ .my_io = io, .release = .{ .io = io } };
        var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = dialer_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true },
        });
        defer {
            ep.shutdown();
            ep.deinit();
        }
        defer {
            after_init_gate.release.release();
            before_reconn_gate.release.release();
            after_reconn_gate.release.release();
        }
        var wc = TestWakeGate{ .io = io };
        try ep.setHostWaker(.{ .ctx = &wc, .wake_fn = TestWakeGate.wake });
        try ep.enrollPeer(target_peer, &.{});
        ep.state.?.test_after_relay_adopt_ctx = &after_init_gate;
        ep.state.?.test_after_relay_adopt_fn = HookGate.onHook;

        const op1 = try ep.submitAttachRelayDialer(dial_cfg, target_peer);
        try after_init_gate.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        try std.testing.expect(after_init_gate.saw_initial);

        // Concurrent host thread calls `submitRevokePeer` right AFTER atomic adoption!
        const rev1 = try ep.submitRevokePeer(target_peer);
        ep.state.?.test_after_relay_adopt_fn = null;
        after_init_gate.release.release();

        var got_op1: ?endpoint.OpResult = null;
        var got_rev1 = false;
        const dl1 = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
        var evs: [16]endpoint.EndpointEvent = undefined;
        while (got_op1 == null or !got_rev1) {
            const dr = ep.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| switch (ev) {
                .op_completed => |done| {
                    if (done.op_id.eql(op1)) got_op1 = done.result else if (done.op_id.eql(rev1)) got_rev1 = true;
                },
            };
            if (got_op1 != null and got_rev1) break;
            if (dr.has_more) continue;
            try wc.waitUntil(&ep, dl1);
        }
        try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .relay_dialer_attached), std.meta.activeTag(got_op1.?));
        try std.testing.expectEqual(@as(u64, 1), ep.relayStatus().?.generation);
        // Newly active route MUST now be revoked (zero un-revoked zombie route)!
        try std.testing.expectError(error.PeerRevoked, ep.connectWithOptions(target_peer, "test/1", .{ .timeout_ms = 200 }));
        try after_init_gate.release.check();

        // Re-enroll target so we can prove Order 2A & 2B at RECONNECT adoption!
        try ep.enrollPeer(target_peer, &.{});
        const before_reconn_count = srv.upgraded_count.load(.acquire);

        // Order 2A (Reconnect adoption): `submitRevokePeer` + `enrollPeer` BEFORE atomic gate
        // -> stale reconnect discarded (NOT installed!), fresh authorized attempt installs gen 2!
        ep.state.?.test_before_relay_adopt_ctx = &before_reconn_gate;
        ep.state.?.test_before_relay_adopt_fn = HookGate.onHook;
        srv.dropCurrent();

        try before_reconn_gate.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        try std.testing.expect(!before_reconn_gate.saw_initial);
        const rev2 = try ep.submitRevokePeer(target_peer);
        try ep.enrollPeer(target_peer, &.{});
        ep.state.?.test_before_relay_adopt_fn = null;
        before_reconn_gate.release.release();

        _ = try wc.awaitOp(&ep, rev2, 3000);
        {
            const dl = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
            while (true) {
                const st = ep.relayStatus().?;
                if (st.phase == .online and st.generation == 2) break;
                try std.testing.expect(st.phase != .offline);
                _ = ep.drainEvents(&evs);
                try wc.waitUntil(&ep, dl);
            }
        }
        // Stale attempt was discarded and a second fresh attempt installed gen 2 (+2 upgrades)!
        try std.testing.expectEqual(before_reconn_count + 2, srv.upgraded_count.load(.acquire));
        try before_reconn_gate.release.check();

        // Order 2B (Reconnect adoption): adoption commits gen 3 atomically BEFORE `submitRevokePeer`
        // -> gen 3 becomes online AND subsequent `submitRevokePeer` deterministically revokes gen 3!
        ep.state.?.test_after_relay_adopt_ctx = &after_reconn_gate;
        ep.state.?.test_after_relay_adopt_fn = HookGate.onHook;
        srv.dropCurrent();

        try after_reconn_gate.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
        try std.testing.expect(!after_reconn_gate.saw_initial);
        const rev3 = try ep.submitRevokePeer(target_peer);
        ep.state.?.test_after_relay_adopt_fn = null;
        after_reconn_gate.release.release();

        _ = try wc.awaitOp(&ep, rev3, 3000);
        try std.testing.expectEqual(@as(u64, 3), ep.relayStatus().?.generation);
        try std.testing.expectError(error.PeerRevoked, ep.connectWithOptions(target_peer, "test/1", .{ .timeout_ms = 200 }));
        try after_reconn_gate.release.check();

        ep.shutdown();
        const snap = ep.budgetSnapshot();
        try std.testing.expectEqual(@as(usize, 0), snap.active_workers);
        try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
    }
    srv.requestStop();
    try testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{});
}

test "F2 invite API validation, non-blocking submit, and targeted repair revocation gate" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const host_id = try Identity.fromSeed(@splat(0xe1));
    const target_id = try Identity.fromSeed(@splat(0xe2));
    const other_id = try Identity.fromSeed(@splat(0xe3));
    const target_peer = target_id.peerId();
    const other_peer = other_id.peerId();

    var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host_id,
        .path_policy = .{ .allow_direct = false, .allow_relay = true },
    });
    defer {
        ep.shutdown();
        ep.deinit();
    }

    const relay_client = @import("../transport/relay_client.zig");
    const dummy_cfg = relay_client.Config{
        .address = .{ .ip4 = .loopback(1) },
        .server_name = "localhost",
        .timeout_ms = 200,
    };
    const secret: [32]u8 = @splat(0xab);

    // 1. Invite dialer rejects reconnect != null, all-zero claim secret, and self-target.
    var bad_reconn = dummy_cfg;
    bad_reconn.reconnect = .{ .initial_ms = 50, .max_ms = 100 };
    try std.testing.expectError(error.InvalidConfig, ep.attachRelayDialerInvite(bad_reconn, target_peer, secret));
    try std.testing.expectError(error.InvalidConfig, ep.submitAttachRelayDialerInvite(bad_reconn, target_peer, secret));
    try std.testing.expectError(error.InvalidConfig, ep.attachRelayDialerInvite(dummy_cfg, target_peer, @splat(0)));
    try std.testing.expectError(error.InvalidConfig, ep.submitAttachRelayDialerInvite(dummy_cfg, target_peer, @splat(0)));
    try std.testing.expectError(error.InvalidRoute, ep.submitAttachRelayDialerInvite(dummy_cfg, host_id.peerId(), secret));

    // 2. Host invite open/close validation: unregistered ALPN, invalid TTL, self-target, non-revoked target_peer, zero invite_id.
    try std.testing.expectError(error.ProtocolNotRegistered, ep.submitOpenRelayInvite(.{ .alpn = "octoii.pair/1" }));
    try ep.registerProtocol("octoii.pair/1", .{
        .admission_fn = struct {
            fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
                return .admit;
            }
        }.f,
    });
    try std.testing.expectError(error.InvalidInviteTtl, ep.openRelayInvite(.{ .alpn = "octoii.pair/1", .ttl_ms = 10 }));
    try std.testing.expectError(error.InvalidInviteTtl, ep.submitOpenRelayInvite(.{ .alpn = "octoii.pair/1", .ttl_ms = 999_999 }));
    try std.testing.expectError(error.InvalidRoute, ep.submitOpenRelayInvite(.{ .alpn = "octoii.pair/1", .target_peer = host_id.peerId() }));
    try std.testing.expectError(error.PeerNotRevoked, ep.submitOpenRelayInvite(.{ .alpn = "octoii.pair/1", .target_peer = target_peer }));
    try std.testing.expectError(error.InvalidInviteId, ep.closeRelayInvite(0, .{}));
    try std.testing.expectError(error.InvalidInviteId, ep.submitCloseRelayInvite(0, .{}));
    try std.testing.expectError(error.RelayNotAttached, ep.openRelayInvite(.{ .alpn = "octoii.pair/1" }));

    // 3. Non-blocking Busy when ep.mutex is held (zero host blocking).
    const st = ep.state.?;
    st.mutex.lockUncancelable(io);
    const busy_open = ep.submitOpenRelayInvite(.{ .alpn = "octoii.pair/1" });
    st.mutex.unlock(io);
    try std.testing.expectError(error.Busy, busy_open);

    // 4. Targeted repair revocation-generation isolation (no early enrollPeer!).
    try ep.enrollPeer(target_peer, &.{});
    try ep.revokePeer(target_peer);
    st.mutex.lockUncancelable(io);
    const rev1 = st.currentRevokeSeqLocked(target_peer) orelse return error.ExpectedRevokeSeq;
    try std.testing.expect(st.isRepairRevocationGenerationValidLocked(target_peer, rev1));
    try std.testing.expect(!st.isRepairRevocationGenerationValidLocked(other_peer, rev1));

    const ws = @import("../transport/ws.zig");
    var repair_route = ephemeral.EphemeralRelayRoute{
        .endpoint = st,
        .peer = target_peer,
        .route_id = ws.route_id_invite_flag | 77,
        .wss_gen = 1,
        .dgram_pair = undefined,
        .listener_ssl = null,
        .logical = .{ .ip4 = .loopback(2) },
        .created_ns = 0,
        .last_activity_ns = 0,
        .invite_id = 9,
        .invite_alpn_len = @intCast("octoii.pair/1".len),
        .invite_repair_rev_seq = rev1,
        .invite_expires_ns = 10_000 * std.time.ns_per_ms,
    };
    @memcpy(repair_route.invite_alpn_buf[0.."octoii.pair/1".len], "octoii.pair/1");

    const repair_origin: ConnectionOrigin = .{ .relay_invite = .{
        .invite_id = 9,
        .listener_generation = 1,
        .listener_lease_id = 1,
        .targeted_repair = true,
    } };
    // Exact revoked target on exact repair ALPN is ALLOWED without early enrollPeer before expiry!
    try std.testing.expect(!ephemeral.isInboundConnRevokedLocked(st, target_peer, rev1, &repair_route, "octoii.pair/1", repair_origin, false, 5_000 * std.time.ns_per_ms));
    // At exact expiry boundary (`now_ns == invite_expires_ns`), invite route is IMMEDIATELY rejected!
    try std.testing.expect(ephemeral.isInboundConnRevokedLocked(st, target_peer, rev1, &repair_route, "octoii.pair/1", repair_origin, false, 10_000 * std.time.ns_per_ms));
    // Ordinary service ALPN on the same repair route is STRICTLY REJECTED!
    try std.testing.expect(ephemeral.isInboundConnRevokedLocked(st, target_peer, rev1, &repair_route, "octoii.svc/1", repair_origin, false, 5_000 * std.time.ns_per_ms));
    // Wrong peer on the repair route is STRICTLY REJECTED!
    try std.testing.expect(ephemeral.isInboundConnRevokedLocked(st, other_peer, rev1, &repair_route, "octoii.pair/1", repair_origin, false, 5_000 * std.time.ns_per_ms));
    // Ordinary non-invite route STILL strictly rejects the revoked peer!
    try std.testing.expect(ephemeral.isInboundConnRevokedLocked(st, target_peer, rev1, null, "octoii.pair/1", .{ .direct = {} }, false, 5_000 * std.time.ns_per_ms));
    st.mutex.unlock(io);

    // Second revokePeer bumps revocation generation -> immediately invalidates repair_route!
    try ep.revokePeer(target_peer);
    st.mutex.lockUncancelable(io);
    const rev2 = st.currentRevokeSeqLocked(target_peer).?;
    try std.testing.expect(rev2 > rev1);
    try std.testing.expect(!st.isRepairRevocationGenerationValidLocked(target_peer, rev1));
    try std.testing.expect(ephemeral.isInboundConnRevokedLocked(st, target_peer, rev1, &repair_route, "octoii.pair/1", repair_origin, false, 5_000 * std.time.ns_per_ms));
    st.mutex.unlock(io);
}

test "F2 production adapter: unsent staged invite cancel never transmits and second revoke closes repair invite" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const ws = @import("../transport/ws.zig");
    const relay_control = @import("../transport/relay_control.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const pkey = c.EVP_PKEY_Q_keygen(null, null, "ED25519") orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pkey);
    const cert = c.X509_new() orelse return error.OpenSslError;
    defer c.X509_free(cert);
    _ = c.X509_set_version(cert, 2);
    _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -60);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600);
    _ = c.X509_set_pubkey(cert, pkey);
    const subj = c.X509_get_subject_name(cert);
    _ = c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0);
    _ = c.X509_set_issuer_name(cert, subj);
    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
    const addExt = struct {
        fn f(x: *c.X509, ctx: *c.X509V3_CTX, nid: c_int, val: [:0]const u8) !void {
            const ext = c.X509V3_EXT_conf_nid(null, ctx, nid, val.ptr) orelse return error.OpenSslError;
            defer c.X509_EXTENSION_free(ext);
            if (c.X509_add_ext(x, ext, -1) != 1) return error.OpenSslError;
        }
    }.f;
    try addExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
    try addExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
    try addExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
    try addExt(cert, &v3ctx, c.NID_subject_alt_name, "DNS:localhost");
    if (c.X509_sign(cert, pkey, null) <= 0) return error.OpenSslError;

    const ca_bio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
    defer _ = c.BIO_free(ca_bio);
    if (c.PEM_write_bio_X509(ca_bio, cert) != 1) return error.OpenSslError;
    var ca_ptr: [*c]u8 = null;
    const ca_len: usize = @intCast(c.BIO_get_mem_data(ca_bio, &ca_ptr));
    try tmp.dir.writeFile(io, .{ .sub_path = "ca_f2_ctrl.pem", .data = ca_ptr[0..ca_len] });
    const ca_path_z = try tmp.dir.realPathFileAlloc(io, "ca_f2_ctrl.pem", alloc);
    defer alloc.free(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    if (c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(sctx, cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(sctx, pkey) != 1) return error.OpenSslError;

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const relay_addr = tcp_srv.socket.address;

    const MiniF2Server = struct {
        ts: *std.Io.net.Server,
        io: std.Io,
        ctx: *c.SSL_CTX,
        ctl: TestServerAbortCtl,
        stop: std.atomic.Value(bool) = .init(false),
        last_ping_tag: std.atomic.Value(u64) = .init(0),
        ping_ev: std.Io.Event = .unset,
        rx_open_count: std.atomic.Value(u32) = .init(0),
        rx_close_count: std.atomic.Value(u32) = .init(0),
        rx_close_ev: std.Io.Event = .unset,
        last_closed_invite: std.atomic.Value(u64) = .init(0),

        fn acceptTls(self: *@This(), slot: usize) ?struct { stream: std.Io.net.Stream, ssl: *c.SSL } {
            const stream = self.ts.accept(self.io) catch return null;
            if (!self.ctl.register(slot, stream)) {
                stream.close(self.io);
                return null;
            }
            var keep_stream = false;
            defer if (!keep_stream) self.ctl.unregisterAndClose(slot, &stream);
            const ssl = c.SSL_new(self.ctx) orelse return null;
            var keep_ssl = false;
            defer if (!keep_ssl) c.SSL_free(ssl);
            _ = c.SSL_set_fd(ssl, stream.socket.handle);
            if (c.SSL_accept(ssl) != 1) return null;
            keep_ssl = true;
            keep_stream = true;
            return .{ .stream = stream, .ssl = ssl };
        }

        fn sendWsBinary(ssl: *c.SSL, payload: []const u8) bool {
            var out: [512]u8 = undefined;
            var pos: usize = 0;
            out[0] = 0x82;
            if (payload.len <= 125) {
                out[1] = @intCast(payload.len);
                pos = 2;
            } else {
                out[1] = 126;
                std.mem.writeInt(u16, out[2..4], @intCast(payload.len), .big);
                pos = 4;
            }
            @memcpy(out[pos .. pos + payload.len], payload);
            return c.SSL_write(ssl, &out, @intCast(pos + payload.len)) > 0;
        }

        fn tlsReadExact(ssl: *c.SSL, out: []u8) bool {
            var off: usize = 0;
            while (off < out.len) {
                var nr: usize = 0;
                if (c.SSL_read_ex(ssl, out.ptr + off, out.len - off, &nr) != 1 or nr == 0) return false;
                off += nr;
            }
            return true;
        }

        fn run(self: *@This()) void {
            defer self.ctl.worker_done.set(self.io);
            const ctrl = self.acceptTls(0) orelse return;
            defer {
                c.SSL_free(ctrl.ssl);
                self.ctl.unregisterAndClose(0, &ctrl.stream);
            }
            var req: [4096]u8 = undefined;
            var rlen: usize = 0;
            while (rlen < req.len) {
                const n = c.SSL_read(ctrl.ssl, &req[rlen], @intCast(req.len - rlen));
                if (n <= 0) return;
                rlen += @intCast(n);
                if (std.mem.indexOf(u8, req[0..rlen], "\r\n\r\n") != null) break;
            }
            const kpos = std.mem.indexOf(u8, req[0..rlen], "Sec-WebSocket-Key: ") orelse return;
            const kstart = kpos + "Sec-WebSocket-Key: ".len;
            const kend = std.mem.indexOfPos(u8, req[0..rlen], kstart, "\r\n") orelse return;
            const acc = ws.computeAcceptKey(req[kstart..kend]);
            var rbuf: [512]u8 = undefined;
            const resp = std.fmt.bufPrint(
                &rbuf,
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: octoii-relay-control.v1\r\n\r\n",
                .{acc},
            ) catch return;
            if (c.SSL_write(ctrl.ssl, resp.ptr, @intCast(resp.len)) <= 0) return;

            var hbuf: [64]u8 = undefined;
            const hwire = relay_control.encodeHello(&hbuf, .{
                .flags = relay_control.cap_required_f2,
                .max_contacts = 4,
                .binding_nonce = @splat(0x55),
            }) catch return;
            if (!sendWsBinary(ctrl.ssl, hwire)) return;

            const data = self.acceptTls(1) orelse return;
            defer {
                c.SSL_free(data.ssl);
                self.ctl.unregisterAndClose(1, &data.stream);
            }
            var dreq: [4096]u8 = undefined;
            var drlen: usize = 0;
            while (drlen < dreq.len) {
                const n = c.SSL_read(data.ssl, &dreq[drlen], @intCast(dreq.len - drlen));
                if (n <= 0) return;
                drlen += @intCast(n);
                if (std.mem.indexOf(u8, dreq[0..drlen], "\r\n\r\n") != null) break;
            }
            const dkpos = std.mem.indexOf(u8, dreq[0..drlen], "Sec-WebSocket-Key: ") orelse return;
            const dkstart = dkpos + "Sec-WebSocket-Key: ".len;
            const dkend = std.mem.indexOfPos(u8, dreq[0..drlen], dkstart, "\r\n") orelse return;
            const dacc = ws.computeAcceptKey(dreq[dkstart..dkend]);
            const dresp = std.fmt.bufPrint(
                &rbuf,
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: octoii-relay.v1\r\n\r\n",
                .{dacc},
            ) catch return;
            if (c.SSL_write(data.ssl, dresp.ptr, @intCast(dresp.len)) <= 0) return;
            const reg_frame = [_]u8{ 0x01, 0, 0, 0, 0, 0, 0, 0, 0 };
            if (!sendWsBinary(data.ssl, &reg_frame)) return;
            var bbuf: [16]u8 = undefined;
            const bwire = relay_control.encodeBound(&bbuf, 42) catch return;
            if (!sendWsBinary(ctrl.ssl, bwire)) return;

            var payload_buf: [4096]u8 = undefined;
            while (!self.stop.load(.acquire)) {
                var hdr2: [2]u8 = undefined;
                if (!tlsReadExact(ctrl.ssl, &hdr2)) return;
                const opcode: u4 = @truncate(hdr2[0] & 0x0f);
                const masked = (hdr2[1] & 0x80) != 0;
                var plen: usize = hdr2[1] & 0x7f;
                if (plen == 126) {
                    var ext: [2]u8 = undefined;
                    if (!tlsReadExact(ctrl.ssl, &ext)) return;
                    plen = std.mem.readInt(u16, &ext, .big);
                } else if (plen == 127) {
                    var ext8: [8]u8 = undefined;
                    if (!tlsReadExact(ctrl.ssl, &ext8)) return;
                    plen = @intCast(std.mem.readInt(u64, &ext8, .big));
                }
                var mask: [4]u8 = @splat(0);
                if (masked and !tlsReadExact(ctrl.ssl, &mask)) return;
                if (plen > payload_buf.len) return;
                if (plen > 0 and !tlsReadExact(ctrl.ssl, payload_buf[0..plen])) return;
                if (masked) {
                    for (payload_buf[0..plen], 0..) |*b, idx| b.* ^= mask[idx & 3];
                }
                if (opcode == ws.opcode_close) return;
                if (opcode == ws.opcode_ping) {
                    if (plen >= 8) {
                        self.last_ping_tag.store(std.mem.readInt(u64, payload_buf[0..8], .big), .release);
                        self.ping_ev.set(self.io);
                    }
                    var pbuf: [140]u8 = undefined;
                    pbuf[0] = 0x8A;
                    pbuf[1] = @intCast(plen);
                    @memcpy(pbuf[2 .. 2 + plen], payload_buf[0..plen]);
                    if (c.SSL_write(ctrl.ssl, &pbuf, @intCast(2 + plen)) <= 0) return;
                    continue;
                }
                if (opcode != ws.opcode_binary or plen == 0) continue;
                const payload = payload_buf[0..plen];
                switch (payload[0]) {
                    relay_control.frame_ctrl_open_invite => {
                        const oi = relay_control.decodeOpenInvite(payload) catch return;
                        _ = self.rx_open_count.fetchAdd(1, .acq_rel);
                        var abuf: [64]u8 = undefined;
                        const ack = relay_control.encodeInviteAck(&abuf, .{
                            .request_id = oi.request_id,
                            .listener_lease_id = oi.listener_lease_id,
                            .invite_id = oi.invite_id,
                            .effective_ttl_ms = oi.ttl_ms,
                        }) catch return;
                        if (!sendWsBinary(ctrl.ssl, ack)) return;
                    },
                    relay_control.frame_ctrl_close_invite => {
                        const ci = relay_control.decodeCloseInvite(payload) catch return;
                        _ = self.rx_close_count.fetchAdd(1, .acq_rel);
                        self.last_closed_invite.store(ci.invite_id, .release);
                        self.rx_close_ev.set(self.io);
                        var cbuf: [64]u8 = undefined;
                        const closed = relay_control.encodeInviteClosed(&cbuf, .{
                            .request_id = ci.request_id,
                            .listener_lease_id = ci.listener_lease_id,
                            .invite_id = ci.invite_id,
                            .reason = .host_closed,
                        }) catch return;
                        if (!sendWsBinary(ctrl.ssl, closed)) return;
                    },
                    else => {},
                }
            }
        }
    };

    var srv = MiniF2Server{ .ts = &tcp_srv, .io = io, .ctx = sctx, .ctl = .{ .io = io } };
    var srv_grp: std.Io.Group = .init;
    try srv_grp.concurrent(io, MiniF2Server.run, .{&srv});
    defer {
        srv.stop.store(true, .release);
        testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{}) catch |e| {
            std.debug.print("F2 MiniF2Server cleanup failed: {s}\n", .{@errorName(e)});
        };
    }

    const host_id = try Identity.fromSeed(@splat(0xe5));
    const peer_r = (try Identity.fromSeed(@splat(0xe6))).peerId();

    var h1 = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host_id,
        .path_policy = .{ .allow_direct = false, .allow_relay = true },
    });
    defer {
        h1.shutdown();
        h1.deinit();
    }
    var wc = TestWakeGate{ .io = io };
    try h1.setHostWaker(.{ .ctx = &wc, .wake_fn = TestWakeGate.wake });
    try h1.registerProtocol("octoii.pair/1", .{
        .admission_fn = struct {
            fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
                return .admit;
            }
        }.f,
    });

    try h1.attachRelayHost(.{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .timeout_ms = 2000,
    });

    // 1. Revoke peer_r and open a targeted repair invite via M2 async API.
    try h1.enrollPeer(peer_r, &.{});
    try h1.revokePeer(peer_r);
    const open_op = try h1.submitOpenRelayInvite(.{
        .alpn = "octoii.pair/1",
        .ttl_ms = 20_000,
        .target_peer = peer_r,
        .timeout_ms = 2000,
    });
    const open_res = try wc.awaitOp(&h1, open_op, 2500);
    const inv1 = open_res.relay_invite_opened;
    try std.testing.expectEqual(@as(u64, 42), inv1.bound_lease_id);
    try std.testing.expect(!relay_control.isAllZero32(inv1.claim_secret));
    try std.testing.expectEqual(@as(u32, 1), srv.rx_open_count.load(.acquire));

    // 2. Freeze active_control TX, stage a second open invite, cancel it BEFORE first handoff,
    //    unfreeze TX, and prove the mock server NEVER receives that canceled 0x20!
    const ep_st = h1.state.?;
    const rs = ep_st.relay_session_atomic.load(.acquire).?;
    const CtrlAct = enum { freeze_and_ping, unfreeze, has_pending };
    const runCtrl = struct {
        fn f(ep: *EndpointState, sess: *RelaySession, act: CtrlAct) !bool {
            const Cmd = struct {
                node: cmd.CmdNode,
                sess: *RelaySession,
                act: CtrlAct,
                ok: bool = false,
                fn exec(n: *cmd.CmdNode) void {
                    const self: *@This() = @fieldParentPtr("node", n);
                    const ctrl = self.sess.active_control orelse return;
                    switch (self.act) {
                        .freeze_and_ping => {
                            ctrl.test_tx_byte_budget.store(0, .release);
                            ctrl.queuePingNonBlock() catch {};
                            self.ok = ctrl.wantsWrite();
                        },
                        .unfreeze => {
                            ctrl.test_tx_byte_budget.store(-1, .release);
                            self.ok = true;
                        },
                        .has_pending => {
                            self.ok = !self.sess.pending_ctrl_tx.isEmpty();
                        },
                    }
                }
            };
            var op = Cmd{ .node = .{ .exec = Cmd.exec }, .sess = sess, .act = act };
            if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;
            return op.ok;
        }
    }.f;

    try std.testing.expect(try runCtrl(ep_st, rs, .freeze_and_ping));
    const canceled_op = try h1.submitOpenRelayInvite(.{
        .alpn = "octoii.pair/1",
        .ttl_ms = 10_000,
        .timeout_ms = 2000,
    });
    // Causal barrier: guarantees Reactor drained inbox and staged 0x20 into pending_ctrl_tx.
    try testReactorFullTurnBarrier(ep_st);
    try std.testing.expect(try runCtrl(ep_st, rs, .has_pending));
    h1.cancelOp(canceled_op);
    try std.testing.expect(try runCtrl(ep_st, rs, .unfreeze));
    const canceled_res = try wc.awaitOp(&h1, canceled_op, 2500);
    try std.testing.expectEqual(@as(anyerror, error.Canceled), canceled_res.err);
    // Causal TCP FIFO sentinel-ping fence: proves server read past sentinel and saw ZERO canceled 0x20!
    try testAwaitControlWireFlush(ep_st, rs, io, &srv.last_ping_tag, &srv.ping_ev, 4000);
    // Server MUST still have rx_open_count == 1 (unsent canceled 0x20 NEVER transmitted!).
    try std.testing.expectEqual(@as(u32, 1), srv.rx_open_count.load(.acquire));

    // 3. Second revokePeer(peer_r) invalidates the open targeted repair invite and transmits 0x22!
    try h1.revokePeer(peer_r);
    try srv.rx_close_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
    try std.testing.expectEqual(@as(u32, 1), srv.rx_close_count.load(.acquire));
    try std.testing.expectEqual(inv1.invite_id, srv.last_closed_invite.load(.acquire));

    h1.shutdown();
    const snap = h1.budgetSnapshot();
    try std.testing.expectEqual(@as(usize, 0), snap.active_workers);
    try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
    srv.stop.store(true, .release);
    try testAbortServerAndJoin(io, &srv.ctl, &srv_grp, &tcp_srv, &[_]*TestBoundedRelease{});
}

test "F2 invite route lifecycle: immune to ordinary eviction, idle TTL, and contact-route promotion" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const ws = @import("../transport/ws.zig");
    const contact_sync = @import("../routing/contact_sync.zig");
    const invite_window_mod = @import("../routing/invite_window.zig");
    const reactor_mod = @import("../runtime/reactor.zig");

    const host_id = Identity.generate(io);
    const peer_u = Identity.generate(io).peerId();
    const peer_b = Identity.generate(io).peerId();

    var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{
            .max_connections = 1,
            .max_connections_per_peer = 1,
            .max_handshakes = 1, // max_eph = 2
            .max_handshakes_per_peer = 1,
            .dial_timeout_ms = 50,
        },
    });
    defer {
        ep.shutdown();
        ep.deinit();
    }

    const st = ep.state.?;
    const l = st.listener.?;
    const now0: i96 = 10_000 * std.time.ns_per_ms;
    const inv_expires_ns: i96 = now0 + 5_000 * std.time.ns_per_ms;
    const inv_route_id: u64 = ws.route_id_invite_flag | 10;
    const ord_route_1: u64 = 1;
    const ord_route_2: u64 = 2;
    const ord_route_u: u64 = 20;

    const RunOnWriter = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        l: *ListenerEngine,
        peer_u: PeerId,
        peer_b: PeerId,
        now0: i96,
        inv_expires_ns: i96,
        err: ?anyerror = null,

        fn exec(n: *cmd.CmdNode) void {
            const self: *@This() = @alignCast(@fieldParentPtr("node", n));
            self.run() catch |e| {
                self.err = e;
            };
        }

        fn run(self: *@This()) !void {
            const l_eng = self.l;
            const ep_st = self.ep;
            const logical_ip = std.Io.net.IpAddress{ .ip4 = .loopback(2) };
            var torn: ephemeral.TornInviteList = .{};
            defer {
                for (torn.items[0..torn.len]) |r| {
                    ephemeral.purgeUnclaimedInviteConnectionsOnWriter(ep_st, r, error.ConnectionLost);
                    r.release();
                }
            }
            {
                l_eng.mutex.lockUncancelable(ep_st.io);
                defer l_eng.mutex.unlock(ep_st.io);
                l_eng.active_relay_gen = 1;
                l_eng.ephemeral_idle_ttl_ms = 50;

                // 1. Ordinary findOrCreate MUST reject invite-flagged route_ids!
                try std.testing.expectError(
                    error.InvalidConfig,
                    ephemeral.findOrCreateEphemeralRouteLocked(ep_st, l_eng, self.peer_u, inv_route_id, 1, logical_ip, self.now0),
                );
                // Invite creation MUST reject unflagged ordinary route_ids!
                try std.testing.expectError(
                    error.InvalidConfig,
                    ephemeral.createInviteEphemeralRouteLocked(ep_st, l_eng, self.peer_u, ord_route_1, 1, 7, "octoii.pair/1", 0, self.inv_expires_ns, logical_ip, self.now0),
                );

                // 2. Install idle invite route (`active_refs == 0`) + active ordinary route (`active_refs == 1`) filling max_eph=2.
                const inv_r = try ephemeral.createInviteEphemeralRouteLocked(
                    ep_st,
                    l_eng,
                    self.peer_u,
                    inv_route_id,
                    1,
                    7,
                    "octoii.pair/1",
                    0,
                    self.inv_expires_ns,
                    logical_ip,
                    self.now0,
                );
                _ = c.SSL_handle_events(inv_r.listener_ssl.?);
                const ord_r1 = try ephemeral.findOrCreateEphemeralRouteLocked(ep_st, l_eng, self.peer_b, ord_route_1, 1, logical_ip, self.now0);
                ord_r1.retain();
                defer ord_r1.release();
                ord_r1.active_refs = 1; // prevent ord_r1 eviction
                defer ord_r1.active_refs = 0;

                // Ordinary route pressure MUST fail with CapacityReached rather than evicting the idle invite route!
                try std.testing.expectError(
                    error.CapacityReached,
                    ephemeral.findOrCreateEphemeralRouteLocked(ep_st, l_eng, self.peer_b, ord_route_2, 1, logical_ip, self.now0 + 10 * std.time.ns_per_ms),
                );
                try std.testing.expect(!inv_r.detached);
                try std.testing.expectEqual(@as(usize, 2), l_eng.ephemeral_routes.items.len);

                // 3. Advance 1,000ms (20x past ordinary 50ms idle_ttl & 50ms dial_timeout, still < 5,000ms invite TTL).
                //    Idle invite route MUST remain alive and report exact `invite_expires_ns` deadline (zero busy-spin)!
                const mid_ns = self.now0 + 1_000 * std.time.ns_per_ms;
                _ = ephemeral.tickEphemeralRoutesLocked(ep_st, l_eng, mid_ns, &torn);
                try std.testing.expectEqual(@as(usize, 0), torn.len);
                try std.testing.expect(!inv_r.detached);
                try std.testing.expect(!inv_r.invite_closed_atomic.load(.acquire));
                const inv_dl = reactor_mod.nextEphemeralRouteDeadlineNs(ep_st, l_eng, inv_r, mid_ns);
                try std.testing.expectEqual(@as(?i96, self.inv_expires_ns), inv_dl);

                // 4. Advance to EXACT expiry boundary (`now_ns == invite_expires_ns`):
                //    invite route MUST tear down cleanly!
                ord_r1.active_refs = 0;
                _ = ephemeral.tickEphemeralRoutesLocked(ep_st, l_eng, self.inv_expires_ns, &torn);
                try std.testing.expectEqual(@as(usize, 1), torn.len);
                try std.testing.expectEqual(inv_r, torn.items[0]);
                try std.testing.expect(inv_r.detached);
                try std.testing.expect(inv_r.invite_closed_atomic.load(.acquire));
            }
            for (torn.items[0..torn.len]) |r| {
                ephemeral.purgeUnclaimedInviteConnectionsOnWriter(ep_st, r, error.ConnectionLost);
                r.release();
            }
            torn.len = 0;

            // 5. Simulate managed-host RelaySession where `peer_u` IS ALREADY an applied ordinary contact!
            //    A late packet carrying the flagged `inv_route_id` MUST BE DROPPED (NEVER auto-create an
            //    ordinary route), while an ordinary unflagged `ord_route_u` for the SAME `peer_u` SUCCEEDS!
            var fake_sess = RelaySession{
                .role = .listener,
                .mode = .managed_host,
                .listener = l_eng,
                .reactor_wss_gen = 1,
                .contact_sync = contact_sync.Machine.init(ep_st.id.peerId()),
                .invite_window = invite_window_mod.Machine.init(ep_st.id.peerId()),
            };
            _ = fake_sess.contact_sync.?.onBound(1, 55, 64);
            const sub = try fake_sess.contact_sync.?.onSubmitSync(1, 1, &.{self.peer_u}, self.now0, 5000 * std.time.ns_per_ms);
            const req_id = sub.send_sync.request_id;
            _ = fake_sess.contact_sync.?.markTransmitted(req_id);
            _ = fake_sess.contact_sync.?.onSyncAck(1, .{ .request_id = req_id, .listener_lease_id = 55, .applied_revision = 1, .contact_count = 1 });
            try std.testing.expect(fake_sess.contact_sync.?.isAppliedContact(self.peer_u));

            // Late packet on flagged invite route_id -> MUST NOT create any route!
            const dummy_pkt = [_]u8{ 0xc0, 0x00, 0x00, 0x00, 0x01 };
            relay_session.dispatchRelayEventOnReactor(
                ep_st,
                &fake_sess,
                .{ .packet = .{ .peer = self.peer_u, .route_id = inv_route_id, .data = &dummy_pkt } },
                1,
                self.inv_expires_ns + 10 * std.time.ns_per_ms,
            );
            {
                l_eng.mutex.lockUncancelable(ep_st.io);
                defer l_eng.mutex.unlock(ep_st.io);
                try std.testing.expect(ephemeral.findExistingEphemeralRouteLocked(l_eng, self.peer_u, inv_route_id, 1) == null);
            }

            // Independent ordinary unflagged route_id for the SAME peer_u -> MUST create ordinary route!
            relay_session.dispatchRelayEventOnReactor(
                ep_st,
                &fake_sess,
                .{ .packet = .{ .peer = self.peer_u, .route_id = ord_route_u, .data = &dummy_pkt } },
                1,
                self.inv_expires_ns + 20 * std.time.ns_per_ms,
            );
            {
                l_eng.mutex.lockUncancelable(ep_st.io);
                defer l_eng.mutex.unlock(ep_st.io);
                const created_ord = ephemeral.findExistingEphemeralRouteLocked(l_eng, self.peer_u, ord_route_u, 1);
                try std.testing.expect(created_ord != null);
                try std.testing.expect(!created_ord.?.isInviteRoute());
                // Clean up ordinary route before leaving.
                while (l_eng.ephemeral_routes.items.len > 0) {
                    const rr = l_eng.ephemeral_routes.swapRemove(0);
                    rr.detached = true;
                    rr.clearPackets();
                    rr.releaseControlBudget();
                    rr.release();
                }
            }
        }
    };

    var op = RunOnWriter{
        .node = .{ .exec = RunOnWriter.exec },
        .ep = st,
        .l = l,
        .peer_u = peer_u,
        .peer_b = peer_b,
        .now0 = now0,
        .inv_expires_ns = inv_expires_ns,
    };
    try std.testing.expect(st.submitReactorCmd(&op.node));
    if (op.err) |e| return e;
}

test "F2 invite teardown purges unclaimed accept_queue connections and rejects slow AdmissionFn completions" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const ws = @import("../transport/ws.zig");

    const host_id = Identity.generate(io);
    const cli_id = Identity.generate(io);

    const Gate = struct {
        pause_enabled: std.atomic.Value(bool) = .init(false),
        entered_ev: std.Io.Event = .unset,
        release: TestBoundedRelease,
        io: std.Io,

        fn admit(ctx: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (self.pause_enabled.load(.acquire)) {
                self.entered_ev.set(self.io);
                if (!self.release.waitRelease(4)) return .deny;
            }
            return .admit;
        }
    };
    var admission_done_ev: std.Io.Event = .unset;
    var gate = Gate{ .io = io, .release = .{ .io = io } };
    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    // LIFO defer: unblocks slow AdmissionFn BEFORE `srv.shutdown()` joins admission workers.
    defer gate.release.release();
    var wc_srv = TestWakeGate{ .io = io };
    try srv.setHostWaker(.{ .ctx = &wc_srv, .wake_fn = TestWakeGate.wake });

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
    });
    defer {
        cli.shutdown();
        cli.deinit();
    }

    try srv.registerProtocol("octoii.pair/1", .{
        .admission_ctx = &gate,
        .admission_fn = Gate.admit,
    });

    const st_srv = srv.state.?;
    const l_srv = st_srv.listener.?;
    const base_workers = srv.budgetSnapshot().active_workers;
    const cli_peer = cli_id.peerId();
    const host_peer = host_id.peerId();
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(2) };

    // Helper: pump packets bidirectionally between `cli`'s client route and `srv`'s invite route.
    const installInvite = struct {
        fn f(ep: *EndpointState, l: *ListenerEngine, peer: PeerId, route_id: u64, invite_id: u64) !*EphemeralRelayRoute {
            const Op = struct {
                node: cmd.CmdNode,
                ep: *EndpointState,
                l: *ListenerEngine,
                peer: PeerId,
                route_id: u64,
                invite_id: u64,
                out: ?*EphemeralRelayRoute = null,
                fn exec(n: *cmd.CmdNode) void {
                    const self: *@This() = @alignCast(@fieldParentPtr("node", n));
                    const now_ns = std.Io.Clock.awake.now(self.ep.io).nanoseconds;
                    self.l.mutex.lockUncancelable(self.ep.io);
                    defer self.l.mutex.unlock(self.ep.io);
                    self.l.active_relay_gen = 1;
                    self.out = ephemeral.createInviteEphemeralRouteLocked(
                        self.ep,
                        self.l,
                        self.peer,
                        self.route_id,
                        1,
                        self.invite_id,
                        "octoii.pair/1",
                        0,
                        now_ns + 30_000 * std.time.ns_per_ms,
                        .{ .ip4 = .loopback(2) },
                        now_ns,
                    ) catch null;
                }
            };
            var op = Op{ .node = .{ .exec = Op.exec }, .ep = ep, .l = l, .peer = peer, .route_id = route_id, .invite_id = invite_id };
            if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;
            return op.out orelse error.OpenSslError;
        }
    }.f;

    const teardownInvite = struct {
        fn f(ep: *EndpointState, l: *ListenerEngine, invite_id: u64) void {
            const Op = struct {
                node: cmd.CmdNode,
                ep: *EndpointState,
                l: *ListenerEngine,
                invite_id: u64,
                fn exec(n: *cmd.CmdNode) void {
                    const self: *@This() = @alignCast(@fieldParentPtr("node", n));
                    self.l.mutex.lockUncancelable(self.ep.io);
                    const det = ephemeral.teardownInviteEphemeralRouteLocked(self.ep, self.l, self.invite_id, error.ConnectionLost);
                    self.l.mutex.unlock(self.ep.io);
                    if (det) |r| {
                        ephemeral.purgeUnclaimedInviteConnectionsOnWriter(self.ep, r, error.ConnectionLost);
                        r.release();
                    }
                }
            };
            var op = Op{ .node = .{ .exec = Op.exec }, .ep = ep, .l = l, .invite_id = invite_id };
            _ = ep.submitReactorCmd(&op.node);
        }
    }.f;

    // Attach synthetic in-memory client relay route on `cli` targeting `host_peer`.
    const st_cli = cli.state.?;
    const c_eng = try ensureClientEngine(st_cli, .ip4);
    var cr_val = path.Route{
        .logical = logical,
        .peer = host_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .wss_gen = 1,
        .tracker = &st_cli.tracker,
    };
    var cr_ptrs = [_]*path.Route{&cr_val};
    var cli_slots = [_]RelayPeerSlot{.{
        .peer = host_peer,
        .initial = .relay,
        .client_route = &cr_val,
    }};
    var cli_sess = RelaySession{
        .role = .dialer,
        .client = c_eng,
        .client_routes = &cr_ptrs,
        .peers = &cli_slots,
    };
    c_eng.mutex.lockUncancelable(io);
    c_eng.port.routes = &cr_ptrs;
    c_eng.port.strict_routes = true;
    c_eng.mutex.unlock(io);
    st_cli.relay_session = &cli_sess;
    defer {
        st_cli.relay_session = null;
        c_eng.mutex.lockUncancelable(io);
        cr_val.stopProbing();
        cr_val.clear();
        c_eng.port.routes = &.{};
        c_eng.port.strict_routes = false;
        c_eng.mutex.unlock(io);
    }
    try cli.enrollPeer(host_peer, &.{.{ .address = logical }});
    const cr = &cr_val;

    // --- Part A: Unclaimed connection in `accept_queue` purged immediately on invite teardown ---
    const inv_r1 = try installInvite(st_srv, l_srv, cli_peer, ws.route_id_invite_flag | 101, 101);
    inv_r1.retain();
    defer inv_r1.release();
    var bridge_a: TestMemBridge = undefined;
    try bridge_a.start(io, st_srv, l_srv, inv_r1, st_cli, c_eng, cr);
    defer bridge_a.stopAndJoin();
    var conn_a = try cli.connect(host_peer, "octoii.pair/1");
    defer conn_a.close();

    // Wait (event-driven via `st_srv.cond`) until the admitted connection sits UNCLAIMED in `accept_queue`.
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
        st_srv.mutex.lockUncancelable(io);
        defer st_srv.mutex.unlock(io);
        while (st_srv.protocols.get("octoii.pair/1").?.accept_queue.items.len < 1) {
            const timed_out = try st_srv.cond.waitCancelable(io, &st_srv.mutex, dl, null, null, null, null);
            if (timed_out) return error.DeadlineExceeded;
        }
    }

    // Tear down invite BEFORE application calls accept -> unclaimed connection MUST vanish immediately!
    bridge_a.stopAndJoin();
    teardownInvite(st_srv, l_srv, 101);

    st_srv.mutex.lockUncancelable(io);
    const qlen_after = st_srv.protocols.get("octoii.pair/1").?.accept_queue.items.len;
    st_srv.mutex.unlock(io);
    try std.testing.expectEqual(@as(usize, 0), qlen_after);
    try std.testing.expectEqual(@as(usize, 0), srv.budgetSnapshot().active_connections);
    try std.testing.expectError(error.DeadlineExceeded, srv.acceptConnectionWithOptions("octoii.pair/1", .{ .timeout_ms = 30 }));
    const async_acc_a = try srv.submitAcceptConnection("octoii.pair/1");
    // Causal barrier: guarantees Reactor drained `accept_conn_inbox`, inspected empty `accept_queue`,
    // and completed a full turn before cancelOp.
    try testReactorFullTurnBarrier(st_srv);
    srv.cancelOp(async_acc_a);
    const async_res_a = try wc_srv.awaitOp(&srv, async_acc_a, 1000);
    switch (async_res_a) {
        .err => |e| try std.testing.expectEqual(@as(anyerror, error.Canceled), e),
        .connection_accepted => |ca| {
            var c_drop = ca;
            c_drop.close();
            return error.UnexpectedDeliveryAfterInviteClose;
        },
        else => return error.UnexpectedEvent,
    }

    // --- Part B: Slow `AdmissionFn` paused while invite closes MUST reject late `.admit` ---
    admission_done_ev.reset();
    st_srv.test_admission_worker_done_ev = &admission_done_ev;
    gate.pause_enabled.store(true, .release);
    const inv_r2 = try installInvite(st_srv, l_srv, cli_peer, ws.route_id_invite_flag | 102, 102);
    inv_r2.retain();
    defer inv_r2.release();
    var bridge_b: TestMemBridge = undefined;
    try bridge_b.start(io, st_srv, l_srv, inv_r2, st_cli, c_eng, cr);
    defer bridge_b.stopAndJoin();
    var conn_b = try cli.connect(host_peer, "octoii.pair/1");
    defer conn_b.close();

    // Wait (bounded Event) until slow AdmissionFn has been entered.
    try gate.entered_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });

    // Close the invite while `AdmissionFn` is still blocked!
    bridge_b.stopAndJoin();
    teardownInvite(st_srv, l_srv, 102);
    // Now release the slow AdmissionFn so it returns `.admit` late.
    gate.release.release();

    // Causal proof: admission worker finished rejecting, released worker budget, and exited!
    try admission_done_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
    try gate.release.check();
    st_srv.test_admission_worker_done_ev = null;
    try std.testing.expectEqual(base_workers, srv.budgetSnapshot().active_workers);
    try testReactorFullTurnBarrier(st_srv);
    st_srv.mutex.lockUncancelable(io);
    const qlen_b = st_srv.protocols.get("octoii.pair/1").?.accept_queue.items.len;
    st_srv.mutex.unlock(io);
    try std.testing.expectEqual(@as(usize, 0), qlen_b);
    try std.testing.expectEqual(@as(usize, 0), srv.budgetSnapshot().active_connections);
    try std.testing.expectError(error.DeadlineExceeded, srv.acceptConnectionWithOptions("octoii.pair/1", .{ .timeout_ms = 30 }));
}

test "F2 EventRing fencing: undrained invite handles and bytes scrubbed on close, TTL expiry, and second revoke without affecting sibling" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const ws = @import("../transport/ws.zig");

    const host_id = Identity.generate(io);
    const inv_cli_id = Identity.generate(io);
    const sib_cli_id = Identity.generate(io);
    const host_peer = host_id.peerId();
    const inv_peer = inv_cli_id.peerId();
    const sib_peer = sib_cli_id.peerId();

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    var wc_srv = TestWakeGate{ .io = io };
    try srv.setHostWaker(.{ .ctx = &wc_srv, .wake_fn = TestWakeGate.wake });
    var inv_cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = inv_cli_id,
    });
    defer {
        inv_cli.shutdown();
        inv_cli.deinit();
    }
    var sib_cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = sib_cli_id,
    });
    defer {
        sib_cli.shutdown();
        sib_cli.deinit();
    }

    const allowAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol("octoii.pair/1", .{ .admission_fn = allowAll });
    try srv.registerProtocol("octoii.svc/1", .{ .admission_fn = allowAll });
    try srv.enrollPeer(sib_peer, &.{});
    try sib_cli.enrollPeer(host_peer, &.{.{ .address = srv.listenAddress().? }});

    // Establish an independent ordinary direct sibling connection + stream on `"octoii.svc/1"`.
    var sib_client_conn = try sib_cli.connect(host_peer, "octoii.svc/1");
    defer sib_client_conn.close();
    var sib_srv_conn = try srv.acceptConnectionWithOptions("octoii.svc/1", .{ .timeout_ms = 3000 });
    defer sib_srv_conn.close();
    var sib_client_st = try sib_client_conn.openStream();
    defer sib_client_st.close();
    try sib_client_st.writeAllWithOptions("sib-init", .{ .timeout_ms = 2000 });
    var sib_srv_st = try sib_srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer sib_srv_st.close();
    {
        var init_buf: [16]u8 = undefined;
        const n = try sib_srv_st.readWithOptions(&init_buf, .{ .timeout_ms = 2000 });
        try std.testing.expectEqualStrings("sib-init", init_buf[0..n]);
    }

    const st_srv = srv.state.?;
    const l_srv = st_srv.listener.?;
    const st_cli = inv_cli.state.?;
    const c_eng = try ensureClientEngine(st_cli, .ip4);
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(2) };

    var cr_val = path.Route{
        .logical = logical,
        .peer = host_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .wss_gen = 1,
        .tracker = &st_cli.tracker,
    };
    var cr_ptrs = [_]*path.Route{&cr_val};
    var cli_slots = [_]RelayPeerSlot{.{
        .peer = host_peer,
        .initial = .relay,
        .client_route = &cr_val,
    }};
    var cli_sess = RelaySession{
        .role = .dialer,
        .client = c_eng,
        .client_routes = &cr_ptrs,
        .peers = &cli_slots,
    };
    c_eng.mutex.lockUncancelable(io);
    c_eng.port.routes = &cr_ptrs;
    c_eng.port.strict_routes = true;
    c_eng.mutex.unlock(io);
    st_cli.relay_session = &cli_sess;
    defer {
        st_cli.relay_session = null;
        c_eng.mutex.lockUncancelable(io);
        cr_val.stopProbing();
        cr_val.clear();
        c_eng.port.routes = &.{};
        c_eng.port.strict_routes = false;
        c_eng.mutex.unlock(io);
    }
    try inv_cli.enrollPeer(host_peer, &.{.{ .address = logical }});

    const installInvite = struct {
        fn f(ep: *EndpointState, l: *ListenerEngine, peer: PeerId, route_id: u64, invite_id: u64, repair_rev_seq: u64, ttl_ms: i64) !*EphemeralRelayRoute {
            const Op = struct {
                node: cmd.CmdNode,
                ep: *EndpointState,
                l: *ListenerEngine,
                peer: PeerId,
                route_id: u64,
                invite_id: u64,
                repair_rev_seq: u64,
                ttl_ms: i64,
                out: ?*EphemeralRelayRoute = null,
                fn exec(n: *cmd.CmdNode) void {
                    const self: *@This() = @alignCast(@fieldParentPtr("node", n));
                    const now_ns = std.Io.Clock.awake.now(self.ep.io).nanoseconds;
                    self.l.mutex.lockUncancelable(self.ep.io);
                    defer self.l.mutex.unlock(self.ep.io);
                    self.l.active_relay_gen = 1;
                    self.out = ephemeral.createInviteEphemeralRouteLocked(
                        self.ep,
                        self.l,
                        self.peer,
                        self.route_id,
                        1,
                        self.invite_id,
                        "octoii.pair/1",
                        self.repair_rev_seq,
                        now_ns + @as(i96, self.ttl_ms) * std.time.ns_per_ms,
                        .{ .ip4 = .loopback(2) },
                        now_ns,
                    ) catch null;
                }
            };
            var op = Op{
                .node = .{ .exec = Op.exec },
                .ep = ep,
                .l = l,
                .peer = peer,
                .route_id = route_id,
                .invite_id = invite_id,
                .repair_rev_seq = repair_rev_seq,
                .ttl_ms = ttl_ms,
            };
            if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;
            const r = op.out orelse return error.OpenSslError;
            r.retain();
            return r;
        }
    }.f;

    const teardownInvite = struct {
        fn f(ep: *EndpointState, l: *ListenerEngine, invite_id: u64, term_err: anyerror) void {
            const Op = struct {
                node: cmd.CmdNode,
                ep: *EndpointState,
                l: *ListenerEngine,
                invite_id: u64,
                term_err: anyerror,
                fn exec(n: *cmd.CmdNode) void {
                    const self: *@This() = @alignCast(@fieldParentPtr("node", n));
                    self.l.mutex.lockUncancelable(self.ep.io);
                    const det = ephemeral.teardownInviteEphemeralRouteLocked(self.ep, self.l, self.invite_id, self.term_err);
                    self.l.mutex.unlock(self.ep.io);
                    if (det) |r| {
                        ephemeral.purgeUnclaimedInviteConnectionsOnWriter(self.ep, r, self.term_err);
                        r.release();
                    }
                }
            };
            var op = Op{ .node = .{ .exec = Op.exec }, .ep = ep, .l = l, .invite_id = invite_id, .term_err = term_err };
            _ = ep.submitReactorCmd(&op.node);
        }
    }.f;

    const waitEventRingCount = struct {
        fn f(ep: *EndpointState, want: usize) !void {
            return testWaitEventRingCount(ep, want, 3000);
        }
    }.f;

    // --- Case 1: Un-drained `connection_accepted` scrubbed by Reactor teardown while sibling `stream_read` stays intact ---
    {
        const r1 = try installInvite(st_srv, l_srv, inv_peer, ws.route_id_invite_flag | 201, 201, 0, 30_000);
        defer r1.release();
        var br1: TestMemBridge = undefined;
        try br1.start(io, st_srv, l_srv, r1, st_cli, c_eng, &cr_val);
        defer br1.stopAndJoin();

        const acc_op = try srv.submitAcceptConnection("octoii.pair/1");
        const sib_rd_op = try srv.submitRead(&sib_srv_st, 64);

        var c1 = try inv_cli.connect(host_peer, "octoii.pair/1");
        defer c1.close();
        try sib_client_st.writeAllWithOptions("sib-intact-1", .{ .timeout_ms = 2000 });

        // Wait until BOTH `connection_accepted` AND sibling `stream_read` sit UN-DRAINED in EventRing!
        try waitEventRingCount(st_srv, 2);

        // Tear down invite BEFORE host calls `drainEvents`!
        br1.stopAndJoin();
        teardownInvite(st_srv, l_srv, 201, error.ConnectionLost);

        var evs: [8]endpoint.EndpointEvent = undefined;
        const dr = srv.drainEvents(&evs);
        try std.testing.expectEqual(@as(usize, 2), dr.count);
        var saw_inv_err = false;
        var saw_sib_ok = false;
        for (evs[0..dr.count]) |ev| {
            const oc = ev.op_completed;
            if (oc.op_id == acc_op) {
                try std.testing.expectEqual(@as(anyerror, error.ConnectionLost), oc.result.err);
                saw_inv_err = true;
            } else if (oc.op_id == sib_rd_op) {
                const rd = oc.result.stream_read;
                defer srv.releaseEventBuffer(rd.buf);
                try std.testing.expectEqualStrings("sib-intact-1", rd.buf.slice());
                saw_sib_ok = true;
            }
        }
        try std.testing.expect(saw_inv_err and saw_sib_ok);
    }

    // --- Case 2: Un-drained `stream_accepted` + `stream_read` scrubbed lock-free inside `drainEvents` BEFORE Reactor scrub ---
    {
        const r2 = try installInvite(st_srv, l_srv, inv_peer, ws.route_id_invite_flag | 202, 202, 0, 30_000);
        defer r2.release();
        var br2: TestMemBridge = undefined;
        try br2.start(io, st_srv, l_srv, r2, st_cli, c_eng, &cr_val);
        defer br2.stopAndJoin();

        var c2 = try inv_cli.connect(host_peer, "octoii.pair/1");
        defer c2.close();
        var srv_c2 = try srv.acceptConnectionWithOptions("octoii.pair/1", .{ .timeout_ms = 3000 });
        defer srv_c2.close();
        var cli_s1 = try c2.openStream();
        defer cli_s1.close();
        try cli_s1.writeAllWithOptions("hi", .{ .timeout_ms = 2000 });
        var srv_s1 = try srv_c2.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer srv_s1.close();
        {
            var tmp: [8]u8 = undefined;
            _ = try srv_s1.readWithOptions(&tmp, .{ .timeout_ms = 2000 });
        }

        // Queue `submitRead` on srv_s1 + `submitAcceptStream` on srv_c2 + sibling `submitRead`.
        const inv_rd_op = try srv.submitRead(&srv_s1, 64);
        const inv_as_op = try srv.submitAcceptStream(&srv_c2);
        const sib_rd_op = try srv.submitRead(&sib_srv_st, 64);

        try cli_s1.writeAllWithOptions("secret-invite-bytes", .{ .timeout_ms = 2000 });
        var cli_s2 = try c2.openStream();
        defer cli_s2.close();
        try cli_s2.writeAllWithOptions("s2", .{ .timeout_ms = 2000 });
        try sib_client_st.writeAllWithOptions("sib-intact-2", .{ .timeout_ms = 2000 });

        try waitEventRingCount(st_srv, 3);

        // Mark invite closed atomically WITHOUT invoking Reactor scrub yet -> exercises `drainEvents` lock-free fence!
        r2.markInviteClosed();

        var evs: [8]endpoint.EndpointEvent = undefined;
        const dr = srv.drainEvents(&evs);
        try std.testing.expectEqual(@as(usize, 3), dr.count);
        var got_rd_err = false;
        var got_as_err = false;
        var got_sib_ok = false;
        for (evs[0..dr.count]) |ev| {
            const oc = ev.op_completed;
            if (oc.op_id == inv_rd_op) {
                try std.testing.expectEqual(@as(anyerror, error.ConnectionLost), oc.result.err);
                got_rd_err = true;
            } else if (oc.op_id == inv_as_op) {
                try std.testing.expectEqual(@as(anyerror, error.ConnectionLost), oc.result.err);
                got_as_err = true;
            } else if (oc.op_id == sib_rd_op) {
                const rd = oc.result.stream_read;
                defer srv.releaseEventBuffer(rd.buf);
                try std.testing.expectEqualStrings("sib-intact-2", rd.buf.slice());
                got_sib_ok = true;
            }
        }
        try std.testing.expect(got_rd_err and got_as_err and got_sib_ok);

        br2.stopAndJoin();
        teardownInvite(st_srv, l_srv, 202, error.ConnectionLost);
    }

    // --- Case 3: Un-drained `stream_read` scrubbed at TTL expiry (`now_ns >= invite_expires_ns`) ---
    {
        const r3 = try installInvite(st_srv, l_srv, inv_peer, ws.route_id_invite_flag | 203, 203, 0, 180);
        defer r3.release();
        var br3: TestMemBridge = undefined;
        try br3.start(io, st_srv, l_srv, r3, st_cli, c_eng, &cr_val);
        defer br3.stopAndJoin();

        var c3 = try inv_cli.connect(host_peer, "octoii.pair/1");
        defer c3.close();
        var srv_c3 = try srv.acceptConnectionWithOptions("octoii.pair/1", .{ .timeout_ms = 3000 });
        defer srv_c3.close();
        var cli_s3 = try c3.openStream();
        defer cli_s3.close();
        try cli_s3.writeAllWithOptions("expire-me", .{ .timeout_ms = 2000 });
        var srv_s3 = try srv_c3.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer srv_s3.close();

        const exp_rd_op = try srv.submitRead(&srv_s3, 64);
        try waitEventRingCount(st_srv, 1);

        // Genuine real-clock TTL expiry wait: advance Clock.awake past `r3.invite_expires_ns` BEFORE draining!
        while (true) {
            const rem_ns = r3.invite_expires_ns - std.Io.Clock.awake.now(io).nanoseconds;
            if (rem_ns <= 0) break;
            io.sleep(.fromNanoseconds(@intCast(rem_ns + std.time.ns_per_ms)), .awake) catch {};
        }

        var evs: [8]endpoint.EndpointEvent = undefined;
        const dr = srv.drainEvents(&evs);
        try std.testing.expectEqual(@as(usize, 1), dr.count);
        try std.testing.expectEqual(exp_rd_op, evs[0].op_completed.op_id);
        try std.testing.expectEqual(@as(anyerror, error.ConnectionLost), evs[0].op_completed.result.err);

        br3.stopAndJoin();
        teardownInvite(st_srv, l_srv, 203, error.ConnectionLost);
    }

    // --- Case 4: Targeted repair invite un-drained `stream_read` scrubbed to `PeerRevoked` on second `revokePeer` while sibling survives ---
    {
        try srv.enrollPeer(inv_peer, &.{});
        try srv.revokePeer(inv_peer);
        st_srv.mutex.lockUncancelable(io);
        const rev1 = st_srv.currentRevokeSeqLocked(inv_peer).?;
        st_srv.mutex.unlock(io);

        const r4 = try installInvite(st_srv, l_srv, inv_peer, ws.route_id_invite_flag | 204, 204, rev1, 30_000);
        defer r4.release();
        var br4: TestMemBridge = undefined;
        try br4.start(io, st_srv, l_srv, r4, st_cli, c_eng, &cr_val);
        defer br4.stopAndJoin();

        // Pure M2 async accept + acceptStream + read on targeted repair invite WITHOUT enrollPeer!
        const rep_acc = try srv.submitAcceptConnection("octoii.pair/1");
        var c4 = try inv_cli.connect(host_peer, "octoii.pair/1");
        defer c4.close();
        try waitEventRingCount(st_srv, 1);
        var evs: [8]endpoint.EndpointEvent = undefined;
        var dr = srv.drainEvents(&evs);
        try std.testing.expectEqual(@as(usize, 1), dr.count);
        try std.testing.expectEqual(rep_acc, evs[0].op_completed.op_id);
        var srv_c4 = evs[0].op_completed.result.connection_accepted;
        defer srv_c4.close();

        const rep_as = try srv.submitAcceptStream(&srv_c4);
        var cli_s4 = try c4.openStream();
        defer cli_s4.close();
        try cli_s4.writeAllWithOptions("rev2-secret", .{ .timeout_ms = 2000 });
        try waitEventRingCount(st_srv, 1);
        dr = srv.drainEvents(&evs);
        try std.testing.expectEqual(@as(usize, 1), dr.count);
        try std.testing.expectEqual(rep_as, evs[0].op_completed.op_id);
        var srv_s4 = evs[0].op_completed.result.stream_accepted;
        defer srv_s4.close();

        // Now queue `submitRead` on repair stream + sibling `submitRead`, let BOTH complete un-drained!
        const rep_rd = try srv.submitRead(&srv_s4, 64);
        const sib_rd = try srv.submitRead(&sib_srv_st, 64);
        try sib_client_st.writeAllWithOptions("sib-intact-3", .{ .timeout_ms = 2000 });
        try waitEventRingCount(st_srv, 2);

        // SECOND `revokePeer(inv_peer)` BEFORE `drainEvents` -> MUST scrub repair read to `PeerRevoked`!
        const rev2_op = try srv.submitRevokePeer(inv_peer);
        _ = rev2_op;
        br4.stopAndJoin();
        teardownInvite(st_srv, l_srv, 204, error.PeerRevoked);

        // Drain all events via HostWaker (rep_rd, sib_rd, and rev2_op completion).
        var got_rep_rev = false;
        var got_sib_ok = false;
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
        while (!got_rep_rev or !got_sib_ok) {
            const d2 = srv.drainEvents(&evs);
            for (evs[0..d2.count]) |ev| {
                const oc = ev.op_completed;
                if (oc.op_id == rep_rd) {
                    try std.testing.expectEqual(@as(anyerror, error.PeerRevoked), oc.result.err);
                    got_rep_rev = true;
                } else if (oc.op_id == sib_rd) {
                    const rd = oc.result.stream_read;
                    defer srv.releaseEventBuffer(rd.buf);
                    try std.testing.expectEqualStrings("sib-intact-3", rd.buf.slice());
                    got_sib_ok = true;
                }
            }
            if (got_rep_rev and got_sib_ok) break;
            if (d2.has_more) continue;
            try wc_srv.waitUntil(&srv, dl);
        }
    }
}

test "0.6.0 slow admission callback fenced when ALPN allowed_origin is tightened before publish" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0x91));
    const cli_id = try Identity.fromSeed(@splat(0x92));
    const alpn = "octoii.060.slow-origin/1";

    const Gate = struct {
        io: std.Io,
        entered_ev: std.Io.Event = .unset,
        release: TestBoundedRelease,
        saw_direct: std.atomic.Value(bool) = .init(false),
        calls: std.atomic.Value(u32) = .init(0),

        fn admit(ctx: ?*anyopaque, info: AdmissionInfo) AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.calls.fetchAdd(1, .acq_rel);
            if (info.origin == .direct) self.saw_direct.store(true, .release);
            self.entered_ev.set(self.io);
            if (!self.release.waitRelease(4)) return .deny;
            return .admit;
        }
    };
    var admission_done_ev: std.Io.Event = .unset;
    var gate = Gate{ .io = io, .release = .{ .io = io } };
    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    defer gate.release.release();
    srv.state.?.test_admission_worker_done_ev = &admission_done_ev;
    try srv.registerProtocol(alpn, .{
        .admission_fn = Gate.admit,
        .admission_ctx = &gate,
        .allowed_origin = .direct_only,
    });

    const srv_addr = try srv.address();
    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = cli_id });
    defer {
        cli.shutdown();
        cli.deinit();
    }

    const DialCtx = struct {
        ep: *Endpoint,
        addr: PeerAddress,
        fn run(self: *@This()) void {
            var conn = self.ep.connectAddressWithOptions(self.addr, alpn, .{ .timeout_ms = 2000 }) catch return;
            defer conn.close();
            var st = conn.openStream() catch return;
            defer st.close();
            st.writeAllWithOptions("hi", .{ .timeout_ms = 500 }) catch {};
            var b: [16]u8 = undefined;
            _ = st.readWithOptions(&b, .{ .timeout_ms = 500 }) catch {};
        }
    };
    var dctx = DialCtx{ .ep = &cli, .addr = srv_addr };
    var grp: std.Io.Group = .init;
    try grp.concurrent(io, DialCtx.run, .{&dctx});
    defer {
        gate.release.release();
        grp.await(io) catch {};
    }

    // Wait (bounded Event) until the Direct connection enters the slow `AdmissionFn`.
    try gate.entered_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
    try std.testing.expect(gate.saw_direct.load(.acquire));

    // While callback is in-flight, replace the ALPN with `.relay_only` -> advances generation & tightens origin!
    try srv.registerProtocol(alpn, .{
        .admission_fn = Gate.admit,
        .admission_ctx = &gate,
        .allowed_origin = .relay_only,
    });
    gate.release.release();
    try admission_done_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
    try gate.release.check();
    srv.state.?.test_admission_worker_done_ev = null;
    grp.await(io) catch {};
    try testReactorFullTurnBarrier(srv.state.?);

    // Late-finishing Direct callback MUST be fenced at atomic publish — zero accepted connections!
    try std.testing.expectError(error.DeadlineExceeded, srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 80 }));

    // A fresh Direct dial against `.relay_only` MUST be rejected BEFORE AdmissionFn (`calls` unchanged!).
    const calls_before = gate.calls.load(.acquire);
    var dctx2 = DialCtx{ .ep = &cli, .addr = srv_addr };
    var grp2: std.Io.Group = .init;
    try grp2.concurrent(io, DialCtx.run, .{&dctx2});
    grp2.await(io) catch {};
    try std.testing.expectEqual(calls_before, gate.calls.load(.acquire));
}

test "0.6.0 slow admission callback on targeted Direct repair window fenced when window closes before publish" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0x93));
    const target_id = try Identity.fromSeed(@splat(0x94));
    const pair_alpn = "octoii.060.dir-slow/1";

    const Gate = struct {
        io: std.Io,
        entered_ev: std.Io.Event = .unset,
        release: TestBoundedRelease,
        saw_targeted: std.atomic.Value(bool) = .init(false),

        fn admit(ctx: ?*anyopaque, info: AdmissionInfo) AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (info.origin == .direct_window and info.origin.direct_window.targeted_repair) {
                self.saw_targeted.store(true, .release);
            }
            self.entered_ev.set(self.io);
            if (!self.release.waitRelease(4)) return .deny;
            return .admit;
        }
    };
    var admission_done_ev: std.Io.Event = .unset;
    var gate = Gate{ .io = io, .release = .{ .io = io } };
    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    defer gate.release.release();
    srv.state.?.test_admission_worker_done_ev = &admission_done_ev;
    try srv.registerProtocol(pair_alpn, .{
        .admission_fn = Gate.admit,
        .admission_ctx = &gate,
        .allowed_origin = .direct_window_only,
    });
    try srv.revokePeer(target_id.peerId());
    const opened = try srv.openDirectPairingWindow(.{
        .alpn = pair_alpn,
        .ttl_ms = 10_000,
        .target_peer = target_id.peerId(),
    });
    try std.testing.expect(opened.targeted_repair);

    const srv_addr = try srv.address();
    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = target_id });
    defer {
        cli.shutdown();
        cli.deinit();
    }

    const DialCtx = struct {
        ep: *Endpoint,
        addr: PeerAddress,
        fn run(self: *@This()) void {
            var conn = self.ep.connectAddressWithOptions(self.addr, pair_alpn, .{ .timeout_ms = 2000 }) catch return;
            defer conn.close();
            var st = conn.openStream() catch return;
            defer st.close();
            st.writeAllWithOptions("hi", .{ .timeout_ms = 400 }) catch {};
            var b: [16]u8 = undefined;
            _ = st.readWithOptions(&b, .{ .timeout_ms = 400 }) catch {};
        }
    };
    var dctx = DialCtx{ .ep = &cli, .addr = srv_addr };
    var grp: std.Io.Group = .init;
    try grp.concurrent(io, DialCtx.run, .{&dctx});
    defer {
        gate.release.release();
        grp.await(io) catch {};
    }

    try gate.entered_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
    try std.testing.expect(gate.saw_targeted.load(.acquire));

    // Close the Direct repair window while callback is still in flight.
    try srv.closeDirectPairingWindow(opened.window_id);
    gate.release.release();
    try admission_done_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });
    try gate.release.check();
    srv.state.?.test_admission_worker_done_ev = null;
    grp.await(io) catch {};
    try testReactorFullTurnBarrier(srv.state.?);

    // Late-finishing callback MUST be fenced at publish — zero accepted connections!
    try std.testing.expectError(error.DeadlineExceeded, srv.acceptConnectionWithOptions(pair_alpn, .{ .timeout_ms = 80 }));
}

test "0.6.0 queued undrained EventRing events for Direct window scrubbed on close while sibling intact" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0x95));
    const rep_id = try Identity.fromSeed(@splat(0x96));
    const sib_id = try Identity.fromSeed(@splat(0x97));
    const pair_alpn = "octoii.060.dir-scrub/1";
    const svc_alpn = "octoii.060.svc-scrub/1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    var wc_srv = TestWakeGate{ .io = io };
    try srv.setHostWaker(.{ .ctx = &wc_srv, .wake_fn = TestWakeGate.wake });
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol(pair_alpn, .{ .admission_fn = admitAll, .allowed_origin = .direct_window_only });
    try srv.registerProtocol(svc_alpn, .{ .admission_fn = admitAll, .allowed_origin = .direct_only });
    try srv.enrollPeer(sib_id.peerId(), &.{});
    try srv.revokePeer(rep_id.peerId());

    const opened = try srv.openDirectPairingWindow(.{
        .alpn = pair_alpn,
        .ttl_ms = 10_000,
        .target_peer = rep_id.peerId(),
    });
    const srv_addr = try srv.address();

    var rep_cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = rep_id });
    defer {
        rep_cli.shutdown();
        rep_cli.deinit();
    }
    var sib_cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = sib_id });
    defer {
        sib_cli.shutdown();
        sib_cli.deinit();
    }

    // Queue an undrained async `submitAcceptConnection` for the Direct repair window AND one for sibling.
    const rep_acc_op = try srv.submitAcceptConnection(pair_alpn);
    const sib_acc_op = try srv.submitAcceptConnection(svc_alpn);

    var rep_conn = try rep_cli.connectAddressWithOptions(srv_addr, pair_alpn, .{ .timeout_ms = 3000 });
    defer rep_conn.close();
    var sib_conn = try sib_cli.connectAddressWithOptions(srv_addr, svc_alpn, .{ .timeout_ms = 3000 });
    defer sib_conn.close();

    // Wait (event-driven via EventRing push cond) until BOTH `.connection_accepted` events sit undrained!
    try testWaitEventRingCount(srv.state.?, 2, 3000);

    // Close the Direct window BEFORE calling `drainEvents` -> repair connection event MUST be scrubbed,
    // while sibling connection event MUST still deliver cleanly!
    try srv.closeDirectPairingWindow(opened.window_id);

    var evs: [8]endpoint.EndpointEvent = undefined;
    var got_rep_err = false;
    var got_sib_conn = false;
    const dr_dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
    while (!got_rep_err or !got_sib_conn) {
        const dr = srv.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| {
            const oc = ev.op_completed;
            if (oc.op_id == rep_acc_op) {
                try std.testing.expectEqual(@as(anyerror, error.ConnectionLost), oc.result.err);
                got_rep_err = true;
            } else if (oc.op_id == sib_acc_op) {
                var sc = oc.result.connection_accepted;
                try std.testing.expect((sc.origin().?) == .direct);
                sc.close();
                got_sib_conn = true;
            }
        }
        if (got_rep_err and got_sib_conn) break;
        if (dr.has_more) continue;
        try wc_srv.waitUntil(&srv, dr_dl);
    }
}

test "0.6.0 async submitOpenDirectPairingWindow canceled before Reactor dispatch opens no window" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0x98));
    const pair_alpn = "octoii.060.dir-cancel/1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    var wc_srv = TestWakeGate{ .io = io };
    try srv.setHostWaker(.{ .ctx = &wc_srv, .wake_fn = TestWakeGate.wake });
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol(pair_alpn, .{ .admission_fn = admitAll, .allowed_origin = .direct_window_only });

    const async_api_mod = @import("async_api.zig");
    const as = try async_api_mod.ensureAsyncState(srv.state.?);
    as.test_pause_step.store(true, .release);
    defer as.test_pause_step.store(false, .release);
    const op_id = try srv.submitOpenDirectPairingWindow(.{
        .alpn = pair_alpn,
        .ttl_ms = 5000,
    });
    srv.cancelOp(op_id);
    as.test_pause_step.store(false, .release);
    srv.state.?.reactor_wake.signal();

    const res = try wc_srv.awaitOp(&srv, op_id, 2000);
    try std.testing.expectEqual(@as(std.meta.Tag(endpoint.OpResult), .err), std.meta.activeTag(res));
    try std.testing.expectEqual(@as(anyerror, error.Canceled), res.err);
    // Confirm ZERO Direct windows were left open on the Endpoint.
    srv.state.?.mutex.lockUncancelable(io);
    const next_dl = srv.state.?.direct_windows.nextDeadlineNs();
    srv.state.?.mutex.unlock(io);
    try std.testing.expectEqual(@as(?i96, null), next_dl);
}

test "0.6.0 non-blocking tryRelayStatus, tryPathStatus, origin, and statusVersion never block on held SDK locks and coalesce HostWaker reliably" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0x9a));
    const cli_id = try Identity.fromSeed(@splat(0x9b));
    const alpn = "octoii.060.status-obs/1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll, .allowed_origin = .direct_only });
    const srv_addr = try srv.address();

    const WakerState = struct {
        ep: *Endpoint,
        fires: std.atomic.Value(u32) = .init(0),
        reentrant_ok: std.atomic.Value(bool) = .init(true),
        fn wake(ctx: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.fires.fetchAdd(1, .acq_rel);
            // Even if inspected re-entrantly, lock-free observers MUST NEVER deadlock!
            _ = self.ep.statusVersion();
            _ = self.ep.tryRelayStatus() catch null;
        }
    };
    var wstate = WakerState{ .ep = &srv };
    try srv.setHostWaker(.{ .ctx = &wstate, .wake_fn = WakerState.wake });
    defer srv.setHostWaker(null) catch {};

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = cli_id });
    defer {
        cli.shutdown();
        cli.deinit();
    }
    var c_cli = try cli.connectAddressWithOptions(srv_addr, alpn, .{ .timeout_ms = 3000 });
    defer c_cli.close();
    var c_srv = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer c_srv.close();

    // Drain initial connection status change and arm HostWaker cleanly.
    var evs: [8]endpoint.EndpointEvent = undefined;
    _ = srv.drainEvents(&evs);
    try std.testing.expect(srv.rearmHostWaker());

    // 1. Hold ALL THREE internal SDK locks simultaneously (`client_init_mutex -> l.mutex -> ep.mutex`)
    //    on a background task and prove `tryRelayStatus`, `tryPathStatus`, `origin`, and `statusVersion`
    //    complete immediately in microseconds with ZERO blocking!
    const st = srv.state.?;
    const l = st.listener_atomic.load(.acquire).?;
    var locks_held_ev: std.Io.Event = .unset;
    var release_locks = TestBoundedRelease{ .io = io };
    var grp: std.Io.Group = .init;
    try grp.concurrent(io, struct {
        fn hold(my_io: std.Io, ep_s: *EndpointState, l_s: *@TypeOf(l.*), held: *std.Io.Event, rel: *TestBoundedRelease) void {
            ep_s.client_init_mutex.lockUncancelable(my_io);
            defer ep_s.client_init_mutex.unlock(my_io);
            l_s.mutex.lockUncancelable(my_io);
            defer l_s.mutex.unlock(my_io);
            ep_s.mutex.lockUncancelable(my_io);
            defer ep_s.mutex.unlock(my_io);
            held.set(my_io);
            _ = rel.waitRelease(4);
        }
    }.hold, .{ io, st, l, &locks_held_ev, &release_locks });
    defer {
        release_locks.release();
        grp.await(io) catch {};
    }

    try locks_held_ev.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(4), .clock = .awake } });

    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    const r_st = try srv.tryRelayStatus();
    try std.testing.expect(r_st == null);
    const p_st = (try c_srv.tryPathStatus()) orelse return error.MissingPathStatus;
    try std.testing.expectEqual(path.Kind.direct, p_st.active);
    try std.testing.expectEqual(ConnectionOrigin{ .direct = {} }, c_srv.origin().?);
    const v0 = srv.statusVersion();
    try std.testing.expect(v0 >= 1);
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 50);

    release_locks.release();
    try grp.await(io);
    try release_locks.check();

    // 2. Coalesced HostWaker wake + reliable `rearmHostWaker() == false` on pending status change.
    _ = srv.drainEvents(&evs);
    try std.testing.expect(srv.rearmHostWaker());
    const fires_before = wstate.fires.load(.acquire);
    st.publishRelayStatus(.{ .phase = .connecting, .generation = 0, .attempts = 1 });
    st.publishRelayStatus(.{ .phase = .online, .generation = 1, .attempts = 1 });
    st.flushStatusWake();
    // Both rapid status updates coalesce into ONE wake!
    try std.testing.expectEqual(fires_before + 1, wstate.fires.load(.acquire));
    try std.testing.expect(srv.statusVersion() >= v0 + 2);
    // Before calling `drainEvents`, `rearmHostWaker()` MUST return `false` so host cannot sleep past it!
    try std.testing.expect(!srv.rearmHostWaker());
    const dr = srv.drainEvents(&evs);
    try std.testing.expect(dr.status_changed);
    const r_online = (try srv.tryRelayStatus()) orelse return error.MissingRelayStatus;
    try std.testing.expectEqual(@as(u64, 1), r_online.generation);
    try std.testing.expect(srv.rearmHostWaker());

    // 3. Simulated SeqBox mid-publish odd-sequence contention returns `error.Busy` AND marks
    //    `status_dirty` so `rearmHostWaker()` returns `false` for automatic recheck!
    const odd_base = st.published_relay_status.seq.load(.acquire);
    st.published_relay_status.seq.store(odd_base + 1, .release);
    try std.testing.expectError(error.Busy, srv.tryRelayStatus());
    st.published_relay_status.seq.store(odd_base + 2, .release);
    try std.testing.expect(!srv.rearmHostWaker());
    const dr2 = srv.drainEvents(&evs);
    try std.testing.expect(dr2.status_changed);
    try std.testing.expect(srv.rearmHostWaker());
}

test "0.6.1 Cloudflare backend: static modes fail closed with UnsupportedCapability and custom path rejects InvalidConfig" {
    const relay = @import("../transport/relay_client.zig");
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const host_id = try Identity.fromSeed(@splat(0x71));
    const peer_id = (try Identity.fromSeed(@splat(0x72))).peerId();
    const secret: [32]u8 = @splat(0x73);

    var ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host_id,
        .path_policy = .{ .allow_direct = false, .allow_relay = true },
    });
    defer ep.deinit();

    const cf_cfg = relay.Config{
        .address = .{ .ip4 = .loopback(9443) },
        .server_name = "localhost",
        .backend = .cloudflare,
    };
    const default_cfg = relay.Config{
        .address = .{ .ip4 = .loopback(9443) },
        .server_name = "localhost",
    };
    try std.testing.expectEqual(relay.Backend.standalone, default_cfg.backend);

    // Static Relay APIs MUST fail closed immediately with UnsupportedCapability in .cloudflare mode.
    try std.testing.expectError(error.UnsupportedCapability, ep.attachRelay(cf_cfg, .{
        .role = .listener,
        .remote = peer_id,
        .logical = .{ .ip4 = .loopback(10001) },
        .initial = .relay,
    }));
    try std.testing.expectError(error.UnsupportedCapability, ep.attachRelayPeers(cf_cfg, &.{.{
        .remote = peer_id,
        .listen_address = .{ .ip4 = .loopback(10002) },
        .dial_address = .{ .ip4 = .loopback(10003) },
        .initial = .relay,
    }}));

    // Managed Host / Scoped Dialer / Invite Dialer (both sync and async) MUST reject non-default path and port 0.
    var bad_path_cfg = cf_cfg;
    bad_path_cfg.path = "/custom";
    try std.testing.expectError(error.InvalidConfig, ep.attachRelayHost(bad_path_cfg));
    try std.testing.expectError(error.InvalidConfig, ep.attachRelayDialer(bad_path_cfg, peer_id));
    try std.testing.expectError(error.InvalidConfig, ep.attachRelayDialerInvite(bad_path_cfg, peer_id, secret));
    try std.testing.expectError(error.InvalidConfig, ep.submitAttachRelayHost(bad_path_cfg));
    try std.testing.expectError(error.InvalidConfig, ep.submitAttachRelayDialer(bad_path_cfg, peer_id));
    try std.testing.expectError(error.InvalidConfig, ep.submitAttachRelayDialerInvite(bad_path_cfg, peer_id, secret));

    var zero_port_cfg = cf_cfg;
    zero_port_cfg.address = .{ .ip4 = .loopback(0) };
    try std.testing.expectError(error.InvalidConfig, ep.attachRelayHost(zero_port_cfg));
    try std.testing.expectError(error.InvalidConfig, ep.submitAttachRelayHost(zero_port_cfg));
    try std.testing.expectError(error.InvalidConfig, ep.submitAttachRelayDialer(zero_port_cfg, peer_id));
    try std.testing.expectError(error.InvalidConfig, ep.submitAttachRelayDialerInvite(zero_port_cfg, peer_id, secret));
}

// Reset before trying the lock. A Busy result arms an unlock wake even if
// other completions are queued. Leave those completions for their owners.
fn submitWhenReady(gate: *TestWakeGate, comptime submit: anytype, args: std.meta.ArgsTuple(@TypeOf(submit))) !endpoint.OpId {
    const deadline = std.Io.Clock.awake.now(gate.io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        gate.ev.reset();
        return @call(.auto, submit, args) catch |err| {
            if (err != error.Busy) return err;
            const remaining = deadline - std.Io.Clock.awake.now(gate.io).nanoseconds;
            if (remaining <= 0) return error.DeadlineExceeded;
            try gate.ev.waitTimeout(gate.io, .{ .duration = .{ .raw = .fromNanoseconds(@intCast(remaining)), .clock = .awake } });
            continue;
        };
    }
}

test "0.6.2 white-box Direct probe: 32-view coalescing, conflicting budgets, independent cancel, and local send deferral/failure never mark suspect" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xC1));
    const cli_id = try Identity.fromSeed(@splat(0xC2));
    const alpn = "octoii.062.wb-coalesce/1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        .enable_direct_probe = true,
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll, .allowed_origin = .direct_only });
    const srv_addr = try srv.address();

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .enable_direct_probe = true,
    });
    defer {
        cli.shutdown();
        cli.deinit();
    }
    var wg = TestWakeGate{ .io = io };
    try cli.setHostWaker(.{ .ctx = &wg, .wake_fn = TestWakeGate.wake });

    var c_cli = try cli.connectAddressWithOptions(srv_addr, alpn, .{ .timeout_ms = 3000 });
    defer c_cli.close();
    var c_srv = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer c_srv.close();

    // Hold local UDP send in transient EAGAIN so all 32 views + 2 conflicts + 4 cancels coalesce deterministically.
    cli.state.?.test_direct_probe_send_mode.store(1, .release);
    defer cli.state.?.test_direct_probe_send_mode.store(0, .release);

    const opts = endpoint.ConnectionProbeOptions{ .local_wait_ms = 500, .response_budget_ms = 800 };
    var ops: [32]endpoint.OpId = undefined;
    for (0..32) |i| {
        ops[i] = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c_cli, opts });
    }
    const conf_resp = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c_cli, .{ .local_wait_ms = 500, .response_budget_ms = 900 } });
    const conf_wait = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c_cli, .{ .local_wait_ms = 250, .response_budget_ms = 800 } });

    // Ensure all 32 waiters + 2 conflicting submissions have been admitted on the Reactor
    // before canceling 4 waiters in-flight!
    try testReactorFullTurnBarrier(cli.state.?);

    // Independently cancel 4 waiters while local send is still deferred.
    for (0..4) |ci| {
        cli.cancelOp(ops[28 + ci]);
    }

    // Wait for both conflicts and all 4 cancels before releasing local send.
    var got_conf_resp = false;
    var got_conf_wait = false;
    var canceled_count: usize = 0;
    var reachable_count: usize = 0;
    var evs: [64]endpoint.EndpointEvent = undefined;
    const dl1 = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
    while (!got_conf_resp or !got_conf_wait or canceled_count < 4) {
        const dr = cli.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| {
            const oc = ev.op_completed;
            if (oc.op_id.eql(conf_resp)) {
                try std.testing.expectEqual(@as(anyerror, error.ConflictingProbeOptions), oc.result.err);
                got_conf_resp = true;
            } else if (oc.op_id.eql(conf_wait)) {
                try std.testing.expectEqual(@as(anyerror, error.ConflictingProbeOptions), oc.result.err);
                got_conf_wait = true;
            } else {
                var is_canceled_op = false;
                for (28..32) |idx| {
                    if (oc.op_id.eql(ops[idx])) {
                        try std.testing.expectEqual(@as(anyerror, error.Canceled), oc.result.err);
                        canceled_count += 1;
                        is_canceled_op = true;
                        break;
                    }
                }
                if (!is_canceled_op) return error.UnexpectedEarlyCompletion;
            }
        }
        if (got_conf_resp and got_conf_wait and canceled_count == 4) break;
        if (dr.has_more) continue;
        try wg.waitUntil(&cli, dl1);
    }

    // Release local send -> Reactor retries and delivers `.reachable` to all 28 remaining views on 1 challenge!
    cli.state.?.test_direct_probe_send_mode.store(0, .release);
    cli.state.?.reactor_wake.signal();
    const dl2 = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
    while (reachable_count < 28) {
        const dr = cli.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| {
            const res = ev.op_completed.result;
            try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.reachable, res.connection_probed.outcome);
            try std.testing.expect(res.connection_probed.rtt_ns != null);
            reachable_count += 1;
        }
        if (reachable_count == 28) break;
        if (dr.has_more) continue;
        try wg.waitUntil(&cli, dl2);
    }

    const cs = c_cli.state.?;
    cs.owner.mutex().lockUncancelable(io);
    const m = cs.direct_probe_machine;
    cs.owner.mutex().unlock(io);
    try std.testing.expectEqual(@as(u64, 1), m.challenges_started);
    try std.testing.expectEqual(@as(u64, 31), m.waiters_coalesced);
    try std.testing.expectEqual(@as(u64, 2), m.conflicts_rejected);
    try std.testing.expect(!m.was_suspect);

    // Sustained local EAGAIN -> `.local_deferred`, NEVER `.suspect`, connection remains open.
    cli.state.?.test_direct_probe_send_mode.store(1, .release);
    const def_op = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c_cli, .{ .local_wait_ms = 40, .response_budget_ms = 300 } });
    const def_res = try wg.awaitOp(&cli, def_op, 2000);
    try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.local_deferred, def_res.connection_probed.outcome);
    try std.testing.expect(!c_cli.isClosed());

    // Hard local UDP send error -> `.local_send_failed`, NEVER `.suspect`, connection remains open.
    cli.state.?.test_direct_probe_send_mode.store(2, .release);
    const fail_op = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c_cli, .{ .local_wait_ms = 100, .response_budget_ms = 300 } });
    const fail_res = try wg.awaitOp(&cli, fail_op, 2000);
    try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.local_send_failed, fail_res.connection_probed.outcome);
    try std.testing.expect(!c_cli.isClosed());

    cs.owner.mutex().lockUncancelable(io);
    try std.testing.expect(!cs.direct_probe_machine.was_suspect);
    cs.owner.mutex().unlock(io);
    try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_timers);
}

test "0.6.2 white-box Direct probe: expired round settles first before next budget, cancel race settles once, and undrained completion scrubbed on revoke" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xC3));
    const cli_id = try Identity.fromSeed(@splat(0xC4));
    const alpn = "octoii.062.wb-scrub/1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        .enable_direct_probe = true,
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll, .allowed_origin = .direct_only });
    const srv_addr = try srv.address();

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .enable_direct_probe = true,
    });
    defer {
        cli.shutdown();
        cli.deinit();
    }
    var wg = TestWakeGate{ .io = io };
    try cli.setHostWaker(.{ .ctx = &wg, .wake_fn = TestWakeGate.wake });

    var c_cli = try cli.connectAddressWithOptions(srv_addr, alpn, .{ .timeout_ms = 3000 });
    defer c_cli.close();
    var c_srv = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer c_srv.close();

    const async_api_mod = @import("async_api.zig");
    const as = try async_api_mod.ensureAsyncState(cli.state.?);

    // 1. Expired round MUST settle FIRST before admitting a new round with a different budget!
    // Hold round 1 in local-wait (30ms), let Reactor admit it, pause async-step, wait causally
    // for round 1's real expiry to land in EventRing without draining, then enqueue round 2 with
    // a DIFFERENT budget and resume.
    cli.state.?.test_direct_probe_send_mode.store(1, .release);
    const op_r1 = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c_cli, .{ .local_wait_ms = 30, .response_budget_ms = 100 } });
    try testReactorFullTurnBarrier(cli.state.?);
    as.test_pause_step.store(true, .release);
    defer as.test_pause_step.store(false, .release);
    try testWaitEventRingOp(cli.state.?, op_r1, 2000);
    cli.state.?.test_direct_probe_send_mode.store(0, .release);
    const op_r2 = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c_cli, .{ .local_wait_ms = 200, .response_budget_ms = 500 } });
    as.test_pause_step.store(false, .release);
    cli.state.?.reactor_wake.signal();

    var got_r1 = false;
    var got_r2 = false;
    var evs: [16]endpoint.EndpointEvent = undefined;
    const dl_exp = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
    while (!got_r1 or !got_r2) {
        const dr = cli.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| {
            const oc = ev.op_completed;
            if (oc.op_id.eql(op_r1)) {
                try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.local_deferred, oc.result.connection_probed.outcome);
                got_r1 = true;
            } else if (oc.op_id.eql(op_r2)) {
                // MUST NOT fail with ConflictingProbeOptions — round 1 expired and settled first!
                try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.reachable, oc.result.connection_probed.outcome);
                got_r2 = true;
            }
        }
        if (got_r1 and got_r2) break;
        if (dr.has_more) continue;
        try wg.waitUntil(&cli, dl_exp);
    }

    // 2. Cancel racing live completion settles EXACTLY ONCE (either `.reachable` or `error.Canceled`), zero timer leaks.
    for (0..8) |_| {
        const op_race = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c_cli, .{ .local_wait_ms = 100, .response_budget_ms = 500 } });
        cli.cancelOp(op_race);
        const res = try wg.awaitOp(&cli, op_race, 2000);
        switch (res) {
            .connection_probed => |pr| try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.reachable, pr.outcome),
            .err => |e| try std.testing.expectEqual(@as(anyerror, error.Canceled), e),
            else => return error.UnexpectedRaceResult,
        }
    }
    try testReactorFullTurnBarrier(cli.state.?);
    try std.testing.expectEqual(@as(usize, 0), cli.drainEvents(&evs).count);
    try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_timers);

    // 3. Queued-but-undrained `.connection_probed(.reachable)` MUST be scrubbed to `error.PeerRevoked`
    //    when `revokePeer` fires before `drainEvents`!
    const op_scrub = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c_cli, .{ .local_wait_ms = 100, .response_budget_ms = 500 } });
    try testWaitEventRingCount(cli.state.?, 1, 3000);
    try cli.revokePeer(srv_id.peerId());
    const scrubbed = try wg.awaitOp(&cli, op_scrub, 2000);
    try std.testing.expectEqual(@as(anyerror, error.PeerRevoked), scrubbed.err);
}

test "0.6.2 white-box Direct probe: networkChanged invalidates, submitCloseConnection yields ConnectionClosed, submitShutdown yields EndpointClosed" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xC5));
    const cli_id = try Identity.fromSeed(@splat(0xC6));
    const alpn = "octoii.062.wb-term/1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        .enable_direct_probe = true,
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll, .allowed_origin = .direct_only });
    const srv_addr = try srv.address();

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .enable_direct_probe = true,
    });
    defer {
        cli.shutdown();
        cli.deinit();
    }
    var wg = TestWakeGate{ .io = io };
    try cli.setHostWaker(.{ .ctx = &wg, .wake_fn = TestWakeGate.wake });

    var c1 = try cli.connectAddressWithOptions(srv_addr, alpn, .{ .timeout_ms = 3000 });
    var s1 = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s1.close();
    var c2 = try cli.connectAddressWithOptions(srv_addr, alpn, .{ .timeout_ms = 3000 });
    defer c2.close();
    var s2 = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s2.close();

    // Exercise the upper 16 generation bits on normal and terminal completions.
    const probe_state = try @import("async_api.zig").ensureAsyncState(cli.state.?);
    probe_state.slots.mu.lockUncancelable(io);
    probe_state.slots.slots[0].next_gen = 1 << 32;
    probe_state.slots.mu.unlock(io);
    const queued = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c1, .{} });
    try std.testing.expectEqual(@as(u48, 1 << 32), queued.gen);
    try testWaitEventRingOp(cli.state.?, queued, 2000);
    cli.networkChanged();
    const stale = try wg.awaitOp(&cli, queued, 2000);
    try std.testing.expect(stale == .connection_probed);
    try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.invalidated, stale.connection_probed.outcome);
    try std.testing.expect(stale.connection_probed.rtt_ns == null);

    // 1. networkChanged invalidates in-flight probe (`.invalidated`), then foreground recheck succeeds on bumped path_gen!
    cli.state.?.test_direct_probe_send_mode.store(1, .release);
    const op_net = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c1, .{ .local_wait_ms = 1000, .response_budget_ms = 1000 } });
    try testReactorFullTurnBarrier(cli.state.?);
    cli.networkChanged();
    const res_net = try wg.awaitOp(&cli, op_net, 2000);
    try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.invalidated, res_net.connection_probed.outcome);

    cli.state.?.test_direct_probe_send_mode.store(0, .release);
    const op_recheck = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c1, .{ .local_wait_ms = 200, .response_budget_ms = 500 } });
    const res_recheck = try wg.awaitOp(&cli, op_recheck, 2000);
    try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.reachable, res_recheck.connection_probed.outcome);

    // 2. submitCloseConnection settles in-flight probe with `error.ConnectionClosed`!
    cli.state.?.test_direct_probe_send_mode.store(1, .release);
    const op_close_probe = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c1, .{ .local_wait_ms = 1000, .response_budget_ms = 1000 } });
    try testReactorFullTurnBarrier(cli.state.?);
    const op_close = try submitWhenReady(&wg, Endpoint.submitCloseConnection, .{ &cli, &c1 });
    var got_cp = false;
    var got_cl = false;
    var evs: [16]endpoint.EndpointEvent = undefined;
    const dl_cl = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
    while (!got_cp or !got_cl) {
        const dr = cli.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| {
            const oc = ev.op_completed;
            if (oc.op_id.eql(op_close_probe)) {
                try std.testing.expectEqual(@as(anyerror, error.ConnectionClosed), oc.result.err);
                got_cp = true;
            } else if (oc.op_id.eql(op_close)) {
                try std.testing.expect(oc.result == .connection_closed);
                got_cl = true;
            }
        }
        if (got_cp and got_cl) break;
        if (dr.has_more) continue;
        try wg.waitUntil(&cli, dl_cl);
    }

    // 3. submitShutdown settles in-flight probe with `error.EndpointClosed`!
    const op_sd_probe = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c2, .{ .local_wait_ms = 1000, .response_budget_ms = 1000 } });
    try testReactorFullTurnBarrier(cli.state.?);
    const op_sd = try submitWhenReady(&wg, Endpoint.submitShutdown, .{&cli});
    var got_sp = false;
    var got_sd = false;
    const dl_sd = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
    while (!got_sp or !got_sd) {
        const dr = cli.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| {
            const oc = ev.op_completed;
            if (oc.op_id.eql(op_sd_probe)) {
                try std.testing.expectEqual(@as(anyerror, error.EndpointClosed), oc.result.err);
                got_sp = true;
            } else if (oc.op_id.eql(op_sd)) {
                try std.testing.expect(oc.result == .shutdown_complete);
                got_sd = true;
            }
        }
        if (got_sp and got_sd) break;
        if (dr.has_more) continue;
        try wg.waitUntil(&cli, dl_sd);
    }
    try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_timers);
}

test "0.6.2 regression: expired EAGAIN probe never transmits packet even with stale tick timestamp, revoked conn never transmits, and confirmed send starts timing at real confirmation" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xD5));
    const cli_id = try Identity.fromSeed(@splat(0xD6));
    const alpn = "octoii.062.reg-send-tick/1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        .enable_direct_probe = true,
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll, .allowed_origin = .direct_only });
    const srv_addr = try srv.address();

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .enable_direct_probe = true,
    });
    defer {
        cli.shutdown();
        cli.deinit();
    }
    var wg = TestWakeGate{ .io = io };
    try cli.setHostWaker(.{ .ctx = &wg, .wake_fn = TestWakeGate.wake });

    // Non-blocking loopback UDP canary socket that captures any packet emitted by trySendDirectProbeLocked.
    const canary_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{
        .mode = .dgram,
        .protocol = .udp,
    });
    defer canary_sock.close(io);
    const nonblock_bit: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
    const fl = std.c.fcntl(canary_sock.handle, std.c.F.GETFL, @as(c_int, 0));
    try std.testing.expect(fl >= 0 and std.c.fcntl(canary_sock.handle, std.c.F.SETFL, fl | nonblock_bit) >= 0);

    var c1 = try cli.connectAddressWithOptions(srv_addr, alpn, .{ .timeout_ms = 3000 });
    defer c1.close();
    var s1 = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s1.close();

    const st = cli.state.?;
    const eng = c1.state.?.owner.client;
    const cs1 = c1.state.?;

    // 1. EAGAIN recovers AFTER local_wait_deadline_ns, while tickDirectProbesLocked receives a STALE
    //    scheduling timestamp (`stale_ns < local_wait_deadline_ns`). MUST settle `.local_deferred` FIRST
    //    and transmit ZERO packets to `canary_sock`!
    st.test_direct_probe_send_mode.store(1, .release);
    defer st.test_direct_probe_send_mode.store(0, .release);
    const op_exp = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c1, .{ .local_wait_ms = 500, .response_budget_ms = 1000 } });
    try testReactorFullTurnBarrier(st);

    const ExpOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        eng: *ClientEngine,
        cs: *ConnectionState,
        canary_addr: std.Io.net.IpAddress,
        fn exec(node: *cmd.CmdNode) void {
            const self: *@This() = @alignCast(@fieldParentPtr("node", node));
            self.eng.mutex.lockUncancelable(self.ep.io);
            defer self.eng.mutex.unlock(self.ep.io);
            self.cs.direct_remote_addr = self.canary_addr;
            const real_now = std.Io.Clock.awake.now(self.ep.io).nanoseconds;
            // Mark deadline already expired in real monotonic time, clear EAGAIN, and pass a STALE now_ns!
            self.cs.direct_probe_machine.local_wait_deadline_ns = real_now - 1;
            self.ep.test_direct_probe_send_mode.store(0, .release);
            const stale_now = real_now - 50 * std.time.ns_per_ms;
            _ = datapath.tickDirectProbesLocked(self.ep, self.eng, stale_now);
        }
    };
    var exp_op = ExpOp{ .node = .{ .exec = ExpOp.exec }, .ep = st, .eng = eng, .cs = cs1, .canary_addr = canary_sock.address };
    try std.testing.expect(st.submitReactorCmd(&exp_op.node));

    const res_exp = try wg.awaitOp(&cli, op_exp, 2000);
    try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.local_deferred, res_exp.connection_probed.outcome);
    var rx_buf: [2048]u8 = undefined;
    try std.testing.expect(wake.tryRecvUdpNonBlock(canary_sock.handle, &rx_buf) == null);

    // 2. Real send admitted before deadline with a STALE `now_ns` passed into trySendDirectProbeLocked:
    //    packet IS sent, `sent_at_ns` is anchored at real send confirmation (`>= real_before`), NOT stale `now_ns`,
    //    and `response_deadline_ns == sent_at_ns + response_budget_ns`.
    st.test_direct_probe_send_mode.store(1, .release);
    const op_ok = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c1, .{ .local_wait_ms = 500, .response_budget_ms = 400 } });
    try testReactorFullTurnBarrier(st);

    const SendOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        eng: *ClientEngine,
        cs: *ConnectionState,
        canary_addr: std.Io.net.IpAddress,
        real_before: i96 = 0,
        sent_at: i96 = 0,
        resp_dl: i96 = 0,
        phase_after: @TypeOf(cs1.direct_probe_machine.phase) = .idle,
        fn exec(node: *cmd.CmdNode) void {
            const self: *@This() = @alignCast(@fieldParentPtr("node", node));
            self.eng.mutex.lockUncancelable(self.ep.io);
            defer self.eng.mutex.unlock(self.ep.io);
            self.cs.direct_remote_addr = self.canary_addr;
            self.ep.test_direct_probe_send_mode.store(0, .release);
            self.real_before = std.Io.Clock.awake.now(self.ep.io).nanoseconds;
            const stale_now = self.real_before - 25 * std.time.ns_per_ms;
            _ = datapath.trySendDirectProbeLocked(self.ep, self.cs, stale_now);
            self.sent_at = self.cs.direct_probe_machine.sent_at_ns;
            self.resp_dl = self.cs.direct_probe_machine.response_deadline_ns;
            self.phase_after = self.cs.direct_probe_machine.phase;
        }
    };
    var send_op = SendOp{ .node = .{ .exec = SendOp.exec }, .ep = st, .eng = eng, .cs = cs1, .canary_addr = canary_sock.address };
    try std.testing.expect(st.submitReactorCmd(&send_op.node));
    try std.testing.expectEqual(@as(@TypeOf(send_op.phase_after), .in_flight), send_op.phase_after);
    try std.testing.expect(send_op.sent_at >= send_op.real_before);
    try std.testing.expectEqual(send_op.sent_at + 400 * std.time.ns_per_ms, send_op.resp_dl);
    // Confirm the exact 1,200-byte probe packet actually arrived on the canary UDP socket.
    var got_pkt = false;
    const pkt_dl = std.Io.Clock.awake.now(io).nanoseconds + 1000 * std.time.ns_per_ms;
    while (!got_pkt and std.Io.Clock.awake.now(io).nanoseconds < pkt_dl) {
        if (wake.tryRecvUdpNonBlock(canary_sock.handle, &rx_buf)) |m| {
            try std.testing.expectEqual(probe.size, m.data.len);
            try std.testing.expect(probe.isProbe(m.data));
            got_pkt = true;
            break;
        }
        var pfd = [_]std.posix.pollfd{.{ .fd = canary_sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        _ = std.c.poll(&pfd, 1, 5);
    }
    try std.testing.expect(got_pkt);
    cli.cancelOp(op_ok);
    try std.testing.expectEqual(@as(anyerror, error.Canceled), (try wg.awaitOp(&cli, op_ok, 2000)).err);

    // 3. Revoked connection in `.waiting_local_send` MUST settle `error.PeerRevoked` and emit ZERO packets!
    st.test_direct_probe_send_mode.store(1, .release);
    const op_rev = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c1, .{ .local_wait_ms = 500, .response_budget_ms = 1000 } });
    try testReactorFullTurnBarrier(st);

    const RevTickOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        eng: *ClientEngine,
        cs: *ConnectionState,
        fn exec(node: *cmd.CmdNode) void {
            const self: *@This() = @alignCast(@fieldParentPtr("node", node));
            self.eng.mutex.lockUncancelable(self.ep.io);
            defer self.eng.mutex.unlock(self.ep.io);
            self.cs.revoked_atomic.store(true, .release);
            self.ep.test_direct_probe_send_mode.store(0, .release);
            const now = std.Io.Clock.awake.now(self.ep.io).nanoseconds;
            _ = datapath.tickDirectProbesLocked(self.ep, self.eng, now);
        }
    };
    var rev_tick_op = RevTickOp{ .node = .{ .exec = RevTickOp.exec }, .ep = st, .eng = eng, .cs = cs1 };
    try std.testing.expect(st.submitReactorCmd(&rev_tick_op.node));
    try std.testing.expectEqual(@as(anyerror, error.PeerRevoked), (try wg.awaitOp(&cli, op_rev, 2000)).err);
    try std.testing.expect(wake.tryRecvUdpNonBlock(canary_sock.handle, &rx_buf) == null);
    try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_timers);
}

test "0.6.2 regression: unrelated unbound conn never blocks NAT rebind, spoof accounting charges once, and expired/wrong-tx/old-epoch reply never overwrites tuple or remote_addr" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xD7));
    const cli_id = try Identity.fromSeed(@splat(0xD8));
    const alpn = "octoii.062.reg-demux-rebind/1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        .enable_direct_probe = true,
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    const admitAll = struct {
        fn f(_: ?*anyopaque, _: AdmissionInfo) AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll, .allowed_origin = .direct_only });
    const srv_addr = try srv.address();

    var cli = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .enable_direct_probe = true,
    });
    defer {
        cli.shutdown();
        cli.deinit();
    }
    var wg = TestWakeGate{ .io = io };
    try cli.setHostWaker(.{ .ctx = &wg, .wake_fn = TestWakeGate.wake });

    // Open TWO connections: probe c1 once so s1 is BOUND on server while s2 remains UNBOUND.
    var c1 = try cli.connectAddressWithOptions(srv_addr, alpn, .{ .timeout_ms = 3000 });
    defer c1.close();
    var s1 = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s1.close();
    var c2 = try cli.connectAddressWithOptions(srv_addr, alpn, .{ .timeout_ms = 3000 });
    defer c2.close();
    var s2 = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s2.close();

    const op_init = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c1, .{ .local_wait_ms = 200, .response_budget_ms = 1000 } });
    try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.reachable, (try wg.awaitOp(&cli, op_init, 3000)).connection_probed.outcome);

    const srv_st = srv.state.?;
    const srv_l = srv_st.listener.?;
    const ss1 = s1.state.?;
    const cli_st = cli.state.?;
    const cli_eng = c1.state.?.owner.client;
    const cs1 = c1.state.?;

    // 1. On server (s1 BOUND, s2 UNBOUND):
    //    (a) Spoofed packet from unknown port scans unbound + bound once and charges EXACTLY 1 auth_fail_token!
    //    (b) Valid NAT-rebind request for s1 from new port succeeds EVEN while s2 is unbound AND on the last token!
    const ServerDemuxOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        l: *ListenerEngine,
        s1: *ConnectionState,
        s1_send_key: probe.Key = @splat(0),
        spoof_tokens_delta: i32 = 0,
        unbound_scans_delta: u64 = 0,
        rebind_scans_delta: u64 = 0,
        rebind_ok: bool = false,
        rebind_tokens_preserved: bool = false,
        s2_still_unbound: bool = false,
        fn exec(node: *cmd.CmdNode) void {
            const self: *@This() = @alignCast(@fieldParentPtr("node", node));
            self.l.mutex.lockUncancelable(self.ep.io);
            defer self.l.mutex.unlock(self.ep.io);
            const demux = &self.l.direct_probe_demux;
            const t0: i96 = 10_000 * std.time.ns_per_ms;
            const s1_keys = self.s1.connProbeKeys().?;
            const c1_send_key = s1_keys.receive;
            self.s1_send_key = s1_keys.send;

            // (a) Spoofed packet with both s2 (unbound) and s1 (bound) present.
            demux.auth_fail_init = true;
            demux.auth_fail_refill_ns = t0;
            demux.auth_fail_tokens = 8;
            demux.next_rebind_scan_ns = 0;
            const u_before = demux.unbound_scans;
            const r_before = demux.rebind_scans;
            var spoof_pkt: [probe.size]u8 = undefined;
            probe.request(&spoof_pkt, @splat(0x77), @splat(0x99));
            datapath.receiveOrdinaryDirectProbeAtLocked(self.ep, self.l, .{
                .from = .{ .ip4 = .loopback(49999) },
                .data = &spoof_pkt,
                .control = &.{},
                .flags = std.mem.zeroes(std.Io.net.IncomingMessage.Flags),
            }, t0);
            self.unbound_scans_delta = demux.unbound_scans - u_before;
            self.rebind_scans_delta = demux.rebind_scans - r_before;
            self.spoof_tokens_delta = @as(i32, 8) - @as(i32, demux.auth_fail_tokens);

            // (b) Legitimate NAT-rebind request for bound s1 from new port while s2 is STILL unbound,
            //     even with only 1 auth_fail_token remaining!
            const t1 = t0 + 100 * std.time.ns_per_ms;
            demux.auth_fail_refill_ns = t1;
            demux.auth_fail_tokens = 1;
            const new_port = std.Io.net.IpAddress{ .ip4 = .loopback(49888) };
            var rebind_req: [probe.size]u8 = undefined;
            probe.request(&rebind_req, @splat(0x55), c1_send_key);
            datapath.receiveOrdinaryDirectProbeAtLocked(self.ep, self.l, .{
                .from = new_port,
                .data = &rebind_req,
                .control = &.{},
                .flags = std.mem.zeroes(std.Io.net.IncomingMessage.Flags),
            }, t1);
            var it = demux.iterateTuple(new_port);
            const bound_hit = if (it.next()) |e| e.handle == @intFromPtr(self.s1) else false;
            const addr_ok = if (self.s1.direct_remote_addr) |a| peer_address.eqlNumericAddress(a, new_port) else false;
            self.rebind_ok = bound_hit and addr_ok;
            self.rebind_tokens_preserved = (demux.auth_fail_tokens == 1);
            self.s2_still_unbound = (demux.unbound_count == 1);
        }
    };
    var srv_demux_op = ServerDemuxOp{
        .node = .{ .exec = ServerDemuxOp.exec },
        .ep = srv_st,
        .l = srv_l,
        .s1 = ss1,
    };
    try std.testing.expect(srv_st.submitReactorCmd(&srv_demux_op.node));
    const s1_send_key = srv_demux_op.s1_send_key;
    try std.testing.expectEqual(@as(u64, 1), srv_demux_op.unbound_scans_delta);
    try std.testing.expectEqual(@as(u64, 1), srv_demux_op.rebind_scans_delta);
    try std.testing.expectEqual(@as(i32, 1), srv_demux_op.spoof_tokens_delta);
    try std.testing.expect(srv_demux_op.rebind_ok);
    try std.testing.expect(srv_demux_op.rebind_tokens_preserved);
    try std.testing.expect(srv_demux_op.s2_still_unbound);

    // 2. On client: expired, wrong-tx, and old-epoch `.success` replies arriving from another port
    //    MUST NOT overwrite `c1.direct_remote_addr` or the demux tuple; only a fresh accepted reply may!
    const canary_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{
        .mode = .dgram,
        .protocol = .udp,
    });
    defer canary_sock.close(io);

    // Hold c1 in-flight against canary_sock so real server doesn't reply before our deterministic injections.
    cli_st.test_direct_probe_send_mode.store(1, .release);
    const op_r1 = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c1, .{ .local_wait_ms = 500, .response_budget_ms = 300 } });
    try testReactorFullTurnBarrier(cli_st);

    const SpoofReplyOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        eng: *ClientEngine,
        c1: *ConnectionState,
        s1_send_key: probe.Key,
        canary_addr: std.Io.net.IpAddress,
        wrong_tx_safe: bool = false,
        expired_safe: bool = false,
        old_epoch_safe: bool = false,
        fn exec(node: *cmd.CmdNode) void {
            const self: *@This() = @alignCast(@fieldParentPtr("node", node));
            self.eng.mutex.lockUncancelable(self.ep.io);
            defer self.eng.mutex.unlock(self.ep.io);
            const demux = &self.eng.direct_probe_demux;
            const spoof_port = std.Io.net.IpAddress{ .ip4 = .loopback(49777) };

            // Redirect c1 to canary_addr and transition to .in_flight by sending into canary_sock.
            self.c1.direct_remote_addr = self.canary_addr;
            if (self.c1.direct_probe_demux_slot) |slot_idx| {
                demux.bindTuple(slot_idx, self.canary_addr);
            }
            self.ep.test_direct_probe_send_mode.store(0, .release);
            const now = std.Io.Clock.awake.now(self.ep.io).nanoseconds;
            _ = datapath.trySendDirectProbeLocked(self.ep, self.c1, now);

            const live_tx = self.c1.direct_probe_machine.tx;
            const sent_at = self.c1.direct_probe_machine.sent_at_ns;
            const resp_dl = self.c1.direct_probe_machine.response_deadline_ns;

            // (a) Wrong-tx authenticated `.success` from spoof_port -> MUST NOT overwrite addr or tuple!
            var bad_tx = live_tx;
            bad_tx[0] ^= 0xFF;
            var pkt_wrong: [probe.size]u8 = undefined;
            probe.success(&pkt_wrong, bad_tx, self.s1_send_key, spoof_port);
            demux.next_rebind_scan_ns = 0;
            datapath.receiveOrdinaryDirectProbeAtLocked(self.ep, self.eng, .{
                .from = spoof_port,
                .data = &pkt_wrong,
                .control = &.{},
                .flags = std.mem.zeroes(std.Io.net.IncomingMessage.Flags),
            }, sent_at + 10 * std.time.ns_per_ms);
            const addr_a = peer_address.eqlNumericAddress(self.c1.direct_remote_addr.?, self.canary_addr);
            var it_a = demux.iterateTuple(spoof_port);
            const tuple_a = (it_a.next() == null);
            self.wrong_tx_safe = addr_a and tuple_a and (self.c1.direct_probe_machine.phase == .in_flight);

            // (b) Expired authenticated `.success` (exact live_tx, at exact `resp_dl`) from spoof_port -> MUST NOT overwrite!
            var pkt_exp: [probe.size]u8 = undefined;
            probe.success(&pkt_exp, live_tx, self.s1_send_key, spoof_port);
            demux.next_rebind_scan_ns = 0;
            datapath.receiveOrdinaryDirectProbeAtLocked(self.ep, self.eng, .{
                .from = spoof_port,
                .data = &pkt_exp,
                .control = &.{},
                .flags = std.mem.zeroes(std.Io.net.IncomingMessage.Flags),
            }, resp_dl);
            const addr_b = peer_address.eqlNumericAddress(self.c1.direct_remote_addr.?, self.canary_addr);
            var it_b = demux.iterateTuple(spoof_port);
            const tuple_b = (it_b.next() == null);
            self.expired_safe = addr_b and tuple_b;

            // (c) Old-epoch authenticated `.success` after `direct_network_epoch` bumps -> MUST NOT overwrite!
            _ = self.ep.direct_network_epoch.fetchAdd(1, .acq_rel);
            demux.next_rebind_scan_ns = 0;
            datapath.receiveOrdinaryDirectProbeAtLocked(self.ep, self.eng, .{
                .from = spoof_port,
                .data = &pkt_exp,
                .control = &.{},
                .flags = std.mem.zeroes(std.Io.net.IncomingMessage.Flags),
            }, sent_at + 20 * std.time.ns_per_ms);
            const addr_c = peer_address.eqlNumericAddress(self.c1.direct_remote_addr.?, self.canary_addr);
            var it_c = demux.iterateTuple(spoof_port);
            const tuple_c = (it_c.next() == null);
            self.old_epoch_safe = addr_c and tuple_c and (self.c1.direct_probe_machine.phase == .idle);
        }
    };
    var spoof_reply_op = SpoofReplyOp{
        .node = .{ .exec = SpoofReplyOp.exec },
        .ep = cli_st,
        .eng = cli_eng,
        .c1 = cs1,
        .s1_send_key = s1_send_key,
        .canary_addr = canary_sock.address,
    };
    try std.testing.expect(cli_st.submitReactorCmd(&spoof_reply_op.node));
    try std.testing.expect(spoof_reply_op.wrong_tx_safe);
    try std.testing.expect(spoof_reply_op.expired_safe);
    try std.testing.expect(spoof_reply_op.old_epoch_safe);
    try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.invalidated, (try wg.awaitOp(&cli, op_r1, 2000)).connection_probed.outcome);

    // (d) Positive control: a FRESH valid `.success` reply from a new NAT port DOES update tuple & addr and settles `.reachable`!
    cli_st.test_direct_probe_send_mode.store(1, .release);
    const op_r2 = try submitWhenReady(&wg, Endpoint.submitProbeConnection, .{ &cli, &c1, .{ .local_wait_ms = 500, .response_budget_ms = 500 } });
    try testReactorFullTurnBarrier(cli_st);

    const FreshRebindReplyOp = struct {
        node: cmd.CmdNode,
        ep: *EndpointState,
        eng: *ClientEngine,
        c1: *ConnectionState,
        s1_send_key: probe.Key,
        updated_ok: bool = false,
        fn exec(node: *cmd.CmdNode) void {
            const self: *@This() = @alignCast(@fieldParentPtr("node", node));
            self.eng.mutex.lockUncancelable(self.ep.io);
            defer self.eng.mutex.unlock(self.ep.io);
            const demux = &self.eng.direct_probe_demux;
            const new_nat_port = std.Io.net.IpAddress{ .ip4 = .loopback(49666) };

            self.ep.test_direct_probe_send_mode.store(0, .release);
            const now = std.Io.Clock.awake.now(self.ep.io).nanoseconds;
            _ = datapath.trySendDirectProbeLocked(self.ep, self.c1, now);
            const fresh_tx = self.c1.direct_probe_machine.tx;
            const sent_at = self.c1.direct_probe_machine.sent_at_ns;

            var pkt_ok: [probe.size]u8 = undefined;
            probe.success(&pkt_ok, fresh_tx, self.s1_send_key, new_nat_port);
            demux.next_rebind_scan_ns = 0;
            datapath.receiveOrdinaryDirectProbeAtLocked(self.ep, self.eng, .{
                .from = new_nat_port,
                .data = &pkt_ok,
                .control = &.{},
                .flags = std.mem.zeroes(std.Io.net.IncomingMessage.Flags),
            }, sent_at + 5 * std.time.ns_per_ms);

            const addr_ok = peer_address.eqlNumericAddress(self.c1.direct_remote_addr.?, new_nat_port);
            var it = demux.iterateTuple(new_nat_port);
            const tuple_ok = if (it.next()) |e| e.handle == @intFromPtr(self.c1) else false;
            self.updated_ok = addr_ok and tuple_ok;
        }
    };
    var fresh_reply_op = FreshRebindReplyOp{
        .node = .{ .exec = FreshRebindReplyOp.exec },
        .ep = cli_st,
        .eng = cli_eng,
        .c1 = cs1,
        .s1_send_key = s1_send_key,
    };
    try std.testing.expect(cli_st.submitReactorCmd(&fresh_reply_op.node));
    try std.testing.expect(fresh_reply_op.updated_ok);
    try std.testing.expectEqual(endpoint.ConnectionProbeOutcome.reachable, (try wg.awaitOp(&cli, op_r2, 2000)).connection_probed.outcome);
    try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_timers);
}
