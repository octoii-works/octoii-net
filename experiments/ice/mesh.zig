// A dials B and C on a single SDK engine. Four ICE agents
// run in this process, one per end of each path. All SDP travels over QUIC.
const std = @import("std");
const net = @import("src/root.zig");
const ice = @import("src/ice/control.zig");
const conn_mod = @import("src/core/connection.zig");
const Queue = @import("carrier.zig").Queue;
const pair = @import("pair.zig");
const timeout = net.IoOptions{ .timeout_ms = 5000 };
const policy = net.AutoPathConfig{ .interval_ms = 120, .timeout_ms = 90, .min_dwell_ms = 600, .promote_after = 2, .fail_after = 2 };
const alpn = "ice-mesh/v1";

extern fn checkMesh(*anyopaque, *anyopaque) c_int;
extern fn meshConflict(?*anyopaque, [*:0]const u8) c_int;
extern fn meshScenario() c_int;
extern fn meshAgent(*Queue, c_int, c_int) ?*anyopaque;
extern fn meshReady(*anyopaque) c_int;
extern fn juice_destroy(*anyopaque) void;
extern fn juice_gather_candidates(*anyopaque) c_int;
extern fn juice_get_local_description(*anyopaque, [*]u8, usize) c_int;
extern fn juice_set_remote_description(*anyopaque, [*:0]const u8) c_int;
extern fn pauseTest() void;

const Leg = struct {
    ep: *net.Endpoint,
    remote: net.PeerId,
    dial: bool,
    queue: *Queue,

    fn init(ep: *net.Endpoint, remote: net.PeerId, dial: bool) !Leg {
        const alloc = ep.state.?.budget_alloc.allocator();
        const q = try alloc.create(Queue);
        errdefer alloc.destroy(q);
        q.* = .{};
        // The dialer waits for the remote offer before allocating a socket.
        if (!dial) q.agent = meshAgent(q, 0, 0) orelse return error.AgentInit;
        const leg = Leg{ .ep = ep, .remote = remote, .dial = dial, .queue = q };
        leg.bindRoute(true);
        return leg;
    }

    fn bindRoute(self: Leg, attach: bool) void {
        const st = self.ep.state.?;
        if (self.dial) self.bindEngine(st.client_v4.?, st.io, attach) else self.bindEngine(st.listener.?, st.io, attach);
    }

    fn bindEngine(self: Leg, engine: anytype, io: std.Io, attach: bool) void {
        engine.mutex.lockUncancelable(io);
        defer engine.mutex.unlock(io);
        const route = engine.port.findRouteByPeer(self.remote).?;
        if (attach) {
            std.debug.assert(route.carrier == null);
            route.carrier = self.queue.binding();
        } else {
            std.debug.assert(route.carrier.?.context == @as(*anyopaque, self.queue));
            route.carrier = null;
        }
    }

    fn deinit(self: Leg) void {
        // Stop SDK traffic first. Drain libjuice callbacks outside the engine
        // lock before releasing their storage back to the endpoint budget.
        self.ep.revokePeer(self.remote) catch @panic("mesh Leg.deinit revokePeer failed");
        self.bindRoute(false);
        if (self.queue.agent) |agent| juice_destroy(agent);
        self.ep.state.?.budget_alloc.allocator().destroy(self.queue);
    }

    fn describe(self: Leg, tx: *ice.Channel(net.Stream), rx: *ice.Channel(net.Stream), other: Leg, existing: ?*anyopaque) !bool {
        var description: ice.Buffer = @splat(0);
        defer std.crypto.secureZero(u8, &description);
        const a = self.queue.agent.?;
        if (juice_gather_candidates(a) != 0 or juice_get_local_description(a, &description, description.len) != 0) return error.Gather;
        const local = std.mem.sliceTo(&description, 0);
        try tx.writeDescription(local);
        var received: ice.Buffer = undefined;
        defer std.crypto.secureZero(u8, &received);
        const remote = try rx.readDescription(&received);
        if (!std.mem.eql(u8, local, remote)) return error.BadDescription;
        const sdp = remote.ptr;
        if (other.dial) {
            const conflict = meshConflict(existing, sdp);
            if (conflict < 0) return error.UnsupportedOffer;
            other.queue.agent = meshAgent(other.queue, 1, conflict) orelse {
                if (conflict != 0) return false;
                return error.AgentInit;
            };
        }
        if (juice_set_remote_description(other.queue.agent.?, sdp) != 0) return error.Apply;
        return true;
    }
};

const Edge = struct {
    left: Leg,
    right: Leg,
    out: net.Connection,
    incoming: net.Connection,
    tx: net.Stream,
    rx: net.Stream,
    closed: bool = false,

    fn open(a: *net.Endpoint, peer: *net.Endpoint, existing: ?*anyopaque) !Edge {
        const left = try Leg.init(a, peer.peerId(), true);
        errdefer left.deinit();
        const right = try Leg.init(peer, a.peerId(), false);
        errdefer right.deinit();
        var out = try a.connect(peer.peerId(), alpn);
        errdefer out.close();
        var incoming = try peer.acceptConnectionWithOptions(alpn, timeout);
        errdefer incoming.close();
        if (!incoming.peerId().eql(a.peerId()) or !out.peerId().eql(peer.peerId())) return error.WrongPeer;
        var tx = try out.openStream();
        errdefer tx.close();
        try tx.writeAllWithOptions("over relay", timeout);
        var rx = try incoming.acceptStreamWithOptions(timeout);
        errdefer rx.close();
        try pair.receive(&rx, "over relay");
        var control_a = try out.openStream();
        defer control_a.close();
        var dial = try conn_mod.openIceControl(&out, &control_a, timeout);
        defer dial.deinit();
        try dial.request();
        var control_peer = try incoming.acceptStreamWithOptions(timeout);
        defer control_peer.close();
        var listener = try conn_mod.openIceControl(&incoming, &control_peer, timeout);
        defer listener.deinit();
        try listener.request();
        const edge = Edge{ .left = left, .right = right, .out = out, .incoming = incoming, .tx = tx, .rx = rx };
        if (!try right.describe(&listener, &dial, left, existing)) {
            try dial.writeDescription(null);
            var declined: ice.Buffer = undefined;
            if (listener.readDescription(&declined)) |_| return error.ExpectedDecline else |err| if (err != error.Declined) return err;
            juice_destroy(right.queue.agent.?);
            right.queue.agent = null;
            return edge;
        }
        if (!try left.describe(&dial, &listener, right, null)) return error.Apply;
        for (0..500) |_| {
            if (meshReady(left.queue.agent.?) != 0 and meshReady(right.queue.agent.?) != 0) break;
            pauseTest();
        } else return error.IceTimeout;
        left.queue.ready.store(true, .release);
        right.queue.ready.store(true, .release);
        try pair.waitPath(&out, 1);
        try pair.waitPath(&incoming, 1);
        return edge;
    }

    fn close(self: *Edge) void {
        if (self.closed) return;
        self.closed = true;
        self.tx.close();
        self.rx.close();
        self.out.close();
        self.incoming.close();
        self.left.deinit();
        self.right.deinit();
    }

    fn check(self: *Edge, seq: u8, switches: u64) !void {
        const before = self.left.queue.delivered.load(.monotonic);
        var data: [8192]u8 = undefined;
        for (&data, 0..) |*byte, i| byte.* = @truncate(i + seq * 13);
        try self.tx.writeAllWithOptions(&data, timeout);
        try pair.receive(&self.rx, &data);
        for (&data) |*byte| byte.* ^= 0xff;
        try self.rx.writeAllWithOptions(&data, timeout);
        try pair.receive(&self.tx, &data);
        if (switches == 0) {
            for ([_]*net.Connection{ &self.out, &self.incoming }) |conn| {
                const status = conn.pathStatus() orelse return error.PrematureLoss;
                if (status.active != .relay or status.switches != 0) return error.UnexpectedSwitch;
            }
        } else {
            try pair.waitPath(&self.out, switches);
            try pair.waitPath(&self.incoming, switches);
        }
        const delta = self.left.queue.delivered.load(.monotonic) - before;
        if (if (switches != 1) delta != 0 else delta < 4) return error.WrongCarrier;
    }
};

pub fn run(port: u16, ca: [:0]const u8) !void {
    const cfg = net.RelayConfig{ .address = .{ .ip4 = .loopback(port) }, .server_name = "localhost", .ca_file = ca };
    var nodes: [3]net.Endpoint = undefined;
    var count: usize = 0;
    defer for (nodes[0..count]) |*n| n.deinit();
    for (&nodes, 0..) |*n, i| {
        n.* = try net.Endpoint.init(.{ .identity = try net.Identity.fromSeed(@splat(@intCast(0x41 + i))), .listen_address = .{ .ip4 = .loopback(0) }, .require_hybrid_kex = true });
        count += 1;
    }
    const a = &nodes[0];
    var expected = a.peerId();
    var bindings: [2]net.RelayPeer = undefined;
    for (nodes[1..], 0..) |*peer, i| {
        const logical = std.Io.net.IpAddress{ .ip4 = .loopback(@intCast(1 + i)) };
        bindings[i] = .{ .remote = peer.peerId(), .listen_address = logical, .dial_address = .{ .ip4 = .loopback(@intCast(3 + i)) }, .automatic = policy };
        try a.enrollPeer(peer.peerId(), &.{.{ .address = logical }});
        try peer.registerProtocol(alpn, .{ .admission_fn = pair.admit, .admission_ctx = &expected });
        try peer.attachRelay(cfg, .{ .remote = expected, .logical = logical, .role = .listener, .automatic = policy });
    }
    try a.attachRelayPeers(cfg, &bindings);
    var b = try Edge.open(a, &nodes[1], null);
    defer b.close();
    const workers = a.budgetSnapshot().active_workers;
    var c = try Edge.open(a, &nodes[2], b.left.queue.agent);
    defer c.close();
    if (a.budgetSnapshot().active_workers != workers) return error.ExtraWorker;
    const scenario = meshScenario();
    if (scenario != 0) {
        const via_relay = scenario == 2;
        if (via_relay != (c.left.queue.agent == null)) return error.WrongFallback;
        if (!via_relay and checkMesh(b.left.queue.agent.?, c.left.queue.agent.?) != 0) return error.WrongIceAddresses;
        for (0..4) |i| {
            try b.check(@intCast(2 * i), 1);
            try c.check(@intCast(2 * i + 1), if (via_relay) 0 else 1);
        }
        c.close();
        nodes[2].deinit();
        try b.check(9, 1);
        std.debug.print("shared remote: C used {s}, original B stream stayed direct through C teardown\n", .{if (via_relay) "relay after POLL allocation denial" else "independent POLL"});
        return;
    }
    if (checkMesh(b.left.queue.agent.?, c.left.queue.agent.?) != 0) return error.WrongIceAddresses;
    try b.check(1, 1);
    try c.check(2, 1);
    b.left.queue.outage.store(true, .release);
    b.right.queue.outage.store(true, .release);
    try b.tx.writeAllWithOptions("during loss", timeout);
    try c.check(3, 1);
    try pair.waitPath(&b.out, 2);
    try pair.waitPath(&b.incoming, 2);
    if (b.left.queue.dropped.load(.monotonic) == 0) return error.NoDroppedPacket;
    try pair.receive(&b.rx, "during loss");
    try b.check(4, 2);
    try c.check(5, 1);
    try a.revokePeer(nodes[1].peerId());
    if (!b.out.isClosed()) return error.RevocationFailed;
    b.close();
    if (a.connect(nodes[1].peerId(), alpn)) |_| return error.RevokedDialAccepted else |err| if (err != error.PeerRevoked) return err;
    nodes[1].deinit();
    try c.check(6, 1);
    if (a.budgetSnapshot().active_connections != 1) return error.BadCount;
    std.debug.print("ICE mesh: B fallback, revocation and agent destruction isolated; C stream intact, SDK workers={d}, queue bytes per leg={d}\n", .{ workers, @sizeOf(Queue) });
}
