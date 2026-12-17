// Run by the standalone relay CLI harness. The host knows the loopback tuples
// ahead of time. No relay protocol extensions or SDK internals are used.
const std = @import("std");
const net = @import("octoii_net");
const Address = std.Io.net.IpAddress;
const alpn = "mesh/v1";
const timeout = net.IoOptions{ .timeout_ms = 4000 };
const A = 0;
const B = 1;
const C = 2;

const Node = struct {
    ep: net.Endpoint,
    listener: Address,
    dialer: Address,
    trusted: [2]net.PeerId = undefined,

    fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
        const node: *const Node = @ptrCast(@alignCast(ctx.?));
        for (node.trusted) |id| if (id.eql(peer)) return .admit;
        return .deny;
    }

    fn setup(self: *Node, nodes: *[3]Node, index: usize, cfg: net.RelayConfig) !void {
        var bindings: [3]net.RelayPeer = undefined;
        var n: usize = 0;
        for (nodes, 0..) |*peer, i| {
            if (i == index) continue;
            const id = peer.ep.peerId();
            self.trusted[n] = id;
            // A-C is initially direct. B-C has only synthetic logical ports,
            // so neither direction can accidentally use UDP to reach the peer.
            const virtual = index + i == B + C;
            bindings[n] = .{
                .remote = id,
                .listen_address = if (virtual) .{ .ip4 = .loopback(1) } else peer.listener,
                .dial_address = if (virtual) .{ .ip4 = .loopback(2) } else peer.dialer,
                .initial = if (index + i == A + C) .direct else .relay,
            };
            try self.ep.enrollPeer(id, &.{.{ .address = bindings[n].listen_address }});
            n += 1;
        }
        // Registered nowhere. A 04 response for this key must not terminate
        // the shared WSS connection or invalidate other peers' QUIC streams.
        bindings[n] = .{ .remote = offline(), .listen_address = .{ .ip4 = .loopback(3) }, .dial_address = .{ .ip4 = .loopback(4) } };
        try self.ep.enrollPeer(offline(), &.{.{ .address = bindings[n].listen_address }});
        try self.ep.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = self });
        try self.ep.attachRelayPeers(cfg, &bindings);
        if (self.ep.selectPath(.direct)) return error.AmbiguousSwitchAccepted else |err| if (err != error.AmbiguousPeer) return err;
    }

    fn offline() net.PeerId {
        return .{ .bytes = @splat(0x77) };
    }
};

const Edge = struct {
    from: usize,
    to: usize,
    outgoing: ?net.Connection = null,
    incoming: ?net.Connection = null,
    failure: ?anyerror = null,
    tx: ?net.Stream = null,
    rx: ?net.Stream = null,

    fn dial(self: *Edge, nodes: *[3]Node) void {
        const peer = nodes[self.to].ep.peerId();
        self.outgoing = nodes[self.from].ep.connectWithOptions(peer, alpn, .{ .timeout_ms = 5000 }) catch |err| {
            self.failure = err;
            return;
        };
    }

    fn close(self: *Edge) void {
        if (self.rx) |*s| s.close();
        if (self.tx) |*s| s.close();
        if (self.incoming) |*c| c.close();
        if (self.outgoing) |*c| c.close();
    }

    fn receive(stream: *net.Stream, msg: []const u8) !void {
        var buf: [1024]u8 = undefined;
        var offset: usize = 0;
        while (offset < msg.len) {
            const n = try stream.readWithOptions(buf[0..@min(buf.len, msg.len - offset)], timeout);
            if (n == 0 or !std.mem.eql(u8, buf[0..n], msg[offset..][0..n])) return error.CrossedStreams;
            offset += n;
        }
    }

    fn exchange(self: *Edge, phase: u8) !void {
        if (self.tx == null) self.tx = try self.outgoing.?.openStream();
        var msg: [4096]u8 = undefined;
        for (&msg, 0..) |*b, i| b.* = @truncate(i + self.from * 73 + self.to * 29 + phase);
        try self.tx.?.writeAllWithOptions(&msg, timeout);
        if (self.rx == null) self.rx = try self.incoming.?.acceptStreamWithOptions(timeout);
        try receive(&self.rx.?, &msg);
        for (&msg) |*b| b.* ^= 0xa5;
        try self.rx.?.writeAllWithOptions(&msg, timeout);
        try receive(&self.tx.?, &msg);
    }
};

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(try std.fmt.parseInt(u16, args[1], 10)) },
        .server_name = "localhost",
        .ca_file = args[2],
    };
    var nodes: [3]Node = undefined;
    var initialized: usize = 0;
    defer for (nodes[0..initialized]) |*node| node.ep.deinit();
    for (&nodes, 0..) |*node, i| {
        const config = net.Config{
            .identity = try net.Identity.fromSeed(@splat(@intCast(0x41 + i))),
            .listen_address = .{ .ip4 = .loopback(0) },
        };
        node.ep = if (i == B) try net.Endpoint.initWithRuntime(.{ .io = init.io, .allocator = init.gpa }, config) else try net.Endpoint.init(config);
        initialized += 1;
        node.listener = node.ep.listenAddress().?;
        node.dialer = .{ .ip4 = .loopback((try node.ep.prepareOutbound(.ip4)).getPort()) };
    }
    for (&nodes, 0..) |*node, i| try node.setup(&nodes, i, cfg);

    var edges = [_]Edge{
        .{ .from = A, .to = B }, .{ .from = B, .to = A },
        .{ .from = B, .to = C }, .{ .from = C, .to = B },
        .{ .from = A, .to = C }, .{ .from = C, .to = A },
    };
    defer for (&edges) |*edge| edge.close();
    var group: std.Io.Group = .init;
    defer group.cancel(init.io);
    for (&edges) |*edge| try group.concurrent(init.io, Edge.dial, .{ edge, &nodes });
    try group.await(init.io);
    for (edges) |edge| {
        if (edge.failure) |err| {
            std.debug.print("dial {d}->{d}: {s}\n", .{ edge.from, edge.to, @errorName(err) });
            return err;
        }
        if (!edge.outgoing.?.peerId().eql(nodes[edge.to].ep.peerId())) return error.WrongPeer;
    }
    // Accept order is nondeterministic. Match only on authenticated identities.
    for (&nodes, 0..) |*node, i| {
        for (0..2) |_| {
            var conn = try node.ep.acceptConnectionWithOptions(alpn, timeout);
            for (&edges) |*edge| {
                if (edge.to == i and edge.incoming == null and conn.peerId().eql(nodes[edge.from].ep.peerId())) {
                    edge.incoming = conn;
                    break;
                }
            } else {
                conn.close();
                return error.UnexpectedPeer;
            }
        }
        if (node.ep.budgetSnapshot().active_connections != 4) return error.MissingConnection;
    }
    for (&edges) |*edge| try edge.exchange(1);
    std.debug.print("three endpoints: six simultaneous dials, six authenticated streams\n", .{});

    const a = &nodes[A].ep;
    const b = &nodes[B].ep;
    const c = &nodes[C].ep;
    // B is relay-bound. An address hint for another peer must not send
    // even an initial QUIC datagram directly.
    const decoy = try (Address{ .ip4 = .loopback(0) }).bind(init.io, .{ .mode = .dgram, .protocol = .udp });
    defer decoy.close(init.io);
    if (a.connectWithOptions(b.peerId(), alpn, .{ .timeout_ms = 300, .candidates = &.{.{ .address = decoy.address }} })) |_| {
        return error.UnexpectedPeer;
    } else |err| if (err != error.NoRoute) return err;
    var probe: [2048]u8 = undefined;
    if (decoy.receiveTimeout(init.io, &probe, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(10) } })) |_| {
        return error.DirectPolicyBypass;
    } else |err| if (err != error.Timeout) return err;

    if (a.connectWithOptions(Node.offline(), alpn, .{ .timeout_ms = 2000 })) |conn| {
        var unexpected = conn;
        unexpected.close();
        return error.UnexpectedPeer;
    } else |err| switch (err) {
        error.NoRoute, error.ConnectionLost => {},
        else => return err,
    }
    for (&edges) |*edge| try edge.exchange(2);
    // Keep the original A-C connection alive while many short dials use
    // the same UDP port. A history of recent connection IDs alone would
    // lose the oldest stream when it later moves to the shared relay.
    for (0..72) |_| {
        var short = try a.connect(c.peerId(), alpn);
        defer short.close();
        var accepted = try c.acceptConnectionWithOptions(alpn, timeout);
        defer accepted.close();
        if (!accepted.peerId().eql(a.peerId())) return error.WrongPeer;
    }
    try a.selectPeerPath(c.peerId(), .relay);
    try c.selectPeerPath(a.peerId(), .relay);
    for (&edges) |*edge| try edge.exchange(3);
    try a.revokePeer(b.peerId());
    if (!edges[0].outgoing.?.isClosed() or !edges[1].incoming.?.isClosed()) return error.RevocationFailed;
    if (a.connect(b.peerId(), alpn)) |_| return error.RevokedDialAccepted else |err| if (err != error.PeerRevoked) return err;
    if (a.selectPeerPath(b.peerId(), .direct)) return error.RevokedSwitchAccepted else |err| if (err != error.PeerRevoked) return err;
    for (edges[2..]) |*edge| try edge.exchange(4);
    std.debug.print("offline peer isolated; A revoked B, A-C and B-C still bidirectional via relay\n", .{});

    // Explicit re-enrollment on the same Relay-attached endpoint restores B's existing
    // bound relay routes without rebinding, while keeping A-C and B-C undisturbed.
    edges[0].close();
    edges[1].close();
    try a.enrollPeer(b.peerId(), &.{.{ .address = nodes[B].listener }});
    try a.selectPeerPath(b.peerId(), .relay);
    {
        var re_out = try a.connectWithOptions(b.peerId(), alpn, .{ .timeout_ms = 3000 });
        defer re_out.close();
        var re_in = try b.acceptConnectionWithOptions(alpn, timeout);
        defer re_in.close();
        if (!re_in.peerId().eql(a.peerId())) return error.WrongPeer;
        var re_tx = try re_out.openStream();
        defer re_tx.close();
        try re_tx.writeAllWithOptions("re-enrolled", timeout);
        var re_rx = try re_in.acceptStreamWithOptions(timeout);
        defer re_rx.close();
        var re_buf: [11]u8 = undefined;
        var got: usize = 0;
        while (got < re_buf.len) {
            const n = try re_rx.readWithOptions(re_buf[got..], timeout);
            if (n == 0) return error.UnexpectedEof;
            got += n;
        }
        if (!std.mem.eql(u8, &re_buf, "re-enrolled")) return error.Corrupt;
    }
    try a.revokePeer(b.peerId());
    if (a.connect(b.peerId(), alpn)) |_| return error.RevokedDialAccepted else |err| if (err != error.PeerRevoked) return err;
    std.debug.print("relay re-enrollment restored B route without rebind, then re-revoked cleanly\n", .{});

    try a.selectPeerPath(c.peerId(), .direct);
    try c.selectPeerPath(a.peerId(), .direct);
    for (edges[2..]) |*edge| try edge.exchange(5);
    // The driver stops the relay. Both B-C directions must wake, and both
    // A-C streams must keep their offsets without any new connections.
    try std.Io.File.stdout().writeStreamingAll(init.io, "!");
    for (edges[2..4]) |*edge| {
        var buf: [1]u8 = undefined;
        if (edge.tx.?.readWithOptions(&buf, timeout)) |_| return error.MissingLoss else |err| if (err != error.ConnectionLost) return err;
    }
    for (edges[4..]) |*edge| try edge.exchange(6);
    std.debug.print("relay stopped: B-C lost, both direct A-C streams survived\n", .{});
}
