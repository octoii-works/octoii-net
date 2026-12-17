// Run by the standalone relay CLI harness (`go test -run TestStandalone -restart-relay`).
// Verifies three-endpoint multi-peer recovery across a real standalone relay
// restart on the same address: A-B (relay-only) fails with ConnectionLost while
// A-C (direct UDP) remains continuous, all endpoints reconnect with deep-copied
// RelayConfig strings (generation 1 -> 2), old A-B handles stay terminal, and
// fresh bidirectional A-B handshakes succeed on the same Endpoint instances.
const std = @import("std");
const net = @import("octoii_net");

const Address = std.Io.net.IpAddress;
const alpn = "recovery/v1";
const timeout = net.IoOptions{ .timeout_ms = 4000 };
const max_attempts = 6;
const A = 0;
const B = 1;
const C = 2;

const Node = struct {
    ep: net.Endpoint,
    listener: Address,
    dialer: Address,
    trusted: [2]net.PeerId = undefined,
    admissions: std.atomic.Value(u32) = .init(0),

    fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
        const node: *Node = @ptrCast(@alignCast(ctx.?));
        for (node.trusted) |id| if (id.eql(peer)) {
            _ = node.admissions.fetchAdd(1, .monotonic);
            return .admit;
        };
        return .deny;
    }

    fn setup(
        self: *Node,
        gpa: std.mem.Allocator,
        nodes: *[3]Node,
        index: usize,
        relay_addr: Address,
        ca_path: []const u8,
    ) !void {
        var bindings: [2]net.RelayPeer = undefined;
        var n: usize = 0;
        for (nodes, 0..) |*peer, i| {
            if (i == index) continue;
            const id = peer.ep.peerId();
            self.trusted[n] = id;
            // A-C runs over real direct loopback UDP. A-B and B-C use synthetic
            // logical ports so neither direction can accidentally bypass the relay.
            if (index + i == A + C) {
                bindings[n] = .{
                    .remote = id,
                    .listen_address = peer.listener,
                    .dial_address = peer.dialer,
                    .initial = .direct,
                };
            } else if (index + i == A + B) {
                bindings[n] = .{
                    .remote = id,
                    .listen_address = .{ .ip4 = .loopback(1) },
                    .dial_address = .{ .ip4 = .loopback(2) },
                    .initial = .relay,
                };
            } else {
                bindings[n] = .{
                    .remote = id,
                    .listen_address = .{ .ip4 = .loopback(3) },
                    .dial_address = .{ .ip4 = .loopback(4) },
                    .initial = .relay,
                };
            }
            try self.ep.enrollPeer(id, &.{.{ .address = bindings[n].listen_address }});
            n += 1;
        }

        try self.ep.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = self });

        // Allocate temporary mutable copies of all borrowed RelayConfig strings,
        // then poison and free them immediately after attachRelayPeers returns to
        // prove reconnect uses deep-copied configuration owned by the SDK.
        const server_name = try gpa.dupeSentinel(u8, "localhost", 0);
        defer {
            @memset(server_name, 'X');
            gpa.free(server_name);
        }
        const ca_file = try gpa.dupeSentinel(u8, ca_path, 0);
        defer {
            @memset(ca_file, 'X');
            gpa.free(ca_file);
        }
        const ws_path = try gpa.dupe(u8, "/relay");
        defer {
            @memset(ws_path, 'X');
            gpa.free(ws_path);
        }

        const cfg = net.RelayConfig{
            .address = relay_addr,
            .server_name = server_name,
            .ca_file = ca_file,
            .path = ws_path,
            .reconnect = .{
                .initial_ms = 80,
                .max_ms = 300,
                .max_attempts = max_attempts,
            },
        };
        try self.ep.attachRelayPeers(cfg, &bindings);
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
        for (&msg, 0..) |*b, i| b.* = @truncate(i + self.from * 73 + self.to * 29 + phase * 17);
        try self.tx.?.writeAllWithOptions(&msg, timeout);
        if (self.rx == null) self.rx = try self.incoming.?.acceptStreamWithOptions(timeout);
        try receive(&self.rx.?, &msg);
        for (&msg) |*b| b.* ^= 0xa5;
        try self.rx.?.writeAllWithOptions(&msg, timeout);
        try receive(&self.tx.?, &msg);
    }

    fn expectLost(self: *Edge) !void {
        var buf: [1]u8 = undefined;
        if (self.tx.?.readWithOptions(&buf, timeout)) |_| {
            return error.MissingLoss;
        } else |err| if (err != error.ConnectionLost) return err;
        if (self.rx.?.readWithOptions(&buf, timeout)) |_| {
            return error.MissingLoss;
        } else |err| if (err != error.ConnectionLost) return err;
        if (!self.outgoing.?.isClosed() or !self.incoming.?.isClosed()) {
            return error.OldHandleNotClosed;
        }
    }

    fn expectStillTerminal(self: *Edge) !void {
        if (!self.outgoing.?.isClosed() or !self.incoming.?.isClosed()) {
            return error.OldHandleResurrected;
        }
        var buf: [1]u8 = undefined;
        if (self.tx.?.readWithOptions(&buf, .{ .timeout_ms = 500 })) |_| {
            return error.OldStreamResurrected;
        } else |err| if (err != error.ConnectionLost) return err;
        if (self.tx.?.writeAllWithOptions("stale", .{ .timeout_ms = 500 })) |_| {
            return error.OldStreamAcceptedWrite;
        } else |err| if (err != error.ConnectionLost) return err;
    }
};

fn readControlByte(io: std.Io, expected: u8, timeout_ms: u32) !void {
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    var byte: [1]u8 = undefined;
    var iov = [1][]u8{&byte};
    while (true) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) return error.ControlTimeout;
        const op_res = io.operateTimeout(.{ .file_read_streaming = .{
            .file = std.Io.File.stdin(),
            .data = &iov,
        } }, .{
            .deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = deadline_ns } },
        }) catch |err| switch (err) {
            error.Timeout => return error.ControlTimeout,
            else => return err,
        };
        const n = try op_res.file_read_streaming;
        if (n == 0) continue;
        if (byte[0] != expected) return error.UnexpectedControlByte;
        return;
    }
}

fn waitOfflineOrRetrying(io: std.Io, nodes: *[3]Node, timeout_ms: u32) !void {
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    while (std.Io.Clock.awake.now(io).nanoseconds < deadline_ns) {
        var all_disconnected = true;
        for (nodes) |*node| {
            const st = node.ep.relayStatus() orelse return error.MissingRelayStatus;
            if (st.generation != 1) return error.UnexpectedGeneration;
            if (st.phase == .offline) return error.PrematureOffline;
            if (st.phase == .online) all_disconnected = false;
        }
        if (all_disconnected) return;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.DisconnectStatusTimeout;
}

fn waitReconnected(io: std.Io, nodes: *[3]Node, expected_gen: u64, timeout_ms: u32) !void {
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    while (std.Io.Clock.awake.now(io).nanoseconds < deadline_ns) {
        var all_online = true;
        for (nodes) |*node| {
            const st = node.ep.relayStatus() orelse return error.MissingRelayStatus;
            if (st.phase == .offline) return error.ReconnectExhausted;
            if (st.phase != .online or st.generation != expected_gen) {
                all_online = false;
            }
        }
        if (all_online) {
            for (nodes, 0..) |*node, i| {
                const st = node.ep.relayStatus().?;
                std.debug.print("node {d} relay status: phase={s}, generation={d}, attempts={d}\n", .{
                    i,
                    @tagName(st.phase),
                    st.generation,
                    st.attempts,
                });
            }
            return;
        }
        try io.sleep(.fromMilliseconds(15), .awake);
    }
    return error.ReconnectTimeout;
}

fn dialAndAcceptPairs(io: std.Io, nodes: *[3]Node, edges: []Edge) !void {
    var group: std.Io.Group = .init;
    defer group.cancel(io);
    for (edges) |*edge| try group.concurrent(io, Edge.dial, .{ edge, nodes });
    try group.await(io);

    for (edges) |edge| {
        if (edge.failure) |err| {
            std.debug.print("dial {d}->{d}: {s}\n", .{ edge.from, edge.to, @errorName(err) });
            return err;
        }
        if (!edge.outgoing.?.peerId().eql(nodes[edge.to].ep.peerId())) return error.WrongPeer;
    }

    for (edges) |*edge| {
        var conn = try nodes[edge.to].ep.acceptConnectionWithOptions(alpn, timeout);
        if (!conn.peerId().eql(nodes[edge.from].ep.peerId())) {
            conn.close();
            return error.UnexpectedPeer;
        }
        edge.incoming = conn;
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const relay_addr = Address{ .ip4 = .loopback(try std.fmt.parseInt(u16, args[1], 10)) };
    const ca_path = args[2];

    var nodes: [3]Node = undefined;
    var initialized: usize = 0;
    defer for (nodes[0..initialized]) |*node| node.ep.deinit();

    for (&nodes, 0..) |*node, i| {
        node.admissions = .init(0);
        const config = net.Config{
            .identity = try net.Identity.fromSeed(@splat(@intCast(0x41 + i))),
            .listen_address = .{ .ip4 = .loopback(0) },
        };
        node.ep = if (i == B)
            try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = init.gpa }, config)
        else
            try net.Endpoint.init(config);
        initialized += 1;
        node.listener = node.ep.listenAddress().?;
        node.dialer = .{ .ip4 = .loopback((try node.ep.prepareOutbound(.ip4)).getPort()) };
    }

    for (&nodes, 0..) |*node, i| {
        try node.setup(init.gpa, &nodes, i, relay_addr, ca_path);
        const st = node.ep.relayStatus() orelse return error.MissingRelayStatus;
        if (st.phase != .online or st.generation != 1) return error.UnexpectedInitialStatus;
    }
    std.debug.print("three endpoints registered via relay (generation=1); config strings destroyed\n", .{});

    var initial_edges = [_]Edge{
        .{ .from = A, .to = B }, // relay
        .{ .from = B, .to = A }, // relay
        .{ .from = A, .to = C }, // direct UDP
    };
    defer for (&initial_edges) |*edge| edge.close();

    try dialAndAcceptPairs(io, &nodes, &initial_edges);
    for (&initial_edges) |*edge| try edge.exchange(1);
    std.debug.print("phase 1 ok: A-B relay (both directions) and A-C direct active\n", .{});

    // Leave a second inbound connection queued on B. No stale handle may
    // appear after registration is restored, even if it held application data.
    var queued = try nodes[A].ep.connect(nodes[B].ep.peerId(), alpn);
    defer queued.close();
    var old_stream = try queued.openStream();
    defer old_stream.close();
    try old_stream.writeAll("old bytes must not be replayed");
    const queue_deadline = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (nodes[B].ep.budgetSnapshot().active_streams < 3) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= queue_deadline) return error.QueueNotReady;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    const before = nodes[B].admissions.load(.acquire);

    // Signal Go harness to stop the standalone relay CLI.
    try std.Io.File.stdout().writeStreamingAll(io, "!");

    // While relay is down: original A-B streams must report ConnectionLost,
    // A-C direct stream must stay continuous, and relay status leaves .online.
    try initial_edges[0].expectLost();
    try initial_edges[1].expectLost();
    try initial_edges[2].exchange(2);
    try waitOfflineOrRetrying(io, &nodes, 2500);
    std.debug.print("relay stopped: A-B ConnectionLost, A-C direct stream uninterrupted\n", .{});

    // Ask Go harness to restart the standalone relay CLI on the same address.
    try std.Io.File.stdout().writeStreamingAll(io, "R");
    try readControlByte(io, 'R', 10000);

    // Wake retry backoff on all endpoints and wait for generation == 2 online.
    for (&nodes) |*node| node.ep.networkChanged();
    try waitReconnected(io, &nodes, 2, 10000);

    // Original A-B handles must stay permanently terminated; A-C stays continuous.
    try initial_edges[0].expectStillTerminal();
    try initial_edges[1].expectStillTerminal();
    try initial_edges[2].exchange(3);

    if (!queued.isClosed()) return error.StaleConnection;
    if (nodes[B].ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 50 })) |unexpected| {
        var stale = unexpected;
        stale.close();
        return error.StaleAccept;
    } else |err| if (err != error.DeadlineExceeded) return err;

    // Re-dial A-B in both directions on the exact same Endpoint instances.
    var recovered_edges = [_]Edge{
        .{ .from = A, .to = B },
        .{ .from = B, .to = A },
    };
    defer for (&recovered_edges) |*edge| edge.close();

    try dialAndAcceptPairs(io, &nodes, &recovered_edges);
    if (nodes[B].admissions.load(.acquire) != before + 1) return error.MissingFreshAdmission;
    try recovered_edges[0].exchange(4);
    try recovered_edges[1].exchange(5);
    try initial_edges[2].exchange(6);
    std.debug.print("relay restarted (generation=2): fresh A-B handshakes ok, old handles terminal, A-C continuous\n", .{});

    // Stop again without restarting. B shuts down during backoff, while
    // A exhausts its retry limit without disturbing the A-C direct path.
    try std.Io.File.stdout().writeStreamingAll(io, "!");
    try recovered_edges[0].expectLost();
    const start = std.Io.Clock.awake.now(io).nanoseconds;
    nodes[B].ep.shutdown();
    if (std.Io.Clock.awake.now(io).nanoseconds - start > std.time.ns_per_s) return error.SlowShutdown;
    const snap = nodes[B].ep.budgetSnapshot();
    if (snap.active_workers != 0 or snap.active_timers != 0) return error.ResourceLeak;
    const until = start + 5 * std.time.ns_per_s;
    while (true) {
        const st = nodes[A].ep.relayStatus() orelse return error.MissingRelayStatus;
        if (st.phase == .offline) {
            if (st.generation != 2 or st.attempts != max_attempts or st.last_error == null) return error.UnexpectedRetryCount;
            break;
        }
        if (std.Io.Clock.awake.now(io).nanoseconds >= until) return error.RetryLimitIgnored;
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    try initial_edges[2].exchange(7);
    std.debug.print("second outage: shutdown joined workers, retry cap reached, direct stream intact\n", .{});
}
