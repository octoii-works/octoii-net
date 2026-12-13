// External consumer. Use only public SDK calls and a separately started relay.
const std = @import("std");
const net = @import("octoii_net");
const alpn = "ice-consumer/v1";
const timeout = net.IoOptions{ .timeout_ms = 4000 };
const ice = net.IceConfig{ .checks = .{ .interval_ms = 120, .timeout_ms = 90, .min_dwell_ms = 600, .promote_after = 2 } };

fn admit(ctx: ?*anyopaque, id: net.PeerId, _: []const u8) net.AdmissionDecision {
    const expected: *const net.PeerId = @ptrCast(ctx.?);
    return if (expected.eql(id)) .admit else .deny;
}

fn blocked(conn: *net.Connection, stream: *net.Stream, token: *net.CancelToken) !void {
    try conn.negotiateIce(stream, .{ .timeout_ms = 4000, .cancel = token });
}

fn respond(conn: *net.Connection) !void {
    var control = try conn.acceptStreamWithOptions(timeout);
    defer control.close();
    try conn.negotiateIce(&control, timeout);
}

fn negotiate(io: std.Io, out: *net.Connection, incoming: *net.Connection) !void {
    var answer = try io.concurrent(respond, .{incoming});
    defer _ = answer.cancel(io) catch {};
    var control = try out.openStream();
    defer control.close();
    try out.negotiateIce(&control, timeout);
    try answer.await(io);
}

fn checkPath(io: std.Io, conn: *net.Connection, kind: net.PathKind, switches: u64) !void {
    for (0..500) |_| {
        const status = conn.pathStatus() orelse return error.Lost;
        if (status.active == kind and status.switches == switches) return;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.PathTimeout;
}

fn read(s: *net.Stream, bytes: []const u8) !void {
    var buf: [256]u8 = undefined;
    var pos: usize = 0;
    while (pos < bytes.len) {
        const n = try s.readWithOptions(buf[0..@min(buf.len, bytes.len - pos)], timeout);
        if (n == 0 or !std.mem.eql(u8, buf[0..n], bytes[pos..][0..n])) return error.DataMismatch;
        pos += n;
    }
}

const Scenario = enum { normal, revoke, shutdown, budget };

pub fn main(init: std.process.Init) !void {
    const scenario = std.meta.stringToEnum(Scenario, init.environ_map.get("OCTOII_ICE_CASE") orelse "normal") orelse return error.BadCase;
    const io = init.io;
    const trap = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap.close(io);
    try exercise(init, scenario, trap.address);
    var packet: [2048]u8 = undefined;
    if (trap.receiveTimeout(io, &packet, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(50) } })) |_| return error.LogicalUdpLeak else |err| if (err != error.Timeout) return err;

    try std.Io.File.stdout().writeStreamingAll(init.io, "!");
}

fn exercise(init: std.process.Init, scenario: Scenario, logical: std.Io.net.IpAddress) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const cfg = net.RelayConfig{ .address = .{ .ip4 = .loopback(try std.fmt.parseInt(u16, args[1], 10)) }, .server_name = "localhost", .ca_file = args[2] };
    var limits = net.Limits{};
    if (scenario == .budget) limits.max_tracked_memory = 256 * 1024;
    const config = net.Config{ .identity = try net.Identity.fromSeed(@splat(0x41)), .require_hybrid_kex = true, .limits = limits };
    var client = if (scenario == .shutdown)
        try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, config)
    else
        try net.Endpoint.init(config);
    defer client.deinit();
    var expected = client.peerId();
    var server = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = try net.Identity.fromSeed(@splat(0x42)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .require_hybrid_kex = true,
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &expected });
    try server.attachRelay(cfg, .{ .remote = expected, .logical = logical, .role = .listener, .ice = ice });
    const peer = server.peerId();
    var binding = net.RelayBinding{ .remote = peer, .logical = logical, .role = .dialer, .ice = ice };
    binding.automatic = .{};
    if (client.attachRelay(cfg, binding)) return error.MixedPolicy else |err| if (err != error.InvalidRoute) return err;
    binding.automatic = null;
    try client.attachRelay(cfg, binding);
    try client.enrollPeer(peer, &.{.{ .address = logical }});
    if (client.selectPath(.direct)) return error.ManualBypass else |err| if (err != error.InvalidRoute) return err;
    var out = try client.connect(peer, alpn);
    defer out.close();
    var incoming = try server.acceptConnectionWithOptions(alpn, timeout);
    defer incoming.close();
    if (client.connect(peer, alpn)) |_| return error.ConcurrentBinding else |err| if (err != error.ResourceExhausted) return err;
    var tx = try out.openStream();
    defer tx.close();
    try tx.writeAllWithOptions("before", timeout);
    var rx = try incoming.acceptStreamWithOptions(timeout);
    defer rx.close();
    try read(&rx, "before");
    if (out.negotiateIce(&rx, timeout)) return error.Crossed else |err| if (err != error.WrongConnection) return err;
    if (scenario == .budget) {
        for (0..3) |_| {
            var control = try out.openStream();
            defer control.close();
            const before = client.budgetSnapshot();
            if (out.negotiateIce(&control, timeout)) return error.UnexpectedSuccess else |err| if (err != error.ResourceExhausted) return err;
            const after = client.budgetSnapshot();
            if (before.tracked_memory_bytes != after.tracked_memory_bytes or after.active_timers != 0) return error.BudgetLeak;
            // No ICE request may be emitted before the memory reservation.
            try control.finishWrite();
            var empty = try incoming.acceptStreamWithOptions(timeout);
            defer empty.close();
            var one: [1]u8 = undefined;
            if (try empty.readWithOptions(&one, timeout) != 0) return error.SignaledWithoutBudget;
            try tx.writeAllWithOptions("after exhaustion", timeout);
            try read(&rx, "after exhaustion");
            try checkPath(io, &out, .relay, 0);
        }
        std.debug.print("ICE memory limit: three refusals, relay stream intact\n", .{});
        return;
    }
    for (0..2) |index| {
        var token = net.CancelToken{};
        var pending = try out.openStream();
        defer pending.close();
        const before = client.budgetSnapshot();
        var attempt = try io.concurrent(blocked, .{ &out, &pending, &token });
        defer _ = attempt.cancel(io) catch {};
        var other = try incoming.acceptStreamWithOptions(timeout);
        defer other.close();
        try read(&other, "\x01\x01\x00\x00");
        // Wait for the actual charged agent, not merely a request in flight.
        for (0..500) |_| {
            if (client.budgetSnapshot().tracked_memory_bytes >= before.tracked_memory_bytes + 65536) break;
            try io.sleep(.fromMilliseconds(2), .awake);
        } else return error.NoAgent;
        if (out.negotiateIce(&tx, timeout)) return error.ConcurrentAttempt else |err| if (err != error.AttemptInProgress) return err;
        if (index == 1) try other.writeAllWithOptions("\x01\x04", timeout);
        const start = std.Io.Clock.awake.now(io);
        const expected_error: anyerror = switch (scenario) {
            .normal => if (index == 0) blk: {
                token.cancel();
                break :blk error.Canceled;
            } else blk: {
                client.networkChanged();
                break :blk error.NetworkChanged;
            },
            .revoke => blk: {
                client.revokePeer(peer);
                break :blk error.PeerRevoked;
            },
            .shutdown => blk: {
                var concurrent = try io.concurrent(net.Endpoint.shutdown, .{&client});
                client.shutdown();
                concurrent.await(io);
                break :blk error.EndpointClosed;
            },
            .budget => unreachable,
        };
        if (attempt.await(io)) return error.UnexpectedSuccess else |err| if (err != expected_error) return err;
        if (std.Io.Clock.awake.now(io).nanoseconds - start.nanoseconds > std.time.ns_per_s) return error.SlowCleanup;
        const after = client.budgetSnapshot();
        if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) return error.BudgetLeak;
        std.debug.print("ICE blocked attempt: {s}, agent and timer released\n", .{@errorName(expected_error)});
        if (scenario != .normal) {
            if (!out.isClosed() or after.active_connections != 0) return error.LiveAfterClose;
            return;
        }
        if (index == 1) {
            // Complete a fragmented decline after invalidation. It belongs
            // to the old stream and cannot terminate the fresh negotiation.
            try other.writeAllWithOptions("\x00\x00", timeout);
            try other.finishWrite();
        }
        try tx.writeAllWithOptions("after interruption", timeout);
        try read(&rx, "after interruption");
    }
    for (0..2) |round| {
        const changes: u64 = round * 2;
        for ([_]*net.Connection{ &out, &incoming }) |conn| try checkPath(io, conn, .relay, changes);
        try rx.writeAllWithOptions("relay", timeout);
        try read(&tx, "relay");
        try negotiate(io, &out, &incoming);
        for ([_]*net.Connection{ &out, &incoming }) |conn| try checkPath(io, conn, .direct, changes + 1);
        if (client.updateDirectAddress(peer, .dialer, logical)) return error.AddressBypass else |err| if (err != error.InvalidRoute) return err;
        const payload: [16384]u8 = @splat(@intCast(round + 1));
        try tx.writeAllWithOptions(&payload, timeout);
        try read(&rx, &payload);
        try rx.writeAllWithOptions("ack", timeout);
        try read(&tx, "ack");
        if (round == 0) {
            // Change paths before reading the outstanding bytes. A new
            // carrier has its own queue, but stream offsets must survive.
            try tx.writeAllWithOptions(&payload, timeout);
            client.networkChanged();
            server.networkChanged();
            try read(&rx, &payload);
        }
    }
    client.revokePeer(peer);
    if (!out.isClosed()) return error.RevocationFailed;
    std.debug.print("public ICE: relay, direct, network change, relay, fresh ICE, revocation\n", .{});
}
