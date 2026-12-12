// Two SDK endpoints, separate process from the Go relay. Only public API calls.
const std = @import("std");
const net = @import("octoii_net");

fn admit(ctx: ?*anyopaque, peer: net.PeerId, _: []const u8) net.AdmissionDecision {
    const expected: *const net.PeerId = @ptrCast(ctx.?);
    return if (expected.eql(peer)) .admit else .deny;
}

fn receive(stream: *net.Stream, expected: []const u8) !void {
    var buf: [4096]u8 = undefined;
    var offset: usize = 0;
    while (offset < expected.len) {
        const n = try stream.readWithOptions(buf[0..@min(buf.len, expected.len - offset)], .{ .timeout_ms = 3000 });
        if (n == 0 or !std.mem.eql(u8, buf[0..n], expected[offset..][0..n])) return error.BadOffset;
        offset += n;
    }
}

fn initEndpoint(io: std.Io, borrowed: bool, cfg: net.Config) !net.Endpoint {
    if (borrowed) return net.Endpoint.initWithRuntime(.{ .allocator = std.heap.page_allocator, .io = io }, cfg);
    return net.Endpoint.init(cfg);
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(try std.fmt.parseInt(u16, args[1], 10)) },
        .server_name = "localhost",
        .ca_file = args[2],
    };
    try exercise(init.io, cfg, true, true);
    try exercise(init.io, cfg, true, false);
    try exercise(init.io, cfg, false, false);
}

fn exercise(io: std.Io, cfg: net.RelayConfig, borrowed: bool, relay_only: bool) !void {
    const seed: u8 = if (relay_only) 0x45 else if (borrowed) 0x43 else 0x41;
    const client_id = try net.Identity.fromSeed(@splat(seed));
    const server_id = try net.Identity.fromSeed(@splat(seed + 1));
    var expected = client_id.peerId();
    const alpn = "switch/v1";
    var server = try initEndpoint(io, borrowed, .{ .identity = server_id, .listen_address = .{ .ip4 = .loopback(0) } });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &expected });
    var client = try initEndpoint(io, borrowed, .{ .identity = client_id });
    defer client.deinit();
    // These logical ports have no SDK listener. An accidental direct send
    // cannot reach the other endpoint during this run.
    const server_addr: std.Io.net.IpAddress = if (relay_only) .{ .ip4 = .loopback(1) } else server.listenAddress().?;
    const client_port = (try client.prepareOutbound(.ip4)).getPort();
    const client_addr = std.Io.net.IpAddress{ .ip4 = .loopback(if (relay_only) 2 else client_port) };
    const initial: net.PathKind = if (borrowed and !relay_only) .direct else .relay;
    const server_binding = net.RelayBinding{ .remote = client_id.peerId(), .logical = client_addr, .role = .listener, .initial = initial };
    const client_binding = net.RelayBinding{ .remote = server_id.peerId(), .logical = server_addr, .role = .dialer, .initial = initial };
    var wrong_name = cfg;
    wrong_name.server_name = "not-the-relay.invalid";
    if (server.attachRelay(wrong_name, server_binding)) return error.UnverifiedHost else |err| if (err != error.TlsHandshakeFailed) return err;
    if (borrowed) {
        var denied = try initEndpoint(io, true, .{ .identity = try net.Identity.fromSeed(@splat(0x55)) });
        defer denied.deinit();
        if (denied.attachRelay(cfg, client_binding)) return error.UnlistedKeyAccepted else |err| if (err != error.Unauthorized) return err;
    }
    try server.attachRelay(cfg, server_binding);
    try client.attachRelay(cfg, client_binding);
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server_addr }});
    // An alternate IP family must never bypass the dedicated relay binding.
    if (client.connectWithOptions(server_id.peerId(), alpn, .{ .candidates = &.{.{ .address = .{ .ip6 = .loopback(1) } }} })) |_| {
        return error.UnexpectedConnection;
    } else |err| if (err != error.NoRoute) return err;
    var out = try client.connect(server_id.peerId(), alpn);
    defer out.close();
    var incoming = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer incoming.close();
    var tx = try out.openStream();
    defer tx.close();
    var rx: ?net.Stream = null;
    defer if (rx) |*s| s.close();
    const phases: usize = if (relay_only) 1 else 3;
    for (0..phases) |phase| {
        for (0..16) |chunk| {
            var bytes: [4096]u8 = undefined;
            for (&bytes, 0..) |*b, i| b.* = @truncate(phase * 53 + chunk * 7 + i);
            const marker = "octoii-probe-private-application-bytes";
            @memcpy(bytes[0..marker.len], marker);
            try tx.writeAllWithOptions(&bytes, .{ .timeout_ms = 3000 });
            if (rx == null) rx = try incoming.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
            try receive(&rx.?, &bytes);
            for (&bytes) |*b| b.* ^= 0xa5;
            try rx.?.writeAllWithOptions(&bytes, .{ .timeout_ms = 3000 });
            try receive(&tx, &bytes);
        }
        std.debug.print("borrowed={} relay_only={} path={s}: verified 64 KiB each way\n", .{ borrowed, relay_only, @tagName(if (phase == 1) alternate(initial) else initial) });
        if (phase + 1 < phases) {
            const next = if (phase == 0) alternate(initial) else initial;
            try server.selectPath(next);
            try client.selectPath(next);
        }
    }
    try tx.finishWrite();
    try rx.?.finishWrite();
    for ([_]*net.Stream{ &tx, &rx.? }) |s| {
        var last: [1]u8 = undefined;
        if (try s.readWithOptions(&last, .{ .timeout_ms = 3000 }) != 0) return error.ExtraBytes;
    }
    if (!borrowed) {
        var pending = try out.openStream();
        defer pending.close();
        try pending.writeAll("wait");
        var remote = try incoming.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer remote.close();
        try receive(&remote, "wait");
        // The test driver stops the real relay with a read still outstanding.
        try std.Io.File.stdout().writeStreamingAll(io, "!");
        var buf: [1]u8 = undefined;
        if (pending.readWithOptions(&buf, .{ .timeout_ms = 3000 })) |_| return error.MissingLoss else |err| {
            if (err != error.ConnectionLost) return err;
        }
        if (!out.isClosed()) return error.StaleConnection;
        if (client.selectPath(.relay)) return error.DeadRelaySelected else |err| {
            if (err != error.ConnectionLost) return err;
        }
        std.debug.print("relay shutdown: blocked read returned ConnectionLost\n", .{});
    }
}

fn alternate(kind: net.PathKind) net.PathKind {
    return if (kind == .relay) .direct else .relay;
}
