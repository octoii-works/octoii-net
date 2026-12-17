// Loopback fault injection only. The gate never sees a QUIC or probe secret.
const std = @import("std");
const net = @import("octoii_net");
const Address = std.Io.net.IpAddress;
const Mode = enum(u8) { corrupt, asymmetric, forward, drop };
const Gate = struct {
    socket: std.Io.net.Socket,
    client: Address,
    server: Address,
    mode: std.atomic.Value(Mode) = .init(.corrupt),
    corrupted: std.atomic.Value(u32) = .init(0),
    data: std.atomic.Value(u32) = .init(0),

    fn run(self: *Gate, io: std.Io) void {
        var buf: [2048]u8 = undefined;
        while (true) {
            const msg = self.socket.receiveTimeout(io, &buf, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(25) } }) catch |err| switch (err) {
                error.Timeout => continue,
                else => return,
            };
            const dst = if (msg.from.eql(&self.client)) self.server else if (msg.from.eql(&self.server)) self.client else continue;
            const mode = self.mode.load(.acquire);
            if (mode == .drop) continue;
            if (msg.data.len == 1200 and std.mem.eql(u8, msg.data[4..8], &.{ 0x21, 0x12, 0xa4, 0x42 })) {
                if (msg.data[0] == 1 and (mode == .corrupt or (mode == .asymmetric and dst.eql(&self.client)))) {
                    msg.data[msg.data.len - 1] ^= 1;
                    _ = self.corrupted.fetchAdd(1, .monotonic);
                }
            } else {
                _ = self.data.fetchAdd(1, .monotonic);
            }
            self.socket.send(io, &dst, msg.data) catch return;
        }
    }
};

fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
    const id: *const net.PeerId = @ptrCast(ctx.?);
    return if (peer.eql(id.*)) .admit else .deny;
}

fn waitPath(io: std.Io, a: *net.Connection, b: *net.Connection, kind: net.PathKind, count: u64) !void {
    const until = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
    while (std.Io.Clock.awake.now(io).nanoseconds < until) {
        const x = a.pathStatus() orelse return error.PrematureLoss;
        const y = b.pathStatus() orelse return error.PrematureLoss;
        if (x.active == kind and y.active == kind and x.switches == count and y.switches == count) {
            if (kind == .direct and (x.last_direct_rtt_ns == null or y.last_direct_rtt_ns == null)) return error.NoMeasurement;
            std.debug.print("both endpoints on {s}, switches={d}, reason={s}\n", .{ @tagName(kind), count, @tagName(x.reason) });
            return;
        }
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.SwitchTimeout;
}

fn verify(s: *net.Stream, expected: []const u8) !void {
    var data: [1024]u8 = undefined;
    var read: usize = 0;
    while (read < expected.len) {
        const n = try s.readWithOptions(data[0..@min(data.len, expected.len - read)], .{ .timeout_ms = 4000 });
        if (n == 0 or !std.mem.eql(u8, data[0..n], expected[read..][0..n])) return error.OffsetMismatch;
        read += n;
    }
}

fn exchange(a: *net.Stream, b: *net.Stream, step: u8) !void {
    var data: [8192]u8 = undefined;
    for (&data, 0..) |*byte, i| byte.* = @truncate(i + step);
    try a.writeAllWithOptions(&data, .{ .timeout_ms = 4000 });
    try verify(b, &data);
    for (&data) |*byte| byte.* ^= 0xaa;
    try b.writeAllWithOptions(&data, .{ .timeout_ms = 4000 });
    try verify(a, &data);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const cfg = net.RelayConfig{ .address = .{ .ip4 = .loopback(try std.fmt.parseInt(u16, args[1], 10)) }, .server_name = "localhost", .ca_file = args[2] };
    var a = try net.Endpoint.init(.{ .identity = try net.Identity.fromSeed(@splat(0x41)), .listen_address = .{ .ip4 = .loopback(0) } });
    defer a.deinit();
    var b = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{ .identity = try net.Identity.fromSeed(@splat(0x42)), .listen_address = .{ .ip4 = .loopback(0) } });
    defer b.deinit();
    var gate = Gate{
        .socket = try (Address{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp }),
        .client = .{ .ip4 = .loopback((try a.prepareOutbound(.ip4)).getPort()) },
        .server = b.listenAddress().?,
    };
    defer gate.socket.close(io);
    var group: std.Io.Group = .init;
    defer group.cancel(io);
    try group.concurrent(io, Gate.run, .{ &gate, io });

    const ip = gate.socket.address;
    var expected = a.peerId();
    const alpn = "auto/v1";
    try b.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &expected });
    const policy = net.AutoPathConfig{ .interval_ms = 120, .timeout_ms = 90, .min_dwell_ms = 600, .promote_after = 2, .fail_after = 2 };
    try b.attachRelay(cfg, .{ .role = .listener, .logical = ip, .remote = a.peerId(), .automatic = policy });
    // Exercise multi-peer and compatibility bindings on opposite ends.
    // The second route stays manual and has no authenticated connection.
    try a.attachRelayPeers(cfg, &.{
        .{ .remote = b.peerId(), .listen_address = ip, .dial_address = .{ .ip4 = .loopback(1) }, .automatic = policy },
        .{ .remote = .{ .bytes = @splat(0x52) }, .listen_address = .{ .ip4 = .loopback(2) }, .dial_address = .{ .ip4 = .loopback(3) } },
    });
    try a.enrollPeer(b.peerId(), &.{.{ .address = ip }});
    var out = try a.connect(b.peerId(), alpn);
    defer out.close();
    var incoming = try b.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3500 });
    defer incoming.close();
    var tx = try out.openStream();
    defer tx.close();
    try tx.writeAll("hello");
    var rx = try incoming.acceptStreamWithOptions(.{ .timeout_ms = 3500 });
    defer rx.close();
    try verify(&rx, "hello");

    const corrupt_deadline = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (gate.corrupted.load(.acquire) < 4 and std.Io.Clock.awake.now(io).nanoseconds < corrupt_deadline) {
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    if (gate.corrupted.load(.acquire) < 4 or gate.data.load(.acquire) != 0) return error.InvalidProbeHandling;
    try waitPath(io, &out, &incoming, .relay, 0);
    try exchange(&tx, &rx, 1);
    // Let the listener validate UDP first. The dialer's replies are
    // still being corrupted, so it must continue sending via WSS.
    gate.mode.store(.asymmetric, .release);
    const asymmetric_deadline = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
    while ((incoming.pathStatus() orelse return error.PrematureLoss).active != .direct) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= asymmetric_deadline) return error.AsymmetricTimeout;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    if ((out.pathStatus() orelse return error.PrematureLoss).active != .relay) return error.FalsePromotion;
    try exchange(&tx, &rx, 77);
    std.debug.print("asymmetric validation: client via relay, listener via UDP\n", .{});
    gate.mode.store(.forward, .release);
    try waitPath(io, &out, &incoming, .direct, 1);
    try exchange(&tx, &rx, 2);
    if (gate.data.load(.acquire) == 0) return error.NoDirectData;

    gate.mode.store(.drop, .release);
    // Queue bytes during the outage. The application never retries them.
    try tx.writeAll("across-loss");
    try waitPath(io, &out, &incoming, .relay, 2);
    try verify(&rx, "across-loss");
    try exchange(&tx, &rx, 3);
    gate.mode.store(.forward, .release);
    try waitPath(io, &out, &incoming, .direct, 3);
    try exchange(&tx, &rx, 4);

    // Move the physical path to a second socket while the QUIC tuple stays
    // stable. Probes must validate the replacement before it carries data.
    var moved = Gate{
        .socket = try (Address{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp }),
        .client = gate.client,
        .server = gate.server,
    };
    defer moved.socket.close(io);
    var moved_group: std.Io.Group = .init;
    defer moved_group.cancel(io);
    try moved_group.concurrent(io, Gate.run, .{ &moved, io });
    if (a.updateDirectAddress(b.peerId(), .dialer, .{ .ip4 = .loopback(2) })) return error.CollisionAccepted else |err| if (err != error.InvalidRoute) return err;
    gate.mode.store(.drop, .release);
    a.networkChanged();
    b.networkChanged();
    try a.updateDirectAddress(b.peerId(), .dialer, moved.socket.address);
    try b.updateDirectAddress(a.peerId(), .listener, moved.socket.address);
    try waitPath(io, &out, &incoming, .relay, 4);
    try exchange(&tx, &rx, 6);
    if (moved.data.load(.acquire) != 0) return error.UnverifiedRouteUsed;
    moved.mode.store(.forward, .release);
    try waitPath(io, &out, &incoming, .direct, 5);
    try exchange(&tx, &rx, 7);
    if (moved.data.load(.acquire) == 0) return error.NoDirectData;
    if (a.relayStatus().?.generation != 1 or b.relayStatus().?.generation != 1) return error.UnnecessaryReconnect;
    std.debug.print("new UDP port validated; original bidirectional stream intact\n", .{});

    try std.Io.File.stdout().writeStreamingAll(io, "!");
    const until = std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s;
    while (a.budgetSnapshot().active_workers > 2 or b.budgetSnapshot().active_workers > 1) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= until) return error.RelayStillRunning;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try exchange(&tx, &rx, 5);
    moved.mode.store(.drop, .release);
    var byte: [1]u8 = undefined;
    if (tx.readWithOptions(&byte, .{ .timeout_ms = 3000 })) |_| return error.MissingLoss else |err| if (err != error.ConnectionLost) return err;
    if (a.budgetSnapshot().active_timers != 0) return error.LeakedTimer;
    std.debug.print("direct survived relay shutdown; losing both paths returned ConnectionLost\n", .{});
}
