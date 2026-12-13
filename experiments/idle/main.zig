// Each process owns its endpoint(s). Only the dialer's resources are sampled.
const std = @import("std");
const net = @import("octoii_net");
extern fn portExchange(local: u16) u16;
extern fn sample(client: c_int, workers: u32, tracked: usize) c_int;
extern fn nowNs() u64;
extern fn report(control_p99: u64, cancel_max: u64) void;
const protocol = "idle/v1";
const timeout = net.IoOptions{ .timeout_ms = 3000 };

fn allow(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
    return .admit;
}

export fn bench(client: c_int, count: u32, distinct: c_int) c_int {
    run(client != 0, count, distinct != 0) catch |err| {
        std.debug.print("bench: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn run(client: bool, count: usize, distinct: bool) !void {
    var nodes: [64]net.Endpoint = @splat(.{ .state = null });
    defer for (&nodes) |*node| node.deinit();
    var connections: [64]net.Connection = @splat(.{ .state = null });
    defer for (&connections) |*conn| conn.close();
    const peers = if (distinct) @max(1, count) else 1;
    const limits = net.Limits{ .max_connections_per_peer = 64 };
    if (client) nodes[0] = try net.Endpoint.init(.{ .limits = limits, .require_hybrid_kex = true });
    for (0..peers) |i| {
        const id = try net.Identity.fromSeed(@splat(@intCast(i + 1)));
        if (!client) {
            nodes[i] = try net.Endpoint.init(.{ .identity = id, .listen_address = .{ .ip4 = .loopback(0) }, .limits = limits, .require_hybrid_kex = true });
            try nodes[i].registerProtocol(protocol, .{ .admission_fn = allow });
        }
        const port = portExchange(if (client) 0 else nodes[i].listenAddress().?.getPort());
        if (client) try nodes[0].enrollPeer(id.peerId(), &.{.{ .address = .{ .ip4 = .loopback(port) } }});
    }
    for (connections[0..count], 0..) |*conn, i| {
        const index = if (distinct) i else 0;
        const id = try net.Identity.fromSeed(@splat(@intCast(index + 1)));
        conn.* = if (client) try nodes[0].connect(id.peerId(), protocol) else try nodes[index].acceptConnectionWithOptions(protocol, timeout);
    }
    const snap = nodes[0].budgetSnapshot();
    if (snap.active_connections != count and client) return error.MissingConnection;
    if (sample(@intFromBool(client), snap.active_workers, snap.tracked_memory_bytes) != 0) return error.SampleFailed;
    if (count == 0) return;
    var stream = if (client) try connections[0].openStream() else try connections[0].acceptStreamWithOptions(timeout);
    defer stream.close();
    var times: [110]u64 = undefined;
    for (&times, 0..) |*elapsed, i| {
        const msg = [1]u8{@intCast(i)};
        var buf: [1]u8 = undefined;
        const start = nowNs();
        if (client) try stream.writeAllWithOptions(&msg, timeout);
        if (try stream.readWithOptions(&buf, timeout) != 1 or buf[0] != msg[0]) return error.WrongData;
        if (!client) try stream.writeAllWithOptions(&buf, timeout);
        elapsed.* = nowNs() - start;
    }
    if (client) {
        var runtime = std.Io.Threaded.init(std.heap.page_allocator, .{});
        defer runtime.deinit();
        const io = runtime.io();
        var worst: u64 = 0;
        for (0..20) |_| {
            var token = net.CancelToken{};
            var start: u64 = 0;
            var f = try io.concurrent(struct {
                fn cancel(t: *net.CancelToken, s: *u64, r: std.Io) void {
                    r.sleep(.fromMilliseconds(2), .awake) catch return;
                    s.* = nowNs();
                    t.cancel();
                }
            }.cancel, .{ &token, &start, io });
            var b: [1]u8 = undefined;
            const result = stream.readWithOptions(&b, .{ .timeout_ms = 1000, .cancel = &token });
            const end = nowNs();
            f.await(io);
            if (result) |_| return error.UnexpectedData else |err| if (err != error.Canceled) return err;
            worst = @max(worst, end - start);
        }
        std.mem.sort(u64, times[10..], {}, std.sort.asc(u64));
        report(times[108], worst);
    }
    _ = portExchange(if (client) 1 else 0);
}
