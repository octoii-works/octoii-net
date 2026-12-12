// Link the same endpoint operations into the iOS size probe and macOS load probe.
const std = @import("std");
const net = @import("octoii_net");

fn admit(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
    return .admit;
}

export fn probe() c_int {
    run() catch |err| {
        std.debug.print("probe failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn run() !void {
    const id = try net.Identity.fromSeed(@splat(1));
    var server = try net.Endpoint.init(.{
        .identity = id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_connections_per_peer = 16 },
    });
    defer server.deinit();
    try server.registerProtocol("probe/v1", .{ .admission_fn = admit });
    var client = try net.Endpoint.init(.{
        .identity = try net.Identity.fromSeed(@splat(2)),
        .limits = .{ .max_connections_per_peer = 16 },
    });
    defer client.deinit();
    try client.enrollPeer(id.peerId(), &.{.{ .address = server.listenAddress().? }});
    var outbound: [16]net.Connection = @splat(.{ .state = null });
    defer for (&outbound) |*conn| conn.close();
    var inbound: [16]net.Connection = @splat(.{ .state = null });
    defer for (&inbound) |*conn| conn.close();
    for (&outbound, &inbound, 1..) |*out, *inc, count| {
        out.* = try client.connect(id.peerId(), "probe/v1");
        inc.* = try server.acceptConnectionWithOptions("probe/v1", .{ .timeout_ms = 3000 });
        var tx = try out.openStream();
        defer tx.close();
        try tx.writeAll("x");
        var rx = try inc.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer rx.close();
        var buf: [1]u8 = undefined;
        if (try rx.readWithOptions(&buf, .{ .timeout_ms = 3000 }) != 1 or buf[0] != 'x') return error.BadData;
        const a = client.budgetSnapshot();
        const b = server.budgetSnapshot();
        if (a.active_connections != count or b.active_connections != count) return error.MissingConnection;
        if (a.active_workers != 1 or b.active_workers != 1) return error.UnexpectedWorkerCount;
        std.debug.print("connections={d} workers(client/server)={d}/{d} tracked(bytes)={d}/{d}\n", .{ count, a.active_workers, b.active_workers, a.tracked_memory_bytes, b.tracked_memory_bytes });
    }
}
