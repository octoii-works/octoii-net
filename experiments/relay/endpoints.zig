// Switch a dedicated pair of loopback endpoints at known stream offsets.
// This test-only hook runs with exclusive ownership of both endpoint lifetimes.
const std = @import("std");
const net = @import("octoii_net");

fn admit(ctx: ?*anyopaque, peer: net.PeerId, _: []const u8) net.AdmissionDecision {
    const expected: *const net.PeerId = @ptrCast(ctx.?);
    return if (expected.eql(peer)) .admit else .deny;
}

fn readControl(io: std.Io, bytes: []u8) !void {
    var n: usize = 0;
    while (n < bytes.len) {
        const got = try std.Io.File.stdin().readStreaming(io, &.{bytes[n..]});
        if (got == 0) return error.MissingControl;
        n += got;
    }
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

fn select(engine: anytype, io: std.Io, peer: std.Io.net.IpAddress, bridge: std.Io.net.IpAddress, relay: bool) void {
    engine.mutex.lockUncancelable(io);
    defer engine.mutex.unlock(io);
    engine.port.route = .{ .logical = peer, .bridge = bridge, .active = if (relay) .relay else .direct };
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const client_id = try net.Identity.fromSeed(@splat(0x41));
    const server_id = try net.Identity.fromSeed(@splat(0x42));
    var expected = client_id.peerId();
    const alpn = "switch/v1";
    var server = try net.Endpoint.init(.{ .identity = server_id, .listen_address = .{ .ip4 = .loopback(0) } });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &expected });
    var client = try net.Endpoint.init(.{ .identity = client_id });
    defer client.deinit();
    const server_addr = server.listenAddress().?;
    const client_port = (try client.prepareOutbound(.ip4)).getPort();
    const client_addr = std.Io.net.IpAddress{ .ip4 = .loopback(client_port) };
    var ports: [4]u8 = undefined;
    std.mem.writeInt(u16, ports[0..2], client_port, .big);
    std.mem.writeInt(u16, ports[2..4], server_addr.getPort(), .big);
    try std.Io.File.stdout().writeStreamingAll(io, &ports);
    var control: [3]u8 = undefined;
    try readControl(io, &control);
    const bridge = std.Io.net.IpAddress{ .ip4 = .loopback(std.mem.readInt(u16, control[0..2], .big)) };
    var relay = control[2] != 0;
    const c = client.state.?;
    const srv = server.state.?;
    select(c.client_v4.?, c.io, server_addr, bridge, relay);
    select(srv.listener.?, srv.io, client_addr, bridge, relay);
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server_addr }});
    var out = try client.connect(server_id.peerId(), alpn);
    defer out.close();
    var incoming = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer incoming.close();
    var tx = try out.openStream();
    defer tx.close();
    var rx: ?net.Stream = null;
    defer if (rx) |*s| s.close();
    for (0..3) |phase| {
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
        if (phase < 2) {
            try std.Io.File.stdout().writeStreamingAll(io, "!");
            var reply: [1]u8 = undefined;
            try readControl(io, &reply);
            relay = !relay;
            if (reply[0] != @intFromBool(relay)) return error.BadControl;
            select(c.client_v4.?, c.io, server_addr, bridge, relay);
            select(srv.listener.?, srv.io, client_addr, bridge, relay);
        }
    }
    try tx.finishWrite();
    try rx.?.finishWrite();
    for ([_]*net.Stream{ &tx, &rx.? }) |s| {
        var last: [1]u8 = undefined;
        if (try s.readWithOptions(&last, .{ .timeout_ms = 3000 }) != 0) return error.ExtraBytes;
    }
}
