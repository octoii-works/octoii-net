// Isolated OpenSSL feasibility probe. One enrolled server, one client identity.
const std = @import("std");
const net = @import("octoii_net");
const ssl = net.openssl;
const c = ssl.c;

fn admit(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
    return .admit;
}

test "one UDP socket and one client pump for four outbound QUIC connections" {
    const io = std.testing.io;
    const id = try net.Identity.fromSeed(@splat(3));
    var server = try net.Endpoint.init(.{ .identity = id, .listen_address = .{ .ip4 = .loopback(0) } });
    defer server.deinit();
    try server.registerProtocol("share/v1", .{ .admission_fn = admit });
    const remote = server.listenAddress().?;
    const addr = try ssl.ipAddressToBioAddr(remote);
    defer c.BIO_ADDR_free(addr);
    const local = std.Io.net.IpAddress{ .ip4 = .loopback(0) };
    const sock = try local.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sock.close(io);

    var bundle = try ssl.createSelfSignedCert(try net.Identity.fromSeed(@splat(4)), .{});
    defer bundle.deinit();
    var verify = ssl.VerifyState{ .role = .client, .expected_peer_id = id.peerId() };
    const ctx = try ssl.createClientCtx(&bundle, &verify, .{});
    defer c.SSL_CTX_free(ctx);
    var pair = try ssl.DgramPair.init(128 * 1024);
    defer pair.deinit();
    const domain = c.SSL_new_listener(ctx, 0) orelse return error.NoDomain;
    defer c.SSL_free(domain);
    pair.attachToSsl(domain);
    if (c.SSL_set_blocking_mode(domain, 0) != 1) return error.Blocking;

    const n = 4;
    var clients: [n]?*c.SSL = @splat(null);
    defer for (clients) |s| if (s) |conn| c.SSL_free(conn);
    var streams: [n]?*c.SSL = @splat(null);
    defer for (streams) |s| if (s) |stream| c.SSL_free(stream);
    for (&clients) |*slot| {
        const conn = c.SSL_new_from_listener(domain, 0) orelse return error.NoClient;
        slot.* = conn;
        if (c.SSL_set_blocking_mode(conn, 0) != 1 or c.SSL_set_default_stream_mode(conn, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1 or c.SSL_set1_initial_peer_addr(conn, addr) != 1) return error.Configuration;
        try ssl.setClientAlpn(conn, "share/v1");
    }
    var sent: [n]bool = @splat(false);
    var buf: [65536]u8 = undefined;
    for (0..2000) |_| {
        for (clients, 0..) |slot, i| {
            const conn = slot.?;
            if (streams[i] == null) {
                const rc = c.SSL_connect(conn);
                if (rc != 1) {
                    const err = c.SSL_get_error(conn, rc);
                    if (err == c.SSL_ERROR_WANT_READ or err == c.SSL_ERROR_WANT_WRITE) continue;
                    return error.Handshake;
                }
                streams[i] = c.SSL_new_stream(conn, 0) orelse return error.Stream;
            }
            if (!sent[i]) sent[i] = c.SSL_write(streams[i].?, "ABCD".ptr + i, 1) == 1;
        }
        if (c.SSL_handle_events(domain) != 1) return error.Pump;
        while (pair.drainDatagram(&buf)) |pkt| try sock.send(io, &remote, buf[0..pkt.len]);
        if (std.mem.allEqual(bool, &sent, true)) break;
        const msg = sock.receiveTimeout(io, &buf, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(2) } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return err,
        };
        if (!try pair.injectDatagram(msg.data, msg.from)) return error.Injection;
    } else return error.Timeout;
    var accepted: [n]net.Connection = @splat(.{ .state = null });
    defer for (&accepted) |*conn| conn.close();
    var seen: [n]bool = @splat(false);
    for (&accepted) |*conn| {
        conn.* = try server.acceptConnectionWithOptions("share/v1", .{ .timeout_ms = 2000 });
        var rx = try conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer rx.close();
        try std.testing.expectEqual(1, try rx.readWithOptions(&buf, .{ .timeout_ms = 2000 }));
        try std.testing.expect(buf[0] >= 'A' and buf[0] <= 'D');
        seen[buf[0] - 'A'] = true;
    }
    try std.testing.expect(std.mem.allEqual(bool, &seen, true));
}
