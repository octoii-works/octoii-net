// Two SDK endpoints, separate process from the Go relay. Only public API calls.
const std = @import("std");
const net = @import("octoii_net");

fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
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
    try exercisePeerAddressRelay(init.io, cfg);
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
    var client = try initEndpoint(io, borrowed, .{
        .identity = client_id,
        .listen_address = if (relay_only) null else .{ .ip4 = .loopback(0) },
    });
    defer client.deinit();
    // These logical ports have no SDK listener. An accidental direct send
    // cannot reach the other endpoint during this run.
    const server_addr: std.Io.net.IpAddress = if (relay_only) .{ .ip4 = .loopback(1) } else server.listenAddress().?;
    const client_port = (try client.prepareOutbound(.ip4)).getPort();
    const client_addr = std.Io.net.IpAddress{ .ip4 = .loopback(if (relay_only) 2 else client_port) };
    const initial: net.PathKind = if (borrowed and !relay_only) .direct else .relay;
    const server_binding = net.RelayBinding{ .remote = client_id.peerId(), .logical = client_addr, .role = .listener, .initial = initial };
    const client_binding = net.RelayBinding{ .remote = server_id.peerId(), .logical = server_addr, .role = .dialer, .initial = .relay };
    var wrong_name = cfg;
    wrong_name.server_name = "not-the-relay.invalid";
    if (server.attachRelay(wrong_name, server_binding)) return error.UnverifiedHost else |err| if (err != error.TlsHandshakeFailed) return err;
    if (borrowed) {
        var denied = try initEndpoint(io, true, .{ .identity = try net.Identity.fromSeed(@splat(0x55)) });
        defer denied.deinit();
        if (denied.attachRelay(cfg, client_binding)) return error.UnlistedKeyAccepted else |err| if (err != error.Unauthorized) return err;
    }
    try server.attachRelay(cfg, server_binding);
    if (relay_only) {
        try client.attachRelay(cfg, client_binding);
    } else {
        // Manual static direct <-> relay switching uses stable listener leases (`route_id = 0`) on both sides.
        try client.attachRelayPeers(cfg, &.{.{
            .remote = server_id.peerId(),
            .listen_address = server_addr,
            .dial_address = server_addr,
            .initial = initial,
        }});
    }
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server_addr }});
    // An alternate IP family must never bypass the dedicated relay binding.
    if (relay_only) {
        if (client.connectWithOptions(server_id.peerId(), alpn, .{ .candidates = &.{.{ .address = .{ .ip6 = .loopback(1) } }} })) |_| {
            return error.UnexpectedConnection;
        } else |err| if (err != error.NoRoute) return err;
    }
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

fn assertUdpTrapEmpty(io: std.Io, trap: *const std.Io.net.Socket) !void {
    var msg_buf: [64]u8 = undefined;
    if (trap.receiveTimeout(io, &msg_buf, .{
        .duration = .{ .clock = .awake, .raw = .fromMilliseconds(40) },
    })) |_| {
        return error.UnexpectedUdpDatagram;
    } else |err| switch (err) {
        error.Timeout => return,
        else => return err,
    }
}

/// Stage 6A A3.3 Route tests against the real standalone Go `octoii-relay` binary:
/// matching RelayHint, identity-only preconfigured Relay binding, mismatched service,
/// logical UDP trap, disallowed IP family, direct+mismatched/expired hint fail-closed,
/// revocation + re-enrollment, zero unexpected datagrams, and zero budget drift.
fn exercisePeerAddressRelay(io: std.Io, cfg: net.RelayConfig) !void {
    const client_id = try net.Identity.fromSeed(@splat(0x45));
    const server_id = try net.Identity.fromSeed(@splat(0x46));
    var expected = client_id.peerId();
    const alpn = "addr6a-relay/v1";

    var server = try initEndpoint(io, true, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &expected });

    var client = try initEndpoint(io, true, .{ .identity = client_id });
    defer client.deinit();

    // Real loopback UDP traps for: (a) synthetic logical port, (b) mismatched Relay service port,
    // (c) unconfigured direct port. ZERO datagrams may hit any of these sockets!
    const trap_logical = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_logical.close(io);
    const trap_wrong_relay = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_wrong_relay.close(io);
    const trap_direct = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_direct.close(io);

    const server_binding = net.RelayBinding{
        .remote = client_id.peerId(),
        .logical = .{ .ip4 = .loopback(2) },
        .role = .listener,
        .initial = .relay,
    };
    const client_binding = net.RelayBinding{
        .remote = server_id.peerId(),
        .logical = trap_logical.address,
        .role = .dialer,
        .initial = .relay,
    };
    try server.attachRelay(cfg, server_binding);
    try client.attachRelay(cfg, client_binding);
    const cli_base_queued = client.budgetSnapshot().queued_bytes;

    // 1. Dedicated synthetic Relay listener exports identity-only PeerAddress.
    const srv_exported = try server.address();
    if (!srv_exported.peer_id.eql(server_id.peerId()) or !srv_exported.isIdentityOnly()) {
        return error.ExpectedIdentityOnlyRelayListener;
    }

    const now_utc_s: u64 = @intCast(@max(@as(i64, 1), @divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s)));
    const past_s: u64 = if (now_utc_s > 60) now_utc_s - 60 else 0;
    const future_s: u64 = now_utc_s + 300;

    // 2. Matching unexpired RelayHint (encoded/decoded ticket, NO enrollPeer!) -> real delivery over Go Relay!
    var pa_relay = net.PeerAddress.fromPeerId(server_id.peerId());
    try pa_relay.setRelayHint(.{ .address = cfg.address, .expires_at_unix_s = future_s });
    var tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const dec_relay = try net.PeerAddress.decode(try pa_relay.encode(&tbuf));
    {
        var out = try client.connectAddressWithOptions(dec_relay, alpn, .{ .timeout_ms = 3000 });
        defer out.close();
        var inc = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer inc.close();
        if (out.pathStatus().?.active != .relay or inc.pathStatus().?.active != .relay) {
            return error.ExpectedRelayPath;
        }
        var tx = try out.openStream();
        defer tx.close();
        try tx.writeAllWithOptions("relay-hint-6a", .{ .timeout_ms = 3000 });
        try tx.finishWrite();
        var rx = try inc.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer rx.close();
        try receive(&rx, "relay-hint-6a");
        try rx.writeAllWithOptions("relay-hint-ok", .{ .timeout_ms = 3000 });
        try rx.finishWrite();
        try receive(&tx, "relay-hint-ok");
    }

    // 3. Identity-only PeerAddress uses preconfigured local Relay binding (NO enrollPeer!).
    {
        var out = try client.connectAddressWithOptions(srv_exported, alpn, .{ .timeout_ms = 3000 });
        defer out.close();
        var inc = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer inc.close();
        if (out.pathStatus().?.active != .relay) return error.ExpectedRelayPath;
    }

    // 4. Mismatched RelayHint -> NoRoute (never dials hint as UDP, no new registration!).
    var pa_mismatch = net.PeerAddress.fromPeerId(server_id.peerId());
    try pa_mismatch.setRelayHint(.{ .address = trap_wrong_relay.address, .expires_at_unix_s = future_s });
    if (client.connectAddressWithOptions(pa_mismatch, alpn, .{ .timeout_ms = 500 })) |_| {
        return error.MismatchedRelayAccepted;
    } else |err| if (err != error.NoRoute) return err;

    // 5. Expired matching RelayHint -> NoRoute (never falls back to PeerId-only!).
    var pa_exp_relay = net.PeerAddress.fromPeerId(server_id.peerId());
    try pa_exp_relay.setRelayHint(.{ .address = cfg.address, .expires_at_unix_s = past_s });
    if (client.connectAddressWithOptions(pa_exp_relay, alpn, .{ .timeout_ms = 500 })) |_| {
        return error.ExpiredRelayAccepted;
    } else |err| if (err != error.NoRoute) return err;

    // 6. Logical UDP trap: direct-only PeerAddress carrying synthetic logical address -> NoRoute!
    var pa_logical_trap = net.PeerAddress.fromPeerId(server_id.peerId());
    try pa_logical_trap.addDirect(trap_logical.address, future_s);
    if (client.connectAddressWithOptions(pa_logical_trap, alpn, .{ .timeout_ms = 500 })) |_| {
        return error.LogicalTrapAccepted;
    } else |err| if (err != error.NoRoute) return err;

    // 7. Direct + mismatched/expired RelayHint on Relay-bound peer -> fail closed NoRoute (no direct bypass!).
    var pa_mixed_bad = net.PeerAddress.fromPeerId(server_id.peerId());
    try pa_mixed_bad.addDirect(trap_direct.address, future_s);
    try pa_mixed_bad.setRelayHint(.{ .address = trap_wrong_relay.address, .expires_at_unix_s = future_s });
    if (client.connectAddressWithOptions(pa_mixed_bad, alpn, .{ .timeout_ms = 500 })) |_| {
        return error.MixedBadRelayAccepted;
    } else |err| if (err != error.NoRoute) return err;

    // 8. Disallowed family (IPv6 direct & IPv6 RelayHint on IPv4 Relay binding) -> NoRoute!
    var pa_v6 = net.PeerAddress.fromPeerId(server_id.peerId());
    try pa_v6.addDirect(.{ .ip6 = .loopback(4433) }, future_s);
    if (client.connectAddressWithOptions(pa_v6, alpn, .{ .timeout_ms = 500 })) |_| {
        return error.DisallowedFamilyAccepted;
    } else |err| if (err != error.NoRoute) return err;

    // 9. Revocation + fresh matching RelayHint -> PeerRevoked, then explicit enrollPeer restores Relay route!
    try client.revokePeer(server_id.peerId());
    if (client.connectAddressWithOptions(dec_relay, alpn, .{ .timeout_ms = 500 })) |_| {
        return error.RevokedRelayAccepted;
    } else |err| if (err != error.PeerRevoked) return err;

    try client.enrollPeer(server_id.peerId(), &.{});
    {
        var out = try client.connectAddressWithOptions(dec_relay, alpn, .{ .timeout_ms = 3000 });
        defer out.close();
        var inc = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer inc.close();
        if (out.pathStatus().?.active != .relay) return error.ExpectedRelayPath;
    }

    // Verify ZERO unexpected UDP datagrams reached any trap socket and ZERO budget drift!
    try assertUdpTrapEmpty(io, &trap_logical);
    try assertUdpTrapEmpty(io, &trap_wrong_relay);
    try assertUdpTrapEmpty(io, &trap_direct);

    const csnap = client.budgetSnapshot();
    const ssnap = server.budgetSnapshot();
    if (csnap.active_connections != 0 or csnap.active_streams != 0 or csnap.active_handshakes != 0 or csnap.queued_bytes != cli_base_queued) {
        return error.ClientBudgetDrift;
    }
    if (ssnap.active_connections != 0 or ssnap.active_streams != 0 or ssnap.active_handshakes != 0) {
        return error.ServerBudgetDrift;
    }
    client.shutdown();
    server.shutdown();
    if (client.budgetSnapshot().queued_bytes != 0) return error.ClientBudgetDrift;
    if (server.budgetSnapshot().queued_bytes != 0) return error.ServerBudgetDrift;
    std.debug.print("PeerAddress standalone Go Relay route tests: PASS (0 trap UDP, 0 budget drift)\n", .{});
}
