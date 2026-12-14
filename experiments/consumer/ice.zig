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

const Scenario = enum { normal, revoke, shutdown, budget, ipv6, multi_candidate };

pub fn main(init: std.process.Init) !void {
    const scenario = std.meta.stringToEnum(Scenario, init.environ_map.get("OCTOII_ICE_CASE") orelse "normal") orelse return error.BadCase;
    const io = init.io;
    const trap_addr: std.Io.net.IpAddress = if (scenario == .ipv6)
        .{ .ip6 = .loopback(0) }
    else
        .{ .ip4 = .loopback(0) };
    const trap = try trap_addr.bind(io, .{
        .mode = .dgram,
        .protocol = .udp,
        .ip6_only = if (scenario == .ipv6) true else null,
    });
    defer trap.close(io);
    switch (scenario) {
        .normal, .revoke, .shutdown, .budget => try exercise(init, scenario, trap.address),
        .ipv6 => try exerciseIpv6(init, trap.address),
        .multi_candidate => try exerciseMultiCandidate(init, trap.address),
    }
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
                try client.revokePeer(peer);
                break :blk error.PeerRevoked;
            },
            .shutdown => blk: {
                var concurrent = try io.concurrent(net.Endpoint.shutdown, .{&client});
                client.shutdown();
                concurrent.await(io);
                break :blk error.EndpointClosed;
            },
            .budget, .ipv6, .multi_candidate => unreachable,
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
    try client.revokePeer(peer);
    if (!out.isClosed()) return error.RevocationFailed;
    std.debug.print("public ICE: relay, direct, network change, relay, fresh ICE, revocation\n", .{});
}

fn checkValidatedDirect(io: std.Io, conn: *net.Connection, switches: u64) !void {
    for (0..500) |_| {
        const status = conn.pathStatus() orelse return error.Lost;
        if (status.active == .direct and status.switches == switches and status.reason == .direct_validated and status.last_direct_rtt_ns != null) return;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.PathTimeout;
}

fn exerciseIpv6(init: std.process.Init, logical_v6: std.Io.net.IpAddress) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(try std.fmt.parseInt(u16, args[1], 10)) },
        .server_name = "localhost",
        .ca_file = args[2],
    };
    const ice_v6 = net.IceConfig{
        .checks = ice.checks,
        .loopback_family = .ip6,
    };

    var client = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = try net.Identity.fromSeed(@splat(0x41)),
        .require_hybrid_kex = true,
    });
    defer client.deinit();
    var expected = client.peerId();
    var server = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = try net.Identity.fromSeed(@splat(0x42)),
        .listen_address = .{ .ip6 = .loopback(0) },
        .require_hybrid_kex = true,
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &expected });
    try server.attachRelay(cfg, .{ .remote = expected, .logical = logical_v6, .role = .listener, .ice = ice_v6 });
    const peer = server.peerId();
    try client.attachRelay(cfg, .{ .remote = peer, .logical = logical_v6, .role = .dialer, .ice = ice_v6 });
    try client.enrollPeer(peer, &.{.{ .address = logical_v6 }});

    var out = try client.connect(peer, alpn);
    defer out.close();
    var incoming = try server.acceptConnectionWithOptions(alpn, timeout);
    defer incoming.close();
    var tx = try out.openStream();
    defer tx.close();
    try tx.writeAllWithOptions("v6-before", timeout);
    var rx = try incoming.acceptStreamWithOptions(timeout);
    defer rx.close();
    try read(&rx, "v6-before");

    for (0..2) |round| {
        const changes: u64 = round * 2;
        for ([_]*net.Connection{ &out, &incoming }) |conn| try checkPath(io, conn, .relay, changes);
        try negotiate(io, &out, &incoming);
        // Promotion MUST come from authenticated direct probes, never ICE completion alone.
        for ([_]*net.Connection{ &out, &incoming }) |conn| try checkValidatedDirect(io, conn, changes + 1);
        const payload: [16384]u8 = @splat(@intCast(0x60 + round));
        try tx.writeAllWithOptions(&payload, timeout);
        try read(&rx, &payload);
        if (round == 0) {
            try tx.writeAllWithOptions(&payload, timeout);
            client.networkChanged();
            server.networkChanged();
            try read(&rx, &payload);
        }
    }
    try client.revokePeer(peer);
    if (!out.isClosed()) return error.RevocationFailed;
    std.debug.print("ICE IPv6 loopback (::1): relay, validated direct, network change, fresh ICE, revocation\n", .{});
}

fn runFamilyPair(
    init: std.process.Init,
    cfg: net.RelayConfig,
    logical: std.Io.net.IpAddress,
    client_family: net.IceLoopbackFamily,
    server_family: net.IceLoopbackFamily,
    expect_compatible: bool,
) !void {
    const io = init.io;
    var client = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = try net.Identity.fromSeed(@splat(0x41)),
        .require_hybrid_kex = true,
    });
    defer client.deinit();
    var expected = client.peerId();
    var server = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = try net.Identity.fromSeed(@splat(0x42)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .require_hybrid_kex = true,
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &expected });
    try server.attachRelay(cfg, .{
        .remote = expected,
        .logical = logical,
        .role = .listener,
        .ice = .{ .checks = ice.checks, .loopback_family = server_family },
    });
    const peer = server.peerId();
    try client.attachRelay(cfg, .{
        .remote = peer,
        .logical = logical,
        .role = .dialer,
        .ice = .{ .checks = ice.checks, .loopback_family = client_family },
    });
    try client.enrollPeer(peer, &.{.{ .address = logical }});

    var out = try client.connect(peer, alpn);
    defer out.close();
    var incoming = try server.acceptConnectionWithOptions(alpn, timeout);
    defer incoming.close();
    var tx = try out.openStream();
    defer tx.close();
    try tx.writeAllWithOptions("pair-init", timeout);
    var rx = try incoming.acceptStreamWithOptions(timeout);
    defer rx.close();
    try read(&rx, "pair-init");

    if (expect_compatible) {
        try negotiate(io, &out, &incoming);
        for ([_]*net.Connection{ &out, &incoming }) |conn| try checkValidatedDirect(io, conn, 1);
        try tx.writeAllWithOptions("pair-direct-ok", timeout);
        try read(&rx, "pair-direct-ok");
    } else {
        const before = client.budgetSnapshot();
        var srv_err: ?anyerror = null;
        var srv_task = try io.concurrent(struct {
            fn run(conn: *net.Connection, out_err: *?anyerror) void {
                var control = conn.acceptStreamWithOptions(timeout) catch |err| {
                    out_err.* = err;
                    return;
                };
                defer control.close();
                conn.negotiateIce(&control, timeout) catch |err| {
                    out_err.* = err;
                    return;
                };
            }
        }.run, .{ &incoming, &srv_err });
        defer srv_task.cancel(io);
        var control = try out.openStream();
        defer control.close();
        const cli_res = out.negotiateIce(&control, timeout);
        control.close();
        srv_task.await(io);
        if (cli_res) |_| return error.ExpectedIncompatibleFailure else |err| {
            if (err != error.NoUsableCandidates) return err;
        }
        if (srv_err == null) return error.ExpectedServerFailure;
        const after = client.budgetSnapshot();
        if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) return error.BudgetLeak;
        try checkPath(io, &out, .relay, 0);
        try tx.writeAllWithOptions("relay-still-alive", timeout);
        try read(&rx, "relay-still-alive");
    }
    std.debug.print("ICE family pair {s} <-> {s} (compat={}): ok\n", .{
        @tagName(client_family),
        @tagName(server_family),
        expect_compatible,
    });
}

fn readExactBytes(s: *net.Stream, dst: []u8) !void {
    var pos: usize = 0;
    while (pos < dst.len) {
        const n = try s.readWithOptions(dst[pos..], timeout);
        if (n == 0) return error.UnexpectedEof;
        pos += n;
    }
}

fn readAllFin(s: *net.Stream, buf: []u8) !usize {
    var pos: usize = 0;
    while (true) {
        if (pos == buf.len) return error.BufferTooSmall;
        const n = try s.readWithOptions(buf[pos..], timeout);
        if (n == 0) return pos;
        pos += n;
    }
}

fn extractField(sdp: []const u8, prefix: []const u8) ![]const u8 {
    var lines = std.mem.splitScalar(u8, sdp, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.startsWith(u8, line, prefix)) return line[prefix.len..];
    }
    return error.MissingField;
}

fn extractCandPort(sdp: []const u8, ip: []const u8) !u16 {
    var lines = std.mem.splitScalar(u8, sdp, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (!std.mem.startsWith(u8, line, "a=candidate:")) continue;
        var it = std.mem.splitScalar(u8, line, ' ');
        _ = it.next();
        _ = it.next();
        _ = it.next();
        _ = it.next();
        const addr = it.next() orelse continue;
        const port_str = it.next() orelse continue;
        if (std.mem.eql(u8, addr, ip)) return try std.fmt.parseInt(u16, port_str, 10);
    }
    return error.MissingCandidate;
}

const RewriteMode = enum {
    /// Mixed-family offer with unreachable other-family, unreachable same-family preferred,
    /// and duplicate reachable same-family candidates -> MUST filter, deduplicate, fall back,
    /// verify selected host address/port, and promote via authenticated probe.
    multi_fallback_and_dedup,
    /// Advertise ONLY an unreachable loopback port while real server libjuice sends STUN checks
    /// from its real port (inducing `typ prflx` completion in libjuice) -> MUST be rejected with
    /// `error.SelectedCandidateDisallowed` and preserve Relay!
    prflx_mismatch,
};

fn negotiateRewrittenOffer(
    io: std.Io,
    out: *net.Connection,
    incoming: *net.Connection,
    family: net.IceLoopbackFamily,
    dead_v4_port: u16,
    dead_v6_port: u16,
    mode: RewriteMode,
) !void {
    var cli_ctl = try out.openStream();
    defer cli_ctl.close();
    var proxy_to_srv = try out.openStream();
    defer proxy_to_srv.close();

    var cli_err: ?anyerror = null;
    var srv_err: ?anyerror = null;
    var group: std.Io.Group = .init;
    defer group.cancel(io);

    try group.concurrent(io, struct {
        fn run(conn: *net.Connection, s: *net.Stream, out_err: *?anyerror) void {
            conn.negotiateIce(s, timeout) catch |err| {
                out_err.* = err;
            };
        }
    }.run, .{ out, &cli_ctl, &cli_err });

    var proxy_to_cli = try incoming.acceptStreamWithOptions(timeout);
    defer proxy_to_cli.close();

    var req: [4]u8 = undefined;
    try readExactBytes(&proxy_to_cli, &req);

    try proxy_to_srv.writeAllWithOptions(&req, timeout);
    var srv_ctl = try incoming.acceptStreamWithOptions(timeout);
    defer srv_ctl.close();

    try group.concurrent(io, struct {
        fn run(conn: *net.Connection, s: *net.Stream, out_err: *?anyerror) void {
            conn.negotiateIce(s, timeout) catch |err| {
                out_err.* = err;
            };
        }
    }.run, .{ incoming, &srv_ctl, &srv_err });

    var offer_raw: [4100]u8 = undefined;
    const offer_total = try readAllFin(&proxy_to_srv, &offer_raw);
    if (offer_total < 5 or offer_raw[0] != 1 or offer_raw[1] != 2) return error.BadOffer;
    const offer_len = std.mem.readInt(u16, offer_raw[2..4], .big);
    const offer_sdp = offer_raw[4 .. 4 + offer_len];
    const ufrag = try extractField(offer_sdp, "a=ice-ufrag:");
    const pwd = try extractField(offer_sdp, "a=ice-pwd:");
    const same_ip: []const u8 = if (family == .ip4) "127.0.0.1" else "::1";
    const other_ip: []const u8 = if (family == .ip4) "::1" else "127.0.0.1";
    const same_dead: u16 = if (family == .ip4) dead_v4_port else dead_v6_port;
    const other_dead: u16 = if (family == .ip4) dead_v6_port else dead_v4_port;
    const live_port = try extractCandPort(offer_sdp, same_ip);

    var mod_buf: [4096]u8 = undefined;
    const mod_sdp = switch (mode) {
        .multi_fallback_and_dedup => try std.fmt.bufPrint(
            &mod_buf,
            "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\n" ++
                "a=candidate:1 1 UDP 2130706431 {s} {d} typ host\r\n" ++
                "a=candidate:2 1 UDP 2130706400 {s} {d} typ host\r\n" ++
                "a=candidate:3 1 UDP 2113929200 {s} {d} typ host\r\n" ++
                "a=candidate:4 1 UDP 2113929215 {s} {d} typ host\r\n" ++
                "a=candidate:5 1 UDP 2113929100 {s} {d} typ host\r\n" ++
                "a=end-of-candidates\r\na=ice-options:ice2\r\n",
            .{ ufrag, pwd, other_ip, other_dead, same_ip, same_dead, same_ip, live_port, same_ip, live_port, same_ip, live_port },
        ),
        .prflx_mismatch => try std.fmt.bufPrint(
            &mod_buf,
            "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\n" ++
                "a=candidate:1 1 UDP 2113929215 {s} {d} typ host\r\n" ++
                "a=end-of-candidates\r\na=ice-options:ice2\r\n",
            .{ ufrag, pwd, same_ip, same_dead },
        ),
    };

    var hdr = [4]u8{ 1, 2, 0, 0 };
    std.mem.writeInt(u16, hdr[2..4], @intCast(mod_sdp.len), .big);
    try proxy_to_cli.writeAllWithOptions(&hdr, timeout);
    try proxy_to_cli.writeAllWithOptions(mod_sdp, timeout);
    try proxy_to_cli.finishWrite();

    var ans_raw: [4100]u8 = undefined;
    const ans_total = try readAllFin(&proxy_to_cli, &ans_raw);
    try proxy_to_srv.writeAllWithOptions(ans_raw[0..ans_total], timeout);
    try proxy_to_srv.finishWrite();

    try group.await(io);
    if (mode == .prflx_mismatch) {
        // Client MUST reject libjuice's `typ prflx` completion on the un-negotiated port.
        if (cli_err) |err| {
            if (err != error.SelectedCandidateDisallowed) return err;
        } else return error.PrflxAccepted;
        return;
    }
    if (cli_err) |err| return err;
    if (srv_err) |err| return err;
}

fn runMultiCandidateFamily(
    init: std.process.Init,
    cfg: net.RelayConfig,
    logical: std.Io.net.IpAddress,
    family: net.IceLoopbackFamily,
    dead_v4_port: u16,
    dead_v6_port: u16,
) !void {
    const io = init.io;
    const ice_cfg = net.IceConfig{
        .checks = ice.checks,
        .loopback_family = family,
    };

    var client = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = try net.Identity.fromSeed(@splat(0x41)),
        .require_hybrid_kex = true,
    });
    defer client.deinit();
    var expected = client.peerId();
    var server = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = try net.Identity.fromSeed(@splat(0x42)),
        .listen_address = if (family == .ip6) .{ .ip6 = .loopback(0) } else .{ .ip4 = .loopback(0) },
        .require_hybrid_kex = true,
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &expected });
    try server.attachRelay(cfg, .{ .remote = expected, .logical = logical, .role = .listener, .ice = ice_cfg });
    const peer = server.peerId();
    try client.attachRelay(cfg, .{ .remote = peer, .logical = logical, .role = .dialer, .ice = ice_cfg });
    try client.enrollPeer(peer, &.{.{ .address = logical }});

    var out = try client.connect(peer, alpn);
    defer out.close();
    var incoming = try server.acceptConnectionWithOptions(alpn, timeout);
    defer incoming.close();
    var tx = try out.openStream();
    defer tx.close();
    try tx.writeAllWithOptions("mc-init", timeout);
    var rx = try incoming.acceptStreamWithOptions(timeout);
    defer rx.close();
    try read(&rx, "mc-init");

    // 1. Negative malformed / non-loopback / over-limit / oversized / all-unreachable offers.
    if (family == .ip4) {
        const creds = "a=ice-ufrag:test\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n";
        const tail = "a=end-of-candidates\r\na=ice-options:ice2\r\n";
        const seventeen = comptime blk: {
            var s: []const u8 = creds;
            for (0..17) |_| s = s ++ "a=candidate:1 1 UDP 123 127.0.0.1 1024 typ host\r\n";
            break :blk s ++ tail;
        };
        var unreach_buf: [512]u8 = undefined;
        const all_unreach = try std.fmt.bufPrint(
            &unreach_buf,
            "{s}a=candidate:1 1 UDP 2130706431 ::1 {d} typ host\r\n" ++
                "a=candidate:2 1 UDP 2113929215 127.0.0.1 {d} typ host\r\n{s}",
            .{ creds, dead_v6_port, dead_v4_port, tail },
        );

        const BadCase = struct {
            sdp: []const u8,
            expected: anyerror,
            timeout_ms: u32 = 3000,
            oversized: bool = false,
        };
        const bad_cases = [_]BadCase{
            .{ .sdp = creds ++ "a=candidate:1 1 UDP 123 192.0.2.1 4000 typ host\r\n" ++ tail, .expected = error.InvalidDescription },
            .{ .sdp = creds ++ "a=candidate:1 1 UDP 123 2001:db8::1 4000 typ host\r\n" ++ tail, .expected = error.InvalidDescription },
            .{ .sdp = creds ++ "a=candidate:1 1 UDP 123 localhost 4000 typ host\r\n" ++ tail, .expected = error.InvalidDescription },
            .{ .sdp = seventeen, .expected = error.TooManyCandidates },
            .{ .sdp = "", .expected = error.InvalidLength, .oversized = true },
            .{ .sdp = all_unreach, .expected = error.DeadlineExceeded, .timeout_ms = 250 },
        };

        for (bad_cases, 0..) |case, idx| {
            var s = try out.openStream();
            defer s.close();
            const before = client.budgetSnapshot();
            var cli_err: ?anyerror = null;
            var task = try io.concurrent(struct {
                fn run(conn: *net.Connection, st: *net.Stream, ms: u32, out_err: *?anyerror) void {
                    conn.negotiateIce(st, .{ .timeout_ms = ms }) catch |err| {
                        out_err.* = err;
                    };
                }
            }.run, .{ &out, &s, case.timeout_ms, &cli_err });
            defer task.cancel(io);

            var srv_s = try incoming.acceptStreamWithOptions(timeout);
            defer srv_s.close();
            var req: [4]u8 = undefined;
            try readExactBytes(&srv_s, &req);
            if (case.oversized) {
                try srv_s.writeAllWithOptions(&.{ 1, 2, 0x10, 0x00 }, timeout);
                try srv_s.finishWrite();
            } else {
                var hdr = [4]u8{ 1, 2, 0, 0 };
                std.mem.writeInt(u16, hdr[2..4], @intCast(case.sdp.len), .big);
                try srv_s.writeAllWithOptions(&hdr, timeout);
                try srv_s.writeAllWithOptions(case.sdp, timeout);
                try srv_s.finishWrite();
            }
            task.await(io);
            const got_err = cli_err orelse return error.ExpectedFailure;
            if (case.expected == error.DeadlineExceeded) {
                if (got_err != error.DeadlineExceeded and got_err != error.IceFailed) return got_err;
            } else if (got_err != case.expected) {
                return got_err;
            }
            const after = client.budgetSnapshot();
            if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) return error.BudgetLeak;
            try checkPath(io, &out, .relay, 0);
            var tag_buf: [32]u8 = undefined;
            const tag = try std.fmt.bufPrint(&tag_buf, "alive-after-bad-{d}", .{idx});
            try tx.writeAllWithOptions(tag, timeout);
            try read(&rx, tag);
        }
        std.debug.print("ICE multi-candidate negative bounds (6 cases): all rejected, budgets refunded, relay stream intact\n", .{});
    }

    // 2. Real end-to-end `prflx` rejection: un-negotiated remote port MUST be refused
    //    with `error.SelectedCandidateDisallowed`, keeping Relay active and stream intact!
    {
        const before = client.budgetSnapshot();
        try negotiateRewrittenOffer(io, &out, &incoming, family, dead_v4_port, dead_v6_port, .prflx_mismatch);
        // Reset server's installed carrier (server saw client's real port), keeping relay intact.
        server.networkChanged();
        const after = client.budgetSnapshot();
        if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) return error.BudgetLeak;
        try checkPath(io, &out, .relay, 0);
        try tx.writeAllWithOptions("relay-after-prflx", timeout);
        try read(&rx, "relay-after-prflx");
        std.debug.print("ICE {s} prflx un-negotiated port rejected, relay stream intact\n", .{@tagName(family)});
    }

    // 3. Multi-candidate fallback + dedup + family filtering + selected host verification +
    //    authenticated direct probe promotion!
    try negotiateRewrittenOffer(io, &out, &incoming, family, dead_v4_port, dead_v6_port, .multi_fallback_and_dedup);
    for ([_]*net.Connection{ &out, &incoming }) |conn| try checkValidatedDirect(io, conn, 1);
    const payload: [16384]u8 = @splat(if (family == .ip4) 0x71 else 0x72);
    try tx.writeAllWithOptions(&payload, timeout);
    try read(&rx, &payload);
    std.debug.print("ICE {s} multi-candidate fallback + dedup + selected-host verified: direct ok\n", .{@tagName(family)});

    // 4. networkChanged returns to relay, revocation closes cleanly.
    client.networkChanged();
    server.networkChanged();
    for ([_]*net.Connection{ &out, &incoming }) |conn| try checkPath(io, conn, .relay, 2);
    try tx.writeAllWithOptions("after-net-change", timeout);
    try read(&rx, "after-net-change");

    try client.revokePeer(peer);
    if (!out.isClosed()) return error.RevocationFailed;
}

fn exerciseMultiCandidate(init: std.process.Init, logical_v4: std.Io.net.IpAddress) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(try std.fmt.parseInt(u16, args[1], 10)) },
        .server_name = "localhost",
        .ca_file = args[2],
    };

    const dead_v6 = try (std.Io.net.IpAddress{ .ip6 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp, .ip6_only = true });
    defer dead_v6.close(io);
    const dead_v4 = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer dead_v4.close(io);
    const logical_v6_trap = try (std.Io.net.IpAddress{ .ip6 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp, .ip6_only = true });
    defer logical_v6_trap.close(io);

    // Strictly loopback-bound public SDK: IPv4 multi-candidate, IPv6 multi-candidate, and incompatible family check.
    try runMultiCandidateFamily(init, cfg, logical_v4, .ip4, dead_v4.address.getPort(), dead_v6.address.getPort());
    try runMultiCandidateFamily(init, cfg, logical_v6_trap.address, .ip6, dead_v4.address.getPort(), dead_v6.address.getPort());
    try runFamilyPair(init, cfg, logical_v4, .ip4, .ip6, false);

    var pkt: [2048]u8 = undefined;
    if (logical_v6_trap.receiveTimeout(io, &pkt, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(50) } })) |_| return error.LogicalUdpLeak else |err| if (err != error.Timeout) return err;
}
