// External consumer. Use only public SDK calls and a separately started relay.
const std = @import("std");
const net = @import("octoii_net");
const alpn = "ice-consumer/v1";
const timeout = net.IoOptions{ .timeout_ms = 4000 };
const ice = net.IceConfig{ .checks = .{ .interval_ms = 120, .timeout_ms = 90, .min_dwell_ms = 600, .promote_after = 2 } };

fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const id = info.peer_id;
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

fn logBudgetDiff(label: []const u8, before: net.BudgetSnapshot, after: net.BudgetSnapshot) void {
    std.debug.print(
        "BudgetLeak[{s}]: mem {d}->{d} (peak {d}->{d}, allocs {d}->{d}), timers {d}->{d}, conns {d}->{d}, streams {d}->{d}, queued {d}->{d}, workers {d}->{d}\n",
        .{
            label,
            before.tracked_memory_bytes,
            after.tracked_memory_bytes,
            before.peak_tracked_memory_bytes,
            after.peak_tracked_memory_bytes,
            before.allocation_count,
            after.allocation_count,
            before.active_timers,
            after.active_timers,
            before.active_connections,
            after.active_connections,
            before.active_streams,
            after.active_streams,
            before.queued_bytes,
            after.queued_bytes,
            before.active_workers,
            after.active_workers,
        },
    );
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

const Scenario = enum { normal, revoke, shutdown, budget, ipv6, multi_candidate, multi_conn_v4, multi_conn_v6 };

pub fn main(init: std.process.Init) !void {
    const scenario = std.meta.stringToEnum(Scenario, init.environ_map.get("OCTOII_ICE_CASE") orelse "normal") orelse return error.BadCase;
    const io = init.io;
    const is_v6 = (scenario == .ipv6 or scenario == .multi_conn_v6);
    const trap_addr: std.Io.net.IpAddress = if (is_v6)
        .{ .ip6 = .loopback(0) }
    else
        .{ .ip4 = .loopback(0) };
    const trap = try trap_addr.bind(io, .{
        .mode = .dgram,
        .protocol = .udp,
        .ip6_only = if (is_v6) true else null,
    });
    defer trap.close(io);
    switch (scenario) {
        .normal, .revoke, .shutdown, .budget => try exercise(init, scenario, trap.address),
        .ipv6 => try exerciseIpv6(init, trap.address),
        .multi_candidate => try exerciseMultiCandidate(init, trap.address),
        .multi_conn_v4 => try exerciseMultiConn(init, .ip4, trap.address),
        .multi_conn_v6 => try exerciseMultiConn(init, .ip6, trap.address),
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
    // ICE 4B: incompatible ALPN on an active ICE peer route must still be rejected.
    if (client.connect(peer, "ice-other/v1")) |_| return error.ConcurrentBinding else |err| if (err != error.ProtocolMismatch) return err;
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
            if (before.tracked_memory_bytes != after.tracked_memory_bytes or after.active_timers != 0) {
                logBudgetDiff("budget-refusal", before, after);
                return error.BudgetLeak;
            }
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
            .budget, .ipv6, .multi_candidate, .multi_conn_v4, .multi_conn_v6 => unreachable,
        };
        if (attempt.await(io)) return error.UnexpectedSuccess else |err| if (err != expected_error) return err;
        if (std.Io.Clock.awake.now(io).nanoseconds - start.nanoseconds > std.time.ns_per_s) return error.SlowCleanup;
        var after = client.budgetSnapshot();
        if (after.tracked_memory_bytes > before.tracked_memory_bytes) {
            logBudgetDiff(if (index == 0) "blocked-0-mem" else "blocked-1-mem", before, after);
            return error.BudgetLeak;
        }
        if (scenario == .normal and index == 1) {
            // `networkChanged()` synchronously cancels the ICE attempt (releasing its agent
            // and ICE timer before `attempt.await` returns) and ALSO schedules an asynchronous
            // relay-link liveness PING timer on the background `relayPump`. Verify at most that
            // single relay PING timer is active immediately, then wait boundedly for its PONG
            // to release `active_timers` back to exact 0.
            if (after.active_timers > 1) {
                logBudgetDiff("blocked-1-ice-timer", before, after);
                return error.BudgetLeak;
            }
            if (after.active_timers != 0) {
                for (0..500) |_| {
                    after = client.budgetSnapshot();
                    if (after.active_timers == 0) break;
                    try io.sleep(.fromMilliseconds(2), .awake);
                }
            }
        }
        if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) {
            logBudgetDiff(if (index == 0) "blocked-0" else "blocked-1", before, after);
            return error.BudgetLeak;
        }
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
        if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) {
            logBudgetDiff("ipv6-incompatible", before, after);
            return error.BudgetLeak;
        }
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
            if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) {
                logBudgetDiff("multi-negative", before, after);
                return error.BudgetLeak;
            }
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
        if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) {
            logBudgetDiff("prflx-mismatch", before, after);
            return error.BudgetLeak;
        }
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

fn patternByte(pos: usize) u8 {
    return @truncate((pos *% 131) ^ (pos >> 7) ^ 0x3b);
}

fn fillPattern(buf: []u8, start_pos: usize) void {
    for (buf, 0..) |*b, i| b.* = patternByte(start_pos + i);
}

fn drainPattern(stream: *net.Stream, total_len: usize, start_pos: usize) !void {
    var buf: [8192]u8 = undefined;
    var offset: usize = 0;
    while (offset < total_len) {
        const want = @min(buf.len, total_len - offset);
        const n = try stream.readWithOptions(buf[0..want], timeout);
        if (n == 0) return error.UnexpectedEof;
        for (buf[0..n], 0..) |b, i| {
            if (b != patternByte(start_pos + offset + i)) return error.DataMismatch;
        }
        offset += n;
    }
}

fn exchangeExact(tx: *net.Stream, rx: *net.Stream, tag: []const u8) !void {
    try tx.writeAllWithOptions(tag, timeout);
    try read(rx, tag);
}

fn percentileUs(sorted: []const u64, pct: usize) u64 {
    std.debug.assert(sorted.len > 0);
    // Nearest-rank method: ceil(pct / 100 * N) - 1, clamped to [0, N - 1].
    const rank = (pct * sorted.len + 99) / 100;
    const idx = if (rank == 0) 0 else @min(rank - 1, sorted.len - 1);
    return sorted[idx];
}

const EchoMetrics = struct {
    samples: usize,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    max_us: u64,
    timeouts: usize,
};

fn echoServerLoop(stream: *net.Stream, count: usize, out_err: *?anyerror) void {
    var buf: [16]u8 = undefined;
    for (0..count) |_| {
        var got: usize = 0;
        while (got < buf.len) {
            const n = stream.readWithOptions(buf[got..], timeout) catch |err| {
                out_err.* = err;
                return;
            };
            if (n == 0) {
                out_err.* = error.UnexpectedEof;
                return;
            }
            got += n;
        }
        stream.writeAllWithOptions(&buf, timeout) catch |err| {
            out_err.* = err;
            return;
        };
    }
}

fn measureEchoRtt(io: std.Io, client_stream: *net.Stream, server_stream: *net.Stream, tag: u8, comptime sample_count: usize) !EchoMetrics {
    var srv_err: ?anyerror = null;
    var srv_task = try io.concurrent(echoServerLoop, .{ server_stream, sample_count, &srv_err });
    defer srv_task.cancel(io);

    var rtts: [sample_count]u64 = undefined;
    var ok_count: usize = 0;
    var timeouts: usize = 0;
    for (0..sample_count) |i| {
        var req: [16]u8 = @splat(tag);
        std.mem.writeInt(u64, req[8..16], @intCast(i), .big);
        var resp: [16]u8 = undefined;

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        client_stream.writeAllWithOptions(&req, .{ .timeout_ms = 500 }) catch |err| {
            if (err == error.DeadlineExceeded) {
                timeouts += 1;
                continue;
            }
            return err;
        };
        var got: usize = 0;
        var timed_out = false;
        while (got < resp.len) {
            const n = client_stream.readWithOptions(resp[got..], .{ .timeout_ms = 500 }) catch |err| {
                if (err == error.DeadlineExceeded) {
                    timeouts += 1;
                    timed_out = true;
                    break;
                }
                return err;
            };
            if (n == 0) return error.UnexpectedEof;
            got += n;
        }
        if (timed_out) continue;
        if (!std.mem.eql(u8, &resp, &req)) return error.EchoMismatch;
        const dt_ns = std.Io.Clock.awake.now(io).nanoseconds - t0;
        rtts[ok_count] = @intCast(@divTrunc(@max(dt_ns, 0), std.time.ns_per_us));
        ok_count += 1;
    }
    srv_task.await(io);
    if (srv_err) |err| return err;
    if (ok_count == 0) return error.NoEchoSamples;
    std.mem.sort(u64, rtts[0..ok_count], {}, std.sort.asc(u64));
    return .{
        .samples = ok_count,
        .p50_us = percentileUs(rtts[0..ok_count], 50),
        .p95_us = percentileUs(rtts[0..ok_count], 95),
        .p99_us = percentileUs(rtts[0..ok_count], 99),
        .max_us = rtts[ok_count - 1],
        .timeouts = timeouts,
    };
}

fn exerciseMultiConn(init: std.process.Init, family: net.IceLoopbackFamily, logical: std.Io.net.IpAddress) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(try std.fmt.parseInt(u16, args[1], 10)) },
        .server_name = "localhost",
        .ca_file = args[2],
    };
    const ice_cfg = net.IceConfig{
        .checks = ice.checks,
        .loopback_family = family,
    };
    const alpn_other = "ice-other/v1";
    const alpn_relay_only = "ice-relay-only/v1";
    const alpn_unrel = "unrelated-direct/v1";

    const listen_loopback: std.Io.net.IpAddress = switch (family) {
        .ip4 => .{ .ip4 = .loopback(0) },
        .ip6 => .{ .ip6 = .loopback(0) },
    };

    const AdmitCtx = struct {
        expected: net.PeerId,
        count: std.atomic.Value(u32) = .init(0),
        fn check(raw: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const id = info.peer_id;
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            if (!self.expected.eql(id)) return .deny;
            _ = self.count.fetchAdd(1, .acq_rel);
            return .admit;
        }
    };

    const client_id = try net.Identity.fromSeed(@splat(0x41));
    const server_id = try net.Identity.fromSeed(@splat(0x42));
    const other_peer_id = try net.Identity.fromSeed(@splat(0x43));

    var client = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = client_id,
        .listen_address = listen_loopback,
        .require_hybrid_kex = true,
    });
    defer client.deinit();

    var server = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = server_id,
        .listen_address = listen_loopback,
        .require_hybrid_kex = true,
    });
    defer server.deinit();

    // Unrelated Peer C connects directly to `client`'s unbound listener on the same endpoint;
    // it must remain 100% unaffected by every ICE 4B transition, rejection, or revocation for Peer B.
    var other_peer = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = other_peer_id,
        .require_hybrid_kex = true,
    });
    defer other_peer.deinit();

    var expected_c = other_peer_id.peerId();
    try client.registerProtocol(alpn_unrel, .{ .admission_fn = admit, .admission_ctx = &expected_c });
    try other_peer.enrollPeer(client_id.peerId(), &.{.{ .address = client.listenAddress().? }});

    var c_unrel_out = try other_peer.connect(client_id.peerId(), alpn_unrel);
    defer c_unrel_out.close();
    var c_unrel_in = try client.acceptConnectionWithOptions(alpn_unrel, timeout);
    defer c_unrel_in.close();
    var unrel_tx = try c_unrel_out.openStream();
    defer unrel_tx.close();
    var unrel_rx_opt: ?net.Stream = null;
    try unrel_tx.writeAllWithOptions("c-init", timeout);
    unrel_rx_opt = try c_unrel_in.acceptStreamWithOptions(timeout);
    defer if (unrel_rx_opt) |*s| s.close();
    var unrel_rx = &unrel_rx_opt.?;
    try read(unrel_rx, "c-init");

    // Register compatible, different-ALPN, and relay-only protocols on server B.
    var admit_ctx = AdmitCtx{ .expected = client_id.peerId() };
    var expected_a = client_id.peerId();
    try server.registerProtocol(alpn, .{ .admission_fn = AdmitCtx.check, .admission_ctx = &admit_ctx, .allow_direct_ice = true });
    try server.registerProtocol(alpn_other, .{ .admission_fn = admit, .admission_ctx = &expected_a, .allow_direct_ice = true });
    try server.registerProtocol(alpn_relay_only, .{ .admission_fn = admit, .admission_ctx = &expected_a, .allow_direct_ice = false });

    try server.attachRelay(cfg, .{ .remote = expected_a, .logical = logical, .role = .listener, .ice = ice_cfg });
    const peer = server.peerId();
    try client.attachRelay(cfg, .{ .remote = peer, .logical = logical, .role = .dialer, .ice = ice_cfg });
    try client.enrollPeer(peer, &.{.{ .address = logical }});

    const baseline_client_mem = client.budgetSnapshot().tracked_memory_bytes;
    const baseline_server_mem = server.budgetSnapshot().tracked_memory_bytes;

    // 1. Relay-only protocol (`allow_direct_ice = false`) MUST be rejected on the ICE route.
    {
        var ro_dial_conn: ?net.Connection = null;
        var ro_group: std.Io.Group = .init;
        defer ro_group.cancel(io);
        try ro_group.concurrent(io, struct {
            fn dial(ep: *net.Endpoint, p: net.PeerId, out: *?net.Connection) void {
                if (ep.connectWithOptions(p, alpn_relay_only, .{ .timeout_ms = 500 })) |c| {
                    out.* = c;
                } else |_| {}
            }
        }.dial, .{ &client, peer, &ro_dial_conn });
        if (server.acceptConnectionWithOptions(alpn_relay_only, .{ .timeout_ms = 200 })) |c| {
            var cc = c;
            cc.close();
            return error.RelayOnlyPolicyBypassed;
        } else |err| if (err != error.DeadlineExceeded) return err;
        try ro_group.await(io);
        if (ro_dial_conn) |*rc| rc.close();
    }

    // 2. Concurrently dial TWO connections (primary + bulk) to the SAME PeerId & SAME ALPN.
    var primary_opt: ?net.Connection = null;
    var bulk_opt: ?net.Connection = null;
    defer if (primary_opt) |*c| c.close();
    defer if (bulk_opt) |*c| c.close();
    var dial_err: ?anyerror = null;
    var dial_group: std.Io.Group = .init;
    defer dial_group.cancel(io);
    const DialTask = struct {
        fn run(ep: *net.Endpoint, p: net.PeerId, out: *?net.Connection, out_err: *?anyerror) void {
            out.* = ep.connectWithOptions(p, alpn, .{ .timeout_ms = 4000 }) catch |err| {
                out_err.* = err;
                return;
            };
        }
    };
    try dial_group.concurrent(io, DialTask.run, .{ &client, peer, &primary_opt, &dial_err });
    try dial_group.concurrent(io, DialTask.run, .{ &client, peer, &bulk_opt, &dial_err });

    var srv_c0 = try server.acceptConnectionWithOptions(alpn, timeout);
    defer srv_c0.close();
    var srv_c1 = try server.acceptConnectionWithOptions(alpn, timeout);
    defer srv_c1.close();
    try dial_group.await(io);
    if (dial_err) |err| return err;
    if (admit_ctx.count.load(.acquire) != 2) return error.AdmissionNotIndependent;

    var primary = primary_opt.?;
    primary_opt = null;
    defer primary.close();
    var bulk = bulk_opt.?;
    bulk_opt = null;
    defer bulk.close();

    // Incompatible ALPN MUST be rejected while primary+bulk share the ICE route.
    if (client.connectWithOptions(peer, alpn_other, .{ .timeout_ms = 500 })) |c| {
        var cc = c;
        cc.close();
        return error.IncompatibleAlpnAccepted;
    } else |err| if (err != error.ProtocolMismatch) return err;

    // Identify primary vs bulk on server via marker byte.
    var ctrl_tx = try primary.openStreamWithOptions(.{ .class = .control });
    defer ctrl_tx.close();
    try ctrl_tx.writeAllWithOptions("P", timeout);
    var bulk_tx0 = try bulk.openStreamWithOptions(.{ .class = .bulk });
    defer bulk_tx0.close();
    try bulk_tx0.writeAllWithOptions(&.{patternByte(1_000_000)}, timeout);

    var s0 = try srv_c0.acceptStreamWithOptions(timeout);
    defer s0.close();
    var s1 = try srv_c1.acceptStreamWithOptions(timeout);
    defer s1.close();
    var m0: [1]u8 = undefined;
    var m1: [1]u8 = undefined;
    if (try s0.readWithOptions(&m0, timeout) != 1) return error.UnexpectedEof;
    if (try s1.readWithOptions(&m1, timeout) != 1) return error.UnexpectedEof;
    const primary_srv: *net.Connection = if (m0[0] == 'P') &srv_c0 else &srv_c1;
    const bulk_srv: *net.Connection = if (m0[0] == 'P') &srv_c1 else &srv_c0;
    const ctrl_rx: *net.Stream = if (m0[0] == 'P') &s0 else &s1;
    const bulk_rx0: *net.Stream = if (m0[0] == 'P') &s1 else &s0;
    if ((if (m0[0] == 'P') m1[0] else m0[0]) != patternByte(1_000_000)) return error.MarkerMismatch;

    var int_tx = try primary.openStream();
    defer int_tx.close();
    try int_tx.writeAllWithOptions("I", timeout);
    var int_rx = try primary_srv.acceptStreamWithOptions(timeout);
    defer int_rx.close();
    try read(&int_rx, "I");

    var bulk_tx1 = try bulk.openStreamWithOptions(.{ .class = .bulk });
    defer bulk_tx1.close();
    try bulk_tx1.writeAllWithOptions(&.{patternByte(2_000_000)}, timeout);
    var bulk_rx1 = try bulk_srv.acceptStreamWithOptions(timeout);
    defer bulk_rx1.close();
    try read(&bulk_rx1, &.{patternByte(2_000_000)});

    // Independent small control probe stream on the `bulk` connection to observe pre-drain
    // stall vs post-drain recovery on `bulk` alongside `primary`'s uninterrupted progress.
    var bulk_probe_tx = try bulk.openStreamWithOptions(.{ .class = .control });
    defer bulk_probe_tx.close();
    try bulk_probe_tx.writeAllWithOptions("B", timeout);
    var bulk_probe_rx = try bulk_srv.acceptStreamWithOptions(timeout);
    defer bulk_probe_rx.close();
    try read(&bulk_probe_rx, "B");

    // 3. Concurrent `negotiateIce` across primary & bulk -> route-level AttemptInProgress,
    //    cancel refunds budget, then primary negotiates -> BOTH promote to validated `.direct`,
    //    and duplicate `bulk.negotiateIce` returns AlreadyNegotiated!
    {
        var token = net.CancelToken{};
        var pending = try primary.openStream();
        defer pending.close();
        const before = client.budgetSnapshot();
        var attempt = try io.concurrent(blocked, .{ &primary, &pending, &token });
        defer _ = attempt.cancel(io) catch {};
        var peer_ctrl = try primary_srv.acceptStreamWithOptions(timeout);
        defer peer_ctrl.close();
        try read(&peer_ctrl, "\x01\x01\x00\x00");

        if (bulk.negotiateIce(&bulk_tx0, timeout)) return error.ConcurrentRouteNegotiation else |err| if (err != error.AttemptInProgress) return err;

        token.cancel();
        if (attempt.await(io)) return error.UnexpectedSuccess else |err| if (err != error.Canceled) return err;
        const after = client.budgetSnapshot();
        if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) {
            logBudgetDiff("multi-conn-blocked", before, after);
            return error.BudgetLeak;
        }
    }

    try negotiate(io, &primary, primary_srv);
    for ([_]*net.Connection{ &primary, &bulk, primary_srv, bulk_srv }) |conn| {
        try checkValidatedDirect(io, conn, 1);
    }
    if (bulk.negotiateIce(&bulk_tx0, timeout)) return error.DuplicateNegotiation else |err| if (err != error.AlreadyNegotiated) return err;

    // 4. P2 stalled-bulk pre-drain primary delivery over REAL ICE direct path!
    //    Write with a generous safety cap (2 MiB/stream) until sustained backpressure
    //    blocks BOTH unread bulk streams (avoiding any fixed OpenSSL window assumption).
    const max_bulk_per_stream: usize = 2 * 1024 * 1024;
    var chunk0: [16384]u8 = undefined;
    var chunk1: [16384]u8 = undefined;
    var committed0: usize = 0;
    var committed1: usize = 0;
    var stalled_rounds: usize = 0;
    while (committed0 < max_bulk_per_stream or committed1 < max_bulk_per_stream) {
        var progressed = false;
        if (committed0 < max_bulk_per_stream) {
            const want = @min(chunk0.len, max_bulk_per_stream - committed0);
            fillPattern(chunk0[0..want], 1_000_001 + committed0);
            if (bulk_tx0.writeWithOptions(chunk0[0..want], .{ .timeout_ms = 30 })) |n| {
                committed0 += n;
                progressed = true;
            } else |err| if (err != error.DeadlineExceeded) return err;
        }
        if (committed1 < max_bulk_per_stream) {
            const want = @min(chunk1.len, max_bulk_per_stream - committed1);
            fillPattern(chunk1[0..want], 2_000_001 + committed1);
            if (bulk_tx1.writeWithOptions(chunk1[0..want], .{ .timeout_ms = 30 })) |n| {
                committed1 += n;
                progressed = true;
            } else |err| if (err != error.DeadlineExceeded) return err;
        }
        if (progressed) {
            stalled_rounds = 0;
        } else {
            stalled_rounds += 1;
            if (stalled_rounds >= 2) break;
        }
    }
    if (committed0 == 0 or committed1 == 0 or stalled_rounds < 2) return error.BulkBackpressureNotReached;

    // Confirm all four connection handles are on validated `.direct` BEFORE measurement.
    for ([_]*net.Connection{ &primary, &bulk, primary_srv, bulk_srv }) |conn| {
        const st = conn.pathStatus() orelse return error.Lost;
        if (st.active != .direct or st.switches != 1 or st.reason != .direct_validated) return error.NotDirectBeforeMeasure;
    }

    // Observe whether an independent small probe on the stalled `bulk` connection delivers
    // pre-drain (recorded honestly without hardcoding a version-specific stall assertion).
    const probe_payload = "b-probe!";
    var bulk_probe_wrote = false;
    var bulk_probe_buf: [probe_payload.len]u8 = undefined;
    var bulk_probe_pre_got: usize = 0;
    if (bulk_probe_tx.writeAllWithOptions(probe_payload, .{ .timeout_ms = 50 })) {
        bulk_probe_wrote = true;
        while (bulk_probe_pre_got < probe_payload.len) {
            const n = bulk_probe_rx.readWithOptions(bulk_probe_buf[bulk_probe_pre_got..], .{ .timeout_ms = 120 }) catch |err| {
                if (err == error.DeadlineExceeded) break;
                return err;
            };
            if (n == 0) return error.UnexpectedEof;
            bulk_probe_pre_got += n;
        }
    } else |err| {
        if (err != error.DeadlineExceeded) return err;
    }
    const bulk_probe_pre_recv = (bulk_probe_pre_got == probe_payload.len);

    // Measure 40 true peer-echo RTT samples independently for `control` and `interactive`
    // on `primary` while `bulk` remains stalled and undrained!
    const ctrl_m = try measureEchoRtt(io, &ctrl_tx, ctrl_rx, 'C', 40);
    const int_m = try measureEchoRtt(io, &int_tx, &int_rx, 'I', 40);
    if (ctrl_m.timeouts != 0 or int_m.timeouts != 0) return error.PrimaryRttTimeout;

    // Confirm all four connection handles remained on validated `.direct` throughout measurement.
    for ([_]*net.Connection{ &primary, &bulk, primary_srv, bulk_srv }) |conn| {
        const st = conn.pathStatus() orelse return error.Lost;
        if (st.active != .direct or st.switches != 1 or st.reason != .direct_validated) return error.DirectDroppedDuringMeasure;
    }

    // Drain and byte-verify all committed bulk bytes, then confirm exact post-drain recovery
    // of the independent `bulk_probe` stream!
    try drainPattern(bulk_rx0, committed0, 1_000_001);
    try drainPattern(&bulk_rx1, committed1, 2_000_001);
    if (!bulk_probe_wrote) {
        try bulk_probe_tx.writeAllWithOptions(probe_payload, timeout);
    }
    while (bulk_probe_pre_got < probe_payload.len) {
        const n = try bulk_probe_rx.readWithOptions(bulk_probe_buf[bulk_probe_pre_got..], timeout);
        if (n == 0) return error.UnexpectedEof;
        bulk_probe_pre_got += n;
    }
    if (!std.mem.eql(u8, &bulk_probe_buf, probe_payload)) return error.BulkProbeMismatch;
    bulk_probe_tx.close();
    bulk_probe_rx.close();

    // 5. Path transition (networkChanged -> Relay -> renegotiate using BULK -> Direct) preserves
    //    BOTH connections and stream offsets!
    const inflight_p: [8192]u8 = @splat(0x51);
    const inflight_b: [8192]u8 = @splat(0x52);
    try ctrl_tx.writeAllWithOptions(&inflight_p, timeout);
    try bulk_tx0.writeAllWithOptions(&inflight_b, timeout);
    client.networkChanged();
    server.networkChanged();
    for ([_]*net.Connection{ &primary, &bulk, primary_srv, bulk_srv }) |conn| {
        try checkPath(io, conn, .relay, 2);
    }
    try read(ctrl_rx, &inflight_p);
    try read(bulk_rx0, &inflight_b);

    // Renegotiate fresh ICE using `bulk` (the non-primary connection!) -> BOTH return to `.direct`.
    try negotiate(io, &bulk, bulk_srv);
    for ([_]*net.Connection{ &primary, &bulk, primary_srv, bulk_srv }) |conn| {
        try checkValidatedDirect(io, conn, 3);
    }
    try exchangeExact(&ctrl_tx, ctrl_rx, "after-bulk-reneg-p");
    try exchangeExact(&bulk_tx0, bulk_rx0, "after-bulk-reneg-b");

    // 6a. Close the ICE NEGOTIATOR (`bulk`) FIRST! `primary` must survive on validated `.direct`
    //     using its own independent TLS exporter keys across multiple probe intervals!
    bulk_tx0.close();
    bulk_tx1.close();
    bulk_rx0.close();
    bulk_rx1.close();
    bulk.close();
    bulk_srv.close();

    // Sleep > 3 probe intervals (3 * 120ms = 360ms -> 450ms) and verify `primary` stays validated `.direct`!
    try io.sleep(.fromMilliseconds(450), .awake);
    try checkValidatedDirect(io, &primary, 3);
    try checkValidatedDirect(io, primary_srv, 3);
    try exchangeExact(&ctrl_tx, ctrl_rx, "primary-after-neg-close");
    try exchangeExact(&unrel_tx, unrel_rx, "c-still-ok-1");

    // 6b. Re-open a 2nd bulk connection ON DEMAND while already on `.direct` ICE, then close `primary` FIRST!
    var bulk2 = try client.connectWithOptions(peer, alpn, .{ .timeout_ms = 4000 });
    defer bulk2.close();
    var bulk2_srv = try server.acceptConnectionWithOptions(alpn, timeout);
    defer bulk2_srv.close();
    if (admit_ctx.count.load(.acquire) != 3) return error.OnDemandAdmissionMissing;

    var b2_tx = try bulk2.openStreamWithOptions(.{ .class = .bulk });
    defer b2_tx.close();
    try b2_tx.writeAllWithOptions("b2-direct", timeout);
    var b2_rx = try bulk2_srv.acceptStreamWithOptions(timeout);
    defer b2_rx.close();
    try read(&b2_rx, "b2-direct");

    ctrl_tx.close();
    int_tx.close();
    ctrl_rx.close();
    int_rx.close();
    primary.close();
    primary_srv.close();

    // `bulk2` must survive closing `primary` first and keep transferring over validated `.direct`!
    try io.sleep(.fromMilliseconds(450), .awake);
    try checkValidatedDirect(io, &bulk2, 3);
    try checkValidatedDirect(io, &bulk2_srv, 3);
    try exchangeExact(&b2_tx, &b2_rx, "b2-after-primary-close");

    // 6c. Last-owner cleanup: close `bulk2` -> ICE agent destroyed, all route budgets refunded!
    b2_tx.close();
    b2_rx.close();
    bulk2.close();
    bulk2_srv.close();
    // Allow peer-side engine tick to drain retired ICE agent.
    try io.sleep(.fromMilliseconds(50), .awake);
    const mid_cli = client.budgetSnapshot();
    const mid_srv = server.budgetSnapshot();
    // `client` still has 1 unrelated direct connection to Peer C; `server` has 0.
    if (mid_cli.active_connections != 1 or mid_cli.active_timers != 0) return error.ClientLastOwnerLeak;
    if (mid_srv.active_connections != 0 or mid_srv.active_streams != 0 or mid_srv.active_timers != 0 or mid_srv.queued_bytes != 0) return error.ServerLastOwnerLeak;
    if (mid_cli.tracked_memory_bytes > baseline_client_mem + 4096) return error.ClientAgentMemoryLeak;
    if (mid_srv.tracked_memory_bytes > baseline_server_mem + 4096) return error.ServerAgentMemoryLeak;

    // 7. Revocation + explicit re-enrollment epoch isolation on ICE route WITHOUT rebinding Relay!
    var c3 = try client.connectWithOptions(peer, alpn, .{ .timeout_ms = 4000 });
    defer c3.close();
    var s3 = try server.acceptConnectionWithOptions(alpn, timeout);
    defer s3.close();
    try negotiate(io, &c3, &s3);
    try checkValidatedDirect(io, &c3, 5);
    // Each endpoint counts path switches independently. Both must have
    // promoted before revocation for the next generation to reach switch 7.
    try checkValidatedDirect(io, &s3, 5);

    try client.revokePeer(peer);
    try server.revokePeer(expected_a);
    if (!c3.isClosed() or !s3.isClosed()) return error.RevocationFailed;
    if (client.connectWithOptions(peer, alpn, .{ .timeout_ms = 500 })) |_| return error.RevokedDialAccepted else |err| if (err != error.PeerRevoked) return err;
    // Unrelated Peer C must still transfer undisturbed!
    try exchangeExact(&unrel_tx, unrel_rx, "c-still-ok-2");

    // Explicit re-enrollment restores ICE relay routes without rebinding; old `c3` cannot revive.
    try client.enrollPeer(peer, &.{.{ .address = logical }});
    try server.enrollPeer(expected_a, &.{});
    if (c3.openStream()) |_| return error.StaleConnRevived else |err| if (err != error.PeerRevoked) return err;
    c3.close();
    s3.close();

    var c4 = try client.connectWithOptions(peer, alpn, .{ .timeout_ms = 4000 });
    defer c4.close();
    var s4 = try server.acceptConnectionWithOptions(alpn, timeout);
    defer s4.close();
    try negotiate(io, &c4, &s4);
    try checkValidatedDirect(io, &c4, 7);
    try checkValidatedDirect(io, &s4, 7);
    var c4_tx = try c4.openStream();
    defer c4_tx.close();
    try c4_tx.writeAllWithOptions("post-reenroll-ice", timeout);
    var s4_rx = try s4.acceptStreamWithOptions(timeout);
    defer s4_rx.close();
    try read(&s4_rx, "post-reenroll-ice");

    // 8. Live `registerProtocol` policy downgrade (`allow_direct_ice: true -> false`):
    //    detaches active ICE on server back to authenticated `.relay` without closing `s4`,
    //    blocks new ICE-route admissions and `negotiateIce`, and re-enabling restores ICE!
    try server.registerProtocol(alpn, .{ .admission_fn = AdmitCtx.check, .admission_ctx = &admit_ctx, .allow_direct_ice = false });
    try checkPath(io, &s4, .relay, 8);
    if (s4.isClosed()) return error.PolicyDowngradeClosedConn;
    if (s4.negotiateIce(&s4_rx, timeout)) return error.DisallowedIceNegotiated else |err| if (err != error.InvalidRoute) return err;
    client.networkChanged();
    try checkPath(io, &c4, .relay, 8);
    try exchangeExact(&c4_tx, &s4_rx, "policy-downgrade-relay");

    // New dial while server policy forbids direct ICE MUST NOT be published.
    {
        var pol_dial: ?net.Connection = null;
        var pol_group: std.Io.Group = .init;
        defer pol_group.cancel(io);
        try pol_group.concurrent(io, struct {
            fn dial(ep: *net.Endpoint, p: net.PeerId, out: *?net.Connection) void {
                if (ep.connectWithOptions(p, alpn, .{ .timeout_ms = 400 })) |c| {
                    out.* = c;
                } else |_| {}
            }
        }.dial, .{ &client, peer, &pol_dial });
        if (server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 180 })) |c| {
            var cc = c;
            cc.close();
            return error.PolicyDowngradeBypassed;
        } else |err| if (err != error.DeadlineExceeded) return err;
        try pol_group.await(io);
        if (pol_dial) |*pd| pd.close();
    }

    // Re-enable policy and confirm fresh ICE negotiation promotes back to `.direct`!
    try server.registerProtocol(alpn, .{ .admission_fn = AdmitCtx.check, .admission_ctx = &admit_ctx, .allow_direct_ice = true });
    try negotiate(io, &c4, &s4);
    try checkValidatedDirect(io, &c4, 9);
    try checkValidatedDirect(io, &s4, 9);
    try exchangeExact(&c4_tx, &s4_rx, "policy-reenabled-direct");

    // The dialer had no local registration for this ALPN. Its first explicit
    // policy must also retire the carrier before registerProtocol returns.
    var expected_server = peer;
    try client.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &expected_server, .allow_direct_ice = false });
    const fallback = c4.pathStatus() orelse return error.Lost;
    if (fallback.active != .relay or fallback.switches != 10) return error.FirstPolicyIgnored;
    server.networkChanged();
    try checkPath(io, &s4, .relay, 10);
    try exchangeExact(&c4_tx, &s4_rx, "first-registration-relay");

    c4_tx.close();
    s4_rx.close();
    c4.close();
    s4.close();

    // Tear down unrelated Peer C and confirm final resource counts are all zero!
    unrel_tx.close();
    unrel_rx.close();
    unrel_rx_opt = null;
    c_unrel_out.close();
    c_unrel_in.close();
    try io.sleep(.fromMilliseconds(50), .awake);

    const end_cli = client.budgetSnapshot();
    const end_srv = server.budgetSnapshot();
    if (end_cli.active_connections != 0 or end_cli.active_streams != 0 or end_cli.active_timers != 0 or end_cli.queued_bytes != 0) return error.FinalClientLeak;
    if (end_srv.active_connections != 0 or end_srv.active_streams != 0 or end_srv.active_timers != 0 or end_srv.queued_bytes != 0) return error.FinalServerLeak;

    std.debug.print(
        "ICE 4B multi-conn ({s}): admissions={d} stalled_bulk={d}+{d}B backpressure=1 bulk_probe(wrote={},pre_recv={},post_ok=1) ctrl_echo(n={d},p50/p95/p99/max={d}/{d}/{d}/{d}us,to={d}) int_echo(n={d},p50/p95/p99/max={d}/{d}/{d}/{d}us,to={d}) direct_held=1 policy_toggle=ok close_either=ok last_owner=ok reenroll_ice=ok unrelated_peer=ok\n",
        .{
            @tagName(family),
            admit_ctx.count.load(.acquire),
            committed0,
            committed1,
            bulk_probe_wrote,
            bulk_probe_pre_recv,
            ctrl_m.samples,
            ctrl_m.p50_us,
            ctrl_m.p95_us,
            ctrl_m.p99_us,
            ctrl_m.max_us,
            ctrl_m.timeouts,
            int_m.samples,
            int_m.p50_us,
            int_m.p95_us,
            int_m.p99_us,
            int_m.max_us,
            int_m.timeouts,
        },
    );
}
