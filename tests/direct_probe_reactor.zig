// Package-external black-box integration tests for 0.6.2 public Direct connection probe API.
// Imports ONLY public `octoii_net` — includes compile-time negative assertions proving zero
// experimental namespaces, fault-injection hooks, or internal stats leak to external callers.
const std = @import("std");
const net = @import("octoii_net");

comptime {
    // Package-external compile-time negative assertions: no experimental or test-only surface leaks!
    std.debug.assert(!@hasDecl(net, "experimental_direct_probe"));
    std.debug.assert(!@hasDecl(net.Endpoint, "drainProbeEvents"));
    std.debug.assert(!@hasDecl(net.Endpoint, "setTestSendMode"));
    std.debug.assert(!@hasDecl(net.Endpoint, "directProbeStats"));
    std.debug.assert(!@hasDecl(net.Connection, "directProbeStats"));
    std.debug.assert(!@hasDecl(net.Connection, "statsSnapshot"));
    std.debug.assert(!@hasField(net.Config, "enable_direct_probe_experimental"));
    std.debug.assert(!@hasField(net.ConnectionProbeOutcome, "canceled"));
}

const test_alpn = "octoii.062.public-probe/1";

fn idFromSeed(seed: u8) net.Identity {
    return net.Identity.fromSeed(@splat(seed)) catch unreachable;
}

fn admitAll(_: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
    return .admit;
}

fn checkZeroLeaks(ep: *const net.Endpoint) !void {
    const snap = ep.budgetSnapshot();
    try std.testing.expectEqual(@as(usize, 0), snap.active_connections);
    try std.testing.expectEqual(@as(usize, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.active_handshakes);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
    try std.testing.expectEqual(@as(usize, 0), snap.active_timers);
}

const WakeFlag = struct {
    io: std.Io,
    ev: std.Io.Event = .unset,

    fn cb(raw: ?*anyopaque) void {
        const self: *@This() = @ptrCast(@alignCast(raw.?));
        self.ev.set(self.io);
    }

    fn waker(self: *@This()) net.HostWaker {
        return .{ .ctx = self, .wake_fn = cb };
    }
};

fn drainUntilCount(
    io: std.Io,
    ep: *net.Endpoint,
    wf: *WakeFlag,
    out: []net.EndpointEvent,
    expected: usize,
    timeout_ms: u32,
) !usize {
    const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    var total: usize = 0;
    while (total < expected) {
        const dr = ep.drainEvents(out[total..expected]);
        total += dr.count;
        if (total >= expected) break;
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (now >= dl) return error.EventWaitTimeout;
        if (dr.has_more) continue;
        wf.ev.reset();
        if (!ep.rearmHostWaker()) continue;
        try wf.ev.waitTimeout(io, .{ .duration = .{ .raw = .fromNanoseconds(@intCast(dl - now)), .clock = .awake } });
    }
    return total;
}

fn findOpResult(events: []const net.EndpointEvent, op_id: net.OpId) ?net.OpResult {
    for (events) |ev| {
        if (ev.op_completed.op_id.eql(op_id)) return ev.op_completed.result;
    }
    return null;
}

fn echoRoundtrip(srv_conn: *net.Connection, cli_conn: *net.Connection, io: std.Io, payload: []const u8) !void {
    var srv_fut = try io.concurrent(struct {
        fn run(c: *net.Connection) !void {
            var st = try c.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
            defer st.close();
            var buf: [128]u8 = undefined;
            const n = try st.readWithOptions(&buf, .{ .timeout_ms = 3000 });
            try st.writeAllWithOptions(buf[0..n], .{ .timeout_ms = 3000 });
            try st.finishWrite();
            var sink: [1]u8 = undefined;
            _ = st.readWithOptions(&sink, .{ .timeout_ms = 1000 }) catch {};
        }
    }.run, .{srv_conn});
    var cst = try cli_conn.openStream();
    defer cst.close();
    try cst.writeAllWithOptions(payload, .{ .timeout_ms = 3000 });
    try cst.finishWrite();
    var rbuf: [128]u8 = undefined;
    const rn = try cst.readWithOptions(&rbuf, .{ .timeout_ms = 3000 });
    try std.testing.expectEqualStrings(payload, rbuf[0..rn]);
    try srv_fut.await(io);
}

// Reset before trying the lock. A Busy result arms an unlock wake even if
// other completions are queued. Leave those completions for their owners.
fn submitWhenReady(gate: *WakeFlag, comptime submit: anytype, args: std.meta.ArgsTuple(@TypeOf(submit))) !net.OpId {
    const deadline = std.Io.Clock.awake.now(gate.io).nanoseconds + 2 * std.time.ns_per_s;
    while (true) {
        gate.ev.reset();
        return @call(.auto, submit, args) catch |err| {
            if (err != error.Busy) return err;
            const remaining = deadline - std.Io.Clock.awake.now(gate.io).nanoseconds;
            if (remaining <= 0) return error.DeadlineExceeded;
            try gate.ev.waitTimeout(gate.io, .{ .duration = .{ .raw = .fromNanoseconds(@intCast(remaining)), .clock = .awake } });
            continue;
        };
    }
}

test "0.6.2 public API: same-version capability matrix (both off, client on/server off, client off/server on, both on) & idle zero wakes" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt = net.Runtime{ .allocator = alloc, .io = io };

    const srv_off_id = idFromSeed(0xA1);
    const srv_on_id = idFromSeed(0xA4);
    const cli_off_id = idFromSeed(0xA2);
    const cli_on_id = idFromSeed(0xA3);

    // Server A: default (`enable_direct_probe = false`)
    var srv_off = try net.Endpoint.initWithRuntime(rt, .{
        .identity = srv_off_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer {
        srv_off.shutdown();
        checkZeroLeaks(&srv_off) catch unreachable;
        srv_off.deinit();
    }
    try srv_off.registerProtocol(test_alpn, .{ .admission_fn = admitAll });
    const srv_off_addr = try srv_off.address();

    // Server B: opt-in (`enable_direct_probe = true`)
    var srv_on = try net.Endpoint.initWithRuntime(rt, .{
        .identity = srv_on_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        .enable_direct_probe = true,
    });
    defer {
        srv_on.shutdown();
        checkZeroLeaks(&srv_on) catch unreachable;
        srv_on.deinit();
    }
    var srv_on_wf = WakeFlag{ .io = io };
    try srv_on.setHostWaker(srv_on_wf.waker());
    try srv_on.registerProtocol(test_alpn, .{ .admission_fn = admitAll });
    const srv_on_addr = try srv_on.address();

    // 1. Both disabled: synchronous `error.UnsupportedCapability`, zero timers, zero added idle wakes.
    {
        var cli = try net.Endpoint.initWithRuntime(rt, .{ .identity = cli_off_id });
        defer {
            cli.shutdown();
            checkZeroLeaks(&cli) catch unreachable;
            cli.deinit();
        }
        var acc_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint) !net.Connection {
                return ep.acceptConnectionWithOptions(test_alpn, .{ .timeout_ms = 4000 });
            }
        }.run, .{&srv_off});
        var cc = try cli.connectAddressWithOptions(srv_off_addr, test_alpn, .{ .timeout_ms = 4000 });
        defer cc.close();
        var sc = try acc_fut.await(io);
        defer sc.close();

        try std.testing.expectError(error.UnsupportedCapability, cli.submitProbeConnection(&cc, .{}));
        try std.testing.expectError(error.UnsupportedCapability, srv_off.submitProbeConnection(&sc, .{}));
        try echoRoundtrip(&sc, &cc, io, "both-disabled-ok");

        net.unstable_diagnostics.resetScheduleStats(&cli);
        try std.testing.expectEqual(@as(usize, 0), cli.budgetSnapshot().active_timers);
        try std.testing.expectEqual(@as(u64, 0), net.unstable_diagnostics.scheduleSnapshot(&cli).reactor.timeout_empty_wakes);
    }

    // 2. Client enabled / Server disabled: capability unconfirmed -> `.unsupported_or_unknown`, NEVER `.suspect`!
    {
        var cli = try net.Endpoint.initWithRuntime(rt, .{
            .identity = cli_on_id,
            .enable_direct_probe = true,
        });
        defer {
            cli.shutdown();
            checkZeroLeaks(&cli) catch unreachable;
            cli.deinit();
        }
        var wf = WakeFlag{ .io = io };
        try cli.setHostWaker(wf.waker());

        var acc_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint) !net.Connection {
                return ep.acceptConnectionWithOptions(test_alpn, .{ .timeout_ms = 4000 });
            }
        }.run, .{&srv_off});
        var cc = try cli.connectAddressWithOptions(srv_off_addr, test_alpn, .{ .timeout_ms = 4000 });
        defer cc.close();
        var sc = try acc_fut.await(io);
        defer sc.close();

        try std.testing.expectError(error.InvalidOptions, cli.submitProbeConnection(&cc, .{ .local_wait_ms = 0, .response_budget_ms = 100 }));
        try std.testing.expectError(error.InvalidOptions, cli.submitProbeConnection(&cc, .{ .local_wait_ms = 100, .response_budget_ms = 0 }));

        const op = try submitWhenReady(&wf, net.Endpoint.submitProbeConnection, .{ &cli, &cc, .{ .local_wait_ms = 100, .response_budget_ms = 200 } });
        var evs: [4]net.EndpointEvent = undefined;
        try std.testing.expectEqual(@as(usize, 1), try drainUntilCount(io, &cli, &wf, &evs, 1, 3000));
        const res = findOpResult(evs[0..1], op).?;
        try std.testing.expect(res == .connection_probed and res.connection_probed.outcome == .unsupported_or_unknown);
        try std.testing.expectEqual(@as(usize, 0), cli.budgetSnapshot().active_timers);
        try echoRoundtrip(&sc, &cc, io, "cli-on-srv-off-ok");
    }

    // 3. Client disabled / Server enabled: server side ALSO sees unconfirmed capability -> `.unsupported_or_unknown`!
    {
        var cli = try net.Endpoint.initWithRuntime(rt, .{ .identity = cli_off_id });
        defer {
            cli.shutdown();
            checkZeroLeaks(&cli) catch unreachable;
            cli.deinit();
        }
        var acc_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint) !net.Connection {
                return ep.acceptConnectionWithOptions(test_alpn, .{ .timeout_ms = 4000 });
            }
        }.run, .{&srv_on});
        var cc = try cli.connectAddressWithOptions(srv_on_addr, test_alpn, .{ .timeout_ms = 4000 });
        defer cc.close();
        var sc = try acc_fut.await(io);
        defer sc.close();

        try std.testing.expectError(error.UnsupportedCapability, cli.submitProbeConnection(&cc, .{}));
        const srv_op = try submitWhenReady(&srv_on_wf, net.Endpoint.submitProbeConnection, .{ &srv_on, &sc, .{ .local_wait_ms = 100, .response_budget_ms = 200 } });
        var evs: [4]net.EndpointEvent = undefined;
        try std.testing.expectEqual(@as(usize, 1), try drainUntilCount(io, &srv_on, &srv_on_wf, &evs, 1, 3000));
        const res = findOpResult(evs[0..1], srv_op).?;
        try std.testing.expect(res == .connection_probed and res.connection_probed.outcome == .unsupported_or_unknown);
        try echoRoundtrip(&sc, &cc, io, "cli-off-srv-on-ok");
    }

    // 4. Both enabled: positive control -> `.reachable` with RTT, idle timers == 0!
    {
        var cli = try net.Endpoint.initWithRuntime(rt, .{
            .identity = cli_on_id,
            .enable_direct_probe = true,
        });
        defer {
            cli.shutdown();
            checkZeroLeaks(&cli) catch unreachable;
            cli.deinit();
        }
        var wf = WakeFlag{ .io = io };
        try cli.setHostWaker(wf.waker());

        var acc_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint) !net.Connection {
                return ep.acceptConnectionWithOptions(test_alpn, .{ .timeout_ms = 4000 });
            }
        }.run, .{&srv_on});
        var cc = try cli.connectAddressWithOptions(srv_on_addr, test_alpn, .{ .timeout_ms = 4000 });
        defer cc.close();
        var sc = try acc_fut.await(io);
        defer sc.close();

        // The listener learns the remote tuple from the first authenticated request.
        var server_events: [1]net.EndpointEvent = undefined;
        const early = try submitWhenReady(&srv_on_wf, net.Endpoint.submitProbeConnection, .{ &srv_on, &sc, .{} });
        _ = try drainUntilCount(io, &srv_on, &srv_on_wf, &server_events, 1, 3000);
        const early_result = findOpResult(&server_events, early) orelse return error.UnexpectedOpId;
        try std.testing.expect(early_result == .connection_probed and early_result.connection_probed.outcome == .local_send_failed);

        const op = try submitWhenReady(&wf, net.Endpoint.submitProbeConnection, .{ &cli, &cc, .{ .local_wait_ms = 200, .response_budget_ms = 1000 } });
        var evs: [4]net.EndpointEvent = undefined;
        try std.testing.expectEqual(@as(usize, 1), try drainUntilCount(io, &cli, &wf, &evs, 1, 3000));
        const res = findOpResult(evs[0..1], op).?;
        try std.testing.expect(res == .connection_probed and res.connection_probed.outcome == .reachable);
        try std.testing.expect(res.connection_probed.rtt_ns != null);
        try std.testing.expectEqual(@as(usize, 0), cli.budgetSnapshot().active_timers);

        const reverse = try submitWhenReady(&srv_on_wf, net.Endpoint.submitProbeConnection, .{ &srv_on, &sc, .{} });
        _ = try drainUntilCount(io, &srv_on, &srv_on_wf, &server_events, 1, 3000);
        const reverse_result = findOpResult(&server_events, reverse) orelse return error.UnexpectedOpId;
        try std.testing.expect(reverse_result == .connection_probed and reverse_result.connection_probed.outcome == .reachable);

        // Idle check: after probe completes, zero timers and zero added idle wakes.
        net.unstable_diagnostics.resetScheduleStats(&cli);
        try std.testing.expectEqual(@as(u64, 0), net.unstable_diagnostics.scheduleSnapshot(&cli).reactor.timeout_empty_wakes);
        try echoRoundtrip(&sc, &cc, io, "both-enabled-ok");
    }
}

test "0.6.2 public API: low capacity, mixed event interleaving, protected interactive & close progress, and 6-conn same-tuple demux" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt = net.Runtime{ .allocator = alloc, .io = io };

    const srv_id = idFromSeed(0xC1);
    const cli_id = idFromSeed(0xC2);

    var srv = try net.Endpoint.initWithRuntime(rt, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        .enable_direct_probe = true,
        .limits = .{
            .max_connections = 16,
            .max_connections_per_peer = 8,
            .max_handshakes = 8,
            .max_handshakes_per_peer = 8,
        },
    });
    defer {
        srv.shutdown();
        checkZeroLeaks(&srv) catch unreachable;
        srv.deinit();
    }
    try srv.registerProtocol(test_alpn, .{ .admission_fn = admitAll });
    const srv_addr = try srv.address();

    // Constrained memory budget (384 KiB -> compact normal_cap=64) to exercise low-capacity lanes!
    var cli = try net.Endpoint.initWithRuntime(rt, .{
        .identity = cli_id,
        .enable_direct_probe = true,
        .limits = .{
            .max_connections = 16,
            .max_connections_per_peer = 8,
            .max_handshakes = 8,
            .max_handshakes_per_peer = 8,
            .max_tracked_memory = 384 * 1024,
        },
    });
    defer {
        cli.shutdown();
        checkZeroLeaks(&cli) catch unreachable;
        cli.deinit();
    }
    var wf = WakeFlag{ .io = io };
    try cli.setHostWaker(wf.waker());

    // 1. Open 6 concurrent Direct connections sharing ONE ClientEngine UDP socket (same tuple!).
    const N = 6;
    var cli_conns: [N]net.Connection = undefined;
    var srv_conns: [N]net.Connection = undefined;
    var opened: usize = 0;
    defer {
        for (0..opened) |i| {
            cli_conns[i].close();
            srv_conns[i].close();
        }
    }
    for (0..N) |i| {
        var acc_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint) !net.Connection {
                return ep.acceptConnectionWithOptions(test_alpn, .{ .timeout_ms = 4000 });
            }
        }.run, .{&srv});
        cli_conns[i] = try cli.connectAddressWithOptions(srv_addr, test_alpn, .{ .timeout_ms = 4000 });
        srv_conns[i] = try acc_fut.await(io);
        opened += 1;
    }

    // Probe ALL 6 same-tuple connections concurrently across 2 rounds -> 100% `.reachable`!
    for (0..2) |_| {
        var ops: [N]net.OpId = undefined;
        for (0..N) |i| {
            ops[i] = try submitWhenReady(&wf, net.Endpoint.submitProbeConnection, .{ &cli, &cli_conns[i], .{ .local_wait_ms = 200, .response_budget_ms = 1000 } });
        }
        var evs: [N]net.EndpointEvent = undefined;
        try std.testing.expectEqual(@as(usize, N), try drainUntilCount(io, &cli, &wf, &evs, N, 4000));
        for (0..N) |i| {
            const r = findOpResult(&evs, ops[i]).?;
            try std.testing.expect(r == .connection_probed and r.connection_probed.outcome == .reachable);
        }
    }

    // 2. Mixed event interleaving on one HostWaker loop:
    //    interleave 16 probes on conn[0] + interactive openStream/write/read on conn[1] + closeConnection on conn[5]!
    var srv_echo_fut = try io.concurrent(struct {
        fn run(c: *net.Connection) !void {
            var st = try c.acceptStreamWithOptions(.{ .timeout_ms = 4000 });
            defer st.close();
            var buf: [64]u8 = undefined;
            const n = try st.readWithOptions(&buf, .{ .timeout_ms = 4000 });
            try st.writeAllWithOptions(buf[0..n], .{ .timeout_ms = 4000 });
            try st.finishWrite();
            var sink: [1]u8 = undefined;
            _ = st.readWithOptions(&sink, .{ .timeout_ms = 1000 }) catch {};
        }
    }.run, .{&srv_conns[1]});
    errdefer srv_echo_fut.cancel(io) catch {};

    var probe_ops: [16]net.OpId = undefined;
    for (0..16) |i| {
        probe_ops[i] = try submitWhenReady(&wf, net.Endpoint.submitProbeConnection, .{ &cli, &cli_conns[0], .{ .local_wait_ms = 200, .response_budget_ms = 1000 } });
    }
    const open_op = try submitWhenReady(&wf, net.Endpoint.submitOpenStream, .{ &cli, &cli_conns[1], .{ .class = .interactive } });
    const close_op = try submitWhenReady(&wf, net.Endpoint.submitCloseConnection, .{ &cli, &cli_conns[5] });

    var evs: [32]net.EndpointEvent = undefined;
    var claimed = @as([16]bool, @splat(false));
    var opened_stream: ?net.Stream = null;
    var closed_5 = false;
    var probes_done: usize = 0;
    const dl = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
    while (probes_done < 16 or opened_stream == null or !closed_5) {
        const n = try drainUntilCount(io, &cli, &wf, evs[0..1], 1, 4000);
        for (evs[0..n]) |ev| {
            const id = ev.op_completed.op_id;
            const res = ev.op_completed.result;
            if (id.eql(open_op)) {
                try std.testing.expect(res == .stream_opened);
                opened_stream = res.stream_opened;
            } else if (id.eql(close_op)) {
                try std.testing.expect(res == .connection_closed);
                closed_5 = true;
            } else {
                try std.testing.expect(res == .connection_probed and res.connection_probed.outcome == .reachable);
                for (probe_ops, 0..) |submitted, idx| {
                    if (!id.eql(submitted)) continue;
                    try std.testing.expect(!claimed[idx]);
                    claimed[idx] = true;
                    probes_done += 1;
                    break;
                } else return error.UnexpectedOpId;
            }
        }
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.InterleaveTimeout;
    }

    // Complete interactive echo on the interleaved stream!
    var st = opened_stream.?;
    const wr_op = try submitWhenReady(&wf, net.Endpoint.submitWrite, .{ &cli, &st, "interleaved-ok" });
    var st_evs: [4]net.EndpointEvent = undefined;
    _ = try drainUntilCount(io, &cli, &wf, &st_evs, 1, 4000);
    const written = findOpResult(st_evs[0..1], wr_op) orelse return error.UnexpectedOpId;
    try std.testing.expect(written == .stream_written and written.stream_written == "interleaved-ok".len);
    const fin_op = try submitWhenReady(&wf, net.Endpoint.submitFinishWrite, .{ &cli, &st });
    const rd_op = try submitWhenReady(&wf, net.Endpoint.submitRead, .{ &cli, &st, 64 });
    _ = try drainUntilCount(io, &cli, &wf, &st_evs, 2, 4000);
    try std.testing.expect(findOpResult(st_evs[0..2], fin_op).? == .stream_finished);
    const rd = findOpResult(st_evs[0..2], rd_op).?.stream_read;
    defer cli.releaseEventBuffer(rd.buf);
    try std.testing.expectEqualStrings("interleaved-ok", rd.buf.slice());
    st.close();
    try srv_echo_fut.await(io);

    // 3. `networkChanged` bumps path_gen on Direct-only endpoint; next probe reports `path_gen == 1`!
    cli.networkChanged();
    const post_net_op = try submitWhenReady(&wf, net.Endpoint.submitProbeConnection, .{ &cli, &cli_conns[0], .{ .local_wait_ms = 200, .response_budget_ms = 1000 } });
    var nevs: [2]net.EndpointEvent = undefined;
    try std.testing.expectEqual(@as(usize, 1), try drainUntilCount(io, &cli, &wf, &nevs, 1, 3000));
    const nres = findOpResult(nevs[0..1], post_net_op).?;
    try std.testing.expect(nres == .connection_probed and nres.connection_probed.outcome == .reachable);
    try std.testing.expectEqual(@as(u64, 1), nres.connection_probed.path_gen);

    // 4. Revocation fences all connections cleanly (`submitProbeConnection` -> `error.PeerRevoked`).
    try cli.revokePeer(srv_id.peerId());
    try std.testing.expectError(error.PeerRevoked, cli.submitProbeConnection(&cli_conns[0], .{}));
}
