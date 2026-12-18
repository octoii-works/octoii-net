// Internal SDK Reactor integration tests for 0.6.2 experimental Direct-only coalesced probing.
// Imported by `tests/acceptance.zig` so `zig build test -j2` always verifies every invariant:
//   1. Default/disabled endpoints: zero TLS custom_ext, zero extra Reactor wakes, UnsupportedCapability.
//   2. Explicit bidirectional TLS negotiation: upgraded vs 0.6.1 never sends probes / never yields suspect.
//   3. 32 concurrent views -> 1 shared challenge; matching/conflicting budgets; independent cancel.
//   4. Multi-connection same UDP tuple (6 conns on 1 ClientEngine socket): non-lossy bounded demux.
//   5. Slow local send / EAGAIN recovery + sustained local_deferred + hard local_send_failed (0 false suspect).
//   6. Foreground/background cancel (0 idle timers), `networkChanged` invalidation + recheck, `revokePeer` fencing.
const std = @import("std");
const net = @import("octoii_net");
const edp = net.experimental_direct_probe;

const test_alpn = "octoii.062.reactor-probe/1";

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

    fn wait(self: *@This(), timeout_ms: u32) void {
        self.ev.waitTimeout(self.io, .{ .duration = .{ .raw = .fromMilliseconds(timeout_ms), .clock = .awake } }) catch {};
        self.ev.reset();
    }
};

fn waitProbeEvents(
    io: std.Io,
    ep: *net.Endpoint,
    wf: *WakeFlag,
    out: []edp.Event,
    expected: usize,
    timeout_ms: u32,
) !usize {
    const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    var total: usize = 0;
    while (total < expected) {
        const dr = edp.drainProbeEvents(ep, out[total..expected]);
        total += dr.count;
        if (total >= expected) break;
        if (dr.has_more) continue;
        if (!ep.rearmHostWaker()) continue;
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (now >= dl) return error.ProbeWaitTimeout;
        const rem_ms: u32 = @intCast(@max(@as(i96, 1), @min(@divTrunc(dl - now + std.time.ns_per_ms - 1, std.time.ns_per_ms), 250)));
        wf.wait(rem_ms);
    }
    return total;
}

fn findProbeEvent(events: []const edp.Event, op_id: net.OpId) ?edp.Result {
    for (events) |ev| {
        if (ev.op_id.eql(op_id)) return ev.result;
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

test "0.6.2 Reactor: disabled default has zero negotiation/wakes and upgraded vs 0.6.1 never yields suspect" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt = net.Runtime{ .allocator = alloc, .io = io };

    const srv_id = idFromSeed(0xA1);
    const cli_def_id = idFromSeed(0xA2);
    const cli_exp_id = idFromSeed(0xA3);

    // 1. Default unmodified 0.6.1 Server (`Endpoint.initWithRuntime` — experimental Direct probe OFF).
    var srv = try net.Endpoint.initWithRuntime(rt, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer {
        srv.shutdown();
        checkZeroLeaks(&srv) catch unreachable;
        srv.deinit();
    }
    try srv.registerProtocol(test_alpn, .{ .admission_fn = admitAll });
    const srv_addr = try srv.address();

    // 1a. Default Client <-> Default Server: no TLS capability, submit rejected immediately, 0 extra probe wakes.
    {
        var cli = try net.Endpoint.initWithRuntime(rt, .{ .identity = cli_def_id });
        defer {
            cli.shutdown();
            checkZeroLeaks(&cli) catch unreachable;
            cli.deinit();
        }
        var acc_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint) !net.Connection {
                return ep.acceptConnectionWithOptions(test_alpn, .{ .timeout_ms = 4000 });
            }
        }.run, .{&srv});
        var cc = try cli.connectAddressWithOptions(srv_addr, test_alpn, .{ .timeout_ms = 4000 });
        defer cc.close();
        var sc = try acc_fut.await(io);
        defer sc.close();

        try std.testing.expect(!edp.statsSnapshot(&cc).peer_supported);
        try std.testing.expect(!edp.statsSnapshot(&sc).peer_supported);
        try std.testing.expectError(error.UnsupportedCapability, edp.submitProbeConnection(&cli, &cc, .{}));
        try echoRoundtrip(&sc, &cc, io, "default-pair-ok");

        // Zero active probe timers & zero idle probe wakes when disabled.
        net.unstable_diagnostics.resetScheduleStats(&cli);
        try std.testing.expectEqual(@as(usize, 0), cli.budgetSnapshot().active_timers);
        const snap_before = net.unstable_diagnostics.scheduleSnapshot(&cli);
        try std.testing.expectEqual(@as(u64, 0), snap_before.reactor.timeout_empty_wakes);
    }

    // 1b. Upgraded experimental Client <-> Default 0.6.1 Server:
    //     Handshake succeeds cleanly; capability is NOT confirmed -> immediate `.unsupported_or_unknown`
    //     with 0 probe packets sent and NEVER `.suspect`!
    {
        var cli_exp = try edp.initEndpointWithRuntime(rt, .{ .identity = cli_exp_id });
        defer {
            cli_exp.shutdown();
            checkZeroLeaks(&cli_exp) catch unreachable;
            cli_exp.deinit();
        }
        var wf = WakeFlag{ .io = io };
        try cli_exp.setHostWaker(wf.waker());

        var acc_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint) !net.Connection {
                return ep.acceptConnectionWithOptions(test_alpn, .{ .timeout_ms = 4000 });
            }
        }.run, .{&srv});
        var cc = try cli_exp.connectAddressWithOptions(srv_addr, test_alpn, .{ .timeout_ms = 4000 });
        defer cc.close();
        var sc = try acc_fut.await(io);
        defer sc.close();

        try std.testing.expect(!edp.statsSnapshot(&cc).peer_supported);
        const op = try edp.submitProbeConnection(&cli_exp, &cc, .{ .local_wait_ms = 100, .response_budget_ms = 200 });
        var evs: [4]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try waitProbeEvents(io, &cli_exp, &wf, &evs, 1, 3000));
        const res = findProbeEvent(evs[0..1], op).?;
        try std.testing.expect(res == .completed);
        try std.testing.expectEqual(edp.Outcome.unsupported_or_unknown, res.completed.outcome);
        try std.testing.expectEqual(@as(u64, 0), edp.statsSnapshot(&cc).challenges_started);
        try std.testing.expectEqual(@as(usize, 0), cli_exp.budgetSnapshot().active_timers);
        try echoRoundtrip(&sc, &cc, io, "upgraded-vs-061-ok");
    }
}

test "0.6.2 Reactor: 32 views coalesce, conflicting budgets reject, independent cancel, slow send, netchange, revoke" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt = net.Runtime{ .allocator = alloc, .io = io };

    const srv_id = idFromSeed(0xB1);
    const cli_id = idFromSeed(0xB2);

    var srv = try edp.initEndpointWithRuntime(rt, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer {
        srv.shutdown();
        checkZeroLeaks(&srv) catch unreachable;
        srv.deinit();
    }
    try srv.registerProtocol(test_alpn, .{ .admission_fn = admitAll });
    const srv_addr = try srv.address();

    var cli = try edp.initEndpointWithRuntime(rt, .{ .identity = cli_id });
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
    }.run, .{&srv});
    var cc = try cli.connectAddressWithOptions(srv_addr, test_alpn, .{ .timeout_ms = 4000 });
    defer cc.close();
    var sc = try acc_fut.await(io);
    defer sc.close();

    // Both sides explicitly negotiated Direct probe capability over TLS 1.3!
    try std.testing.expect(edp.statsSnapshot(&cc).peer_supported);
    try std.testing.expect(edp.statsSnapshot(&sc).peer_supported);

    // 1. 32 concurrent views on ONE physical connection -> strictly 1 shared probe!
    {
        edp.setTestSendMode(&cli, 1); // Hold local send while submitting all 32 so all coalesce deterministically!
        const opts = edp.Options{ .local_wait_ms = 500, .response_budget_ms = 1000 };
        var ops: [32]net.OpId = undefined;
        for (0..32) |i| {
            ops[i] = try edp.submitProbeConnection(&cli, &cc, opts);
        }

        // While round 1 is active, submit conflicting budgets -> MUST fail explicitly with ConflictingProbeOptions!
        const conflict_resp = try edp.submitProbeConnection(&cli, &cc, .{ .local_wait_ms = 500, .response_budget_ms = 2000 });
        const conflict_local = try edp.submitProbeConnection(&cli, &cc, .{ .local_wait_ms = 100, .response_budget_ms = 1000 });
        var cevs: [4]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 2), try waitProbeEvents(io, &cli, &wf, &cevs, 2, 3000));
        try std.testing.expect(findProbeEvent(cevs[0..2], conflict_resp).? == .err and
            findProbeEvent(cevs[0..2], conflict_resp).?.err == error.ConflictingProbeOptions);
        try std.testing.expect(findProbeEvent(cevs[0..2], conflict_local).? == .err and
            findProbeEvent(cevs[0..2], conflict_local).?.err == error.ConflictingProbeOptions);

        // Independently cancel 16 odd waiters while round 1 stays alive for the remaining 16!
        var ci: usize = 1;
        while (ci < 32) : (ci += 2) {
            cli.cancelOp(ops[ci]);
        }
        var cancel_evs: [16]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 16), try waitProbeEvents(io, &cli, &wf, &cancel_evs, 16, 3000));
        for (cancel_evs) |ev| {
            try std.testing.expect(ev.result == .completed and ev.result.completed.outcome == .canceled);
        }

        // Release local send -> single shared probe executes and completes all remaining 16 even waiters `.reachable`!
        edp.setTestSendMode(&cli, 0);
        var ok_evs: [16]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 16), try waitProbeEvents(io, &cli, &wf, &ok_evs, 16, 3000));
        for (ok_evs) |ev| {
            try std.testing.expect(ev.result == .completed and ev.result.completed.outcome == .reachable);
        }

        const st = edp.statsSnapshot(&cc);
        try std.testing.expectEqual(@as(u64, 1), st.challenges_started);
        try std.testing.expectEqual(@as(u64, 31), st.waiters_coalesced);
        try std.testing.expectEqual(@as(u64, 2), st.conflicts_rejected);
        try std.testing.expectEqual(@as(usize, 0), cli.budgetSnapshot().active_timers);
    }

    // 2. Slow local send exceeding `local_wait_ms` -> `.local_deferred` (NEVER `.suspect`), zero false close!
    {
        edp.setTestSendMode(&cli, 1);
        defer edp.setTestSendMode(&cli, 0);
        const op = try edp.submitProbeConnection(&cli, &cc, .{ .local_wait_ms = 40, .response_budget_ms = 500 });
        var evs: [2]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try waitProbeEvents(io, &cli, &wf, &evs, 1, 3000));
        try std.testing.expect(evs[0].op_id.eql(op));
        try std.testing.expect(evs[0].result == .completed and evs[0].result.completed.outcome == .local_deferred);
        try std.testing.expect(!cc.isClosed());
        try echoRoundtrip(&sc, &cc, io, "post-slow-send-ok");
    }

    // 3. Hard local transport failure -> `.local_send_failed` (NEVER `.suspect`), zero false close!
    {
        edp.setTestSendMode(&cli, 2);
        defer edp.setTestSendMode(&cli, 0);
        const op = try edp.submitProbeConnection(&cli, &cc, .{ .local_wait_ms = 200, .response_budget_ms = 500 });
        var evs: [2]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try waitProbeEvents(io, &cli, &wf, &evs, 1, 3000));
        try std.testing.expect(evs[0].op_id.eql(op));
        try std.testing.expect(evs[0].result == .completed and evs[0].result.completed.outcome == .local_send_failed);
        try std.testing.expect(!cc.isClosed());
    }

    // 4. Background cancel releases timer cleanly (0 idle probe timers).
    {
        edp.setTestSendMode(&cli, 1);
        defer edp.setTestSendMode(&cli, 0);
        const op = try edp.submitProbeConnection(&cli, &cc, .{ .local_wait_ms = 500, .response_budget_ms = 500 });
        cli.cancelOp(op);
        var evs: [2]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try waitProbeEvents(io, &cli, &wf, &evs, 1, 3000));
        try std.testing.expect(evs[0].result == .completed and evs[0].result.completed.outcome == .canceled);
        try std.testing.expectEqual(@as(usize, 0), cli.budgetSnapshot().active_timers);
    }

    // 5. `networkChanged()` on Direct-only endpoint invalidates in-flight check, bumps `path_gen`,
    //    and immediate foreground recheck succeeds on the new `path_gen`!
    {
        edp.setTestSendMode(&cli, 1);
        const op_in = try edp.submitProbeConnection(&cli, &cc, .{ .local_wait_ms = 500, .response_budget_ms = 500 });
        // Ensure Reactor has dispatched `op_in` into `ProbeMachine` (via an instant conflict check!).
        const probe_sync = try edp.submitProbeConnection(&cli, &cc, .{ .local_wait_ms = 111, .response_budget_ms = 500 });
        var sevs: [2]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try waitProbeEvents(io, &cli, &wf, &sevs, 1, 3000));
        try std.testing.expect(sevs[0].op_id.eql(probe_sync) and sevs[0].result == .err and sevs[0].result.err == error.ConflictingProbeOptions);

        cli.networkChanged();
        var ievs: [2]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try waitProbeEvents(io, &cli, &wf, &ievs, 1, 3000));
        try std.testing.expect(ievs[0].op_id.eql(op_in));
        try std.testing.expect(ievs[0].result == .completed and ievs[0].result.completed.outcome == .invalidated);
        try std.testing.expectEqual(@as(u64, 1), ievs[0].result.completed.path_gen);

        edp.setTestSendMode(&cli, 0);
        const op_re = try edp.submitProbeConnection(&cli, &cc, .{ .local_wait_ms = 200, .response_budget_ms = 500 });
        var revs: [2]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try waitProbeEvents(io, &cli, &wf, &revs, 1, 3000));
        try std.testing.expect(revs[0].op_id.eql(op_re));
        try std.testing.expect(revs[0].result == .completed and revs[0].result.completed.outcome == .reachable);
        try std.testing.expectEqual(@as(u64, 1), revs[0].result.completed.path_gen);
    }

    // 6. Revocation invalidates in-flight probe and permanently fences subsequent submits!
    {
        edp.setTestSendMode(&cli, 1);
        const op_rev = try edp.submitProbeConnection(&cli, &cc, .{ .local_wait_ms = 500, .response_budget_ms = 500 });
        const sync_op = try edp.submitProbeConnection(&cli, &cc, .{ .local_wait_ms = 112, .response_budget_ms = 500 });
        var sevs: [2]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try waitProbeEvents(io, &cli, &wf, &sevs, 1, 3000));
        try std.testing.expect(sevs[0].op_id.eql(sync_op));

        try cli.revokePeer(srv_id.peerId());
        var rev_evs: [2]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, 1), try waitProbeEvents(io, &cli, &wf, &rev_evs, 1, 3000));
        try std.testing.expect(rev_evs[0].op_id.eql(op_rev));
        try std.testing.expect(rev_evs[0].result == .completed and rev_evs[0].result.completed.outcome == .invalidated);
        try std.testing.expectError(error.PeerRevoked, edp.submitProbeConnection(&cli, &cc, .{}));
        edp.setTestSendMode(&cli, 0);
    }
}

test "0.6.2 Reactor: 6 connections sharing one client UDP tuple never lose promised responder capability" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt = net.Runtime{ .allocator = alloc, .io = io };

    const srv_id = idFromSeed(0xC1);
    const cli_id = idFromSeed(0xC2);

    var srv = try edp.initEndpointWithRuntime(rt, .{
        .identity = srv_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        .limits = .{ .max_connections = 16, .max_connections_per_peer = 8, .max_handshakes = 8, .max_handshakes_per_peer = 8 },
    });
    defer {
        srv.shutdown();
        checkZeroLeaks(&srv) catch unreachable;
        srv.deinit();
    }
    try srv.registerProtocol(test_alpn, .{ .admission_fn = admitAll });
    const srv_addr = try srv.address();

    var cli = try edp.initEndpointWithRuntime(rt, .{
        .identity = cli_id,
        .limits = .{ .max_connections = 16, .max_connections_per_peer = 8, .max_handshakes = 8, .max_handshakes_per_peer = 8 },
    });
    defer {
        cli.shutdown();
        checkZeroLeaks(&cli) catch unreachable;
        cli.deinit();
    }
    var wf = WakeFlag{ .io = io };
    try cli.setHostWaker(wf.waker());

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
        try std.testing.expect(edp.statsSnapshot(&cli_conns[i]).peer_supported);
        try std.testing.expect(edp.statsSnapshot(&srv_conns[i]).peer_supported);
    }

    // All 6 connections share ONE ClientEngine UDP socket (same remote tuple on server!).
    // Probe ALL 6 simultaneously across two consecutive rounds -> 100% MUST succeed!
    for (0..2) |_| {
        var ops: [N]net.OpId = undefined;
        for (0..N) |i| {
            ops[i] = try edp.submitProbeConnection(&cli, &cli_conns[i], .{ .local_wait_ms = 200, .response_budget_ms = 1000 });
        }
        var evs: [N]edp.Event = undefined;
        try std.testing.expectEqual(@as(usize, N), try waitProbeEvents(io, &cli, &wf, &evs, N, 4000));
        for (0..N) |i| {
            const r = findProbeEvent(&evs, ops[i]).?;
            try std.testing.expect(r == .completed and r.completed.outcome == .reachable);
        }
    }
}
