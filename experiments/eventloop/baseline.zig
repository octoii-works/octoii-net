// Stage 6B.5 Milestone 1: Scheduling Baseline & Governance Benchmark.
// Measures unchanged (and later governed) SDK internal scheduling behavior
// across idle and active windows for Direct UDP, standalone Relay, and optional ICE.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("octoii_net");

extern "c" fn octoii_el_sample_proc(
    curr_rss_bytes: *u64,
    peak_rss_bytes: *u64,
    fd_count: *i32,
    thread_count: *i32,
    cpu_user_us: *u64,
    cpu_sys_us: *u64,
) i32;

const ProcSample = struct {
    curr_rss_bytes: u64 = 0,
    peak_rss_bytes: u64 = 0,
    fds: i32 = -1,
    threads: i32 = -1,
    cpu_user_us: u64 = 0,
    cpu_sys_us: u64 = 0,

    fn capture() !ProcSample {
        var s: ProcSample = .{};
        if (octoii_el_sample_proc(
            &s.curr_rss_bytes,
            &s.peak_rss_bytes,
            &s.fds,
            &s.threads,
            &s.cpu_user_us,
            &s.cpu_sys_us,
        ) != 0) return error.ProcSampleFailed;
        return s;
    }
};

const alpn = "octoii.el-bench/v1";
const io_opts = net.IoOptions{ .timeout_ms = 5000 };

fn admitAll(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
    return .admit;
}

fn printEngineStats(label: []const u8, e: net.unstable_diagnostics.EngineWakeStats) void {
    std.debug.print(
        "  {s}: turns={d} empty={d} udp_rx={d} ctrl={d} to_empty={d} to_work={d} cancel={d} wait_ms=[{d}..{d},last={d}] ssl_raw(inf={d},gt20ms={d})\n",
        .{
            label,
            e.turns,
            e.empty_turns,
            e.udp_rx_wakes,
            e.control_wakes,
            e.timeout_empty_wakes,
            e.timeout_work_wakes,
            e.cancel_wakes,
            e.min_wait_ms,
            e.max_wait_ms,
            e.last_wait_ms,
            e.ssl_timeout_infinite,
            e.ssl_timeout_gt20ms,
        },
    );
}

fn printWindowReport(
    name: []const u8,
    wall_ms: u64,
    before_p: ProcSample,
    after_p: ProcSample,
    srv_s: net.unstable_diagnostics.ScheduleSnapshot,
    cli_s: net.unstable_diagnostics.ScheduleSnapshot,
) void {
    const du = after_p.cpu_user_us -| before_p.cpu_user_us;
    const ds = after_p.cpu_sys_us -| before_p.cpu_sys_us;
    const cpu_total_us = du + ds;
    const cpu_pct_x10: u64 = if (wall_ms > 0) (cpu_total_us * 1000) / (wall_ms * 1000) else 0;
    std.debug.print(
        "\n[WINDOW {s}] wall={d}ms cpu_user={d}.{d:0>3}ms cpu_sys={d}.{d:0>3}ms cpu_total={d}.{d:0>3}ms (~{d}.{d}% of 1 core) rss={d}KiB(peak={d}KiB) fds={d}->{d} threads={d}->{d} sync_wait_to(srv={d},cli={d})\n",
        .{
            name,
            wall_ms,
            du / 1000,
            du % 1000,
            ds / 1000,
            ds % 1000,
            cpu_total_us / 1000,
            cpu_total_us % 1000,
            cpu_pct_x10 / 10,
            cpu_pct_x10 % 10,
            after_p.curr_rss_bytes / 1024,
            after_p.peak_rss_bytes / 1024,
            before_p.fds,
            after_p.fds,
            before_p.threads,
            after_p.threads,
            srv_s.sync_wait_timeouts,
            cli_s.sync_wait_timeouts,
        },
    );
    printEngineStats("srv.listener", srv_s.listener);
    if (srv_s.relay_link.turns > 0) printEngineStats("srv.relay   ", srv_s.relay_link);
    printEngineStats("cli.client  ", cli_s.client);
    if (cli_s.relay_link.turns > 0) printEngineStats("cli.relay   ", cli_s.relay_link);
    if (srv_s.cmd_submits > 0 or cli_s.cmd_submits > 0) {
        const srv_wait_us = if (srv_s.cmd_submits > 0) (srv_s.cmd_submit_wait_ns / srv_s.cmd_submits) / 1000 else 0;
        const srv_exec_us = if (srv_s.cmd_submits > 0) (srv_s.cmd_exec_ns / srv_s.cmd_submits) / 1000 else 0;
        const cli_wait_us = if (cli_s.cmd_submits > 0) (cli_s.cmd_submit_wait_ns / cli_s.cmd_submits) / 1000 else 0;
        const cli_exec_us = if (cli_s.cmd_submits > 0) (cli_s.cmd_exec_ns / cli_s.cmd_submits) / 1000 else 0;
        std.debug.print(
            "  cmd_cost: srv(n={d}, wait_avg={d}us, exec_avg={d}us) cli(n={d}, wait_avg={d}us, exec_avg={d}us)\n",
            .{ srv_s.cmd_submits, srv_wait_us, srv_exec_us, cli_s.cmd_submits, cli_wait_us, cli_exec_us },
        );
    }
}

fn percentileIdx(n: usize, num: usize, den: usize) usize {
    if (n == 0) return 0;
    const rank = (n * num + den - 1) / den;
    return if (rank == 0) 0 else @min(n - 1, rank - 1);
}

fn readExact(st: *net.Stream, dst: []u8) !void {
    var off: usize = 0;
    while (off < dst.len) {
        const n = try st.readWithOptions(dst[off..], io_opts);
        if (n == 0) return error.UnexpectedEof;
        off += n;
    }
}

fn runEchoServerTask(st: *net.Stream, rounds: usize, payload_len: usize, err_slot: *?anyerror) void {
    var buf: [4096]u8 = undefined;
    const slice = buf[0..payload_len];
    for (0..rounds) |_| {
        readExact(st, slice) catch |err| {
            err_slot.* = err;
            return;
        };
        st.writeAllWithOptions(slice, io_opts) catch |err| {
            err_slot.* = err;
            return;
        };
    }
}

fn runActiveEchoWindow(
    io: std.Io,
    name: []const u8,
    srv: *net.Endpoint,
    cli: *net.Endpoint,
    srv_st: *net.Stream,
    cli_st: *net.Stream,
    rounds: usize,
) !void {
    const payload_len: usize = 1024;
    var tx: [payload_len]u8 = undefined;
    var rx: [payload_len]u8 = undefined;
    for (&tx, 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);

    var samples_us: [200]u64 = undefined;
    const n = @min(rounds, samples_us.len);

    net.unstable_diagnostics.resetScheduleStats(&srv);
    net.unstable_diagnostics.resetScheduleStats(&cli);
    const p0 = try ProcSample.capture();
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;

    var srv_err: ?anyerror = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    try g.concurrent(io, runEchoServerTask, .{ srv_st, n, payload_len, &srv_err });

    for (0..n) |i| {
        const s0 = std.Io.Clock.awake.now(io).nanoseconds;
        try cli_st.writeAllWithOptions(&tx, io_opts);
        try readExact(cli_st, &rx);
        const s1 = std.Io.Clock.awake.now(io).nanoseconds;
        if (!std.mem.eql(u8, &tx, &rx)) return error.EchoMismatch;
        samples_us[i] = @intCast(@divTrunc(s1 - s0, std.time.ns_per_us));
    }
    try g.await(io);
    if (srv_err) |err| return err;

    const t1 = std.Io.Clock.awake.now(io).nanoseconds;
    const p1 = try ProcSample.capture();
    const wall_ms: u64 = @intCast(@divTrunc(t1 - t0, std.time.ns_per_ms));
    printWindowReport(name, wall_ms, p0, p1, net.unstable_diagnostics.scheduleSnapshot(&srv), net.unstable_diagnostics.scheduleSnapshot(&cli));

    std.mem.sort(u64, samples_us[0..n], {}, std.sort.asc(u64));
    std.debug.print(
        "  echo_rtt_us(n={d},1KiB): p50={d} p95={d} p99={d} max={d}\n",
        .{
            n,
            samples_us[percentileIdx(n, 50, 100)],
            samples_us[percentileIdx(n, 95, 100)],
            samples_us[percentileIdx(n, 99, 100)],
            samples_us[n - 1],
        },
    );
}

fn runDirectBaseline(alloc: std.mem.Allocator, io: std.Io, idle_ms: u32) !void {
    const srv_id = try net.Identity.fromSeed(@splat(0x41));
    const cli_id = try net.Identity.fromSeed(@splat(0x42));

    var srv = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
    });
    defer {
        cli.shutdown();
        cli.deinit();
    }

    const srv_addr = try srv.address();
    var cli_conn = try cli.connectAddressWithOptions(srv_addr, alpn, .{ .timeout_ms = 5000 });
    defer cli_conn.close();
    var srv_conn = try srv.acceptConnectionWithOptions(alpn, io_opts);
    defer srv_conn.close();

    var cli_st = try cli_conn.openStream();
    defer cli_st.close();
    try cli_st.writeAllWithOptions("warm", io_opts);
    var srv_st = try srv_conn.acceptStreamWithOptions(io_opts);
    defer srv_st.close();
    var wbuf: [4]u8 = undefined;
    try readExact(&srv_st, &wbuf);
    try srv_st.writeAllWithOptions("warm", io_opts);
    try readExact(&cli_st, &wbuf);

    // Let handshake / warmup ACKs settle briefly.
    try io.sleep(.fromMilliseconds(100), .awake);

    // Window 1: Direct Idle (NO sync waiters -> pure SDK internal engine loops)
    {
        net.unstable_diagnostics.resetScheduleStats(&srv);
        net.unstable_diagnostics.resetScheduleStats(&cli);
        const p0 = try ProcSample.capture();
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try io.sleep(.fromMilliseconds(idle_ms), .awake);
        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        const p1 = try ProcSample.capture();
        const wall_ms: u64 = @intCast(@divTrunc(t1 - t0, std.time.ns_per_ms));
        printWindowReport("direct_idle_no_waiters", wall_ms, p0, p1, net.unstable_diagnostics.scheduleSnapshot(&srv), net.unstable_diagnostics.scheduleSnapshot(&cli));
    }

    // Window 2: Direct Idle (WITH 1 sync acceptConnection + 1 sync stream read waiter)
    {
        var cancel_tok = net.CancelToken{};
        var accept_done = std.atomic.Value(bool).init(false);
        var read_done = std.atomic.Value(bool).init(false);
        var g: std.Io.Group = .init;
        defer {
            cancel_tok.cancel();
            g.cancel(io);
        }
        try g.concurrent(io, struct {
            fn run(ep: *net.Endpoint, tok: *net.CancelToken, done: *std.atomic.Value(bool)) void {
                defer done.store(true, .release);
                if (ep.acceptConnectionWithOptions(alpn, .{ .cancel = tok })) |c| {
                    var cc = c;
                    cc.close();
                } else |_| {}
            }
        }.run, .{ &srv, &cancel_tok, &accept_done });
        try g.concurrent(io, struct {
            fn run(st: *net.Stream, tok: *net.CancelToken, done: *std.atomic.Value(bool)) void {
                defer done.store(true, .release);
                var b: [64]u8 = undefined;
                _ = st.readWithOptions(&b, .{ .cancel = tok }) catch {};
            }
        }.run, .{ &srv_st, &cancel_tok, &read_done });

        try io.sleep(.fromMilliseconds(30), .awake);
        net.unstable_diagnostics.resetScheduleStats(&srv);
        net.unstable_diagnostics.resetScheduleStats(&cli);
        const p0 = try ProcSample.capture();
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try io.sleep(.fromMilliseconds(idle_ms), .awake);
        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        const p1 = try ProcSample.capture();
        const wall_ms: u64 = @intCast(@divTrunc(t1 - t0, std.time.ns_per_ms));
        printWindowReport("direct_idle_with_sync_waiters", wall_ms, p0, p1, net.unstable_diagnostics.scheduleSnapshot(&srv), net.unstable_diagnostics.scheduleSnapshot(&cli));

        const c0 = std.Io.Clock.awake.now(io).nanoseconds;
        cancel_tok.cancel();
        try g.await(io);
        const c1 = std.Io.Clock.awake.now(io).nanoseconds;
        std.debug.print("  sync_cancel_wake_us={d}\n", .{@divTrunc(c1 - c0, std.time.ns_per_us)});
    }

    // Window 3: Active Direct Echo — 3 back-to-back rounds (100 x 1 KiB each) with
    // per-round latency and Reactor cmd queue/exec breakdown to avoid single-run variance bias.
    try runActiveEchoWindow(io, "direct_active_echo_r1_100x1KiB", &srv, &cli, &srv_st, &cli_st, 100);
    try runActiveEchoWindow(io, "direct_active_echo_r2_100x1KiB", &srv, &cli, &srv_st, &cli_st, 100);
    try runActiveEchoWindow(io, "direct_active_echo_r3_100x1KiB", &srv, &cli, &srv_st, &cli_st, 100);

    // Window 4: Sustained Bulk Throughput (4 MiB verified byte-for-byte)
    {
        const total_bytes: usize = 4 * 1024 * 1024;
        var bulk_cli = try cli_conn.openStreamWithOptions(.{ .class = .bulk });
        defer bulk_cli.close();
        try bulk_cli.writeAllWithOptions("GO", io_opts);
        var bulk_srv = try srv_conn.acceptStreamWithOptions(io_opts);
        defer bulk_srv.close();
        var go_buf: [2]u8 = undefined;
        try readExact(&bulk_srv, &go_buf);

        net.unstable_diagnostics.resetScheduleStats(&srv);
        net.unstable_diagnostics.resetScheduleStats(&cli);
        const p0 = try ProcSample.capture();
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;

        var rx_err: ?anyerror = null;
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        try g.concurrent(io, struct {
            fn drain(st: *net.Stream, total: usize, out_err: *?anyerror) void {
                var buf: [32 * 1024]u8 = undefined;
                var got: usize = 0;
                while (got < total) {
                    const n = st.readWithOptions(&buf, .{ .timeout_ms = 10000 }) catch |err| {
                        out_err.* = err;
                        return;
                    };
                    if (n == 0) {
                        out_err.* = error.UnexpectedEof;
                        return;
                    }
                    got += n;
                }
            }
        }.drain, .{ &bulk_srv, total_bytes, &rx_err });

        var chunk: [32 * 1024]u8 = @splat(0xA5);
        var sent: usize = 0;
        while (sent < total_bytes) {
            const n = @min(chunk.len, total_bytes - sent);
            try bulk_cli.writeAllWithOptions(chunk[0..n], .{ .timeout_ms = 10000 });
            sent += n;
        }
        try bulk_cli.finishWrite();
        try g.await(io);
        if (rx_err) |err| return err;

        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        const p1 = try ProcSample.capture();
        const wall_us: u64 = @intCast(@max(@divTrunc(t1 - t0, std.time.ns_per_us), 1));
        const wall_ms: u64 = @max(wall_us / 1000, 1);
        printWindowReport("direct_bulk_throughput_4MiB", wall_ms, p0, p1, net.unstable_diagnostics.scheduleSnapshot(&srv), net.unstable_diagnostics.scheduleSnapshot(&cli));
        const mib_per_s_x10: u64 = (@as(u64, total_bytes) * 10_000_000) / (1024 * 1024 * wall_us);
        std.debug.print("  bulk_throughput(4MiB): wall_us={d} rate={d}.{d} MiB/s\n", .{
            wall_us,
            mib_per_s_x10 / 10,
            mib_per_s_x10 % 10,
        });
    }

    // Window 5: Single unified Endpoint (`srv`) simultaneously serving inbound AND outbound on 1 Reactor!
    {
        var peer_out = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = try net.Identity.fromSeed(@splat(0x43)),
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer {
            peer_out.shutdown();
            peer_out.deinit();
        }
        try peer_out.registerProtocol(alpn, .{ .admission_fn = admitAll });

        const out_addr = try peer_out.address();
        var hub_out_conn = try srv.connectAddressWithOptions(out_addr, alpn, io_opts);
        defer hub_out_conn.close();
        var peer_in_conn = try peer_out.acceptConnectionWithOptions(alpn, io_opts);
        defer peer_in_conn.close();

        var hub_out_st = try hub_out_conn.openStream();
        defer hub_out_st.close();
        try hub_out_st.writeAllWithOptions("hi", io_opts);
        var peer_in_st = try peer_in_conn.acceptStreamWithOptions(io_opts);
        defer peer_in_st.close();
        var hb: [2]u8 = undefined;
        try readExact(&peer_in_st, &hb);

        try io.sleep(.fromMilliseconds(100), .awake);
        net.unstable_diagnostics.resetScheduleStats(&srv);
        net.unstable_diagnostics.resetScheduleStats(&peer_out);
        const p0 = try ProcSample.capture();
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try io.sleep(.fromMilliseconds(idle_ms), .awake);
        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        const p1 = try ProcSample.capture();
        const wall_ms: u64 = @intCast(@divTrunc(t1 - t0, std.time.ns_per_ms));
        const hub_snap = net.unstable_diagnostics.scheduleSnapshot(&srv);
        printWindowReport("direct_unified_hub_idle", wall_ms, p0, p1, hub_snap, net.unstable_diagnostics.scheduleSnapshot(&peer_out));
        std.debug.print("  unified_hub: active_workers={d} reactor_turns={d} reactor_empty={d}\n", .{
            srv.budgetSnapshot().active_workers,
            hub_snap.reactor.turns,
            hub_snap.reactor.empty_turns,
        });
    }

    // Window 6: Direct Fairness with Per-Sample Server-Observed Bulk Progress.
    // A dedicated bulk connection continuously transfers chunks while the interactive stream
    // performs 40 x 1 KiB round-trip echoes. For EVERY echo sample we capture the server's
    // live atomic bulk RX byte count before and after the sample so overlap is verified
    // by real server-side byte progress rather than coarse window timestamps.
    {
        const sample_count: usize = 40;
        var bulk_conn_cli = try cli.connectAddressWithOptions(srv_addr, alpn, io_opts);
        defer bulk_conn_cli.close();
        var bulk_conn_srv = try srv.acceptConnectionWithOptions(alpn, io_opts);
        defer bulk_conn_srv.close();

        var bulk_cli = try bulk_conn_cli.openStreamWithOptions(.{ .class = .bulk });
        defer bulk_cli.close();
        try bulk_cli.writeAllWithOptions("BK", io_opts);
        var bulk_srv = try bulk_conn_srv.acceptStreamWithOptions(io_opts);
        defer bulk_srv.close();
        var bk_buf: [2]u8 = undefined;
        try readExact(&bulk_srv, &bk_buf);

        var stop_bulk = std.atomic.Value(bool).init(false);
        var srv_bulk_rx = std.atomic.Value(u64).init(0);
        var bulk_tx_err: ?anyerror = null;
        var bulk_rx_err: ?anyerror = null;
        var echo_srv_err: ?anyerror = null;

        net.unstable_diagnostics.resetScheduleStats(&srv);
        net.unstable_diagnostics.resetScheduleStats(&cli);
        const p0 = try ProcSample.capture();
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;

        var g: std.Io.Group = .init;
        defer {
            stop_bulk.store(true, .release);
            g.cancel(io);
        }
        try g.concurrent(io, struct {
            fn writeLoop(st: *net.Stream, stop: *std.atomic.Value(bool), out_err: *?anyerror) void {
                var chunk: [16 * 1024]u8 = @splat(0x5A);
                var sent: u64 = 0;
                const cap_bytes: u64 = 64 * 1024 * 1024;
                while (!stop.load(.acquire) and sent < cap_bytes) {
                    st.writeAllWithOptions(&chunk, .{ .timeout_ms = 5000 }) catch |err| {
                        out_err.* = err;
                        return;
                    };
                    sent += chunk.len;
                }
                st.finishWrite() catch {};
            }
        }.writeLoop, .{ &bulk_cli, &stop_bulk, &bulk_tx_err });

        try g.concurrent(io, struct {
            fn readLoop(st: *net.Stream, rx_ctr: *std.atomic.Value(u64), out_err: *?anyerror) void {
                var buf: [16 * 1024]u8 = undefined;
                while (true) {
                    const n = st.readWithOptions(&buf, .{ .timeout_ms = 5000 }) catch |err| {
                        out_err.* = err;
                        return;
                    };
                    if (n == 0) return;
                    _ = rx_ctr.fetchAdd(n, .release);
                }
            }
        }.readLoop, .{ &bulk_srv, &srv_bulk_rx, &bulk_rx_err });

        try g.concurrent(io, runEchoServerTask, .{ &srv_st, sample_count, 1024, &echo_srv_err });

        // Wait until server has confirmed live bulk reception before starting echo samples.
        const ready_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        while (srv_bulk_rx.load(.acquire) < 32 * 1024) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= ready_dl) return error.BulkWarmupTimeout;
            try io.sleep(.fromMilliseconds(1), .awake);
        }

        var tx: [1024]u8 = @splat(0x3C);
        var rx: [1024]u8 = undefined;
        var all_rtts: [sample_count]u64 = undefined;
        var overlap_rtts: [sample_count]u64 = undefined;
        var overlap_count: usize = 0;
        var total_bulk_delta: u64 = 0;

        for (0..sample_count) |si| {
            const b0 = srv_bulk_rx.load(.acquire);
            const s0 = std.Io.Clock.awake.now(io).nanoseconds;
            try cli_st.writeAllWithOptions(&tx, io_opts);
            try readExact(&cli_st, &rx);
            const s1 = std.Io.Clock.awake.now(io).nanoseconds;
            const b1 = srv_bulk_rx.load(.acquire);
            if (!std.mem.eql(u8, &tx, &rx)) return error.EchoMismatch;
            const rtt_us: u64 = @intCast(@divTrunc(s1 - s0, std.time.ns_per_us));
            all_rtts[si] = rtt_us;
            if (b1 > b0) {
                overlap_rtts[overlap_count] = rtt_us;
                overlap_count += 1;
                total_bulk_delta += (b1 - b0);
            }
        }

        stop_bulk.store(true, .release);
        try g.await(io);
        if (echo_srv_err) |err| return err;
        if (bulk_tx_err) |err| return err;
        if (bulk_rx_err) |err| return err;
        if (overlap_count == 0) return error.NoBulkProgressOverlap;

        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        const p1 = try ProcSample.capture();
        const wall_ms: u64 = @intCast(@max(@divTrunc(t1 - t0, std.time.ns_per_ms), 1));
        printWindowReport("direct_fairness_per_sample_progress", wall_ms, p0, p1, net.unstable_diagnostics.scheduleSnapshot(&srv), net.unstable_diagnostics.scheduleSnapshot(&cli));

        std.mem.sort(u64, all_rtts[0..sample_count], {}, std.sort.asc(u64));
        std.mem.sort(u64, overlap_rtts[0..overlap_count], {}, std.sort.asc(u64));
        std.debug.print(
            "  fairness: samples={d} progress_overlap={d}/{d} srv_bulk_rx_total={d}KiB overlap_bulk_delta={d}KiB\n",
            .{
                sample_count,
                overlap_count,
                sample_count,
                srv_bulk_rx.load(.acquire) / 1024,
                total_bulk_delta / 1024,
            },
        );
        std.debug.print(
            "  fairness_rtt_us(all): p50={d} p95={d} max={d} | (overlap_only n={d}): p50={d} p95={d} max={d}\n",
            .{
                all_rtts[percentileIdx(sample_count, 50, 100)],
                all_rtts[percentileIdx(sample_count, 95, 100)],
                all_rtts[sample_count - 1],
                overlap_count,
                overlap_rtts[percentileIdx(overlap_count, 50, 100)],
                overlap_rtts[percentileIdx(overlap_count, 95, 100)],
                overlap_rtts[overlap_count - 1],
            },
        );
    }
}

fn runRelayBaseline(
    alloc: std.mem.Allocator,
    io: std.Io,
    relay_port: u16,
    ca_file: [:0]const u8,
    idle_ms: u32,
    use_ice: bool,
) !void {
    const srv_id = try net.Identity.fromSeed(@splat(0x51));
    const cli_id = try net.Identity.fromSeed(@splat(0x52));
    const relay_addr = std.Io.net.IpAddress{ .ip4 = .loopback(relay_port) };
    const srv_logical = std.Io.net.IpAddress{ .ip4 = .loopback(41001) };
    const cli_logical = std.Io.net.IpAddress{ .ip4 = .loopback(41002) };

    var srv = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
    });
    defer {
        cli.shutdown();
        cli.deinit();
    }

    const ice_cfg: ?net.IceConfig = if (use_ice) .{} else null;
    try srv.attachRelay(.{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_file,
        .protocol = .draft2,
        .role = .listener,
    }, .{
        .remote = cli_id.peerId(),
        .logical = cli_logical,
        .role = .listener,
        .initial = .relay,
        .ice = ice_cfg,
    });
    try cli.attachRelay(.{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_file,
        .protocol = .draft2,
        .role = .dialer,
    }, .{
        .remote = srv_id.peerId(),
        .logical = srv_logical,
        .role = .dialer,
        .initial = .relay,
        .ice = ice_cfg,
    });

    try cli.enrollPeer(srv_id.peerId(), &.{.{ .address = srv_logical }});
    try srv.enrollPeer(cli_id.peerId(), &.{.{ .address = cli_logical }});

    var cli_conn = try cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 5000 });
    defer cli_conn.close();
    var srv_conn = try srv.acceptConnectionWithOptions(alpn, io_opts);
    defer srv_conn.close();

    var cli_st = try cli_conn.openStream();
    defer cli_st.close();
    try cli_st.writeAllWithOptions("warm", io_opts);
    var srv_st = try srv_conn.acceptStreamWithOptions(io_opts);
    defer srv_st.close();
    var wbuf: [4]u8 = undefined;
    try readExact(&srv_st, &wbuf);
    try srv_st.writeAllWithOptions("warm", io_opts);
    try readExact(&cli_st, &wbuf);

    if (use_ice) {
        var ice_cli_st = try cli_conn.openStream();
        defer ice_cli_st.close();
        var srv_ice_err: ?anyerror = null;
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        try g.concurrent(io, struct {
            fn run(c: *net.Connection, out: *?anyerror) void {
                var st = c.acceptStreamWithOptions(io_opts) catch |err| {
                    out.* = err;
                    return;
                };
                defer st.close();
                c.negotiateIce(&st, io_opts) catch |err| {
                    out.* = err;
                };
            }
        }.run, .{ &srv_conn, &srv_ice_err });
        try cli_conn.negotiateIce(&ice_cli_st, io_opts);
        try g.await(io);
        if (srv_ice_err) |err| return err;

        // Wait for promotion to direct on both sides.
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
        while (true) {
            const c_dir = if (cli_conn.pathStatus()) |s| s.active == .direct else false;
            const s_dir = if (srv_conn.pathStatus()) |s| s.active == .direct else false;
            if (c_dir and s_dir) break;
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.IcePromoteTimeout;
            try io.sleep(.fromMilliseconds(20), .awake);
        }
    }

    try io.sleep(.fromMilliseconds(150), .awake);

    // Phase C invariant: steady-state WSS Relay + ICE run on the single per-Endpoint Reactor
    // with zero dedicated steady-state Relay pump worker (`active_workers == 1` on both ends).
    const srv_workers = srv.budgetSnapshot().active_workers;
    const cli_workers = cli.budgetSnapshot().active_workers;
    std.debug.print("  steady_active_workers: srv={d} cli={d}\n", .{ srv_workers, cli_workers });
    if (srv_workers != 1 or cli_workers != 1) return error.UnexpectedRelayWorkerCount;

    {
        net.unstable_diagnostics.resetScheduleStats(&srv);
        net.unstable_diagnostics.resetScheduleStats(&cli);
        const p0 = try ProcSample.capture();
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        try io.sleep(.fromMilliseconds(idle_ms), .awake);
        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        const p1 = try ProcSample.capture();
        const wall_ms: u64 = @intCast(@divTrunc(t1 - t0, std.time.ns_per_ms));
        const srv_idle = net.unstable_diagnostics.scheduleSnapshot(&srv);
        const cli_idle = net.unstable_diagnostics.scheduleSnapshot(&cli);
        printWindowReport(
            if (use_ice) "relay_ice_direct_idle" else "relay_draft2_idle",
            wall_ms,
            p0,
            p1,
            srv_idle,
            cli_idle,
        );
        if (!use_ice and (srv_idle.reactor.empty_turns != 0 or cli_idle.reactor.empty_turns != 0)) {
            return error.UnexpectedIdleEmptyTurns;
        }
    }

    try runActiveEchoWindow(
        io,
        if (use_ice) "relay_ice_active_echo_50x1KiB" else "relay_draft2_active_echo_50x1KiB",
        &srv,
        &cli,
        &srv_st,
        &cli_st,
        50,
    );
}

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;
    const io = init.io;

    var idle_ms: u32 = 2000;
    var relay_port: ?u16 = null;
    var ca_file: ?[:0]const u8 = null;
    var use_ice = false;

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--idle-ms") and i + 1 < args.len) {
            i += 1;
            idle_ms = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--relay-port") and i + 1 < args.len) {
            i += 1;
            relay_port = try std.fmt.parseInt(u16, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--ca-file") and i + 1 < args.len) {
            i += 1;
            ca_file = args[i];
        } else if (std.mem.eql(u8, args[i], "--ice")) {
            use_ice = true;
        }
    }

    const base_p = try ProcSample.capture();
    std.debug.print(
        "=== Stage 6B.5 Scheduling Baseline (mode={s}, os={s}, arch={s}, idle_ms={d}, relay={any}, ice={any}) ===\n",
        .{ @tagName(builtin.mode), @tagName(builtin.os.tag), @tagName(builtin.cpu.arch), idle_ms, relay_port != null, use_ice },
    );
    std.debug.print(
        "[PRE-ENDPOINT] rss={d}KiB fds={d} threads={d}\n",
        .{ base_p.curr_rss_bytes / 1024, base_p.fds, base_p.threads },
    );

    if (relay_port) |rp| {
        const ca = ca_file orelse return error.MissingCaFile;
        try runRelayBaseline(alloc, io, rp, ca, idle_ms, use_ice);
    } else {
        try runDirectBaseline(alloc, io, idle_ms);
    }

    const post_p = try ProcSample.capture();
    std.debug.print(
        "\n[POST-DEINIT] rss={d}KiB(peak={d}KiB) fds={d}->{d} threads={d}->{d}\n",
        .{
            post_p.curr_rss_bytes / 1024,
            post_p.peak_rss_bytes / 1024,
            base_p.fds,
            post_p.fds,
            base_p.threads,
            post_p.threads,
        },
    );
}
