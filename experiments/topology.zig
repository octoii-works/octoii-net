// P2 reproducible connection topology comparison experiment:
// Single connection (default) vs explicit on-demand separate bulk connection
// to the SAME PeerId and SAME ALPN using only the existing public SDK API.
const std = @import("std");
const net = @import("octoii_net");

fn admitAll(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
    return .admit;
}

fn patternByte(pos: usize) u8 {
    return @truncate((pos *% 131) ^ (pos >> 7) ^ 0x5d);
}

fn fillPattern(buf: []u8, start_pos: usize) void {
    for (buf, 0..) |*b, i| b.* = patternByte(start_pos + i);
}

fn readExact(stream: *net.Stream, dst: []u8, timeout_ms: u32) !void {
    var got: usize = 0;
    while (got < dst.len) {
        const n = try stream.readWithOptions(dst[got..], .{ .timeout_ms = timeout_ms });
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

fn readPartial(stream: *net.Stream, dst: []u8, timeout_ms: u32) !usize {
    var got: usize = 0;
    while (got < dst.len) {
        const n = stream.readWithOptions(dst[got..], .{ .timeout_ms = timeout_ms }) catch |err| switch (err) {
            error.DeadlineExceeded => return got,
            else => return err,
        };
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
    return got;
}

fn drainAndVerify(stream: *net.Stream, total_len: usize, start_pos: usize, timeout_ms: u32) !void {
    var buf: [8192]u8 = undefined;
    var offset: usize = 0;
    while (offset < total_len) {
        const want = @min(buf.len, total_len - offset);
        const n = try stream.readWithOptions(buf[0..want], .{ .timeout_ms = timeout_ms });
        if (n == 0) return error.UnexpectedEof;
        for (buf[0..n], 0..) |b, i| {
            if (b != patternByte(start_pos + offset + i)) return error.DataMismatch;
        }
        offset += n;
    }
}

const Topology = enum { single, separate };

fn runStalledScenario(
    io: std.Io,
    alloc: std.mem.Allocator,
    label: []const u8,
    topology: Topology,
    limits: net.Limits,
    slow_count: usize,
    seed: u8,
) !void {
    const rt: net.Runtime = .{ .allocator = alloc, .io = io };
    const sid = try net.Identity.fromSeed(@splat(seed));
    const cid = try net.Identity.fromSeed(@splat(seed +% 1));
    const alpn = "topo/v1";

    var server = try net.Endpoint.initWithRuntime(rt, .{
        .identity = sid,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = limits,
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var client = try net.Endpoint.initWithRuntime(rt, .{
        .identity = cid,
        .limits = limits,
    });
    defer client.deinit();
    try client.enrollPeer(sid.peerId(), &.{.{ .address = server.listenAddress().? }});

    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    var primary = try client.connect(sid.peerId(), alpn);
    defer primary.close();
    var primary_srv = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer primary_srv.close();
    const primary_connect_us: u64 = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us));

    var bulk_conn_opt: ?net.Connection = null;
    var bulk_srv_opt: ?net.Connection = null;
    defer if (bulk_conn_opt) |*c| c.close();
    defer if (bulk_srv_opt) |*c| c.close();

    var bulk_connect_us: u64 = 0;
    if (topology == .separate) {
        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        bulk_conn_opt = try client.connect(sid.peerId(), alpn);
        bulk_srv_opt = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        bulk_connect_us = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t1, std.time.ns_per_us));
    }

    const bulk_client: *net.Connection = if (bulk_conn_opt) |*c| c else &primary;
    const bulk_server: *net.Connection = if (bulk_srv_opt) |*c| c else &primary_srv;

    var one: [1]u8 = undefined;
    var ctrl_tx = try primary.openStreamWithOptions(.{ .class = .control });
    defer ctrl_tx.close();
    try ctrl_tx.writeAll("C");
    var ctrl_rx = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer ctrl_rx.close();
    try readExact(&ctrl_rx, &one, 2000);

    var int_tx = try primary.openStream();
    defer int_tx.close();
    try int_tx.writeAll("I");
    var int_rx = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer int_rx.close();
    try readExact(&int_rx, &one, 2000);

    var writers: [5]net.Stream = undefined;
    var readers: [5]net.Stream = undefined;
    var committed: [5]usize = @splat(0);
    var active: usize = 0;
    defer for (0..active) |i| {
        writers[i].close();
        readers[i].close();
    };

    for (0..slow_count) |i| {
        const base = (i + 1) * 1_000_000;
        writers[i] = try bulk_client.openStreamWithOptions(.{ .class = .bulk });
        try writers[i].writeAll(&.{patternByte(base)});
        committed[i] = 1;
        readers[i] = try bulk_server.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        active += 1;
    }

    var chunk: [4096]u8 = undefined;
    for (0..slow_count) |i| {
        const base = (i + 1) * 1_000_000;
        for (0..512) |_| {
            fillPattern(&chunk, base + committed[i]);
            const n = writers[i].writeWithOptions(&chunk, .{ .timeout_ms = 20 }) catch |err| switch (err) {
                error.DeadlineExceeded => break,
                else => return err,
            };
            committed[i] += n;
        }
    }
    try io.sleep(.fromMilliseconds(30), .awake);

    const stalled_snap = client.budgetSnapshot();
    if (stalled_snap.queued_bytes > limits.queueCeilingForClass(.bulk)) return error.BulkCeilingExceeded;

    const ctrl_msg = "ctrl-pre";
    const int_msg = "intr-pre";
    var ctrl_buf: [ctrl_msg.len]u8 = undefined;
    var int_buf: [int_msg.len]u8 = undefined;

    const tc0 = std.Io.Clock.awake.now(io).nanoseconds;
    try ctrl_tx.writeAllWithOptions(ctrl_msg, .{ .timeout_ms = 500 });
    const ctrl_pre = try readPartial(&ctrl_rx, &ctrl_buf, 200);
    const ctrl_pre_us: u64 = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - tc0, std.time.ns_per_us));

    const ti0 = std.Io.Clock.awake.now(io).nanoseconds;
    try int_tx.writeAllWithOptions(int_msg, .{ .timeout_ms = 500 });
    const int_pre = try readPartial(&int_rx, &int_buf, 200);
    const int_pre_us: u64 = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - ti0, std.time.ns_per_us));

    const ctrl_pre_ok = ctrl_pre == ctrl_msg.len and std.mem.eql(u8, &ctrl_buf, ctrl_msg);
    const int_pre_ok = int_pre == int_msg.len and std.mem.eql(u8, &int_buf, int_msg);

    if (topology == .separate) {
        if (!ctrl_pre_ok or !int_pre_ok) return error.SeparateTopologyStalled;
    }

    // Drain all stalled bulk streams byte-exact.
    for (0..slow_count) |i| {
        const base = (i + 1) * 1_000_000;
        try drainAndVerify(&readers[i], committed[i], base, 5000);
    }

    // Complete post-drain delivery for single-connection stalled cases.
    if (ctrl_pre < ctrl_buf.len) try readExact(&ctrl_rx, ctrl_buf[ctrl_pre..], 1500);
    if (int_pre < int_buf.len) try readExact(&int_rx, int_buf[int_pre..], 1500);
    if (!std.mem.eql(u8, &ctrl_buf, ctrl_msg) or !std.mem.eql(u8, &int_buf, int_msg)) {
        return error.PostDrainMismatch;
    }

    // Verify bulk recovery + FIN on every bulk stream.
    var tail: [4096]u8 = undefined;
    for (0..slow_count) |i| {
        const next_pos = (i + 1) * 1_000_000 + committed[i];
        fillPattern(&tail, next_pos);
        try writers[i].writeAllWithOptions(&tail, .{ .timeout_ms = 2000 });
        try writers[i].finishWrite();
        try drainAndVerify(&readers[i], tail.len, next_pos, 2000);
        if (try readers[i].readWithOptions(&one, .{ .timeout_ms = 2000 }) != 0) return error.ExpectedFin;
    }

    for (0..active) |i| {
        writers[i].close();
        readers[i].close();
    }
    active = 0;
    ctrl_tx.close();
    ctrl_rx.close();
    int_tx.close();
    int_rx.close();
    if (bulk_conn_opt) |*c| {
        c.close();
        bulk_conn_opt = null;
    }
    if (bulk_srv_opt) |*c| {
        c.close();
        bulk_srv_opt = null;
    }
    primary.close();
    primary_srv.close();

    const final_snap = client.budgetSnapshot();
    if (final_snap.active_connections != 0 or final_snap.active_streams != 0 or final_snap.queued_bytes != 0) {
        return error.ResourceLeak;
    }

    std.debug.print(
        "STALL {s:<10} topo={s:<8} slow={d} queued={d}/{d} conn_us={d}/{d} pre_recv(c/i)={d}/{d} pre_us(c/i)={d}/{d} post_ok=1 bulk_rec=1 peak_alloc={d}\n",
        .{
            label,
            @tagName(topology),
            slow_count,
            stalled_snap.queued_bytes,
            limits.max_queued_bytes,
            primary_connect_us,
            bulk_connect_us,
            @intFromBool(ctrl_pre_ok),
            @intFromBool(int_pre_ok),
            ctrl_pre_us,
            int_pre_us,
            final_snap.peak_tracked_memory_bytes,
        },
    );
}

const LatencyStats = struct {
    p50_us: u64,
    p95_us: u64,
    max_us: u64,
};

fn computeStats(samples: []u64) LatencyStats {
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    const n = samples.len;
    return .{
        .p50_us = samples[(n * 50) / 100],
        .p95_us = samples[@min(n - 1, (n * 95) / 100)],
        .max_us = samples[n - 1],
    };
}

fn runActiveBench(io: std.Io, alloc: std.mem.Allocator, topology: Topology, seed: u8) !void {
    const rt: net.Runtime = .{ .allocator = alloc, .io = io };
    const sid = try net.Identity.fromSeed(@splat(seed));
    const cid = try net.Identity.fromSeed(@splat(seed +% 1));
    const alpn = "bench/v1";

    var server = try net.Endpoint.initWithRuntime(rt, .{
        .identity = sid,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var client = try net.Endpoint.initWithRuntime(rt, .{
        .identity = cid,
    });
    defer client.deinit();
    try client.enrollPeer(sid.peerId(), &.{.{ .address = server.listenAddress().? }});

    const t_c1 = std.Io.Clock.awake.now(io).nanoseconds;
    var primary = try client.connect(sid.peerId(), alpn);
    defer primary.close();
    var primary_srv = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer primary_srv.close();
    const c1_us: u64 = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t_c1, std.time.ns_per_us));

    var bulk_conn_opt: ?net.Connection = null;
    var bulk_srv_opt: ?net.Connection = null;
    defer if (bulk_conn_opt) |*c| c.close();
    defer if (bulk_srv_opt) |*c| c.close();

    var c2_us: u64 = 0;
    if (topology == .separate) {
        const t_c2 = std.Io.Clock.awake.now(io).nanoseconds;
        bulk_conn_opt = try client.connect(sid.peerId(), alpn);
        bulk_srv_opt = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        c2_us = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t_c2, std.time.ns_per_us));
    }

    const bulk_client: *net.Connection = if (bulk_conn_opt) |*c| c else &primary;
    const bulk_server: *net.Connection = if (bulk_srv_opt) |*c| c else &primary_srv;

    var one: [1]u8 = undefined;
    var ctrl_c = try primary.openStreamWithOptions(.{ .class = .control });
    defer ctrl_c.close();
    try ctrl_c.writeAll("c");
    var ctrl_s = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer ctrl_s.close();
    try readExact(&ctrl_s, &one, 2000);

    var int_c = try primary.openStream();
    defer int_c.close();
    try int_c.writeAll("i");
    var int_s = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer int_s.close();
    try readExact(&int_s, &one, 2000);

    // Two concurrent bulk streams transferring 4 MiB each (8 MiB aggregate).
    const per_bulk_bytes: usize = 4 * 1024 * 1024;
    var b_tx: [2]net.Stream = undefined;
    var b_rx: [2]net.Stream = undefined;
    for (0..2) |i| {
        b_tx[i] = try bulk_client.openStreamWithOptions(.{ .class = .bulk });
        try b_tx[i].writeAll("b");
        b_rx[i] = try bulk_server.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        try readExact(&b_rx[i], &one, 2000);
    }
    defer for (0..2) |i| {
        b_tx[i].close();
        b_rx[i].close();
    };

    const rpc_count = 40;
    var ctrl_rtts: [rpc_count]u64 = undefined;
    var int_rtts: [rpc_count]u64 = undefined;
    var worker_err: ?anyerror = null;
    var bulk_elapsed_ns: i96 = 0;

    var group: std.Io.Group = .init;
    defer group.cancel(io);

    // Server echo tasks for control & interactive streams.
    const EchoTask = struct {
        fn run(s: *net.Stream, size: usize, count: usize, out_err: *?anyerror) void {
            var buf: [256]u8 = undefined;
            for (0..count) |_| {
                readExact(s, buf[0..size], 10_000) catch |err| {
                    out_err.* = err;
                    return;
                };
                s.writeAllWithOptions(buf[0..size], .{ .timeout_ms = 10_000 }) catch |err| {
                    out_err.* = err;
                    return;
                };
            }
        }
    };
    try group.concurrent(io, EchoTask.run, .{ &ctrl_s, 64, rpc_count, &worker_err });
    try group.concurrent(io, EchoTask.run, .{ &int_s, 256, rpc_count, &worker_err });

    // Server drain tasks for the two bulk streams.
    const DrainTask = struct {
        fn run(s: *net.Stream, total: usize, out_err: *?anyerror) void {
            var buf: [16384]u8 = undefined;
            var got: usize = 0;
            while (got < total) {
                const n = s.readWithOptions(buf[0..@min(buf.len, total - got)], .{ .timeout_ms = 15_000 }) catch |err| {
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
    };
    try group.concurrent(io, DrainTask.run, .{ &b_rx[0], per_bulk_bytes, &worker_err });
    try group.concurrent(io, DrainTask.run, .{ &b_rx[1], per_bulk_bytes, &worker_err });

    // Client bulk writers.
    const BulkWriteTask = struct {
        fn run(s: *net.Stream, total: usize, out_err: *?anyerror) void {
            var buf: [16384]u8 = @splat(0x7a);
            var sent: usize = 0;
            while (sent < total) {
                const want = @min(buf.len, total - sent);
                const n = s.writeWithOptions(buf[0..want], .{ .timeout_ms = 15_000 }) catch |err| {
                    out_err.* = err;
                    return;
                };
                sent += n;
            }
        }
    };

    const t_bulk_start = std.Io.Clock.awake.now(io).nanoseconds;
    var bulk_group: std.Io.Group = .init;
    defer bulk_group.cancel(io);
    try bulk_group.concurrent(io, BulkWriteTask.run, .{ &b_tx[0], per_bulk_bytes, &worker_err });
    try bulk_group.concurrent(io, BulkWriteTask.run, .{ &b_tx[1], per_bulk_bytes, &worker_err });

    // Measure 40 interleaved control (64 B) and interactive (256 B) RPC RTTs while bulk runs.
    var c_req: [64]u8 = @splat(0x11);
    var c_rep: [64]u8 = undefined;
    var i_req: [256]u8 = @splat(0x22);
    var i_rep: [256]u8 = undefined;
    for (0..rpc_count) |idx| {
        const tc = std.Io.Clock.awake.now(io).nanoseconds;
        try ctrl_c.writeAllWithOptions(&c_req, .{ .timeout_ms = 10_000 });
        try readExact(&ctrl_c, &c_rep, 10_000);
        ctrl_rtts[idx] = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - tc, std.time.ns_per_us));

        const ti = std.Io.Clock.awake.now(io).nanoseconds;
        try int_c.writeAllWithOptions(&i_req, .{ .timeout_ms = 10_000 });
        try readExact(&int_c, &i_rep, 10_000);
        int_rtts[idx] = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - ti, std.time.ns_per_us));
    }

    try bulk_group.await(io);
    bulk_elapsed_ns = std.Io.Clock.awake.now(io).nanoseconds - t_bulk_start;
    try group.await(io);
    if (worker_err) |err| return err;

    const live_client = client.budgetSnapshot();
    const live_server = server.budgetSnapshot();

    const ctrl_stats = computeStats(&ctrl_rtts);
    const int_stats = computeStats(&int_rtts);
    const total_mib = @as(f64, @floatFromInt(per_bulk_bytes * 2)) / (1024.0 * 1024.0);
    const elapsed_s = @as(f64, @floatFromInt(bulk_elapsed_ns)) / @as(f64, @floatFromInt(std.time.ns_per_s));
    const throughput_mibs = total_mib / elapsed_s;

    std.debug.print(
        "BENCH topo={s:<8} conn_us={d}/{d} ctrl_rtt_us(p50/p95/max)={d}/{d}/{d} int_rtt_us(p50/p95/max)={d}/{d}/{d} bulk_MiBps={d:.1} cli(conn/strm/wrk/peakQ/peakAlloc)={d}/{d}/{d}/{d}/{d} srv(conn/strm/wrk)={d}/{d}/{d}\n",
        .{
            @tagName(topology),
            c1_us,
            c2_us,
            ctrl_stats.p50_us,
            ctrl_stats.p95_us,
            ctrl_stats.max_us,
            int_stats.p50_us,
            int_stats.p95_us,
            int_stats.max_us,
            throughput_mibs,
            live_client.active_connections,
            live_client.active_streams,
            live_client.active_workers,
            live_client.peak_queued_bytes,
            live_client.peak_tracked_memory_bytes,
            live_server.active_connections,
            live_server.active_streams,
            live_server.active_workers,
        },
    );
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.gpa;

    const default_limits = net.Limits{};
    const tight_limits = net.Limits{
        .max_queued_bytes_per_stream = 16 * 1024,
        .max_queued_bytes = 48 * 1024,
        .max_streams_per_connection = 32,
        .max_total_streams = 64,
    };

    // Part 1: Stalled-reader comparison (single vs separate bulk connection, same PeerId + same ALPN).
    try runStalledScenario(io, alloc, "default-2", .single, default_limits, 2, 0xd1);
    try runStalledScenario(io, alloc, "default-2", .separate, default_limits, 2, 0xd3);
    try runStalledScenario(io, alloc, "tight-4", .single, tight_limits, 4, 0xd5);
    try runStalledScenario(io, alloc, "tight-4", .separate, tight_limits, 4, 0xd7);
    try runStalledScenario(io, alloc, "tight-5", .single, tight_limits, 5, 0xd9);
    try runStalledScenario(io, alloc, "tight-5", .separate, tight_limits, 5, 0xdb);

    // Part 2: Active bulk throughput + control/interactive RTT distribution + resource cost.
    try runActiveBench(io, alloc, .single, 0xe1);
    try runActiveBench(io, alloc, .separate, 0xe3);

    var ru: std.c.rusage = undefined;
    if (std.c.getrusage(std.c.rusage.SELF, &ru) == 0) {
        std.debug.print("PROCESS maxrss={d}\n", .{ru.maxrss});
    }
}
