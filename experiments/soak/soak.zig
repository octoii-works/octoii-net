// Stage 5B: SDK Lifecycle & Long-Running Stability Suite.
// Imports ONLY the public `octoii_net` module and runs BOTH tracks in one process:
//   - Track A: Long-lived owned + borrowed endpoints with repeated connect/stream
//     churn, primary + separate bulk connection, concurrent close/cancel/blocked
//     read & write, revoke + explicit re-enroll, standalone WSS Relay fault
//     recovery, and optional libjuice ICE renegotiation.
//   - Track B: Repeated Endpoint.init / Endpoint.initWithRuntime -> traffic ->
//     concurrent blocked-waiter shutdown -> deinit churn.
//
// Each workload phase runs its borrowed endpoints on a dedicated scoped
// `std.Io.Threaded` pool that is explicitly torn down after endpoint deinit,
// proving zero OS thread, FD, and host-allocator residuals across full load.
// Post-deinit checkpoints explicitly report `sdk_budget=N/A(no_live_endpoints)`;
// live-quiesce checkpoints strictly assert connections, handshakes, streams,
// and timers return to zero. Queues return to their exact attached baselines
// and the v1 dialer reservation must disappear on shutdown.
const std = @import("std");
const net = @import("octoii_net");
const build_options = @import("build_options");

extern "c" fn octoii_sample_proc(
    curr_rss_bytes: *u64,
    peak_rss_bytes: *u64,
    fd_count: *i32,
    thread_count: *i32,
) i32;

const Address = std.Io.net.IpAddress;
const alpn = "octoii.soak/v1";
const io_opts = net.IoOptions{ .timeout_ms = 5000 };
const dial_opts = net.ConnectOptions{ .timeout_ms = 5000 };

const ProcSample = struct {
    curr_rss_bytes: u64 = 0,
    peak_rss_bytes: u64 = 0,
    fds: i32 = -1,
    threads: i32 = -1,

    fn capture() !ProcSample {
        var s: ProcSample = .{};
        const rc = octoii_sample_proc(&s.curr_rss_bytes, &s.peak_rss_bytes, &s.fds, &s.threads);
        if (rc != 0) return error.ProcSampleFailed;
        return s;
    }
};

/// Thread-safe host allocator wrapper tracking exact live bytes/allocs for
/// borrowed-runtime (`Endpoint.initWithRuntime`) leak verification.
const CountingAllocator = struct {
    backing: std.mem.Allocator,
    live_bytes: std.atomic.Value(usize) = .init(0),
    peak_live_bytes: std.atomic.Value(usize) = .init(0),
    live_allocs: std.atomic.Value(usize) = .init(0),
    peak_live_allocs: std.atomic.Value(usize) = .init(0),
    total_allocs: std.atomic.Value(u64) = .init(0),
    total_frees: std.atomic.Value(u64) = .init(0),

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = resize,
                .remap = remap,
                .free = free,
            },
        };
    }

    fn updatePeak(peak_atom: *std.atomic.Value(usize), val: usize) void {
        var cur = peak_atom.load(.monotonic);
        while (val > cur) {
            if (peak_atom.cmpxchgWeak(cur, val, .monotonic, .monotonic)) |actual| {
                cur = actual;
            } else break;
        }
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.backing.rawAlloc(len, alignment, ret_addr) orelse return null;
        const nb = self.live_bytes.fetchAdd(len, .acq_rel) + len;
        updatePeak(&self.peak_live_bytes, nb);
        const na = self.live_allocs.fetchAdd(1, .acq_rel) + 1;
        updatePeak(&self.peak_live_allocs, na);
        _ = self.total_allocs.fetchAdd(1, .monotonic);
        return ptr;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        if (!self.backing.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (new_len >= memory.len) {
            const delta = new_len - memory.len;
            const nb = self.live_bytes.fetchAdd(delta, .acq_rel) + delta;
            updatePeak(&self.peak_live_bytes, nb);
        } else {
            _ = self.live_bytes.fetchSub(memory.len - new_len, .acq_rel);
        }
        return true;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.backing.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len >= memory.len) {
            const delta = new_len - memory.len;
            const nb = self.live_bytes.fetchAdd(delta, .acq_rel) + delta;
            updatePeak(&self.peak_live_bytes, nb);
        } else {
            _ = self.live_bytes.fetchSub(memory.len - new_len, .acq_rel);
        }
        return ptr;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.backing.rawFree(memory, alignment, ret_addr);
        _ = self.live_bytes.fetchSub(memory.len, .acq_rel);
        _ = self.live_allocs.fetchSub(1, .acq_rel);
        _ = self.total_frees.fetchAdd(1, .monotonic);
    }
};

/// Strict blocked-waiter synchronization state: guarantees the worker has
/// entered the blocking SDK call and has NOT completed early before the trigger
/// fires, records exact post-trigger wake latency (rejecting done_ns < trig_ns),
/// and validates the returned error against an explicit allowed whitelist.
const WaiterState = struct {
    entered: std.atomic.Value(bool) = .init(false),
    finished: std.atomic.Value(bool) = .init(false),
    done_ns: std.atomic.Value(i64) = .init(0),
    err: ?anyerror = null,

    fn markEntered(self: *WaiterState) void {
        self.entered.store(true, .release);
    }

    fn markFinished(self: *WaiterState, io: std.Io, got_err: ?anyerror) void {
        self.err = got_err;
        self.done_ns.store(@intCast(std.Io.Clock.awake.now(io).nanoseconds), .release);
        self.finished.store(true, .release);
    }

    fn awaitArmed(self: *const WaiterState, io: std.Io, settle_ms: u32) !i64 {
        const deadline = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
        while (!self.entered.load(.acquire)) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= deadline) return error.WaiterDidNotStart;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        // Allow the worker to park inside the blocking SDK operation, then strictly
        // verify it has NOT completed early before we issue the trigger.
        if (settle_ms > 0) try io.sleep(.fromMilliseconds(settle_ms), .awake);
        if (self.finished.load(.acquire)) return error.WaiterCompletedBeforeTrigger;
        return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
    }

    fn verifyWake(
        self: *const WaiterState,
        trig_ns: i64,
        max_wake_ms: u64,
        allowed: []const anyerror,
        stats: *Stats,
    ) !void {
        if (!self.finished.load(.acquire)) return error.WaiterDidNotFinish;
        const end_ns = self.done_ns.load(.acquire);
        if (end_ns < trig_ns) return error.WaiterCompletedBeforeTrigger;
        const wake_ms: u64 = @intCast(@divTrunc(end_ns - trig_ns, std.time.ns_per_ms));
        stats.recordWakeMs(wake_ms);
        if (wake_ms > max_wake_ms) return error.UnboundedWaiterWake;

        const got = self.err orelse return error.WaiterReturnedSuccess;
        for (allowed) |ok_err| {
            if (got == ok_err) {
                stats.neg_checks_verified += 1;
                return;
            }
        }
        std.debug.print("ERROR: unexpected waiter terminal error: {s}\n", .{@errorName(got)});
        return error.UnexpectedWaiterError;
    }
};

const Config = struct {
    mode: enum { short, soak } = .short,
    duration_s: u32 = 0, // 0 => mode default (short: fixed rounds; soak: 60s)
    segment_s: u32 = 10,
    track_a_rounds: u32 = 12,
    track_b_cycles: u32 = 12,
    ice_reneg_rounds: u32 = 3,
    relay_port: ?u16 = null,
    ca_file: ?[:0]const u8 = null,
    ctl_in: ?[]const u8 = null,
    ctl_out: ?[]const u8 = null,
    enable_ice: bool = false,
    print_allow: bool = false,
};

const RelayCtl = struct {
    tx: ?std.Io.File = null,
    rx: ?std.Io.File = null,
    io: std.Io,

    fn open(io: std.Io, in_path: ?[]const u8, out_path: ?[]const u8) !RelayCtl {
        if (in_path == null or out_path == null) return .{ .io = io };
        const tx = try std.Io.Dir.cwd().openFile(io, in_path.?, .{ .mode = .write_only });
        errdefer tx.close(io);
        const rx = try std.Io.Dir.cwd().openFile(io, out_path.?, .{ .mode = .read_only });
        return .{ .tx = tx, .rx = rx, .io = io };
    }

    fn close(self: *RelayCtl) void {
        if (self.tx) |f| {
            _ = f.writeStreamingAll(self.io, "QUIT\n") catch {};
            f.close(self.io);
            self.tx = null;
        }
        if (self.rx) |f| {
            f.close(self.io);
            self.rx = null;
        }
    }

    fn command(self: *RelayCtl, cmd: []const u8) !void {
        const tx = self.tx orelse return error.MissingRelayControl;
        const rx = self.rx orelse return error.MissingRelayControl;
        try tx.writeStreamingAll(self.io, cmd);
        var buf: [16]u8 = undefined;
        var pos: usize = 0;
        while (pos < buf.len) {
            var slices = [_][]u8{buf[pos .. pos + 1]};
            const n = try rx.readStreaming(self.io, &slices);
            if (n == 0) return error.RelayControlClosed;
            if (buf[pos] == '\n') break;
            pos += 1;
        }
        if (!std.mem.eql(u8, buf[0..pos], "OK")) {
            return error.RelayControlFailed;
        }
    }
};

const Stats = struct {
    origin_ns: i96,
    max_wake_ms: u64 = 0,
    track_a_rounds: u64 = 0,
    track_b_cycles: u64 = 0,
    surviving_chunks: u64 = 0,
    surviving_bytes: u64 = 0,
    bulk_rounds: u64 = 0,
    cancel_checks: u64 = 0,
    revoke_cycles: u64 = 0,
    relay_restarts: u64 = 0,
    ice_reneg_cycles: u64 = 0,
    neg_checks_verified: u64 = 0,

    fn recordWakeMs(self: *Stats, ms: u64) void {
        if (ms > self.max_wake_ms) self.max_wake_ms = ms;
    }

    fn elapsedMs(self: *const Stats, io: std.Io) u64 {
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        return if (now > self.origin_ns) @intCast(@divTrunc(now - self.origin_ns, std.time.ns_per_ms)) else 0;
    }
};

fn sumSnapshots(snaps: []const net.BudgetSnapshot) net.BudgetSnapshot {
    var out: net.BudgetSnapshot = std.mem.zeroes(net.BudgetSnapshot);
    for (snaps) |s| {
        out.tracked_memory_bytes += s.tracked_memory_bytes;
        out.peak_tracked_memory_bytes += s.peak_tracked_memory_bytes;
        out.allocation_count += s.allocation_count;
        out.active_connections += s.active_connections;
        out.peak_connections += s.peak_connections;
        out.active_handshakes += s.active_handshakes;
        out.peak_handshakes += s.peak_handshakes;
        out.active_streams += s.active_streams;
        out.peak_streams += s.peak_streams;
        out.queued_bytes += s.queued_bytes;
        out.peak_queued_bytes += s.peak_queued_bytes;
        out.active_workers += s.active_workers;
        out.peak_workers += s.peak_workers;
        out.active_timers += s.active_timers;
    }
    return out;
}

/// Prints a multi-point telemetry sample. When `snaps` is empty (no live endpoints
/// exist), explicitly prints `sdk_budget=N/A(no_live_endpoints)` instead of fake zeros.
fn sampleCheckpoint(
    io: std.Io,
    label: []const u8,
    stats: *const Stats,
    snaps: []const net.BudgetSnapshot,
    counting: *const CountingAllocator,
) !ProcSample {
    const proc = try ProcSample.capture();
    if (snaps.len == 0) {
        std.debug.print(
            "SOAK_SAMPLE phase={s} elapsed_ms={d} trackA_rounds={d} trackB_cycles={d} " ++
                "sdk_budget=N/A(no_live_endpoints) " ++
                "host_live_B={d} host_peak_B={d} host_live_allocs={d} host_total_allocs={d} " ++
                "fds={d} threads={d} curr_rss_kib={d} peak_rss_kib={d} max_wake_ms={d} neg_verified={d}\n",
            .{
                label,
                stats.elapsedMs(io),
                stats.track_a_rounds,
                stats.track_b_cycles,
                counting.live_bytes.load(.acquire),
                counting.peak_live_bytes.load(.monotonic),
                counting.live_allocs.load(.acquire),
                counting.total_allocs.load(.monotonic),
                proc.fds,
                proc.threads,
                proc.curr_rss_bytes / 1024,
                proc.peak_rss_bytes / 1024,
                stats.max_wake_ms,
                stats.neg_checks_verified,
            },
        );
    } else {
        const sdk = sumSnapshots(snaps);
        std.debug.print(
            "SOAK_SAMPLE phase={s} elapsed_ms={d} trackA_rounds={d} trackB_cycles={d} " ++
                "live_eps={d} sdk_mem={d} sdk_peak_mem={d} sdk_allocs={d} " ++
                "conns={d} handshakes={d} streams={d} queued={d} timers={d} resident_workers={d} " ++
                "host_live_B={d} host_peak_B={d} host_live_allocs={d} host_total_allocs={d} " ++
                "fds={d} threads={d} curr_rss_kib={d} peak_rss_kib={d} max_wake_ms={d} neg_verified={d}\n",
            .{
                label,
                stats.elapsedMs(io),
                stats.track_a_rounds,
                stats.track_b_cycles,
                snaps.len,
                sdk.tracked_memory_bytes,
                sdk.peak_tracked_memory_bytes,
                sdk.allocation_count,
                sdk.active_connections,
                sdk.active_handshakes,
                sdk.active_streams,
                sdk.queued_bytes,
                sdk.active_timers,
                sdk.active_workers,
                counting.live_bytes.load(.acquire),
                counting.peak_live_bytes.load(.monotonic),
                counting.live_allocs.load(.acquire),
                counting.total_allocs.load(.monotonic),
                proc.fds,
                proc.threads,
                proc.curr_rss_bytes / 1024,
                proc.peak_rss_bytes / 1024,
                stats.max_wake_ms,
                stats.neg_checks_verified,
            },
        );
    }
    return proc;
}

const AllowList = struct {
    peers: [4]net.PeerId = undefined,
    count: usize = 0,

    fn add(self: *AllowList, id: net.PeerId) void {
        self.peers[self.count] = id;
        self.count += 1;
    }

    fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id; const proto = info.alpn;
        const self: *const AllowList = @ptrCast(@alignCast(ctx.?));
        if (!std.mem.eql(u8, proto, alpn)) return .deny;
        for (self.peers[0..self.count]) |p| {
            if (p.eql(peer)) return .admit;
        }
        return .deny;
    }
};

fn readExact(stream: *net.Stream, out: []u8, opts: net.IoOptions) !void {
    var got: usize = 0;
    while (got < out.len) {
        const n = try stream.readWithOptions(out[got..], opts);
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

fn readExactAndEof(stream: *net.Stream, out: []u8, opts: net.IoOptions) !void {
    try readExact(stream, out, opts);
    var extra: [1]u8 = undefined;
    const n = try stream.readWithOptions(&extra, opts);
    if (n != 0) return error.UnexpectedTrailingBytes;
}

fn fillSeqPayload(buf: []u8, seq: u64, offset: u64, tag: u8) void {
    std.mem.writeInt(u64, buf[0..8], seq, .big);
    std.mem.writeInt(u64, buf[8..16], offset, .big);
    for (buf[16..], 0..) |*b, i| {
        b.* = @truncate((seq *% 31 +% offset +% i *% 17 +% tag) ^ 0x5a);
    }
}

fn verifySeqPayload(buf: []const u8, expected_seq: u64, expected_offset: u64, tag: u8) !void {
    const seq = std.mem.readInt(u64, buf[0..8], .big);
    const offset = std.mem.readInt(u64, buf[8..16], .big);
    if (seq != expected_seq or offset != expected_offset) return error.StreamContinuityBroken;
    for (buf[16..], 0..) |b, i| {
        const want: u8 = @truncate((expected_seq *% 31 +% expected_offset +% i *% 17 +% tag) ^ 0x5a);
        if (b != want) return error.StreamPayloadCorrupted;
    }
}

fn openStreamPair(
    io: std.Io,
    c_conn: *net.Connection,
    s_conn: *net.Connection,
    class: net.StreamClass,
) !struct { c: net.Stream, s: net.Stream } {
    var c_st = try c_conn.openStreamWithOptions(.{ .class = class });
    errdefer c_st.close();
    var s_st: ?net.Stream = null;
    var s_err: ?anyerror = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn run(conn: *net.Connection, out: *?net.Stream, err_slot: *?anyerror) void {
            var st = conn.acceptStreamWithOptions(io_opts) catch |e| {
                err_slot.* = e;
                return;
            };
            var trig: [1]u8 = undefined;
            readExact(&st, &trig, io_opts) catch |e| {
                st.close();
                err_slot.* = e;
                return;
            };
            if (trig[0] != '+') {
                st.close();
                err_slot.* = error.BadTrigger;
                return;
            }
            out.* = st;
        }
    }.run, .{ s_conn, &s_st, &s_err });

    try c_st.writeAllWithOptions("+", io_opts);
    try g.await(io);
    if (s_err) |e| return e;
    return .{ .c = c_st, .s = s_st.? };
}

fn connectPair(
    io: std.Io,
    dialer: *net.Endpoint,
    listener: *net.Endpoint,
) !struct { c: net.Connection, s: net.Connection } {
    var s_conn: ?net.Connection = null;
    var s_err: ?anyerror = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn run(ep: *net.Endpoint, out: *?net.Connection, err_slot: *?anyerror) void {
            out.* = ep.acceptConnectionWithOptions(alpn, io_opts) catch |e| {
                err_slot.* = e;
                return;
            };
        }
    }.run, .{ listener, &s_conn, &s_err });

    var c_conn = try dialer.connectWithOptions(listener.peerId(), alpn, dial_opts);
    errdefer c_conn.close();
    try g.await(io);
    if (s_err) |e| return e;
    return .{ .c = c_conn, .s = s_conn.? };
}

fn exchangeSurvivingTick(
    io: std.Io,
    c_st: *net.Stream,
    s_st: *net.Stream,
    seq: u64,
    offset: *u64,
    stats: *Stats,
) !void {
    const chunk_len = 512;
    var c2s_tx: [chunk_len]u8 = undefined;
    var s2c_tx: [chunk_len]u8 = undefined;
    fillSeqPayload(&c2s_tx, seq, offset.*, 0x11);
    fillSeqPayload(&s2c_tx, seq, offset.*, 0x22);

    var srv_err: ?anyerror = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn run(st: *net.Stream, exp_seq: u64, exp_off: u64, reply: *const [chunk_len]u8, err_slot: *?anyerror) void {
            var rx: [chunk_len]u8 = undefined;
            readExact(st, &rx, io_opts) catch |e| {
                err_slot.* = e;
                return;
            };
            verifySeqPayload(&rx, exp_seq, exp_off, 0x11) catch |e| {
                err_slot.* = e;
                return;
            };
            st.writeAllWithOptions(reply, io_opts) catch |e| {
                err_slot.* = e;
                return;
            };
        }
    }.run, .{ s_st, seq, offset.*, &s2c_tx, &srv_err });

    try c_st.writeAllWithOptions(&c2s_tx, io_opts);
    var c_rx: [chunk_len]u8 = undefined;
    try readExact(c_st, &c_rx, io_opts);
    try verifySeqPayload(&c_rx, seq, offset.*, 0x22);

    try g.await(io);
    if (srv_err) |e| return e;

    offset.* += chunk_len;
    stats.surviving_chunks += 1;
    stats.surviving_bytes += chunk_len * 2;
}

fn exerciseEphemeralConnAndStreams(
    io: std.Io,
    cli: *net.Endpoint,
    srv: *net.Endpoint,
    round: u64,
    stats: *Stats,
) !void {
    var pair = try connectPair(io, cli, srv);
    defer pair.c.close();
    defer pair.s.close();

    // 1. Bidirectional .control stream with exact payload + FIN/EOF both ways
    {
        var sp = try openStreamPair(io, &pair.c, &pair.s, .control);
        defer sp.c.close();
        defer sp.s.close();

        var tx: [256]u8 = undefined;
        fillSeqPayload(&tx, round, 0, 0x33);
        var srv_err: ?anyerror = null;
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        try g.concurrent(io, struct {
            fn run(st: *net.Stream, r: u64, err_slot: *?anyerror) void {
                var rx: [256]u8 = undefined;
                readExactAndEof(st, &rx, io_opts) catch |e| {
                    err_slot.* = e;
                    return;
                };
                verifySeqPayload(&rx, r, 0, 0x33) catch |e| {
                    err_slot.* = e;
                    return;
                };
                var rep: [128]u8 = undefined;
                fillSeqPayload(&rep, r, 256, 0x44);
                st.writeAllWithOptions(&rep, io_opts) catch |e| {
                    err_slot.* = e;
                    return;
                };
                st.finishWrite() catch |e| {
                    err_slot.* = e;
                    return;
                };
            }
        }.run, .{ &sp.s, round, &srv_err });

        try sp.c.writeAllWithOptions(&tx, io_opts);
        try sp.c.finishWrite();
        var rep_rx: [128]u8 = undefined;
        try readExactAndEof(&sp.c, &rep_rx, io_opts);
        try verifySeqPayload(&rep_rx, round, 256, 0x44);
        try g.await(io);
        if (srv_err) |e| return e;
    }

    // 2. Stream with resetWrite / stopRead lifecycle exercise
    {
        var sp = try openStreamPair(io, &pair.c, &pair.s, .interactive);
        defer sp.c.close();
        defer sp.s.close();

        try sp.s.stopRead(7);
        try sp.c.resetWrite(9);
        if (sp.c.writeWithOptions("x", io_opts)) |_| {
            return error.ExpectedStreamReset;
        } else |e| {
            if (e != error.StreamReset and e != error.StreamClosed) return e;
            stats.neg_checks_verified += 1;
        }
    }
}

fn exercisePrimaryPlusBulk(
    io: std.Io,
    cli: *net.Endpoint,
    srv: *net.Endpoint,
    surv_c: *net.Stream,
    surv_s: *net.Stream,
    surv_seq: *u64,
    surv_off: *u64,
    round: u64,
    stats: *Stats,
) !void {
    var bulk_pair = try connectPair(io, cli, srv);
    defer bulk_pair.c.close();
    defer bulk_pair.s.close();

    var bsp = try openStreamPair(io, &bulk_pair.c, &bulk_pair.s, .bulk);
    defer bsp.c.close();
    defer bsp.s.close();

    const bulk_len: usize = 32 * 1024;
    var tx_buf: [bulk_len]u8 = undefined;
    fillSeqPayload(&tx_buf, round, 0xB000, 0x55);

    var drain_go = std.Io.Event.unset;
    var srv_err: ?anyerror = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn run(st: *net.Stream, my_io: std.Io, go_ev: *std.Io.Event, r: u64, err_slot: *?anyerror) void {
            go_ev.wait(my_io) catch {};
            var rx: [bulk_len]u8 = undefined;
            readExactAndEof(st, &rx, io_opts) catch |e| {
                err_slot.* = e;
                return;
            };
            verifySeqPayload(&rx, r, 0xB000, 0x55) catch |e| {
                err_slot.* = e;
                return;
            };
        }
    }.run, .{ &bsp.s, io, &drain_go, round, &srv_err });

    try bsp.c.writeAllWithOptions(&tx_buf, io_opts);
    try bsp.c.finishWrite();

    surv_seq.* += 1;
    try exchangeSurvivingTick(io, surv_c, surv_s, surv_seq.*, surv_off, stats);

    drain_go.set(io);
    try g.await(io);
    if (srv_err) |e| return e;
    stats.bulk_rounds += 1;
}

fn exerciseConcurrentCancelAndClose(
    io: std.Io,
    cli: *net.Endpoint,
    srv: *net.Endpoint,
    stats: *Stats,
) !void {
    // Part 1: Cancel blocked read via CancelToken -> strict armed check, bounded wake, exact error.Canceled
    var pair = try connectPair(io, cli, srv);
    defer pair.c.close();
    defer pair.s.close();

    {
        var sp = try openStreamPair(io, &pair.c, &pair.s, .interactive);
        defer sp.c.close();
        defer sp.s.close();

        var cancel: net.CancelToken = .{};
        var waiter: WaiterState = .{};
        var g: std.Io.Group = .init;
        defer g.cancel(io);

        try g.concurrent(io, struct {
            fn run(st: *net.Stream, my_io: std.Io, tok: *net.CancelToken, w: *WaiterState) void {
                w.markEntered();
                var b: [16]u8 = undefined;
                if (st.readWithOptions(&b, .{ .timeout_ms = 5000, .cancel = tok })) |_| {
                    w.markFinished(my_io, null);
                } else |e| {
                    w.markFinished(my_io, e);
                }
            }
        }.run, .{ &sp.c, io, &cancel, &waiter });

        const trig_ns = try waiter.awaitArmed(io, 15);
        cancel.cancel();
        try g.await(io);

        try waiter.verifyWake(trig_ns, 500, &.{error.Canceled}, stats);
        stats.cancel_checks += 1;
    }

    // Part 2: Close connection concurrently while reader is blocked -> strict armed check,
    // allowed terminal error whitelist, and no replay after close.
    {
        var sp = try openStreamPair(io, &pair.c, &pair.s, .interactive);
        defer sp.c.close();
        defer sp.s.close();

        var waiter: WaiterState = .{};
        var g: std.Io.Group = .init;
        defer g.cancel(io);

        try g.concurrent(io, struct {
            fn run(st: *net.Stream, my_io: std.Io, w: *WaiterState) void {
                w.markEntered();
                var b: [16]u8 = undefined;
                if (st.readWithOptions(&b, .{ .timeout_ms = 5000 })) |_| {
                    w.markFinished(my_io, null);
                } else |e| {
                    w.markFinished(my_io, e);
                }
            }
        }.run, .{ &sp.c, io, &waiter });

        const trig_ns = try waiter.awaitArmed(io, 15);
        pair.c.close();
        try g.await(io);

        try waiter.verifyWake(trig_ns, 500, &.{
            error.StreamClosed,
            error.ConnectionClosed,
            error.ConnectionLost,
        }, stats);

        // Writing after close must fail explicitly (no replay)
        if (sp.c.writeWithOptions("no-replay", io_opts)) |_| {
            return error.UnexpectedWriteAfterClose;
        } else |e| {
            if (e != error.StreamClosed and e != error.ConnectionClosed and e != error.ConnectionLost) return e;
            stats.neg_checks_verified += 1;
        }
        stats.cancel_checks += 1;
    }

    // Part 3: Cancel a genuinely blocked write under peer flow-control backpressure ->
    // strict armed check, bounded wake, exact error.Canceled, and full queue-budget refund on close.
    {
        var wpair = try connectPair(io, cli, srv);
        defer wpair.c.close();
        defer wpair.s.close();

        var sp = try openStreamPair(io, &wpair.c, &wpair.s, .bulk);
        defer sp.c.close();
        defer sp.s.close();

        var fill: [16 * 1024]u8 = @splat(0xab);
        var hit_backpressure = false;
        for (0..128) |_| {
            _ = sp.c.writeWithOptions(&fill, .{ .timeout_ms = 20 }) catch |e| switch (e) {
                error.DeadlineExceeded => {
                    hit_backpressure = true;
                    break;
                },
                else => return e,
            };
        }
        if (!hit_backpressure) return error.ExpectedWriteBackpressure;

        var cancel: net.CancelToken = .{};
        var waiter: WaiterState = .{};
        var g: std.Io.Group = .init;
        defer g.cancel(io);

        try g.concurrent(io, struct {
            fn run(st: *net.Stream, data: []const u8, my_io: std.Io, tok: *net.CancelToken, w: *WaiterState) void {
                w.markEntered();
                if (st.writeWithOptions(data, .{ .timeout_ms = 5000, .cancel = tok })) |_| {
                    w.markFinished(my_io, null);
                } else |e| {
                    w.markFinished(my_io, e);
                }
            }
        }.run, .{ &sp.c, &fill, io, &cancel, &waiter });

        const trig_ns = try waiter.awaitArmed(io, 15);
        cancel.cancel();
        try g.await(io);

        try waiter.verifyWake(trig_ns, 500, &.{error.Canceled}, stats);
        stats.cancel_checks += 1;
    }
}

fn exerciseRevokeAndReenroll(
    io: std.Io,
    cli: *net.Endpoint,
    rev: *net.Endpoint,
    rev_addr: Address,
    round: u64,
    stats: *Stats,
) !void {
    var pair = try connectPair(io, cli, rev);
    var sp = try openStreamPair(io, &pair.c, &pair.s, .interactive);

    var pre_msg: [64]u8 = undefined;
    fillSeqPayload(&pre_msg, round, 0, 0x71);
    try sp.c.writeAllWithOptions(&pre_msg, io_opts);
    var pre_rx: [64]u8 = undefined;
    try readExact(&sp.s, &pre_rx, io_opts);
    try verifySeqPayload(&pre_rx, round, 0, 0x71);

    // Block reader on client stream, verify armed & not finished, then revokePeer on both sides.
    var waiter: WaiterState = .{};
    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn run(st: *net.Stream, my_io: std.Io, w: *WaiterState) void {
            w.markEntered();
            var b: [16]u8 = undefined;
            if (st.readWithOptions(&b, .{ .timeout_ms = 5000 })) |_| {
                w.markFinished(my_io, null);
            } else |e| {
                w.markFinished(my_io, e);
            }
        }
    }.run, .{ &sp.c, io, &waiter });

    const trig_ns = try waiter.awaitArmed(io, 15);
    try cli.revokePeer(rev.peerId());
    try rev.revokePeer(cli.peerId());
    try g.await(io);

    try waiter.verifyWake(trig_ns, 500, &.{
        error.PeerRevoked,
        error.ConnectionLost,
        error.StreamClosed,
    }, stats);

    sp.c.close();
    sp.s.close();
    pair.c.close();
    pair.s.close();

    // Redial while revoked must fail explicitly with PeerRevoked (no automatic replay)
    if (cli.connectWithOptions(rev.peerId(), alpn, .{ .timeout_ms = 1000 })) |bad| {
        var b = bad;
        b.close();
        return error.RevokedPeerReconnected;
    } else |e| {
        if (e != error.PeerRevoked) return e;
        stats.neg_checks_verified += 1;
    }

    // Explicit re-enrollment restores access (and bound relay route if attached)
    try cli.enrollPeer(rev.peerId(), &.{.{ .address = rev_addr }});
    try rev.enrollPeer(cli.peerId(), &.{.{ .address = .{ .ip4 = .loopback(2) } }});

    var pair2 = try connectPair(io, cli, rev);
    defer pair2.c.close();
    defer pair2.s.close();
    var sp2 = try openStreamPair(io, &pair2.c, &pair2.s, .interactive);
    defer sp2.c.close();
    defer sp2.s.close();

    // Fresh connection starts cleanly at offset 0 (no replay of old bytes)
    var post_msg: [64]u8 = undefined;
    fillSeqPayload(&post_msg, round + 10_000, 0, 0x72);
    try sp2.c.writeAllWithOptions(&post_msg, io_opts);
    try sp2.c.finishWrite();
    var post_rx: [64]u8 = undefined;
    try readExactAndEof(&sp2.s, &post_rx, io_opts);
    try verifySeqPayload(&post_rx, round + 10_000, 0, 0x72);

    stats.revoke_cycles += 1;
}

fn waitRelayGen(io: std.Io, ep: *net.Endpoint, min_gen: u64, timeout_ms: u32) !u64 {
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    while (std.Io.Clock.awake.now(io).nanoseconds < deadline) {
        if (ep.relayStatus()) |st| {
            if (st.phase == .online and st.generation >= min_gen) return st.generation;
        }
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    return error.RelayRecoveryTimeout;
}

fn waitPathKind(io: std.Io, conn: *const net.Connection, want: net.PathKind, timeout_ms: u32) !void {
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    while (std.Io.Clock.awake.now(io).nanoseconds < deadline) {
        if (conn.pathStatus()) |st| {
            if (st.active == want) return;
        }
        try io.sleep(.fromMilliseconds(20), .awake);
    }
    return error.PathWaitTimeout;
}

/// Match each endpoint's exact idle queue baseline. A v1 dialer holds a
/// control reservation until detach, even with no active connections.
fn verifyLiveQuiesceBudget(
    io: std.Io,
    eps: []const *const net.Endpoint,
    expected_queued: []const usize,
    max_resident_workers: u32,
    timeout_ms: u32,
) !void {
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    while (true) {
        var all_clean = true;
        var total_workers: u32 = 0;
        for (eps, expected_queued) |ep, baseline| {
            const s = ep.budgetSnapshot();
            total_workers += s.active_workers;
            if (s.active_connections != 0 or
                s.active_handshakes != 0 or
                s.active_streams != 0 or
                s.queued_bytes != baseline or
                s.active_timers != 0)
            {
                all_clean = false;
                break;
            }
        }
        if (all_clean) {
            if (total_workers > max_resident_workers) return error.UnexpectedResidentWorkers;
            return;
        }
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline) {
            for (eps, 0..) |ep, i| {
                const s = ep.budgetSnapshot();
                std.debug.print(
                    "ERROR: live quiesce residual on ep[{d}]: conns={d} handshakes={d} streams={d} queued={d} timers={d} workers={d}\n",
                    .{ i, s.active_connections, s.active_handshakes, s.active_streams, s.queued_bytes, s.active_timers, s.active_workers },
                );
            }
            return error.LiveQuiesceBudgetLeak;
        }
        try io.sleep(.fromMilliseconds(10), .awake);
    }
}

fn exerciseRelayFaultRecovery(
    io: std.Io,
    ctl: *RelayCtl,
    cli: *net.Endpoint,
    srv: *net.Endpoint,
    rev: *net.Endpoint,
    surv_c: *net.Stream,
    surv_s: *net.Stream,
    surv_seq: *u64,
    surv_off: *u64,
    round: u64,
    stats: *Stats,
) !void {
    const pre_gen_cli = (cli.relayStatus() orelse return error.MissingRelayStatus).generation;
    const pre_gen_srv = (srv.relayStatus() orelse return error.MissingRelayStatus).generation;
    const pre_gen_rev = (rev.relayStatus() orelse return error.MissingRelayStatus).generation;

    // 1. Open relay-only connection cli <-> rev (synthetic unreachable direct tuple)
    var rpair = try connectPair(io, cli, rev);
    var rsp = try openStreamPair(io, &rpair.c, &rpair.s, .control);
    const pre_status = rpair.c.pathStatus() orelse return error.MissingPathStatus;
    if (pre_status.active != .relay) return error.ExpectedRelayPath;

    var pre_msg: [64]u8 = undefined;
    fillSeqPayload(&pre_msg, round, 0, 0x81);
    try rsp.c.writeAllWithOptions(&pre_msg, io_opts);
    var pre_rx: [64]u8 = undefined;
    try readExact(&rsp.s, &pre_rx, io_opts);
    try verifySeqPayload(&pre_rx, round, 0, 0x81);

    // 2. Block reader on relay-only stream, verify armed, stop standalone Go relay -> exact ConnectionLost
    var waiter: WaiterState = .{};
    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn run(st: *net.Stream, my_io: std.Io, w: *WaiterState) void {
            w.markEntered();
            var b: [16]u8 = undefined;
            if (st.readWithOptions(&b, .{ .timeout_ms = 5000 })) |_| {
                w.markFinished(my_io, null);
            } else |e| {
                w.markFinished(my_io, e);
            }
        }
    }.run, .{ &rsp.c, io, &waiter });

    const trig_ns = try waiter.awaitArmed(io, 20);
    try ctl.command("STOP\n");
    try g.await(io);

    try waiter.verifyWake(trig_ns, 2000, &.{error.ConnectionLost}, stats);

    // Terminal relay stream must not replay writes while relay is stopped
    if (rsp.c.writeWithOptions("no-replay-relay", .{ .timeout_ms = 500 })) |_| {
        return error.UnexpectedWriteOnLostRelay;
    } else |e| {
        if (e != error.ConnectionLost and e != error.StreamClosed) return e;
        stats.neg_checks_verified += 1;
    }

    rsp.c.close();
    rsp.s.close();
    rpair.c.close();
    rpair.s.close();

    // 3. While relay is DOWN, direct surviving stream cli <-> srv MUST stay continuous!
    surv_seq.* += 1;
    try exchangeSurvivingTick(io, surv_c, surv_s, surv_seq.*, surv_off, stats);

    // 4. Restart standalone Go relay -> wait for all 3 endpoints to reach next generation
    try ctl.command("START\n");
    _ = try waitRelayGen(io, cli, pre_gen_cli + 1, 8000);
    _ = try waitRelayGen(io, srv, pre_gen_srv + 1, 8000);
    _ = try waitRelayGen(io, rev, pre_gen_rev + 1, 8000);

    // 5. Fresh relay-only connection cli <-> rev succeeds from offset 0
    var rpair2 = try connectPair(io, cli, rev);
    defer rpair2.c.close();
    defer rpair2.s.close();
    var rsp2 = try openStreamPair(io, &rpair2.c, &rpair2.s, .control);
    defer rsp2.c.close();
    defer rsp2.s.close();

    var post_msg: [64]u8 = undefined;
    fillSeqPayload(&post_msg, round + 20_000, 0, 0x82);
    try rsp2.c.writeAllWithOptions(&post_msg, io_opts);
    try rsp2.c.finishWrite();
    var post_rx: [64]u8 = undefined;
    try readExactAndEof(&rsp2.s, &post_rx, io_opts);
    try verifySeqPayload(&post_rx, round + 20_000, 0, 0x82);

    stats.relay_restarts += 1;
}

fn runIceNegotiationPair(
    io: std.Io,
    c_conn: *net.Connection,
    s_conn: *net.Connection,
) !void {
    var ctrl = try openStreamPair(io, c_conn, s_conn, .control);
    defer ctrl.c.close();
    defer ctrl.s.close();

    var srv_err: ?anyerror = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn run(conn: *net.Connection, st: *net.Stream, err_slot: *?anyerror) void {
            conn.negotiateIce(st, .{ .timeout_ms = 5000 }) catch |e| {
                err_slot.* = e;
            };
        }
    }.run, .{ s_conn, &ctrl.s, &srv_err });

    try c_conn.negotiateIce(&ctrl.c, .{ .timeout_ms = 5000 });
    try g.await(io);
    if (srv_err) |e| return e;

    try waitPathKind(io, c_conn, .direct, 5000);
    try waitPathKind(io, s_conn, .direct, 5000);
}

fn runIceRenegotiationPhase(
    gpa: std.mem.Allocator,
    cfg: *const Config,
    counting: *CountingAllocator,
    stats: *Stats,
) !void {
    if (!cfg.enable_ice) return;
    if (!build_options.with_ice) return error.IceNotCompiledIn;
    const rport = cfg.relay_port orelse return error.IceRequiresRelay;
    const ca_file = cfg.ca_file orelse return error.IceRequiresCa;

    // Dedicated scoped host runtime for the entire ICE renegotiation phase so
    // post-phase teardown proves 0 leaked libjuice/SDK/host threads.
    var scoped_threaded = std.Io.Threaded.init(gpa, .{});
    defer scoped_threaded.deinit();
    const io = scoped_threaded.io();

    const srv_id = try net.Identity.fromSeed(@splat(0x45));
    const cli_id = try net.Identity.fromSeed(@splat(0x46));

    var srv = try net.Endpoint.init(.{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .require_hybrid_kex = true,
    });
    defer srv.deinit();

    var cli = try net.Endpoint.initWithRuntime(
        .{ .io = io, .allocator = counting.allocator() },
        .{
            .identity = cli_id,
            .require_hybrid_kex = true,
        },
    );
    defer cli.deinit();

    var srv_allow = AllowList{};
    srv_allow.add(cli.peerId());
    try srv.registerProtocol(alpn, .{
        .admission_fn = AllowList.admit,
        .admission_ctx = &srv_allow,
        .allow_direct_ice = true,
    });
    try cli.registerProtocol(alpn, .{
        .admission_fn = AllowList.admit,
        .admission_ctx = &srv_allow,
        .allow_direct_ice = true,
    });

    const logical_srv = Address{ .ip4 = .loopback(9) };
    const logical_cli = Address{ .ip4 = .loopback(10) };
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = logical_srv }});
    try srv.enrollPeer(cli.peerId(), &.{.{ .address = logical_cli }});

    const relay_cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(rport) },
        .server_name = "localhost",
        .ca_file = ca_file,
    };
    const fast_checks = net.AutoPathConfig{
        .interval_ms = 120,
        .timeout_ms = 100,
        .min_dwell_ms = 200,
        .promote_after = 2,
        .fail_after = 2,
    };

    try srv.attachRelay(relay_cfg, .{
        .role = .listener,
        .remote = cli.peerId(),
        .logical = logical_cli,
        .ice = .{ .loopback_family = .ip4, .checks = fast_checks },
    });
    try cli.attachRelay(relay_cfg, .{
        .role = .dialer,
        .remote = srv.peerId(),
        .logical = logical_srv,
        .ice = .{ .loopback_family = .ip4, .checks = fast_checks },
    });

    const attached = [_]usize{ cli.budgetSnapshot().queued_bytes, srv.budgetSnapshot().queued_bytes };
    if (attached[0] != 1200 or attached[1] != 0) return error.UnexpectedRelayReservation;

    var pair = try connectPair(io, &cli, &srv);
    var app_sp = try openStreamPair(io, &pair.c, &pair.s, .control);
    var seq: u64 = 1;
    var off: u64 = 0;

    const ice_rounds: u32 = if (cfg.duration_s > 0)
        @max(cfg.ice_reneg_rounds, cfg.duration_s / 10)
    else
        cfg.ice_reneg_rounds;

    const seg_ns: i96 = @as(i96, cfg.segment_s) * std.time.ns_per_s;
    var next_seg_ns = std.Io.Clock.awake.now(io).nanoseconds + seg_ns;

    for (0..ice_rounds) |idx| {
        try exchangeSurvivingTick(io, &app_sp.c, &app_sp.s, seq, &off, stats);
        seq += 1;

        try runIceNegotiationPair(io, &pair.c, &pair.s);
        try exchangeSurvivingTick(io, &app_sp.c, &app_sp.s, seq, &off, stats);
        seq += 1;

        cli.networkChanged();
        srv.networkChanged();
        try waitPathKind(io, &pair.c, .relay, 5000);
        try waitPathKind(io, &pair.s, .relay, 5000);
        try exchangeSurvivingTick(io, &app_sp.c, &app_sp.s, seq, &off, stats);
        seq += 1;

        // Cancel a pending ICE negotiation (server never answers) -> strict armed check + exact error.Canceled
        {
            var cancel_sp = try openStreamPair(io, &pair.c, &pair.s, .control);
            defer cancel_sp.c.close();
            defer cancel_sp.s.close();

            var cancel: net.CancelToken = .{};
            var waiter: WaiterState = .{};
            var g: std.Io.Group = .init;
            defer g.cancel(io);

            try g.concurrent(io, struct {
                fn run(conn: *net.Connection, st: *net.Stream, my_io: std.Io, tok: *net.CancelToken, w: *WaiterState) void {
                    w.markEntered();
                    if (conn.negotiateIce(st, .{ .timeout_ms = 4000, .cancel = tok })) |_| {
                        w.markFinished(my_io, null);
                    } else |e| {
                        w.markFinished(my_io, e);
                    }
                }
            }.run, .{ &pair.c, &cancel_sp.c, io, &cancel, &waiter });

            const trig_ns = try waiter.awaitArmed(io, 30);
            cancel.cancel();
            try g.await(io);

            try waiter.verifyWake(trig_ns, 500, &.{error.Canceled}, stats);
        }

        try exchangeSurvivingTick(io, &app_sp.c, &app_sp.s, seq, &off, stats);
        seq += 1;

        stats.ice_reneg_cycles += 1;
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        if (now_ns >= next_seg_ns or idx + 1 == ice_rounds / 2 or idx + 1 == ice_rounds) {
            var lbl_buf: [32]u8 = undefined;
            const lbl = std.fmt.bufPrint(&lbl_buf, "ice_seg_{d}", .{idx + 1}) catch "ice_seg";
            const seg_snaps = [_]net.BudgetSnapshot{ cli.budgetSnapshot(), srv.budgetSnapshot() };
            _ = try sampleCheckpoint(io, lbl, stats, &seg_snaps, counting);
            next_seg_ns = now_ns + seg_ns;
        }
    }

    try runIceNegotiationPair(io, &pair.c, &pair.s);
    try exchangeSurvivingTick(io, &app_sp.c, &app_sp.s, seq, &off, stats);

    app_sp.c.close();
    app_sp.s.close();
    pair.c.close();
    pair.s.close();

    // Check both endpoints against the reservations recorded before dialing.
    // resident workers <= 2 (exactly 1 Reactor per Endpoint even with Relay + ICE attached).
    const eps = [_]*const net.Endpoint{ &cli, &srv };
    // First enforce the usual two-second drain deadline for all application
    // resources. Only the listener's one transient v1 control slot may remain.
    const drain_start = std.Io.Clock.awake.now(io).nanoseconds;
    const drain_end = drain_start + 2 * std.time.ns_per_s;
    while (true) {
        const c = cli.budgetSnapshot();
        const s = srv.budgetSnapshot();
        if (c.active_connections == 0 and s.active_connections == 0 and
            c.active_handshakes == 0 and s.active_handshakes == 0 and
            c.active_streams == 0 and s.active_streams == 0 and
            c.active_timers == 0 and s.active_timers == 0 and
            c.queued_bytes == attached[0] and (s.queued_bytes == 0 or s.queued_bytes == 1200)) break;
        if (std.Io.Clock.awake.now(io).nanoseconds >= drain_end) return error.LiveQuiesceBudgetLeak;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    // The listener expires the idle route two seconds after its last packet.
    // Allow scheduling slack after that deadline, then require exact removal.
    try verifyLiveQuiesceBudget(io, &eps, &attached, 2, 2500);
    std.debug.print("ICE_ROUTE_DRAIN elapsed_ms={d}\n", .{@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - drain_start, std.time.ns_per_ms)});
    const snaps = [_]net.BudgetSnapshot{ cli.budgetSnapshot(), srv.budgetSnapshot() };
    _ = try sampleCheckpoint(io, "ice_live_quiesce", stats, &snaps, counting);

    cli.shutdown();
    srv.shutdown();
    try verifyLiveQuiesceBudget(io, &eps, &.{ 0, 0 }, 0, 2000);
    const stopped = [_]net.BudgetSnapshot{ cli.budgetSnapshot(), srv.budgetSnapshot() };
    _ = try sampleCheckpoint(io, "ice_shutdown", stats, &stopped, counting);
}

fn runTrackBOneCycle(
    io: std.Io,
    counting: *CountingAllocator,
    use_borrowed_both: bool,
    cycle: u64,
    stats: *Stats,
) !void {
    const srv_id = try net.Identity.fromSeed(@splat(@as(u8, @truncate(0x70 + (cycle % 16)))));
    const cli_id = try net.Identity.fromSeed(@splat(@as(u8, @truncate(0x80 + (cycle % 16)))));

    var srv = if (use_borrowed_both)
        try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = counting.allocator() }, .{
            .identity = srv_id,
            .listen_address = .{ .ip4 = .loopback(0) },
            .require_hybrid_kex = true,
        })
    else
        try net.Endpoint.init(.{
            .identity = srv_id,
            .listen_address = .{ .ip4 = .loopback(0) },
            .require_hybrid_kex = true,
        });
    defer srv.deinit();

    var cli = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = counting.allocator() }, .{
        .identity = cli_id,
        .require_hybrid_kex = true,
    });
    defer cli.deinit();

    var allow = AllowList{};
    allow.add(cli.peerId());
    try srv.registerProtocol(alpn, .{ .admission_fn = AllowList.admit, .admission_ctx = &allow });
    const addr = srv.listenAddress() orelse return error.MissingListenAddress;
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = addr }});

    var pair = try connectPair(io, &cli, &srv);
    defer pair.c.close();
    defer pair.s.close();

    // Exchange 16 KiB + FIN
    {
        var sp = try openStreamPair(io, &pair.c, &pair.s, .interactive);
        defer sp.c.close();
        defer sp.s.close();

        var buf: [16 * 1024]u8 = undefined;
        fillSeqPayload(&buf, cycle, 0, 0x99);
        var srv_err: ?anyerror = null;
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        try g.concurrent(io, struct {
            fn run(st: *net.Stream, c_idx: u64, err_slot: *?anyerror) void {
                var rx: [16 * 1024]u8 = undefined;
                readExactAndEof(st, &rx, io_opts) catch |e| {
                    err_slot.* = e;
                    return;
                };
                verifySeqPayload(&rx, c_idx, 0, 0x99) catch |e| {
                    err_slot.* = e;
                    return;
                };
            }
        }.run, .{ &sp.s, cycle, &srv_err });
        try sp.c.writeAllWithOptions(&buf, io_opts);
        try sp.c.finishWrite();
        try g.await(io);
        if (srv_err) |e| return e;
    }

    // Concurrent blocked read + blocked acceptStream during shutdown ->
    // strict armed checks, reject early completion, whitelist terminal errors.
    var quiet = try openStreamPair(io, &pair.c, &pair.s, .control);
    defer quiet.c.close();
    defer quiet.s.close();

    var rd_waiter: WaiterState = .{};
    var acc_waiter: WaiterState = .{};
    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn run(st: *net.Stream, my_io: std.Io, w: *WaiterState) void {
            w.markEntered();
            var b: [16]u8 = undefined;
            if (st.readWithOptions(&b, .{ .timeout_ms = 5000 })) |_| {
                w.markFinished(my_io, null);
            } else |e| {
                w.markFinished(my_io, e);
            }
        }
    }.run, .{ &quiet.c, io, &rd_waiter });

    try g.concurrent(io, struct {
        fn run(conn: *net.Connection, my_io: std.Io, w: *WaiterState) void {
            w.markEntered();
            if (conn.acceptStreamWithOptions(.{ .timeout_ms = 5000 })) |st| {
                var s = st;
                s.close();
                w.markFinished(my_io, null);
            } else |e| {
                w.markFinished(my_io, e);
            }
        }
    }.run, .{ &pair.s, io, &acc_waiter });

    _ = try rd_waiter.awaitArmed(io, 0);
    _ = try acc_waiter.awaitArmed(io, 15);
    if (rd_waiter.finished.load(.acquire) or acc_waiter.finished.load(.acquire)) {
        return error.WaiterCompletedBeforeTrigger;
    }
    const trig_ns: i64 = @intCast(std.Io.Clock.awake.now(io).nanoseconds);
    cli.shutdown();
    srv.shutdown();
    try g.await(io);

    try rd_waiter.verifyWake(trig_ns, 1000, &.{
        error.EndpointClosed,
        error.ConnectionClosed,
        error.StreamClosed,
        error.ConnectionLost,
    }, stats);
    try acc_waiter.verifyWake(trig_ns, 1000, &.{
        error.EndpointClosed,
        error.ConnectionClosed,
        error.ConnectionLost,
    }, stats);
}

fn parseArgs(gpa: std.mem.Allocator, args: std.process.Args) !Config {
    var cfg: Config = .{};
    var it = try std.process.Args.Iterator.initAllocator(args, gpa);
    defer it.deinit();
    _ = it.next();

    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--mode")) {
            const v = it.next() orelse return error.InvalidArgs;
            if (std.mem.eql(u8, v, "short")) {
                cfg.mode = .short;
            } else if (std.mem.eql(u8, v, "soak")) {
                cfg.mode = .soak;
            } else return error.InvalidArgs;
        } else if (std.mem.eql(u8, arg, "--duration-s")) {
            const v = it.next() orelse return error.InvalidArgs;
            cfg.duration_s = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, arg, "--segment-s")) {
            const v = it.next() orelse return error.InvalidArgs;
            cfg.segment_s = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, arg, "--track-a-rounds")) {
            const v = it.next() orelse return error.InvalidArgs;
            cfg.track_a_rounds = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, arg, "--track-b-cycles")) {
            const v = it.next() orelse return error.InvalidArgs;
            cfg.track_b_cycles = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, arg, "--ice-rounds")) {
            const v = it.next() orelse return error.InvalidArgs;
            cfg.ice_reneg_rounds = try std.fmt.parseInt(u32, v, 10);
        } else if (std.mem.eql(u8, arg, "--relay-port")) {
            const v = it.next() orelse return error.InvalidArgs;
            cfg.relay_port = try std.fmt.parseInt(u16, v, 10);
        } else if (std.mem.eql(u8, arg, "--ca-file")) {
            const v = it.next() orelse return error.InvalidArgs;
            cfg.ca_file = try gpa.dupeSentinel(u8, v, 0);
        } else if (std.mem.eql(u8, arg, "--ctl-in")) {
            const v = it.next() orelse return error.InvalidArgs;
            cfg.ctl_in = try gpa.dupe(u8, v);
        } else if (std.mem.eql(u8, arg, "--ctl-out")) {
            const v = it.next() orelse return error.InvalidArgs;
            cfg.ctl_out = try gpa.dupe(u8, v);
        } else if (std.mem.eql(u8, arg, "--ice")) {
            cfg.enable_ice = true;
        } else if (std.mem.eql(u8, arg, "--print-allow")) {
            cfg.print_allow = true;
        } else {
            std.debug.print("Unknown arg: {s}\n", .{arg});
            return error.InvalidArgs;
        }
    }

    if (cfg.mode == .soak and cfg.duration_s == 0) {
        cfg.duration_s = 60;
    }
    if (cfg.segment_s == 0) cfg.segment_s = 10;
    return cfg;
}

pub fn main(init: std.process.Init) !void {
    // Use `init.io` ONLY for non-concurrent CLI/file/sleep calls so `init.io` never
    // spawns cached background pool threads; ALL concurrent SDK workload phases run
    // on dedicated scoped `std.Io.Threaded` pools that are explicitly destroyed after
    // endpoint deinit so post-deinit thread count MUST return to `pre_init.threads`.
    const main_io = init.io;
    const gpa = init.gpa;

    const cfg = try parseArgs(gpa, init.minimal.args);
    defer if (cfg.ca_file) |p| gpa.free(p);
    defer if (cfg.ctl_in) |p| gpa.free(p);
    defer if (cfg.ctl_out) |p| gpa.free(p);

    if (cfg.print_allow) {
        var out_buf: [1024]u8 = undefined;
        var stdout = std.Io.File.stdout().writer(main_io, &out_buf);
        for ([_]u8{ 0x41, 0x42, 0x43, 0x44, 0x45, 0x46 }) |seed| {
            const id = try net.Identity.fromSeed(@splat(seed));
            const pid = id.peerId();
            var hex: [64]u8 = undefined;
            _ = std.fmt.bufPrint(&hex, "{x}", .{pid.bytes}) catch unreachable;
            try stdout.interface.writeAll(&hex);
            try stdout.interface.writeAll("\n");
        }
        try stdout.interface.flush();
        return;
    }

    var ctl = try RelayCtl.open(main_io, cfg.ctl_in, cfg.ctl_out);
    defer ctl.close();

    var counting = CountingAllocator{ .backing = gpa };
    var stats = Stats{ .origin_ns = std.Io.Clock.awake.now(main_io).nanoseconds };
    const no_live_eps = [_]net.BudgetSnapshot{};

    std.debug.print(
        "=== Stage 5B SDK Lifecycle & Stability Suite (mode={s}, duration_s={d}, segment_s={d}, relay={any}, ice={any}) ===\n",
        .{ @tagName(cfg.mode), cfg.duration_s, cfg.segment_s, cfg.relay_port != null, cfg.enable_ice },
    );

    // 1. Pre-init baseline (before creating any Endpoint or scoped host thread pool)
    const pre_init = try sampleCheckpoint(main_io, "pre_init", &stats, &no_live_eps, &counting);

    // 2. Warmup on a dedicated scoped host runtime
    {
        var scoped_threaded = std.Io.Threaded.init(gpa, .{});
        defer scoped_threaded.deinit();
        const io = scoped_threaded.io();
        for (0..2) |w| {
            try runTrackBOneCycle(io, &counting, (w % 2) == 0, w, &stats);
            if (counting.live_bytes.load(.acquire) != 0 or counting.live_allocs.load(.acquire) != 0) {
                return error.WarmupHostAllocLeak;
            }
        }
    }
    try main_io.sleep(.fromMilliseconds(50), .awake);
    const post_warmup = try sampleCheckpoint(main_io, "post_warmup_post_deinit", &stats, &no_live_eps, &counting);
    if (post_warmup.fds != pre_init.fds) return error.WarmupFdLeak;
    if (post_warmup.threads != pre_init.threads) return error.WarmupThreadLeak;

    // 3. Track A: Long-Lived Endpoints on a dedicated scoped host runtime
    const track_a_budget_ns: ?i96 = if (cfg.duration_s > 0)
        std.Io.Clock.awake.now(main_io).nanoseconds + @as(i96, @max(@as(u32, 4), (cfg.duration_s * 65) / 100)) * std.time.ns_per_s
    else
        null;

    {
        var track_a_threaded = std.Io.Threaded.init(gpa, .{});
        defer track_a_threaded.deinit();
        const io = track_a_threaded.io();

        const srv_id = try net.Identity.fromSeed(@splat(0x41));
        const cli_id = try net.Identity.fromSeed(@splat(0x42));
        const rev_id = try net.Identity.fromSeed(@splat(0x43));

        var ep_srv = try net.Endpoint.init(.{
            .identity = srv_id,
            .listen_address = .{ .ip4 = .loopback(0) },
            .require_hybrid_kex = true,
        });
        defer ep_srv.deinit();

        var ep_cli = try net.Endpoint.initWithRuntime(
            .{ .io = io, .allocator = counting.allocator() },
            .{
                .identity = cli_id,
                .listen_address = .{ .ip4 = .loopback(0) },
                .require_hybrid_kex = true,
            },
        );
        defer ep_cli.deinit();

        var ep_rev = try net.Endpoint.initWithRuntime(
            .{ .io = io, .allocator = counting.allocator() },
            .{
                .identity = rev_id,
                .listen_address = .{ .ip4 = .loopback(0) },
                .require_hybrid_kex = true,
            },
        );
        defer ep_rev.deinit();

        var srv_allow = AllowList{};
        srv_allow.add(ep_cli.peerId());
        srv_allow.add(ep_rev.peerId());
        var rev_allow = AllowList{};
        rev_allow.add(ep_cli.peerId());
        rev_allow.add(ep_srv.peerId());

        try ep_srv.registerProtocol(alpn, .{ .admission_fn = AllowList.admit, .admission_ctx = &srv_allow });
        try ep_cli.registerProtocol(alpn, .{ .admission_fn = AllowList.admit, .admission_ctx = &srv_allow });
        try ep_rev.registerProtocol(alpn, .{ .admission_fn = AllowList.admit, .admission_ctx = &rev_allow });

        const srv_addr = ep_srv.listenAddress() orelse return error.MissingListenAddress;
        const cli_addr = ep_cli.listenAddress() orelse return error.MissingListenAddress;
        const rev_real_addr = ep_rev.listenAddress() orelse return error.MissingListenAddress;
        const use_relay = cfg.relay_port != null and cfg.ca_file != null;
        const rev_dial_addr: Address = if (use_relay) .{ .ip4 = .loopback(1) } else rev_real_addr;

        try ep_cli.enrollPeer(ep_srv.peerId(), &.{.{ .address = srv_addr }});
        try ep_cli.enrollPeer(ep_rev.peerId(), &.{.{ .address = rev_dial_addr }});
        try ep_rev.enrollPeer(ep_cli.peerId(), &.{.{ .address = if (use_relay) .{ .ip4 = .loopback(2) } else cli_addr }});

        if (use_relay) {
            const cli_out = try ep_cli.prepareOutbound(.ip4);
            const srv_out = try ep_srv.prepareOutbound(.ip4);
            const relay_cfg = net.RelayConfig{
                .address = .{ .ip4 = .loopback(cfg.relay_port.?) },
                .server_name = "localhost",
                .ca_file = cfg.ca_file.?,
                .reconnect = .{ .initial_ms = 100, .max_ms = 500, .max_attempts = 20 },
            };
            const cli_peers = [_]net.RelayPeer{
                .{ .remote = ep_srv.peerId(), .listen_address = srv_addr, .dial_address = srv_out, .initial = .direct },
                .{ .remote = ep_rev.peerId(), .listen_address = .{ .ip4 = .loopback(1) }, .dial_address = .{ .ip4 = .loopback(2) }, .initial = .relay },
            };
            const srv_peers = [_]net.RelayPeer{
                .{ .remote = ep_cli.peerId(), .listen_address = cli_addr, .dial_address = cli_out, .initial = .direct },
            };
            const rev_peers = [_]net.RelayPeer{
                .{ .remote = ep_cli.peerId(), .listen_address = .{ .ip4 = .loopback(2) }, .dial_address = .{ .ip4 = .loopback(1) }, .initial = .relay },
            };
            try ep_cli.attachRelayPeers(relay_cfg, &cli_peers);
            try ep_srv.attachRelayPeers(relay_cfg, &srv_peers);
            try ep_rev.attachRelayPeers(relay_cfg, &rev_peers);
        }

        var surv_conn = try connectPair(io, &ep_cli, &ep_srv);
        var surv_stream = try openStreamPair(io, &surv_conn.c, &surv_conn.s, .control);
        var surv_seq: u64 = 1;
        var surv_off: u64 = 0;

        const seg_ns: i96 = @as(i96, cfg.segment_s) * std.time.ns_per_s;
        var next_seg_ns = std.Io.Clock.awake.now(io).nanoseconds + seg_ns;
        var seg_idx: u32 = 1;
        var round: u64 = 0;

        while (true) {
            if (track_a_budget_ns) |deadline| {
                if (round >= 4 and std.Io.Clock.awake.now(io).nanoseconds >= deadline) break;
            } else {
                if (round >= cfg.track_a_rounds) break;
            }

            try exchangeSurvivingTick(io, &surv_stream.c, &surv_stream.s, surv_seq, &surv_off, &stats);
            surv_seq += 1;

            try exerciseEphemeralConnAndStreams(io, &ep_cli, &ep_srv, round, &stats);
            try exercisePrimaryPlusBulk(io, &ep_cli, &ep_srv, &surv_stream.c, &surv_stream.s, &surv_seq, &surv_off, round, &stats);
            try exerciseConcurrentCancelAndClose(io, &ep_cli, &ep_srv, &stats);

            if (round % 3 == 1) {
                try exerciseRevokeAndReenroll(io, &ep_cli, &ep_rev, rev_dial_addr, round, &stats);
            }

            if (use_relay and ctl.tx != null and (round % 6 == 2)) {
                try exerciseRelayFaultRecovery(
                    io,
                    &ctl,
                    &ep_cli,
                    &ep_srv,
                    &ep_rev,
                    &surv_stream.c,
                    &surv_stream.s,
                    &surv_seq,
                    &surv_off,
                    round,
                    &stats,
                );
            }

            round += 1;
            stats.track_a_rounds = round;

            const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            if (now_ns >= next_seg_ns or (track_a_budget_ns == null and round % 6 == 0)) {
                var lbl_buf: [32]u8 = undefined;
                const lbl = std.fmt.bufPrint(&lbl_buf, "track_a_seg_{d}", .{seg_idx}) catch "track_a_seg";
                const snaps = [_]net.BudgetSnapshot{ ep_srv.budgetSnapshot(), ep_cli.budgetSnapshot(), ep_rev.budgetSnapshot() };
                _ = try sampleCheckpoint(io, lbl, &stats, &snaps, &counting);
                seg_idx += 1;
                next_seg_ns = now_ns + seg_ns;
            }
        }

        try exchangeSurvivingTick(io, &surv_stream.c, &surv_stream.s, surv_seq, &surv_off, &stats);

        surv_stream.c.close();
        surv_stream.s.close();
        surv_conn.c.close();
        surv_conn.s.close();

        // Strict single-Reactor pre-deinit live-quiesce assertion across all 3 live endpoints:
        // conns=0, handshakes=0, streams=0, queued=0, timers=0; resident workers <= 3
        // (exactly 1 unified Reactor per Endpoint even with steady-state Relay WSS attached).
        const live_eps = [_]*const net.Endpoint{ &ep_srv, &ep_cli, &ep_rev };
        try verifyLiveQuiesceBudget(io, &live_eps, &.{ 0, 0, 0 }, 3, 2000);
        const quiesce_snaps = [_]net.BudgetSnapshot{ ep_srv.budgetSnapshot(), ep_cli.budgetSnapshot(), ep_rev.budgetSnapshot() };
        const live_quiesce = try sampleCheckpoint(io, "track_a_live_quiesce", &stats, &quiesce_snaps, &counting);
        std.debug.print(
            "SOAK_LIVE_BASELINE endpoints=3 resident_workers={d} live_fd_delta={d} live_thread_delta={d}\n",
            .{
                sumSnapshots(&quiesce_snaps).active_workers,
                live_quiesce.fds - pre_init.fds,
                live_quiesce.threads - pre_init.threads,
            },
        );

        ep_cli.shutdown();
        ep_srv.shutdown();
        ep_rev.shutdown();
    }

    // Track A post-deinit + scoped host-pool destruction: MUST return to pre_init FDs & threads!
    try main_io.sleep(.fromMilliseconds(50), .awake);
    const track_a_post_deinit = try sampleCheckpoint(main_io, "track_a_post_deinit", &stats, &no_live_eps, &counting);
    if (counting.live_bytes.load(.acquire) != 0 or counting.live_allocs.load(.acquire) != 0) {
        return error.TrackAHostAllocLeak;
    }
    if (track_a_post_deinit.fds != pre_init.fds) return error.TrackAFdLeak;
    if (track_a_post_deinit.threads != pre_init.threads) return error.TrackAThreadLeak;

    // 4. Optional ICE Renegotiation Phase (on its own dedicated scoped host runtime)
    if (cfg.enable_ice) {
        try runIceRenegotiationPhase(gpa, &cfg, &counting, &stats);
        try main_io.sleep(.fromMilliseconds(50), .awake);
        const ice_post_deinit = try sampleCheckpoint(main_io, "ice_post_deinit", &stats, &no_live_eps, &counting);
        if (counting.live_bytes.load(.acquire) != 0 or counting.live_allocs.load(.acquire) != 0) {
            return error.IcePhaseHostAllocLeak;
        }
        if (ice_post_deinit.fds != pre_init.fds) return error.IcePhaseFdLeak;
        if (ice_post_deinit.threads != pre_init.threads) return error.IcePhaseThreadLeak;
    }

    // 5. Track B: Repeated Endpoint Init / Shutdown / Deinit Churn on a dedicated scoped host runtime
    const track_b_budget_ns: ?i96 = if (cfg.duration_s > 0)
        std.Io.Clock.awake.now(main_io).nanoseconds + @as(i96, @max(@as(u32, 3), (cfg.duration_s * 35) / 100)) * std.time.ns_per_s
    else
        null;

    {
        var track_b_threaded = std.Io.Threaded.init(gpa, .{});
        defer track_b_threaded.deinit();
        const io = track_b_threaded.io();

        const seg_ns: i96 = @as(i96, cfg.segment_s) * std.time.ns_per_s;
        var next_seg_ns = std.Io.Clock.awake.now(io).nanoseconds + seg_ns;
        var seg_idx: u32 = 1;
        var cycle: u64 = 0;

        while (true) {
            if (track_b_budget_ns) |deadline| {
                if (cycle >= 6 and std.Io.Clock.awake.now(io).nanoseconds >= deadline) break;
            } else {
                if (cycle >= cfg.track_b_cycles) break;
            }

            try runTrackBOneCycle(io, &counting, (cycle % 2) == 0, cycle, &stats);
            if (counting.live_bytes.load(.acquire) != 0 or counting.live_allocs.load(.acquire) != 0) {
                return error.TrackBHostAllocLeak;
            }

            cycle += 1;
            stats.track_b_cycles = cycle;

            const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            if (now_ns >= next_seg_ns or (track_b_budget_ns == null and cycle % 6 == 0)) {
                var lbl_buf: [32]u8 = undefined;
                const lbl = std.fmt.bufPrint(&lbl_buf, "track_b_seg_{d}", .{seg_idx}) catch "track_b_seg";
                _ = try sampleCheckpoint(io, lbl, &stats, &no_live_eps, &counting);
                seg_idx += 1;
                next_seg_ns = now_ns + seg_ns;
            }
        }
    }

    // 6. Final Post-Deinit Residual Verification (all Endpoints + all scoped host pools destroyed)
    try main_io.sleep(.fromMilliseconds(100), .awake);
    const final = try sampleCheckpoint(main_io, "final_post_deinit", &stats, &no_live_eps, &counting);

    const host_live_bytes = counting.live_bytes.load(.acquire);
    const host_live_allocs = counting.live_allocs.load(.acquire);
    const fd_delta_vs_pre = final.fds - pre_init.fds;
    const thread_delta_vs_pre = final.threads - pre_init.threads;
    const rss_delta_vs_warmup_kib: i64 =
        @as(i64, @intCast(final.curr_rss_bytes / 1024)) - @as(i64, @intCast(post_warmup.curr_rss_bytes / 1024));
    const rss_delta_vs_track_a_kib: i64 =
        @as(i64, @intCast(final.curr_rss_bytes / 1024)) - @as(i64, @intCast(track_a_post_deinit.curr_rss_bytes / 1024));

    std.debug.print(
        "SOAK_SUMMARY mode={s} elapsed_ms={d} trackA_rounds={d} trackB_cycles={d} " ++
            "surviving_chunks={d} surviving_bytes={d} bulk_rounds={d} cancel_checks={d} " ++
            "revoke_cycles={d} relay_restarts={d} ice_reneg_cycles={d} neg_verified={d} max_wake_ms={d} " ++
            "host_residual(bytes={d},allocs={d},peak_B={d},total_allocs={d}) " ++
            "fds(pre={d},final={d},delta={d}) threads(pre={d},warmup={d},trackA_deinit={d},final={d},delta_vs_pre={d}) " ++
            "rss_kib(pre={d},warmup={d},trackA_deinit={d},final={d},peak={d},delta_vs_warmup={d},delta_vs_trackA={d})\n",
        .{
            @tagName(cfg.mode),
            stats.elapsedMs(main_io),
            stats.track_a_rounds,
            stats.track_b_cycles,
            stats.surviving_chunks,
            stats.surviving_bytes,
            stats.bulk_rounds,
            stats.cancel_checks,
            stats.revoke_cycles,
            stats.relay_restarts,
            stats.ice_reneg_cycles,
            stats.neg_checks_verified,
            stats.max_wake_ms,
            host_live_bytes,
            host_live_allocs,
            counting.peak_live_bytes.load(.monotonic),
            counting.total_allocs.load(.monotonic),
            pre_init.fds,
            final.fds,
            fd_delta_vs_pre,
            pre_init.threads,
            post_warmup.threads,
            track_a_post_deinit.threads,
            final.threads,
            thread_delta_vs_pre,
            pre_init.curr_rss_bytes / 1024,
            post_warmup.curr_rss_bytes / 1024,
            track_a_post_deinit.curr_rss_bytes / 1024,
            final.curr_rss_bytes / 1024,
            final.peak_rss_bytes / 1024,
            rss_delta_vs_warmup_kib,
            rss_delta_vs_track_a_kib,
        },
    );

    if (host_live_bytes != 0 or host_live_allocs != 0) return error.FinalHostAllocLeak;
    if (fd_delta_vs_pre != 0) return error.FinalFdLeak;
    if (thread_delta_vs_pre != 0) return error.FinalThreadLeak;
    if (rss_delta_vs_warmup_kib > 32 * 1024) return error.UnboundedRssGrowth;
    if (cfg.mode == .soak and cfg.duration_s > 0 and stats.elapsedMs(main_io) < @as(u64, cfg.duration_s) * 1000) {
        return error.SoakEndedEarly;
    }

    std.debug.print("PASS: Stage 5B SDK lifecycle & stability verification complete\n", .{});
}
