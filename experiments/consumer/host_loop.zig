// Independent external single-loop OS event-loop consumer (`kqueue` on macOS/BSD,
// `epoll` on Linux) verifying RFC-0006 single SDK-driven Reactor + HostWaker + budgeted
// `drainEvents` + reliable rearm across ALL THREE endpoints (`srv`, `cli_a`, `cli_b`)
// sharing ONE OS multiplexer loop with ZERO synchronous blocking SDK calls (`connect`,
// `acceptConnection`, `acceptStream`, `openStream`, `read`, `write`, `close`, `revokePeer`,
// `shutdown`) anywhere on the loop.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("octoii_net");

const is_linux = builtin.os.tag == .linux;
const is_darwin_or_bsd = builtin.os.tag == .macos or builtin.os.tag == .freebsd or
    builtin.os.tag == .netbsd or builtin.os.tag == .openbsd or builtin.os.tag == .dragonfly;

/// Single OS event-loop multiplexer (`kqueue` / `epoll`) shared by all endpoints in the host.
const HostMux = struct {
    mux_fd: std.posix.fd_t,
    wake_rd: std.posix.fd_t,
    wake_wr: std.posix.fd_t,
    waker_calls: std.atomic.Value(u64) = .init(0),
    mux_waits: u64 = 0,

    fn init() !HostMux {
        if (is_linux) {
            const epfd = std.c.epoll_create1(std.os.linux.EPOLL.CLOEXEC);
            if (epfd < 0) return error.MuxInitFailed;
            errdefer _ = std.c.close(epfd);

            const efd = std.c.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
            if (efd < 0) return error.MuxInitFailed;
            errdefer _ = std.c.close(efd);

            var ev = std.os.linux.epoll_event{
                .events = std.os.linux.EPOLL.IN,
                .data = .{ .fd = efd },
            };
            if (std.c.epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, efd, &ev) != 0) return error.MuxInitFailed;
            return .{ .mux_fd = epfd, .wake_rd = efd, .wake_wr = efd };
        } else if (is_darwin_or_bsd) {
            const kq = std.c.kqueue();
            if (kq < 0) return error.MuxInitFailed;
            errdefer _ = std.c.close(kq);

            var fds: [2]std.posix.fd_t = .{ -1, -1 };
            if (std.c.pipe(&fds) != 0) return error.MuxInitFailed;
            errdefer {
                _ = std.c.close(fds[0]);
                _ = std.c.close(fds[1]);
            }
            const nonblock_bit: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
            for (fds) |fd| {
                const fl = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
                if (fl < 0 or std.c.fcntl(fd, std.c.F.SETFL, fl | nonblock_bit) < 0) return error.MuxInitFailed;
            }

            const kev = [_]std.c.Kevent{.{
                .ident = @intCast(fds[0]),
                .filter = std.c.EVFILT.READ,
                .flags = std.c.EV.ADD | std.c.EV.ENABLE,
                .fflags = 0,
                .data = 0,
                .udata = 0,
            }};
            var empty: [0]std.c.Kevent = .{};
            if (std.c.kevent(kq, &kev, 1, &empty, 0, null) < 0) return error.MuxInitFailed;
            return .{ .mux_fd = kq, .wake_rd = fds[0], .wake_wr = fds[1] };
        } else {
            return error.UnsupportedHostOs;
        }
    }

    fn deinit(self: *HostMux) void {
        _ = std.c.close(self.mux_fd);
        _ = std.c.close(self.wake_rd);
        if (self.wake_wr != self.wake_rd) _ = std.c.close(self.wake_wr);
    }

    fn wakerCallback(raw: ?*anyopaque) void {
        const self: *HostMux = @ptrCast(@alignCast(raw.?));
        _ = self.waker_calls.fetchAdd(1, .acq_rel);
        if (is_linux) {
            var one: u64 = 1;
            _ = std.c.write(self.wake_wr, std.mem.asBytes(&one).ptr, @sizeOf(u64));
        } else {
            var b: [1]u8 = .{1};
            _ = std.c.write(self.wake_wr, &b, 1);
        }
    }

    fn waker(self: *HostMux) net.HostWaker {
        return .{ .ctx = self, .wake_fn = wakerCallback };
    }

    fn waitOnce(self: *HostMux, timeout_ms: i32) !bool {
        self.mux_waits += 1;
        if (is_linux) {
            var evs: [4]std.os.linux.epoll_event = undefined;
            const rc = std.c.epoll_wait(self.mux_fd, &evs, evs.len, timeout_ms);
            if (rc <= 0) return false;
            var cnt: u64 = 0;
            while (std.c.read(self.wake_rd, std.mem.asBytes(&cnt).ptr, @sizeOf(u64)) > 0) {}
            return true;
        } else if (is_darwin_or_bsd) {
            var ts = std.c.timespec{
                .sec = @divTrunc(timeout_ms, 1000),
                .nsec = @as(isize, @rem(timeout_ms, 1000)) * 1_000_000,
            };
            var empty: [0]std.c.Kevent = .{};
            var out: [4]std.c.Kevent = undefined;
            const rc = std.c.kevent(self.mux_fd, &empty, 0, &out, out.len, &ts);
            if (rc <= 0) return false;
            var drain_buf: [64]u8 = undefined;
            while (std.c.read(self.wake_rd, &drain_buf, drain_buf.len) > 0) {}
            return true;
        } else {
            return error.UnsupportedHostOs;
        }
    }
};

fn admitAll(_: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
    return .admit;
}

/// Unified single-loop driver hosting ALL endpoints (`srv`, `cli_a`, `cli_b`) on ONE `HostMux`.
const SingleLoopHost = struct {
    const num_eps = 3;

    alloc: std.mem.Allocator,
    io: std.Io,
    mux: *HostMux,
    eps: [num_eps]*net.Endpoint,
    pending: [num_eps]std.ArrayListUnmanaged(net.EndpointEvent) = .{ .empty, .empty, .empty },
    host_task_ticks: u64 = 0,

    fn deinit(self: *SingleLoopHost) void {
        for (0..num_eps) |idx| {
            for (self.pending[idx].items) |ev| {
                switch (ev.op_completed.result) {
                    .stream_read => |rd| self.eps[idx].releaseEventBuffer(rd.buf),
                    .stream_opened, .stream_accepted => |sv| {
                        var s = sv;
                        s.close();
                    },
                    .connected, .connection_accepted => |cv| {
                        var c = cv;
                        c.close();
                    },
                    else => {},
                }
            }
            self.pending[idx].deinit(self.alloc);
        }
    }

    fn takePending(self: *SingleLoopHost, ep_idx: usize, target_id: net.OpId) ?net.OpResult {
        for (self.pending[ep_idx].items, 0..) |ev, i| {
            if (ev.op_completed.op_id.eql(target_id)) {
                const found = self.pending[ep_idx].orderedRemove(i);
                return found.op_completed.result;
            }
        }
        return null;
    }

    fn remainingWatchdogMs(self: *SingleLoopHost, deadline_ns: i96) !i32 {
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now_ns >= deadline_ns) return error.WaitTimeout;
        const rem_ms = @divTrunc(deadline_ns - now_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms);
        return @intCast(@max(@as(i96, 1), @min(rem_ms, 30_000)));
    }

    fn pollAllOnce(self: *SingleLoopHost, batch_size: usize) !bool {
        var scratch: [16]net.EndpointEvent = undefined;
        const cap = @min(batch_size, scratch.len);
        var any_has_more = false;
        for (0..num_eps) |idx| {
            const dr = self.eps[idx].drainEvents(scratch[0..cap]);
            for (scratch[0..dr.count]) |ev| {
                try self.pending[idx].append(self.alloc, ev);
            }
            // Only buffered ready work (`has_more`) triggers another non-sleeping turn;
            // `contended == true` already armed unlock-wake so host may sleep safely!
            if (dr.has_more) any_has_more = true;
        }
        // Yield point for sibling host-loop tasks between budgeted batches.
        self.host_task_ticks += 1;
        return any_has_more;
    }

    const AnyOpHit = struct { idx: usize, result: net.OpResult };

    fn takeAnyPending(self: *SingleLoopHost, ep_idx: usize, targets: []const net.OpId, done: []const bool) ?AnyOpHit {
        for (targets, 0..) |tid, ti| {
            if (done[ti]) continue;
            if (self.takePending(ep_idx, tid)) |r| {
                return .{ .idx = ti, .result = r };
            }
        }
        return null;
    }

    /// Drive the shared OS mux until ANY unresolved `OpId` in `targets` completes on `ep_idx`.
    fn awaitAnyOp(self: *SingleLoopHost, ep_idx: usize, targets: []const net.OpId, done: []const bool, batch_size: usize) !AnyOpHit {
        if (self.takeAnyPending(ep_idx, targets, done)) |hit| return hit;

        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + 3 * std.time.ns_per_s;
        while (true) {
            const any_has_more = try self.pollAllOnce(batch_size);
            if (self.takeAnyPending(ep_idx, targets, done)) |hit| return hit;
            if (any_has_more) {
                _ = try self.remainingWatchdogMs(deadline_ns);
                continue;
            }
            var all_armed = true;
            for (0..num_eps) |idx| {
                if (!self.eps[idx].rearmHostWaker()) all_armed = false;
            }
            if (all_armed) {
                const rem_ms = try self.remainingWatchdogMs(deadline_ns);
                if (!try self.mux.waitOnce(rem_ms)) return error.WaitTimeout;
            }
        }
    }

    /// Drive the single shared `HostMux` with budgeted `drainEvents(batch_size)` + reliable
    /// rearm across ALL endpoints until `target_id` completes on `ep_idx`.
    /// Sustained readiness yields between batches (zero unbounded inner drain loop), and
    /// contended endpoints sleep safely on unlock-wake with ONLY an overall deadline watchdog.
    fn awaitOp(self: *SingleLoopHost, ep_idx: usize, target_id: net.OpId, batch_size: usize) !net.OpResult {
        if (self.takePending(ep_idx, target_id)) |r| return r;

        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + 3 * std.time.ns_per_s;
        while (true) {
            const any_has_more = try self.pollAllOnce(batch_size);
            if (self.takePending(ep_idx, target_id)) |r| {
                return r;
            }
            if (any_has_more) {
                _ = try self.remainingWatchdogMs(deadline_ns);
                continue;
            }
            // Rearm EVERY endpoint atomically; sleep in kqueue/epoll when ALL are empty or
            // contended (unlock-wake armed). Never use short polling timeouts!
            var all_armed = true;
            for (0..num_eps) |idx| {
                if (!self.eps[idx].rearmHostWaker()) all_armed = false;
            }
            if (all_armed) {
                const rem_ms = try self.remainingWatchdogMs(deadline_ns);
                if (!try self.mux.waitOnce(rem_ms)) return error.WaitTimeout;
            }
        }
    }

    /// Idiomatic non-blocking submit helper: retries `error.Busy` (lock contention) and
    /// `error.CapacityUnavailable` (temporary pool/slot saturation) strictly via HostWaker
    /// on the shared OS mux (zero short timeout fallback; overall deadline watchdog fails).
    fn submitRetry(self: *SingleLoopHost, comptime f: anytype, args: anytype) !net.OpId {
        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + 3 * std.time.ns_per_s;
        while (true) {
            if (@call(.auto, f, args)) |op_id| {
                return op_id;
            } else |err| switch (err) {
                error.Busy, error.CapacityUnavailable => {
                    const any_has_more = try self.pollAllOnce(4);
                    if (any_has_more) {
                        _ = try self.remainingWatchdogMs(deadline_ns);
                        continue;
                    }
                    var all_armed = true;
                    for (0..num_eps) |idx| {
                        if (!self.eps[idx].rearmHostWaker()) all_armed = false;
                    }
                    if (all_armed) {
                        const rem_ms = try self.remainingWatchdogMs(deadline_ns);
                        if (!try self.mux.waitOnce(rem_ms)) return error.WaitTimeout;
                    }
                },
                else => return err,
            }
        }
    }
};

pub fn main() !void {
    var gpa_state = std.heap.DebugAllocator(.{}).init;
    defer {
        const leak = gpa_state.deinit();
        if (leak != .ok) @panic("host_loop detected host memory leak");
    }
    const alloc = gpa_state.allocator();

    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const alpn = "octoii-host-loop/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0x51));
    const cli_a_id = try net.Identity.fromSeed(@splat(0x52));
    const cli_b_id = try net.Identity.fromSeed(@splat(0x53));

    // ONE shared OS multiplexer (`kqueue` / `epoll`) for ALL endpoints!
    var mux = try HostMux.init();
    defer mux.deinit();

    var srv = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_streams_per_connection = 128, .max_total_streams = 256 },
    });
    defer srv.deinit();
    try srv.setHostWaker(mux.waker());
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli_a = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_a_id,
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_streams_per_connection = 2, .max_total_streams = 8 },
    });
    defer cli_a.deinit();
    try cli_a.setHostWaker(mux.waker());
    try cli_a.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var cli_b = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_b_id,
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_streams_per_connection = 128, .max_total_streams = 256 },
    });
    defer cli_b.deinit();
    try cli_b.setHostWaker(mux.waker());

    const ep_srv: usize = 0;
    const ep_a: usize = 1;
    const ep_b: usize = 2;
    var host = SingleLoopHost{
        .alloc = alloc,
        .io = io,
        .mux = &mux,
        .eps = .{ &srv, &cli_a, &cli_b },
    };
    defer host.deinit();

    // 1. Concurrent 3-waiter `submitAcceptConnection` + `cancelOp` race against two dials on
    //    ONE single kqueue/epoll loop: allow ANY valid winner among the 3 accept waiters, verify
    //    exact-once delivery of both connections (zero lost/duplicated) and 1 canceled waiter.
    const srv_addr = try srv.address();
    const acc_ops = [3]net.OpId{
        try host.submitRetry(net.Endpoint.submitAcceptConnection, .{ &srv, alpn }),
        try host.submitRetry(net.Endpoint.submitAcceptConnection, .{ &srv, alpn }),
        try host.submitRetry(net.Endpoint.submitAcceptConnection, .{ &srv, alpn }),
    };
    const op_dial_a = try host.submitRetry(net.Endpoint.submitConnect, .{ &cli_a, srv.peerId(), alpn, net.AsyncConnectOptions{ .timeout_ms = 3000 } });
    const op_dial_b = try host.submitRetry(net.Endpoint.submitConnectAddress, .{ &cli_b, srv_addr, alpn, net.AsyncConnectAddressOptions{ .timeout_ms = 3000 } });
    srv.cancelOp(acc_ops[2]);

    var conn_a = switch (try host.awaitOp(ep_a, op_dial_a, 2)) {
        .connected => |c| c,
        else => return error.ExpectedConnectA,
    };
    var conn_b = switch (try host.awaitOp(ep_b, op_dial_b, 2)) {
        .connected => |c| c,
        else => return error.ExpectedConnectB,
    };

    var acc_done = [3]bool{ false, false, false };
    var accepted_a: ?net.Connection = null;
    var accepted_b: ?net.Connection = null;
    var accepted_count: usize = 0;
    var canceled_count: usize = 0;
    while (accepted_count < 2) {
        const hit = try host.awaitAnyOp(ep_srv, &acc_ops, &acc_done, 2);
        acc_done[hit.idx] = true;
        switch (hit.result) {
            .connection_accepted => |c| {
                accepted_count += 1;
                if (c.peerId().eql(cli_a.peerId())) {
                    if (accepted_a != null) return error.DuplicateAcceptA;
                    accepted_a = c;
                } else if (c.peerId().eql(cli_b.peerId())) {
                    if (accepted_b != null) return error.DuplicateAcceptB;
                    accepted_b = c;
                } else {
                    return error.UnexpectedAcceptedPeer;
                }
            },
            .err => |e| {
                if (e != error.Canceled) return error.ExpectedAcceptCanceled;
                canceled_count += 1;
            },
            else => return error.UnexpectedAcceptOutcome,
        }
    }
    // Resolve the single remaining waiter (either `acc_ops[2]` already canceled, or if `acc_ops[2]`
    // won a connection before `cancelOp` ran, cancel the remaining unmatched waiter).
    for (0..3) |i| {
        if (!acc_done[i]) {
            if (i != 2) srv.cancelOp(acc_ops[i]);
            switch (try host.awaitOp(ep_srv, acc_ops[i], 2)) {
                .err => |e| {
                    if (e != error.Canceled) return error.ExpectedAcceptCanceled;
                    canceled_count += 1;
                },
                else => return error.ExpectedAcceptCanceled,
            }
            acc_done[i] = true;
        }
    }
    if (accepted_count != 2 or canceled_count != 1) return error.UnexpectedMultiAcceptCounts;
    var srv_a = accepted_a orelse return error.MissingAcceptedA;
    var srv_b = accepted_b orelse return error.MissingAcceptedB;
    std.debug.print("[ok] 1. concurrent 3-waiter submitAcceptConnection + cancelOp race: exact-once 2/2 delivered, 1 canceled\n", .{});

    // 2. Local active stream-open quota (`max_streams_per_connection = 2`) + non-blocking `submitCloseStream` recovery!
    const op_s1 = try host.submitRetry(net.Endpoint.submitOpenStream, .{ &cli_a, &conn_a, net.StreamOptions{ .class = .control } });
    const op_s2 = try host.submitRetry(net.Endpoint.submitOpenStream, .{ &cli_a, &conn_a, net.StreamOptions{ .class = .interactive } });
    const op_s3 = try host.submitRetry(net.Endpoint.submitOpenStream, .{ &cli_a, &conn_a, net.StreamOptions{ .class = .bulk } });

    var s1 = switch (try host.awaitOp(ep_a, op_s1, 2)) {
        .stream_opened => |s| s,
        else => return error.ExpectedStream1,
    };
    var s2 = switch (try host.awaitOp(ep_a, op_s2, 2)) {
        .stream_opened => |s| s,
        else => return error.ExpectedStream2,
    };
    switch (try host.awaitOp(ep_a, op_s3, 2)) {
        .err => |e| if (e != error.ResourceExhausted) return error.ExpectedResourceExhausted,
        else => return error.ExpectedQuotaError,
    }
    const op_close_s2 = try host.submitRetry(net.Endpoint.submitCloseStream, .{ &cli_a, &s2 });
    switch (try host.awaitOp(ep_a, op_close_s2, 2)) {
        .stream_closed => {},
        else => return error.ExpectedCloseS2,
    }
    const op_s4 = try host.submitRetry(net.Endpoint.submitOpenStream, .{ &cli_a, &conn_a, net.StreamOptions{ .class = .interactive } });
    var s4 = switch (try host.awaitOp(ep_a, op_s4, 2)) {
        .stream_opened => |s| s,
        else => return error.ExpectedStream4AfterClose,
    };
    std.debug.print("[ok] 2. local stream-open quota (2/2 cap -> ResourceExhausted) recovered via non-blocking submitCloseStream\n", .{});

    // 3. Remote QUIC MAX_STREAMS stream-open credit exhaustion & recovery on the SAME single loop!
    //    `cli_b` & `srv_b` both allow 128 local streams, exceeding OpenSSL's initial 100-bidi-stream
    //    QUIC peer credit. Open 100 streams + submit 101st (parks waiting for peer MAX_STREAMS),
    //    then have `cli_b` & `srv_b` close streams non-blockingly on the same loop -> 101st succeeds!
    const credit_count: usize = 100;
    var credit_cli_streams: [credit_count]net.Stream = undefined;
    var credit_srv_streams: [credit_count]net.Stream = undefined;
    for (0..credit_count) |i| {
        const oid_open = try host.submitRetry(net.Endpoint.submitOpenStream, .{ &cli_b, &conn_b, net.StreamOptions{} });
        credit_cli_streams[i] = switch (try host.awaitOp(ep_b, oid_open, 4)) {
            .stream_opened => |s| s,
            else => return error.ExpectedCreditStreamOpen,
        };
        const oid_w = try host.submitRetry(net.Endpoint.submitWrite, .{ &cli_b, &credit_cli_streams[i], "c" });
        const oid_acc = try host.submitRetry(net.Endpoint.submitAcceptStream, .{ &srv, &srv_b });
        switch (try host.awaitOp(ep_b, oid_w, 4)) {
            .stream_written => {},
            else => return error.ExpectedCreditWrite,
        }
        credit_srv_streams[i] = switch (try host.awaitOp(ep_srv, oid_acc, 4)) {
            .stream_accepted => |s| s,
            else => return error.ExpectedCreditAccept,
        };
    }

    // 101st openStream MUST park (waiting for peer QUIC MAX_STREAMS credit, NOT failing ResourceExhausted!).
    const op_credit_101 = try host.submitRetry(net.Endpoint.submitOpenStream, .{ &cli_b, &conn_b, net.StreamOptions{} });
    // Close first 4 streams cleanly on BOTH sides so server transmits QUIC MAX_STREAMS credit!
    for (0..4) |i| {
        const op_fc = try host.submitRetry(net.Endpoint.submitFinishWrite, .{ &cli_b, &credit_cli_streams[i] });
        const op_fs = try host.submitRetry(net.Endpoint.submitFinishWrite, .{ &srv, &credit_srv_streams[i] });
        _ = try host.awaitOp(ep_b, op_fc, 4);
        _ = try host.awaitOp(ep_srv, op_fs, 4);
        const op_cc = try host.submitRetry(net.Endpoint.submitCloseStream, .{ &cli_b, &credit_cli_streams[i] });
        const op_cs = try host.submitRetry(net.Endpoint.submitCloseStream, .{ &srv, &credit_srv_streams[i] });
        _ = try host.awaitOp(ep_b, op_cc, 4);
        _ = try host.awaitOp(ep_srv, op_cs, 4);
    }
    var credit_101 = switch (try host.awaitOp(ep_b, op_credit_101, 4)) {
        .stream_opened => |s| s,
        else => return error.ExpectedCredit101Recovery,
    };
    // Exercise 101st stream end-to-end and close all 101 streams cleanly on both sides!
    _ = try host.awaitOp(ep_b, try host.submitRetry(net.Endpoint.submitWrite, .{ &cli_b, &credit_101, "R" }), 4);
    var credit_srv_101 = switch (try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitAcceptStream, .{ &srv, &srv_b }), 4)) {
        .stream_accepted => |s| s,
        else => return error.ExpectedCredit101Accept,
    };
    switch (try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitRead, .{ &srv, &credit_srv_101, 16 }), 4)) {
        .stream_read => |rd| {
            defer srv.releaseEventBuffer(rd.buf);
            if (!std.mem.eql(u8, "R", rd.buf.slice())) return error.Credit101PayloadMismatch;
        },
        else => return error.ExpectedCredit101Read,
    }
    _ = try host.awaitOp(ep_b, try host.submitRetry(net.Endpoint.submitCloseStream, .{ &cli_b, &credit_101 }), 4);
    _ = try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitCloseStream, .{ &srv, &credit_srv_101 }), 4);
    for (4..credit_count) |i| {
        _ = try host.awaitOp(ep_b, try host.submitRetry(net.Endpoint.submitCloseStream, .{ &cli_b, &credit_cli_streams[i] }), 8);
        _ = try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitCloseStream, .{ &srv, &credit_srv_streams[i] }), 8);
    }
    std.debug.print("[ok] 3. remote QUIC MAX_STREAMS credit exhaustion (100/100) + recovery (101st stream opened) verified on single mux\n", .{});

    // 4. Pooled non-blocking B1 bounded `submitWrite` (multi-chunk > 16 KiB advancing by exact `n`)
    //    + `submitFinishWrite` + `submitAcceptStream` + `submitRead` -> exact byte-for-byte + peer EOF!
    var payload: [40 * 1024 + 137]u8 = undefined;
    for (&payload, 0..) |*b, idx| {
        b.* = @truncate((idx *% 37 +% 19) ^ 0x5A);
    }
    const op_acc_s1 = try host.submitRetry(net.Endpoint.submitAcceptStream, .{ &srv, &srv_a });
    var srv_s1_opt: ?net.Stream = null;
    var received: std.ArrayListUnmanaged(u8) = .empty;
    defer received.deinit(alloc);
    var saw_eof = false;

    var send_off: usize = 0;
    var write_chunks: usize = 0;
    var active_write: ?net.OpId = try host.submitRetry(net.Endpoint.submitWrite, .{ &cli_a, &s1, payload[0..] });
    var active_fin: ?net.OpId = null;
    var fin_done = false;
    var active_read: ?net.OpId = null;

    const xfer_dl = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
    while (!fin_done or !saw_eof) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= xfer_dl) return error.DeadlineExceeded;
        const any_more = try host.pollAllOnce(4);
        var progressed = false;
        if (srv_s1_opt == null) {
            if (host.takePending(ep_srv, op_acc_s1)) |res| {
                srv_s1_opt = switch (res) {
                    .stream_accepted => |s| s,
                    else => return error.ExpectedAcceptS1,
                };
                active_read = try host.submitRetry(net.Endpoint.submitRead, .{ &srv, &srv_s1_opt.?, 4096 });
                progressed = true;
            }
        }
        if (active_write) |oid_w| {
            if (host.takePending(ep_a, oid_w)) |res| {
                const n = switch (res) {
                    .stream_written => |nw| nw,
                    else => return error.ExpectedWriteComplete,
                };
                if (n == 0 or n > 16 * 1024 or send_off + n > payload.len) return error.InvalidWriteProgress;
                send_off += n;
                write_chunks += 1;
                if (send_off < payload.len) {
                    active_write = try host.submitRetry(net.Endpoint.submitWrite, .{ &cli_a, &s1, payload[send_off..] });
                } else {
                    active_write = null;
                    active_fin = try host.submitRetry(net.Endpoint.submitFinishWrite, .{ &cli_a, &s1 });
                }
                progressed = true;
            }
        }
        if (active_fin) |oid_f| {
            if (host.takePending(ep_a, oid_f)) |res| {
                switch (res) {
                    .stream_finished => {},
                    else => return error.ExpectedFinishComplete,
                }
                active_fin = null;
                fin_done = true;
                progressed = true;
            }
        }
        if (active_read) |oid_r| {
            if (host.takePending(ep_srv, oid_r)) |res| {
                switch (res) {
                    .stream_read => |rd| {
                        defer srv.releaseEventBuffer(rd.buf);
                        if (rd.buf.len > 0) try received.appendSlice(alloc, rd.buf.slice());
                        if (rd.eof) {
                            saw_eof = true;
                            active_read = null;
                        } else {
                            active_read = try host.submitRetry(net.Endpoint.submitRead, .{ &srv, &srv_s1_opt.?, 4096 });
                        }
                    },
                    else => return error.ExpectedReadComplete,
                }
                progressed = true;
            }
        }
        if (!progressed and !any_more and (!fin_done or !saw_eof)) {
            var all_armed = true;
            for (0..3) |idx| {
                if (!host.eps[idx].rearmHostWaker()) all_armed = false;
            }
            if (all_armed) {
                const rem_ms = try host.remainingWatchdogMs(xfer_dl);
                if (!try host.mux.waitOnce(rem_ms)) return error.WaitTimeout;
            }
        }
    }
    var srv_s1 = srv_s1_opt.?;
    if (write_chunks < 3) return error.ExpectedMultiChunkWrite;
    if (!std.mem.eql(u8, &payload, received.items)) return error.PayloadMismatch;
    std.debug.print("[ok] 4. pooled non-blocking B1 submitWrite ({d} chunks, bytes={d})/acceptStream/read + half-close FIN -> peer EOF\n", .{ write_chunks, received.items.len });

    // 5. O(1) lock-free `cancelOp` on a parked `submitRead` -> `error.Canceled`.
    const op_parked_read = try host.submitRetry(net.Endpoint.submitRead, .{ &cli_a, &s1, 1024 });
    const c0 = std.Io.Clock.awake.now(io).nanoseconds;
    cli_a.cancelOp(op_parked_read);
    const cancel_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - c0, std.time.ns_per_us);
    switch (try host.awaitOp(ep_a, op_parked_read, 2)) {
        .err => |e| if (e != error.Canceled) return error.ExpectedCanceled,
        else => return error.ExpectedCanceled,
    }
    std.debug.print("[ok] 5. O(1) lock-free cancelOp on parked submitRead -> Canceled (host_call_us={d})\n", .{cancel_us});

    // 6. Budgeted drain (`batch=2`) + coalesced waker + reliable rearm across 6 writes.
    var op_ws: [6]net.OpId = undefined;
    for (0..6) |i| {
        var msg_buf: [16]u8 = undefined;
        const msg = std.fmt.bufPrint(&msg_buf, "chunk-{d}", .{i}) catch unreachable;
        op_ws[i] = try host.submitRetry(net.Endpoint.submitWrite, .{ &cli_a, &s4, msg });
    }
    for (op_ws) |oid| {
        switch (try host.awaitOp(ep_a, oid, 2)) {
            .stream_written => |n| if (n == 0) return error.ZeroWrite,
            else => |other| {
                std.debug.print("UNEXPECTED BATCH WRITE RESULT: {any}\n", .{other});
                return error.ExpectedBatchWrite;
            },
        }
    }
    std.debug.print("[ok] 6. budgeted drainEvents(batch=2) + reliable rearm verified (shared_wakes={d}, mux_waits={d})\n", .{
        mux.waker_calls.load(.acquire),
        mux.mux_waits,
    });

    // 7. Non-blocking `submitRevokePeer` -> reliable terminal `.peer_revoked`, while sibling `cli_b`
    //    keeps exchanging messages non-blockingly on the SAME single host loop!
    var sb_cli = switch (try host.awaitOp(ep_b, try host.submitRetry(net.Endpoint.submitOpenStream, .{ &cli_b, &conn_b, net.StreamOptions{} }), 2)) {
        .stream_opened => |s| s,
        else => return error.ExpectedSiblingOpen,
    };
    _ = try host.awaitOp(ep_b, try host.submitRetry(net.Endpoint.submitWrite, .{ &cli_b, &sb_cli, "sibling-alive-1" }), 2);
    var sb_srv = switch (try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitAcceptStream, .{ &srv, &srv_b }), 2)) {
        .stream_accepted => |s| s,
        else => return error.ExpectedSiblingAccept,
    };
    switch (try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitRead, .{ &srv, &sb_srv, 64 }), 2)) {
        .stream_read => |rd| {
            defer srv.releaseEventBuffer(rd.buf);
            if (!std.mem.eql(u8, "sibling-alive-1", rd.buf.slice())) return error.SiblingMismatch1;
        },
        else => return error.ExpectedSiblingRead1,
    }

    const srv_origin = srv_b.origin() orelse return error.MissingSrvOrigin;
    if (srv_origin != .direct) return error.ExpectedDirectOrigin;
    const cli_b_path = (try conn_b.tryPathStatus()) orelse return error.MissingCliBPath;
    if (cli_b_path.active != .direct) return error.ExpectedDirectPath;
    if (try srv.tryRelayStatus() != null) return error.UnexpectedRelayStatus;
    if (srv.statusVersion() == 0) return error.ExpectedStatusVersionAdvance;

    const op_rev = try host.submitRetry(net.Endpoint.submitRevokePeer, .{ &srv, cli_a.peerId() });
    switch (try host.awaitOp(ep_srv, op_rev, 2)) {
        .peer_revoked => |r| try r,
        else => return error.ExpectedPeerRevoked,
    }
    if (!srv_a.isClosed()) return error.RevokedConnStillOpen;
    if (try srv_a.tryPathStatus() != null) return error.ClosedConnStillHasPathStatus;

    _ = try host.awaitOp(ep_b, try host.submitRetry(net.Endpoint.submitWrite, .{ &cli_b, &sb_cli, "sibling-alive-2" }), 2);
    switch (try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitRead, .{ &srv, &sb_srv, 64 }), 2)) {
        .stream_read => |rd| {
            defer srv.releaseEventBuffer(rd.buf);
            if (!std.mem.eql(u8, "sibling-alive-2", rd.buf.slice())) return error.SiblingMismatch2;
        },
        else => return error.ExpectedSiblingRead2,
    }
    std.debug.print("[ok] 7. non-blocking submitRevokePeer verified; sibling peer continuous on single mux\n", .{});

    // 8. Non-blocking close of ALL remaining streams/connections + `submitShutdown` on ALL 3 endpoints!
    _ = try host.awaitOp(ep_a, try host.submitRetry(net.Endpoint.submitCloseStream, .{ &cli_a, &s1 }), 2);
    _ = try host.awaitOp(ep_a, try host.submitRetry(net.Endpoint.submitCloseStream, .{ &cli_a, &s4 }), 2);
    _ = try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitCloseStream, .{ &srv, &srv_s1 }), 2);
    _ = try host.awaitOp(ep_b, try host.submitRetry(net.Endpoint.submitCloseStream, .{ &cli_b, &sb_cli }), 2);
    _ = try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitCloseStream, .{ &srv, &sb_srv }), 2);

    _ = try host.awaitOp(ep_a, try host.submitRetry(net.Endpoint.submitCloseConnection, .{ &cli_a, &conn_a }), 2);
    _ = try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitCloseConnection, .{ &srv, &srv_a }), 2);
    _ = try host.awaitOp(ep_b, try host.submitRetry(net.Endpoint.submitCloseConnection, .{ &cli_b, &conn_b }), 2);
    _ = try host.awaitOp(ep_srv, try host.submitRetry(net.Endpoint.submitCloseConnection, .{ &srv, &srv_b }), 2);

    const op_sd_srv = try host.submitRetry(net.Endpoint.submitShutdown, .{&srv});
    const op_sd_a = try host.submitRetry(net.Endpoint.submitShutdown, .{&cli_a});
    const op_sd_b = try host.submitRetry(net.Endpoint.submitShutdown, .{&cli_b});
    if (try host.awaitOp(ep_srv, op_sd_srv, 2) != .shutdown_complete) return error.ExpectedShutdownSrv;
    if (try host.awaitOp(ep_a, op_sd_a, 2) != .shutdown_complete) return error.ExpectedShutdownA;
    if (try host.awaitOp(ep_b, op_sd_b, 2) != .shutdown_complete) return error.ExpectedShutdownB;

    // Unregister HostWaker cleanly (barrier) before destroying shared `mux`.
    srv.setHostWaker(null) catch {};
    cli_a.setHostWaker(null) catch {};
    cli_b.setHostWaker(null) catch {};

    std.debug.print("[ok] 8. non-blocking close + submitShutdown verified across all 3 endpoints (total_wakes={d}, total_mux_waits={d})\n", .{
        mux.waker_calls.load(.acquire),
        mux.mux_waits,
    });
    std.debug.print("PASS: single-loop both-ends OS multiplexer ({s}) verified full non-blocking lifecycle + MAX_STREAMS credit recovery + zero leak\n", .{
        if (is_linux) "epoll" else "kqueue",
    });
}
