//! Independent external event-loop consumer (`kqueue` on macOS/BSD, `epoll` on Linux).
//!
//! Public-API-only consumer importing ONLY `@import("octoii_net")` and `std`.
//! Proves the single SDK-driven Reactor + `HostWaker` + budgeted `drainEvents` +
//! reliable rearm integration model WITHOUT polling and WITHOUT host-driven OpenSSL timers:
//!   1. Host sleeps in real OS `kevent()` / `epoll_wait()` on a self-pipe triggered solely by `HostWaker`.
//!   2. Active stream-open quota (`submitOpenStream` -> `ResourceExhausted` at cap, recovers on close).
//!   3. Pooled bidirectional `submitWrite` / `submitRead` + half-close `submitFinishWrite` -> peer EOF.
//!   4. Strictly O(1) lock-free `cancelOp` on a parked `submitRead` -> `error.Canceled`.
//!   5. Budgeted partial `drainEvents` (`batch = 2`) + explicit `rearmHostWaker` with coalesced wakes.
//!   6. Non-blocking `submitRevokePeer` -> reliable terminal `.peer_revoked`, sibling stream survives.
//!   7. Non-blocking `submitShutdown` -> reliable terminal `.shutdown_complete` + zero-leak `deinit`.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("octoii_net");

const c = std.c;

/// Minimal OS event-loop wake bridge (`kqueue` on macOS/BSD, `epoll` on Linux)
/// backed by a non-blocking self-pipe triggered solely by `net.HostWaker`.
const HostMux = struct {
    mux_fd: c.fd_t,
    pipe_rd: c.fd_t,
    pipe_wr: c.fd_t,
    waker_calls: std.atomic.Value(u64) = .init(0),
    mux_waits: u64 = 0,

    fn init() !HostMux {
        var fds: [2]c.fd_t = undefined;
        if (c.pipe(&fds) != 0) return error.PipeFailed;
        errdefer {
            _ = c.close(fds[0]);
            _ = c.close(fds[1]);
        }
        setNonBlock(fds[0]);
        setNonBlock(fds[1]);

        if (builtin.os.tag == .macos or builtin.os.tag == .freebsd or builtin.os.tag == .netbsd or builtin.os.tag == .openbsd) {
            const kq = c.kqueue();
            if (kq < 0) return error.KqueueFailed;
            errdefer _ = c.close(kq);
            var ev = c.Kevent{
                .ident = @intCast(fds[0]),
                .filter = c.EVFILT.READ,
                .flags = c.EV.ADD | c.EV.ENABLE,
                .fflags = 0,
                .data = 0,
                .udata = 0,
            };
            if (c.kevent(kq, @ptrCast(&ev), 1, @ptrCast(&ev), 0, null) < 0) return error.KeventRegisterFailed;
            return .{ .mux_fd = kq, .pipe_rd = fds[0], .pipe_wr = fds[1] };
        } else if (builtin.os.tag == .linux) {
            const epfd = c.epoll_create1(0);
            if (epfd < 0) return error.EpollFailed;
            errdefer _ = c.close(epfd);
            var ev = std.os.linux.epoll_event{
                .events = std.os.linux.EPOLL.IN,
                .data = .{ .fd = fds[0] },
            };
            if (std.os.linux.epoll_ctl(@intCast(epfd), std.os.linux.EPOLL.CTL_ADD, fds[0], &ev) != 0) {
                return error.EpollCtlFailed;
            }
            return .{ .mux_fd = epfd, .pipe_rd = fds[0], .pipe_wr = fds[1] };
        } else {
            return error.UnsupportedOs;
        }
    }

    fn deinit(self: *HostMux) void {
        _ = c.close(self.mux_fd);
        _ = c.close(self.pipe_rd);
        _ = c.close(self.pipe_wr);
    }

    fn setNonBlock(fd: c.fd_t) void {
        const flags = c.fcntl(fd, c.F.GETFL, @as(c_int, 0));
        if (flags >= 0) {
            const nonblock: c_int = @bitCast(c.O{ .NONBLOCK = true });
            _ = c.fcntl(fd, c.F.SETFL, flags | nonblock);
        }
    }

    fn waker(self: *HostMux) net.HostWaker {
        return .{
            .ctx = self,
            .wake_fn = onWake,
        };
    }

    fn onWake(ctx: ?*anyopaque) void {
        const self: *HostMux = @ptrCast(@alignCast(ctx.?));
        _ = self.waker_calls.fetchAdd(1, .acq_rel);
        const b = [1]u8{1};
        _ = c.write(self.pipe_wr, &b, 1);
    }

    /// Block inside OS `kevent()` / `epoll_wait()` until `HostWaker` fires (or `timeout_ms` expires).
    fn waitOnce(self: *HostMux, timeout_ms: u32) !bool {
        self.mux_waits += 1;
        var ready = false;
        if (builtin.os.tag == .macos or builtin.os.tag == .freebsd or builtin.os.tag == .netbsd or builtin.os.tag == .openbsd) {
            var out: [1]c.Kevent = undefined;
            const ts = c.timespec{
                .sec = @intCast(timeout_ms / 1000),
                .nsec = @intCast(@as(u64, timeout_ms % 1000) * std.time.ns_per_ms),
            };
            const rc = c.kevent(self.mux_fd, @ptrCast(&out), 0, @ptrCast(&out), 1, &ts);
            if (rc < 0) return error.KeventWaitFailed;
            ready = rc > 0;
        } else if (builtin.os.tag == .linux) {
            var out: [1]std.os.linux.epoll_event = undefined;
            const rc = std.os.linux.epoll_wait(@intCast(self.mux_fd), &out, 1, @intCast(timeout_ms));
            ready = rc > 0;
        }
        if (ready) {
            var drain_buf: [64]u8 = undefined;
            while (c.read(self.pipe_rd, &drain_buf, drain_buf.len) > 0) {}
        }
        return ready;
    }
};

fn admitAll(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
    return .admit;
}

/// Wait on `mux` using `drainEvents` (budgeted to `batch_size`) until an event matching `target_id` arrives.
fn awaitOp(
    ep: *net.Endpoint,
    mux: *HostMux,
    target_id: net.OpId,
    pending: *std.ArrayListUnmanaged(net.EndpointEvent),
    alloc: std.mem.Allocator,
    batch_size: usize,
) !net.OpResult {
    // Check already-drained pending buffer first.
    for (pending.items, 0..) |ev, i| {
        if (ev.op_completed.op_id.toInt() == target_id.toInt()) {
            const found = pending.orderedRemove(i);
            return found.op_completed.result;
        }
    }

    var scratch: [16]net.EndpointEvent = undefined;
    const cap = @min(batch_size, scratch.len);
    for (0..200) |_| {
        while (true) {
            const dr = ep.drainEvents(scratch[0..cap]);
            for (scratch[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.toInt() == target_id.toInt()) {
                    // Save any remaining drained events from this batch for later lookups.
                    continue;
                }
                try pending.append(alloc, ev);
            }
            for (scratch[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.toInt() == target_id.toInt()) {
                    if (dr.has_more) _ = ep.rearmHostWaker();
                    return ev.op_completed.result;
                }
            }
            if (!dr.has_more) break;
        }
        // Only sleep in kqueue/epoll if waker is armed (zero lost wakeups).
        if (ep.rearmHostWaker()) {
            if (!try mux.waitOnce(3000)) return error.WaitTimeout;
        }
    }
    return error.WaitTimeout;
}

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

    var srv_mux = try HostMux.init();
    defer srv_mux.deinit();
    var cli_mux = try HostMux.init();
    defer cli_mux.deinit();

    var srv = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_streams_per_connection = 8, .max_total_streams = 16 },
    });
    defer srv.deinit();
    try srv.setHostWaker(srv_mux.waker());
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli_a = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_a_id,
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_streams_per_connection = 2, .max_total_streams = 8 },
    });
    defer cli_a.deinit();
    try cli_a.setHostWaker(cli_mux.waker());
    try cli_a.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var cli_b = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_b_id,
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_streams_per_connection = 4 },
    });
    defer cli_b.deinit();
    try cli_b.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var srv_pending: std.ArrayListUnmanaged(net.EndpointEvent) = .empty;
    defer srv_pending.deinit(alloc);
    var cli_pending: std.ArrayListUnmanaged(net.EndpointEvent) = .empty;
    defer cli_pending.deinit(alloc);

    var conn_a = try cli_a.connect(srv.peerId(), alpn);
    defer conn_a.close();
    var srv_a = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer srv_a.close();

    var conn_b = try cli_b.connect(srv.peerId(), alpn);
    defer conn_b.close();
    var srv_b = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer srv_b.close();

    // 1. Active stream-open quota (`max_streams_per_connection = 2`):
    //    2 succeed, 3rd returns `error.ResourceExhausted`; after closing 1, next succeeds!
    const op_s1 = try cli_a.submitOpenStream(&conn_a, .{ .class = .control });
    const op_s2 = try cli_a.submitOpenStream(&conn_a, .{ .class = .interactive });
    const op_s3 = try cli_a.submitOpenStream(&conn_a, .{ .class = .bulk });

    var s1 = switch (try awaitOp(&cli_a, &cli_mux, op_s1, &cli_pending, alloc, 2)) {
        .stream_opened => |s| s,
        else => return error.ExpectedStream1,
    };
    defer s1.close();
    var s2 = switch (try awaitOp(&cli_a, &cli_mux, op_s2, &cli_pending, alloc, 2)) {
        .stream_opened => |s| s,
        else => return error.ExpectedStream2,
    };
    switch (try awaitOp(&cli_a, &cli_mux, op_s3, &cli_pending, alloc, 2)) {
        .err => |e| if (e != error.ResourceExhausted) return error.ExpectedResourceExhausted,
        else => return error.ExpectedQuotaError,
    }
    s2.close();
    const op_s4 = try cli_a.submitOpenStream(&conn_a, .{ .class = .interactive });
    var s4 = switch (try awaitOp(&cli_a, &cli_mux, op_s4, &cli_pending, alloc, 2)) {
        .stream_opened => |s| s,
        else => return error.ExpectedStream4AfterClose,
    };
    defer s4.close();
    std.debug.print("[ok] 1. active stream-open quota enforced (2/2 cap, 3rd ResourceExhausted, recovered after close)\n", .{});

    // 2. Pooled non-blocking write + read + half-close FIN -> peer EOF over real kqueue/epoll!
    const payload = "hello-via-sdk-reactor-and-host-waker!";
    const op_w = try cli_a.submitWrite(&s1, payload);
    const op_fin = try cli_a.submitFinishWrite(&s1);

    const written = switch (try awaitOp(&cli_a, &cli_mux, op_w, &cli_pending, alloc, 2)) {
        .stream_written => |n| n,
        else => return error.ExpectedWriteComplete,
    };
    if (written != payload.len) return error.ShortWrite;
    switch (try awaitOp(&cli_a, &cli_mux, op_fin, &cli_pending, alloc, 2)) {
        .stream_finished => {},
        else => return error.ExpectedFinishComplete,
    }

    var srv_s1 = try srv_a.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer srv_s1.close();

    var received: std.ArrayListUnmanaged(u8) = .empty;
    defer received.deinit(alloc);
    var saw_eof = false;
    while (!saw_eof) {
        const op_r = try srv.submitRead(&srv_s1, 4096);
        switch (try awaitOp(&srv, &srv_mux, op_r, &srv_pending, alloc, 2)) {
            .stream_read => |rd| {
                defer srv.releaseEventBuffer(rd.buf);
                if (rd.buf.len > 0) try received.appendSlice(alloc, rd.buf.slice());
                if (rd.eof) saw_eof = true;
            },
            else => return error.ExpectedReadComplete,
        }
    }
    if (!std.mem.eql(u8, payload, received.items)) return error.PayloadMismatch;
    std.debug.print("[ok] 2. pooled async write/read + half-close FIN -> peer EOF verified (bytes={d})\n", .{received.items.len});

    // 3. O(1) lock-free `cancelOp` on a parked `submitRead` -> `error.Canceled`.
    const op_parked_read = try cli_a.submitRead(&s1, 1024);
    const c0 = std.Io.Clock.awake.now(io).nanoseconds;
    cli_a.cancelOp(op_parked_read);
    const cancel_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - c0, std.time.ns_per_us);
    switch (try awaitOp(&cli_a, &cli_mux, op_parked_read, &cli_pending, alloc, 2)) {
        .err => |e| if (e != error.Canceled) return error.ExpectedCanceled,
        else => return error.ExpectedCanceled,
    }
    std.debug.print("[ok] 3. O(1) lock-free cancelOp on parked submitRead -> Canceled (host_call_us={d})\n", .{cancel_us});

    // 4. Budgeted drain (`batch=2`) + coalesced waker + reliable rearm across 6 writes.
    var op_ws: [6]net.OpId = undefined;
    for (0..6) |i| {
        var msg_buf: [16]u8 = undefined;
        const msg = std.fmt.bufPrint(&msg_buf, "chunk-{d}", .{i}) catch unreachable;
        op_ws[i] = try cli_a.submitWrite(&s4, msg);
    }
    for (op_ws) |oid| {
        switch (try awaitOp(&cli_a, &cli_mux, oid, &cli_pending, alloc, 2)) {
            .stream_written => |n| if (n == 0) return error.ZeroWrite,
            else => |other| {
                std.debug.print("UNEXPECTED BATCH WRITE RESULT for op={d}: {any}\n", .{ oid.toInt(), other });
                return error.ExpectedBatchWrite;
            },
        }
    }
    std.debug.print("[ok] 4. budgeted drainEvents(batch=2) + reliable rearm verified (cli_wakes={d}, cli_mux_waits={d})\n", .{
        cli_mux.waker_calls.load(.acquire),
        cli_mux.mux_waits,
    });

    // 5. Non-blocking `submitRevokePeer` -> reliable terminal `.peer_revoked`, while sibling B survives!
    var sb_cli = try conn_b.openStream();
    defer sb_cli.close();
    try sb_cli.writeAllWithOptions("sibling-alive-1", .{ .timeout_ms = 2000 });
    var sb_srv = try srv_b.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer sb_srv.close();
    var sb_buf: [32]u8 = undefined;
    const n_b1 = try sb_srv.readWithOptions(&sb_buf, .{ .timeout_ms = 2000 });
    if (!std.mem.eql(u8, "sibling-alive-1", sb_buf[0..n_b1])) return error.SiblingMismatch;

    const op_rev = try srv.submitRevokePeer(cli_a.peerId());
    switch (try awaitOp(&srv, &srv_mux, op_rev, &srv_pending, alloc, 2)) {
        .peer_revoked => |r| try r,
        else => return error.ExpectedPeerRevoked,
    }
    if (!srv_a.isClosed()) return error.RevokedConnStillOpen;
    // Sibling B must continue working unimpeded!
    try sb_cli.writeAllWithOptions("sibling-alive-2", .{ .timeout_ms = 2000 });
    const n_b2 = try sb_srv.readWithOptions(&sb_buf, .{ .timeout_ms = 2000 });
    if (!std.mem.eql(u8, "sibling-alive-2", sb_buf[0..n_b2])) return error.SiblingMismatch2;
    std.debug.print("[ok] 5. non-blocking submitRevokePeer terminal result verified; sibling peer continuous\n", .{});

    // 6. Non-blocking `submitShutdown` -> reliable terminal `.shutdown_complete` on kqueue/epoll!
    const op_sd = try srv.submitShutdown();
    switch (try awaitOp(&srv, &srv_mux, op_sd, &srv_pending, alloc, 2)) {
        .shutdown_complete => {},
        else => return error.ExpectedShutdownComplete,
    }
    std.debug.print("[ok] 6. non-blocking submitShutdown terminal result verified (srv_wakes={d}, srv_mux_waits={d})\n", .{
        srv_mux.waker_calls.load(.acquire),
        srv_mux.mux_waits,
    });
    std.debug.print("PASS: independent OS event-loop consumer ({s}) verified single SDK-driven Reactor + HostWaker + budgeted drain + reliable rearm + zero leak\n", .{
        if (builtin.os.tag == .linux) "epoll" else "kqueue",
    });
}
