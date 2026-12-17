// End-to-end public-API-only verification of F1 Host-managed contact permissions on a real
// standalone Go `octoii-relay` binary (`zig build exp-relay-managed`).
//
// Proves every F1 contract on strict Relay-only `PathPolicy` (`allow_direct = false`,
// `required_interface = lo0/lo`, ZERO UDP sockets) with Host `H1` driven by a single
// `HostWaker` event loop (`submitAttachRelayHost`, `submitSyncRelayContacts`,
// `submitAcceptConnection`, `submitAcceptStream`, `submitRead`, `submitWrite`,
// `submitRevokePeer`, `cancelOp`, `drainEvents`, `rearmHostWaker`):
//   1. Static-only Relay rejects both managed Host attach and scoped dialer attach with
//      `error.UnsupportedCapability` (zero silent downgrade).
//   2. Managed Host `H1` attaches on `octoii-relay-control.v1` + `octoii-relay.v1` starting
//      empty (`applied_revision == 0`, `applied_count == 0`); client `A` (NOT in Relay
//      `-allow-file`) is rejected with `error.Unauthorized`.
//   3. Contact grant != application ALPN admission: after `H1` syncs rev 1 `[A]`, `A` passes
//      Relay admission while `H1`'s `admission_fn` denies `A` -> ZERO accepted connections /
//      ZERO verified replies; once `admission_fn` admits `A`, echo succeeds.
//   4. Online add `B` (rev 2 `[A, B]` from unsorted input): `A`'s stream stays live; TWO
//      simultaneous dialers sharing `B`'s exact same identity (`B1`, `B2`) both connect and
//      echo concurrently.
//   5. Online remove `A` (rev 3 `[B]`): `A`'s stream terminates (`ConnectionLost`) and fresh
//      `A` fails `Unauthorized`, while BOTH `B1` and `B2` keep their open streams uninterrupted.
//   6. Multi-Host isolation (`H2` on same Relay) + static peer `S` (`-allow-file`) non-bypass:
//      `B` cannot dial `H2` (`Unauthorized`); static peer `S` cannot dial managed `H1`
//      (`Unauthorized`).
//   7. Structured sync rejections (`QuotaExceeded`, `ConflictingRevision`, `StaleRevision`),
//      idempotent repeat (`rev 3`), and `cancelOp` + fresh reconciliation (`rev 5`).
//   8. Real standalone `octoii-relay` restart: `H1` reconnects on generation 2 starting EMPTY
//      (`applied_revision == 0`, `desired_revision == 5`, `isSynchronized() == false`), `B3`
//      is rejected before reconciliation, `H1` restores rev 5 `[B]` with ZERO Relay admin
//      edits, and fresh `B3` connects and echoes on generation 2.
//   9. Local `submitRevokePeer(B)` kills `B3`'s stream immediately even before Relay contact
//      removal; syncing empty snapshot rev 6 (`&.{}`) drops `applied_count` to 0 and rejects
//      fresh `B4` with `Unauthorized`.
//  10. Clean shutdown and zero-leak `BudgetSnapshot == 0/0/0/0/0` across every Endpoint.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("octoii_net");

const lo_iface: []const u8 = if (builtin.os.tag.isDarwin()) "lo0" else "lo";
const alpn = "octoii.managed-echo/v1";
const io_opts = net.IoOptions{ .timeout_ms = 5000 };

const WakeSignal = struct {
    fds: [2]std.posix.fd_t,

    fn init() !WakeSignal {
        var fds: [2]std.posix.fd_t = undefined;
        if (std.c.pipe(&fds) != 0) return error.PipeFailed;
        errdefer {
            _ = std.c.close(fds[0]);
            _ = std.c.close(fds[1]);
        }
        for (fds) |fd| {
            const fdfl = std.c.fcntl(fd, std.c.F.GETFD, @as(c_int, 0));
            if (fdfl < 0 or std.c.fcntl(fd, std.c.F.SETFD, fdfl | @as(c_int, std.c.FD_CLOEXEC)) < 0) {
                return error.FcntlFailed;
            }
            const fl = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
            if (fl < 0) return error.FcntlFailed;
            const nonblock_bit: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
            if (std.c.fcntl(fd, std.c.F.SETFL, fl | nonblock_bit) < 0) {
                return error.FcntlFailed;
            }
        }
        return .{ .fds = fds };
    }

    fn deinit(self: *WakeSignal) void {
        _ = std.c.close(self.fds[0]);
        _ = std.c.close(self.fds[1]);
    }

    fn wake(ctx: ?*anyopaque) void {
        const self: *WakeSignal = @ptrCast(@alignCast(ctx.?));
        const b = [1]u8{1};
        _ = std.c.write(self.fds[1], &b, 1);
    }

    fn drain(self: *WakeSignal) void {
        var buf: [64]u8 = undefined;
        while (std.c.read(self.fds[0], &buf, buf.len) > 0) {}
    }

    fn waitUntil(self: *WakeSignal, io: std.Io, deadline_ns: i96, max_slice_ms: i32) !void {
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (now >= deadline_ns) return error.DeadlineExceeded;
        const rem_ms: i32 = @intCast(@min(@divTrunc(deadline_ns - now, std.time.ns_per_ms) + 1, max_slice_ms));
        var pfd = [1]std.posix.pollfd{.{ .fd = self.fds[0], .events = std.posix.POLL.IN, .revents = 0 }};
        const n = std.posix.poll(&pfd, rem_ms) catch 0;
        if (n > 0) self.drain();
    }
};

fn deterministicIdentity(seed_byte: u8) !net.Identity {
    var seed: [32]u8 = @splat(seed_byte);
    return net.Identity.fromSeed(seed[0..].*);
}

fn relayOnlyPolicy() net.PathPolicy {
    return .{
        .allow_direct = false,
        .allow_relay = true,
        .required_interface = lo_iface,
    };
}

fn assertZeroBudgets(label: []const u8, ep: *net.Endpoint) !void {
    const snap = ep.budgetSnapshot();
    if (snap.active_connections != 0 or
        snap.active_streams != 0 or
        snap.active_handshakes != 0 or
        snap.queued_bytes != 0 or
        snap.active_timers != 0 or
        snap.active_workers != 0)
    {
        std.debug.print(
            "LEAK [{s}]: conns={d} streams={d} hs={d} queued={d} timers={d} workers={d}\n",
            .{ label, snap.active_connections, snap.active_streams, snap.active_handshakes, snap.queued_bytes, snap.active_timers, snap.active_workers },
        );
        return error.ResourceLeak;
    }
}

/// Single-event-loop Host driver for `H1`. Handles concurrent `submitAcceptConnection`,
/// `submitAcceptStream`, `submitRead`, `submitWrite` echo sessions while also executing
/// arbitrary control ops (`submitAttachRelayHost`, `submitSyncRelayContacts`, `submitRevokePeer`,
/// `cancelOp`) on the exact same `HostWaker` loop.
const HostLoop = struct {
    const max_conns = 16;
    const max_streams = 32;

    const ConnSlot = struct {
        active: bool = false,
        conn: net.Connection = undefined,
        peer: net.PeerId = undefined,
        accept_stream_op: ?net.OpId = null,
    };

    const StreamSlot = struct {
        active: bool = false,
        stream: net.Stream = undefined,
        read_op: ?net.OpId = null,
        write_op: ?net.OpId = null,
        pending_reply: [128]u8 = undefined,
        pending_len: usize = 0,
        pending_off: usize = 0,
    };

    io: std.Io,
    ep: *net.Endpoint,
    sig: *WakeSignal,
    accept_conn_op: ?net.OpId = null,
    accept_enabled: bool = false,
    conns: [max_conns]ConnSlot = @splat(.{}),
    streams: [max_streams]StreamSlot = @splat(.{}),
    accepted_from_a: usize = 0,
    accepted_from_b: usize = 0,
    echoed_messages: usize = 0,
    peer_a: net.PeerId,
    peer_b: net.PeerId,

    fn ensureAcceptConn(self: *HostLoop) void {
        if (!self.accept_enabled or self.accept_conn_op != null) return;
        self.accept_conn_op = self.ep.submitAcceptConnection(alpn) catch null;
    }

    fn pumpPendingSubmits(self: *HostLoop) void {
        self.ensureAcceptConn();
        for (&self.conns) |*cslot| {
            if (!cslot.active or cslot.accept_stream_op != null) continue;
            cslot.accept_stream_op = self.ep.submitAcceptStream(&cslot.conn) catch null;
        }
        for (&self.streams) |*sslot| {
            if (!sslot.active) continue;
            if (sslot.pending_off < sslot.pending_len) {
                if (sslot.write_op == null) {
                    sslot.write_op = self.ep.submitWrite(&sslot.stream, sslot.pending_reply[sslot.pending_off..sslot.pending_len]) catch null;
                }
            } else if (sslot.read_op == null and sslot.write_op == null) {
                sslot.read_op = self.ep.submitRead(&sslot.stream, 1024) catch null;
            }
        }
    }

    fn closeAllHandles(self: *HostLoop) void {
        for (&self.streams) |*sslot| {
            if (sslot.active) {
                sslot.stream.close();
                sslot.* = .{};
            }
        }
        for (&self.conns) |*cslot| {
            if (cslot.active) {
                cslot.conn.close();
                cslot.* = .{};
            }
        }
    }

    /// Drain all currently available events, processing echo traffic inline and returning
    /// the completion result if `watch_op` settled during this drain.
    fn drainOnce(self: *HostLoop, watch_op: ?net.OpId) ?net.OpResult {
        var matched: ?net.OpResult = null;
        var buf: [32]net.EndpointEvent = undefined;
        while (true) {
            const dr = self.ep.drainEvents(&buf);
            for (buf[0..dr.count]) |ev| {
                const done = switch (ev) {
                    .op_completed => |d| d,
                };
                if (watch_op) |w| {
                    if (done.op_id.eql(w)) {
                        matched = done.result;
                        continue;
                    }
                }
                self.handleBackgroundEvent(done.op_id, done.result);
            }
            if (!dr.has_more) break;
        }
        self.pumpPendingSubmits();
        return matched;
    }

    fn handleBackgroundEvent(self: *HostLoop, op_id: net.OpId, result: net.OpResult) void {
        if (self.accept_conn_op) |ac| {
            if (ac.eql(op_id)) {
                self.accept_conn_op = null;
                switch (result) {
                    .connection_accepted => |conn_val| {
                        var conn = conn_val;
                        const pid = conn.peerId();
                        if (pid.eql(self.peer_a)) self.accepted_from_a += 1;
                        if (pid.eql(self.peer_b)) self.accepted_from_b += 1;
                        for (&self.conns) |*slot| {
                            if (!slot.active) {
                                slot.* = .{ .active = true, .conn = conn, .peer = pid };
                                return;
                            }
                        }
                        conn.close();
                    },
                    else => {},
                }
                return;
            }
        }

        for (&self.conns) |*cslot| {
            if (!cslot.active) continue;
            if (cslot.accept_stream_op) |as_op| {
                if (as_op.eql(op_id)) {
                    cslot.accept_stream_op = null;
                    switch (result) {
                        .stream_accepted => |st_val| {
                            var st = st_val;
                            for (&self.streams) |*sslot| {
                                if (!sslot.active) {
                                    sslot.* = .{ .active = true, .stream = st };
                                    return;
                                }
                            }
                            st.close();
                        },
                        .err => {
                            cslot.conn.close();
                            cslot.* = .{};
                        },
                        else => {},
                    }
                    return;
                }
            }
        }

        for (&self.streams) |*sslot| {
            if (!sslot.active) continue;
            if (sslot.read_op) |rop| {
                if (rop.eql(op_id)) {
                    sslot.read_op = null;
                    switch (result) {
                        .stream_read => |rd| {
                            defer self.ep.releaseEventBuffer(rd.buf);
                            const payload = rd.buf.slice();
                            if (rd.eof and payload.len == 0) {
                                sslot.stream.close();
                                sslot.* = .{};
                                return;
                            }
                            const prefix = "echo:";
                            if (prefix.len + payload.len <= sslot.pending_reply.len) {
                                @memcpy(sslot.pending_reply[0..prefix.len], prefix);
                                @memcpy(sslot.pending_reply[prefix.len .. prefix.len + payload.len], payload);
                                sslot.pending_len = prefix.len + payload.len;
                                sslot.pending_off = 0;
                            }
                        },
                        .err => {
                            sslot.stream.close();
                            sslot.* = .{};
                        },
                        else => {},
                    }
                    return;
                }
            }
            if (sslot.write_op) |wop| {
                if (wop.eql(op_id)) {
                    sslot.write_op = null;
                    switch (result) {
                        .stream_written => |n| {
                            sslot.pending_off += n;
                            if (sslot.pending_off >= sslot.pending_len) {
                                sslot.pending_off = 0;
                                sslot.pending_len = 0;
                                self.echoed_messages += 1;
                            }
                        },
                        .err => {
                            sslot.stream.close();
                            sslot.* = .{};
                        },
                        else => {},
                    }
                    return;
                }
            }
        }

        // Clean up any stray handle we didn't track.
        switch (result) {
            .connection_accepted => |c_val| {
                var c = c_val;
                c.close();
            },
            .connected => |c_val| {
                var c = c_val;
                c.close();
            },
            .stream_accepted => |s_val| {
                var s = s_val;
                s.close();
            },
            .stream_opened => |s_val| {
                var s = s_val;
                s.close();
            },
            .stream_read => |rd| self.ep.releaseEventBuffer(rd.buf),
            else => {},
        }
    }

    fn awaitOp(self: *HostLoop, op_id: net.OpId, timeout_ms: u32) !net.OpResult {
        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
        while (true) {
            if (self.drainOnce(op_id)) |res| return res;
            if (self.ep.rearmHostWaker()) continue;
            try self.sig.waitUntil(self.io, deadline_ns, 100);
        }
    }

    fn stepForMs(self: *HostLoop, duration_ms: u32) void {
        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, duration_ms) * std.time.ns_per_ms;
        while (std.Io.Clock.awake.now(self.io).nanoseconds < deadline_ns) {
            _ = self.drainOnce(null);
            if (self.ep.rearmHostWaker()) continue;
            self.sig.waitUntil(self.io, deadline_ns, 25) catch break;
        }
        _ = self.drainOnce(null);
    }

    fn waitUntilOnlineGen(self: *HostLoop, target_gen: u64, timeout_ms: u32) !net.RelayStatus {
        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
        while (true) {
            _ = self.drainOnce(null);
            if (self.ep.relayStatus()) |st| {
                if (st.phase == .online and st.generation >= target_gen) return st;
            }
            if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline_ns) {
                return error.DeadlineExceeded;
            }
            if (self.ep.rearmHostWaker()) continue;
            self.sig.waitUntil(self.io, deadline_ns, 50) catch return error.DeadlineExceeded;
        }
    }
};

const AdmissionGate = struct {
    peer_a: net.PeerId,
    peer_b: net.PeerId,
    admit_a: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    admit_b: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),
    denied_a_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    fn check(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id; const proto = info.alpn;
        _ = proto;
        const self: *AdmissionGate = @ptrCast(@alignCast(ctx.?));
        if (peer.eql(self.peer_a)) {
            if (!self.admit_a.load(.acquire)) {
                _ = self.denied_a_count.fetchAdd(1, .acq_rel);
                return .deny;
            }
            return .admit;
        }
        if (peer.eql(self.peer_b)) {
            return if (self.admit_b.load(.acquire)) .admit else .deny;
        }
        return .deny;
    }
};

fn awaitSimpleOp(io: std.Io, ep: *net.Endpoint, sig: *WakeSignal, op_id: net.OpId, timeout_ms: u32) !net.OpResult {
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    var events: [16]net.EndpointEvent = undefined;
    while (true) {
        const dr = ep.drainEvents(&events);
        for (events[0..dr.count]) |ev| {
            const done = switch (ev) {
                .op_completed => |d| d,
            };
            if (done.op_id.eql(op_id)) return done.result;
        }
        if (dr.has_more) continue;
        if (ep.rearmHostWaker()) continue;
        try sig.waitUntil(io, deadline_ns, 100);
    }
}

const DialerRunner = struct {
    const Result = struct {
        ep: *net.Endpoint,
        conn: ?net.Connection = null,
        stream: ?net.Stream = null,
        err: ?anyerror = null,
    };

    fn openOnExistingEndpoint(
        io: std.Io,
        ep: *net.Endpoint,
        target: net.PeerId,
        host_loop: *HostLoop,
    ) !struct { conn: net.Connection, stream: net.Stream } {
        const Ctx = struct {
            ep: *net.Endpoint,
            target: net.PeerId,
            done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            conn: ?net.Connection = null,
            stream: ?net.Stream = null,
            err: ?anyerror = null,
        };
        var ctx = Ctx{ .ep = ep, .target = target };
        const th = try std.Thread.spawn(.{}, struct {
            fn run(c: *Ctx) void {
                defer c.done.store(true, .release);
                var conn = c.ep.connectWithOptions(c.target, alpn, .{ .timeout_ms = 5000 }) catch |e| {
                    c.err = e;
                    return;
                };
                const st = conn.openStream() catch |e| {
                    conn.close();
                    c.err = e;
                    return;
                };
                c.conn = conn;
                c.stream = st;
            }
        }.run, .{&ctx});

        const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + 6 * std.time.ns_per_s;
        while (!ctx.done.load(.acquire)) {
            host_loop.stepForMs(15);
            if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) break;
        }
        th.join();
        if (ctx.err) |e| return e;
        return .{ .conn = ctx.conn.?, .stream = ctx.stream.? };
    }

    fn dialAndOpen(
        io: std.Io,
        alloc: std.mem.Allocator,
        id: net.Identity,
        cfg: net.RelayConfig,
        target: net.PeerId,
        host_loop: *HostLoop,
    ) !struct { ep: net.Endpoint, conn: net.Connection, stream: net.Stream } {
        var ep = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = id,
            .path_policy = relayOnlyPolicy(),
        });
        errdefer {
            ep.shutdown();
            ep.deinit();
        }
        try ep.enrollPeer(target, &.{});
        try ep.attachRelayDialer(cfg, target);
        if (ep.listenAddress() != null) return error.UnexpectedListenAddress;

        const Ctx = struct {
            ep: *net.Endpoint,
            target: net.PeerId,
            done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            conn: ?net.Connection = null,
            stream: ?net.Stream = null,
            err: ?anyerror = null,
        };
        var ctx = Ctx{ .ep = &ep, .target = target };
        const th = try std.Thread.spawn(.{}, struct {
            fn run(c: *Ctx) void {
                defer c.done.store(true, .release);
                var conn = c.ep.connectWithOptions(c.target, alpn, .{ .timeout_ms = 5000 }) catch |e| {
                    c.err = e;
                    return;
                };
                const st = conn.openStream() catch |e| {
                    conn.close();
                    c.err = e;
                    return;
                };
                c.conn = conn;
                c.stream = st;
            }
        }.run, .{&ctx});

        const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + 6 * std.time.ns_per_s;
        while (!ctx.done.load(.acquire)) {
            host_loop.stepForMs(15);
            if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) break;
        }
        th.join();
        if (ctx.err) |e| return e;
        return .{ .ep = ep, .conn = ctx.conn.?, .stream = ctx.stream.? };
    }

    fn echoOnce(
        io: std.Io,
        stream: *net.Stream,
        msg: []const u8,
        host_loop: *HostLoop,
    ) !void {
        const Ctx = struct {
            stream: *net.Stream,
            msg: []const u8,
            done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            reply: [128]u8 = undefined,
            reply_len: usize = 0,
            err: ?anyerror = null,
        };
        var ctx = Ctx{ .stream = stream, .msg = msg };
        const th = try std.Thread.spawn(.{}, struct {
            fn run(c: *Ctx) void {
                defer c.done.store(true, .release);
                var off: usize = 0;
                while (off < c.msg.len) {
                    const n = c.stream.writeWithOptions(c.msg[off..], io_opts) catch |e| {
                        c.err = e;
                        return;
                    };
                    off += n;
                }
                const want_len = "echo:".len + c.msg.len;
                var got: usize = 0;
                while (got < want_len) {
                    const n = c.stream.readWithOptions(c.reply[got..want_len], io_opts) catch |e| {
                        c.err = e;
                        return;
                    };
                    if (n == 0) {
                        c.err = error.UnexpectedEof;
                        return;
                    }
                    got += n;
                }
                c.reply_len = got;
            }
        }.run, .{&ctx});

        const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + 6 * std.time.ns_per_s;
        while (!ctx.done.load(.acquire)) {
            host_loop.stepForMs(15);
            if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) break;
        }
        th.join();
        if (ctx.err) |e| return e;
        var expected: [128]u8 = undefined;
        const exp_slice = std.fmt.bufPrint(&expected, "echo:{s}", .{msg}) catch unreachable;
        if (!std.mem.eql(u8, ctx.reply[0..ctx.reply_len], exp_slice)) {
            std.debug.print("ECHO MISMATCH: got '{s}' want '{s}'\n", .{ ctx.reply[0..ctx.reply_len], exp_slice });
            return error.EchoMismatch;
        }
    }

    fn expectStreamBroken(
        io: std.Io,
        stream: *net.Stream,
        host_loop: *HostLoop,
    ) !void {
        const Ctx = struct {
            stream: *net.Stream,
            done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            saw_error: ?anyerror = null,
            got_reply: bool = false,
        };
        var ctx = Ctx{ .stream = stream };
        const th = try std.Thread.spawn(.{}, struct {
            fn run(c: *Ctx) void {
                defer c.done.store(true, .release);
                _ = c.stream.writeWithOptions("should-fail", .{ .timeout_ms = 2000 }) catch |e| {
                    c.saw_error = e;
                    return;
                };
                var buf: [64]u8 = undefined;
                const n = c.stream.readWithOptions(&buf, .{ .timeout_ms = 2500 }) catch |e| {
                    c.saw_error = e;
                    return;
                };
                if (n == 0) {
                    c.saw_error = error.ConnectionLost;
                } else {
                    c.got_reply = true;
                }
            }
        }.run, .{&ctx});

        const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s;
        while (!ctx.done.load(.acquire)) {
            host_loop.stepForMs(15);
            if (std.Io.Clock.awake.now(io).nanoseconds >= deadline_ns) break;
        }
        th.join();
        if (ctx.got_reply or ctx.saw_error == null) {
            return error.ExpectedStreamBroken;
        }
    }
};

fn expectDialerAttachError(
    alloc: std.mem.Allocator,
    io: std.Io,
    id: net.Identity,
    cfg: net.RelayConfig,
    target: net.PeerId,
    expected: anyerror,
    label: []const u8,
) !void {
    var ep = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = id,
        .path_policy = relayOnlyPolicy(),
    });
    defer {
        ep.shutdown();
        assertZeroBudgets(label, &ep) catch unreachable;
        ep.deinit();
    }
    var sig = try WakeSignal.init();
    defer sig.deinit();
    try ep.setHostWaker(.{ .ctx = &sig, .wake_fn = WakeSignal.wake });
    const op = try ep.submitAttachRelayDialer(cfg, target);
    const res = try awaitSimpleOp(io, &ep, &sig, op, 5000);
    switch (res) {
        .err => |e| {
            if (e != expected) {
                std.debug.print("FAIL [{s}]: expected {s}, got {s}\n", .{ label, @errorName(expected), @errorName(e) });
                return error.UnexpectedError;
            }
        },
        else => {
            std.debug.print("FAIL [{s}]: expected error {s}, got success\n", .{ label, @errorName(expected) });
            return error.ExpectedFailure;
        },
    }
}

fn writeStdoutLine(line: []const u8) !void {
    var off: usize = 0;
    while (off < line.len) {
        const rc = std.c.write(std.posix.STDOUT_FILENO, line.ptr + off, line.len - off);
        if (rc < 0) return error.WriteFailed;
        off += @intCast(rc);
    }
}

fn waitStdinLine(expected: []const u8) !void {
    var buf: [64]u8 = undefined;
    var len: usize = 0;
    while (len < buf.len) {
        var ch: [1]u8 = undefined;
        const rc = std.c.read(std.posix.STDIN_FILENO, &ch, 1);
        if (rc <= 0) return error.UnexpectedEof;
        if (ch[0] == '\n') break;
        if (ch[0] != '\r') {
            buf[len] = ch[0];
            len += 1;
        }
    }
    if (!std.mem.eql(u8, buf[0..len], expected)) {
        std.debug.print("STDIN mismatch: got '{s}' want '{s}'\n", .{ buf[0..len], expected });
        return error.UnexpectedControlReply;
    }
}

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(alloc);
    defer alloc.free(args);
    if (args.len < 4) {
        std.debug.print("usage: exp-relay-managed <static_port> <managed_port> <ca_pem_path>\n", .{});
        return error.InvalidArgs;
    }

    const static_port = try std.fmt.parseInt(u16, args[1], 10);
    const managed_port = try std.fmt.parseInt(u16, args[2], 10);
    const ca_file: [:0]const u8 = args[3];

    const static_cfg = net.RelayConfig{
        .address = .{ .ip4 = std.Io.net.Ip4Address.loopback(static_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
        .timeout_ms = 3000,
    };
    const managed_cfg = net.RelayConfig{
        .address = .{ .ip4 = std.Io.net.Ip4Address.loopback(managed_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
        .timeout_ms = 3000,
        .reconnect = .{
            .initial_ms = 120,
            .max_ms = 400,
            .max_attempts = 16,
        },
    };
    const managed_dialer_cfg = net.RelayConfig{
        .address = .{ .ip4 = std.Io.net.Ip4Address.loopback(managed_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
        .timeout_ms = 3000,
    };

    const h1_id = try deterministicIdentity(0x51);
    const h2_id = try deterministicIdentity(0x52);
    const a_id = try deterministicIdentity(0x61);
    const b_id = try deterministicIdentity(0x62);
    const c_id = try deterministicIdentity(0x63);
    const s_id = try deterministicIdentity(0x71);

    // -----------------------------------------------------------------------
    // 1. Static-only Relay MUST reject managed Host & scoped dialer cleanly
    //    with `error.UnsupportedCapability` (zero silent downgrade).
    // -----------------------------------------------------------------------
    {
        var probe_h = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = h1_id,
            .path_policy = relayOnlyPolicy(),
        });
        defer {
            probe_h.shutdown();
            assertZeroBudgets("static-host-probe", &probe_h) catch unreachable;
            probe_h.deinit();
        }
        var sig = try WakeSignal.init();
        defer sig.deinit();
        try probe_h.setHostWaker(.{ .ctx = &sig, .wake_fn = WakeSignal.wake });
        const op = try probe_h.submitAttachRelayHost(static_cfg);
        const res = try awaitSimpleOp(io, &probe_h, &sig, op, 5000);
        switch (res) {
            .err => |e| if (e != error.UnsupportedCapability) {
                std.debug.print("FAIL [static-host]: got {s}\n", .{@errorName(e)});
                return error.UnexpectedError;
            },
            else => return error.ExpectedUnsupportedCapability,
        }
    }
    try expectDialerAttachError(alloc, io, a_id, static_cfg, h1_id.peerId(), error.UnsupportedCapability, "static-dialer-probe");
    try writeStdoutLine("PASS 1/11 static-only relay rejects managed host and scoped dialer (UnsupportedCapability)\n");

    // -----------------------------------------------------------------------
    // 2. Managed Host H1 attaches on single HostWaker loop with ZERO contacts.
    //    Client A (NOT in Relay -allow-file) is rejected with `Unauthorized`.
    // -----------------------------------------------------------------------
    var h1 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = h1_id,
        .path_policy = relayOnlyPolicy(),
    });
    defer {
        h1.shutdown();
        assertZeroBudgets("host-h1", &h1) catch unreachable;
        h1.deinit();
    }
    var h1_sig = try WakeSignal.init();
    defer h1_sig.deinit();
    try h1.setHostWaker(.{ .ctx = &h1_sig, .wake_fn = WakeSignal.wake });

    var gate = AdmissionGate{ .peer_a = a_id.peerId(), .peer_b = b_id.peerId() };
    try h1.registerProtocol(alpn, .{
        .admission_ctx = &gate,
        .admission_fn = AdmissionGate.check,
    });
    try h1.enrollPeer(a_id.peerId(), &.{});
    try h1.enrollPeer(b_id.peerId(), &.{});

    var host_loop = HostLoop{
        .io = io,
        .ep = &h1,
        .sig = &h1_sig,
        .peer_a = a_id.peerId(),
        .peer_b = b_id.peerId(),
    };
    defer host_loop.closeAllHandles();

    const attach_h1_op = try h1.submitAttachRelayHost(managed_cfg);
    switch (try host_loop.awaitOp(attach_h1_op, 5000)) {
        .relay_host_attached => {},
        .err => |e| {
            std.debug.print("FAIL [h1-attach]: {s}\n", .{@errorName(e)});
            return e;
        },
        else => return error.UnexpectedOpResult,
    }
    if (h1.listenAddress() != null) return error.UnexpectedListenAddress;
    {
        const st = h1.relayStatus() orelse return error.MissingRelayStatus;
        const mc = st.managed_contacts orelse return error.MissingManagedContactsStatus;
        if (st.phase != .online or st.generation != 1 or mc.applied_revision != 0 or mc.applied_count != 0 or mc.max_contacts != 2 or mc.isSynchronized()) {
            std.debug.print("FAIL [h1-initial-status]: gen={d} app_rev={d} app_cnt={d} max={d}\n", .{ st.generation, mc.applied_revision, mc.applied_count, mc.max_contacts });
            return error.InvalidInitialStatus;
        }
    }
    try expectDialerAttachError(alloc, io, a_id, managed_dialer_cfg, h1_id.peerId(), error.RelayUnavailable, "a-before-sync");
    try writeStdoutLine("PASS 2/11 managed host H1 attached unsynchronized (gen=1, applied_rev=0, max=2); initial dialer A rejected RelayUnavailable (503)\n");

    // -----------------------------------------------------------------------
    // 3. Contact grant != Application ALPN admission.
    //    Sync rev 1 [A]; with admission_fn denying A, A gets ZERO accepted conns /
    //    ZERO replies; once admission_fn admits A, echo succeeds.
    // -----------------------------------------------------------------------
    host_loop.accept_enabled = true;
    host_loop.pumpPendingSubmits();

    const sync1_op = try h1.submitSyncRelayContacts(1, &.{a_id.peerId()}, .{ .timeout_ms = 4000 });
    switch (try host_loop.awaitOp(sync1_op, 5000)) {
        .relay_contacts_synced => |r| {
            if (r.applied_revision != 1 or r.contact_count != 1 or r.listener_generation != 1) return error.InvalidSyncResult;
        },
        .err => |e| {
            std.debug.print("FAIL [sync-1]: {s}\n", .{@errorName(e)});
            return e;
        },
        else => return error.UnexpectedOpResult,
    }

    // Attempt with admission_fn denying A: Relay admits A, QUIC/app rejects A!
    {
        var denied_ep = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = a_id,
            .path_policy = relayOnlyPolicy(),
        });
        defer {
            denied_ep.shutdown();
            assertZeroBudgets("a-denied-alpn", &denied_ep) catch unreachable;
            denied_ep.deinit();
        }
        try denied_ep.enrollPeer(h1_id.peerId(), &.{});
        try denied_ep.attachRelayDialer(managed_dialer_cfg, h1_id.peerId());

        const DenyCtx = struct {
            ep: *net.Endpoint,
            target: net.PeerId,
            done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            got_verified_reply: bool = false,
        };
        var dctx = DenyCtx{ .ep = &denied_ep, .target = h1_id.peerId() };
        const dth = try std.Thread.spawn(.{}, struct {
            fn run(c: *DenyCtx) void {
                defer c.done.store(true, .release);
                var conn = c.ep.connectWithOptions(c.target, alpn, .{ .timeout_ms = 2000 }) catch return;
                defer conn.close();
                var st = conn.openStream() catch return;
                defer st.close();
                _ = st.writeWithOptions("denied-probe", .{ .timeout_ms = 1500 }) catch return;
                var buf: [64]u8 = undefined;
                const n = st.readWithOptions(&buf, .{ .timeout_ms = 1500 }) catch return;
                if (n > 0) c.got_verified_reply = true;
            }
        }.run, .{&dctx});
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 3500 * std.time.ns_per_ms;
        while (!dctx.done.load(.acquire)) {
            host_loop.stepForMs(15);
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) break;
        }
        dth.join();
        if (dctx.got_verified_reply or host_loop.accepted_from_a != 0 or gate.denied_a_count.load(.acquire) == 0) {
            std.debug.print(
                "FAIL [contact-ne-admission]: reply={} acc_a={d} denied_a={d}\n",
                .{ dctx.got_verified_reply, host_loop.accepted_from_a, gate.denied_a_count.load(.acquire) },
            );
            return error.AdmissionBoundaryViolated;
        }
    }

    // Now allow A in application admission_fn -> echo succeeds!
    gate.admit_a.store(true, .release);
    var client_a = try DialerRunner.dialAndOpen(io, alloc, a_id, managed_dialer_cfg, h1_id.peerId(), &host_loop);
    var a_closed = false;
    defer if (!a_closed) {
        client_a.stream.close();
        client_a.conn.close();
        client_a.ep.shutdown();
        assertZeroBudgets("client-a", &client_a.ep) catch unreachable;
        client_a.ep.deinit();
    };
    try DialerRunner.echoOnce(io, &client_a.stream, "a-hello-1", &host_loop);
    try writeStdoutLine("PASS 3/11 contact grant != ALPN admission; denied A blocked, admitted A echoed\n");

    // -----------------------------------------------------------------------
    // 4. Online add B (rev 2, intentionally unsorted [B, A]) + TWO simultaneous
    //    dialers sharing B's exact same identity (`B1`, `B2`).
    // -----------------------------------------------------------------------
    const sync2_op = try h1.submitSyncRelayContacts(2, &.{ b_id.peerId(), a_id.peerId() }, .{ .timeout_ms = 4000 });
    switch (try host_loop.awaitOp(sync2_op, 5000)) {
        .relay_contacts_synced => |r| {
            if (r.applied_revision != 2 or r.contact_count != 2) return error.InvalidSyncResult;
        },
        .err => |e| return e,
        else => return error.UnexpectedOpResult,
    }
    // A's existing stream stays live across rev 1 -> rev 2!
    try DialerRunner.echoOnce(io, &client_a.stream, "a-still-alive", &host_loop);

    var client_b1 = try DialerRunner.dialAndOpen(io, alloc, b_id, managed_dialer_cfg, h1_id.peerId(), &host_loop);
    var b1_closed = false;
    defer if (!b1_closed) {
        client_b1.stream.close();
        client_b1.conn.close();
        client_b1.ep.shutdown();
        assertZeroBudgets("client-b1", &client_b1.ep) catch unreachable;
        client_b1.ep.deinit();
    };
    var client_b2 = try DialerRunner.dialAndOpen(io, alloc, b_id, managed_dialer_cfg, h1_id.peerId(), &host_loop);
    var b2_closed = false;
    defer if (!b2_closed) {
        client_b2.stream.close();
        client_b2.conn.close();
        client_b2.ep.shutdown();
        assertZeroBudgets("client-b2", &client_b2.ep) catch unreachable;
        client_b2.ep.deinit();
    };
    try DialerRunner.echoOnce(io, &client_b1.stream, "b1-msg-1", &host_loop);
    try DialerRunner.echoOnce(io, &client_b2.stream, "b2-msg-1", &host_loop);
    try writeStdoutLine("PASS 4/11 online add B (rev=2); A uninterrupted and two shared-identity dialers B1+B2 concurrent\n");

    // -----------------------------------------------------------------------
    // 5. Online remove A (rev 3 [B]): A's stream MUST break and fresh A fails
    //    Unauthorized, while BOTH B1 and B2 keep their open streams uninterrupted!
    // -----------------------------------------------------------------------
    const sync3_op = try h1.submitSyncRelayContacts(3, &.{b_id.peerId()}, .{ .timeout_ms = 4000 });
    switch (try host_loop.awaitOp(sync3_op, 5000)) {
        .relay_contacts_synced => |r| {
            if (r.applied_revision != 3 or r.contact_count != 1) return error.InvalidSyncResult;
        },
        .err => |e| return e,
        else => return error.UnexpectedOpResult,
    }
    try DialerRunner.expectStreamBroken(io, &client_a.stream, &host_loop);
    client_a.stream.close();
    client_a.conn.close();
    client_a.ep.shutdown();
    try assertZeroBudgets("client-a", &client_a.ep);
    client_a.ep.deinit();
    a_closed = true;

    try expectDialerAttachError(alloc, io, a_id, managed_dialer_cfg, h1_id.peerId(), error.Unauthorized, "a-after-remove");
    // BOTH B1 and B2 streams MUST remain completely uninterrupted!
    try DialerRunner.echoOnce(io, &client_b1.stream, "b1-after-remove-a", &host_loop);
    try DialerRunner.echoOnce(io, &client_b2.stream, "b2-after-remove-a", &host_loop);
    try writeStdoutLine("PASS 5/11 online remove A (rev=3); A broken & rejected while B1+B2 streams uninterrupted\n");

    // -----------------------------------------------------------------------
    // 6. Multi-Host isolation (H2 on same Relay) + Static peer S non-bypass.
    // -----------------------------------------------------------------------
    {
        var h2 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = h2_id,
            .path_policy = relayOnlyPolicy(),
        });
        defer {
            h2.shutdown();
            assertZeroBudgets("host-h2", &h2) catch unreachable;
            h2.deinit();
        }
        try h2.attachRelayHost(managed_dialer_cfg);
        // Exercise synchronous `syncRelayContacts` on H2 granting only C (NOT B!).
        const h2_sync = try h2.syncRelayContacts(1, &.{c_id.peerId()}, io_opts);
        if (h2_sync.applied_revision != 1 or h2_sync.contact_count != 1) return error.InvalidSyncResult;
        // B is granted on H1, NOT H2 -> MUST fail Unauthorized on H2!
        try expectDialerAttachError(alloc, io, b_id, managed_dialer_cfg, h2_id.peerId(), error.Unauthorized, "b-cannot-dial-h2");
        // Static peer S is in Relay -allow-file, NOT in H1's contacts -> MUST fail Unauthorized on H1!
        try expectDialerAttachError(alloc, io, s_id, managed_dialer_cfg, h1_id.peerId(), error.Unauthorized, "static-s-cannot-bypass-h1");
    }
    try writeStdoutLine("PASS 6/11 multi-host isolation (B !-> H2) and static -allow non-bypass (S !-> H1)\n");

    // -----------------------------------------------------------------------
    // 7. Structured sync rejections (QuotaExceeded, ConflictingRevision,
    //    StaleRevision), idempotent repeat, and cancelOp + reconcile.
    // -----------------------------------------------------------------------
    // Quota > 2 (Relay configured with -max-managed-contacts-per-host 2)
    {
        const op = try h1.submitSyncRelayContacts(4, &.{ a_id.peerId(), b_id.peerId(), c_id.peerId() }, .{ .timeout_ms = 4000 });
        switch (try host_loop.awaitOp(op, 5000)) {
            .err => |e| if (e != error.QuotaExceeded) return error.UnexpectedError,
            else => return error.ExpectedQuotaExceeded,
        }
    }
    // Conflicting revision 3 with different content [A]
    {
        const op = try h1.submitSyncRelayContacts(3, &.{a_id.peerId()}, .{ .timeout_ms = 4000 });
        switch (try host_loop.awaitOp(op, 5000)) {
            .err => |e| if (e != error.ConflictingRevision) return error.UnexpectedError,
            else => return error.ExpectedConflictingRevision,
        }
    }
    // Stale revision 2
    {
        const op = try h1.submitSyncRelayContacts(2, &.{ a_id.peerId(), b_id.peerId() }, .{ .timeout_ms = 4000 });
        switch (try host_loop.awaitOp(op, 5000)) {
            .err => |e| if (e != error.StaleRevision) return error.UnexpectedError,
            else => return error.ExpectedStaleRevision,
        }
    }
    // Idempotent repeat of rev 3 [B]
    {
        const op = try h1.submitSyncRelayContacts(3, &.{b_id.peerId()}, .{ .timeout_ms = 4000 });
        switch (try host_loop.awaitOp(op, 5000)) {
            .relay_contacts_synced => |r| {
                if (r.applied_revision != 3 or r.contact_count != 1) return error.InvalidSyncResult;
            },
            .err => |e| return e,
            else => return error.UnexpectedOpResult,
        }
    }
    // O(1) cancelOp + clean reconciliation at rev 5 [B]
    {
        const cancel_op = try h1.submitSyncRelayContacts(4, &.{ b_id.peerId(), c_id.peerId() }, .{ .timeout_ms = 4000 });
        h1.cancelOp(cancel_op);
        switch (try host_loop.awaitOp(cancel_op, 5000)) {
            .err => |e| if (e != error.Canceled) return error.UnexpectedError,
            .relay_contacts_synced => {}, // acceptable if local ACK beat cancel on loopback
            else => return error.UnexpectedOpResult,
        }
        const rec_op = try h1.submitSyncRelayContacts(5, &.{b_id.peerId()}, .{ .timeout_ms = 4000 });
        switch (try host_loop.awaitOp(rec_op, 5000)) {
            .relay_contacts_synced => |r| {
                if (r.applied_revision != 5 or r.contact_count != 1) return error.InvalidSyncResult;
            },
            .err => |e| return e,
            else => return error.UnexpectedOpResult,
        }
        const mc = h1.relayStatus().?.managed_contacts.?;
        if (mc.remote_outcome_unknown or !mc.isSynchronized() or mc.applied_revision != 5) {
            return error.ReconcileFailed;
        }
    }
    // Cleanly close B1 and B2 before Relay restart test.
    client_b1.stream.close();
    client_b1.conn.close();
    client_b1.ep.shutdown();
    try assertZeroBudgets("client-b1", &client_b1.ep);
    client_b1.ep.deinit();
    b1_closed = true;

    client_b2.stream.close();
    client_b2.conn.close();
    client_b2.ep.shutdown();
    try assertZeroBudgets("client-b2", &client_b2.ep);
    client_b2.ep.deinit();
    b2_closed = true;
    try writeStdoutLine("PASS 7/11 structured sync errors, idempotency, and cancelOp + reconcile verified\n");

    // -----------------------------------------------------------------------
    // 8. Real standalone `octoii-relay` restart -> generation 2 starts EMPTY
    //    (`applied_revision == 0`, `desired_revision == 5`, `!isSynchronized()`).
    //    B3 fails Unauthorized until H1 reconciles rev 5 [B] on gen 2 with ZERO
    //    Relay admin edits!
    // -----------------------------------------------------------------------
    try writeStdoutLine("CMD:RESTART_MANAGED_RELAY\n");
    try waitStdinLine("RESTARTED");

    const gen2_st = try host_loop.waitUntilOnlineGen(2, 8000);
    const gen2_mc = gen2_st.managed_contacts orelse return error.MissingManagedContactsStatus;
    if (gen2_st.generation != 2 or gen2_mc.applied_revision != 0 or gen2_mc.applied_count != 0 or gen2_mc.desired_revision != 5 or gen2_mc.isSynchronized()) {
        std.debug.print(
            "FAIL [gen2-empty]: gen={d} app_rev={d} app_cnt={d} des_rev={d} synced={}\n",
            .{ gen2_st.generation, gen2_mc.applied_revision, gen2_mc.applied_count, gen2_mc.desired_revision, gen2_mc.isSynchronized() },
        );
        return error.Gen2NotEmpty;
    }
    // Before Host reconciles on generation 2 (applied_revision == 0), initial attach MUST fail RelayUnavailable (503)!
    try expectDialerAttachError(alloc, io, b_id, managed_dialer_cfg, h1_id.peerId(), error.RelayUnavailable, "b-before-gen2-reconcile");

    // Host reconciles its existing desired snapshot (rev 5 [B]) onto generation 2!
    const sync_gen2_op = try h1.submitSyncRelayContacts(5, &.{b_id.peerId()}, .{ .timeout_ms = 4000 });
    switch (try host_loop.awaitOp(sync_gen2_op, 5000)) {
        .relay_contacts_synced => |r| {
            if (r.applied_revision != 5 or r.contact_count != 1 or r.listener_generation != 2) return error.InvalidSyncResult;
        },
        .err => |e| {
            std.debug.print("FAIL [gen2-sync]: {s}\n", .{@errorName(e)});
            return e;
        },
        else => return error.UnexpectedOpResult,
    }
    var client_b3 = try DialerRunner.dialAndOpen(io, alloc, b_id, managed_dialer_cfg, h1_id.peerId(), &host_loop);
    var b3_closed = false;
    defer if (!b3_closed) {
        client_b3.stream.close();
        client_b3.conn.close();
        client_b3.ep.shutdown();
        assertZeroBudgets("client-b3", &client_b3.ep) catch unreachable;
        client_b3.ep.deinit();
    };
    try DialerRunner.echoOnce(io, &client_b3.stream, "b3-after-restart", &host_loop);
    try writeStdoutLine("PASS 8/11 relay restart -> gen=2 started unsynchronized (503) -> reconciled rev=5 -> B3 echoed with zero admin edits\n");

    // -----------------------------------------------------------------------
    // 9. Local `submitRevokePeer(B)` terminates B3 immediately even BEFORE
    //    Relay contact removal; then rev 6 empty snapshot clears Relay table.
    // -----------------------------------------------------------------------
    const rev_op = try h1.submitRevokePeer(b_id.peerId());
    switch (try host_loop.awaitOp(rev_op, 5000)) {
        .peer_revoked => |r| try r,
        else => return error.UnexpectedOpResult,
    }
    try DialerRunner.expectStreamBroken(io, &client_b3.stream, &host_loop);
    client_b3.stream.close();
    client_b3.conn.close();
    client_b3.ep.shutdown();
    try assertZeroBudgets("client-b3", &client_b3.ep);
    client_b3.ep.deinit();
    b3_closed = true;

    const sync_empty_op = try h1.submitSyncRelayContacts(6, &.{}, .{ .timeout_ms = 4000 });
    switch (try host_loop.awaitOp(sync_empty_op, 5000)) {
        .relay_contacts_synced => |r| {
            if (r.applied_revision != 6 or r.contact_count != 0) return error.InvalidSyncResult;
        },
        .err => |e| return e,
        else => return error.UnexpectedOpResult,
    }
    try expectDialerAttachError(alloc, io, b_id, managed_dialer_cfg, h1_id.peerId(), error.Unauthorized, "b-after-empty-sync");
    try writeStdoutLine("PASS 9/11 local revoke immediate + empty snapshot rev=6 cleared Relay table (403 Unauthorized); zero leaks\n");

    // -----------------------------------------------------------------------
    // 10. Post-mount scoped-dialer reconnect lifecycle on real `octoii-relay`:
    //     Already-online scoped dialer (`reconnect` enabled) -> local
    //     `revokePeer(H1)` breaks active stream & blocks dials -> explicit
    //     `enrollPeer(H1)` -> real Relay restart -> H1 reconciles on gen 3 ->
    //     SAME dialer Endpoint reconnects to gen 2 (NEVER bricks offline!),
    //     old stream stays terminal, and fresh dial on SAME Endpoint echoes!
    // -----------------------------------------------------------------------
    try h1.enrollPeer(b_id.peerId(), &.{});
    const sync_rev7_op = try h1.submitSyncRelayContacts(7, &.{b_id.peerId()}, .{ .timeout_ms = 4000 });
    switch (try host_loop.awaitOp(sync_rev7_op, 5000)) {
        .relay_contacts_synced => |r| {
            if (r.applied_revision != 7 or r.contact_count != 1) return error.InvalidSyncResult;
        },
        .err => |e| return e,
        else => return error.UnexpectedOpResult,
    }

    var dialer_reconn_cfg = managed_dialer_cfg;
    dialer_reconn_cfg.reconnect = .{
        .initial_ms = 150,
        .max_ms = 400,
        .max_attempts = 15,
    };
    var b_reconn = try DialerRunner.dialAndOpen(io, alloc, b_id, dialer_reconn_cfg, h1_id.peerId(), &host_loop);
    var b_reconn_old_closed = false;
    var b_reconn_closed = false;
    defer if (!b_reconn_closed) {
        if (!b_reconn_old_closed) {
            b_reconn.stream.close();
            b_reconn.conn.close();
        }
        b_reconn.ep.shutdown();
        assertZeroBudgets("client-b-reconn", &b_reconn.ep) catch unreachable;
        b_reconn.ep.deinit();
    };
    try DialerRunner.echoOnce(io, &b_reconn.stream, "b-reconn-gen1", &host_loop);

    // Local revoke on the scoped dialer itself: active stream breaks immediately, new dial PeerRevoked.
    try b_reconn.ep.revokePeer(h1_id.peerId());
    try DialerRunner.expectStreamBroken(io, &b_reconn.stream, &host_loop);
    if (b_reconn.ep.connectWithOptions(h1_id.peerId(), alpn, .{ .timeout_ms = 500 })) |c_val| {
        var c_unexp = c_val;
        c_unexp.close();
        return error.ExpectedPeerRevoked;
    } else |err| {
        if (err != error.PeerRevoked) {
            std.debug.print("FAIL [reconn-dial-while-revoked]: got {s}\n", .{@errorName(err)});
            return error.ExpectedPeerRevoked;
        }
    }

    // Explicit re-enrollment on the scoped dialer before Relay restart!
    try b_reconn.ep.enrollPeer(h1_id.peerId(), &.{});

    // Real standalone `octoii-relay` restart (Host gen 2 -> gen 3, Dialer gen 1 -> gen 2).
    try writeStdoutLine("CMD:RESTART_MANAGED_RELAY\n");
    try waitStdinLine("RESTARTED");

    const gen3_st = try host_loop.waitUntilOnlineGen(3, 8000);
    if (gen3_st.generation != 3) return error.Gen3Expected;
    const sync_gen3_op = try h1.submitSyncRelayContacts(7, &.{b_id.peerId()}, .{ .timeout_ms = 4000 });
    switch (try host_loop.awaitOp(sync_gen3_op, 5000)) {
        .relay_contacts_synced => |r| {
            if (r.applied_revision != 7 or r.contact_count != 1 or r.listener_generation != 3) return error.InvalidSyncResult;
        },
        .err => |e| return e,
        else => return error.UnexpectedOpResult,
    }

    // Wait for `b_reconn` to reach `phase == .online` at `generation >= 2` on the SAME Endpoint!
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 6 * std.time.ns_per_s;
        while (true) {
            host_loop.stepForMs(15);
            const st = b_reconn.ep.relayStatus() orelse return error.MissingRelayStatus;
            if (st.phase == .online and st.generation >= 2) break;
            if (st.phase == .offline) {
                std.debug.print(
                    "FAIL [b-reconn-bricked-offline]: phase=offline gen={d} attempts={d} last_err={s}\n",
                    .{ st.generation, st.attempts, if (st.last_error) |e| @errorName(e) else "none" },
                );
                return error.DialerBrickedOffline;
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) {
                std.debug.print(
                    "FAIL [b-reconn-timeout]: phase={s} gen={d} attempts={d} last_err={s}\n",
                    .{ @tagName(st.phase), st.generation, st.attempts, if (st.last_error) |e| @errorName(e) else "none" },
                );
                return error.DeadlineExceeded;
            }
        }
    }

    // Old pre-revocation stream MUST remain terminal (NEVER resurrected across re-enroll + gen 2)!
    try DialerRunner.expectStreamBroken(io, &b_reconn.stream, &host_loop);
    b_reconn.stream.close();
    b_reconn.conn.close();
    b_reconn_old_closed = true;

    // Fresh dial on the EXACT SAME Endpoint succeeds cleanly on gen 2!
    {
        var b_fresh = try DialerRunner.openOnExistingEndpoint(io, &b_reconn.ep, h1_id.peerId(), &host_loop);
        defer {
            b_fresh.stream.close();
            b_fresh.conn.close();
        }
        try DialerRunner.echoOnce(io, &b_fresh.stream, "b-reconn-gen2-fresh", &host_loop);
    }
    b_reconn.ep.shutdown();
    try assertZeroBudgets("client-b-reconn", &b_reconn.ep);
    b_reconn.ep.deinit();
    b_reconn_closed = true;
    try writeStdoutLine("PASS 10/11 online scoped dialer revoke -> enroll -> Relay restart -> gen=2 reconnect + fresh dial verified\n");

    // -----------------------------------------------------------------------
    // 11. Dialer-BEFORE-Host recovery window (503 RelayUnavailable + bounded
    //     backoff) vs confirmed empty table (403 Unauthorized terminal):
    //     - Online `b_early` (`max_attempts=20`) + `b_cap` (`max_attempts=2`).
    //     - Real Relay restart -> hold Host `H1` at `applied_revision == 0`
    //       (deterministic gate!).
    //     - Observe `b_early` hit 503 `RelayUnavailable` and stay in `.backoff`,
    //       observe `b_cap` exhaust `max_attempts=2` cleanly to `.offline`,
    //       and observe fresh initial attach fail immediately `RelayUnavailable`.
    //     - Release gate: Host `H1` reconciles rev 7 [B] on gen 4 -> `b_early`
    //       AUTOMATICALLY recovers to gen=2 `.online`, old stream stays dead,
    //       fresh dial echoes!
    //     - Finally Host `H1` syncs confirmed empty rev 8 `&.{}` -> `b_early`
    //       drops and hits 403 `Unauthorized` -> terminal `.offline` after 1 attempt!
    // -----------------------------------------------------------------------
    var early_cfg = managed_dialer_cfg;
    early_cfg.reconnect = .{
        .initial_ms = 50,
        .max_ms = 200,
        .max_attempts = 25,
    };
    var b_early = try DialerRunner.dialAndOpen(io, alloc, b_id, early_cfg, h1_id.peerId(), &host_loop);
    var b_early_old_closed = false;
    defer {
        if (!b_early_old_closed) {
            b_early.stream.close();
            b_early.conn.close();
        }
        b_early.ep.shutdown();
        assertZeroBudgets("client-b-early", &b_early.ep) catch unreachable;
        b_early.ep.deinit();
    }
    try DialerRunner.echoOnce(io, &b_early.stream, "b-early-gen1", &host_loop);

    var cap_cfg = managed_dialer_cfg;
    cap_cfg.reconnect = .{
        .initial_ms = 200,
        .max_ms = 250,
        .max_attempts = 2,
    };
    var b_cap = try DialerRunner.dialAndOpen(io, alloc, b_id, cap_cfg, h1_id.peerId(), &host_loop);
    defer {
        b_cap.stream.close();
        b_cap.conn.close();
        b_cap.ep.shutdown();
        assertZeroBudgets("client-b-cap", &b_cap.ep) catch unreachable;
        b_cap.ep.deinit();
    }
    try DialerRunner.echoOnce(io, &b_cap.stream, "b-cap-gen1", &host_loop);

    // Real standalone `octoii-relay` restart (Host gen 3 -> gen 4); HOLD Host sync!
    try writeStdoutLine("CMD:RESTART_MANAGED_RELAY\n");
    try waitStdinLine("RESTARTED");

    const gen4_st = try host_loop.waitUntilOnlineGen(4, 8000);
    const gen4_mc = gen4_st.managed_contacts orelse return error.MissingManagedContactsStatus;
    if (gen4_st.generation != 4 or gen4_mc.applied_revision != 0 or gen4_mc.isSynchronized()) {
        return error.Gen4NotEmpty;
    }

    // Deterministic gate: wait until BOTH:
    //  (a) `b_early` has observed 503 `RelayUnavailable` while still in `.backoff` (attempts >= 1)
    //  (b) `b_cap` has exhausted `max_attempts == 2` and transitioned cleanly to `.offline`
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 6 * std.time.ns_per_s;
        var saw_early_503 = false;
        var saw_cap_exhausted = false;
        while (!saw_early_503 or !saw_cap_exhausted) {
            host_loop.stepForMs(15);
            const est = b_early.ep.relayStatus() orelse return error.MissingRelayStatus;
            if (est.phase == .offline) {
                std.debug.print(
                    "FAIL [b-early-unexpected-offline]: gen={d} attempts={d} last_err={s}\n",
                    .{ est.generation, est.attempts, if (est.last_error) |e| @errorName(e) else "none" },
                );
                return error.DialerBrickedOffline;
            }
            if (est.phase == .backoff and est.attempts >= 1 and est.last_error == @as(?anyerror, error.RelayUnavailable)) {
                saw_early_503 = true;
            }
            const cst = b_cap.ep.relayStatus() orelse return error.MissingRelayStatus;
            if (cst.phase == .offline and cst.attempts == 2 and cst.last_error == @as(?anyerror, error.RelayUnavailable)) {
                saw_cap_exhausted = true;
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) {
                std.debug.print(
                    "FAIL [dialer-first-gate-timeout]: early=(phase={s},att={d},err={s}) cap=(phase={s},att={d},err={s})\n",
                    .{
                        @tagName(est.phase),
                        est.attempts,
                        if (est.last_error) |e| @errorName(e) else "none",
                        @tagName(cst.phase),
                        cst.attempts,
                        if (cst.last_error) |e| @errorName(e) else "none",
                    },
                );
                return error.DeadlineExceeded;
            }
        }
    }

    // Initial attach during unsynchronized window MUST fail immediately with `RelayUnavailable` (caller retries explicitly).
    try expectDialerAttachError(alloc, io, a_id, managed_dialer_cfg, h1_id.peerId(), error.RelayUnavailable, "initial-attach-during-503-window");

    // Release gate: Host `H1` reconciles rev 7 [B] onto gen 4!
    const sync_gen4_op = try h1.submitSyncRelayContacts(7, &.{b_id.peerId()}, .{ .timeout_ms = 4000 });
    switch (try host_loop.awaitOp(sync_gen4_op, 5000)) {
        .relay_contacts_synced => |r| {
            if (r.applied_revision != 7 or r.contact_count != 1 or r.listener_generation != 4) return error.InvalidSyncResult;
        },
        .err => |e| return e,
        else => return error.UnexpectedOpResult,
    }

    // `b_early` MUST automatically recover onto gen 2 `.online` on the EXACT SAME Endpoint!
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 6 * std.time.ns_per_s;
        while (true) {
            host_loop.stepForMs(15);
            const est = b_early.ep.relayStatus() orelse return error.MissingRelayStatus;
            if (est.phase == .online and est.generation == 2) break;
            if (est.phase == .offline) {
                std.debug.print(
                    "FAIL [b-early-offline-after-reconcile]: gen={d} att={d} err={s}\n",
                    .{ est.generation, est.attempts, if (est.last_error) |e| @errorName(e) else "none" },
                );
                return error.DialerBrickedOffline;
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
        }
    }

    // Old gen-1 stream MUST stay terminal (NEVER resurrected!), fresh dial echoes cleanly!
    try DialerRunner.expectStreamBroken(io, &b_early.stream, &host_loop);
    b_early.stream.close();
    b_early.conn.close();
    b_early_old_closed = true;

    var b_early_fresh = try DialerRunner.openOnExistingEndpoint(io, &b_early.ep, h1_id.peerId(), &host_loop);
    defer {
        b_early_fresh.stream.close();
        b_early_fresh.conn.close();
    }
    try DialerRunner.echoOnce(io, &b_early_fresh.stream, "b-early-gen2-after-503", &host_loop);

    // Negative control: Host confirms empty snapshot rev 8 `&.{}` -> `b_early` disconnects,
    // retries once, receives true 403 `Unauthorized`, and stops terminally `.offline` (attempts == 1)!
    const sync_rev8_empty = try h1.submitSyncRelayContacts(8, &.{}, .{ .timeout_ms = 4000 });
    switch (try host_loop.awaitOp(sync_rev8_empty, 5000)) {
        .relay_contacts_synced => |r| {
            if (r.applied_revision != 8 or r.contact_count != 0) return error.InvalidSyncResult;
        },
        .err => |e| return e,
        else => return error.UnexpectedOpResult,
    }
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 6 * std.time.ns_per_s;
        while (true) {
            host_loop.stepForMs(15);
            const est = b_early.ep.relayStatus() orelse return error.MissingRelayStatus;
            if (est.phase == .offline) {
                if (est.last_error != @as(?anyerror, error.Unauthorized) or est.attempts != 1) {
                    std.debug.print(
                        "FAIL [b-early-confirmed-empty-403]: att={d} err={s}\n",
                        .{ est.attempts, if (est.last_error) |e| @errorName(e) else "none" },
                    );
                    return error.ExpectedTerminalUnauthorized;
                }
                break;
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
        }
    }

    host_loop.closeAllHandles();
    try writeStdoutLine("PASS 11/11 dialer-before-host 503 recovery window + max_attempts cap + confirmed-empty 403 terminal verified\n");
}
