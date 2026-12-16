// Run by the standalone relay CLI harness (`go test -run TestStandalone -endpoints <exe> -restart-relay`).
// Verifies strict Relay-only `PathPolicy` (`allow_direct = false`) end-to-end against a real
// standalone Go `octoii-relay` binary across:
//   - identity-only `Endpoint.address()` export and `listenAddress() == null`
//   - direct-control rejections (`prepareOutbound`, `selectPath(.direct)`, `updateDirectAddress`, `negotiateIce`)
//   - live loopback UDP trap socket receiving ZERO packets across sync & async bypass attempts
//   - sync `connect`, sync `connectAddress` (mixed trap + matching Relay hint), and async
//     `submitConnect` / `submitConnectAddress` / `submitAcceptConnection` with HostWaker wakeups
//   - real standalone Relay stop -> restart -> `networkChanged()` -> generation 1 -> 2 recovery
//   - zero stale replay and zero leaked budgets on shutdown
const std = @import("std");
const builtin = @import("builtin");
const net = @import("octoii_net");

const lo_iface: []const u8 = if (builtin.os.tag.isDarwin()) "lo0" else "lo";

const Address = std.Io.net.IpAddress;
const alpn = "octoii.relay-policy/v1";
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

    fn waitUntil(self: *WakeSignal, io: std.Io, deadline_ns: i96) !void {
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (now >= deadline_ns) return error.DeadlineExceeded;
        const rem_ms: i32 = @intCast(@min(@divTrunc(deadline_ns - now, std.time.ns_per_ms) + 1, 250));
        var pfd = [1]std.posix.pollfd{.{ .fd = self.fds[0], .events = std.posix.POLL.IN, .revents = 0 }};
        const n = std.posix.poll(&pfd, rem_ms) catch 0;
        if (n > 0) self.drain();
    }
};

fn submitConnectRetry(io: std.Io, ep: *net.Endpoint, sig: *WakeSignal, peer: net.PeerId, proto: []const u8, opts: net.AsyncConnectOptions, budget_ms: u32) !net.OpId {
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, budget_ms) * std.time.ns_per_ms;
    while (true) {
        return ep.submitConnect(peer, proto, opts) catch |err| switch (err) {
            error.Busy, error.CapacityUnavailable => {
                _ = ep.rearmHostWaker();
                try sig.waitUntil(io, deadline_ns);
                continue;
            },
            else => return err,
        };
    }
}

fn submitConnectAddressRetry(io: std.Io, ep: *net.Endpoint, sig: *WakeSignal, pa: net.PeerAddress, proto: []const u8, opts: net.AsyncConnectAddressOptions, budget_ms: u32) !net.OpId {
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, budget_ms) * std.time.ns_per_ms;
    while (true) {
        return ep.submitConnectAddress(pa, proto, opts) catch |err| switch (err) {
            error.Busy, error.CapacityUnavailable => {
                _ = ep.rearmHostWaker();
                try sig.waitUntil(io, deadline_ns);
                continue;
            },
            else => return err,
        };
    }
}

fn submitAcceptRetry(io: std.Io, ep: *net.Endpoint, sig: *WakeSignal, proto: []const u8, budget_ms: u32) !net.OpId {
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, budget_ms) * std.time.ns_per_ms;
    while (true) {
        return ep.submitAcceptConnection(proto) catch |err| switch (err) {
            error.Busy, error.CapacityUnavailable => {
                _ = ep.rearmHostWaker();
                try sig.waitUntil(io, deadline_ns);
                continue;
            },
            else => return err,
        };
    }
}

fn awaitOp(io: std.Io, ep: *net.Endpoint, sig: *WakeSignal, op_id: net.OpId, timeout_ms: u32) !net.OpResult {
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    var events: [16]net.EndpointEvent = undefined;
    while (true) {
        const dr = ep.drainEvents(&events);
        for (events[0..dr.count]) |ev| {
            const done = switch (ev) {
                .op_completed => |d| d,
            };
            if (done.op_id.eql(op_id)) return done.result;
            // Release any unexpected resources cleanly.
            switch (done.result) {
                .connected, .connection_accepted => |c| {
                    var conn = c;
                    conn.close();
                },
                .stream_opened, .stream_accepted => |s| {
                    var st = s;
                    st.close();
                },
                .stream_read => |d| ep.releaseEventBuffer(d.buf),
                else => {},
            }
        }
        if (dr.has_more) continue;
        if (dr.contended) {
            try sig.waitUntil(io, deadline_ns);
            continue;
        }
        if (!ep.rearmHostWaker()) continue;
        try sig.waitUntil(io, deadline_ns);
    }
}

fn readControlByte(io: std.Io, expected: u8, timeout_ms: u64) !void {
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, @intCast(timeout_ms)) * std.time.ns_per_ms;
    var byte: [1]u8 = undefined;
    while (true) {
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (now >= deadline) return error.ControlTimeout;
        var pfd = [1]std.posix.pollfd{.{ .fd = std.posix.STDIN_FILENO, .events = std.posix.POLL.IN, .revents = 0 }};
        const rem_ms: i32 = @intCast(@min(@divTrunc(deadline - now, std.time.ns_per_ms) + 1, 200));
        const ready = try std.posix.poll(&pfd, rem_ms);
        if (ready == 0) continue;
        const n = try std.Io.File.stdin().readStreaming(io, &.{&byte});
        if (n == 0) return error.ControlEof;
        if (byte[0] != expected) return error.UnexpectedControlByte;
        return;
    }
}

fn waitOfflineOrRetrying(io: std.Io, ep: *net.Endpoint, timeout_ms: u64) !void {
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, @intCast(timeout_ms)) * std.time.ns_per_ms;
    while (true) {
        const st = ep.relayStatus() orelse return error.MissingRelayStatus;
        if (st.phase != .online) return;
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline) return error.RelayDidNotDrop;
        try io.sleep(.fromMilliseconds(15), .awake);
    }
}

fn waitReconnected(io: std.Io, ep: *net.Endpoint, want_gen: u64, timeout_ms: u64) !void {
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, @intCast(timeout_ms)) * std.time.ns_per_ms;
    while (true) {
        const st = ep.relayStatus() orelse return error.MissingRelayStatus;
        if (st.phase == .online and st.generation >= want_gen) return;
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline) return error.ReconnectTimeout;
        try io.sleep(.fromMilliseconds(20), .awake);
    }
}

fn echoRoundtrip(io: std.Io, c_conn: *net.Connection, s_conn: *net.Connection, payload: []const u8) !void {
    var c_st = try c_conn.openStream();
    defer c_st.close();
    var srv_err: ?anyerror = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    try g.concurrent(io, struct {
        fn run(conn: *net.Connection, expected: []const u8, err_slot: *?anyerror) void {
            var s_st = conn.acceptStreamWithOptions(io_opts) catch |e| {
                err_slot.* = e;
                return;
            };
            defer s_st.close();
            var buf: [256]u8 = undefined;
            var got: usize = 0;
            while (got < expected.len) {
                const n = s_st.readWithOptions(buf[got..], io_opts) catch |e| {
                    err_slot.* = e;
                    return;
                };
                if (n == 0) {
                    err_slot.* = error.UnexpectedEof;
                    return;
                }
                got += n;
            }
            if (!std.mem.eql(u8, buf[0..got], expected)) {
                err_slot.* = error.PayloadMismatch;
                return;
            }
            s_st.writeAllWithOptions(buf[0..got], io_opts) catch |e| {
                err_slot.* = e;
                return;
            };
            s_st.finishWrite() catch |e| {
                err_slot.* = e;
                return;
            };
        }
    }.run, .{ s_conn, payload, &srv_err });

    try c_st.writeAllWithOptions(payload, io_opts);
    try c_st.finishWrite();

    var rx: [256]u8 = undefined;
    var got: usize = 0;
    while (got < payload.len) {
        const n = try c_st.readWithOptions(rx[got..], io_opts);
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
    var extra: [1]u8 = undefined;
    if ((try c_st.readWithOptions(&extra, io_opts)) != 0) return error.UnexpectedTrailingBytes;
    try g.await(io);
    if (srv_err) |e| return e;
    if (!std.mem.eql(u8, rx[0..got], payload)) return error.ReplyMismatch;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3) return error.InvalidArguments;
    const port = try std.fmt.parseInt(u16, args[1], 10);
    const ca_path = try init.arena.allocator().dupeSentinel(u8, args[2], 0);
    const relay_addr = Address{ .ip4 = .loopback(port) };

    // Bind a real loopback UDP trap socket + positive self-check to prove it genuinely receives packets.
    const trap_sock = try (Address{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_sock.close(io);
    const trap_addr = trap_sock.address;
    {
        const probe_sock = try (Address{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer probe_sock.close(io);
        try probe_sock.send(io, &trap_addr, "trap-probe");
        var pfd = [1]std.posix.pollfd{.{ .fd = trap_sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        if ((try std.posix.poll(&pfd, 500)) != 1) return error.TrapSelfCheckFailed;
        var drain: [64]u8 = undefined;
        _ = try trap_sock.receive(io, &drain);
    }

    // Seeds 0x41 and 0x42 are pre-registered in the standalone octoii-relay allow-file.
    // Compose strict Relay-only (`allow_direct = false`) WITH OS interface pinning (`required_interface = lo0/lo`)
    // so BOTH Relay TCP initial connect AND gen 1->2 reconnect are strictly OS-pinned while opening ZERO UDP sockets!
    const srv_id = try net.Identity.fromSeed(@splat(0x41));
    const cli_id = try net.Identity.fromSeed(@splat(0x42));

    // Negative control: Relay-only endpoint pinned to a nonexistent interface MUST fail attachRelay
    // against the live standalone octoii-relay with `error.InterfaceNotFound` (never falls back to default route!).
    {
        var bad_if = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = init.gpa }, .{
            .identity = try net.Identity.fromSeed(@splat(0x43)),
            .path_policy = .{ .allow_direct = false, .required_interface = "no_such_if99" },
        });
        defer bad_if.deinit();
        const probe_cfg = net.RelayConfig{
            .address = relay_addr,
            .server_name = "localhost",
            .ca_file = ca_path,
            .path = "/relay",
            .timeout_ms = 1000,
        };
        if (bad_if.attachRelay(probe_cfg, .{
            .remote = srv_id.peerId(),
            .logical = Address{ .ip4 = .loopback(9) },
            .role = .dialer,
        })) |_| return error.ExpectedInterfaceNotFound else |e| if (e != error.InterfaceNotFound) return e;
        bad_if.shutdown();
    }

    var srv = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = init.gpa }, .{
        .identity = srv_id,
        .path_policy = .{ .allow_direct = false, .required_interface = lo_iface },
    });
    defer srv.deinit();

    var cli = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = init.gpa }, .{
        .identity = cli_id,
        .path_policy = .{ .allow_direct = false, .required_interface = lo_iface },
    });
    defer cli.deinit();

    var srv_wake = try WakeSignal.init();
    defer srv_wake.deinit();
    var cli_wake = try WakeSignal.init();
    defer cli_wake.deinit();
    try srv.setHostWaker(.{ .ctx = &srv_wake, .wake_fn = WakeSignal.wake });
    try cli.setHostWaker(.{ .ctx = &cli_wake, .wake_fn = WakeSignal.wake });

    const admitAll = struct {
        fn f(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
            return .admit;
        }
    }.f;
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    // Identity-only export and zero direct bind before & after attachRelay.
    if (srv.listenAddress() != null or cli.listenAddress() != null) return error.UnexpectedListenAddress;
    if (!(try srv.address()).isIdentityOnly()) return error.ExpectedIdentityOnlyAddress;
    if (cli.prepareOutbound(.ip4)) |_| return error.UnexpectedPrepareOutbound else |e| if (e != error.NoRoute) return e;

    const relay_cfg = net.RelayConfig{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_path,
        .path = "/relay",
        .reconnect = .{
            .initial_ms = 60,
            .max_ms = 250,
            .max_attempts = 8,
        },
    };
    const logical_srv = Address{ .ip4 = .loopback(1) };
    const logical_cli = Address{ .ip4 = .loopback(2) };

    // Verify disallowed direct/auto/ICE attach options fail closed before attaching cleanly.
    if (srv.attachRelay(relay_cfg, .{ .remote = cli.peerId(), .logical = logical_cli, .role = .listener, .initial = .direct })) |_| return error.ExpectedPolicyDenied else |e| if (e != error.PathPolicyDenied) return e;
    if (srv.attachRelay(relay_cfg, .{ .remote = cli.peerId(), .logical = logical_cli, .role = .listener, .automatic = .{} })) |_| return error.ExpectedPolicyDenied else |e| if (e != error.PathPolicyDenied) return e;
    if (srv.attachRelay(relay_cfg, .{ .remote = cli.peerId(), .logical = logical_cli, .role = .listener, .ice = .{} })) |_| return error.ExpectedPolicyDenied else |e| if (e != error.PathPolicyDenied) return e;

    // Attach both Relay-only endpoints to the real standalone Go octoii-relay.
    try srv.attachRelay(relay_cfg, .{
        .remote = cli.peerId(),
        .logical = logical_cli,
        .role = .listener,
        .initial = .relay,
    });
    try cli.attachRelay(relay_cfg, .{
        .remote = srv.peerId(),
        .logical = logical_srv,
        .role = .dialer,
        .initial = .relay,
    });

    if (srv.listenAddress() != null) return error.UnexpectedListenAddressAfterAttach;
    if (!(try srv.address()).isIdentityOnly()) return error.ExpectedIdentityOnlyAfterAttach;
    if (srv.selectPath(.direct)) |_| return error.ExpectedPolicyDenied else |e| if (e != error.PathPolicyDenied) return e;
    if (cli.updateDirectAddress(srv.peerId(), .dialer, trap_addr)) |_| return error.ExpectedPolicyDenied else |e| if (e != error.PathPolicyDenied) return e;

    // Enroll srv with the forbidden UDP trap address on cli; build trap tickets.
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = trap_addr }});
    const now_s: u64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    var direct_only_ticket = net.PeerAddress.fromPeerId(srv.peerId());
    try direct_only_ticket.addDirect(trap_addr, now_s + 300);
    var mixed_wrong_hint_ticket = net.PeerAddress.fromPeerId(srv.peerId());
    try mixed_wrong_hint_ticket.addDirect(trap_addr, now_s + 300);
    try mixed_wrong_hint_ticket.setRelayHint(.{ .address = .{ .ip4 = .loopback(port +% 1) }, .expires_at_unix_s = now_s + 300 });
    var mixed_matching_hint_ticket = net.PeerAddress.fromPeerId(srv.peerId());
    try mixed_matching_hint_ticket.addDirect(trap_addr, now_s + 300);
    try mixed_matching_hint_ticket.setRelayHint(.{ .address = relay_addr, .expires_at_unix_s = now_s + 300 });

    // Sync & async forbidden-direct bypass attempts MUST fail with NoRoute (0 UDP packets!).
    if (cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 500, .candidates = &.{.{ .address = trap_addr }} })) |_| return error.UnexpectedDirectOverride else |e| if (e != error.NoRoute) return e;
    if (cli.connectAddressWithOptions(direct_only_ticket, alpn, .{ .timeout_ms = 500 })) |_| return error.UnexpectedDirectTicket else |e| if (e != error.NoRoute) return e;
    if (cli.connectAddressWithOptions(mixed_wrong_hint_ticket, alpn, .{ .timeout_ms = 500 })) |_| return error.UnexpectedWrongHint else |e| if (e != error.NoRoute) return e;
    {
        const op_o = try submitConnectRetry(io, &cli, &cli_wake, srv.peerId(), alpn, .{ .timeout_ms = 500, .candidates = &.{.{ .address = trap_addr }} }, 2000);
        const ro = try awaitOp(io, &cli, &cli_wake, op_o, 2000);
        if (ro != .err or ro.err != error.NoRoute) return error.UnexpectedAsyncOverride;

        const op_d = try submitConnectAddressRetry(io, &cli, &cli_wake, direct_only_ticket, alpn, .{ .timeout_ms = 500 }, 2000);
        const rd = try awaitOp(io, &cli, &cli_wake, op_d, 2000);
        if (rd != .err or rd.err != error.NoRoute) return error.UnexpectedAsyncDirectTicket;
    }

    // Phase 1a: Sync connect (with enrolled trap ignored) + live stream echo + negotiateIce rejected.
    var c1 = try cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 4000 });
    defer c1.close();
    var s1 = try srv.acceptConnectionWithOptions(alpn, io_opts);
    defer s1.close();
    if (c1.pathStatus().?.active != .relay or s1.pathStatus().?.active != .relay) return error.ExpectedRelayPath;
    try echoRoundtrip(io, &c1, &s1, "gen1-sync-connect");

    // Phase 1b: Async submitConnectAddress (mixed trap + matching Relay hint) + submitAcceptConnection via HostWaker!
    {
        const acc_op = try submitAcceptRetry(io, &srv, &srv_wake, alpn, 2000);
        const dial_op = try submitConnectAddressRetry(io, &cli, &cli_wake, mixed_matching_hint_ticket, alpn, .{ .timeout_ms = 4000 }, 2000);
        const r_cli = try awaitOp(io, &cli, &cli_wake, dial_op, 5000);
        const r_srv = try awaitOp(io, &srv, &srv_wake, acc_op, 5000);
        var c_async = switch (r_cli) {
            .connected => |c| c,
            .err => |e| return e,
            else => return error.UnexpectedAsyncResult,
        };
        defer c_async.close();
        var s_async = switch (r_srv) {
            .connection_accepted => |c| c,
            .err => |e| return e,
            else => return error.UnexpectedAsyncResult,
        };
        defer s_async.close();
        if (c_async.pathStatus().?.active != .relay or s_async.pathStatus().?.active != .relay) return error.ExpectedRelayPath;
        try echoRoundtrip(io, &c_async, &s_async, "gen1-async-mixed-ticket");
        c_async.close();
        s_async.close();
    }

    // Keep an open stream on gen-1 c1/s1; verify negotiateIce fails closed with PathPolicyDenied
    // on the live Relay-only stream, then verify clean ConnectionLost across Relay stop.
    var hold_c = try c1.openStream();
    defer hold_c.close();
    if (c1.negotiateIce(&hold_c, .{ .timeout_ms = 100 })) |_| return error.UnexpectedIceSuccess else |e| if (e != error.PathPolicyDenied) return e;
    try hold_c.writeAllWithOptions("gen1-hold", io_opts);
    var hold_s = try s1.acceptStreamWithOptions(io_opts);
    defer hold_s.close();
    var hbuf: [16]u8 = undefined;
    _ = try hold_s.readWithOptions(&hbuf, io_opts);

    std.debug.print("E2 relay_policy phase 1 ok: sync + async Relay-only dials passed on gen=1\n", .{});

    // Signal Go harness to stop standalone octoii-relay.
    try std.Io.File.stdout().writeStreamingAll(io, "!");
    try waitOfflineOrRetrying(io, &srv, 3000);
    try waitOfflineOrRetrying(io, &cli, 3000);
    if (hold_c.readWithOptions(&hbuf, .{ .timeout_ms = 3000 })) |_| return error.ExpectedConnectionLost else |e| {
        if (e != error.ConnectionLost and e != error.ConnectionClosed) return e;
    }

    // Ask Go harness to restart standalone octoii-relay on the same address.
    try std.Io.File.stdout().writeStreamingAll(io, "R");
    try readControlByte(io, 'R', 10000);

    // Notify both Relay-only endpoints of networkChanged() and wait for generation == 2 online.
    srv.networkChanged();
    cli.networkChanged();
    try waitReconnected(io, &srv, 2, 10000);
    try waitReconnected(io, &cli, 2, 10000);

    // Old gen-1 handle must stay permanently terminal (no replay).
    if (!c1.isClosed()) return error.StaleGen1ConnectionNotClosed;
    hold_c.close();
    hold_s.close();
    c1.close();
    s1.close();

    // Phase 2: Fresh gen-2 sync AND async Relay-only dials succeed on the same Endpoint instances!
    {
        var c2 = try cli.connectAddressWithOptions(mixed_matching_hint_ticket, alpn, .{ .timeout_ms = 4000 });
        defer c2.close();
        var s2 = try srv.acceptConnectionWithOptions(alpn, io_opts);
        defer s2.close();
        if (c2.pathStatus().?.active != .relay or s2.pathStatus().?.active != .relay) return error.ExpectedRelayPath;
        try echoRoundtrip(io, &c2, &s2, "gen2-sync-after-reconnect");
        c2.close();
        s2.close();
    }
    {
        const acc_op = try submitAcceptRetry(io, &srv, &srv_wake, alpn, 2000);
        const dial_op = try submitConnectRetry(io, &cli, &cli_wake, srv.peerId(), alpn, .{ .timeout_ms = 4000 }, 2000);
        const r_cli = try awaitOp(io, &cli, &cli_wake, dial_op, 5000);
        const r_srv = try awaitOp(io, &srv, &srv_wake, acc_op, 5000);
        var c3 = switch (r_cli) {
            .connected => |c| c,
            .err => |e| return e,
            else => return error.UnexpectedAsyncResult,
        };
        defer c3.close();
        var s3 = switch (r_srv) {
            .connection_accepted => |c| c,
            .err => |e| return e,
            else => return error.UnexpectedAsyncResult,
        };
        defer s3.close();
        try echoRoundtrip(io, &c3, &s3, "gen2-async-after-reconnect");
        c3.close();
        s3.close();
    }

    // Signal Go harness to stop standalone octoii-relay at end of test.
    try std.Io.File.stdout().writeStreamingAll(io, "!");

    // Verify UDP trap socket received ZERO packets across the entire run!
    var pfd = [1]std.posix.pollfd{.{ .fd = trap_sock.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if ((try std.posix.poll(&pfd, 50)) != 0) return error.TrapReceivedForbiddenUdpPacket;

    cli.shutdown();
    srv.shutdown();
    const cs = cli.budgetSnapshot();
    const ss = srv.budgetSnapshot();
    if (cs.active_connections != 0 or cs.active_streams != 0 or cs.queued_bytes != 0 or cs.active_workers != 0 or cs.active_timers != 0) {
        return error.ClientBudgetLeak;
    }
    if (ss.active_connections != 0 or ss.active_streams != 0 or ss.queued_bytes != 0 or ss.active_workers != 0 or ss.active_timers != 0) {
        return error.ServerBudgetLeak;
    }
    std.debug.print("PASS: E2 Relay-only + OS interface-pinned ({s}) PathPolicy verified against standalone octoii-relay (gen 1->2, sync+async, 0 trap UDP packets, 0 leaks)\n", .{lo_iface});
}
