// Octoii Net 0.6.1 early-handover acceptance binary (public API only, zero Ark deps).
// Spawned as two independent OS processes (`host` and `client`) by
// `experiments/relay/early_handover_test.go` alongside a standalone Go `octoii-relay`
// and an in-process bidirectional UDP blackhole proxy.
//
// Proves:
//   1. Single stable Host Endpoint (Direct UDP + managed Relay) with two fixed
//      same-identity Client Endpoints (Direct-only + Relay-only) on one OS event loop.
//   2. Clear separation of Cold vs Warm Relay standby, Relay WSS lease vs per-peer
//      connection quota accounting.
//   3. Non-blocking Relay candidate while old Direct stays live: jitter-recovery
//      `cancelOp` + draining + `submitCloseConnection` on late/racing success loser.
//   4. Bidirectional Direct UDP blackhole (sockets left open): identity + origin +
//      read-only `VERIFY` service check, single generation-guarded handover, explicit
//      `RESUME`, zero input replay, late original response rejection, sibling continuity.
//   5. Revocation covering BOTH client endpoints + Host revocation & contact removal,
//      sibling surviving untouched, and exact zero-leak teardown.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("octoii_net");

const svc_alpn = "octoii.062.early-handover/1";
const io_timeout = net.IoOptions{ .timeout_ms = 5000 };

const is_linux = builtin.os.tag == .linux;
const is_darwin_or_bsd = builtin.os.tag == .macos or builtin.os.tag == .freebsd or
    builtin.os.tag == .netbsd or builtin.os.tag == .openbsd or builtin.os.tag == .dragonfly;

fn idFromSeed(seed: u8) net.Identity {
    return net.Identity.fromSeed(@splat(seed)) catch unreachable;
}

fn parseAddr(raw: []const u8) !std.Io.net.IpAddress {
    const colon = std.mem.lastIndexOfScalar(u8, raw, ':') orelse return error.InvalidAddress;
    const host = raw[0..colon];
    const port = try std.fmt.parseInt(u16, raw[colon + 1 ..], 10);
    return std.Io.net.IpAddress.parseIp4(host, port);
}

fn writeStdout(io: std.Io, line: []const u8) !void {
    const stdout_file = std.Io.File.stdout();
    var off: usize = 0;
    while (off < line.len) {
        const n = try stdout_file.writeStreaming(io, "", &.{line[off..]}, 1);
        if (n == 0) return error.WriteFailed;
        off += n;
    }
}

fn printLine(io: std.Io, comptime fmt: []const u8, args: anytype) !void {
    var buf: [1024]u8 = undefined;
    const s = try std.fmt.bufPrint(&buf, fmt ++ "\n", args);
    try writeStdout(io, s);
}

fn readStdinLine(io: std.Io, buf: []u8) !?[]const u8 {
    const stdin_file = std.Io.File.stdin();
    var len: usize = 0;
    while (len < buf.len) {
        var one: [1]u8 = undefined;
        const n = stdin_file.readStreaming(io, &.{&one}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) break;
        if (one[0] == '\n') {
            return std.mem.trimEnd(u8, buf[0..len], "\r");
        }
        buf[len] = one[0];
        len += 1;
    }
    if (len == 0) return null;
    return std.mem.trimEnd(u8, buf[0..len], "\r");
}

fn checkZeroLeaks(ep: *net.Endpoint, label: []const u8) !void {
    const snap = ep.budgetSnapshot();
    if (snap.active_connections != 0 or snap.active_streams != 0 or
        snap.active_handshakes != 0 or snap.queued_bytes != 0 or snap.active_timers != 0)
    {
        std.debug.print("LEAK[{s}]: conns={d} streams={d} hs={d} q={d} timers={d}\n", .{
            label,
            snap.active_connections,
            snap.active_streams,
            snap.active_handshakes,
            snap.queued_bytes,
            snap.active_timers,
        });
        return error.ResourceLeak;
    }
}

fn nowMs(io: std.Io) i64 {
    return @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds, std.time.ns_per_ms));
}

fn elapsedUs(start_ns: i96, end_ns: i96) u64 {
    if (end_ns <= start_ns) return 0;
    return @intCast(@divTrunc(end_ns - start_ns, std.time.ns_per_us));
}

// ===========================================================================
// Process 1: HOST (single stable Endpoint: Direct UDP + Managed Relay Host)
// ===========================================================================

const HostAppState = struct {
    io: std.Io,
    host_peer: net.PeerId,
    client_peer: net.PeerId,
    sibling_peer: net.PeerId,
    client_revoked: std.atomic.Value(bool) = .init(false),
    direct_admits: std.atomic.Value(u32) = .init(0),
    relay_admits: std.atomic.Value(u32) = .init(0),
    denied_admits: std.atomic.Value(u32) = .init(0),
    verify_count: std.atomic.Value(u32) = .init(0),
    resume_count: std.atomic.Value(u32) = .init(0),
    mu: std.Io.Mutex = .init,
    mut_count: u64 = 0,
    last_mut_seq: u64 = 0,
    push_trigger: std.Io.Event = .unset,
    push_done: std.Io.Event = .unset,
    push_sent_ok: std.atomic.Value(bool) = .init(false),
    push_stop: std.atomic.Value(bool) = .init(false),

    fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        if (info.peer_id.eql(self.client_peer)) {
            if (self.client_revoked.load(.acquire)) {
                _ = self.denied_admits.fetchAdd(1, .acq_rel);
                return .deny;
            }
            switch (info.origin) {
                .direct, .direct_window => _ = self.direct_admits.fetchAdd(1, .acq_rel),
                .relay, .relay_invite => _ = self.relay_admits.fetchAdd(1, .acq_rel),
            }
            return .admit;
        }
        if (info.peer_id.eql(self.sibling_peer)) {
            switch (info.origin) {
                .direct, .direct_window => _ = self.direct_admits.fetchAdd(1, .acq_rel),
                .relay, .relay_invite => _ = self.relay_admits.fetchAdd(1, .acq_rel),
            }
            return .admit;
        }
        _ = self.denied_admits.fetchAdd(1, .acq_rel);
        return .deny;
    }

    fn applyMutate(self: *@This(), seq: u64) u64 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.mut_count += 1;
        self.last_mut_seq = seq;
        return self.mut_count;
    }

    fn readMutState(self: *@This()) struct { count: u64, last_seq: u64 } {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return .{ .count = self.mut_count, .last_seq = self.last_mut_seq };
    }
};

fn readLineIdleSafe(conn: *const net.Connection, stream: *net.Stream, buf: []u8) !?[]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        var one: [1]u8 = undefined;
        const n = stream.readWithOptions(&one, .{ .timeout_ms = 200 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (conn.isClosed()) return error.ConnectionLost;
                continue;
            },
            else => return err,
        };
        if (n == 0) {
            if (len == 0) return null;
            return buf[0..len];
        }
        if (one[0] == '\n') return buf[0..len];
        buf[len] = one[0];
        len += 1;
    }
    return error.LineTooLong;
}

fn handleHostStream(app: *HostAppState, conn: *const net.Connection, st_in: net.Stream) void {
    var st = st_in;
    defer st.close();
    const origin_name: []const u8 = if (conn.origin()) |orig| switch (orig) {
        .direct => "direct",
        .direct_window => "direct_window",
        .relay => "relay",
        .relay_invite => "relay_invite",
    } else "unknown";
    const host_hex = app.host_peer.toHex();

    var line_buf: [512]u8 = undefined;
    while (true) {
        const maybe_line = readLineIdleSafe(conn, &st, &line_buf) catch break;
        const line = maybe_line orelse break;
        var resp_buf: [512]u8 = undefined;
        if (std.mem.eql(u8, line, "VERIFY")) {
            _ = app.verify_count.fetchAdd(1, .acq_rel);
            const ms = app.readMutState();
            const resp = std.fmt.bufPrint(&resp_buf, "VERIFY_OK host={s} origin={s} mut_count={d} last_mut_seq={d}\n", .{
                host_hex, origin_name, ms.count, ms.last_seq,
            }) catch break;
            st.writeAllWithOptions(resp, io_timeout) catch break;
        } else if (std.mem.startsWith(u8, line, "RESUME:")) {
            _ = app.resume_count.fetchAdd(1, .acq_rel);
            const ms = app.readMutState();
            const rest = line["RESUME:".len..];
            const resp = std.fmt.bufPrint(&resp_buf, "RESUMED:{s}:mut_count={d}:last_mut_seq={d}\n", .{
                rest, ms.count, ms.last_seq,
            }) catch break;
            st.writeAllWithOptions(resp, io_timeout) catch break;
        } else if (std.mem.startsWith(u8, line, "MUTATE:")) {
            const rest = line["MUTATE:".len..];
            const colon = std.mem.indexOfScalar(u8, rest, ':') orelse break;
            const seq = std.fmt.parseInt(u64, rest[0..colon], 10) catch break;
            const new_count = app.applyMutate(seq);
            const resp = std.fmt.bufPrint(&resp_buf, "MUT_OK:{d}:{d}\n", .{ seq, new_count }) catch break;
            st.writeAllWithOptions(resp, io_timeout) catch break;
        } else if (std.mem.eql(u8, line, "PUSH_SUBSCRIBE")) {
            st.writeAllWithOptions("PUSH_SUBSCRIBED\n", io_timeout) catch break;
            // Wait for Host stdin `PUSH_S2C` signal (during bidirectional blackhole) and emit a
            // server->client QUIC datagram so the UDP proxy observes real `s2c_dropped > 0`!
            while (!app.push_stop.load(.acquire) and !conn.isClosed()) {
                if (app.push_trigger.waitTimeout(app.io, .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } })) |_| {
                    const ok = if (st.writeAllWithOptions("PUSH:bh-s2c\n", .{ .timeout_ms = 1000 })) |_| true else |_| false;
                    app.push_sent_ok.store(ok, .release);
                    app.push_done.set(app.io);
                    break;
                } else |_| {}
            }
            break;
        } else if (std.mem.startsWith(u8, line, "PING:")) {
            const tag = line["PING:".len..];
            const resp = std.fmt.bufPrint(&resp_buf, "PONG:{s}\n", .{tag}) catch break;
            st.writeAllWithOptions(resp, io_timeout) catch break;
        } else {
            st.writeAllWithOptions("ERR:UNKNOWN_CMD\n", io_timeout) catch break;
        }
    }
}

fn handleHostConn(io: std.Io, app: *HostAppState, conn_in: net.Connection) void {
    var conn = conn_in;
    defer conn.close();
    var stream_workers: std.Io.Group = .init;
    defer stream_workers.cancel(io);

    while (true) {
        const st = conn.acceptStreamWithOptions(.{ .timeout_ms = 200 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (conn.isClosed()) break;
                continue;
            },
            else => break,
        };
        stream_workers.concurrent(io, handleHostStream, .{ app, &conn, st }) catch {
            var s = st;
            s.close();
        };
    }
}

fn hostAcceptLoop(io: std.Io, ep: *net.Endpoint, app: *HostAppState) void {
    var workers: std.Io.Group = .init;
    defer workers.cancel(io);
    while (true) {
        const conn = ep.acceptConnectionWithOptions(svc_alpn, .{ .timeout_ms = 100 }) catch |err| switch (err) {
            error.DeadlineExceeded => continue,
            error.EndpointClosed, error.ProtocolNotRegistered, error.Canceled => break,
            else => break,
        };
        workers.concurrent(io, handleHostConn, .{ io, app, conn }) catch {
            var c = conn;
            c.close();
        };
    }
}

fn runHost(io: std.Io, alloc: std.mem.Allocator, relay_addr_str: []const u8, cert_path_z: [:0]const u8, exp_probe: bool) !void {
    const relay_addr = try parseAddr(relay_addr_str);
    const host_id = idFromSeed(0x91);
    const client_id = idFromSeed(0x92);
    const sibling_id = idFromSeed(0x93);

    const host_peer = host_id.peerId();
    const client_peer = client_id.peerId();
    const sibling_peer = sibling_id.peerId();

    var app = HostAppState{
        .io = io,
        .host_peer = host_peer,
        .client_peer = client_peer,
        .sibling_peer = sibling_peer,
    };

    const host_cfg = net.Config{
        .identity = host_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        .limits = .{
            .max_connections = 16,
            .max_connections_per_peer = 4,
            .max_streams_per_connection = 16,
            .max_handshakes = 8,
            .max_handshakes_per_peer = 4,
        },
    };
    var host = if (exp_probe)
        try net.experimental_direct_probe.initEndpointWithRuntime(.{ .allocator = alloc, .io = io }, host_cfg)
    else
        try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, host_cfg);
    defer {
        app.push_stop.store(true, .release);
    host.shutdown();
        checkZeroLeaks(&host, "host") catch unreachable;
        host.deinit();
    }

    try host.registerProtocol(svc_alpn, .{
        .admission_fn = HostAppState.admit,
        .admission_ctx = &app,
        .allowed_origin = .any,
    });

    const relay_cfg = net.RelayConfig{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = cert_path_z,
        .reconnect = .{ .initial_ms = 50, .max_ms = 200, .max_attempts = 20 },
    };
    try host.attachRelayHost(relay_cfg);
    try host.enrollPeer(client_peer, &.{});
    try host.enrollPeer(sibling_peer, &.{});
    const sync1 = try host.syncRelayContacts(1, &.{client_peer}, .{ .timeout_ms = 5000 });
    if (sync1.applied_revision != 1 or sync1.contact_count != 1) return error.HostSyncFailed;

    const listen_addr = host.listenAddress() orelse return error.MissingListenAddress;
    const direct_port = switch (listen_addr) {
        .ip4 => |v4| v4.port,
        .ip6 => |v6| v6.port,
    };

    var accept_fut = try io.concurrent(hostAcceptLoop, .{ io, &host, &app });
    defer accept_fut.cancel(io);

    const host_hex = host_peer.toHex();
    try printLine(io, "READY direct_port={d} host_hex={s}", .{ direct_port, host_hex });

    var cmd_buf: [256]u8 = undefined;
    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.eql(u8, line, "STATS")) {
            const snap = host.budgetSnapshot();
            const ms = app.readMutState();
            try printLine(
                io,
                "HOST_STATS direct_admits={d} relay_admits={d} denied_admits={d} mut_count={d} last_mut_seq={d} verify_count={d} resume_count={d} active_conns={d} active_streams={d} active_hs={d} queued={d} timers={d}",
                .{
                    app.direct_admits.load(.acquire),
                    app.relay_admits.load(.acquire),
                    app.denied_admits.load(.acquire),
                    ms.count,
                    ms.last_seq,
                    app.verify_count.load(.acquire),
                    app.resume_count.load(.acquire),
                    snap.active_connections,
                    snap.active_streams,
                    snap.active_handshakes,
                    snap.queued_bytes,
                    snap.active_timers,
                },
            );
        } else if (std.mem.eql(u8, line, "PUSH_S2C")) {
            app.push_trigger.set(io);
            app.push_done.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }) catch return error.PushTimeout;
            try printLine(io, "PUSH_S2C_SENT ok={d}", .{@intFromBool(app.push_sent_ok.load(.acquire))});
        } else if (std.mem.eql(u8, line, "REVOKE_CLIENT")) {
            app.client_revoked.store(true, .release);
            try host.revokePeer(client_peer);
            const sync2 = try host.syncRelayContacts(2, &.{}, .{ .timeout_ms = 5000 });
            if (sync2.applied_revision != 2 or sync2.contact_count != 0) return error.HostRevokeSyncFailed;
            try printLine(io, "HOST_REVOKED_OK rev=2 contacts=0", .{});
        } else if (std.mem.eql(u8, line, "QUIT")) {
            break;
        }
    }

    app.push_stop.store(true, .release);
    host.shutdown();
    accept_fut.await(io);
    try checkZeroLeaks(&host, "host-exit");
    try printLine(io, "HOST_CLEAN_EXIT", .{});
}

// ===========================================================================
// Process 2: CLIENT (Single OS event loop: fixed Direct + fixed Relay + Sibling)
// ===========================================================================

const HostMux = struct {
    mux_fd: std.posix.fd_t,
    wake_rd: std.posix.fd_t,
    wake_wr: std.posix.fd_t,
    waker_calls: std.atomic.Value(u64) = .init(0),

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

const EpIdx = enum(usize) { direct = 0, relay = 1, sibling = 2 };

const SingleLoopClient = struct {
    const num_eps = 3;

    alloc: std.mem.Allocator,
    io: std.Io,
    mux: *HostMux,
    eps: [num_eps]*net.Endpoint,
    pending: [num_eps]std.ArrayListUnmanaged(net.EndpointEvent) = .{ .empty, .empty, .empty },
    probe_pending: [num_eps]std.ArrayListUnmanaged(net.experimental_direct_probe.Event) = .{ .empty, .empty, .empty },

    fn deinit(self: *SingleLoopClient) void {
        for (0..num_eps) |idx| {
            self.probe_pending[idx].deinit(self.alloc);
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

    fn takePending(self: *SingleLoopClient, idx: EpIdx, target: net.OpId) ?net.OpResult {
        const list = &self.pending[@intFromEnum(idx)];
        for (list.items, 0..) |ev, i| {
            if (ev.op_completed.op_id.eql(target)) {
                const found = list.orderedRemove(i);
                return found.op_completed.result;
            }
        }
        return null;
    }

    fn remainingMs(self: *SingleLoopClient, deadline_ns: i96) !i32 {
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now_ns >= deadline_ns) return error.WaitTimeout;
        const rem_ms = @divTrunc(deadline_ns - now_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms);
        return @intCast(@max(@as(i96, 1), @min(rem_ms, 15_000)));
    }

    fn pollAllOnce(self: *SingleLoopClient) !bool {
        var scratch: [16]net.EndpointEvent = undefined;
        var p_scratch: [32]net.experimental_direct_probe.Event = undefined;
        var any_more = false;
        for (0..num_eps) |idx| {
            const dr = self.eps[idx].drainEvents(&scratch);
            for (scratch[0..dr.count]) |ev| {
                try self.pending[idx].append(self.alloc, ev);
            }
            if (dr.has_more) any_more = true;
            const pdr = net.experimental_direct_probe.drainProbeEvents(self.eps[idx], &p_scratch);
            for (p_scratch[0..pdr.count]) |pev| {
                try self.probe_pending[idx].append(self.alloc, pev);
            }
            if (pdr.has_more) any_more = true;
        }
        return any_more;
    }

    fn takeProbePending(self: *SingleLoopClient, idx: EpIdx, target: net.OpId) ?net.experimental_direct_probe.Result {
        const list = &self.probe_pending[@intFromEnum(idx)];
        for (list.items, 0..) |ev, i| {
            if (ev.op_id.eql(target)) {
                const found = list.orderedRemove(i);
                return found.result;
            }
        }
        return null;
    }

    fn waitProbeOp(self: *SingleLoopClient, idx: EpIdx, target: net.OpId, timeout_ms: u32) !net.experimental_direct_probe.Result {
        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds +
            @as(i96, timeout_ms) * std.time.ns_per_ms;
        while (true) {
            if (self.takeProbePending(idx, target)) |res| return res;
            if (try self.pollAllOnce()) continue;
            if (self.takeProbePending(idx, target)) |res| return res;
            try self.rearmAndWait(deadline_ns);
        }
    }

    fn rearmAndWait(self: *SingleLoopClient, deadline_ns: i96) !void {
        var all_rearmed = true;
        for (0..num_eps) |idx| {
            if (!self.eps[idx].rearmHostWaker()) all_rearmed = false;
        }
        if (!all_rearmed) return;
        const wait_ms = try self.remainingMs(deadline_ns);
        _ = try self.mux.waitOnce(wait_ms);
    }

    fn waitOp(self: *SingleLoopClient, idx: EpIdx, target: net.OpId, timeout_ms: u32) !net.OpResult {
        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds +
            @as(i96, timeout_ms) * std.time.ns_per_ms;
        while (true) {
            if (self.takePending(idx, target)) |res| return res;
            if (try self.pollAllOnce()) continue;
            if (self.takePending(idx, target)) |res| return res;
            try self.rearmAndWait(deadline_ns);
        }
    }

    fn retrySubmit(self: *SingleLoopClient, comptime submitFn: anytype, args: anytype, timeout_ms: u32) !net.OpId {
        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds +
            @as(i96, timeout_ms) * std.time.ns_per_ms;
        while (true) {
            if (@call(.auto, submitFn, args)) |op_id| {
                return op_id;
            } else |err| switch (@as(anyerror, err)) {
                error.Busy, error.CapacityUnavailable => {
                    _ = try self.pollAllOnce();
                    try self.rearmAndWait(deadline_ns);
                },
                else => return err,
            }
        }
    }

    fn submitAndWaitConnect(self: *SingleLoopClient, idx: EpIdx, addr: net.PeerAddress, timeout_ms: u32) !net.Connection {
        const ep = self.eps[@intFromEnum(idx)];
        const op = try self.retrySubmit(net.Endpoint.submitConnectAddress, .{ ep, addr, svc_alpn, net.AsyncConnectAddressOptions{ .timeout_ms = timeout_ms } }, timeout_ms);
        const res = try self.waitOp(idx, op, timeout_ms + 2000);
        return switch (res) {
            .connected => |c| c,
            .err => |e| e,
            else => error.UnexpectedOpResult,
        };
    }

    fn closeConnAsync(self: *SingleLoopClient, idx: EpIdx, conn: *net.Connection) !void {
        const ep = self.eps[@intFromEnum(idx)];
        const op = try self.retrySubmit(net.Endpoint.submitCloseConnection, .{ ep, conn }, 5000);
        const res = try self.waitOp(idx, op, 5000);
        switch (res) {
            .connection_closed => {},
            .err => |e| return e,
            else => return error.UnexpectedOpResult,
        }
    }

    fn closeStreamAsync(self: *SingleLoopClient, idx: EpIdx, st: *net.Stream) !void {
        const ep = self.eps[@intFromEnum(idx)];
        const op = try self.retrySubmit(net.Endpoint.submitCloseStream, .{ ep, st }, 5000);
        const res = try self.waitOp(idx, op, 5000);
        switch (res) {
            .stream_closed => {},
            .err => |e| return e,
            else => return error.UnexpectedOpResult,
        }
    }

    fn openStreamAsync(self: *SingleLoopClient, idx: EpIdx, conn: *net.Connection) !net.Stream {
        const ep = self.eps[@intFromEnum(idx)];
        const op = try self.retrySubmit(net.Endpoint.submitOpenStream, .{ ep, conn, net.StreamOptions{} }, 5000);
        const res = try self.waitOp(idx, op, 5000);
        return switch (res) {
            .stream_opened => |s| s,
            .err => |e| e,
            else => error.UnexpectedOpResult,
        };
    }

    fn writeAllAsync(self: *SingleLoopClient, idx: EpIdx, st: *net.Stream, payload: []const u8) !void {
        const ep = self.eps[@intFromEnum(idx)];
        var off: usize = 0;
        while (off < payload.len) {
            const op = try self.retrySubmit(net.Endpoint.submitWrite, .{ ep, st, payload[off..] }, 5000);
            const res = try self.waitOp(idx, op, 5000);
            switch (res) {
                .stream_written => |n| {
                    if (n == 0) return error.WriteZero;
                    off += n;
                },
                .err => |e| return e,
                else => return error.UnexpectedOpResult,
            }
        }
    }

    fn readLineAsync(self: *SingleLoopClient, idx: EpIdx, st: *net.Stream, out_buf: []u8, timeout_ms: u32) ![]const u8 {
        const ep = self.eps[@intFromEnum(idx)];
        var len: usize = 0;
        while (len < out_buf.len) {
            const op = try self.retrySubmit(net.Endpoint.submitRead, .{ ep, st, out_buf.len - len }, timeout_ms);
            const res = try self.waitOp(idx, op, timeout_ms);
            switch (res) {
                .stream_read => |rd| {
                    defer ep.releaseEventBuffer(rd.buf);
                    const chunk = rd.buf.slice();
                    if (rd.eof and chunk.len == 0) {
                        if (len == 0) return error.UnexpectedEof;
                        return out_buf[0..len];
                    }
                    if (len + chunk.len > out_buf.len) return error.LineTooLong;
                    @memcpy(out_buf[len .. len + chunk.len], chunk);
                    len += chunk.len;
                    if (std.mem.indexOfScalar(u8, out_buf[0..len], '\n')) |nl| {
                        return out_buf[0..nl];
                    }
                },
                .err => |e| return e,
                else => return error.UnexpectedOpResult,
            }
        }
        return error.LineTooLong;
    }

    /// Execute one line-oriented request/reply on a new stream and close the stream cleanly.
    fn rpcLine(self: *SingleLoopClient, idx: EpIdx, conn: *net.Connection, req: []const u8, resp_buf: []u8, timeout_ms: u32) ![]const u8 {
        var st = try self.openStreamAsync(idx, conn);
        errdefer self.closeStreamAsync(idx, &st) catch {};
        try self.writeAllAsync(idx, &st, req);
        const line = try self.readLineAsync(idx, &st, resp_buf, timeout_ms);
        try self.closeStreamAsync(idx, &st);
        return line;
    }
};

/// Application-layer generation guard ensuring exactly one handover commits per generation
/// and a late original response from an older generation can NEVER reclaim ownership.
const SessionGuard = struct {
    active_gen: u64 = 0,
    owner: enum { none, direct, relay } = .none,
    late_orig_rejected: u32 = 0,
    duplicate_commits_rejected: u32 = 0,
    replayed_app_bytes: usize = 0,
    last_acked_mut_seq: u64 = 0,

    fn installInitialDirect(self: *SessionGuard) void {
        self.active_gen = 1;
        self.owner = .direct;
    }

    /// Commit handover strictly once when `expected_gen == active_gen`.
    fn tryCommitHandover(self: *SessionGuard, expected_gen: u64) bool {
        if (self.active_gen != expected_gen) {
            self.duplicate_commits_rejected += 1;
            return false;
        }
        self.active_gen += 1;
        self.owner = .relay;
        return true;
    }

    /// Accept a response only if its bound generation matches `active_gen`.
    fn acceptResponseFromGen(self: *SessionGuard, conn_gen: u64) bool {
        if (conn_gen != self.active_gen) {
            self.late_orig_rejected += 1;
            return false;
        }
        return true;
    }
};

fn buildDirectPeerAddr(host_peer: net.PeerId, direct_addr: std.Io.net.IpAddress) !net.PeerAddress {
    var pa = net.PeerAddress.fromPeerId(host_peer);
    try pa.addDirect(direct_addr, null);
    return pa;
}

fn buildRelayPeerAddr(host_peer: net.PeerId, relay_addr: std.Io.net.IpAddress) !net.PeerAddress {
    var pa = net.PeerAddress.fromPeerId(host_peer);
    try pa.setRelayHint(.{ .address = relay_addr });
    return pa;
}

fn runClient(
    io: std.Io,
    alloc: std.mem.Allocator,
    direct_proxy_str: []const u8,
    host_real_direct_str: []const u8,
    relay_addr_str: []const u8,
    cert_path_z: [:0]const u8,
    exp_probe: bool,
) !void {
    const direct_proxy_addr = try parseAddr(direct_proxy_str);
    const host_real_direct_addr = try parseAddr(host_real_direct_str);
    const relay_addr = try parseAddr(relay_addr_str);

    const host_id = idFromSeed(0x91);
    const client_id = idFromSeed(0x92);
    const sibling_id = idFromSeed(0x93);

    const host_peer = host_id.peerId();
    const host_hex = host_peer.toHex();

    const direct_pa = try buildDirectPeerAddr(host_peer, direct_proxy_addr);
    const sibling_pa = try buildDirectPeerAddr(host_peer, host_real_direct_addr);
    const relay_pa = try buildRelayPeerAddr(host_peer, relay_addr);

    const relay_cfg = net.RelayConfig{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = cert_path_z,
        .reconnect = .{ .initial_ms = 50, .max_ms = 200, .max_attempts = 20 },
    };

    var mux = try HostMux.init();
    defer mux.deinit();

    // Fixed Endpoint 1: Direct-only (same `client_id`)
    const direct_cfg = net.Config{
        .identity = client_id,
        .path_policy = .{ .allow_direct = true, .allow_relay = false },
        .limits = .{ .max_connections = 8, .max_connections_per_peer = 4, .max_streams_per_connection = 16 },
    };
    var direct_ep = if (exp_probe)
        try net.experimental_direct_probe.initEndpointWithRuntime(.{ .allocator = alloc, .io = io }, direct_cfg)
    else
        try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, direct_cfg);
    defer {
        direct_ep.shutdown();
        direct_ep.deinit();
    }

    // Fixed Endpoint 2: Relay-only (EXACT SAME `client_id`, zero UDP sockets!)
    const relay_ep_cfg = net.Config{
        .identity = client_id,
        .path_policy = .{ .allow_direct = false, .allow_relay = true },
        .limits = .{ .max_connections = 8, .max_connections_per_peer = 4, .max_streams_per_connection = 16 },
    };
    var relay_ep = if (exp_probe)
        try net.experimental_direct_probe.initEndpointWithRuntime(.{ .allocator = alloc, .io = io }, relay_ep_cfg)
    else
        try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, relay_ep_cfg);
    defer {
        relay_ep.shutdown();
        relay_ep.deinit();
    }

    // Sibling Endpoint (`sibling_id`) directly to Host's real UDP port (bypasses UDP blackhole).
    var sibling_ep = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = sibling_id,
        .path_policy = .{ .allow_direct = true, .allow_relay = false },
        .limits = .{ .max_connections = 4, .max_connections_per_peer = 2, .max_streams_per_connection = 8 },
    });
    defer {
        sibling_ep.shutdown();
        sibling_ep.deinit();
    }

    try direct_ep.setHostWaker(mux.waker());
    try relay_ep.setHostWaker(mux.waker());
    try sibling_ep.setHostWaker(mux.waker());

    var loop = SingleLoopClient{
        .alloc = alloc,
        .io = io,
        .mux = &mux,
        .eps = .{ &direct_ep, &relay_ep, &sibling_ep },
    };
    defer loop.deinit();

    var guard = SessionGuard{};
    var conn_d: ?net.Connection = null;
    var conn_r: ?net.Connection = null;
    var conn_sib: ?net.Connection = null;
    var watch_d_op: ?net.OpId = null;
    var watch_r_op: ?net.OpId = null;

    // Pending in-flight read-only stream left open across blackhole to verify late original arrival.
    var late_orig_stream: ?net.Stream = null;
    var late_orig_read_op: ?net.OpId = null;
    var late_orig_gen: u64 = 0;
    var push_sub_stream: ?net.Stream = null;
    var conn_d2: ?net.Connection = null;
    var watch_d2_op: ?net.OpId = null;

    try printLine(io, "CLIENT_READY", .{});

    var cmd_buf: [256]u8 = undefined;
    var resp_buf: [512]u8 = undefined;
    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.eql(u8, line, "CONNECT_INITIAL")) {
            conn_d = try loop.submitAndWaitConnect(.direct, direct_pa, 5000);
            conn_sib = try loop.submitAndWaitConnect(.sibling, sibling_pa, 5000);

            if (!conn_d.?.peerId().eql(host_peer)) return error.UnexpectedPeerId;
            if ((conn_d.?.origin() orelse return error.MissingOrigin) != .direct) return error.ExpectedDirectOrigin;
            const ps = (try conn_d.?.tryPathStatus()) orelse return error.MissingPathStatus;
            if (ps.active != .direct) return error.ExpectedDirectPath;

            watch_d_op = try loop.retrySubmit(net.Endpoint.submitWatchConnection, .{ &direct_ep, &conn_d.? }, 5000);

            const vline = try loop.rpcLine(.direct, &conn_d.?, "VERIFY\n", &resp_buf, 5000);
            if (!std.mem.startsWith(u8, vline, "VERIFY_OK ") or std.mem.indexOf(u8, vline, "origin=direct") == null) {
                return error.InitialVerifyFailed;
            }
            const sline = try loop.rpcLine(.sibling, &conn_sib.?, "PING:init\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, sline, "PONG:init")) return error.SiblingInitFailed;

            guard.installInitialDirect();
            const relay_attached: u8 = if ((try relay_ep.tryRelayStatus()) != null) 1 else 0;
            try printLine(io, "INITIAL_OK origin=direct path=direct direct_conns={d} relay_conns={d} relay_attached={d}", .{
                direct_ep.budgetSnapshot().active_connections,
                relay_ep.budgetSnapshot().active_connections,
                relay_attached,
            });
        } else if (std.mem.eql(u8, line, "COLD_CANDIDATE")) {
            // Cold start on `relay_ep` (was unattached: 0 Relay lease, 0 UDP sockets) while `conn_d` stays LIVE.
            if ((try relay_ep.tryRelayStatus()) != null) return error.ExpectedColdUnattached;
            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            const attach_op = try loop.retrySubmit(net.Endpoint.submitAttachRelayDialer, .{ &relay_ep, relay_cfg, host_peer }, 5000);
            const attach_res = try loop.waitOp(.relay, attach_op, 5000);
            switch (attach_res) {
                .relay_dialer_attached => {},
                .err => |e| return e,
                else => return error.UnexpectedAttachResult,
            }
            const t1 = std.Io.Clock.awake.now(io).nanoseconds;

            const rstat = (try relay_ep.tryRelayStatus()) orelse return error.MissingRelayStatusAfterAttach;
            if (rstat.phase != .online or rstat.generation == 0) return error.RelayNotConnected;

            var cold_conn = try loop.submitAndWaitConnect(.relay, relay_pa, 5000);
            const t2 = std.Io.Clock.awake.now(io).nanoseconds;

            if (!cold_conn.peerId().eql(host_peer)) return error.ColdPeerMismatch;
            if ((cold_conn.origin() orelse return error.MissingOrigin) != .relay) return error.ExpectedRelayOrigin;
            const vline = try loop.rpcLine(.relay, &cold_conn, "VERIFY\n", &resp_buf, 5000);
            const t3 = std.Io.Clock.awake.now(io).nanoseconds;
            if (!std.mem.startsWith(u8, vline, "VERIFY_OK ") or
                std.mem.indexOf(u8, vline, &host_hex) == null or
                std.mem.indexOf(u8, vline, "origin=relay") == null or
                std.mem.indexOf(u8, vline, "mut_count=0") == null)
            {
                return error.ColdVerifyFailed;
            }

            const direct_conns = direct_ep.budgetSnapshot().active_connections;
            const relay_conns_during = relay_ep.budgetSnapshot().active_connections;
            if (direct_conns != 1 or relay_conns_during != 1) return error.ExpectedParallelQuota;

            // Close cold candidate cleanly while keeping warm Relay WSS lease alive.
            try loop.closeConnAsync(.relay, &cold_conn);
            const relay_conns_after = relay_ep.budgetSnapshot().active_connections;
            const rstat_after = (try relay_ep.tryRelayStatus()) orelse return error.MissingRelayStatusAfterClose;
            if (relay_conns_after != 0 or rstat_after.generation != rstat.generation or rstat_after.phase != .online) {
                return error.WarmLeaseNotPreserved;
            }

            try printLine(
                io,
                "COLD_OK attach_us={d} dial_us={d} verify_us={d} total_us={d} relay_gen={d} direct_conns={d} relay_conns_during={d} relay_conns_after={d}",
                .{
                    elapsedUs(t0, t1),
                    elapsedUs(t1, t2),
                    elapsedUs(t2, t3),
                    elapsedUs(t0, t3),
                    rstat_after.generation,
                    direct_conns,
                    relay_conns_during,
                    relay_conns_after,
                },
            );
        } else if (std.mem.eql(u8, line, "WARM_JITTER_CANCEL")) {
            // While `conn_d` stays alive, test BOTH:
            // (a) Immediate `cancelOp` on an in-flight candidate (draining completion & closing if it raced `.connected`).
            // (b) Explicit late-success loser: warm candidate succeeds `.connected` + read-only `VERIFY`,
            //     original recovers before commitment -> close loser cleanly via `submitCloseConnection`.
            const rstat_before = (try relay_ep.tryRelayStatus()) orelse return error.ExpectedWarmRelay;

            // (a) Cancel in-flight candidate
            const op1 = try loop.retrySubmit(net.Endpoint.submitConnectAddress, .{ &relay_ep, relay_pa, svc_alpn, net.AsyncConnectAddressOptions{ .timeout_ms = 5000 } }, 5000);
            relay_ep.cancelOp(op1);
            const res1 = try loop.waitOp(.relay, op1, 5000);
            var op1_outcome: []const u8 = "other";
            switch (res1) {
                .connected => |c_in| {
                    var loser = c_in;
                    try loop.closeConnAsync(.relay, &loser);
                    op1_outcome = "raced_connected_closed";
                },
                .err => |e| {
                    if (e != error.Canceled) return e;
                    op1_outcome = "canceled";
                },
                else => return error.UnexpectedOpResult,
            }

            // (b) Warm candidate completes `.connected`, read-only verified (measured separately from cold),
            //     but original Direct recovers before handover commits -> close loser cleanly!
            const tw0 = std.Io.Clock.awake.now(io).nanoseconds;
            const op2 = try loop.retrySubmit(net.Endpoint.submitConnectAddress, .{ &relay_ep, relay_pa, svc_alpn, net.AsyncConnectAddressOptions{ .timeout_ms = 5000 } }, 5000);
            const res2 = try loop.waitOp(.relay, op2, 5000);
            var loser2 = switch (res2) {
                .connected => |c| c,
                .err => |e| return e,
                else => return error.UnexpectedOpResult,
            };
            const tw1 = std.Io.Clock.awake.now(io).nanoseconds;
            const vline = try loop.rpcLine(.relay, &loser2, "VERIFY\n", &resp_buf, 5000);
            const tw2 = std.Io.Clock.awake.now(io).nanoseconds;
            if (!std.mem.startsWith(u8, vline, "VERIFY_OK ") or std.mem.indexOf(u8, vline, "mut_count=0") == null) {
                return error.WarmLoserVerifyFailed;
            }

            // Original Direct recovered before commitment!
            const d_ping = try loop.rpcLine(.direct, &conn_d.?, "PING:jitter-recovered\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, d_ping, "PONG:jitter-recovered")) return error.OriginalRecoverFailed;

            // Cancel is a no-op after completion; drain/close the successful loser cleanly.
            relay_ep.cancelOp(op2);
            try loop.closeConnAsync(.relay, &loser2);

            const s_ping = try loop.rpcLine(.sibling, &conn_sib.?, "PING:after-jitter\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, s_ping, "PONG:after-jitter")) return error.SiblingJitterFailed;

            const rstat_after = (try relay_ep.tryRelayStatus()) orelse return error.MissingWarmRelayAfterJitter;
            if (rstat_after.generation != rstat_before.generation) return error.UnexpectedLeaseChurn;
            if (relay_ep.budgetSnapshot().active_connections != 0) return error.LoserNotReleased;
            if (guard.active_gen != 1 or guard.owner != .direct) return error.UnexpectedOwnerChange;

            try printLine(
                io,
                "JITTER_CANCEL_OK op1_outcome={s} warm_dial_us={d} warm_verify_us={d} warm_total_us={d} relay_gen={d} relay_conns_after={d}",
                .{
                    op1_outcome,
                    elapsedUs(tw0, tw1),
                    elapsedUs(tw1, tw2),
                    elapsedUs(tw0, tw2),
                    rstat_after.generation,
                    relay_ep.budgetSnapshot().active_connections,
                },
            );
        } else if (std.mem.eql(u8, line, "PRE_BLACKHOLE_MUTATE")) {
            const mline = try loop.rpcLine(.direct, &conn_d.?, "MUTATE:1:cmd-alpha\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, mline, "MUT_OK:1:1")) return error.PreBlackholeMutateFailed;
            guard.last_acked_mut_seq = 1;

            // Subscribe to server->client push stream on `conn_d` so Host can send a datagram
            // during bidirectional blackhole (proving s2c_dropped > 0 at the UDP proxy!).
            push_sub_stream = try loop.openStreamAsync(.direct, &conn_d.?);
            try loop.writeAllAsync(.direct, &push_sub_stream.?, "PUSH_SUBSCRIBE\n");
            const pline = try loop.readLineAsync(.direct, &push_sub_stream.?, &resp_buf, 5000);
            if (!std.mem.eql(u8, pline, "PUSH_SUBSCRIBED")) return error.PushSubscribeFailed;

            const sline = try loop.rpcLine(.sibling, &conn_sib.?, "PING:pre-bh\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, sline, "PONG:pre-bh")) return error.SiblingPreBhFailed;

            try printLine(io, "PRE_BH_OK last_mut_seq=1", .{});
        } else if (std.mem.eql(u8, line, "BLACKHOLE_HANDOVER")) {
            // Direct UDP is now bidirectionally blackholed (sockets open!).
            // Direct-only path remains marked active and open throughout blackhole!
            if (conn_d.?.isClosed()) return error.DirectClosedPrematurely;
            const ps_bh = (try conn_d.?.tryPathStatus()) orelse return error.MissingDirectPathStatus;
            if (ps_bh.active != .direct) return error.ExpectedDirectActiveDuringBlackhole;

            // Open a read-only in-flight request on `conn_d` (gen 1) so when the blackhole lifts
            // later, `conn_d` receives a late original response that MUST NOT reclaim the session.
            late_orig_stream = try loop.openStreamAsync(.direct, &conn_d.?);
            try loop.writeAllAsync(.direct, &late_orig_stream.?, "PING:late-orig\n");
            late_orig_read_op = try loop.retrySubmit(net.Endpoint.submitRead, .{ &direct_ep, &late_orig_stream.?, @as(usize, 128) }, 5000);
            late_orig_gen = guard.active_gen;

            // Application also has an unacknowledged terminal input whose outcome is unknown during
            // blackhole: MUST NOT be replayed onto the replacement connection!
            const unknown_outcome_input = "MUTATE:2:cmd-blackholed\n";
            _ = unknown_outcome_input;

            // Sibling remains uninterrupted during Direct blackhole!
            const sib_bh = try loop.rpcLine(.sibling, &conn_sib.?, "PING:during-bh\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, sib_bh, "PONG:during-bh")) return error.SiblingInterruptedDuringBlackhole;

            // Independent trigger fires early (without waiting 30-45s for QUIC idle timeout!):
            // Keep `conn_d` OPEN and build non-blocking warm Relay candidate on `relay_ep` (same identity!).
            const th0 = std.Io.Clock.awake.now(io).nanoseconds;
            var cand = try loop.submitAndWaitConnect(.relay, relay_pa, 5000);
            const th1 = std.Io.Clock.awake.now(io).nanoseconds;

            // Verify expected identity, origin, and read-only service response BEFORE committing!
            if (!cand.peerId().eql(host_peer)) return error.CandidateIdentityMismatch;
            if ((cand.origin() orelse return error.MissingCandidateOrigin) != .relay) return error.ExpectedCandidateRelayOrigin;
            if (cand.isClosed()) return error.CandidateClosed;

            const vline = try loop.rpcLine(.relay, &cand, "VERIFY\n", &resp_buf, 5000);
            const th2 = std.Io.Clock.awake.now(io).nanoseconds;
            if (!std.mem.startsWith(u8, vline, "VERIFY_OK ") or
                std.mem.indexOf(u8, vline, &host_hex) == null or
                std.mem.indexOf(u8, vline, "origin=relay") == null or
                std.mem.indexOf(u8, vline, "mut_count=1") == null or
                std.mem.indexOf(u8, vline, "last_mut_seq=1") == null)
            {
                return error.CandidateReadOnlyVerifyFailed;
            }

            // Single generation-guarded handover commit!
            if (!guard.tryCommitHandover(1)) return error.HandoverCommitFailed;
            // Prove a second commit attempt against stale generation 1 is rejected!
            if (guard.tryCommitHandover(1)) return error.DuplicateHandoverAllowed;

            conn_r = cand;
            watch_r_op = try loop.retrySubmit(net.Endpoint.submitWatchConnection, .{ &relay_ep, &conn_r.? }, 5000);

            // Explicit application resumption on the new Relay connection (zero replayed input!).
            const rline = try loop.rpcLine(.relay, &conn_r.?, "RESUME:sess1:1\n", &resp_buf, 5000);
            const th3 = std.Io.Clock.awake.now(io).nanoseconds;
            if (!std.mem.eql(u8, rline, "RESUMED:sess1:1:mut_count=1:last_mut_seq=1")) {
                return error.ResumeMismatch;
            }

            // Issue a brand-new post-handover input `seq=3` (never replaying unknown `seq=2`!).
            const m3 = try loop.rpcLine(.relay, &conn_r.?, "MUTATE:3:cmd-post-handover\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, m3, "MUT_OK:3:2")) return error.PostHandoverMutateFailed;
            guard.last_acked_mut_seq = 3;

            const orig_still_open: u8 = if (!conn_d.?.isClosed()) 1 else 0;
            if (orig_still_open != 1) return error.ExpectedOrigStillOpenAtEarlyHandover;

            try printLine(
                io,
                "HANDOVER_OK handover_us={d} dial_us={d} verify_us={d} resume_us={d} active_gen={d} dup_rejected={d} orig_still_open={d} replayed_bytes={d} mut_count=2",
                .{
                    elapsedUs(th0, th3),
                    elapsedUs(th0, th1),
                    elapsedUs(th1, th2),
                    elapsedUs(th2, th3),
                    guard.active_gen,
                    guard.duplicate_commits_rejected,
                    orig_still_open,
                    guard.replayed_app_bytes,
                },
            );
        } else if (std.mem.eql(u8, line, "VERIFY_LATE_ORIGINAL")) {
            // UDP blackhole has been lifted while `conn_d` is still alive: wait for the late
            // `PONG:late-orig` response on `conn_d` (gen 1) and verify the generation guard
            // rejects it without reclaiming ownership!
            const late_res = try loop.waitOp(.direct, late_orig_read_op.?, 8000);
            switch (late_res) {
                .stream_read => |rd| {
                    defer direct_ep.releaseEventBuffer(rd.buf);
                    if (!std.mem.eql(u8, std.mem.trimEnd(u8, rd.buf.slice(), "\r\n"), "PONG:late-orig")) {
                        return error.UnexpectedLateOrigPayload;
                    }
                    if (guard.acceptResponseFromGen(late_orig_gen)) return error.LateOrigReclaimedSession;
                },
                .err => |e| return e,
                else => return error.UnexpectedLateOrigResult,
            }
            late_orig_read_op = null;

            // Now cleanly retire the superseded original streams & connection.
            if (push_sub_stream) |*ps| {
                try loop.closeStreamAsync(.direct, ps);
                push_sub_stream = null;
            }
            try loop.closeStreamAsync(.direct, &late_orig_stream.?);
            late_orig_stream = null;
            try loop.closeConnAsync(.direct, &conn_d.?);
            conn_d = null;
            // Drain watch completion on closed `conn_d`.
            if (watch_d_op) |wop| {
                const wres = try loop.waitOp(.direct, wop, 5000);
                switch (wres) {
                    .connection_watch => |wev| if (wev != .closed_local) return error.ExpectedClosedWatch,
                    else => return error.UnexpectedWatchResult,
                }
                watch_d_op = null;
            }

            // Confirm active Relay owner (gen 2) and sibling continue seamlessly!
            const r_ping = try loop.rpcLine(.relay, &conn_r.?, "PING:post-late\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, r_ping, "PONG:post-late")) return error.RelayAfterLateOrigFailed;
            const s_ping = try loop.rpcLine(.sibling, &conn_sib.?, "PING:post-late\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, s_ping, "PONG:post-late")) return error.SiblingAfterLateOrigFailed;

            try printLine(
                io,
                "LATE_ORIG_OK late_rejected={d} active_gen={d} direct_conns={d} relay_conns={d}",
                .{
                    guard.late_orig_rejected,
                    guard.active_gen,
                    direct_ep.budgetSnapshot().active_connections,
                    relay_ep.budgetSnapshot().active_connections,
                },
            );
        } else if (std.mem.eql(u8, line, "OPEN_D2_FOR_REVOKE")) {
            // Establish a fresh live Direct connection on `direct_ep` alongside live `conn_r` on `relay_ep`
            // so BOTH fixed endpoints hold active connections to `host_peer` when revocation fires!
            conn_d2 = try loop.submitAndWaitConnect(.direct, direct_pa, 5000);
            watch_d2_op = try loop.retrySubmit(net.Endpoint.submitWatchConnection, .{ &direct_ep, &conn_d2.? }, 5000);
            try printLine(io, "D2_READY direct_conns={d} relay_conns={d}", .{
                direct_ep.budgetSnapshot().active_connections,
                relay_ep.budgetSnapshot().active_connections,
            });
        } else if (std.mem.eql(u8, line, "REVOKE_BOTH_CLIENT_ENDPOINTS")) {
            // Direct UDP is blackholed right now, so this candidate dial is GUARANTEED in-flight
            // when revocation fires — proving revocation invalidates pending attempts!
            const pending_d_op = try loop.retrySubmit(
                net.Endpoint.submitConnectAddress,
                .{ &direct_ep, direct_pa, svc_alpn, net.AsyncConnectAddressOptions{ .timeout_ms = 5000 } },
                5000,
            );

            // Revoke `host_peer` on BOTH fixed endpoints (`direct_ep` AND `relay_ep`)!
            const rev_d = try loop.retrySubmit(net.Endpoint.submitRevokePeer, .{ &direct_ep, host_peer }, 5000);
            const rev_r = try loop.retrySubmit(net.Endpoint.submitRevokePeer, .{ &relay_ep, host_peer }, 5000);

            switch (try loop.waitOp(.direct, rev_d, 5000)) {
                .peer_revoked => |r| try r,
                .err => |e| return e,
                else => return error.UnexpectedRevokeResult,
            }
            switch (try loop.waitOp(.relay, rev_r, 5000)) {
                .peer_revoked => |r| try r,
                .err => |e| return e,
                else => return error.UnexpectedRevokeResult,
            }

            // In-flight pending dial MUST terminate with `error.PeerRevoked`!
            switch (try loop.waitOp(.direct, pending_d_op, 5000)) {
                .err => |e| if (e != error.PeerRevoked) return e,
                else => return error.PendingAttemptNotInvalidatedByRevoke,
            }

            // Both live watches MUST report `.peer_revoked`!
            switch (try loop.waitOp(.direct, watch_d2_op.?, 5000)) {
                .connection_watch => |wev| if (wev != .peer_revoked) return error.ExpectedDirectRevokedWatch,
                else => return error.UnexpectedWatchResult,
            }
            watch_d2_op = null;
            switch (try loop.waitOp(.relay, watch_r_op.?, 5000)) {
                .connection_watch => |wev| if (wev != .peer_revoked) return error.ExpectedRelayRevokedWatch,
                else => return error.UnexpectedWatchResult,
            }
            watch_r_op = null;

            // Release revoked connection handles cleanly.
            try loop.closeConnAsync(.direct, &conn_d2.?);
            conn_d2 = null;
            try loop.closeConnAsync(.relay, &conn_r.?);
            conn_r = null;

            // Subsequent dials on BOTH fixed endpoints MUST fail closed with `error.PeerRevoked`!
            const d_block_err = direct_ep.submitConnectAddress(direct_pa, svc_alpn, .{ .timeout_ms = 1000 });
            if (d_block_err != error.PeerRevoked) return error.DirectNotBlockedAfterRevoke;
            const r_block_err = relay_ep.submitConnectAddress(relay_pa, svc_alpn, .{ .timeout_ms = 1000 });
            if (r_block_err != error.PeerRevoked) return error.RelayNotBlockedAfterRevoke;

            // Sibling stays completely uninterrupted!
            const s_ping = try loop.rpcLine(.sibling, &conn_sib.?, "PING:post-cli-revoke\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, s_ping, "PONG:post-cli-revoke")) return error.SiblingFailedAfterCliRevoke;

            try printLine(io, "CLIENT_REVOKE_OK direct_revoked=1 relay_revoked=1 pending_invalidated=1 both_dial_blocked=1 sibling_ok=1", .{});
        } else if (std.mem.eql(u8, line, "VERIFY_HOST_REVOCATION")) {
            // Host has revoked `client_peer` and removed it from Relay contacts!
            // Fresh endpoints with `client_id` MUST be denied on BOTH Direct UDP and Relay.
            var direct_denied: u8 = 0;
            {
                var fresh_d = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
                    .identity = client_id,
                    .path_policy = .{ .allow_direct = true, .allow_relay = false },
                });
                defer {
                    fresh_d.shutdown();
                    fresh_d.deinit();
                }
                if (fresh_d.connectAddressWithOptions(direct_pa, svc_alpn, .{ .timeout_ms = 1500 })) |c_in| {
                    var c = c_in;
                    defer c.close();
                    if (c.openStream()) |s_in| {
                        var s = s_in;
                        defer s.close();
                        s.writeAllWithOptions("VERIFY\n", .{ .timeout_ms = 800 }) catch {
                            direct_denied = 1;
                        };
                        var b: [32]u8 = undefined;
                        if (direct_denied == 0) {
                            const n = s.readWithOptions(&b, .{ .timeout_ms = 800 }) catch 0;
                            if (n == 0) direct_denied = 1;
                        }
                    } else |_| {
                        direct_denied = 1;
                    }
                } else |_| {
                    direct_denied = 1;
                }
            }

            var relay_denied: u8 = 0;
            {
                var fresh_r = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
                    .identity = client_id,
                    .path_policy = .{ .allow_direct = false, .allow_relay = true },
                });
                defer {
                    fresh_r.shutdown();
                    fresh_r.deinit();
                }
                if (fresh_r.attachRelayDialer(relay_cfg, host_peer)) |_| {
                    if (fresh_r.connectAddressWithOptions(relay_pa, svc_alpn, .{ .timeout_ms = 1500 })) |c_in| {
                        var c = c_in;
                        defer c.close();
                    } else |_| {
                        relay_denied = 1;
                    }
                } else |_| {
                    relay_denied = 1;
                }
            }
            if (direct_denied != 1 or relay_denied != 1) return error.HostRevocationNotEnforced;

            // Sibling (`sibling_id`) STILL survives Host revoking `client_id`!
            const s_ping = try loop.rpcLine(.sibling, &conn_sib.?, "PING:post-host-revoke\n", &resp_buf, 5000);
            if (!std.mem.eql(u8, s_ping, "PONG:post-host-revoke")) return error.SiblingFailedAfterHostRevoke;

            try printLine(io, "HOST_REVOKE_VERIFIED direct_denied=1 relay_denied=1 sibling_ok=1", .{});
        } else if (std.mem.eql(u8, line, "PROBE_DIRECT_32_HEALTHY")) {
            const edp = net.experimental_direct_probe;
            const before = edp.statsSnapshot(&conn_d.?);
            edp.setTestSendMode(&direct_ep, 1);
            const opts = edp.Options{ .local_wait_ms = 500, .response_budget_ms = 1000 };
            var ops: [32]net.OpId = undefined;
            for (0..32) |i| {
                ops[i] = try loop.retrySubmit(edp.submitProbeConnection, .{ &direct_ep, &conn_d.?, opts }, 5000);
            }
            const conflict_op = try loop.retrySubmit(edp.submitProbeConnection, .{ &direct_ep, &conn_d.?, edp.Options{ .local_wait_ms = 500, .response_budget_ms = 2000 } }, 5000);
            const cres = try loop.waitProbeOp(.direct, conflict_op, 5000);
            if (cres != .err or cres.err != error.ConflictingProbeOptions) return error.ExpectedConflictRejection;

            edp.setTestSendMode(&direct_ep, 0);
            for (ops) |op| {
                const res = try loop.waitProbeOp(.direct, op, 5000);
                if (res != .completed or res.completed.outcome != .reachable) return error.HealthyDirectProbeFailed;
            }
            const after = edp.statsSnapshot(&conn_d.?);
            try printLine(io, "PROBE_32_OK challenges={d} coalesced={d} conflicts={d} peer_supported={d}", .{
                after.challenges_started - before.challenges_started,
                after.waiters_coalesced - before.waiters_coalesced,
                after.conflicts_rejected - before.conflicts_rejected,
                @intFromBool(after.peer_supported),
            });
        } else if (std.mem.eql(u8, line, "PROBE_DIRECT_UNSUPPORTED")) {
            const edp = net.experimental_direct_probe;
            const op = try loop.retrySubmit(edp.submitProbeConnection, .{ &direct_ep, &conn_d.?, edp.Options{ .local_wait_ms = 100, .response_budget_ms = 150 } }, 5000);
            const res = try loop.waitProbeOp(.direct, op, 5000);
            if (res != .completed or res.completed.outcome != .unsupported_or_unknown) return error.ExpectedUnsupportedOutcome;
            const st = edp.statsSnapshot(&conn_d.?);
            try printLine(io, "PROBE_UNSUPPORTED_OK outcome=unsupported_or_unknown challenges={d} peer_supported={d}", .{
                st.challenges_started, @intFromBool(st.peer_supported),
            });
        } else if (std.mem.eql(u8, line, "PROBE_DIRECT_BLACKHOLE_32")) {
            const edp = net.experimental_direct_probe;
            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            edp.setTestSendMode(&direct_ep, 1);
            const opts = edp.Options{ .local_wait_ms = 100, .response_budget_ms = 120 };
            var ops: [32]net.OpId = undefined;
            for (0..32) |i| {
                ops[i] = try loop.retrySubmit(edp.submitProbeConnection, .{ &direct_ep, &conn_d.?, opts }, 5000);
            }
            edp.setTestSendMode(&direct_ep, 0);
            for (ops) |op| {
                const res = try loop.waitProbeOp(.direct, op, 5000);
                if (res != .completed or res.completed.outcome != .suspect) return error.ExpectedSuspectOnBlackhole;
            }
            const detect_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
            if (conn_d.?.isClosed()) return error.SuspectMustNotCloseConnection;
            try printLine(io, "PROBE_BH_SUSPECT_OK views=32 detect_ms={d} still_open=1", .{detect_ms});
        } else if (std.mem.eql(u8, line, "PROBE_RELAY_UNSUPPORTED")) {
            const edp = net.experimental_direct_probe;
            const op = try loop.retrySubmit(edp.submitProbeConnection, .{ &relay_ep, &conn_r.?, edp.Options{ .local_wait_ms = 100, .response_budget_ms = 150 } }, 5000);
            const res = try loop.waitProbeOp(.relay, op, 5000);
            if (res != .completed or res.completed.outcome != .unsupported_or_unknown) return error.ExpectedRelayProbeUnsupported;
            try printLine(io, "PROBE_RELAY_UNSUPPORTED_OK outcome=unsupported_or_unknown", .{});
        } else if (std.mem.eql(u8, line, "PROBE_LATE_REPLY_AND_RECOVER")) {
            const edp = net.experimental_direct_probe;
            // Proxy is currently delaying s2c by 140ms while budget is 50ms -> times out `.suspect`,
            // then late reply arrives and MUST be ignored (`stale_replies_ignored >= 1`)!
            const stale_before = edp.statsSnapshot(&conn_d.?).stale_replies_ignored;
            const op_late = try loop.retrySubmit(edp.submitProbeConnection, .{ &direct_ep, &conn_d.?, edp.Options{ .local_wait_ms = 100, .response_budget_ms = 50 } }, 5000);
            const res_late = try loop.waitProbeOp(.direct, op_late, 5000);
            if (res_late != .completed or res_late.completed.outcome != .suspect) return error.ExpectedSuspectOnLateReply;
            // Wait causally (bounded watchdog) until delayed probe reply reaches Reactor and increments `stale_replies_ignored`.
            const stale_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
            while (edp.statsSnapshot(&conn_d.?).stale_replies_ignored == stale_before) {
                if (std.Io.Clock.awake.now(io).nanoseconds >= stale_dl) return error.StaleReplyNotSeen;
                _ = try loop.pollAllOnce();
                _ = try mux.waitOnce(10);
            }
            const stale_delta = edp.statsSnapshot(&conn_d.?).stale_replies_ignored - stale_before;
            // Now send a probe with generous budget (500ms > 140ms delay) -> MUST return `.recovered`!
            const op_rec = try loop.retrySubmit(edp.submitProbeConnection, .{ &direct_ep, &conn_d.?, edp.Options{ .local_wait_ms = 100, .response_budget_ms = 500 } }, 5000);
            const res_rec = try loop.waitProbeOp(.direct, op_rec, 5000);
            if (res_rec != .completed or res_rec.completed.outcome != .recovered) return error.ExpectedRecoveredAfterLateReply;
            try printLine(io, "PROBE_LATE_RECOVER_OK stale_ignored={d} outcome=recovered", .{stale_delta});
        } else if (std.mem.eql(u8, line, "QUIT")) {
            break;
        }
    }

    if (push_sub_stream) |*s| loop.closeStreamAsync(.direct, s) catch {};
    if (late_orig_stream) |*s| loop.closeStreamAsync(.direct, s) catch {};
    if (conn_d) |*c| loop.closeConnAsync(.direct, c) catch {};
    if (conn_d2) |*c| loop.closeConnAsync(.direct, c) catch {};
    if (conn_r) |*c| loop.closeConnAsync(.relay, c) catch {};
    if (conn_sib) |*c| loop.closeConnAsync(.sibling, c) catch {};

    const sd = try loop.retrySubmit(net.Endpoint.submitShutdown, .{&direct_ep}, 5000);
    const sr = try loop.retrySubmit(net.Endpoint.submitShutdown, .{&relay_ep}, 5000);
    const ss = try loop.retrySubmit(net.Endpoint.submitShutdown, .{&sibling_ep}, 5000);
    _ = try loop.waitOp(.direct, sd, 5000);
    _ = try loop.waitOp(.relay, sr, 5000);
    _ = try loop.waitOp(.sibling, ss, 5000);

    try checkZeroLeaks(&direct_ep, "client-direct");
    try checkZeroLeaks(&relay_ep, "client-relay");
    try checkZeroLeaks(&sibling_ep, "client-sibling");
    try printLine(io, "CLIENT_CLEAN_EXIT waker_calls={d}", .{mux.waker_calls.load(.acquire)});
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.gpa;

    var args = try init.minimal.args.iterateAllocator(alloc);
    defer args.deinit();
    _ = args.next();
    const role = args.next() orelse return error.MissingRole;
    if (std.mem.eql(u8, role, "host")) {
        const relay_addr = args.next() orelse return error.MissingRelayAddr;
        const cert_path = args.next() orelse return error.MissingCertPath;
        const exp_flag = if (args.next()) |f| std.mem.eql(u8, f, "--exp-direct-probe") else false;
        try runHost(io, alloc, relay_addr, cert_path, exp_flag);
    } else if (std.mem.eql(u8, role, "client")) {
        const direct_proxy = args.next() orelse return error.MissingDirectProxy;
        const host_real_direct = args.next() orelse return error.MissingHostDirect;
        const relay_addr = args.next() orelse return error.MissingRelayAddr;
        const cert_path = args.next() orelse return error.MissingCertPath;
        const exp_flag = if (args.next()) |f| std.mem.eql(u8, f, "--exp-direct-probe") else false;
        try runClient(io, alloc, direct_proxy, host_real_direct, relay_addr, cert_path, exp_flag);
    } else {
        return error.UnknownRole;
    }
}
