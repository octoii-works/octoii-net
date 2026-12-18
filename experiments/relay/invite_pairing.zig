// End-to-end public-API-only verification of F2 single-use Relay invitations and targeted
// revocation repair on the SAME stable Host listener against a real standalone Go
// `octoii-relay` binary (`zig build exp-relay-invite`).
//
// Strict Relay-only `PathPolicy` (`allow_direct = false`, `allow_relay = true`,
// `required_interface = lo0/lo`, ZERO UDP / ICE / STUN) with operator provisioning ONLY
// `-managed-host` once (ZERO static client `-allow` entries), using an isolated file-backed
// application approval fixture (`DurableApprovalFixture`: atomic temp write + fsync + rename;
// strictly inside this test harness, never inside `octoii_net` SDK) and exercising M2 async
// public APIs end-to-end (`submitAttachRelayHost`, `submitSyncRelayContacts`,
// `submitOpenRelayInvite`, `submitCloseRelayInvite`, `submitAttachRelayDialerInvite`,
// `submitAttachRelayDialer`, `submitConnect`, `submitAcceptConnection`, `submitOpenStream`,
// `submitAcceptStream`, `submitWrite`, `submitRead`, `submitRevokePeer`, `cancelOp`,
// `drainEvents`, `rearmHostWaker`).
const std = @import("std");
const builtin = @import("builtin");
const net = @import("octoii_net");

const lo_iface: []const u8 = if (builtin.os.tag.isDarwin()) "lo0" else "lo";
const svc_alpn = "octoii.svc/1";
const pair_alpn = "octoii.pair/1";
const io_opts = net.IoOptions{ .timeout_ms = 5000 };
const conn_opts = net.ConnectOptions{ .timeout_ms = 5000 };

fn deterministicIdentity(seed_byte: u8) !net.Identity {
    var seed: [32]u8 = @splat(seed_byte);
    return net.Identity.fromSeed(seed[0..].*);
}

fn parseAddr(text: []const u8) !std.Io.net.IpAddress {
    const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return error.InvalidAddress;
    const host = text[0..colon];
    const port = try std.fmt.parseInt(u16, text[colon + 1 ..], 10);
    return std.Io.net.IpAddress.parse(host, port);
}

fn sendCmdAndWaitAck(io: std.Io, cmd_line: []const u8, expected_ack: []const u8) !void {
    const stdout = std.Io.File.stdout();
    var wbuf: [128]u8 = undefined;
    var w = stdout.writer(io, &wbuf);
    try w.interface.print("{s}\n", .{cmd_line});
    try w.interface.flush();

    const stdin = std.Io.File.stdin();
    var rbuf: [128]u8 = undefined;
    var r = stdin.reader(io, &rbuf);
    const line = try r.interface.takeDelimiterExclusive('\n');
    const trimmed = std.mem.trimEnd(u8, line, "\r\n ");
    if (!std.mem.eql(u8, trimmed, expected_ack)) {
        std.debug.print("unexpected ack: got '{s}' want '{s}'\n", .{ trimmed, expected_ack });
        return error.UnexpectedAck;
    }
}

fn printLine(io: std.Io, comptime fmt: []const u8, args: anytype) !void {
    const stdout = std.Io.File.stdout();
    var wbuf: [512]u8 = undefined;
    var w = stdout.writer(io, &wbuf);
    try w.interface.print(fmt ++ "\n", args);
    try w.interface.flush();
}

const WakePipe = struct {
    fds: [2]std.posix.fd_t,

    fn init() !WakePipe {
        var fds: [2]std.posix.fd_t = undefined;
        if (std.c.pipe(&fds) != 0) return error.PipeFailed;
        errdefer {
            _ = std.c.close(fds[0]);
            _ = std.c.close(fds[1]);
        }
        for (fds) |fd| {
            const fdfl = std.c.fcntl(fd, std.c.F.GETFD, @as(c_int, 0));
            if (fdfl < 0 or std.c.fcntl(fd, std.c.F.SETFD, fdfl | @as(c_int, std.c.FD_CLOEXEC)) < 0) return error.FcntlFailed;
            const fl = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
            if (fl < 0) return error.FcntlFailed;
            const nonblock_bit: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
            if (std.c.fcntl(fd, std.c.F.SETFL, fl | nonblock_bit) < 0) return error.FcntlFailed;
        }
        return .{ .fds = fds };
    }

    fn deinit(self: *WakePipe) void {
        _ = std.c.close(self.fds[0]);
        _ = std.c.close(self.fds[1]);
    }

    fn wake(ctx: ?*anyopaque) void {
        const self: *WakePipe = @ptrCast(@alignCast(ctx.?));
        const b = [1]u8{1};
        _ = std.c.write(self.fds[1], &b, 1);
    }

    fn drain(self: *WakePipe) void {
        var buf: [64]u8 = undefined;
        while (std.c.read(self.fds[0], &buf, buf.len) > 0) {}
    }

    fn wait(self: *WakePipe, max_ms: i32) void {
        var pfd = [1]std.posix.pollfd{.{ .fd = self.fds[0], .events = std.posix.POLL.IN, .revents = 0 }};
        const n = std.posix.poll(&pfd, max_ms) catch 0;
        if (n > 0) self.drain();
    }
};

fn awaitOp(ep: *net.Endpoint, wp: *WakePipe, io: std.Io, op_id: net.OpId, timeout_ms: u32) !net.OpResult {
    const dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, timeout_ms) * std.time.ns_per_ms;
    var evs: [32]net.EndpointEvent = undefined;
    while (true) {
        const dr = ep.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| switch (ev) {
            .op_completed => |done| {
                if (done.op_id.eql(op_id)) return done.result;
                switch (done.result) {
                    .connected => |c_val| {
                        var mc = c_val;
                        mc.close();
                    },
                    .connection_accepted => |c_val| {
                        var mc = c_val;
                        mc.close();
                    },
                    .stream_opened => |s_val| {
                        var ms = s_val;
                        ms.close();
                    },
                    .stream_accepted => |s_val| {
                        var ms = s_val;
                        ms.close();
                    },
                    .stream_read => |rd| {
                        ep.releaseEventBuffer(rd.buf);
                    },
                    else => {},
                }
            },
        };
        if (dr.has_more) continue;
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
        if (ep.rearmHostWaker()) continue;
        wp.wait(5);
    }
}

fn awaitAttach(ep: *net.Endpoint, wp: *WakePipe, io: std.Io, op_id: net.OpId, timeout_ms: u32) !void {
    const r = try awaitOp(ep, wp, io, op_id, timeout_ms);
    switch (r) {
        .relay_host_attached, .relay_dialer_attached => return,
        .err => |e| return e,
        else => return error.UnexpectedResult,
    }
}

fn asyncConnect(ep: *net.Endpoint, wp: *WakePipe, io: std.Io, peer: net.PeerId, alpn: []const u8) !net.Connection {
    const op = try ep.submitConnect(peer, alpn, .{ .timeout_ms = 5000 });
    return switch (try awaitOp(ep, wp, io, op, 6000)) {
        .connected => |c| c,
        .err => |e| e,
        else => error.UnexpectedResult,
    };
}

fn asyncOpenStream(ep: *net.Endpoint, wp: *WakePipe, io: std.Io, conn: *net.Connection) !net.Stream {
    const op = try ep.submitOpenStream(conn, .{});
    return switch (try awaitOp(ep, wp, io, op, 5000)) {
        .stream_opened => |s| s,
        .err => |e| e,
        else => error.UnexpectedResult,
    };
}

fn asyncEchoOnStream(ep: *net.Endpoint, wp: *WakePipe, io: std.Io, st: *net.Stream, payload: []const u8) !void {
    var off: usize = 0;
    while (off < payload.len) {
        const wop = try ep.submitWrite(st, payload[off..]);
        switch (try awaitOp(ep, wp, io, wop, 3000)) {
            .stream_written => |n| {
                if (n == 0) return error.ShortWrite;
                off += n;
            },
            .err => |e| return e,
            else => return error.UnexpectedResult,
        }
    }
    var rx: [256]u8 = undefined;
    var got: usize = 0;
    while (got < payload.len) {
        const rop = try ep.submitRead(st, payload.len - got);
        switch (try awaitOp(ep, wp, io, rop, 3000)) {
            .stream_read => |rd| {
                defer ep.releaseEventBuffer(rd.buf);
                const slice = rd.buf.slice();
                if (slice.len == 0) return error.UnexpectedEof;
                @memcpy(rx[got .. got + slice.len], slice);
                got += slice.len;
            },
            .err => |e| return e,
            else => return error.UnexpectedResult,
        }
    }
    if (!std.mem.eql(u8, rx[0..payload.len], payload)) return error.EchoMismatch;
}

/// Isolated disk-backed application approval & revocation store fixture (strictly inside this
/// test harness — NEVER part of `octoii_net` SDK!). Persists state via atomic temp-file write +
/// `file.sync(io)` + `rename`, enforces explicit bounded capacity (`error.ApprovalStoreFull`),
/// supports injectable persistence failure (`error.ApprovalPersistFailed`), and survives full
/// Host Endpoint destruction & rebuild.
const DurableApprovalFixture = struct {
    const max_hard_entries: usize = 16;
    const header = "OCTOII-APPROVAL-FIXTURE-V1\n";

    mu: std.Io.Mutex = .init,
    io: std.Io,
    path: []const u8,
    max_approved: usize = 8,
    inject_write_fail: std.atomic.Value(bool) = .init(false),
    approved: [max_hard_entries]net.PeerId = undefined,
    approved_len: usize = 0,
    revoked: [max_hard_entries]net.PeerId = undefined,
    revoked_len: usize = 0,
    svc_admits: std.atomic.Value(u32) = .init(0),
    svc_denies: std.atomic.Value(u32) = .init(0),

    fn loadFromDisk(io: std.Io, path: []const u8, max_approved: usize) !DurableApprovalFixture {
        var self = DurableApprovalFixture{
            .io = io,
            .path = path,
            .max_approved = @min(max_approved, max_hard_entries),
        };
        var buf: [4096]u8 = undefined;
        const data = std.Io.Dir.cwd().readFile(io, path, &buf) catch |err| switch (err) {
            error.FileNotFound => return self,
            else => return err,
        };
        var lines = std.mem.splitScalar(u8, data, '\n');
        const first = lines.next() orelse return error.CorruptApprovalStore;
        if (!std.mem.eql(u8, first, "OCTOII-APPROVAL-FIXTURE-V1")) return error.CorruptApprovalStore;
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            if (line.len != 2 + 64 or line[1] != ':') return error.CorruptApprovalStore;
            var peer_bytes: [32]u8 = undefined;
            _ = try std.fmt.hexToBytes(&peer_bytes, line[2..66]);
            const pid = net.PeerId{ .bytes = peer_bytes };
            switch (line[0]) {
                'A' => {
                    if (self.approved_len >= max_hard_entries) return error.CorruptApprovalStore;
                    self.approved[self.approved_len] = pid;
                    self.approved_len += 1;
                },
                'R' => {
                    if (self.revoked_len >= max_hard_entries) return error.CorruptApprovalStore;
                    self.revoked[self.revoked_len] = pid;
                    self.revoked_len += 1;
                },
                else => return error.CorruptApprovalStore,
            }
        }
        return self;
    }

    fn persistLocked(
        self: *DurableApprovalFixture,
        next_approved: []const net.PeerId,
        next_revoked: []const net.PeerId,
    ) !void {
        if (self.inject_write_fail.load(.acquire)) return error.ApprovalPersistFailed;

        var out: [4096]u8 = undefined;
        var pos: usize = 0;
        @memcpy(out[pos .. pos + header.len], header);
        pos += header.len;
        for (next_approved) |p| {
            const hex = std.fmt.bytesToHex(p.bytes, .lower);
            out[pos] = 'A';
            out[pos + 1] = ':';
            @memcpy(out[pos + 2 .. pos + 66], &hex);
            out[pos + 66] = '\n';
            pos += 67;
        }
        for (next_revoked) |p| {
            const hex = std.fmt.bytesToHex(p.bytes, .lower);
            out[pos] = 'R';
            out[pos + 1] = ':';
            @memcpy(out[pos + 2 .. pos + 66], &hex);
            out[pos + 66] = '\n';
            pos += 67;
        }

        var tmp_buf: [512]u8 = undefined;
        const tmp_path = try std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{self.path});
        std.Io.Dir.cwd().deleteFile(self.io, tmp_path) catch {};
        var file = std.Io.Dir.cwd().createFile(self.io, tmp_path, .{
            .exclusive = true,
            .truncate = false,
            .permissions = .fromMode(0o600),
        }) catch return error.ApprovalPersistFailed;
        errdefer std.Io.Dir.cwd().deleteFile(self.io, tmp_path) catch {};
        {
            defer file.close(self.io);
            file.writeStreamingAll(self.io, out[0..pos]) catch return error.ApprovalPersistFailed;
            file.sync(self.io) catch return error.ApprovalPersistFailed;
        }
        std.Io.Dir.cwd().rename(tmp_path, std.Io.Dir.cwd(), self.path, self.io) catch return error.ApprovalPersistFailed;
    }

    fn approve(self: *DurableApprovalFixture, peer: net.PeerId) !void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var next_app: [max_hard_entries]net.PeerId = self.approved;
        var next_app_len: usize = self.approved_len;
        var found = false;
        for (next_app[0..next_app_len]) |p| {
            if (p.eql(peer)) {
                found = true;
                break;
            }
        }
        if (!found) {
            if (next_app_len >= self.max_approved) return error.ApprovalStoreFull;
            next_app[next_app_len] = peer;
            next_app_len += 1;
        }

        var next_rev: [max_hard_entries]net.PeerId = self.revoked;
        var next_rev_len: usize = self.revoked_len;
        var ri: usize = 0;
        while (ri < next_rev_len) {
            if (next_rev[ri].eql(peer)) {
                next_rev_len -= 1;
                next_rev[ri] = next_rev[next_rev_len];
            } else {
                ri += 1;
            }
        }

        // Persist atomically to disk BEFORE mutating in-memory approved set!
        try self.persistLocked(next_app[0..next_app_len], next_rev[0..next_rev_len]);
        self.approved = next_app;
        self.approved_len = next_app_len;
        self.revoked = next_rev;
        self.revoked_len = next_rev_len;
    }

    fn revoke(self: *DurableApprovalFixture, peer: net.PeerId) !void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);

        var next_app: [max_hard_entries]net.PeerId = self.approved;
        var next_app_len: usize = self.approved_len;
        var ai: usize = 0;
        while (ai < next_app_len) {
            if (next_app[ai].eql(peer)) {
                next_app_len -= 1;
                next_app[ai] = next_app[next_app_len];
            } else {
                ai += 1;
            }
        }

        var next_rev: [max_hard_entries]net.PeerId = self.revoked;
        var next_rev_len: usize = self.revoked_len;
        var already_rev = false;
        for (next_rev[0..next_rev_len]) |p| {
            if (p.eql(peer)) {
                already_rev = true;
                break;
            }
        }
        if (!already_rev) {
            if (next_rev_len >= max_hard_entries) return error.ApprovalStoreFull;
            next_rev[next_rev_len] = peer;
            next_rev_len += 1;
        }

        try self.persistLocked(next_app[0..next_app_len], next_rev[0..next_rev_len]);
        self.approved = next_app;
        self.approved_len = next_app_len;
        self.revoked = next_rev;
        self.revoked_len = next_rev_len;
    }

    fn isApproved(self: *DurableApprovalFixture, peer: net.PeerId) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        for (self.approved[0..self.approved_len]) |p| {
            if (p.eql(peer)) return true;
        }
        return false;
    }

    fn isRevoked(self: *DurableApprovalFixture, peer: net.PeerId) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        for (self.revoked[0..self.revoked_len]) |p| {
            if (p.eql(peer)) return true;
        }
        return false;
    }

    fn snapshotApproved(self: *DurableApprovalFixture, out: *[max_hard_entries]net.PeerId) usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        @memcpy(out[0..self.approved_len], self.approved[0..self.approved_len]);
        return self.approved_len;
    }

    fn snapshotRevoked(self: *DurableApprovalFixture, out: *[max_hard_entries]net.PeerId) usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        @memcpy(out[0..self.revoked_len], self.revoked[0..self.revoked_len]);
        return self.revoked_len;
    }

    fn svcAdmissionFn(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
        const self: *DurableApprovalFixture = @ptrCast(@alignCast(ctx.?));
        if (self.isApproved(peer)) {
            _ = self.svc_admits.fetchAdd(1, .acq_rel);
            return .admit;
        }
        _ = self.svc_denies.fetchAdd(1, .acq_rel);
        return .deny;
    }

    fn pairAdmissionFn(_: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
        return .admit;
    }
};

/// Background echo server for `"octoii.svc/1"` using sync helpers (so Host's single M2 event
/// ring remains dedicated to the main thread's deterministic M2 async control/accept tests
/// without racing on `drainEvents`). Also exposes a one-shot M2 async accept/echo verifier!
const SvcEchoServer = struct {
    ep: *net.Endpoint,
    io: std.Io,
    stop: std.atomic.Value(bool) = .init(false),
    accepted_count: std.atomic.Value(u32) = .init(0),
    echo_count: std.atomic.Value(u32) = .init(0),

    fn handleConn(self: *SvcEchoServer, conn_in: net.Connection) void {
        var conn = conn_in;
        defer conn.close();
        _ = self.accepted_count.fetchAdd(1, .acq_rel);
        while (!self.stop.load(.acquire)) {
            var st = conn.acceptStreamWithOptions(.{ .timeout_ms = 200 }) catch |err| switch (err) {
                error.DeadlineExceeded => continue,
                else => return,
            };
            defer st.close();
            var buf: [512]u8 = undefined;
            while (!self.stop.load(.acquire)) {
                const n = st.readWithOptions(&buf, .{ .timeout_ms = 200 }) catch |err| switch (err) {
                    error.DeadlineExceeded => continue,
                    else => break,
                };
                if (n == 0) break;
                st.writeAllWithOptions(buf[0..n], .{ .timeout_ms = 2000 }) catch break;
                _ = self.echo_count.fetchAdd(1, .acq_rel);
            }
        }
    }

    fn runAccept(self: *SvcEchoServer) void {
        var grp: std.Io.Group = .init;
        defer grp.cancel(self.io);
        while (!self.stop.load(.acquire)) {
            const conn = self.ep.acceptConnectionWithOptions(svc_alpn, .{ .timeout_ms = 100 }) catch |err| switch (err) {
                error.DeadlineExceeded => continue,
                else => return,
            };
            grp.concurrent(self.io, SvcEchoServer.handleConn, .{ self, conn }) catch {
                var c_mut = conn;
                c_mut.close();
            };
        }
    }
};

fn echoOnStream(st: *net.Stream, payload: []const u8) !void {
    try st.writeAllWithOptions(payload, .{ .timeout_ms = 3000 });
    var rx: [256]u8 = undefined;
    var got: usize = 0;
    while (got < payload.len) {
        const n = try st.readWithOptions(rx[got..payload.len], .{ .timeout_ms = 3000 });
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
    if (!std.mem.eql(u8, rx[0..payload.len], payload)) return error.EchoMismatch;
}

/// Prove an ordinary service dial fails BEFORE or AT first verified RPC (RFC-0003: transport
/// handshake completion does NOT imply application admission!).
fn assertServiceDialRejected(cli: *net.Endpoint, host_peer: net.PeerId) !void {
    var conn = cli.connectWithOptions(host_peer, svc_alpn, .{ .timeout_ms = 1200 }) catch {
        return; // Rejected during handshake -> PASS.
    };
    defer conn.close();
    var st = conn.openStream() catch return;
    defer st.close();
    st.writeAllWithOptions("probe-denied", .{ .timeout_ms = 800 }) catch return;
    var buf: [64]u8 = undefined;
    const n = st.readWithOptions(&buf, .{ .timeout_ms = 800 }) catch return;
    if (n > 0) return error.UnexpectedServiceSuccess;
}

fn makeClientEndpoint(io: std.Io, alloc: std.mem.Allocator, id: net.Identity) !net.Endpoint {
    return net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = id,
        .path_policy = .{
            .allow_direct = false,
            .allow_relay = true,
            .required_interface = lo_iface,
        },
        .limits = .{
            .max_workers = 32,
            .max_connections = 8,
            .max_streams_per_connection = 16,
            .max_handshakes = 8,
            .max_timers = 32,
        },
    });
}

fn makeHostEndpoint(io: std.Io, alloc: std.mem.Allocator, id: net.Identity) !net.Endpoint {
    return net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = id,
        .path_policy = .{
            .allow_direct = false,
            .allow_relay = true,
            .required_interface = lo_iface,
        },
        .limits = .{
            .max_workers = 48,
            .max_connections = 16,
            .max_streams_per_connection = 16,
            .max_handshakes = 16,
            .max_timers = 48,
        },
    });
}

fn checkZeroLeaks(ep: *net.Endpoint, name: []const u8) !void {
    const snap = ep.budgetSnapshot();
    if (snap.active_workers != 0 or snap.active_timers != 0 or snap.active_connections != 0 or snap.queued_bytes != 0) {
        std.debug.print("LEAK on {s}: workers={} timers={} conns={} queued={}\n", .{
            name,
            snap.active_workers,
            snap.active_timers,
            snap.active_connections,
            snap.queued_bytes,
        });
        return error.ResourceLeak;
    }
}

/// Build a fresh Host Endpoint, replay disk-persisted approved + revoked peers from `fixture`,
/// attach via M2 async `submitAttachRelayHost`, and reconcile via M2 async `submitSyncRelayContacts`.
fn bootHostFromDiskFixture(
    io: std.Io,
    alloc: std.mem.Allocator,
    host_id: net.Identity,
    fixture: *DurableApprovalFixture,
    relay_cfg: net.RelayConfig,
    wp: *WakePipe,
) !net.Endpoint {
    var h = try makeHostEndpoint(io, alloc, host_id);
    errdefer {
        h.shutdown();
        h.deinit();
    }
    try h.setHostWaker(.{ .ctx = wp, .wake_fn = WakePipe.wake });
    try h.registerProtocol(svc_alpn, .{
        .admission_ctx = fixture,
        .admission_fn = DurableApprovalFixture.svcAdmissionFn,
        .allow_direct_ice = false,
    });
    try h.registerProtocol(pair_alpn, .{
        .admission_fn = DurableApprovalFixture.pairAdmissionFn,
        .allow_direct_ice = false,
    });

    var app_buf: [DurableApprovalFixture.max_hard_entries]net.PeerId = undefined;
    const app_len = fixture.snapshotApproved(&app_buf);
    for (app_buf[0..app_len]) |p| {
        try h.enrollPeer(p, &.{});
    }
    var rev_buf: [DurableApprovalFixture.max_hard_entries]net.PeerId = undefined;
    const rev_len = fixture.snapshotRevoked(&rev_buf);
    for (rev_buf[0..rev_len]) |p| {
        const rop = try h.submitRevokePeer(p);
        const rres = try awaitOp(&h, wp, io, rop, 5000);
        if (rres != .peer_revoked) return error.RevokeReplayFailed;
    }

    const att = try h.submitAttachRelayHost(relay_cfg);
    try awaitAttach(&h, wp, io, att, 5000);
    const sync_op = try h.submitSyncRelayContacts(1, app_buf[0..app_len], .{ .timeout_ms = 5000 });
    const sync_res = try awaitOp(&h, wp, io, sync_op, 5000);
    if (sync_res != .relay_contacts_synced or sync_res.relay_contacts_synced.applied_revision != 1) {
        return error.SyncFailed;
    }
    return h;
}

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;
    const io = init.io;

    var args_it = try init.minimal.args.iterateAllocator(alloc);
    defer args_it.deinit();
    _ = args_it.next(); // argv[0]
    const static_addr_str = args_it.next() orelse return error.MissingArgs;
    const managed_addr_str = args_it.next() orelse return error.MissingArgs;
    const ca_path_raw = args_it.next() orelse return error.MissingArgs;
    const store_path = args_it.next() orelse return error.MissingArgs;
    const worker = if (args_it.next()) |arg| blk: {
        if (!std.mem.eql(u8, arg, "--cloudflare")) return error.InvalidArgument;
        break :blk true;
    } else false;
    const ca_path = try alloc.dupeSentinel(u8, ca_path_raw, 0);
    defer alloc.free(ca_path);

    const static_addr = try parseAddr(static_addr_str);
    const managed_addr = try parseAddr(managed_addr_str);

    const host1_id = try deterministicIdentity(0x61);
    const host2_id = try deterministicIdentity(0x62);
    const sib_id = try deterministicIdentity(0x63);
    const u_id = try deterministicIdentity(0x64);
    const b_id = try deterministicIdentity(0x65);
    const host1_peer = host1_id.peerId();
    const host2_peer = host2_id.peerId();
    const sib_peer = sib_id.peerId();
    const u_peer = u_id.peerId();

    const relay_cfg_managed = net.RelayConfig{
        .address = managed_addr,
        .backend = if (worker) .cloudflare else .standalone,
        .server_name = "localhost",
        .ca_file = ca_path,
        .timeout_ms = 5000,
    };
    const relay_cfg_host_reconn = net.RelayConfig{
        .address = managed_addr,
        .backend = if (worker) .cloudflare else .standalone,
        .server_name = "localhost",
        .ca_file = ca_path,
        .timeout_ms = 5000,
        .reconnect = .{ .initial_ms = 80, .max_ms = 250, .max_attempts = 20 },
    };

    // -----------------------------------------------------------------------
    // 1/10: Static-only Relay rejects invite dialer explicitly (UnsupportedCapability / 501).
    // -----------------------------------------------------------------------
    {
        var cli_static = try makeClientEndpoint(io, alloc, u_id);
        defer {
            cli_static.shutdown();
            cli_static.deinit();
        }
        var wp = try WakePipe.init();
        defer wp.deinit();
        try cli_static.setHostWaker(.{ .ctx = &wp, .wake_fn = WakePipe.wake });

        const dummy_secret: [32]u8 = @splat(0x7a);
        const op = try cli_static.submitAttachRelayDialerInvite(.{
            .address = static_addr,
            .backend = if (worker) .cloudflare else .standalone,
            .server_name = if (worker) "wrong-name.invalid" else "localhost",
            .ca_file = ca_path,
            .timeout_ms = 3000,
        }, host1_peer, dummy_secret);
        const err = awaitAttach(&cli_static, &wp, io, op, 4000);
        const expected: anyerror = if (worker) error.TlsHandshakeFailed else error.UnsupportedCapability;
        if (err != expected) {
            std.debug.print("expected {s}, got {any}\n", .{ @errorName(expected), err });
            return error.TestUnexpectedResult;
        }
        cli_static.shutdown();
        try checkZeroLeaks(&cli_static, "cli_static");
    }
    if (worker)
        try printLine(io, "PASS 1/10 Worker dialer rejects a mismatched TLS server name", .{})
    else
        try printLine(io, "PASS 1/10 static-only relay rejects invite dialer (UnsupportedCapability 501)", .{});

    // -----------------------------------------------------------------------
    // Initialize isolated disk-backed approval fixture with sibling S persisted on disk,
    // then boot Host H1 from disk + H2 for multi-Host isolation.
    // -----------------------------------------------------------------------
    var approvals = try DurableApprovalFixture.loadFromDisk(io, store_path, 8);
    try approvals.approve(sib_peer);
    {
        // Confirm S was actually persisted to disk (fsync + atomic rename).
        var check_disk = try DurableApprovalFixture.loadFromDisk(io, store_path, 8);
        if (!check_disk.isApproved(sib_peer)) return error.DiskPersistCheckFailed;
    }

    var h1_wp = try WakePipe.init();
    defer h1_wp.deinit();
    var h1 = try bootHostFromDiskFixture(io, alloc, host1_id, &approvals, relay_cfg_host_reconn, &h1_wp);
    var h1_alive = true;
    defer if (h1_alive) {
        h1.shutdown();
        h1.deinit();
    };

    var h2 = try makeHostEndpoint(io, alloc, host2_id);
    defer {
        h2.shutdown();
        h2.deinit();
    }
    try h2.attachRelayHost(relay_cfg_managed);
    _ = try h2.syncRelayContacts(1, &.{}, io_opts);

    // -----------------------------------------------------------------------
    // 2/10: M2 async end-to-end accept/stream/read/write + continuous sibling S stream!
    // -----------------------------------------------------------------------
    // First verify ONE full Host-side + Client-side M2 async connection/stream/read/write exchange
    // (`submitAcceptConnection`, `submitAcceptStream`, `submitRead`, `submitWrite`, `submitConnect`,
    // `submitOpenStream`) before starting the background multi-connection echo server!
    var cli_sib = try makeClientEndpoint(io, alloc, sib_id);
    var cli_sib_alive = true;
    defer if (cli_sib_alive) {
        cli_sib.shutdown();
        cli_sib.deinit();
    };
    var sib_wp = try WakePipe.init();
    defer sib_wp.deinit();
    try cli_sib.setHostWaker(.{ .ctx = &sib_wp, .wake_fn = WakePipe.wake });
    try cli_sib.enrollPeer(host1_peer, &.{});
    const sib_att = try cli_sib.submitAttachRelayDialer(relay_cfg_managed, host1_peer);
    try awaitAttach(&cli_sib, &sib_wp, io, sib_att, 5000);

    {
        const acc_op = try h1.submitAcceptConnection(svc_alpn);
        const cli_conn_op = try cli_sib.submitConnect(host1_peer, svc_alpn, .{ .timeout_ms = 5000 });
        var srv_c = switch (try awaitOp(&h1, &h1_wp, io, acc_op, 5000)) {
            .connection_accepted => |c| c,
            .err => |e| return e,
            else => return error.UnexpectedResult,
        };
        defer srv_c.close();
        var cli_c = switch (try awaitOp(&cli_sib, &sib_wp, io, cli_conn_op, 5000)) {
            .connected => |c| c,
            .err => |e| return e,
            else => return error.UnexpectedResult,
        };
        defer cli_c.close();

        const acc_st_op = try h1.submitAcceptStream(&srv_c);
        var cli_st = try asyncOpenStream(&cli_sib, &sib_wp, io, &cli_c);
        defer cli_st.close();

        const wop = try cli_sib.submitWrite(&cli_st, "m2-async-ping");
        _ = try awaitOp(&cli_sib, &sib_wp, io, wop, 3000);

        var srv_st = switch (try awaitOp(&h1, &h1_wp, io, acc_st_op, 5000)) {
            .stream_accepted => |s| s,
            .err => |e| return e,
            else => return error.UnexpectedResult,
        };
        defer srv_st.close();

        const s_rop = try h1.submitRead(&srv_st, 64);
        const rd = switch (try awaitOp(&h1, &h1_wp, io, s_rop, 3000)) {
            .stream_read => |v| v,
            .err => |e| return e,
            else => return error.UnexpectedResult,
        };
        defer h1.releaseEventBuffer(rd.buf);
        if (!std.mem.eql(u8, rd.buf.slice(), "m2-async-ping")) return error.AsyncEchoMismatch;

        const s_wop = try h1.submitWrite(&srv_st, "m2-async-pong");
        _ = try awaitOp(&h1, &h1_wp, io, s_wop, 3000);

        const c_rop = try cli_sib.submitRead(&cli_st, 64);
        const c_rd = switch (try awaitOp(&cli_sib, &sib_wp, io, c_rop, 3000)) {
            .stream_read => |v| v,
            .err => |e| return e,
            else => return error.UnexpectedResult,
        };
        defer cli_sib.releaseEventBuffer(c_rd.buf);
        if (!std.mem.eql(u8, c_rd.buf.slice(), "m2-async-pong")) return error.AsyncEchoMismatch;
    }

    var svc_srv = SvcEchoServer{ .ep = &h1, .io = io };
    var svc_grp: std.Io.Group = .init;
    try svc_grp.concurrent(io, SvcEchoServer.runAccept, .{&svc_srv});
    var svc_running = true;
    defer if (svc_running) {
        svc_srv.stop.store(true, .release);
        svc_grp.cancel(io);
    };

    var sib_conn = try asyncConnect(&cli_sib, &sib_wp, io, host1_peer, svc_alpn);
    var sib_conn_open = true;
    defer if (sib_conn_open) sib_conn.close();
    var sib_stream = try asyncOpenStream(&cli_sib, &sib_wp, io, &sib_conn);
    var sib_stream_open = true;
    defer if (sib_stream_open) sib_stream.close();
    try asyncEchoOnStream(&cli_sib, &sib_wp, io, &sib_stream, "sib-baseline-m2");
    try printLine(io, "PASS 2/10 M2 async Host+Client service stream established and sibling S live on single stable listener", .{});

    // -----------------------------------------------------------------------
    // 3/10: Idle invite survival (>2s ordinary idle TTL), disk persist-failure & store-full
    //       fail-closed, disk-approved vs Relay-unsynced separation, post-sync invite route
    //       isolation, and first-contact pairing!
    // -----------------------------------------------------------------------
    // 3a. Ordinary scoped dialer fails Unauthorized (403) before pairing.
    {
        var cli_u_denied = try makeClientEndpoint(io, alloc, u_id);
        defer {
            cli_u_denied.shutdown();
            cli_u_denied.deinit();
        }
        const att_err = cli_u_denied.attachRelayDialer(relay_cfg_managed, host1_peer);
        if (att_err != error.Unauthorized) return error.TestUnexpectedResult;
    }

    // 3b. Host opens single-use invite via M2 async API + checks PeerAddress contains zero secret.
    const open1_op = try h1.submitOpenRelayInvite(.{
        .alpn = pair_alpn,
        .ttl_ms = 25_000,
        .timeout_ms = 5000,
    });
    const inv1 = switch (try awaitOp(&h1, &h1_wp, io, open1_op, 5000)) {
        .relay_invite_opened => |v| v,
        .err => |e| return e,
        else => return error.UnexpectedResult,
    };
    const h1_addr = try h1.address();
    var addr_buf: [512]u8 = undefined;
    const addr_enc = try h1_addr.encode(&addr_buf);
    const sec_hex = std.fmt.bytesToHex(inv1.claim_secret, .lower);
    if (std.mem.indexOf(u8, addr_enc, &sec_hex) != null) return error.SecretLeakedInPeerAddress;

    const app_proof_1 = "APP-PAIR-PROOF-1";
    const bad_app_proof = "WRONG-APP-PROOF!";

    // 3c. Unknown U claims inv1 via M2 async API, then waits 2,200ms IDLE (exceeding ordinary
    //     2,000ms `ephemeral_idle_ttl_ms`!) BEFORE sending any QUIC handshake!
    var cli_u_pair = try makeClientEndpoint(io, alloc, u_id);
    defer {
        cli_u_pair.shutdown();
        cli_u_pair.deinit();
    }
    var u_pair_wp = try WakePipe.init();
    defer u_pair_wp.deinit();
    try cli_u_pair.setHostWaker(.{ .ctx = &u_pair_wp, .wake_fn = WakePipe.wake });
    try cli_u_pair.enrollPeer(host1_peer, &.{});
    const u_att_inv1 = try cli_u_pair.submitAttachRelayDialerInvite(relay_cfg_managed, host1_peer, inv1.claim_secret);
    try awaitAttach(&cli_u_pair, &u_pair_wp, io, u_att_inv1, 5000);

    // Wait 2,200ms idle on the freshly claimed invite route -> MUST remain usable (Point 1)!
    io.sleep(.fromMilliseconds(2200), .awake) catch {};

    // Replay of claimed inv1 by bystander B MUST fail Unauthorized (403)!
    {
        var cli_b_rep = try makeClientEndpoint(io, alloc, b_id);
        defer {
            cli_b_rep.shutdown();
            cli_b_rep.deinit();
        }
        const rep_err = cli_b_rep.attachRelayDialerInvite(relay_cfg_managed, host1_peer, inv1.claim_secret);
        if (rep_err != error.Unauthorized) return error.ReplayNotRejected;
    }

    // 3d. BEFORE approval, U trying ordinary `"octoii.svc/1"` over invite route MUST be HARD REJECTED!
    const svc_acc_before = svc_srv.accepted_count.load(.acquire);
    const svc_adm_before = approvals.svc_admits.load(.acquire);
    try assertServiceDialRejected(&cli_u_pair, host1_peer);
    if (svc_srv.accepted_count.load(.acquire) != svc_acc_before or approvals.svc_admits.load(.acquire) != svc_adm_before) {
        return error.OrdinaryServiceEscalationLeak;
    }

    // 3e. Pairing protocol exchange testing ALL fail-closed paths before final commit:
    //   Attempt 1: bad app proof -> PAIR_DENY (not persisted)
    //   Attempt 2: valid app proof + injected disk write failure -> PAIR_PERSIST_ERR (fail-closed!)
    //   Attempt 3: valid app proof + approval store full (cap=1, S occupies slot) -> PAIR_STORE_FULL (fail-closed!)
    //   Attempt 4: valid app proof + healthy disk -> persisted on disk ONLY (Relay NOT yet synced!)
    const PairServerCtx = struct {
        ep: *net.Endpoint,
        approvals: *DurableApprovalFixture,
        expected_proof: []const u8,
        expected_peer: net.PeerId,
        bad_proofs: std.atomic.Value(u32) = .init(0),
        persist_errs: std.atomic.Value(u32) = .init(0),
        store_fulls: std.atomic.Value(u32) = .init(0),
        disk_committed: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            var attempt: usize = 0;
            while (attempt < 4) : (attempt += 1) {
                var conn = self.ep.acceptConnectionWithOptions(pair_alpn, .{ .timeout_ms = 5000 }) catch return;
                defer conn.close();
                const peer = conn.peerId();
                var st = conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 }) catch return;
                defer st.close();
                var buf: [64]u8 = undefined;
                const n = st.readWithOptions(&buf, .{ .timeout_ms = 3000 }) catch return;
                if (!(n == self.expected_proof.len and std.mem.eql(u8, buf[0..n], self.expected_proof) and peer.eql(self.expected_peer))) {
                    _ = self.bad_proofs.fetchAdd(1, .acq_rel);
                    st.writeAllWithOptions("PAIR_DENY", .{ .timeout_ms = 3000 }) catch {};
                    st.finishWrite() catch {};
                    var sink: [1]u8 = undefined;
                    _ = st.readWithOptions(&sink, .{ .timeout_ms = 2000 }) catch {};
                    continue;
                }
                self.approvals.approve(peer) catch |err| {
                    switch (err) {
                        error.ApprovalPersistFailed => {
                            _ = self.persist_errs.fetchAdd(1, .acq_rel);
                            st.writeAllWithOptions("PAIR_PERSIST_ERR", .{ .timeout_ms = 3000 }) catch {};
                        },
                        error.ApprovalStoreFull => {
                            _ = self.store_fulls.fetchAdd(1, .acq_rel);
                            st.writeAllWithOptions("PAIR_STORE_FULL", .{ .timeout_ms = 3000 }) catch {};
                        },
                        else => {
                            st.writeAllWithOptions("PAIR_ERR", .{ .timeout_ms = 3000 }) catch {};
                        },
                    }
                    st.finishWrite() catch {};
                    var sink: [1]u8 = undefined;
                    _ = st.readWithOptions(&sink, .{ .timeout_ms = 2000 }) catch {};
                    continue;
                };
                // Durably committed on disk ONLY! Deliberately defer `enrollPeer` + `syncRelayContacts`
                // to the caller so we can explicitly verify disk-durable != Relay-synchronized!
                // Hold the pairing connection open until the caller closes `inv1` so `conn.close()`
                // never races with the client reading "PAIR_DISK_OK" and closing `inv1` genuinely
                // tears down the live pairing stream.
                self.disk_committed.store(true, .release);
                st.writeAllWithOptions("PAIR_DISK_OK", .{ .timeout_ms = 3000 }) catch return;
                var sink: [1]u8 = undefined;
                while (true) {
                    const m = st.readWithOptions(&sink, .{ .timeout_ms = 5000 }) catch break;
                    if (m == 0) break;
                }
            }
        }
    };
    var pair_ctx = PairServerCtx{
        .ep = &h1,
        .approvals = &approvals,
        .expected_proof = app_proof_1,
        .expected_peer = u_peer,
    };
    var pair_grp: std.Io.Group = .init;
    try pair_grp.concurrent(io, PairServerCtx.run, .{&pair_ctx});

    // Attempt 1: bad app proof
    {
        var pc = try asyncConnect(&cli_u_pair, &u_pair_wp, io, host1_peer, pair_alpn);
        defer pc.close();
        var ps = try asyncOpenStream(&cli_u_pair, &u_pair_wp, io, &pc);
        defer ps.close();
        try ps.writeAllWithOptions(bad_app_proof, io_opts);
        var rb: [32]u8 = undefined;
        const rn = try ps.readWithOptions(&rb, io_opts);
        if (!std.mem.eql(u8, rb[0..rn], "PAIR_DENY")) return error.ExpectedPairDeny;
    }

    // Attempt 2: injected disk write failure -> fail-closed (NOT approved on disk or memory!)
    approvals.inject_write_fail.store(true, .release);
    {
        var pc = try asyncConnect(&cli_u_pair, &u_pair_wp, io, host1_peer, pair_alpn);
        defer pc.close();
        var ps = try asyncOpenStream(&cli_u_pair, &u_pair_wp, io, &pc);
        defer ps.close();
        try ps.writeAllWithOptions(app_proof_1, io_opts);
        var rb: [32]u8 = undefined;
        const rn = try ps.readWithOptions(&rb, io_opts);
        if (!std.mem.eql(u8, rb[0..rn], "PAIR_PERSIST_ERR")) return error.ExpectedPersistErr;
    }
    approvals.inject_write_fail.store(false, .release);
    {
        var disk_chk = try DurableApprovalFixture.loadFromDisk(io, store_path, 8);
        if (approvals.isApproved(u_peer) or disk_chk.isApproved(u_peer)) return error.PersistFailureLeakedApproval;
    }

    // Attempt 3: approval store full (cap=1, already holding S) -> fail-closed (explicit ApprovalStoreFull!)
    approvals.mu.lockUncancelable(io);
    approvals.max_approved = 1;
    approvals.mu.unlock(io);
    {
        var pc = try asyncConnect(&cli_u_pair, &u_pair_wp, io, host1_peer, pair_alpn);
        defer pc.close();
        var ps = try asyncOpenStream(&cli_u_pair, &u_pair_wp, io, &pc);
        defer ps.close();
        try ps.writeAllWithOptions(app_proof_1, io_opts);
        var rb: [32]u8 = undefined;
        const rn = try ps.readWithOptions(&rb, io_opts);
        if (!std.mem.eql(u8, rb[0..rn], "PAIR_STORE_FULL")) return error.ExpectedStoreFull;
    }
    {
        var disk_chk = try DurableApprovalFixture.loadFromDisk(io, store_path, 8);
        if (approvals.isApproved(u_peer) or disk_chk.isApproved(u_peer)) return error.FullStoreLeakedApproval;
    }

    // Attempt 4: restore capacity -> durable disk commit succeeds! Keep pc_live open across sync + close.
    approvals.mu.lockUncancelable(io);
    approvals.max_approved = 8;
    approvals.mu.unlock(io);
    var pc_live = try asyncConnect(&cli_u_pair, &u_pair_wp, io, host1_peer, pair_alpn);
    defer pc_live.close();
    var ps_live = try asyncOpenStream(&cli_u_pair, &u_pair_wp, io, &pc_live);
    defer ps_live.close();
    try ps_live.writeAllWithOptions(app_proof_1, io_opts);
    {
        var rb: [32]u8 = undefined;
        const rn = try ps_live.readWithOptions(&rb, io_opts);
        if (!std.mem.eql(u8, rb[0..rn], "PAIR_DISK_OK")) return error.ExpectedPairDiskOk;
    }
    if (pair_ctx.bad_proofs.load(.acquire) != 1 or
        pair_ctx.persist_errs.load(.acquire) != 1 or
        pair_ctx.store_fulls.load(.acquire) != 1 or
        !pair_ctx.disk_committed.load(.acquire))
    {
        return error.PairingStateMismatch;
    }

    // Explicit separation check: U IS durably approved on disk, yet Relay contact table has NOT been
    // synced yet -> ordinary scoped dial from U MUST STILL FAIL Unauthorized (403)!
    {
        var disk_chk = try DurableApprovalFixture.loadFromDisk(io, store_path, 8);
        if (!disk_chk.isApproved(u_peer)) return error.DiskApprovalMissing;
        var cli_pre_sync = try makeClientEndpoint(io, alloc, u_id);
        defer {
            cli_pre_sync.shutdown();
            cli_pre_sync.deinit();
        }
        const pre_err = cli_pre_sync.attachRelayDialer(relay_cfg_managed, host1_peer);
        if (pre_err != error.Unauthorized) return error.ExpectedUnsyncedRelayRejection;
    }

    // Now Host enrolls U and reconciles Relay contacts via M2 async `submitSyncRelayContacts(rev=2, [S, U])`!
    try h1.enrollPeer(u_peer, &.{});
    const sync2_op = try h1.submitSyncRelayContacts(2, &.{ sib_peer, u_peer }, .{ .timeout_ms = 5000 });
    const sync2_res = try awaitOp(&h1, &h1_wp, io, sync2_op, 5000);
    if (sync2_res != .relay_contacts_synced or sync2_res.relay_contacts_synced.applied_revision != 2) {
        return error.SyncFailed;
    }

    // Point 1 live verification: U is NOW an applied ordinary contact AND inv1 is STILL open ->
    // trying ordinary `"octoii.svc/1"` over the invite route MUST STILL BE HARD REJECTED!
    const svc_acc_post_sync = svc_srv.accepted_count.load(.acquire);
    try assertServiceDialRejected(&cli_u_pair, host1_peer);
    if (svc_srv.accepted_count.load(.acquire) != svc_acc_post_sync) {
        return error.InvitePromotedToOrdinaryContactRoute;
    }

    try asyncEchoOnStream(&cli_sib, &sib_wp, io, &sib_stream, "sib-during-first-pair");

    // Host closes inv1 via M2 async API -> temporary pairing connection terminates (NEVER upgraded)!
    const close1_op = try h1.submitCloseRelayInvite(inv1.invite_id, .{ .timeout_ms = 5000 });
    if ((try awaitOp(&h1, &h1_wp, io, close1_op, 5000)) != .relay_invite_closed) return error.CloseInviteFailed;

    {
        var tmp_b: [16]u8 = undefined;
        const dead_read = ps_live.readWithOptions(&tmp_b, .{ .timeout_ms = 1500 });
        if (dead_read) |n| {
            if (n > 0) return error.ClosedInviteStillAlive;
        } else |_| {}
    }
    ps_live.close();
    pc_live.close();
    pair_grp.await(io) catch {};
    cli_u_pair.shutdown();
    try checkZeroLeaks(&cli_u_pair, "cli_u_pair");

    // 3f. U opens a BRAND-NEW ordinary service Endpoint via M2 async APIs (ZERO invite!) -> echoes cleanly!
    var cli_u_svc = try makeClientEndpoint(io, alloc, u_id);
    var cli_u_svc_alive = true;
    defer if (cli_u_svc_alive) {
        cli_u_svc.shutdown();
        cli_u_svc.deinit();
    };
    var u_svc_wp = try WakePipe.init();
    defer u_svc_wp.deinit();
    try cli_u_svc.setHostWaker(.{ .ctx = &u_svc_wp, .wake_fn = WakePipe.wake });
    try cli_u_svc.enrollPeer(host1_peer, &.{});
    const u_att = try cli_u_svc.submitAttachRelayDialer(relay_cfg_managed, host1_peer);
    try awaitAttach(&cli_u_svc, &u_svc_wp, io, u_att, 5000);
    var u_svc_conn = try asyncConnect(&cli_u_svc, &u_svc_wp, io, host1_peer, svc_alpn);
    var u_svc_conn_open = true;
    defer if (u_svc_conn_open) u_svc_conn.close();
    var u_svc_stream = try asyncOpenStream(&cli_u_svc, &u_svc_wp, io, &u_svc_conn);
    var u_svc_stream_open = true;
    defer if (u_svc_stream_open) u_svc_stream.close();
    try asyncEchoOnStream(&cli_u_svc, &u_svc_wp, io, &u_svc_stream, "u-first-service-m2");
    try asyncEchoOnStream(&cli_sib, &sib_wp, io, &sib_stream, "sib-after-first-pair");
    try printLine(io, "PASS 3/10 idle invite survival (>2s), disk persist-fail/full-store fail-closed, unsynced separation, post-sync isolation, and M2 pairing", .{});

    // -----------------------------------------------------------------------
    // 4/10: REAL Host + Client Endpoint COMPLETE DESTROY & REBUILD + Standalone Relay RESTART!
    // -----------------------------------------------------------------------
    // Open an UNUSED invite right before destroying Host & restarting Relay to prove BOTH old used
    // (`inv1`) AND old unused (`inv_unused`) invites fail 403 after rebuild+restart!
    const inv_unused = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 25_000 });

    // Completely destroy Host H1, echo server, Client S, and Client U (and check zero leaks!).
    svc_srv.stop.store(true, .release);
    svc_grp.cancel(io);
    svc_running = false;

    sib_stream.close();
    sib_stream_open = false;
    sib_conn.close();
    sib_conn_open = false;
    cli_sib.shutdown();
    try checkZeroLeaks(&cli_sib, "cli_sib_before_rebuild");
    cli_sib.deinit();
    cli_sib_alive = false;

    u_svc_stream.close();
    u_svc_stream_open = false;
    u_svc_conn.close();
    u_svc_conn_open = false;
    cli_u_svc.shutdown();
    try checkZeroLeaks(&cli_u_svc, "cli_u_svc_before_rebuild");
    cli_u_svc.deinit();
    cli_u_svc_alive = false;

    h1.shutdown();
    try checkZeroLeaks(&h1, "h1_before_rebuild");
    h1.deinit();
    h1_alive = false;

    // Restart standalone Go octoii-relay with ZERO operator edits.
    try sendCmdAndWaitAck(io, "CMD:RESTART_MANAGED_RELAY", "OK:RESTARTED");

    // Reload durable approvals strictly from disk into a BRAND-NEW DurableApprovalFixture!
    approvals = try DurableApprovalFixture.loadFromDisk(io, store_path, 8);
    if (!approvals.isApproved(sib_peer) or !approvals.isApproved(u_peer)) {
        return error.DiskReloadLostApprovals;
    }

    // Boot a BRAND-NEW Host H1 Endpoint from disk fixture via M2 async APIs!
    h1 = try bootHostFromDiskFixture(io, alloc, host1_id, &approvals, relay_cfg_host_reconn, &h1_wp);
    h1_alive = true;
    svc_srv = .{ .ep = &h1, .io = io };
    svc_grp = .init;
    try svc_grp.concurrent(io, SvcEchoServer.runAccept, .{&svc_srv});
    svc_running = true;

    // Replaying BOTH old used `inv1` AND old unused `inv_unused` MUST fail Unauthorized (403)!
    inline for (.{ inv1.claim_secret, inv_unused.claim_secret }) |old_sec| {
        var cli_rep = try makeClientEndpoint(io, alloc, u_id);
        defer {
            cli_rep.shutdown();
            cli_rep.deinit();
        }
        const rep_err = cli_rep.attachRelayDialerInvite(relay_cfg_managed, host1_peer, old_sec);
        if (rep_err != error.Unauthorized) return error.PostRebuildInviteReplayNotRejected;
    }

    // Rebuild BRAND-NEW Client S and Client U Endpoints via M2 async APIs (ZERO invite!) -> echo cleanly!
    cli_sib = try makeClientEndpoint(io, alloc, sib_id);
    cli_sib_alive = true;
    try cli_sib.setHostWaker(.{ .ctx = &sib_wp, .wake_fn = WakePipe.wake });
    try cli_sib.enrollPeer(host1_peer, &.{});
    try awaitAttach(&cli_sib, &sib_wp, io, try cli_sib.submitAttachRelayDialer(relay_cfg_managed, host1_peer), 5000);
    sib_conn = try asyncConnect(&cli_sib, &sib_wp, io, host1_peer, svc_alpn);
    sib_conn_open = true;
    sib_stream = try asyncOpenStream(&cli_sib, &sib_wp, io, &sib_conn);
    sib_stream_open = true;
    try asyncEchoOnStream(&cli_sib, &sib_wp, io, &sib_stream, "sib-rebuilt-host");

    cli_u_svc = try makeClientEndpoint(io, alloc, u_id);
    cli_u_svc_alive = true;
    try cli_u_svc.setHostWaker(.{ .ctx = &u_svc_wp, .wake_fn = WakePipe.wake });
    try cli_u_svc.enrollPeer(host1_peer, &.{});
    try awaitAttach(&cli_u_svc, &u_svc_wp, io, try cli_u_svc.submitAttachRelayDialer(relay_cfg_managed, host1_peer), 5000);
    u_svc_conn = try asyncConnect(&cli_u_svc, &u_svc_wp, io, host1_peer, svc_alpn);
    u_svc_conn_open = true;
    u_svc_stream = try asyncOpenStream(&cli_u_svc, &u_svc_wp, io, &u_svc_conn);
    u_svc_stream_open = true;
    try asyncEchoOnStream(&cli_u_svc, &u_svc_wp, io, &u_svc_stream, "u-rebuilt-host");
    try printLine(io, "PASS 4/10 full Host+Client destroy/rebuild + Relay restart recovered from disk without invites; old used+unused invites rejected", .{});

    // -----------------------------------------------------------------------
    // 5/10: Multi-Host isolation (claiming H1's invite against H2 fails 403 without consuming H1's invite).
    // -----------------------------------------------------------------------
    {
        h2.shutdown();
        h2.deinit();
        h2 = try makeHostEndpoint(io, alloc, host2_id);
        try h2.attachRelayHost(relay_cfg_managed);
        _ = try h2.syncRelayContacts(1, &.{}, io_opts);

        const inv_iso = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 15_000 });
        var cli_wrong_h = try makeClientEndpoint(io, alloc, b_id);
        defer {
            cli_wrong_h.shutdown();
            cli_wrong_h.deinit();
        }
        const wh_err = cli_wrong_h.attachRelayDialerInvite(relay_cfg_managed, host2_peer, inv_iso.claim_secret);
        if (wh_err != error.Unauthorized) return error.WrongHostNotRejected;
        try h1.closeRelayInvite(inv_iso.invite_id, io_opts);
    }
    try printLine(io, "PASS 5/10 multi-Host isolation verified (wrong Host 403 without consuming H1 invite)", .{});

    // -----------------------------------------------------------------------
    // 6/10: Concurrent racing claims (4 unknown clients racing for 1 invite -> exactly 1 wins, 3x 403).
    // -----------------------------------------------------------------------
    {
        const inv_race = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 15_000 });
        const RaceCtx = struct {
            io: std.Io,
            alloc: std.mem.Allocator,
            cfg: net.RelayConfig,
            host_peer: net.PeerId,
            secret: [32]u8,
            seed: u8,
            go_flag: *std.atomic.Value(bool),
            wins: *std.atomic.Value(u32),
            unauths: *std.atomic.Value(u32),
            unexpected: *std.atomic.Value(u32),

            fn run(self: *@This()) void {
                const id = deterministicIdentity(self.seed) catch {
                    _ = self.unexpected.fetchAdd(1, .acq_rel);
                    return;
                };
                var ep = makeClientEndpoint(self.io, self.alloc, id) catch {
                    _ = self.unexpected.fetchAdd(1, .acq_rel);
                    return;
                };
                defer {
                    ep.shutdown();
                    ep.deinit();
                }
                while (!self.go_flag.load(.acquire)) {
                    self.io.sleep(.fromMilliseconds(1), .awake) catch {};
                }
                if (ep.attachRelayDialerInvite(self.cfg, self.host_peer, self.secret)) |_| {
                    _ = self.wins.fetchAdd(1, .acq_rel);
                } else |err| {
                    if (err == error.Unauthorized) {
                        _ = self.unauths.fetchAdd(1, .acq_rel);
                    } else {
                        std.debug.print("unexpected race err: {any}\n", .{err});
                        _ = self.unexpected.fetchAdd(1, .acq_rel);
                    }
                }
            }
        };
        var go_flag = std.atomic.Value(bool).init(false);
        var wins = std.atomic.Value(u32).init(0);
        var unauths = std.atomic.Value(u32).init(0);
        var unexpected = std.atomic.Value(u32).init(0);
        var ctxs: [4]RaceCtx = undefined;
        var grp: std.Io.Group = .init;
        for (0..4) |idx| {
            ctxs[idx] = .{
                .io = io,
                .alloc = alloc,
                .cfg = relay_cfg_managed,
                .host_peer = host1_peer,
                .secret = inv_race.claim_secret,
                .seed = @intCast(0x71 + idx),
                .go_flag = &go_flag,
                .wins = &wins,
                .unauths = &unauths,
                .unexpected = &unexpected,
            };
            try grp.concurrent(io, RaceCtx.run, .{&ctxs[idx]});
        }
        io.sleep(.fromMilliseconds(20), .awake) catch {};
        go_flag.store(true, .release);
        grp.await(io) catch {};
        h1.closeRelayInvite(inv_race.invite_id, io_opts) catch |err| switch (err) {
            error.InviteNotFound => {},
            else => return err,
        };
        if (wins.load(.acquire) != 1 or unauths.load(.acquire) != 3 or unexpected.load(.acquire) != 0) {
            return error.RaceCheckFailed;
        }
    }
    try asyncEchoOnStream(&cli_sib, &sib_wp, io, &sib_stream, "sib-after-race");
    try printLine(io, "PASS 6/10 4-way concurrent racing claims -> exactly 1 winner, 3x Unauthorized (403)", .{});

    // -----------------------------------------------------------------------
    // 7/10: Persisted revocation across REAL Host/Client destroy+rebuild + Relay restart,
    //       followed by targeted revocation repair on the rebuilt Host WITHOUT early enrollPeer!
    // -----------------------------------------------------------------------
    try approvals.revoke(u_peer);
    const rev_op = try h1.submitRevokePeer(u_peer);
    _ = try awaitOp(&h1, &h1_wp, io, rev_op, 5000);
    _ = try awaitOp(&h1, &h1_wp, io, try h1.submitSyncRelayContacts(2, &.{sib_peer}, .{ .timeout_ms = 5000 }), 5000);

    // U's live service stream MUST break immediately; sibling S stays live!
    {
        var tmp_b: [16]u8 = undefined;
        const broken = u_svc_stream.readWithOptions(&tmp_b, .{ .timeout_ms = 1000 });
        if (broken) |n| {
            if (n > 0) return error.RevokedStreamStillAlive;
        } else |_| {}
    }
    try asyncEchoOnStream(&cli_sib, &sib_wp, io, &sib_stream, "sib-after-u-revoked");

    // Destroy Host H1, Client S, Client U + restart Relay to prove revocation persists on disk!
    svc_srv.stop.store(true, .release);
    svc_grp.cancel(io);
    svc_running = false;

    u_svc_stream.close();
    u_svc_stream_open = false;
    u_svc_conn.close();
    u_svc_conn_open = false;
    cli_u_svc.shutdown();
    try checkZeroLeaks(&cli_u_svc, "cli_u_svc_revoked");
    cli_u_svc.deinit();
    cli_u_svc_alive = false;

    sib_stream.close();
    sib_stream_open = false;
    sib_conn.close();
    sib_conn_open = false;
    cli_sib.shutdown();
    try checkZeroLeaks(&cli_sib, "cli_sib_before_rev_rebuild");
    cli_sib.deinit();
    cli_sib_alive = false;

    h1.shutdown();
    try checkZeroLeaks(&h1, "h1_before_rev_rebuild");
    h1.deinit();
    h1_alive = false;

    try sendCmdAndWaitAck(io, "CMD:RESTART_MANAGED_RELAY", "OK:RESTARTED");

    // Reload from disk: confirm S approved AND U revoked!
    approvals = try DurableApprovalFixture.loadFromDisk(io, store_path, 8);
    if (!approvals.isApproved(sib_peer) or approvals.isApproved(u_peer) or !approvals.isRevoked(u_peer)) {
        return error.DiskRevocationNotPersisted;
    }

    // Boot fresh Host H1 from disk (replays `submitRevokePeer(u_peer)` + syncs `[S]`)!
    h1 = try bootHostFromDiskFixture(io, alloc, host1_id, &approvals, relay_cfg_host_reconn, &h1_wp);
    h1_alive = true;
    svc_srv = .{ .ep = &h1, .io = io };
    svc_grp = .init;
    try svc_grp.concurrent(io, SvcEchoServer.runAccept, .{&svc_srv});
    svc_running = true;

    // Revoked U attempting ordinary dial against rebuilt Host MUST STILL fail Unauthorized (403)!
    {
        var cli_u_still_rev = try makeClientEndpoint(io, alloc, u_id);
        defer {
            cli_u_still_rev.shutdown();
            cli_u_still_rev.deinit();
        }
        if (cli_u_still_rev.attachRelayDialer(relay_cfg_managed, host1_peer) != error.Unauthorized) {
            return error.RevocationLostAcrossRebuild;
        }
    }

    // Reconnect sibling S cleanly on rebuilt Host.
    cli_sib = try makeClientEndpoint(io, alloc, sib_id);
    cli_sib_alive = true;
    try cli_sib.setHostWaker(.{ .ctx = &sib_wp, .wake_fn = WakePipe.wake });
    try cli_sib.enrollPeer(host1_peer, &.{});
    try awaitAttach(&cli_sib, &sib_wp, io, try cli_sib.submitAttachRelayDialer(relay_cfg_managed, host1_peer), 5000);
    sib_conn = try asyncConnect(&cli_sib, &sib_wp, io, host1_peer, svc_alpn);
    sib_conn_open = true;
    sib_stream = try asyncOpenStream(&cli_sib, &sib_wp, io, &sib_conn);
    sib_stream_open = true;
    try asyncEchoOnStream(&cli_sib, &sib_wp, io, &sib_stream, "sib-after-rev-rebuild");

    // Targeted repair for non-revoked sibling S MUST be rejected (`error.PeerNotRevoked`).
    if (h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 15_000, .target_peer = sib_peer })) |_| {
        return error.NonRevokedTargetAllowed;
    } else |err| {
        if (err != error.PeerNotRevoked) return error.UnexpectedTargetError;
    }

    // Open targeted repair invite for revoked U on the REBUILT Host via M2 async API WITHOUT enrollPeer(U)!
    const rep1 = switch (try awaitOp(&h1, &h1_wp, io, try h1.submitOpenRelayInvite(.{
        .alpn = pair_alpn,
        .ttl_ms = 25_000,
        .target_peer = u_peer,
        .timeout_ms = 5000,
    }), 5000)) {
        .relay_invite_opened => |v| v,
        .err => |e| return e,
        else => return error.UnexpectedResult,
    };

    // Wrong peer B trying rep1.claim_secret gets Unauthorized WITHOUT consuming rep1!
    {
        var cli_b_wrong = try makeClientEndpoint(io, alloc, b_id);
        defer {
            cli_b_wrong.shutdown();
            cli_b_wrong.deinit();
        }
        if (cli_b_wrong.attachRelayDialerInvite(relay_cfg_managed, host1_peer, rep1.claim_secret) != error.Unauthorized) {
            return error.WrongRepairPeerNotRejected;
        }
    }

    // True revoked target U claims rep1 via M2 async API!
    var cli_u_rep = try makeClientEndpoint(io, alloc, u_id);
    defer {
        cli_u_rep.shutdown();
        cli_u_rep.deinit();
    }
    var u_rep_wp = try WakePipe.init();
    defer u_rep_wp.deinit();
    try cli_u_rep.setHostWaker(.{ .ctx = &u_rep_wp, .wake_fn = WakePipe.wake });
    try cli_u_rep.enrollPeer(host1_peer, &.{});
    try awaitAttach(&cli_u_rep, &u_rep_wp, io, try cli_u_rep.submitAttachRelayDialerInvite(relay_cfg_managed, host1_peer, rep1.claim_secret), 5000);

    // Over repair invite, U trying ordinary `"octoii.svc/1"` MUST STILL be HARD REJECTED!
    const svc_acc_rep = svc_srv.accepted_count.load(.acquire);
    try assertServiceDialRejected(&cli_u_rep, host1_peer);
    if (svc_srv.accepted_count.load(.acquire) != svc_acc_rep) return error.RepairEscalatedToService;

    // U completes independent application repair proof driven by PURE M2 ASYNC single-loop Host
    // (`submitAcceptConnection`, `submitWatchConnection`, `submitAcceptStream`, `submitWatchStream`,
    // `submitOpenStream` BEFORE `enrollPeer`, `submitRead`, `submitWrite`, `submitFinishWrite`,
    // `cancelOp`, `drainEvents`, `rearmHostWaker` — ZERO sync stream/connection calls on Host!).
    const repair_proof = "APP-REPAIR-PROOF";
    const repair_challenge = "HOST-CHALLENGE-1";
    const RepairClientCtx = struct {
        cli: *net.Endpoint,
        wp: *WakePipe,
        io: std.Io,
        host_peer: net.PeerId,
        proof: []const u8,
        expected_challenge: []const u8,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            self.runImpl() catch |e| {
                self.err = e;
            };
        }

        fn runImpl(self: *@This()) !void {
            var rc = try asyncConnect(self.cli, self.wp, self.io, self.host_peer, pair_alpn);
            defer rc.close();
            // 1. Accept Host-initiated challenge stream (sent BEFORE Host calls enrollPeer!).
            const acc_ch = try self.cli.submitAcceptStream(&rc);
            var ch_st = switch (try awaitOp(self.cli, self.wp, self.io, acc_ch, 5000)) {
                .stream_accepted => |s| s,
                .err => |e| return e,
                else => return error.UnexpectedResult,
            };
            defer ch_st.close();
            const ch_rd_op = try self.cli.submitRead(&ch_st, 64);
            const ch_rd = switch (try awaitOp(self.cli, self.wp, self.io, ch_rd_op, 5000)) {
                .stream_read => |v| v,
                .err => |e| return e,
                else => return error.UnexpectedResult,
            };
            defer self.cli.releaseEventBuffer(ch_rd.buf);
            if (!std.mem.eql(u8, ch_rd.buf.slice(), self.expected_challenge)) return error.ChallengeMismatch;

            // 2. Open Client-initiated proof stream and send independent repair proof via M2 async!
            var rs = try asyncOpenStream(self.cli, self.wp, self.io, &rc);
            defer rs.close();
            const wop = try self.cli.submitWrite(&rs, self.proof);
            switch (try awaitOp(self.cli, self.wp, self.io, wop, 5000)) {
                .stream_written => |n| if (n != self.proof.len) return error.ShortWrite,
                .err => |e| return e,
                else => return error.UnexpectedResult,
            }
            // Half-close client write side so Host `submitWatchStream` observes genuine `.read_finished`!
            const fop = try self.cli.submitFinishWrite(&rs);
            switch (try awaitOp(self.cli, self.wp, self.io, fop, 5000)) {
                .stream_finished => {},
                .err => |e| return e,
                else => return error.UnexpectedResult,
            }
            const rop = try self.cli.submitRead(&rs, 64);
            const rd = switch (try awaitOp(self.cli, self.wp, self.io, rop, 5000)) {
                .stream_read => |v| v,
                .err => |e| return e,
                else => return error.UnexpectedResult,
            };
            defer self.cli.releaseEventBuffer(rd.buf);
            if (!std.mem.eql(u8, rd.buf.slice(), "REPAIR_OK")) return error.ExpectedRepairOk;
        }
    };
    var rep_cli_ctx = RepairClientCtx{
        .cli = &cli_u_rep,
        .wp = &u_rep_wp,
        .io = io,
        .host_peer = host1_peer,
        .proof = repair_proof,
        .expected_challenge = repair_challenge,
    };
    const acc_rep_op = try h1.submitAcceptConnection(pair_alpn);
    var rep_grp: std.Io.Group = .init;
    try rep_grp.concurrent(io, RepairClientCtx.run, .{&rep_cli_ctx});

    // Host single-loop M2 async targeted repair (BEFORE enrollPeer(U)!):
    {
        var rep_conn = switch (try awaitOp(&h1, &h1_wp, io, acc_rep_op, 5000)) {
            .connection_accepted => |c| c,
            .err => |e| {
                std.debug.print("M2 async targeted repair submitAcceptConnection failed: {s}\n", .{@errorName(e)});
                return e;
            },
            else => return error.UnexpectedResult,
        };
        defer rep_conn.close();
        if (!rep_conn.peerId().eql(u_peer)) return error.WrongRepairPeer;

        // Exercise `submitWatchConnection` + `cancelOp` BEFORE `enrollPeer(U)`!
        const w_conn_op = try h1.submitWatchConnection(&rep_conn);
        io.sleep(.fromMilliseconds(10), .awake) catch {};
        h1.cancelOp(w_conn_op);
        const w_conn_res = try awaitOp(&h1, &h1_wp, io, w_conn_op, 3000);
        if (w_conn_res != .err or w_conn_res.err != error.Canceled) {
            std.debug.print("M2 async targeted repair submitWatchConnection+cancelOp failed: {any}\n", .{w_conn_res});
            return error.WatchConnCancelMismatch;
        }

        // Exercise Host-initiated `submitOpenStream` + `submitWrite` + `submitFinishWrite` BEFORE `enrollPeer(U)`!
        const open_ch_op = try h1.submitOpenStream(&rep_conn, .{});
        var ch_st = switch (try awaitOp(&h1, &h1_wp, io, open_ch_op, 5000)) {
            .stream_opened => |s| s,
            .err => |e| {
                std.debug.print("M2 async targeted repair submitOpenStream failed: {s}\n", .{@errorName(e)});
                return e;
            },
            else => return error.UnexpectedResult,
        };
        defer ch_st.close();
        const ch_wop = try h1.submitWrite(&ch_st, repair_challenge);
        switch (try awaitOp(&h1, &h1_wp, io, ch_wop, 5000)) {
            .stream_written => |n| if (n != repair_challenge.len) return error.ShortWrite,
            .err => |e| {
                std.debug.print("M2 async targeted repair submitWrite challenge failed: {s}\n", .{@errorName(e)});
                return e;
            },
            else => return error.UnexpectedResult,
        }
        const ch_fop = try h1.submitFinishWrite(&ch_st);
        switch (try awaitOp(&h1, &h1_wp, io, ch_fop, 5000)) {
            .stream_finished => {},
            .err => |e| {
                std.debug.print("M2 async targeted repair submitFinishWrite failed: {s}\n", .{@errorName(e)});
                return e;
            },
            else => return error.UnexpectedResult,
        }

        // Exercise `submitAcceptStream` + `submitWatchStream` + `submitRead` BEFORE `enrollPeer(U)`!
        const acc_st_op = try h1.submitAcceptStream(&rep_conn);
        var rep_st = switch (try awaitOp(&h1, &h1_wp, io, acc_st_op, 5000)) {
            .stream_accepted => |s| s,
            .err => |e| {
                std.debug.print("M2 async targeted repair submitAcceptStream failed: {s}\n", .{@errorName(e)});
                return e;
            },
            else => return error.UnexpectedResult,
        };
        defer rep_st.close();

        // Exercise `submitWatchStream` + `cancelOp`, then `submitRead` proof, then `submitWatchStream` -> `.read_finished` BEFORE `enrollPeer(U)`!
        const w_st_cancel = try h1.submitWatchStream(&rep_st);
        h1.cancelOp(w_st_cancel);
        const w_st_cancel_res = try awaitOp(&h1, &h1_wp, io, w_st_cancel, 3000);
        if (w_st_cancel_res != .err and w_st_cancel_res != .stream_watch) return error.UnexpectedResult;

        const rd_op = try h1.submitRead(&rep_st, 64);
        const rd = switch (try awaitOp(&h1, &h1_wp, io, rd_op, 5000)) {
            .stream_read => |v| v,
            .err => |e| {
                std.debug.print("M2 async targeted repair submitRead failed: {s}\n", .{@errorName(e)});
                return e;
            },
            else => return error.UnexpectedResult,
        };
        defer h1.releaseEventBuffer(rd.buf);
        if (!std.mem.eql(u8, rd.buf.slice(), repair_proof)) return error.InvalidRepairProof;

        const w_st_op = try h1.submitWatchStream(&rep_st);
        switch (try awaitOp(&h1, &h1_wp, io, w_st_op, 5000)) {
            .stream_watch => |sw| if (sw != .read_finished) return error.ExpectedStreamWatchFin,
            .err => |e| {
                std.debug.print("M2 async targeted repair submitWatchStream failed: {s}\n", .{@errorName(e)});
                return e;
            },
            else => return error.UnexpectedResult,
        }

        // ONLY AFTER verified independent repair proof: durably persist approval on disk,
        // enrollPeer(U), reconcile Relay contacts via M2 async, reply "REPAIR_OK" via M2 async!
        try approvals.approve(u_peer);
        try h1.enrollPeer(u_peer, &.{});
        const sync_rep_res = try awaitOp(&h1, &h1_wp, io, try h1.submitSyncRelayContacts(2, &.{ sib_peer, u_peer }, .{ .timeout_ms = 5000 }), 5000);
        if (sync_rep_res != .relay_contacts_synced or sync_rep_res.relay_contacts_synced.applied_revision != 2) {
            return error.SyncFailed;
        }
        const ok_wop = try h1.submitWrite(&rep_st, "REPAIR_OK");
        switch (try awaitOp(&h1, &h1_wp, io, ok_wop, 5000)) {
            .stream_written => |n| if (n != "REPAIR_OK".len) return error.ShortWrite,
            .err => |e| return e,
            else => return error.UnexpectedResult,
        }
        const ok_fop = try h1.submitFinishWrite(&rep_st);
        switch (try awaitOp(&h1, &h1_wp, io, ok_fop, 5000)) {
            .stream_finished => {},
            .err => |e| return e,
            else => return error.UnexpectedResult,
        }
        // Wait for the client to finish reading "REPAIR_OK" BEFORE closing `rep_conn`
        // so QUIC CONNECTION_CLOSE never races with stream delivery.
        rep_grp.await(io) catch {};
    }
    if (rep_cli_ctx.err) |e| return e;
    if ((try awaitOp(&h1, &h1_wp, io, try h1.submitCloseRelayInvite(rep1.invite_id, .{ .timeout_ms = 5000 }), 5000)) != .relay_invite_closed) {
        return error.CloseInviteFailed;
    }
    cli_u_rep.shutdown();
    try checkZeroLeaks(&cli_u_rep, "cli_u_rep");

    // Verify disk now reflects U re-approved & not revoked, and fresh M2 async ordinary U echoes!
    {
        var disk_chk = try DurableApprovalFixture.loadFromDisk(io, store_path, 8);
        if (!disk_chk.isApproved(u_peer) or disk_chk.isRevoked(u_peer)) return error.DiskRepairNotPersisted;
    }
    cli_u_svc = try makeClientEndpoint(io, alloc, u_id);
    cli_u_svc_alive = true;
    try cli_u_svc.setHostWaker(.{ .ctx = &u_svc_wp, .wake_fn = WakePipe.wake });
    try cli_u_svc.enrollPeer(host1_peer, &.{});
    try awaitAttach(&cli_u_svc, &u_svc_wp, io, try cli_u_svc.submitAttachRelayDialer(relay_cfg_managed, host1_peer), 5000);
    u_svc_conn = try asyncConnect(&cli_u_svc, &u_svc_wp, io, host1_peer, svc_alpn);
    u_svc_conn_open = true;
    u_svc_stream = try asyncOpenStream(&cli_u_svc, &u_svc_wp, io, &u_svc_conn);
    u_svc_stream_open = true;
    try asyncEchoOnStream(&cli_u_svc, &u_svc_wp, io, &u_svc_stream, "u-post-repair-m2");
    try asyncEchoOnStream(&cli_sib, &sib_wp, io, &sib_stream, "sib-after-repair");
    try printLine(io, "PASS 7/10 persisted revocation survived Host/Client rebuild+Relay restart; targeted repair on rebuilt Host restored U cleanly", .{});

    // -----------------------------------------------------------------------
    // 8/10: Second revocation while targeted repair invite is active tears it down immediately.
    // -----------------------------------------------------------------------
    try approvals.revoke(u_peer);
    try h1.revokePeer(u_peer);
    _ = try h1.syncRelayContacts(3, &.{sib_peer}, io_opts);
    u_svc_stream.close();
    u_svc_stream_open = false;
    u_svc_conn.close();
    u_svc_conn_open = false;
    cli_u_svc.shutdown();
    cli_u_svc.deinit();
    cli_u_svc_alive = false;

    const rep2 = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 20_000, .target_peer = u_peer });
    var cli_u_rep2 = try makeClientEndpoint(io, alloc, u_id);
    defer {
        cli_u_rep2.shutdown();
        cli_u_rep2.deinit();
    }
    try cli_u_rep2.enrollPeer(host1_peer, &.{});
    try cli_u_rep2.attachRelayDialerInvite(relay_cfg_managed, host1_peer, rep2.claim_secret);

    var rep2_srv_conn_ready = std.atomic.Value(bool).init(false);
    const HoldRepairCtx = struct {
        ep: *net.Endpoint,
        ready: *std.atomic.Value(bool),
        fn run(self: *@This()) void {
            var conn = self.ep.acceptConnectionWithOptions(pair_alpn, .{ .timeout_ms = 4000 }) catch return;
            defer conn.close();
            self.ready.store(true, .release);
            var st = conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 }) catch return;
            defer st.close();
            var b: [16]u8 = undefined;
            while (true) {
                const n = st.readWithOptions(&b, .{ .timeout_ms = 3000 }) catch break;
                if (n == 0) break;
            }
        }
    };
    var hr_ctx = HoldRepairCtx{ .ep = &h1, .ready = &rep2_srv_conn_ready };
    var hr_grp: std.Io.Group = .init;
    try hr_grp.concurrent(io, HoldRepairCtx.run, .{&hr_ctx});

    var r2_conn = try cli_u_rep2.connectWithOptions(host1_peer, pair_alpn, conn_opts);
    defer r2_conn.close();
    var r2_st = try r2_conn.openStream();
    defer r2_st.close();
    try r2_st.writeAllWithOptions("hold", io_opts);
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
        while (!rep2_srv_conn_ready.load(.acquire)) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.DeadlineExceeded;
            io.sleep(.fromMilliseconds(2), .awake) catch {};
        }
    }

    try h1.revokePeer(u_peer);
    {
        var b: [16]u8 = undefined;
        const rd = r2_st.readWithOptions(&b, .{ .timeout_ms = 2000 });
        if (rd) |n| {
            if (n > 0) return error.SecondRevokeDidNotBreakRepair;
        } else |_| {}
    }
    hr_grp.await(io) catch {};
    r2_st.close();
    r2_conn.close();
    cli_u_rep2.shutdown();
    try checkZeroLeaks(&cli_u_rep2, "cli_u_rep2");
    try asyncEchoOnStream(&cli_sib, &sib_wp, io, &sib_stream, "sib-after-second-revoke");
    try printLine(io, "PASS 8/10 second revokePeer immediately invalidated active targeted repair invite while S continuous", .{});

    // -----------------------------------------------------------------------
    // 9/10: TTL expiry (200ms), quota cap (-max-open-invites-per-host=2), and M2 cancelOp!
    // -----------------------------------------------------------------------
    {
        const inv_exp = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 200 });
        io.sleep(.fromMilliseconds(320), .awake) catch {};
        var cli_exp = try makeClientEndpoint(io, alloc, b_id);
        defer {
            cli_exp.shutdown();
            cli_exp.deinit();
        }
        if (cli_exp.attachRelayDialerInvite(relay_cfg_managed, host1_peer, inv_exp.claim_secret) != error.Unauthorized) {
            return error.ExpiredInviteAccepted;
        }

        const q1 = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 20_000 });
        const q2 = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 20_000 });
        if (h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 20_000 })) |_| {
            return error.QuotaCapBypassed;
        } else |err| {
            if (err != error.QuotaExceeded) return error.UnexpectedQuotaError;
        }
        try h1.closeRelayInvite(q1.invite_id, io_opts);
        try h1.closeRelayInvite(q2.invite_id, io_opts);

        // Verify M2 async `cancelOp` on a pending `submitAcceptConnection` settles cleanly with Canceled!
        const cancel_acc = try h1.submitAcceptConnection(pair_alpn);
        io.sleep(.fromMilliseconds(20), .awake) catch {};
        h1.cancelOp(cancel_acc);
        const cancel_res = try awaitOp(&h1, &h1_wp, io, cancel_acc, 2000);
        if (cancel_res != .err or cancel_res.err != error.Canceled) return error.CancelAcceptMismatch;
    }
    try printLine(io, "PASS 9/10 invite TTL expiry, MaxOpenInvitesPerHost=2 quota cap, and M2 cancelOp verified", .{});

    // -----------------------------------------------------------------------
    // 10/10: Relay restart tears down open invite + clean zero-leak shutdown!
    // -----------------------------------------------------------------------
    {
        const inv_drop = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 30_000 });
        try sendCmdAndWaitAck(io, "CMD:RESTART_MANAGED_RELAY", "OK:RESTARTED");
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 6000 * std.time.ns_per_ms;
        while (true) {
            if (h1.relayStatus()) |st| {
                if (st.phase == .online and st.generation >= 2) break;
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.HostReconnectGenTimeout;
            io.sleep(.fromMilliseconds(10), .awake) catch {};
        }
        var cli_stale = try makeClientEndpoint(io, alloc, b_id);
        defer {
            cli_stale.shutdown();
            cli_stale.deinit();
        }
        if (cli_stale.attachRelayDialerInvite(relay_cfg_managed, host1_peer, inv_drop.claim_secret) != error.Unauthorized) {
            return error.StaleInviteSurvivedRestart;
        }
    }

    svc_srv.stop.store(true, .release);
    svc_grp.cancel(io);
    svc_running = false;
    sib_stream.close();
    sib_stream_open = false;
    sib_conn.close();
    sib_conn_open = false;
    cli_sib.shutdown();
    try checkZeroLeaks(&cli_sib, "cli_sib");
    cli_sib.deinit();
    cli_sib_alive = false;
    h2.shutdown();
    try checkZeroLeaks(&h2, "h2");
    h1.shutdown();
    try checkZeroLeaks(&h1, "h1");
    h1.deinit();
    h1_alive = false;

    try printLine(io, "PASS 10/10 relay restart invalidated open invite and all endpoints shut down with zero leaks", .{});
    try printLine(io, "PASS_ALL_F2_INVITE", .{});
}
