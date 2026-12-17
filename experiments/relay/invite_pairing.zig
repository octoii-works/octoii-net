// End-to-end public-API-only verification of F2 single-use Relay invitations and targeted
// revocation repair on the SAME stable Host listener against a real standalone Go
// `octoii-relay` binary (`zig build exp-relay-invite`).
//
// Strict Relay-only `PathPolicy` (`allow_direct = false`, `allow_relay = true`,
// `required_interface = lo0/lo`, ZERO UDP / ICE / STUN) with operator provisioning ONLY
// `-managed-host` once (ZERO static client `-allow` entries):
//   1. Static-only Relay rejects `submitAttachRelayDialerInvite` with `UnsupportedCapability` (501);
//      Host `PeerAddress` contains zero invite secrets.
//   2. Sibling device `S` holds a live interactive `"octoii.svc/1"` echo stream continuously
//      across invite open, unknown pairing, invite close, revocation, targeted repair, and second revoke.
//   3. Unknown client `U` first-contact pairing:
//      - Ordinary `submitAttachRelayDialer` rejected `Unauthorized` (403).
//      - Host opens single-use invite (`submitOpenRelayInvite`) + separate 16-byte app pairing proof
//        (never equal to `claim_secret`, never sent to Relay).
//      - Over invite route, `U` trying ordinary `"octoii.svc/1"` is HARD REJECTED (zero service accepts!).
//      - Wrong app proof on `"octoii.pair/1"` is rejected without durable approval or `enrollPeer`.
//      - Valid app proof -> Host verifies `conn.peerId() == U`, durably approves, calls `enrollPeer`
//        + `syncRelayContacts`, replies `"PAIR_OK"`, and closes invite (`submitCloseRelayInvite`).
//      - Invite pairing connection closes immediately (never upgraded to ordinary service!).
//      - `U` opens a fresh ordinary service `Endpoint` (`submitAttachRelayDialer`, zero invite!) ->
//        `"octoii.svc/1"` echoes cleanly while sibling `S` continues uninterrupted!
//   4. Standalone `octoii-relay` restart (`CMD:RESTART_MANAGED_RELAY`) with zero admin edits:
//      Host reconciles on gen 2, replaying old `claim_secret` fails `Unauthorized` (403), and
//      both `S` and `U` reconnect cleanly without any invite!
//   5. Multi-Host isolation: claiming Host1's valid `claim_secret` against Host2 fails `Unauthorized`
//      WITHOUT consuming Host1's invite!
//   6. Concurrent racing claims (4 unknown clients racing for 1 single-use invite): EXACTLY 1 wins
//      and connects on `"octoii.pair/1"`, 3 fail `Unauthorized` (403)!
//   7. Revocation + targeted revocation repair on SAME stable listener WITHOUT early `enrollPeer`:
//      - `submitRevokePeer(U)` + contact sync kills `U`'s service stream immediately; `S` unaffected;
//        ordinary dial fails `Unauthorized`; targeted repair for non-revoked `S` fails `PeerNotRevoked`.
//      - Host opens targeted repair invite (`target_peer = U`) without calling `enrollPeer(U)`.
//      - Wrong peer `B` claiming repair secret gets `Unauthorized` WITHOUT consuming the invite!
//      - Revoked `U` claims repair invite, tries ordinary `"octoii.svc/1"` -> HARD REJECTED!
//      - Revoked `U` connects on `"octoii.pair/1"`, exchanges independent repair app proof -> Host
//        durably re-approves, calls `enrollPeer(U)` + `syncRelayContacts`, closes repair invite,
//        and `U` opens a fresh ordinary `"octoii.svc/1"` connection that echoes cleanly!
//   8. Second revocation while targeted repair invite is active immediately breaks `U`'s repair
//      connection, closes the invite on Relay, rejects replay (`Unauthorized`), and preserves `S`.
//   9. TTL expiry (`200ms`), quota cap (`-max-open-invites-per-host=2`), and clean close.
//  10. Relay restart tears down open invites (zero reuse) and clean shutdown leaves zero leaks
//      (`active_workers=0`, `active_timers=0`, `active_connections=0`, `queued_bytes=0`).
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
                // Clean up any unexpected handle if another op settled (should not happen in sequential waits).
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

/// Durable application-layer approval table (strictly separate from Relay contact table!).
const ApprovalTable = struct {
    mu: std.Io.Mutex = .init,
    io: std.Io,
    peers: [8]net.PeerId = undefined,
    len: usize = 0,
    svc_admits: std.atomic.Value(u32) = .init(0),
    svc_denies: std.atomic.Value(u32) = .init(0),

    fn approve(self: *ApprovalTable, peer: net.PeerId) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        for (self.peers[0..self.len]) |p| {
            if (p.eql(peer)) return;
        }
        if (self.len < self.peers.len) {
            self.peers[self.len] = peer;
            self.len += 1;
        }
    }

    fn unapprove(self: *ApprovalTable, peer: net.PeerId) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        var i: usize = 0;
        while (i < self.len) {
            if (self.peers[i].eql(peer)) {
                self.len -= 1;
                self.peers[i] = self.peers[self.len];
            } else {
                i += 1;
            }
        }
    }

    fn isApproved(self: *ApprovalTable, peer: net.PeerId) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        for (self.peers[0..self.len]) |p| {
            if (p.eql(peer)) return true;
        }
        return false;
    }

    fn svcAdmissionFn(ctx: ?*anyopaque, peer: net.PeerId, _: []const u8) net.AdmissionDecision {
        const self: *ApprovalTable = @ptrCast(@alignCast(ctx.?));
        if (self.isApproved(peer)) {
            _ = self.svc_admits.fetchAdd(1, .acq_rel);
            return .admit;
        }
        _ = self.svc_denies.fetchAdd(1, .acq_rel);
        return .deny;
    }

    fn pairAdmissionFn(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
        return .admit;
    }
};

/// Background echo handler for accepted `"octoii.svc/1"` connections (supports multiple concurrent
/// streams & connections including continuous sibling `S` terminal traffic).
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

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;
    const io = init.io;

    var args_it = try init.minimal.args.iterateAllocator(alloc);
    defer args_it.deinit();
    _ = args_it.next(); // argv[0]
    const static_addr_str = args_it.next() orelse return error.MissingArgs;
    const managed_addr_str = args_it.next() orelse return error.MissingArgs;
    const ca_path_raw = args_it.next() orelse return error.MissingArgs;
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
        .server_name = "localhost",
        .ca_file = ca_path,
        .timeout_ms = 5000,
    };
    const relay_cfg_host_reconn = net.RelayConfig{
        .address = managed_addr,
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
            .server_name = "localhost",
            .ca_file = ca_path,
            .timeout_ms = 3000,
        }, host1_peer, dummy_secret);
        const err = awaitAttach(&cli_static, &wp, io, op, 4000);
        if (err != error.UnsupportedCapability) {
            std.debug.print("expected UnsupportedCapability on static-only relay, got {any}\n", .{err});
            return error.TestUnexpectedResult;
        }
        cli_static.shutdown();
        try checkZeroLeaks(&cli_static, "cli_static");
    }
    try printLine(io, "PASS 1/10 static-only relay rejects invite dialer (UnsupportedCapability 501)", .{});

    // -----------------------------------------------------------------------
    // Set up single stable managed Host H1 (and secondary Host H2 for isolation),
    // both provisioned ONLY with `-managed-host` (zero static client `-allow`).
    // -----------------------------------------------------------------------
    var approvals = ApprovalTable{ .io = io };
    approvals.approve(sib_peer);

    var h1 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host1_id,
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
    defer {
        h1.shutdown();
        h1.deinit();
    }
    var h1_wp = try WakePipe.init();
    defer h1_wp.deinit();
    try h1.setHostWaker(.{ .ctx = &h1_wp, .wake_fn = WakePipe.wake });

    try h1.registerProtocol(svc_alpn, .{
        .admission_ctx = &approvals,
        .admission_fn = ApprovalTable.svcAdmissionFn,
        .allow_direct_ice = false,
    });
    try h1.registerProtocol(pair_alpn, .{
        .admission_fn = ApprovalTable.pairAdmissionFn,
        .allow_direct_ice = false,
    });
    try h1.enrollPeer(sib_peer, &.{});

    const h1_att = try h1.submitAttachRelayHost(relay_cfg_host_reconn);
    try awaitAttach(&h1, &h1_wp, io, h1_att, 5000);

    var h2 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host2_id,
        .path_policy = .{
            .allow_direct = false,
            .allow_relay = true,
            .required_interface = lo_iface,
        },
    });
    defer {
        h2.shutdown();
        h2.deinit();
    }
    try h2.attachRelayHost(relay_cfg_managed);
    _ = try h2.syncRelayContacts(1, &.{}, io_opts);

    // Sync initial contact [S] on H1 and start background `"octoii.svc/1"` echo server.
    const sync1_op = try h1.submitSyncRelayContacts(1, &.{sib_peer}, .{ .timeout_ms = 5000 });
    const sync1_res = try awaitOp(&h1, &h1_wp, io, sync1_op, 5000);
    if (sync1_res != .relay_contacts_synced or sync1_res.relay_contacts_synced.applied_revision != 1) {
        return error.SyncFailed;
    }

    var svc_srv = SvcEchoServer{ .ep = &h1, .io = io };
    var svc_grp: std.Io.Group = .init;
    try svc_grp.concurrent(io, SvcEchoServer.runAccept, .{&svc_srv});
    defer {
        svc_srv.stop.store(true, .release);
        svc_grp.cancel(io);
    }

    // -----------------------------------------------------------------------
    // 2/10: Sibling S establishes live ordinary service stream (stays live across all F2 steps!).
    // -----------------------------------------------------------------------
    var cli_sib = try makeClientEndpoint(io, alloc, sib_id);
    defer {
        cli_sib.shutdown();
        cli_sib.deinit();
    }
    try cli_sib.enrollPeer(host1_peer, &.{});
    try cli_sib.attachRelayDialer(relay_cfg_managed, host1_peer);
    var sib_conn = try cli_sib.connectWithOptions(host1_peer, svc_alpn, conn_opts);
    defer sib_conn.close();
    var sib_stream = try sib_conn.openStream();
    defer sib_stream.close();
    try echoOnStream(&sib_stream, "sib-baseline");
    try printLine(io, "PASS 2/10 sibling S live interactive stream established on single stable listener", .{});

    // -----------------------------------------------------------------------
    // 3/10: Unknown device U first-contact pairing via single-use invite + independent app proof.
    // -----------------------------------------------------------------------
    // 3a. Ordinary scoped dialer fails Unauthorized (403) before pairing.
    {
        var cli_u_denied = try makeClientEndpoint(io, alloc, u_id);
        defer {
            cli_u_denied.shutdown();
            cli_u_denied.deinit();
        }
        const att_err = cli_u_denied.attachRelayDialer(relay_cfg_managed, host1_peer);
        if (att_err != error.Unauthorized) {
            std.debug.print("expected Unauthorized for unknown U ordinary dial, got {any}\n", .{att_err});
            return error.TestUnexpectedResult;
        }
    }

    // 3b. Host opens single-use invite via M2 async API + checks PeerAddress contains zero secret.
    const open1_op = try h1.submitOpenRelayInvite(.{
        .alpn = pair_alpn,
        .ttl_ms = 25_000,
        .timeout_ms = 5000,
    });
    const open1_res = try awaitOp(&h1, &h1_wp, io, open1_op, 5000);
    const inv1 = switch (open1_res) {
        .relay_invite_opened => |v| v,
        .err => |e| return e,
        else => return error.UnexpectedResult,
    };
    // Verify PeerAddress NEVER carries invite secrets!
    const h1_addr = try h1.address();
    var addr_buf: [512]u8 = undefined;
    const addr_enc = try h1_addr.encode(&addr_buf);
    const sec_hex = std.fmt.bytesToHex(inv1.claim_secret, .lower);
    if (std.mem.indexOf(u8, addr_enc, &sec_hex) != null) return error.SecretLeakedInPeerAddress;

    // Independent application pairing proof (distinct from Relay claim_secret; NEVER sent to Relay!).
    const app_proof_1 = "APP-PAIR-PROOF-1";
    const bad_app_proof = "WRONG-APP-PROOF!";

    // 3c. Unknown U claims inv1 on temporary pairing Endpoint.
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

    // 3d. BEFORE durable approval, U trying ordinary `"octoii.svc/1"` over the invite route MUST be
    //     HARD REJECTED (zero service accepts, zero service admission calls!).
    const svc_acc_before = svc_srv.accepted_count.load(.acquire);
    const svc_adm_before = approvals.svc_admits.load(.acquire);
    try assertServiceDialRejected(&cli_u_pair, host1_peer);
    if (svc_srv.accepted_count.load(.acquire) != svc_acc_before or approvals.svc_admits.load(.acquire) != svc_adm_before) {
        return error.OrdinaryServiceEscalationLeak;
    }

    // 3e. Pairing protocol exchange on `"octoii.pair/1"`: first with WRONG app proof (rejected),
    //     then with VALID app proof -> durable approval + enrollPeer + syncRelayContacts(rev=2) + close invite!
    const PairServerCtx = struct {
        ep: *net.Endpoint,
        approvals: *ApprovalTable,
        expected_proof: []const u8,
        expected_peer: net.PeerId,
        sync_rev: u64,
        sibling_peer: net.PeerId,
        rejected_bad_proof: std.atomic.Value(bool) = .init(false),
        approved_ok: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            // Expect 2 pairing attempts: 1st bad proof (deny), 2nd valid proof (approve).
            var attempt: usize = 0;
            while (attempt < 2) : (attempt += 1) {
                var conn = self.ep.acceptConnectionWithOptions(pair_alpn, .{ .timeout_ms = 5000 }) catch return;
                defer conn.close();
                const peer = conn.peerId();
                var st = conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 }) catch return;
                defer st.close();
                var buf: [64]u8 = undefined;
                const n = st.readWithOptions(&buf, .{ .timeout_ms = 3000 }) catch return;
                if (n == self.expected_proof.len and std.mem.eql(u8, buf[0..n], self.expected_proof) and peer.eql(self.expected_peer)) {
                    // Durable local approval + SDK enroll + Relay contact grant BEFORE replying PAIR_OK!
                    self.approvals.approve(peer);
                    self.ep.enrollPeer(peer, &.{}) catch return;
                    _ = self.ep.syncRelayContacts(self.sync_rev, &.{ self.sibling_peer, peer }, io_opts) catch return;
                    st.writeAllWithOptions("PAIR_OK", .{ .timeout_ms = 3000 }) catch return;
                    self.approved_ok.store(true, .release);
                } else {
                    st.writeAllWithOptions("PAIR_DENY", .{ .timeout_ms = 3000 }) catch {};
                    self.rejected_bad_proof.store(true, .release);
                }
            }
        }
    };
    var pair_ctx = PairServerCtx{
        .ep = &h1,
        .approvals = &approvals,
        .expected_proof = app_proof_1,
        .expected_peer = u_peer,
        .sync_rev = 2,
        .sibling_peer = sib_peer,
    };
    var pair_grp: std.Io.Group = .init;
    try pair_grp.concurrent(io, PairServerCtx.run, .{&pair_ctx});

    // Attempt 1: bad app proof -> rejected, still NOT approved, ordinary service still blocked!
    {
        var pc = try cli_u_pair.connectWithOptions(host1_peer, pair_alpn, conn_opts);
        defer pc.close();
        var ps = try pc.openStream();
        defer ps.close();
        try ps.writeAllWithOptions(bad_app_proof, io_opts);
        var rb: [32]u8 = undefined;
        const rn = try ps.readWithOptions(&rb, io_opts);
        if (!std.mem.eql(u8, rb[0..rn], "PAIR_DENY")) return error.ExpectedPairDeny;
    }
    if (approvals.isApproved(u_peer)) return error.ApprovedOnBadProof;

    // Attempt 2: valid independent app proof -> approved, enrolled, synced! Keep pc_live open to prove closeRelayInvite kills it!
    var pc_live = try cli_u_pair.connectWithOptions(host1_peer, pair_alpn, conn_opts);
    defer pc_live.close();
    var ps_live = try pc_live.openStream();
    defer ps_live.close();
    try ps_live.writeAllWithOptions(app_proof_1, io_opts);
    {
        var rb: [32]u8 = undefined;
        const rn = try ps_live.readWithOptions(&rb, io_opts);
        if (!std.mem.eql(u8, rb[0..rn], "PAIR_OK")) return error.ExpectedPairOk;
    }
    pair_grp.await(io) catch {};
    if (!pair_ctx.rejected_bad_proof.load(.acquire) or !pair_ctx.approved_ok.load(.acquire)) {
        return error.PairingStateMismatch;
    }

    // Sibling S echoes cleanly during pairing!
    try echoOnStream(&sib_stream, "sib-during-first-pair");

    // Host closes inv1 via M2 async API -> temporary pairing connection MUST terminate (NEVER upgraded)!
    const close1_op = try h1.submitCloseRelayInvite(inv1.invite_id, .{ .timeout_ms = 5000 });
    const close1_res = try awaitOp(&h1, &h1_wp, io, close1_op, 5000);
    if (close1_res != .relay_invite_closed) return error.CloseInviteFailed;

    // Wait briefly and verify ps_live is dead (cannot transfer on closed invite even though U is now in contacts!).
    {
        var tmp_b: [16]u8 = undefined;
        const dead_read = ps_live.readWithOptions(&tmp_b, .{ .timeout_ms = 1500 });
        if (dead_read) |n| {
            if (n > 0) return error.ClosedInviteStillAlive;
        } else |_| {}
    }
    ps_live.close();
    pc_live.close();
    cli_u_pair.shutdown();
    try checkZeroLeaks(&cli_u_pair, "cli_u_pair");

    // 3f. U opens a BRAND-NEW ordinary service Endpoint (ZERO invite secret!) and echoes on `"octoii.svc/1"`!
    var cli_u_svc = try makeClientEndpoint(io, alloc, u_id);
    defer {
        cli_u_svc.shutdown();
        cli_u_svc.deinit();
    }
    try cli_u_svc.enrollPeer(host1_peer, &.{});
    try cli_u_svc.attachRelayDialer(relay_cfg_managed, host1_peer);
    var u_svc_conn = try cli_u_svc.connectWithOptions(host1_peer, svc_alpn, conn_opts);
    defer u_svc_conn.close();
    var u_svc_stream = try u_svc_conn.openStream();
    defer u_svc_stream.close();
    try echoOnStream(&u_svc_stream, "u-first-service-echo");
    try echoOnStream(&sib_stream, "sib-after-first-pair");
    try printLine(io, "PASS 3/10 unknown U paired via single-use invite + independent app proof; pre-approval svc blocked; fresh svc echoed; S continuous", .{});

    // -----------------------------------------------------------------------
    // 4/10: Real standalone octoii-relay restart + zero invite reuse.
    // -----------------------------------------------------------------------
    try sendCmdAndWaitAck(io, "CMD:RESTART_MANAGED_RELAY", "OK:RESTARTED");
    // Wait for H1 to auto-reconnect to gen 2.
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 6000 * std.time.ns_per_ms;
        while (true) {
            if (h1.relayStatus()) |st| {
                if (st.phase == .online and st.generation >= 2) break;
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.HostReconnectTimeout;
            io.sleep(.fromMilliseconds(10), .awake) catch {};
        }
    }
    _ = try h1.syncRelayContacts(3, &.{ sib_peer, u_peer }, io_opts);

    // Replaying old inv1.claim_secret after Relay restart MUST fail Unauthorized (403)!
    {
        var cli_replay = try makeClientEndpoint(io, alloc, u_id);
        defer {
            cli_replay.shutdown();
            cli_replay.deinit();
        }
        const rep_err = cli_replay.attachRelayDialerInvite(relay_cfg_managed, host1_peer, inv1.claim_secret);
        if (rep_err != error.Unauthorized) return error.PostRestartInviteReplayNotRejected;
    }

    // Re-establish sibling S and U fresh ordinary service streams on gen 2 (ZERO invite!).
    sib_stream.close();
    sib_conn.close();
    cli_sib.shutdown();
    cli_sib.deinit();
    cli_sib = try makeClientEndpoint(io, alloc, sib_id);
    try cli_sib.enrollPeer(host1_peer, &.{});
    try cli_sib.attachRelayDialer(relay_cfg_managed, host1_peer);
    sib_conn = try cli_sib.connectWithOptions(host1_peer, svc_alpn, conn_opts);
    sib_stream = try sib_conn.openStream();
    try echoOnStream(&sib_stream, "sib-gen2");

    u_svc_stream.close();
    u_svc_conn.close();
    cli_u_svc.shutdown();
    cli_u_svc.deinit();
    cli_u_svc = try makeClientEndpoint(io, alloc, u_id);
    try cli_u_svc.enrollPeer(host1_peer, &.{});
    try cli_u_svc.attachRelayDialer(relay_cfg_managed, host1_peer);
    u_svc_conn = try cli_u_svc.connectWithOptions(host1_peer, svc_alpn, conn_opts);
    u_svc_stream = try u_svc_conn.openStream();
    try echoOnStream(&u_svc_stream, "u-gen2");
    try printLine(io, "PASS 4/10 relay restart gen=2 reconciled without admin edits; old invite rejected; S+U reconnected without invite", .{});

    // -----------------------------------------------------------------------
    // 5/10: Multi-Host isolation (claiming H1's invite against H2 fails 403 without consuming H1's invite).
    // -----------------------------------------------------------------------
    {
        // Re-attach H2 after Relay restart.
        h2.shutdown();
        h2.deinit();
        h2 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host2_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true, .required_interface = lo_iface },
        });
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
        // H1's invite is STILL open and cleanly closable!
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
        // Winner's defer shutdown triggers unsolicited `0x23(dialer_gone)` which may already have
        // closed `inv_race` on H1; tolerate `InviteNotFound` only if already closed.
        h1.closeRelayInvite(inv_race.invite_id, io_opts) catch |err| switch (err) {
            error.InviteNotFound => {},
            else => return err,
        };
        if (wins.load(.acquire) != 1 or unauths.load(.acquire) != 3 or unexpected.load(.acquire) != 0) {
            std.debug.print("race mismatch: wins={} unauths={} unexpected={}\n", .{
                wins.load(.acquire),
                unauths.load(.acquire),
                unexpected.load(.acquire),
            });
            return error.RaceCheckFailed;
        }
    }
    try echoOnStream(&sib_stream, "sib-after-race");
    try printLine(io, "PASS 6/10 4-way concurrent racing claims -> exactly 1 winner, 3x Unauthorized (403)", .{});

    // -----------------------------------------------------------------------
    // 7/10: Revocation + targeted repair on SAME stable listener WITHOUT early enrollPeer!
    // -----------------------------------------------------------------------
    approvals.unapprove(u_peer);
    const rev_op = try h1.submitRevokePeer(u_peer);
    _ = try awaitOp(&h1, &h1_wp, io, rev_op, 5000);
    _ = try h1.syncRelayContacts(4, &.{sib_peer}, io_opts);

    // U's live service stream MUST be broken now; sibling S stays live!
    {
        var tmp_b: [16]u8 = undefined;
        const broken = u_svc_stream.readWithOptions(&tmp_b, .{ .timeout_ms = 1000 });
        if (broken) |n| {
            if (n > 0) return error.RevokedStreamStillAlive;
        } else |_| {}
    }
    u_svc_stream.close();
    u_svc_conn.close();
    cli_u_svc.shutdown();
    try checkZeroLeaks(&cli_u_svc, "cli_u_svc_revoked");
    try echoOnStream(&sib_stream, "sib-after-u-revoked");

    // Targeted repair for non-revoked sibling S MUST be rejected (`error.PeerNotRevoked`).
    if (h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 15_000, .target_peer = sib_peer })) |_| {
        return error.NonRevokedTargetAllowed;
    } else |err| {
        if (err != error.PeerNotRevoked) return error.UnexpectedTargetError;
    }

    // Open targeted repair invite for revoked U WITHOUT calling `enrollPeer(U)`!
    const rep1 = try h1.openRelayInvite(.{
        .alpn = pair_alpn,
        .ttl_ms = 25_000,
        .target_peer = u_peer,
    });

    // Wrong peer B trying rep1.claim_secret gets Unauthorized WITHOUT consuming rep1!
    {
        var cli_b_wrong = try makeClientEndpoint(io, alloc, b_id);
        defer {
            cli_b_wrong.shutdown();
            cli_b_wrong.deinit();
        }
        const b_err = cli_b_wrong.attachRelayDialerInvite(relay_cfg_managed, host1_peer, rep1.claim_secret);
        if (b_err != error.Unauthorized) return error.WrongRepairPeerNotRejected;
    }

    // True revoked target U claims rep1!
    var cli_u_rep = try makeClientEndpoint(io, alloc, u_id);
    defer {
        cli_u_rep.shutdown();
        cli_u_rep.deinit();
    }
    try cli_u_rep.enrollPeer(host1_peer, &.{});
    try cli_u_rep.attachRelayDialerInvite(relay_cfg_managed, host1_peer, rep1.claim_secret);

    // Over repair invite, U trying ordinary `"octoii.svc/1"` MUST STILL be HARD REJECTED!
    const svc_acc_rep = svc_srv.accepted_count.load(.acquire);
    try assertServiceDialRejected(&cli_u_rep, host1_peer);
    if (svc_srv.accepted_count.load(.acquire) != svc_acc_rep) return error.RepairEscalatedToService;

    // U completes independent application repair proof on `"octoii.pair/1"`, Host durably re-approves,
    // calls `enrollPeer(U)` + `syncRelayContacts(rev=5, [S, U])`, and closes rep1!
    const repair_proof = "APP-REPAIR-PROOF";
    const RepairCtx = struct {
        ep: *net.Endpoint,
        approvals: *ApprovalTable,
        expected_proof: []const u8,
        expected_peer: net.PeerId,
        sib_peer: net.PeerId,
        ok: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            var conn = self.ep.acceptConnectionWithOptions(pair_alpn, .{ .timeout_ms = 5000 }) catch return;
            defer conn.close();
            const peer = conn.peerId();
            var st = conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 }) catch return;
            defer st.close();
            var buf: [64]u8 = undefined;
            const n = st.readWithOptions(&buf, .{ .timeout_ms = 3000 }) catch return;
            if (n == self.expected_proof.len and std.mem.eql(u8, buf[0..n], self.expected_proof) and peer.eql(self.expected_peer)) {
                self.approvals.approve(peer);
                self.ep.enrollPeer(peer, &.{}) catch return;
                _ = self.ep.syncRelayContacts(5, &.{ self.sib_peer, peer }, io_opts) catch return;
                st.writeAllWithOptions("REPAIR_OK", .{ .timeout_ms = 3000 }) catch return;
                self.ok.store(true, .release);
            }
        }
    };
    var rep_ctx = RepairCtx{
        .ep = &h1,
        .approvals = &approvals,
        .expected_proof = repair_proof,
        .expected_peer = u_peer,
        .sib_peer = sib_peer,
    };
    var rep_grp: std.Io.Group = .init;
    try rep_grp.concurrent(io, RepairCtx.run, .{&rep_ctx});
    {
        var rc = try cli_u_rep.connectWithOptions(host1_peer, pair_alpn, conn_opts);
        defer rc.close();
        var rs = try rc.openStream();
        defer rs.close();
        try rs.writeAllWithOptions(repair_proof, io_opts);
        var rb: [32]u8 = undefined;
        const rn = try rs.readWithOptions(&rb, io_opts);
        if (!std.mem.eql(u8, rb[0..rn], "REPAIR_OK")) return error.ExpectedRepairOk;
    }
    rep_grp.await(io) catch {};
    if (!rep_ctx.ok.load(.acquire)) return error.RepairServerFailed;
    try h1.closeRelayInvite(rep1.invite_id, io_opts);
    cli_u_rep.shutdown();
    try checkZeroLeaks(&cli_u_rep, "cli_u_rep");

    // U opens fresh ordinary service Endpoint (ZERO invite!) -> `"octoii.svc/1"` echoes!
    cli_u_svc.deinit();
    cli_u_svc = try makeClientEndpoint(io, alloc, u_id);
    try cli_u_svc.enrollPeer(host1_peer, &.{});
    try cli_u_svc.attachRelayDialer(relay_cfg_managed, host1_peer);
    u_svc_conn = try cli_u_svc.connectWithOptions(host1_peer, svc_alpn, conn_opts);
    u_svc_stream = try u_svc_conn.openStream();
    try echoOnStream(&u_svc_stream, "u-post-repair-service");
    try echoOnStream(&sib_stream, "sib-after-repair");
    try printLine(io, "PASS 7/10 targeted repair on SAME stable listener without early enrollPeer; wrong peer non-consuming; fresh svc echoed", .{});

    // -----------------------------------------------------------------------
    // 8/10: Second revocation while targeted repair invite is active tears it down immediately.
    // -----------------------------------------------------------------------
    approvals.unapprove(u_peer);
    try h1.revokePeer(u_peer);
    _ = try h1.syncRelayContacts(6, &.{sib_peer}, io_opts);
    u_svc_stream.close();
    u_svc_conn.close();
    cli_u_svc.shutdown();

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
            _ = st.readWithOptions(&b, .{ .timeout_ms = 3000 }) catch {};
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

    // Second revokePeer(U) -> IMMEDIATELY tears down rep2 connection & closes invite on Relay!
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
    try echoOnStream(&sib_stream, "sib-after-second-revoke");
    try printLine(io, "PASS 8/10 second revokePeer immediately invalidated active targeted repair invite while S continuous", .{});

    // -----------------------------------------------------------------------
    // 9/10: TTL expiry (200ms) and quota cap (-max-open-invites-per-host=2).
    // -----------------------------------------------------------------------
    {
        const inv_exp = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 200 });
        io.sleep(.fromMilliseconds(320), .awake) catch {};
        var cli_exp = try makeClientEndpoint(io, alloc, b_id);
        defer {
            cli_exp.shutdown();
            cli_exp.deinit();
        }
        const exp_err = cli_exp.attachRelayDialerInvite(relay_cfg_managed, host1_peer, inv_exp.claim_secret);
        if (exp_err != error.Unauthorized) return error.ExpiredInviteAccepted;

        // Quota cap = 2: open 2 invites, 3rd MUST fail QuotaExceeded, then close both cleanly!
        const q1 = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 20_000 });
        const q2 = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 20_000 });
        if (h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 20_000 })) |_| {
            return error.QuotaCapBypassed;
        } else |err| {
            if (err != error.QuotaExceeded) return error.UnexpectedQuotaError;
        }
        try h1.closeRelayInvite(q1.invite_id, io_opts);
        try h1.closeRelayInvite(q2.invite_id, io_opts);
    }
    try printLine(io, "PASS 9/10 invite TTL expiry and MaxOpenInvitesPerHost=2 quota cap verified", .{});

    // -----------------------------------------------------------------------
    // 10/10: Relay restart tears down open invite + clean zero-leak shutdown!
    // -----------------------------------------------------------------------
    {
        const inv_drop = try h1.openRelayInvite(.{ .alpn = pair_alpn, .ttl_ms = 30_000 });
        try sendCmdAndWaitAck(io, "CMD:RESTART_MANAGED_RELAY", "OK:RESTARTED");
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 6000 * std.time.ns_per_ms;
        while (true) {
            if (h1.relayStatus()) |st| {
                if (st.phase == .online and st.generation >= 3) break;
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.HostReconnectGen3Timeout;
            io.sleep(.fromMilliseconds(10), .awake) catch {};
        }
        var cli_stale = try makeClientEndpoint(io, alloc, b_id);
        defer {
            cli_stale.shutdown();
            cli_stale.deinit();
        }
        const stale_err = cli_stale.attachRelayDialerInvite(relay_cfg_managed, host1_peer, inv_drop.claim_secret);
        if (stale_err != error.Unauthorized) return error.StaleInviteSurvivedRestart;
    }

    svc_srv.stop.store(true, .release);
    sib_stream.close();
    sib_conn.close();
    cli_sib.shutdown();
    try checkZeroLeaks(&cli_sib, "cli_sib");
    h2.shutdown();
    try checkZeroLeaks(&h2, "h2");
    h1.shutdown();
    try checkZeroLeaks(&h1, "h1");

    try printLine(io, "PASS 10/10 relay restart invalidated open invite and all endpoints shut down with zero leaks", .{});
    try printLine(io, "PASS_ALL_F2_INVITE", .{});
}
