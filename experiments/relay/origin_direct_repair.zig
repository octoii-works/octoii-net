// Octoii Net 0.6.0 public-API acceptance suite against standalone Go `octoii-relay`:
//   Checkpoint 1: Mixed Direct UDP + managed Host Relay + F2 Relay Invite on ONE Endpoint;
//                 immutable `ConnectionOrigin` across AdmissionFn & Connection.origin();
//                 `AllowedOrigin` wrong-entry rejection BEFORE AdmissionFn (incl. same-identity
//                 ordinary contact trying invite ALPN, cross-WSS-generation lease bump, and
//                 path-switch origin immutability).
const std = @import("std");
const net = @import("octoii_net");

const svc_alpn = "octoii.060.svc/1";
const direct_only_alpn = "octoii.060.direct/1";
const relay_only_alpn = "octoii.060.relay/1";
const pair_inv_alpn = "octoii.060.pair.inv/1";

fn idFromSeed(seed: u8) net.Identity {
    return net.Identity.fromSeed(@splat(seed)) catch unreachable;
}

fn parseAddr(raw: []const u8) !std.Io.net.IpAddress {
    const colon = std.mem.lastIndexOfScalar(u8, raw, ':') orelse return error.InvalidAddress;
    const host = raw[0..colon];
    const port = try std.fmt.parseInt(u16, raw[colon + 1 ..], 10);
    return std.Io.net.IpAddress.parseIp4(host, port);
}

fn printLine(io: std.Io, comptime fmt: []const u8, args: anytype) !void {
    var buf: [512]u8 = undefined;
    const line = try std.fmt.bufPrint(&buf, fmt ++ "\n", args);
    var out = std.Io.File.stdout().writer(io, &.{});
    try out.interface.writeAll(line);
    try out.interface.flush();
}

fn sendCmdAndWaitAck(io: std.Io, cmd_line: []const u8, expected_ack: []const u8) !void {
    try printLine(io, "{s}", .{cmd_line});
    var rbuf: [128]u8 = undefined;
    var in = std.Io.File.stdin().reader(io, &rbuf);
    const line = (try in.interface.takeDelimiter('\n')) orelse return error.UnexpectedEof;
    const trimmed = std.mem.trim(u8, line, " \r\t");
    if (!std.mem.eql(u8, trimmed, expected_ack)) return error.BadControlAck;
}

const OriginRecorder = struct {
    calls: std.atomic.Value(u32) = .init(0),
    mu: std.Io.Mutex = .init,
    io: std.Io,
    last_origin: ?net.ConnectionOrigin = null,
    last_peer: ?net.PeerId = null,

    fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision {
        const self: *@This() = @ptrCast(@alignCast(ctx.?));
        _ = self.calls.fetchAdd(1, .acq_rel);
        self.mu.lockUncancelable(self.io);
        self.last_origin = info.origin;
        self.last_peer = info.peer_id;
        self.mu.unlock(self.io);
        return .admit;
    }

    fn takeLastOrigin(self: *@This()) ?net.ConnectionOrigin {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.last_origin;
    }
};

fn checkZeroLeaks(ep: *net.Endpoint, label: []const u8) !void {
    const snap = ep.budgetSnapshot();
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.active_handshakes != 0 or snap.queued_bytes != 0 or snap.active_timers != 0) {
        std.debug.print("LEAK[{s}]: conns={d} streams={d} hs={d} q={d} timers={d}\n", .{
            label, snap.active_connections, snap.active_streams, snap.active_handshakes, snap.queued_bytes, snap.active_timers,
        });
        return error.ResourceLeak;
    }
}

fn echoClient(conn: *net.Connection, payload: []const u8) !void {
    var st = try conn.openStream();
    defer st.close();
    try st.writeAllWithOptions(payload, .{ .timeout_ms = 3000 });
    try st.finishWrite();
    var buf: [64]u8 = undefined;
    const n = try st.readWithOptions(&buf, .{ .timeout_ms = 3000 });
    if (!std.mem.eql(u8, buf[0..n], payload)) return error.EchoMismatch;
}

fn echoServerOne(conn: *net.Connection) !void {
    var st = try conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer st.close();
    var buf: [64]u8 = undefined;
    const n = try st.readWithOptions(&buf, .{ .timeout_ms = 3000 });
    try st.writeAllWithOptions(buf[0..n], .{ .timeout_ms = 3000 });
    try st.finishWrite();
    // Wait for client close/EOF so CONNECTION_CLOSE never races with stream delivery.
    var sink: [1]u8 = undefined;
    _ = st.readWithOptions(&sink, .{ .timeout_ms = 2000 }) catch {};
}

fn assertDialRejected(cli: *net.Endpoint, addr: net.PeerAddress, alpn: []const u8) !void {
    var conn = cli.connectAddressWithOptions(addr, alpn, .{ .timeout_ms = 1200 }) catch return;
    defer conn.close();
    var st = conn.openStream() catch return;
    defer st.close();
    st.writeAllWithOptions("probe", .{ .timeout_ms = 800 }) catch return;
    var buf: [32]u8 = undefined;
    const n = st.readWithOptions(&buf, .{ .timeout_ms = 800 }) catch return;
    if (n > 0) return error.UnexpectedAcceptance;
}

fn assertPeerDialRejected(cli: *net.Endpoint, host_peer: net.PeerId, alpn: []const u8) !void {
    var conn = cli.connectWithOptions(host_peer, alpn, .{ .timeout_ms = 1200 }) catch return;
    defer conn.close();
    var st = conn.openStream() catch return;
    defer st.close();
    st.writeAllWithOptions("probe", .{ .timeout_ms = 800 }) catch return;
    var buf: [32]u8 = undefined;
    const n = st.readWithOptions(&buf, .{ .timeout_ms = 800 }) catch return;
    if (n > 0) return error.UnexpectedAcceptance;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.gpa;

    var args_it = try init.minimal.args.iterateAllocator(alloc);
    defer args_it.deinit();
    _ = args_it.next();
    const managed_addr_str = args_it.next() orelse return error.MissingArg;
    const static_addr_str = args_it.next() orelse return error.MissingArg;
    const cert_path_z = args_it.next() orelse return error.MissingArg;

    const managed_addr = try parseAddr(managed_addr_str);
    const static_addr = try parseAddr(static_addr_str);

    const host_id = idFromSeed(0x81);
    const dual_id = idFromSeed(0x82);
    const direct_id = idFromSeed(0x83);
    const inv_id = idFromSeed(0x84);
    const host_peer = host_id.peerId();
    const dual_peer = dual_id.peerId();
    const direct_peer = direct_id.peerId();
    const inv_peer = inv_id.peerId();

    const relay_cfg_managed = net.RelayConfig{
        .address = managed_addr,
        .server_name = "localhost",
        .ca_file = cert_path_z,
        .reconnect = .{ .initial_ms = 50, .max_ms = 150, .max_attempts = 40 },
    };

    // -----------------------------------------------------------------------
    // 1/5: REAL MIXED MODE — One Host Endpoint with BOTH Direct UDP listen_address
    //      AND attachRelayHost (managed Relay + F2 single-use Relay invite)!
    // -----------------------------------------------------------------------
    {
        var host = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = host_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer {
        host.shutdown();
        checkZeroLeaks(&host, "mixed-host") catch unreachable;
        host.deinit();
    }

    var svc_rec = OriginRecorder{ .io = io };
    var direct_only_rec = OriginRecorder{ .io = io };
    var relay_only_rec = OriginRecorder{ .io = io };
    var pair_inv_rec = OriginRecorder{ .io = io };

    try host.registerProtocol(svc_alpn, .{
        .admission_fn = OriginRecorder.admit,
        .admission_ctx = &svc_rec,
        .allowed_origin = .any,
    });
    try host.registerProtocol(direct_only_alpn, .{
        .admission_fn = OriginRecorder.admit,
        .admission_ctx = &direct_only_rec,
        .allowed_origin = .direct_only,
    });
    try host.registerProtocol(relay_only_alpn, .{
        .admission_fn = OriginRecorder.admit,
        .admission_ctx = &relay_only_rec,
        .allowed_origin = .relay_only,
    });
    try host.registerProtocol(pair_inv_alpn, .{
        .admission_fn = OriginRecorder.admit,
        .admission_ctx = &pair_inv_rec,
        .allowed_origin = .relay_invite_only,
    });

    // Attach managed Relay Host on the SAME Endpoint that already owns a live UDP listener!
    try host.attachRelayHost(relay_cfg_managed);
    const st1 = host.relayStatus() orelse return error.MissingRelayStatus;
    const mc1 = st1.managed_contacts orelse return error.MissingManagedStatus;
    if (st1.generation != 1 or mc1.bound_lease_id == 0) return error.BadManagedBind;

    // Opening a Relay invite for a `.direct_only` or `.relay_only` ALPN MUST fail closed!
    if (host.openRelayInvite(.{ .alpn = direct_only_alpn, .ttl_ms = 10_000 }) != error.InvalidConfig) {
        return error.ExpectedOriginMismatchOnInviteOpen;
    }
    if (host.openRelayInvite(.{ .alpn = relay_only_alpn, .ttl_ms = 10_000 }) != error.InvalidConfig) {
        return error.ExpectedOriginMismatchOnInviteOpen;
    }

    // Sync managed contacts = [dual_peer, inv_peer] (notice: inv_peer IS an applied ordinary contact!).
    try host.enrollPeer(dual_peer, &.{});
    try host.enrollPeer(direct_peer, &.{});
    try host.enrollPeer(inv_peer, &.{});
    const sync1 = try host.syncRelayContacts(1, &.{ dual_peer, inv_peer }, .{ .timeout_ms = 5000 });
    if (sync1.applied_revision != 1 or sync1.contact_count != 2) return error.SyncFailed;

    const host_direct_addr = try host.address();

    // 1a. Direct UDP client reaches `svc_alpn` AND `direct_only_alpn` on mixed Host -> origin == `.direct`.
    //     Trying `relay_only_alpn` or `pair_inv_alpn` over Direct UDP MUST be rejected BEFORE AdmissionFn!
    {
        var cli_dir = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = direct_id });
        defer {
            cli_dir.shutdown();
            checkZeroLeaks(&cli_dir, "cli-dir") catch unreachable;
            cli_dir.deinit();
        }
        // Wrong entries BEFORE AdmissionFn:
        try assertDialRejected(&cli_dir, host_direct_addr, relay_only_alpn);
        try assertDialRejected(&cli_dir, host_direct_addr, pair_inv_alpn);
        if (relay_only_rec.calls.load(.acquire) != 0) return error.WrongOriginReachedRelayOnlyCallback;
        if (pair_inv_rec.calls.load(.acquire) != 0) return error.WrongOriginReachedPairInvCallback;

        // Valid Direct UDP on `svc_alpn`:
        var srv_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint, rec: *OriginRecorder) !void {
                var c = try ep.acceptConnectionWithOptions(svc_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                const orig = c.origin() orelse return error.MissingOrigin;
                if (orig != .direct) return error.ExpectedDirectOrigin;
                if (!orig.eql(rec.takeLastOrigin() orelse return error.MissingCallbackOrigin)) return error.OriginMismatch;
                try echoServerOne(&c);
            }
        }.run, .{ &host, &svc_rec });
        var cc = try cli_dir.connectAddressWithOptions(host_direct_addr, svc_alpn, .{ .timeout_ms = 4000 });
        defer cc.close();
        if ((cc.origin() orelse return error.MissingOrigin) != .direct) return error.ExpectedClientDirectOrigin;
        try echoClient(&cc, "mixed-direct-svc");
        try srv_fut.await(io);

        // Valid Direct UDP on `direct_only_alpn`:
        var srv_d_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint, rec: *OriginRecorder) !void {
                var c = try ep.acceptConnectionWithOptions(direct_only_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                const orig = c.origin() orelse return error.MissingOrigin;
                if (orig != .direct) return error.ExpectedDirectOrigin;
                if (!orig.eql(rec.takeLastOrigin() orelse return error.MissingCallbackOrigin)) return error.OriginMismatch;
                try echoServerOne(&c);
            }
        }.run, .{ &host, &direct_only_rec });
        var dc = try cli_dir.connectAddressWithOptions(host_direct_addr, direct_only_alpn, .{ .timeout_ms = 4000 });
        defer dc.close();
        try echoClient(&dc, "mixed-direct-only");
        try srv_d_fut.await(io);
    }

    // 1b. Ordinary managed Relay contact (`inv_peer`, ALSO an applied contact!) reaches `svc_alpn`
    //     and `relay_only_alpn` with immutable `.relay{ listener_generation = 1, listener_lease_id = mc1.bound_lease_id }`.
    //     Trying `direct_only_alpn` or `pair_inv_alpn` over ordinary Relay MUST fail BEFORE AdmissionFn!
    {
        var cli_rel = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = inv_id,
            .path_policy = .{ .allow_direct = false },
        });
        defer {
            cli_rel.shutdown();
            checkZeroLeaks(&cli_rel, "cli-rel") catch unreachable;
            cli_rel.deinit();
        }
        try cli_rel.enrollPeer(host_peer, &.{});
        try cli_rel.attachRelayDialer(.{
            .address = managed_addr,
            .server_name = "localhost",
            .ca_file = cert_path_z,
        }, host_peer);

        const direct_calls_before = direct_only_rec.calls.load(.acquire);
        try assertPeerDialRejected(&cli_rel, host_peer, direct_only_alpn);
        try assertPeerDialRejected(&cli_rel, host_peer, pair_inv_alpn);
        if (direct_only_rec.calls.load(.acquire) != direct_calls_before) return error.WrongOriginReachedDirectOnlyCallback;
        if (pair_inv_rec.calls.load(.acquire) != 0) return error.OrdinaryRelayReachedInviteAlpnCallback;

        var srv_r_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint, rec: *OriginRecorder, exp_gen: u64, exp_lease: u64) !void {
                var c = try ep.acceptConnectionWithOptions(relay_only_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                const orig = c.origin() orelse return error.MissingOrigin;
                switch (orig) {
                    .relay => |ro| {
                        if (ro.listener_generation != exp_gen or ro.listener_lease_id != exp_lease) {
                            return error.BadRelayOriginMeta;
                        }
                    },
                    else => return error.ExpectedRelayOrigin,
                }
                if (!orig.eql(rec.takeLastOrigin() orelse return error.MissingCallbackOrigin)) return error.OriginMismatch;
                try echoServerOne(&c);
            }
        }.run, .{ &host, &relay_only_rec, st1.generation, mc1.bound_lease_id });
        var rc = try cli_rel.connectWithOptions(host_peer, relay_only_alpn, .{ .timeout_ms = 4000 });
        defer rc.close();
        switch (rc.origin() orelse return error.MissingOrigin) {
            .relay => {},
            else => return error.ExpectedClientRelayOrigin,
        }
        try echoClient(&rc, "mixed-relay-only");
        try srv_r_fut.await(io);
    }

    // 1c. Single-use F2 Relay invite on the SAME mixed Host: ONLY the invite route reaches `pair_inv_alpn`
    //     with `.relay_invite{ invite_id, listener_generation, listener_lease_id, targeted_repair = false }`,
    //     while the SAME `inv_peer` on an ordinary managed Relay dialer is STILL rejected BEFORE AdmissionFn!
    {
        const inv = try host.openRelayInvite(.{ .alpn = pair_inv_alpn, .ttl_ms = 15_000 });
        defer host.closeRelayInvite(inv.invite_id, .{ .timeout_ms = 3000 }) catch {};

        var cli_inv = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = inv_id,
            .path_policy = .{ .allow_direct = false },
        });
        defer {
            cli_inv.shutdown();
            checkZeroLeaks(&cli_inv, "cli-inv") catch unreachable;
            cli_inv.deinit();
        }
        try cli_inv.enrollPeer(host_peer, &.{});
        try cli_inv.attachRelayDialerInvite(.{
            .address = managed_addr,
            .server_name = "localhost",
            .ca_file = cert_path_z,
        }, host_peer, inv.claim_secret);

        // Same-identity ordinary contact on ordinary Relay STILL blocked on `pair_inv_alpn` even while invite is open!
        var cli_ord_same = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = inv_id,
            .path_policy = .{ .allow_direct = false },
        });
        defer {
            cli_ord_same.shutdown();
            checkZeroLeaks(&cli_ord_same, "cli-ord-same") catch unreachable;
            cli_ord_same.deinit();
        }
        try cli_ord_same.enrollPeer(host_peer, &.{});
        try cli_ord_same.attachRelayDialer(.{
            .address = managed_addr,
            .server_name = "localhost",
            .ca_file = cert_path_z,
        }, host_peer);
        try assertPeerDialRejected(&cli_ord_same, host_peer, pair_inv_alpn);
        if (pair_inv_rec.calls.load(.acquire) != 0) return error.OrdinarySameIdentityReachedInviteCallback;

        // Genuine invite dialer succeeds on `pair_inv_alpn` with exact immutable `.relay_invite` origin!
        var srv_i_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint, rec: *OriginRecorder, exp_id: u64, exp_gen: u64, exp_lease: u64) !void {
                var c = try ep.acceptConnectionWithOptions(pair_inv_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                const orig = c.origin() orelse return error.MissingOrigin;
                switch (orig) {
                    .relay_invite => |ri| {
                        if (ri.invite_id != exp_id or ri.listener_generation != exp_gen or ri.listener_lease_id != exp_lease or ri.targeted_repair) {
                            return error.BadRelayInviteOriginMeta;
                        }
                    },
                    else => return error.ExpectedRelayInviteOrigin,
                }
                if (!orig.eql(rec.takeLastOrigin() orelse return error.MissingCallbackOrigin)) return error.OriginMismatch;
                try echoServerOne(&c);
            }
        }.run, .{ &host, &pair_inv_rec, inv.invite_id, inv.listener_generation, inv.bound_lease_id });
        var ic = try cli_inv.connectWithOptions(host_peer, pair_inv_alpn, .{ .timeout_ms = 4000 });
        defer ic.close();
        switch (ic.origin() orelse return error.MissingOrigin) {
            .relay_invite => {},
            else => return error.ExpectedClientInviteOrigin,
        }
        try echoClient(&ic, "mixed-relay-invite");
        try srv_i_fut.await(io);
    }

    // 1d. Restart managed Relay -> generation bumps 1 -> 2; Direct UDP STILL works while Relay reconnects,
    //     and post-restart Relay connection reports new `listener_generation >= 2`!
    try sendCmdAndWaitAck(io, "CMD:RESTART_MANAGED_RELAY", "OK:RESTARTED");
    {
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 6000 * std.time.ns_per_ms;
        while (true) {
            if (host.relayStatus()) |st| {
                if (st.phase == .online and st.generation >= 2) break;
            }
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.HostGen2Timeout;
            io.sleep(.fromMilliseconds(15), .awake) catch {};
        }
        const st2 = host.relayStatus() orelse return error.MissingRelayStatus;
        const mc2 = st2.managed_contacts orelse return error.MissingManagedStatus;
        const sync2 = try host.syncRelayContacts(2, &.{ dual_peer, inv_peer }, .{ .timeout_ms = 5000 });
        if (sync2.applied_revision != 2) return error.SyncGen2Failed;

        var cli_rel2 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = inv_id,
            .path_policy = .{ .allow_direct = false },
        });
        defer {
            cli_rel2.shutdown();
            checkZeroLeaks(&cli_rel2, "cli-rel2") catch unreachable;
            cli_rel2.deinit();
        }
        try cli_rel2.enrollPeer(host_peer, &.{});
        try cli_rel2.attachRelayDialer(.{
            .address = managed_addr,
            .server_name = "localhost",
            .ca_file = cert_path_z,
        }, host_peer);

        var srv_r2 = try io.concurrent(struct {
            fn run(ep: *net.Endpoint, exp_gen: u64, exp_lease: u64) !void {
                var c = try ep.acceptConnectionWithOptions(relay_only_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                switch (c.origin() orelse return error.MissingOrigin) {
                    .relay => |ro| if (ro.listener_generation != exp_gen or ro.listener_lease_id != exp_lease) return error.BadGen2Origin,
                    else => return error.ExpectedRelayOrigin,
                }
                try echoServerOne(&c);
            }
        }.run, .{ &host, st2.generation, mc2.bound_lease_id });
        var rc2 = try cli_rel2.connectWithOptions(host_peer, relay_only_alpn, .{ .timeout_ms = 4000 });
        defer rc2.close();
        try echoClient(&rc2, "mixed-gen2-relay");
        try srv_r2.await(io);
    }
    }
    try printLine(io, "PASS 1/7 mixed Direct UDP + managed Relay + F2 invite on single Host; wrong-entry rejected pre-callback; gen 1->2 provenance verified", .{});

    // -----------------------------------------------------------------------
    // 2/2: Live path switch (Relay -> Direct -> Relay via AutoPath / selectPath)
    //      NEVER mutates `Connection.origin()` while `Connection.pathStatus()` updates!
    // -----------------------------------------------------------------------
    {
        var srv_sw = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        });
        defer {
            srv_sw.shutdown();
            checkZeroLeaks(&srv_sw, "srv-sw") catch unreachable;
            srv_sw.deinit();
        }
        var sw_rec = OriginRecorder{ .io = io };
        try srv_sw.registerProtocol(svc_alpn, .{
            .admission_fn = OriginRecorder.admit,
            .admission_ctx = &sw_rec,
        });

        var cli_sw = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = dual_id,
            .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        });
        defer {
            cli_sw.shutdown();
            checkZeroLeaks(&cli_sw, "cli-sw") catch unreachable;
            cli_sw.deinit();
        }
        const cli_local = std.Io.net.IpAddress{ .ip4 = .loopback((try cli_sw.prepareOutbound(.ip4)).getPort()) };
        const srv_local = srv_sw.listenAddress() orelse return error.NotListening;

        try srv_sw.attachRelay(.{
            .address = static_addr,
            .server_name = "localhost",
            .ca_file = cert_path_z,
        }, .{
            .remote = dual_peer,
            .logical = cli_local,
            .role = .listener,
            .initial = .relay,
        });
        try cli_sw.attachRelayPeers(.{
            .address = static_addr,
            .server_name = "localhost",
            .ca_file = cert_path_z,
        }, &.{.{
            .remote = host_peer,
            .listen_address = srv_local,
            .dial_address = srv_local,
            .initial = .relay,
        }});
        try cli_sw.enrollPeer(host_peer, &.{.{ .address = srv_local }});

        var srv_sw_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint, io_v: std.Io) !void {
                var c = try ep.acceptConnectionWithOptions(svc_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                const orig_before = c.origin() orelse return error.MissingOrigin;
                if (orig_before != .relay) return error.ExpectedRelayOriginBeforeSwitch;
                var st = try c.acceptStreamWithOptions(.{ .timeout_ms = 4000 });
                defer st.close();
                var buf: [64]u8 = undefined;
                while (true) {
                    const n = st.readWithOptions(&buf, .{ .timeout_ms = 4000 }) catch break;
                    if (n == 0) break;
                    // Verify origin stays immutable on server even after switching to `.direct`!
                    const orig_now = c.origin() orelse return error.MissingOrigin;
                    if (!orig_now.eql(orig_before)) return error.OriginMutatedAfterSwitch;
                    st.writeAllWithOptions(buf[0..n], .{ .timeout_ms = 4000 }) catch break;
                }
                _ = io_v;
            }
        }.run, .{ &srv_sw, io });

        var cc = try cli_sw.connectWithOptions(host_peer, svc_alpn, .{ .timeout_ms = 4000 });
        defer cc.close();
        const cli_orig_before = cc.origin() orelse return error.MissingOrigin;
        if (cli_orig_before != .relay) return error.ExpectedClientRelayOriginBeforeSwitch;
        if ((cc.pathStatus() orelse return error.MissingPathStatus).active != .relay) return error.ExpectedRelayPath;

        var st = try cc.openStream();
        defer st.close();
        try st.writeAllWithOptions("before-switch", .{ .timeout_ms = 3000 });
        var rx: [64]u8 = undefined;
        var rn = try st.readWithOptions(&rx, .{ .timeout_ms = 3000 });
        if (!std.mem.eql(u8, rx[0..rn], "before-switch")) return error.EchoMismatch;

        // Switch live dual-path connection from `.relay` -> `.direct`!
        try srv_sw.selectPath(.direct);
        try cli_sw.selectPath(.direct);
        if ((cc.pathStatus() orelse return error.MissingPathStatus).active != .direct) return error.ExpectedDirectPathAfterSwitch;
        if (!cli_orig_before.eql(cc.origin() orelse return error.MissingOrigin)) return error.ClientOriginMutatedAfterSwitch;

        try st.writeAllWithOptions("after-direct-switch", .{ .timeout_ms = 3000 });
        rn = try st.readWithOptions(&rx, .{ .timeout_ms = 3000 });
        if (!std.mem.eql(u8, rx[0..rn], "after-direct-switch")) return error.EchoMismatch;

        // Switch back `.direct` -> `.relay` on the SAME live stream!
        try srv_sw.selectPath(.relay);
        try cli_sw.selectPath(.relay);
        if ((cc.pathStatus() orelse return error.MissingPathStatus).active != .relay) return error.ExpectedRelayPathAfterFallback;
        if (!cli_orig_before.eql(cc.origin() orelse return error.MissingOrigin)) return error.ClientOriginMutatedAfterFallback;

        try st.writeAllWithOptions("after-relay-fallback", .{ .timeout_ms = 3000 });
        try st.finishWrite();
        rn = try st.readWithOptions(&rx, .{ .timeout_ms = 3000 });
        if (!std.mem.eql(u8, rx[0..rn], "after-relay-fallback")) return error.EchoMismatch;
        try srv_sw_fut.await(io);
    }
    try printLine(io, "PASS 2/7 live path switch (Relay <-> Direct) preserved stream continuity and immutable Connection.origin()", .{});

    // -----------------------------------------------------------------------
    // 3/5: SAME-PORT DIRECT TARGETED REPAIR WINDOW + DISK PERSISTENCE +
    //      SIBLING CONTINUITY + HOST RESTART ON EXACT FIXED UDP PORT
    // -----------------------------------------------------------------------
    {
        const pair_dir_alpn = "octoii.060.pair.direct/1";
        const sib_id = idFromSeed(0x85);
        const target_id = idFromSeed(0x86);
        const wrong_id = idFromSeed(0x87);
        const sib_peer = sib_id.peerId();
        const target_peer = target_id.peerId();

        // Application-owned durable state file on disk (Octoii Net itself holds ZERO storage).
        const AppStore = struct {
            path_buf: [128]u8 = undefined,
            path_len: usize = 0,
            revoked: bool = false,
            approved: bool = false,

            fn setup(self: *@This(), seed_port: u16) !void {
                const s = try std.fmt.bufPrint(&self.path_buf, "/tmp/octoii-060-appstore-{d}.txt", .{seed_port});
                self.path_len = s.len;
            }
            fn path(self: *const @This()) []const u8 {
                return self.path_buf[0..self.path_len];
            }
            fn save(self: *const @This(), io_v: std.Io) !void {
                var f = try std.Io.Dir.createFileAbsolute(io_v, self.path(), .{ .truncate = true });
                defer f.close(io_v);
                var buf: [64]u8 = undefined;
                const data = try std.fmt.bufPrint(&buf, "revoked={d}\napproved={d}\n", .{
                    @as(u8, @intFromBool(self.revoked)),
                    @as(u8, @intFromBool(self.approved)),
                });
                try f.writeStreamingAll(io_v, data);
            }
            fn load(self: *@This(), io_v: std.Io) !void {
                var f = try std.Io.Dir.openFileAbsolute(io_v, self.path(), .{});
                defer f.close(io_v);
                var buf: [64]u8 = undefined;
                var r = f.reader(io_v, &buf);
                const content = try r.interface.allocRemaining(std.heap.page_allocator, .limited(256));
                defer std.heap.page_allocator.free(content);
                self.revoked = std.mem.indexOf(u8, content, "revoked=1") != null;
                self.approved = std.mem.indexOf(u8, content, "approved=1") != null;
            }
            fn remove(self: *const @This(), io_v: std.Io) void {
                std.Io.Dir.deleteFileAbsolute(io_v, self.path()) catch {};
            }
        };

        // Pick an ephemeral free UDP port once, then reuse that EXACT fixed UDP port across restart!
        var host_dir = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        });
        const fixed_addr = try host_dir.address();
        const fixed_port: u16 = switch (fixed_addr.directEndpoints()[0].address) {
            .ip4 => |a| a.port,
            .ip6 => |a| a.port,
        };
        var store = AppStore{};
        try store.setup(fixed_port);
        defer store.remove(io);

        {
            defer {
                host_dir.shutdown();
                checkZeroLeaks(&host_dir, "dir-repair-host-1") catch unreachable;
                host_dir.deinit();
            }

            var svc_dir_rec = OriginRecorder{ .io = io };
            var pair_dir_rec = OriginRecorder{ .io = io };
            try host_dir.registerProtocol(svc_alpn, .{
                .admission_fn = OriginRecorder.admit,
                .admission_ctx = &svc_dir_rec,
                .allowed_origin = .direct_only,
            });
            try host_dir.registerProtocol(pair_dir_alpn, .{
                .admission_fn = OriginRecorder.admit,
                .admission_ctx = &pair_dir_rec,
                .allowed_origin = .direct_window_only,
            });
            try host_dir.enrollPeer(sib_peer, &.{});
            try host_dir.enrollPeer(target_peer, &.{});

            // 3a. Establish sibling approved device's continuous interactive stream BEFORE revocation & repair!
            var sib_ep = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = sib_id });
            defer {
                sib_ep.shutdown();
                checkZeroLeaks(&sib_ep, "dir-sib") catch unreachable;
                sib_ep.deinit();
            }
            var sib_stop = std.atomic.Value(bool).init(false);
            var sib_srv_fut = try io.concurrent(struct {
                fn run(ep: *net.Endpoint, stop: *std.atomic.Value(bool)) !void {
                    var c = try ep.acceptConnectionWithOptions(svc_alpn, .{ .timeout_ms = 4000 });
                    defer c.close();
                    if ((c.origin() orelse return error.MissingOrigin) != .direct) return error.ExpectedDirectOrigin;
                    var st = try c.acceptStreamWithOptions(.{ .timeout_ms = 4000 });
                    defer st.close();
                    var buf: [64]u8 = undefined;
                    while (!stop.load(.acquire)) {
                        const n = st.readWithOptions(&buf, .{ .timeout_ms = 200 }) catch |e| switch (e) {
                            error.DeadlineExceeded => continue,
                            else => break,
                        };
                        if (n == 0) break;
                        st.writeAllWithOptions(buf[0..n], .{ .timeout_ms = 2000 }) catch break;
                    }
                }
            }.run, .{ &host_dir, &sib_stop });
            var sib_conn = try sib_ep.connectAddressWithOptions(fixed_addr, svc_alpn, .{ .timeout_ms = 4000 });
            defer sib_conn.close();
            var sib_st = try sib_conn.openStream();
            defer sib_st.close();
            {
                try sib_st.writeAllWithOptions("sib-before-repair", .{ .timeout_ms = 2000 });
                var rx: [64]u8 = undefined;
                const n = try sib_st.readWithOptions(&rx, .{ .timeout_ms = 2000 });
                if (!std.mem.eql(u8, rx[0..n], "sib-before-repair")) return error.SiblingEchoFailed;
            }

            // 3b. Revoke target U, persist to disk, and open targeted Direct repair window (NO early enrollPeer!).
            try host_dir.revokePeer(target_peer);
            store.revoked = true;
            store.approved = false;
            try store.save(io);

            const opened = try host_dir.openDirectPairingWindow(.{
                .alpn = pair_dir_alpn,
                .ttl_ms = 10_000,
                .target_peer = target_peer,
            });
            if (opened.window_id == 0 or !opened.targeted_repair) return error.BadDirectRepairWindow;

            // Unrelated peer MUST be rejected on `pair_dir_alpn` BEFORE AdmissionFn (`calls == 0`)!
            var wrong_ep = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = wrong_id });
            defer {
                wrong_ep.shutdown();
                checkZeroLeaks(&wrong_ep, "dir-wrong") catch unreachable;
                wrong_ep.deinit();
            }
            try assertDialRejected(&wrong_ep, fixed_addr, pair_dir_alpn);
            if (pair_dir_rec.calls.load(.acquire) != 0) return error.WrongPeerReachedRepairCallback;

            // Target U trying ordinary `svc_alpn` BEFORE durable approval MUST be rejected BEFORE AdmissionFn!
            var target_ep = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = target_id });
            defer {
                target_ep.shutdown();
                checkZeroLeaks(&target_ep, "dir-target") catch unreachable;
                target_ep.deinit();
            }
            const svc_calls_before = svc_dir_rec.calls.load(.acquire);
            try assertDialRejected(&target_ep, fixed_addr, svc_alpn);
            if (svc_dir_rec.calls.load(.acquire) != svc_calls_before) return error.RevokedPeerReachedSvcCallback;

            // Exact target U connects on `pair_dir_alpn` over the SAME fixed UDP port (NO early enrollPeer)!
            // Verify M2 async read/write on the Direct repair connection BEFORE enrollPeer!
            const acc_op = try host_dir.submitAcceptConnection(pair_dir_alpn);
            var target_pair_conn = try target_ep.connectAddressWithOptions(fixed_addr, pair_dir_alpn, .{ .timeout_ms = 4000 });
            defer target_pair_conn.close();

            var evs: [8]net.EndpointEvent = undefined;
            var host_pair_conn_opt: ?net.Connection = null;
            const acc_dl = std.Io.Clock.awake.now(io).nanoseconds + 4000 * std.time.ns_per_ms;
            while (host_pair_conn_opt == null) {
                const dr = host_dir.drainEvents(&evs);
                for (evs[0..dr.count]) |ev| {
                    if (ev.op_completed.op_id.eql(acc_op)) {
                        host_pair_conn_opt = ev.op_completed.result.connection_accepted;
                    }
                }
                if (host_pair_conn_opt == null) {
                    if (std.Io.Clock.awake.now(io).nanoseconds >= acc_dl) return error.DeadlineExceeded;
                    try io.sleep(.fromMilliseconds(2), .awake);
                }
            }
            var host_pair_conn = host_pair_conn_opt.?;
            defer host_pair_conn.close();

            const pair_orig = host_pair_conn.origin() orelse return error.MissingOrigin;
            if (pair_orig != .direct_window or
                pair_orig.direct_window.window_id != opened.window_id or
                pair_orig.direct_window.protocol_generation != opened.protocol_generation or
                !pair_orig.direct_window.targeted_repair)
            {
                return error.BadDirectWindowOrigin;
            }
            if (!pair_orig.eql(pair_dir_rec.takeLastOrigin() orelse return error.MissingCallbackOrigin)) {
                return error.DirectWindowOriginMismatch;
            }

            // Exchange application pairing proof via M2 async stream BEFORE durable approval / enrollPeer!
            var cli_proof_st = try target_pair_conn.openStream();
            defer cli_proof_st.close();
            try cli_proof_st.writeAllWithOptions("direct-repair-proof-v1", .{ .timeout_ms = 3000 });
            const st_acc_op = try host_dir.submitAcceptStream(&host_pair_conn);
            var host_proof_st_opt: ?net.Stream = null;
            while (host_proof_st_opt == null) {
                const dr = host_dir.drainEvents(&evs);
                for (evs[0..dr.count]) |ev| {
                    if (ev.op_completed.op_id.eql(st_acc_op)) {
                        host_proof_st_opt = ev.op_completed.result.stream_accepted;
                    }
                }
                if (host_proof_st_opt == null) try io.sleep(.fromMilliseconds(2), .awake);
            }
            var host_proof_st = host_proof_st_opt.?;
            defer host_proof_st.close();

            const rd_op = try host_dir.submitRead(&host_proof_st, 64);
            var got_proof = false;
            while (!got_proof) {
                const dr = host_dir.drainEvents(&evs);
                for (evs[0..dr.count]) |ev| {
                    if (ev.op_completed.op_id.eql(rd_op)) {
                        const rd = ev.op_completed.result.stream_read;
                        defer host_dir.releaseEventBuffer(rd.buf);
                        if (!std.mem.eql(u8, rd.buf.slice(), "direct-repair-proof-v1")) return error.BadProofPayload;
                        got_proof = true;
                    }
                }
                if (!got_proof) try io.sleep(.fromMilliseconds(2), .awake);
            }

            // Ordinary `svc_alpn` is STILL strictly denied before durable approval!
            try assertDialRejected(&target_ep, fixed_addr, svc_alpn);

            // Sibling stream MUST still be completely uninterrupted during active targeted repair!
            {
                try sib_st.writeAllWithOptions("sib-during-repair", .{ .timeout_ms = 2000 });
                var rx: [64]u8 = undefined;
                const n = try sib_st.readWithOptions(&rx, .{ .timeout_ms = 2000 });
                if (!std.mem.eql(u8, rx[0..n], "sib-during-repair")) return error.SiblingInterrupted;
            }

            // 3c. Application persists durable approval on disk, then enrolls target U & closes repair window.
            store.revoked = false;
            store.approved = true;
            try store.save(io);
            try host_dir.enrollPeer(target_peer, &.{});
            try host_dir.closeDirectPairingWindow(opened.window_id);

            // Closing the window MUST tear down the old pairing connection immediately!
            var closed_buf: [16]u8 = undefined;
            if (host_proof_st.readWithOptions(&closed_buf, .{ .timeout_ms = 500 })) |_| {
                return error.ExpectedRepairStreamClosed;
            } else |_| {}

            // Brand-new ordinary service connection on `svc_alpn` now succeeds with `origin == .direct`!
            var svc_fut = try io.concurrent(struct {
                fn run(ep: *net.Endpoint) !void {
                    var c = try ep.acceptConnectionWithOptions(svc_alpn, .{ .timeout_ms = 4000 });
                    defer c.close();
                    if ((c.origin() orelse return error.MissingOrigin) != .direct) return error.ExpectedDirectAfterEnroll;
                    try echoServerOne(&c);
                }
            }.run, .{&host_dir});
            var new_svc_conn = try target_ep.connectAddressWithOptions(fixed_addr, svc_alpn, .{ .timeout_ms = 4000 });
            defer new_svc_conn.close();
            try echoClient(&new_svc_conn, "repaired-fresh-svc");
            try svc_fut.await(io);

            // Sibling stream STILL alive after window close + target re-enrollment!
            {
                try sib_st.writeAllWithOptions("sib-after-repair", .{ .timeout_ms = 2000 });
                var rx: [64]u8 = undefined;
                const n = try sib_st.readWithOptions(&rx, .{ .timeout_ms = 2000 });
                if (!std.mem.eql(u8, rx[0..n], "sib-after-repair")) return error.SiblingInterruptedAfter;
            }
            sib_stop.store(true, .release);
            sib_st.finishWrite() catch {};
            try sib_srv_fut.await(io);

            // Persist a fresh revocation to disk before full Host restart.
            store.revoked = true;
            store.approved = false;
            try store.save(io);
        }

        // 3d. Restart Host Endpoint on the EXACT SAME fixed UDP port, restore revocation from disk:
        //     old window MUST NOT revive, and a fresh targeted repair window MUST work!
        try store.load(io);
        if (!store.revoked) return error.PersistenceLoadFailed;

        var host_restarted = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", fixed_port),
        });
        defer {
            host_restarted.shutdown();
            checkZeroLeaks(&host_restarted, "dir-repair-host-restarted") catch unreachable;
            host_restarted.deinit();
        }
        var restart_pair_rec = OriginRecorder{ .io = io };
        try host_restarted.registerProtocol(pair_dir_alpn, .{
            .admission_fn = OriginRecorder.admit,
            .admission_ctx = &restart_pair_rec,
            .allowed_origin = .direct_window_only,
        });
        if (store.revoked) try host_restarted.revokePeer(target_peer);

        var target_ep2 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = target_id });
        defer {
            target_ep2.shutdown();
            checkZeroLeaks(&target_ep2, "dir-target-2") catch unreachable;
            target_ep2.deinit();
        }
        // Old window from pre-restart MUST NOT revive -> rejected BEFORE AdmissionFn!
        try assertDialRejected(&target_ep2, fixed_addr, pair_dir_alpn);
        if (restart_pair_rec.calls.load(.acquire) != 0) return error.OldWindowRevivedAfterRestart;

        // Fresh targeted repair window on rebuilt Host works on the exact same UDP port!
        const w_restarted = try host_restarted.openDirectPairingWindow(.{
            .alpn = pair_dir_alpn,
            .ttl_ms = 10_000,
            .target_peer = target_peer,
        });
        var srv_r_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint, wid: u64) !void {
                var c = try ep.acceptConnectionWithOptions(pair_dir_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                const o = c.origin() orelse return error.MissingOrigin;
                if (o != .direct_window or o.direct_window.window_id != wid or !o.direct_window.targeted_repair) {
                    return error.BadRestartWindowOrigin;
                }
                try echoServerOne(&c);
            }
        }.run, .{ &host_restarted, w_restarted.window_id });
        var rc2 = try target_ep2.connectAddressWithOptions(fixed_addr, pair_dir_alpn, .{ .timeout_ms = 4000 });
        defer rc2.close();
        try echoClient(&rc2, "restarted-same-port-repair");
        try srv_r_fut.await(io);
        try host_restarted.closeDirectPairingWindow(w_restarted.window_id);
    }
    try printLine(io, "PASS 3/7 same-port Direct targeted repair window, disk persistence, sibling continuity, and restart non-revival verified", .{});

    // -----------------------------------------------------------------------
    // 4/5: SECOND REVOKE IMMEDIATE TEARDOWN + REACTOR EXPIRY + PROTOCOL REPLACE
    //      + UNTARGETED DIRECT PAIRING WINDOW
    // -----------------------------------------------------------------------
    {
        const pair_dir_alpn = "octoii.060.pair.direct2/1";
        const target_id = idFromSeed(0x88);
        const sib_id = idFromSeed(0x89);
        const fresh_id = idFromSeed(0x8a);
        const target_peer = target_id.peerId();
        const sib_peer = sib_id.peerId();

        var host2 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        });
        defer {
            host2.shutdown();
            checkZeroLeaks(&host2, "dir-sec-host") catch unreachable;
            host2.deinit();
        }
        const addr2 = try host2.address();
        var pair_rec2 = OriginRecorder{ .io = io };
        var svc_rec2 = OriginRecorder{ .io = io };
        try host2.registerProtocol(svc_alpn, .{
            .admission_fn = OriginRecorder.admit,
            .admission_ctx = &svc_rec2,
            .allowed_origin = .direct_only,
        });
        try host2.registerProtocol(pair_dir_alpn, .{
            .admission_fn = OriginRecorder.admit,
            .admission_ctx = &pair_rec2,
            .allowed_origin = .direct_window_only,
        });
        try host2.enrollPeer(sib_peer, &.{});
        try host2.revokePeer(target_peer);

        // Live sibling stream throughout second-revocation & expiry!
        var sib2 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = sib_id });
        defer {
            sib2.shutdown();
            checkZeroLeaks(&sib2, "dir-sib2") catch unreachable;
            sib2.deinit();
        }
        var sib2_stop = std.atomic.Value(bool).init(false);
        var sib2_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint, stop: *std.atomic.Value(bool)) !void {
                var c = try ep.acceptConnectionWithOptions(svc_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                var st = try c.acceptStreamWithOptions(.{ .timeout_ms = 4000 });
                defer st.close();
                var buf: [64]u8 = undefined;
                while (!stop.load(.acquire)) {
                    const n = st.readWithOptions(&buf, .{ .timeout_ms = 200 }) catch |e| switch (e) {
                        error.DeadlineExceeded => continue,
                        else => break,
                    };
                    if (n == 0) break;
                    st.writeAllWithOptions(buf[0..n], .{ .timeout_ms = 2000 }) catch break;
                }
            }
        }.run, .{ &host2, &sib2_stop });
        var sib2_conn = try sib2.connectAddressWithOptions(addr2, svc_alpn, .{ .timeout_ms = 4000 });
        defer sib2_conn.close();
        var sib2_st = try sib2_conn.openStream();
        defer sib2_st.close();

        // 4a. Second `revokePeer(target)` terminates active targeted Direct repair connection with `error.PeerRevoked`!
        const w_sec = try host2.openDirectPairingWindow(.{
            .alpn = pair_dir_alpn,
            .ttl_ms = 10_000,
            .target_peer = target_peer,
        });
        var t_ep = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = target_id });
        defer {
            t_ep.shutdown();
            checkZeroLeaks(&t_ep, "dir-sec-target") catch unreachable;
            t_ep.deinit();
        }
        var t_cli_conn = try t_ep.connectAddressWithOptions(addr2, pair_dir_alpn, .{ .timeout_ms = 4000 });
        defer t_cli_conn.close();
        var t_srv_conn = try host2.acceptConnectionWithOptions(pair_dir_alpn, .{ .timeout_ms = 4000 });
        defer t_srv_conn.close();
        var t_cli_st = try t_cli_conn.openStream();
        defer t_cli_st.close();
        try t_cli_st.writeAllWithOptions("before-second-revoke", .{ .timeout_ms = 2000 });
        var t_srv_st = try t_srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer t_srv_st.close();
        var tmp_rx: [64]u8 = undefined;
        const rn0 = try t_srv_st.readWithOptions(&tmp_rx, .{ .timeout_ms = 2000 });
        if (!std.mem.eql(u8, tmp_rx[0..rn0], "before-second-revoke")) return error.EchoMismatch;

        try host2.revokePeer(target_peer);
        if (t_srv_st.readWithOptions(&tmp_rx, .{ .timeout_ms = 1000 })) |_| {
            return error.ExpectedPeerRevokedOnSecondRevoke;
        } else |e| {
            if (e != error.PeerRevoked) return error.ExpectedPeerRevokedError;
        }
        // Old window is gone -> closing it returns `InviteNotFound` and new dial fails pre-callback.
        if (host2.closeDirectPairingWindow(w_sec.window_id) != error.InviteNotFound) return error.WindowNotInvalidatedOnSecondRevoke;
        const calls_after_sec = pair_rec2.calls.load(.acquire);
        try assertDialRejected(&t_ep, addr2, pair_dir_alpn);
        if (pair_rec2.calls.load(.acquire) != calls_after_sec) return error.RevokedWindowAcceptedNewDial;

        // Sibling stream untouched by second revoke!
        {
            try sib2_st.writeAllWithOptions("sib-after-second-revoke", .{ .timeout_ms = 2000 });
            const n = try sib2_st.readWithOptions(&tmp_rx, .{ .timeout_ms = 2000 });
            if (!std.mem.eql(u8, tmp_rx[0..n], "sib-after-second-revoke")) return error.SiblingFailedAfterSecondRevoke;
        }

        // 4b. Automatic Reactor-deadline expiry (`ttl_ms = 120`, zero polling) terminates active untargeted window!
        const w_exp = try host2.openDirectPairingWindow(.{
            .alpn = pair_dir_alpn,
            .ttl_ms = 120,
        });
        if (w_exp.targeted_repair) return error.ExpectedUntargetedWindow;
        var fresh_ep = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{ .identity = fresh_id });
        defer {
            fresh_ep.shutdown();
            checkZeroLeaks(&fresh_ep, "dir-fresh") catch unreachable;
            fresh_ep.deinit();
        }
        var f_cli_conn = try fresh_ep.connectAddressWithOptions(addr2, pair_dir_alpn, .{ .timeout_ms = 2000 });
        defer f_cli_conn.close();
        var f_srv_conn = try host2.acceptConnectionWithOptions(pair_dir_alpn, .{ .timeout_ms = 2000 });
        defer f_srv_conn.close();
        const f_orig = f_srv_conn.origin() orelse return error.MissingOrigin;
        if (f_orig != .direct_window or f_orig.direct_window.targeted_repair) return error.ExpectedUntargetedOrigin;
        var f_cli_st = try f_cli_conn.openStream();
        defer f_cli_st.close();
        try f_cli_st.writeAllWithOptions("before-expiry", .{ .timeout_ms = 2000 });
        var f_srv_st = try f_srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer f_srv_st.close();
        _ = try f_srv_st.readWithOptions(&tmp_rx, .{ .timeout_ms = 2000 });

        // Wait past 120 ms expiry -> Reactor timer tears down connection automatically!
        try io.sleep(.fromMilliseconds(220), .awake);
        if (f_srv_st.readWithOptions(&tmp_rx, .{ .timeout_ms = 400 })) |_| {
            return error.ExpectedExpiryTeardown;
        } else |_| {}
        const calls_after_exp = pair_rec2.calls.load(.acquire);
        try assertDialRejected(&fresh_ep, addr2, pair_dir_alpn);
        if (pair_rec2.calls.load(.acquire) != calls_after_exp) return error.ExpiredWindowReachedCallback;

        // 4c. Protocol replacement tears down active Direct window & prevents old-generation reuse!
        const w_rep = try host2.openDirectPairingWindow(.{
            .alpn = pair_dir_alpn,
            .ttl_ms = 10_000,
        });
        var rep_c = try fresh_ep.connectAddressWithOptions(addr2, pair_dir_alpn, .{ .timeout_ms = 2000 });
        defer rep_c.close();
        var rep_s = try host2.acceptConnectionWithOptions(pair_dir_alpn, .{ .timeout_ms = 2000 });
        defer rep_s.close();
        try host2.registerProtocol(pair_dir_alpn, .{
            .admission_fn = OriginRecorder.admit,
            .admission_ctx = &pair_rec2,
            .allowed_origin = .direct_window_only,
        });
        if (host2.closeDirectPairingWindow(w_rep.window_id) != error.InviteNotFound) return error.WindowSurvivedProtocolReplace;

        sib2_stop.store(true, .release);
        sib2_st.finishWrite() catch {};
        try sib2_fut.await(io);
    }
    try printLine(io, "PASS 4/7 Direct window second-revoke teardown, Reactor TTL expiry, untargeted pairing, and protocol-replace verified", .{});

    // -----------------------------------------------------------------------
    // 5/5: RELAY-ONLY ZERO-UDP PRESERVATION (allow_direct = false)
    // -----------------------------------------------------------------------
    {
        var ro_host = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .path_policy = .{ .allow_direct = false, .allow_relay = true },
        });
        defer {
            ro_host.shutdown();
            checkZeroLeaks(&ro_host, "relay-only-host") catch unreachable;
            ro_host.deinit();
        }
        var ro_rec = OriginRecorder{ .io = io };
        try ro_host.registerProtocol(pair_inv_alpn, .{
            .admission_fn = OriginRecorder.admit,
            .admission_ctx = &ro_rec,
            .allowed_origin = .any,
        });
        try ro_host.attachRelayHost(relay_cfg_managed);
        // Zero direct addresses exported (no UDP socket created!)
        const ro_addr = try ro_host.address();
        if (ro_addr.directEndpoints().len != 0) return error.RelayOnlyExportedDirectAddress;
        // Both sync & async Direct pairing window APIs MUST fail closed with `PathPolicyDenied`!
        if (ro_host.openDirectPairingWindow(.{ .alpn = pair_inv_alpn, .ttl_ms = 5000 }) != error.PathPolicyDenied) {
            return error.RelayOnlyAllowedDirectWindow;
        }
        if (ro_host.submitOpenDirectPairingWindow(.{ .alpn = pair_inv_alpn, .ttl_ms = 5000 }) != error.PathPolicyDenied) {
            return error.RelayOnlyAllowedAsyncDirectWindow;
        }
        // Existing F2 Relay invite still works cleanly on the Relay-only Endpoint!
        const ro_inv = try ro_host.openRelayInvite(.{ .alpn = pair_inv_alpn, .ttl_ms = 5000 });
        try ro_host.closeRelayInvite(ro_inv.invite_id, .{});
    }
    try printLine(io, "PASS 5/7 Relay-only zero-UDP denies Direct pairing windows while preserving F2 Relay invites", .{});

    // -----------------------------------------------------------------------
    // 6/7: SINGLE-LOOP NON-BLOCKING STATUS OBSERVATION (HostWaker OS pipe +
    //      poll, zero re-entrancy): Relay connecting -> online gen 1 -> sync
    //      rev 1 -> Relay restart -> online gen 2 -> resync rev 2, PLUS live
    //      dual-path tryPathStatus() (.relay -> .direct -> .relay) keeping
    //      existing stream open & immutable origin()!
    // -----------------------------------------------------------------------
    {
        const WakePipe = struct {
            rd: std.posix.fd_t,
            wr: std.posix.fd_t,
            wakes: std.atomic.Value(u32) = .init(0),

            fn open() !@This() {
                var fds: [2]std.posix.fd_t = .{ -1, -1 };
                if (std.c.pipe(&fds) != 0) return error.PipeFailed;
                const nb: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
                for (fds) |fd| {
                    const fl = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
                    if (fl < 0 or std.c.fcntl(fd, std.c.F.SETFL, fl | nb) < 0) return error.PipeFailed;
                }
                return .{ .rd = fds[0], .wr = fds[1] };
            }
            fn close(self: *@This()) void {
                _ = std.c.close(self.rd);
                _ = std.c.close(self.wr);
            }
            fn wakeFn(raw: ?*anyopaque) void {
                const self: *@This() = @ptrCast(@alignCast(raw.?));
                _ = self.wakes.fetchAdd(1, .acq_rel);
                var b: [1]u8 = .{1};
                _ = std.c.write(self.wr, &b, 1);
            }
            fn waitMs(self: *@This(), timeout_ms: i32) void {
                var pfd = [_]std.c.pollfd{.{ .fd = self.rd, .events = std.c.POLL.IN, .revents = 0 }};
                _ = std.c.poll(&pfd, 1, timeout_ms);
                var drain_b: [64]u8 = undefined;
                while (std.c.read(self.rd, &drain_b, drain_b.len) > 0) {}
            }
        };

        var wp = try WakePipe.open();
        defer wp.close();

        var obs_host = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        });
        defer {
            obs_host.setHostWaker(null) catch {};
            obs_host.shutdown();
            checkZeroLeaks(&obs_host, "obs-host") catch unreachable;
            obs_host.deinit();
        }
        var obs_rec = OriginRecorder{ .io = io };
        try obs_host.registerProtocol(svc_alpn, .{
            .admission_fn = OriginRecorder.admit,
            .admission_ctx = &obs_rec,
            .allowed_origin = .any,
        });
        try obs_host.setHostWaker(.{ .ctx = &wp, .wake_fn = WakePipe.wakeFn });

        // 6a. Non-blocking submitAttachRelayHost -> observe online gen 1 via HostWaker + tryRelayStatus!
        const att_op = try obs_host.submitAttachRelayHost(relay_cfg_managed);
        var evs: [8]net.EndpointEvent = undefined;
        var att_done = false;
        var saw_status_changed = false;
        const dl1 = std.Io.Clock.awake.now(io).nanoseconds + 6000 * std.time.ns_per_ms;
        while (!att_done) {
            const dr = obs_host.drainEvents(&evs);
            if (dr.status_changed) saw_status_changed = true;
            for (evs[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(att_op)) {
                    if (ev.op_completed.result != .relay_host_attached) return error.ExpectedRelayHostAttached;
                    att_done = true;
                }
            }
            if (!att_done and !dr.has_more and !dr.contended and obs_host.rearmHostWaker()) {
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl1) return error.DeadlineExceeded;
                wp.waitMs(200);
            }
        }
        const rs_g1 = (try obs_host.tryRelayStatus()) orelse return error.MissingTryRelayStatusGen1;
        const mc_g1 = rs_g1.managed_contacts orelse return error.MissingManagedStatusGen1;
        if (rs_g1.phase != .online or rs_g1.generation != 1 or mc_g1.bound_lease_id == 0) {
            return error.BadTryRelayStatusGen1;
        }
        const ver_g1 = obs_host.statusVersion();
        if (ver_g1 == 0 or !saw_status_changed) return error.MissingStatusChangeSignalGen1;

        // 6b. Non-blocking submitSyncRelayContacts(rev=1) -> observe applied_revision == 1!
        const sync_op1 = try obs_host.submitSyncRelayContacts(1, &.{dual_peer}, .{ .timeout_ms = 5000 });
        var sync1_done = false;
        while (!sync1_done) {
            const dr = obs_host.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(sync_op1)) {
                    const r = ev.op_completed.result.relay_contacts_synced;
                    if (r.applied_revision != 1 or r.contact_count != 1) return error.BadAsyncSync1;
                    sync1_done = true;
                }
            }
            if (!sync1_done and !dr.has_more and !dr.contended and obs_host.rearmHostWaker()) {
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl1) return error.DeadlineExceeded;
                wp.waitMs(200);
            }
        }
        const rs_s1 = (try obs_host.tryRelayStatus()) orelse return error.MissingTryRelayStatusSync1;
        if (rs_s1.managed_contacts.?.applied_revision != 1 or obs_host.statusVersion() <= ver_g1) {
            return error.TryRelayStatusMissedSync1;
        }

        // 6c. Restart managed Relay -> observe recovery to gen 2 (applied_revision drops to 0 on new lease!)
        //     strictly via HostWaker wakeups + tryRelayStatus() (zero blocking status calls!).
        const ver_before_restart = obs_host.statusVersion();
        try sendCmdAndWaitAck(io, "CMD:RESTART_MANAGED_RELAY", "OK:RESTARTED");
        var saw_gen2_unsynced = false;
        const dl2 = std.Io.Clock.awake.now(io).nanoseconds + 6000 * std.time.ns_per_ms;
        while (!saw_gen2_unsynced) {
            const dr = obs_host.drainEvents(&evs);
            if (dr.status_changed or obs_host.statusVersion() != ver_before_restart) {
                if (try obs_host.tryRelayStatus()) |st_now| {
                    if (st_now.phase == .online and st_now.generation >= 2) {
                        if (st_now.managed_contacts) |mc_now| {
                            if (mc_now.bound_lease_id != 0 and mc_now.applied_revision == 0) {
                                saw_gen2_unsynced = true;
                            }
                        }
                    }
                }
            }
            if (!saw_gen2_unsynced and !dr.has_more and !dr.contended and obs_host.rearmHostWaker()) {
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl2) return error.DeadlineExceeded;
                wp.waitMs(200);
            }
        }

        // Re-sync rev 2 on gen 2 -> observe applied_revision == 2 non-blockingly!
        const sync_op2 = try obs_host.submitSyncRelayContacts(2, &.{dual_peer}, .{ .timeout_ms = 5000 });
        var sync2_done = false;
        while (!sync2_done) {
            const dr = obs_host.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(sync_op2)) {
                    const r = ev.op_completed.result.relay_contacts_synced;
                    if (r.applied_revision != 2) return error.BadAsyncSync2;
                    sync2_done = true;
                }
            }
            if (!sync2_done and !dr.has_more and !dr.contended and obs_host.rearmHostWaker()) {
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl2) return error.DeadlineExceeded;
                wp.waitMs(200);
            }
        }
        const rs_s2 = (try obs_host.tryRelayStatus()) orelse return error.MissingTryRelayStatusSync2;
        if (rs_s2.generation < 2 or rs_s2.managed_contacts.?.applied_revision != 2) {
            return error.TryRelayStatusMissedSync2;
        }
        if (wp.wakes.load(.acquire) == 0) return error.ExpectedHostWakerFires;

        // 6d. Dual-path live switch observed non-blockingly via `tryPathStatus()` + `status_changed`:
        //     stream stays open across Relay -> Direct -> Relay while `origin()` stays immutable!
        var wp2 = try WakePipe.open();
        defer wp2.close();
        var srv_obs = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        });
        defer {
            srv_obs.shutdown();
            checkZeroLeaks(&srv_obs, "srv-obs") catch unreachable;
            srv_obs.deinit();
        }
        var cli_obs = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = dual_id,
            .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        });
        defer {
            cli_obs.setHostWaker(null) catch {};
            cli_obs.shutdown();
            checkZeroLeaks(&cli_obs, "cli-obs") catch unreachable;
            cli_obs.deinit();
        }
        var srv_obs_rec = OriginRecorder{ .io = io };
        try srv_obs.registerProtocol(svc_alpn, .{
            .admission_fn = OriginRecorder.admit,
            .admission_ctx = &srv_obs_rec,
            .allowed_origin = .any,
        });
        try cli_obs.setHostWaker(.{ .ctx = &wp2, .wake_fn = WakePipe.wakeFn });
        const srv_obs_local = (try srv_obs.address()).directEndpoints()[0].address;
        const cli_obs_bind = try cli_obs.prepareOutbound(.ip4);
        const cli_obs_local = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = cli_obs_bind.ip4.port } };
        try srv_obs.attachRelay(.{
            .address = static_addr,
            .server_name = "localhost",
            .ca_file = cert_path_z,
        }, .{ .remote = dual_peer, .logical = cli_obs_local, .role = .listener, .initial = .relay });
        try cli_obs.attachRelayPeers(.{
            .address = static_addr,
            .server_name = "localhost",
            .ca_file = cert_path_z,
        }, &.{.{ .remote = host_peer, .listen_address = srv_obs_local, .dial_address = srv_obs_local, .initial = .relay }});
        try cli_obs.enrollPeer(host_peer, &.{.{ .address = srv_obs_local }});

        var srv_echo_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint) !void {
                var c = try ep.acceptConnectionWithOptions(svc_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                var st = try c.acceptStreamWithOptions(.{ .timeout_ms = 4000 });
                defer st.close();
                var b: [64]u8 = undefined;
                while (true) {
                    const n = st.readWithOptions(&b, .{ .timeout_ms = 3000 }) catch break;
                    if (n == 0) break;
                    st.writeAllWithOptions(b[0..n], .{ .timeout_ms = 3000 }) catch break;
                }
            }
        }.run, .{&srv_obs});

        var cc = try cli_obs.connectWithOptions(host_peer, svc_alpn, .{ .timeout_ms = 4000 });
        defer cc.close();
        const cc_orig = cc.origin() orelse return error.MissingOrigin;
        if (cc_orig != .relay) return error.ExpectedRelayOrigin;
        if (((try cc.tryPathStatus()) orelse return error.MissingTryPathStatus).active != .relay) return error.ExpectedRelayTryPath;

        var st = try cc.openStream();
        defer st.close();
        try st.writeAllWithOptions("obs-relay-1", .{ .timeout_ms = 2000 });
        var rx: [64]u8 = undefined;
        var rn = try st.readWithOptions(&rx, .{ .timeout_ms = 2000 });
        if (!std.mem.eql(u8, rx[0..rn], "obs-relay-1")) return error.EchoMismatch;

        // Clear dirty flag and switch Relay -> Direct -> verify `status_changed` + `tryPathStatus().active == .direct`!
        _ = cli_obs.drainEvents(&evs);
        const v_pre_sw = cli_obs.statusVersion();
        try srv_obs.selectPath(.direct);
        try cli_obs.selectPath(.direct);
        const dr_sw = cli_obs.drainEvents(&evs);
        if (!dr_sw.status_changed or cli_obs.statusVersion() <= v_pre_sw) return error.ExpectedPathSwitchStatusChange;
        if (((try cc.tryPathStatus()) orelse return error.MissingTryPathStatus).active != .direct) return error.ExpectedDirectTryPath;
        if (!cc_orig.eql(cc.origin().?)) return error.OriginMutated;

        try st.writeAllWithOptions("obs-direct-2", .{ .timeout_ms = 2000 });
        rn = try st.readWithOptions(&rx, .{ .timeout_ms = 2000 });
        if (!std.mem.eql(u8, rx[0..rn], "obs-direct-2")) return error.EchoMismatch;

        // Switch Direct -> Relay -> verify `status_changed` + `tryPathStatus().active == .relay` on SAME open stream!
        const v_pre_fb = cli_obs.statusVersion();
        try srv_obs.selectPath(.relay);
        try cli_obs.selectPath(.relay);
        const dr_fb = cli_obs.drainEvents(&evs);
        if (!dr_fb.status_changed or cli_obs.statusVersion() <= v_pre_fb) return error.ExpectedPathFallbackStatusChange;
        if (((try cc.tryPathStatus()) orelse return error.MissingTryPathStatus).active != .relay) return error.ExpectedRelayTryPathFallback;

        try st.writeAllWithOptions("obs-relay-3", .{ .timeout_ms = 2000 });
        try st.finishWrite();
        rn = try st.readWithOptions(&rx, .{ .timeout_ms = 2000 });
        if (!std.mem.eql(u8, rx[0..rn], "obs-relay-3")) return error.EchoMismatch;
        try srv_echo_fut.await(io);
    }
    try printLine(io, "PASS 6/7 single-loop HostWaker non-blocking Relay & dual-path observation verified across gen 1->2 & path switches", .{});

    // -----------------------------------------------------------------------
    // 7/7: ORDINARY DIRECT DISCONNECT + FRESH AUTHENTICATED RE-DIAL
    //      (ZERO AUTOMATIC REPLAY OF UNACKNOWLEDGED DATA!)
    // -----------------------------------------------------------------------
    {
        var d_srv1 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
        });
        const d_addr = try d_srv1.address();
        const d_port: u16 = switch (d_addr.directEndpoints()[0].address) {
            .ip4 => |a| a.port,
            .ip6 => |a| a.port,
        };
        var d_rec1 = OriginRecorder{ .io = io };
        try d_srv1.registerProtocol(svc_alpn, .{
            .admission_fn = OriginRecorder.admit,
            .admission_ctx = &d_rec1,
            .allowed_origin = .direct_only,
        });

        var d_cli = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = direct_id,
        });
        defer {
            d_cli.shutdown();
            checkZeroLeaks(&d_cli, "direct-redial-cli") catch unreachable;
            d_cli.deinit();
        }

        // 7a. Establish ordinary Direct connection, exchange msg-1, then abruptly shut down server!
        var srv1_stop = std.atomic.Value(bool).init(false);
        var srv1_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint, io_v: std.Io, stop: *std.atomic.Value(bool)) !void {
                var c = try ep.acceptConnectionWithOptions(svc_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                var st = try c.acceptStreamWithOptions(.{ .timeout_ms = 4000 });
                defer st.close();
                var b: [64]u8 = undefined;
                const n = try st.readWithOptions(&b, .{ .timeout_ms = 3000 });
                if (!std.mem.eql(u8, b[0..n], "direct-msg-1")) return error.BadMsg1;
                try st.writeAllWithOptions("ack-msg-1", .{ .timeout_ms = 3000 });
                while (!stop.load(.acquire)) {
                    io_v.sleep(.fromMilliseconds(2), .awake) catch break;
                }
            }
        }.run, .{ &d_srv1, io, &srv1_stop });

        var c1 = try d_cli.connectAddressWithOptions(d_addr, svc_alpn, .{ .timeout_ms = 4000 });
        const c1_orig = c1.origin() orelse return error.MissingOrigin;
        if (c1_orig != .direct) return error.ExpectedDirectOrigin;
        if (((try c1.tryPathStatus()) orelse return error.MissingTryPathStatus).active != .direct) return error.ExpectedDirectTryPath;
        var s1 = try c1.openStream();
        try s1.writeAllWithOptions("direct-msg-1", .{ .timeout_ms = 3000 });
        var rx: [64]u8 = undefined;
        const rn1 = try s1.readWithOptions(&rx, .{ .timeout_ms = 3000 });
        if (!std.mem.eql(u8, rx[0..rn1], "ack-msg-1")) return error.BadAck1;

        // Watch connection loss non-blockingly and shut down server 1!
        const watch_op = try d_cli.submitWatchConnection(&c1);
        srv1_stop.store(true, .release);
        d_srv1.shutdown();
        srv1_fut.await(io) catch {};
        checkZeroLeaks(&d_srv1, "direct-redial-srv1") catch unreachable;
        d_srv1.deinit();

        // Attempt an unacknowledged write on the dead Direct connection -> MUST NOT be auto-replayed!
        s1.writeAllWithOptions("unacked-must-not-replay", .{ .timeout_ms = 400 }) catch {};
        var evs: [8]net.EndpointEvent = undefined;
        var saw_lost = false;
        const dl_lost = std.Io.Clock.awake.now(io).nanoseconds + 3000 * std.time.ns_per_ms;
        while (!saw_lost) {
            const dr = d_cli.drainEvents(&evs);
            for (evs[0..dr.count]) |ev| {
                if (ev.op_completed.op_id.eql(watch_op)) {
                    if (ev.op_completed.result != .connection_watch or
                        ev.op_completed.result.connection_watch != .connection_lost)
                    {
                        return error.ExpectedConnectionLostWatch;
                    }
                    saw_lost = true;
                }
            }
            if (!saw_lost) {
                if (std.Io.Clock.awake.now(io).nanoseconds >= dl_lost) return error.DeadlineExceeded;
                try io.sleep(.fromMilliseconds(5), .awake);
            }
        }
        s1.close();
        c1.close();
        if (try c1.tryPathStatus() != null) return error.ClosedDirectConnStillHasPathStatus;

        // 7b. Restart server on the exact same UDP port; application explicitly opens a FRESH
        //     authenticated Direct connection and sends "direct-msg-2-fresh" -> zero auto-replay!
        var d_srv2 = try net.Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
            .identity = host_id,
            .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", d_port),
        });
        defer {
            d_srv2.shutdown();
            checkZeroLeaks(&d_srv2, "direct-redial-srv2") catch unreachable;
            d_srv2.deinit();
        }
        var d_rec2 = OriginRecorder{ .io = io };
        try d_srv2.registerProtocol(svc_alpn, .{
            .admission_fn = OriginRecorder.admit,
            .admission_ctx = &d_rec2,
            .allowed_origin = .direct_only,
        });
        var srv2_fut = try io.concurrent(struct {
            fn run(ep: *net.Endpoint) !void {
                var c = try ep.acceptConnectionWithOptions(svc_alpn, .{ .timeout_ms = 4000 });
                defer c.close();
                if ((c.origin() orelse return error.MissingOrigin) != .direct) return error.ExpectedDirectOrigin2;
                var st = try c.acceptStreamWithOptions(.{ .timeout_ms = 4000 });
                defer st.close();
                var b: [64]u8 = undefined;
                const n = try st.readWithOptions(&b, .{ .timeout_ms = 3000 });
                // Must receive ONLY the fresh application write — NEVER "unacked-must-not-replay"!
                if (!std.mem.eql(u8, b[0..n], "direct-msg-2-fresh")) return error.UnexpectedReplayOnFreshConn;
                try st.writeAllWithOptions("ack-msg-2", .{ .timeout_ms = 3000 });
                try st.finishWrite();
                var sink: [1]u8 = undefined;
                _ = st.readWithOptions(&sink, .{ .timeout_ms = 1000 }) catch {};
            }
        }.run, .{&d_srv2});

        var c2 = try d_cli.connectAddressWithOptions(d_addr, svc_alpn, .{ .timeout_ms = 4000 });
        defer c2.close();
        var s2 = try c2.openStream();
        defer s2.close();
        try s2.writeAllWithOptions("direct-msg-2-fresh", .{ .timeout_ms = 3000 });
        try s2.finishWrite();
        const rn2 = try s2.readWithOptions(&rx, .{ .timeout_ms = 3000 });
        if (!std.mem.eql(u8, rx[0..rn2], "ack-msg-2")) return error.BadAck2;
        try srv2_fut.await(io);
    }
    try printLine(io, "PASS 7/7 ordinary Direct disconnect reported ConnectionLost with zero automatic replay and fresh re-dial succeeded", .{});
    try printLine(io, "PASS_ALL_060_ORIGIN_REPAIR", .{});
}
