// Real OS kernel interface deletion & recreation E2E probe (0.4.0 E2 Slice 2).
// Invoked inside the isolated ARM64 Linux VM (`experiments/linux/vz_arm64.sh --mode path-policy`)
// with a real kernel transient interface (e.g. `octoii0` dummy/veth) and a live standalone
// Go `octoii-relay` listening on `0.0.0.0:<relay_port>` continuously across interface deletion.
//
// Usage: exp-if-disappear <iface_name> <ipv4_addr> <relay_port> <ca_pem_path>
// Control protocol on stdout/stdin:
//   stdout 'D' -> driver runs real `ip link del <iface_name>`, writes 'D' to stdin
//   stdout 'R' -> driver runs real `ip link add <iface_name> ...`, writes 'R' to stdin
const std = @import("std");
const net = @import("octoii_net");

const Address = std.Io.net.IpAddress;
const alpn_direct = "octoii.e2.if-direct/v1";
const alpn_relay = "octoii.e2.if-relay/v1";
const io_opts = net.IoOptions{ .timeout_ms = 4000 };

fn admitAll(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
    return .admit;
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

fn waitRelayNotOnline(io: std.Io, ep: *net.Endpoint, timeout_ms: u64) !void {
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, @intCast(timeout_ms)) * std.time.ns_per_ms;
    while (true) {
        const st = ep.relayStatus() orelse return error.MissingRelayStatus;
        if (st.phase != .online and st.last_error != null and st.last_error.? == error.InterfaceNotFound) return;
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline) return error.RelayDidNotDropOnInterfaceDelete;
        try io.sleep(.fromMilliseconds(15), .awake);
    }
}

fn waitRelayOnlineGen(io: std.Io, ep: *net.Endpoint, min_gen: u64, timeout_ms: u64) !void {
    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, @intCast(timeout_ms)) * std.time.ns_per_ms;
    while (true) {
        const st = ep.relayStatus() orelse return error.MissingRelayStatus;
        if (st.phase == .online and st.generation >= min_gen) return;
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline) return error.RelayDidNotRecoverAfterInterfaceRecreate;
        try io.sleep(.fromMilliseconds(20), .awake);
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 5) return error.InvalidArguments;

    const iface_name = args[1];
    const ipv4_str = args[2];
    const relay_port = try std.fmt.parseInt(u16, args[3], 10);
    const ca_path = try init.arena.allocator().dupeSentinel(u8, args[4], 0);
    const parsed_ip4 = try std.Io.net.Ip4Address.parse(ipv4_str, 0);
    const listen_addr = Address{ .ip4 = parsed_ip4 };
    const relay_addr = Address{ .ip4 = .{ .bytes = parsed_ip4.bytes, .port = relay_port } };

    // Bind a real 127.0.0.1 loopback UDP trap socket + positive self-check drain.
    var trap_sock: ?std.Io.net.Socket = try (Address{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer if (trap_sock) |s| s.close(io);
    const trap_addr = trap_sock.?.address;
    {
        const p = try (Address{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
        defer p.close(io);
        try p.send(io, &trap_addr, "trap-ok");
        var pfd = [1]std.posix.pollfd{.{ .fd = trap_sock.?.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        if ((try std.posix.poll(&pfd, 500)) != 1) return error.TrapSelfCheckFailed;
        var drain: [32]u8 = undefined;
        _ = try trap_sock.?.receive(io, &drain);
    }

    // 1. Direct UDP endpoints strictly pinned to real Linux transient interface `iface_name`.
    var dir_srv = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = alloc }, .{
        .identity = try net.Identity.fromSeed(@splat(0x71)),
        .listen_address = listen_addr,
        .path_policy = .{ .required_interface = iface_name },
    });
    defer dir_srv.deinit();
    try dir_srv.registerProtocol(alpn_direct, .{ .admission_fn = admitAll });

    var dir_cli = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = alloc }, .{
        .identity = try net.Identity.fromSeed(@splat(0x72)),
        .path_policy = .{ .required_interface = iface_name },
    });
    defer dir_cli.deinit();

    // Phase 1a: Direct UDP QUIC succeeds strictly on `iface_name`.
    const dir_pa = try dir_srv.address();
    {
        var c1 = try dir_cli.connectAddressWithOptions(dir_pa, alpn_direct, io_opts);
        defer c1.close();
        var s1 = try dir_srv.acceptConnectionWithOptions(alpn_direct, io_opts);
        defer s1.close();
        try echoRoundtrip(io, &c1, &s1, "phase1-direct-pinned");
        c1.close();
        s1.close();
    }

    // Cross-interface negative control: pinned to non-loopback `iface_name` targeting 127.0.0.1 trap MUST send 0 packets!
    var trap_pa = net.PeerAddress.fromPeerId(dir_srv.peerId());
    try trap_pa.addDirect(trap_addr, null);
    if (dir_cli.connectAddressWithOptions(trap_pa, alpn_direct, .{ .timeout_ms = 250 })) |u| {
        var cu = u;
        cu.close();
        return error.UnexpectedCrossInterfaceLoopbackSuccess;
    } else |_| {}

    // 2. Relay-only + OS-pinned endpoints (`allow_direct = false`, `required_interface = iface_name`)
    //    connecting to standalone Go `octoii-relay` (seeds 0x41 / 0x42 pre-allowed by driver).
    var rel_srv = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = alloc }, .{
        .identity = try net.Identity.fromSeed(@splat(0x41)),
        .path_policy = .{ .allow_direct = false, .required_interface = iface_name },
    });
    defer rel_srv.deinit();
    try rel_srv.registerProtocol(alpn_relay, .{ .admission_fn = admitAll });

    var rel_cli = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = alloc }, .{
        .identity = try net.Identity.fromSeed(@splat(0x42)),
        .path_policy = .{ .allow_direct = false, .required_interface = iface_name },
    });
    defer rel_cli.deinit();

    const relay_cfg = net.RelayConfig{
        .address = relay_addr,
        .server_name = "localhost",
        .ca_file = ca_path,
        .path = "/relay",
        .timeout_ms = 2000,
        .reconnect = .{
            .initial_ms = 60,
            .max_ms = 200,
            .max_attempts = 40,
        },
    };
    try rel_srv.attachRelay(relay_cfg, .{
        .remote = rel_cli.peerId(),
        .logical = Address{ .ip4 = .loopback(1) },
        .role = .listener,
        .initial = .relay,
    });
    try rel_cli.attachRelay(relay_cfg, .{
        .remote = rel_srv.peerId(),
        .logical = Address{ .ip4 = .loopback(2) },
        .role = .dialer,
        .initial = .relay,
    });

    // Phase 1b: Relay-only + OS-pinned QUIC succeeds on gen=1.
    var rc1 = try rel_cli.connectWithOptions(rel_srv.peerId(), alpn_relay, .{ .timeout_ms = 4000 });
    defer rc1.close();
    var rs1 = try rel_srv.acceptConnectionWithOptions(alpn_relay, io_opts);
    defer rs1.close();
    try echoRoundtrip(io, &rc1, &rs1, "phase1-relay-pinned");
    std.debug.print("[if-disappear] phase 1 ok: direct UDP + Relay TCP both live on {s} ({s})\n", .{ iface_name, ipv4_str });

    // Signal guest driver to run REAL `ip link del <iface_name>`!
    try std.Io.File.stdout().writeStreamingAll(io, "D");
    try readControlByte(io, 'D', 10000);

    // Phase 2: Interface ACTUALLY DELETED from Linux kernel while octoii-relay stays UP on 0.0.0.0!
    dir_srv.networkChanged();
    dir_cli.networkChanged();
    rel_srv.networkChanged();
    rel_cli.networkChanged();

    // Direct UDP dial MUST fail closed with InterfaceNotFound (both on deleted IP and 127.0.0.1 trap).
    if (dir_cli.connectAddressWithOptions(dir_pa, alpn_direct, .{ .timeout_ms = 400 })) |u| {
        var cu = u;
        cu.close();
        return error.ExpectedInterfaceNotFoundDirect;
    } else |e| if (e != error.InterfaceNotFound) return e;

    if (dir_cli.connectAddressWithOptions(trap_pa, alpn_direct, .{ .timeout_ms = 400 })) |u| {
        var cu = u;
        cu.close();
        return error.ExpectedInterfaceNotFoundTrap;
    } else |e| if (e != error.InterfaceNotFound) return e;

    // Active Relay WSS sessions MUST immediately drop to backoff with InterfaceNotFound and stay down
    // across retry attempts even though octoii-relay is still listening!
    try waitRelayNotOnline(io, &rel_srv, 3000);
    try waitRelayNotOnline(io, &rel_cli, 3000);
    try io.sleep(.fromMilliseconds(200), .awake);
    const mid_st = rel_cli.relayStatus() orelse return error.MissingRelayStatus;
    if (mid_st.phase == .online or mid_st.last_error == null or mid_st.last_error.? != error.InterfaceNotFound) {
        return error.RelayBypassedMissingInterface;
    }
    rc1.close();
    rs1.close();
    std.debug.print("[if-disappear] phase 2 ok: real kernel deletion of {s} enforced InterfaceNotFound on direct UDP + Relay TCP (attempts={d})\n", .{ iface_name, mid_st.attempts });

    // Signal guest driver to recreate `<iface_name>` with a brand-new kernel ifindex!
    try std.Io.File.stdout().writeStreamingAll(io, "R");
    try readControlByte(io, 'R', 10000);

    // Phase 3: Interface recreated with new kernel ifindex -> networkChanged() re-pins & recovers!
    dir_srv.networkChanged();
    dir_cli.networkChanged();
    rel_srv.networkChanged();
    rel_cli.networkChanged();

    // Direct UDP re-pins to the new ifindex and fresh QUIC handshake + echo succeeds!
    {
        var c2 = try dir_cli.connectAddressWithOptions(dir_pa, alpn_direct, io_opts);
        defer c2.close();
        var s2 = try dir_srv.acceptConnectionWithOptions(alpn_direct, io_opts);
        defer s2.close();
        try echoRoundtrip(io, &c2, &s2, "phase3-direct-recovered");
        c2.close();
        s2.close();
    }

    // Relay-only pinned endpoints automatically reconnect onto generation >= 2 pinned to new ifindex!
    try waitRelayOnlineGen(io, &rel_srv, 2, 10000);
    try waitRelayOnlineGen(io, &rel_cli, 2, 10000);
    {
        var rc2 = try rel_cli.connectWithOptions(rel_srv.peerId(), alpn_relay, .{ .timeout_ms = 4000 });
        defer rc2.close();
        var rs2 = try rel_srv.acceptConnectionWithOptions(alpn_relay, io_opts);
        defer rs2.close();
        try echoRoundtrip(io, &rc2, &rs2, "phase3-relay-recovered-gen2");
        rc2.close();
        rs2.close();
    }

    // Confirm 127.0.0.1 loopback UDP trap received ZERO packets across all 3 phases!
    var pfd = [1]std.posix.pollfd{.{ .fd = trap_sock.?.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if ((try std.posix.poll(&pfd, 50)) != 0) return error.TrapReceivedCrossInterfacePacket;

    // Close all remaining handles and run explicit shutdown -> budget check -> deinit -> socket close
    // BEFORE reporting cleanup completion. Driver declares PASS only after verifying exit status & logs.
    rc1.close();
    rs1.close();
    dir_cli.shutdown();
    dir_srv.shutdown();
    rel_cli.shutdown();
    rel_srv.shutdown();
    for ([_]*net.Endpoint{ &dir_cli, &dir_srv, &rel_cli, &rel_srv }) |ep| {
        const snap = ep.budgetSnapshot();
        if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_workers != 0 or snap.active_timers != 0) {
            return error.BudgetLeak;
        }
    }
    dir_cli.deinit();
    dir_srv.deinit();
    rel_cli.deinit();
    rel_srv.deinit();
    if (trap_sock) |s| {
        s.close(io);
        trap_sock = null;
    }
    std.debug.print("PROBE_CLEANUP_COMPLETE iface={s} direct_udp=ok relay_tcp_gen=1->2 trap_packets=0 budgets=0\n", .{iface_name});
}
