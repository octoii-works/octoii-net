// Real ICE over Impaired Loopback Proxy Verification.
//
// Reuses:
//   - 4C deterministic user-space `ImpairmentCore` (`experiments/impairment.zig`)
//   - 4D controlled loopback UDP port-mapping (`typ host` stripped on signaling so
//     ONLY proxy-mapped `typ srflx` ports `ext_a <-> ext_b` are negotiated and used)
//   - Pinned unmodified `libjuice 1.7.6`
//   - SDK QUIC (`octoii_net`) + standalone Go WSS Relay (`TestStandalone`)
//
// Strictly loopback-only (`127.0.0.1`): does NOT touch real LAN, public STUN/NAT,
// mobile networks, or OS network settings. Every direct measurement verifies both
// `pathStatus().active == .direct` before & after AND positive bidirectional proxy
// counters (`c2s_tx_delta > 0` and `s2c_tx_delta > 0`) so Relay echoes can NEVER be
// miscounted as direct ICE traffic.
const std = @import("std");
const c = @import("c_openssl");
const net = @import("octoii_net");
const imp = @import("impairment");

const IpAddress = std.Io.net.IpAddress;
const alpn = "octoii-ice-imp/v1";
const base_seed: u64 = 0x4d_1ce0_2026_0001;
const io_timeout = net.IoOptions{ .timeout_ms = 6_000 };

// Probe tuning for impaired links (up to 40 ms OWD / 80 ms base RTT + 48 ms queue):
// 220 ms probe timeout avoids spurious demotion on healthy impaired links while still
// detecting MTU drops or blackholes in ~500-800 ms (fail_after = 2).
const impaired_checks = net.AutoPathConfig{
    .interval_ms = 250,
    .timeout_ms = 220,
    .min_dwell_ms = 500,
    .promote_after = 2,
    .fail_after = 2,
};

// ============================================================================
// Self-Built RFC 8489 Loopback UDP STUN Server (127.0.0.1 ONLY)
// ============================================================================

const stun_magic_cookie: u32 = 0x2112A442;
const stun_magic_bytes: [4]u8 = .{ 0x21, 0x12, 0xA4, 0x42 };

const LocalStunServer = struct {
    io: std.Io,
    alloc: std.mem.Allocator,
    sock: std.Io.net.Socket,
    stop_flag: std.atomic.Value(bool) = .init(false),
    requests_rx: std.atomic.Value(u64) = .init(0),
    worker: ?std.Io.Future(void) = null,

    fn start(io: std.Io, alloc: std.mem.Allocator) !*LocalStunServer {
        const self = try alloc.create(LocalStunServer);
        errdefer alloc.destroy(self);
        const sock = try (IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer sock.close(io);
        self.* = .{ .io = io, .alloc = alloc, .sock = sock };
        self.worker = try io.concurrent(LocalStunServer.runLoop, .{self});
        return self;
    }

    fn address(self: *const LocalStunServer) IpAddress {
        return self.sock.address;
    }

    fn stopAndDeinit(self: *LocalStunServer) void {
        self.stop_flag.store(true, .release);
        if (self.worker) |*fut| {
            fut.await(self.io);
            self.worker = null;
        }
        self.sock.close(self.io);
        self.alloc.destroy(self);
    }

    fn runLoop(self: *LocalStunServer) void {
        var rx_buf: [2048]u8 = undefined;
        while (!self.stop_flag.load(.acquire)) {
            const msg = self.sock.receiveTimeout(self.io, &rx_buf, .{
                .duration = .{ .clock = .awake, .raw = .fromMilliseconds(10) },
            }) catch continue;
            if (msg.data.len < 20) continue;
            if (std.mem.readInt(u16, msg.data[0..2], .big) != 0x0001) continue;
            if (!std.mem.eql(u8, msg.data[4..8], &stun_magic_bytes)) continue;
            _ = self.requests_rx.fetchAdd(1, .acq_rel);

            var resp: [32]u8 = @splat(0);
            std.mem.writeInt(u16, resp[0..2], 0x0101, .big);
            std.mem.writeInt(u16, resp[2..4], 12, .big);
            @memcpy(resp[4..8], &stun_magic_bytes);
            @memcpy(resp[8..20], msg.data[8..20]);
            std.mem.writeInt(u16, resp[20..22], 0x0020, .big);
            std.mem.writeInt(u16, resp[22..24], 8, .big);
            resp[25] = 0x01;
            const xport: u16 = msg.from.getPort() ^ @as(u16, @truncate(stun_magic_cookie >> 16));
            std.mem.writeInt(u16, resp[26..28], xport, .big);
            const v4 = msg.from.ip4;
            for (0..4) |i| resp[28 + i] = v4.bytes[i] ^ stun_magic_bytes[i];
            self.sock.send(self.io, &msg.from, &resp) catch {};
        }
    }
};

// ============================================================================
// Impaired Loopback ICE Port-Mapping Proxy (Reusing 4C `imp.ImpairmentCore`)
// ============================================================================
//
// Gives Client (`host_a`) mapped port `ext_a` and Server (`host_b`) mapped port `ext_b`
// via `LocalStunServer`. Signaling strips `typ host`, so `libjuice` negotiates ONLY
// `ext_a <-> ext_b`. Every single peer-to-peer packet (ICE STUN checks, 1200 B probes,
// QUIC control/interactive/bulk frames) passes through `imp.ImpairmentCore` (c2s & s2c).

const WirePacketKind = enum {
    stun,
    probe,
    quic,
    other,
};

/// Classify wire UDP payloads per RFC 7983 / `src/ice/packets.zig` demux rules so
/// actual QUIC datagrams are counted strictly separately from STUN checks and 1200 B probes.
fn classifyWirePacket(data: []const u8) WirePacketKind {
    if (data.len == 0) return .other;
    if ((data[0] & 0xC0) == 0) {
        if (data.len == 1200 and std.mem.eql(u8, data[4..8], "OCP1")) return .probe;
        if (data.len >= 20 and std.mem.eql(u8, data[4..8], &stun_magic_bytes)) return .stun;
        return .other;
    }
    return .quic;
}

const DeliveryCounters = struct {
    c2s_quic: u64 = 0,
    s2c_quic: u64 = 0,
    c2s_probe: u64 = 0,
    s2c_probe: u64 = 0,
    c2s_stun: u64 = 0,
    s2c_stun: u64 = 0,
    send_errors: u64 = 0,

    fn delta(after: DeliveryCounters, before: DeliveryCounters) DeliveryCounters {
        return .{
            .c2s_quic = after.c2s_quic - before.c2s_quic,
            .s2c_quic = after.s2c_quic - before.s2c_quic,
            .c2s_probe = after.c2s_probe - before.c2s_probe,
            .s2c_probe = after.s2c_probe - before.s2c_probe,
            .c2s_stun = after.c2s_stun - before.c2s_stun,
            .s2c_stun = after.s2c_stun - before.s2c_stun,
            .send_errors = after.send_errors - before.send_errors,
        };
    }
};

const ImpairedIceMapper = struct {
    io: std.Io,
    alloc: std.mem.Allocator,
    stun_server_addr: IpAddress,
    stun_in_a: std.Io.net.Socket,
    stun_in_b: std.Io.net.Socket,
    ext_a: std.Io.net.Socket,
    ext_b: std.Io.net.Socket,
    addr_mu: std.Io.Mutex = .init,
    host_a: ?IpAddress = null,
    host_b: ?IpAddress = null,
    core_mu: std.Io.Mutex = .init,
    core: *imp.ImpairmentCore,
    delivered: DeliveryCounters = .{},
    stop_flag: std.atomic.Value(bool) = .init(false),
    workers: std.Io.Group = .init,

    fn start(
        io: std.Io,
        alloc: std.mem.Allocator,
        stun_server_addr: IpAddress,
        spec: imp.ImpairmentSpec,
        initial_blackhole: bool,
    ) !*ImpairedIceMapper {
        const self = try alloc.create(ImpairedIceMapper);
        errdefer alloc.destroy(self);

        const core = try imp.ImpairmentCore.init(alloc, spec);
        errdefer core.deinit(alloc);
        core.blackhole = initial_blackhole;

        const lo: IpAddress = .{ .ip4 = .loopback(0) };
        const s_a = try lo.bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer s_a.close(io);
        const s_b = try lo.bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer s_b.close(io);
        const e_a = try lo.bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer e_a.close(io);
        const e_b = try lo.bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer e_b.close(io);

        self.* = .{
            .io = io,
            .alloc = alloc,
            .stun_server_addr = stun_server_addr,
            .stun_in_a = s_a,
            .stun_in_b = s_b,
            .ext_a = e_a,
            .ext_b = e_b,
            .core = core,
        };
        try self.workers.concurrent(io, ImpairedIceMapper.runStunIn, .{ self, true });
        try self.workers.concurrent(io, ImpairedIceMapper.runStunIn, .{ self, false });
        try self.workers.concurrent(io, ImpairedIceMapper.runExt, .{ self, true });
        try self.workers.concurrent(io, ImpairedIceMapper.runExt, .{ self, false });
        try self.workers.concurrent(io, ImpairedIceMapper.runDeliveryPump, .{self});
        return self;
    }

    fn stopAndDeinit(self: *ImpairedIceMapper) imp.ImpairmentCounters {
        self.stop_flag.store(true, .release);
        self.workers.await(self.io) catch {};
        const stats = self.snapshot();
        self.stun_in_a.close(self.io);
        self.stun_in_b.close(self.io);
        self.ext_a.close(self.io);
        self.ext_b.close(self.io);
        self.core.deinit(self.alloc);
        self.alloc.destroy(self);
        return stats;
    }

    fn snapshot(self: *ImpairedIceMapper) imp.ImpairmentCounters {
        self.core_mu.lockUncancelable(self.io);
        defer self.core_mu.unlock(self.io);
        return self.core.counters;
    }

    fn deliverySnapshot(self: *ImpairedIceMapper) DeliveryCounters {
        self.core_mu.lockUncancelable(self.io);
        defer self.core_mu.unlock(self.io);
        return self.delivered;
    }

    fn setBlackhole(self: *ImpairedIceMapper, enabled: bool) void {
        self.core_mu.lockUncancelable(self.io);
        defer self.core_mu.unlock(self.io);
        self.core.blackhole = enabled;
    }

    fn setMtu(self: *ImpairedIceMapper, ip_mtu: u16) void {
        self.core_mu.lockUncancelable(self.io);
        defer self.core_mu.unlock(self.io);
        self.core.spec.ip_mtu = ip_mtu;
    }

    fn setSpec(self: *ImpairedIceMapper, spec: imp.ImpairmentSpec) void {
        self.core_mu.lockUncancelable(self.io);
        defer self.core_mu.unlock(self.io);
        self.core.spec = spec;
    }

    fn runStunIn(self: *ImpairedIceMapper, is_a: bool) void {
        var buf: [2048]u8 = undefined;
        const in_sock = if (is_a) self.stun_in_a else self.stun_in_b;
        const ext_sock = if (is_a) self.ext_a else self.ext_b;
        while (!self.stop_flag.load(.acquire)) {
            const msg = in_sock.receiveTimeout(self.io, &buf, .{
                .duration = .{ .clock = .awake, .raw = .fromMilliseconds(10) },
            }) catch continue;
            self.addr_mu.lockUncancelable(self.io);
            if (is_a) self.host_a = msg.from else self.host_b = msg.from;
            self.addr_mu.unlock(self.io);
            ext_sock.send(self.io, &self.stun_server_addr, msg.data) catch {};
        }
    }

    fn runExt(self: *ImpairedIceMapper, is_a: bool) void {
        var buf: [2048]u8 = undefined;
        const my_ext = if (is_a) self.ext_a else self.ext_b;
        const my_stun_in = if (is_a) self.stun_in_a else self.stun_in_b;
        while (!self.stop_flag.load(.acquire)) {
            const msg = my_ext.receiveTimeout(self.io, &buf, .{
                .duration = .{ .clock = .awake, .raw = .fromMilliseconds(10) },
            }) catch continue;
            if (IpAddress.eql(&msg.from, &self.stun_server_addr)) {
                self.addr_mu.lockUncancelable(self.io);
                const dest_opt = if (is_a) self.host_a else self.host_b;
                self.addr_mu.unlock(self.io);
                const dest = dest_opt orelse continue;
                my_stun_in.send(self.io, &dest, msg.data) catch {};
            } else {
                // `ext_b` (`!is_a`) receives client->server (`.c2s`) destined for `host_b`.
                // `ext_a` (`is_a`) receives server->client (`.s2c`) destined for `host_a`.
                self.addr_mu.lockUncancelable(self.io);
                const dest_opt = if (is_a) self.host_a else self.host_b;
                self.addr_mu.unlock(self.io);
                const dest = dest_opt orelse continue;
                const dir: imp.Direction = if (is_a) .s2c else .c2s;
                const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                self.core_mu.lockUncancelable(self.io);
                _ = self.core.ingest(dir, now_ns, msg.data, dest);
                self.core_mu.unlock(self.io);
            }
        }
    }

    fn runDeliveryPump(self: *ImpairedIceMapper) void {
        var pkt_buf: [2048]u8 = undefined;
        while (!self.stop_flag.load(.acquire)) {
            var delivered_any = false;
            var next_ns: ?i96 = null;

            inline for ([_]imp.Direction{ .c2s, .s2c }) |dir| {
                while (true) {
                    const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                    var len: usize = 0;
                    var dest: IpAddress = .{ .ip4 = .loopback(0) };
                    {
                        self.core_mu.lockUncancelable(self.io);
                        defer self.core_mu.unlock(self.io);
                        if (self.core.popReady(dir, now_ns)) |slot| {
                            len = slot.len;
                            @memcpy(pkt_buf[0..len], slot.data[0..len]);
                            dest = slot.dest;
                        } else {
                            break;
                        }
                    }
                    // Deliver `.c2s` from `ext_a` (so Server sees Client's `srflx` IP:port)
                    // and `.s2c` from `ext_b` (so Client sees Server's `srflx` IP:port).
                    // Only count packets whose OS socket `send()` actually succeeded;
                    // record send failures explicitly rather than swallowing them.
                    const tx_sock = if (dir == .c2s) self.ext_a else self.ext_b;
                    const kind = classifyWirePacket(pkt_buf[0..len]);
                    if (tx_sock.send(self.io, &dest, pkt_buf[0..len])) |_| {
                        self.core_mu.lockUncancelable(self.io);
                        switch (kind) {
                            .quic => if (dir == .c2s) {
                                self.delivered.c2s_quic += 1;
                            } else {
                                self.delivered.s2c_quic += 1;
                            },
                            .probe => if (dir == .c2s) {
                                self.delivered.c2s_probe += 1;
                            } else {
                                self.delivered.s2c_probe += 1;
                            },
                            .stun => if (dir == .c2s) {
                                self.delivered.c2s_stun += 1;
                            } else {
                                self.delivered.s2c_stun += 1;
                            },
                            .other => {},
                        }
                        self.core_mu.unlock(self.io);
                    } else |_| {
                        self.core_mu.lockUncancelable(self.io);
                        self.delivered.send_errors += 1;
                        self.core_mu.unlock(self.io);
                    }
                    delivered_any = true;
                }
            }

            if (!delivered_any) {
                self.core_mu.lockUncancelable(self.io);
                next_ns = self.core.nextDeliverNs();
                self.core_mu.unlock(self.io);
                const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                const sleep_us: u64 = if (next_ns) |t| blk: {
                    if (t <= now_ns) break :blk 0;
                    const diff_us: u64 = @intCast(@divTrunc(t - now_ns, std.time.ns_per_us));
                    break :blk @min(diff_us, 1000);
                } else 1000;
                if (sleep_us > 0) {
                    self.io.sleep(.fromMicroseconds(@intCast(sleep_us)), .awake) catch {};
                }
            }
        }
    }
};

// ============================================================================
// Common Endpoint, Signaling (Host-Stripped), Echo, Bulk & Budget Helpers
// ============================================================================

fn admitExpected(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
    const expected: *const net.PeerId = @ptrCast(@alignCast(ctx.?));
    return if (peer.eql(expected.*)) .admit else .deny;
}

const EndpointPair = struct {
    client: net.Endpoint,
    server: net.Endpoint,
    client_id: net.PeerId,
    server_id: net.PeerId,
    expected_client: net.PeerId,

    fn initInPlace(
        self: *EndpointPair,
        io: std.Io,
        alloc: std.mem.Allocator,
        relay_cfg: net.RelayConfig,
        logical: IpAddress,
        client_ice: net.IceConfig,
        server_ice: net.IceConfig,
        seed_base: u8,
    ) !void {
        const rt: net.Runtime = .{ .allocator = alloc, .io = io };
        const client_ident = try net.Identity.fromSeed(@splat(seed_base));
        const server_ident = try net.Identity.fromSeed(@splat(seed_base + 1));

        self.client_id = client_ident.peerId();
        self.server_id = server_ident.peerId();
        self.expected_client = self.client_id;

        self.server = try net.Endpoint.initWithRuntime(rt, .{
            .identity = server_ident,
            .listen_address = .{ .ip4 = .loopback(0) },
            .require_hybrid_kex = true,
        });
        errdefer self.server.deinit();

        self.client = try net.Endpoint.initWithRuntime(rt, .{
            .identity = client_ident,
            .require_hybrid_kex = true,
        });
        errdefer self.client.deinit();

        try self.server.registerProtocol(alpn, .{
            .admission_fn = admitExpected,
            .admission_ctx = &self.expected_client,
            .allow_direct_ice = true,
        });
        try self.server.attachRelay(relay_cfg, .{
            .remote = self.client_id,
            .logical = logical,
            .role = .listener,
            .ice = server_ice,
        });
        try self.client.attachRelay(relay_cfg, .{
            .remote = self.server_id,
            .logical = logical,
            .role = .dialer,
            .ice = client_ice,
        });
        try self.client.enrollPeer(self.server_id, &.{.{ .address = logical }});
    }

    fn deinit(self: *EndpointPair) void {
        self.client.deinit();
        self.server.deinit();
    }
};

fn readExact(stream: *net.Stream, dst: []u8, timeout_ms: u32) !void {
    var got: usize = 0;
    while (got < dst.len) {
        const n = try stream.readWithOptions(dst[got..], .{ .timeout_ms = timeout_ms });
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

fn readControlRecord(stream: *net.Stream, payload_buf: []u8, timeout_ms: u32) !struct { ver: u8, typ: u8, len: u16 } {
    var hdr: [4]u8 = undefined;
    try readExact(stream, &hdr, timeout_ms);
    const len = std.mem.readInt(u16, hdr[2..4], .big);
    if (len > payload_buf.len) return error.RecordTooLarge;
    if (len > 0) try readExact(stream, payload_buf[0..len], timeout_ms);
    return .{ .ver = hdr[0], .typ = hdr[1], .len = len };
}

fn writeControlRecord(stream: *net.Stream, ver: u8, typ: u8, payload: []const u8, timeout_ms: u32) !void {
    var hdr: [4]u8 = .{ ver, typ, 0, 0 };
    std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
    try stream.writeAllWithOptions(&hdr, .{ .timeout_ms = timeout_ms });
    if (payload.len > 0) try stream.writeAllWithOptions(payload, .{ .timeout_ms = timeout_ms });
}

fn stripHostCandidates(raw: []const u8, out: []u8) ![]const u8 {
    var pos: usize = 0;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = std.mem.trimEnd(u8, line_raw, "\r");
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "a=candidate:") and std.mem.indexOf(u8, line, " typ host") != null) {
            continue;
        }
        if (pos + line.len + 2 > out.len) return error.BufferTooSmall;
        @memcpy(out[pos .. pos + line.len], line);
        pos += line.len;
        out[pos] = '\r';
        out[pos + 1] = '\n';
        pos += 2;
    }
    return out[0..pos];
}

fn openStreamPair(
    c_conn: *net.Connection,
    s_conn: *net.Connection,
    class: net.StreamClass,
) !struct { cli: net.Stream, srv: net.Stream } {
    var cli = try c_conn.openStreamWithOptions(.{ .class = class });
    errdefer cli.close();
    try cli.writeAllWithOptions("+", io_timeout);
    var srv = try s_conn.acceptStreamWithOptions(io_timeout);
    errdefer srv.close();
    var trigger: [1]u8 = undefined;
    try readExact(&srv, &trigger, 5_000);
    if (trigger[0] != '+') return error.StreamOpenTriggerMismatch;
    return .{ .cli = cli, .srv = srv };
}

/// Drives real `Connection.negotiateIce()` on BOTH client and server while stripping
/// `typ host` candidates on the signaling bridge so ONLY proxy-mapped `typ srflx`
/// (`ext_a <-> ext_b`) candidates can ever be selected.
fn negotiateBothThroughProxy(
    io: std.Io,
    client_conn: *net.Connection,
    server_conn: *net.Connection,
    opts: net.IoOptions,
) !struct { client_err: ?anyerror, server_err: ?anyerror } {
    var c_sig = try client_conn.openStream();
    defer c_sig.close();

    const RunTask = struct {
        fn run(conn: *net.Connection, s: *net.Stream, o: net.IoOptions, err_out: *?anyerror) void {
            conn.negotiateIce(s, o) catch |err| {
                err_out.* = err;
            };
        }
    };
    var cli_err: ?anyerror = null;
    var srv_err: ?anyerror = null;
    var cli_fut = try io.concurrent(RunTask.run, .{ client_conn, &c_sig, opts, &cli_err });
    var cli_joined = false;
    defer if (!cli_joined) cli_fut.cancel(io);

    // 1. Accept client's control stream after `negotiateIce` writes `01 01 00 00`.
    var c_sig_srv = try server_conn.acceptStreamWithOptions(io_timeout);
    defer c_sig_srv.close();

    var buf1: [4096]u8 = undefined;
    var buf2: [4096]u8 = undefined;
    var stripped: [4096]u8 = undefined;

    const req = try readControlRecord(&c_sig_srv, &buf1, 4_000);

    // 2. Open server-side bridge stream, forward request, then start server `negotiateIce`.
    var s_sig_cli = try client_conn.openStream();
    defer s_sig_cli.close();
    try writeControlRecord(&s_sig_cli, req.ver, req.typ, buf1[0..req.len], 4_000);

    var s_sig_srv = try server_conn.acceptStreamWithOptions(io_timeout);
    defer s_sig_srv.close();

    var srv_fut = try io.concurrent(RunTask.run, .{ server_conn, &s_sig_srv, opts, &srv_err });
    var srv_joined = false;
    defer if (!srv_joined) srv_fut.cancel(io);

    // 3. Forward Offer (server -> client) stripping `typ host`.
    const offer = readControlRecord(&s_sig_cli, &buf1, 5_000) catch {
        c_sig_srv.close();
        cli_fut.await(io);
        cli_joined = true;
        srv_fut.await(io);
        srv_joined = true;
        return .{ .client_err = cli_err, .server_err = srv_err };
    };
    if (offer.typ == 2) {
        const srflx_only = try stripHostCandidates(buf1[0..offer.len], &stripped);
        try writeControlRecord(&c_sig_srv, offer.ver, offer.typ, srflx_only, 4_000);
        try c_sig_srv.finishWrite();
    } else {
        try writeControlRecord(&c_sig_srv, offer.ver, offer.typ, buf1[0..offer.len], 4_000);
        try c_sig_srv.finishWrite();
    }

    // 4. Forward Answer (client -> server) stripping `typ host`.
    const ans = readControlRecord(&c_sig_srv, &buf2, 5_000) catch {
        s_sig_cli.close();
        cli_fut.await(io);
        cli_joined = true;
        srv_fut.await(io);
        srv_joined = true;
        return .{ .client_err = cli_err, .server_err = srv_err };
    };
    if (ans.typ == 3) {
        const srflx_only = try stripHostCandidates(buf2[0..ans.len], &stripped);
        try writeControlRecord(&s_sig_cli, ans.ver, ans.typ, srflx_only, 4_000);
    } else {
        try writeControlRecord(&s_sig_cli, ans.ver, ans.typ, buf2[0..ans.len], 4_000);
    }
    try s_sig_cli.finishWrite();

    cli_fut.await(io);
    cli_joined = true;
    srv_fut.await(io);
    srv_joined = true;
    return .{ .client_err = cli_err, .server_err = srv_err };
}

const PathSnapshot = struct {
    active: net.PathKind,
    switches: u64,
};

/// Pure stability verifier for any measurement window (single or multi-connection):
/// - Every connection must stay on `expected_kind` with exact unchanged `switches`
///   (catches hidden `.direct -> .relay -> .direct` flaps or one-sided drift!).
/// - `delivery_delta.send_errors` MUST be 0 (failed sends never masquerade as delivery).
/// - On `.direct`: requires `c2s_quic > 0` AND `s2c_quic > 0` (probe-only or STUN-only
///   traffic cannot satisfy a direct QUIC measurement window!).
/// - On `.relay` (during blackhole): requires `c2s_quic == 0` AND `s2c_quic == 0`
///   AND `c2s_probe == 0` AND `s2c_probe == 0`.
fn verifyWindowStabilityPure(
    expected_kind: net.PathKind,
    before_paths: []const PathSnapshot,
    after_paths: []const PathSnapshot,
    d: DeliveryCounters,
) !void {
    if (before_paths.len == 0 or before_paths.len != after_paths.len) return error.InvalidWindow;
    for (before_paths, after_paths) |bp, ap| {
        if (bp.active != expected_kind or ap.active != expected_kind) return error.PathDrifted;
        if (ap.switches != bp.switches) return error.PathFlappedDuringWindow;
    }
    if (d.send_errors != 0) return error.ProxySendFailed;
    switch (expected_kind) {
        .direct => {
            if (d.c2s_quic == 0 or d.s2c_quic == 0) return error.NoQuicProxyTransit;
        },
        .relay => {
            if (d.c2s_quic != 0 or d.s2c_quic != 0 or d.c2s_probe != 0 or d.s2c_probe != 0) {
                return error.UnexpectedProxyDeliveryOnRelay;
            }
        },
    }
}

const StableWindow = struct {
    expected_kind: net.PathKind,
    count: usize,
    conns: [4]*net.Connection = undefined,
    before_paths: [4]PathSnapshot = undefined,
    before_delivery: DeliveryCounters,
    before_imp: imp.ImpairmentCounters,
    mapper: *ImpairedIceMapper,

    fn begin(
        mapper: *ImpairedIceMapper,
        expected_kind: net.PathKind,
        conns: []const *net.Connection,
    ) !StableWindow {
        if (conns.len == 0 or conns.len > 4) return error.InvalidWindow;
        var w = StableWindow{
            .expected_kind = expected_kind,
            .count = conns.len,
            .before_delivery = mapper.deliverySnapshot(),
            .before_imp = mapper.snapshot(),
            .mapper = mapper,
        };
        for (conns, 0..) |conn, idx| {
            const st = conn.pathStatus() orelse return error.ConnectionClosed;
            if (st.active != expected_kind) return error.PathDrifted;
            w.conns[idx] = conn;
            w.before_paths[idx] = .{ .active = st.active, .switches = st.switches };
        }
        return w;
    }

    fn finish(self: *const StableWindow) !struct {
        delivery: DeliveryCounters,
        loss_delta: u64,
        qdrop_delta: u64,
        paced_delta: u64,
        delayed_delta: u64,
        max_udp_seen: usize,
    } {
        var after_paths: [4]PathSnapshot = undefined;
        for (0..self.count) |idx| {
            const st = self.conns[idx].pathStatus() orelse return error.ConnectionClosed;
            after_paths[idx] = .{ .active = st.active, .switches = st.switches };
        }
        const after_del = self.mapper.deliverySnapshot();
        const after_imp = self.mapper.snapshot();
        const del_delta = DeliveryCounters.delta(after_del, self.before_delivery);
        try verifyWindowStabilityPure(
            self.expected_kind,
            self.before_paths[0..self.count],
            after_paths[0..self.count],
            del_delta,
        );
        return .{
            .delivery = del_delta,
            .loss_delta = after_imp.loss_dropped - self.before_imp.loss_dropped,
            .qdrop_delta = after_imp.queue_dropped - self.before_imp.queue_dropped,
            .paced_delta = after_imp.rate_paced_packets - self.before_imp.rate_paced_packets,
            .delayed_delta = after_imp.delayed_packets - self.before_imp.delayed_packets,
            .max_udp_seen = after_imp.max_udp_payload_seen,
        };
    }
};

/// Deterministic negative self-tests proving our measurement guards reject flaps,
/// one-sided drift, probe/STUN-only delivery, send failures, and Relay QUIC leaks.
fn verifyMeasurementGuardNegatives() !void {
    // 0. Packet classifier sanity (STUN, 1200 B OCP1 probe, QUIC long/short headers).
    var stun_pkt: [20]u8 = @splat(0);
    @memcpy(stun_pkt[4..8], &stun_magic_bytes);
    if (classifyWirePacket(&stun_pkt) != .stun) return error.GuardSelfTestFailed;
    var probe_pkt: [1200]u8 = @splat(0);
    @memcpy(probe_pkt[4..8], "OCP1");
    if (classifyWirePacket(&probe_pkt) != .probe) return error.GuardSelfTestFailed;
    const quic_short = [_]u8{ 0x43, 0x01, 0x02, 0x03 };
    const quic_long = [_]u8{ 0xc0, 0x00, 0x00, 0x01 };
    if (classifyWirePacket(&quic_short) != .quic or classifyWirePacket(&quic_long) != .quic) {
        return error.GuardSelfTestFailed;
    }

    const ok_paths = [_]PathSnapshot{
        .{ .active = .direct, .switches = 1 },
        .{ .active = .direct, .switches = 1 },
    };
    const ok_del = DeliveryCounters{ .c2s_quic = 10, .s2c_quic = 10, .c2s_probe = 1, .s2c_probe = 1 };
    try verifyWindowStabilityPure(.direct, &ok_paths, &ok_paths, ok_del);

    // 1. Hidden direct -> relay -> direct flap (`switches: 1 -> 3`) MUST fail!
    const flapped_paths = [_]PathSnapshot{
        .{ .active = .direct, .switches = 3 },
        .{ .active = .direct, .switches = 1 },
    };
    if (verifyWindowStabilityPure(.direct, &ok_paths, &flapped_paths, ok_del)) |_| {
        return error.FlapNotRejected;
    } else |err| if (err != error.PathFlappedDuringWindow) return err;

    // 2. One-sided path drift (server or bulk drifted to relay) MUST fail!
    const drifted_paths = [_]PathSnapshot{
        .{ .active = .direct, .switches = 1 },
        .{ .active = .relay, .switches = 2 },
    };
    if (verifyWindowStabilityPure(.direct, &ok_paths, &drifted_paths, ok_del)) |_| {
        return error.OneSidedDriftNotRejected;
    } else |err| if (err != error.PathDrifted) return err;

    // 3. Probe-only / STUN-only delivery (0 QUIC packets in either direction) MUST fail!
    const probe_only = DeliveryCounters{ .c2s_probe = 4, .s2c_probe = 4, .c2s_stun = 2, .s2c_stun = 2 };
    if (verifyWindowStabilityPure(.direct, &ok_paths, &ok_paths, probe_only)) |_| {
        return error.ProbeOnlyNotRejected;
    } else |err| if (err != error.NoQuicProxyTransit) return err;
    const one_way_quic = DeliveryCounters{ .c2s_quic = 5, .s2c_quic = 0, .s2c_probe = 2 };
    if (verifyWindowStabilityPure(.direct, &ok_paths, &ok_paths, one_way_quic)) |_| {
        return error.OneWayQuicNotRejected;
    } else |err| if (err != error.NoQuicProxyTransit) return err;

    // 4. Send failure (`send_errors > 0`) MUST fail even if other packets succeeded!
    const send_fail = DeliveryCounters{ .c2s_quic = 5, .s2c_quic = 5, .send_errors = 1 };
    if (verifyWindowStabilityPure(.direct, &ok_paths, &ok_paths, send_fail)) |_| {
        return error.SendErrorNotRejected;
    } else |err| if (err != error.ProxySendFailed) return err;

    // 5. Blackhole Relay window with leaked QUIC/probe proxy delivery MUST fail!
    const relay_paths = [_]PathSnapshot{
        .{ .active = .relay, .switches = 2 },
        .{ .active = .relay, .switches = 2 },
    };
    try verifyWindowStabilityPure(.relay, &relay_paths, &relay_paths, .{});
    if (verifyWindowStabilityPure(.relay, &relay_paths, &relay_paths, .{ .c2s_quic = 1 })) |_| {
        return error.RelayQuicLeakNotRejected;
    } else |err| if (err != error.UnexpectedProxyDeliveryOnRelay) return err;

    std.debug.print(
        "ICE_IMP guard_negatives: flap_rejected=1 one_sided_drift_rejected=1 probe_only_rejected=1 send_err_rejected=1 relay_quic_leak_rejected=1\n",
        .{},
    );
}

/// Wait from ONE shared monotonic `origin_ns` with ONE shared deadline until EVERY
/// connection in `conns` has reached `active == expected_kind` with exact
/// `switches == expected_switches` (and `last_direct_rtt_ns != null` when requested).
fn waitAllPathsFrom(
    io: std.Io,
    conns: []const *net.Connection,
    expected_kind: net.PathKind,
    expected_switches: u64,
    require_direct_rtt: bool,
    origin_ns: i96,
    timeout_ms: u32,
) !struct { elapsed_ms: u64, min_rtt_ns: u64, max_rtt_ns: u64 } {
    const deadline_ns = origin_ns + @as(i96, timeout_ms) * std.time.ns_per_ms;
    while (std.Io.Clock.awake.now(io).nanoseconds < deadline_ns) {
        var all_ready = true;
        var min_rtt: u64 = std.math.maxInt(u64);
        var max_rtt: u64 = 0;
        for (conns) |conn| {
            const st = conn.pathStatus() orelse return error.ConnectionClosed;
            if (st.active != expected_kind or st.switches != expected_switches) {
                all_ready = false;
                break;
            }
            if (require_direct_rtt) {
                const rtt = st.last_direct_rtt_ns orelse {
                    all_ready = false;
                    break;
                };
                if (rtt < min_rtt) min_rtt = rtt;
                if (rtt > max_rtt) max_rtt = rtt;
            }
        }
        if (all_ready) {
            const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
            const elapsed_ms: u64 = @intCast(@divTrunc(if (now_ns > origin_ns) now_ns - origin_ns else 0, std.time.ns_per_ms));
            return .{
                .elapsed_ms = elapsed_ms,
                .min_rtt_ns = if (require_direct_rtt) min_rtt else 0,
                .max_rtt_ns = if (require_direct_rtt) max_rtt else 0,
            };
        }
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.PathTimeout;
}

fn assertStaysOnRelay(io: std.Io, conn: *net.Connection, duration_ms: u32) !void {
    const steps = @max(@as(u32, 1), duration_ms / 10);
    for (0..steps) |_| {
        const st = conn.pathStatus() orelse return error.ConnectionClosed;
        if (st.active != .relay) return error.UnexpectedDirectPromotion;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
}

fn verifyCleanBudgets(io: std.Io, pair: *const EndpointPair) !void {
    for ([_]*const net.Endpoint{ &pair.client, &pair.server }) |ep| {
        var snap = ep.budgetSnapshot();
        if (snap.active_connections != 0 or snap.active_streams != 0) {
            std.debug.print(
                "ICE_IMP budget leak (immediate): conns={d} streams={d} timers={d} queued={d} mem={d}\n",
                .{ snap.active_connections, snap.active_streams, snap.active_timers, snap.queued_bytes, snap.tracked_memory_bytes },
            );
            return error.ResourceLeak;
        }
        // When closing a live connection on `.relay`, its final QUIC CONNECTION_CLOSE
        // packet (e.g. ~97 B) or an in-flight relay ping timer drains asynchronously on `relayPump`.
        if (snap.active_timers != 0 or snap.queued_bytes != 0) {
            for (0..500) |_| {
                snap = ep.budgetSnapshot();
                if (snap.active_timers == 0 and snap.queued_bytes == 0) break;
                try io.sleep(.fromMilliseconds(2), .awake);
            }
        }
        if (snap.active_connections != 0 or snap.active_streams != 0 or snap.active_timers != 0 or snap.queued_bytes != 0) {
            std.debug.print(
                "ICE_IMP budget leak (final): conns={d} streams={d} timers={d} queued={d} mem={d}\n",
                .{ snap.active_connections, snap.active_streams, snap.active_timers, snap.queued_bytes, snap.tracked_memory_bytes },
            );
            return error.ResourceLeak;
        }
    }
}

const LatencyStats = struct {
    count: usize,
    p50_us: u64,
    p95_us: u64,
    p99_us: u64,
    max_us: u64,
};

fn computeLatencyStats(samples: []u64) LatencyStats {
    if (samples.len == 0) return .{ .count = 0, .p50_us = 0, .p95_us = 0, .p99_us = 0, .max_us = 0 };
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    const n = samples.len;
    const idx50 = ((50 * n + 99) / 100) - 1;
    const idx95 = ((95 * n + 99) / 100) - 1;
    const idx99 = ((99 * n + 99) / 100) - 1;
    return .{
        .count = n,
        .p50_us = samples[idx50],
        .p95_us = samples[idx95],
        .p99_us = samples[idx99],
        .max_us = samples[n - 1],
    };
}

// ============================================================================
// Sequenced Bidirectional Peer Echo (64-byte deterministic frames)
// ============================================================================

const EchoFrame = [64]u8;

fn makeEchoFrame(seq: u32, tag: u8) EchoFrame {
    var f: EchoFrame = undefined;
    f[0] = tag;
    std.mem.writeInt(u32, f[1..5], seq, .big);
    for (5..f.len) |i| {
        f[i] = @truncate((seq *% 37) +% @as(u32, @intCast(i * 13)) ^ tag);
    }
    return f;
}

fn remainingMs(io: std.Io, deadline_ns: i96) !u32 {
    const now = std.Io.Clock.awake.now(io).nanoseconds;
    if (now >= deadline_ns) return error.DeadlineExceeded;
    const rem_ns = deadline_ns - now;
    const rem_ms = @divTrunc(rem_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms);
    return @intCast(@min(rem_ms, std.math.maxInt(u32)));
}

fn writeAllByDeadline(io: std.Io, stream: *net.Stream, data: []const u8, deadline_ns: i96) !void {
    var pos: usize = 0;
    while (pos < data.len) {
        const rem = try remainingMs(io, deadline_ns);
        const n = try stream.writeWithOptions(data[pos..], .{ .timeout_ms = rem });
        if (n == 0) return error.DeadlineExceeded;
        pos += n;
    }
}

fn readExactByDeadline(io: std.Io, stream: *net.Stream, dst: []u8, deadline_ns: i96) !void {
    var got: usize = 0;
    while (got < dst.len) {
        const rem = try remainingMs(io, deadline_ns);
        const n = try stream.readWithOptions(dst[got..], .{ .timeout_ms = rem });
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

/// Runs real peer echo on `(client_stream, server_stream)` with a single-round shared
/// deadline across write + full read (no per-fragment timeout reset), strictly verifying
/// exact sequence number & all 64 bytes in both directions.
fn echoPeerLoop(
    io: std.Io,
    srv_stream: *net.Stream,
    count: usize,
    expected_start_seq: u32,
    tag: u8,
    timeout_ms: u32,
    err_slot: *?anyerror,
) void {
    const inner = struct {
        fn go(c_io: std.Io, s: *net.Stream, n: usize, start_seq: u32, t: u8, to_ms: u32) !void {
            var buf: EchoFrame = undefined;
            for (0..n) |i| {
                const seq = start_seq + @as(u32, @intCast(i));
                const expect = makeEchoFrame(seq, t);
                const round_dl = std.Io.Clock.awake.now(c_io).nanoseconds + @as(i96, to_ms) * std.time.ns_per_ms;
                try readExactByDeadline(c_io, s, &buf, round_dl);
                if (!std.mem.eql(u8, &buf, &expect)) return error.EchoServerMismatch;
                try writeAllByDeadline(c_io, s, &buf, round_dl);
            }
        }
    };
    inner.go(io, srv_stream, count, expected_start_seq, tag, timeout_ms) catch |err| {
        err_slot.* = err;
    };
}

fn runEchoBatch(
    io: std.Io,
    cli_stream: *net.Stream,
    srv_stream: *net.Stream,
    start_seq: u32,
    tag: u8,
    rtts_out: []u64,
    round_timeout_ms: u32,
    active_flag: ?*std.atomic.Value(bool),
) !struct { overlap_n: usize, non_overlap_n: usize, stats: LatencyStats, timeouts: usize } {
    var srv_err: ?anyerror = null;
    var srv_fut = try io.concurrent(echoPeerLoop, .{
        io,
        srv_stream,
        rtts_out.len,
        start_seq,
        tag,
        round_timeout_ms,
        &srv_err,
    });
    defer srv_fut.cancel(io);

    var overlap_n: usize = 0;
    var non_overlap_n: usize = 0;
    var timeouts: usize = 0;
    var rx_buf: EchoFrame = undefined;
    for (0..rtts_out.len) |i| {
        const seq = start_seq + @as(u32, @intCast(i));
        const frame = makeEchoFrame(seq, tag);
        const before_active = if (active_flag) |af| !af.load(.acquire) else true;
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        const round_deadline_ns = t0 + @as(i96, round_timeout_ms) * std.time.ns_per_ms;
        writeAllByDeadline(io, cli_stream, &frame, round_deadline_ns) catch |err| {
            if (err == error.DeadlineExceeded) {
                timeouts += 1;
                return err;
            }
            return err;
        };
        readExactByDeadline(io, cli_stream, &rx_buf, round_deadline_ns) catch |err| {
            if (err == error.DeadlineExceeded) {
                timeouts += 1;
                return err;
            }
            return err;
        };
        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        const after_active = if (active_flag) |af| !af.load(.acquire) else true;
        if (!std.mem.eql(u8, &rx_buf, &frame)) return error.EchoClientMismatch;
        const rtt_us: u64 = @intCast(@divTrunc(if (t1 > t0) t1 - t0 else 0, std.time.ns_per_us));
        if (before_active and after_active) {
            rtts_out[overlap_n] = rtt_us;
            overlap_n += 1;
        } else {
            non_overlap_n += 1;
        }
    }
    srv_fut.await(io);
    if (srv_err) |e| return e;

    return .{
        .overlap_n = overlap_n,
        .non_overlap_n = non_overlap_n,
        .stats = computeLatencyStats(rtts_out[0..overlap_n]),
        .timeouts = timeouts,
    };
}

fn bulkByteAt(offset: u64) u8 {
    return @truncate((offset *% 131) ^ (offset >> 8) ^ 0x6c);
}

// ============================================================================
// Helper: Establish Proxy-Mapped Direct ICE Session (Client + Server)
// ============================================================================

fn makeProxyIceCfg(stun_addr: IpAddress) net.IceConfig {
    return .{
        .checks = impaired_checks,
        .stun = .{ .server = stun_addr, .gather_timeout_ms = 1_500 },
        .allow_srflx = true,
    };
}

// ============================================================================
// Scenario 1: Baseline (Unimpaired ICE through Proxy — Minimal E2E Proof)
// ============================================================================

fn runBaseline(io: std.Io, alloc: std.mem.Allocator, relay_cfg: net.RelayConfig, logical: IpAddress) !void {
    try verifyMeasurementGuardNegatives();

    const stun_srv = try LocalStunServer.start(io, alloc);
    defer stun_srv.stopAndDeinit();

    const spec = imp.ImpairmentSpec{ .name = "ice_baseline", .seed = base_seed + 1, .ip_mtu = 1500 };
    const mapper = try ImpairedIceMapper.start(io, alloc, stun_srv.address(), spec, false);
    defer _ = mapper.stopAndDeinit();

    var pair: EndpointPair = undefined;
    try pair.initInPlace(io, alloc, relay_cfg, logical, makeProxyIceCfg(mapper.stun_in_a.address), makeProxyIceCfg(mapper.stun_in_b.address), 0x41);
    defer pair.deinit();

    {
        var c_conn = try pair.client.connectWithOptions(pair.server_id, alpn, .{ .timeout_ms = 6_000 });
        defer c_conn.close();
        var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
        defer s_conn.close();

        var ctrl_pair = try openStreamPair(&c_conn, &s_conn, .control);
        defer ctrl_pair.cli.close();
        defer ctrl_pair.srv.close();
        var c_ctrl = ctrl_pair.cli;
        var s_ctrl = ctrl_pair.srv;

        var inter_pair = try openStreamPair(&c_conn, &s_conn, .interactive);
        defer inter_pair.cli.close();
        defer inter_pair.srv.close();
        var c_inter = inter_pair.cli;
        var s_inter = inter_pair.srv;

        const neg = try negotiateBothThroughProxy(io, &c_conn, &s_conn, .{ .timeout_ms = 8_000 });
        if (neg.client_err) |e| return e;
        if (neg.server_err) |e| return e;

        const conns = [_]*net.Connection{ &c_conn, &s_conn };
        _ = try waitAllPathsFrom(io, &conns, .direct, 1, true, std.Io.Clock.awake.now(io).nanoseconds, 5_000);

        const win = try StableWindow.begin(mapper, .direct, &conns);
        var ctrl_rtts: [20]u64 = undefined;
        var int_rtts: [20]u64 = undefined;
        const ctrl_res = try runEchoBatch(io, &c_ctrl, &s_ctrl, 1, 'C', &ctrl_rtts, 4_000, null);
        const int_res = try runEchoBatch(io, &c_inter, &s_inter, 100, 'I', &int_rtts, 4_000, null);
        const wres = try win.finish();
        if (wres.max_udp_seen < 1200) return error.ProbeDidNotTraverseProxy;

        std.debug.print(
            "ICE_IMP baseline: direct_stable=1 quic_delivered(c2s={d},s2c={d}) probes(c2s={d},s2c={d}) send_err={d} max_udp={d}B ctrl_rtt_us(n={d},p50/p95/p99/max={d}/{d}/{d}/{d},to={d}) int_rtt_us(n={d},p50/p95/p99/max={d}/{d}/{d}/{d},to={d})\n",
            .{
                wres.delivery.c2s_quic,  wres.delivery.s2c_quic,
                wres.delivery.c2s_probe, wres.delivery.s2c_probe,
                wres.delivery.send_errors, wres.max_udp_seen,
                ctrl_res.stats.count,    ctrl_res.stats.p50_us,
                ctrl_res.stats.p95_us,   ctrl_res.stats.p99_us,
                ctrl_res.stats.max_us,   ctrl_res.timeouts,
                int_res.stats.count,     int_res.stats.p50_us,
                int_res.stats.p95_us,    int_res.stats.p99_us,
                int_res.stats.max_us,    int_res.timeouts,
            },
        );
    }
    try verifyCleanBudgets(io, &pair);
}

// ============================================================================
// Scenario 2: High Delay (40 ms OWD / 80 ms Base RTT on Selected ICE Path)
// ============================================================================

fn runDelay(io: std.Io, alloc: std.mem.Allocator, relay_cfg: net.RelayConfig, logical: IpAddress) !void {
    const stun_srv = try LocalStunServer.start(io, alloc);
    defer stun_srv.stopAndDeinit();

    const spec = imp.ImpairmentSpec{ .name = "ice_delay_80ms", .seed = base_seed + 2, .one_way_delay_ms = 40, .ip_mtu = 1500 };
    const mapper = try ImpairedIceMapper.start(io, alloc, stun_srv.address(), spec, false);
    defer _ = mapper.stopAndDeinit();

    var pair: EndpointPair = undefined;
    try pair.initInPlace(io, alloc, relay_cfg, logical, makeProxyIceCfg(mapper.stun_in_a.address), makeProxyIceCfg(mapper.stun_in_b.address), 0x41);
    defer pair.deinit();

    {
        var c_conn = try pair.client.connectWithOptions(pair.server_id, alpn, .{ .timeout_ms = 6_000 });
        defer c_conn.close();
        var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
        defer s_conn.close();

        var ctrl_pair = try openStreamPair(&c_conn, &s_conn, .control);
        defer ctrl_pair.cli.close();
        defer ctrl_pair.srv.close();
        var c_ctrl = ctrl_pair.cli;
        var s_ctrl = ctrl_pair.srv;

        var inter_pair = try openStreamPair(&c_conn, &s_conn, .interactive);
        defer inter_pair.cli.close();
        defer inter_pair.srv.close();
        var c_inter = inter_pair.cli;
        var s_inter = inter_pair.srv;

        const neg = try negotiateBothThroughProxy(io, &c_conn, &s_conn, .{ .timeout_ms = 8_000 });
        if (neg.client_err) |e| return e;
        if (neg.server_err) |e| return e;

        const conns = [_]*net.Connection{ &c_conn, &s_conn };
        const dir_res = try waitAllPathsFrom(io, &conns, .direct, 1, true, std.Io.Clock.awake.now(io).nanoseconds, 6_000);
        if (dir_res.min_rtt_ns < 70 * std.time.ns_per_ms) {
            return error.DelayNotObservedOnDirectProbe;
        }

        const win = try StableWindow.begin(mapper, .direct, &conns);
        var ctrl_rtts: [20]u64 = undefined;
        var int_rtts: [20]u64 = undefined;
        const ctrl_res = try runEchoBatch(io, &c_ctrl, &s_ctrl, 1, 'C', &ctrl_rtts, 4_000, null);
        const int_res = try runEchoBatch(io, &c_inter, &s_inter, 100, 'I', &int_rtts, 4_000, null);
        const wres = try win.finish();
        if (wres.delayed_delta == 0) return error.ProxyBypassed;
        // Must genuinely reflect >= 75 ms RTT (cannot be unimpaired 1 ms loopback Relay).
        if (ctrl_res.stats.p50_us < 75_000 or int_res.stats.p50_us < 75_000) return error.DelayNotObservedOnEcho;

        std.debug.print(
            "ICE_IMP delay(owd=40ms): direct_stable=1 probe_rtt_us={d}/{d} quic_delivered(c2s={d},s2c={d},delayed={d}) ctrl_rtt_us(n={d},p50/p95/p99/max={d}/{d}/{d}/{d},to={d}) int_rtt_us(n={d},p50/p95/p99/max={d}/{d}/{d}/{d},to={d})\n",
            .{
                dir_res.min_rtt_ns / 1000, dir_res.max_rtt_ns / 1000,
                wres.delivery.c2s_quic,    wres.delivery.s2c_quic,
                wres.delayed_delta,
                ctrl_res.stats.count,      ctrl_res.stats.p50_us,
                ctrl_res.stats.p95_us,     ctrl_res.stats.p99_us,
                ctrl_res.stats.max_us,     ctrl_res.timeouts,
                int_res.stats.count,       int_res.stats.p50_us,
                int_res.stats.p95_us,      int_res.stats.p99_us,
                int_res.stats.max_us,      int_res.timeouts,
            },
        );
    }
    try verifyCleanBudgets(io, &pair);
}

// ============================================================================
// Scenario 3: Seeded 3% Packet Loss on Selected ICE Direct Path
// ============================================================================

fn runLoss(io: std.Io, alloc: std.mem.Allocator, relay_cfg: net.RelayConfig, logical: IpAddress) !void {
    const stun_srv = try LocalStunServer.start(io, alloc);
    defer stun_srv.stopAndDeinit();

    const spec = imp.ImpairmentSpec{
        .name = "ice_loss_3pct",
        .seed = base_seed + 3,
        .one_way_delay_ms = 10,
        .loss_ppm = 30_000,
        .ip_mtu = 1500,
    };
    const mapper = try ImpairedIceMapper.start(io, alloc, stun_srv.address(), spec, false);
    defer _ = mapper.stopAndDeinit();

    var pair: EndpointPair = undefined;
    try pair.initInPlace(io, alloc, relay_cfg, logical, makeProxyIceCfg(mapper.stun_in_a.address), makeProxyIceCfg(mapper.stun_in_b.address), 0x41);
    defer pair.deinit();

    {
        var c_conn = try pair.client.connectWithOptions(pair.server_id, alpn, .{ .timeout_ms = 6_000 });
        defer c_conn.close();
        var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
        defer s_conn.close();

        var ctrl_pair = try openStreamPair(&c_conn, &s_conn, .control);
        defer ctrl_pair.cli.close();
        defer ctrl_pair.srv.close();
        var c_ctrl = ctrl_pair.cli;
        var s_ctrl = ctrl_pair.srv;

        var data_pair = try openStreamPair(&c_conn, &s_conn, .bulk);
        defer data_pair.cli.close();
        defer data_pair.srv.close();
        var c_data = data_pair.cli;
        var s_data = data_pair.srv;

        const neg = try negotiateBothThroughProxy(io, &c_conn, &s_conn, .{ .timeout_ms = 10_000 });
        if (neg.client_err) |e| return e;
        if (neg.server_err) |e| return e;

        const conns = [_]*net.Connection{ &c_conn, &s_conn };
        _ = try waitAllPathsFrom(io, &conns, .direct, 1, true, std.Io.Clock.awake.now(io).nanoseconds, 6_000);

        const win = try StableWindow.begin(mapper, .direct, &conns);
        var ctrl_rtts: [20]u64 = undefined;
        const ctrl_res = try runEchoBatch(io, &c_ctrl, &s_ctrl, 1, 'C', &ctrl_rtts, 6_000, null);

        // Verified 256 KiB transfer over lossy direct ICE path.
        const xfer_bytes: usize = 256 * 1024;
        const ReaderTask = struct {
            fn run(s: *net.Stream, total: usize, err_slot: *?anyerror) void {
                const go = struct {
                    fn f(st: *net.Stream, exp: usize) !void {
                        var buf: [16384]u8 = undefined;
                        var got: usize = 0;
                        while (true) {
                            const n = try st.readWithOptions(&buf, .{ .timeout_ms = 10_000 });
                            if (n == 0) break;
                            for (buf[0..n], 0..) |b, i| {
                                if (b != bulkByteAt(got + i)) return error.LossDataCorrupted;
                            }
                            got += n;
                        }
                        if (got != exp) return error.LossLengthMismatch;
                    }
                };
                go.f(s, total) catch |err| {
                    err_slot.* = err;
                };
            }
        };
        var rx_err: ?anyerror = null;
        var rx_fut = try io.concurrent(ReaderTask.run, .{ &s_data, xfer_bytes, &rx_err });
        defer rx_fut.cancel(io);

        var chunk: [16384]u8 = undefined;
        var sent: usize = 0;
        while (sent < xfer_bytes) {
            const n = @min(chunk.len, xfer_bytes - sent);
            for (chunk[0..n], 0..) |*b, i| b.* = bulkByteAt(sent + i);
            try c_data.writeAllWithOptions(chunk[0..n], .{ .timeout_ms = 10_000 });
            sent += n;
        }
        try c_data.finishWrite();
        rx_fut.await(io);
        if (rx_err) |e| return e;

        const wres = try win.finish();
        if (wres.loss_delta == 0) return error.LossNotObserved;

        std.debug.print(
            "ICE_IMP loss(3pct,owd=10ms): direct_stable=1 quic_delivered(c2s={d},s2c={d},loss_drop={d}) xfer={d}B ctrl_rtt_us(n={d},p50/p95/p99/max={d}/{d}/{d}/{d},to={d})\n",
            .{
                wres.delivery.c2s_quic, wres.delivery.s2c_quic, wres.loss_delta,
                xfer_bytes,             ctrl_res.stats.count,   ctrl_res.stats.p50_us,
                ctrl_res.stats.p95_us,  ctrl_res.stats.p99_us,  ctrl_res.stats.max_us,
                ctrl_res.timeouts,
            },
        );
    }
    try verifyCleanBudgets(io, &pair);
}

// ============================================================================
// Scenario 4: MTU Boundaries (Negotiation vs Post-Promotion) + Rate/Queue Limit
// ============================================================================

fn runRateAndMtu(io: std.Io, alloc: std.mem.Allocator, relay_cfg: net.RelayConfig, logical: IpAddress) !void {
    const stun_srv = try LocalStunServer.start(io, alloc);
    defer stun_srv.stopAndDeinit();

    // Start at ip_mtu = 1200 (max UDP payload = 1172 B < 1200 B authenticated path probe).
    const initial_spec = imp.ImpairmentSpec{ .name = "ice_mtu_1200", .seed = base_seed + 4, .ip_mtu = 1200 };
    const mapper = try ImpairedIceMapper.start(io, alloc, stun_srv.address(), initial_spec, false);
    defer _ = mapper.stopAndDeinit();

    var pair: EndpointPair = undefined;
    try pair.initInPlace(io, alloc, relay_cfg, logical, makeProxyIceCfg(mapper.stun_in_a.address), makeProxyIceCfg(mapper.stun_in_b.address), 0x41);
    defer pair.deinit();

    {
        var c_conn = try pair.client.connectWithOptions(pair.server_id, alpn, .{ .timeout_ms = 6_000 });
        defer c_conn.close();
        var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
        defer s_conn.close();

        var app_pair = try openStreamPair(&c_conn, &s_conn, .control);
        defer app_pair.cli.close();
        defer app_pair.srv.close();
        var c_app = app_pair.cli;
        var s_app = app_pair.srv;

        // 4A. Negotiation-time MTU < 1228 (1172 B max UDP): libjuice STUN checks succeed,
        //     but 1200 B authenticated path probes drop -> MUST stay on `.relay` with stream intact!
        const conns = [_]*net.Connection{ &c_conn, &s_conn };
        const neg = try negotiateBothThroughProxy(io, &c_conn, &s_conn, .{ .timeout_ms = 8_000 });
        if (neg.client_err) |e| return e;
        if (neg.server_err) |e| return e;

        try assertStaysOnRelay(io, &c_conn, 1_100);
        try assertStaysOnRelay(io, &s_conn, 100);
        const snap_4a = mapper.snapshot();
        if (snap_4a.mtu_dropped == 0) return error.ExpectedMtuDropOnNegotiationProbes;

        const win_4a = try StableWindow.begin(mapper, .relay, &conns);
        var rtts_relay: [4]u64 = undefined;
        _ = try runEchoBatch(io, &c_app, &s_app, 1, 'R', &rtts_relay, 4_000, null);
        _ = try win_4a.finish();

        // 4B. Raise MTU to exact RFC 9000 minimum boundary `1228` (1200 B UDP payload):
        //     time from the exact `setMtu(1228)` instant until BOTH endpoints reach `.direct` (switches=1).
        const t_prom1 = std.Io.Clock.awake.now(io).nanoseconds;
        mapper.setMtu(1228);
        const prom1 = try waitAllPathsFrom(io, &conns, .direct, 1, true, t_prom1, 8_000);
        const win_1228 = try StableWindow.begin(mapper, .direct, &conns);
        var rtts_1228: [8]u64 = undefined;
        _ = try runEchoBatch(io, &c_app, &s_app, 10, 'M', &rtts_1228, 4_000, null);
        _ = try win_1228.finish();

        // Shrink MTU post-promotion back to 1200 (1172 B) -> time from single trigger instant until BOTH demote `.direct -> .relay` (switches=2).
        const mtu_drop_before = mapper.snapshot().mtu_dropped;
        const t_fb = std.Io.Clock.awake.now(io).nanoseconds;
        mapper.setMtu(1200);
        const fb_both = try waitAllPathsFrom(io, &conns, .relay, 2, false, t_fb, 6_000);
        if (mapper.snapshot().mtu_dropped <= mtu_drop_before) return error.ExpectedPostPromoMtuDrop;

        // Original surviving stream continues uninterrupted over `.relay` (verify stable `.relay`, 0 QUIC/probe delivery)!
        const win_fb = try StableWindow.begin(mapper, .relay, &conns);
        var rtts_fb: [4]u64 = undefined;
        _ = try runEchoBatch(io, &c_app, &s_app, 20, 'F', &rtts_fb, 4_000, null);
        _ = try win_fb.finish();

        // Restore MTU to 1280 + enable 2 Mbps shared bottleneck rate limit & 8 KiB bounded queue
        // and measure total dual-endpoint recovery time from the single trigger instant!
        const t_rec = std.Io.Clock.awake.now(io).nanoseconds;
        mapper.setSpec(.{
            .name = "ice_rate_2mbps_mtu1280",
            .seed = base_seed + 40,
            .one_way_delay_ms = 10,
            .rate_bps = 2_000_000,
            .max_queue_bytes = 8 * 1024,
            .ip_mtu = 1280,
        });
        const rec_both = try waitAllPathsFrom(io, &conns, .direct, 3, true, t_rec, 8_000);
        const win_rec = try StableWindow.begin(mapper, .direct, &conns);
        var rtts_rec: [4]u64 = undefined;
        _ = try runEchoBatch(io, &c_app, &s_app, 30, 'D', &rtts_rec, 4_000, null);
        _ = try win_rec.finish();

        // 4C. Shared bottleneck rate limit + bounded queue (512 KiB burst -> exercises rate_paced & queue_drop).
        var bulk_pair = try openStreamPair(&c_conn, &s_conn, .bulk);
        defer bulk_pair.cli.close();
        defer bulk_pair.srv.close();
        var c_bulk = bulk_pair.cli;
        var s_bulk = bulk_pair.srv;

        const xfer_bytes: usize = 512 * 1024;
        const win_rate = try StableWindow.begin(mapper, .direct, &conns);
        const ReaderTask = struct {
            fn run(s: *net.Stream, total: usize, err_slot: *?anyerror) void {
                const go = struct {
                    fn f(st: *net.Stream, exp: usize) !void {
                        var buf: [16384]u8 = undefined;
                        var got: usize = 0;
                        while (true) {
                            const n = try st.readWithOptions(&buf, .{ .timeout_ms = 12_000 });
                            if (n == 0) break;
                            for (buf[0..n], 0..) |b, i| {
                                if (b != bulkByteAt(got + i)) return error.RateDataCorrupted;
                            }
                            got += n;
                        }
                        if (got != exp) return error.RateLengthMismatch;
                    }
                };
                go.f(s, total) catch |err| {
                    err_slot.* = err;
                };
            }
        };
        var rx_err: ?anyerror = null;
        var rx_fut = try io.concurrent(ReaderTask.run, .{ &s_bulk, xfer_bytes, &rx_err });
        defer rx_fut.cancel(io);

        var chunk: [16384]u8 = undefined;
        var sent: usize = 0;
        while (sent < xfer_bytes) {
            const n = @min(chunk.len, xfer_bytes - sent);
            for (chunk[0..n], 0..) |*b, i| b.* = bulkByteAt(sent + i);
            try c_bulk.writeAllWithOptions(chunk[0..n], .{ .timeout_ms = 12_000 });
            sent += n;
        }
        try c_bulk.finishWrite();
        rx_fut.await(io);
        if (rx_err) |e| return e;

        const w_rate = try win_rate.finish();
        if (w_rate.paced_delta == 0) return error.RateLimiterNotExercised;
        if (w_rate.qdrop_delta == 0) return error.QueueDropNotExercised;

        std.debug.print(
            "ICE_IMP rate_mtu: neg_mtu1200_stayed_relay(mtu_drop={d}) prom_mtu1228_both_ms={d} post_mtu1200_fallback_both_ms={d} recover_mtu1280_both_ms={d} rate2mbps_8k_xfer={d}B quic_del(c2s={d},s2c={d}) paced={d} qdrop={d} direct_stable=1\n",
            .{
                snap_4a.mtu_dropped,
                prom1.elapsed_ms,
                fb_both.elapsed_ms,
                rec_both.elapsed_ms,
                xfer_bytes,
                w_rate.delivery.c2s_quic,
                w_rate.delivery.s2c_quic,
                w_rate.paced_delta,
                w_rate.qdrop_delta,
            },
        );
    }
    try verifyCleanBudgets(io, &pair);
}

// ============================================================================
// Scenario 5: Combined Impairment (25ms OWD + 2% Loss + 4Mbps/24KiB + MTU 1280)
//             Primary + Independent Bulk Connection (Active Drained & Stalled!)
// ============================================================================

fn runCombined(io: std.Io, alloc: std.mem.Allocator, relay_cfg: net.RelayConfig, logical: IpAddress) !void {
    const stun_srv = try LocalStunServer.start(io, alloc);
    defer stun_srv.stopAndDeinit();

    const spec = imp.ImpairmentSpec{
        .name = "ice_combined",
        .seed = base_seed + 5,
        .one_way_delay_ms = 25,
        .loss_ppm = 20_000,
        .rate_bps = 4_000_000,
        .max_queue_bytes = 12 * 1024,
        .ip_mtu = 1280,
    };
    const mapper = try ImpairedIceMapper.start(io, alloc, stun_srv.address(), spec, false);
    defer _ = mapper.stopAndDeinit();

    var pair: EndpointPair = undefined;
    try pair.initInPlace(io, alloc, relay_cfg, logical, makeProxyIceCfg(mapper.stun_in_a.address), makeProxyIceCfg(mapper.stun_in_b.address), 0x41);
    defer pair.deinit();

    {
        var primary_c = try pair.client.connectWithOptions(pair.server_id, alpn, .{ .timeout_ms = 6_000 });
        defer primary_c.close();
        var primary_s = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
        defer primary_s.close();

        var bulk_c = try pair.client.connectWithOptions(pair.server_id, alpn, .{ .timeout_ms = 6_000 });
        defer bulk_c.close();
        var bulk_s = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
        defer bulk_s.close();

        // Negotiate ICE once on shared route -> BOTH primary and bulk connections promote to `.direct`.
        const neg = try negotiateBothThroughProxy(io, &primary_c, &primary_s, .{ .timeout_ms = 10_000 });
        if (neg.client_err) |e| return e;
        if (neg.server_err) |e| return e;

        const all_conns = [_]*net.Connection{ &primary_c, &bulk_c, &primary_s, &bulk_s };
        _ = try waitAllPathsFrom(io, &all_conns, .direct, 1, true, std.Io.Clock.awake.now(io).nanoseconds, 8_000);

        var ctrl_pair = try openStreamPair(&primary_c, &primary_s, .control);
        defer ctrl_pair.cli.close();
        defer ctrl_pair.srv.close();
        var c_ctrl = ctrl_pair.cli;
        var s_ctrl = ctrl_pair.srv;

        var inter_pair = try openStreamPair(&primary_c, &primary_s, .interactive);
        defer inter_pair.cli.close();
        defer inter_pair.srv.close();
        var c_inter = inter_pair.cli;
        var s_inter = inter_pair.srv;

        // 5A. Active drained bulk on independent `bulk_c` with continuous bounded supply
        //     guaranteeing 100% overlap across primary `control` (n=15) & `interactive` (n=15) echoes.
        {
            var bulk_pair = try openStreamPair(&bulk_c, &bulk_s, .bulk);
            defer bulk_pair.cli.close();
            defer bulk_pair.srv.close();
            var c_bulk = bulk_pair.cli;
            var s_bulk = bulk_pair.srv;

            var echoes_done = std.atomic.Value(bool).init(false);
            var bulk_sent_atomic = std.atomic.Value(u64).init(0);
            var bulk_rx_atomic = std.atomic.Value(u64).init(0);
            var bulk_finished = std.atomic.Value(bool).init(false);
            var writer_err: ?anyerror = null;
            var reader_err: ?anyerror = null;

            const BulkWriter = struct {
                fn run(
                    c_io: std.Io,
                    tx: *net.Stream,
                    done_echo: *std.atomic.Value(bool),
                    sent_out: *std.atomic.Value(u64),
                    fin_out: *std.atomic.Value(bool),
                    err_slot: *?anyerror,
                ) void {
                    const go = struct {
                        fn f(
                            i_io: std.Io,
                            s: *net.Stream,
                            d: *std.atomic.Value(bool),
                            so: *std.atomic.Value(u64),
                            fo: *std.atomic.Value(bool),
                        ) !void {
                            var buf: [16384]u8 = undefined;
                            var sent: u64 = 0;
                            const start_ns = std.Io.Clock.awake.now(i_io).nanoseconds;
                            const min_bytes: u64 = 256 * 1024;
                            const max_bytes: u64 = 8 * 1024 * 1024;
                            while (sent < min_bytes or !d.load(.acquire)) {
                                if (sent >= max_bytes) break;
                                if (std.Io.Clock.awake.now(i_io).nanoseconds - start_ns >= 12 * std.time.ns_per_s and sent >= min_bytes) break;
                                const n: usize = @intCast(@min(@as(u64, buf.len), max_bytes - sent));
                                for (buf[0..n], 0..) |*b, idx| b.* = bulkByteAt(sent + idx);
                                try s.writeAllWithOptions(buf[0..n], .{ .timeout_ms = 10_000 });
                                sent += n;
                                so.store(sent, .release);
                            }
                            fo.store(true, .release);
                            try s.finishWrite();
                        }
                    };
                    go.f(c_io, tx, done_echo, sent_out, fin_out) catch |err| {
                        fin_out.store(true, .release);
                        err_slot.* = err;
                    };
                }
            };
            const BulkReader = struct {
                fn run(rx: *net.Stream, rx_out: *std.atomic.Value(u64), err_slot: *?anyerror) void {
                    const go = struct {
                        fn f(s: *net.Stream, ro: *std.atomic.Value(u64)) !void {
                            var buf: [16384]u8 = undefined;
                            var got: u64 = 0;
                            while (true) {
                                const n = try s.readWithOptions(&buf, .{ .timeout_ms = 12_000 });
                                if (n == 0) break;
                                for (buf[0..n], 0..) |b, idx| {
                                    if (b != bulkByteAt(got + idx)) return error.CombinedBulkCorrupted;
                                }
                                got += n;
                                ro.store(got, .release);
                            }
                        }
                    };
                    go.f(rx, rx_out) catch |err| {
                        err_slot.* = err;
                    };
                }
            };

            var w_fut = try io.concurrent(BulkWriter.run, .{ io, &c_bulk, &echoes_done, &bulk_sent_atomic, &bulk_finished, &writer_err });
            defer {
                echoes_done.store(true, .release);
                w_fut.cancel(io);
            }
            var r_fut = try io.concurrent(BulkReader.run, .{ &s_bulk, &bulk_rx_atomic, &reader_err });
            defer r_fut.cancel(io);

            // Wait until bulk has started flowing through proxy before sampling echoes.
            for (0..1000) |_| {
                if (bulk_sent_atomic.load(.acquire) > 0 or bulk_finished.load(.acquire)) break;
                try io.sleep(.fromMilliseconds(2), .awake);
            } else return error.BulkDidNotStart;

            const win_act = try StableWindow.begin(mapper, .direct, &all_conns);
            const rx_start = bulk_rx_atomic.load(.acquire);
            var ctrl_rtts: [15]u64 = undefined;
            var int_rtts: [15]u64 = undefined;
            const ctrl_res = try runEchoBatch(io, &c_ctrl, &s_ctrl, 1, 'C', &ctrl_rtts, 6_000, &bulk_finished);
            const int_res = try runEchoBatch(io, &c_inter, &s_inter, 100, 'I', &int_rtts, 6_000, &bulk_finished);
            const rx_end = bulk_rx_atomic.load(.acquire);
            const w_act = try win_act.finish();

            echoes_done.store(true, .release);
            w_fut.await(io);
            r_fut.await(io);
            if (writer_err) |e| return e;
            if (reader_err) |e| return e;

            const total_sent = bulk_sent_atomic.load(.acquire);
            const total_rx = bulk_rx_atomic.load(.acquire);
            const rx_during_echo = rx_end - rx_start;
            if (total_rx != total_sent or total_rx < 256 * 1024) return error.CombinedBulkIncomplete;
            if (rx_during_echo == 0) return error.NoBulkRxDuringEchoes;
            if (ctrl_res.overlap_n == 0 or int_res.overlap_n == 0) return error.NoOverlapSamples;

            std.debug.print(
                "ICE_IMP combined_active(owd=25ms,loss=2pct,4Mbps/12K,mtu=1280): direct_stable=1 bulk={d}B rx_during_echo={d}B quic_del(c2s={d},s2c={d},loss={d},qdrop={d}) ctrl(ov={d}/{d},non_ov={d},p50/p95/p99/max={d}/{d}/{d}/{d}us,to={d}) int(ov={d}/{d},non_ov={d},p50/p95/p99/max={d}/{d}/{d}/{d}us,to={d})\n",
                .{
                    total_rx,               rx_during_echo,
                    w_act.delivery.c2s_quic, w_act.delivery.s2c_quic,
                    w_act.loss_delta,       w_act.qdrop_delta,
                    ctrl_res.overlap_n,     ctrl_rtts.len,
                    ctrl_res.non_overlap_n,
                    ctrl_res.stats.p50_us,  ctrl_res.stats.p95_us,
                    ctrl_res.stats.p99_us,  ctrl_res.stats.max_us,
                    ctrl_res.timeouts,      int_res.overlap_n,
                    int_rtts.len,           int_res.non_overlap_n,
                    int_res.stats.p50_us,
                    int_res.stats.p95_us,   int_res.stats.p99_us,
                    int_res.stats.max_us,   int_res.timeouts,
                },
            );
        }

        // 5B. Stalled unread multi-stream bulk on `bulk_c` + independent bulk probe,
        //     proving primary `control` & `interactive` echoes keep progressing over impaired `.direct`
        //     and exact spliced pre+post recovery once stalled readers drain!
        {
            var b0_pair = try openStreamPair(&bulk_c, &bulk_s, .bulk);
            defer b0_pair.cli.close();
            defer b0_pair.srv.close();
            var b0_tx = b0_pair.cli;
            var b0_rx = b0_pair.srv;

            var b1_pair = try openStreamPair(&bulk_c, &bulk_s, .bulk);
            defer b1_pair.cli.close();
            defer b1_pair.srv.close();
            var b1_tx = b1_pair.cli;
            var b1_rx = b1_pair.srv;

            var probe_pair = try openStreamPair(&bulk_c, &bulk_s, .control);
            defer probe_pair.cli.close();
            defer probe_pair.srv.close();
            var probe_tx = probe_pair.cli;
            var probe_rx = probe_pair.srv;

            const cap_per_stream: usize = 2 * 1024 * 1024;
            var chunk: [16384]u8 = undefined;
            var wrote0: usize = 0;
            var wrote1: usize = 0;
            var stalled0 = false;
            var stalled1 = false;
            while (wrote0 < cap_per_stream and !stalled0) {
                const n = @min(chunk.len, cap_per_stream - wrote0);
                for (chunk[0..n], 0..) |*b, i| b.* = bulkByteAt(wrote0 + i);
                if (b0_tx.writeWithOptions(chunk[0..n], .{ .timeout_ms = 250 })) |w| {
                    if (w == 0) {
                        stalled0 = true;
                    } else {
                        wrote0 += w;
                    }
                } else |err| switch (err) {
                    error.DeadlineExceeded => stalled0 = true,
                    else => return err,
                }
            }
            while (wrote1 < cap_per_stream and !stalled1) {
                const n = @min(chunk.len, cap_per_stream - wrote1);
                for (chunk[0..n], 0..) |*b, i| b.* = bulkByteAt(wrote1 + i);
                if (b1_tx.writeWithOptions(chunk[0..n], .{ .timeout_ms = 250 })) |w| {
                    if (w == 0) {
                        stalled1 = true;
                    } else {
                        wrote1 += w;
                    }
                } else |err| switch (err) {
                    error.DeadlineExceeded => stalled1 = true,
                    else => return err,
                }
            }
            if (!stalled0 or !stalled1) return error.BulkDidNotHitBackpressure;

            // Attempt independent small probe on stalled `bulk_c`, tracking exact pre-drain commit/rx.
            const probe_msg = "ice-imp-bulk-probe-v1";
            var probe_committed: usize = 0;
            if (probe_tx.writeWithOptions(probe_msg, .{ .timeout_ms = 250 })) |w| {
                probe_committed = w;
            } else |err| switch (err) {
                error.DeadlineExceeded => probe_committed = 0,
                else => return err,
            }
            var probe_buf: [probe_msg.len]u8 = undefined;
            var probe_pre_rx: usize = 0;
            if (probe_rx.readWithOptions(&probe_buf, .{ .timeout_ms = 200 })) |n| {
                probe_pre_rx = n;
            } else |err| switch (err) {
                error.DeadlineExceeded => probe_pre_rx = 0,
                else => return err,
            }

            // While bulk_c is stalled, primary_c MUST continue echoing over impaired `.direct`
            // with ALL FOUR connections (primary + bulk, both ends) remaining stably on `.direct`!
            const win_st = try StableWindow.begin(mapper, .direct, &all_conns);
            var s_ctrl_rtts: [10]u64 = undefined;
            var s_inter_rtts: [10]u64 = undefined;
            const sc_res = try runEchoBatch(io, &c_ctrl, &s_ctrl, 200, 'S', &s_ctrl_rtts, 6_000, null);
            const si_res = try runEchoBatch(io, &c_inter, &s_inter, 300, 'T', &s_inter_rtts, 6_000, null);
            const w_st = try win_st.finish();

            // Now drain both stalled bulk streams + finish probe and verify exact byte-for-byte spliced recovery!
            const DrainReader = struct {
                fn run(rx: *net.Stream, exp: usize, err_slot: *?anyerror) void {
                    const go = struct {
                        fn f(s: *net.Stream, expected: usize) !void {
                            var buf: [16384]u8 = undefined;
                            var got: usize = 0;
                            while (true) {
                                const n = try s.readWithOptions(&buf, .{ .timeout_ms = 12_000 });
                                if (n == 0) break;
                                for (buf[0..n], 0..) |b, i| {
                                    if (b != bulkByteAt(got + i)) return error.StalledDrainCorrupted;
                                }
                                got += n;
                            }
                            if (got != expected) return error.StalledDrainLengthMismatch;
                        }
                    };
                    go.f(rx, exp) catch |err| {
                        err_slot.* = err;
                    };
                }
            };
            var d0_err: ?anyerror = null;
            var d1_err: ?anyerror = null;
            var d0_fut = try io.concurrent(DrainReader.run, .{ &b0_rx, wrote0, &d0_err });
            defer d0_fut.cancel(io);
            var d1_fut = try io.concurrent(DrainReader.run, .{ &b1_rx, wrote1, &d1_err });
            defer d1_fut.cancel(io);

            try b0_tx.finishWrite();
            try b1_tx.finishWrite();
            d0_fut.await(io);
            d1_fut.await(io);
            if (d0_err) |e| return e;
            if (d1_err) |e| return e;

            if (probe_committed < probe_msg.len) {
                try probe_tx.writeAllWithOptions(probe_msg[probe_committed..], .{ .timeout_ms = 6_000 });
            }
            try probe_tx.finishWrite();
            var probe_total_rx = probe_pre_rx;
            while (probe_total_rx < probe_msg.len) {
                const n = try probe_rx.readWithOptions(probe_buf[probe_total_rx..], .{ .timeout_ms = 6_000 });
                if (n == 0) return error.ProbeTruncated;
                probe_total_rx += n;
            }
            if (!std.mem.eql(u8, &probe_buf, probe_msg)) return error.ProbeDataMismatch;
            var eof_b: [4]u8 = undefined;
            if (try probe_rx.readWithOptions(&eof_b, .{ .timeout_ms = 4_000 }) != 0) return error.UnexpectedTrailingData;

            std.debug.print(
                "ICE_IMP combined_stalled: direct_stable=1 quic_del(c2s={d},s2c={d}) stalled_bulk={d}+{d}B probe(commit={d},pre_rx={d},spliced_ok=1) primary_ctrl(n={d},p50/p95/p99/max={d}/{d}/{d}/{d}us,to={d}) primary_int(n={d},p50/p95/p99/max={d}/{d}/{d}/{d}us,to={d})\n",
                .{
                    w_st.delivery.c2s_quic, w_st.delivery.s2c_quic,
                    wrote0,                 wrote1,
                    probe_committed,        probe_pre_rx,
                    sc_res.stats.count,     sc_res.stats.p50_us,
                    sc_res.stats.p95_us,    sc_res.stats.p99_us,
                    sc_res.stats.max_us,    sc_res.timeouts,
                    si_res.stats.count,     si_res.stats.p50_us,
                    si_res.stats.p95_us,    si_res.stats.p99_us,
                    si_res.stats.max_us,    si_res.timeouts,
                },
            );
        }
    }
    try verifyCleanBudgets(io, &pair);
}

// ============================================================================
// Scenario 6: Blackhole (Negotiation vs Post-Promotion Fallback & Recovery)
//             + Cancel During Impaired Negotiation + Revoke No-Replay & Zero-Leak
// ============================================================================

fn runBlackholeAndCancel(io: std.Io, alloc: std.mem.Allocator, relay_cfg: net.RelayConfig, logical: IpAddress) !void {
    const stun_srv = try LocalStunServer.start(io, alloc);
    defer stun_srv.stopAndDeinit();

    // 6A. Negotiation-time blackhole -> ICE fails cleanly, stays on `.relay`, stream intact, budgets refunded.
    {
        const spec = imp.ImpairmentSpec{ .name = "ice_blackhole", .seed = base_seed + 6, .one_way_delay_ms = 10, .ip_mtu = 1500 };
        const mapper = try ImpairedIceMapper.start(io, alloc, stun_srv.address(), spec, true);
        defer _ = mapper.stopAndDeinit();

        var pair: EndpointPair = undefined;
        try pair.initInPlace(io, alloc, relay_cfg, logical, makeProxyIceCfg(mapper.stun_in_a.address), makeProxyIceCfg(mapper.stun_in_b.address), 0x41);
        defer pair.deinit();

        {
            var c_conn = try pair.client.connectWithOptions(pair.server_id, alpn, .{ .timeout_ms = 6_000 });
            defer c_conn.close();
            var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
            defer s_conn.close();

            var app_pair = try openStreamPair(&c_conn, &s_conn, .control);
            defer app_pair.cli.close();
            defer app_pair.srv.close();
            var c_app = app_pair.cli;
            var s_app = app_pair.srv;

            const mem_before = pair.client.budgetSnapshot().tracked_memory_bytes;
            const neg_bh = try negotiateBothThroughProxy(io, &c_conn, &s_conn, .{ .timeout_ms = 1_200 });
            if (neg_bh.client_err == null or neg_bh.server_err == null) return error.ExpectedBlackholeNegFailure;
            if (mapper.snapshot().blackhole_dropped == 0) return error.ExpectedBlackholeDrops;
            if ((c_conn.pathStatus() orelse return error.Lost).active != .relay) return error.UnexpectedDirectPromotion;
            if (pair.client.budgetSnapshot().tracked_memory_bytes > mem_before) return error.BudgetLeakAfterNegBlackhole;

            // Original Relay stream stays intact after failed impaired negotiation!
            var pre_rtts: [4]u64 = undefined;
            _ = try runEchoBatch(io, &c_app, &s_app, 1, 'R', &pre_rtts, 4_000, null);

            // 6B. Clear blackhole -> negotiate & promote `.relay -> .direct` -> echo seq 10..15 ->
            //     enable mid-transfer blackhole -> automatic fallback `.direct -> .relay` (shared-origin total time!) ->
            //     echo seq 16..21 on SAME original stream over stable `.relay` (0 QUIC/probe proxy delivery!) ->
            //     clear blackhole -> automatic re-promotion `.relay -> .direct` (shared-origin total time!) ->
            //     echo seq 22..27 on SAME original stream over stable `.direct` (bidirectional QUIC delivered!)
            const conns = [_]*net.Connection{ &c_conn, &s_conn };
            mapper.setBlackhole(false);
            const neg_ok = try negotiateBothThroughProxy(io, &c_conn, &s_conn, .{ .timeout_ms = 8_000 });
            if (neg_ok.client_err) |e| return e;
            if (neg_ok.server_err) |e| return e;
            _ = try waitAllPathsFrom(io, &conns, .direct, 1, true, std.Io.Clock.awake.now(io).nanoseconds, 6_000);

            const win_d1 = try StableWindow.begin(mapper, .direct, &conns);
            var rtts_d1: [6]u64 = undefined;
            _ = try runEchoBatch(io, &c_app, &s_app, 10, 'B', &rtts_d1, 4_000, null);
            _ = try win_d1.finish();

            const bh_drops_before = mapper.snapshot().blackhole_dropped;
            const t_bh = std.Io.Clock.awake.now(io).nanoseconds;
            mapper.setBlackhole(true);
            const fb_both = try waitAllPathsFrom(io, &conns, .relay, 2, false, t_bh, 6_000);
            if (mapper.snapshot().blackhole_dropped <= bh_drops_before) return error.ExpectedPostPromoBlackholeDrops;

            // Echo seq 16..21 over Relay on the SAME surviving app stream:
            // verifies BOTH endpoints stay stably on `.relay` (switches=2) with 0 proxy QUIC/probe delivery!
            const win_rel = try StableWindow.begin(mapper, .relay, &conns);
            var rtts_rel: [6]u64 = undefined;
            const rel_res = try runEchoBatch(io, &c_app, &s_app, 16, 'B', &rtts_rel, 4_000, null);
            _ = try win_rel.finish();

            // Clear blackhole -> measure shared-origin total time until BOTH automatically re-promote `.relay -> .direct` (switches=3)!
            const t_rec = std.Io.Clock.awake.now(io).nanoseconds;
            mapper.setBlackhole(false);
            const rec_both = try waitAllPathsFrom(io, &conns, .direct, 3, true, t_rec, 8_000);

            const win_d2 = try StableWindow.begin(mapper, .direct, &conns);
            var rtts_d2: [6]u64 = undefined;
            const d2_res = try runEchoBatch(io, &c_app, &s_app, 22, 'B', &rtts_d2, 4_000, null);
            const w_d2 = try win_d2.finish();

            // 6C. Explicit disconnect via revokePeer -> closed immediately, no silent replay on closed stream!
            try pair.client.revokePeer(pair.server_id);
            try pair.server.revokePeer(pair.client_id);
            if (!c_conn.isClosed() or !s_conn.isClosed()) return error.RevokeDidNotClose;
            if (c_app.writeAllWithOptions("must-not-replay", .{ .timeout_ms = 500 })) |_| {
                return error.WriteSucceededAfterRevoke;
            } else |_| {}

            std.debug.print(
                "ICE_IMP blackhole: neg_bh_stayed_relay=1 post_bh_fallback_both_ms={d} relay_echo(stable=1,n={d},p50={d}us,proxy_quic=0) recover_direct_both_ms={d} direct2_echo(stable=1,n={d},p50={d}us,c2s_q={d},s2c_q={d}) revoke_no_replay=1\n",
                .{
                    fb_both.elapsed_ms,
                    rel_res.stats.count,
                    rel_res.stats.p50_us,
                    rec_both.elapsed_ms,
                    d2_res.stats.count,
                    d2_res.stats.p50_us,
                    w_d2.delivery.c2s_quic,
                    w_d2.delivery.s2c_quic,
                },
            );
        }
        try verifyCleanBudgets(io, &pair);
    }

    // 6D. Explicit CancelToken during impaired blackhole negotiation -> prompt `error.Canceled`, Relay intact, leaks=0.
    {
        const spec = imp.ImpairmentSpec{ .name = "ice_cancel_bh", .seed = base_seed + 60, .ip_mtu = 1500 };
        const mapper = try ImpairedIceMapper.start(io, alloc, stun_srv.address(), spec, true);
        defer _ = mapper.stopAndDeinit();

        var pair: EndpointPair = undefined;
        try pair.initInPlace(io, alloc, relay_cfg, logical, makeProxyIceCfg(mapper.stun_in_a.address), makeProxyIceCfg(mapper.stun_in_b.address), 0x43);
        defer pair.deinit();

        {
            var c_conn = try pair.client.connectWithOptions(pair.server_id, alpn, .{ .timeout_ms = 6_000 });
            defer c_conn.close();
            var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
            defer s_conn.close();

            var app_pair = try openStreamPair(&c_conn, &s_conn, .control);
            defer app_pair.cli.close();
            defer app_pair.srv.close();
            var c_app = app_pair.cli;
            var s_app = app_pair.srv;

            var token = net.CancelToken{};
            const CancelHelper = struct {
                fn run(c_io: std.Io, tok: *net.CancelToken) void {
                    c_io.sleep(.fromMilliseconds(150), .awake) catch {};
                    tok.cancel();
                }
            };
            var c_fut = try io.concurrent(CancelHelper.run, .{ io, &token });
            defer c_fut.cancel(io);

            const mem_before = pair.client.budgetSnapshot().tracked_memory_bytes;
            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            const res = try negotiateBothThroughProxy(io, &c_conn, &s_conn, .{ .timeout_ms = 4_000, .cancel = &token });
            const elapsed_ms: u64 = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms));
            c_fut.await(io);

            if (res.client_err != @as(?anyerror, error.Canceled) or res.server_err != @as(?anyerror, error.Canceled)) return error.ExpectedCancelBoth;
            if (elapsed_ms > 1_000) return error.CancelTooSlow;
            if (pair.client.budgetSnapshot().tracked_memory_bytes > mem_before) return error.CancelBudgetLeak;
            if ((c_conn.pathStatus() orelse return error.Lost).active != .relay) return error.UnexpectedDirectPromotion;

            var rtts: [4]u64 = undefined;
            _ = try runEchoBatch(io, &c_app, &s_app, 1, 'X', &rtts, 4_000, null);
            std.debug.print("ICE_IMP cancel_during_impaired_neg: elapsed_ms={d} relay_intact=1 leaks=0\n", .{elapsed_ms});
        }
        try verifyCleanBudgets(io, &pair);
    }
}

// ============================================================================
// Main Entrypoint
// ============================================================================

const Case = enum {
    baseline,
    delay,
    loss,
    rate_mtu,
    combined,
    blackhole,
};

pub fn main(init: std.process.Init) !void {
    // Keep libjuice warnings off stdout in this standalone harness (Go `TestStandalone`
    // checks stdout strictly for `'!'`). The public SDK never mutates global log state.
    c.juice_set_log_level(c.JUICE_LOG_LEVEL_NONE);

    const io = init.io;
    const alloc = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 3) return error.MissingRelayArgs;

    const relay_port = try std.fmt.parseInt(u16, args[1], 10);
    const ca_file = args[2];
    const relay_cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(relay_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
    };

    const case_name = init.environ_map.get("OCTOII_ICE_IMP_CASE") orelse "baseline";
    const case = std.meta.stringToEnum(Case, case_name) orelse return error.UnknownCase;

    // Logical UDP trap socket: verifies ZERO UDP packets ever leak to the logical tuple.
    const trap = try (IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap.close(io);

    switch (case) {
        .baseline => try runBaseline(io, alloc, relay_cfg, trap.address),
        .delay => try runDelay(io, alloc, relay_cfg, trap.address),
        .loss => try runLoss(io, alloc, relay_cfg, trap.address),
        .rate_mtu => try runRateAndMtu(io, alloc, relay_cfg, trap.address),
        .combined => try runCombined(io, alloc, relay_cfg, trap.address),
        .blackhole => try runBlackholeAndCancel(io, alloc, relay_cfg, trap.address),
    }

    var pkt: [2048]u8 = undefined;
    if (trap.receiveTimeout(io, &pkt, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(50) } })) |_| {
        return error.LogicalUdpLeak;
    } else |err| if (err != error.Timeout) return err;

    try std.Io.File.stdout().writeStreamingAll(io, "!");
}
