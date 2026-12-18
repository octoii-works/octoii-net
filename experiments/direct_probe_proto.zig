// 0.6.2 P0 Feasibility Prototype:
//   1. Empirical OpenSSL 3.5 QUIC TLS 1.3 custom extension (`SSL_CTX_add_custom_ext`)
//      capability-negotiation test (upgraded<->upgraded, upgraded<->unmodified 0.6.1,
//      unmodified 0.6.1<->upgraded) — WITHOUT modifying production `openssl.zig`!
//   2. Real loopback ordinary Direct coalesced probing (1 vs 32 views) over real
//      OpenSSL 3.5 QUIC `DgramPair` + loopback UDP sockets + TLS exporter keys
//      (`EXPORTER-octoii-net-direct-check-v1`) + `routing/probe.zig` + `routing/direct_probe.zig`.
//   3. Zero-wire-change capability gating (`.unknown` -> `.unsupported_or_unknown`, NEVER
//      `.suspect`; latches `.supported` on confirmed reply), independent multi-waiter cancel,
//      local send saturation, bidirectional UDP blackhole (sockets open), recovery,
//      `networkChanged`, revocation fencing, and bounded demux stress (O(1) lookup + spoof throttle).
const std = @import("std");
const proto = @import("internal_probe_proto");
const openssl = proto.openssl;
const probe = proto.probe;
const dp = proto.direct_probe;
const Tracker = proto.budget.BudgetTracker;
const c = openssl.c;
const IpAddress = std.Io.net.IpAddress;
const ns_per_ms = std.time.ns_per_ms;
const ns_per_us = std.time.ns_per_us;

// ===========================================================================
// Part 1: Empirical OpenSSL 3.5 QUIC TLS 1.3 custom extension feasibility
// ===========================================================================

const proto_cap_ext_type: c_uint = 0xFE62; // private-use TLS extension ID (prototype only)
const cap_bit_direct_probe_v1: u8 = 0x01;

const CapExtState = struct {
    advertise: bool = false,
    peer_supported: bool = false,
    add_calls: u32 = 0,
    parse_calls: u32 = 0,
    wire_byte: [1]u8 = .{cap_bit_direct_probe_v1},
};

var cap_ex_idx: std.atomic.Value(c_int) = .init(-1);

fn getCapExIdx() !c_int {
    const cur = cap_ex_idx.load(.acquire);
    if (cur >= 0) return cur;
    const idx = c.SSL_get_ex_new_index(0, null, null, null, null);
    if (idx < 0) return error.OpenSslError;
    if (cap_ex_idx.cmpxchgStrong(-1, idx, .acq_rel, .acquire)) |actual| return actual;
    return idx;
}

fn setCapState(ssl: *c.SSL, st: *CapExtState) !void {
    const idx = try getCapExIdx();
    if (c.SSL_set_ex_data(ssl, idx, st) != 1) return error.OpenSslError;
}

fn getCapState(ssl: ?*c.SSL) ?*CapExtState {
    const s = ssl orelse return null;
    const idx = cap_ex_idx.load(.acquire);
    if (idx < 0) return null;
    const p = c.SSL_get_ex_data(s, idx) orelse return null;
    return @ptrCast(@alignCast(p));
}

fn capAddCb(
    ssl: ?*c.SSL,
    ext_type: c_uint,
    context: c_uint,
    out: [*c][*c]const u8,
    outlen: [*c]usize,
    _: ?*c.X509,
    _: usize,
    _: [*c]c_int,
    add_arg: ?*anyopaque,
) callconv(.c) c_int {
    _ = ext_type;
    // On server listener, `SSL_accept_connection` hasn't attached per-conn ex_data yet during
    // handshake; fall back to ctx-level `add_arg` (`*CapExtState`).
    const st: *CapExtState = getCapState(ssl) orelse @ptrCast(@alignCast(add_arg orelse return 0));
    if (!st.advertise) return 0;
    // Server only echoes in EncryptedExtensions if client offered it (RFC 8446 §4.2)!
    if ((context & c.SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS) != 0 and !st.peer_supported) {
        return 0;
    }
    st.add_calls += 1;
    out.* = &st.wire_byte;
    outlen.* = 1;
    return 1;
}

fn capParseCb(
    ssl: ?*c.SSL,
    ext_type: c_uint,
    _: c_uint,
    in: [*c]const u8,
    inlen: usize,
    _: ?*c.X509,
    _: usize,
    al: [*c]c_int,
    parse_arg: ?*anyopaque,
) callconv(.c) c_int {
    _ = ext_type;
    const st: *CapExtState = getCapState(ssl) orelse @ptrCast(@alignCast(parse_arg orelse return 1));
    st.parse_calls += 1;
    if (in == null or inlen < 1) {
        al.* = c.SSL_AD_DECODE_ERROR;
        return 0;
    }
    if ((in[0] & cap_bit_direct_probe_v1) != 0) {
        st.peer_supported = true;
    }
    return 1;
}

fn matchProtoAlpn(_: ?*anyopaque, offered: []const u8) bool {
    return std.mem.eql(u8, offered, "octoii.062.proto/1");
}

fn pumpDgramHandshake(
    io: std.Io,
    cli_ssl: *c.SSL,
    cli_pair: *openssl.DgramPair,
    srv_listener: *c.SSL,
    srv_pair: *openssl.DgramPair,
    cli_addr: IpAddress,
    srv_addr: IpAddress,
) !*c.SSL {
    var accepted: ?*c.SSL = null;
    var buf: [2048]u8 = undefined;
    var cli_done = false;
    var srv_done = false;
    var c2s_pkts: usize = 0;
    var s2c_pkts: usize = 0;

    var iter: usize = 0;
    while (iter < 200 and (!cli_done or !srv_done)) : (iter += 1) {
        var moved = false;
        if (!cli_done) {
            const rc = c.SSL_connect(cli_ssl);
            if (rc == 1) {
                cli_done = true;
                moved = true;
            } else {
                const ec = c.SSL_get_error(cli_ssl, rc);
                if (ec != c.SSL_ERROR_WANT_READ and ec != c.SSL_ERROR_WANT_WRITE) {
                    var ebuf: [256]u8 = @splat(0);
                    const e = c.ERR_get_error();
                    c.ERR_error_string_n(e, &ebuf, ebuf.len);
                    std.debug.print("CLI_CONNECT_ERR ec={d} ossl={s}\n", .{ ec, std.mem.sliceTo(&ebuf, 0) });
                    return error.HandshakeIncomplete;
                }
                c.ERR_clear_error();
            }
        }
        _ = c.SSL_handle_events(cli_ssl);

        while (cli_pair.drainDatagram(&buf)) |pkt| {
            moved = true;
            c2s_pkts += 1;
            _ = try srv_pair.injectDatagram(buf[0..pkt.len], cli_addr);
        }

        _ = c.SSL_handle_events(srv_listener);
        if (accepted == null) {
            if (c.SSL_accept_connection(srv_listener, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |s| {
                accepted = s;
                moved = true;
                _ = c.SSL_set_blocking_mode(s, 0);
                _ = c.SSL_set_default_stream_mode(s, c.SSL_DEFAULT_STREAM_MODE_NONE);
            }
        }
        if (accepted) |s| {
            if (!srv_done) {
                const rc = c.SSL_accept(s);
                if (rc == 1) {
                    srv_done = true;
                    moved = true;
                } else {
                    const ec = c.SSL_get_error(s, rc);
                    if (ec != c.SSL_ERROR_WANT_READ and ec != c.SSL_ERROR_WANT_WRITE) {
                        var ebuf: [256]u8 = @splat(0);
                        const e = c.ERR_get_error();
                        c.ERR_error_string_n(e, &ebuf, ebuf.len);
                        std.debug.print("SRV_ACCEPT_ERR ec={d} ossl={s}\n", .{ ec, std.mem.sliceTo(&ebuf, 0) });
                        return error.HandshakeIncomplete;
                    }
                    c.ERR_clear_error();
                }
            }
            _ = c.SSL_handle_events(s);
        }

        while (srv_pair.drainDatagram(&buf)) |pkt| {
            moved = true;
            s2c_pkts += 1;
            _ = try cli_pair.injectDatagram(buf[0..pkt.len], srv_addr);
        }
        if (!moved) {
            _ = io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
    }
    if (!cli_done or !srv_done) {
        std.debug.print("HANDSHAKE_TIMEOUT cli_done={} srv_done={} accepted={} c2s={d} s2c={d}\n", .{ cli_done, srv_done, accepted != null, c2s_pkts, s2c_pkts });
        return error.HandshakeIncomplete;
    }
    return accepted orelse return error.MissingAcceptedConn;
}

fn runCustomExtCase(io: std.Io, cli_upgraded: bool, srv_upgraded: bool) !struct { cli_sees_peer: bool, srv_sees_peer: bool, ext_registered: bool } {
    const cli_id = try proto.Identity.fromSeed(@splat(0x51));
    const srv_id = try proto.Identity.fromSeed(@splat(0x52));
    var cli_bundle = try openssl.createSelfSignedCert(cli_id, .{});
    defer cli_bundle.deinit();
    var srv_bundle = try openssl.createSelfSignedCert(srv_id, .{});
    defer srv_bundle.deinit();

    var cli_verify = openssl.VerifyState{ .role = .client, .expected_peer_id = srv_id.peerId() };
    const cli_ctx = try openssl.createClientCtx(&cli_bundle, &cli_verify, .{});
    defer c.SSL_CTX_free(cli_ctx);

    const alpn_policy = openssl.AlpnPolicy{ .match_fn = matchProtoAlpn };
    const srv_ctx = try openssl.createServerCtx(&srv_bundle, &alpn_policy, .{});
    defer c.SSL_CTX_free(srv_ctx);

    var cli_cap = CapExtState{ .advertise = cli_upgraded };
    var srv_cap = CapExtState{ .advertise = srv_upgraded };

    var ext_reg_ok = true;
    if (cli_upgraded) {
        const rc = c.SSL_CTX_add_custom_ext(
            cli_ctx,
            proto_cap_ext_type,
            c.SSL_EXT_CLIENT_HELLO | c.SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS,
            capAddCb,
            null,
            &cli_cap,
            capParseCb,
            &cli_cap,
        );
        if (rc != 1) {
            ext_reg_ok = false;
            c.ERR_clear_error();
        }
    }
    if (srv_upgraded) {
        const rc = c.SSL_CTX_add_custom_ext(
            srv_ctx,
            proto_cap_ext_type,
            c.SSL_EXT_CLIENT_HELLO | c.SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS,
            capAddCb,
            null,
            &srv_cap,
            capParseCb,
            &srv_cap,
        );
        if (rc != 1) {
            ext_reg_ok = false;
            c.ERR_clear_error();
        }
    }

    var cli_pair = try openssl.DgramPair.init(64 * 1024);
    defer cli_pair.deinit();
    var srv_pair = try openssl.DgramPair.init(64 * 1024);
    defer srv_pair.deinit();

    const srv_listener = c.SSL_new_listener(srv_ctx, 0) orelse return error.OpenSslError;
    defer c.SSL_free(srv_listener);
    srv_pair.attachToSsl(srv_listener);
    _ = c.SSL_set_blocking_mode(srv_listener, 0);
    if (c.SSL_listen(srv_listener) != 1) return error.OpenSslError;

    const cli_ssl = c.SSL_new(cli_ctx) orelse return error.OpenSslError;
    defer c.SSL_free(cli_ssl);
    try setCapState(cli_ssl, &cli_cap);
    try openssl.setClientAlpn(cli_ssl, "octoii.062.proto/1");
    cli_pair.attachToSsl(cli_ssl);
    _ = c.SSL_set_blocking_mode(cli_ssl, 0);
    _ = c.SSL_set_default_stream_mode(cli_ssl, c.SSL_DEFAULT_STREAM_MODE_NONE);

    const cli_addr = IpAddress{ .ip4 = .loopback(41001) };
    const srv_addr = IpAddress{ .ip4 = .loopback(41002) };
    const srv_bio_addr = try openssl.ipAddressToBioAddr(srv_addr);
    defer c.BIO_ADDR_free(srv_bio_addr);
    if (c.SSL_set1_initial_peer_addr(cli_ssl, srv_bio_addr) != 1) return error.OpenSslError;

    const srv_conn = try pumpDgramHandshake(io, cli_ssl, &cli_pair, srv_listener, &srv_pair, cli_addr, srv_addr);
    defer c.SSL_free(srv_conn);

    return .{
        .cli_sees_peer = cli_cap.peer_supported,
        .srv_sees_peer = srv_cap.peer_supported,
        .ext_registered = ext_reg_ok,
    };
}

// ===========================================================================
// Part 2: Real Loopback Coalesced Direct Probe Prototype & Measurements
// ===========================================================================

const ProbeKeys = struct {
    send: probe.Key,
    receive: probe.Key,
};

fn exportDirectProbeKeys(ssl: *c.SSL, is_client: bool) !ProbeKeys {
    const label = "EXPORTER-octoii-net-direct-check-v1";
    var material: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &material);
    if (c.SSL_export_keying_material(ssl, &material, material.len, label, label.len, null, 0, 1) != 1) {
        return error.ExporterFailed;
    }
    return .{
        .send = if (is_client) material[0..32].* else material[32..64].*,
        .receive = if (is_client) material[32..64].* else material[0..32].*,
    };
}

fn tryRecvUdp(fd: std.posix.fd_t, buf: []u8) ?struct { data: []const u8, from: IpAddress } {
    var sa: std.posix.sockaddr.in = std.mem.zeroes(std.posix.sockaddr.in);
    var slen: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    const n = std.c.recvfrom(fd, buf.ptr, buf.len, 0, @ptrCast(&sa), &slen);
    if (n <= 0) return null;
    const ip_bytes: [4]u8 = @bitCast(sa.addr);
    const port: u16 = std.mem.bigToNative(u16, sa.port);
    return .{
        .data = buf[0..@intCast(n)],
        .from = .{ .ip4 = .{ .bytes = ip_bytes, .port = port } },
    };
}

/// Real loopback UDP + OpenSSL 3.5 QUIC peer pair for measuring ordinary Direct
/// coalesced probing with controlled bidirectional blackhole / delay / local saturation.
const LoopbackHarness = struct {
    io: std.Io,
    cli_sock: std.Io.net.Socket,
    srv_sock: std.Io.net.Socket,
    cli_addr: IpAddress,
    srv_addr: IpAddress,
    cli_ctx: *c.SSL_CTX,
    srv_ctx: *c.SSL_CTX,
    cli_bundle: openssl.CertBundle,
    srv_bundle: openssl.CertBundle,
    cli_verify: openssl.VerifyState,
    alpn_policy: openssl.AlpnPolicy,
    cli_pair: openssl.DgramPair,
    srv_pair: openssl.DgramPair,
    srv_listener: *c.SSL,
    cli_ssl: *c.SSL,
    srv_ssl: *c.SSL,
    cli_keys: ProbeKeys,
    srv_keys: ProbeKeys,

    // Prototype control & impairment toggles (sockets stay open throughout!)
    blackhole: bool = false,
    local_send_blocked: bool = false,
    responder_enabled: bool = false,
    reply_delay_ms: u32 = 0,

    // Server-side bounded demux table & state
    srv_demux: dp.BoundedDemuxTable = .{},
    srv_conn_bound: bool = false,
    srv_hmac_checks: u64 = 0,
    srv_probes_replied: u64 = 0,
    cli_probes_sent: u64 = 0,
    cli_replies_recv: u64 = 0,
    c2s_dropped: u64 = 0,
    s2c_dropped: u64 = 0,

    // Delayed reply queue (fixed size, zero alloc) for real-time delay/cancel/revoke tests
    delayed_reply_active: bool = false,
    delayed_reply_at_ns: i96 = 0,
    delayed_reply_buf: [probe.size]u8 = undefined,

    fn init(io: std.Io) !*LoopbackHarness {
        const self = try std.heap.page_allocator.create(LoopbackHarness);
        errdefer std.heap.page_allocator.destroy(self);

        const cli_id = try proto.Identity.fromSeed(@splat(0x61));
        const srv_id = try proto.Identity.fromSeed(@splat(0x62));

        self.* = .{
            .io = io,
            .cli_sock = try (IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp }),
            .srv_sock = try (IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp }),
            .cli_addr = undefined,
            .srv_addr = undefined,
            .cli_ctx = undefined,
            .srv_ctx = undefined,
            .cli_bundle = try openssl.createSelfSignedCert(cli_id, .{}),
            .srv_bundle = try openssl.createSelfSignedCert(srv_id, .{}),
            .cli_verify = .{ .role = .client, .expected_peer_id = srv_id.peerId() },
            .alpn_policy = .{ .match_fn = matchProtoAlpn },
            .cli_pair = try openssl.DgramPair.init(64 * 1024),
            .srv_pair = try openssl.DgramPair.init(64 * 1024),
            .srv_listener = undefined,
            .cli_ssl = undefined,
            .srv_ssl = undefined,
            .cli_keys = undefined,
            .srv_keys = undefined,
        };
        self.cli_addr = self.cli_sock.address;
        self.srv_addr = self.srv_sock.address;

        // Put both UDP sockets in non-blocking mode for bounded event-driven polling.
        for ([_]std.posix.fd_t{ self.cli_sock.handle, self.srv_sock.handle }) |fd| {
            const nonblock_bit: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
            const fl = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
            if (fl < 0 or std.c.fcntl(fd, std.c.F.SETFL, fl | nonblock_bit) < 0) return error.NonBlockFailed;
        }

        self.cli_ctx = try openssl.createClientCtx(&self.cli_bundle, &self.cli_verify, .{});
        self.srv_ctx = try openssl.createServerCtx(&self.srv_bundle, &self.alpn_policy, .{});

        self.srv_listener = c.SSL_new_listener(self.srv_ctx, 0) orelse return error.OpenSslError;
        self.srv_pair.attachToSsl(self.srv_listener);
        _ = c.SSL_set_blocking_mode(self.srv_listener, 0);
        if (c.SSL_listen(self.srv_listener) != 1) return error.OpenSslError;

        self.cli_ssl = c.SSL_new(self.cli_ctx) orelse return error.OpenSslError;
        try openssl.setClientAlpn(self.cli_ssl, "octoii.062.proto/1");
        self.cli_pair.attachToSsl(self.cli_ssl);
        _ = c.SSL_set_blocking_mode(self.cli_ssl, 0);
        _ = c.SSL_set_default_stream_mode(self.cli_ssl, c.SSL_DEFAULT_STREAM_MODE_NONE);

        const srv_bio_addr = try openssl.ipAddressToBioAddr(self.srv_addr);
        defer c.BIO_ADDR_free(srv_bio_addr);
        if (c.SSL_set1_initial_peer_addr(self.cli_ssl, srv_bio_addr) != 1) return error.OpenSslError;

        // Perform QUIC handshake over the REAL loopback UDP sockets!
        self.srv_ssl = try self.handshakeOverRealUdp();
        self.cli_keys = try exportDirectProbeKeys(self.cli_ssl, true);
        self.srv_keys = try exportDirectProbeKeys(self.srv_ssl, false);
        return self;
    }

    fn deinit(self: *LoopbackHarness) void {
        c.SSL_free(self.srv_ssl);
        c.SSL_free(self.cli_ssl);
        c.SSL_free(self.srv_listener);
        self.cli_pair.deinit();
        self.srv_pair.deinit();
        c.SSL_CTX_free(self.cli_ctx);
        c.SSL_CTX_free(self.srv_ctx);
        self.cli_bundle.deinit();
        self.srv_bundle.deinit();
        self.cli_sock.close(self.io);
        self.srv_sock.close(self.io);
        std.heap.page_allocator.destroy(self);
    }

    fn pollFds(self: *LoopbackHarness, timeout_ms: c_int) void {
        var pfds = [_]std.posix.pollfd{
            .{ .fd = self.cli_sock.handle, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = self.srv_sock.handle, .events = std.posix.POLL.IN, .revents = 0 },
        };
        _ = std.c.poll(&pfds, pfds.len, timeout_ms);
    }

    fn flushQuicTx(self: *LoopbackHarness) void {
        var buf: [2048]u8 = undefined;
        while (self.cli_pair.drainDatagram(&buf)) |pkt| {
            if (self.blackhole) {
                self.c2s_dropped += 1;
            } else {
                const dst = pkt.dest orelse self.srv_addr;
                self.cli_sock.send(self.io, &dst, buf[0..pkt.len]) catch {};
            }
        }
        while (self.srv_pair.drainDatagram(&buf)) |pkt| {
            if (self.blackhole) {
                self.s2c_dropped += 1;
            } else {
                const dst = pkt.dest orelse self.cli_addr;
                self.srv_sock.send(self.io, &dst, buf[0..pkt.len]) catch {};
            }
        }
    }

    fn handshakeOverRealUdp(self: *LoopbackHarness) !*c.SSL {
        var accepted: ?*c.SSL = null;
        var cli_done = false;
        var srv_done = false;
        var rx_buf: [2048]u8 = undefined;

        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + 5 * std.time.ns_per_s;
        while (!cli_done or !srv_done) {
            if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline_ns) return error.HandshakeTimeout;

            if (!cli_done) {
                if (c.SSL_connect(self.cli_ssl) == 1) cli_done = true else c.ERR_clear_error();
            }
            _ = c.SSL_handle_events(self.cli_ssl);
            self.flushQuicTx();

            while (tryRecvUdp(self.srv_sock.handle, &rx_buf)) |msg| {
                _ = try self.srv_pair.injectDatagram(msg.data, msg.from);
            }
            _ = c.SSL_handle_events(self.srv_listener);
            if (accepted == null) {
                if (c.SSL_accept_connection(self.srv_listener, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |s| {
                    accepted = s;
                    _ = c.SSL_set_blocking_mode(s, 0);
                    _ = c.SSL_set_default_stream_mode(s, c.SSL_DEFAULT_STREAM_MODE_NONE);
                }
            }
            if (accepted) |s| {
                if (!srv_done) {
                    if (c.SSL_accept(s) == 1) srv_done = true else c.ERR_clear_error();
                }
                _ = c.SSL_handle_events(s);
            }
            self.flushQuicTx();

            while (tryRecvUdp(self.cli_sock.handle, &rx_buf)) |msg| {
                _ = try self.cli_pair.injectDatagram(msg.data, msg.from);
            }
            if (!cli_done or !srv_done) self.pollFds(5);
        }
        return accepted orelse return error.MissingAcceptedConn;
    }

    /// Send a 1,200 B authenticated Direct probe request from client -> server over real UDP.
    fn sendClientProbe(self: *LoopbackHarness, tx: probe.Tx) bool {
        if (self.local_send_blocked) return false;
        var pkt: [probe.size]u8 = undefined;
        probe.request(&pkt, tx, self.cli_keys.send);
        if (self.blackhole) {
            self.c2s_dropped += 1;
            self.cli_probes_sent += 1;
            return true; // Local UDP send succeeded into the blackhole!
        }
        self.cli_sock.send(self.io, &self.srv_addr, &pkt) catch return false;
        self.cli_probes_sent += 1;
        return true;
    }

    /// Drain server UDP socket: demux `probe.isProbe` via `BoundedDemuxTable` (never touching
    /// `route.auto`!), pass non-probes cleanly into QUIC `DgramPair`.
    fn pumpServerUdp(self: *LoopbackHarness, now_ns: i96) void {
        var rx_buf: [2048]u8 = undefined;
        while (tryRecvUdp(self.srv_sock.handle, &rx_buf)) |msg| {
            if (!probe.isProbe(msg.data)) {
                _ = self.srv_pair.injectDatagram(msg.data, msg.from) catch {};
                continue;
            }
            if (!self.responder_enabled) continue; // Simulates unmodified 0.6.1 peer!

            // Bounded demux: O(1) lookup on bound tuple; gated cold-scan only if unbound.
            const candidates = self.srv_demux.lookup(msg.from);
            var matched = false;
            var req_tx: probe.Tx = undefined;
            if (candidates.len > 0) {
                for (candidates) |_| {
                    self.srv_hmac_checks += 1;
                    if (probe.verify(msg.data, self.srv_keys.receive)) |m| {
                        if (m.kind == .request) {
                            matched = true;
                            req_tx = m.tx;
                            break;
                        }
                    }
                }
            } else if (!self.srv_conn_bound and self.srv_demux.allowColdScan(now_ns)) {
                self.srv_hmac_checks += 1;
                if (probe.verify(msg.data, self.srv_keys.receive)) |m| {
                    if (m.kind == .request) {
                        _ = self.srv_demux.bind(msg.from, 1);
                        self.srv_conn_bound = true;
                        matched = true;
                        req_tx = m.tx;
                    }
                }
            }
            if (!matched) continue;
            if (!self.srv_demux.allowReply(msg.from, now_ns)) continue;

            var reply_pkt: [probe.size]u8 = undefined;
            probe.success(&reply_pkt, req_tx, self.srv_keys.send, msg.from);
            if (self.reply_delay_ms > 0) {
                self.delayed_reply_buf = reply_pkt;
                self.delayed_reply_at_ns = now_ns + @as(i96, self.reply_delay_ms) * ns_per_ms;
                self.delayed_reply_active = true;
            } else {
                self.emitServerReply(&reply_pkt);
            }
        }

        if (self.delayed_reply_active and now_ns >= self.delayed_reply_at_ns) {
            self.delayed_reply_active = false;
            self.emitServerReply(&self.delayed_reply_buf);
        }
    }

    fn emitServerReply(self: *LoopbackHarness, pkt: *const [probe.size]u8) void {
        if (self.blackhole) {
            self.s2c_dropped += 1;
            return;
        }
        self.srv_sock.send(self.io, &self.cli_addr, pkt) catch {};
        self.srv_probes_replied += 1;
    }

    /// Drain client UDP socket: verify `probe.success` against `cli_keys.receive`, pass QUIC
    /// packets to `cli_pair`.
    fn pumpClientUdp(self: *LoopbackHarness, now_ns: i96, machine: *dp.ProbeMachine, tracker: *Tracker, out_batch: *dp.CompletionBatch) void {
        var rx_buf: [2048]u8 = undefined;
        while (tryRecvUdp(self.cli_sock.handle, &rx_buf)) |msg| {
            if (!probe.isProbe(msg.data)) {
                _ = self.cli_pair.injectDatagram(msg.data, msg.from) catch {};
                continue;
            }
            const parsed = probe.verify(msg.data, self.cli_keys.receive) orelse continue;
            if (parsed.kind != .success) continue;
            self.cli_replies_recv += 1;
            const b = machine.onReply(now_ns, parsed.tx, machine.path_gen, machine.revocation_epoch, tracker);
            for (b.slice()) |comp| {
                if (out_batch.len < dp.max_waiters) {
                    out_batch.items[out_batch.len] = comp;
                    out_batch.len += 1;
                }
            }
        }
    }

    /// Echo one short QUIC stream payload over the exact same UDP socket to prove zero QUIC interference!
    fn quicStreamEcho(self: *LoopbackHarness, payload: []const u8) !void {
        const cli_st = c.SSL_new_stream(self.cli_ssl, 0) orelse return error.OpenStreamFailed;
        defer c.SSL_free(cli_st);
        var srv_st: ?*c.SSL = null;
        defer if (srv_st) |s| c.SSL_free(s);

        var wrote: usize = 0;
        var srv_echoed = false;
        var srv_buf: [128]u8 = undefined;
        var cli_buf: [128]u8 = undefined;
        var cli_got: usize = 0;

        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + 3 * std.time.ns_per_s;
        while (cli_got < payload.len) {
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= deadline_ns) return error.QuicEchoTimeout;

            if (wrote < payload.len) {
                var n: usize = 0;
                if (c.SSL_write_ex(cli_st, payload.ptr + wrote, payload.len - wrote, &n) == 1) {
                    wrote += n;
                } else c.ERR_clear_error();
            }
            _ = c.SSL_handle_events(self.cli_ssl);
            self.flushQuicTx();

            self.pumpServerUdp(now);
            _ = c.SSL_handle_events(self.srv_ssl);
            if (srv_st == null) {
                if (c.SSL_accept_stream(self.srv_ssl, c.SSL_ACCEPT_STREAM_NO_BLOCK)) |s| {
                    srv_st = s;
                }
            }
            if (srv_st) |s| {
                if (!srv_echoed) {
                    var rn: usize = 0;
                    if (c.SSL_read_ex(s, &srv_buf, srv_buf.len, &rn) == 1 and rn > 0) {
                        var wn: usize = 0;
                        _ = c.SSL_write_ex(s, &srv_buf, rn, &wn);
                        srv_echoed = true;
                    } else c.ERR_clear_error();
                }
            }
            _ = c.SSL_handle_events(self.srv_ssl);
            self.flushQuicTx();

            var dummy_machine = dp.ProbeMachine.init(.unsupported, 0, 0);
            var dummy_tracker = Tracker.init(.{}, self.io);
            defer dummy_tracker.deinit(std.heap.page_allocator);
            var dummy_batch = dp.CompletionBatch{};
            self.pumpClientUdp(now, &dummy_machine, &dummy_tracker, &dummy_batch);
            _ = c.SSL_handle_events(self.cli_ssl);

            var crn: usize = 0;
            if (c.SSL_read_ex(cli_st, cli_buf[cli_got..].ptr, payload.len - cli_got, &crn) == 1 and crn > 0) {
                cli_got += crn;
            } else c.ERR_clear_error();

            if (cli_got < payload.len) self.pollFds(5);
        }
        if (!std.mem.eql(u8, cli_buf[0..cli_got], payload)) return error.QuicEchoMismatch;
    }

    fn driveUntilBatch(
        self: *LoopbackHarness,
        machine: *dp.ProbeMachine,
        tracker: *Tracker,
        expected_count: usize,
        watchdog_ms: u32,
        wakes_out: *u64,
    ) !dp.CompletionBatch {
        var out = dp.CompletionBatch{};
        const watchdog_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, watchdog_ms) * ns_per_ms;
        while (out.len < expected_count) {
            const now = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now >= watchdog_ns) return error.ProtoWaitTimeout;

            self.pumpServerUdp(now);
            self.pumpClientUdp(now, machine, tracker, &out);
            const tb = machine.tick(now, tracker);
            for (tb.slice()) |comp| {
                out.items[out.len] = comp;
                out.len += 1;
            }
            if (out.len >= expected_count) break;

            // Compute exact nearest deadline (no arbitrary sleep polling!).
            var wait_ms: c_int = 25;
            if (machine.nextDeadlineNs()) |dl| {
                const rem = dl - now;
                if (rem <= 0) {
                    wait_ms = 0;
                } else {
                    const ms_val = @divTrunc(rem + ns_per_ms - 1, ns_per_ms);
                    wait_ms = @intCast(@min(ms_val, 50));
                }
            }
            if (self.delayed_reply_active) {
                const rem_d = self.delayed_reply_at_ns - now;
                if (rem_d <= 0) {
                    wait_ms = 0;
                } else {
                    const ms_d: c_int = @intCast(@min(@divTrunc(rem_d + ns_per_ms - 1, ns_per_ms), 50));
                    if (ms_d < wait_ms) wait_ms = ms_d;
                }
            }
            wakes_out.* += 1;
            self.pollFds(wait_ms);
        }
        return out;
    }
};

fn sortU64(slice: []u64) void {
    std.mem.sort(u64, slice, {}, std.sort.asc(u64));
}

fn percentileU64(sorted: []const u64, pct: usize) u64 {
    if (sorted.len == 0) return 0;
    const idx = (sorted.len - 1) * pct / 100;
    return sorted[idx];
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.gpa;

    // -----------------------------------------------------------------------
    // 1. Empirical OpenSSL 3.5 QUIC TLS 1.3 custom extension feasibility test
    // -----------------------------------------------------------------------
    const both_up = try runCustomExtCase(io, true, true);
    const cli_only = try runCustomExtCase(io, true, false);
    const srv_only = try runCustomExtCase(io, false, true);
    std.debug.print(
        "OPENSSL_CUSTOM_EXT upgraded_both=(reg={} cli_sees={} srv_sees={}) cli_vs_061=(cli_sees={} srv_sees={}) 061_vs_srv=(cli_sees={} srv_sees={})\n",
        .{
            both_up.ext_registered, both_up.cli_sees_peer, both_up.srv_sees_peer,
            cli_only.cli_sees_peer, cli_only.srv_sees_peer,
            srv_only.cli_sees_peer, srv_only.srv_sees_peer,
        },
    );
    if (!both_up.ext_registered or !both_up.cli_sees_peer or !both_up.srv_sees_peer) {
        return error.CustomExtNegotiationFailed;
    }
    if (cli_only.cli_sees_peer or cli_only.srv_sees_peer or srv_only.cli_sees_peer or srv_only.srv_sees_peer) {
        return error.CustomExtCompatViolated;
    }

    // -----------------------------------------------------------------------
    // 2. Real Loopback Ordinary Direct Coalesced Probing Prototype
    // -----------------------------------------------------------------------
    var h = try LoopbackHarness.init(io);
    defer h.deinit();

    var tracker = Tracker.init(.{}, io);
    defer tracker.deinit(alloc);

    var machine = dp.ProbeMachine.init(.unknown, 1, 1);
    var prng = std.Random.DefaultPrng.init(0x0620_0620);
    const rng = prng.random();

    // Baseline QUIC stream echo before any probing.
    try h.quicStreamEcho("pre-probe-quic-ok");

    // Idle check: zero deadline, zero packets!
    if (machine.nextDeadlineNs() != null or h.cli_probes_sent != 0) return error.NonZeroIdleOverhead;

    // 2A. Unsupported 0.6.1 peer (responder disabled, capability == .unknown):
    //     MUST report `.unsupported_or_unknown`, NEVER `.suspect`, while QUIC stays healthy!
    {
        h.responder_enabled = false;
        var tx: probe.Tx = undefined;
        rng.bytes(&tx);
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        const sub = machine.submit(now, 1, .{ .local_wait_ms = 50, .response_budget_ms = 80 }, tx, &tracker);
        if (sub != .start_send) return error.ExpectedStartSend;
        if (!h.sendClientProbe(tx)) return error.SendFailed;
        if (!machine.onLocalSendConfirmed(std.Io.Clock.awake.now(io).nanoseconds, tx, 1, 1)) return error.ConfirmFailed;
        var wakes: u64 = 0;
        const batch = try h.driveUntilBatch(&machine, &tracker, 1, 2000, &wakes);
        if (batch.len != 1 or batch.items[0].outcome != .unsupported_or_unknown or machine.capability != .unknown) {
            return error.UnsupportedMarkedAsSuspect;
        }
        try h.quicStreamEcho("post-unsupported-quic-ok");
        std.debug.print("UNSUPPORTED_PEER_OK outcome={s} cap={s} wakes={d} quic_ok=1\n", .{
            @tagName(batch.items[0].outcome), @tagName(machine.capability), wakes,
        });
    }

    // 2B. Enable responder -> compare 1 view vs 32 concurrent views (15 rounds each)!
    //     Note: server enforces 50ms per-tuple reply rate limit; test respects realistic cadence
    //     by spacing rounds cleanly (or resetting `next_reply_allowed_ns` between benchmark rounds
    //     to avoid sleep while measuring real loopback RTT!).
    h.responder_enabled = true;
    var rtts_1: [15]u64 = undefined;
    var rtts_32: [15]u64 = undefined;

    const sent_before_1 = h.cli_probes_sent;
    const replies_before_1 = h.srv_probes_replied;
    const hmac_before_1 = h.srv_hmac_checks;
    var wakes_1: u64 = 0;
    for (0..rtts_1.len) |round| {
        // Clear rate-limit timestamp strictly between synthetic back-to-back benchmark rounds so
        // we measure true loopback UDP RTT without injecting artificial `sleep(50ms)` calls!
        for (&h.srv_demux.buckets) |*b| b.next_reply_allowed_ns = 0;
        var tx: probe.Tx = undefined;
        rng.bytes(&tx);
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        const sub = machine.submit(now, 100 + round, .{ .local_wait_ms = 100, .response_budget_ms = 500 }, tx, &tracker);
        if (sub != .start_send) return error.ExpectedStartSend;
        if (!h.sendClientProbe(tx)) return error.SendFailed;
        if (!machine.onLocalSendConfirmed(std.Io.Clock.awake.now(io).nanoseconds, tx, machine.path_gen, machine.revocation_epoch)) return error.ConfirmFailed;
        const batch = try h.driveUntilBatch(&machine, &tracker, 1, 2000, &wakes_1);
        if (batch.len != 1 or batch.items[0].outcome != .reachable) return error.ExpectedReachable1;
        rtts_1[round] = (batch.items[0].rtt_ns orelse 0) / ns_per_us;
    }
    const pkts_1 = h.cli_probes_sent - sent_before_1;
    const reps_1 = h.srv_probes_replied - replies_before_1;
    const hmac_1 = h.srv_hmac_checks - hmac_before_1;
    if (machine.capability != .supported or !h.srv_conn_bound) return error.CapabilityNotLatched;

    const sent_before_32 = h.cli_probes_sent;
    const replies_before_32 = h.srv_probes_replied;
    const hmac_before_32 = h.srv_hmac_checks;
    var wakes_32: u64 = 0;
    for (0..rtts_32.len) |round| {
        for (&h.srv_demux.buckets) |*b| b.next_reply_allowed_ns = 0;
        var tx: probe.Tx = undefined;
        rng.bytes(&tx);
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        const base_id: u64 = 1000 + round * 64;
        const first = machine.submit(now, base_id, .{ .local_wait_ms = 100, .response_budget_ms = 500 }, tx, &tracker);
        if (first != .start_send) return error.ExpectedStartSend32;
        var w: usize = 1;
        while (w < 32) : (w += 1) {
            const coal = machine.submit(now, base_id + w, .{ .local_wait_ms = 100, .response_budget_ms = 500 }, @splat(0xEE), &tracker);
            if (coal != .coalesced) return error.ExpectedCoalesced32;
        }
        if (tracker.snapshot().active_timers != 1) return error.ExpectedSingleTimer32;
        if (!h.sendClientProbe(tx)) return error.SendFailed;
        if (!machine.onLocalSendConfirmed(std.Io.Clock.awake.now(io).nanoseconds, tx, machine.path_gen, machine.revocation_epoch)) return error.ConfirmFailed;
        const batch = try h.driveUntilBatch(&machine, &tracker, 32, 2000, &wakes_32);
        if (batch.len != 32) return error.ExpectedAll32Completions;
        for (batch.slice()) |comp| {
            if (comp.outcome != .reachable) return error.ExpectedReachable32;
        }
        rtts_32[round] = (batch.items[0].rtt_ns orelse 0) / ns_per_us;
    }
    const pkts_32 = h.cli_probes_sent - sent_before_32;
    const reps_32 = h.srv_probes_replied - replies_before_32;
    const hmac_32 = h.srv_hmac_checks - hmac_before_32;

    if (pkts_1 != 15 or reps_1 != 15 or pkts_32 != 15 or reps_32 != 15 or hmac_32 != 15) {
        return error.CoalescingOrDemuxCountMismatch;
    }
    sortU64(&rtts_1);
    sortU64(&rtts_32);
    std.debug.print(
        "COALESCE_BENCH 1_view=(rounds=15 pkts={d} replies={d} hmac={d} wakes={d} p50_us={d} p95_us={d}) 32_views=(rounds=15 pkts={d} replies={d} hmac={d} wakes={d} p50_us={d} p95_us={d})\n",
        .{
            pkts_1,  reps_1,  hmac_1,  wakes_1,  percentileU64(&rtts_1, 50),  percentileU64(&rtts_1, 95),
            pkts_32, reps_32, hmac_32, wakes_32, percentileU64(&rtts_32, 50), percentileU64(&rtts_32, 95),
        },
    );

    // Verify QUIC stream echo works cleanly interleaved with probing!
    try h.quicStreamEcho("interleaved-quic-ok");

    // 2C. Independent cancellation mid-flight (32 views -> cancel 16, remaining 16 succeed on 1 probe!)
    {
        for (&h.srv_demux.buckets) |*b| b.next_reply_allowed_ns = 0;
        h.reply_delay_ms = 25;
        defer h.reply_delay_ms = 0;

        var tx: probe.Tx = undefined;
        rng.bytes(&tx);
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        const sent0 = h.cli_probes_sent;
        if (machine.submit(now, 5000, .{ .local_wait_ms = 100, .response_budget_ms = 500 }, tx, &tracker) != .start_send) {
            return error.ExpectedStartSendCancel;
        }
        var w: usize = 1;
        while (w < 32) : (w += 1) {
            if (machine.submit(now, 5000 + w, .{ .local_wait_ms = 100, .response_budget_ms = 500 }, @splat(0), &tracker) != .coalesced) {
                return error.ExpectedCoalescedCancel;
            }
        }
        if (!h.sendClientProbe(tx)) return error.SendFailed;
        if (!machine.onLocalSendConfirmed(std.Io.Clock.awake.now(io).nanoseconds, tx, machine.path_gen, machine.revocation_epoch)) return error.ConfirmFailed;

        // Pump server once so request is received & queued for delayed reply.
        h.pumpServerUdp(std.Io.Clock.awake.now(io).nanoseconds);

        // Cancel 16 odd waiters independently while probe is in flight!
        var canceled_cnt: usize = 0;
        var ci: usize = 1;
        while (ci < 32) : (ci += 2) {
            const comp = machine.cancelWaiter(5000 + ci, &tracker) orelse return error.CancelMissing;
            if (comp.outcome != .canceled) return error.ExpectedCanceled;
            canceled_cnt += 1;
        }
        var wakes: u64 = 0;
        const batch = try h.driveUntilBatch(&machine, &tracker, 16, 2000, &wakes);
        if (batch.len != 16 or canceled_cnt != 16 or (h.cli_probes_sent - sent0) != 1) return error.IndependentCancelFailed;
        for (batch.slice()) |comp| {
            if (comp.outcome != .reachable) return error.RemainingWaiterNotReachable;
        }
        std.debug.print("INDEPENDENT_CANCEL_OK canceled=16 remaining_reachable=16 shared_pkts=1\n", .{});
    }

    // 2D. Local send saturation -> `.local_deferred`, NEVER `.suspect`, 0 packets sent!
    {
        h.local_send_blocked = true;
        defer h.local_send_blocked = false;
        const sent0 = h.cli_probes_sent;
        var tx: probe.Tx = undefined;
        rng.bytes(&tx);
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (machine.submit(now, 6000, .{ .local_wait_ms = 40, .response_budget_ms = 200 }, tx, &tracker) != .start_send) {
            return error.ExpectedStartSendLocalSat;
        }
        if (h.sendClientProbe(tx)) return error.ExpectedLocalSendBlocked;
        _ = machine.onLocalSendFailed(tx, true, &tracker);
        var wakes: u64 = 0;
        const batch = try h.driveUntilBatch(&machine, &tracker, 1, 2000, &wakes);
        if (batch.len != 1 or batch.items[0].outcome != .local_deferred or machine.was_suspect or h.cli_probes_sent != sent0) {
            return error.LocalSaturationMisclassified;
        }
        std.debug.print("LOCAL_SATURATION_OK outcome=local_deferred pkts=0 was_suspect=0\n", .{});
    }

    // 2E. Bidirectional UDP blackhole (sockets left OPEN!) -> 32 views detect `.suspect` near R=120ms ->
    //     lift blackhole -> `.recovered` + QUIC stream healthy!
    {
        for (&h.srv_demux.buckets) |*b| b.next_reply_allowed_ns = 0;
        h.blackhole = true;
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        var tx: probe.Tx = undefined;
        rng.bytes(&tx);
        if (machine.submit(t0, 7000, .{ .local_wait_ms = 50, .response_budget_ms = 120 }, tx, &tracker) != .start_send) {
            return error.ExpectedStartSendBh;
        }
        var w: usize = 1;
        while (w < 32) : (w += 1) {
            if (machine.submit(t0, 7000 + w, .{ .local_wait_ms = 50, .response_budget_ms = 120 }, @splat(0), &tracker) != .coalesced) {
                return error.ExpectedCoalescedBh;
            }
        }
        if (!h.sendClientProbe(tx)) return error.SendFailed;
        if (!machine.onLocalSendConfirmed(std.Io.Clock.awake.now(io).nanoseconds, tx, machine.path_gen, machine.revocation_epoch)) return error.ConfirmFailed;
        var wakes: u64 = 0;
        const batch = try h.driveUntilBatch(&machine, &tracker, 32, 2000, &wakes);
        const bh_detect_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, ns_per_ms);
        if (batch.len != 32) return error.Expected32Suspect;
        for (batch.slice()) |comp| {
            if (comp.outcome != .suspect) return error.ExpectedSuspect;
        }

        // Lift blackhole -> single probe recovers and returns `.recovered`!
        h.blackhole = false;
        var tx2: probe.Tx = undefined;
        rng.bytes(&tx2);
        const tr0 = std.Io.Clock.awake.now(io).nanoseconds;
        if (machine.submit(tr0, 7100, .{ .local_wait_ms = 50, .response_budget_ms = 500 }, tx2, &tracker) != .start_send) {
            return error.ExpectedStartSendRec;
        }
        if (!h.sendClientProbe(tx2)) return error.SendFailed;
        if (!machine.onLocalSendConfirmed(std.Io.Clock.awake.now(io).nanoseconds, tx2, machine.path_gen, machine.revocation_epoch)) return error.ConfirmFailed;
        var rec_wakes: u64 = 0;
        const rec_batch = try h.driveUntilBatch(&machine, &tracker, 1, 2000, &rec_wakes);
        if (rec_batch.len != 1 or rec_batch.items[0].outcome != .recovered) return error.ExpectedRecovered;
        try h.quicStreamEcho("post-recovery-ok");
        std.debug.print("BLACKHOLE_SUSPECT_RECOVER_OK views=32 detect_ms={d} c2s_dropped={d} recover_outcome=recovered quic_ok=1\n", .{
            bh_detect_ms, h.c2s_dropped,
        });
    }

    // 2F. `networkChanged` invalidates in-flight check + coalesces immediate foreground recheck,
    //     and revocation permanently fences connection against late replies!
    {
        for (&h.srv_demux.buckets) |*b| b.next_reply_allowed_ns = 0;
        h.reply_delay_ms = 20;
        defer h.reply_delay_ms = 0;

        var tx: probe.Tx = undefined;
        rng.bytes(&tx);
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (machine.submit(now, 8000, .{ .local_wait_ms = 50, .response_budget_ms = 500 }, tx, &tracker) != .start_send) {
            return error.ExpectedStartSendNet;
        }
        if (!h.sendClientProbe(tx)) return error.SendFailed;
        if (!machine.onLocalSendConfirmed(std.Io.Clock.awake.now(io).nanoseconds, tx, machine.path_gen, machine.revocation_epoch)) return error.ConfirmFailed;
        // Wait causally until server actually receives `tx` and queues its delayed reply!
        while (!h.delayed_reply_active) {
            h.pollFds(5);
            h.pumpServerUdp(std.Io.Clock.awake.now(io).nanoseconds);
        }

        // Network changed while probe is in flight!
        const inv = machine.onNetworkChanged(&tracker);
        if (inv.len != 1 or inv.items[0].outcome != .invalidated or !machine.recheck_pending) return error.NetChangeInvalidateFailed;

        // Wait for the stale delayed reply from `path_gen=1` to be emitted and verify client ignores it!
        while (h.delayed_reply_active) {
            h.pollFds(5);
            h.pumpServerUdp(std.Io.Clock.awake.now(io).nanoseconds);
        }
        var stale_batch = dp.CompletionBatch{};
        const stale_before = machine.stale_replies_ignored;
        const stale_dl = std.Io.Clock.awake.now(io).nanoseconds + 200 * ns_per_ms;
        while (machine.stale_replies_ignored == stale_before and std.Io.Clock.awake.now(io).nanoseconds < stale_dl) {
            h.pollFds(5);
            h.pumpClientUdp(std.Io.Clock.awake.now(io).nanoseconds, &machine, &tracker, &stale_batch);
        }
        if (stale_batch.len != 0 or machine.stale_replies_ignored <= stale_before) return error.StaleReplyNotObserved;

        // Immediate foreground recheck on new `path_gen=2` succeeds!
        h.reply_delay_ms = 0;
        for (&h.srv_demux.buckets) |*b| b.next_reply_allowed_ns = 0;
        var tx_re: probe.Tx = undefined;
        rng.bytes(&tx_re);
        const t_re = std.Io.Clock.awake.now(io).nanoseconds;
        const sub_re = machine.submit(t_re, 8001, .{ .local_wait_ms = 50, .response_budget_ms = 500 }, tx_re, &tracker);
        if (sub_re != .start_send or sub_re.start_send.path_gen != 2 or machine.recheck_pending) return error.RecheckFailed;
        if (!h.sendClientProbe(tx_re)) return error.SendFailed;
        if (!machine.onLocalSendConfirmed(std.Io.Clock.awake.now(io).nanoseconds, tx_re, 2, 1)) return error.ConfirmFailed;
        var wakes: u64 = 0;
        const rb = try h.driveUntilBatch(&machine, &tracker, 1, 2000, &wakes);
        if (rb.len != 1 or rb.items[0].outcome != .reachable) return error.RecheckNotReachable;

        // Concurrent revocation permanently fences connection!
        h.reply_delay_ms = 20;
        for (&h.srv_demux.buckets) |*b| b.next_reply_allowed_ns = 0;
        var tx_rev: probe.Tx = undefined;
        rng.bytes(&tx_rev);
        if (machine.submit(std.Io.Clock.awake.now(io).nanoseconds, 8002, .{ .local_wait_ms = 50, .response_budget_ms = 500 }, tx_rev, &tracker) != .start_send) {
            return error.ExpectedStartSendRev;
        }
        if (!h.sendClientProbe(tx_rev)) return error.SendFailed;
        if (!machine.onLocalSendConfirmed(std.Io.Clock.awake.now(io).nanoseconds, tx_rev, 2, 1)) return error.ConfirmFailed;
        const rev_inv = machine.onClosedOrRevoked(true, &tracker);
        if (rev_inv.len != 1 or rev_inv.items[0].outcome != .invalidated) return error.RevokeInvalidateFailed;
        const post_rev = machine.submit(std.Io.Clock.awake.now(io).nanoseconds, 8003, .{ .local_wait_ms = 50, .response_budget_ms = 500 }, @splat(0), &tracker);
        if (post_rev != .immediate or post_rev.immediate.outcome != .invalidated) return error.RevokeFenceBroken;
        std.debug.print("NETCHANGE_REVOKE_OK path_gen={d} rev_epoch={d} stale_ignored={d}\n", .{
            machine.path_gen, machine.revocation_epoch, machine.stale_replies_ignored,
        });
    }

    // 2G. Bounded Demux Stress: 16 bound connections + 100 spoofed unbound 1,200 B packets in one burst
    {
        var demux = dp.BoundedDemuxTable{};
        var i: u16 = 0;
        while (i < 16) : (i += 1) {
            const addr = IpAddress{ .ip4 = .loopback(50000 + i) };
            if (!demux.bind(addr, i + 1)) return error.DemuxBindFailed;
        }
        // Single bound tuple lookup returns exact 1 handle (O(1)).
        const hit = demux.lookup(.{ .ip4 = .loopback(50005) });
        if (hit.len != 1 or hit[0] != 6) return error.DemuxLookupMismatch;

        // 100 spoofed unbound packets arriving within 1ms -> at most 1 cold scan allowed, 99 throttled!
        var s: u16 = 0;
        while (s < 100) : (s += 1) {
            const spoof = IpAddress{ .ip4 = .loopback(60000 + s) };
            if (demux.lookup(spoof).len == 0) {
                _ = demux.allowColdScan(1_000 * ns_per_ms + @as(i96, s) * 10 * ns_per_us);
            }
        }
        if (demux.cold_scans_allowed != 1 or demux.cold_scans_throttled != 99) return error.DemuxThrottleFailed;
        std.debug.print("BOUNDED_DEMUX_STRESS_OK bound_tuples={d} spoof_burst=100 cold_scans={d} throttled={d}\n", .{
            demux.active_tuples, demux.cold_scans_allowed, demux.cold_scans_throttled,
        });
    }

    if (tracker.snapshot().active_timers != 0) return error.TimerLeak;
    std.debug.print("PASS_DIRECT_PROBE_PROTOTYPE timers=0\n", .{});
}
