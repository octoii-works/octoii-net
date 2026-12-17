// Stage 4D Batch 1: Controlled STUN, non-loopback candidate policy, and
// reproducible LAN interop verification over unmodified pinned libjuice 1.7.6
// and the standalone Go WSS relay.
//
// Modes:
//   Default (invoked by `experiments/ice/stun_lan.sh` via Go `TestStandalone`):
//     args: <relay_port> <ca_file>
//     env:  OCTOII_4D_CASE=<loopback_stun|sim_srflx|stun_faults|stun_lifecycle|local_lan>
//           OCTOII_4D_LAN_IP=<explicit non-loopback IPv4, e.g. 192.0.2.10>
//           OCTOII_4D_LAN_PREFIX=<explicit IPv4 CIDR, e.g. 192.0.2.0/24>
//
//   Dual-host / multi-process LAN CLI (ephemeral local keys, public PeerId only):
//     --mode gen-identity --key-file <KEY_PATH>
//     --mode stun-server --bind <IP:PORT|[IPv6]:PORT> [--ready-file <PATH>]
//     --mode check-relay-auth --key-file <KEY_PATH> --peer-id <64_HEX> --bind <IP> --allow-prefix <CIDR> --relay <IP:PORT|[IPv6]:PORT> --relay-name <NAME_OR_IP> --ca <CA_PEM> --expect <allow|deny> [--timeout-ms <MS>]
//     --mode listener --key-file <KEY_PATH> --peer-id <64_HEX> --bind <IP> --allow-prefix <CIDR> --relay <IP:PORT|[IPv6]:PORT> --relay-name <NAME_OR_IP> --ca <CA_PEM> [--stun <IP:PORT|[IPv6]:PORT>] [--ready-file <PATH>] [--timeout-ms <MS>] [--samples <N>] [--bulk-bytes <N>]
//     --mode dialer   --key-file <KEY_PATH> --peer-id <64_HEX> --bind <IP> --allow-prefix <CIDR> --relay <IP:PORT|[IPv6]:PORT> --relay-name <NAME_OR_IP> --ca <CA_PEM> [--stun <IP:PORT|[IPv6]:PORT>] [--timeout-ms <MS>] [--samples <N>] [--bulk-bytes <N>]
const std = @import("std");
const c = @import("c_openssl");
const net = @import("octoii_net");

const IpAddress = std.Io.net.IpAddress;
const alpn = "octoii-4d-ice/v1";
const io_timeout = net.IoOptions{ .timeout_ms = 5_000 };
const fast_checks = net.AutoPathConfig{
    .interval_ms = 100,
    .timeout_ms = 100,
    .min_dwell_ms = 100,
    .promote_after = 2,
    .fail_after = 2,
};

// ============================================================================
// Self-Built RFC 8489 UDP STUN Binding Test Server (Zero External Dependencies)
// ============================================================================

const stun_magic_cookie: u32 = 0x2112A442;
const stun_magic_bytes: [4]u8 = .{ 0x21, 0x12, 0xA4, 0x42 };

const StunFaultMode = enum {
    normal,
    blackhole,
    error_500,
    malformed,
    wrong_txid,
};

const StunStats = struct { rx: u64, tx: u64 };
const MapperStats = struct { forwarded: u64, probes_dropped: u64 };

const LocalStunServer = struct {
    io: std.Io,
    alloc: std.mem.Allocator,
    sock: std.Io.net.Socket,
    mode: StunFaultMode = .normal,
    mapped_override: ?IpAddress = null,
    verbose_log: bool = false,
    stop_flag: std.atomic.Value(bool) = .init(false),
    requests_rx: std.atomic.Value(u64) = .init(0),
    responses_tx: std.atomic.Value(u64) = .init(0),
    worker: ?std.Io.Future(void) = null,

    fn start(
        io: std.Io,
        alloc: std.mem.Allocator,
        bind_addr: IpAddress,
        mode: StunFaultMode,
        mapped_override: ?IpAddress,
    ) !*LocalStunServer {
        const self = try alloc.create(LocalStunServer);
        errdefer alloc.destroy(self);
        const sock = try bind_addr.bind(io, .{
            .mode = .dgram,
            .protocol = .udp,
            .ip6_only = if (bind_addr == .ip6) true else null,
        });
        errdefer sock.close(io);
        self.* = .{
            .io = io,
            .alloc = alloc,
            .sock = sock,
            .mode = mode,
            .mapped_override = mapped_override,
        };
        self.worker = try io.concurrent(LocalStunServer.runLoop, .{self});
        return self;
    }

    fn address(self: *const LocalStunServer) IpAddress {
        return self.sock.address;
    }

    fn stopAndDeinit(self: *LocalStunServer) StunStats {
        self.stop_flag.store(true, .release);
        if (self.worker) |*fut| {
            fut.await(self.io);
            self.worker = null;
        }
        const stats = StunStats{
            .rx = self.requests_rx.load(.acquire),
            .tx = self.responses_tx.load(.acquire),
        };
        self.sock.close(self.io);
        self.alloc.destroy(self);
        return stats;
    }

    fn runLoop(self: *LocalStunServer) void {
        var rx_buf: [2048]u8 = undefined;
        while (!self.stop_flag.load(.acquire)) {
            const msg = self.sock.receiveTimeout(self.io, &rx_buf, .{
                .duration = .{ .clock = .awake, .raw = .fromMilliseconds(10) },
            }) catch continue;
            // Minimal RFC 8489 Binding Request validation: 20-byte header, type 0x0001, magic cookie.
            if (msg.data.len < 20) continue;
            const msg_type = std.mem.readInt(u16, msg.data[0..2], .big);
            if (msg_type != 0x0001) continue;
            if (!std.mem.eql(u8, msg.data[4..8], &stun_magic_bytes)) continue;

            _ = self.requests_rx.fetchAdd(1, .acq_rel);
            var tx_id: [12]u8 = msg.data[8..20].*;

            switch (self.mode) {
                .blackhole => continue,
                .malformed => {
                    self.sock.send(self.io, &msg.from, "not-a-valid-stun-response") catch {};
                    _ = self.responses_tx.fetchAdd(1, .acq_rel);
                },
                .error_500 => {
                    var resp: [32]u8 = @splat(0);
                    std.mem.writeInt(u16, resp[0..2], 0x0111, .big); // Binding Error Response
                    std.mem.writeInt(u16, resp[2..4], 12, .big); // body len
                    @memcpy(resp[4..8], &stun_magic_bytes);
                    @memcpy(resp[8..20], &tx_id);
                    // ERROR-CODE (0x0009), len 8: class=5, number=0, reason="fail"
                    std.mem.writeInt(u16, resp[20..22], 0x0009, .big);
                    std.mem.writeInt(u16, resp[22..24], 8, .big);
                    resp[26] = 5;
                    resp[27] = 0;
                    @memcpy(resp[28..32], "fail");
                    self.sock.send(self.io, &msg.from, &resp) catch {};
                    _ = self.responses_tx.fetchAdd(1, .acq_rel);
                },
                .wrong_txid, .normal => {
                    if (self.mode == .wrong_txid) tx_id[0] ^= 0xff;
                    const mapped = self.mapped_override orelse msg.from;
                    var resp: [44]u8 = @splat(0);
                    const resp_len = encodeStunBindingSuccess(&resp, tx_id, mapped);
                    self.sock.send(self.io, &msg.from, resp[0..resp_len]) catch {};
                    const tx_n = self.responses_tx.fetchAdd(1, .acq_rel) + 1;
                    if (self.verbose_log) {
                        std.debug.print("STUN_RX_TX rx={d} tx={d}\n", .{ self.requests_rx.load(.acquire), tx_n });
                    }
                },
            }
        }
    }
};

fn encodeStunBindingSuccess(out: *[44]u8, tx_id: [12]u8, mapped: IpAddress) usize {
    std.mem.writeInt(u16, out[0..2], 0x0101, .big); // Binding Success Response
    @memcpy(out[4..8], &stun_magic_bytes);
    @memcpy(out[8..20], &tx_id);

    const xport: u16 = mapped.getPort() ^ @as(u16, @truncate(stun_magic_cookie >> 16));
    switch (mapped) {
        .ip4 => |v4| {
            std.mem.writeInt(u16, out[2..4], 12, .big); // XOR-MAPPED-ADDRESS TLV = 4 + 8
            std.mem.writeInt(u16, out[20..22], 0x0020, .big);
            std.mem.writeInt(u16, out[22..24], 8, .big);
            out[24] = 0;
            out[25] = 0x01; // IPv4
            std.mem.writeInt(u16, out[26..28], xport, .big);
            for (0..4) |i| out[28 + i] = v4.bytes[i] ^ stun_magic_bytes[i];
            return 32;
        },
        .ip6 => |v6| {
            std.mem.writeInt(u16, out[2..4], 24, .big); // XOR-MAPPED-ADDRESS TLV = 4 + 20
            std.mem.writeInt(u16, out[20..22], 0x0020, .big);
            std.mem.writeInt(u16, out[22..24], 20, .big);
            out[24] = 0;
            out[25] = 0x02; // IPv6
            std.mem.writeInt(u16, out[26..28], xport, .big);
            for (0..4) |i| out[28 + i] = v6.bytes[i] ^ stun_magic_bytes[i];
            for (0..12) |i| out[32 + i] = v6.bytes[4 + i] ^ tx_id[i];
            return 44;
        },
    }
}

// ============================================================================
// Local Simulated Port-Mapping Forwarder (127.0.0.1 ONLY — NOT REAL NAT!)
// ============================================================================
//
// Gives each loopback peer a distinct STUN-discovered `srflx` port (`ext_a` / `ext_b`)
// different from its local `host` port, and forwards symmetric UDP traffic between
// `ext_a` and `ext_b` so `libjuice` can exercise real `typ srflx` connectivity checks
// and authenticated 1200-byte QUIC probes (or drop 1200-byte probes to verify fallback).
const SimulatedSrflxMapper = struct {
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
    drop_1200_probes: std.atomic.Value(bool) = .init(false),
    probes_dropped: std.atomic.Value(u64) = .init(0),
    srflx_packets_forwarded: std.atomic.Value(u64) = .init(0),
    stop_flag: std.atomic.Value(bool) = .init(false),
    workers: std.Io.Group = .init,

    fn start(
        io: std.Io,
        alloc: std.mem.Allocator,
        stun_server_addr: IpAddress,
        drop_1200_probes: bool,
    ) !*SimulatedSrflxMapper {
        const self = try alloc.create(SimulatedSrflxMapper);
        errdefer alloc.destroy(self);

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
            .drop_1200_probes = .init(drop_1200_probes),
        };
        try self.workers.concurrent(io, SimulatedSrflxMapper.runStunIn, .{ self, true });
        try self.workers.concurrent(io, SimulatedSrflxMapper.runStunIn, .{ self, false });
        try self.workers.concurrent(io, SimulatedSrflxMapper.runExt, .{ self, true });
        try self.workers.concurrent(io, SimulatedSrflxMapper.runExt, .{ self, false });
        return self;
    }

    fn stopAndDeinit(self: *SimulatedSrflxMapper) MapperStats {
        self.stop_flag.store(true, .release);
        self.workers.await(self.io) catch {};
        const stats = MapperStats{
            .forwarded = self.srflx_packets_forwarded.load(.acquire),
            .probes_dropped = self.probes_dropped.load(.acquire),
        };
        self.stun_in_a.close(self.io);
        self.stun_in_b.close(self.io);
        self.ext_a.close(self.io);
        self.ext_b.close(self.io);
        self.alloc.destroy(self);
        return stats;
    }

    fn runStunIn(self: *SimulatedSrflxMapper, is_a: bool) void {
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

    fn runExt(self: *SimulatedSrflxMapper, is_a: bool) void {
        var buf: [2048]u8 = undefined;
        const my_ext = if (is_a) self.ext_a else self.ext_b;
        const peer_ext = if (is_a) self.ext_b else self.ext_a;
        const my_stun_in = if (is_a) self.stun_in_a else self.stun_in_b;
        while (!self.stop_flag.load(.acquire)) {
            const msg = my_ext.receiveTimeout(self.io, &buf, .{
                .duration = .{ .clock = .awake, .raw = .fromMilliseconds(10) },
            }) catch continue;
            if (IpAddress.eql(&msg.from, &self.stun_server_addr)) {
                // STUN Binding response from LocalStunServer -> deliver back to host via stun_in.
                self.addr_mu.lockUncancelable(self.io);
                const dest_opt = if (is_a) self.host_a else self.host_b;
                self.addr_mu.unlock(self.io);
                const dest = dest_opt orelse continue;
                my_stun_in.send(self.io, &dest, msg.data) catch {};
            } else {
                // Packet sent by peer (e.g., B sending to A's `ext_a`) -> forward to A using `ext_b`
                // so A sees B's mapped address `ext_b` symmetrically!
                if (self.drop_1200_probes.load(.acquire) and msg.data.len >= 1200) {
                    _ = self.probes_dropped.fetchAdd(1, .acq_rel);
                    continue;
                }
                self.addr_mu.lockUncancelable(self.io);
                const dest_opt = if (is_a) self.host_a else self.host_b;
                self.addr_mu.unlock(self.io);
                const dest = dest_opt orelse continue;
                peer_ext.send(self.io, &dest, msg.data) catch {};
                _ = self.srflx_packets_forwarded.fetchAdd(1, .acq_rel);
            }
        }
    }
};

// ============================================================================
// Common Endpoint & Signaling Helpers
// ============================================================================

fn admitExpected(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
    const expected: *const net.PeerId = @ptrCast(@alignCast(ctx.?));
    return if (peer.eql(expected.*)) .admit else .deny;
}

fn readExact(stream: *net.Stream, dst: []u8, timeout_ms: u32) !void {
    var got: usize = 0;
    while (got < dst.len) {
        const n = try stream.readWithOptions(dst[got..], .{ .timeout_ms = timeout_ms });
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

fn readExpect(stream: *net.Stream, expected: []const u8) !void {
    var buf: [256]u8 = undefined;
    try readExact(stream, buf[0..expected.len], 5_000);
    if (!std.mem.eql(u8, buf[0..expected.len], expected)) return error.DataMismatch;
}

fn checkPath(io: std.Io, conn: *net.Connection, kind: net.PathKind, min_switches: u64) !void {
    for (0..300) |_| {
        const st = conn.pathStatus() orelse return error.ConnectionClosed;
        if (st.active == kind and st.switches >= min_switches) {
            if (kind != .direct or st.last_direct_rtt_ns != null) return;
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

fn negotiateDirect(io: std.Io, client: *net.Connection, server: *net.Connection, opts: net.IoOptions) !void {
    var c_sig = try client.openStream();
    defer c_sig.close();
    const Task = struct {
        fn run(conn: *net.Connection, s: *net.Stream, o: net.IoOptions) anyerror!void {
            return conn.negotiateIce(s, o);
        }
    };
    var fut = try io.concurrent(Task.run, .{ client, &c_sig, opts });
    var c_done = false;
    defer if (!c_done) {
        _ = fut.cancel(io) catch {};
    };
    var s_sig = try server.acceptStreamWithOptions(opts);
    defer s_sig.close();
    try server.negotiateIce(&s_sig, opts);
    c_done = true;
    try fut.await(io);
}

/// Inspect RFC 0002 §6.1 offer/answer SDP payloads passing between two endpoints,
/// optionally rewriting offer/answer to strip `typ host` (for simulated srflx-only test)
/// or recording observed SDP text for disclosure assertions.
const SdpCapture = struct {
    offer: [4096]u8 = @splat(0),
    offer_len: usize = 0,
    answer: [4096]u8 = @splat(0),
    answer_len: usize = 0,
};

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

fn stripHostCandidates(sdp: []const u8, out: []u8) ![]const u8 {
    var pos: usize = 0;
    var lines = std.mem.splitScalar(u8, sdp, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "a=candidate:") and std.mem.indexOf(u8, line, " typ host") != null) {
            continue;
        }
        if (pos + line.len + 2 > out.len) return error.NoSpaceLeft;
        @memcpy(out[pos .. pos + line.len], line);
        pos += line.len;
        out[pos] = '\r';
        out[pos + 1] = '\n';
        pos += 2;
    }
    return out[0..pos];
}

/// Drive a real `negotiateIce` on `target_conn` while the peer end of the stream speaks
/// RFC 0002 §6.1 directly (recording exact SDP emitted by `target_conn`, and delivering
/// a chosen remote SDP). Returns `target_conn.negotiateIce` result.
fn inspectLocalOfferViaSignaling(
    io: std.Io,
    dialer_conn: *net.Connection,
    listener_conn: *net.Connection,
    capture_offer: *SdpCapture,
    opts: net.IoOptions,
) !void {
    // Dialer opens stream and sends RFC 0002 §6.1 request `01 01 00 00`.
    var c_sig = try dialer_conn.openStream();
    defer c_sig.close();
    try writeControlRecord(&c_sig, 1, 1, &.{}, 3_000);

    // Listener runs REAL `negotiateIce` (gathers host + STUN srflx, writes offer, waits for answer).
    var s_sig = try listener_conn.acceptStreamWithOptions(opts);
    defer s_sig.close();
    const Task = struct {
        fn run(conn: *net.Connection, s: *net.Stream, o: net.IoOptions) anyerror!void {
            return conn.negotiateIce(s, o);
        }
    };
    var fut = try io.concurrent(Task.run, .{ listener_conn, &s_sig, opts });
    defer _ = fut.cancel(io) catch {};

    // Read listener's exact offer SDP from the wire, then decline cleanly (`01 04 00 00` + FIN)
    // so listener stays on `.relay` with zero installed agent and zero leaked budget.
    const rec = try readControlRecord(&c_sig, &capture_offer.offer, 5_000);
    if (rec.ver != 1 or rec.typ != 2) return error.ExpectedOfferRecord;
    capture_offer.offer_len = rec.len;
    // Expect FIN after offer.
    var eof_b: [1]u8 = undefined;
    if (try c_sig.readWithOptions(&eof_b, .{ .timeout_ms = 2_000 }) != 0) return error.ExpectedOfferFin;
    try writeControlRecord(&c_sig, 1, 4, &.{}, 2_000);
    try c_sig.finishWrite();

    if (fut.await(io)) |_| return error.ExpectedDeclineFailure else |err| {
        if (err != error.Declined) return err;
    }
}

/// Exercise real `negotiateIce` on BOTH endpoints when we want to force `typ srflx`-only
/// remote offers (by pairing two real `libjuice` endpoints where a relay helper swaps
/// `typ host` out of the offer/answer via a separate peer pair? No — even cleaner:
/// `dialer_conn` and `listener_conn` are TWO separate `Endpoint`s, and we can bridge
/// TWO streams: `c_sig` (dialer_conn -> server_conn) and `s_sig` (server_conn -> dialer_conn)!
/// WAIT: LOOK HOW GENIUS THAT IS!!
///   - `dialer_conn` calls `negotiateIce(&c_sig)` (sends req on `c_sig` -> `server_conn` accepts `c_sig_srv`!)
///   - `server_conn` calls `negotiateIce(&s_sig_srv)` (reads req from `s_sig_srv`, writes offer to `s_sig_srv` -> `dialer_conn` opens `s_sig_cli`?!)
///   YES!! A bridge task reads `c_sig_srv`, writes to `s_sig_cli` (which delivers to `s_sig_srv` on `server_conn`!),
///   and reads `s_sig_cli` (the offer from `server_conn`), strips `typ host`, and writes to `c_sig_srv` (delivering to `c_sig` on `dialer_conn`!)!
///   BOTH endpoints run 100% REAL `Connection.negotiateIce()` on their OWN real connections!
fn negotiateBothWithHostStrip(
    io: std.Io,
    client_conn: *net.Connection,
    server_conn: *net.Connection,
    strip_host_from_offer: bool,
    strip_host_from_answer: bool,
    capture: *SdpCapture,
    opts: net.IoOptions,
) !struct { client_err: ?anyerror, server_err: ?anyerror } {
    // Stream 1: client_conn owns `c_sig`, bridge owns `c_sig_srv` (on server_conn).
    var c_sig = try client_conn.openStream();
    defer c_sig.close();

    // Stream 2: bridge owns `s_sig_cli` (on client_conn), server_conn owns `s_sig_srv`.
    // Wait: open stream 2 AFTER stream 1 has sent its first byte, or accept by role!
    // Even simpler: server opens `s_sig_srv`? No, dialer opens stream 1 (with 1-byte role header? No,
    // negotiateIce reads raw RFC 0002 §6.1 record `01 01 00 00` with no extra header!).
    // So open stream 1 (`c_sig`) from client_conn, start client negotiateIce which immediately
    // writes `01 01 00 00` -> server accepts `c_sig_srv` -> bridge reads `01 01 00 00` from `c_sig_srv`!
    // THEN bridge opens `s_sig_cli` on client_conn and writes `01 01 00 00` -> server accepts `s_sig_srv`
    // and calls `server_conn.negotiateIce(&s_sig_srv)`!
    const RunTask = struct {
        fn run(conn: *net.Connection, s: *net.Stream, o: net.IoOptions, out_err: *?anyerror) void {
            conn.negotiateIce(s, o) catch |err| {
                out_err.* = err;
            };
        }
    };

    var client_err: ?anyerror = null;
    var server_err: ?anyerror = null;

    var c_fut = try io.concurrent(RunTask.run, .{ client_conn, &c_sig, opts, &client_err });
    var c_joined = false;
    defer if (!c_joined) c_fut.cancel(io);

    var c_sig_srv = try server_conn.acceptStreamWithOptions(opts);
    defer c_sig_srv.close();

    // 1. Bridge reads dialer's request `01 01 00 00` from `c_sig_srv`.
    var tmp: [4096]u8 = undefined;
    const req_rec = try readControlRecord(&c_sig_srv, &tmp, 5_000);
    if (req_rec.ver != 1 or req_rec.typ != 1) return error.ExpectedRequest;

    // 2. Bridge opens `s_sig_cli` on `client_conn`, forwards request `01 01 00 00`,
    //    and `server_conn` accepts `s_sig_srv` and runs real `negotiateIce`.
    var s_sig_cli = try client_conn.openStream();
    defer s_sig_cli.close();
    try writeControlRecord(&s_sig_cli, 1, 1, &.{}, 5_000);

    var s_sig_srv = try server_conn.acceptStreamWithOptions(opts);
    defer s_sig_srv.close();

    var s_fut = try io.concurrent(RunTask.run, .{ server_conn, &s_sig_srv, opts, &server_err });
    var s_joined = false;
    defer if (!s_joined) s_fut.cancel(io);

    // 3. Bridge reads listener's offer from `s_sig_cli` (and FIN), optionally strips `typ host`,
    //    and forwards to dialer via `c_sig_srv` + FIN.
    const offer_rec = try readControlRecord(&s_sig_cli, &capture.offer, 5_000);
    if (offer_rec.ver != 1 or offer_rec.typ != 2) return error.ExpectedOffer;
    capture.offer_len = offer_rec.len;
    var eof_b: [1]u8 = undefined;
    _ = try s_sig_cli.readWithOptions(&eof_b, .{ .timeout_ms = 2_000 });

    var filt_offer: [4096]u8 = undefined;
    const offer_to_send = if (strip_host_from_offer)
        try stripHostCandidates(capture.offer[0..capture.offer_len], &filt_offer)
    else
        capture.offer[0..capture.offer_len];
    try writeControlRecord(&c_sig_srv, 1, 2, offer_to_send, 5_000);
    try c_sig_srv.finishWrite();

    // 4. Bridge reads dialer's answer (or decline) from `c_sig_srv`, optionally strips `typ host`,
    //    and forwards to listener via `s_sig_cli` + FIN.
    const ans_rec = readControlRecord(&c_sig_srv, &capture.answer, 5_000) catch {
        // Dialer may close/abort on NoUsableCandidates without writing answer -> decline listener cleanly.
        writeControlRecord(&s_sig_cli, 1, 4, &.{}, 2_000) catch {};
        s_sig_cli.finishWrite() catch {};
        c_fut.await(io);
        c_joined = true;
        s_fut.await(io);
        s_joined = true;
        return .{ .client_err = client_err, .server_err = server_err };
    };
    if (ans_rec.typ == 4) {
        try writeControlRecord(&s_sig_cli, 1, 4, &.{}, 5_000);
        try s_sig_cli.finishWrite();
    } else if (ans_rec.typ == 3) {
        capture.answer_len = ans_rec.len;
        var filt_ans: [4096]u8 = undefined;
        const ans_to_send = if (strip_host_from_answer)
            try stripHostCandidates(capture.answer[0..capture.answer_len], &filt_ans)
        else
            capture.answer[0..capture.answer_len];
        try writeControlRecord(&s_sig_cli, 1, 3, ans_to_send, 5_000);
        try s_sig_cli.finishWrite();
    } else {
        return error.UnexpectedAnswerType;
    }

    c_fut.await(io);
    c_joined = true;
    s_fut.await(io);
    s_joined = true;
    return .{ .client_err = client_err, .server_err = server_err };
}

fn makePair(
    io: std.Io,
    alloc: std.mem.Allocator,
    relay_cfg: net.RelayConfig,
    logical: IpAddress,
    client_ice: net.IceConfig,
    server_ice: net.IceConfig,
    client_seed: u8,
    server_seed: u8,
) !struct {
    client: net.Endpoint,
    server: net.Endpoint,
    client_id: net.PeerId,
    server_id: net.PeerId,
} {
    const rt: net.Runtime = .{ .allocator = alloc, .io = io };
    var client = try net.Endpoint.initWithRuntime(rt, .{
        .identity = try net.Identity.fromSeed(@splat(client_seed)),
        .require_hybrid_kex = true,
    });
    errdefer client.deinit();
    var server = try net.Endpoint.initWithRuntime(rt, .{
        .identity = try net.Identity.fromSeed(@splat(server_seed)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .require_hybrid_kex = true,
    });
    errdefer server.deinit();
    const cid = client.peerId();
    const sid = server.peerId();
    try server.attachRelay(relay_cfg, .{ .remote = cid, .logical = logical, .role = .listener, .ice = server_ice });
    try client.attachRelay(relay_cfg, .{ .remote = sid, .logical = logical, .role = .dialer, .ice = client_ice });
    try client.enrollPeer(sid, &.{.{ .address = logical }});
    return .{ .client = client, .server = server, .client_id = cid, .server_id = sid };
}

// ============================================================================
// Scenario 1: Loopback Controlled STUN (host + srflx gathering, dedup, auth probe)
// ============================================================================

fn runLoopbackStun(io: std.Io, alloc: std.mem.Allocator, relay_cfg: net.RelayConfig, logical: IpAddress) !void {
    const stun_srv = try LocalStunServer.start(io, alloc, .{ .ip4 = .loopback(0) }, .normal, null);
    var stun_stopped = false;
    defer if (!stun_stopped) {
        _ = stun_srv.stopAndDeinit();
    };

    const ice_cfg = net.IceConfig{
        .checks = fast_checks,
        .loopback_family = .ip4,
        .stun = .{ .server = stun_srv.address(), .gather_timeout_ms = 1_000 },
        .allow_srflx = true,
    };

    var pair = try makePair(io, alloc, relay_cfg, logical, ice_cfg, ice_cfg, 0x41, 0x42);
    defer pair.client.deinit();
    defer pair.server.deinit();
    try pair.server.registerProtocol(alpn, .{ .admission_fn = admitExpected, .admission_ctx = &pair.client_id });

    var c_conn = try pair.client.connect(pair.server_id, alpn);
    defer c_conn.close();
    var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
    defer s_conn.close();

    var tx = try c_conn.openStream();
    defer tx.close();
    try tx.writeAllWithOptions("before-stun", io_timeout);
    var rx = try s_conn.acceptStreamWithOptions(io_timeout);
    defer rx.close();
    try readExpect(&rx, "before-stun");

    // First inspect listener's emitted SDP: must contain ONLY 127.0.0.1 (no non-loopback disclosure),
    // and redundant srflx==host must be deduplicated cleanly to 1 host line.
    var cap = SdpCapture{};
    try inspectLocalOfferViaSignaling(io, &c_conn, &s_conn, &cap, io_timeout);
    const offer_sdp = cap.offer[0..cap.offer_len];
    if (std.mem.indexOf(u8, offer_sdp, "127.0.0.1") == null) return error.MissingLoopbackCandidate;
    if (std.mem.indexOf(u8, offer_sdp, "typ srflx") != null) return error.ExpectedRedundantSrflxDeduped;

    // Now run full bidirectional negotiation and verify authenticated direct promotion.
    try negotiateDirect(io, &c_conn, &s_conn, io_timeout);
    try checkPath(io, &c_conn, .direct, 1);
    try checkPath(io, &s_conn, .direct, 1);

    try tx.writeAllWithOptions("direct-after-stun", io_timeout);
    try readExpect(&rx, "direct-after-stun");

    const stun_stats = stun_srv.stopAndDeinit();
    stun_stopped = true;
    if (stun_stats.rx < 2 or stun_stats.tx < 2) return error.StunNotExercised;

    std.debug.print(
        "4D_CASE loopback_stun: stun(rx={d},tx={d}) dedup_ok=1 direct_auth_ok=1 stream_intact=1\n",
        .{ stun_stats.rx, stun_stats.tx },
    );
}

// ============================================================================
// Scenario 2: Local Simulated Port-Mapping (`srflx` End-to-End + Policy + Probe-Fail Fallback)
// ============================================================================

fn runSimSrflx(io: std.Io, alloc: std.mem.Allocator, relay_cfg: net.RelayConfig, logical: IpAddress) !void {
    // Subcase 2A: Real STUN + local simulated port-mapper (127.0.0.1 ONLY, NOT real NAT)
    // produces distinct `srflx` ports (E_a != P_host_A, E_b != P_host_B). Stripping `typ host`
    // forces BOTH endpoints to select and validate `typ srflx` over E_a <-> E_b!
    {
        const stun_srv = try LocalStunServer.start(io, alloc, .{ .ip4 = .loopback(0) }, .normal, null);
        defer _ = stun_srv.stopAndDeinit();
        const mapper = try SimulatedSrflxMapper.start(io, alloc, stun_srv.address(), false);
        var mapper_stopped = false;
        defer if (!mapper_stopped) {
            _ = mapper.stopAndDeinit();
        };

        const c_ice = net.IceConfig{
            .checks = fast_checks,
            .stun = .{ .server = mapper.stun_in_a.address, .gather_timeout_ms = 1_000 },
            .allow_srflx = true,
        };
        const s_ice = net.IceConfig{
            .checks = fast_checks,
            .stun = .{ .server = mapper.stun_in_b.address, .gather_timeout_ms = 1_000 },
            .allow_srflx = true,
        };

        var pair = try makePair(io, alloc, relay_cfg, logical, c_ice, s_ice, 0x41, 0x42);
        defer pair.client.deinit();
        defer pair.server.deinit();
        try pair.server.registerProtocol(alpn, .{ .admission_fn = admitExpected, .admission_ctx = &pair.client_id });

        var c_conn = try pair.client.connect(pair.server_id, alpn);
        defer c_conn.close();
        var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
        defer s_conn.close();

        var tx = try c_conn.openStream();
        defer tx.close();
        try tx.writeAllWithOptions("sim-srflx-pre", io_timeout);
        var rx = try s_conn.acceptStreamWithOptions(io_timeout);
        defer rx.close();
        try readExpect(&rx, "sim-srflx-pre");

        var cap = SdpCapture{};
        const res = try negotiateBothWithHostStrip(io, &c_conn, &s_conn, true, true, &cap, io_timeout);
        if (res.client_err) |e| return e;
        if (res.server_err) |e| return e;

        // Verify both offer and answer originally included `typ srflx raddr 0.0.0.0 rport 0`.
        if (std.mem.indexOf(u8, cap.offer[0..cap.offer_len], "typ srflx raddr 0.0.0.0 rport 0") == null) return error.MissingOfferSrflx;
        if (std.mem.indexOf(u8, cap.answer[0..cap.answer_len], "typ srflx raddr 0.0.0.0 rport 0") == null) return error.MissingAnswerSrflx;

        try checkPath(io, &c_conn, .direct, 1);
        try checkPath(io, &s_conn, .direct, 1);
        try tx.writeAllWithOptions("sim-srflx-direct-ok", io_timeout);
        try readExpect(&rx, "sim-srflx-direct-ok");

        const mstats = mapper.stopAndDeinit();
        mapper_stopped = true;
        if (mstats.forwarded == 0) return error.SrflxPathNotUsed;
        std.debug.print("4D_CASE sim_srflx_promote (local_sim_not_nat): forwarded={d} direct_auth_ok=1\n", .{mstats.forwarded});
    }

    // Subcase 2B: `allow_srflx = false` on client rejects `srflx`-only remote offer -> Relay intact!
    {
        const stun_srv = try LocalStunServer.start(io, alloc, .{ .ip4 = .loopback(0) }, .normal, null);
        defer _ = stun_srv.stopAndDeinit();
        const mapper = try SimulatedSrflxMapper.start(io, alloc, stun_srv.address(), false);
        defer _ = mapper.stopAndDeinit();

        const c_ice = net.IceConfig{ .checks = fast_checks, .allow_srflx = false };
        const s_ice = net.IceConfig{
            .checks = fast_checks,
            .stun = .{ .server = mapper.stun_in_b.address, .gather_timeout_ms = 1_000 },
            .allow_srflx = true,
        };

        var pair = try makePair(io, alloc, relay_cfg, logical, c_ice, s_ice, 0x41, 0x42);
        defer pair.client.deinit();
        defer pair.server.deinit();
        try pair.server.registerProtocol(alpn, .{ .admission_fn = admitExpected, .admission_ctx = &pair.client_id });

        var c_conn = try pair.client.connect(pair.server_id, alpn);
        defer c_conn.close();
        var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
        defer s_conn.close();

        var tx = try c_conn.openStream();
        defer tx.close();
        try tx.writeAllWithOptions("before-deny-srflx", io_timeout);
        var rx = try s_conn.acceptStreamWithOptions(io_timeout);
        defer rx.close();
        try readExpect(&rx, "before-deny-srflx");

        var cap = SdpCapture{};
        const res = try negotiateBothWithHostStrip(io, &c_conn, &s_conn, true, false, &cap, io_timeout);
        if (res.client_err == null or res.client_err.? != error.NoUsableCandidates) return error.ExpectedSrflxDenied;
        try assertStaysOnRelay(io, &c_conn, 150);
        try tx.writeAllWithOptions("relay-intact-after-srflx-deny", io_timeout);
        try readExpect(&rx, "relay-intact-after-srflx-deny");
        std.debug.print("4D_CASE sim_srflx_denied_when_disabled: client_err=NoUsableCandidates relay_intact=1\n", .{});
    }

    // Subcase 2C: ICE completes on `srflx`, but 1200-byte authenticated QUIC probes are dropped ->
    // MUST NOT promote to direct; stays on authenticated Relay and preserves live stream!
    {
        const stun_srv = try LocalStunServer.start(io, alloc, .{ .ip4 = .loopback(0) }, .normal, null);
        defer _ = stun_srv.stopAndDeinit();
        const mapper = try SimulatedSrflxMapper.start(io, alloc, stun_srv.address(), true); // drop >=1200B probes!
        var mapper_stopped = false;
        defer if (!mapper_stopped) {
            _ = mapper.stopAndDeinit();
        };

        const c_ice = net.IceConfig{
            .checks = fast_checks,
            .stun = .{ .server = mapper.stun_in_a.address, .gather_timeout_ms = 1_000 },
            .allow_srflx = true,
        };
        const s_ice = net.IceConfig{
            .checks = fast_checks,
            .stun = .{ .server = mapper.stun_in_b.address, .gather_timeout_ms = 1_000 },
            .allow_srflx = true,
        };

        var pair = try makePair(io, alloc, relay_cfg, logical, c_ice, s_ice, 0x41, 0x42);
        defer pair.client.deinit();
        defer pair.server.deinit();
        try pair.server.registerProtocol(alpn, .{ .admission_fn = admitExpected, .admission_ctx = &pair.client_id });

        var c_conn = try pair.client.connect(pair.server_id, alpn);
        defer c_conn.close();
        var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
        defer s_conn.close();

        var tx = try c_conn.openStream();
        defer tx.close();
        try tx.writeAllWithOptions("pre-probe-block", io_timeout);
        var rx = try s_conn.acceptStreamWithOptions(io_timeout);
        defer rx.close();
        try readExpect(&rx, "pre-probe-block");

        var cap = SdpCapture{};
        const res = try negotiateBothWithHostStrip(io, &c_conn, &s_conn, true, true, &cap, io_timeout);
        if (res.client_err) |e| return e;
        if (res.server_err) |e| return e;

        // ICE completed, but 1200B authenticated probes are dropped -> MUST stay on `.relay`!
        try assertStaysOnRelay(io, &c_conn, 350);
        try assertStaysOnRelay(io, &s_conn, 100);
        try tx.writeAllWithOptions("relay-preserved-when-probes-fail", io_timeout);
        try readExpect(&rx, "relay-preserved-when-probes-fail");

        const mstats = mapper.stopAndDeinit();
        mapper_stopped = true;
        if (mstats.probes_dropped == 0) return error.ExpectedAuthProbesDropped;
        std.debug.print("4D_CASE sim_srflx_auth_probe_blocked: probes_dropped={d} stayed_relay=1 stream_intact=1\n", .{mstats.probes_dropped});
    }
}

// ============================================================================
// Scenario 3: STUN Server Faults (Spoofed Disallowed IP, Error 500, Malformed, Wrong TXID, Blackhole)
// ============================================================================

fn runStunFaults(io: std.Io, alloc: std.mem.Allocator, relay_cfg: net.RelayConfig, logical: IpAddress) !void {
    const FaultSpec = struct {
        name: []const u8,
        mode: StunFaultMode,
        override: ?IpAddress = null,
        gather_ms: u32 = 180,
    };
    const cases = [_]FaultSpec{
        .{ .name = "spoofed_disallowed_ip", .mode = .normal, .override = .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 77 }, .port = 9999 } }, .gather_ms = 800 },
        .{ .name = "error_500", .mode = .error_500, .gather_ms = 800 },
        .{ .name = "malformed", .mode = .malformed, .gather_ms = 180 },
        .{ .name = "wrong_txid", .mode = .wrong_txid, .gather_ms = 180 },
        .{ .name = "blackhole", .mode = .blackhole, .gather_ms = 180 },
    };

    for (cases) |fc| {
        const stun_srv = try LocalStunServer.start(io, alloc, .{ .ip4 = .loopback(0) }, fc.mode, fc.override);
        var stun_stopped = false;
        defer if (!stun_stopped) {
            _ = stun_srv.stopAndDeinit();
        };

        const ice_cfg = net.IceConfig{
            .checks = fast_checks,
            .stun = .{ .server = stun_srv.address(), .gather_timeout_ms = fc.gather_ms },
            .allow_srflx = true,
        };

        var pair = try makePair(io, alloc, relay_cfg, logical, ice_cfg, ice_cfg, 0x41, 0x42);
        defer pair.client.deinit();
        defer pair.server.deinit();
        try pair.server.registerProtocol(alpn, .{ .admission_fn = admitExpected, .admission_ctx = &pair.client_id });

        var c_conn = try pair.client.connect(pair.server_id, alpn);
        defer c_conn.close();
        var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
        defer s_conn.close();

        // Inspect offer SDP for spoofed_disallowed_ip to prove 198.51.100.77 was stripped locally.
        if (std.mem.eql(u8, fc.name, "spoofed_disallowed_ip")) {
            var cap = SdpCapture{};
            try inspectLocalOfferViaSignaling(io, &c_conn, &s_conn, &cap, io_timeout);
            if (std.mem.indexOf(u8, cap.offer[0..cap.offer_len], "198.51.100.77") != null) {
                return error.SpoofedStunIpLeaked;
            }
        }

        try negotiateDirect(io, &c_conn, &s_conn, io_timeout);
        try checkPath(io, &c_conn, .direct, 1);
        try checkPath(io, &s_conn, .direct, 1);

        var tx = try c_conn.openStream();
        defer tx.close();
        try tx.writeAllWithOptions(fc.name, io_timeout);
        var rx = try s_conn.acceptStreamWithOptions(io_timeout);
        defer rx.close();
        try readExpect(&rx, fc.name);

        const stats = stun_srv.stopAndDeinit();
        stun_stopped = true;
        if (stats.rx == 0) return error.StunRequestNotSent;
        std.debug.print("4D_CASE stun_fault_{s}: stun_rx={d} host_fallback_direct=1\n", .{ fc.name, stats.rx });
    }
}

// ============================================================================
// Scenario 4: Cancel, Timeout, NetworkChanged, and Revocation During STUN Gathering
// ============================================================================

fn runStunLifecycle(io: std.Io, alloc: std.mem.Allocator, relay_cfg: net.RelayConfig, logical: IpAddress) !void {
    const stun_srv = try LocalStunServer.start(io, alloc, .{ .ip4 = .loopback(0) }, .blackhole, null);
    defer _ = stun_srv.stopAndDeinit();

    // Long gather timeout (5s) against blackhole STUN so cancel/timeout/networkChanged/revoke
    // are guaranteed to fire MID-GATHERING.
    const ice_cfg = net.IceConfig{
        .checks = fast_checks,
        .stun = .{ .server = stun_srv.address(), .gather_timeout_ms = 5_000 },
        .allow_srflx = true,
    };

    var pair = try makePair(io, alloc, relay_cfg, logical, ice_cfg, ice_cfg, 0x41, 0x42);
    defer pair.client.deinit();
    defer pair.server.deinit();
    try pair.server.registerProtocol(alpn, .{ .admission_fn = admitExpected, .admission_ctx = &pair.client_id });

    var c_conn = try pair.client.connect(pair.server_id, alpn);
    defer c_conn.close();
    var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
    defer s_conn.close();

    var app_tx = try c_conn.openStream();
    defer app_tx.close();
    try app_tx.writeAllWithOptions("relay-live-0", io_timeout);
    var app_rx = try s_conn.acceptStreamWithOptions(io_timeout);
    defer app_rx.close();
    try readExpect(&app_rx, "relay-live-0");

    // 4A. CancelToken during STUN gathering on listener -> aborts promptly, budgets refunded, Relay intact.
    {
        var c_sig = try c_conn.openStream();
        defer c_sig.close();
        try writeControlRecord(&c_sig, 1, 1, &.{}, 2_000);
        var s_sig = try s_conn.acceptStreamWithOptions(io_timeout);
        defer s_sig.close();

        var token = net.CancelToken{};
        const before = pair.server.budgetSnapshot();
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        const CancelHelper = struct {
            fn run(c_io: std.Io, tok: *net.CancelToken) void {
                c_io.sleep(.fromMilliseconds(40), .awake) catch {};
                tok.cancel();
            }
        };
        var cfut = try io.concurrent(CancelHelper.run, .{ io, &token });
        defer cfut.cancel(io);

        if (s_conn.negotiateIce(&s_sig, .{ .timeout_ms = 4_000, .cancel = &token })) |_| {
            return error.ExpectedCancel;
        } else |err| {
            if (err != error.Canceled) return err;
        }
        cfut.await(io);
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
        if (elapsed_ms > 500) return error.CancelTooSlow;
        const after = pair.server.budgetSnapshot();
        if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) return error.BudgetLeakAfterCancel;
        try app_tx.writeAllWithOptions("relay-after-cancel", io_timeout);
        try readExpect(&app_rx, "relay-after-cancel");
    }

    // 4B. Overall IoOptions timeout during STUN gathering -> DeadlineExceeded promptly, budgets refunded, Relay intact.
    {
        var c_sig = try c_conn.openStream();
        defer c_sig.close();
        try writeControlRecord(&c_sig, 1, 1, &.{}, 2_000);
        var s_sig = try s_conn.acceptStreamWithOptions(io_timeout);
        defer s_sig.close();

        const before = pair.server.budgetSnapshot();
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        if (s_conn.negotiateIce(&s_sig, .{ .timeout_ms = 120 })) |_| {
            return error.ExpectedDeadline;
        } else |err| {
            if (err != error.DeadlineExceeded) return err;
        }
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
        if (elapsed_ms > 500) return error.TimeoutTooSlow;
        const after = pair.server.budgetSnapshot();
        if (after.active_timers != 0 or after.tracked_memory_bytes > before.tracked_memory_bytes) return error.BudgetLeakAfterTimeout;
        try app_tx.writeAllWithOptions("relay-after-timeout", io_timeout);
        try readExpect(&app_rx, "relay-after-timeout");
    }

    // 4C. networkChanged() during STUN gathering -> NetworkChanged promptly, Relay intact.
    {
        var c_sig = try c_conn.openStream();
        defer c_sig.close();
        try writeControlRecord(&c_sig, 1, 1, &.{}, 2_000);
        var s_sig = try s_conn.acceptStreamWithOptions(io_timeout);
        defer s_sig.close();

        const NetChangeHelper = struct {
            fn run(c_io: std.Io, ep: *net.Endpoint) void {
                c_io.sleep(.fromMilliseconds(40), .awake) catch {};
                ep.networkChanged();
            }
        };
        var nfut = try io.concurrent(NetChangeHelper.run, .{ io, &pair.server });
        defer nfut.cancel(io);

        if (s_conn.negotiateIce(&s_sig, .{ .timeout_ms = 4_000 })) |_| {
            return error.ExpectedNetworkChanged;
        } else |err| {
            if (err != error.NetworkChanged) return err;
        }
        nfut.await(io);
        try app_tx.writeAllWithOptions("relay-after-netchange", io_timeout);
        try readExpect(&app_rx, "relay-after-netchange");
    }

    // 4D. revokePeer() during STUN gathering -> PeerRevoked; address discovery NEVER restores trust!
    {
        var c_sig = try c_conn.openStream();
        defer c_sig.close();
        try writeControlRecord(&c_sig, 1, 1, &.{}, 2_000);
        var s_sig = try s_conn.acceptStreamWithOptions(io_timeout);
        defer s_sig.close();

        const RevokeHelper = struct {
            fn run(c_io: std.Io, ep: *net.Endpoint, target: net.PeerId) void {
                c_io.sleep(.fromMilliseconds(40), .awake) catch {};
                ep.revokePeer(target) catch {};
            }
        };
        var rfut = try io.concurrent(RevokeHelper.run, .{ io, &pair.server, pair.client_id });
        defer rfut.cancel(io);

        if (s_conn.negotiateIce(&s_sig, .{ .timeout_ms = 4_000 })) |_| {
            return error.ExpectedPeerRevoked;
        } else |err| {
            if (err != error.PeerRevoked) return err;
        }
        rfut.await(io);

        // Even with STUN still running, revoked peer MUST remain rejected!
        if (s_conn.negotiateIce(&s_sig, .{ .timeout_ms = 500 })) |_| {
            return error.RevokedPeerNegotiated;
        } else |err| {
            if (err != error.PeerRevoked) return err;
        }
        if (pair.server.budgetSnapshot().active_timers != 0) return error.TimerLeakAfterRevoke;
    }

    std.debug.print("4D_CASE stun_lifecycle: cancel=ok timeout=ok network_changed=ok revoke_no_trust_restore=ok leaks=0\n", .{});
}

// ============================================================================
// Scenario 5: Explicit Same-Host Non-Loopback Interface (e.g. 192.0.2.10)
// Note: binding both endpoints to the same local host IP exercises explicit
// non-loopback bind/CIDR policy but does NOT prove packets left the host or
// traversed a physical NIC/switch.
// ============================================================================

fn parseIpv4Cidr(cidr: []const u8) !net.IcePrefix {
    const slash = std.mem.indexOfScalar(u8, cidr, '/') orelse return error.InvalidCidr;
    const ip = try std.Io.net.Ip4Address.parse(cidr[0..slash], 0);
    const plen = try std.fmt.parseInt(u8, cidr[slash + 1 ..], 10);
    return .{ .address = .{ .ip4 = ip }, .prefix_len = plen };
}

fn runLocalLan(
    io: std.Io,
    alloc: std.mem.Allocator,
    relay_cfg: net.RelayConfig,
    logical: IpAddress,
    lan_ip_str: []const u8,
    lan_cidr_str: []const u8,
) !void {
    const lan_ip: IpAddress = .{ .ip4 = try std.Io.net.Ip4Address.parse(lan_ip_str, 0) };
    const lan_pfx = try parseIpv4Cidr(lan_cidr_str);

    // Run local STUN test server explicitly bound to the non-loopback LAN IP!
    const stun_srv = try LocalStunServer.start(io, alloc, lan_ip, .normal, null);
    var stun_stopped = false;
    defer if (!stun_stopped) {
        _ = stun_srv.stopAndDeinit();
    };

    const ice_cfg = net.IceConfig{
        .checks = fast_checks,
        .bind_address = lan_ip,
        .stun = .{ .server = stun_srv.address(), .gather_timeout_ms = 1_000 },
        .allow_srflx = true,
        .allowed_prefixes = &.{lan_pfx},
    };

    var pair = try makePair(io, alloc, relay_cfg, logical, ice_cfg, ice_cfg, 0x41, 0x42);
    defer pair.client.deinit();
    defer pair.server.deinit();
    try pair.server.registerProtocol(alpn, .{ .admission_fn = admitExpected, .admission_ctx = &pair.client_id });

    var c_conn = try pair.client.connect(pair.server_id, alpn);
    defer c_conn.close();
    var s_conn = try pair.server.acceptConnectionWithOptions(alpn, io_timeout);
    defer s_conn.close();

    var tx = try c_conn.openStream();
    defer tx.close();
    try tx.writeAllWithOptions("lan-pre-ice", io_timeout);
    var rx = try s_conn.acceptStreamWithOptions(io_timeout);
    defer rx.close();
    try readExpect(&rx, "lan-pre-ice");

    // 5A. Inspect local offer SDP: MUST contain ONLY the explicit LAN IP (zero loopback,
    //     zero IPv6, zero link-local, zero other interface disclosure!).
    var cap = SdpCapture{};
    try inspectLocalOfferViaSignaling(io, &c_conn, &s_conn, &cap, io_timeout);
    const offer_sdp = cap.offer[0..cap.offer_len];
    if (std.mem.indexOf(u8, offer_sdp, lan_ip_str) == null) return error.MissingLanCandidate;
    if (std.mem.indexOf(u8, offer_sdp, "127.0.0.1") != null) return error.LoopbackDisclosedOnLan;
    if (std.mem.indexOf(u8, offer_sdp, "::1") != null) return error.Ipv6DisclosedOnLan;
    if (std.mem.indexOf(u8, offer_sdp, "fe80:") != null) return error.LinkLocalDisclosedOnLan;

    // 5B. Out-of-prefix remote offer (`10.255.255.1` and `127.0.0.1`) MUST be rejected
    //     before libjuice sends any unauthorized probe, keeping Relay stream intact!
    {
        var c_sig = try c_conn.openStream();
        defer c_sig.close();
        const BadOfferTask = struct {
            fn run(conn: *net.Connection, s: *net.Stream, o: net.IoOptions) anyerror!void {
                return conn.negotiateIce(s, o);
            }
        };
        var fut = try io.concurrent(BadOfferTask.run, .{ &c_conn, &c_sig, io_timeout });
        defer _ = fut.cancel(io) catch {};
        var s_sig = try s_conn.acceptStreamWithOptions(io_timeout);
        defer s_sig.close();
        var tmp: [256]u8 = undefined;
        _ = try readControlRecord(&s_sig, &tmp, 3_000);
        const bad_offer =
            "a=ice-ufrag:bad1\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n" ++
            "a=candidate:1 1 UDP 2130706431 10.255.255.1 5555 typ host\r\n" ++
            "a=candidate:2 1 UDP 2130706430 127.0.0.1 5556 typ host\r\n" ++
            "a=end-of-candidates\r\na=ice-options:ice2\r\n";
        try writeControlRecord(&s_sig, 1, 2, bad_offer, 3_000);
        try s_sig.finishWrite();
        if (fut.await(io)) |_| return error.OutOfPrefixAccepted else |err| {
            if (err != error.NoUsableCandidates) return err;
        }
        try assertStaysOnRelay(io, &c_conn, 100);
        try tx.writeAllWithOptions("lan-relay-after-filter", io_timeout);
        try readExpect(&rx, "lan-relay-after-filter");
    }

    // 5C. Full real non-loopback LAN ICE + STUN + authenticated 1200B probe -> `.direct`!
    try negotiateDirect(io, &c_conn, &s_conn, io_timeout);
    try checkPath(io, &c_conn, .direct, 1);
    try checkPath(io, &s_conn, .direct, 1);
    try tx.writeAllWithOptions("lan-direct-verified", io_timeout);
    try readExpect(&rx, "lan-direct-verified");

    // 5D. networkChanged -> `.relay` -> fresh LAN ICE -> `.direct` -> revokePeer!
    pair.client.networkChanged();
    pair.server.networkChanged();
    try checkPath(io, &c_conn, .relay, 2);
    try checkPath(io, &s_conn, .relay, 2);
    try tx.writeAllWithOptions("lan-relay-after-change", io_timeout);
    try readExpect(&rx, "lan-relay-after-change");

    try negotiateDirect(io, &c_conn, &s_conn, io_timeout);
    try checkPath(io, &c_conn, .direct, 3);
    try checkPath(io, &s_conn, .direct, 3);
    try tx.writeAllWithOptions("lan-direct-renog-ok", io_timeout);
    try readExpect(&rx, "lan-direct-renog-ok");

    try pair.client.revokePeer(pair.server_id);
    try pair.server.revokePeer(pair.client_id);
    if (!c_conn.isClosed() or !s_conn.isClosed()) return error.RevokeDidNotClose;

    const stun_stats = stun_srv.stopAndDeinit();
    stun_stopped = true;
    if (stun_stats.rx < 2) return error.LanStunNotExercised;

    std.debug.print(
        "4D_CASE local_lan_non_loopback (same_host_en0_not_dual_host): bind={s} prefix={s} stun(rx={d},tx={d}) no_if_leak=1 out_of_prefix_filtered=1 direct_auth_ok=1 reneg_ok=1 revoke_ok=1\n",
        .{ lan_ip_str, lan_cidr_str, stun_stats.rx, stun_stats.tx },
    );
}

// ============================================================================
// Stage 4D Batch 2: Multi-Process & Dual-Host LAN Interop CLI
// (`--mode gen-identity | stun-server | listener | dialer`)
// ============================================================================
//
// Security invariants:
// - Never uses fixed 1-byte seeds or transfers peer private keys.
// - `--mode gen-identity` generates a fresh random Ed25519 identity locally,
//   writes only the 32-byte seed to `--key-file` with mode 0600, zeroes stack
//   key material, and prints ONLY the 64-hex public PeerId to stdout.
// - Listener and dialer exchange ONLY public PeerIds (`--peer-id`) and trusted
//   CA PEM (`--ca`), and never print or log private key material.
// - Supports IPv4 and IPv6 for both Relay and ICE independently, logging the
//   Relay address family and ICE bind/selected family separately.

fn parseIpOnly(text: []const u8) !IpAddress {
    if (text.len == 0 or text.len > 64) return error.InvalidAddress;
    if (std.mem.indexOfAny(u8, text, "%[] \r\n\t") != null) return error.InvalidAddress;
    if (std.Io.net.Ip4Address.parse(text, 0)) |v4| {
        return .{ .ip4 = v4 };
    } else |_| {}
    if (std.Io.net.Ip6Address.parse(text, 0)) |v6| {
        return .{ .ip6 = v6 };
    } else |_| {}
    return error.InvalidAddress;
}

fn parseIpHostPort(text: []const u8, allow_zero_port: bool) !IpAddress {
    if (text.len == 0) return error.InvalidHostPort;
    if (text[0] == '[') {
        const close = std.mem.indexOfScalar(u8, text, ']') orelse return error.InvalidHostPort;
        if (close + 2 > text.len or text[close + 1] != ':') return error.InvalidHostPort;
        const port = try std.fmt.parseInt(u16, text[close + 2 ..], 10);
        if (!allow_zero_port and port == 0) return error.InvalidHostPort;
        return .{ .ip6 = try std.Io.net.Ip6Address.parse(text[1..close], port) };
    }
    const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return error.InvalidHostPort;
    const port = try std.fmt.parseInt(u16, text[colon + 1 ..], 10);
    if (!allow_zero_port and port == 0) return error.InvalidHostPort;
    return .{ .ip4 = try std.Io.net.Ip4Address.parse(text[0..colon], port) };
}

fn parseIpCidr(cidr: []const u8) !net.IcePrefix {
    const slash = std.mem.indexOfScalar(u8, cidr, '/') orelse return error.InvalidCidr;
    const addr = try parseIpOnly(cidr[0..slash]);
    const plen = try std.fmt.parseInt(u8, cidr[slash + 1 ..], 10);
    return .{ .address = addr, .prefix_len = plen };
}

fn parsePeerIdHex(hex_str: []const u8) !net.PeerId {
    const trimmed = std.mem.trim(u8, hex_str, " \t\r\n");
    if (trimmed.len != 64) return error.InvalidPeerId;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, trimmed) catch return error.InvalidPeerId;
    return .{ .bytes = out };
}

fn formatHostPort(addr: IpAddress, buf: []u8) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try addr.format(&w);
    return w.buffered();
}

fn familyName(addr: IpAddress) []const u8 {
    return switch (addr) {
        .ip4 => "ip4",
        .ip6 => "ip6",
    };
}

fn loadIdentityKeyFile(io: std.Io, key_path: []const u8) !net.Identity {
    var buf: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    const data = try std.Io.Dir.cwd().readFile(io, key_path, &buf);
    if (data.len != 32) return error.InvalidKeyFile;
    var seed: [32]u8 = data[0..32].*;
    defer std.crypto.secureZero(u8, &seed);
    return try net.Identity.fromSeed(seed);
}

fn writeReadyFile(io: std.Io, path: []const u8, contents: []const u8) !void {
    var tmp_buf: [512]u8 = undefined;
    const tmp_path = try std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{path});
    var file = try std.Io.Dir.cwd().createFile(io, tmp_path, .{
        .exclusive = true,
        .truncate = false,
        .permissions = .fromMode(0o600),
    });
    errdefer std.Io.Dir.cwd().deleteFile(io, tmp_path) catch {};
    {
        defer file.close(io);
        try file.writeStreamingAll(io, contents);
    }
    try std.Io.Dir.cwd().rename(tmp_path, std.Io.Dir.cwd(), path, io);
}

const DualFrameHeader = struct {
    tag: [4]u8,
    seq: u32,
    len: u32,
};

fn readExactWithTimeout(s: *net.Stream, dst: []u8, opts: net.IoOptions) !void {
    var pos: usize = 0;
    while (pos < dst.len) {
        const n = try s.readWithOptions(dst[pos..], opts);
        if (n == 0) return error.UnexpectedEof;
        pos += n;
    }
}

fn fillSeqPattern(seq: u32, buf: []u8) void {
    for (buf, 0..) |*b, idx| {
        b.* = @truncate((seq *% 31) +% @as(u32, @intCast(idx * 17 + 5)));
    }
}

fn writeDualFrame(s: *net.Stream, tag: [4]u8, seq: u32, payload: []const u8, opts: net.IoOptions) !void {
    if (payload.len > 1024) return error.FrameTooLarge;
    var hdr: [12]u8 = undefined;
    @memcpy(hdr[0..4], &tag);
    std.mem.writeInt(u32, hdr[4..8], seq, .big);
    std.mem.writeInt(u32, hdr[8..12], @intCast(payload.len), .big);
    try s.writeAllWithOptions(&hdr, opts);
    if (payload.len > 0) try s.writeAllWithOptions(payload, opts);
}

fn readDualFrame(s: *net.Stream, payload_buf: *[1024]u8, opts: net.IoOptions) !DualFrameHeader {
    var hdr: [12]u8 = undefined;
    try readExactWithTimeout(s, &hdr, opts);
    const len = std.mem.readInt(u32, hdr[8..12], .big);
    if (len > payload_buf.len) return error.FrameTooLarge;
    if (len > 0) try readExactWithTimeout(s, payload_buf[0..len], opts);
    return .{
        .tag = hdr[0..4].*,
        .seq = std.mem.readInt(u32, hdr[4..8], .big),
        .len = len,
    };
}

fn checkValidatedPath(
    io: std.Io,
    conn: *net.Connection,
    expected_kind: net.PathKind,
    expected_switches: u64,
    require_direct_rtt: bool,
    timeout_ms: u32,
) !u64 {
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    const deadline_ns = start_ns + @as(i96, timeout_ms) * std.time.ns_per_ms;
    while (std.Io.Clock.awake.now(io).nanoseconds < deadline_ns) {
        const st = conn.pathStatus() orelse return error.ConnectionClosed;
        if (st.active == expected_kind and st.switches == expected_switches) {
            if (!require_direct_rtt or st.last_direct_rtt_ns != null) {
                return st.last_direct_rtt_ns orelse 0;
            }
        }
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.PathTimeout;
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

fn dialerEchoOne(io: std.Io, app: *net.Stream, seq: u32, opts: net.IoOptions) !u64 {
    var tx_payload: [64]u8 = undefined;
    fillSeqPattern(seq, &tx_payload);
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    try writeDualFrame(app, "ECHO".*, seq, &tx_payload, opts);
    var rx_buf: [1024]u8 = undefined;
    const reply = try readDualFrame(app, &rx_buf, opts);
    const t1 = std.Io.Clock.awake.now(io).nanoseconds;
    if (!std.mem.eql(u8, &reply.tag, "RECH")) return error.UnexpectedTag;
    if (reply.seq != seq or reply.len != tx_payload.len) return error.SequenceMismatch;
    if (!std.mem.eql(u8, rx_buf[0..reply.len], &tx_payload)) return error.PayloadMismatch;
    const diff_ns = if (t1 > t0) t1 - t0 else 0;
    return @intCast(@divTrunc(diff_ns, std.time.ns_per_us));
}

fn verifyCleanBudgetAfterClose(io: std.Io, ep: *const net.Endpoint) !void {
    // Allow any asynchronous relay liveness PING from an earlier `networkChanged`
    // to settle, while requiring zero connections/streams/queued bytes immediately.
    var snap = ep.budgetSnapshot();
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0) {
        std.debug.print(
            "4D2 budget leak (immediate): conns={d} streams={d} timers={d} queued={d} mem={d}\n",
            .{ snap.active_connections, snap.active_streams, snap.active_timers, snap.queued_bytes, snap.tracked_memory_bytes },
        );
        return error.ResourceLeak;
    }
    if (snap.active_timers != 0) {
        for (0..500) |_| {
            snap = ep.budgetSnapshot();
            if (snap.active_timers == 0) break;
            try io.sleep(.fromMilliseconds(2), .awake);
        }
    }
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.active_timers != 0 or snap.queued_bytes != 0) {
        std.debug.print(
            "4D2 budget leak (final): conns={d} streams={d} timers={d} queued={d} mem={d}\n",
            .{ snap.active_connections, snap.active_streams, snap.active_timers, snap.queued_bytes, snap.tracked_memory_bytes },
        );
        return error.ResourceLeak;
    }
}

fn bulkByteAt(offset: usize) u8 {
    return @truncate((offset *% 131) ^ (offset >> 8) ^ 0x5a);
}

const max_concurrent_bulk_bytes: u64 = 32 * 1024 * 1024;
const max_concurrent_bulk_ns: i96 = 5 * std.time.ns_per_s;

fn runListenerBulkTask(
    io: std.Io,
    ep: *net.Endpoint,
    min_bytes: u64,
    opts: net.IoOptions,
    rx_progress: *std.atomic.Value(u64),
    allow_close: *std.atomic.Value(bool),
    err_slot: *?anyerror,
    verified_slot: *u64,
) void {
    const inner = struct {
        fn go(
            c_io: std.Io,
            e: *net.Endpoint,
            min_b: u64,
            o: net.IoOptions,
            prog: *std.atomic.Value(u64),
            can_close: *std.atomic.Value(bool),
            out_n: *u64,
        ) !void {
            var bulk_conn = try e.acceptConnectionWithOptions(alpn, o);
            defer bulk_conn.close();
            var bulk_rx = try bulk_conn.acceptStreamWithOptions(o);
            defer bulk_rx.close();

            var buf: [16384]u8 = undefined;
            var total: u64 = 0;
            while (true) {
                const n = try bulk_rx.readWithOptions(&buf, o);
                if (n == 0) break;
                for (buf[0..n], 0..) |b, i| {
                    if (b != bulkByteAt(@intCast(total + i))) return error.BulkDataMismatch;
                }
                total += n;
                prog.store(total, .release);
                if (total > max_concurrent_bulk_bytes) return error.BulkLengthOverflow;
            }
            if (total < min_b) return error.BulkLengthMismatch;
            const st = bulk_conn.pathStatus() orelse return error.BulkPathLost;
            if (st.active != .direct) return error.BulkNotDirect;

            var ack: [8]u8 = undefined;
            std.mem.writeInt(u64, &ack, total, .big);
            try bulk_rx.writeAllWithOptions(&ack, o);
            try bulk_rx.finishWrite();
            out_n.* = total;

            // Keep bulk_conn alive until dialer confirms reading the 8-byte ACK + FIN
            // (signaled when `"DONE"` arrives on primary `app` stream, or on error teardown).
            const wait_deadline = std.Io.Clock.awake.now(c_io).nanoseconds + @as(i96, o.timeout_ms orelse 10_000) * std.time.ns_per_ms;
            while (!can_close.load(.acquire)) {
                if (std.Io.Clock.awake.now(c_io).nanoseconds >= wait_deadline) return error.BulkCloseSyncTimeout;
                try c_io.sleep(.fromMilliseconds(2), .awake);
            }
        }
    };
    inner.go(io, ep, min_bytes, opts, rx_progress, allow_close, verified_slot) catch |err| {
        err_slot.* = err;
    };
}

fn runDialerBulkWriterTask(
    io: std.Io,
    bulk_tx: *net.Stream,
    min_bytes: u64,
    opts: net.IoOptions,
    echoes_done: *std.atomic.Value(bool),
    bytes_sent: *std.atomic.Value(u64),
    finished_flag: *std.atomic.Value(bool),
    err_slot: *?anyerror,
) void {
    const inner = struct {
        fn go(
            c_io: std.Io,
            tx: *net.Stream,
            min_b: u64,
            o: net.IoOptions,
            done_echoes: *std.atomic.Value(bool),
            sent_atomic: *std.atomic.Value(u64),
            done_bulk: *std.atomic.Value(bool),
        ) !void {
            var chunk: [16384]u8 = undefined;
            var sent: u64 = 0;
            const start_ns = std.Io.Clock.awake.now(c_io).nanoseconds;
            while (sent < min_b or !done_echoes.load(.acquire)) {
                if (sent >= max_concurrent_bulk_bytes) break;
                if (std.Io.Clock.awake.now(c_io).nanoseconds - start_ns >= max_concurrent_bulk_ns and sent >= min_b) break;
                const rem_cap = max_concurrent_bulk_bytes - sent;
                const n: usize = @intCast(@min(@as(u64, chunk.len), rem_cap));
                for (chunk[0..n], 0..) |*b, i| {
                    b.* = bulkByteAt(@intCast(sent + i));
                }
                try tx.writeAllWithOptions(chunk[0..n], o);
                sent += n;
                sent_atomic.store(sent, .release);
            }
            done_bulk.store(true, .release);
            try tx.finishWrite();
        }
    };
    inner.go(io, bulk_tx, min_bytes, opts, echoes_done, bytes_sent, finished_flag) catch |err| {
        finished_flag.store(true, .release);
        err_slot.* = err;
    };
}

fn runDualHostCli(io: std.Io, alloc: std.mem.Allocator, args: []const [:0]const u8) !void {
    var mode: []const u8 = "";
    var expect_mode: ?[]const u8 = null;
    var key_file: ?[]const u8 = null;
    var peer_id_hex: ?[]const u8 = null;
    var bind_str: ?[]const u8 = null;
    var prefix_str: ?[]const u8 = null;
    var relay_str: ?[]const u8 = null;
    var relay_name: [:0]const u8 = "localhost";
    var ca_path: ?[:0]const u8 = null;
    var stun_str: ?[]const u8 = null;
    var ready_file: ?[]const u8 = null;
    var timeout_ms: u32 = 20_000;
    var sample_count: usize = 20;
    var bulk_bytes: usize = 512 * 1024;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--mode") and i + 1 < args.len) {
            i += 1;
            mode = args[i];
        } else if (std.mem.eql(u8, args[i], "--expect") and i + 1 < args.len) {
            i += 1;
            expect_mode = args[i];
        } else if (std.mem.eql(u8, args[i], "--key-file") and i + 1 < args.len) {
            i += 1;
            key_file = args[i];
        } else if (std.mem.eql(u8, args[i], "--peer-id") and i + 1 < args.len) {
            i += 1;
            peer_id_hex = args[i];
        } else if (std.mem.eql(u8, args[i], "--bind") and i + 1 < args.len) {
            i += 1;
            bind_str = args[i];
        } else if (std.mem.eql(u8, args[i], "--allow-prefix") and i + 1 < args.len) {
            i += 1;
            prefix_str = args[i];
        } else if (std.mem.eql(u8, args[i], "--relay") and i + 1 < args.len) {
            i += 1;
            relay_str = args[i];
        } else if (std.mem.eql(u8, args[i], "--relay-name") and i + 1 < args.len) {
            i += 1;
            relay_name = args[i];
        } else if (std.mem.eql(u8, args[i], "--ca") and i + 1 < args.len) {
            i += 1;
            ca_path = args[i];
        } else if (std.mem.eql(u8, args[i], "--stun") and i + 1 < args.len) {
            i += 1;
            stun_str = args[i];
        } else if (std.mem.eql(u8, args[i], "--ready-file") and i + 1 < args.len) {
            i += 1;
            ready_file = args[i];
        } else if (std.mem.eql(u8, args[i], "--timeout-ms") and i + 1 < args.len) {
            i += 1;
            timeout_ms = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--samples") and i + 1 < args.len) {
            i += 1;
            sample_count = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--bulk-bytes") and i + 1 < args.len) {
            i += 1;
            bulk_bytes = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, args[i], "--seed") or std.mem.eql(u8, args[i], "--peer-seed")) {
            // Physical LAN / multi-process CLI forbids fixed 1-byte seeds or peer private keys.
            return error.DeprecatedInsecureFlag;
        } else {
            return error.UnknownFlag;
        }
    }

    if (std.mem.eql(u8, mode, "gen-identity")) {
        const kp_path = key_file orelse return error.MissingKeyFile;
        var id = net.Identity.generate(io);
        defer std.crypto.secureZero(u8, &id.seed);
        // Exclusive creation (`O_CREAT | O_EXCL`, mode 0600): refuses existing files and
        // symlinks (including dangling symlinks) so permissions are guaranteed on creation
        // and existing keys can never be silently overwritten.
        var file = try std.Io.Dir.cwd().createFile(io, kp_path, .{
            .exclusive = true,
            .truncate = false,
            .permissions = .fromMode(0o600),
        });
        errdefer std.Io.Dir.cwd().deleteFile(io, kp_path) catch {};
        {
            defer file.close(io);
            try file.writeStreamingAll(io, &id.seed);
        }

        const hex = id.peerId().toHex();
        var line: [65]u8 = undefined;
        @memcpy(line[0..64], &hex);
        line[64] = '\n';
        try std.Io.File.stdout().writeStreamingAll(io, &line);
        return;
    }

    if (std.mem.eql(u8, mode, "stun-server")) {
        const bind_addr = try parseIpHostPort(bind_str orelse return error.MissingBind, true);
        const srv = try LocalStunServer.start(io, alloc, bind_addr, .normal, null);
        srv.verbose_log = true;
        defer _ = srv.stopAndDeinit();
        var addr_buf: [96]u8 = undefined;
        const bound_str = try formatHostPort(srv.address(), &addr_buf);
        if (ready_file) |rf| {
            var line_buf: [100]u8 = undefined;
            const line = try std.fmt.bufPrint(&line_buf, "{s}\n", .{bound_str});
            try writeReadyFile(io, rf, line);
        }
        std.debug.print("STUN test server listening on {s} (Ctrl+C to stop)\n", .{bound_str});
        while (true) try io.sleep(.fromSeconds(1), .awake);
    }

    if (sample_count == 0 or sample_count > 512) return error.InvalidSampleCount;
    if (bulk_bytes == 0 or bulk_bytes > 16 * 1024 * 1024) return error.InvalidBulkBytes;
    if (timeout_ms < 2_000) return error.InvalidTimeout;

    const my_id = try loadIdentityKeyFile(io, key_file orelse return error.MissingKeyFile);
    var peer_id = try parsePeerIdHex(peer_id_hex orelse return error.MissingPeerId);
    const bind_ip = try parseIpOnly(bind_str orelse return error.MissingBind);
    const pfx = try parseIpCidr(prefix_str orelse return error.MissingPrefix);
    const relay_addr = try parseIpHostPort(relay_str orelse return error.MissingRelay, false);
    const stun_cfg: ?net.IceStunConfig = if (stun_str) |s| .{
        .server = try parseIpHostPort(s, false),
        .gather_timeout_ms = 1_500,
    } else null;

    const is_ice_v6 = (bind_ip == .ip6);
    // Each process binds its own local ephemeral UDP trap socket on the matching loopback
    // family and uses it as its logical QUIC routing key (never sent over real UDP).
    const trap_bind: IpAddress = if (is_ice_v6) .{ .ip6 = .loopback(0) } else .{ .ip4 = .loopback(0) };
    const trap = try trap_bind.bind(io, .{
        .mode = .dgram,
        .protocol = .udp,
        .ip6_only = if (is_ice_v6) true else null,
    });
    defer trap.close(io);
    const logical = trap.address;

    const relay_cfg = net.RelayConfig{
        .address = relay_addr,
        .server_name = relay_name,
        .ca_file = ca_path,
        .timeout_ms = @min(timeout_ms, 10_000),
    };
    const ice_cfg = net.IceConfig{
        .loopback_family = if (is_ice_v6) .ip6 else .ip4,
        .checks = fast_checks,
        .bind_address = bind_ip,
        .stun = stun_cfg,
        .allow_srflx = stun_cfg != null,
        .allowed_prefixes = &.{pfx},
    };
    const rt: net.Runtime = .{ .allocator = alloc, .io = io };
    const step_opts = net.IoOptions{ .timeout_ms = timeout_ms };
    const ice_opts = net.IoOptions{ .timeout_ms = @min(timeout_ms, 15_000) };

    if (std.mem.eql(u8, mode, "check-relay-auth")) {
        const exp = expect_mode orelse return error.MissingExpect;
        const expect_allow = if (std.mem.eql(u8, exp, "allow"))
            true
        else if (std.mem.eql(u8, exp, "deny"))
            false
        else
            return error.InvalidExpect;

        var ep = try net.Endpoint.initWithRuntime(rt, .{
            .identity = my_id,
            .require_hybrid_kex = true,
        });
        defer ep.deinit();

        const attach_res = ep.attachRelay(relay_cfg, .{
            .remote = peer_id,
            .logical = logical,
            .role = .dialer,
            .ice = ice_cfg,
        });
        if (expect_allow) {
            try attach_res;
            std.debug.print("4D2_RELAY_AUTH_OK expect=allow result=admitted\n", .{});
        } else {
            if (attach_res) |_| {
                return error.UnauthorizedPeerAdmitted;
            } else |err| {
                // Strictly require explicit Relay authentication rejection (`error.Unauthorized`).
                // Timeouts, TLS errors, or connection errors MUST fail this check.
                if (err != error.Unauthorized) {
                    std.debug.print("4D2_RELAY_AUTH_UNEXPECTED_ERR expect=deny got={s}\n", .{@errorName(err)});
                    return error.UnexpectedRelayAuthError;
                }
                std.debug.print("4D2_RELAY_AUTH_OK expect=deny result=Unauthorized\n", .{});
            }
        }
        try verifyCleanBudgetAfterClose(io, &ep);
        return;
    }

    if (std.mem.eql(u8, mode, "listener")) {
        var ep = try net.Endpoint.initWithRuntime(rt, .{
            .identity = my_id,
            .listen_address = if (is_ice_v6) .{ .ip6 = .loopback(0) } else .{ .ip4 = .loopback(0) },
            .require_hybrid_kex = true,
        });
        defer ep.deinit();

        try ep.registerProtocol(alpn, .{
            .admission_fn = admitExpected,
            .admission_ctx = &peer_id,
            .allow_direct_ice = true,
        });
        try ep.attachRelay(relay_cfg, .{
            .remote = peer_id,
            .logical = logical,
            .role = .listener,
            .ice = ice_cfg,
        });
        if (ready_file) |rf| try writeReadyFile(io, rf, "READY\n");
        std.debug.print(
            "4D2_LISTENER_READY relay_family={s} ice_family={s} bind={s} prefix={s} stun={}\n",
            .{ familyName(relay_addr), familyName(bind_ip), bind_str.?, prefix_str.?, stun_cfg != null },
        );

        var echo_count: u64 = 0;
        var expected_seq: u32 = 1;
        var bulk_verified: u64 = 0;
        var bulk_rx_during_echoes: u64 = 0;
        var direct_rtt_1_ns: u64 = 0;
        var direct_rtt_2_ns: u64 = 0;

        {
            var conn = try ep.acceptConnectionWithOptions(alpn, step_opts);
            defer conn.close();
            var app = try conn.acceptStreamWithOptions(step_opts);
            defer app.close();

            // Phase 1: Relay baseline + 4 pre-ICE sequenced echoes.
            _ = try checkValidatedPath(io, &conn, .relay, 0, false, timeout_ms);
            var rx_buf: [1024]u8 = undefined;
            for (0..4) |_| {
                const f = try readDualFrame(&app, &rx_buf, step_opts);
                if (!std.mem.eql(u8, &f.tag, "ECHO") or f.seq != expected_seq) return error.SequenceMismatch;
                var expect_buf: [64]u8 = undefined;
                fillSeqPattern(f.seq, &expect_buf);
                if (f.len != expect_buf.len or !std.mem.eql(u8, rx_buf[0..f.len], &expect_buf)) return error.PayloadMismatch;
                try writeDualFrame(&app, "RECH".*, f.seq, rx_buf[0..f.len], step_opts);
                expected_seq += 1;
                echo_count += 1;
            }

            // Phase 2: Initial ICE negotiation -> validated authenticated direct.
            {
                var sig1 = try conn.acceptStreamWithOptions(step_opts);
                defer sig1.close();
                try conn.negotiateIce(&sig1, ice_opts);
            }
            direct_rtt_1_ns = try checkValidatedPath(io, &conn, .direct, 1, true, timeout_ms);

            // Phase 3: Direct sequenced echoes until `"NETC"`.
            while (true) {
                const f = try readDualFrame(&app, &rx_buf, step_opts);
                if (std.mem.eql(u8, &f.tag, "ECHO")) {
                    if (f.seq != expected_seq) return error.SequenceMismatch;
                    var expect_buf: [64]u8 = undefined;
                    fillSeqPattern(f.seq, &expect_buf);
                    if (f.len != expect_buf.len or !std.mem.eql(u8, rx_buf[0..f.len], &expect_buf)) return error.PayloadMismatch;
                    try writeDualFrame(&app, "RECH".*, f.seq, rx_buf[0..f.len], step_opts);
                    expected_seq += 1;
                    echo_count += 1;
                } else if (std.mem.eql(u8, &f.tag, "NETC")) {
                    if (f.seq != expected_seq) return error.SequenceMismatch;
                    // Phase 4: networkChanged() -> fallback to relay -> ACK on surviving stream.
                    ep.networkChanged();
                    _ = try checkValidatedPath(io, &conn, .relay, 2, false, timeout_ms);
                    try writeDualFrame(&app, "NACK".*, f.seq, &.{}, step_opts);
                    expected_seq += 1;
                    break;
                } else {
                    return error.UnexpectedTag;
                }
            }

            // Phase 4b: 4 mid-fallback echoes over Relay on the SAME surviving app stream.
            for (0..4) |_| {
                const f = try readDualFrame(&app, &rx_buf, step_opts);
                if (!std.mem.eql(u8, &f.tag, "ECHO") or f.seq != expected_seq) return error.SequenceMismatch;
                var expect_buf: [64]u8 = undefined;
                fillSeqPattern(f.seq, &expect_buf);
                if (f.len != expect_buf.len or !std.mem.eql(u8, rx_buf[0..f.len], &expect_buf)) return error.PayloadMismatch;
                try writeDualFrame(&app, "RECH".*, f.seq, rx_buf[0..f.len], step_opts);
                expected_seq += 1;
                echo_count += 1;
            }

            // Phase 4c: Fresh ICE renegotiation -> re-promote to authenticated direct (switches=3).
            {
                var sig2 = try conn.acceptStreamWithOptions(step_opts);
                defer sig2.close();
                try conn.negotiateIce(&sig2, ice_opts);
            }
            direct_rtt_2_ns = try checkValidatedPath(io, &conn, .direct, 3, true, timeout_ms);

            // Phase 4d + Phase 5: Echo loop + independent bulk connection + strict EOF/DONE/DACK/BYE teardown.
            var bulk_err: ?anyerror = null;
            var bulk_rx_progress = std.atomic.Value(u64).init(0);
            var allow_bulk_close = std.atomic.Value(bool).init(false);
            var bulk_task: ?std.Io.Future(void) = null;
            defer {
                allow_bulk_close.store(true, .release);
                if (bulk_task) |*bt| bt.cancel(io);
            }
            var in_bulk_phase = false;
            var rx_at_first_bulk_echo: ?u64 = null;
            var rx_at_last_bulk_echo: u64 = 0;
            var bye_stream: ?net.Stream = null;
            defer if (bye_stream) |*b| b.close();

            while (true) {
                const f = try readDualFrame(&app, &rx_buf, step_opts);
                if (std.mem.eql(u8, &f.tag, "ECHO")) {
                    if (f.seq != expected_seq) return error.SequenceMismatch;
                    var expect_buf: [64]u8 = undefined;
                    fillSeqPattern(f.seq, &expect_buf);
                    if (f.len != expect_buf.len or !std.mem.eql(u8, rx_buf[0..f.len], &expect_buf)) return error.PayloadMismatch;
                    if (in_bulk_phase) {
                        const cur_rx = bulk_rx_progress.load(.acquire);
                        if (rx_at_first_bulk_echo == null) rx_at_first_bulk_echo = cur_rx;
                        rx_at_last_bulk_echo = cur_rx;
                    }
                    try writeDualFrame(&app, "RECH".*, f.seq, rx_buf[0..f.len], step_opts);
                    expected_seq += 1;
                    echo_count += 1;
                } else if (std.mem.eql(u8, &f.tag, "BULK")) {
                    if (f.seq != expected_seq or f.len != 4 or bulk_task != null) return error.UnexpectedTag;
                    const min_bulk = std.mem.readInt(u32, rx_buf[0..4], .big);
                    bulk_task = try io.concurrent(runListenerBulkTask, .{
                        io,
                        &ep,
                        @as(u64, min_bulk),
                        step_opts,
                        &bulk_rx_progress,
                        &allow_bulk_close,
                        &bulk_err,
                        &bulk_verified,
                    });
                    in_bulk_phase = true;
                    try writeDualFrame(&app, "BACK".*, f.seq, rx_buf[0..4], step_opts);
                    expected_seq += 1;
                } else if (std.mem.eql(u8, &f.tag, "DONE")) {
                    if (f.seq != expected_seq) return error.SequenceMismatch;
                    // Strictly verify real EOF (0 bytes, no timeout/error/trailing garbage) from dialer on `app`.
                    var eof_buf: [16]u8 = undefined;
                    const eof_n = try app.readWithOptions(&eof_buf, step_opts);
                    if (eof_n != 0) return error.UnexpectedTrailingData;

                    allow_bulk_close.store(true, .release);
                    if (bulk_task) |*bt| {
                        bt.await(io);
                        bulk_task = null;
                    } else {
                        return error.BulkNeverRan;
                    }
                    if (bulk_err) |e| return e;
                    const first_rx = rx_at_first_bulk_echo orelse return error.BulkEchoMissing;
                    bulk_rx_during_echoes = if (rx_at_last_bulk_echo >= first_rx) rx_at_last_bulk_echo - first_rx else 0;
                    if (bulk_rx_during_echoes == 0) return error.NoBulkRxProgressDuringEchoes;

                    const final_st = conn.pathStatus() orelse return error.ConnectionClosed;
                    if (final_st.active != .direct or final_st.switches != 3) return error.PathDrifted;

                    // Reply `"DACK"` + FIN on `app`, then wait for dialer's explicit `"BYE!"` + EOF
                    // confirmation stream proving dialer actually received `"DACK"` + EOF on `app`.
                    try writeDualFrame(&app, "DACK".*, f.seq, &.{}, step_opts);
                    try app.finishWrite();

                    bye_stream = try conn.acceptStreamWithOptions(step_opts);
                    var bye_tag: [4]u8 = undefined;
                    try readExactWithTimeout(&bye_stream.?, &bye_tag, step_opts);
                    if (!std.mem.eql(u8, &bye_tag, "BYE!")) return error.UnexpectedByeTag;
                    const bye_eof = try bye_stream.?.readWithOptions(&eof_buf, step_opts);
                    if (bye_eof != 0) return error.UnexpectedTrailingData;
                    break;
                } else {
                    return error.UnexpectedTag;
                }
            }

            // Phase 6: Explicit peer revocation on the LIVE connection closes it cleanly.
            if (conn.isClosed()) return error.ClosedBeforeRevoke;
            try ep.revokePeer(peer_id);
            if (!conn.isClosed()) return error.RevokeDidNotClose;
        }

        try verifyCleanBudgetAfterClose(io, &ep);
        var pkt: [2048]u8 = undefined;
        if (trap.receiveTimeout(io, &pkt, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(50) } })) |_| {
            return error.LogicalUdpLeak;
        } else |err| if (err != error.Timeout) return err;

        std.debug.print(
            "4D2_LISTENER_OK relay_family={s} ice_family={s} stun={} echoes={d} bulk_verified={d}B bulk_rx_during_echo={d}B rtt1_us={d} rtt2_us={d} switches=3 eof_verified=1 revoke_ok=1 leaks=0 logical_udp=0\n",
            .{
                familyName(relay_addr),
                familyName(bind_ip),
                stun_cfg != null,
                echo_count,
                bulk_verified,
                bulk_rx_during_echoes,
                direct_rtt_1_ns / std.time.ns_per_us,
                direct_rtt_2_ns / std.time.ns_per_us,
            },
        );
    } else if (std.mem.eql(u8, mode, "dialer")) {
        var ep = try net.Endpoint.initWithRuntime(rt, .{
            .identity = my_id,
            .require_hybrid_kex = true,
        });
        defer ep.deinit();

        try ep.attachRelay(relay_cfg, .{
            .remote = peer_id,
            .logical = logical,
            .role = .dialer,
            .ice = ice_cfg,
        });
        try ep.enrollPeer(peer_id, &.{.{ .address = logical }});

        const direct_rtts = try alloc.alloc(u64, sample_count);
        defer alloc.free(direct_rtts);
        const overlap_rtts = try alloc.alloc(u64, sample_count);
        defer alloc.free(overlap_rtts);
        const non_overlap_rtts = try alloc.alloc(u64, sample_count);
        defer alloc.free(non_overlap_rtts);
        var overlap_count: usize = 0;
        var non_overlap_count: usize = 0;
        var total_bulk_sent: u64 = 0;
        var seq: u32 = 1;
        var total_echoes: u64 = 0;
        var direct_rtt_1_ns: u64 = 0;
        var direct_rtt_2_ns: u64 = 0;

        const conn_opts = net.ConnectOptions{ .timeout_ms = timeout_ms };
        {
            var conn = try ep.connectWithOptions(peer_id, alpn, conn_opts);
            defer conn.close();
            var app = try conn.openStreamWithOptions(.{ .class = .control });
            defer app.close();

            // Phase 1: Relay baseline + 4 pre-ICE sequenced echoes.
            _ = try checkValidatedPath(io, &conn, .relay, 0, false, timeout_ms);
            for (0..4) |_| {
                _ = try dialerEchoOne(io, &app, seq, step_opts);
                seq += 1;
                total_echoes += 1;
            }

            // Phase 2: Initial ICE negotiation -> validated authenticated direct.
            {
                var sig1 = try conn.openStream();
                defer sig1.close();
                try conn.negotiateIce(&sig1, ice_opts);
            }
            direct_rtt_1_ns = try checkValidatedPath(io, &conn, .direct, 1, true, timeout_ms);

            // Phase 3: Direct sequenced echoes (measured RTTs).
            for (0..sample_count) |idx| {
                direct_rtts[idx] = try dialerEchoOne(io, &app, seq, step_opts);
                seq += 1;
                total_echoes += 1;
            }
            if ((conn.pathStatus() orelse return error.ConnectionClosed).active != .direct) return error.PathDrifted;

            // Phase 4: Coordinated networkChanged() fallback -> relay echoes -> fresh ICE -> direct echoes (same app stream!).
            {
                try writeDualFrame(&app, "NETC".*, seq, &.{}, step_opts);
                var rx_buf: [1024]u8 = undefined;
                const ack = try readDualFrame(&app, &rx_buf, step_opts);
                if (!std.mem.eql(u8, &ack.tag, "NACK") or ack.seq != seq) return error.UnexpectedTag;
                seq += 1;
            }
            ep.networkChanged();
            _ = try checkValidatedPath(io, &conn, .relay, 2, false, timeout_ms);
            for (0..4) |_| {
                _ = try dialerEchoOne(io, &app, seq, step_opts);
                seq += 1;
                total_echoes += 1;
            }
            {
                var sig2 = try conn.openStream();
                defer sig2.close();
                try conn.negotiateIce(&sig2, ice_opts);
            }
            direct_rtt_2_ns = try checkValidatedPath(io, &conn, .direct, 3, true, timeout_ms);
            for (0..4) |_| {
                _ = try dialerEchoOne(io, &app, seq, step_opts);
                seq += 1;
                total_echoes += 1;
            }

            // Phase 5: Primary + independent bulk connection with continuous bounded supply
            // guaranteeing active bulk overlap across all concurrent echo samples.
            {
                var bulk_len_payload: [4]u8 = undefined;
                std.mem.writeInt(u32, &bulk_len_payload, @intCast(bulk_bytes), .big);
                try writeDualFrame(&app, "BULK".*, seq, &bulk_len_payload, step_opts);
                var rx_buf: [1024]u8 = undefined;
                const back = try readDualFrame(&app, &rx_buf, step_opts);
                if (!std.mem.eql(u8, &back.tag, "BACK") or back.seq != seq) return error.UnexpectedTag;
                seq += 1;

                var bulk_conn = try ep.connectWithOptions(peer_id, alpn, conn_opts);
                defer bulk_conn.close();
                var bulk_tx = try bulk_conn.openStreamWithOptions(.{ .class = .bulk });
                defer bulk_tx.close();

                var echoes_done = std.atomic.Value(bool).init(false);
                var bytes_sent_atomic = std.atomic.Value(u64).init(0);
                var bulk_finished = std.atomic.Value(bool).init(false);
                var bulk_write_err: ?anyerror = null;
                var writer_fut = try io.concurrent(runDialerBulkWriterTask, .{
                    io,
                    &bulk_tx,
                    @as(u64, bulk_bytes),
                    step_opts,
                    &echoes_done,
                    &bytes_sent_atomic,
                    &bulk_finished,
                    &bulk_write_err,
                });
                defer {
                    echoes_done.store(true, .release);
                    writer_fut.cancel(io);
                }

                // Wait until bulk writer has actively pushed its first chunk before sampling.
                for (0..1000) |_| {
                    if (bytes_sent_atomic.load(.acquire) > 0 or bulk_finished.load(.acquire)) break;
                    try io.sleep(.fromMilliseconds(1), .awake);
                } else return error.BulkDidNotStart;

                for (0..sample_count) |_| {
                    const active_before = !bulk_finished.load(.acquire);
                    const rtt_us = try dialerEchoOne(io, &app, seq, step_opts);
                    const active_after = !bulk_finished.load(.acquire);
                    if (active_before and active_after) {
                        overlap_rtts[overlap_count] = rtt_us;
                        overlap_count += 1;
                    } else {
                        non_overlap_rtts[non_overlap_count] = rtt_us;
                        non_overlap_count += 1;
                    }
                    seq += 1;
                    total_echoes += 1;
                }
                echoes_done.store(true, .release);
                writer_fut.await(io);
                if (bulk_write_err) |e| return e;
                total_bulk_sent = bytes_sent_atomic.load(.acquire);
                if (total_bulk_sent < bulk_bytes) return error.BulkUnderflow;
                if (overlap_count == 0) return error.NoBulkEchoOverlap;

                // Strictly verify listener's 8-byte exact bulk length ACK + real EOF on `bulk_tx`.
                var bulk_ack: [8]u8 = undefined;
                try readExactWithTimeout(&bulk_tx, &bulk_ack, step_opts);
                if (std.mem.readInt(u64, &bulk_ack, .big) != total_bulk_sent) return error.BulkAckMismatch;
                var bulk_eof_buf: [16]u8 = undefined;
                const bulk_eof = try bulk_tx.readWithOptions(&bulk_eof_buf, step_opts);
                if (bulk_eof != 0) return error.UnexpectedTrailingData;

                const bst = bulk_conn.pathStatus() orelse return error.BulkPathLost;
                const pst = conn.pathStatus() orelse return error.ConnectionClosed;
                if (bst.active != .direct or pst.active != .direct or pst.switches != 3) return error.PathDrifted;
            }

            // Phase 6: Strict bidirectional EOF DONE/DACK + BYE confirmation before revocation.
            try writeDualFrame(&app, "DONE".*, seq, &.{}, step_opts);
            try app.finishWrite();

            var rx_buf: [1024]u8 = undefined;
            const dack = try readDualFrame(&app, &rx_buf, step_opts);
            if (!std.mem.eql(u8, &dack.tag, "DACK") or dack.seq != seq) return error.UnexpectedTag;
            var eof_buf: [16]u8 = undefined;
            const app_eof = try app.readWithOptions(&eof_buf, step_opts);
            if (app_eof != 0) return error.UnexpectedTrailingData;

            // Confirm to listener that dialer received `"DACK"` + exact EOF, then observe
            // listener's revocation closing the connection cleanly before revoking locally.
            var bye = try conn.openStream();
            defer bye.close();
            try bye.writeAllWithOptions("BYE!", step_opts);
            try bye.finishWrite();
            if (bye.readWithOptions(&eof_buf, .{ .timeout_ms = @min(timeout_ms, 5_000) })) |n| {
                if (n != 0) return error.UnexpectedTrailingData;
                return error.ExpectedPeerClose;
            } else |err| switch (err) {
                error.ConnectionClosed, error.ConnectionLost => {},
                else => return err,
            }

            try ep.revokePeer(peer_id);
            if (!conn.isClosed()) return error.RevokeDidNotClose;
            if (ep.connectWithOptions(peer_id, alpn, .{ .timeout_ms = 1_000 })) |c_val| {
                var c_bad = c_val;
                c_bad.close();
                return error.RevokedPeerConnected;
            } else |err| if (err != error.PeerRevoked) return err;
        }

        try verifyCleanBudgetAfterClose(io, &ep);
        var pkt: [2048]u8 = undefined;
        if (trap.receiveTimeout(io, &pkt, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(50) } })) |_| {
            return error.LogicalUdpLeak;
        } else |err| if (err != error.Timeout) return err;

        const dstats = computeLatencyStats(direct_rtts);
        const ostats = computeLatencyStats(overlap_rtts[0..overlap_count]);
        const nstats = computeLatencyStats(non_overlap_rtts[0..non_overlap_count]);
        std.debug.print(
            "4D2_DIALER_OK relay_family={s} ice_family={s} stun={} echoes={d} bulk_sent={d}B direct_rtt_us(n={d},p50/p95/p99/max={d}/{d}/{d}/{d},to=0) overlap_echo_rtt_us(n={d},p50/p95/p99/max={d}/{d}/{d}/{d},to=0) non_overlap_echo(n={d},max_us={d}) probe_rtt_us={d}/{d} switches=3 eof_verified=1 revoke_ok=1 leaks=0 logical_udp=0\n",
            .{
                familyName(relay_addr),
                familyName(bind_ip),
                stun_cfg != null,
                total_echoes,
                total_bulk_sent,
                dstats.count,
                dstats.p50_us,
                dstats.p95_us,
                dstats.p99_us,
                dstats.max_us,
                ostats.count,
                ostats.p50_us,
                ostats.p95_us,
                ostats.p99_us,
                ostats.max_us,
                nstats.count,
                nstats.max_us,
                direct_rtt_1_ns / std.time.ns_per_us,
                direct_rtt_2_ns / std.time.ns_per_us,
            },
        );
    } else {
        return error.UnknownMode;
    }
}

// ============================================================================
// Main Entrypoint
// ============================================================================

const Case = enum {
    loopback_stun,
    sim_srflx,
    stun_faults,
    stun_lifecycle,
    local_lan,
};

pub fn main(init: std.process.Init) !void {
    // Keep libjuice warnings off stdout in this standalone harness (Go `TestStandalone`
    // checks stdout strictly for `'!'` during intentional STUN fault injection).
    // The public SDK never mutates process-global libjuice log state.
    c.juice_set_log_level(c.JUICE_LOG_LEVEL_NONE);

    const io = init.io;
    const alloc = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    if (args.len >= 2 and std.mem.eql(u8, args[1], "--mode")) {
        try runDualHostCli(io, alloc, args);
        return;
    }

    if (args.len < 3) return error.MissingRelayArgs;
    const relay_port = try std.fmt.parseInt(u16, args[1], 10);
    const ca_file = args[2];
    const relay_cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(relay_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
    };

    const case_name = init.environ_map.get("OCTOII_4D_CASE") orelse "loopback_stun";
    const case = std.meta.stringToEnum(Case, case_name) orelse return error.UnknownCase;

    // Unauthorized logical-tuple trap: verifies ZERO UDP packets ever leak to the logical tuple.
    const trap = try (IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap.close(io);

    switch (case) {
        .loopback_stun => try runLoopbackStun(io, alloc, relay_cfg, trap.address),
        .sim_srflx => try runSimSrflx(io, alloc, relay_cfg, trap.address),
        .stun_faults => try runStunFaults(io, alloc, relay_cfg, trap.address),
        .stun_lifecycle => try runStunLifecycle(io, alloc, relay_cfg, trap.address),
        .local_lan => {
            const lan_ip = init.environ_map.get("OCTOII_4D_LAN_IP") orelse return error.MissingLanIp;
            const lan_pfx = init.environ_map.get("OCTOII_4D_LAN_PREFIX") orelse return error.MissingLanPrefix;
            try runLocalLan(io, alloc, relay_cfg, trap.address, lan_ip, lan_pfx);
        },
    }

    var pkt: [2048]u8 = undefined;
    if (trap.receiveTimeout(io, &pkt, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(50) } })) |_| {
        return error.LogicalUdpLeak;
    } else |err| if (err != error.Timeout) return err;

    try std.Io.File.stdout().writeStreamingAll(io, "!");
}
