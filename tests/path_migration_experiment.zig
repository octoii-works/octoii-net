const std = @import("std");
const internal_openssl = @import("internal_openssl");
const Identity = internal_openssl.Identity;
const openssl = internal_openssl.openssl;
const c = openssl.c;

const IpAddress = std.Io.net.IpAddress;

const Phase2TimeoutMs: i64 = 1500;
const HandshakeTimeoutMs: i64 = 3000;

const RouteMode = enum {
    /// Same logical addresses, direct in-memory DgramPair forwarding (baseline).
    baseline,
    /// Same logical addresses presented to OpenSSL, but outer UDP carrier socket is swapped.
    outer_carrier_swap,
    /// Client source address presented to server changes to `client_new`; replies to old addr DROPPED.
    client_addr_change_strict,
    /// Client source address presented to server changes to `client_new`; replies to old addr STILL DELIVERED (control).
    client_addr_change_permissive,
    /// Server source address presented to client changes to `server_new`; client sends to old addr STILL DELIVERED.
    server_addr_change_only,
    /// Post-handshake `SSL_set1_initial_peer_addr(client_ssl, server_new)` API probe.
    client_set_peer_addr_probe,
};

const ScenarioSpec = struct {
    name: []const u8,
    summary: []const u8,
    mode: RouteMode,
    client_old: IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 5001 } },
    client_new: IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 5001 } },
    server_old: IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 4443 } },
    server_new: IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 4443 } },
};

const DestStats = struct {
    to_old: usize = 0,
    to_new: usize = 0,
    to_other: usize = 0,
    dropped_stale: usize = 0,
    last_dest: ?IpAddress = null,
};

const ScenarioResult = struct {
    name: []const u8,
    stream_id_before: u64 = 0,
    stream_id_after: u64 = 0,
    phase1_ok: bool = false,
    c2s_phase2_ok: bool = false,
    s2c_phase2_ok: bool = false,
    c2s_phase2_bytes: usize = 0,
    s2c_phase2_bytes: usize = 0,
    srv_dest_phase1: DestStats = .{},
    srv_dest_phase2: DestStats = .{},
    cli_dest_phase2: DestStats = .{},
    set_peer_addr_rc: ?c_int = null,
    cli_close_seen: bool = false,
    cli_close_err: u64 = 0,
    srv_close_seen: bool = false,
    srv_close_err: u64 = 0,
    elapsed_ms: i64 = 0,
    timed_out: bool = false,
};

fn matchAlpn(_: ?*anyopaque, offered: []const u8) bool {
    return std.mem.eql(u8, offered, "octoii-mig-exp/v1");
}

fn ipEql(a: ?IpAddress, b: IpAddress) bool {
    const av = a orelse return false;
    return IpAddress.eql(&av, &b);
}

fn formatIp(addr: ?IpAddress, buf: []u8) []const u8 {
    const a = addr orelse return "none";
    var w: std.Io.Writer = .fixed(buf);
    a.format(&w) catch return "fmt-err";
    return w.buffered();
}

const UdpCarrier = struct {
    client_sock: std.Io.net.Socket,
    server_sock: std.Io.net.Socket,

    fn init(io: std.Io) !UdpCarrier {
        const c_sock = try (IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer c_sock.close(io);
        const s_sock = try (IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
        return .{ .client_sock = c_sock, .server_sock = s_sock };
    }

    fn deinit(self: *UdpCarrier, io: std.Io) void {
        self.client_sock.close(io);
        self.server_sock.close(io);
    }

    /// Bounce one datagram over real OS UDP loopback from `client_sock` to `server_sock`.
    fn relayClientToServer(self: *const UdpCarrier, io: std.Io, data: []const u8, out_buf: []u8) ![]const u8 {
        try self.client_sock.send(io, &self.server_sock.address, data);
        const msg = try self.server_sock.receiveTimeout(io, out_buf, .{
            .duration = .{ .clock = .awake, .raw = .fromMilliseconds(200) },
        });
        return msg.data;
    }

    /// Bounce one datagram over real OS UDP loopback from `server_sock` to `client_sock`.
    fn relayServerToClient(self: *const UdpCarrier, io: std.Io, data: []const u8, out_buf: []u8) ![]const u8 {
        try self.server_sock.send(io, &self.client_sock.address, data);
        const msg = try self.client_sock.receiveTimeout(io, out_buf, .{
            .duration = .{ .clock = .awake, .raw = .fromMilliseconds(200) },
        });
        return msg.data;
    }
};

fn runScenario(io: std.Io, spec: ScenarioSpec, seed_salt: u8) !ScenarioResult {
    var result = ScenarioResult{ .name = spec.name };

    const server_id = try Identity.fromSeed(@splat(0x40 +% seed_salt));
    const client_id = try Identity.fromSeed(@splat(0x80 +% seed_salt));

    var server_bundle = try openssl.createSelfSignedCert(server_id, .{});
    defer server_bundle.deinit();
    var client_bundle = try openssl.createSelfSignedCert(client_id, .{});
    defer client_bundle.deinit();

    const alpn_policy = openssl.AlpnPolicy{ .match_fn = matchAlpn };
    var client_verify = openssl.VerifyState{
        .role = .client,
        .expected_peer_id = server_id.peerId(),
    };

    const server_ctx = try openssl.createServerCtx(&server_bundle, &alpn_policy, .{});
    defer c.SSL_CTX_free(server_ctx);
    const client_ctx = try openssl.createClientCtx(&client_bundle, &client_verify, .{});
    defer c.SSL_CTX_free(client_ctx);

    var server_pair = try openssl.DgramPair.init(128 * 1024);
    defer server_pair.deinit();
    var client_pair = try openssl.DgramPair.init(128 * 1024);
    defer client_pair.deinit();

    const listener = c.SSL_new_listener(server_ctx, 0) orelse return error.OpenSslError;
    defer c.SSL_free(listener);
    server_pair.attachToSsl(listener);
    if (c.SSL_set_blocking_mode(listener, 0) != 1) return error.OpenSslError;
    if (c.SSL_listen(listener) != 1) return error.OpenSslError;

    const client_ssl = c.SSL_new(client_ctx) orelse return error.OpenSslError;
    defer c.SSL_free(client_ssl);
    client_pair.attachToSsl(client_ssl);
    if (c.SSL_set_blocking_mode(client_ssl, 0) != 1) return error.OpenSslError;
    if (c.SSL_set_default_stream_mode(client_ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) return error.OpenSslError;
    try openssl.setClientAlpn(client_ssl, "octoii-mig-exp/v1");

    const init_peer_bio = try openssl.ipAddressToBioAddr(spec.server_old);
    defer c.BIO_ADDR_free(init_peer_bio);
    if (c.SSL_set1_initial_peer_addr(client_ssl, init_peer_bio) != 1) return error.OpenSslError;

    var carrier1: ?UdpCarrier = if (spec.mode == .outer_carrier_swap) try UdpCarrier.init(io) else null;
    defer if (carrier1) |*u| u.deinit(io);
    var carrier2: ?UdpCarrier = null;
    defer if (carrier2) |*u| u.deinit(io);

    // ---- Step 1: Complete real QUIC v1 + TLS 1.3 mutual-Ed25519 handshake on initial path ----
    var server_conn: ?*c.SSL = null;
    defer if (server_conn) |sc| c.SSL_free(sc);
    var client_connected = false;
    var server_handshook = false;

    const hs_deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + HandshakeTimeoutMs * std.time.ns_per_ms;
    var pkt_buf: [2048]u8 = undefined;
    var udp_buf: [2048]u8 = undefined;

    while (!client_connected or !server_handshook) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= hs_deadline_ns) return error.HandshakeTimeout;
        var moved = false;
        if (!client_connected) {
            const rc = c.SSL_connect(client_ssl);
            if (rc == 1) {
                client_connected = true;
                moved = true;
            } else {
                const err_code = c.SSL_get_error(client_ssl, rc);
                if (err_code != c.SSL_ERROR_WANT_READ and err_code != c.SSL_ERROR_WANT_WRITE) return error.HandshakeFailed;
            }
        } else {
            _ = c.SSL_handle_events(client_ssl);
        }

        while (client_pair.drainDatagram(&pkt_buf)) |pkt| {
            moved = true;
            const delivered = if (carrier1) |*u|
                try u.relayClientToServer(io, pkt_buf[0..pkt.len], &udp_buf)
            else
                pkt_buf[0..pkt.len];
            _ = try server_pair.injectDatagram(delivered, spec.client_old);
        }

        _ = c.SSL_handle_events(listener);
        if (server_conn == null) {
            if (c.SSL_accept_connection(listener, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |accepted| {
                server_conn = accepted;
                _ = c.SSL_set_blocking_mode(accepted, 0);
                _ = c.SSL_set_default_stream_mode(accepted, c.SSL_DEFAULT_STREAM_MODE_NONE);
                moved = true;
            }
        }
        if (server_conn) |sc| {
            if (!server_handshook) {
                const rc = c.SSL_accept(sc);
                if (rc == 1) {
                    server_handshook = true;
                    moved = true;
                } else {
                    const err_code = c.SSL_get_error(sc, rc);
                    if (err_code != c.SSL_ERROR_WANT_READ and err_code != c.SSL_ERROR_WANT_WRITE) return error.ServerHandshakeFailed;
                }
            } else {
                _ = c.SSL_handle_events(sc);
            }
        }

        while (server_pair.drainDatagram(&pkt_buf)) |pkt| {
            moved = true;
            const delivered = if (carrier1) |*u|
                try u.relayServerToClient(io, pkt_buf[0..pkt.len], &udp_buf)
            else
                pkt_buf[0..pkt.len];
            _ = try client_pair.injectDatagram(delivered, spec.server_old);
        }

        if (!moved) try io.sleep(.fromMilliseconds(1), .awake);
    }

    const sc = server_conn.?;

    // ---- Step 2: Open ONE bidirectional QUIC stream and complete Phase-1 echo ----
    const c_stream = c.SSL_new_stream(client_ssl, c.SSL_STREAM_FLAG_NO_BLOCK) orelse return error.OpenStreamFailed;
    defer c.SSL_free(c_stream);
    result.stream_id_before = c.SSL_get_stream_id(c_stream);

    var s_stream: ?*c.SSL = null;
    defer if (s_stream) |ss| c.SSL_free(ss);

    const p1_c2s = "phase1:client->server";
    const p1_s2c = "phase1:server->client";
    var p1_c2s_written: usize = 0;
    var p1_s2c_written: usize = 0;
    var p1_srv_rx: [64]u8 = undefined;
    var p1_srv_rx_len: usize = 0;
    var p1_cli_rx: [64]u8 = undefined;
    var p1_cli_rx_len: usize = 0;

    const p1_deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + HandshakeTimeoutMs * std.time.ns_per_ms;
    while (p1_srv_rx_len < p1_c2s.len or p1_cli_rx_len < p1_s2c.len) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= p1_deadline_ns) return error.Phase1Timeout;
        var moved = false;

        if (p1_c2s_written < p1_c2s.len) {
            var w: usize = 0;
            if (c.SSL_write_ex(c_stream, p1_c2s.ptr + p1_c2s_written, p1_c2s.len - p1_c2s_written, &w) == 1 and w > 0) {
                p1_c2s_written += w;
                moved = true;
            }
        }
        _ = c.SSL_handle_events(client_ssl);

        while (client_pair.drainDatagram(&pkt_buf)) |pkt| {
            moved = true;
            const delivered = if (carrier1) |*u|
                try u.relayClientToServer(io, pkt_buf[0..pkt.len], &udp_buf)
            else
                pkt_buf[0..pkt.len];
            _ = try server_pair.injectDatagram(delivered, spec.client_old);
        }

        _ = c.SSL_handle_events(listener);
        _ = c.SSL_handle_events(sc);
        if (s_stream == null) {
            if (c.SSL_accept_stream(sc, c.SSL_ACCEPT_STREAM_NO_BLOCK)) |accepted_s| {
                s_stream = accepted_s;
                moved = true;
            }
        }
        if (s_stream) |ss| {
            if (p1_srv_rx_len < p1_c2s.len) {
                var r: usize = 0;
                if (c.SSL_read_ex(ss, p1_srv_rx[p1_srv_rx_len..].ptr, p1_c2s.len - p1_srv_rx_len, &r) == 1 and r > 0) {
                    p1_srv_rx_len += r;
                    moved = true;
                }
            }
            if (p1_srv_rx_len == p1_c2s.len and p1_s2c_written < p1_s2c.len) {
                var w: usize = 0;
                if (c.SSL_write_ex(ss, p1_s2c.ptr + p1_s2c_written, p1_s2c.len - p1_s2c_written, &w) == 1 and w > 0) {
                    p1_s2c_written += w;
                    moved = true;
                }
            }
        }
        _ = c.SSL_handle_events(sc);

        while (server_pair.drainDatagram(&pkt_buf)) |pkt| {
            moved = true;
            recordDest(&result.srv_dest_phase1, pkt.dest, spec.client_old, spec.client_new);
            const delivered = if (carrier1) |*u|
                try u.relayServerToClient(io, pkt_buf[0..pkt.len], &udp_buf)
            else
                pkt_buf[0..pkt.len];
            _ = try client_pair.injectDatagram(delivered, spec.server_old);
        }

        _ = c.SSL_handle_events(client_ssl);
        if (p1_cli_rx_len < p1_s2c.len) {
            var r: usize = 0;
            if (c.SSL_read_ex(c_stream, p1_cli_rx[p1_cli_rx_len..].ptr, p1_s2c.len - p1_cli_rx_len, &r) == 1 and r > 0) {
                p1_cli_rx_len += r;
                moved = true;
            }
        }

        if (!moved) try io.sleep(.fromMilliseconds(1), .awake);
    }

    result.phase1_ok = std.mem.eql(u8, p1_srv_rx[0..p1_srv_rx_len], p1_c2s) and
        std.mem.eql(u8, p1_cli_rx[0..p1_cli_rx_len], p1_s2c);

    // Drain any residual ACKs from Phase 1 before switching paths so Phase-2 metrics are clean.
    for (0..10) |_| {
        _ = c.SSL_handle_events(client_ssl);
        while (client_pair.drainDatagram(&pkt_buf)) |pkt| {
            const delivered = if (carrier1) |*u|
                try u.relayClientToServer(io, pkt_buf[0..pkt.len], &udp_buf)
            else
                pkt_buf[0..pkt.len];
            _ = try server_pair.injectDatagram(delivered, spec.client_old);
        }
        _ = c.SSL_handle_events(listener);
        _ = c.SSL_handle_events(sc);
        while (server_pair.drainDatagram(&pkt_buf)) |pkt| {
            const delivered = if (carrier1) |*u|
                try u.relayServerToClient(io, pkt_buf[0..pkt.len], &udp_buf)
            else
                pkt_buf[0..pkt.len];
            _ = try client_pair.injectDatagram(delivered, spec.server_old);
        }
    }

    // ---- Step 3: Trigger the scenario's path / carrier / address mutation ----
    if (spec.mode == .outer_carrier_swap) {
        // Tear down UDP carrier 1 completely and open an independent UDP carrier 2.
        if (carrier1) |*u| u.deinit(io);
        carrier1 = null;
        carrier2 = try UdpCarrier.init(io);
    } else if (spec.mode == .client_set_peer_addr_probe) {
        const new_peer_bio = try openssl.ipAddressToBioAddr(spec.server_new);
        defer c.BIO_ADDR_free(new_peer_bio);
        result.set_peer_addr_rc = c.SSL_set1_initial_peer_addr(client_ssl, new_peer_bio);
        openssl.drainOpenSslErrors();
    }

    // ---- Step 4: Phase-2 bidirectional transfer on the SAME stream with strict finite timeout ----
    const ss = s_stream.?;
    const p2_c2s = "phase2:client->server-after-switch";
    const p2_s2c = "phase2:server->client-after-switch";
    var p2_c2s_written: usize = 0;
    var p2_s2c_written: usize = 0;
    var p2_srv_rx: [64]u8 = undefined;
    var p2_srv_rx_len: usize = 0;
    var p2_cli_rx: [64]u8 = undefined;
    var p2_cli_rx_len: usize = 0;

    const p2_start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    const p2_deadline_ns = p2_start_ns + Phase2TimeoutMs * std.time.ns_per_ms;

    // For server_addr_change_only, queue server->client bytes immediately too so we test
    // whether client accepts server packets arriving from `server_new`.
    const eager_server_send = (spec.mode == .server_addr_change_only or spec.mode == .client_set_peer_addr_probe);

    while (p2_srv_rx_len < p2_c2s.len or p2_cli_rx_len < p2_s2c.len) {
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        if (now_ns >= p2_deadline_ns) {
            result.timed_out = true;
            break;
        }
        var moved = false;

        if (p2_c2s_written < p2_c2s.len) {
            var w: usize = 0;
            if (c.SSL_write_ex(c_stream, p2_c2s.ptr + p2_c2s_written, p2_c2s.len - p2_c2s_written, &w) == 1 and w > 0) {
                p2_c2s_written += w;
                moved = true;
            }
        }
        _ = c.SSL_handle_events(client_ssl);

        // Pump client -> server according to scenario routing policy.
        while (client_pair.drainDatagram(&pkt_buf)) |pkt| {
            moved = true;
            recordDest(&result.cli_dest_phase2, pkt.dest, spec.server_old, spec.server_new);

            const inject_from = switch (spec.mode) {
                .baseline, .outer_carrier_swap, .server_addr_change_only, .client_set_peer_addr_probe => spec.client_old,
                .client_addr_change_strict, .client_addr_change_permissive => spec.client_new,
            };

            const delivered = if (carrier2) |*u|
                try u.relayClientToServer(io, pkt_buf[0..pkt.len], &udp_buf)
            else
                pkt_buf[0..pkt.len];
            _ = try server_pair.injectDatagram(delivered, inject_from);
        }

        _ = c.SSL_handle_events(listener);
        _ = c.SSL_handle_events(sc);

        if (p2_srv_rx_len < p2_c2s.len) {
            var r: usize = 0;
            if (c.SSL_read_ex(ss, p2_srv_rx[p2_srv_rx_len..].ptr, p2_c2s.len - p2_srv_rx_len, &r) == 1 and r > 0) {
                p2_srv_rx_len += r;
                moved = true;
            }
        }
        if ((eager_server_send or p2_srv_rx_len == p2_c2s.len) and p2_s2c_written < p2_s2c.len) {
            var w: usize = 0;
            if (c.SSL_write_ex(ss, p2_s2c.ptr + p2_s2c_written, p2_s2c.len - p2_s2c_written, &w) == 1 and w > 0) {
                p2_s2c_written += w;
                moved = true;
            }
        }
        _ = c.SSL_handle_events(sc);

        // Pump server -> client according to scenario routing policy.
        while (server_pair.drainDatagram(&pkt_buf)) |pkt| {
            moved = true;
            recordDest(&result.srv_dest_phase2, pkt.dest, spec.client_old, spec.client_new);

            if (spec.mode == .client_addr_change_strict) {
                // STRICT: Old client NAT mapping is dead; only packets addressed to `client_new` reach client!
                if (!ipEql(pkt.dest, spec.client_new)) {
                    result.srv_dest_phase2.dropped_stale += 1;
                    continue;
                }
            }

            const inject_from = switch (spec.mode) {
                .server_addr_change_only, .client_set_peer_addr_probe => spec.server_new,
                else => spec.server_old,
            };

            const delivered = if (carrier2) |*u|
                try u.relayServerToClient(io, pkt_buf[0..pkt.len], &udp_buf)
            else
                pkt_buf[0..pkt.len];
            _ = try client_pair.injectDatagram(delivered, inject_from);
        }

        _ = c.SSL_handle_events(client_ssl);
        if (p2_cli_rx_len < p2_s2c.len) {
            var r: usize = 0;
            if (c.SSL_read_ex(c_stream, p2_cli_rx[p2_cli_rx_len..].ptr, p2_s2c.len - p2_cli_rx_len, &r) == 1 and r > 0) {
                p2_cli_rx_len += r;
                moved = true;
            }
        }

        // Check if either endpoint closed the QUIC connection.
        var cinfo: c.SSL_CONN_CLOSE_INFO = std.mem.zeroes(c.SSL_CONN_CLOSE_INFO);
        if (c.SSL_get_conn_close_info(client_ssl, &cinfo, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1) {
            result.cli_close_seen = true;
            result.cli_close_err = cinfo.error_code;
            break;
        }
        var sinfo: c.SSL_CONN_CLOSE_INFO = std.mem.zeroes(c.SSL_CONN_CLOSE_INFO);
        if (c.SSL_get_conn_close_info(sc, &sinfo, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1) {
            result.srv_close_seen = true;
            result.srv_close_err = sinfo.error_code;
            break;
        }

        if (!moved) try io.sleep(.fromMilliseconds(2), .awake);
    }

    const end_ns = std.Io.Clock.awake.now(io).nanoseconds;
    result.elapsed_ms = @intCast(@divTrunc(end_ns - p2_start_ns, std.time.ns_per_ms));
    result.stream_id_after = c.SSL_get_stream_id(c_stream);
    result.c2s_phase2_bytes = p2_srv_rx_len;
    result.s2c_phase2_bytes = p2_cli_rx_len;
    result.c2s_phase2_ok = p2_srv_rx_len == p2_c2s.len and std.mem.eql(u8, p2_srv_rx[0..p2_srv_rx_len], p2_c2s);
    result.s2c_phase2_ok = p2_cli_rx_len == p2_s2c.len and std.mem.eql(u8, p2_cli_rx[0..p2_cli_rx_len], p2_s2c);

    return result;
}

fn recordDest(stats: *DestStats, dest: ?IpAddress, old_addr: IpAddress, new_addr: IpAddress) void {
    stats.last_dest = dest;
    if (ipEql(dest, old_addr)) {
        stats.to_old += 1;
    } else if (ipEql(dest, new_addr)) {
        stats.to_new += 1;
    } else {
        stats.to_other += 1;
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var stdout_buf: [4096]u8 = undefined;
    var stdout_writer_state: std.Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const out = &stdout_writer_state.interface;

    const scenarios = [_]ScenarioSpec{
        .{
            .name = "S1_control_baseline",
            .summary = "Control: unchanged logical peer addresses (127.0.0.1:5001 <-> 127.0.0.1:4443)",
            .mode = .baseline,
        },
        .{
            .name = "S2_outer_carrier_swap_same_logical_addr",
            .summary = "Outer carrier swap: close UDP socket pair 1 -> open UDP socket pair 2, SAME logical BIO_ADDR (NOT QUIC migration)",
            .mode = .outer_carrier_swap,
        },
        .{
            .name = "S3_client_port_rebind_strict",
            .summary = "True peer addr change (client port NAT rebind 5001->6002), strict filter DROPS replies to stale 5001",
            .mode = .client_addr_change_strict,
            .client_old = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 5001 } },
            .client_new = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 6002 } },
        },
        .{
            .name = "S4_client_ip_and_port_change_strict",
            .summary = "True peer addr change (client IP+port 127.0.0.1:5001->127.0.0.2:7003), strict filter DROPS replies to stale addr",
            .mode = .client_addr_change_strict,
            .client_old = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 5001 } },
            .client_new = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 7003 } },
        },
        .{
            .name = "S5_client_ip_and_port_change_permissive_control",
            .summary = "Diagnostic control for S4: client src becomes 127.0.0.2:7003, but replies to stale 127.0.0.1:5001 are STILL delivered",
            .mode = .client_addr_change_permissive,
            .client_old = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 5001 } },
            .client_new = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 7003 } },
        },
        .{
            .name = "S6_server_addr_change_and_client_api_probe",
            .summary = "Server src changes 127.0.0.1:4443->127.0.0.2:4444 + post-handshake SSL_set1_initial_peer_addr() probe",
            .mode = .client_set_peer_addr_probe,
            .server_old = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 4443 } },
            .server_new = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 4444 } },
        },
    };

    try out.print("=== Zero-Fork OpenSSL QUIC DgramPair Path Migration Experiment ===\n", .{});
    try out.print("OpenSSL version: {s}\n", .{std.mem.sliceTo(c.OpenSSL_version(c.OPENSSL_VERSION), 0)});
    try out.print("Phase-2 timeout: {d} ms\n\n", .{Phase2TimeoutMs});

    var s1_ok = false;
    var s2_ok = false;

    for (scenarios, 0..) |spec, idx| {
        const res = try runScenario(io, spec, @intCast(idx + 1));
        if (idx == 0) s1_ok = res.phase1_ok and res.c2s_phase2_ok and res.s2c_phase2_ok;
        if (idx == 1) s2_ok = res.phase1_ok and res.c2s_phase2_ok and res.s2c_phase2_ok;

        var srv_last_buf: [64]u8 = undefined;
        var cli_last_buf: [64]u8 = undefined;
        const srv_last = formatIp(res.srv_dest_phase2.last_dest, &srv_last_buf);
        const cli_last = formatIp(res.cli_dest_phase2.last_dest, &cli_last_buf);

        try out.print("[{s}]\n", .{res.name});
        try out.print("  desc                : {s}\n", .{spec.summary});
        try out.print("  stream_id           : before={d} after={d}\n", .{ res.stream_id_before, res.stream_id_after });
        try out.print("  phase1_ok           : {}\n", .{res.phase1_ok});
        try out.print("  phase2_bidi_ok      : c2s={} ({d}B), s2c={} ({d}B), timed_out={}, elapsed={d}ms\n", .{
            res.c2s_phase2_ok,
            res.c2s_phase2_bytes,
            res.s2c_phase2_ok,
            res.s2c_phase2_bytes,
            res.timed_out,
            res.elapsed_ms,
        });
        try out.print("  srv_reply_dest_p1   : old={d} new={d} other={d}\n", .{
            res.srv_dest_phase1.to_old,
            res.srv_dest_phase1.to_new,
            res.srv_dest_phase1.to_other,
        });
        try out.print("  srv_reply_dest_p2   : old={d} new={d} other={d} dropped_stale={d} last={s}\n", .{
            res.srv_dest_phase2.to_old,
            res.srv_dest_phase2.to_new,
            res.srv_dest_phase2.to_other,
            res.srv_dest_phase2.dropped_stale,
            srv_last,
        });
        try out.print("  cli_send_dest_p2    : old={d} new={d} other={d} last={s}\n", .{
            res.cli_dest_phase2.to_old,
            res.cli_dest_phase2.to_new,
            res.cli_dest_phase2.to_other,
            cli_last,
        });
        if (res.set_peer_addr_rc) |rc| {
            try out.print("  post_hs_set_peer_rc : {d} (1=ok, 0=rejected)\n", .{rc});
        }
        try out.print("  conn_close          : cli_closed={} (err=0x{x}), srv_closed={} (err=0x{x})\n\n", .{
            res.cli_close_seen,
            res.cli_close_err,
            res.srv_close_seen,
            res.srv_close_err,
        });
    }

    try out.flush();

    // Baseline (S1) and outer-carrier swap under same logical address (S2) must work;
    // S3-S6 are empirical probes whose positive OR negative results are reported above.
    if (!s1_ok or !s2_ok) return error.ControlScenarioFailed;
}
