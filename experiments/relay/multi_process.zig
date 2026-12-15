// True multi-process shared-device-identity E2E peer binary for Stage 5F Batch 1.
// Spawned as separate OS processes by `experiments/relay/multiprocess_test.go`
// alongside a real standalone `octoii-relay` binary on loopback with ephemeral seeds.
// Never logs private key material.
const std = @import("std");
const net = @import("octoii_net");
const Address = std.Io.net.IpAddress;

const io_timeout = net.IoOptions{ .timeout_ms = 4000 };

fn seedFromByte(b: u8) !net.Identity {
    return net.Identity.fromSeed(@splat(b));
}

fn parseSeedByte(s: []const u8) !u8 {
    return std.fmt.parseInt(u8, s, 0);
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

fn printStdout(io: std.Io, comptime fmt: []const u8, args: anytype) !void {
    var buf: [512]u8 = undefined;
    const s = try std.fmt.bufPrint(&buf, fmt, args);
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

fn readLineFromStream(stream: *net.Stream, buf: []u8) !?[]const u8 {
    return readLineFromStreamWithTimeout(stream, buf, io_timeout);
}

fn readLineFromStreamWithTimeout(stream: *net.Stream, buf: []u8, opt: net.IoOptions) !?[]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        var one: [1]u8 = undefined;
        const n = try stream.readWithOptions(&one, opt);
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

const AllowList = struct {
    peers: [2]net.PeerId,
    count: usize,

    fn admit(ctx: ?*anyopaque, peer: net.PeerId, _: []const u8) net.AdmissionDecision {
        const self: *const AllowList = @ptrCast(@alignCast(ctx.?));
        for (self.peers[0..self.count]) |p| {
            if (p.eql(peer)) return .admit;
        }
        return .deny;
    }
};

fn handleEchoConn(io: std.Io, conn_in: net.Connection, report_direct: bool, enable_ice: bool) void {
    var conn = conn_in;
    defer conn.close();

    var last_tag: [64]u8 = undefined;
    var last_tag_len: usize = 0;

    var st = conn.acceptStreamWithOptions(.{ .timeout_ms = 4000 }) catch |err| {
        if (report_direct and last_tag_len > 0) {
            printStdout(io, "CONN_END {s} {s}\n", .{ last_tag[0..last_tag_len], @errorName(err) }) catch {};
        }
        return;
    };
    defer st.close();

    // When ICE is enabled, accept any subsequent control streams concurrently on this
    // same connection and run `conn.negotiateIce` without interrupting the original echo stream.
    var stop_ice = std.atomic.Value(bool).init(false);
    var ice_grp: std.Io.Group = .init;
    if (enable_ice) {
        ice_grp.concurrent(io, struct {
            fn run(c: *net.Connection, stop: *std.atomic.Value(bool)) void {
                while (!stop.load(.acquire)) {
                    var ctrl = c.acceptStreamWithOptions(.{ .timeout_ms = 50 }) catch |err| switch (err) {
                        error.DeadlineExceeded => {
                            if (c.isClosed()) break;
                            continue;
                        },
                        else => break,
                    };
                    defer ctrl.close();
                    c.negotiateIce(&ctrl, .{ .timeout_ms = 5000 }) catch {};
                }
            }
        }.run, .{ &conn, &stop_ice }) catch {};
    }
    defer {
        stop_ice.store(true, .release);
        ice_grp.cancel(io);
    }

    var line_buf: [512]u8 = undefined;
    var stream_err: ?anyerror = null;
    while (true) {
        const maybe_line = readLineIdleSafe(&conn, &st, &line_buf) catch |err| {
            stream_err = err;
            break;
        };
        const line = maybe_line orelse break;
        if (std.mem.startsWith(u8, line, "TAG:")) {
            const rest = line[4..];
            const take = @min(rest.len, last_tag.len);
            @memcpy(last_tag[0..take], rest[0..take]);
            last_tag_len = take;
            st.writeAllWithOptions("TAG_OK\n", io_timeout) catch |err| {
                stream_err = err;
                break;
            };
        } else if (std.mem.eql(u8, line, "PATH")) {
            var pbuf: [128]u8 = undefined;
            const resp = if (conn.pathStatus()) |ps|
                std.fmt.bufPrint(&pbuf, "SRV_PATH {s} {s} {d}\n", .{ @tagName(ps.active), @tagName(ps.reason), ps.switches }) catch break
            else
                "SRV_PATH none none 0\n";
            st.writeAllWithOptions(resp, io_timeout) catch |err| {
                stream_err = err;
                break;
            };
        } else if (std.mem.eql(u8, line, "BARRIER")) {
            // Application-level half-close barrier: wait for client's stream FIN (EOF)
            // FIRST so all client bytes are guaranteed drained before sending "BYE\n"
            // and letting the client call Connection.close().
            if (readLineFromStream(&st, &line_buf) catch |err| {
                stream_err = err;
                break;
            }) |_| {
                stream_err = error.UnexpectedTrailingData;
                break;
            }
            st.writeAllWithOptions("BYE\n", io_timeout) catch |err| {
                stream_err = err;
                break;
            };
            st.finishWrite() catch {};
            break;
        } else if (std.mem.startsWith(u8, line, "NOBARRIER:")) {
            // Deliberately do not reply; drain until EOF or early close.
            continue;
        } else {
            var resp_buf: [528]u8 = undefined;
            const resp = std.fmt.bufPrint(&resp_buf, "ECHO:{s}\n", .{line}) catch break;
            st.writeAllWithOptions(resp, io_timeout) catch |err| {
                stream_err = err;
                break;
            };
        }
    }
    if (report_direct and last_tag_len > 0) {
        if (stream_err) |err| {
            printStdout(io, "STREAM_END {s} {s}\n", .{ last_tag[0..last_tag_len], @errorName(err) }) catch {};
        } else {
            printStdout(io, "STREAM_END {s} EOF\n", .{last_tag[0..last_tag_len]}) catch {};
        }
    }
    // Keep connection open until peer reads BYE + FIN and closes, so rapid CONNECTION_CLOSE
    // from `defer conn.close()` never races ahead of the application half-close barrier.
    while (true) {
        var extra = conn.acceptStreamWithOptions(.{ .timeout_ms = 200 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (conn.isClosed()) break;
                continue;
            },
            error.ConnectionClosed, error.ConnectionLost, error.EndpointClosed, error.PeerRevoked => {
                if (report_direct and last_tag_len > 0) {
                    printStdout(io, "CONN_END {s} {s}\n", .{ last_tag[0..last_tag_len], @errorName(err) }) catch {};
                }
                break;
            },
            else => break,
        };
        extra.close();
    }
}

fn acceptLoop(io: std.Io, ep: *net.Endpoint, alpn: []const u8, report_direct: bool, enable_ice: bool) void {
    var workers: std.Io.Group = .init;
    defer workers.cancel(io);
    while (true) {
        const conn = ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 100 }) catch |err| switch (err) {
            error.DeadlineExceeded => continue,
            error.EndpointClosed, error.ProtocolNotRegistered, error.Canceled => break,
            else => break,
        };
        workers.concurrent(io, handleEchoConn, .{ io, conn, report_direct, enable_ice }) catch {
            var c = conn;
            c.close();
        };
    }
}

fn runDirectServer(io: std.Io, args: []const [:0]const u8) !void {
    const srv_id = try seedFromByte(try parseSeedByte(args[2]));
    const alpn = args[3];
    const dev_id = (try seedFromByte(try parseSeedByte(args[4]))).peerId();

    var allow = AllowList{ .peers = .{ dev_id, .{ .bytes = @splat(0) } }, .count = 1 };
    var ep = try net.Endpoint.init(.{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 16, .max_connections = 16, .max_connections_per_peer = 16 },
    });
    defer ep.deinit();

    try ep.registerProtocol(alpn, .{ .admission_fn = AllowList.admit, .admission_ctx = &allow });
    const port = ep.listenAddress().?.getPort();
    try printStdout(io, "READY {d}\n", .{port});

    var g: std.Io.Group = .init;
    try g.concurrent(io, acceptLoop, .{ io, &ep, alpn, true, false });

    var cmd_buf: [256]u8 = undefined;
    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.eql(u8, line, "QUIT")) break;
    }

    ep.shutdown();
    g.cancel(io);
    const snap = ep.budgetSnapshot();
    try printStdout(io, "BUDGET conns={d} streams={d} queued={d} hs={d}\n", .{
        snap.active_connections,
        snap.active_streams,
        snap.queued_bytes,
        snap.active_handshakes,
    });
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_handshakes != 0) {
        return error.BudgetLeak;
    }
}

fn runDirectClient(io: std.Io, args: []const [:0]const u8) !void {
    const cli_id = try seedFromByte(try parseSeedByte(args[2]));
    const srv_id = (try seedFromByte(try parseSeedByte(args[3]))).peerId();
    const srv_port = try std.fmt.parseInt(u16, args[4], 10);
    const alpn = args[5];
    const tag = args[6];

    var ep = try net.Endpoint.init(.{
        .identity = cli_id,
        .limits = .{ .max_workers = 8 },
    });
    defer ep.deinit();

    try ep.enrollPeer(srv_id, &.{.{ .address = .{ .ip4 = .loopback(srv_port) } }});
    var conn = try ep.connectWithOptions(srv_id, alpn, .{ .timeout_ms = 4000 });
    var conn_open = true;
    defer if (conn_open) conn.close();

    var stream = try conn.openStream();
    var stream_open = true;
    defer if (stream_open) stream.close();

    var buf: [512]u8 = undefined;
    const tag_msg = try std.fmt.bufPrint(&buf, "TAG:{s}\n", .{tag});
    try stream.writeAllWithOptions(tag_msg, io_timeout);
    const tag_reply = (try readLineFromStream(&stream, &buf)) orelse return error.UnexpectedEof;
    if (!std.mem.eql(u8, tag_reply, "TAG_OK")) return error.BadReply;

    try printStdout(io, "CONNECTED\n", .{});

    var cmd_buf: [256]u8 = undefined;
    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.startsWith(u8, line, "ECHO ")) {
            const payload = line[5..];
            var req_buf: [512]u8 = undefined;
            const req = try std.fmt.bufPrint(&req_buf, "{s}:{s}\n", .{ tag, payload });
            try stream.writeAllWithOptions(req, io_timeout);
            const reply = (try readLineFromStream(&stream, &buf)) orelse return error.UnexpectedEof;
            var exp_buf: [528]u8 = undefined;
            const expected = try std.fmt.bufPrint(&exp_buf, "ECHO:{s}:{s}", .{ tag, payload });
            if (!std.mem.eql(u8, reply, expected)) return error.CrossTalk;
            try printStdout(io, "ECHO_OK {s}\n", .{payload});
        } else if (std.mem.eql(u8, line, "CLOSE_BARRIER")) {
            try stream.writeAllWithOptions("BARRIER\n", io_timeout);
            try stream.finishWrite();
            const reply = (try readLineFromStream(&stream, &buf)) orelse return error.UnexpectedEof;
            if (!std.mem.eql(u8, reply, "BYE")) return error.BadReply;
            if ((try readLineFromStream(&stream, &buf)) != null) return error.UnexpectedTrailingData;
            stream.close();
            stream_open = false;
            conn.close();
            conn_open = false;
            try printStdout(io, "CLOSED\n", .{});
            break;
        } else if (std.mem.eql(u8, line, "CLOSE_NOBARRIER")) {
            var msg_buf: [128]u8 = undefined;
            const msg = try std.fmt.bufPrint(&msg_buf, "NOBARRIER:{s}\n", .{tag});
            try stream.writeAllWithOptions(msg, io_timeout);
            try stream.finishWrite();
            // Immediately close connection without waiting for server EOF/barrier.
            stream.close();
            stream_open = false;
            conn.close();
            conn_open = false;
            try printStdout(io, "CLOSED\n", .{});
            break;
        } else if (std.mem.eql(u8, line, "QUIT")) {
            break;
        }
    }

    if (stream_open) {
        stream.close();
        stream_open = false;
    }
    if (conn_open) {
        conn.close();
        conn_open = false;
    }
    ep.shutdown();
    const snap = ep.budgetSnapshot();
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_handshakes != 0) {
        return error.BudgetLeak;
    }
}

fn parseIceConfig(arg: []const u8) !?net.IceConfig {
    if (std.mem.eql(u8, arg, "none")) return null;
    const fam: net.IceLoopbackFamily = if (std.mem.eql(u8, arg, "ip4"))
        .ip4
    else if (std.mem.eql(u8, arg, "ip6"))
        .ip6
    else
        return error.InvalidArgs;
    return .{
        .loopback_family = fam,
        .checks = .{
            .interval_ms = 120,
            .timeout_ms = 90,
            .min_dwell_ms = 200,
            .promote_after = 2,
            .fail_after = 2,
        },
    };
}

fn runIceProbe(io: std.Io) !void {
    const id_a = try seedFromByte(0xA1);
    const id_b = (try seedFromByte(0xA2)).peerId();
    var ep = try net.Endpoint.init(.{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer ep.deinit();
    const ip = Address{ .ip4 = .loopback(1) };
    const res = ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .dialer },
        .{ .remote = id_b, .logical = ip, .role = .dialer, .initial = .direct, .ice = .{} },
    );
    if (res) |_| {
        return error.UnexpectedSuccess;
    } else |err| switch (err) {
        error.IceUnavailable => try printStdout(io, "ICE_ENABLED 0\n", .{}),
        error.InvalidRoute => try printStdout(io, "ICE_ENABLED 1\n", .{}),
        else => return err,
    }
}

fn runRelayServer(io: std.Io, args: []const [:0]const u8) !void {
    const srv_id = try seedFromByte(try parseSeedByte(args[2]));
    const relay_port = try std.fmt.parseInt(u16, args[3], 10);
    const ca_file = args[4];
    const alpn = args[5];
    const dev_id = (try seedFromByte(try parseSeedByte(args[6]))).peerId();
    const unrel_id = (try seedFromByte(try parseSeedByte(args[7]))).peerId();
    const dial_timeout_ms: u32 = if (args.len > 8) try std.fmt.parseInt(u32, args[8], 10) else 5000;
    const ice_cfg: ?net.IceConfig = if (args.len > 9) try parseIceConfig(args[9]) else null;

    var allow = AllowList{ .peers = .{ dev_id, unrel_id }, .count = 2 };
    var ep = try net.Endpoint.init(.{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 24, .max_connections = 16, .max_connections_per_peer = 16, .max_timers = 64, .dial_timeout_ms = dial_timeout_ms },
    });
    defer ep.deinit();

    try ep.registerProtocol(alpn, .{ .admission_fn = AllowList.admit, .admission_ctx = &allow });
    try ep.enrollPeer(dev_id, &.{.{ .address = .{ .ip4 = .loopback(11) } }});
    try ep.enrollPeer(unrel_id, &.{.{ .address = .{ .ip4 = .loopback(12) } }});

    const cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(relay_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
        .protocol = .draft2,
        .role = .listener,
        .reconnect = .{ .initial_ms = 40, .max_ms = 200, .max_attempts = 40 },
    };
    const peers = [_]net.RelayPeer{
        .{ .remote = dev_id, .listen_address = .{ .ip4 = .loopback(11) }, .dial_address = .{ .ip4 = .loopback(21) }, .initial = .relay, .ice = ice_cfg },
        .{ .remote = unrel_id, .listen_address = .{ .ip4 = .loopback(12) }, .dial_address = .{ .ip4 = .loopback(22) }, .initial = .relay, .ice = ice_cfg },
    };
    try ep.attachRelayPeers(cfg, &peers);
    try printStdout(io, "READY\n", .{});

    var g: std.Io.Group = .init;
    try g.concurrent(io, acceptLoop, .{ io, &ep, alpn, false, ice_cfg != null });

    var cmd_buf: [256]u8 = undefined;
    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.eql(u8, line, "REVOKE_DEVICE")) {
            try ep.revokePeer(dev_id);
            try printStdout(io, "REVOKED\n", .{});
        } else if (std.mem.eql(u8, line, "ENROLL_DEVICE")) {
            try ep.enrollPeer(dev_id, &.{.{ .address = .{ .ip4 = .loopback(11) } }});
            try printStdout(io, "ENROLLED\n", .{});
        } else if (std.mem.startsWith(u8, line, "WAIT_ONLINE ")) {
            const min_gen = try std.fmt.parseInt(u64, line["WAIT_ONLINE ".len..], 10);
            var ok = false;
            var got_gen: u64 = 0;
            for (0..400) |_| {
                if (ep.relayStatus()) |st| {
                    if (st.phase == .online and st.generation >= min_gen) {
                        ok = true;
                        got_gen = st.generation;
                        break;
                    }
                }
                try io.sleep(.fromMilliseconds(20), .awake);
            }
            if (!ok) return error.ReconnectTimeout;
            try printStdout(io, "ONLINE {d}\n", .{got_gen});
        } else if (std.mem.eql(u8, line, "BUDGET")) {
            const snap = ep.budgetSnapshot();
            try printStdout(io, "BUDGET conns={d} streams={d} queued={d} hs={d}\n", .{
                snap.active_connections,
                snap.active_streams,
                snap.queued_bytes,
                snap.active_handshakes,
            });
        } else if (std.mem.eql(u8, line, "BUDGET_TIMERS")) {
            const snap = ep.budgetSnapshot();
            try printStdout(io, "BUDGET_TIMERS conns={d} streams={d} queued={d} hs={d} timers={d}\n", .{
                snap.active_connections,
                snap.active_streams,
                snap.queued_bytes,
                snap.active_handshakes,
                snap.active_timers,
            });
        } else if (std.mem.eql(u8, line, "QUIT")) {
            break;
        }
    }

    ep.shutdown();
    g.cancel(io);
    const snap = ep.budgetSnapshot();
    try printStdout(io, "FINAL_BUDGET conns={d} streams={d} queued={d} hs={d} timers={d}\n", .{
        snap.active_connections,
        snap.active_streams,
        snap.queued_bytes,
        snap.active_handshakes,
        snap.active_timers,
    });
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_handshakes != 0 or snap.active_timers != 0) {
        return error.BudgetLeak;
    }
}

fn runRelayDialer(io: std.Io, args: []const [:0]const u8) !void {
    const cli_id = try seedFromByte(try parseSeedByte(args[2]));
    const srv_id = (try seedFromByte(try parseSeedByte(args[3]))).peerId();
    const relay_port = try std.fmt.parseInt(u16, args[4], 10);
    const ca_file = args[5];
    const alpn = args[6];
    const tag = args[7];
    const ice_cfg: ?net.IceConfig = if (args.len > 8) try parseIceConfig(args[8]) else null;

    var ep = try net.Endpoint.init(.{
        .identity = cli_id,
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_timers = 32 },
    });
    defer ep.deinit();

    // Synthetic unreachable loopback port 1 proves traffic never uses logical UDP socket.
    const synth_addr = Address{ .ip4 = .loopback(1) };
    try ep.enrollPeer(srv_id, &.{.{ .address = synth_addr }});
    try ep.attachRelay(.{
        .address = .{ .ip4 = .loopback(relay_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
        .protocol = .draft2,
        .role = .dialer,
        .reconnect = if (ice_cfg != null) .{ .initial_ms = 40, .max_ms = 200, .max_attempts = 40 } else null,
    }, .{
        .remote = srv_id,
        .logical = synth_addr,
        .role = .dialer,
        .initial = .relay,
        .ice = ice_cfg,
    });

    var conn = try ep.connectWithOptions(srv_id, alpn, .{ .timeout_ms = 5000 });
    var conn_open = true;
    defer if (conn_open) conn.close();

    var stream = try conn.openStream();
    var stream_open = true;
    defer if (stream_open) stream.close();

    try printStdout(io, "CONNECTED\n", .{});

    var buf: [512]u8 = undefined;
    var cmd_buf: [256]u8 = undefined;
    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.startsWith(u8, line, "ECHO ")) {
            const payload = line[5..];
            var req_buf: [512]u8 = undefined;
            const req = try std.fmt.bufPrint(&req_buf, "{s}:{s}\n", .{ tag, payload });
            stream.writeAllWithOptions(req, io_timeout) catch |err| {
                try printStdout(io, "ECHO_ERR {s}\n", .{@errorName(err)});
                continue;
            };
            const maybe_reply = readLineFromStream(&stream, &buf) catch |err| {
                try printStdout(io, "ECHO_ERR {s}\n", .{@errorName(err)});
                continue;
            };
            const reply = maybe_reply orelse {
                try printStdout(io, "ECHO_ERR EOF\n", .{});
                continue;
            };
            var exp_buf: [528]u8 = undefined;
            const expected = try std.fmt.bufPrint(&exp_buf, "ECHO:{s}:{s}", .{ tag, payload });
            if (!std.mem.eql(u8, reply, expected)) return error.CrossTalk;
            try printStdout(io, "ECHO_OK {s}\n", .{payload});
        } else if (std.mem.eql(u8, line, "CANCEL_ICE")) {
            var ctrl = try conn.openStream();
            defer ctrl.close();
            var tok = net.CancelToken{};
            tok.cancel();
            if (conn.negotiateIce(&ctrl, .{ .cancel = &tok, .timeout_ms = 2000 })) |_| {
                return error.ExpectedIceCanceled;
            } else |err| {
                if (err != error.Canceled) return err;
            }
            try printStdout(io, "ICE_CANCELED\n", .{});
        } else if (std.mem.eql(u8, line, "NEGOTIATE_ICE")) {
            var ctrl = conn.openStream() catch |err| {
                try printStdout(io, "ICE_ERR {s}\n", .{@errorName(err)});
                continue;
            };
            defer ctrl.close();
            conn.negotiateIce(&ctrl, .{ .timeout_ms = 5000 }) catch |err| {
                try printStdout(io, "ICE_ERR {s}\n", .{@errorName(err)});
                continue;
            };
            var promoted = false;
            var switches: u64 = 0;
            for (0..200) |_| {
                if (conn.pathStatus()) |ps| {
                    if (ps.active == .direct) {
                        promoted = true;
                        switches = ps.switches;
                        break;
                    }
                }
                try io.sleep(.fromMilliseconds(20), .awake);
            }
            if (!promoted) {
                try printStdout(io, "ICE_ERR PromoteTimeout\n", .{});
            } else {
                try printStdout(io, "ICE_DIRECT {d}\n", .{switches});
            }
        } else if (std.mem.eql(u8, line, "CLI_PATH")) {
            if (conn.pathStatus()) |ps| {
                try printStdout(io, "CLI_PATH {s} {s} {d}\n", .{ @tagName(ps.active), @tagName(ps.reason), ps.switches });
            } else {
                try printStdout(io, "CLI_PATH none none 0\n", .{});
            }
        } else if (std.mem.startsWith(u8, line, "WAIT_CLI_PATH ")) {
            const want = line["WAIT_CLI_PATH ".len..];
            var found = false;
            for (0..200) |_| {
                if (conn.pathStatus()) |ps| {
                    if (std.mem.eql(u8, @tagName(ps.active), want)) {
                        try printStdout(io, "CLI_PATH {s} {s} {d}\n", .{ @tagName(ps.active), @tagName(ps.reason), ps.switches });
                        found = true;
                        break;
                    }
                }
                try io.sleep(.fromMilliseconds(20), .awake);
            }
            if (!found) return error.PathWaitTimeout;
        } else if (std.mem.eql(u8, line, "SRV_PATH")) {
            try stream.writeAllWithOptions("PATH\n", io_timeout);
            const reply = (try readLineFromStream(&stream, &buf)) orelse return error.UnexpectedEof;
            try printStdout(io, "{s}\n", .{reply});
        } else if (std.mem.startsWith(u8, line, "WAIT_SRV_PATH ")) {
            const want = line["WAIT_SRV_PATH ".len..];
            var prefix_buf: [64]u8 = undefined;
            const prefix = try std.fmt.bufPrint(&prefix_buf, "SRV_PATH {s} ", .{want});
            var found = false;
            for (0..100) |_| {
                try stream.writeAllWithOptions("PATH\n", io_timeout);
                const reply = (try readLineFromStream(&stream, &buf)) orelse return error.UnexpectedEof;
                if (std.mem.startsWith(u8, reply, prefix)) {
                    try printStdout(io, "{s}\n", .{reply});
                    found = true;
                    break;
                }
                try io.sleep(.fromMilliseconds(40), .awake);
            }
            if (!found) return error.ServerPathWaitTimeout;
        } else if (std.mem.eql(u8, line, "NET_CHANGE")) {
            ep.networkChanged();
            try printStdout(io, "NET_CHANGED\n", .{});
        } else if (std.mem.eql(u8, line, "OPEN_BULK")) {
            var bulk_conn = try ep.connectWithOptions(srv_id, alpn, .{ .timeout_ms = 4000 });
            defer bulk_conn.close();
            var bulk_st = try bulk_conn.openStream();
            defer bulk_st.close();
            try bulk_st.writeAllWithOptions("bulk-ping\n", io_timeout);
            const brep = (try readLineFromStream(&bulk_st, &buf)) orelse return error.UnexpectedEof;
            if (!std.mem.eql(u8, brep, "ECHO:bulk-ping")) return error.BadBulkEcho;
            try bulk_st.writeAllWithOptions("PATH\n", io_timeout);
            const srv_p = (try readLineFromStream(&bulk_st, &buf)) orelse return error.UnexpectedEof;
            if (!std.mem.startsWith(u8, srv_p, "SRV_PATH direct ")) return error.BulkNotDirectOnServer;
            const cli_p = bulk_conn.pathStatus() orelse return error.BulkNoStatus;
            if (cli_p.active != .direct) return error.BulkNotDirectOnClient;
            try bulk_st.writeAllWithOptions("BARRIER\n", io_timeout);
            try bulk_st.finishWrite();
            const bye = (try readLineFromStream(&bulk_st, &buf)) orelse return error.UnexpectedEof;
            if (!std.mem.eql(u8, bye, "BYE")) return error.BadReply;
            if ((try readLineFromStream(&bulk_st, &buf)) != null) return error.UnexpectedTrailingData;
            try printStdout(io, "BULK_OK\n", .{});
        } else if (std.mem.eql(u8, line, "DIAL_BAD_ALPN")) {
            if (ep.connectWithOptions(srv_id, "ark/other", .{ .timeout_ms = 2000 })) |c| {
                var bad = c;
                bad.close();
                return error.ExpectedProtocolMismatch;
            } else |err| {
                if (err != error.ProtocolMismatch) return err;
                try printStdout(io, "BAD_ALPN_REJECTED\n", .{});
            }
        } else if (std.mem.startsWith(u8, line, "WAIT_ONLINE ")) {
            const min_gen = try std.fmt.parseInt(u64, line["WAIT_ONLINE ".len..], 10);
            var ok = false;
            var got_gen: u64 = 0;
            for (0..400) |_| {
                if (ep.relayStatus()) |st| {
                    if (st.phase == .online and st.generation >= min_gen) {
                        ok = true;
                        got_gen = st.generation;
                        break;
                    }
                }
                try io.sleep(.fromMilliseconds(20), .awake);
            }
            if (!ok) return error.ReconnectTimeout;
            try printStdout(io, "ONLINE {d}\n", .{got_gen});
        } else if (std.mem.eql(u8, line, "DIAL_EXPECT_NOROUTE")) {
            if (ep.connectWithOptions(srv_id, alpn, .{ .timeout_ms = 2000 })) |c| {
                var bad = c;
                bad.close();
                return error.ExpectedNoRoute;
            } else |err| {
                if (err != error.NoRoute) return err;
                try printStdout(io, "DIAL_REJECTED NoRoute\n", .{});
            }
        } else if (std.mem.eql(u8, line, "FORCE_DIRECT_FAIL")) {
            const DenyAll = struct {
                fn admit(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
                    return .deny;
                }
            };
            // Public policy toggle detaches this dialer's ICE carrier while `direct_relay_lost == true`,
            // forcing explicit `ConnectionLost` without touching gen-2 Relay or sibling processes.
            try ep.registerProtocol(alpn, .{ .admission_fn = DenyAll.admit, .allow_direct_ice = false });
            try printStdout(io, "DIRECT_FAILED\n", .{});
        } else if (std.mem.eql(u8, line, "REDIAL")) {
            const DenyAll = struct {
                fn admit(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
                    return .deny;
                }
            };
            if (stream_open) {
                stream.close();
                stream_open = false;
            }
            if (conn_open) {
                conn.close();
                conn_open = false;
            }
            try ep.registerProtocol(alpn, .{ .admission_fn = DenyAll.admit, .allow_direct_ice = true });
            conn = try ep.connectWithOptions(srv_id, alpn, .{ .timeout_ms = 5000 });
            conn_open = true;
            stream = try conn.openStream();
            stream_open = true;
            try printStdout(io, "REDIALED\n", .{});
        } else if (std.mem.startsWith(u8, line, "SATURATE_HOLD ")) {
            const hold_ms = try std.fmt.parseInt(u64, line["SATURATE_HOLD ".len..], 10);
            try io.sleep(.fromMilliseconds(250), .awake);
            const room = ep.state.?.limits.max_queued_bytes - ep.budgetSnapshot().queued_bytes;
            if (!ep.state.?.tracker.tryReservePacket(room)) return error.ReservationFailed;
            defer ep.state.?.tracker.releasePacket(room);
            try printStdout(io, "SATURATED\n", .{});
            try io.sleep(.fromMilliseconds(@intCast(hold_ms)), .awake);
            try printStdout(io, "UNSATURATED\n", .{});
        } else if (std.mem.startsWith(u8, line, "ECHO_SHORT ")) {
            const payload = line["ECHO_SHORT ".len..];
            var req_buf: [512]u8 = undefined;
            const req = try std.fmt.bufPrint(&req_buf, "{s}:{s}\n", .{ tag, payload });
            const short_opt = net.IoOptions{ .timeout_ms = 400 };
            stream.writeAllWithOptions(req, short_opt) catch |err| {
                try printStdout(io, "ECHO_ERR {s}\n", .{@errorName(err)});
                continue;
            };
            var one: [16]u8 = undefined;
            const n = stream.readWithOptions(&one, short_opt) catch |err| {
                try printStdout(io, "ECHO_ERR {s}\n", .{@errorName(err)});
                continue;
            };
            if (n == 0) {
                try printStdout(io, "ECHO_ERR EOF\n", .{});
            } else {
                try printStdout(io, "ECHO_UNEXPECTED\n", .{});
            }
        } else if (std.mem.eql(u8, line, "WAIT_CLOSED")) {
            var closed = false;
            for (0..300) |_| {
                if (conn.isClosed()) {
                    closed = true;
                    break;
                }
                var tmp: [16]u8 = undefined;
                _ = stream.readWithOptions(&tmp, .{ .timeout_ms = 20 }) catch |err| switch (err) {
                    error.DeadlineExceeded => continue,
                    else => {
                        closed = true;
                        break;
                    },
                };
            }
            if (!closed) return error.ExpectedClosed;
            try printStdout(io, "OBSERVED_CLOSED\n", .{});
        } else if (std.mem.eql(u8, line, "CLOSE_BARRIER")) {
            try stream.writeAllWithOptions("BARRIER\n", io_timeout);
            try stream.finishWrite();
            const reply = (try readLineFromStream(&stream, &buf)) orelse return error.UnexpectedEof;
            if (!std.mem.eql(u8, reply, "BYE")) return error.BadReply;
            if ((try readLineFromStream(&stream, &buf)) != null) return error.UnexpectedTrailingData;
            stream.close();
            stream_open = false;
            conn.close();
            conn_open = false;
            try printStdout(io, "CLOSED\n", .{});
            break;
        } else if (std.mem.eql(u8, line, "QUIT")) {
            break;
        }
    }

    if (stream_open) {
        stream.close();
        stream_open = false;
    }
    if (conn_open) {
        conn.close();
        conn_open = false;
    }
    ep.shutdown();
    const snap = ep.budgetSnapshot();
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_handshakes != 0 or snap.active_timers != 0) {
        return error.BudgetLeak;
    }
}

fn runRelayListenerProbe(io: std.Io, args: []const [:0]const u8) !void {
    const id = try seedFromByte(try parseSeedByte(args[2]));
    const peer_id = (try seedFromByte(try parseSeedByte(args[3]))).peerId();
    const relay_port = try std.fmt.parseInt(u16, args[4], 10);
    const ca_file = args[5];
    const mode = args[6];

    var ep = try net.Endpoint.init(.{
        .identity = id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8 },
    });
    defer ep.deinit();

    const res = ep.attachRelay(.{
        .address = .{ .ip4 = .loopback(relay_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
        .protocol = .draft2,
        .role = .listener,
    }, .{
        .remote = peer_id,
        .logical = .{ .ip4 = .loopback(2) },
        .role = .listener,
        .initial = .relay,
    });

    if (std.mem.eql(u8, mode, "expect-dup")) {
        if (res) |_| return error.ExpectedDuplicateRegistration else |err| {
            if (err != error.DuplicateRegistration) return err;
            try printStdout(io, "DUP_REJECTED\n", .{});
            return;
        }
    }
    try res;
    try printStdout(io, "LISTENER_READY\n", .{});
    var cmd_buf: [128]u8 = undefined;
    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.eql(u8, line, "QUIT")) break;
    }
    ep.shutdown();
}

fn runRelayDialerExpectRejected(io: std.Io, args: []const [:0]const u8) !void {
    const cli_id = try seedFromByte(try parseSeedByte(args[2]));
    const srv_id = (try seedFromByte(try parseSeedByte(args[3]))).peerId();
    const relay_port = try std.fmt.parseInt(u16, args[4], 10);
    const ca_file = args[5];
    const alpn = args[6];

    var ep = try net.Endpoint.init(.{
        .identity = cli_id,
        .limits = .{ .max_workers = 8 },
    });
    defer ep.deinit();

    const synth_addr = Address{ .ip4 = .loopback(1) };
    try ep.enrollPeer(srv_id, &.{.{ .address = synth_addr }});
    try ep.attachRelay(.{
        .address = .{ .ip4 = .loopback(relay_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
        .protocol = .draft2,
        .role = .dialer,
    }, .{
        .remote = srv_id,
        .logical = synth_addr,
        .role = .dialer,
        .initial = .relay,
    });

    if (ep.connectWithOptions(srv_id, alpn, .{ .timeout_ms = 1200 })) |c| {
        var conn = c;
        conn.close();
        return error.RevokedPeerWasAdmitted;
    } else |_| {
        try printStdout(io, "CONNECT_REJECTED\n", .{});
    }
    ep.shutdown();
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2) return error.InvalidArgs;
    const mode = args[1];
    if (std.mem.eql(u8, mode, "ice-probe")) {
        try runIceProbe(init.io);
    } else if (std.mem.eql(u8, mode, "direct-server")) {
        try runDirectServer(init.io, args);
    } else if (std.mem.eql(u8, mode, "direct-client")) {
        try runDirectClient(init.io, args);
    } else if (std.mem.eql(u8, mode, "relay-server")) {
        try runRelayServer(init.io, args);
    } else if (std.mem.eql(u8, mode, "relay-dialer")) {
        try runRelayDialer(init.io, args);
    } else if (std.mem.eql(u8, mode, "relay-listener-probe")) {
        try runRelayListenerProbe(init.io, args);
    } else if (std.mem.eql(u8, mode, "relay-dialer-expect-rejected")) {
        try runRelayDialerExpectRejected(init.io, args);
    } else {
        return error.UnknownMode;
    }
}
