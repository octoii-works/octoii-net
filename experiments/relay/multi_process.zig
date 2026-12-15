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

fn handleEchoConn(io: std.Io, conn_in: net.Connection, report_direct: bool) void {
    var conn = conn_in;
    defer conn.close();

    var last_tag: [64]u8 = undefined;
    var last_tag_len: usize = 0;

    while (true) {
        var st = conn.acceptStreamWithOptions(.{ .timeout_ms = 200 }) catch |err| switch (err) {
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
        defer st.close();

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
    }
}

fn acceptLoop(io: std.Io, ep: *net.Endpoint, alpn: []const u8, report_direct: bool) void {
    var workers: std.Io.Group = .init;
    defer workers.cancel(io);
    while (true) {
        const conn = ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 100 }) catch |err| switch (err) {
            error.DeadlineExceeded => continue,
            error.EndpointClosed, error.ProtocolNotRegistered, error.Canceled => break,
            else => break,
        };
        workers.concurrent(io, handleEchoConn, .{ io, conn, report_direct }) catch {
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
    try g.concurrent(io, acceptLoop, .{ io, &ep, alpn, true });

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

fn runRelayServer(io: std.Io, args: []const [:0]const u8) !void {
    const srv_id = try seedFromByte(try parseSeedByte(args[2]));
    const relay_port = try std.fmt.parseInt(u16, args[3], 10);
    const ca_file = args[4];
    const alpn = args[5];
    const dev_id = (try seedFromByte(try parseSeedByte(args[6]))).peerId();
    const unrel_id = (try seedFromByte(try parseSeedByte(args[7]))).peerId();
    const dial_timeout_ms: u32 = if (args.len > 8) try std.fmt.parseInt(u32, args[8], 10) else 5000;

    var allow = AllowList{ .peers = .{ dev_id, unrel_id }, .count = 2 };
    var ep = try net.Endpoint.init(.{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 20, .max_connections = 16, .max_connections_per_peer = 16, .dial_timeout_ms = dial_timeout_ms },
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
        .{ .remote = dev_id, .listen_address = .{ .ip4 = .loopback(11) }, .dial_address = .{ .ip4 = .loopback(21) }, .initial = .relay },
        .{ .remote = unrel_id, .listen_address = .{ .ip4 = .loopback(12) }, .dial_address = .{ .ip4 = .loopback(22) }, .initial = .relay },
    };
    try ep.attachRelayPeers(cfg, &peers);
    try printStdout(io, "READY\n", .{});

    var g: std.Io.Group = .init;
    try g.concurrent(io, acceptLoop, .{ io, &ep, alpn, false });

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
        } else if (std.mem.eql(u8, line, "QUIT")) {
            break;
        }
    }

    ep.shutdown();
    g.cancel(io);
    const snap = ep.budgetSnapshot();
    try printStdout(io, "FINAL_BUDGET conns={d} streams={d} queued={d} hs={d}\n", .{
        snap.active_connections,
        snap.active_streams,
        snap.queued_bytes,
        snap.active_handshakes,
    });
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_handshakes != 0) {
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

    var ep = try net.Endpoint.init(.{
        .identity = cli_id,
        .limits = .{ .max_workers = 8 },
    });
    defer ep.deinit();

    // Synthetic unreachable loopback port 1 proves traffic is strictly Relay-only.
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
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_handshakes != 0) {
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
    if (std.mem.eql(u8, mode, "direct-server")) {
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
