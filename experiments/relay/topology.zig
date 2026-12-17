// P2 Relay + path-switch multi-connection verification for two connections
// to the SAME PeerId and SAME ALPN (primary control/interactive + on-demand bulk)
// sharing one standalone Go WSS relay and one direct UDP path.
const std = @import("std");
const net = @import("octoii_net");

fn admitPeer(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
    const expected: *const net.PeerId = @ptrCast(@alignCast(ctx.?));
    return if (peer.eql(expected.*)) .admit else .deny;
}

fn patternByte(pos: usize) u8 {
    return @truncate((pos *% 131) ^ (pos >> 7) ^ 0x3b);
}

fn fillPattern(buf: []u8, start_pos: usize) void {
    for (buf, 0..) |*b, i| b.* = patternByte(start_pos + i);
}

fn readExact(stream: *net.Stream, dst: []u8, timeout_ms: u32) !void {
    var got: usize = 0;
    while (got < dst.len) {
        const n = try stream.readWithOptions(dst[got..], .{ .timeout_ms = timeout_ms });
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

fn drainAndVerify(stream: *net.Stream, total_len: usize, start_pos: usize, timeout_ms: u32) !void {
    var buf: [8192]u8 = undefined;
    var offset: usize = 0;
    while (offset < total_len) {
        const want = @min(buf.len, total_len - offset);
        const n = try stream.readWithOptions(buf[0..want], .{ .timeout_ms = timeout_ms });
        if (n == 0) return error.UnexpectedEof;
        for (buf[0..n], 0..) |b, i| {
            if (b != patternByte(start_pos + offset + i)) return error.DataMismatch;
        }
        offset += n;
    }
}

fn exchangeExact(tx: *net.Stream, rx: *net.Stream, tag: []const u8, timeout_ms: u32) !void {
    try tx.writeAllWithOptions(tag, .{ .timeout_ms = timeout_ms });
    var buf: [64]u8 = undefined;
    try readExact(rx, buf[0..tag.len], timeout_ms);
    if (!std.mem.eql(u8, buf[0..tag.len], tag)) return error.PayloadMismatch;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const relay_port = try std.fmt.parseInt(u16, args[1], 10);
    const ca_file = args[2];
    const cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(relay_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
    };

    const a_id = try net.Identity.fromSeed(@splat(0x41));
    const b_id = try net.Identity.fromSeed(@splat(0x42));
    const alpn = "topo-relay/v1";

    var a = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = a_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer a.deinit();

    var b = try net.Endpoint.initWithRuntime(.{ .allocator = init.gpa, .io = io }, .{
        .identity = b_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer b.deinit();

    var expected_a = a_id.peerId();
    try b.registerProtocol(alpn, .{ .admission_fn = admitPeer, .admission_ctx = &expected_a });

    const a_out: std.Io.net.IpAddress = .{ .ip4 = .loopback((try a.prepareOutbound(.ip4)).getPort()) };
    const b_listen = b.listenAddress().?;
    try a.attachRelayPeers(cfg, &.{.{ .remote = b_id.peerId(), .listen_address = b_listen, .dial_address = b_listen, .initial = .relay }});
    try b.attachRelay(cfg, .{ .role = .listener, .logical = a_out, .remote = a_id.peerId(), .initial = .relay });
    try a.enrollPeer(b_id.peerId(), &.{.{ .address = b_listen }});

    // 1. Concurrently dial TWO independent QUIC connections to the SAME PeerId and SAME ALPN over Relay.
    var primary_opt: ?net.Connection = null;
    var bulk_opt: ?net.Connection = null;
    defer if (primary_opt) |*c| c.close();
    defer if (bulk_opt) |*c| c.close();
    var dial_err: ?anyerror = null;

    var dial_group: std.Io.Group = .init;
    defer dial_group.cancel(io);
    const DialTask = struct {
        fn run(ep: *net.Endpoint, peer: net.PeerId, proto: []const u8, out: *?net.Connection, out_err: *?anyerror) void {
            out.* = ep.connectWithOptions(peer, proto, .{ .timeout_ms = 5000 }) catch |err| {
                out_err.* = err;
                return;
            };
        }
    };
    try dial_group.concurrent(io, DialTask.run, .{ &a, b_id.peerId(), alpn, &primary_opt, &dial_err });
    try dial_group.concurrent(io, DialTask.run, .{ &a, b_id.peerId(), alpn, &bulk_opt, &dial_err });

    var srv_c0 = try b.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 5000 });
    defer srv_c0.close();
    var srv_c1 = try b.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 5000 });
    defer srv_c1.close();
    try dial_group.await(io);
    if (dial_err) |err| return err;

    var primary = primary_opt.?;
    primary_opt = null;
    defer primary.close();
    var bulk = bulk_opt.?;
    bulk_opt = null;
    defer bulk.close();

    // Identify which server-side connection corresponds to primary vs bulk via an opening marker byte.
    var ctrl_tx = try primary.openStreamWithOptions(.{ .class = .control });
    defer ctrl_tx.close();
    try ctrl_tx.writeAll("P");

    var bulk_tx0 = try bulk.openStreamWithOptions(.{ .class = .bulk });
    defer bulk_tx0.close();
    try bulk_tx0.writeAll(&.{patternByte(1_000_000)});

    var s0 = try srv_c0.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer s0.close();
    var s1 = try srv_c1.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer s1.close();

    var m0: [1]u8 = undefined;
    var m1: [1]u8 = undefined;
    try readExact(&s0, &m0, 3000);
    try readExact(&s1, &m1, 3000);

    const primary_srv: *net.Connection = if (m0[0] == 'P') &srv_c0 else &srv_c1;
    const bulk_srv: *net.Connection = if (m0[0] == 'P') &srv_c1 else &srv_c0;
    const ctrl_rx: *net.Stream = if (m0[0] == 'P') &s0 else &s1;
    const bulk_rx0: *net.Stream = if (m0[0] == 'P') &s1 else &s0;
    if ((if (m0[0] == 'P') m1[0] else m0[0]) != patternByte(1_000_000)) return error.MarkerMismatch;

    var int_tx = try primary.openStream();
    defer int_tx.close();
    try int_tx.writeAll("I");
    var int_rx = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer int_rx.close();
    var one: [1]u8 = undefined;
    try readExact(&int_rx, &one, 3000);

    var bulk_tx1 = try bulk.openStreamWithOptions(.{ .class = .bulk });
    defer bulk_tx1.close();
    try bulk_tx1.writeAll(&.{patternByte(2_000_000)});
    var bulk_rx1 = try bulk_srv.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer bulk_rx1.close();

    std.debug.print("concurrent same-peer same-ALPN relay dials ok (2 connections)\n", .{});

    // 2. Stall 2 bulk streams on `bulk` over the shared Relay; primary control/interactive MUST deliver pre-drain.
    var committed0: usize = 1;
    var committed1: usize = 1;
    var chunk: [4096]u8 = undefined;
    for (0..512) |_| {
        fillPattern(&chunk, 1_000_000 + committed0);
        const n = bulk_tx0.writeWithOptions(&chunk, .{ .timeout_ms = 25 }) catch |err| switch (err) {
            error.DeadlineExceeded => break,
            else => return err,
        };
        committed0 += n;
    }
    for (0..512) |_| {
        fillPattern(&chunk, 2_000_000 + committed1);
        const n = bulk_tx1.writeWithOptions(&chunk, .{ .timeout_ms = 25 }) catch |err| switch (err) {
            error.DeadlineExceeded => break,
            else => return err,
        };
        committed1 += n;
    }
    try io.sleep(.fromMilliseconds(30), .awake);

    try exchangeExact(&ctrl_tx, ctrl_rx, "relay-ctrl-pre", 1500);
    try exchangeExact(&int_tx, &int_rx, "relay-int-pre", 1500);
    std.debug.print("relay stalled-bulk pre-drain primary delivery ok (committed={d}/{d})\n", .{ committed0, committed1 });

    // Drain bulk streams (note bulk_rx0 already read 1 marker byte).
    try drainAndVerify(bulk_rx0, committed0 - 1, 1_000_001, 10_000);
    try drainAndVerify(&bulk_rx1, committed1, 2_000_000, 10_000);

    // 3. Path switch (relay -> direct -> relay) with BOTH connections alive and exchanging bytes.
    try a.selectPath(.direct);
    try b.selectPath(.direct);
    try exchangeExact(&ctrl_tx, ctrl_rx, "direct-ctrl", 2000);
    try exchangeExact(&int_tx, &int_rx, "direct-int", 2000);
    try exchangeExact(&bulk_tx0, bulk_rx0, "direct-bulk0", 2000);
    try exchangeExact(&bulk_tx1, &bulk_rx1, "direct-bulk1", 2000);

    try a.selectPath(.relay);
    try b.selectPath(.relay);
    try exchangeExact(&ctrl_tx, ctrl_rx, "relay2-ctrl", 2000);
    try exchangeExact(&bulk_tx0, bulk_rx0, "relay2-bulk0", 2000);
    std.debug.print("both connections survived relay -> direct -> relay path switches\n", .{});

    // 4. Single-connection close isolation: closing `bulk` does NOT break `primary`.
    bulk_tx0.close();
    bulk_rx0.close();
    bulk_tx1.close();
    bulk_rx1.close();
    bulk.close();
    bulk_srv.close();

    try exchangeExact(&ctrl_tx, ctrl_rx, "primary-after-bulk-close", 2000);
    try exchangeExact(&int_tx, &int_rx, "int-after-bulk-close", 2000);
    std.debug.print("primary connection unaffected after closing bulk connection\n", .{});

    // 5. Re-open on-demand bulk connection, switch to direct, stop relay, verify BOTH survive direct,
    //    then verify `revokePeer` terminates BOTH connections.
    var bulk2 = try a.connectWithOptions(b_id.peerId(), alpn, .{ .timeout_ms = 4000 });
    defer bulk2.close();
    var bulk2_srv = try b.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 4000 });
    defer bulk2_srv.close();
    var b2_tx = try bulk2.openStreamWithOptions(.{ .class = .bulk });
    defer b2_tx.close();
    try b2_tx.writeAll("2");
    var b2_rx = try bulk2_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer b2_rx.close();
    try readExact(&b2_rx, &one, 2000);

    try a.selectPath(.direct);
    try b.selectPath(.direct);
    try std.Io.File.stdout().writeStreamingAll(io, "!");
    try io.sleep(.fromMilliseconds(150), .awake);
    try exchangeExact(&ctrl_tx, ctrl_rx, "direct-after-relay-stop", 2000);
    try exchangeExact(&b2_tx, &b2_rx, "bulk2-after-relay-stop", 2000);
    std.debug.print("both connections survived relay shutdown while on direct path\n", .{});

    try a.revokePeer(b_id.peerId());
    if (ctrl_tx.writeWithOptions("after-revoke", .{ .timeout_ms = 500 })) |_| {
        return error.RevokedPrimaryNotClosed;
    } else |err| {
        if (err != error.PeerRevoked and err != error.ConnectionLost) return err;
    }
    if (b2_tx.writeWithOptions("after-revoke", .{ .timeout_ms = 500 })) |_| {
        return error.RevokedBulkNotClosed;
    } else |err| {
        if (err != error.PeerRevoked and err != error.ConnectionLost) return err;
    }
    if (a.connectWithOptions(b_id.peerId(), alpn, .{ .timeout_ms = 500 })) |conn| {
        var c = conn;
        c.close();
        return error.RevokedDialSucceeded;
    } else |err| {
        if (err != error.PeerRevoked) return err;
    }
    b2_tx.close();
    b2_rx.close();
    bulk2.close();
    bulk2_srv.close();
    ctrl_tx.close();
    ctrl_rx.close();
    int_tx.close();
    int_rx.close();
    primary.close();
    primary_srv.close();

    const snap = a.budgetSnapshot();
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0) {
        return error.ResourceLeak;
    }
    std.debug.print("revokePeer terminated both primary and bulk connections and blocked redial (leaks=0)\n", .{});
}
