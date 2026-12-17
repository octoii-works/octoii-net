const std = @import("std");
const net = @import("src/root.zig");
const path = @import("src/routing/path.zig");
const alpn = "pair-test/v1";
const timeout = net.IoOptions{ .timeout_ms = 5000 };

extern fn startIce(listener: u16, dialer: u16) u16;
extern fn barrier() void;

// Each process has exactly one dial in this test. Publish its immutable
// local CID before passing the first Initial to libjuice.
var cid: path.Cid = .{};
var known = std.atomic.Value(bool).init(false);

export fn observeInitial(p: [*]const u8, len: usize) void {
    if (known.load(.acquire)) return;
    const h = path.parseQuicHeader(p[0..len]) orelse return;
    if (h == .long and h.long.pkt_type == 0 and h.long.scid.len != 0) {
        cid = h.long.scid;
        known.store(true, .release);
    }
}

export fn toDialer(p: [*]const u8, len: usize) c_int {
    const h = path.parseQuicHeader(p[0..len]) orelse return -1;
    return @intFromBool(known.load(.acquire) and cid.matchesIncomingHeader(h));
}

pub fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
    const expected: *const net.PeerId = @ptrCast(ctx.?);
    return if (expected.eql(peer)) .admit else .deny;
}

pub fn receive(s: *net.Stream, expected: []const u8) !void {
    var buf: [4096]u8 = undefined;
    var pos: usize = 0;
    while (pos < expected.len) {
        const n = try s.readWithOptions(buf[0..@min(buf.len, expected.len - pos)], timeout);
        if (n == 0 or !std.mem.eql(u8, buf[0..n], expected[pos..][0..n])) return error.CrossedStreams;
        pos += n;
    }
}

fn run(side: u8) !void {
    const local = try net.Identity.fromSeed(@splat(side + 1));
    var remote = (try net.Identity.fromSeed(@splat(2 - side))).peerId();
    var ep = try net.Endpoint.init(.{ .identity = local, .listen_address = .{ .ip4 = .loopback(0) }, .require_hybrid_kex = true });
    defer ep.deinit();
    try ep.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &remote });
    const port = startIce(ep.listenAddress().?.getPort(), (try ep.prepareOutbound(.ip4)).getPort());
    if (port == 0) return error.IceSetup;
    try ep.enrollPeer(remote, &.{.{ .address = .{ .ip4 = .loopback(port) } }});
    barrier();
    var outgoing = try ep.connect(remote, alpn);
    defer outgoing.close();
    var incoming = try ep.acceptConnectionWithOptions(alpn, timeout);
    defer incoming.close();
    for ([_]net.Connection{ outgoing, incoming }) |conn| {
        if (!conn.peerId().eql(remote) or !std.mem.eql(u8, conn.alpn(), alpn)) return error.WrongPeer;
    }
    var tx = try outgoing.openStream();
    defer tx.close();
    var rx: ?net.Stream = null;
    defer if (rx) |*s| s.close();
    var data: [32768]u8 = undefined;
    for (0..32) |seq| {
        for (&data, 0..) |*b, i| b.* = @truncate(i + seq * 7 + side * 113);
        try tx.writeAllWithOptions(&data, timeout);
        if (rx == null) rx = try incoming.acceptStreamWithOptions(timeout);
        for (&data, 0..) |*b, i| b.* = @truncate(i + seq * 7 + (1 - side) * 113);
        try receive(&rx.?, &data);
        try rx.?.writeAllWithOptions(&.{@intCast(seq)}, timeout);
        try receive(&tx, &.{@intCast(seq)});
    }
    barrier();
    // Close A->B at both ends and retain B->A, including its stream offsets.
    if (side == 0) {
        tx.close();
        outgoing.close();
    } else {
        rx.?.close();
        incoming.close();
    }
    barrier();
    const survivor = if (side == 0) &rx.? else &tx;
    if (side == 1) {
        try survivor.writeAllWithOptions("still alive", timeout);
        try survivor.finishWrite();
        try receive(survivor, "ack");
    } else {
        try receive(survivor, "still alive");
        try survivor.writeAllWithOptions("ack", timeout);
        try survivor.finishWrite();
    }
    var byte: [1]u8 = undefined;
    if (try survivor.readWithOptions(&byte, timeout) != 0) return error.ExtraData;
    barrier();
}

export fn pairTest(side: u8) c_int {
    run(side) catch |err| {
        std.debug.print("side {d} failed: {s}\n", .{ side, @errorName(err) });
        return 1;
    };
    return 0;
}

const ice = @import("src/ice/control.zig");
const conn_mod = @import("src/core/connection.zig");
const carrier = @import("carrier.zig");
extern fn createIce() c_int;
extern fn gatherIce(local: [*]u8, len: usize) c_int;
extern fn applyIce(remote: [*:0]const u8) c_int;
extern fn activateIce() c_int;
extern fn stopIce() void;
extern fn deliveries() c_uint;

fn signalIce(conn: *net.Connection, stream: *net.Stream, client: bool) !void {
    var channel = try conn_mod.openIceControl(conn, stream, timeout);
    defer channel.deinit();
    try channel.request();
    var buf: ice.Buffer = undefined;
    defer std.crypto.secureZero(u8, &buf);
    for ([_]bool{ !client, client }) |sending| {
        if (sending) {
            @memset(&buf, 0);
            if (gatherIce(&buf, buf.len) != 0) return error.Gather;
            try channel.writeDescription(std.mem.sliceTo(&buf, 0));
        } else {
            const remote = try channel.readDescription(&buf);
            if (applyIce(remote.ptr) != 0) return error.Description;
        }
    }
    if (activateIce() == 0) return error.IceSetup;
}

extern fn pauseTest() void;
extern fn setOutage(enabled: c_int) void;
extern fn lostPackets() c_uint;

pub fn waitPath(conn: *net.Connection, count: u64) !void {
    for (0..500) |_| {
        const status = conn.pathStatus() orelse return error.PrematureLoss;
        if (status.switches > count) return error.UnexpectedSwitch;
        if (status.switches == count) {
            if (count == 2) {
                if (status.active != .relay or status.reason != .direct_timeout) return error.BadFallback;
            } else if (status.active != .direct or status.reason != .direct_validated) return error.BadPromotion;
            return;
        }
        pauseTest();
    }
    return error.SwitchTimeout;
}

fn switchRun(side: u8, port: u16, ca: [:0]const u8, auto: bool) !void {
    const client = side == 0;
    const local = try net.Identity.fromSeed(@splat(0x41 + side));
    var remote = (try net.Identity.fromSeed(@splat(0x42 - side))).peerId();
    var ep = try net.Endpoint.init(.{ .identity = local, .listen_address = .{ .ip4 = .loopback(0) }, .require_hybrid_kex = true });
    defer ep.deinit();
    try ep.registerProtocol(alpn, .{ .admission_fn = admit, .admission_ctx = &remote });
    if (createIce() == 0) return error.Bind;
    // Synthetic tuple. No local forwarder is bound to this address.
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(1) };
    // The CLI fixture allows one pending upgrade. Register the listener first.
    if (client) barrier();
    const relay_cfg = net.RelayConfig{ .address = .{ .ip4 = .loopback(port) }, .server_name = "localhost", .ca_file = ca };
    const auto_cfg: ?net.AutoPathConfig = if (auto) .{ .interval_ms = 120, .timeout_ms = 90, .min_dwell_ms = 600, .promote_after = 2, .fail_after = 2 } else null;
    if (client) {
        try ep.attachRelayPeers(relay_cfg, &.{.{
            .remote = remote,
            .listen_address = logical,
            .dial_address = logical,
            .initial = .relay,
            .automatic = auto_cfg,
        }});
    } else {
        try ep.attachRelay(relay_cfg, .{
            .remote = remote,
            .logical = logical,
            .role = .listener,
            .initial = .relay,
            .automatic = auto_cfg,
        });
    }
    const st = ep.state.?;
    if (client) carrier.install(st.client_v4.?, st.io) else carrier.install(st.listener.?, st.io);
    if (!client) barrier();
    try ep.enrollPeer(remote, &.{.{ .address = logical }});
    var conn = if (client) try ep.connect(remote, alpn) else try ep.acceptConnectionWithOptions(alpn, timeout);
    defer conn.close();
    if (!conn.peerId().eql(remote) or !std.mem.eql(u8, conn.alpn(), alpn)) return error.WrongPeer;
    var data = if (client) try conn.openStream() else try conn.acceptStreamWithOptions(timeout);
    defer data.close();
    const phases: usize = if (auto) 4 else 3;
    for (0..phases) |phase| {
        if (phase == 1) {
            var control = if (client) try conn.openStream() else try conn.acceptStreamWithOptions(timeout);
            defer control.close();
            try signalIce(&conn, &control, client);
            if (!auto and deliveries() != 0) return error.PrematureIce;
            barrier();
            if (auto) try waitPath(&conn, 1) else try ep.selectPath(.direct);
        }
        if (phase == 2) {
            if (auto) {
                setOutage(1);
                barrier();
                const marker = "queued during ICE outage";
                if (client) try data.writeAllWithOptions(marker, timeout);
                try waitPath(&conn, 2);
                if (client) {
                    if (lostPackets() == 0) return error.NoLostData;
                } else try receive(&data, marker);
            } else {
                try ep.selectPath(.relay);
                stopIce();
            }
        }
        if (phase == 3) {
            setOutage(0);
            try waitPath(&conn, 3);
        }
        if (phase != 0) barrier();
        const before = deliveries();
        for (0..16) |chunk| {
            var bytes: [4096]u8 = undefined;
            for (&bytes, 0..) |*b, i| b.* = @truncate(i + phase * 53 + chunk * 7);
            if (client) try data.writeAllWithOptions(&bytes, timeout) else try receive(&data, &bytes);
            for (&bytes) |*b| b.* ^= 0xa5;
            if (client) try receive(&data, &bytes) else try data.writeAllWithOptions(&bytes, timeout);
        }
        barrier();
        if (phase == 2 and deliveries() != before) return error.UnexpectedIce;
        if (phase % 2 == 1 and deliveries() - before < 32) return error.MissingIceTraffic;
    }
    try data.finishWrite();
    var last: [1]u8 = undefined;
    if (try data.readWithOptions(&last, timeout) != 0) return error.ExtraData;
    barrier();
}

export fn switchTest(side: u8, port: u16, ca: [*:0]const u8, automatic: c_int) c_int {
    switchRun(side, port, std.mem.span(ca), automatic != 0) catch |err| {
        std.debug.print("switch side {d} failed: {s}\n", .{ side, @errorName(err) });
        return 1;
    };
    return 0;
}

export fn meshTest(port: u16, ca: [*:0]const u8) c_int {
    @import("mesh.zig").run(port, std.mem.span(ca)) catch |err| {
        std.debug.print("ICE mesh failed: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}
