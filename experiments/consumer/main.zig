// Standalone external consumer regression for `octoii_net`.
// Imports ONLY the public `octoii_net` module via standard `zig build` dependency
// and exercises a generic length-prefixed framing layer over real dual-endpoint
// QUIC streams with mandatory hybrid KEX, PeerId/ALPN checks, fragmentation &
// coalescing, 32x32KiB bulk transfer, per-frame flow control, and clean FIN.
const std = @import("std");
const net = @import("octoii_net");

const protocol_alpn = "frame.demo/v1";
const unknown_alpn = "frame.demo/unknown";
const io_opts = net.IoOptions{ .timeout_ms = 5000 };
const max_frame_bytes: usize = 64 * 1024;

const FrameError = error{
    FrameTooLarge,
    UnexpectedEof,
    PayloadMismatch,
    UnexpectedFrameCount,
};

const FrameResult = union(enum) {
    frame: []u8,
    eof,
};

/// Write one generic length-prefixed frame: `[4-byte big-endian length][payload]`.
fn writeFrame(stream: *net.Stream, payload: []const u8) !void {
    if (payload.len > max_frame_bytes) return error.FrameTooLarge;
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, @intCast(payload.len), .big);
    try stream.writeAllWithOptions(&hdr, io_opts);
    if (payload.len > 0) {
        try stream.writeAllWithOptions(payload, io_opts);
    }
}

/// Read one generic length-prefixed frame into caller-owned `buf`.
/// Returns `.eof` ONLY when peer sends clean FIN on a frame boundary.
/// Returns `error.UnexpectedEof` if FIN arrives mid-header or mid-payload.
fn readFrame(stream: *net.Stream, buf: []u8) !FrameResult {
    var hdr: [4]u8 = undefined;
    var hdr_read: usize = 0;
    while (hdr_read < hdr.len) {
        const n = try stream.readWithOptions(hdr[hdr_read..], io_opts);
        if (n == 0) {
            if (hdr_read == 0) return .eof;
            return error.UnexpectedEof;
        }
        hdr_read += n;
    }
    const len: usize = std.mem.readInt(u32, &hdr, .big);
    if (len > max_frame_bytes or len > buf.len) return error.FrameTooLarge;

    var got: usize = 0;
    while (got < len) {
        const n = try stream.readWithOptions(buf[got..len], io_opts);
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
    return .{ .frame = buf[0..len] };
}

fn fillPattern(buf: []u8, seed: usize) void {
    for (buf, 0..) |*b, i| {
        b.* = @truncate((seed *% 37 +% i *% 13 +% 7) ^ (i >> 8));
    }
}

fn expectPattern(data: []const u8, seed: usize) !void {
    for (data, 0..) |b, i| {
        const want: u8 = @truncate((seed *% 37 +% i *% 13 +% 7) ^ (i >> 8));
        if (b != want) return error.PayloadMismatch;
    }
}

const AdmissionCtx = struct {
    allowed_peer: net.PeerId,
    expected_alpn: []const u8,
};

fn admitPeer(ctx_ptr: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id; const alpn = info.alpn;
    const ctx: *const AdmissionCtx = @ptrCast(@alignCast(ctx_ptr.?));
    if (peer.eql(ctx.allowed_peer) and std.mem.eql(u8, alpn, ctx.expected_alpn)) {
        return .admit;
    }
    return .deny;
}

/// Case 1: Fragmentation (splitting across length headers & payloads in tiny chunks)
/// and Coalescing (packing multiple frames in a single write).
fn testFragmentationAndCoalescing(
    io: std.Io,
    gpa: std.mem.Allocator,
    client_conn: *net.Connection,
    server_conn: *net.Connection,
) !void {
    var tx = try client_conn.openStream();
    defer tx.close();
    // Write a 1-byte trigger? No, send first fragmented bytes right away so stream opens.
    const frag_sizes = [_]usize{ 0, 1, 3, 7, 19, 257, 1500 };
    var wire = std.ArrayListUnmanaged(u8).empty;
    defer wire.deinit(gpa);

    for (frag_sizes, 0..) |sz, idx| {
        var hdr: [4]u8 = undefined;
        std.mem.writeInt(u32, &hdr, @intCast(sz), .big);
        try wire.appendSlice(gpa, &hdr);
        const start = wire.items.len;
        try wire.resize(gpa, start + sz);
        fillPattern(wire.items[start..], 100 + idx);
    }

    // Fragmentation: send serialized frames in irregular small chunks splitting
    // headers and payloads across writes, while server reads concurrently.
    var rx_err: ?anyerror = null;
    var group: std.Io.Group = .init;
    defer group.cancel(io);

    try group.concurrent(io, struct {
        fn run(s_conn: *net.Connection, sizes: []const usize, failure: *?anyerror) void {
            runInner(s_conn, sizes) catch |err| {
                failure.* = err;
            };
        }
        fn runInner(s_conn: *net.Connection, sizes: []const usize) !void {
            var rx = try s_conn.acceptStreamWithOptions(io_opts);
            defer rx.close();
            var buf: [4096]u8 = undefined;
            for (sizes, 0..) |expected_sz, idx| {
                const res = try readFrame(&rx, &buf);
                switch (res) {
                    .eof => return error.UnexpectedEof,
                    .frame => |payload| {
                        if (payload.len != expected_sz) return error.PayloadMismatch;
                        try expectPattern(payload, 100 + idx);
                    },
                }
            }
            // Coalescing reply: pack 16 frames of varying sizes into a single contiguous write.
            var reply_buf: [8192]u8 = undefined;
            var pos: usize = 0;
            for (0..16) |idx| {
                const sz: usize = (idx * 29) % 311;
                std.mem.writeInt(u32, reply_buf[pos..][0..4], @intCast(sz), .big);
                pos += 4;
                fillPattern(reply_buf[pos..][0..sz], 200 + idx);
                pos += sz;
            }
            try rx.writeAllWithOptions(reply_buf[0..pos], io_opts);
            try rx.finishWrite();
            // Confirm client FIN arrives cleanly after all fragmented frames.
            if (try readFrame(&rx, &buf) != .eof) return error.UnexpectedFrameCount;
        }
    }.run, .{ server_conn, &frag_sizes, &rx_err });

    const chunk_steps = [_]usize{ 1, 2, 1, 3, 1, 5, 2, 11, 1, 7, 13 };
    var offset: usize = 0;
    var step_i: usize = 0;
    while (offset < wire.items.len) {
        const chunk = @min(chunk_steps[step_i % chunk_steps.len], wire.items.len - offset);
        try tx.writeAllWithOptions(wire.items[offset..][0..chunk], io_opts);
        offset += chunk;
        step_i += 1;
    }
    try tx.finishWrite();

    // Decode all 16 coalesced reply frames + clean EOF on client side.
    var recv_buf: [4096]u8 = undefined;
    for (0..16) |idx| {
        const expected_sz: usize = (idx * 29) % 311;
        const res = try readFrame(&tx, &recv_buf);
        switch (res) {
            .eof => return error.UnexpectedEof,
            .frame => |payload| {
                if (payload.len != expected_sz) return error.PayloadMismatch;
                try expectPattern(payload, 200 + idx);
            },
        }
    }
    if (try readFrame(&tx, &recv_buf) != .eof) return error.UnexpectedFrameCount;

    try group.await(io);
    if (rx_err) |err| return err;
    std.debug.print("[ok] fragmentation (7 split frames) + coalescing (16 coalesced frames) + bidirectional FIN\n", .{});
}

/// Case 2: 32 x 32 KiB (1 MiB) framed bulk transfer over a single QUIC stream.
fn testBulk32x32KiB(
    io: std.Io,
    client_conn: *net.Connection,
    server_conn: *net.Connection,
) !void {
    const frame_count: usize = 32;
    const frame_size: usize = 32 * 1024;

    var tx = try client_conn.openStream();
    defer tx.close();

    var srv_err: ?anyerror = null;
    var group: std.Io.Group = .init;
    defer group.cancel(io);

    try group.concurrent(io, struct {
        fn run(s_conn: *net.Connection, failure: *?anyerror) void {
            runInner(s_conn) catch |err| {
                failure.* = err;
            };
        }
        fn runInner(s_conn: *net.Connection) !void {
            var rx = try s_conn.acceptStreamWithOptions(io_opts);
            defer rx.close();
            var buf: [frame_size]u8 = undefined;
            for (0..frame_count) |idx| {
                const res = try readFrame(&rx, &buf);
                switch (res) {
                    .eof => return error.UnexpectedEof,
                    .frame => |payload| {
                        if (payload.len != frame_size) return error.PayloadMismatch;
                        try expectPattern(payload, 1000 + idx);
                    },
                }
            }
            if (try readFrame(&rx, &buf) != .eof) return error.UnexpectedFrameCount;

            var ack: [4]u8 = undefined;
            std.mem.writeInt(u32, &ack, @intCast(frame_count), .big);
            try writeFrame(&rx, &ack);
            try rx.finishWrite();
        }
    }.run, .{ server_conn, &srv_err });

    var send_buf: [frame_size]u8 = undefined;
    for (0..frame_count) |idx| {
        fillPattern(&send_buf, 1000 + idx);
        try writeFrame(&tx, &send_buf);
    }
    try tx.finishWrite();

    var ack_buf: [16]u8 = undefined;
    const ack_res = try readFrame(&tx, &ack_buf);
    switch (ack_res) {
        .eof => return error.UnexpectedEof,
        .frame => |payload| {
            if (payload.len != 4 or std.mem.readInt(u32, payload[0..4], .big) != frame_count) {
                return error.PayloadMismatch;
            }
        },
    }
    if (try readFrame(&tx, &ack_buf) != .eof) return error.UnexpectedFrameCount;

    try group.await(io);
    if (srv_err) |err| return err;
    std.debug.print("[ok] bulk framed transfer: 32 x 32 KiB (1 MiB) + clean FIN\n", .{});
}

/// Case 3: Frame-by-frame flow control (credit-paced frames) and bounded
/// backpressure under tight per-stream queue budget.
fn testPerFrameFlowControl(
    io: std.Io,
    gpa: std.mem.Allocator,
    server_id: net.Identity,
    client_id: net.Identity,
) !void {
    const tight_limits = net.Limits{
        .max_queued_bytes = 64 * 1024,
        .max_queued_bytes_per_stream = 16 * 1024,
    };

    var server = try net.Endpoint.init(.{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .require_hybrid_kex = true,
        .limits = tight_limits,
    });
    defer server.deinit();

    var client = try net.Endpoint.initWithRuntime(
        .{ .io = io, .allocator = gpa },
        .{
            .identity = client_id,
            .require_hybrid_kex = true,
            .limits = tight_limits,
        },
    );
    defer client.deinit();

    var adm = AdmissionCtx{
        .allowed_peer = client.peerId(),
        .expected_alpn = protocol_alpn,
    };
    try server.registerProtocol(protocol_alpn, .{
        .admission_fn = admitPeer,
        .admission_ctx = &adm,
    });
    try client.enrollPeer(server.peerId(), &.{.{ .address = server.listenAddress().? }});

    var c_conn = try client.connectWithOptions(server.peerId(), protocol_alpn, .{ .timeout_ms = 5000 });
    defer c_conn.close();
    var s_conn = try server.acceptConnectionWithOptions(protocol_alpn, io_opts);
    defer s_conn.close();

    // Part A: Strict frame-by-frame credit-paced exchange (32 frames, ACK per frame).
    {
        var tx = try c_conn.openStream();
        defer tx.close();

        var srv_err: ?anyerror = null;
        var group: std.Io.Group = .init;
        defer group.cancel(io);

        try group.concurrent(io, struct {
            fn run(sc: *net.Connection, failure: *?anyerror) void {
                runInner(sc) catch |err| {
                    failure.* = err;
                };
            }
            fn runInner(sc: *net.Connection) !void {
                var rx = try sc.acceptStreamWithOptions(io_opts);
                defer rx.close();
                var buf: [(32 * 1024)]u8 = undefined;
                for (0..32) |seq| {
                    const res = try readFrame(&rx, &buf);
                    switch (res) {
                        .eof => return error.UnexpectedEof,
                        .frame => |payload| {
                            if (payload.len != (32 * 1024)) return error.PayloadMismatch;
                            try expectPattern(payload, 2000 + seq);
                        },
                    }
                    var credit: [4]u8 = undefined;
                    std.mem.writeInt(u32, &credit, @intCast(seq), .big);
                    try writeFrame(&rx, &credit);
                }
                if (try readFrame(&rx, &buf) != .eof) return error.UnexpectedFrameCount;
                try rx.finishWrite();
            }
        }.run, .{ &s_conn, &srv_err });

        var payload: [(32 * 1024)]u8 = undefined;
        var credit_buf: [16]u8 = undefined;
        for (0..32) |seq| {
            fillPattern(&payload, 2000 + seq);
            try writeFrame(&tx, &payload);
            const ack = try readFrame(&tx, &credit_buf);
            switch (ack) {
                .eof => return error.UnexpectedEof,
                .frame => |data| {
                    if (data.len != 4 or std.mem.readInt(u32, data[0..4], .big) != seq) {
                        return error.PayloadMismatch;
                    }
                },
            }
        }
        try tx.finishWrite();
        if (try readFrame(&tx, &credit_buf) != .eof) return error.UnexpectedFrameCount;

        try group.await(io);
        if (srv_err) |err| return err;
    }

    // Part B: Backpressure under slow frame-by-frame reader exceeding 8x per-stream queue budget.
    {
        const slow_frames: usize = 8;
        const slow_size: usize = 16 * 1024;
        var tx = try c_conn.openStream();
        defer tx.close();

        var srv_err: ?anyerror = null;
        var group: std.Io.Group = .init;
        defer group.cancel(io);

        try group.concurrent(io, struct {
            fn run(my_io: std.Io, sc: *net.Connection, failure: *?anyerror) void {
                runInner(my_io, sc) catch |err| {
                    failure.* = err;
                };
            }
            fn runInner(my_io: std.Io, sc: *net.Connection) !void {
                var rx = try sc.acceptStreamWithOptions(io_opts);
                defer rx.close();
                var buf: [slow_size]u8 = undefined;
                for (0..slow_frames) |idx| {
                    try my_io.sleep(.fromMilliseconds(25), .awake);
                    const res = try readFrame(&rx, &buf);
                    switch (res) {
                        .eof => return error.UnexpectedEof,
                        .frame => |payload| {
                            if (payload.len != slow_size) return error.PayloadMismatch;
                            try expectPattern(payload, 3000 + idx);
                        },
                    }
                }
                if (try readFrame(&rx, &buf) != .eof) return error.UnexpectedFrameCount;
                try rx.finishWrite();
            }
        }.run, .{ io, &s_conn, &srv_err });

        var payload: [slow_size]u8 = undefined;
        for (0..slow_frames) |idx| {
            fillPattern(&payload, 3000 + idx);
            try writeFrame(&tx, &payload);
            const snap = client.budgetSnapshot();
            if (snap.queued_bytes > tight_limits.max_queued_bytes) return error.QueueBudgetExceeded;
        }
        try tx.finishWrite();
        var eof_buf: [16]u8 = undefined;
        if (try readFrame(&tx, &eof_buf) != .eof) return error.UnexpectedFrameCount;

        try group.await(io);
        if (srv_err) |err| return err;
    }

    std.debug.print("[ok] per-frame flow control (32 x 32 KiB credit-paced frames + 8x16KiB backpressure under 16KiB stream cap)\n", .{});
}

/// Case 4: Truncated frame before FIN must be rejected with UnexpectedEof.
fn testTruncatedFrameBeforeFin(
    io: std.Io,
    client_conn: *net.Connection,
    server_conn: *net.Connection,
) !void {
    var tx = try client_conn.openStream();
    defer tx.close();

    var srv_err: ?anyerror = null;
    var group: std.Io.Group = .init;
    defer group.cancel(io);

    try group.concurrent(io, struct {
        fn run(sc: *net.Connection, failure: *?anyerror) void {
            runInner(sc) catch |err| {
                failure.* = err;
            };
        }
        fn runInner(sc: *net.Connection) !void {
            var rx = try sc.acceptStreamWithOptions(io_opts);
            defer rx.close();
            var buf: [256]u8 = undefined;
            if (readFrame(&rx, &buf)) |_| {
                return error.TruncatedFrameAccepted;
            } else |err| if (err != error.UnexpectedEof) return err;
            try rx.finishWrite();
        }
    }.run, .{ server_conn, &srv_err });

    // Advertise 100 bytes, write only 10 bytes, then send FIN.
    var bad_frame: [14]u8 = undefined;
    std.mem.writeInt(u32, bad_frame[0..4], 100, .big);
    @memset(bad_frame[4..], 0x42);
    try tx.writeAllWithOptions(&bad_frame, io_opts);
    try tx.finishWrite();

    var eof_buf: [16]u8 = undefined;
    if (try readFrame(&tx, &eof_buf) != .eof) return error.UnexpectedFrameCount;

    try group.await(io);
    if (srv_err) |err| return err;
    std.debug.print("[ok] truncated frame before FIN cleanly rejected as UnexpectedEof\n", .{});
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    const server_id = try net.Identity.fromSeed(@splat(0x21));
    const client_id = try net.Identity.fromSeed(@splat(0x22));
    const untrusted_id = try net.Identity.fromSeed(@splat(0x23));

    var server = try net.Endpoint.init(.{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .require_hybrid_kex = true,
    });
    defer server.deinit();

    var client = try net.Endpoint.initWithRuntime(
        .{ .io = io, .allocator = gpa },
        .{
            .identity = client_id,
            .require_hybrid_kex = true,
        },
    );
    defer client.deinit();

    var untrusted = try net.Endpoint.initWithRuntime(
        .{ .io = io, .allocator = gpa },
        .{
            .identity = untrusted_id,
            .require_hybrid_kex = true,
        },
    );
    defer untrusted.deinit();

    var adm = AdmissionCtx{
        .allowed_peer = client.peerId(),
        .expected_alpn = protocol_alpn,
    };
    try server.registerProtocol(protocol_alpn, .{
        .admission_fn = admitPeer,
        .admission_ctx = &adm,
    });

    const server_addr = server.listenAddress().?;
    try client.enrollPeer(server.peerId(), &.{.{ .address = server_addr }});
    try untrusted.enrollPeer(server.peerId(), &.{.{ .address = server_addr }});

    // Negative ALPN check: unregistered ALPN must fail.
    if (client.connectWithOptions(server.peerId(), unknown_alpn, .{ .timeout_ms = 2000 })) |bad| {
        var c = bad;
        c.close();
        return error.UnexpectedAlpnAccepted;
    } else |_| {}

    // Negative PeerId check: untrusted peer must be denied by admission.
    if (untrusted.connectWithOptions(server.peerId(), protocol_alpn, .{ .timeout_ms = 2000 })) |bad| {
        var c = bad;
        defer c.close();
        // Server closes post-handshake on admission denial; stream open/read must fail.
        var st = c.openStream() catch null;
        if (st) |*s| {
            defer s.close();
            var b: [1]u8 = undefined;
            if (s.readWithOptions(&b, .{ .timeout_ms = 2000 })) |_| {
                return error.UntrustedPeerAdmitted;
            } else |_| {}
        }
    } else |_| {}

    // Positive mutual-auth hybrid KEX connection with PeerId & ALPN verification.
    var client_conn = try client.connectWithOptions(server.peerId(), protocol_alpn, .{ .timeout_ms = 5000 });
    defer client_conn.close();
    var server_conn = try server.acceptConnectionWithOptions(protocol_alpn, io_opts);
    defer server_conn.close();

    if (!client_conn.peerId().eql(server.peerId())) return error.WrongServerPeerId;
    if (!server_conn.peerId().eql(client.peerId())) return error.WrongClientPeerId;
    if (!std.mem.eql(u8, client_conn.alpn(), protocol_alpn)) return error.WrongClientAlpn;
    if (!std.mem.eql(u8, server_conn.alpn(), protocol_alpn)) return error.WrongServerAlpn;
    std.debug.print("[ok] mutual-auth hybrid KEX (X25519MLKEM768), PeerId & ALPN verified (untrusted/unknown rejected)\n", .{});

    try testFragmentationAndCoalescing(io, gpa, &client_conn, &server_conn);
    try testBulk32x32KiB(io, &client_conn, &server_conn);
    try testTruncatedFrameBeforeFin(io, &client_conn, &server_conn);

    // Close primary handles and verify resource reclamation before tight-budget test.
    client_conn.close();
    server_conn.close();
    const snap = client.budgetSnapshot();
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0) {
        return error.ResourceLeak;
    }

    try testPerFrameFlowControl(io, gpa, server_id, client_id);
    std.debug.print("PASS: standalone consumer framing regression complete\n", .{});
}
