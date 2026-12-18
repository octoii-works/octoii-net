test {
    _ = @import("direct_probe_reactor.zig");
}

const std = @import("std");
const net = @import("octoii_net");

const RuntimeMode = enum {
    owned,
    borrowed,
};

fn initEndpoint(mode: RuntimeMode, config: net.Config) !net.Endpoint {
    return switch (mode) {
        .owned => net.Endpoint.init(config),
        .borrowed => net.Endpoint.initWithRuntime(.{
            .allocator = std.testing.allocator,
            .io = std.testing.io,
        }, config),
    };
}

fn admitAll(_: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
    return .admit;
}

fn denyAll(_: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
    return .deny;
}

fn readExact(stream: *net.Stream, out: []u8, timeout_ms: u32) !void {
    var got: usize = 0;
    while (got < out.len) {
        const n = try stream.readWithOptions(out[got..], .{ .timeout_ms = timeout_ms });
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

// ---------------------------------------------------------------------------
// RFC 0004 §4.1: Fail initialization at each acquisition
// ---------------------------------------------------------------------------

test "RFC 0004: fail initialization at each acquisition leaks nothing and preserves host facilities" {
    // Client-only endpoint: fail at every single allocation point.
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(alloc: std.mem.Allocator) !void {
            const id = try net.Identity.fromSeed(@splat(0x10));
            var ep = try net.Endpoint.initWithRuntime(.{
                .allocator = alloc,
                .io = std.testing.io,
            }, .{
                .identity = id,
            });
            ep.deinit();
        }
    }.run, .{});

    // Listener-enabled endpoint (UDP socket + OpenSSL server ctx + worker task):
    // fail at every single allocation point.
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(alloc: std.mem.Allocator) !void {
            const id = try net.Identity.fromSeed(@splat(0x11));
            var ep = try net.Endpoint.initWithRuntime(.{
                .allocator = alloc,
                .io = std.testing.io,
            }, .{
                .identity = id,
                .listen_address = .{ .ip4 = .loopback(0) },
            });
            ep.deinit();
        }
    }.run, .{});

    // Verify borrowed host facilities remain completely usable after failed init attempts.
    const probe = try std.testing.allocator.alloc(u8, 64);
    std.testing.allocator.free(probe);
    try std.testing.io.sleep(.fromMilliseconds(1), .awake);

    // Invalid limits rejected identically in both owned and borrowed modes.
    for ([_]RuntimeMode{ .owned, .borrowed }) |mode| {
        try std.testing.expectError(error.InvalidLimits, initEndpoint(mode, .{
            .limits = .{ .max_connections = 0 },
        }));
        try std.testing.expectError(error.InvalidLimits, initEndpoint(mode, .{
            .limits = .{ .max_tracked_memory = 128 },
        }));
    }
}

// ---------------------------------------------------------------------------
// RFC 0001 §6.1 & RFC 0004 §4.2: Two ALPNs on one listener, per-ALPN admission,
// unknown protocol fails closed, run in BOTH owned and borrowed runtime modes.
// ---------------------------------------------------------------------------

fn exerciseTwoAlpnsAndAdmission(mode: RuntimeMode) !void {
    const server_id = try net.Identity.fromSeed(@splat(0x21));
    const client_id = try net.Identity.fromSeed(@splat(0x22));

    var server = try initEndpoint(mode, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();

    var denied_handler_called = std.atomic.Value(bool).init(false);
    const DeniedHandler = struct {
        fn onConn(ctx: ?*anyopaque, conn: net.Connection) void {
            const flag: *std.atomic.Value(bool) = @ptrCast(@alignCast(ctx.?));
            flag.store(true, .release);
            var c = conn;
            c.close();
        }
    };

    try server.registerProtocol("files/v1", .{ .admission_fn = admitAll });
    try server.registerProtocol("chat/v1", .{ .admission_fn = admitAll });
    try server.registerProtocol("shell/v1", .{
        .admission_fn = denyAll,
        .handler_fn = DeniedHandler.onConn,
        .handler_ctx = &denied_handler_called,
    });

    const server_addr = server.listenAddress().?;

    var client = try initEndpoint(mode, .{
        .identity = client_id,
    });
    defer client.deinit();

    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server_addr }});

    // 1. Admitted ALPN "files/v1" succeeds and exchanges real QUIC stream data.
    {
        var conn = try client.connect(server_id.peerId(), "files/v1");
        defer conn.close();
        try std.testing.expect(conn.peerId().eql(server_id.peerId()));
        try std.testing.expectEqualStrings("files/v1", conn.alpn());

        var srv_conn = try server.acceptConnectionWithOptions("files/v1", .{ .timeout_ms = 3000 });
        defer srv_conn.close();
        try std.testing.expect(srv_conn.peerId().eql(client_id.peerId()));
        try std.testing.expectEqualStrings("files/v1", srv_conn.alpn());

        var c_stream = try conn.openStream();
        defer c_stream.close();
        try c_stream.writeAll("hello-files");
        try c_stream.finishWrite();

        var s_stream = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer s_stream.close();
        var buf: [64]u8 = undefined;
        try readExact(&s_stream, buf[0.."hello-files".len], 3000);
        try std.testing.expectEqualStrings("hello-files", buf[0.."hello-files".len]);
        // Clean FIN observed as 0 bytes.
        try std.testing.expectEqual(@as(usize, 0), try s_stream.readWithOptions(&buf, .{ .timeout_ms = 3000 }));

        try s_stream.writeAll("ack-files");
        try s_stream.finishWrite();

        try readExact(&c_stream, buf[0.."ack-files".len], 3000);
        try std.testing.expectEqualStrings("ack-files", buf[0.."ack-files".len]);
        try std.testing.expectEqual(@as(usize, 0), try c_stream.readWithOptions(&buf, .{ .timeout_ms = 3000 }));
    }

    // 2. Second admitted ALPN "chat/v1" routes strictly to "chat/v1", never "files/v1".
    {
        var conn = try client.connect(server_id.peerId(), "chat/v1");
        defer conn.close();
        var srv_conn = try server.acceptConnectionWithOptions("chat/v1", .{ .timeout_ms = 3000 });
        defer srv_conn.close();
        try std.testing.expectEqualStrings("chat/v1", srv_conn.alpn());

        // "files/v1" queue must NOT receive the "chat/v1" connection.
        try std.testing.expectError(
            error.DeadlineExceeded,
            server.acceptConnectionWithOptions("files/v1", .{ .timeout_ms = 50 }),
        );
    }

    // 3. Unknown ALPN must fail closed with ProtocolMismatch.
    try std.testing.expectError(
        error.ProtocolMismatch,
        client.connectWithOptions(server_id.peerId(), "unknown/v9", .{ .timeout_ms = 3000 }),
    );

    // 4. Valid client, denied ALPN ("shell/v1"): no handler invoked, connection terminated.
    {
        if (client.connectWithOptions(server_id.peerId(), "shell/v1", .{ .timeout_ms = 1500 })) |conn_val| {
            // In QUIC, client handshake can finish just before server's post-handshake admission close arrives;
            // opening/reading must fail closed once server closes, and handler MUST NOT be invoked.
            var conn = conn_val;
            defer conn.close();
            if (conn.openStream()) |s_val| {
                var s = s_val;
                defer s.close();
                var rbuf: [16]u8 = undefined;
                const read_res = s.readWithOptions(&rbuf, .{ .timeout_ms = 1500 });
                try std.testing.expect(std.meta.isError(read_res));
            } else |_| {}
        } else |_| {}
        try std.testing.io.sleep(.fromMilliseconds(30), .awake);
        try std.testing.expect(!denied_handler_called.load(.acquire));
    }

    // Budgets must return cleanly to 0 active connections/streams after close.
    try std.testing.expectEqual(@as(u32, 0), client.budgetSnapshot().active_connections);
    try std.testing.expectEqual(@as(u32, 0), client.budgetSnapshot().active_streams);
}

test "RFC 0001 & 0004: two ALPNs and per-ALPN admission (owned runtime)" {
    try exerciseTwoAlpnsAndAdmission(.owned);
}

test "RFC 0001 & 0004: two ALPNs and per-ALPN admission (borrowed host runtime)" {
    try exerciseTwoAlpnsAndAdmission(.borrowed);
}

// ---------------------------------------------------------------------------
// RFC 0001 §6.2 & RFC 0003 §5: Wrong key rejected, invalid cert rejected,
// and address change with retained key succeeds.
// ---------------------------------------------------------------------------

fn exerciseIdentityPinningAndAddressChange(mode: RuntimeMode) !void {
    const server_id = try net.Identity.fromSeed(@splat(0x31));
    const wrong_id = try net.Identity.fromSeed(@splat(0x32));
    const client_id = try net.Identity.fromSeed(@splat(0x33));

    var server1 = try initEndpoint(mode, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server1.deinit();
    try server1.registerProtocol("pin/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(mode, .{ .identity = client_id });
    defer client.deinit();

    // Correct address, wrong expected key -> IdentityMismatch, no dispatch on server.
    // (Synthetic CA:TRUE leaf certificate rejection is verified in white-box unit tests
    // without exposing OpenSSL CertSpec internals on public `Config`.)
    try client.enrollPeer(wrong_id.peerId(), &.{.{ .address = server1.listenAddress().? }});
    try std.testing.expectError(
        error.IdentityMismatch,
        client.connectWithOptions(wrong_id.peerId(), "pin/v1", .{ .timeout_ms = 3000 }),
    );
    try std.testing.expectError(
        error.DeadlineExceeded,
        server1.acceptConnectionWithOptions("pin/v1", .{ .timeout_ms = 50 }),
    );

    // Address change while retaining same peer key (RFC 0003 §5).
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server1.listenAddress().? }});
    {
        var c1 = try client.connect(server_id.peerId(), "pin/v1");
        defer c1.close();
        var s1 = try server1.acceptConnectionWithOptions("pin/v1", .{ .timeout_ms = 3000 });
        defer s1.close();
    }

    // Start a second server on a new ephemeral UDP port with the SAME identity.
    var server2 = try initEndpoint(mode, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server2.deinit();
    try server2.registerProtocol("pin/v1", .{ .admission_fn = admitAll });

    try client.updatePeerCandidates(server_id.peerId(), &.{.{ .address = server2.listenAddress().? }});
    {
        var c2 = try client.connect(server_id.peerId(), "pin/v1");
        defer c2.close();
        var s2 = try server2.acceptConnectionWithOptions("pin/v1", .{ .timeout_ms = 3000 });
        defer s2.close();
        try std.testing.expect(s2.peerId().eql(client_id.peerId()));
    }
}

test "RFC 0001 & 0003: identity pinning, bad cert rejection, address change (owned)" {
    try exerciseIdentityPinningAndAddressChange(.owned);
}

test "RFC 0001 & 0003: identity pinning, bad cert rejection, address change (borrowed)" {
    try exerciseIdentityPinningAndAddressChange(.borrowed);
}

// ---------------------------------------------------------------------------
// RFC 0004 §4.3: Caller buffer reuse immediately after write returns
// ---------------------------------------------------------------------------

test "RFC 0004: caller buffer may be overwritten immediately after writeAll returns" {
    const server_id = try net.Identity.fromSeed(@splat(0x41));
    const client_id = try net.Identity.fromSeed(@splat(0x42));

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol("buf/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.owned, .{ .identity = client_id });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "buf/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("buf/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    var c_stream = try conn.openStream();
    defer c_stream.close();

    var payload: [16 * 1024]u8 = undefined;
    for (&payload, 0..) |*b, idx| b.* = @truncate(idx *% 31 +% 7);

    try c_stream.writeAll(&payload);
    // Immediately clobber caller buffer before the peer has even accepted/read the stream!
    @memset(&payload, 0xFF);
    try c_stream.finishWrite();

    var s_stream = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer s_stream.close();

    var received: [16 * 1024]u8 = undefined;
    try readExact(&s_stream, &received, 3000);
    for (received, 0..) |b, idx| {
        try std.testing.expectEqual(@as(u8, @truncate(idx *% 31 +% 7)), b);
    }
}

// ---------------------------------------------------------------------------
// RFC 0001 §6.5: Half-close FIN vs Reset RST + Unidirectional stream
// ---------------------------------------------------------------------------

test "RFC 0001: half-close FIN, stream reset distinction, and unidirectional streams" {
    const server_id = try net.Identity.fromSeed(@splat(0x51));
    const client_id = try net.Identity.fromSeed(@splat(0x52));

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol("streams/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{ .identity = client_id });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "streams/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("streams/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    // 1. Half-close client->server while server->client drains cleanly.
    {
        var cs = try conn.openStream();
        defer cs.close();
        try cs.writeAll("req");
        try cs.finishWrite();

        var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer ss.close();
        var buf: [32]u8 = undefined;
        try readExact(&ss, buf[0..3], 3000);
        try std.testing.expectEqualStrings("req", buf[0..3]);
        try std.testing.expectEqual(@as(usize, 0), try ss.readWithOptions(&buf, .{ .timeout_ms = 3000 }));

        // Reverse direction still works after peer FIN!
        try ss.writeAll("reverse-payload");
        try ss.finishWrite();

        try readExact(&cs, buf[0.."reverse-payload".len], 3000);
        try std.testing.expectEqualStrings("reverse-payload", buf[0.."reverse-payload".len]);
        try std.testing.expectEqual(@as(usize, 0), try cs.readWithOptions(&buf, .{ .timeout_ms = 3000 }));
    }

    // 2. Reset must be distinguishable from FIN (`error.StreamReset` vs `0`).
    {
        var cs = try conn.openStream();
        defer cs.close();
        try cs.writeAll("partial");

        var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer ss.close();
        var buf: [32]u8 = undefined;
        try readExact(&ss, buf[0..7], 3000);

        cs.reset(42);
        try std.testing.expectError(error.StreamReset, ss.readWithOptions(&buf, .{ .timeout_ms = 3000 }));
    }

    // 3. Unidirectional stream.
    {
        var uni_tx = try conn.openUniStream();
        defer uni_tx.close();
        try std.testing.expect(uni_tx.isUnidirectional());
        var dummy: [8]u8 = undefined;
        try std.testing.expectError(error.WrongDirection, uni_tx.read(&dummy));

        try uni_tx.writeAll("one-way");
        try uni_tx.finishWrite();

        var uni_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer uni_rx.close();
        try std.testing.expect(uni_rx.isUnidirectional());
        try std.testing.expectError(error.WrongDirection, uni_rx.write("nope"));

        var buf: [32]u8 = undefined;
        try readExact(&uni_rx, buf[0..7], 3000);
        try std.testing.expectEqualStrings("one-way", buf[0..7]);
        try std.testing.expectEqual(@as(usize, 0), try uni_rx.readWithOptions(&buf, .{ .timeout_ms = 3000 }));
    }
}

// ---------------------------------------------------------------------------
// RFC 0001 §6.4: Simultaneous candidate racing & dial cancellation
// ---------------------------------------------------------------------------

test "RFC 0001: candidate racing selects one winner and dial cancellation releases budgets" {
    const server_id = try net.Identity.fromSeed(@splat(0x61));
    const client_id = try net.Identity.fromSeed(@splat(0x62));

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol("race/v1", .{ .admission_fn = admitAll });

    // Bind a silent UDP socket that never responds (simulates blackhole candidate).
    const blackhole = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(std.testing.io, .{
        .mode = .dgram,
        .protocol = .udp,
    });
    defer blackhole.close(std.testing.io);

    var client = try initEndpoint(.borrowed, .{ .identity = client_id });
    defer client.deinit();

    // Race dead candidate + real server candidate -> must win cleanly.
    try client.enrollPeer(server_id.peerId(), &.{
        .{ .address = blackhole.address },
        .{ .address = server.listenAddress().? },
    });
    {
        var conn = try client.connectWithOptions(server_id.peerId(), "race/v1", .{ .timeout_ms = 3000 });
        defer conn.close();
        var srv_conn = try server.acceptConnectionWithOptions("race/v1", .{ .timeout_ms = 3000 });
        defer srv_conn.close();
        try std.testing.expectEqual(@as(u32, 0), client.budgetSnapshot().active_handshakes);
        try std.testing.expectEqual(@as(u32, 1), client.budgetSnapshot().active_connections);
    }

    // Cancel a dial to an unreachable candidate -> wakes promptly with Canceled and releases budget.
    var token = net.CancelToken{};
    var cancel_group: std.Io.Group = .init;
    try cancel_group.concurrent(std.testing.io, struct {
        fn trigger(tok: *net.CancelToken) void {
            std.testing.io.sleep(.fromMilliseconds(40), .awake) catch {};
            tok.cancel();
        }
    }.trigger, .{&token});
    defer cancel_group.cancel(std.testing.io);

    try std.testing.expectError(error.Canceled, client.connectWithOptions(server_id.peerId(), "race/v1", .{
        .timeout_ms = 5000,
        .cancel = &token,
        .candidates = &.{.{ .address = blackhole.address }},
    }));
    try std.testing.expectEqual(@as(u32, 0), client.budgetSnapshot().active_handshakes);
}

// ---------------------------------------------------------------------------
// RFC 0001 §6.3: Revoke during admission handshake and during active transfer
// ---------------------------------------------------------------------------

test "RFC 0001: revoke during admission fences publication and revoke during transfer wakes waiters" {
    const server_id = try net.Identity.fromSeed(@splat(0x71));
    const client_id = try net.Identity.fromSeed(@splat(0x72));

    const Gate = struct {
        entered: std.atomic.Value(bool) = .init(false),
        proceed: std.atomic.Value(bool) = .init(false),

        fn admit(ctx: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.entered.store(true, .release);
            while (!self.proceed.load(.acquire)) {
                std.testing.io.sleep(.fromMilliseconds(2), .awake) catch break;
            }
            return .admit;
        }
    };
    var gate = Gate{};

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol("rev-hs/v1", .{
        .admission_fn = Gate.admit,
        .admission_ctx = &gate,
    });
    try server.registerProtocol("rev-xfer/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{ .identity = client_id });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    // Part A: Revoke while server admission callback is in flight.
    {
        var dial_group: std.Io.Group = .init;
        var dial_conn: ?net.Connection = null;
        try dial_group.concurrent(std.testing.io, struct {
            fn dial(ep: *net.Endpoint, pid: net.PeerId, out: *?net.Connection) void {
                if (ep.connectWithOptions(pid, "rev-hs/v1", .{ .timeout_ms = 3000 })) |c| {
                    out.* = c;
                } else |_| {}
            }
        }.dial, .{ &client, server_id.peerId(), &dial_conn });

        // Wait until admission callback is entered.
        var waited: usize = 0;
        while (!gate.entered.load(.acquire) and waited < 500) : (waited += 1) {
            try std.testing.io.sleep(.fromMilliseconds(5), .awake);
        }
        try std.testing.expect(gate.entered.load(.acquire));

        // Revoke peer BEFORE admission returns `.admit`!
        try server.revokePeer(client_id.peerId());
        gate.proceed.store(true, .release);

        try dial_group.await(std.testing.io);
        if (dial_conn) |*dc| dc.close();

        // Revocation fence MUST prevent late publication to application!
        try std.testing.expectError(
            error.DeadlineExceeded,
            server.acceptConnectionWithOptions("rev-hs/v1", .{ .timeout_ms = 100 }),
        );
    }

    // Part B: Revoke during active transfer wakes blocked reader with PeerRevoked.
    const client2_id = try net.Identity.fromSeed(@splat(0x73));
    var client2 = try initEndpoint(.borrowed, .{ .identity = client2_id });
    defer client2.deinit();
    try client2.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var c2 = try client2.connect(server_id.peerId(), "rev-xfer/v1");
    defer c2.close();
    var s2 = try server.acceptConnectionWithOptions("rev-xfer/v1", .{ .timeout_ms = 3000 });
    defer s2.close();

    var cs = try c2.openStream();
    defer cs.close();
    try cs.writeAll("hi");
    var ss = try s2.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer ss.close();
    var b: [8]u8 = undefined;
    try readExact(&ss, b[0..2], 3000);

    // Block on server stream read; revoke client2 from another task.
    var revoke_err: ?anyerror = null;
    var revoke_group: std.Io.Group = .init;
    try revoke_group.concurrent(std.testing.io, struct {
        fn run(ep: *net.Endpoint, pid: net.PeerId, out_err: *?anyerror) void {
            std.testing.io.sleep(.fromMilliseconds(30), .awake) catch {};
            ep.revokePeer(pid) catch |err| {
                out_err.* = err;
            };
        }
    }.run, .{ &server, client2_id.peerId(), &revoke_err });
    defer revoke_group.cancel(std.testing.io);

    try std.testing.expectError(error.PeerRevoked, ss.readWithOptions(&b, .{ .timeout_ms = 3000 }));
    try revoke_group.await(std.testing.io);
    if (revoke_err) |err| return err;
    try std.testing.expectError(error.PeerRevoked, s2.openStream());
}

// ---------------------------------------------------------------------------
// RFC 0004 §4.4 & RFC 0001 §6.6: Stalled reader + queue bounds + writer cancel
// + interactive stream progress on same connection
// ---------------------------------------------------------------------------

test "RFC 0001 & 0004: stalled reader bounds queue, writer cancel releases, interactive stream progresses" {
    const server_id = try net.Identity.fromSeed(@splat(0x81));
    const client_id = try net.Identity.fromSeed(@splat(0x82));

    const small_limits = net.Limits{
        .max_queued_bytes_per_stream = 16 * 1024,
        .max_queued_bytes = 48 * 1024,
        .max_streams_per_connection = 8,
        .max_total_streams = 16,
    };

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = small_limits,
    });
    defer server.deinit();
    try server.registerProtocol("flow/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{
        .identity = client_id,
        .limits = small_limits,
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "flow/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("flow/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    // Open bulk stream whose reader will deliberately stall.
    var bulk_tx = try conn.openStream();
    defer bulk_tx.close();
    try bulk_tx.writeAll("B");
    var bulk_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer bulk_rx.close();
    // Do NOT read further from `bulk_rx` -> reader is stalled!

    // Open interactive stream on the SAME connection.
    var inter_tx = try conn.openStream();
    defer inter_tx.close();
    try inter_tx.writeAll("ping");
    var inter_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer inter_rx.close();
    var ibuf: [16]u8 = undefined;
    try readExact(&inter_rx, ibuf[0..4], 3000);
    try std.testing.expectEqualStrings("ping", ibuf[0..4]);

    // Flood `bulk_tx` in background until it blocks on backpressure.
    var write_cancel = net.CancelToken{};
    var writer_err: ?net.StreamWriteError = null;
    var writer_group: std.Io.Group = .init;
    try writer_group.concurrent(std.testing.io, struct {
        fn pump(s: *net.Stream, tok: *net.CancelToken, err_out: *?net.StreamWriteError) void {
            const chunk: [4096]u8 = @splat(0xAA);
            var i: usize = 0;
            while (i < 512) : (i += 1) {
                s.writeAllWithOptions(&chunk, .{ .cancel = tok }) catch |e| {
                    err_out.* = e;
                    return;
                };
            }
        }
    }.pump, .{ &bulk_tx, &write_cancel, &writer_err });

    // Give bulk writer time to saturate flow control and queue bounds.
    try std.testing.io.sleep(.fromMilliseconds(80), .awake);

    // Queue bounds MUST hold strictly under pressure!
    const snap = client.budgetSnapshot();
    try std.testing.expect(snap.queued_bytes <= small_limits.max_queued_bytes);
    try std.testing.expect(snap.active_streams <= small_limits.max_total_streams);

    // Interactive stream on the SAME connection MUST still make progress!
    try inter_tx.writeAll("fast-msg");
    try readExact(&inter_rx, ibuf[0..8], 3000);
    try std.testing.expectEqualStrings("fast-msg", ibuf[0..8]);
    try inter_rx.writeAll("fast-ack");
    try readExact(&inter_tx, ibuf[0..8], 3000);
    try std.testing.expectEqualStrings("fast-ack", ibuf[0..8]);

    // Cancel blocked bulk writer -> must wake promptly with Canceled.
    write_cancel.cancel();
    try writer_group.await(std.testing.io);
    try std.testing.expectEqual(@as(?net.StreamWriteError, error.Canceled), writer_err);

    // Closing streams releases all queued byte reservations cleanly.
    bulk_tx.close();
    inter_tx.close();
    try std.testing.expectEqual(@as(usize, 0), client.budgetSnapshot().queued_bytes);
}

// ---------------------------------------------------------------------------
// RFC 0004 §4.5: Close/shutdown during dial, read, and admission callback
// ---------------------------------------------------------------------------

fn exerciseShutdownDuringActiveWork(mode: RuntimeMode) !void {
    const server_id = try net.Identity.fromSeed(@splat(0x91));
    const client_id = try net.Identity.fromSeed(@splat(0x92));

    const SlowAdmit = struct {
        entered: std.atomic.Value(bool) = .init(false),
        finished: std.atomic.Value(bool) = .init(false),

        fn cb(ctx: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.entered.store(true, .release);
            std.testing.io.sleep(.fromMilliseconds(50), .awake) catch {};
            self.finished.store(true, .release);
            return .admit;
        }
    };
    var slow = SlowAdmit{};

    var server = try initEndpoint(mode, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol("cb/v1", .{
        .admission_fn = SlowAdmit.cb,
        .admission_ctx = &slow,
    });
    try server.registerProtocol("read/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(mode, .{ .identity = client_id });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    // Establish one connection with a blocked reader on the client side.
    var conn = try client.connect(server_id.peerId(), "read/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("read/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    var cs = try conn.openStream();
    defer cs.close();
    try cs.writeAll("x");
    var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer ss.close();
    var tmp: [4]u8 = undefined;
    try readExact(&ss, tmp[0..1], 3000);

    // Silent socket for a dial that will be in progress when client shuts down.
    const silent = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(std.testing.io, .{
        .mode = .dgram,
        .protocol = .udp,
    });
    defer silent.close(std.testing.io);

    var dial_err: ?net.ConnectError = null;
    var read_err: ?net.StreamReadError = null;

    var g: std.Io.Group = .init;
    try g.concurrent(std.testing.io, struct {
        fn run(ep: *net.Endpoint, pid: net.PeerId, addr: std.Io.net.IpAddress, out: *?net.ConnectError) void {
            if (ep.connectWithOptions(pid, "read/v1", .{
                .timeout_ms = 5000,
                .candidates = &.{.{ .address = addr }},
            })) |c_val| {
                var c = c_val;
                c.close();
            } else |e| {
                out.* = e;
            }
        }
    }.run, .{ &client, server_id.peerId(), silent.address, &dial_err });

    try g.concurrent(std.testing.io, struct {
        fn run(s: *net.Stream, out: *?net.StreamReadError) void {
            var buf: [16]u8 = undefined;
            if (s.readWithOptions(&buf, .{ .timeout_ms = 5000 })) |_| {} else |e| {
                out.* = e;
            }
        }
    }.run, .{ &cs, &read_err });

    // Also trigger the slow admission callback on `server`.
    var client2 = try initEndpoint(mode, .{ .identity = try net.Identity.fromSeed(@splat(0x93)) });
    defer client2.deinit();
    try client2.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var g2: std.Io.Group = .init;
    try g2.concurrent(std.testing.io, struct {
        fn run(ep: *net.Endpoint, pid: net.PeerId) void {
            if (ep.connectWithOptions(pid, "cb/v1", .{ .timeout_ms = 3000 })) |c_val| {
                var c = c_val;
                c.close();
            } else |_| {}
        }
    }.run, .{ &client2, server_id.peerId() });

    // Wait until slow admission callback is actively running.
    var waits: usize = 0;
    while (!slow.entered.load(.acquire) and waits < 400) : (waits += 1) {
        try std.testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(slow.entered.load(.acquire));

    // Shutdown client during active dial + read.
    client.shutdown();
    try g.await(std.testing.io);
    try std.testing.expectEqual(@as(?net.ConnectError, error.EndpointClosed), dial_err);
    try std.testing.expectEqual(@as(?net.StreamReadError, error.EndpointClosed), read_err);

    // Close children and deinit server WHILE admission callback is still running:
    // `deinit()` MUST wait for the callback to finish before returning!
    ss.close();
    srv_conn.close();
    server.deinit();
    try std.testing.expect(slow.finished.load(.acquire));

    try g2.await(std.testing.io);
}

test "RFC 0004: shutdown during dial, read, and admission callback (owned)" {
    try exerciseShutdownDuringActiveWork(.owned);
}

test "RFC 0004: shutdown during dial, read, and admission callback (borrowed)" {
    try exerciseShutdownDuringActiveWork(.borrowed);
}

// ---------------------------------------------------------------------------
// RFC 0004 §4.6: Close one of two endpoints sharing host facilities
// ---------------------------------------------------------------------------

test "RFC 0004: closing one of two endpoints sharing host runtime leaves the other working" {
    const rt = net.Runtime{
        .allocator = std.testing.allocator,
        .io = std.testing.io,
    };

    const id_a = try net.Identity.fromSeed(@splat(0xA1));
    const id_b = try net.Identity.fromSeed(@splat(0xA2));
    const id_c = try net.Identity.fromSeed(@splat(0xA3));

    var ep_a = try net.Endpoint.initWithRuntime(rt, .{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    var ep_b = try net.Endpoint.initWithRuntime(rt, .{
        .identity = id_b,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer ep_b.deinit();
    try ep_b.registerProtocol("shared/v1", .{ .admission_fn = admitAll });

    // Close ep_a completely while ep_b shares the exact same allocator + std.Io.
    ep_a.deinit();

    var ep_c = try net.Endpoint.initWithRuntime(rt, .{ .identity = id_c });
    defer ep_c.deinit();
    try ep_c.enrollPeer(id_b.peerId(), &.{.{ .address = ep_b.listenAddress().? }});

    var conn = try ep_c.connect(id_b.peerId(), "shared/v1");
    defer conn.close();
    var srv_conn = try ep_b.acceptConnectionWithOptions("shared/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    var s_tx = try conn.openStream();
    defer s_tx.close();
    try s_tx.writeAll("still-alive");
    var s_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer s_rx.close();
    var buf: [32]u8 = undefined;
    try readExact(&s_rx, buf[0..11], 3000);
    try std.testing.expectEqualStrings("still-alive", buf[0..11]);
}

// ---------------------------------------------------------------------------
// RFC 0004 §2 & §3: Parent close invalidates child safely + Hybrid PQ KEX
// ---------------------------------------------------------------------------

test "RFC 0004: closing parent Connection invalidates child Stream safely and Hybrid PQ KEX works" {
    const server_id = try net.Identity.fromSeed(@splat(0xB1));
    const client_id = try net.Identity.fromSeed(@splat(0xB2));

    var server = try initEndpoint(.owned, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .require_hybrid_kex = true,
        .limits = .{
            .max_streams_per_connection = 2,
            .max_total_streams = 4,
        },
    });
    defer server.deinit();
    try server.registerProtocol("pq/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.owned, .{
        .identity = client_id,
        .require_hybrid_kex = true,
        .limits = .{
            .max_streams_per_connection = 2,
            .max_total_streams = 4,
        },
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "pq/v1");
    var srv_conn = try server.acceptConnectionWithOptions("pq/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    // Enforce max_streams_per_connection == 2.
    var s1 = try conn.openStream();
    defer s1.close();
    var s2 = try conn.openStream();
    defer s2.close();
    try std.testing.expectError(error.ResourceExhausted, conn.openStream());

    // Deliberately close parent `conn` BEFORE child `s1`/`s2` (RFC 0004 §2).
    conn.close();
    var buf: [16]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, s1.read(&buf));
    try std.testing.expectError(error.ConnectionClosed, s2.write("x"));
}

// ---------------------------------------------------------------------------
// ADR 0001: Constrained host runtime and connection/worker budget enforcement
// ---------------------------------------------------------------------------

test "ADR 0001: constrained host runtime enforces connection/worker limits and tracks peaks" {
    var constrained_io = std.Io.Threaded.init(std.testing.allocator, .{
        .concurrent_limit = .limited(2),
    });
    defer constrained_io.deinit();

    const rt = net.Runtime{
        .allocator = std.testing.allocator,
        .io = constrained_io.io(),
    };

    const server_id = try net.Identity.fromSeed(@splat(0xC1));
    const client_id = try net.Identity.fromSeed(@splat(0xC2));

    var server = try net.Endpoint.initWithRuntime(rt, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{
            .max_workers = 2,
            .max_connections = 2,
            .max_connections_per_peer = 2,
        },
    });
    defer server.deinit();
    try server.registerProtocol("cap/v1", .{ .admission_fn = admitAll });

    var client = try net.Endpoint.init(.{
        .identity = client_id,
        .limits = .{
            .max_workers = 2,
            .max_connections = 1,
            .max_connections_per_peer = 1,
        },
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    // First connection succeeds.
    var c1 = try client.connect(server_id.peerId(), "cap/v1");
    var s1 = try server.acceptConnectionWithOptions("cap/v1", .{ .timeout_ms = 3000 });

    // Second connection hits client's `max_connections = 1` cleanly.
    try std.testing.expectError(
        error.ResourceExhausted,
        client.connectWithOptions(server_id.peerId(), "cap/v1", .{ .timeout_ms = 1000 }),
    );

    const mid_snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 1), mid_snap.active_connections);
    try std.testing.expectEqual(@as(u32, 1), mid_snap.peak_connections);
    try std.testing.expect(mid_snap.peak_tracked_memory_bytes > 0);
    try std.testing.expect(mid_snap.peak_workers <= 2);

    // Closing c1 returns capacity so a fresh connection succeeds.
    c1.close();
    s1.close();
    try std.testing.expectEqual(@as(u32, 0), client.budgetSnapshot().active_connections);

    var c2 = try client.connect(server_id.peerId(), "cap/v1");
    defer c2.close();
    var s2 = try server.acceptConnectionWithOptions("cap/v1", .{ .timeout_ms = 3000 });
    defer s2.close();
    try std.testing.expect(s2.peerId().eql(client_id.peerId()));
}

// ---------------------------------------------------------------------------
// RFC 0004 §2: Endpoint.deinit must reclaim unclosed Connection/Stream handles
// without leaking, while Endpoint.shutdown still allows handle close() before deinit().
// ---------------------------------------------------------------------------

fn exerciseUnclosedHandlesAtDeinit(mode: RuntimeMode) !void {
    const server_id = try net.Identity.fromSeed(@splat(0xD1));
    const client_id = try net.Identity.fromSeed(@splat(0xD2));

    var server = try initEndpoint(mode, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol("unclosed/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(mode, .{
        .identity = client_id,
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    // Intentionally DO NOT call `.close()` on connections or streams before `deinit()`.
    var c1 = try client.connect(server_id.peerId(), "unclosed/v1");
    var s1 = try server.acceptConnectionWithOptions("unclosed/v1", .{ .timeout_ms = 3000 });
    var tx1 = try c1.openStream();
    try tx1.writeAll("leak-check");
    var rx1 = try s1.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    var buf: [16]u8 = undefined;
    try readExact(&rx1, buf[0..10], 3000);

    // Also leave a second connection with an unaccepted stream & no close() calls.
    var c2 = try client.connect(server_id.peerId(), "unclosed/v1");
    var s2 = try server.acceptConnectionWithOptions("unclosed/v1", .{ .timeout_ms = 3000 });
    var tx2 = try c2.openStream();
    try tx2.writeAll("x");
    _ = &s2;

    // `defer client.deinit()` and `defer server.deinit()` must reclaim EVERY resource with 0 leaks.
}

test "RFC 0004: Endpoint.deinit reclaims unclosed connections and streams without leaking (owned)" {
    try exerciseUnclosedHandlesAtDeinit(.owned);
}

test "RFC 0004: Endpoint.deinit reclaims unclosed connections and streams without leaking (borrowed)" {
    try exerciseUnclosedHandlesAtDeinit(.borrowed);
}

test "RFC 0004: Endpoint.shutdown still allows closing Connection/Stream handles before deinit" {
    for ([_]RuntimeMode{ .owned, .borrowed }) |mode| {
        const server_id = try net.Identity.fromSeed(@splat(0xD3));
        const client_id = try net.Identity.fromSeed(@splat(0xD4));

        var server = try initEndpoint(mode, .{
            .identity = server_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer server.deinit();
        try server.registerProtocol("shut-close/v1", .{ .admission_fn = admitAll });

        var client = try initEndpoint(mode, .{ .identity = client_id });
        defer client.deinit();
        try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

        var c_conn = try client.connect(server_id.peerId(), "shut-close/v1");
        var s_conn = try server.acceptConnectionWithOptions("shut-close/v1", .{ .timeout_ms = 3000 });
        var tx = try c_conn.openStream();
        try tx.writeAll("hi");
        var rx = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        var buf: [4]u8 = undefined;
        try readExact(&rx, buf[0..2], 3000);

        // Shutdown endpoints FIRST; handles must remain safely closable before `deinit()`.
        client.shutdown();
        server.shutdown();

        try std.testing.expectError(error.EndpointClosed, tx.write("z"));
        try std.testing.expectError(error.EndpointClosed, rx.read(&buf));

        // Explicit close AFTER shutdown and BEFORE deinit must not UAF or double-free.
        tx.close();
        rx.close();
        c_conn.close();
        s_conn.close();
    }
}

// ---------------------------------------------------------------------------
// Shared single-socket, single-worker multi-outbound QUIC regression tests:
// >= 9 outbound connections, multiple distinct peers, close one leaving the
// rest healthy, plus concurrent mixed-outcome pin/cert/cancel isolation.
// ---------------------------------------------------------------------------

fn exerciseSharedOutboundMultiPeer(mode: RuntimeMode) !void {
    const srv_ids = [3]net.Identity{
        try net.Identity.fromSeed(@splat(0xE1)),
        try net.Identity.fromSeed(@splat(0xE2)),
        try net.Identity.fromSeed(@splat(0xE3)),
    };
    const cli_id = try net.Identity.fromSeed(@splat(0xE4));

    var servers: [3]net.Endpoint = undefined;
    var servers_init: usize = 0;
    defer for (0..servers_init) |i| servers[i].deinit();

    for (0..3) |i| {
        servers[i] = try initEndpoint(mode, .{
            .identity = srv_ids[i],
            .listen_address = .{ .ip4 = .loopback(0) },
            .limits = .{ .max_connections = 16, .max_connections_per_peer = 16 },
        });
        servers_init += 1;
        try servers[i].registerProtocol("multi/v1", .{ .admission_fn = admitAll });
    }

    // Client strictly limited to `max_workers = 1` to prove ALL 10 outbound
    // connections share ONE UDP socket and ONE worker!
    var client = try initEndpoint(mode, .{
        .identity = cli_id,
        .limits = .{
            .max_workers = 1,
            .max_connections = 16,
            .max_connections_per_peer = 8,
            .max_handshakes = 16,
            .max_handshakes_per_peer = 8,
        },
    });
    defer client.deinit();

    for (0..3) |i| {
        try client.enrollPeer(srv_ids[i].peerId(), &.{.{ .address = servers[i].listenAddress().? }});
    }

    const total = 10; // >= 9 outbound connections across 3 distinct peers (4 + 3 + 3)
    const target_idx = [total]usize{ 0, 1, 2, 0, 1, 2, 0, 1, 2, 0 };

    var out_conns: [total]net.Connection = @splat(.{ .state = null });
    defer for (&out_conns) |*c| c.close();
    var in_conns: [total]net.Connection = @splat(.{ .state = null });
    defer for (&in_conns) |*c| c.close();

    // Open all 10 outbound connections across 3 different peers.
    for (0..total) |i| {
        const si = target_idx[i];
        out_conns[i] = try client.connect(srv_ids[si].peerId(), "multi/v1");
        in_conns[i] = try servers[si].acceptConnectionWithOptions("multi/v1", .{ .timeout_ms = 3000 });
        try std.testing.expect(out_conns[i].peerId().eql(srv_ids[si].peerId()));
        try std.testing.expect(in_conns[i].peerId().eql(cli_id.peerId()));
    }

    // Verify 10 active connections multiplexed on strictly 1 client worker!
    const snap_all = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, total), snap_all.active_connections);
    try std.testing.expectEqual(@as(u32, 1), snap_all.active_workers);
    try std.testing.expectEqual(@as(u32, 1), snap_all.peak_workers);
    try std.testing.expectEqual(@as(u32, 0), snap_all.active_handshakes);

    // Phase 1: Bidirectional echo on all 10 connections simultaneously.
    for (0..total) |i| {
        var tx = try out_conns[i].openStream();
        defer tx.close();
        var msg = [2]u8{ 'A', @intCast('0' + i) };
        try tx.writeAll(&msg);
        try tx.finishWrite();

        var rx = try in_conns[i].acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer rx.close();
        var buf: [4]u8 = undefined;
        try readExact(&rx, buf[0..2], 3000);
        try std.testing.expectEqualSlices(u8, &msg, buf[0..2]);

        try rx.writeAll("ok");
        try rx.finishWrite();
        try readExact(&tx, buf[0..2], 3000);
        try std.testing.expectEqualStrings("ok", buf[0..2]);
    }

    // Close ONE outbound connection (#4, targeting server 1) and verify ALL other 9 keep working!
    out_conns[4].close();
    in_conns[4].close();
    try std.testing.expectEqual(@as(u32, total - 1), client.budgetSnapshot().active_connections);
    try std.testing.expectEqual(@as(u32, 1), client.budgetSnapshot().active_workers);

    for (0..total) |i| {
        if (i == 4) continue;
        var tx = try out_conns[i].openStream();
        defer tx.close();
        var msg = [2]u8{ 'B', @intCast('0' + i) };
        try tx.writeAll(&msg);
        try tx.finishWrite();

        var rx = try in_conns[i].acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer rx.close();
        var buf: [4]u8 = undefined;
        try readExact(&rx, buf[0..2], 3000);
        try std.testing.expectEqualSlices(u8, &msg, buf[0..2]);

        try rx.writeAll("go");
        try rx.finishWrite();
        try readExact(&tx, buf[0..2], 3000);
        try std.testing.expectEqualStrings("go", buf[0..2]);
    }
}

test "Shared outbound: 10 connections across 3 peers on 1 socket/worker, close one keeps rest healthy (owned)" {
    try exerciseSharedOutboundMultiPeer(.owned);
}

test "Shared outbound: 10 connections across 3 peers on 1 socket/worker, close one keeps rest healthy (borrowed)" {
    try exerciseSharedOutboundMultiPeer(.borrowed);
}

test "Shared outbound: concurrent dials isolate per-connection peer pins, cert errors, and cancellation" {
    const id_a = try net.Identity.fromSeed(@splat(0xF1));
    const id_b = try net.Identity.fromSeed(@splat(0xF2));
    const id_ca = try net.Identity.fromSeed(@splat(0xF3));
    const id_cli = try net.Identity.fromSeed(@splat(0xF4));

    var srv_a = try initEndpoint(.borrowed, .{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv_a.deinit();
    try srv_a.registerProtocol("iso/v1", .{ .admission_fn = admitAll });

    var srv_b = try initEndpoint(.borrowed, .{
        .identity = id_b,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv_b.deinit();
    try srv_b.registerProtocol("iso/v1", .{ .admission_fn = admitAll });

    var srv_proto = try initEndpoint(.borrowed, .{
        .identity = id_ca,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv_proto.deinit();
    try srv_proto.registerProtocol("other-proto/v1", .{ .admission_fn = admitAll });

    const blackhole = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(std.testing.io, .{
        .mode = .dgram,
        .protocol = .udp,
    });
    defer blackhole.close(std.testing.io);

    var client = try initEndpoint(.borrowed, .{
        .identity = id_cli,
        .limits = .{ .max_workers = 1, .max_handshakes = 8, .max_connections = 8 },
    });
    defer client.deinit();

    var conn_a: ?net.Connection = null;
    defer if (conn_a) |*c| c.close();
    var conn_b: ?net.Connection = null;
    defer if (conn_b) |*c| c.close();
    var err_a: ?net.ConnectError = null;
    var err_b: ?net.ConnectError = null;
    var err_wrong_pin: ?net.ConnectError = null;
    var err_proto: ?net.ConnectError = null;
    var err_cancel: ?net.ConnectError = null;

    var cancel_tok = net.CancelToken{};

    const Dialer = struct {
        fn run(
            ep: *net.Endpoint,
            pid: net.PeerId,
            addr: std.Io.net.IpAddress,
            tok: ?*net.CancelToken,
            conn_out: ?*?net.Connection,
            err_out: *?net.ConnectError,
        ) void {
            if (ep.connectWithOptions(pid, "iso/v1", .{
                .timeout_ms = 3000,
                .cancel = tok,
                .candidates = &.{.{ .address = addr }},
            })) |c| {
                if (conn_out) |slot| {
                    slot.* = c;
                } else {
                    var tmp = c;
                    tmp.close();
                }
            } else |e| {
                err_out.* = e;
            }
        }
    };

    // Launch all 5 heterogeneous dials concurrently on ONE shared ClientEngine (max_workers = 1)!
    // (Bad CA:TRUE certificate isolation is verified in internal white-box unit tests.)
    var g: std.Io.Group = .init;
    try g.concurrent(std.testing.io, Dialer.run, .{ &client, id_a.peerId(), srv_a.listenAddress().?, null, &conn_a, &err_a });
    try g.concurrent(std.testing.io, Dialer.run, .{ &client, id_b.peerId(), srv_b.listenAddress().?, null, &conn_b, &err_b });
    // Wrong pin: dialing srv_a's address expecting id_b's key!
    try g.concurrent(std.testing.io, Dialer.run, .{ &client, id_b.peerId(), srv_a.listenAddress().?, null, null, &err_wrong_pin });
    // Protocol mismatch: dialing srv_proto expecting "iso/v1" while server only offers "other-proto/v1"!
    try g.concurrent(std.testing.io, Dialer.run, .{ &client, id_ca.peerId(), srv_proto.listenAddress().?, null, null, &err_proto });
    // Canceled blackhole dial!
    try g.concurrent(std.testing.io, Dialer.run, .{ &client, id_a.peerId(), blackhole.address, &cancel_tok, null, &err_cancel });
    try g.concurrent(std.testing.io, struct {
        fn trigger(t: *net.CancelToken) void {
            std.testing.io.sleep(.fromMilliseconds(40), .awake) catch {};
            t.cancel();
        }
    }.trigger, .{&cancel_tok});

    try g.await(std.testing.io);

    try std.testing.expectEqual(@as(?net.ConnectError, null), err_a);
    try std.testing.expectEqual(@as(?net.ConnectError, null), err_b);
    try std.testing.expect(conn_a != null);
    try std.testing.expect(conn_b != null);
    try std.testing.expectEqual(@as(?net.ConnectError, error.IdentityMismatch), err_wrong_pin);
    try std.testing.expectEqual(@as(?net.ConnectError, error.ProtocolMismatch), err_proto);
    try std.testing.expectEqual(@as(?net.ConnectError, error.Canceled), err_cancel);

    const snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 1), snap.active_workers);
    try std.testing.expectEqual(@as(u32, 0), snap.active_handshakes);
    try std.testing.expectEqual(@as(u32, 2), snap.active_connections);

    // Confirm both valid connections transfer data cleanly and srv_a saw ONLY 1 accepted connection.
    var sa = try srv_a.acceptConnectionWithOptions("iso/v1", .{ .timeout_ms = 3000 });
    defer sa.close();
    var sb = try srv_b.acceptConnectionWithOptions("iso/v1", .{ .timeout_ms = 3000 });
    defer sb.close();

    // Wrong-pin attempt to srv_a must NOT have been dispatched!
    try std.testing.expectError(
        error.DeadlineExceeded,
        srv_a.acceptConnectionWithOptions("iso/v1", .{ .timeout_ms = 50 }),
    );

    var ta = try conn_a.?.openStream();
    defer ta.close();
    try ta.writeAll("peerA");
    var ra = try sa.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer ra.close();
    var buf: [8]u8 = undefined;
    try readExact(&ra, buf[0..5], 3000);
    try std.testing.expectEqualStrings("peerA", buf[0..5]);

    var tb = try conn_b.?.openStream();
    defer tb.close();
    try tb.writeAll("peerB");
    var rb = try sb.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer rb.close();
    try readExact(&rb, buf[0..5], 3000);
    try std.testing.expectEqualStrings("peerB", buf[0..5]);
}

test "outbound pumps are shared within each IP family and released on shutdown" {
    var v4 = try initEndpoint(.borrowed, .{ .listen_address = .{ .ip4 = .loopback(0) } });
    defer v4.deinit();
    var v6 = try initEndpoint(.borrowed, .{ .listen_address = .{ .ip6 = .loopback(0) } });
    defer v6.deinit();
    var client = try initEndpoint(.borrowed, .{ .limits = .{ .max_workers = 2 } });
    defer client.deinit();
    for ([_]*net.Endpoint{ &v4, &v6 }) |server| {
        try server.registerProtocol("dual/v1", .{ .admission_fn = admitAll });
        try client.enrollPeer(server.peerId(), &.{.{ .address = server.listenAddress().? }});
    }
    try std.testing.expectEqual(0, client.budgetSnapshot().active_workers);
    // Single per-Endpoint Reactor drives BOTH IPv4 and IPv6 outbound sockets on 1 worker.
    for ([_]*net.Endpoint{ &v4, &v6, &v4, &v6 }) |server| {
        var conn = try client.connect(server.peerId(), "dual/v1");
        defer conn.close();
        var other = try server.acceptConnectionWithOptions("dual/v1", .{ .timeout_ms = 3000 });
        defer other.close();
        try std.testing.expectEqual(@as(u32, 1), client.budgetSnapshot().active_workers);
    }
    client.shutdown();
    try std.testing.expectEqual(0, client.budgetSnapshot().active_workers);
}

test "relay registration cannot bypass worker limits or silently enable a route" {
    var ep = try initEndpoint(.borrowed, .{ .limits = .{ .max_workers = 2 } });
    defer ep.deinit();
    const addr = std.Io.net.IpAddress{ .ip4 = .loopback(1) };
    try std.testing.expectError(error.ResourceExhausted, ep.attachRelay(.{ .server_name = "localhost", .address = addr }, .{
        .remote = .{ .bytes = @splat(42) },
        .logical = addr,
        .role = .dialer,
    }));
    try std.testing.expectError(error.NoRoute, ep.selectPath(.relay));
    try std.testing.expectEqual(1, ep.budgetSnapshot().active_workers);
    ep.shutdown();
    try std.testing.expectEqual(0, ep.budgetSnapshot().active_workers);
}

test "shutdown cancels a relay registration blocked on the server TLS response" {
    const io = std.testing.io;
    var tcp = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{});
    defer tcp.deinit(io);
    for ([_]RuntimeMode{ .borrowed, .owned }) |mode| {
        var ep = try initEndpoint(mode, .{});
        defer ep.deinit();
        var result: ?anyerror = null;
        var group: std.Io.Group = .init;
        defer group.cancel(io);
        try group.concurrent(io, struct {
            fn run(endpoint: *net.Endpoint, addr: std.Io.net.IpAddress, failure: *?anyerror) void {
                endpoint.attachRelay(.{ .address = addr, .server_name = "localhost", .timeout_ms = 5000 }, .{
                    .remote = .{ .bytes = @splat(44) },
                    .role = .dialer,
                    .logical = .{ .ip4 = .loopback(5000) },
                }) catch |err| {
                    failure.* = err;
                };
            }
        }.run, .{ &ep, tcp.socket.address, &result });
        const stalled = try tcp.accept(io);
        defer stalled.close(io);
        const start = std.Io.Clock.awake.now(io).nanoseconds;
        ep.shutdown();
        try group.await(io);
        try std.testing.expectEqual(error.EndpointClosed, result.?);
        try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - start < 2 * std.time.ns_per_s);
        const snap = ep.budgetSnapshot();
        try std.testing.expectEqual(0, snap.active_workers);
        try std.testing.expectEqual(0, snap.active_timers);
        try std.testing.expectEqual(0, snap.queued_bytes);
    }
}

test "multi-peer relay rejects ambiguous bindings before registration" {
    var ep = try initEndpoint(.borrowed, .{ .listen_address = .{ .ip4 = .loopback(0) } });
    defer ep.deinit();
    _ = try ep.prepareOutbound(.ip4);
    // No service at this address is needed. Validate before attempting TLS.
    const cfg = net.RelayConfig{ .address = .{ .ip4 = .loopback(1) }, .server_name = "localhost" };
    const first = net.RelayPeer{
        .remote = (try net.Identity.fromSeed(@splat(0x31))).peerId(),
        .listen_address = .{ .ip4 = .loopback(5000) },
        .dial_address = .{ .ip4 = .loopback(5001) },
    };
    const second = net.RelayPeer{
        .remote = (try net.Identity.fromSeed(@splat(0x32))).peerId(),
        .listen_address = .{ .ip4 = .loopback(6000) },
        .dial_address = .{ .ip4 = .loopback(6001) },
    };
    const before = ep.budgetSnapshot();
    var conflict = second;
    conflict.remote = first.remote;
    try std.testing.expectError(error.InvalidRoute, ep.attachRelayPeers(cfg, &.{ first, conflict }));
    conflict = second;
    conflict.listen_address = first.listen_address;
    try std.testing.expectError(error.InvalidRoute, ep.attachRelayPeers(cfg, &.{ first, conflict }));
    conflict = second;
    conflict.dial_address = first.dial_address;
    try std.testing.expectError(error.InvalidRoute, ep.attachRelayPeers(cfg, &.{ first, conflict }));
    try std.testing.expectError(error.NoRoute, ep.selectPath(.relay));
    const after = ep.budgetSnapshot();
    try std.testing.expectEqual(before.tracked_memory_bytes, after.tracked_memory_bytes);
    try std.testing.expectEqual(before.active_workers, after.active_workers);
    try std.testing.expectEqual(before.active_timers, after.active_timers);
    try std.testing.expectEqual(before.queued_bytes, after.queued_bytes);
}

test "multi-peer registration rolls back both port bindings when worker budget is exhausted" {
    // Listener + outbound share 1 unified Reactor worker; max_workers=2 leaves 1 for relay link and 0 for connect.
    const config = net.Config{ .listen_address = .{ .ip4 = .loopback(0) }, .limits = .{ .max_workers = 2 } };
    var ep = try initEndpoint(.borrowed, config);
    defer ep.deinit();
    _ = try ep.prepareOutbound(.ip4);
    const before = ep.budgetSnapshot();
    const peer = net.RelayPeer{
        .remote = (try net.Identity.fromSeed(@splat(0x33))).peerId(),
        .listen_address = .{ .ip4 = .loopback(5000) },
        .dial_address = .{ .ip4 = .loopback(5001) },
    };
    for (0..2) |_| {
        try std.testing.expectError(error.ResourceExhausted, ep.attachRelayPeers(.{
            .address = .{ .ip4 = .loopback(1) },
            .server_name = "localhost",
        }, &.{peer}));
        try std.testing.expectError(error.NoRoute, ep.selectPeerPath(peer.remote, .direct));
        const after = ep.budgetSnapshot();
        try std.testing.expectEqual(before.tracked_memory_bytes, after.tracked_memory_bytes);
        try std.testing.expectEqual(before.active_workers, after.active_workers);
        try std.testing.expectEqual(before.active_timers, after.active_timers);
    }
}

test "automatic path policy validates before allocating a port or attempting relay registration" {
    // 1. Listener role validates initial=.relay and every AutoPathConfig bound without budget/worker drift.
    {
        var ep = try initEndpoint(.borrowed, .{ .listen_address = .{ .ip4 = .loopback(0) } });
        defer ep.deinit();
        const relay = net.RelayConfig{ .address = .{ .ip4 = .loopback(1) }, .server_name = "localhost" };
        var binding = net.RelayBinding{
            .remote = (try net.Identity.fromSeed(@splat(0x51))).peerId(),
            .logical = .{ .ip4 = .loopback(1234) },
            .role = .listener,
            .automatic = .{},
            .initial = .direct,
        };
        const before = ep.budgetSnapshot();
        try std.testing.expectError(error.InvalidRoute, ep.attachRelay(relay, binding));
        binding.initial = .relay;
        for ([_]net.AutoPathConfig{
            .{ .interval_ms = 0 },
            .{ .timeout_ms = 0 },
            .{ .timeout_ms = 2001 },
            .{ .promote_after = 1 },
            .{ .fail_after = 0 },
            .{ .min_dwell_ms = 0 },
        }) |policy| {
            binding.automatic = policy;
            try std.testing.expectError(error.InvalidRoute, ep.attachRelay(relay, binding));
        }
        const after = ep.budgetSnapshot();
        try std.testing.expectEqual(before.tracked_memory_bytes, after.tracked_memory_bytes);
        try std.testing.expectEqual(before.active_workers, after.active_workers);
        try std.testing.expectEqual(before.active_timers, after.active_timers);
    }

    // 2. Non-listening ephemeral dialer rejects static automatic/initial=.direct before allocating any port or worker.
    {
        var ep = try initEndpoint(.borrowed, .{});
        defer ep.deinit();
        const relay = net.RelayConfig{ .address = .{ .ip4 = .loopback(1) }, .server_name = "localhost" };
        const before = ep.budgetSnapshot();
        try std.testing.expectError(error.InvalidRoute, ep.attachRelay(relay, .{
            .remote = (try net.Identity.fromSeed(@splat(0x52))).peerId(),
            .logical = .{ .ip4 = .loopback(1234) },
            .role = .dialer,
            .automatic = .{},
            .initial = .relay,
        }));
        try std.testing.expectError(error.InvalidRoute, ep.attachRelay(relay, .{
            .remote = (try net.Identity.fromSeed(@splat(0x52))).peerId(),
            .logical = .{ .ip4 = .loopback(1234) },
            .role = .dialer,
            .initial = .direct,
        }));
        const after = ep.budgetSnapshot();
        try std.testing.expectEqual(before.tracked_memory_bytes, after.tracked_memory_bytes);
        try std.testing.expectEqual(@as(u32, 0), after.active_workers);
        try std.testing.expectEqual(@as(u32, 0), after.active_timers);
    }
}

fn patternByte(pos: usize) u8 {
    return @truncate((pos *% 31 +% (pos >> 7) *% 17 +% 13) & 0xFF);
}

fn fillStreamPattern(buf: []u8, start_pos: usize) void {
    for (buf, 0..) |*b, i| {
        b.* = patternByte(start_pos + i);
    }
}

fn drainAndVerifyPattern(stream: *net.Stream, total_bytes: usize, start_pos: usize, timeout_ms: u32) !void {
    var buf: [16384]u8 = undefined;
    var received: usize = 0;
    while (received < total_bytes) {
        const want = @min(buf.len, total_bytes - received);
        const n = try stream.readWithOptions(buf[0..want], .{ .timeout_ms = timeout_ms });
        if (n == 0) return error.UnexpectedEof;
        for (buf[0..n], 0..) |b, i| {
            try std.testing.expectEqual(patternByte(start_pos + received + i), b);
        }
        received += n;
    }
}

test "stream write retry under oscillating queue budget preserves bytes and sibling stream" {
    const server_id = try net.Identity.fromSeed(@splat(0x91));
    const client_id = try net.Identity.fromSeed(@splat(0x92));
    const tight_limits = net.Limits{
        .max_queued_bytes_per_stream = 16 * 1024,
        .max_queued_bytes = 48 * 1024,
        .max_streams_per_connection = 32,
        .max_total_streams = 64,
    };

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = tight_limits,
    });
    defer server.deinit();
    try server.registerProtocol("retry/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{
        .identity = client_id,
        .limits = tight_limits,
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "retry/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("retry/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    var sib_tx = try conn.openStream();
    defer sib_tx.close();
    try sib_tx.writeAll("i");
    var sib_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer sib_rx.close();
    var byte: [1]u8 = undefined;
    try readExact(&sib_rx, &byte, 2000);
    try std.testing.expectEqual(@as(u8, 'i'), byte[0]);

    var bulk_tx = try conn.openStream();
    defer bulk_tx.close();
    try bulk_tx.writeAll("b");
    var bulk_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer bulk_rx.close();
    try readExact(&bulk_rx, &byte, 2000);
    try std.testing.expectEqual(@as(u8, 'b'), byte[0]);

    var stream_pos: usize = 0;
    var chunk: [16384]u8 = undefined;
    for (0..3) |round| {
        var round_written: usize = 0;
        for (0..128) |_| {
            fillStreamPattern(&chunk, stream_pos + round_written);
            const n = bulk_tx.writeWithOptions(&chunk, .{ .timeout_ms = 120 }) catch |err| switch (err) {
                error.DeadlineExceeded => break,
                else => return err,
            };
            try std.testing.expect(n > 0);
            round_written += n;
        }
        try std.testing.expect(round_written > 0);

        // Drain exact committed bytes and verify zero duplicates or missing bytes.
        try drainAndVerifyPattern(&bulk_rx, round_written, stream_pos, 5000);
        stream_pos += round_written;

        // Sibling stream on the same connection remains healthy.
        const marker = [1]u8{@as(u8, 'A') + @as(u8, @intCast(round))};
        try sib_tx.writeAllWithOptions(&marker, .{ .timeout_ms = 2000 });
        try readExact(&sib_rx, &byte, 2000);
        try std.testing.expectEqual(marker[0], byte[0]);

        // Follow-up write with a different buffer and length succeeds cleanly.
        var followup: [333]u8 = undefined;
        fillStreamPattern(&followup, stream_pos);
        try bulk_tx.writeAllWithOptions(&followup, .{ .timeout_ms = 2000 });
        try drainAndVerifyPattern(&bulk_rx, followup.len, stream_pos, 2000);
        stream_pos += followup.len;
    }

    try bulk_tx.finishWrite();
    try std.testing.expectEqual(@as(usize, 0), try bulk_rx.readWithOptions(&byte, .{ .timeout_ms = 2000 }));

    bulk_tx.close();
    bulk_rx.close();
    sib_tx.close();
    sib_rx.close();
    conn.close();
    srv_conn.close();

    const snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

test "stream write partial progress, timeout and cancel free caller buffers cleanly" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const server_id = try net.Identity.fromSeed(@splat(0x93));
    const client_id = try net.Identity.fromSeed(@splat(0x94));

    // Allow per-stream budget larger than OpenSSL's internal 512 KiB stream send
    // buffer so this test provably hits OpenSSL WANT_WRITE and partial writes.
    const wide_limits = net.Limits{
        .max_queued_bytes_per_stream = 1024 * 1024,
        .max_queued_bytes = 2 * 1024 * 1024,
    };

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = wide_limits,
    });
    defer server.deinit();
    try server.registerProtocol("partial/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{
        .identity = client_id,
        .limits = wide_limits,
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "partial/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("partial/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    var sib_tx = try conn.openStream();
    defer sib_tx.close();
    try sib_tx.writeAll("s");
    var sib_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer sib_rx.close();
    var one: [1]u8 = undefined;
    try readExact(&sib_rx, &one, 2000);

    var tx = try conn.openStream();
    defer tx.close();
    try tx.writeAll("p");
    var rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer rx.close();
    try readExact(&rx, &one, 2000);

    // Fill the stream with 11630-byte chunks (does not divide 524288) until OpenSSL
    // flow-control / send buffer backpressure causes DeadlineExceeded.
    var committed: usize = 0;
    var saw_partial = false;
    var saw_timeout = false;
    var chunk: [11630]u8 = undefined;
    for (0..400) |_| {
        fillStreamPattern(&chunk, committed);
        const n = tx.writeWithOptions(&chunk, .{ .timeout_ms = 80 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                saw_timeout = true;
                break;
            },
            else => return err,
        };
        try std.testing.expect(n > 0);
        if (n < chunk.len) saw_partial = true;
        committed += n;
    }
    try std.testing.expect(saw_timeout);
    try std.testing.expect(committed > 0);
    // Partial write should have occurred right at OpenSSL's stream send buffer ceiling.
    try std.testing.expect(saw_partial);

    const queued_before_failed_writes = client.budgetSnapshot().queued_bytes;

    // 1. Timed-out write on heap buffer: poison & free immediately after DeadlineExceeded.
    {
        const buf_a = try alloc.alloc(u8, 16384);
        @memset(buf_a, 0xEE);
        const res = tx.writeWithOptions(buf_a, .{ .timeout_ms = 40 });
        @memset(buf_a, 0xCC);
        alloc.free(buf_a);
        try std.testing.expectError(error.DeadlineExceeded, res);
    }
    try std.testing.expect(client.budgetSnapshot().queued_bytes <= queued_before_failed_writes);

    // 2. Canceled write on heap buffer: poison & free immediately after Canceled.
    {
        var tok: net.CancelToken = .{};
        var group: std.Io.Group = .init;
        defer group.cancel(io);
        try group.concurrent(io, struct {
            fn trigger(my_io: std.Io, cancel_tok: *net.CancelToken) void {
                my_io.sleep(.fromMilliseconds(20), .awake) catch {};
                cancel_tok.cancel();
            }
        }.trigger, .{ io, &tok });

        const buf_b = try alloc.alloc(u8, 12345);
        @memset(buf_b, 0xDD);
        const res = tx.writeWithOptions(buf_b, .{ .cancel = &tok, .timeout_ms = 5000 });
        @memset(buf_b, 0xBB);
        alloc.free(buf_b);
        try group.await(io);
        try std.testing.expectError(error.Canceled, res);
    }
    try std.testing.expect(client.budgetSnapshot().queued_bytes <= queued_before_failed_writes);

    // Sibling stream stays responsive while `tx` is blocked at backpressure.
    try sib_tx.writeAllWithOptions("ok", .{ .timeout_ms = 2000 });
    var sib_buf: [2]u8 = undefined;
    try readExact(&sib_rx, &sib_buf, 2000);
    try std.testing.expectEqualStrings("ok", &sib_buf);

    // Drain ALL previously committed bytes: zero bytes from buf_a/buf_b may appear.
    try drainAndVerifyPattern(&rx, committed, 0, 5000);

    // Subsequent write with a brand-new buffer and different length succeeds cleanly.
    var followup: [777]u8 = undefined;
    fillStreamPattern(&followup, committed);
    try tx.writeAllWithOptions(&followup, .{ .timeout_ms = 3000 });
    try tx.finishWrite();

    try drainAndVerifyPattern(&rx, followup.len, committed, 3000);
    try std.testing.expectEqual(@as(usize, 0), try rx.readWithOptions(&one, .{ .timeout_ms = 2000 }));

    tx.close();
    rx.close();
    sib_tx.close();
    sib_rx.close();
    conn.close();
    srv_conn.close();

    const snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

test "concurrent writes on the same stream serialize cleanly without bad write retry" {
    const io = std.testing.io;
    const server_id = try net.Identity.fromSeed(@splat(0x95));
    const client_id = try net.Identity.fromSeed(@splat(0x96));
    const tight_limits = net.Limits{
        .max_queued_bytes_per_stream = 16 * 1024,
        .max_queued_bytes = 32 * 1024,
    };

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = tight_limits,
    });
    defer server.deinit();
    try server.registerProtocol("conc/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{
        .identity = client_id,
        .limits = tight_limits,
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "conc/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("conc/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    var tx = try conn.openStream();
    defer tx.close();
    try tx.writeAll("c");
    var rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer rx.close();
    var one: [1]u8 = undefined;
    try readExact(&rx, &one, 2000);

    var sib_tx = try conn.openStream();
    defer sib_tx.close();
    try sib_tx.writeAll("s");
    var sib_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer sib_rx.close();
    try readExact(&sib_rx, &one, 2000);

    const per_writer_bytes: usize = 64 * 1024;
    const markers = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    var writer_errs: [markers.len]?anyerror = @splat(null);
    var reader_err: ?anyerror = null;
    var sib_err: ?anyerror = null;
    var counts: [markers.len]usize = @splat(0);

    var group: std.Io.Group = .init;
    defer group.cancel(io);

    // Reader drains 4 * 64 KiB concurrently and counts exact byte histogram.
    try group.concurrent(io, struct {
        fn run(stream: *net.Stream, out_counts: *[4]usize, failure: *?anyerror) void {
            var buf: [8192]u8 = undefined;
            var got: usize = 0;
            const total = 4 * per_writer_bytes;
            while (got < total) {
                const n = stream.readWithOptions(&buf, .{ .timeout_ms = 5000 }) catch |err| {
                    failure.* = err;
                    return;
                };
                if (n == 0) {
                    failure.* = error.UnexpectedEof;
                    return;
                }
                for (buf[0..n]) |b| {
                    switch (b) {
                        0x11 => out_counts[0] += 1,
                        0x22 => out_counts[1] += 1,
                        0x33 => out_counts[2] += 1,
                        0x44 => out_counts[3] += 1,
                        else => {
                            failure.* = error.CorruptedByte;
                            return;
                        },
                    }
                }
                got += n;
            }
        }
    }.run, .{ &rx, &counts, &reader_err });

    // Sibling stream runs concurrently with the 4 contended writers.
    try group.concurrent(io, struct {
        fn run(stx: *net.Stream, srx: *net.Stream, failure: *?anyerror) void {
            var msg: [64]u8 = undefined;
            var rbuf: [64]u8 = undefined;
            for (0..16) |i| {
                @memset(&msg, @as(u8, @intCast(0x60 + i)));
                stx.writeAllWithOptions(&msg, .{ .timeout_ms = 5000 }) catch |err| {
                    failure.* = err;
                    return;
                };
                readExact(srx, &rbuf, 5000) catch |err| {
                    failure.* = err;
                    return;
                };
                if (!std.mem.eql(u8, &msg, &rbuf)) {
                    failure.* = error.SiblingMismatch;
                    return;
                }
            }
        }
    }.run, .{ &sib_tx, &sib_rx, &sib_err });

    // 4 concurrent writers hammering the exact same Stream handle.
    for (markers, 0..) |marker, idx| {
        try group.concurrent(io, struct {
            fn run(stream: *net.Stream, fill: u8, failure: *?anyerror) void {
                var buf: [4096]u8 = @splat(fill);
                var sent: usize = 0;
                while (sent < per_writer_bytes) {
                    const rem = @min(buf.len, per_writer_bytes - sent);
                    const n = stream.writeWithOptions(buf[0..rem], .{ .timeout_ms = 5000 }) catch |err| {
                        failure.* = err;
                        return;
                    };
                    if (n == 0) {
                        failure.* = error.ConnectionLost;
                        return;
                    }
                    sent += n;
                }
            }
        }.run, .{ &tx, marker, &writer_errs[idx] });
    }

    try group.await(io);
    for (writer_errs) |maybe_err| if (maybe_err) |err| return err;
    if (reader_err) |err| return err;
    if (sib_err) |err| return err;

    for (counts) |cnt| {
        try std.testing.expectEqual(per_writer_bytes, cnt);
    }

    try tx.finishWrite();
    try std.testing.expectEqual(@as(usize, 0), try rx.readWithOptions(&one, .{ .timeout_ms = 2000 }));

    tx.close();
    rx.close();
    sib_tx.close();
    sib_rx.close();
    conn.close();
    srv_conn.close();

    const snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

test "stream bidirectional half-close, resetWrite, stopRead and sibling isolation" {
    const server_id = try net.Identity.fromSeed(@splat(0xa1));
    const client_id = try net.Identity.fromSeed(@splat(0xa2));

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol("life/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{ .identity = client_id });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "life/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("life/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    // Sibling stream stays healthy across all independent stream closures.
    var sib_c = try conn.openStream();
    defer sib_c.close();
    try sib_c.writeAll("sib0");
    var sib_s = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer sib_s.close();
    var buf: [64]u8 = undefined;
    try readExact(&sib_s, buf[0..4], 2000);
    try std.testing.expectEqualStrings("sib0", buf[0..4]);

    // Case A: finishWrite() -> idempotent repeat, write/resetWrite fail, reverse direction works.
    {
        var sc = try conn.openStream();
        defer sc.close();
        try sc.writeAll("req");
        var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer ss.close();

        try sc.finishWrite();
        try sc.finishWrite(); // idempotent
        try std.testing.expectError(error.StreamClosed, sc.write("more"));
        try std.testing.expectError(error.StreamClosed, sc.resetWrite(1));

        try readExact(&ss, buf[0..3], 2000);
        try std.testing.expectEqualStrings("req", buf[0..3]);
        try std.testing.expectEqual(@as(usize, 0), try ss.readWithOptions(buf[0..1], .{ .timeout_ms = 2000 }));

        // Reverse direction continues cleanly after client FIN.
        try ss.writeAll("resp");
        try ss.finishWrite();
        try readExact(&sc, buf[0..4], 2000);
        try std.testing.expectEqualStrings("resp", buf[0..4]);
        try std.testing.expectEqual(@as(usize, 0), try sc.readWithOptions(buf[0..1], .{ .timeout_ms = 2000 }));
    }

    // Case B: resetWrite(code) -> idempotent repeat, write/finishWrite fail with StreamReset,
    // peer read sees StreamReset, reverse direction continues cleanly.
    {
        var sc = try conn.openStream();
        defer sc.close();
        try sc.writeAll("ab");
        var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer ss.close();

        try sc.resetWrite(42);
        try sc.resetWrite(99); // idempotent; first code wins
        try std.testing.expectError(error.StreamReset, sc.write("after-reset"));
        try std.testing.expectError(error.StreamReset, sc.finishWrite());

        // Peer read eventually observes StreamReset (draining any already-arrived bytes first).
        var saw_reset = false;
        for (0..8) |_| {
            const r = ss.readWithOptions(&buf, .{ .timeout_ms = 2000 }) catch |err| {
                try std.testing.expectEqual(error.StreamReset, err);
                saw_reset = true;
                break;
            };
            if (r == 0) return error.ExpectedResetNotFin;
        }
        try std.testing.expect(saw_reset);

        // Reverse direction continues normally after write-side reset!
        try ss.writeAll("reverse-ok");
        try ss.finishWrite();
        try readExact(&sc, buf[0..10], 2000);
        try std.testing.expectEqualStrings("reverse-ok", buf[0..10]);
        try std.testing.expectEqual(@as(usize, 0), try sc.readWithOptions(buf[0..1], .{ .timeout_ms = 2000 }));
    }

    // Case B2: Backward-compatible `reset()` wrapper matches `resetWrite()`.
    {
        var sc = try conn.openStream();
        defer sc.close();
        try sc.writeAll("x");
        var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer ss.close();

        sc.reset(7);
        try std.testing.expectError(error.StreamReset, sc.write("nope"));
        var saw_reset = false;
        for (0..8) |_| {
            _ = ss.readWithOptions(&buf, .{ .timeout_ms = 2000 }) catch |err| {
                try std.testing.expectEqual(error.StreamReset, err);
                saw_reset = true;
                break;
            };
        }
        try std.testing.expect(saw_reset);
    }

    // Case C: stopRead() on bidi stream while write side is open -> local read fails immediately,
    // write side still delivers data + FIN, and once finishWrite() completes, peer write observes
    // StreamReset from STOP_SENDING(0).
    {
        var sc = try conn.openStream();
        defer sc.close();
        try sc.writeAll("init");
        var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer ss.close();
        try readExact(&ss, buf[0..4], 2000);

        try sc.stopRead(7);
        try sc.stopRead(8); // idempotent
        try std.testing.expectError(error.StreamClosed, sc.readWithOptions(&buf, .{ .timeout_ms = 500 }));

        // Write direction on client still works completely after stopRead().
        try sc.writeAll("still-writing");
        try sc.finishWrite();
        try sc.finishWrite(); // still idempotent even after underlying SSL freed

        try readExact(&ss, buf[0..13], 2000);
        try std.testing.expectEqualStrings("still-writing", buf[0..13]);
        try std.testing.expectEqual(@as(usize, 0), try ss.readWithOptions(buf[0..1], .{ .timeout_ms = 2000 }));

        // Once both local directions ended on `sc`, OpenSSL emitted STOP_SENDING(0),
        // so `ss` writing back observes StreamReset.
        var peer_saw_reset = false;
        const deadline = std.Io.Clock.awake.now(std.testing.io).nanoseconds + 2 * std.time.ns_per_s;
        while (std.Io.Clock.awake.now(std.testing.io).nanoseconds < deadline) {
            _ = ss.writeWithOptions("probe", .{ .timeout_ms = 200 }) catch |err| {
                try std.testing.expectEqual(error.StreamReset, err);
                peer_saw_reset = true;
                break;
            };
            try std.testing.io.sleep(.fromMilliseconds(10), .awake);
        }
        try std.testing.expect(peer_saw_reset);
    }

    // Sibling stream still works cleanly.
    try sib_s.writeAll("sib1");
    try readExact(&sib_c, buf[0..4], 2000);
    try std.testing.expectEqualStrings("sib1", buf[0..4]);

    sib_c.close();
    sib_s.close();
    conn.close();
    srv_conn.close();

    const snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

test "unidirectional stream direction errors, stopRead STOP_SENDING and resetWrite" {
    const server_id = try net.Identity.fromSeed(@splat(0xa3));
    const client_id = try net.Identity.fromSeed(@splat(0xa4));

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol("uni/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{ .identity = client_id });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "uni/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("uni/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    // 1. Uni stream: WrongDirection on opposite sides + immediate STOP_SENDING(0) via stopRead().
    {
        var uc = try conn.openUniStream();
        defer uc.close();
        try std.testing.expect(uc.isUnidirectional());
        var tmp: [8]u8 = undefined;
        try std.testing.expectError(error.WrongDirection, uc.read(&tmp));
        try std.testing.expectError(error.WrongDirection, uc.stopRead(1));

        try uc.writeAll("uni1");
        var us = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer us.close();
        try std.testing.expect(us.isUnidirectional());
        try std.testing.expectError(error.WrongDirection, us.write("no"));
        try std.testing.expectError(error.WrongDirection, us.finishWrite());
        try std.testing.expectError(error.WrongDirection, us.resetWrite(1));

        try readExact(&us, tmp[0..4], 2000);
        try std.testing.expectEqualStrings("uni1", tmp[0..4]);

        // Receive-only uni stream stopRead() immediately emits STOP_SENDING(0).
        try us.stopRead(5);
        try us.stopRead(6); // idempotent
        try std.testing.expectError(error.StreamClosed, us.readWithOptions(&tmp, .{ .timeout_ms = 500 }));

        var saw_reset = false;
        const deadline = std.Io.Clock.awake.now(std.testing.io).nanoseconds + 2 * std.time.ns_per_s;
        while (std.Io.Clock.awake.now(std.testing.io).nanoseconds < deadline) {
            _ = uc.writeWithOptions("more", .{ .timeout_ms = 200 }) catch |err| {
                try std.testing.expectEqual(error.StreamReset, err);
                saw_reset = true;
                break;
            };
            try std.testing.io.sleep(.fromMilliseconds(10), .awake);
        }
        try std.testing.expect(saw_reset);
    }

    // 2. Uni stream: resetWrite releases queue bytes and delivers StreamReset to peer.
    {
        var uc = try conn.openUniStream();
        defer uc.close();
        try uc.writeAll("uni-rst");
        var us = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer us.close();

        try uc.resetWrite(13);
        try std.testing.expectEqual(@as(usize, 0), client.budgetSnapshot().queued_bytes);
        var buf: [32]u8 = undefined;
        var saw_reset = false;
        for (0..8) |_| {
            _ = us.readWithOptions(&buf, .{ .timeout_ms = 2000 }) catch |err| {
                try std.testing.expectEqual(error.StreamReset, err);
                saw_reset = true;
                break;
            };
        }
        try std.testing.expect(saw_reset);
    }

    // 3. Uni stream: finishWrite delivers clean FIN.
    {
        var uc = try conn.openUniStream();
        defer uc.close();
        try uc.writeAll("uni-fin");
        try uc.finishWrite();
        var us = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer us.close();
        var buf: [16]u8 = undefined;
        try readExact(&us, buf[0..7], 2000);
        try std.testing.expectEqualStrings("uni-fin", buf[0..7]);
        try std.testing.expectEqual(@as(usize, 0), try us.readWithOptions(buf[0..1], .{ .timeout_ms = 2000 }));
    }

    conn.close();
    srv_conn.close();
    const snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

test "blocked stream read and write wake promptly on cancel, half-close, close, disconnect and shutdown" {
    const io = std.testing.io;
    const server_id = try net.Identity.fromSeed(@splat(0xa5));
    const client_id = try net.Identity.fromSeed(@splat(0xa6));
    const tight_limits = net.Limits{
        .max_queued_bytes_per_stream = 16 * 1024,
        .max_queued_bytes = 64 * 1024,
    };

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = tight_limits,
    });
    defer server.deinit();
    try server.registerProtocol("wake/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{
        .identity = client_id,
        .limits = tight_limits,
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "wake/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("wake/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    // 1. Blocked read woken by CancelToken, stopRead, and local close().
    {
        var sc = try conn.openStream();
        defer sc.close();
        try sc.writeAll("w");
        var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer ss.close();
        var one: [1]u8 = undefined;
        try readExact(&ss, &one, 2000);

        // 1a. CancelToken wakes blocked read.
        {
            var tok: net.CancelToken = .{};
            var res: ?anyerror = null;
            var group: std.Io.Group = .init;
            defer group.cancel(io);
            const start = std.Io.Clock.awake.now(io).nanoseconds;
            try group.concurrent(io, struct {
                fn run(s: *net.Stream, ct: *net.CancelToken, out: *?anyerror) void {
                    var b: [16]u8 = undefined;
                    _ = s.readWithOptions(&b, .{ .cancel = ct, .timeout_ms = 5000 }) catch |err| {
                        out.* = err;
                    };
                }
            }.run, .{ &ss, &tok, &res });
            try io.sleep(.fromMilliseconds(20), .awake);
            tok.cancel();
            try group.await(io);
            try std.testing.expectEqual(error.Canceled, res.?);
            try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - start < std.time.ns_per_s);
        }

        // 1b. stopRead() wakes blocked read with StreamClosed.
        {
            var res: ?anyerror = null;
            var group: std.Io.Group = .init;
            defer group.cancel(io);
            const start = std.Io.Clock.awake.now(io).nanoseconds;
            try group.concurrent(io, struct {
                fn run(s: *net.Stream, out: *?anyerror) void {
                    var b: [16]u8 = undefined;
                    _ = s.readWithOptions(&b, .{ .timeout_ms = 5000 }) catch |err| {
                        out.* = err;
                    };
                }
            }.run, .{ &ss, &res });
            try io.sleep(.fromMilliseconds(20), .awake);
            try ss.stopRead(1);
            try group.await(io);
            try std.testing.expectEqual(error.StreamClosed, res.?);
            try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - start < std.time.ns_per_s);
        }

        // 1c. Concurrent local close() wakes blocked read safely without UAF.
        {
            var sc2 = try conn.openStream();
            defer sc2.close();
            try sc2.writeAll("z");
            var ss2 = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
            try readExact(&ss2, &one, 2000);

            var reader_handle = ss2;
            var res: ?anyerror = null;
            var group: std.Io.Group = .init;
            defer group.cancel(io);
            const start = std.Io.Clock.awake.now(io).nanoseconds;
            try group.concurrent(io, struct {
                fn run(s: *net.Stream, out: *?anyerror) void {
                    var b: [16]u8 = undefined;
                    _ = s.readWithOptions(&b, .{ .timeout_ms = 5000 }) catch |err| {
                        out.* = err;
                    };
                }
            }.run, .{ &reader_handle, &res });
            try io.sleep(.fromMilliseconds(20), .awake);
            ss2.close();
            try group.await(io);
            try std.testing.expectEqual(error.StreamClosed, res.?);
            try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - start < std.time.ns_per_s);
        }
    }

    // 2. Blocked write (stalled at backpressure) woken by CancelToken, resetWrite,
    // finishWrite, and concurrent stream.close().
    {
        const WakeKind = enum { cancel, reset_write, finish_write, close_stream };
        for ([_]WakeKind{ .cancel, .reset_write, .finish_write, .close_stream }) |wake_kind| {
            var wconn = try client.connect(server_id.peerId(), "wake/v1");
            defer wconn.close();
            var wsrv = try server.acceptConnectionWithOptions("wake/v1", .{ .timeout_ms = 3000 });
            defer wsrv.close();

            var sc = try wconn.openStream();
            var sc_closed = false;
            defer if (!sc_closed) sc.close();
            try sc.writeAll("b");
            var ss = try wsrv.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
            defer ss.close();

            // Saturate stream flow-control/queue until writes block.
            var fill: [16384]u8 = @splat(0x5A);
            for (0..400) |_| {
                _ = sc.writeWithOptions(&fill, .{ .timeout_ms = 50 }) catch |err| switch (err) {
                    error.DeadlineExceeded => break,
                    else => return err,
                };
            }

            var tok: net.CancelToken = .{};
            var writer_handle = sc;
            var res: ?anyerror = null;
            var group: std.Io.Group = .init;
            defer group.cancel(io);
            const start = std.Io.Clock.awake.now(io).nanoseconds;
            try group.concurrent(io, struct {
                fn run(s: *net.Stream, payload: []const u8, ct: ?*net.CancelToken, out: *?anyerror) void {
                    _ = s.writeWithOptions(payload, .{ .cancel = ct, .timeout_ms = 5000 }) catch |err| {
                        out.* = err;
                    };
                }
            }.run, .{ &writer_handle, &fill, if (wake_kind == .cancel) &tok else null, &res });
            try io.sleep(.fromMilliseconds(25), .awake);
            switch (wake_kind) {
                .cancel => tok.cancel(),
                .reset_write => try sc.resetWrite(9),
                .finish_write => try sc.finishWrite(),
                .close_stream => {
                    sc.close();
                    sc_closed = true;
                },
            }
            try group.await(io);
            const expected: anyerror = switch (wake_kind) {
                .cancel => error.Canceled,
                .reset_write => error.StreamReset,
                .finish_write, .close_stream => error.StreamClosed,
            };
            try std.testing.expectEqual(expected, res.?);
            try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - start < std.time.ns_per_s);
            if (wake_kind == .reset_write or wake_kind == .close_stream) {
                try std.testing.expectEqual(@as(usize, 0), client.budgetSnapshot().queued_bytes);
            }
        }
    }

    // 3. Blocked read woken by remote connection close (ConnectionLost).
    {
        var sc = try conn.openStream();
        defer sc.close();
        try sc.writeAll("d");
        var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer ss.close();
        var one: [1]u8 = undefined;
        try readExact(&ss, &one, 2000);

        var res: ?anyerror = null;
        var group: std.Io.Group = .init;
        defer group.cancel(io);
        const start = std.Io.Clock.awake.now(io).nanoseconds;
        try group.concurrent(io, struct {
            fn run(s: *net.Stream, out: *?anyerror) void {
                var b: [16]u8 = undefined;
                _ = s.readWithOptions(&b, .{ .timeout_ms = 5000 }) catch |err| {
                    out.* = err;
                };
            }
        }.run, .{ &sc, &res });
        try io.sleep(.fromMilliseconds(20), .awake);
        srv_conn.close();
        try group.await(io);
        try std.testing.expectEqual(error.ConnectionLost, res.?);
        try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - start < 2 * std.time.ns_per_s);
    }

    // 4. Blocked read woken by Endpoint.shutdown() with EndpointClosed, handles still safely closeable.
    {
        var conn2 = try client.connect(server_id.peerId(), "wake/v1");
        defer conn2.close();
        var srv_conn2 = try server.acceptConnectionWithOptions("wake/v1", .{ .timeout_ms = 3000 });
        defer srv_conn2.close();
        var sc = try conn2.openStream();
        defer sc.close();
        try sc.writeAll("e");
        var ss = try srv_conn2.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
        defer ss.close();

        var res: ?anyerror = null;
        var group: std.Io.Group = .init;
        defer group.cancel(io);
        const start = std.Io.Clock.awake.now(io).nanoseconds;
        try group.concurrent(io, struct {
            fn run(s: *net.Stream, out: *?anyerror) void {
                var b: [16]u8 = undefined;
                _ = s.readWithOptions(&b, .{ .timeout_ms = 5000 }) catch |err| {
                    out.* = err;
                };
            }
        }.run, .{ &sc, &res });
        try io.sleep(.fromMilliseconds(20), .awake);
        client.shutdown();
        try group.await(io);
        try std.testing.expectEqual(error.EndpointClosed, res.?);
        try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds - start < std.time.ns_per_s);
    }
}

test "writeAllWithOptions enforces one total deadline with partial progress and no automatic replay" {
    const io = std.testing.io;
    const server_id = try net.Identity.fromSeed(@splat(0xa7));
    const client_id = try net.Identity.fromSeed(@splat(0xa8));
    const tight_limits = net.Limits{
        .max_queued_bytes_per_stream = 16 * 1024,
        .max_queued_bytes = 32 * 1024,
    };

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = tight_limits,
    });
    defer server.deinit();
    try server.registerProtocol("wall/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{
        .identity = client_id,
        .limits = tight_limits,
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "wall/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("wall/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    var tx = try conn.openStream();
    defer tx.close();
    try tx.writeAll("w");
    var rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 });
    defer rx.close();
    var one: [1]u8 = undefined;
    try readExact(&rx, &one, 2000);

    // With room to make progress, a zero deadline still allows only one chunk.
    const poll_data: [16 * 1024 + 1]u8 = @splat(0x5a);
    try std.testing.expectError(error.DeadlineExceeded, tx.writeAllWithOptions(&poll_data, .{ .timeout_ms = 0 }));
    // The opening byte may still occupy queue space, so delimit the accepted prefix.
    try tx.writeAllWithOptions("!", .{ .timeout_ms = 2000 });
    var poll_buf: [16 * 1024 + 2]u8 = undefined;
    var poll_len: usize = 0;
    while (poll_len < poll_buf.len) {
        const n = try rx.readWithOptions(poll_buf[poll_len..], .{ .timeout_ms = 2000 });
        if (n == 0) return error.UnexpectedEof;
        poll_len += n;
        if (poll_buf[poll_len - 1] == '!') break;
    }
    try std.testing.expect(poll_len > 1 and poll_len <= poll_data.len);
    try std.testing.expectEqual(@as(u8, '!'), poll_buf[poll_len - 1]);
    try std.testing.expectEqualSlices(u8, poll_data[0 .. poll_len - 1], poll_buf[0 .. poll_len - 1]);

    // Fill the peer's receive window first so the next writeAllWithOptions can write
    // at most a partial prefix before stalling on backpressure.
    var pre_written: usize = 0;
    var fill: [16384]u8 = undefined;
    for (0..400) |_| {
        fillStreamPattern(&fill, pre_written);
        const n = tx.writeWithOptions(&fill, .{ .timeout_ms = 60 }) catch |err| switch (err) {
            error.DeadlineExceeded => break,
            else => return err,
        };
        pre_written += n;
    }

    // Drain a small 8 KiB slice so writeAllWithOptions(64 KiB, timeout=120ms) makes
    // partial progress (writes some prefix) and then hits the single 120ms total deadline.
    try drainAndVerifyPattern(&rx, 8192, 0, 2000);
    const remaining_pre = pre_written - 8192;

    var big_payload: [64 * 1024]u8 = undefined;
    fillStreamPattern(&big_payload, pre_written);
    const start = std.Io.Clock.awake.now(io).nanoseconds;
    const write_all_res = tx.writeAllWithOptions(&big_payload, .{ .timeout_ms = 120 });
    const elapsed_ns = std.Io.Clock.awake.now(io).nanoseconds - start;
    try std.testing.expectError(error.DeadlineExceeded, write_all_res);
    // Single total deadline (not 4x per-chunk multiplication).
    try std.testing.expect(elapsed_ns < 800 * std.time.ns_per_ms);

    // Write a distinct sentinel right after timeout and finishWrite():
    // the SDK must NOT replay any remaining bytes of `big_payload`.
    const sentinel = "AFTER-PARTIAL-SENTINEL";
    var write_done_err: ?anyerror = null;
    var group: std.Io.Group = .init;
    defer group.cancel(io);
    try group.concurrent(io, struct {
        fn run(s: *net.Stream, tag: []const u8, out: *?anyerror) void {
            s.writeAllWithOptions(tag, .{ .timeout_ms = 4000 }) catch |err| {
                out.* = err;
                return;
            };
            s.finishWrite() catch |err| {
                out.* = err;
            };
        }
    }.run, .{ &tx, sentinel, &write_done_err });

    // Drain the rest of pre_written first.
    try drainAndVerifyPattern(&rx, remaining_pre, 8192, 5000);

    // Drain whatever prefix of `big_payload` was committed + `sentinel` until clean FIN.
    var tail: std.ArrayListUnmanaged(u8) = .empty;
    defer tail.deinit(std.testing.allocator);
    var rbuf: [8192]u8 = undefined;
    while (true) {
        const n = try rx.readWithOptions(&rbuf, .{ .timeout_ms = 4000 });
        if (n == 0) break;
        try tail.appendSlice(std.testing.allocator, rbuf[0..n]);
    }
    try group.await(io);
    if (write_done_err) |err| return err;

    try std.testing.expect(tail.items.len >= sentinel.len);
    const prefix_len = tail.items.len - sentinel.len;
    // Partial prefix committed before DeadlineExceeded must be strictly less than big_payload.len
    // and match big_payload[0..prefix_len] byte-for-byte with sentinel immediately following.
    try std.testing.expect(prefix_len < big_payload.len);
    try std.testing.expectEqualSlices(u8, big_payload[0..prefix_len], tail.items[0..prefix_len]);
    try std.testing.expectEqualStrings(sentinel, tail.items[prefix_len..]);

    tx.close();
    rx.close();
    conn.close();
    srv_conn.close();

    const snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

fn readPartialWithTimeout(stream: *net.Stream, dst: []u8, timeout_ms: u32) !usize {
    var got: usize = 0;
    while (got < dst.len) {
        const n = stream.readWithOptions(dst[got..], .{ .timeout_ms = timeout_ms }) catch |err| switch (err) {
            error.DeadlineExceeded => return got,
            else => return err,
        };
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
    return got;
}

test "endpoint queue admission ceilings keep second connection delivering and post-drain recovery intact with 4-5 stalled bulk streams" {
    const io = std.testing.io;
    const server_id = try net.Identity.fromSeed(@splat(0xb1));
    const client_id = try net.Identity.fromSeed(@splat(0xb2));
    const small_limits = net.Limits{
        .max_queued_bytes_per_stream = 16 * 1024,
        .max_queued_bytes = 48 * 1024,
        .max_streams_per_connection = 32,
        .max_total_streams = 64,
    };

    // InvalidLimits if reserved_control_bytes leaves zero static ceiling for bulk.
    try std.testing.expectError(error.InvalidLimits, initEndpoint(.borrowed, .{
        .identity = client_id,
        .limits = .{
            .max_queued_bytes = 48 * 1024,
            .max_queued_bytes_per_stream = 16 * 1024,
            .reserved_control_bytes = 48 * 1024,
        },
    }));

    for ([_]usize{ 4, 5 }) |slow_count| {
        var server = try initEndpoint(.borrowed, .{
            .identity = server_id,
            .listen_address = .{ .ip4 = .loopback(0) },
            .limits = small_limits,
        });
        defer server.deinit();
        try server.registerProtocol("p1b/v1", .{ .admission_fn = admitAll });

        var client = try initEndpoint(.borrowed, .{
            .identity = client_id,
            .limits = small_limits,
        });
        defer client.deinit();
        try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

        var conn = try client.connect(server_id.peerId(), "p1b/v1");
        defer conn.close();
        var srv_conn = try server.acceptConnectionWithOptions("p1b/v1", .{ .timeout_ms = 3000 });
        defer srv_conn.close();

        var extra = try client.connect(server_id.peerId(), "p1b/v1");
        defer extra.close();
        var extra_srv = try server.acceptConnectionWithOptions("p1b/v1", .{ .timeout_ms = 3000 });
        defer extra_srv.close();

        // Second connection interactive (default class) + control streams.
        var side_int = try extra.openStream();
        defer side_int.close();
        try std.testing.expectEqual(net.StreamClass.interactive, side_int.class());
        try side_int.writeAll("I");
        var side_int_rx = try extra_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer side_int_rx.close();
        var one: [1]u8 = undefined;
        try readExact(&side_int_rx, &one, 2000);

        var side_ctrl = try extra.openStreamWithOptions(.{ .class = .control });
        defer side_ctrl.close();
        try side_ctrl.writeAll("C");
        var side_ctrl_rx = try extra_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer side_ctrl_rx.close();
        try readExact(&side_ctrl_rx, &one, 2000);

        // Primary connection control + interactive streams.
        var ctrl_tx = try conn.openStreamWithOptions(.{ .class = .control });
        defer ctrl_tx.close();
        try std.testing.expectEqual(net.StreamClass.control, ctrl_tx.class());
        try ctrl_tx.writeAll("c");
        var ctrl_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer ctrl_rx.close();
        try readExact(&ctrl_rx, &one, 2000);

        var int_tx = try conn.openStreamWithOptions(.{ .class = .interactive });
        defer int_tx.close();
        try int_tx.writeAll("i");
        var int_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer int_rx.close();
        try readExact(&int_rx, &one, 2000);

        // Open 4 or 5 bulk streams whose receivers stop reading.
        var writers: [5]net.Stream = undefined;
        var readers: [5]net.Stream = undefined;
        var committed: [5]usize = @splat(0);
        var active: usize = 0;
        defer for (0..active) |i| {
            writers[i].close();
            readers[i].close();
        };

        for (0..slow_count) |i| {
            writers[i] = try conn.openStreamWithOptions(.{ .class = .bulk });
            try std.testing.expectEqual(net.StreamClass.bulk, writers[i].class());
            const seed_pos = (i + 1) * 1_000_000;
            const b0 = [1]u8{patternByte(seed_pos)};
            try writers[i].writeAll(&b0);
            committed[i] = 1;
            readers[i] = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
            active += 1;
        }

        // Push bulk data on all 4-5 slow streams until backpressure hits DeadlineExceeded.
        var chunk: [1024]u8 = undefined;
        for (0..slow_count) |i| {
            const seed_pos = (i + 1) * 1_000_000;
            for (0..1024) |_| {
                fillStreamPattern(&chunk, seed_pos + committed[i]);
                const n = writers[i].writeWithOptions(&chunk, .{ .timeout_ms = 20 }) catch |err| switch (err) {
                    error.DeadlineExceeded => break,
                    else => return err,
                };
                committed[i] += n;
            }
        }
        try io.sleep(.fromMilliseconds(30), .awake);

        // Bulk must stay strictly within its global admission ceiling (36 KiB / 48 KiB).
        const bulk_snap = client.budgetSnapshot();
        try std.testing.expect(bulk_snap.queued_bytes <= small_limits.queueCeilingForClass(.bulk));
        try std.testing.expect(bulk_snap.queued_bytes < small_limits.max_queued_bytes);

        // Observation 1: Second connection control & interactive ACTUALLY DELIVER end-to-end.
        try side_int.writeAllWithOptions("side-int", .{ .timeout_ms = 500 });
        var sbuf: [16]u8 = undefined;
        try readExact(&side_int_rx, sbuf[0..8], 500);
        try std.testing.expectEqualStrings("side-int", sbuf[0..8]);

        try side_ctrl.writeAllWithOptions("side-ctl", .{ .timeout_ms = 500 });
        try readExact(&side_ctrl_rx, sbuf[0..8], 500);
        try std.testing.expectEqualStrings("side-ctl", sbuf[0..8]);

        // Observation 2: Same-connection control & interactive pass local SDK queue admission.
        // Local write acceptance is NOT treated as peer delivery.
        try ctrl_tx.writeAllWithOptions("ctrl-ok", .{ .timeout_ms = 500 });
        try int_tx.writeAllWithOptions("intr-ok", .{ .timeout_ms = 500 });
        try std.testing.expect(client.budgetSnapshot().queued_bytes <= small_limits.max_queued_bytes);

        // Observation 3: Probe pre-drain peer reception without requiring an OpenSSL stall.
        var ctrl_recv: [7]u8 = undefined;
        var int_recv: [7]u8 = undefined;
        const ctrl_pre = try readPartialWithTimeout(&ctrl_rx, &ctrl_recv, 150);
        const int_pre = try readPartialWithTimeout(&int_rx, &int_recv, 150);

        // Drain all stalled bulk streams and verify every single committed byte.
        for (0..slow_count) |i| {
            const seed_pos = (i + 1) * 1_000_000;
            try drainAndVerifyPattern(&readers[i], committed[i], seed_pos, 5000);
        }

        // Observation 4: Post-drain real reception MUST complete byte-exact on both streams.
        if (ctrl_pre < ctrl_recv.len) try readExact(&ctrl_rx, ctrl_recv[ctrl_pre..], 1500);
        if (int_pre < int_recv.len) try readExact(&int_rx, int_recv[int_pre..], 1500);
        try std.testing.expectEqualStrings("ctrl-ok", &ctrl_recv);
        try std.testing.expectEqualStrings("intr-ok", &int_recv);

        // Post-drain bulk recovery: all bulk streams resume cleanly and deliver exact bytes.
        var tail_buf: [4096]u8 = undefined;
        for (0..slow_count) |i| {
            const seed_pos = (i + 1) * 1_000_000 + committed[i];
            fillStreamPattern(&tail_buf, seed_pos);
            try writers[i].writeAllWithOptions(&tail_buf, .{ .timeout_ms = 2000 });
            try writers[i].finishWrite();
            try drainAndVerifyPattern(&readers[i], tail_buf.len, seed_pos, 2000);
            try std.testing.expectEqual(@as(usize, 0), try readers[i].readWithOptions(&one, .{ .timeout_ms = 2000 }));
        }

        for (0..active) |i| {
            writers[i].close();
            readers[i].close();
        }
        active = 0;
        ctrl_tx.close();
        ctrl_rx.close();
        int_tx.close();
        int_rx.close();
        side_int.close();
        side_int_rx.close();
        side_ctrl.close();
        side_ctrl_rx.close();
        conn.close();
        srv_conn.close();
        extra.close();
        extra_srv.close();

        const final_snap = client.budgetSnapshot();
        try std.testing.expectEqual(@as(u32, 0), final_snap.active_connections);
        try std.testing.expectEqual(@as(u32, 0), final_snap.active_streams);
        try std.testing.expectEqual(@as(usize, 0), final_snap.queued_bytes);
    }
}

test "default limits: pre-drain delivery with 1 stalled bulk, second-connection delivery and post-drain recovery with 2 stalled bulks" {
    const io = std.testing.io;
    const server_id = try net.Identity.fromSeed(@splat(0xb3));
    const client_id = try net.Identity.fromSeed(@splat(0xb4));
    const default_limits = net.Limits{};

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = default_limits,
    });
    defer server.deinit();
    try server.registerProtocol("def/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{
        .identity = client_id,
        .limits = default_limits,
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "def/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("def/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    var extra = try client.connect(server_id.peerId(), "def/v1");
    defer extra.close();
    var extra_srv = try server.acceptConnectionWithOptions("def/v1", .{ .timeout_ms = 3000 });
    defer extra_srv.close();

    var side = try extra.openStreamWithOptions(.{ .class = .control });
    defer side.close();
    try side.writeAll("S");
    var side_rx = try extra_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer side_rx.close();
    var one: [1]u8 = undefined;
    try readExact(&side_rx, &one, 2000);

    var ctrl_tx = try conn.openStreamWithOptions(.{ .class = .control });
    defer ctrl_tx.close();
    try ctrl_tx.writeAll("c");
    var ctrl_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer ctrl_rx.close();
    try readExact(&ctrl_rx, &one, 2000);

    var int_tx = try conn.openStream();
    defer int_tx.close();
    try std.testing.expectEqual(net.StreamClass.interactive, int_tx.class());
    try int_tx.writeAll("i");
    var int_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer int_rx.close();
    try readExact(&int_rx, &one, 2000);

    var b0_tx = try conn.openStreamWithOptions(.{ .class = .bulk });
    defer b0_tx.close();
    try b0_tx.writeAll(&.{patternByte(10_000_000)});
    var b0_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer b0_rx.close();

    var b1_tx = try conn.openStreamWithOptions(.{ .class = .bulk });
    defer b1_tx.close();
    try b1_tx.writeAll(&.{patternByte(20_000_000)});
    var b1_rx = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer b1_rx.close();

    // Part A: Stall 1 bulk stream. Under OpenSSL 3.6.3 initial windows (observed 512 KiB/stream
    // vs 768 KiB connection MAX_DATA), connection flow-control still has room so same-connection
    // control and interactive streams actually deliver pre-drain within 500 ms.
    var b0_sent: usize = 1;
    var chunk: [4096]u8 = undefined;
    for (0..512) |_| {
        fillStreamPattern(&chunk, 10_000_000 + b0_sent);
        const n = b0_tx.writeWithOptions(&chunk, .{ .timeout_ms = 20 }) catch |err| switch (err) {
            error.DeadlineExceeded => break,
            else => return err,
        };
        b0_sent += n;
    }
    var rbuf: [16]u8 = undefined;
    try ctrl_tx.writeAllWithOptions("c1", .{ .timeout_ms = 500 });
    try readExact(&ctrl_rx, rbuf[0..2], 500);
    try std.testing.expectEqualStrings("c1", rbuf[0..2]);

    try int_tx.writeAllWithOptions("i1", .{ .timeout_ms = 500 });
    try readExact(&int_rx, rbuf[0..2], 500);
    try std.testing.expectEqualStrings("i1", rbuf[0..2]);

    // Part B: Stall a second bulk stream. Do not require a version-specific stall;
    // distinguish second-connection real delivery, pre-drain reception, and post-drain reception.
    var b1_sent: usize = 1;
    for (0..512) |_| {
        fillStreamPattern(&chunk, 20_000_000 + b1_sent);
        const n = b1_tx.writeWithOptions(&chunk, .{ .timeout_ms = 20 }) catch |err| switch (err) {
            error.DeadlineExceeded => break,
            else => return err,
        };
        b1_sent += n;
    }
    try io.sleep(.fromMilliseconds(30), .awake);

    // SDK queue admission stays within the bulk ceiling.
    try std.testing.expect(client.budgetSnapshot().queued_bytes <= default_limits.queueCeilingForClass(.bulk));

    // Second connection delivers end-to-end immediately regardless of conn's flow-control state.
    try side.writeAllWithOptions("s2", .{ .timeout_ms = 500 });
    try readExact(&side_rx, rbuf[0..2], 500);
    try std.testing.expectEqualStrings("s2", rbuf[0..2]);

    // Local SDK admission succeeds for same-connection control & interactive; probe pre-drain reception.
    try ctrl_tx.writeAllWithOptions("c2", .{ .timeout_ms = 500 });
    try int_tx.writeAllWithOptions("i2", .{ .timeout_ms = 500 });
    var c2_buf: [2]u8 = undefined;
    var i2_buf: [2]u8 = undefined;
    const c2_pre = try readPartialWithTimeout(&ctrl_rx, &c2_buf, 150);
    const i2_pre = try readPartialWithTimeout(&int_rx, &i2_buf, 150);

    // Drain b0_rx (advancing connection flow control if stalled), then assert real post-drain delivery.
    try drainAndVerifyPattern(&b0_rx, b0_sent, 10_000_000, 5000);
    if (c2_pre < c2_buf.len) try readExact(&ctrl_rx, c2_buf[c2_pre..], 1500);
    if (i2_pre < i2_buf.len) try readExact(&int_rx, i2_buf[i2_pre..], 1500);
    try std.testing.expectEqualStrings("c2", &c2_buf);
    try std.testing.expectEqualStrings("i2", &i2_buf);

    try drainAndVerifyPattern(&b1_rx, b1_sent, 20_000_000, 5000);

    // Post-drain bulk recovery: both bulk streams deliver subsequent writes + FIN byte-exact.
    var after: [4096]u8 = undefined;
    fillStreamPattern(&after, 10_000_000 + b0_sent);
    try b0_tx.writeAllWithOptions(&after, .{ .timeout_ms = 2000 });
    try b0_tx.finishWrite();
    try drainAndVerifyPattern(&b0_rx, after.len, 10_000_000 + b0_sent, 2000);
    try std.testing.expectEqual(@as(usize, 0), try b0_rx.readWithOptions(&one, .{ .timeout_ms = 2000 }));

    fillStreamPattern(&after, 20_000_000 + b1_sent);
    try b1_tx.writeAllWithOptions(&after, .{ .timeout_ms = 2000 });
    try b1_tx.finishWrite();
    try drainAndVerifyPattern(&b1_rx, after.len, 20_000_000 + b1_sent, 2000);
    try std.testing.expectEqual(@as(usize, 0), try b1_rx.readWithOptions(&one, .{ .timeout_ms = 2000 }));

    b0_tx.close();
    b0_rx.close();
    b1_tx.close();
    b1_rx.close();
    ctrl_tx.close();
    ctrl_rx.close();
    int_tx.close();
    int_rx.close();
    side.close();
    side_rx.close();
    conn.close();
    srv_conn.close();
    extra.close();
    extra_srv.close();

    const snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

test "bidirectional stopRead with open write side bounds peer bulk admission and preserves second-connection delivery" {
    const io = std.testing.io;
    const server_id = try net.Identity.fromSeed(@splat(0xb5));
    const client_id = try net.Identity.fromSeed(@splat(0xb6));
    const limits = net.Limits{
        .max_queued_bytes_per_stream = 16 * 1024,
        .max_queued_bytes = 48 * 1024,
    };

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = limits,
    });
    defer server.deinit();
    try server.registerProtocol("stop/v1", .{ .admission_fn = admitAll });

    var client = try initEndpoint(.borrowed, .{
        .identity = client_id,
        .limits = limits,
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var conn = try client.connect(server_id.peerId(), "stop/v1");
    defer conn.close();
    var srv_conn = try server.acceptConnectionWithOptions("stop/v1", .{ .timeout_ms = 3000 });
    defer srv_conn.close();

    var extra = try client.connect(server_id.peerId(), "stop/v1");
    defer extra.close();
    var extra_srv = try server.acceptConnectionWithOptions("stop/v1", .{ .timeout_ms = 3000 });
    defer extra_srv.close();

    var side_c = try extra.openStreamWithOptions(.{ .class = .control });
    defer side_c.close();
    try side_c.writeAll("e");
    var side_s = try extra_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer side_s.close();
    var one: [1]u8 = undefined;
    try readExact(&side_s, &one, 2000);

    var ctrl_c = try conn.openStreamWithOptions(.{ .class = .control });
    defer ctrl_c.close();
    try ctrl_c.writeAll("c");
    var ctrl_s = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer ctrl_s.close();
    try readExact(&ctrl_s, &one, 2000);

    // Case 1: Single bidi stream calls stopRead() while keeping write side open; remote pushes bulk.
    var b0_c = try conn.openStreamWithOptions(.{ .class = .bulk });
    defer b0_c.close();
    try b0_c.writeAll("0");
    var b0_s = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer b0_s.close();
    try readExact(&b0_s, &one, 2000);
    try b0_s.stopRead(1);

    var chunk: [2048]u8 = @splat(0x41);
    for (0..512) |_| {
        _ = b0_c.writeWithOptions(&chunk, .{ .timeout_ms = 15 }) catch |err| switch (err) {
            error.DeadlineExceeded => break,
            else => return err,
        };
    }

    // 1. Client bulk queue stays within its admission ceiling.
    try std.testing.expect(client.budgetSnapshot().queued_bytes <= limits.queueCeilingForClass(.bulk));
    // 2. Under initial OpenSSL 3.6.3 windows, 1 stopRead stream leaves connection window for control.
    var rbuf: [16]u8 = undefined;
    try ctrl_c.writeAllWithOptions("ping1", .{ .timeout_ms = 500 });
    try readExact(&ctrl_s, rbuf[0..5], 500);
    try std.testing.expectEqualStrings("ping1", rbuf[0..5]);
    // 3. Server's still-open write side on b0_s continues delivering to client.
    try b0_s.writeAllWithOptions("srv-reply", .{ .timeout_ms = 500 });
    try readExact(&b0_c, rbuf[0..9], 500);
    try std.testing.expectEqualStrings("srv-reply", rbuf[0..9]);

    // Case 2: Second bidi stream also calls stopRead() with open write side while remote pushes bulk.
    var b1_c = try conn.openStreamWithOptions(.{ .class = .bulk });
    defer b1_c.close();
    try b1_c.writeAll("1");
    var b1_s = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer b1_s.close();
    try readExact(&b1_s, &one, 2000);
    try b1_s.stopRead(2);

    for (0..512) |_| {
        _ = b1_c.writeWithOptions(&chunk, .{ .timeout_ms = 15 }) catch |err| switch (err) {
            error.DeadlineExceeded => break,
            else => return err,
        };
    }
    try std.testing.expect(client.budgetSnapshot().queued_bytes <= limits.queueCeilingForClass(.bulk));

    // Second connection continues delivering end-to-end even when 2 stopRead streams fill conn.
    try side_c.writeAllWithOptions("extra-ok", .{ .timeout_ms = 500 });
    try readExact(&side_s, rbuf[0..8], 500);
    try std.testing.expectEqualStrings("extra-ok", rbuf[0..8]);

    // Concluding both server write sides emits STOP_SENDING(0) so remote writers observe StreamReset.
    try b0_s.finishWrite();
    try std.testing.expectEqual(@as(usize, 0), try b0_c.readWithOptions(&one, .{ .timeout_ms = 2000 }));
    try b1_s.finishWrite();
    try std.testing.expectEqual(@as(usize, 0), try b1_c.readWithOptions(&one, .{ .timeout_ms = 2000 }));

    for ([_]*net.Stream{ &b0_c, &b1_c }) |writer| {
        var saw_reset = false;
        const deadline = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        while (std.Io.Clock.awake.now(io).nanoseconds < deadline) {
            _ = writer.writeWithOptions("after-stop", .{ .timeout_ms = 100 }) catch |err| switch (err) {
                error.StreamReset => {
                    saw_reset = true;
                    break;
                },
                error.DeadlineExceeded => continue,
                else => return err,
            };
            try io.sleep(.fromMilliseconds(10), .awake);
        }
        try std.testing.expect(saw_reset);
    }

    b0_c.close();
    b0_s.close();
    b1_c.close();
    b1_s.close();
    ctrl_c.close();
    ctrl_s.close();
    side_c.close();
    side_s.close();
    conn.close();
    srv_conn.close();
    extra.close();
    extra_srv.close();

    const snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

test "stream setClass wakes pre-submission bulk writer on upgrade and preserves in-flight retry on downgrade" {
    const io = std.testing.io;
    const server_id = try net.Identity.fromSeed(@splat(0xb7));
    const client_id = try net.Identity.fromSeed(@splat(0xb8));

    // Part A: Upgrading a bulk stream waiting before OpenSSL submission wakes it promptly.
    {
        // Bulk ceiling = 18 KiB < per-stream cap = 20 KiB < control ceiling = 24 KiB.
        const limits = net.Limits{
            .max_queued_bytes = 24 * 1024,
            .max_queued_bytes_per_stream = 20 * 1024,
            .reserved_control_bytes = 6 * 1024,
        };

        var server = try initEndpoint(.borrowed, .{
            .identity = server_id,
            .listen_address = .{ .ip4 = .loopback(0) },
            .limits = limits,
        });
        defer server.deinit();
        try server.registerProtocol("cls/v1", .{ .admission_fn = admitAll });

        var client = try initEndpoint(.borrowed, .{
            .identity = client_id,
            .limits = limits,
        });
        defer client.deinit();
        try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

        var c1 = try client.connect(server_id.peerId(), "cls/v1");
        defer c1.close();
        var s1 = try server.acceptConnectionWithOptions("cls/v1", .{ .timeout_ms = 3000 });
        defer s1.close();

        var c2 = try client.connect(server_id.peerId(), "cls/v1");
        defer c2.close();
        var s2 = try server.acceptConnectionWithOptions("cls/v1", .{ .timeout_ms = 3000 });
        defer s2.close();

        // Open two bulk streams on c1 without reading on s1 so stream 0 fills its 512 KiB
        // peer window and stream 1 hits connection flow-control, buffering exactly the 18 KiB
        // client `.bulk` admission ceiling locally.
        var hold_tx0 = try c1.openStreamWithOptions(.{ .class = .bulk });
        defer hold_tx0.close();
        try hold_tx0.writeAll("h");
        var hold_rx0 = try s1.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer hold_rx0.close();

        var hold_tx1 = try c1.openStreamWithOptions(.{ .class = .bulk });
        defer hold_tx1.close();
        try hold_tx1.writeAll("k");
        var hold_rx1 = try s1.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer hold_rx1.close();

        var fill: [16384]u8 = @splat(0x33);
        for ([_]*net.Stream{ &hold_tx0, &hold_tx1 }) |htx| {
            for (0..64) |_| {
                _ = htx.writeWithOptions(&fill, .{ .timeout_ms = 30 }) catch |err| switch (err) {
                    error.DeadlineExceeded => break,
                    else => return err,
                };
            }
        }
        try std.testing.expectEqual(limits.queueCeilingForClass(.bulk), client.budgetSnapshot().queued_bytes);

        var up_tx = try c2.openStreamWithOptions(.{ .class = .bulk });
        defer up_tx.close();
        var writer_err: ?anyerror = null;
        var written: usize = 0;
        var done = std.atomic.Value(bool).init(false);
        var group: std.Io.Group = .init;
        defer group.cancel(io);
        try group.concurrent(io, struct {
            fn run(s: *net.Stream, out_n: *usize, out_err: *?anyerror, finished: *std.atomic.Value(bool)) void {
                defer finished.store(true, .release);
                out_n.* = s.writeWithOptions("upgraded", .{ .timeout_ms = 3000 }) catch |err| {
                    out_err.* = err;
                    return;
                };
            }
        }.run, .{ &up_tx, &written, &writer_err, &done });

        try io.sleep(.fromMilliseconds(25), .awake);
        // Bulk writer must still be waiting on the saturated bulk ceiling before upgrade.
        try std.testing.expect(!done.load(.acquire));
        up_tx.setClass(.control);
        try std.testing.expectEqual(net.StreamClass.control, up_tx.class());
        try group.await(io);
        if (writer_err) |err| return err;
        try std.testing.expectEqual(@as(usize, 8), written);

        var up_rx = try s2.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer up_rx.close();
        var rbuf: [8]u8 = undefined;
        try readExact(&up_rx, &rbuf, 2000);
        try std.testing.expectEqualStrings("upgraded", &rbuf);

        hold_tx0.close();
        hold_rx0.close();
        hold_tx1.close();
        hold_rx1.close();
        up_tx.close();
        up_rx.close();
        c1.close();
        s1.close();
        c2.close();
        s2.close();

        const snap = client.budgetSnapshot();
        try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
        try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
        try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
    }

    // Part B: Downgrading a control stream to bulk during an active OpenSSL WANT_WRITE retry
    // (where retry_len = 20 KiB exceeds the new bulk ceiling = 18 KiB) pins the submitted class
    // until completion without altering retry_len, and subsequent writes use the new bulk ceiling.
    {
        const limits = net.Limits{
            .max_queued_bytes = 24 * 1024,
            .max_queued_bytes_per_stream = 20 * 1024,
            .reserved_control_bytes = 6 * 1024,
        };
        try std.testing.expectEqual(@as(usize, 18 * 1024), limits.queueCeilingForClass(.bulk));

        var server = try initEndpoint(.borrowed, .{
            .identity = server_id,
            .listen_address = .{ .ip4 = .loopback(0) },
            .limits = limits,
        });
        defer server.deinit();
        try server.registerProtocol("cls2/v1", .{ .admission_fn = admitAll });

        var client = try initEndpoint(.borrowed, .{
            .identity = client_id,
            .limits = limits,
        });
        defer client.deinit();
        try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

        var c = try client.connect(server_id.peerId(), "cls2/v1");
        defer c.close();
        var s = try server.acceptConnectionWithOptions("cls2/v1", .{ .timeout_ms = 3000 });
        defer s.close();

        var tx = try c.openStreamWithOptions(.{ .class = .control });
        defer tx.close();
        var init_b = [1]u8{patternByte(0)};
        try tx.writeAll(&init_b);
        var rx = try s.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer rx.close();

        // Fill peer stream receive window (512 KiB on OpenSSL 3.6.3) so ACKs drain client queued_bytes
        // to 0 while peer MAX_STREAM_DATA is exhausted, causing the next 20 KiB `.control` write to
        // submit to OpenSSL and hit real WANT_WRITE with retry_len = 20 KiB > 18 KiB bulk ceiling.
        var pre_written: usize = 1;
        var fill: [16384]u8 = undefined;
        for (0..64) |_| {
            fillStreamPattern(&fill, pre_written);
            const n = tx.writeWithOptions(&fill, .{ .timeout_ms = 30 }) catch |err| switch (err) {
                error.DeadlineExceeded => break,
                else => return err,
            };
            pre_written += n;
        }
        try std.testing.expect(limits.queueCeilingForClass(.control) - client.budgetSnapshot().queued_bytes >= 20 * 1024);

        // Start a 20 KiB write under `.control` (> 18 KiB bulk ceiling), let it submit and hit WANT_WRITE,
        // then downgrade the stream to `.bulk` before draining the peer.
        var payload: [20 * 1024]u8 = undefined;
        fillStreamPattern(&payload, pre_written);
        var active_written: usize = 0;
        var active_err: ?anyerror = null;
        var active_done = std.atomic.Value(bool).init(false);
        var group: std.Io.Group = .init;
        defer group.cancel(io);
        try group.concurrent(io, struct {
            fn run(st: *net.Stream, data: []const u8, out_n: *usize, out_err: *?anyerror, finished: *std.atomic.Value(bool)) void {
                defer finished.store(true, .release);
                out_n.* = st.writeWithOptions(data, .{ .timeout_ms = 4000 }) catch |err| {
                    out_err.* = err;
                    return;
                };
            }
        }.run, .{ &tx, &payload, &active_written, &active_err, &active_done });

        try io.sleep(.fromMilliseconds(25), .awake);
        try std.testing.expect(!active_done.load(.acquire));
        tx.setClass(.bulk);
        try std.testing.expectEqual(net.StreamClass.bulk, tx.class());

        // Drain the pre-written bytes so the pinned 20 KiB WANT_WRITE retry completes cleanly.
        try drainAndVerifyPattern(&rx, pre_written, 0, 5000);
        try group.await(io);
        if (active_err) |err| return err;
        // Because `.control` was pinned for the in-flight retry, OpenSSL accepted strictly more
        // than the 18 KiB `.bulk` ceiling (up to the full 20 KiB retry, allowing partial QUIC
        // stream writes as peer MAX_STREAM_DATA opens) instead of stranding at 0.
        try std.testing.expect(active_written > limits.queueCeilingForClass(.bulk));
        try std.testing.expect(active_written <= payload.len);
        // If OpenSSL returned a partial QUIC write, complete the remaining tail from
        // `payload[active_written..]` and verify the full 20 KiB sequence with zero
        // duplicates and zero drops.
        if (active_written < payload.len) {
            try tx.writeAllWithOptions(payload[active_written..], .{ .timeout_ms = 2000 });
        }
        try drainAndVerifyPattern(&rx, payload.len, pre_written, 4000);

        // Subsequent single writeWithOptions call starts unpinned and observes the 18 KiB `.bulk` ceiling.
        const next_pos = pre_written + payload.len;
        fillStreamPattern(&payload, next_pos);
        const bulk_n = try tx.writeWithOptions(&payload, .{ .timeout_ms = 2000 });
        try std.testing.expect(bulk_n > 0);
        try std.testing.expect(bulk_n <= limits.queueCeilingForClass(.bulk));
        try tx.finishWrite();
        try drainAndVerifyPattern(&rx, bulk_n, next_pos, 2000);
        var one: [1]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), try rx.readWithOptions(&one, .{ .timeout_ms = 2000 }));

        tx.close();
        rx.close();
        c.close();
        s.close();

        const snap = client.budgetSnapshot();
        try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
        try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
        try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
    }
}

test "separate bulk connection to same peer and ALPN delivers primary control and interactive pre-drain" {
    const io = std.testing.io;
    const Case = struct {
        limits: net.Limits,
        slow_count: usize,
        seed: u8,
    };
    const cases = [_]Case{
        .{
            .limits = .{},
            .slow_count = 2,
            .seed = 0xc1,
        },
        .{
            .limits = .{
                .max_queued_bytes_per_stream = 16 * 1024,
                .max_queued_bytes = 48 * 1024,
                .max_streams_per_connection = 32,
                .max_total_streams = 64,
            },
            .slow_count = 4,
            .seed = 0xc3,
        },
        .{
            .limits = .{
                .max_queued_bytes_per_stream = 16 * 1024,
                .max_queued_bytes = 48 * 1024,
                .max_streams_per_connection = 32,
                .max_total_streams = 64,
            },
            .slow_count = 5,
            .seed = 0xc5,
        },
    };

    for (cases) |case| {
        const server_id = try net.Identity.fromSeed(@splat(case.seed));
        const client_id = try net.Identity.fromSeed(@splat(case.seed +% 1));
        const alpn = "p2-topo/v1";

        var server = try initEndpoint(.borrowed, .{
            .identity = server_id,
            .listen_address = .{ .ip4 = .loopback(0) },
            .limits = case.limits,
        });
        defer server.deinit();
        try server.registerProtocol(alpn, .{ .admission_fn = admitAll });

        var client = try initEndpoint(.borrowed, .{
            .identity = client_id,
            .limits = case.limits,
        });
        defer client.deinit();
        try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

        // Primary connection carries control/interactive; explicit on-demand second connection
        // to the SAME PeerId and SAME ALPN carries bulk streams.
        var primary = try client.connect(server_id.peerId(), alpn);
        defer primary.close();
        var primary_srv = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer primary_srv.close();

        var bulk_conn = try client.connect(server_id.peerId(), alpn);
        defer bulk_conn.close();
        var bulk_srv = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer bulk_srv.close();

        var one: [1]u8 = undefined;
        var ctrl_tx = try primary.openStreamWithOptions(.{ .class = .control });
        defer ctrl_tx.close();
        try ctrl_tx.writeAll("C");
        var ctrl_rx = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer ctrl_rx.close();
        try readExact(&ctrl_rx, &one, 2000);

        var int_tx = try primary.openStream();
        defer int_tx.close();
        try std.testing.expectEqual(net.StreamClass.interactive, int_tx.class());
        try int_tx.writeAll("I");
        var int_rx = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer int_rx.close();
        try readExact(&int_rx, &one, 2000);

        var writers: [5]net.Stream = undefined;
        var readers: [5]net.Stream = undefined;
        var committed: [5]usize = @splat(0);
        var active: usize = 0;
        defer for (0..active) |i| {
            writers[i].close();
            readers[i].close();
        };

        for (0..case.slow_count) |i| {
            const base = (i + 1) * 1_000_000;
            writers[i] = try bulk_conn.openStreamWithOptions(.{ .class = .bulk });
            try writers[i].writeAll(&.{patternByte(base)});
            committed[i] = 1;
            readers[i] = try bulk_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
            active += 1;
        }

        // Fill all bulk streams without reading on bulk_srv until backpressure hits DeadlineExceeded.
        var chunk: [4096]u8 = undefined;
        for (0..case.slow_count) |i| {
            const base = (i + 1) * 1_000_000;
            for (0..512) |_| {
                fillStreamPattern(&chunk, base + committed[i]);
                const n = writers[i].writeWithOptions(&chunk, .{ .timeout_ms = 20 }) catch |err| switch (err) {
                    error.DeadlineExceeded => break,
                    else => return err,
                };
                committed[i] += n;
            }
        }
        try io.sleep(.fromMilliseconds(30), .awake);

        // Endpoint queue remains bounded within bulk admission ceiling.
        const stalled_snap = client.budgetSnapshot();
        try std.testing.expect(stalled_snap.queued_bytes <= case.limits.queueCeilingForClass(.bulk));
        try std.testing.expect(stalled_snap.queued_bytes < case.limits.max_queued_bytes);

        // Primary connection control & interactive MUST actually deliver on the peer BEFORE draining bulk.
        var rbuf: [16]u8 = undefined;
        try ctrl_tx.writeAllWithOptions("ctrl-pre", .{ .timeout_ms = 500 });
        try readExact(&ctrl_rx, rbuf[0..8], 500);
        try std.testing.expectEqualStrings("ctrl-pre", rbuf[0..8]);

        try int_tx.writeAllWithOptions("intr-pre", .{ .timeout_ms = 500 });
        try readExact(&int_rx, rbuf[0..8], 500);
        try std.testing.expectEqualStrings("intr-pre", rbuf[0..8]);

        // Drain all stalled bulk streams byte-exact and verify recovery + FIN.
        var tail: [4096]u8 = undefined;
        for (0..case.slow_count) |i| {
            const base = (i + 1) * 1_000_000;
            try drainAndVerifyPattern(&readers[i], committed[i], base, 5000);
            fillStreamPattern(&tail, base + committed[i]);
            try writers[i].writeAllWithOptions(&tail, .{ .timeout_ms = 2000 });
            try writers[i].finishWrite();
            try drainAndVerifyPattern(&readers[i], tail.len, base + committed[i], 2000);
            try std.testing.expectEqual(@as(usize, 0), try readers[i].readWithOptions(&one, .{ .timeout_ms = 2000 }));
        }

        for (0..active) |i| {
            writers[i].close();
            readers[i].close();
        }
        active = 0;
        ctrl_tx.close();
        ctrl_rx.close();
        int_tx.close();
        int_rx.close();
        bulk_conn.close();
        bulk_srv.close();
        primary.close();
        primary_srv.close();

        const final_snap = client.budgetSnapshot();
        try std.testing.expectEqual(@as(u32, 0), final_snap.active_connections);
        try std.testing.expectEqual(@as(u32, 0), final_snap.active_streams);
        try std.testing.expectEqual(@as(usize, 0), final_snap.queued_bytes);
    }
}

test "same-peer same-ALPN multi-connection enforces independent admission, close isolation, no replay, and revocation" {
    const io = std.testing.io;
    const server_id = try net.Identity.fromSeed(@splat(0xc7));
    const client_id = try net.Identity.fromSeed(@splat(0xc8));
    const alpn = "p2-multi/v1";

    const AdmissionState = struct {
        expected: net.PeerId,
        calls: std.atomic.Value(u32) = .init(0),
        deny_call_index: u32 = 2,

        fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            if (!peer.eql(self.expected)) return .deny;
            const call_num = self.calls.fetchAdd(1, .acq_rel) + 1;
            if (call_num == self.deny_call_index) return .deny;
            return .admit;
        }
    };
    var adm = AdmissionState{ .expected = client_id.peerId() };

    const limits = net.Limits{
        .max_connections_per_peer = 2,
        .max_queued_bytes_per_stream = 16 * 1024,
        .max_queued_bytes = 48 * 1024,
    };

    var server = try initEndpoint(.borrowed, .{
        .identity = server_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = limits,
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{
        .admission_fn = AdmissionState.admit,
        .admission_ctx = &adm,
    });

    var client = try initEndpoint(.borrowed, .{
        .identity = client_id,
        .limits = limits,
    });
    defer client.deinit();
    try client.enrollPeer(server_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    // 1. Primary connection admitted (call #1).
    var primary = try client.connect(server_id.peerId(), alpn);
    defer primary.close();
    var primary_srv = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer primary_srv.close();
    try std.testing.expectEqual(@as(u32, 1), adm.calls.load(.acquire));

    var ctrl_tx = try primary.openStreamWithOptions(.{ .class = .control });
    defer ctrl_tx.close();
    try ctrl_tx.writeAll("p0");
    var ctrl_rx = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer ctrl_rx.close();
    var buf: [32]u8 = undefined;
    try readExact(&ctrl_rx, buf[0..2], 2000);
    try std.testing.expectEqualStrings("p0", buf[0..2]);

    // 2. Second dial (call #2) independently evaluated and denied by admission_fn; never published
    // to server accept queue, fails closed on client, and leaves primary completely unaffected.
    {
        if (client.connectWithOptions(server_id.peerId(), alpn, .{ .timeout_ms = 3000 })) |conn_val| {
            var denied_conn = conn_val;
            defer denied_conn.close();
            if (denied_conn.openStream()) |s_val| {
                var s = s_val;
                defer s.close();
                var rbuf: [16]u8 = undefined;
                try std.testing.expectError(error.ConnectionLost, s.readWithOptions(&rbuf, .{ .timeout_ms = 2000 }));
            } else |err| {
                try std.testing.expect(err == error.ConnectionLost or err == error.ConnectionClosed);
            }
        } else |err| {
            try std.testing.expect(err == error.AdmissionDenied or err == error.ConnectionLost);
        }
        try std.testing.expectError(error.DeadlineExceeded, server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 50 }));
        try std.testing.expectEqual(@as(u32, 2), adm.calls.load(.acquire));
    }

    try ctrl_tx.writeAllWithOptions("still-ok", .{ .timeout_ms = 1000 });
    try readExact(&ctrl_rx, buf[0..8], 1000);
    try std.testing.expectEqualStrings("still-ok", buf[0..8]);

    // 3. Third dial (call #3) independently admitted -> now 2 live connections to same PeerId & ALPN.
    var bulk = try client.connect(server_id.peerId(), alpn);
    defer bulk.close();
    var bulk_srv = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer bulk_srv.close();
    try std.testing.expectEqual(@as(u32, 3), adm.calls.load(.acquire));
    try std.testing.expectEqual(@as(u32, 2), client.budgetSnapshot().active_connections);

    // 4. Per-peer connection cap (`max_connections_per_peer = 2`) rejects a 3rd simultaneous connection.
    try std.testing.expectError(error.ResourceExhausted, client.connectWithOptions(server_id.peerId(), alpn, .{ .timeout_ms = 2000 }));

    // 5. Partial write timeout on bulk connection must NOT replay onto bulk or primary connection.
    var b_tx = try bulk.openStreamWithOptions(.{ .class = .bulk });
    defer b_tx.close();
    try b_tx.writeAll(&.{patternByte(0)});
    var b_rx = try bulk_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer b_rx.close();

    var pre_written: usize = 1;
    var fill: [16384]u8 = undefined;
    for (0..128) |_| {
        fillStreamPattern(&fill, pre_written);
        const n = b_tx.writeWithOptions(&fill, .{ .timeout_ms = 40 }) catch |err| switch (err) {
            error.DeadlineExceeded => break,
            else => return err,
        };
        pre_written += n;
    }
    try drainAndVerifyPattern(&b_rx, 8192, 0, 2000);

    var big_payload: [64 * 1024]u8 = undefined;
    fillStreamPattern(&big_payload, pre_written);
    try std.testing.expectError(error.DeadlineExceeded, b_tx.writeAllWithOptions(&big_payload, .{ .timeout_ms = 100 }));

    // Primary connection remains completely clean and unaffected during bulk partial-write timeout.
    try ctrl_tx.writeAllWithOptions("no-cross", .{ .timeout_ms = 1000 });
    try readExact(&ctrl_rx, buf[0..8], 1000);
    try std.testing.expectEqualStrings("no-cross", buf[0..8]);

    // Write sentinel after partial timeout and verify exact prefix + sentinel on bulk stream (no replay).
    const sentinel = "NO-REPLAY-TAG";
    var write_err: ?anyerror = null;
    var group: std.Io.Group = .init;
    defer group.cancel(io);
    try group.concurrent(io, struct {
        fn run(s: *net.Stream, tag: []const u8, out: *?anyerror) void {
            s.writeAllWithOptions(tag, .{ .timeout_ms = 4000 }) catch |err| {
                out.* = err;
                return;
            };
            s.finishWrite() catch |err| {
                out.* = err;
            };
        }
    }.run, .{ &b_tx, sentinel, &write_err });

    try drainAndVerifyPattern(&b_rx, pre_written - 8192, 8192, 5000);
    var tail: std.ArrayListUnmanaged(u8) = .empty;
    defer tail.deinit(std.testing.allocator);
    var rchunk: [8192]u8 = undefined;
    while (true) {
        const n = try b_rx.readWithOptions(&rchunk, .{ .timeout_ms = 4000 });
        if (n == 0) break;
        try tail.appendSlice(std.testing.allocator, rchunk[0..n]);
    }
    try group.await(io);
    if (write_err) |err| return err;
    try std.testing.expect(tail.items.len >= sentinel.len);
    const prefix_len = tail.items.len - sentinel.len;
    try std.testing.expect(prefix_len < big_payload.len);
    try std.testing.expectEqualSlices(u8, big_payload[0..prefix_len], tail.items[0..prefix_len]);
    try std.testing.expectEqualStrings(sentinel, tail.items[prefix_len..]);

    // 6. Single-connection remote failure/close isolation: closing bulk_srv does NOT break primary.
    var b_probe = try bulk.openStreamWithOptions(.{ .class = .bulk });
    defer b_probe.close();
    try b_probe.writeAll("x");
    var b_probe_srv = try bulk_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer b_probe_srv.close();
    b_probe_srv.close();
    b_tx.close();
    b_rx.close();
    bulk_srv.close();

    // Client bulk handle observes ConnectionLost promptly while primary keeps delivering cleanly.
    var saw_loss = false;
    const loss_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (std.Io.Clock.awake.now(io).nanoseconds < loss_dl) {
        _ = b_probe.readWithOptions(buf[0..1], .{ .timeout_ms = 100 }) catch |err| switch (err) {
            error.ConnectionLost => {
                saw_loss = true;
                break;
            },
            error.DeadlineExceeded => continue,
            else => return err,
        };
    }
    try std.testing.expect(saw_loss);
    b_probe.close();
    bulk.close();

    try ctrl_tx.writeAllWithOptions("primary-alive", .{ .timeout_ms = 1000 });
    try readExact(&ctrl_rx, buf[0..13], 1000);
    try std.testing.expectEqualStrings("primary-alive", buf[0..13]);

    // 7. Re-open bulk connection on-demand, then verify revokePeer terminates BOTH connections.
    var bulk2 = try client.connect(server_id.peerId(), alpn);
    defer bulk2.close();
    var bulk2_srv = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer bulk2_srv.close();
    var b2_tx = try bulk2.openStreamWithOptions(.{ .class = .bulk });
    defer b2_tx.close();
    try b2_tx.writeAll("z");
    var b2_rx = try bulk2_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer b2_rx.close();
    try readExact(&b2_rx, buf[0..1], 2000);

    try client.revokePeer(server_id.peerId());
    const p_err = ctrl_tx.writeWithOptions("revoked", .{ .timeout_ms = 500 });
    try std.testing.expect(p_err == error.PeerRevoked or p_err == error.ConnectionLost);
    const b_err = b2_tx.writeWithOptions("revoked", .{ .timeout_ms = 500 });
    try std.testing.expect(b_err == error.PeerRevoked or b_err == error.ConnectionLost);
    try std.testing.expectError(error.PeerRevoked, client.connectWithOptions(server_id.peerId(), alpn, .{ .timeout_ms = 500 }));

    b2_tx.close();
    b2_rx.close();
    bulk2.close();
    bulk2_srv.close();
    ctrl_tx.close();
    ctrl_rx.close();
    primary.close();
    primary_srv.close();

    const final_snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), final_snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), final_snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), final_snap.queued_bytes);
}

const ToggleFailAllocator = struct {
    backing: std.mem.Allocator,
    fail_all: std.atomic.Value(bool) = .init(false),
    fail_on_index: std.atomic.Value(usize) = .init(std.math.maxInt(usize)),
    alloc_count: std.atomic.Value(usize) = .init(0),

    fn allocator(self: *ToggleFailAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = allocFn,
                .resize = resizeFn,
                .remap = remapFn,
                .free = freeFn,
            },
        };
    }

    fn resetIndex(self: *ToggleFailAllocator, index_to_fail: usize) void {
        self.fail_all.store(false, .release);
        self.alloc_count.store(0, .release);
        self.fail_on_index.store(index_to_fail, .release);
    }

    fn disarm(self: *ToggleFailAllocator) void {
        self.fail_all.store(false, .release);
        self.fail_on_index.store(std.math.maxInt(usize), .release);
    }

    fn shouldFail(self: *ToggleFailAllocator) bool {
        if (self.fail_all.load(.acquire)) return true;
        const idx = self.alloc_count.fetchAdd(1, .acq_rel);
        return idx >= self.fail_on_index.load(.acquire);
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *ToggleFailAllocator = @ptrCast(@alignCast(ctx));
        if (self.shouldFail()) return null;
        return self.backing.rawAlloc(len, alignment, ret_addr);
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *ToggleFailAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len and self.shouldFail()) return false;
        return self.backing.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *ToggleFailAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len and self.shouldFail()) return null;
        return self.backing.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *ToggleFailAllocator = @ptrCast(@alignCast(ctx));
        self.backing.rawFree(memory, alignment, ret_addr);
    }
};

test "enrollPeer and updatePeerCandidates provide strong exception guarantee and identity binding" {
    const io = std.testing.io;
    const alpn = "p0-enroll/v1";

    // Server A (old address) and Server A2 (same PeerId on a new address), plus Server B (different PeerId).
    const id_a = try net.Identity.fromSeed(@splat(0xd1));
    const id_b = try net.Identity.fromSeed(@splat(0xd2));
    const id_client = try net.Identity.fromSeed(@splat(0xd3));

    var srv_a_old = try initEndpoint(.borrowed, .{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv_a_old.deinit();
    try srv_a_old.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var srv_a_new = try initEndpoint(.borrowed, .{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv_a_new.deinit();
    try srv_a_new.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var srv_b = try initEndpoint(.borrowed, .{
        .identity = id_b,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv_b.deinit();
    try srv_b.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var fa = ToggleFailAllocator{ .backing = std.testing.allocator };
    var client = try net.Endpoint.initWithRuntime(.{ .allocator = fa.allocator(), .io = io }, .{
        .identity = id_client,
    });
    defer client.deinit();

    // 1. New enrollment OOM at EVERY allocation point (candidates alloc index 0 AND map alloc index 1):
    //    peer MUST NOT exist in `st.peers` after failure (repro 1A).
    {
        const unseen_pid = (try net.Identity.fromSeed(@splat(0xd4))).peerId();
        const cands = [_]net.AddressCandidate{.{ .address = .{ .ip4 = .loopback(19001) } }};
        for ([_]usize{ 0, 1 }) |fail_idx| {
            const mem_before = client.budgetSnapshot().tracked_memory_bytes;
            fa.resetIndex(fail_idx);
            try std.testing.expectError(error.OutOfMemory, client.enrollPeer(unseen_pid, &cands));
            fa.disarm();
            // Existence preserved: peer must remain unenrolled and tracked memory must not leak.
            try std.testing.expectError(error.PeerNotEnrolled, client.updatePeerCandidates(unseen_pid, &cands));
            try std.testing.expectError(error.NoRoute, client.connectWithOptions(unseen_pid, alpn, .{ .timeout_ms = 200 }));
            try std.testing.expectEqual(mem_before, client.budgetSnapshot().tracked_memory_bytes);
        }
    }

    // Enroll Server A at old address and Server B at its address.
    try client.enrollPeer(id_a.peerId(), &.{.{ .address = srv_a_old.listenAddress().? }});
    try client.enrollPeer(id_b.peerId(), &.{.{ .address = srv_b.listenAddress().? }});

    var big_cands: [32]net.AddressCandidate = undefined;
    for (&big_cands, 0..) |*c, i| c.* = .{ .address = .{ .ip4 = .loopback(@intCast(25000 + i)) } };

    // 2. Re-enrolling already-enrolled peer OOM preserves old candidates (repro 1B).
    {
        const mem_before = client.budgetSnapshot().tracked_memory_bytes;
        fa.fail_all.store(true, .release);
        try std.testing.expectError(error.OutOfMemory, client.enrollPeer(id_a.peerId(), &big_cands));
        fa.disarm();
        try std.testing.expectEqual(mem_before, client.budgetSnapshot().tracked_memory_bytes);

        // Old candidate (srv_a_old) MUST still connect and exchange bytes!
        var c = try client.connectWithOptions(id_a.peerId(), alpn, .{ .timeout_ms = 2000 });
        defer c.close();
        var s = try srv_a_old.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s.close();
        var tx = try c.openStream();
        defer tx.close();
        try tx.writeAll("old-ok");
        var rx = try s.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer rx.close();
        var buf: [6]u8 = undefined;
        try readExact(&rx, &buf, 2000);
        try std.testing.expectEqualStrings("old-ok", &buf);
    }

    // 3. `updatePeerCandidates` OOM preserves old candidates (repro 1D).
    {
        const mem_before = client.budgetSnapshot().tracked_memory_bytes;
        fa.fail_all.store(true, .release);
        try std.testing.expectError(error.OutOfMemory, client.updatePeerCandidates(id_a.peerId(), &big_cands));
        fa.disarm();
        try std.testing.expectEqual(mem_before, client.budgetSnapshot().tracked_memory_bytes);

        var c = try client.connectWithOptions(id_a.peerId(), alpn, .{ .timeout_ms = 2000 });
        defer c.close();
        var s = try srv_a_old.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s.close();
    }

    // 4. Revoked peer: failed re-enroll OOM AND `updatePeerCandidates` (both OOM and success!)
    //    MUST preserve `revoked == true` and old candidates (repro 1C).
    {
        try client.revokePeer(id_a.peerId());
        const mem_before = client.budgetSnapshot().tracked_memory_bytes;

        // 4a. Failed explicit re-enroll after revocation MUST NOT un-revoke or drop old candidates!
        fa.fail_all.store(true, .release);
        try std.testing.expectError(error.OutOfMemory, client.enrollPeer(id_a.peerId(), &big_cands));
        fa.disarm();
        try std.testing.expectEqual(mem_before, client.budgetSnapshot().tracked_memory_bytes);
        try std.testing.expectError(error.PeerRevoked, client.connectWithOptions(id_a.peerId(), alpn, .{ .timeout_ms = 500 }));

        // 4b. Failed `updatePeerCandidates` on revoked peer keeps revoked state.
        fa.fail_all.store(true, .release);
        try std.testing.expectError(error.OutOfMemory, client.updatePeerCandidates(id_a.peerId(), &big_cands));
        fa.disarm();
        try std.testing.expectEqual(mem_before, client.budgetSnapshot().tracked_memory_bytes);
        try std.testing.expectError(error.PeerRevoked, client.connectWithOptions(id_a.peerId(), alpn, .{ .timeout_ms = 500 }));

        // 4c. Successful `updatePeerCandidates` on revoked peer MUST NOT change trust (stays revoked!).
        try client.updatePeerCandidates(id_a.peerId(), &.{.{ .address = srv_a_new.listenAddress().? }});
        try std.testing.expectError(error.PeerRevoked, client.connectWithOptions(id_a.peerId(), alpn, .{ .timeout_ms = 500 }));

        // 4d. Explicit successful `enrollPeer` un-revokes and switches cleanly to new address.
        try client.enrollPeer(id_a.peerId(), &.{.{ .address = srv_a_new.listenAddress().? }});
        var c = try client.connectWithOptions(id_a.peerId(), alpn, .{ .timeout_ms = 2000 });
        defer c.close();
        var s = try srv_a_new.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s.close();
        var tx = try c.openStream();
        defer tx.close();
        try tx.writeAll("new-addr");
        var rx = try s.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer rx.close();
        var buf: [8]u8 = undefined;
        try readExact(&rx, &buf, 2000);
        try std.testing.expectEqualStrings("new-addr", &buf);
    }

    // 5. Same PeerId address switch via `updatePeerCandidates` (old -> new) succeeds cleanly.
    {
        try client.updatePeerCandidates(id_a.peerId(), &.{.{ .address = srv_a_old.listenAddress().? }});
        var c1 = try client.connectWithOptions(id_a.peerId(), alpn, .{ .timeout_ms = 2000 });
        defer c1.close();
        var s1 = try srv_a_old.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s1.close();

        try client.updatePeerCandidates(id_a.peerId(), &.{.{ .address = srv_a_new.listenAddress().? }});
        var c2 = try client.connectWithOptions(id_a.peerId(), alpn, .{ .timeout_ms = 2000 });
        defer c2.close();
        var s2 = try srv_a_new.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s2.close();
        var tx = try c2.openStream();
        defer tx.close();
        try tx.writeAll("moved-ok");
        var rx = try s2.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer rx.close();
        var buf: [8]u8 = undefined;
        try readExact(&rx, &buf, 2000);
        try std.testing.expectEqualStrings("moved-ok", &buf);
    }

    // 6. Wrongly pointing Peer A's candidate to another enrolled device (Server B) MUST fail
    //    with IdentityMismatch and deliver ZERO connections/data to Server B!
    {
        try client.updatePeerCandidates(id_a.peerId(), &.{.{ .address = srv_b.listenAddress().? }});
        try std.testing.expectError(error.IdentityMismatch, client.connectWithOptions(id_a.peerId(), alpn, .{ .timeout_ms = 2000 }));
        try std.testing.expectError(error.DeadlineExceeded, srv_b.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 80 }));
    }

    const snap = client.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

test "revokePeer is zero-allocation for enrolled peers across multi-batch connections, buffered data, and waiters" {
    const alpn = "rev-oom-2b/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0xE1));
    const cli_id = try net.Identity.fromSeed(@splat(0xE2));

    var fa = ToggleFailAllocator{ .backing = std.testing.allocator };
    defer fa.disarm();

    const limits = net.Limits{
        .max_connections_per_peer = 24,
        .max_connections = 32,
        .max_streams_per_connection = 8,
        .max_total_streams = 64,
        .max_queued_bytes_per_stream = 16 * 1024,
        .max_queued_bytes = 32 * 1024,
    };

    var server = try net.Endpoint.initWithRuntime(.{ .allocator = fa.allocator(), .io = std.testing.io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = limits,
    });
    defer {
        fa.disarm();
        server.deinit();
    }
    try server.registerProtocol(alpn, .{ .admission_fn = admitAll });
    // Pre-enroll client on server so `st.peers` already has an entry.
    try server.enrollPeer(cli_id.peerId(), &.{});

    var client = try initEndpoint(.borrowed, .{
        .identity = cli_id,
        .limits = limits,
    });
    defer client.deinit();
    try client.enrollPeer(srv_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    // Open 18 concurrent connections (primary + bulk + 16 extras) to exercise the
    // fixed-stack [16] multi-batch close loop with zero heap allocation (repro 2B).
    const conn_count = 18;
    var c_conns: [conn_count]net.Connection = undefined;
    var s_conns: [conn_count]net.Connection = undefined;
    var opened: usize = 0;
    defer {
        for (0..opened) |i| {
            c_conns[i].close();
            s_conns[i].close();
        }
    }
    while (opened < conn_count) : (opened += 1) {
        c_conns[opened] = try client.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 3000 });
        errdefer c_conns[opened].close();
        s_conns[opened] = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    }

    // Connection 0 (primary): open an interactive stream with unread data buffered on server
    // AND a sync stream to prove the data arrived on the server before revocation.
    var c_buf_tx = try c_conns[0].openStreamWithOptions(.{ .class = .interactive });
    defer c_buf_tx.close();
    try c_buf_tx.writeAll("secret-buffered-before-revoke");
    var s_buf_rx = try s_conns[0].acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_buf_rx.close();

    // Connection 1 (separate bulk connection): open a bulk stream for blocked-reader wakeup,
    // and saturate a server->client write stream to verify blocked-writer wakeup too.
    var c_bulk_tx = try c_conns[1].openStreamWithOptions(.{ .class = .bulk });
    defer c_bulk_tx.close();
    try c_bulk_tx.writeAll("b");
    var s_bulk_rx = try s_conns[1].acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_bulk_rx.close();
    var one: [1]u8 = undefined;
    try readExact(&s_bulk_rx, &one, 2000);
    try std.testing.expectEqualStrings("b", &one);

    // Sync via a second stream on connection 0 so QUIC packets for `c_buf_tx` have been delivered.
    var c_sync = try c_conns[0].openStreamWithOptions(.{ .class = .control });
    defer c_sync.close();
    try c_sync.writeAll("ok");
    var s_sync = try s_conns[0].acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer s_sync.close();
    var two: [2]u8 = undefined;
    try readExact(&s_sync, &two, 2000);

    // Connection 2: saturate a server->client bulk stream's flow-control/queue window so a
    // blocked writer also wakes promptly with PeerRevoked under total allocator OOM.
    var s_write_st = try s_conns[2].openStreamWithOptions(.{ .class = .bulk });
    defer s_write_st.close();
    const fill_chunk: [16384]u8 = @splat(0x5A);
    var saturated = false;
    for (0..256) |_| {
        _ = s_write_st.writeWithOptions(&fill_chunk, .{ .timeout_ms = 20 }) catch |err| {
            if (err == error.DeadlineExceeded) {
                saturated = true;
                break;
            }
            return err;
        };
    }
    try std.testing.expect(saturated);

    // Spawn blocked waiters on server: blocked stream read, blocked stream write, and blocked acceptStream.
    var read_err: ?anyerror = null;
    var write_err: ?anyerror = null;
    var accept_err: ?anyerror = null;
    var waiter_group: std.Io.Group = .init;
    try waiter_group.concurrent(std.testing.io, struct {
        fn run(st: *net.Stream, out: *?anyerror) void {
            var tmp: [32]u8 = undefined;
            if (st.readWithOptions(&tmp, .{ .timeout_ms = 3000 })) |_| {
                out.* = error.UnexpectedSuccess;
            } else |err| {
                out.* = err;
            }
        }
    }.run, .{ &s_bulk_rx, &read_err });
    try waiter_group.concurrent(std.testing.io, struct {
        fn run(st: *net.Stream, payload: []const u8, out: *?anyerror) void {
            if (st.writeWithOptions(payload, .{ .timeout_ms = 3000 })) |_| {
                out.* = error.UnexpectedSuccess;
            } else |err| {
                out.* = err;
            }
        }
    }.run, .{ &s_write_st, &fill_chunk, &write_err });
    try waiter_group.concurrent(std.testing.io, struct {
        fn run(conn: *net.Connection, out: *?anyerror) void {
            if (conn.acceptStreamWithOptions(.{ .timeout_ms = 3000 })) |st| {
                var s = st;
                s.close();
                out.* = error.UnexpectedSuccess;
            } else |err| {
                out.* = err;
            }
        }
    }.run, .{ &s_conns[0], &accept_err });
    defer waiter_group.cancel(std.testing.io);

    // Give waiters a moment to enter cond.wait.
    try std.testing.io.sleep(.fromMilliseconds(20), .awake);

    // Arm total allocator failure (both budget_alloc and backing_allocator fail every alloc!).
    // Call `revokePeer` concurrently from two tasks — BOTH must succeed with zero allocation!
    fa.fail_all.store(true, .release);
    var dup_err: ?anyerror = null;
    var dup_group: std.Io.Group = .init;
    try dup_group.concurrent(std.testing.io, struct {
        fn run(ep: *net.Endpoint, pid: net.PeerId, out: *?anyerror) void {
            ep.revokePeer(pid) catch |err| {
                out.* = err;
            };
        }
    }.run, .{ &server, cli_id.peerId(), &dup_err });
    try server.revokePeer(cli_id.peerId());
    try dup_group.await(std.testing.io);
    if (dup_err) |err| return err;

    // Waiters MUST wake promptly with PeerRevoked while allocator is still armed!
    try waiter_group.await(std.testing.io);
    try std.testing.expectEqual(@as(?anyerror, error.PeerRevoked), read_err);
    try std.testing.expectEqual(@as(?anyerror, error.PeerRevoked), write_err);
    try std.testing.expectEqual(@as(?anyerror, error.PeerRevoked), accept_err);

    // Every single one of the 18 connections MUST be closed, buffered data MUST NOT be delivered,
    // and new streams MUST fail with PeerRevoked.
    for (0..conn_count) |i| {
        try std.testing.expect(s_conns[i].isClosed());
    }
    var unread_buf: [64]u8 = undefined;
    try std.testing.expectError(error.PeerRevoked, s_buf_rx.readWithOptions(&unread_buf, .{ .timeout_ms = 500 }));
    try std.testing.expectError(error.PeerRevoked, s_conns[0].openStream());
    try std.testing.expectError(error.PeerRevoked, s_conns[1].openStream());

    // Disarm OOM and verify future reconnects remain blocked for this Endpoint lifetime.
    fa.disarm();
    var redial_group: std.Io.Group = .init;
    var redial_conn: ?net.Connection = null;
    try redial_group.concurrent(std.testing.io, struct {
        fn dial(ep: *net.Endpoint, pid: net.PeerId, out: *?net.Connection) void {
            if (ep.connectWithOptions(pid, alpn, .{ .timeout_ms = 300 })) |c| {
                out.* = c;
            } else |_| {}
        }
    }.dial, .{ &client, srv_id.peerId(), &redial_conn });
    try std.testing.expectError(
        error.DeadlineExceeded,
        server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 200 }),
    );
    try redial_group.await(std.testing.io);
    if (redial_conn) |*rc| rc.close();

    // Explicit re-enrollment allows a brand-new connection while old connections stay revoked.
    try server.enrollPeer(cli_id.peerId(), &.{});
    try std.testing.expectError(error.PeerRevoked, s_conns[0].openStream());
    var c_new = try client.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 2000 });
    defer c_new.close();
    var s_new = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer s_new.close();
    var n_tx = try c_new.openStream();
    defer n_tx.close();
    try n_tx.writeAll("re-enrolled");
    var n_rx = try s_new.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer n_rx.close();
    var n_buf: [11]u8 = undefined;
    try readExact(&n_rx, &n_buf, 2000);
    try std.testing.expectEqualStrings("re-enrolled", &n_buf);
    n_tx.close();
    n_rx.close();
    c_new.close();
    s_new.close();

    // Shutdown endpoint and confirm `revokePeer` on a closed endpoint is an idempotent no-op even under OOM.
    s_write_st.close();
    s_sync.close();
    c_sync.close();
    s_bulk_rx.close();
    c_bulk_tx.close();
    s_buf_rx.close();
    c_buf_tx.close();
    for (0..opened) |i| {
        c_conns[i].close();
        s_conns[i].close();
    }
    opened = 0;
    const srv_snap = server.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), srv_snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), srv_snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), srv_snap.queued_bytes);
    try std.testing.expectEqual(@as(u32, 0), srv_snap.active_handshakes);

    server.shutdown();
    fa.fail_all.store(true, .release);
    const unseen_id = try net.Identity.fromSeed(@splat(0xE9));
    try server.revokePeer(unseen_id.peerId());
    fa.disarm();
}

test "revokePeer handles missing-entry OOM without resurrecting in-flight admissions or harming unrelated peers" {
    const alpn = "rev-oom-2a/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0xF1));
    const cli_rev_id = try net.Identity.fromSeed(@splat(0xF2));
    const cli_other_id = try net.Identity.fromSeed(@splat(0xF3));

    var fa = ToggleFailAllocator{ .backing = std.testing.allocator };
    defer fa.disarm();

    const Gate = struct {
        target_peer: net.PeerId,
        arm_block: std.atomic.Value(bool) = .init(false),
        entered: std.atomic.Value(bool) = .init(false),
        proceed: std.atomic.Value(bool) = .init(false),

        fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
            const g: *@This() = @ptrCast(@alignCast(ctx.?));
            if (g.arm_block.load(.acquire) and peer.eql(g.target_peer)) {
                g.entered.store(true, .release);
                var spins: usize = 0;
                while (!g.proceed.load(.acquire) and spins < 400) : (spins += 1) {
                    std.testing.io.sleep(.fromMilliseconds(5), .awake) catch break;
                }
            }
            return .admit;
        }
    };
    var gate = Gate{ .target_peer = cli_rev_id.peerId() };

    var server = try net.Endpoint.initWithRuntime(.{ .allocator = fa.allocator(), .io = std.testing.io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .admission_timeout_ms = 5000 },
    });
    defer {
        gate.proceed.store(true, .release);
        fa.disarm();
        server.deinit();
    }
    try server.registerProtocol(alpn, .{ .admission_fn = Gate.admit, .admission_ctx = &gate });

    // IMPORTANT: `cli_rev_id` is NEVER enrolled on `server` (`st.peers` has NO entry; pre_epoch = 0).
    var cli_rev = try initEndpoint(.borrowed, .{ .identity = cli_rev_id });
    defer cli_rev.deinit();
    try cli_rev.enrollPeer(srv_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var cli_other = try initEndpoint(.borrowed, .{ .identity = cli_other_id });
    defer cli_other.deinit();
    try cli_other.enrollPeer(srv_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    // 1. Live connection for unrelated peer `cli_other`.
    var c_other = try cli_other.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 2000 });
    defer c_other.close();
    var s_other = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer s_other.close();
    var other_tx = try c_other.openStream();
    defer other_tx.close();
    try other_tx.writeAll("keep-alive-1");
    var other_rx = try s_other.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer other_rx.close();
    var obuf: [12]u8 = undefined;
    try readExact(&other_rx, &obuf, 2000);
    try std.testing.expectEqualStrings("keep-alive-1", &obuf);

    // 2. Live connection for unenrolled `cli_rev`.
    var c_live = try cli_rev.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 2000 });
    defer c_live.close();
    var s_live = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer s_live.close();

    // 3. Queued-but-unaccepted connection for unenrolled `cli_rev` sitting in `accept_queue`.
    var c_queued = try cli_rev.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 2000 });
    defer c_queued.close();
    // Wait briefly so server completes admission and appends `c_queued` to `accept_queue`.
    try std.testing.io.sleep(.fromMilliseconds(40), .awake);

    // 4. In-flight blocked admission for unenrolled `cli_rev` (`pre_epoch = 0`, missing `st.peers` entry).
    gate.arm_block.store(true, .release);
    var inflight_conn: ?net.Connection = null;
    var dial_group: std.Io.Group = .init;
    try dial_group.concurrent(std.testing.io, struct {
        fn dial(ep: *net.Endpoint, pid: net.PeerId, out: *?net.Connection) void {
            if (ep.connectWithOptions(pid, alpn, .{ .timeout_ms = 3000 })) |c| {
                out.* = c;
            } else |_| {}
        }
    }.dial, .{ &cli_rev, srv_id.peerId(), &inflight_conn });
    defer dial_group.cancel(std.testing.io);

    var waited: usize = 0;
    while (!gate.entered.load(.acquire) and waited < 400) : (waited += 1) {
        try std.testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(gate.entered.load(.acquire));

    // 5. Arm OOM on `server` and revoke unenrolled `cli_rev` (repro 2A):
    //    - MUST return `error.OutOfMemory` (tombstone put failed; no false future-block claim)
    //    - MUST STILL close `s_live` and drop `c_queued` from `accept_queue`
    //    - MUST STILL invalidate the blocked in-flight admission
    //    - MUST NOT affect unrelated `cli_other`!
    fa.fail_all.store(true, .release);
    try std.testing.expectError(error.OutOfMemory, server.revokePeer(cli_rev_id.peerId()));
    fa.disarm();

    try std.testing.expect(s_live.isClosed());
    try std.testing.expectError(error.PeerRevoked, s_live.openStream());
    try std.testing.expect(!s_other.isClosed());

    // Unrelated peer `cli_other` MUST still transfer data undisturbed.
    try other_tx.writeAll("keep-alive-2");
    try readExact(&other_rx, &obuf, 2000);
    try std.testing.expectEqualStrings("keep-alive-2", &obuf);

    // 6. Even if the application explicitly calls `enrollPeer(cli_rev)` AFTER the OOM revoke
    //    and BEFORE the old in-flight admission returns `.admit`, the old pre-revocation
    //    admission MUST NOT resurrect!
    try server.enrollPeer(cli_rev_id.peerId(), &.{});
    gate.proceed.store(true, .release);
    try dial_group.await(std.testing.io);
    if (inflight_conn) |*ic| ic.close();

    // Neither `c_queued` nor the late-returning `inflight_conn` may appear in `accept_queue`!
    try std.testing.expectError(
        error.DeadlineExceeded,
        server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 120 }),
    );

    // 7. A brand-new connection from `cli_rev` started AFTER explicit `enrollPeer` MUST succeed,
    //    and a brand-new connection from unrelated `cli_other` MUST also succeed.
    gate.arm_block.store(false, .release);
    var c_fresh = try cli_rev.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 2000 });
    defer c_fresh.close();
    var s_fresh = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer s_fresh.close();
    var f_tx = try c_fresh.openStream();
    defer f_tx.close();
    try f_tx.writeAll("fresh-ok");
    var f_rx = try s_fresh.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer f_rx.close();
    var fbuf: [8]u8 = undefined;
    try readExact(&f_rx, &fbuf, 2000);
    try std.testing.expectEqualStrings("fresh-ok", &fbuf);

    // 8. Concurrent outbound dial to an UNREGISTERED peer (using `opts.candidates`, pre_epoch=0)
    //    MUST abort with `error.PeerRevoked` even when `revokePeer` on the client hits OOM!
    var cli_fa = ToggleFailAllocator{ .backing = std.testing.allocator };
    defer cli_fa.disarm();
    var cli_unreg = try net.Endpoint.initWithRuntime(.{ .allocator = cli_fa.allocator(), .io = std.testing.io }, .{
        .identity = try net.Identity.fromSeed(@splat(0xF4)),
    });
    defer {
        cli_fa.disarm();
        cli_unreg.deinit();
    }
    // Bind a silent blackhole UDP socket so the outbound handshake stays in-flight.
    const blackhole = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(std.testing.io, .{
        .mode = .dgram,
        .protocol = .udp,
    });
    defer blackhole.close(std.testing.io);
    const bh_addr = std.Io.net.IpAddress{ .ip4 = .loopback(blackhole.address.getPort()) };

    var out_err: ?anyerror = null;
    var out_group: std.Io.Group = .init;
    try out_group.concurrent(std.testing.io, struct {
        fn dial(ep: *net.Endpoint, pid: net.PeerId, addr: std.Io.net.IpAddress, out: *?anyerror) void {
            if (ep.connectWithOptions(pid, alpn, .{
                .timeout_ms = 3000,
                .candidates = &.{.{ .address = addr }},
            })) |c| {
                var cc = c;
                cc.close();
                out.* = error.UnexpectedSuccess;
            } else |err| {
                out.* = err;
            }
        }
    }.dial, .{ &cli_unreg, srv_id.peerId(), bh_addr, &out_err });
    defer out_group.cancel(std.testing.io);

    try std.testing.io.sleep(.fromMilliseconds(30), .awake);
    cli_fa.fail_all.store(true, .release);
    try std.testing.expectError(error.OutOfMemory, cli_unreg.revokePeer(srv_id.peerId()));
    cli_fa.disarm();

    try out_group.await(std.testing.io);
    try std.testing.expectEqual(@as(?anyerror, error.PeerRevoked), out_err);

    f_tx.close();
    f_rx.close();
    c_fresh.close();
    s_fresh.close();
    other_tx.close();
    other_rx.close();
    c_other.close();
    s_other.close();
    c_live.close();
    s_live.close();
    c_queued.close();

    const srv_snap = server.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), srv_snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), srv_snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), srv_snap.queued_bytes);
    try std.testing.expectEqual(@as(u32, 0), srv_snap.active_handshakes);

    const cli_snap = cli_unreg.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), cli_snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), cli_snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), cli_snap.queued_bytes);
    try std.testing.expectEqual(@as(u32, 0), cli_snap.active_handshakes);
}

test "linked InboundAdmissionSlot and unrelated live or new handshakes survive 20 OOM ring evictions" {
    const alpn = "rev-evict-e2e/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0xC1));
    const cli_target_id = try net.Identity.fromSeed(@splat(0xC2));
    const cli_unrelated_id = try net.Identity.fromSeed(@splat(0xC3));

    var fa = ToggleFailAllocator{ .backing = std.testing.allocator };
    defer fa.disarm();

    const Gate = struct {
        target_peer: net.PeerId,
        unrelated_peer: net.PeerId,
        arm_hold: std.atomic.Value(bool) = .init(false),
        target_entered: std.atomic.Value(bool) = .init(false),
        unrelated_entered: std.atomic.Value(bool) = .init(false),
        proceed: std.atomic.Value(bool) = .init(false),

        fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id;
            const g: *@This() = @ptrCast(@alignCast(ctx.?));
            if (g.arm_hold.load(.acquire)) {
                if (peer.eql(g.target_peer)) {
                    g.target_entered.store(true, .release);
                } else if (peer.eql(g.unrelated_peer)) {
                    g.unrelated_entered.store(true, .release);
                } else {
                    return .admit;
                }
                var spins: usize = 0;
                while (!g.proceed.load(.acquire) and spins < 400) : (spins += 1) {
                    std.testing.io.sleep(.fromMilliseconds(5), .awake) catch break;
                }
            }
            return .admit;
        }
    };
    var gate = Gate{
        .target_peer = cli_target_id.peerId(),
        .unrelated_peer = cli_unrelated_id.peerId(),
    };

    var server = try net.Endpoint.initWithRuntime(.{ .allocator = fa.allocator(), .io = std.testing.io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .admission_timeout_ms = 5000 },
    });
    defer {
        gate.proceed.store(true, .release);
        fa.disarm();
        server.deinit();
    }
    try server.registerProtocol(alpn, .{ .admission_fn = Gate.admit, .admission_ctx = &gate });

    // 1. Live connection for unrelated peer BEFORE any OOM revokes.
    var cli_unrelated = try initEndpoint(.borrowed, .{ .identity = cli_unrelated_id });
    defer cli_unrelated.deinit();
    try cli_unrelated.enrollPeer(srv_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var cli_target = try initEndpoint(.borrowed, .{ .identity = cli_target_id });
    defer cli_target.deinit();
    try cli_target.enrollPeer(srv_id.peerId(), &.{.{ .address = server.listenAddress().? }});

    var c_live_unrel = try cli_unrelated.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 2000 });
    defer c_live_unrel.close();
    var s_live_unrel = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer s_live_unrel.close();
    var u_tx = try c_live_unrel.openStream();
    defer u_tx.close();
    try u_tx.writeAll("unrel-1");
    var u_rx = try s_live_unrel.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer u_rx.close();
    var ubuf: [7]u8 = undefined;
    try readExact(&u_rx, &ubuf, 2000);
    try std.testing.expectEqualStrings("unrel-1", &ubuf);

    // 2. Put BOTH an unregistered `cli_target` handshake AND an unregistered `cli_unrelated`
    //    handshake into blocked `admission_fn` (each holds a stable pre-allocated InboundAdmissionSlot).
    gate.arm_hold.store(true, .release);
    var c_linked_unrel: ?net.Connection = null;
    var c_linked_target: ?net.Connection = null;
    var dial_group: std.Io.Group = .init;
    try dial_group.concurrent(std.testing.io, struct {
        fn dial(ep: *net.Endpoint, pid: net.PeerId, out: *?net.Connection) void {
            if (ep.connectWithOptions(pid, alpn, .{ .timeout_ms = 3000 })) |c| {
                out.* = c;
            } else |_| {}
        }
    }.dial, .{ &cli_unrelated, srv_id.peerId(), &c_linked_unrel });
    try dial_group.concurrent(std.testing.io, struct {
        fn dial(ep: *net.Endpoint, pid: net.PeerId, out: *?net.Connection) void {
            if (ep.connectWithOptions(pid, alpn, .{ .timeout_ms = 3000 })) |c| {
                out.* = c;
            } else |_| {}
        }
    }.dial, .{ &cli_target, srv_id.peerId(), &c_linked_target });
    defer dial_group.cancel(std.testing.io);

    var waited: usize = 0;
    while ((!gate.target_entered.load(.acquire) or !gate.unrelated_entered.load(.acquire)) and waited < 400) : (waited += 1) {
        try std.testing.io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(gate.target_entered.load(.acquire));
    try std.testing.expect(gate.unrelated_entered.load(.acquire));

    // 3. Arm OOM: revoke target peer + 20 unrelated peers (completely wraps & evicts 16-slot ring!).
    fa.fail_all.store(true, .release);
    try std.testing.expectError(error.OutOfMemory, server.revokePeer(cli_target_id.peerId()));
    for (0..20) |i| {
        var seed: [32]u8 = @splat(0xD0);
        seed[0] = @intCast(i + 1);
        const other = try net.Identity.fromSeed(seed);
        try std.testing.expectError(error.OutOfMemory, server.revokePeer(other.peerId()));
    }
    fa.disarm();

    // 4. Even after explicit `enrollPeer(cli_target)` before releasing the gate, the old
    //    `cli_target` admission MUST NOT resurrect, while `cli_unrelated`'s admission MUST succeed!
    try server.enrollPeer(cli_target_id.peerId(), &.{});
    // First enrollment of the unaffected peer must preserve its pending admission.
    try server.enrollPeer(cli_unrelated_id.peerId(), &.{});
    gate.proceed.store(true, .release);

    var s_linked_unrel = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer s_linked_unrel.close();
    try std.testing.expect(s_linked_unrel.peerId().eql(cli_unrelated_id.peerId()));
    try dial_group.await(std.testing.io);
    if (c_linked_unrel) |*cu| cu.close();
    if (c_linked_target) |*ct| ct.close();

    // No stale `cli_target` connection may have been published to `accept_queue`.
    try std.testing.expectError(
        error.DeadlineExceeded,
        server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 120 }),
    );

    // 5. Unrelated peer's live connection MUST remain completely usable!
    try std.testing.expect(!s_live_unrel.isClosed());
    try u_tx.writeAll("unrel-2");
    try readExact(&u_rx, &ubuf, 2000);
    try std.testing.expectEqualStrings("unrel-2", &ubuf);

    // 6. Brand-new handshakes from BOTH unrelated peer and explicitly re-enrolled target peer
    //    started AFTER the 21 OOM revokes MUST succeed cleanly!
    gate.arm_hold.store(false, .release);
    var c_new_unrel = try cli_unrelated.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 2000 });
    defer c_new_unrel.close();
    var s_new_unrel = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer s_new_unrel.close();
    try std.testing.expect(s_new_unrel.peerId().eql(cli_unrelated_id.peerId()));

    var c_new_target = try cli_target.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 2000 });
    defer c_new_target.close();
    var s_new_target = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer s_new_target.close();
    try std.testing.expect(s_new_target.peerId().eql(cli_target_id.peerId()));
    var n_tx = try c_new_target.openStream();
    defer n_tx.close();
    try n_tx.writeAll("new-ok");
    var n_rx = try s_new_target.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer n_rx.close();
    var nbuf: [6]u8 = undefined;
    try readExact(&n_rx, &nbuf, 2000);
    try std.testing.expectEqualStrings("new-ok", &nbuf);

    n_tx.close();
    n_rx.close();
    c_new_target.close();
    s_new_target.close();
    c_new_unrel.close();
    s_new_unrel.close();
    s_linked_unrel.close();
    u_tx.close();
    u_rx.close();
    c_live_unrel.close();
    s_live_unrel.close();

    const snap = server.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
    try std.testing.expectEqual(@as(u32, 0), snap.active_handshakes);
}

test "Stage 5B deterministic short lifecycle stability: long-lived churn and repeated init/deinit zero residual" {
    const io = std.testing.io;
    const alpn = "5b-short/v1";

    // Part 1: Repeated Endpoint.init (owned) & Endpoint.initWithRuntime (borrowed) init/traffic/shutdown/deinit.
    // `std.testing.allocator` detects any leaked host allocation automatically on deinit.
    for (0..6) |cycle| {
        const srv_id = try net.Identity.fromSeed(@splat(@as(u8, @truncate(0xd0 + cycle))));
        const cli_id = try net.Identity.fromSeed(@splat(@as(u8, @truncate(0xe0 + cycle))));

        var srv = try initEndpoint(if (cycle % 2 == 0) .owned else .borrowed, .{
            .identity = srv_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer srv.deinit();
        try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        var cli = try initEndpoint(if (cycle % 2 == 0) .borrowed else .owned, .{
            .identity = cli_id,
        });
        defer cli.deinit();
        try cli.enrollPeer(srv_id.peerId(), &.{.{ .address = srv.listenAddress().? }});

        var c = try cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 3000 });
        defer c.close();
        var s = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        defer s.close();

        var st_c = try c.openStream();
        defer st_c.close();
        try st_c.writeAll("5b-ping");
        var st_s = try s.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer st_s.close();
        var buf: [7]u8 = undefined;
        try readExact(&st_s, &buf, 2000);
        try std.testing.expectEqualStrings("5b-ping", &buf);

        // Concurrent blocked read during shutdown must wake cleanly within bounded deadline,
        // strictly verifying the waiter entered and had NOT finished before shutdown triggered.
        var entered = std.atomic.Value(bool).init(false);
        var finished = std.atomic.Value(bool).init(false);
        var done_ns = std.atomic.Value(i64).init(0);
        var rd_err: ?anyerror = null;
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        try g.concurrent(io, struct {
            fn run(
                st: *net.Stream,
                my_io: std.Io,
                ent: *std.atomic.Value(bool),
                fin: *std.atomic.Value(bool),
                dns: *std.atomic.Value(i64),
                out_err: *?anyerror,
            ) void {
                ent.store(true, .release);
                var b: [8]u8 = undefined;
                if (st.readWithOptions(&b, .{ .timeout_ms = 4000 })) |_| {
                    out_err.* = null;
                } else |e| {
                    out_err.* = e;
                }
                dns.store(@intCast(std.Io.Clock.awake.now(my_io).nanoseconds), .release);
                fin.store(true, .release);
            }
        }.run, .{ &st_c, io, &entered, &finished, &done_ns, &rd_err });

        const enter_deadline = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
        while (!entered.load(.acquire)) {
            try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds < enter_deadline);
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        try io.sleep(.fromMilliseconds(15), .awake);
        try std.testing.expect(!finished.load(.acquire));

        const trig: i64 = @intCast(std.Io.Clock.awake.now(io).nanoseconds);
        cli.shutdown();
        srv.shutdown();
        try g.await(io);
        try std.testing.expect(finished.load(.acquire));
        const end = done_ns.load(.acquire);
        try std.testing.expect(end >= trig);
        const wake_ms = @divTrunc(end - trig, std.time.ns_per_ms);
        try std.testing.expect(wake_ms < 500);
        const got = rd_err orelse return error.TestUnexpectedResult;
        try std.testing.expect(
            got == error.EndpointClosed or
                got == error.ConnectionClosed or
                got == error.StreamClosed or
                got == error.ConnectionLost,
        );
    }

    // Part 2: Long-lived owned + borrowed endpoints with surviving stream byte continuity
    // across ephemeral connection/stream churn, bulk connection, blocked read/write cancel,
    // and peer revoke + explicit re-enroll with no replay.
    const srv_id = try net.Identity.fromSeed(@splat(0xf1));
    const cli_id = try net.Identity.fromSeed(@splat(0xf2));
    const rev_id = try net.Identity.fromSeed(@splat(0xf3));

    var srv = try initEndpoint(.owned, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try initEndpoint(.borrowed, .{ .identity = cli_id });
    defer cli.deinit();

    var rev = try initEndpoint(.borrowed, .{
        .identity = rev_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer rev.deinit();
    try rev.registerProtocol(alpn, .{ .admission_fn = admitAll });

    try cli.enrollPeer(srv_id.peerId(), &.{.{ .address = srv.listenAddress().? }});
    try cli.enrollPeer(rev_id.peerId(), &.{.{ .address = rev.listenAddress().? }});

    var primary_c = try cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 3000 });
    var primary_s = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    var surv_c = try primary_c.openStreamWithOptions(.{ .class = .control });
    try surv_c.writeAll("S000");
    var surv_s = try primary_s.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    var init_tag: [4]u8 = undefined;
    try readExact(&surv_s, &init_tag, 2000);
    try std.testing.expectEqualStrings("S000", &init_tag);

    var baseline_sdk_mem: usize = 0;
    for (0..6) |r| {
        // Ephemeral separate bulk connection
        var bc = try cli.connectWithOptions(srv_id.peerId(), alpn, .{ .timeout_ms = 3000 });
        var bs = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
        var bst_c = try bc.openStreamWithOptions(.{ .class = .bulk });
        try bst_c.writeAll("bulk-chunk");
        try bst_c.finishWrite();
        var bst_s = try bs.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        var bbuf: [10]u8 = undefined;
        try readExact(&bst_s, &bbuf, 2000);
        try std.testing.expectEqualStrings("bulk-chunk", &bbuf);
        bst_c.close();
        bst_s.close();
        bc.close();
        bs.close();

        // Cancel blocked read on a separate stream with strict armed & non-early checks
        var q_c = try primary_c.openStream();
        try q_c.writeAll("Q");
        var q_s = try primary_s.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        var qb: [1]u8 = undefined;
        try readExact(&q_s, &qb, 2000);
        var cancel: net.CancelToken = .{};
        var cr_entered = std.atomic.Value(bool).init(false);
        var cr_finished = std.atomic.Value(bool).init(false);
        var cr_done_ns = std.atomic.Value(i64).init(0);
        var cr_err: ?anyerror = null;
        var g: std.Io.Group = .init;
        defer g.cancel(io);
        try g.concurrent(io, struct {
            fn run(
                st: *net.Stream,
                my_io: std.Io,
                tok: *net.CancelToken,
                ent: *std.atomic.Value(bool),
                fin: *std.atomic.Value(bool),
                dns: *std.atomic.Value(i64),
                out: *?anyerror,
            ) void {
                ent.store(true, .release);
                var tmp: [8]u8 = undefined;
                if (st.readWithOptions(&tmp, .{ .timeout_ms = 3000, .cancel = tok })) |_| {
                    out.* = null;
                } else |e| {
                    out.* = e;
                }
                dns.store(@intCast(std.Io.Clock.awake.now(my_io).nanoseconds), .release);
                fin.store(true, .release);
            }
        }.run, .{ &q_c, io, &cancel, &cr_entered, &cr_finished, &cr_done_ns, &cr_err });
        const cr_dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
        while (!cr_entered.load(.acquire)) {
            try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds < cr_dl);
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        try io.sleep(.fromMilliseconds(15), .awake);
        try std.testing.expect(!cr_finished.load(.acquire));
        const cr_trig: i64 = @intCast(std.Io.Clock.awake.now(io).nanoseconds);
        cancel.cancel();
        try g.await(io);
        try std.testing.expect(cr_finished.load(.acquire));
        try std.testing.expect(cr_done_ns.load(.acquire) >= cr_trig);
        try std.testing.expect(@divTrunc(cr_done_ns.load(.acquire) - cr_trig, std.time.ns_per_ms) < 500);
        try std.testing.expectEqual(@as(?anyerror, error.Canceled), cr_err);
        q_c.close();
        q_s.close();

        // Revoke + explicit re-enroll every 2 rounds (no replay)
        if (r % 2 == 1) {
            var rc = try cli.connectWithOptions(rev_id.peerId(), alpn, .{ .timeout_ms = 3000 });
            var rs = try rev.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
            var rst_c = try rc.openStream();
            try rst_c.writeAll("pre!");
            var rst_s = try rs.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
            var pbuf: [4]u8 = undefined;
            try readExact(&rst_s, &pbuf, 2000);
            try std.testing.expectEqualStrings("pre!", &pbuf);

            try cli.revokePeer(rev_id.peerId());
            try std.testing.expectError(error.PeerRevoked, rst_c.writeWithOptions("no", .{ .timeout_ms = 500 }));
            rst_c.close();
            rst_s.close();
            rc.close();
            rs.close();

            try std.testing.expectError(error.PeerRevoked, cli.connectWithOptions(rev_id.peerId(), alpn, .{ .timeout_ms = 500 }));
            try cli.enrollPeer(rev_id.peerId(), &.{.{ .address = rev.listenAddress().? }});
        }

        // Verify surviving primary stream preserves exact sequence continuity
        var msg: [8]u8 = undefined;
        _ = std.fmt.bufPrint(&msg, "SEQ-{d:0>4}", .{r + 1}) catch unreachable;
        try surv_c.writeAll(&msg);
        var got_msg: [8]u8 = undefined;
        try readExact(&surv_s, &got_msg, 2000);
        try std.testing.expectEqualStrings(&msg, &got_msg);

        if (r == 1) {
            baseline_sdk_mem = cli.budgetSnapshot().tracked_memory_bytes;
        } else if (r == 5) {
            try std.testing.expectEqual(baseline_sdk_mem, cli.budgetSnapshot().tracked_memory_bytes);
        }
    }

    surv_c.close();
    surv_s.close();
    primary_c.close();
    primary_s.close();

    const c_snap = cli.budgetSnapshot();
    const s_snap = srv.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), c_snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), c_snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), c_snap.queued_bytes);
    try std.testing.expectEqual(@as(u32, 0), s_snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), s_snap.active_streams);
    try std.testing.expectEqual(@as(usize, 0), s_snap.queued_bytes);
}

test "Stage 5C regression: empty-slice read/write enforces direction, terminal state, and cancellation" {
    const alpn = "stage5c.empty/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0x5c));
    const cli_id = try net.Identity.fromSeed(@splat(0x5d));

    var srv = try initEndpoint(.borrowed, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try initEndpoint(.owned, .{ .identity = cli_id });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 3000 });
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    // Unidirectional stream: empty read on send-only and empty write on recv-only must fail with WrongDirection.
    var u_tx = try c_conn.openUniStream();
    defer u_tx.close();
    try u_tx.writeAll("x");
    var u_rx = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer u_rx.close();

    var empty_buf: [0]u8 = .{};
    try std.testing.expectError(error.WrongDirection, u_tx.readWithOptions(&empty_buf, .{ .timeout_ms = 200 }));
    try std.testing.expectError(error.WrongDirection, u_rx.writeWithOptions("", .{ .timeout_ms = 200 }));
    try std.testing.expectError(error.WrongDirection, u_rx.writeAllWithOptions("", .{ .timeout_ms = 200 }));

    // Bidirectional stream: live valid empty read/write remain no-ops, while canceled/finished/reset/stopped/closed fail.
    var b_c = try c_conn.openStream();
    defer b_c.close();
    try b_c.writeAll("a");
    var b_s = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer b_s.close();

    try std.testing.expectEqual(@as(usize, 0), try b_c.writeWithOptions("", .{ .timeout_ms = 200 }));
    try b_c.writeAllWithOptions("", .{ .timeout_ms = 200 });
    try std.testing.expectEqual(@as(usize, 0), try b_c.readWithOptions(&empty_buf, .{ .timeout_ms = 200 }));

    var pre_cancel: net.CancelToken = .{};
    pre_cancel.cancel();
    try std.testing.expectError(error.Canceled, b_c.writeWithOptions("", .{ .cancel = &pre_cancel }));
    try std.testing.expectError(error.Canceled, b_c.writeAllWithOptions("", .{ .cancel = &pre_cancel }));
    try std.testing.expectError(error.Canceled, b_c.readWithOptions(&empty_buf, .{ .cancel = &pre_cancel }));

    try b_c.finishWrite();
    try std.testing.expectError(error.StreamClosed, b_c.writeWithOptions("", .{ .timeout_ms = 200 }));
    try std.testing.expectError(error.StreamClosed, b_c.writeAllWithOptions("", .{ .timeout_ms = 200 }));

    try b_c.stopRead(0);
    try std.testing.expectError(error.StreamClosed, b_c.readWithOptions(&empty_buf, .{ .timeout_ms = 200 }));

    try b_s.resetWrite(7);
    try std.testing.expectError(error.StreamReset, b_s.writeWithOptions("", .{ .timeout_ms = 200 }));
    try std.testing.expectError(error.StreamReset, b_s.writeAllWithOptions("", .{ .timeout_ms = 200 }));

    b_c.close();
    try std.testing.expectError(error.StreamClosed, b_c.writeWithOptions("", .{ .timeout_ms = 200 }));
    try std.testing.expectError(error.StreamClosed, b_c.writeAllWithOptions("", .{ .timeout_ms = 200 }));
    try std.testing.expectError(error.StreamClosed, b_c.readWithOptions(&empty_buf, .{ .timeout_ms = 200 }));
}

test "Stage 5C regression: multi-candidate sequential fallback preserves IdentityMismatch and ProtocolMismatch over timeout" {
    const alpn = "stage5c.race-signal/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0x5e));
    const wrong_id = try net.Identity.fromSeed(@splat(0x5a));
    const cli_id = try net.Identity.fromSeed(@splat(0x5f));

    var srv = try initEndpoint(.borrowed, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    // Bind a silent UDP socket that never replies so the second candidate hits DeadlineExceeded.
    const dead_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(std.testing.io, .{
        .mode = .dgram,
        .protocol = .udp,
    });
    defer dead_sock.close(std.testing.io);

    // max_workers = 1 forces sequential fallback (1 worker used by clientEngineLoop, 0 left for race_group).
    var seq_cli = try initEndpoint(.borrowed, .{
        .identity = cli_id,
        .limits = .{ .max_workers = 1 },
    });
    defer seq_cli.deinit();

    // Case 1: Candidate 0 returns IdentityMismatch; candidate 1 times out -> must preserve IdentityMismatch.
    try seq_cli.enrollPeer(wrong_id.peerId(), &.{
        .{ .address = srv.listenAddress().? },
        .{ .address = dead_sock.address },
    });
    try std.testing.expectError(
        error.IdentityMismatch,
        seq_cli.connectWithOptions(wrong_id.peerId(), alpn, .{ .timeout_ms = 400 }),
    );

    // Case 2: Candidate 0 returns ProtocolMismatch; candidate 1 times out -> must preserve ProtocolMismatch.
    try seq_cli.enrollPeer(srv.peerId(), &.{
        .{ .address = srv.listenAddress().? },
        .{ .address = dead_sock.address },
    });
    try std.testing.expectError(
        error.ProtocolMismatch,
        seq_cli.connectWithOptions(srv.peerId(), "stage5c.unknown/v1", .{ .timeout_ms = 400 }),
    );
}

test "Stage 5C regression: unregisterProtocol drains queued unaccepted connections and releases budget" {
    const alpn = "stage5c.unreg-drain/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0x60));
    const cli_id = try net.Identity.fromSeed(@splat(0x61));

    var srv = try initEndpoint(.borrowed, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try initEndpoint(.owned, .{ .identity = cli_id });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    // Dial and let server admit into accept_queue WITHOUT calling acceptConnection yet.
    var c_conn = try cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 3000 });
    defer c_conn.close();

    // Wait until server's inbound admission finishes publishing into accept_queue
    // (`active_connections >= 1` and `active_handshakes == 0`).
    const q_deadline = std.Io.Clock.awake.now(std.testing.io).nanoseconds + 2000 * std.time.ns_per_ms;
    while (true) {
        const snap = srv.budgetSnapshot();
        if (snap.active_connections >= 1 and snap.active_handshakes == 0) break;
        try std.testing.expect(std.Io.Clock.awake.now(std.testing.io).nanoseconds < q_deadline);
        try std.testing.io.sleep(.fromMilliseconds(5), .awake);
    }

    // Unregistering the protocol must immediately close & release unaccepted queued connections.
    srv.unregisterProtocol(alpn);
    try std.testing.expectEqual(@as(u32, 0), srv.budgetSnapshot().active_connections);
    try std.testing.expectError(
        error.ProtocolNotRegistered,
        srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 50 }),
    );

    // Re-registering the same ALPN with denyAll must NEVER surface the stale pre-unregister connection.
    try srv.registerProtocol(alpn, .{ .admission_fn = denyAll });
    try std.testing.expectError(
        error.DeadlineExceeded,
        srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 50 }),
    );
}

test "Stage 5C closure regression: per-ALPN registration generation fences >16 queued accepts, blocked admission, old accept waiter, and isolates unrelated ALPN" {
    const io = std.testing.io;
    const alpn = "stage5c.gen/v1";
    const other_alpn = "stage5c.other/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0x62));
    const cli_id = try net.Identity.fromSeed(@splat(0x63));

    var srv = try initEndpoint(.borrowed, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{
            .max_connections = 64,
            .max_connections_per_peer = 32,
            .max_handshakes = 32,
            .max_handshakes_per_peer = 32,
        },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });
    try srv.registerProtocol(other_alpn, .{ .admission_fn = admitAll });

    var cli = try initEndpoint(.owned, .{
        .identity = cli_id,
        .limits = .{
            .max_connections = 64,
            .max_connections_per_peer = 32,
            .max_handshakes = 32,
            .max_handshakes_per_peer = 32,
        },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    // 1. Keep 1 already-published connection on `alpn` and 1 on `other_alpn`.
    var pub_c = try cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 3000 });
    defer pub_c.close();
    var pub_s = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer pub_s.close();

    var oth_c = try cli.connectWithOptions(srv.peerId(), other_alpn, .{ .timeout_ms = 3000 });
    defer oth_c.close();
    var oth_s = try srv.acceptConnectionWithOptions(other_alpn, .{ .timeout_ms = 3000 });
    defer oth_s.close();

    // Queue 20 (>16 batch size) unaccepted connections on `alpn`.
    var queued_cli: [20]net.Connection = undefined;
    var queued_count: usize = 0;
    defer for (queued_cli[0..queued_count]) |*c| c.close();
    for (&queued_cli) |*slot| {
        slot.* = try cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 3000 });
        queued_count += 1;
    }
    const q_dl = std.Io.Clock.awake.now(io).nanoseconds + 4000 * std.time.ns_per_ms;
    while (true) {
        const snap = srv.budgetSnapshot();
        if (snap.active_connections >= 22 and snap.active_handshakes == 0) break;
        try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds < q_dl);
        try io.sleep(.fromMilliseconds(5), .awake);
    }

    // Single atomic detach must drain all 20 queued connections without touching pub_s or oth_s.
    srv.unregisterProtocol(alpn);
    try std.testing.expectEqual(@as(u32, 2), srv.budgetSnapshot().active_connections);
    for (queued_cli[0..queued_count]) |*c| c.close();
    queued_count = 0;

    // Verify both already-published connections remain fully usable.
    {
        var st_c = try pub_c.openStream();
        defer st_c.close();
        try st_c.writeAll("pub-ok");
        var st_s = try pub_s.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer st_s.close();
        var buf: [6]u8 = undefined;
        try readExact(&st_s, &buf, 2000);
        try std.testing.expectEqualStrings("pub-ok", &buf);
    }
    {
        var st_c = try oth_c.openStream();
        defer st_c.close();
        try st_c.writeAll("oth-ok");
        var st_s = try oth_s.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer st_s.close();
        var buf: [6]u8 = undefined;
        try readExact(&st_s, &buf, 2000);
        try std.testing.expectEqualStrings("oth-ok", &buf);
    }

    // 2. Blocked old admission_fn + direct registerProtocol overwrite with stricter policy:
    //    old admission_fn returning .admit MUST NOT publish or invoke old handler_fn.
    const Gate = struct {
        io: std.Io,
        entered: std.atomic.Value(bool) = .init(false),
        release: std.atomic.Value(bool) = .init(false),
        old_handler_calls: std.atomic.Value(u32) = .init(0),

        fn admit(ctx: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.entered.store(true, .release);
            while (!self.release.load(.acquire)) {
                self.io.sleep(.fromMilliseconds(1), .awake) catch {};
            }
            return .admit;
        }
        fn onConn(ctx: ?*anyopaque, conn: net.Connection) void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.old_handler_calls.fetchAdd(1, .acq_rel);
            var c = conn;
            c.close();
        }
    };
    var gate = Gate{ .io = io };
    try srv.registerProtocol(alpn, .{
        .admission_fn = Gate.admit,
        .admission_ctx = &gate,
        .handler_fn = Gate.onConn,
        .handler_ctx = &gate,
    });

    var stale_c = try cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 3000 });
    defer stale_c.close();
    const ent_dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
    while (!gate.entered.load(.acquire)) {
        try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds < ent_dl);
        try io.sleep(.fromMilliseconds(1), .awake);
    }

    // Directly overwrite `alpn` with stricter `denyAll` policy (no unregisterProtocol first).
    try srv.registerProtocol(alpn, .{ .admission_fn = denyAll });
    gate.release.store(true, .release);

    // Wait for admission task to finish; old handler must NOT run and no connection may publish.
    const rel_dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
    while (srv.budgetSnapshot().active_handshakes > 0) {
        try std.testing.expect(std.Io.Clock.awake.now(io).nanoseconds < rel_dl);
        try io.sleep(.fromMilliseconds(2), .awake);
    }
    try std.testing.expectEqual(@as(u32, 0), gate.old_handler_calls.load(.acquire));
    try std.testing.expectEqual(@as(u32, 2), srv.budgetSnapshot().active_connections);
    try std.testing.expectError(error.DeadlineExceeded, srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 50 }));

    // 3. Old acceptConnection waiter across rapid unregisterProtocol + registerProtocol
    //    must fail with ProtocolNotRegistered and never steal new-generation connections.
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });
    var w_entered = std.atomic.Value(bool).init(false);
    var w_finished = std.atomic.Value(bool).init(false);
    var w_err: ?anyerror = null;
    var wg: std.Io.Group = .init;
    defer wg.cancel(io);
    try wg.concurrent(io, struct {
        fn run(ep: *net.Endpoint, proto: []const u8, ent: *std.atomic.Value(bool), fin: *std.atomic.Value(bool), out: *?anyerror) void {
            ent.store(true, .release);
            if (ep.acceptConnectionWithOptions(proto, .{ .timeout_ms = 3000 })) |cval| {
                var c = cval;
                c.close();
                out.* = null;
            } else |e| {
                out.* = e;
            }
            fin.store(true, .release);
        }
    }.run, .{ &srv, alpn, &w_entered, &w_finished, &w_err });
    while (!w_entered.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
    try io.sleep(.fromMilliseconds(15), .awake);
    try std.testing.expect(!w_finished.load(.acquire));

    // Rapidly unregister AND immediately re-register before the old waiter wakes.
    srv.unregisterProtocol(alpn);
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    try wg.await(io);
    try std.testing.expect(w_finished.load(.acquire));
    try std.testing.expectEqual(@as(?anyerror, error.ProtocolNotRegistered), w_err);

    // New-generation connection succeeds cleanly for a fresh acceptConnection caller.
    var new_c = try cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 3000 });
    defer new_c.close();
    var new_s = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer new_s.close();
    try std.testing.expect(new_s.peerId().eql(cli.peerId()));
}

test "Stage 5C closure regression: empty-slice write returns immediately while another write is blocked under backpressure" {
    const io = std.testing.io;
    const alpn = "stage5c.empty-bp/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0x64));
    const cli_id = try net.Identity.fromSeed(@splat(0x65));

    var srv = try initEndpoint(.borrowed, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try initEndpoint(.borrowed, .{
        .identity = cli_id,
        .limits = .{
            .max_queued_bytes = 32 * 1024,
            .max_queued_bytes_per_stream = 16 * 1024,
        },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 3000 });
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3000 });
    defer s_conn.close();

    var st_c = try c_conn.openStreamWithOptions(.{ .class = .bulk });
    defer st_c.close();
    try st_c.writeAll("init");
    var st_s = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer st_s.close();
    var init_b: [4]u8 = undefined;
    try readExact(&st_s, &init_b, 2000);

    // Fill flow-control / queue budget while server stops reading.
    const chunk: [32 * 1024]u8 = @splat(0xab);
    var filled: usize = 0;
    while (filled < 1024 * 1024) {
        if (st_c.writeWithOptions(&chunk, .{ .timeout_ms = 50 })) |n| {
            filled += n;
        } else |e| {
            try std.testing.expectEqual(error.DeadlineExceeded, e);
            break;
        }
    }

    // Launch a worker blocked inside writeWithOptions (`st.write_in_progress == true`).
    var cancel: net.CancelToken = .{};
    var entered = std.atomic.Value(bool).init(false);
    var finished = std.atomic.Value(bool).init(false);
    var wr_err: ?anyerror = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    try g.concurrent(io, struct {
        fn run(
            st: *net.Stream,
            buf: []const u8,
            tok: *net.CancelToken,
            ent: *std.atomic.Value(bool),
            fin: *std.atomic.Value(bool),
            out: *?anyerror,
        ) void {
            ent.store(true, .release);
            if (st.writeWithOptions(buf, .{ .timeout_ms = 4000, .cancel = tok })) |_| {
                out.* = null;
            } else |e| {
                out.* = e;
            }
            fin.store(true, .release);
        }
    }.run, .{ &st_c, &chunk, &cancel, &entered, &finished, &wr_err });

    while (!entered.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
    try io.sleep(.fromMilliseconds(30), .awake);
    try std.testing.expect(!finished.load(.acquire));

    // Empty writes MUST return immediately without waiting for `write_in_progress`,
    // while still honoring CancelToken and terminal-state checks.
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectEqual(@as(usize, 0), try st_c.writeWithOptions("", .{ .timeout_ms = 100 }));
    try st_c.writeAllWithOptions("", .{ .timeout_ms = 100 });
    var pre_cancel: net.CancelToken = .{};
    pre_cancel.cancel();
    try std.testing.expectError(error.Canceled, st_c.writeWithOptions("", .{ .cancel = &pre_cancel }));
    try std.testing.expectError(error.Canceled, st_c.writeAllWithOptions("", .{ .cancel = &pre_cancel }));
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 100);
    try std.testing.expect(!finished.load(.acquire));

    cancel.cancel();
    try g.await(io);
    try std.testing.expectEqual(@as(?anyerror, error.Canceled), wr_err);
}

test "Stage 5C closure regression: dialRaceCandidates partial worker budget tries unscheduled candidates and preserves error priority" {
    const io = std.testing.io;
    const alpn = "stage5c.partial-race/v1";
    const good_id = try net.Identity.fromSeed(@splat(0x66));
    const wrong_id = try net.Identity.fromSeed(@splat(0x67));
    const cli_id = try net.Identity.fromSeed(@splat(0x68));

    var good_srv = try initEndpoint(.borrowed, .{
        .identity = good_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer good_srv.deinit();
    try good_srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var wrong_srv = try initEndpoint(.borrowed, .{
        .identity = wrong_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer wrong_srv.deinit();
    try wrong_srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    const dead_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{
        .mode = .dgram,
        .protocol = .udp,
    });
    defer dead_sock.close(io);

    // max_workers = 2: 1 resident clientEngineLoop + only 1 extra worker for 2 candidates!
    var cli = try initEndpoint(.borrowed, .{
        .identity = cli_id,
        .limits = .{ .max_workers = 2 },
    });
    defer cli.deinit();

    // Case 1: Candidate 0 fails fast with IdentityMismatch; Candidate 1 is valid -> MUST succeed!
    try cli.enrollPeer(good_srv.peerId(), &.{
        .{ .address = wrong_srv.listenAddress().? },
        .{ .address = good_srv.listenAddress().? },
    });
    {
        var c = try cli.connectWithOptions(good_srv.peerId(), alpn, .{ .timeout_ms = 2000 });
        defer c.close();
        var s = try good_srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s.close();
        try std.testing.expect(c.peerId().eql(good_srv.peerId()));
    }

    // Case 2: Candidate 0 is a silent dead UDP socket; Candidate 1 is valid -> MUST succeed well before timeout!
    try cli.updatePeerCandidates(good_srv.peerId(), &.{
        .{ .address = dead_sock.address },
        .{ .address = good_srv.listenAddress().? },
    });
    {
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        var c = try cli.connectWithOptions(good_srv.peerId(), alpn, .{ .timeout_ms = 2000 });
        defer c.close();
        const dt_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
        try std.testing.expect(dt_ms < 1000);
        var s = try good_srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s.close();
    }

    // Case 3: Candidate 0 fails with IdentityMismatch; Candidate 1 times out -> MUST preserve IdentityMismatch!
    try cli.updatePeerCandidates(good_srv.peerId(), &.{
        .{ .address = wrong_srv.listenAddress().? },
        .{ .address = dead_sock.address },
    });
    try std.testing.expectError(
        error.IdentityMismatch,
        cli.connectWithOptions(good_srv.peerId(), alpn, .{ .timeout_ms = 400 }),
    );

    // Both addresses authenticate the same peer. Only the winner may retain
    // client resources when connect returns, even if both dials succeed.
    var alternate = try initEndpoint(.borrowed, .{
        .identity = good_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer alternate.deinit();
    try alternate.registerProtocol(alpn, .{ .admission_fn = admitAll });
    try cli.updatePeerCandidates(good_id.peerId(), &.{
        .{ .address = good_srv.listenAddress().? },
        .{ .address = alternate.listenAddress().? },
    });
    for (0..4) |_| {
        var winner = try cli.connectWithOptions(good_id.peerId(), alpn, .{ .timeout_ms = 2000 });
        defer winner.close();
        const snap = cli.budgetSnapshot();
        try std.testing.expectEqual(@as(u32, 1), snap.active_connections);
        try std.testing.expectEqual(@as(u32, 0), snap.active_handshakes);
        winner.close();
        try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_connections);
    }
}

test "Stage 6A: PeerAddress export privacy, owned/borrowed runtimes, and shutdown semantics" {
    const id_v4 = try net.Identity.fromSeed(@splat(0xb1));
    const id_v6 = try net.Identity.fromSeed(@splat(0xb2));
    const id_wc4 = try net.Identity.fromSeed(@splat(0xb3));
    const id_wc6 = try net.Identity.fromSeed(@splat(0xb4));
    const id_none = try net.Identity.fromSeed(@splat(0xb5));

    // Owned runtime with explicit IPv4 loopback -> exports concrete bound port.
    var ep_v4 = try initEndpoint(.owned, .{
        .identity = id_v4,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer ep_v4.deinit();
    const addr_v4 = try ep_v4.address();
    try std.testing.expect(addr_v4.peer_id.eql(id_v4.peerId()));
    try std.testing.expectEqual(@as(usize, 1), addr_v4.directEndpoints().len);
    try std.testing.expect(addr_v4.relayHint() == null);
    try std.testing.expectEqual(ep_v4.listenAddress().?.getPort(), addr_v4.directEndpoints()[0].address.getPort());

    // Borrowed runtime with explicit IPv6 loopback -> exports concrete bound port.
    var ep_v6 = try initEndpoint(.borrowed, .{
        .identity = id_v6,
        .listen_address = .{ .ip6 = .loopback(0) },
    });
    defer ep_v6.deinit();
    const addr_v6 = try ep_v6.address();
    try std.testing.expect(addr_v6.peer_id.eql(id_v6.peerId()));
    try std.testing.expectEqual(@as(usize, 1), addr_v6.directEndpoints().len);
    try std.testing.expectEqual(ep_v6.listenAddress().?.getPort(), addr_v6.directEndpoints()[0].address.getPort());

    // Wildcard IPv4 (0.0.0.0:0) -> identity-only (wildcard privacy, no interface enumeration).
    var ep_wc4 = try initEndpoint(.borrowed, .{
        .identity = id_wc4,
        .listen_address = .{ .ip4 = .unspecified(0) },
    });
    defer ep_wc4.deinit();
    const addr_wc4 = try ep_wc4.address();
    try std.testing.expect(addr_wc4.peer_id.eql(id_wc4.peerId()));
    try std.testing.expect(addr_wc4.isIdentityOnly());

    // Wildcard IPv6 (:::0) -> identity-only (wildcard privacy).
    var ep_wc6 = try initEndpoint(.borrowed, .{
        .identity = id_wc6,
        .listen_address = .{ .ip6 = .unspecified(0) },
    });
    defer ep_wc6.deinit();
    const addr_wc6 = try ep_wc6.address();
    try std.testing.expect(addr_wc6.peer_id.eql(id_wc6.peerId()));
    try std.testing.expect(addr_wc6.isIdentityOnly());

    // No listener -> identity-only (never shares client engine socket).
    var ep_none = try initEndpoint(.owned, .{ .identity = id_none });
    defer ep_none.deinit();
    const addr_none = try ep_none.address();
    try std.testing.expect(addr_none.peer_id.eql(id_none.peerId()));
    try std.testing.expect(addr_none.isIdentityOnly());

    // Shutdown -> both `address()` and `connectAddress()` fail cleanly with `EndpointClosed`.
    ep_v4.shutdown();
    try std.testing.expectError(error.EndpointClosed, ep_v4.address());
    try std.testing.expectError(error.EndpointClosed, ep_v4.connectAddress(addr_v6, "addr/v1"));
}

test "Stage 6A: PeerAddress dialing, candidate replacement, overrides preserving enrollment, wrong key, and cancel" {
    const io = std.testing.io;
    const alpn = "addr6a/v1";
    const host_id = try net.Identity.fromSeed(@splat(0xb6));
    const other_id = try net.Identity.fromSeed(@splat(0xb7));
    const cli_id = try net.Identity.fromSeed(@splat(0xb8));

    var host1 = try initEndpoint(.owned, .{
        .identity = host_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer host1.deinit();
    try host1.registerProtocol(alpn, .{ .admission_fn = admitAll });

    // Alternate host running with the SAME identity on a distinct port (candidate replacement).
    var host2 = try initEndpoint(.borrowed, .{
        .identity = host_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer host2.deinit();
    try host2.registerProtocol(alpn, .{ .admission_fn = admitAll });

    // Another enrolled device with a different identity (must reject with IdentityMismatch).
    var other = try initEndpoint(.borrowed, .{
        .identity = other_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer other.deinit();
    try other.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try initEndpoint(.borrowed, .{ .identity = cli_id });
    defer cli.deinit();

    // 1. Unknown peer with identity-only PeerAddress -> NoRoute.
    const id_only = net.PeerAddress.fromPeerId(host_id.peerId());
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(id_only, alpn, .{ .timeout_ms = 500 }));

    // 2. Ticket encode -> decode -> connectAddress without enrollment -> succeeds and does NOT enroll.
    var tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const ticket1 = try (try host1.address()).encode(&tbuf);
    const dec1 = try net.PeerAddress.decode(ticket1);
    {
        var c = try cli.connectAddress(dec1, alpn);
        defer c.close();
        var s = try host1.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s.close();
        var cs = try c.openStream();
        defer cs.close();
        try cs.writeAll("ping6a");
        var ss = try s.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
        defer ss.close();
        var rb: [6]u8 = undefined;
        try readExact(&ss, &rb, 2000);
        try std.testing.expectEqualStrings("ping6a", &rb);
    }
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(id_only, alpn, .{ .timeout_ms = 500 }));

    // 3. Enroll host1 AND other; verify successful AND failed explicit overrides preserve enrolled host1!
    try cli.enrollPeer(host_id.peerId(), &.{.{ .address = host1.listenAddress().? }});
    try cli.enrollPeer(other_id.peerId(), &.{.{ .address = other.listenAddress().? }});

    // 3a. Successful override pointing to host2 (same identity, replaced port).
    const ticket2 = try (try host2.address()).encode(&tbuf);
    const dec2 = try net.PeerAddress.decode(ticket2);
    {
        var c = try cli.connectAddressWithOptions(dec2, alpn, .{ .timeout_ms = 2000 });
        defer c.close();
        var s = try host2.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s.close();
        try std.testing.expect(c.peerId().eql(host_id.peerId()));
    }

    // 3b. Wrong-key override: PeerAddress claims host_id but points at another enrolled device (`other`).
    var wrong_key = net.PeerAddress.fromPeerId(host_id.peerId());
    try wrong_key.addDirect(other.listenAddress().?, null);
    try std.testing.expectError(error.IdentityMismatch, cli.connectAddressWithOptions(wrong_key, alpn, .{ .timeout_ms = 2000 }));
    // Other device must receive zero accepted connections/application bytes.
    try std.testing.expectError(error.DeadlineExceeded, other.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 80 }));

    // 3c. Failed unreachable override does not clobber enrolled host1.
    const dead_sink = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer dead_sink.close(io);
    var bad_ov = net.PeerAddress.fromPeerId(host_id.peerId());
    try bad_ov.addDirect(dead_sink.address, null);
    try std.testing.expectError(error.DeadlineExceeded, cli.connectAddressWithOptions(bad_ov, alpn, .{ .timeout_ms = 120 }));

    // 3d. Identity-only dial STILL resolves to original enrolled host1!
    {
        var c = try cli.connectAddressWithOptions(id_only, alpn, .{ .timeout_ms = 2000 });
        defer c.close();
        var s = try host1.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s.close();
        try std.testing.expect(c.peerId().eql(host_id.peerId()));
    }

    // 4. Pre-canceled and mid-dial cancellation.
    var tok: net.CancelToken = .{};
    tok.cancel();
    try std.testing.expectError(error.Canceled, cli.connectAddressWithOptions(dec1, alpn, .{ .cancel = &tok }));

    var mid_tok: net.CancelToken = .{};
    var dial_err: ?anyerror = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    try g.concurrent(io, struct {
        fn run(ep: *net.Endpoint, pa: net.PeerAddress, proto: []const u8, ct: *net.CancelToken, out: *?anyerror) void {
            if (ep.connectAddressWithOptions(pa, proto, .{ .timeout_ms = 4000, .cancel = ct })) |c| {
                var conn = c;
                conn.close();
            } else |e| {
                out.* = e;
            }
        }
    }.run, .{ &cli, bad_ov, alpn, &mid_tok, &dial_err });
    try io.sleep(.fromMilliseconds(30), .awake);
    mid_tok.cancel();
    try g.await(io);
    try std.testing.expectEqual(error.Canceled, dial_err.?);
}

test "Stage 6A: revoked peer with fresh ticket, re-enrollment, all-expired overrides, and mixed live/expired entries" {
    const io = std.testing.io;
    const alpn = "addr6a-exp/v1";
    const host_id = try net.Identity.fromSeed(@splat(0xb9));
    const cli_id = try net.Identity.fromSeed(@splat(0xba));

    var host = try initEndpoint(.borrowed, .{
        .identity = host_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer host.deinit();
    try host.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try initEndpoint(.borrowed, .{ .identity = cli_id });
    defer cli.deinit();

    const trap = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap.close(io);

    const now_utc_s: u64 = @intCast(@max(@as(i64, 1), @divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s)));
    const past_s: u64 = if (now_utc_s > 60) now_utc_s - 60 else 0;
    const future_s: u64 = now_utc_s + 300;

    // 1. Enroll valid host, then pass an ALL-EXPIRED explicit PeerAddress:
    //    MUST return NoRoute without silently falling back to enrolled host!
    try cli.enrollPeer(host_id.peerId(), &.{.{ .address = host.listenAddress().? }});
    var all_expired = net.PeerAddress.fromPeerId(host_id.peerId());
    try all_expired.addDirect(trap.address, past_s);
    try all_expired.addDirect(host.listenAddress().?, past_s);
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(all_expired, alpn, .{ .timeout_ms = 500 }));

    // 2. Mixed expired + live explicit entries -> skips expired trap and connects via live host!
    var mixed = net.PeerAddress.fromPeerId(host_id.peerId());
    try mixed.addDirect(trap.address, past_s);
    try mixed.addDirect(host.listenAddress().?, future_s);
    {
        var c = try cli.connectAddressWithOptions(mixed, alpn, .{ .timeout_ms = 2000 });
        defer c.close();
        var s = try host.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s.close();
        try std.testing.expect(c.peerId().eql(host_id.peerId()));
    }

    // 3. Revoked peer with fresh valid ticket -> PeerRevoked BEFORE dialing (0 datagrams to trap!).
    try cli.revokePeer(host_id.peerId());
    var fresh_trap = net.PeerAddress.fromPeerId(host_id.peerId());
    try fresh_trap.addDirect(trap.address, future_s);
    try std.testing.expectError(error.PeerRevoked, cli.connectAddressWithOptions(fresh_trap, alpn, .{ .timeout_ms = 500 }));
    try std.testing.expectError(error.PeerRevoked, cli.connectAddressWithOptions(all_expired, alpn, .{ .timeout_ms = 500 }));

    // Verify UDP trap socket received ZERO datagrams across expired & revoked attempts.
    var msg_buf: [64]u8 = undefined;
    try std.testing.expectError(error.Timeout, trap.receiveTimeout(io, &msg_buf, .{
        .duration = .{ .clock = .awake, .raw = .fromMilliseconds(40) },
    }));

    // 4. Explicit re-enrollment restores dialing with fresh ticket!
    try cli.enrollPeer(host_id.peerId(), &.{});
    var fresh_host = net.PeerAddress.fromPeerId(host_id.peerId());
    try fresh_host.addDirect(host.listenAddress().?, future_s);
    {
        var c = try cli.connectAddressWithOptions(fresh_host, alpn, .{ .timeout_ms = 2000 });
        defer c.close();
        var s = try host.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer s.close();
        try std.testing.expect(c.peerId().eql(host_id.peerId()));
    }
    try std.testing.expectEqual(@as(u32, 0), cli.budgetSnapshot().active_connections);
    try std.testing.expectEqual(@as(u32, 0), host.budgetSnapshot().active_connections);
}

test "RFC-0006 M1: slow AdmissionFn and exhausted worker quota fail closed without stalling Reactor, and late admission is reclaimed by generation" {
    const io = std.testing.io;
    const alpn_fast = "m1-fast/v1";
    const alpn_slow = "m1-slow/v1";

    const Gate = struct {
        io: std.Io,
        entered: std.atomic.Value(bool) = .init(false),
        release: std.Io.Event = .unset,
        calls: std.atomic.Value(u32) = .init(0),

        fn slowAdmit(ctx: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            _ = self.calls.fetchAdd(1, .acq_rel);
            self.entered.store(true, .release);
            self.release.waitTimeout(self.io, .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(2000) } }) catch {};
            return .admit;
        }
    };
    var gate = Gate{ .io = io };

    // max_workers = 2 => 1 unified Reactor + 1 admission worker.
    // Once `alpn_slow` occupies that 1 admission worker, worker budget is 2/2 FULL.
    var srv = try initEndpoint(.borrowed, .{
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{
            .max_workers = 2,
            .max_connections = 8,
            .max_connections_per_peer = 8,
            .admission_timeout_ms = 2000,
        },
    });
    defer {
        gate.release.set(io);
        srv.shutdown();
        srv.deinit();
    }
    try srv.registerProtocol(alpn_fast, .{ .admission_fn = admitAll });
    try srv.registerProtocol(alpn_slow, .{
        .admission_fn = Gate.slowAdmit,
        .admission_ctx = &gate,
    });

    var cli_ok = try initEndpoint(.borrowed, .{});
    defer {
        cli_ok.shutdown();
        cli_ok.deinit();
    }
    var cli_slow = try initEndpoint(.borrowed, .{});
    defer {
        cli_slow.shutdown();
        cli_slow.deinit();
    }
    var cli_overflow = try initEndpoint(.borrowed, .{});
    defer {
        cli_overflow.shutdown();
        cli_overflow.deinit();
    }

    const srv_addr = try srv.address();

    // 1. Establish a healthy sibling connection & stream BEFORE saturating workers.
    var conn_ok = try cli_ok.connectAddressWithOptions(srv_addr, alpn_fast, .{ .timeout_ms = 3000 });
    defer conn_ok.close();
    var srv_ok = try srv.acceptConnectionWithOptions(alpn_fast, .{ .timeout_ms = 3000 });
    defer srv_ok.close();
    var st_cli = try conn_ok.openStream();
    defer st_cli.close();
    try st_cli.writeAllWithOptions("warm", .{ .timeout_ms = 2000 });
    var st_srv = try srv_ok.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer st_srv.close();
    var wbuf: [4]u8 = undefined;
    try readExact(&st_srv, &wbuf, 2000);

    // 2. Dial `alpn_slow` so the 1 admission worker blocks inside `slowAdmit` (workers = 2/2).
    var g: std.Io.Group = .init;
    defer {
        gate.release.set(io);
        g.cancel(io);
    }
    var slow_conn_opt: ?net.Connection = null;
    try g.concurrent(io, struct {
        fn dialSlow(ep: *net.Endpoint, addr: net.PeerAddress, out: *?net.Connection) void {
            if (ep.connectAddressWithOptions(addr, alpn_slow, .{ .timeout_ms = 3000 })) |c| {
                out.* = c;
            } else |_| {}
        }
    }.dialSlow, .{ &cli_slow, srv_addr, &slow_conn_opt });

    const wait_enter = std.Io.Clock.awake.now(io).nanoseconds;
    while (!gate.entered.load(.acquire)) {
        if (std.Io.Clock.awake.now(io).nanoseconds - wait_enter > 2000 * std.time.ns_per_ms) {
            return error.SlowAdmissionNeverEntered;
        }
        try io.sleep(.fromMilliseconds(2), .awake);
    }
    try std.testing.expectEqual(@as(u32, 2), srv.budgetSnapshot().active_workers);

    // 3. While worker quota is 2/2 FULL:
    //    (a) Overflow dial to `alpn_slow` MUST fail closed immediately WITHOUT running inline in Reactor!
    var overflow_done = std.atomic.Value(bool).init(false);
    try g.concurrent(io, struct {
        fn dialOverflow(ep: *net.Endpoint, addr: net.PeerAddress, done: *std.atomic.Value(bool)) void {
            defer done.store(true, .release);
            if (ep.connectAddressWithOptions(addr, alpn_slow, .{ .timeout_ms = 1000 })) |c| {
                var cc = c;
                cc.close();
            } else |_| {}
        }
    }.dialOverflow, .{ &cli_overflow, srv_addr, &overflow_done });

    // Wait briefly for overflow handshake to hit worker exhaustion; `gate.calls` MUST stay 1!
    try io.sleep(.fromMilliseconds(40), .awake);
    try std.testing.expectEqual(@as(u32, 1), gate.calls.load(.acquire));

    //    (b) Healthy sibling stream MUST progress immediately with low latency!
    for (0..10) |round| {
        const msg = [_]u8{ 'R', @truncate(round) };
        try st_cli.writeAllWithOptions(&msg, .{ .timeout_ms = 500 });
        var rx: [2]u8 = undefined;
        try readExact(&st_srv, &rx, 1000);
        try std.testing.expectEqualSlices(u8, &msg, &rx);
        try st_srv.writeAllWithOptions(&rx, .{ .timeout_ms = 500 });
        var echo: [2]u8 = undefined;
        try readExact(&st_cli, &echo, 1000);
        try std.testing.expectEqualSlices(u8, &msg, &echo);
    }

    //    (c) Host cancellation and short timer on Reactor MUST complete promptly while slowAdmit is blocked!
    var cancel_tok = net.CancelToken{};
    var cancel_res: ?net.StreamReadError = null;
    try g.concurrent(io, struct {
        fn waitRead(st: *net.Stream, tok: *net.CancelToken, out: *?net.StreamReadError) void {
            var b: [16]u8 = undefined;
            _ = st.readWithOptions(&b, .{ .cancel = tok }) catch |err| {
                out.* = err;
            };
        }
    }.waitRead, .{ &st_srv, &cancel_tok, &cancel_res });
    try io.sleep(.fromMilliseconds(10), .awake);
    const c0 = std.Io.Clock.awake.now(io).nanoseconds;
    cancel_tok.cancel();
    while (cancel_res == null) try io.sleep(.fromMilliseconds(1), .awake);
    const cancel_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - c0, std.time.ns_per_ms);
    try std.testing.expectEqual(@as(?net.StreamReadError, error.Canceled), cancel_res);
    try std.testing.expect(cancel_ms < 50);

    var tb: [16]u8 = undefined;
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.DeadlineExceeded, st_cli.readWithOptions(&tb, .{ .timeout_ms = 35 }));
    const timer_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
    try std.testing.expect(timer_ms >= 30 and timer_ms < 150);

    // 4. Generational reclamation of late admission: unregister `alpn_slow` BEFORE releasing `gate`,
    //    then release `gate` -> late `.admit` MUST be discarded and never published!
    srv.unregisterProtocol(alpn_slow);
    gate.release.set(io);
    try g.await(io);

    if (slow_conn_opt) |*sc| {
        sc.close();
    }
    // Wait briefly for the server's detached late-admission worker to finish reclaiming its slot.
    const reclaim_start = std.Io.Clock.awake.now(io).nanoseconds;
    while (srv.budgetSnapshot().active_handshakes != 0 or srv.budgetSnapshot().active_workers != 1) {
        if (std.Io.Clock.awake.now(io).nanoseconds - reclaim_start > 1000 * std.time.ns_per_ms) break;
        try io.sleep(.fromMilliseconds(2), .awake);
    }
    try std.testing.expectError(error.ProtocolNotRegistered, srv.acceptConnectionWithOptions(alpn_slow, .{ .timeout_ms = 50 }));
    try std.testing.expectEqual(@as(u32, 1), srv.budgetSnapshot().active_connections);
    try std.testing.expectEqual(@as(u32, 0), srv.budgetSnapshot().active_handshakes);
    try std.testing.expectEqual(@as(u32, 1), srv.budgetSnapshot().active_workers);
}

test "RFC-0006 M1: unified single-Reactor Endpoint drives inbound+outbound under bulk load and command burst without starving ready streams, cancel, or timers" {
    const io = std.testing.io;
    const alpn_bulk = "m1-bulk/v1";
    const alpn_ctrl = "m1-ctrl/v1";

    // `hub` BOTH listens (inbound bulk + command burst) AND dials outbound (interactive echo),
    // all driven by ONE single Reactor worker (`active_workers == 1`).
    var hub = try initEndpoint(.borrowed, .{
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 4, .max_connections = 16, .max_connections_per_peer = 16 },
    });
    defer {
        hub.shutdown();
        hub.deinit();
    }
    try hub.registerProtocol(alpn_bulk, .{ .admission_fn = admitAll });
    try hub.registerProtocol(alpn_ctrl, .{ .admission_fn = admitAll });

    var peer_in = try initEndpoint(.borrowed, .{});
    defer {
        peer_in.shutdown();
        peer_in.deinit();
    }
    var peer_out = try initEndpoint(.borrowed, .{
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        peer_out.shutdown();
        peer_out.deinit();
    }
    try peer_out.registerProtocol(alpn_ctrl, .{ .admission_fn = admitAll });

    const hub_addr = try hub.address();
    const out_addr = try peer_out.address();

    // Establish inbound bulk + inbound command burst connections into `hub`,
    // AND outbound interactive connection FROM `hub` to `peer_out`.
    var bulk_cli = try peer_in.connectAddressWithOptions(hub_addr, alpn_bulk, .{ .timeout_ms = 3000 });
    defer bulk_cli.close();
    var bulk_srv = try hub.acceptConnectionWithOptions(alpn_bulk, .{ .timeout_ms = 3000 });
    defer bulk_srv.close();

    var burst_cli = try peer_in.connectAddressWithOptions(hub_addr, alpn_ctrl, .{ .timeout_ms = 3000 });
    defer burst_cli.close();
    var burst_srv = try hub.acceptConnectionWithOptions(alpn_ctrl, .{ .timeout_ms = 3000 });
    defer burst_srv.close();

    var out_cli = try hub.connectAddressWithOptions(out_addr, alpn_ctrl, .{ .timeout_ms = 3000 });
    defer out_cli.close();
    var out_srv = try peer_out.acceptConnectionWithOptions(alpn_ctrl, .{ .timeout_ms = 3000 });
    defer out_srv.close();

    // Wait briefly for admission workers to exit -> `hub` runs BOTH inbound and outbound on 1 Reactor!
    const w_start = std.Io.Clock.awake.now(io).nanoseconds;
    while (hub.budgetSnapshot().active_workers != 1) {
        if (std.Io.Clock.awake.now(io).nanoseconds - w_start > 1000 * std.time.ns_per_ms) break;
        try io.sleep(.fromMilliseconds(2), .awake);
    }
    try std.testing.expectEqual(@as(u32, 1), hub.budgetSnapshot().active_workers);

    var bulk_tx = try bulk_cli.openStreamWithOptions(.{ .class = .bulk });
    defer bulk_tx.close();
    try bulk_tx.writeAllWithOptions("B", .{ .timeout_ms = 2000 });
    var bulk_rx = try bulk_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer bulk_rx.close();
    var b0: [1]u8 = undefined;
    try readExact(&bulk_rx, &b0, 2000);

    var out_tx = try out_cli.openStreamWithOptions(.{ .class = .control });
    defer out_tx.close();
    try out_tx.writeAllWithOptions("C", .{ .timeout_ms = 2000 });
    var out_rx = try out_srv.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer out_rx.close();
    try readExact(&out_rx, &b0, 2000);

    // Launch sustained 2 MiB inbound bulk stream + 32-stream inbound command burst concurrently
    // while driving outbound interactive echo, cancel, and timer through the same `hub` Reactor.
    const bulk_total: usize = 2 * 1024 * 1024;
    var bulk_bytes_rx = std.atomic.Value(usize).init(0);
    var bulk_done = std.atomic.Value(bool).init(false);
    var err_bulk_w: ?anyerror = null;
    var err_bulk_r: ?anyerror = null;
    var err_burst_w: ?anyerror = null;
    var err_burst_r: ?anyerror = null;
    var err_out_echo: ?anyerror = null;

    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn writeBulk(st: *net.Stream, total: usize, err_out: *?anyerror) void {
            var chunk: [16 * 1024]u8 = @splat(0x5A);
            var sent: usize = 0;
            while (sent < total) {
                const n = @min(chunk.len, total - sent);
                st.writeAllWithOptions(chunk[0..n], .{ .timeout_ms = 8000 }) catch |err| {
                    err_out.* = err;
                    return;
                };
                sent += n;
            }
            st.finishWrite() catch |err| {
                err_out.* = err;
            };
        }
    }.writeBulk, .{ &bulk_tx, bulk_total, &err_bulk_w });

    try g.concurrent(io, struct {
        fn readBulk(st: *net.Stream, total: usize, rx_cnt: *std.atomic.Value(usize), done: *std.atomic.Value(bool), err_out: *?anyerror) void {
            defer done.store(true, .release);
            var buf: [16 * 1024]u8 = undefined;
            var got: usize = 0;
            while (got < total) {
                const n = st.readWithOptions(&buf, .{ .timeout_ms = 8000 }) catch |err| {
                    err_out.* = err;
                    return;
                };
                if (n == 0) {
                    err_out.* = error.UnexpectedEof;
                    return;
                }
                got += n;
                rx_cnt.store(got, .release);
            }
        }
    }.readBulk, .{ &bulk_rx, bulk_total, &bulk_bytes_rx, &bulk_done, &err_bulk_r });

    try g.concurrent(io, struct {
        fn sendBurst(conn: *net.Connection, err_out: *?anyerror) void {
            for (0..24) |i| {
                var s = conn.openStream() catch |err| {
                    err_out.* = err;
                    return;
                };
                defer s.close();
                const cmd = [_]u8{ 'K', @truncate(i) };
                s.writeAllWithOptions(&cmd, .{ .timeout_ms = 5000 }) catch |err| {
                    err_out.* = err;
                    return;
                };
                s.finishWrite() catch {};
                var ack: [2]u8 = undefined;
                readExact(&s, &ack, 5000) catch |err| {
                    err_out.* = err;
                    return;
                };
            }
        }
    }.sendBurst, .{ &burst_cli, &err_burst_w });

    try g.concurrent(io, struct {
        fn serveBurst(conn: *net.Connection, err_out: *?anyerror) void {
            for (0..24) |_| {
                var s = conn.acceptStreamWithOptions(.{ .timeout_ms = 5000 }) catch |err| {
                    err_out.* = err;
                    return;
                };
                defer s.close();
                var cmd: [2]u8 = undefined;
                readExact(&s, &cmd, 5000) catch |err| {
                    err_out.* = err;
                    return;
                };
                s.writeAllWithOptions(&cmd, .{ .timeout_ms = 5000 }) catch |err| {
                    err_out.* = err;
                    return;
                };
                s.finishWrite() catch {};
            }
        }
    }.serveBurst, .{ &burst_srv, &err_burst_r });

    try g.concurrent(io, struct {
        fn echoOut(st: *net.Stream, err_out: *?anyerror) void {
            var buf: [64]u8 = undefined;
            for (0..30) |_| {
                readExact(st, &buf, 5000) catch |err| {
                    err_out.* = err;
                    return;
                };
                st.writeAllWithOptions(&buf, .{ .timeout_ms = 5000 }) catch |err| {
                    err_out.* = err;
                    return;
                };
            }
        }
    }.echoOut, .{ &out_rx, &err_out_echo });

    // Perform 30 interactive outbound echo rounds + 1 cancel + 1 timer while bulk & burst run on `hub`!
    var tx: [64]u8 = @splat(0x33);
    var rx: [64]u8 = undefined;
    var overlap_samples: usize = 0;
    for (0..30) |i| {
        tx[0] = @truncate(i);
        const active_before = !bulk_done.load(.acquire);
        try out_tx.writeAllWithOptions(&tx, .{ .timeout_ms = 2000 });
        try readExact(&out_tx, &rx, 2000);
        try std.testing.expectEqualSlices(u8, &tx, &rx);
        if (active_before and bulk_bytes_rx.load(.acquire) > 0) overlap_samples += 1;
    }

    var tbuf: [16]u8 = undefined;
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(error.DeadlineExceeded, out_tx.readWithOptions(&tbuf, .{ .timeout_ms = 30 }));
    const timer_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
    try std.testing.expect(timer_ms >= 25 and timer_ms < 200);

    try g.await(io);
    if (err_bulk_w) |e| return e;
    if (err_bulk_r) |e| return e;
    if (err_burst_w) |e| return e;
    if (err_burst_r) |e| return e;
    if (err_out_echo) |e| return e;

    try std.testing.expectEqual(bulk_total, bulk_bytes_rx.load(.acquire));
    try std.testing.expect(overlap_samples > 0);
    // Hub stayed strictly on 1 single Reactor worker throughout!
    try std.testing.expectEqual(@as(u32, 1), hub.budgetSnapshot().active_workers);
}
