// Minimal external consumer for `octoii_net` (Stage 5A).
// Imports ONLY the public `octoii_net` package module via `build.zig.zon` and
// verifies real dual-endpoint mutual-auth QUIC connection, bidirectional stream
// send/recv, FIN/EOF handling, and zero-leak shutdown/reclamation.
const std = @import("std");
const builtin = @import("builtin");
const net = @import("octoii_net");
const build_options = @import("build_options");

const alpn = "octoii.minimal/v1";
const io_opts = net.IoOptions{ .timeout_ms = 5000 };
const req_payload = "octoii-net-stage5a-minimal-request:0123456789abcdef";
const rep_payload = "octoii-net-stage5a-minimal-reply:fedcba9876543210";

const AdmissionCtx = struct {
    allowed_peer: net.PeerId,
};

fn admitPeer(ctx_ptr: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id; const proto = info.alpn;
    const ctx: *const AdmissionCtx = @ptrCast(@alignCast(ctx_ptr.?));
    if (peer.eql(ctx.allowed_peer) and std.mem.eql(u8, proto, alpn)) {
        return .admit;
    }
    return .deny;
}

fn readAllExact(stream: *net.Stream, out: []u8) !void {
    var got: usize = 0;
    while (got < out.len) {
        const n = try stream.readWithOptions(out[got..], io_opts);
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
    var extra: [1]u8 = undefined;
    const eof = try stream.readWithOptions(&extra, io_opts);
    if (eof != 0) return error.UnexpectedTrailingBytes;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    const server_id = try net.Identity.fromSeed(@splat(0x51));
    const client_id = try net.Identity.fromSeed(@splat(0x52));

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

    var adm = AdmissionCtx{ .allowed_peer = client.peerId() };
    try server.registerProtocol(alpn, .{
        .admission_fn = admitPeer,
        .admission_ctx = &adm,
    });

    // Stage 6A target flow: export concrete host PeerAddress -> encode portable ticket ->
    // decode in independent client -> verify expected PeerId -> connectAddress with NO
    // persistent enrollment -> exchange framed request/reply + FIN/EOF.
    var ticket_buf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const local_addr = try server.address();
    if (local_addr.directEndpoints().len != 1) return error.ExpectedSingleDirectEndpoint;
    const ticket = try local_addr.encode(&ticket_buf);

    const decoded_peer = try net.PeerAddress.decode(ticket);
    if (!decoded_peer.peer_id.eql(server.peerId())) return error.IdentityMismatch;

    var c_conn = try client.connectAddress(decoded_peer, alpn);
    defer c_conn.close();

    var s_conn = try server.acceptConnectionWithOptions(alpn, io_opts);
    defer s_conn.close();

    if (!c_conn.peerId().eql(server.peerId())) return error.WrongServerPeerId;
    if (!s_conn.peerId().eql(client.peerId())) return error.WrongClientPeerId;
    if (!std.mem.eql(u8, c_conn.alpn(), alpn)) return error.WrongClientAlpn;
    if (!std.mem.eql(u8, s_conn.alpn(), alpn)) return error.WrongServerAlpn;

    const c_path = c_conn.pathStatus() orelse return error.MissingPathStatus;
    const s_path = s_conn.pathStatus() orelse return error.MissingPathStatus;
    if (c_path.active != .direct or s_path.active != .direct) return error.UnexpectedPathKind;

    var c_stream = try c_conn.openStream();
    defer c_stream.close();

    var server_err: ?anyerror = null;
    var group: std.Io.Group = .init;
    defer group.cancel(io);

    try group.concurrent(io, struct {
        fn run(conn: *net.Connection, err_slot: *?anyerror) void {
            var s_stream = conn.acceptStreamWithOptions(io_opts) catch |e| {
                err_slot.* = e;
                return;
            };
            defer s_stream.close();

            var req_buf: [req_payload.len]u8 = undefined;
            readAllExact(&s_stream, &req_buf) catch |e| {
                err_slot.* = e;
                return;
            };
            if (!std.mem.eql(u8, &req_buf, req_payload)) {
                err_slot.* = error.RequestPayloadMismatch;
                return;
            }
            s_stream.writeAllWithOptions(rep_payload, io_opts) catch |e| {
                err_slot.* = e;
                return;
            };
            s_stream.finishWrite() catch |e| {
                err_slot.* = e;
                return;
            };
        }
    }.run, .{ &s_conn, &server_err });

    try c_stream.writeAllWithOptions(req_payload, io_opts);
    try c_stream.finishWrite();

    var rep_buf: [rep_payload.len]u8 = undefined;
    try readAllExact(&c_stream, &rep_buf);
    if (!std.mem.eql(u8, &rep_buf, rep_payload)) return error.ReplyPayloadMismatch;

    try group.await(io);
    if (server_err) |e| return e;

    // Positive/negative ICE availability control via public Connection.negotiateIce API:
    // - Default (no libjuice): must return error.IceUnavailable (and link zero juice_* symbols).
    // - Opt-in (--ice / -Dlibjuice-prefix): ICE support is compiled in, so calling on a direct
    //   non-ICE route returns error.InvalidRoute (never IceUnavailable) and links juice_create.
    {
        var ice_probe = try c_conn.openStream();
        defer ice_probe.close();
        if (c_conn.negotiateIce(&ice_probe, .{ .timeout_ms = 50 })) |_| {
            return error.UnexpectedIceSuccess;
        } else |err| {
            const expected_err: anyerror = if (build_options.expect_ice) error.InvalidRoute else error.IceUnavailable;
            if (err != expected_err) return err;
        }
    }

    c_stream.close();
    c_conn.close();
    s_conn.close();

    // Confirm `connectAddress` did NOT create any persistent peer enrollment:
    // dialing by identity-only PeerAddress must fail with error.NoRoute.
    const id_only = net.PeerAddress.fromPeerId(server.peerId());
    if (client.connectAddressWithOptions(id_only, alpn, .{ .timeout_ms = 500 })) |unexpected| {
        var u = unexpected;
        u.close();
        return error.UnexpectedPersistentEnrollment;
    } else |err| {
        if (err != error.NoRoute) return err;
    }

    // Now enroll explicitly and verify implicit identity-only PeerAddress dialing + bidirectional FIN/EOF.
    const server_addr = server.listenAddress() orelse return error.MissingListenAddress;
    try client.enrollPeer(server.peerId(), &.{.{ .address = server_addr }});
    {
        var c2 = try client.connectAddressWithOptions(id_only, alpn, .{ .timeout_ms = 5000 });
        defer c2.close();
        var s2 = try server.acceptConnectionWithOptions(alpn, io_opts);
        defer s2.close();

        var cs2 = try c2.openStream();
        defer cs2.close();
        var s2_err: ?anyerror = null;
        var g2: std.Io.Group = .init;
        defer g2.cancel(io);
        try g2.concurrent(io, struct {
            fn run(conn: *net.Connection, err_slot: *?anyerror) void {
                var ss = conn.acceptStreamWithOptions(io_opts) catch |e| {
                    err_slot.* = e;
                    return;
                };
                defer ss.close();
                var rb: [req_payload.len]u8 = undefined;
                readAllExact(&ss, &rb) catch |e| {
                    err_slot.* = e;
                    return;
                };
                if (!std.mem.eql(u8, &rb, req_payload)) {
                    err_slot.* = error.RequestPayloadMismatch;
                    return;
                }
                ss.writeAllWithOptions(rep_payload, io_opts) catch |e| {
                    err_slot.* = e;
                    return;
                };
                ss.finishWrite() catch |e| {
                    err_slot.* = e;
                    return;
                };
            }
        }.run, .{ &s2, &s2_err });

        try cs2.writeAllWithOptions(req_payload, io_opts);
        try cs2.finishWrite();
        var rb2: [rep_payload.len]u8 = undefined;
        try readAllExact(&cs2, &rb2);
        if (!std.mem.eql(u8, &rb2, rep_payload)) return error.ReplyPayloadMismatch;
        try g2.await(io);
        if (s2_err) |e| return e;
        cs2.close();
    }

    const c_snap = client.budgetSnapshot();
    const s_snap = server.budgetSnapshot();
    if (c_snap.active_connections != 0 or c_snap.active_streams != 0 or c_snap.queued_bytes != 0) {
        return error.ClientBudgetLeak;
    }
    if (s_snap.active_connections != 0 or s_snap.active_streams != 0 or s_snap.queued_bytes != 0) {
        return error.ServerBudgetLeak;
    }

    client.shutdown();
    server.shutdown();

    // Public PathPolicy surface smoke check (E2 Slice 1):
    // - Disabling both direct and relay fails closed (`InvalidPathPolicy`).
    // - Relay-only (`allow_direct = false`) rejects direct `listen_address`, exports identity-only
    //   `address()`, refuses `prepareOutbound`, and rejects direct-only `PeerAddress` tickets with `NoRoute`.
    {
        const bad_pol: net.PathPolicy = .{ .allow_direct = false, .allow_relay = false };
        if (net.Endpoint.initWithRuntime(.{ .io = io, .allocator = gpa }, .{ .path_policy = bad_pol })) |u| {
            var ep = u;
            ep.deinit();
            return error.ExpectedInvalidPathPolicy;
        } else |e| if (e != error.InvalidPathPolicy) return e;

        var ro = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = gpa }, .{
            .path_policy = .{ .allow_direct = false },
        });
        defer ro.deinit();
        if (ro.listenAddress() != null) return error.UnexpectedRelayOnlyListenAddress;
        if (!(try ro.address()).isIdentityOnly()) return error.ExpectedIdentityOnlyAddress;
        if (ro.prepareOutbound(.ip4)) |_| return error.UnexpectedRelayOnlyOutbound else |e| if (e != error.NoRoute) return e;
        if (ro.connectAddressWithOptions(decoded_peer, alpn, .{ .timeout_ms = 200 })) |u| {
            var c = u;
            c.close();
            return error.UnexpectedRelayOnlyDirectConnect;
        } else |e| if (e != error.NoRoute) return e;
        ro.shutdown();

        // E2 Slice 2 public OS interface pinning smoke check on supported POSIX targets:
        if (builtin.os.tag.isDarwin() or builtin.os.tag == .linux) {
            const lo_name: []const u8 = if (builtin.os.tag.isDarwin()) "lo0" else "lo";
            if (net.Endpoint.initWithRuntime(.{ .io = io, .allocator = gpa }, .{
                .listen_address = .{ .ip4 = .loopback(0) },
                .path_policy = .{ .required_interface = "no_such_if99" },
            })) |u| {
                var ep = u;
                ep.deinit();
                return error.ExpectedInterfaceNotFound;
            } else |e| if (e != error.InterfaceNotFound) return e;

            var pinned_srv = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = gpa }, .{
                .listen_address = .{ .ip4 = .loopback(0) },
                .path_policy = .{ .required_interface = lo_name },
            });
            defer pinned_srv.deinit();
            var pinned_cli = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = gpa }, .{
                .path_policy = .{ .required_interface = lo_name },
            });
            defer pinned_cli.deinit();
            var pin_adm = AdmissionCtx{ .allowed_peer = pinned_cli.peerId() };
            try pinned_srv.registerProtocol(alpn, .{ .admission_fn = admitPeer, .admission_ctx = &pin_adm });
            const pinned_pa = try pinned_srv.address();
            var pc = try pinned_cli.connectAddressWithOptions(pinned_pa, alpn, .{ .timeout_ms = 3000 });
            defer pc.close();
            var ps = try pinned_srv.acceptConnectionWithOptions(alpn, io_opts);
            defer ps.close();
            pc.close();
            ps.close();
            pinned_cli.shutdown();
            pinned_srv.shutdown();
        }
    }

    std.debug.print("PASS: minimal external consumer verified public API, PeerAddress ticket + identity-only dials, PathPolicy (Relay-only + OS interface pin), FIN/EOF, and zero-leak shutdown\n", .{});
}
