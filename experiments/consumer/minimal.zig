// Minimal external consumer for `octoii_net` (Stage 5A).
// Imports ONLY the public `octoii_net` package module via `build.zig.zon` and
// verifies real dual-endpoint mutual-auth QUIC connection, bidirectional stream
// send/recv, FIN/EOF handling, and zero-leak shutdown/reclamation.
const std = @import("std");
const net = @import("octoii_net");
const build_options = @import("build_options");

const alpn = "octoii.minimal/v1";
const io_opts = net.IoOptions{ .timeout_ms = 5000 };
const req_payload = "octoii-net-stage5a-minimal-request:0123456789abcdef";
const rep_payload = "octoii-net-stage5a-minimal-reply:fedcba9876543210";

const AdmissionCtx = struct {
    allowed_peer: net.PeerId,
};

fn admitPeer(ctx_ptr: ?*anyopaque, peer: net.PeerId, proto: []const u8) net.AdmissionDecision {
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

    const server_addr = server.listenAddress() orelse return error.MissingListenAddress;
    try client.enrollPeer(server.peerId(), &.{.{ .address = server_addr }});

    var c_conn = try client.connectWithOptions(server.peerId(), alpn, .{ .timeout_ms = 5000 });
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
    std.debug.print("PASS: minimal external consumer verified public API, QUIC connection, stream send/recv, FIN/EOF, and zero-leak shutdown\n", .{});
}
