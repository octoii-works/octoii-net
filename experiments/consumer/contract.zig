// Stage 5C: External Consumer Public API & Error Semantics Contract Suite.
// Imports ONLY the public `octoii_net` package entry point via `build.zig.zon`
// (zero internal `src/` imports) and verifies:
//   1. Compile-time public exports, method signatures, default zero-allocator
//      constructor, and named error sets.
//   2. Core runtime positive & negative paths across owned (`Endpoint.init`)
//      and borrowed (`Endpoint.initWithRuntime`) runtimes:
//      - Init / Limits / Config errors
//      - Protocol register / unregister (including draining unaccepted accepts)
//      - IdentityMismatch, ProtocolMismatch, AdmissionDenied, NoRoute, expired candidates
//      - Multi-candidate sequential fallback preserving high-signal errors over timeout
//      - revokePeer, updatePeerCandidates (no trust restoration), explicit re-enroll
//      - Stream FIN / resetWrite / stopRead / WrongDirection / empty-slice state checks
//      - CancelToken, total deadlines, partial writeWithOptions vs writeAllWithOptions & no replay
//      - ResourceExhausted (max_streams_per_connection, max_connections_per_peer)
//      - Connection close / Endpoint shutdown / deinit idempotency & zero host allocator leak
//      - Compile-time vs runtime ICE/Relay error boundary (default no-ICE vs --ice).
const std = @import("std");
const net = @import("octoii_net");
const build_options = @import("build_options");

const io_opts = net.IoOptions{ .timeout_ms = 4000 };
const dial_opts = net.ConnectOptions{ .timeout_ms = 4000 };

// ---------------------------------------------------------------------------
// 1. Compile-time public API & error-set contract assertions
// ---------------------------------------------------------------------------
fn assertHasErrorTag(comptime E: type, comptime tag_name: []const u8) void {
    comptime {
        const names = @typeInfo(E).error_set.error_names orelse @compileError("expected concrete error set");
        for (names) |name| {
            if (std.mem.eql(u8, name, tag_name)) return;
        }
        @compileError("missing error tag `" ++ tag_name ++ "` in " ++ @typeName(E));
    }
}

fn verifyCompileTimeApiContract() void {
    comptime {
        @setEvalBranchQuota(20_000);
        // Core stable exports
        _ = net.PeerId;
        _ = net.Identity;
        _ = net.AddressCandidate;
        _ = net.CandidateOrigin;
        _ = net.Limits;
        _ = net.BudgetSnapshot;
        _ = net.StreamClass;
        _ = net.Runtime;
        _ = net.Config;
        _ = net.CancelToken;
        _ = net.AdmissionDecision;
        _ = net.AdmissionFn;
        _ = net.ConnectionHandlerFn;
        _ = net.ProtocolConfig;
        _ = net.ConnectOptions;
        _ = net.StreamOptions;
        _ = net.IoOptions;
        _ = net.Endpoint;
        _ = net.Connection;
        _ = net.Stream;

        // Experimental public exports
        _ = net.RelayStatus;
        _ = net.ReconnectPolicy;
        _ = net.RelayConfig;
        _ = net.RelayBinding;
        _ = net.RelayPeer;
        _ = net.IceConfig;
        _ = net.IceLoopbackFamily;
        _ = net.IcePrefix;
        _ = net.IceStunConfig;
        _ = net.AutoPathConfig;
        _ = net.PathStatus;
        _ = net.PathKind;

        // Core signatures: default constructor takes NO allocator
        const init_fn: *const fn (net.Config) net.InitError!net.Endpoint = &net.Endpoint.init;
        const init_rt_fn: *const fn (net.Runtime, net.Config) net.InitError!net.Endpoint = &net.Endpoint.initWithRuntime;
        const revoke_fn: *const fn (*net.Endpoint, net.PeerId) error{OutOfMemory}!void = &net.Endpoint.revokePeer;
        const enroll_fn: *const fn (*net.Endpoint, net.PeerId, []const net.AddressCandidate) error{ EndpointClosed, OutOfMemory }!void = &net.Endpoint.enrollPeer;
        const update_fn: *const fn (*net.Endpoint, net.PeerId, []const net.AddressCandidate) error{ EndpointClosed, PeerNotEnrolled, OutOfMemory }!void = &net.Endpoint.updatePeerCandidates;
        const reg_fn: *const fn (*net.Endpoint, []const u8, net.ProtocolConfig) error{ InvalidAlpn, EndpointClosed, OutOfMemory }!void = &net.Endpoint.registerProtocol;
        const unreg_fn: *const fn (*net.Endpoint, []const u8) void = &net.Endpoint.unregisterProtocol;
        const connect_fn: *const fn (*net.Endpoint, net.PeerId, []const u8) net.ConnectError!net.Connection = &net.Endpoint.connect;
        const connect_opt_fn: *const fn (*net.Endpoint, net.PeerId, []const u8, net.ConnectOptions) net.ConnectError!net.Connection = &net.Endpoint.connectWithOptions;
        const accept_fn: *const fn (*net.Endpoint, []const u8) net.AcceptError!net.Connection = &net.Endpoint.acceptConnection;
        const accept_opt_fn: *const fn (*net.Endpoint, []const u8, net.IoOptions) net.AcceptError!net.Connection = &net.Endpoint.acceptConnectionWithOptions;

        const open_st_fn: *const fn (*net.Connection) net.StreamOpenError!net.Stream = &net.Connection.openStream;
        const open_st_opt_fn: *const fn (*net.Connection, net.StreamOptions) net.StreamOpenError!net.Stream = &net.Connection.openStreamWithOptions;
        const open_uni_fn: *const fn (*net.Connection) net.StreamOpenError!net.Stream = &net.Connection.openUniStream;
        const open_uni_opt_fn: *const fn (*net.Connection, net.StreamOptions) net.StreamOpenError!net.Stream = &net.Connection.openUniStreamWithOptions;
        const acc_st_fn: *const fn (*net.Connection) net.StreamAcceptError!net.Stream = &net.Connection.acceptStream;
        const acc_st_opt_fn: *const fn (*net.Connection, net.IoOptions) net.StreamAcceptError!net.Stream = &net.Connection.acceptStreamWithOptions;

        const wr_fn: *const fn (*net.Stream, []const u8) net.StreamWriteError!usize = &net.Stream.write;
        const wr_opt_fn: *const fn (*net.Stream, []const u8, net.IoOptions) net.StreamWriteError!usize = &net.Stream.writeWithOptions;
        const wra_fn: *const fn (*net.Stream, []const u8) net.StreamWriteError!void = &net.Stream.writeAll;
        const wra_opt_fn: *const fn (*net.Stream, []const u8, net.IoOptions) net.StreamWriteError!void = &net.Stream.writeAllWithOptions;
        const rd_fn: *const fn (*net.Stream, []u8) net.StreamReadError!usize = &net.Stream.read;
        const rd_opt_fn: *const fn (*net.Stream, []u8, net.IoOptions) net.StreamReadError!usize = &net.Stream.readWithOptions;
        const fin_fn: *const fn (*net.Stream) net.StreamWriteError!void = &net.Stream.finishWrite;
        const rst_fn: *const fn (*net.Stream, u64) net.StreamWriteError!void = &net.Stream.resetWrite;
        const stop_fn: *const fn (*net.Stream, u64) net.StreamReadError!void = &net.Stream.stopRead;
        const compat_rst_fn: *const fn (*net.Stream, u64) void = &net.Stream.reset;

        _ = .{
            init_fn,       init_rt_fn,    revoke_fn,      enroll_fn,      update_fn,
            reg_fn,        unreg_fn,      connect_fn,     connect_opt_fn, accept_fn,
            accept_opt_fn, open_st_fn,    open_st_opt_fn, open_uni_fn,    open_uni_opt_fn,
            acc_st_fn,     acc_st_opt_fn, wr_fn,          wr_opt_fn,      wra_fn,
            wra_opt_fn,    rd_fn,         rd_opt_fn,      fin_fn,         rst_fn,
            stop_fn,       compat_rst_fn,
        };

        // Named error set contracts
        for ([_][]const u8{ "InvalidLimits", "OutOfMemory", "OpenSslError", "ResourceExhausted", "ConcurrencyUnavailable" }) |t| {
            assertHasErrorTag(net.InitError, t);
        }
        for ([_][]const u8{
            "InvalidAlpn",       "EndpointClosed",     "PeerRevoked",      "NoRoute",
            "IdentityMismatch",  "CertificateInvalid", "ProtocolMismatch", "AdmissionDenied",
            "ResourceExhausted", "DeadlineExceeded",   "Canceled",         "ConnectionLost",
            "OutOfMemory",       "OpenSslError",
        }) |t| {
            assertHasErrorTag(net.ConnectError, t);
        }
        for ([_][]const u8{ "InvalidAlpn", "ProtocolNotRegistered", "EndpointClosed", "DeadlineExceeded", "Canceled" }) |t| {
            assertHasErrorTag(net.AcceptError, t);
        }
        for ([_][]const u8{ "EndpointClosed", "ConnectionClosed", "PeerRevoked", "ConnectionLost", "ResourceExhausted", "OutOfMemory", "OpenSslError" }) |t| {
            assertHasErrorTag(net.StreamOpenError, t);
        }
        for ([_][]const u8{ "EndpointClosed", "ConnectionClosed", "PeerRevoked", "ConnectionLost", "DeadlineExceeded", "Canceled" }) |t| {
            assertHasErrorTag(net.StreamAcceptError, t);
        }
        for ([_][]const u8{ "EndpointClosed", "ConnectionClosed", "PeerRevoked", "ConnectionLost", "StreamClosed", "StreamReset", "WrongDirection", "DeadlineExceeded", "Canceled" }) |t| {
            assertHasErrorTag(net.StreamReadError, t);
        }
        for ([_][]const u8{ "EndpointClosed", "ConnectionClosed", "PeerRevoked", "ConnectionLost", "StreamClosed", "StreamReset", "WrongDirection", "ResourceExhausted", "DeadlineExceeded", "Canceled" }) |t| {
            assertHasErrorTag(net.StreamWriteError, t);
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
const CountingAllocator = struct {
    backing: std.mem.Allocator,
    live_bytes: std.atomic.Value(usize) = .init(0),
    live_allocs: std.atomic.Value(usize) = .init(0),

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = resize,
                .remap = remap,
                .free = free,
            },
        };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.backing.rawAlloc(len, alignment, ret_addr) orelse return null;
        _ = self.live_bytes.fetchAdd(len, .acq_rel);
        _ = self.live_allocs.fetchAdd(1, .acq_rel);
        return ptr;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        if (!self.backing.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (new_len >= memory.len) {
            _ = self.live_bytes.fetchAdd(new_len - memory.len, .acq_rel);
        } else {
            _ = self.live_bytes.fetchSub(memory.len - new_len, .acq_rel);
        }
        return true;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.backing.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len >= memory.len) {
            _ = self.live_bytes.fetchAdd(new_len - memory.len, .acq_rel);
        } else {
            _ = self.live_bytes.fetchSub(memory.len - new_len, .acq_rel);
        }
        return ptr;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.backing.rawFree(memory, alignment, ret_addr);
        _ = self.live_bytes.fetchSub(memory.len, .acq_rel);
        _ = self.live_allocs.fetchSub(1, .acq_rel);
    }
};

fn admitAll(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
    return .admit;
}

fn denyAll(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
    return .deny;
}

fn expectErr(expected: anyerror, res: anytype) !void {
    if (res) |_| {
        std.debug.print("CONTRACT FAIL: expected error.{s}, got success\n", .{@errorName(expected)});
        return error.ContractExpectedError;
    } else |actual| {
        if (actual != expected) {
            std.debug.print("CONTRACT FAIL: expected error.{s}, got error.{s}\n", .{ @errorName(expected), @errorName(actual) });
            return error.ContractWrongError;
        }
    }
}

fn check(cond: bool, msg: []const u8) !void {
    if (!cond) {
        std.debug.print("CONTRACT FAIL: {s}\n", .{msg});
        return error.ContractAssertionFailed;
    }
}

fn readExact(stream: *net.Stream, out: []u8) !void {
    var got: usize = 0;
    while (got < out.len) {
        const n = try stream.readWithOptions(out[got..], io_opts);
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

// ---------------------------------------------------------------------------
// 2. Runtime Contract Checks
// ---------------------------------------------------------------------------
fn checkInitAndLimits(rt: net.Runtime) !void {
    try expectErr(error.InvalidLimits, net.Endpoint.init(.{
        .limits = .{ .max_connections = 0 },
    }));
    try expectErr(error.InvalidLimits, net.Endpoint.initWithRuntime(rt, .{
        .limits = .{ .max_tracked_memory = 4095 },
    }));
    try expectErr(error.InvalidLimits, net.Endpoint.initWithRuntime(rt, .{
        .limits = .{
            .max_queued_bytes = 64 * 1024,
            .max_queued_bytes_per_stream = 64 * 1024,
            .reserved_control_bytes = 64 * 1024,
        },
    }));
    // Listener admission slots exceed 4096 B tracked memory -> BudgetedAllocator returns OutOfMemory with zero leak.
    try expectErr(error.OutOfMemory, net.Endpoint.initWithRuntime(rt, .{
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{
            .max_tracked_memory = 4096,
            .max_handshakes = 128,
        },
    }));
    std.debug.print("[ok] init & Limits validation (InvalidLimits, tracked-memory OOM, zero-leak failed init)\n", .{});
}

fn checkProtocolIdentityRevokeAndRace(io: std.Io, rt: net.Runtime) !void {
    const alpn = "contract.trust/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0xc1));
    const wrong_id = try net.Identity.fromSeed(@splat(0xc2));
    const cli_id = try net.Identity.fromSeed(@splat(0xc3));

    var srv = try net.Endpoint.initWithRuntime(rt, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();

    // Invalid ALPN bounds (empty & 256 bytes)
    try expectErr(error.InvalidAlpn, srv.registerProtocol("", .{ .admission_fn = admitAll }));
    const too_long: [256]u8 = @splat('a');
    try expectErr(error.InvalidAlpn, srv.registerProtocol(&too_long, .{ .admission_fn = admitAll }));
    try expectErr(error.InvalidAlpn, srv.acceptConnectionWithOptions("", io_opts));
    try expectErr(error.ProtocolNotRegistered, srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 50 }));

    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });
    try expectErr(error.DeadlineExceeded, srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 0 }));

    var cli = try net.Endpoint.init(.{
        .identity = cli_id,
        .limits = .{ .max_workers = 1 }, // exercises sequential fallback on multi-candidate dial
    });
    defer cli.deinit();

    // Unenrolled peer & expired candidate -> NoRoute (without revoking peer)
    try expectErr(error.NoRoute, cli.connectWithOptions(srv.peerId(), alpn, dial_opts));
    try expectErr(error.PeerNotEnrolled, cli.updatePeerCandidates(srv.peerId(), &.{}));
    try cli.enrollPeer(srv.peerId(), &.{.{
        .address = srv.listenAddress().?,
        .expires_at_ns = 1,
    }});
    try expectErr(error.NoRoute, cli.connectWithOptions(srv.peerId(), alpn, dial_opts));

    // Failed handshakes can remain pending until the listener's own deadline.
    // Isolate them so they cannot affect the accept-queue budget assertion below.
    {
        var mismatch_srv = try net.Endpoint.initWithRuntime(rt, .{
            .identity = srv_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer mismatch_srv.deinit();
        try mismatch_srv.registerProtocol(alpn, .{ .admission_fn = admitAll });
        // Silent UDP socket for deterministic timeout candidate in multi-candidate fallback
        const dead_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{
            .mode = .dgram,
            .protocol = .udp,
        });
        defer dead_sock.close(io);

        // IdentityMismatch preserved over timeout in sequential fallback
        try cli.enrollPeer(wrong_id.peerId(), &.{
            .{ .address = mismatch_srv.listenAddress().? },
            .{ .address = dead_sock.address },
        });
        try expectErr(error.IdentityMismatch, cli.connectWithOptions(wrong_id.peerId(), alpn, .{ .timeout_ms = 400 }));

        // ProtocolMismatch preserved over timeout in sequential fallback
        try cli.updatePeerCandidates(srv.peerId(), &.{
            .{ .address = mismatch_srv.listenAddress().? },
            .{ .address = dead_sock.address },
        });
        try expectErr(error.ProtocolMismatch, cli.connectWithOptions(srv.peerId(), "contract.unknown/v1", .{ .timeout_ms = 400 }));
    }

    // unregisterProtocol drains queued unaccepted connections and releases budget
    try cli.updatePeerCandidates(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});
    {
        var unaccepted = try cli.connectWithOptions(srv.peerId(), alpn, dial_opts);
        defer unaccepted.close();
        const dl = std.Io.Clock.awake.now(io).nanoseconds + 2000 * std.time.ns_per_ms;
        while (true) {
            const snap = srv.budgetSnapshot();
            if (snap.active_connections >= 1 and snap.active_handshakes == 0) break;
            try check(std.Io.Clock.awake.now(io).nanoseconds < dl, "server did not queue unaccepted connection");
            try io.sleep(.fromMilliseconds(5), .awake);
        }
        srv.unregisterProtocol(alpn);
        try check(srv.budgetSnapshot().active_connections == 0, "unregisterProtocol did not drain queued connection");
        try expectErr(error.ProtocolNotRegistered, srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 50 }));

        // Re-registering with denyAll must never surface the stale connection
        try srv.registerProtocol(alpn, .{ .admission_fn = denyAll });
        try expectErr(error.DeadlineExceeded, srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 50 }));
    }

    // Per-ALPN registration generation: old acceptConnection waiter across rapid
    // unregisterProtocol + registerProtocol must wake with ProtocolNotRegistered.
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });
    {
        var w_ent = std.atomic.Value(bool).init(false);
        var w_fin = std.atomic.Value(bool).init(false);
        var waiter = try io.concurrent(struct {
            fn run(ep: *net.Endpoint, proto: []const u8, ent: *std.atomic.Value(bool), fin: *std.atomic.Value(bool)) net.AcceptError!void {
                defer fin.store(true, .release);
                ent.store(true, .release);
                var c = try ep.acceptConnectionWithOptions(proto, .{ .timeout_ms = 3000 });
                c.close();
            }
        }.run, .{ &srv, alpn, &w_ent, &w_fin });
        defer _ = waiter.cancel(io) catch {};
        while (!w_ent.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
        try io.sleep(.fromMilliseconds(15), .awake);
        try check(!w_fin.load(.acquire), "acceptConnection waiter exited early before generation bump");
        srv.unregisterProtocol(alpn);
        try srv.registerProtocol(alpn, .{ .admission_fn = denyAll });
        try expectErr(error.ProtocolNotRegistered, waiter.await(io));
        try check(w_fin.load(.acquire), "old acceptConnection waiter did not finish");
    }

    // Partial worker budget (max_workers = 2): candidate 0 fails fast with wrong identity,
    // candidate 1 is valid -> connectWithOptions must still succeed via candidate 1.
    {
        var good_srv = try net.Endpoint.initWithRuntime(rt, .{
            .identity = wrong_id,
            .listen_address = .{ .ip4 = .loopback(0) },
        });
        defer good_srv.deinit();
        try good_srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

        var partial_cli = try net.Endpoint.initWithRuntime(rt, .{
            .identity = cli_id,
            .limits = .{ .max_workers = 2 },
        });
        defer partial_cli.deinit();
        try partial_cli.enrollPeer(good_srv.peerId(), &.{
            .{ .address = srv.listenAddress().? }, // wrong identity (srv_id != wrong_id)
            .{ .address = good_srv.listenAddress().? }, // valid candidate
        });
        var pc = try partial_cli.connectWithOptions(good_srv.peerId(), alpn, .{ .timeout_ms = 2000 });
        defer pc.close();
        var ps = try good_srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
        defer ps.close();
        try check(pc.peerId().eql(good_srv.peerId()), "partial worker race did not connect to valid second candidate");
    }

    // AdmissionDenied: per RFC 0001 §3.4, server never dispatches; dialer sees AdmissionDenied/ConnectionLost
    // during connect OR ConnectionLost on first stream I/O.
    if (cli.connectWithOptions(srv.peerId(), alpn, .{ .timeout_ms = 1500 })) |conn_val| {
        var denied_conn = conn_val;
        defer denied_conn.close();
        if (denied_conn.openStream()) |st_val| {
            var st = st_val;
            defer st.close();
            var b: [1]u8 = undefined;
            try expectErr(error.ConnectionLost, st.readWithOptions(&b, .{ .timeout_ms = 2000 }));
        } else |e| {
            try check(e == error.ConnectionLost or e == error.ConnectionClosed, "unexpected openStream error after deny");
        }
    } else |e| {
        try check(e == error.AdmissionDenied or e == error.ConnectionLost, "unexpected connect error after deny");
    }
    try expectErr(error.DeadlineExceeded, srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 50 }));

    // Re-admit, then verify revokePeer + updatePeerCandidates (no trust restoration) + explicit re-enroll
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });
    var live_c = try cli.connectWithOptions(srv.peerId(), alpn, dial_opts);
    defer live_c.close();
    var live_s = try srv.acceptConnectionWithOptions(alpn, io_opts);
    defer live_s.close();
    var st_c = try live_c.openStream();
    defer st_c.close();
    try st_c.writeAll("hi");
    var st_s = try live_s.acceptStreamWithOptions(io_opts);
    defer st_s.close();
    var hi: [2]u8 = undefined;
    try readExact(&st_s, &hi);
    try check(std.mem.eql(u8, &hi, "hi"), "initial stream exchange failed");

    try cli.revokePeer(srv.peerId());
    try expectErr(error.PeerRevoked, st_c.writeWithOptions("no", .{ .timeout_ms = 200 }));
    try expectErr(error.PeerRevoked, cli.connectWithOptions(srv.peerId(), alpn, dial_opts));
    // updatePeerCandidates on revoked peer succeeds without restoring trust
    try cli.updatePeerCandidates(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});
    try expectErr(error.PeerRevoked, cli.connectWithOptions(srv.peerId(), alpn, dial_opts));
    // Explicit enrollPeer restores trust for NEW dials without reviving old closed connections
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});
    try expectErr(error.PeerRevoked, st_c.writeWithOptions("still-dead", .{ .timeout_ms = 200 }));

    var fresh_c = try cli.connectWithOptions(srv.peerId(), alpn, dial_opts);
    defer fresh_c.close();
    var fresh_s = try srv.acceptConnectionWithOptions(alpn, io_opts);
    defer fresh_s.close();
    try check(fresh_c.peerId().eql(srv.peerId()), "re-enrolled connection peerId mismatch");

    std.debug.print("[ok] protocol register/unregister, trust, identity/protocol/admission errors, revoke & re-enroll\n", .{});
}

fn checkStreamLifecycleCancelPartialAndLimits(io: std.Io, rt: net.Runtime) !void {
    const alpn = "contract.stream/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0xc4));
    const cli_id = try net.Identity.fromSeed(@splat(0xc5));

    var srv = try net.Endpoint.initWithRuntime(rt, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try net.Endpoint.initWithRuntime(rt, .{
        .identity = cli_id,
        .limits = .{
            .max_connections_per_peer = 1,
            .max_streams_per_connection = 2,
            .max_queued_bytes = 32 * 1024,
            .max_queued_bytes_per_stream = 16 * 1024,
        },
    });
    defer cli.deinit();
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try cli.connectWithOptions(srv.peerId(), alpn, dial_opts);
    var s_conn = try srv.acceptConnectionWithOptions(alpn, io_opts);

    // ResourceExhausted: max_connections_per_peer = 1
    try expectErr(error.ResourceExhausted, cli.connectWithOptions(srv.peerId(), alpn, dial_opts));

    // Unidirectional direction enforcement (including empty slices) & FIN/EOF
    var u_tx = try c_conn.openUniStream();
    try check(u_tx.isUnidirectional(), "openUniStream should be unidirectional");
    try u_tx.writeAllWithOptions("uni-msg", io_opts);
    var u_rx = try s_conn.acceptStreamWithOptions(io_opts);
    var empty: [0]u8 = .{};
    try expectErr(error.WrongDirection, u_tx.readWithOptions(&empty, io_opts));
    try expectErr(error.WrongDirection, u_tx.stopRead(0));
    try expectErr(error.WrongDirection, u_rx.writeWithOptions("", io_opts));
    try expectErr(error.WrongDirection, u_rx.writeAllWithOptions("", io_opts));
    try expectErr(error.WrongDirection, u_rx.finishWrite());
    try expectErr(error.WrongDirection, u_rx.resetWrite(1));
    try u_tx.finishWrite();
    try u_tx.finishWrite(); // idempotent
    try expectErr(error.StreamClosed, u_tx.writeWithOptions("more", io_opts));
    try expectErr(error.StreamClosed, u_tx.writeWithOptions("", io_opts));
    try expectErr(error.StreamClosed, u_tx.resetWrite(1));
    var u_buf: [7]u8 = undefined;
    try readExact(&u_rx, &u_buf);
    try check(std.mem.eql(u8, &u_buf, "uni-msg"), "uni payload mismatch");
    try check((try u_rx.readWithOptions(&u_buf, io_opts)) == 0, "expected clean EOF on uni stream");

    // Bidirectional stream: resetWrite vs finishWrite, stopRead, class, max_streams_per_connection
    var b_c = try c_conn.openStreamWithOptions(.{ .class = .control });
    try check(!b_c.isUnidirectional(), "openStream should be bidirectional");
    try check(b_c.class() == .control, "initial stream class mismatch");
    b_c.setClass(.interactive);
    try check(b_c.class() == .interactive, "updated stream class mismatch");

    // ResourceExhausted: max_streams_per_connection = 2 (u_tx + b_c open)
    try expectErr(error.ResourceExhausted, c_conn.openStream());
    u_tx.close();
    u_rx.close();

    // Pre-canceled CancelToken on stream read/write (including empty slice)
    try b_c.writeAllWithOptions("ping", io_opts);
    var b_s = try s_conn.acceptStreamWithOptions(io_opts);
    var ping: [4]u8 = undefined;
    try readExact(&b_s, &ping);
    try check(std.mem.eql(u8, &ping, "ping"), "bidi ping mismatch");

    var pre_cancel: net.CancelToken = .{};
    pre_cancel.cancel();
    try expectErr(error.Canceled, b_c.readWithOptions(&ping, .{ .cancel = &pre_cancel }));
    try expectErr(error.Canceled, b_c.readWithOptions(&empty, .{ .cancel = &pre_cancel }));
    try expectErr(error.Canceled, b_c.writeWithOptions("x", .{ .cancel = &pre_cancel }));
    try expectErr(error.Canceled, b_c.writeWithOptions("", .{ .cancel = &pre_cancel }));
    try expectErr(error.Canceled, b_c.writeAllWithOptions("", .{ .cancel = &pre_cancel }));
    try expectErr(error.DeadlineExceeded, b_c.readWithOptions(&ping, .{ .timeout_ms = 0 }));

    // resetWrite on b_c -> b_s reads StreamReset, while reverse direction b_s -> b_c stays open!
    try b_c.resetWrite(42);
    try b_c.resetWrite(42); // idempotent
    try expectErr(error.StreamReset, b_c.finishWrite());
    try expectErr(error.StreamReset, b_c.writeWithOptions("nope", io_opts));
    try expectErr(error.StreamReset, b_c.writeWithOptions("", io_opts));
    try expectErr(error.StreamReset, b_s.readWithOptions(&ping, io_opts));

    try b_s.writeAllWithOptions("rev!", io_opts);
    var rev_buf: [4]u8 = undefined;
    try readExact(&b_c, &rev_buf);
    try check(std.mem.eql(u8, &rev_buf, "rev!"), "reverse dir after resetWrite failed");

    // stopRead on b_c wakes/rejects local reads while idempotent
    try b_c.stopRead(0);
    try b_c.stopRead(0);
    try expectErr(error.StreamClosed, b_c.readWithOptions(&rev_buf, io_opts));
    try expectErr(error.StreamClosed, b_c.readWithOptions(&empty, io_opts));

    b_c.close();
    b_c.close(); // idempotent
    try expectErr(error.StreamClosed, b_c.writeWithOptions("x", io_opts));
    try expectErr(error.StreamClosed, b_c.readWithOptions(&rev_buf, io_opts));
    b_s.close();

    // Partial writeWithOptions (exact 0 bytes on timeout) vs writeAllWithOptions (prefix commit, no replay)
    var p_c = try c_conn.openStreamWithOptions(.{ .class = .bulk });
    defer p_c.close();
    try p_c.writeAllWithOptions("START", io_opts);
    var p_s = try s_conn.acceptStreamWithOptions(io_opts);
    defer p_s.close();
    var start_buf: [5]u8 = undefined;
    try readExact(&p_s, &start_buf);
    try check(std.mem.eql(u8, &start_buf, "START"), "start marker mismatch");

    // Fill flow-control / queue budget while p_s does not read, tracking exact committed bytes via writeWithOptions.
    // Size > 512 KiB (OpenSSL 3.6.3 initial per-stream receive window) so backpressure is guaranteed.
    const payload = try rt.allocator.alloc(u8, 768 * 1024);
    defer rt.allocator.free(payload);
    for (payload, 0..) |*b, i| b.* = @truncate((i *% 31 +% 17) ^ (i >> 7));

    var committed: usize = 0;
    var hit_timeout = false;
    while (committed < payload.len) {
        if (p_c.writeWithOptions(payload[committed..], .{ .timeout_ms = 60 })) |n| {
            try check(n > 0, "writeWithOptions returned 0 on non-empty slice");
            committed += n;
        } else |e| {
            try check(e == error.DeadlineExceeded, "expected DeadlineExceeded under backpressure");
            hit_timeout = true;
            break;
        }
    }
    try check(hit_timeout and committed > 0 and committed < payload.len, "expected partial progress + timeout under backpressure");

    // While a writer is actively blocked in writeWithOptions under backpressure, empty-slice
    // write/writeAll must return immediately without blocking and still honor CancelToken.
    {
        var bp_cancel: net.CancelToken = .{};
        var bp_ent = std.atomic.Value(bool).init(false);
        var bp_fin = std.atomic.Value(bool).init(false);
        var bp_err: ?anyerror = null;
        var bpg: std.Io.Group = .init;
        defer bpg.cancel(io);
        try bpg.concurrent(io, struct {
            fn run(st: *net.Stream, slice: []const u8, tok: *const net.CancelToken, ent: *std.atomic.Value(bool), fin: *std.atomic.Value(bool), out: *?anyerror) void {
                ent.store(true, .release);
                if (st.writeWithOptions(slice, .{ .timeout_ms = 3000, .cancel = tok })) |_| {
                    out.* = null;
                } else |e| {
                    out.* = e;
                }
                fin.store(true, .release);
            }
        }.run, .{ &p_c, payload[committed..], &bp_cancel, &bp_ent, &bp_fin, &bp_err });
        while (!bp_ent.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
        try io.sleep(.fromMilliseconds(25), .awake);
        try check(!bp_fin.load(.acquire), "backpressured writer completed early");
        try check((try p_c.writeWithOptions("", .{ .timeout_ms = 100 })) == 0, "empty writeWithOptions blocked behind backpressured writer");
        try p_c.writeAllWithOptions("", .{ .timeout_ms = 100 });
        try expectErr(error.Canceled, p_c.writeWithOptions("", .{ .cancel = &pre_cancel }));
        bp_cancel.cancel();
        try bpg.await(io);
        try check(bp_err == @as(?anyerror, error.Canceled), "backpressured writer did not exit with Canceled");
    }

    // Now concurrently drain p_s while resuming EXACT remaining bytes payload[committed..] (proving zero bytes
    // were committed on the failed writeWithOptions call and zero replay occurred!)
    var rx_err: ?anyerror = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    try g.concurrent(io, struct {
        fn run(st: *net.Stream, expected: []const u8, err_out: *?anyerror) void {
            var pos: usize = 0;
            var tmp: [4096]u8 = undefined;
            while (pos < expected.len) {
                const n = st.readWithOptions(&tmp, io_opts) catch |e| {
                    err_out.* = e;
                    return;
                };
                if (n == 0) {
                    err_out.* = error.UnexpectedEof;
                    return;
                }
                if (pos + n > expected.len or !std.mem.eql(u8, tmp[0..n], expected[pos .. pos + n])) {
                    err_out.* = error.PayloadMismatch;
                    return;
                }
                pos += n;
            }
            const eof = st.readWithOptions(&tmp, io_opts) catch |e| {
                err_out.* = e;
                return;
            };
            if (eof != 0) err_out.* = error.UnexpectedTrailingBytes;
        }
    }.run, .{ &p_s, payload, &rx_err });

    try p_c.writeAllWithOptions(payload[committed..], io_opts);
    try p_c.finishWrite();
    try g.await(io);
    if (rx_err) |e| return e;

    // Connection close -> child ops return ConnectionClosed; peer observes ConnectionLost
    var d_c = try c_conn.openStream();
    defer d_c.close();
    try d_c.writeAllWithOptions("D", io_opts);
    var d_s = try s_conn.acceptStreamWithOptions(io_opts);
    defer d_s.close();
    var db: [1]u8 = undefined;
    try readExact(&d_s, &db);

    c_conn.close();
    c_conn.close(); // idempotent
    try check(c_conn.isClosed(), "closed connection should report isClosed() == true");
    try check(c_conn.pathStatus() == null, "closed connection pathStatus should be null");
    try expectErr(error.ConnectionClosed, c_conn.openStream());
    try expectErr(error.ConnectionClosed, d_c.writeWithOptions("x", io_opts));
    try expectErr(error.ConnectionLost, d_s.readWithOptions(&db, .{ .timeout_ms = 2000 }));
    s_conn.close();

    // Endpoint shutdown wakes blocked acceptConnection with EndpointClosed & rejects new ops.
    // Use a dedicated registered ALPN with zero incoming dials and strict armed-waiter sync.
    const shutdown_alpn = "contract.shutdown/v1";
    try srv.registerProtocol(shutdown_alpn, .{ .admission_fn = admitAll });
    var acc_entered = std.atomic.Value(bool).init(false);
    var acc_finished = std.atomic.Value(bool).init(false);
    var acc_err: ?anyerror = null;
    var sg: std.Io.Group = .init;
    defer sg.cancel(io);
    try sg.concurrent(io, struct {
        fn run(
            ep: *net.Endpoint,
            proto: []const u8,
            ent: *std.atomic.Value(bool),
            fin: *std.atomic.Value(bool),
            out: *?anyerror,
        ) void {
            ent.store(true, .release);
            if (ep.acceptConnectionWithOptions(proto, .{ .timeout_ms = 4000 })) |cval| {
                var c = cval;
                c.close();
                out.* = null;
            } else |e| {
                out.* = e;
            }
            fin.store(true, .release);
        }
    }.run, .{ &srv, shutdown_alpn, &acc_entered, &acc_finished, &acc_err });
    while (!acc_entered.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
    try io.sleep(.fromMilliseconds(15), .awake);
    try check(!acc_finished.load(.acquire), "acceptConnection completed before shutdown trigger");
    srv.shutdown();
    srv.shutdown(); // idempotent
    try sg.await(io);
    try check(acc_finished.load(.acquire), "acceptConnection did not finish after shutdown");
    try check(acc_err == @as(?anyerror, error.EndpointClosed), "shutdown did not wake acceptConnection with EndpointClosed");
    try expectErr(error.EndpointClosed, srv.enrollPeer(cli.peerId(), &.{}));
    try expectErr(error.EndpointClosed, srv.updatePeerCandidates(cli.peerId(), &.{}));
    try expectErr(error.EndpointClosed, srv.registerProtocol("x/v1", .{ .admission_fn = admitAll }));
    try srv.revokePeer(cli.peerId()); // idempotent no-op on closed endpoint

    std.debug.print("[ok] stream FIN/resetWrite/stopRead, empty-slice checks, cancel/backpressure partial write, limits, disconnect & shutdown\n", .{});
}

fn checkCompileVsRuntimeIceContract(rt: net.Runtime) !void {
    const alpn = "contract.ice/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0xc6));
    const cli_id = try net.Identity.fromSeed(@splat(0xc7));

    var ep = try net.Endpoint.initWithRuntime(rt, .{ .identity = cli_id });
    defer ep.deinit();

    const loopback_ip = std.Io.net.IpAddress{ .ip4 = .loopback(1) };
    // 1. attachRelay with `.ice = .{}`:
    //    - Default build (no libjuice): compile-time disabled -> IceUnavailable BEFORE registration.
    //    - ICE build (--ice): conflicting `.automatic` -> InvalidRoute (never IceUnavailable),
    //      and non-loopback bind without allowed_prefixes -> InvalidRoute.
    const ice_attach_res = ep.attachRelay(
        .{ .address = loopback_ip, .server_name = "localhost" },
        .{
            .remote = srv_id.peerId(),
            .logical = loopback_ip,
            .role = .dialer,
            .automatic = if (build_options.expect_ice) .{} else null,
            .ice = .{},
        },
    );
    try expectErr(
        if (build_options.expect_ice) error.InvalidRoute else error.IceUnavailable,
        ice_attach_res,
    );
    try check(ep.relayStatus() == null, "failed attachRelay must not leave relayStatus active");

    if (build_options.expect_ice) {
        const non_lo = try std.Io.net.IpAddress.parseIp4("192.0.2.10", 0);
        try expectErr(error.InvalidRoute, ep.attachRelay(
            .{ .address = loopback_ip, .server_name = "localhost" },
            .{
                .remote = srv_id.peerId(),
                .logical = loopback_ip,
                .role = .dialer,
                .ice = .{
                    .bind_address = non_lo,
                    .allowed_prefixes = &.{}, // missing required allowlist -> fail closed
                },
            },
        ));
    }

    // 2. Connection.negotiateIce on a direct non-ICE connection:
    var srv = try net.Endpoint.init(.{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });
    try ep.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_conn = try ep.connectWithOptions(srv.peerId(), alpn, dial_opts);
    defer c_conn.close();
    var s_conn = try srv.acceptConnectionWithOptions(alpn, io_opts);
    defer s_conn.close();

    var bidi = try c_conn.openStream();
    defer bidi.close();
    try expectErr(
        if (build_options.expect_ice) error.InvalidRoute else error.IceUnavailable,
        c_conn.negotiateIce(&bidi, .{ .timeout_ms = 50 }),
    );

    if (build_options.expect_ice) {
        var uni = try c_conn.openUniStream();
        defer uni.close();
        try expectErr(error.WrongDirection, c_conn.negotiateIce(&uni, .{ .timeout_ms = 50 }));

        try bidi.writeAllWithOptions("x", io_opts);
        var srv_st = try s_conn.acceptStreamWithOptions(io_opts);
        defer srv_st.close();
        try expectErr(error.WrongConnection, c_conn.negotiateIce(&srv_st, .{ .timeout_ms = 50 }));
    }

    std.debug.print("[ok] compile-time vs runtime ICE/Relay boundary (expect_ice={})\n", .{build_options.expect_ice});
}

fn checkPeerAddressContract(io: std.Io, rt: net.Runtime) !void {
    const alpn = "contract-addr6a/v1";
    const srv_id = try net.Identity.fromSeed(@splat(0xd1));
    const other_id = try net.Identity.fromSeed(@splat(0xd2));
    const cli_id = try net.Identity.fromSeed(@splat(0xd3));

    var srv = try net.Endpoint.initWithRuntime(rt, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var other = try net.Endpoint.initWithRuntime(rt, .{
        .identity = other_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer other.deinit();
    try other.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var cli = try net.Endpoint.initWithRuntime(rt, .{ .identity = cli_id });
    defer cli.deinit();

    // 1. Export concrete listener PeerAddress, encode portable ticket, decode, dial without enrollment.
    var tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const exported = try srv.address();
    try check(exported.directEndpoints().len == 1, "expected 1 direct endpoint on loopback listener");
    const ticket = try exported.encode(&tbuf);
    const decoded = try net.PeerAddress.decode(ticket);
    try check(decoded.peer_id.eql(srv.peerId()), "decoded PeerId mismatch");

    {
        var c = try cli.connectAddress(decoded, alpn);
        defer c.close();
        var s = try srv.acceptConnectionWithOptions(alpn, io_opts);
        defer s.close();
        var cs = try c.openStream();
        defer cs.close();
        try cs.writeAllWithOptions("6a-contract", io_opts);
        try cs.finishWrite();
        var ss = try s.acceptStreamWithOptions(io_opts);
        defer ss.close();
        var rb: [11]u8 = undefined;
        try readExact(&ss, &rb);
        var eof_b: [1]u8 = undefined;
        try check((try ss.readWithOptions(&eof_b, io_opts)) == 0, "expected EOF after finishWrite");
        try check(std.mem.eql(u8, &rb, "6a-contract"), "payload mismatch");
    }

    // 2. Confirm no persistent enrollment created -> identity-only fails with NoRoute.
    const id_only = net.PeerAddress.fromPeerId(srv.peerId());
    try expectErr(error.NoRoute, cli.connectAddressWithOptions(id_only, alpn, .{ .timeout_ms = 500 }));

    // 3. Wrong-key PeerAddress pointing at `other` -> IdentityMismatch.
    var wrong_key = net.PeerAddress.fromPeerId(srv.peerId());
    try wrong_key.addDirect(other.listenAddress().?, null);
    try expectErr(error.IdentityMismatch, cli.connectAddressWithOptions(wrong_key, alpn, .{ .timeout_ms = 2000 }));

    // 4. All-expired ticket with valid enrollment -> NoRoute (no implicit fallback).
    try cli.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});
    const now_utc_s: u64 = @intCast(@max(@as(i64, 1), @divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s)));
    var expired = net.PeerAddress.fromPeerId(srv.peerId());
    try expired.addDirect(srv.listenAddress().?, if (now_utc_s > 10) now_utc_s - 10 else 0);
    try expectErr(error.NoRoute, cli.connectAddressWithOptions(expired, alpn, .{ .timeout_ms = 500 }));

    // 5. Revoked peer with fresh ticket -> PeerRevoked before dialing.
    try cli.revokePeer(srv.peerId());
    try expectErr(error.PeerRevoked, cli.connectAddressWithOptions(decoded, alpn, .{ .timeout_ms = 500 }));

    // 6. Wildcard listener exports identity-only.
    var wc = try net.Endpoint.initWithRuntime(rt, .{
        .identity = try net.Identity.fromSeed(@splat(0xd4)),
        .listen_address = .{ .ip4 = .unspecified(0) },
    });
    defer wc.deinit();
    try check((try wc.address()).isIdentityOnly(), "wildcard listener must export identity-only");

    try check(cli.budgetSnapshot().active_connections == 0, "PeerAddress contract client leak");
    try check(srv.budgetSnapshot().active_connections == 0, "PeerAddress contract server leak");
    std.debug.print("[ok] Stage 6A PeerAddress ticket, export privacy, no-enroll dial, expiry, and revocation contract\n", .{});
}

pub fn main(init: std.process.Init) !void {
    verifyCompileTimeApiContract();
    std.debug.print("[ok] compile-time public API & error-set contract verified\n", .{});

    var counting = CountingAllocator{ .backing = init.gpa };
    const rt = net.Runtime{
        .allocator = counting.allocator(),
        .io = init.io,
    };

    try checkInitAndLimits(rt);
    try checkProtocolIdentityRevokeAndRace(init.io, rt);
    try checkStreamLifecycleCancelPartialAndLimits(init.io, rt);
    try checkCompileVsRuntimeIceContract(rt);
    try checkPeerAddressContract(init.io, rt);

    try check(counting.live_bytes.load(.acquire) == 0, "borrowed host allocator leaked bytes");
    try check(counting.live_allocs.load(.acquire) == 0, "borrowed host allocator leaked allocations");
    std.debug.print("PASS: Stage 5C external consumer public API & error contract verified (expect_ice={}, host_residual=0/0)\n", .{build_options.expect_ice});
}
