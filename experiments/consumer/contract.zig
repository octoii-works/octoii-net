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
        _ = net.PeerAddress;
        _ = net.DirectEndpoint;
        _ = net.RelayHint;
        _ = net.PeerAddress.AddressError;
        _ = net.PeerAddress.AddError;
        _ = net.PeerAddress.ValidateError;
        _ = net.PeerAddress.EncodeError;
        _ = net.PeerAddress.DecodeError;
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
        _ = net.AsyncConnectOptions;
        _ = net.AsyncConnectAddressOptions;
        _ = net.Endpoint;
        _ = net.Connection;
        _ = net.Stream;
        _ = net.OpId;
        _ = net.HostWaker;
        _ = net.DrainResult;
        _ = net.EventBuffer;
        _ = net.EndpointEvent;
        _ = net.ConnectionWatchEvent;
        _ = net.StreamWatchEvent;
        _ = net.OpResult;
        _ = net.SubmitError;
        _ = net.unstable_diagnostics;
        _ = net.unstable_diagnostics.EngineWakeStats;
        _ = net.unstable_diagnostics.ScheduleSnapshot;
        _ = net.unstable_diagnostics.scheduleSnapshot;
        _ = net.unstable_diagnostics.resetScheduleStats;

        // C2 surface hygiene: forbidden raw OpenSSL, fault-injection, and legacy submodule leaks MUST NOT exist.
        if (@hasDecl(net, "openssl")) @compileError("raw openssl module must not be publicly exported");
        if (@hasDecl(net, "endpoint")) @compileError("internal endpoint submodule must not be publicly exported");
        if (@hasDecl(net, "budget")) @compileError("internal budget submodule must not be publicly exported");
        if (@hasDecl(net, "identity")) @compileError("internal identity submodule must not be publicly exported");
        if (@hasDecl(net, "relay_client")) @compileError("internal relay_client submodule must not be publicly exported");
        if (@hasDecl(net, "peer_address")) @compileError("internal peer_address submodule must not be publicly exported");
        if (@hasDecl(net, "relay_control")) @compileError("internal relay_control submodule must not be publicly exported");
        if (@hasDecl(net, "contact_sync")) @compileError("internal contact_sync submodule must not be publicly exported");
        if (@hasField(net.Config, "cert_spec")) @compileError("test-only cert_spec must not exist on public Config");
        if (@hasField(net.AsyncConnectOptions, "cancel")) @compileError("AsyncConnectOptions must not accept CancelToken pointer");
        if (@hasField(net.AsyncConnectAddressOptions, "cancel")) @compileError("AsyncConnectAddressOptions must not accept CancelToken pointer");
        if (@hasDecl(net.Endpoint, "scheduleSnapshot")) @compileError("scheduleSnapshot must live under unstable_diagnostics");
        if (@hasDecl(net.Endpoint, "resetScheduleStats")) @compileError("resetScheduleStats must live under unstable_diagnostics");
        if (@hasDecl(net.Connection, "negotiateAttempt")) @compileError("internal Connection helper leaked");
        if (@hasDecl(net.Connection, "iceRouteLocked")) @compileError("internal Connection helper leaked");
        if (@hasDecl(net.Connection, "openStreamInternal")) @compileError("internal Connection helper leaked");
        if (@hasDecl(net.Connection, "closeStateOnWriter")) @compileError("internal Connection helper leaked");
        if (@hasDecl(net.Stream, "writeChunkSize")) @compileError("internal Stream helper leaked");
        if (@hasDecl(net.Stream, "effectiveWriteClass")) @compileError("internal Stream helper leaked");
        if (@hasDecl(net.Stream, "classifyStreamWriteState")) @compileError("internal Stream helper leaked");
        if (@hasDecl(net.Stream, "waitWriteCondLocked")) @compileError("internal Stream helper leaked");
        if (@hasDecl(net.Stream, "releaseSslIfReadStoppedAndWriteDoneLocked")) @compileError("internal Stream helper leaked");
        if (@hasDecl(net.Stream, "writeWithDeadline")) @compileError("internal Stream helper leaked");
        if (@hasDecl(net.Stream, "closeStateOnWriter")) @compileError("internal Stream helper leaked");

        // Experimental public exports
        if (@hasDecl(net, "RelayProtocol")) @compileError("RelayProtocol draft selector must be removed in octoii-relay.v1");
        if (@hasField(net.RelayConfig, "protocol")) @compileError("RelayConfig must not expose a draft protocol selector");
        if (!@hasField(net.RelayConfig, "role")) @compileError("RelayConfig must expose role");
        _ = net.RelayStatus;
        _ = net.ManagedContactStatus;
        _ = net.RelayContactFailure;
        _ = net.RelayContactsSyncResult;
        _ = net.AsyncRelayOpOptions;
        _ = net.ReconnectPolicy;
        _ = net.RelayRole;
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
        const submit_conn_fn: *const fn (*net.Endpoint, net.PeerId, []const u8, net.AsyncConnectOptions) net.SubmitError!net.OpId = &net.Endpoint.submitConnect;
        const submit_conn_addr_fn: *const fn (*net.Endpoint, net.PeerAddress, []const u8, net.AsyncConnectAddressOptions) net.SubmitError!net.OpId = &net.Endpoint.submitConnectAddress;
        const submit_write_fn: *const fn (*net.Endpoint, *net.Stream, []const u8) net.SubmitError!net.OpId = &net.Endpoint.submitWrite;
        const submit_watch_conn_fn: *const fn (*net.Endpoint, *net.Connection) net.SubmitError!net.OpId = &net.Endpoint.submitWatchConnection;
        const submit_watch_stream_fn: *const fn (*net.Endpoint, *net.Stream) net.SubmitError!net.OpId = &net.Endpoint.submitWatchStream;
        const cancel_op_fn: *const fn (*net.Endpoint, net.OpId) void = &net.Endpoint.cancelOp;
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
            init_fn,       init_rt_fn,    revoke_fn,      enroll_fn,           update_fn,
            reg_fn,        unreg_fn,      connect_fn,     connect_opt_fn,      accept_fn,
            accept_opt_fn, open_st_fn,    open_st_opt_fn, open_uni_fn,         open_uni_opt_fn,
            acc_st_fn,     acc_st_opt_fn, wr_fn,          wr_opt_fn,           wra_fn,
            wra_opt_fn,    rd_fn,         rd_opt_fn,      fin_fn,              rst_fn,
            stop_fn,       compat_rst_fn, submit_conn_fn, submit_conn_addr_fn, submit_write_fn,
            submit_watch_conn_fn, submit_watch_stream_fn, cancel_op_fn,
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
        for ([_][]const u8{ "EndpointClosed", "ConnectionClosed", "StreamClosed", "WrongDirection", "PeerRevoked", "InvalidAlpn", "ProtocolNotRegistered", "Canceled", "Busy", "CapacityUnavailable", "ResourceExhausted", "OutOfMemory", "ConcurrencyUnavailable" }) |t| {
            assertHasErrorTag(net.SubmitError, t);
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

fn admitAll(_: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
    return .admit;
}

fn denyAll(_: ?*anyopaque, _: net.AdmissionInfo) net.AdmissionDecision {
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
    // Note: this endpoint sets `max_queued_bytes_per_stream = 16 KiB`, so a short per-call timeout
    // can fire while QUIC is still draining 16 KiB chunks into `p_s`'s 512 KiB receive window.
    // Loop until `DeadlineExceeded` coincides with a truly saturated remote window (`queued_bytes == 0`
    // or unchanged across consecutive stalled attempts), so no delayed ACK can unblock the parked writer.
    const payload = try rt.allocator.alloc(u8, 768 * 1024);
    defer rt.allocator.free(payload);
    for (payload, 0..) |*b, i| b.* = @truncate((i *% 31 +% 17) ^ (i >> 7));

    var committed: usize = 0;
    var saturated = false;
    var prev_stalled_q: ?usize = null;
    const fill_deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
    while (committed < payload.len) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= fill_deadline_ns) break;
        if (p_c.writeWithOptions(payload[committed..], .{ .timeout_ms = 200 })) |n| {
            try check(n > 0, "writeWithOptions returned 0 on non-empty slice");
            committed += n;
            prev_stalled_q = null;
        } else |e| {
            try check(e == error.DeadlineExceeded, "expected DeadlineExceeded under backpressure");
            const cur_q = cli.budgetSnapshot().queued_bytes;
            if (cur_q == 0 or (prev_stalled_q != null and prev_stalled_q.? == cur_q)) {
                saturated = true;
                break;
            }
            prev_stalled_q = cur_q;
        }
    }
    if (!saturated or committed == 0 or committed >= payload.len) {
        std.debug.print(
            "FAIL saturation: saturated={} committed={d}/{d} queued={d}\n",
            .{ saturated, committed, payload.len, cli.budgetSnapshot().queued_bytes },
        );
        return error.ContractCheckFailed;
    }

    const BpWriteResult = union(enum) {
        pending,
        written: usize,
        err: anyerror,
    };
    const runBpWriter = struct {
        fn run(
            st: *net.Stream,
            slice: []const u8,
            tok: *net.CancelToken,
            ent: *std.atomic.Value(bool),
            fin: *std.atomic.Value(bool),
            out: *BpWriteResult,
        ) void {
            ent.store(true, .release);
            if (st.writeWithOptions(slice, .{ .timeout_ms = 3000, .cancel = tok })) |n| {
                out.* = .{ .written = n };
            } else |e| {
                out.* = .{ .err = e };
            }
            fin.store(true, .release);
        }
    }.run;

    // 1) Under truly saturated MAX_STREAM_DATA (p_s not reading), a parked writer MUST stay blocked
    //    until canceled (zero bytes committed), empty-slice write/writeAll MUST NOT block behind it,
    //    and a second concurrent writer serialized on `write_in_progress` MUST also cancel cleanly.
    {
        var bp_cancel: net.CancelToken = .{};
        var bp_ent = std.atomic.Value(bool).init(false);
        var bp_fin = std.atomic.Value(bool).init(false);
        var bp_res: BpWriteResult = .pending;

        var bp2_cancel: net.CancelToken = .{};
        var bp2_ent = std.atomic.Value(bool).init(false);
        var bp2_fin = std.atomic.Value(bool).init(false);
        var bp2_res: BpWriteResult = .pending;

        const q_before = cli.budgetSnapshot().queued_bytes;
        var bpg: std.Io.Group = .init;
        defer bpg.cancel(io);
        try bpg.concurrent(io, runBpWriter, .{ &p_c, payload[committed..], &bp_cancel, &bp_ent, &bp_fin, &bp_res });
        while (!bp_ent.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
        try io.sleep(.fromMilliseconds(25), .awake);
        try check(!bp_fin.load(.acquire), "backpressured writer completed early while receive window saturated");

        // Second concurrent writer is deterministically forced-parked behind writer #1 (`write_in_progress`).
        try bpg.concurrent(io, runBpWriter, .{ &p_c, payload[committed..], &bp2_cancel, &bp2_ent, &bp2_fin, &bp2_res });
        while (!bp2_ent.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
        try io.sleep(.fromMilliseconds(10), .awake);
        try check(!bp2_fin.load(.acquire), "second serialized writer completed early");

        // Empty-slice checks MUST bypass `write_in_progress` and return immediately.
        try check((try p_c.writeWithOptions("", .{ .timeout_ms = 100 })) == 0, "empty writeWithOptions blocked behind backpressured writer");
        try p_c.writeAllWithOptions("", .{ .timeout_ms = 100 });
        try expectErr(error.Canceled, p_c.writeWithOptions("", .{ .cancel = &pre_cancel }));

        // Cancel forced-parked writer #2 first, then saturated writer #1.
        bp2_cancel.cancel();
        const w2_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        while (!bp2_fin.load(.acquire)) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= w2_dl) return error.DeadlineExceeded;
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        bp_cancel.cancel();
        try bpg.await(io);

        const q_after = cli.budgetSnapshot().queued_bytes;
        switch (bp2_res) {
            .err => |e| if (e != error.Canceled) {
                std.debug.print("FAIL bp2: expected Canceled, got err={s} (committed={d} q={d}->{d})\n", .{ @errorName(e), committed, q_before, q_after });
                return error.ContractCheckFailed;
            },
            .written => |n| {
                std.debug.print("FAIL bp2: serialized writer committed n={d} while writer #1 held stream (committed={d} q={d}->{d})\n", .{ n, committed, q_before, q_after });
                return error.ContractCheckFailed;
            },
            .pending => return error.ContractCheckFailed,
        }
        switch (bp_res) {
            .err => |e| if (e != error.Canceled) {
                std.debug.print("FAIL bp1: expected Canceled, got err={s} (committed={d} q={d}->{d})\n", .{ @errorName(e), committed, q_before, q_after });
                return error.ContractCheckFailed;
            },
            .written => |n| {
                std.debug.print("FAIL bp1: saturated writer unexpectedly committed n={d} with peer idle (committed={d} q={d}->{d})\n", .{ n, committed, q_before, q_after });
                return error.ContractCheckFailed;
            },
            .pending => return error.ContractCheckFailed,
        }
    }

    // 2) Exercise real partial-write progress racing with peer window opening + cancel:
    //    `p_s` reads a verified 32 KiB prefix while a writer is parked; whether the writer commits
    //    `n > 0` before cancel or exits `Canceled` with 0 committed, advancing `committed += n`
    //    MUST deliver the exact 768 KiB stream with zero duplicated or missing bytes.
    const prefix_read_len: usize = 32 * 1024;
    {
        var race_cancel: net.CancelToken = .{};
        var race_ent = std.atomic.Value(bool).init(false);
        var race_fin = std.atomic.Value(bool).init(false);
        var race_res: BpWriteResult = .pending;
        var rg: std.Io.Group = .init;
        defer rg.cancel(io);
        try rg.concurrent(io, runBpWriter, .{ &p_c, payload[committed..], &race_cancel, &race_ent, &race_fin, &race_res });
        while (!race_ent.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);

        // Peer reads exact 32 KiB prefix (may advance MAX_STREAM_DATA and allow a partial write).
        var pre_pos: usize = 0;
        var pre_tmp: [4096]u8 = undefined;
        while (pre_pos < prefix_read_len) {
            const want = @min(pre_tmp.len, prefix_read_len - pre_pos);
            const n = try p_s.readWithOptions(pre_tmp[0..want], io_opts);
            try check(n > 0, "unexpected EOF during 32KiB prefix read");
            try check(std.mem.eql(u8, pre_tmp[0..n], payload[pre_pos .. pre_pos + n]), "32KiB prefix mismatch");
            pre_pos += n;
        }
        race_cancel.cancel();
        try rg.await(io);
        switch (race_res) {
            .written => |n| {
                try check(n > 0 and committed + n <= payload.len, "invalid partial write count during window update");
                committed += n;
            },
            .err => |e| if (e != error.Canceled) {
                std.debug.print("FAIL race writer: unexpected err={s} committed={d}\n", .{ @errorName(e), committed });
                return error.ContractCheckFailed;
            },
            .pending => return error.ContractCheckFailed,
        }
    }

    // Now concurrently drain remaining `payload[prefix_read_len..]` on p_s while resuming EXACT
    // remaining bytes `payload[committed..]` (proving zero bytes were committed on canceled calls,
    // exact accounting on any partial write, zero replay, and zero missing bytes!).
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
    }.run, .{ &p_s, payload[prefix_read_len..], &rx_err });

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
    if (acc_err) |err| {
        if (err != error.EndpointClosed) {
            std.debug.print("shutdown accept returned {s}, expected EndpointClosed\n", .{@errorName(err)});
            return err;
        }
    } else return error.UnexpectedConnectionDuringShutdown;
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

/// D1 contract regression: transport handshake completion (`connect*` / `.connected`)
/// does NOT imply application service admission! An unapproved or server-revoked peer
/// may observe either a dial-time error (`AdmissionDenied` / `ConnectionLost`) OR
/// `.connected` followed by first RPC failure (`ConnectionLost` / `StreamReset` /
/// `ConnectionClosed`), while the server delivers ZERO accepted connections. Only a
/// verified application-layer response establishes service readiness.
fn checkAdmissionReadinessContract(io: std.Io, rt: net.Runtime) !void {
    const alpn = "contract.readiness/v1";

    const Gate = struct {
        allowed: net.PeerId,
        fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id; const proto = info.alpn;
            const self: *const @This() = @ptrCast(@alignCast(ctx.?));
            if (!std.mem.eql(u8, proto, alpn)) return .deny;
            return if (peer.eql(self.allowed)) .admit else .deny;
        }
    };

    const id_srv = try net.Identity.fromSeed(@splat(0xe1));
    const id_ok = try net.Identity.fromSeed(@splat(0xe2));
    const id_unapproved = try net.Identity.fromSeed(@splat(0xe3));

    var srv = try net.Endpoint.initWithRuntime(rt, .{
        .identity = id_srv,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();

    var gate = Gate{ .allowed = id_ok.peerId() };
    try srv.registerProtocol(alpn, .{
        .admission_fn = Gate.admit,
        .admission_ctx = &gate,
    });
    const srv_addr = try srv.address();

    var unapproved = try net.Endpoint.initWithRuntime(rt, .{ .identity = id_unapproved });
    defer unapproved.deinit();
    var ok_cli = try net.Endpoint.initWithRuntime(rt, .{ .identity = id_ok });
    defer ok_cli.deinit();

    const assertNoServiceReplySync = struct {
        fn run(cli: *net.Endpoint, addr: net.PeerAddress) !void {
            if (cli.connectAddressWithOptions(addr, alpn, .{ .timeout_ms = 2000 })) |conn_in| {
                var conn = conn_in;
                defer conn.close();
                // Transport handshake may complete before server admission denies & closes:
                // first RPC MUST fail with a transport error and NEVER return a verified reply.
                var st = conn.openStream() catch |e| {
                    try check(e == error.ConnectionLost or e == error.ConnectionClosed, "expected transport error on unapproved openStream");
                    return;
                };
                defer st.close();
                st.writeAllWithOptions("ping", .{ .timeout_ms = 1000 }) catch |e| {
                    try check(e == error.ConnectionLost or e == error.ConnectionClosed or e == error.StreamReset or e == error.StreamClosed, "expected transport error on unapproved write");
                    return;
                };
                var buf: [16]u8 = undefined;
                if (st.readWithOptions(&buf, .{ .timeout_ms = 1500 })) |_| {
                    return error.UnapprovedPeerReceivedReply;
                } else |e| {
                    try check(e == error.ConnectionLost or e == error.ConnectionClosed or e == error.StreamReset or e == error.StreamClosed, "expected transport error on unapproved RPC read");
                }
            } else |e| {
                try check(e == error.AdmissionDenied or e == error.ConnectionLost, "expected AdmissionDenied or ConnectionLost on unapproved connect");
            }
        }
    }.run;

    const assertNoServiceReplyAsync = struct {
        fn awaitSingle(my_io: std.Io, ep: *net.Endpoint, target: net.OpId) !net.OpResult {
            var evs: [8]net.EndpointEvent = undefined;
            const dl = std.Io.Clock.awake.now(my_io).nanoseconds + 3 * std.time.ns_per_s;
            while (true) {
                const dr = ep.drainEvents(&evs);
                for (evs[0..dr.count]) |ev| {
                    if (ev.op_completed.op_id.eql(target)) return ev.op_completed.result;
                }
                if (std.Io.Clock.awake.now(my_io).nanoseconds >= dl) return error.DeadlineExceeded;
                try my_io.sleep(.fromMilliseconds(2), .awake);
            }
        }
        fn submitWait(my_io: std.Io, comptime f: anytype, args: anytype) !net.OpId {
            const dl = std.Io.Clock.awake.now(my_io).nanoseconds + 2 * std.time.ns_per_s;
            while (true) {
                return @call(.auto, f, args) catch |e| switch (e) {
                    error.Busy => {
                        if (std.Io.Clock.awake.now(my_io).nanoseconds >= dl) return error.DeadlineExceeded;
                        try my_io.sleep(.fromMilliseconds(1), .awake);
                        continue;
                    },
                    else => return e,
                };
            }
        }
        fn run(my_io: std.Io, cli: *net.Endpoint, addr: net.PeerAddress) !void {
            const op_c = try submitWait(my_io, net.Endpoint.submitConnectAddress, .{ cli, addr, alpn, net.AsyncConnectAddressOptions{ .timeout_ms = 2000 } });
            switch (try awaitSingle(my_io, cli, op_c)) {
                .connected => |conn_in| {
                    var conn = conn_in;
                    defer conn.close();
                    const op_s = try submitWait(my_io, net.Endpoint.submitOpenStream, .{ cli, &conn, net.StreamOptions{} });
                    var st = switch (try awaitSingle(my_io, cli, op_s)) {
                        .stream_opened => |s| s,
                        .err => |e| {
                            try check(e == error.ConnectionLost or e == error.ConnectionClosed, "expected transport error on async unapproved openStream");
                            return;
                        },
                        else => return error.UnexpectedResult,
                    };
                    defer st.close();
                    const op_w = try submitWait(my_io, net.Endpoint.submitWrite, .{ cli, &st, "ping" });
                    switch (try awaitSingle(my_io, cli, op_w)) {
                        .stream_written => {},
                        .err => |e| {
                            try check(e == error.ConnectionLost or e == error.ConnectionClosed or e == error.StreamReset or e == error.StreamClosed, "expected transport error on async unapproved write");
                            return;
                        },
                        else => return error.UnexpectedResult,
                    }
                    const op_r = try submitWait(my_io, net.Endpoint.submitRead, .{ cli, &st, @as(usize, 16) });
                    switch (try awaitSingle(my_io, cli, op_r)) {
                        .stream_read => |rd| {
                            cli.releaseEventBuffer(rd.buf);
                            return error.UnapprovedPeerReceivedReply;
                        },
                        .err => |e| {
                            try check(e == error.ConnectionLost or e == error.ConnectionClosed or e == error.StreamReset or e == error.StreamClosed, "expected transport error on async unapproved read");
                        },
                        else => return error.UnexpectedResult,
                    }
                },
                .err => |e| {
                    try check(e == error.AdmissionDenied or e == error.ConnectionLost, "expected AdmissionDenied or ConnectionLost on async unapproved connect");
                },
                else => return error.UnexpectedResult,
            }
        }
    }.run;

    // 1. Unapproved peer (sync & async) -> NEVER gets service reply, server delivers 0 accepts!
    try assertNoServiceReplySync(&unapproved, srv_addr);
    try assertNoServiceReplyAsync(io, &unapproved, srv_addr);
    try expectErr(error.DeadlineExceeded, srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 60 }));

    // Keep the connection alive until the client verifies PONG and the response FIN.
    // Closing immediately after finishWrite can discard a response still in flight.
    {
        var c = try ok_cli.connectAddressWithOptions(srv_addr, alpn, .{ .timeout_ms = 2000 });
        defer c.close();
        var peer = try srv.acceptConnectionWithOptions(alpn, io_opts);
        defer peer.close();
        var s = try c.openStream();
        defer s.close();
        try s.writeAllWithOptions("PING", io_opts);
        var handler = try peer.acceptStreamWithOptions(io_opts);
        defer handler.close();
        var buf: [4]u8 = undefined;
        try readExact(&handler, &buf);
        try check(std.mem.eql(u8, &buf, "PING"), "expected PING from approved peer");
        try handler.writeAllWithOptions("PONG", io_opts);
        try handler.finishWrite();
        try readExact(&s, &buf);
        try check(std.mem.eql(u8, &buf, "PONG"), "approved peer expected PONG");
        try check(try s.readWithOptions(&buf, io_opts) == 0, "missing response FIN");
        try s.finishWrite();
        try check(try handler.readWithOptions(&buf, io_opts) == 0, "missing request FIN");
    }

    // 3. Server-revoked peer (sync & async) -> NEVER gets service reply, server delivers 0 accepts!
    try srv.revokePeer(id_ok.peerId());
    try assertNoServiceReplySync(&ok_cli, srv_addr);
    try assertNoServiceReplyAsync(io, &ok_cli, srv_addr);
    try expectErr(error.DeadlineExceeded, srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 60 }));

    std.debug.print("[ok] D1 transport-connected != service-admitted readiness contract (sync + async, unapproved + revoked)\n", .{});
}

// ---------------------------------------------------------------------------
// 7. S2.1 endpoint progress under saturation, CapacityUnavailable wakes, and Watch
// ---------------------------------------------------------------------------
fn checkS21SaturationAndWatchContract(io: std.Io, rt: net.Runtime) !void {
    const alpn = "contract-s21/v1";

    const WakeCounter = struct {
        fires: std.atomic.Value(u32) = .init(0),
        fn wakeFn(raw: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            _ = self.fires.fetchAdd(1, .acq_rel);
        }
    };
    const Helper = struct {
        fn awaitOp(my_io: std.Io, ep: *net.Endpoint, target: net.OpId) !net.OpResult {
            var evs: [32]net.EndpointEvent = undefined;
            const dl = std.Io.Clock.awake.now(my_io).nanoseconds + 3 * std.time.ns_per_s;
            while (true) {
                const dr = ep.drainEvents(&evs);
                for (evs[0..dr.count]) |ev| {
                    if (ev.op_completed.op_id.eql(target)) return ev.op_completed.result;
                }
                if (dr.count == 0) {
                    if (std.Io.Clock.awake.now(my_io).nanoseconds >= dl) return error.DeadlineExceeded;
                    try my_io.sleep(.fromMilliseconds(2), .awake);
                }
            }
        }
        fn retryBusy(my_io: std.Io, comptime f: anytype, args: anytype) !net.OpId {
            const dl = std.Io.Clock.awake.now(my_io).nanoseconds + 3 * std.time.ns_per_s;
            while (true) {
                return @call(.auto, f, args) catch |e| switch (e) {
                    error.Busy => {
                        if (std.Io.Clock.awake.now(my_io).nanoseconds >= dl) return error.DeadlineExceeded;
                        try my_io.sleep(.fromMilliseconds(1), .awake);
                        continue;
                    },
                    else => return e,
                };
            }
        }
    };

    var srv_waker = WakeCounter{};
    var srv = try net.Endpoint.initWithRuntime(rt, .{
        .identity = try net.Identity.fromSeed(@splat(0xD1)),
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{
            .max_tracked_memory = 1 * 1024 * 1024,
            .max_connections = 8,
            .max_connections_per_peer = 8,
            .max_streams_per_connection = 64,
            .max_total_streams = 128,
            .max_queued_bytes = 512 * 1024,
            .max_queued_bytes_per_stream = 64 * 1024,
            .max_workers = 8,
        },
    });
    defer srv.deinit();
    defer srv.shutdown();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });
    try srv.setHostWaker(.{ .ctx = &srv_waker, .wake_fn = WakeCounter.wakeFn });
    defer srv.setHostWaker(null) catch {};

    var cli_a = try net.Endpoint.initWithRuntime(rt, .{
        .identity = try net.Identity.fromSeed(@splat(0xD2)),
        .limits = .{ .max_streams_per_connection = 64, .max_total_streams = 128 },
    });
    defer cli_a.deinit();
    defer cli_a.shutdown();
    try cli_a.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var cli_b = try net.Endpoint.initWithRuntime(rt, .{
        .identity = try net.Identity.fromSeed(@splat(0xD3)),
        .limits = .{ .max_streams_per_connection = 64, .max_total_streams = 128 },
    });
    defer cli_b.deinit();
    defer cli_b.shutdown();
    try cli_b.enrollPeer(srv.peerId(), &.{.{ .address = srv.listenAddress().? }});

    var c_a = try cli_a.connect(srv.peerId(), alpn);
    defer c_a.close();
    var s_a = try srv.acceptConnectionWithOptions(alpn, io_opts);
    defer s_a.close();

    var c_b = try cli_b.connect(srv.peerId(), alpn);
    defer c_b.close();
    var s_b = try srv.acceptConnectionWithOptions(alpn, io_opts);
    defer s_b.close();

    // 7a. Saturate ordinary BufferPool on Conn A (`.bulk`) using only public APIs until
    //     Conn A observes `error.CapacityUnavailable`; verify Conn B still accepts a stream,
    //     reads a fragmented first frame, classifies `.control` non-blockingly, replies, and closes.
    var bulk_c: [32]net.Stream = undefined;
    var bulk_s: [32]net.Stream = undefined;
    var held_bufs: [32]net.EventBuffer = undefined;
    var n_bulk: usize = 0;
    var n_held: usize = 0;
    defer for (0..n_held) |i| srv.releaseEventBuffer(held_bufs[i]);
    defer for (0..n_bulk) |i| {
        bulk_c[i].close();
        bulk_s[i].close();
    };

    var saw_pool_cap_unavail = false;
    while (n_bulk < bulk_c.len) {
        bulk_c[n_bulk] = try c_a.openStreamWithOptions(.{ .class = .bulk });
        try bulk_c[n_bulk].writeAllWithOptions("BULK-HOLD", io_opts);
        bulk_s[n_bulk] = try s_a.acceptStreamWithOptions(io_opts);
        bulk_s[n_bulk].setClass(.bulk);
        n_bulk += 1;

        const r_op = try Helper.retryBusy(io, net.Endpoint.submitRead, .{ &srv, &bulk_s[n_bulk - 1], @as(usize, 64) });
        const r_res = try Helper.awaitOp(io, &srv, r_op);
        held_bufs[n_held] = r_res.stream_read.buf;
        n_held += 1;

        const probe_w = Helper.retryBusy(io, net.Endpoint.submitWrite, .{ &srv, &bulk_s[0], "probe" }) catch |e| switch (e) {
            error.CapacityUnavailable => {
                saw_pool_cap_unavail = true;
                break;
            },
            else => return e,
        };
        _ = try Helper.awaitOp(io, &srv, probe_w);
    }
    try check(saw_pool_cap_unavail, "expected CapacityUnavailable when ordinary BufferPool saturates");

    // Conn B progresses BEFORE draining Conn A!
    var b_c = try c_b.openStreamWithOptions(.{ .class = .control });
    defer b_c.close();
    try b_c.writeAllWithOptions("P", io_opts);
    const acc_b = try Helper.retryBusy(io, net.Endpoint.submitAcceptStream, .{ &srv, &s_b });
    var b_s = (try Helper.awaitOp(io, &srv, acc_b)).stream_accepted;
    const f1_op = try Helper.retryBusy(io, net.Endpoint.submitRead, .{ &srv, &b_s, @as(usize, 64) });
    const f1 = (try Helper.awaitOp(io, &srv, f1_op)).stream_read;
    try check(std.mem.eql(u8, f1.buf.slice(), "P"), "expected 1st fragment P under pool saturation");
    srv.releaseEventBuffer(f1.buf);

    try b_c.writeAllWithOptions("ING", io_opts);
    const f2_op = try Helper.retryBusy(io, net.Endpoint.submitRead, .{ &srv, &b_s, @as(usize, 64) });
    const f2 = (try Helper.awaitOp(io, &srv, f2_op)).stream_read;
    try check(std.mem.eql(u8, f2.buf.slice(), "ING"), "expected 2nd fragment ING within 4 KiB initial-read prefix");
    srv.releaseEventBuffer(f2.buf);

    b_s.setClass(.control);
    const rep_b = try Helper.retryBusy(io, net.Endpoint.submitWrite, .{ &srv, &b_s, "PONG" });
    try check((try Helper.awaitOp(io, &srv, rep_b)).stream_written == 4, "expected short control reply write");
    var b_rx: [4]u8 = undefined;
    try readExact(&b_c, &b_rx);
    try check(std.mem.eql(u8, &b_rx, "PONG"), "expected PONG on Conn B under pool saturation");
    const cls_b = try Helper.retryBusy(io, net.Endpoint.submitCloseStream, .{ &srv, &b_s });
    try check(b_s.state == null, "submitCloseStream transfers ownership on Ok");
    _ = try Helper.awaitOp(io, &srv, cls_b);

    // Zero-traffic capacity-return wake: re-arm CapacityUnavailable, release 1 held EventBuffer -> HostWaker fires!
    try expectErr(error.CapacityUnavailable, Helper.retryBusy(io, net.Endpoint.submitWrite, .{ &srv, &bulk_s[0], "after-rel" }));
    _ = srv.rearmHostWaker();
    const wakes_before = srv_waker.fires.load(.acquire);
    n_held -= 1;
    srv.releaseEventBuffer(held_bufs[n_held]);
    const dl_w = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (srv_waker.fires.load(.acquire) == wakes_before) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl_w) return error.DeadlineExceeded;
        try io.sleep(.fromMilliseconds(2), .awake);
    }
    const ok_after = try Helper.retryBusy(io, net.Endpoint.submitWrite, .{ &srv, &bulk_s[0], "after-rel" });
    try check((try Helper.awaitOp(io, &srv, ok_after)).stream_written == 9, "retry write must succeed after capacity wake");

    // Release remaining held buffers before Watch checks.
    while (n_held > 0) {
        n_held -= 1;
        srv.releaseEventBuffer(held_bufs[n_held]);
    }

    // 7b. Simultaneous ordinary + acceptConnection saturation -> existing connection acceptStream still progresses!
    var ord_fillers: [300]net.OpId = undefined;
    var n_ord: usize = 0;
    while (n_ord < ord_fillers.len) {
        ord_fillers[n_ord] = Helper.retryBusy(io, net.Endpoint.submitRead, .{ &srv, &bulk_s[0], @as(usize, 64) }) catch |e| switch (e) {
            error.CapacityUnavailable => break,
            else => return e,
        };
        n_ord += 1;
    }
    try check(n_ord > 0, "expected ordinary slot saturation");

    var ac_fillers: [64]net.OpId = undefined;
    var n_ac: usize = 0;
    while (n_ac < ac_fillers.len) {
        ac_fillers[n_ac] = Helper.retryBusy(io, net.Endpoint.submitAcceptConnection, .{ &srv, alpn }) catch |e| switch (e) {
            error.CapacityUnavailable => break,
            else => return e,
        };
        n_ac += 1;
    }
    try check(n_ac > 0, "expected acceptConnection lane saturation");

    var b2_c = try c_b.openStreamWithOptions(.{ .class = .control });
    defer b2_c.close();
    try b2_c.writeAllWithOptions("ST-OK", io_opts);
    const acc_b2 = try Helper.retryBusy(io, net.Endpoint.submitAcceptStream, .{ &srv, &s_b });
    var b2_s = (try Helper.awaitOp(io, &srv, acc_b2)).stream_accepted;
    const rd_b2 = try Helper.retryBusy(io, net.Endpoint.submitRead, .{ &srv, &b2_s, @as(usize, 64) });
    const rd_b2_res = (try Helper.awaitOp(io, &srv, rd_b2)).stream_read;
    try check(std.mem.eql(u8, rd_b2_res.buf.slice(), "ST-OK"), "existing conn acceptStream + initial read must progress when ordinary + acceptConnection are full");
    srv.releaseEventBuffer(rd_b2_res.buf);
    const cls_b2 = try Helper.retryBusy(io, net.Endpoint.submitCloseStream, .{ &srv, &b2_s });
    _ = try Helper.awaitOp(io, &srv, cls_b2);

    for (ord_fillers[0..n_ord]) |id| srv.cancelOp(id);
    for (ac_fillers[0..n_ac]) |id| srv.cancelOp(id);
    var drained_all: usize = 0;
    var drain_buf: [32]net.EndpointEvent = undefined;
    const dl_dr = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    while (drained_all < n_ord + n_ac) {
        const dr = srv.drainEvents(&drain_buf);
        drained_all += dr.count;
        if (dr.count == 0) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl_dr) return error.DeadlineExceeded;
            try io.sleep(.fromMilliseconds(2), .awake);
        }
    }

    // 7c. Non-consuming one-shot Watch: RESET_STREAM, STOP_SENDING, FIN+data, empty FIN, cancel, remote close.
    {
        // RESET_STREAM
        var wc_r = try c_b.openStream();
        defer wc_r.close();
        try wc_r.writeAllWithOptions("1", io_opts);
        var ws_r = try s_b.acceptStreamWithOptions(io_opts);
        defer ws_r.close();
        var one: [1]u8 = undefined;
        try readExact(&ws_r, &one);
        const w_rst = try Helper.retryBusy(io, net.Endpoint.submitWatchStream, .{ &srv, &ws_r });
        try wc_r.resetWrite(9);
        try check((try Helper.awaitOp(io, &srv, w_rst)).stream_watch == .read_reset_remote, "expected read_reset_remote");

        // Unidirectional STOP_SENDING
        var ws_u = try s_b.openUniStream();
        defer ws_u.close();
        try ws_u.writeAllWithOptions("2", io_opts);
        var wc_u = try c_b.acceptStreamWithOptions(io_opts);
        defer wc_u.close();
        try readExact(&wc_u, &one);
        const w_stp = try Helper.retryBusy(io, net.Endpoint.submitWatchStream, .{ &srv, &ws_u });
        try wc_u.stopRead(3);
        try check((try Helper.awaitOp(io, &srv, w_stp)).stream_watch == .write_stopped_remote, "expected write_stopped_remote");

        // Empty FIN -> non-consuming `.read_finished` and subsequent submitRead still sees EOF
        var wc_f = try c_b.openStream();
        defer wc_f.close();
        try wc_f.writeAllWithOptions("3", io_opts);
        var ws_f = try s_b.acceptStreamWithOptions(io_opts);
        defer ws_f.close();
        try readExact(&ws_f, &one);
        const w_fin = try Helper.retryBusy(io, net.Endpoint.submitWatchStream, .{ &srv, &ws_f });
        try wc_f.finishWrite();
        try check((try Helper.awaitOp(io, &srv, w_fin)).stream_watch == .read_finished, "expected read_finished on empty FIN");
        const rd_eof = try Helper.retryBusy(io, net.Endpoint.submitRead, .{ &srv, &ws_f, @as(usize, 16) });
        try check((try Helper.awaitOp(io, &srv, rd_eof)).stream_read.eof, "watch must not steal EOF");

        // Connection watch cancel + remote close
        const w_can = try Helper.retryBusy(io, net.Endpoint.submitWatchConnection, .{ &srv, &s_b });
        srv.cancelOp(w_can);
        try check((try Helper.awaitOp(io, &srv, w_can)).err == error.Canceled, "expected Canceled on cancelOp(watch)");

        const w_cls = try Helper.retryBusy(io, net.Endpoint.submitWatchConnection, .{ &srv, &s_b });
        c_b.close();
        try check((try Helper.awaitOp(io, &srv, w_cls)).connection_watch == .connection_lost, "expected connection_lost on remote close");
        try check(s_b.isClosed(), "atomic isClosed must reflect remote close");
    }

    std.debug.print("[ok] S2.1 saturation progress, CapacityUnavailable capacity wakes, accept isolation, and non-consuming Watch verified\n", .{});
}

fn checkF1ManagedRelayLocalContract(io: std.Io, rt: net.Runtime) !void {
    const host_id = try net.Identity.fromSeed(@splat(0xe1));
    const peer_a = (try net.Identity.fromSeed(@splat(0xe2))).peerId();

    var ep = try net.Endpoint.initWithRuntime(rt, .{
        .identity = host_id,
        .path_policy = .{ .allow_direct = false, .allow_relay = true },
    });
    defer {
        ep.shutdown();
        ep.deinit();
    }

    // 1. Sync & async `syncRelayContacts` reject revision 0 immediately with InvalidRevision.
    try expectErr(error.InvalidRevision, ep.syncRelayContacts(0, &.{peer_a}, .{}));
    try expectErr(error.InvalidRevision, ep.submitSyncRelayContacts(0, &.{peer_a}, .{}));

    // 2. Calling sync `syncRelayContacts` before attachRelayHost fails cleanly with RelayNotAttached.
    try expectErr(error.RelayNotAttached, ep.syncRelayContacts(1, &.{peer_a}, .{ .timeout_ms = 500 }));

    // 3. Self-target on `attachRelayDialer` fails closed with InvalidRoute.
    const loopback_ip = std.Io.net.IpAddress{ .ip4 = .loopback(1) };
    try expectErr(error.InvalidRoute, ep.attachRelayDialer(
        .{ .address = loopback_ip, .server_name = "localhost" },
        host_id.peerId(),
    ));

    // 4. Local revocation fences `attachRelayDialer` BEFORE opening any socket.
    try ep.revokePeer(peer_a);
    try expectErr(error.PeerRevoked, ep.attachRelayDialer(
        .{ .address = loopback_ip, .server_name = "localhost" },
        peer_a,
    ));

    // 5. `allow_relay = false` policy denies both `attachRelayHost` and `attachRelayDialer`.
    var direct_only = try net.Endpoint.initWithRuntime(rt, .{
        .identity = host_id,
        .path_policy = .{ .allow_direct = true, .allow_relay = false },
    });
    defer {
        direct_only.shutdown();
        direct_only.deinit();
    }
    try expectErr(error.PathPolicyDenied, direct_only.attachRelayHost(
        .{ .address = loopback_ip, .server_name = "localhost" },
    ));
    try expectErr(error.PathPolicyDenied, direct_only.attachRelayDialer(
        .{ .address = loopback_ip, .server_name = "localhost" },
        peer_a,
    ));

    // 6. Async `submitSyncRelayContacts` on unattached endpoint settles cleanly on Reactor with RelayNotAttached.
    const op = try ep.submitSyncRelayContacts(1, &.{}, .{ .timeout_ms = 500 });
    var evs: [8]net.EndpointEvent = undefined;
    var settled = false;
    const dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (!settled and std.Io.Clock.awake.now(io).nanoseconds < dl) {
        const dr = ep.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| {
            const done = ev.op_completed;
            if (done.op_id.eql(op)) {
                try check(done.result == .err and done.result.err == error.RelayNotAttached, "expected RelayNotAttached");
                settled = true;
            }
        }
        if (!settled) try io.sleep(.fromMilliseconds(2), .awake);
    }
    try check(settled, "submitSyncRelayContacts did not settle");

    std.debug.print("[ok] F1 managed Relay public API surface, hygiene, and local fail-closed contracts verified\n", .{});
}

fn checkF2InviteLocalContract(io: std.Io, rt: net.Runtime) !void {
    // Compile-time surface check for F2 public types, methods, and OpResult variants.
    comptime {
        _ = net.ConnectionOrigin;
        _ = net.AllowedOrigin;
        _ = net.AdmissionInfo;
        _ = net.Connection.origin;
        _ = net.RelayInviteOptions;
        _ = net.RelayInviteOpened;
        _ = net.Endpoint.openRelayInvite;
        _ = net.Endpoint.closeRelayInvite;
        _ = net.Endpoint.attachRelayDialerInvite;
        _ = net.Endpoint.submitOpenRelayInvite;
        _ = net.Endpoint.submitCloseRelayInvite;
        _ = net.Endpoint.submitAttachRelayDialerInvite;
        if (!@hasField(net.OpResult, "relay_invite_opened") or !@hasField(net.OpResult, "relay_invite_closed")) {
            @compileError("OpResult missing F2 invite variants");
        }
    }

    const host_id = try net.Identity.fromSeed(@splat(0xf1));
    const peer_a = (try net.Identity.fromSeed(@splat(0xf2))).peerId();
    const loopback_ip = std.Io.net.IpAddress{ .ip4 = .loopback(1) };
    const secret: [32]u8 = @splat(0x42);

    var ep = try net.Endpoint.initWithRuntime(rt, .{
        .identity = host_id,
        .path_policy = .{ .allow_direct = false, .allow_relay = true },
    });
    defer {
        ep.shutdown();
        ep.deinit();
    }

    // 1. Single-use invite dialer strictly forbids auto-reconnect and zero secrets.
    try expectErr(error.InvalidConfig, ep.attachRelayDialerInvite(
        .{ .address = loopback_ip, .server_name = "localhost", .reconnect = .{} },
        peer_a,
        secret,
    ));
    try expectErr(error.InvalidConfig, ep.submitAttachRelayDialerInvite(
        .{ .address = loopback_ip, .server_name = "localhost", .reconnect = .{} },
        peer_a,
        secret,
    ));
    try expectErr(error.InvalidConfig, ep.attachRelayDialerInvite(
        .{ .address = loopback_ip, .server_name = "localhost" },
        peer_a,
        @splat(0),
    ));

    // 2. Host invite open/close local fail-closed validation.
    try expectErr(error.ProtocolNotRegistered, ep.submitOpenRelayInvite(.{ .alpn = "contract.pair/1" }));
    try ep.registerProtocol("contract.dir_only/1", .{ .admission_fn = admitAll, .allowed_origin = .direct_only });
    try expectErr(error.InvalidConfig, ep.submitOpenRelayInvite(.{ .alpn = "contract.dir_only/1" }));
    try ep.registerProtocol("contract.pair/1", .{ .admission_fn = admitAll, .allowed_origin = .relay_invite_only });
    try expectErr(error.InvalidInviteTtl, ep.openRelayInvite(.{ .alpn = "contract.pair/1", .ttl_ms = 10 }));
    try expectErr(error.PeerNotRevoked, ep.submitOpenRelayInvite(.{ .alpn = "contract.pair/1", .target_peer = peer_a }));
    try expectErr(error.InvalidInviteId, ep.closeRelayInvite(0, .{}));
    try expectErr(error.RelayNotAttached, ep.openRelayInvite(.{ .alpn = "contract.pair/1" }));

    // 3. Async submitOpenRelayInvite & submitCloseRelayInvite settle cleanly on unattached endpoint.
    const op_open = try ep.submitOpenRelayInvite(.{ .alpn = "contract.pair/1", .timeout_ms = 500 });
    const op_close = try ep.submitCloseRelayInvite(1, .{ .timeout_ms = 500 });
    var evs: [8]net.EndpointEvent = undefined;
    var got_open = false;
    var got_close = false;
    const dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (!(got_open and got_close) and std.Io.Clock.awake.now(io).nanoseconds < dl) {
        const dr = ep.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| {
            const done = ev.op_completed;
            if (done.op_id.eql(op_open)) {
                try check(done.result == .err and done.result.err == error.RelayNotAttached, "expected open RelayNotAttached");
                got_open = true;
            } else if (done.op_id.eql(op_close)) {
                try check(done.result == .err and done.result.err == error.RelayNotAttached, "expected close RelayNotAttached");
                got_close = true;
            }
        }
        if (!(got_open and got_close)) try io.sleep(.fromMilliseconds(2), .awake);
    }
    try check(got_open and got_close, "F2 async invite ops did not settle");

    // 4. `allow_relay = false` denies `attachRelayDialerInvite`.
    var direct_only = try net.Endpoint.initWithRuntime(rt, .{
        .identity = host_id,
        .path_policy = .{ .allow_direct = true, .allow_relay = false },
    });
    defer {
        direct_only.shutdown();
        direct_only.deinit();
    }
    try expectErr(error.PathPolicyDenied, direct_only.attachRelayDialerInvite(
        .{ .address = loopback_ip, .server_name = "localhost" },
        peer_a,
        secret,
    ));

    // 5. 0.6.0 same-port Direct pairing & targeted repair window public API surface and fail-closed contracts.
    var dir_host = try net.Endpoint.initWithRuntime(rt, .{
        .identity = host_id,
        .listen_address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0),
    });
    defer {
        dir_host.shutdown();
        dir_host.deinit();
    }
    try dir_host.registerProtocol("contract.pair.dir/1", .{
        .admission_fn = admitAll,
        .allowed_origin = .direct_window_only,
    });
    try expectErr(error.InvalidInviteTtl, dir_host.openDirectPairingWindow(.{ .alpn = "contract.pair.dir/1", .ttl_ms = 10 }));
    try expectErr(error.PeerNotRevoked, dir_host.openDirectPairingWindow(.{ .alpn = "contract.pair.dir/1", .target_peer = peer_a }));
    try expectErr(error.InvalidInviteId, dir_host.closeDirectPairingWindow(0));

    // Relay-only endpoint (`allow_direct = false`) denies Direct pairing windows with zero UDP sockets.
    var ro_ep = try net.Endpoint.initWithRuntime(rt, .{
        .identity = host_id,
        .path_policy = .{ .allow_direct = false, .allow_relay = true },
    });
    defer {
        ro_ep.shutdown();
        ro_ep.deinit();
    }
    try ro_ep.registerProtocol("contract.pair.dir/1", .{
        .admission_fn = admitAll,
        .allowed_origin = .direct_window_only,
    });
    try expectErr(error.PathPolicyDenied, ro_ep.openDirectPairingWindow(.{ .alpn = "contract.pair.dir/1" }));
    try expectErr(error.PathPolicyDenied, ro_ep.submitOpenDirectPairingWindow(.{ .alpn = "contract.pair.dir/1" }));

    // Async submitOpenDirectPairingWindow + submitCloseDirectPairingWindow round-trip on local UDP host.
    const dw_open_op = try dir_host.submitOpenDirectPairingWindow(.{ .alpn = "contract.pair.dir/1", .ttl_ms = 5000 });
    var dw_opened: ?net.DirectPairingWindowOpened = null;
    const dw_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
    while (dw_opened == null and std.Io.Clock.awake.now(io).nanoseconds < dw_dl) {
        const dr = dir_host.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.eql(dw_open_op)) {
                dw_opened = ev.op_completed.result.direct_window_opened;
            }
        }
        if (dw_opened == null) try io.sleep(.fromMilliseconds(2), .awake);
    }
    const dw = dw_opened orelse return error.DirectWindowAsyncOpenFailed;
    try check(dw.window_id != 0 and !dw.targeted_repair, "unexpected DirectPairingWindowOpened");

    const dw_close_op = try dir_host.submitCloseDirectPairingWindow(dw.window_id);
    var dw_closed = false;
    while (!dw_closed and std.Io.Clock.awake.now(io).nanoseconds < dw_dl) {
        const dr = dir_host.drainEvents(&evs);
        for (evs[0..dr.count]) |ev| {
            if (ev.op_completed.op_id.eql(dw_close_op)) {
                try check(ev.op_completed.result == .direct_window_closed, "expected direct_window_closed");
                dw_closed = true;
            }
        }
        if (!dw_closed) try io.sleep(.fromMilliseconds(2), .awake);
    }
    try check(dw_closed, "DirectWindow async close did not settle");

    // 6. 0.6.0 non-blocking single-loop status observation public API surface (`tryRelayStatus`,
    //    `tryPathStatus`, `statusVersion`, `DrainResult.status_changed`).
    const try_rel_fn: *const fn (*const net.Endpoint) error{Busy}!?net.RelayStatus = &net.Endpoint.tryRelayStatus;
    const status_ver_fn: *const fn (*const net.Endpoint) u64 = &net.Endpoint.statusVersion;
    const try_path_fn: *const fn (*const net.Connection) error{Busy}!?net.PathStatus = &net.Connection.tryPathStatus;
    const origin_fn: *const fn (*const net.Connection) ?net.ConnectionOrigin = &net.Connection.origin;
    _ = .{ try_rel_fn, status_ver_fn, try_path_fn, origin_fn };
    try check((try dir_host.tryRelayStatus()) == null, "unattached host tryRelayStatus should be null");
    var dummy_evs: [2]net.EndpointEvent = undefined;
    const dr_check = dir_host.drainEvents(&dummy_evs);
    _ = dr_check.status_changed;

    std.debug.print("[ok] F2 single-use invite, 0.6.0 Direct window & non-blocking status observation contracts verified\n", .{});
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
    try checkAdmissionReadinessContract(init.io, rt);
    try checkS21SaturationAndWatchContract(init.io, rt);
    try checkF1ManagedRelayLocalContract(init.io, rt);
    try checkF2InviteLocalContract(init.io, rt);

    try check(counting.live_bytes.load(.acquire) == 0, "borrowed host allocator leaked bytes");
    try check(counting.live_allocs.load(.acquire) == 0, "borrowed host allocator leaked allocations");
    std.debug.print("PASS: Stage 5C external consumer public API & error contract verified (expect_ice={}, host_residual=0/0)\n", .{build_options.expect_ice});
}
