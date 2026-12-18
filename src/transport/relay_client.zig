const std = @import("std");
const builtin = @import("builtin");
const identity = @import("../identity.zig");
const openssl = @import("openssl.zig");
const net_if = @import("net_if.zig");
const ws = @import("ws.zig");
const relay_control = @import("relay_control.zig");
const cloudflare_auth = @import("cloudflare_auth.zig");
const wake = @import("../runtime/wake.zig");
const c = openssl.c;

const PeerId = identity.PeerId;
const CertBundle = openssl.CertBundle;

pub const Role = ws.Role;

/// Relay service wire backend.
/// - `.standalone` (default): standard RFC-0004 Go standalone `octoii-relay` (`mTLS` + `octoii-relay.v1` / `octoii-relay-control.v1`).
/// - `.cloudflare`: experimental 0.6.1 Cloudflare Durable Objects Relay backend (managed F1/F2 only, fixed `/v1/hosts/<targetHex>/relay` URL, post-101 Ed25519 `0x81`/`0x82`/`0x84` auth, `0x83` credit).
pub const Backend = enum {
    standalone,
    cloudflare,
};

pub const Config = struct {
    address: std.Io.net.IpAddress,
    server_name: [:0]const u8,
    ca_file: ?[:0]const u8 = null,
    path: []const u8 = "/relay",
    timeout_ms: u32 = 5000,
    /// Endpoint registration only. A bare Client always owns a single WSS link.
    reconnect: ?@import("../routing/recovery.zig").Policy = null,
    /// Explicit session role for `octoii-relay.v1` (`X-Octoii-Relay-Role`).
    /// Required on bare `Client.open`; `Endpoint.attachRelay` infers it from
    /// `RelayBinding.role` when omitted, and `Endpoint.attachRelayPeers` defaults
    /// it to `.listener`.
    role: ?Role = null,
    /// Relay backend protocol profile. Defaults to `.standalone` (Go standalone unchanged).
    backend: Backend = .standalone,
};

/// Validate backend-specific configuration invariants before allocating session state or
/// opening sockets.
pub fn validateBackendConfig(config: Config) ws.WsError!void {
    if (config.timeout_ms == 0) return error.InvalidConfig;
    try ws.validateHost(config.server_name);
    switch (config.backend) {
        .standalone => try ws.validatePath(config.path),
        .cloudflare => {
            try cloudflare_auth.validateConfigPath(config.path);
            if (config.address.getPort() == 0) return error.InvalidConfig;
        },
    }
}

pub const Event = union(enum) {
    packet: struct {
        peer: @import("../identity.zig").PeerId,
        route_id: u64 = 0,
        data: []const u8,
    },
    unavailable: @import("../identity.zig").PeerId,
    unavailable_route: struct {
        peer: @import("../identity.zig").PeerId,
        route_id: u64,
    },
};

pub const PollOutcome = union(enum) {
    event: Event,
    pong,
    control_wake,
    timeout,
};

pub const StepRecvOutcome = union(enum) {
    event: Event,
    pong,
    /// One WebSocket control frame (server Ping or unmatched Pong) was processed and
    /// counted toward the caller's per-turn Reactor fairness budget.
    control,
    need_more,
};

pub const StepControlRecvOutcome = union(enum) {
    frame: relay_control.ServerFrame,
    pong,
    control,
    need_more,
};

pub const OpenMode = union(enum) {
    static: void,
    managed_listener: [relay_control.binding_nonce_bytes]u8,
    scoped_dialer: PeerId,
    invite_dialer: struct {
        target: PeerId,
        claim_secret: [relay_control.invite_secret_bytes]u8,
    },
    control: void,
};

pub const ManagedHostPair = struct {
    control: *Client,
    data: *Client,
    bound_lease_id: u64,
    max_contacts: u32,
    supports_invites: bool,
};

pub const OpenError = ws.WsError || net_if.PinError || error{
    OutOfMemory,
    OpenSslError,
    TlsHandshakeFailed,
    DeadlineExceeded,
    Canceled,
    ConnectionLost,
} || std.Io.net.IpAddress.ConnectError;

pub const SendError = ws.WsError || error{
    DeadlineExceeded,
    Canceled,
    ConnectionLost,
    OpenSslError,
};

pub const PollError = ws.WsError || error{
    Canceled,
    ConnectionLost,
    OpenSslError,
};

/// Single-worker, cancelable RFC-0004 (`octoii-relay.v1`) WSS mTLS client.
/// Uses `std.Io` TCP + OpenSSL TLS 1.3 memory BIOs so all waits honor finite
/// deadlines and cooperative `std.Io` task cancellation without holding endpoint locks.
pub const Client = struct {
    /// Hard upper bound on staged + OpenSSL `wbio` pending outbound ciphertext bytes.
    /// Sized to always admit one max-size `octoii-relay.v1` frame (65,536 B + WS/TLS overhead)
    /// while preventing TCP backpressure (including server Ping bursts) from growing `wbio`
    /// unboundedly.
    pub const max_tx_pending_bytes: usize = 64 * 1024 + 4096;
    /// Maximum non-blocking TCP `recv()` chunks drained per single `stepRecvNonBlock` call.
    const max_rx_net_reads_per_step: usize = 4;

    const RxBlocked = enum {
        none,
        /// Last RX step drained all actionable buffered bytes and hit `SSL_ERROR_WANT_READ`
        /// with no further kernel TCP bytes ready (`EAGAIN`). Must wait for `POLLIN`.
        want_read,
        /// Last RX step hit `SSL_ERROR_WANT_WRITE` or TX backpressure (`pending_pong` waiting
        /// for `txPendingBytes()` headroom) while TCP send buffer was full. Must wait for `POLLOUT`.
        want_write,
    };

    allocator: std.mem.Allocator,
    io: std.Io,
    io_timeout_ms: u32,
    role: Role,
    backend: Backend = .standalone,
    mode: OpenMode = .{ .static = {} },
    assigned_route_id: u64 = 0,
    control_hello: ?relay_control.Hello = null,
    /// Cumulative `0x03 DELIVER` payload bytes consumed on this connection (excluding the
    /// 41-byte `0x03 || src_peer(32) || src_route_id(8)` header). Used ONLY in `.cloudflare`
    /// backend mode to emit coalesced single-slot `0x83` flow-control credit receipts.
    cf_consumed_payload_bytes: u64 = 0,
    /// Cumulative `0x03 DELIVER` payload byte watermark already queued in a `0x83` frame.
    cf_acked_payload_bytes: u64 = 0,
    closing: ?*const std.atomic.Value(bool),
    /// Handshake-only per-attempt cancel flag (always cleared to `null` before returning `Client`).
    attempt_cancel: ?*const std.atomic.Value(bool) = null,
    wake_sig: ?*wake.WakeSignal = null,

    tcp: std.Io.net.Stream,
    ssl_ctx: *c.SSL_CTX,
    ssl: *c.SSL,
    /// Owned by `ssl` after `SSL_set_bio`.
    rbio: *c.BIO,
    /// Owned by `ssl` after `SSL_set_bio`.
    wbio: *c.BIO,

    ping_token: ?[12]u8 = null,
    parser: ws.Parser,
    tx_buf: [ws.max_tx_ws_frame_bytes]u8 = undefined,
    net_scratch: [16 * 1024]u8 = undefined,
    /// Staged ciphertext buffer for zero-loss non-blocking Reactor TCP writes.
    tx_out_buf: [16 * 1024]u8 = undefined,
    tx_out_off: usize = 0,
    tx_out_len: usize = 0,
    /// Monotonic cumulative ciphertext bytes accepted by local TCP (`tryTcpSendNonBlock`).
    /// Used to determine the exact instant a queued WebSocket frame's last ciphertext byte
    /// has been handed to local TCP under partial writes / `EAGAIN` backpressure.
    tx_tcp_bytes_sent: u64 = 0,
    /// Test-only deterministic non-blocking TCP write byte budget (`-1` = unlimited,
    /// `0` = return EAGAIN, `> 0` = cap write and decrement by bytes sent). Compiled out
    /// of non-test builds.
    test_tx_byte_budget: if (builtin.is_test) std.atomic.Value(i64) else void = if (builtin.is_test) .init(-1) else {},
    /// Tracks whether buffered RX bytes are currently unactionable until TCP readiness.
    rx_blocked: RxBlocked = .none,
    /// Bounded 1-slot deferred Pong buffer used when a server Ping arrives while TCP TX
    /// is at `max_tx_pending_bytes` backpressure (prevents unbounded `wbio` growth).
    pending_pong_buf: [125]u8 = undefined,
    pending_pong_len: ?u8 = null,
    /// Non-zero OS interface index when `PathPolicy.required_interface` pinned `tcp`.
    bound_ifindex: u32 = 0,

    /// Synchronously connect TCP, perform TLS 1.3 mTLS with server cert chain &
    /// `server_name` verification, upgrade WebSocket (`octoii-relay.v1`, no compression),
    /// and wait for `0x01` registration within `config.timeout_ms`.
    /// Slices in `config` are borrowed only for the duration of `open`.
    pub fn open(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        bundle: *const @import("openssl.zig").CertBundle,
    ) !*Client {
        return openCancelablePinned(allocator, io, config, bundle, null, null);
    }

    /// The optional stop flag belongs to the endpoint until the worker joins.
    pub fn openCancelable(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        bundle: *const CertBundle,
        closing: ?*const std.atomic.Value(bool),
    ) !*Client {
        return openCancelablePinned(allocator, io, config, bundle, closing, null);
    }

    /// Open a Relay WSS client with optional strict OS interface pinning (`required_interface`).
    /// When `required_interface != null`, pins the TCP socket BEFORE `connect()` so no initial
    /// TCP SYN can escape onto another OS interface.
    pub fn openCancelablePinned(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        bundle: *const CertBundle,
        closing: ?*const std.atomic.Value(bool),
        required_interface: ?[]const u8,
    ) !*Client {
        return openWithModeCancelablePinned(allocator, io, config, bundle, closing, null, required_interface, .{ .static = {} }, null);
    }

    /// Open a Relay WSS client in an explicit F1 mode (`static`, `managed_listener`,
    /// `scoped_dialer`, or `control`) sharing a single TLS 1.3 + WS + OS-pinning path.
    /// `attempt_cancel` is honored strictly during initial connect/TLS/WS/handshake and is
    /// cleared to `null` before returning `Client` so it never outlives the attach attempt.
    pub fn openWithModeCancelablePinned(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        bundle: *const CertBundle,
        closing: ?*const std.atomic.Value(bool),
        attempt_cancel: ?*const std.atomic.Value(bool),
        required_interface: ?[]const u8,
        mode: OpenMode,
        explicit_deadline_ns: ?i96,
    ) !*Client {
        if (closing) |stop| if (stop.load(.acquire)) return error.Canceled;
        if (attempt_cancel) |ac| if (ac.load(.acquire)) return error.Canceled;
        if (config.timeout_ms == 0) return error.InvalidConfig;
        if (config.backend == .cloudflare and mode == .static) {
            return error.UnsupportedCapability;
        }
        const role: Role = switch (mode) {
            .static => config.role orelse return error.InvalidConfig,
            .managed_listener => .listener,
            .scoped_dialer, .invite_dialer => .dialer,
            .control => .listener,
        };
        try validateBackendConfig(config);

        var cf_path_buf: [cloudflare_auth.host_path_bytes]u8 = undefined;
        var cf_target_host: ?PeerId = null;
        const effective_path: []const u8 = if (config.backend == .cloudflare) blk: {
            const th: PeerId = switch (mode) {
                .control, .managed_listener => try cloudflare_auth.extractRawPublicKey(bundle),
                .scoped_dialer => |target| target,
                .invite_dialer => |ic| ic.target,
                .static => return error.UnsupportedCapability,
            };
            cf_target_host = th;
            break :blk cloudflare_auth.formatHostPath(&cf_path_buf, th);
        } else config.path;
        try ws.validatePath(effective_path);
        io.checkCancel() catch return error.Canceled;

        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        const deadline_ns = explicit_deadline_ns orelse (now_ns + @as(i96, config.timeout_ms) * std.time.ns_per_ms);

        var bound_ifindex: u32 = 0;
        const tcp = if (required_interface) |iface| blk: {
            const pinned = try net_if.connectTcpPinnedWithDeadline(io, config.address, iface, deadline_ns, closing, attempt_cancel);
            bound_ifindex = pinned.bound_ifindex;
            break :blk pinned.stream;
        } else try connectTcpWithDeadline(io, config.address, deadline_ns, closing, attempt_cancel);
        errdefer tcp.close(io);
        configureTcpSocket(tcp.socket.handle);

        const ssl_ctx = try createTlsClientCtx(bundle, config.ca_file);
        errdefer c.SSL_CTX_free(ssl_ctx);

        const ssl = c.SSL_new(ssl_ctx) orelse return error.OpenSslError;
        errdefer c.SSL_free(ssl);

        // Configure SNI and hostname/IP verification (RFC 0002 §4).
        if (c.SSL_set_tlsext_host_name(ssl, config.server_name.ptr) != 1) {
            return error.OpenSslError;
        }
        const param = c.SSL_get0_param(ssl) orelse return error.OpenSslError;
        if (c.X509_VERIFY_PARAM_set1_ip_asc(param, config.server_name.ptr) != 1) {
            openssl.drainOpenSslErrors();
            if (c.SSL_set1_host(ssl, config.server_name.ptr) != 1) {
                return error.OpenSslError;
            }
        }

        const rbio = c.BIO_new(c.BIO_s_mem()) orelse return error.OpenSslError;
        const wbio = c.BIO_new(c.BIO_s_mem()) orelse {
            _ = c.BIO_free(rbio);
            return error.OpenSslError;
        };
        // Non-blocking EOF behavior (-1 returns WANT_READ when empty).
        _ = c.BIO_set_mem_eof_return(rbio, -1);
        _ = c.BIO_set_mem_eof_return(wbio, -1);
        c.SSL_set_bio(ssl, rbio, wbio);

        const self = try allocator.create(Client);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .io_timeout_ms = config.timeout_ms,
            .bound_ifindex = bound_ifindex,
            .role = role,
            .backend = config.backend,
            .mode = mode,
            .closing = closing,
            .attempt_cancel = attempt_cancel,
            .tcp = tcp,
            .ssl_ctx = ssl_ctx,
            .ssl = ssl,
            .rbio = rbio,
            .wbio = wbio,
            .parser = ws.Parser.init(),
        };
        // Wipe single-use invite claim secret and binding nonce from Client memory on both
        // success and handshake error so secrets never outlive the handshake.
        defer switch (self.mode) {
            .invite_dialer => |*id| std.crypto.secureZero(u8, &id.claim_secret),
            .managed_listener => |*bn| std.crypto.secureZero(u8, bn),
            else => {},
        };

        // 1. Drive TLS 1.3 handshake to completion (with strict server_name + CA verification).
        try self.driveTlsHandshake(deadline_ns);

        // 2. Perform strict RFC 6455 HTTP/1.1 WebSocket upgrade (explicit capability check).
        try self.performWsUpgrade(effective_path, config.server_name, config.address.getPort(), deadline_ns);

        // 2b. Optional Cloudflare DO post-101 per-socket Ed25519 application auth (`0x81`/`0x82`).
        if (config.backend == .cloudflare) {
            try self.performCloudflareAuth(
                bundle,
                effective_path,
                config.server_name,
                config.address.getPort(),
                cf_target_host.?,
                deadline_ns,
            );
        }

        // 3. Complete initial protocol handshake (`0x10 CTRL_HELLO` or `0x01 REGISTERED`).
        switch (mode) {
            .control => try self.waitForControlHello(deadline_ns),
            .static, .managed_listener, .scoped_dialer, .invite_dialer => try self.waitForRegistration(deadline_ns),
        }

        self.attempt_cancel = null;
        return self;
    }

    /// Open and atomically bind a managed Host `(octoii-relay-control.v1, octoii-relay.v1 listener)`
    /// pair within a single shared `config.timeout_ms` deadline. Fails explicitly with
    /// `error.UnsupportedCapability` against static-only Relays without silent fallback.
    pub fn openManagedHostPairCancelablePinned(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        bundle: *const CertBundle,
        closing: ?*const std.atomic.Value(bool),
        attempt_cancel: ?*const std.atomic.Value(bool),
        required_interface: ?[]const u8,
    ) !ManagedHostPair {
        try validateBackendConfig(config);
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        const deadline_ns = now_ns + @as(i96, config.timeout_ms) * std.time.ns_per_ms;

        const ctrl = try openWithModeCancelablePinned(
            allocator,
            io,
            config,
            bundle,
            closing,
            attempt_cancel,
            required_interface,
            .{ .control = {} },
            deadline_ns,
        );
        errdefer ctrl.close();
        var hello = ctrl.control_hello orelse return error.ProtocolError;
        defer std.crypto.secureZero(u8, &hello.binding_nonce);
        if (ctrl.control_hello) |*ch| {
            std.crypto.secureZero(u8, &ch.binding_nonce);
        }

        const data = try openWithModeCancelablePinned(
            allocator,
            io,
            config,
            bundle,
            closing,
            attempt_cancel,
            required_interface,
            .{ .managed_listener = hello.binding_nonce },
            deadline_ns,
        );
        errdefer data.close();

        ctrl.attempt_cancel = attempt_cancel;
        defer ctrl.attempt_cancel = null;
        const bound = try ctrl.waitForControlBound(deadline_ns);
        return .{
            .control = ctrl,
            .data = data,
            .bound_lease_id = bound.listener_lease_id,
            .max_contacts = hello.max_contacts,
            .supports_invites = hello.supportsF2(),
        };
    }

    pub fn routeId(self: *const Client) u64 {
        return self.assigned_route_id;
    }

    fn checkCanceled(self: *Client) error{Canceled}!void {
        if (self.closing) |stop| if (stop.load(.acquire)) return error.Canceled;
        if (self.attempt_cancel) |ac| if (ac.load(.acquire)) return error.Canceled;
        try self.io.checkCancel();
    }

    /// Immediately release all local resources and close TCP without waiting for peer.
    pub fn close(self: *Client) void {
        const allocator = self.allocator;
        self.tcp.close(self.io);
        c.SSL_free(self.ssl);
        c.SSL_CTX_free(self.ssl_ctx);
        allocator.destroy(self);
    }

    /// Encode and send one RFC 0002 `0x02` payload to the target peer's stable listener
    /// (`dst_route_id = 0`) within a bounded timeout.
    pub fn send(self: *Client, dst: PeerId, data: []const u8) !void {
        return self.sendToRoute(dst, 0, data);
    }

    /// Encode and send one `octoii-relay.v1` `0x02` payload to `(dst, dst_route_id)` within a bounded timeout.
    pub fn sendToRoute(self: *Client, dst: PeerId, dst_route_id: u64, data: []const u8) !void {
        try self.checkCanceled();
        var mask: [4]u8 = undefined;
        self.io.random(&mask);
        const frame = try ws.encodeSendFrame(&self.tx_buf, dst, dst_route_id, data, mask);
        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds +
            @as(i96, self.io_timeout_ms) * std.time.ns_per_ms;
        try self.tlsWriteAll(frame, deadline_ns);
    }

    pub fn setWakeSignal(self: *Client, sig: ?*wake.WakeSignal) void {
        self.wake_sig = sig;
    }

    pub fn socketHandle(self: *const Client) std.Io.net.Socket.Handle {
        return self.tcp.socket.handle;
    }

    /// Switch the underlying TCP socket to non-blocking mode before handing steady-state I/O
    /// to the Reactor. POSIX MUST set `O_NONBLOCK` (not just `MSG_DONTWAIT`), because Darwin's
    /// `send(2)` ignores `MSG_DONTWAIT` on blocking sockets and would block the Reactor thread
    /// under TCP backpressure.
    pub fn prepareNonBlockForReactor(self: *Client) void {
        if (wake.is_posix) {
            const fl = std.c.fcntl(self.tcp.socket.handle, std.c.F.GETFL, @as(c_int, 0));
            if (fl >= 0) {
                const nonblock_bit: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
                _ = std.c.fcntl(self.tcp.socket.handle, std.c.F.SETFL, fl | nonblock_bit);
            }
        } else if (wake.is_windows) {
            const ws2 = std.os.windows.ws2_32;
            const FIONBIO: c_long = @bitCast(@as(u32, 0x8004667e));
            var nonblock: u32 = 1;
            _ = ws2.ioctlsocket(self.tcp.socket.handle, FIONBIO, &nonblock);
        }
    }

    /// Current staged ciphertext + OpenSSL `wbio` bytes awaiting TCP write.
    pub fn txPendingBytes(self: *const Client) usize {
        const staged = self.tx_out_len - self.tx_out_off;
        const wbio_pending: usize = @intCast(@max(c.BIO_ctrl_pending(self.wbio), 0));
        return staged + wbio_pending;
    }

    /// Cumulative ciphertext bytes accepted by local TCP on this WSS connection.
    pub fn txTcpBytesSent(self: *const Client) u64 {
        return self.tx_tcp_bytes_sent;
    }

    /// True when `.cloudflare` mode has unacknowledged `0x03 DELIVER` payload bytes waiting
    /// to be emitted in a single coalesced `0x83` credit receipt frame.
    pub fn cfNeedsCreditFlush(self: *const Client) bool {
        return self.backend == .cloudflare and self.cf_consumed_payload_bytes > self.cf_acked_payload_bytes;
    }

    /// True while staged ciphertext, OpenSSL `wbio` bytes, a deferred Pong, or a coalesced
    /// Cloudflare `0x83` credit receipt await TCP write.
    pub fn wantsWrite(self: *const Client) bool {
        return self.tx_out_off < self.tx_out_len or
            c.BIO_ctrl_pending(self.wbio) > 0 or
            self.pending_pong_len != null or
            self.cfNeedsCreditFlush();
    }

    /// False while RX is paused on TCP TX backpressure (`WANT_WRITE`), so the Reactor
    /// waits for `POLLOUT` instead of level-trigger spinning on unread `POLLIN` bytes.
    pub fn wantsRead(self: *const Client) bool {
        return self.rx_blocked != .want_write;
    }

    pub fn isRxBlocked(self: *const Client) bool {
        return self.rx_blocked != .none;
    }

    /// True ONLY while actionable buffered input remains in memory that can advance without
    /// waiting for further TCP `POLLIN`/`POLLOUT` readiness. Returns `false` when trailing
    /// bytes in `parser`/`rbio` are an incomplete header/payload/TLS record (`WANT_READ`)
    /// or RX is paused on TCP write backpressure (`WANT_WRITE`), preventing Reactor spin.
    pub fn hasBufferedInput(self: *const Client) bool {
        if (self.rx_blocked != .none) return false;
        return self.parser.rawBufferedLen() > 0 or c.SSL_pending(self.ssl) > 0 or c.BIO_ctrl_pending(self.rbio) > 0;
    }

    fn flushTxBytesNonBlock(self: *Client) error{ ConnectionLost, Canceled }!bool {
        try self.checkCanceled();
        var progressed = false;
        while (true) {
            if (self.tx_out_off < self.tx_out_len) {
                const slice = self.tx_out_buf[self.tx_out_off..self.tx_out_len];
                const sent = try self.tryTcpSendNonBlock(slice);
                if (sent == 0) break;
                self.tx_tcp_bytes_sent +|= sent;
                self.tx_out_off += sent;
                progressed = true;
                if (self.tx_out_off == self.tx_out_len) {
                    self.tx_out_off = 0;
                    self.tx_out_len = 0;
                }
                continue;
            }
            if (c.BIO_ctrl_pending(self.wbio) <= 0) break;
            const n = c.BIO_read(self.wbio, &self.tx_out_buf, @intCast(self.tx_out_buf.len));
            if (n <= 0) break;
            self.tx_out_off = 0;
            self.tx_out_len = @intCast(n);
        }
        return progressed;
    }

    /// Flush staged ciphertext, OpenSSL `wbio`, and any backpressure-deferred Pong via
    /// non-blocking TCP sends WITHOUT emitting a new Cloudflare `0x83` credit frame
    /// (used inside `stepNextItemNonBlock` so multi-frame RX turns coalesce into one `0x83`).
    fn flushTxCoreNonBlock(self: *Client) error{ ConnectionLost, Canceled }!bool {
        var progressed = try self.flushTxBytesNonBlock();
        if (self.pending_pong_len) |plen| {
            const needed = 14 + @as(usize, plen) + 64;
            if (self.txPendingBytes() == 0 or self.txPendingBytes() + needed <= max_tx_pending_bytes) {
                var mask: [4]u8 = undefined;
                self.io.random(&mask);
                var ctrl_buf: [14 + 125]u8 = undefined;
                const frame = ws.encodeClientFrame(&ctrl_buf, ws.opcode_pong, self.pending_pong_buf[0..plen], mask) catch return error.ConnectionLost;
                if (self.tlsWriteNonBlock(frame)) |_| {
                    self.pending_pong_len = null;
                    if (try self.flushTxBytesNonBlock()) progressed = true;
                } else |err| switch (err) {
                    error.WouldBlock => {},
                    else => return error.ConnectionLost,
                }
            }
        }
        if (progressed and self.rx_blocked == .want_write and self.pending_pong_len == null) {
            self.rx_blocked = .none;
        }
        return progressed;
    }

    /// Flush staged ciphertext, OpenSSL `wbio`, any backpressure-deferred Pong, and (only
    /// when TX is otherwise drained so probe flush offsets and `wbio` bounds stay exact)
    /// at most one coalesced Cloudflare `0x83` credit receipt via non-blocking TCP sends.
    /// Returns `true` if at least 1 byte was accepted by TCP.
    pub fn flushTxNonBlock(self: *Client) error{ ConnectionLost, Canceled }!bool {
        var progressed = try self.flushTxCoreNonBlock();
        if (self.pending_pong_len == null and self.cfNeedsCreditFlush() and self.txPendingBytes() == 0) {
            var payload: [cloudflare_auth.deliver_credit_frame_bytes]u8 = undefined;
            const credit = self.cf_consumed_payload_bytes;
            _ = cloudflare_auth.encodeDeliverCredit(&payload, credit);
            var mask: [4]u8 = undefined;
            self.io.random(&mask);
            var ws_buf: [14 + cloudflare_auth.deliver_credit_frame_bytes]u8 = undefined;
            const frame = ws.encodeClientFrame(&ws_buf, ws.opcode_binary, &payload, mask) catch return error.ConnectionLost;
            if (self.tlsWriteNonBlock(frame)) |_| {
                self.cf_acked_payload_bytes = credit;
                if (try self.flushTxBytesNonBlock()) progressed = true;
            } else |err| switch (err) {
                error.WouldBlock => {},
                else => return error.ConnectionLost,
            }
        }
        return progressed;
    }

    /// Encode one RFC 0002 `0x02` frame into OpenSSL `wbio` and flush non-blockingly.
    /// Rejects with `error.WouldBlock` if prior ciphertext/control is still pending so
    /// in-memory `wbio` stays strictly bounded under TCP backpressure.
    /// Returns the exact cumulative `txTcpBytesSent()` watermark at which the LAST
    /// ciphertext byte of this frame has been handed to local TCP.
    pub fn queueSendToRouteNonBlock(self: *Client, dst: PeerId, dst_route_id: u64, data: []const u8) !u64 {
        try self.checkCanceled();
        if (self.wantsWrite()) return error.WouldBlock;
        var mask: [4]u8 = undefined;
        self.io.random(&mask);
        const frame = try ws.encodeSendFrame(&self.tx_buf, dst, dst_route_id, data, mask);
        try self.tlsWriteNonBlock(frame);
        const frame_end_tcp_offset: u64 = self.tx_tcp_bytes_sent +| self.txPendingBytes();
        _ = try self.flushTxNonBlock();
        return frame_end_tcp_offset;
    }

    /// Enqueue a WebSocket Ping frame non-blockingly and arm `ping_token`.
    /// Rejects with `error.WouldBlock` when TX is backpressured.
    pub fn queuePingNonBlock(self: *Client) !void {
        try self.checkCanceled();
        if (self.wantsWrite()) return error.WouldBlock;
        var token: [12]u8 = undefined;
        self.io.random(&token);
        try self.sendControlNonBlock(ws.opcode_ping, &token);
        self.ping_token = token;
    }

    /// Encode one raw `octoii-relay-control.v1` binary payload into OpenSSL `wbio` and flush
    /// non-blockingly on the Reactor thread. Rejects with `error.WouldBlock` while prior TX
    /// is pending so in-memory `wbio` stays bounded.
    pub fn queueControlFrameNonBlock(self: *Client, payload: []const u8) !void {
        try self.checkCanceled();
        if (self.wantsWrite()) return error.WouldBlock;
        var mask: [4]u8 = undefined;
        self.io.random(&mask);
        const frame = try ws.encodeClientFrame(&self.tx_buf, ws.opcode_binary, payload, mask);
        try self.tlsWriteNonBlock(frame);
        _ = try self.flushTxNonBlock();
    }

    const RawStepOutcome = union(enum) {
        binary_message: []const u8,
        pong,
        control,
        need_more,
    };

    fn stepNextItemNonBlock(self: *Client, sock_readable: bool) !RawStepOutcome {
        try self.checkCanceled();

        if (self.pending_pong_len != null) {
            _ = try self.flushTxCoreNonBlock();
            if (self.pending_pong_len != null) {
                self.rx_blocked = .want_write;
                return .need_more;
            }
        }
        if (self.rx_blocked == .want_write) {
            _ = try self.flushTxCoreNonBlock();
            if (self.rx_blocked == .want_write) return .need_more;
        }
        if (sock_readable) {
            self.rx_blocked = .none;
        }

        var net_reads: usize = 0;
        while (true) {
            switch (try self.parser.nextItem()) {
                .binary_message => |msg| return .{ .binary_message = msg },
                .ping => |ping_payload| {
                    var payload_copy: [125]u8 = undefined;
                    @memcpy(payload_copy[0..ping_payload.len], ping_payload);
                    const needed = 14 + ping_payload.len + 64;
                    if (self.txPendingBytes() == 0 or self.txPendingBytes() + needed <= max_tx_pending_bytes) {
                        self.sendControlNonBlock(ws.opcode_pong, payload_copy[0..ping_payload.len]) catch |err| switch (err) {
                            error.WouldBlock => {
                                @memcpy(self.pending_pong_buf[0..ping_payload.len], payload_copy[0..ping_payload.len]);
                                self.pending_pong_len = @intCast(ping_payload.len);
                                self.rx_blocked = .want_write;
                            },
                            else => return err,
                        };
                    } else {
                        @memcpy(self.pending_pong_buf[0..ping_payload.len], payload_copy[0..ping_payload.len]);
                        self.pending_pong_len = @intCast(ping_payload.len);
                        self.rx_blocked = .want_write;
                    }
                    return .control;
                },
                .pong => |payload| {
                    if (self.ping_token) |token| {
                        if (std.mem.eql(u8, payload, &token)) {
                            self.ping_token = null;
                            return .pong;
                        }
                    }
                    return .control;
                },
                .close => return error.RelayClosed,
                .need_more => {},
            }

            const dst = self.parser.writableSlice();
            if (dst.len == 0) return error.ProtocolError;

            var read_bytes: usize = 0;
            const rc = c.SSL_read_ex(self.ssl, dst.ptr, dst.len, &read_bytes);
            if (rc == 1 and read_bytes > 0) {
                self.parser.advanceWrite(read_bytes);
                _ = try self.flushTxCoreNonBlock();
                continue;
            }

            const err_code = c.SSL_get_error(self.ssl, rc);
            if (err_code == c.SSL_ERROR_ZERO_RETURN) return error.RelayClosed;
            if (err_code == c.SSL_ERROR_WANT_WRITE) {
                if (try self.flushTxCoreNonBlock()) continue;
                self.rx_blocked = .want_write;
                return .need_more;
            }
            if (err_code != c.SSL_ERROR_WANT_READ) {
                openssl.drainOpenSslErrors();
                return error.ConnectionLost;
            }

            _ = try self.flushTxCoreNonBlock();

            if (sock_readable and net_reads < max_rx_net_reads_per_step) {
                net_reads += 1;
                switch (try self.pumpNetNonBlockToRbio()) {
                    .read => continue,
                    .eof => return error.RelayClosed,
                    .would_block => {
                        self.rx_blocked = .want_read;
                        return .need_more;
                    },
                }
            }
            if (!sock_readable) {
                self.rx_blocked = .want_read;
            }
            return .need_more;
        }
    }

    /// Single non-blocking Reactor RX step for `octoii-relay-control.v1`.
    pub fn stepControlRecvNonBlock(self: *Client, sock_readable: bool) !StepControlRecvOutcome {
        return switch (try self.stepNextItemNonBlock(sock_readable)) {
            .binary_message => |msg| blk: {
                if (self.backend == .cloudflare and msg.len > 0 and msg[0] == cloudflare_auth.frame_reg_error) {
                    return cloudflare_auth.decodeAndMapRegError(msg);
                }
                break :blk .{ .frame = relay_control.decodeServerFrame(msg) catch return error.ProtocolError };
            },
            .pong => .pong,
            .control => .control,
            .need_more => .need_more,
        };
    }

    /// Single non-blocking Reactor RX step: drains at most ONE WebSocket item (data event,
    /// matching Pong, or control frame) so control bursts share the caller's per-turn fairness
    /// budget. Parks cleanly with `rx_blocked != .none` (`hasBufferedInput() == false`) when
    /// only an incomplete header/payload/TLS record remains (`WANT_READ`) or TCP TX is full
    /// (`WANT_WRITE`), guaranteeing zero Reactor busy-spin.
    pub fn stepRecvNonBlock(self: *Client, sock_readable: bool) !StepRecvOutcome {
        return switch (try self.stepNextItemNonBlock(sock_readable)) {
            .binary_message => |msg| blk: {
                if (self.backend == .cloudflare and msg.len > 0 and msg[0] == cloudflare_auth.frame_reg_error) {
                    return cloudflare_auth.decodeAndMapRegError(msg);
                }
                const rf = try ws.decodeRelayMessage(msg);
                break :blk .{ .event = switch (rf) {
                    .packet => |pkt| p: {
                        if (self.backend == .cloudflare) {
                            self.cf_consumed_payload_bytes +|= pkt.data.len;
                        }
                        break :p .{ .packet = .{ .peer = pkt.peer, .route_id = pkt.route_id, .data = pkt.data } };
                    },
                    .unavailable => |u| if (u.route_id == 0)
                        .{ .unavailable = u.peer }
                    else
                        .{ .unavailable_route = .{ .peer = u.peer, .route_id = u.route_id } },
                    .registered => return error.ProtocolError,
                } };
            },
            .pong => .pong,
            .control => .control,
            .need_more => .need_more,
        };
    }

    /// Poll for the next RFC 0002 relay event (`packet`, `unavailable`, or `unavailable_route`)
    /// for up to `timeout_ms`.
    /// Returns `null` if no complete message arrives before `timeout_ms`, preserving all
    /// incomplete TLS/WebSocket bytes. Any returned `packet.data` slice stays valid only
    /// until the next call on `self`.
    pub fn poll(self: *Client, timeout_ms: u32) !?Event {
        return switch (try self.pollWait(timeout_ms)) {
            .event => |ev| ev,
            .pong, .control_wake, .timeout => null,
        };
    }

    /// Event-driven poll distinguishing real relay events, matching PONG, control-signal
    /// wakeup (when `wake_sig` is attached), and genuine timeout. `timeout_ms == null` sleeps
    /// indefinitely in the kernel until TCP readiness or `wake_sig.signal()` fires.
    pub fn pollWait(self: *Client, timeout_ms: ?u32) !PollOutcome {
        try self.checkCanceled();
        const deadline_ns: ?i96 = if (timeout_ms) |ms|
            std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;
        const io_flush_dl_ms: i96 = @as(i96, self.io_timeout_ms) * std.time.ns_per_ms;

        while (true) {
            switch (try self.parser.nextItem()) {
                .binary_message => |msg| {
                    if (self.backend == .cloudflare and msg.len > 0 and msg[0] == cloudflare_auth.frame_reg_error) {
                        return cloudflare_auth.decodeAndMapRegError(msg);
                    }
                    const rf = try ws.decodeRelayMessage(msg);
                    return .{ .event = switch (rf) {
                        .packet => |pkt| blk: {
                            if (self.backend == .cloudflare) {
                                self.cf_consumed_payload_bytes +|= pkt.data.len;
                                try self.flushCfCreditSync();
                            }
                            break :blk .{ .packet = .{ .peer = pkt.peer, .route_id = pkt.route_id, .data = pkt.data } };
                        },
                        .unavailable => |u| if (u.route_id == 0)
                            .{ .unavailable = u.peer }
                        else
                            .{ .unavailable_route = .{ .peer = u.peer, .route_id = u.route_id } },
                        // Duplicate 0x01 after registration violates RFC-0004.
                        .registered => return error.ProtocolError,
                    } };
                },
                .ping => |ping_payload| {
                    var payload_copy: [125]u8 = undefined;
                    @memcpy(payload_copy[0..ping_payload.len], ping_payload);
                    try self.sendControl(ws.opcode_pong, payload_copy[0..ping_payload.len]);
                    continue;
                },
                .pong => |payload| {
                    if (self.ping_token) |token| {
                        if (std.mem.eql(u8, payload, &token)) {
                            self.ping_token = null;
                            return .pong;
                        }
                    }
                    continue;
                },
                .close => return error.RelayClosed,
                .need_more => {},
            }

            const dst = self.parser.writableSlice();
            if (dst.len == 0) return error.ProtocolError;

            const flush_dl = std.Io.Clock.awake.now(self.io).nanoseconds + io_flush_dl_ms;
            var read_bytes: usize = 0;
            const rc = c.SSL_read_ex(self.ssl, dst.ptr, dst.len, &read_bytes);
            if (rc == 1 and read_bytes > 0) {
                self.parser.advanceWrite(read_bytes);
                // Flush any TLS protocol responses (e.g., key update / alert) if generated.
                try self.flushWbio(flush_dl);
                continue;
            }

            const err_code = c.SSL_get_error(self.ssl, rc);
            if (err_code == c.SSL_ERROR_ZERO_RETURN) return error.RelayClosed;
            if (err_code == c.SSL_ERROR_WANT_WRITE) {
                try self.flushWbio(flush_dl);
                continue;
            }
            if (err_code != c.SSL_ERROR_WANT_READ) {
                openssl.drainOpenSslErrors();
                return error.ConnectionLost;
            }

            // Flush any pending ciphertext before waiting for incoming TLS records.
            try self.flushWbio(flush_dl);

            if (timeout_ms) |ms| {
                if (ms == 0) return .timeout;
            }
            if (deadline_ns) |dl| {
                if (std.Io.Clock.awake.now(self.io).nanoseconds >= dl) return .timeout;
            }

            if (self.wake_sig) |wsig| {
                if (wake.is_posix) {
                    const rem_ms: ?u32 = if (deadline_ns) |dl| blk: {
                        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                        if (now_ns >= dl) break :blk 0;
                        const ms = @divTrunc((dl - now_ns) + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
                        break :blk @intCast(@min(ms, std.math.maxInt(u32)));
                    } else null;
                    const out = wsig.waitSocket(self.io, self.tcp.socket.handle, true, false, rem_ms);
                    try self.checkCanceled();
                    if (out.socket_readable) {
                        const got = try self.pumpNetNonBlockToRbio();
                        switch (got) {
                            .read => continue,
                            .eof => return error.RelayClosed,
                            .would_block => {
                                if (out.control_ready) return .control_wake;
                                continue;
                            },
                        }
                    }
                    if (out.control_ready) return .control_wake;
                    if (out.timed_out) return .timeout;
                    if (out.socket_err) return error.ConnectionLost;
                    continue;
                }
            }

            const fallback_dl = deadline_ns orelse (std.Io.Clock.awake.now(self.io).nanoseconds + 20 * std.time.ns_per_ms);
            const got_net = self.pumpNetToRbio(fallback_dl) catch |err| switch (err) {
                error.DeadlineExceeded => return .timeout,
                else => return err,
            };
            if (!got_net) return error.RelayClosed;
        }
    }

    const NonBlockRead = enum { read, would_block, eof };

    fn tryTcpSendNonBlock(self: *Client, slice: []const u8) error{ConnectionLost}!usize {
        if (slice.len == 0) return 0;
        var bounded = slice;
        if (builtin.is_test) {
            const rem = self.test_tx_byte_budget.load(.acquire);
            if (rem == 0) return 0;
            if (rem > 0) {
                const cap: usize = @intCast(rem);
                if (bounded.len > cap) bounded = bounded[0..cap];
            }
        }
        var sent: usize = 0;
        if (wake.is_posix) {
            const flags: u32 = std.c.MSG.DONTWAIT |
                (if (@hasDecl(std.c.MSG, "NOSIGNAL")) std.c.MSG.NOSIGNAL else 0);
            while (true) {
                const rc = std.c.send(self.tcp.socket.handle, bounded.ptr, bounded.len, flags);
                if (rc < 0) {
                    const e = std.posix.errno(rc);
                    if (e == .INTR) continue;
                    if (e == .AGAIN) return 0;
                    return error.ConnectionLost;
                }
                sent = @intCast(rc);
                break;
            }
        } else if (wake.is_windows) {
            const ws2 = std.os.windows.ws2_32;
            const rc = ws2.send(self.tcp.socket.handle, bounded.ptr, @intCast(@min(bounded.len, std.math.maxInt(c_int))), 0);
            if (rc == ws2.SOCKET_ERROR) {
                if (ws2.WSAGetLastError() == ws2.WSAEWOULDBLOCK) return 0;
                return error.ConnectionLost;
            }
            sent = @intCast(rc);
        } else {
            return error.ConnectionLost;
        }
        if (builtin.is_test and sent > 0) {
            var cur = self.test_tx_byte_budget.load(.acquire);
            while (cur > 0) {
                const next = @max(@as(i64, 0), cur - @as(i64, @intCast(sent)));
                if (self.test_tx_byte_budget.cmpxchgWeak(cur, next, .acq_rel, .acquire)) |prev| {
                    cur = prev;
                } else break;
            }
        }
        return sent;
    }

    fn tlsWriteNonBlock(self: *Client, data: []const u8) !void {
        // Hard upper bound on dynamic OpenSSL `wbio` + staged ciphertext buffer.
        // Always permits queuing a single frame when TX is idle (`txPendingBytes() == 0`).
        const pending = self.txPendingBytes();
        if (pending > 0 and pending + data.len + 64 > max_tx_pending_bytes) {
            return error.WouldBlock;
        }
        var offset: usize = 0;
        while (offset < data.len) {
            var written: usize = 0;
            const rc = c.SSL_write_ex(self.ssl, data.ptr + offset, data.len - offset, &written);
            if (rc == 1 and written > 0) {
                offset += written;
                continue;
            }
            const err_code = c.SSL_get_error(self.ssl, rc);
            if (err_code == c.SSL_ERROR_WANT_WRITE) {
                // Never spin infinitely on zero-progress WANT_WRITE.
                if (try self.flushTxBytesNonBlock()) continue;
                return error.ConnectionLost;
            }
            openssl.drainOpenSslErrors();
            return error.ConnectionLost;
        }
    }

    fn sendControlNonBlock(self: *Client, opcode: u4, payload: []const u8) !void {
        var mask: [4]u8 = undefined;
        self.io.random(&mask);
        var ctrl_buf: [14 + 125]u8 = undefined;
        const frame = try ws.encodeClientFrame(&ctrl_buf, opcode, payload, mask);
        try self.tlsWriteNonBlock(frame);
        _ = try self.flushTxNonBlock();
    }

    fn pumpNetNonBlockToRbio(self: *Client) !NonBlockRead {
        if (wake.is_posix) {
            while (true) {
                const rc = std.c.recv(
                    self.tcp.socket.handle,
                    &self.net_scratch,
                    self.net_scratch.len,
                    std.c.MSG.DONTWAIT,
                );
                if (rc < 0) {
                    const e = std.posix.errno(rc);
                    if (e == .INTR) continue;
                    if (e == .AGAIN) return .would_block;
                    return error.ConnectionLost;
                }
                if (rc == 0) return .eof;
                const data_len: usize = @intCast(rc);
                var offset: usize = 0;
                while (offset < data_len) {
                    const w = c.BIO_write(self.rbio, &self.net_scratch[offset], @intCast(data_len - offset));
                    if (w <= 0) return error.OpenSslError;
                    offset += @intCast(w);
                }
                return .read;
            }
        } else if (wake.is_windows) {
            const ws2 = std.os.windows.ws2_32;
            const rc = ws2.recv(
                self.tcp.socket.handle,
                &self.net_scratch,
                @intCast(@min(self.net_scratch.len, std.math.maxInt(c_int))),
                0,
            );
            if (rc == ws2.SOCKET_ERROR) {
                if (ws2.WSAGetLastError() == ws2.WSAEWOULDBLOCK) return .would_block;
                return error.ConnectionLost;
            }
            if (rc == 0) return .eof;
            const data_len: usize = @intCast(rc);
            var offset: usize = 0;
            while (offset < data_len) {
                const w = c.BIO_write(self.rbio, &self.net_scratch[offset], @intCast(data_len - offset));
                if (w <= 0) return error.OpenSslError;
                offset += @intCast(w);
            }
            return .read;
        } else {
            return error.ConnectionLost;
        }
    }

    pub fn ping(self: *Client) !void {
        var token: [12]u8 = undefined;
        self.io.random(&token);
        try self.sendControl(ws.opcode_ping, &token);
        self.ping_token = token;
    }

    fn sendControl(self: *Client, opcode: u4, payload: []const u8) !void {
        var mask: [4]u8 = undefined;
        self.io.random(&mask);
        var pong_buf: [14 + 125]u8 = undefined;
        const frame = try ws.encodeClientFrame(&pong_buf, opcode, payload, mask);
        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds +
            @as(i96, self.io_timeout_ms) * std.time.ns_per_ms;
        try self.tlsWriteAll(frame, deadline_ns);
    }

    fn flushCfCreditSync(self: *Client) !void {
        if (!self.cfNeedsCreditFlush()) return;
        const credit = self.cf_consumed_payload_bytes;
        var payload: [cloudflare_auth.deliver_credit_frame_bytes]u8 = undefined;
        _ = cloudflare_auth.encodeDeliverCredit(&payload, credit);
        var mask: [4]u8 = undefined;
        self.io.random(&mask);
        var ws_buf: [14 + cloudflare_auth.deliver_credit_frame_bytes]u8 = undefined;
        const frame = try ws.encodeClientFrame(&ws_buf, ws.opcode_binary, &payload, mask);
        const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds +
            @as(i96, self.io_timeout_ms) * std.time.ns_per_ms;
        self.tlsWriteAll(frame, deadline_ns) catch |err| switch (err) {
            error.DeadlineExceeded => return error.ConnectionLost,
            else => return err,
        };
        self.cf_acked_payload_bytes = credit;
    }

    fn driveTlsHandshake(self: *Client, deadline_ns: i96) !void {
        while (true) {
            try self.checkCanceled();
            if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline_ns) {
                return error.DeadlineExceeded;
            }

            const rc = c.SSL_connect(self.ssl);
            const err_code = if (rc == 1) c.SSL_ERROR_NONE else c.SSL_get_error(self.ssl, rc);
            try self.flushWbio(deadline_ns);
            if (rc == 1) {
                if (c.SSL_get_verify_result(self.ssl) != c.X509_V_OK) {
                    return error.TlsHandshakeFailed;
                }
                return;
            }

            if (err_code == c.SSL_ERROR_WANT_WRITE) {
                continue;
            }
            if (err_code == c.SSL_ERROR_WANT_READ) {
                const got = try self.pumpNetToRbio(deadline_ns);
                if (!got) return error.TlsHandshakeFailed;
                continue;
            }
            openssl.drainOpenSslErrors();
            return error.TlsHandshakeFailed;
        }
    }

    fn performWsUpgrade(self: *Client, path: []const u8, host: []const u8, port: u16, deadline_ns: i96) !void {
        var nonce: [16]u8 = undefined;
        self.io.random(&nonce);
        const ws_key = ws.encodeWsKey(nonce);
        const expected_accept = ws.computeAcceptKey(&ws_key);

        var req_buf: [4096]u8 = undefined;
        defer if (self.mode == .invite_dialer or self.mode == .managed_listener) std.crypto.secureZero(u8, &req_buf);
        const req_bytes = switch (self.mode) {
            .control => try relay_control.formatControlUpgradeRequest(&req_buf, path, host, port, &ws_key),
            .static => try ws.formatUpgradeRequest(&req_buf, path, host, port, &ws_key, self.role),
            .managed_listener => |bind_nonce| try ws.formatUpgradeRequestWithExtra(&req_buf, path, host, port, &ws_key, .listener, .{ .control_bind = bind_nonce }),
            .scoped_dialer => |target| try ws.formatUpgradeRequestWithExtra(&req_buf, path, host, port, &ws_key, .dialer, .{ .scoped_target = target }),
            .invite_dialer => |ic| try ws.formatUpgradeRequestWithExtra(&req_buf, path, host, port, &ws_key, .dialer, .{ .invite_claim = .{
                .target = ic.target,
                .claim_secret = ic.claim_secret,
            } }),
        };
        try self.tlsWriteAll(req_bytes, deadline_ns);

        var resp_buf: [8192]u8 = undefined;
        var resp_len: usize = 0;
        const header_end: usize = blk: while (true) {
            if (std.mem.indexOf(u8, resp_buf[0..resp_len], "\r\n\r\n")) |idx| {
                break :blk idx;
            }
            if (resp_len >= resp_buf.len) return error.UpgradeRejected;
            const n = try self.tlsReadSome(resp_buf[resp_len..], deadline_ns);
            if (n == 0) return error.RelayClosed;
            resp_len += n;
        };

        switch (self.mode) {
            .control => try relay_control.validateControlUpgradeResponse(resp_buf[0..header_end], &expected_accept),
            .static => try ws.validateUpgradeResponse(resp_buf[0..header_end], &expected_accept),
            .managed_listener => try ws.validateUpgradeResponseWithOptions(resp_buf[0..header_end], &expected_accept, true, null),
            .scoped_dialer => |target| try ws.validateUpgradeResponseWithOptions(resp_buf[0..header_end], &expected_accept, true, target),
            .invite_dialer => |ic| try ws.validateUpgradeResponseWithOptions(resp_buf[0..header_end], &expected_accept, true, ic.target),
        }

        // Preserve any WebSocket bytes (such as 0x01, 0x10, or Cloudflare 0x81) coalesced into the same TLS record.
        const trailing = resp_buf[header_end + 4 .. resp_len];
        if (trailing.len > 0) {
            self.parser.feed(trailing) catch return error.ProtocolError;
        }
    }

    fn performCloudflareAuth(
        self: *Client,
        bundle: *const CertBundle,
        effective_path: []const u8,
        server_name: []const u8,
        port: u16,
        target_host: PeerId,
        deadline_ns: i96,
    ) !void {
        const challenge = blk: while (true) {
            try self.checkCanceled();
            if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline_ns) {
                return error.DeadlineExceeded;
            }
            switch (try self.parser.nextItem()) {
                .binary_message => |msg| {
                    if (msg.len > 0 and msg[0] == cloudflare_auth.frame_reg_error) {
                        return cloudflare_auth.decodeAndMapRegError(msg);
                    }
                    break :blk try cloudflare_auth.decodeAuthChallenge(msg);
                },
                .ping => |ping_payload| {
                    var payload_copy: [125]u8 = undefined;
                    @memcpy(payload_copy[0..ping_payload.len], ping_payload);
                    try self.sendControl(ws.opcode_pong, payload_copy[0..ping_payload.len]);
                    continue;
                },
                .pong => continue,
                .close => return error.RelayClosed,
                .need_more => {},
            }

            const dst = self.parser.writableSlice();
            if (dst.len == 0) return error.ProtocolError;
            const n = try self.tlsReadSome(dst, deadline_ns);
            if (n == 0) return error.RelayClosed;
            self.parser.advanceWrite(n);
        };

        const now_unix_ns = std.Io.Clock.real.now(self.io).nanoseconds;
        if (now_unix_ns < 0) return error.ProtocolError;
        const now_unix_ms: u64 = @intCast(@divFloor(now_unix_ns, std.time.ns_per_ms));
        if (now_unix_ms >= challenge.deadline_ms) {
            return error.DeadlineExceeded;
        }

        const cf_role: cloudflare_auth.Role = switch (self.mode) {
            .managed_listener => .managed_listener,
            .scoped_dialer => .scoped_dialer,
            .control => .control,
            .invite_dialer => .invite_dialer,
            .static => return error.UnsupportedCapability,
        };

        var context: [32]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &context);
        switch (self.mode) {
            .managed_listener => |bind_nonce| context = bind_nonce,
            .invite_dialer => |ic| context = relay_control.hashInviteClaimSecret(ic.claim_secret),
            .scoped_dialer, .control => {},
            .static => return error.UnsupportedCapability,
        }

        var proof = try cloudflare_auth.signAuthProof(bundle, .{
            .path = effective_path,
            .server_name = server_name,
            .port = port,
            .role = cf_role,
            .target_host = target_host,
            .challenge = challenge.challenge,
            .deadline_ms = challenge.deadline_ms,
            .context = context,
        });
        defer std.crypto.secureZero(u8, &proof);

        var mask: [4]u8 = undefined;
        self.io.random(&mask);
        var ws_buf: [14 + cloudflare_auth.auth_proof_frame_bytes]u8 = undefined;
        defer std.crypto.secureZero(u8, &ws_buf);
        const frame = try ws.encodeClientFrame(&ws_buf, ws.opcode_binary, &proof, mask);
        try self.tlsWriteAll(frame, deadline_ns);
    }

    fn waitForControlHello(self: *Client, deadline_ns: i96) !void {
        const frame = try self.readNextControlServerFrame(deadline_ns);
        switch (frame) {
            .hello => |h| {
                if (!h.supportsF1()) return error.UnsupportedCapability;
                self.control_hello = h;
            },
            else => return error.ProtocolError,
        }
    }

    fn waitForControlBound(self: *Client, deadline_ns: i96) !relay_control.Bound {
        const frame = try self.readNextControlServerFrame(deadline_ns);
        return switch (frame) {
            .bound => |b| b,
            else => error.ProtocolError,
        };
    }

    fn readNextControlServerFrame(self: *Client, deadline_ns: i96) !relay_control.ServerFrame {
        while (true) {
            try self.checkCanceled();
            const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now_ns >= deadline_ns) return error.DeadlineExceeded;

            switch (try self.parser.nextItem()) {
                .binary_message => |msg| {
                    if (self.backend == .cloudflare and msg.len > 0 and msg[0] == cloudflare_auth.frame_reg_error) {
                        return cloudflare_auth.decodeAndMapRegError(msg);
                    }
                    return relay_control.decodeServerFrame(msg) catch return error.ProtocolError;
                },
                .ping => |ping_payload| {
                    var payload_copy: [125]u8 = undefined;
                    @memcpy(payload_copy[0..ping_payload.len], ping_payload);
                    try self.sendControl(ws.opcode_pong, payload_copy[0..ping_payload.len]);
                    continue;
                },
                .pong => continue,
                .close => return error.RelayClosed,
                .need_more => {},
            }

            const dst = self.parser.writableSlice();
            if (dst.len == 0) return error.ProtocolError;
            const n = try self.tlsReadSome(dst, deadline_ns);
            if (n == 0) return error.RelayClosed;
            self.parser.advanceWrite(n);
        }
    }

    fn waitForRegistration(self: *Client, deadline_ns: i96) !void {
        while (true) {
            try self.checkCanceled();
            const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now_ns >= deadline_ns) return error.DeadlineExceeded;

            switch (try self.parser.nextItem()) {
                .binary_message => |msg| {
                    if (self.backend == .cloudflare and msg.len > 0 and msg[0] == cloudflare_auth.frame_reg_error) {
                        return cloudflare_auth.decodeAndMapRegError(msg);
                    }
                    const rf = try ws.decodeRelayMessage(msg);
                    switch (rf) {
                        .registered => |rid| {
                            switch (self.role) {
                                .listener => if (rid != 0) return error.ProtocolError,
                                .dialer => switch (self.mode) {
                                    .invite_dialer => if (!ws.isInviteRouteId(rid)) return error.ProtocolError,
                                    else => if (rid == 0 or ws.isInviteRouteId(rid)) return error.ProtocolError,
                                },
                            }
                            self.assigned_route_id = rid;
                            return;
                        },
                        else => return error.ProtocolError,
                    }
                },
                .ping => |ping_payload| {
                    var payload_copy: [125]u8 = undefined;
                    @memcpy(payload_copy[0..ping_payload.len], ping_payload);
                    try self.sendControl(ws.opcode_pong, payload_copy[0..ping_payload.len]);
                    continue;
                },
                .pong => continue,
                .close => return error.RelayClosed,
                .need_more => {},
            }

            const dst = self.parser.writableSlice();
            if (dst.len == 0) return error.ProtocolError;
            const n = try self.tlsReadSome(dst, deadline_ns);
            if (n == 0) return error.RelayClosed;
            self.parser.advanceWrite(n);
        }
    }

    fn tlsWriteAll(self: *Client, data: []const u8, deadline_ns: i96) !void {
        var offset: usize = 0;
        while (offset < data.len) {
            try self.checkCanceled();
            if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline_ns) {
                return error.DeadlineExceeded;
            }
            var written: usize = 0;
            const rc = c.SSL_write_ex(self.ssl, data.ptr + offset, data.len - offset, &written);
            const err_code = if (rc == 1) c.SSL_ERROR_NONE else c.SSL_get_error(self.ssl, rc);
            try self.flushWbio(deadline_ns);
            if (rc == 1 and written > 0) {
                offset += written;
                continue;
            }
            if (err_code == c.SSL_ERROR_WANT_WRITE) {
                continue;
            }
            if (err_code == c.SSL_ERROR_WANT_READ) {
                const got = try self.pumpNetToRbio(deadline_ns);
                if (!got) return error.ConnectionLost;
                continue;
            }
            openssl.drainOpenSslErrors();
            return error.ConnectionLost;
        }
    }

    fn tlsReadSome(self: *Client, dst: []u8, deadline_ns: i96) !usize {
        while (true) {
            try self.checkCanceled();
            if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline_ns) {
                return error.DeadlineExceeded;
            }

            var read_bytes: usize = 0;
            const rc = c.SSL_read_ex(self.ssl, dst.ptr, dst.len, &read_bytes);
            if (rc == 1 and read_bytes > 0) {
                try self.flushWbio(deadline_ns);
                return read_bytes;
            }

            const err_code = c.SSL_get_error(self.ssl, rc);
            if (err_code == c.SSL_ERROR_ZERO_RETURN) return 0;
            if (err_code == c.SSL_ERROR_WANT_WRITE) {
                try self.flushWbio(deadline_ns);
                continue;
            }
            if (err_code == c.SSL_ERROR_WANT_READ) {
                try self.flushWbio(deadline_ns);
                const got = try self.pumpNetToRbio(deadline_ns);
                if (!got) return 0;
                continue;
            }
            openssl.drainOpenSslErrors();
            return error.ConnectionLost;
        }
    }

    fn flushWbio(self: *Client, deadline_ns: i96) !void {
        while (c.BIO_ctrl_pending(self.wbio) > 0) {
            const n = c.BIO_read(self.wbio, &self.net_scratch, @intCast(self.net_scratch.len));
            if (n <= 0) break;
            try self.tcpWriteAll(self.net_scratch[0..@intCast(n)], deadline_ns);
        }
    }

    fn pumpNetToRbio(self: *Client, deadline_ns: i96) !bool {
        while (true) {
            try self.checkCanceled();
            const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now_ns >= deadline_ns) return error.DeadlineExceeded;

            // Cap each poll slice to 20ms so task cancellation is always observed promptly
            // even if SIG.IO raced before entering posix.poll.
            const slice_deadline_ns = @min(deadline_ns, now_ns + 20 * std.time.ns_per_ms);
            var iov = [1][]u8{&self.net_scratch};
            const timeout: std.Io.Timeout = .{
                .deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = slice_deadline_ns } },
            };
            const op_res = self.io.operateTimeout(.{ .net_read = .{
                .socket_handle = self.tcp.socket.handle,
                .data = &iov,
            } }, timeout) catch |err| switch (err) {
                error.Timeout => {
                    if (slice_deadline_ns >= deadline_ns) return error.DeadlineExceeded;
                    continue;
                },
                error.Canceled => return error.Canceled,
                else => return error.ConnectionLost,
            };
            const read_res = op_res.net_read catch return error.ConnectionLost;
            if (read_res.data_len == 0) return false;

            var offset: usize = 0;
            while (offset < read_res.data_len) {
                const w = c.BIO_write(self.rbio, &self.net_scratch[offset], @intCast(read_res.data_len - offset));
                if (w <= 0) return error.OpenSslError;
                offset += @intCast(w);
            }
            return true;
        }
    }

    fn tcpWriteAll(self: *Client, bytes: []const u8, deadline_ns: i96) !void {
        var offset: usize = 0;
        while (offset < bytes.len) {
            try self.checkCanceled();
            const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now_ns >= deadline_ns) return error.DeadlineExceeded;

            const slice_deadline_ns = @min(deadline_ns, now_ns + 20 * std.time.ns_per_ms);
            var iov = [1][]const u8{bytes[offset..]};
            const timeout: std.Io.Timeout = .{
                .deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = slice_deadline_ns } },
            };
            const op_res = self.io.operateTimeout(.{ .net_write = .{
                .socket_handle = self.tcp.socket.handle,
                .data = &iov,
            } }, timeout) catch |err| switch (err) {
                error.Timeout => {
                    if (slice_deadline_ns >= deadline_ns) return error.DeadlineExceeded;
                    continue;
                },
                error.Canceled => return error.Canceled,
                else => return error.ConnectionLost,
            };
            const written = op_res.net_write catch return error.ConnectionLost;
            if (written == 0) return error.ConnectionLost;
            offset += written;
        }
    }
};

/// Enable `TCP_NODELAY` (prevent Nagle + delayed-ACK latency on small QUIC/control WSS
/// frames) and `SO_NOSIGPIPE` where supported (macOS/BSD) so non-blocking `send()` never
/// raises `SIGPIPE` on abrupt peer disconnect.
fn configureTcpSocket(sock_fd: std.Io.net.Socket.Handle) void {
    if (wake.is_posix) {
        var one: c_int = 1;
        _ = std.c.setsockopt(sock_fd, std.c.IPPROTO.TCP, std.c.TCP.NODELAY, @ptrCast(&one), @sizeOf(c_int));
        if (@hasDecl(std.c.SO, "NOSIGPIPE")) {
            _ = std.c.setsockopt(sock_fd, std.c.SOL.SOCKET, std.c.SO.NOSIGPIPE, @ptrCast(&one), @sizeOf(c_int));
        }
    } else if (wake.is_windows) {
        const ws2 = std.os.windows.ws2_32;
        var one: c_int = 1;
        _ = ws2.setsockopt(sock_fd, ws2.IPPROTO.TCP, ws2.TCP.NODELAY, @ptrCast(&one), @sizeOf(c_int));
    }
}

/// Connect TCP within `deadline_ns` using a single `io.concurrent` connect task
/// paired with `std.Io.Event.waitTimeout`. Never falls back to an unbounded
/// connect if concurrency is unavailable (returns `error.ConcurrencyUnavailable`),
/// and always closes any socket that succeeded concurrently with timeout/cancel.
fn connectTcpWithDeadline(
    io: std.Io,
    address: std.Io.net.IpAddress,
    deadline_ns: i96,
    closing: ?*const std.atomic.Value(bool),
    attempt_cancel: ?*const std.atomic.Value(bool),
) !std.Io.net.Stream {
    var done: std.Io.Event = .unset;
    var fut = try io.concurrent(struct {
        fn run(
            addr: std.Io.net.IpAddress,
            my_io: std.Io,
            ev: *std.Io.Event,
        ) std.Io.net.IpAddress.ConnectError!std.Io.net.Stream {
            defer ev.set(my_io);
            return addr.connect(my_io, .{
                .mode = .stream,
                .protocol = .tcp,
                .timeout = .none,
            });
        }
    }.run, .{ address, io, &done });

    while (true) {
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        const stopping = (if (closing) |flag| flag.load(.acquire) else false) or
            (if (attempt_cancel) |flag| flag.load(.acquire) else false);
        if (stopping or now >= deadline_ns) {
            if (fut.cancel(io)) |sock| sock.close(io) else |_| {}
            return if (stopping) error.Canceled else error.DeadlineExceeded;
        }
        const wake_ns = @min(deadline_ns, now + 20 * std.time.ns_per_ms);
        done.waitTimeout(io, .{ .deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = wake_ns } } }) catch |err| switch (err) {
            error.Timeout => continue,
            error.Canceled => {
                if (fut.cancel(io)) |sock| sock.close(io) else |_| {}
                return error.Canceled;
            },
        };
        break;
    }

    return fut.await(io) catch |err| switch (err) {
        error.Timeout => error.DeadlineExceeded,
        error.Canceled => error.Canceled,
        else => err,
    };
}

fn createTlsClientCtx(bundle: *const CertBundle, ca_file: ?[:0]const u8) error{OpenSslError}!*c.SSL_CTX {
    const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.OpenSslError;
    errdefer c.SSL_CTX_free(ctx);

    if (c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(ctx, bundle.cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(ctx, bundle.pkey) != 1) return error.OpenSslError;
    if (c.SSL_CTX_check_private_key(ctx) != 1) return error.OpenSslError;

    // Disable TLS tickets/resumption and early data per RFC 0001/0002 strict profile.
    const ssl_op_no_ticket: u64 = @as(u64, 1) << 14;
    _ = c.SSL_CTX_set_options(ctx, ssl_op_no_ticket);
    _ = c.SSL_CTX_set_session_cache_mode(ctx, c.SSL_SESS_CACHE_OFF);

    if (ca_file) |ca_path| {
        if (c.SSL_CTX_load_verify_locations(ctx, ca_path.ptr, null) != 1) {
            return error.OpenSslError;
        }
    } else {
        if (c.SSL_CTX_set_default_verify_paths(ctx) != 1) {
            return error.OpenSslError;
        }
    }
    c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
    return ctx;
}

// ===========================================================================
// In-module unit & negative tests (real loopback TLS 1.3 + WS framing, no Go)
// ===========================================================================

const MockServerCert = struct {
    pkey: *c.EVP_PKEY,
    cert: *c.X509,

    fn create(san_dns: [*:0]const u8) !MockServerCert {
        const seed: [32]u8 = @splat(0x77);
        const pkey = c.EVP_PKEY_new_raw_private_key(c.EVP_PKEY_ED25519, null, &seed, seed.len) orelse return error.OpenSslError;
        errdefer c.EVP_PKEY_free(pkey);

        const cert = c.X509_new() orelse return error.OpenSslError;
        errdefer c.X509_free(cert);

        if (c.X509_set_version(cert, 2) != 1) return error.OpenSslError;
        if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 42) != 1) return error.OpenSslError;
        if (c.X509_gmtime_adj(c.X509_getm_notBefore(cert), -300) == null) return error.OpenSslError;
        if (c.X509_gmtime_adj(c.X509_getm_notAfter(cert), 3600) == null) return error.OpenSslError;
        if (c.X509_set_pubkey(cert, pkey) != 1) return error.OpenSslError;

        const subj = c.X509_get_subject_name(cert) orelse return error.OpenSslError;
        if (c.X509_NAME_add_entry_by_txt(subj, "CN", c.MBSTRING_ASC, "localhost", -1, -1, 0) != 1) return error.OpenSslError;
        if (c.X509_set_issuer_name(cert, subj) != 1) return error.OpenSslError;

        var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
        c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);
        try addTestExt(cert, &v3ctx, c.NID_basic_constraints, "critical,CA:TRUE");
        try addTestExt(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature,keyCertSign");
        try addTestExt(cert, &v3ctx, c.NID_ext_key_usage, "serverAuth");
        try addTestExt(cert, &v3ctx, c.NID_subject_alt_name, san_dns);

        if (c.X509_sign(cert, pkey, null) == 0) return error.OpenSslError;
        return .{ .pkey = pkey, .cert = cert };
    }

    fn writePemTo(self: *const MockServerCert, path_z: [:0]const u8) !void {
        const bio = c.BIO_new_file(path_z.ptr, "wb") orelse return error.OpenSslError;
        defer _ = c.BIO_free(bio);
        if (c.PEM_write_bio_X509(bio, self.cert) != 1) return error.OpenSslError;
    }

    fn deinit(self: *MockServerCert) void {
        c.X509_free(self.cert);
        c.EVP_PKEY_free(self.pkey);
    }
};

fn addTestExt(cert: *c.X509, v3ctx: *c.X509V3_CTX, nid: c_int, val: [*:0]const u8) !void {
    const ext = c.X509V3_EXT_conf_nid(null, v3ctx, nid, val) orelse return error.OpenSslError;
    defer c.X509_EXTENSION_free(ext);
    if (c.X509_add_ext(cert, ext, -1) != 1) return error.OpenSslError;
}

fn mockAllowAnyClientCert(_: ?*c.X509_STORE_CTX, _: ?*anyopaque) callconv(.c) c_int {
    return 1;
}

fn mockTlsWrite(ssl: *c.SSL, data: []const u8) !void {
    var off: usize = 0;
    while (off < data.len) {
        var w: usize = 0;
        if (c.SSL_write_ex(ssl, data.ptr + off, data.len - off, &w) != 1 or w == 0) return error.WriteFailed;
        off += w;
    }
}

fn mockTlsReadExact(ssl: *c.SSL, out: []u8) !void {
    var off: usize = 0;
    while (off < out.len) {
        var r: usize = 0;
        if (c.SSL_read_ex(ssl, out.ptr + off, out.len - off, &r) != 1 or r == 0) return error.ReadFailed;
        off += r;
    }
}

fn buildMockServerWsFrame(out: []u8, fin: bool, opcode: u4, payload: []const u8) []const u8 {
    var pos: usize = 0;
    out[0] = (if (fin) @as(u8, 0x80) else 0) | @as(u8, opcode);
    if (payload.len < 126) {
        out[1] = @intCast(payload.len);
        pos = 2;
    } else if (payload.len <= 65535) {
        out[1] = 126;
        std.mem.writeInt(u16, out[2..4], @intCast(payload.len), .big);
        pos = 4;
    } else {
        out[1] = 127;
        std.mem.writeInt(u64, out[2..10], @intCast(payload.len), .big);
        pos = 10;
    }
    @memcpy(out[pos .. pos + payload.len], payload);
    return out[0 .. pos + payload.len];
}

fn readMaskedClientWsFrame(ssl: *c.SSL, payload_out: []u8) !struct { opcode: u4, len: usize } {
    var h2: [2]u8 = undefined;
    try mockTlsReadExact(ssl, &h2);
    const opcode: u4 = @truncate(h2[0] & 0x0F);
    const len7: u7 = @truncate(h2[1] & 0x7F);
    var plen: usize = len7;
    if (len7 == 126) {
        var ext: [2]u8 = undefined;
        try mockTlsReadExact(ssl, &ext);
        plen = std.mem.readInt(u16, &ext, .big);
    } else if (len7 == 127) {
        var ext: [8]u8 = undefined;
        try mockTlsReadExact(ssl, &ext);
        plen = @intCast(std.mem.readInt(u64, &ext, .big));
    }
    var mask: [4]u8 = undefined;
    try mockTlsReadExact(ssl, &mask);
    if (plen > payload_out.len) return error.TooBig;
    try mockTlsReadExact(ssl, payload_out[0..plen]);
    for (0..plen) |i| payload_out[i] ^= mask[i & 3];
    return .{ .opcode = opcode, .len = plen };
}

fn acceptAndUpgradeMock(
    tcp_srv: *std.Io.net.Server,
    io: std.Io,
    sctx: *c.SSL_CTX,
    override_resp: ?[]const u8,
) !struct { stream: std.Io.net.Stream, ssl: *c.SSL, client_key: PeerId } {
    const conn = try tcp_srv.accept(io);
    errdefer conn.close(io);

    const ssl = c.SSL_new(sctx) orelse return error.OpenSslError;
    errdefer c.SSL_free(ssl);
    const sock_fd: c_int = if (@import("builtin").os.tag == .windows)
        @intCast(@intFromPtr(conn.socket.handle))
    else
        conn.socket.handle;
    if (c.SSL_set_fd(ssl, sock_fd) != 1) return error.OpenSslError;
    if (c.SSL_accept(ssl) != 1) return error.HandshakeFailed;

    const pcert = c.SSL_get1_peer_certificate(ssl) orelse return error.MissingClientCert;
    defer c.X509_free(pcert);
    const client_key = switch (openssl.validatePeerCert(pcert, .client, null)) {
        .ok => |k| k,
        .err => return error.BadClientCert,
    };

    var req: [4096]u8 = undefined;
    var req_len: usize = 0;
    while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
        var r: usize = 0;
        if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return error.Eof;
        req_len += r;
    }

    if (override_resp) |resp| {
        try mockTlsWrite(ssl, resp);
        return .{ .stream = conn, .ssl = ssl, .client_key = client_key };
    }

    // Extract Sec-WebSocket-Key and reply with compliant 101.
    var ws_key: []const u8 = "";
    var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
    while (lines.next()) |line| {
        if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
            ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
            break;
        }
    }
    const accept = ws.computeAcceptKey(ws_key);
    var resp_buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&resp_buf);
    try w.print(
        "HTTP/1.1 101 Switching Protocols\r\n" ++
            "Upgrade: websocket\r\n" ++
            "Connection: Upgrade\r\n" ++
            "Sec-WebSocket-Accept: {s}\r\n" ++
            "Sec-WebSocket-Protocol: " ++ ws.subprotocol ++ "\r\n\r\n",
        .{accept},
    );
    try mockTlsWrite(ssl, w.buffered());
    return .{ .stream = conn, .ssl = ssl, .client_key = client_key };
}

test "relay_client: mTLS open, send, partial poll preservation, ping/pong, unavailable, and negative cases" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var srv_cert = try MockServerCert.create("DNS:localhost,IP:127.0.0.1");
    defer srv_cert.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ca_path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const suffix = "/relay-test-ca.pem";
    const tmp_path_len = try tmp.dir.realPath(io, ca_path_buf[0 .. ca_path_buf.len - suffix.len - 1]);
    @memcpy(ca_path_buf[tmp_path_len .. tmp_path_len + suffix.len], suffix);
    ca_path_buf[tmp_path_len + suffix.len] = 0;
    const ca_path_z: [:0]const u8 = ca_path_buf[0 .. tmp_path_len + suffix.len :0];
    try srv_cert.writePemTo(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    _ = c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION);
    _ = c.SSL_CTX_use_certificate(sctx, srv_cert.cert);
    _ = c.SSL_CTX_use_PrivateKey(sctx, srv_cert.pkey);
    c.SSL_CTX_set_verify(sctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    c.SSL_CTX_set_cert_verify_callback(sctx, mockAllowAnyClientCert, null);

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const srv_addr = tcp_srv.socket.address;

    const cli_id = try identity.Identity.fromSeed(@splat(0x55));
    var cli_bundle = try openssl.createSelfSignedCert(cli_id, .{});
    defer cli_bundle.deinit();
    const peer_b = PeerId{ .bytes = @splat(0xBB) };

    // --- 1. Happy path + partial frame preservation + Ping/Pong + 0x04 unavailable ---
    {
        var g: std.Io.Group = .init;
        var srv_seen_key: PeerId = .{ .bytes = @splat(0) };
        var srv_got_payload: [32]u8 = undefined;
        var srv_got_len: usize = 0;
        var srv_got_pong = false;

        try g.concurrent(io, struct {
            fn run(
                ts: *std.Io.net.Server,
                my_io: std.Io,
                ctx: *c.SSL_CTX,
                peer: PeerId,
                key_out: *PeerId,
                pl_out: *[32]u8,
                len_out: *usize,
                pong_out: *bool,
            ) void {
                const res = acceptAndUpgradeMock(ts, my_io, ctx, null) catch return;
                defer res.stream.close(my_io);
                defer c.SSL_free(res.ssl);
                key_out.* = res.client_key;

                var fbuf: [256]u8 = undefined;
                // Send v1 0x01 listener registration (route_id = 0)
                var reg: [9]u8 = @splat(0);
                reg[0] = ws.frame_registered;
                mockTlsWrite(res.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg)) catch return;

                // Read client's v1 0x02 send frame (1 + 32 + 8 + payload)
                var rx: [256]u8 = undefined;
                const fr = readMaskedClientWsFrame(res.ssl, &rx) catch return;
                if (fr.opcode == ws.opcode_binary and fr.len >= ws.min_send_frame_bytes and rx[0] == ws.frame_send) {
                    const plen = fr.len - 41;
                    @memcpy(pl_out[0..plen], rx[41..fr.len]);
                    len_out.* = plen;
                }

                // Wait briefly so client's first poll(2) returns null
                my_io.sleep(.fromMilliseconds(15), .awake) catch {};

                // Send Ping, expect Pong
                mockTlsWrite(res.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_ping, "k")) catch return;
                const pong = readMaskedClientWsFrame(res.ssl, &rx) catch return;
                if (pong.opcode == ws.opcode_pong and pong.len == 1 and rx[0] == 'k') pong_out.* = true;

                // Send a split v1 0x03 deliver frame in two separate TCP/TLS chunks to verify partial preservation!
                var deliv: [41 + 6]u8 = undefined;
                deliv[0] = ws.frame_deliver;
                @memcpy(deliv[1..33], &peer.bytes);
                std.mem.writeInt(u64, deliv[33..41], 0, .big);
                @memcpy(deliv[41..], "opaque");
                const full_ws = buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &deliv);
                mockTlsWrite(res.ssl, full_ws[0..10]) catch return;
                my_io.sleep(.fromMilliseconds(15), .awake) catch {};
                mockTlsWrite(res.ssl, full_ws[10..]) catch return;

                // Send v1 0x04 unavailable (route_id = 0)
                var unav: [41]u8 = undefined;
                unav[0] = ws.frame_unavailable;
                @memcpy(unav[1..33], &peer.bytes);
                std.mem.writeInt(u64, unav[33..41], 0, .big);
                mockTlsWrite(res.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &unav)) catch return;

                // Keep socket open briefly until client closes
                my_io.sleep(.fromMilliseconds(50), .awake) catch {};
            }
        }.run, .{ &tcp_srv, io, sctx, peer_b, &srv_seen_key, &srv_got_payload, &srv_got_len, &srv_got_pong });

        const cli = try Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .path = "/relay",
            .role = .listener,
            .timeout_ms = 3000,
        }, &cli_bundle);
        defer cli.close();

        // Send 0x02 frame; reject invalid sizes
        try std.testing.expectError(error.InvalidPayloadSize, cli.send(peer_b, &.{}));
        try cli.send(peer_b, "ping-data");

        // poll(2) with no incoming data must return null cleanly.
        try std.testing.expectEqual(@as(?Event, null), try cli.poll(2));

        // Poll until complete 0x03 packet arrives (auto-handling Ping + partial bytes across polls).
        var got_pkt = false;
        var tries: usize = 0;
        while (!got_pkt and tries < 100) : (tries += 1) {
            if (try cli.poll(10)) |ev| {
                switch (ev) {
                    .packet => |pkt| {
                        try std.testing.expect(pkt.peer.eql(peer_b));
                        try std.testing.expectEqualStrings("opaque", pkt.data);
                        got_pkt = true;
                    },
                    else => return error.TestUnexpectedResult,
                }
            }
        }
        try std.testing.expect(got_pkt);

        // Next event must be 0x04 unavailable.
        var got_unav = false;
        tries = 0;
        while (!got_unav and tries < 100) : (tries += 1) {
            if (try cli.poll(10)) |ev| {
                switch (ev) {
                    .unavailable => |p| {
                        try std.testing.expect(p.eql(peer_b));
                        got_unav = true;
                    },
                    else => return error.TestUnexpectedResult,
                }
            }
        }
        try std.testing.expect(got_unav);

        try g.await(io);
        try std.testing.expect(srv_seen_key.eql(cli_id.peerId()));
        try std.testing.expectEqualStrings("ping-data", srv_got_payload[0..srv_got_len]);
        try std.testing.expect(srv_got_pong);
    }

    // --- 2. Negative: server hostname mismatch fails TLS verification ---
    {
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX) void {
                const res = acceptAndUpgradeMock(ts, my_io, ctx, null) catch return;
                res.stream.close(my_io);
                c.SSL_free(res.ssl);
            }
        }.run, .{ &tcp_srv, io, sctx });

        try std.testing.expectError(error.TlsHandshakeFailed, Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "wrong.example.invalid",
            .ca_file = ca_path_z,
            .role = .listener,
            .timeout_ms = 2000,
        }, &cli_bundle));
        try g.await(io);
    }

    // --- 3. Negative: HTTP 403 Forbidden fails open() with error.Unauthorized ---
    {
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX) void {
                const res = acceptAndUpgradeMock(ts, my_io, ctx, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n") catch return;
                res.stream.close(my_io);
                c.SSL_free(res.ssl);
            }
        }.run, .{ &tcp_srv, io, sctx });

        try std.testing.expectError(error.Unauthorized, Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "127.0.0.1",
            .ca_file = ca_path_z,
            .role = .listener,
            .timeout_ms = 2000,
        }, &cli_bundle));
        try g.await(io);
    }

    // --- 4. Negative: premature 0x03 before 0x01 rejected during open() ---
    {
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX) void {
                const res = acceptAndUpgradeMock(ts, my_io, ctx, null) catch return;
                defer res.stream.close(my_io);
                defer c.SSL_free(res.ssl);
                var fbuf: [128]u8 = undefined;
                var bad: [42]u8 = @splat(0x11);
                bad[0] = ws.frame_deliver;
                mockTlsWrite(res.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &bad)) catch return;
            }
        }.run, .{ &tcp_srv, io, sctx });

        try std.testing.expectError(error.ProtocolError, Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .role = .listener,
            .timeout_ms = 2000,
        }, &cli_bundle));
        try g.await(io);
    }

    // --- 5. Negative: silent TCP peer enforces finite timeout_ms deadline ---
    {
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(ts: *std.Io.net.Server, my_io: std.Io) void {
                const conn = ts.accept(my_io) catch return;
                defer conn.close(my_io);
                my_io.sleep(.fromMilliseconds(200), .awake) catch {};
            }
        }.run, .{ &tcp_srv, io });

        try std.testing.expectError(error.DeadlineExceeded, Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .role = .listener,
            .timeout_ms = 50,
        }, &cli_bundle));
        try g.await(io);
    }

    // --- 6. Negative: ConcurrencyUnavailable must NOT fall back to unbounded connect ---
    {
        var single = std.Io.Threaded.init_single_threaded;
        try std.testing.expectError(error.ConcurrencyUnavailable, Client.open(alloc, single.io(), .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .role = .listener,
            .timeout_ms = 50,
        }, &cli_bundle));
    }

    // --- 7. octoii-relay.v1: explicit role negotiation, assigned route_id, sendToRoute, and route-scoped 0x04 ---
    {
        try std.testing.expectError(error.InvalidConfig, Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .role = null,
            .timeout_ms = 2000,
        }, &cli_bundle));

        // Server answering with draft1, draft2, unknown, mixed, or missing subprotocol MUST fail UpgradeRejected.
        for ([_]?[]const u8{
            "octoii-relay.draft1",
            "octoii-relay.draft2",
            "octoii-relay.v2",
            "octoii-relay.v1, octoii-relay.draft2",
            null,
        }) |bad_subproto| {
            var g: std.Io.Group = .init;
            try g.concurrent(io, struct {
                fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX, subproto: ?[]const u8) void {
                    const conn = ts.accept(my_io) catch return;
                    defer conn.close(my_io);
                    const ssl = c.SSL_new(ctx) orelse return;
                    defer c.SSL_free(ssl);
                    const sock_fd: c_int = if (builtin.os.tag == .windows)
                        @intCast(@intFromPtr(conn.socket.handle))
                    else
                        conn.socket.handle;
                    if (c.SSL_set_fd(ssl, sock_fd) != 1) return;
                    if (c.SSL_accept(ssl) != 1) return;
                    var req: [4096]u8 = undefined;
                    var req_len: usize = 0;
                    while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                        var r: usize = 0;
                        if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return;
                        req_len += r;
                    }
                    var ws_key: []const u8 = "";
                    var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
                    while (lines.next()) |line| {
                        if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                            ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                            break;
                        }
                    }
                    const accept = ws.computeAcceptKey(ws_key);
                    var resp_buf: [512]u8 = undefined;
                    var w: std.Io.Writer = .fixed(&resp_buf);
                    if (subproto) |sp| {
                        w.print(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: {s}\r\n\r\n",
                            .{ accept, sp },
                        ) catch return;
                    } else {
                        w.print(
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
                            .{accept},
                        ) catch return;
                    }
                    mockTlsWrite(ssl, w.buffered()) catch return;
                }
            }.run, .{ &tcp_srv, io, sctx, bad_subproto });

            try std.testing.expectError(error.UpgradeRejected, Client.open(alloc, io, .{
                .address = srv_addr,
                .server_name = "localhost",
                .ca_file = ca_path_z,
                .role = .dialer,
                .timeout_ms = 2000,
            }, &cli_bundle));
            try g.await(io);
        }

        // Legacy 1-byte draft1 0x01 after v1 upgrade MUST fail ProtocolError.
        {
            var g: std.Io.Group = .init;
            try g.concurrent(io, struct {
                fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX) void {
                    const res = acceptAndUpgradeMock(ts, my_io, ctx, null) catch return;
                    defer res.stream.close(my_io);
                    defer c.SSL_free(res.ssl);
                    var fbuf: [64]u8 = undefined;
                    mockTlsWrite(res.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &.{ws.frame_registered})) catch return;
                }
            }.run, .{ &tcp_srv, io, sctx });
            try std.testing.expectError(error.ProtocolError, Client.open(alloc, io, .{
                .address = srv_addr,
                .server_name = "localhost",
                .ca_file = ca_path_z,
                .role = .listener,
                .timeout_ms = 2000,
            }, &cli_bundle));
            try g.await(io);
        }

        var g: std.Io.Group = .init;
        var seen_dst_rid: u64 = 0;
        var seen_role_ok = false;

        try g.concurrent(io, struct {
            fn run(
                ts: *std.Io.net.Server,
                my_io: std.Io,
                ctx: *c.SSL_CTX,
                peer: PeerId,
                rid_out: *u64,
                role_ok_out: *bool,
            ) void {
                const conn = ts.accept(my_io) catch return;
                defer conn.close(my_io);
                const ssl = c.SSL_new(ctx) orelse return;
                defer c.SSL_free(ssl);
                const sock_fd: c_int = if (@import("builtin").os.tag == .windows)
                    @intCast(@intFromPtr(conn.socket.handle))
                else
                    conn.socket.handle;
                if (c.SSL_set_fd(ssl, sock_fd) != 1) return;
                if (c.SSL_accept(ssl) != 1) return;

                var req: [4096]u8 = undefined;
                var req_len: usize = 0;
                while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                    var r: usize = 0;
                    if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return;
                    req_len += r;
                }
                const req_str = req[0..req_len];
                if (std.mem.indexOf(u8, req_str, "Sec-WebSocket-Protocol: octoii-relay.v1\r\n") != null and
                    std.mem.indexOf(u8, req_str, "X-Octoii-Relay-Role: dialer\r\n") != null)
                {
                    role_ok_out.* = true;
                }

                var ws_key: []const u8 = "";
                var lines = std.mem.splitSequence(u8, req_str, "\r\n");
                while (lines.next()) |line| {
                    if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                        ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                        break;
                    }
                }
                const accept = ws.computeAcceptKey(ws_key);
                var resp_buf: [512]u8 = undefined;
                var w: std.Io.Writer = .fixed(&resp_buf);
                w.print(
                    "HTTP/1.1 101 Switching Protocols\r\n" ++
                        "Upgrade: websocket\r\n" ++
                        "Connection: Upgrade\r\n" ++
                        "Sec-WebSocket-Accept: {s}\r\n" ++
                        "Sec-WebSocket-Protocol: " ++ ws.subprotocol ++ "\r\n\r\n",
                    .{accept},
                ) catch return;
                mockTlsWrite(ssl, w.buffered()) catch return;

                var fbuf: [256]u8 = undefined;
                var reg: [9]u8 = undefined;
                reg[0] = ws.frame_registered;
                std.mem.writeInt(u64, reg[1..9], 55, .big);
                mockTlsWrite(ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg)) catch return;

                var rx: [256]u8 = undefined;
                const fr = readMaskedClientWsFrame(ssl, &rx) catch return;
                if (fr.opcode == ws.opcode_binary and fr.len >= ws.min_send_frame_bytes and rx[0] == ws.frame_send) {
                    rid_out.* = std.mem.readInt(u64, rx[33..41], .big);
                }

                // Deliver packet with route_id = 99 and route-scoped 0x04 with route_id = 99.
                var deliv: [41 + 4]u8 = undefined;
                deliv[0] = ws.frame_deliver;
                @memcpy(deliv[1..33], &peer.bytes);
                std.mem.writeInt(u64, deliv[33..41], 99, .big);
                @memcpy(deliv[41..45], "v1ok");
                mockTlsWrite(ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &deliv)) catch return;

                var unav: [41]u8 = undefined;
                unav[0] = ws.frame_unavailable;
                @memcpy(unav[1..33], &peer.bytes);
                std.mem.writeInt(u64, unav[33..41], 99, .big);
                mockTlsWrite(ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &unav)) catch return;

                my_io.sleep(.fromMilliseconds(50), .awake) catch {};
            }
        }.run, .{ &tcp_srv, io, sctx, peer_b, &seen_dst_rid, &seen_role_ok });

        const cli = try Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .role = .dialer,
            .timeout_ms = 3000,
        }, &cli_bundle);
        defer cli.close();

        try std.testing.expectEqual(@as(u64, 55), cli.routeId());
        try cli.sendToRoute(peer_b, 123, "hello-v1");

        var got_pkt = false;
        var tries: usize = 0;
        while (!got_pkt and tries < 100) : (tries += 1) {
            if (try cli.poll(10)) |ev| {
                switch (ev) {
                    .packet => |pkt| {
                        try std.testing.expect(pkt.peer.eql(peer_b));
                        try std.testing.expectEqual(@as(u64, 99), pkt.route_id);
                        try std.testing.expectEqualStrings("v1ok", pkt.data);
                        got_pkt = true;
                    },
                    else => return error.TestUnexpectedResult,
                }
            }
        }
        try std.testing.expect(got_pkt);

        var got_unav = false;
        tries = 0;
        while (!got_unav and tries < 100) : (tries += 1) {
            if (try cli.poll(10)) |ev| {
                switch (ev) {
                    .unavailable_route => |u| {
                        try std.testing.expect(u.peer.eql(peer_b));
                        try std.testing.expectEqual(@as(u64, 99), u.route_id);
                        got_unav = true;
                    },
                    else => return error.TestUnexpectedResult,
                }
            }
        }
        try std.testing.expect(got_unav);

        try g.await(io);
        try std.testing.expect(seen_role_ok);
        try std.testing.expectEqual(@as(u64, 123), seen_dst_rid);
    }

    // --- 8. Negative v1: dialer receiving 0x01 with route_id=0 (and listener with route_id!=0) fails closed ---
    {
        for ([_]struct { role: Role, rid: u64 }{
            .{ .role = .dialer, .rid = 0 },
            .{ .role = .listener, .rid = 42 },
        }) |tc| {
            var g: std.Io.Group = .init;
            try g.concurrent(io, struct {
                fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX, bad_rid: u64) void {
                    const res = acceptAndUpgradeMock(ts, my_io, ctx, null) catch return;
                    defer res.stream.close(my_io);
                    defer c.SSL_free(res.ssl);
                    var fbuf: [64]u8 = undefined;
                    var reg: [9]u8 = undefined;
                    reg[0] = ws.frame_registered;
                    std.mem.writeInt(u64, reg[1..9], bad_rid, .big);
                    mockTlsWrite(res.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg)) catch return;
                }
            }.run, .{ &tcp_srv, io, sctx, tc.rid });

            try std.testing.expectError(error.ProtocolError, Client.open(alloc, io, .{
                .address = srv_addr,
                .server_name = "localhost",
                .ca_file = ca_path_z,
                .role = tc.role,
                .timeout_ms = 2000,
            }, &cli_bundle));
            try g.await(io);
        }
    }

    // --- 9. Phase C: non-blocking Reactor TX/RX, coalesced multi-frame TLS record, ping/pong, close ---
    {
        var seen_client_pong = false;
        var seen_client_msg = false;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX, peer: PeerId, got_pong: *bool, got_msg: *bool) void {
                const conn = ts.accept(my_io) catch return;
                defer conn.close(my_io);
                const ssl = c.SSL_new(ctx) orelse return;
                defer c.SSL_free(ssl);
                const sock_fd: c_int = if (builtin.os.tag == .windows)
                    @intCast(@intFromPtr(conn.socket.handle))
                else
                    conn.socket.handle;
                if (c.SSL_set_fd(ssl, sock_fd) != 1) return;
                if (c.SSL_accept(ssl) != 1) return;

                var req: [4096]u8 = undefined;
                var req_len: usize = 0;
                while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                    var r: usize = 0;
                    if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return;
                    req_len += r;
                }
                var ws_key: []const u8 = "";
                var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
                while (lines.next()) |line| {
                    if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                        ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                        break;
                    }
                }
                const accept = ws.computeAcceptKey(ws_key);
                var resp_buf: [512]u8 = undefined;
                var w: std.Io.Writer = .fixed(&resp_buf);
                w.print(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ ws.subprotocol ++ "\r\n\r\n",
                    .{accept},
                ) catch return;
                mockTlsWrite(ssl, w.buffered()) catch return;

                var fbuf: [256]u8 = undefined;
                var reg: [9]u8 = undefined;
                reg[0] = ws.frame_registered;
                std.mem.writeInt(u64, reg[1..9], 77, .big);
                mockTlsWrite(ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg)) catch return;

                // Read client's non-blocking v1 packet + client's Ping frame.
                var got_ping_payload: [125]u8 = undefined;
                var got_ping_len: usize = 0;
                var rx_frames: usize = 0;
                while (rx_frames < 2) : (rx_frames += 1) {
                    var hdr: [2]u8 = undefined;
                    mockTlsReadExact(ssl, &hdr) catch return;
                    const op: u4 = @truncate(hdr[0] & 0x0F);
                    const plen: usize = hdr[1] & 0x7F;
                    var mask_k: [4]u8 = undefined;
                    mockTlsReadExact(ssl, &mask_k) catch return;
                    var pay: [128]u8 = undefined;
                    mockTlsReadExact(ssl, pay[0..plen]) catch return;
                    for (0..plen) |bi| pay[bi] ^= mask_k[bi & 3];
                    if (op == ws.opcode_binary) {
                        if (plen >= 41 and pay[0] == ws.frame_send and std.mem.eql(u8, pay[41..plen], "nb-hello")) {
                            got_msg.* = true;
                        }
                    } else if (op == ws.opcode_ping) {
                        @memcpy(got_ping_payload[0..plen], pay[0..plen]);
                        got_ping_len = plen;
                    }
                }

                // Coalesce 4 WS frames into ONE single TLS record:
                // 1) Server Ping (client must auto-reply Pong non-blockingly)
                // 2) Packet #1 ("f1")
                // 3) Packet #2 ("f2")
                // 4) Pong matching client's Ping
                var coal: [512]u8 = undefined;
                var pos: usize = 0;
                const s_ping = buildMockServerWsFrame(&fbuf, true, ws.opcode_ping, "srv-ping");
                @memcpy(coal[pos .. pos + s_ping.len], s_ping);
                pos += s_ping.len;

                var d1: [43]u8 = undefined;
                d1[0] = ws.frame_deliver;
                @memcpy(d1[1..33], &peer.bytes);
                std.mem.writeInt(u64, d1[33..41], 11, .big);
                @memcpy(d1[41..43], "f1");
                const f1 = buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &d1);
                @memcpy(coal[pos .. pos + f1.len], f1);
                pos += f1.len;

                var d2: [43]u8 = undefined;
                d2[0] = ws.frame_deliver;
                @memcpy(d2[1..33], &peer.bytes);
                std.mem.writeInt(u64, d2[33..41], 12, .big);
                @memcpy(d2[41..43], "f2");
                const f2 = buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &d2);
                @memcpy(coal[pos .. pos + f2.len], f2);
                pos += f2.len;

                const s_pong = buildMockServerWsFrame(&fbuf, true, ws.opcode_pong, got_ping_payload[0..got_ping_len]);
                @memcpy(coal[pos .. pos + s_pong.len], s_pong);
                pos += s_pong.len;

                mockTlsWrite(ssl, coal[0..pos]) catch return;

                // Verify client's automatic non-blocking Pong reply to our Server Ping!
                var phdr: [2]u8 = undefined;
                mockTlsReadExact(ssl, &phdr) catch return;
                const pop: u4 = @truncate(phdr[0] & 0x0F);
                const pplen: usize = phdr[1] & 0x7F;
                var pmask: [4]u8 = undefined;
                mockTlsReadExact(ssl, &pmask) catch return;
                var ppay: [128]u8 = undefined;
                mockTlsReadExact(ssl, ppay[0..pplen]) catch return;
                for (0..pplen) |bi| ppay[bi] ^= pmask[bi & 3];
                if (pop == ws.opcode_pong and std.mem.eql(u8, ppay[0..pplen], "srv-ping")) {
                    got_pong.* = true;
                }

                // Send clean WS Close frame.
                const cframe = buildMockServerWsFrame(&fbuf, true, ws.opcode_close, "");
                mockTlsWrite(ssl, cframe) catch return;
            }
        }.run, .{ &tcp_srv, io, sctx, peer_b, &seen_client_pong, &seen_client_msg });

        const cli = try Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .role = .dialer,
            .timeout_ms = 3000,
        }, &cli_bundle);
        defer cli.close();
        cli.prepareNonBlockForReactor();

        const nb_end = try cli.queueSendToRouteNonBlock(peer_b, 88, "nb-hello");
        try std.testing.expect(nb_end > 0);
        try cli.queuePingNonBlock();
        while (cli.wantsWrite()) {
            _ = try cli.flushTxNonBlock();
            try io.sleep(.fromMilliseconds(1), .awake);
        }

        // Wait until the single coalesced TLS record arrives on the socket, then verify
        // server Ping returns `.control` (counted toward per-turn budget!), `hasBufferedInput()`
        // stays `true`, and frames 1, 2, + matching Pong drain with `sock_readable = false`!
        var wsig = try wake.WakeSignal.init();
        defer wsig.deinit();
        const dl_wait = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        var got_srv_ping = false;
        while (!got_srv_ping) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl_wait) return error.DeadlineExceeded;
            const out = wsig.waitSocket(io, cli.socketHandle(), true, cli.wantsWrite(), 20);
            if (out.socket_writable) _ = try cli.flushTxNonBlock();
            if (out.socket_readable or cli.hasBufferedInput()) {
                switch (try cli.stepRecvNonBlock(out.socket_readable)) {
                    .control => got_srv_ping = true,
                    .need_more => {},
                    else => return error.TestUnexpectedResult,
                }
            }
        }
        // Frames 1, 2, + Pong MUST still be buffered in memory even without another socket read!
        try std.testing.expect(cli.hasBufferedInput());
        switch (try cli.stepRecvNonBlock(false)) {
            .event => |ev| {
                try std.testing.expectEqual(@as(u64, 11), ev.packet.route_id);
                try std.testing.expectEqualStrings("f1", ev.packet.data);
            },
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(cli.hasBufferedInput());
        switch (try cli.stepRecvNonBlock(false)) {
            .event => |ev| {
                try std.testing.expectEqual(@as(u64, 12), ev.packet.route_id);
                try std.testing.expectEqualStrings("f2", ev.packet.data);
            },
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expect(cli.hasBufferedInput());
        switch (try cli.stepRecvNonBlock(false)) {
            .pong => {},
            else => return error.TestUnexpectedResult,
        }
        // Ensure automatic Pong reply flushes cleanly to server, then receive WS Close -> RelayClosed.
        while (cli.wantsWrite()) {
            _ = try cli.flushTxNonBlock();
            try io.sleep(.fromMilliseconds(1), .awake);
        }
        var saw_close = false;
        while (!saw_close) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl_wait) return error.DeadlineExceeded;
            const out = wsig.waitSocket(io, cli.socketHandle(), true, cli.wantsWrite(), 20);
            if (out.socket_readable or cli.hasBufferedInput()) {
                const step_res = cli.stepRecvNonBlock(out.socket_readable);
                if (step_res) |ok_out| {
                    if (ok_out != .need_more) return error.TestUnexpectedResult;
                } else |err| {
                    try std.testing.expectEqual(error.RelayClosed, err);
                    saw_close = true;
                }
            }
        }
        try g.await(io);
        try std.testing.expect(seen_client_msg);
        try std.testing.expect(seen_client_pong);
    }

    // --- 10. Phase C regression: split WS header & partial 126-extended header across delayed TLS records ---
    //         MUST NOT report `hasBufferedInput() == true` or busy-spin during delay; delivers immediately on tail!
    {
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX, peer: PeerId) void {
                const conn = ts.accept(my_io) catch return;
                defer conn.close(my_io);
                const ssl = c.SSL_new(ctx) orelse return;
                defer c.SSL_free(ssl);
                const sock_fd: c_int = if (builtin.os.tag == .windows)
                    @intCast(@intFromPtr(conn.socket.handle))
                else
                    conn.socket.handle;
                if (c.SSL_set_fd(ssl, sock_fd) != 1) return;
                if (c.SSL_accept(ssl) != 1) return;

                var req: [4096]u8 = undefined;
                var req_len: usize = 0;
                while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                    var r: usize = 0;
                    if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return;
                    req_len += r;
                }
                var ws_key: []const u8 = "";
                var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
                while (lines.next()) |line| {
                    if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                        ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                        break;
                    }
                }
                const accept = ws.computeAcceptKey(ws_key);
                var resp_buf: [512]u8 = undefined;
                var w: std.Io.Writer = .fixed(&resp_buf);
                w.print(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ ws.subprotocol ++ "\r\n\r\n",
                    .{accept},
                ) catch return;
                mockTlsWrite(ssl, w.buffered()) catch return;

                var fbuf: [512]u8 = undefined;
                var reg: [9]u8 = undefined;
                reg[0] = ws.frame_registered;
                std.mem.writeInt(u64, reg[1..9], 78, .big);
                mockTlsWrite(ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg)) catch return;

                // Build a 160-byte payload (>= 126 so WS uses a 4-byte extended header).
                var body: [41 + 160]u8 = undefined;
                body[0] = ws.frame_deliver;
                @memcpy(body[1..33], &peer.bytes);
                std.mem.writeInt(u64, body[33..41], 42, .big);
                @memset(body[41..], 'Z');
                const frame = buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &body);

                // Split 1: single 1st byte of WS header in its own TLS record, then sleep 80ms!
                mockTlsWrite(ssl, frame[0..1]) catch return;
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};

                // Split 2: next 2 bytes (partial 4-byte extended header, 3/4 bytes total), then sleep 80ms!
                mockTlsWrite(ssl, frame[1..3]) catch return;
                my_io.sleep(.fromMilliseconds(80), .awake) catch {};

                // Split 3: 4th header byte + half payload (incomplete payload), then sleep 60ms!
                mockTlsWrite(ssl, frame[3..80]) catch return;
                my_io.sleep(.fromMilliseconds(60), .awake) catch {};

                // Split 4: remaining tail -> frame must deliver immediately!
                mockTlsWrite(ssl, frame[80..]) catch return;
            }
        }.run, .{ &tcp_srv, io, sctx, peer_b });

        const cli = try Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .role = .dialer,
            .timeout_ms = 3000,
        }, &cli_bundle);
        defer cli.close();
        cli.prepareNonBlockForReactor();

        var wsig = try wake.WakeSignal.init();
        defer wsig.deinit();
        const dl_wait = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        var loop_turns: usize = 0;
        var got_frame = false;
        while (!got_frame) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl_wait) return error.DeadlineExceeded;
            const wait_ms: ?u32 = if (cli.hasBufferedInput()) 0 else 500;
            const out = wsig.waitSocket(io, cli.socketHandle(), true, cli.wantsWrite(), wait_ms);
            loop_turns += 1;
            if (out.socket_writable) _ = try cli.flushTxNonBlock();
            if (out.socket_readable or cli.hasBufferedInput()) {
                switch (try cli.stepRecvNonBlock(out.socket_readable)) {
                    .event => |ev| {
                        try std.testing.expectEqual(@as(u64, 42), ev.packet.route_id);
                        try std.testing.expectEqual(@as(usize, 160), ev.packet.data.len);
                        got_frame = true;
                    },
                    .need_more => {
                        // Incomplete header/payload MUST NOT leave `hasBufferedInput() == true`!
                        try std.testing.expect(!cli.hasBufferedInput());
                    },
                    else => return error.TestUnexpectedResult,
                }
            }
        }
        // Only 4 split TLS records arrived (~4-8 socket wakes), NEVER hundreds/thousands of spin turns!
        try std.testing.expect(loop_turns <= 12);
        try g.await(io);
    }

    // --- 11. Phase C regression: partial TLS ciphertext record in `rbio` (`WANT_READ`) MUST NOT spin,
    //         and control-frame flood (Ping + unmatched Pong) + slow-reading server TX backpressure
    //         MUST obey per-item fairness budget, hard `max_tx_pending_bytes` cap, and zero spin! ---
    {
        // Set small SO_RCVBUF on the listening socket BEFORE handshake so TCP SYN/ACK advertises
        // a small window instead of 128 KiB auto-tuned loopback window!
        if (wake.is_posix) {
            var rcv_sz: c_int = 4096;
            _ = std.c.setsockopt(tcp_srv.socket.handle, std.c.SOL.SOCKET, std.c.SO.RCVBUF, @ptrCast(&rcv_sz), @sizeOf(c_int));
        }
        var tx_filled_ev = std.Io.Event.unset;
        var server_resume_read = std.Io.Event.unset;
        var server_pongs_seen = std.atomic.Value(usize).init(0);
        var server_data_seen = std.atomic.Value(usize).init(0);
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(
                ts: *std.Io.net.Server,
                my_io: std.Io,
                ctx: *c.SSL_CTX,
                peer: PeerId,
                tx_filled: *std.Io.Event,
                resume_ev: *std.Io.Event,
                pongs_seen: *std.atomic.Value(usize),
                data_seen: *std.atomic.Value(usize),
            ) void {
                const conn = ts.accept(my_io) catch return;
                defer conn.close(my_io);
                if (wake.is_posix) {
                    var rcv_sz: c_int = 4096;
                    _ = std.c.setsockopt(conn.socket.handle, std.c.SOL.SOCKET, std.c.SO.RCVBUF, @ptrCast(&rcv_sz), @sizeOf(c_int));
                }
                const ssl = c.SSL_new(ctx) orelse return;
                defer c.SSL_free(ssl);
                const sock_fd: c_int = if (builtin.os.tag == .windows)
                    @intCast(@intFromPtr(conn.socket.handle))
                else
                    conn.socket.handle;
                if (c.SSL_set_fd(ssl, sock_fd) != 1) return;
                if (c.SSL_accept(ssl) != 1) return;

                var req: [4096]u8 = undefined;
                var req_len: usize = 0;
                while (std.mem.indexOf(u8, req[0..req_len], "\r\n\r\n") == null) {
                    var r: usize = 0;
                    if (c.SSL_read_ex(ssl, req[req_len..].ptr, req.len - req_len, &r) != 1 or r == 0) return;
                    req_len += r;
                }
                var ws_key: []const u8 = "";
                var lines = std.mem.splitSequence(u8, req[0..req_len], "\r\n");
                while (lines.next()) |line| {
                    if (std.ascii.startsWithIgnoreCase(line, "Sec-WebSocket-Key:")) {
                        ws_key = std.mem.trim(u8, line["Sec-WebSocket-Key:".len..], " \t");
                        break;
                    }
                }
                const accept = ws.computeAcceptKey(ws_key);
                var resp_buf: [512]u8 = undefined;
                var w: std.Io.Writer = .fixed(&resp_buf);
                w.print(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ ws.subprotocol ++ "\r\n\r\n",
                    .{accept},
                ) catch return;
                mockTlsWrite(ssl, w.buffered()) catch return;

                var fbuf: [256]u8 = undefined;
                var reg: [9]u8 = undefined;
                reg[0] = ws.frame_registered;
                std.mem.writeInt(u64, reg[1..9], 79, .big);
                mockTlsWrite(ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg)) catch return;

                // Wait until client has filled client->server TCP buffers (with server NOT reading!),
                // then push 450 max-size (125 B) Server Pings + 20 unmatched Pongs + 1 trailing `END`
                // while client drains RX so server->client TCP flow control can never deadlock!
                tx_filled.waitUncancelable(my_io);
                const ping_payload: [125]u8 = @splat('P');
                var sent_burst_buf: [160]u8 = undefined;
                for (0..520) |_| {
                    const pf = buildMockServerWsFrame(&sent_burst_buf, true, ws.opcode_ping, &ping_payload);
                    mockTlsWrite(ssl, pf) catch return;
                }
                for (0..20) |_| {
                    const up = buildMockServerWsFrame(&sent_burst_buf, true, ws.opcode_pong, "unmatched");
                    mockTlsWrite(ssl, up) catch return;
                }
                var tail_body: [44]u8 = undefined;
                tail_body[0] = ws.frame_deliver;
                @memcpy(tail_body[1..33], &peer.bytes);
                std.mem.writeInt(u64, tail_body[33..41], 55, .big);
                @memcpy(tail_body[41..44], "END");
                const tf = buildMockServerWsFrame(&sent_burst_buf, true, ws.opcode_binary, &tail_body);
                mockTlsWrite(ssl, tf) catch return;

                // Wait until client confirms TX backpressure and hard `wbio` bound, then drain all client frames!
                resume_ev.waitUncancelable(my_io);

                while (true) {
                    var hdr: [2]u8 = undefined;
                    mockTlsReadExact(ssl, &hdr) catch break;
                    const op: u4 = @truncate(hdr[0] & 0x0F);
                    const len7: usize = hdr[1] & 0x7F;
                    var plen: usize = len7;
                    if (len7 == 126) {
                        var ext: [2]u8 = undefined;
                        mockTlsReadExact(ssl, &ext) catch break;
                        plen = std.mem.readInt(u16, &ext, .big);
                    }
                    var mask_k: [4]u8 = undefined;
                    mockTlsReadExact(ssl, &mask_k) catch break;
                    var left: usize = plen;
                    var scratch: [2048]u8 = undefined;
                    while (left > 0) {
                        const take = @min(left, scratch.len);
                        mockTlsReadExact(ssl, scratch[0..take]) catch break;
                        left -= take;
                    }
                    if (left > 0) break;
                    if (op == ws.opcode_pong) {
                        _ = pongs_seen.fetchAdd(1, .release);
                    } else if (op == ws.opcode_binary) {
                        _ = data_seen.fetchAdd(1, .release);
                    }
                    if (pongs_seen.load(.acquire) >= 520) break;
                }
            }
        }.run, .{ &tcp_srv, io, sctx, peer_b, &tx_filled_ev, &server_resume_read, &server_pongs_seen, &server_data_seen });
        defer {
            tx_filled_ev.set(io);
            server_resume_read.set(io);
        }

        const cli = try Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .role = .dialer,
            .timeout_ms = 3000,
        }, &cli_bundle);
        defer cli.close();
        cli.prepareNonBlockForReactor();

        // Part A: Inject a synthetic 5-byte incomplete TLS record header into `rbio` so
        // `BIO_ctrl_pending(rbio) > 0` while `SSL_read_ex` returns `SSL_ERROR_WANT_READ`,
        // verifying `hasBufferedInput() == false` (no spin on partial TLS record!).
        // (First check on a fresh empty `rbio` before reading the server's burst.)
        if (wake.is_posix) {
            var snd_sz: c_int = 4096;
            _ = std.c.setsockopt(cli.socketHandle(), std.c.SOL.SOCKET, std.c.SO.SNDBUF, @ptrCast(&snd_sz), @sizeOf(c_int));
        }

        // Fill BOTH client kernel SO_SNDBUF and server kernel SO_RCVBUF until `wantsWrite()`
        // remains true even after loopback TCP drains in-flight segments into the server's recv buffer.
        var filler: [1024]u8 = @splat(0xAB);
        var queued_data: usize = 0;
        var last_end_offset: u64 = 0;
        var steady_stalls: usize = 0;
        while (steady_stalls < 15 and queued_data < 4096) {
            if (!cli.wantsWrite()) {
                last_end_offset = try cli.queueSendToRouteNonBlock(peer_b, 90, &filler);
                queued_data += 1;
                steady_stalls = 0;
            } else {
                try io.sleep(.fromMilliseconds(10), .awake);
                if (try cli.flushTxNonBlock()) {
                    steady_stalls = 0;
                } else {
                    steady_stalls += 1;
                }
            }
        }
        try std.testing.expect(cli.wantsWrite());
        // Last queued frame is still buffered in local `tx_out_buf`/`wbio`: cumulative TCP bytes sent
        // MUST remain strictly below `last_end_offset` until local TCP actually accepts the tail byte!
        try std.testing.expect(cli.txTcpBytesSent() < last_end_offset);
        // Additional data send while backpressured MUST reject with `WouldBlock` and keep `txPendingBytes()` bounded!
        try std.testing.expectError(error.WouldBlock, cli.queueSendToRouteNonBlock(peer_b, 90, &filler));
        try std.testing.expectError(error.WouldBlock, cli.queuePingNonBlock());
        try std.testing.expect(cli.txPendingBytes() <= Client.max_tx_pending_bytes);
        tx_filled_ev.set(io);

        // Now step RX while TCP TX is backed up: every Ping / unmatched Pong MUST return `.control`
        // (counted 1-for-1 toward per-turn budget), `txPendingBytes()` MUST NEVER exceed `max_tx_pending_bytes`,
        // and once `wbio` reaches `max_tx_pending_bytes`, `rx_blocked` MUST flip to `.want_write`
        // with `wantsRead() == false` and `hasBufferedInput() == false` (zero POLLIN spin!).
        var wsig = try wake.WakeSignal.init();
        defer wsig.deinit();
        var ctrl_items: usize = 0;
        var saw_end = false;
        var hit_want_write_pause = false;
        const pause_dl = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        while (ctrl_items < 540 and !hit_want_write_pause) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= pause_dl) break;
            const wait_ms: ?u32 = if (cli.hasBufferedInput()) 0 else 50;
            const out = wsig.waitSocket(io, cli.socketHandle(), cli.wantsRead(), false, wait_ms);
            if (!out.socket_readable and !cli.hasBufferedInput()) continue;
            const step = try cli.stepRecvNonBlock(out.socket_readable);
            try std.testing.expect(cli.txPendingBytes() <= Client.max_tx_pending_bytes);
            switch (step) {
                .control => {
                    ctrl_items += 1;
                    if (!cli.wantsRead()) {
                        hit_want_write_pause = true;
                        try std.testing.expect(!cli.hasBufferedInput());
                        try std.testing.expect(cli.pending_pong_len != null);
                        const before_pending = cli.txPendingBytes();
                        // Further RX step while paused on WANT_WRITE MUST return `.need_more` with 0 growth!
                        try std.testing.expectEqual(StepRecvOutcome.need_more, try cli.stepRecvNonBlock(false));
                        try std.testing.expectEqual(before_pending, cli.txPendingBytes());
                    }
                },
                .need_more => {
                    try std.testing.expect(!cli.hasBufferedInput());
                    continue;
                },
                .event => |ev| {
                    try std.testing.expectEqual(@as(u64, 55), ev.packet.route_id);
                    saw_end = true;
                    break;
                },
                .pong => return error.TestUnexpectedResult,
            }
        }
        try std.testing.expect(hit_want_write_pause);
        try std.testing.expect(ctrl_items > 0 and ctrl_items < 520);
        try std.testing.expect(cli.txPendingBytes() <= Client.max_tx_pending_bytes);

        // Resume the slow server and verify ALL partial writes, ALL 450 Pongs (including deferred!),
        // ALL 20 unmatched Pongs, and the trailing `END` packet complete cleanly with zero spin!
        server_resume_read.set(io);
        const dl_done = std.Io.Clock.awake.now(io).nanoseconds + 5 * std.time.ns_per_s;
        while (!saw_end or cli.wantsWrite()) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl_done) return error.DeadlineExceeded;
            const wait_ms: ?u32 = if (cli.hasBufferedInput()) 0 else 50;
            const out = wsig.waitSocket(io, cli.socketHandle(), cli.wantsRead(), cli.wantsWrite(), wait_ms);
            const was_want_write = !cli.wantsRead();
            var unblocked = false;
            if (out.socket_writable) {
                if (try cli.flushTxNonBlock()) {
                    if (was_want_write and cli.wantsRead()) unblocked = true;
                }
            }
            if (out.socket_readable or unblocked or cli.hasBufferedInput()) {
                const step = try cli.stepRecvNonBlock(out.socket_readable or unblocked);
                try std.testing.expect(cli.txPendingBytes() <= Client.max_tx_pending_bytes);
                switch (step) {
                    .control => ctrl_items += 1,
                    .event => |ev| {
                        try std.testing.expectEqual(@as(u64, 55), ev.packet.route_id);
                        try std.testing.expectEqualStrings("END", ev.packet.data);
                        saw_end = true;
                    },
                    .need_more => try std.testing.expect(!cli.hasBufferedInput()),
                    .pong => return error.TestUnexpectedResult,
                }
            }
        }
        // All 520 Server Pings + 20 unmatched Pongs were individually accounted as `.control`,
        // and the stalled frame's tail byte has now been handed to local TCP!
        try std.testing.expect(cli.txTcpBytesSent() >= last_end_offset);
        try std.testing.expectEqual(@as(usize, 540), ctrl_items);
        try g.await(io);
        try std.testing.expectEqual(@as(usize, 520), server_pongs_seen.load(.acquire));
        try std.testing.expect(server_data_seen.load(.acquire) == queued_data);

        // Part B: Verify incomplete TLS ciphertext in `rbio` (`WANT_READ`) sets `rx_blocked = .want_read`
        // so `hasBufferedInput() == false` (no spin on half-received TLS record!).
        const partial_tls_hdr = [_]u8{ 0x17, 0x03, 0x03, 0x00, 0x40, 0xde, 0xad };
        try std.testing.expect(c.BIO_write(cli.rbio, &partial_tls_hdr, partial_tls_hdr.len) == partial_tls_hdr.len);
        try std.testing.expect(c.BIO_ctrl_pending(cli.rbio) > 0);
        try std.testing.expectEqual(StepRecvOutcome.need_more, try cli.stepRecvNonBlock(false));
        try std.testing.expect(!cli.hasBufferedInput());
    }
}

const CfMockConn = struct {
    stream: std.Io.net.Stream,
    ssl: *c.SSL,
    req_buf: [4096]u8 = undefined,
    req_len: usize = 0,

    fn reqSlice(self: *const CfMockConn) []const u8 {
        return self.req_buf[0..self.req_len];
    }

    fn headerValue(self: *const CfMockConn, name: []const u8) ?[]const u8 {
        var lines = std.mem.splitSequence(u8, self.reqSlice(), "\r\n");
        _ = lines.next();
        while (lines.next()) |line| {
            if (line.len == 0) break;
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const k = std.mem.trim(u8, line[0..colon], " \t");
            if (std.ascii.eqlIgnoreCase(k, name)) {
                return std.mem.trim(u8, line[colon + 1 ..], " \t");
            }
        }
        return null;
    }

    fn requestPath(self: *const CfMockConn) ?[]const u8 {
        var lines = std.mem.splitSequence(u8, self.reqSlice(), "\r\n");
        const first = lines.next() orelse return null;
        if (!std.mem.startsWith(u8, first, "GET ")) return null;
        const rest = first["GET ".len..];
        const sp = std.mem.indexOfScalar(u8, rest, ' ') orelse return null;
        return rest[0..sp];
    }

    fn deinit(self: *CfMockConn, io: std.Io) void {
        c.SSL_free(self.ssl);
        self.stream.close(io);
    }
};

fn acceptCfMockUpgrade(
    tcp_srv: *std.Io.net.Server,
    io: std.Io,
    sctx: *c.SSL_CTX,
    echo_subproto: []const u8,
    echo_scope_hex: ?[]const u8,
) !CfMockConn {
    const conn = try tcp_srv.accept(io);
    errdefer conn.close(io);

    const ssl = c.SSL_new(sctx) orelse return error.OpenSslError;
    errdefer c.SSL_free(ssl);
    const sock_fd: c_int = if (builtin.os.tag == .windows)
        @intCast(@intFromPtr(conn.socket.handle))
    else
        conn.socket.handle;
    if (c.SSL_set_fd(ssl, sock_fd) != 1) return error.OpenSslError;
    if (c.SSL_accept(ssl) != 1) return error.HandshakeFailed;

    var out = CfMockConn{ .stream = conn, .ssl = ssl };
    while (std.mem.indexOf(u8, out.req_buf[0..out.req_len], "\r\n\r\n") == null) {
        var r: usize = 0;
        if (c.SSL_read_ex(ssl, out.req_buf[out.req_len..].ptr, out.req_buf.len - out.req_len, &r) != 1 or r == 0) {
            return error.Eof;
        }
        out.req_len += r;
    }

    const ws_key = out.headerValue("Sec-WebSocket-Key") orelse return error.MissingKey;
    const accept = ws.computeAcceptKey(ws_key);
    var resp_buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&resp_buf);
    try w.print(
        "HTTP/1.1 101 Switching Protocols\r\n" ++
            "Upgrade: websocket\r\n" ++
            "Connection: Upgrade\r\n" ++
            "Sec-WebSocket-Accept: {s}\r\n" ++
            "Sec-WebSocket-Protocol: {s}\r\n",
        .{ accept, echo_subproto },
    );
    if (echo_scope_hex) |scope_hex| {
        try w.print("X-Octoii-Relay-Scope: {s}\r\n", .{scope_hex});
    }
    try w.writeAll("\r\n");
    try mockTlsWrite(ssl, w.buffered());
    return out;
}

fn sendCfChallenge(ssl: *c.SSL, challenge: [32]u8, deadline_ms: u64) !void {
    var payload: [cloudflare_auth.auth_challenge_frame_bytes]u8 = undefined;
    payload[0] = cloudflare_auth.frame_auth_challenge;
    @memcpy(payload[1..33], &challenge);
    std.mem.writeInt(u64, payload[33..41], deadline_ms, .big);
    var fbuf: [128]u8 = undefined;
    try mockTlsWrite(ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &payload));
}

fn sendCfRegError(ssl: *c.SSL, http_code: u16) !void {
    var payload: [3]u8 = .{ cloudflare_auth.frame_reg_error, 0, 0 };
    std.mem.writeInt(u16, payload[1..3], http_code, .big);
    var fbuf: [64]u8 = undefined;
    try mockTlsWrite(ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &payload));
}

test "relay_client: cloudflare backend authenticated handshake for all 4 roles (control, managed_listener, scoped_dialer, invite_dialer)" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var srv_cert = try MockServerCert.create("DNS:localhost,IP:127.0.0.1");
    defer srv_cert.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ca_path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const suffix = "/cf-auth-ca.pem";
    const tmp_path_len = try tmp.dir.realPath(io, ca_path_buf[0 .. ca_path_buf.len - suffix.len - 1]);
    @memcpy(ca_path_buf[tmp_path_len .. tmp_path_len + suffix.len], suffix);
    ca_path_buf[tmp_path_len + suffix.len] = 0;
    const ca_path_z: [:0]const u8 = ca_path_buf[0 .. tmp_path_len + suffix.len :0];
    try srv_cert.writePemTo(ca_path_z);

    // Cloudflare edge TLS 1.3 server: no mTLS client cert requested; identity proven via 0x81/0x82.
    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    _ = c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION);
    _ = c.SSL_CTX_use_certificate(sctx, srv_cert.cert);
    _ = c.SSL_CTX_use_PrivateKey(sctx, srv_cert.pkey);
    c.SSL_CTX_set_verify(sctx, c.SSL_VERIFY_NONE, null);

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const srv_addr = tcp_srv.socket.address;
    const srv_port = srv_addr.getPort();

    const host_id = try identity.Identity.fromSeed(@splat(0x41));
    var host_bundle = try openssl.createSelfSignedCert(host_id, .{});
    defer host_bundle.deinit();

    const dialer_id = try identity.Identity.fromSeed(@splat(0x42));
    var dialer_bundle = try openssl.createSelfSignedCert(dialer_id, .{});
    defer dialer_bundle.deinit();

    const host_peer = host_id.peerId();
    const dialer_peer = dialer_id.peerId();
    var expected_path_buf: [cloudflare_auth.host_path_bytes]u8 = undefined;
    const expected_path = cloudflare_auth.formatHostPath(&expected_path_buf, host_peer);
    var host_hex_buf: [64]u8 = undefined;
    const host_hex = relay_control.formatHex32Lower(host_peer.bytes, &host_hex_buf);
    var expected_auth_buf: [64]u8 = undefined;
    const expected_authority = try cloudflare_auth.formatAuthority(&expected_auth_buf, "LocalHost", srv_port);

    const bind_nonce: [32]u8 = @splat(0x6b);
    const claim_secret: [32]u8 = @splat(0x8d);
    const claim_hash = relay_control.hashInviteClaimSecret(claim_secret);
    var claim_hex_buf: [64]u8 = undefined;
    const claim_hex = relay_control.formatHex32Lower(claim_secret, &claim_hex_buf);
    var nonce_hex_buf: [64]u8 = undefined;
    const nonce_hex = relay_control.formatHex32Lower(bind_nonce, &nonce_hex_buf);

    const now_unix_ms: u64 = @intCast(@divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_ms));
    const deadline_ms: u64 = now_unix_ms + 30_000;

    // --- 1. Managed Host pair: control (role=2) + managed_listener (role=0) ---
    {
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(
                srv: *std.Io.net.Server,
                my_io: std.Io,
                ctx: *c.SSL_CTX,
                exp_path: []const u8,
                exp_authority: []const u8,
                exp_host: PeerId,
                exp_nonce: [32]u8,
                exp_nonce_hex: []const u8,
                dl_ms: u64,
            ) void {
                // Control socket
                var ctrl = acceptCfMockUpgrade(srv, my_io, ctx, relay_control.control_subprotocol, null) catch unreachable;
                defer ctrl.deinit(my_io);
                std.debug.assert(std.mem.eql(u8, ctrl.requestPath().?, exp_path));
                std.debug.assert(ctrl.headerValue(ws.role_header) == null);

                const ch_ctrl: [32]u8 = @splat(0xA1);
                sendCfChallenge(ctrl.ssl, ch_ctrl, dl_ms) catch unreachable;
                var pbuf: [256]u8 = undefined;
                const fr_ctrl = readMaskedClientWsFrame(ctrl.ssl, &pbuf) catch unreachable;
                std.debug.assert(fr_ctrl.opcode == ws.opcode_binary);
                const verified_ctrl = cloudflare_auth.verifyAuthProofForTest(
                    pbuf[0..fr_ctrl.len],
                    exp_path,
                    exp_authority,
                    .control,
                    exp_host,
                    ch_ctrl,
                    dl_ms,
                    @splat(0),
                ) catch unreachable;
                std.debug.assert(verified_ctrl.eql(exp_host));

                var hello_buf: [relay_control.hello_frame_bytes]u8 = undefined;
                const hello_msg = relay_control.encodeHello(&hello_buf, .{
                    .flags = relay_control.cap_required_f2,
                    .max_contacts = 64,
                    .binding_nonce = exp_nonce,
                }) catch unreachable;
                var fbuf: [128]u8 = undefined;
                mockTlsWrite(ctrl.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, hello_msg)) catch unreachable;

                // Managed listener data socket
                var data = acceptCfMockUpgrade(srv, my_io, ctx, ws.subprotocol, null) catch unreachable;
                defer data.deinit(my_io);
                std.debug.assert(std.mem.eql(u8, data.requestPath().?, exp_path));
                std.debug.assert(std.mem.eql(u8, data.headerValue(ws.role_header).?, "listener"));
                std.debug.assert(std.mem.eql(u8, data.headerValue(relay_control.control_bind_header).?, exp_nonce_hex));

                const ch_data: [32]u8 = @splat(0xA2);
                sendCfChallenge(data.ssl, ch_data, dl_ms) catch unreachable;
                const fr_data = readMaskedClientWsFrame(data.ssl, &pbuf) catch unreachable;
                std.debug.assert(fr_data.opcode == ws.opcode_binary);
                const verified_data = cloudflare_auth.verifyAuthProofForTest(
                    pbuf[0..fr_data.len],
                    exp_path,
                    exp_authority,
                    .managed_listener,
                    exp_host,
                    ch_data,
                    dl_ms,
                    exp_nonce,
                ) catch unreachable;
                std.debug.assert(verified_data.eql(exp_host));

                var reg_msg: [9]u8 = @splat(0);
                reg_msg[0] = ws.frame_registered;
                mockTlsWrite(data.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg_msg)) catch unreachable;

                var bound_buf: [relay_control.bound_frame_bytes]u8 = undefined;
                const bound_msg = relay_control.encodeBound(&bound_buf, 777) catch unreachable;
                mockTlsWrite(ctrl.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, bound_msg)) catch unreachable;
            }
        }.run, .{ &tcp_srv, io, sctx, expected_path, expected_authority, host_peer, bind_nonce, nonce_hex, deadline_ms });

        const pair = try Client.openManagedHostPairCancelablePinned(
            alloc,
            io,
            .{
                .address = srv_addr,
                .server_name = "LocalHost",
                .ca_file = ca_path_z,
                .backend = .cloudflare,
                .timeout_ms = 3000,
            },
            &host_bundle,
            null,
            null,
            null,
        );
        defer pair.control.close();
        defer pair.data.close();

        try std.testing.expectEqual(@as(u64, 777), pair.bound_lease_id);
        try std.testing.expectEqual(@as(u32, 64), pair.max_contacts);
        try std.testing.expect(pair.supports_invites);
        try std.testing.expectEqual(@as(u64, 0), pair.data.routeId());
        // Verify single-use binding nonce was wiped from control_hello after binding.
        try std.testing.expect(relay_control.isAllZero32(pair.control.control_hello.?.binding_nonce));
        try g.await(io);
    }

    // --- 2. Scoped dialer (role=1) & Invite dialer (role=3) ---
    {
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(
                srv: *std.Io.net.Server,
                my_io: std.Io,
                ctx: *c.SSL_CTX,
                exp_path: []const u8,
                exp_authority: []const u8,
                exp_host: PeerId,
                exp_host_hex: []const u8,
                exp_dialer: PeerId,
                exp_claim_hex: []const u8,
                exp_claim_hash: [32]u8,
                dl_ms: u64,
            ) void {
                // Scoped dialer
                {
                    var d = acceptCfMockUpgrade(srv, my_io, ctx, ws.subprotocol, exp_host_hex) catch unreachable;
                    defer d.deinit(my_io);
                    std.debug.assert(std.mem.eql(u8, d.requestPath().?, exp_path));
                    std.debug.assert(std.mem.eql(u8, d.headerValue(ws.role_header).?, "dialer"));
                    std.debug.assert(std.mem.eql(u8, d.headerValue(relay_control.target_header).?, exp_host_hex));
                    std.debug.assert(d.headerValue(relay_control.invite_claim_header) == null);

                    const ch: [32]u8 = @splat(0xB1);
                    sendCfChallenge(d.ssl, ch, dl_ms) catch unreachable;
                    var pbuf: [256]u8 = undefined;
                    const fr = readMaskedClientWsFrame(d.ssl, &pbuf) catch unreachable;
                    const verified = cloudflare_auth.verifyAuthProofForTest(
                        pbuf[0..fr.len],
                        exp_path,
                        exp_authority,
                        .scoped_dialer,
                        exp_host,
                        ch,
                        dl_ms,
                        @splat(0),
                    ) catch unreachable;
                    std.debug.assert(verified.eql(exp_dialer));

                    var reg_msg: [9]u8 = undefined;
                    reg_msg[0] = ws.frame_registered;
                    std.mem.writeInt(u64, reg_msg[1..9], 19, .big);
                    var fbuf: [64]u8 = undefined;
                    mockTlsWrite(d.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg_msg)) catch unreachable;
                }
                // Invite dialer
                {
                    var inv = acceptCfMockUpgrade(srv, my_io, ctx, ws.subprotocol, exp_host_hex) catch unreachable;
                    defer inv.deinit(my_io);
                    std.debug.assert(std.mem.eql(u8, inv.requestPath().?, exp_path));
                    std.debug.assert(std.mem.eql(u8, inv.headerValue(ws.role_header).?, "dialer"));
                    std.debug.assert(std.mem.eql(u8, inv.headerValue(relay_control.target_header).?, exp_host_hex));
                    std.debug.assert(std.mem.eql(u8, inv.headerValue(relay_control.invite_claim_header).?, exp_claim_hex));

                    const ch: [32]u8 = @splat(0xB2);
                    sendCfChallenge(inv.ssl, ch, dl_ms) catch unreachable;
                    var pbuf: [256]u8 = undefined;
                    const fr = readMaskedClientWsFrame(inv.ssl, &pbuf) catch unreachable;
                    const verified = cloudflare_auth.verifyAuthProofForTest(
                        pbuf[0..fr.len],
                        exp_path,
                        exp_authority,
                        .invite_dialer,
                        exp_host,
                        ch,
                        dl_ms,
                        exp_claim_hash,
                    ) catch unreachable;
                    std.debug.assert(verified.eql(exp_dialer));

                    var reg_msg: [9]u8 = undefined;
                    reg_msg[0] = ws.frame_registered;
                    std.mem.writeInt(u64, reg_msg[1..9], ws.route_id_invite_flag | 23, .big);
                    var fbuf: [64]u8 = undefined;
                    mockTlsWrite(inv.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg_msg)) catch unreachable;
                }
            }
        }.run, .{ &tcp_srv, io, sctx, expected_path, expected_authority, host_peer, host_hex, dialer_peer, claim_hex, claim_hash, deadline_ms });

        const scoped = try Client.openWithModeCancelablePinned(
            alloc,
            io,
            .{
                .address = srv_addr,
                .server_name = "LocalHost",
                .ca_file = ca_path_z,
                .backend = .cloudflare,
                .timeout_ms = 3000,
            },
            &dialer_bundle,
            null,
            null,
            null,
            .{ .scoped_dialer = host_peer },
            null,
        );
        defer scoped.close();
        try std.testing.expectEqual(@as(u64, 19), scoped.routeId());

        const invite = try Client.openWithModeCancelablePinned(
            alloc,
            io,
            .{
                .address = srv_addr,
                .server_name = "LocalHost",
                .ca_file = ca_path_z,
                .backend = .cloudflare,
                .timeout_ms = 3000,
            },
            &dialer_bundle,
            null,
            null,
            null,
            .{ .invite_dialer = .{ .target = host_peer, .claim_secret = claim_secret } },
            null,
        );
        defer invite.close();
        try std.testing.expectEqual(ws.route_id_invite_flag | 23, invite.routeId());
        try std.testing.expect(relay_control.isAllZero32(invite.mode.invite_dialer.claim_secret));
        try g.await(io);
    }
}

test "relay_client: cloudflare backend rejection paths (static, custom path, missing scope, expired 0x81, 0x84 codes)" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var srv_cert = try MockServerCert.create("DNS:localhost,IP:127.0.0.1");
    defer srv_cert.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ca_path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const suffix = "/cf-neg-ca.pem";
    const tmp_path_len = try tmp.dir.realPath(io, ca_path_buf[0 .. ca_path_buf.len - suffix.len - 1]);
    @memcpy(ca_path_buf[tmp_path_len .. tmp_path_len + suffix.len], suffix);
    ca_path_buf[tmp_path_len + suffix.len] = 0;
    const ca_path_z: [:0]const u8 = ca_path_buf[0 .. tmp_path_len + suffix.len :0];
    try srv_cert.writePemTo(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    _ = c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION);
    _ = c.SSL_CTX_use_certificate(sctx, srv_cert.cert);
    _ = c.SSL_CTX_use_PrivateKey(sctx, srv_cert.pkey);
    c.SSL_CTX_set_verify(sctx, c.SSL_VERIFY_NONE, null);

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const srv_addr = tcp_srv.socket.address;

    const host_id = try identity.Identity.fromSeed(@splat(0x43));
    const dev_id = try identity.Identity.fromSeed(@splat(0x44));
    var dev_bundle = try openssl.createSelfSignedCert(dev_id, .{});
    defer dev_bundle.deinit();
    const host_peer = host_id.peerId();
    var host_hex_buf: [64]u8 = undefined;
    const host_hex = relay_control.formatHex32Lower(host_peer.bytes, &host_hex_buf);

    // 1. Pre-connect config rejections (zero TCP connect!)
    try std.testing.expectError(error.UnsupportedCapability, Client.open(alloc, io, .{
        .address = srv_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .role = .listener,
        .backend = .cloudflare,
    }, &dev_bundle));
    try std.testing.expectError(error.InvalidConfig, Client.openWithModeCancelablePinned(
        alloc,
        io,
        .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .path = "/custom-path",
            .backend = .cloudflare,
        },
        &dev_bundle,
        null,
        null,
        null,
        .{ .scoped_dialer = host_peer },
        null,
    ));

    const now_unix_ms: u64 = @intCast(@divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_ms));
    const future_dl_ms: u64 = now_unix_ms + 30_000;
    const past_dl_ms: u64 = now_unix_ms - 5_000;

    var client_sent_proof_on_expired = std.atomic.Value(bool).init(false);

    var g: std.Io.Group = .init;
    try g.concurrent(io, struct {
        fn run(
            srv: *std.Io.net.Server,
            my_io: std.Io,
            ctx: *c.SSL_CTX,
            h_hex: []const u8,
            fut_dl: u64,
            exp_dl: u64,
            saw_proof_expired: *std.atomic.Value(bool),
        ) void {
            // Case A: Missing X-Octoii-Relay-Scope on dialer 101 -> UnsupportedCapability
            {
                var c1 = acceptCfMockUpgrade(srv, my_io, ctx, ws.subprotocol, null) catch unreachable;
                c1.deinit(my_io);
            }
            // Case B: Expired 0x81 challenge -> client must reject without sending 0x82!
            {
                var c2 = acceptCfMockUpgrade(srv, my_io, ctx, ws.subprotocol, h_hex) catch unreachable;
                defer c2.deinit(my_io);
                sendCfChallenge(c2.ssl, @splat(0xC1), exp_dl) catch unreachable;
                var tmp_buf: [64]u8 = undefined;
                var r: usize = 0;
                if (c.SSL_read_ex(c2.ssl, &tmp_buf, tmp_buf.len, &r) == 1 and r > 0) {
                    saw_proof_expired.store(true, .release);
                }
            }
            // Case C: Malformed 0x81 (all-zero challenge) -> ProtocolError
            {
                var c3 = acceptCfMockUpgrade(srv, my_io, ctx, ws.subprotocol, h_hex) catch unreachable;
                defer c3.deinit(my_io);
                sendCfChallenge(c3.ssl, @splat(0), fut_dl) catch unreachable;
            }
            // Cases D-G: Post-0x82 0x84 error codes (403, 409, 501, 503) on data registration
            const codes = [_]u16{ 403, 409, 501, 503 };
            for (codes) |code| {
                var cx = acceptCfMockUpgrade(srv, my_io, ctx, ws.subprotocol, h_hex) catch unreachable;
                defer cx.deinit(my_io);
                sendCfChallenge(cx.ssl, @splat(0xC2), fut_dl) catch unreachable;
                var pbuf: [256]u8 = undefined;
                _ = readMaskedClientWsFrame(cx.ssl, &pbuf) catch unreachable;
                sendCfRegError(cx.ssl, code) catch unreachable;
            }
            // Case H: Post-0x82 0x84 (409) on control channel before 0x10 CTRL_HELLO
            {
                var cc = acceptCfMockUpgrade(srv, my_io, ctx, relay_control.control_subprotocol, null) catch unreachable;
                defer cc.deinit(my_io);
                sendCfChallenge(cc.ssl, @splat(0xC3), fut_dl) catch unreachable;
                var pbuf: [256]u8 = undefined;
                _ = readMaskedClientWsFrame(cc.ssl, &pbuf) catch unreachable;
                sendCfRegError(cc.ssl, 409) catch unreachable;
            }
            // Case I: Pre-0x81 0x84 (503) directly after 101
            {
                var ci = acceptCfMockUpgrade(srv, my_io, ctx, ws.subprotocol, h_hex) catch unreachable;
                defer ci.deinit(my_io);
                sendCfRegError(ci.ssl, 503) catch unreachable;
            }
        }
    }.run, .{ &tcp_srv, io, sctx, host_hex, future_dl_ms, past_dl_ms, &client_sent_proof_on_expired });

    const base_cfg = Config{
        .address = srv_addr,
        .server_name = "localhost",
        .ca_file = ca_path_z,
        .backend = .cloudflare,
        .timeout_ms = 3000,
    };

    try std.testing.expectError(error.UnsupportedCapability, Client.openWithModeCancelablePinned(
        alloc,
        io,
        base_cfg,
        &dev_bundle,
        null,
        null,
        null,
        .{ .scoped_dialer = host_peer },
        null,
    ));
    try std.testing.expectError(error.DeadlineExceeded, Client.openWithModeCancelablePinned(
        alloc,
        io,
        base_cfg,
        &dev_bundle,
        null,
        null,
        null,
        .{ .scoped_dialer = host_peer },
        null,
    ));
    try std.testing.expectError(error.ProtocolError, Client.openWithModeCancelablePinned(
        alloc,
        io,
        base_cfg,
        &dev_bundle,
        null,
        null,
        null,
        .{ .scoped_dialer = host_peer },
        null,
    ));

    const expected_errs = [_]anyerror{
        error.Unauthorized,
        error.DuplicateRegistration,
        error.UnsupportedCapability,
        error.RelayUnavailable,
    };
    for (expected_errs) |exp_err| {
        try std.testing.expectError(exp_err, Client.openWithModeCancelablePinned(
            alloc,
            io,
            base_cfg,
            &dev_bundle,
            null,
            null,
            null,
            .{ .scoped_dialer = host_peer },
            null,
        ));
    }

    try std.testing.expectError(error.DuplicateRegistration, Client.openWithModeCancelablePinned(
        alloc,
        io,
        base_cfg,
        &dev_bundle,
        null,
        null,
        null,
        .{ .control = {} },
        null,
    ));
    try std.testing.expectError(error.RelayUnavailable, Client.openWithModeCancelablePinned(
        alloc,
        io,
        base_cfg,
        &dev_bundle,
        null,
        null,
        null,
        .{ .scoped_dialer = host_peer },
        null,
    ));

    try g.await(io);
    try std.testing.expect(!client_sent_proof_on_expired.load(.acquire));
}

test "relay_client: cloudflare non-blocking 0x83 credit coalescing, probe flush offset protection, and standalone non-regression" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var srv_cert = try MockServerCert.create("DNS:localhost,IP:127.0.0.1");
    defer srv_cert.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var ca_path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const suffix = "/cf-credit-ca.pem";
    const tmp_path_len = try tmp.dir.realPath(io, ca_path_buf[0 .. ca_path_buf.len - suffix.len - 1]);
    @memcpy(ca_path_buf[tmp_path_len .. tmp_path_len + suffix.len], suffix);
    ca_path_buf[tmp_path_len + suffix.len] = 0;
    const ca_path_z: [:0]const u8 = ca_path_buf[0 .. tmp_path_len + suffix.len :0];
    try srv_cert.writePemTo(ca_path_z);

    const sctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.OpenSslError;
    defer c.SSL_CTX_free(sctx);
    _ = c.SSL_CTX_set_min_proto_version(sctx, c.TLS1_3_VERSION);
    _ = c.SSL_CTX_use_certificate(sctx, srv_cert.cert);
    _ = c.SSL_CTX_use_PrivateKey(sctx, srv_cert.pkey);
    c.SSL_CTX_set_verify(sctx, c.SSL_VERIFY_NONE, null);

    var tcp_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer tcp_srv.deinit(io);
    const srv_addr = tcp_srv.socket.address;

    const host_id = try identity.Identity.fromSeed(@splat(0x45));
    const dev_id = try identity.Identity.fromSeed(@splat(0x46));
    var dev_bundle = try openssl.createSelfSignedCert(dev_id, .{});
    defer dev_bundle.deinit();
    const host_peer = host_id.peerId();
    var host_hex_buf: [64]u8 = undefined;
    const host_hex = relay_control.formatHex32Lower(host_peer.bytes, &host_hex_buf);

    const now_unix_ms: u64 = @intCast(@divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_ms));
    const future_dl_ms: u64 = now_unix_ms + 30_000;

    // --- Part A: Cloudflare mode coalesced 0x83 + probe flush offset under backpressure ---
    {
        var send_batch2_ev: std.Io.Event = .unset;
        var credit1 = std.atomic.Value(u64).init(0);
        var credit2 = std.atomic.Value(u64).init(0);
        var saw_probe_before_credit2 = std.atomic.Value(bool).init(false);

        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(
                srv: *std.Io.net.Server,
                my_io: std.Io,
                ctx: *c.SSL_CTX,
                h_peer: PeerId,
                h_hex: []const u8,
                dl_ms: u64,
                batch2_ev: *std.Io.Event,
                c1_out: *std.atomic.Value(u64),
                c2_out: *std.atomic.Value(u64),
                probe_ok_out: *std.atomic.Value(bool),
            ) void {
                var conn = acceptCfMockUpgrade(srv, my_io, ctx, ws.subprotocol, h_hex) catch unreachable;
                defer conn.deinit(my_io);
                sendCfChallenge(conn.ssl, @splat(0xD1), dl_ms) catch unreachable;
                var pbuf: [512]u8 = undefined;
                _ = readMaskedClientWsFrame(conn.ssl, &pbuf) catch unreachable;

                var reg_msg: [9]u8 = undefined;
                reg_msg[0] = ws.frame_registered;
                std.mem.writeInt(u64, reg_msg[1..9], 5, .big);
                var fbuf: [512]u8 = undefined;
                mockTlsWrite(conn.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg_msg)) catch unreachable;

                // Batch 1: 3 DELIVER frames (payloads 17 + 29 + 54 = 100 bytes, excluding 41B headers!)
                const batch1_lens = [_]usize{ 17, 29, 54 };
                for (batch1_lens) |plen| {
                    var del: [41 + 64]u8 = @splat(0x55);
                    del[0] = ws.frame_deliver;
                    @memcpy(del[1..33], &h_peer.bytes);
                    std.mem.writeInt(u64, del[33..41], 0, .big);
                    mockTlsWrite(conn.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, del[0 .. 41 + plen])) catch unreachable;
                }

                // Server must receive ONE coalesced 0x83 with cumulative payload = 100.
                const fr1 = readMaskedClientWsFrame(conn.ssl, &pbuf) catch unreachable;
                std.debug.assert(fr1.opcode == ws.opcode_binary);
                const val1 = cloudflare_auth.decodeDeliverCredit(pbuf[0..fr1.len]) catch unreachable;
                c1_out.store(val1, .release);

                // Wait until client has queued a backpressured probe, then send Batch 2 (40 + 60 = 100B).
                batch2_ev.waitUncancelable(my_io);
                const batch2_lens = [_]usize{ 40, 60 };
                for (batch2_lens) |plen| {
                    var del: [41 + 64]u8 = @splat(0x66);
                    del[0] = ws.frame_deliver;
                    @memcpy(del[1..33], &h_peer.bytes);
                    std.mem.writeInt(u64, del[33..41], 0, .big);
                    mockTlsWrite(conn.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, del[0 .. 41 + plen])) catch unreachable;
                }

                // Server must receive the 0x02 probe frame FIRST, then ONE coalesced 0x83 with cumulative = 200!
                const fr_probe = readMaskedClientWsFrame(conn.ssl, &pbuf) catch unreachable;
                if (fr_probe.opcode == ws.opcode_binary and fr_probe.len > 41 and pbuf[0] == ws.frame_send) {
                    probe_ok_out.store(std.mem.eql(u8, pbuf[41..fr_probe.len], "PROBE-PAYLOAD"), .release);
                }
                const fr2 = readMaskedClientWsFrame(conn.ssl, &pbuf) catch unreachable;
                std.debug.assert(fr2.opcode == ws.opcode_binary);
                const val2 = cloudflare_auth.decodeDeliverCredit(pbuf[0..fr2.len]) catch unreachable;
                c2_out.store(val2, .release);
            }
        }.run, .{ &tcp_srv, io, sctx, host_peer, host_hex, future_dl_ms, &send_batch2_ev, &credit1, &credit2, &saw_probe_before_credit2 });

        const cli = try Client.openWithModeCancelablePinned(
            alloc,
            io,
            .{
                .address = srv_addr,
                .server_name = "localhost",
                .ca_file = ca_path_z,
                .backend = .cloudflare,
                .timeout_ms = 3000,
            },
            &dev_bundle,
            null,
            null,
            null,
            .{ .scoped_dialer = host_peer },
            null,
        );
        defer cli.close();
        cli.prepareNonBlockForReactor();

        var wsig = try wake.WakeSignal.init();
        defer wsig.deinit();

        // Drain all 3 DELIVER frames of Batch 1 without calling flushTxNonBlock yet -> coalesced!
        var got_batch1: usize = 0;
        var sum_batch1: usize = 0;
        const dl1 = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        while (got_batch1 < 3) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl1) return error.DeadlineExceeded;
            const wait_ms: ?u32 = if (cli.hasBufferedInput()) 0 else 50;
            const out = wsig.waitSocket(io, cli.socketHandle(), true, false, wait_ms);
            if (!out.socket_readable and !cli.hasBufferedInput()) continue;
            switch (try cli.stepRecvNonBlock(out.socket_readable)) {
                .event => |ev| {
                    got_batch1 += 1;
                    sum_batch1 += ev.packet.data.len;
                },
                .need_more => {},
                else => return error.TestUnexpectedResult,
            }
        }
        try std.testing.expectEqual(@as(usize, 100), sum_batch1);
        try std.testing.expect(cli.cfNeedsCreditFlush());
        try std.testing.expect(cli.wantsWrite());
        // No 0x83 prematurely emitted mid-batch!
        try std.testing.expectEqual(@as(u64, 0), cli.cf_acked_payload_bytes);

        // Single flush emits ONE coalesced 0x83 with cumulative = 100.
        while (cli.wantsWrite()) {
            _ = try cli.flushTxNonBlock();
        }
        try std.testing.expect(!cli.cfNeedsCreditFlush());
        try std.testing.expectEqual(@as(u64, 100), cli.cf_acked_payload_bytes);

        // Now throttle TCP TX to 8 bytes and queue a probe frame -> exact probe_end_offset!
        cli.test_tx_byte_budget.store(8, .release);
        const probe_end_offset = try cli.queueSendToRouteNonBlock(host_peer, 0, "PROBE-PAYLOAD");
        try std.testing.expect(cli.txTcpBytesSent() < probe_end_offset);
        try std.testing.expect(cli.txPendingBytes() > 0);
        const probe_remaining_bytes: usize = @intCast(probe_end_offset - cli.txTcpBytesSent());
        try std.testing.expectEqual(probe_remaining_bytes, cli.txPendingBytes());

        // Trigger Batch 2 (40 + 60 = 100B) while probe is stalled under TCP backpressure.
        send_batch2_ev.set(io);
        var got_batch2: usize = 0;
        const dl2 = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        while (got_batch2 < 2) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl2) return error.DeadlineExceeded;
            const wait_ms: ?u32 = if (cli.hasBufferedInput()) 0 else 50;
            const out = wsig.waitSocket(io, cli.socketHandle(), true, false, wait_ms);
            if (!out.socket_readable and !cli.hasBufferedInput()) continue;
            switch (try cli.stepRecvNonBlock(out.socket_readable)) {
                .event => got_batch2 += 1,
                .need_more => {},
                else => return error.TestUnexpectedResult,
            }
        }
        try std.testing.expectEqual(@as(u64, 200), cli.cf_consumed_payload_bytes);
        // Flushing while budget=0 MUST NOT mutate wbio or touch probe_end_offset!
        try std.testing.expect(!try cli.flushTxNonBlock());
        try std.testing.expectEqual(@as(u64, 100), cli.cf_acked_payload_bytes);
        try std.testing.expectEqual(probe_remaining_bytes, cli.txPendingBytes());

        // Grant ONLY the exact remaining bytes for the probe: probe finishes at exact probe_end_offset,
        // and coalesced 0x83 stages immediately after without shifting probe_end_offset!
        cli.test_tx_byte_budget.store(@intCast(probe_remaining_bytes), .release);
        try std.testing.expect(try cli.flushTxNonBlock());
        try std.testing.expectEqual(probe_end_offset, cli.txTcpBytesSent());
        // 0x83 was now staged cleanly (budget hit 0), ready to drain once writable!
        try std.testing.expectEqual(@as(u64, 200), cli.cf_acked_payload_bytes);
        try std.testing.expect(cli.wantsWrite());

        // Uncap TCP TX and drain the coalesced 0x83.
        cli.test_tx_byte_budget.store(-1, .release);
        while (cli.wantsWrite()) {
            _ = try cli.flushTxNonBlock();
        }
        try g.await(io);
        try std.testing.expectEqual(@as(u64, 100), credit1.load(.acquire));
        try std.testing.expect(saw_probe_before_credit2.load(.acquire));
        try std.testing.expectEqual(@as(u64, 200), credit2.load(.acquire));
    }

    // --- Part B: Default .standalone emits ZERO 0x83 frames (Go standalone non-regression) ---
    {
        var first_client_opcode = std.atomic.Value(u8).init(0);
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(
                srv: *std.Io.net.Server,
                my_io: std.Io,
                ctx: *c.SSL_CTX,
                h_peer: PeerId,
                h_hex: []const u8,
                first_op_out: *std.atomic.Value(u8),
            ) void {
                var conn = acceptCfMockUpgrade(srv, my_io, ctx, ws.subprotocol, h_hex) catch unreachable;
                defer conn.deinit(my_io);
                // Standalone: immediate 0x01 REGISTERED without 0x81!
                var reg_msg: [9]u8 = undefined;
                reg_msg[0] = ws.frame_registered;
                std.mem.writeInt(u64, reg_msg[1..9], 3, .big);
                var fbuf: [256]u8 = undefined;
                mockTlsWrite(conn.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg_msg)) catch unreachable;

                // Send a 0x03 DELIVER frame.
                var del: [41 + 12]u8 = @splat(0x77);
                del[0] = ws.frame_deliver;
                @memcpy(del[1..33], &h_peer.bytes);
                std.mem.writeInt(u64, del[33..41], 0, .big);
                mockTlsWrite(conn.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &del)) catch unreachable;

                // First frame received from standalone client MUST be 0x02 SEND, NEVER 0x83!
                var pbuf: [256]u8 = undefined;
                const fr = readMaskedClientWsFrame(conn.ssl, &pbuf) catch unreachable;
                if (fr.len > 0) first_op_out.store(pbuf[0], .release);
            }
        }.run, .{ &tcp_srv, io, sctx, host_peer, host_hex, &first_client_opcode });

        const cli = try Client.openWithModeCancelablePinned(
            alloc,
            io,
            .{
                .address = srv_addr,
                .server_name = "localhost",
                .ca_file = ca_path_z,
                // default backend == .standalone
                .timeout_ms = 3000,
            },
            &dev_bundle,
            null,
            null,
            null,
            .{ .scoped_dialer = host_peer },
            null,
        );
        defer cli.close();
        try std.testing.expectEqual(Backend.standalone, cli.backend);

        const ev = (try cli.poll(2000)).?;
        try std.testing.expectEqual(@as(usize, 12), ev.packet.data.len);
        try std.testing.expect(!cli.cfNeedsCreditFlush());
        try std.testing.expect(!cli.wantsWrite());
        try cli.send(host_peer, "STANDALONE-OK");

        try g.await(io);
        try std.testing.expectEqual(@as(u8, ws.frame_send), first_client_opcode.load(.acquire));
    }
}
