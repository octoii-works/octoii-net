const std = @import("std");
const builtin = @import("builtin");
const identity = @import("../identity.zig");
const openssl = @import("openssl.zig");
const ws = @import("ws.zig");
const wake = @import("../runtime/wake.zig");
const c = openssl.c;

const PeerId = identity.PeerId;
const CertBundle = openssl.CertBundle;

pub const Protocol = ws.Protocol;
pub const Role = ws.Role;

pub const Config = struct {
    address: std.Io.net.IpAddress,
    server_name: [:0]const u8,
    ca_file: ?[:0]const u8 = null,
    path: []const u8 = "/relay",
    timeout_ms: u32 = 5000,
    /// Endpoint registration only. A bare Client always owns a single WSS link.
    reconnect: ?@import("../routing/recovery.zig").Policy = null,
    /// Relay wire protocol. Defaults to `.draft1` for backward compatibility.
    /// Set `.draft2` explicitly for multi-instance shared-identity routing.
    protocol: Protocol = .draft1,
    /// Explicit session role for `.draft2` (`X-Octoii-Relay-Role`).
    /// Must be `null` for `.draft1`. Required on bare `Client.open` for `.draft2`;
    /// `Endpoint.attachRelay` infers it from `RelayBinding.role` when omitted, and
    /// `Endpoint.attachRelayPeers` defaults it to `.listener`.
    role: ?Role = null,
};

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
    need_more,
};

pub const OpenError = ws.WsError || error{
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

/// Single-worker, cancelable RFC 0002 (`octoii-relay.draft1`) WSS mTLS client.
/// Uses `std.Io` TCP + OpenSSL TLS 1.3 memory BIOs so all waits honor finite
/// deadlines and cooperative `std.Io` task cancellation without holding endpoint locks.
pub const Client = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    io_timeout_ms: u32,
    protocol: Protocol,
    role: ?Role,
    assigned_route_id: u64 = 0,
    closing: ?*const std.atomic.Value(bool),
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

    /// Synchronously connect TCP, perform TLS 1.3 mTLS with server cert chain &
    /// `server_name` verification, upgrade WebSocket (`octoii-relay.draft1`, no compression),
    /// and wait for RFC 0002 `0x01` registration within `config.timeout_ms`.
    /// Slices in `config` are borrowed only for the duration of `open`.
    pub fn open(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        bundle: *const @import("openssl.zig").CertBundle,
    ) !*Client {
        return openCancelable(allocator, io, config, bundle, null);
    }

    /// The optional stop flag belongs to the endpoint until the worker joins.
    pub fn openCancelable(
        allocator: std.mem.Allocator,
        io: std.Io,
        config: Config,
        bundle: *const CertBundle,
        closing: ?*const std.atomic.Value(bool),
    ) !*Client {
        if (closing) |stop| if (stop.load(.acquire)) return error.Canceled;
        if (config.timeout_ms == 0) return error.InvalidConfig;
        switch (config.protocol) {
            .draft1 => if (config.role != null) return error.InvalidConfig,
            .draft2 => if (config.role == null) return error.InvalidConfig,
        }
        try ws.validateHost(config.server_name);
        try ws.validatePath(config.path);
        io.checkCancel() catch return error.Canceled;

        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        const deadline_ns = now_ns + @as(i96, config.timeout_ms) * std.time.ns_per_ms;

        const tcp = try connectTcpWithDeadline(io, config.address, deadline_ns, closing);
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
            .protocol = config.protocol,
            .role = config.role,
            .closing = closing,
            .tcp = tcp,
            .ssl_ctx = ssl_ctx,
            .ssl = ssl,
            .rbio = rbio,
            .wbio = wbio,
            .parser = ws.Parser.init(),
        };

        // 1. Drive TLS 1.3 mTLS handshake to completion.
        try self.driveTlsHandshake(deadline_ns);

        // 2. Perform RFC 6455 HTTP/1.1 WebSocket upgrade (no compression, explicit subprotocol).
        try self.performWsUpgrade(config.path, config.server_name, config.address.getPort(), deadline_ns);

        // 3. Wait for RFC 0002 `0x01` registration confirmation within remaining deadline.
        try self.waitForRegistration(deadline_ns);

        return self;
    }

    pub fn routeId(self: *const Client) u64 {
        return self.assigned_route_id;
    }

    fn checkCanceled(self: *Client) error{Canceled}!void {
        if (self.closing) |stop| if (stop.load(.acquire)) return error.Canceled;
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

    /// Encode and send one RFC 0002 `0x02` payload to `(dst, dst_route_id)` within a bounded timeout.
    /// Non-zero `dst_route_id` is only valid on `.draft2` sessions.
    pub fn sendToRoute(self: *Client, dst: PeerId, dst_route_id: u64, data: []const u8) !void {
        try self.checkCanceled();
        var mask: [4]u8 = undefined;
        self.io.random(&mask);
        const frame = switch (self.protocol) {
            .draft1 => blk: {
                if (dst_route_id != 0) return error.InvalidConfig;
                break :blk try ws.encodeSendFrame(&self.tx_buf, dst, data, mask);
            },
            .draft2 => try ws.encodeSendFrameV2(&self.tx_buf, dst, dst_route_id, data, mask),
        };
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

    /// Switch the underlying TCP socket to non-blocking mode on Windows before handing
    /// steady-state I/O to the Reactor (POSIX uses per-call `MSG.DONTWAIT`).
    pub fn prepareNonBlockForReactor(self: *Client) void {
        if (wake.is_windows) {
            const ws2 = std.os.windows.ws2_32;
            const FIONBIO: c_long = @bitCast(@as(u32, 0x8004667e));
            var nonblock: u32 = 1;
            _ = ws2.ioctlsocket(self.tcp.socket.handle, FIONBIO, &nonblock);
        }
    }

    /// True while staged ciphertext or OpenSSL `wbio` bytes await non-blocking TCP write.
    pub fn wantsWrite(self: *const Client) bool {
        return self.tx_out_off < self.tx_out_len or c.BIO_ctrl_pending(self.wbio) > 0;
    }

    /// True while decrypted WebSocket bytes, pending TLS application bytes, or unread
    /// ciphertext remain buffered in memory (requiring an immediate Reactor step even
    /// if the kernel TCP socket is not newly readable).
    pub fn hasBufferedInput(self: *const Client) bool {
        return self.parser.rawBufferedLen() > 0 or c.SSL_pending(self.ssl) > 0 or c.BIO_ctrl_pending(self.rbio) > 0;
    }

    /// Flush staged ciphertext and OpenSSL `wbio` via non-blocking TCP sends.
    /// Returns `true` if at least 1 byte was accepted by the kernel TCP socket.
    pub fn flushTxNonBlock(self: *Client) error{ ConnectionLost, Canceled }!bool {
        try self.checkCanceled();
        var progressed = false;
        while (true) {
            if (self.tx_out_off < self.tx_out_len) {
                const slice = self.tx_out_buf[self.tx_out_off..self.tx_out_len];
                const sent = try self.tryTcpSendNonBlock(slice);
                if (sent == 0) return progressed;
                self.tx_out_off += sent;
                progressed = true;
                if (self.tx_out_off == self.tx_out_len) {
                    self.tx_out_off = 0;
                    self.tx_out_len = 0;
                }
                continue;
            }
            if (c.BIO_ctrl_pending(self.wbio) <= 0) return progressed;
            const n = c.BIO_read(self.wbio, &self.tx_out_buf, @intCast(self.tx_out_buf.len));
            if (n <= 0) return progressed;
            self.tx_out_off = 0;
            self.tx_out_len = @intCast(n);
        }
    }

    /// Encode one RFC 0002 `0x02` frame into OpenSSL `wbio` and flush non-blockingly.
    /// Never blocks the Reactor; check `wantsWrite()` before queuing further frames so
    /// in-memory `wbio` remains O(1) bounded under TCP backpressure.
    pub fn queueSendToRouteNonBlock(self: *Client, dst: PeerId, dst_route_id: u64, data: []const u8) !void {
        try self.checkCanceled();
        var mask: [4]u8 = undefined;
        self.io.random(&mask);
        const frame = switch (self.protocol) {
            .draft1 => blk: {
                if (dst_route_id != 0) return error.InvalidConfig;
                break :blk try ws.encodeSendFrame(&self.tx_buf, dst, data, mask);
            },
            .draft2 => try ws.encodeSendFrameV2(&self.tx_buf, dst, dst_route_id, data, mask),
        };
        try self.tlsWriteNonBlock(frame);
        _ = try self.flushTxNonBlock();
    }

    /// Enqueue a WebSocket Ping frame non-blockingly and arm `ping_token`.
    pub fn queuePingNonBlock(self: *Client) !void {
        try self.checkCanceled();
        var token: [12]u8 = undefined;
        self.io.random(&token);
        try self.sendControlNonBlock(ws.opcode_ping, &token);
        self.ping_token = token;
    }

    /// Single non-blocking Reactor RX step: drains buffered WS frames, decrypts TLS records
    /// from `rbio`, and performs at most one non-blocking TCP read when `sock_readable` is set.
    /// Automatically replies to server Ping frames via non-blocking `wbio` writes.
    pub fn stepRecvNonBlock(self: *Client, sock_readable: bool) !StepRecvOutcome {
        try self.checkCanceled();
        var allow_tcp_read = sock_readable;

        while (true) {
            switch (try self.parser.nextItem()) {
                .binary_message => |msg| {
                    const rf = try ws.decodeRelayMessageForProtocol(self.protocol, msg);
                    return .{ .event = switch (rf) {
                        .packet => |pkt| .{ .packet = .{ .peer = pkt.peer, .route_id = pkt.route_id, .data = pkt.data } },
                        .unavailable => |u| if (u.route_id == 0)
                            .{ .unavailable = u.peer }
                        else
                            .{ .unavailable_route = .{ .peer = u.peer, .route_id = u.route_id } },
                        .registered => return error.ProtocolError,
                    } };
                },
                .ping => |ping_payload| {
                    var payload_copy: [125]u8 = undefined;
                    @memcpy(payload_copy[0..ping_payload.len], ping_payload);
                    try self.sendControlNonBlock(ws.opcode_pong, payload_copy[0..ping_payload.len]);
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

            var read_bytes: usize = 0;
            const rc = c.SSL_read_ex(self.ssl, dst.ptr, dst.len, &read_bytes);
            if (rc == 1 and read_bytes > 0) {
                self.parser.advanceWrite(read_bytes);
                _ = try self.flushTxNonBlock();
                continue;
            }

            const err_code = c.SSL_get_error(self.ssl, rc);
            if (err_code == c.SSL_ERROR_ZERO_RETURN) return error.RelayClosed;
            if (err_code == c.SSL_ERROR_WANT_WRITE) {
                if (try self.flushTxNonBlock()) continue;
                return .need_more;
            }
            if (err_code != c.SSL_ERROR_WANT_READ) {
                openssl.drainOpenSslErrors();
                return error.ConnectionLost;
            }

            _ = try self.flushTxNonBlock();

            if (allow_tcp_read) {
                allow_tcp_read = false;
                switch (try self.pumpNetNonBlockToRbio()) {
                    .read => continue,
                    .eof => return error.RelayClosed,
                    .would_block => return .need_more,
                }
            }
            return .need_more;
        }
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
                    const rf = try ws.decodeRelayMessageForProtocol(self.protocol, msg);
                    return .{ .event = switch (rf) {
                        .packet => |pkt| .{ .packet = .{ .peer = pkt.peer, .route_id = pkt.route_id, .data = pkt.data } },
                        .unavailable => |u| if (u.route_id == 0)
                            .{ .unavailable = u.peer }
                        else
                            .{ .unavailable_route = .{ .peer = u.peer, .route_id = u.route_id } },
                        // Duplicate 0x01 after registration violates RFC 0002 §4.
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
        if (wake.is_posix) {
            const flags: u32 = std.c.MSG.DONTWAIT |
                (if (@hasDecl(std.c.MSG, "NOSIGNAL")) std.c.MSG.NOSIGNAL else 0);
            while (true) {
                const rc = std.c.send(self.tcp.socket.handle, slice.ptr, slice.len, flags);
                if (rc < 0) {
                    const e = std.posix.errno(rc);
                    if (e == .INTR) continue;
                    if (e == .AGAIN) return 0;
                    return error.ConnectionLost;
                }
                return @intCast(rc);
            }
        } else if (wake.is_windows) {
            const ws2 = std.os.windows.ws2_32;
            const rc = ws2.send(self.tcp.socket.handle, slice.ptr, @intCast(@min(slice.len, std.math.maxInt(c_int))), 0);
            if (rc == ws2.SOCKET_ERROR) {
                if (ws2.WSAGetLastError() == ws2.WSAEWOULDBLOCK) return 0;
                return error.ConnectionLost;
            }
            return @intCast(rc);
        } else {
            return error.ConnectionLost;
        }
    }

    fn tlsWriteNonBlock(self: *Client, data: []const u8) !void {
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
                // `wbio` is an in-memory BIO; retry after attempting non-blocking flush.
                _ = try self.flushTxNonBlock();
                continue;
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
        const req_bytes = try ws.formatUpgradeRequestWithProtocol(&req_buf, path, host, port, &ws_key, self.protocol, self.role);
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

        try ws.validateUpgradeResponseForProtocol(resp_buf[0..header_end], &expected_accept, self.protocol);

        // Preserve any WebSocket bytes (such as 0x01) coalesced into the same TLS record.
        const trailing = resp_buf[header_end + 4 .. resp_len];
        if (trailing.len > 0) {
            self.parser.feed(trailing) catch return error.ProtocolError;
        }
    }

    fn waitForRegistration(self: *Client, deadline_ns: i96) !void {
        while (true) {
            try self.checkCanceled();
            const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            if (now_ns >= deadline_ns) return error.DeadlineExceeded;

            switch (try self.parser.nextItem()) {
                .binary_message => |msg| {
                    const rf = try ws.decodeRelayMessageForProtocol(self.protocol, msg);
                    switch (rf) {
                        .registered => |rid| {
                            if (self.protocol == .draft2) {
                                switch (self.role.?) {
                                    .listener => if (rid != 0) return error.ProtocolError,
                                    .dialer => if (rid == 0) return error.ProtocolError,
                                }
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
fn connectTcpWithDeadline(io: std.Io, address: std.Io.net.IpAddress, deadline_ns: i96, closing: ?*const std.atomic.Value(bool)) !std.Io.net.Stream {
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
        const stopping = if (closing) |flag| flag.load(.acquire) else false;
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
                // Send 0x01 registration
                mockTlsWrite(res.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &.{ws.frame_registered})) catch return;

                // Read client's 0x02 send frame
                var rx: [256]u8 = undefined;
                const fr = readMaskedClientWsFrame(res.ssl, &rx) catch return;
                if (fr.opcode == ws.opcode_binary and fr.len > 33 and rx[0] == ws.frame_send) {
                    const plen = fr.len - 33;
                    @memcpy(pl_out[0..plen], rx[33..fr.len]);
                    len_out.* = plen;
                }

                // Wait briefly so client's first poll(2) returns null
                my_io.sleep(.fromMilliseconds(15), .awake) catch {};

                // Send Ping, expect Pong
                mockTlsWrite(res.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_ping, "k")) catch return;
                const pong = readMaskedClientWsFrame(res.ssl, &rx) catch return;
                if (pong.opcode == ws.opcode_pong and pong.len == 1 and rx[0] == 'k') pong_out.* = true;

                // Send a split 0x03 deliver frame in two separate TCP/TLS chunks to verify partial preservation!
                var deliv: [33 + 6]u8 = undefined;
                deliv[0] = ws.frame_deliver;
                @memcpy(deliv[1..33], &peer.bytes);
                @memcpy(deliv[33..], "opaque");
                const full_ws = buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &deliv);
                mockTlsWrite(res.ssl, full_ws[0..10]) catch return;
                my_io.sleep(.fromMilliseconds(15), .awake) catch {};
                mockTlsWrite(res.ssl, full_ws[10..]) catch return;

                // Send 0x04 unavailable
                var unav: [33]u8 = undefined;
                unav[0] = ws.frame_unavailable;
                @memcpy(unav[1..33], &peer.bytes);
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
                var bad: [34]u8 = @splat(0x11);
                bad[0] = ws.frame_deliver;
                mockTlsWrite(res.ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &bad)) catch return;
            }
        }.run, .{ &tcp_srv, io, sctx });

        try std.testing.expectError(error.ProtocolError, Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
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
            .timeout_ms = 50,
        }, &cli_bundle));
    }

    // --- 7. draft2: explicit role negotiation, assigned route_id, sendToRoute, and route-scoped 0x04 ---
    {
        try std.testing.expectError(error.InvalidConfig, Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .protocol = .draft2,
            .role = null,
            .timeout_ms = 2000,
        }, &cli_bundle));
        try std.testing.expectError(error.InvalidConfig, Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .protocol = .draft1,
            .role = .dialer,
            .timeout_ms = 2000,
        }, &cli_bundle));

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
                if (std.mem.indexOf(u8, req_str, "Sec-WebSocket-Protocol: octoii-relay.draft2\r\n") != null and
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
                        "Sec-WebSocket-Protocol: " ++ ws.subprotocol_v2 ++ "\r\n\r\n",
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
                if (fr.opcode == ws.opcode_binary and fr.len >= ws.min_send_frame_bytes_v2 and rx[0] == ws.frame_send) {
                    rid_out.* = std.mem.readInt(u64, rx[33..41], .big);
                }

                // Deliver packet with route_id = 99 and route-scoped 0x04 with route_id = 99.
                var deliv: [41 + 4]u8 = undefined;
                deliv[0] = ws.frame_deliver;
                @memcpy(deliv[1..33], &peer.bytes);
                std.mem.writeInt(u64, deliv[33..41], 99, .big);
                @memcpy(deliv[41..45], "v2ok");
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
            .protocol = .draft2,
            .role = .dialer,
            .timeout_ms = 3000,
        }, &cli_bundle);
        defer cli.close();

        try std.testing.expectEqual(@as(u64, 55), cli.routeId());
        try cli.sendToRoute(peer_b, 123, "hello-v2");

        var got_pkt = false;
        var tries: usize = 0;
        while (!got_pkt and tries < 100) : (tries += 1) {
            if (try cli.poll(10)) |ev| {
                switch (ev) {
                    .packet => |pkt| {
                        try std.testing.expect(pkt.peer.eql(peer_b));
                        try std.testing.expectEqual(@as(u64, 99), pkt.route_id);
                        try std.testing.expectEqualStrings("v2ok", pkt.data);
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

    // --- 8. Negative draft2: dialer receiving 0x01 with route_id=0 fails closed ---
    {
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn run(ts: *std.Io.net.Server, my_io: std.Io, ctx: *c.SSL_CTX) void {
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
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ ws.subprotocol_v2 ++ "\r\n\r\n",
                    .{accept},
                ) catch return;
                mockTlsWrite(ssl, w.buffered()) catch return;
                var fbuf: [64]u8 = undefined;
                var reg: [9]u8 = @splat(0);
                reg[0] = ws.frame_registered;
                mockTlsWrite(ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg)) catch return;
            }
        }.run, .{ &tcp_srv, io, sctx });

        try std.testing.expectError(error.ProtocolError, Client.open(alloc, io, .{
            .address = srv_addr,
            .server_name = "localhost",
            .ca_file = ca_path_z,
            .protocol = .draft2,
            .role = .dialer,
            .timeout_ms = 2000,
        }, &cli_bundle));
        try g.await(io);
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
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: " ++ ws.subprotocol_v2 ++ "\r\n\r\n",
                    .{accept},
                ) catch return;
                mockTlsWrite(ssl, w.buffered()) catch return;

                var fbuf: [256]u8 = undefined;
                var reg: [9]u8 = undefined;
                reg[0] = ws.frame_registered;
                std.mem.writeInt(u64, reg[1..9], 77, .big);
                mockTlsWrite(ssl, buildMockServerWsFrame(&fbuf, true, ws.opcode_binary, &reg)) catch return;

                // Read client's non-blocking draft2 packet + client's Ping frame.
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
            .protocol = .draft2,
            .role = .dialer,
            .timeout_ms = 3000,
        }, &cli_bundle);
        defer cli.close();
        cli.prepareNonBlockForReactor();

        try cli.queueSendToRouteNonBlock(peer_b, 88, "nb-hello");
        try cli.queuePingNonBlock();
        while (cli.wantsWrite()) {
            _ = try cli.flushTxNonBlock();
            try io.sleep(.fromMilliseconds(1), .awake);
        }

        // Wait until the single coalesced TLS record arrives on the socket, then verify
        // frame 1 arrives with `sock_readable = true`, `hasBufferedInput()` remains `true`,
        // and frames 2 + pong drain with `sock_readable = false` (zero missed buffered frames!).
        var wsig = try wake.WakeSignal.init();
        defer wsig.deinit();
        const dl_wait = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
        var got_f1 = false;
        while (!got_f1) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= dl_wait) return error.DeadlineExceeded;
            const out = wsig.waitSocket(io, cli.socketHandle(), true, cli.wantsWrite(), 20);
            if (out.socket_writable) _ = try cli.flushTxNonBlock();
            if (out.socket_readable or cli.hasBufferedInput()) {
                switch (try cli.stepRecvNonBlock(out.socket_readable)) {
                    .event => |ev| {
                        try std.testing.expectEqual(@as(u64, 11), ev.packet.route_id);
                        try std.testing.expectEqualStrings("f1", ev.packet.data);
                        got_f1 = true;
                    },
                    .need_more => {},
                    .pong => return error.TestUnexpectedResult,
                }
            }
        }
        // Frame 2 + Pong MUST still be buffered in memory even without another socket read!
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
}
