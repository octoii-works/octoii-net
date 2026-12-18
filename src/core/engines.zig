// Transport-facing QUIC engine records: ListenerEngine, ClientEngine, TransportOwner, and SSL shutdown.
const std = @import("std");
const path = @import("../routing/path.zig");
const probe = @import("../routing/probe.zig");
const direct_probe = @import("../routing/direct_probe.zig");
const wake = @import("../runtime/wake.zig");
const sync = @import("../runtime/sync.zig");
const openssl = @import("../transport/openssl.zig");
const identity = @import("../identity.zig");
const types = @import("types.zig");
const ephemeral = @import("ephemeral.zig");
const connection_mod = @import("connection.zig");
const c = openssl.c;
const Port = path.Port;
const PeerId = identity.PeerId;
const NotifyCond = sync.NotifyCond;
const ConnectError = types.ConnectError;
const EphemeralRelayRoute = ephemeral.EphemeralRelayRoute;
const ConnectionState = connection_mod.ConnectionState;
const default_ephemeral_liveness_quiet_ms = ephemeral.default_ephemeral_liveness_quiet_ms;
const default_ephemeral_liveness_timeout_ms = ephemeral.default_ephemeral_liveness_timeout_ms;
const default_ephemeral_idle_ttl_ms = ephemeral.default_ephemeral_idle_ttl_ms;

pub const InFlightPeerOp = struct {
    peer_id: PeerId,
    revoked: bool = false,
    next: ?*InFlightPeerOp = null,
};

pub const InboundAdmissionSlot = struct {
    in_use: bool = false,
    op: InFlightPeerOp = .{ .peer_id = .{ .bytes = @splat(0) } },
};

pub const PendingInbound = struct {
    ssl: *c.SSL,
    started_at_ns: i96,
    started_rev_seq: u64,
    handshaking: bool = true,
    ephemeral_route: ?*EphemeralRelayRoute = null,
};

pub const ListenerEngine = struct {
    port: Port,
    alpn_policy: openssl.AlpnPolicy,
    server_ctx: *c.SSL_CTX,
    listener_ssl: ?*c.SSL,
    dgram_pair: openssl.DgramPair,
    mutex: std.Io.Mutex = .init,
    cond: NotifyCond = .{},
    pending: std.ArrayListUnmanaged(PendingInbound) = .empty,
    connections: std.ArrayListUnmanaged(*ConnectionState) = .empty,
    /// Dynamic per-instance `octoii-relay.v1` ephemeral routes `(peer, route_id != 0)`,
    /// protected by `mutex` and cleared on WSS generation change / teardown.
    ephemeral_routes: std.ArrayListUnmanaged(*EphemeralRelayRoute) = .empty,
    active_relay_gen: u64 = 0,
    eph_rr_cursor: usize = 0,
    /// Established ephemeral-route liveness cadence (decoupled from `Limits.dial_timeout_ms`
    /// so shortening dial timeouts does not arbitrarily shorten live-connection liveness).
    ephemeral_liveness_quiet_ms: u32 = default_ephemeral_liveness_quiet_ms,
    ephemeral_liveness_timeout_ms: u32 = default_ephemeral_liveness_timeout_ms,
    ephemeral_idle_ttl_ms: u32 = default_ephemeral_idle_ttl_ms,
    /// Pre-allocated pool (sized to `limits.max_handshakes`, protected by `ep.mutex`)
    /// so every inbound handshake gets a stable, non-evictable `InFlightPeerOp` the
    /// instant its peer identity is authenticated in the Reactor (zero runtime alloc).
    admission_slots: []InboundAdmissionSlot = &.{},
    reactor_wake: *wake.WakeSignal = undefined,
    rr_cursor: usize = 0,
    io_progress_seq: u64 = 0,
    /// Set lock-free by `Stream.setClass` so the Reactor wakes any sync writer waiting on `cond`.
    class_upgrade_wake: std.atomic.Value(bool) = .init(false),
    /// Pre-allocated non-lossy bounded demux slots (sized `limits.max_connections` ONLY when
    /// `enable_direct_probe_experimental == true`; empty slice when disabled).
    direct_probe_demux_slots: []direct_probe.DemuxSlot = &.{},
    direct_probe_demux: direct_probe.BoundedDemuxIndex = .{},
};

pub const PendingDial = struct {
    ssl: ?*c.SSL,
    peer_id: PeerId,
    alpn_buf: [255]u8 = undefined,
    alpn_len: u8 = 0,
    local_cid: path.Cid = .{},
    state: enum { handshaking, connected, failed } = .handshaking,
    err: ?ConnectError = null,

    pub fn alpnSlice(self: *const PendingDial) []const u8 {
        return self.alpn_buf[0..self.alpn_len];
    }
};

/// Shared single-socket, single-worker QUIC outbound client domain (OpenSSL 3.5+
/// `SSL_new_listener` + `SSL_new_from_listener`) multiplexing many concurrent
/// outbound connections to arbitrary peers with per-connection certificate pinning.
pub const ClientEngine = struct {
    family: std.Io.net.IpAddress.Family,
    port: Port,
    client_ctx: *c.SSL_CTX,
    domain_ssl: ?*c.SSL,
    dgram_pair: openssl.DgramPair,
    mutex: std.Io.Mutex = .init,
    cond: NotifyCond = .{},
    pending_dials: std.ArrayListUnmanaged(*PendingDial) = .empty,
    connections: std.ArrayListUnmanaged(*ConnectionState) = .empty,
    reactor_wake: *wake.WakeSignal = undefined,
    rr_cursor: usize = 0,
    io_progress_seq: u64 = 0,
    /// Set lock-free by `Stream.setClass` so the Reactor wakes any sync writer waiting on `cond`.
    class_upgrade_wake: std.atomic.Value(bool) = .init(false),
    /// Pre-allocated non-lossy bounded demux slots (sized `limits.max_connections` ONLY when
    /// `enable_direct_probe_experimental == true`; empty slice when disabled).
    direct_probe_demux_slots: []direct_probe.DemuxSlot = &.{},
    direct_probe_demux: direct_probe.BoundedDemuxIndex = .{},
};

pub const TransportOwner = union(enum) {
    listener: *ListenerEngine,
    client: *ClientEngine,

    pub fn port(self: TransportOwner) *Port {
        return switch (self) {
            inline else => |eng| &eng.port,
        };
    }

    pub fn mutex(self: TransportOwner) *std.Io.Mutex {
        return switch (self) {
            .listener => |l| &l.mutex,
            .client => |cl| &cl.mutex,
        };
    }

    pub fn cond(self: TransportOwner) *NotifyCond {
        return switch (self) {
            .listener => |l| &l.cond,
            .client => |cl| &cl.cond,
        };
    }

    pub fn wakeSignal(self: TransportOwner) *wake.WakeSignal {
        return switch (self) {
            .listener => |l| l.reactor_wake,
            .client => |cl| cl.reactor_wake,
        };
    }

    pub fn notifyClassChanged(self: TransportOwner) void {
        switch (self) {
            .listener => |l| {
                l.class_upgrade_wake.store(true, .release);
                l.reactor_wake.signal();
            },
            .client => |cl| {
                cl.class_upgrade_wake.store(true, .release);
                cl.reactor_wake.signal();
            },
        }
    }

    pub fn ioProgressSeqLocked(self: TransportOwner) u64 {
        return switch (self) {
            .listener => |l| l.io_progress_seq,
            .client => |cl| cl.io_progress_seq,
        };
    }

    pub fn bumpIoProgressLocked(self: TransportOwner) void {
        switch (self) {
            .listener => |l| l.io_progress_seq +%= 1,
            .client => |cl| cl.io_progress_seq +%= 1,
        }
    }

    pub fn flushOutgoingLocked(self: TransportOwner, io: std.Io) usize {
        return switch (self) {
            .listener => |l| blk: {
                var n = l.port.flush(io, &l.dgram_pair);
                for (l.ephemeral_routes.items) |r| {
                    n += r.flushOutgoingLocked(io);
                }
                break :blk n;
            },
            .client => |cl| cl.port.flush(io, &cl.dgram_pair),
        };
    }

    /// Flush outgoing QUIC datagrams from a host/caller API call and signal the owning
    /// engine loop so any newly installed OpenSSL timer is picked up immediately.
    pub fn flushAndWakeLocked(self: TransportOwner, io: std.Io) void {
        _ = self.flushOutgoingLocked(io);
        self.wakeSignal().signal();
    }
};

pub const ProbeKeys = struct {
    send: probe.Key,
    receive: probe.Key,
};

pub fn closeAndFreeQuicSsl(ssl: *c.SSL, owner: TransportOwner, io: std.Io) void {
    // RFC 0001 §4: Do not send detailed policy reasons to unauthenticated peers.
    const args = c.SSL_SHUTDOWN_EX_ARGS{
        .quic_error_code = 0,
        .quic_reason = null,
    };
    _ = c.SSL_shutdown_ex(
        ssl,
        c.SSL_SHUTDOWN_FLAG_RAPID | c.SSL_SHUTDOWN_FLAG_NO_BLOCK | c.SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH,
        &args,
        @sizeOf(c.SSL_SHUTDOWN_EX_ARGS),
    );
    _ = c.SSL_handle_events(ssl);
    _ = owner.flushOutgoingLocked(io);
    c.SSL_free(ssl);
}

pub fn classifySharedClientHandshakeFailure(ssl: *c.SSL) ConnectError {
    const verify_res = c.SSL_get_verify_result(ssl);
    if (verify_res == c.X509_V_ERR_HOSTNAME_MISMATCH) return error.IdentityMismatch;
    if (verify_res == c.X509_V_ERR_APPLICATION_VERIFICATION) return error.CertificateInvalid;

    var close_info: c.SSL_CONN_CLOSE_INFO = std.mem.zeroes(c.SSL_CONN_CLOSE_INFO);
    if (c.SSL_get_conn_close_info(ssl, &close_info, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1) {
        // RFC 9001 §4.8: QUIC crypto error 0x0100 + TLS alert code.
        // TLS alert 120 = no_application_protocol.
        if (close_info.error_code == c.OSSL_QUIC_ERR_CRYPTO_ERR_BEGIN + 120) {
            return error.ProtocolMismatch;
        }
        if ((close_info.flags & c.SSL_CONN_CLOSE_FLAG_TRANSPORT) == 0) {
            return error.AdmissionDenied;
        }
    }
    while (true) {
        const e = c.ERR_get_error();
        if (e == 0) break;
        const reason = c.ERR_GET_REASON(e);
        if (reason == c.SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL) {
            return error.ProtocolMismatch;
        }
    }
    return error.ConnectionLost;
}
