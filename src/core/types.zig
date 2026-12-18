// Public configuration, option, callback, and error definitions for the core Endpoint surface.
const std = @import("std");
const identity = @import("../identity.zig");
const budget = @import("../runtime/budget.zig");
const sync = @import("../runtime/sync.zig");
const path = @import("../routing/path.zig");
const path_policy = @import("../routing/path_policy.zig");
const adaptive = @import("../routing/adaptive.zig");
const admission_policy = @import("../routing/admission_policy.zig");

pub const PeerId = identity.PeerId;
pub const Identity = identity.Identity;
pub const AddressCandidate = identity.AddressCandidate;
pub const Limits = budget.Limits;
pub const StreamClass = budget.StreamClass;
pub const CancelToken = sync.CancelToken;

pub const AllowedOrigin = admission_policy.AllowedOrigin;
pub const IceLoopbackFamily = path.IceLoopbackFamily;
pub const IcePrefix = path.IcePrefix;
pub const IceStunConfig = path.IceStunConfig;
pub const PathPolicy = path_policy.PathPolicy;

/// Experimental single-peer ICE profile.
/// Defaults strictly to IPv4 loopback (`127.0.0.1`, `typ host` only, no STUN).
/// Explicit single-address non-loopback binds (`bind_address`), approved numeric
/// STUN servers (`stun`), `typ srflx` (`allow_srflx`), and explicit CIDR allowlists
/// (`allowed_prefixes`) are strictly opt-in and fail-closed at `attachRelay`.
/// Wildcard binds (`0.0.0.0`, `::`) are never exposed in the public SDK.
pub const IceConfig = struct {
    checks: adaptive.Config = .{},
    loopback_family: IceLoopbackFamily = .ip4,
    /// Optional explicit single local unicast IP (port must be 0).
    /// When `null`, strictly binds `127.0.0.1` or `::1` per `loopback_family`.
    bind_address: ?std.Io.net.IpAddress = null,
    /// Optional explicit approved numeric STUN server (copied into route storage).
    /// Requires `allow_srflx = true` and matching address family; no DNS or public defaults.
    stun: ?IceStunConfig = null,
    /// Permit `typ srflx` candidates in addition to `typ host`. Defaults to `false`.
    allow_srflx: bool = false,
    /// Explicit remote/local candidate CIDR allowlist (max 8, copied into route storage).
    /// Empty defaults to loopback-only (`127.0.0.1/32` or `::1/128`); required when
    /// `bind_address` is non-loopback.
    allowed_prefixes: []const IcePrefix = &.{},
};

/// Dedicated, paired route. The address is the remote UDP tuple that QUIC
/// sees on both paths. The host must validate it before choosing direct.
pub const RelayBinding = struct {
    remote: PeerId,
    logical: std.Io.net.IpAddress,
    role: enum { dialer, listener },
    initial: path.Kind = .relay,
    /// Opt-in, relay-first direct checks. Both endpoints must enable this.
    automatic: ?adaptive.Config = null,
    /// Requires the optional backend. The logical tuple never receives UDP probes.
    ice: ?IceConfig = null,
};

/// Multi-peer bidirectional relay route entry. Both addresses belong to the remote
/// peer: `listen_address` is the peer's listener tuple (for outbound dials), and
/// `dial_address` is the peer's `prepareOutbound` source tuple (for inbound traffic).
pub const RelayPeer = struct {
    remote: PeerId,
    listen_address: std.Io.net.IpAddress,
    dial_address: std.Io.net.IpAddress,
    initial: path.Kind = .relay,
    /// Opt-in, relay-first direct checks. Both endpoints must enable this.
    automatic: ?adaptive.Config = null,
    /// Requires the optional ICE backend. Inherited by both the peer's stable routes
    /// and every dynamic `octoii-relay.v1` ephemeral route created for `remote`.
    ice: ?IceConfig = null,
};

pub const Config = struct {
    /// Local Ed25519 identity. When `null`, generated automatically via the runtime's `std.Io`.
    identity: ?Identity = null,
    /// Optional UDP address to bind and accept incoming QUIC connections on.
    /// Must be `null` when `path_policy.allow_direct == false` (Relay-only listeners
    /// bind no direct UDP socket and initialize via `attachRelay` / `attachRelayPeers`).
    listen_address: ?std.Io.net.IpAddress = null,
    /// Finite resource limits enforced identically in both `init` and `initWithRuntime`.
    limits: Limits = .{},
    /// If true, require hybrid PQ key exchange (`X25519MLKEM768`).
    require_hybrid_kex: bool = false,
    /// Local path and egress constraints enforced on every socket, candidate, probe,
    /// address export, Relay connection, reconnect, and wakeup owned by this Endpoint.
    path_policy: PathPolicy = .{},
    /// Opt-in explicit bidirectional TLS capability negotiation and responder support for
    /// coalesced one-shot Direct connection health probes (`Endpoint.submitProbeConnection`).
    /// Defaults to `false` (no TLS capability extension, no probe responder, zero probe traffic,
    /// and zero added wakeups).
    enable_direct_probe: bool = false,
};

/// Immutable initial connection provenance established from actual ingress (inbound)
/// or initial dial binding (outbound). Contains zero secrets and never changes if the
/// live connection later switches transport paths (`Connection.pathStatus()`).
pub const ConnectionOrigin = union(enum) {
    /// Ordinary Direct UDP listener ingress (or Direct UDP outbound dial).
    direct: void,
    /// Local Direct UDP pairing or targeted revocation-repair window on the Host listener.
    direct_window: struct {
        window_id: u64,
        protocol_generation: u64,
        targeted_repair: bool,
    },
    /// Ordinary Relay ingress (static `-allow` or managed Host contact) or Relay outbound dial.
    relay: struct {
        listener_generation: u64,
        listener_lease_id: u64,
    },
    /// Single-use F2 Relay invitation ingress (or invite outbound dial).
    relay_invite: struct {
        invite_id: u64,
        listener_generation: u64,
        listener_lease_id: u64,
        targeted_repair: bool,
    },

    pub fn kind(self: ConnectionOrigin) admission_policy.OriginKind {
        return switch (self) {
            .direct => .direct,
            .direct_window => .direct_window,
            .relay => .relay,
            .relay_invite => .relay_invite,
        };
    }

    pub fn eql(self: ConnectionOrigin, other: ConnectionOrigin) bool {
        return std.meta.eql(self, other);
    }
};

/// Authenticated immutable ingress metadata passed to `AdmissionFn`.
pub const AdmissionInfo = struct {
    peer_id: PeerId,
    alpn: []const u8,
    origin: ConnectionOrigin,
};

/// Options for opening a local, bounded Direct UDP pairing or targeted revocation-repair
/// window on an existing Host Endpoint UDP listener (zero Relay credentials, zero SDK storage).
pub const DirectPairingWindowOptions = struct {
    /// Registered pairing ALPN bound to this window (1..64 bytes).
    alpn: []const u8,
    /// Bounded window lifetime in milliseconds ([100 ms, 300,000 ms], default 60,000 ms).
    ttl_ms: u32 = 60_000,
    /// Optional currently revoked PeerId for targeted revocation repair on the same UDP port
    /// without early `enrollPeer`.
    target_peer: ?PeerId = null,
};

/// Result returned when a local Direct UDP pairing or targeted repair window opens.
pub const DirectPairingWindowOpened = struct {
    window_id: u64,
    protocol_generation: u64,
    ttl_ms: u32,
    targeted_repair: bool,
};

pub const AdmissionDecision = enum {
    admit,
    deny,
};

pub const AdmissionFn = *const fn (ctx: ?*anyopaque, info: AdmissionInfo) AdmissionDecision;

pub const ConnectOptions = struct {
    timeout_ms: ?u32 = null,
    cancel: ?*CancelToken = null,
    /// Optional candidate list overriding enrolled candidates for this dial.
    candidates: ?[]const AddressCandidate = null,
};

pub const StreamOptions = struct {
    class: StreamClass = .interactive,
};

pub const IoOptions = struct {
    timeout_ms: ?u32 = null,
    cancel: ?*CancelToken = null,
};

/// Pointer-free options for non-blocking `Endpoint.submitConnect`.
/// Cancellation is performed uniformly via O(1) lock-free `Endpoint.cancelOp(op_id)`.
pub const AsyncConnectOptions = struct {
    timeout_ms: ?u32 = null,
    /// Optional candidate list cloned and owned by the async dial operation.
    candidates: ?[]const AddressCandidate = null,
};

/// Pointer-free options for non-blocking `Endpoint.submitConnectAddress`.
/// Cancellation is performed uniformly via O(1) lock-free `Endpoint.cancelOp(op_id)`.
pub const AsyncConnectAddressOptions = struct {
    timeout_ms: ?u32 = null,
};

pub const InitError = error{
    InvalidLimits,
    InvalidPathPolicy,
    UnsupportedPathPolicy,
    InterfaceNotFound,
    InterfacePinDenied,
    OutOfMemory,
    OpenSslError,
    ResourceExhausted,
    ConcurrencyUnavailable,
} || std.Io.net.IpAddress.BindError;

pub const ConnectError = error{
    InvalidAlpn,
    EndpointClosed,
    PeerRevoked,
    NoRoute,
    InterfaceNotFound,
    InterfacePinDenied,
    IdentityMismatch,
    CertificateInvalid,
    ProtocolMismatch,
    AdmissionDenied,
    ResourceExhausted,
    DeadlineExceeded,
    Canceled,
    ConnectionLost,
    OutOfMemory,
    OpenSslError,
};

pub const AcceptError = error{
    InvalidAlpn,
    ProtocolNotRegistered,
    EndpointClosed,
    DeadlineExceeded,
    Canceled,
};

pub const StreamOpenError = error{
    EndpointClosed,
    ConnectionClosed,
    PeerRevoked,
    ConnectionLost,
    ResourceExhausted,
    OutOfMemory,
    OpenSslError,
};

pub const StreamAcceptError = error{
    EndpointClosed,
    ConnectionClosed,
    PeerRevoked,
    ConnectionLost,
    DeadlineExceeded,
    Canceled,
};

pub const StreamReadError = error{
    EndpointClosed,
    ConnectionClosed,
    PeerRevoked,
    ConnectionLost,
    StreamClosed,
    StreamReset,
    WrongDirection,
    DeadlineExceeded,
    Canceled,
};

pub const StreamWriteError = error{
    EndpointClosed,
    ConnectionClosed,
    PeerRevoked,
    ConnectionLost,
    StreamClosed,
    StreamReset,
    WrongDirection,
    ResourceExhausted,
    DeadlineExceeded,
    Canceled,
};

pub fn mapConnectionTerminalError(err: ?anyerror) StreamOpenError {
    if (err) |e| {
        if (e == error.EndpointClosed) return error.EndpointClosed;
        if (e == error.PeerRevoked) return error.PeerRevoked;
        if (e == error.ConnectionLost) return error.ConnectionLost;
    }
    return error.ConnectionClosed;
}

pub fn mapAcceptTerminalError(err: ?anyerror) StreamAcceptError {
    if (err) |e| {
        if (e == error.EndpointClosed) return error.EndpointClosed;
        if (e == error.PeerRevoked) return error.PeerRevoked;
        if (e == error.ConnectionLost) return error.ConnectionLost;
    }
    return error.ConnectionClosed;
}

pub fn mapReadTerminalError(err: ?anyerror) StreamReadError {
    if (err) |e| {
        if (e == error.EndpointClosed) return error.EndpointClosed;
        if (e == error.PeerRevoked) return error.PeerRevoked;
        if (e == error.ConnectionLost) return error.ConnectionLost;
    }
    return error.ConnectionClosed;
}

pub fn mapWriteTerminalError(err: ?anyerror) StreamWriteError {
    if (err) |e| {
        if (e == error.EndpointClosed) return error.EndpointClosed;
        if (e == error.PeerRevoked) return error.PeerRevoked;
        if (e == error.ConnectionLost) return error.ConnectionLost;
    }
    return error.ConnectionClosed;
}
