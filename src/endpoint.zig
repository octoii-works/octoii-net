const std = @import("std");
const path = @import("routing/path.zig");
const ice = @import("ice/agent.zig");
const control = @import("ice/control.zig");
const recovery = @import("routing/recovery.zig");
const adaptive = @import("routing/adaptive.zig");
const probe = @import("routing/probe.zig");
const wake = @import("runtime/wake.zig");
const Port = path.Port;
const relay = @import("transport/relay_client.zig");
const identity = @import("identity.zig");
const peer_address = @import("peer_address.zig");
const budget = @import("runtime/budget.zig");
const openssl = @import("transport/openssl.zig");
const c = openssl.c;

pub const PeerId = identity.PeerId;
pub const Identity = identity.Identity;
pub const AddressCandidate = identity.AddressCandidate;
pub const CandidateOrigin = identity.CandidateOrigin;
pub const PeerAddress = peer_address.PeerAddress;
pub const DirectEndpoint = peer_address.DirectEndpoint;
pub const RelayHint = peer_address.RelayHint;
pub const Limits = budget.Limits;
pub const BudgetSnapshot = budget.BudgetSnapshot;
pub const StreamClass = budget.StreamClass;

/// Per-engine scheduling & wake diagnostics snapshot (internal/experimental observability).
pub const EngineWakeStats = struct {
    turns: u64 = 0,
    empty_turns: u64 = 0,
    udp_rx_wakes: u64 = 0,
    control_wakes: u64 = 0,
    pong_wakes: u64 = 0,
    timeout_empty_wakes: u64 = 0,
    timeout_work_wakes: u64 = 0,
    cancel_wakes: u64 = 0,
    infinite_waits: u64 = 0,
    min_wait_ms: u32 = 0,
    max_wait_ms: u32 = 0,
    last_wait_ms: u32 = 0,
    ssl_timeout_infinite: u64 = 0,
    ssl_timeout_gt20ms: u64 = 0,
};

/// Endpoint-wide scheduling & wake diagnostics snapshot across all internal loops.
pub const ScheduleSnapshot = struct {
    reactor: EngineWakeStats = .{},
    client: EngineWakeStats = .{},
    listener: EngineWakeStats = .{},
    relay_link: EngineWakeStats = .{},
    sync_wait_timeouts: u64 = 0,
};

const AtomicEngineWakeStats = struct {
    turns: std.atomic.Value(u64) = .init(0),
    empty_turns: std.atomic.Value(u64) = .init(0),
    udp_rx_wakes: std.atomic.Value(u64) = .init(0),
    control_wakes: std.atomic.Value(u64) = .init(0),
    pong_wakes: std.atomic.Value(u64) = .init(0),
    timeout_empty_wakes: std.atomic.Value(u64) = .init(0),
    timeout_work_wakes: std.atomic.Value(u64) = .init(0),
    cancel_wakes: std.atomic.Value(u64) = .init(0),
    infinite_waits: std.atomic.Value(u64) = .init(0),
    min_wait_ms: std.atomic.Value(u32) = .init(std.math.maxInt(u32)),
    max_wait_ms: std.atomic.Value(u32) = .init(0),
    last_wait_ms: std.atomic.Value(u32) = .init(0),
    ssl_timeout_infinite: std.atomic.Value(u64) = .init(0),
    ssl_timeout_gt20ms: std.atomic.Value(u64) = .init(0),

    fn recordWait(self: *AtomicEngineWakeStats, maybe_wait_ms: ?u32) void {
        const wait_ms = maybe_wait_ms orelse {
            _ = self.infinite_waits.fetchAdd(1, .monotonic);
            return;
        };
        self.last_wait_ms.store(wait_ms, .monotonic);
        var cur_min = self.min_wait_ms.load(.monotonic);
        while (wait_ms < cur_min) {
            if (self.min_wait_ms.cmpxchgWeak(cur_min, wait_ms, .monotonic, .monotonic)) |actual| {
                cur_min = actual;
            } else break;
        }
        var cur_max = self.max_wait_ms.load(.monotonic);
        while (wait_ms > cur_max) {
            if (self.max_wait_ms.cmpxchgWeak(cur_max, wait_ms, .monotonic, .monotonic)) |actual| {
                cur_max = actual;
            } else break;
        }
    }

    fn recordSslRawTimeout(self: *AtomicEngineWakeStats, domain: *c.SSL) void {
        var tv: c.struct_timeval = undefined;
        var infinite: c_int = 0;
        if (c.SSL_get_event_timeout(domain, &tv, &infinite) == 1) {
            if (infinite != 0) {
                _ = self.ssl_timeout_infinite.fetchAdd(1, .monotonic);
            } else if (tv.tv_sec > 0 or tv.tv_usec > 20_000) {
                _ = self.ssl_timeout_gt20ms.fetchAdd(1, .monotonic);
            }
        }
    }

    fn snapshot(self: *const AtomicEngineWakeStats) EngineWakeStats {
        const min_v = self.min_wait_ms.load(.monotonic);
        return .{
            .turns = self.turns.load(.monotonic),
            .empty_turns = self.empty_turns.load(.monotonic),
            .udp_rx_wakes = self.udp_rx_wakes.load(.monotonic),
            .control_wakes = self.control_wakes.load(.monotonic),
            .pong_wakes = self.pong_wakes.load(.monotonic),
            .timeout_empty_wakes = self.timeout_empty_wakes.load(.monotonic),
            .timeout_work_wakes = self.timeout_work_wakes.load(.monotonic),
            .cancel_wakes = self.cancel_wakes.load(.monotonic),
            .infinite_waits = self.infinite_waits.load(.monotonic),
            .min_wait_ms = if (min_v == std.math.maxInt(u32)) 0 else min_v,
            .max_wait_ms = self.max_wait_ms.load(.monotonic),
            .last_wait_ms = self.last_wait_ms.load(.monotonic),
            .ssl_timeout_infinite = self.ssl_timeout_infinite.load(.monotonic),
            .ssl_timeout_gt20ms = self.ssl_timeout_gt20ms.load(.monotonic),
        };
    }

    fn reset(self: *AtomicEngineWakeStats) void {
        self.turns.store(0, .monotonic);
        self.empty_turns.store(0, .monotonic);
        self.udp_rx_wakes.store(0, .monotonic);
        self.control_wakes.store(0, .monotonic);
        self.pong_wakes.store(0, .monotonic);
        self.timeout_empty_wakes.store(0, .monotonic);
        self.timeout_work_wakes.store(0, .monotonic);
        self.cancel_wakes.store(0, .monotonic);
        self.infinite_waits.store(0, .monotonic);
        self.min_wait_ms.store(std.math.maxInt(u32), .monotonic);
        self.max_wait_ms.store(0, .monotonic);
        self.last_wait_ms.store(0, .monotonic);
        self.ssl_timeout_infinite.store(0, .monotonic);
        self.ssl_timeout_gt20ms.store(0, .monotonic);
    }
};

/// ADR 0001: Host-provided runtime facilities for `Endpoint.initWithRuntime`.
/// Borrowed until `Endpoint.deinit()` returns; never destroyed by the SDK.
pub const Runtime = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
};

/// Experimental single-peer ICE profile.
/// Defaults strictly to IPv4 loopback (`127.0.0.1`, `typ host` only, no STUN).
/// Explicit single-address non-loopback binds (`bind_address`), approved numeric
/// STUN servers (`stun`), `typ srflx` (`allow_srflx`), and explicit CIDR allowlists
/// (`allowed_prefixes`) are strictly opt-in and fail-closed at `attachRelay`.
/// Wildcard binds (`0.0.0.0`, `::`) are never exposed in the public SDK.
pub const IceLoopbackFamily = path.IceLoopbackFamily;
pub const IcePrefix = path.IcePrefix;
pub const IceStunConfig = path.IceStunConfig;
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
    /// and every dynamic `draft2` ephemeral route created for `remote`.
    ice: ?IceConfig = null,
};

pub const Config = struct {
    /// Local Ed25519 identity. When `null`, generated automatically via the runtime's `std.Io`.
    identity: ?Identity = null,
    /// Optional UDP address to bind and accept incoming QUIC connections on.
    listen_address: ?std.Io.net.IpAddress = null,
    /// Finite resource limits enforced identically in both `init` and `initWithRuntime`.
    limits: Limits = .{},
    /// RFC 0001 §3: If true, require hybrid PQ key exchange (`X25519MLKEM768`).
    require_hybrid_kex: bool = false,
    /// Certificate generation profile. Defaults to compliant RFC 0001 §3.1 leaf.
    cert_spec: openssl.CertSpec = .{},
};

/// Stack-allocated per-operation waiter backed by a sticky `std.Io.Event`.
/// Woken lock-free (`ev.set`) without acquiring any Endpoint, listener, or client mutex,
/// eliminating both periodic timeout polling and lock-holding cancellation broadcasts.
const SyncWaiter = struct {
    io: std.Io,
    ev: std.Io.Event = .unset,
    next: ?*SyncWaiter = null,
    in_list: bool = false,
};

/// Intrusive waiter list protected strictly by a tiny leaf `OsMutex` (never held across
/// OpenSSL, I/O, allocators, or any Endpoint/Reactor mutex).
const WaitList = struct {
    mu: wake.OsMutex = .{},
    head: ?*SyncWaiter = null,

    fn push(self: *WaitList, w: *SyncWaiter) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (w.in_list) return;
        w.next = self.head;
        self.head = w;
        w.in_list = true;
    }

    fn remove(self: *WaitList, w: *SyncWaiter) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (!w.in_list) return;
        var link = &self.head;
        while (link.*) |node| {
            if (node == w) {
                link.* = node.next;
                w.next = null;
                w.in_list = false;
                return;
            }
            link = &node.next;
        }
        w.in_list = false;
    }

    fn notifyAll(self: *WaitList) void {
        self.mu.lock();
        defer self.mu.unlock();
        var cur = self.head;
        while (cur) |w| : (cur = w.next) {
            w.ev.set(w.io);
        }
    }
};

/// Per-token registration linking a `CancelToken` to a stack-allocated `SyncWaiter`
/// and optional Reactor `WakeSignal`.
/// ZERO global shared buckets and ZERO O(N) scan across unrelated tokens:
/// each `CancelToken` owns its own leaf `OsMutex` + waiter head, so canceling token A
/// never contends with or scans waiters belonging to any other token B, and never
/// acquires Endpoint, listener, or Reactor transport locks.
const CancelLink = struct {
    tok: ?*CancelToken = null,
    waiter: *SyncWaiter = undefined,
    reactor_wake: ?*wake.WakeSignal = null,
    next: ?*CancelLink = null,

    fn register(
        self: *CancelLink,
        tok_opt: ?*CancelToken,
        waiter: *SyncWaiter,
        reactor_wake: ?*wake.WakeSignal,
    ) void {
        const tok = tok_opt orelse return;
        self.* = .{
            .tok = tok,
            .waiter = waiter,
            .reactor_wake = reactor_wake,
            .next = null,
        };
        tok.mu.lock();
        self.next = tok.head;
        tok.head = self;
        const already = tok.canceled.load(.acquire);
        tok.mu.unlock();
        if (already) {
            waiter.ev.set(waiter.io);
            if (reactor_wake) |rw| rw.signal();
        }
    }

    fn unregister(self: *CancelLink) void {
        const tok = self.tok orelse return;
        tok.mu.lock();
        var link = &tok.head;
        while (link.*) |node| {
            if (node == self) {
                link.* = node.next;
                self.next = null;
                break;
            }
            link = &node.next;
        }
        tok.mu.unlock();
        self.tok = null;
    }
};

/// Event-driven condition primitive replacing periodic `std.Io.Condition.waitTimeout` loops.
/// Supports zero-timeout idle waits, exact user deadlines, and per-token `CancelToken` wakes.
const NotifyCond = struct {
    waiters: WaitList = .{},

    fn broadcast(self: *NotifyCond, _: std.Io) void {
        self.waiters.notifyAll();
    }

    fn waitUncancelable(self: *NotifyCond, io: std.Io, mutex: *std.Io.Mutex) void {
        var waiter = SyncWaiter{ .io = io };
        self.waiters.push(&waiter);
        mutex.unlock(io);
        waiter.ev.waitUncancelable(io);
        self.waiters.remove(&waiter);
        mutex.lockUncancelable(io);
    }

    /// Release `mutex`, sleep until `broadcast()`, `cancel_a`/`cancel_b`, `std.Io` cancel,
    /// or exact monotonic `deadline_ns` (`null` = infinite kernel wait), then re-acquire `mutex`.
    /// Returns `true` if the wait ended due to `deadline_ns` expiring.
    fn waitCancelable(
        self: *NotifyCond,
        io: std.Io,
        mutex: *std.Io.Mutex,
        deadline_ns: ?i96,
        cancel_a: ?*CancelToken,
        cancel_b: ?*CancelToken,
        reactor_wake: ?*wake.WakeSignal,
        timeout_counter: ?*std.atomic.Value(u64),
    ) error{Canceled}!bool {
        var waiter = SyncWaiter{ .io = io };
        var link_a: CancelLink = .{};
        var link_b: CancelLink = .{};

        self.waiters.push(&waiter);
        link_a.register(cancel_a, &waiter, reactor_wake);
        link_b.register(cancel_b, &waiter, reactor_wake);

        mutex.unlock(io);

        var timed_out = false;
        var io_canceled = false;
        if (deadline_ns) |dl| {
            waiter.ev.waitTimeout(io, .{
                .deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = dl } },
            }) catch |err| switch (err) {
                error.Timeout => {
                    timed_out = true;
                    if (timeout_counter) |ctr| _ = ctr.fetchAdd(1, .monotonic);
                },
                error.Canceled => {
                    io_canceled = true;
                },
            };
        } else {
            waiter.ev.wait(io) catch |err| switch (err) {
                error.Canceled => {
                    io_canceled = true;
                },
            };
        }

        // Unlink under per-token / waiter-list leaf locks BEFORE stack unwind so any
        // concurrent `ev.set()` finishes cleanly before `waiter` is destroyed.
        link_b.unregister();
        link_a.unregister();
        self.waiters.remove(&waiter);

        mutex.lockUncancelable(io);
        if (io_canceled) return error.Canceled;
        return timed_out;
    }
};

/// Lightweight cooperative cancellation token usable alongside native `std.Io` cancellation.
/// Per-token synchronized (no global shared bucket, no Endpoint/Reactor locks): canceling
/// this token wakes only waiters attached to this token and never contends with other tokens.
/// Do not move/copy a `CancelToken` by value while operations hold pointers to it.
pub const CancelToken = struct {
    canceled: std.atomic.Value(bool) = .init(false),
    mu: wake.OsMutex = .{},
    head: ?*CancelLink = null,

    pub fn cancel(self: *CancelToken) void {
        self.canceled.store(true, .seq_cst);
        self.mu.lock();
        defer self.mu.unlock();
        var cur = self.head;
        while (cur) |item| : (cur = item.next) {
            item.waiter.ev.set(item.waiter.io);
            if (item.reactor_wake) |rw| rw.signal();
        }
    }

    pub fn isCanceled(self: *const CancelToken) bool {
        return self.canceled.load(.acquire);
    }
};

pub const AdmissionDecision = enum {
    admit,
    deny,
};

pub const AdmissionFn = *const fn (ctx: ?*anyopaque, peer_id: PeerId, alpn: []const u8) AdmissionDecision;
pub const ConnectionHandlerFn = *const fn (ctx: ?*anyopaque, conn: Connection) void;

pub const ProtocolConfig = struct {
    admission_fn: AdmissionFn,
    admission_ctx: ?*anyopaque = null,
    handler_fn: ?ConnectionHandlerFn = null,
    handler_ctx: ?*anyopaque = null,
    /// Whether connections admitted under this protocol may share an ICE-enabled
    /// direct path route. Defaults to `true`; set `false` for relay-only services
    /// that must never attach to an ICE peer route (ADR 0002).
    allow_direct_ice: bool = true,
};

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

pub const InitError = error{
    InvalidLimits,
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

/// Stable heap-allocated runtime owned exclusively by an `Endpoint` created via `Endpoint.init`.
const OwnedRuntime = struct {
    safe_alloc: std.heap.SafeAllocator,
    threaded: std.Io.Threaded,

    fn create(max_workers: u32) error{OutOfMemory}!*OwnedRuntime {
        const self = try std.heap.page_allocator.create(OwnedRuntime);
        errdefer std.heap.page_allocator.destroy(self);

        self.safe_alloc = std.heap.SafeAllocator.init(std.heap.page_allocator, .{});
        errdefer _ = self.safe_alloc.deinit();

        // Allow endpoint workers plus headroom for any internal test/callback concurrency.
        const limit = @max(max_workers, 2);
        self.threaded = std.Io.Threaded.init(self.safe_alloc.allocator(), .{
            .concurrent_limit = .limited(limit),
        });
        return self;
    }

    fn runtime(self: *OwnedRuntime) Runtime {
        return .{
            .allocator = self.safe_alloc.allocator(),
            .io = self.threaded.io(),
        };
    }

    fn destroy(self: *OwnedRuntime) void {
        self.threaded.deinit();
        const leaks = self.safe_alloc.deinit();
        std.debug.assert(leaks == 0);
        std.heap.page_allocator.destroy(self);
    }
};

const PeerEntry = struct {
    candidates: std.ArrayListUnmanaged(AddressCandidate) = .empty,
    revoked: bool = false,
    last_revoke_seq: u64 = 0,
};

const OomRevokeMark = struct {
    peer_id: PeerId = .{ .bytes = @splat(0) },
    seq: u64 = 0,
};

const InFlightPeerOp = struct {
    peer_id: PeerId,
    revoked: bool = false,
    next: ?*InFlightPeerOp = null,
};

const InboundAdmissionSlot = struct {
    in_use: bool = false,
    op: InFlightPeerOp = .{ .peer_id = .{ .bytes = @splat(0) } },
};

const ProtocolEntry = struct {
    alpn: []u8,
    config: ProtocolConfig,
    accept_queue: std.ArrayListUnmanaged(*ConnectionState) = .empty,
    removed: bool = false,
    generation: u64 = 1,
};

const max_ephemeral_routes_cap: usize = 64;
const default_ephemeral_liveness_quiet_ms: u32 = 5_000;
const default_ephemeral_liveness_timeout_ms: u32 = 2_500;
const default_ephemeral_idle_ttl_ms: u32 = 2_000;

const LivenessState = enum {
    /// Quiet period not reached yet (or last probe succeeded / could not enqueue locally).
    idle,
    /// Probe packet is queued in `liveness_pending_pkt` awaiting actual WSS write;
    /// peer reply deadline has NOT started yet.
    queued,
    /// Probe packet was written to WSS by `runRelayLink`; awaiting authenticated
    /// `probe.success` before `liveness_deadline_ns`.
    sent,
};

/// Isolated per-instance server-side QUIC receive/send context for one `octoii-relay.draft2`
/// ephemeral dialer `(peer, route_id != 0)` bound to a specific WSS session generation.
/// Each ephemeral route owns its own `DgramPair` and `SSL_new_listener` (sharing `l.server_ctx`),
/// giving provably exact QUIC attribution without heuristics and zero UDP socket leakage.
const EphemeralRelayRoute = struct {
    refs: std.atomic.Value(u32) = .init(1),
    endpoint: *EndpointState,
    peer: PeerId,
    route_id: u64,
    wss_gen: u64,
    dgram_pair: openssl.DgramPair,
    listener_ssl: ?*c.SSL,
    logical: std.Io.net.IpAddress,
    created_ns: i96,
    last_activity_ns: i96,
    ever_connected: bool = false,
    revoked: bool = false,
    failed: bool = false,
    detached: bool = false,
    /// Number of active PendingInbound, in-flight admissions, and non-closed ConnectionState
    /// instances bound to this ephemeral route (protected by `l.mutex`).
    active_refs: u32 = 0,
    /// Per-instance ICE configuration & carrier state (protected by `l.mutex`).
    /// Strictly owned by this `(peer, route_id, wss_gen)` instance — never shared
    /// across sibling ephemeral routes or the stable `route_id = 0` listener route.
    carrier: ?path.Carrier = null,
    ice_agent: ?*anyopaque = null,
    ice_checks: ?adaptive.Config = null,
    ice_policy: path.IcePolicy = path.IcePolicy.loopback(.ip4),
    ice_epoch: u64 = 0,
    ice_negotiating: bool = false,
    active: path.Kind = .relay,
    auto: ?adaptive.State = null,
    reason: adaptive.Reason = .initial,
    switches: u64 = 0,
    probe_cursor: usize = 0,
    /// True once this route's underlying Relay WSS generation or return-route (`0x04`)
    /// was lost while a validated `.direct` ICE carrier was active. Prevents any Relay
    /// traffic or silent re-attachment to a new WSS generation while letting the already
    /// validated `.direct` connection continue until direct fails or closes.
    relay_failed: bool = false,
    /// Authenticated liveness probe state (protected by `l.mutex`) used to reclaim
    /// silently vanished peers even without FIN or Relay `0x04`, while keeping healthy
    /// idle streams alive. Strictly separates local enqueue, queued-in-memory, and
    /// WSS-sent states so local budget pressure never causes false disconnects.
    liveness_state: LivenessState = .idle,
    liveness_tx: probe.Tx = @splat(0),
    liveness_conn: ?*ConnectionState = null,
    /// Pre-reserved `probe.size` bytes accounted inside `endpoint.tracker.queued_bytes`
    /// while this ephemeral route is attached so normal data saturation cannot starve
    /// liveness probes. Released immediately on detach / release.
    control_reserved_bytes: usize = 0,
    liveness_pending_pkt: ?path.Packet = null,
    liveness_next_ns: i96 = 0,
    liveness_deadline_ns: i96 = 0,
    liveness_attempts: u8 = 0,
    packets: [32]path.Packet = undefined,
    head: usize = 0,
    count: usize = 0,

    fn retain(self: *EphemeralRelayRoute) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    fn release(self: *EphemeralRelayRoute) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            if (self.ice_agent != null) {
                detachEphemeralIceLocked(self.endpoint, self, .address_changed);
            }
            self.stopProbing();
            self.clearPackets();
            self.releaseControlBudget();
            if (self.listener_ssl) |lssl| {
                c.SSL_free(lssl);
                self.listener_ssl = null;
            }
            self.dgram_pair.deinit();
            self.endpoint.allocator().destroy(self);
        }
    }

    fn status(self: *const EphemeralRelayRoute) path.Status {
        return .{
            .active = self.active,
            .automatic = self.auto != null,
            .reason = self.reason,
            .last_direct_rtt_ns = if (self.auto) |a| a.rtt_ns else null,
            .switches = self.switches,
        };
    }

    fn choose(self: *EphemeralRelayRoute, kind: path.Kind, reason: adaptive.Reason) void {
        if (kind != self.active) {
            self.clearPackets();
            self.switches +|= 1;
        }
        self.active = kind;
        self.reason = reason;
    }

    fn stopProbing(self: *EphemeralRelayRoute) void {
        if (self.auto) |*a| a.cancel(&self.endpoint.tracker);
        self.auto = null;
    }

    fn isDirectSurviving(self: *const EphemeralRelayRoute) bool {
        return self.relay_failed and self.active == .direct and self.carrier != null and !self.revoked and !self.failed and !self.detached;
    }

    fn isAliveForGen(self: *const EphemeralRelayRoute, active_relay_gen: u64) bool {
        if (self.revoked or self.failed or self.detached) return false;
        if (self.isDirectSurviving()) return true;
        return !self.relay_failed and active_relay_gen != 0 and self.wss_gen == active_relay_gen;
    }

    fn receiveRelay(self: *const EphemeralRelayRoute) bool {
        return !self.revoked and !self.failed and !self.detached and !self.relay_failed and (self.active == .relay or self.auto != null);
    }

    fn receiveDirect(self: *const EphemeralRelayRoute, now_ns: i96) bool {
        if (self.revoked or self.failed or self.detached or self.carrier == null) return false;
        if (self.active == .direct) return true;
        if (self.auto) |state| return now_ns < state.peer_check_until;
        return false;
    }

    fn releaseControlBudget(self: *EphemeralRelayRoute) void {
        self.clearControlPacket();
        if (self.control_reserved_bytes > 0) {
            self.endpoint.tracker.releasePacket(self.control_reserved_bytes);
            self.control_reserved_bytes = 0;
        }
    }

    fn enqueueControlPacket(self: *EphemeralRelayRoute, io: std.Io, bytes: []const u8) bool {
        if (self.failed or self.relay_failed or self.revoked or self.detached or bytes.len == 0 or bytes.len > 2048) return false;
        if (self.control_reserved_bytes >= bytes.len) {
            var p = path.Packet{
                .len = bytes.len,
                .expires = std.Io.Clock.awake.now(io).nanoseconds + std.time.ns_per_s,
            };
            @memcpy(p.bytes[0..bytes.len], bytes);
            self.liveness_pending_pkt = p;
            self.endpoint.signalRelayWake();
            return true;
        }
        self.clearControlPacket();
        if (!self.endpoint.tracker.tryReservePacket(bytes.len)) return false;
        var p = path.Packet{
            .len = bytes.len,
            .expires = std.Io.Clock.awake.now(io).nanoseconds + std.time.ns_per_s,
        };
        @memcpy(p.bytes[0..bytes.len], bytes);
        self.liveness_pending_pkt = p;
        self.endpoint.signalRelayWake();
        return true;
    }

    fn popControlPacket(self: *EphemeralRelayRoute) ?path.Packet {
        const p = self.liveness_pending_pkt orelse return null;
        self.liveness_pending_pkt = null;
        if (self.control_reserved_bytes < p.len) {
            self.endpoint.tracker.releasePacket(p.len);
        }
        return p;
    }

    fn clearControlPacket(self: *EphemeralRelayRoute) void {
        if (self.popControlPacket()) |_| {}
    }

    fn confirmLivenessSentLocked(self: *EphemeralRelayRoute, tx: probe.Tx, sent_ns: i96, timeout_ns: i96) void {
        if (self.failed or self.relay_failed or self.revoked or self.detached or self.active != .relay) return;
        if (!std.crypto.timing_safe.eql(probe.Tx, self.liveness_tx, tx)) return;
        if (self.liveness_state == .queued) {
            self.liveness_state = .sent;
            self.liveness_attempts = 1;
            self.liveness_next_ns = sent_ns + @divTrunc(timeout_ns, 2);
            self.liveness_deadline_ns = sent_ns + timeout_ns;
        }
    }

    fn cancelQueuedLivenessLocked(self: *EphemeralRelayRoute, tx: probe.Tx) void {
        if (self.liveness_state == .queued and std.crypto.timing_safe.eql(probe.Tx, self.liveness_tx, tx)) {
            self.clearControlPacket();
            self.liveness_state = .idle;
            self.liveness_conn = null;
            self.liveness_attempts = 0;
            self.liveness_deadline_ns = 0;
            self.liveness_next_ns = 0;
        }
    }

    fn resetLivenessLocked(self: *EphemeralRelayRoute) void {
        self.clearControlPacket();
        self.liveness_state = .idle;
        self.liveness_conn = null;
        self.liveness_attempts = 0;
        self.liveness_deadline_ns = 0;
        self.liveness_next_ns = 0;
    }

    fn enqueuePacket(self: *EphemeralRelayRoute, io: std.Io, bytes: []const u8) void {
        if (self.failed or self.relay_failed or self.revoked or self.detached or self.count == self.packets.len) return;
        if (!self.endpoint.tracker.tryReservePacket(bytes.len)) return;
        const p = &self.packets[(self.head + self.count) % self.packets.len];
        @memcpy(p.bytes[0..bytes.len], bytes);
        p.len = bytes.len;
        p.expires = std.Io.Clock.awake.now(io).nanoseconds + std.time.ns_per_s;
        self.count += 1;
        self.endpoint.signalRelayWake();
    }

    fn popPacket(self: *EphemeralRelayRoute) ?path.Packet {
        if (self.count == 0) return null;
        const p = self.packets[self.head];
        self.head = (self.head + 1) % self.packets.len;
        self.count -= 1;
        self.endpoint.tracker.releasePacket(p.len);
        return p;
    }

    fn clearPackets(self: *EphemeralRelayRoute) void {
        self.clearControlPacket();
        while (self.popPacket()) |_| {}
    }

    fn flushOutgoingLocked(self: *EphemeralRelayRoute, io: std.Io) usize {
        var buf: [2048]u8 = undefined;
        var count: usize = 0;
        while (self.dgram_pair.drainDatagram(&buf)) |pkt| {
            count += 1;
            // Ephemeral routes NEVER send on `l.port.socket` (zero UDP leakage).
            if (self.failed or self.revoked or self.detached) continue;
            if (self.active == .direct) {
                if (self.carrier) |car| {
                    car.send(car.context, buf[0..pkt.len]);
                }
                continue;
            }
            if (self.relay_failed) continue;
            self.enqueuePacket(io, buf[0..pkt.len]);
        }
        return count;
    }
};

const PendingInbound = struct {
    ssl: *c.SSL,
    started_at_ns: i96,
    started_rev_seq: u64,
    handshaking: bool = true,
    ephemeral_route: ?*EphemeralRelayRoute = null,
};

const ListenerEngine = struct {
    port: Port,
    alpn_policy: openssl.AlpnPolicy,
    server_ctx: *c.SSL_CTX,
    listener_ssl: ?*c.SSL,
    dgram_pair: openssl.DgramPair,
    mutex: std.Io.Mutex = .init,
    cond: NotifyCond = .{},
    pending: std.ArrayListUnmanaged(PendingInbound) = .empty,
    connections: std.ArrayListUnmanaged(*ConnectionState) = .empty,
    /// Dynamic per-instance `draft2` ephemeral routes `(peer, route_id != 0)`,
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
};

const PendingDial = struct {
    ssl: ?*c.SSL,
    peer_id: PeerId,
    alpn_buf: [255]u8 = undefined,
    alpn_len: u8 = 0,
    local_cid: path.Cid = .{},
    state: enum { handshaking, connected, failed } = .handshaking,
    err: ?ConnectError = null,

    fn alpnSlice(self: *const PendingDial) []const u8 {
        return self.alpn_buf[0..self.alpn_len];
    }
};

/// Shared single-socket, single-worker QUIC outbound client domain (OpenSSL 3.5+
/// `SSL_new_listener` + `SSL_new_from_listener`) multiplexing many concurrent
/// outbound connections to arbitrary peers with per-connection certificate pinning.
const ClientEngine = struct {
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
};

const TransportOwner = union(enum) {
    listener: *ListenerEngine,
    client: *ClientEngine,

    fn port(self: TransportOwner) *Port {
        return switch (self) {
            inline else => |eng| &eng.port,
        };
    }

    fn mutex(self: TransportOwner) *std.Io.Mutex {
        return switch (self) {
            .listener => |l| &l.mutex,
            .client => |cl| &cl.mutex,
        };
    }

    fn cond(self: TransportOwner) *NotifyCond {
        return switch (self) {
            .listener => |l| &l.cond,
            .client => |cl| &cl.cond,
        };
    }

    fn wakeSignal(self: TransportOwner) *wake.WakeSignal {
        return switch (self) {
            .listener => |l| l.reactor_wake,
            .client => |cl| cl.reactor_wake,
        };
    }

    fn flushOutgoingLocked(self: TransportOwner, io: std.Io) usize {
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
    fn flushAndWakeLocked(self: TransportOwner, io: std.Io) void {
        _ = self.flushOutgoingLocked(io);
        self.wakeSignal().signal();
    }
};

const StreamState = struct {
    refs: std.atomic.Value(u32) = .init(1),
    conn: *ConnectionState,
    ssl: ?*c.SSL,
    stream_id: u64,
    unidirectional: bool,
    can_read: bool,
    can_write: bool,
    service_class: StreamClass = .interactive,
    write_in_progress: bool = false,
    write_concluded: bool = false,
    write_reset_local: bool = false,
    read_stopped_local: bool = false,
    closed_local: bool = false,
    remote_reset: bool = false,
    remote_fin: bool = false,
    // Only populated while negotiateIce borrows this stream. Engine locked.
    ice_epoch: ?u64 = null,
    tracked_queued_bytes: usize = 0,
    budget_held: bool = true,

    fn staleIceLocked(self: *StreamState) bool {
        const epoch = self.ice_epoch orelse return false;
        if (self.conn.ephemeral_route) |r| {
            return epoch != r.ice_epoch;
        }
        const route = self.conn.owner.port().findRouteByPeer(self.conn.peer_id) orelse return true;
        return epoch != route.ice_epoch;
    }

    fn retain(self: *StreamState) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    fn release(self: *StreamState) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const cs = self.conn;
            const ep = cs.endpoint;
            ep.unregisterOwnedStream(self);
            ep.allocator().destroy(self);
            cs.release();
        }
    }
};

const ConnectionState = struct {
    refs: std.atomic.Value(u32) = .init(1),
    endpoint: *EndpointState,
    owner: TransportOwner,
    ssl: ?*c.SSL,
    peer_id: PeerId,
    alpn_buf: [255]u8 = undefined,
    alpn_len: u8,
    closed: bool = false,
    terminal_err: ?anyerror = null,
    active_streams: u32 = 0,
    budget_held: bool = true,
    streams: std.ArrayListUnmanaged(*StreamState) = .empty,
    incoming_streams: std.ArrayListUnmanaged(*StreamState) = .empty,
    published: bool = false,
    started_rev_seq: u64 = 0,
    closed_atomic: std.atomic.Value(bool) = .init(false),
    /// Client-side QUIC local SCID captured on the Initial packet for direction
    /// demultiplexing over a shared dual-role WSS relay.
    local_cid: path.Cid = .{},
    /// Bound `draft2` ephemeral relay route on `ListenerEngine` (`null` for direct/static/client).
    ephemeral_route: ?*EphemeralRelayRoute = null,
    ephemeral_active_counted: bool = false,

    // The accept queue and the packet pump use different locks.
    lost: std.atomic.Value(bool) = .init(false),
    probe_keys: ?ProbeKeys = null,
    ice_busy: std.atomic.Value(bool) = .init(false),

    fn retain(self: *ConnectionState) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    fn release(self: *ConnectionState) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            self.endpoint.unregisterOwnedConnection(self);
            self.freeResources();
        }
    }

    fn alpnSlice(self: *const ConnectionState) []const u8 {
        return self.alpn_buf[0..self.alpn_len];
    }

    fn closeLocked(self: *ConnectionState, terminal_err: ?anyerror, rapid_quic_close: bool) void {
        if (self.closed) {
            if (self.terminal_err == null and terminal_err != null) {
                self.terminal_err = terminal_err;
            }
            self.closed_atomic.store(true, .release);
            return;
        }
        self.closed = true;
        if (terminal_err) |err| if (err == error.ConnectionLost) self.lost.store(true, .release);
        if (self.probe_keys) |*keys| {
            std.crypto.secureZero(u8, std.mem.asBytes(keys));
            self.probe_keys = null;
        }
        if (terminal_err) |e| self.terminal_err = e;

        // Invalidate all child streams and release their stream & queue budgets.
        for (self.streams.items) |st| {
            if (st.tracked_queued_bytes > 0) {
                self.endpoint.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
            }
            if (st.ssl) |s| {
                c.SSL_free(s);
                st.ssl = null;
            }
            if (st.budget_held) {
                self.endpoint.tracker.releaseStream(&self.active_streams);
                st.budget_held = false;
            }
            st.closed_local = true;
        }

        // Drop incoming_streams queue references (unaccepted streams).
        for (self.incoming_streams.items) |st| {
            st.release();
        }
        self.incoming_streams.clearRetainingCapacity();

        if (self.ssl) |s| {
            if (rapid_quic_close) {
                const args = c.SSL_SHUTDOWN_EX_ARGS{
                    .quic_error_code = 0,
                    .quic_reason = null,
                };
                _ = c.SSL_shutdown_ex(
                    s,
                    c.SSL_SHUTDOWN_FLAG_RAPID | c.SSL_SHUTDOWN_FLAG_NO_BLOCK | c.SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH,
                    &args,
                    @sizeOf(c.SSL_SHUTDOWN_EX_ARGS),
                );
                _ = c.SSL_handle_events(s);
                self.owner.flushAndWakeLocked(self.endpoint.io);
            }
            c.SSL_free(s);
            self.ssl = null;
        }

        if (self.ephemeral_route) |r| {
            if (self.ephemeral_active_counted) {
                if (r.active_refs > 0) r.active_refs -= 1;
                self.ephemeral_active_counted = false;
            }
            // Only reset in-flight liveness if this closing connection signed the challenge
            // or was the last active ref on `r`; surviving sibling connections keep their
            // own liveness checks or smoothly take over on the next tick.
            if (r.liveness_conn == self or r.active_refs == 0) {
                r.resetLivenessLocked();
            }
            if (self.owner == .listener) {
                const connections = self.owner.listener.connections.items;
                var surviving: usize = 0;
                var surviving_with_keys: usize = 0;
                for (connections) |other| {
                    if (other == self or other.closed or other.ephemeral_route != r) continue;
                    surviving += 1;
                    if (keysFor(other) != null) surviving_with_keys += 1;
                }
                if (surviving == 0) {
                    if (r.ice_checks != null) {
                        r.ice_epoch +%= 1;
                        detachEphemeralIceLocked(self.endpoint, r, .address_changed);
                        r.active = .relay;
                        r.reason = .initial;
                    }
                    if (r.relay_failed) {
                        r.failed = true;
                    }
                } else if (r.ice_checks != null and r.ice_agent != null) {
                    if (surviving_with_keys == 0) {
                        r.ice_epoch +%= 1;
                        detachEphemeralIceLocked(self.endpoint, r, .address_changed);
                        if (r.relay_failed) {
                            r.failed = true;
                            for (connections) |other| {
                                if (other != self and !other.closed and other.ephemeral_route == r) {
                                    other.closeLocked(error.ConnectionLost, false);
                                }
                            }
                        }
                    } else if (r.auto) |*state| {
                        state.cancel(&self.endpoint.tracker);
                        state.next = std.Io.Clock.awake.now(self.endpoint.io).nanoseconds;
                    }
                }
            }
        }

        if (self.budget_held) {
            self.endpoint.tracker.releaseConnection(self.peer_id);
            self.budget_held = false;
        }

        if (self.ephemeral_route == null) {
            if (self.owner.port().findRouteByPeer(self.peer_id)) |route| {
                const connections = switch (self.owner) {
                    inline else => |eng| eng.connections.items,
                };
                var surviving: usize = 0;
                var surviving_with_keys: usize = 0;
                for (connections) |other| {
                    if (other == self or other.closed or other.ephemeral_route != null or !other.peer_id.eql(self.peer_id)) continue;
                    surviving += 1;
                    if (keysFor(other) != null) surviving_with_keys += 1;
                }
                if (surviving == 0) {
                    // Last-owner cleanup: no live connections remain on this route.
                    route.direct_relay_lost = false;
                    if (route.ice_checks != null) {
                        route.ice_epoch +%= 1;
                        detachRouteIceLocked(self.endpoint, route, .address_changed);
                        route.active = .relay;
                        route.reason = .initial;
                    } else if (route.auto) |*state| {
                        state.cancel(route.tracker);
                        state.* = .{ .config = state.config };
                        route.clear();
                        route.active = .relay;
                        route.reason = .initial;
                    }
                } else if (route.ice_checks != null and route.ice_agent != null) {
                    if (surviving_with_keys == 0) {
                        // Cannot safely authenticate probes with any surviving connection:
                        // detach ICE and fall back to authenticated Relay for renegotiation.
                        route.ice_epoch +%= 1;
                        detachRouteIceLocked(self.endpoint, route, .address_changed);
                        if (route.failed or route.direct_relay_lost) {
                            route.direct_relay_lost = false;
                            for (connections) |other| {
                                if (other != self and !other.closed and other.ephemeral_route == null and other.peer_id.eql(self.peer_id)) {
                                    other.closeLocked(error.ConnectionLost, false);
                                }
                            }
                        }
                    } else if (route.auto) |*state| {
                        // Cancel any in-flight probe challenge from the closing connection and
                        // immediately re-verify using a surviving connection's own TLS keys.
                        state.cancel(route.tracker);
                        state.next = std.Io.Clock.awake.now(self.endpoint.io).nanoseconds;
                    }
                }
            }
        }
        self.closed_atomic.store(true, .release);
        self.owner.cond().broadcast(self.endpoint.io);
    }

    fn detachStreamsLocked(self: *ConnectionState) void {
        // Release the connection's own stream list refs; callers holding Stream handles
        // keep their StreamState alive until `stream.close()`.
        while (self.streams.items.len > 0) {
            const st = self.streams.pop().?;
            st.release();
        }
    }

    fn syncStreamWriteUsageLocked(self: *ConnectionState, st: *StreamState) void {
        const s = st.ssl orelse {
            if (st.tracked_queued_bytes > 0) {
                self.endpoint.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
            }
            return;
        };
        var used: u64 = 0;
        if (c.SSL_get_value_uint(s, c.SSL_VALUE_CLASS_GENERIC, c.SSL_VALUE_STREAM_WRITE_BUF_USED, &used) == 1) {
            const used_usize: usize = @intCast(used);
            if (used_usize < st.tracked_queued_bytes) {
                const delta = st.tracked_queued_bytes - used_usize;
                self.endpoint.tracker.releaseQueueBytes(&st.tracked_queued_bytes, delta);
            }
        }
    }

    fn pollIncomingStreamsLocked(self: *ConnectionState) void {
        if (self.closed) return;
        const conn_ssl = self.ssl orelse return;
        const alloc = self.endpoint.allocator();

        while (c.SSL_accept_stream(conn_ssl, c.SSL_ACCEPT_STREAM_NO_BLOCK)) |stream_ssl| {
            _ = c.SSL_set_mode(stream_ssl, c.SSL_MODE_ENABLE_PARTIAL_WRITE | c.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
            self.endpoint.tracker.reserveStream(&self.active_streams) catch {
                // Stream limit exhausted: reset incoming stream without leaking.
                const rargs = c.SSL_STREAM_RESET_ARGS{ .quic_error_code = 1 };
                _ = c.SSL_stream_reset(stream_ssl, &rargs, @sizeOf(c.SSL_STREAM_RESET_ARGS));
                c.SSL_free(stream_ssl);
                continue;
            };
            const st = alloc.create(StreamState) catch {
                self.endpoint.tracker.releaseStream(&self.active_streams);
                c.SSL_free(stream_ssl);
                continue;
            };
            const stype = c.SSL_get_stream_type(stream_ssl);
            // 1 ref for `self.streams`, 1 ref for `self.incoming_streams` (transferred to caller on accept).
            st.* = .{
                .refs = .init(2),
                .conn = self,
                .ssl = stream_ssl,
                .stream_id = c.SSL_get_stream_id(stream_ssl),
                .unidirectional = (stype != c.SSL_STREAM_TYPE_BIDI),
                .can_read = (stype & c.SSL_STREAM_TYPE_READ) != 0,
                .can_write = (stype & c.SSL_STREAM_TYPE_WRITE) != 0,
            };
            self.retain(); // held by StreamState until StreamState is destroyed
            self.streams.append(alloc, st) catch {
                self.endpoint.tracker.releaseStream(&self.active_streams);
                c.SSL_free(stream_ssl);
                alloc.destroy(st);
                self.release();
                continue;
            };
            self.incoming_streams.append(alloc, st) catch {
                _ = self.streams.pop();
                self.endpoint.tracker.releaseStream(&self.active_streams);
                c.SSL_free(stream_ssl);
                alloc.destroy(st);
                self.release();
                continue;
            };
            self.endpoint.registerOwnedStream(st) catch {
                _ = self.incoming_streams.pop();
                _ = self.streams.pop();
                self.endpoint.tracker.releaseStream(&self.active_streams);
                c.SSL_free(stream_ssl);
                alloc.destroy(st);
                self.release();
                continue;
            };
            self.owner.cond().broadcast(self.endpoint.io);
        }
        openssl.drainOpenSslErrors();
    }

    fn checkRemoteCloseLocked(self: *ConnectionState) void {
        if (self.closed) return;
        const conn_ssl = self.ssl orelse return;
        var close_info: c.SSL_CONN_CLOSE_INFO = std.mem.zeroes(c.SSL_CONN_CLOSE_INFO);
        if (c.SSL_get_conn_close_info(conn_ssl, &close_info, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1) {
            self.closeLocked(error.ConnectionLost, false);
        }
    }

    fn freeResources(self: *ConnectionState) void {
        const ep = self.endpoint;
        const alloc = ep.allocator();

        const m = self.owner.mutex();
        m.lockUncancelable(ep.io);
        self.closeLocked(error.ConnectionClosed, true);
        // Remove from owning engine's connection list (listener or shared client engine).
        switch (self.owner) {
            .listener => |l| {
                for (l.connections.items, 0..) |item, idx| {
                    if (item == self) {
                        _ = l.connections.swapRemove(idx);
                        break;
                    }
                }
            },
            .client => |cl| {
                for (cl.connections.items, 0..) |item, idx| {
                    if (item == self) {
                        _ = cl.connections.swapRemove(idx);
                        break;
                    }
                }
            },
        }
        const eph = self.ephemeral_route;
        self.ephemeral_route = null;
        self.streams.deinit(alloc);
        self.incoming_streams.deinit(alloc);
        m.unlock(ep.io);
        if (eph) |r| r.release();
        ep.drainIce();

        alloc.destroy(self);
    }
};

const EndpointState = struct {
    owned_runtime: ?*OwnedRuntime,
    backing_allocator: std.mem.Allocator,
    io: std.Io,
    tracker: budget.BudgetTracker,
    budget_alloc: budget.BudgetedAllocator,

    id: Identity,
    cert_bundle: openssl.CertBundle,
    require_hybrid_kex: bool,
    limits: Limits,

    mutex: std.Io.Mutex = .init,
    cond: NotifyCond = .{},
    closing: std.atomic.Value(bool) = .init(false),
    shutdown_done: bool = false,
    revocation_seq: std.atomic.Value(u64) = .init(0),

    /// Count of active API operations and user callbacks holding references to EndpointState.
    active_ops: std.atomic.Value(u32) = .init(0),
    ops_mutex: std.Io.Mutex = .init,
    ops_cond: std.Io.Condition = .init,

    peers: std.AutoHashMapUnmanaged([32]u8, PeerEntry) = .empty,
    protocols: std.StringHashMapUnmanaged(*ProtocolEntry) = .empty,
    /// All active connections registered for lookup/revocation/shutdown.
    all_connections: std.ArrayListUnmanaged(*ConnectionState) = .empty,
    /// Intrusive stack-allocated list of in-flight inbound admissions and outbound dials
    /// (protected by `mutex`). Allows zero-allocation revocation even when persisting a
    /// missing peer tombstone into `peers` fails with `OutOfMemory`.
    inflight_peer_ops: ?*InFlightPeerOp = null,
    /// Bounded zero-allocation ring recording `(peer_id, seq)` when `revokePeer` hits
    /// `OutOfMemory` inserting a missing tombstone; closes the unknown-identity window
    /// before an inbound handshake links its stable `InboundAdmissionSlot`.
    /// `oom_revoked_evicted_seq` records the highest evicted `seq` so unlinked handshakes
    /// started strictly before an eviction fail closed without harming live/linked/new ops.
    oom_revoked: [16]OomRevokeMark = @splat(.{}),
    oom_revoked_next: usize = 0,
    oom_revoked_evicted_seq: u64 = 0,

    /// Leaf-locked ownership registries of every live `ConnectionState` / `StreamState`
    /// allocated by this endpoint. Kept intact across `shutdown()` so caller handles may
    /// still call `.close()`; swept and destroyed during final `deinit()`.
    owned_mutex: std.Io.Mutex = .init,
    owned_connections: std.ArrayListUnmanaged(*ConnectionState) = .empty,
    owned_streams: std.ArrayListUnmanaged(*StreamState) = .empty,

    listener: ?*ListenerEngine = null,
    client_init_mutex: std.Io.Mutex = .init,
    relay_session: ?*RelaySession = null,
    client_v4: ?*ClientEngine = null,
    client_v6: ?*ClientEngine = null,
    listener_atomic: std.atomic.Value(?*ListenerEngine) = .init(null),
    client_v4_atomic: std.atomic.Value(?*ClientEngine) = .init(null),
    client_v6_atomic: std.atomic.Value(?*ClientEngine) = .init(null),
    reactor_wake: wake.WakeSignal = .{},
    reactor_started: bool = false,
    reactor_worker_reserved: bool = false,
    group: std.Io.Group = .init,

    // Detach under the route's engine lock. Join callbacks only outside it.
    ice_retired: std.atomic.Value(?*ice.Agent) = .init(null),
    relay_wake_sig: std.atomic.Value(?*wake.WakeSignal) = .init(null),

    // Zero-allocation per-engine scheduling diagnostics counters.
    reactor_sched: AtomicEngineWakeStats = .{},
    client_sched: AtomicEngineWakeStats = .{},
    listener_sched: AtomicEngineWakeStats = .{},
    relay_sched: AtomicEngineWakeStats = .{},
    sync_wait_timeouts: std.atomic.Value(u64) = .init(0),

    fn signalRelayWake(self: *const EndpointState) void {
        if (self.relay_wake_sig.load(.acquire)) |w| w.signal();
    }

    fn signalAllEngines(self: *EndpointState) void {
        self.reactor_wake.signal();
        self.signalRelayWake();
    }

    /// Start the single per-Endpoint Reactor executor on first listener or outbound bind.
    /// Caller MUST hold `self.client_init_mutex`. Never spawns more than one Reactor task.
    fn ensureReactorStartedLocked(self: *EndpointState) error{ ResourceExhausted, ConcurrencyUnavailable }!void {
        if (self.reactor_started) {
            self.reactor_wake.signal();
            return;
        }
        try self.tracker.reserveWorker();
        errdefer self.tracker.releaseWorker();
        self.group.concurrent(self.io, reactorLoop, .{self}) catch |err| switch (err) {
            error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        };
        self.reactor_started = true;
        self.reactor_worker_reserved = true;
        self.reactor_wake.signal();
    }

    fn drainIce(self: *EndpointState) void {
        if (!ice.enabled or self.ice_retired.load(.acquire) == null) return;
        var next = self.ice_retired.swap(null, .acq_rel);
        while (next) |agent| {
            next = agent.next;
            agent.destroy(self.allocator());
        }
    }

    fn allocator(self: *EndpointState) std.mem.Allocator {
        return self.budget_alloc.allocator();
    }

    fn isClosing(self: *const EndpointState) bool {
        return self.closing.load(.acquire);
    }

    fn beginOp(self: *EndpointState) bool {
        if (self.isClosing()) return false;
        _ = self.active_ops.fetchAdd(1, .acq_rel);
        if (self.isClosing()) {
            self.endOp();
            return false;
        }
        return true;
    }

    fn endOp(self: *EndpointState) void {
        const prev = self.active_ops.fetchSub(1, .acq_rel);
        std.debug.assert(prev > 0);
        if (prev == 1) {
            self.ops_mutex.lockUncancelable(self.io);
            self.ops_cond.broadcast(self.io);
            self.ops_mutex.unlock(self.io);
        }
    }

    fn waitForActiveOps(self: *EndpointState) void {
        self.ops_mutex.lockUncancelable(self.io);
        defer self.ops_mutex.unlock(self.io);
        while (self.active_ops.load(.acquire) > 0) {
            self.ops_cond.waitUncancelable(self.io, &self.ops_mutex);
        }
    }

    fn linkInFlightPeerOpLocked(self: *EndpointState, node: *InFlightPeerOp) void {
        node.next = self.inflight_peer_ops;
        self.inflight_peer_ops = node;
    }

    fn unlinkInFlightPeerOpLocked(self: *EndpointState, target: *InFlightPeerOp) void {
        var link = &self.inflight_peer_ops;
        while (link.*) |node| {
            if (node == target) {
                link.* = node.next;
                target.next = null;
                return;
            }
            link = &node.next;
        }
    }

    fn acquireInboundSlotLocked(self: *EndpointState, l: *ListenerEngine, peer_id: PeerId) ?*InboundAdmissionSlot {
        for (l.admission_slots) |*slot| {
            if (!slot.in_use) {
                slot.in_use = true;
                slot.op = .{
                    .peer_id = peer_id,
                    .revoked = false,
                    .next = null,
                };
                self.linkInFlightPeerOpLocked(&slot.op);
                return slot;
            }
        }
        return null;
    }

    fn releaseInboundSlotLocked(self: *EndpointState, slot: *InboundAdmissionSlot) void {
        self.unlinkInFlightPeerOpLocked(&slot.op);
        slot.in_use = false;
    }

    fn recordOomRevokeLocked(self: *EndpointState, peer_id: PeerId, seq: u64) void {
        const idx = self.oom_revoked_next % self.oom_revoked.len;
        const prev = self.oom_revoked[idx];
        if (prev.seq > self.oom_revoked_evicted_seq) {
            self.oom_revoked_evicted_seq = prev.seq;
        }
        self.oom_revoked[idx] = .{
            .peer_id = peer_id,
            .seq = seq,
        };
        self.oom_revoked_next +%= 1;
    }

    fn latestOomRevokeSeqLocked(self: *const EndpointState, peer_id: PeerId) u64 {
        var latest: u64 = 0;
        for (self.oom_revoked) |mark| {
            if (mark.seq > latest and mark.peer_id.eql(peer_id)) {
                latest = mark.seq;
            }
        }
        return latest;
    }

    fn hasOomRevokeSinceLocked(self: *const EndpointState, peer_id: PeerId, started_rev_seq: u64) bool {
        for (self.oom_revoked) |mark| {
            if (mark.seq > started_rev_seq and mark.peer_id.eql(peer_id)) {
                return true;
            }
        }
        return false;
    }

    fn isPeerRevoked(self: *EndpointState, peer_id: PeerId) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.peers.get(peer_id.bytes)) |entry| {
            return entry.revoked;
        }
        return false;
    }

    /// Pre-link revocation check used ONLY when an inbound handshake's peer identity first
    /// becomes known (before acquiring its stable `InboundAdmissionSlot`). If OOM revocation
    /// history after `started_rev_seq` was evicted while identity was unknown, fail closed
    /// so this old handshake retries; live connections, already-linked ops, and newer
    /// handshakes are completely unaffected.
    fn isPreLinkInboundRevokedLocked(self: *const EndpointState, peer_id: PeerId, started_rev_seq: u64) bool {
        if (self.isPeerOpRevokedLocked(peer_id, started_rev_seq)) return true;
        return started_rev_seq < self.oom_revoked_evicted_seq;
    }

    /// Trust check for an operation already tracked on `inflight_peer_ops` or `all_connections`.
    /// Does NOT depend on evictable history: `inflight_peer_ops` / `all_connections` receive
    /// exact per-peer revocation directly.
    fn isPeerOpRevokedLocked(self: *const EndpointState, peer_id: PeerId, started_rev_seq: u64) bool {
        if (self.peers.get(peer_id.bytes)) |entry| {
            if (entry.revoked or entry.last_revoke_seq > started_rev_seq) return true;
        }
        return self.hasOomRevokeSinceLocked(peer_id, started_rev_seq);
    }

    fn isPeerOpRevoked(self: *EndpointState, peer_id: PeerId, started_rev_seq: u64, inflight: ?*const InFlightPeerOp) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (inflight) |op| {
            if (op.revoked) return true;
        }
        return self.isPeerOpRevokedLocked(peer_id, started_rev_seq);
    }

    /// Authoritative route revocation predicate evaluated atomically under
    /// `client_init_mutex -> owner.mutex() -> st.mutex`. Stale/delayed revocations observe
    /// `entry.revoked == false` after explicit re-enrollment and do not pollute the route.
    fn shouldRevokeRouteLocked(self: *const EndpointState, peer_id: PeerId, oom_failed: bool) bool {
        if (self.peers.get(peer_id.bytes)) |entry| {
            return entry.revoked;
        }
        return oom_failed;
    }

    fn isProtocolDirectIceAllowedLocked(self: *const EndpointState, alpn: []const u8) bool {
        // Outbound-only dialers do not register application protocols locally.
        // Reject only when `alpn` is registered locally with `allow_direct_ice == false`
        // or has been unregistered.
        const entry = self.protocols.get(alpn) orelse return true;
        return !entry.removed and entry.config.allow_direct_ice;
    }

    fn isProtocolDirectIceAllowed(self: *EndpointState, alpn: []const u8) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.isProtocolDirectIceAllowedLocked(alpn);
    }

    /// Atomically detach any active ICE carrier serving live connections of `alpn`
    /// back to authenticated Relay when policy forbids direct ICE for `alpn`.
    /// Strict lock order: `client_init_mutex -> engine.mutex -> st.mutex` (zero alloc).
    /// Already-established connections remain alive over authenticated Relay.
    fn detachActiveIceForDisallowedProtocol(self: *EndpointState, alpn: []const u8) void {
        defer self.drainIce();
        self.client_init_mutex.lockUncancelable(self.io);
        defer self.client_init_mutex.unlock(self.io);
        const session = self.relay_session orelse return;
        inline for (.{ session.listener, session.client }) |maybe_engine| {
            if (maybe_engine) |engine| {
                engine.mutex.lockUncancelable(self.io);
                defer engine.mutex.unlock(self.io);
                var close_static_routes: [64]*path.Route = undefined;
                var close_static_len: usize = 0;
                var close_eph_routes: [max_ephemeral_routes_cap]*EphemeralRelayRoute = undefined;
                var close_eph_len: usize = 0;

                self.mutex.lockUncancelable(self.io);
                const disallowed = !self.isProtocolDirectIceAllowedLocked(alpn);
                if (disallowed) {
                    for (engine.port.routes) |route| {
                        if (route.ice_checks == null) continue;
                        var serves_alpn = false;
                        for (engine.connections.items) |conn| {
                            if (!conn.closed and conn.ephemeral_route == null and conn.peer_id.eql(route.peer) and std.mem.eql(u8, conn.alpnSlice(), alpn)) {
                                serves_alpn = true;
                                break;
                            }
                        }
                        if (serves_alpn) {
                            route.ice_epoch +%= 1;
                            detachRouteIceLocked(self, route, .address_changed);
                            if (route.failed or route.direct_relay_lost) {
                                route.direct_relay_lost = false;
                                if (close_static_len < close_static_routes.len) {
                                    close_static_routes[close_static_len] = route;
                                    close_static_len += 1;
                                }
                            }
                        }
                    }
                    if (@TypeOf(engine) == *ListenerEngine) {
                        for (engine.ephemeral_routes.items) |r| {
                            if (r.ice_checks == null or r.revoked or r.failed or r.detached) continue;
                            var serves_alpn = false;
                            for (engine.connections.items) |conn| {
                                if (!conn.closed and conn.ephemeral_route == r and std.mem.eql(u8, conn.alpnSlice(), alpn)) {
                                    serves_alpn = true;
                                    break;
                                }
                            }
                            if (serves_alpn) {
                                r.ice_epoch +%= 1;
                                detachEphemeralIceLocked(self, r, .address_changed);
                                if (r.relay_failed) {
                                    r.failed = true;
                                    if (close_eph_len < close_eph_routes.len) {
                                        close_eph_routes[close_eph_len] = r;
                                        close_eph_len += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                self.mutex.unlock(self.io);

                for (close_static_routes[0..close_static_len]) |route| {
                    for (engine.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == null and conn.peer_id.eql(route.peer)) {
                            conn.closeLocked(error.ConnectionLost, false);
                        }
                    }
                }
                if (@TypeOf(engine) == *ListenerEngine) {
                    for (close_eph_routes[0..close_eph_len]) |r| {
                        for (engine.connections.items) |conn| {
                            if (!conn.closed and conn.ephemeral_route == r) {
                                conn.closeLocked(error.ConnectionLost, false);
                            }
                        }
                    }
                }
                if (disallowed) engine.cond.broadcast(self.io);
            }
        }
    }

    fn matchRegisteredAlpn(ctx: ?*anyopaque, offered: []const u8) bool {
        const self: *EndpointState = @ptrCast(@alignCast(ctx orelse return false));
        if (self.isClosing()) return false;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const entry = self.protocols.get(offered) orelse return false;
        return !entry.removed;
    }

    fn registerOwnedConnection(self: *EndpointState, conn: *ConnectionState) error{OutOfMemory}!void {
        self.owned_mutex.lockUncancelable(self.io);
        defer self.owned_mutex.unlock(self.io);
        try self.owned_connections.append(self.allocator(), conn);
    }

    fn unregisterOwnedConnection(self: *EndpointState, conn: *ConnectionState) void {
        self.owned_mutex.lockUncancelable(self.io);
        defer self.owned_mutex.unlock(self.io);
        for (self.owned_connections.items, 0..) |item, idx| {
            if (item == conn) {
                _ = self.owned_connections.swapRemove(idx);
                break;
            }
        }
    }

    fn registerOwnedStream(self: *EndpointState, st: *StreamState) error{OutOfMemory}!void {
        self.owned_mutex.lockUncancelable(self.io);
        defer self.owned_mutex.unlock(self.io);
        try self.owned_streams.append(self.allocator(), st);
    }

    fn unregisterOwnedStream(self: *EndpointState, st: *StreamState) void {
        self.owned_mutex.lockUncancelable(self.io);
        defer self.owned_mutex.unlock(self.io);
        for (self.owned_streams.items, 0..) |item, idx| {
            if (item == st) {
                _ = self.owned_streams.swapRemove(idx);
                break;
            }
        }
    }

    // Synchronize with lazy engine creation, including the group.concurrent
    // call. Shutdown must not cancel the group while a pump is being added.
    fn clientEngines(self: *EndpointState) [2]?*ClientEngine {
        self.client_init_mutex.lockUncancelable(self.io);
        defer self.client_init_mutex.unlock(self.io);
        return .{ self.client_v4, self.client_v6 };
    }

    fn unregisterConnection(self: *EndpointState, conn: *ConnectionState) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        for (self.all_connections.items, 0..) |item, idx| {
            if (item == conn) {
                _ = self.all_connections.swapRemove(idx);
                return true;
            }
        }
        return false;
    }

    fn shutdownAll(self: *EndpointState) void {
        self.mutex.lockUncancelable(self.io);
        if (self.isClosing()) {
            // Another caller owns teardown. Do not cancel the group or free
            // relay and ICE storage twice.
            while (!self.shutdown_done) self.cond.waitUncancelable(self.io, &self.mutex);
            self.mutex.unlock(self.io);
            return;
        }
        self.closing.store(true, .release);
        self.cond.broadcast(self.io);

        // Snapshot all live connections with retained refs BEFORE releasing `self.mutex`
        // (avoids ever nesting `ep.mutex` -> `owner.mutex()`).
        var snapshot: std.ArrayListUnmanaged(*ConnectionState) = .empty;
        for (self.all_connections.items) |conn| {
            conn.retain();
            snapshot.append(self.backing_allocator, conn) catch {
                conn.release();
            };
        }
        self.mutex.unlock(self.io);

        // Broadcast listener and shared client engine conditions and wake signals so blocked
        // waiters and sleeping engine/relay loops exit immediately.
        self.signalAllEngines();
        if (self.listener) |l| {
            l.mutex.lockUncancelable(self.io);
            l.cond.broadcast(self.io);
            l.mutex.unlock(self.io);
        }
        for (self.clientEngines()) |maybe_cl| {
            if (maybe_cl) |cl| {
                cl.mutex.lockUncancelable(self.io);
                cl.cond.broadcast(self.io);
                cl.mutex.unlock(self.io);
            }
        }

        // Close all live connections so blocked reads/writes/accepts wake with EndpointClosed.
        for (snapshot.items) |conn| {
            const m = conn.owner.mutex();
            m.lockUncancelable(self.io);
            conn.closeLocked(error.EndpointClosed, true);
            conn.detachStreamsLocked();
            m.unlock(self.io);
            conn.release();
        }
        snapshot.deinit(self.backing_allocator);

        // Cancel and join all background tasks (listener loop, shared client loops, admission/handler tasks).
        self.group.cancel(self.io);

        // Wait for all active API calls and user callbacks to exit cleanly.
        self.waitForActiveOps();
        self.drainIce();
        if (self.relay_session) |session| {
            self.relay_session = null;
            session.detachAndFree(self);
        }

        // Clear protocol accept queues (dropping queue refs).
        {
            self.mutex.lockUncancelable(self.io);
            var it = self.protocols.valueIterator();
            while (it.next()) |entry_ptr| {
                for (entry_ptr.*.accept_queue.items) |conn| {
                    conn.release();
                }
                entry_ptr.*.accept_queue.clearRetainingCapacity();
            }
            self.mutex.unlock(self.io);
        }

        // Release endpoint's refs to all remaining registered connections.
        while (true) {
            self.mutex.lockUncancelable(self.io);
            const maybe_conn: ?*ConnectionState = if (self.all_connections.items.len > 0)
                self.all_connections.pop()
            else
                null;
            self.mutex.unlock(self.io);
            if (maybe_conn) |conn| {
                const m = conn.owner.mutex();
                m.lockUncancelable(self.io);
                conn.closeLocked(error.EndpointClosed, true);
                conn.detachStreamsLocked();
                m.unlock(self.io);
                conn.release();
            } else {
                break;
            }
        }

        // Stop listener socket & pending handshakes, while keeping `ListenerEngine`
        // alive until `destroy()` so caller `Connection`/`Stream` handles closed after
        // `shutdown()` and before `deinit()` can safely lock `l.mutex`.
        if (self.listener) |l| {
            l.mutex.lockUncancelable(self.io);
            for (l.pending.items) |p| {
                c.SSL_free(p.ssl);
                self.tracker.releaseHandshake(null);
                if (p.ephemeral_route) |r| {
                    if (r.active_refs > 0) r.active_refs -= 1;
                    r.release();
                }
            }
            l.pending.clearRetainingCapacity();
            l.active_relay_gen = 0;
            for (l.ephemeral_routes.items) |r| {
                if (r.ice_checks != null) detachEphemeralIceLocked(self, r, .address_changed);
                r.stopProbing();
                r.detached = true;
                r.failed = true;
                r.clearPackets();
                r.releaseControlBudget();
                r.release();
            }
            l.ephemeral_routes.clearRetainingCapacity();
            if (l.listener_ssl) |lssl| {
                c.SSL_free(lssl);
                l.listener_ssl = null;
            }
            l.port.close(self.io);
            l.mutex.unlock(self.io);
            self.drainIce();
        }

        // Stop shared outbound client engines' sockets & domains, keeping structs alive until `destroy()`.
        for (self.clientEngines()) |maybe_cl| {
            if (maybe_cl) |cl| {
                cl.mutex.lockUncancelable(self.io);
                for (cl.pending_dials.items) |d| {
                    if (d.ssl) |s| {
                        c.SSL_free(s);
                        d.ssl = null;
                    }
                    d.state = .failed;
                    d.err = error.EndpointClosed;
                }
                cl.pending_dials.clearRetainingCapacity();
                if (cl.domain_ssl) |dssl| {
                    c.SSL_free(dssl);
                    cl.domain_ssl = null;
                }
                cl.port.close(self.io);
                cl.cond.broadcast(self.io);
                cl.mutex.unlock(self.io);
            }
        }

        if (self.reactor_worker_reserved) {
            self.tracker.releaseWorker();
            self.reactor_worker_reserved = false;
        }
        self.reactor_started = false;

        self.mutex.lockUncancelable(self.io);
        self.shutdown_done = true;
        self.cond.broadcast(self.io);
        self.mutex.unlock(self.io);
    }

    fn destroy(self: *EndpointState) void {
        self.shutdownAll();

        const alloc = self.allocator();

        // Final invalidation sweep: reclaim any `StreamState` or `ConnectionState` whose
        // caller handles were never explicitly closed before `Endpoint.deinit()`.
        while (true) {
            self.owned_mutex.lockUncancelable(self.io);
            const maybe_st = if (self.owned_streams.items.len > 0) self.owned_streams.pop() else null;
            self.owned_mutex.unlock(self.io);
            if (maybe_st) |st| {
                const cs = st.conn;
                if (st.tracked_queued_bytes > 0) {
                    self.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
                }
                if (st.ssl) |s| {
                    c.SSL_free(s);
                    st.ssl = null;
                }
                if (st.budget_held) {
                    self.tracker.releaseStream(&cs.active_streams);
                    st.budget_held = false;
                }
                alloc.destroy(st);
            } else break;
        }
        self.owned_streams.deinit(alloc);

        while (true) {
            self.owned_mutex.lockUncancelable(self.io);
            const maybe_conn = if (self.owned_connections.items.len > 0) self.owned_connections.pop() else null;
            self.owned_mutex.unlock(self.io);
            if (maybe_conn) |conn| {
                conn.streams.clearRetainingCapacity();
                conn.incoming_streams.clearRetainingCapacity();
                conn.freeResources();
            } else break;
        }
        self.owned_connections.deinit(alloc);

        // Now all `ConnectionState`s are gone; destroy `ListenerEngine`, `ClientEngine`s, and Reactor wake.
        if (self.listener) |l| {
            l.ephemeral_routes.deinit(alloc);
            l.pending.deinit(alloc);
            l.connections.deinit(alloc);
            if (l.admission_slots.len > 0) alloc.free(l.admission_slots);
            if (l.listener_ssl) |lssl| c.SSL_free(lssl);
            l.port.close(self.io);
            l.dgram_pair.deinit();
            c.SSL_CTX_free(l.server_ctx);
            alloc.destroy(l);
            self.listener = null;
            self.listener_atomic.store(null, .release);
        }

        const client_slots = [_]*?*ClientEngine{ &self.client_v4, &self.client_v6 };
        for (client_slots, 0..) |slot, sidx| {
            if (slot.*) |cl| {
                cl.pending_dials.deinit(alloc);
                cl.connections.deinit(alloc);
                if (cl.domain_ssl) |dssl| c.SSL_free(dssl);
                cl.port.close(self.io);
                cl.dgram_pair.deinit();
                c.SSL_CTX_free(cl.client_ctx);
                alloc.destroy(cl);
                slot.* = null;
                if (sidx == 0) {
                    self.client_v4_atomic.store(null, .release);
                } else {
                    self.client_v6_atomic.store(null, .release);
                }
            }
        }
        self.reactor_wake.deinit();

        var peer_it = self.peers.valueIterator();
        while (peer_it.next()) |entry| {
            entry.candidates.deinit(alloc);
        }
        self.peers.deinit(alloc);

        var proto_it = self.protocols.valueIterator();
        while (proto_it.next()) |entry_ptr| {
            const entry = entry_ptr.*;
            entry.accept_queue.deinit(alloc);
            alloc.free(entry.alpn);
            alloc.destroy(entry);
        }
        self.protocols.deinit(alloc);
        self.all_connections.deinit(alloc);

        self.tracker.deinit(self.backing_allocator);
        self.cert_bundle.deinit();

        const owned_rt = self.owned_runtime;
        const backing = self.backing_allocator;
        self.tracker.releaseMemory(@sizeOf(EndpointState));
        std.debug.assert(self.tracker.tracked_memory.load(.acquire) == 0);
        backing.destroy(self);

        if (owned_rt) |rt| {
            rt.destroy();
        }
    }
};

pub const Endpoint = struct {
    state: ?*EndpointState,

    /// ADR 0001 & RFC 0004: Ordinary constructor. The endpoint owns the allocator
    /// and `std.Io.Threaded` runtime it creates at a stable heap address.
    pub fn init(config: Config) InitError!Endpoint {
        try config.limits.validate();
        const owned_rt = try OwnedRuntime.create(config.limits.max_workers);
        errdefer owned_rt.destroy();
        return try initInternal(owned_rt.runtime(), config, owned_rt);
    }

    /// ADR 0001 & RFC 0004: Advanced host-integration constructor borrowing host
    /// `Allocator` and `std.Io`. Both constructors share one internal implementation.
    pub fn initWithRuntime(runtime: Runtime, config: Config) InitError!Endpoint {
        try config.limits.validate();
        return try initInternal(runtime, config, null);
    }

    fn initInternal(runtime: Runtime, config: Config, owned_rt: ?*OwnedRuntime) InitError!Endpoint {
        if (@sizeOf(EndpointState) > config.limits.max_tracked_memory) {
            return error.ResourceExhausted;
        }

        const state = try runtime.allocator.create(EndpointState);
        errdefer runtime.allocator.destroy(state);

        const id = config.identity orelse Identity.generate(runtime.io);
        var cert_bundle = try openssl.createSelfSignedCert(id, config.cert_spec);
        errdefer cert_bundle.deinit();

        var reactor_wake = wake.WakeSignal.init() catch return error.ResourceExhausted;
        errdefer reactor_wake.deinit();

        state.* = .{
            .owned_runtime = owned_rt,
            .backing_allocator = runtime.allocator,
            .io = runtime.io,
            .tracker = budget.BudgetTracker.init(config.limits, runtime.io),
            .budget_alloc = .{
                .backing = runtime.allocator,
                .tracker = undefined,
            },
            .id = id,
            .cert_bundle = cert_bundle,
            .require_hybrid_kex = config.require_hybrid_kex,
            .limits = config.limits,
            .reactor_wake = reactor_wake,
        };
        state.budget_alloc.tracker = &state.tracker;
        if (!state.tracker.tryReserveMemory(@sizeOf(EndpointState))) {
            return error.ResourceExhausted;
        }
        errdefer state.tracker.releaseMemory(@sizeOf(EndpointState));
        errdefer state.tracker.deinit(runtime.allocator);

        if (config.listen_address) |listen_addr| {
            try startListener(state, listen_addr);
        }

        return .{ .state = state };
    }

    fn startListener(state: *EndpointState, listen_addr: std.Io.net.IpAddress) InitError!void {
        const alloc = state.allocator();

        const eng = try alloc.create(ListenerEngine);
        errdefer alloc.destroy(eng);

        const admission_slots = try alloc.alloc(InboundAdmissionSlot, state.limits.max_handshakes);
        errdefer alloc.free(admission_slots);
        @memset(admission_slots, .{});

        const sock = try listen_addr.bind(state.io, .{
            .mode = .dgram,
            .protocol = .udp,
        });
        errdefer sock.close(state.io);

        eng.* = .{
            .port = .{ .socket = sock },
            .alpn_policy = .{
                .ctx = state,
                .match_fn = EndpointState.matchRegisteredAlpn,
            },
            .server_ctx = undefined,
            .listener_ssl = undefined,
            .dgram_pair = undefined,
            .admission_slots = admission_slots,
            .reactor_wake = &state.reactor_wake,
        };

        eng.server_ctx = try openssl.createServerCtx(
            &state.cert_bundle,
            &eng.alpn_policy,
            .{ .require_hybrid_kex = state.require_hybrid_kex },
        );
        errdefer c.SSL_CTX_free(eng.server_ctx);

        eng.dgram_pair = try openssl.DgramPair.init(128 * 1024);
        errdefer eng.dgram_pair.deinit();

        const lssl = c.SSL_new_listener(eng.server_ctx, 0) orelse return error.OpenSslError;
        errdefer c.SSL_free(lssl);

        eng.dgram_pair.attachToSsl(lssl);
        if (c.SSL_set_blocking_mode(lssl, 0) != 1) return error.OpenSslError;
        if (c.SSL_listen(lssl) != 1) return error.OpenSslError;
        eng.listener_ssl = lssl;

        state.client_init_mutex.lockUncancelable(state.io);
        defer state.client_init_mutex.unlock(state.io);
        state.listener = eng;
        state.listener_atomic.store(eng, .release);
        errdefer {
            state.listener = null;
            state.listener_atomic.store(null, .release);
        }

        try state.ensureReactorStartedLocked();
    }

    /// Stop admission and new work, wake all pending operations, and join endpoint tasks/callbacks.
    /// Safe to call before `deinit()` when stopping an endpoint concurrently from another task.
    pub fn shutdown(self: *Endpoint) void {
        if (self.state) |st| {
            st.shutdownAll();
        }
    }

    /// Release all endpoint resources and owned runtime (if any). Idempotent.
    /// All derived handles become invalid. Do not call close on them afterward.
    /// Use shutdown first if the caller still needs to release child handles.
    pub fn deinit(self: *Endpoint) void {
        if (self.state) |st| {
            self.state = null;
            st.destroy();
        }
    }

    pub fn peerId(self: *const Endpoint) PeerId {
        return self.state.?.id.peerId();
    }

    /// Prepare the same UDP port used by subsequent dials of this family.
    /// The bound address may be wildcard. This does not discover a NAT mapping.
    pub fn prepareOutbound(self: *Endpoint, family: std.Io.net.IpAddress.Family) ConnectError!std.Io.net.IpAddress {
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();
        const engine = try ensureClientEngine(st, family);
        return engine.port.socket.address;
    }

    /// Attach once, before dialing or accepting traffic on the dedicated
    /// port. Registration authenticates this endpoint, not the remote peer.
    /// Config strings are needed only until registration returns.
    pub fn attachRelay(self: *Endpoint, config: relay.Config, binding: RelayBinding) !void {
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();
        var relay_cfg = config;
        switch (relay_cfg.protocol) {
            .draft1 => {
                if (relay_cfg.role != null) return error.InvalidConfig;
            },
            .draft2 => {
                const expected_role: relay.Role = switch (binding.role) {
                    .listener => .listener,
                    .dialer => .dialer,
                };
                if (relay_cfg.role) |r| {
                    if (r != expected_role) return error.InvalidConfig;
                }
                relay_cfg.role = expected_role;
                // Ephemeral draft2 dialers have no static direct UDP tuple; direct upgrades
                // must opt into ICE (`binding.ice`) rather than static `binding.automatic`.
                if (expected_role == .dialer and binding.automatic != null) {
                    return error.InvalidRoute;
                }
            },
        }
        var resolved_ice_policy = path.IcePolicy.loopback(.ip4);
        if (binding.ice) |cfg| {
            if (!ice.enabled) return error.IceUnavailable;
            if (binding.automatic != null or binding.initial != .relay) return error.InvalidRoute;
            try cfg.checks.validate();
            resolved_ice_policy = try ice.buildPolicy(
                cfg.loopback_family,
                cfg.bind_address,
                cfg.stun,
                cfg.allow_srflx,
                cfg.allowed_prefixes,
            );
        }
        if (binding.automatic) |config_auto| {
            try config_auto.validate();
            if (binding.initial != .relay) return error.InvalidRoute;
        }
        if (st.isPeerRevoked(binding.remote)) return error.PeerRevoked;
        if (binding.remote.eql(st.id.peerId()) or binding.logical.getPort() == 0) return error.InvalidRoute;
        const family = std.meta.activeTag(binding.logical);
        const owner = switch (binding.role) {
            .listener => TransportOwner{ .listener = st.listener orelse return error.NotListening },
            .dialer => TransportOwner{ .client = try ensureClientEngine(st, family) },
        };
        if (std.meta.activeTag(owner.port().socket.address) != family) return error.InvalidRoute;

        if (relay_cfg.reconnect) |policy| try policy.validate();
        var registration = RelayRegistration{ .config = relay_cfg };
        {
            st.client_init_mutex.lockUncancelable(st.io);
            defer st.client_init_mutex.unlock(st.io);
            if (st.isClosing()) return error.EndpointClosed;
            if (st.relay_session != null) return error.RelayAlreadyAttached;
            if (binding.role == .dialer and st.client_v4 != null and st.client_v6 != null) return error.PortBusy;

            owner.mutex().lockUncancelable(st.io);
            defer owner.mutex().unlock(st.io);
            switch (owner) {
                .client => |eng| if (eng.connections.items.len != 0 or eng.pending_dials.items.len != 0) return error.PortBusy,
                .listener => |eng| if (eng.connections.items.len != 0 or eng.pending.items.len != 0) return error.PortBusy,
            }

            const alloc = st.allocator();
            const session = try alloc.create(RelaySession);
            errdefer alloc.destroy(session);

            const route_storage = try alloc.alloc(path.Route, 1);
            errdefer alloc.free(route_storage);
            route_storage[0] = .{
                .logical = binding.logical,
                .ice_checks = if (binding.ice) |cfg| cfg.checks else null,
                .ice_policy = resolved_ice_policy,
                .auto = if (binding.automatic) |cfg| .{ .config = cfg } else null,
                .peer = binding.remote,
                .active = .relay,
                .failed = true,
                .tracker = &st.tracker,
            };
            // Pre-reserve bounded liveness-reply control budget for draft2 ephemeral dialers
            // inside BudgetTracker so normal data saturation cannot starve server liveness checks.
            // Leaves draft1 completely unchanged and fails with ResourceExhausted if budget is too small.
            if (relay_cfg.protocol == .draft2 and binding.role == .dialer) {
                if (!route_storage[0].reserveControlBudget(probe.size)) return error.ResourceExhausted;
            }
            errdefer route_storage[0].releaseControlBudget();

            const ptrs = try alloc.alloc(*path.Route, 1);
            errdefer alloc.free(ptrs);
            ptrs[0] = &route_storage[0];

            const peer_slots = try alloc.alloc(RelayPeerSlot, 1);
            errdefer alloc.free(peer_slots);
            peer_slots[0] = .{
                .peer = binding.remote,
                .initial = binding.initial,
                .automatic = binding.automatic,
                .listener_route = if (binding.role == .listener) &route_storage[0] else null,
                .client_route = if (binding.role == .dialer) &route_storage[0] else null,
            };

            var sess_wake = wake.WakeSignal.init() catch return error.ResourceExhausted;
            errdefer sess_wake.deinit();

            session.* = .{
                .service_address = relay_cfg.address,
                .wake_sig = sess_wake,
                .protocol = relay_cfg.protocol,
                .role = relay_cfg.role,
                .listener = if (owner == .listener) owner.listener else null,
                .client = if (owner == .client) owner.client else null,
                .strict_routes = true,
                .listener_routes = if (binding.role == .listener) ptrs else &.{},
                .client_routes = if (binding.role == .dialer) ptrs else &.{},
                .route_storage = route_storage,
                .peers = peer_slots,
            };

            try st.tracker.reserveWorker();
            errdefer st.tracker.releaseWorker();
            // One temporary TCP connect task, joined before open returns.
            try st.tracker.reserveWorker();
            errdefer st.tracker.releaseWorker();
            try st.tracker.reserveTimer();
            errdefer st.tracker.releaseTimer();

            owner.port().routes = ptrs;
            owner.port().strict_routes = true;
            owner.port().relay_wake.store(&session.wake_sig, .release);
            st.relay_wake_sig.store(&session.wake_sig, .release);
            errdefer {
                st.relay_wake_sig.store(null, .release);
                owner.port().relay_wake.store(null, .release);
                owner.port().routes = &.{};
                owner.port().strict_routes = false;
            }

            try st.group.concurrent(st.io, relayPump, .{ st, session, &registration });
            st.relay_session = session;
            owner.wakeSignal().signal();
        }
        registration.ready.waitUncancelable(st.io);
        if (st.isClosing()) return error.EndpointClosed;
        if (registration.failure) |err| return err;
    }

    /// Attach one WSS relay session serving multiple peers in both listener and
    /// outbound dialer directions simultaneously. Rejects empty slices, self-routing,
    /// duplicate peers, zero ports, mismatched address families, and same-role
    /// address collisions with `error.InvalidRoute`.
    pub fn attachRelayPeers(self: *Endpoint, config: relay.Config, peers: []const RelayPeer) !void {
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();

        var relay_cfg = config;
        switch (relay_cfg.protocol) {
            .draft1 => {
                if (relay_cfg.role != null) return error.InvalidConfig;
            },
            .draft2 => {
                if (relay_cfg.role) |r| {
                    if (r != .listener) return error.InvalidConfig;
                }
                relay_cfg.role = .listener;
            },
        }
        if (peers.len == 0) return error.InvalidRoute;
        const listener_eng = st.listener orelse return error.NotListening;
        const listener_family = std.meta.activeTag(listener_eng.port.socket.address);
        const client_family = std.meta.activeTag(peers[0].listen_address);

        for (peers, 0..) |p, i| {
            if (p.ice) |cfg| {
                if (!ice.enabled) return error.IceUnavailable;
                if (p.automatic != null or p.initial != .relay) return error.InvalidRoute;
                try cfg.checks.validate();
                _ = try ice.buildPolicy(
                    cfg.loopback_family,
                    cfg.bind_address,
                    cfg.stun,
                    cfg.allow_srflx,
                    cfg.allowed_prefixes,
                );
            }
            if (p.automatic) |config_auto| {
                try config_auto.validate();
                if (p.initial != .relay) return error.InvalidRoute;
            }
            if (p.remote.eql(st.id.peerId())) return error.InvalidRoute;
            if (st.isPeerRevoked(p.remote)) return error.PeerRevoked;
            if (p.listen_address.getPort() == 0 or p.dial_address.getPort() == 0) return error.InvalidRoute;
            if (std.meta.activeTag(p.dial_address) != listener_family) return error.InvalidRoute;
            if (std.meta.activeTag(p.listen_address) != client_family) return error.InvalidRoute;
            for (peers[0..i]) |prev| {
                if (p.remote.eql(prev.remote)) return error.InvalidRoute;
                if (p.listen_address.eql(&prev.listen_address)) return error.InvalidRoute;
                if (p.dial_address.eql(&prev.dial_address)) return error.InvalidRoute;
            }
        }

        const client_eng = try ensureClientEngine(st, client_family);

        if (relay_cfg.reconnect) |policy| try policy.validate();
        var registration = RelayRegistration{ .config = relay_cfg };
        {
            st.client_init_mutex.lockUncancelable(st.io);
            defer st.client_init_mutex.unlock(st.io);
            if (st.isClosing()) return error.EndpointClosed;
            if (st.relay_session != null) return error.RelayAlreadyAttached;

            const alloc = st.allocator();
            const session = try alloc.create(RelaySession);
            errdefer alloc.destroy(session);

            const route_storage = try alloc.alloc(path.Route, peers.len * 2);
            errdefer alloc.free(route_storage);
            const listener_ptrs = try alloc.alloc(*path.Route, peers.len);
            errdefer alloc.free(listener_ptrs);
            const client_ptrs = try alloc.alloc(*path.Route, peers.len);
            errdefer alloc.free(client_ptrs);
            const peer_slots = try alloc.alloc(RelayPeerSlot, peers.len);
            errdefer alloc.free(peer_slots);

            for (peers, 0..) |p, idx| {
                const lr = &route_storage[idx * 2];
                const cr = &route_storage[idx * 2 + 1];
                const resolved_ice_policy = if (p.ice) |cfg|
                    ice.buildPolicy(
                        cfg.loopback_family,
                        cfg.bind_address,
                        cfg.stun,
                        cfg.allow_srflx,
                        cfg.allowed_prefixes,
                    ) catch unreachable
                else
                    path.IcePolicy.loopback(.ip4);
                const ice_checks = if (p.ice) |cfg| cfg.checks else null;
                lr.* = .{
                    .logical = p.dial_address,
                    .ice_checks = ice_checks,
                    .ice_policy = resolved_ice_policy,
                    .auto = if (p.automatic) |cfg| .{ .config = cfg } else null,
                    .peer = p.remote,
                    .active = .relay,
                    .failed = true,
                    .tracker = &st.tracker,
                };
                cr.* = .{
                    .logical = p.listen_address,
                    .ice_checks = ice_checks,
                    .ice_policy = resolved_ice_policy,
                    .auto = if (p.automatic) |cfg| .{ .config = cfg } else null,
                    .peer = p.remote,
                    .active = .relay,
                    .failed = true,
                    .tracker = &st.tracker,
                };
                listener_ptrs[idx] = lr;
                client_ptrs[idx] = cr;
                peer_slots[idx] = .{
                    .peer = p.remote,
                    .initial = p.initial,
                    .automatic = p.automatic,
                    .listener_route = lr,
                    .client_route = cr,
                };
            }

            var sess_wake = wake.WakeSignal.init() catch return error.ResourceExhausted;
            errdefer sess_wake.deinit();

            session.* = .{
                .service_address = relay_cfg.address,
                .wake_sig = sess_wake,
                .protocol = relay_cfg.protocol,
                .role = relay_cfg.role,
                .listener = listener_eng,
                .client = client_eng,
                .strict_routes = false,
                .listener_routes = listener_ptrs,
                .client_routes = client_ptrs,
                .route_storage = route_storage,
                .peers = peer_slots,
            };

            try st.tracker.reserveWorker();
            errdefer st.tracker.releaseWorker();
            // One temporary TCP connect task, joined before open returns.
            try st.tracker.reserveWorker();
            errdefer st.tracker.releaseWorker();
            try st.tracker.reserveTimer();
            errdefer st.tracker.releaseTimer();

            // Install routes on both ports one mutex at a time.
            {
                listener_eng.mutex.lockUncancelable(st.io);
                defer listener_eng.mutex.unlock(st.io);
                if (listener_eng.connections.items.len != 0 or listener_eng.pending.items.len != 0) return error.PortBusy;
                listener_eng.port.routes = listener_ptrs;
                listener_eng.port.strict_routes = false;
                listener_eng.port.relay_wake.store(&session.wake_sig, .release);
            }
            errdefer {
                listener_eng.mutex.lockUncancelable(st.io);
                listener_eng.port.relay_wake.store(null, .release);
                listener_eng.port.routes = &.{};
                listener_eng.port.strict_routes = false;
                listener_eng.mutex.unlock(st.io);
            }
            {
                client_eng.mutex.lockUncancelable(st.io);
                defer client_eng.mutex.unlock(st.io);
                if (client_eng.connections.items.len != 0 or client_eng.pending_dials.items.len != 0) return error.PortBusy;
                client_eng.port.routes = client_ptrs;
                client_eng.port.strict_routes = false;
                client_eng.port.relay_wake.store(&session.wake_sig, .release);
            }
            errdefer {
                client_eng.mutex.lockUncancelable(st.io);
                client_eng.port.relay_wake.store(null, .release);
                client_eng.port.routes = &.{};
                client_eng.port.strict_routes = false;
                client_eng.mutex.unlock(st.io);
            }
            st.relay_wake_sig.store(&session.wake_sig, .release);
            errdefer st.relay_wake_sig.store(null, .release);

            try st.group.concurrent(st.io, relayPump, .{ st, session, &registration });
            st.relay_session = session;
            st.reactor_wake.signal();
        }
        registration.ready.waitUncancelable(st.io);
        if (st.isClosing()) return error.EndpointClosed;
        if (registration.failure) |err| return err;
    }

    /// Explicit host selection for a specific peer in an attached relay session.
    /// Switches both listener and dialer routes for `peer` without disturbing
    /// other peers. A dead relay never allows selecting `.relay`.
    pub fn selectPeerPath(self: *Endpoint, peer: PeerId, kind: path.Kind) !void {
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();
        if (st.isPeerRevoked(peer)) return error.PeerRevoked;

        st.client_init_mutex.lockUncancelable(st.io);
        // Keep the registration alive and serialize both directions with
        // competing path selections, failed registration and WSS teardown.
        defer st.client_init_mutex.unlock(st.io);
        const session = st.relay_session orelse return error.NoRoute;
        const slot = session.findPeerSlot(peer) orelse return error.NoRoute;

        if (slot.listener_route) |r| if (r.ice_checks != null) return error.InvalidRoute;
        if (slot.client_route) |r| if (r.ice_checks != null) return error.InvalidRoute;
        // Validate registration/health state before mutating either direction.
        if (slot.listener_route) |lr| {
            const l = session.listener.?;
            l.mutex.lockUncancelable(st.io);
            const opening = lr.opening;
            const failed = lr.failed;
            const revoked = lr.revoked;
            l.mutex.unlock(st.io);
            if (revoked) return error.PeerRevoked;
            if (opening) return error.RegistrationPending;
            if (kind == .relay and failed) return error.ConnectionLost;
        }
        if (slot.client_route) |cr| {
            const cl = session.client.?;
            cl.mutex.lockUncancelable(st.io);
            const opening = cr.opening;
            const failed = cr.failed;
            const revoked = cr.revoked;
            cl.mutex.unlock(st.io);
            if (revoked) return error.PeerRevoked;
            if (opening) return error.RegistrationPending;
            if (kind == .relay and failed) return error.ConnectionLost;
        }

        if (slot.listener_route) |lr| {
            const l = session.listener.?;
            l.mutex.lockUncancelable(st.io);
            lr.choose(kind, .manual);
            l.mutex.unlock(st.io);
        }
        if (slot.client_route) |cr| {
            const cl = session.client.?;
            cl.mutex.lockUncancelable(st.io);
            cr.choose(kind, .manual);
            cl.mutex.unlock(st.io);
        }
    }

    /// Explicit host selection for a single-peer relay binding.
    /// Returns `error.AmbiguousPeer` when more than one peer is bound.
    pub fn selectPath(self: *Endpoint, kind: path.Kind) !void {
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();
        const only_peer = blk: {
            st.client_init_mutex.lockUncancelable(st.io);
            defer st.client_init_mutex.unlock(st.io);
            const session = st.relay_session orelse return error.NoRoute;
            if (session.peers.len != 1) return error.AmbiguousPeer;
            break :blk session.peers[0].peer;
        };
        return self.selectPeerPath(only_peer, kind);
    }

    pub fn relayStatus(self: *Endpoint) ?recovery.Status {
        const st = self.state orelse return null;
        if (!st.beginOp()) return null;
        defer st.endOp();
        st.client_init_mutex.lockUncancelable(st.io);
        defer st.client_init_mutex.unlock(st.io);
        const session = st.relay_session orelse return null;
        return session.status;
    }

    /// Host notification after wake or a network change. Do not discard live
    /// connections just because an interface changed.
    pub fn networkChanged(self: *Endpoint) void {
        const st = self.state orelse return;
        if (!st.beginOp()) return;
        defer st.endOp();
        defer st.drainIce();
        st.client_init_mutex.lockUncancelable(st.io);
        defer st.client_init_mutex.unlock(st.io);
        const session = st.relay_session orelse return;
        _ = session.network_epoch.fetchAdd(1, .release);
        session.wake.broadcast(st.io);
        session.wake_sig.signal();
        inline for (.{ session.listener, session.client }) |maybe_engine| {
            if (maybe_engine) |engine| {
                engine.mutex.lockUncancelable(st.io);
                defer engine.mutex.unlock(st.io);
                engine.reactor_wake.signal();
                for (engine.port.routes) |route| {
                    if (route.ice_checks != null) {
                        route.ice_epoch +%= 1;
                        engine.cond.broadcast(st.io);
                        if (!route.failed and !route.direct_relay_lost) {
                            detachRouteIceLocked(st, route, .address_changed);
                        }
                    }
                    if (route.auto) |*state| state.networkChanged(route.tracker);
                }
                if (@TypeOf(engine) == *ListenerEngine) {
                    for (engine.ephemeral_routes.items) |r| {
                        if (r.revoked or r.failed or r.detached) continue;
                        if (r.ice_checks != null) {
                            r.ice_epoch +%= 1;
                            engine.cond.broadcast(st.io);
                            if (!r.relay_failed) {
                                detachEphemeralIceLocked(st, r, .address_changed);
                            }
                        }
                        if (r.auto) |*state| state.networkChanged(&st.tracker);
                    }
                }
            }
        }
    }

    /// Replace the remote physical UDP tuple for one local engine. The
    /// host provides a permitted candidate. QUIC keeps its logical address.
    pub fn updateDirectAddress(self: *Endpoint, peer: PeerId, role: @FieldType(RelayBinding, "role"), direct_addr: std.Io.net.IpAddress) !void {
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();
        st.client_init_mutex.lockUncancelable(st.io);
        defer st.client_init_mutex.unlock(st.io);
        const session = st.relay_session orelse return error.NoRoute;
        const owner: TransportOwner = switch (role) {
            .listener => .{ .listener = session.listener orelse return error.NoRoute },
            .dialer => .{ .client = session.client orelse return error.NoRoute },
        };
        owner.mutex().lockUncancelable(st.io);
        defer owner.mutex().unlock(st.io);
        const port = owner.port();
        const route = port.findRouteByPeer(peer) orelse return error.NoRoute;
        if (route.revoked) return error.PeerRevoked;
        if (route.opening) return error.RegistrationPending;
        if (route.ice_checks != null) return error.InvalidRoute;
        const checks = if (route.auto) |*a| a else return error.ManualPath;
        if (direct_addr.getPort() == 0 or std.meta.activeTag(direct_addr) != std.meta.activeTag(route.logical)) return error.InvalidRoute;
        if (port.findDirect(direct_addr)) |bound| {
            if (bound != route) return error.InvalidRoute;
            checks.networkChanged(route.tracker);
            return;
        }
        if (port.findRouteByAddress(direct_addr)) |bound| if (bound != route) return error.InvalidRoute;
        // Never strand an existing direct connection without an available carrier.
        if (route.failed) return error.ConnectionLost;
        checks.networkChanged(route.tracker);
        route.direct_address = direct_addr;
        route.choose(.relay, .address_changed);
    }

    pub fn listenAddress(self: *const Endpoint) ?std.Io.net.IpAddress {
        const st = self.state orelse return null;
        const l = st.listener orelse return null;
        return l.port.socket.address;
    }

    /// Export this endpoint's shareable `PeerAddress`: always includes the local
    /// public `PeerId`, plus the actual bound listener tuple ONLY when this
    /// endpoint has an explicitly bound, shareable (non-wildcard, non-scoped,
    /// non-synthetic-relay) UDP listener. Never enumerates interfaces, shares
    /// client sockets, or implicitly exports Relay/STUN/ICE configuration.
    pub fn address(self: *const Endpoint) error{EndpointClosed}!PeerAddress {
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();

        var out = PeerAddress.fromPeerId(st.id.peerId());
        const l = st.listener orelse return out;

        st.client_init_mutex.lockUncancelable(st.io);
        defer st.client_init_mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;

        l.mutex.lockUncancelable(st.io);
        const strict_relay_listener = l.port.strict_routes;
        const bound_addr = l.port.socket.address;
        l.mutex.unlock(st.io);

        if (!strict_relay_listener) {
            out.addDirect(bound_addr, null) catch {};
        }
        return out;
    }

    pub fn budgetSnapshot(self: *const Endpoint) BudgetSnapshot {
        return self.state.?.tracker.snapshot();
    }

    /// Snapshot per-engine scheduling wake causes and actual deadlines (zero allocation).
    pub fn scheduleSnapshot(self: *const Endpoint) ScheduleSnapshot {
        const st = self.state orelse return .{};
        return .{
            .reactor = st.reactor_sched.snapshot(),
            .client = st.client_sched.snapshot(),
            .listener = st.listener_sched.snapshot(),
            .relay_link = st.relay_sched.snapshot(),
            .sync_wait_timeouts = st.sync_wait_timeouts.load(.monotonic),
        };
    }

    /// Reset per-engine scheduling counters before starting a measurement window.
    pub fn resetScheduleStats(self: *Endpoint) void {
        const st = self.state orelse return;
        st.reactor_sched.reset();
        st.client_sched.reset();
        st.listener_sched.reset();
        st.relay_sched.reset();
        st.sync_wait_timeouts.store(0, .monotonic);
    }

    /// Provision/enroll a peer key and its address candidates (RFC 0003 §2 minimum direct profile).
    /// Strong exception guarantee: any allocation failure leaves peer existence, existing
    /// candidates, revocation state, and revocation epoch completely unchanged.
    ///
    /// On a Relay-attached endpoint, explicit successful re-enrollment atomically restores
    /// previously revoked relay routes bound to `peer_id` without requiring relay rebinding.
    pub fn enrollPeer(self: *Endpoint, peer_id: PeerId, candidates: []const AddressCandidate) error{ EndpointClosed, OutOfMemory }!void {
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();

        {
            st.mutex.lockUncancelable(st.io);
            defer st.mutex.unlock(st.io);
            if (st.isClosing()) return error.EndpointClosed;

            const alloc = st.allocator();
            var new_candidates: std.ArrayListUnmanaged(AddressCandidate) = .empty;
            errdefer new_candidates.deinit(alloc);
            try new_candidates.appendSlice(alloc, candidates);

            if (st.peers.getPtr(peer_id.bytes)) |entry| {
                entry.candidates.deinit(alloc);
                entry.candidates = new_candidates;
                entry.revoked = false;
            } else {
                try st.peers.put(alloc, peer_id.bytes, .{
                    .candidates = new_candidates,
                    .revoked = false,
                    // Only pre-link handshakes consult the global eviction watermark.
                    // Linked operations already carry exact per-peer invalidation.
                    .last_revoke_seq = st.latestOomRevokeSeqLocked(peer_id),
                });
            }
        }

        // Zero-allocation atomic relay route restoration under strict lock order
        // `client_init_mutex -> owner.mutex() -> st.mutex`. Serializes cleanly with
        // concurrent/delayed `revokePeer` Phase 3 so stale revocations never pollute
        // re-enrolled routes and concurrent revocations are never undone.
        {
            st.client_init_mutex.lockUncancelable(st.io);
            defer st.client_init_mutex.unlock(st.io);
            if (st.relay_session) |session| {
                if (session.findPeerSlot(peer_id)) |slot| {
                    if (slot.listener_route) |lr| {
                        const l = session.listener.?;
                        l.mutex.lockUncancelable(st.io);
                        defer l.mutex.unlock(st.io);
                        st.mutex.lockUncancelable(st.io);
                        const restore = if (st.peers.get(peer_id.bytes)) |entry| !entry.revoked and lr.revoked else false;
                        if (restore) {
                            lr.clear();
                            lr.revoked = false;
                            lr.active = slot.initial;
                            lr.reason = .initial;
                            lr.ice_epoch += 1;
                            if (slot.automatic) |cfg| lr.auto = .{ .config = cfg };
                        }
                        st.mutex.unlock(st.io);
                        if (restore) l.cond.broadcast(st.io);
                    }
                    if (slot.client_route) |cr| {
                        const cl = session.client.?;
                        cl.mutex.lockUncancelable(st.io);
                        defer cl.mutex.unlock(st.io);
                        st.mutex.lockUncancelable(st.io);
                        const restore = if (st.peers.get(peer_id.bytes)) |entry| !entry.revoked and cr.revoked else false;
                        if (restore) {
                            cr.clear();
                            cr.revoked = false;
                            cr.direct_relay_lost = false;
                            cr.active = slot.initial;
                            cr.reason = .initial;
                            cr.ice_epoch += 1;
                            if (slot.automatic) |cfg| cr.auto = .{ .config = cfg };
                        }
                        st.mutex.unlock(st.io);
                        if (restore) cl.cond.broadcast(st.io);
                    }
                }
            }
        }
    }

    /// Update address candidates for an already-enrolled peer without changing trust or revocation epoch.
    /// Strong exception guarantee: any allocation failure leaves existing candidates and trust unchanged.
    pub fn updatePeerCandidates(self: *Endpoint, peer_id: PeerId, candidates: []const AddressCandidate) error{ EndpointClosed, PeerNotEnrolled, OutOfMemory }!void {
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();

        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.isClosing()) return error.EndpointClosed;

        const entry = st.peers.getPtr(peer_id.bytes) orelse return error.PeerNotEnrolled;
        const alloc = st.allocator();
        var new_candidates: std.ArrayListUnmanaged(AddressCandidate) = .empty;
        errdefer new_candidates.deinit(alloc);
        try new_candidates.appendSlice(alloc, candidates);

        entry.candidates.deinit(alloc);
        entry.candidates = new_candidates;
    }

    /// RFC 0001 §4 & RFC 0003 §2.5: Revoke a peer. Invalidates in-flight admissions/dials,
    /// clears queued connections and relay routes, terminates all matching live connections
    /// with zero heap allocation, and wakes waiters.
    ///
    /// - Closed/closing endpoint: idempotent no-op.
    /// - Existing peer entry: updates tombstone in place with zero allocation (cannot fail).
    /// - Missing peer entry: persists a tombstone for this Endpoint's lifetime until explicit
    ///   successful `enrollPeer`. If inserting the tombstone fails with `error.OutOfMemory`,
    ///   all in-flight operations, live connections, queues, and relay routes are still torn
    ///   down and waiters are woken, and `error.OutOfMemory` is returned to indicate future
    ///   reconnections are not guaranteed to be blocked.
    pub fn revokePeer(self: *Endpoint, peer_id: PeerId) error{OutOfMemory}!void {
        const st = self.state orelse return;
        if (!st.beginOp()) return;
        defer st.endOp();

        var persist_err: ?error{OutOfMemory} = null;
        var target_seq: u64 = 0;

        {
            st.mutex.lockUncancelable(st.io);
            defer st.mutex.unlock(st.io);
            if (st.isClosing()) return;

            target_seq = st.revocation_seq.fetchAdd(1, .acq_rel) + 1;
            if (st.peers.getPtr(peer_id.bytes)) |entry| {
                entry.revoked = true;
                entry.last_revoke_seq = target_seq;
            } else {
                st.peers.put(st.allocator(), peer_id.bytes, .{
                    .revoked = true,
                    .last_revoke_seq = target_seq,
                }) catch {
                    persist_err = error.OutOfMemory;
                    st.recordOomRevokeLocked(peer_id, target_seq);
                };
            }

            // Invalidate every in-flight inbound admission and outbound dial for this peer.
            var op_node = st.inflight_peer_ops;
            while (op_node) |node| {
                if (node.peer_id.eql(peer_id)) {
                    node.revoked = true;
                }
                op_node = node.next;
            }

            // Remove any queued-but-unpublished pre-revocation connections from accept queues.
            // Each queued connection also holds a ref in `st.all_connections`, so dropping the
            // queue ref here cannot drop refs to zero while holding `st.mutex`.
            var proto_it = st.protocols.valueIterator();
            while (proto_it.next()) |pptr| {
                const p = pptr.*;
                var i: usize = 0;
                while (i < p.accept_queue.items.len) {
                    const queued = p.accept_queue.items[i];
                    if (queued.peer_id.eql(peer_id) and queued.started_rev_seq < target_seq) {
                        const dropped = p.accept_queue.orderedRemove(i);
                        dropped.release();
                    } else {
                        i += 1;
                    }
                }
            }

            st.cond.broadcast(st.io);
        }

        // Close all matching pre-revocation live connections with zero heap allocation using
        // a fixed stack batch loop, strictly unlocking `st.mutex` before `conn.owner.mutex()`.
        const BatchItem = struct {
            conn: *ConnectionState,
            published: bool,
        };
        while (true) {
            var batch: [16]BatchItem = undefined;
            var batch_len: usize = 0;

            st.mutex.lockUncancelable(st.io);
            for (st.all_connections.items) |conn| {
                if (conn.peer_id.eql(peer_id) and
                    conn.started_rev_seq < target_seq and
                    !conn.closed_atomic.load(.acquire))
                {
                    conn.retain();
                    batch[batch_len] = .{
                        .conn = conn,
                        .published = conn.published,
                    };
                    batch_len += 1;
                    if (batch_len == batch.len) break;
                }
            }
            st.mutex.unlock(st.io);

            if (batch_len == 0) break;

            for (batch[0..batch_len]) |item| {
                const conn = item.conn;
                const m = conn.owner.mutex();
                m.lockUncancelable(st.io);
                conn.closeLocked(error.PeerRevoked, true);
                if (!item.published) {
                    conn.detachStreamsLocked();
                }
                m.unlock(st.io);

                if (!item.published) {
                    if (st.unregisterConnection(conn)) conn.release();
                }
                conn.release();
            }
        }

        // Atomically check current trust state and revoke/clear this peer's relay routes
        // under strict lock order `client_init_mutex -> owner.mutex() -> st.mutex` (zero
        // allocation). Stale/delayed revocations observe `entry.revoked == false` after
        // explicit re-enrollment and never pollute the new generation's routes.
        {
            st.client_init_mutex.lockUncancelable(st.io);
            defer st.client_init_mutex.unlock(st.io);
            if (st.relay_session) |session| {
                const slot_opt = session.findPeerSlot(peer_id);
                if (session.listener) |l| {
                    var revoked_eph: [max_ephemeral_routes_cap]*EphemeralRelayRoute = undefined;
                    var revoked_eph_len: usize = 0;

                    l.mutex.lockUncancelable(st.io);
                    st.mutex.lockUncancelable(st.io);
                    const apply = st.shouldRevokeRouteLocked(peer_id, persist_err != null);
                    if (apply) {
                        if (slot_opt) |slot| {
                            if (slot.listener_route) |lr| {
                                if (lr.ice_checks != null) {
                                    lr.ice_epoch +%= 1;
                                    detachRouteIceLocked(st, lr, .address_changed);
                                }
                                lr.stopProbing();
                                lr.revoked = true;
                                lr.clear();
                            }
                        }
                        var ei: usize = 0;
                        while (ei < l.ephemeral_routes.items.len) {
                            const r = l.ephemeral_routes.items[ei];
                            if (r.peer.eql(peer_id)) {
                                if (r.ice_checks != null) {
                                    r.ice_epoch +%= 1;
                                    detachEphemeralIceLocked(st, r, .address_changed);
                                }
                                r.stopProbing();
                                r.revoked = true;
                                r.detached = true;
                                r.clearPackets();
                                r.releaseControlBudget();
                                _ = l.ephemeral_routes.swapRemove(ei);
                                if (revoked_eph_len < revoked_eph.len) {
                                    revoked_eph[revoked_eph_len] = r;
                                    revoked_eph_len += 1;
                                } else {
                                    r.release();
                                }
                            } else {
                                ei += 1;
                            }
                        }
                    }
                    st.mutex.unlock(st.io);

                    if (apply and revoked_eph_len > 0) {
                        for (revoked_eph[0..revoked_eph_len]) |r| {
                            closePendingForEphemeralLocked(st, l, r);
                        }
                    }
                    if (apply) l.cond.broadcast(st.io);
                    l.mutex.unlock(st.io);

                    for (revoked_eph[0..revoked_eph_len]) |r| {
                        r.release();
                    }
                }
                if (slot_opt) |slot| {
                    if (slot.client_route) |cr| {
                        const cl = session.client.?;
                        cl.mutex.lockUncancelable(st.io);
                        defer cl.mutex.unlock(st.io);
                        st.mutex.lockUncancelable(st.io);
                        const apply = st.shouldRevokeRouteLocked(peer_id, persist_err != null);
                        if (apply) {
                            if (cr.ice_checks != null) {
                                cr.ice_epoch +%= 1;
                                detachRouteIceLocked(st, cr, .address_changed);
                            }
                            cr.stopProbing();
                            cr.revoked = true;
                            cr.direct_relay_lost = false;
                            cr.clear();
                        }
                        st.mutex.unlock(st.io);
                        if (apply) cl.cond.broadcast(st.io);
                    }
                }
            }
        }
        st.drainIce();
        // Wake any pending outbound dials on shared client engines so they observe revocation promptly.
        for (st.clientEngines()) |maybe_cl| {
            if (maybe_cl) |cl| {
                cl.mutex.lockUncancelable(st.io);
                cl.cond.broadcast(st.io);
                cl.mutex.unlock(st.io);
            }
        }
        if (st.listener) |l| {
            l.mutex.lockUncancelable(st.io);
            l.cond.broadcast(st.io);
            l.mutex.unlock(st.io);
        }

        if (persist_err) |err| return err;
    }

    fn drainDetachedAcceptQueue(st: *EndpointState, detached: *std.ArrayListUnmanaged(*ConnectionState)) void {
        for (detached.items) |conn| {
            const m = conn.owner.mutex();
            m.lockUncancelable(st.io);
            conn.closeLocked(error.ConnectionClosed, true);
            conn.detachStreamsLocked();
            m.unlock(st.io);
            if (st.unregisterConnection(conn)) conn.release();
            conn.release();
        }
        detached.deinit(st.allocator());
    }

    /// RFC 0001 §2 & RFC 0004 §1: Register or update an application protocol (ALPN) with its
    /// own independent admission policy and optional handler callback.
    ///
    /// If updating an existing protocol sets `allow_direct_ice = false`, new/in-flight ICE
    /// admissions and `negotiateIce` installs for `alpn` are atomically rejected under
    /// `ep.mutex`, and any active ICE carrier serving live connections of `alpn` is detached
    /// back to authenticated Relay (without closing already-established connections).
    pub fn registerProtocol(self: *Endpoint, alpn: []const u8, protocol: ProtocolConfig) error{ InvalidAlpn, EndpointClosed, OutOfMemory }!void {
        try identity.validateAlpn(alpn);
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();

        var detached: std.ArrayListUnmanaged(*ConnectionState) = .empty;
        {
            st.mutex.lockUncancelable(st.io);
            defer st.mutex.unlock(st.io);
            if (st.isClosing()) return error.EndpointClosed;

            const alloc = st.allocator();
            if (st.protocols.get(alpn)) |existing| {
                existing.config = protocol;
                existing.removed = false;
                existing.generation +%= 1;
                detached = existing.accept_queue;
                existing.accept_queue = .empty;
                st.cond.broadcast(st.io);
            } else {
                const owned_alpn = try alloc.dupe(u8, alpn);
                errdefer alloc.free(owned_alpn);
                const entry = try alloc.create(ProtocolEntry);
                errdefer alloc.destroy(entry);
                entry.* = .{
                    .alpn = owned_alpn,
                    .config = protocol,
                };
                try st.protocols.put(alloc, owned_alpn, entry);
            }
        }

        if (detached.items.len > 0 or detached.capacity > 0) {
            drainDetachedAcceptQueue(st, &detached);
        }

        // An outbound-only ALPN can already have a direct route before first registration.
        if (!protocol.allow_direct_ice) {
            st.detachActiveIceForDisallowedProtocol(alpn);
        }
    }

    pub fn unregisterProtocol(self: *Endpoint, alpn: []const u8) void {
        const st = self.state orelse return;
        if (!st.beginOp()) return;
        defer st.endOp();

        var removed_any = false;
        var detached: std.ArrayListUnmanaged(*ConnectionState) = .empty;
        {
            st.mutex.lockUncancelable(st.io);
            defer st.mutex.unlock(st.io);
            if (st.protocols.get(alpn)) |entry| {
                if (!entry.removed or entry.accept_queue.items.len > 0) {
                    entry.removed = true;
                    entry.generation +%= 1;
                    detached = entry.accept_queue;
                    entry.accept_queue = .empty;
                    removed_any = true;
                    st.cond.broadcast(st.io);
                }
            }
        }
        if (detached.items.len > 0 or detached.capacity > 0) {
            drainDetachedAcceptQueue(st, &detached);
        }
        if (removed_any) {
            st.detachActiveIceForDisallowedProtocol(alpn);
        }
    }

    /// ADR 0001 default connect call using enrolled candidates and endpoint dial timeout.
    pub fn connect(self: *Endpoint, peer_id: PeerId, alpn: []const u8) ConnectError!Connection {
        return self.connectWithOptions(peer_id, alpn, .{});
    }

    /// Simplified dialing using a self-contained `PeerAddress` and endpoint dial timeout.
    pub fn connectAddress(self: *Endpoint, peer: PeerAddress, alpn: []const u8) ConnectError!Connection {
        return self.connectAddressWithOptions(peer, alpn, .{});
    }

    /// Dial a `PeerAddress` with optional total timeout and cancellation (`IoOptions`).
    /// Never mutates peer enrollment, never dials a relay hint as a peer UDP endpoint,
    /// never bypasses local revocation or restricted/fenced routes, and rejects expired
    /// hints without silently falling back to enrolled candidates.
    pub fn connectAddressWithOptions(self: *Endpoint, peer: PeerAddress, alpn: []const u8, opts: IoOptions) ConnectError!Connection {
        return self.connectAddressAt(peer, alpn, opts, null);
    }

    fn connectAddressAt(
        self: *Endpoint,
        peer: PeerAddress,
        alpn: []const u8,
        opts: IoOptions,
        explicit_utc_ns: ?i96,
    ) ConnectError!Connection {
        try identity.validateAlpn(alpn);
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();

        if (opts.cancel) |tok| {
            if (tok.isCanceled()) return error.Canceled;
        }
        st.io.checkCancel() catch return error.Canceled;

        const alloc = st.allocator();
        const now_mono_ns = std.Io.Clock.awake.now(st.io).nanoseconds;
        const now_utc_ns = explicit_utc_ns orelse std.Io.Clock.real.now(st.io).nanoseconds;

        const id_only = peer.isIdentityOnly();

        var enrolled_cands: std.ArrayListUnmanaged(AddressCandidate) = .empty;
        defer enrolled_cands.deinit(alloc);

        var inflight = InFlightPeerOp{ .peer_id = peer.peer_id };
        var inflight_linked = false;
        defer if (inflight_linked) {
            st.mutex.lockUncancelable(st.io);
            st.unlinkInFlightPeerOpLocked(&inflight);
            inflight_linked = false;
            st.mutex.unlock(st.io);
        };

        // 1. Check revocation FIRST (before address validation, fallback, or dialing)
        //    and register stack-local in-flight revocation tracking under `st.mutex`.
        const start_rev_seq = try snapshotRevocationAndEnrolled(
            st,
            peer.peer_id,
            now_mono_ns,
            id_only,
            &inflight,
            &inflight_linked,
            &enrolled_cands,
        );

        // Validate caller-supplied `PeerAddress` after revocation check so revoked peers
        // always observe `PeerRevoked` and malformed struct literals fail closed cleanly.
        peer.validate() catch return error.NoRoute;

        // 2. Zero-alloc snapshot of local Relay route constraints under `client_init_mutex -> cl.mutex`.
        //    No borrowed `RelaySession*` or `path.Route*` escapes this lock.
        var relay_strict = false;
        var relay_service_addr: ?std.Io.net.IpAddress = null;
        var peer_has_relay_slot = false;
        var peer_relay_logical: ?std.Io.net.IpAddress = null;
        {
            st.client_init_mutex.lockUncancelable(st.io);
            defer st.client_init_mutex.unlock(st.io);
            if (st.isClosing()) return error.EndpointClosed;
            if (st.relay_session) |session| {
                if (session.client) |cl| {
                    relay_strict = session.strict_routes;
                    relay_service_addr = session.service_address;
                    if (session.findPeerSlot(peer.peer_id)) |slot| {
                        if (slot.client_route) |cr| {
                            peer_has_relay_slot = true;
                            cl.mutex.lockUncancelable(st.io);
                            if (!cr.revoked) {
                                peer_relay_logical = cr.logical;
                            }
                            cl.mutex.unlock(st.io);
                        }
                    }
                }
            }
        }

        // 3. Resolve candidates & route mode strictly honoring local route constraints.
        var stack_cands: [PeerAddress.max_direct_candidates]AddressCandidate = undefined;
        var stack_len: usize = 0;
        var route_mode: DialRouteMode = .direct_only;
        var resolved_slice: []const AddressCandidate = &.{};

        const direct_eps = peer.directEndpoints();
        const maybe_relay_hint = peer.relayHint();

        if (id_only) {
            if (peer_has_relay_slot) {
                const logical = peer_relay_logical orelse return error.NoRoute;
                stack_cands[0] = .{ .address = logical, .origin = .configured, .expires_at_ns = null };
                stack_len = 1;
                route_mode = .{ .relay_route = .{ .expected_service = null } };
                resolved_slice = stack_cands[0..1];
            } else if (relay_strict) {
                return error.NoRoute;
            } else {
                route_mode = .direct_only;
                resolved_slice = enrolled_cands.items;
            }
        } else if (direct_eps.len == 0) {
            // Explicit relay hint only: must match an already-configured local Relay route
            // for this peer and must be unexpired. Never dial the hint as a peer UDP address.
            const hint = maybe_relay_hint orelse return error.NoRoute;
            const hint_exp_ns = peer_address.remainingMonotonicDeadline(hint.expires_at_unix_s, now_utc_ns, now_mono_ns) catch return error.NoRoute;
            const svc = relay_service_addr orelse return error.NoRoute;
            if (!peer_address.eqlNumericAddress(svc, hint.address)) return error.NoRoute;
            const logical = peer_relay_logical orelse return error.NoRoute;
            stack_cands[0] = .{ .address = logical, .origin = .hint, .expires_at_ns = hint_exp_ns };
            stack_len = 1;
            route_mode = .{ .relay_route = .{ .expected_service = hint.address } };
            resolved_slice = stack_cands[0..1];
        } else if (maybe_relay_hint == null) {
            // Explicit direct list only: never bypass local restricted/relay route and
            // never fall back to enrolled candidates on expiry or rejection.
            if (peer_has_relay_slot or relay_strict) return error.NoRoute;
            stack_len = collectUnexpiredDirectHints(direct_eps, now_utc_ns, now_mono_ns, &stack_cands);
            route_mode = .direct_only;
            resolved_slice = stack_cands[0..stack_len];
        } else {
            // Direct list plus relay hint: local route constraints take precedence.
            // - If peer has a local Relay route, only an unexpired matching relay hint is compatible;
            //   incompatible/mismatched/expired relay hint fails closed (no bypass via direct list).
            // - If endpoint has strict relay routes without a slot for this peer, fail closed.
            // - Otherwise (no local Relay binding for this peer), ignore the unconfigured relay hint
            //   and dial unexpired explicit direct candidates only (no enrolled fallback).
            if (peer_has_relay_slot) {
                const hint = maybe_relay_hint.?;
                const hint_exp_ns = peer_address.remainingMonotonicDeadline(hint.expires_at_unix_s, now_utc_ns, now_mono_ns) catch return error.NoRoute;
                const svc = relay_service_addr orelse return error.NoRoute;
                if (!peer_address.eqlNumericAddress(svc, hint.address)) return error.NoRoute;
                const logical = peer_relay_logical orelse return error.NoRoute;
                stack_cands[0] = .{ .address = logical, .origin = .hint, .expires_at_ns = hint_exp_ns };
                stack_len = 1;
                route_mode = .{ .relay_route = .{ .expected_service = hint.address } };
                resolved_slice = stack_cands[0..1];
            } else if (relay_strict) {
                return error.NoRoute;
            } else {
                stack_len = collectUnexpiredDirectHints(direct_eps, now_utc_ns, now_mono_ns, &stack_cands);
                route_mode = .direct_only;
                resolved_slice = stack_cands[0..stack_len];
            }
        }

        if (resolved_slice.len == 0) return error.NoRoute;

        const timeout_ms = opts.timeout_ms orelse st.limits.dial_timeout_ms;
        const deadline_ns = now_mono_ns + @as(i96, timeout_ms) * std.time.ns_per_ms;

        if (resolved_slice.len == 1) {
            const c0 = resolved_slice[0];
            if (c0.isExpired(std.Io.Clock.awake.now(st.io).nanoseconds)) return error.NoRoute;
            const cand_dl = if (c0.expires_at_ns) |exp| @min(deadline_ns, exp) else deadline_ns;
            return dialSingleCandidateMode(st, peer.peer_id, alpn, c0.address, cand_dl, start_rev_seq, &inflight, opts.cancel, route_mode);
        }

        return dialRaceCandidatesMode(st, peer.peer_id, alpn, resolved_slice, deadline_ns, start_rev_seq, &inflight, opts.cancel, route_mode);
    }

    pub fn connectWithOptions(self: *Endpoint, peer_id: PeerId, alpn: []const u8, opts: ConnectOptions) ConnectError!Connection {
        try identity.validateAlpn(alpn);
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();

        if (opts.cancel) |tok| {
            if (tok.isCanceled()) return error.Canceled;
        }
        st.io.checkCancel() catch return error.Canceled;

        const alloc = st.allocator();
        const now_ns = std.Io.Clock.awake.now(st.io).nanoseconds;

        // Snapshot revocation seq & eligible non-expired candidates, and register
        // stack-local in-flight revocation tracking atomically under `st.mutex`.
        var candidates: std.ArrayListUnmanaged(AddressCandidate) = .empty;
        defer candidates.deinit(alloc);

        var inflight = InFlightPeerOp{ .peer_id = peer_id };
        var inflight_linked = false;
        defer if (inflight_linked) {
            st.mutex.lockUncancelable(st.io);
            st.unlinkInFlightPeerOpLocked(&inflight);
            inflight_linked = false;
            st.mutex.unlock(st.io);
        };

        const start_rev_seq = try snapshotRevocationAndEnrolled(
            st,
            peer_id,
            now_ns,
            opts.candidates == null,
            &inflight,
            &inflight_linked,
            &candidates,
        );

        if (opts.candidates) |override_cands| {
            for (override_cands) |cand| {
                if (!cand.isExpired(now_ns)) {
                    try candidates.append(alloc, cand);
                }
            }
        }

        if (candidates.items.len == 0) return error.NoRoute;

        const timeout_ms = opts.timeout_ms orelse st.limits.dial_timeout_ms;
        const deadline_ns = now_ns + @as(i96, timeout_ms) * std.time.ns_per_ms;

        // Legacy `connect*` preserves its exact single total deadline behavior (`.any`).
        if (candidates.items.len == 1) {
            return dialSingleCandidateMode(st, peer_id, alpn, candidates.items[0].address, deadline_ns, start_rev_seq, &inflight, opts.cancel, .any);
        }

        // Bounded candidate racing (RFC 0001 §4: at most one winner, cancel losers immediately).
        return dialRaceCandidatesMode(st, peer_id, alpn, candidates.items, deadline_ns, start_rev_seq, &inflight, opts.cancel, .any);
    }

    pub fn acceptConnection(self: *Endpoint, alpn: []const u8) AcceptError!Connection {
        return self.acceptConnectionWithOptions(alpn, .{});
    }

    pub fn acceptConnectionWithOptions(self: *Endpoint, alpn: []const u8, opts: IoOptions) AcceptError!Connection {
        try identity.validateAlpn(alpn);
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();

        const deadline_ns: ?i96 = if (opts.timeout_ms) |ms|
            std.Io.Clock.awake.now(st.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;

        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);

        const initial_entry = st.protocols.get(alpn) orelse return error.ProtocolNotRegistered;
        if (initial_entry.removed) return error.ProtocolNotRegistered;
        const expected_gen = initial_entry.generation;

        while (true) {
            if (st.isClosing()) return error.EndpointClosed;
            if (opts.cancel) |tok| {
                if (tok.isCanceled()) return error.Canceled;
            }
            st.io.checkCancel() catch return error.Canceled;

            const entry = st.protocols.get(alpn) orelse return error.ProtocolNotRegistered;
            if (entry.removed or entry.generation != expected_gen) return error.ProtocolNotRegistered;

            if (entry.accept_queue.items.len > 0) {
                const conn = entry.accept_queue.orderedRemove(0);
                // A restored WSS registration or revocation (even across re-enrollment) must not
                // publish an old pre-revocation or already-closed connection from the accept queue.
                const revoked = st.isPeerOpRevokedLocked(conn.peer_id, conn.started_rev_seq);
                if (revoked or conn.lost.load(.acquire) or conn.closed_atomic.load(.acquire)) {
                    st.mutex.unlock(st.io);
                    const m = conn.owner.mutex();
                    m.lockUncancelable(st.io);
                    conn.closeLocked(if (revoked) error.PeerRevoked else error.ConnectionLost, true);
                    conn.detachStreamsLocked();
                    m.unlock(st.io);
                    if (st.unregisterConnection(conn)) conn.release();
                    conn.release();
                    st.mutex.lockUncancelable(st.io);
                    continue;
                }
                conn.published = true;
                // Queue's ref transfers directly to the returned `Connection` handle!
                return .{ .state = conn };
            }

            if (deadline_ns) |dl| {
                const now = std.Io.Clock.awake.now(st.io).nanoseconds;
                if (now >= dl) return error.DeadlineExceeded;
            }
            _ = try st.cond.waitCancelable(st.io, &st.mutex, deadline_ns, opts.cancel, null, &st.reactor_wake, &st.sync_wait_timeouts);
        }
    }
};

fn isHighSignalConnectError(err: ConnectError) bool {
    return switch (err) {
        error.IdentityMismatch,
        error.CertificateInvalid,
        error.PeerRevoked,
        error.ProtocolMismatch,
        error.AdmissionDenied,
        => true,
        else => false,
    };
}

fn snapshotRevocationAndEnrolled(
    st: *EndpointState,
    peer_id: PeerId,
    now_mono_ns: i96,
    collect_enrolled: bool,
    inflight: *InFlightPeerOp,
    inflight_linked: *bool,
    enrolled_out: *std.ArrayListUnmanaged(AddressCandidate),
) ConnectError!u64 {
    const alloc = st.allocator();
    st.mutex.lockUncancelable(st.io);
    defer st.mutex.unlock(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    if (st.peers.get(peer_id.bytes)) |entry| {
        if (entry.revoked) return error.PeerRevoked;
        if (collect_enrolled) {
            for (entry.candidates.items) |cand| {
                if (!cand.isExpired(now_mono_ns)) {
                    try enrolled_out.append(alloc, cand);
                }
            }
        }
    }
    const seq = st.revocation_seq.load(.acquire);
    st.linkInFlightPeerOpLocked(inflight);
    inflight_linked.* = true;
    return seq;
}

fn collectUnexpiredDirectHints(
    direct_eps: []const peer_address.DirectEndpoint,
    now_utc_ns: i96,
    now_mono_ns: i96,
    dst: *[PeerAddress.max_direct_candidates]AddressCandidate,
) usize {
    var count: usize = 0;
    for (direct_eps) |ep_hint| {
        const exp_ns = peer_address.remainingMonotonicDeadline(ep_hint.expires_at_unix_s, now_utc_ns, now_mono_ns) catch continue;
        dst[count] = .{
            .address = ep_hint.address,
            .origin = .hint,
            .expires_at_ns = exp_ns,
        };
        count += 1;
    }
    return count;
}

const DialRouteMode = union(enum) {
    /// Legacy `connect` / `connectWithOptions` behavior (unchanged).
    any,
    /// `connectAddress` explicit direct / non-relay dial: forbids strict-route bypass
    /// and forbids colliding with any synthetic Relay route logical address.
    direct_only,
    /// `connectAddress` local Relay binding dial: re-verifies under `client_init_mutex -> eng.mutex`
    /// that the currently attached Relay session still matches `expected_service` (when present)
    /// and that the exact peer route remains attached (prevents synthetic UDP trap and service swap).
    relay_route: struct {
        expected_service: ?std.Io.net.IpAddress = null,
    },
};

fn validateBoundRelayRouteLocked(
    st: *EndpointState,
    eng: *ClientEngine,
    peer_id: PeerId,
    alpn: []const u8,
    remote_addr: std.Io.net.IpAddress,
    route: *const path.Route,
) ConnectError!void {
    if (!route.logical.eql(&remote_addr) or !route.accepts(peer_id)) return error.NoRoute;
    if (route.ice_checks != null) {
        if (!st.isProtocolDirectIceAllowed(alpn)) return error.AdmissionDenied;
        // ICE 4B: only connections to the same PeerId and exact same ALPN may
        // share an ICE-enabled peer route. Enforce across live connections and
        // concurrent in-flight dials.
        for (eng.connections.items) |other| {
            if (other.closed or !other.peer_id.eql(peer_id)) continue;
            if (!std.mem.eql(u8, other.alpnSlice(), alpn)) return error.ProtocolMismatch;
        }
        for (eng.pending_dials.items) |other_dial| {
            if (!other_dial.peer_id.eql(peer_id)) continue;
            if (!std.mem.eql(u8, other_dial.alpnSlice(), alpn)) return error.ProtocolMismatch;
        }
    }
}

fn dialRaceCandidatesMode(
    st: *EndpointState,
    peer_id: PeerId,
    alpn: []const u8,
    candidates: []const AddressCandidate,
    deadline_ns: i96,
    start_rev_seq: u64,
    inflight: *const InFlightPeerOp,
    caller_cancel: ?*CancelToken,
    route_mode: DialRouteMode,
) ConnectError!Connection {
    const RaceShared = struct {
        mutex: std.Io.Mutex = .init,
        done_cond: NotifyCond = .{},
        winner: ?Connection = null,
        last_err: ConnectError = error.NoRoute,
        next_idx: usize = 0,
        completed: usize = 0,
        race_cancel: CancelToken = .{},
    };

    const max_parallel = @min(candidates.len, @as(usize, st.limits.max_handshakes_per_peer));
    var shared = RaceShared{};

    // Ensure resident client engine(s) for candidate IP families BEFORE optional
    // parallel race workers consume remaining `max_workers` budget (e.g. `max_workers = 1` or `2`).
    // Skip pre-warming any family disallowed by an active Relay binding.
    var allow_prewarm = true;
    {
        st.client_init_mutex.lockUncancelable(st.io);
        defer st.client_init_mutex.unlock(st.io);
        if (st.relay_session) |session| {
            if (route_mode == .direct_only) {
                if (session.strict_routes) {
                    allow_prewarm = false;
                } else if (session.findPeerSlot(peer_id)) |slot| {
                    if (slot.client_route != null) allow_prewarm = false;
                }
            }
        } else if (route_mode == .relay_route) {
            allow_prewarm = false;
        }
    }
    if (allow_prewarm) {
        var prepared_v4 = false;
        var prepared_v6 = false;
        for (candidates) |cand| {
            switch (cand.address) {
                .ip4 => if (!prepared_v4) {
                    prepared_v4 = true;
                    _ = ensureClientEngine(st, .ip4) catch {};
                },
                .ip6 => if (!prepared_v6) {
                    prepared_v6 = true;
                    _ = ensureClientEngine(st, .ip6) catch {};
                },
            }
        }
    }

    const Worker = struct {
        fn runLoop(
            ep: *EndpointState,
            pid: PeerId,
            proto: []const u8,
            cands: []const AddressCandidate,
            dl: i96,
            rev_seq: u64,
            op: *const InFlightPeerOp,
            ext_cancel: ?*CancelToken,
            mode: DialRouteMode,
            sh: *RaceShared,
            is_bg_worker: bool,
        ) void {
            defer if (is_bg_worker) {
                sh.mutex.lockUncancelable(ep.io);
                sh.completed += 1;
                sh.done_cond.broadcast(ep.io);
                sh.mutex.unlock(ep.io);
            };

            while (true) {
                const idx = blk: {
                    sh.mutex.lockUncancelable(ep.io);
                    defer sh.mutex.unlock(ep.io);
                    if (sh.winner != null or sh.race_cancel.isCanceled() or ep.isClosing()) return;
                    if (ext_cancel) |tok| if (tok.isCanceled()) return;
                    if (sh.next_idx >= cands.len) return;
                    const i = sh.next_idx;
                    sh.next_idx += 1;
                    break :blk i;
                };
                const now_cand = std.Io.Clock.awake.now(ep.io).nanoseconds;
                if (now_cand >= dl) {
                    sh.mutex.lockUncancelable(ep.io);
                    if (sh.last_err == error.NoRoute) sh.last_err = error.DeadlineExceeded;
                    sh.mutex.unlock(ep.io);
                    return;
                }
                // For `connectAddress*` (`mode != .any`), skip candidates that expired while
                // waiting for a dial slot and bound each candidate to its remaining UTC lifetime.
                // Legacy `connectWithOptions` (`mode == .any`) keeps its original total-deadline behavior.
                if (mode != .any and cands[idx].isExpired(now_cand)) continue;
                const cand_dl = if (mode != .any) blk_dl: {
                    break :blk_dl if (cands[idx].expires_at_ns) |exp| @min(dl, exp) else dl;
                } else dl;
                const res = dialSingleCandidateDualCancel(ep, pid, proto, cands[idx].address, cand_dl, rev_seq, op, ext_cancel, &sh.race_cancel, mode);
                sh.mutex.lockUncancelable(ep.io);
                if (res) |conn| {
                    if (sh.winner == null and !sh.race_cancel.isCanceled()) {
                        sh.winner = conn;
                        sh.race_cancel.cancel();
                        sh.done_cond.broadcast(ep.io);
                        sh.mutex.unlock(ep.io);
                        return;
                    } else {
                        // A winner or cancellation closed the race while this dial completed.
                        var loser = conn;
                        sh.mutex.unlock(ep.io);
                        loser.close();
                        return;
                    }
                } else |err| {
                    // Preserve high-signal errors over generic timeouts / no-route.
                    if (isHighSignalConnectError(err)) {
                        sh.last_err = err;
                    } else if (sh.last_err == error.NoRoute) {
                        sh.last_err = err;
                    }
                    // Distinguish single-candidate expiry (`cand_dl < dl`) from global deadline:
                    // only terminate the worker loop on `DeadlineExceeded` once global `dl` has elapsed
                    // so remaining live candidates are still attempted (including under `max_workers=1`).
                    const global_expired = std.Io.Clock.awake.now(ep.io).nanoseconds >= dl;
                    const stop = (err == error.Canceled or err == error.EndpointClosed or err == error.PeerRevoked) or
                        (err == error.DeadlineExceeded and global_expired);
                    sh.mutex.unlock(ep.io);
                    if (stop) return;
                }
            }
        }
    };

    // Spawn up to `max_parallel - 1` background workers; the caller thread participates
    // directly as the remaining runner so `spawned + 1 <= max_parallel` and all
    // candidates are attempted within `deadline_ns` even when `max_workers` only
    // allows 0 or partial background workers.
    var race_group: std.Io.Group = .init;
    var spawned: usize = 0;
    const bg_target = if (max_parallel > 1) max_parallel - 1 else 0;
    for (0..bg_target) |_| {
        st.tracker.reserveWorker() catch break;
        race_group.concurrent(st.io, struct {
            fn entry(
                ep: *EndpointState,
                pid: PeerId,
                proto: []const u8,
                cands: []const AddressCandidate,
                dl: i96,
                rev_seq: u64,
                op: *const InFlightPeerOp,
                ext_cancel: ?*CancelToken,
                mode: DialRouteMode,
                sh: *RaceShared,
            ) void {
                defer ep.tracker.releaseWorker();
                Worker.runLoop(ep, pid, proto, cands, dl, rev_seq, op, ext_cancel, mode, sh, true);
            }
        }.entry, .{ st, peer_id, alpn, candidates, deadline_ns, start_rev_seq, inflight, caller_cancel, route_mode, &shared }) catch {
            st.tracker.releaseWorker();
            break;
        };
        spawned += 1;
    }

    // Caller thread works through the shared candidate queue concurrently with any spawned workers.
    Worker.runLoop(st, peer_id, alpn, candidates, deadline_ns, start_rev_seq, inflight, caller_cancel, route_mode, &shared, false);

    shared.mutex.lockUncancelable(st.io);
    while (shared.winner == null and shared.completed < spawned) {
        if (caller_cancel) |tok| {
            if (tok.isCanceled()) {
                shared.race_cancel.cancel();
                break;
            }
        }
        if (st.isClosing()) {
            shared.race_cancel.cancel();
            break;
        }
        const race_wait_res = shared.done_cond.waitCancelable(
            st.io,
            &shared.mutex,
            deadline_ns,
            caller_cancel,
            &shared.race_cancel,
            &st.reactor_wake,
            null,
        );
        if (race_wait_res) |_| {} else |_| {
            shared.race_cancel.cancel();
            break;
        }
    }
    // Seal the result under the same lock used by publishers. A second successful
    // dial may already be waiting for this lock and must close its own connection.
    shared.race_cancel.cancel();
    const maybe_winner = shared.winner;
    const final_err = shared.last_err;
    shared.mutex.unlock(st.io);

    if (spawned > 0) {
        race_group.cancel(st.io);
    }

    if (maybe_winner) |winner| {
        if (caller_cancel) |tok| {
            if (tok.isCanceled()) {
                var w = winner;
                w.close();
                return error.Canceled;
            }
        }
        if (st.isClosing()) {
            var w = winner;
            w.close();
            return error.EndpointClosed;
        }
        if (st.isPeerOpRevoked(peer_id, start_rev_seq, inflight)) {
            var w = winner;
            w.close();
            return error.PeerRevoked;
        }
        return winner;
    }

    if (st.isClosing()) return error.EndpointClosed;
    if (caller_cancel) |tok| {
        if (tok.isCanceled()) return error.Canceled;
    }
    return final_err;
}

fn dialSingleCandidateMode(
    st: *EndpointState,
    peer_id: PeerId,
    alpn: []const u8,
    remote_addr: std.Io.net.IpAddress,
    deadline_ns: i96,
    start_rev_seq: u64,
    inflight: *const InFlightPeerOp,
    cancel_a: ?*CancelToken,
    route_mode: DialRouteMode,
) ConnectError!Connection {
    return dialSingleCandidateDualCancel(st, peer_id, alpn, remote_addr, deadline_ns, start_rev_seq, inflight, cancel_a, null, route_mode);
}

fn ensureClientEngine(st: *EndpointState, family: std.Io.net.IpAddress.Family) ConnectError!*ClientEngine {
    st.client_init_mutex.lockUncancelable(st.io);
    defer st.client_init_mutex.unlock(st.io);

    if (st.isClosing()) return error.EndpointClosed;

    const slot: *?*ClientEngine = switch (family) {
        .ip4 => &st.client_v4,
        .ip6 => &st.client_v6,
    };
    if (st.relay_session) |session| {
        if (session.strict_routes) {
            if (session.client) |cl| {
                if (cl.family != family) return error.NoRoute;
            }
        }
    }
    if (slot.*) |existing| return existing;

    const alloc = st.allocator();
    const eng = alloc.create(ClientEngine) catch return error.OutOfMemory;
    errdefer alloc.destroy(eng);

    const bind_addr: std.Io.net.IpAddress = switch (family) {
        .ip4 => .{ .ip4 = .unspecified(0) },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    const sock = bind_addr.bind(st.io, .{
        .mode = .dgram,
        .protocol = .udp,
        .ip6_only = if (family == .ip6) true else null,
    }) catch return error.NoRoute;
    errdefer sock.close(st.io);

    const client_ctx = openssl.createSharedClientCtx(
        &st.cert_bundle,
        .{ .require_hybrid_kex = st.require_hybrid_kex },
    ) catch return error.OpenSslError;
    errdefer c.SSL_CTX_free(client_ctx);

    var dgram_pair = openssl.DgramPair.init(256 * 1024) catch return error.OpenSslError;
    errdefer dgram_pair.deinit();

    const domain_ssl = c.SSL_new_listener(client_ctx, 0) orelse return error.OpenSslError;
    errdefer c.SSL_free(domain_ssl);

    dgram_pair.attachToSsl(domain_ssl);
    if (c.SSL_set_blocking_mode(domain_ssl, 0) != 1) return error.OpenSslError;

    eng.* = .{
        .family = family,
        .port = .{ .socket = sock },
        .client_ctx = client_ctx,
        .domain_ssl = domain_ssl,
        .dgram_pair = dgram_pair,
        .reactor_wake = &st.reactor_wake,
    };

    const atomic_slot = switch (family) {
        .ip4 => &st.client_v4_atomic,
        .ip6 => &st.client_v6_atomic,
    };
    slot.* = eng;
    atomic_slot.store(eng, .release);
    errdefer {
        slot.* = null;
        atomic_slot.store(null, .release);
    }

    st.ensureReactorStartedLocked() catch {
        return error.ResourceExhausted;
    };

    return eng;
}

fn removePendingDialLocked(eng: *ClientEngine, target: *PendingDial) void {
    for (eng.pending_dials.items, 0..) |item, idx| {
        if (item == target) {
            _ = eng.pending_dials.swapRemove(idx);
            break;
        }
    }
}

fn dialSingleCandidateDualCancel(
    st: *EndpointState,
    peer_id: PeerId,
    alpn: []const u8,
    remote_addr: std.Io.net.IpAddress,
    deadline_ns: i96,
    start_rev_seq: u64,
    inflight: *const InFlightPeerOp,
    cancel_a: ?*CancelToken,
    cancel_b: ?*CancelToken,
    route_mode: DialRouteMode,
) ConnectError!Connection {
    const alloc = st.allocator();

    // Charge handshake budget BEFORE touching shared client engine or OpenSSL.
    st.tracker.reserveHandshake(st.backing_allocator, peer_id) catch |err| switch (err) {
        error.ResourceExhausted => return error.ResourceExhausted,
        error.OutOfMemory => return error.OutOfMemory,
    };
    var hs_held = true;
    defer if (hs_held) st.tracker.releaseHandshake(peer_id);

    const family: std.Io.net.IpAddress.Family = switch (remote_addr) {
        .ip4 => .ip4,
        .ip6 => .ip6,
    };

    // Never allow a known relay peer to bypass its bound relay family via an alternate IP family,
    // and enforce `route_mode` before spawning a new client engine socket.
    {
        st.client_init_mutex.lockUncancelable(st.io);
        defer st.client_init_mutex.unlock(st.io);
        if (st.relay_session) |session| {
            switch (route_mode) {
                .direct_only => {
                    if (session.strict_routes) return error.NoRoute;
                    if (session.findPeerSlot(peer_id)) |slot| {
                        if (slot.client_route != null) return error.NoRoute;
                    }
                },
                .relay_route => |rr| {
                    if (rr.expected_service) |svc| {
                        if (!peer_address.eqlNumericAddress(session.service_address, svc)) return error.NoRoute;
                    }
                    const cl = session.client orelse return error.NoRoute;
                    if (cl.family != family) return error.NoRoute;
                },
                .any => {},
            }
            if (session.findPeerSlot(peer_id)) |slot| {
                if (slot.client_route != null) {
                    if (session.client.?.family != family) return error.NoRoute;
                }
            }
        } else if (route_mode == .relay_route) {
            return error.NoRoute;
        }
    }

    const eng = try ensureClientEngine(st, family);

    const peer_bio_addr = openssl.ipAddressToBioAddr(remote_addr) catch return error.OpenSslError;
    defer c.BIO_ADDR_free(peer_bio_addr);

    var dial = PendingDial{
        .ssl = null,
        .peer_id = peer_id,
        .alpn_len = @intCast(alpn.len),
    };
    @memcpy(dial.alpn_buf[0..alpn.len], alpn);
    // Ensure `&dial` is always detached from `eng.pending_dials` before stack frame exits.
    var dial_registered = false;
    defer if (dial_registered or dial.ssl != null) {
        eng.mutex.lockUncancelable(st.io);
        if (dial_registered) removePendingDialLocked(eng, &dial);
        if (dial.ssl) |s| {
            closeAndFreeQuicSsl(s, .{ .client = eng }, st.io);
            dial.ssl = null;
        }
        eng.mutex.unlock(st.io);
    };

    var observed_rev_seq = st.revocation_seq.load(.acquire);
    var connected_ssl: ?*c.SSL = null;

    {
        // For `.relay_route`, acquire `client_init_mutex` BEFORE `eng.mutex` (strict lock order
        // `client_init_mutex -> engine.mutex`) to atomically verify that the currently attached
        // RelaySession still matches `expected_service` (preventing service swap on the same
        // synthetic logical address across failed registration / replacement) before releasing
        // `client_init_mutex` prior to any handshake wait.
        const need_session_lock = (route_mode == .relay_route);
        var session_locked = false;
        if (need_session_lock) {
            st.client_init_mutex.lockUncancelable(st.io);
            session_locked = true;
        }
        defer if (session_locked) st.client_init_mutex.unlock(st.io);

        eng.mutex.lockUncancelable(st.io);
        var locked = true;
        defer {
            if (!locked) eng.mutex.lockUncancelable(st.io);
            eng.mutex.unlock(st.io);
        }

        if (st.isClosing() or eng.domain_ssl == null) return error.EndpointClosed;

        switch (route_mode) {
            .relay_route => |rr| {
                const session = st.relay_session orelse return error.NoRoute;
                if (session.client != eng) return error.NoRoute;
                if (rr.expected_service) |svc| {
                    if (!peer_address.eqlNumericAddress(session.service_address, svc)) return error.NoRoute;
                }
                if (eng.port.routes.len == 0) return error.NoRoute;
                const route = eng.port.findRouteByPeer(peer_id) orelse return error.NoRoute;
                try validateBoundRelayRouteLocked(st, eng, peer_id, alpn, remote_addr, route);
                st.client_init_mutex.unlock(st.io);
                session_locked = false;
            },
            .direct_only => {
                if (eng.port.routes.len > 0) {
                    if (eng.port.strict_routes) return error.NoRoute;
                    if (eng.port.findRouteByPeer(peer_id) != null) return error.NoRoute;
                    if (eng.port.findRouteByAddress(remote_addr) != null or eng.port.findDirect(remote_addr) != null) {
                        return error.NoRoute;
                    }
                }
            },
            .any => {
                if (eng.port.routes.len > 0) {
                    if (eng.port.findRouteByPeer(peer_id)) |route| {
                        try validateBoundRelayRouteLocked(st, eng, peer_id, alpn, remote_addr, route);
                    } else if (eng.port.strict_routes) {
                        return error.NoRoute;
                    } else if (eng.port.findRouteByAddress(remote_addr) != null or eng.port.findDirect(remote_addr) != null) {
                        return error.NoRoute;
                    }
                }
            },
        }

        // Re-check expiry/cancellation/revocation AFTER acquiring `eng.mutex` and BEFORE
        // emitting the first ClientHello packet so an expired candidate never transmits UDP.
        if (cancel_a) |tok| if (tok.isCanceled()) return error.Canceled;
        if (cancel_b) |tok| if (tok.isCanceled()) return error.Canceled;
        if (st.isPeerOpRevoked(peer_id, start_rev_seq, inflight)) return error.PeerRevoked;
        if (std.Io.Clock.awake.now(st.io).nanoseconds >= deadline_ns) return error.DeadlineExceeded;
        const domain_ssl = eng.domain_ssl.?;
        const ssl = c.SSL_new_from_listener(domain_ssl, 0) orelse return error.OpenSslError;
        dial.ssl = ssl;

        if (c.SSL_set_blocking_mode(ssl, 0) != 1) return error.OpenSslError;
        if (c.SSL_set_default_stream_mode(ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) return error.OpenSslError;
        openssl.setClientAlpn(ssl, alpn) catch |err| switch (err) {
            error.InvalidAlpn => return error.InvalidAlpn,
            error.OpenSslError => return error.OpenSslError,
        };
        openssl.setClientExpectedPeer(ssl, peer_id) catch return error.OpenSslError;
        if (c.SSL_set1_initial_peer_addr(ssl, peer_bio_addr) != 1) return error.OpenSslError;

        eng.pending_dials.append(alloc, &dial) catch {
            closeAndFreeQuicSsl(ssl, .{ .client = eng }, st.io);
            dial.ssl = null;
            return error.OutOfMemory;
        };
        dial_registered = true;

        // Drain any already-queued packets from sibling connections/dials first, then kick off
        // this dial's ClientHello and capture its fresh Initial SCID atomically under `eng.mutex`.
        _ = eng.port.flush(st.io, &eng.dgram_pair);
        const init_rc = c.SSL_connect(ssl);
        if (init_rc == 1) {
            dial.state = .connected;
        } else {
            const ec = c.SSL_get_error(ssl, init_rc);
            if (ec != c.SSL_ERROR_WANT_READ and ec != c.SSL_ERROR_WANT_WRITE) {
                dial.state = .failed;
                dial.err = classifySharedClientHandshakeFailure(ssl);
            }
        }
        _ = c.SSL_handle_events(domain_ssl);
        const OwnedCidCtx = struct {
            eng: *const ClientEngine,
            self_dial: *const PendingDial,
            fn isOwned(raw_ctx: ?*const anyopaque, cid: *const path.Cid) bool {
                const ctx: *const @This() = @ptrCast(@alignCast(raw_ctx.?));
                for (ctx.eng.pending_dials.items) |d| {
                    if (d == ctx.self_dial) continue;
                    if (d.local_cid.eqlSlice(cid.slice())) return true;
                }
                for (ctx.eng.connections.items) |conn| {
                    if (!conn.closed and conn.local_cid.eqlSlice(cid.slice())) return true;
                }
                return false;
            }
        };
        const cid_ctx = OwnedCidCtx{ .eng = eng, .self_dial = &dial };
        _ = eng.port.flushCaptureCid(st.io, &eng.dgram_pair, remote_addr, &dial.local_cid, OwnedCidCtx.isOwned, &cid_ctx);
        eng.reactor_wake.signal();
        eng.cond.broadcast(st.io);

        while (dial.state == .handshaking) {
            if (st.isClosing() or eng.domain_ssl == null) return error.EndpointClosed;
            if (cancel_a) |tok| if (tok.isCanceled()) return error.Canceled;
            if (cancel_b) |tok| if (tok.isCanceled()) return error.Canceled;
            st.io.checkCancel() catch return error.Canceled;

            const cur_rev_seq = st.revocation_seq.load(.acquire);
            if (cur_rev_seq != observed_rev_seq) {
                observed_rev_seq = cur_rev_seq;
                eng.mutex.unlock(st.io);
                locked = false;
                const revoked = st.isPeerOpRevoked(peer_id, start_rev_seq, inflight);
                eng.mutex.lockUncancelable(st.io);
                locked = true;
                if (revoked) return error.PeerRevoked;
                if (dial.state != .handshaking) break;
            }

            const now_ns = std.Io.Clock.awake.now(st.io).nanoseconds;
            if (now_ns >= deadline_ns) return error.DeadlineExceeded;

            _ = try eng.cond.waitCancelable(st.io, &eng.mutex, deadline_ns, cancel_a, cancel_b, eng.reactor_wake, &st.sync_wait_timeouts);
        }

        if (dial.state == .failed) {
            return dial.err orelse error.ConnectionLost;
        }

        const ready_ssl = dial.ssl orelse return error.ConnectionLost;

        // Verify negotiated ALPN matches byte-exact (RFC 0001 §3.3).
        const selected = openssl.getSelectedAlpn(ready_ssl) orelse return error.ProtocolMismatch;
        if (!std.mem.eql(u8, selected, alpn)) return error.ProtocolMismatch;

        // Defense-in-depth peer key check on the authenticated peer leaf certificate.
        const peer_cert = c.SSL_get1_peer_certificate(ready_ssl) orelse return error.IdentityMismatch;
        defer c.X509_free(peer_cert);
        switch (openssl.validatePeerCert(peer_cert, .server, peer_id)) {
            .ok => {},
            .err => |f| return if (f == .identity_mismatch) error.IdentityMismatch else error.CertificateInvalid,
        }

        // Transfer SSL ownership out of `dial`, keeping `&dial` registered briefly
        // until `conn` is published so `dial.local_cid` remains visible to relay demux.
        dial.ssl = null;
        connected_ssl = ready_ssl;
    }

    var ssl_owned = true;
    const ssl = connected_ssl.?;
    defer if (ssl_owned) {
        eng.mutex.lockUncancelable(st.io);
        closeAndFreeQuicSsl(ssl, .{ .client = eng }, st.io);
        eng.mutex.unlock(st.io);
    };

    // Recheck revocation & endpoint closing fence before publishing (RFC 0001 §4).
    if (st.isClosing()) return error.EndpointClosed;
    if (st.isPeerOpRevoked(peer_id, start_rev_seq, inflight)) return error.PeerRevoked;

    // Reserve connection budget BEFORE publishing (zero extra worker needed!).
    st.tracker.reserveConnection(st.backing_allocator, peer_id) catch |err| switch (err) {
        error.ResourceExhausted => return error.ResourceExhausted,
        error.OutOfMemory => return error.OutOfMemory,
    };
    var conn_budget_held = true;
    defer if (conn_budget_held) st.tracker.releaseConnection(peer_id);

    const conn = alloc.create(ConnectionState) catch return error.OutOfMemory;
    errdefer alloc.destroy(conn);
    // 1 ref for `st.all_connections` + 1 ref for the returned `Connection` handle.
    conn.* = .{
        .refs = .init(2),
        .endpoint = st,
        .owner = .{ .client = eng },
        .ssl = ssl,
        .peer_id = peer_id,
        .alpn_len = @intCast(alpn.len),
        .published = true,
        .started_rev_seq = start_rev_seq,
        .local_cid = dial.local_cid,
    };
    @memcpy(conn.alpn_buf[0..alpn.len], alpn);

    try st.registerOwnedConnection(conn);
    errdefer st.unregisterOwnedConnection(conn);

    // Publish atomically to the pump and revocation registry while detaching `&dial`.
    eng.mutex.lockUncancelable(st.io);
    defer eng.mutex.unlock(st.io);
    if (dial.state == .failed) return dial.err orelse error.ConnectionLost;
    var is_ice_route = false;
    if (eng.port.findRouteByPeer(peer_id)) |route| {
        if (!route.accepts(peer_id)) return error.ConnectionLost;
        if (route.ice_checks != null) {
            is_ice_route = true;
            for (eng.connections.items) |other| {
                if (other.closed or !other.peer_id.eql(peer_id)) continue;
                if (!std.mem.eql(u8, other.alpnSlice(), alpn)) return error.ProtocolMismatch;
            }
        }
    }
    try eng.connections.ensureUnusedCapacity(alloc, 1);
    {
        st.mutex.lockUncancelable(st.io);
        defer st.mutex.unlock(st.io);
        if (st.isClosing() or eng.domain_ssl == null) return error.EndpointClosed;
        if (inflight.revoked or st.isPeerOpRevokedLocked(peer_id, start_rev_seq)) return error.PeerRevoked;
        if (is_ice_route and !st.isProtocolDirectIceAllowedLocked(alpn)) return error.AdmissionDenied;
        if (cancel_a) |tok| if (tok.isCanceled()) return error.Canceled;
        if (cancel_b) |tok| if (tok.isCanceled()) return error.Canceled;
        if (std.Io.Clock.awake.now(st.io).nanoseconds >= deadline_ns) return error.DeadlineExceeded;
        try st.all_connections.append(alloc, conn);
        eng.connections.appendAssumeCapacity(conn);
        removePendingDialLocked(eng, &dial);
        dial_registered = false;
    }

    // Ownership transferred cleanly to ConnectionState!
    hs_held = false;
    st.tracker.releaseHandshake(peer_id);
    ssl_owned = false;
    conn_budget_held = false;

    return .{ .state = conn };
}

fn classifySharedClientHandshakeFailure(ssl: *c.SSL) ConnectError {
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

const RelayPeerSlot = struct {
    peer: PeerId,
    initial: path.Kind,
    automatic: ?adaptive.Config = null,
    listener_route: ?*path.Route = null,
    client_route: ?*path.Route = null,
};

const RelaySession = struct {
    // Protected by client_init_mutex, except for the epoch read by the link pump.
    service_address: std.Io.net.IpAddress = .{ .ip4 = .unspecified(0) },
    status: recovery.Status = .{},
    wake: std.Io.Condition = .init,
    wake_sig: wake.WakeSignal = .{},
    network_epoch: std.atomic.Value(u64) = .init(0),
    protocol: relay.Protocol = .draft1,
    role: ?relay.Role = null,
    listener: ?*ListenerEngine = null,
    client: ?*ClientEngine = null,
    strict_routes: bool = false,
    listener_routes: []*path.Route = &.{},
    client_routes: []*path.Route = &.{},
    route_storage: []path.Route = &.{},
    peers: []RelayPeerSlot = &.{},

    fn findPeerSlot(self: *const RelaySession, peer: PeerId) ?*const RelayPeerSlot {
        for (self.peers) |*slot| {
            if (slot.peer.eql(peer)) return slot;
        }
        return null;
    }

    fn detachAndFree(self: *RelaySession, ep: *EndpointState) void {
        const alloc = ep.allocator();
        ep.relay_wake_sig.store(null, .release);
        if (self.listener) |l| {
            var detached_eph: [max_ephemeral_routes_cap]*EphemeralRelayRoute = undefined;
            var detached_len: usize = 0;

            l.mutex.lockUncancelable(ep.io);
            l.active_relay_gen = 0;
            l.port.relay_wake.store(null, .release);
            for (l.ephemeral_routes.items) |r| {
                if (r.ice_checks != null) detachEphemeralIceLocked(ep, r, .address_changed);
                r.stopProbing();
                r.detached = true;
                r.failed = true;
                r.clearPackets();
                r.releaseControlBudget();
                closePendingForEphemeralLocked(ep, l, r);
                if (detached_len < detached_eph.len) {
                    detached_eph[detached_len] = r;
                    detached_len += 1;
                } else {
                    r.release();
                }
            }
            l.ephemeral_routes.clearRetainingCapacity();
            for (self.listener_routes) |r| {
                if (r.ice_checks != null) detachRouteIceLocked(ep, r, .address_changed);
                r.stopProbing();
                r.clear();
                r.releaseControlBudget();
            }
            l.port.routes = &.{};
            l.port.strict_routes = false;
            l.mutex.unlock(ep.io);

            for (detached_eph[0..detached_len]) |r| r.release();
        }
        if (self.client) |cl| {
            cl.mutex.lockUncancelable(ep.io);
            cl.port.relay_wake.store(null, .release);
            for (self.client_routes) |r| {
                if (r.ice_checks != null) detachRouteIceLocked(ep, r, .address_changed);
                r.stopProbing();
                r.clear();
                r.releaseControlBudget();
            }
            cl.port.routes = &.{};
            cl.port.strict_routes = false;
            cl.mutex.unlock(ep.io);
        }
        ep.drainIce();
        self.wake_sig.deinit();
        if (self.listener_routes.len > 0) alloc.free(self.listener_routes);
        if (self.client_routes.len > 0) alloc.free(self.client_routes);
        if (self.route_storage.len > 0) alloc.free(self.route_storage);
        if (self.peers.len > 0) alloc.free(self.peers);
        alloc.destroy(self);
    }
};

fn closePendingForEphemeralLocked(ep: *EndpointState, l: *ListenerEngine, target: *EphemeralRelayRoute) void {
    var pi: usize = 0;
    while (pi < l.pending.items.len) {
        const p = l.pending.items[pi];
        if (p.ephemeral_route == target) {
            _ = l.pending.swapRemove(pi);
            ep.tracker.releaseHandshake(null);
            c.SSL_free(p.ssl);
            if (target.active_refs > 0) target.active_refs -= 1;
            target.release();
        } else {
            pi += 1;
        }
    }
}

fn findExistingEphemeralRouteLocked(
    l: *ListenerEngine,
    peer: PeerId,
    route_id: u64,
    wss_gen: u64,
) ?*EphemeralRelayRoute {
    if (wss_gen == 0) return null;
    for (l.ephemeral_routes.items) |r| {
        if (r.route_id == route_id and r.peer.eql(peer) and r.wss_gen == wss_gen and !r.relay_failed and !r.revoked and !r.failed and !r.detached) {
            return r;
        }
    }
    return null;
}

fn findOrCreateEphemeralRouteLocked(
    ep: *EndpointState,
    l: *ListenerEngine,
    peer: PeerId,
    route_id: u64,
    wss_gen: u64,
    logical: std.Io.net.IpAddress,
    now_ns: i96,
) error{ CapacityReached, ResourceExhausted, OutOfMemory, OpenSslError }!*EphemeralRelayRoute {
    if (findExistingEphemeralRouteLocked(l, peer, route_id, wss_gen)) |existing| {
        return existing;
    }

    const max_eph = @min(
        @as(usize, ep.limits.max_connections) + @as(usize, ep.limits.max_handshakes),
        max_ephemeral_routes_cap,
    );
    if (l.ephemeral_routes.items.len >= max_eph) {
        // Reclaim the oldest idle route (`active_refs == 0`) before rejecting new dialers.
        var oldest_idx: ?usize = null;
        var oldest_ns: i96 = std.math.maxInt(i96);
        for (l.ephemeral_routes.items, 0..) |cand, idx| {
            if (cand.active_refs == 0 and !cand.ice_negotiating and cand.last_activity_ns < oldest_ns) {
                oldest_ns = cand.last_activity_ns;
                oldest_idx = idx;
            }
        }
        if (oldest_idx) |idx| {
            const victim = l.ephemeral_routes.swapRemove(idx);
            if (victim.ice_checks != null) detachEphemeralIceLocked(ep, victim, .address_changed);
            victim.stopProbing();
            victim.detached = true;
            victim.clearPackets();
            victim.releaseControlBudget();
            victim.release();
        } else {
            return error.CapacityReached;
        }
    }

    // Pre-reserve bounded 1-slot liveness control budget inside BudgetTracker so normal
    // data saturation cannot prevent probing this route; fails cleanly if total budget is insufficient.
    if (!ep.tracker.tryReservePacket(probe.size)) return error.ResourceExhausted;
    errdefer ep.tracker.releasePacket(probe.size);

    const alloc = ep.allocator();
    const r = try alloc.create(EphemeralRelayRoute);
    errdefer alloc.destroy(r);

    var dgram_pair = try openssl.DgramPair.init(64 * 1024);
    errdefer dgram_pair.deinit();

    const lssl = c.SSL_new_listener(l.server_ctx, 0) orelse return error.OpenSslError;
    errdefer c.SSL_free(lssl);

    // Ownership of `dgram_pair.ssl_bio` transfers to `lssl` (`dgram_pair.ssl_bio = null`).
    // On any error below (including `l.ephemeral_routes.append` OOM), LIFO `errdefer` runs in
    // exact reverse ownership order: `SSL_free(lssl)` -> `dgram_pair.deinit()` -> `alloc.destroy(r)` -> `releasePacket`.
    dgram_pair.attachToSsl(lssl);
    if (c.SSL_set_blocking_mode(lssl, 0) != 1) return error.OpenSslError;
    if (c.SSL_listen(lssl) != 1) return error.OpenSslError;

    const inherited_route = l.port.findRouteByPeer(peer);
    r.* = .{
        .refs = .init(1),
        .endpoint = ep,
        .peer = peer,
        .route_id = route_id,
        .wss_gen = wss_gen,
        .dgram_pair = dgram_pair,
        .listener_ssl = lssl,
        .logical = logical,
        .created_ns = now_ns,
        .last_activity_ns = now_ns,
        .ice_checks = if (inherited_route) |lr| lr.ice_checks else null,
        .ice_policy = if (inherited_route) |lr| lr.ice_policy else path.IcePolicy.loopback(.ip4),
        .control_reserved_bytes = probe.size,
    };

    try l.ephemeral_routes.append(alloc, r);
    return r;
}

fn handleEphemeralProbeLocked(l: *ListenerEngine, r: *EphemeralRelayRoute, data: []const u8, now_ns: i96) void {
    if (r.liveness_state == .idle) return;
    const expected_tx = r.liveness_tx;
    for (l.connections.items) |conn| {
        if (conn.closed or conn.ephemeral_route != r) continue;
        const keys = keysFor(conn) orelse continue;
        const msg = probe.verify(data, keys.receive) orelse continue;
        if (msg.kind == .success and std.crypto.timing_safe.eql(probe.Tx, expected_tx, msg.tx)) {
            r.resetLivenessLocked();
            r.last_activity_ns = now_ns;
            return;
        }
    }
}

fn handleClientRelayProbeLocked(cl: *ClientEngine, cr: *path.Route, peer: PeerId, data: []const u8, io: std.Io) void {
    if (cr.revoked or cr.opening or cr.failed) return;
    for (cl.connections.items) |conn| {
        if (conn.closed or !conn.peer_id.eql(peer)) continue;
        const keys = keysFor(conn) orelse continue;
        const msg = probe.verify(data, keys.receive) orelse continue;
        if (msg.kind == .request) {
            var reply: [probe.size]u8 = undefined;
            probe.success(&reply, msg.tx, keys.send, cr.logical);
            // Dedicated bounded 1-slot control queue strictly accounted in BudgetTracker;
            // never bypasses `max_queued_bytes`, drained ahead of data packets.
            if (cr.enqueueControl(io, &reply)) {
                if (cl.port.relay_wake.load(.acquire)) |w| w.signal();
            }
            return;
        }
    }
}

/// Bounded reclamation of dynamic `draft2` ephemeral routes without relying on `0x04`:
/// - immediately retires revoked/failed/detached/stale-generation routes,
/// - reclaims idle routes (`active_refs == 0`) after `ephemeral_idle_ttl_ms`,
/// - reclaims routes that never established a connection after `Limits.dial_timeout_ms`,
/// - probes quiet established routes (`active_refs > 0`) using `ephemeral_liveness_quiet_ms`
///   and `ephemeral_liveness_timeout_ms` (decoupled from `dial_timeout_ms`), starting the
///   reply timeout ONLY after `runRelayLink` confirms actual WSS transmission so local
///   budget pressure or queue expiry never causes false disconnects of healthy idle streams.
fn tickEphemeralRoutesLocked(ep: *EndpointState, l: *ListenerEngine, now_ns: i96) bool {
    const idle_ttl_ns: i96 = @as(i96, l.ephemeral_idle_ttl_ms) * std.time.ns_per_ms;
    const max_unconnected_ns: i96 = @as(i96, ep.limits.dial_timeout_ms) * std.time.ns_per_ms;
    const quiet_before_probe_ns: i96 = @as(i96, l.ephemeral_liveness_quiet_ms) * std.time.ns_per_ms;
    var did_work = false;

    var i: usize = 0;
    while (i < l.ephemeral_routes.items.len) {
        const r = l.ephemeral_routes.items[i];
        var stale_or_bad = !r.isAliveForGen(l.active_relay_gen);
        const idle_expired = r.active_refs == 0 and !r.ice_negotiating and (now_ns - r.last_activity_ns) >= idle_ttl_ns;
        const unconnected_expired = r.active_refs == 0 and !r.ice_negotiating and !r.ever_connected and (now_ns - r.created_ns) >= max_unconnected_ns;

        // Relay liveness probes ONLY run while this ephemeral route's active path is `.relay`
        // and Relay is healthy. When `.direct` is active, direct ICE path probes monitor liveness
        // exclusively over the ICE carrier without cross-talking with Relay.
        if (!stale_or_bad and r.active == .relay and !r.relay_failed and r.active_refs > 0) {
            // Find a live connection on `r` with valid TLS exporter keys to drive liveness.
            var live_conn: ?*ConnectionState = null;
            var live_keys: ?*const ProbeKeys = null;
            if (r.liveness_conn) |preferred| {
                if (!preferred.closed and preferred.ephemeral_route == r) {
                    if (keysFor(preferred)) |k| {
                        live_conn = preferred;
                        live_keys = k;
                    }
                }
            }
            if (live_keys == null) {
                for (l.connections.items) |conn| {
                    if (conn.closed or conn.ephemeral_route != r) continue;
                    if (keysFor(conn)) |k| {
                        live_conn = conn;
                        live_keys = k;
                        break;
                    }
                }
            }
            if (live_keys) |keys| {
                switch (r.liveness_state) {
                    .idle => {
                        if ((now_ns - r.last_activity_ns) >= quiet_before_probe_ns) {
                            var tx: probe.Tx = undefined;
                            ep.io.random(&tx);
                            var pkt: [probe.size]u8 = undefined;
                            probe.request(&pkt, tx, keys.send);
                            // Only transition to `.queued` if BudgetTracker admits the control packet.
                            // Under local queue saturation we stay `.idle` and retry later (zero false close).
                            if (r.enqueueControlPacket(ep.io, &pkt)) {
                                r.liveness_state = .queued;
                                r.liveness_tx = tx;
                                r.liveness_conn = live_conn;
                                r.liveness_attempts = 0;
                                r.liveness_deadline_ns = 0;
                                r.liveness_next_ns = 0;
                                did_work = true;
                            }
                        }
                    },
                    .queued => {
                        // Waiting for `runRelayLink` to transmit on WSS; peer timeout has NOT started.
                        // If the queued probe expired before WSS write, refund budget and return to `.idle`.
                        if (r.liveness_pending_pkt) |p| {
                            if (now_ns >= p.expires) {
                                r.resetLivenessLocked();
                                did_work = true;
                            }
                        } else {
                            // Control packet was popped by `runRelayLink` and is currently in-flight to WSS;
                            // `runRelayLink` will call `confirmLivenessSentLocked` or `cancelQueuedLivenessLocked`.
                        }
                    },
                    .sent => {
                        if (now_ns >= r.liveness_deadline_ns) {
                            r.failed = true;
                            stale_or_bad = true;
                            did_work = true;
                        } else if (r.liveness_attempts < 2 and now_ns >= r.liveness_next_ns and r.liveness_pending_pkt == null) {
                            var pkt: [probe.size]u8 = undefined;
                            probe.request(&pkt, r.liveness_tx, keys.send);
                            if (r.enqueueControlPacket(ep.io, &pkt)) {
                                r.liveness_attempts += 1;
                                r.liveness_next_ns = r.liveness_deadline_ns;
                                did_work = true;
                            }
                        }
                    },
                }
            }
        }

        if (stale_or_bad or idle_expired or unconnected_expired) {
            did_work = true;
            _ = l.ephemeral_routes.swapRemove(i);
            if (r.ice_checks != null) {
                r.ice_epoch +%= 1;
                detachEphemeralIceLocked(ep, r, .address_changed);
            }
            r.stopProbing();
            r.detached = true;
            if (stale_or_bad) {
                r.failed = true;
                r.clearPackets();
                r.releaseControlBudget();
                closePendingForEphemeralLocked(ep, l, r);
                const err_code: anyerror = if (r.revoked) error.PeerRevoked else error.ConnectionLost;
                for (l.connections.items) |conn| {
                    if (conn.ephemeral_route == r) conn.closeLocked(err_code, false);
                }
            } else {
                r.clearPackets();
                r.releaseControlBudget();
            }
            r.release();
        } else {
            i += 1;
        }
    }
    return did_work;
}

const RelayRegistration = struct {
    config: relay.Config,
    ready: std.Io.Event = .unset,
    failure: ?anyerror = null,
};

fn matchesActiveClientCidLocked(cl: *const ClientEngine, peer: PeerId, hdr: path.QuicHeader) bool {
    // Retry packets (Long Header type 3) are exclusively Server -> Client.
    switch (hdr) {
        .long => |lh| if (lh.pkt_type == 3) return true,
        .short => {},
    }
    for (cl.pending_dials.items) |d| {
        if (d.peer_id.eql(peer) and d.local_cid.matchesIncomingHeader(hdr)) return true;
    }
    for (cl.connections.items) |conn| {
        if (!conn.closed and conn.peer_id.eql(peer) and conn.local_cid.matchesIncomingHeader(hdr)) return true;
    }
    return false;
}

fn handlePeerUnavailable(ep: *EndpointState, session: *RelaySession, peer: PeerId, route_id: u64, wss_gen: u64) void {
    const io = ep.io;

    if (route_id != 0) {
        const l = session.listener orelse return;
        var detached: ?*EphemeralRelayRoute = null;
        l.mutex.lockUncancelable(io);
        for (l.ephemeral_routes.items, 0..) |r, idx| {
            if (r.route_id == route_id and r.peer.eql(peer) and r.wss_gen == wss_gen and !r.relay_failed) {
                if (!ep.isClosing() and r.active == .direct and r.carrier != null) {
                    // Validated direct ICE route survives Relay 0x04; permanently fence
                    // its Relay leg so it never touches Relay again or re-attaches later,
                    // and reject any unpublished/queued connections from the lost lease.
                    r.relay_failed = true;
                    r.wss_gen = 0;
                    r.clearPackets();
                    r.resetLivenessLocked();
                    r.releaseControlBudget();
                    closePendingForEphemeralLocked(ep, l, r);
                    ep.mutex.lockUncancelable(io);
                    for (l.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == r and !conn.published) {
                            conn.lost.store(true, .release);
                        }
                    }
                    ep.mutex.unlock(io);
                    for (l.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == r and conn.lost.load(.acquire)) {
                            conn.closeLocked(error.ConnectionLost, false);
                        }
                    }
                    l.cond.broadcast(io);
                    break;
                }
                _ = l.ephemeral_routes.swapRemove(idx);
                if (r.ice_checks != null) {
                    r.ice_epoch +%= 1;
                    detachEphemeralIceLocked(ep, r, .address_changed);
                }
                r.stopProbing();
                r.failed = true;
                r.detached = true;
                r.clearPackets();
                r.releaseControlBudget();
                closePendingForEphemeralLocked(ep, l, r);
                for (l.connections.items) |conn| {
                    if (conn.ephemeral_route == r) conn.closeLocked(error.ConnectionLost, false);
                }
                detached = r;
                l.cond.broadcast(io);
                break;
            }
        }
        l.mutex.unlock(io);
        if (detached) |r| r.release();
        ep.drainIce();
        return;
    }

    const slot = session.findPeerSlot(peer) orelse return;

    if (slot.client_route) |cr| {
        const cl = session.client.?;
        cl.mutex.lockUncancelable(io);
        // Ignore stale/delayed 0x04 notifications from a superseded WSS generation so
        // they can never pollute a newly established lease.
        if (wss_gen == 0 or cr.wss_gen == wss_gen) {
            if (cr.active == .relay) {
                if (session.protocol == .draft2 and session.role == .dialer and cr.ice_agent != null) {
                    cr.ice_epoch +%= 1;
                    detachRouteIceLocked(ep, cr, .address_changed);
                }
                cr.clear();
                for (cl.connections.items) |conn| {
                    if (conn.peer_id.eql(peer)) conn.closeLocked(error.ConnectionLost, false);
                }
                for (cl.pending_dials.items) |d| {
                    if (d.peer_id.eql(peer)) {
                        d.state = .failed;
                        d.err = error.NoRoute;
                    }
                }
                cl.cond.broadcast(io);
            } else if (session.protocol == .draft2 and session.role == .dialer and !ep.isClosing() and cr.active == .direct and cr.carrier != null) {
                // Validated direct ICE on a draft2 ephemeral dialer survives 0x04(target, 0);
                // fence its Relay leg so any subsequent direct failure terminates with
                // `ConnectionLost` instead of falling back onto a missing/replaced listener lease.
                cr.direct_relay_lost = true;
                cr.clear();
                cl.cond.broadcast(io);
            }
        }
        cl.mutex.unlock(io);
        ep.drainIce();
    }
    if (slot.listener_route) |lr| {
        const l = session.listener.?;
        l.mutex.lockUncancelable(io);
        if ((wss_gen == 0 or lr.wss_gen == wss_gen) and lr.active == .relay) {
            lr.last_loss_ns = std.Io.Clock.awake.now(io).nanoseconds;
            lr.clear();
            for (l.connections.items) |conn| {
                if (conn.ephemeral_route == null and conn.peer_id.eql(peer)) conn.closeLocked(error.ConnectionLost, false);
            }
            l.cond.broadcast(io);
        }
        l.mutex.unlock(io);
    }
}

// Only the relay worker owns copies. Never expose a destructor on the
// caller's borrowed RelayConfig.
const SavedRelay = struct {
    config: relay.Config,

    fn init(alloc: std.mem.Allocator, cfg: relay.Config) !SavedRelay {
        var copy = cfg;
        copy.server_name = try alloc.dupeSentinel(u8, cfg.server_name, 0);
        errdefer alloc.free(copy.server_name);
        copy.path = try alloc.dupe(u8, cfg.path);
        errdefer alloc.free(copy.path);
        if (cfg.ca_file) |file| copy.ca_file = try alloc.dupeSentinel(u8, file, 0);
        return .{ .config = copy };
    }

    fn deinit(self: SavedRelay, alloc: std.mem.Allocator) void {
        alloc.free(self.config.server_name);
        alloc.free(self.config.path);
        if (self.config.ca_file) |file| alloc.free(file);
    }
};

test "relay configuration copy unwinds every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(alloc: std.mem.Allocator) !void {
            const saved = try SavedRelay.init(alloc, .{
                .address = .{ .ip4 = .loopback(443) },
                .server_name = "relay.example.org",
                .ca_file = "example.pem",
            });
            defer saved.deinit(alloc);
        }
    }.run, .{});
}

// The first registration borrows its caller's strings only until ready.
// Retries own a budgeted copy and execute serially on the original worker.
fn openFirstRelay(ep: *EndpointState, config: relay.Config, saved: *?SavedRelay) !*relay.Client {
    defer ep.tracker.releaseTimer();
    defer ep.tracker.releaseWorker();
    if (config.reconnect != null) saved.* = try SavedRelay.init(ep.allocator(), config);
    return relay.Client.openCancelable(ep.allocator(), ep.io, config, &ep.cert_bundle, &ep.closing);
}

fn relayPump(ep: *EndpointState, session: *RelaySession, registration: *RelayRegistration) void {
    const io = ep.io;
    var saved: ?SavedRelay = null;
    var client = openFirstRelay(ep, registration.config, &saved) catch |err| {
        ep.client_init_mutex.lockUncancelable(io);
        if (ep.relay_session == session) ep.relay_session = null;
        session.detachAndFree(ep);
        ep.client_init_mutex.unlock(io);
        if (saved) |copy| copy.deinit(ep.allocator());
        ep.tracker.releaseWorker();
        registration.failure = err;
        registration.ready.set(io);
        return;
    };
    defer ep.tracker.releaseWorker();
    defer if (saved) |copy| copy.deinit(ep.allocator());

    var initial = true;
    while (true) {
        ep.client_init_mutex.lockUncancelable(io);
        const wss_gen = session.status.generation +| 1;
        activateRelay(ep, session, initial, wss_gen);
        const epoch = session.network_epoch.load(.acquire);
        session.status = .{ .phase = .online, .generation = wss_gen };
        ep.client_init_mutex.unlock(io);
        if (initial) {
            initial = false;
            registration.ready.set(io);
        }
        const failure: anyerror = blk: {
            runRelayLink(ep, session, client, epoch, wss_gen) catch |err| break :blk err;
            break :blk error.Canceled;
        };
        client.close();
        const retry = saved != null and !ep.isClosing() and recovery.retryable(failure);
        markRelayLost(ep, session, failure, retry);
        if (!retry) return;
        const cfg = saved.?.config;
        client = reconnectRelay(ep, session, cfg) catch |err| {
            ep.client_init_mutex.lockUncancelable(io);
            session.status.phase = .offline;
            session.status.last_error = err;
            ep.client_init_mutex.unlock(io);
            return;
        };
    }
}

fn reconnectRelay(ep: *EndpointState, session: *RelaySession, cfg: relay.Config) !*relay.Client {
    const policy = cfg.reconnect.?;
    const io = ep.io;
    var last_error: anyerror = error.ConnectionLost;
    for (0..policy.max_attempts) |attempt| {
        if (ep.isClosing()) return error.Canceled;
        try ep.tracker.reserveTimer();
        defer ep.tracker.releaseTimer();
        var random: [1]u8 = undefined;
        io.random(&random);
        const delay = policy.delay(@intCast(attempt), random[0]);
        const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, delay) * std.time.ns_per_ms;
        {
            ep.client_init_mutex.lockUncancelable(io);
            defer ep.client_init_mutex.unlock(io);
            session.status.phase = .backoff;
            const epoch = session.network_epoch.load(.acquire);
            while (!ep.isClosing() and epoch == session.network_epoch.load(.acquire)) {
                const now = std.Io.Clock.awake.now(io).nanoseconds;
                if (now >= deadline) break;
                const wake_ns = @min(deadline, now + 100 * std.time.ns_per_ms);
                session.wake.waitTimeout(io, &ep.client_init_mutex, .{
                    .deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = wake_ns } },
                }) catch |err| switch (err) {
                    error.Timeout => {},
                    error.Canceled => return error.Canceled,
                };
            }
            if (ep.isClosing()) return error.Canceled;
            session.status.phase = .connecting;
            session.status.attempts = @intCast(attempt + 1);
        }
        try ep.tracker.reserveWorker();
        defer ep.tracker.releaseWorker();
        return relay.Client.openCancelable(ep.allocator(), io, cfg, &ep.cert_bundle, &ep.closing) catch |err| {
            if (!recovery.retryable(err)) return err;
            last_error = err;
            ep.client_init_mutex.lockUncancelable(io);
            session.status.last_error = err;
            ep.client_init_mutex.unlock(io);
            continue;
        };
    }
    return last_error;
}

fn activateRelay(ep: *EndpointState, session: *RelaySession, initial: bool, wss_gen: u64) void {
    const io = ep.io;
    if (session.listener) |l| {
        l.mutex.lockUncancelable(io);
        l.active_relay_gen = wss_gen;
        for (l.port.routes, session.peers) |route, slot| {
            route.opening = false;
            route.failed = false;
            route.wss_gen = wss_gen;
            if (initial) route.active = slot.initial;
        }
        l.cond.broadcast(io);
        l.mutex.unlock(io);
    }
    if (session.client) |cl| {
        cl.mutex.lockUncancelable(io);
        for (cl.port.routes, session.peers) |route, slot| {
            route.opening = false;
            route.failed = false;
            route.wss_gen = wss_gen;
            if (initial) route.active = slot.initial;
        }
        cl.cond.broadcast(io);
        cl.mutex.unlock(io);
    }
}

fn markRelayLost(ep: *EndpointState, session: *RelaySession, failure: anyerror, retry: bool) void {
    const io = ep.io;
    // Serialize route failure with host selection. Direct routes survive; all ephemeral
    // Relay-only routes from the lost WSS generation are cleared immediately (Ruling 1).
    ep.client_init_mutex.lockUncancelable(io);
    defer ep.client_init_mutex.unlock(io);
    session.status.phase = if (retry) .backoff else .offline;
    session.status.last_error = failure;
    if (session.listener) |l| {
        var detached_eph: [max_ephemeral_routes_cap]*EphemeralRelayRoute = undefined;
        var detached_len: usize = 0;

        l.mutex.lockUncancelable(io);
        l.active_relay_gen = 0;
        var ei: usize = 0;
        while (ei < l.ephemeral_routes.items.len) {
            const r = l.ephemeral_routes.items[ei];
            if (!ep.isClosing() and r.active == .direct and r.carrier != null and !r.revoked and !r.failed and !r.detached) {
                // Validated direct ICE route survives Relay WSS disconnect/restart.
                // Permanently fence its Relay leg (`relay_failed = true`, `wss_gen = 0`)
                // so it never re-attaches to a future WSS generation; close any pending
                // or undelivered/queued connections from the lost generation while keeping
                // already-delivered (`published == true`) direct connections intact.
                r.relay_failed = true;
                r.wss_gen = 0;
                r.clearPackets();
                r.resetLivenessLocked();
                r.releaseControlBudget();
                closePendingForEphemeralLocked(ep, l, r);
                ep.mutex.lockUncancelable(io);
                for (l.connections.items) |conn| {
                    if (!conn.closed and conn.ephemeral_route == r and !conn.published) {
                        conn.lost.store(true, .release);
                    }
                }
                ep.mutex.unlock(io);
                for (l.connections.items) |conn| {
                    if (!conn.closed and conn.ephemeral_route == r and conn.lost.load(.acquire)) {
                        conn.closeLocked(error.ConnectionLost, false);
                    }
                }
                ei += 1;
                continue;
            }
            _ = l.ephemeral_routes.swapRemove(ei);
            if (r.ice_checks != null) {
                r.ice_epoch +%= 1;
                detachEphemeralIceLocked(ep, r, .address_changed);
            }
            r.stopProbing();
            r.failed = true;
            r.detached = true;
            r.clearPackets();
            r.releaseControlBudget();
            closePendingForEphemeralLocked(ep, l, r);
            if (!ep.isClosing()) {
                for (l.connections.items) |conn| {
                    if (conn.ephemeral_route == r) conn.closeLocked(error.ConnectionLost, false);
                }
            }
            if (detached_len < detached_eph.len) {
                detached_eph[detached_len] = r;
                detached_len += 1;
            } else {
                r.release();
            }
        }

        for (session.peers) |slot| {
            if (slot.listener_route) |lr| {
                lr.failed = true;
                lr.wss_gen = 0;
                lr.clear();
                if (!ep.isClosing() and lr.active == .relay) {
                    lr.last_loss_ns = std.Io.Clock.awake.now(io).nanoseconds;
                    for (l.connections.items) |conn| {
                        if (conn.ephemeral_route == null and conn.peer_id.eql(slot.peer)) {
                            conn.closeLocked(error.ConnectionLost, false);
                        }
                    }
                }
            }
        }
        l.cond.broadcast(io);
        l.mutex.unlock(io);

        for (detached_eph[0..detached_len]) |r| r.release();
        ep.drainIce();
    }
    if (session.client) |cl| {
        cl.mutex.lockUncancelable(io);
        for (session.peers) |slot| {
            if (slot.client_route) |cr| {
                cr.failed = true;
                cr.wss_gen = 0;
                cr.clear();
                if (session.protocol == .draft2 and session.role == .dialer and !ep.isClosing() and cr.active == .direct and cr.carrier != null) {
                    // Validated direct ICE route survives Relay WSS outage; fence it from
                    // silently re-attaching to a future draft2 WSS generation on fallback.
                    cr.direct_relay_lost = true;
                } else if (!ep.isClosing() and cr.active == .relay) {
                    if (session.protocol == .draft2 and session.role == .dialer and cr.ice_agent != null) {
                        cr.ice_epoch +%= 1;
                        detachRouteIceLocked(ep, cr, .address_changed);
                    }
                    for (cl.connections.items) |conn| {
                        if (conn.peer_id.eql(slot.peer)) conn.closeLocked(error.ConnectionLost, false);
                    }
                    for (cl.pending_dials.items) |d| {
                        if (d.peer_id.eql(slot.peer)) {
                            d.state = .failed;
                            d.err = error.ConnectionLost;
                        }
                    }
                }
            }
        }
        cl.cond.broadcast(io);
        cl.mutex.unlock(io);
        ep.drainIce();
    }
}

fn runRelayLink(ep: *EndpointState, session: *RelaySession, client: *relay.Client, initial_epoch: u64, wss_gen: u64) !void {
    const io = ep.io;
    client.setWakeSignal(&session.wake_sig);
    defer client.setWakeSignal(null);

    var epoch = initial_epoch;
    var ping_deadline: i96 = 0;
    defer if (ping_deadline != 0) ep.tracker.releaseTimer();
    var rr_cursor: usize = 0;
    const peer_count = session.peers.len;

    while (!ep.isClosing()) {
        const latest = session.network_epoch.load(.acquire);
        if (ping_deadline != 0) {
            if (client.ping_token == null) {
                ping_deadline = 0;
                ep.tracker.releaseTimer();
            } else if (std.Io.Clock.awake.now(io).nanoseconds >= ping_deadline) return error.DeadlineExceeded;
        }
        var ping_sent = false;
        if (latest != epoch and ping_deadline == 0) {
            // Coalesce interface changes. A reachable link need not be torn down.
            if (ep.tracker.reserveTimer()) |_| {
                epoch = latest;
                ping_deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, client.io_timeout_ms) * std.time.ns_per_ms;
                try client.ping();
                ping_sent = true;
            } else |_| {}
        }
        // Fair round-robin outbound drain across all static peers & directions (up to 8 packets/tick).
        // All WebSocket I/O runs outside engine locks.
        const max_slots = peer_count * 2;
        var sent_this_tick: usize = 0;
        var empty_streak: usize = 0;
        while (sent_this_tick < 8 and empty_streak < max_slots) {
            const idx = rr_cursor;
            rr_cursor = (rr_cursor + 1) % max_slots;
            const slot = &session.peers[idx / 2];
            const is_client_dir = (idx % 2) == 1;

            var maybe_pkt: ?path.Packet = null;
            if (is_client_dir) {
                if (slot.client_route) |cr| {
                    const cl = session.client.?;
                    cl.mutex.lockUncancelable(io);
                    maybe_pkt = cr.popControl() orelse cr.pop();
                    cl.mutex.unlock(io);
                }
            } else {
                if (slot.listener_route) |lr| {
                    const l = session.listener.?;
                    l.mutex.lockUncancelable(io);
                    maybe_pkt = lr.popControl() orelse lr.pop();
                    l.mutex.unlock(io);
                }
            }

            const pkt = maybe_pkt orelse {
                empty_streak += 1;
                continue;
            };
            empty_streak = 0;
            if (std.Io.Clock.awake.now(io).nanoseconds >= pkt.expires) continue;
            try client.sendToRoute(slot.peer, 0, pkt.bytes[0..pkt.len]);
            sent_this_tick += 1;
        }

        // Fair round-robin outbound drain across dynamic draft2 ephemeral routes (up to 8 packets/tick).
        // Dedicated control packets drain ahead of data packets and backfill `.sent` ONLY after
        // `client.sendToRoute` actually completes outside `l.mutex`.
        var eph_sent: usize = 0;
        if (session.protocol == .draft2 and session.role == .listener) {
            if (session.listener) |l| {
                while (eph_sent < 8) {
                    const Popped = struct {
                        peer: PeerId,
                        route_id: u64,
                        is_liveness: bool,
                        liveness_tx: probe.Tx,
                        liveness_timeout_ns: i96,
                        pkt: path.Packet,
                    };
                    const maybe_popped: ?Popped = blk: {
                        l.mutex.lockUncancelable(io);
                        defer l.mutex.unlock(io);
                        const n = l.ephemeral_routes.items.len;
                        if (n == 0) break :blk null;
                        const timeout_ns: i96 = @as(i96, l.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms;
                        var scanned: usize = 0;
                        while (scanned < n) : (scanned += 1) {
                            const r = l.ephemeral_routes.items[l.eph_rr_cursor % n];
                            l.eph_rr_cursor = (l.eph_rr_cursor + 1) % n;
                            if (r.wss_gen != wss_gen or r.relay_failed or r.revoked or r.failed or r.detached) continue;
                            if (r.popControlPacket()) |cp| {
                                break :blk .{
                                    .peer = r.peer,
                                    .route_id = r.route_id,
                                    .is_liveness = true,
                                    .liveness_tx = r.liveness_tx,
                                    .liveness_timeout_ns = timeout_ns,
                                    .pkt = cp,
                                };
                            }
                            if (r.popPacket()) |p| {
                                break :blk .{
                                    .peer = r.peer,
                                    .route_id = r.route_id,
                                    .is_liveness = false,
                                    .liveness_tx = @splat(0),
                                    .liveness_timeout_ns = 0,
                                    .pkt = p,
                                };
                            }
                        }
                        break :blk null;
                    };
                    const item = maybe_popped orelse break;
                    const now_send = std.Io.Clock.awake.now(io).nanoseconds;
                    if (now_send >= item.pkt.expires) {
                        if (item.is_liveness) {
                            l.mutex.lockUncancelable(io);
                            if (l.active_relay_gen == wss_gen) {
                                if (findExistingEphemeralRouteLocked(l, item.peer, item.route_id, wss_gen)) |r| {
                                    r.cancelQueuedLivenessLocked(item.liveness_tx);
                                }
                            }
                            l.mutex.unlock(io);
                        }
                        continue;
                    }
                    try client.sendToRoute(item.peer, item.route_id, item.pkt.bytes[0..item.pkt.len]);
                    if (item.is_liveness) {
                        const sent_ns = std.Io.Clock.awake.now(io).nanoseconds;
                        l.mutex.lockUncancelable(io);
                        if (l.active_relay_gen == wss_gen) {
                            if (findExistingEphemeralRouteLocked(l, item.peer, item.route_id, wss_gen)) |r| {
                                r.confirmLivenessSentLocked(item.liveness_tx, sent_ns, item.liveness_timeout_ns);
                            }
                        }
                        l.mutex.unlock(io);
                        // Wake listener so it schedules the newly armed liveness retry/deadline timer.
                        l.reactor_wake.signal();
                    }
                    eph_sent += 1;
                }
            }
        }

        // Compute exact nearest wait deadline for the relay TCP poll (null = infinite kernel sleep!).
        const poll_wait_ms: ?u32 = blk_w: {
            if (sent_this_tick >= 8 or eph_sent >= 8) break :blk_w 0;
            if (ping_deadline != 0) {
                const now_w = std.Io.Clock.awake.now(io).nanoseconds;
                if (now_w >= ping_deadline) break :blk_w 0;
                const rem = @divTrunc((ping_deadline - now_w) + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
                break :blk_w @intCast(@min(rem, std.math.maxInt(u32)));
            }
            break :blk_w null;
        };
        ep.relay_sched.recordWait(poll_wait_ms);
        const outcome = try client.pollWait(poll_wait_ms);
        _ = ep.relay_sched.turns.fetchAdd(1, .monotonic);
        if (ep.isClosing()) {
            _ = ep.relay_sched.cancel_wakes.fetchAdd(1, .monotonic);
            break;
        }
        const event: relay.Event = switch (outcome) {
            .event => |ev| blk_ev: {
                _ = ep.relay_sched.udp_rx_wakes.fetchAdd(1, .monotonic);
                break :blk_ev ev;
            },
            .pong => {
                _ = ep.relay_sched.pong_wakes.fetchAdd(1, .monotonic);
                continue;
            },
            .control_wake => {
                _ = ep.relay_sched.control_wakes.fetchAdd(1, .monotonic);
                continue;
            },
            .timeout => {
                if (sent_this_tick > 0 or eph_sent > 0 or ping_sent) {
                    _ = ep.relay_sched.timeout_work_wakes.fetchAdd(1, .monotonic);
                } else {
                    _ = ep.relay_sched.timeout_empty_wakes.fetchAdd(1, .monotonic);
                    _ = ep.relay_sched.empty_turns.fetchAdd(1, .monotonic);
                }
                continue;
            },
        };

        switch (event) {
            .packet => |pkt| {
                if (pkt.data.len > 2048) continue;
                const slot = session.findPeerSlot(pkt.peer) orelse continue;

                // Dynamic draft2 ephemeral dialer route (`src_route_id != 0`):
                // isolated per-instance ListenerEngine receive context; never allowed on dialer sessions.
                if (pkt.route_id != 0) {
                    if (session.protocol != .draft2 or session.role != .listener) continue;
                    const lr = slot.listener_route orelse continue;
                    const l = session.listener orelse continue;
                    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
                    var wake_listener = false;
                    l.mutex.lockUncancelable(io);
                    if (!ep.isClosing() and l.active_relay_gen == wss_gen and !lr.revoked and !lr.opening and !lr.failed) {
                        if (probe.isProbe(pkt.data)) {
                            if (findExistingEphemeralRouteLocked(l, pkt.peer, pkt.route_id, wss_gen)) |r| {
                                handleEphemeralProbeLocked(l, r, pkt.data, now_ns);
                                wake_listener = true;
                            }
                        } else if (findOrCreateEphemeralRouteLocked(ep, l, pkt.peer, pkt.route_id, wss_gen, lr.logical, now_ns)) |r| {
                            if (r.receiveRelay()) {
                                if (r.liveness_state == .idle) r.last_activity_ns = now_ns;
                                _ = r.dgram_pair.injectDatagram(pkt.data, r.logical) catch {};
                                l.cond.broadcast(io);
                                wake_listener = true;
                            }
                        } else |_| {}
                    }
                    l.mutex.unlock(io);
                    if (wake_listener) l.reactor_wake.signal();
                    continue;
                }

                // Single-role legacy binding: inject directly into the sole bound engine.
                if (slot.client_route == null) {
                    if (slot.listener_route) |lr| {
                        const l = session.listener.?;
                        var wake_l = false;
                        l.mutex.lockUncancelable(io);
                        if (lr.receiveRelay() and !ep.isClosing()) {
                            _ = l.dgram_pair.injectDatagram(pkt.data, lr.logical) catch {};
                            wake_l = true;
                        }
                        l.mutex.unlock(io);
                        if (wake_l) l.reactor_wake.signal();
                    }
                    continue;
                }
                if (slot.listener_route == null) {
                    const cr = slot.client_route.?;
                    const cl = session.client.?;
                    var wake_c = false;
                    cl.mutex.lockUncancelable(io);
                    if (cr.receiveRelay() and !ep.isClosing()) {
                        if (session.protocol == .draft2 and probe.isProbe(pkt.data)) {
                            handleClientRelayProbeLocked(cl, cr, slot.peer, pkt.data, io);
                        } else {
                            _ = cl.dgram_pair.injectDatagram(pkt.data, cr.logical) catch {};
                            wake_c = true;
                        }
                    }
                    cl.mutex.unlock(io);
                    if (wake_c) cl.reactor_wake.signal();
                    continue;
                }

                // Dual-role multi-peer demux: handle draft2 authenticated liveness probes first,
                // then route QUIC packets via active outbound client CIDs (zero wire fields,
                // zero blind packet duplication).
                if (session.protocol == .draft2 and probe.isProbe(pkt.data)) {
                    const cr = slot.client_route.?;
                    const cl = session.client.?;
                    cl.mutex.lockUncancelable(io);
                    if (cr.receiveRelay() and !ep.isClosing()) {
                        handleClientRelayProbeLocked(cl, cr, slot.peer, pkt.data, io);
                    }
                    cl.mutex.unlock(io);
                    continue;
                }
                const hdr = path.parseQuicHeader(pkt.data) orelse continue;
                const cr = slot.client_route.?;
                const cl = session.client.?;
                var handled_by_client = false;
                var wake_c = false;
                {
                    cl.mutex.lockUncancelable(io);
                    if (matchesActiveClientCidLocked(cl, slot.peer, hdr)) {
                        handled_by_client = true;
                        if (cr.receiveRelay() and !ep.isClosing()) {
                            _ = cl.dgram_pair.injectDatagram(pkt.data, cr.logical) catch {};
                            wake_c = true;
                        }
                    }
                    cl.mutex.unlock(io);
                }
                if (wake_c) cl.reactor_wake.signal();
                if (!handled_by_client) {
                    const lr = slot.listener_route.?;
                    const l = session.listener.?;
                    var wake_l = false;
                    l.mutex.lockUncancelable(io);
                    if (lr.receiveRelay() and !ep.isClosing()) {
                        _ = l.dgram_pair.injectDatagram(pkt.data, lr.logical) catch {};
                        wake_l = true;
                    }
                    l.mutex.unlock(io);
                    if (wake_l) l.reactor_wake.signal();
                }
            },
            .unavailable => |peer| {
                // Only affect the unreachable peer's stable route; keep WSS session alive for all other peers!
                handlePeerUnavailable(ep, session, peer, 0, wss_gen);
                ep.signalAllEngines();
            },
            .unavailable_route => |u| {
                // Only affect the specific unreachable ephemeral dialer route; sibling instances stay alive!
                handlePeerUnavailable(ep, session, u.peer, u.route_id, wss_gen);
                ep.signalAllEngines();
            },
        }
    }
}

// Derive independent directional STUN credentials from a completed inner TLS
// handshake. A new QUIC connection cannot inherit a previous one's checks.
const ProbeKeys = struct {
    send: probe.Key,
    receive: probe.Key,
};

fn keysFor(conn: *ConnectionState) ?*const ProbeKeys {
    if (conn.closed) return null;
    if (conn.probe_keys == null) {
        const ssl = conn.ssl orelse return null;
        const label = "EXPORTER-octoii-net-direct-check-v1";
        var material: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &material);
        if (c.SSL_export_keying_material(ssl, &material, material.len, label, label.len, null, 0, 1) != 1) {
            openssl.drainOpenSslErrors();
            return null;
        }
        const client = conn.owner == .client;
        conn.probe_keys = .{
            .send = if (client) material[0..32].* else material[32..64].*,
            .receive = if (client) material[32..64].* else material[0..32].*,
        };
    }
    return &conn.probe_keys.?;
}

// Only an admitted connection may authenticate a check. Neither the UDP
// source nor a relay's sender assertion authorizes a route change.
fn receiveUdp(ep: *EndpointState, engine: anytype, msg: std.Io.net.IncomingMessage) void {
    const port = &engine.port;
    // A carrier's logical tuple must not admit packets from the UDP socket.
    const source = port.findDirect(msg.from);
    if (source) |route| {
        if (route.ice_checks != null or route.carrier != null) return;
    }
    receiveDirect(ep, engine, msg, source);
}

fn receiveDirect(ep: *EndpointState, engine: anytype, msg: std.Io.net.IncomingMessage, source: ?*path.Route) void {
    const port = &engine.port;
    if (!probe.isProbe(msg.data)) return port.inject(&engine.dgram_pair, msg, source);
    const route = source orelse return;
    if (route.revoked or route.opening) return;
    const state = if (route.auto) |*a| a else return;
    const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
    for (engine.connections.items) |conn| {
        if (conn.closed or conn.ephemeral_route != null or !conn.peer_id.eql(route.peer)) continue;
        const keys = keysFor(conn) orelse continue;
        const message = probe.verify(msg.data, keys.receive) orelse continue;
        switch (message.kind) {
            .request => {
                if (now < state.respond_at) return;
                state.respond_at = now + 50 * std.time.ns_per_ms;
                // A valid request permits receiving inner QUIC on this tuple
                // while our own challenges still travel with asymmetric loss.
                // Only our own fresh replies can change the transmit route.
                state.peer_check_until = now + @as(i96, state.config.interval_ms) * 3 * std.time.ns_per_ms;
                var buf: [probe.size]u8 = undefined;
                probe.success(&buf, message.tx, keys.send, msg.from);
                route.sendDirect(&port.socket, ep.io, &buf);
            },
            .success => {
                if (state.reply(now, message.tx, route.tracker) and route.active == .relay)
                    route.choose(.direct, .direct_validated);
            },
        }
        return;
    }
}

fn routeIceAgent(route: *const path.Route) ?*ice.Agent {
    if (!ice.enabled) return null;
    const raw = route.ice_agent orelse return null;
    return @ptrCast(@alignCast(raw));
}

fn detachRouteIceLocked(ep: *EndpointState, route: *path.Route, reason: adaptive.Reason) void {
    if (!ice.enabled) return;
    const agent = routeIceAgent(route) orelse return;
    agent.invalidate();
    route.ice_agent = null;
    route.carrier = null;
    route.stopProbing();
    route.choose(.relay, reason);
    const retired = &ep.ice_retired;
    agent.next = retired.load(.acquire);
    while (retired.cmpxchgWeak(agent.next, agent, .acq_rel, .acquire)) |prev| agent.next = prev;
}

fn ephemeralIceAgent(r: *const EphemeralRelayRoute) ?*ice.Agent {
    if (!ice.enabled) return null;
    const raw = r.ice_agent orelse return null;
    return @ptrCast(@alignCast(raw));
}

fn detachEphemeralIceLocked(ep: *EndpointState, r: *EphemeralRelayRoute, reason: adaptive.Reason) void {
    if (!ice.enabled) return;
    const agent = ephemeralIceAgent(r) orelse return;
    agent.invalidate();
    r.ice_agent = null;
    r.carrier = null;
    r.stopProbing();
    r.choose(.relay, reason);
    r.last_activity_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    const retired = &ep.ice_retired;
    agent.next = retired.load(.acquire);
    while (retired.cmpxchgWeak(agent.next, agent, .acq_rel, .acquire)) |prev| agent.next = prev;
}

fn receiveEphemeralDirectLocked(ep: *EndpointState, l: *ListenerEngine, r: *EphemeralRelayRoute, data: []const u8, now_ns: i96) void {
    if (!probe.isProbe(data)) {
        if (r.receiveDirect(now_ns)) {
            r.last_activity_ns = now_ns;
            _ = r.dgram_pair.injectDatagram(data, r.logical) catch {};
        }
        return;
    }
    if (r.revoked or r.failed or r.detached) return;
    const state = if (r.auto) |*a| a else return;
    for (l.connections.items) |conn| {
        if (conn.closed or conn.ephemeral_route != r) continue;
        const keys = keysFor(conn) orelse continue;
        const message = probe.verify(data, keys.receive) orelse continue;
        switch (message.kind) {
            .request => {
                if (now_ns < state.respond_at) return;
                state.respond_at = now_ns + 50 * std.time.ns_per_ms;
                state.peer_check_until = now_ns + @as(i96, state.config.interval_ms) * 3 * std.time.ns_per_ms;
                var buf: [probe.size]u8 = undefined;
                probe.success(&buf, message.tx, keys.send, r.logical);
                if (r.carrier) |car| car.send(car.context, &buf);
            },
            .success => {
                if (state.reply(now_ns, message.tx, &ep.tracker) and r.active == .relay) {
                    r.resetLivenessLocked();
                    r.choose(.direct, .direct_validated);
                }
            },
        }
        return;
    }
}

fn tickEphemeralIceLocked(ep: *EndpointState, l: *ListenerEngine, now_ns: i96) void {
    if (l.ephemeral_routes.items.len == 0 or ep.isClosing()) return;
    for (l.ephemeral_routes.items) |r| {
        if (r.revoked or r.failed or r.detached) continue;
        if (ice.enabled and r.ice_checks != null and r.carrier != null) {
            if (ephemeralIceAgent(r)) |agent| {
                if (!agent.isPolicyValid()) {
                    r.ice_epoch +%= 1;
                    detachEphemeralIceLocked(ep, r, .address_changed);
                    if (r.relay_failed) {
                        r.failed = true;
                        for (l.connections.items) |conn| {
                            if (!conn.closed and conn.ephemeral_route == r) conn.closeLocked(error.ConnectionLost, false);
                        }
                        continue;
                    }
                }
            }
        }
        if (r.carrier) |carrier| {
            var buffer: [2048]u8 = undefined;
            for (0..32) |_| {
                const len = carrier.receive(carrier.context, &buffer) orelse break;
                if (len == 0 or len > buffer.len) continue;
                receiveEphemeralDirectLocked(ep, l, r, buffer[0..len], now_ns);
            }
        }
        const state = if (r.auto) |*a| a else continue;
        if (state.challenge == null and now_ns < state.next) continue;
        const action = state.tick(now_ns, r.active == .direct, &ep.tracker);
        switch (action) {
            .wait => continue,
            .fallback => {
                r.choose(.relay, .direct_timeout);
                r.last_activity_ns = now_ns;
                if (r.relay_failed) {
                    r.failed = true;
                    for (l.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == r) conn.closeLocked(error.ConnectionLost, false);
                    }
                }
            },
            .send => {
                const conns = l.connections.items;
                var sent = false;
                if (conns.len > 0) {
                    const start_idx = r.probe_cursor % conns.len;
                    for (0..conns.len) |offset| {
                        const idx = (start_idx + offset) % conns.len;
                        const conn = conns[idx];
                        if (conn.closed or conn.ephemeral_route != r) continue;
                        const keys = keysFor(conn) orelse continue;
                        var tx: probe.Tx = undefined;
                        ep.io.random(&tx);
                        if (!state.start(now_ns, tx, &ep.tracker)) break;
                        var packet: [probe.size]u8 = undefined;
                        probe.request(&packet, tx, keys.send);
                        if (r.carrier) |car| car.send(car.context, &packet);
                        r.probe_cursor = idx + 1;
                        sent = true;
                        break;
                    }
                }
                if (!sent) {
                    state.next = now_ns + 100 * std.time.ns_per_ms;
                }
            },
        }
    }
}

fn tickPaths(ep: *EndpointState, engine: anytype) void {
    const port = &engine.port;
    if (port.routes.len == 0 or ep.isClosing()) return;
    const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
    for (port.routes) |route| {
        if (route.revoked or route.opening) continue;
        if (ice.enabled and route.ice_checks != null and route.carrier != null) {
            if (routeIceAgent(route)) |agent| {
                if (!agent.isPolicyValid()) {
                    route.ice_epoch +%= 1;
                    detachRouteIceLocked(ep, route, .address_changed);
                    if (route.failed or route.direct_relay_lost) {
                        route.direct_relay_lost = false;
                        for (engine.connections.items) |conn| {
                            if (!conn.closed and conn.ephemeral_route == null and conn.peer_id.eql(route.peer)) conn.closeLocked(error.ConnectionLost, false);
                        }
                    }
                }
            }
        }
        if (route.carrier) |carrier| {
            var buffer: [2048]u8 = undefined;
            for (0..32) |_| {
                const len = carrier.receive(carrier.context, &buffer) orelse break;
                if (len == 0 or len > buffer.len) continue;
                var msg: std.Io.net.IncomingMessage = .init;
                msg.from = route.direct();
                msg.data = buffer[0..len];
                receiveDirect(ep, engine, msg, route);
            }
        }
        const state = if (route.auto) |*a| a else continue;
        if (state.challenge == null and now < state.next) continue;
        const action = state.tick(now, route.active == .direct, route.tracker);
        switch (action) {
            .wait => continue,
            .fallback => {
                route.choose(.relay, .direct_timeout);
                if (route.failed or route.direct_relay_lost) {
                    route.direct_relay_lost = false;
                    if (route.ice_checks != null) {
                        route.ice_epoch +%= 1;
                        detachRouteIceLocked(ep, route, .direct_timeout);
                    }
                    for (engine.connections.items) |conn| {
                        if (!conn.closed and conn.ephemeral_route == null and conn.peer_id.eql(route.peer)) conn.closeLocked(error.ConnectionLost, false);
                    }
                }
            },
            .send => {
                const conns = engine.connections.items;
                var sent = false;
                if (conns.len > 0) {
                    const start_idx = route.probe_cursor % conns.len;
                    for (0..conns.len) |offset| {
                        const idx = (start_idx + offset) % conns.len;
                        const conn = conns[idx];
                        if (conn.closed or conn.ephemeral_route != null or !conn.peer_id.eql(route.peer)) continue;
                        const keys = keysFor(conn) orelse continue;
                        var tx: probe.Tx = undefined;
                        ep.io.random(&tx);
                        if (!state.start(now, tx, route.tracker)) break;
                        var packet: [probe.size]u8 = undefined;
                        probe.request(&packet, tx, keys.send);
                        route.sendDirect(&port.socket, ep.io, &packet);
                        route.probe_cursor = idx + 1;
                        sent = true;
                        break;
                    }
                }
                if (!sent) {
                    // Idle bindings generate no network traffic.
                    state.next = now + 100 * std.time.ns_per_ms;
                }
            },
        }
    }
}

fn mergeDeadline(a: ?i96, b: ?i96) ?i96 {
    if (a == null) return b;
    if (b == null) return a;
    return @min(a.?, b.?);
}

/// Query OpenSSL's exact next QUIC timer event without artificial 20ms caps.
/// Returns `null` when OpenSSL reports `is_infinite != 0` (true infinite OS sleep).
fn sslNextDeadlineNs(domain: *c.SSL, now_ns: i96, sched: *AtomicEngineWakeStats) ?i96 {
    var tv: c.struct_timeval = undefined;
    var infinite: c_int = 0;
    if (c.SSL_get_event_timeout(domain, &tv, &infinite) != 1) {
        return now_ns + 5 * std.time.ns_per_ms;
    }
    if (infinite != 0) {
        _ = sched.ssl_timeout_infinite.fetchAdd(1, .monotonic);
        return null;
    }
    if (tv.tv_sec > 0 or tv.tv_usec > 20_000) {
        _ = sched.ssl_timeout_gt20ms.fetchAdd(1, .monotonic);
    }
    const sec_ns: i128 = @as(i128, @max(tv.tv_sec, 0)) * std.time.ns_per_s;
    const usec_ns: i128 = @as(i128, @max(tv.tv_usec, 0)) * std.time.ns_per_us;
    const span_ns: i96 = @intCast(@min(sec_ns + usec_ns, std.math.maxInt(i64)));
    return now_ns +| span_ns;
}

fn nextAutoDeadlineNs(state: *const adaptive.State) i96 {
    if (state.challenge) |ch| return ch.expires;
    return state.next;
}

fn nextPortDeadlineNs(port: *const Port, now_ns: i96) ?i96 {
    var next_dl: ?i96 = null;
    for (port.routes) |route| {
        if (route.revoked or route.opening) continue;
        if (route.auto) |*a| {
            next_dl = mergeDeadline(next_dl, nextAutoDeadlineNs(a));
        }
        // ICE agents wake the Reactor directly via `rx_wake`/`state_wake` callbacks;
        // keep a coarse safety poll only if a custom non-wake carrier is active.
        if (route.carrier != null and route.ice_agent == null) {
            next_dl = mergeDeadline(next_dl, now_ns + 10 * std.time.ns_per_ms);
        }
    }
    return next_dl;
}

fn nextEphemeralRouteDeadlineNs(
    ep: *EndpointState,
    l: *const ListenerEngine,
    r: *const EphemeralRelayRoute,
    now_ns: i96,
) ?i96 {
    var next_dl: ?i96 = null;
    if (r.isAliveForGen(l.active_relay_gen)) {
        if (r.listener_ssl) |rssl| {
            next_dl = mergeDeadline(next_dl, sslNextDeadlineNs(rssl, now_ns, &ep.reactor_sched));
        }
    }
    if (!r.revoked and !r.failed and !r.detached) {
        if (r.auto) |*a| {
            next_dl = mergeDeadline(next_dl, nextAutoDeadlineNs(a));
        }
        if (r.carrier != null and r.ice_agent == null) {
            next_dl = mergeDeadline(next_dl, now_ns + 5 * std.time.ns_per_ms);
        }
        const quiet_ns: i96 = @as(i96, l.ephemeral_liveness_quiet_ms) * std.time.ns_per_ms;
        const idle_ttl_ns: i96 = @as(i96, l.ephemeral_idle_ttl_ms) * std.time.ns_per_ms;
        if (r.active_refs > 0 and r.ever_connected and !r.relay_failed and r.active == .relay) {
            switch (r.liveness_state) {
                .idle => {
                    const quiet_at = r.last_activity_ns +| quiet_ns;
                    const probe_at = @max(quiet_at, r.liveness_next_ns);
                    next_dl = mergeDeadline(next_dl, probe_at);
                },
                .queued => {
                    if (r.liveness_pending_pkt) |cp| {
                        next_dl = mergeDeadline(next_dl, cp.expires);
                    }
                },
                .sent => {
                    next_dl = mergeDeadline(next_dl, r.liveness_deadline_ns);
                },
            }
        } else if (r.active_refs == 0) {
            if (!r.ever_connected) {
                const hs_ttl = @as(i96, ep.limits.dial_timeout_ms) * std.time.ns_per_ms;
                next_dl = mergeDeadline(next_dl, r.created_ns +| hs_ttl);
            } else {
                next_dl = mergeDeadline(next_dl, r.last_activity_ns +| idle_ttl_ns);
            }
        }
    }
    return next_dl;
}

const ReadyInbound = struct {
    started_at_ns: i96,
    started_rev_seq: u64,
    ssl: *c.SSL,
    peer_id: PeerId,
    slot: *InboundAdmissionSlot,
    ephemeral_route: ?*EphemeralRelayRoute,
    alpn_buf: [255]u8,
    alpn_len: u8,
};

const StepResult = struct {
    did_work: bool = false,
    udp_packets: usize = 0,
    next_deadline_ns: ?i96 = null,
};

/// Reject an authenticated inbound handshake immediately without ever falling back to
/// inline `AdmissionFn` or `ConnectionHandlerFn` execution inside the Reactor (RFC-0006 §4.1).
fn rejectUnspawnedInbound(ep: *EndpointState, l: *ListenerEngine, item: ReadyInbound) void {
    ep.mutex.lockUncancelable(ep.io);
    ep.releaseInboundSlotLocked(item.slot);
    ep.mutex.unlock(ep.io);

    l.mutex.lockUncancelable(ep.io);
    closeAndFreeQuicSsl(item.ssl, .{ .listener = l }, ep.io);
    if (item.ephemeral_route) |r| {
        if (r.active_refs > 0) r.active_refs -= 1;
    }
    l.mutex.unlock(ep.io);

    ep.tracker.releaseHandshake(null);
    if (item.ephemeral_route) |r| r.release();
}

fn stepClientLocked(
    ep: *EndpointState,
    eng: *ClientEngine,
    sock_readable: bool,
    control_ready: bool,
    now_ns: i96,
    rx_buf: []u8,
) StepResult {
    var res: StepResult = .{};
    eng.mutex.lockUncancelable(ep.io);
    defer eng.mutex.unlock(ep.io);

    if (ep.isClosing()) return res;
    const domain_ssl = eng.domain_ssl orelse return res;

    if (sock_readable) {
        // Bounded non-blocking burst drain (32 packets/turn fairness cap, zero timeout spin).
        var burst: usize = 0;
        while (burst < 32) : (burst += 1) {
            const msg = wake.tryRecvUdpNonBlock(eng.port.socket.handle, rx_buf) orelse break;
            res.did_work = true;
            res.udp_packets += 1;
            receiveUdp(ep, eng, msg);
        }
        // If we hit the fairness cap, schedule an immediate continuation without sleeping.
        if (burst == 32) res.next_deadline_ns = now_ns;
    }

    if (c.BIO_ctrl_pending(eng.dgram_pair.app_bio) > 0) res.did_work = true;
    _ = c.SSL_handle_events(domain_ssl);
    if (c.BIO_ctrl_pending(eng.dgram_pair.app_bio) > 0) res.did_work = true;

    // Advance pending outbound handshakes in round-robin order.
    const dial_len = eng.pending_dials.items.len;
    if (dial_len > 0) {
        const start = eng.rr_cursor % dial_len;
        var offset: usize = 0;
        while (offset < dial_len) : (offset += 1) {
            const d = eng.pending_dials.items[(start + offset) % dial_len];
            if (d.state != .handshaking) continue;
            const s = d.ssl orelse continue;
            const rc = c.SSL_connect(s);
            if (rc == 1) {
                d.state = .connected;
                res.did_work = true;
            } else {
                const ec = c.SSL_get_error(s, rc);
                if (ec != c.SSL_ERROR_WANT_READ and ec != c.SSL_ERROR_WANT_WRITE) {
                    d.state = .failed;
                    d.err = classifySharedClientHandshakeFailure(s);
                    res.did_work = true;
                }
            }
        }
    }

    // Advance active outbound connections in round-robin order for fairness.
    const conn_len = eng.connections.items.len;
    if (conn_len > 0) {
        const start = eng.rr_cursor % conn_len;
        var offset: usize = 0;
        while (offset < conn_len) : (offset += 1) {
            const conn = eng.connections.items[(start + offset) % conn_len];
            if (conn.closed) continue;
            if (conn.ssl != null) {
                const before_in = conn.incoming_streams.items.len;
                conn.checkRemoteCloseLocked();
                if (conn.closed) {
                    res.did_work = true;
                } else {
                    conn.pollIncomingStreamsLocked();
                    if (conn.incoming_streams.items.len != before_in) res.did_work = true;
                    for (conn.streams.items) |st| {
                        const before_q = st.tracked_queued_bytes;
                        conn.syncStreamWriteUsageLocked(st);
                        if (st.tracked_queued_bytes != before_q) res.did_work = true;
                    }
                }
            }
        }
    }

    eng.rr_cursor +%= 1;
    tickPaths(ep, eng);
    if (c.BIO_ctrl_pending(eng.dgram_pair.app_bio) > 0) res.did_work = true;
    const flushed = (TransportOwner{ .client = eng }).flushOutgoingLocked(ep.io);
    if (flushed > 0) res.did_work = true;

    const ssl_dl = sslNextDeadlineNs(domain_ssl, now_ns, &ep.client_sched);
    res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, ssl_dl);
    res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, nextPortDeadlineNs(&eng.port, now_ns));

    if (res.did_work or control_ready) {
        eng.cond.broadcast(ep.io);
    }
    return res;
}

fn stepListenerLocked(
    ep: *EndpointState,
    l: *ListenerEngine,
    sock_readable: bool,
    control_ready: bool,
    now_ns: i96,
    rx_buf: []u8,
    newly_ready: *[16]ReadyInbound,
    newly_ready_count: *usize,
) StepResult {
    var res: StepResult = .{};
    l.mutex.lockUncancelable(ep.io);
    defer l.mutex.unlock(ep.io);

    if (ep.isClosing()) return res;
    const lssl = l.listener_ssl orelse return res;

    if (sock_readable) {
        // Bounded non-blocking burst drain (32 packets/turn fairness cap, zero timeout spin).
        var burst: usize = 0;
        while (burst < 32) : (burst += 1) {
            const msg = wake.tryRecvUdpNonBlock(l.port.socket.handle, rx_buf) orelse break;
            res.did_work = true;
            res.udp_packets += 1;
            receiveUdp(ep, l, msg);
        }
        if (burst == 32) res.next_deadline_ns = now_ns;
    }

    if (c.BIO_ctrl_pending(l.dgram_pair.app_bio) > 0) res.did_work = true;
    _ = c.SSL_handle_events(lssl);
    if (c.BIO_ctrl_pending(l.dgram_pair.app_bio) > 0) res.did_work = true;

    // Accept any new inbound QUIC connections from the main listener.
    while (c.SSL_accept_connection(lssl, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |accepted| {
        res.did_work = true;
        _ = c.SSL_set_blocking_mode(accepted, 0);
        _ = c.SSL_set_default_stream_mode(accepted, c.SSL_DEFAULT_STREAM_MODE_NONE);

        ep.tracker.reserveHandshake(ep.backing_allocator, null) catch {
            closeAndFreeQuicSsl(accepted, .{ .listener = l }, ep.io);
            continue;
        };
        l.pending.append(ep.allocator(), .{
            .ssl = accepted,
            .started_at_ns = now_ns,
            .started_rev_seq = ep.revocation_seq.load(.acquire),
            .ephemeral_route = null,
        }) catch {
            ep.tracker.releaseHandshake(null);
            closeAndFreeQuicSsl(accepted, .{ .listener = l }, ep.io);
            continue;
        };
    }
    openssl.drainOpenSslErrors();

    // Drive each isolated `draft2` ephemeral route listener and bind accepted
    // QUIC handshakes directly to their owning `EphemeralRelayRoute`.
    for (l.ephemeral_routes.items) |r| {
        if (!r.isAliveForGen(l.active_relay_gen)) continue;
        const rssl = r.listener_ssl orelse continue;
        if (c.BIO_ctrl_pending(r.dgram_pair.app_bio) > 0) res.did_work = true;
        _ = c.SSL_handle_events(rssl);
        if (c.BIO_ctrl_pending(r.dgram_pair.app_bio) > 0) res.did_work = true;
        if (r.relay_failed or l.active_relay_gen == 0 or r.wss_gen != l.active_relay_gen) continue;
        while (c.SSL_accept_connection(rssl, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |accepted| {
            res.did_work = true;
            _ = c.SSL_set_blocking_mode(accepted, 0);
            _ = c.SSL_set_default_stream_mode(accepted, c.SSL_DEFAULT_STREAM_MODE_NONE);

            ep.tracker.reserveHandshake(ep.backing_allocator, null) catch {
                closeAndFreeQuicSsl(accepted, .{ .listener = l }, ep.io);
                continue;
            };
            r.retain();
            r.active_refs += 1;
            l.pending.append(ep.allocator(), .{
                .ssl = accepted,
                .started_at_ns = now_ns,
                .started_rev_seq = ep.revocation_seq.load(.acquire),
                .ephemeral_route = r,
            }) catch {
                ep.tracker.releaseHandshake(null);
                closeAndFreeQuicSsl(accepted, .{ .listener = l }, ep.io);
                if (r.active_refs > 0) r.active_refs -= 1;
                r.release();
                continue;
            };
        }
        openssl.drainOpenSslErrors();
    }

    // Advance pending inbound handshakes.
    const dial_timeout_ns: i96 = @as(i96, ep.limits.dial_timeout_ms) * std.time.ns_per_ms;
    var pi: usize = 0;
    while (pi < l.pending.items.len) {
        const p = l.pending.items[pi];
        const elapsed_ms = @divTrunc(now_ns - p.started_at_ns, std.time.ns_per_ms);
        const eph_invalid = if (p.ephemeral_route) |r|
            (r.revoked or r.failed or r.detached or r.relay_failed or l.active_relay_gen == 0 or r.wss_gen != l.active_relay_gen)
        else
            false;
        if (elapsed_ms > ep.limits.dial_timeout_ms or eph_invalid) {
            res.did_work = true;
            _ = l.pending.swapRemove(pi);
            ep.tracker.releaseHandshake(null);
            closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
            if (p.ephemeral_route) |r| {
                if (r.active_refs > 0) r.active_refs -= 1;
                r.release();
            }
            continue;
        }

        const rc = c.SSL_accept(p.ssl);
        if (rc == 1) {
            res.did_work = true;
            _ = l.pending.swapRemove(pi);
            var keep_eph_ref = false;
            defer if (!keep_eph_ref) {
                if (p.ephemeral_route) |r| {
                    if (r.active_refs > 0) r.active_refs -= 1;
                    r.release();
                }
            };
            const peer_cert = c.SSL_get1_peer_certificate(p.ssl);
            if (peer_cert == null) {
                ep.tracker.releaseHandshake(null);
                closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                continue;
            }
            defer c.X509_free(peer_cert.?);

            const peer_id = switch (openssl.validatePeerCert(peer_cert.?, .client, null)) {
                .ok => |pid| pid,
                .err => {
                    ep.tracker.releaseHandshake(null);
                    closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                    continue;
                },
            };

            if (p.ephemeral_route) |r| {
                const outer_ok = peer_id.eql(r.peer) and !r.revoked and !r.failed and !r.detached and !r.relay_failed and l.active_relay_gen != 0 and r.wss_gen == l.active_relay_gen;
                const port_ok = if (l.port.routes.len > 0) blk: {
                    if (l.port.findRouteByPeer(peer_id)) |route| {
                        break :blk !route.revoked and !route.opening and !route.failed;
                    }
                    break :blk !l.port.strict_routes;
                } else true;
                if (!outer_ok or !port_ok) {
                    ep.tracker.releaseHandshake(null);
                    closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                    continue;
                }
            } else if (l.port.routes.len > 0) {
                const allowed_on_port = if (l.port.findRouteByPeer(peer_id)) |route|
                    route.admitsHandshake(peer_id, p.started_at_ns)
                else
                    !l.port.strict_routes;
                if (!allowed_on_port) {
                    ep.tracker.releaseHandshake(null);
                    closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                    continue;
                }
            }
            const sel_alpn = openssl.getSelectedAlpn(p.ssl) orelse {
                ep.tracker.releaseHandshake(null);
                closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                continue;
            };

            if (newly_ready_count.* < newly_ready.len) {
                const maybe_slot: ?*InboundAdmissionSlot = blk: {
                    ep.mutex.lockUncancelable(ep.io);
                    defer ep.mutex.unlock(ep.io);
                    if (ep.isClosing() or ep.isPreLinkInboundRevokedLocked(peer_id, p.started_rev_seq)) {
                        break :blk null;
                    }
                    break :blk ep.acquireInboundSlotLocked(l, peer_id);
                };
                const slot = maybe_slot orelse {
                    ep.tracker.releaseHandshake(null);
                    closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                    continue;
                };
                var item = ReadyInbound{
                    .started_at_ns = p.started_at_ns,
                    .started_rev_seq = p.started_rev_seq,
                    .ssl = p.ssl,
                    .peer_id = peer_id,
                    .slot = slot,
                    .ephemeral_route = p.ephemeral_route,
                    .alpn_buf = undefined,
                    .alpn_len = @intCast(sel_alpn.len),
                };
                @memcpy(item.alpn_buf[0..sel_alpn.len], sel_alpn);
                newly_ready[newly_ready_count.*] = item;
                newly_ready_count.* += 1;
                keep_eph_ref = true;
            } else {
                ep.tracker.releaseHandshake(null);
                closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
            }
        } else {
            const err_code = c.SSL_get_error(p.ssl, rc);
            if (err_code != c.SSL_ERROR_WANT_READ and err_code != c.SSL_ERROR_WANT_WRITE) {
                res.did_work = true;
                _ = l.pending.swapRemove(pi);
                ep.tracker.releaseHandshake(null);
                closeAndFreeQuicSsl(p.ssl, .{ .listener = l }, ep.io);
                if (p.ephemeral_route) |r| {
                    if (r.active_refs > 0) r.active_refs -= 1;
                    r.release();
                }
                continue;
            }
            // Exact handshake deadline for this pending connection.
            res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, p.started_at_ns +| dial_timeout_ns);
            pi += 1;
        }
    }

    // Advance active server connections in round-robin order for fairness.
    const conn_len = l.connections.items.len;
    if (conn_len > 0) {
        const start = l.rr_cursor % conn_len;
        var offset: usize = 0;
        while (offset < conn_len) : (offset += 1) {
            const conn = l.connections.items[(start + offset) % conn_len];
            if (conn.closed) continue;
            if (conn.ssl != null) {
                const before_in = conn.incoming_streams.items.len;
                conn.checkRemoteCloseLocked();
                if (conn.closed) {
                    res.did_work = true;
                } else {
                    conn.pollIncomingStreamsLocked();
                    if (conn.incoming_streams.items.len != before_in) res.did_work = true;
                    for (conn.streams.items) |st| {
                        const before_q = st.tracked_queued_bytes;
                        conn.syncStreamWriteUsageLocked(st);
                        if (st.tracked_queued_bytes != before_q) res.did_work = true;
                    }
                }
            }
        }
        l.rr_cursor +%= 1;
    }

    tickPaths(ep, l);
    tickEphemeralIceLocked(ep, l, now_ns);
    if (c.BIO_ctrl_pending(l.dgram_pair.app_bio) > 0) res.did_work = true;
    const owner = TransportOwner{ .listener = l };
    if (owner.flushOutgoingLocked(ep.io) > 0) res.did_work = true;
    if (tickEphemeralRoutesLocked(ep, l, now_ns)) res.did_work = true;

    // Exact nearest monotonic deadline across main listener, pending handshakes,
    // all active ephemeral route listeners/liveness timers, and path probes.
    const lssl_dl = sslNextDeadlineNs(lssl, now_ns, &ep.listener_sched);
    res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, lssl_dl);
    res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, nextPortDeadlineNs(&l.port, now_ns));
    for (l.ephemeral_routes.items) |r| {
        res.next_deadline_ns = mergeDeadline(res.next_deadline_ns, nextEphemeralRouteDeadlineNs(ep, l, r, now_ns));
    }

    if (res.did_work or control_ready) {
        l.cond.broadcast(ep.io);
    }
    return res;
}

/// Single per-Endpoint Reactor executor (RFC-0006): uniformly drives inbound listener,
/// outbound IPv4 and IPv6 client domains, control wakeups, and nearest true deadline
/// in one OS multiplexer loop with zero fixed-interval polling.
fn reactorLoop(ep: *EndpointState) void {
    var rx_buf: [2048]u8 = undefined;
    var next_deadline_ns: ?i96 = 0; // Run one immediate initial step on startup.
    var rr_turn: usize = 0;

    while (!ep.isClosing()) {
        const l_opt = ep.listener_atomic.load(.acquire);
        const cv4_opt = ep.client_v4_atomic.load(.acquire);
        const cv6_opt = ep.client_v6_atomic.load(.acquire);

        var interests: [wake.max_wait_sockets]wake.SocketInterest = undefined;
        var n_socks: usize = 0;
        var l_idx: ?usize = null;
        var cv4_idx: ?usize = null;
        var cv6_idx: ?usize = null;

        if (l_opt) |l| {
            l_idx = n_socks;
            interests[n_socks] = .{ .fd = l.port.socket.handle, .want_read = true };
            n_socks += 1;
        }
        if (cv4_opt) |cl| {
            cv4_idx = n_socks;
            interests[n_socks] = .{ .fd = cl.port.socket.handle, .want_read = true };
            n_socks += 1;
        }
        if (cv6_opt) |cl| {
            cv6_idx = n_socks;
            interests[n_socks] = .{ .fd = cl.port.socket.handle, .want_read = true };
            n_socks += 1;
        }

        const wait_start_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
        const wait_ms_opt: ?u32 = if (next_deadline_ns) |dl| blk: {
            if (dl <= wait_start_ns) break :blk 0;
            const rem = @divTrunc((dl - wait_start_ns) + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
            break :blk @intCast(@min(rem, std.math.maxInt(u32)));
        } else null;
        ep.reactor_sched.recordWait(wait_ms_opt);
        if (l_opt != null) ep.listener_sched.recordWait(wait_ms_opt);
        if (cv4_opt != null or cv6_opt != null) ep.client_sched.recordWait(wait_ms_opt);

        const wait_out = ep.reactor_wake.waitMulti(ep.io, interests[0..n_socks], next_deadline_ns);
        _ = ep.reactor_sched.turns.fetchAdd(1, .monotonic);
        if (l_opt != null) _ = ep.listener_sched.turns.fetchAdd(1, .monotonic);
        if (cv4_opt != null or cv6_opt != null) _ = ep.client_sched.turns.fetchAdd(1, .monotonic);

        if (ep.isClosing()) {
            _ = ep.reactor_sched.cancel_wakes.fetchAdd(1, .monotonic);
            if (l_opt != null) _ = ep.listener_sched.cancel_wakes.fetchAdd(1, .monotonic);
            if (cv4_opt != null or cv6_opt != null) _ = ep.client_sched.cancel_wakes.fetchAdd(1, .monotonic);
            break;
        }

        if (wait_out.control_ready) {
            _ = ep.reactor_sched.control_wakes.fetchAdd(1, .monotonic);
            if (l_opt != null) _ = ep.listener_sched.control_wakes.fetchAdd(1, .monotonic);
            if (cv4_opt != null or cv6_opt != null) _ = ep.client_sched.control_wakes.fetchAdd(1, .monotonic);
        }
        if (wait_out.anySocketReady()) {
            _ = ep.reactor_sched.udp_rx_wakes.fetchAdd(1, .monotonic);
        }

        const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
        var newly_ready: [16]ReadyInbound = undefined;
        var newly_ready_count: usize = 0;

        // Re-load domain pointers after wait so a newly attached outbound/listener domain
        // signaled via `reactor_wake` is stepped immediately on this very turn.
        const l_cur = ep.listener_atomic.load(.acquire);
        const cv4_cur = ep.client_v4_atomic.load(.acquire);
        const cv6_cur = ep.client_v6_atomic.load(.acquire);

        const l_readable = if (l_idx) |idx| wait_out.isReadable(idx) else false;
        const cv4_readable = if (cv4_idx) |idx| wait_out.isReadable(idx) else false;
        const cv6_readable = if (cv6_idx) |idx| wait_out.isReadable(idx) else false;
        if (l_readable) _ = ep.listener_sched.udp_rx_wakes.fetchAdd(1, .monotonic);
        if (cv4_readable or cv6_readable) _ = ep.client_sched.udp_rx_wakes.fetchAdd(1, .monotonic);

        var any_work = false;
        var l_work = false;
        var c_work = false;
        var merged_dl: ?i96 = null;

        // Service inbound listener, outbound IPv4, and outbound IPv6 in round-robin order.
        for (0..3) |slot_off| {
            switch ((rr_turn + slot_off) % 3) {
                0 => if (l_cur) |l| {
                    const r = stepListenerLocked(ep, l, l_readable, wait_out.control_ready, now_ns, &rx_buf, &newly_ready, &newly_ready_count);
                    if (r.did_work) {
                        any_work = true;
                        l_work = true;
                    }
                    merged_dl = mergeDeadline(merged_dl, r.next_deadline_ns);
                },
                1 => if (cv4_cur) |cl| {
                    const r = stepClientLocked(ep, cl, cv4_readable, wait_out.control_ready, now_ns, &rx_buf);
                    if (r.did_work) {
                        any_work = true;
                        c_work = true;
                    }
                    merged_dl = mergeDeadline(merged_dl, r.next_deadline_ns);
                },
                2 => if (cv6_cur) |cl| {
                    const r = stepClientLocked(ep, cl, cv6_readable, wait_out.control_ready, now_ns, &rx_buf);
                    if (r.did_work) {
                        any_work = true;
                        c_work = true;
                    }
                    merged_dl = mergeDeadline(merged_dl, r.next_deadline_ns);
                },
                else => unreachable,
            }
        }
        rr_turn +%= 1;

        if (wait_out.timed_out) {
            if (any_work) {
                _ = ep.reactor_sched.timeout_work_wakes.fetchAdd(1, .monotonic);
            } else {
                _ = ep.reactor_sched.timeout_empty_wakes.fetchAdd(1, .monotonic);
                _ = ep.reactor_sched.empty_turns.fetchAdd(1, .monotonic);
            }
            if (l_cur != null) {
                if (l_work) {
                    _ = ep.listener_sched.timeout_work_wakes.fetchAdd(1, .monotonic);
                } else {
                    _ = ep.listener_sched.timeout_empty_wakes.fetchAdd(1, .monotonic);
                    _ = ep.listener_sched.empty_turns.fetchAdd(1, .monotonic);
                }
            }
            if (cv4_cur != null or cv6_cur != null) {
                if (c_work) {
                    _ = ep.client_sched.timeout_work_wakes.fetchAdd(1, .monotonic);
                } else {
                    _ = ep.client_sched.timeout_empty_wakes.fetchAdd(1, .monotonic);
                    _ = ep.client_sched.empty_turns.fetchAdd(1, .monotonic);
                }
            }
        }

        next_deadline_ns = merged_dl;
        ep.drainIce();

        // Dispatch authenticated inbound handshakes strictly to bounded worker tasks.
        // RFC-0006 §4.1: NEVER fall back to inline execution inside the Reactor on worker
        // quota exhaustion; fail closed cleanly so sibling streams and timers never stall.
        if (l_cur) |l| {
            for (newly_ready[0..newly_ready_count]) |item| {
                const Args = struct { ep: *EndpointState, ready: ReadyInbound };
                const args = Args{ .ep = ep, .ready = item };
                if (ep.tracker.reserveWorker()) |_| {
                    ep.group.concurrent(ep.io, struct {
                        fn run(a: Args) void {
                            defer a.ep.tracker.releaseWorker();
                            completeInboundAdmission(
                                a.ep,
                                a.ready.ssl,
                                a.ready.peer_id,
                                a.ready.alpn_buf[0..a.ready.alpn_len],
                                a.ready.started_at_ns,
                                a.ready.started_rev_seq,
                                a.ready.slot,
                                a.ready.ephemeral_route,
                            );
                        }
                    }.run, .{args}) catch {
                        ep.tracker.releaseWorker();
                        rejectUnspawnedInbound(ep, l, item);
                    };
                } else |_| {
                    rejectUnspawnedInbound(ep, l, item);
                }
            }
        }
    }
}

fn completeInboundAdmission(ep: *EndpointState, ssl: *c.SSL, peer_id: PeerId, alpn: []const u8, started_at_ns: i96, started_rev_seq: u64, slot: *InboundAdmissionSlot, ephemeral_route: ?*EphemeralRelayRoute) void {
    const l = ep.listener orelse {
        ep.mutex.lockUncancelable(ep.io);
        ep.releaseInboundSlotLocked(slot);
        ep.mutex.unlock(ep.io);
        ep.tracker.releaseHandshake(null);
        c.SSL_free(ssl);
        if (ephemeral_route) |r| r.release();
        return;
    };

    // LIFO defer order: `slot_held` releases `InboundAdmissionSlot` FIRST,
    // THEN `hs_held` releases the handshake slot, THEN `eph_held` releases any
    // untransferred ephemeral route ref (after `ssl` has already been freed).
    var eph_held = (ephemeral_route != null);
    defer if (eph_held) {
        if (ephemeral_route) |r| {
            l.mutex.lockUncancelable(ep.io);
            if (r.active_refs > 0) r.active_refs -= 1;
            l.mutex.unlock(ep.io);
            r.release();
        }
    };

    var hs_held = true;
    defer if (hs_held) ep.tracker.releaseHandshake(null);

    var slot_held = true;
    defer if (slot_held) {
        ep.mutex.lockUncancelable(ep.io);
        ep.releaseInboundSlotLocked(slot);
        slot_held = false;
        ep.mutex.unlock(ep.io);
    };

    if (!ep.beginOp()) {
        l.mutex.lockUncancelable(ep.io);
        closeAndFreeQuicSsl(ssl, .{ .listener = l }, ep.io);
        l.mutex.unlock(ep.io);
        return;
    }
    defer ep.endOp();

    // The listener may acquire ep.mutex from its ALPN callback. Drop
    // ep.mutex before freeing a rejected connection under the listener lock.
    const PolicySnap = struct {
        config: ProtocolConfig,
        generation: u64,
    };
    const policy: ?PolicySnap = blk: {
        ep.mutex.lockUncancelable(ep.io);
        defer ep.mutex.unlock(ep.io);
        if (ep.isClosing()) break :blk null;
        if (slot.op.revoked or ep.isPeerOpRevokedLocked(peer_id, started_rev_seq)) break :blk null;
        const entry = ep.protocols.get(alpn) orelse break :blk null;
        if (entry.removed) break :blk null;
        break :blk .{ .config = entry.config, .generation = entry.generation };
    };
    const policy_snap = policy orelse {
        l.mutex.lockUncancelable(ep.io);
        closeAndFreeQuicSsl(ssl, .{ .listener = l }, ep.io);
        l.mutex.unlock(ep.io);
        return;
    };
    const proto_cfg = policy_snap.config;
    const policy_gen = policy_snap.generation;

    // Invoke application admission callback outside all SDK locks.
    const start_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
    const decision = proto_cfg.admission_fn(proto_cfg.admission_ctx, peer_id, alpn);
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(ep.io).nanoseconds - start_ns, std.time.ns_per_ms);

    // Fail closed on denial, timeout, shutdown, or revocation race (RFC 0001 §2, §4).
    if (decision != .admit or
        elapsed_ms > ep.limits.admission_timeout_ms or
        ep.isClosing() or
        ep.isPeerOpRevoked(peer_id, started_rev_seq, &slot.op))
    {
        l.mutex.lockUncancelable(ep.io);
        closeAndFreeQuicSsl(ssl, .{ .listener = l }, ep.io);
        l.mutex.unlock(ep.io);
        return;
    }

    // Reserve connection budget BEFORE publishing.
    ep.tracker.reserveConnection(ep.backing_allocator, peer_id) catch {
        l.mutex.lockUncancelable(ep.io);
        closeAndFreeQuicSsl(ssl, .{ .listener = l }, ep.io);
        l.mutex.unlock(ep.io);
        return;
    };

    const alloc = ep.allocator();
    const conn = alloc.create(ConnectionState) catch {
        ep.tracker.releaseConnection(peer_id);
        l.mutex.lockUncancelable(ep.io);
        closeAndFreeQuicSsl(ssl, .{ .listener = l }, ep.io);
        l.mutex.unlock(ep.io);
        return;
    };
    // 1 ref for `ep.all_connections` + 1 ref for either `handler` or `accept_queue`.
    conn.* = .{
        .refs = .init(2),
        .endpoint = ep,
        .owner = .{ .listener = l },
        .ssl = ssl,
        .peer_id = peer_id,
        .alpn_len = @intCast(alpn.len),
        .started_rev_seq = started_rev_seq,
        .ephemeral_route = ephemeral_route,
        .ephemeral_active_counted = (ephemeral_route != null),
    };
    eph_held = false;
    @memcpy(conn.alpn_buf[0..alpn.len], alpn);

    ep.registerOwnedConnection(conn) catch {
        conn.freeResources();
        return;
    };

    // Atomically validate ephemeral WSS generation / route policy and publish under
    // strict lock order `l.mutex -> ep.mutex` (zero window for concurrent `markRelayLost`
    // or `handlePeerUnavailable` to fence a surviving `.direct` route without fencing this
    // unpublished inbound connection).
    l.mutex.lockUncancelable(ep.io);
    var is_ice_route = false;
    if (ephemeral_route) |r| {
        const outer_ok = peer_id.eql(r.peer) and !r.revoked and !r.failed and !r.detached and !r.relay_failed and l.active_relay_gen != 0 and r.wss_gen == l.active_relay_gen;
        const port_ok = if (l.port.routes.len > 0) blk: {
            if (l.port.findRouteByPeer(peer_id)) |route| {
                break :blk !route.revoked and !route.opening and !route.failed;
            }
            break :blk !l.port.strict_routes;
        } else true;
        if (!outer_ok or !port_ok) {
            l.mutex.unlock(ep.io);
            conn.release();
            conn.release();
            return;
        }
        if (r.ice_checks != null) {
            is_ice_route = true;
            if (!proto_cfg.allow_direct_ice) {
                l.mutex.unlock(ep.io);
                conn.release();
                conn.release();
                return;
            }
            for (l.connections.items) |other| {
                if (other.closed or other.ephemeral_route != r) continue;
                if (!std.mem.eql(u8, other.alpnSlice(), alpn)) {
                    l.mutex.unlock(ep.io);
                    conn.release();
                    conn.release();
                    return;
                }
            }
        }
    } else {
        if (l.port.routes.len > 0) {
            const allowed_on_port = if (l.port.findRouteByPeer(peer_id)) |route|
                route.admitsHandshake(peer_id, started_at_ns)
            else
                !l.port.strict_routes;
            if (!allowed_on_port) {
                l.mutex.unlock(ep.io);
                conn.release();
                conn.release();
                return;
            }
        }
        if (l.port.findRouteByPeer(peer_id)) |route| {
            if (route.ice_checks != null) {
                is_ice_route = true;
                // Fast-path reject if captured policy already forbids direct ICE; the
                // authoritative recheck happens atomically under `ep.mutex` at publish time.
                if (!proto_cfg.allow_direct_ice) {
                    l.mutex.unlock(ep.io);
                    conn.release();
                    conn.release();
                    return;
                }
                for (l.connections.items) |other| {
                    if (other.closed or other.ephemeral_route != null or !other.peer_id.eql(peer_id)) continue;
                    if (!std.mem.eql(u8, other.alpnSlice(), alpn)) {
                        l.mutex.unlock(ep.io);
                        conn.release();
                        conn.release();
                        return;
                    }
                }
            }
        }
    }
    l.connections.ensureUnusedCapacity(alloc, 1) catch {
        l.mutex.unlock(ep.io);
        conn.release();
        conn.release();
        return;
    };

    ep.mutex.lockUncancelable(ep.io);
    const fence_rev = slot.op.revoked or ep.isPeerOpRevokedLocked(peer_id, started_rev_seq);
    const pentry = ep.protocols.get(alpn);
    const policy_ok = if (pentry) |pe|
        (!pe.removed and pe.generation == policy_gen and (!is_ice_route or pe.config.allow_direct_ice))
    else
        false;
    if (ep.isClosing() or conn.lost.load(.acquire) or fence_rev or !policy_ok) {
        ep.releaseInboundSlotLocked(slot);
        slot_held = false;
        ep.mutex.unlock(ep.io);
        conn.closeLocked(if (fence_rev) error.PeerRevoked else error.ConnectionClosed, true);
        l.mutex.unlock(ep.io);
        conn.release();
        conn.release();
        return;
    }

    ep.all_connections.ensureUnusedCapacity(alloc, 1) catch {
        ep.releaseInboundSlotLocked(slot);
        slot_held = false;
        ep.mutex.unlock(ep.io);
        conn.closeLocked(error.ConnectionClosed, true);
        l.mutex.unlock(ep.io);
        conn.release();
        conn.release();
        return;
    };
    if (proto_cfg.handler_fn == null) {
        pentry.?.accept_queue.ensureUnusedCapacity(alloc, 1) catch {
            ep.releaseInboundSlotLocked(slot);
            slot_held = false;
            ep.mutex.unlock(ep.io);
            conn.closeLocked(error.ConnectionClosed, true);
            l.mutex.unlock(ep.io);
            conn.release();
            conn.release();
            return;
        };
    }

    // Zero-fail atomic commit across `l.connections`, `ep.all_connections`, and delivery target.
    l.connections.appendAssumeCapacity(conn);
    if (ephemeral_route) |r| r.ever_connected = true;
    ep.all_connections.appendAssumeCapacity(conn);
    ep.releaseInboundSlotLocked(slot);
    slot_held = false;
    hs_held = false;
    ep.tracker.releaseHandshake(null);

    if (proto_cfg.handler_fn) |handler| {
        conn.published = true;
        ep.mutex.unlock(ep.io);
        l.mutex.unlock(ep.io);
        // Handler receives ownership of the second ref and must call `conn.close()`.
        handler(proto_cfg.handler_ctx, .{ .state = conn });
        return;
    }

    pentry.?.accept_queue.appendAssumeCapacity(conn);
    ep.cond.broadcast(ep.io);
    ep.mutex.unlock(ep.io);
    l.mutex.unlock(ep.io);
}

fn closeAndFreeQuicSsl(ssl: *c.SSL, owner: TransportOwner, io: std.Io) void {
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

pub const Connection = struct {
    state: ?*ConnectionState,

    pub fn peerId(self: *const Connection) PeerId {
        return self.state.?.peer_id;
    }

    pub fn alpn(self: *const Connection) []const u8 {
        return self.state.?.alpnSlice();
    }

    const IceRouteHandle = union(enum) {
        static: *path.Route,
        ephemeral: *EphemeralRelayRoute,

        fn iceAgent(self: IceRouteHandle) ?*anyopaque {
            return switch (self) {
                .static => |r| r.ice_agent,
                .ephemeral => |r| r.ice_agent,
            };
        }

        fn isTimedOutFallback(self: IceRouteHandle) bool {
            return switch (self) {
                .static => |r| r.ice_agent != null and r.active == .relay and r.reason == .direct_timeout,
                .ephemeral => |r| r.ice_agent != null and r.active == .relay and r.reason == .direct_timeout,
            };
        }

        fn isNegotiating(self: IceRouteHandle) bool {
            return switch (self) {
                .static => |r| r.ice_negotiating,
                .ephemeral => |r| r.ice_negotiating,
            };
        }

        fn setNegotiating(self: IceRouteHandle, val: bool) void {
            switch (self) {
                .static => |r| r.ice_negotiating = val,
                .ephemeral => |r| r.ice_negotiating = val,
            }
        }

        fn iceEpoch(self: IceRouteHandle) u64 {
            return switch (self) {
                .static => |r| r.ice_epoch,
                .ephemeral => |r| r.ice_epoch,
            };
        }

        fn icePolicy(self: IceRouteHandle) path.IcePolicy {
            return switch (self) {
                .static => |r| r.ice_policy,
                .ephemeral => |r| r.ice_policy,
            };
        }

        fn detachTimedOutLocked(self: IceRouteHandle, ep: *EndpointState) void {
            switch (self) {
                .static => |r| {
                    r.ice_epoch +%= 1;
                    detachRouteIceLocked(ep, r, .address_changed);
                },
                .ephemeral => |r| {
                    r.ice_epoch +%= 1;
                    detachEphemeralIceLocked(ep, r, .address_changed);
                },
            }
        }

        fn installIce(self: IceRouteHandle, agent: *ice.Agent) void {
            switch (self) {
                .static => |r| {
                    r.ice_agent = agent;
                    r.carrier = agent.binding();
                    r.auto = .{ .config = r.ice_checks.? };
                },
                .ephemeral => |r| {
                    r.ice_agent = agent;
                    r.carrier = agent.binding();
                    r.auto = .{ .config = r.ice_checks.? };
                },
            }
        }
    };

    /// Exchange experimental ICE on an explicitly designated stream.
    /// Works on both dedicated/static relay routes and per-instance `draft2` ephemeral routes.
    /// The caller owns both handles and closes the stream after this returns.
    /// Successful negotiation still requires authenticated path validation before promotion.
    pub fn negotiateIce(self: *Connection, stream: *Stream, opts: IoOptions) !void {
        if (!ice.enabled) return error.IceUnavailable;
        const cs = self.state orelse return error.ConnectionClosed;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();
        if (cs.ephemeral_route) |r| r.retain();
        defer if (cs.ephemeral_route) |r| r.release();
        var ch = try control.Channel.init(self, stream, opts);
        defer ch.deinit();
        const mutex = cs.owner.mutex();
        var replaced_timed_out = false;
        const route_info = blk: {
            mutex.lockUncancelable(ep.io);
            defer mutex.unlock(ep.io);
            const route = try iceRouteLocked(cs);
            if (route.isNegotiating()) return error.AttemptInProgress;
            if (!ep.isProtocolDirectIceAllowed(cs.alpnSlice())) return error.InvalidRoute;
            if (route.iceAgent() != null) {
                if (route.isTimedOutFallback()) {
                    // Direct probes already timed out and fell back to Relay (e.g. after
                    // single-side peer `networkChanged`); retire the dead agent in place
                    // so this instance can renegotiate without disturbing sibling routes.
                    route.detachTimedOutLocked(ep);
                    replaced_timed_out = true;
                } else {
                    return error.AlreadyNegotiated;
                }
            }
            route.setNegotiating(true);
            stream.state.?.ice_epoch = route.iceEpoch();
            break :blk .{ .epoch = route.iceEpoch(), .policy = route.icePolicy() };
        };
        if (replaced_timed_out) ep.drainIce();
        defer {
            mutex.lockUncancelable(ep.io);
            stream.state.?.ice_epoch = null;
            if (cs.ephemeral_route) |r| {
                r.ice_negotiating = false;
            } else if (cs.owner.port().findRouteByPeer(cs.peer_id)) |r| {
                r.ice_negotiating = false;
            }
            mutex.unlock(ep.io);
        }
        negotiateAttempt(cs, &ch, route_info.epoch, route_info.policy) catch |err| {
            if (err == error.Canceled) {
                mutex.lockUncancelable(ep.io);
                defer mutex.unlock(ep.io);
                if (stream.state.?.staleIceLocked()) return error.NetworkChanged;
            }
            return err;
        };
    }

    fn negotiateAttempt(cs: *ConnectionState, ch: *control.Channel, epoch: u64, policy: path.IcePolicy) !void {
        const ep = cs.endpoint;
        const mutex = cs.owner.mutex();
        _ = try ch.remaining();
        try ep.tracker.reserveTimer();
        defer ep.tracker.releaseTimer();
        // Reject local exhaustion before inviting the peer to gather.
        const agent = try ice.Agent.createWithPolicy(&ep.budget_alloc, policy);
        errdefer agent.destroy(ep.allocator());
        try ch.request();

        const GatherAbort = struct {
            cs: *ConnectionState,
            epoch: u64,

            fn check(raw: *anyopaque) anyerror!void {
                const self: *@This() = @ptrCast(@alignCast(raw));
                const e = self.cs.endpoint;
                if (e.isClosing()) return error.EndpointClosed;
                const m = self.cs.owner.mutex();
                m.lockUncancelable(e.io);
                defer m.unlock(e.io);
                if ((try iceRouteLocked(self.cs)).iceEpoch() != self.epoch) return error.NetworkChanged;
            }
        };
        var gather_abort = GatherAbort{ .cs = cs, .epoch = epoch };
        const gather_hook = ice.GatherPollHook{ .ctx = &gather_abort, .check = GatherAbort.check };
        try agent.exchange(ep.io, ch, cs.owner == .client, gather_hook);
        while (!try agent.complete()) {
            _ = try ch.remaining();
            if (ep.isClosing()) return error.EndpointClosed;
            {
                mutex.lockUncancelable(ep.io);
                defer mutex.unlock(ep.io);
                if ((try iceRouteLocked(cs)).iceEpoch() != epoch) return error.NetworkChanged;
            }
            try ep.io.sleep(.fromMilliseconds(2), .awake);
        }
        mutex.lockUncancelable(ep.io);
        defer mutex.unlock(ep.io);
        const route = try iceRouteLocked(cs);
        if (epoch != route.iceEpoch()) return error.NetworkChanged;
        if (route.iceAgent() != null) return error.AlreadyNegotiated;
        _ = try ch.remaining();
        try agent.verifySelected();

        // Atomically verify closing, revocation, and latest protocol policy under one
        // `ep.mutex` hold (strict order `owner.mutex() -> ep.mutex`) while installing
        // the ICE carrier so a concurrent `registerProtocol` cannot slip between check
        // and install.
        ep.mutex.lockUncancelable(ep.io);
        defer ep.mutex.unlock(ep.io);
        if (ep.isClosing()) return error.EndpointClosed;
        if (ep.isPeerOpRevokedLocked(cs.peer_id, cs.started_rev_seq)) return error.PeerRevoked;
        if (!ep.isProtocolDirectIceAllowedLocked(cs.alpnSlice())) return error.InvalidRoute;
        route.installIce(agent);
    }

    fn iceRouteLocked(cs: *ConnectionState) !IceRouteHandle {
        if (cs.closed) return mapConnectionTerminalError(cs.terminal_err);
        if (cs.ephemeral_route) |r| {
            if (r.ice_checks == null) return error.InvalidRoute;
            if (r.revoked) return error.PeerRevoked;
            if (r.failed or r.detached or r.relay_failed) return error.ConnectionLost;
            if (cs.owner != .listener or cs.owner.listener.active_relay_gen == 0 or r.wss_gen != cs.owner.listener.active_relay_gen) return error.ConnectionLost;
            return .{ .ephemeral = r };
        }
        const route = cs.owner.port().findRouteByPeer(cs.peer_id) orelse return error.InvalidRoute;
        if (route.ice_checks == null) return error.InvalidRoute;
        if (route.revoked) return error.PeerRevoked;
        if (route.direct_relay_lost) return error.ConnectionLost;
        return .{ .static = route };
    }

    /// Last path decision for this connection's direction. Direct-only
    /// endpoints have no background probes or implicit relay fallback.
    pub fn pathStatus(self: *const Connection) ?path.Status {
        const cs = self.state orelse return null;
        const mutex = cs.owner.mutex();
        mutex.lockUncancelable(cs.endpoint.io);
        defer mutex.unlock(cs.endpoint.io);
        if (cs.closed) return null;
        if (cs.ephemeral_route) |r| {
            return r.status();
        }
        if (cs.owner.port().findRouteByPeer(cs.peer_id)) |route| return route.status();
        return .{ .active = .direct, .automatic = false, .reason = .initial, .last_direct_rtt_ns = null, .switches = 0 };
    }

    pub fn isClosed(self: *const Connection) bool {
        const st = self.state orelse return true;
        const m = st.owner.mutex();
        m.lockUncancelable(st.endpoint.io);
        defer m.unlock(st.endpoint.io);
        return st.closed;
    }

    /// ADR 0001: Open a bidirectional QUIC stream on this connection.
    pub fn openStream(self: *Connection) StreamOpenError!Stream {
        return self.openStreamInternal(false, .interactive);
    }

    /// Open a bidirectional QUIC stream with explicit service-class hint.
    pub fn openStreamWithOptions(self: *Connection, opts: StreamOptions) StreamOpenError!Stream {
        return self.openStreamInternal(false, opts.class);
    }

    /// RFC 0001 §5: Open a unidirectional QUIC stream on this connection.
    pub fn openUniStream(self: *Connection) StreamOpenError!Stream {
        return self.openStreamInternal(true, .interactive);
    }

    /// Open a unidirectional QUIC stream with explicit service-class hint.
    pub fn openUniStreamWithOptions(self: *Connection, opts: StreamOptions) StreamOpenError!Stream {
        return self.openStreamInternal(true, opts.class);
    }

    fn openStreamInternal(self: *Connection, unidirectional: bool, class: StreamClass) StreamOpenError!Stream {
        const cs = self.state orelse return error.ConnectionClosed;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        if (ep.isPeerOpRevoked(cs.peer_id, cs.started_rev_seq, null)) return error.PeerRevoked;

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        if (ep.isClosing()) return error.EndpointClosed;
        if (cs.closed) return mapConnectionTerminalError(cs.terminal_err);
        const conn_ssl = cs.ssl orelse return error.ConnectionClosed;

        // Reserve stream budget BEFORE opening QUIC stream.
        ep.tracker.reserveStream(&cs.active_streams) catch return error.ResourceExhausted;
        errdefer ep.tracker.releaseStream(&cs.active_streams);

        var flags: u64 = c.SSL_STREAM_FLAG_NO_BLOCK;
        if (unidirectional) flags |= c.SSL_STREAM_FLAG_UNI;

        const stream_ssl = c.SSL_new_stream(conn_ssl, flags) orelse return error.ResourceExhausted;
        errdefer c.SSL_free(stream_ssl);
        _ = c.SSL_set_mode(stream_ssl, c.SSL_MODE_ENABLE_PARTIAL_WRITE | c.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

        const alloc = ep.allocator();
        const st = alloc.create(StreamState) catch return error.OutOfMemory;
        errdefer alloc.destroy(st);

        // 1 ref for `cs.streams`, 1 ref for the returned `Stream` handle.
        st.* = .{
            .refs = .init(2),
            .conn = cs,
            .ssl = stream_ssl,
            .stream_id = c.SSL_get_stream_id(stream_ssl),
            .unidirectional = unidirectional,
            .can_read = !unidirectional,
            .can_write = true,
            .service_class = class,
        };
        cs.retain(); // held by StreamState until StreamState is destroyed
        cs.streams.append(alloc, st) catch {
            cs.release();
            return error.OutOfMemory;
        };
        ep.registerOwnedStream(st) catch {
            _ = cs.streams.pop();
            cs.release();
            return error.OutOfMemory;
        };
        _ = c.SSL_handle_events(conn_ssl);
        cs.owner.flushAndWakeLocked(ep.io);

        return .{ .state = st };
    }

    pub fn acceptStream(self: *Connection) StreamAcceptError!Stream {
        return self.acceptStreamWithOptions(.{});
    }

    pub fn acceptStreamWithOptions(self: *Connection, opts: IoOptions) StreamAcceptError!Stream {
        const cs = self.state orelse return error.ConnectionClosed;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        const deadline_ns: ?i96 = if (opts.timeout_ms) |ms|
            std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        while (true) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (opts.cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;

            if (cs.closed) return mapAcceptTerminalError(cs.terminal_err);
            if (cs.incoming_streams.items.len > 0) {
                const st = cs.incoming_streams.orderedRemove(0);
                return .{ .state = st };
            }

            cs.pollIncomingStreamsLocked();
            if (cs.incoming_streams.items.len > 0) {
                const st = cs.incoming_streams.orderedRemove(0);
                return .{ .state = st };
            }

            if (deadline_ns) |dl| {
                const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
                if (now >= dl) return error.DeadlineExceeded;
            }
            _ = try cs.owner.cond().waitCancelable(ep.io, m, deadline_ns, opts.cancel, null, cs.owner.wakeSignal(), &ep.sync_wait_timeouts);
        }
    }

    pub fn close(self: *Connection) void {
        const cs = self.state orelse return;
        self.state = null;
        const ep = cs.endpoint;

        // Close QUIC connection and detach child streams immediately.
        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        cs.closeLocked(error.ConnectionClosed, true);
        cs.detachStreamsLocked();
        m.unlock(ep.io);

        ep.drainIce();
        // Remove from endpoint registry and drop endpoint's ref if still registered.
        ep.mutex.lockUncancelable(ep.io);
        var removed_from_ep = false;
        for (ep.all_connections.items, 0..) |item, idx| {
            if (item == cs) {
                _ = ep.all_connections.swapRemove(idx);
                removed_from_ep = true;
                break;
            }
        }
        ep.mutex.unlock(ep.io);

        if (removed_from_ep) {
            cs.release();
        }
        // Release caller handle's ref.
        cs.release();
    }
};

pub const Stream = struct {
    state: ?*StreamState,

    pub fn id(self: *const Stream) u64 {
        return self.state.?.stream_id;
    }

    pub fn isUnidirectional(self: *const Stream) bool {
        return self.state.?.unidirectional;
    }

    /// Return the local advisory service class for this stream.
    pub fn class(self: *const Stream) StreamClass {
        const st = self.state orelse return .interactive;
        const cs = st.conn;
        const m = cs.owner.mutex();
        m.lockUncancelable(cs.endpoint.io);
        defer m.unlock(cs.endpoint.io);
        return st.service_class;
    }

    /// Update the local advisory service class for this stream (useful for tagging
    /// accepted inbound streams as `.control`, `.interactive`, or `.bulk`).
    pub fn setClass(self: *Stream, new_class: StreamClass) void {
        const st = self.state orelse return;
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return;
        defer ep.endOp();

        st.retain();
        defer st.release();

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        st.service_class = new_class;
        cs.owner.cond().broadcast(ep.io);
        m.unlock(ep.io);
    }

    /// Write at least one byte (unless `data.len == 0`) from caller-owned `data`.
    /// Borrows `data` strictly for the duration of this call (RFC 0004 §3).
    pub fn write(self: *Stream, data: []const u8) StreamWriteError!usize {
        return self.writeWithOptions(data, .{});
    }

    // After WANT, wait for room for the entire original attempt.
    fn writeChunkSize(available: usize, retry_len: ?usize) usize {
        const len = retry_len orelse return available;
        return if (available >= len) len else 0;
    }

    // Once a write attempt has been submitted to OpenSSL (`pinned_class != null`),
    // keep its admission class fixed until that write call finishes so a concurrent
    // `setClass` downgrade cannot shrink the ceiling below `retry_len` and strand
    // the retry forever. Subsequent write calls use the updated `current_class`.
    fn effectiveWriteClass(current_class: StreamClass, pinned_class: ?StreamClass) StreamClass {
        return pinned_class orelse current_class;
    }

    test "write retry waits for the original length across budget changes" {
        const initial = writeChunkSize(11630, null);
        try std.testing.expectEqual(@as(usize, 11630), initial);
        try std.testing.expectEqual(@as(usize, 0), writeChunkSize(8192, initial));
        try std.testing.expectEqual(initial, writeChunkSize(11630, initial));
        try std.testing.expectEqual(initial, writeChunkSize(16384, initial));
    }

    test "in-flight write pins its admission class across setClass downgrade without altering retry_len" {
        const limits = Limits{
            .max_queued_bytes = 24 * 1024,
            .max_queued_bytes_per_stream = 20 * 1024,
            .reserved_control_bytes = 6 * 1024,
        };
        try limits.validate();
        // bulk ceiling = 18 KiB < 20 KiB retry_len, control ceiling = 24 KiB >= 20 KiB.
        try std.testing.expectEqual(@as(usize, 18 * 1024), limits.queueCeilingForClass(.bulk));
        try std.testing.expectEqual(@as(usize, 24 * 1024), limits.queueCeilingForClass(.control));

        var tracker = budget.BudgetTracker.init(limits, std.testing.io);
        defer tracker.deinit(std.testing.allocator);

        // Before OpenSSL submission (pinned == null), upgrading bulk -> control takes effect immediately.
        var current: StreamClass = .bulk;
        var pinned: ?StreamClass = null;
        try std.testing.expectEqual(StreamClass.bulk, effectiveWriteClass(current, pinned));
        current = .control;
        try std.testing.expectEqual(StreamClass.control, effectiveWriteClass(current, pinned));

        // First OpenSSL attempt submits 20 KiB under `.control` and hits WANT_WRITE.
        const first_class = effectiveWriteClass(current, pinned);
        const first_avail = tracker.availableQueueBytesForClass(0, first_class);
        const retry_len = writeChunkSize(first_avail, null);
        try std.testing.expectEqual(@as(usize, 20 * 1024), retry_len);
        pinned = first_class;

        // Concurrent `setClass(.bulk)` downgrades the stream while WANT_WRITE retry is pending.
        current = .bulk;
        // Without pinning, bulk ceiling (18 KiB) < retry_len (20 KiB) would return 0 forever:
        try std.testing.expectEqual(@as(usize, 0), writeChunkSize(tracker.availableQueueBytesForClass(0, .bulk), retry_len));
        // With pinning, the in-flight retry keeps `.control` and retries the exact same 20 KiB length:
        const retry_class = effectiveWriteClass(current, pinned);
        try std.testing.expectEqual(StreamClass.control, retry_class);
        try std.testing.expectEqual(retry_len, writeChunkSize(tracker.availableQueueBytesForClass(0, retry_class), retry_len));

        // Subsequent write call starts unpinned and observes the new `.bulk` class (18 KiB ceiling).
        pinned = null;
        const next_class = effectiveWriteClass(current, pinned);
        try std.testing.expectEqual(StreamClass.bulk, next_class);
        try std.testing.expectEqual(@as(usize, 18 * 1024), tracker.availableQueueBytesForClass(0, next_class));
    }

    fn classifyStreamWriteState(ws: c_int) ?StreamWriteError {
        return switch (ws) {
            c.SSL_STREAM_STATE_RESET_REMOTE, c.SSL_STREAM_STATE_RESET_LOCAL => error.StreamReset,
            c.SSL_STREAM_STATE_FINISHED => error.StreamClosed,
            c.SSL_STREAM_STATE_WRONG_DIR => error.WrongDirection,
            c.SSL_STREAM_STATE_CONN_CLOSED => error.ConnectionLost,
            else => null,
        };
    }

    fn waitWriteCondLocked(
        ep: *EndpointState,
        cs: *ConnectionState,
        m: *std.Io.Mutex,
        deadline_ns: ?i96,
        cancel: ?*CancelToken,
    ) StreamWriteError!void {
        if (deadline_ns) |dl| {
            const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
            if (now >= dl) return error.DeadlineExceeded;
        }
        _ = try cs.owner.cond().waitCancelable(ep.io, m, deadline_ns, cancel, null, cs.owner.wakeSignal(), &ep.sync_wait_timeouts);
    }

    const max_quic_app_error_code: u64 = (@as(u64, 1) << 62) - 1;

    /// Release `st.ssl` once both local directions are inactive so OpenSSL 3.6.3
    /// emits QUIC STOP_SENDING(0) for an unfinished receive side while preserving
    /// any already-concluded write buffer + FIN. Caller holds `cs.owner.mutex()`.
    fn releaseSslIfReadStoppedAndWriteDoneLocked(ep: *EndpointState, st: *StreamState) void {
        if (!st.read_stopped_local) return;
        const write_done = !st.can_write or st.write_concluded or st.write_reset_local;
        if (!write_done) return;
        if (st.tracked_queued_bytes > 0) {
            ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
        }
        if (st.ssl) |stream_ssl| {
            c.SSL_free(stream_ssl);
            st.ssl = null;
        }
    }

    pub fn writeWithOptions(self: *Stream, data: []const u8, opts: IoOptions) StreamWriteError!usize {
        const st = self.state orelse return error.StreamClosed;
        const ep = st.conn.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();
        st.retain();
        defer st.release();

        const deadline_ns: ?i96 = if (opts.timeout_ms) |ms|
            std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;
        return writeWithDeadline(st, data, opts.cancel, deadline_ns, opts.timeout_ms == 0);
    }

    fn writeWithDeadline(
        st: *StreamState,
        data: []const u8,
        cancel: ?*CancelToken,
        deadline_ns: ?i96,
        allow_poll: bool,
    ) StreamWriteError!usize {
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!st.can_write) return error.WrongDirection;

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        // Empty-slice writes validate state & cancellation immediately without waiting on
        // an unrelated backpressured writer holding `st.write_in_progress`.
        if (data.len == 0) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
            if (st.staleIceLocked()) return error.Canceled;
            if (st.closed_local) return error.StreamClosed;
            if (st.write_reset_local) return error.StreamReset;
            if (st.write_concluded) return error.StreamClosed;
            const stream_ssl = st.ssl orelse return error.StreamClosed;
            if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                return term_err;
            }
            return 0;
        }

        // Serialize concurrent writes on the same stream so OpenSSL SSL_write_ex
        // retries and stream queue reservations never race on one stream SSL object.
        while (st.write_in_progress) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
            if (st.staleIceLocked()) return error.Canceled;
            if (st.closed_local) return error.StreamClosed;
            if (st.write_reset_local) return error.StreamReset;
            if (st.write_concluded) return error.StreamClosed;
            try waitWriteCondLocked(ep, cs, m, deadline_ns, cancel);
        }
        st.write_in_progress = true;
        defer {
            st.write_in_progress = false;
            cs.owner.cond().broadcast(ep.io);
        }

        // A zero timeout allows one immediate attempt across the entire call.
        var poll_once = allow_poll;
        var retry_len: ?usize = null;
        var pinned_class: ?StreamClass = null;

        while (true) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
            if (st.staleIceLocked()) return error.Canceled;
            if (st.closed_local) return error.StreamClosed;
            if (st.write_reset_local) return error.StreamReset;
            if (st.write_concluded) return error.StreamClosed;

            if (!poll_once) {
                if (deadline_ns) |dl| {
                    if (std.Io.Clock.awake.now(ep.io).nanoseconds >= dl) return error.DeadlineExceeded;
                }
            }
            poll_once = false;
            const stream_ssl = st.ssl orelse return error.StreamClosed;
            cs.syncStreamWriteUsageLocked(st);

            if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                return term_err;
            }

            // Compute available queue budget under per-stream limit and class-partitioned endpoint ceiling.
            // Once an attempt is submitted to OpenSSL, keep its class pinned until this call completes.
            const write_class = effectiveWriteClass(st.service_class, pinned_class);
            const avail_cap = @min(data.len, ep.tracker.availableQueueBytesForClass(st.tracked_queued_bytes, write_class));
            const chunk_cap = writeChunkSize(avail_cap, retry_len);

            if (chunk_cap > 0 and ep.tracker.tryReserveQueueBytesForClass(&st.tracked_queued_bytes, chunk_cap, write_class)) {
                if (pinned_class == null) pinned_class = write_class;
                var written: usize = 0;
                const rc = c.SSL_write_ex(stream_ssl, data.ptr, chunk_cap, &written);
                const err_code = if (rc == 1) c.SSL_ERROR_NONE else c.SSL_get_error(stream_ssl, rc);
                if (written < chunk_cap) {
                    ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, chunk_cap - written);
                }
                if (rc == 1 and written > 0) {
                    _ = c.SSL_handle_events(cs.ssl.?);
                    cs.syncStreamWriteUsageLocked(st);
                    cs.owner.flushAndWakeLocked(ep.io);
                    cs.owner.cond().broadcast(ep.io);
                    return written;
                }
                if (err_code != c.SSL_ERROR_WANT_WRITE and err_code != c.SSL_ERROR_WANT_READ) {
                    openssl.drainOpenSslErrors();
                    _ = c.SSL_handle_events(cs.ssl.?);
                    cs.syncStreamWriteUsageLocked(st);
                    cs.owner.flushAndWakeLocked(ep.io);
                    if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                        return term_err;
                    }
                    if (err_code == c.SSL_ERROR_ZERO_RETURN) return error.StreamClosed;
                    return error.ConnectionLost;
                }
                retry_len = chunk_cap;
                _ = c.SSL_handle_events(cs.ssl.?);
                cs.syncStreamWriteUsageLocked(st);
                cs.owner.flushAndWakeLocked(ep.io);
            }

            // Backpressure: wait for ACKs/flow-control credit, cancellation, or deadline.
            try waitWriteCondLocked(ep, cs, m, deadline_ns, cancel);
        }
    }

    pub fn writeAll(self: *Stream, data: []const u8) StreamWriteError!void {
        return self.writeAllWithOptions(data, .{});
    }

    /// Write all bytes in `data` within a single total deadline (`opts.timeout_ms`, if set).
    ///
    /// Partial progress & no-replay contract:
    /// - When returning an error (such as `DeadlineExceeded`, `Canceled`, `StreamReset`,
    ///   `StreamClosed`, or `ConnectionLost`), a non-empty prefix of `data` may already
    ///   have been accepted into the QUIC stream.
    /// - The SDK never recalls committed bytes and never replays data automatically.
    /// - Callers that require exact committed-byte accounting on timeout or cancellation
    ///   should loop over `writeWithOptions`, which commits either `n > 0` or `0` bytes.
    pub fn writeAllWithOptions(self: *Stream, data: []const u8, opts: IoOptions) StreamWriteError!void {
        const st = self.state orelse return error.StreamClosed;
        const ep = st.conn.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();
        st.retain();
        defer st.release();

        const deadline_ns: ?i96 = if (opts.timeout_ms) |ms|
            std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;
        if (data.len == 0) {
            _ = try writeWithDeadline(st, data, opts.cancel, deadline_ns, true);
            return;
        }
        var offset: usize = 0;
        while (offset < data.len) {
            const n = try writeWithDeadline(st, data[offset..], opts.cancel, deadline_ns, offset == 0 and opts.timeout_ms == 0);
            if (n == 0) return error.ConnectionLost;
            offset += n;
        }
    }

    /// Read directly into caller-provided `buf` (ADR 0001).
    /// Returns `0` on clean peer FIN; returns `error.StreamReset` on abnormal peer reset.
    pub fn read(self: *Stream, buf: []u8) StreamReadError!usize {
        return self.readWithOptions(buf, .{});
    }

    pub fn readWithOptions(self: *Stream, buf: []u8, opts: IoOptions) StreamReadError!usize {
        const st = self.state orelse return error.StreamClosed;
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        if (!st.can_read) return error.WrongDirection;

        // Keep StreamState alive until after mutex unlock even if another task closes the handle.
        st.retain();
        defer st.release();

        const deadline_ns: ?i96 = if (opts.timeout_ms) |ms|
            std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        while (true) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (opts.cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (cs.closed) return mapReadTerminalError(cs.terminal_err);
            if (st.staleIceLocked()) return error.Canceled;
            if (st.closed_local or st.read_stopped_local) return error.StreamClosed;
            if (st.remote_reset) return error.StreamReset;
            if (st.remote_fin) return 0;

            const stream_ssl = st.ssl orelse return error.StreamClosed;
            if (buf.len == 0) {
                const rstate_empty = c.SSL_get_stream_read_state(stream_ssl);
                if (rstate_empty == c.SSL_STREAM_STATE_RESET_REMOTE) {
                    st.remote_reset = true;
                    return error.StreamReset;
                }
                if (rstate_empty == c.SSL_STREAM_STATE_CONN_CLOSED) {
                    return error.ConnectionLost;
                }
                return 0;
            }
            var read_bytes: usize = 0;
            const rc = c.SSL_read_ex(stream_ssl, buf.ptr, buf.len, &read_bytes);
            if (rc == 1 and read_bytes > 0) {
                // Reading advances QUIC flow-control window: flush MAX_STREAM_DATA immediately.
                _ = c.SSL_handle_events(cs.ssl.?);
                cs.syncStreamWriteUsageLocked(st);
                cs.owner.flushAndWakeLocked(ep.io);
                return read_bytes;
            }

            const rstate = c.SSL_get_stream_read_state(stream_ssl);
            if (rstate == c.SSL_STREAM_STATE_FINISHED) {
                st.remote_fin = true;
                return 0;
            }
            if (rstate == c.SSL_STREAM_STATE_RESET_REMOTE) {
                st.remote_reset = true;
                return error.StreamReset;
            }
            if (rstate == c.SSL_STREAM_STATE_CONN_CLOSED) {
                return error.ConnectionLost;
            }

            const err_code = c.SSL_get_error(stream_ssl, rc);
            if (err_code == c.SSL_ERROR_ZERO_RETURN) {
                st.remote_fin = true;
                return 0;
            }
            if (err_code != c.SSL_ERROR_WANT_READ and err_code != c.SSL_ERROR_WANT_WRITE) {
                openssl.drainOpenSslErrors();
                if (c.SSL_get_stream_read_state(stream_ssl) == c.SSL_STREAM_STATE_RESET_REMOTE) {
                    st.remote_reset = true;
                    return error.StreamReset;
                }
                return error.ConnectionLost;
            }

            if (deadline_ns) |dl| {
                const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
                if (now >= dl) return error.DeadlineExceeded;
            }
            _ = try cs.owner.cond().waitCancelable(ep.io, m, deadline_ns, opts.cancel, null, cs.owner.wakeSignal(), &ep.sync_wait_timeouts);
        }
    }

    /// Half-close the write direction cleanly by sending QUIC FIN while preserving
    /// the read direction on bidirectional streams. Idempotent after a prior `finishWrite`;
    /// returns `error.StreamReset` if the write direction was already reset locally.
    pub fn finishWrite(self: *Stream) StreamWriteError!void {
        const st = self.state orelse return error.StreamClosed;
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        if (!st.can_write) return error.WrongDirection;

        st.retain();
        defer st.release();

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        if (ep.isClosing()) return error.EndpointClosed;
        if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
        if (st.closed_local) return error.StreamClosed;
        if (st.write_reset_local) return error.StreamReset;
        if (st.write_concluded) return;
        const stream_ssl = st.ssl orelse return error.StreamClosed;

        if (c.SSL_stream_conclude(stream_ssl, 0) != 1) {
            openssl.drainOpenSslErrors();
            if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                return term_err;
            }
            return error.ConnectionLost;
        }
        st.write_concluded = true;
        releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
        if (cs.ssl) |conn_ssl| {
            _ = c.SSL_handle_events(conn_ssl);
            cs.owner.flushAndWakeLocked(ep.io);
        }
        cs.owner.cond().broadcast(ep.io);
    }

    /// Abnormally reset the write direction of this stream with a QUIC `RESET_STREAM`
    /// frame (`app_error_code` clamped to `[0, 2^62 - 1]`), releasing locally tracked
    /// write queue bytes while preserving the read direction on bidirectional streams.
    /// Idempotent after a prior `resetWrite`; returns `error.StreamClosed` if `finishWrite`
    /// already concluded the write direction cleanly.
    pub fn resetWrite(self: *Stream, app_error_code: u64) StreamWriteError!void {
        const st = self.state orelse return error.StreamClosed;
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        if (!st.can_write) return error.WrongDirection;

        st.retain();
        defer st.release();

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        if (ep.isClosing()) return error.EndpointClosed;
        if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
        if (st.closed_local) return error.StreamClosed;
        if (st.write_reset_local) return;
        if (st.write_concluded) return error.StreamClosed;
        const stream_ssl = st.ssl orelse return error.StreamClosed;

        if (st.tracked_queued_bytes > 0) {
            ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
        }
        const rargs = c.SSL_STREAM_RESET_ARGS{
            .quic_error_code = @min(app_error_code, max_quic_app_error_code),
        };
        if (c.SSL_stream_reset(stream_ssl, &rargs, @sizeOf(c.SSL_STREAM_RESET_ARGS)) != 1) {
            openssl.drainOpenSslErrors();
            const ws = c.SSL_get_stream_write_state(stream_ssl);
            if (ws == c.SSL_STREAM_STATE_RESET_LOCAL or ws == c.SSL_STREAM_STATE_RESET_REMOTE) {
                st.write_reset_local = true;
                releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
                if (cs.ssl) |conn_ssl| {
                    _ = c.SSL_handle_events(conn_ssl);
                    cs.owner.flushAndWakeLocked(ep.io);
                }
                cs.owner.cond().broadcast(ep.io);
                return;
            }
            if (classifyStreamWriteState(ws)) |term_err| return term_err;
            return error.ConnectionLost;
        }
        st.write_reset_local = true;
        releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
        if (cs.ssl) |conn_ssl| {
            _ = c.SSL_handle_events(conn_ssl);
            cs.owner.flushAndWakeLocked(ep.io);
        }
        cs.owner.cond().broadcast(ep.io);
    }

    /// Stop reading on this stream, waking any blocked `readWithOptions` callers
    /// immediately with `error.StreamClosed` while preserving the write direction on
    /// bidirectional streams. Idempotent after a prior `stopRead`.
    ///
    /// OpenSSL 3.6.3 wire limitation:
    /// - OpenSSL 3.6.3 provides no standalone `SSL_stream_stop_sending` API with a
    ///   custom error code; QUIC `STOP_SENDING(0)` is emitted via `SSL_free`.
    /// - Therefore, `STOP_SENDING(0)` is sent immediately on peer-initiated
    ///   unidirectional streams and on bidirectional streams whose write direction is
    ///   already concluded/reset; if a bidirectional stream's write direction is still
    ///   open, reads fail locally immediately and `STOP_SENDING(0)` is emitted once
    ///   `finishWrite`, `resetWrite`, or `close` ends the write side.
    pub fn stopRead(self: *Stream, app_error_code: u64) StreamReadError!void {
        _ = app_error_code;
        const st = self.state orelse return error.StreamClosed;
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        if (!st.can_read) return error.WrongDirection;

        st.retain();
        defer st.release();

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        if (ep.isClosing()) return error.EndpointClosed;
        if (cs.closed) return mapReadTerminalError(cs.terminal_err);
        if (st.closed_local) return error.StreamClosed;
        if (st.read_stopped_local) return;

        st.read_stopped_local = true;
        releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
        if (cs.ssl) |conn_ssl| {
            _ = c.SSL_handle_events(conn_ssl);
            cs.owner.flushAndWakeLocked(ep.io);
        }
        cs.owner.cond().broadcast(ep.io);
    }

    /// Backward-compatible wrapper around `resetWrite(app_error_code)` that ignores
    /// errors. Prefer `resetWrite` for explicit direction and error reporting.
    pub fn reset(self: *Stream, app_error_code: u64) void {
        self.resetWrite(app_error_code) catch {};
    }

    pub fn close(self: *Stream) void {
        const st = self.state orelse return;
        self.state = null;
        const cs = st.conn;
        const ep = cs.endpoint;

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);

        if (st.tracked_queued_bytes > 0) {
            ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
        }
        if (st.ssl) |stream_ssl| {
            if (!cs.closed and st.can_write and !st.write_concluded and !st.write_reset_local) {
                _ = c.SSL_stream_conclude(stream_ssl, 0);
            }
            c.SSL_free(stream_ssl);
            st.ssl = null;
            if (!cs.closed) {
                if (cs.ssl) |conn_ssl| {
                    _ = c.SSL_handle_events(conn_ssl);
                    cs.owner.flushAndWakeLocked(ep.io);
                }
            }
        }
        if (st.budget_held) {
            ep.tracker.releaseStream(&cs.active_streams);
            st.budget_held = false;
        }
        st.closed_local = true;

        var removed_from_conn = false;
        for (cs.streams.items, 0..) |item, idx| {
            if (item == st) {
                _ = cs.streams.swapRemove(idx);
                removed_from_conn = true;
                break;
            }
        }
        cs.owner.cond().broadcast(ep.io);
        m.unlock(ep.io);

        if (removed_from_conn) {
            st.release();
        }
        // Release caller handle's ref (may destroy `st` and release its ref on `cs`).
        st.release();
    }
};

fn mapConnectionTerminalError(err: ?anyerror) StreamOpenError {
    if (err) |e| {
        if (e == error.EndpointClosed) return error.EndpointClosed;
        if (e == error.PeerRevoked) return error.PeerRevoked;
        if (e == error.ConnectionLost) return error.ConnectionLost;
    }
    return error.ConnectionClosed;
}

fn mapAcceptTerminalError(err: ?anyerror) StreamAcceptError {
    if (err) |e| {
        if (e == error.EndpointClosed) return error.EndpointClosed;
        if (e == error.PeerRevoked) return error.PeerRevoked;
        if (e == error.ConnectionLost) return error.ConnectionLost;
    }
    return error.ConnectionClosed;
}

fn mapReadTerminalError(err: ?anyerror) StreamReadError {
    if (err) |e| {
        if (e == error.EndpointClosed) return error.EndpointClosed;
        if (e == error.PeerRevoked) return error.PeerRevoked;
        if (e == error.ConnectionLost) return error.ConnectionLost;
    }
    return error.ConnectionClosed;
}

fn mapWriteTerminalError(err: ?anyerror) StreamWriteError {
    if (err) |e| {
        if (e == error.EndpointClosed) return error.EndpointClosed;
        if (e == error.PeerRevoked) return error.PeerRevoked;
        if (e == error.ConnectionLost) return error.ConnectionLost;
    }
    return error.ConnectionClosed;
}

test "ICE binding rejects unavailable or conflicting policies before registration" {
    var ep = try Endpoint.init(.{ .identity = try Identity.fromSeed(@splat(3)) });
    defer ep.deinit();
    const ip = std.Io.net.IpAddress{ .ip4 = .loopback(1) };
    try std.testing.expectError(if (ice.enabled) error.InvalidRoute else error.IceUnavailable, ep.attachRelay(.{ .address = ip, .server_name = "localhost" }, .{
        .remote = (try Identity.fromSeed(@splat(4))).peerId(),
        .logical = ip,
        .role = .dialer,
        .automatic = if (ice.enabled) .{} else null,
        .ice = .{},
    }));
    try std.testing.expect(ep.relayStatus() == null);
}

test "pre-link eviction watermark fails closed for old unknown-identity handshake without harming linked ops or newer handshakes" {
    const srv_id = try Identity.fromSeed(@splat(0xA1));
    const target_id = try Identity.fromSeed(@splat(0xA2));
    const unrelated_id = try Identity.fromSeed(@splat(0xA3));

    const Failing = struct {
        backing: std.mem.Allocator,
        fail: std.atomic.Value(bool) = .init(false),
        fn alloc(ctx: *anyopaque, len: usize, align_val: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail.load(.acquire)) return null;
            return self.backing.rawAlloc(len, align_val, ret_addr);
        }
        fn resize(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail.load(.acquire) and new_len > memory.len) return false;
            return self.backing.rawResize(memory, align_val, new_len, ret_addr);
        }
        fn remap(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.fail.load(.acquire) and new_len > memory.len) return null;
            return self.backing.rawRemap(memory, align_val, new_len, ret_addr);
        }
        fn free(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(memory, align_val, ret_addr);
        }
        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
    };

    var fa = Failing{ .backing = std.testing.allocator };
    var ep = try Endpoint.initWithRuntime(.{ .allocator = fa.allocator(), .io = std.testing.io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        fa.fail.store(false, .release);
        ep.deinit();
    }
    const st = ep.state.?;
    const l = st.listener.?;
    const started_before = st.revocation_seq.load(.acquire);

    // Link two stable InboundAdmissionSlots (one for target, one for unrelated) before OOM revokes.
    st.mutex.lockUncancelable(st.io);
    const target_slot = st.acquireInboundSlotLocked(l, target_id.peerId()).?;
    const unrelated_slot = st.acquireInboundSlotLocked(l, unrelated_id.peerId()).?;
    st.mutex.unlock(st.io);
    defer {
        st.mutex.lockUncancelable(st.io);
        st.releaseInboundSlotLocked(target_slot);
        st.releaseInboundSlotLocked(unrelated_slot);
        st.mutex.unlock(st.io);
    }

    // Target peer (missing in st.peers) revoked under OOM, followed by 16 unrelated OOM revokes
    // that completely wrap and evict target_id from the 16-slot `oom_revoked` ring.
    fa.fail.store(true, .release);
    try std.testing.expectError(error.OutOfMemory, ep.revokePeer(target_id.peerId()));
    for (0..16) |i| {
        var seed: [32]u8 = @splat(0xB0);
        seed[0] = @intCast(i + 1);
        const other = try Identity.fromSeed(seed);
        try std.testing.expectError(error.OutOfMemory, ep.revokePeer(other.peerId()));
    }
    fa.fail.store(false, .release);
    const started_after = st.revocation_seq.load(.acquire);

    // First enrollment after unrelated evictions must not revoke a linked admission.
    try ep.enrollPeer(unrelated_id.peerId(), &.{});

    st.mutex.lockUncancelable(st.io);
    defer st.mutex.unlock(st.io);
    // 1. Old unknown-identity PendingInbound (unlinked before eviction) MUST fail closed.
    try std.testing.expect(st.isPreLinkInboundRevokedLocked(target_id.peerId(), started_before));
    // 2. Stable linked slot for target MUST stay revoked even after 16 evictions.
    try std.testing.expect(target_slot.op.revoked);
    // 3. Stable linked slot for unrelated peer MUST NOT be revoked or harmed by eviction.
    try std.testing.expect(!unrelated_slot.op.revoked);
    try std.testing.expect(!st.isPeerOpRevokedLocked(unrelated_id.peerId(), started_before));
    // 4. Newer handshakes started after the OOM revokes MUST NOT be falsely rejected.
    try std.testing.expect(!st.isPreLinkInboundRevokedLocked(unrelated_id.peerId(), started_after));
}

test "stale revokePeer after second revoke and explicit enrollPeer does not pollute route" {
    const srv_id = try Identity.fromSeed(@splat(0xA4));
    const peer_id = (try Identity.fromSeed(@splat(0xA5))).peerId();
    const unreg_id = (try Identity.fromSeed(@splat(0xA6))).peerId();

    var ep = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = std.testing.io }, .{
        .identity = srv_id,
    });
    defer ep.deinit();
    const st = ep.state.?;

    // Sequence: enroll -> revoke #1 (delayed) -> revoke #2 -> explicit enrollPeer.
    try ep.enrollPeer(peer_id, &.{});
    try ep.revokePeer(peer_id);
    try ep.revokePeer(peer_id);
    try ep.enrollPeer(peer_id, &.{});

    st.mutex.lockUncancelable(st.io);
    // Authoritative route predicate MUST be false for both normal and delayed-OOM revokes
    // once explicit re-enrollment has cleared `entry.revoked`.
    try std.testing.expect(!st.shouldRevokeRouteLocked(peer_id, false));
    try std.testing.expect(!st.shouldRevokeRouteLocked(peer_id, true));
    // Unregistered peer whose tombstone OOM-failed (still absent from st.peers) MUST still revoke route.
    try std.testing.expect(st.shouldRevokeRouteLocked(unreg_id, true));
    try std.testing.expect(!st.shouldRevokeRouteLocked(unreg_id, false));
    st.mutex.unlock(st.io);

    // Explicit enrollPeer for previously unregistered peer prevents delayed OOM revoke from polluting route.
    try ep.enrollPeer(unreg_id, &.{});
    st.mutex.lockUncancelable(st.io);
    try std.testing.expect(!st.shouldRevokeRouteLocked(unreg_id, true));
    st.mutex.unlock(st.io);
}

test "protocol allow_direct_ice policy enforcement and unregister isolation" {
    const srv_id = try Identity.fromSeed(@splat(0xA7));
    var ep = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = std.testing.io }, .{
        .identity = srv_id,
    });
    defer ep.deinit();
    const st = ep.state.?;

    const dummyAdmit = struct {
        fn admit(_: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
            return .admit;
        }
    }.admit;

    // Unregistered ALPN (e.g. outbound-only dialer) defaults to allowed.
    try std.testing.expect(st.isProtocolDirectIceAllowed("dialer-only/v1"));

    try ep.registerProtocol("ice-ok/v1", .{ .admission_fn = dummyAdmit });
    try ep.registerProtocol("relay-only/v1", .{ .admission_fn = dummyAdmit, .allow_direct_ice = false });

    try std.testing.expect(st.isProtocolDirectIceAllowed("ice-ok/v1"));
    try std.testing.expect(!st.isProtocolDirectIceAllowed("relay-only/v1"));

    // Updating policy to disallow direct ICE takes effect immediately.
    try ep.registerProtocol("ice-ok/v1", .{ .admission_fn = dummyAdmit, .allow_direct_ice = false });
    try std.testing.expect(!st.isProtocolDirectIceAllowed("ice-ok/v1"));

    // Unregistering a protocol also forbids direct ICE negotiation for it.
    try ep.registerProtocol("ice-ok/v1", .{ .admission_fn = dummyAdmit, .allow_direct_ice = true });
    try std.testing.expect(st.isProtocolDirectIceAllowed("ice-ok/v1"));
    ep.unregisterProtocol("ice-ok/v1");
    try std.testing.expect(!st.isProtocolDirectIceAllowed("ice-ok/v1"));
}

test "ICE route detaches cleanly when surviving connection lacks valid probe keys and on policy drift" {
    if (!ice.enabled) return error.SkipZigTest;
    const srv_id = try Identity.fromSeed(@splat(0xA8));
    const peer_id = (try Identity.fromSeed(@splat(0xA9))).peerId();
    var ep = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = std.testing.io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer ep.deinit();
    const st = ep.state.?;
    const l = st.listener.?;

    // Pre-size `l.connections` so `baseline_mem` isolates ICE agent tracked memory to the byte.
    l.mutex.lockUncancelable(st.io);
    try l.connections.ensureTotalCapacity(st.allocator(), 2);
    l.mutex.unlock(st.io);
    const baseline_mem = st.tracker.snapshot().tracked_memory_bytes;
    var route = path.Route{
        .logical = .{ .ip4 = .loopback(43210) },
        .peer = peer_id,
        .active = .direct,
        .opening = false,
        .failed = false,
        .tracker = &st.tracker,
        .ice_checks = .{},
        .ice_policy = path.IcePolicy.loopback(.ip4),
        .auto = .{ .config = .{} },
    };
    var routes = [_]*path.Route{&route};

    // Case 1: Negotiator `c1` closes while sibling `c2` has `ssl == null` (cannot safely derive
    // independent probe keys -> `surviving_with_keys == 0`). Route MUST detach ICE, bump epoch,
    // fall back to authenticated `.relay`, and refund the retired ICE agent's tracked memory.
    {
        const agent = try ice.Agent.create(&st.budget_alloc, .ip4);
        var c1 = ConnectionState{
            .endpoint = st,
            .owner = .{ .listener = l },
            .ssl = null,
            .peer_id = peer_id,
            .alpn_len = 3,
            .budget_held = false,
        };
        @memcpy(c1.alpn_buf[0..3], "p/1");
        var c2 = ConnectionState{
            .endpoint = st,
            .owner = .{ .listener = l },
            .ssl = null,
            .peer_id = peer_id,
            .alpn_len = 3,
            .budget_held = false,
        };
        @memcpy(c2.alpn_buf[0..3], "p/1");

        l.mutex.lockUncancelable(st.io);
        l.port.routes = &routes;
        try l.connections.append(st.allocator(), &c1);
        try l.connections.append(st.allocator(), &c2);
        route.ice_agent = agent;
        route.carrier = agent.binding();
        route.active = .direct;
        const epoch_before = route.ice_epoch;

        c1.closeLocked(error.ConnectionClosed, false);

        try std.testing.expect(route.ice_agent == null);
        try std.testing.expect(route.carrier == null);
        try std.testing.expectEqual(path.Kind.relay, route.active);
        try std.testing.expect(route.ice_epoch != epoch_before);
        try std.testing.expect(!c2.closed);

        // Clean up test stack connections from listener before unlock.
        _ = l.connections.pop();
        _ = l.connections.pop();
        l.port.routes = &.{};
        l.mutex.unlock(st.io);

        st.drainIce();
        try std.testing.expectEqual(baseline_mem, st.tracker.snapshot().tracked_memory_bytes);
        try std.testing.expectEqual(@as(u32, 0), st.tracker.snapshot().active_timers);
    }

    // Case 2: Runtime policy drift (`agent.invalidate()` -> `!agent.isPolicyValid()`) on a shared
    // ICE route detaches the agent once, bumps `ice_epoch`, falls back to `.relay`, and refunds budget.
    {
        const agent = try ice.Agent.create(&st.budget_alloc, .ip4);
        agent.invalidate();
        var dummy_buf: [64]u8 = undefined;
        try std.testing.expect(agent.binding().receive(agent, &dummy_buf) == null);

        l.mutex.lockUncancelable(st.io);
        l.port.routes = &routes;
        route.ice_agent = agent;
        route.carrier = agent.binding();
        route.active = .direct;
        route.auto = .{ .config = .{} };
        const epoch_before = route.ice_epoch;

        tickPaths(st, l);

        try std.testing.expect(route.ice_agent == null);
        try std.testing.expect(route.carrier == null);
        try std.testing.expectEqual(path.Kind.relay, route.active);
        try std.testing.expect(route.ice_epoch != epoch_before);
        l.port.routes = &.{};
        l.mutex.unlock(st.io);

        st.drainIce();
        try std.testing.expectEqual(baseline_mem, st.tracker.snapshot().tracked_memory_bytes);
        try std.testing.expectEqual(@as(u32, 0), st.tracker.snapshot().active_timers);
    }

    // Case 3: Dynamic `registerProtocol(alpn, .allow_direct_ice = false)` and `unregisterProtocol(alpn)`
    // detach an active ICE carrier serving that ALPN back to authenticated `.relay` without closing
    // the established connection, bump `ice_epoch`, and refund the retired agent's tracked memory.
    {
        const dummyAdmit = struct {
            fn admit(_: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
                return .admit;
            }
        }.admit;
        const alpn = "pol-toggle/v1";
        try ep.registerProtocol(alpn, .{ .admission_fn = dummyAdmit, .allow_direct_ice = true });

        var session = RelaySession{
            .listener = l,
            .listener_routes = &routes,
        };
        var conn = ConnectionState{
            .endpoint = st,
            .owner = .{ .listener = l },
            .ssl = null,
            .peer_id = peer_id,
            .alpn_len = alpn.len,
            .budget_held = false,
        };
        @memcpy(conn.alpn_buf[0..alpn.len], alpn);

        l.mutex.lockUncancelable(st.io);
        l.port.routes = &routes;
        try l.connections.append(st.allocator(), &conn);
        l.mutex.unlock(st.io);
        st.client_init_mutex.lockUncancelable(st.io);
        st.relay_session = &session;
        st.client_init_mutex.unlock(st.io);
        defer {
            st.client_init_mutex.lockUncancelable(st.io);
            st.relay_session = null;
            st.client_init_mutex.unlock(st.io);
            l.mutex.lockUncancelable(st.io);
            _ = l.connections.pop();
            l.port.routes = &.{};
            l.mutex.unlock(st.io);
        }

        const mem_before = st.tracker.snapshot().tracked_memory_bytes;

        // 3a. Downgrade `allow_direct_ice: true -> false`: detaches active ICE to `.relay`, conn stays live.
        const agent1 = try ice.Agent.create(&st.budget_alloc, .ip4);
        l.mutex.lockUncancelable(st.io);
        route.ice_agent = agent1;
        route.carrier = agent1.binding();
        route.active = .direct;
        route.auto = .{ .config = .{} };
        const epoch1 = route.ice_epoch;
        l.mutex.unlock(st.io);

        try ep.registerProtocol(alpn, .{ .admission_fn = dummyAdmit, .allow_direct_ice = false });

        l.mutex.lockUncancelable(st.io);
        try std.testing.expect(route.ice_agent == null);
        try std.testing.expect(route.carrier == null);
        try std.testing.expectEqual(path.Kind.relay, route.active);
        try std.testing.expect(route.ice_epoch != epoch1);
        try std.testing.expect(!conn.closed);
        l.mutex.unlock(st.io);
        try std.testing.expectEqual(mem_before, st.tracker.snapshot().tracked_memory_bytes);
        try std.testing.expect(!st.isProtocolDirectIceAllowed(alpn));

        // 3b. Re-enable `allow_direct_ice: false -> true`, then `unregisterProtocol`: also detaches cleanly.
        try ep.registerProtocol(alpn, .{ .admission_fn = dummyAdmit, .allow_direct_ice = true });
        try std.testing.expect(st.isProtocolDirectIceAllowed(alpn));

        const agent2 = try ice.Agent.create(&st.budget_alloc, .ip4);
        l.mutex.lockUncancelable(st.io);
        route.ice_agent = agent2;
        route.carrier = agent2.binding();
        route.active = .direct;
        route.auto = .{ .config = .{} };
        const epoch2 = route.ice_epoch;
        l.mutex.unlock(st.io);

        ep.unregisterProtocol(alpn);

        l.mutex.lockUncancelable(st.io);
        try std.testing.expect(route.ice_agent == null);
        try std.testing.expect(route.carrier == null);
        try std.testing.expectEqual(path.Kind.relay, route.active);
        try std.testing.expect(route.ice_epoch != epoch2);
        try std.testing.expect(!conn.closed);
        l.mutex.unlock(st.io);
        try std.testing.expectEqual(mem_before, st.tracker.snapshot().tracked_memory_bytes);
        try std.testing.expect(!st.isProtocolDirectIceAllowed(alpn));
    }
}

test "draft2 config rejects incompatible role and static automatic path probing on ephemeral dialers" {
    const id_a = try Identity.fromSeed(@splat(0xD1));
    const id_b = (try Identity.fromSeed(@splat(0xD2))).peerId();
    var ep = try Endpoint.init(.{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer ep.deinit();

    const ip = std.Io.net.IpAddress{ .ip4 = .loopback(1) };

    // draft1 must reject explicit role.
    try std.testing.expectError(error.InvalidConfig, ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .protocol = .draft1, .role = .dialer },
        .{ .remote = id_b, .logical = ip, .role = .dialer },
    ));
    // draft2 with mismatched role must fail closed.
    try std.testing.expectError(error.InvalidConfig, ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .listener },
        .{ .remote = id_b, .logical = ip, .role = .dialer },
    ));
    try std.testing.expectError(error.InvalidConfig, ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .dialer },
        .{ .remote = id_b, .logical = ip, .role = .listener },
    ));
    // draft2 ephemeral dialer rejects static automatic path probing (no static direct UDP tuple).
    try std.testing.expectError(error.InvalidRoute, ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .dialer },
        .{ .remote = id_b, .logical = ip, .role = .dialer, .automatic = .{} },
    ));
    // draft2 ephemeral dialer ICE opt-in: IceUnavailable without ICE backend, and rejects
    // initial=.direct or automatic!=null when ICE backend is enabled.
    if (!ice.enabled) {
        try std.testing.expectError(error.IceUnavailable, ep.attachRelay(
            .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = null },
            .{ .remote = id_b, .logical = ip, .role = .dialer, .ice = .{} },
        ));
        try std.testing.expectError(error.IceUnavailable, ep.attachRelayPeers(
            .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .listener },
            &.{.{ .remote = id_b, .listen_address = ip, .dial_address = ip, .ice = .{} }},
        ));
    } else {
        try std.testing.expectError(error.InvalidRoute, ep.attachRelay(
            .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .dialer },
            .{ .remote = id_b, .logical = ip, .role = .dialer, .initial = .direct, .ice = .{} },
        ));
        try std.testing.expectError(error.InvalidRoute, ep.attachRelayPeers(
            .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .listener },
            &.{.{ .remote = id_b, .listen_address = ip, .dial_address = ip, .initial = .direct, .ice = .{} }},
        ));
        try std.testing.expectError(error.InvalidRoute, ep.attachRelayPeers(
            .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .listener },
            &.{.{ .remote = id_b, .listen_address = ip, .dial_address = ip, .automatic = .{}, .ice = .{} }},
        ));
    }
    // attachRelayPeers binds a stable listener; explicit dialer role is rejected.
    try std.testing.expectError(error.InvalidConfig, ep.attachRelayPeers(
        .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .dialer },
        &.{.{ .remote = id_b, .listen_address = ip, .dial_address = ip }},
    ));
    try std.testing.expect(ep.relayStatus() == null);

    // Truly insufficient max_queued_bytes (< probe.size = 1200) fails draft2 dialer attach
    // with ResourceExhausted and zero leaked budget (without bypassing Limits.max_queued_bytes).
    var tiny_ep = try Endpoint.init(.{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_queued_bytes = 512, .max_queued_bytes_per_stream = 512 },
    });
    defer tiny_ep.deinit();
    try std.testing.expectError(error.ResourceExhausted, tiny_ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .dialer },
        .{ .remote = id_b, .logical = ip, .role = .dialer },
    ));
    try std.testing.expectEqual(@as(usize, 0), tiny_ep.budgetSnapshot().queued_bytes);
    try std.testing.expect(tiny_ep.relayStatus() == null);

    // Server-side ephemeral route creation also fails closed with ResourceExhausted when
    // total queue budget cannot cover its pre-reserved control slot.
    const tiny_st = tiny_ep.state.?;
    const tiny_l = tiny_st.listener.?;
    tiny_l.mutex.lockUncancelable(tiny_st.io);
    defer tiny_l.mutex.unlock(tiny_st.io);
    tiny_l.active_relay_gen = 1;
    try std.testing.expectError(
        error.ResourceExhausted,
        findOrCreateEphemeralRouteLocked(tiny_st, tiny_l, id_b, 9, 1, ip, std.Io.Clock.awake.now(tiny_st.io).nanoseconds),
    );
    try std.testing.expectEqual(@as(usize, 0), tiny_ep.budgetSnapshot().queued_bytes);
    try std.testing.expectEqual(@as(usize, 0), tiny_l.ephemeral_routes.items.len);
}

test "ephemeral routes isolate interleaved delayed admissions, verify inner-vs-outer identity, prevent UDP leakage, and clear on WSS gen loss" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const srv_id = try Identity.fromSeed(@splat(0xE1));
    const dev_id = try Identity.fromSeed(@splat(0xE2));
    const rogue_id = try Identity.fromSeed(@splat(0xE3));
    const alpn = "eph-iso/v1";

    // Bind a real loopback UDP canary socket at `logical_canary`: no packet from
    // any EphemeralRelayRoute may EVER be emitted on `l.port.socket` to this address!
    const canary_sock = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{
        .mode = .dgram,
        .protocol = .udp,
    });
    defer canary_sock.close(io);
    const logical_canary = canary_sock.address;

    const Gate = struct {
        io: std.Io,
        calls: std.atomic.Value(u32) = .init(0),
        first_entered: std.Io.Event = .unset,
        release_first: std.Io.Event = .unset,

        fn admit(ctx: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            const n = self.calls.fetchAdd(1, .acq_rel);
            if (n == 0) {
                self.first_entered.set(self.io);
                self.release_first.waitUncancelable(self.io);
            }
            return .admit;
        }
    };
    var gate = Gate{ .io = io };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .dial_timeout_ms = 3000 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn, .{
        .admission_fn = Gate.admit,
        .admission_ctx = &gate,
    });

    const st = srv_ep.state.?;
    const l = st.listener.?;
    const srv_peer = srv_id.peerId();
    const dev_peer = dev_id.peerId();

    // Helper: create a standalone client QUIC SSL + DgramPair for driving handshakes directly
    // into a chosen `EphemeralRelayRoute` on `srv_ep` (simulating Relay frames with route_id=1, 2, 7).
    const ClientSim = struct {
        bundle: openssl.CertBundle,
        ctx: *c.SSL_CTX,
        pair: openssl.DgramPair,
        domain: *c.SSL,
        ssl: *c.SSL,
        peer_addr: std.Io.net.IpAddress,

        fn init(id: Identity, target: PeerId, proto: []const u8, addr: std.Io.net.IpAddress) !@This() {
            var bundle = try openssl.createSelfSignedCert(id, .{});
            errdefer bundle.deinit();
            const ctx = try openssl.createSharedClientCtx(&bundle, .{});
            errdefer c.SSL_CTX_free(ctx);
            var pair = try openssl.DgramPair.init(64 * 1024);
            errdefer pair.deinit();
            const domain = c.SSL_new_listener(ctx, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(domain);
            pair.attachToSsl(domain);
            if (c.SSL_set_blocking_mode(domain, 0) != 1) return error.OpenSslError;
            const ssl = c.SSL_new_from_listener(domain, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(ssl);
            if (c.SSL_set_blocking_mode(ssl, 0) != 1) return error.OpenSslError;
            if (c.SSL_set_default_stream_mode(ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) return error.OpenSslError;
            try openssl.setClientAlpn(ssl, proto);
            try openssl.setClientExpectedPeer(ssl, target);
            const bio_addr = try openssl.ipAddressToBioAddr(addr);
            defer c.BIO_ADDR_free(bio_addr);
            if (c.SSL_set1_initial_peer_addr(ssl, bio_addr) != 1) return error.OpenSslError;
            return .{ .bundle = bundle, .ctx = ctx, .pair = pair, .domain = domain, .ssl = ssl, .peer_addr = addr };
        }

        fn deinit(self: *@This()) void {
            c.SSL_free(self.ssl);
            c.SSL_free(self.domain);
            self.pair.deinit();
            c.SSL_CTX_free(self.ctx);
            self.bundle.deinit();
        }

        fn pumpToRoute(self: *@This(), eng: *ListenerEngine, route: *EphemeralRelayRoute, my_io: std.Io) bool {
            const rc = c.SSL_connect(self.ssl);
            _ = c.SSL_handle_events(self.domain);
            var buf: [2048]u8 = undefined;
            while (self.pair.drainDatagram(&buf)) |pkt| {
                eng.mutex.lockUncancelable(my_io);
                if (!route.detached and !route.failed and !route.revoked) {
                    route.last_activity_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                    _ = route.dgram_pair.injectDatagram(buf[0..pkt.len], route.logical) catch {};
                    eng.cond.broadcast(my_io);
                    eng.reactor_wake.signal();
                }
                eng.mutex.unlock(my_io);
            }
            while (true) {
                eng.mutex.lockUncancelable(my_io);
                const maybe_p = route.popPacket();
                eng.mutex.unlock(my_io);
                const p = maybe_p orelse break;
                _ = self.pair.injectDatagram(p.bytes[0..p.len], self.peer_addr) catch {};
            }
            return rc == 1;
        }
    };

    // Activate WSS generation 1 on listener.
    const now0 = std.Io.Clock.awake.now(io).nanoseconds;
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const r1 = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 1, 1, logical_canary, now0);
    const r2 = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 2, 1, logical_canary, now0);
    // Route 7 is owned by `dev_peer`, but `rogue_id` will attempt a handshake on it -> MUST fail closed!
    const r_mismatch = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 7, 1, logical_canary, now0);
    r1.retain();
    r2.retain();
    r_mismatch.retain();
    l.mutex.unlock(io);
    defer {
        r1.release();
        r2.release();
        r_mismatch.release();
    }

    var cli_a = try ClientSim.init(dev_id, srv_peer, alpn, logical_canary);
    defer cli_a.deinit();
    var cli_b = try ClientSim.init(dev_id, srv_peer, alpn, logical_canary);
    defer cli_b.deinit();
    var cli_rogue = try ClientSim.init(rogue_id, srv_peer, alpn, logical_canary);
    defer cli_rogue.deinit();

    // 1. Start A on route 1 FIRST so A enters the blocking admission gate; interleave B on route 2
    //    and Rogue on route 7 while A is paused in admission!
    var a_done = false;
    var b_done = false;
    var rogue_rejected = false;
    for (0..400) |_| {
        if (!a_done) a_done = cli_a.pumpToRoute(l, r1, io);
        if (gate.calls.load(.acquire) >= 1) {
            if (!b_done) b_done = cli_b.pumpToRoute(l, r2, io);
            if (!rogue_rejected) {
                _ = cli_rogue.pumpToRoute(l, r_mismatch, io);
                var ci: c.SSL_CONN_CLOSE_INFO = std.mem.zeroes(c.SSL_CONN_CLOSE_INFO);
                if (c.SSL_get_conn_close_info(cli_rogue.ssl, &ci, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1) {
                    rogue_rejected = true;
                }
            }
        }
        if (a_done and b_done and rogue_rejected) break;
        try io.sleep(.fromMilliseconds(3), .awake);
    }
    try std.testing.expect(a_done);
    try std.testing.expect(b_done);
    try std.testing.expect(rogue_rejected);

    // B (route 2) MUST be accepted while A (route 1) is STILL blocked in admission!
    var conn_b = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer conn_b.close();
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r2), conn_b.state.?.ephemeral_route);
    // Ruling 3: ephemeral route forbids ICE and reports `.relay`.
    try std.testing.expectEqual(path.Kind.relay, conn_b.pathStatus().?.active);

    // Release A's admission gate; A MUST arrive bound strictly to `r1` (never swapped with `r2`)!
    gate.release_first.set(io);
    var conn_a = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer conn_a.close();
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r1), conn_a.state.?.ephemeral_route);

    // Rogue was rejected before admission -> only 2 admission calls ever occurred (A and B).
    try std.testing.expectEqual(@as(u32, 2), gate.calls.load(.acquire));

    // Verify per-instance return routing: writing on `conn_a` drains ONLY into `r1.packets`,
    // writing on `conn_b` drains ONLY into `r2.packets`, and ZERO packets leak to UDP `canary_sock`!
    var sa = try conn_a.openStream();
    defer sa.close();
    try sa.writeAllWithOptions("from-server-to-A", .{ .timeout_ms = 1000 });

    var sb = try conn_b.openStream();
    defer sb.close();
    try sb.writeAllWithOptions("from-server-to-B", .{ .timeout_ms = 1000 });

    var r1_out_pkts: usize = 0;
    var r2_out_pkts: usize = 0;
    l.mutex.lockUncancelable(io);
    while (r1.popPacket() != null) r1_out_pkts += 1;
    while (r2.popPacket() != null) r2_out_pkts += 1;
    l.mutex.unlock(io);
    try std.testing.expect(r1_out_pkts > 0);
    try std.testing.expect(r2_out_pkts > 0);

    // Trigger WSS generation loss (`markRelayLost`): MUST detach all ephemeral routes,
    // close `conn_a` and `conn_b` with `ConnectionLost`, and emit ZERO UDP packets to `canary_sock`.
    var dummy_session = RelaySession{
        .protocol = .draft2,
        .role = .listener,
        .listener = l,
    };
    markRelayLost(st, &dummy_session, error.ConnectionLost, false);

    l.mutex.lockUncancelable(io);
    try std.testing.expectEqual(@as(usize, 0), l.ephemeral_routes.items.len);
    try std.testing.expectEqual(@as(u64, 0), l.active_relay_gen);
    l.mutex.unlock(io);
    try std.testing.expect(conn_a.isClosed());
    try std.testing.expect(conn_b.isClosed());

    // Zero UDP leakage check (both during active traffic and after route detachment/close).
    var udp_buf: [2048]u8 = undefined;
    const leaked = canary_sock.receiveTimeout(io, &udp_buf, .{
        .duration = .{ .clock = .awake, .raw = .fromMilliseconds(30) },
    });
    try std.testing.expectError(error.Timeout, leaked);
}

test "ephemeral routes reclaim garbage and uncompleted handshakes without receiving 0x04" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const srv_id = try Identity.fromSeed(@splat(0xE4));
    const dev_id = try Identity.fromSeed(@splat(0xE5));
    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .dial_timeout_ms = 120 },
    });
    defer srv_ep.deinit();

    const st = srv_ep.state.?;
    const l = st.listener.?;
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(54321) };
    const now0 = std.Io.Clock.awake.now(io).nanoseconds;

    // 1. Garbage-only ephemeral route (no valid QUIC handshake ever starts).
    // 2. Uncompleted Initial ephemeral route (client sends Initial, then disappears silently without 0x04).
    l.mutex.lockUncancelable(io);
    l.ephemeral_idle_ttl_ms = 120;
    l.active_relay_gen = 1;
    const r_garbage = try findOrCreateEphemeralRouteLocked(st, l, dev_id.peerId(), 10, 1, logical, now0);
    _ = r_garbage.dgram_pair.injectDatagram("not-a-quic-packet", logical) catch {};
    const r_quiet = try findOrCreateEphemeralRouteLocked(st, l, dev_id.peerId(), 11, 1, logical, now0);
    l.mutex.unlock(io);

    // Inject a single ClientHello Initial into `r_quiet` and never respond again.
    {
        var cli_bundle = try openssl.createSelfSignedCert(dev_id, .{});
        defer cli_bundle.deinit();
        const cli_ctx = try openssl.createSharedClientCtx(&cli_bundle, .{});
        defer c.SSL_CTX_free(cli_ctx);
        var cli_pair = try openssl.DgramPair.init(64 * 1024);
        defer cli_pair.deinit();
        const dom = c.SSL_new_listener(cli_ctx, 0).?;
        defer c.SSL_free(dom);
        cli_pair.attachToSsl(dom);
        _ = c.SSL_set_blocking_mode(dom, 0);
        const ssl = c.SSL_new_from_listener(dom, 0).?;
        defer c.SSL_free(ssl);
        _ = c.SSL_set_blocking_mode(ssl, 0);
        try openssl.setClientAlpn(ssl, "quiet/v1");
        try openssl.setClientExpectedPeer(ssl, srv_id.peerId());
        const bio_addr = try openssl.ipAddressToBioAddr(logical);
        defer c.BIO_ADDR_free(bio_addr);
        _ = c.SSL_set1_initial_peer_addr(ssl, bio_addr);
        _ = c.SSL_connect(ssl);
        _ = c.SSL_handle_events(dom);

        var buf: [2048]u8 = undefined;
        l.mutex.lockUncancelable(io);
        while (cli_pair.drainDatagram(&buf)) |pkt| {
            _ = r_quiet.dgram_pair.injectDatagram(buf[0..pkt.len], logical) catch {};
        }
        l.cond.broadcast(io);
        l.mutex.unlock(io);
    }

    // Without ever sending `0x04`, both routes MUST be reclaimed within bounded time!
    var reclaimed = false;
    for (0..80) |_| {
        l.mutex.lockUncancelable(io);
        const remaining = l.ephemeral_routes.items.len;
        const pending_n = l.pending.items.len;
        l.mutex.unlock(io);
        if (remaining == 0 and pending_n == 0) {
            reclaimed = true;
            break;
        }
        try io.sleep(.fromMilliseconds(15), .awake);
    }
    try std.testing.expect(reclaimed);
    const snap = srv_ep.budgetSnapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_handshakes);
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

test "findOrCreateEphemeralRouteLocked unwinds append OOM with zero leak and preserves subsequent route creation" {
    const io = std.testing.io;
    const srv_id = try Identity.fromSeed(@splat(0xE6));
    const dev_id = (try Identity.fromSeed(@splat(0xE7))).peerId();

    const CountingFailAlloc = struct {
        backing: std.mem.Allocator,
        fail_on_call: std.atomic.Value(usize) = .init(0), // 0 = disabled; 1 = fail 1st alloc; 2 = fail 2nd alloc
        calls: std.atomic.Value(usize) = .init(0),

        fn shouldFail(self: *@This()) bool {
            const target = self.fail_on_call.load(.acquire);
            if (target == 0) return false;
            const n = self.calls.fetchAdd(1, .acq_rel) + 1;
            return n == target;
        }
        fn alloc(ctx: *anyopaque, len: usize, align_val: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (self.shouldFail()) return null;
            return self.backing.rawAlloc(len, align_val, ret_addr);
        }
        fn resize(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (new_len > memory.len and self.shouldFail()) return false;
            return self.backing.rawResize(memory, align_val, new_len, ret_addr);
        }
        fn remap(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (new_len > memory.len and self.shouldFail()) return null;
            return self.backing.rawRemap(memory, align_val, new_len, ret_addr);
        }
        fn free(ctx: *anyopaque, memory: []u8, align_val: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(memory, align_val, ret_addr);
        }
        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
    };

    var fa = CountingFailAlloc{ .backing = std.testing.allocator };
    var ep = try Endpoint.initWithRuntime(.{ .allocator = fa.allocator(), .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        fa.fail_on_call.store(0, .release);
        ep.deinit();
    }

    const st = ep.state.?;
    const l = st.listener.?;
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(55555) };
    const now0 = std.Io.Clock.awake.now(io).nanoseconds;

    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const base_mem = st.tracker.snapshot().tracked_memory_bytes;

    // 1. Fail on allocation #1 (`alloc.create(EphemeralRelayRoute)`): exact zero leak (memory + queued_bytes).
    fa.calls.store(0, .release);
    fa.fail_on_call.store(1, .release);
    try std.testing.expectError(error.OutOfMemory, findOrCreateEphemeralRouteLocked(st, l, dev_id, 1, 1, logical, now0));
    try std.testing.expectEqual(@as(usize, 0), l.ephemeral_routes.items.len);
    try std.testing.expectEqual(base_mem, st.tracker.snapshot().tracked_memory_bytes);
    try std.testing.expectEqual(@as(usize, 0), st.tracker.snapshot().queued_bytes);

    // 2. Fail on allocation #2 (`l.ephemeral_routes.append` AFTER `r`, `DgramPair`, and `SSL_new_listener`
    //    all succeeded and `attachToSsl` transferred `ssl_bio`!): LIFO errdefer MUST free lssl, dgram_pair, r, and queued_bytes.
    fa.calls.store(0, .release);
    fa.fail_on_call.store(2, .release);
    try std.testing.expectError(error.OutOfMemory, findOrCreateEphemeralRouteLocked(st, l, dev_id, 2, 1, logical, now0));
    try std.testing.expectEqual(@as(usize, 0), l.ephemeral_routes.items.len);
    try std.testing.expectEqual(base_mem, st.tracker.snapshot().tracked_memory_bytes);
    try std.testing.expectEqual(@as(usize, 0), st.tracker.snapshot().queued_bytes);

    // 3. Lift fault: subsequent route creation MUST succeed cleanly, account control budget, and release cleanly on deinit.
    fa.fail_on_call.store(0, .release);
    const created = try findOrCreateEphemeralRouteLocked(st, l, dev_id, 42, 1, logical, now0);
    try std.testing.expectEqual(@as(u64, 42), created.route_id);
    try std.testing.expectEqual(@as(usize, 1), l.ephemeral_routes.items.len);
    try std.testing.expectEqual(probe.size, st.tracker.snapshot().queued_bytes);
    l.mutex.unlock(io);
}

test "ephemeral liveness reclaims silently vanished established client without FIN or 0x04 while keeping healthy idle stream alive" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const srv_id = try Identity.fromSeed(@splat(0xE8));
    const dev_id = try Identity.fromSeed(@splat(0xE9));
    const alpn = "eph-live/v1";
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(56789) };

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
            return .admit;
        }
    };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .dial_timeout_ms = 120 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    const st = srv_ep.state.?;
    const l = st.listener.?;
    // Shortening `Limits.dial_timeout_ms` MUST NOT arbitrarily shorten established ephemeral liveness!
    try std.testing.expectEqual(default_ephemeral_liveness_quiet_ms, l.ephemeral_liveness_quiet_ms);
    try std.testing.expectEqual(default_ephemeral_liveness_timeout_ms, l.ephemeral_liveness_timeout_ms);
    const srv_peer = srv_id.peerId();
    const dev_peer = dev_id.peerId();

    const LiveClientSim = struct {
        bundle: openssl.CertBundle,
        ctx: *c.SSL_CTX,
        pair: openssl.DgramPair,
        domain: *c.SSL,
        ssl: *c.SSL,
        peer_addr: std.Io.net.IpAddress,
        send_key: ?probe.Key = null,
        recv_key: ?probe.Key = null,
        probe_replies: usize = 0,

        fn init(id: Identity, target: PeerId, proto: []const u8, addr: std.Io.net.IpAddress) !@This() {
            var bundle = try openssl.createSelfSignedCert(id, .{});
            errdefer bundle.deinit();
            const ctx = try openssl.createSharedClientCtx(&bundle, .{});
            errdefer c.SSL_CTX_free(ctx);
            var pair = try openssl.DgramPair.init(64 * 1024);
            errdefer pair.deinit();
            const domain = c.SSL_new_listener(ctx, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(domain);
            pair.attachToSsl(domain);
            if (c.SSL_set_blocking_mode(domain, 0) != 1) return error.OpenSslError;
            const ssl = c.SSL_new_from_listener(domain, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(ssl);
            if (c.SSL_set_blocking_mode(ssl, 0) != 1) return error.OpenSslError;
            if (c.SSL_set_default_stream_mode(ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) return error.OpenSslError;
            try openssl.setClientAlpn(ssl, proto);
            try openssl.setClientExpectedPeer(ssl, target);
            const bio_addr = try openssl.ipAddressToBioAddr(addr);
            defer c.BIO_ADDR_free(bio_addr);
            if (c.SSL_set1_initial_peer_addr(ssl, bio_addr) != 1) return error.OpenSslError;
            return .{ .bundle = bundle, .ctx = ctx, .pair = pair, .domain = domain, .ssl = ssl, .peer_addr = addr };
        }

        fn deinit(self: *@This()) void {
            c.SSL_free(self.ssl);
            c.SSL_free(self.domain);
            self.pair.deinit();
            c.SSL_CTX_free(self.ctx);
            self.bundle.deinit();
        }

        fn ensureKeys(self: *@This()) void {
            if (self.send_key != null) return;
            const label = "EXPORTER-octoii-net-direct-check-v1";
            var mat: [64]u8 = undefined;
            if (c.SSL_export_keying_material(self.ssl, &mat, mat.len, label, label.len, null, 0, 1) == 1) {
                self.send_key = mat[0..32].*;
                self.recv_key = mat[32..64].*;
            }
        }

        fn pump(self: *@This(), eng: *ListenerEngine, route: *EphemeralRelayRoute, my_io: std.Io, respond_probes: bool) bool {
            const rc = c.SSL_connect(self.ssl);
            if (rc == 1) self.ensureKeys();
            _ = c.SSL_handle_events(self.domain);
            var buf: [2048]u8 = undefined;
            while (self.pair.drainDatagram(&buf)) |pkt| {
                const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                eng.mutex.lockUncancelable(my_io);
                if (!route.detached and !route.failed and !route.revoked) {
                    if (route.liveness_state == .idle) route.last_activity_ns = now_ns;
                    _ = route.dgram_pair.injectDatagram(buf[0..pkt.len], route.logical) catch {};
                    eng.cond.broadcast(my_io);
                    eng.reactor_wake.signal();
                }
                eng.mutex.unlock(my_io);
            }
            while (true) {
                var is_ctrl = false;
                var ctrl_tx: probe.Tx = @splat(0);
                var timeout_ns: i96 = 0;
                eng.mutex.lockUncancelable(my_io);
                const maybe_p: ?path.Packet = if (route.popControlPacket()) |cp| blk: {
                    is_ctrl = true;
                    ctrl_tx = route.liveness_tx;
                    timeout_ns = @as(i96, eng.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms;
                    break :blk cp;
                } else route.popPacket();
                eng.mutex.unlock(my_io);
                const p = maybe_p orelse break;
                const now_send = std.Io.Clock.awake.now(my_io).nanoseconds;
                if (is_ctrl) {
                    eng.mutex.lockUncancelable(my_io);
                    if (now_send >= p.expires) {
                        route.cancelQueuedLivenessLocked(ctrl_tx);
                    } else {
                        route.confirmLivenessSentLocked(ctrl_tx, now_send, timeout_ns);
                    }
                    eng.reactor_wake.signal();
                    eng.mutex.unlock(my_io);
                    if (now_send >= p.expires) continue;
                }
                const data = p.bytes[0..p.len];
                if (probe.isProbe(data)) {
                    if (respond_probes) {
                        if (self.recv_key) |rk| {
                            if (probe.verify(data, rk)) |msg| {
                                if (msg.kind == .request) {
                                    var reply: [probe.size]u8 = undefined;
                                    probe.success(&reply, msg.tx, self.send_key.?, self.peer_addr);
                                    const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                                    eng.mutex.lockUncancelable(my_io);
                                    handleEphemeralProbeLocked(eng, route, &reply, now_ns);
                                    eng.reactor_wake.signal();
                                    eng.mutex.unlock(my_io);
                                    self.probe_replies += 1;
                                }
                            }
                        }
                    }
                    continue;
                }
                _ = self.pair.injectDatagram(data, self.peer_addr) catch {};
            }
            return rc == 1;
        }
    };

    const now0 = std.Io.Clock.awake.now(io).nanoseconds;
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const r_idle = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 101, 1, logical, now0);
    const r_dead = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 102, 1, logical, now0);
    r_idle.retain();
    r_dead.retain();
    l.mutex.unlock(io);
    defer {
        r_idle.release();
        r_dead.release();
    }

    var cli_idle = try LiveClientSim.init(dev_id, srv_peer, alpn, logical);
    defer cli_idle.deinit();
    var cli_dead = try LiveClientSim.init(dev_id, srv_peer, alpn, logical);
    defer cli_dead.deinit();

    // Handshake both clients on route 101 (healthy idle) and route 102 (will silently vanish).
    var idle_ok = false;
    var dead_ok = false;
    for (0..300) |_| {
        if (!idle_ok) idle_ok = cli_idle.pump(l, r_idle, io, true);
        if (!dead_ok) dead_ok = cli_dead.pump(l, r_dead, io, true);
        if (idle_ok and dead_ok) break;
        try io.sleep(.fromMilliseconds(3), .awake);
    }
    try std.testing.expect(idle_ok and dead_ok);

    var c1 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer c1.close();
    var c2 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer c2.close();
    const conn_idle = if (c1.state.?.ephemeral_route == r_idle) &c1 else &c2;
    const conn_dead = if (c1.state.?.ephemeral_route == r_dead) &c1 else &c2;

    // Open a stream on the healthy idle client (no application traffic during the idle window!).
    const cli_idle_stream = c.SSL_new_stream(cli_idle.ssl, c.SSL_STREAM_FLAG_NO_BLOCK).?;
    defer c.SSL_free(cli_idle_stream);
    var wrote: usize = 0;
    try std.testing.expectEqual(@as(c_int, 1), c.SSL_write_ex(cli_idle_stream, "hi", 2, &wrote));
    for (0..50) |_| {
        _ = cli_idle.pump(l, r_idle, io, true);
        try io.sleep(.fromMilliseconds(2), .awake);
    }
    var srv_idle_stream = try conn_idle.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer srv_idle_stream.close();
    var init_buf: [2]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 2), try srv_idle_stream.readWithOptions(&init_buf, .{ .timeout_ms = 1000 }));
    try std.testing.expectEqualStrings("hi", &init_buf);

    // Configure short test liveness cadence on ListenerEngine (independent of dial_timeout_ms).
    l.mutex.lockUncancelable(io);
    l.ephemeral_liveness_quiet_ms = 120;
    l.ephemeral_liveness_timeout_ms = 140;
    l.mutex.unlock(io);

    // Phase A (Saturated data budget regression):
    // Both `r_idle` and `r_dead` hold pre-reserved `probe.size` (1200B) control slots accounted in
    // `st.tracker.queued_bytes`. Saturating 100% of ALL remaining `max_queued_bytes` for 90 rounds * 5ms
    // (450ms >> quiet + timeout) MUST NOT block `r_idle`'s pre-reserved control probes or falsely kill `conn_idle`!
    try std.testing.expect(st.tracker.snapshot().queued_bytes >= 2 * probe.size);
    const room = st.limits.max_queued_bytes - st.tracker.snapshot().queued_bytes;
    try std.testing.expect(st.tracker.tryReservePacket(room));
    var room_held = true;
    defer if (room_held) st.tracker.releasePacket(room);

    for (0..90) |_| {
        _ = cli_idle.pump(l, r_idle, io, true);
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(!conn_idle.isClosed());
    // Pre-reserved control slot enabled live probing even while data budget was 100% saturated!
    try std.testing.expect(cli_idle.probe_replies >= 2);

    // Release saturated data budget.
    st.tracker.releasePacket(room);
    room_held = false;

    // Phase B (Queued-in-memory expiry BEFORE WSS write):
    // Wait until a control probe is queued, force it expired before draining to WSS, and verify
    // it cleanly returns to `.idle` without closing `conn_idle`.
    var saw_queued = false;
    for (0..60) |_| {
        l.mutex.lockUncancelable(io);
        if (r_idle.liveness_state == .queued and r_idle.liveness_pending_pkt != null) {
            r_idle.liveness_pending_pkt.?.expires = std.Io.Clock.awake.now(io).nanoseconds - 1;
            l.reactor_wake.signal();
            saw_queued = true;
            l.mutex.unlock(io);
            break;
        }
        l.mutex.unlock(io);
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(saw_queued);
    // Let listenerLoop tick and expire the unsent control packet.
    try io.sleep(.fromMilliseconds(20), .awake);
    try std.testing.expect(!conn_idle.isClosed());

    // Phase C (Actual WSS transmission):
    // - `cli_dead` silently vanishes (NO FIN, NO CONNECTION_CLOSE, ZERO 0x04); its control probes
    //   are drained to WSS (`confirmLivenessSentLocked`), dropped at the dead peer, and a forged
    //   wrong-key probe reply is injected -> `r_dead` MUST be reclaimed in bounded time and refund its 1200B slot!
    // - `cli_idle` sends ZERO application bytes while answering probes -> stays 100% alive!
    const replies_before_c = cli_idle.probe_replies;
    var dead_reclaimed = false;
    var injected_forged = false;
    const wait_start = std.Io.Clock.awake.now(io).nanoseconds;
    while (std.Io.Clock.awake.now(io).nanoseconds - wait_start < 700 * std.time.ns_per_ms) {
        _ = cli_idle.pump(l, r_idle, io, true);

        // Simulate `runRelayLink` writing `r_dead`'s control probe to WSS (without any reply or 0x04).
        l.mutex.lockUncancelable(io);
        if (r_dead.popControlPacket()) |cp| {
            const now_s = std.Io.Clock.awake.now(io).nanoseconds;
            if (now_s < cp.expires) {
                r_dead.confirmLivenessSentLocked(r_dead.liveness_tx, now_s, @as(i96, l.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms);
                l.reactor_wake.signal();
            }
        }
        if (!injected_forged and r_dead.liveness_state == .sent) {
            var forged: [probe.size]u8 = undefined;
            const wrong_key: probe.Key = @splat(0xFF);
            probe.success(&forged, r_dead.liveness_tx, wrong_key, logical);
            handleEphemeralProbeLocked(l, r_dead, &forged, std.Io.Clock.awake.now(io).nanoseconds);
            injected_forged = true;
        }
        const eph_count = l.ephemeral_routes.items.len;
        l.mutex.unlock(io);

        if (eph_count == 1 and conn_dead.isClosed()) {
            dead_reclaimed = true;
        }
        try io.sleep(.fromMilliseconds(5), .awake);
    }

    try std.testing.expect(injected_forged);
    try std.testing.expect(dead_reclaimed);
    try std.testing.expect(cli_idle.probe_replies >= replies_before_c + 2);
    try std.testing.expect(conn_dead.isClosed());
    try std.testing.expect(!conn_idle.isClosed());
    // Reclaiming `r_dead` immediately refunded its 1200B pre-reserved control slot, leaving only `r_idle`'s 1200B.
    try std.testing.expectEqual(@as(usize, 0), r_dead.control_reserved_bytes);
    try std.testing.expectEqual(probe.size, st.tracker.snapshot().queued_bytes);

    // Prove the healthy idle stream still delivers application bytes cleanly after saturation,
    // queue expiry, and > 700ms of silence!
    try srv_idle_stream.writeAllWithOptions("still-alive", .{ .timeout_ms = 1000 });
    var got_buf: [11]u8 = undefined;
    var got_len: usize = 0;
    for (0..100) |_| {
        _ = cli_idle.pump(l, r_idle, io, true);
        var rbytes: usize = 0;
        if (c.SSL_read_ex(cli_idle_stream, got_buf[got_len..].ptr, got_buf.len - got_len, &rbytes) == 1) {
            got_len += rbytes;
            if (got_len == got_buf.len) break;
        }
        try io.sleep(.fromMilliseconds(3), .awake);
    }
    try std.testing.expectEqualStrings("still-alive", got_buf[0..got_len]);
}

test "ephemeral route with multiple connections keeps survivor alive on close and refunds queued control slot on gen loss" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    const srv_id = try Identity.fromSeed(@splat(0xEA));
    const dev_id = try Identity.fromSeed(@splat(0xEB));
    const alpn = "eph-multi/v1";
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(57890) };

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
            return .admit;
        }
    };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    const st = srv_ep.state.?;
    const l = st.listener.?;
    const now0 = std.Io.Clock.awake.now(io).nanoseconds;
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    l.ephemeral_liveness_quiet_ms = 100;
    l.ephemeral_liveness_timeout_ms = 150;
    const r = try findOrCreateEphemeralRouteLocked(st, l, dev_id.peerId(), 201, 1, logical, now0);
    r.retain();
    l.mutex.unlock(io);
    defer r.release();

    // Two distinct QUIC connections from the same ephemeral dialer sharing route `r`.
    var bundle = try openssl.createSelfSignedCert(dev_id, .{});
    defer bundle.deinit();
    const ctx = try openssl.createSharedClientCtx(&bundle, .{});
    defer c.SSL_CTX_free(ctx);
    var pair = try openssl.DgramPair.init(128 * 1024);
    defer pair.deinit();
    const dom = c.SSL_new_listener(ctx, 0).?;
    defer c.SSL_free(dom);
    pair.attachToSsl(dom);
    _ = c.SSL_set_blocking_mode(dom, 0);

    var ssls: [2]*c.SSL = undefined;
    const bio_addr = try openssl.ipAddressToBioAddr(logical);
    defer c.BIO_ADDR_free(bio_addr);
    for (0..2) |idx| {
        ssls[idx] = c.SSL_new_from_listener(dom, 0).?;
        _ = c.SSL_set_blocking_mode(ssls[idx], 0);
        _ = c.SSL_set_default_stream_mode(ssls[idx], c.SSL_DEFAULT_STREAM_MODE_NONE);
        try openssl.setClientAlpn(ssls[idx], alpn);
        try openssl.setClientExpectedPeer(ssls[idx], srv_id.peerId());
        _ = c.SSL_set1_initial_peer_addr(ssls[idx], bio_addr);
    }
    defer {
        c.SSL_free(ssls[0]);
        c.SSL_free(ssls[1]);
    }

    var done = [2]bool{ false, false };
    var keys_s: [2]?probe.Key = .{ null, null };
    var keys_r: [2]?probe.Key = .{ null, null };
    const pumpBoth = struct {
        fn run(
            my_io: std.Io,
            eng: *ListenerEngine,
            route: *EphemeralRelayRoute,
            d_ssl: *c.SSL,
            p: *openssl.DgramPair,
            c_ssls: [2]*c.SSL,
            d_done: *[2]bool,
            ks: *[2]?probe.Key,
            kr: *[2]?probe.Key,
            addr: std.Io.net.IpAddress,
            answer_probes: bool,
        ) usize {
            var replies: usize = 0;
            for (0..2) |i| {
                if (!d_done[i]) {
                    if (c.SSL_connect(c_ssls[i]) == 1) {
                        d_done[i] = true;
                        const label = "EXPORTER-octoii-net-direct-check-v1";
                        var mat: [64]u8 = undefined;
                        if (c.SSL_export_keying_material(c_ssls[i], &mat, mat.len, label, label.len, null, 0, 1) == 1) {
                            ks[i] = mat[0..32].*;
                            kr[i] = mat[32..64].*;
                        }
                    }
                }
            }
            _ = c.SSL_handle_events(d_ssl);
            var buf: [2048]u8 = undefined;
            while (p.drainDatagram(&buf)) |pkt| {
                const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                eng.mutex.lockUncancelable(my_io);
                if (!route.detached and !route.failed and !route.revoked) {
                    if (route.liveness_state == .idle) route.last_activity_ns = now_ns;
                    _ = route.dgram_pair.injectDatagram(buf[0..pkt.len], route.logical) catch {};
                    eng.cond.broadcast(my_io);
                    eng.reactor_wake.signal();
                }
                eng.mutex.unlock(my_io);
            }
            while (true) {
                var is_ctrl = false;
                var ctrl_tx: probe.Tx = @splat(0);
                var timeout_ns: i96 = 0;
                eng.mutex.lockUncancelable(my_io);
                const maybe_p: ?path.Packet = if (route.popControlPacket()) |cp| blk: {
                    is_ctrl = true;
                    ctrl_tx = route.liveness_tx;
                    timeout_ns = @as(i96, eng.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms;
                    break :blk cp;
                } else route.popPacket();
                eng.mutex.unlock(my_io);
                const pkt = maybe_p orelse break;
                const data = pkt.bytes[0..pkt.len];
                if (is_ctrl) {
                    const now_s = std.Io.Clock.awake.now(my_io).nanoseconds;
                    eng.mutex.lockUncancelable(my_io);
                    route.confirmLivenessSentLocked(ctrl_tx, now_s, timeout_ns);
                    eng.mutex.unlock(my_io);
                    if (answer_probes) {
                        for (0..2) |ai| {
                            if (kr[ai]) |rk| {
                                if (probe.verify(data, rk)) |msg| {
                                    if (msg.kind == .request) {
                                        var reply: [probe.size]u8 = undefined;
                                        probe.success(&reply, msg.tx, ks[ai].?, addr);
                                        eng.mutex.lockUncancelable(my_io);
                                        handleEphemeralProbeLocked(eng, route, &reply, std.Io.Clock.awake.now(my_io).nanoseconds);
                                        eng.mutex.unlock(my_io);
                                        replies += 1;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }
                _ = p.injectDatagram(data, addr) catch {};
            }
            return replies;
        }
    }.run;

    for (0..300) |_| {
        _ = pumpBoth(io, l, r, dom, &pair, ssls, &done, &keys_s, &keys_r, logical, false);
        if (done[0] and done[1]) break;
        try io.sleep(.fromMilliseconds(3), .awake);
    }
    try std.testing.expect(done[0] and done[1]);

    var conn1 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer conn1.close();
    var conn2 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer conn2.close();

    // Wait until a liveness probe is queued on `r`, record which connection signed it, and close THAT connection!
    var closing_first = true;
    var queued = false;
    for (0..80) |_| {
        l.mutex.lockUncancelable(io);
        if (r.liveness_state == .queued and r.liveness_pending_pkt != null) {
            closing_first = (r.liveness_conn == conn1.state.?);
            queued = true;
            l.mutex.unlock(io);
            break;
        }
        l.mutex.unlock(io);
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(queued);
    try std.testing.expect(st.tracker.snapshot().queued_bytes >= probe.size);

    const closed_ptr = if (closing_first) conn1.state.? else conn2.state.?;
    const survivor = if (closing_first) &conn2 else &conn1;
    if (closing_first) conn1.close() else conn2.close();

    // Closing the signing connection must reset & refund its control slot while keeping survivor alive!
    // (`listenerLoop` may immediately re-queue a fresh probe signed by `survivor`.)
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expect(r.liveness_conn != closed_ptr);
        if (r.liveness_state != .idle) {
            try std.testing.expectEqual(survivor.state.?, r.liveness_conn.?);
        } else {
            try std.testing.expect(r.liveness_pending_pkt == null);
        }
    }
    try std.testing.expect(!survivor.isClosed());

    // Survivor takes over liveness probes using its OWN TLS keys across multiple intervals!
    var survivor_replies: usize = 0;
    const surv_start = std.Io.Clock.awake.now(io).nanoseconds;
    while (std.Io.Clock.awake.now(io).nanoseconds - surv_start < 400 * std.time.ns_per_ms) {
        survivor_replies += pumpBoth(io, l, r, dom, &pair, ssls, &done, &keys_s, &keys_r, logical, true);
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expect(survivor_replies >= 1);
    try std.testing.expect(!survivor.isClosed());

    // Finally, wait for a queued control slot and trigger WSS generation loss -> queued_bytes MUST return to 0!
    for (0..80) |_| {
        l.mutex.lockUncancelable(io);
        const has_ctrl = (r.liveness_pending_pkt != null);
        l.mutex.unlock(io);
        if (has_ctrl) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    var dummy_session = RelaySession{
        .protocol = .draft2,
        .role = .listener,
        .listener = l,
    };
    markRelayLost(st, &dummy_session, error.ConnectionLost, false);

    try std.testing.expect(survivor.isClosed());
    try std.testing.expectEqual(@as(usize, 0), st.tracker.snapshot().queued_bytes);
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 0), l.ephemeral_routes.items.len);
    }
}

test "ephemeral ICE per-instance isolation: A direct + B relay, cross-key rejection, probe separation, WSS loss survival without gen-2 reattach, and direct-failure ConnectionLost" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xE1));
    const dev_id = try Identity.fromSeed(@splat(0xE2));
    const alpn = "/octoii/eph-ice-iso/1";

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
            return .admit;
        }
    };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    const st = srv_ep.state.?;
    const l = st.listener.?;
    const dev_peer = dev_id.peerId();
    const srv_peer = srv_id.peerId();
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(47111) };

    const MemPipe = struct {
        const Slot = struct { buf: [2048]u8 = undefined, len: usize = 0 };
        const Queue = struct {
            items: [32]Slot = undefined,
            head: usize = 0,
            count: usize = 0,
            total_pushed: usize = 0,

            fn push(self: *@This(), data: []const u8) void {
                if (data.len == 0 or data.len > 2048 or self.count == self.items.len) return;
                const s = &self.items[(self.head + self.count) % self.items.len];
                @memcpy(s.buf[0..data.len], data);
                s.len = data.len;
                self.count += 1;
                self.total_pushed += 1;
            }

            fn pop(self: *@This(), out: []u8) ?usize {
                if (self.count == 0) return null;
                const s = &self.items[self.head];
                self.head = (self.head + 1) % self.items.len;
                self.count -= 1;
                @memcpy(out[0..s.len], s.buf[0..s.len]);
                return s.len;
            }
        };

        srv_to_cli: Queue = .{},
        cli_to_srv: Queue = .{},
        blackhole: std.atomic.Value(bool) = .init(false),

        fn sendFromServer(raw: *anyopaque, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (self.blackhole.load(.acquire)) return;
            self.srv_to_cli.push(data);
        }
        fn recvAtServer(raw: *anyopaque, out: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            return self.cli_to_srv.pop(out);
        }
        fn serverCarrier(self: *@This()) path.Carrier {
            return .{ .context = self, .send = sendFromServer, .receive = recvAtServer };
        }
    };

    const SimCli = struct {
        bundle: openssl.CertBundle,
        ctx: *c.SSL_CTX,
        pair: openssl.DgramPair,
        domain: *c.SSL,
        ssl: *c.SSL,
        addr: std.Io.net.IpAddress,
        send_key: ?probe.Key = null,
        recv_key: ?probe.Key = null,
        use_direct: bool = false,
        pipe: ?*MemPipe = null,
        direct_probes_rx: usize = 0,
        relay_probes_rx: usize = 0,

        fn init(id: Identity, target: PeerId, proto: []const u8, addr: std.Io.net.IpAddress) !@This() {
            var bundle = try openssl.createSelfSignedCert(id, .{});
            errdefer bundle.deinit();
            const ctx = try openssl.createSharedClientCtx(&bundle, .{});
            errdefer c.SSL_CTX_free(ctx);
            var pair = try openssl.DgramPair.init(64 * 1024);
            errdefer pair.deinit();
            const domain = c.SSL_new_listener(ctx, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(domain);
            pair.attachToSsl(domain);
            if (c.SSL_set_blocking_mode(domain, 0) != 1) return error.OpenSslError;
            const ssl = c.SSL_new_from_listener(domain, 0) orelse return error.OpenSslError;
            errdefer c.SSL_free(ssl);
            if (c.SSL_set_blocking_mode(ssl, 0) != 1) return error.OpenSslError;
            if (c.SSL_set_default_stream_mode(ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) return error.OpenSslError;
            try openssl.setClientAlpn(ssl, proto);
            try openssl.setClientExpectedPeer(ssl, target);
            const bio_addr = try openssl.ipAddressToBioAddr(addr);
            defer c.BIO_ADDR_free(bio_addr);
            if (c.SSL_set1_initial_peer_addr(ssl, bio_addr) != 1) return error.OpenSslError;
            return .{ .bundle = bundle, .ctx = ctx, .pair = pair, .domain = domain, .ssl = ssl, .addr = addr };
        }

        fn deinit(self: *@This()) void {
            c.SSL_free(self.ssl);
            c.SSL_free(self.domain);
            self.pair.deinit();
            c.SSL_CTX_free(self.ctx);
            self.bundle.deinit();
        }

        fn ensureKeys(self: *@This()) void {
            if (self.send_key != null) return;
            const label = "EXPORTER-octoii-net-direct-check-v1";
            var mat: [64]u8 = undefined;
            if (c.SSL_export_keying_material(self.ssl, &mat, mat.len, label, label.len, null, 0, 1) == 1) {
                self.send_key = mat[0..32].*;
                self.recv_key = mat[32..64].*;
            }
        }

        fn pump(self: *@This(), eng: *ListenerEngine, route: *EphemeralRelayRoute, my_io: std.Io, relay_up: bool) bool {
            const rc = c.SSL_connect(self.ssl);
            if (rc == 1) self.ensureKeys();
            _ = c.SSL_handle_events(self.domain);

            // Outgoing client -> server
            var buf: [2048]u8 = undefined;
            while (self.pair.drainDatagram(&buf)) |pkt| {
                if (self.use_direct) {
                    if (self.pipe) |p| {
                        if (!p.blackhole.load(.acquire)) p.cli_to_srv.push(buf[0..pkt.len]);
                    }
                } else if (relay_up) {
                    const now_ns = std.Io.Clock.awake.now(my_io).nanoseconds;
                    eng.mutex.lockUncancelable(my_io);
                    if (route.receiveRelay()) {
                        if (route.liveness_state == .idle) route.last_activity_ns = now_ns;
                        _ = route.dgram_pair.injectDatagram(buf[0..pkt.len], route.logical) catch {};
                        eng.cond.broadcast(my_io);
                        eng.reactor_wake.signal();
                    }
                    eng.mutex.unlock(my_io);
                }
            }

            // Incoming server -> client via direct pipe
            if (self.pipe) |p| {
                while (p.srv_to_cli.pop(&buf)) |n| {
                    const data = buf[0..n];
                    if (probe.isProbe(data)) {
                        self.direct_probes_rx += 1;
                        if (self.recv_key) |rk| {
                            if (probe.verify(data, rk)) |msg| {
                                if (msg.kind == .request and !p.blackhole.load(.acquire)) {
                                    var rep: [probe.size]u8 = undefined;
                                    probe.success(&rep, msg.tx, self.send_key.?, self.addr);
                                    p.cli_to_srv.push(&rep);
                                }
                            }
                        }
                    } else {
                        _ = self.pair.injectDatagram(data, self.addr) catch {};
                    }
                }
            }

            // Incoming server -> client via Relay
            if (relay_up) {
                while (true) {
                    var is_ctrl = false;
                    var ctrl_tx: probe.Tx = @splat(0);
                    var timeout_ns: i96 = 0;
                    eng.mutex.lockUncancelable(my_io);
                    const maybe_p: ?path.Packet = if (route.popControlPacket()) |cp| blk: {
                        is_ctrl = true;
                        ctrl_tx = route.liveness_tx;
                        timeout_ns = @as(i96, eng.ephemeral_liveness_timeout_ms) * std.time.ns_per_ms;
                        break :blk cp;
                    } else route.popPacket();
                    eng.mutex.unlock(my_io);
                    const pkt = maybe_p orelse break;
                    if (is_ctrl) {
                        eng.mutex.lockUncancelable(my_io);
                        route.confirmLivenessSentLocked(ctrl_tx, std.Io.Clock.awake.now(my_io).nanoseconds, timeout_ns);
                        eng.mutex.unlock(my_io);
                    }
                    const data = pkt.bytes[0..pkt.len];
                    if (probe.isProbe(data)) {
                        self.relay_probes_rx += 1;
                        if (self.recv_key) |rk| {
                            if (probe.verify(data, rk)) |msg| {
                                if (msg.kind == .request) {
                                    var rep: [probe.size]u8 = undefined;
                                    probe.success(&rep, msg.tx, self.send_key.?, self.addr);
                                    eng.mutex.lockUncancelable(my_io);
                                    handleEphemeralProbeLocked(eng, route, &rep, std.Io.Clock.awake.now(my_io).nanoseconds);
                                    eng.mutex.unlock(my_io);
                                }
                            }
                        }
                    } else {
                        _ = self.pair.injectDatagram(data, self.addr) catch {};
                    }
                }
            }
            return rc == 1;
        }
    };

    // Create two isolated ephemeral routes for the SAME PeerId (`dev_peer`) on wss_gen = 1.
    const checks = adaptive.Config{
        .interval_ms = 50,
        .timeout_ms = 50,
        .min_dwell_ms = 50,
        .promote_after = 2,
        .fail_after = 2,
    };
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    l.ephemeral_liveness_quiet_ms = 80;
    l.ephemeral_liveness_timeout_ms = 300;
    const now0 = std.Io.Clock.awake.now(io).nanoseconds;
    const r_a = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 10, 1, logical, now0);
    r_a.ice_checks = checks;
    const r_b = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 20, 1, logical, now0);
    r_b.ice_checks = checks;
    l.mutex.unlock(io);

    var cli_a = try SimCli.init(dev_id, srv_peer, alpn, logical);
    defer cli_a.deinit();
    var cli_b = try SimCli.init(dev_id, srv_peer, alpn, logical);
    defer cli_b.deinit();

    var a_done = false;
    var b_done = false;
    for (0..300) |_| {
        if (cli_a.pump(l, r_a, io, true)) a_done = true;
        if (cli_b.pump(l, r_b, io, true)) b_done = true;
        if (a_done and b_done) break;
        try io.sleep(.fromMilliseconds(3), .awake);
    }
    try std.testing.expect(a_done and b_done);

    var c1 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer c1.close();
    var c2 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer c2.close();
    const conn_a = if (c1.state.?.ephemeral_route == r_a) &c1 else &c2;
    const conn_b = if (c1.state.?.ephemeral_route == r_b) &c1 else &c2;
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r_a), conn_a.state.?.ephemeral_route);
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r_b), conn_b.state.?.ephemeral_route);

    // 1. Cross-key rejection test: install direct pipe ONLY on `r_a`, inject a probe signed by `cli_b`'s keys
    //    into `r_a`'s direct carrier -> `r_a` MUST ignore it (zero replies, stays `.relay`)!
    var pipe_a = MemPipe{};
    cli_a.pipe = &pipe_a;
    l.mutex.lockUncancelable(io);
    r_a.carrier = pipe_a.serverCarrier();
    r_a.auto = .{ .config = checks };
    l.mutex.unlock(io);

    {
        const forged_tx: probe.Tx = @splat(0x77);
        var forged_req: [probe.size]u8 = undefined;
        probe.request(&forged_req, forged_tx, cli_b.send_key.?);
        pipe_a.cli_to_srv.push(&forged_req);
        try io.sleep(.fromMilliseconds(15), .awake);
        // `r_a` MUST NOT reply to `cli_b`'s probe (zero cross-instance key reuse).
        var tmp: [2048]u8 = undefined;
        while (pipe_a.srv_to_cli.pop(&tmp)) |n| {
            if (probe.isProbe(tmp[0..n])) {
                if (probe.verify(tmp[0..n], cli_b.recv_key.?)) |m| {
                    try std.testing.expect(!std.crypto.timing_safe.eql(probe.Tx, m.tx, forged_tx));
                }
            }
        }
    }

    // 2. Drive `r_a` direct probes to promotion while `r_b` stays on `.relay`!
    for (0..120) |_| {
        _ = cli_a.pump(l, r_a, io, true);
        _ = cli_b.pump(l, r_b, io, true);
        if (conn_a.pathStatus().?.active == .direct) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    const st_a = conn_a.pathStatus().?;
    const st_b = conn_b.pathStatus().?;
    try std.testing.expectEqual(path.Kind.direct, st_a.active);
    try std.testing.expectEqual(adaptive.Reason.direct_validated, st_a.reason);
    try std.testing.expectEqual(@as(u64, 1), st_a.switches);
    try std.testing.expectEqual(path.Kind.relay, st_b.active);
    try std.testing.expectEqual(@as(u64, 0), st_b.switches);
    try std.testing.expect(cli_a.direct_probes_rx >= 2);

    // 3. Switch `cli_a` outgoing to direct and verify Relay liveness probes ONLY run on `r_b`,
    //    NEVER on `r_a` while `r_a` is `.direct`!
    cli_a.use_direct = true;
    const a_relay_probes_before = cli_a.relay_probes_rx;
    const b_relay_probes_before = cli_b.relay_probes_rx;
    for (0..40) |_| {
        _ = cli_a.pump(l, r_a, io, true);
        _ = cli_b.pump(l, r_b, io, true);
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expectEqual(a_relay_probes_before, cli_a.relay_probes_rx);
    try std.testing.expect(cli_b.relay_probes_rx > b_relay_probes_before);

    // 4. Relay WSS disconnect (`markRelayLost`):
    //    - `r_b` (`.relay`) MUST close immediately with ConnectionLost and be removed.
    //    - `r_a` (validated `.direct`) MUST SURVIVE with `relay_failed = true`, `wss_gen = 0`,
    //      `control_reserved_bytes = 0`, and continue exchanging QUIC stream data over `pipe_a`!
    var dummy_session = RelaySession{
        .protocol = .draft2,
        .role = .listener,
        .listener = l,
    };
    markRelayLost(st, &dummy_session, error.ConnectionLost, false);

    try std.testing.expect(conn_b.isClosed());
    try std.testing.expect(!conn_a.isClosed());
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 1), l.ephemeral_routes.items.len);
        try std.testing.expectEqual(r_a, l.ephemeral_routes.items[0]);
        try std.testing.expect(r_a.relay_failed);
        try std.testing.expectEqual(@as(u64, 0), r_a.wss_gen);
        try std.testing.expectEqual(@as(usize, 0), r_a.control_reserved_bytes);
    }

    // Simulate Relay restart (`active_relay_gen = 2`): old `r_a` MUST NOT match gen 2,
    // and creating `(dev_peer, route_id = 10, wss_gen = 2)` creates a brand-new distinct route!
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        l.active_relay_gen = 2;
        try std.testing.expect(findExistingEphemeralRouteLocked(l, dev_peer, 10, 2) == null);
        const r_a_gen2 = try findOrCreateEphemeralRouteLocked(st, l, dev_peer, 10, 2, logical, std.Io.Clock.awake.now(io).nanoseconds);
        try std.testing.expect(r_a_gen2 != r_a);
        // Clean up `r_a_gen2` before checking final budget later.
        r_a_gen2.failed = true;
    }

    // Exchange real QUIC stream data on surviving direct `conn_a` while Relay is down / restarted!
    const cli_stream = c.SSL_new_stream(cli_a.ssl, c.SSL_STREAM_FLAG_NO_BLOCK) orelse return error.OpenSslError;
    defer c.SSL_free(cli_stream);
    const payload = "direct-survives-wss-loss!";
    var wrote_cli: usize = 0;
    for (0..80) |_| {
        if (wrote_cli == 0) {
            var w: usize = 0;
            if (c.SSL_write_ex(cli_stream, payload.ptr, payload.len, &w) == 1) wrote_cli = w;
        }
        _ = cli_a.pump(l, r_a, io, false);
        if (wrote_cli == payload.len) break;
        try io.sleep(.fromMilliseconds(3), .awake);
    }
    try std.testing.expectEqual(payload.len, wrote_cli);
    var srv_stream = try conn_a.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer srv_stream.close();
    var rbuf: [64]u8 = undefined;
    var got: usize = 0;
    for (0..80) |_| {
        _ = cli_a.pump(l, r_a, io, false);
        const n = srv_stream.readWithOptions(rbuf[got..], .{ .timeout_ms = 20 }) catch |err| switch (err) {
            error.DeadlineExceeded => 0,
            else => return err,
        };
        got += n;
        if (got == payload.len) break;
    }
    try std.testing.expectEqualStrings(payload, rbuf[0..got]);

    // 5. Break direct carrier (`pipe_a.blackhole = true`) while `r_a.relay_failed == true`:
    //    `r_a` MUST hit `.fallback`, terminate `conn_a` with `error.ConnectionLost` (NO replay
    //    onto gen-2 Relay!), reap `r_a`, and refund all timers & queue budget to 0!
    pipe_a.blackhole.store(true, .release);
    for (0..120) |_| {
        if (conn_a.isClosed()) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(conn_a.isClosed());
    try std.testing.expectEqual(@as(?anyerror, error.ConnectionLost), conn_a.state.?.terminal_err);

    // Wait briefly for `tickEphemeralRoutesLocked` to reap both `r_a` and `r_a_gen2`.
    for (0..40) |_| {
        l.mutex.lockUncancelable(io);
        const rem = l.ephemeral_routes.items.len;
        l.mutex.unlock(io);
        if (rem == 0) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 0), l.ephemeral_routes.items.len);
    }
    try std.testing.expectEqual(@as(usize, 0), st.tracker.snapshot().queued_bytes);
    try std.testing.expectEqual(@as(u32, 0), st.tracker.snapshot().active_timers);
}

test "ephemeral ICE real libjuice: Stage 4B multi-conn policy, dynamic registerProtocol detach, single-side networkChanged renegotiation, and revokePeer isolation" {
    if (!ice.enabled) return error.SkipZigTest;
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xF1));
    const dev_id = try Identity.fromSeed(@splat(0xF2));
    const other_id = try Identity.fromSeed(@splat(0xF3));
    const alpn_main = "/octoii/eph-ice-main/1";
    const alpn_alt = "/octoii/eph-ice-alt/1";

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
            return .admit;
        }
    };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 12, .max_connections = 12, .max_timers = 32 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn_main, .{ .admission_fn = AdmitAll.admit, .allow_direct_ice = true });
    try srv_ep.registerProtocol(alpn_alt, .{ .admission_fn = AdmitAll.admit, .allow_direct_ice = true });

    var cli_a_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = dev_id,
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer cli_a_ep.deinit();
    var cli_b_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = dev_id,
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer cli_b_ep.deinit();
    var cli_u_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = other_id,
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer cli_u_ep.deinit();

    const srv_peer = srv_id.peerId();
    const dev_peer = dev_id.peerId();
    const u_peer = other_id.peerId();
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(47222) };
    const checks = adaptive.Config{
        .interval_ms = 60,
        .timeout_ms = 60,
        .min_dwell_ms = 60,
        .promote_after = 2,
        .fail_after = 2,
    };

    // Wire synthetic in-memory Relay routes on client endpoints + server ephemeral routes (no external relay needed).
    const st_srv = srv_ep.state.?;
    const l = st_srv.listener.?;
    const cl_a = try ensureClientEngine(cli_a_ep.state.?, .ip4);
    const cl_b = try ensureClientEngine(cli_b_ep.state.?, .ip4);
    const cl_u = try ensureClientEngine(cli_u_ep.state.?, .ip4);

    var route_a = path.Route{
        .logical = logical,
        .peer = srv_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .ice_checks = checks,
        .ice_policy = path.IcePolicy.loopback(.ip4),
        .tracker = &cli_a_ep.state.?.tracker,
    };
    var route_b = path.Route{
        .logical = logical,
        .peer = srv_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .ice_checks = checks,
        .ice_policy = path.IcePolicy.loopback(.ip4),
        .tracker = &cli_b_ep.state.?.tracker,
    };
    var route_u = path.Route{
        .logical = logical,
        .peer = srv_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .ice_checks = checks,
        .ice_policy = path.IcePolicy.loopback(.ip4),
        .tracker = &cli_u_ep.state.?.tracker,
    };
    var ptrs_a = [_]*path.Route{&route_a};
    var ptrs_b = [_]*path.Route{&route_b};
    var ptrs_u = [_]*path.Route{&route_u};

    var sess_a = RelaySession{ .protocol = .draft2, .role = .dialer, .client = cl_a, .client_routes = &ptrs_a };
    var sess_b = RelaySession{ .protocol = .draft2, .role = .dialer, .client = cl_b, .client_routes = &ptrs_b };
    var sess_u = RelaySession{ .protocol = .draft2, .role = .dialer, .client = cl_u, .client_routes = &ptrs_u };
    var sess_srv = RelaySession{ .protocol = .draft2, .role = .listener, .listener = l };

    cl_a.mutex.lockUncancelable(io);
    cl_a.port.routes = &ptrs_a;
    cl_a.port.strict_routes = true;
    cl_a.mutex.unlock(io);
    cl_b.mutex.lockUncancelable(io);
    cl_b.port.routes = &ptrs_b;
    cl_b.port.strict_routes = true;
    cl_b.mutex.unlock(io);
    cl_u.mutex.lockUncancelable(io);
    cl_u.port.routes = &ptrs_u;
    cl_u.port.strict_routes = true;
    cl_u.mutex.unlock(io);

    cli_a_ep.state.?.relay_session = &sess_a;
    cli_b_ep.state.?.relay_session = &sess_b;
    cli_u_ep.state.?.relay_session = &sess_u;
    st_srv.relay_session = &sess_srv;
    defer {
        // Detach stack-local mock sessions before Endpoint.deinit frees heap RelaySessions!
        inline for (.{
            .{ cli_a_ep.state.?, cl_a, &route_a },
            .{ cli_b_ep.state.?, cl_b, &route_b },
            .{ cli_u_ep.state.?, cl_u, &route_u },
        }) |tup| {
            tup[0].relay_session = null;
            tup[1].mutex.lockUncancelable(io);
            detachRouteIceLocked(tup[0], tup[2], .address_changed);
            tup[2].stopProbing();
            tup[2].clear();
            tup[1].port.routes = &.{};
            tup[1].port.strict_routes = false;
            tup[1].mutex.unlock(io);
            tup[0].drainIce();
        }
        st_srv.relay_session = null;
    }

    const now0 = std.Io.Clock.awake.now(io).nanoseconds;
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const r_a = try findOrCreateEphemeralRouteLocked(st_srv, l, dev_peer, 1, 1, logical, now0);
    r_a.ice_checks = checks;
    r_a.ice_policy = path.IcePolicy.loopback(.ip4);
    r_a.retain();
    const r_b = try findOrCreateEphemeralRouteLocked(st_srv, l, dev_peer, 2, 1, logical, now0);
    r_b.ice_checks = checks;
    r_b.ice_policy = path.IcePolicy.loopback(.ip4);
    r_b.retain();
    const r_u = try findOrCreateEphemeralRouteLocked(st_srv, l, u_peer, 3, 1, logical, now0);
    r_u.ice_checks = checks;
    r_u.ice_policy = path.IcePolicy.loopback(.ip4);
    r_u.retain();
    l.mutex.unlock(io);
    defer {
        r_a.release();
        r_b.release();
        r_u.release();
    }

    try cli_a_ep.enrollPeer(srv_peer, &.{.{ .address = logical }});
    try cli_b_ep.enrollPeer(srv_peer, &.{.{ .address = logical }});
    try cli_u_ep.enrollPeer(srv_peer, &.{.{ .address = logical }});

    // Background in-memory relay bridge forwarding packets between (cl_a <-> r_a), (cl_b <-> r_b), (cl_u <-> r_u).
    var stop_bridge = std.atomic.Value(bool).init(false);
    const Bridge = struct {
        io: std.Io,
        stop: *std.atomic.Value(bool),
        l: *ListenerEngine,
        links: [3]struct { cl: *ClientEngine, cr: *path.Route, r: *EphemeralRelayRoute },

        fn run(self: *@This()) void {
            while (!self.stop.load(.acquire)) {
                var moved = false;
                for (self.links) |link| {
                    // Client -> Server
                    while (true) {
                        link.cl.mutex.lockUncancelable(self.io);
                        const mp = link.cr.popControl() orelse link.cr.pop();
                        link.cl.mutex.unlock(self.io);
                        const pkt = mp orelse break;
                        moved = true;
                        self.l.mutex.lockUncancelable(self.io);
                        if (link.r.receiveRelay()) {
                            _ = link.r.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], link.r.logical) catch {};
                            self.l.cond.broadcast(self.io);
                            self.l.reactor_wake.signal();
                        }
                        self.l.mutex.unlock(self.io);
                    }
                    // Server -> Client
                    while (true) {
                        self.l.mutex.lockUncancelable(self.io);
                        const mp = link.r.popPacket();
                        self.l.mutex.unlock(self.io);
                        const pkt = mp orelse break;
                        moved = true;
                        link.cl.mutex.lockUncancelable(self.io);
                        if (link.cr.receiveRelay()) {
                            _ = link.cl.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], link.cr.logical) catch {};
                            link.cl.cond.broadcast(self.io);
                            link.cl.reactor_wake.signal();
                        }
                        link.cl.mutex.unlock(self.io);
                    }
                }
                if (!moved) self.io.sleep(.fromMilliseconds(2), .awake) catch break;
            }
        }
    };
    var bridge = Bridge{
        .io = io,
        .stop = &stop_bridge,
        .l = l,
        .links = .{
            .{ .cl = cl_a, .cr = &route_a, .r = r_a },
            .{ .cl = cl_b, .cr = &route_b, .r = r_b },
            .{ .cl = cl_u, .cr = &route_u, .r = r_u },
        },
    };
    var bg_group: std.Io.Group = .init;
    try bg_group.concurrent(io, Bridge.run, .{&bridge});
    defer {
        stop_bridge.store(true, .release);
        bg_group.await(io) catch {};
    }

    // Connect A (`alpn_main`), B (`alpn_alt` — proves sibling ephemeral routes can use different ALPNs!), and U (`alpn_main`).
    var c_a = try cli_a_ep.connectWithOptions(srv_peer, alpn_main, .{ .timeout_ms = 4000 });
    defer c_a.close();
    var s_a = try srv_ep.acceptConnectionWithOptions(alpn_main, .{ .timeout_ms = 4000 });
    defer s_a.close();
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r_a), s_a.state.?.ephemeral_route);

    var c_b = try cli_b_ep.connectWithOptions(srv_peer, alpn_alt, .{ .timeout_ms = 4000 });
    defer c_b.close();
    var s_b = try srv_ep.acceptConnectionWithOptions(alpn_alt, .{ .timeout_ms = 4000 });
    defer s_b.close();
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r_b), s_b.state.?.ephemeral_route);

    var c_u = try cli_u_ep.connectWithOptions(srv_peer, alpn_main, .{ .timeout_ms = 4000 });
    defer c_u.close();
    var s_u = try srv_ep.acceptConnectionWithOptions(alpn_main, .{ .timeout_ms = 4000 });
    defer s_u.close();

    // Stage 4B rule on SAME ephemeral route `r_a`:
    // - Mismatched ALPN (`alpn_alt`) on `cli_a_ep` is rejected with `ProtocolMismatch`!
    try std.testing.expectError(error.ProtocolMismatch, cli_a_ep.connectWithOptions(srv_peer, alpn_alt, .{ .timeout_ms = 1000 }));
    // - Same ALPN (`alpn_main`) bulk connection on `cli_a_ep` shares `r_a`!
    var c_a_bulk = try cli_a_ep.connectWithOptions(srv_peer, alpn_main, .{ .timeout_ms = 4000 });
    defer c_a_bulk.close();
    var s_a_bulk = try srv_ep.acceptConnectionWithOptions(alpn_main, .{ .timeout_ms = 4000 });
    defer s_a_bulk.close();
    try std.testing.expectEqual(@as(?*EphemeralRelayRoute, r_a), s_a_bulk.state.?.ephemeral_route);

    // Helper to run real `negotiateIce` concurrently on both sides.
    const negPair = struct {
        fn run(my_io: std.Io, client_c: *Connection, server_c: *Connection) !void {
            var cs = try client_c.openStream();
            defer cs.close();
            var srv_err: ?anyerror = null;
            var grp: std.Io.Group = .init;
            try grp.concurrent(my_io, struct {
                fn go(sc: *Connection, out: *?anyerror) void {
                    var ss = sc.acceptStreamWithOptions(.{ .timeout_ms = 4000 }) catch |e| {
                        out.* = e;
                        return;
                    };
                    defer ss.close();
                    sc.negotiateIce(&ss, .{ .timeout_ms = 4000 }) catch |e| {
                        out.* = e;
                    };
                }
            }.go, .{ server_c, &srv_err });
            const cli_res = client_c.negotiateIce(&cs, .{ .timeout_ms = 4000 });
            grp.await(my_io) catch {};
            try cli_res;
            if (srv_err) |e| return e;
        }
    }.run;

    // 1. Real libjuice ICE negotiation on A (both sides promote to `.direct`), while B stays `.relay`!
    try negPair(io, &c_a, &s_a);
    for (0..150) |_| {
        if (c_a.pathStatus().?.active == .direct and s_a.pathStatus().?.active == .direct) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expectEqual(path.Kind.direct, c_a.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, s_a.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, s_a_bulk.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.relay, s_b.pathStatus().?.active);

    // 2. Dynamic `registerProtocol(alpn_main, .{ .allow_direct_ice = false })` atomically detaches
    //    `r_a`'s ICE back to `.relay` without closing `s_a` or `s_a_bulk`!
    try srv_ep.registerProtocol(alpn_main, .{ .admission_fn = AdmitAll.admit, .allow_direct_ice = false });
    try std.testing.expectEqual(path.Kind.relay, s_a.pathStatus().?.active);
    try std.testing.expect(!s_a.isClosed());
    try std.testing.expect(!s_a_bulk.isClosed());

    // Wait for client A to also observe direct timeout fallback to `.relay`.
    for (0..150) |_| {
        if (c_a.pathStatus().?.active == .relay) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expectEqual(path.Kind.relay, c_a.pathStatus().?.active);

    // Re-enable `allow_direct_ice = true`, negotiate ICE on BOTH A and B simultaneously!
    try srv_ep.registerProtocol(alpn_main, .{ .admission_fn = AdmitAll.admit, .allow_direct_ice = true });
    try negPair(io, &c_a, &s_a);
    try negPair(io, &c_b, &s_b);
    for (0..150) |_| {
        if (c_a.pathStatus().?.active == .direct and s_a.pathStatus().?.active == .direct and
            c_b.pathStatus().?.active == .direct and s_b.pathStatus().?.active == .direct) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expectEqual(path.Kind.direct, s_a.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, s_b.pathStatus().?.active);

    // 3. Single-side `cli_a_ep.networkChanged()` ONLY:
    //    - A falls back to `.relay` on BOTH ends (`s_a` via `.direct_timeout`) while B stays `.direct`!
    //    - Fresh stream `negotiateIce` on A replaces timed-out agent on `r_a` and promotes back to `.direct`!
    cli_a_ep.networkChanged();
    try std.testing.expectEqual(path.Kind.relay, c_a.pathStatus().?.active);
    for (0..150) |_| {
        if (s_a.pathStatus().?.active == .relay) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expectEqual(path.Kind.relay, s_a.pathStatus().?.active);
    try std.testing.expectEqual(adaptive.Reason.direct_timeout, s_a.pathStatus().?.reason);
    try std.testing.expectEqual(path.Kind.direct, s_b.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, c_b.pathStatus().?.active);

    try negPair(io, &c_a, &s_a);
    for (0..150) |_| {
        if (c_a.pathStatus().?.active == .direct and s_a.pathStatus().?.active == .direct) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expectEqual(path.Kind.direct, c_a.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, s_a.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, s_b.pathStatus().?.active);

    // 4. `srv_ep.revokePeer(dev_peer)` tears down ALL `dev_peer` ephemeral routes (A primary, A bulk, B)
    //    and detaches their ICE agents, while unrelated `u_peer` stays alive and unaffected!
    try srv_ep.revokePeer(dev_peer);
    try std.testing.expect(s_a.isClosed());
    try std.testing.expect(s_a_bulk.isClosed());
    try std.testing.expect(s_b.isClosed());
    try std.testing.expect(!s_u.isClosed());
    {
        l.mutex.lockUncancelable(io);
        defer l.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 1), l.ephemeral_routes.items.len);
        try std.testing.expectEqual(r_u, l.ephemeral_routes.items[0]);
    }

    // Close U and verify clean zero-timer / zero-queue teardown.
    c_u.close();
    s_u.close();
    {
        l.mutex.lockUncancelable(io);
        r_u.failed = true;
        l.mutex.unlock(io);
    }
    for (0..40) |_| {
        l.mutex.lockUncancelable(io);
        const rem = l.ephemeral_routes.items.len;
        l.mutex.unlock(io);
        if (rem == 0) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expectEqual(@as(u32, 0), st_srv.tracker.snapshot().active_timers);
    try std.testing.expectEqual(@as(usize, 0), st_srv.tracker.snapshot().queued_bytes);
}

test "draft2 dialer 0x04(target, 0) fences direct_relay_lost on active direct, terminates with ConnectionLost on direct failure without gen-2 replay, and ignores stale-gen 0x04" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xB1));
    const cli_id = try Identity.fromSeed(@splat(0xB2));
    const alpn = "/octoii/dialer-04/1";

    const AdmitAll = struct {
        fn admit(_: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
            return .admit;
        }
    };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = AdmitAll.admit });

    var cli_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer cli_ep.deinit();

    const srv_peer = srv_id.peerId();
    const cli_peer = cli_id.peerId();
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(47333) };
    const checks = adaptive.Config{
        .interval_ms = 50,
        .timeout_ms = 50,
        .min_dwell_ms = 50,
        .promote_after = 2,
        .fail_after = 2,
    };

    const st_srv = srv_ep.state.?;
    const l = st_srv.listener.?;
    const st_cli = cli_ep.state.?;
    const cl = try ensureClientEngine(st_cli, .ip4);

    const BiPipe = struct {
        const Slot = struct { buf: [2048]u8 = undefined, len: usize = 0 };
        const Q = struct {
            mu: std.Io.Mutex = .init,
            items: [32]Slot = undefined,
            head: usize = 0,
            count: usize = 0,
            fn push(self: *@This(), my_io: std.Io, data: []const u8) void {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                if (data.len == 0 or data.len > 2048 or self.count == self.items.len) return;
                const s = &self.items[(self.head + self.count) % self.items.len];
                @memcpy(s.buf[0..data.len], data);
                s.len = data.len;
                self.count += 1;
            }
            fn pop(self: *@This(), my_io: std.Io, out: []u8) ?usize {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                if (self.count == 0) return null;
                const s = &self.items[self.head];
                self.head = (self.head + 1) % self.items.len;
                self.count -= 1;
                @memcpy(out[0..s.len], s.buf[0..s.len]);
                return s.len;
            }
        };
        io: std.Io,
        c2s: Q = .{},
        s2c: Q = .{},
        blackhole: std.atomic.Value(bool) = .init(false),
        fn cliSend(raw: *anyopaque, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (self.blackhole.load(.acquire)) return;
            self.c2s.push(self.io, data);
        }
        fn cliRecv(raw: *anyopaque, out: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            return self.s2c.pop(self.io, out);
        }
        fn srvSend(raw: *anyopaque, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            if (self.blackhole.load(.acquire)) return;
            self.s2c.push(self.io, data);
        }
        fn srvRecv(raw: *anyopaque, out: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            return self.c2s.pop(self.io, out);
        }
    };
    var pipe = BiPipe{ .io = io };

    var cr = path.Route{
        .logical = logical,
        .peer = srv_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .wss_gen = 1,
        .ice_checks = checks,
        .tracker = &st_cli.tracker,
    };
    var cr_ptrs = [_]*path.Route{&cr};
    var cli_slots = [_]RelayPeerSlot{.{
        .peer = srv_peer,
        .initial = .relay,
        .client_route = &cr,
    }};
    var cli_sess = RelaySession{
        .protocol = .draft2,
        .role = .dialer,
        .client = cl,
        .client_routes = &cr_ptrs,
        .peers = &cli_slots,
    };
    cl.mutex.lockUncancelable(io);
    cl.port.routes = &cr_ptrs;
    cl.port.strict_routes = true;
    cl.mutex.unlock(io);
    st_cli.relay_session = &cli_sess;
    defer {
        st_cli.relay_session = null;
        cl.mutex.lockUncancelable(io);
        cr.stopProbing();
        cr.clear();
        cl.port.routes = &.{};
        cl.port.strict_routes = false;
        cl.mutex.unlock(io);
    }

    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const r = try findOrCreateEphemeralRouteLocked(st_srv, l, cli_peer, 77, 1, logical, std.Io.Clock.awake.now(io).nanoseconds);
    r.ice_checks = checks;
    r.retain();
    l.mutex.unlock(io);
    defer r.release();

    try cli_ep.enrollPeer(srv_peer, &.{.{ .address = logical }});

    var stop_bridge = std.atomic.Value(bool).init(false);
    var active_r = std.atomic.Value(*EphemeralRelayRoute).init(r);
    var relay_c2s_sent = std.atomic.Value(usize).init(0);
    const Bridge = struct {
        io: std.Io,
        stop: *std.atomic.Value(bool),
        cl: *ClientEngine,
        cr: *path.Route,
        l: *ListenerEngine,
        active_r: *std.atomic.Value(*EphemeralRelayRoute),
        c2s_count: *std.atomic.Value(usize),

        fn run(self: *@This()) void {
            while (!self.stop.load(.acquire)) {
                var moved = false;
                const cur_r = self.active_r.load(.acquire);
                while (true) {
                    self.cl.mutex.lockUncancelable(self.io);
                    const mp = self.cr.popControl() orelse self.cr.pop();
                    self.cl.mutex.unlock(self.io);
                    const pkt = mp orelse break;
                    moved = true;
                    _ = self.c2s_count.fetchAdd(1, .acq_rel);
                    self.l.mutex.lockUncancelable(self.io);
                    if (cur_r.receiveRelay()) {
                        _ = cur_r.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], cur_r.logical) catch {};
                        self.l.cond.broadcast(self.io);
                        self.l.reactor_wake.signal();
                    }
                    self.l.mutex.unlock(self.io);
                }
                while (true) {
                    self.l.mutex.lockUncancelable(self.io);
                    const mp = cur_r.popPacket();
                    self.l.mutex.unlock(self.io);
                    const pkt = mp orelse break;
                    moved = true;
                    self.cl.mutex.lockUncancelable(self.io);
                    if (self.cr.receiveRelay()) {
                        _ = self.cl.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], self.cr.logical) catch {};
                        self.cl.cond.broadcast(self.io);
                        self.cl.reactor_wake.signal();
                    }
                    self.cl.mutex.unlock(self.io);
                }
                if (!moved) self.io.sleep(.fromMilliseconds(2), .awake) catch break;
            }
        }
    };
    var bridge = Bridge{ .io = io, .stop = &stop_bridge, .cl = cl, .cr = &cr, .l = l, .active_r = &active_r, .c2s_count = &relay_c2s_sent };
    var bg: std.Io.Group = .init;
    try bg.concurrent(io, Bridge.run, .{&bridge});
    defer {
        stop_bridge.store(true, .release);
        bg.await(io) catch {};
    }

    var cli_conn = try cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 4000 });
    defer cli_conn.close();
    var srv_conn = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 4000 });
    defer srv_conn.close();

    // Install direct carrier on both ends and wait for validated `.direct` on wss_gen = 1.
    cl.mutex.lockUncancelable(io);
    cr.carrier = .{ .context = &pipe, .send = BiPipe.cliSend, .receive = BiPipe.cliRecv };
    cr.auto = .{ .config = checks };
    cl.mutex.unlock(io);
    l.mutex.lockUncancelable(io);
    r.carrier = .{ .context = &pipe, .send = BiPipe.srvSend, .receive = BiPipe.srvRecv };
    r.auto = .{ .config = checks };
    l.mutex.unlock(io);

    for (0..150) |_| {
        if (cli_conn.pathStatus().?.active == .direct and srv_conn.pathStatus().?.active == .direct) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expectEqual(path.Kind.direct, cli_conn.pathStatus().?.active);
    try std.testing.expectEqual(path.Kind.direct, srv_conn.pathStatus().?.active);

    // 1. Deliver `0x04(srv_peer, route_id = 0)` on wss_gen = 1 while `cr.active == .direct`!
    handlePeerUnavailable(st_cli, &cli_sess, srv_peer, 0, 1);
    {
        cl.mutex.lockUncancelable(io);
        defer cl.mutex.unlock(io);
        try std.testing.expect(cr.direct_relay_lost);
        try std.testing.expectEqual(path.Kind.direct, cr.active);
    }
    try std.testing.expect(!cli_conn.isClosed());

    // While old direct connection is fenced (`direct_relay_lost = true`), a new dial on this
    // same Endpoint is explicitly rejected with `error.NoRoute`, while old direct stream stays live!
    try std.testing.expectError(error.NoRoute, cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 1000 }));
    var cs = try cli_conn.openStream();
    defer cs.close();
    try cs.writeAllWithOptions("direct-after-04", .{ .timeout_ms = 2000 });
    var ss = try srv_conn.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer ss.close();
    var rbuf: [32]u8 = undefined;
    const rn = try ss.readWithOptions(&rbuf, .{ .timeout_ms = 2000 });
    try std.testing.expectEqualStrings("direct-after-04", rbuf[0..rn]);

    // 2. Simulate dialer Endpoint reconnecting to WSS generation 2 (`cr.failed = false, cr.wss_gen = 2`)
    //    while old gen-1 direct is STILL active, then break direct carrier (`blackhole = true`).
    //    Old connection MUST close with `ConnectionLost` and send ZERO packets onto gen-2 Relay!
    activateRelay(st_cli, &cli_sess, false, 2);
    const c2s_before_fail = relay_c2s_sent.load(.acquire);
    pipe.blackhole.store(true, .release);
    for (0..150) |_| {
        if (cli_conn.isClosed()) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try std.testing.expect(cli_conn.isClosed());
    try std.testing.expectEqual(@as(?anyerror, error.ConnectionLost), cli_conn.state.?.terminal_err);
    try std.testing.expectEqual(c2s_before_fail, relay_c2s_sent.load(.acquire));
    {
        cl.mutex.lockUncancelable(io);
        defer cl.mutex.unlock(io);
        try std.testing.expect(!cr.direct_relay_lost);
        try std.testing.expectEqual(@as(u64, 2), cr.wss_gen);
    }

    // 3. Clean up old handles, establish fresh gen-2 connection on SAME Endpoint, and verify a
    //    stale/late `0x04(srv_peer, 0)` from gen 1 is completely ignored and cannot pollute gen 2!
    cs.close();
    cli_conn.close();
    ss.close();
    srv_conn.close();
    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 2;
    const r2 = try findOrCreateEphemeralRouteLocked(st_srv, l, cli_peer, 88, 2, logical, std.Io.Clock.awake.now(io).nanoseconds);
    r2.retain();
    l.mutex.unlock(io);
    defer r2.release();
    active_r.store(r2, .release);

    var cli_conn2 = try cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 4000 });
    defer cli_conn2.close();
    var srv_conn2 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 4000 });
    defer srv_conn2.close();

    // Inject stale gen-1 `0x04(srv_peer, 0)` onto gen-2 client route -> MUST be ignored!
    handlePeerUnavailable(st_cli, &cli_sess, srv_peer, 0, 1);
    try std.testing.expect(!cli_conn2.isClosed());
    {
        cl.mutex.lockUncancelable(io);
        defer cl.mutex.unlock(io);
        try std.testing.expect(!cr.direct_relay_lost);
        try std.testing.expectEqual(@as(u64, 2), cr.wss_gen);
    }
    var cs2 = try cli_conn2.openStream();
    defer cs2.close();
    try cs2.writeAllWithOptions("gen2-ok", .{ .timeout_ms = 2000 });
    var ss2 = try srv_conn2.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer ss2.close();
    const rn2 = try ss2.readWithOptions(&rbuf, .{ .timeout_ms = 2000 });
    try std.testing.expectEqualStrings("gen2-ok", rbuf[0..rn2]);
}

test "delayed inbound admission and unaccepted queued connection from lost WSS gen are fenced while already-delivered direct connection survives" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const srv_id = try Identity.fromSeed(@splat(0xC1));
    const cli_id = try Identity.fromSeed(@splat(0xC2));
    const alpn = "/octoii/gen-fence/1";

    const Gate = struct {
        io: std.Io,
        call_num: std.atomic.Value(u32) = .init(0),
        entered_delayed: std.Io.Event = .unset,
        release_delayed: std.Io.Event = .unset,

        fn admit(raw: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            const n = self.call_num.fetchAdd(1, .acq_rel) + 1;
            if (n == 3) {
                // 3rd inbound connection blocks in admission_fn across WSS gen loss + restart!
                self.entered_delayed.set(self.io);
                self.release_delayed.waitUncancelable(self.io);
            }
            return .admit;
        }
    };
    var gate = Gate{ .io = io };

    var srv_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 12, .max_connections = 8, .max_timers = 32, .admission_timeout_ms = 5000 },
    });
    defer srv_ep.deinit();
    try srv_ep.registerProtocol(alpn, .{ .admission_fn = Gate.admit, .admission_ctx = &gate });

    var cli_ep = try Endpoint.initWithRuntime(.{ .allocator = alloc, .io = io }, .{
        .identity = cli_id,
        .limits = .{ .max_workers = 8, .max_connections = 8, .max_timers = 32 },
    });
    defer cli_ep.deinit();

    const srv_peer = srv_id.peerId();
    const cli_peer = cli_id.peerId();
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(47444) };
    const checks = adaptive.Config{
        .interval_ms = 50,
        .timeout_ms = 50,
        .min_dwell_ms = 50,
        .promote_after = 2,
        .fail_after = 2,
    };

    const st_srv = srv_ep.state.?;
    const l = st_srv.listener.?;
    const st_cli = cli_ep.state.?;
    const cl = try ensureClientEngine(st_cli, .ip4);

    const BiPipe = struct {
        const Slot = struct { buf: [2048]u8 = undefined, len: usize = 0 };
        const Q = struct {
            mu: std.Io.Mutex = .init,
            items: [32]Slot = undefined,
            head: usize = 0,
            count: usize = 0,
            fn push(self: *@This(), my_io: std.Io, data: []const u8) void {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                if (data.len == 0 or data.len > 2048 or self.count == self.items.len) return;
                const s = &self.items[(self.head + self.count) % self.items.len];
                @memcpy(s.buf[0..data.len], data);
                s.len = data.len;
                self.count += 1;
            }
            fn pop(self: *@This(), my_io: std.Io, out: []u8) ?usize {
                self.mu.lockUncancelable(my_io);
                defer self.mu.unlock(my_io);
                if (self.count == 0) return null;
                const s = &self.items[self.head];
                self.head = (self.head + 1) % self.items.len;
                self.count -= 1;
                @memcpy(out[0..s.len], s.buf[0..s.len]);
                return s.len;
            }
        };
        io: std.Io,
        c2s: Q = .{},
        s2c: Q = .{},
        fn cliSend(raw: *anyopaque, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.c2s.push(self.io, data);
        }
        fn cliRecv(raw: *anyopaque, out: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            return self.s2c.pop(self.io, out);
        }
        fn srvSend(raw: *anyopaque, data: []const u8) void {
            const self: *@This() = @ptrCast(@alignCast(raw));
            self.s2c.push(self.io, data);
        }
        fn srvRecv(raw: *anyopaque, out: []u8) ?usize {
            const self: *@This() = @ptrCast(@alignCast(raw));
            return self.c2s.pop(self.io, out);
        }
    };
    var pipe = BiPipe{ .io = io };

    var cr = path.Route{
        .logical = logical,
        .peer = srv_peer,
        .active = .relay,
        .opening = false,
        .failed = false,
        .wss_gen = 1,
        .ice_checks = checks,
        .tracker = &st_cli.tracker,
    };
    var cr_ptrs = [_]*path.Route{&cr};
    cl.mutex.lockUncancelable(io);
    cl.port.routes = &cr_ptrs;
    cl.port.strict_routes = true;
    cl.mutex.unlock(io);
    defer {
        cl.mutex.lockUncancelable(io);
        cr.stopProbing();
        cr.clear();
        cl.port.routes = &.{};
        cl.port.strict_routes = false;
        cl.mutex.unlock(io);
    }

    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 1;
    const r = try findOrCreateEphemeralRouteLocked(st_srv, l, cli_peer, 99, 1, logical, std.Io.Clock.awake.now(io).nanoseconds);
    r.ice_checks = checks;
    r.retain();
    l.mutex.unlock(io);
    defer r.release();

    try cli_ep.enrollPeer(srv_peer, &.{.{ .address = logical }});

    var stop_bridge = std.atomic.Value(bool).init(false);
    const Bridge = struct {
        io: std.Io,
        stop: *std.atomic.Value(bool),
        cl: *ClientEngine,
        cr: *path.Route,
        l: *ListenerEngine,
        r: *EphemeralRelayRoute,
        fn run(self: *@This()) void {
            while (!self.stop.load(.acquire)) {
                var moved = false;
                while (true) {
                    self.cl.mutex.lockUncancelable(self.io);
                    const mp = self.cr.popControl() orelse self.cr.pop();
                    self.cl.mutex.unlock(self.io);
                    const pkt = mp orelse break;
                    moved = true;
                    self.l.mutex.lockUncancelable(self.io);
                    if (self.r.receiveRelay()) {
                        _ = self.r.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], self.r.logical) catch {};
                        self.l.cond.broadcast(self.io);
                        self.l.reactor_wake.signal();
                    }
                    self.l.mutex.unlock(self.io);
                }
                while (true) {
                    self.l.mutex.lockUncancelable(self.io);
                    const mp = self.r.popPacket();
                    self.l.mutex.unlock(self.io);
                    const pkt = mp orelse break;
                    moved = true;
                    self.cl.mutex.lockUncancelable(self.io);
                    if (self.cr.receiveRelay()) {
                        _ = self.cl.dgram_pair.injectDatagram(pkt.bytes[0..pkt.len], self.cr.logical) catch {};
                        self.cl.cond.broadcast(self.io);
                        self.cl.reactor_wake.signal();
                    }
                    self.cl.mutex.unlock(self.io);
                }
                if (!moved) self.io.sleep(.fromMilliseconds(2), .awake) catch break;
            }
        }
    };
    var bridge = Bridge{ .io = io, .stop = &stop_bridge, .cl = cl, .cr = &cr, .l = l, .r = r };
    var bg: std.Io.Group = .init;
    try bg.concurrent(io, Bridge.run, .{&bridge});
    defer {
        stop_bridge.store(true, .release);
        bg.await(io) catch {};
    }

    // 1. Connection 1 is accepted (`published == true`) and promotes `r` to validated `.direct`.
    var c1 = try cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 4000 });
    defer c1.close();
    var s1 = try srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 4000 });
    defer s1.close();
    try std.testing.expect(s1.state.?.published);

    cl.mutex.lockUncancelable(io);
    cr.carrier = .{ .context = &pipe, .send = BiPipe.cliSend, .receive = BiPipe.cliRecv };
    cr.auto = .{ .config = checks };
    cl.mutex.unlock(io);
    l.mutex.lockUncancelable(io);
    r.carrier = .{ .context = &pipe, .send = BiPipe.srvSend, .receive = BiPipe.srvRecv };
    r.auto = .{ .config = checks };
    l.mutex.unlock(io);

    for (0..150) |_| {
        if (c1.pathStatus().?.active == .direct and s1.pathStatus().?.active == .direct) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    try std.testing.expectEqual(path.Kind.direct, s1.pathStatus().?.active);

    // 2. Connection 2 completes admission and sits UNACCEPTED (`published == false`) in `accept_queue`.
    var c2 = try cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 4000 });
    defer c2.close();
    for (0..100) |_| {
        st_srv.mutex.lockUncancelable(io);
        const qlen = st_srv.protocols.get(alpn).?.accept_queue.items.len;
        st_srv.mutex.unlock(io);
        if (qlen == 1) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    {
        st_srv.mutex.lockUncancelable(io);
        defer st_srv.mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 1), st_srv.protocols.get(alpn).?.accept_queue.items.len);
    }

    // 3. Connection 3 enters `admission_fn` and blocks on `gate` (delayed in-flight admission!).
    var c3 = try cli_ep.connectWithOptions(srv_peer, alpn, .{ .timeout_ms = 4000 });
    defer c3.close();
    gate.entered_delayed.waitUncancelable(io);

    // 4. Trigger `markRelayLost` while `r.active == .direct`, then advance Server S to gen 2!
    var srv_sess = RelaySession{ .protocol = .draft2, .role = .listener, .listener = l };
    markRelayLost(st_srv, &srv_sess, error.ConnectionLost, true);

    l.mutex.lockUncancelable(io);
    l.active_relay_gen = 2;
    l.mutex.unlock(io);

    // Release delayed admission for Connection 3 AFTER gen 1 died and gen 2 started!
    gate.release_delayed.set(io);
    try io.sleep(.fromMilliseconds(40), .awake);

    // NEITHER unaccepted queued `c2` NOR delayed-admission `c3` may be published on gen 2!
    try std.testing.expectError(error.DeadlineExceeded, srv_ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 120 }));

    // Already-delivered direct Connection 1 (`s1`) MUST survive and keep transferring bytes over `pipe`!
    try std.testing.expect(!s1.isClosed());
    var st_c1 = try c1.openStream();
    defer st_c1.close();
    try st_c1.writeAllWithOptions("delivered-direct-survives", .{ .timeout_ms = 2000 });
    var st_s1 = try s1.acceptStreamWithOptions(.{ .timeout_ms = 2000 });
    defer st_s1.close();
    var rbuf: [32]u8 = undefined;
    const got = try st_s1.readWithOptions(&rbuf, .{ .timeout_ms = 2000 });
    try std.testing.expectEqualStrings("delivered-direct-survives", rbuf[0..got]);

    // Clean teardown verifies zero leaked handshakes, connections, timers, or queued bytes.
    st_c1.close();
    st_s1.close();
    c1.close();
    c2.close();
    c3.close();
    s1.close();
    for (0..60) |_| {
        l.mutex.lockUncancelable(io);
        const rem = l.ephemeral_routes.items.len;
        l.mutex.unlock(io);
        if (rem == 0) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    }
    const snap = st_srv.tracker.snapshot();
    try std.testing.expectEqual(@as(u32, 0), snap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), snap.active_handshakes);
    try std.testing.expectEqual(@as(u32, 0), snap.active_timers);
    try std.testing.expectEqual(@as(usize, 0), snap.queued_bytes);
}

fn checkUdpTrapEmpty(io: std.Io, trap: *const std.Io.net.Socket) !bool {
    var msg_buf: [64]u8 = undefined;
    const res = trap.receiveTimeout(io, &msg_buf, .{
        .duration = .{ .clock = .awake, .raw = .fromMilliseconds(40) },
    }) catch |err| switch (err) {
        error.Timeout => return true,
        else => return err,
    };
    _ = res;
    return false;
}

test "Stage 6A: single-candidate mid-dial expiry under max_workers=1 still dials live second candidate" {
    const io = std.testing.io;
    const srv_id = try Identity.fromSeed(@splat(0x61));
    const cli_id = try Identity.fromSeed(@splat(0x62));
    const alpn = "addr6a-race/v1";

    const admitAll = struct {
        fn f(_: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
            return .admit;
        }
    }.f;

    var srv = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    try srv.registerProtocol(alpn, .{ .admission_fn = admitAll });

    // Single worker + single in-flight handshake per peer forces serial candidate attempts.
    var cli = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = cli_id,
        .limits = .{
            .max_workers = 1,
            .max_handshakes_per_peer = 1,
        },
    });
    defer cli.deinit();

    // Silent UDP sink for candidate 0 (absorbs Initial without replying).
    const sink = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sink.close(io);

    // Deterministic UTC clock: now_utc = 1_800_000_000.880s so exp = 1_800_000_001s gives
    // exact 120 ms lifetime for candidate 0 while candidate 1 has no expiry and global dial
    // timeout is 3000 ms.
    const exp_s: u64 = 1_800_000_001;
    const fake_now_utc_ns: i96 = @as(i96, exp_s) * std.time.ns_per_s - 120 * std.time.ns_per_ms;

    var pa = PeerAddress.fromPeerId(srv_id.peerId());
    try pa.addDirect(sink.address, exp_s);
    try pa.addDirect(srv.listenAddress().?, null);

    var conn = try cli.connectAddressAt(pa, alpn, .{ .timeout_ms = 3000 }, fake_now_utc_ns);
    defer conn.close();
    var sconn = try srv.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 2000 });
    defer sconn.close();
    try std.testing.expect(conn.peerId().eql(srv_id.peerId()));
}

test "Stage 6A: candidate expiring while waiting for dial slot is skipped with zero UDP packets" {
    const io = std.testing.io;
    const srv_id = try Identity.fromSeed(@splat(0x63));
    const cli_id = try Identity.fromSeed(@splat(0x64));
    const alpn = "addr6a-skip/v1";

    var cli = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = cli_id,
        .limits = .{
            .max_workers = 1,
            .max_handshakes_per_peer = 1,
        },
    });
    defer cli.deinit();

    const sink0 = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sink0.close(io);
    const trap1 = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap1.close(io);

    // Deterministic UTC timestamps:
    //   now_utc = 1_800_000_000.960s
    //   cand 0 expires at 1_800_000_002s (1040 ms remaining? too long) -> use 1_800_000_002 vs 1_800_000_001:
    //   now_utc = 1_800_000_000.950s => cand 1 (exp = +1s => 50 ms) expires while cand 0 (exp = +2s => 1050 ms? No, put cand 0 = 200ms? Can't sub-second in u64!)
    //   Better: cand 0 has exp = T+2 with 200ms global? Wait: u64 expiry is 1-second resolution:
    //   Set now_utc_ns = T*1e9 + 940ms:
    //     cand 1 exp = T+1 => 60 ms remaining!
    //     cand 0 exp = T+2 => 1060 ms remaining (wait 1060ms? Too slow? No, 1.06s is fine? Even faster:
    //     set cand 0 to a CLOSED port or fast-fail? No, we want cand 0 to HOLD the slot for > 60ms!)
    //     Wait: cand 0 with exp = T+1 => 60 ms? No, cand 0 must hold slot LONGER than cand 1's lifetime!
    //     With 1s resolution: now_utc_ns = T*1e9 + 950ms => cand 1 exp = T+1 (50ms), cand 0 exp = T+2 (1050ms? Or global dial timeout = 250ms, cand 0 = 150ms? No, cand 0 needs to finish before global timeout so worker moves to cand 1!).
    //     Wait: if now_utc_ns = T*1e9 + 960ms:
    //       cand 1 exp = T+1 -> 40ms remaining
    //       cand 0 exp = T+2 -> 1040ms remaining
    //       global timeout_ms = 1500ms -> cand 0 holds slot for 1040ms, then expires; at t=1040ms cand 1 (exp=40ms) is ALREADY expired and skipped with 0 UDP packets!
    const base_s: u64 = 1_800_000_000;
    const fake_now_utc_ns: i96 = @as(i96, base_s) * std.time.ns_per_s + 960 * std.time.ns_per_ms;

    var pa = PeerAddress.fromPeerId(srv_id.peerId());
    try pa.addDirect(sink0.address, base_s + 2); // 1040 ms remaining
    try pa.addDirect(trap1.address, base_s + 1); // 40 ms remaining -> expires while cand 0 holds sole slot!

    const res = cli.connectAddressAt(pa, alpn, .{ .timeout_ms = 1600 }, fake_now_utc_ns);
    try std.testing.expectError(error.DeadlineExceeded, res);
    // Candidate 1 expired while waiting for the dial slot and MUST receive zero UDP packets!
    try std.testing.expect(try checkUdpTrapEmpty(io, &trap1));
}

test "Stage 6A: synthetic relay listener privacy, service-swap rejection, and detached-route logical UDP trap" {
    const io = std.testing.io;
    const srv_id = try Identity.fromSeed(@splat(0x65));
    const cli_id = try Identity.fromSeed(@splat(0x66));
    const alpn = "addr6a-trap/v1";

    // 1. Dedicated synthetic Relay listener (`strict_routes = true`) exports identity-only PeerAddress.
    var srv = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer srv.deinit();
    const st_srv = srv.state.?;
    const l = st_srv.listener.?;
    l.mutex.lockUncancelable(io);
    l.port.strict_routes = true;
    l.mutex.unlock(io);
    const srv_exported = try srv.address();
    try std.testing.expect(srv_exported.peer_id.eql(srv_id.peerId()));
    try std.testing.expect(srv_exported.isIdentityOnly());
    l.mutex.lockUncancelable(io);
    l.port.strict_routes = false;
    l.mutex.unlock(io);

    // 2. Client with a bound RelaySession on logical UDP trap port:
    var cli = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = cli_id,
    });
    defer cli.deinit();
    const st_cli = cli.state.?;
    const cl = try ensureClientEngine(st_cli, .ip4);

    const trap_logical = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_logical.close(io);
    const trap_direct = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer trap_direct.close(io);

    const svc_a = std.Io.net.IpAddress{ .ip4 = .loopback(14443) };
    const svc_b = std.Io.net.IpAddress{ .ip4 = .loopback(14444) };

    var route = path.Route{
        .logical = trap_logical.address,
        .peer = srv_id.peerId(),
        .active = .relay,
        .failed = false,
        .opening = false,
        .tracker = &st_cli.tracker,
    };
    var ptrs = [_]*path.Route{&route};
    var slots = [_]RelayPeerSlot{.{
        .peer = srv_id.peerId(),
        .initial = .relay,
        .client_route = &route,
    }};
    var sess = RelaySession{
        .service_address = svc_a,
        .protocol = .draft1,
        .client = cl,
        .strict_routes = true,
        .client_routes = &ptrs,
        .peers = &slots,
    };

    st_cli.client_init_mutex.lockUncancelable(io);
    cl.mutex.lockUncancelable(io);
    cl.port.routes = &ptrs;
    cl.port.strict_routes = true;
    st_cli.relay_session = &sess;
    cl.mutex.unlock(io);
    st_cli.client_init_mutex.unlock(io);
    defer {
        st_cli.client_init_mutex.lockUncancelable(io);
        cl.mutex.lockUncancelable(io);
        cl.port.routes = &.{};
        cl.port.strict_routes = false;
        st_cli.relay_session = null;
        cl.mutex.unlock(io);
        st_cli.client_init_mutex.unlock(io);
    }

    // 2a. Mismatched relay service hint -> NoRoute, 0 UDP datagrams.
    var pa_wrong_svc = PeerAddress.fromPeerId(srv_id.peerId());
    try pa_wrong_svc.setRelayHint(.{ .address = svc_b });
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(pa_wrong_svc, alpn, .{ .timeout_ms = 200 }));

    // 2b. Direct-only ticket containing synthetic logical address -> NoRoute, 0 UDP datagrams.
    var pa_logical_trap = PeerAddress.fromPeerId(srv_id.peerId());
    try pa_logical_trap.addDirect(trap_logical.address, null);
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(pa_logical_trap, alpn, .{ .timeout_ms = 200 }));

    // 2c. Direct + mismatched relay hint -> fails closed NoRoute (no bypass to trap_direct!).
    var pa_mixed_bad = PeerAddress.fromPeerId(srv_id.peerId());
    try pa_mixed_bad.addDirect(trap_direct.address, null);
    try pa_mixed_bad.setRelayHint(.{ .address = svc_b });
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(pa_mixed_bad, alpn, .{ .timeout_ms = 200 }));

    // 2d. Disallowed IPv6 family -> NoRoute, never creates client_v6.
    var pa_v6 = PeerAddress.fromPeerId(srv_id.peerId());
    try pa_v6.addDirect(.{ .ip6 = .loopback(4433) }, null);
    try std.testing.expectError(error.NoRoute, cli.connectAddressWithOptions(pa_v6, alpn, .{ .timeout_ms = 200 }));
    try std.testing.expect(st_cli.client_v6 == null);

    // 2e. Service-swap window: if RelaySession on same logical address was replaced by `svc_b`
    //     while a dial expected `svc_a`, `dialSingleCandidateMode` MUST reject under `client_init_mutex -> eng.mutex`
    //     without sending any packet!
    sess.service_address = svc_b;
    var inflight = InFlightPeerOp{ .peer_id = srv_id.peerId() };
    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expectError(
        error.NoRoute,
        dialSingleCandidateMode(
            st_cli,
            srv_id.peerId(),
            alpn,
            trap_logical.address,
            now_ns + 500 * std.time.ns_per_ms,
            st_cli.revocation_seq.load(.acquire),
            &inflight,
            null,
            .{ .relay_route = .{ .expected_service = svc_a } },
        ),
    );

    // 2f. Detached / failed-registration window: routes cleared -> `.relay_route` MUST fail closed
    //     with `error.NoRoute` and NEVER send synthetic `trap_logical` to the unconstrained UDP socket!
    st_cli.client_init_mutex.lockUncancelable(io);
    cl.mutex.lockUncancelable(io);
    cl.port.routes = &.{};
    cl.port.strict_routes = false;
    st_cli.relay_session = null;
    cl.mutex.unlock(io);
    st_cli.client_init_mutex.unlock(io);

    try std.testing.expectError(
        error.NoRoute,
        dialSingleCandidateMode(
            st_cli,
            srv_id.peerId(),
            alpn,
            trap_logical.address,
            now_ns + 500 * std.time.ns_per_ms,
            st_cli.revocation_seq.load(.acquire),
            &inflight,
            null,
            .{ .relay_route = .{ .expected_service = svc_a } },
        ),
    );

    try std.testing.expect(try checkUdpTrapEmpty(io, &trap_logical));
    try std.testing.expect(try checkUdpTrapEmpty(io, &trap_direct));
    const csnap = st_cli.tracker.snapshot();
    try std.testing.expectEqual(@as(u32, 0), csnap.active_connections);
    try std.testing.expectEqual(@as(u32, 0), csnap.active_handshakes);
    try std.testing.expectEqual(@as(usize, 0), csnap.queued_bytes);
}

test "RFC-0006 M1: CancelToken.cancel() is strictly non-blocking while Endpoint and Listener locks are held" {
    const io = std.testing.io;
    const srv_id = try Identity.fromSeed(@splat(0x71));
    const alpn = "m1-cancel-noblock/v1";

    var srv = try Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = io }, .{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        srv.shutdown();
        srv.deinit();
    }
    try srv.registerProtocol(alpn, .{ .admission_fn = struct {
        fn f(_: ?*anyopaque, _: PeerId, _: []const u8) AdmissionDecision {
            return .admit;
        }
    }.f });

    var tok = CancelToken{};
    var waiter_err: ?AcceptError = null;
    var g: std.Io.Group = .init;
    defer g.cancel(io);

    try g.concurrent(io, struct {
        fn run(ep: *Endpoint, t: *CancelToken, out: *?AcceptError) void {
            if (ep.acceptConnectionWithOptions(alpn, .{ .cancel = t })) |conn_ok| {
                var cc = conn_ok;
                cc.close();
            } else |err| {
                out.* = err;
            }
        }
    }.run, .{ &srv, &tok, &waiter_err });

    // Let acceptConnection enter its event-driven wait.
    try io.sleep(.fromMilliseconds(25), .awake);

    // Hold BOTH `l.mutex` and `st.mutex` on another task for 150ms (strict lock order `l.mutex -> st.mutex`).
    // Under the old `CancelWaiter.broadcastToken` path that acquired `w.mutex`, `tok.cancel()` would block 150ms!
    const st = srv.state.?;
    const l = st.listener.?;
    var lock_acquired = std.atomic.Value(bool).init(false);
    try g.concurrent(io, struct {
        fn hold(my_io: std.Io, listener: *ListenerEngine, ep_st: *EndpointState, ready: *std.atomic.Value(bool)) void {
            listener.mutex.lockUncancelable(my_io);
            defer listener.mutex.unlock(my_io);
            ep_st.mutex.lockUncancelable(my_io);
            defer ep_st.mutex.unlock(my_io);
            ready.store(true, .release);
            my_io.sleep(.fromMilliseconds(150), .awake) catch {};
        }
    }.hold, .{ io, l, st, &lock_acquired });

    while (!lock_acquired.load(.acquire)) {
        try io.sleep(.fromMilliseconds(1), .awake);
    }

    const c0 = std.Io.Clock.awake.now(io).nanoseconds;
    tok.cancel();
    const c1 = std.Io.Clock.awake.now(io).nanoseconds;
    const cancel_us = @divTrunc(c1 - c0, std.time.ns_per_us);

    try g.await(io);

    // Cancel call MUST return immediately without waiting on the 150ms held mutexes.
    try std.testing.expect(cancel_us < 20_000);
    try std.testing.expectEqual(@as(?AcceptError, error.Canceled), waiter_err);
    try std.testing.expectEqual(@as(u64, 0), srv.scheduleSnapshot().sync_wait_timeouts);
}

test "RFC-0006 M2: CancelToken.cancel() is isolated from 1024 unrelated active tokens and paused unrelated token lock" {
    const io = std.testing.io;

    // 1. Register 1,024 unrelated CancelTokens with active SyncWaiters (would collide heavily in a
    //    shared bucket table) AND hold one unrelated token's lock paused for 150ms.
    const unrelated_n = 1024;
    const unrelated_toks = try std.testing.allocator.alloc(CancelToken, unrelated_n);
    defer std.testing.allocator.free(unrelated_toks);
    const unrelated_waiters = try std.testing.allocator.alloc(SyncWaiter, unrelated_n);
    defer std.testing.allocator.free(unrelated_waiters);
    const unrelated_links = try std.testing.allocator.alloc(CancelLink, unrelated_n);
    defer std.testing.allocator.free(unrelated_links);

    for (0..unrelated_n) |i| {
        unrelated_toks[i] = .{};
        unrelated_waiters[i] = .{ .io = io };
        unrelated_links[i] = .{};
        unrelated_links[i].register(&unrelated_toks[i], &unrelated_waiters[i], null);
    }
    defer for (0..unrelated_n) |i| {
        unrelated_links[i].unregister();
    };

    var paused_entered = std.atomic.Value(bool).init(false);
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    try g.concurrent(io, struct {
        fn pauseUnrelated(my_io: std.Io, tok: *CancelToken, entered: *std.atomic.Value(bool)) void {
            tok.mu.lock();
            defer tok.mu.unlock();
            entered.store(true, .release);
            my_io.sleep(.fromMilliseconds(150), .awake) catch {};
        }
    }.pauseUnrelated, .{ io, &unrelated_toks[0], &paused_entered });

    while (!paused_entered.load(.acquire)) {
        try io.sleep(.fromMilliseconds(1), .awake);
    }

    // 2. Target token with its own blocked waiter MUST cancel in O(1) microseconds without
    //    touching any of the 1,024 unrelated tokens or the paused lock on unrelated_toks[0].
    var target_tok = CancelToken{};
    var target_waiter = SyncWaiter{ .io = io };
    var target_link = CancelLink{};
    target_link.register(&target_tok, &target_waiter, null);
    defer target_link.unregister();

    var woken = std.atomic.Value(bool).init(false);
    try g.concurrent(io, struct {
        fn waitTarget(my_io: std.Io, w: *SyncWaiter, flag: *std.atomic.Value(bool)) void {
            w.ev.wait(my_io) catch {};
            flag.store(true, .release);
        }
    }.waitTarget, .{ io, &target_waiter, &woken });

    try io.sleep(.fromMilliseconds(5), .awake);
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    target_tok.cancel();
    const t1 = std.Io.Clock.awake.now(io).nanoseconds;
    const cancel_us = @divTrunc(t1 - t0, std.time.ns_per_us);

    while (!woken.load(.acquire)) {
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    const wake_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
    try std.testing.expect(cancel_us < 5_000);
    try std.testing.expect(wake_us < 50_000);

    // Ensure none of the 1,024 unrelated waiters were touched.
    try std.testing.expect(!unrelated_toks[0].isCanceled());
    try std.testing.expect(!unrelated_toks[unrelated_n - 1].isCanceled());
    try g.await(io);
}
