// Public Endpoint facade delegating to ownership-aligned core and runtime modules.
const std = @import("std");
const identity = @import("identity.zig");
const peer_address = @import("peer_address.zig");
const budget = @import("runtime/budget.zig");
const sync = @import("runtime/sync.zig");
const reactor = @import("runtime/reactor.zig");
const path = @import("routing/path.zig");
const path_policy = @import("routing/path_policy.zig");
const recovery = @import("routing/recovery.zig");
const contact_sync = @import("routing/contact_sync.zig");
const relay = @import("transport/relay_client.zig");
const net_if = @import("transport/net_if.zig");
const openssl = @import("transport/openssl.zig");

const types = @import("core/types.zig");
const endpoint_state = @import("core/endpoint_state.zig");
const lifecycle = @import("core/lifecycle.zig");
const peers = @import("core/peers.zig");
const admission = @import("core/admission.zig");
const dial = @import("core/dial.zig");
const relay_session = @import("core/relay_session.zig");
const connection_mod = @import("core/connection.zig");
const stream_mod = @import("core/stream.zig");
const async_api = @import("core/async_api.zig");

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

pub const Runtime = sync.Runtime;
pub const CancelToken = sync.CancelToken;

pub const IceLoopbackFamily = types.IceLoopbackFamily;
pub const IcePrefix = types.IcePrefix;
pub const IceStunConfig = types.IceStunConfig;
pub const IceConfig = types.IceConfig;
pub const PathPolicy = types.PathPolicy;
pub const RelayBinding = types.RelayBinding;
pub const RelayPeer = types.RelayPeer;
pub const Config = types.Config;
pub const AdmissionDecision = types.AdmissionDecision;
pub const AdmissionInfo = types.AdmissionInfo;
pub const AdmissionFn = types.AdmissionFn;
pub const ConnectionOrigin = types.ConnectionOrigin;
pub const AllowedOrigin = types.AllowedOrigin;
pub const DirectPairingWindowOptions = types.DirectPairingWindowOptions;
pub const DirectPairingWindowOpened = types.DirectPairingWindowOpened;
pub const ConnectionHandlerFn = endpoint_state.ConnectionHandlerFn;
pub const ProtocolConfig = endpoint_state.ProtocolConfig;
pub const ConnectOptions = types.ConnectOptions;
pub const StreamOptions = types.StreamOptions;
pub const IoOptions = types.IoOptions;
pub const AsyncConnectOptions = types.AsyncConnectOptions;
pub const AsyncConnectAddressOptions = types.AsyncConnectAddressOptions;
pub const InitError = types.InitError;
pub const ConnectError = types.ConnectError;
pub const AcceptError = types.AcceptError;
pub const StreamOpenError = types.StreamOpenError;
pub const StreamAcceptError = types.StreamAcceptError;
pub const StreamReadError = types.StreamReadError;
pub const StreamWriteError = types.StreamWriteError;

pub const Connection = connection_mod.Connection;
pub const Stream = stream_mod.Stream;
pub const OpId = async_api.OpId;
pub const HostWaker = async_api.HostWaker;
pub const DrainResult = async_api.DrainResult;
pub const EventBuffer = async_api.EventBuffer;
pub const EndpointEvent = async_api.EndpointEvent;
pub const ConnectionWatchEvent = async_api.ConnectionWatchEvent;
pub const StreamWatchEvent = async_api.StreamWatchEvent;
pub const OpResult = async_api.OpResult;
pub const SubmitError = async_api.SubmitError;
pub const RelayContactsSyncResult = async_api.RelayContactsSyncResult;
pub const RelayInviteOptions = relay_session.RelayInviteOptions;
pub const RelayInviteOpened = relay_session.RelayInviteOpened;
pub const AsyncRelayOpOptions = async_api.AsyncRelayOpOptions;
pub const ManagedContactStatus = contact_sync.Status;
pub const RelayContactFailure = contact_sync.LastSyncFailure;

const EndpointState = endpoint_state.EndpointState;
const OwnedRuntime = sync.OwnedRuntime;

pub const Endpoint = struct {
    state: ?*EndpointState,

    /// Ordinary constructor. The endpoint owns the allocator and `std.Io.Threaded`
    /// runtime it creates at a stable heap address.
    pub fn init(config: Config) InitError!Endpoint {
        try config.limits.validate();
        const owned_policy = try path_policy.validateInit(config.path_policy, config.listen_address != null, net_if.supports_interface_pinning);
        const owned_rt = try OwnedRuntime.create(config.limits.max_workers);
        errdefer owned_rt.destroy();
        return try initInternal(owned_rt.runtime(), config, owned_rt, owned_policy, .{}, false);
    }

    /// Host-integration constructor borrowing caller `Allocator` and `std.Io`.
    pub fn initWithRuntime(runtime: Runtime, config: Config) InitError!Endpoint {
        try config.limits.validate();
        const owned_policy = try path_policy.validateInit(config.path_policy, config.listen_address != null, net_if.supports_interface_pinning);
        return try initInternal(runtime, config, null, owned_policy, .{}, false);
    }

    fn initInternal(
        runtime: Runtime,
        config: Config,
        owned_rt: ?*OwnedRuntime,
        owned_policy: path_policy.OwnedPathPolicy,
        cert_spec: openssl.CertSpec,
        enable_direct_probe_experimental: bool,
    ) InitError!Endpoint {
        if (@sizeOf(EndpointState) > config.limits.max_tracked_memory) {
            return error.ResourceExhausted;
        }

        const state = try runtime.allocator.create(EndpointState);
        errdefer runtime.allocator.destroy(state);

        const id = config.identity orelse Identity.generate(runtime.io);
        var cert_bundle = try openssl.createSelfSignedCert(id, cert_spec);
        errdefer cert_bundle.deinit();

        var reactor_wake = try reactor.initWake();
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
            .enable_direct_probe_experimental = enable_direct_probe_experimental,
            .limits = config.limits,
            .path_policy = owned_policy,
            .reactor_wake = reactor_wake,
            .on_reactor_shutdown = lifecycle.shutdownFromReactor,
        };
        state.budget_alloc.tracker = &state.tracker;
        if (!state.tracker.tryReserveMemory(@sizeOf(EndpointState))) {
            return error.ResourceExhausted;
        }
        errdefer state.tracker.releaseMemory(@sizeOf(EndpointState));
        errdefer state.tracker.deinit(runtime.allocator);

        if (config.listen_address) |listen_addr| {
            try lifecycle.startListener(state, listen_addr);
        }

        return .{ .state = state };
    }

    pub fn shutdown(self: *Endpoint) void {
        if (self.state) |st| lifecycle.shutdownAll(st);
    }

    pub fn deinit(self: *Endpoint) void {
        if (self.state) |st| {
            self.state = null;
            lifecycle.destroy(st);
        }
    }

    pub fn peerId(self: *const Endpoint) PeerId {
        return self.state.?.id.peerId();
    }

    pub fn listenAddress(self: *const Endpoint) ?std.Io.net.IpAddress {
        const st = self.state orelse return null;
        if (st.isClosing()) return null;
        const l = st.listener orelse return null;
        const sock = l.port.socket orelse return null;
        return sock.address;
    }

    pub fn address(self: *const Endpoint) error{EndpointClosed}!PeerAddress {
        const st = self.state orelse return error.EndpointClosed;
        return peers.exportAddress(st);
    }

    pub fn budgetSnapshot(self: *const Endpoint) BudgetSnapshot {
        const st = self.state orelse return std.mem.zeroes(BudgetSnapshot);
        return st.tracker.snapshot();
    }

    pub fn enrollPeer(self: *Endpoint, peer_id: PeerId, candidates: []const AddressCandidate) error{ EndpointClosed, OutOfMemory }!void {
        const st = self.state orelse return error.EndpointClosed;
        return peers.enrollPeer(st, peer_id, candidates);
    }

    pub fn updatePeerCandidates(self: *Endpoint, peer_id: PeerId, candidates: []const AddressCandidate) error{ EndpointClosed, PeerNotEnrolled, OutOfMemory }!void {
        const st = self.state orelse return error.EndpointClosed;
        return peers.updatePeerCandidates(st, peer_id, candidates);
    }

    pub fn revokePeer(self: *Endpoint, peer_id: PeerId) error{OutOfMemory}!void {
        const st = self.state orelse return;
        return peers.revokePeer(st, peer_id);
    }

    pub fn registerProtocol(self: *Endpoint, alpn: []const u8, protocol: ProtocolConfig) error{ InvalidAlpn, EndpointClosed, OutOfMemory }!void {
        const st = self.state orelse return error.EndpointClosed;
        return admission.registerProtocol(st, alpn, protocol);
    }

    pub fn unregisterProtocol(self: *Endpoint, alpn: []const u8) void {
        const st = self.state orelse return;
        admission.unregisterProtocol(st, alpn);
    }

    pub fn connect(self: *Endpoint, peer_id: PeerId, alpn: []const u8) ConnectError!Connection {
        return self.connectWithOptions(peer_id, alpn, .{});
    }

    pub fn connectWithOptions(self: *Endpoint, peer_id: PeerId, alpn: []const u8, opts: ConnectOptions) ConnectError!Connection {
        const st = self.state orelse return error.EndpointClosed;
        return dial.connectWithOptions(st, peer_id, alpn, opts);
    }

    pub fn connectAddress(self: *Endpoint, peer: PeerAddress, alpn: []const u8) ConnectError!Connection {
        return self.connectAddressWithOptions(peer, alpn, .{});
    }

    pub fn connectAddressWithOptions(self: *Endpoint, peer: PeerAddress, alpn: []const u8, opts: IoOptions) ConnectError!Connection {
        const st = self.state orelse return error.EndpointClosed;
        return dial.connectAddressAt(st, peer, alpn, opts, null);
    }

    pub fn acceptConnection(self: *Endpoint, alpn: []const u8) AcceptError!Connection {
        return self.acceptConnectionWithOptions(alpn, .{});
    }

    pub fn acceptConnectionWithOptions(self: *Endpoint, alpn: []const u8, opts: IoOptions) AcceptError!Connection {
        const st = self.state orelse return error.EndpointClosed;
        return admission.acceptConnectionWithOptions(st, alpn, opts);
    }

    pub fn prepareOutbound(self: *Endpoint, family: std.Io.net.IpAddress.Family) ConnectError!std.Io.net.IpAddress {
        const st = self.state orelse return error.EndpointClosed;
        if (!st.beginOp()) return error.EndpointClosed;
        defer st.endOp();
        path_policy.checkDirectControlAction(st.path_policy, .prepare_outbound) catch return error.NoRoute;
        const engine = try dial.ensureClientEngine(st, family);
        const sock = engine.port.socket orelse return error.NoRoute;
        return sock.address;
    }

    pub fn attachRelay(self: *Endpoint, config: relay.Config, binding: RelayBinding) !void {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.attachRelay(st, config, binding);
    }

    pub fn attachRelayPeers(self: *Endpoint, config: relay.Config, peer_list: []const RelayPeer) !void {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.attachRelayPeers(st, config, peer_list);
    }

    pub fn attachRelayHost(self: *Endpoint, config: relay.Config) !void {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.attachRelayHost(st, config);
    }

    pub fn syncRelayContacts(self: *Endpoint, revision: u64, contact_list: []const PeerId, opts: IoOptions) !RelayContactsSyncResult {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.syncRelayContacts(st, revision, contact_list, opts);
    }

    pub fn attachRelayDialer(self: *Endpoint, config: relay.Config, target: PeerId) !void {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.attachRelayDialer(st, config, target);
    }

    pub fn attachRelayDialerInvite(self: *Endpoint, config: relay.Config, target: PeerId, claim_secret: [32]u8) !void {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.attachRelayDialerInvite(st, config, target, claim_secret);
    }

    pub fn openRelayInvite(self: *Endpoint, opts: RelayInviteOptions) !RelayInviteOpened {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.openRelayInvite(st, opts);
    }

    pub fn closeRelayInvite(self: *Endpoint, invite_id: u64, opts: IoOptions) !void {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.closeRelayInvite(st, invite_id, opts);
    }

    pub fn openDirectPairingWindow(self: *Endpoint, opts: DirectPairingWindowOptions) !DirectPairingWindowOpened {
        const st = self.state orelse return error.EndpointClosed;
        return admission.openDirectPairingWindow(st, opts);
    }

    pub fn closeDirectPairingWindow(self: *Endpoint, window_id: u64) !void {
        const st = self.state orelse return error.EndpointClosed;
        return admission.closeDirectPairingWindow(st, window_id);
    }

    pub fn selectPeerPath(self: *Endpoint, peer: PeerId, kind: path.Kind) !void {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.selectPeerPath(st, peer, kind);
    }

    pub fn selectPath(self: *Endpoint, kind: path.Kind) !void {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.selectPath(st, kind);
    }

    pub fn relayStatus(self: *Endpoint) ?recovery.Status {
        const st = self.state orelse return null;
        return relay_session.relayStatus(st);
    }

    /// Bounded, non-blocking, lock-free snapshot of current Relay registration & managed
    /// contact synchronization status for single-loop hosts (`kqueue`/`epoll`).
    /// Never acquires `ep.mutex`, `client_init_mutex`, or any engine mutex.
    /// Returns `error.Busy` only under concurrent snapshot publication (arming coalesced
    /// status recheck automatically).
    pub fn tryRelayStatus(self: *const Endpoint) error{Busy}!?recovery.Status {
        const st = self.state orelse return null;
        return st.published_relay_status.tryRead() catch |err| {
            st.status_dirty.store(true, .seq_cst);
            st.status_wake_needed.store(true, .seq_cst);
            return err;
        };
    }

    /// Monotonic lock-free version counter incremented whenever `Endpoint` Relay status
    /// or any `Connection` path status snapshot changes.
    pub fn statusVersion(self: *const Endpoint) u64 {
        const st = self.state orelse return 0;
        return st.status_seq.load(.acquire);
    }

    pub fn networkChanged(self: *Endpoint) void {
        const st = self.state orelse return;
        relay_session.networkChanged(st);
    }

    pub fn updateDirectAddress(self: *Endpoint, peer: PeerId, role: @FieldType(RelayBinding, "role"), direct_addr: std.Io.net.IpAddress) !void {
        const st = self.state orelse return error.EndpointClosed;
        return relay_session.updateDirectAddress(st, peer, role, direct_addr);
    }

    // --- Non-blocking SDK-driven Event-Loop Host Integration (RFC-0006) ---
    // Offline setup/teardown barriers (may block): `init`, `initWithRuntime`, `setHostWaker`,
    // `shutdown`, `deinit`.
    // Hot-loop steps (bounded, non-blocking, retryable via `error.Busy` / `has_more` / `false`
    // with automatic `HostWaker` notification on lock release): `drainEvents`, `rearmHostWaker`,
    // `releaseEventBuffer`, `cancelOp`, and all `submit*` operations.

    pub fn setHostWaker(self: *Endpoint, waker: ?HostWaker) error{ EndpointClosed, OutOfMemory, ResourceExhausted, ConcurrencyUnavailable }!void {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.setHostWaker(st, waker);
    }

    pub fn drainEvents(self: *Endpoint, out: []EndpointEvent) DrainResult {
        const st = self.state orelse return .{ .count = 0, .has_more = false };
        return async_api.drainEvents(st, out);
    }

    pub fn rearmHostWaker(self: *Endpoint) bool {
        const st = self.state orelse return true;
        return async_api.rearmHostWaker(st);
    }

    pub fn releaseEventBuffer(self: *Endpoint, buf: EventBuffer) void {
        const st = self.state orelse return;
        async_api.releaseEventBuffer(st, buf);
    }

    pub fn submitConnect(self: *Endpoint, peer_id: PeerId, alpn: []const u8, opts: AsyncConnectOptions) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitConnect(st, peer_id, alpn, opts);
    }

    pub fn submitConnectAddress(self: *Endpoint, peer_addr: PeerAddress, alpn: []const u8, opts: AsyncConnectAddressOptions) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitConnectAddress(st, peer_addr, alpn, opts);
    }

    pub fn submitAcceptConnection(self: *Endpoint, alpn: []const u8) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitAcceptConnection(st, alpn);
    }

    pub fn submitAcceptStream(self: *Endpoint, conn: *Connection) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitAcceptStream(st, conn);
    }

    pub fn submitCloseStream(self: *Endpoint, stream: *Stream) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitCloseStream(st, stream);
    }

    pub fn submitCloseConnection(self: *Endpoint, conn: *Connection) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitCloseConnection(st, conn);
    }

    pub fn submitOpenStream(self: *Endpoint, conn: *Connection, opts: StreamOptions) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitOpenStream(st, conn, false, opts);
    }

    pub fn submitOpenUniStream(self: *Endpoint, conn: *Connection, opts: StreamOptions) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitOpenStream(st, conn, true, opts);
    }

    pub fn submitRead(self: *Endpoint, stream: *Stream, max_bytes: usize) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitRead(st, stream, max_bytes);
    }

    pub fn submitWrite(self: *Endpoint, stream: *Stream, data: []const u8) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitWrite(st, stream, data);
    }

    pub fn submitFinishWrite(self: *Endpoint, stream: *Stream) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitFinishWrite(st, stream);
    }

    pub fn submitResetWrite(self: *Endpoint, stream: *Stream, app_error_code: u64) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitResetWrite(st, stream, app_error_code);
    }

    pub fn submitStopRead(self: *Endpoint, stream: *Stream, app_error_code: u64) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitStopRead(st, stream, app_error_code);
    }

    pub fn submitWatchConnection(self: *Endpoint, conn: *Connection) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitWatchConnection(st, conn);
    }

    pub fn submitWatchStream(self: *Endpoint, stream: *Stream) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitWatchStream(st, stream);
    }

    pub fn submitRevokePeer(self: *Endpoint, peer_id: PeerId) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitRevokePeer(st, peer_id);
    }

    pub fn submitAttachRelayHost(self: *Endpoint, config: relay.Config) !OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitAttachRelayHost(st, config);
    }

    pub fn submitSyncRelayContacts(
        self: *Endpoint,
        revision: u64,
        contact_list: []const PeerId,
        opts: AsyncRelayOpOptions,
    ) (SubmitError || error{ InvalidRevision, QuotaExceeded })!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitSyncRelayContacts(st, revision, contact_list, opts);
    }

    pub fn submitAttachRelayDialer(self: *Endpoint, config: relay.Config, target: PeerId) !OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitAttachRelayDialer(st, config, target);
    }

    pub fn submitAttachRelayDialerInvite(self: *Endpoint, config: relay.Config, target: PeerId, claim_secret: [32]u8) !OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitAttachRelayDialerInvite(st, config, target, claim_secret);
    }

    pub fn submitOpenRelayInvite(self: *Endpoint, opts: RelayInviteOptions) !OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitOpenRelayInvite(st, opts);
    }

    pub fn submitCloseRelayInvite(
        self: *Endpoint,
        invite_id: u64,
        opts: AsyncRelayOpOptions,
    ) (SubmitError || error{InvalidInviteId})!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitCloseRelayInvite(st, invite_id, opts);
    }

    pub fn submitOpenDirectPairingWindow(
        self: *Endpoint,
        opts: DirectPairingWindowOptions,
    ) !OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitOpenDirectPairingWindow(st, opts);
    }

    pub fn submitCloseDirectPairingWindow(
        self: *Endpoint,
        window_id: u64,
    ) (SubmitError || error{InvalidInviteId})!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return async_api.submitCloseDirectPairingWindow(st, window_id);
    }

    pub fn submitShutdown(self: *Endpoint) SubmitError!OpId {
        const st = self.state orelse return error.EndpointClosed;
        return lifecycle.submitShutdown(st);
    }

    pub fn cancelOp(self: *Endpoint, op_id: OpId) void {
        const st = self.state orelse return;
        async_api.cancelOp(st, op_id);
    }
};

/// Package-internal test constructor allowing synthetic certificate fault injection
/// without exposing OpenSSL certificate internals on public `Config`.
pub fn initWithCertSpecForTest(runtime: Runtime, config: Config, cert_spec: openssl.CertSpec) InitError!Endpoint {
    try config.limits.validate();
    const owned_policy = try path_policy.validateInit(config.path_policy, config.listen_address != null, net_if.supports_interface_pinning);
    return try Endpoint.initInternal(runtime, config, null, owned_policy, cert_spec, false);
}

/// Package-internal owned-runtime test constructor allowing synthetic certificate fault injection.
pub fn initOwnedWithCertSpecForTest(config: Config, cert_spec: openssl.CertSpec) InitError!Endpoint {
    try config.limits.validate();
    const owned_policy = try path_policy.validateInit(config.path_policy, config.listen_address != null, net_if.supports_interface_pinning);
    const owned_rt = try OwnedRuntime.create(config.limits.max_workers);
    errdefer owned_rt.destroy();
    return try Endpoint.initInternal(owned_rt.runtime(), config, owned_rt, owned_policy, cert_spec, false);
}

/// Explicitly unstable/experimental 0.6.2 Direct-only connection probe entry points.
/// NOT frozen public API; production defaults (`Endpoint.init` / `initWithRuntime`) are unchanged.
pub const experimental_direct_probe = struct {
    pub const Options = async_api.DirectProbeOptions;
    pub const Outcome = async_api.DirectProbeOutcome;
    pub const Completion = async_api.DirectProbeCompletion;
    pub const Result = async_api.DirectProbeResult;
    pub const Event = async_api.DirectProbeEvent;
    pub const DrainResult = async_api.DirectProbeDrainResult;
    pub const SubmitError = async_api.SubmitDirectProbeError;

    pub fn initEndpoint(config: Config) InitError!Endpoint {
        try config.limits.validate();
        const owned_policy = try path_policy.validateInit(config.path_policy, config.listen_address != null, net_if.supports_interface_pinning);
        const owned_rt = try OwnedRuntime.create(config.limits.max_workers);
        errdefer owned_rt.destroy();
        return try Endpoint.initInternal(owned_rt.runtime(), config, owned_rt, owned_policy, .{}, true);
    }

    pub fn initEndpointWithRuntime(runtime: Runtime, config: Config) InitError!Endpoint {
        try config.limits.validate();
        const owned_policy = try path_policy.validateInit(config.path_policy, config.listen_address != null, net_if.supports_interface_pinning);
        return try Endpoint.initInternal(runtime, config, null, owned_policy, .{}, true);
    }

    pub fn submitProbeConnection(ep: *Endpoint, conn: *Connection, opts: Options) async_api.SubmitDirectProbeError!OpId {
        const st = ep.state orelse return error.EndpointClosed;
        return async_api.submitDirectProbe(st, conn, opts);
    }

    pub fn drainProbeEvents(ep: *Endpoint, out: []Event) async_api.DirectProbeDrainResult {
        const st = ep.state orelse return .{};
        return async_api.drainDirectProbeEvents(st, out);
    }

    /// Test-only local send fault injection: 0 = normal, 1 = transient would_block/slow send, 2 = hard failure.
    pub fn setTestSendMode(ep: *Endpoint, mode: u8) void {
        const st = ep.state orelse return;
        st.test_direct_probe_send_mode.store(mode, .release);
        if (mode == 0) st.reactor_wake.signal();
    }

    pub const StatsSnapshot = struct {
        challenges_started: u64 = 0,
        waiters_coalesced: u64 = 0,
        conflicts_rejected: u64 = 0,
        stale_replies_ignored: u64 = 0,
        peer_supported: bool = false,
        path_gen: u64 = 0,
    };

    pub fn statsSnapshot(conn: *const Connection) StatsSnapshot {
        const cs = conn.state orelse return .{};
        const m = cs.owner.mutex();
        m.lockUncancelable(cs.endpoint.io);
        defer m.unlock(cs.endpoint.io);
        return .{
            .challenges_started = cs.direct_probe_machine.challenges_started,
            .waiters_coalesced = cs.direct_probe_machine.waiters_coalesced,
            .conflicts_rejected = cs.direct_probe_machine.conflicts_rejected,
            .stale_replies_ignored = cs.direct_probe_machine.stale_replies_ignored,
            .peer_supported = cs.direct_probe_peer_supported,
            .path_gen = cs.direct_probe_machine.path_gen,
        };
    }
};

/// Explicitly unstable Reactor scheduling & wake diagnostics.
/// Intended for benchmarks and regression telemetry; fields and counters may change
/// without notice across minor releases.
pub const unstable_diagnostics = struct {
    pub const EngineWakeStats = sync.EngineWakeStats;
    pub const ScheduleSnapshot = sync.ScheduleSnapshot;

    pub fn scheduleSnapshot(ep: *const Endpoint) ScheduleSnapshot {
        const st = ep.state orelse return .{};
        return .{
            .reactor = st.reactor_sched.snapshot(),
            .client = st.client_sched.snapshot(),
            .listener = st.listener_sched.snapshot(),
            .relay_link = st.relay_sched.snapshot(),
            .sync_wait_timeouts = st.sync_wait_timeouts.load(.monotonic),
            .cmd_submits = st.cmd_queue.submit_count.load(.monotonic),
            .cmd_submit_wait_ns = st.cmd_queue.submit_wait_ns_total.load(.monotonic),
            .cmd_exec_ns = st.cmd_queue.exec_ns_total.load(.monotonic),
        };
    }

    pub fn resetScheduleStats(ep: *Endpoint) void {
        const st = ep.state orelse return;
        st.reactor_sched.reset();
        st.client_sched.reset();
        st.listener_sched.reset();
        st.relay_sched.reset();
        st.sync_wait_timeouts.store(0, .monotonic);
        st.cmd_queue.submit_count.store(0, .monotonic);
        st.cmd_queue.submit_wait_ns_total.store(0, .monotonic);
        st.cmd_queue.exec_ns_total.store(0, .monotonic);
    }
};
