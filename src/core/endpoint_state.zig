// Core EndpointState ownership: trust/protocol tables, handle registries, ICE retirement, and atomic flags.
const std = @import("std");
const identity = @import("../identity.zig");
const path = @import("../routing/path.zig");
const path_policy_mod = @import("../routing/path_policy.zig");
const adaptive = @import("../routing/adaptive.zig");
const recovery = @import("../routing/recovery.zig");
const invite_window = @import("../routing/invite_window.zig");
const budget = @import("../runtime/budget.zig");
const wake = @import("../runtime/wake.zig");
const sync = @import("../runtime/sync.zig");
const cmd = @import("../runtime/cmd.zig");
const ice = @import("../ice/agent.zig");
const openssl = @import("../transport/openssl.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const stream_mod = @import("stream.zig");
const connection_mod = @import("connection.zig");
const relay_session = @import("relay_session.zig");
const async_api = @import("async_api.zig");
const PeerId = identity.PeerId;
const Identity = identity.Identity;
const AddressCandidate = identity.AddressCandidate;
const Limits = budget.Limits;
const OwnedRuntime = sync.OwnedRuntime;
const NotifyCond = sync.NotifyCond;
const AtomicEngineWakeStats = sync.AtomicEngineWakeStats;
const AdmissionFn = types.AdmissionFn;
const ListenerEngine = engines.ListenerEngine;
const ClientEngine = engines.ClientEngine;
const InFlightPeerOp = engines.InFlightPeerOp;
const InboundAdmissionSlot = engines.InboundAdmissionSlot;
const StreamState = stream_mod.StreamState;
const Connection = connection_mod.Connection;
const ConnectionState = connection_mod.ConnectionState;
const RelaySession = relay_session.RelaySession;

pub const ConnectionHandlerFn = *const fn (ctx: ?*anyopaque, conn: Connection) void;

pub const ProtocolConfig = struct {
    admission_fn: AdmissionFn,
    admission_ctx: ?*anyopaque = null,
    handler_fn: ?ConnectionHandlerFn = null,
    handler_ctx: ?*anyopaque = null,
    /// Whether connections admitted under this protocol may share an ICE-enabled
    /// direct path route. Defaults to `true`; set `false` for relay-only services
    /// that must never attach to an ICE peer route.
    allow_direct_ice: bool = true,
    /// Optional single-entry provenance constraint enforced inside Net before invoking
    /// `admission_fn`, at atomic publication, and on event delivery. Defaults to `.any`.
    allowed_origin: types.AllowedOrigin = .any,
};

pub const PeerEntry = struct {
    candidates: std.ArrayListUnmanaged(AddressCandidate) = .empty,
    revoked: bool = false,
    last_revoke_seq: u64 = 0,
};

pub const OomRevokeMark = struct {
    peer_id: PeerId = .{ .bytes = @splat(0) },
    seq: u64 = 0,
};

pub const ProtocolEntry = struct {
    alpn: []u8,
    config: ProtocolConfig,
    accept_queue: std.ArrayListUnmanaged(*ConnectionState) = .empty,
    removed: bool = false,
    generation: u64 = 1,
};

pub const EndpointState = struct {
    owned_runtime: ?*OwnedRuntime,
    backing_allocator: std.mem.Allocator,
    io: std.Io,
    tracker: budget.BudgetTracker,
    budget_alloc: budget.BudgetedAllocator,

    id: Identity,
    cert_bundle: openssl.CertBundle,
    require_hybrid_kex: bool,
    /// Explicit opt-in from `Config.enable_direct_probe`. Defaults to `false` (no TLS
    /// negotiation, no probe responder, zero probe packets, zero extra wakeups).
    enable_direct_probe: bool = false,
    /// Monotonic network-change generation bumped on every `Endpoint.networkChanged()` call
    /// (including Direct-only endpoints without an attached Relay session).
    direct_network_epoch: std.atomic.Value(u64) = .init(0),
    limits: Limits,
    path_policy: path_policy_mod.OwnedPathPolicy = .{},

    mutex: sync.WakeableMutex = .{},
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
    /// Local short-lived Direct UDP pairing & targeted revocation-repair windows (protected by `mutex`).
    direct_windows: invite_window.DirectWindowMachine = .{},
    has_direct_windows: std.atomic.Value(bool) = .init(false),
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
    client_init_mutex: sync.WakeableMutex = .{},
    // Protected by `client_init_mutex`; published atomically once initial connect succeeds
    // so the single per-Endpoint Reactor can multiplex steady-state WSS I/O lock-free.
    relay_session: ?*RelaySession = null,
    relay_session_atomic: std.atomic.Value(?*RelaySession) = .init(null),
    /// Bounded lock-free non-blocking Relay registration & contact-sync status snapshot
    /// (`tryRelayStatus`) + coalesced status change/wakeup flags for single-loop hosts.
    published_relay_status: sync.SeqBox(?recovery.Status, null) = .{},
    status_seq: std.atomic.Value(u64) = .init(0),
    status_dirty: std.atomic.Value(bool) = .init(false),
    status_wake_needed: std.atomic.Value(bool) = .init(false),
    client_v4: ?*ClientEngine = null,
    client_v6: ?*ClientEngine = null,
    listener_atomic: std.atomic.Value(?*ListenerEngine) = .init(null),
    client_v4_atomic: std.atomic.Value(?*ClientEngine) = .init(null),
    client_v6_atomic: std.atomic.Value(?*ClientEngine) = .init(null),
    reactor_wake: wake.WakeSignal = .{},
    reactor_started: bool = false,
    reactor_started_atomic: std.atomic.Value(bool) = .init(false),
    reactor_worker_reserved: bool = false,
    cmd_queue: cmd.Queue = .{},
    writer_guard: cmd.WriterGuard = .{},
    async_init_mu: wake.OsMutex = .{},
    async_state: ?*async_api.AsyncState = null,
    async_state_atomic: std.atomic.Value(?*async_api.AsyncState) = .init(null),
    /// Dedicated 1-task group owning ONLY the single per-Endpoint Reactor task so the
    /// Reactor can execute `submitShutdown` inline and join non-Reactor workers in `group`.
    reactor_group: std.Io.Group = .init,
    on_reactor_shutdown: ?*const fn (*EndpointState) void = null,
    /// Non-Reactor background worker tasks (Relay link, admission/handler callbacks, ICE drain).
    group: std.Io.Group = .init,

    // Detach under the route's engine lock (`agent.invalidate()` callback barrier).
    // Join/destroy libjuice threads strictly off-Reactor under `ice_drain_mutex`.
    ice_retired: std.atomic.Value(?*ice.Agent) = .init(null),
    ice_drain_mutex: std.Io.Mutex = .init,
    ice_drain_scheduled: std.atomic.Value(bool) = .init(false),
    relay_wake_sig: std.atomic.Value(?*wake.WakeSignal) = .init(null),

    // Zero-allocation per-engine scheduling diagnostics counters.
    reactor_sched: AtomicEngineWakeStats = .{},
    client_sched: AtomicEngineWakeStats = .{},
    listener_sched: AtomicEngineWakeStats = .{},
    relay_sched: AtomicEngineWakeStats = .{},
    sync_wait_timeouts: std.atomic.Value(u64) = .init(0),
    // Test-only deterministic linearization hooks around Relay adoption (`client_init_mutex -> cl.mutex -> ep.mutex`).
    test_before_relay_adopt_fn: if (@import("builtin").is_test) ?*const fn (?*anyopaque, bool) void else void = if (@import("builtin").is_test) null else {},
    test_before_relay_adopt_ctx: if (@import("builtin").is_test) ?*anyopaque else void = if (@import("builtin").is_test) null else {},
    test_after_relay_adopt_fn: if (@import("builtin").is_test) ?*const fn (?*anyopaque, bool) void else void = if (@import("builtin").is_test) null else {},
    test_after_relay_adopt_ctx: if (@import("builtin").is_test) ?*anyopaque else void = if (@import("builtin").is_test) null else {},
    test_relay_init_worker_done_ev: if (@import("builtin").is_test) ?*std.Io.Event else void = if (@import("builtin").is_test) null else {},
    test_admission_worker_done_ev: if (@import("builtin").is_test) ?*std.Io.Event else void = if (@import("builtin").is_test) null else {},
    /// Test-only fault-injection mode for Direct probe UDP sends (inaccessible outside `builtin.is_test`):
    /// 0 = normal, 1 = transient slow send / EAGAIN, 2 = hard local send failure.
    test_direct_probe_send_mode: if (@import("builtin").is_test) std.atomic.Value(u8) else void = if (@import("builtin").is_test) .init(0) else {},

    pub fn signalRelayWake(self: *const EndpointState) void {
        if (self.relay_wake_sig.load(.acquire)) |w| w.signal();
    }

    pub fn noteStatusChanged(self: *EndpointState) void {
        _ = self.status_seq.fetchAdd(1, .acq_rel);
        self.status_dirty.store(true, .seq_cst);
        self.status_wake_needed.store(true, .seq_cst);
    }

    pub fn publishRelayStatus(self: *EndpointState, status: ?recovery.Status) void {
        if (self.published_relay_status.publish(self.io, status)) {
            self.noteStatusChanged();
        }
    }

    /// Trigger coalesced `HostWaker` notification for pending status changes.
    /// MUST be called strictly OUTSIDE all SDK mutexes (`ep.mutex`, `client_init_mutex`,
    /// `l.mutex`, `cl.mutex`, `events.mu`) to guarantee zero lock re-entrancy.
    pub fn flushStatusWake(self: *EndpointState) void {
        if (!self.status_wake_needed.swap(false, .seq_cst)) return;
        async_api.triggerStatusWake(self);
    }

    pub fn signalAllEngines(self: *EndpointState) void {
        self.reactor_wake.signal();
        self.signalRelayWake();
    }

    pub fn submitReactorCmd(self: *EndpointState, node: *cmd.CmdNode) bool {
        return self.cmd_queue.submit(self.io, &self.reactor_wake, &self.writer_guard, node);
    }

    pub fn assertReactorWriter(self: *const EndpointState) void {
        self.writer_guard.assertWriter();
    }

    pub fn routeIceAgent(_: *const EndpointState, route: *const path.Route) ?*ice.Agent {
        if (!ice.enabled) return null;
        const raw = route.ice_agent orelse return null;
        return @ptrCast(@alignCast(raw));
    }

    pub fn detachRouteIceLocked(self: *EndpointState, route: *path.Route, reason: adaptive.Reason) void {
        if (!ice.enabled) return;
        const agent = self.routeIceAgent(route) orelse return;
        agent.invalidate();
        route.ice_agent = null;
        route.carrier = null;
        route.stopProbing();
        route.choose(.relay, reason);
        const retired = &self.ice_retired;
        agent.next = retired.load(.acquire);
        while (retired.cmpxchgWeak(agent.next, agent, .acq_rel, .acquire)) |prev| agent.next = prev;
    }

    /// Synchronously destroy all retired libjuice agents (`juice_destroy` joins
    /// libjuice's internal worker thread). Serialized under `ice_drain_mutex` so a
    /// caller thread never races past an in-progress off-Reactor destroy and always
    /// observes refunded `tracked_memory_bytes` on return.
    /// NEVER called inline on the active Reactor thread.
    pub fn drainIce(self: *EndpointState) void {
        if (!ice.enabled) return;
        if (std.debug.runtime_safety) {
            std.debug.assert(!self.writer_guard.isCurrentThread());
        }
        // Fast path when idle and no off-Reactor drain is in progress.
        if (self.ice_retired.load(.acquire) == null and !self.ice_drain_scheduled.load(.acquire)) return;
        self.ice_drain_mutex.lockUncancelable(self.io);
        defer self.ice_drain_mutex.unlock(self.io);
        while (self.ice_retired.swap(null, .acq_rel)) |head| {
            var next: ?*ice.Agent = head;
            while (next) |agent| {
                next = agent.next;
                agent.destroy(self.allocator());
            }
        }
    }

    /// Schedule off-Reactor destruction of retired libjuice agents so `juice_destroy`
    /// (`pthread_join`) never stalls the single per-Endpoint Reactor thread.
    pub fn scheduleDrainIceOffReactor(self: *EndpointState) void {
        if (!ice.enabled or self.ice_retired.load(.acquire) == null) return;
        if (self.isClosing()) return;
        if (self.ice_drain_scheduled.swap(true, .acq_rel)) return;
        if (self.tracker.reserveWorker()) |_| {
            self.group.concurrent(self.io, struct {
                fn run(ep: *EndpointState) void {
                    defer ep.tracker.releaseWorker();
                    defer ep.ice_drain_scheduled.store(false, .release);
                    ep.drainIce();
                }
            }.run, .{self}) catch {
                self.tracker.releaseWorker();
                self.ice_drain_scheduled.store(false, .release);
            };
        } else |_| {
            self.ice_drain_scheduled.store(false, .release);
        }
    }

    pub fn allocator(self: *EndpointState) std.mem.Allocator {
        return self.budget_alloc.allocator();
    }

    pub fn isClosing(self: *const EndpointState) bool {
        return self.closing.load(.acquire);
    }

    pub fn beginOp(self: *EndpointState) bool {
        if (self.isClosing()) return false;
        _ = self.active_ops.fetchAdd(1, .acq_rel);
        if (self.isClosing()) {
            self.endOp();
            return false;
        }
        return true;
    }

    pub fn endOp(self: *EndpointState) void {
        const prev = self.active_ops.fetchSub(1, .acq_rel);
        std.debug.assert(prev > 0);
        if (prev == 1) {
            self.ops_mutex.lockUncancelable(self.io);
            self.ops_cond.broadcast(self.io);
            self.ops_mutex.unlock(self.io);
        }
    }

    pub fn waitForActiveOps(self: *EndpointState) void {
        self.ops_mutex.lockUncancelable(self.io);
        defer self.ops_mutex.unlock(self.io);
        while (self.active_ops.load(.acquire) > 0) {
            self.ops_cond.waitUncancelable(self.io, &self.ops_mutex);
        }
    }

    pub fn linkInFlightPeerOpLocked(self: *EndpointState, node: *InFlightPeerOp) void {
        node.next = self.inflight_peer_ops;
        self.inflight_peer_ops = node;
    }

    pub fn unlinkInFlightPeerOpLocked(self: *EndpointState, target: *InFlightPeerOp) void {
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

    pub fn acquireInboundSlotLocked(self: *EndpointState, l: *ListenerEngine, peer_id: PeerId) ?*InboundAdmissionSlot {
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

    pub fn releaseInboundSlotLocked(self: *EndpointState, slot: *InboundAdmissionSlot) void {
        self.unlinkInFlightPeerOpLocked(&slot.op);
        slot.in_use = false;
    }

    pub fn recordOomRevokeLocked(self: *EndpointState, peer_id: PeerId, seq: u64) void {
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

    pub fn latestOomRevokeSeqLocked(self: *const EndpointState, peer_id: PeerId) u64 {
        var latest: u64 = 0;
        for (self.oom_revoked) |mark| {
            if (mark.seq > latest and mark.peer_id.eql(peer_id)) {
                latest = mark.seq;
            }
        }
        return latest;
    }

    pub fn hasOomRevokeSinceLocked(self: *const EndpointState, peer_id: PeerId, started_rev_seq: u64) bool {
        for (self.oom_revoked) |mark| {
            if (mark.seq > started_rev_seq and mark.peer_id.eql(peer_id)) {
                return true;
            }
        }
        return false;
    }

    /// Authoritative current revocation status under `self.mutex`: returns `true` iff
    /// `peer_id` is currently revoked (including an un-reenrolled OOM tombstone).
    /// Unlike `isPeerOpRevokedLocked`, this returns `false` after explicit `enrollPeer`.
    pub fn isPeerCurrentlyRevokedLocked(self: *const EndpointState, peer_id: PeerId) bool {
        if (self.peers.get(peer_id.bytes)) |entry| {
            return entry.revoked;
        }
        return self.hasOomRevokeSinceLocked(peer_id, 0);
    }

    /// Returns the exact current `last_revoke_seq` if `peer_id` is currently revoked, or `null`
    /// if not currently revoked. Used to bind F2 targeted revocation repair invites to the exact
    /// revocation generation without calling `enrollPeer` early.
    pub fn currentRevokeSeqLocked(self: *const EndpointState, peer_id: PeerId) ?u64 {
        if (self.peers.get(peer_id.bytes)) |entry| {
            if (entry.revoked and entry.last_revoke_seq != 0) return entry.last_revoke_seq;
            return null;
        }
        var latest: u64 = 0;
        for (self.oom_revoked) |mark| {
            if (mark.peer_id.eql(peer_id) and mark.seq > latest) latest = mark.seq;
        }
        return if (latest != 0) latest else null;
    }

    /// Returns true iff `peer_id` has NOT been revoked again since `repair_rev_seq`
    /// (its latest revocation sequence is still exactly `repair_rev_seq`).
    /// Permits ONLY the exact F2 targeted-repair route & pairing ALPN while the peer remains
    /// revoked for all ordinary service ALPNs, and invalidates immediately on any newer revocation.
    pub fn isRepairRevocationGenerationValidLocked(self: *const EndpointState, peer_id: PeerId, repair_rev_seq: u64) bool {
        if (repair_rev_seq == 0) return false;
        if (self.hasOomRevokeSinceLocked(peer_id, repair_rev_seq)) return false;
        if (self.peers.get(peer_id.bytes)) |entry| {
            return entry.last_revoke_seq == repair_rev_seq;
        }
        for (self.oom_revoked) |mark| {
            if (mark.peer_id.eql(peer_id) and mark.seq == repair_rev_seq) return true;
        }
        return false;
    }

    pub fn isRepairRevocationGenerationValid(self: *EndpointState, peer_id: PeerId, repair_rev_seq: u64) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.isRepairRevocationGenerationValidLocked(peer_id, repair_rev_seq);
    }

    pub fn isPeerCurrentlyRevoked(self: *EndpointState, peer_id: PeerId) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.isPeerCurrentlyRevokedLocked(peer_id);
    }

    pub fn isPeerRevoked(self: *EndpointState, peer_id: PeerId) bool {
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
    pub fn isPreLinkInboundRevokedLocked(self: *const EndpointState, peer_id: PeerId, started_rev_seq: u64) bool {
        if (self.isPeerOpRevokedLocked(peer_id, started_rev_seq)) return true;
        return started_rev_seq < self.oom_revoked_evicted_seq;
    }

    /// Trust check for an operation already tracked on `inflight_peer_ops` or `all_connections`.
    /// Does NOT depend on evictable history: `inflight_peer_ops` / `all_connections` receive
    /// exact per-peer revocation directly.
    pub fn isPeerOpRevokedLocked(self: *const EndpointState, peer_id: PeerId, started_rev_seq: u64) bool {
        if (self.peers.get(peer_id.bytes)) |entry| {
            if (entry.revoked or entry.last_revoke_seq > started_rev_seq) return true;
        }
        return self.hasOomRevokeSinceLocked(peer_id, started_rev_seq);
    }

    pub fn isPeerOpRevoked(self: *EndpointState, peer_id: PeerId, started_rev_seq: u64, inflight: ?*const InFlightPeerOp) bool {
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
    pub fn shouldRevokeRouteLocked(self: *const EndpointState, peer_id: PeerId, oom_failed: bool) bool {
        if (self.peers.get(peer_id.bytes)) |entry| {
            return entry.revoked;
        }
        return oom_failed;
    }

    pub fn isProtocolDirectIceAllowedLocked(self: *const EndpointState, alpn: []const u8) bool {
        // Outbound-only dialers do not register application protocols locally.
        // Reject only when `alpn` is registered locally with `allow_direct_ice == false`
        // or has been unregistered.
        const entry = self.protocols.get(alpn) orelse return true;
        return !entry.removed and entry.config.allow_direct_ice;
    }

    pub fn isProtocolDirectIceAllowed(self: *EndpointState, alpn: []const u8) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.isProtocolDirectIceAllowedLocked(alpn);
    }

    pub fn matchRegisteredAlpn(ctx: ?*anyopaque, offered: []const u8) bool {
        const self: *EndpointState = @ptrCast(@alignCast(ctx orelse return false));
        if (self.isClosing()) return false;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const entry = self.protocols.get(offered) orelse return false;
        return !entry.removed;
    }

    pub fn registerOwnedConnection(self: *EndpointState, conn: *ConnectionState) error{OutOfMemory}!void {
        self.owned_mutex.lockUncancelable(self.io);
        defer self.owned_mutex.unlock(self.io);
        try self.owned_connections.append(self.allocator(), conn);
    }

    pub fn unregisterOwnedConnection(self: *EndpointState, conn: *ConnectionState) void {
        self.owned_mutex.lockUncancelable(self.io);
        defer self.owned_mutex.unlock(self.io);
        for (self.owned_connections.items, 0..) |item, idx| {
            if (item == conn) {
                _ = self.owned_connections.swapRemove(idx);
                break;
            }
        }
    }

    pub fn registerOwnedStream(self: *EndpointState, st: *StreamState) error{OutOfMemory}!void {
        self.owned_mutex.lockUncancelable(self.io);
        defer self.owned_mutex.unlock(self.io);
        try self.owned_streams.append(self.allocator(), st);
    }

    pub fn unregisterOwnedStream(self: *EndpointState, st: *StreamState) void {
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
    pub fn clientEngines(self: *EndpointState) [2]?*ClientEngine {
        self.client_init_mutex.lockUncancelable(self.io);
        defer self.client_init_mutex.unlock(self.io);
        return .{ self.client_v4, self.client_v6 };
    }

    pub fn unregisterConnection(self: *EndpointState, conn: *ConnectionState) bool {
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
};
