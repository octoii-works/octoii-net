// Core EndpointState ownership: trust/protocol tables, handle registries, Reactor startup, and teardown.
const std = @import("std");
const identity = @import("../identity.zig");
const path = @import("../routing/path.zig");
const budget = @import("../runtime/budget.zig");
const wake = @import("../runtime/wake.zig");
const sync = @import("../runtime/sync.zig");
const reactor = @import("../runtime/reactor.zig");
const ice = @import("../ice/agent.zig");
const openssl = @import("../transport/openssl.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const ephemeral = @import("ephemeral.zig");
const stream_mod = @import("stream.zig");
const connection_mod = @import("connection.zig");
const relay_session = @import("relay_session.zig");
const datapath = @import("datapath.zig");
const detachRouteIceLocked = datapath.detachRouteIceLocked;
const c = openssl.c;
const PeerId = identity.PeerId;
const Identity = identity.Identity;
const AddressCandidate = identity.AddressCandidate;
const Limits = budget.Limits;
const OwnedRuntime = sync.OwnedRuntime;
const NotifyCond = sync.NotifyCond;
const AtomicEngineWakeStats = sync.AtomicEngineWakeStats;
const InitError = types.InitError;
const AdmissionFn = types.AdmissionFn;
const ListenerEngine = engines.ListenerEngine;
const ClientEngine = engines.ClientEngine;
const detachEphemeralIceLocked = ephemeral.detachEphemeralIceLocked;
const EphemeralRelayRoute = ephemeral.EphemeralRelayRoute;
const max_ephemeral_routes_cap = ephemeral.max_ephemeral_routes_cap;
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

pub const InFlightPeerOp = struct {
    peer_id: PeerId,
    revoked: bool = false,
    next: ?*InFlightPeerOp = null,
};

pub const InboundAdmissionSlot = struct {
    in_use: bool = false,
    op: InFlightPeerOp = .{ .peer_id = .{ .bytes = @splat(0) } },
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

    pub fn signalRelayWake(self: *const EndpointState) void {
        if (self.relay_wake_sig.load(.acquire)) |w| w.signal();
    }

    pub fn signalAllEngines(self: *EndpointState) void {
        self.reactor_wake.signal();
        self.signalRelayWake();
    }

    /// Start the single per-Endpoint Reactor executor on first listener or outbound bind.
    /// Caller MUST hold `self.client_init_mutex`. Never spawns more than one Reactor task.
    pub fn ensureReactorStartedLocked(self: *EndpointState) error{ ResourceExhausted, ConcurrencyUnavailable }!void {
        if (self.reactor_started) {
            self.reactor_wake.signal();
            return;
        }
        try self.tracker.reserveWorker();
        errdefer self.tracker.releaseWorker();
        self.group.concurrent(self.io, reactor.reactorLoop, .{self}) catch |err| switch (err) {
            error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
        };
        self.reactor_started = true;
        self.reactor_worker_reserved = true;
        self.reactor_wake.signal();
    }

    pub fn drainIce(self: *EndpointState) void {
        if (!ice.enabled or self.ice_retired.load(.acquire) == null) return;
        var next = self.ice_retired.swap(null, .acq_rel);
        while (next) |agent| {
            next = agent.next;
            agent.destroy(self.allocator());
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

    /// Atomically detach any active ICE carrier serving live connections of `alpn`
    /// back to authenticated Relay when policy forbids direct ICE for `alpn`.
    /// Strict lock order: `client_init_mutex -> engine.mutex -> st.mutex` (zero alloc).
    /// Already-established connections remain alive over authenticated Relay.
    pub fn detachActiveIceForDisallowedProtocol(self: *EndpointState, alpn: []const u8) void {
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

    pub fn shutdownAll(self: *EndpointState) void {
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

    pub fn destroy(self: *EndpointState) void {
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

pub fn startListener(state: *EndpointState, listen_addr: std.Io.net.IpAddress) InitError!void {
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
