// Top-level Endpoint lifecycle orchestration: listener bind, coordinated shutdown, and resource reclamation.
const std = @import("std");
const reactor = @import("../runtime/reactor.zig");
const path = @import("../routing/path.zig");
const direct_probe = @import("../routing/direct_probe.zig");
const invite_window = @import("../routing/invite_window.zig");
const openssl = @import("../transport/openssl.zig");
const net_if = @import("../transport/net_if.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const ephemeral = @import("ephemeral.zig");
const endpoint_state = @import("endpoint_state.zig");
const relay_session = @import("relay_session.zig");
const connection_mod = @import("connection.zig");
const async_api = @import("async_api.zig");
const c = openssl.c;
const InitError = types.InitError;
const ListenerEngine = engines.ListenerEngine;
const ClientEngine = engines.ClientEngine;
const InboundAdmissionSlot = engines.InboundAdmissionSlot;
const detachEphemeralIceLocked = ephemeral.detachEphemeralIceLocked;
const EndpointState = endpoint_state.EndpointState;
const ConnectionState = connection_mod.ConnectionState;

pub fn startListener(state: *EndpointState, listen_addr: std.Io.net.IpAddress) InitError!void {
    _ = try startListenerInternal(state, listen_addr, std.meta.activeTag(listen_addr));
}

/// Initialize a socketless `ListenerEngine` for strict Relay-only endpoints
/// (`path_policy.allow_direct == false`). Opens ZERO UDP descriptors in the OS kernel.
pub fn startRelayOnlyListener(state: *EndpointState, family: std.Io.net.IpAddress.Family) InitError!*ListenerEngine {
    return startListenerInternal(state, null, family);
}

/// Re-validate and re-pin an already-open UDP port to `required_interface` (e.g. on
/// `networkChanged()` or before a new dial).
///
/// First verifies against the live kernel whether `port.socket` is still bound to the exact
/// `required_interface` and `port.bound_ifindex` (avoiding redundant `SO_BINDTODEVICE` calls
/// that unprivileged Linux rejects with `EPERM` when `sk_bound_dev_if != 0`). If the interface
/// disappeared or its index changed, re-pins via `setsockopt` and fails closed (`port.pin_failed = true`)
/// if the interface is absent or the OS refuses re-pinning.
pub fn repinPortLocked(port: *path.Port, required_interface: []const u8) net_if.PinError!void {
    const sock = port.socket orelse return;
    if (port.closed) return;
    const still_valid = net_if.verifyExistingPin(sock.handle, port.family, required_interface, port.bound_ifindex) catch |err| {
        port.pin_failed = true;
        return err;
    };
    if (still_valid) {
        port.pin_failed = false;
        return;
    }
    const pin_res = net_if.pinSocketHandle(sock.handle, port.family, required_interface) catch |err| {
        port.pin_failed = true;
        return err;
    };
    port.bound_ifindex = pin_res.bound_ifindex;
    port.pinned_non_loopback = !pin_res.is_loopback;
    port.pin_failed = false;
}

fn startListenerInternal(
    state: *EndpointState,
    listen_addr: ?std.Io.net.IpAddress,
    family: std.Io.net.IpAddress.Family,
) InitError!*ListenerEngine {
    const alloc = state.allocator();

    const eng = try alloc.create(ListenerEngine);
    errdefer alloc.destroy(eng);

    const admission_slots = try alloc.alloc(InboundAdmissionSlot, state.limits.max_handshakes);
    errdefer alloc.free(admission_slots);
    @memset(admission_slots, .{});

    var bound_ifindex: u32 = 0;
    var pinned_non_loopback: bool = false;
    const maybe_sock: ?std.Io.net.Socket = if (listen_addr) |addr| blk: {
        const pinned = try net_if.bindUdpPinned(
            state.io,
            addr,
            std.meta.activeTag(addr) == .ip6,
            state.path_policy.requiredInterface(),
        );
        bound_ifindex = pinned.bound_ifindex;
        pinned_non_loopback = pinned.bound_ifindex != 0 and !pinned.is_loopback;
        break :blk pinned.socket;
    } else null;
    errdefer if (maybe_sock) |s| s.close(state.io);

    const direct_probe_slots: []direct_probe.DemuxSlot = if (state.enable_direct_probe_experimental)
        try alloc.alloc(direct_probe.DemuxSlot, state.limits.max_connections)
    else
        &.{};
    errdefer if (direct_probe_slots.len > 0) alloc.free(direct_probe_slots);

    eng.* = .{
        .port = .{
            .socket = maybe_sock,
            .family = family,
            .bound_ifindex = bound_ifindex,
            .pinned_non_loopback = pinned_non_loopback,
            .direct_disabled = !state.path_policy.allow_direct,
            .strict_routes = !state.path_policy.allow_direct,
        },
        .alpn_policy = .{
            .ctx = state,
            .match_fn = EndpointState.matchRegisteredAlpn,
        },
        .server_ctx = undefined,
        .listener_ssl = undefined,
        .dgram_pair = undefined,
        .admission_slots = admission_slots,
        .reactor_wake = &state.reactor_wake,
        .direct_probe_demux_slots = direct_probe_slots,
        .direct_probe_demux = direct_probe.BoundedDemuxIndex.init(direct_probe_slots),
    };

    eng.server_ctx = try openssl.createServerCtx(
        &state.cert_bundle,
        &eng.alpn_policy,
        .{
            .require_hybrid_kex = state.require_hybrid_kex,
            .enable_direct_probe_experimental = state.enable_direct_probe_experimental,
        },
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
    if (state.isClosing()) return error.ConcurrencyUnavailable;
    if (state.listener) |existing| {
        // Concurrent call already created listener; clean up our duplicate.
        c.SSL_free(lssl);
        eng.dgram_pair.deinit();
        c.SSL_CTX_free(eng.server_ctx);
        if (maybe_sock) |s| s.close(state.io);
        if (direct_probe_slots.len > 0) alloc.free(direct_probe_slots);
        alloc.free(admission_slots);
        alloc.destroy(eng);
        return existing;
    }
    state.listener = eng;
    state.listener_atomic.store(eng, .release);
    errdefer {
        state.listener = null;
        state.listener_atomic.store(null, .release);
    }

    try reactor.startLocked(state);
    return eng;
}

pub fn shutdownAll(self: *EndpointState) void {
    self.mutex.lockUncancelable(self.io);
    if (self.isClosing()) {
        // Another caller (or `shutdownFromReactor`) owns teardown. Wait until
        // teardown finishes and ensure `reactor_group` has exited before returning.
        while (!self.shutdown_done) self.cond.waitUncancelable(self.io, &self.mutex);
        self.mutex.unlock(self.io);
        self.reactor_group.cancel(self.io);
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

    signalEnginesForShutdown(self);

    // Cancel and join the single Reactor task FIRST, then cancel & join all non-Reactor workers.
    self.reactor_group.cancel(self.io);
    reactor.onGroupStopped(self);
    self.group.cancel(self.io);
    relay_session.abortPendingRegistrationOnShutdown(self);

    // Wait for all active API calls and user callbacks to exit cleanly before freeing SSL state.
    self.waitForActiveOps();
    async_api.abortAllOnShutdown(self);
    teardownResources(self, &snapshot);

    self.mutex.lockUncancelable(self.io);
    self.shutdown_done = true;
    self.cond.broadcast(self.io);
    self.mutex.unlock(self.io);

    async_api.completeShutdownOp(self);
}

/// Zero-spawn Reactor-driven shutdown executed directly on the Reactor thread in response
/// to `submitShutdown`. Joins all non-Reactor workers (`ep.group.cancel`), aborts pending
/// ops, tears down QUIC/Relay/ICE resources, releases Reactor worker budget, marks
/// `shutdown_done`, and publishes `.shutdown_complete` to `HostWaker` without ever calling
/// `std.Thread.spawn` or consuming extra worker budget.
pub fn shutdownFromReactor(self: *EndpointState) void {
    self.mutex.lockUncancelable(self.io);
    if (self.isClosing()) {
        // Synchronous `shutdownAll` already claimed teardown ownership; exit Reactor
        // immediately so `shutdownAll`'s `reactor_group.cancel` joins cleanly.
        self.mutex.unlock(self.io);
        return;
    }
    self.closing.store(true, .release);
    self.cond.broadcast(self.io);

    var snapshot: std.ArrayListUnmanaged(*ConnectionState) = .empty;
    for (self.all_connections.items) |conn| {
        conn.retain();
        snapshot.append(self.backing_allocator, conn) catch {
            conn.release();
        };
    }
    self.mutex.unlock(self.io);

    signalEnginesForShutdown(self);

    // Leave writer guard and stop `cmd_queue` BEFORE joining workers so any worker blocked
    // in `submitReactorCmd` unblocks immediately and cleans up stack-local SSL safely.
    self.writer_guard.leave();
    self.cmd_queue.markStoppedAndAbortAll(self.io);

    // Safe to cancel & join `self.group` directly from the Reactor because the Reactor
    // lives in its own dedicated `self.reactor_group`!
    self.group.cancel(self.io);
    relay_session.abortPendingRegistrationOnShutdown(self);

    self.waitForActiveOps();
    async_api.abortAllOnShutdown(self);
    teardownResources(self, &snapshot);
    reactor.releaseReactorBudgetOnly(self);

    self.mutex.lockUncancelable(self.io);
    self.shutdown_done = true;
    self.cond.broadcast(self.io);
    self.mutex.unlock(self.io);

    async_api.completeShutdownOp(self);
}

fn signalEnginesForShutdown(self: *EndpointState) void {
    // Signal Reactor wake and broadcast listener / shared client engine conditions
    // so blocked waiters and any sleeping backoff deadline exit immediately.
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
}

fn teardownResources(self: *EndpointState, snapshot: *std.ArrayListUnmanaged(*ConnectionState)) void {
    // Close all live connections (sends rapid QUIC CONNECTION_CLOSE while sockets are still open).
    for (snapshot.items) |conn| {
        const m = conn.owner.mutex();
        m.lockUncancelable(self.io);
        conn.closeLocked(error.EndpointClosed, true);
        conn.detachStreamsLocked();
        m.unlock(self.io);
        conn.release();
    }
    snapshot.deinit(self.backing_allocator);

    self.drainIce();
    self.relay_session_atomic.store(null, .release);
    if (self.relay_session) |session| {
        self.relay_session = null;
        session.detachAndFree(self);
    }

    // Clear protocol accept queues (dropping queue refs) and invalidate all local Direct windows.
    {
        self.mutex.lockUncancelable(self.io);
        var dropped_wids: [invite_window.max_local_invites]u64 = undefined;
        _ = self.direct_windows.invalidateAll(&dropped_wids);
        self.has_direct_windows.store(false, .release);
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
}

/// Non-blocking, zero-spawn shutdown request.
/// - When the per-Endpoint Reactor is running, signals the Reactor to execute
///   `shutdownFromReactor` inline (zero `std.Thread.spawn`, zero extra worker budget,
///   zero host blocking) and deliver `.shutdown_complete` via `HostWaker`.
/// - On a cold Endpoint where no Reactor/engines ever started, closes synchronously
///   under non-blocking `tryLockOrArmWake()` with zero threads spawned.
/// - Returns `error.Busy` (arming unlock wake) with zero partial mutation on contention.
pub fn submitShutdown(ep: *EndpointState) async_api.SubmitError!async_api.OpId {
    const as = try async_api.tryEnsureAsyncState(ep);

    if (!as.shutdown_mu.tryLockOrArmWake()) return error.Busy;
    if (as.shutdown_requested) {
        as.shutdown_mu.unlock(ep.io);
        return error.EndpointClosed;
    }

    const id = as.tryAllocateShutdownSlot(ep.io) catch |err| {
        as.shutdown_mu.unlock(ep.io);
        return err;
    };
    errdefer as.slots.releaseSlot(id);

    // Fast path: Reactor is already running -> hand off directly to Reactor without spawning any OS thread!
    if (ep.reactor_started_atomic.load(.acquire)) {
        as.shutdown_requested = true;
        as.shutdown_op_id = id;
        as.shutdown_pending.store(true, .release);
        as.shutdown_mu.unlock(ep.io);
        ep.reactor_wake.signal();
        return id;
    }

    // Slow path (cold endpoint): check `client_init_mutex` non-blockingly.
    if (!ep.client_init_mutex.tryLockOrArmWake()) {
        as.shutdown_mu.unlock(ep.io);
        return error.Busy;
    }
    if (ep.reactor_started) {
        as.shutdown_requested = true;
        as.shutdown_op_id = id;
        as.shutdown_pending.store(true, .release);
        ep.client_init_mutex.unlock(ep.io);
        as.shutdown_mu.unlock(ep.io);
        ep.reactor_wake.signal();
        return id;
    }

    // Truly cold endpoint (no Reactor, no listener, no clients, no Relay, no ICE):
    // mark closing + shutdown_done under `ep.mutex` and push `.shutdown_complete` directly.
    if (!ep.mutex.tryLockOrArmWake()) {
        ep.client_init_mutex.unlock(ep.io);
        as.shutdown_mu.unlock(ep.io);
        return error.Busy;
    }
    if (!as.events.mu.tryLockOrArmWake()) {
        ep.mutex.unlock(ep.io);
        ep.client_init_mutex.unlock(ep.io);
        as.shutdown_mu.unlock(ep.io);
        return error.Busy;
    }
    if (ep.isClosing()) {
        as.events.mu.unlock(ep.io);
        ep.mutex.unlock(ep.io);
        ep.client_init_mutex.unlock(ep.io);
        as.shutdown_mu.unlock(ep.io);
        return error.EndpointClosed;
    }
    ep.closing.store(true, .release);
    ep.shutdown_done = true;
    ep.cond.broadcast(ep.io);
    ep.mutex.unlock(ep.io);

    as.shutdown_requested = true;
    as.shutdown_completed = true;
    as.shutdown_op_id = id;
    as.slots.markCompleted(id);
    const wake_now = as.events.pushGuaranteedLocked(.{
        .event = .{
            .op_completed = .{
                .op_id = id,
                .result = .shutdown_complete,
            },
        },
    });
    as.events.mu.unlock(ep.io);
    ep.client_init_mutex.unlock(ep.io);
    as.shutdown_mu.unlock(ep.io);

    if (wake_now) |w| as.events.finishWakerTrigger(ep.io, w);
    return id;
}

pub fn destroy(self: *EndpointState) void {
    shutdownAll(self);
    async_api.deinit(self);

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
        if (l.direct_probe_demux_slots.len > 0) alloc.free(l.direct_probe_demux_slots);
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
            if (cl.direct_probe_demux_slots.len > 0) alloc.free(cl.direct_probe_demux_slots);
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
    reactor.deinitWake(self);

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
