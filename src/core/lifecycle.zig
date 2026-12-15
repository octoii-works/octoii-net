// Top-level Endpoint lifecycle orchestration: listener bind, coordinated shutdown, and resource reclamation.
const std = @import("std");
const reactor = @import("../runtime/reactor.zig");
const openssl = @import("../transport/openssl.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const ephemeral = @import("ephemeral.zig");
const endpoint_state = @import("endpoint_state.zig");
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

    try reactor.startLocked(state);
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

    // Cancel and join all background tasks (single Reactor task, relay link, admission/handler tasks)
    // FIRST so no Reactor thread is running before teardown mutates QUIC/SSL objects.
    self.group.cancel(self.io);
    reactor.onGroupStopped(self);

    // Wait for all active API calls and user callbacks to exit cleanly before freeing SSL state.
    self.waitForActiveOps();
    async_api.abortAllOnShutdown(self);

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

    self.mutex.lockUncancelable(self.io);
    self.shutdown_done = true;
    self.cond.broadcast(self.io);
    self.mutex.unlock(self.io);
}

pub fn submitShutdown(ep: *EndpointState) async_api.SubmitError!async_api.OpId {
    const as = ep.async_state_atomic.load(.acquire) orelse (try async_api.ensureAsyncState(ep));
    const id = as.slots.allocateSlot(ep.io) orelse return error.ResourceExhausted;
    errdefer as.slots.releaseSlot(ep.io, id);

    as.shutdown_mu.lockUncancelable(ep.io);
    defer as.shutdown_mu.unlock(ep.io);
    if (as.shutdown_requested) {
        as.slots.releaseSlot(ep.io, id);
        _ = as.events.push(ep.io, .{
            .op_completed = .{
                .op_id = id,
                .result = .shutdown_complete,
            },
        }, true);
        return id;
    }

    const thread = std.Thread.spawn(.{}, struct {
        fn run(e: *EndpointState, state: *async_api.AsyncState, op_id: async_api.OpId) void {
            shutdownAll(e);
            state.slots.releaseSlot(e.io, op_id);
            _ = state.events.push(e.io, .{
                .op_completed = .{
                    .op_id = op_id,
                    .result = .shutdown_complete,
                },
            }, true);
        }
    }.run, .{ ep, as, id }) catch return error.ConcurrencyUnavailable;

    as.shutdown_thread = thread;
    as.shutdown_requested = true;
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
