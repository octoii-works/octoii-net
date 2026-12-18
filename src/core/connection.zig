// QUIC connection state and public `Connection` handle: streams, lifecycle, path status, and opt-in ICE.
const std = @import("std");
const identity = @import("../identity.zig");
const path = @import("../routing/path.zig");
const path_policy = @import("../routing/path_policy.zig");
const adaptive = @import("../routing/adaptive.zig");
const direct_probe = @import("../routing/direct_probe.zig");
const budget = @import("../runtime/budget.zig");
const sync = @import("../runtime/sync.zig");
const cmd = @import("../runtime/cmd.zig");
const ice = @import("../ice/agent.zig");
const control = @import("../ice/control.zig");
const openssl = @import("../transport/openssl.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const ephemeral = @import("ephemeral.zig");
const endpoint_state = @import("endpoint_state.zig");
const stream_mod = @import("stream.zig");
const async_api = @import("async_api.zig");
const c = openssl.c;
const PeerId = identity.PeerId;
const StreamClass = budget.StreamClass;
const IoOptions = types.IoOptions;
const StreamOptions = types.StreamOptions;
const StreamOpenError = types.StreamOpenError;
const StreamAcceptError = types.StreamAcceptError;
const mapConnectionTerminalError = types.mapConnectionTerminalError;
const mapAcceptTerminalError = types.mapAcceptTerminalError;
const TransportOwner = engines.TransportOwner;
const ProbeKeys = engines.ProbeKeys;
const EphemeralRelayRoute = ephemeral.EphemeralRelayRoute;
const detachEphemeralIceLocked = ephemeral.detachEphemeralIceLocked;
const EndpointState = endpoint_state.EndpointState;
const StreamState = stream_mod.StreamState;
const Stream = stream_mod.Stream;

pub const ConnectionState = struct {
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
    /// Set synchronously under `ep.mutex` by `fencePeerRevocationSync` for every
    /// pre-revocation connection (`started_rev_seq < target_seq`). Remains `true`
    /// permanently even across immediate `enrollPeer`, enabling lock-free hot-path
    /// fencing and exact-once linearization on `drainEvents`.
    revoked_atomic: std.atomic.Value(bool) = .init(false),
    /// Client-side QUIC local SCID captured on the Initial packet for direction
    /// demultiplexing over a shared dual-role WSS relay.
    local_cid: path.Cid = .{},
    /// Bound `octoii-relay.v1` ephemeral relay route on `ListenerEngine` (`null` for direct/static/client).
    ephemeral_route: ?*EphemeralRelayRoute = null,
    ephemeral_active_counted: bool = false,
    /// Immutable transport provenance established at connection ingress or initial dial binding.
    /// Written once before publication and never mutated on subsequent path switches.
    origin: types.ConnectionOrigin = .{ .direct = {} },
    /// Immutable monotonic expiry timestamp for `.direct_window` connections (`0` otherwise).
    direct_window_expires_ns: i96 = 0,
    /// Cross-thread atomic close/expiry/revoke fence for `.direct_window` connections.
    direct_window_closed_atomic: std.atomic.Value(bool) = .init(false),

    // The accept queue and the packet pump use different locks.
    lost: std.atomic.Value(bool) = .init(false),
    probe_keys: ?ProbeKeys = null,
    /// Domain-separated TLS exporter keys (`EXPORTER-octoii-net-conn-probe-v1`) strictly
    /// for ordinary Direct connection health probes (never shared with `route.auto`).
    conn_probe_keys: ?ProbeKeys = null,
    /// Remote UDP tuple known at client dial time or cryptographically bound on server ingress.
    direct_remote_addr: ?std.Io.net.IpAddress = null,
    /// Captured once from TLS 1.3 handshake (`openssl.peerSupportsDirectProbe`) before publication.
    direct_probe_peer_supported: bool = false,
    /// Pure Sans-I/O coalesced Direct probe state machine (active only on experimental Direct-only).
    direct_probe_machine: direct_probe.ProbeMachine = .{},
    direct_probe_reply_limiter: direct_probe.ConnReplyLimiter = .{},
    direct_probe_demux_slot: ?u32 = null,
    direct_probe_synced_net_epoch: u64 = 0,
    ice_busy: std.atomic.Value(bool) = .init(false),
    /// Intrusive lock-free Treiber stack links for deferred host-side `drainEvents` handoff.
    deferred_close_next: ?*ConnectionState = null,
    deferred_close_queued: std.atomic.Value(bool) = .init(false),
    deferred_release_next: ?*ConnectionState = null,
    /// Per-connection active protected & accept-stream async op counts and exact per-connection
    /// wait flags (prevents one connection from monopolizing Endpoint-wide capacity AND prevents
    /// unrelated connections from triggering spurious wakes when this connection hits its own cap).
    active_protected_ops: std.atomic.Value(u32) = .init(0),
    protected_cap_wait: std.atomic.Value(bool) = .init(false),
    active_accept_stream_ops: std.atomic.Value(u32) = .init(0),
    accept_stream_cap_wait: std.atomic.Value(bool) = .init(false),
    /// Bounded lock-free non-blocking snapshot of this connection's mutable `path.Status`
    /// (`Connection.tryPathStatus`), strictly separate from immutable `origin`.
    published_path_status: sync.SeqBox(?path.Status, null) = .{},

    pub fn isDirectWindowClosedOrExpired(self: *const ConnectionState, now_ns: i96) bool {
        if (self.origin != .direct_window) return false;
        if (self.direct_window_closed_atomic.load(.acquire)) return true;
        return self.direct_window_expires_ns <= 0 or now_ns >= self.direct_window_expires_ns;
    }

    pub fn retain(self: *ConnectionState) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    pub fn release(self: *ConnectionState) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            self.endpoint.unregisterOwnedConnection(self);
            self.freeResources();
        }
    }

    /// Lock-free non-final reference decrement: decrements `refs` ONLY when `refs > 1` so
    /// the host thread never executes `unregisterOwnedConnection` / `freeResources()`.
    /// Returns `true` if decremented safely; `false` if this is the final reference (`refs == 1`)
    /// and the caller must hand off final release to the single-writer Reactor.
    pub fn tryReleaseNonLast(self: *ConnectionState) bool {
        var cur = self.refs.load(.acquire);
        while (cur > 1) {
            if (self.refs.cmpxchgWeak(cur, cur - 1, .acq_rel, .acquire)) |actual| {
                cur = actual;
            } else {
                return true;
            }
        }
        return false;
    }

    pub fn alpnSlice(self: *const ConnectionState) []const u8 {
        return self.alpn_buf[0..self.alpn_len];
    }

    pub fn probeKeys(self: *ConnectionState) ?*const ProbeKeys {
        self.endpoint.assertReactorWriter();
        if (self.closed) return null;
        if (self.probe_keys == null) {
            const ssl = self.ssl orelse return null;
            const label = "EXPORTER-octoii-net-direct-check-v1";
            var material: [64]u8 = undefined;
            defer std.crypto.secureZero(u8, &material);
            if (c.SSL_export_keying_material(ssl, &material, material.len, label, label.len, null, 0, 1) != 1) {
                openssl.drainOpenSslErrors();
                return null;
            }
            const client = self.owner == .client;
            self.probe_keys = .{
                .send = if (client) material[0..32].* else material[32..64].*,
                .receive = if (client) material[32..64].* else material[0..32].*,
            };
        }
        return &self.probe_keys.?;
    }

    /// Domain-separated TLS exporter keys strictly for ordinary Direct connection health probes
    /// (`EXPORTER-octoii-net-conn-probe-v1`). Never shares key material with `route.auto`
    /// (`EXPORTER-octoii-net-direct-check-v1`) or ephemeral Relay liveness.
    pub fn connProbeKeys(self: *ConnectionState) ?*const ProbeKeys {
        self.endpoint.assertReactorWriter();
        if (self.closed) return null;
        if (self.conn_probe_keys == null) {
            const ssl = self.ssl orelse return null;
            const label = "EXPORTER-octoii-net-conn-probe-v1";
            var material: [64]u8 = undefined;
            defer std.crypto.secureZero(u8, &material);
            if (c.SSL_export_keying_material(ssl, &material, material.len, label, label.len, null, 0, 1) != 1) {
                openssl.drainOpenSslErrors();
                return null;
            }
            const client = self.owner == .client;
            self.conn_probe_keys = .{
                .send = if (client) material[0..32].* else material[32..64].*,
                .receive = if (client) material[32..64].* else material[0..32].*,
            };
        }
        return &self.conn_probe_keys.?;
    }

    pub fn isOrdinaryDirectOnlyLocked(self: *const ConnectionState) bool {
        if (self.ephemeral_route != null) return false;
        if (self.origin != .direct and self.origin != .direct_window) return false;
        if (self.owner.port().findRouteByPeer(self.peer_id) != null) return false;
        if (!self.endpoint.path_policy.allow_direct) return false;
        return true;
    }

    /// Initialize ordinary Direct probe capability & non-lossy demux registration under `owner.mutex()`.
    pub fn initDirectProbeLocked(self: *ConnectionState) void {
        const net_epoch = self.endpoint.direct_network_epoch.load(.acquire);
        self.direct_probe_synced_net_epoch = net_epoch;
        const eligible = self.endpoint.enable_direct_probe and
            self.direct_probe_peer_supported and
            self.isOrdinaryDirectOnlyLocked();
        if (eligible) {
            const demux = switch (self.owner) {
                .listener => |l| &l.direct_probe_demux,
                .client => |cl| &cl.direct_probe_demux,
            };
            const handle: direct_probe.ConnHandle = @intFromPtr(self);
            if (demux.register(handle, self.direct_remote_addr)) |slot_idx| {
                self.direct_probe_demux_slot = slot_idx;
                self.direct_probe_machine = direct_probe.ProbeMachine.init(.supported, net_epoch, self.started_rev_seq);
            } else {
                // Fail-closed: never report `.supported` if demux slot is unavailable.
                self.direct_probe_machine = direct_probe.ProbeMachine.init(.unsupported, net_epoch, self.started_rev_seq);
            }
        } else {
            self.direct_probe_machine = direct_probe.ProbeMachine.init(.unsupported, net_epoch, self.started_rev_seq);
        }
    }

    pub fn computePathStatusLocked(self: *const ConnectionState) ?path.Status {
        if (self.closed) return null;
        if (self.ephemeral_route) |r| {
            return r.status();
        }
        if (self.owner.port().findRouteByPeer(self.peer_id)) |route| return route.status();
        return .{ .active = .direct, .automatic = false, .reason = .initial, .last_direct_rtt_ns = null, .switches = 0 };
    }

    pub fn publishPathStatus(self: *ConnectionState, status: ?path.Status) void {
        if (self.published_path_status.publish(self.endpoint.io, status)) {
            self.endpoint.noteStatusChanged();
        }
    }

    pub fn publishPathStatusLocked(self: *ConnectionState) void {
        self.publishPathStatus(self.computePathStatusLocked());
    }

    pub fn closeLocked(self: *ConnectionState, terminal_err: ?anyerror, rapid_quic_close: bool) void {
        self.endpoint.assertReactorWriter();
        if (self.closed) {
            if (self.terminal_err == null and terminal_err != null) {
                self.terminal_err = terminal_err;
            }
            self.closed_atomic.store(true, .release);
            self.publishPathStatus(null);
            return;
        }
        self.closed = true;
        self.closed_atomic.store(true, .release);
        self.publishPathStatus(null);
        if (terminal_err) |err| if (err == error.ConnectionLost) self.lost.store(true, .release);
        if (self.probe_keys) |*keys| {
            std.crypto.secureZero(u8, std.mem.asBytes(keys));
            self.probe_keys = null;
        }
        if (self.conn_probe_keys) |*keys| {
            std.crypto.secureZero(u8, std.mem.asBytes(keys));
            self.conn_probe_keys = null;
        }
        if (self.direct_probe_demux_slot) |slot_idx| {
            const demux = switch (self.owner) {
                .listener => |l| &l.direct_probe_demux,
                .client => |cl| &cl.direct_probe_demux,
            };
            demux.unregister(slot_idx);
            self.direct_probe_demux_slot = null;
        }
        {
            const is_rev = (terminal_err != null and terminal_err.? == error.PeerRevoked) or self.revoked_atomic.load(.acquire);
            const close_err: anyerror = if (is_rev)
                error.PeerRevoked
            else if (terminal_err) |e|
                if (e == error.EndpointClosed or e == error.ConnectionLost or e == error.ConnectionClosed) e else error.ConnectionClosed
            else
                error.ConnectionClosed;
            const inv = self.direct_probe_machine.onClosedOrRevoked(is_rev, &self.endpoint.tracker);
            if (inv.len > 0) {
                async_api.queueDirectProbeErrorBatchOnReactor(self.endpoint, &inv, close_err);
            }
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
                    if (other.probeKeys() != null) surviving_with_keys += 1;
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
                    if (other.probeKeys() != null) surviving_with_keys += 1;
                }
                if (surviving == 0) {
                    // Last-owner cleanup: no live connections remain on this route.
                    route.direct_relay_lost = false;
                    if (route.ice_checks != null) {
                        route.ice_epoch +%= 1;
                        self.endpoint.detachRouteIceLocked(route, .address_changed);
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
                        self.endpoint.detachRouteIceLocked(route, .address_changed);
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
        self.owner.bumpIoProgressLocked();
        self.owner.cond().broadcast(self.endpoint.io);
    }

    pub fn detachStreamsLocked(self: *ConnectionState) void {
        // Release the connection's own stream list refs; callers holding Stream handles
        // keep their StreamState alive until `stream.close()`.
        while (self.streams.items.len > 0) {
            const st = self.streams.pop().?;
            st.release();
        }
    }

    pub fn syncStreamWriteUsageLocked(self: *ConnectionState, st: *StreamState) void {
        self.endpoint.assertReactorWriter();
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

    pub fn pollIncomingStreamsLocked(self: *ConnectionState) void {
        self.endpoint.assertReactorWriter();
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
                .initial_read_budget = .init(if ((stype & c.SSL_STREAM_TYPE_READ) != 0) stream_mod.initial_read_prefix_bytes else 0),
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

    pub fn checkRemoteCloseLocked(self: *ConnectionState) void {
        self.endpoint.assertReactorWriter();
        if (self.closed) return;
        const conn_ssl = self.ssl orelse return;
        var close_info: c.SSL_CONN_CLOSE_INFO = std.mem.zeroes(c.SSL_CONN_CLOSE_INFO);
        if (c.SSL_get_conn_close_info(conn_ssl, &close_info, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1) {
            self.closeLocked(error.ConnectionLost, false);
        }
    }

    fn detachFromOwnerLocked(self: *ConnectionState, ep: *EndpointState, close_quic: bool) ?*EphemeralRelayRoute {
        if (close_quic) {
            self.closeLocked(error.ConnectionClosed, true);
        }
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
        const alloc = ep.allocator();
        self.streams.deinit(alloc);
        self.incoming_streams.deinit(alloc);
        return eph;
    }

    pub fn freeResources(self: *ConnectionState) void {
        const ep = self.endpoint;
        const alloc = ep.allocator();

        const FreeOp = struct {
            node: cmd.CmdNode,
            ep: *EndpointState,
            cs: *ConnectionState,
            eph: ?*EphemeralRelayRoute = null,
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.ep.assertReactorWriter();
                const m = op.cs.owner.mutex();
                m.lockUncancelable(op.ep.io);
                defer m.unlock(op.ep.io);
                op.eph = op.cs.detachFromOwnerLocked(op.ep, true);
            }
        };
        var op = FreeOp{
            .node = .{ .exec = FreeOp.exec },
            .ep = ep,
            .cs = self,
        };
        const eph: ?*EphemeralRelayRoute = if (ep.submitReactorCmd(&op.node))
            op.eph
        else blk: {
            // Reactor is stopped (closing/shutdown). Close SSL only when no Reactor is active.
            const m = self.owner.mutex();
            m.lockUncancelable(ep.io);
            defer m.unlock(ep.io);
            break :blk self.detachFromOwnerLocked(ep, !ep.writer_guard.isActive());
        };
        if (eph) |r| r.release();
        if (ep.writer_guard.isCurrentThread()) {
            ep.scheduleDrainIceOffReactor();
        } else {
            ep.drainIce();
        }

        alloc.destroy(self);
    }
};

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
                    ep.detachRouteIceLocked(r, .address_changed);
                },
                .ephemeral => |r| {
                    r.ice_epoch +%= 1;
                    detachEphemeralIceLocked(ep, r, .address_changed);
                },
            }
        }

        fn installIce(self: IceRouteHandle, ep: *EndpointState, agent: *ice.Agent) void {
            agent.setRxWake(&ep.reactor_wake);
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
            ep.reactor_wake.signal();
        }
    };

    /// Exchange experimental ICE on an explicitly designated stream.
    /// Works on both dedicated/static relay routes and per-instance `octoii-relay.v1` ephemeral routes.
    /// The caller owns both handles and closes the stream after this returns.
    /// Successful negotiation still requires authenticated path validation before promotion.
    pub fn negotiateIce(self: *Connection, stream: *Stream, opts: IoOptions) !void {
        const cs = self.state orelse return error.ConnectionClosed;
        const ep = cs.endpoint;
        try path_policy.checkDirectControlAction(ep.path_policy, .negotiate_ice);
        if (!ice.enabled) return error.IceUnavailable;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();
        if (cs.ephemeral_route) |r| r.retain();
        defer if (cs.ephemeral_route) |r| r.release();
        var ch = try openIceControl(self, stream, opts);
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

    fn negotiateAttempt(cs: *ConnectionState, ch: *control.Channel(Stream), epoch: u64, policy: path.IcePolicy) !void {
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
        route.installIce(ep, agent);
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

    /// Immutable provenance established at connection ingress (inbound) or initial dial
    /// binding (outbound). Lock-free and safe to call on a single-loop host thread; never
    /// changes if the live connection later switches paths (`pathStatus()`).
    pub fn origin(self: *const Connection) ?types.ConnectionOrigin {
        const cs = self.state orelse return null;
        return cs.origin;
    }

    /// Last path decision for this connection's direction. Direct-only
    /// endpoints have no background probes or implicit relay fallback.
    pub fn pathStatus(self: *const Connection) ?path.Status {
        const cs = self.state orelse return null;
        const mutex = cs.owner.mutex();
        mutex.lockUncancelable(cs.endpoint.io);
        defer mutex.unlock(cs.endpoint.io);
        return cs.computePathStatusLocked();
    }

    /// Bounded, non-blocking, lock-free snapshot of this connection's current `path.Status`
    /// for single-loop hosts (`kqueue`/`epoll`). Never acquires any SDK mutex and never
    /// mutates or conflates immutable `origin()`. Returns `error.Busy` only under concurrent
    /// snapshot publication (arming coalesced status recheck automatically).
    pub fn tryPathStatus(self: *const Connection) error{Busy}!?path.Status {
        const cs = self.state orelse return null;
        if (cs.closed_atomic.load(.acquire)) return null;
        return cs.published_path_status.tryRead() catch |err| {
            cs.endpoint.status_dirty.store(true, .seq_cst);
            cs.endpoint.status_wake_needed.store(true, .seq_cst);
            return err;
        };
    }

    /// Lock-free atomic state check: returns `true` if this handle was closed locally,
    /// its underlying connection terminated, or its peer was revoked.
    pub fn isClosed(self: *const Connection) bool {
        const st = self.state orelse return true;
        if (st.closed_atomic.load(.acquire) or st.revoked_atomic.load(.acquire)) return true;
        if (st.ephemeral_route) |r| {
            if (r.isInviteRoute() and r.invite_closed_atomic.load(.acquire)) return true;
        }
        return false;
    }

    /// ADR 0001: Open a bidirectional QUIC stream on this connection.
    pub fn openStream(self: *Connection) StreamOpenError!Stream {
        return openStreamInternal(self, false, .interactive);
    }

    /// Open a bidirectional QUIC stream with explicit service-class hint.
    pub fn openStreamWithOptions(self: *Connection, opts: StreamOptions) StreamOpenError!Stream {
        return openStreamInternal(self, false, opts.class);
    }

    /// RFC 0001 §5: Open a unidirectional QUIC stream on this connection.
    pub fn openUniStream(self: *Connection) StreamOpenError!Stream {
        return openStreamInternal(self, true, .interactive);
    }

    /// Open a unidirectional QUIC stream with explicit service-class hint.
    pub fn openUniStreamWithOptions(self: *Connection, opts: StreamOptions) StreamOpenError!Stream {
        return openStreamInternal(self, true, opts.class);
    }

    fn openStreamInternal(self: *Connection, unidirectional: bool, class: StreamClass) StreamOpenError!Stream {
        const cs = self.state orelse return error.ConnectionClosed;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
            return mapConnectionTerminalError(fe);
        }

        const OpenStreamOp = struct {
            node: cmd.CmdNode,
            ep: *EndpointState,
            cs: *ConnectionState,
            unidirectional: bool,
            class: StreamClass,
            result: StreamOpenError!Stream = error.EndpointClosed,

            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.ep.assertReactorWriter();
                const m = op.cs.owner.mutex();
                m.lockUncancelable(op.ep.io);
                defer m.unlock(op.ep.io);

                if (op.ep.isClosing()) {
                    op.result = error.EndpointClosed;
                    return;
                }
                if (op.cs.closed) {
                    op.result = mapConnectionTerminalError(op.cs.terminal_err);
                    return;
                }
                const conn_ssl = op.cs.ssl orelse {
                    op.result = error.ConnectionClosed;
                    return;
                };

                // Reserve stream budget BEFORE opening QUIC stream.
                op.ep.tracker.reserveStream(&op.cs.active_streams) catch {
                    op.result = error.ResourceExhausted;
                    return;
                };
                var budget_reserved = true;
                errdefer if (budget_reserved) op.ep.tracker.releaseStream(&op.cs.active_streams);

                var flags: u64 = c.SSL_STREAM_FLAG_NO_BLOCK;
                if (op.unidirectional) flags |= c.SSL_STREAM_FLAG_UNI;

                openssl.drainOpenSslErrors();
                const stream_ssl = c.SSL_new_stream(conn_ssl, flags) orelse {
                    op.ep.tracker.releaseStream(&op.cs.active_streams);
                    budget_reserved = false;
                    const last_err = c.ERR_peek_last_error();
                    openssl.drainOpenSslErrors();
                    var close_info: c.SSL_CONN_CLOSE_INFO = undefined;
                    const conn_closed = (c.SSL_get_shutdown(conn_ssl) != 0) or
                        (c.SSL_get_conn_close_info(conn_ssl, &close_info, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1);
                    if (conn_closed) {
                        op.cs.closeLocked(error.ConnectionLost, false);
                        op.result = error.ConnectionLost;
                    } else if (last_err != 0 and c.ERR_GET_REASON(last_err) == c.ERR_R_MALLOC_FAILURE) {
                        op.result = error.OutOfMemory;
                    } else {
                        var avail: u64 = 0;
                        const avail_id: u32 = if (op.unidirectional)
                            c.SSL_VALUE_QUIC_STREAM_UNI_LOCAL_AVAIL
                        else
                            c.SSL_VALUE_QUIC_STREAM_BIDI_LOCAL_AVAIL;
                        const got_avail = (c.SSL_get_value_uint(conn_ssl, c.SSL_VALUE_CLASS_GENERIC, avail_id, &avail) == 1);
                        if (got_avail and avail == 0) {
                            op.result = error.ResourceExhausted;
                        } else {
                            op.result = error.OpenSslError;
                        }
                    }
                    return;
                };
                _ = c.SSL_set_mode(stream_ssl, c.SSL_MODE_ENABLE_PARTIAL_WRITE | c.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

                const alloc = op.ep.allocator();
                const st = alloc.create(StreamState) catch {
                    c.SSL_free(stream_ssl);
                    op.ep.tracker.releaseStream(&op.cs.active_streams);
                    budget_reserved = false;
                    op.result = error.OutOfMemory;
                    return;
                };

                // 1 ref for `cs.streams`, 1 ref for the returned `Stream` handle.
                st.* = .{
                    .refs = .init(2),
                    .conn = op.cs,
                    .ssl = stream_ssl,
                    .stream_id = c.SSL_get_stream_id(stream_ssl),
                    .unidirectional = op.unidirectional,
                    .can_read = !op.unidirectional,
                    .can_write = true,
                    .service_class = .init(op.class),
                };
                op.cs.retain(); // held by StreamState until StreamState is destroyed
                op.cs.streams.append(alloc, st) catch {
                    op.cs.release();
                    alloc.destroy(st);
                    c.SSL_free(stream_ssl);
                    op.ep.tracker.releaseStream(&op.cs.active_streams);
                    budget_reserved = false;
                    op.result = error.OutOfMemory;
                    return;
                };
                op.ep.registerOwnedStream(st) catch {
                    _ = op.cs.streams.pop();
                    op.cs.release();
                    alloc.destroy(st);
                    c.SSL_free(stream_ssl);
                    op.ep.tracker.releaseStream(&op.cs.active_streams);
                    budget_reserved = false;
                    op.result = error.OutOfMemory;
                    return;
                };
                budget_reserved = false;
                _ = c.SSL_handle_events(conn_ssl);
                _ = op.cs.owner.flushOutgoingLocked(op.ep.io);
                op.cs.owner.bumpIoProgressLocked();
                op.result = .{ .state = st };
            }
        };

        var op = OpenStreamOp{
            .node = .{ .exec = OpenStreamOp.exec },
            .ep = ep,
            .cs = cs,
            .unidirectional = unidirectional,
            .class = class,
        };
        if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;
        return op.result;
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

        const PollStreamsOp = struct {
            node: cmd.CmdNode,
            ep: *EndpointState,
            cs: *ConnectionState,
            stream: ?*StreamState = null,
            err: ?StreamAcceptError = null,
            seq: u64 = 0,
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.ep.assertReactorWriter();
                const m = op.cs.owner.mutex();
                m.lockUncancelable(op.ep.io);
                defer m.unlock(op.ep.io);
                if (op.ep.isClosing()) {
                    op.err = error.EndpointClosed;
                    return;
                }
                if (op.cs.closed) {
                    op.err = mapAcceptTerminalError(op.cs.terminal_err);
                    return;
                }
                if (op.cs.incoming_streams.items.len == 0) {
                    op.cs.pollIncomingStreamsLocked();
                }
                if (op.cs.incoming_streams.items.len > 0) {
                    op.stream = op.cs.incoming_streams.orderedRemove(0);
                }
                op.seq = op.cs.owner.ioProgressSeqLocked();
            }
        };

        const m = cs.owner.mutex();
        var polled_once = false;
        var before_seq: u64 = 0;
        while (true) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (opts.cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                return mapAcceptTerminalError(fe);
            }

            // Fast check of already-queued incoming streams without waking the Reactor.
            {
                m.lockUncancelable(ep.io);
                defer m.unlock(ep.io);
                if (ep.isClosing()) return error.EndpointClosed;
                if (cs.closed) return mapAcceptTerminalError(cs.terminal_err);
                if (cs.incoming_streams.items.len > 0) {
                    const st = cs.incoming_streams.orderedRemove(0);
                    return .{ .state = st };
                }
            }

            // On first empty entry (e.g. `timeout_ms == 0` poll), ask Reactor to harvest
            // any buffered QUIC stream from OpenSSL on the single-writer thread.
            if (!polled_once) {
                polled_once = true;
                var op = PollStreamsOp{
                    .node = .{ .exec = PollStreamsOp.exec },
                    .ep = ep,
                    .cs = cs,
                };
                if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;
                if (op.err) |e| return e;
                if (op.stream) |st| return .{ .state = st };
                before_seq = op.seq;
            }

            m.lockUncancelable(ep.io);
            defer m.unlock(ep.io);
            if (ep.isClosing()) return error.EndpointClosed;
            if (opts.cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                return mapAcceptTerminalError(fe);
            }
            if (cs.closed) return mapAcceptTerminalError(cs.terminal_err);
            if (cs.incoming_streams.items.len > 0) {
                const st = cs.incoming_streams.orderedRemove(0);
                return .{ .state = st };
            }
            if (cs.owner.ioProgressSeqLocked() != before_seq) {
                before_seq = cs.owner.ioProgressSeqLocked();
                continue;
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

        // Close QUIC connection and detach child streams on the owning Reactor thread.
        const CloseConnOp = struct {
            node: cmd.CmdNode,
            ep: *EndpointState,
            cs: *ConnectionState,
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.ep.assertReactorWriter();
                const m = op.cs.owner.mutex();
                m.lockUncancelable(op.ep.io);
                op.cs.closeLocked(error.ConnectionClosed, true);
                op.cs.detachStreamsLocked();
                m.unlock(op.ep.io);
            }
        };
        var op = CloseConnOp{
            .node = .{ .exec = CloseConnOp.exec },
            .ep = ep,
            .cs = cs,
        };
        if (!ep.submitReactorCmd(&op.node)) {
            if (!ep.writer_guard.isActive()) {
                const m = cs.owner.mutex();
                m.lockUncancelable(ep.io);
                cs.closeLocked(error.ConnectionClosed, true);
                cs.detachStreamsLocked();
                m.unlock(ep.io);
            }
        }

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

/// Close and release a caller-owned `ConnectionState` directly on the single-writer
/// Reactor thread (used by non-blocking `submitCloseConnection` and deferred cleanup
/// so host threads never block waiting on `submitReactorCmd` or `drainIce`).
pub fn closeStateOnWriter(ep: *EndpointState, cs: *ConnectionState) void {
    ep.assertReactorWriter();
    const m = cs.owner.mutex();
    m.lockUncancelable(ep.io);
    cs.closeLocked(error.ConnectionClosed, true);
    cs.detachStreamsLocked();
    m.unlock(ep.io);

    ep.scheduleDrainIceOffReactor();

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
    cs.release();
}

pub fn openIceControl(conn: *Connection, stream: *Stream, opts: IoOptions) !control.Channel(Stream) {
    const cs = conn.state orelse return error.ConnectionClosed;
    const st = stream.state orelse return error.StreamClosed;
    if (st.conn != cs) return error.WrongConnection;
    if (st.unidirectional) return error.WrongDirection;
    return control.Channel(Stream).init(
        stream,
        cs.endpoint.io,
        if (cs.owner == .client) .dialer else .listener,
        &cs.ice_busy,
        opts,
    );
}
