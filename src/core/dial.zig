// Outbound QUIC dialing: candidate filtering/expiry, multi-candidate racing, and ClientEngine creation.
const std = @import("std");
const identity = @import("../identity.zig");
const peer_address = @import("../peer_address.zig");
const path = @import("../routing/path.zig");
const direct_probe = @import("../routing/direct_probe.zig");
const dial_machine = @import("../routing/dial_machine.zig");
const sync = @import("../runtime/sync.zig");
const cmd = @import("../runtime/cmd.zig");
const reactor = @import("../runtime/reactor.zig");
const openssl = @import("../transport/openssl.zig");
const net_if = @import("../transport/net_if.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const endpoint_state = @import("endpoint_state.zig");
const lifecycle = @import("lifecycle.zig");
const connection_mod = @import("connection.zig");
const c = openssl.c;
const PeerId = identity.PeerId;
const AddressCandidate = identity.AddressCandidate;
const PeerAddress = peer_address.PeerAddress;
const CancelToken = sync.CancelToken;
const NotifyCond = sync.NotifyCond;
const ConnectOptions = types.ConnectOptions;
const IoOptions = types.IoOptions;
const ConnectError = types.ConnectError;
const ClientEngine = engines.ClientEngine;
const PendingDial = engines.PendingDial;
const InFlightPeerOp = engines.InFlightPeerOp;
const closeAndFreeQuicSsl = engines.closeAndFreeQuicSsl;
const classifySharedClientHandshakeFailure = engines.classifySharedClientHandshakeFailure;
const EndpointState = endpoint_state.EndpointState;
const Connection = connection_mod.Connection;
const ConnectionState = connection_mod.ConnectionState;

pub fn connectAddressAt(
    st: *EndpointState,
    peer: PeerAddress,
    alpn: []const u8,
    opts: IoOptions,
    explicit_utc_ns: ?i96,
) ConnectError!Connection {
    try identity.validateAlpn(alpn);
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
    const relay_snap = try snapshotRelayConstraints(st, peer.peer_id);

    // 3. Resolve candidates & route mode via shared plan logic strictly honoring local constraints.
    var resolved: std.ArrayListUnmanaged(AddressCandidate) = .empty;
    defer resolved.deinit(alloc);
    const route_mode = try resolveAddressDialPlan(alloc, peer, now_utc_ns, now_mono_ns, relay_snap, enrolled_cands.items, &resolved);
    const resolved_slice = resolved.items;
    if (resolved_slice.len == 0) return error.NoRoute;

    const timeout_ms = opts.timeout_ms orelse st.limits.dial_timeout_ms;
    const deadline_ns = now_mono_ns + @as(i96, timeout_ms) * std.time.ns_per_ms;

    if (resolved_slice.len == 1) {
        const c0 = resolved_slice[0];
        if (c0.isExpired(std.Io.Clock.awake.now(st.io).nanoseconds)) return error.NoRoute;
        const cand_dl = dial_machine.effectiveCandidateDeadline(c0, deadline_ns);
        return dialSingleCandidateMode(st, peer.peer_id, alpn, c0.address, cand_dl, start_rev_seq, &inflight, opts.cancel, route_mode);
    }

    return dialRaceCandidatesMode(st, peer.peer_id, alpn, resolved_slice, deadline_ns, start_rev_seq, &inflight, opts.cancel, route_mode);
}

const RelayConstraintSnapshot = dial_machine.RelayConstraintSnapshot;

fn snapshotRelayConstraints(st: *EndpointState, peer_id: PeerId) ConnectError!RelayConstraintSnapshot {
    var snap = RelayConstraintSnapshot{
        .policy = st.path_policy,
    };
    st.client_init_mutex.lockUncancelable(st.io);
    defer st.client_init_mutex.unlock(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    if (st.relay_session) |session| {
        snap.attached = true;
        snap.strict = session.strict_routes;
        snap.service_addr = session.service_address;
        if (session.client) |cl| {
            snap.client_family = cl.family;
            if (session.findPeerSlot(peer_id)) |slot| {
                if (slot.client_route) |cr| {
                    snap.peer_has_slot = true;
                    cl.mutex.lockUncancelable(st.io);
                    if (!cr.revoked) {
                        snap.peer_logical = cr.logical;
                    } else {
                        snap.peer_route_revoked = true;
                    }
                    cl.mutex.unlock(st.io);
                }
            }
        }
    }
    return snap;
}

/// Shared `PeerAddress` candidate & route-mode resolution delegating directly to pure
/// `routing/dial_machine.resolveAddressPlan`. Used identically by sync, async, and replay.
fn resolveAddressDialPlan(
    alloc: std.mem.Allocator,
    peer: PeerAddress,
    now_utc_ns: i96,
    now_mono_ns: i96,
    relay_snap: RelayConstraintSnapshot,
    enrolled_cands: []const AddressCandidate,
    out_cands: *std.ArrayListUnmanaged(AddressCandidate),
) ConnectError!DialRouteMode {
    return dial_machine.resolveAddressPlan(alloc, peer, now_utc_ns, now_mono_ns, relay_snap, enrolled_cands, out_cands);
}

/// Shared pre-engine route-mode gate preventing dual-family/trap socket bypass before `ensureClientEngine`.
fn validateRouteModePreEngine(
    st: *EndpointState,
    peer_id: PeerId,
    family: std.Io.net.IpAddress.Family,
    route_mode: DialRouteMode,
) ConnectError!void {
    const relay_snap = try snapshotRelayConstraints(st, peer_id);
    try dial_machine.checkRoutePolicy(route_mode, family, relay_snap);
}

/// Shared route-mode verification under `eng.mutex` (and `client_init_mutex` when `.relay_route`).
fn validateRouteModeLocked(
    st: *EndpointState,
    eng: *ClientEngine,
    peer_id: PeerId,
    alpn: []const u8,
    remote_addr: std.Io.net.IpAddress,
    route_mode: DialRouteMode,
) ConnectError!void {
    switch (route_mode) {
        .relay_route => |rr| {
            if (!st.path_policy.allow_relay) return error.NoRoute;
            const session = st.relay_session orelse return error.NoRoute;
            if (session.client != eng) return error.NoRoute;
            if (rr.expected_service) |svc| {
                if (!peer_address.eqlNumericAddress(session.service_address, svc)) return error.NoRoute;
            }
            if (eng.port.routes.len == 0) return error.NoRoute;
            const route = eng.port.findRouteByPeer(peer_id) orelse return error.NoRoute;
            try validateBoundRelayRouteLocked(st, eng, peer_id, alpn, remote_addr, route);
        },
        .direct_only => {
            if (!st.path_policy.allow_direct) return error.NoRoute;
            if (eng.port.routes.len > 0) {
                if (eng.port.strict_routes) return error.NoRoute;
                if (eng.port.findRouteByPeer(peer_id) != null) return error.NoRoute;
                if (eng.port.findRouteByAddress(remote_addr) != null or eng.port.findDirect(remote_addr) != null) {
                    return error.NoRoute;
                }
            }
        },
        .any => {
            if (!st.path_policy.allow_direct) {
                if (!st.path_policy.allow_relay or eng.port.routes.len == 0) return error.NoRoute;
                const route = eng.port.findRouteByPeer(peer_id) orelse return error.NoRoute;
                try validateBoundRelayRouteLocked(st, eng, peer_id, alpn, remote_addr, route);
                return;
            }
            if (eng.port.routes.len > 0) {
                if (eng.port.findRouteByPeer(peer_id)) |route| {
                    if (!st.path_policy.allow_relay) return error.NoRoute;
                    try validateBoundRelayRouteLocked(st, eng, peer_id, alpn, remote_addr, route);
                } else if (eng.port.strict_routes) {
                    return error.NoRoute;
                } else if (eng.port.findRouteByAddress(remote_addr) != null or eng.port.findDirect(remote_addr) != null) {
                    return error.NoRoute;
                }
            }
        },
    }
}

pub fn connectWithOptions(st: *EndpointState, peer_id: PeerId, alpn: []const u8, opts: ConnectOptions) ConnectError!Connection {
    try identity.validateAlpn(alpn);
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

    const relay_snap = try snapshotRelayConstraints(st, peer_id);
    var resolved: std.ArrayListUnmanaged(AddressCandidate) = .empty;
    defer resolved.deinit(alloc);
    const route_mode = try dial_machine.resolvePeerPlan(
        alloc,
        now_ns,
        relay_snap,
        candidates.items,
        opts.candidates,
        &resolved,
    );

    if (resolved.items.len == 0) return error.NoRoute;

    const timeout_ms = opts.timeout_ms orelse st.limits.dial_timeout_ms;
    const deadline_ns = now_ns + @as(i96, timeout_ms) * std.time.ns_per_ms;

    if (resolved.items.len == 1) {
        const c0 = resolved.items[0];
        if (c0.isExpired(std.Io.Clock.awake.now(st.io).nanoseconds)) return error.NoRoute;
        const cand_dl = dial_machine.effectiveCandidateDeadline(c0, deadline_ns);
        return dialSingleCandidateMode(st, peer_id, alpn, c0.address, cand_dl, start_rev_seq, &inflight, opts.cancel, route_mode);
    }

    // Bounded candidate racing (RFC 0001 §4 / RFC 0009 E1: at most one winner, cancel losers immediately).
    return dialRaceCandidatesMode(st, peer_id, alpn, resolved.items, deadline_ns, start_rev_seq, &inflight, opts.cancel, route_mode);
}

pub const isHighSignalConnectError = dial_machine.isHighSignalError;

pub fn snapshotRevocationAndEnrolled(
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

pub const collectUnexpiredDirectHints = dial_machine.collectUnexpiredDirectHints;

pub const DialRouteMode = dial_machine.RouteMode;

pub fn validateBoundRelayRouteLocked(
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

pub fn dialRaceCandidatesMode(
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
    const relay_prewarm_snap = try snapshotRelayConstraints(st, peer_id);
    if (dial_machine.allowFamilyPrewarm(route_mode, relay_prewarm_snap)) {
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
                    sh.last_err = dial_machine.mergeError(sh.last_err, error.DeadlineExceeded);
                    sh.mutex.unlock(ep.io);
                    return;
                }
                // Skip candidates that expired while waiting for a dial slot and bound each
                // candidate uniformly to `min(dl, cand.expires_at_ns)` (shared with async Reactor).
                if (cands[idx].isExpired(now_cand)) continue;
                const cand_dl = dial_machine.effectiveCandidateDeadline(cands[idx], dl);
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
                    // Shared deterministic error precedence (revocation > high-signal > generic).
                    sh.last_err = dial_machine.mergeError(sh.last_err, err);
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
                defer openssl.threadStop();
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
        if (caller_cancel) |tok| {
            if (tok.isCanceled()) {
                var w = winner;
                w.close();
                return error.Canceled;
            }
        }
        return winner;
    }

    if (st.isClosing()) return error.EndpointClosed;
    if (st.isPeerOpRevoked(peer_id, start_rev_seq, inflight)) return error.PeerRevoked;
    if (caller_cancel) |tok| {
        if (tok.isCanceled()) return error.Canceled;
    }
    return final_err;
}

pub fn dialSingleCandidateMode(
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

/// Fast-path check + Reactor startup (offline setup barrier; blocks on `client_init_mutex`).
pub fn ensureReactorStarted(st: *EndpointState) error{ EndpointClosed, ResourceExhausted, ConcurrencyUnavailable }!void {
    if (st.reactor_started_atomic.load(.acquire)) return;
    st.client_init_mutex.lockUncancelable(st.io);
    defer st.client_init_mutex.unlock(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    try reactor.startLocked(st);
}

/// Bounded, retryable host Reactor check/start: lock-free once started (e.g. after `setHostWaker`),
/// returns `error.Busy` (and arms unlock wake) if `client_init_mutex` is contended before startup.
pub fn tryEnsureReactorStarted(st: *EndpointState) error{ Busy, EndpointClosed, ResourceExhausted, ConcurrencyUnavailable }!void {
    if (st.reactor_started_atomic.load(.acquire)) return;
    if (!st.client_init_mutex.tryLockOrArmWake()) return error.Busy;
    defer st.client_init_mutex.unlock(st.io);
    if (st.isClosing()) return error.EndpointClosed;
    try reactor.startLocked(st);
}

pub fn ensureClientEngine(st: *EndpointState, family: std.Io.net.IpAddress.Family) ConnectError!*ClientEngine {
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
    if (slot.*) |existing| {
        if (st.path_policy.requiredInterface()) |iface| {
            if (existing.port.socket != null) {
                existing.mutex.lockUncancelable(st.io);
                defer existing.mutex.unlock(st.io);
                lifecycle.repinPortLocked(&existing.port, iface) catch |err| {
                    return switch (err) {
                        error.InterfaceNotFound => error.InterfaceNotFound,
                        error.InterfacePinDenied => error.InterfacePinDenied,
                        else => error.NoRoute,
                    };
                };
            }
        }
        return existing;
    }

    const alloc = st.allocator();
    const eng = alloc.create(ClientEngine) catch return error.OutOfMemory;
    errdefer alloc.destroy(eng);

    var bound_ifindex: u32 = 0;
    var pinned_non_loopback: bool = false;
    const maybe_sock: ?std.Io.net.Socket = if (st.path_policy.allowUdpSocket()) blk: {
        const bind_addr: std.Io.net.IpAddress = switch (family) {
            .ip4 => .{ .ip4 = .unspecified(0) },
            .ip6 => .{ .ip6 = .unspecified(0) },
        };
        const pinned = net_if.bindUdpPinned(
            st.io,
            bind_addr,
            family == .ip6,
            st.path_policy.requiredInterface(),
        ) catch |err| return switch (err) {
            error.InterfaceNotFound => error.InterfaceNotFound,
            error.InterfacePinDenied => error.InterfacePinDenied,
            else => error.NoRoute,
        };
        bound_ifindex = pinned.bound_ifindex;
        pinned_non_loopback = pinned.bound_ifindex != 0 and !pinned.is_loopback;
        break :blk pinned.socket;
    } else null;
    errdefer if (maybe_sock) |s| s.close(st.io);

    const client_ctx = openssl.createSharedClientCtx(
        &st.cert_bundle,
        .{
            .require_hybrid_kex = st.require_hybrid_kex,
            .enable_direct_probe_experimental = st.enable_direct_probe_experimental,
        },
    ) catch return error.OpenSslError;
    errdefer c.SSL_CTX_free(client_ctx);

    const direct_probe_slots: []direct_probe.DemuxSlot = if (st.enable_direct_probe_experimental)
        alloc.alloc(direct_probe.DemuxSlot, st.limits.max_connections) catch return error.OutOfMemory
    else
        &.{};
    errdefer if (direct_probe_slots.len > 0) alloc.free(direct_probe_slots);

    var dgram_pair = openssl.DgramPair.init(256 * 1024) catch return error.OpenSslError;
    errdefer dgram_pair.deinit();

    const domain_ssl = c.SSL_new_listener(client_ctx, 0) orelse return error.OpenSslError;
    errdefer c.SSL_free(domain_ssl);

    dgram_pair.attachToSsl(domain_ssl);
    if (c.SSL_set_blocking_mode(domain_ssl, 0) != 1) return error.OpenSslError;

    eng.* = .{
        .family = family,
        .port = .{
            .socket = maybe_sock,
            .family = family,
            .bound_ifindex = bound_ifindex,
            .pinned_non_loopback = pinned_non_loopback,
            .direct_disabled = !st.path_policy.allow_direct,
            .strict_routes = !st.path_policy.allow_direct,
        },
        .client_ctx = client_ctx,
        .domain_ssl = domain_ssl,
        .dgram_pair = dgram_pair,
        .reactor_wake = &st.reactor_wake,
        .direct_probe_demux_slots = direct_probe_slots,
        .direct_probe_demux = direct_probe.BoundedDemuxIndex.init(direct_probe_slots),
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

    reactor.startLocked(st) catch {
        return error.ResourceExhausted;
    };

    return eng;
}

pub fn removePendingDialLocked(eng: *ClientEngine, target: *PendingDial) void {
    for (eng.pending_dials.items, 0..) |item, idx| {
        if (item == target) {
            _ = eng.pending_dials.swapRemove(idx);
            break;
        }
    }
}

pub fn dialSingleCandidateDualCancel(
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
    try validateRouteModePreEngine(st, peer_id, family, route_mode);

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
        const AbortDialOp = struct {
            node: cmd.CmdNode,
            st: *EndpointState,
            eng: *ClientEngine,
            dial: *PendingDial,
            dial_registered: bool,
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.st.assertReactorWriter();
                op.eng.mutex.lockUncancelable(op.st.io);
                if (op.dial_registered) removePendingDialLocked(op.eng, op.dial);
                if (op.dial.ssl) |s| {
                    closeAndFreeQuicSsl(s, .{ .client = op.eng }, op.st.io);
                    op.dial.ssl = null;
                }
                op.eng.mutex.unlock(op.st.io);
            }
        };
        var op = AbortDialOp{
            .node = .{ .exec = AbortDialOp.exec },
            .st = st,
            .eng = eng,
            .dial = &dial,
            .dial_registered = dial_registered,
        };
        if (!st.submitReactorCmd(&op.node)) {
            eng.mutex.lockUncancelable(st.io);
            if (dial_registered) removePendingDialLocked(eng, &dial);
            if (!st.writer_guard.isActive()) {
                if (dial.ssl) |s| {
                    closeAndFreeQuicSsl(s, .{ .client = eng }, st.io);
                    dial.ssl = null;
                }
            }
            eng.mutex.unlock(st.io);
        }
    };

    var observed_rev_seq = st.revocation_seq.load(.acquire);
    var connected_ssl: ?*c.SSL = null;

    {
        const DialStartOp = struct {
            node: cmd.CmdNode,
            st: *EndpointState,
            eng: *ClientEngine,
            dial: *PendingDial,
            alloc: std.mem.Allocator,
            peer_id: PeerId,
            alpn: []const u8,
            remote_addr: std.Io.net.IpAddress,
            peer_bio_addr: *c.BIO_ADDR,
            deadline_ns: i96,
            cancel_a: ?*CancelToken,
            cancel_b: ?*CancelToken,
            start_rev_seq: u64,
            inflight: *const InFlightPeerOp,
            route_mode: DialRouteMode,
            registered: bool = false,
            err: ?ConnectError = null,

            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @alignCast(@fieldParentPtr("node", node));
                op.st.assertReactorWriter();
                const need_session_lock = (op.route_mode == .relay_route);
                var session_locked = false;
                if (need_session_lock) {
                    op.st.client_init_mutex.lockUncancelable(op.st.io);
                    session_locked = true;
                }
                defer if (session_locked) op.st.client_init_mutex.unlock(op.st.io);

                op.eng.mutex.lockUncancelable(op.st.io);
                defer op.eng.mutex.unlock(op.st.io);

                if (op.st.isClosing() or op.eng.domain_ssl == null) {
                    op.err = error.EndpointClosed;
                    return;
                }

                validateRouteModeLocked(op.st, op.eng, op.peer_id, op.alpn, op.remote_addr, op.route_mode) catch |e| {
                    op.err = e;
                    return;
                };
                if (session_locked) {
                    op.st.client_init_mutex.unlock(op.st.io);
                    session_locked = false;
                }

                // Re-check expiry/cancellation/revocation AFTER acquiring `eng.mutex` and BEFORE
                // emitting the first ClientHello packet so an expired candidate never transmits UDP.
                if (op.cancel_a) |tok| if (tok.isCanceled()) {
                    op.err = error.Canceled;
                    return;
                };
                if (op.cancel_b) |tok| if (tok.isCanceled()) {
                    op.err = error.Canceled;
                    return;
                };
                if (op.st.isPeerOpRevoked(op.peer_id, op.start_rev_seq, op.inflight)) {
                    op.err = error.PeerRevoked;
                    return;
                }
                if (std.Io.Clock.awake.now(op.st.io).nanoseconds >= op.deadline_ns) {
                    op.err = error.DeadlineExceeded;
                    return;
                }
                const domain_ssl = op.eng.domain_ssl.?;
                const ssl = c.SSL_new_from_listener(domain_ssl, 0) orelse {
                    op.err = error.OpenSslError;
                    return;
                };
                op.dial.ssl = ssl;

                if (c.SSL_set_blocking_mode(ssl, 0) != 1) {
                    op.err = error.OpenSslError;
                    return;
                }
                if (c.SSL_set_default_stream_mode(ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) {
                    op.err = error.OpenSslError;
                    return;
                }
                openssl.setClientAlpn(ssl, op.alpn) catch |e| {
                    op.err = switch (e) {
                        error.InvalidAlpn => error.InvalidAlpn,
                        error.OpenSslError => error.OpenSslError,
                    };
                    return;
                };
                openssl.setClientExpectedPeer(ssl, op.peer_id) catch {
                    op.err = error.OpenSslError;
                    return;
                };
                if (c.SSL_set1_initial_peer_addr(ssl, op.peer_bio_addr) != 1) {
                    op.err = error.OpenSslError;
                    return;
                }

                op.eng.pending_dials.append(op.alloc, op.dial) catch {
                    closeAndFreeQuicSsl(ssl, .{ .client = op.eng }, op.st.io);
                    op.dial.ssl = null;
                    op.err = error.OutOfMemory;
                    return;
                };
                op.registered = true;

                // Drain any already-queued packets from sibling connections/dials first, then kick off
                // this dial's ClientHello and capture its fresh Initial SCID atomically under `eng.mutex`.
                _ = op.eng.port.flush(op.st.io, &op.eng.dgram_pair);
                const init_rc = c.SSL_connect(ssl);
                if (init_rc == 1) {
                    op.dial.state = .connected;
                } else {
                    const ec = c.SSL_get_error(ssl, init_rc);
                    if (ec != c.SSL_ERROR_WANT_READ and ec != c.SSL_ERROR_WANT_WRITE) {
                        op.dial.state = .failed;
                        op.dial.err = classifySharedClientHandshakeFailure(ssl);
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
                const cid_ctx = OwnedCidCtx{ .eng = op.eng, .self_dial = op.dial };
                _ = op.eng.port.flushCaptureCid(op.st.io, &op.eng.dgram_pair, op.remote_addr, &op.dial.local_cid, OwnedCidCtx.isOwned, &cid_ctx);
                op.eng.io_progress_seq +%= 1;
                op.eng.cond.broadcast(op.st.io);
            }
        };

        var start_op = DialStartOp{
            .node = .{ .exec = DialStartOp.exec },
            .st = st,
            .eng = eng,
            .dial = &dial,
            .alloc = alloc,
            .peer_id = peer_id,
            .alpn = alpn,
            .remote_addr = remote_addr,
            .peer_bio_addr = peer_bio_addr,
            .deadline_ns = deadline_ns,
            .cancel_a = cancel_a,
            .cancel_b = cancel_b,
            .start_rev_seq = start_rev_seq,
            .inflight = inflight,
            .route_mode = route_mode,
        };
        if (!st.submitReactorCmd(&start_op.node)) return error.EndpointClosed;
        dial_registered = start_op.registered;
        if (start_op.err) |e| return e;

        {
            eng.mutex.lockUncancelable(st.io);
            var locked = true;
            defer {
                if (!locked) eng.mutex.lockUncancelable(st.io);
                eng.mutex.unlock(st.io);
            }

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
        }

        const ValidateDialOp = struct {
            node: cmd.CmdNode,
            st: *EndpointState,
            eng: *ClientEngine,
            dial: *PendingDial,
            peer_id: PeerId,
            alpn: []const u8,
            ready_ssl: ?*c.SSL = null,
            err: ?ConnectError = null,

            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.st.assertReactorWriter();
                op.eng.mutex.lockUncancelable(op.st.io);
                defer op.eng.mutex.unlock(op.st.io);

                if (op.dial.state == .failed) {
                    op.err = op.dial.err orelse error.ConnectionLost;
                    return;
                }
                const ready_ssl = op.dial.ssl orelse {
                    op.err = error.ConnectionLost;
                    return;
                };

                // Verify negotiated ALPN matches byte-exact (RFC 0001 §3.3).
                const selected = openssl.getSelectedAlpn(ready_ssl) orelse {
                    op.err = error.ProtocolMismatch;
                    return;
                };
                if (!std.mem.eql(u8, selected, op.alpn)) {
                    op.err = error.ProtocolMismatch;
                    return;
                }

                // Defense-in-depth peer key check on the authenticated peer leaf certificate.
                const peer_cert = c.SSL_get1_peer_certificate(ready_ssl) orelse {
                    op.err = error.IdentityMismatch;
                    return;
                };
                defer c.X509_free(peer_cert);
                switch (openssl.validatePeerCert(peer_cert, .server, op.peer_id)) {
                    .ok => {},
                    .err => |f| {
                        op.err = if (f == .identity_mismatch) error.IdentityMismatch else error.CertificateInvalid;
                        return;
                    },
                }

                // Transfer SSL ownership out of `dial`, keeping `&dial` registered briefly
                // until `conn` is published so `dial.local_cid` remains visible to relay demux.
                op.dial.ssl = null;
                op.ready_ssl = ready_ssl;
            }
        };

        var val_op = ValidateDialOp{
            .node = .{ .exec = ValidateDialOp.exec },
            .st = st,
            .eng = eng,
            .dial = &dial,
            .peer_id = peer_id,
            .alpn = alpn,
        };
        if (!st.submitReactorCmd(&val_op.node)) return error.EndpointClosed;
        if (val_op.err) |e| return e;
        connected_ssl = val_op.ready_ssl;
    }

    var ssl_owned = true;
    const ssl = connected_ssl.?;
    defer if (ssl_owned) {
        const FreeSslOp = struct {
            node: cmd.CmdNode,
            st: *EndpointState,
            eng: *ClientEngine,
            ssl: *c.SSL,
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.st.assertReactorWriter();
                op.eng.mutex.lockUncancelable(op.st.io);
                closeAndFreeQuicSsl(op.ssl, .{ .client = op.eng }, op.st.io);
                op.eng.mutex.unlock(op.st.io);
            }
        };
        var op = FreeSslOp{
            .node = .{ .exec = FreeSslOp.exec },
            .st = st,
            .eng = eng,
            .ssl = ssl,
        };
        if (!st.submitReactorCmd(&op.node)) {
            if (!st.writer_guard.isActive()) {
                eng.mutex.lockUncancelable(st.io);
                closeAndFreeQuicSsl(ssl, .{ .client = eng }, st.io);
                eng.mutex.unlock(st.io);
            }
        }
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
    const dial_origin: types.ConnectionOrigin = blk_orig: {
        eng.mutex.lockUncancelable(st.io);
        defer eng.mutex.unlock(st.io);
        if (eng.port.findRouteByAddress(remote_addr)) |route| {
            if (route.active == .relay) {
                if (st.relay_session_atomic.load(.acquire)) |rs| {
                    break :blk_orig switch (rs.mode) {
                        .invite_dialer => .{ .relay_invite = .{
                            .invite_id = 0,
                            .listener_generation = rs.status.generation,
                            .listener_lease_id = 0,
                            .targeted_repair = false,
                        } },
                        else => .{ .relay = .{
                            .listener_generation = rs.status.generation,
                            .listener_lease_id = 0,
                        } },
                    };
                }
                break :blk_orig .{ .relay = .{ .listener_generation = 0, .listener_lease_id = 0 } };
            }
        }
        break :blk_orig .{ .direct = {} };
    };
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
        .origin = dial_origin,
        .direct_remote_addr = if (dial_origin == .direct) remote_addr else null,
        .direct_probe_peer_supported = openssl.peerSupportsDirectProbe(ssl),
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
        conn.initDirectProbeLocked();
        conn.publishPathStatusLocked();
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

/// Non-blocking, single-writer Reactor adapter driving the shared pure-Zig
/// `routing/dial_machine.DialMachine` for `submitConnect` / `submitConnectAddress`.
/// Supports bounded multi-candidate racing natively on the Reactor with zero extra
/// OS threads, zero host blocking, O(1) lock-free cancel, revocation priority, and
/// identical candidate/route/expiry/error-precedence decisions as synchronous `connect`.
pub const AsyncDialMachine = struct {
    pub const StepOutcome = union(enum) {
        pending,
        connected: Connection,
        err: ConnectError,
    };

    const ActiveAttempt = struct {
        active: bool = false,
        attempt_id: u64 = 0,
        candidate_idx: usize = 0,
        eng: ?*ClientEngine = null,
        dial: PendingDial = .{ .ssl = null, .peer_id = .{ .bytes = @splat(0) }, .alpn_len = 0 },
        dial_registered: bool = false,
        hs_held: bool = false,
    };

    peer_id: PeerId,
    alpn_buf: [255]u8 = undefined,
    alpn_len: u8 = 0,
    explicit_addr: ?PeerAddress = null,
    /// Owned copy of caller-supplied `AsyncConnectOptions.candidates` override (never borrowed, never truncated).
    override_cands: ?[]AddressCandidate = null,
    deadline_ns: i96 = 0,
    start_rev_seq: u64 = 0,
    inflight: InFlightPeerOp = .{ .peer_id = .{ .bytes = @splat(0) } },
    inflight_linked: bool = false,

    // Dynamically owned resolved candidate list (zero silent truncation).
    cands: std.ArrayListUnmanaged(AddressCandidate) = .empty,
    route_mode: DialRouteMode = .any,

    // Shared pure Sans-I/O dialing decision machine + bounded Reactor attempt slots.
    initialized: bool = false,
    dm: dial_machine.DialMachine = .{},
    attempts: [dial_machine.DialMachine.max_parallel_cap]ActiveAttempt = @splat(.{}),

    pub fn create(
        alloc: std.mem.Allocator,
        peer_id: PeerId,
        alpn: []const u8,
        explicit_addr: ?PeerAddress,
        override_cands: ?[]const AddressCandidate,
        deadline_ns: i96,
        start_rev_seq: u64,
    ) error{OutOfMemory}!*AsyncDialMachine {
        const self = try alloc.create(AsyncDialMachine);
        errdefer alloc.destroy(self);

        const owned_override: ?[]AddressCandidate = if (override_cands) |slice|
            try alloc.dupe(AddressCandidate, slice)
        else
            null;
        errdefer if (owned_override) |s| alloc.free(s);

        self.* = .{
            .peer_id = peer_id,
            .alpn_len = @intCast(alpn.len),
            .explicit_addr = explicit_addr,
            .override_cands = owned_override,
            .deadline_ns = deadline_ns,
            .start_rev_seq = start_rev_seq,
            .inflight = .{ .peer_id = peer_id },
        };
        @memcpy(self.alpn_buf[0..alpn.len], alpn);
        return self;
    }

    pub fn nextEffectiveDeadlineNs(self: *const AsyncDialMachine) i96 {
        if (self.initialized) {
            return self.dm.nextDeadlineNs() orelse self.deadline_ns;
        }
        return self.deadline_ns;
    }

    pub fn alpnSlice(self: *const AsyncDialMachine) []const u8 {
        return self.alpn_buf[0..self.alpn_len];
    }

    pub fn cleanupAndDestroy(self: *AsyncDialMachine, ep: *EndpointState) void {
        self.abortAllAttempts(ep);
        if (self.inflight_linked) {
            ep.mutex.lockUncancelable(ep.io);
            ep.unlinkInFlightPeerOpLocked(&self.inflight);
            self.inflight_linked = false;
            ep.mutex.unlock(ep.io);
        }
        const alloc = ep.allocator();
        self.cands.deinit(alloc);
        if (self.override_cands) |s| {
            alloc.free(s);
            self.override_cands = null;
        }
        alloc.destroy(self);
    }

    fn findAttemptById(self: *AsyncDialMachine, attempt_id: u64) ?*ActiveAttempt {
        for (&self.attempts) |*a| {
            if (a.active and a.attempt_id == attempt_id) return a;
        }
        return null;
    }

    fn allocAttemptSlot(self: *AsyncDialMachine) ?*ActiveAttempt {
        for (&self.attempts) |*a| {
            if (!a.active) return a;
        }
        return null;
    }

    fn abortAttemptSlot(self: *AsyncDialMachine, ep: *EndpointState, slot: *ActiveAttempt) void {
        if (slot.eng) |eng| {
            eng.mutex.lockUncancelable(ep.io);
            if (slot.dial_registered) {
                removePendingDialLocked(eng, &slot.dial);
                slot.dial_registered = false;
            }
            if (slot.dial.ssl) |s| {
                if (!ep.writer_guard.isActive() or ep.writer_guard.isCurrentThread()) {
                    closeAndFreeQuicSsl(s, .{ .client = eng }, ep.io);
                    slot.dial.ssl = null;
                }
            }
            eng.mutex.unlock(ep.io);
            slot.eng = null;
        }
        if (slot.hs_held) {
            ep.tracker.releaseHandshake(self.peer_id);
            slot.hs_held = false;
        }
        slot.active = false;
        slot.attempt_id = 0;
    }

    fn abortAttemptById(self: *AsyncDialMachine, ep: *EndpointState, attempt_id: u64) void {
        if (self.findAttemptById(attempt_id)) |slot| {
            self.abortAttemptSlot(ep, slot);
        }
    }

    fn abortAllAttempts(self: *AsyncDialMachine, ep: *EndpointState) void {
        for (&self.attempts) |*a| {
            if (a.active or a.eng != null or a.hs_held) {
                self.abortAttemptSlot(ep, a);
            }
        }
    }

    fn initCandidates(self: *AsyncDialMachine, ep: *EndpointState, now_ns: i96) ConnectError!RelayConstraintSnapshot {
        const alloc = ep.allocator();
        const now_utc_ns = std.Io.Clock.real.now(ep.io).nanoseconds;
        var enrolled: std.ArrayListUnmanaged(AddressCandidate) = .empty;
        defer enrolled.deinit(alloc);

        const need_enrolled = if (self.explicit_addr) |pa|
            pa.isIdentityOnly()
        else
            (self.override_cands == null);

        // Linearize against the `start_rev_seq` captured AT SUBMISSION TIME (never overwrite
        // it with a later sequence, so a `revokePeer` + `enrollPeer` between submission and
        // first Reactor step STILL fences this pre-revocation dial!).
        {
            ep.mutex.lockUncancelable(ep.io);
            defer ep.mutex.unlock(ep.io);
            if (ep.isClosing()) return error.EndpointClosed;
            if (ep.isPeerOpRevokedLocked(self.peer_id, self.start_rev_seq)) return error.PeerRevoked;
            if (need_enrolled) {
                if (ep.peers.get(self.peer_id.bytes)) |entry| {
                    for (entry.candidates.items) |cand| {
                        if (!cand.isExpired(now_ns)) {
                            try enrolled.append(alloc, cand);
                        }
                    }
                }
            }
            ep.linkInFlightPeerOpLocked(&self.inflight);
            self.inflight_linked = true;
        }

        const relay_snap = try snapshotRelayConstraints(ep, self.peer_id);
        self.cands.clearRetainingCapacity();
        if (self.explicit_addr) |pa| {
            self.route_mode = try dial_machine.resolveAddressPlan(
                alloc,
                pa,
                now_utc_ns,
                now_ns,
                relay_snap,
                enrolled.items,
                &self.cands,
            );
        } else {
            self.route_mode = try dial_machine.resolvePeerPlan(
                alloc,
                now_ns,
                relay_snap,
                enrolled.items,
                self.override_cands,
                &self.cands,
            );
        }
        if (self.cands.items.len == 0) return error.NoRoute;
        self.dm = dial_machine.DialMachine.init(
            self.cands.items.len,
            self.deadline_ns,
            @as(usize, ep.limits.max_handshakes_per_peer),
            self.route_mode,
        );
        self.initialized = true;
        return relay_snap;
    }

    fn dispatchAttempt(
        self: *AsyncDialMachine,
        ep: *EndpointState,
        attempt_id: u64,
        candidate_idx: usize,
        address: std.Io.net.IpAddress,
        cand_deadline_ns: i96,
        now_ns: i96,
    ) ConnectError!void {
        ep.assertReactorWriter();
        const family: std.Io.net.IpAddress.Family = switch (address) {
            .ip4 => .ip4,
            .ip6 => .ip6,
        };
        // Re-verify route policy BEFORE `ensureClientEngine` so disallowed families send 0 UDP packets.
        try validateRouteModePreEngine(ep, self.peer_id, family, self.route_mode);

        const slot = self.allocAttemptSlot() orelse return error.ResourceExhausted;
        ep.tracker.reserveHandshake(ep.backing_allocator, self.peer_id) catch |err| switch (err) {
            error.ResourceExhausted => return error.ResourceExhausted,
            error.OutOfMemory => return error.OutOfMemory,
        };
        slot.* = .{
            .active = true,
            .attempt_id = attempt_id,
            .candidate_idx = candidate_idx,
            .hs_held = true,
            .dial = .{
                .ssl = null,
                .peer_id = self.peer_id,
                .alpn_len = self.alpn_len,
            },
        };
        @memcpy(slot.dial.alpn_buf[0..self.alpn_len], self.alpnSlice());
        errdefer self.abortAttemptSlot(ep, slot);

        const eng = try ensureClientEngine(ep, family);
        const peer_bio_addr = openssl.ipAddressToBioAddr(address) catch return error.OpenSslError;
        defer c.BIO_ADDR_free(peer_bio_addr);
        slot.eng = eng;

        const need_session_lock = (self.route_mode == .relay_route);
        var session_locked = false;
        if (need_session_lock) {
            ep.client_init_mutex.lockUncancelable(ep.io);
            session_locked = true;
        }
        defer if (session_locked) ep.client_init_mutex.unlock(ep.io);

        eng.mutex.lockUncancelable(ep.io);
        var eng_locked = true;
        defer if (eng_locked) eng.mutex.unlock(ep.io);

        if (ep.isClosing() or eng.domain_ssl == null) return error.EndpointClosed;
        try validateRouteModeLocked(ep, eng, self.peer_id, self.alpnSlice(), address, self.route_mode);
        if (session_locked) {
            ep.client_init_mutex.unlock(ep.io);
            session_locked = false;
        }
        if (ep.isPeerOpRevoked(self.peer_id, self.start_rev_seq, &self.inflight)) return error.PeerRevoked;
        if (now_ns >= cand_deadline_ns) return error.DeadlineExceeded;

        const domain_ssl = eng.domain_ssl.?;
        const ssl = c.SSL_new_from_listener(domain_ssl, 0) orelse return error.OpenSslError;
        slot.dial.ssl = ssl;

        if (c.SSL_set_blocking_mode(ssl, 0) != 1) return error.OpenSslError;
        if (c.SSL_set_default_stream_mode(ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) return error.OpenSslError;
        openssl.setClientAlpn(ssl, self.alpnSlice()) catch |e| return switch (e) {
            error.InvalidAlpn => error.InvalidAlpn,
            error.OpenSslError => error.OpenSslError,
        };
        openssl.setClientExpectedPeer(ssl, self.peer_id) catch return error.OpenSslError;
        if (c.SSL_set1_initial_peer_addr(ssl, peer_bio_addr) != 1) return error.OpenSslError;

        eng.pending_dials.append(ep.allocator(), &slot.dial) catch return error.OutOfMemory;
        slot.dial_registered = true;

        _ = eng.port.flush(ep.io, &eng.dgram_pair);
        const init_rc = c.SSL_connect(ssl);
        if (init_rc == 1) {
            slot.dial.state = .connected;
        } else {
            const ec = c.SSL_get_error(ssl, init_rc);
            if (ec != c.SSL_ERROR_WANT_READ and ec != c.SSL_ERROR_WANT_WRITE) {
                slot.dial.state = .failed;
                slot.dial.err = classifySharedClientHandshakeFailure(ssl);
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
        const cid_ctx = OwnedCidCtx{ .eng = eng, .self_dial = &slot.dial };
        _ = eng.port.flushCaptureCid(ep.io, &eng.dgram_pair, address, &slot.dial.local_cid, OwnedCidCtx.isOwned, &cid_ctx);
        eng.io_progress_seq +%= 1;
        eng.cond.broadcast(ep.io);
        eng.mutex.unlock(ep.io);
        eng_locked = false;
    }

    fn validateConnectedAttempt(self: *AsyncDialMachine, ep: *EndpointState, slot: *ActiveAttempt) ConnectError!void {
        ep.assertReactorWriter();
        const eng = slot.eng orelse return error.ConnectionLost;
        eng.mutex.lockUncancelable(ep.io);
        defer eng.mutex.unlock(ep.io);
        if (slot.dial.state == .failed) return slot.dial.err orelse error.ConnectionLost;
        const ready_ssl = slot.dial.ssl orelse return error.ConnectionLost;

        const selected = openssl.getSelectedAlpn(ready_ssl) orelse return error.ProtocolMismatch;
        if (!std.mem.eql(u8, selected, self.alpnSlice())) return error.ProtocolMismatch;

        const peer_cert = c.SSL_get1_peer_certificate(ready_ssl) orelse return error.IdentityMismatch;
        defer c.X509_free(peer_cert);
        switch (openssl.validatePeerCert(peer_cert, .server, self.peer_id)) {
            .ok => {},
            .err => |f| return if (f == .identity_mismatch) error.IdentityMismatch else error.CertificateInvalid,
        }
    }

    fn publishWinningAttempt(self: *AsyncDialMachine, ep: *EndpointState, attempt_id: u64, now_ns: i96) ConnectError!Connection {
        ep.assertReactorWriter();
        const slot = self.findAttemptById(attempt_id) orelse return error.ConnectionLost;
        const eng = slot.eng orelse return error.ConnectionLost;
        const alloc = ep.allocator();

        if (ep.isClosing()) return error.EndpointClosed;
        if (ep.isPeerOpRevoked(self.peer_id, self.start_rev_seq, &self.inflight)) return error.PeerRevoked;

        eng.mutex.lockUncancelable(ep.io);
        const ready_ssl = slot.dial.ssl orelse {
            eng.mutex.unlock(ep.io);
            return error.ConnectionLost;
        };
        const local_cid = slot.dial.local_cid;
        const async_dial_origin: types.ConnectionOrigin = blk_orig: {
            if (slot.candidate_idx < self.cands.items.len) {
                if (eng.port.findRouteByAddress(self.cands.items[slot.candidate_idx].address)) |route| {
                    if (route.active == .relay) {
                        if (ep.relay_session_atomic.load(.acquire)) |rs| {
                            break :blk_orig switch (rs.mode) {
                                .invite_dialer => .{ .relay_invite = .{
                                    .invite_id = 0,
                                    .listener_generation = rs.status.generation,
                                    .listener_lease_id = 0,
                                    .targeted_repair = false,
                                } },
                                else => .{ .relay = .{
                                    .listener_generation = rs.status.generation,
                                    .listener_lease_id = 0,
                                } },
                            };
                        }
                        break :blk_orig .{ .relay = .{ .listener_generation = 0, .listener_lease_id = 0 } };
                    }
                }
            }
            break :blk_orig .{ .direct = {} };
        };
        eng.mutex.unlock(ep.io);

        ep.tracker.reserveConnection(ep.backing_allocator, self.peer_id) catch |err| switch (err) {
            error.ResourceExhausted => return error.ResourceExhausted,
            error.OutOfMemory => return error.OutOfMemory,
        };
        var conn_budget_held = true;
        defer if (conn_budget_held) ep.tracker.releaseConnection(self.peer_id);

        const conn = alloc.create(ConnectionState) catch return error.OutOfMemory;
        errdefer alloc.destroy(conn);
        const async_remote_addr: ?std.Io.net.IpAddress = if (async_dial_origin == .direct and slot.candidate_idx < self.cands.items.len)
            self.cands.items[slot.candidate_idx].address
        else
            null;
        conn.* = .{
            .refs = .init(2),
            .endpoint = ep,
            .owner = .{ .client = eng },
            .ssl = ready_ssl,
            .peer_id = self.peer_id,
            .alpn_len = self.alpn_len,
            .published = true,
            .started_rev_seq = self.start_rev_seq,
            .local_cid = local_cid,
            .origin = async_dial_origin,
            .direct_remote_addr = async_remote_addr,
            .direct_probe_peer_supported = openssl.peerSupportsDirectProbe(ready_ssl),
        };
        @memcpy(conn.alpn_buf[0..self.alpn_len], self.alpnSlice());

        try ep.registerOwnedConnection(conn);
        errdefer ep.unregisterOwnedConnection(conn);

        eng.mutex.lockUncancelable(ep.io);
        defer eng.mutex.unlock(ep.io);
        if (slot.dial.state == .failed) return slot.dial.err orelse error.ConnectionLost;
        var is_ice_route = false;
        if (eng.port.findRouteByPeer(self.peer_id)) |route| {
            if (!route.accepts(self.peer_id)) return error.ConnectionLost;
            if (route.ice_checks != null) {
                is_ice_route = true;
                for (eng.connections.items) |other| {
                    if (other.closed or !other.peer_id.eql(self.peer_id)) continue;
                    if (!std.mem.eql(u8, other.alpnSlice(), self.alpnSlice())) return error.ProtocolMismatch;
                }
            }
        }
        try eng.connections.ensureUnusedCapacity(alloc, 1);
        {
            ep.mutex.lockUncancelable(ep.io);
            defer ep.mutex.unlock(ep.io);
            if (ep.isClosing() or eng.domain_ssl == null) return error.EndpointClosed;
            if (self.inflight.revoked or ep.isPeerOpRevokedLocked(self.peer_id, self.start_rev_seq)) return error.PeerRevoked;
            if (is_ice_route and !ep.isProtocolDirectIceAllowedLocked(self.alpnSlice())) return error.AdmissionDenied;
            if (now_ns >= self.deadline_ns) return error.DeadlineExceeded;
            try ep.all_connections.append(alloc, conn);
            eng.connections.appendAssumeCapacity(conn);
            conn.initDirectProbeLocked();
            conn.publishPathStatusLocked();
            if (slot.dial_registered) {
                removePendingDialLocked(eng, &slot.dial);
                slot.dial_registered = false;
            }
            slot.dial.ssl = null;
        }
        if (slot.hs_held) {
            ep.tracker.releaseHandshake(self.peer_id);
            slot.hs_held = false;
        }
        conn_budget_held = false;
        slot.eng = null;
        slot.active = false;
        slot.attempt_id = 0;
        return .{ .state = conn };
    }

    fn executeStep(
        self: *AsyncDialMachine,
        ep: *EndpointState,
        initial_step: dial_machine.DialMachine.Step,
        now_ns: i96,
        relay_snap: RelayConstraintSnapshot,
    ) StepOutcome {
        var queue_steps: [16]dial_machine.DialMachine.Step = undefined;
        var q_head: usize = 0;
        var q_tail: usize = 0;
        queue_steps[q_tail] = initial_step;
        q_tail += 1;

        while (q_head < q_tail) {
            const step = queue_steps[q_head];
            q_head += 1;
            for (step.actions()) |act| {
                switch (act) {
                    .abort_attempt => |ab| self.abortAttemptById(ep, ab.attempt_id),
                    .discard_late_success => |ds| self.abortAttemptById(ep, ds.attempt_id),
                    .start_attempt => |sa| {
                        self.dispatchAttempt(ep, sa.attempt_id, sa.candidate_idx, sa.address, sa.cand_deadline_ns, now_ns) catch |err| {
                            const follow = self.dm.onAttemptDispatchFailed(sa.attempt_id, err, now_ns, self.cands.items, relay_snap);
                            if (follow.len > 0 and q_tail < queue_steps.len) {
                                queue_steps[q_tail] = follow;
                                q_tail += 1;
                            }
                        };
                    },
                    .complete_winner => |w| {
                        const conn = self.publishWinningAttempt(ep, w.attempt_id, now_ns) catch |err| {
                            self.abortAllAttempts(ep);
                            return .{ .err = err };
                        };
                        return .{ .connected = conn };
                    },
                    .complete_failed => |f| {
                        self.abortAllAttempts(ep);
                        return .{ .err = f.err };
                    },
                }
            }
        }
        return .pending;
    }

    pub fn stepOnReactor(self: *AsyncDialMachine, ep: *EndpointState, now_ns: i96) StepOutcome {
        ep.assertReactorWriter();
        if (ep.isClosing()) {
            _ = self.executeStep(ep, self.dm.onClose(), now_ns, .{});
            return .{ .err = error.EndpointClosed };
        }
        // Revocation priority: ALWAYS checked BEFORE global deadline or candidate progress!
        if (self.inflight_linked and ep.isPeerOpRevoked(self.peer_id, self.start_rev_seq, &self.inflight)) {
            _ = self.executeStep(ep, self.dm.onRevoke(), now_ns, .{});
            return .{ .err = error.PeerRevoked };
        }

        if (!self.initialized) {
            const relay_snap = self.initCandidates(ep, now_ns) catch |e| return .{ .err = e };
            const start_out = self.executeStep(ep, self.dm.onStart(now_ns, self.cands.items, relay_snap), now_ns, relay_snap);
            if (start_out != .pending) return start_out;
        }

        // Poll active attempt outcomes driven by the Reactor's QUIC I/O engine.
        for (&self.attempts) |*slot| {
            if (!slot.active) continue;
            const eng = slot.eng orelse continue;
            eng.mutex.lockUncancelable(ep.io);
            const st = slot.dial.state;
            const derr = slot.dial.err;
            eng.mutex.unlock(ep.io);

            switch (st) {
                .handshaking => {},
                .connected => {
                    const aid = slot.attempt_id;
                    const cidx = slot.candidate_idx;
                    if (self.validateConnectedAttempt(ep, slot)) |_| {
                        if (ep.isClosing()) {
                            _ = self.executeStep(ep, self.dm.onClose(), now_ns, .{});
                            return .{ .err = error.EndpointClosed };
                        }
                        if (ep.isPeerOpRevoked(self.peer_id, self.start_rev_seq, &self.inflight)) {
                            _ = self.executeStep(ep, self.dm.onRevoke(), now_ns, .{});
                            return .{ .err = error.PeerRevoked };
                        }
                        const out = self.executeStep(ep, self.dm.onAttemptSucceeded(aid, cidx, now_ns), now_ns, .{});
                        if (out != .pending) return out;
                    } else |val_err| {
                        self.abortAttemptSlot(ep, slot);
                        const relay_snap = snapshotRelayConstraints(ep, self.peer_id) catch |e| return .{ .err = e };
                        const out = self.executeStep(ep, self.dm.onAttemptFailed(aid, val_err, now_ns, self.cands.items, relay_snap), now_ns, relay_snap);
                        if (out != .pending) return out;
                    }
                },
                .failed => {
                    const aid = slot.attempt_id;
                    self.abortAttemptSlot(ep, slot);
                    const relay_snap = snapshotRelayConstraints(ep, self.peer_id) catch |e| return .{ .err = e };
                    const out = self.executeStep(ep, self.dm.onAttemptFailed(aid, derr orelse error.ConnectionLost, now_ns, self.cands.items, relay_snap), now_ns, relay_snap);
                    if (out != .pending) return out;
                },
            }
        }

        // Drive explicit-time candidate expiry & global deadline transitions.
        if (self.dm.nextDeadlineNs()) |dl| {
            if (now_ns >= dl) {
                const relay_snap = snapshotRelayConstraints(ep, self.peer_id) catch |e| return .{ .err = e };
                const out = self.executeStep(ep, self.dm.onTick(now_ns, self.cands.items, relay_snap), now_ns, relay_snap);
                if (out != .pending) return out;
            }
        }

        return .pending;
    }
};
