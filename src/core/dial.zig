// Outbound QUIC dialing: candidate filtering/expiry, multi-candidate racing, and ClientEngine creation.
const std = @import("std");
const identity = @import("../identity.zig");
const peer_address = @import("../peer_address.zig");
const path = @import("../routing/path.zig");
const sync = @import("../runtime/sync.zig");
const openssl = @import("../transport/openssl.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const endpoint_state = @import("endpoint_state.zig");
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
const closeAndFreeQuicSsl = engines.closeAndFreeQuicSsl;
const EndpointState = endpoint_state.EndpointState;
const InFlightPeerOp = endpoint_state.InFlightPeerOp;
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

pub fn isHighSignalConnectError(err: ConnectError) bool {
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

pub fn collectUnexpiredDirectHints(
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

pub const DialRouteMode = union(enum) {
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
