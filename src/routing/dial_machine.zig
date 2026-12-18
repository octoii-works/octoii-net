//! Pure Sans-I/O candidate selection, route-policy filtering, expiry, and bounded
//! multi-candidate dialing state machine (RFC-0009 / 0.4.0 E1).
//!
//! ## Boundary
//! - **Zero I/O, zero locks, zero OS clocks, zero OpenSSL, zero allocations inside transitions.**
//! - Consumes explicit monotonic timestamps (`now_ns`), explicit UTC boundary timestamps
//!   (`now_utc_ns` when converting portable `PeerAddress` hints), and immutable snapshots of
//!   local Relay constraints.
//! - Emits bounded actions (`Step`) and an exact nearest monotonic deadline (`nextDeadlineNs`).
//! - Driven identically by:
//!   1. Synchronous `core/dial.zig` (`connect*`, `connectAddress*`, `dialRaceCandidatesMode`)
//!   2. Single-writer Reactor `AsyncDialMachine` (`submitConnect`, `submitConnectAddress`)
//!   3. Deterministic virtual-clock replay (`sim/dial_sim.zig` / `zig build exp-sim`)
const std = @import("std");
const identity = @import("../identity.zig");
const peer_address = @import("../peer_address.zig");
const path_policy = @import("path_policy.zig");

const AddressCandidate = identity.AddressCandidate;
const PeerAddress = peer_address.PeerAddress;

/// Exact dialing error set matching `core/types.ConnectError`.
pub const DialError = error{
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

pub const RouteMode = union(enum) {
    /// Legacy `connect` / `connectWithOptions` / `submitConnect` behavior.
    any,
    /// `connectAddress` / `submitConnectAddress` explicit direct / non-relay dial:
    /// forbids strict-route bypass and colliding with synthetic Relay logical addresses.
    direct_only,
    /// `connectAddress` / `submitConnectAddress` local Relay binding dial:
    /// verifies the attached Relay session still matches `expected_service` (when present)
    /// and that the exact peer route remains attached.
    relay_route: struct {
        expected_service: ?std.Io.net.IpAddress = null,
    },
};

/// Immutable point-in-time snapshot of local Relay route constraints captured by the
/// runtime under lock before invoking pure candidate / route decisions.
pub const RelayConstraintSnapshot = struct {
    policy: path_policy.OwnedPathPolicy = .{},
    attached: bool = false,
    strict: bool = false,
    service_addr: ?std.Io.net.IpAddress = null,
    client_family: ?std.Io.net.IpAddress.Family = null,
    peer_has_slot: bool = false,
    peer_logical: ?std.Io.net.IpAddress = null,
    peer_route_revoked: bool = false,
};

pub fn isHighSignalError(err: DialError) bool {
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

/// Deterministic error-precedence merge shared across sync, async, and simulation:
///   1. `EndpointClosed` / `PeerRevoked` (revocation priority beats timeouts & generic errors)
///   2. High-signal authentication/protocol errors (`IdentityMismatch`, `CertificateInvalid`,
///      `ProtocolMismatch`, `AdmissionDenied`) beat generic failures (`NoRoute`, `DeadlineExceeded`,
///      `ConnectionLost`, `ResourceExhausted`, `OpenSslError`).
///   3. First non-`NoRoute` generic error is preserved over subsequent `NoRoute`.
pub fn mergeError(current: ?DialError, next: DialError) DialError {
    const cur = current orelse return next;
    if (cur == error.PeerRevoked or next == error.PeerRevoked) return error.PeerRevoked;
    if (cur == error.EndpointClosed or next == error.EndpointClosed) return error.EndpointClosed;
    if (isHighSignalError(cur)) return cur;
    if (isHighSignalError(next)) return next;
    if (cur == error.NoRoute) return next;
    return cur;
}

/// Pure pre-engine route-mode gate preventing dual-family or strict-Relay bypass
/// before any client UDP socket is bound or initialized.
pub fn checkRoutePolicy(
    route_mode: RouteMode,
    family: std.Io.net.IpAddress.Family,
    relay_snap: RelayConstraintSnapshot,
) DialError!void {
    if (!relay_snap.policy.allow_relay) {
        if (route_mode == .relay_route or relay_snap.peer_has_slot) return error.NoRoute;
    }
    if (!relay_snap.policy.allow_direct) {
        if (!relay_snap.attached or !relay_snap.peer_has_slot) return error.NoRoute;
        if (route_mode == .direct_only) return error.NoRoute;
    }
    if (relay_snap.attached) {
        switch (route_mode) {
            .direct_only => {
                if (relay_snap.strict or relay_snap.peer_has_slot) return error.NoRoute;
            },
            .relay_route => |rr| {
                if (rr.expected_service) |svc| {
                    const actual_svc = relay_snap.service_addr orelse return error.NoRoute;
                    if (!peer_address.eqlNumericAddress(actual_svc, svc)) return error.NoRoute;
                }
                const cf = relay_snap.client_family orelse return error.NoRoute;
                if (cf != family) return error.NoRoute;
            },
            .any => {},
        }
        if (relay_snap.peer_has_slot) {
            const cf = relay_snap.client_family orelse return error.NoRoute;
            if (cf != family) return error.NoRoute;
        }
    } else if (route_mode == .relay_route) {
        return error.NoRoute;
    }
}

/// Decide whether pre-warming client engines for candidate IP families is permitted
/// under the active Relay constraint snapshot.
pub fn allowFamilyPrewarm(route_mode: RouteMode, relay_snap: RelayConstraintSnapshot) bool {
    if (!relay_snap.policy.allow_direct) return false;
    if (relay_snap.attached) {
        if (route_mode == .direct_only) {
            if (relay_snap.strict or relay_snap.peer_has_slot) return false;
        }
        return true;
    }
    return route_mode != .relay_route;
}

/// Convert unexpired UTC `DirectEndpoint` hints into monotonic-deadline `AddressCandidate`s.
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

/// Shared `PeerAddress` candidate & route-mode resolution used identically by synchronous
/// `connectAddressAt`, asynchronous `submitConnectAddress`, and S3/E1 replay.
/// Never mutates peer enrollment and never silently truncates candidates.
pub fn resolveAddressPlan(
    alloc: std.mem.Allocator,
    peer: PeerAddress,
    now_utc_ns: i96,
    now_mono_ns: i96,
    relay_snap: RelayConstraintSnapshot,
    enrolled_cands: []const AddressCandidate,
    out_cands: *std.ArrayListUnmanaged(AddressCandidate),
) DialError!RouteMode {
    peer.validate() catch return error.NoRoute;

    const id_only = peer.isIdentityOnly();
    const direct_eps = peer.directEndpoints();
    const maybe_relay_hint = peer.relayHint();

    if (id_only) {
        if (relay_snap.peer_has_slot) {
            if (!relay_snap.policy.allow_relay) return error.NoRoute;
            const logical = relay_snap.peer_logical orelse return if (relay_snap.peer_route_revoked) error.PeerRevoked else error.NoRoute;
            try out_cands.append(alloc, .{ .address = logical, .origin = .configured, .expires_at_ns = null });
            return .{ .relay_route = .{ .expected_service = null } };
        }
        if (!relay_snap.policy.allow_direct or relay_snap.strict) return error.NoRoute;
        try out_cands.appendSlice(alloc, enrolled_cands);
        return .direct_only;
    }

    if (direct_eps.len == 0) {
        // Explicit relay hint only: must match an already-configured local Relay route
        // for this peer and must be unexpired. Never dial the hint as a peer UDP address.
        if (!relay_snap.policy.allow_relay) return error.NoRoute;
        const hint = maybe_relay_hint orelse return error.NoRoute;
        const hint_exp_ns = peer_address.remainingMonotonicDeadline(hint.expires_at_unix_s, now_utc_ns, now_mono_ns) catch return error.NoRoute;
        const svc = relay_snap.service_addr orelse return error.NoRoute;
        if (!peer_address.eqlNumericAddress(svc, hint.address)) return error.NoRoute;
        const logical = relay_snap.peer_logical orelse return if (relay_snap.peer_route_revoked) error.PeerRevoked else error.NoRoute;
        try out_cands.append(alloc, .{ .address = logical, .origin = .hint, .expires_at_ns = hint_exp_ns });
        return .{ .relay_route = .{ .expected_service = hint.address } };
    }

    if (maybe_relay_hint == null) {
        // Explicit direct list only: never bypass local restricted/relay route and
        // never fall back to enrolled candidates on expiry or rejection.
        if (!relay_snap.policy.allow_direct or relay_snap.peer_has_slot or relay_snap.strict) return error.NoRoute;
        var stack_cands: [PeerAddress.max_direct_candidates]AddressCandidate = undefined;
        const n = collectUnexpiredDirectHints(direct_eps, now_utc_ns, now_mono_ns, &stack_cands);
        try out_cands.appendSlice(alloc, stack_cands[0..n]);
        return .direct_only;
    }

    // Direct list plus relay hint: local route constraints take precedence.
    if (relay_snap.peer_has_slot) {
        if (!relay_snap.policy.allow_relay) return error.NoRoute;
        const hint = maybe_relay_hint.?;
        const hint_exp_ns = peer_address.remainingMonotonicDeadline(hint.expires_at_unix_s, now_utc_ns, now_mono_ns) catch return error.NoRoute;
        const svc = relay_snap.service_addr orelse return error.NoRoute;
        if (!peer_address.eqlNumericAddress(svc, hint.address)) return error.NoRoute;
        const logical = relay_snap.peer_logical orelse return if (relay_snap.peer_route_revoked) error.PeerRevoked else error.NoRoute;
        try out_cands.append(alloc, .{ .address = logical, .origin = .hint, .expires_at_ns = hint_exp_ns });
        return .{ .relay_route = .{ .expected_service = hint.address } };
    }
    if (!relay_snap.policy.allow_direct or relay_snap.strict) return error.NoRoute;
    var stack_cands: [PeerAddress.max_direct_candidates]AddressCandidate = undefined;
    const n = collectUnexpiredDirectHints(direct_eps, now_utc_ns, now_mono_ns, &stack_cands);
    try out_cands.appendSlice(alloc, stack_cands[0..n]);
    return .direct_only;
}

/// Shared peer-ID candidate resolution used identically by synchronous `connectWithOptions`,
/// asynchronous `submitConnect`, and S3/E1 replay.
/// When `override_cands` is supplied, enrolled candidates are NOT consulted and enrollment is
/// never mutated; expired candidates are filtered against `now_mono_ns`.
pub fn resolvePeerPlan(
    alloc: std.mem.Allocator,
    now_mono_ns: i96,
    relay_snap: RelayConstraintSnapshot,
    enrolled_cands: []const AddressCandidate,
    override_cands: ?[]const AddressCandidate,
    out_cands: *std.ArrayListUnmanaged(AddressCandidate),
) DialError!RouteMode {
    if (!relay_snap.policy.allow_direct) {
        // Relay-only policy: direct UDP override and enrolled candidates are forbidden.
        // Only an attached local Relay slot for this peer may be dialed.
        if (!relay_snap.policy.allow_relay or !relay_snap.attached or !relay_snap.peer_has_slot) {
            return error.NoRoute;
        }
        const logical = relay_snap.peer_logical orelse return if (relay_snap.peer_route_revoked) error.PeerRevoked else error.NoRoute;
        if (override_cands) |ovr| {
            for (ovr) |cand| {
                if (!cand.isExpired(now_mono_ns) and peer_address.eqlNumericAddress(cand.address, logical)) {
                    try out_cands.append(alloc, cand);
                }
            }
            if (out_cands.items.len == 0) return error.NoRoute;
            return .{ .relay_route = .{ .expected_service = null } };
        }
        try out_cands.append(alloc, .{ .address = logical, .origin = .configured, .expires_at_ns = null });
        return .{ .relay_route = .{ .expected_service = null } };
    }
    if (override_cands) |ovr| {
        for (ovr) |cand| {
            if (!cand.isExpired(now_mono_ns)) {
                try out_cands.append(alloc, cand);
            }
        }
        return .any;
    }
    for (enrolled_cands) |cand| {
        if (!cand.isExpired(now_mono_ns)) {
            try out_cands.append(alloc, cand);
        }
    }
    if (out_cands.items.len == 0 and relay_snap.peer_has_slot and relay_snap.policy.allow_relay) {
        if (relay_snap.peer_logical) |logical| {
            try out_cands.append(alloc, .{ .address = logical, .origin = .configured, .expires_at_ns = null });
        } else if (relay_snap.peer_route_revoked) {
            return error.PeerRevoked;
        }
    }
    return .any;
}

/// Compute the effective monotonic deadline for a single candidate bounded by the
/// global dial deadline and the candidate's own optional monotonic expiry.
pub fn effectiveCandidateDeadline(cand: AddressCandidate, global_deadline_ns: i96) i96 {
    return if (cand.expires_at_ns) |exp| @min(global_deadline_ns, exp) else global_deadline_ns;
}

/// Bounded Sans-I/O multi-candidate racing state machine.
///
/// Guarantees:
/// - **Exact-once terminal settlement**: emits at most ONE `.complete_winner` OR `.complete_failed`.
/// - **Bounded parallelism**: at most `max_parallel <= max_parallel_cap` concurrent attempts.
/// - **Revocation priority**: `onRevoke()` always beats pending timeouts and generic errors.
/// - **Late-completion safety**: any success arriving after settlement or for an aborted/expired
///   `attempt_id` emits `.discard_late_success` so the runtime closes it with zero leaks.
/// - **Explicit time**: `nextDeadlineNs()` reports the exact nearest monotonic deadline.
pub const DialMachine = struct {
    pub const max_parallel_cap: usize = 8;
    pub const max_actions: usize = max_parallel_cap * 2 + 2;

    pub const Phase = enum {
        idle,
        running,
        won,
        failed,
    };

    pub const ActiveSlot = struct {
        active: bool = false,
        attempt_id: u64 = 0,
        candidate_idx: usize = 0,
        cand_deadline_ns: i96 = 0,
    };

    pub const Action = union(enum) {
        start_attempt: struct {
            attempt_id: u64,
            candidate_idx: usize,
            address: std.Io.net.IpAddress,
            cand_deadline_ns: i96,
        },
        abort_attempt: struct {
            attempt_id: u64,
            candidate_idx: usize,
        },
        complete_winner: struct {
            attempt_id: u64,
            candidate_idx: usize,
        },
        discard_late_success: struct {
            attempt_id: u64,
            candidate_idx: usize,
        },
        complete_failed: struct {
            err: DialError,
        },
    };

    pub const Step = struct {
        items: [max_actions]Action = undefined,
        len: usize = 0,

        pub fn actions(self: *const Step) []const Action {
            return self.items[0..self.len];
        }

        fn push(self: *Step, act: Action) void {
            std.debug.assert(self.len < max_actions);
            self.items[self.len] = act;
            self.len += 1;
        }
    };

    phase: Phase = .idle,
    route_mode: RouteMode = .any,
    deadline_ns: i96 = 0,
    candidate_count: usize = 0,
    next_cand_idx: usize = 0,
    max_parallel: usize = 1,
    next_attempt_id: u64 = 1,
    active_count: usize = 0,
    slots: [max_parallel_cap]ActiveSlot = @splat(.{}),
    last_err: ?DialError = null,
    winner_attempt_id: ?u64 = null,
    terminal_err: ?DialError = null,

    pub fn init(
        candidate_count: usize,
        deadline_ns: i96,
        max_parallel_requested: usize,
        route_mode: RouteMode,
    ) DialMachine {
        const capped = @min(@max(max_parallel_requested, 1), max_parallel_cap);
        return .{
            .phase = .idle,
            .route_mode = route_mode,
            .deadline_ns = deadline_ns,
            .candidate_count = candidate_count,
            .max_parallel = if (candidate_count > 0) @min(candidate_count, capped) else 1,
        };
    }

    pub fn isSettled(self: *const DialMachine) bool {
        return self.phase == .won or self.phase == .failed;
    }

    /// Exact nearest monotonic deadline for the Reactor or virtual clock.
    /// Returns `null` once settled or before `onStart`.
    pub fn nextDeadlineNs(self: *const DialMachine) ?i96 {
        if (self.phase != .running) return null;
        var nearest = self.deadline_ns;
        for (self.slots) |s| {
            if (s.active and s.cand_deadline_ns < nearest) {
                nearest = s.cand_deadline_ns;
            }
        }
        return nearest;
    }

    fn findActiveSlot(self: *DialMachine, attempt_id: u64) ?*ActiveSlot {
        for (&self.slots) |*s| {
            if (s.active and s.attempt_id == attempt_id) return s;
        }
        return null;
    }

    fn allocSlot(self: *DialMachine) ?*ActiveSlot {
        for (&self.slots) |*s| {
            if (!s.active) return s;
        }
        return null;
    }

    fn abortAllActive(self: *DialMachine, except_attempt_id: ?u64, step: *Step) void {
        for (&self.slots) |*s| {
            if (!s.active) continue;
            if (except_attempt_id) |keep| {
                if (s.attempt_id == keep) continue;
            }
            const aid = s.attempt_id;
            const cidx = s.candidate_idx;
            s.* = .{};
            self.active_count -= 1;
            step.push(.{ .abort_attempt = .{ .attempt_id = aid, .candidate_idx = cidx } });
        }
    }

    fn settleFailed(self: *DialMachine, err: DialError, step: *Step) void {
        if (self.isSettled()) return;
        self.abortAllActive(null, step);
        self.phase = .failed;
        self.terminal_err = err;
        step.push(.{ .complete_failed = .{ .err = err } });
    }

    fn fillSlots(
        self: *DialMachine,
        now_ns: i96,
        cands: []const AddressCandidate,
        relay_snap: RelayConstraintSnapshot,
        step: *Step,
    ) void {
        const limit = @min(cands.len, self.candidate_count);
        while (self.active_count < self.max_parallel and self.next_cand_idx < limit) {
            const idx = self.next_cand_idx;
            self.next_cand_idx += 1;
            const cand = cands[idx];
            if (cand.isExpired(now_ns)) {
                // Expired while waiting for a slot -> zero packets emitted!
                continue;
            }
            const cand_dl = effectiveCandidateDeadline(cand, self.deadline_ns);
            if (cand_dl <= now_ns) continue;

            const family: std.Io.net.IpAddress.Family = switch (cand.address) {
                .ip4 => .ip4,
                .ip6 => .ip6,
            };
            checkRoutePolicy(self.route_mode, family, relay_snap) catch |e| {
                self.last_err = mergeError(self.last_err, e);
                continue;
            };

            const slot = self.allocSlot() orelse break;
            const aid = self.next_attempt_id;
            self.next_attempt_id += 1;
            slot.* = .{
                .active = true,
                .attempt_id = aid,
                .candidate_idx = idx,
                .cand_deadline_ns = cand_dl,
            };
            self.active_count += 1;
            step.push(.{ .start_attempt = .{
                .attempt_id = aid,
                .candidate_idx = idx,
                .address = cand.address,
                .cand_deadline_ns = cand_dl,
            } });
        }
    }

    /// Begin dialing at `now_ns`, launching up to `max_parallel` eligible unexpired candidates.
    pub fn onStart(
        self: *DialMachine,
        now_ns: i96,
        cands: []const AddressCandidate,
        relay_snap: RelayConstraintSnapshot,
    ) Step {
        var step = Step{};
        if (self.phase != .idle) return step;
        if (self.candidate_count == 0 or cands.len == 0) {
            self.settleFailed(error.NoRoute, &step);
            return step;
        }
        if (now_ns >= self.deadline_ns) {
            self.settleFailed(error.DeadlineExceeded, &step);
            return step;
        }
        self.phase = .running;
        self.fillSlots(now_ns, cands, relay_snap, &step);
        if (self.active_count == 0) {
            self.settleFailed(self.last_err orelse error.NoRoute, &step);
        }
        return step;
    }

    /// Advance deadlines at `now_ns`: enforces global deadline and per-candidate expiry,
    /// backfilling remaining live candidates before the global deadline fires.
    pub fn onTick(
        self: *DialMachine,
        now_ns: i96,
        cands: []const AddressCandidate,
        relay_snap: RelayConstraintSnapshot,
    ) Step {
        var step = Step{};
        if (self.phase != .running) return step;

        if (now_ns >= self.deadline_ns) {
            const err = mergeError(self.last_err, error.DeadlineExceeded);
            self.settleFailed(err, &step);
            return step;
        }

        // Abort any active candidates whose per-candidate deadline has elapsed.
        var expired_any = false;
        for (&self.slots) |*s| {
            if (s.active and now_ns >= s.cand_deadline_ns) {
                const aid = s.attempt_id;
                const cidx = s.candidate_idx;
                s.* = .{};
                self.active_count -= 1;
                expired_any = true;
                self.last_err = mergeError(self.last_err, error.DeadlineExceeded);
                step.push(.{ .abort_attempt = .{ .attempt_id = aid, .candidate_idx = cidx } });
            }
        }

        if (expired_any) {
            self.fillSlots(now_ns, cands, relay_snap, &step);
            if (self.active_count == 0) {
                self.settleFailed(self.last_err orelse error.DeadlineExceeded, &step);
            }
        }
        return step;
    }

    /// Handle runtime failure while trying to dispatch/start an emitted `start_attempt`
    /// (e.g., handshake/worker capacity exhaustion, OOM, engine init error, or locked route rejection).
    /// Under capacity saturation (`ResourceExhausted`/`OutOfMemory`), if another attempt is already
    /// active in parallel, degrades parallelism gracefully rather than killing the live attempt!
    pub fn onAttemptDispatchFailed(
        self: *DialMachine,
        attempt_id: u64,
        err: DialError,
        now_ns: i96,
        cands: []const AddressCandidate,
        relay_snap: RelayConstraintSnapshot,
    ) Step {
        var step = Step{};
        if (self.phase != .running) return step;
        const slot = self.findActiveSlot(attempt_id) orelse return step;
        const cidx = slot.candidate_idx;
        slot.* = .{};
        self.active_count -= 1;

        if (err == error.PeerRevoked or err == error.EndpointClosed or err == error.Canceled) {
            self.settleFailed(err, &step);
            return step;
        }

        self.last_err = mergeError(self.last_err, err);

        // Capacity pressure (handshake/worker/memory cap): do NOT immediately retry-spin the same
        // capacity check for remaining candidates in this turn; if another parallel attempt is alive,
        // keep it running and rewind `next_cand_idx` only if this was the tail candidate? No — keep
        // bounded forward progress (zero-progress safe!): if zero attempts remain, settle cleanly
        // with the capacity error; if other attempts are alive, let them complete and only fail if
        // they also fail!
        if (err == error.ResourceExhausted or err == error.OutOfMemory) {
            _ = cidx;
            if (self.active_count == 0) {
                self.settleFailed(self.last_err orelse err, &step);
            }
            return step;
        }

        if (now_ns >= self.deadline_ns) {
            self.settleFailed(mergeError(self.last_err, error.DeadlineExceeded), &step);
            return step;
        }

        self.fillSlots(now_ns, cands, relay_snap, &step);
        if (self.active_count == 0) {
            self.settleFailed(self.last_err orelse err, &step);
        }
        return step;
    }

    /// Handle an attempt completing handshake at `now_ns`.
    /// - If already settled, unknown/aborted `attempt_id`, or at/past `deadline_ns`:
    ///   emits `.discard_late_success` so the runtime closes it with zero leak.
    /// - Otherwise settles exact-once `.complete_winner` and aborts all sibling loser attempts.
    pub fn onAttemptSucceeded(self: *DialMachine, attempt_id: u64, candidate_idx: usize, now_ns: i96) Step {
        var step = Step{};
        if (self.phase != .running) {
            step.push(.{ .discard_late_success = .{ .attempt_id = attempt_id, .candidate_idx = candidate_idx } });
            return step;
        }
        const slot = self.findActiveSlot(attempt_id) orelse {
            // Stale completion for a previously aborted/expired attempt.
            step.push(.{ .discard_late_success = .{ .attempt_id = attempt_id, .candidate_idx = candidate_idx } });
            return step;
        };
        const cidx = slot.candidate_idx;
        if (now_ns >= self.deadline_ns) {
            slot.* = .{};
            self.active_count -= 1;
            step.push(.{ .discard_late_success = .{ .attempt_id = attempt_id, .candidate_idx = cidx } });
            self.settleFailed(mergeError(self.last_err, error.DeadlineExceeded), &step);
            return step;
        }

        // Exact-once winner: abort all other active attempts and clear winner slot.
        self.abortAllActive(attempt_id, &step);
        slot.* = .{};
        self.active_count -= 1;
        self.phase = .won;
        self.winner_attempt_id = attempt_id;
        step.push(.{ .complete_winner = .{ .attempt_id = attempt_id, .candidate_idx = cidx } });
        return step;
    }

    /// Handle an active attempt failing with `err` at `now_ns`.
    pub fn onAttemptFailed(
        self: *DialMachine,
        attempt_id: u64,
        err: DialError,
        now_ns: i96,
        cands: []const AddressCandidate,
        relay_snap: RelayConstraintSnapshot,
    ) Step {
        var step = Step{};
        if (self.phase != .running) return step;
        const slot = self.findActiveSlot(attempt_id) orelse return step;
        slot.* = .{};
        self.active_count -= 1;

        if (err == error.PeerRevoked or err == error.EndpointClosed or err == error.Canceled) {
            self.settleFailed(err, &step);
            return step;
        }

        self.last_err = mergeError(self.last_err, err);

        if (now_ns >= self.deadline_ns) {
            self.settleFailed(mergeError(self.last_err, error.DeadlineExceeded), &step);
            return step;
        }

        self.fillSlots(now_ns, cands, relay_snap, &step);
        if (self.active_count == 0) {
            self.settleFailed(self.last_err orelse err, &step);
        }
        return step;
    }

    /// Peer was revoked: revocation priority immediately aborts all attempts and settles `PeerRevoked`.
    pub fn onRevoke(self: *DialMachine) Step {
        var step = Step{};
        self.settleFailed(error.PeerRevoked, &step);
        return step;
    }

    /// Caller canceled the dial: immediately aborts all attempts and settles `Canceled`.
    pub fn onCancel(self: *DialMachine) Step {
        var step = Step{};
        self.settleFailed(error.Canceled, &step);
        return step;
    }

    /// Endpoint is shutting down: immediately aborts all attempts and settles `EndpointClosed`.
    pub fn onClose(self: *DialMachine) Step {
        var step = Step{};
        self.settleFailed(error.EndpointClosed, &step);
        return step;
    }
};

test "E1 DialMachine: single-candidate mid-dial expiry advances to live second candidate (max_parallel=1)" {
    const cands = [_]AddressCandidate{
        .{ .address = .{ .ip4 = .loopback(5001) }, .expires_at_ns = 100 },
        .{ .address = .{ .ip4 = .loopback(5002) }, .expires_at_ns = null },
    };
    var dm = DialMachine.init(cands.len, 1000, 1, .direct_only);
    const s0 = dm.onStart(0, &cands, .{});
    try std.testing.expectEqual(@as(usize, 1), s0.len);
    try std.testing.expectEqual(@as(i96, 100), dm.nextDeadlineNs().?);
    const id0 = s0.actions()[0].start_attempt.attempt_id;

    // Candidate 0 expires at T=100 while global deadline is T=1000 -> aborts id0 and starts candidate 1!
    const s1 = dm.onTick(100, &cands, .{});
    try std.testing.expectEqual(@as(usize, 2), s1.len);
    try std.testing.expectEqual(id0, s1.actions()[0].abort_attempt.attempt_id);
    const id1 = s1.actions()[1].start_attempt.attempt_id;
    try std.testing.expectEqual(@as(usize, 1), s1.actions()[1].start_attempt.candidate_idx);
    try std.testing.expectEqual(@as(i96, 1000), dm.nextDeadlineNs().?);

    // Late success for aborted id0 MUST be discarded without settling!
    const s_late = dm.onAttemptSucceeded(id0, 0, 110);
    try std.testing.expectEqual(@as(usize, 1), s_late.len);
    try std.testing.expectEqual(id0, s_late.actions()[0].discard_late_success.attempt_id);
    try std.testing.expect(!dm.isSettled());

    // Candidate 1 succeeds at T=120 -> exact-once winner!
    const s_win = dm.onAttemptSucceeded(id1, 1, 120);
    try std.testing.expectEqual(@as(usize, 1), s_win.len);
    try std.testing.expectEqual(id1, s_win.actions()[0].complete_winner.attempt_id);
    try std.testing.expect(dm.isSettled());
    try std.testing.expectEqual(@as(?i96, null), dm.nextDeadlineNs());
}

test "E1 DialMachine: parallel race preserves high-signal error over timeout and discards late winner" {
    const cands = [_]AddressCandidate{
        .{ .address = .{ .ip4 = .loopback(6001) } },
        .{ .address = .{ .ip4 = .loopback(6002) } },
    };
    // 1. High-signal IdentityMismatch on cand 0 + DeadlineExceeded on cand 1 -> IdentityMismatch wins!
    {
        var dm = DialMachine.init(cands.len, 500, 2, .any);
        const s0 = dm.onStart(0, &cands, .{});
        try std.testing.expectEqual(@as(usize, 2), s0.len);
        const id0 = s0.actions()[0].start_attempt.attempt_id;
        const s1 = dm.onAttemptFailed(id0, error.IdentityMismatch, 50, &cands, .{});
        try std.testing.expectEqual(@as(usize, 0), s1.len); // cand 1 still running
        const s2 = dm.onTick(500, &cands, .{});
        try std.testing.expectEqual(@as(usize, 2), s2.len);
        try std.testing.expectEqual(error.IdentityMismatch, s2.actions()[1].complete_failed.err);
    }

    // 2. Cand 0 wins -> cand 1 aborted -> late success from cand 1 discarded cleanly!
    {
        var dm = DialMachine.init(cands.len, 500, 2, .any);
        const s0 = dm.onStart(0, &cands, .{});
        const id0 = s0.actions()[0].start_attempt.attempt_id;
        const id1 = s0.actions()[1].start_attempt.attempt_id;
        const s_win = dm.onAttemptSucceeded(id0, 0, 20);
        try std.testing.expectEqual(@as(usize, 2), s_win.len);
        try std.testing.expectEqual(id1, s_win.actions()[0].abort_attempt.attempt_id);
        try std.testing.expectEqual(id0, s_win.actions()[1].complete_winner.attempt_id);

        const s_late = dm.onAttemptSucceeded(id1, 1, 21);
        try std.testing.expectEqual(@as(usize, 1), s_late.len);
        try std.testing.expectEqual(id1, s_late.actions()[0].discard_late_success.attempt_id);
    }
}

test "E1 DialMachine: revocation priority beats high-signal errors and degrades cleanly under capacity saturation" {
    const cands = [_]AddressCandidate{
        .{ .address = .{ .ip4 = .loopback(7001) } },
        .{ .address = .{ .ip4 = .loopback(7002) } },
    };
    // Capacity saturation on 2nd parallel attempt keeps 1st attempt alive!
    var dm = DialMachine.init(cands.len, 500, 2, .any);
    const s0 = dm.onStart(0, &cands, .{});
    const id0 = s0.actions()[0].start_attempt.attempt_id;
    const id1 = s0.actions()[1].start_attempt.attempt_id;
    const s_cap = dm.onAttemptDispatchFailed(id1, error.ResourceExhausted, 5, &cands, .{});
    try std.testing.expectEqual(@as(usize, 0), s_cap.len);
    try std.testing.expect(!dm.isSettled());
    // Revocation immediately aborts id0 and settles PeerRevoked!
    const s_rev = dm.onRevoke();
    try std.testing.expectEqual(@as(usize, 2), s_rev.len);
    try std.testing.expectEqual(id0, s_rev.actions()[0].abort_attempt.attempt_id);
    try std.testing.expectEqual(error.PeerRevoked, s_rev.actions()[1].complete_failed.err);
}

test "E1 DialMachine: resolveAddressPlan & checkRoutePolicy honor static Relay constraints and UTC expiry" {
    const alloc = std.testing.allocator;
    const pid = (try identity.Identity.fromSeed(@splat(0x42))).peerId();
    const svc_a = std.Io.net.IpAddress{ .ip4 = .loopback(9443) };
    const svc_b = std.Io.net.IpAddress{ .ip4 = .loopback(9444) };
    const logical = std.Io.net.IpAddress{ .ip4 = .loopback(40001) };
    const direct4 = std.Io.net.IpAddress{ .ip4 = .loopback(4433) };
    const direct6 = std.Io.net.IpAddress{ .ip6 = .loopback(4433) };

    const relay_snap = RelayConstraintSnapshot{
        .attached = true,
        .strict = true,
        .service_addr = svc_a,
        .client_family = .ip4,
        .peer_has_slot = true,
        .peer_logical = logical,
    };

    // 1. Direct-only PeerAddress under strict Relay -> NoRoute (never bypasses Relay!).
    var pa_dir = PeerAddress.fromPeerId(pid);
    try pa_dir.addDirect(direct4, null);
    var out: std.ArrayListUnmanaged(AddressCandidate) = .empty;
    defer out.deinit(alloc);
    try std.testing.expectError(error.NoRoute, resolveAddressPlan(alloc, pa_dir, 1_700_000_000 * std.time.ns_per_s, 0, relay_snap, &.{}, &out));

    // 2. Direct + wrong relay hint -> NoRoute.
    var pa_wrong = PeerAddress.fromPeerId(pid);
    try pa_wrong.addDirect(direct4, null);
    try pa_wrong.addDirect(direct6, null);
    try pa_wrong.setRelayHint(.{ .address = svc_b });
    try std.testing.expectError(error.NoRoute, resolveAddressPlan(alloc, pa_wrong, 1_700_000_000 * std.time.ns_per_s, 0, relay_snap, &.{}, &out));

    // 3. Matching relay hint with future UTC expiry -> resolves strictly to local logical route!
    var pa_ok = PeerAddress.fromPeerId(pid);
    try pa_ok.setRelayHint(.{ .address = svc_a, .expires_at_unix_s = 1_700_000_060 });
    const mode = try resolveAddressPlan(alloc, pa_ok, 1_700_000_000 * std.time.ns_per_s, 1000, relay_snap, &.{}, &out);
    try std.testing.expect(mode == .relay_route);
    try std.testing.expectEqual(@as(usize, 1), out.items.len);
    try std.testing.expect(out.items[0].address.eql(&logical));
    try std.testing.expectEqual(@as(?i96, 1000 + 60 * std.time.ns_per_s), out.items[0].expires_at_ns);

    // 4. Dual-family policy check rejects IPv6 when IPv4 Relay is bound.
    try checkRoutePolicy(mode, .ip4, relay_snap);
    try std.testing.expectError(error.NoRoute, checkRoutePolicy(mode, .ip6, relay_snap));

    // 5. Expired UTC hint -> NoRoute.
    out.clearRetainingCapacity();
    try std.testing.expectError(error.NoRoute, resolveAddressPlan(alloc, pa_ok, 1_700_000_060 * std.time.ns_per_s, 1000, relay_snap, &.{}, &out));
}

test "E1 DialMachine virtual clock: exact deadline (dl-1 vs dl) and same-instant dual orderings" {
    const ns_ms = std.time.ns_per_ms;
    const addr0 = std.Io.net.IpAddress{ .ip4 = .loopback(5001) };
    const addr1 = std.Io.net.IpAddress{ .ip4 = .loopback(5002) };

    // 1. Exact global deadline boundary: `dl - 1` keeps attempt live and permits winning;
    //    exact `dl` rejects late success with `discard_late_success` + `DeadlineExceeded`.
    {
        const t0: i96 = 10_000 * ns_ms;
        const dl: i96 = t0 + 80 * ns_ms;
        const cands = [_]AddressCandidate{.{ .address = addr0, .expires_at_ns = null }};
        var dm = DialMachine.init(cands.len, dl, 2, .any);
        const s0 = dm.onStart(t0, &cands, .{});
        const id0 = s0.actions()[0].start_attempt.attempt_id;
        try std.testing.expectEqual(@as(usize, 0), dm.onTick(dl - 1, &cands, .{}).actions().len);
        const win = dm.onAttemptSucceeded(id0, 0, dl - 1);
        try std.testing.expectEqual(@as(usize, 1), win.actions().len);
        try std.testing.expectEqual(id0, win.actions()[0].complete_winner.attempt_id);
        try std.testing.expectEqual(@as(usize, 0), dm.onTick(dl, &cands, .{}).actions().len);
    }
    {
        const t0: i96 = 10_000 * ns_ms;
        const dl: i96 = t0 + 80 * ns_ms;
        const cands = [_]AddressCandidate{.{ .address = addr0, .expires_at_ns = null }};
        var dm = DialMachine.init(cands.len, dl, 2, .any);
        const s0 = dm.onStart(t0, &cands, .{});
        const id0 = s0.actions()[0].start_attempt.attempt_id;
        const late = dm.onAttemptSucceeded(id0, 0, dl);
        try std.testing.expectEqual(@as(usize, 2), late.actions().len);
        try std.testing.expectEqual(id0, late.actions()[0].discard_late_success.attempt_id);
        try std.testing.expectEqual(error.DeadlineExceeded, late.actions()[1].complete_failed.err);
        try std.testing.expectEqual(@as(usize, 0), dm.onRevoke().actions().len);
    }

    // 2. Same-instant dual orderings at exact `now == dl`:
    //    Order A: `onRevoke()` BEFORE `onTick(dl)` -> `PeerRevoked` exact-once, tick is no-op.
    {
        const t0: i96 = 20_000 * ns_ms;
        const dl: i96 = t0 + 80 * ns_ms;
        const cands = [_]AddressCandidate{.{ .address = addr0, .expires_at_ns = null }};
        var dm = DialMachine.init(cands.len, dl, 2, .any);
        const id0 = dm.onStart(t0, &cands, .{}).actions()[0].start_attempt.attempt_id;
        try std.testing.expectEqual(@as(usize, 0), dm.onTick(dl - 1, &cands, .{}).actions().len);
        const rv = dm.onRevoke();
        try std.testing.expectEqual(@as(usize, 2), rv.actions().len);
        try std.testing.expectEqual(id0, rv.actions()[0].abort_attempt.attempt_id);
        try std.testing.expectEqual(error.PeerRevoked, rv.actions()[1].complete_failed.err);
        try std.testing.expectEqual(@as(usize, 0), dm.onTick(dl, &cands, .{}).actions().len);
        try std.testing.expectEqual(@as(usize, 0), dm.onCancel().actions().len);
    }
    //    Order B: `onTick(dl)` BEFORE `onRevoke()` -> `DeadlineExceeded` exact-once, late revoke is no-op.
    {
        const t0: i96 = 20_000 * ns_ms;
        const dl: i96 = t0 + 80 * ns_ms;
        const cands = [_]AddressCandidate{.{ .address = addr0, .expires_at_ns = null }};
        var dm = DialMachine.init(cands.len, dl, 2, .any);
        const id0 = dm.onStart(t0, &cands, .{}).actions()[0].start_attempt.attempt_id;
        const tk = dm.onTick(dl, &cands, .{});
        try std.testing.expectEqual(@as(usize, 2), tk.actions().len);
        try std.testing.expectEqual(id0, tk.actions()[0].abort_attempt.attempt_id);
        try std.testing.expectEqual(error.DeadlineExceeded, tk.actions()[1].complete_failed.err);
        try std.testing.expectEqual(@as(usize, 0), dm.onRevoke().actions().len);
        try std.testing.expectEqual(@as(usize, 0), dm.onCancel().actions().len);
    }
    //    Order C: `onCancel()` BEFORE `onTick(dl)` vs `onTick(dl)` BEFORE `onCancel()`.
    {
        const t0: i96 = 30_000 * ns_ms;
        const dl: i96 = t0 + 80 * ns_ms;
        const cands = [_]AddressCandidate{.{ .address = addr0, .expires_at_ns = null }};
        var dm = DialMachine.init(cands.len, dl, 2, .any);
        const id0 = dm.onStart(t0, &cands, .{}).actions()[0].start_attempt.attempt_id;
        const can = dm.onCancel();
        try std.testing.expectEqual(@as(usize, 2), can.actions().len);
        try std.testing.expectEqual(id0, can.actions()[0].abort_attempt.attempt_id);
        try std.testing.expectEqual(error.Canceled, can.actions()[1].complete_failed.err);
        try std.testing.expectEqual(@as(usize, 0), dm.onTick(dl, &cands, .{}).actions().len);
    }

    // 3. Per-candidate expiry boundary (`cand_dl - 1` vs `cand_dl`) + backfill + high-signal preservation.
    {
        const t0: i96 = 40_000 * ns_ms;
        const cand_dl: i96 = t0 + 40 * ns_ms;
        const dl: i96 = t0 + 100 * ns_ms;
        const cands = [_]AddressCandidate{
            .{ .address = addr0, .expires_at_ns = cand_dl },
            .{ .address = addr1, .expires_at_ns = null },
        };
        var dm = DialMachine.init(cands.len, dl, 1, .any);
        const id0 = dm.onStart(t0, &cands, .{}).actions()[0].start_attempt.attempt_id;
        try std.testing.expectEqual(@as(?i96, cand_dl), dm.nextDeadlineNs());
        try std.testing.expectEqual(@as(usize, 0), dm.onTick(cand_dl - 1, &cands, .{}).actions().len);
        // At exact `cand_dl`: aborts cand 0 and immediately backfills cand 1!
        const s_exp = dm.onTick(cand_dl, &cands, .{});
        try std.testing.expectEqual(@as(usize, 2), s_exp.actions().len);
        try std.testing.expectEqual(id0, s_exp.actions()[0].abort_attempt.attempt_id);
        const id1 = s_exp.actions()[1].start_attempt.attempt_id;
        try std.testing.expectEqual(@as(usize, 1), s_exp.actions()[1].start_attempt.candidate_idx);
        try std.testing.expectEqual(@as(?i96, dl), dm.nextDeadlineNs());
        // High-signal failure on cand 1 beats prior cand 0 DeadlineExceeded!
        const s_hi = dm.onAttemptFailed(id1, error.IdentityMismatch, cand_dl + 10 * ns_ms, &cands, .{});
        try std.testing.expectEqual(@as(usize, 1), s_hi.actions().len);
        try std.testing.expectEqual(error.IdentityMismatch, s_hi.actions()[0].complete_failed.err);
    }
}
