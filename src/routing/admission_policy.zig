//! Pure-Zig inbound admission, ALPN registration generation fencing, and accept-queue
//! delivery policy shared identically by:
//!   - synchronous `Endpoint.acceptConnectionWithOptions` (`src/core/admission.zig`)
//!   - off-Reactor `completeInboundAdmission` (`src/core/admission.zig`)
//!   - Reactor-driven `submitAcceptConnection` / `.accept_connection` (`src/core/async_api.zig`)
//!   - deterministic virtual-clock replay (`src/sim/admission_probe_sim.zig`)
//!
//! Strictly ZERO I/O, ZERO OS clocks, ZERO locks, and ZERO heap allocations.

const std = @import("std");

/// Optional ingress provenance restriction enforced inside Net BEFORE invoking
/// `AdmissionFn`, at atomic publication, and at sync/async event claim.
pub const AllowedOrigin = enum {
    /// Permit any valid ingress permitted by Endpoint policy and trust rules.
    any,
    /// Permit ONLY ordinary Direct UDP ingress (never Direct pairing windows, never Relay).
    direct_only,
    /// Permit ONLY an active local Direct pairing or targeted-repair window bound to this ALPN.
    direct_window_only,
    /// Permit ONLY ordinary Relay ingress (never Direct UDP, never F2 Relay invites).
    relay_only,
    /// Permit ONLY an active F2 single-use Relay invitation bound to this ALPN.
    relay_invite_only,
};

/// Coarse provenance kind corresponding to `ConnectionOrigin` variants.
pub const OriginKind = enum {
    direct,
    direct_window,
    relay,
    relay_invite,
};

pub fn originMatches(allowed: AllowedOrigin, actual: OriginKind) bool {
    return switch (allowed) {
        .any => true,
        .direct_only => actual == .direct,
        .direct_window_only => actual == .direct_window,
        .relay_only => actual == .relay,
        .relay_invite_only => actual == .relay_invite,
    };
}

/// Point-in-time snapshot of a protocol ALPN registration entry.
pub const ProtocolSnapshot = struct {
    exists: bool = false,
    removed: bool = false,
    generation: u64 = 0,
    allow_direct_ice: bool = false,
    has_handler: bool = false,
    allowed_origin: AllowedOrigin = .any,

    pub fn isActive(self: ProtocolSnapshot) bool {
        return self.exists and !self.removed;
    }
};

pub const BindAcceptReject = enum {
    endpoint_closed,
    protocol_not_registered,
};

pub const BindAcceptOutcome = union(enum) {
    bound: u64,
    reject: BindAcceptReject,
};

/// Decide whether an accept caller (`acceptConnectionWithOptions` or `submitAcceptConnection`)
/// may bind to the current ALPN registration generation at submission/entry time.
pub fn decideBindAccept(closing: bool, proto: ProtocolSnapshot) BindAcceptOutcome {
    if (closing) return .{ .reject = .endpoint_closed };
    if (!proto.isActive()) return .{ .reject = .protocol_not_registered };
    return .{ .bound = proto.generation };
}

pub const WaitAcceptInput = struct {
    closing: bool = false,
    canceled: bool = false,
    proto: ProtocolSnapshot = .{},
    expected_gen: u64 = 0,
    queue_len: usize = 0,
    now_ns: i96 = 0,
    deadline_ns: ?i96 = null,
};

pub const WaitAcceptOutcome = enum {
    pop_candidate,
    wait,
    endpoint_closed,
    canceled,
    protocol_not_registered,
    deadline_exceeded,
};

/// Pure wait-loop decision for both synchronous and async ALPN accept waiters.
/// Priority order: shutdown -> cancellation -> ALPN generation fence -> queued candidate -> deadline -> wait.
pub fn decideWaitAccept(in: WaitAcceptInput) WaitAcceptOutcome {
    if (in.closing) return .endpoint_closed;
    if (in.canceled) return .canceled;
    if (!in.proto.isActive() or in.proto.generation != in.expected_gen) return .protocol_not_registered;
    if (in.queue_len > 0) return .pop_candidate;
    if (in.deadline_ns) |dl| {
        if (in.now_ns >= dl) return .deadline_exceeded;
    }
    return .wait;
}

pub const DeliverQueuedInput = struct {
    conn_revoked: bool = false,
    peer_op_revoked: bool = false,
    conn_lost: bool = false,
    conn_closed: bool = false,
    origin_allowed: bool = true,
};

pub const DeliverQueuedOutcome = enum {
    deliver,
    discard_revoked,
    discard_lost,
};

/// Pure delivery fence applied right after popping a candidate from `accept_queue`
/// before handing ownership to a synchronous or asynchronous caller.
/// Revocation takes priority over generic loss/close so revoked peers are never misclassified.
pub fn decideDeliverQueued(in: DeliverQueuedInput) DeliverQueuedOutcome {
    if (in.conn_revoked or in.peer_op_revoked) return .discard_revoked;
    if (!in.origin_allowed or in.conn_lost or in.conn_closed) return .discard_lost;
    return .deliver;
}

pub const InboundPreReject = enum {
    endpoint_closed,
    peer_revoked,
    protocol_not_registered,
    origin_not_allowed,
};

pub const InboundPreCheckOutcome = union(enum) {
    proceed: u64,
    reject: InboundPreReject,
};

/// Phase 1 inbound admission check before invoking the application's `AdmissionFn` outside locks.
/// Enforces `ProtocolSnapshot.allowed_origin` BEFORE the application callback can run and
/// captures the exact ALPN registration generation that MUST still match at final atomic publish.
pub fn decideInboundPreCheck(closing: bool, peer_op_revoked: bool, proto: ProtocolSnapshot, origin_kind: OriginKind) InboundPreCheckOutcome {
    if (closing) return .{ .reject = .endpoint_closed };
    if (peer_op_revoked) return .{ .reject = .peer_revoked };
    if (!proto.isActive()) return .{ .reject = .protocol_not_registered };
    if (!originMatches(proto.allowed_origin, origin_kind)) return .{ .reject = .origin_not_allowed };
    return .{ .proceed = proto.generation };
}

pub const InboundCallbackInput = struct {
    admitted: bool,
    started_ns: i96,
    finished_ns: i96,
    timeout_ms: u32,
    closing: bool,
    peer_op_revoked: bool,
};

pub const InboundCallbackOutcome = enum {
    proceed,
    denied,
    timed_out,
    endpoint_closed,
    peer_revoked,
};

/// Phase 2 inbound admission check immediately after the application's `AdmissionFn` returns.
/// Fails closed on denial, timeout (including non-monotonic negative duration), shutdown, or revocation.
pub fn decideInboundAfterCallback(in: InboundCallbackInput) InboundCallbackOutcome {
    if (!in.admitted) return .denied;
    if (in.finished_ns < in.started_ns) return .timed_out;
    const elapsed_ns: i96 = in.finished_ns - in.started_ns;
    const timeout_ns: i96 = @as(i96, in.timeout_ms) * std.time.ns_per_ms;
    if (elapsed_ns > timeout_ns) return .timed_out;
    if (in.closing) return .endpoint_closed;
    if (in.peer_op_revoked) return .peer_revoked;
    return .proceed;
}

pub const InboundRouteInput = struct {
    is_ephemeral: bool = false,
    /// Ephemeral route checks (meaningful when `is_ephemeral == true`).
    eph_peer_matches: bool = true,
    eph_revoked: bool = false,
    eph_failed: bool = false,
    eph_detached: bool = false,
    eph_relay_failed: bool = false,
    eph_wss_gen: u64 = 0,
    active_relay_gen: u64 = 0,

    /// Listener port route checks (apply to both ephemeral outer-port check and static routes).
    has_port_routes: bool = false,
    strict_routes: bool = false,
    port_route_found: bool = false,
    /// For ephemeral: `!route.revoked and !route.opening and !route.failed`.
    /// For static: `route.admitsHandshake(peer_id, started_at_ns)`.
    port_route_healthy: bool = true,

    /// Direct-ICE carrier policy checks.
    is_ice_route: bool = false,
    captured_allow_direct_ice: bool = false,
    /// True if another live connection on the same ICE route already uses a different ALPN.
    has_other_alpn_on_ice_route: bool = false,
};

pub const InboundRouteOutcome = enum {
    allow,
    reject_route_unhealthy,
    reject_direct_ice_disallowed,
    reject_ice_alpn_conflict,
};

/// Phase 3 inbound route, WSS-generation, and direct-ICE isolation check under `l.mutex`.
pub fn decideInboundRoute(in: InboundRouteInput) InboundRouteOutcome {
    if (in.is_ephemeral) {
        const outer_ok = in.eph_peer_matches and !in.eph_revoked and !in.eph_failed and
            !in.eph_detached and !in.eph_relay_failed and
            in.active_relay_gen != 0 and in.eph_wss_gen == in.active_relay_gen;
        const port_ok = if (in.has_port_routes)
            (if (in.port_route_found) in.port_route_healthy else !in.strict_routes)
        else
            true;
        if (!outer_ok or !port_ok) return .reject_route_unhealthy;
    } else {
        if (in.has_port_routes) {
            const allowed_on_port = if (in.port_route_found)
                in.port_route_healthy
            else
                !in.strict_routes;
            if (!allowed_on_port) return .reject_route_unhealthy;
        }
    }

    if (in.is_ice_route) {
        if (!in.captured_allow_direct_ice) return .reject_direct_ice_disallowed;
        if (in.has_other_alpn_on_ice_route) return .reject_ice_alpn_conflict;
    }
    return .allow;
}

pub const InboundPublishInput = struct {
    closing: bool = false,
    conn_lost: bool = false,
    peer_op_revoked: bool = false,
    proto: ProtocolSnapshot = .{},
    expected_gen: u64 = 0,
    is_ice_route: bool = false,
    origin_kind: OriginKind = .direct,
};

pub const InboundPublishOutcome = enum {
    publish_handler,
    enqueue_accept,
    reject_revoked,
    reject_stale_generation,
    reject_origin_not_allowed,
    reject_direct_ice_disallowed,
    reject_closed,
};

/// Phase 4 atomic publish fence executed under `l.mutex -> ep.mutex` right before
/// inserting into `l.connections`, `ep.all_connections`, and handler/accept_queue.
/// Re-verifies shutdown, loss, revocation sequence, exact ALPN registration generation,
/// provenance origin constraint, and latest `allow_direct_ice` policy atomically.
pub fn decideInboundPublish(in: InboundPublishInput) InboundPublishOutcome {
    if (in.peer_op_revoked) return .reject_revoked;
    if (in.closing or in.conn_lost) return .reject_closed;
    if (!in.proto.isActive() or in.proto.generation != in.expected_gen) return .reject_stale_generation;
    if (!originMatches(in.proto.allowed_origin, in.origin_kind)) return .reject_origin_not_allowed;
    if (in.is_ice_route and !in.proto.allow_direct_ice) return .reject_direct_ice_disallowed;
    return if (in.proto.has_handler) .publish_handler else .enqueue_accept;
}

// ---------------------------------------------------------------------------
// Deterministic unit tests (zero I/O, zero clocks, zero locks)
// ---------------------------------------------------------------------------

test "decideBindAccept and decideWaitAccept enforce ALPN generation, cancel, and deadline priority" {
    const active = ProtocolSnapshot{ .exists = true, .removed = false, .generation = 7 };
    const removed = ProtocolSnapshot{ .exists = true, .removed = true, .generation = 8 };
    const replaced = ProtocolSnapshot{ .exists = true, .removed = false, .generation = 8 };

    try std.testing.expectEqual(BindAcceptOutcome{ .bound = 7 }, decideBindAccept(false, active));
    try std.testing.expectEqual(BindAcceptOutcome{ .reject = .endpoint_closed }, decideBindAccept(true, active));
    try std.testing.expectEqual(BindAcceptOutcome{ .reject = .protocol_not_registered }, decideBindAccept(false, removed));
    try std.testing.expectEqual(BindAcceptOutcome{ .reject = .protocol_not_registered }, decideBindAccept(false, .{}));

    // Closing wins over cancel, generation mismatch, and queued item.
    try std.testing.expectEqual(WaitAcceptOutcome.endpoint_closed, decideWaitAccept(.{
        .closing = true,
        .canceled = true,
        .proto = replaced,
        .expected_gen = 7,
        .queue_len = 2,
    }));

    // Cancel wins over generation mismatch and queued item.
    try std.testing.expectEqual(WaitAcceptOutcome.canceled, decideWaitAccept(.{
        .canceled = true,
        .proto = replaced,
        .expected_gen = 7,
        .queue_len = 1,
    }));

    // Unregister + immediate re-register (generation 7 -> 8) fences old waiter even when new gen has queued items.
    try std.testing.expectEqual(WaitAcceptOutcome.protocol_not_registered, decideWaitAccept(.{
        .proto = replaced,
        .expected_gen = 7,
        .queue_len = 1,
    }));

    // Equal-timestamp boundary: queued item at now == deadline is popped, empty queue at now == deadline expires.
    try std.testing.expectEqual(WaitAcceptOutcome.pop_candidate, decideWaitAccept(.{
        .proto = active,
        .expected_gen = 7,
        .queue_len = 1,
        .now_ns = 1000,
        .deadline_ns = 1000,
    }));
    try std.testing.expectEqual(WaitAcceptOutcome.deadline_exceeded, decideWaitAccept(.{
        .proto = active,
        .expected_gen = 7,
        .queue_len = 0,
        .now_ns = 1000,
        .deadline_ns = 1000,
    }));
    try std.testing.expectEqual(WaitAcceptOutcome.wait, decideWaitAccept(.{
        .proto = active,
        .expected_gen = 7,
        .queue_len = 0,
        .now_ns = 999,
        .deadline_ns = 1000,
    }));
}

test "decideDeliverQueued prioritizes revocation over generic loss/close" {
    try std.testing.expectEqual(DeliverQueuedOutcome.deliver, decideDeliverQueued(.{}));
    try std.testing.expectEqual(DeliverQueuedOutcome.discard_revoked, decideDeliverQueued(.{
        .conn_revoked = true,
        .conn_lost = true,
    }));
    try std.testing.expectEqual(DeliverQueuedOutcome.discard_revoked, decideDeliverQueued(.{
        .peer_op_revoked = true,
        .conn_closed = true,
    }));
    try std.testing.expectEqual(DeliverQueuedOutcome.discard_lost, decideDeliverQueued(.{
        .conn_lost = true,
    }));
    try std.testing.expectEqual(DeliverQueuedOutcome.discard_lost, decideDeliverQueued(.{
        .conn_closed = true,
    }));
}

test "inbound admission phases fail closed on timeout, WSS generation mismatch, ICE downgrade, origin mismatch, and re-register" {
    const p1 = ProtocolSnapshot{ .exists = true, .removed = false, .generation = 3, .allow_direct_ice = true, .has_handler = false };
    try std.testing.expectEqual(InboundPreCheckOutcome{ .proceed = 3 }, decideInboundPreCheck(false, false, p1, .direct));
    try std.testing.expectEqual(InboundPreCheckOutcome{ .reject = .peer_revoked }, decideInboundPreCheck(false, true, p1, .direct));

    // Origin enforcement BEFORE application callback: pairing ALPN restricted to `.relay_invite_only`
    // rejects `.direct`, `.direct_window`, and ordinary `.relay` before AdmissionFn runs.
    const p_inv = ProtocolSnapshot{ .exists = true, .removed = false, .generation = 5, .allowed_origin = .relay_invite_only };
    try std.testing.expectEqual(InboundPreCheckOutcome{ .reject = .origin_not_allowed }, decideInboundPreCheck(false, false, p_inv, .direct));
    try std.testing.expectEqual(InboundPreCheckOutcome{ .reject = .origin_not_allowed }, decideInboundPreCheck(false, false, p_inv, .direct_window));
    try std.testing.expectEqual(InboundPreCheckOutcome{ .reject = .origin_not_allowed }, decideInboundPreCheck(false, false, p_inv, .relay));
    try std.testing.expectEqual(InboundPreCheckOutcome{ .proceed = 5 }, decideInboundPreCheck(false, false, p_inv, .relay_invite));

    const p_dw = ProtocolSnapshot{ .exists = true, .removed = false, .generation = 6, .allowed_origin = .direct_window_only };
    try std.testing.expectEqual(InboundPreCheckOutcome{ .reject = .origin_not_allowed }, decideInboundPreCheck(false, false, p_dw, .direct));
    try std.testing.expectEqual(InboundPreCheckOutcome{ .reject = .origin_not_allowed }, decideInboundPreCheck(false, false, p_dw, .relay));
    try std.testing.expectEqual(InboundPreCheckOutcome{ .reject = .origin_not_allowed }, decideInboundPreCheck(false, false, p_dw, .relay_invite));
    try std.testing.expectEqual(InboundPreCheckOutcome{ .proceed = 6 }, decideInboundPreCheck(false, false, p_dw, .direct_window));

    try std.testing.expectEqual(DeliverQueuedOutcome.discard_lost, decideDeliverQueued(.{ .origin_allowed = false }));
    try std.testing.expectEqual(InboundPublishOutcome.reject_origin_not_allowed, decideInboundPublish(.{
        .proto = p_inv,
        .expected_gen = 5,
        .origin_kind = .relay,
    }));

    // Callback boundary: exact timeout_ms passes; +1ns fails closed.
    const ms = std.time.ns_per_ms;
    try std.testing.expectEqual(InboundCallbackOutcome.proceed, decideInboundAfterCallback(.{
        .admitted = true,
        .started_ns = 10 * ms,
        .finished_ns = 110 * ms,
        .timeout_ms = 100,
        .closing = false,
        .peer_op_revoked = false,
    }));
    try std.testing.expectEqual(InboundCallbackOutcome.timed_out, decideInboundAfterCallback(.{
        .admitted = true,
        .started_ns = 10 * ms,
        .finished_ns = 110 * ms + 1,
        .timeout_ms = 100,
        .closing = false,
        .peer_op_revoked = false,
    }));
    try std.testing.expectEqual(InboundCallbackOutcome.denied, decideInboundAfterCallback(.{
        .admitted = false,
        .started_ns = 10 * ms,
        .finished_ns = 11 * ms,
        .timeout_ms = 100,
        .closing = false,
        .peer_op_revoked = false,
    }));

    // Ephemeral route rejects stale WSS generation and mixed-ALPN ICE conflict.
    try std.testing.expectEqual(InboundRouteOutcome.reject_route_unhealthy, decideInboundRoute(.{
        .is_ephemeral = true,
        .eph_wss_gen = 1,
        .active_relay_gen = 2,
    }));
    try std.testing.expectEqual(InboundRouteOutcome.reject_ice_alpn_conflict, decideInboundRoute(.{
        .is_ephemeral = true,
        .eph_wss_gen = 2,
        .active_relay_gen = 2,
        .is_ice_route = true,
        .captured_allow_direct_ice = true,
        .has_other_alpn_on_ice_route = true,
    }));
    try std.testing.expectEqual(InboundRouteOutcome.allow, decideInboundRoute(.{
        .is_ephemeral = true,
        .eph_wss_gen = 2,
        .active_relay_gen = 2,
        .is_ice_route = true,
        .captured_allow_direct_ice = true,
        .has_other_alpn_on_ice_route = false,
    }));

    // Final atomic publish rejects stale generation (unregister + re-register during slow callback)
    // and direct-ICE downgrade even if generation were unchanged.
    try std.testing.expectEqual(InboundPublishOutcome.reject_stale_generation, decideInboundPublish(.{
        .proto = .{ .exists = true, .removed = false, .generation = 4, .allow_direct_ice = true },
        .expected_gen = 3,
        .is_ice_route = true,
    }));
    try std.testing.expectEqual(InboundPublishOutcome.reject_direct_ice_disallowed, decideInboundPublish(.{
        .proto = .{ .exists = true, .removed = false, .generation = 3, .allow_direct_ice = false },
        .expected_gen = 3,
        .is_ice_route = true,
    }));
    try std.testing.expectEqual(InboundPublishOutcome.reject_revoked, decideInboundPublish(.{
        .peer_op_revoked = true,
        .proto = p1,
        .expected_gen = 3,
        .is_ice_route = false,
    }));
    try std.testing.expectEqual(InboundPublishOutcome.enqueue_accept, decideInboundPublish(.{
        .proto = p1,
        .expected_gen = 3,
        .is_ice_route = true,
    }));
    try std.testing.expectEqual(InboundPublishOutcome.publish_handler, decideInboundPublish(.{
        .proto = .{ .exists = true, .removed = false, .generation = 3, .allow_direct_ice = false, .has_handler = true },
        .expected_gen = 3,
        .is_ice_route = false,
    }));
}
