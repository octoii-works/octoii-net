//! Pure-Zig path-switch, direct-loss, and Relay-outage / `0x04` PeerUnavailable
//! decision truth table shared identically by:
//!   - `src/core/datapath.zig` (static route direct timeout, ICE policy loss, local send unavailability)
//!   - `src/core/ephemeral.zig` (ephemeral route direct timeout, ICE policy loss, local send unavailability)
//!   - `src/core/relay_session.zig` (`markRelayLostOnWriter` and `handlePeerUnavailableOnWriter`)
//!   - deterministic virtual-clock replay (`src/sim/admission_probe_sim.zig`)
//!
//! Strictly ZERO I/O, ZERO OS clocks, ZERO locks, and ZERO heap allocations.

const std = @import("std");

pub const PathKind = enum { direct, relay };

pub const DirectLossInput = struct {
    is_ice_route: bool = false,
    /// True if the route's Relay fallback leg is currently failed or permanently fenced
    /// (`route.failed or route.direct_relay_lost` on static routes; `r.relay_failed` on ephemeral routes).
    relay_unavailable: bool = false,
    /// True when direct failure is due to local unavailability or policy invalidation (which
    /// always detaches an active ICE carrier even if Relay is healthy), vs a probe timeout
    /// (which keeps the route's ICE policy state unless Relay is also unavailable).
    detach_ice_always: bool = false,
};

pub const DirectLossDecision = struct {
    detach_ice: bool,
    close_connections: bool,
};

/// Decide the consequence of losing the active `.direct` path (probe timeout, persistent
/// local send failure, or runtime ICE policy invalidation).
pub fn decideDirectLoss(in: DirectLossInput) DirectLossDecision {
    return .{
        .detach_ice = in.is_ice_route and (in.detach_ice_always or in.relay_unavailable),
        .close_connections = in.relay_unavailable,
    };
}

pub const EphemeralRelayLossInput = struct {
    /// True when handling an incoming `0x04(peer, route_id)` frame (which requires exact
    /// WSS generation matching and ignores already-fenced routes); false on full WSS link loss.
    is_peer_unavailable_frame: bool = false,
    closing: bool = false,
    active: PathKind = .relay,
    has_carrier: bool = false,
    revoked: bool = false,
    failed: bool = false,
    detached: bool = false,
    relay_failed: bool = false,
    event_wss_gen: u64 = 0,
    route_wss_gen: u64 = 0,
};

pub const EphemeralRelayLossAction = enum {
    /// Stale generation or already-fenced route; ignore without mutating live direct state.
    ignore,
    /// Validated `.direct` ICE route survives Relay outage/0x04; permanently fence its Relay leg
    /// (`relay_failed = true`, `wss_gen = 0`), close pending/unpublished connections from the lost
    /// lease, and keep already-published direct connections alive.
    survive_direct_fence_relay,
    /// Relay-only (or closing/unhealthy) ephemeral route cannot survive; remove and tear down.
    teardown_route,
};

/// Pure decision for an ephemeral v1 route upon either WSS link failure or `0x04(peer, route_id)`.
pub fn decideEphemeralRelayLoss(in: EphemeralRelayLossInput) EphemeralRelayLossAction {
    if (in.is_peer_unavailable_frame) {
        if (in.relay_failed or in.route_wss_gen != in.event_wss_gen) return .ignore;
    }
    if (!in.closing and in.active == .direct and in.has_carrier and !in.revoked and !in.failed and !in.detached) {
        return .survive_direct_fence_relay;
    }
    return .teardown_route;
}

pub const StaticRelayLossInput = struct {
    /// True when handling `0x04(peer, 0)`; false on full WSS link loss.
    is_peer_unavailable_frame: bool = false,
    is_client_route: bool = false,
    is_dialer_role: bool = false,
    closing: bool = false,
    active: PathKind = .relay,
    has_carrier: bool = false,
    has_ice_agent: bool = false,
    event_wss_gen: u64 = 0,
    route_wss_gen: u64 = 0,
};

pub const StaticRelayLossAction = enum {
    /// Delayed `0x04` from a superseded WSS generation; ignore to avoid polluting a new lease.
    ignore_stale_gen,
    /// Validated `.direct` ICE on a v1 dialer survives Relay loss / `0x04(target, 0)`; permanently
    /// fence `direct_relay_lost = true` so subsequent direct failure terminates with `ConnectionLost`
    /// instead of falling back onto a missing/replaced listener lease.
    survive_direct_fence_relay,
    /// Route is currently using `.relay` (and endpoint is not closing); close Relay connections
    /// (and detach dialer ICE agent if present).
    close_relay_connections,
    /// Active `.direct` on a static UDP or listener route (or endpoint closing); no connection close.
    noop_survive_direct,
};

/// Pure decision for a static client or listener route upon WSS link failure or `0x04(peer, 0)`.
pub fn decideStaticRelayLoss(in: StaticRelayLossInput) StaticRelayLossAction {
    if (in.is_peer_unavailable_frame) {
        if (in.event_wss_gen != 0 and in.route_wss_gen != in.event_wss_gen) return .ignore_stale_gen;
    }
    if (in.is_client_route and in.is_dialer_role and !in.closing and in.active == .direct and in.has_carrier) {
        return .survive_direct_fence_relay;
    }
    if (!in.closing and in.active == .relay) {
        return .close_relay_connections;
    }
    return .noop_survive_direct;
}

// ---------------------------------------------------------------------------
// Deterministic unit tests (zero I/O, zero clocks, zero locks)
// ---------------------------------------------------------------------------

test "decideDirectLoss distinguishes recoverable Relay fallback vs terminal ConnectionLost" {
    // Probe timeout on ICE route with healthy Relay: fallback to Relay without closing connections.
    try std.testing.expectEqual(
        DirectLossDecision{ .detach_ice = false, .close_connections = false },
        decideDirectLoss(.{ .is_ice_route = true, .relay_unavailable = false, .detach_ice_always = false }),
    );
    // Probe timeout on ICE route after Relay was lost/fenced: detach ICE AND terminate connections!
    try std.testing.expectEqual(
        DirectLossDecision{ .detach_ice = true, .close_connections = true },
        decideDirectLoss(.{ .is_ice_route = true, .relay_unavailable = true, .detach_ice_always = false }),
    );
    // Persistent local carrier unavailability or policy invalidation on ICE route with healthy Relay:
    // detach broken ICE carrier and fall back to healthy Relay without closing connections.
    try std.testing.expectEqual(
        DirectLossDecision{ .detach_ice = true, .close_connections = false },
        decideDirectLoss(.{ .is_ice_route = true, .relay_unavailable = false, .detach_ice_always = true }),
    );
    // Non-ICE static UDP route with failed Relay: close connections, no ICE detach.
    try std.testing.expectEqual(
        DirectLossDecision{ .detach_ice = false, .close_connections = true },
        decideDirectLoss(.{ .is_ice_route = false, .relay_unavailable = true, .detach_ice_always = true }),
    );
}

test "decideEphemeralRelayLoss and decideStaticRelayLoss enforce generation fencing and direct survival" {
    // Stale 0x04 from gen 1 cannot touch a gen 2 ephemeral route!
    try std.testing.expectEqual(
        EphemeralRelayLossAction.ignore,
        decideEphemeralRelayLoss(.{
            .is_peer_unavailable_frame = true,
            .active = .relay,
            .event_wss_gen = 1,
            .route_wss_gen = 2,
        }),
    );
    // Validated direct ICE ephemeral route survives WSS drop AND 0x04 by fencing Relay leg.
    try std.testing.expectEqual(
        EphemeralRelayLossAction.survive_direct_fence_relay,
        decideEphemeralRelayLoss(.{
            .is_peer_unavailable_frame = false,
            .active = .direct,
            .has_carrier = true,
            .route_wss_gen = 2,
        }),
    );
    // Closing endpoint tears down even a direct ephemeral route.
    try std.testing.expectEqual(
        EphemeralRelayLossAction.teardown_route,
        decideEphemeralRelayLoss(.{
            .closing = true,
            .active = .direct,
            .has_carrier = true,
            .route_wss_gen = 2,
        }),
    );

    // Delayed 0x04(target, 0) from gen 1 MUST NOT pollute gen 2 dialer lease!
    try std.testing.expectEqual(
        StaticRelayLossAction.ignore_stale_gen,
        decideStaticRelayLoss(.{
            .is_peer_unavailable_frame = true,
            .is_client_route = true,
            .is_dialer_role = true,
            .active = .relay,
            .event_wss_gen = 1,
            .route_wss_gen = 2,
        }),
    );
    // Validated direct ICE on v1 dialer survives 0x04(target, 0) AND WSS drop with `direct_relay_lost`.
    try std.testing.expectEqual(
        StaticRelayLossAction.survive_direct_fence_relay,
        decideStaticRelayLoss(.{
            .is_peer_unavailable_frame = true,
            .is_client_route = true,
            .is_dialer_role = true,
            .active = .direct,
            .has_carrier = true,
            .event_wss_gen = 2,
            .route_wss_gen = 2,
        }),
    );
    // Active Relay dialer route closes connections on 0x04 or WSS drop.
    try std.testing.expectEqual(
        StaticRelayLossAction.close_relay_connections,
        decideStaticRelayLoss(.{
            .is_peer_unavailable_frame = false,
            .is_client_route = true,
            .is_dialer_role = true,
            .active = .relay,
            .route_wss_gen = 2,
        }),
    );
    // Static UDP direct listener route survives Relay outage cleanly.
    try std.testing.expectEqual(
        StaticRelayLossAction.noop_survive_direct,
        decideStaticRelayLoss(.{
            .is_peer_unavailable_frame = false,
            .is_client_route = false,
            .is_dialer_role = false,
            .active = .direct,
        }),
    );
}
