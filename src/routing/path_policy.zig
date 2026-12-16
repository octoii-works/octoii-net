//! Pure-Zig local Endpoint path and egress policy (RFC-0008 §6 / 0.4.0 E2).
//!
//! ## Boundary
//! - **Zero I/O, zero OS clocks, zero locks, zero heap allocations.**
//! - Local `PathPolicy` is strictly separate from peer contact authorization and service
//!   admission: an incoming `PeerAddress` ticket, peer enrollment, or candidate update
//!   can NEVER widen local path permissions.
//! - Shared identically by:
//!   1. `Endpoint.init` / `initWithRuntime` validation
//!   2. `routing/dial_machine.zig` (sync `connect*`, async `submitConnect*`, and S3/E1 replay)
//!   3. `core/peers.zig` (privacy-conservative `Endpoint.address()` export)
//!   4. `core/relay_session.zig` (`attachRelay`, `attachRelayPeers`, `selectPath`, `updateDirectAddress`)
//!   5. `core/connection.zig` (`negotiateIce`)
//!   6. `sim/dial_sim.zig` & `sim/admission_probe_sim.zig` deterministic replay

const std = @import("std");

pub const max_interface_name_len: usize = 63;

/// Minimal composable local path & egress constraints for an Endpoint.
///
/// Default `PathPolicy{}` preserves ordinary direct UDP + optional Relay behavior
/// (including reaching VPN-routed IPs as ordinary IPs).
pub const PathPolicy = struct {
    /// Permit direct UDP traffic (listening, direct dialing, direct probes, ICE, and STUN).
    /// Setting `allow_direct = false` enforces strict Relay-only operation with zero direct
    /// UDP sockets, zero direct probes, zero STUN, zero ICE, and identity-only address export.
    allow_direct: bool = true,

    /// Permit Relay (`wss://`) attachment and relayed traffic.
    allow_relay: bool = true,

    /// Optional strict OS network interface name (e.g. `"en0"`, `"utun3"`, `"eth0"`).
    /// When non-null, every socket owned by this Endpoint (direct UDP and Relay TCP,
    /// including reconnects) must be pinned at the OS socket layer to this exact interface;
    /// platforms that cannot enforce strict OS interface pinning fail explicitly with
    /// `error.UnsupportedPathPolicy`, and features whose sockets cannot be pinned (such as
    /// unmodified opt-in `libjuice` ICE) are rejected with `error.PathPolicyDenied`.
    required_interface: ?[]const u8 = null,
};

/// Value-owned copy of `PathPolicy` stored inside `EndpointState` so caller `Config`
/// slices may be freed immediately after `Endpoint.init`.
pub const OwnedPathPolicy = struct {
    allow_direct: bool = true,
    allow_relay: bool = true,
    iface_buf: [max_interface_name_len]u8 = @splat(0),
    iface_len: u8 = 0,

    pub fn requiredInterface(self: *const OwnedPathPolicy) ?[]const u8 {
        if (self.iface_len == 0) return null;
        return self.iface_buf[0..self.iface_len];
    }

    pub fn isRelayOnly(self: OwnedPathPolicy) bool {
        return !self.allow_direct and self.allow_relay;
    }

    pub fn isDirectOnly(self: OwnedPathPolicy) bool {
        return self.allow_direct and !self.allow_relay;
    }

    pub fn hasInterfacePin(self: OwnedPathPolicy) bool {
        return self.iface_len > 0;
    }

    pub fn allowUdpSocket(self: OwnedPathPolicy) bool {
        return self.allow_direct;
    }
};

pub const DirectControlAction = enum {
    select_direct,
    update_direct_address,
    negotiate_ice,
    prepare_outbound,
};

/// Validate `PathPolicy` at `Endpoint.init` / `initWithRuntime` and clone any
/// `required_interface` name into fixed value storage.
///
/// Fails closed on:
/// - both `allow_direct` and `allow_relay` disabled (`error.InvalidPathPolicy`)
/// - `listen_address != null` when `allow_direct == false` (`error.InvalidPathPolicy`)
/// - empty, overlong (`> 63`), or NUL-containing `required_interface` (`error.InvalidPathPolicy`)
/// - `required_interface != null` when `supports_interface_pinning == false` (`error.UnsupportedPathPolicy`)
pub fn validateInit(
    cfg: PathPolicy,
    has_listen_address: bool,
    supports_interface_pinning: bool,
) error{ InvalidPathPolicy, UnsupportedPathPolicy }!OwnedPathPolicy {
    if (!cfg.allow_direct and !cfg.allow_relay) return error.InvalidPathPolicy;
    if (!cfg.allow_direct and has_listen_address) return error.InvalidPathPolicy;

    var owned = OwnedPathPolicy{
        .allow_direct = cfg.allow_direct,
        .allow_relay = cfg.allow_relay,
    };

    if (cfg.required_interface) |iface| {
        if (iface.len == 0 or iface.len > max_interface_name_len) return error.InvalidPathPolicy;
        if (std.mem.indexOfScalar(u8, iface, 0) != null) return error.InvalidPathPolicy;
        if (!supports_interface_pinning) return error.UnsupportedPathPolicy;
        @memcpy(owned.iface_buf[0..iface.len], iface);
        owned.iface_len = @intCast(iface.len);
    }

    return owned;
}

/// Validate a Relay attachment (`attachRelay` or `attachRelayPeers` peer entry) against local `PathPolicy`.
pub fn checkRelayAttach(
    policy: OwnedPathPolicy,
    has_direct_initial: bool,
    has_automatic: bool,
    has_ice: bool,
) error{PathPolicyDenied}!void {
    if (!policy.allow_relay) return error.PathPolicyDenied;
    if (!policy.allow_direct and (has_direct_initial or has_automatic or has_ice)) {
        return error.PathPolicyDenied;
    }
    // Unmodified libjuice owns its own sockets and cannot guarantee strict OS interface pinning.
    if (policy.hasInterfacePin() and has_ice) {
        return error.PathPolicyDenied;
    }
}

/// Validate direct-path control actions (`selectPath(.direct)`, `selectPeerPath(_, .direct)`,
/// `updateDirectAddress`, `negotiateIce`, `prepareOutbound`) against local `PathPolicy`.
pub fn checkDirectControlAction(
    policy: OwnedPathPolicy,
    action: DirectControlAction,
) error{PathPolicyDenied}!void {
    if (!policy.allow_direct) return error.PathPolicyDenied;
    if (action == .negotiate_ice and policy.hasInterfacePin()) return error.PathPolicyDenied;
}

/// Decide whether `Endpoint.address()` may export a direct UDP listening address.
pub fn allowDirectAddressExport(policy: OwnedPathPolicy, strict_relay_listener: bool) bool {
    return policy.allow_direct and !strict_relay_listener;
}

// ---------------------------------------------------------------------------
// Deterministic unit tests (zero I/O, zero clocks, zero locks)
// ---------------------------------------------------------------------------

test "validateInit enforces composable policy invariants and fails closed on invalid or unsupported policies" {
    // Default policy allows both direct and relay.
    const def = try validateInit(.{}, true, false);
    try std.testing.expect(def.allow_direct and def.allow_relay and !def.hasInterfacePin());
    try std.testing.expect(allowDirectAddressExport(def, false));
    try std.testing.expect(!allowDirectAddressExport(def, true));

    // Relay-only without direct listen_address succeeds and forbids direct export & UDP sockets.
    const ro = try validateInit(.{ .allow_direct = false }, false, false);
    try std.testing.expect(ro.isRelayOnly());
    try std.testing.expect(!ro.allowUdpSocket());
    try std.testing.expect(!allowDirectAddressExport(ro, false));

    // Relay-only with direct listen_address fails closed!
    try std.testing.expectError(error.InvalidPathPolicy, validateInit(.{ .allow_direct = false }, true, false));

    // Disabling both direct and relay fails closed!
    try std.testing.expectError(error.InvalidPathPolicy, validateInit(.{ .allow_direct = false, .allow_relay = false }, false, false));

    // Interface name validation & unsupported platform fail-closed.
    try std.testing.expectError(error.InvalidPathPolicy, validateInit(.{ .required_interface = "" }, false, true));
    try std.testing.expectError(error.InvalidPathPolicy, validateInit(.{ .required_interface = "en0\x00bad" }, false, true));
    try std.testing.expectError(error.UnsupportedPathPolicy, validateInit(.{ .required_interface = "en0" }, false, false));

    const pinned = try validateInit(.{ .allow_direct = false, .required_interface = "utun3" }, false, true);
    try std.testing.expect(pinned.isRelayOnly());
    try std.testing.expectEqualStrings("utun3", pinned.requiredInterface().?);
}

test "checkRelayAttach and checkDirectControlAction enforce Relay-only, Direct-only, and interface-pin ICE rejection" {
    const ro = try validateInit(.{ .allow_direct = false }, false, false);
    try checkRelayAttach(ro, false, false, false);
    try std.testing.expectError(error.PathPolicyDenied, checkRelayAttach(ro, true, false, false));
    try std.testing.expectError(error.PathPolicyDenied, checkRelayAttach(ro, false, true, false));
    try std.testing.expectError(error.PathPolicyDenied, checkRelayAttach(ro, false, false, true));
    try std.testing.expectError(error.PathPolicyDenied, checkDirectControlAction(ro, .select_direct));
    try std.testing.expectError(error.PathPolicyDenied, checkDirectControlAction(ro, .update_direct_address));
    try std.testing.expectError(error.PathPolicyDenied, checkDirectControlAction(ro, .negotiate_ice));
    try std.testing.expectError(error.PathPolicyDenied, checkDirectControlAction(ro, .prepare_outbound));

    const direct_only = try validateInit(.{ .allow_relay = false }, true, false);
    try std.testing.expectError(error.PathPolicyDenied, checkRelayAttach(direct_only, false, false, false));
    try checkDirectControlAction(direct_only, .prepare_outbound);

    const pinned = try validateInit(.{ .required_interface = "en0" }, true, true);
    try checkRelayAttach(pinned, false, false, false);
    try std.testing.expectError(error.PathPolicyDenied, checkRelayAttach(pinned, false, false, true));
    try std.testing.expectError(error.PathPolicyDenied, checkDirectControlAction(pinned, .negotiate_ice));
    try checkDirectControlAction(pinned, .select_direct);
}
