//! Bounded, self-contained peer contact address (`PeerAddress`) and canonical
//! portable ASCII ticket codec (`octoii1_...`).
//!
//! Security & portability invariants:
//! - Contains ONLY public contact material: the 32-byte Ed25519 `PeerId`, up to
//!   8 validated numeric direct IP endpoints, one optional validated numeric
//!   Relay service hint, and optional UTC expiration timestamps (seconds since
//!   1970-01-01T00:00:00Z).
//! - Never serializes private keys, origin assertions, local clock ticks,
//!   interface indices, synthetic routing addresses, route IDs, epochs, ICE
//!   credentials, TLS state, invitations, approval, or execution rights.
//! - Decoded candidates are untrusted hints; callers must verify `peer.peer_id`
//!   against an application-established trust anchor (or run an isolated pairing
//!   flow) before dialing or granting capabilities.
//! - Explicit loopback addresses (`127.0.0.0/8`, `::1`) are permitted for
//!   controlled local testing and always refer to the *recipient's* host.
const std = @import("std");
const identity = @import("identity.zig");

pub const PeerId = identity.PeerId;
pub const IpAddress = std.Io.net.IpAddress;

pub const AddressError = PeerAddress.AddressError;
pub const AddError = PeerAddress.AddError;
pub const ValidateError = PeerAddress.ValidateError;
pub const EncodeError = PeerAddress.EncodeError;
pub const DecodeError = PeerAddress.DecodeError;

const b64url = std.base64.url_safe_no_pad;

const flag_has_relay_hint: u8 = 0x01;
const tag_family_mask: u8 = 0x0f;
const tag_family_ip4: u8 = 0x04;
const tag_family_ip6: u8 = 0x06;
const tag_has_expiry: u8 = 0x80;
const tag_reserved_mask: u8 = 0x70;

const header_len: usize = 1 + 1 + 32 + 1; // version(1) + flags(1) + peer_id(32) + direct_count(1) = 35
const max_record_len: usize = 1 + 16 + 2 + 8; // tag(1) + ip6(16) + port(2) + expiry(8) = 27

/// Canonical numeric IP equality (family + IP bytes + port; ignores flow/interface metadata).
pub fn eqlNumericAddress(a: IpAddress, b: IpAddress) bool {
    return switch (a) {
        .ip4 => |a4| switch (b) {
            .ip4 => |b4| a4.port == b4.port and std.mem.eql(u8, &a4.bytes, &b4.bytes),
            .ip6 => false,
        },
        .ip6 => |a6| switch (b) {
            .ip6 => |b6| a6.port == b6.port and std.mem.eql(u8, &a6.bytes, &b6.bytes),
            .ip4 => false,
        },
    };
}

/// Validates a numeric IP endpoint for inclusion in a portable `PeerAddress`.
///
/// Rejects:
/// - port `0`
/// - IPv4 unspecified / "this network" (`0.0.0.0/8`), multicast (`224.0.0.0/4`),
///   and limited broadcast (`255.255.255.255`)
/// - IPv6 unspecified (`::`), multicast (`ff00::/8`), nonportable scoped
///   addresses (`interface != .none` or link-local `fe80::/10`), and ambiguous
///   IPv4-mapped (`::ffff:0:0/96`), IPv4-translated (`::ffff:0:0:0/96`), or
///   deprecated IPv4-compatible (`::/96` other than `::1`) addresses
///
/// Permits explicit loopback (`127.0.0.0/8`, `::1`), which always refers to the
/// recipient's own host.
pub fn validateAddress(addr: IpAddress) AddressError!void {
    switch (addr) {
        .ip4 => |v4| {
            if (v4.port == 0) return error.InvalidAddress;
            const b = v4.bytes;
            // 0.0.0.0/8 (unspecified / source-only)
            if (b[0] == 0) return error.InvalidAddress;
            // 224.0.0.0/4 (multicast)
            if ((b[0] & 0xf0) == 0xe0) return error.InvalidAddress;
            // 255.255.255.255 (limited broadcast)
            if (b[0] == 255 and b[1] == 255 and b[2] == 255 and b[3] == 255) return error.InvalidAddress;
        },
        .ip6 => |v6| {
            if (v6.port == 0) return error.InvalidAddress;
            // Reject nonportable interface-scoped IPv6 addresses.
            if (v6.interface.index != 0) return error.InvalidAddress;
            const b = v6.bytes;
            // Reject unspecified (::)
            const all_zero = std.mem.allEqual(u8, &b, 0);
            if (all_zero) return error.InvalidAddress;
            // Reject multicast (ff00::/8)
            if (b[0] == 0xff) return error.InvalidAddress;
            // Reject link-local (fe80::/10) — inherently interface-scoped and nonportable.
            if (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) return error.InvalidAddress;
            // Reject ambiguous IPv4-mapped (::ffff:0:0/96)
            if (std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff) {
                return error.InvalidAddress;
            }
            // Reject IPv4-translated (::ffff:0:0:0/96)
            if (std.mem.allEqual(u8, b[0..8], 0) and b[8] == 0xff and b[9] == 0xff and b[10] == 0 and b[11] == 0) {
                return error.InvalidAddress;
            }
            // Reject deprecated IPv4-compatible (::/96) except loopback (::1)
            if (std.mem.allEqual(u8, b[0..12], 0)) {
                const is_loopback = b[12] == 0 and b[13] == 0 and b[14] == 0 and b[15] == 1;
                if (!is_loopback) return error.InvalidAddress;
            }
        },
    }
}

/// Normalizes a validated IPv6 address by clearing non-portable flow/interface metadata.
fn normalizeAddress(addr: IpAddress) IpAddress {
    return switch (addr) {
        .ip4 => |v4| .{ .ip4 = v4 },
        .ip6 => |v6| .{ .ip6 = .{
            .bytes = v6.bytes,
            .port = v6.port,
            .flow = 0,
            .interface = .none,
        } },
    };
}

/// Converts an optional UTC Unix expiration timestamp (seconds since 1970-01-01T00:00:00Z)
/// into a bounded local monotonic deadline (`std.Io.Clock.awake` nanoseconds) without overflow.
/// Returns `error.Expired` if `now_utc_ns >= expires_at_unix_s * 1e9`.
pub fn remainingMonotonicDeadline(
    expires_at_unix_s: ?u64,
    now_utc_ns: i96,
    now_mono_ns: i96,
) error{Expired}!?i96 {
    const exp_s = expires_at_unix_s orelse return null;
    const exp_ns: i128 = @as(i128, exp_s) * std.time.ns_per_s;
    const rem_ns: i128 = exp_ns - @as(i128, now_utc_ns);
    if (rem_ns <= 0) return error.Expired;
    // Clamp to maxInt(i64) ns (~292 years) and saturate against i96 max so
    // extreme monotonic or UTC clock values can never overflow or trap.
    const max_span_ns: i128 = std.math.maxInt(i64);
    const clamped: i96 = @intCast(@min(rem_ns, max_span_ns));
    return now_mono_ns +| clamped;
}

/// One numeric direct UDP contact hint inside a `PeerAddress`.
pub const DirectEndpoint = struct {
    address: IpAddress,
    /// Optional UTC expiration timestamp (seconds since 1970-01-01T00:00:00Z).
    /// `null` means no expiration.
    expires_at_unix_s: ?u64 = null,

    pub fn isExpired(self: DirectEndpoint, now_utc_s: i64) bool {
        const exp = self.expires_at_unix_s orelse return false;
        return @as(i128, now_utc_s) >= @as(i128, exp);
    }

    pub fn isExpiredAtNs(self: DirectEndpoint, now_utc_ns: i96) bool {
        const exp = self.expires_at_unix_s orelse return false;
        return @as(i128, now_utc_ns) >= @as(i128, exp) * std.time.ns_per_s;
    }

    pub fn eqlAddress(a: DirectEndpoint, b: DirectEndpoint) bool {
        return eqlNumericAddress(a.address, b.address);
    }
};

/// Exact numeric service tuple selecting an already-configured local Relay service.
/// Never triggers DNS/URL resolution, automatic attachment, CA changes, or peer UDP dialing.
pub const RelayHint = struct {
    address: IpAddress,
    /// Optional UTC expiration timestamp (seconds since 1970-01-01T00:00:00Z).
    /// `null` means no expiration.
    expires_at_unix_s: ?u64 = null,

    pub fn isExpired(self: RelayHint, now_utc_s: i64) bool {
        const exp = self.expires_at_unix_s orelse return false;
        return @as(i128, now_utc_s) >= @as(i128, exp);
    }

    pub fn isExpiredAtNs(self: RelayHint, now_utc_ns: i96) bool {
        const exp = self.expires_at_unix_s orelse return false;
        return @as(i128, now_utc_ns) >= @as(i128, exp) * std.time.ns_per_s;
    }

    pub fn eqlAddress(a: RelayHint, b: RelayHint) bool {
        return eqlNumericAddress(a.address, b.address);
    }
};

/// Bounded, self-contained peer contact descriptor suitable for portable ASCII
/// ticket encoding (`octoii1_...`) and direct/relay dialing via `Endpoint.connectAddress`.
pub const PeerAddress = struct {
    pub const AddressError = error{
        InvalidAddress,
    };

    pub const AddError = PeerAddress.AddressError || error{
        TooManyCandidates,
        DuplicateCandidate,
    };

    pub const ValidateError = PeerAddress.AddError;

    pub const EncodeError = PeerAddress.ValidateError || error{
        BufferTooSmall,
    };

    pub const DecodeError = error{
        InvalidPrefix,
        UnsupportedVersion,
        MalformedTicket,
        InvalidAddress,
        TooManyCandidates,
        DuplicateCandidate,
    };

    pub const max_direct_candidates: usize = 8;
    pub const format_version: u8 = 1;
    pub const ticket_prefix: []const u8 = "octoii1_";
    pub const max_payload_len: usize = header_len + (max_direct_candidates + 1) * max_record_len; // 278 bytes
    pub const max_encoded_len: usize = ticket_prefix.len + b64url.Encoder.calcSize(max_payload_len); // 379 bytes

    peer_id: PeerId,
    direct_buf: [max_direct_candidates]DirectEndpoint = undefined,
    direct_len: u8 = 0,
    relay_hint: ?RelayHint = null,

    /// Construct an identity-only `PeerAddress` carrying no direct endpoints or relay hint.
    pub fn fromPeerId(peer_id: PeerId) PeerAddress {
        return .{ .peer_id = peer_id };
    }

    /// Inspect direct endpoints in preserved caller/ticket order.
    pub fn directEndpoints(self: *const PeerAddress) []const DirectEndpoint {
        const n = @min(@as(usize, self.direct_len), max_direct_candidates);
        return self.direct_buf[0..n];
    }

    /// Inspect optional numeric Relay service selector hint.
    pub fn relayHint(self: *const PeerAddress) ?RelayHint {
        return self.relay_hint;
    }

    /// Returns `true` when neither direct endpoints nor a relay hint is present.
    pub fn isIdentityOnly(self: *const PeerAddress) bool {
        return self.direct_len == 0 and self.relay_hint == null;
    }

    /// Programmatically append a validated numeric direct IP endpoint.
    /// Rejects invalid addresses, duplicates, or exceeding `max_direct_candidates` (8).
    pub fn addDirect(self: *PeerAddress, address: IpAddress, expires_at_unix_s: ?u64) PeerAddress.AddError!void {
        try validateAddress(address);
        if (self.direct_len >= max_direct_candidates) return error.TooManyCandidates;
        const norm = normalizeAddress(address);
        for (self.direct_buf[0..self.direct_len]) |existing| {
            if (eqlNumericAddress(existing.address, norm)) return error.DuplicateCandidate;
        }
        self.direct_buf[self.direct_len] = .{
            .address = norm,
            .expires_at_unix_s = expires_at_unix_s,
        };
        self.direct_len += 1;
    }

    /// Set (or clear with `null`) the validated numeric Relay service hint.
    pub fn setRelayHint(self: *PeerAddress, hint: ?RelayHint) PeerAddress.AddressError!void {
        if (hint) |h| {
            try validateAddress(h.address);
            self.relay_hint = .{
                .address = normalizeAddress(h.address),
                .expires_at_unix_s = h.expires_at_unix_s,
            };
        } else {
            self.relay_hint = null;
        }
    }

    /// Remove all direct endpoints while preserving `peer_id` and `relay_hint`.
    pub fn clearDirect(self: *PeerAddress) void {
        self.direct_len = 0;
    }

    /// Validate all fields (candidate count, address validity, uniqueness, and relay hint).
    pub fn validate(self: *const PeerAddress) PeerAddress.ValidateError!void {
        if (self.direct_len > max_direct_candidates) return error.TooManyCandidates;
        const list = self.direct_buf[0..self.direct_len];
        for (list, 0..) |cand, i| {
            try validateAddress(cand.address);
            for (list[0..i]) |prev| {
                if (eqlNumericAddress(prev.address, cand.address)) return error.DuplicateCandidate;
            }
        }
        if (self.relay_hint) |h| {
            try validateAddress(h.address);
        }
    }

    /// Encode into a caller-supplied buffer using canonical ASCII format:
    /// `"octoii1_" || base64url_nopad(binary_v1_payload)`.
    /// Performs zero heap allocation and validates before writing.
    pub fn encode(self: *const PeerAddress, out: []u8) PeerAddress.EncodeError![]const u8 {
        try self.validate();

        var payload: [max_payload_len]u8 = undefined;
        var pos: usize = 0;

        payload[pos] = format_version;
        pos += 1;
        payload[pos] = if (self.relay_hint != null) flag_has_relay_hint else 0;
        pos += 1;
        @memcpy(payload[pos .. pos + 32], &self.peer_id.bytes);
        pos += 32;
        payload[pos] = self.direct_len;
        pos += 1;

        for (self.direct_buf[0..self.direct_len]) |cand| {
            pos += encodeEndpointRecord(payload[pos..], cand.address, cand.expires_at_unix_s);
        }
        if (self.relay_hint) |h| {
            pos += encodeEndpointRecord(payload[pos..], h.address, h.expires_at_unix_s);
        }

        const encoded_body_len = b64url.Encoder.calcSize(pos);
        const total_len = ticket_prefix.len + encoded_body_len;
        if (out.len < total_len) return error.BufferTooSmall;

        @memcpy(out[0..ticket_prefix.len], ticket_prefix);
        _ = b64url.Encoder.encode(out[ticket_prefix.len..total_len], payload[0..pos]);
        return out[0..total_len];
    }

    /// Decode a canonical ASCII ticket into an owned `PeerAddress` with zero
    /// heap allocation and no lingering references to `input`.
    pub fn decode(input: []const u8) PeerAddress.DecodeError!PeerAddress {
        if (input.len < ticket_prefix.len) {
            if (isUnknownVersionPrefix(input)) return error.UnsupportedVersion;
            return error.InvalidPrefix;
        }
        if (!std.mem.startsWith(u8, input, ticket_prefix)) {
            if (isUnknownVersionPrefix(input)) return error.UnsupportedVersion;
            return error.InvalidPrefix;
        }
        if (input.len > max_encoded_len) return error.MalformedTicket;

        const body = input[ticket_prefix.len..];
        if (body.len == 0 or (body.len % 4) == 1) return error.MalformedTicket;

        const payload_len = b64url.Decoder.calcSizeForSlice(body) catch return error.MalformedTicket;
        if (payload_len < header_len or payload_len > max_payload_len) return error.MalformedTicket;

        var payload: [max_payload_len]u8 = undefined;
        b64url.Decoder.decode(payload[0..payload_len], body) catch return error.MalformedTicket;

        // Enforce strict canonical unpadded Base64URL (rejects non-zero unused trailing bits).
        var canonical_body: [max_encoded_len - ticket_prefix.len]u8 = undefined;
        const reencoded = b64url.Encoder.encode(canonical_body[0..body.len], payload[0..payload_len]);
        if (!std.mem.eql(u8, reencoded, body)) return error.MalformedTicket;

        var pos: usize = 0;
        const version = payload[pos];
        pos += 1;
        if (version != format_version) return error.UnsupportedVersion;

        const flags = payload[pos];
        pos += 1;
        if ((flags & ~flag_has_relay_hint) != 0) return error.MalformedTicket;
        const has_relay_hint = (flags & flag_has_relay_hint) != 0;

        var out = PeerAddress.fromPeerId(.{ .bytes = payload[pos..][0..32].* });
        pos += 32;

        const direct_count = payload[pos];
        pos += 1;
        if (direct_count > max_direct_candidates) return error.TooManyCandidates;

        for (0..direct_count) |_| {
            const rec = try decodeEndpointRecord(payload[0..payload_len], &pos);
            try out.addDirect(rec.address, rec.expires_at_unix_s);
        }

        if (has_relay_hint) {
            const rec = try decodeEndpointRecord(payload[0..payload_len], &pos);
            try out.setRelayHint(.{
                .address = rec.address,
                .expires_at_unix_s = rec.expires_at_unix_s,
            });
        }

        // Reject any trailing unconsumed bytes.
        if (pos != payload_len) return error.MalformedTicket;
        return out;
    }
};

fn isUnknownVersionPrefix(input: []const u8) bool {
    const stem = "octoii";
    // Bound prefix inspection to at most `stem.len + 5` bytes (4 version digits + '_').
    const prefix = input[0..@min(input.len, stem.len + 5)];
    if (prefix.len <= stem.len + 1 or !std.mem.startsWith(u8, prefix, stem)) return false;
    const under = std.mem.indexOfScalarPos(u8, prefix, stem.len, '_') orelse return false;
    if (under == stem.len) return false;
    for (prefix[stem.len..under]) |ch| {
        if (ch < '0' or ch > '9') return false;
    }
    return !std.mem.eql(u8, prefix[stem.len..under], "1");
}

fn encodeEndpointRecord(dst: []u8, address: IpAddress, expires_at_unix_s: ?u64) usize {
    var pos: usize = 0;
    const exp_flag: u8 = if (expires_at_unix_s != null) tag_has_expiry else 0;
    switch (address) {
        .ip4 => |v4| {
            dst[pos] = tag_family_ip4 | exp_flag;
            pos += 1;
            @memcpy(dst[pos .. pos + 4], &v4.bytes);
            pos += 4;
            std.mem.writeInt(u16, dst[pos..][0..2], v4.port, .big);
            pos += 2;
        },
        .ip6 => |v6| {
            dst[pos] = tag_family_ip6 | exp_flag;
            pos += 1;
            @memcpy(dst[pos .. pos + 16], &v6.bytes);
            pos += 16;
            std.mem.writeInt(u16, dst[pos..][0..2], v6.port, .big);
            pos += 2;
        },
    }
    if (expires_at_unix_s) |exp| {
        std.mem.writeInt(u64, dst[pos..][0..8], exp, .big);
        pos += 8;
    }
    return pos;
}

const DecodedRecord = struct {
    address: IpAddress,
    expires_at_unix_s: ?u64,
};

fn decodeEndpointRecord(payload: []const u8, pos: *usize) DecodeError!DecodedRecord {
    if (pos.* >= payload.len) return error.MalformedTicket;
    const tag = payload[pos.*];
    pos.* += 1;

    if ((tag & tag_reserved_mask) != 0) return error.MalformedTicket;
    const has_expiry = (tag & tag_has_expiry) != 0;
    const family = tag & tag_family_mask;

    const address: IpAddress = switch (family) {
        tag_family_ip4 => blk: {
            if (pos.* + 6 > payload.len) return error.MalformedTicket;
            const bytes = payload[pos.*..][0..4].*;
            pos.* += 4;
            const port = std.mem.readInt(u16, payload[pos.*..][0..2], .big);
            pos.* += 2;
            break :blk .{ .ip4 = .{ .bytes = bytes, .port = port } };
        },
        tag_family_ip6 => blk: {
            if (pos.* + 18 > payload.len) return error.MalformedTicket;
            const bytes = payload[pos.*..][0..16].*;
            pos.* += 16;
            const port = std.mem.readInt(u16, payload[pos.*..][0..2], .big);
            pos.* += 2;
            break :blk .{ .ip6 = .{ .bytes = bytes, .port = port, .flow = 0, .interface = .none } };
        },
        else => return error.MalformedTicket,
    };

    try validateAddress(address);

    const expires: ?u64 = if (has_expiry) blk: {
        if (pos.* + 8 > payload.len) return error.MalformedTicket;
        const exp = std.mem.readInt(u64, payload[pos.*..][0..8], .big);
        pos.* += 8;
        break :blk exp;
    } else null;

    return .{
        .address = address,
        .expires_at_unix_s = expires,
    };
}

// ============================================================================
// Focused A1 Codec, Golden-Vector, Validation, and Boundary Unit Tests
// ============================================================================

fn encodeRawPayloadForTest(out: []u8, payload: []const u8) []const u8 {
    const body_len = b64url.Encoder.calcSize(payload.len);
    @memcpy(out[0..PeerAddress.ticket_prefix.len], PeerAddress.ticket_prefix);
    _ = b64url.Encoder.encode(out[PeerAddress.ticket_prefix.len .. PeerAddress.ticket_prefix.len + body_len], payload);
    return out[0 .. PeerAddress.ticket_prefix.len + body_len];
}

test "PeerAddress golden vectors independent of encoder" {
    // Golden vector 1: identity-only, PeerId = [0x01, 0x02, ..., 0x20]
    // Raw 35-byte payload: 01 00 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 00
    // Independently precomputed unpadded Base64URL:
    const golden_id_only = "octoii1_AQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAA";
    const dec1 = try PeerAddress.decode(golden_id_only);
    var expected_id: [32]u8 = undefined;
    for (0..32) |i| expected_id[i] = @intCast(i + 1);
    try std.testing.expect(dec1.peer_id.eqlBytes(expected_id));
    try std.testing.expect(dec1.isIdentityOnly());
    try std.testing.expectEqual(@as(usize, 0), dec1.directEndpoints().len);
    try std.testing.expect(dec1.relayHint() == null);

    var enc_buf: [PeerAddress.max_encoded_len]u8 = undefined;
    const re_enc1 = try dec1.encode(&enc_buf);
    try std.testing.expectEqualStrings(golden_id_only, re_enc1);

    // Golden vector 2: independently computed (not via PeerAddress.encode) for:
    //   PeerId = 32x 0xaa
    //   Direct[0] = IPv4 198.51.100.10:4433 (no expiry)
    //   Direct[1] = IPv6 [2001:db8::1]:8443 (exp = 1767225600 = 0x6955b900)
    //   RelayHint = IPv4 203.0.113.5:443    (exp = 1767312000 = 0x69570a80)
    const golden_mixed = "octoii1_AQGqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqgIExjNkChFRhiABDbgAAAAAAAAAAAAAAAEg-wAAAABpVbkAhMsAcQUBuwAAAABpVwqA";
    var raw_ticket_buf: [PeerAddress.max_encoded_len]u8 = undefined;
    @memcpy(raw_ticket_buf[0..golden_mixed.len], golden_mixed);

    const dec2 = try PeerAddress.decode(raw_ticket_buf[0..golden_mixed.len]);
    // Mutate input buffer after decode — decoded PeerAddress must remain completely unaffected.
    @memset(raw_ticket_buf[0..golden_mixed.len], 'X');

    try std.testing.expect(dec2.peer_id.eqlBytes(@splat(0xaa)));
    try std.testing.expect(!dec2.isIdentityOnly());
    const eps = dec2.directEndpoints();
    try std.testing.expectEqual(@as(usize, 2), eps.len);
    // Preserved candidate order: IPv4 first, IPv6 second.
    try std.testing.expect(eqlNumericAddress(eps[0].address, .{ .ip4 = .{ .bytes = .{ 198, 51, 100, 10 }, .port = 4433 } }));
    try std.testing.expectEqual(@as(?u64, null), eps[0].expires_at_unix_s);
    try std.testing.expect(eqlNumericAddress(eps[1].address, .{ .ip6 = .{
        .bytes = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .port = 8443,
    } }));
    try std.testing.expectEqual(@as(?u64, 1767225600), eps[1].expires_at_unix_s);
    const rh = dec2.relayHint().?;
    try std.testing.expect(eqlNumericAddress(rh.address, .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 5 }, .port = 443 } }));
    try std.testing.expectEqual(@as(?u64, 1767312000), rh.expires_at_unix_s);

    // Re-encoding must reproduce exact canonical golden vector bytes.
    const re_enc2 = try dec2.encode(&enc_buf);
    try std.testing.expectEqualStrings(golden_mixed, re_enc2);
}

test "PeerAddress max size, one-byte-short buffer, and expiry overflow boundaries" {
    var pa = PeerAddress.fromPeerId(.{ .bytes = @splat(0x77) });
    for (0..PeerAddress.max_direct_candidates) |i| {
        const ip6 = IpAddress{ .ip6 = .{
            .bytes = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, @intCast(i + 1) },
            .port = @intCast(5000 + i),
        } };
        try pa.addDirect(ip6, std.math.maxInt(u64));
    }
    // 9th candidate rejected
    try std.testing.expectError(error.TooManyCandidates, pa.addDirect(.{ .ip4 = .loopback(9999) }, null));
    try pa.setRelayHint(.{
        .address = .{ .ip6 = .loopback(443) },
        .expires_at_unix_s = std.math.maxInt(u64),
    });

    var exact_buf: [PeerAddress.max_encoded_len]u8 = undefined;
    const encoded = try pa.encode(&exact_buf);
    try std.testing.expectEqual(PeerAddress.max_encoded_len, encoded.len);

    // One-byte-short output buffer must fail cleanly with BufferTooSmall.
    var short_buf: [PeerAddress.max_encoded_len - 1]u8 = undefined;
    try std.testing.expectError(error.BufferTooSmall, pa.encode(&short_buf));

    const decoded = try PeerAddress.decode(encoded);
    try std.testing.expectEqual(@as(usize, PeerAddress.max_direct_candidates), decoded.directEndpoints().len);
    try std.testing.expect(decoded.relayHint() != null);

    // Expiry boundary & overflow-proof monotonic conversion checks.
    const now_utc_s: i64 = 1_800_000_000;
    const now_utc_ns: i96 = @as(i96, now_utc_s) * std.time.ns_per_s;
    const now_mono_ns: i96 = 123_456_789_000;
    const ep_exact = DirectEndpoint{ .address = .{ .ip4 = .loopback(4433) }, .expires_at_unix_s = @intCast(now_utc_s) };
    const ep_future = DirectEndpoint{ .address = .{ .ip4 = .loopback(4433) }, .expires_at_unix_s = @intCast(now_utc_s + 1) };
    const ep_zero = DirectEndpoint{ .address = .{ .ip4 = .loopback(4433) }, .expires_at_unix_s = 0 };
    const ep_max = DirectEndpoint{ .address = .{ .ip4 = .loopback(4433) }, .expires_at_unix_s = std.math.maxInt(u64) };

    try std.testing.expect(ep_exact.isExpired(now_utc_s));
    try std.testing.expect(!ep_future.isExpired(now_utc_s));
    try std.testing.expect(ep_zero.isExpired(now_utc_s));
    try std.testing.expect(!ep_max.isExpired(now_utc_s));

    try std.testing.expectError(error.Expired, remainingMonotonicDeadline(ep_exact.expires_at_unix_s, now_utc_ns, now_mono_ns));
    try std.testing.expectError(error.Expired, remainingMonotonicDeadline(ep_zero.expires_at_unix_s, now_utc_ns, now_mono_ns));
    const dl_future = (try remainingMonotonicDeadline(ep_future.expires_at_unix_s, now_utc_ns, now_mono_ns)).?;
    try std.testing.expectEqual(now_mono_ns + std.time.ns_per_s, dl_future);
    const dl_max = (try remainingMonotonicDeadline(ep_max.expires_at_unix_s, now_utc_ns, now_mono_ns)).?;
    try std.testing.expectEqual(now_mono_ns + @as(i96, std.math.maxInt(i64)), dl_max);
    // Extreme i96 monotonic & UTC bounds must saturate without trapping.
    const dl_sat = (try remainingMonotonicDeadline(ep_max.expires_at_unix_s, std.math.minInt(i96), std.math.maxInt(i96) - 5)).?;
    try std.testing.expectEqual(std.math.maxInt(i96), dl_sat);
    try std.testing.expectEqual(@as(?i96, null), try remainingMonotonicDeadline(null, now_utc_ns, now_mono_ns));
}

test "PeerAddress rejects invalid addresses, duplicates, unknown versions, and malformed tickets" {
    var pa = PeerAddress.fromPeerId(.{ .bytes = @splat(0x22) });

    // Valid loopback (IPv4 & IPv6) permitted for local tests.
    try pa.addDirect(.{ .ip4 = .loopback(4433) }, null);
    try pa.addDirect(.{ .ip6 = .loopback(4433) }, null);
    // Duplicate rejected on addDirect.
    try std.testing.expectError(error.DuplicateCandidate, pa.addDirect(.{ .ip4 = .loopback(4433) }, 1900000000));

    // Rejected invalid addresses:
    const bad_addrs = [_]IpAddress{
        .{ .ip4 = .loopback(0) }, // port 0
        .{ .ip6 = .loopback(0) }, // port 0
        .{ .ip4 = .unspecified(4433) }, // 0.0.0.0
        .{ .ip4 = .{ .bytes = .{ 0, 1, 2, 3 }, .port = 4433 } }, // 0.0.0.0/8
        .{ .ip4 = .{ .bytes = .{ 224, 0, 0, 1 }, .port = 4433 } }, // multicast
        .{ .ip4 = .{ .bytes = .{ 239, 255, 255, 250 }, .port = 4433 } }, // multicast
        .{ .ip4 = .{ .bytes = .{ 255, 255, 255, 255 }, .port = 4433 } }, // limited broadcast
        .{ .ip6 = .unspecified(4433) }, // ::
        .{ .ip6 = .{ .bytes = .{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 4433 } }, // multicast
        .{ .ip6 = .{ .bytes = .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 4433 } }, // link-local
        .{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 }, .port = 4433 } }, // IPv4-mapped
        .{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 127, 0, 0, 1 }, .port = 4433 } }, // IPv4-translated
        .{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1 }, .port = 4433 } }, // IPv4-compatible
        .{ .ip6 = .{ .bytes = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 4433, .interface = .{ .index = 2 } } }, // scoped
    };
    for (bad_addrs) |bad| {
        try std.testing.expectError(error.InvalidAddress, pa.addDirect(bad, null));
        try std.testing.expectError(error.InvalidAddress, pa.setRelayHint(.{ .address = bad }));
    }

    // Malformed / unknown version / truncated / trailing / padded / non-canonical / duplicate tickets:
    try std.testing.expectError(error.InvalidPrefix, PeerAddress.decode(""));
    try std.testing.expectError(error.InvalidPrefix, PeerAddress.decode("bad_prefix"));
    try std.testing.expectError(error.UnsupportedVersion, PeerAddress.decode("octoii2_AQAB"));
    try std.testing.expectError(error.MalformedTicket, PeerAddress.decode("octoii1_"));
    try std.testing.expectError(error.MalformedTicket, PeerAddress.decode("octoii1_AAAA="));
    try std.testing.expectError(error.MalformedTicket, PeerAddress.decode("octoii1_AQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIA=="));

    // Inner version 2 under octoii1_ prefix -> UnsupportedVersion.
    var bad_ver: [35]u8 = @splat(0);
    bad_ver[0] = 2;
    var tbuf: [PeerAddress.max_encoded_len + 16]u8 = undefined;
    try std.testing.expectError(error.UnsupportedVersion, PeerAddress.decode(encodeRawPayloadForTest(&tbuf, &bad_ver)));

    // Reserved flag bit set -> MalformedTicket.
    var bad_flags: [35]u8 = @splat(0);
    bad_flags[0] = 1;
    bad_flags[1] = 0x02;
    try std.testing.expectError(error.MalformedTicket, PeerAddress.decode(encodeRawPayloadForTest(&tbuf, &bad_flags)));

    // Trailing extra byte -> MalformedTicket.
    var trailing: [36]u8 = @splat(0);
    trailing[0] = 1;
    try std.testing.expectError(error.MalformedTicket, PeerAddress.decode(encodeRawPayloadForTest(&tbuf, &trailing)));

    // Truncated record -> MalformedTicket.
    var trunc: [38]u8 = @splat(0);
    trunc[0] = 1;
    trunc[34] = 1;
    trunc[35] = tag_family_ip4;
    try std.testing.expectError(error.MalformedTicket, PeerAddress.decode(encodeRawPayloadForTest(&tbuf, &trunc)));

    // Non-canonical trailing Base64URL bits: 35-byte payload has 47 chars (last char carries 4 data bits + 2 pad bits).
    // Valid last char is 'A' (0b000000); flipping bit 0 to 'B' (0b000001) must fail canonical decode!
    try std.testing.expectError(
        error.MalformedTicket,
        PeerAddress.decode("octoii1_AQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAB"),
    );

    // Duplicate direct candidate in wire payload -> DuplicateCandidate.
    var dup_payload: [35 + 7 + 7]u8 = @splat(0);
    dup_payload[0] = 1;
    dup_payload[34] = 2;
    const rec = [_]u8{ tag_family_ip4, 127, 0, 0, 1, 0x11, 0x51 };
    @memcpy(dup_payload[35..42], &rec);
    @memcpy(dup_payload[42..49], &rec);
    try std.testing.expectError(error.DuplicateCandidate, PeerAddress.decode(encodeRawPayloadForTest(&tbuf, &dup_payload)));

    // Direct count > 8 in wire payload -> TooManyCandidates.
    var too_many: [35]u8 = @splat(0);
    too_many[0] = 1;
    too_many[34] = 9;
    try std.testing.expectError(error.TooManyCandidates, PeerAddress.decode(encodeRawPayloadForTest(&tbuf, &too_many)));

    // Reserved record tag bits (0x14) and unknown family tag (0x05) -> MalformedTicket.
    var bad_tag: [35 + 7]u8 = @splat(0);
    bad_tag[0] = 1;
    bad_tag[34] = 1;
    bad_tag[35] = 0x14;
    bad_tag[36] = 127;
    bad_tag[39] = 1;
    bad_tag[41] = 1;
    try std.testing.expectError(error.MalformedTicket, PeerAddress.decode(encodeRawPayloadForTest(&tbuf, &bad_tag)));
    bad_tag[35] = 0x05;
    try std.testing.expectError(error.MalformedTicket, PeerAddress.decode(encodeRawPayloadForTest(&tbuf, &bad_tag)));

    // Oversized input (> max_encoded_len) rejected immediately without scanning whole input.
    var huge_v1: [PeerAddress.max_encoded_len + 64]u8 = @splat('A');
    @memcpy(huge_v1[0..PeerAddress.ticket_prefix.len], PeerAddress.ticket_prefix);
    try std.testing.expectError(error.MalformedTicket, PeerAddress.decode(&huge_v1));
    var huge_v2: [PeerAddress.max_encoded_len + 64]u8 = @splat('A');
    @memcpy(huge_v2[0..8], "octoii2_");
    try std.testing.expectError(error.UnsupportedVersion, PeerAddress.decode(&huge_v2));

    // Mutating / clearing helpers and hand-crafted invalid struct literals rejected by encode().
    try pa.setRelayHint(.{ .address = .{ .ip4 = .loopback(8443) } });
    try std.testing.expect(pa.relayHint() != null);
    try pa.setRelayHint(null);
    try std.testing.expect(pa.relayHint() == null);
    pa.clearDirect();
    try std.testing.expect(pa.isIdentityOnly());

    var corrupt = PeerAddress.fromPeerId(.{ .bytes = @splat(0x33) });
    corrupt.direct_len = 9;
    var enc_out: [PeerAddress.max_encoded_len]u8 = undefined;
    try std.testing.expectError(error.TooManyCandidates, corrupt.encode(&enc_out));
}
