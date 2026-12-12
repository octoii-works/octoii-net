const std = @import("std");

pub const Ed25519 = std.crypto.sign.Ed25519;

/// RFC 0001 §2: Peer identity is the 32 raw bytes of an Ed25519 verification key.
pub const PeerId = struct {
    bytes: [32]u8,

    pub fn eql(a: PeerId, b: PeerId) bool {
        return std.crypto.timing_safe.eql([32]u8, a.bytes, b.bytes);
    }

    pub fn eqlBytes(a: PeerId, b: [32]u8) bool {
        return std.crypto.timing_safe.eql([32]u8, a.bytes, b);
    }

    pub fn toHex(self: PeerId) [64]u8 {
        return std.fmt.bytesToHex(self.bytes, .lower);
    }

    pub fn format(self: PeerId, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const hex = self.toHex();
        try writer.writeAll(&hex);
    }
};

/// Local endpoint signing identity (Ed25519 key pair).
pub const Identity = struct {
    seed: [32]u8,
    peer_id: PeerId,

    pub fn generate(io: std.Io) Identity {
        const kp = Ed25519.KeyPair.generate(io);
        return .{
            .seed = kp.secret_key.seed(),
            .peer_id = .{ .bytes = kp.public_key.bytes },
        };
    }

    pub fn fromSeed(seed: [32]u8) !Identity {
        const kp = try Ed25519.KeyPair.generateDeterministic(seed);
        return .{
            .seed = seed,
            .peer_id = .{ .bytes = kp.public_key.bytes },
        };
    }

    pub fn peerId(self: Identity) PeerId {
        return self.peer_id;
    }
};

pub const CandidateOrigin = enum {
    configured,
    hint,
    observed,
};

/// RFC 0001 §2: Address candidate with address, origin, and optional monotonic expiry (ns).
pub const AddressCandidate = struct {
    address: std.Io.net.IpAddress,
    origin: CandidateOrigin = .configured,
    /// Optional monotonic expiration timestamp in nanoseconds (from `std.Io.Clock.awake`).
    /// `null` means no expiry.
    expires_at_ns: ?i96 = null,

    pub fn isExpired(self: AddressCandidate, now_ns: i96) bool {
        if (self.expires_at_ns) |exp| {
            return now_ns >= exp;
        }
        return false;
    }
};

/// RFC 0001 §2: Application protocol is a nonempty ALPN byte string of at most 255 bytes.
pub fn validateAlpn(alpn: []const u8) error{InvalidAlpn}!void {
    if (alpn.len == 0 or alpn.len > 255) return error.InvalidAlpn;
}

test "Identity generation and deterministic derivation" {
    const id1 = try Identity.fromSeed(@splat(0x11));
    const id2 = try Identity.fromSeed(@splat(0x11));
    const id3 = try Identity.fromSeed(@splat(0x22));
    try std.testing.expect(id1.peerId().eql(id2.peerId()));
    try std.testing.expect(!id1.peerId().eql(id3.peerId()));

    const rand_id = Identity.generate(std.testing.io);
    try std.testing.expect(!rand_id.peerId().eql(id1.peerId()));
}

test "ALPN validation enforces 1..255 bytes" {
    try std.testing.expectError(error.InvalidAlpn, validateAlpn(""));
    try validateAlpn("example/v1");
    const max_alpn: [255]u8 = @splat('a');
    try validateAlpn(&max_alpn);
    const too_long: [256]u8 = @splat('a');
    try std.testing.expectError(error.InvalidAlpn, validateAlpn(&too_long));
}
