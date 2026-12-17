// Pure Zig wire codec, header validation, and shared golden vectors for
// RFC-0004 Host-managed contact control (`octoii-relay-control.v1`) and scoped
// dialer capability negotiation. Zero sockets, zero allocations, explicit bounds.
const std = @import("std");
const identity = @import("../identity.zig");
const ws = @import("ws.zig");

const PeerId = identity.PeerId;

/// Sole WebSocket subprotocol identifier for Host contact-control channels.
/// Offered on the same Relay TLS/HTTP service path as `octoii-relay.v1`.
pub const control_subprotocol = "octoii-relay-control.v1";

/// Request header sent on a managed Host's `octoii-relay.v1` `listener` upgrade
/// carrying the 64-lowercase-hex single-use binding nonce received in `CTRL_HELLO`.
pub const control_bind_header = "X-Octoii-Relay-Control-Bind";

/// Request header sent on a managed `octoii-relay.v1` `dialer` upgrade naming the
/// single 64-lowercase-hex target Host `PeerId` to which this dialer is strictly scoped.
pub const target_header = "X-Octoii-Relay-Target";

/// Response header echoed by a managed-capable Relay on HTTP `101 Switching Protocols`
/// for scoped dialer upgrades (`X-Octoii-Relay-Scope: <64-lower-hex target_host_peer_id>`).
/// Prevents silent downgrade to an unscoped static dialer against older/static-only Relays.
pub const scope_response_header = "X-Octoii-Relay-Scope";

/// Request header sent on a managed `octoii-relay.v1` `dialer` upgrade presenting
/// the 64-lowercase-hex single-use F2 Relay invite claim secret (never logged).
/// Separate from any application-layer pairing proof carried inside the pairing ALPN.
pub const invite_claim_header = "X-Octoii-Relay-Invite-Claim";

/// Capability bitmask advertised in `0x10 CTRL_HELLO`.
pub const cap_contacts_v1: u32 = 1 << 0;
pub const cap_scoped_dialer_v1: u32 = 1 << 1;
/// F2 single-use scoped invitations & targeted repair on the same stable listener.
pub const cap_invites_v1: u32 = 1 << 2;
/// Minimum required capability mask for F1 Host-managed contact mode.
pub const cap_required_f1: u32 = cap_contacts_v1 | cap_scoped_dialer_v1;
/// Full F1+F2 managed capability mask advertised by F2-capable managed Relays.
pub const cap_required_f2: u32 = cap_contacts_v1 | cap_scoped_dialer_v1 | cap_invites_v1;

/// Hard wire ceiling on contacts in a single `0x12 CTRL_SYNC_CONTACTS` snapshot.
/// `27 + 1024 * 32 = 32,795` bytes, well within the 65,536-byte WebSocket frame cap.
pub const max_wire_contacts: u16 = 1024;
pub const default_max_contacts_per_host: u32 = 128;
pub const binding_nonce_bytes: usize = 32;

/// F2 invitation bounds (shared between Go Relay and Zig SDK).
pub const default_max_open_invites_per_host: u32 = 4;
pub const max_open_invites_per_host_cap: u32 = 16;
pub const min_invite_ttl_ms: u32 = 100;
pub const default_invite_ttl_ms: u32 = 60_000;
pub const max_invite_ttl_ms: u32 = 300_000;
pub const invite_secret_bytes: usize = 32;
pub const invite_flag_targeted_repair: u8 = 1 << 0;

/// Control binary frame opcodes (`0x10..0x1F` F1 contact control;
/// `0x20..0x2F` F2 single-use invitations; `0x01..0x04` remain `octoii-relay.v1` data).
pub const frame_ctrl_hello: u8 = 0x10;
pub const frame_ctrl_bound: u8 = 0x11;
pub const frame_ctrl_sync_contacts: u8 = 0x12;
pub const frame_ctrl_sync_ack: u8 = 0x13;
pub const frame_ctrl_error: u8 = 0x14;
pub const frame_ctrl_open_invite: u8 = 0x20;
pub const frame_ctrl_invite_ack: u8 = 0x21;
pub const frame_ctrl_close_invite: u8 = 0x22;
pub const frame_ctrl_invite_closed: u8 = 0x23;
pub const frame_ctrl_invite_claimed: u8 = 0x24;
pub const frame_ctrl_invite_claim_ack: u8 = 0x25;

pub const hello_frame_bytes: usize = 1 + 4 + 4 + binding_nonce_bytes; // 41
pub const bound_frame_bytes: usize = 1 + 8; // 9
pub const sync_header_bytes: usize = 1 + 8 + 8 + 8 + 2; // 27: type(1) || request_id(8) || lease_id(8) || revision(8) || count(2)
pub const sync_ack_frame_bytes: usize = 1 + 8 + 8 + 8 + 2; // 27
pub const error_frame_bytes: usize = 1 + 8 + 8 + 8 + 2; // 27
pub const open_invite_base_bytes: usize = 1 + 8 + 8 + 8 + 4 + 1 + 32; // 62
pub const open_invite_targeted_bytes: usize = open_invite_base_bytes + 32; // 94
pub const invite_ack_frame_bytes: usize = 1 + 8 + 8 + 8 + 4; // 29
pub const close_invite_frame_bytes: usize = 1 + 8 + 8 + 8; // 25
pub const invite_closed_frame_bytes: usize = 1 + 8 + 8 + 8 + 2; // 27
pub const invite_claimed_frame_bytes: usize = 1 + 8 + 8 + 8 + 32; // 57
pub const invite_claim_ack_frame_bytes: usize = 1 + 8 + 8 + 8 + 8 + 1; // 34
pub const max_sync_frame_bytes: usize = sync_header_bytes + @as(usize, max_wire_contacts) * ws.peer_key_bytes; // 32795

pub const ControlErrorCode = enum(u16) {
    not_bound = 0x0001,
    lease_mismatch = 0x0002,
    stale_revision = 0x0003,
    conflicting_revision = 0x0004,
    quota_exceeded = 0x0005,
    invalid_contact = 0x0006,
    rate_limited = 0x0007,
    invite_conflict = 0x0008,
    invite_not_found = 0x0009,
    invite_expired = 0x000A,

    pub fn fromU16(raw: u16) ?ControlErrorCode {
        return std.enums.fromInt(ControlErrorCode, raw);
    }
};

pub const InviteCloseReason = enum(u16) {
    host_closed = 0x0001,
    expired = 0x0002,
    claim_rejected = 0x0003,
    dialer_gone = 0x0004,

    pub fn fromU16(raw: u16) ?InviteCloseReason {
        return std.enums.fromInt(InviteCloseReason, raw);
    }
};

pub const InviteClaimAction = enum(u8) {
    accept = 0x01,
    reject = 0x02,

    pub fn fromU8(raw: u8) ?InviteClaimAction {
        return std.enums.fromInt(InviteClaimAction, raw);
    }
};

pub const CodecError = error{
    BufferTooSmall,
    InvalidFrame,
    InvalidRequestId,
    InvalidRevision,
    InvalidLeaseId,
    InvalidInviteId,
    InvalidInviteTtl,
    TooManyContacts,
    UnsortedOrDuplicateContacts,
    SelfContactForbidden,
    UnsupportedCapability,
    InvalidHexHeader,
};

pub const Hello = struct {
    flags: u32,
    max_contacts: u32,
    binding_nonce: [binding_nonce_bytes]u8,

    pub fn supportsF1(self: Hello) bool {
        return (self.flags & cap_required_f1) == cap_required_f1;
    }

    pub fn supportsF2(self: Hello) bool {
        return (self.flags & cap_required_f2) == cap_required_f2;
    }
};

pub const Bound = struct {
    listener_lease_id: u64,
};

pub const SyncAck = struct {
    request_id: u64,
    listener_lease_id: u64,
    applied_revision: u64,
    contact_count: u16,
};

pub const ControlErrorFrame = struct {
    request_id: u64,
    listener_lease_id: u64,
    revision: u64,
    code: ControlErrorCode,
};

pub const OpenInvite = struct {
    request_id: u64,
    listener_lease_id: u64,
    invite_id: u64,
    ttl_ms: u32,
    claim_hash: [32]u8,
    target_peer: ?PeerId = null,
};

pub const InviteAck = struct {
    request_id: u64,
    listener_lease_id: u64,
    invite_id: u64,
    effective_ttl_ms: u32,
};

pub const CloseInvite = struct {
    request_id: u64,
    listener_lease_id: u64,
    invite_id: u64,
};

pub const InviteClosed = struct {
    /// Non-zero for an explicit Host `0x22 CTRL_CLOSE_INVITE` acknowledgement; `0` ONLY for
    /// unsolicited Relay notifications (e.g., TTL expiry or dialer disconnect before confirm).
    request_id: u64,
    listener_lease_id: u64,
    invite_id: u64,
    reason: InviteCloseReason,
};

pub const InviteClaimed = struct {
    listener_lease_id: u64,
    invite_id: u64,
    dialer_route_id: u64,
    dialer_peer: PeerId,
};

pub const InviteClaimAck = struct {
    request_id: u64,
    listener_lease_id: u64,
    invite_id: u64,
    dialer_route_id: u64,
    action: InviteClaimAction,
};

pub const ServerFrame = union(enum) {
    hello: Hello,
    bound: Bound,
    sync_ack: SyncAck,
    ctrl_error: ControlErrorFrame,
    invite_ack: InviteAck,
    invite_closed: InviteClosed,
    invite_claimed: InviteClaimed,
};

pub const DecodedSyncContacts = struct {
    request_id: u64,
    listener_lease_id: u64,
    revision: u64,
    contact_count: u16,
    /// Raw concatenated `contact_count * 32` contact PeerId bytes (verified strictly ascending).
    contacts_raw: []const u8,

    pub fn contactAt(self: DecodedSyncContacts, idx: usize) PeerId {
        const off = idx * ws.peer_key_bytes;
        return .{ .bytes = self.contacts_raw[off .. off + ws.peer_key_bytes][0..32].* };
    }
};

/// Compare two 32-byte PeerIds lexicographically.
pub fn comparePeerId(a: PeerId, b: PeerId) std.math.Order {
    return std.mem.order(u8, &a.bytes, &b.bytes);
}

/// Canonicalize a mutable contact slice in-place by sorting ascending and verifying
/// zero duplicates and zero self-entries.
pub fn canonicalizeContactsInPlace(contacts: []PeerId, host_peer: ?PeerId) CodecError!void {
    if (contacts.len > max_wire_contacts) return error.TooManyContacts;
    std.mem.sort(PeerId, contacts, {}, struct {
        fn lessThan(_: void, a: PeerId, b: PeerId) bool {
            return comparePeerId(a, b) == .lt;
        }
    }.lessThan);
    for (contacts, 0..) |p, i| {
        if (host_peer) |hp| {
            if (p.eql(hp)) return error.SelfContactForbidden;
        }
        if (i > 0 and comparePeerId(contacts[i - 1], p) != .lt) {
            return error.UnsortedOrDuplicateContacts;
        }
    }
}

/// Verify a contact slice is already strictly sorted ascending (no duplicates) and excludes `host_peer`.
pub fn validateCanonicalContacts(contacts: []const PeerId, host_peer: ?PeerId) CodecError!void {
    if (contacts.len > max_wire_contacts) return error.TooManyContacts;
    for (contacts, 0..) |p, i| {
        if (host_peer) |hp| {
            if (p.eql(hp)) return error.SelfContactForbidden;
        }
        if (i > 0 and comparePeerId(contacts[i - 1], p) != .lt) {
            return error.UnsortedOrDuplicateContacts;
        }
    }
}

/// Compute a deterministic SHA-256 digest of a canonical contact list for idempotent vs
/// conflicting same-revision detection.
pub fn hashCanonicalContacts(contacts: []const PeerId) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    var len_be: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_be, @intCast(contacts.len), .big);
    h.update(&len_be);
    for (contacts) |p| {
        h.update(&p.bytes);
    }
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

/// Compute the domain-separated SHA-256 digest of a 32-byte single-use Relay invite claim
/// secret (`SHA-256("octoii-relay-invite-claim-v1\x00" || secret)`). The Host sends only this
/// digest in `0x20 CTRL_OPEN_INVITE` so the Relay never persists plaintext claim secrets.
pub fn hashInviteClaimSecret(secret: [invite_secret_bytes]u8) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("octoii-relay-invite-claim-v1\x00");
    h.update(&secret);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

pub fn isAllZero32(bytes: [32]u8) bool {
    var acc: u8 = 0;
    for (bytes) |b| acc |= b;
    return acc == 0;
}

pub fn formatHex32Lower(bytes: [32]u8, out: *[64]u8) []const u8 {
    const digits = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = digits[b >> 4];
        out[i * 2 + 1] = digits[b & 0x0f];
    }
    return out[0..64];
}

pub fn parseHex32Lower(hex: []const u8) CodecError![32]u8 {
    if (hex.len != 64) return error.InvalidHexHeader;
    var out: [32]u8 = undefined;
    for (0..32) |i| {
        const hi = parseLowerHexNibble(hex[i * 2]) orelse return error.InvalidHexHeader;
        const lo = parseLowerHexNibble(hex[i * 2 + 1]) orelse return error.InvalidHexHeader;
        out[i] = (hi << 4) | lo;
    }
    return out;
}

fn parseLowerHexNibble(ch: u8) ?u8 {
    return switch (ch) {
        '0'...'9' => ch - '0',
        'a'...'f' => ch - 'a' + 10,
        else => null,
    };
}

// ===========================================================================
// Binary Frame Encoders & Decoders (shared golden wire format with Go Relay)
// ===========================================================================

pub fn encodeHello(buf: []u8, hello: Hello) CodecError![]const u8 {
    if (buf.len < hello_frame_bytes) return error.BufferTooSmall;
    buf[0] = frame_ctrl_hello;
    std.mem.writeInt(u32, buf[1..5], hello.flags, .big);
    std.mem.writeInt(u32, buf[5..9], hello.max_contacts, .big);
    @memcpy(buf[9..41], &hello.binding_nonce);
    return buf[0..hello_frame_bytes];
}

pub fn decodeHello(frame: []const u8) CodecError!Hello {
    if (frame.len != hello_frame_bytes or frame[0] != frame_ctrl_hello) return error.InvalidFrame;
    const max_c = std.mem.readInt(u32, frame[5..9], .big);
    if (max_c > max_wire_contacts) return error.InvalidFrame;
    return .{
        .flags = std.mem.readInt(u32, frame[1..5], .big),
        .max_contacts = max_c,
        .binding_nonce = frame[9..41].*,
    };
}

pub fn encodeBound(buf: []u8, listener_lease_id: u64) CodecError![]const u8 {
    if (listener_lease_id == 0) return error.InvalidLeaseId;
    if (buf.len < bound_frame_bytes) return error.BufferTooSmall;
    buf[0] = frame_ctrl_bound;
    std.mem.writeInt(u64, buf[1..9], listener_lease_id, .big);
    return buf[0..bound_frame_bytes];
}

pub fn decodeBound(frame: []const u8) CodecError!Bound {
    if (frame.len != bound_frame_bytes or frame[0] != frame_ctrl_bound) return error.InvalidFrame;
    const lease_id = std.mem.readInt(u64, frame[1..9], .big);
    if (lease_id == 0) return error.InvalidLeaseId;
    return .{ .listener_lease_id = lease_id };
}

/// Encode `0x12 CTRL_SYNC_CONTACTS`. Caller MUST pass canonically sorted, duplicate-free `contacts`.
pub fn encodeSyncContacts(
    buf: []u8,
    request_id: u64,
    listener_lease_id: u64,
    revision: u64,
    contacts: []const PeerId,
) CodecError![]const u8 {
    if (request_id == 0) return error.InvalidRequestId;
    if (listener_lease_id == 0) return error.InvalidLeaseId;
    if (revision == 0) return error.InvalidRevision;
    try validateCanonicalContacts(contacts, null);
    const total = sync_header_bytes + contacts.len * ws.peer_key_bytes;
    if (buf.len < total) return error.BufferTooSmall;
    buf[0] = frame_ctrl_sync_contacts;
    std.mem.writeInt(u64, buf[1..9], request_id, .big);
    std.mem.writeInt(u64, buf[9..17], listener_lease_id, .big);
    std.mem.writeInt(u64, buf[17..25], revision, .big);
    std.mem.writeInt(u16, buf[25..27], @intCast(contacts.len), .big);
    for (contacts, 0..) |p, i| {
        const off = sync_header_bytes + i * ws.peer_key_bytes;
        @memcpy(buf[off .. off + ws.peer_key_bytes], &p.bytes);
    }
    return buf[0..total];
}

pub fn decodeSyncContacts(frame: []const u8) CodecError!DecodedSyncContacts {
    if (frame.len < sync_header_bytes or frame.len > max_sync_frame_bytes or frame[0] != frame_ctrl_sync_contacts) {
        return error.InvalidFrame;
    }
    const request_id = std.mem.readInt(u64, frame[1..9], .big);
    const lease_id = std.mem.readInt(u64, frame[9..17], .big);
    const revision = std.mem.readInt(u64, frame[17..25], .big);
    const count = std.mem.readInt(u16, frame[25..27], .big);
    if (request_id == 0) return error.InvalidRequestId;
    if (lease_id == 0) return error.InvalidLeaseId;
    if (revision == 0) return error.InvalidRevision;
    if (count > max_wire_contacts) return error.TooManyContacts;
    const expected_len = sync_header_bytes + @as(usize, count) * ws.peer_key_bytes;
    if (frame.len != expected_len) return error.InvalidFrame;
    const raw = frame[sync_header_bytes..];
    var i: usize = 1;
    while (i < count) : (i += 1) {
        const prev = raw[(i - 1) * ws.peer_key_bytes .. i * ws.peer_key_bytes];
        const cur = raw[i * ws.peer_key_bytes .. (i + 1) * ws.peer_key_bytes];
        if (std.mem.order(u8, prev, cur) != .lt) return error.UnsortedOrDuplicateContacts;
    }
    return .{
        .request_id = request_id,
        .listener_lease_id = lease_id,
        .revision = revision,
        .contact_count = count,
        .contacts_raw = raw,
    };
}

pub fn encodeSyncAck(buf: []u8, ack: SyncAck) CodecError![]const u8 {
    if (ack.request_id == 0) return error.InvalidRequestId;
    if (ack.listener_lease_id == 0) return error.InvalidLeaseId;
    if (ack.applied_revision == 0) return error.InvalidRevision;
    if (ack.contact_count > max_wire_contacts) return error.TooManyContacts;
    if (buf.len < sync_ack_frame_bytes) return error.BufferTooSmall;
    buf[0] = frame_ctrl_sync_ack;
    std.mem.writeInt(u64, buf[1..9], ack.request_id, .big);
    std.mem.writeInt(u64, buf[9..17], ack.listener_lease_id, .big);
    std.mem.writeInt(u64, buf[17..25], ack.applied_revision, .big);
    std.mem.writeInt(u16, buf[25..27], ack.contact_count, .big);
    return buf[0..sync_ack_frame_bytes];
}

pub fn decodeSyncAck(frame: []const u8) CodecError!SyncAck {
    if (frame.len != sync_ack_frame_bytes or frame[0] != frame_ctrl_sync_ack) return error.InvalidFrame;
    const request_id = std.mem.readInt(u64, frame[1..9], .big);
    const lease_id = std.mem.readInt(u64, frame[9..17], .big);
    const rev = std.mem.readInt(u64, frame[17..25], .big);
    const count = std.mem.readInt(u16, frame[25..27], .big);
    if (request_id == 0) return error.InvalidRequestId;
    if (lease_id == 0) return error.InvalidLeaseId;
    if (rev == 0) return error.InvalidRevision;
    if (count > max_wire_contacts) return error.TooManyContacts;
    return .{
        .request_id = request_id,
        .listener_lease_id = lease_id,
        .applied_revision = rev,
        .contact_count = count,
    };
}

pub fn encodeControlError(buf: []u8, err_frame: ControlErrorFrame) CodecError![]const u8 {
    if (err_frame.request_id == 0) return error.InvalidRequestId;
    if (buf.len < error_frame_bytes) return error.BufferTooSmall;
    buf[0] = frame_ctrl_error;
    std.mem.writeInt(u64, buf[1..9], err_frame.request_id, .big);
    std.mem.writeInt(u64, buf[9..17], err_frame.listener_lease_id, .big);
    std.mem.writeInt(u64, buf[17..25], err_frame.revision, .big);
    std.mem.writeInt(u16, buf[25..27], @intFromEnum(err_frame.code), .big);
    return buf[0..error_frame_bytes];
}

pub fn decodeControlError(frame: []const u8) CodecError!ControlErrorFrame {
    if (frame.len != error_frame_bytes or frame[0] != frame_ctrl_error) return error.InvalidFrame;
    const request_id = std.mem.readInt(u64, frame[1..9], .big);
    if (request_id == 0) return error.InvalidRequestId;
    const raw_code = std.mem.readInt(u16, frame[25..27], .big);
    const code = ControlErrorCode.fromU16(raw_code) orelse return error.InvalidFrame;
    return .{
        .request_id = request_id,
        .listener_lease_id = std.mem.readInt(u64, frame[9..17], .big),
        .revision = std.mem.readInt(u64, frame[17..25], .big),
        .code = code,
    };
}

pub fn encodeOpenInvite(buf: []u8, msg: OpenInvite) CodecError![]const u8 {
    if (msg.request_id == 0) return error.InvalidRequestId;
    if (msg.listener_lease_id == 0) return error.InvalidLeaseId;
    if (msg.invite_id == 0) return error.InvalidInviteId;
    if (msg.ttl_ms < min_invite_ttl_ms or msg.ttl_ms > max_invite_ttl_ms) return error.InvalidInviteTtl;
    if (isAllZero32(msg.claim_hash)) return error.InvalidFrame;
    const total: usize = if (msg.target_peer != null) open_invite_targeted_bytes else open_invite_base_bytes;
    if (buf.len < total) return error.BufferTooSmall;
    buf[0] = frame_ctrl_open_invite;
    std.mem.writeInt(u64, buf[1..9], msg.request_id, .big);
    std.mem.writeInt(u64, buf[9..17], msg.listener_lease_id, .big);
    std.mem.writeInt(u64, buf[17..25], msg.invite_id, .big);
    std.mem.writeInt(u32, buf[25..29], msg.ttl_ms, .big);
    buf[29] = if (msg.target_peer != null) invite_flag_targeted_repair else 0;
    @memcpy(buf[30..62], &msg.claim_hash);
    if (msg.target_peer) |tp| {
        @memcpy(buf[62..94], &tp.bytes);
    }
    return buf[0..total];
}

pub fn decodeOpenInvite(frame: []const u8) CodecError!OpenInvite {
    if (frame.len != open_invite_base_bytes and frame.len != open_invite_targeted_bytes) return error.InvalidFrame;
    if (frame[0] != frame_ctrl_open_invite) return error.InvalidFrame;
    const request_id = std.mem.readInt(u64, frame[1..9], .big);
    const lease_id = std.mem.readInt(u64, frame[9..17], .big);
    const invite_id = std.mem.readInt(u64, frame[17..25], .big);
    const ttl_ms = std.mem.readInt(u32, frame[25..29], .big);
    const flags = frame[29];
    if (request_id == 0) return error.InvalidRequestId;
    if (lease_id == 0) return error.InvalidLeaseId;
    if (invite_id == 0) return error.InvalidInviteId;
    if (ttl_ms < min_invite_ttl_ms or ttl_ms > max_invite_ttl_ms) return error.InvalidInviteTtl;
    if ((flags & ~invite_flag_targeted_repair) != 0) return error.InvalidFrame;
    const has_target = (flags & invite_flag_targeted_repair) != 0;
    if (has_target != (frame.len == open_invite_targeted_bytes)) return error.InvalidFrame;
    const claim_hash = frame[30..62].*;
    if (isAllZero32(claim_hash)) return error.InvalidFrame;
    return .{
        .request_id = request_id,
        .listener_lease_id = lease_id,
        .invite_id = invite_id,
        .ttl_ms = ttl_ms,
        .claim_hash = claim_hash,
        .target_peer = if (has_target) .{ .bytes = frame[62..94].* } else null,
    };
}

pub fn encodeInviteAck(buf: []u8, ack: InviteAck) CodecError![]const u8 {
    if (ack.request_id == 0) return error.InvalidRequestId;
    if (ack.listener_lease_id == 0) return error.InvalidLeaseId;
    if (ack.invite_id == 0) return error.InvalidInviteId;
    if (ack.effective_ttl_ms < min_invite_ttl_ms or ack.effective_ttl_ms > max_invite_ttl_ms) return error.InvalidInviteTtl;
    if (buf.len < invite_ack_frame_bytes) return error.BufferTooSmall;
    buf[0] = frame_ctrl_invite_ack;
    std.mem.writeInt(u64, buf[1..9], ack.request_id, .big);
    std.mem.writeInt(u64, buf[9..17], ack.listener_lease_id, .big);
    std.mem.writeInt(u64, buf[17..25], ack.invite_id, .big);
    std.mem.writeInt(u32, buf[25..29], ack.effective_ttl_ms, .big);
    return buf[0..invite_ack_frame_bytes];
}

pub fn decodeInviteAck(frame: []const u8) CodecError!InviteAck {
    if (frame.len != invite_ack_frame_bytes or frame[0] != frame_ctrl_invite_ack) return error.InvalidFrame;
    const request_id = std.mem.readInt(u64, frame[1..9], .big);
    const lease_id = std.mem.readInt(u64, frame[9..17], .big);
    const invite_id = std.mem.readInt(u64, frame[17..25], .big);
    const ttl_ms = std.mem.readInt(u32, frame[25..29], .big);
    if (request_id == 0) return error.InvalidRequestId;
    if (lease_id == 0) return error.InvalidLeaseId;
    if (invite_id == 0) return error.InvalidInviteId;
    if (ttl_ms < min_invite_ttl_ms or ttl_ms > max_invite_ttl_ms) return error.InvalidInviteTtl;
    return .{
        .request_id = request_id,
        .listener_lease_id = lease_id,
        .invite_id = invite_id,
        .effective_ttl_ms = ttl_ms,
    };
}

pub fn encodeCloseInvite(buf: []u8, msg: CloseInvite) CodecError![]const u8 {
    if (msg.request_id == 0) return error.InvalidRequestId;
    if (msg.listener_lease_id == 0) return error.InvalidLeaseId;
    if (msg.invite_id == 0) return error.InvalidInviteId;
    if (buf.len < close_invite_frame_bytes) return error.BufferTooSmall;
    buf[0] = frame_ctrl_close_invite;
    std.mem.writeInt(u64, buf[1..9], msg.request_id, .big);
    std.mem.writeInt(u64, buf[9..17], msg.listener_lease_id, .big);
    std.mem.writeInt(u64, buf[17..25], msg.invite_id, .big);
    return buf[0..close_invite_frame_bytes];
}

pub fn decodeCloseInvite(frame: []const u8) CodecError!CloseInvite {
    if (frame.len != close_invite_frame_bytes or frame[0] != frame_ctrl_close_invite) return error.InvalidFrame;
    const request_id = std.mem.readInt(u64, frame[1..9], .big);
    const lease_id = std.mem.readInt(u64, frame[9..17], .big);
    const invite_id = std.mem.readInt(u64, frame[17..25], .big);
    if (request_id == 0) return error.InvalidRequestId;
    if (lease_id == 0) return error.InvalidLeaseId;
    if (invite_id == 0) return error.InvalidInviteId;
    return .{
        .request_id = request_id,
        .listener_lease_id = lease_id,
        .invite_id = invite_id,
    };
}

pub fn encodeInviteClosed(buf: []u8, msg: InviteClosed) CodecError![]const u8 {
    if (msg.listener_lease_id == 0) return error.InvalidLeaseId;
    if (msg.invite_id == 0) return error.InvalidInviteId;
    if (buf.len < invite_closed_frame_bytes) return error.BufferTooSmall;
    buf[0] = frame_ctrl_invite_closed;
    std.mem.writeInt(u64, buf[1..9], msg.request_id, .big);
    std.mem.writeInt(u64, buf[9..17], msg.listener_lease_id, .big);
    std.mem.writeInt(u64, buf[17..25], msg.invite_id, .big);
    std.mem.writeInt(u16, buf[25..27], @intFromEnum(msg.reason), .big);
    return buf[0..invite_closed_frame_bytes];
}

pub fn decodeInviteClosed(frame: []const u8) CodecError!InviteClosed {
    if (frame.len != invite_closed_frame_bytes or frame[0] != frame_ctrl_invite_closed) return error.InvalidFrame;
    const request_id = std.mem.readInt(u64, frame[1..9], .big);
    const lease_id = std.mem.readInt(u64, frame[9..17], .big);
    const invite_id = std.mem.readInt(u64, frame[17..25], .big);
    const reason = InviteCloseReason.fromU16(std.mem.readInt(u16, frame[25..27], .big)) orelse return error.InvalidFrame;
    if (lease_id == 0) return error.InvalidLeaseId;
    if (invite_id == 0) return error.InvalidInviteId;
    return .{
        .request_id = request_id,
        .listener_lease_id = lease_id,
        .invite_id = invite_id,
        .reason = reason,
    };
}

pub fn encodeInviteClaimed(buf: []u8, msg: InviteClaimed) CodecError![]const u8 {
    if (msg.listener_lease_id == 0) return error.InvalidLeaseId;
    if (msg.invite_id == 0) return error.InvalidInviteId;
    if (!ws.isInviteRouteId(msg.dialer_route_id)) return error.InvalidFrame;
    if (buf.len < invite_claimed_frame_bytes) return error.BufferTooSmall;
    buf[0] = frame_ctrl_invite_claimed;
    std.mem.writeInt(u64, buf[1..9], msg.listener_lease_id, .big);
    std.mem.writeInt(u64, buf[9..17], msg.invite_id, .big);
    std.mem.writeInt(u64, buf[17..25], msg.dialer_route_id, .big);
    @memcpy(buf[25..57], &msg.dialer_peer.bytes);
    return buf[0..invite_claimed_frame_bytes];
}

pub fn decodeInviteClaimed(frame: []const u8) CodecError!InviteClaimed {
    if (frame.len != invite_claimed_frame_bytes or frame[0] != frame_ctrl_invite_claimed) return error.InvalidFrame;
    const lease_id = std.mem.readInt(u64, frame[1..9], .big);
    const invite_id = std.mem.readInt(u64, frame[9..17], .big);
    const route_id = std.mem.readInt(u64, frame[17..25], .big);
    if (lease_id == 0) return error.InvalidLeaseId;
    if (invite_id == 0) return error.InvalidInviteId;
    if (!ws.isInviteRouteId(route_id)) return error.InvalidFrame;
    return .{
        .listener_lease_id = lease_id,
        .invite_id = invite_id,
        .dialer_route_id = route_id,
        .dialer_peer = .{ .bytes = frame[25..57].* },
    };
}

pub fn encodeInviteClaimAck(buf: []u8, msg: InviteClaimAck) CodecError![]const u8 {
    if (msg.request_id == 0) return error.InvalidRequestId;
    if (msg.listener_lease_id == 0) return error.InvalidLeaseId;
    if (msg.invite_id == 0) return error.InvalidInviteId;
    if (!ws.isInviteRouteId(msg.dialer_route_id)) return error.InvalidFrame;
    if (buf.len < invite_claim_ack_frame_bytes) return error.BufferTooSmall;
    buf[0] = frame_ctrl_invite_claim_ack;
    std.mem.writeInt(u64, buf[1..9], msg.request_id, .big);
    std.mem.writeInt(u64, buf[9..17], msg.listener_lease_id, .big);
    std.mem.writeInt(u64, buf[17..25], msg.invite_id, .big);
    std.mem.writeInt(u64, buf[25..33], msg.dialer_route_id, .big);
    buf[33] = @intFromEnum(msg.action);
    return buf[0..invite_claim_ack_frame_bytes];
}

pub fn decodeInviteClaimAck(frame: []const u8) CodecError!InviteClaimAck {
    if (frame.len != invite_claim_ack_frame_bytes or frame[0] != frame_ctrl_invite_claim_ack) return error.InvalidFrame;
    const request_id = std.mem.readInt(u64, frame[1..9], .big);
    const lease_id = std.mem.readInt(u64, frame[9..17], .big);
    const invite_id = std.mem.readInt(u64, frame[17..25], .big);
    const route_id = std.mem.readInt(u64, frame[25..33], .big);
    const action = InviteClaimAction.fromU8(frame[33]) orelse return error.InvalidFrame;
    if (request_id == 0) return error.InvalidRequestId;
    if (lease_id == 0) return error.InvalidLeaseId;
    if (invite_id == 0) return error.InvalidInviteId;
    if (!ws.isInviteRouteId(route_id)) return error.InvalidFrame;
    return .{
        .request_id = request_id,
        .listener_lease_id = lease_id,
        .invite_id = invite_id,
        .dialer_route_id = route_id,
        .action = action,
    };
}

/// Decode any Relay -> Host control frame (`0x10`, `0x11`, `0x13`, `0x14`, `0x21`, `0x23`, `0x24`).
/// Explicitly rejects Host -> Relay (`0x12`, `0x20`, `0x22`, `0x25`), data frames (`0x01..0x04`),
/// and unknown opcodes.
pub fn decodeServerFrame(frame: []const u8) CodecError!ServerFrame {
    if (frame.len == 0) return error.InvalidFrame;
    return switch (frame[0]) {
        frame_ctrl_hello => .{ .hello = try decodeHello(frame) },
        frame_ctrl_bound => .{ .bound = try decodeBound(frame) },
        frame_ctrl_sync_ack => .{ .sync_ack = try decodeSyncAck(frame) },
        frame_ctrl_error => .{ .ctrl_error = try decodeControlError(frame) },
        frame_ctrl_invite_ack => .{ .invite_ack = try decodeInviteAck(frame) },
        frame_ctrl_invite_closed => .{ .invite_closed = try decodeInviteClosed(frame) },
        frame_ctrl_invite_claimed => .{ .invite_claimed = try decodeInviteClaimed(frame) },
        else => error.InvalidFrame,
    };
}

// ===========================================================================
// HTTP Upgrade Helpers for Control Channel & Scoped Managed Dialer
// ===========================================================================

/// Format HTTP/1.1 upgrade request for `octoii-relay-control.v1` (zero role header).
pub fn formatControlUpgradeRequest(
    buf: []u8,
    path: []const u8,
    host: []const u8,
    port: u16,
    ws_key: []const u8,
) ws.WsError![]const u8 {
    try ws.validatePath(path);
    try ws.validateHost(host);
    const is_ipv6_literal = std.mem.indexOfScalar(u8, host, ':') != null and host[0] != '[';
    var w: std.Io.Writer = .fixed(buf);
    w.print("GET {s} HTTP/1.1\r\nHost: ", .{path}) catch return error.BufferTooSmall;
    if (is_ipv6_literal) {
        w.print("[{s}]", .{host}) catch return error.BufferTooSmall;
    } else {
        w.writeAll(host) catch return error.BufferTooSmall;
    }
    if (port != 443) {
        w.print(":{d}", .{port}) catch return error.BufferTooSmall;
    }
    w.print(
        "\r\n" ++
            "Upgrade: websocket\r\n" ++
            "Connection: Upgrade\r\n" ++
            "Sec-WebSocket-Key: {s}\r\n" ++
            "Sec-WebSocket-Version: 13\r\n" ++
            "Sec-WebSocket-Protocol: " ++ control_subprotocol ++ "\r\n\r\n",
        .{ws_key},
    ) catch return error.BufferTooSmall;
    return w.buffered();
}

/// Validate HTTP/1.1 101 response for `octoii-relay-control.v1`.
/// Rejects `400` / `501` explicitly as `error.UnsupportedCapability` (never silent static fallback),
/// `401` / `403` as `error.Unauthorized`, `409` as `error.DuplicateRegistration`, `503` as `error.RelayUnavailable`.
pub fn validateControlUpgradeResponse(
    header_block: []const u8,
    expected_accept: []const u8,
) (ws.WsError || error{UnsupportedCapability})!void {
    var lines = std.mem.splitSequence(u8, header_block, "\r\n");
    const status_line = lines.next() orelse return error.UpgradeRejected;

    if (!std.mem.startsWith(u8, status_line, "HTTP/1.1 ")) return error.UpgradeRejected;
    const rest = status_line["HTTP/1.1 ".len..];
    if (rest.len < 3) return error.UpgradeRejected;
    const code_str = rest[0..3];
    if (rest.len > 3 and rest[3] != ' ') return error.UpgradeRejected;

    if (!std.mem.eql(u8, code_str, "101")) {
        if (std.mem.eql(u8, code_str, "501") or std.mem.eql(u8, code_str, "400")) return error.UnsupportedCapability;
        if (std.mem.eql(u8, code_str, "401") or std.mem.eql(u8, code_str, "403")) return error.Unauthorized;
        if (std.mem.eql(u8, code_str, "409")) return error.DuplicateRegistration;
        if (std.mem.eql(u8, code_str, "503")) return error.RelayUnavailable;
        return error.UpgradeRejected;
    }

    var got_upgrade = false;
    var got_connection = false;
    var got_accept = false;
    var proto_count: usize = 0;

    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "Upgrade")) {
            if (std.ascii.eqlIgnoreCase(val, "websocket")) got_upgrade = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Connection")) {
            var toks = std.mem.splitScalar(u8, val, ',');
            while (toks.next()) |tok| {
                if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, tok, " \t"), "upgrade")) {
                    got_connection = true;
                }
            }
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Accept")) {
            if (std.mem.eql(u8, val, expected_accept)) got_accept = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Protocol")) {
            var toks = std.mem.splitScalar(u8, val, ',');
            while (toks.next()) |raw_tok| {
                const tok = std.mem.trim(u8, raw_tok, " \t");
                if (tok.len == 0 or !std.mem.eql(u8, tok, control_subprotocol)) {
                    return error.UnsupportedCapability;
                }
                proto_count += 1;
            }
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Extensions")) {
            if (val.len > 0) return error.UpgradeRejected;
        }
    }

    if (!got_upgrade or !got_connection or !got_accept) return error.UpgradeRejected;
    if (proto_count != 1) return error.UnsupportedCapability;
}

// ===========================================================================
// Shared Golden Wire Vectors (Bit-Identical with Go Relay `relay/control_test.go`)
// ===========================================================================
// Let:
//   K1 = 00 01 02 ... 1f (32 bytes ascending)
//   K2 = 10 11 12 ... 2f (32 bytes ascending, K1 < K2)
//   N  = a0 a1 a2 ... bf (32-byte binding nonce)
//   Q  = 00 00 00 00 00 00 00 09 (request_id = 9)
//   L  = 00 00 00 00 00 00 00 2a (listener_lease_id = 42)
//   V  = 00 00 00 00 00 00 00 07 (revision = 7)

test "relay_control shared golden vectors match RFC-0004 F1 wire layout" {
    var k1_bytes: [32]u8 = undefined;
    var k2_bytes: [32]u8 = undefined;
    var nonce: [32]u8 = undefined;
    for (0..32) |i| {
        k1_bytes[i] = @intCast(i);
        k2_bytes[i] = @intCast(0x10 + i);
        nonce[i] = @intCast(0xa0 + i);
    }
    const k1: PeerId = .{ .bytes = k1_bytes };
    const k2: PeerId = .{ .bytes = k2_bytes };

    var buf: [256]u8 = undefined;

    // 1. 0x10 CTRL_HELLO (41 bytes): 10 | 00000003 | 00000080 | N(32)
    const hello_wire = try encodeHello(&buf, .{
        .flags = cap_required_f1,
        .max_contacts = default_max_contacts_per_host,
        .binding_nonce = nonce,
    });
    try std.testing.expectEqual(@as(usize, 41), hello_wire.len);
    var exp_hello: [41]u8 = undefined;
    exp_hello[0] = 0x10;
    @memcpy(exp_hello[1..5], &[_]u8{ 0x00, 0x00, 0x00, 0x03 });
    @memcpy(exp_hello[5..9], &[_]u8{ 0x00, 0x00, 0x00, 0x80 });
    @memcpy(exp_hello[9..41], &nonce);
    try std.testing.expectEqualSlices(u8, &exp_hello, hello_wire);
    const dec_hello = (try decodeServerFrame(hello_wire)).hello;
    try std.testing.expect(dec_hello.supportsF1());
    try std.testing.expectEqual(@as(u32, 128), dec_hello.max_contacts);
    try std.testing.expectEqualSlices(u8, &nonce, &dec_hello.binding_nonce);

    // 2. 0x11 CTRL_BOUND (9 bytes): 11 | 000000000000002a
    const bound_wire = try encodeBound(&buf, 42);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x11, 0, 0, 0, 0, 0, 0, 0, 0x2a }, bound_wire);
    try std.testing.expectEqual(@as(u64, 42), (try decodeServerFrame(bound_wire)).bound.listener_lease_id);

    // 3. 0x12 CTRL_SYNC_CONTACTS empty (27 bytes): 12 | Q(8) | L(8) | V(8) | 0000
    const sync0_wire = try encodeSyncContacts(&buf, 9, 42, 7, &.{});
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0x12, 0, 0, 0, 0, 0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0x07, 0x00, 0x00 },
        sync0_wire,
    );
    const dec_sync0 = try decodeSyncContacts(sync0_wire);
    try std.testing.expectEqual(@as(u64, 9), dec_sync0.request_id);
    try std.testing.expectEqual(@as(u64, 42), dec_sync0.listener_lease_id);
    try std.testing.expectEqual(@as(u64, 7), dec_sync0.revision);
    try std.testing.expectEqual(@as(u16, 0), dec_sync0.contact_count);

    // 4. 0x12 CTRL_SYNC_CONTACTS 2 contacts (91 bytes): 12 | Q(8) | L(8) | V(8) | 0002 | K1(32) | K2(32)
    const sync2_wire = try encodeSyncContacts(&buf, 9, 42, 7, &.{ k1, k2 });
    try std.testing.expectEqual(@as(usize, 91), sync2_wire.len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x12, 0, 0, 0, 0, 0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0x07, 0x00, 0x02 }, sync2_wire[0..27]);
    try std.testing.expectEqualSlices(u8, &k1_bytes, sync2_wire[27..59]);
    try std.testing.expectEqualSlices(u8, &k2_bytes, sync2_wire[59..91]);
    const dec_sync2 = try decodeSyncContacts(sync2_wire);
    try std.testing.expectEqual(@as(u64, 9), dec_sync2.request_id);
    try std.testing.expect(dec_sync2.contactAt(0).eql(k1));
    try std.testing.expect(dec_sync2.contactAt(1).eql(k2));

    // 5. 0x13 CTRL_SYNC_ACK (27 bytes): 13 | Q(8) | L(8) | V(8) | 0002
    const ack_wire = try encodeSyncAck(&buf, .{ .request_id = 9, .listener_lease_id = 42, .applied_revision = 7, .contact_count = 2 });
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0x13, 0, 0, 0, 0, 0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0x07, 0x00, 0x02 },
        ack_wire,
    );
    const dec_ack = (try decodeServerFrame(ack_wire)).sync_ack;
    try std.testing.expectEqual(@as(u64, 9), dec_ack.request_id);
    try std.testing.expectEqual(@as(u64, 42), dec_ack.listener_lease_id);
    try std.testing.expectEqual(@as(u64, 7), dec_ack.applied_revision);
    try std.testing.expectEqual(@as(u16, 2), dec_ack.contact_count);

    // 6. 0x14 CTRL_ERROR (27 bytes): 14 | Q(8) | L(8) | V(8) | 0004 (conflicting_revision)
    const err_wire = try encodeControlError(&buf, .{ .request_id = 9, .listener_lease_id = 42, .revision = 7, .code = .conflicting_revision });
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{ 0x14, 0, 0, 0, 0, 0, 0, 0, 0x09, 0, 0, 0, 0, 0, 0, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0x07, 0x00, 0x04 },
        err_wire,
    );
    const dec_err = (try decodeServerFrame(err_wire)).ctrl_error;
    try std.testing.expectEqual(@as(u64, 9), dec_err.request_id);
    try std.testing.expectEqual(ControlErrorCode.conflicting_revision, dec_err.code);
}

test "relay_control rejects malformed, unsorted, duplicate, zero-request-id, wrong-direction, and static-only upgrade responses" {
    const k1: PeerId = .{ .bytes = @splat(0x11) };
    const k2: PeerId = .{ .bytes = @splat(0x22) };
    var buf: [256]u8 = undefined;

    // Zero request_id / zero lease / zero revision / unsorted / duplicate contacts rejected.
    try std.testing.expectError(error.InvalidLeaseId, encodeBound(&buf, 0));
    try std.testing.expectError(error.InvalidRequestId, encodeSyncContacts(&buf, 0, 1, 1, &.{}));
    try std.testing.expectError(error.InvalidLeaseId, encodeSyncContacts(&buf, 1, 0, 1, &.{}));
    try std.testing.expectError(error.InvalidRevision, encodeSyncContacts(&buf, 1, 1, 0, &.{}));
    try std.testing.expectError(error.InvalidRequestId, encodeSyncAck(&buf, .{ .request_id = 0, .listener_lease_id = 1, .applied_revision = 1, .contact_count = 0 }));
    try std.testing.expectError(error.InvalidRequestId, encodeControlError(&buf, .{ .request_id = 0, .listener_lease_id = 1, .revision = 1, .code = .rate_limited }));
    try std.testing.expectError(error.UnsortedOrDuplicateContacts, encodeSyncContacts(&buf, 1, 1, 1, &.{ k2, k1 }));
    try std.testing.expectError(error.UnsortedOrDuplicateContacts, encodeSyncContacts(&buf, 1, 1, 1, &.{ k1, k1 }));

    // Server frame decoder rejects Host->Relay 0x12, Relay v1 data opcodes 0x01..0x04, zero request_id, and unknown error codes.
    const sync_wire = try encodeSyncContacts(&buf, 1, 1, 1, &.{k1});
    try std.testing.expectError(error.InvalidFrame, decodeServerFrame(sync_wire));
    try std.testing.expectError(error.InvalidFrame, decodeServerFrame(&[_]u8{ 0x01, 0, 0, 0, 0, 0, 0, 0, 0 }));
    try std.testing.expectError(error.InvalidRequestId, decodeServerFrame(&[_]u8{ 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0x00, 0x07 }));
    try std.testing.expectError(error.InvalidFrame, decodeServerFrame(&[_]u8{ 0x14, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0x99, 0x99 }));

    // Control upgrade response validation rejects static-only 501/400 and missing/wrong subprotocol as UnsupportedCapability.
    const accept = ws.computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==");
    try std.testing.expectError(error.UnsupportedCapability, validateControlUpgradeResponse("HTTP/1.1 501 Not Implemented\r\n", &accept));
    try std.testing.expectError(error.UnsupportedCapability, validateControlUpgradeResponse("HTTP/1.1 400 Bad Request\r\n", &accept));
    try std.testing.expectError(error.Unauthorized, validateControlUpgradeResponse("HTTP/1.1 403 Forbidden\r\n", &accept));
    try std.testing.expectError(error.DuplicateRegistration, validateControlUpgradeResponse("HTTP/1.1 409 Conflict\r\n", &accept));

    var hdr_buf: [512]u8 = undefined;
    const wrong_proto = try std.fmt.bufPrint(&hdr_buf, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: octoii-relay.v1\r\n", .{accept});
    try std.testing.expectError(error.UnsupportedCapability, validateControlUpgradeResponse(wrong_proto, &accept));

    const ok_proto = try std.fmt.bufPrint(&hdr_buf, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\nSec-WebSocket-Protocol: octoii-relay-control.v1\r\n", .{accept});
    try validateControlUpgradeResponse(ok_proto, &accept);
}

test "relay_control shared golden vectors match RFC-0004 F2 invite wire layout" {
    var secret: [32]u8 = undefined;
    var k1_bytes: [32]u8 = undefined;
    for (0..32) |i| {
        secret[i] = @intCast(0xc0 + i);
        k1_bytes[i] = @intCast(i);
    }
    const k1: PeerId = .{ .bytes = k1_bytes };
    const claim_hash = hashInviteClaimSecret(secret);
    try std.testing.expect(!isAllZero32(claim_hash));

    var buf: [256]u8 = undefined;

    // 1. 0x20 CTRL_OPEN_INVITE untargeted (62 bytes): 20 | Q=11 | L=42 | I=5 | ttl=30000 | flags=00 | hash(32)
    const open_wire = try encodeOpenInvite(&buf, .{
        .request_id = 11,
        .listener_lease_id = 42,
        .invite_id = 5,
        .ttl_ms = 30_000,
        .claim_hash = claim_hash,
        .target_peer = null,
    });
    try std.testing.expectEqual(@as(usize, 62), open_wire.len);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{
            0x20,
            0, 0, 0, 0, 0, 0, 0, 0x0b,
            0, 0, 0, 0, 0, 0, 0, 0x2a,
            0, 0, 0, 0, 0, 0, 0, 0x05,
            0x00, 0x00, 0x75, 0x30,
            0x00,
        },
        open_wire[0..30],
    );
    try std.testing.expectEqualSlices(u8, &claim_hash, open_wire[30..62]);
    const dec_open = try decodeOpenInvite(open_wire);
    try std.testing.expectEqual(@as(u64, 11), dec_open.request_id);
    try std.testing.expectEqual(@as(u64, 5), dec_open.invite_id);
    try std.testing.expectEqual(@as(u32, 30_000), dec_open.ttl_ms);
    try std.testing.expect(dec_open.target_peer == null);
    try std.testing.expectError(error.InvalidFrame, decodeServerFrame(open_wire));

    // 2. 0x20 CTRL_OPEN_INVITE targeted repair (94 bytes): flags=01 | hash(32) | K1(32)
    const open_t_wire = try encodeOpenInvite(&buf, .{
        .request_id = 12,
        .listener_lease_id = 42,
        .invite_id = 6,
        .ttl_ms = 15_000,
        .claim_hash = claim_hash,
        .target_peer = k1,
    });
    try std.testing.expectEqual(@as(usize, 94), open_t_wire.len);
    try std.testing.expectEqual(@as(u8, invite_flag_targeted_repair), open_t_wire[29]);
    try std.testing.expectEqualSlices(u8, &k1_bytes, open_t_wire[62..94]);
    const dec_open_t = try decodeOpenInvite(open_t_wire);
    try std.testing.expect(dec_open_t.target_peer.?.eql(k1));

    // 3. 0x21 CTRL_INVITE_ACK (29 bytes)
    const iack_wire = try encodeInviteAck(&buf, .{
        .request_id = 11,
        .listener_lease_id = 42,
        .invite_id = 5,
        .effective_ttl_ms = 30_000,
    });
    try std.testing.expectEqual(@as(usize, 29), iack_wire.len);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{
            0x21,
            0, 0, 0, 0, 0, 0, 0, 0x0b,
            0, 0, 0, 0, 0, 0, 0, 0x2a,
            0, 0, 0, 0, 0, 0, 0, 0x05,
            0x00, 0x00, 0x75, 0x30,
        },
        iack_wire,
    );
    const dec_iack = (try decodeServerFrame(iack_wire)).invite_ack;
    try std.testing.expectEqual(@as(u64, 5), dec_iack.invite_id);

    // 4. 0x22 CTRL_CLOSE_INVITE (25 bytes)
    const close_wire = try encodeCloseInvite(&buf, .{
        .request_id = 13,
        .listener_lease_id = 42,
        .invite_id = 5,
    });
    try std.testing.expectEqual(@as(usize, 25), close_wire.len);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{
            0x22,
            0, 0, 0, 0, 0, 0, 0, 0x0d,
            0, 0, 0, 0, 0, 0, 0, 0x2a,
            0, 0, 0, 0, 0, 0, 0, 0x05,
        },
        close_wire,
    );
    try std.testing.expectEqual(@as(u64, 13), (try decodeCloseInvite(close_wire)).request_id);
    try std.testing.expectError(error.InvalidFrame, decodeServerFrame(close_wire));

    // 5. 0x23 CTRL_INVITE_CLOSED (27 bytes)
    const closed_wire = try encodeInviteClosed(&buf, .{
        .request_id = 13,
        .listener_lease_id = 42,
        .invite_id = 5,
        .reason = .host_closed,
    });
    try std.testing.expectEqual(@as(usize, 27), closed_wire.len);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{
            0x23,
            0, 0, 0, 0, 0, 0, 0, 0x0d,
            0, 0, 0, 0, 0, 0, 0, 0x2a,
            0, 0, 0, 0, 0, 0, 0, 0x05,
            0x00, 0x01,
        },
        closed_wire,
    );
    const dec_closed = (try decodeServerFrame(closed_wire)).invite_closed;
    try std.testing.expectEqual(InviteCloseReason.host_closed, dec_closed.reason);

    // 6. 0x24 CTRL_INVITE_CLAIMED (57 bytes; invite route_id MUST set bit 63 route_id_invite_flag)
    const golden_invite_route_id: u64 = ws.route_id_invite_flag | 99;
    const claimed_wire = try encodeInviteClaimed(&buf, .{
        .listener_lease_id = 42,
        .invite_id = 5,
        .dialer_route_id = golden_invite_route_id,
        .dialer_peer = k1,
    });
    try std.testing.expectEqual(@as(usize, 57), claimed_wire.len);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{
            0x24,
            0, 0, 0, 0, 0, 0, 0, 0x2a,
            0, 0, 0, 0, 0, 0, 0, 0x05,
            0x80, 0, 0, 0, 0, 0, 0, 0x63,
        },
        claimed_wire[0..25],
    );
    try std.testing.expectEqualSlices(u8, &k1_bytes, claimed_wire[25..57]);
    const dec_claimed = (try decodeServerFrame(claimed_wire)).invite_claimed;
    try std.testing.expectEqual(golden_invite_route_id, dec_claimed.dialer_route_id);
    try std.testing.expect(dec_claimed.dialer_peer.eql(k1));

    // 7. 0x25 CTRL_INVITE_CLAIM_ACK (34 bytes; invite route_id MUST set bit 63 route_id_invite_flag)
    const cack_wire = try encodeInviteClaimAck(&buf, .{
        .request_id = 14,
        .listener_lease_id = 42,
        .invite_id = 5,
        .dialer_route_id = golden_invite_route_id,
        .action = .accept,
    });
    try std.testing.expectEqual(@as(usize, 34), cack_wire.len);
    try std.testing.expectEqualSlices(
        u8,
        &[_]u8{
            0x25,
            0, 0, 0, 0, 0, 0, 0, 0x0e,
            0, 0, 0, 0, 0, 0, 0, 0x2a,
            0, 0, 0, 0, 0, 0, 0, 0x05,
            0x80, 0, 0, 0, 0, 0, 0, 0x63,
            0x01,
        },
        cack_wire,
    );
    const dec_cack = try decodeInviteClaimAck(cack_wire);
    try std.testing.expectEqual(InviteClaimAction.accept, dec_cack.action);
    try std.testing.expectError(error.InvalidFrame, decodeServerFrame(cack_wire));

    // Negative invite route_id namespace checks: ordinary unflagged ID & bare flag (seq=0) rejected.
    try std.testing.expectError(error.InvalidFrame, encodeInviteClaimed(&buf, .{
        .listener_lease_id = 42,
        .invite_id = 5,
        .dialer_route_id = 99,
        .dialer_peer = k1,
    }));
    try std.testing.expectError(error.InvalidFrame, encodeInviteClaimed(&buf, .{
        .listener_lease_id = 42,
        .invite_id = 5,
        .dialer_route_id = ws.route_id_invite_flag,
        .dialer_peer = k1,
    }));
    try std.testing.expectError(error.InvalidFrame, encodeInviteClaimAck(&buf, .{
        .request_id = 14,
        .listener_lease_id = 42,
        .invite_id = 5,
        .dialer_route_id = 99,
        .action = .accept,
    }));
    var bad_claimed: [57]u8 = undefined;
    @memcpy(&bad_claimed, claimed_wire);
    bad_claimed[17] = 0x00;
    try std.testing.expectError(error.InvalidFrame, decodeInviteClaimed(&bad_claimed));
    var bad_cack: [34]u8 = undefined;
    @memcpy(&bad_cack, cack_wire);
    bad_cack[25] = 0x00;
    try std.testing.expectError(error.InvalidFrame, decodeInviteClaimAck(&bad_cack));

    // Negative F2 codec checks: zero TTL, > max TTL, zero claim hash, unknown flag bit, invalid claim action.
    try std.testing.expectError(error.InvalidInviteTtl, encodeOpenInvite(&buf, .{
        .request_id = 1,
        .listener_lease_id = 1,
        .invite_id = 1,
        .ttl_ms = 0,
        .claim_hash = claim_hash,
    }));
    try std.testing.expectError(error.InvalidInviteTtl, encodeOpenInvite(&buf, .{
        .request_id = 1,
        .listener_lease_id = 1,
        .invite_id = 1,
        .ttl_ms = max_invite_ttl_ms + 1,
        .claim_hash = claim_hash,
    }));
    try std.testing.expectError(error.InvalidFrame, encodeOpenInvite(&buf, .{
        .request_id = 1,
        .listener_lease_id = 1,
        .invite_id = 1,
        .ttl_ms = 1000,
        .claim_hash = @splat(0),
    }));
    var bad_flags: [62]u8 = undefined;
    @memcpy(&bad_flags, open_wire);
    bad_flags[29] = 0x02;
    try std.testing.expectError(error.InvalidFrame, decodeOpenInvite(&bad_flags));
    var bad_act: [34]u8 = undefined;
    @memcpy(&bad_act, cack_wire);
    bad_act[33] = 0x99;
    try std.testing.expectError(error.InvalidFrame, decodeInviteClaimAck(&bad_act));
}
