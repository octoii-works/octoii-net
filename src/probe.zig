//! Zero-I/O RFC 8489 STUN Binding probe codec for authenticated UDP path
//! validation and QUIC minimum-MTU (1200 B) verification.
//!
//! Wire subset:
//! - Binding Request (0x0001): PADDING (0x0026) + MESSAGE-INTEGRITY-SHA256 (0x001C, 32 B)
//! - Binding Success (0x0101): XOR-MAPPED-ADDRESS (0x0020, IPv4/IPv6) + PADDING (0x0026)
//!   + MESSAGE-INTEGRITY-SHA256 (0x001C, 32 B)
//!
//! Both directions are fixed at `size` (1200) bytes to prevent amplification and
//! validate RFC 9000 minimum QUIC datagram MTU. No identity material is placed on
//! the wire; only the peer-observed address appears in XOR-MAPPED-ADDRESS.

const std = @import("std");
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const size = 1200;
pub const Tx = [12]u8;
pub const Key = [32]u8;

pub const Message = struct {
    tx: Tx,
    kind: enum { request, success },
};

const header_len: usize = 20;
const body_len: u16 = size - header_len;
const magic_cookie: u32 = 0x2112A442;
const magic_cookie_bytes: [4]u8 = .{ 0x21, 0x12, 0xA4, 0x42 };

const msg_type_binding_request: u16 = 0x0001;
const msg_type_binding_success: u16 = 0x0101;

const attr_message_integrity_sha256: u16 = 0x001C;
const attr_xor_mapped_address: u16 = 0x0020;
const attr_padding: u16 = 0x0026;

const family_ipv4: u8 = 0x01;
const family_ipv6: u8 = 0x02;

const mi_value_len: usize = HmacSha256.mac_length; // 32 bytes
const mi_tlv_len: usize = 4 + mi_value_len; // 36 bytes
const mi_offset: usize = size - mi_tlv_len; // 1164

comptime {
    std.debug.assert(size > header_len + mi_tlv_len + 24 + 4);
    std.debug.assert((size - header_len) % 4 == 0);
    std.debug.assert(mi_value_len == 32);
}

/// Encode a 1200-byte RFC 8489 STUN Binding Request authenticated with
/// MESSAGE-INTEGRITY-SHA256 (32 bytes) and zero-filled PADDING.
pub fn request(out: *[size]u8, tx: Tx, key: Key) void {
    @memset(out, 0);
    writeHeader(out, msg_type_binding_request, body_len, tx);

    // PADDING fills all bytes between header and MESSAGE-INTEGRITY-SHA256.
    const pad_val_len: u16 = @intCast(mi_offset - header_len - 4);
    writeAttrHeader(out[header_len..], attr_padding, pad_val_len);

    writeIntegritySha256(out, mi_offset, key);
}

/// Encode a 1200-byte RFC 8489 STUN Binding Success Response containing
/// XOR-MAPPED-ADDRESS (IPv4 or IPv6), zero-filled PADDING, and
/// MESSAGE-INTEGRITY-SHA256 (32 bytes).
pub fn success(out: *[size]u8, tx: Tx, key: Key, from: std.Io.net.IpAddress) void {
    @memset(out, 0);
    writeHeader(out, msg_type_binding_success, body_len, tx);

    const xma_end = writeXorMappedAddress(out[header_len..], tx, from) + header_len;

    // PADDING fills all bytes between XOR-MAPPED-ADDRESS and MESSAGE-INTEGRITY-SHA256.
    const pad_val_len: u16 = @intCast(mi_offset - xma_end - 4);
    writeAttrHeader(out[xma_end..], attr_padding, pad_val_len);

    writeIntegritySha256(out, mi_offset, key);
}

/// Fast non-cryptographic packet classifier for UDP socket demultiplexing.
/// Returns `true` only for exact-size (1200 B) STUN Binding Request/Success
/// frames carrying the RFC 8489 magic cookie and matching header length.
/// Classification alone never authorizes a route change.
pub fn isProbe(data: []const u8) bool {
    if (data.len != size) return false;
    // Top 2 bits must be 00 per RFC 8489 §5 / RFC 7983 demux.
    if ((data[0] & 0xC0) != 0) return false;

    const msg_type = std.mem.readInt(u16, data[0..2], .big);
    if (msg_type != msg_type_binding_request and msg_type != msg_type_binding_success) {
        return false;
    }

    const msg_len = std.mem.readInt(u16, data[2..4], .big);
    if (msg_len != body_len) return false;

    return std.mem.eql(u8, data[4..8], &magic_cookie_bytes);
}

/// Parse the fixed profile and compare authentication tags in constant time.
/// Rejects any unauthenticated, malformed, duplicated, unknown, or trailing
/// attribute outside the minimal Binding Request / Success subset.
pub fn verify(data: []const u8, key: Key) ?Message {
    if (!isProbe(data)) return null;

    const msg_type = std.mem.readInt(u16, data[0..2], .big);
    const kind: @FieldType(Message, "kind") = switch (msg_type) {
        msg_type_binding_request => .request,
        msg_type_binding_success => .success,
        else => return null,
    };

    var offset: usize = header_len;
    var saw_xma = false;
    var saw_padding = false;
    var found_mi_offset: ?usize = null;

    while (offset < size) {
        if (size - offset < 4) return null;
        const attr_type = std.mem.readInt(u16, data[offset..][0..2], .big);
        const attr_len: usize = std.mem.readInt(u16, data[offset + 2 ..][0..2], .big);
        const padded_len = align4(attr_len);
        const tlv_len = 4 + padded_len;
        if (tlv_len > size - offset) return null;

        const val = data[offset + 4 .. offset + 4 + attr_len];
        switch (attr_type) {
            attr_xor_mapped_address => {
                if (kind != .success or saw_xma) return null;
                if (!validateXorMappedAddress(val)) return null;
                saw_xma = true;
            },
            attr_padding => {
                if (saw_padding) return null;
                saw_padding = true;
            },
            attr_message_integrity_sha256 => {
                // Full 32-byte HMAC-SHA256 only, and MUST be the final attribute
                // so no unauthenticated trailing bytes or attributes exist.
                if (attr_len != mi_value_len) return null;
                if (offset + tlv_len != size) return null;
                found_mi_offset = offset;
                offset += tlv_len;
                break;
            },
            else => return null,
        }

        offset += tlv_len;
    }

    if (offset != size) return null;
    const integrity_pos = found_mi_offset orelse return null;
    if (!saw_padding) return null;
    if (kind == .success and !saw_xma) return null;

    const expected_mac = computeIntegritySha256(data, integrity_pos, mi_value_len, key);
    const received_mac: *const [mi_value_len]u8 = data[integrity_pos + 4 ..][0..mi_value_len];
    if (!std.crypto.timing_safe.eql([mi_value_len]u8, expected_mac, received_mac.*)) {
        return null;
    }

    return .{
        .tx = data[8..20].*,
        .kind = kind,
    };
}

fn writeHeader(out: *[size]u8, msg_type: u16, msg_len: u16, tx: Tx) void {
    std.mem.writeInt(u16, out[0..2], msg_type, .big);
    std.mem.writeInt(u16, out[2..4], msg_len, .big);
    std.mem.writeInt(u32, out[4..8], magic_cookie, .big);
    @memcpy(out[8..20], &tx);
}

fn writeAttrHeader(dst: []u8, attr_type: u16, attr_len: u16) void {
    std.mem.writeInt(u16, dst[0..2], attr_type, .big);
    std.mem.writeInt(u16, dst[2..4], attr_len, .big);
}

fn writeXorMappedAddress(dst: []u8, tx: Tx, from: std.Io.net.IpAddress) usize {
    const cookie_hi: u16 = @intCast(magic_cookie >> 16);
    switch (from) {
        .ip4 => |ip4| {
            writeAttrHeader(dst, attr_xor_mapped_address, 8);
            dst[4] = 0x00;
            dst[5] = family_ipv4;
            std.mem.writeInt(u16, dst[6..8], ip4.port ^ cookie_hi, .big);
            for (0..4) |i| {
                dst[8 + i] = ip4.bytes[i] ^ magic_cookie_bytes[i];
            }
            return 12;
        },
        .ip6 => |ip6| {
            writeAttrHeader(dst, attr_xor_mapped_address, 20);
            dst[4] = 0x00;
            dst[5] = family_ipv6;
            std.mem.writeInt(u16, dst[6..8], ip6.port ^ cookie_hi, .big);
            for (0..4) |i| {
                dst[8 + i] = ip6.bytes[i] ^ magic_cookie_bytes[i];
            }
            for (0..12) |i| {
                dst[12 + i] = ip6.bytes[4 + i] ^ tx[i];
            }
            return 24;
        },
    }
}

fn validateXorMappedAddress(val: []const u8) bool {
    if (val.len < 4) return false;
    if (val[0] != 0x00) return false;
    return switch (val[1]) {
        family_ipv4 => val.len == 8,
        family_ipv6 => val.len == 20,
        else => false,
    };
}

/// Compute RFC 8489 §14.6 MESSAGE-INTEGRITY-SHA256 over `msg[0..integrity_offset]`,
/// adjusting the STUN header Message Length field to point to the end of the
/// MESSAGE-INTEGRITY-SHA256 attribute (`(integrity_offset - 20) + 4 + mac_len`).
fn computeIntegritySha256(msg: []const u8, integrity_offset: usize, mac_len: usize, key: Key) [mi_value_len]u8 {
    std.debug.assert(integrity_offset >= header_len);
    std.debug.assert(integrity_offset <= msg.len);
    const adjusted_len: u16 = @intCast((integrity_offset - header_len) + 4 + mac_len);
    var adjusted_len_be: [2]u8 = undefined;
    std.mem.writeInt(u16, &adjusted_len_be, adjusted_len, .big);

    var hmac = HmacSha256.init(&key);
    hmac.update(msg[0..2]);
    hmac.update(&adjusted_len_be);
    hmac.update(msg[4..integrity_offset]);
    var mac: [mi_value_len]u8 = undefined;
    hmac.final(&mac);
    return mac;
}

fn writeIntegritySha256(out: *[size]u8, integrity_offset: usize, key: Key) void {
    writeAttrHeader(out[integrity_offset..], attr_message_integrity_sha256, mi_value_len);
    const mac = computeIntegritySha256(out, integrity_offset, mi_value_len, key);
    @memcpy(out[integrity_offset + 4 ..][0..mi_value_len], &mac);
}

fn align4(len: usize) usize {
    return (len + 3) & ~@as(usize, 3);
}

test "round-trip binding request and IPv4/IPv6 binding success" {
    const key: Key = .{
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
    };
    const tx: Tx = .{ 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae };

    var req_buf: [size]u8 = @splat(0xAA);
    request(&req_buf, tx, key);
    try std.testing.expect(isProbe(&req_buf));
    const req_msg = verify(&req_buf, key) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(.request, req_msg.kind);
    try std.testing.expectEqualSlices(u8, &tx, &req_msg.tx);
    // Ensure padding bytes are zeroed (no caller buffer leakage).
    for (req_buf[header_len + 4 .. mi_offset]) |b| {
        try std.testing.expectEqual(@as(u8, 0), b);
    }

    var resp4_buf: [size]u8 = @splat(0xBB);
    const addr4 = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 32853 } };
    success(&resp4_buf, tx, key, addr4);
    try std.testing.expect(isProbe(&resp4_buf));
    const resp4_msg = verify(&resp4_buf, key) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(.success, resp4_msg.kind);
    try std.testing.expectEqualSlices(u8, &tx, &resp4_msg.tx);

    var resp6_buf: [size]u8 = @splat(0xCC);
    const addr6 = try std.Io.net.IpAddress.parseIp6("2001:db8:1234:5678:11:2233:4455:6677", 32853);
    success(&resp6_buf, tx, key, addr6);
    try std.testing.expect(isProbe(&resp6_buf));
    const resp6_msg = verify(&resp6_buf, key) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(.success, resp6_msg.kind);
    try std.testing.expectEqualSlices(u8, &tx, &resp6_msg.tx);
}

test "RFC 5769 §2.2 & §2.3 XOR-MAPPED-ADDRESS IPv4/IPv6 test vectors" {
    const tx: Tx = .{ 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae };
    const key: Key = @splat(0x42);

    // RFC 5769 §2.2: 192.0.2.1:32853 -> 00 20 00 08 00 01 a1 47 e1 12 a6 43
    var buf4: [size]u8 = undefined;
    const addr4 = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 32853 } };
    success(&buf4, tx, key, addr4);
    const expected_xma4 = [_]u8{
        0x00, 0x20, 0x00, 0x08,
        0x00, 0x01, 0xa1, 0x47,
        0xe1, 0x12, 0xa6, 0x43,
    };
    try std.testing.expectEqualSlices(u8, &expected_xma4, buf4[header_len .. header_len + expected_xma4.len]);

    // RFC 5769 §2.3: [2001:db8:1234:5678:11:2233:4455:6677]:32853
    var buf6: [size]u8 = undefined;
    const addr6 = try std.Io.net.IpAddress.parseIp6("2001:db8:1234:5678:11:2233:4455:6677", 32853);
    success(&buf6, tx, key, addr6);
    const expected_xma6 = [_]u8{
        0x00, 0x20, 0x00, 0x14,
        0x00, 0x02, 0xa1, 0x47,
        0x01, 0x13, 0xa9, 0xfa,
        0xa5, 0xd3, 0xf1, 0x79,
        0xbc, 0x25, 0xf4, 0xb5,
        0xbe, 0xd2, 0xb9, 0xd9,
    };
    try std.testing.expectEqualSlices(u8, &expected_xma6, buf6[header_len .. header_len + expected_xma6.len]);
}

test "RFC 8489 §14.6 MESSAGE-INTEGRITY-SHA256 length adjustment and HMAC-SHA256" {
    const key: Key = .{
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    };
    const tx: Tx = .{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c };

    // Cross-check generated request MAC directly against standalone HmacSha256.
    var req: [size]u8 = undefined;
    request(&req, tx, key);
    var direct_mac: [32]u8 = undefined;
    HmacSha256.create(&direct_mac, req[0..mi_offset], &key);
    try std.testing.expectEqualSlices(u8, &direct_mac, req[mi_offset + 4 .. size]);

    // Verify RFC 8489 §14.6 length adjustment when a trailing FINGERPRINT (8 B)
    // is present in the raw header length: HMAC must still hash the length
    // pointing to the end of MESSAGE-INTEGRITY-SHA256 (excluding FINGERPRINT).
    var with_fp: [size]u8 = undefined;
    @memset(&with_fp, 0);
    writeHeader(&with_fp, msg_type_binding_request, body_len, tx);
    const early_mi_offset = size - mi_tlv_len - 8;
    writeAttrHeader(with_fp[header_len..], attr_padding, @intCast(early_mi_offset - header_len - 4));
    writeAttrHeader(with_fp[early_mi_offset..], attr_message_integrity_sha256, mi_value_len);
    const mac = computeIntegritySha256(&with_fp, early_mi_offset, mi_value_len, key);
    @memcpy(with_fp[early_mi_offset + 4 ..][0..mi_value_len], &mac);
    // Append an 8-byte FINGERPRINT attribute (0x8028).
    writeAttrHeader(with_fp[size - 8 ..], 0x8028, 4);

    // Independently compute expected HMAC with adjusted header length (body_len - 8).
    var adjusted_copy: [early_mi_offset]u8 = with_fp[0..early_mi_offset].*;
    std.mem.writeInt(u16, adjusted_copy[2..4], body_len - 8, .big);
    var expected_fp_mac: [32]u8 = undefined;
    HmacSha256.create(&expected_fp_mac, &adjusted_copy, &key);
    try std.testing.expectEqualSlices(u8, &expected_fp_mac, &mac);

    // Strict verifier MUST reject trailing FINGERPRINT / extraneous attributes.
    try std.testing.expectEqual(@as(?Message, null), verify(&with_fp, key));
}

test "isProbe cleanly separates QUIC packets and malformed lengths from probes" {
    const key: Key = @splat(0x77);
    const tx: Tx = @splat(0x11);
    var pkt: [size]u8 = undefined;
    request(&pkt, tx, key);

    // QUIC Long Header (Initial: top bits 11xxxxxx) and Short Header (01xxxxxx).
    var quic_long: [size]u8 = pkt;
    quic_long[0] = 0xC0;
    try std.testing.expect(!isProbe(&quic_long));
    try std.testing.expectEqual(@as(?Message, null), verify(&quic_long, key));

    var quic_short: [size]u8 = pkt;
    quic_short[0] = 0x40;
    try std.testing.expect(!isProbe(&quic_short));
    try std.testing.expectEqual(@as(?Message, null), verify(&quic_short, key));

    // Wrong total length (too short / too long).
    try std.testing.expect(!isProbe(pkt[0 .. size - 1]));
    var oversized: [size + 4]u8 = @splat(0);
    @memcpy(oversized[0..size], &pkt);
    try std.testing.expect(!isProbe(&oversized));

    // Wrong STUN message type (Binding Indication 0x0011, Binding Error 0x0111).
    var indication = pkt;
    std.mem.writeInt(u16, indication[0..2], 0x0011, .big);
    try std.testing.expect(!isProbe(&indication));

    var err_resp = pkt;
    std.mem.writeInt(u16, err_resp[0..2], 0x0111, .big);
    try std.testing.expect(!isProbe(&err_resp));

    // Wrong magic cookie.
    var bad_cookie = pkt;
    bad_cookie[4] ^= 0x01;
    try std.testing.expect(!isProbe(&bad_cookie));

    // Wrong header length.
    var bad_len = pkt;
    std.mem.writeInt(u16, bad_len[2..4], body_len - 4, .big);
    try std.testing.expect(!isProbe(&bad_len));
}

test "verify rejects wrong key, tampering, missing/extra/malformed attributes" {
    const key: Key = @splat(0x55);
    const wrong_key: Key = @splat(0x56);
    const tx: Tx = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    const addr = std.Io.net.IpAddress{ .ip4 = .loopback(4433) };

    var req: [size]u8 = undefined;
    request(&req, tx, key);

    // Wrong key.
    try std.testing.expectEqual(@as(?Message, null), verify(&req, wrong_key));

    // Tampered transaction ID, padding byte, and MAC byte.
    for ([_]usize{ 8, header_len + 4, mi_offset + 4, size - 1 }) |idx| {
        var tampered = req;
        tampered[idx] ^= 0x01;
        try std.testing.expectEqual(@as(?Message, null), verify(&tampered, key));
    }

    // Request carrying XOR-MAPPED-ADDRESS (even if validly signed) must be rejected.
    var req_with_xma: [size]u8 = undefined;
    success(&req_with_xma, tx, key, addr);
    std.mem.writeInt(u16, req_with_xma[0..2], msg_type_binding_request, .big);
    writeIntegritySha256(&req_with_xma, mi_offset, key);
    try std.testing.expectEqual(@as(?Message, null), verify(&req_with_xma, key));

    // Success missing XOR-MAPPED-ADDRESS (even if validly signed) must be rejected.
    var succ_no_xma: [size]u8 = undefined;
    request(&succ_no_xma, tx, key);
    std.mem.writeInt(u16, succ_no_xma[0..2], msg_type_binding_success, .big);
    writeIntegritySha256(&succ_no_xma, mi_offset, key);
    try std.testing.expectEqual(@as(?Message, null), verify(&succ_no_xma, key));

    // Success with malformed XOR-MAPPED-ADDRESS (non-zero reserved byte or bad family).
    var bad_reserved: [size]u8 = undefined;
    success(&bad_reserved, tx, key, addr);
    bad_reserved[header_len + 4] = 0x01;
    writeIntegritySha256(&bad_reserved, mi_offset, key);
    try std.testing.expectEqual(@as(?Message, null), verify(&bad_reserved, key));

    var bad_family: [size]u8 = undefined;
    success(&bad_family, tx, key, addr);
    bad_family[header_len + 5] = 0x03;
    writeIntegritySha256(&bad_family, mi_offset, key);
    try std.testing.expectEqual(@as(?Message, null), verify(&bad_family, key));

    // Extraneous attribute (e.g., SOFTWARE 0x8022) even if validly signed must be rejected.
    var extra_attr: [size]u8 = @splat(0);
    writeHeader(&extra_attr, msg_type_binding_request, body_len, tx);
    writeAttrHeader(extra_attr[header_len..], 0x8022, 4); // SOFTWARE (4 bytes)
    const pad_start = header_len + 8;
    writeAttrHeader(extra_attr[pad_start..], attr_padding, @intCast(mi_offset - pad_start - 4));
    writeIntegritySha256(&extra_attr, mi_offset, key);
    try std.testing.expectEqual(@as(?Message, null), verify(&extra_attr, key));

    // Truncated MESSAGE-INTEGRITY-SHA256 (16 bytes instead of full 32 bytes) must be rejected.
    var trunc_mi: [size]u8 = @splat(0);
    writeHeader(&trunc_mi, msg_type_binding_request, body_len, tx);
    const trunc_mi_off = size - (4 + 16);
    writeAttrHeader(trunc_mi[header_len..], attr_padding, @intCast(trunc_mi_off - header_len - 4));
    writeAttrHeader(trunc_mi[trunc_mi_off..], attr_message_integrity_sha256, 16);
    const full_mac = computeIntegritySha256(&trunc_mi, trunc_mi_off, 16, key);
    @memcpy(trunc_mi[trunc_mi_off + 4 .. size], full_mac[0..16]);
    try std.testing.expectEqual(@as(?Message, null), verify(&trunc_mi, key));

    // Duplicate PADDING (even if validly signed) must be rejected.
    var dup_pad: [size]u8 = @splat(0);
    writeHeader(&dup_pad, msg_type_binding_request, body_len, tx);
    writeAttrHeader(dup_pad[header_len..], attr_padding, 4);
    const pad2_start = header_len + 8;
    writeAttrHeader(dup_pad[pad2_start..], attr_padding, @intCast(mi_offset - pad2_start - 4));
    writeIntegritySha256(&dup_pad, mi_offset, key);
    try std.testing.expectEqual(@as(?Message, null), verify(&dup_pad, key));

    // Unauthenticated packet (no MESSAGE-INTEGRITY-SHA256, only PADDING) must be rejected.
    var unauth: [size]u8 = @splat(0);
    writeHeader(&unauth, msg_type_binding_request, body_len, tx);
    writeAttrHeader(unauth[header_len..], attr_padding, body_len - 4);
    try std.testing.expectEqual(@as(?Message, null), verify(&unauth, key));
}
