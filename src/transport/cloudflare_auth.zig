// Pure Cloudflare Durable Objects (DO) Relay interop wire codec and fixed-transcript
// Ed25519 application-layer authentication (`0x81`/`0x82`/`0x83`/`0x84`).
//
// Strictly opt-in (`RelayConfig.backend == .cloudflare`). Never exposes a generic
// signing API and never exports private key material; only signs the exact canonical
// `"octoii-net/cloudflare/auth/v1"` transcript using `bundle.pkey`.
const std = @import("std");
const identity = @import("../identity.zig");
const openssl = @import("openssl.zig");
const ws = @import("ws.zig");
const relay_control = @import("relay_control.zig");
const c = openssl.c;

const PeerId = identity.PeerId;
const CertBundle = openssl.CertBundle;

pub const auth_domain = "octoii-net/cloudflare/auth/v1";
pub const default_config_path = "/relay";

pub const frame_auth_challenge: u8 = 0x81;
pub const frame_auth_proof: u8 = 0x82;
pub const frame_deliver_credit: u8 = 0x83;
pub const frame_reg_error: u8 = 0x84;

pub const challenge_bytes: usize = 32;
pub const auth_challenge_frame_bytes: usize = 1 + challenge_bytes + 8; // 41
pub const auth_proof_frame_bytes: usize = 1 + 1 + 32 + 8 + 64; // 106
pub const deliver_credit_frame_bytes: usize = 1 + 8; // 9
pub const reg_error_frame_bytes: usize = 1 + 2; // 3
pub const host_path_bytes: usize = "/v1/hosts/".len + 64 + "/relay".len; // 80

pub const Role = enum(u8) {
    managed_listener = 0,
    scoped_dialer = 1,
    control = 2,
    invite_dialer = 3,

    pub fn subprotocol(self: Role) []const u8 {
        return switch (self) {
            .control => relay_control.control_subprotocol,
            .managed_listener, .scoped_dialer, .invite_dialer => ws.subprotocol,
        };
    }
};

pub const AuthChallenge = struct {
    challenge: [challenge_bytes]u8,
    deadline_ms: u64,
};

pub const AuthTranscriptParams = struct {
    path: []const u8,
    authority: []const u8,
    subprotocol: []const u8,
    role: Role,
    target_host: PeerId,
    challenge: [challenge_bytes]u8,
    device_peer_id: PeerId,
    deadline_ms: u64,
    context: [32]u8,
};

pub const SignProofInput = struct {
    path: []const u8,
    server_name: []const u8,
    port: u16,
    role: Role,
    target_host: PeerId,
    challenge: [challenge_bytes]u8,
    deadline_ms: u64,
    context: [32]u8,
};

/// Cloudflare DO backend fixes the request path to `/v1/hosts/<targetHex>/relay` derived
/// from the explicit target Host. Callers must leave `RelayConfig.path` at its default `"/relay"`.
pub fn validateConfigPath(path: []const u8) ws.WsError!void {
    if (!std.mem.eql(u8, path, default_config_path)) return error.InvalidConfig;
}

/// Format the fixed Cloudflare DO route path `/v1/hosts/<64-lower-hex>/relay`.
pub fn formatHostPath(out: *[host_path_bytes]u8, target_host: PeerId) []const u8 {
    var hex_buf: [64]u8 = undefined;
    const hex = relay_control.formatHex32Lower(target_host.bytes, &hex_buf);
    @memcpy(out[0.."/v1/hosts/".len], "/v1/hosts/");
    @memcpy(out["/v1/hosts/".len .. "/v1/hosts/".len + 64], hex);
    @memcpy(out["/v1/hosts/".len + 64 .. host_path_bytes], "/relay");
    return out[0..host_path_bytes];
}

/// Format canonical authority for the Cloudflare auth transcript:
/// ASCII-lowercased `server_name` + `:` + decimal `port`, ALWAYS including the port
/// (e.g. `localhost:9443`, `example.com:443`, `[::1]:9443`).
pub fn formatAuthority(out: []u8, server_name: []const u8, port: u16) ws.WsError![]const u8 {
    try ws.validateHost(server_name);
    if (port == 0) return error.InvalidConfig;
    const is_unbracketed_ipv6 = std.mem.indexOfScalar(u8, server_name, ':') != null and server_name[0] != '[';
    var w: std.Io.Writer = .fixed(out);
    if (is_unbracketed_ipv6) {
        w.writeByte('[') catch return error.BufferTooSmall;
    }
    for (server_name) |ch| {
        w.writeByte(std.ascii.toLower(ch)) catch return error.BufferTooSmall;
    }
    if (is_unbracketed_ipv6) {
        w.writeByte(']') catch return error.BufferTooSmall;
    }
    w.print(":{d}", .{port}) catch return error.BufferTooSmall;
    return w.buffered();
}

/// Decode server `0x81 || challenge(32) || deadlineMs(u64 BE)`.
/// Rejects wrong length, wrong opcode, all-zero challenge, and zero deadline.
pub fn decodeAuthChallenge(frame: []const u8) ws.WsError!AuthChallenge {
    if (frame.len != auth_challenge_frame_bytes or frame[0] != frame_auth_challenge) {
        return error.ProtocolError;
    }
    const challenge: [challenge_bytes]u8 = frame[1 .. 1 + challenge_bytes].*;
    if (relay_control.isAllZero32(challenge)) return error.ProtocolError;
    const deadline_ms = std.mem.readInt(u64, frame[1 + challenge_bytes .. auth_challenge_frame_bytes], .big);
    if (deadline_ms == 0) return error.ProtocolError;
    return .{
        .challenge = challenge,
        .deadline_ms = deadline_ms,
    };
}

/// Decode post-101 server `0x84 || httpEquivCode(u16 BE)`.
pub fn decodeRegError(frame: []const u8) ws.WsError!u16 {
    if (frame.len != reg_error_frame_bytes or frame[0] != frame_reg_error) {
        return error.ProtocolError;
    }
    return std.mem.readInt(u16, frame[1..3], .big);
}

/// Map a post-101 `0x84` HTTP-equivalent error code to the existing Relay error taxonomy.
/// Every code fails closed; unknown codes map to `error.UpgradeRejected`.
pub fn mapRegErrorCode(code: u16) ws.WsError {
    return switch (code) {
        401, 403 => error.Unauthorized,
        409 => error.DuplicateRegistration,
        501 => error.UnsupportedCapability,
        503 => error.RelayUnavailable,
        else => error.UpgradeRejected,
    };
}

/// Decode and map a post-101 `0x84` error frame; always returns an error (never approves).
pub fn decodeAndMapRegError(frame: []const u8) ws.WsError {
    const code = decodeRegError(frame) catch |err| return err;
    return mapRegErrorCode(code);
}

/// Encode client flow-control credit receipt `0x83 || cumulativeConsumedPayloadBytes(u64 BE)`.
/// Byte count covers ONLY consumed `0x03 DELIVER` payload bytes (excluding the 41-byte header).
pub fn encodeDeliverCredit(out: *[deliver_credit_frame_bytes]u8, consumed_payload_bytes: u64) []const u8 {
    out[0] = frame_deliver_credit;
    std.mem.writeInt(u64, out[1..9], consumed_payload_bytes, .big);
    return out[0..deliver_credit_frame_bytes];
}

/// Decode client flow-control credit receipt `0x83 || u64 BE` (used in tests).
pub fn decodeDeliverCredit(frame: []const u8) ws.WsError!u64 {
    if (frame.len != deliver_credit_frame_bytes or frame[0] != frame_deliver_credit) {
        return error.ProtocolError;
    }
    return std.mem.readInt(u64, frame[1..9], .big);
}

/// Extract the raw 32-byte Ed25519 public key from `bundle.pkey` via OpenSSL.
pub fn extractRawPublicKey(bundle: *const CertBundle) error{OpenSslError}!PeerId {
    var raw: [32]u8 = undefined;
    var raw_len: usize = raw.len;
    if (c.EVP_PKEY_get_raw_public_key(bundle.pkey, &raw, &raw_len) != 1 or raw_len != 32) {
        openssl.drainOpenSslErrors();
        return error.OpenSslError;
    }
    return .{ .bytes = raw };
}

fn writeLenPrefixedStr(w: *std.Io.Writer, s: []const u8) ws.WsError!void {
    if (s.len > std.math.maxInt(u16)) return error.InvalidConfig;
    var len_be: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_be, @intCast(s.len), .big);
    w.writeAll(&len_be) catch return error.BufferTooSmall;
    w.writeAll(s) catch return error.BufferTooSmall;
}

/// Build the exact canonical transcript signed by `0x82`:
///   len16("octoii-net/cloudflare/auth/v1") ||
///   len16(path) ||
///   len16(authority) ||
///   len16(subprotocol) ||
///   role(u8) || targetHost(32) || challenge(32) || devicePeerId(32) || deadlineMs(u64 BE) || context(32)
pub fn buildAuthTranscript(out: []u8, p: AuthTranscriptParams) ws.WsError![]const u8 {
    var w: std.Io.Writer = .fixed(out);
    try writeLenPrefixedStr(&w, auth_domain);
    try writeLenPrefixedStr(&w, p.path);
    try writeLenPrefixedStr(&w, p.authority);
    try writeLenPrefixedStr(&w, p.subprotocol);
    w.writeByte(@intFromEnum(p.role)) catch return error.BufferTooSmall;
    w.writeAll(&p.target_host.bytes) catch return error.BufferTooSmall;
    w.writeAll(&p.challenge) catch return error.BufferTooSmall;
    w.writeAll(&p.device_peer_id.bytes) catch return error.BufferTooSmall;
    var dl_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &dl_be, p.deadline_ms, .big);
    w.writeAll(&dl_be) catch return error.BufferTooSmall;
    w.writeAll(&p.context) catch return error.BufferTooSmall;
    return w.buffered();
}

/// Construct and sign a `0x82` Cloudflare DO auth proof frame over the fixed canonical
/// transcript using `bundle.pkey` (`EVP_PKEY_get_raw_public_key` + `EVP_DigestSign`).
/// Zeroes temporary transcript buffers before returning.
pub fn signAuthProof(
    bundle: *const CertBundle,
    input: SignProofInput,
) (ws.WsError || error{OpenSslError})![auth_proof_frame_bytes]u8 {
    const device_peer_id = try extractRawPublicKey(bundle);

    var authority_buf: [320]u8 = undefined;
    const authority = try formatAuthority(&authority_buf, input.server_name, input.port);

    var transcript_buf: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &transcript_buf);

    const transcript = try buildAuthTranscript(&transcript_buf, .{
        .path = input.path,
        .authority = authority,
        .subprotocol = input.role.subprotocol(),
        .role = input.role,
        .target_host = input.target_host,
        .challenge = input.challenge,
        .device_peer_id = device_peer_id,
        .deadline_ms = input.deadline_ms,
        .context = input.context,
    });

    const md_ctx = c.EVP_MD_CTX_new() orelse {
        openssl.drainOpenSslErrors();
        return error.OpenSslError;
    };
    defer c.EVP_MD_CTX_free(md_ctx);

    if (c.EVP_DigestSignInit(md_ctx, null, null, null, bundle.pkey) != 1) {
        openssl.drainOpenSslErrors();
        return error.OpenSslError;
    }

    var sig: [64]u8 = undefined;
    var sig_len: usize = sig.len;
    if (c.EVP_DigestSign(md_ctx, &sig, &sig_len, transcript.ptr, transcript.len) != 1 or sig_len != 64) {
        openssl.drainOpenSslErrors();
        return error.OpenSslError;
    }

    var out: [auth_proof_frame_bytes]u8 = undefined;
    out[0] = frame_auth_proof;
    out[1] = @intFromEnum(input.role);
    @memcpy(out[2..34], &device_peer_id.bytes);
    std.mem.writeInt(u64, out[34..42], input.deadline_ms, .big);
    @memcpy(out[42..106], &sig);
    return out;
}

/// Verify a `0x82` auth proof against an expected canonical transcript (test helper).
pub fn verifyAuthProofForTest(
    proof: []const u8,
    expected_path: []const u8,
    expected_authority: []const u8,
    expected_role: Role,
    expected_target_host: PeerId,
    expected_challenge: [challenge_bytes]u8,
    expected_deadline_ms: u64,
    expected_context: [32]u8,
) !PeerId {
    if (proof.len != auth_proof_frame_bytes or proof[0] != frame_auth_proof) {
        return error.ProtocolError;
    }
    if (proof[1] != @intFromEnum(expected_role)) return error.Unauthorized;
    const device_peer_id = PeerId{ .bytes = proof[2..34].* };
    const deadline_ms = std.mem.readInt(u64, proof[34..42], .big);
    if (deadline_ms != expected_deadline_ms) return error.Unauthorized;
    const sig = proof[42..106];

    var transcript_buf: [1024]u8 = undefined;
    const transcript = try buildAuthTranscript(&transcript_buf, .{
        .path = expected_path,
        .authority = expected_authority,
        .subprotocol = expected_role.subprotocol(),
        .role = expected_role,
        .target_host = expected_target_host,
        .challenge = expected_challenge,
        .device_peer_id = device_peer_id,
        .deadline_ms = expected_deadline_ms,
        .context = expected_context,
    });

    const pub_pkey = c.EVP_PKEY_new_raw_public_key(
        c.EVP_PKEY_ED25519,
        null,
        &device_peer_id.bytes,
        device_peer_id.bytes.len,
    ) orelse return error.OpenSslError;
    defer c.EVP_PKEY_free(pub_pkey);

    const md_ctx = c.EVP_MD_CTX_new() orelse return error.OpenSslError;
    defer c.EVP_MD_CTX_free(md_ctx);

    if (c.EVP_DigestVerifyInit(md_ctx, null, null, null, pub_pkey) != 1) {
        openssl.drainOpenSslErrors();
        return error.OpenSslError;
    }
    if (c.EVP_DigestVerify(md_ctx, sig.ptr, sig.len, transcript.ptr, transcript.len) != 1) {
        openssl.drainOpenSslErrors();
        return error.Unauthorized;
    }
    return device_peer_id;
}

// ===========================================================================
// Unit tests: wire codec, canonical transcript golden layout, and Ed25519 auth
// ===========================================================================

test "cloudflare_auth: path, authority, challenge, credit, and 0x84 error mapping" {
    try validateConfigPath("/relay");
    try std.testing.expectError(error.InvalidConfig, validateConfigPath("/"));
    try std.testing.expectError(error.InvalidConfig, validateConfigPath("/custom"));
    try std.testing.expectError(error.InvalidConfig, validateConfigPath("/v1/hosts/abc/relay"));

    const target = PeerId{ .bytes = .{
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    } };
    var path_buf: [host_path_bytes]u8 = undefined;
    const p = formatHostPath(&path_buf, target);
    try std.testing.expectEqualStrings(
        "/v1/hosts/00112233445566778899aabbccddeeff0123456789abcdeffedcba9876543210/relay",
        p,
    );

    var auth_buf: [128]u8 = undefined;
    try std.testing.expectEqualStrings("localhost:9443", try formatAuthority(&auth_buf, "LocalHost", 9443));
    try std.testing.expectEqualStrings("example.com:443", try formatAuthority(&auth_buf, "Example.COM", 443));
    try std.testing.expectEqualStrings("[::1]:9443", try formatAuthority(&auth_buf, "::1", 9443));
    try std.testing.expectEqualStrings("[::1]:443", try formatAuthority(&auth_buf, "[::1]", 443));
    try std.testing.expectError(error.InvalidConfig, formatAuthority(&auth_buf, "localhost", 0));

    // Valid 0x81 challenge
    var ch_frame: [auth_challenge_frame_bytes]u8 = undefined;
    ch_frame[0] = frame_auth_challenge;
    @memset(ch_frame[1..33], 0x5a);
    std.mem.writeInt(u64, ch_frame[33..41], 1_777_000_000_123, .big);
    const decoded = try decodeAuthChallenge(&ch_frame);
    try std.testing.expectEqual(@as(u64, 1_777_000_000_123), decoded.deadline_ms);
    const expected_ch: [32]u8 = @splat(0x5a);
    try std.testing.expectEqualSlices(u8, &expected_ch, &decoded.challenge);

    // Malformed 0x81 challenges
    try std.testing.expectError(error.ProtocolError, decodeAuthChallenge(ch_frame[0..40]));
    ch_frame[0] = 0x82;
    try std.testing.expectError(error.ProtocolError, decodeAuthChallenge(&ch_frame));
    ch_frame[0] = frame_auth_challenge;
    @memset(ch_frame[1..33], 0);
    try std.testing.expectError(error.ProtocolError, decodeAuthChallenge(&ch_frame));
    @memset(ch_frame[1..33], 0x5a);
    std.mem.writeInt(u64, ch_frame[33..41], 0, .big);
    try std.testing.expectError(error.ProtocolError, decodeAuthChallenge(&ch_frame));

    // 0x84 error mapping (all fail closed)
    const cases = [_]struct { code: u16, expected: ws.WsError }{
        .{ .code = 401, .expected = error.Unauthorized },
        .{ .code = 403, .expected = error.Unauthorized },
        .{ .code = 409, .expected = error.DuplicateRegistration },
        .{ .code = 501, .expected = error.UnsupportedCapability },
        .{ .code = 503, .expected = error.RelayUnavailable },
        .{ .code = 418, .expected = error.UpgradeRejected },
    };
    for (cases) |tc| {
        var f: [3]u8 = .{ frame_reg_error, 0, 0 };
        std.mem.writeInt(u16, f[1..3], tc.code, .big);
        try std.testing.expectEqual(tc.expected, decodeAndMapRegError(&f));
    }
    try std.testing.expectEqual(error.ProtocolError, decodeAndMapRegError(&.{ frame_reg_error, 0x01 }));
    try std.testing.expectEqual(error.ProtocolError, decodeAndMapRegError(&.{ 0x85, 0x01, 0x93 }));

    // 0x83 deliver credit round-trip
    var cr_buf: [deliver_credit_frame_bytes]u8 = undefined;
    const cr = encodeDeliverCredit(&cr_buf, 0x0102030405060708);
    try std.testing.expectEqual(@as(usize, 9), cr.len);
    try std.testing.expectEqual(@as(u8, frame_deliver_credit), cr[0]);
    try std.testing.expectEqual(@as(u64, 0x0102030405060708), try decodeDeliverCredit(cr));
    try std.testing.expectError(error.ProtocolError, decodeDeliverCredit(cr[0..8]));
}

test "cloudflare_auth: canonical transcript layout and Ed25519 sign/verify for all 4 roles + negatives" {
    const host_id = try identity.Identity.fromSeed(@splat(0x11));
    const dev_id = try identity.Identity.fromSeed(@splat(0x22));
    var dev_bundle = try openssl.createSelfSignedCert(dev_id, .{});
    defer dev_bundle.deinit();

    const extracted = try extractRawPublicKey(&dev_bundle);
    try std.testing.expect(extracted.eql(dev_id.peerId()));

    var path_buf: [host_path_bytes]u8 = undefined;
    const host_path = formatHostPath(&path_buf, host_id.peerId());
    const challenge: [32]u8 = @splat(0x3c);
    const deadline_ms: u64 = 1_800_000_000_999;
    const bind_nonce: [32]u8 = @splat(0x7d);
    const claim_secret: [32]u8 = @splat(0x9e);
    const claim_hash = relay_control.hashInviteClaimSecret(claim_secret);

    const role_cases = [_]struct {
        role: Role,
        context: [32]u8,
        expected_subproto: []const u8,
        server_name: []const u8,
        port: u16,
        expected_authority: []const u8,
    }{
        .{
            .role = .managed_listener,
            .context = bind_nonce,
            .expected_subproto = ws.subprotocol,
            .server_name = "LocalHost",
            .port = 9443,
            .expected_authority = "localhost:9443",
        },
        .{
            .role = .scoped_dialer,
            .context = @splat(0),
            .expected_subproto = ws.subprotocol,
            .server_name = "Relay.Example.COM",
            .port = 443,
            .expected_authority = "relay.example.com:443",
        },
        .{
            .role = .control,
            .context = @splat(0),
            .expected_subproto = relay_control.control_subprotocol,
            .server_name = "Example.COM",
            .port = 443,
            .expected_authority = "example.com:443",
        },
        .{
            .role = .invite_dialer,
            .context = claim_hash,
            .expected_subproto = ws.subprotocol,
            .server_name = "127.0.0.1",
            .port = 8787,
            .expected_authority = "127.0.0.1:8787",
        },
    };

    for (role_cases) |rc| {
        // Verify exact byte-by-byte canonical transcript layout.
        var tbuf: [1024]u8 = undefined;
        const t = try buildAuthTranscript(&tbuf, .{
            .path = host_path,
            .authority = rc.expected_authority,
            .subprotocol = rc.expected_subproto,
            .role = rc.role,
            .target_host = host_id.peerId(),
            .challenge = challenge,
            .device_peer_id = dev_id.peerId(),
            .deadline_ms = deadline_ms,
            .context = rc.context,
        });
        const expected_len = (2 + auth_domain.len) + (2 + host_path.len) +
            (2 + rc.expected_authority.len) + (2 + rc.expected_subproto.len) +
            (1 + 32 + 32 + 32 + 8 + 32);
        try std.testing.expectEqual(expected_len, t.len);
        try std.testing.expectEqual(@as(u16, auth_domain.len), std.mem.readInt(u16, t[0..2], .big));
        try std.testing.expectEqualStrings(auth_domain, t[2 .. 2 + auth_domain.len]);

        // Sign & verify 0x82 proof.
        var proof = try signAuthProof(&dev_bundle, .{
            .path = host_path,
            .server_name = rc.server_name,
            .port = rc.port,
            .role = rc.role,
            .target_host = host_id.peerId(),
            .challenge = challenge,
            .deadline_ms = deadline_ms,
            .context = rc.context,
        });
        try std.testing.expectEqual(@as(usize, auth_proof_frame_bytes), proof.len);
        try std.testing.expectEqual(frame_auth_proof, proof[0]);
        try std.testing.expectEqual(@intFromEnum(rc.role), proof[1]);

        const verified_peer = try verifyAuthProofForTest(
            &proof,
            host_path,
            rc.expected_authority,
            rc.role,
            host_id.peerId(),
            challenge,
            deadline_ms,
            rc.context,
        );
        try std.testing.expect(verified_peer.eql(dev_id.peerId()));

        // Negative checks: cross-connection challenge, wrong authority, wrong target, wrong context, wrong role, tampered sig.
        var wrong_challenge = challenge;
        wrong_challenge[0] ^= 0xff;
        try std.testing.expectError(error.Unauthorized, verifyAuthProofForTest(
            &proof,
            host_path,
            rc.expected_authority,
            rc.role,
            host_id.peerId(),
            wrong_challenge,
            deadline_ms,
            rc.context,
        ));
        try std.testing.expectError(error.Unauthorized, verifyAuthProofForTest(
            &proof,
            host_path,
            "evil.example.com:443",
            rc.role,
            host_id.peerId(),
            challenge,
            deadline_ms,
            rc.context,
        ));
        try std.testing.expectError(error.Unauthorized, verifyAuthProofForTest(
            &proof,
            host_path,
            rc.expected_authority,
            rc.role,
            dev_id.peerId(),
            challenge,
            deadline_ms,
            rc.context,
        ));
        var wrong_ctx = rc.context;
        wrong_ctx[31] ^= 0x01;
        try std.testing.expectError(error.Unauthorized, verifyAuthProofForTest(
            &proof,
            host_path,
            rc.expected_authority,
            rc.role,
            host_id.peerId(),
            challenge,
            deadline_ms,
            wrong_ctx,
        ));
        const other_role: Role = if (rc.role == .control) .scoped_dialer else .control;
        try std.testing.expectError(error.Unauthorized, verifyAuthProofForTest(
            &proof,
            host_path,
            rc.expected_authority,
            other_role,
            host_id.peerId(),
            challenge,
            deadline_ms,
            rc.context,
        ));
        proof[105] ^= 0x01;
        try std.testing.expectError(error.Unauthorized, verifyAuthProofForTest(
            &proof,
            host_path,
            rc.expected_authority,
            rc.role,
            host_id.peerId(),
            challenge,
            deadline_ms,
            rc.context,
        ));
    }
}
