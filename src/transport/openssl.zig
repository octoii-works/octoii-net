const std = @import("std");
const identity = @import("../identity.zig");
const PeerId = identity.PeerId;
const Identity = identity.Identity;

pub const c = @import("c_openssl");

/// Release OpenSSL thread-local state (`OPENSSL_thread_stop()`) before a pooled
/// detached worker thread exits or returns to `std.Io.Threaded`, preventing races
/// between glibc per-thread TLS destructors (`ossl_init_thread_stop`) and process-exit
/// `atexit(OPENSSL_cleanup)` during `exit_group(0)`. Safe to call repeatedly; any
/// subsequent OpenSSL call on a reused pooled thread lazily re-initializes TLS state.
pub fn threadStop() void {
    c.OPENSSL_thread_stop();
}

pub const Role = enum {
    client,
    server,
};

pub const CertFailure = enum {
    none,
    missing_cert,
    extra_chain_certs,
    invalid_time,
    ca_cert_forbidden,
    invalid_extensions,
    missing_key_usage,
    missing_ext_key_usage,
    unsupported_critical_extension,
    unsupported_key_type,
    not_self_signed,
    invalid_self_signature,
    identity_mismatch,
};

pub const CertSpec = struct {
    not_before_offset_sec: c_long = -300,
    not_after_offset_sec: c_long = 86400 * 365,
    is_ca: bool = false,
    include_digital_signature_ku: bool = true,
    eku: []const u8 = "serverAuth,clientAuth",
    add_unsupported_critical_ext: bool = false,
    tamper_signature: bool = false,
};

pub const CertBundle = struct {
    pkey: *c.EVP_PKEY,
    cert: *c.X509,

    pub fn deinit(self: *CertBundle) void {
        c.X509_free(self.cert);
        c.EVP_PKEY_free(self.pkey);
        self.* = undefined;
    }
};

pub const VerifyState = struct {
    role: Role,
    expected_peer_id: ?PeerId = null,
    verified_peer_id: ?PeerId = null,
    failure: CertFailure = .none,
};

pub const AlpnPolicy = struct {
    ctx: ?*anyopaque = null,
    match_fn: *const fn (ctx: ?*anyopaque, offered: []const u8) bool,
};

var ssl_ex_verify_idx: std.atomic.Value(c_int) = .init(-1);
var ssl_ex_direct_probe_cap_idx: std.atomic.Value(c_int) = .init(-1);

/// Experimental private-use TLS 1.3 extension ID (IANA Private Use 0xFF00..0xFFFF,
/// non-GREASE, outside 0xFF01 renegotiation_info and 0xFFA5 legacy QUIC draft TP).
/// Registered ONLY on opt-in experimental endpoints (`CtxOptions.enable_direct_probe_experimental`).
pub const direct_probe_cap_ext_type: c_uint = 0xFF62;
const direct_probe_cap_payload = [4]u8{ 'O', 'P', 0x01, 0x01 };

fn getDirectProbeCapExIdx() error{OpenSslError}!c_int {
    const existing = ssl_ex_direct_probe_cap_idx.load(.acquire);
    if (existing >= 0) return existing;
    const idx = c.SSL_get_ex_new_index(0, null, null, null, null);
    if (idx < 0) return error.OpenSslError;
    if (ssl_ex_direct_probe_cap_idx.cmpxchgStrong(-1, idx, .acq_rel, .acquire)) |actual| {
        return actual;
    }
    return idx;
}

fn directProbeCapAddCb(
    ssl: ?*c.SSL,
    _: c_uint,
    context: c_uint,
    out: [*c][*c]const u8,
    outlen: [*c]usize,
    _: ?*c.X509,
    _: usize,
    _: [*c]c_int,
    _: ?*anyopaque,
) callconv(.c) c_int {
    // RFC 8446 §4.2: server echoes EncryptedExtensions ONLY if client offered the extension.
    if ((context & c.SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS) != 0) {
        const s = ssl orelse return 0;
        if (!peerSupportsDirectProbe(s)) return 0;
    }
    out.* = &direct_probe_cap_payload;
    outlen.* = direct_probe_cap_payload.len;
    return 1;
}

fn directProbeCapParseCb(
    ssl: ?*c.SSL,
    _: c_uint,
    _: c_uint,
    in: [*c]const u8,
    inlen: usize,
    _: ?*c.X509,
    _: usize,
    _: [*c]c_int,
    _: ?*anyopaque,
) callconv(.c) c_int {
    // Soft-ignore unknown payloads on private-use extension ID rather than aborting TLS handshake.
    if (ssl == null or in == null or inlen != direct_probe_cap_payload.len) return 1;
    const wire = in[0..inlen];
    if (wire[0] == 'O' and wire[1] == 'P' and wire[2] == 0x01 and (wire[3] & 0x01) != 0) {
        const idx = ssl_ex_direct_probe_cap_idx.load(.acquire);
        if (idx >= 0) {
            _ = c.SSL_set_ex_data(ssl.?, idx, @ptrFromInt(1));
        }
    }
    return 1;
}

/// Returns `true` iff this QUIC connection explicitly negotiated ordinary Direct probe
/// responder capability with the remote peer during the TLS 1.3 handshake.
pub fn peerSupportsDirectProbe(ssl: *const c.SSL) bool {
    const idx = ssl_ex_direct_probe_cap_idx.load(.acquire);
    if (idx < 0) return false;
    return c.SSL_get_ex_data(@constCast(ssl), idx) != null;
}

pub fn getVerifyExDataIndex() error{OpenSslError}!c_int {
    const existing = ssl_ex_verify_idx.load(.acquire);
    if (existing >= 0) return existing;
    const idx = c.SSL_get_ex_new_index(0, null, null, null, null);
    if (idx < 0) return error.OpenSslError;
    if (ssl_ex_verify_idx.cmpxchgStrong(-1, idx, .acq_rel, .acquire)) |actual| {
        return actual;
    }
    return idx;
}

/// Generate a self-signed X.509 v3 Ed25519 leaf certificate per RFC 0001 §3.1.
pub fn createSelfSignedCert(id: Identity, spec: CertSpec) error{OpenSslError}!CertBundle {
    const pkey = c.EVP_PKEY_new_raw_private_key(
        c.EVP_PKEY_ED25519,
        null,
        &id.seed,
        id.seed.len,
    ) orelse return error.OpenSslError;
    errdefer c.EVP_PKEY_free(pkey);

    const cert = c.X509_new() orelse return error.OpenSslError;
    errdefer c.X509_free(cert);

    // X.509 v3 (version field is 0-indexed: 2 == v3).
    if (c.X509_set_version(cert, 2) != 1) return error.OpenSslError;
    if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 1) != 1) return error.OpenSslError;
    if (c.X509_gmtime_adj(c.X509_getm_notBefore(cert), spec.not_before_offset_sec) == null) return error.OpenSslError;
    if (c.X509_gmtime_adj(c.X509_getm_notAfter(cert), spec.not_after_offset_sec) == null) return error.OpenSslError;
    if (c.X509_set_pubkey(cert, pkey) != 1) return error.OpenSslError;

    const subject = c.X509_get_subject_name(cert) orelse return error.OpenSslError;
    if (c.X509_NAME_add_entry_by_txt(
        subject,
        "CN",
        c.MBSTRING_ASC,
        "octoii-endpoint",
        -1,
        -1,
        0,
    ) != 1) return error.OpenSslError;
    if (c.X509_set_issuer_name(cert, subject) != 1) return error.OpenSslError;

    var v3ctx: c.X509V3_CTX = std.mem.zeroes(c.X509V3_CTX);
    c.X509V3_set_ctx(&v3ctx, cert, cert, null, null, 0);

    try addExtension(cert, &v3ctx, c.NID_basic_constraints, if (spec.is_ca) "critical,CA:TRUE" else "critical,CA:FALSE");
    if (spec.include_digital_signature_ku) {
        try addExtension(cert, &v3ctx, c.NID_key_usage, "critical,digitalSignature");
    } else {
        try addExtension(cert, &v3ctx, c.NID_key_usage, "critical,keyEncipherment");
    }
    if (spec.eku.len > 0) {
        var eku_buf: [128]u8 = undefined;
        if (spec.eku.len >= eku_buf.len) return error.OpenSslError;
        @memcpy(eku_buf[0..spec.eku.len], spec.eku);
        eku_buf[spec.eku.len] = 0;
        try addExtension(cert, &v3ctx, c.NID_ext_key_usage, @ptrCast(&eku_buf));
    }
    if (spec.add_unsupported_critical_ext) {
        try addExtension(cert, &v3ctx, c.NID_subject_alt_name, "critical,DNS:unsupported.invalid");
    }

    // Ed25519 signs directly without a separate digest (md == null).
    if (c.X509_sign(cert, pkey, null) == 0) return error.OpenSslError;

    if (spec.tamper_signature) {
        // Alter serial number after signing to invalidate the self-signature.
        if (c.ASN1_INTEGER_set(c.X509_get_serialNumber(cert), 2) != 1) return error.OpenSslError;
    }

    return .{ .pkey = pkey, .cert = cert };
}

fn addExtension(cert: *c.X509, v3ctx: *c.X509V3_CTX, nid: c_int, value: [*:0]const u8) error{OpenSslError}!void {
    const ext = c.X509V3_EXT_conf_nid(null, v3ctx, nid, value) orelse return error.OpenSslError;
    defer c.X509_EXTENSION_free(ext);
    if (c.X509_add_ext(cert, ext, -1) != 1) return error.OpenSslError;
}

/// Strictly validate a peer leaf certificate against RFC 0001 §3.1 & §3.2.
/// Returns the extracted 32-byte Ed25519 PeerId on success.
pub fn validatePeerCert(
    cert: *c.X509,
    expected_peer_role: Role,
    expected_peer_id: ?PeerId,
) union(enum) { ok: PeerId, err: CertFailure } {
    // 1. Valid time interval: notBefore < now < notAfter.
    const not_before = c.X509_get0_notBefore(cert) orelse return .{ .err = .invalid_time };
    const not_after = c.X509_get0_notAfter(cert) orelse return .{ .err = .invalid_time };
    if (c.X509_cmp_current_time(not_before) >= 0) return .{ .err = .invalid_time };
    if (c.X509_cmp_current_time(not_after) <= 0) return .{ .err = .invalid_time };

    // 2. Parse extensions and enforce X.509 constraints.
    const ext_flags = c.X509_get_extension_flags(cert);
    if ((ext_flags & c.EXFLAG_INVALID) != 0) return .{ .err = .invalid_extensions };
    if ((ext_flags & c.EXFLAG_CA) != 0) return .{ .err = .ca_cert_forbidden };

    // Must explicitly carry digitalSignature Key Usage.
    if ((ext_flags & c.EXFLAG_KUSAGE) == 0) return .{ .err = .missing_key_usage };
    if ((c.X509_get_key_usage(cert) & c.KU_DIGITAL_SIGNATURE) == 0) return .{ .err = .missing_key_usage };

    // Must carry appropriate Extended Key Usage for peer's TLS role.
    if ((ext_flags & c.EXFLAG_XKUSAGE) == 0) return .{ .err = .missing_ext_key_usage };
    const required_xku: u32 = switch (expected_peer_role) {
        .server => c.XKU_SSL_SERVER,
        .client => c.XKU_SSL_CLIENT,
    };
    if ((c.X509_get_extended_key_usage(cert) & required_xku) == 0) return .{ .err = .missing_ext_key_usage };

    // Reject unsupported critical extensions.
    const ext_count = c.X509_get_ext_count(cert);
    if (ext_count < 0) return .{ .err = .invalid_extensions };
    var i: c_int = 0;
    while (i < ext_count) : (i += 1) {
        const ext = c.X509_get_ext(cert, i) orelse return .{ .err = .invalid_extensions };
        if (c.X509_EXTENSION_get_critical(ext) != 0) {
            const obj = c.X509_EXTENSION_get_object(ext) orelse return .{ .err = .unsupported_critical_extension };
            const nid = c.OBJ_obj2nid(obj);
            switch (nid) {
                c.NID_basic_constraints, c.NID_key_usage, c.NID_ext_key_usage => {},
                else => return .{ .err = .unsupported_critical_extension },
            }
        }
    }

    // 3. Extract Ed25519 subject public key (RFC 8410).
    const pubkey = c.X509_get0_pubkey(cert) orelse return .{ .err = .unsupported_key_type };
    if (c.EVP_PKEY_get_base_id(pubkey) != c.EVP_PKEY_ED25519) return .{ .err = .unsupported_key_type };

    var raw_key: [32]u8 = undefined;
    var raw_len: usize = raw_key.len;
    if (c.EVP_PKEY_get_raw_public_key(pubkey, &raw_key, &raw_len) != 1 or raw_len != 32) {
        return .{ .err = .unsupported_key_type };
    }

    // 4. Verify self-signed subject == issuer and self-signature.
    const subject = c.X509_get_subject_name(cert) orelse return .{ .err = .not_self_signed };
    const issuer = c.X509_get_issuer_name(cert) orelse return .{ .err = .not_self_signed };
    if (c.X509_NAME_cmp(subject, issuer) != 0) return .{ .err = .not_self_signed };
    if (c.X509_verify(cert, pubkey) != 1) return .{ .err = .invalid_self_signature };

    const peer_id = PeerId{ .bytes = raw_key };
    if (expected_peer_id) |expected| {
        if (!peer_id.eql(expected)) return .{ .err = .identity_mismatch };
    }
    return .{ .ok = peer_id };
}

fn certVerifyCallback(store_ctx: ?*c.X509_STORE_CTX, arg: ?*anyopaque) callconv(.c) c_int {
    const sctx = store_ctx orelse return 0;
    const state: *VerifyState = @ptrCast(@alignCast(arg orelse return 0));

    const cert = c.X509_STORE_CTX_get0_cert(sctx) orelse {
        state.failure = .missing_cert;
        c.X509_STORE_CTX_set_error(sctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    };

    // RFC 0001 §3.1: Each side presents a single self-signed X.509 leaf.
    if (c.X509_STORE_CTX_get0_untrusted(sctx)) |chain| {
        if (c.OPENSSL_sk_num(@ptrCast(chain)) > 1) {
            state.failure = .extra_chain_certs;
            c.X509_STORE_CTX_set_error(sctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        }
    }

    const expected_peer_role: Role = switch (state.role) {
        .client => .server,
        .server => .client,
    };

    switch (validatePeerCert(cert, expected_peer_role, state.expected_peer_id)) {
        .ok => |peer_id| {
            state.verified_peer_id = peer_id;
            state.failure = .none;
            return 1;
        },
        .err => |failure| {
            state.failure = failure;
            c.X509_STORE_CTX_set_error(sctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        },
    }
}

fn serverCertVerifyCallback(store_ctx: ?*c.X509_STORE_CTX, _: ?*anyopaque) callconv(.c) c_int {
    const sctx = store_ctx orelse return 0;
    const cert = c.X509_STORE_CTX_get0_cert(sctx) orelse {
        c.X509_STORE_CTX_set_error(sctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    };
    if (c.X509_STORE_CTX_get0_untrusted(sctx)) |chain| {
        if (c.OPENSSL_sk_num(@ptrCast(chain)) > 1) {
            c.X509_STORE_CTX_set_error(sctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        }
    }
    return switch (validatePeerCert(cert, .client, null)) {
        .ok => 1,
        .err => blk: {
            c.X509_STORE_CTX_set_error(sctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
            break :blk 0;
        },
    };
}

fn alpnSelectCallback(
    _: ?*c.SSL,
    out: [*c][*c]const u8,
    outlen: [*c]u8,
    in: [*c]const u8,
    inlen: c_uint,
    arg: ?*anyopaque,
) callconv(.c) c_int {
    const policy: *const AlpnPolicy = @ptrCast(@alignCast(arg orelse return c.SSL_TLSEXT_ERR_ALERT_FATAL));
    if (in == null or inlen == 0) return c.SSL_TLSEXT_ERR_ALERT_FATAL;

    const wire = in[0..inlen];
    var offset: usize = 0;
    while (offset < wire.len) {
        const proto_len = wire[offset];
        offset += 1;
        if (proto_len == 0 or offset + proto_len > wire.len) return c.SSL_TLSEXT_ERR_ALERT_FATAL;
        const offered = wire[offset .. offset + proto_len];
        if (policy.match_fn(policy.ctx, offered)) {
            out.* = offered.ptr;
            outlen.* = proto_len;
            return c.SSL_TLSEXT_ERR_OK;
        }
        offset += proto_len;
    }

    // RFC 0001 §3.3: No default handler or fallback protocol is allowed.
    return c.SSL_TLSEXT_ERR_ALERT_FATAL;
}

pub const CtxOptions = struct {
    require_hybrid_kex: bool = false,
    /// Experimental 0.6.2 opt-in only. Defaults to `false` (zero TLS extension changes).
    enable_direct_probe_experimental: bool = false,
};

fn parsePeerIdHex(ptr: [*c]const u8) ?PeerId {
    if (ptr == null) return null;
    const slice = std.mem.sliceTo(ptr, 0);
    if (slice.len != 64) return null;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, slice) catch return null;
    return .{ .bytes = out };
}

/// Stateless, thread-safe client certificate verification callback for a shared
/// `SSL_CTX` / `SSL_new_listener` client domain. Reads each connection's pinned
/// 32-byte Ed25519 `PeerId` from its local `X509_VERIFY_PARAM` (never sent on wire)
/// and records distinct `SSL_get_verify_result()` codes for identity mismatch vs
/// structural certificate invalidity.
fn sharedClientCertVerifyCallback(store_ctx: ?*c.X509_STORE_CTX, _: ?*anyopaque) callconv(.c) c_int {
    const sctx = store_ctx orelse return 0;
    const cert = c.X509_STORE_CTX_get0_cert(sctx) orelse {
        c.X509_STORE_CTX_set_error(sctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    };
    if (c.X509_STORE_CTX_get0_untrusted(sctx)) |chain| {
        if (c.OPENSSL_sk_num(@ptrCast(chain)) > 1) {
            c.X509_STORE_CTX_set_error(sctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        }
    }

    // Fail closed if per-connection expected peer pin was not configured.
    const param = c.X509_STORE_CTX_get0_param(sctx) orelse {
        c.X509_STORE_CTX_set_error(sctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    };
    const expected_peer = parsePeerIdHex(c.X509_VERIFY_PARAM_get0_host(param, 0)) orelse {
        c.X509_STORE_CTX_set_error(sctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    };

    return switch (validatePeerCert(cert, .server, expected_peer)) {
        .ok => 1,
        .err => |failure| blk: {
            const v_err: c_int = if (failure == .identity_mismatch)
                c.X509_V_ERR_HOSTNAME_MISMATCH
            else
                c.X509_V_ERR_APPLICATION_VERIFICATION;
            c.X509_STORE_CTX_set_error(sctx, v_err);
            break :blk 0;
        },
    };
}

/// Bind a pinned 32-byte Ed25519 `PeerId` locally to one QUIC client `SSL*` via
/// `X509_VERIFY_PARAM` (strictly local, never transmitted on the wire).
pub fn setClientExpectedPeer(ssl: *c.SSL, expected: PeerId) error{OpenSslError}!void {
    const param = c.SSL_get0_param(ssl) orelse return error.OpenSslError;
    const hex = expected.toHex();
    if (c.X509_VERIFY_PARAM_set1_host(param, &hex, hex.len) != 1) {
        return error.OpenSslError;
    }
}

/// Create a shared client `SSL_CTX` for a single-socket multi-connection QUIC
/// domain (`SSL_new_listener` + `SSL_new_from_listener`), with strict per-connection
/// peer key pinning via `setClientExpectedPeer()`.
pub fn createSharedClientCtx(bundle: *const CertBundle, opts: CtxOptions) error{OpenSslError}!*c.SSL_CTX {
    const ctx = c.SSL_CTX_new(c.OSSL_QUIC_client_method()) orelse return error.OpenSslError;
    errdefer c.SSL_CTX_free(ctx);

    try configureCommonCtx(ctx, bundle, opts);
    c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
    c.SSL_CTX_set_cert_verify_callback(ctx, sharedClientCertVerifyCallback, null);
    return ctx;
}

pub fn createClientCtx(bundle: *const CertBundle, verify_state: *VerifyState, opts: CtxOptions) error{OpenSslError}!*c.SSL_CTX {
    const ctx = c.SSL_CTX_new(c.OSSL_QUIC_client_method()) orelse return error.OpenSslError;
    errdefer c.SSL_CTX_free(ctx);

    try configureCommonCtx(ctx, bundle, opts);
    c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
    c.SSL_CTX_set_cert_verify_callback(ctx, certVerifyCallback, verify_state);
    return ctx;
}

pub fn createServerCtx(bundle: *const CertBundle, alpn_policy: *const AlpnPolicy, opts: CtxOptions) error{OpenSslError}!*c.SSL_CTX {
    const ctx = c.SSL_CTX_new(c.OSSL_QUIC_server_method()) orelse return error.OpenSslError;
    errdefer c.SSL_CTX_free(ctx);

    try configureCommonCtx(ctx, bundle, opts);
    c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    c.SSL_CTX_set_cert_verify_callback(ctx, serverCertVerifyCallback, null);
    c.SSL_CTX_set_alpn_select_cb(ctx, alpnSelectCallback, @ptrCast(@constCast(alpn_policy)));
    return ctx;
}

fn configureCommonCtx(ctx: *c.SSL_CTX, bundle: *const CertBundle, opts: CtxOptions) error{OpenSslError}!void {
    if (c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_certificate(ctx, bundle.cert) != 1) return error.OpenSslError;
    if (c.SSL_CTX_use_PrivateKey(ctx, bundle.pkey) != 1) return error.OpenSslError;
    if (c.SSL_CTX_check_private_key(ctx) != 1) return error.OpenSslError;

    // RFC 0001 §3.3: Reject early data and disable session resumption.
    if (c.SSL_CTX_set_max_early_data(ctx, 0) != 1) return error.OpenSslError;
    const ssl_op_no_ticket: u64 = @as(u64, 1) << 14;
    _ = c.SSL_CTX_set_options(ctx, ssl_op_no_ticket);
    _ = c.SSL_CTX_set_session_cache_mode(ctx, c.SSL_SESS_CACHE_OFF);
    if (c.SSL_CTX_set_num_tickets(ctx, 0) != 1) return error.OpenSslError;

    // Report partial QUIC stream writes immediately instead of silently buffering
    // partial data behind WANT_WRITE and locking the stream to the caller's buffer.
    _ = c.SSL_CTX_set_mode(ctx, c.SSL_MODE_ENABLE_PARTIAL_WRITE | c.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    if (opts.require_hybrid_kex) {
        if (c.SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768") != 1) return error.OpenSslError;
    }

    if (opts.enable_direct_probe_experimental) {
        _ = try getDirectProbeCapExIdx();
        if (c.SSL_CTX_add_custom_ext(
            ctx,
            direct_probe_cap_ext_type,
            c.SSL_EXT_CLIENT_HELLO | c.SSL_EXT_TLS1_3_ENCRYPTED_EXTENSIONS,
            directProbeCapAddCb,
            null,
            null,
            directProbeCapParseCb,
            null,
        ) != 1) return error.OpenSslError;
    }
}

pub fn setClientAlpn(ssl: *c.SSL, alpn: []const u8) error{ InvalidAlpn, OpenSslError }!void {
    try identity.validateAlpn(alpn);
    var wire: [256]u8 = undefined;
    wire[0] = @intCast(alpn.len);
    @memcpy(wire[1 .. 1 + alpn.len], alpn);
    if (c.SSL_set_alpn_protos(ssl, &wire, @intCast(1 + alpn.len)) != 0) {
        return error.OpenSslError;
    }
}

pub fn getSelectedAlpn(ssl: *const c.SSL) ?[]const u8 {
    var ptr: [*c]const u8 = null;
    var len: c_uint = 0;
    c.SSL_get0_alpn_selected(ssl, &ptr, &len);
    if (ptr == null or len == 0) return null;
    return ptr[0..len];
}

pub fn setVerifyState(ssl: *c.SSL, state: *VerifyState) error{OpenSslError}!void {
    const idx = try getVerifyExDataIndex();
    if (c.SSL_set_ex_data(ssl, idx, state) != 1) return error.OpenSslError;
}

pub fn getVerifyState(ssl: *const c.SSL) ?*VerifyState {
    const idx = ssl_ex_verify_idx.load(.acquire);
    if (idx < 0) return null;
    const ptr = c.SSL_get_ex_data(ssl, idx) orelse return null;
    return @ptrCast(@alignCast(ptr));
}

pub fn ipAddressToBioAddr(addr: std.Io.net.IpAddress) error{OpenSslError}!*c.BIO_ADDR {
    const bio_addr = c.BIO_ADDR_new() orelse return error.OpenSslError;
    errdefer c.BIO_ADDR_free(bio_addr);

    switch (addr) {
        .ip4 => |v4| {
            const port_be = std.mem.nativeToBig(u16, v4.port);
            if (c.BIO_ADDR_rawmake(bio_addr, c.AF_INET, &v4.bytes, v4.bytes.len, port_be) != 1) {
                return error.OpenSslError;
            }
        },
        .ip6 => |v6| {
            const port_be = std.mem.nativeToBig(u16, v6.port);
            if (c.BIO_ADDR_rawmake(bio_addr, c.AF_INET6, &v6.bytes, v6.bytes.len, port_be) != 1) {
                return error.OpenSslError;
            }
        },
    }
    return bio_addr;
}

pub fn bioAddrToIpAddress(bio_addr: *const c.BIO_ADDR) error{InvalidAddress}!std.Io.net.IpAddress {
    const fam = c.BIO_ADDR_family(bio_addr);
    const port = std.mem.bigToNative(u16, c.BIO_ADDR_rawport(bio_addr));
    if (fam == c.AF_INET) {
        var bytes: [4]u8 = undefined;
        var len: usize = bytes.len;
        if (c.BIO_ADDR_rawaddress(bio_addr, &bytes, &len) != 1 or len != 4) return error.InvalidAddress;
        return .{ .ip4 = .{ .bytes = bytes, .port = port } };
    } else if (fam == c.AF_INET6) {
        var bytes: [16]u8 = undefined;
        var len: usize = bytes.len;
        if (c.BIO_ADDR_rawaddress(bio_addr, &bytes, &len) != 1 or len != 16) return error.InvalidAddress;
        return .{ .ip6 = .{ .bytes = bytes, .port = port, .flow = 0, .interface = .none } };
    }
    return error.InvalidAddress;
}

/// Pair of in-memory OpenSSL datagram BIOs bridging OpenSSL QUIC with `std.Io.net.Socket`.
pub const DgramPair = struct {
    /// Attached to the `SSL` object (ownership transferred via `SSL_set_bio` once attached).
    ssl_bio: ?*c.BIO,
    /// Retained by the SDK driver to inject incoming UDP packets and drain outgoing QUIC packets.
    app_bio: *c.BIO,
    peer_addr_scratch: *c.BIO_ADDR,
    /// Set whenever `injectDatagram` pushes a packet toward OpenSSL (`ssl_bio`), because
    /// `attachToSsl` transfers ownership and clears `self.ssl_bio = null`.
    pending_rx: bool = false,

    pub fn init(buf_size: usize) error{OpenSslError}!DgramPair {
        var b1: ?*c.BIO = null;
        var b2: ?*c.BIO = null;
        if (c.BIO_new_bio_dgram_pair(&b1, buf_size, &b2, buf_size) != 1) {
            return error.OpenSslError;
        }
        const ssl_bio = b1 orelse return error.OpenSslError;
        const app_bio = b2 orelse {
            _ = c.BIO_free(ssl_bio);
            return error.OpenSslError;
        };

        const caps: c_long = c.BIO_DGRAM_CAP_HANDLES_DST_ADDR |
            c.BIO_DGRAM_CAP_PROVIDES_SRC_ADDR |
            c.BIO_DGRAM_CAP_HANDLES_SRC_ADDR |
            c.BIO_DGRAM_CAP_PROVIDES_DST_ADDR;
        _ = c.BIO_dgram_set_caps(ssl_bio, caps);
        _ = c.BIO_dgram_set_caps(app_bio, caps);
        _ = c.BIO_dgram_set_local_addr_enable(app_bio, 1);

        const scratch = c.BIO_ADDR_new() orelse {
            _ = c.BIO_free(ssl_bio);
            _ = c.BIO_free(app_bio);
            return error.OpenSslError;
        };

        return .{
            .ssl_bio = ssl_bio,
            .app_bio = app_bio,
            .peer_addr_scratch = scratch,
        };
    }

    pub fn attachToSsl(self: *DgramPair, ssl: *c.SSL) void {
        const bio = self.ssl_bio orelse unreachable;
        c.SSL_set_bio(ssl, bio, bio);
        self.ssl_bio = null;
    }

    pub fn deinit(self: *DgramPair) void {
        if (self.ssl_bio) |b| _ = c.BIO_free(b);
        _ = c.BIO_free(self.app_bio);
        c.BIO_ADDR_free(self.peer_addr_scratch);
        self.* = undefined;
    }

    /// Inject one received UDP datagram from `from` into the OpenSSL QUIC engine.
    /// In `BIO_s_dgram_pair`, `msg.local` written on `app_bio` becomes `msg.peer`
    /// (the remote sender address) when read by OpenSSL on `ssl_bio`.
    pub fn injectDatagram(self: *DgramPair, data: []const u8, from: std.Io.net.IpAddress) error{OpenSslError}!bool {
        switch (from) {
            .ip4 => |v4| {
                const port_be = std.mem.nativeToBig(u16, v4.port);
                if (c.BIO_ADDR_rawmake(self.peer_addr_scratch, c.AF_INET, &v4.bytes, v4.bytes.len, port_be) != 1) {
                    return error.OpenSslError;
                }
            },
            .ip6 => |v6| {
                const port_be = std.mem.nativeToBig(u16, v6.port);
                if (c.BIO_ADDR_rawmake(self.peer_addr_scratch, c.AF_INET6, &v6.bytes, v6.bytes.len, port_be) != 1) {
                    return error.OpenSslError;
                }
            },
        }
        var msg = c.BIO_MSG{
            .data = @constCast(data.ptr),
            .data_len = data.len,
            .peer = null,
            .local = self.peer_addr_scratch,
            .flags = 0,
        };
        var processed: usize = 0;
        if (c.BIO_sendmmsg(self.app_bio, &msg, @sizeOf(c.BIO_MSG), 1, 0, &processed) != 1) {
            c.ERR_clear_error();
            return false;
        }
        if (processed == 1) {
            self.pending_rx = true;
            return true;
        }
        return false;
    }

    /// Consume and report whether any incoming datagram was injected into the OpenSSL
    /// side of the pair since the last check (or still remains unread in `SSL_get_rbio`).
    pub fn consumePendingRx(self: *DgramPair, ssl: *c.SSL) bool {
        const had = self.pending_rx;
        self.pending_rx = false;
        const rbio = c.SSL_get_rbio(ssl);
        return had or (rbio != null and c.BIO_ctrl_pending(rbio) > 0);
    }

    /// Report whether OpenSSL has queued outgoing datagrams ready to drain on `app_bio`.
    pub fn hasPendingTx(self: *const DgramPair) bool {
        return c.BIO_ctrl_pending(self.app_bio) > 0;
    }

    pub const OutgoingPacket = struct {
        len: usize,
        dest: ?std.Io.net.IpAddress,
    };

    /// Drain one pending outgoing QUIC datagram generated by OpenSSL.
    /// In `BIO_s_dgram_pair`, `msg.peer` (destination) written by OpenSSL on `ssl_bio`
    /// is read as `msg.local` on `app_bio`.
    pub fn drainDatagram(self: *DgramPair, buf: []u8) ?OutgoingPacket {
        c.BIO_ADDR_clear(self.peer_addr_scratch);
        var msg = c.BIO_MSG{
            .data = buf.ptr,
            .data_len = buf.len,
            .peer = null,
            .local = self.peer_addr_scratch,
            .flags = 0,
        };
        var processed: usize = 0;
        if (c.BIO_recvmmsg(self.app_bio, &msg, @sizeOf(c.BIO_MSG), 1, 0, &processed) != 1 or processed == 0) {
            c.ERR_clear_error();
            return null;
        }
        const dest: ?std.Io.net.IpAddress = bioAddrToIpAddress(self.peer_addr_scratch) catch null;
        return .{ .len = msg.data_len, .dest = dest };
    }
};

pub fn drainOpenSslErrors() void {
    c.ERR_clear_error();
}

test "RFC 0001 X.509 Ed25519 certificate validation accepts compliant leaf and rejects negative cases" {
    const id = try Identity.fromSeed(@splat(0x42));
    const other_id = try Identity.fromSeed(@splat(0x99));

    // Valid leaf
    var valid = try createSelfSignedCert(id, .{});
    defer valid.deinit();
    switch (validatePeerCert(valid.cert, .server, id.peerId())) {
        .ok => |pid| try std.testing.expect(pid.eql(id.peerId())),
        .err => |f| return std.testing.expectEqual(CertFailure.none, f),
    }
    switch (validatePeerCert(valid.cert, .client, id.peerId())) {
        .ok => |pid| try std.testing.expect(pid.eql(id.peerId())),
        .err => |f| return std.testing.expectEqual(CertFailure.none, f),
    }
    // Wrong expected key
    switch (validatePeerCert(valid.cert, .server, other_id.peerId())) {
        .err => |f| try std.testing.expectEqual(CertFailure.identity_mismatch, f),
        .ok => return error.TestUnexpectedResult,
    }

    // CA certificate must be rejected
    var ca_cert = try createSelfSignedCert(id, .{ .is_ca = true });
    defer ca_cert.deinit();
    switch (validatePeerCert(ca_cert.cert, .server, null)) {
        .err => |f| try std.testing.expectEqual(CertFailure.ca_cert_forbidden, f),
        .ok => return error.TestUnexpectedResult,
    }

    // Expired certificate must be rejected
    var expired = try createSelfSignedCert(id, .{ .not_before_offset_sec = -7200, .not_after_offset_sec = -3600 });
    defer expired.deinit();
    switch (validatePeerCert(expired.cert, .server, null)) {
        .err => |f| try std.testing.expectEqual(CertFailure.invalid_time, f),
        .ok => return error.TestUnexpectedResult,
    }

    // Missing digitalSignature KU must be rejected
    var wrong_ku = try createSelfSignedCert(id, .{ .include_digital_signature_ku = false });
    defer wrong_ku.deinit();
    switch (validatePeerCert(wrong_ku.cert, .server, null)) {
        .err => |f| try std.testing.expectEqual(CertFailure.missing_key_usage, f),
        .ok => return error.TestUnexpectedResult,
    }

    // Wrong EKU (clientAuth only presented as server) must be rejected
    var client_only = try createSelfSignedCert(id, .{ .eku = "clientAuth" });
    defer client_only.deinit();
    switch (validatePeerCert(client_only.cert, .server, null)) {
        .err => |f| try std.testing.expectEqual(CertFailure.missing_ext_key_usage, f),
        .ok => return error.TestUnexpectedResult,
    }
    switch (validatePeerCert(client_only.cert, .client, id.peerId())) {
        .ok => {},
        .err => return error.TestUnexpectedResult,
    }

    // Unsupported critical extension must be rejected
    var bad_crit = try createSelfSignedCert(id, .{ .add_unsupported_critical_ext = true });
    defer bad_crit.deinit();
    switch (validatePeerCert(bad_crit.cert, .server, null)) {
        .err => |f| try std.testing.expectEqual(CertFailure.unsupported_critical_extension, f),
        .ok => return error.TestUnexpectedResult,
    }

    // Tampered self-signature must be rejected
    var tampered = try createSelfSignedCert(id, .{ .tamper_signature = true });
    defer tampered.deinit();
    switch (validatePeerCert(tampered.cert, .server, null)) {
        .err => |f| try std.testing.expectEqual(CertFailure.invalid_self_signature, f),
        .ok => return error.TestUnexpectedResult,
    }
}

test "OpenSSL 3.6 QUIC v1 mutual Ed25519 handshake over DgramPair" {
    try handshakePair(false);
}

test "mandatory hybrid KEX rejects a classical-only QUIC server" {
    try std.testing.expectError(error.ServerHandshakeFailed, handshakePair(true));
}

test "DgramPair consumePendingRx reports injected packets even after attachToSsl transfers ssl_bio" {
    const id = try Identity.fromSeed(@splat(0x71));
    var bundle = try createSelfSignedCert(id, .{});
    defer bundle.deinit();
    const matcher = struct {
        fn match(_: ?*anyopaque, _: []const u8) bool {
            return true;
        }
    };
    const alpn_policy = AlpnPolicy{ .match_fn = matcher.match };
    const ctx = try createServerCtx(&bundle, &alpn_policy, .{});
    defer c.SSL_CTX_free(ctx);

    var pair = try DgramPair.init(64 * 1024);
    defer pair.deinit();
    const listener = c.SSL_new_listener(ctx, 0) orelse return error.OpenSslError;
    defer c.SSL_free(listener);

    pair.attachToSsl(listener);
    try std.testing.expect(pair.ssl_bio == null);
    try std.testing.expect(!pair.consumePendingRx(listener));

    const from = std.Io.net.IpAddress{ .ip4 = .loopback(5555) };
    const injected = try pair.injectDatagram("hello-dgram-rx", from);
    try std.testing.expect(injected);
    // Regression guard: `BIO_ctrl_pending(pair.ssl_bio)` would return 0 because `ssl_bio` is null.
    try std.testing.expect(pair.consumePendingRx(listener));
    _ = c.SSL_handle_events(listener);
    try std.testing.expect(!pair.consumePendingRx(listener));
}

fn handshakePair(incompatible_groups: bool) !void {
    const server_id = try Identity.fromSeed(@splat(0xA1));
    const client_id = try Identity.fromSeed(@splat(0xB2));

    var server_bundle = try createSelfSignedCert(server_id, .{});
    defer server_bundle.deinit();
    var client_bundle = try createSelfSignedCert(client_id, .{});
    defer client_bundle.deinit();

    const matcher = struct {
        fn match(_: ?*anyopaque, offered: []const u8) bool {
            return std.mem.eql(u8, offered, "octoii-test/v1");
        }
    };
    const alpn_policy = AlpnPolicy{ .match_fn = matcher.match };

    var client_verify = VerifyState{ .role = .client, .expected_peer_id = server_id.peerId() };

    const server_ctx = try createServerCtx(&server_bundle, &alpn_policy, .{});
    defer c.SSL_CTX_free(server_ctx);
    if (incompatible_groups and c.SSL_CTX_set1_groups_list(server_ctx, "X25519") != 1) return error.OpenSslError;
    const client_ctx = try createClientCtx(&client_bundle, &client_verify, .{ .require_hybrid_kex = incompatible_groups });
    defer c.SSL_CTX_free(client_ctx);

    var server_pair = try DgramPair.init(64 * 1024);
    defer server_pair.deinit();
    var client_pair = try DgramPair.init(64 * 1024);
    defer client_pair.deinit();

    const listener = c.SSL_new_listener(server_ctx, 0) orelse return error.OpenSslError;
    defer c.SSL_free(listener);
    server_pair.attachToSsl(listener);
    if (c.SSL_set_blocking_mode(listener, 0) != 1) return error.OpenSslError;
    if (c.SSL_listen(listener) != 1) return error.OpenSslError;

    const client_ssl = c.SSL_new(client_ctx) orelse return error.OpenSslError;
    defer c.SSL_free(client_ssl);
    client_pair.attachToSsl(client_ssl);
    if (c.SSL_set_blocking_mode(client_ssl, 0) != 1) return error.OpenSslError;
    if (c.SSL_set_default_stream_mode(client_ssl, c.SSL_DEFAULT_STREAM_MODE_NONE) != 1) return error.OpenSslError;
    try setClientAlpn(client_ssl, "octoii-test/v1");

    const server_addr = std.Io.net.IpAddress{ .ip4 = .loopback(4443) };
    const client_addr = std.Io.net.IpAddress{ .ip4 = .loopback(5555) };
    const server_bio_addr = try ipAddressToBioAddr(server_addr);
    defer c.BIO_ADDR_free(server_bio_addr);
    if (c.SSL_set1_initial_peer_addr(client_ssl, server_bio_addr) != 1) return error.OpenSslError;

    var server_conn: ?*c.SSL = null;
    defer if (server_conn) |sc| c.SSL_free(sc);
    var server_handshook = false;

    var client_connected = false;
    var pkt_buf: [2048]u8 = undefined;
    var rounds: usize = 0;
    while (rounds < 200 and (!client_connected or !server_handshook)) : (rounds += 1) {
        var moved = false;
        if (!client_connected) {
            const rc = c.SSL_connect(client_ssl);
            if (rc == 1) {
                client_connected = true;
                moved = true;
            } else {
                const err_code = c.SSL_get_error(client_ssl, rc);
                if (err_code != c.SSL_ERROR_WANT_READ and err_code != c.SSL_ERROR_WANT_WRITE) {
                    return error.HandshakeFailed;
                }
            }
        } else {
            _ = c.SSL_handle_events(client_ssl);
        }

        // Pump client -> server
        while (client_pair.drainDatagram(&pkt_buf)) |pkt| {
            moved = true;
            _ = try server_pair.injectDatagram(pkt_buf[0..pkt.len], client_addr);
        }

        _ = c.SSL_handle_events(listener);
        if (server_conn == null) {
            if (c.SSL_accept_connection(listener, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |accepted| {
                server_conn = accepted;
                _ = c.SSL_set_blocking_mode(accepted, 0);
                _ = c.SSL_set_default_stream_mode(accepted, c.SSL_DEFAULT_STREAM_MODE_NONE);
                moved = true;
            }
        }
        if (server_conn) |sc| {
            if (!server_handshook) {
                const rc = c.SSL_accept(sc);
                if (rc == 1) {
                    server_handshook = true;
                    moved = true;
                } else {
                    const err_code = c.SSL_get_error(sc, rc);
                    if (err_code != c.SSL_ERROR_WANT_READ and err_code != c.SSL_ERROR_WANT_WRITE) {
                        return error.ServerHandshakeFailed;
                    }
                }
            } else {
                _ = c.SSL_handle_events(sc);
            }
        }

        // Pump server -> client
        while (server_pair.drainDatagram(&pkt_buf)) |pkt| {
            moved = true;
            _ = try client_pair.injectDatagram(pkt_buf[0..pkt.len], server_addr);
        }

        if (!moved) {
            try std.testing.io.sleep(.fromMilliseconds(1), .awake);
        }
    }

    try std.testing.expect(client_connected);
    try std.testing.expect(server_handshook);
    try std.testing.expect(server_conn != null);
    try std.testing.expect(client_verify.verified_peer_id != null);
    try std.testing.expect(client_verify.verified_peer_id.?.eql(server_id.peerId()));

    // Verify ALPN negotiated on both ends
    try std.testing.expectEqualStrings("octoii-test/v1", getSelectedAlpn(client_ssl).?);
    try std.testing.expectEqualStrings("octoii-test/v1", getSelectedAlpn(server_conn.?).?);

    // Verify server can extract client's authenticated Ed25519 PeerId from peer cert
    const peer_cert = c.SSL_get1_peer_certificate(server_conn.?) orelse return error.MissingPeerCert;
    defer c.X509_free(peer_cert);
    switch (validatePeerCert(peer_cert, .client, client_id.peerId())) {
        .ok => |pid| try std.testing.expect(pid.eql(client_id.peerId())),
        .err => return error.TestUnexpectedResult,
    }
}

test "Shared client domain isolates per-connection peer pins and cert errors" {
    const srv_a_id = try Identity.fromSeed(@splat(0xE1));
    const srv_b_id = try Identity.fromSeed(@splat(0xE2));
    const srv_ca_id = try Identity.fromSeed(@splat(0xE3));
    const cli_id = try Identity.fromSeed(@splat(0xE4));

    var bundle_a = try createSelfSignedCert(srv_a_id, .{});
    defer bundle_a.deinit();
    var bundle_b = try createSelfSignedCert(srv_b_id, .{});
    defer bundle_b.deinit();
    var bundle_ca = try createSelfSignedCert(srv_ca_id, .{ .is_ca = true });
    defer bundle_ca.deinit();
    var bundle_cli = try createSelfSignedCert(cli_id, .{});
    defer bundle_cli.deinit();

    const matcher = struct {
        fn match(_: ?*anyopaque, offered: []const u8) bool {
            return std.mem.eql(u8, offered, "pin-iso/v1");
        }
    };
    const alpn_policy = AlpnPolicy{ .match_fn = matcher.match };

    const sctx_a = try createServerCtx(&bundle_a, &alpn_policy, .{});
    defer c.SSL_CTX_free(sctx_a);
    const sctx_b = try createServerCtx(&bundle_b, &alpn_policy, .{});
    defer c.SSL_CTX_free(sctx_b);
    const sctx_ca = try createServerCtx(&bundle_ca, &alpn_policy, .{});
    defer c.SSL_CTX_free(sctx_ca);

    var pair_a = try DgramPair.init(64 * 1024);
    defer pair_a.deinit();
    var pair_b = try DgramPair.init(64 * 1024);
    defer pair_b.deinit();
    var pair_ca = try DgramPair.init(64 * 1024);
    defer pair_ca.deinit();

    const list_a = c.SSL_new_listener(sctx_a, 0) orelse return error.OpenSslError;
    defer c.SSL_free(list_a);
    pair_a.attachToSsl(list_a);
    _ = c.SSL_set_blocking_mode(list_a, 0);
    if (c.SSL_listen(list_a) != 1) return error.OpenSslError;

    const list_b = c.SSL_new_listener(sctx_b, 0) orelse return error.OpenSslError;
    defer c.SSL_free(list_b);
    pair_b.attachToSsl(list_b);
    _ = c.SSL_set_blocking_mode(list_b, 0);
    if (c.SSL_listen(list_b) != 1) return error.OpenSslError;

    const list_ca = c.SSL_new_listener(sctx_ca, 0) orelse return error.OpenSslError;
    defer c.SSL_free(list_ca);
    pair_ca.attachToSsl(list_ca);
    _ = c.SSL_set_blocking_mode(list_ca, 0);
    if (c.SSL_listen(list_ca) != 1) return error.OpenSslError;

    // ONE shared client SSL_CTX + ONE shared client domain + ONE DgramPair!
    const cctx = try createSharedClientCtx(&bundle_cli, .{});
    defer c.SSL_CTX_free(cctx);
    var pair_cli = try DgramPair.init(128 * 1024);
    defer pair_cli.deinit();
    const dom = c.SSL_new_listener(cctx, 0) orelse return error.OpenSslError;
    defer c.SSL_free(dom);
    pair_cli.attachToSsl(dom);
    _ = c.SSL_set_blocking_mode(dom, 0);

    const addr_cli = std.Io.net.IpAddress{ .ip4 = .loopback(5000) };
    const addr_a = std.Io.net.IpAddress{ .ip4 = .loopback(4001) };
    const addr_b = std.Io.net.IpAddress{ .ip4 = .loopback(4002) };
    const addr_ca = std.Io.net.IpAddress{ .ip4 = .loopback(4003) };

    // 4 concurrent dials on the SAME shared client domain:
    // 0: -> A pinned to A (expect ok)
    // 1: -> B pinned to B (expect ok)
    // 2: -> A pinned to B (expect IdentityMismatch: X509_V_ERR_HOSTNAME_MISMATCH)
    // 3: -> CA pinned to CA (expect CertificateInvalid: X509_V_ERR_APPLICATION_VERIFICATION)
    const targets = [4]std.Io.net.IpAddress{ addr_a, addr_b, addr_a, addr_ca };
    const pins = [4]PeerId{ srv_a_id.peerId(), srv_b_id.peerId(), srv_b_id.peerId(), srv_ca_id.peerId() };

    var conns: [4]*c.SSL = undefined;
    for (0..4) |i| {
        const s = c.SSL_new_from_listener(dom, 0) orelse return error.OpenSslError;
        conns[i] = s;
        _ = c.SSL_set_blocking_mode(s, 0);
        _ = c.SSL_set_default_stream_mode(s, c.SSL_DEFAULT_STREAM_MODE_NONE);
        try setClientAlpn(s, "pin-iso/v1");
        try setClientExpectedPeer(s, pins[i]);
        const ba = try ipAddressToBioAddr(targets[i]);
        defer c.BIO_ADDR_free(ba);
        if (c.SSL_set1_initial_peer_addr(s, ba) != 1) return error.OpenSslError;
    }
    defer for (conns) |s| c.SSL_free(s);

    var done: [4]bool = @splat(false);
    var ok: [4]bool = @splat(false);
    var verify_res: [4]c_long = @splat(0);

    var srv_conns: [8]?*c.SSL = @splat(null);
    var srv_count: usize = 0;
    defer for (srv_conns) |ms| if (ms) |s| c.SSL_free(s);

    var pkt_buf: [2048]u8 = undefined;
    var rounds: usize = 0;
    while (rounds < 300 and !std.mem.allEqual(bool, &done, true)) : (rounds += 1) {
        var moved = false;
        for (0..4) |i| {
            if (done[i]) continue;
            const rc = c.SSL_connect(conns[i]);
            if (rc == 1) {
                done[i] = true;
                ok[i] = true;
                verify_res[i] = c.SSL_get_verify_result(conns[i]);
                moved = true;
            } else {
                const ec = c.SSL_get_error(conns[i], rc);
                if (ec != c.SSL_ERROR_WANT_READ and ec != c.SSL_ERROR_WANT_WRITE) {
                    done[i] = true;
                    ok[i] = false;
                    verify_res[i] = c.SSL_get_verify_result(conns[i]);
                    moved = true;
                }
            }
        }
        _ = c.SSL_handle_events(dom);
        while (pair_cli.drainDatagram(&pkt_buf)) |pkt| {
            moved = true;
            const dest = pkt.dest orelse continue;
            if (std.Io.net.IpAddress.eql(&dest, &addr_a)) {
                _ = try pair_a.injectDatagram(pkt_buf[0..pkt.len], addr_cli);
            } else if (std.Io.net.IpAddress.eql(&dest, &addr_b)) {
                _ = try pair_b.injectDatagram(pkt_buf[0..pkt.len], addr_cli);
            } else if (std.Io.net.IpAddress.eql(&dest, &addr_ca)) {
                _ = try pair_ca.injectDatagram(pkt_buf[0..pkt.len], addr_cli);
            }
        }

        const listeners = [_]*c.SSL{ list_a, list_b, list_ca };
        const spairs = [_]*DgramPair{ &pair_a, &pair_b, &pair_ca };
        const saddrs = [_]std.Io.net.IpAddress{ addr_a, addr_b, addr_ca };
        for (listeners, spairs, saddrs) |lst, sp, sa| {
            _ = c.SSL_handle_events(lst);
            while (c.SSL_accept_connection(lst, c.SSL_ACCEPT_CONNECTION_NO_BLOCK)) |ac| {
                _ = c.SSL_set_blocking_mode(ac, 0);
                if (srv_count < srv_conns.len) {
                    srv_conns[srv_count] = ac;
                    srv_count += 1;
                } else c.SSL_free(ac);
                moved = true;
            }
            for (srv_conns[0..srv_count]) |ms| {
                if (ms) |sc| _ = c.SSL_accept(sc);
            }
            while (sp.drainDatagram(&pkt_buf)) |pkt| {
                moved = true;
                _ = try pair_cli.injectDatagram(pkt_buf[0..pkt.len], sa);
            }
        }
        if (!moved) try std.testing.io.sleep(.fromMilliseconds(1), .awake);
    }

    try std.testing.expect(ok[0]);
    try std.testing.expect(ok[1]);
    try std.testing.expect(!ok[2]);
    try std.testing.expect(!ok[3]);
    try std.testing.expectEqual(@as(c_long, c.X509_V_ERR_HOSTNAME_MISMATCH), verify_res[2]);
    try std.testing.expectEqual(@as(c_long, c.X509_V_ERR_APPLICATION_VERIFICATION), verify_res[3]);
}

test "openssl.threadStop safely clears and allows lazy re-init across repeated cycles" {
    for (0..16) |i| {
        const id = try Identity.fromSeed(@splat(@as(u8, @intCast(0x10 + i))));
        var bundle = try createSelfSignedCert(id, .{});
        bundle.deinit();
        threadStop();
    }
}
