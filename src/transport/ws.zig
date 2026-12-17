const std = @import("std");
const identity = @import("../identity.zig");
const PeerId = identity.PeerId;

pub const subprotocol = "octoii-relay.v1";
pub const role_header = "X-Octoii-Relay-Role";
pub const max_frame_bytes: usize = 65536;
pub const peer_key_bytes: usize = 32;
pub const route_id_bytes: usize = 8;
/// Bit 63 partitions the 64-bit `route_id` namespace so F2 single-use invite routes
/// (`isInviteRouteId(id) == true`) can NEVER collide with or be promoted into ordinary/static
/// dialer routes (`bit 63 == 0`) or stable listener leases (`0`).
pub const route_id_invite_flag: u64 = @as(u64, 1) << 63;

pub fn isInviteRouteId(route_id: u64) bool {
    return (route_id & route_id_invite_flag) != 0 and (route_id & ~route_id_invite_flag) != 0;
}

pub const min_send_frame_bytes: usize = 1 + peer_key_bytes + route_id_bytes + 1; // 42
pub const max_payload_bytes: usize = max_frame_bytes - 1 - peer_key_bytes - route_id_bytes; // 65495
pub const max_tx_ws_frame_bytes: usize = 14 + max_frame_bytes;

pub const Role = enum {
    listener,
    dialer,

    pub fn headerValue(self: Role) []const u8 {
        return switch (self) {
            .listener => "listener",
            .dialer => "dialer",
        };
    }
};

pub const frame_registered: u8 = 0x01;
pub const frame_send: u8 = 0x02;
pub const frame_deliver: u8 = 0x03;
pub const frame_unavailable: u8 = 0x04;

pub const opcode_cont: u4 = 0x0;
pub const opcode_text: u4 = 0x1;
pub const opcode_binary: u4 = 0x2;
pub const opcode_close: u4 = 0x8;
pub const opcode_ping: u4 = 0x9;
pub const opcode_pong: u4 = 0xA;

const ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub const WsError = error{
    InvalidConfig,
    InvalidPayloadSize,
    BufferTooSmall,
    Unauthorized,
    DuplicateRegistration,
    RelayUnavailable,
    UnsupportedCapability,
    UpgradeRejected,
    ProtocolError,
    MessageTooLarge,
    RelayClosed,
};

pub const UpgradeExtraHeader = union(enum) {
    none,
    control_bind: [32]u8,
    scoped_target: PeerId,
    invite_claim: struct {
        target: PeerId,
        claim_secret: [32]u8,
    },
};

pub fn computeAcceptKey(ws_key: []const u8) [28]u8 {
    var hasher = std.crypto.hash.Sha1.init(.{});
    hasher.update(ws_key);
    hasher.update(ws_guid);
    var digest: [20]u8 = undefined;
    hasher.final(&digest);

    var out: [28]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&out, &digest);
    return out;
}

pub fn encodeWsKey(nonce: [16]u8) [24]u8 {
    var out: [24]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&out, &nonce);
    return out;
}

pub fn validatePath(path: []const u8) WsError!void {
    if (path.len == 0 or path[0] != '/' or path.len > 2048) return error.InvalidConfig;
    for (path) |ch| {
        if (ch <= 0x20 or ch == 0x7f) return error.InvalidConfig;
    }
}

pub fn validateHost(host: []const u8) WsError!void {
    if (host.len == 0 or host.len > 255) return error.InvalidConfig;
    for (host) |ch| {
        if (ch <= 0x20 or ch == 0x7f) return error.InvalidConfig;
    }
}

pub fn formatUpgradeRequest(
    buf: []u8,
    path: []const u8,
    host: []const u8,
    port: u16,
    ws_key: []const u8,
    role: Role,
) WsError![]const u8 {
    return formatUpgradeRequestWithExtra(buf, path, host, port, ws_key, role, .none);
}

pub fn formatUpgradeRequestWithExtra(
    buf: []u8,
    path: []const u8,
    host: []const u8,
    port: u16,
    ws_key: []const u8,
    role: Role,
    extra: UpgradeExtraHeader,
) WsError![]const u8 {
    try validatePath(path);
    try validateHost(host);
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
            "Sec-WebSocket-Protocol: " ++ subprotocol ++ "\r\n" ++
            role_header ++ ": {s}\r\n",
        .{ ws_key, role.headerValue() },
    ) catch return error.BufferTooSmall;
    const digits = "0123456789abcdef";
    switch (extra) {
        .none => {},
        .control_bind => |nonce| {
            var hex_buf: [64]u8 = undefined;
            for (nonce, 0..) |b, i| {
                hex_buf[i * 2] = digits[b >> 4];
                hex_buf[i * 2 + 1] = digits[b & 0x0f];
            }
            w.print("X-Octoii-Relay-Control-Bind: {s}\r\n", .{hex_buf[0..64]}) catch return error.BufferTooSmall;
        },
        .scoped_target => |target| {
            var hex_buf: [64]u8 = undefined;
            for (target.bytes, 0..) |b, i| {
                hex_buf[i * 2] = digits[b >> 4];
                hex_buf[i * 2 + 1] = digits[b & 0x0f];
            }
            w.print("X-Octoii-Relay-Target: {s}\r\n", .{hex_buf[0..64]}) catch return error.BufferTooSmall;
        },
        .invite_claim => |ic| {
            var target_hex: [64]u8 = undefined;
            var claim_hex: [64]u8 = undefined;
            defer std.crypto.secureZero(u8, &claim_hex);
            for (ic.target.bytes, 0..) |b, i| {
                target_hex[i * 2] = digits[b >> 4];
                target_hex[i * 2 + 1] = digits[b & 0x0f];
            }
            for (ic.claim_secret, 0..) |b, i| {
                claim_hex[i * 2] = digits[b >> 4];
                claim_hex[i * 2 + 1] = digits[b & 0x0f];
            }
            w.print(
                "X-Octoii-Relay-Target: {s}\r\nX-Octoii-Relay-Invite-Claim: {s}\r\n",
                .{ target_hex[0..64], claim_hex[0..64] },
            ) catch return error.BufferTooSmall;
        },
    }
    w.writeAll("\r\n") catch return error.BufferTooSmall;
    return w.buffered();
}

/// Validate HTTP/1.1 101 WebSocket upgrade response headers (excluding trailing `\r\n\r\n`).
/// Strictly requires exact sole `Sec-WebSocket-Protocol: octoii-relay.v1` and rejects
/// missing, duplicate, draft, mixed, or unknown subprotocols without fallback.
pub fn validateUpgradeResponse(header_block: []const u8, expected_accept: []const u8) WsError!void {
    return validateUpgradeResponseWithOptions(header_block, expected_accept, false, null);
}

/// Validate HTTP/1.1 101 response for managed listener (`require_managed_cap=true`) or
/// scoped dialer (`expected_scope != null`). Rejects `501`/`400` or missing/mismatched
/// `X-Octoii-Relay-Scope` explicitly as `error.UnsupportedCapability` (zero silent downgrade).
pub fn validateUpgradeResponseWithOptions(
    header_block: []const u8,
    expected_accept: []const u8,
    require_managed_cap: bool,
    expected_scope: ?PeerId,
) WsError!void {
    var lines = std.mem.splitSequence(u8, header_block, "\r\n");
    const status_line = lines.next() orelse return error.UpgradeRejected;

    if (!std.mem.startsWith(u8, status_line, "HTTP/1.1 ")) return error.UpgradeRejected;
    const rest = status_line["HTTP/1.1 ".len..];
    if (rest.len < 3) return error.UpgradeRejected;
    const code_str = rest[0..3];
    if (rest.len > 3 and rest[3] != ' ') return error.UpgradeRejected;

    if (!std.mem.eql(u8, code_str, "101")) {
        if (std.mem.eql(u8, code_str, "501")) return error.UnsupportedCapability;
        if ((require_managed_cap or expected_scope != null) and std.mem.eql(u8, code_str, "400")) {
            return error.UnsupportedCapability;
        }
        if (std.mem.eql(u8, code_str, "401") or std.mem.eql(u8, code_str, "403")) return error.Unauthorized;
        if (std.mem.eql(u8, code_str, "409")) return error.DuplicateRegistration;
        if (std.mem.eql(u8, code_str, "503")) return error.RelayUnavailable;
        return error.UpgradeRejected;
    }

    var expected_scope_hex: [64]u8 = undefined;
    if (expected_scope) |target| {
        const digits = "0123456789abcdef";
        for (target.bytes, 0..) |b, i| {
            expected_scope_hex[i * 2] = digits[b >> 4];
            expected_scope_hex[i * 2 + 1] = digits[b & 0x0f];
        }
    }

    var got_upgrade = false;
    var got_connection = false;
    var got_accept = false;
    var got_proto = false;
    var got_scope = false;

    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.UpgradeRejected;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "Upgrade")) {
            if (std.ascii.eqlIgnoreCase(val, "websocket")) got_upgrade = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Connection")) {
            var toks = std.mem.splitScalar(u8, val, ',');
            while (toks.next()) |tok| {
                if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, tok, " \t"), "upgrade")) {
                    got_connection = true;
                    break;
                }
            }
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Accept")) {
            if (got_accept) return error.UpgradeRejected;
            if (!std.mem.eql(u8, val, expected_accept)) return error.UpgradeRejected;
            got_accept = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Protocol")) {
            if (got_proto) return error.UpgradeRejected;
            if (!std.mem.eql(u8, val, subprotocol)) return error.UpgradeRejected;
            got_proto = true;
        } else if (std.ascii.eqlIgnoreCase(name, "X-Octoii-Relay-Scope")) {
            if (expected_scope == null) return error.UpgradeRejected;
            if (got_scope) return error.UnsupportedCapability;
            if (!std.mem.eql(u8, val, expected_scope_hex[0..64])) return error.UnsupportedCapability;
            got_scope = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Extensions")) {
            // RFC-0004: Disable message compression / extensions.
            if (val.len > 0) return error.UpgradeRejected;
        }
    }

    if (!got_upgrade or !got_connection or !got_accept or !got_proto) {
        return error.UpgradeRejected;
    }
    if (expected_scope != null and !got_scope) {
        return error.UnsupportedCapability;
    }
}

/// Encode a single FIN=1 masked client-to-server WebSocket frame into `out`.
pub fn encodeClientFrame(out: []u8, opcode: u4, payload: []const u8, mask: [4]u8) WsError![]const u8 {
    if (payload.len > max_frame_bytes) return error.InvalidPayloadSize;
    const hdr_len = writeMaskedHeader(out, opcode, payload.len, mask) catch return error.BufferTooSmall;
    if (out.len < hdr_len + payload.len) return error.BufferTooSmall;
    for (payload, 0..) |b, i| {
        out[hdr_len + i] = b ^ mask[i & 3];
    }
    return out[0 .. hdr_len + payload.len];
}

/// Encode an unmasked `octoii-relay.v1` `0x02 || dst(32) || dst_route_id(8 BE) || data`
/// message payload into `out` (42..65,536 bytes).
pub fn encodeSendMessage(out: []u8, dst: PeerId, dst_route_id: u64, data: []const u8) WsError![]const u8 {
    if (data.len == 0 or data.len > max_payload_bytes) return error.InvalidPayloadSize;
    const total_len: usize = 1 + peer_key_bytes + route_id_bytes + data.len;
    if (out.len < total_len) return error.BufferTooSmall;
    out[0] = frame_send;
    @memcpy(out[1 .. 1 + peer_key_bytes], &dst.bytes);
    std.mem.writeInt(u64, out[1 + peer_key_bytes .. 1 + peer_key_bytes + route_id_bytes], dst_route_id, .big);
    @memcpy(out[1 + peer_key_bytes + route_id_bytes .. total_len], data);
    return out[0..total_len];
}

/// Encode an `octoii-relay.v1` `0x02 || dst(32) || dst_route_id(8 BE) || data` frame
/// directly into a masked Binary WebSocket frame.
pub fn encodeSendFrame(out: []u8, dst: PeerId, dst_route_id: u64, data: []const u8, mask: [4]u8) WsError![]const u8 {
    if (data.len == 0 or data.len > max_payload_bytes) return error.InvalidPayloadSize;
    const total_len: usize = 1 + peer_key_bytes + route_id_bytes + data.len;
    const hdr_len = writeMaskedHeader(out, opcode_binary, total_len, mask) catch return error.BufferTooSmall;
    if (out.len < hdr_len + total_len) return error.BufferTooSmall;

    var rid_bytes: [route_id_bytes]u8 = undefined;
    std.mem.writeInt(u64, &rid_bytes, dst_route_id, .big);

    out[hdr_len] = frame_send ^ mask[0];
    for (dst.bytes, 0..) |b, i| {
        out[hdr_len + 1 + i] = b ^ mask[(1 + i) & 3];
    }
    for (rid_bytes, 0..) |b, i| {
        const off = 1 + peer_key_bytes + i;
        out[hdr_len + off] = b ^ mask[off & 3];
    }
    for (data, 0..) |b, i| {
        const off = 1 + peer_key_bytes + route_id_bytes + i;
        out[hdr_len + off] = b ^ mask[off & 3];
    }
    return out[0 .. hdr_len + total_len];
}

fn writeMaskedHeader(out: []u8, opcode: u4, payload_len: usize, mask: [4]u8) error{BufferTooSmall}!usize {
    var pos: usize = 0;
    if (out.len < 6) return error.BufferTooSmall;
    out[0] = 0x80 | @as(u8, opcode);
    if (payload_len < 126) {
        out[1] = 0x80 | @as(u8, @intCast(payload_len));
        pos = 2;
    } else if (payload_len <= 65535) {
        if (out.len < 8) return error.BufferTooSmall;
        out[1] = 0x80 | 126;
        std.mem.writeInt(u16, out[2..4], @intCast(payload_len), .big);
        pos = 4;
    } else {
        if (out.len < 14) return error.BufferTooSmall;
        out[1] = 0x80 | 127;
        std.mem.writeInt(u64, out[2..10], @intCast(payload_len), .big);
        pos = 10;
    }
    @memcpy(out[pos .. pos + 4], &mask);
    return pos + 4;
}

pub const RelayFrame = union(enum) {
    registered: u64,
    packet: struct {
        peer: PeerId,
        route_id: u64,
        data: []const u8,
    },
    unavailable: struct {
        peer: PeerId,
        route_id: u64,
    },
};

/// Decode one server-to-client `octoii-relay.v1` binary message (`0x01`, `0x03`, or `0x04`).
/// Rejects client-to-server `0x02`, unknown types, legacy draft1 lengths, empty payloads,
/// and messages exceeding `max_frame_bytes`.
pub fn decodeRelayMessage(msg: []const u8) WsError!RelayFrame {
    if (msg.len == 0 or msg.len > max_frame_bytes) return error.ProtocolError;
    switch (msg[0]) {
        frame_registered => {
            if (msg.len != 1 + route_id_bytes) return error.ProtocolError;
            const rid = std.mem.readInt(u64, msg[1 .. 1 + route_id_bytes], .big);
            return .{ .registered = rid };
        },
        frame_deliver => {
            if (msg.len < min_send_frame_bytes) return error.ProtocolError;
            var peer: PeerId = undefined;
            @memcpy(&peer.bytes, msg[1 .. 1 + peer_key_bytes]);
            const rid = std.mem.readInt(u64, msg[1 + peer_key_bytes .. 1 + peer_key_bytes + route_id_bytes], .big);
            return .{ .packet = .{
                .peer = peer,
                .route_id = rid,
                .data = msg[1 + peer_key_bytes + route_id_bytes ..],
            } };
        },
        frame_unavailable => {
            if (msg.len != 1 + peer_key_bytes + route_id_bytes) return error.ProtocolError;
            var peer: PeerId = undefined;
            @memcpy(&peer.bytes, msg[1 .. 1 + peer_key_bytes]);
            const rid = std.mem.readInt(u64, msg[1 + peer_key_bytes .. 1 + peer_key_bytes + route_id_bytes], .big);
            return .{ .unavailable = .{ .peer = peer, .route_id = rid } };
        },
        else => return error.ProtocolError,
    }
}

pub const ParsedItem = union(enum) {
    need_more,
    binary_message: []const u8,
    ping: []const u8,
    pong: []const u8,
    close,
};

/// Incremental RFC 6455 server-to-client WebSocket frame & message parser.
/// Enforces RFC 0002 §4's 65,536-byte cap BEFORE reassembly, preserves incomplete
/// headers/payloads/fragments across polls, and uses fixed pre-allocated storage.
pub const Parser = struct {
    // Raw decrypted byte stream buffer (sized to comfortably hold full TLS records).
    raw_buf: [16 * 1024]u8 = undefined,
    raw_start: usize = 0,
    raw_end: usize = 0,

    // Reassembled binary message buffer (returned slices point here until next call).
    msg_buf: [max_frame_bytes]u8 = undefined,
    msg_len: usize = 0,
    in_fragment: bool = false,

    // Control frame payload buffer (max 125 bytes per RFC 6455 §5.5).
    ctrl_buf: [125]u8 = undefined,
    ctrl_len: usize = 0,

    // Active frame parsing state.
    state: enum { header, payload } = .header,
    cur_fin: bool = false,
    cur_opcode: u4 = 0,
    cur_remaining: usize = 0,

    pub fn init() Parser {
        return .{};
    }

    pub fn rawBufferedLen(self: *const Parser) usize {
        return self.raw_end - self.raw_start;
    }

    pub fn writableSlice(self: *Parser) []u8 {
        self.compactRaw();
        return self.raw_buf[self.raw_end..];
    }

    pub fn advanceWrite(self: *Parser, n: usize) void {
        std.debug.assert(self.raw_end + n <= self.raw_buf.len);
        self.raw_end += n;
    }

    pub fn feed(self: *Parser, bytes: []const u8) error{BufferTooSmall}!void {
        const dst = self.writableSlice();
        if (bytes.len > dst.len) return error.BufferTooSmall;
        @memcpy(dst[0..bytes.len], bytes);
        self.raw_end += bytes.len;
    }

    fn compactRaw(self: *Parser) void {
        if (self.raw_start == 0) return;
        const len = self.raw_end - self.raw_start;
        if (len > 0) {
            std.mem.copyForwards(u8, self.raw_buf[0..len], self.raw_buf[self.raw_start..self.raw_end]);
        }
        self.raw_start = 0;
        self.raw_end = len;
    }

    pub fn nextItem(self: *Parser) WsError!ParsedItem {
        while (true) {
            const avail = self.raw_buf[self.raw_start..self.raw_end];
            switch (self.state) {
                .header => {
                    if (avail.len < 2) return .need_more;
                    const b0 = avail[0];
                    const b1 = avail[1];

                    const fin = (b0 & 0x80) != 0;
                    const rsv = b0 & 0x70;
                    const opcode: u4 = @truncate(b0 & 0x0F);
                    const masked = (b1 & 0x80) != 0;
                    const len7: u7 = @truncate(b1 & 0x7F);

                    // Reject extensions (RSV != 0) and server-masked frames (RFC 6455 §5.1).
                    if (rsv != 0 or masked) return error.ProtocolError;

                    var hdr_len: usize = 2;
                    var payload_len: u64 = len7;
                    if (len7 == 126) {
                        if (avail.len < 4) return .need_more;
                        payload_len = std.mem.readInt(u16, avail[2..4], .big);
                        if (payload_len < 126) return error.ProtocolError;
                        hdr_len = 4;
                    } else if (len7 == 127) {
                        if (avail.len < 10) return .need_more;
                        payload_len = std.mem.readInt(u64, avail[2..10], .big);
                        if ((payload_len & (@as(u64, 1) << 63)) != 0) return error.ProtocolError;
                        if (payload_len < 65536) return error.ProtocolError;
                        hdr_len = 10;
                    }

                    const is_control = (opcode & 0x8) != 0;
                    if (is_control) {
                        // Control frames MUST NOT be fragmented and MUST have payload <= 125 bytes.
                        if (!fin or payload_len > 125 or (opcode == opcode_close and payload_len == 1)) return error.ProtocolError;
                        switch (opcode) {
                            opcode_close, opcode_ping, opcode_pong => {},
                            else => return error.ProtocolError,
                        }
                        self.ctrl_len = 0;
                    } else {
                        switch (opcode) {
                            opcode_binary => {
                                if (self.in_fragment) return error.ProtocolError;
                                // Count bytes BEFORE reassembly.
                                if (payload_len > max_frame_bytes) return error.MessageTooLarge;
                                self.msg_len = 0;
                                self.in_fragment = !fin;
                            },
                            opcode_cont => {
                                if (!self.in_fragment) return error.ProtocolError;
                                // Count total message bytes BEFORE reassembly!
                                if (payload_len > max_frame_bytes - self.msg_len) return error.MessageTooLarge;
                                if (fin) self.in_fragment = false;
                            },
                            opcode_text => return error.ProtocolError,
                            else => return error.ProtocolError,
                        }
                    }

                    self.raw_start += hdr_len;
                    self.cur_fin = fin;
                    self.cur_opcode = opcode;
                    self.cur_remaining = @intCast(payload_len);
                    self.state = .payload;
                },
                .payload => {
                    const is_control = (self.cur_opcode & 0x8) != 0;
                    if (self.cur_remaining > 0) {
                        if (avail.len == 0) return .need_more;
                        const take = @min(avail.len, self.cur_remaining);
                        if (is_control) {
                            @memcpy(self.ctrl_buf[self.ctrl_len .. self.ctrl_len + take], avail[0..take]);
                            self.ctrl_len += take;
                        } else {
                            @memcpy(self.msg_buf[self.msg_len .. self.msg_len + take], avail[0..take]);
                            self.msg_len += take;
                        }
                        self.raw_start += take;
                        self.cur_remaining -= take;
                        if (self.cur_remaining > 0) return .need_more;
                    }

                    self.state = .header;
                    if (is_control) {
                        return switch (self.cur_opcode) {
                            opcode_ping => .{ .ping = self.ctrl_buf[0..self.ctrl_len] },
                            opcode_pong => .{ .pong = self.ctrl_buf[0..self.ctrl_len] },
                            opcode_close => .close,
                            else => unreachable,
                        };
                    }
                    if (self.cur_fin) {
                        const completed = self.msg_buf[0..self.msg_len];
                        self.msg_len = 0;
                        return .{ .binary_message = completed };
                    }
                    // Fragment finished, continue loop to parse next frame if already buffered.
                },
            }
        }
    }
};

fn buildTestServerFrame(out: []u8, fin: bool, rsv: u3, opcode: u4, masked: bool, payload: []const u8) []const u8 {
    var pos: usize = 0;
    out[0] = (if (fin) @as(u8, 0x80) else 0) | (@as(u8, rsv) << 4) | @as(u8, opcode);
    const mask_bit: u8 = if (masked) 0x80 else 0;
    if (payload.len < 126) {
        out[1] = mask_bit | @as(u8, @intCast(payload.len));
        pos = 2;
    } else if (payload.len <= 65535) {
        out[1] = mask_bit | 126;
        std.mem.writeInt(u16, out[2..4], @intCast(payload.len), .big);
        pos = 4;
    } else {
        out[1] = mask_bit | 127;
        std.mem.writeInt(u64, out[2..10], @intCast(payload.len), .big);
        pos = 10;
    }
    if (masked) {
        @memset(out[pos .. pos + 4], 0x55);
        pos += 4;
    }
    @memcpy(out[pos .. pos + payload.len], payload);
    return out[0 .. pos + payload.len];
}

test "RFC 6455 Sec-WebSocket-Accept vector, Host port formatting, and strict octoii-relay.v1 upgrade validation" {
    const accept = computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==");
    try std.testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &accept);

    // Host header omits default port 443 and includes non-default ports (with IPv6 brackets),
    // always sending sole `octoii-relay.v1` and explicit `X-Octoii-Relay-Role`.
    var req_buf: [512]u8 = undefined;
    const req443 = try formatUpgradeRequest(&req_buf, "/relay", "relay.example.com", 443, "dGhlIHNhbXBsZSBub25jZQ==", .listener);
    try std.testing.expect(std.mem.indexOf(u8, req443, "Host: relay.example.com\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req443, "Sec-WebSocket-Protocol: octoii-relay.v1\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req443, "X-Octoii-Relay-Role: listener\r\n") != null);

    const req8443 = try formatUpgradeRequest(&req_buf, "/relay", "localhost", 8443, "dGhlIHNhbXBsZSBub25jZQ==", .dialer);
    try std.testing.expect(std.mem.indexOf(u8, req8443, "Host: localhost:8443\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req8443, "Sec-WebSocket-Protocol: octoii-relay.v1\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, req8443, "X-Octoii-Relay-Role: dialer\r\n") != null);

    const req_v6 = try formatUpgradeRequest(&req_buf, "/relay", "::1", 8443, "dGhlIHNhbXBsZSBub25jZQ==", .listener);
    try std.testing.expect(std.mem.indexOf(u8, req_v6, "Host: [::1]:8443\r\n") != null);

    // Valid 101 response with exact `octoii-relay.v1`
    const valid =
        "HTTP/1.1 101 Switching Protocols\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: keep-alive, Upgrade\r\n" ++
        "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n" ++
        "Sec-WebSocket-Protocol: octoii-relay.v1";
    try validateUpgradeResponse(valid, &accept);

    // HTTP status error mappings
    try std.testing.expectError(error.Unauthorized, validateUpgradeResponse("HTTP/1.1 401 Unauthorized", &accept));
    try std.testing.expectError(error.Unauthorized, validateUpgradeResponse("HTTP/1.1 403 Forbidden", &accept));
    try std.testing.expectError(error.DuplicateRegistration, validateUpgradeResponse("HTTP/1.1 409 Conflict", &accept));
    try std.testing.expectError(error.RelayUnavailable, validateUpgradeResponse("HTTP/1.1 503 Service Unavailable", &accept));
    try std.testing.expectError(error.UpgradeRejected, validateUpgradeResponse("HTTP/1.1 400 Bad Request", &accept));

    // Negative subprotocol / header cases: missing, draft1, draft2, unknown, mixed, duplicate, bad accept, extensions.
    for ([_][]const u8{
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong=\r\nSec-WebSocket-Protocol: octoii-relay.v1",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: octoii-relay.draft1",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: octoii-relay.draft2",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: octoii-relay.v2",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: octoii-relay.v1, octoii-relay.draft2",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: octoii-relay.v1\r\nSec-WebSocket-Protocol: octoii-relay.v1",
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSec-WebSocket-Protocol: octoii-relay.v1\r\nSec-WebSocket-Extensions: permessage-deflate",
    }) |bad_resp| {
        try std.testing.expectError(error.UpgradeRejected, validateUpgradeResponse(bad_resp, &accept));
    }
}

test "WS parser handles partial reads, fragmentation with interleaved ping, and exact 65536B boundary" {
    var p = Parser.init();
    var wire: [128]u8 = undefined;

    // Fragment 1 (FIN=0, binary): 0x03 || peer(32) || route_id(8 BE = 77)
    var frag1_data: [41]u8 = undefined;
    frag1_data[0] = frame_deliver;
    @memset(frag1_data[1..33], 0xAB);
    std.mem.writeInt(u64, frag1_data[33..41], 77, .big);
    const f1 = buildTestServerFrame(&wire, false, 0, opcode_binary, false, &frag1_data);

    // Feed 1 byte at a time to ensure partial state is preserved across calls!
    for (f1) |b| {
        try p.feed(&.{b});
        try std.testing.expectEqual(ParsedItem.need_more, try p.nextItem());
    }

    // Interleaved Ping while binary message is fragmented!
    const ping_frame = buildTestServerFrame(&wire, true, 0, opcode_ping, false, "hb");
    try p.feed(ping_frame);
    switch (try p.nextItem()) {
        .ping => |pl| try std.testing.expectEqualStrings("hb", pl),
        else => return error.TestUnexpectedResult,
    }

    // Fragment 2 (FIN=1, continuation): payload "hello"
    const f2 = buildTestServerFrame(&wire, true, 0, opcode_cont, false, "hello");
    try p.feed(f2);
    switch (try p.nextItem()) {
        .binary_message => |msg| {
            const rf = try decodeRelayMessage(msg);
            switch (rf) {
                .packet => |pkt| {
                    const expected_peer = PeerId{ .bytes = @splat(0xAB) };
                    try std.testing.expect(pkt.peer.eql(expected_peer));
                    try std.testing.expectEqual(@as(u64, 77), pkt.route_id);
                    try std.testing.expectEqualStrings("hello", pkt.data);
                },
                else => return error.TestUnexpectedResult,
            }
        },
        else => return error.TestUnexpectedResult,
    }

    // Exact 65536-byte send frame encoding boundary (65495 payload bytes -> 64-bit WS length header).
    var tx_buf: [max_tx_ws_frame_bytes]u8 = undefined;
    const max_payload: [max_payload_bytes]u8 = @splat(0x5A);
    const encoded = try encodeSendFrame(&tx_buf, .{ .bytes = @splat(0x11) }, 0x0102030405060708, &max_payload, .{ 1, 2, 3, 4 });
    try std.testing.expectEqual(@as(usize, 14 + max_frame_bytes), encoded.len);

    // Payload size 0 and 65496 must be rejected.
    try std.testing.expectError(error.InvalidPayloadSize, encodeSendFrame(&tx_buf, .{ .bytes = @splat(0x11) }, 0, &.{}, .{ 1, 2, 3, 4 }));
    var over_payload: [max_payload_bytes + 1]u8 = @splat(0x5A);
    try std.testing.expectError(error.InvalidPayloadSize, encodeSendFrame(&tx_buf, .{ .bytes = @splat(0x11) }, 1, &over_payload, .{ 1, 2, 3, 4 }));
}

test "WS parser and octoii-relay.v1 decoder reject negative/malformed frames before reassembly" {
    var wire: [256]u8 = undefined;

    // 1. Text frame rejected
    {
        var p = Parser.init();
        try p.feed(buildTestServerFrame(&wire, true, 0, opcode_text, false, "hi"));
        try std.testing.expectError(error.ProtocolError, p.nextItem());
    }
    // 2. RSV bit set (compression) rejected
    {
        var p = Parser.init();
        try p.feed(buildTestServerFrame(&wire, true, 0x4, opcode_binary, false, "hi"));
        try std.testing.expectError(error.ProtocolError, p.nextItem());
    }
    // 3. Server-to-client MASK=1 rejected
    {
        var p = Parser.init();
        try p.feed(buildTestServerFrame(&wire, true, 0, opcode_binary, true, "hi"));
        try std.testing.expectError(error.ProtocolError, p.nextItem());
    }
    // 4. Oversize header (>65536) rejected BEFORE payload arrives
    {
        var p = Parser.init();
        var hdr: [10]u8 = undefined;
        hdr[0] = @as(u8, 0x80) | opcode_binary;
        hdr[1] = 127;
        std.mem.writeInt(u64, hdr[2..10], max_frame_bytes + 1, .big);
        try p.feed(&hdr);
        try std.testing.expectError(error.MessageTooLarge, p.nextItem());
    }
    // 5. Fragmented message exceeding 65536 rejected BEFORE reassembly
    {
        var p = Parser.init();
        var hdr1: [4]u8 = .{ opcode_binary, 126, 0, 0 };
        std.mem.writeInt(u16, hdr1[2..4], 128, .big);
        try p.feed(&hdr1);
        var chunk: [128]u8 = @splat(0x01);
        try p.feed(&chunk);
        try std.testing.expectEqual(ParsedItem.need_more, try p.nextItem());

        var hdr2: [4]u8 = .{ @as(u8, 0x80) | opcode_cont, 126, 0, 0 };
        std.mem.writeInt(u16, hdr2[2..4], 65409, .big); // 128 + 65409 exceeds the message cap.
        try p.feed(&hdr2);
        try std.testing.expectError(error.MessageTooLarge, p.nextItem());
    }
    // 6. Fragmented control frame rejected
    {
        var p = Parser.init();
        try p.feed(buildTestServerFrame(&wire, false, 0, opcode_ping, false, "x"));
        try std.testing.expectError(error.ProtocolError, p.nextItem());
    }
    // 7. Malformed v1 binary messages rejected (including legacy draft1 lengths and wrong direction)
    try std.testing.expectError(error.ProtocolError, decodeRelayMessage(&.{}));
    try std.testing.expectError(error.ProtocolError, decodeRelayMessage(&.{frame_registered})); // legacy draft1 1B
    try std.testing.expectError(error.ProtocolError, decodeRelayMessage(&.{ frame_registered, 0, 0, 0, 0, 0, 0, 0 })); // 8B short
    try std.testing.expectError(error.ProtocolError, decodeRelayMessage(&.{ frame_registered, 0, 0, 0, 0, 0, 0, 0, 0, 0 })); // 10B long
    var wrong_dir_send: [42]u8 = @splat(0x00);
    wrong_dir_send[0] = frame_send;
    try std.testing.expectError(error.ProtocolError, decodeRelayMessage(&wrong_dir_send));
    var legacy_deliver: [34]u8 = @splat(0x00);
    legacy_deliver[0] = frame_deliver;
    try std.testing.expectError(error.ProtocolError, decodeRelayMessage(&legacy_deliver));
    var empty_deliver: [41]u8 = @splat(0x00);
    empty_deliver[0] = frame_deliver;
    try std.testing.expectError(error.ProtocolError, decodeRelayMessage(&empty_deliver));
    var legacy_unavail: [33]u8 = @splat(0x00);
    legacy_unavail[0] = frame_unavailable;
    try std.testing.expectError(error.ProtocolError, decodeRelayMessage(&legacy_unavail));
    var long_unavail: [42]u8 = @splat(0x00);
    long_unavail[0] = frame_unavailable;
    try std.testing.expectError(error.ProtocolError, decodeRelayMessage(&long_unavail));
}

test "reject nonminimal WebSocket lengths and truncated close codes" {
    for ([_][]const u8{ &.{ 0x82, 126, 0, 1 }, &.{ 0x82, 127, 0, 0, 0, 0, 0, 0, 1, 0 }, &.{ 0x88, 1, 3 } }) |frame| {
        var parser = Parser.init();
        try parser.feed(frame);
        try std.testing.expectError(error.ProtocolError, parser.nextItem());
    }
}

test "RFC-0004 octoii-relay.v1 canonical golden vectors and boundary codec checks" {
    // K = 00..1f ascending, R = 01 02 03 04 05 06 07 08
    var k: PeerId = undefined;
    for (&k.bytes, 0..) |*b, i| b.* = @intCast(i);
    const r: u64 = 0x0102030405060708;

    // 1. Listener registered (9 bytes): 01 00 00 00 00 00 00 00 00
    const vec_listener_reg = [_]u8{ 0x01, 0, 0, 0, 0, 0, 0, 0, 0 };
    switch (try decodeRelayMessage(&vec_listener_reg)) {
        .registered => |rid| try std.testing.expectEqual(@as(u64, 0), rid),
        else => return error.TestUnexpectedResult,
    }

    // 2. Dialer registered (9 bytes): 01 R
    const vec_dialer_reg = [_]u8{ 0x01, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    switch (try decodeRelayMessage(&vec_dialer_reg)) {
        .registered => |rid| try std.testing.expectEqual(r, rid),
        else => return error.TestUnexpectedResult,
    }

    // 3. Send to temporary route (42 bytes): 02 K R ff
    const vec_send = [_]u8{
        0x02,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0xff,
    };
    var msg_buf: [max_frame_bytes]u8 = undefined;
    const enc_send_msg = try encodeSendMessage(&msg_buf, k, r, &.{0xff});
    try std.testing.expectEqual(@as(usize, 42), enc_send_msg.len);
    try std.testing.expectEqualSlices(u8, &vec_send, enc_send_msg);

    // Also verify masked WS client send frame unmasks to exact golden vector `vec_send`.
    var tx_buf: [max_tx_ws_frame_bytes]u8 = undefined;
    const mask: [4]u8 = .{ 0x12, 0x34, 0x56, 0x78 };
    const enc_ws = try encodeSendFrame(&tx_buf, k, r, &.{0xff}, mask);
    try std.testing.expectEqual(@as(usize, 6 + 42), enc_ws.len);
    var unmasked: [42]u8 = undefined;
    for (0..42) |i| unmasked[i] = enc_ws[6 + i] ^ mask[i & 3];
    try std.testing.expectEqualSlices(u8, &vec_send, &unmasked);

    // Zero route_id send vector: 02 K 00..00 ff
    var vec_send_zero = vec_send;
    @memset(vec_send_zero[33..41], 0x00);
    const enc_send_zero = try encodeSendMessage(&msg_buf, k, 0, &.{0xff});
    try std.testing.expectEqualSlices(u8, &vec_send_zero, enc_send_zero);

    // 4. Deliver from temporary route (42 bytes): 03 K R ff + zero route_id
    var vec_deliver = vec_send;
    vec_deliver[0] = 0x03;
    switch (try decodeRelayMessage(&vec_deliver)) {
        .packet => |pkt| {
            try std.testing.expect(pkt.peer.eql(k));
            try std.testing.expectEqual(r, pkt.route_id);
            try std.testing.expectEqualSlices(u8, &.{0xff}, pkt.data);
        },
        else => return error.TestUnexpectedResult,
    }
    var vec_deliver_zero = vec_deliver;
    @memset(vec_deliver_zero[33..41], 0x00);
    switch (try decodeRelayMessage(&vec_deliver_zero)) {
        .packet => |pkt| {
            try std.testing.expect(pkt.peer.eql(k));
            try std.testing.expectEqual(@as(u64, 0), pkt.route_id);
            try std.testing.expectEqualSlices(u8, &.{0xff}, pkt.data);
        },
        else => return error.TestUnexpectedResult,
    }

    // 5. Unavailable (41 bytes): 04 K R + zero route_id
    var vec_unav: [41]u8 = undefined;
    @memcpy(&vec_unav, vec_send[0..41]);
    vec_unav[0] = 0x04;
    switch (try decodeRelayMessage(&vec_unav)) {
        .unavailable => |u| {
            try std.testing.expect(u.peer.eql(k));
            try std.testing.expectEqual(r, u.route_id);
        },
        else => return error.TestUnexpectedResult,
    }
    var vec_unav_zero = vec_unav;
    @memset(vec_unav_zero[33..41], 0x00);
    switch (try decodeRelayMessage(&vec_unav_zero)) {
        .unavailable => |u| {
            try std.testing.expect(u.peer.eql(k));
            try std.testing.expectEqual(@as(u64, 0), u.route_id);
        },
        else => return error.TestUnexpectedResult,
    }

    // 6. Exact 65,495-byte max deliver decode succeeds; 65,537-byte oversized decode fails.
    var max_deliv: [max_frame_bytes]u8 = undefined;
    max_deliv[0] = frame_deliver;
    @memcpy(max_deliv[1..33], &k.bytes);
    std.mem.writeInt(u64, max_deliv[33..41], r, .big);
    @memset(max_deliv[41..], 0xCC);
    switch (try decodeRelayMessage(&max_deliv)) {
        .packet => |pkt| {
            try std.testing.expect(pkt.peer.eql(k));
            try std.testing.expectEqual(r, pkt.route_id);
            try std.testing.expectEqual(@as(usize, max_payload_bytes), pkt.data.len);
        },
        else => return error.TestUnexpectedResult,
    }
    var over_deliv: [max_frame_bytes + 1]u8 = @splat(0xCC);
    over_deliv[0] = frame_deliver;
    try std.testing.expectError(error.ProtocolError, decodeRelayMessage(&over_deliv));
    try std.testing.expectError(error.InvalidPayloadSize, encodeSendMessage(&msg_buf, k, r, &.{}));
    var over_pl: [max_payload_bytes + 1]u8 = @splat(0xCC);
    try std.testing.expectError(error.InvalidPayloadSize, encodeSendMessage(&msg_buf, k, r, &over_pl));
}
