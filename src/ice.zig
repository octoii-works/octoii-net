// Optional host-only ICE adapter. The callback owns no endpoint references.
// Public SDK bindings are strictly loopback-bound (`127.0.0.1` or `::1`).
// Wildcard dual-stack (`::`) is restricted to controlled experiments only.
const std = @import("std");
const c = @import("c_openssl");
const path = @import("path.zig");
const control = @import("ice_control.zig");
const probe = @import("probe.zig");
pub const enabled = @hasDecl(c, "juice_create");

pub const LoopbackFamily = path.IceLoopbackFamily;

/// Internal policy selector used by the sanitizer and selected-pair verifier.
/// Public SDK callers may only construct `.ip4` or `.ip6` (strictly loopback-bound sockets).
pub const PolicyFamily = enum {
    ip4,
    ip6,
    wildcard_dual_stack,

    pub fn fromPublic(f: LoopbackFamily) PolicyFamily {
        return switch (f) {
            .ip4 => .ip4,
            .ip6 => .ip6,
        };
    }
};

pub const max_candidates = control.max_candidates;
pub const max_description_bytes = control.max_description_bytes;
pub const max_candidate_line_bytes: usize = 255;

pub const Agent = if (enabled) Juice else opaque {};
const packets = @import("ice_packets.zig");

const Juice = struct {
    handle: ?*c.juice_agent_t = null,
    next: ?*Juice = null,
    inbox: packets.Inbox = .{},
    policy: PolicyFamily = .ip4,
    allowed_remotes: [max_candidates]LoopbackCandidate = undefined,
    allowed_remote_count: usize = 0,
    invalidated: std.atomic.Value(bool) = .init(false),

    pub fn create(storage: *@import("budget.zig").BudgetedAllocator, family: LoopbackFamily) !*Juice {
        const self = try storage.createTracked(Juice);
        errdefer storage.allocator().destroy(self);
        const policy = PolicyFamily.fromPublic(family);
        self.* = .{ .policy = policy };
        const bind_addr: [*:0]const u8 = switch (family) {
            .ip4 => "127.0.0.1",
            .ip6 => "::1",
        };
        self.handle = createHandle(self, bind_addr, 0) orelse return error.IceUnavailable;
        return self;
    }

    fn createHandle(self: *Juice, bind_addr: [*:0]const u8, port: u16) ?*c.juice_agent_t {
        const cfg = c.juice_config_t{
            .bind_address = bind_addr,
            .local_port_range_begin = port,
            .local_port_range_end = port,
            .concurrency_mode = c.JUICE_CONCURRENCY_MODE_POLL,
            .cb_recv = enqueue,
            .user_ptr = self,
        };
        return c.juice_create(&cfg);
    }

    pub fn invalidate(self: *Juice) void {
        self.invalidated.store(true, .release);
    }

    pub fn destroy(self: *Juice, alloc: std.mem.Allocator) void {
        self.invalidated.store(true, .release);
        if (self.handle) |h| {
            c.juice_destroy(h);
            self.handle = null;
        }
        alloc.destroy(self);
    }

    fn gatherLocalDescription(self: *Juice, out_buf: *control.Buffer) ![:0]const u8 {
        const h = self.handle orelse return error.IceUnavailable;
        var raw_buf: control.Buffer = undefined;
        defer std.crypto.secureZero(u8, &raw_buf);
        @memset(&raw_buf, 0);
        if (c.juice_gather_candidates(h) != 0 or
            c.juice_get_local_description(h, &raw_buf, raw_buf.len) != 0)
        {
            return error.IceGatherFailed;
        }
        const raw = std.mem.sliceTo(&raw_buf, 0);
        return (try parseAndSanitizeLoopbackPolicy(raw, self.policy, out_buf)).sdp;
    }

    fn applyRemoteDescription(self: *Juice, remote_raw: []const u8) !void {
        const h = self.handle orelse return error.IceUnavailable;
        var remote_clean_buf: control.Buffer = undefined;
        defer std.crypto.secureZero(u8, &remote_clean_buf);
        const sanitized = try parseAndSanitizeLoopbackPolicy(remote_raw, self.policy, &remote_clean_buf);
        self.allowed_remote_count = sanitized.usable_candidates;
        @memcpy(self.allowed_remotes[0..sanitized.usable_candidates], sanitized.candidates[0..sanitized.usable_candidates]);
        if (c.juice_set_remote_description(h, sanitized.sdp.ptr) != 0) {
            self.allowed_remote_count = 0;
            return error.InvalidDescription;
        }
    }

    pub fn exchange(self: *Juice, ch: *control.Channel, dialer: bool) !void {
        var buf: control.Buffer = undefined;
        defer std.crypto.secureZero(u8, &buf);
        var sanitized_buf: control.Buffer = undefined;
        defer std.crypto.secureZero(u8, &sanitized_buf);

        for ([_]bool{ !dialer, dialer }) |sending| {
            _ = try ch.remaining();
            if (sending) {
                const local = try self.gatherLocalDescription(&sanitized_buf);
                try ch.writeDescription(local);
            } else {
                const remote_raw = try ch.readDescription(&buf);
                try self.applyRemoteDescription(remote_raw);
            }
        }
    }

    /// Query libjuice's actual selected remote address/port & candidate type and verify
    /// against both loopback policy and the negotiated remote candidate set.
    /// Rejects `prflx`, un-negotiated ports, non-loopback addresses, or mismatched families.
    pub fn verifySelected(self: *Juice) error{SelectedCandidateDisallowed}!void {
        if (self.invalidated.load(.acquire)) return error.SelectedCandidateDisallowed;
        const h = self.handle orelse return error.SelectedCandidateDisallowed;
        if (c.juice_get_state(h) != c.JUICE_STATE_COMPLETED) return error.SelectedCandidateDisallowed;

        var local_addr_buf: [c.JUICE_MAX_ADDRESS_STRING_LEN]u8 = @splat(0);
        var remote_addr_buf: [c.JUICE_MAX_ADDRESS_STRING_LEN]u8 = @splat(0);
        const rc_addr = if (self.policy == .wildcard_dual_stack)
            c.juice_get_selected_addresses(h, null, 0, &remote_addr_buf, remote_addr_buf.len)
        else
            c.juice_get_selected_addresses(h, &local_addr_buf, local_addr_buf.len, &remote_addr_buf, remote_addr_buf.len);
        if (rc_addr != c.JUICE_ERR_SUCCESS) return error.SelectedCandidateDisallowed;

        var remote_cand_buf: [c.JUICE_MAX_CANDIDATE_SDP_STRING_LEN]u8 = @splat(0);
        if (c.juice_get_selected_candidates(h, null, 0, &remote_cand_buf, remote_cand_buf.len) != c.JUICE_ERR_SUCCESS) {
            return error.SelectedCandidateDisallowed;
        }

        const local_slice: ?[]const u8 = if (self.policy == .wildcard_dual_stack)
            null
        else
            std.mem.sliceTo(&local_addr_buf, 0);
        const remote_addr_slice = std.mem.sliceTo(&remote_addr_buf, 0);
        const remote_cand_slice = std.mem.sliceTo(&remote_cand_buf, 0);

        try verifySelectedPair(
            self.policy,
            self.allowed_remotes[0..self.allowed_remote_count],
            local_slice,
            remote_addr_slice,
            remote_cand_slice,
        );
    }

    pub fn complete(self: *Juice) !bool {
        if (self.invalidated.load(.acquire)) return error.SelectedCandidateDisallowed;
        const h = self.handle orelse return error.IceFailed;
        return switch (c.juice_get_state(h)) {
            c.JUICE_STATE_COMPLETED => {
                self.verifySelected() catch {
                    self.invalidated.store(true, .release);
                    return error.SelectedCandidateDisallowed;
                };
                return true;
            },
            c.JUICE_STATE_FAILED => error.IceFailed,
            else => false,
        };
    }

    /// Runtime policy check invoked under engine lock before using an installed carrier.
    /// Catches post-completion selected-pair drift (e.g. late prflx USE-CANDIDATE) or failure.
    pub fn isPolicyValid(self: *Juice) bool {
        self.verifySelected() catch {
            self.invalidated.store(true, .release);
            return false;
        };
        return true;
    }

    pub fn binding(self: *Juice) path.Carrier {
        return .{ .context = self, .send = send, .receive = receive };
    }

    fn send(ctx: *anyopaque, data: []const u8) void {
        const self: *Juice = @ptrCast(@alignCast(ctx));
        if (!self.isPolicyValid()) return;
        const h = self.handle orelse return;
        var scratch: [probe.size]u8 = undefined;
        const packet = packets.encode(data, &scratch);
        _ = c.juice_send(h, packet.ptr, packet.len);
    }

    fn enqueue(_: ?*c.juice_agent_t, data: [*c]const u8, len: usize, ctx: ?*anyopaque) callconv(.c) void {
        const self: *Juice = @ptrCast(@alignCast(ctx.?));
        if (self.invalidated.load(.acquire)) return;
        if (data != null) _ = self.inbox.push(data[0..len]);
    }

    fn receive(ctx: *anyopaque, buf: []u8) ?usize {
        const self: *Juice = @ptrCast(@alignCast(ctx));
        if (!self.isPolicyValid()) return null;
        return self.inbox.pop(buf);
    }
};

fn isIceChar(b: u8) bool {
    return std.ascii.isAlphanumeric(b) or b == '+' or b == '/';
}

fn validateIceToken(tok: []const u8, min_len: usize, max_len: usize) !void {
    if (tok.len < min_len or tok.len > max_len) return error.InvalidDescription;
    for (tok) |b| if (!isIceChar(b)) return error.InvalidDescription;
}

pub const CandidateFamily = enum { ip4, ip6 };

pub const LoopbackCandidate = struct {
    family: CandidateFamily,
    port: u16,
    priority: u32,
};

pub const SanitizedDescription = struct {
    sdp: [:0]const u8,
    raw_candidates: usize,
    usable_candidates: usize,
    deduped_candidates: usize,
    candidates: [max_candidates]LoopbackCandidate,
};

fn parseLoopbackFamily(addr_text: []const u8) !CandidateFamily {
    if (addr_text.len == 0 or addr_text.len > 64) return error.InvalidDescription;
    // Reject IPv6 zone indices and hostnames immediately.
    if (std.mem.indexOfScalar(u8, addr_text, '%') != null) return error.InvalidDescription;
    if (std.Io.net.Ip4Address.parse(addr_text, 1)) |v4| {
        if (std.mem.eql(u8, &v4.bytes, &.{ 127, 0, 0, 1 })) return .ip4;
        return error.InvalidDescription;
    } else |_| {}
    if (std.Io.net.Ip6Address.parse(addr_text, 1)) |v6| {
        // Require strict canonical IPv6 loopback (::1) in SDP, rejecting IPv4-mapped ::ffff:127.0.0.1 etc.
        var expected: [16]u8 = @splat(0);
        expected[15] = 1;
        if (std.mem.eql(u8, &v6.bytes, &expected)) return .ip6;
        return error.InvalidDescription;
    } else |_| {}
    return error.InvalidDescription;
}

pub const SelectedEndpoint = struct {
    family: CandidateFamily,
    port: u16,
};

/// Parse a `libjuice` `host:port` selected address string (unbracketed IPv6 or IPv4),
/// normalizing IPv4-mapped IPv6 (`::ffff:127.0.0.1`) to `.ip4`, and rejecting any
/// non-loopback address, zone index, or port 0.
pub fn parseSelectedAddress(addr_port: []const u8) error{SelectedCandidateDisallowed}!SelectedEndpoint {
    if (addr_port.len == 0 or addr_port.len > 64) return error.SelectedCandidateDisallowed;
    if (std.mem.indexOfAny(u8, addr_port, "%[] \r\n\t") != null) return error.SelectedCandidateDisallowed;
    const sep = std.mem.lastIndexOfScalar(u8, addr_port, ':') orelse return error.SelectedCandidateDisallowed;
    const host = addr_port[0..sep];
    const port_str = addr_port[sep + 1 ..];
    if (host.len == 0 or port_str.len == 0) return error.SelectedCandidateDisallowed;
    for (port_str) |b| if (!std.ascii.isDigit(b)) return error.SelectedCandidateDisallowed;
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.SelectedCandidateDisallowed;
    if (port == 0) return error.SelectedCandidateDisallowed;

    if (std.Io.net.Ip4Address.parse(host, port)) |v4| {
        if (std.mem.eql(u8, &v4.bytes, &.{ 127, 0, 0, 1 })) return .{ .family = .ip4, .port = port };
        return error.SelectedCandidateDisallowed;
    } else |_| {}

    if (std.Io.net.Ip6Address.parse(host, port)) |v6| {
        // Normalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 before loopback check.
        const zero_prefix: [10]u8 = @splat(0);
        if (std.mem.eql(u8, v6.bytes[0..10], &zero_prefix) and v6.bytes[10] == 0xff and v6.bytes[11] == 0xff) {
            if (std.mem.eql(u8, v6.bytes[12..16], &.{ 127, 0, 0, 1 })) {
                return .{ .family = .ip4, .port = port };
            }
            return error.SelectedCandidateDisallowed;
        }
        var v6_loopback: [16]u8 = @splat(0);
        v6_loopback[15] = 1;
        if (std.mem.eql(u8, &v6.bytes, &v6_loopback)) return .{ .family = .ip6, .port = port };
        return error.SelectedCandidateDisallowed;
    } else |_| {}

    return error.SelectedCandidateDisallowed;
}

/// Verify that a `libjuice` selected candidate SDP line is strictly a UDP `typ host`
/// candidate (rejecting `typ prflx`, `typ srflx`, `typ relay`, TCP, or malformed lines).
fn verifySelectedCandidateIsHost(cand_sdp: []const u8) error{SelectedCandidateDisallowed}!void {
    const trimmed = std.mem.trimEnd(u8, cand_sdp, "\r\n");
    if (!std.mem.startsWith(u8, trimmed, "a=candidate:")) return error.SelectedCandidateDisallowed;
    var fields = std.mem.splitScalar(u8, trimmed, ' ');
    _ = fields.next() orelse return error.SelectedCandidateDisallowed; // a=candidate:<foundation>
    const comp = fields.next() orelse return error.SelectedCandidateDisallowed;
    const proto = fields.next() orelse return error.SelectedCandidateDisallowed;
    _ = fields.next() orelse return error.SelectedCandidateDisallowed; // priority
    _ = fields.next() orelse return error.SelectedCandidateDisallowed; // address
    _ = fields.next() orelse return error.SelectedCandidateDisallowed; // port
    const typ_kw = fields.next() orelse return error.SelectedCandidateDisallowed;
    const typ_val = fields.next() orelse return error.SelectedCandidateDisallowed;
    if (!std.mem.eql(u8, comp, "1")) return error.SelectedCandidateDisallowed;
    if (!std.ascii.eqlIgnoreCase(proto, "UDP")) return error.SelectedCandidateDisallowed;
    if (!std.mem.eql(u8, typ_kw, "typ") or !std.mem.eql(u8, typ_val, "host")) {
        return error.SelectedCandidateDisallowed;
    }
}

/// Verify that the selected pair reported by libjuice complies with:
/// 1. Local address matches strictly loopback-bound socket family (omitted only for
///    controlled wildcard dual-stack where libjuice's local candidate slot is unreliable).
/// 2. Selected remote candidate is `typ host` (never `typ prflx`, `srflx`, or `relay`).
/// 3. Normalized selected remote IP/port is strictly loopback, compatible with `policy`,
///    and matches one of the negotiated remote candidates in `allowed_remotes`.
pub fn verifySelectedPair(
    policy: PolicyFamily,
    allowed_remotes: []const LoopbackCandidate,
    local_addr_port: ?[]const u8,
    remote_addr_port: []const u8,
    remote_cand_sdp: []const u8,
) error{SelectedCandidateDisallowed}!void {
    if (policy != .wildcard_dual_stack) {
        const local_str = local_addr_port orelse return error.SelectedCandidateDisallowed;
        const local = try parseSelectedAddress(local_str);
        if (!familyCompatible(policy, local.family)) return error.SelectedCandidateDisallowed;
    }

    try verifySelectedCandidateIsHost(remote_cand_sdp);
    const remote = try parseSelectedAddress(remote_addr_port);
    if (!familyCompatible(policy, remote.family)) return error.SelectedCandidateDisallowed;

    for (allowed_remotes) |cand| {
        if (cand.family == remote.family and cand.port == remote.port) return;
    }
    return error.SelectedCandidateDisallowed;
}

fn familyCompatible(policy: PolicyFamily, cand: CandidateFamily) bool {
    return switch (policy) {
        .ip4 => cand == .ip4,
        .ip6 => cand == .ip6,
        .wildcard_dual_stack => true,
    };
}

pub fn parseAndSanitizeLoopback(
    body: []const u8,
    local_family: LoopbackFamily,
    out: *control.Buffer,
) !SanitizedDescription {
    return parseAndSanitizeLoopbackPolicy(body, PolicyFamily.fromPublic(local_family), out);
}

/// Strictly validate, deduplicate, family-filter, and canonicalize a bounded loopback
/// ICE description before handing anything to libjuice.
///
/// Enforced bounds:
/// - Description bytes: 1..4095 (no NUL bytes, no embedded CR)
/// - Raw candidate lines: 1..16 (>16 returns `error.TooManyCandidates`)
/// - Per-candidate line length: <= 255 bytes
/// - Allowed addresses: literal `127.0.0.1` and `::1` UDP `typ host` component 1 only
/// - Unknown attributes, hostnames, non-loopback IPs, TCP/non-host candidates: rejected
/// - Duplicate `(family, port)` entries: deduplicated keeping highest priority
/// - Filtered to `policy` and sorted by descending priority; 0 remaining -> `error.NoUsableCandidates`.
pub fn parseAndSanitizeLoopbackPolicy(
    body: []const u8,
    policy: PolicyFamily,
    out: *control.Buffer,
) !SanitizedDescription {
    if (body.len == 0 or body.len > max_description_bytes) return error.InvalidDescription;
    if (std.mem.indexOfScalar(u8, body, 0) != null) return error.InvalidDescription;

    var ufrag: ?[]const u8 = null;
    var pwd: ?[]const u8 = null;
    var seen_eoc = false;
    var seen_opts = false;

    var raw_candidates: usize = 0;
    var deduped_count: usize = 0;
    var candidates: [max_candidates]LoopbackCandidate = undefined;
    var usable_count: usize = 0;

    var lines = std.mem.splitScalar(u8, body, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.indexOfScalar(u8, line, '\r') != null) return error.InvalidDescription;
        if (line.len == 0) continue;

        if (std.mem.startsWith(u8, line, "a=ice-ufrag:")) {
            if (ufrag != null) return error.InvalidDescription;
            const val = line["a=ice-ufrag:".len..];
            try validateIceToken(val, 4, 64);
            ufrag = val;
        } else if (std.mem.startsWith(u8, line, "a=ice-pwd:")) {
            if (pwd != null) return error.InvalidDescription;
            const val = line["a=ice-pwd:".len..];
            try validateIceToken(val, 22, 128);
            pwd = val;
        } else if (std.mem.eql(u8, line, "a=end-of-candidates")) {
            if (seen_eoc) return error.InvalidDescription;
            seen_eoc = true;
        } else if (std.mem.eql(u8, line, "a=ice-options:ice2")) {
            if (seen_opts) return error.InvalidDescription;
            seen_opts = true;
        } else if (std.mem.startsWith(u8, line, "a=candidate:")) {
            if (line.len > max_candidate_line_bytes) return error.InvalidDescription;
            raw_candidates += 1;
            if (raw_candidates > max_candidates) return error.TooManyCandidates;

            var fields = std.mem.splitScalar(u8, line, ' ');
            const f0 = fields.next() orelse return error.InvalidDescription;
            const foundation = f0["a=candidate:".len..];
            try validateIceToken(foundation, 1, 32);

            const component = fields.next() orelse return error.InvalidDescription;
            if (!std.mem.eql(u8, component, "1")) return error.InvalidDescription;

            const transport = fields.next() orelse return error.InvalidDescription;
            if (!std.ascii.eqlIgnoreCase(transport, "UDP")) return error.InvalidDescription;

            const prio_str = fields.next() orelse return error.InvalidDescription;
            if (prio_str.len == 0) return error.InvalidDescription;
            for (prio_str) |b| if (!std.ascii.isDigit(b)) return error.InvalidDescription;
            const priority = std.fmt.parseInt(u32, prio_str, 10) catch return error.InvalidDescription;
            if (priority == 0) return error.InvalidDescription;

            const addr_str = fields.next() orelse return error.InvalidDescription;
            const cand_family = try parseLoopbackFamily(addr_str);

            const port_str = fields.next() orelse return error.InvalidDescription;
            if (port_str.len == 0) return error.InvalidDescription;
            for (port_str) |b| if (!std.ascii.isDigit(b)) return error.InvalidDescription;
            const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidDescription;
            if (port == 0) return error.InvalidDescription;

            const typ_kw = fields.next() orelse return error.InvalidDescription;
            const typ_val = fields.next() orelse return error.InvalidDescription;
            if (!std.mem.eql(u8, typ_kw, "typ") or !std.mem.eql(u8, typ_val, "host")) {
                return error.InvalidDescription;
            }
            if (fields.next() != null) return error.InvalidDescription;

            if (!familyCompatible(policy, cand_family)) continue;

            // Deduplicate by (family, port), keeping the highest priority.
            var found = false;
            for (candidates[0..usable_count]) |*existing| {
                if (existing.family == cand_family and existing.port == port) {
                    if (priority > existing.priority) existing.priority = priority;
                    deduped_count += 1;
                    found = true;
                    break;
                }
            }
            if (!found) {
                candidates[usable_count] = .{
                    .family = cand_family,
                    .port = port,
                    .priority = priority,
                };
                usable_count += 1;
            }
        } else {
            return error.InvalidDescription;
        }
    }

    const u = ufrag orelse return error.InvalidDescription;
    const p = pwd orelse return error.InvalidDescription;
    if (raw_candidates == 0) return error.InvalidDescription;
    if (usable_count == 0) return error.NoUsableCandidates;

    // Sort usable candidates by descending priority (stable deterministic order).
    std.mem.sort(LoopbackCandidate, candidates[0..usable_count], {}, struct {
        fn lessThan(_: void, a: LoopbackCandidate, b: LoopbackCandidate) bool {
            if (a.priority != b.priority) return a.priority > b.priority;
            if (a.family != b.family) return @intFromEnum(a.family) > @intFromEnum(b.family);
            return a.port < b.port;
        }
    }.lessThan);

    var pos: usize = 0;
    const hdr = std.fmt.bufPrint(out[pos..max_description_bytes], "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\n", .{ u, p }) catch return error.InvalidDescription;
    pos += hdr.len;
    for (candidates[0..usable_count], 0..) |cand, idx| {
        const ip_str: []const u8 = switch (cand.family) {
            .ip4 => "127.0.0.1",
            .ip6 => "::1",
        };
        const line = std.fmt.bufPrint(
            out[pos..max_description_bytes],
            "a=candidate:{d} 1 UDP {d} {s} {d} typ host\r\n",
            .{ idx + 1, cand.priority, ip_str, cand.port },
        ) catch return error.InvalidDescription;
        pos += line.len;
    }
    const trailer = std.fmt.bufPrint(
        out[pos..max_description_bytes],
        "a=end-of-candidates\r\na=ice-options:ice2\r\n",
        .{},
    ) catch return error.InvalidDescription;
    pos += trailer.len;
    out[pos] = 0;

    return .{
        .sdp = out[0..pos :0],
        .raw_candidates = raw_candidates,
        .usable_candidates = usable_count,
        .deduped_candidates = deduped_count,
        .candidates = candidates,
    };
}

test "ICE loopback sanitizer validates IPv4, IPv6, multi-candidate dedup, and rejects invalid inputs" {
    const creds = "a=ice-ufrag:test\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n";
    const tail = "a=end-of-candidates\r\na=ice-options:ice2\r\n";
    var out: control.Buffer = undefined;

    // 1. Existing IPv4 single-candidate loopback remains valid.
    {
        const sdp = creds ++ "a=candidate:1 1 UDP 123 127.0.0.1 1024 typ host\r\n" ++ tail;
        const res = try parseAndSanitizeLoopback(sdp, .ip4, &out);
        try std.testing.expectEqual(@as(usize, 1), res.raw_candidates);
        try std.testing.expectEqual(@as(usize, 1), res.usable_candidates);
        try std.testing.expectEqual(@as(usize, 0), res.deduped_candidates);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "127.0.0.1 1024 typ host") != null);
    }

    // 2. Multi-candidate IPv4 + IPv6 sorting, dedup, and family filtering.
    {
        const multi = creds ++
            "a=candidate:1 1 UDP 100 127.0.0.1 5000 typ host\r\n" ++
            "a=candidate:2 1 UDP 300 ::1 5001 typ host\r\n" ++
            "a=candidate:3 1 UDP 250 127.0.0.1 5000 typ host\r\n" ++
            "a=candidate:4 1 UDP 150 ::1 5001 typ host\r\n" ++
            tail;

        // Controlled wildcard dual-stack keeps both unique candidates sorted by descending priority.
        const ds = try parseAndSanitizeLoopbackPolicy(multi, .wildcard_dual_stack, &out);
        try std.testing.expectEqual(@as(usize, 4), ds.raw_candidates);
        try std.testing.expectEqual(@as(usize, 2), ds.usable_candidates);
        try std.testing.expectEqual(@as(usize, 2), ds.deduped_candidates);
        const pos_v6 = std.mem.indexOf(u8, ds.sdp, "300 ::1 5001 typ host").?;
        const pos_v4 = std.mem.indexOf(u8, ds.sdp, "250 127.0.0.1 5000 typ host").?;
        try std.testing.expect(pos_v6 < pos_v4);

        // Public IPv4-only filters cleanly to 127.0.0.1(250).
        const v4 = try parseAndSanitizeLoopback(multi, .ip4, &out);
        try std.testing.expectEqual(@as(usize, 1), v4.usable_candidates);
        try std.testing.expect(std.mem.indexOf(u8, v4.sdp, "250 127.0.0.1 5000 typ host") != null);
        try std.testing.expect(std.mem.indexOf(u8, v4.sdp, "::1") == null);

        // Public IPv6-only filters cleanly to ::1(300).
        const v6 = try parseAndSanitizeLoopback(multi, .ip6, &out);
        try std.testing.expectEqual(@as(usize, 1), v6.usable_candidates);
        try std.testing.expect(std.mem.indexOf(u8, v6.sdp, "300 ::1 5001 typ host") != null);
        try std.testing.expect(std.mem.indexOf(u8, v6.sdp, "127.0.0.1") == null);
    }

    // 3. Incompatible family returns NoUsableCandidates.
    {
        const v6_only = creds ++ "a=candidate:1 1 UDP 300 ::1 5001 typ host\r\n" ++ tail;
        try std.testing.expectError(error.NoUsableCandidates, parseAndSanitizeLoopback(v6_only, .ip4, &out));
        const v4_only = creds ++ "a=candidate:1 1 UDP 300 127.0.0.1 5001 typ host\r\n" ++ tail;
        try std.testing.expectError(error.NoUsableCandidates, parseAndSanitizeLoopback(v4_only, .ip6, &out));
    }

    // 4. Non-loopback IPs, IPv4-mapped IPv6, zone IDs, hostnames, port 0, TCP, srflx, unknown attrs rejected.
    const bad_cases = [_][]const u8{
        creds ++ "a=candidate:1 1 UDP 123 192.0.2.1 1024 typ host\r\n" ++ tail,
        creds ++ "a=candidate:1 1 UDP 123 2001:db8::1 1024 typ host\r\n" ++ tail,
        creds ++ "a=candidate:1 1 UDP 123 fe80::1 1024 typ host\r\n" ++ tail,
        creds ++ "a=candidate:1 1 UDP 123 ::ffff:127.0.0.1 1024 typ host\r\n" ++ tail,
        creds ++ "a=candidate:1 1 UDP 123 ::1%lo0 1024 typ host\r\n" ++ tail,
        creds ++ "a=candidate:1 1 UDP 123 localhost 1024 typ host\r\n" ++ tail,
        creds ++ "a=candidate:1 1 UDP 123 127.0.0.1 0 typ host\r\n" ++ tail,
        creds ++ "a=candidate:1 1 UDP 0 127.0.0.1 1024 typ host\r\n" ++ tail,
        creds ++ "a=candidate:1 1 TCP 123 127.0.0.1 1024 typ host\r\n" ++ tail,
        creds ++ "a=candidate:1 1 UDP 123 127.0.0.1 1024 typ srflx\r\n" ++ tail,
        creds ++ "a=candidate:1 1 UDP 123 127.0.0.1 1024 typ host\r\na=unknown:1\r\n" ++ tail,
        creds ++ "a=candidate:1 1 UDP 123 127.0.0.1 1024 typ host extra\r\n" ++ tail,
    };
    for (bad_cases) |bad| {
        try std.testing.expectError(error.InvalidDescription, parseAndSanitizeLoopbackPolicy(bad, .wildcard_dual_stack, &out));
    }

    // 5. Over-limit (>16) candidates rejected with TooManyCandidates.
    const seventeen = comptime blk: {
        var s: []const u8 = creds;
        for (0..17) |_| s = s ++ "a=candidate:1 1 UDP 123 127.0.0.1 1024 typ host\r\n";
        break :blk s ++ tail;
    };
    try std.testing.expectError(error.TooManyCandidates, parseAndSanitizeLoopbackPolicy(seventeen, .wildcard_dual_stack, &out));
}

test "ICE selected-pair verifier enforces negotiated host candidates, IPv4-mapped normalization, and loopback policy" {
    const allowed = [_]LoopbackCandidate{
        .{ .family = .ip4, .port = 5000, .priority = 200 },
        .{ .family = .ip6, .port = 5001, .priority = 300 },
    };
    const host_v4 = "a=candidate:1 1 UDP 200 127.0.0.1 5000 typ host";
    const host_v6 = "a=candidate:2 1 UDP 300 ::1 5001 typ host";
    const prflx_v4 = "a=candidate:3 1 UDP 400 127.0.0.1 5000 typ prflx";

    // Valid negotiated host pairs pass.
    try verifySelectedPair(.ip4, &allowed, "127.0.0.1:41000", "127.0.0.1:5000", host_v4);
    try verifySelectedPair(.ip6, &allowed, "::1:41001", "::1:5001", host_v6);
    // IPv4-mapped IPv6 normalizes to 127.0.0.1 and matches negotiated IPv4 candidate.
    try verifySelectedPair(.wildcard_dual_stack, &allowed, null, "::ffff:127.0.0.1:5000", host_v4);
    try verifySelectedPair(.wildcard_dual_stack, &allowed, null, "::1:5001", host_v6);

    // Reject prflx even on matching loopback IP/port!
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "127.0.0.1:41000", "127.0.0.1:5000", prflx_v4));
    // Reject un-negotiated loopback port!
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "127.0.0.1:41000", "127.0.0.1:5999", host_v4));
    // Reject non-loopback IPv4, IPv6, and IPv4-mapped non-loopback!
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.wildcard_dual_stack, &allowed, null, "192.0.2.1:5000", host_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.wildcard_dual_stack, &allowed, null, "::ffff:192.0.2.1:5000", host_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.wildcard_dual_stack, &allowed, null, "2001:db8::1:5001", host_v6));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.wildcard_dual_stack, &allowed, null, "::1%lo0:5001", host_v6));
    // Reject mismatched address family!
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "127.0.0.1:41000", "::1:5001", host_v6));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip6, &allowed, "::1:41001", "127.0.0.1:5000", host_v4));
    // Reject wildcard / non-loopback local address on strictly loopback-bound public sockets!
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "0.0.0.0:41000", "127.0.0.1:5000", host_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "192.0.2.9:41000", "127.0.0.1:5000", host_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, null, "127.0.0.1:5000", host_v4));
}

test "ICE live agent rejects peer-reflexive (prflx) completion and tears down on post-completion policy drift" {
    if (!enabled) return error.SkipZigTest;
    const io = std.testing.io;
    const budget = @import("budget.zig");
    var tracker = budget.BudgetTracker.init(.{}, io);
    defer tracker.deinit(std.testing.allocator);
    var storage = budget.BudgetedAllocator{ .tracker = &tracker, .backing = std.testing.allocator };

    // Real drop-only socket for a negotiated port that differs from peer B's actual port.
    const dead = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer dead.close(io);

    // Part 1: Peer B's STUN checks arrive from its real port (not in A's negotiated SDP),
    // causing libjuice inside A to reach JUICE_STATE_COMPLETED via `typ prflx`.
    // `A.complete()` MUST reject this with `error.SelectedCandidateDisallowed`!
    {
        const a = try Agent.create(&storage, .ip4);
        defer a.destroy(storage.allocator());
        const b = try Agent.create(&storage, .ip4);
        defer b.destroy(storage.allocator());

        var sdp_a_buf: control.Buffer = undefined;
        var sdp_b_buf: control.Buffer = undefined;
        const sdp_b = try b.gatherLocalDescription(&sdp_b_buf);

        // Rewrite B's offer so it carries B's real ICE credentials but the dead port.
        var ufrag: []const u8 = "";
        var pwd: []const u8 = "";
        var it = std.mem.splitScalar(u8, sdp_b, '\n');
        while (it.next()) |raw| {
            const line = std.mem.trimEnd(u8, raw, "\r");
            if (std.mem.startsWith(u8, line, "a=ice-ufrag:")) ufrag = line["a=ice-ufrag:".len..];
            if (std.mem.startsWith(u8, line, "a=ice-pwd:")) pwd = line["a=ice-pwd:".len..];
        }
        var fake_b_buf: control.Buffer = undefined;
        const fake_b = try std.fmt.bufPrint(
            &fake_b_buf,
            "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\na=candidate:1 1 UDP 2113929215 127.0.0.1 {d} typ host\r\na=end-of-candidates\r\na=ice-options:ice2\r\n",
            .{ ufrag, pwd, dead.address.getPort() },
        );

        try a.applyRemoteDescription(fake_b);
        const sdp_a = try a.gatherLocalDescription(&sdp_a_buf);
        try b.applyRemoteDescription(sdp_a);

        var saw_disallowed = false;
        for (0..300) |_| {
            if (a.complete()) |done| {
                if (done) return error.PrflxAccepted;
            } else |err| {
                if (err == error.SelectedCandidateDisallowed) {
                    saw_disallowed = true;
                    break;
                }
                return err;
            }
            try io.sleep(.fromMilliseconds(10), .awake);
        }
        try std.testing.expect(saw_disallowed);
        try std.testing.expect(!a.isPolicyValid());
    }

    // Part 2: Legitimate completion passes `verifySelected()`, and post-completion policy
    // drift invalidates `isPolicyValid()`, `send()`, and `receive()` immediately.
    {
        const a = try Agent.create(&storage, .ip4);
        defer a.destroy(storage.allocator());
        const b = try Agent.create(&storage, .ip4);
        defer b.destroy(storage.allocator());

        var sdp_a_buf: control.Buffer = undefined;
        var sdp_b_buf: control.Buffer = undefined;
        const sdp_b = try b.gatherLocalDescription(&sdp_b_buf);
        try a.applyRemoteDescription(sdp_b);
        const sdp_a = try a.gatherLocalDescription(&sdp_a_buf);
        try b.applyRemoteDescription(sdp_a);

        for (0..300) |_| {
            const da = try a.complete();
            const db = try b.complete();
            if (da and db) break;
            try io.sleep(.fromMilliseconds(10), .awake);
        } else return error.IceTimeout;

        try std.testing.expect(a.isPolicyValid());
        // Simulate selected-pair policy drift (selected remote no longer in allowed_remotes):
        a.allowed_remote_count = 0;
        try std.testing.expect(!a.isPolicyValid());
        var rbuf: [16]u8 = undefined;
        Juice.enqueue(a.handle, "\x40drop", 5, a);
        try std.testing.expect(a.binding().receive(a, &rbuf) == null);
    }

    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().tracked_memory_bytes);
}

test "ICE callback before old agent destruction stays out of the replacement queue" {
    if (!enabled) return error.SkipZigTest;
    const budget = @import("budget.zig");
    var tracker = budget.BudgetTracker.init(.{}, std.testing.io);
    defer tracker.deinit(std.testing.allocator);
    var storage = budget.BudgetedAllocator{ .tracker = &tracker, .backing = std.testing.allocator };
    {
        const current = try Agent.create(&storage, .ip4);
        defer current.destroy(storage.allocator());
        var buf: [16]u8 = undefined;
        {
            const old = try Agent.create(&storage, .ip4);
            defer old.destroy(storage.allocator());
            // Model a delayed callback after detachment but before juice_destroy
            // joins the old producer. No callback may outlive its queue.
            Juice.enqueue(old.handle, "\x40old", 4, old);
            try std.testing.expect(current.inbox.pop(&buf) == null);
            try std.testing.expectEqual(4, old.inbox.pop(&buf).?);
            try std.testing.expectEqualSlices(u8, "\x40old", buf[0..4]);
        }
        try std.testing.expectEqual(@sizeOf(Agent), tracker.snapshot().tracked_memory_bytes);
        Juice.enqueue(current.handle, "\x40new", 4, current);
        try std.testing.expectEqual(4, current.inbox.pop(&buf).?);
        try std.testing.expectEqualSlices(u8, "\x40new", buf[0..4]);
    }
    try std.testing.expectEqual(0, tracker.snapshot().tracked_memory_bytes);
}
