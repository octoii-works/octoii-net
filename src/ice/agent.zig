// Optional ICE adapter. Callbacks own no endpoint references and touch no locks.
// Public SDK defaults stay strictly loopback-bound (`127.0.0.1` or `::1`, `typ host`
// only, no STUN). Explicit single-interface non-loopback binds, approved numeric STUN
// targets, and `typ srflx` candidates are strictly opt-in via `IcePolicy` with
// fail-closed validation, pre-libjuice SDP sanitization, carrier-installation and
// runtime selected-pair enforcement, and mandatory authenticated 1200 B path probes.
// Note on boundary: upstream `libjuice` handles raw STUN packets on its bound socket
// before `verifySelected()` completes (for example, connectivity checks/responses);
// the SDK enforces SDP sanitization, carrier admission (`complete`/`isPolicyValid`),
// and authenticated QUIC data-plane promotion rather than pre-filtering every packet
// inside `libjuice`. Wildcard dual-stack (`::`) remains restricted to controlled experiments.
const std = @import("std");
const c = @import("c_openssl");
const path = @import("../routing/path.zig");
const control = @import("control.zig");
const probe = @import("../routing/probe.zig");
const wake = @import("../runtime/wake.zig");
pub const enabled = @hasDecl(c, "juice_create");

const Address = std.Io.net.IpAddress;

pub const LoopbackFamily = path.IceLoopbackFamily;
pub const IcePrefix = path.IcePrefix;
pub const IceStunConfig = path.IceStunConfig;
pub const IcePolicy = path.IcePolicy;

/// Legacy internal loopback policy selector retained for 4A and controlled wildcard
/// dual-stack experiments (`experiments/ice/dual_stack.zig`).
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
const packets = @import("packets.zig");

/// Optional abort/epoch poll hook invoked during bounded async STUN gathering.
pub const GatherPollHook = struct {
    ctx: *anyopaque,
    check: *const fn (*anyopaque) anyerror!void,
};

pub const CandidateType = enum {
    host,
    srflx,
};

pub const PolicyCandidate = struct {
    addr: Address,
    typ: CandidateType,
    priority: u32,
};

pub const SanitizedPolicyDescription = struct {
    sdp: [:0]const u8,
    raw_candidates: usize,
    raw_host_candidates: usize,
    raw_srflx_candidates: usize,
    usable_candidates: usize,
    deduped_candidates: usize,
    filtered_candidates: usize,
    candidates: [max_candidates]PolicyCandidate,
};

const Juice = struct {
    handle: ?*c.juice_agent_t = null,
    next: ?*Juice = null,
    inbox: packets.Inbox = .{},
    policy: IcePolicy = IcePolicy.loopback(.ip4),
    allowed_remotes: [max_candidates]PolicyCandidate = undefined,
    allowed_remote_count: usize = 0,
    gathering_done: std.atomic.Value(bool) = .init(false),
    invalidated: std.atomic.Value(bool) = .init(false),
    rx_wake: std.atomic.Value(?*wake.WakeSignal) = .init(null),
    state_wake: wake.WakeSignal = .{},

    pub fn create(storage: *@import("../runtime/budget.zig").BudgetedAllocator, family: LoopbackFamily) !*Juice {
        return createWithPolicy(storage, IcePolicy.loopback(family));
    }

    pub fn createWithPolicy(storage: *@import("../runtime/budget.zig").BudgetedAllocator, policy: IcePolicy) !*Juice {
        const self = try storage.createTracked(Juice);
        errdefer storage.allocator().destroy(self);
        const sw = wake.WakeSignal.init() catch return error.IceUnavailable;
        self.* = .{ .policy = policy, .state_wake = sw };
        errdefer self.state_wake.deinit();

        var bind_buf: [64]u8 = @splat(0);
        const bind_z = formatIpOnlyZ(policy.bind_address, &bind_buf) catch return error.InvalidRoute;

        var stun_buf: [64]u8 = @splat(0);
        var stun_host: ?[*:0]const u8 = null;
        var stun_port: u16 = 0;
        if (policy.stun) |stun_cfg| {
            const stun_z = formatIpOnlyZ(stun_cfg.server, &stun_buf) catch return error.InvalidRoute;
            stun_host = stun_z.ptr;
            stun_port = stun_cfg.server.getPort();
        }

        self.handle = createHandle(self, bind_z.ptr, 0, stun_host, stun_port) orelse return error.IceUnavailable;
        return self;
    }

    fn createHandle(
        self: *Juice,
        bind_addr: [*:0]const u8,
        port: u16,
        stun_host: ?[*:0]const u8,
        stun_port: u16,
    ) ?*c.juice_agent_t {
        const cfg = c.juice_config_t{
            .bind_address = bind_addr,
            .stun_server_host = stun_host,
            .stun_server_port = stun_port,
            .local_port_range_begin = port,
            .local_port_range_end = port,
            .concurrency_mode = c.JUICE_CONCURRENCY_MODE_POLL,
            .cb_state_changed = onStateChanged,
            .cb_gathering_done = onGatheringDone,
            .cb_recv = enqueue,
            .user_ptr = self,
        };
        return c.juice_create(&cfg);
    }

    fn onStateChanged(_: ?*c.juice_agent_t, _: c.juice_state_t, ctx: ?*anyopaque) callconv(.c) void {
        const self: *Juice = @ptrCast(@alignCast(ctx.?));
        if (self.invalidated.load(.acquire)) return;
        self.state_wake.signal();
        if (self.rx_wake.load(.acquire)) |w| w.signal();
    }

    fn onGatheringDone(_: ?*c.juice_agent_t, ctx: ?*anyopaque) callconv(.c) void {
        const self: *Juice = @ptrCast(@alignCast(ctx.?));
        if (self.invalidated.load(.acquire)) return;
        self.gathering_done.store(true, .release);
        self.state_wake.signal();
    }

    pub fn setRxWake(self: *Juice, w: ?*wake.WakeSignal) void {
        self.rx_wake.store(w, .release);
    }

    pub fn waitStateChange(self: *Juice, io: std.Io, wait_ms: u32) void {
        _ = self.state_wake.waitControl(io, wait_ms);
    }

    pub fn invalidate(self: *Juice) void {
        self.invalidated.store(true, .release);
        self.rx_wake.store(null, .release);
        self.state_wake.signal();
    }

    pub fn destroy(self: *Juice, alloc: std.mem.Allocator) void {
        self.invalidated.store(true, .release);
        self.rx_wake.store(null, .release);
        if (self.handle) |h| {
            c.juice_destroy(h);
            self.handle = null;
        }
        self.state_wake.deinit();
        alloc.destroy(self);
    }

    fn gatherLocalDescription(
        self: *Juice,
        io_opt: ?std.Io,
        ch_opt: anytype,
        hook_opt: ?GatherPollHook,
        out_buf: *control.Buffer,
    ) ![:0]const u8 {
        const h = self.handle orelse return error.IceUnavailable;
        self.gathering_done.store(false, .release);
        if (c.juice_gather_candidates(h) != 0) return error.IceGatherFailed;

        // When an approved STUN server is configured, wait up to min(gather_timeout_ms,
        // overall channel deadline) for `cb_gathering_done`, while staying immediately
        // responsive to cancellation, endpoint close, and networkChanged.
        if (self.policy.stun) |stun_cfg| {
            if (io_opt) |io| {
                const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
                const gather_deadline_ns = start_ns + @as(i96, stun_cfg.gather_timeout_ms) * std.time.ns_per_ms;
                while (!self.gathering_done.load(.acquire)) {
                    if (@TypeOf(ch_opt) != @TypeOf(null)) {
                        if (ch_opt) |ch| _ = try ch.remaining();
                    }
                    if (hook_opt) |hook| try hook.check(hook.ctx);
                    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
                    if (now_ns >= gather_deadline_ns) break;
                    const rem_ms: u32 = @intCast(@min(
                        @as(i96, 50),
                        @divTrunc((gather_deadline_ns - now_ns) + (std.time.ns_per_ms - 1), std.time.ns_per_ms),
                    ));
                    _ = self.state_wake.waitControl(io, @max(rem_ms, 1));
                }
            }
        }

        var raw_buf: control.Buffer = undefined;
        defer std.crypto.secureZero(u8, &raw_buf);
        @memset(&raw_buf, 0);
        if (c.juice_get_local_description(h, &raw_buf, raw_buf.len) != 0) {
            return error.IceGatherFailed;
        }
        const raw = std.mem.sliceTo(&raw_buf, 0);
        return (try parseAndSanitizePolicy(raw, self.policy, true, out_buf)).sdp;
    }

    fn applyRemoteDescription(self: *Juice, remote_raw: []const u8) !void {
        const h = self.handle orelse return error.IceUnavailable;
        var remote_clean_buf: control.Buffer = undefined;
        defer std.crypto.secureZero(u8, &remote_clean_buf);
        const sanitized = try parseAndSanitizePolicy(remote_raw, self.policy, false, &remote_clean_buf);
        self.allowed_remote_count = sanitized.usable_candidates;
        @memcpy(self.allowed_remotes[0..sanitized.usable_candidates], sanitized.candidates[0..sanitized.usable_candidates]);
        if (c.juice_set_remote_description(h, sanitized.sdp.ptr) != 0) {
            self.allowed_remote_count = 0;
            return error.InvalidDescription;
        }
    }

    pub fn exchange(self: *Juice, io: std.Io, ch: anytype, dialer: bool, hook: ?GatherPollHook) !void {
        var buf: control.Buffer = undefined;
        defer std.crypto.secureZero(u8, &buf);
        var sanitized_buf: control.Buffer = undefined;
        defer std.crypto.secureZero(u8, &sanitized_buf);

        for ([_]bool{ !dialer, dialer }) |sending| {
            _ = try ch.remaining();
            if (hook) |hk| try hk.check(hk.ctx);
            if (sending) {
                const local = try self.gatherLocalDescription(io, @as(?@TypeOf(ch), ch), hook, &sanitized_buf);
                try ch.writeDescription(local);
            } else {
                const remote_raw = try ch.readDescription(&buf);
                try self.applyRemoteDescription(remote_raw);
            }
        }
    }

    /// Query libjuice's actual selected local & remote addresses and selected remote
    /// candidate SDP, verifying cross-call consistency (`remote_addr_port` == candidate
    /// SDP IP:port), policy compliance, and negotiated candidate membership.
    /// Rejects `typ relay`, candidate/address mismatch, un-negotiated `prflx`, `prflx`
    /// under `allow_srflx == false`, or policy drift. Under project compatibility policy
    /// (for RFC 8445 §5.1.2.2 recommended `prflx` > `srflx` type preference), `typ prflx`
    /// is tolerated ONLY when `policy.allow_srflx == true` and the normalized `(ip, port)`
    /// matches an explicitly negotiated `.srflx` entry.
    pub fn verifySelected(self: *Juice) error{SelectedCandidateDisallowed}!void {
        if (self.invalidated.load(.acquire)) return error.SelectedCandidateDisallowed;
        const h = self.handle orelse return error.SelectedCandidateDisallowed;
        if (c.juice_get_state(h) != c.JUICE_STATE_COMPLETED) return error.SelectedCandidateDisallowed;

        var local_addr_buf: [c.JUICE_MAX_ADDRESS_STRING_LEN]u8 = @splat(0);
        var remote_addr_buf: [c.JUICE_MAX_ADDRESS_STRING_LEN]u8 = @splat(0);
        if (c.juice_get_selected_addresses(h, &local_addr_buf, local_addr_buf.len, &remote_addr_buf, remote_addr_buf.len) != c.JUICE_ERR_SUCCESS) {
            return error.SelectedCandidateDisallowed;
        }

        var remote_cand_buf: [c.JUICE_MAX_CANDIDATE_SDP_STRING_LEN]u8 = @splat(0);
        if (c.juice_get_selected_candidates(h, null, 0, &remote_cand_buf, remote_cand_buf.len) != c.JUICE_ERR_SUCCESS) {
            return error.SelectedCandidateDisallowed;
        }

        const local_slice = std.mem.sliceTo(&local_addr_buf, 0);
        const remote_addr_slice = std.mem.sliceTo(&remote_addr_buf, 0);
        const remote_cand_slice = std.mem.sliceTo(&remote_cand_buf, 0);

        try verifySelectedPairPolicy(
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

    fn send(ctx: *anyopaque, data: []const u8) bool {
        const self: *Juice = @ptrCast(@alignCast(ctx));
        if (!self.isPolicyValid()) return false;
        const h = self.handle orelse return false;
        var scratch: [probe.size]u8 = undefined;
        const packet = packets.encode(data, &scratch);
        return c.juice_send(h, packet.ptr, packet.len) == c.JUICE_ERR_SUCCESS;
    }

    fn enqueue(_: ?*c.juice_agent_t, data: [*c]const u8, len: usize, ctx: ?*anyopaque) callconv(.c) void {
        const self: *Juice = @ptrCast(@alignCast(ctx.?));
        if (self.invalidated.load(.acquire)) return;
        if (data != null) {
            _ = self.inbox.push(data[0..len]);
            if (self.rx_wake.load(.acquire)) |w| w.signal();
        }
    }

    fn receive(ctx: *anyopaque, buf: []u8) ?usize {
        const self: *Juice = @ptrCast(@alignCast(ctx));
        if (!self.isPolicyValid()) return null;
        return self.inbox.pop(buf);
    }
};

// ============================================================================
// Address, Prefix, and Policy Validation
// ============================================================================

pub fn isLoopbackIp(addr: Address) bool {
    return switch (addr) {
        .ip4 => |v4| std.mem.eql(u8, &v4.bytes, &.{ 127, 0, 0, 1 }),
        .ip6 => |v6| blk: {
            var expected: [16]u8 = @splat(0);
            expected[15] = 1;
            break :blk std.mem.eql(u8, &v6.bytes, &expected);
        },
    };
}

pub fn isIpv4MappedV6(bytes: [16]u8) bool {
    const zero_prefix: [10]u8 = @splat(0);
    return std.mem.eql(u8, bytes[0..10], &zero_prefix) and bytes[10] == 0xff and bytes[11] == 0xff;
}

/// Returns true only for concrete unicast IPv4/IPv6 addresses safe for explicit ICE
/// binding, STUN targets, or candidate exchange. Rejects unspecified (`0.0.0.0`, `::`),
/// `0.0.0.0/8`, multicast (`224.0.0.0/4`, `ff00::/8`), broadcast/reserved (`240.0.0.0/4`),
/// link-local (`169.254.0.0/16`, `fe80::/10`), deprecated site-local (`fec0::/10`),
/// IPv4-mapped IPv6 (`::ffff:0:0/96`), and non-canonical loopback (`127.0.0.2` etc.).
pub fn isAllowedUnicastIp(addr: Address) bool {
    return switch (addr) {
        .ip4 => |v4| {
            if (v4.bytes[0] == 0) return false; // 0.0.0.0/8 unspecified / "this network"
            if (v4.bytes[0] >= 224) return false; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
            if (v4.bytes[0] == 169 and v4.bytes[1] == 254) return false; // 169.254.0.0/16 link-local
            if (v4.bytes[0] == 127) {
                return std.mem.eql(u8, &v4.bytes, &.{ 127, 0, 0, 1 });
            }
            return true;
        },
        .ip6 => |v6| {
            const zeros: [16]u8 = @splat(0);
            if (std.mem.eql(u8, &v6.bytes, &zeros)) return false; // :: unspecified
            if (v6.bytes[0] == 0xff) return false; // ff00::/8 multicast
            if (isIpv4MappedV6(v6.bytes)) return false; // ::ffff:0:0/96 IPv4-mapped
            if (v6.bytes[0] == 0xfe and (v6.bytes[1] & 0xc0) == 0x80) return false; // fe80::/10 link-local
            if (v6.bytes[0] == 0xfe and (v6.bytes[1] & 0xc0) == 0xc0) return false; // fec0::/10 site-local
            return true;
        },
    };
}

pub fn ipSameOnly(a: Address, b: Address) bool {
    return switch (a) {
        .ip4 => |va| switch (b) {
            .ip4 => |vb| std.mem.eql(u8, &va.bytes, &vb.bytes),
            .ip6 => false,
        },
        .ip6 => |va| switch (b) {
            .ip6 => |vb| std.mem.eql(u8, &va.bytes, &vb.bytes),
            .ip4 => false,
        },
    };
}

pub fn ipMatchesPrefix(addr: Address, prefix: IcePrefix) bool {
    return switch (addr) {
        .ip4 => |va| switch (prefix.address) {
            .ip4 => |vp| {
                if (prefix.prefix_len < 8 or prefix.prefix_len > 32) return false;
                const shift: u5 = @intCast(32 - prefix.prefix_len);
                const mask: u32 = if (prefix.prefix_len == 32) std.math.maxInt(u32) else (~@as(u32, 0)) << shift;
                const a_val = std.mem.readInt(u32, &va.bytes, .big);
                const p_val = std.mem.readInt(u32, &vp.bytes, .big);
                return (a_val & mask) == (p_val & mask);
            },
            .ip6 => false,
        },
        .ip6 => |va| switch (prefix.address) {
            .ip6 => |vp| {
                if (prefix.prefix_len < 16 or prefix.prefix_len > 128) return false;
                const shift: u7 = @intCast(128 - prefix.prefix_len);
                const mask: u128 = if (prefix.prefix_len == 128) std.math.maxInt(u128) else (~@as(u128, 0)) << shift;
                const a_val = std.mem.readInt(u128, &va.bytes, .big);
                const p_val = std.mem.readInt(u128, &vp.bytes, .big);
                return (a_val & mask) == (p_val & mask);
            },
            .ip4 => false,
        },
    };
}

pub fn ipAllowedByPolicy(addr: Address, policy: IcePolicy) bool {
    if (!isAllowedUnicastIp(addr)) return false;
    if (std.meta.activeTag(addr) != std.meta.activeTag(policy.bind_address)) return false;
    for (policy.allowedPrefixes()) |pfx| {
        if (ipMatchesPrefix(addr, pfx)) return true;
    }
    return false;
}

/// Fail-closed validation and deep copy of caller-supplied `IceConfig` fields into
/// an immutable, route-owned `IcePolicy` (zero heap allocation, zero dangling slices).
pub fn buildPolicy(
    loopback_family: LoopbackFamily,
    bind_address_opt: ?Address,
    stun_opt: ?IceStunConfig,
    allow_srflx: bool,
    allowed_prefixes: []const IcePrefix,
) error{InvalidRoute}!IcePolicy {
    const bind_addr: Address = if (bind_address_opt) |b| blk: {
        if (b.getPort() != 0) return error.InvalidRoute;
        if (!isAllowedUnicastIp(b)) return error.InvalidRoute;
        break :blk b;
    } else switch (loopback_family) {
        .ip4 => .{ .ip4 = .loopback(0) },
        .ip6 => .{ .ip6 = .loopback(0) },
    };

    const bind_is_loopback = isLoopbackIp(bind_addr);
    const bind_family = std.meta.activeTag(bind_addr);

    var policy = IcePolicy{
        .bind_address = bind_addr,
        .stun = null,
        .allow_srflx = allow_srflx,
        .prefix_count = 0,
    };

    if (allowed_prefixes.len == 0) {
        // Fail-closed: non-loopback binds MUST explicitly specify allowed prefixes.
        if (!bind_is_loopback) return error.InvalidRoute;
        policy.prefixes[0] = .{
            .address = bind_addr,
            .prefix_len = if (bind_family == .ip4) 32 else 128,
        };
        policy.prefix_count = 1;
    } else {
        if (allowed_prefixes.len > path.max_ice_prefixes) return error.InvalidRoute;
        var bind_covered = false;
        for (allowed_prefixes) |pfx| {
            if (pfx.address.getPort() != 0) return error.InvalidRoute;
            if (!isAllowedUnicastIp(pfx.address)) return error.InvalidRoute;
            if (std.meta.activeTag(pfx.address) != bind_family) return error.InvalidRoute;
            if (bind_family == .ip4) {
                if (pfx.prefix_len < 8 or pfx.prefix_len > 32) return error.InvalidRoute;
            } else {
                if (pfx.prefix_len < 16 or pfx.prefix_len > 128) return error.InvalidRoute;
            }
            if (bind_is_loopback) {
                if (!isLoopbackIp(pfx.address)) return error.InvalidRoute;
                // Strictly pin loopback policies to host-only /32 or /128 so wide
                // prefixes (e.g. `::1/16`, `::1/64`, `127.0.0.1/8`) cannot escape loopback.
                const exact_len: u8 = if (bind_family == .ip4) 32 else 128;
                if (pfx.prefix_len != exact_len) return error.InvalidRoute;
            } else {
                const loopback_of_family: Address = switch (bind_family) {
                    .ip4 => .{ .ip4 = .loopback(0) },
                    .ip6 => .{ .ip6 = .loopback(0) },
                };
                // Non-loopback policies must not declare or overlap loopback prefixes.
                if (isLoopbackIp(pfx.address) or ipMatchesPrefix(loopback_of_family, pfx)) {
                    return error.InvalidRoute;
                }
            }
            if (ipMatchesPrefix(bind_addr, pfx)) bind_covered = true;
            policy.prefixes[policy.prefix_count] = pfx;
            policy.prefix_count += 1;
        }
        // Local bound host address itself must be permitted by the policy.
        if (!bind_covered) return error.InvalidRoute;
    }

    if (stun_opt) |stun_cfg| {
        if (!allow_srflx) return error.InvalidRoute;
        if (stun_cfg.server.getPort() == 0) return error.InvalidRoute;
        if (!isAllowedUnicastIp(stun_cfg.server)) return error.InvalidRoute;
        if (std.meta.activeTag(stun_cfg.server) != bind_family) return error.InvalidRoute;
        if (bind_is_loopback and !isLoopbackIp(stun_cfg.server)) return error.InvalidRoute;
        if (stun_cfg.gather_timeout_ms == 0 or stun_cfg.gather_timeout_ms > 10_000) return error.InvalidRoute;
        policy.stun = stun_cfg;
    }

    return policy;
}

pub fn formatIpOnly(addr: Address, buf: []u8) ![]const u8 {
    return switch (addr) {
        .ip4 => |v4| std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{
            v4.bytes[0], v4.bytes[1], v4.bytes[2], v4.bytes[3],
        }),
        .ip6 => |v6| blk: {
            var tmp: [64]u8 = undefined;
            var w: std.Io.Writer = .fixed(&tmp);
            const zero_port: Address = .{ .ip6 = .{ .bytes = v6.bytes, .port = 0 } };
            try zero_port.format(&w);
            const full = w.buffered();
            // Zig formats IPv6 IpAddress as `[<ip>]:0`; strip brackets and `:0`.
            const open = std.mem.indexOfScalar(u8, full, '[') orelse return error.InvalidAddress;
            const close = std.mem.indexOfScalar(u8, full, ']') orelse return error.InvalidAddress;
            if (close <= open + 1) return error.InvalidAddress;
            const inner = full[open + 1 .. close];
            if (inner.len > buf.len) return error.NoSpaceLeft;
            @memcpy(buf[0..inner.len], inner);
            break :blk buf[0..inner.len];
        },
    };
}

fn formatIpOnlyZ(addr: Address, buf: *[64]u8) ![:0]const u8 {
    const s = try formatIpOnly(addr, buf[0..63]);
    buf[s.len] = 0;
    return buf[0..s.len :0];
}

// ============================================================================
// SDP Parsing, Sanitization, and Selected-Pair Enforcement
// ============================================================================

fn isIceChar(b: u8) bool {
    return std.ascii.isAlphanumeric(b) or b == '+' or b == '/';
}

fn validateIceToken(tok: []const u8, min_len: usize, max_len: usize) !void {
    if (tok.len < min_len or tok.len > max_len) return error.InvalidDescription;
    for (tok) |b| if (!isIceChar(b)) return error.InvalidDescription;
}

fn parseStrictNumericIp(addr_text: []const u8, port: u16) !Address {
    if (addr_text.len == 0 or addr_text.len > 64) return error.InvalidDescription;
    // Reject IPv6 zone indices, brackets, whitespace, and hostnames immediately.
    if (std.mem.indexOfAny(u8, addr_text, "%[] \r\n\t") != null) return error.InvalidDescription;
    if (std.Io.net.Ip4Address.parse(addr_text, port)) |v4| {
        return .{ .ip4 = v4 };
    } else |_| {}
    if (std.Io.net.Ip6Address.parse(addr_text, port)) |v6| {
        if (isIpv4MappedV6(v6.bytes)) return error.InvalidDescription;
        return .{ .ip6 = v6 };
    } else |_| {}
    return error.InvalidDescription;
}

/// Strictly validate, filter, deduplicate, and canonicalize an ICE description
/// against an explicit `IcePolicy`.
///
/// - When `is_local == true` (filtering local `libjuice` SDP before wire emission):
///   accepts `a=ice-options:ice2 trickle` (emitted when STUN timed out) and strips
///   any out-of-policy or spoofed `srflx` candidate returned by a faulty STUN server
///   so legitimate `host` candidates remain usable and zero disallowed IPs leak.
/// - When `is_local == false` (filtering remote peer SDP from the wire):
///   rejects malformed syntax, unknown attributes, `prflx`/`relay`, TCP, hostnames,
///   zone IDs, port 0, >16 candidates (`TooManyCandidates`), or unspecified/multicast/
///   broadcast/link-local IPs (`InvalidDescription`); filters valid unicast candidates
///   against `policy` (`allow_srflx`, family, `allowedPrefixes`), deduplicates by
///   `(ip, port)` keeping highest priority (preferring `.host` on ties), and returns
///   `error.NoUsableCandidates` if none survive.
pub fn parseAndSanitizePolicy(
    body: []const u8,
    policy: IcePolicy,
    is_local: bool,
    out: *control.Buffer,
) !SanitizedPolicyDescription {
    if (body.len == 0 or body.len > max_description_bytes) return error.InvalidDescription;
    if (std.mem.indexOfScalar(u8, body, 0) != null) return error.InvalidDescription;

    var ufrag: ?[]const u8 = null;
    var pwd: ?[]const u8 = null;
    var seen_eoc = false;
    var seen_opts = false;

    var raw_candidates: usize = 0;
    var raw_host: usize = 0;
    var raw_srflx: usize = 0;
    var deduped_count: usize = 0;
    var filtered_count: usize = 0;
    var candidates: [max_candidates]PolicyCandidate = undefined;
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
        } else if (std.mem.eql(u8, line, "a=ice-options:ice2") or
            (is_local and std.mem.eql(u8, line, "a=ice-options:ice2 trickle")))
        {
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

            const port_str = fields.next() orelse return error.InvalidDescription;
            if (port_str.len == 0) return error.InvalidDescription;
            for (port_str) |b| if (!std.ascii.isDigit(b)) return error.InvalidDescription;
            const port = std.fmt.parseInt(u16, port_str, 10) catch return error.InvalidDescription;
            if (port == 0) return error.InvalidDescription;

            const typ_kw = fields.next() orelse return error.InvalidDescription;
            const typ_val = fields.next() orelse return error.InvalidDescription;
            if (!std.mem.eql(u8, typ_kw, "typ")) return error.InvalidDescription;

            const cand_type: CandidateType = if (std.mem.eql(u8, typ_val, "host")) blk: {
                if (fields.next() != null) return error.InvalidDescription;
                raw_host += 1;
                break :blk .host;
            } else if (std.mem.eql(u8, typ_val, "srflx")) blk: {
                // Optional canonical RFC 8445 `raddr <ip> rport <port>` extension.
                if (fields.next()) |k1| {
                    if (!std.mem.eql(u8, k1, "raddr")) return error.InvalidDescription;
                    const raddr_str = fields.next() orelse return error.InvalidDescription;
                    _ = try parseStrictNumericIp(raddr_str, 0);
                    const k2 = fields.next() orelse return error.InvalidDescription;
                    if (!std.mem.eql(u8, k2, "rport")) return error.InvalidDescription;
                    const rport_str = fields.next() orelse return error.InvalidDescription;
                    if (rport_str.len == 0) return error.InvalidDescription;
                    for (rport_str) |b| if (!std.ascii.isDigit(b)) return error.InvalidDescription;
                    _ = std.fmt.parseInt(u16, rport_str, 10) catch return error.InvalidDescription;
                    if (fields.next() != null) return error.InvalidDescription;
                }
                raw_srflx += 1;
                break :blk .srflx;
            } else {
                return error.InvalidDescription;
            };

            const cand_addr = parseStrictNumericIp(addr_str, port) catch {
                if (is_local and cand_type == .srflx) {
                    filtered_count += 1;
                    continue;
                }
                return error.InvalidDescription;
            };

            // Disallowed address classes (unspecified, multicast, broadcast, link-local)
            // are rejected on remote SDP and stripped on local spoofed srflx.
            if (!isAllowedUnicastIp(cand_addr)) {
                if (is_local and cand_type == .srflx) {
                    filtered_count += 1;
                    continue;
                }
                return error.InvalidDescription;
            }

            if (cand_type == .srflx and !policy.allow_srflx) {
                filtered_count += 1;
                continue;
            }

            // Strictly loopback-bound remote policy preserves 4A contract: non-loopback IPs
            // are rejected as `error.InvalidDescription`, while opposite-family loopback IPs
            // are filtered (`error.NoUsableCandidates` if none match local family).
            if (!is_local and isLoopbackIp(policy.bind_address) and !isLoopbackIp(cand_addr)) {
                return error.InvalidDescription;
            }

            if (!ipAllowedByPolicy(cand_addr, policy)) {
                filtered_count += 1;
                continue;
            }

            // Local `host` candidates must strictly match our bound local IP.
            if (is_local and cand_type == .host and !ipSameOnly(cand_addr, policy.bind_address)) {
                filtered_count += 1;
                continue;
            }

            // Deduplicate by (ip, port), keeping highest priority (and preferring `.host`
            // on equal priority, matching RFC 8445 §5.1.3 redundant-candidate elimination).
            var found = false;
            for (candidates[0..usable_count]) |*existing| {
                if (Address.eql(&existing.addr, &cand_addr)) {
                    if (priority > existing.priority or
                        (priority == existing.priority and cand_type == .host and existing.typ == .srflx))
                    {
                        existing.priority = priority;
                        existing.typ = cand_type;
                    }
                    deduped_count += 1;
                    found = true;
                    break;
                }
            }
            if (!found) {
                candidates[usable_count] = .{
                    .addr = cand_addr,
                    .typ = cand_type,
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

    // Sort usable candidates by descending priority (deterministic order).
    std.mem.sort(PolicyCandidate, candidates[0..usable_count], {}, struct {
        fn lessThan(_: void, a: PolicyCandidate, b: PolicyCandidate) bool {
            if (a.priority != b.priority) return a.priority > b.priority;
            if (a.typ != b.typ) return @backingInt(a.typ) < @backingInt(b.typ);
            return a.addr.getPort() < b.addr.getPort();
        }
    }.lessThan);

    var pos: usize = 0;
    const hdr = std.fmt.bufPrint(out[pos..max_description_bytes], "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\n", .{ u, p }) catch return error.InvalidDescription;
    pos += hdr.len;
    for (candidates[0..usable_count], 0..) |cand, idx| {
        var ip_buf: [64]u8 = undefined;
        const ip_str = formatIpOnly(cand.addr, &ip_buf) catch return error.InvalidDescription;
        const line = switch (cand.typ) {
            .host => std.fmt.bufPrint(
                out[pos..max_description_bytes],
                "a=candidate:{d} 1 UDP {d} {s} {d} typ host\r\n",
                .{ idx + 1, cand.priority, ip_str, cand.addr.getPort() },
            ) catch return error.InvalidDescription,
            // Zeroed raddr/rport matches libjuice 1.7.6 parser and avoids disclosing local IP.
            .srflx => std.fmt.bufPrint(
                out[pos..max_description_bytes],
                "a=candidate:{d} 1 UDP {d} {s} {d} typ srflx raddr 0.0.0.0 rport 0\r\n",
                .{ idx + 1, cand.priority, ip_str, cand.addr.getPort() },
            ) catch return error.InvalidDescription,
        };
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
        .raw_host_candidates = raw_host,
        .raw_srflx_candidates = raw_srflx,
        .usable_candidates = usable_count,
        .deduped_candidates = deduped_count,
        .filtered_candidates = filtered_count,
        .candidates = candidates,
    };
}

/// Parse a numeric IP string (IPv4 or IPv6) with explicit non-zero port, normalizing
/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 and rejecting zone indices, brackets,
/// whitespace, port 0, or disallowed address classes.
fn parseSelectedIp(host: []const u8, port: u16) error{SelectedCandidateDisallowed}!Address {
    if (host.len == 0 or host.len > 64 or port == 0) return error.SelectedCandidateDisallowed;
    if (std.mem.indexOfAny(u8, host, "%[] \r\n\t") != null) return error.SelectedCandidateDisallowed;

    if (std.Io.net.Ip4Address.parse(host, port)) |v4| {
        const addr: Address = .{ .ip4 = v4 };
        if (!isAllowedUnicastIp(addr)) return error.SelectedCandidateDisallowed;
        return addr;
    } else |_| {}

    if (std.Io.net.Ip6Address.parse(host, port)) |v6| {
        if (isIpv4MappedV6(v6.bytes)) {
            const addr: Address = .{ .ip4 = .{
                .bytes = v6.bytes[12..16].*,
                .port = port,
            } };
            if (!isAllowedUnicastIp(addr)) return error.SelectedCandidateDisallowed;
            return addr;
        }
        const addr: Address = .{ .ip6 = v6 };
        if (!isAllowedUnicastIp(addr)) return error.SelectedCandidateDisallowed;
        return addr;
    } else |_| {}

    return error.SelectedCandidateDisallowed;
}

/// Parse a `libjuice` `host:port` selected address string (unbracketed IPv6 or IPv4),
/// normalizing IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4, and rejecting zone indices,
/// port 0, or disallowed address classes.
pub fn parseSelectedIpPort(addr_port: []const u8) error{SelectedCandidateDisallowed}!Address {
    if (addr_port.len == 0 or addr_port.len > 64) return error.SelectedCandidateDisallowed;
    if (std.mem.indexOfAny(u8, addr_port, "%[] \r\n\t") != null) return error.SelectedCandidateDisallowed;
    const sep = std.mem.lastIndexOfScalar(u8, addr_port, ':') orelse return error.SelectedCandidateDisallowed;
    const host = addr_port[0..sep];
    const port_str = addr_port[sep + 1 ..];
    if (host.len == 0 or port_str.len == 0) return error.SelectedCandidateDisallowed;
    for (port_str) |b| if (!std.ascii.isDigit(b)) return error.SelectedCandidateDisallowed;
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.SelectedCandidateDisallowed;
    return parseSelectedIp(host, port);
}

const SelectedCandidateType = enum {
    host,
    srflx,
    prflx,
};

const SelectedCandidate = struct {
    typ: SelectedCandidateType,
    addr: Address,
};

/// Extract candidate type (`host`, `srflx`, or `prflx`) and normalized `(ip, port)` from
/// a `libjuice` selected candidate SDP line. Always rejects `typ relay`, TCP, component != 1,
/// port 0, disallowed address classes, or malformed lines.
fn parseSelectedCandidate(cand_sdp: []const u8) error{SelectedCandidateDisallowed}!SelectedCandidate {
    const trimmed = std.mem.trimEnd(u8, cand_sdp, "\r\n");
    if (!std.mem.startsWith(u8, trimmed, "a=candidate:")) return error.SelectedCandidateDisallowed;
    var fields = std.mem.splitScalar(u8, trimmed, ' ');
    _ = fields.next() orelse return error.SelectedCandidateDisallowed; // a=candidate:<foundation>
    const comp = fields.next() orelse return error.SelectedCandidateDisallowed;
    const proto = fields.next() orelse return error.SelectedCandidateDisallowed;
    _ = fields.next() orelse return error.SelectedCandidateDisallowed; // priority
    const addr_str = fields.next() orelse return error.SelectedCandidateDisallowed;
    const port_str = fields.next() orelse return error.SelectedCandidateDisallowed;
    const typ_kw = fields.next() orelse return error.SelectedCandidateDisallowed;
    const typ_val = fields.next() orelse return error.SelectedCandidateDisallowed;
    if (!std.mem.eql(u8, comp, "1")) return error.SelectedCandidateDisallowed;
    if (!std.ascii.eqlIgnoreCase(proto, "UDP")) return error.SelectedCandidateDisallowed;
    if (!std.mem.eql(u8, typ_kw, "typ")) return error.SelectedCandidateDisallowed;

    if (port_str.len == 0) return error.SelectedCandidateDisallowed;
    for (port_str) |b| if (!std.ascii.isDigit(b)) return error.SelectedCandidateDisallowed;
    const port = std.fmt.parseInt(u16, port_str, 10) catch return error.SelectedCandidateDisallowed;
    const addr = try parseSelectedIp(addr_str, port);

    const typ: SelectedCandidateType = if (std.mem.eql(u8, typ_val, "host"))
        .host
    else if (std.mem.eql(u8, typ_val, "srflx"))
        .srflx
    else if (std.mem.eql(u8, typ_val, "prflx"))
        .prflx
    else
        return error.SelectedCandidateDisallowed;

    return .{ .typ = typ, .addr = addr };
}

/// Verify that the selected pair reported by libjuice complies with `policy` and matches
/// one of the negotiated remote candidates in `allowed_remotes`:
/// 1. Local address strictly matches `policy.bind_address` IP (and port != 0).
/// 2. Selected remote candidate SDP's own normalized `(ip, port)` strictly equals
///    `remote_addr_port` (fail closed if the two libjuice queries spanned a pair change
///    or reported inconsistent endpoints).
/// 3. Selected remote candidate type is `.host` (or `.srflx` when `policy.allow_srflx`).
///    RFC 8445 §5.1.2.2 recommends type preference `110` for `prflx` over `100` for `srflx`;
///    in `libjuice 1.7.6`, an answerer's STUN check from its exact negotiated `srflx` IP:port
///    arriving before the signaling answer can remain labeled `typ prflx`. As a project
///    compatibility policy (not an RFC mandate), `.prflx` is accepted ONLY when
///    `policy.allow_srflx == true` AND the normalized `(ip, port)` in both
///    `remote_addr_port` and `remote_cand_sdp` matches an explicitly negotiated `.srflx`
///    entry in `allowed_remotes`. Un-negotiated `prflx`, `prflx` under `allow_srflx == false`,
///    and `typ relay` are always rejected.
/// 4. Normalized selected remote IP/port is allowed by `policy` and matches `allowed_remotes`.
pub fn verifySelectedPairPolicy(
    policy: IcePolicy,
    allowed_remotes: []const PolicyCandidate,
    local_addr_port: []const u8,
    remote_addr_port: []const u8,
    remote_cand_sdp: []const u8,
) error{SelectedCandidateDisallowed}!void {
    const local = try parseSelectedIpPort(local_addr_port);
    if (!ipSameOnly(local, policy.bind_address)) return error.SelectedCandidateDisallowed;

    const selected_cand = try parseSelectedCandidate(remote_cand_sdp);
    if (selected_cand.typ != .host and !policy.allow_srflx) return error.SelectedCandidateDisallowed;

    const remote = try parseSelectedIpPort(remote_addr_port);
    if (!Address.eql(&selected_cand.addr, &remote)) return error.SelectedCandidateDisallowed;
    if (!ipAllowedByPolicy(remote, policy)) return error.SelectedCandidateDisallowed;

    for (allowed_remotes) |cand| {
        if (!Address.eql(&cand.addr, &remote)) continue;
        switch (selected_cand.typ) {
            .host => if (cand.typ == .host) return,
            .srflx => if (cand.typ == .srflx) return,
            // Project compatibility policy for RFC 8445 §5.1.2.2 early-check `prflx`
            // labeling: tolerate ONLY when exact normalized (ip, port) was explicitly
            // negotiated as `typ srflx` under `policy.allow_srflx`.
            .prflx => if (policy.allow_srflx and cand.typ == .srflx) return,
        }
    }
    return error.SelectedCandidateDisallowed;
}

// ============================================================================
// Backward-Compatible Loopback Wrappers (4A / dual_stack.zig)
// ============================================================================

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

pub const SelectedEndpoint = struct {
    family: CandidateFamily,
    port: u16,
};

fn parseLoopbackFamily(addr_text: []const u8) !CandidateFamily {
    const addr = try parseStrictNumericIp(addr_text, 1);
    if (!isLoopbackIp(addr)) return error.InvalidDescription;
    return switch (addr) {
        .ip4 => .ip4,
        .ip6 => .ip6,
    };
}

pub fn parseSelectedAddress(addr_port: []const u8) error{SelectedCandidateDisallowed}!SelectedEndpoint {
    const addr = try parseSelectedIpPort(addr_port);
    if (!isLoopbackIp(addr)) return error.SelectedCandidateDisallowed;
    return .{
        .family = switch (addr) {
            .ip4 => .ip4,
            .ip6 => .ip6,
        },
        .port = addr.getPort(),
    };
}

fn familyCompatible(policy: PolicyFamily, cand: CandidateFamily) bool {
    return switch (policy) {
        .ip4 => cand == .ip4,
        .ip6 => cand == .ip6,
        .wildcard_dual_stack => true,
    };
}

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

    const selected_cand = try parseSelectedCandidate(remote_cand_sdp);
    if (selected_cand.typ != .host) return error.SelectedCandidateDisallowed;
    const remote_addr = try parseSelectedIpPort(remote_addr_port);
    if (!Address.eql(&selected_cand.addr, &remote_addr)) return error.SelectedCandidateDisallowed;
    if (!isLoopbackIp(remote_addr)) return error.SelectedCandidateDisallowed;
    const remote = SelectedEndpoint{
        .family = switch (remote_addr) {
            .ip4 => .ip4,
            .ip6 => .ip6,
        },
        .port = remote_addr.getPort(),
    };
    if (!familyCompatible(policy, remote.family)) return error.SelectedCandidateDisallowed;

    for (allowed_remotes) |cand| {
        if (cand.family == remote.family and cand.port == remote.port) return;
    }
    return error.SelectedCandidateDisallowed;
}

pub fn parseAndSanitizeLoopback(
    body: []const u8,
    local_family: LoopbackFamily,
    out: *control.Buffer,
) !SanitizedDescription {
    return parseAndSanitizeLoopbackPolicy(body, PolicyFamily.fromPublic(local_family), out);
}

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

    std.mem.sort(LoopbackCandidate, candidates[0..usable_count], {}, struct {
        fn lessThan(_: void, a: LoopbackCandidate, b: LoopbackCandidate) bool {
            if (a.priority != b.priority) return a.priority > b.priority;
            if (a.family != b.family) return @backingInt(a.family) > @backingInt(b.family);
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

// ============================================================================
// Unit Tests
// ============================================================================

test "ICE loopback sanitizer validates IPv4, IPv6, multi-candidate dedup, and rejects invalid inputs" {
    const creds = "a=ice-ufrag:test\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n";
    const tail = "a=end-of-candidates\r\na=ice-options:ice2\r\n";
    var out: control.Buffer = undefined;

    {
        const sdp = creds ++ "a=candidate:1 1 UDP 123 127.0.0.1 1024 typ host\r\n" ++ tail;
        const res = try parseAndSanitizeLoopback(sdp, .ip4, &out);
        try std.testing.expectEqual(@as(usize, 1), res.raw_candidates);
        try std.testing.expectEqual(@as(usize, 1), res.usable_candidates);
        try std.testing.expectEqual(@as(usize, 0), res.deduped_candidates);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "127.0.0.1 1024 typ host") != null);
    }

    {
        const multi = creds ++
            "a=candidate:1 1 UDP 100 127.0.0.1 5000 typ host\r\n" ++
            "a=candidate:2 1 UDP 300 ::1 5001 typ host\r\n" ++
            "a=candidate:3 1 UDP 250 127.0.0.1 5000 typ host\r\n" ++
            "a=candidate:4 1 UDP 150 ::1 5001 typ host\r\n" ++
            tail;

        const ds = try parseAndSanitizeLoopbackPolicy(multi, .wildcard_dual_stack, &out);
        try std.testing.expectEqual(@as(usize, 4), ds.raw_candidates);
        try std.testing.expectEqual(@as(usize, 2), ds.usable_candidates);
        try std.testing.expectEqual(@as(usize, 2), ds.deduped_candidates);
        const pos_v6 = std.mem.indexOf(u8, ds.sdp, "300 ::1 5001 typ host").?;
        const pos_v4 = std.mem.indexOf(u8, ds.sdp, "250 127.0.0.1 5000 typ host").?;
        try std.testing.expect(pos_v6 < pos_v4);

        const v4 = try parseAndSanitizeLoopback(multi, .ip4, &out);
        try std.testing.expectEqual(@as(usize, 1), v4.usable_candidates);
        try std.testing.expect(std.mem.indexOf(u8, v4.sdp, "250 127.0.0.1 5000 typ host") != null);
        try std.testing.expect(std.mem.indexOf(u8, v4.sdp, "::1") == null);

        const v6 = try parseAndSanitizeLoopback(multi, .ip6, &out);
        try std.testing.expectEqual(@as(usize, 1), v6.usable_candidates);
        try std.testing.expect(std.mem.indexOf(u8, v6.sdp, "300 ::1 5001 typ host") != null);
        try std.testing.expect(std.mem.indexOf(u8, v6.sdp, "127.0.0.1") == null);
    }

    {
        const v6_only = creds ++ "a=candidate:1 1 UDP 300 ::1 5001 typ host\r\n" ++ tail;
        try std.testing.expectError(error.NoUsableCandidates, parseAndSanitizeLoopback(v6_only, .ip4, &out));
        const v4_only = creds ++ "a=candidate:1 1 UDP 300 127.0.0.1 5001 typ host\r\n" ++ tail;
        try std.testing.expectError(error.NoUsableCandidates, parseAndSanitizeLoopback(v4_only, .ip6, &out));
    }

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

    const seventeen = comptime blk: {
        var s: []const u8 = creds;
        for (0..17) |_| s = s ++ "a=candidate:1 1 UDP 123 127.0.0.1 1024 typ host\r\n";
        break :blk s ++ tail;
    };
    try std.testing.expectError(error.TooManyCandidates, parseAndSanitizeLoopbackPolicy(seventeen, .wildcard_dual_stack, &out));
}

test "ICE 4D policy builder enforces fail-closed loopback defaults, non-loopback allowlists, and STUN bounds" {
    const lan_ip: Address = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 10 }, .port = 0 } };
    const lan_pfx = IcePrefix{ .address = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 0 }, .port = 0 } }, .prefix_len = 24 };
    const lan_stun = IceStunConfig{ .server = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 3478 } }, .gather_timeout_ms = 500 };
    const lo_stun = IceStunConfig{ .server = .{ .ip4 = .loopback(3478) }, .gather_timeout_ms = 300 };

    // 1. Default stays strictly loopback IPv4 with no STUN and no srflx.
    {
        const p = try buildPolicy(.ip4, null, null, false, &.{});
        try std.testing.expect(isLoopbackIp(p.bind_address));
        try std.testing.expect(!p.allow_srflx);
        try std.testing.expect(p.stun == null);
        try std.testing.expectEqual(@as(usize, 1), p.prefix_count);
    }

    // 2. Explicit LAN bind + explicit CIDR + approved STUN succeeds.
    {
        const p = try buildPolicy(.ip4, lan_ip, lan_stun, true, &.{lan_pfx});
        try std.testing.expect(ipSameOnly(p.bind_address, lan_ip));
        try std.testing.expect(p.allow_srflx);
        try std.testing.expectEqual(@as(u16, 3478), p.stun.?.server.getPort());
    }

    // 3. Explicit loopback STUN with allow_srflx=true and exact /32 or /128 prefixes succeed.
    {
        const p = try buildPolicy(.ip4, null, lo_stun, true, &.{.{ .address = .{ .ip4 = .loopback(0) }, .prefix_len = 32 }});
        try std.testing.expect(isLoopbackIp(p.bind_address));
        try std.testing.expect(p.stun != null);
        const p6 = try buildPolicy(.ip6, null, null, true, &.{.{ .address = .{ .ip6 = .loopback(0) }, .prefix_len = 128 }});
        try std.testing.expect(isLoopbackIp(p6.bind_address));
    }

    // 4. Reject non-loopback bind without explicit allowed_prefixes.
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, lan_ip, null, false, &.{}));
    // 5. Reject wildcard, multicast, broadcast, link-local, or nonzero-port bind addresses.
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, .{ .ip4 = .unspecified(0) }, null, false, &.{lan_pfx}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip6, .{ .ip6 = .unspecified(0) }, null, false, &.{}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, .{ .ip4 = .{ .bytes = .{ 224, 0, 0, 1 }, .port = 0 } }, null, false, &.{lan_pfx}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, .{ .ip4 = .{ .bytes = .{ 169, 254, 1, 1 }, .port = 0 } }, null, false, &.{lan_pfx}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 10 }, .port = 5000 } }, null, false, &.{lan_pfx}));
    // 6. Reject wildcard /0 prefix, prefix not covering bind_address, wide loopback prefixes, or non-loopback prefix overlapping loopback.
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, lan_ip, null, false, &.{.{ .address = lan_ip, .prefix_len = 0 }}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, lan_ip, null, false, &.{.{ .address = .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 0 }, .port = 0 } }, .prefix_len = 8 }}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, null, null, false, &.{.{ .address = .{ .ip4 = .loopback(0) }, .prefix_len = 8 }}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, null, null, false, &.{.{ .address = .{ .ip4 = .loopback(0) }, .prefix_len = 24 }}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip6, null, null, false, &.{.{ .address = .{ .ip6 = .loopback(0) }, .prefix_len = 16 }}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip6, null, null, false, &.{.{ .address = .{ .ip6 = .loopback(0) }, .prefix_len = 64 }}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip6, null, null, false, &.{.{ .address = .{ .ip6 = .loopback(0) }, .prefix_len = 127 }}));
    const v6_non_lo = Address{ .ip6 = try std.Io.net.Ip6Address.parse("::2", 0) };
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip6, v6_non_lo, null, false, &.{.{ .address = v6_non_lo, .prefix_len = 16 }}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, lan_ip, null, false, &.{ lan_pfx, .{ .address = .{ .ip4 = .loopback(0) }, .prefix_len = 32 } }));
    // 7. Reject STUN without allow_srflx, STUN with port 0, non-loopback STUN on loopback bind, family mismatch, or >10s gather timeout.
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, lan_ip, lan_stun, false, &.{lan_pfx}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, lan_ip, .{ .server = lan_ip }, true, &.{lan_pfx}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, null, lan_stun, true, &.{}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip6, null, lo_stun, true, &.{}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, null, .{ .server = .{ .ip4 = .loopback(3478) }, .gather_timeout_ms = 0 }, true, &.{}));
    try std.testing.expectError(error.InvalidRoute, buildPolicy(.ip4, null, .{ .server = .{ .ip4 = .loopback(3478) }, .gather_timeout_ms = 20_000 }, true, &.{}));
}

test "ICE 4D sanitizer handles host/srflx, prefix filtering, dedup, spoofed local STUN stripping, and selected-pair enforcement" {
    const creds = "a=ice-ufrag:lan1\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n";
    const tail = "a=end-of-candidates\r\na=ice-options:ice2\r\n";
    var out: control.Buffer = undefined;

    const lan_ip: Address = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 10 }, .port = 0 } };
    const lan_pfx = IcePrefix{ .address = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 0 }, .port = 0 } }, .prefix_len = 24 };
    const lan_policy = try buildPolicy(.ip4, lan_ip, null, true, &.{lan_pfx});
    const lan_host_only = try buildPolicy(.ip4, lan_ip, null, false, &.{lan_pfx});

    // 1. Remote SDP with host + distinct srflx + out-of-prefix IP + duplicate (ip, port):
    //    keeps allowed host & distinct srflx, strips 10.0.0.5 & 8.8.8.8, dedups same (ip,port) keeping higher prio.
    {
        const sdp = creds ++
            "a=candidate:1 1 UDP 2130706431 192.0.2.20 5000 typ host\r\n" ++
            "a=candidate:2 1 UDP 1694498815 192.0.2.20 5000 typ srflx raddr 192.0.2.20 rport 5000\r\n" ++
            "a=candidate:3 1 UDP 1694498814 192.0.2.30 6000 typ srflx raddr 0.0.0.0 rport 0\r\n" ++
            "a=candidate:4 1 UDP 2130706430 10.0.0.5 7000 typ host\r\n" ++
            "a=candidate:5 1 UDP 1694498810 8.8.8.8 8000 typ srflx raddr 0.0.0.0 rport 0\r\n" ++
            tail;
        const res = try parseAndSanitizePolicy(sdp, lan_policy, false, &out);
        try std.testing.expectEqual(@as(usize, 5), res.raw_candidates);
        try std.testing.expectEqual(@as(usize, 2), res.usable_candidates);
        try std.testing.expectEqual(@as(usize, 1), res.deduped_candidates);
        try std.testing.expectEqual(@as(usize, 2), res.filtered_candidates);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "192.0.2.20 5000 typ host") != null);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "192.0.2.30 6000 typ srflx raddr 0.0.0.0 rport 0") != null);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "10.0.0.5") == null);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "8.8.8.8") == null);

        // Selected pair verifier accepts negotiated host and negotiated srflx on LAN.
        const allowed = res.candidates[0..res.usable_candidates];
        try verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.20:5000", "a=candidate:1 1 UDP 2130706431 192.0.2.20 5000 typ host");
        try verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.30:6000", "a=candidate:2 1 UDP 1694498814 192.0.2.30 6000 typ srflx raddr 0.0.0.0 rport 0");
        // IPv4-mapped remote address and IPv4-mapped candidate SDP both normalize cleanly.
        try verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "::ffff:192.0.2.30:6000", "a=candidate:2 1 UDP 1694498814 192.0.2.30 6000 typ srflx raddr 0.0.0.0 rport 0");
        try verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.30:6000", "a=candidate:2 1 UDP 1694498814 ::ffff:192.0.2.30 6000 typ srflx raddr 0.0.0.0 rport 0");
        // Project compatibility policy for RFC 8445 §5.1.2.2 early-check prflx labeling on the EXACT negotiated srflx IP:port (only when allow_srflx=true).
        try verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.30:6000", "a=candidate:9 1 UDP 1800000000 192.0.2.30 6000 typ prflx");

        // Cross-call mismatch regressions (selected_addresses != selected_candidates IP or port) MUST fail closed for host, srflx, and prflx!
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.20:5000", "a=candidate:1 1 UDP 2130706431 192.0.2.20 5001 typ host"));
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.20:5000", "a=candidate:1 1 UDP 2130706431 192.0.2.30 5000 typ host"));
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.30:6000", "a=candidate:2 1 UDP 1694498814 192.0.2.30 6001 typ srflx raddr 0.0.0.0 rport 0"));
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.30:6000", "a=candidate:2 1 UDP 1694498814 192.0.2.20 6000 typ srflx raddr 0.0.0.0 rport 0"));
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.30:6000", "a=candidate:9 1 UDP 1800000000 192.0.2.30 6999 typ prflx"));
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.30:6000", "a=candidate:9 1 UDP 1800000000 192.0.2.20 5000 typ prflx"));
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.20:5000", "a=candidate:9 1 UDP 1800000000 192.0.2.30 6000 typ prflx"));
        // Reject prflx on a host-only candidate, on an un-negotiated port, or when allow_srflx == false!
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.20:5000", "a=candidate:9 1 UDP 1800000000 192.0.2.20 5000 typ prflx"));
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.30:6999", "a=candidate:9 1 UDP 1800000000 192.0.2.30 6999 typ prflx"));
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_host_only, allowed, "192.0.2.10:40000", "192.0.2.30:6000", "a=candidate:9 1 UDP 1800000000 192.0.2.30 6000 typ prflx"));
        // Reject srflx when policy.allow_srflx == false!
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_host_only, allowed, "192.0.2.10:40000", "192.0.2.30:6000", "a=candidate:2 1 UDP 1694498814 192.0.2.30 6000 typ srflx raddr 0.0.0.0 rport 0"));
        // Reject local bind mismatch (e.g. loopback or another interface)!
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "127.0.0.1:40000", "192.0.2.20:5000", "a=candidate:1 1 UDP 2130706431 192.0.2.20 5000 typ host"));
        // Reject un-negotiated LAN IP/port!
        try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPairPolicy(lan_policy, allowed, "192.0.2.10:40000", "192.0.2.99:5000", "a=candidate:1 1 UDP 2130706431 192.0.2.99 5000 typ host"));
    }

    // 2. Host-only policy filters out remote srflx-only offer -> NoUsableCandidates.
    {
        const srflx_only = creds ++ "a=candidate:1 1 UDP 1694498814 192.0.2.30 6000 typ srflx raddr 0.0.0.0 rport 0\r\n" ++ tail;
        try std.testing.expectError(error.NoUsableCandidates, parseAndSanitizePolicy(srflx_only, lan_host_only, false, &out));
    }

    // 3. Local sanitizer accepts `ice2 trickle` (STUN timeout fallback) and strips spoofed
    //    or multicast/disallowed STUN mapped addresses without losing the bound host candidate.
    {
        const local_spoofed = creds ++
            "a=candidate:1 1 UDP 2130706431 192.0.2.10 5100 typ host\r\n" ++
            "a=candidate:2 1 UDP 1694498814 198.51.100.77 9999 typ srflx raddr 0.0.0.0 rport 0\r\n" ++
            "a=candidate:3 1 UDP 1694498813 224.0.0.1 9999 typ srflx raddr 0.0.0.0 rport 0\r\n" ++
            "a=ice-options:ice2 trickle\r\n";
        const res = try parseAndSanitizePolicy(local_spoofed, lan_policy, true, &out);
        try std.testing.expectEqual(@as(usize, 1), res.usable_candidates);
        try std.testing.expectEqual(@as(usize, 2), res.filtered_candidates);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "192.0.2.10 5100 typ host") != null);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "198.51.100.77") == null);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "a=end-of-candidates\r\na=ice-options:ice2\r\n") != null);
    }

    // 4. Local IPv6 loopback policy with allow_srflx=true strips out-of-bounds local STUN mappings (`::2`, `2001:db8::5`).
    {
        const lo6_policy = try buildPolicy(.ip6, null, null, true, &.{});
        const local_v6 = creds ++
            "a=candidate:1 1 UDP 2130706431 ::1 5200 typ host\r\n" ++
            "a=candidate:2 1 UDP 1694498814 ::2 5201 typ srflx raddr ::1 rport 5200\r\n" ++
            "a=candidate:3 1 UDP 1694498813 2001:db8::5 5202 typ srflx raddr ::1 rport 5200\r\n" ++
            tail;
        const res = try parseAndSanitizePolicy(local_v6, lo6_policy, true, &out);
        try std.testing.expectEqual(@as(usize, 1), res.usable_candidates);
        try std.testing.expectEqual(@as(usize, 2), res.filtered_candidates);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "::1 5200 typ host") != null);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "::2") == null);
        try std.testing.expect(std.mem.indexOf(u8, res.sdp, "2001:db8::5") == null);
    }
}

test "ICE selected-pair verifier enforces negotiated host candidates, IPv4-mapped normalization, and loopback policy" {
    const allowed = [_]LoopbackCandidate{
        .{ .family = .ip4, .port = 5000, .priority = 200 },
        .{ .family = .ip6, .port = 5001, .priority = 300 },
    };
    const host_v4 = "a=candidate:1 1 UDP 200 127.0.0.1 5000 typ host";
    const host_v4_mapped = "a=candidate:1 1 UDP 200 ::ffff:127.0.0.1 5000 typ host";
    const host_v6 = "a=candidate:2 1 UDP 300 ::1 5001 typ host";
    const prflx_v4 = "a=candidate:3 1 UDP 400 127.0.0.1 5000 typ prflx";
    const host_non_lo_v4 = "a=candidate:4 1 UDP 200 192.0.2.1 5000 typ host";
    const host_non_lo_v6 = "a=candidate:5 1 UDP 300 2001:db8::1 5001 typ host";

    try verifySelectedPair(.ip4, &allowed, "127.0.0.1:41000", "127.0.0.1:5000", host_v4);
    try verifySelectedPair(.ip6, &allowed, "::1:41001", "::1:5001", host_v6);
    try verifySelectedPair(.wildcard_dual_stack, &allowed, null, "::ffff:127.0.0.1:5000", host_v4);
    try verifySelectedPair(.wildcard_dual_stack, &allowed, null, "127.0.0.1:5000", host_v4_mapped);
    try verifySelectedPair(.wildcard_dual_stack, &allowed, null, "::1:5001", host_v6);

    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "127.0.0.1:41000", "127.0.0.1:5000", prflx_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "127.0.0.1:41000", "127.0.0.1:5999", host_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "127.0.0.1:41000", "127.0.0.1:5000", "a=candidate:1 1 UDP 200 127.0.0.1 5999 typ host"));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.wildcard_dual_stack, &allowed, null, "192.0.2.1:5000", host_non_lo_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.wildcard_dual_stack, &allowed, null, "::ffff:192.0.2.1:5000", host_non_lo_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.wildcard_dual_stack, &allowed, null, "2001:db8::1:5001", host_non_lo_v6));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.wildcard_dual_stack, &allowed, null, "::1%lo0:5001", host_v6));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "127.0.0.1:41000", "::1:5001", host_v6));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip6, &allowed, "::1:41001", "127.0.0.1:5000", host_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "0.0.0.0:41000", "127.0.0.1:5000", host_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, "192.0.2.9:41000", "127.0.0.1:5000", host_v4));
    try std.testing.expectError(error.SelectedCandidateDisallowed, verifySelectedPair(.ip4, &allowed, null, "127.0.0.1:5000", host_v4));
}

test "ICE live agent rejects peer-reflexive (prflx) completion and tears down on post-completion policy drift" {
    if (!enabled) return error.SkipZigTest;
    const io = std.testing.io;
    const budget = @import("../runtime/budget.zig");
    var tracker = budget.BudgetTracker.init(.{}, io);
    defer tracker.deinit(std.testing.allocator);
    var storage = budget.BudgetedAllocator{ .tracker = &tracker, .backing = std.testing.allocator };

    const dead = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer dead.close(io);

    {
        const a = try Agent.create(&storage, .ip4);
        defer a.destroy(storage.allocator());
        const b = try Agent.create(&storage, .ip4);
        defer b.destroy(storage.allocator());

        var sdp_a_buf: control.Buffer = undefined;
        var sdp_b_buf: control.Buffer = undefined;
        const sdp_b = try b.gatherLocalDescription(io, null, null, &sdp_b_buf);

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
        const sdp_a = try a.gatherLocalDescription(io, null, null, &sdp_a_buf);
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

    {
        const a = try Agent.create(&storage, .ip4);
        defer a.destroy(storage.allocator());
        const b = try Agent.create(&storage, .ip4);
        defer b.destroy(storage.allocator());

        var sdp_a_buf: control.Buffer = undefined;
        var sdp_b_buf: control.Buffer = undefined;
        const sdp_b = try b.gatherLocalDescription(io, null, null, &sdp_b_buf);
        try a.applyRemoteDescription(sdp_b);
        const sdp_a = try a.gatherLocalDescription(io, null, null, &sdp_a_buf);
        try b.applyRemoteDescription(sdp_a);

        for (0..300) |_| {
            const da = try a.complete();
            const db = try b.complete();
            if (da and db) break;
            try io.sleep(.fromMilliseconds(10), .awake);
        } else return error.IceTimeout;

        try std.testing.expect(a.isPolicyValid());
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
    const budget = @import("../runtime/budget.zig");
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
