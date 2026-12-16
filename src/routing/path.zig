// Externally selected carriers for one or more peers. Routing and queue
// access are serialized by each engine's mutex. No network I/O on the WSS
// connection runs under an engine lock.
const std = @import("std");
const openssl = @import("../transport/openssl.zig");
const adaptive = @import("adaptive.zig");
const wake = @import("../runtime/wake.zig");
const Address = std.Io.net.IpAddress;
const PeerId = @import("../identity.zig").PeerId;
const Tracker = @import("../runtime/budget.zig").BudgetTracker;

pub const Kind = @import("path_decision.zig").PathKind;

/// Strictly loopback-bound address family for experimental public SDK ICE bindings.
/// Wildcard dual-stack sockets are never exposed in the public SDK.
pub const IceLoopbackFamily = enum {
    ip4,
    ip6,
};

pub const max_ice_prefixes: usize = 8;

/// Explicit CIDR IP prefix allowlist entry for controlled ICE candidate filtering.
/// `address` must have port 0; `prefix_len` must be 8..=32 (IPv4) or 16..=128 (IPv6).
pub const IcePrefix = struct {
    address: Address,
    prefix_len: u8,
};

/// Explicit approved STUN server configuration copied into route storage.
/// Numeric IP + non-zero port only (no DNS resolution, no implicit public defaults).
pub const IceStunConfig = struct {
    server: Address,
    /// Bounded wait (ms) for STUN `srflx` gathering before continuing with `host`
    /// candidates (always clamped to the overall `negotiateIce` `IoOptions` deadline).
    gather_timeout_ms: u32 = 1000,
};

/// Route-owned, immutable ICE bind/STUN/candidate allowlist policy copied at `attachRelay`.
pub const IcePolicy = struct {
    bind_address: Address = .{ .ip4 = .loopback(0) },
    stun: ?IceStunConfig = null,
    allow_srflx: bool = false,
    prefixes: [max_ice_prefixes]IcePrefix = undefined,
    prefix_count: usize = 0,

    pub fn loopback(family: IceLoopbackFamily) IcePolicy {
        const addr: Address = switch (family) {
            .ip4 => .{ .ip4 = .loopback(0) },
            .ip6 => .{ .ip6 = .loopback(0) },
        };
        const plen: u8 = switch (family) {
            .ip4 => 32,
            .ip6 => 128,
        };
        var p = IcePolicy{
            .bind_address = addr,
            .stun = null,
            .allow_srflx = false,
            .prefix_count = 1,
        };
        p.prefixes[0] = .{ .address = addr, .prefix_len = plen };
        return p;
    }

    pub fn allowedPrefixes(self: *const IcePolicy) []const IcePrefix {
        return self.prefixes[0..self.prefix_count];
    }
};

pub const Status = struct {
    active: Kind,
    automatic: bool,
    reason: adaptive.Reason,
    last_direct_rtt_ns: ?u64,
    switches: u64,
};

pub const Packet = struct {
    bytes: [2048]u8 = undefined,
    len: usize,
    expires: i96,
};

pub const Cid = struct {
    bytes: [20]u8 = undefined,
    len: u8 = 0,

    pub fn slice(self: *const Cid) []const u8 {
        return self.bytes[0..self.len];
    }

    pub fn eqlSlice(self: *const Cid, other: []const u8) bool {
        return self.len > 0 and self.len == other.len and std.mem.eql(u8, self.slice(), other);
    }

    pub fn matchesIncomingHeader(self: *const Cid, hdr: QuicHeader) bool {
        if (self.len == 0) return false;
        return switch (hdr) {
            .long => |lh| self.eqlSlice(lh.dcid.slice()),
            .short => |sh| sh.dcid_prefix.len >= self.len and
                std.mem.eql(u8, sh.dcid_prefix[0..self.len], self.slice()),
        };
    }
};

/// Unencrypted RFC 9000 §17.2/§17.3 QUIC v1 header prefix used solely for local
/// direction demultiplexing between ListenerEngine and ClientEngine over a
/// shared single-WSS relay. Adds zero wire fields.
pub const QuicHeader = union(enum) {
    long: struct {
        /// 0 = Initial, 1 = 0-RTT, 2 = Handshake, 3 = Retry
        pkt_type: u2,
        dcid: Cid,
        scid: Cid,
    },
    short: struct {
        /// Bytes starting at offset 1 (where the 1-RTT DCID begins).
        dcid_prefix: []const u8,
    },
};

pub fn parseQuicHeader(datagram: []const u8) ?QuicHeader {
    if (datagram.len < 2) return null;
    if ((datagram[0] & 0x80) != 0) {
        if (datagram.len < 7) return null;
        const dcid_len = datagram[5];
        if (dcid_len > 20 or 7 + @as(usize, dcid_len) > datagram.len) return null;
        const scid_len = datagram[6 + @as(usize, dcid_len)];
        const scid_start = 7 + @as(usize, dcid_len);
        if (scid_len > 20 or scid_start + @as(usize, scid_len) > datagram.len) return null;

        var dcid = Cid{ .len = dcid_len };
        if (dcid_len > 0) @memcpy(dcid.bytes[0..dcid_len], datagram[6 .. 6 + @as(usize, dcid_len)]);
        var scid = Cid{ .len = scid_len };
        if (scid_len > 0) @memcpy(scid.bytes[0..scid_len], datagram[scid_start .. scid_start + @as(usize, scid_len)]);
        return .{ .long = .{
            .pkt_type = @truncate((datagram[0] >> 4) & 0x03),
            .dcid = dcid,
            .scid = scid,
        } };
    }
    return .{ .short = .{ .dcid_prefix = datagram[1..] } };
}

/// Internal, borrowed for the route lifetime. Called under the engine lock:
/// implementations must not reenter the SDK, wait for traffic or retain slices.
pub const Carrier = struct {
    context: *anyopaque,
    /// Returns `true` iff the carrier backend accepted the datagram for local
    /// transmission; returns `false` if local submission was explicitly rejected
    /// (e.g. policy invalid, handle closed, or backend error).
    send: *const fn (*anyopaque, []const u8) bool,
    receive: *const fn (*anyopaque, []u8) ?usize,
};

pub const Route = struct {
    carrier: ?Carrier = null,
    /// Opaque `*ice.Agent` owned by this route (managed by `endpoint.zig` under engine lock;
    /// retired to `EndpointState.ice_retired` and destroyed outside the lock).
    ice_agent: ?*anyopaque = null,
    ice_checks: ?adaptive.Config = null,
    ice_policy: IcePolicy = IcePolicy.loopback(.ip4),
    ice_epoch: u64 = 0,
    ice_negotiating: bool = false,
    probe_cursor: usize = 0,

    logical: Address,
    // Only the UDP carrier changes. The QUIC BIO retains the original tuple.
    direct_address: ?Address = null,
    peer: PeerId,
    active: Kind,
    tracker: *Tracker,
    opening: bool = true,
    failed: bool = false,
    /// Active WSS session generation (0 when offline). Guards against stale/delayed
    /// `0x04` notifications from a superseded WSS generation polluting a new lease.
    wss_gen: u64 = 0,
    /// Set ONLY on `octoii-relay.v1` dialer routes when Relay WSS or `0x04(target, 0)` drops
    /// while a validated `.direct` ICE carrier is active. Keeps the live direct
    /// connection running while preventing Relay send/receive or silent re-attachment
    /// to a new WSS generation; fallback while set terminates with `error.ConnectionLost`.
    direct_relay_lost: bool = false,
    last_loss_ns: ?i96 = null,
    revoked: bool = false,
    auto: ?adaptive.State = null,
    reason: adaptive.Reason = .initial,
    switches: u64 = 0,
    /// Dedicated bounded 1-slot control packet (e.g. `octoii-relay.v1` liveness reply),
    /// strictly accounted in `tracker` and drained ahead of `packets` so full
    /// data queues never starve control responses. When `control_reserved_bytes > 0`
    /// (pre-reserved at `octoii-relay.v1` dialer attach), normal data traffic cannot exhaust
    /// this slot; released on route teardown via `releaseControlBudget()`.
    control_reserved_bytes: usize = 0,
    control_packet: ?Packet = null,
    packets: [32]Packet = undefined,
    head: usize = 0,
    count: usize = 0,

    pub fn sendDirect(self: *const Route, socket: ?*const std.Io.net.Socket, io: std.Io, data: []const u8) bool {
        if (self.carrier) |c| return c.send(c.context, data);
        if (self.ice_checks != null) return false; // Never send UDP to a synthetic ICE tuple.
        const sock = socket orelse return false;
        const dest = self.direct();
        sock.send(io, &dest, data) catch return false;
        return true;
    }

    pub fn direct(self: *const Route) Address {
        return self.direct_address orelse self.logical;
    }

    pub fn status(self: *const Route) Status {
        return .{ .active = self.active, .automatic = self.auto != null, .reason = self.reason, .last_direct_rtt_ns = if (self.auto) |a| a.rtt_ns else null, .switches = self.switches };
    }

    pub fn choose(self: *Route, kind: Kind, reason: adaptive.Reason) void {
        if (reason == .manual) self.stopProbing();
        if (kind != self.active) {
            self.clear();
            self.switches +|= 1;
        }
        self.active = kind;
        self.reason = reason;
    }

    pub fn stopProbing(self: *Route) void {
        if (self.auto) |*a| a.cancel(self.tracker);
        self.auto = null;
    }

    // An automatic peer may switch its transmit path before our next tick.
    // Continue to accept authenticated inner packets from the registered relay.
    pub fn receiveRelay(self: *const Route) bool {
        return !self.revoked and !self.failed and !self.direct_relay_lost and (self.active == .relay or self.auto != null);
    }

    pub fn admitsHandshake(self: *const Route, peer: PeerId, started_at_ns: i96) bool {
        if (self.last_loss_ns) |lost| if (started_at_ns <= lost) return false;
        return self.accepts(peer);
    }

    pub fn accepts(self: *const Route, peer: PeerId) bool {
        if (self.revoked or self.direct_relay_lost) return false;
        return self.peer.eql(peer) and (self.active != .relay or !self.failed);
    }

    pub fn reserveControlBudget(self: *Route, bytes: usize) bool {
        if (bytes == 0 or bytes > 2048) return false;
        if (self.control_reserved_bytes >= bytes) return true;
        const delta = bytes - self.control_reserved_bytes;
        if (!self.tracker.tryReservePacket(delta)) return false;
        self.control_reserved_bytes = bytes;
        return true;
    }

    pub fn releaseControlBudget(self: *Route) void {
        if (self.control_packet) |p| {
            self.control_packet = null;
            if (self.control_reserved_bytes < p.len) {
                self.tracker.releasePacket(p.len);
            }
        }
        if (self.control_reserved_bytes > 0) {
            self.tracker.releasePacket(self.control_reserved_bytes);
            self.control_reserved_bytes = 0;
        }
    }

    pub fn enqueueControl(self: *Route, io: std.Io, bytes: []const u8) bool {
        if (self.failed or self.revoked or self.direct_relay_lost or bytes.len == 0 or bytes.len > 2048) return false;
        if (self.control_reserved_bytes >= bytes.len) {
            var p = Packet{
                .len = bytes.len,
                .expires = std.Io.Clock.awake.now(io).nanoseconds + std.time.ns_per_s,
            };
            @memcpy(p.bytes[0..bytes.len], bytes);
            self.control_packet = p;
            return true;
        }
        if (self.control_packet) |old| {
            self.tracker.releasePacket(old.len);
            self.control_packet = null;
        }
        if (!self.tracker.tryReservePacket(bytes.len)) return false;
        var p = Packet{
            .len = bytes.len,
            .expires = std.Io.Clock.awake.now(io).nanoseconds + std.time.ns_per_s,
        };
        @memcpy(p.bytes[0..bytes.len], bytes);
        self.control_packet = p;
        return true;
    }

    pub fn popControl(self: *Route) ?Packet {
        const p = self.control_packet orelse return null;
        self.control_packet = null;
        if (self.control_reserved_bytes < p.len) {
            self.tracker.releasePacket(p.len);
        }
        return p;
    }

    pub fn enqueue(self: *Route, io: std.Io, bytes: []const u8) void {
        if (self.failed or self.revoked or self.direct_relay_lost or self.count == self.packets.len or !self.tracker.tryReservePacket(bytes.len)) return;
        const p = &self.packets[(self.head + self.count) % self.packets.len];
        @memcpy(p.bytes[0..bytes.len], bytes);
        p.len = bytes.len;
        p.expires = std.Io.Clock.awake.now(io).nanoseconds + std.time.ns_per_s;
        self.count += 1;
    }

    pub fn pop(self: *Route) ?Packet {
        if (self.count == 0) return null;
        const p = self.packets[self.head];
        self.head = (self.head + 1) % self.packets.len;
        self.count -= 1;
        self.tracker.releasePacket(p.len);
        return p;
    }

    pub fn clear(self: *Route) void {
        if (self.popControl()) |_| {}
        while (self.pop()) |_| {}
    }
};

pub const Port = struct {
    /// Underlying UDP socket when direct UDP is permitted; `null` under strict Relay-only
    /// policy so zero direct UDP descriptors exist in the OS kernel.
    socket: ?std.Io.net.Socket = null,
    family: std.Io.net.IpAddress.Family = .ip4,
    /// Non-zero OS interface index when `PathPolicy.required_interface` pinned `socket`.
    bound_ifindex: u32 = 0,
    /// True when pinned to a non-loopback interface (`!IFF_LOOPBACK`), closing Darwin XNU's
    /// host-local loopback shortcut for unconnected UDP sockets targeting `127.0.0.0/8` or `::1`.
    pinned_non_loopback: bool = false,
    /// Set fail-closed if the pinned interface disappears on `networkChanged()` or re-check;
    /// cleared only when `setsockopt` re-pinning succeeds on the required interface.
    pin_failed: bool = false,
    direct_disabled: bool = false,
    closed: bool = false,
    routes: []*Route = &.{},
    /// When true (legacy dedicated single-peer `attachRelay` or strict Relay-only policy),
    /// packets whose address does not match any bound route are dropped instead of falling
    /// through to UDP.
    strict_routes: bool = false,
    /// Optional relay link wakeup signaled whenever a datagram is enqueued onto a relay route.
    relay_wake: std.atomic.Value(?*wake.WakeSignal) = .init(null),

    pub fn close(self: *Port, io: std.Io) void {
        if (!self.closed) {
            if (self.socket) |s| s.close(io);
        }
        self.closed = true;
    }

    pub fn findRouteByAddress(self: *const Port, addr: Address) ?*Route {
        for (self.routes) |route| {
            if (route.logical.eql(&addr)) return route;
        }
        return null;
    }

    pub fn findDirect(self: *const Port, addr: Address) ?*Route {
        for (self.routes) |route| {
            if (route.direct().eql(&addr)) return route;
        }
        return null;
    }

    pub fn findRouteByPeer(self: *const Port, peer: PeerId) ?*Route {
        for (self.routes) |route| {
            if (route.peer.eql(peer)) return route;
        }
        return null;
    }

    fn isLoopbackAddr(addr: Address) bool {
        return switch (addr) {
            .ip4 => |v4| v4.bytes[0] == 127,
            .ip6 => |v6| blk: {
                for (v6.bytes[0..15]) |b| if (b != 0) break :blk false;
                break :blk v6.bytes[15] == 1;
            },
        };
    }

    pub fn flush(self: *const Port, io: std.Io, pair: *openssl.DgramPair) usize {
        return self.flushCaptureCid(io, pair, null, null, null, null);
    }

    /// Drain outgoing QUIC datagrams from `pair` to either the matching relay
    /// route queue or UDP socket. When `capture_addr` and `capture_scid` are
    /// provided, captures the first outgoing Long Header Initial SCID sent to
    /// `capture_addr` that is not already owned (`is_owned`), so concurrent
    /// dials to the same peer never steal another dial's SCID.
    /// Returns the number of outgoing datagrams processed.
    pub fn flushCaptureCid(
        self: *const Port,
        io: std.Io,
        pair: *openssl.DgramPair,
        capture_addr: ?Address,
        capture_scid: ?*Cid,
        is_owned: ?*const fn (?*const anyopaque, *const Cid) bool,
        owned_ctx: ?*const anyopaque,
    ) usize {
        if (self.closed) return 0;
        var buf: [2048]u8 = undefined;
        var count: usize = 0;
        var relay_enqueued = false;
        while (pair.drainDatagram(&buf)) |packet| {
            count += 1;
            const dst = packet.dest orelse continue;
            const data = buf[0..packet.len];

            if (capture_scid) |out_cid| {
                if (out_cid.len == 0) {
                    const addr_matches = if (capture_addr) |ca| ca.eql(&dst) else true;
                    if (addr_matches) {
                        if (parseQuicHeader(data)) |hdr| {
                            switch (hdr) {
                                .long => |lh| if (lh.pkt_type == 0 and lh.scid.len > 0) {
                                    const owned = if (is_owned) |check| check(owned_ctx, &lh.scid) else false;
                                    if (!owned) {
                                        out_cid.* = lh.scid;
                                    }
                                },
                                .short => {},
                            }
                        }
                    }
                }
            }

            if (self.routes.len > 0) {
                if (self.findRouteByAddress(dst)) |route| {
                    if (route.revoked) continue;
                    if (route.active == .relay) {
                        route.enqueue(io, data);
                        relay_enqueued = true;
                        continue;
                    }
                    if (self.direct_disabled or self.pin_failed) continue;
                    if (self.pinned_non_loopback and isLoopbackAddr(route.direct())) continue;
                    const sock_ptr: ?*const std.Io.net.Socket = if (self.socket) |*s| s else null;
                    _ = route.sendDirect(sock_ptr, io, data);
                    continue;
                } else if (self.strict_routes or self.direct_disabled or self.pin_failed or self.findDirect(dst) != null) {
                    continue;
                }
            }
            if (self.direct_disabled or self.pin_failed) continue;
            if (self.pinned_non_loopback and isLoopbackAddr(dst)) continue;
            if (self.socket) |s| {
                s.send(io, &dst, data) catch {};
            }
        }
        if (relay_enqueued) {
            if (self.relay_wake.load(.acquire)) |w| w.signal();
        }
        return count;
    }

    pub fn inject(self: *const Port, pair: *openssl.DgramPair, msg: std.Io.net.IncomingMessage, source: ?*Route) void {
        if (self.closed or self.direct_disabled or self.pin_failed) return;
        if (self.pinned_non_loopback and isLoopbackAddr(msg.from)) return;
        if (self.routes.len > 0) {
            if (source) |route| {
                if (route.revoked or route.opening) return;
                if (route.active != .direct) {
                    const state = route.auto orelse return;
                    if (!state.isPeerDirectReceiveAllowed(std.Io.Clock.awake.now(route.tracker.io).nanoseconds)) return;
                }
                _ = pair.injectDatagram(msg.data, route.logical) catch {};
                return;
            } else if (self.strict_routes or self.findRouteByAddress(msg.from) != null) {
                return;
            }
        }
        _ = pair.injectDatagram(msg.data, msg.from) catch {};
    }
};

test "relay queue drops whole datagrams and refunds shared budget on path change" {
    var tracker = Tracker.init(.{ .max_queued_bytes = 5 }, std.testing.io);
    var r = Route{ .logical = .{ .ip4 = .loopback(1234) }, .peer = .{ .bytes = @splat(1) }, .tracker = &tracker, .active = .relay };
    r.enqueue(std.testing.io, "1234");
    r.enqueue(std.testing.io, "5678");
    try std.testing.expectEqual(4, tracker.snapshot().queued_bytes);
    const p = r.pop().?;
    try std.testing.expectEqualStrings("1234", p.bytes[0..p.len]);
    try std.testing.expect(r.pop() == null);
    r.enqueue(std.testing.io, "12345");
    r.clear();
    try std.testing.expectEqual(0, tracker.snapshot().queued_bytes);
    r.failed = true;
    try std.testing.expect(!r.accepts(r.peer));
    r.active = .direct;
    try std.testing.expect(r.accepts(r.peer));
    try std.testing.expect(!r.accepts(.{ .bytes = @splat(2) }));
}

test "QUIC header parser and per-connection Cid matching distinguish directions" {
    var cli_init = [_]u8{
        0xC0, 0x00, 0x00, 0x00, 0x01, // Long Header, Initial, QUIC v1
        0x04, 0x11, 0x22, 0x33, 0x44, // DCID len 4
        0x08, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, // SCID len 8
    };
    const init_hdr = parseQuicHeader(&cli_init).?;
    const local_cid = init_hdr.long.scid;
    try std.testing.expectEqual(@as(u8, 8), local_cid.len);

    // Server -> Client 1-RTT packet carrying client's SCID matches client CID.
    const to_client_1rtt = [_]u8{ 0x40, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xDE, 0xAD };
    try std.testing.expect(local_cid.matchesIncomingHeader(parseQuicHeader(&to_client_1rtt).?));

    // Peer's outbound packet addressed to our listener SCID does NOT match client CID.
    const to_listener_1rtt = [_]u8{ 0x40, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xBE, 0xEF };
    try std.testing.expect(!local_cid.matchesIncomingHeader(parseQuicHeader(&to_listener_1rtt).?));
}

test "truncated QUIC connection IDs never match an active dial" {
    const cid = Cid{ .len = 8, .bytes = @splat(0xab) };
    const initial = [_]u8{ 0xc0, 0, 0, 0, 1, 8, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 2, 1, 2 };
    for (0..initial.len) |len| try std.testing.expect(parseQuicHeader(initial[0..len]) == null);
    try std.testing.expect(cid.matchesIncomingHeader(parseQuicHeader(&initial).?));
    try std.testing.expect(!cid.matchesIncomingHeader(parseQuicHeader(&.{ 0x40, 0xab }).?));
    try std.testing.expect(parseQuicHeader(&.{ 0xc0, 0, 0, 0, 1, 21, 0 }) == null);
    try std.testing.expect(parseQuicHeader(&.{ 0xc0, 0, 0, 0, 1, 0, 21 }) == null);
}

test "manual selection cancels automatic checks and disables alternate relay receive" {
    var tracker = Tracker.init(.{}, std.testing.io);
    var r = Route{ .logical = .{ .ip4 = .loopback(5000) }, .peer = .{ .bytes = @splat(1) }, .tracker = &tracker, .active = .relay, .opening = false, .auto = .{ .config = .{} } };
    try std.testing.expect(r.auto.?.start(0, @splat(1), &tracker));
    try std.testing.expectEqual(1, tracker.snapshot().active_timers);
    r.choose(.direct, .direct_validated);
    try std.testing.expect(r.receiveRelay());
    r.choose(.direct, .manual);
    try std.testing.expect(!r.receiveRelay());
    try std.testing.expect(!r.status().automatic);
    try std.testing.expectEqual(1, r.status().switches);
    try std.testing.expectEqual(0, tracker.snapshot().active_timers);
}

test "flushCaptureCid skips non-Initial Long Headers and already-owned SCIDs" {
    const io = std.testing.io;
    var pair = try openssl.DgramPair.init(64 * 1024);
    defer pair.deinit();

    const sock = try (Address{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    var tracker = Tracker.init(.{ .max_queued_bytes = 64 * 1024 }, io);
    defer tracker.deinit(std.testing.allocator);
    const dst = Address{ .ip4 = .loopback(4242) };
    var route = Route{
        .logical = dst,
        .peer = .{ .bytes = @splat(9) },
        .tracker = &tracker,
        .active = .relay,
        .opening = false,
    };
    var routes = [_]*Route{&route};
    var port = Port{ .socket = sock, .routes = &routes };
    defer {
        route.clear();
        port.close(io);
    }

    // 1. Handshake Long Header (pkt_type = 2, byte0 = 0xE0) must be ignored.
    const hs_pkt = [_]u8{
        0xE0, 0x00, 0x00, 0x00, 0x01,
        0x04, 0x10, 0x11, 0x12, 0x13,
        0x08, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA,
    };
    // 2. Initial Long Header (pkt_type = 0, byte0 = 0xC0) carrying an already-owned SCID must be skipped.
    const owned_init = [_]u8{
        0xC0, 0x00, 0x00, 0x00, 0x01,
        0x04, 0x10, 0x11, 0x12, 0x13,
        0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
    };
    // 3. Initial Long Header carrying the new dial's fresh SCID must be captured.
    const fresh_init = [_]u8{
        0xC0, 0x00, 0x00, 0x00, 0x01,
        0x04, 0x10, 0x11, 0x12, 0x13,
        0x08, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
    };

    // Write the 3 datagrams from the SSL side (`.peer = dst`) so `port.flushCaptureCid` drains them.
    const c = @import("c_openssl");
    const dst_bio = try openssl.ipAddressToBioAddr(dst);
    defer c.BIO_ADDR_free(dst_bio);
    for ([_][]const u8{ &hs_pkt, &owned_init, &fresh_init }) |pkt| {
        var msg = c.BIO_MSG{
            .data = @constCast(pkt.ptr),
            .data_len = pkt.len,
            .peer = dst_bio,
            .local = null,
            .flags = 0,
        };
        var processed: usize = 0;
        try std.testing.expectEqual(@as(c_int, 1), c.BIO_sendmmsg(pair.ssl_bio.?, &msg, @sizeOf(c.BIO_MSG), 1, 0, &processed));
        try std.testing.expectEqual(@as(usize, 1), processed);
    }

    const OwnedCheck = struct {
        owned: Cid,
        fn check(ctx: ?*const anyopaque, cid: *const Cid) bool {
            const self: *const @This() = @ptrCast(@alignCast(ctx.?));
            return self.owned.eqlSlice(cid.slice());
        }
    };
    const checker = OwnedCheck{ .owned = .{
        .len = 8,
        .bytes = .{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    } };

    var captured = Cid{};
    _ = port.flushCaptureCid(io, &pair, dst, &captured, OwnedCheck.check, &checker);
    try std.testing.expectEqualSlices(u8, &.{ 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22 }, captured.slice());
    // All three packets must still be forwarded to the relay queue in order.
    try std.testing.expectEqual(@as(usize, 3), route.count);
}

test "Route pre-reserved control slot stays available under 100% data budget saturation and refunds cleanly" {
    const io = std.testing.io;
    var tracker = Tracker.init(.{ .max_queued_bytes = 2048, .max_queued_bytes_per_stream = 2048 }, io);
    defer tracker.deinit(std.testing.allocator);

    var r = Route{
        .logical = .{ .ip4 = .loopback(4242) },
        .peer = .{ .bytes = @splat(3) },
        .tracker = &tracker,
        .active = .relay,
        .opening = false,
    };

    // Pre-reserve 1200 bytes for control slot; accounted immediately in BudgetTracker.
    try std.testing.expect(r.reserveControlBudget(1200));
    try std.testing.expectEqual(@as(usize, 1200), tracker.snapshot().queued_bytes);

    // Saturate 100% of remaining budget (848 bytes) with normal data packets.
    const rem = 2048 - tracker.snapshot().queued_bytes;
    try std.testing.expectEqual(@as(usize, 848), rem);
    try std.testing.expect(tracker.tryReservePacket(rem));
    try std.testing.expectEqual(@as(usize, 2048), tracker.snapshot().queued_bytes);

    // Normal data enqueue fails while saturated, but control slot STILL succeeds twice in a row!
    r.enqueue(io, "blocked-data");
    try std.testing.expectEqual(@as(usize, 0), r.count);

    var ctrl_msg: [1200]u8 = @splat(0x5A);
    try std.testing.expect(r.enqueueControl(io, &ctrl_msg));
    const popped1 = r.popControl().?;
    try std.testing.expectEqual(@as(usize, 1200), popped1.len);
    // Reservation stays pinned until releaseControlBudget().
    try std.testing.expectEqual(@as(usize, 2048), tracker.snapshot().queued_bytes);

    ctrl_msg[0] = 0xA5;
    try std.testing.expect(r.enqueueControl(io, &ctrl_msg));
    const popped2 = r.popControl().?;
    try std.testing.expectEqual(@as(u8, 0xA5), popped2.bytes[0]);

    // Release saturated data and control budget -> exact 0 residual.
    tracker.releasePacket(rem);
    r.releaseControlBudget();
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().queued_bytes);

    // Truly insufficient budget (< 1200) fails closed cleanly.
    var tiny_tracker = Tracker.init(.{ .max_queued_bytes = 512, .max_queued_bytes_per_stream = 512 }, io);
    defer tiny_tracker.deinit(std.testing.allocator);
    var tiny_r = Route{
        .logical = .{ .ip4 = .loopback(4243) },
        .peer = .{ .bytes = @splat(4) },
        .tracker = &tiny_tracker,
        .active = .relay,
        .opening = false,
    };
    try std.testing.expect(!tiny_r.reserveControlBudget(1200));
    try std.testing.expectEqual(@as(usize, 0), tiny_tracker.snapshot().queued_bytes);
}
