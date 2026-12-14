// Stage 4C controlled user-space UDP network impairment experiment.
//
// Transport path exercised:
//   local SDK ClientEngine UDP socket <-> user-space loopback UDP impairment proxy
//   <-> local SDK ListenerEngine UDP socket (direct UDP QUIC on 127.0.0.1).
//
// This does NOT modify OS network settings, does NOT access external services,
// and does NOT exercise real WAN, real NAT/STUN, mobile handovers, or libjuice ICE.
const std = @import("std");
const net = @import("octoii_net");

const IpAddress = std.Io.net.IpAddress;
const ipv4_udp_overhead_bytes: u16 = 28; // 20 B IPv4 header + 8 B UDP header
const default_base_seed: u64 = 0x4c_0c70_11_2026_0001;
const max_datagram_bytes: usize = 2048;
const ring_capacity: usize = 512;

pub const ImpairmentSpec = struct {
    name: []const u8 = "custom",
    seed: u64 = default_base_seed,
    /// Per-direction propagation delay (ms). Base RTT = 2 * one_way_delay_ms.
    one_way_delay_ms: u32 = 0,
    /// Deterministic uniform packet loss in parts-per-million (0..=1_000_000).
    loss_ppm: u32 = 0,
    /// Shared per-direction link serialization rate in bits/sec (0 = unlimited).
    rate_bps: u64 = 0,
    /// Bounded router queue depth in wire bytes when rate_bps > 0 (0 = default 64 KiB).
    max_queue_bytes: usize = 64 * 1024,
    /// Simulated IPv4 link MTU in bytes (0 = unlimited).
    /// Max UDP payload = ip_mtu - 28 (20 B IPv4 + 8 B UDP).
    ip_mtu: u16 = 1500,

    pub fn baseRttMs(self: ImpairmentSpec) u32 {
        return self.one_way_delay_ms * 2;
    }

    pub fn maxUdpPayload(self: ImpairmentSpec) ?usize {
        if (self.ip_mtu == 0) return null;
        std.debug.assert(self.ip_mtu > ipv4_udp_overhead_bytes);
        return @as(usize, self.ip_mtu - ipv4_udp_overhead_bytes);
    }

    pub fn maxQueueDelayNs(self: ImpairmentSpec) i96 {
        if (self.rate_bps == 0) return 0;
        const q_bytes: u128 = if (self.max_queue_bytes > 0) self.max_queue_bytes else 64 * 1024;
        const ns: u128 = (q_bytes * 8 * std.time.ns_per_s) / self.rate_bps;
        return @intCast(ns);
    }
};

pub const ImpairmentCounters = struct {
    rx_packets: u64 = 0,
    tx_packets: u64 = 0,
    c2s_tx_packets: u64 = 0,
    s2c_tx_packets: u64 = 0,
    tx_payload_bytes: u64 = 0,
    tx_wire_bytes: u64 = 0,
    delayed_packets: u64 = 0,
    rate_paced_packets: u64 = 0,
    loss_dropped: u64 = 0,
    mtu_dropped: u64 = 0,
    queue_dropped: u64 = 0,
    blackhole_dropped: u64 = 0,
    max_udp_payload_seen: usize = 0,
};

pub const Direction = enum(u1) {
    c2s = 0,
    s2c = 1,
};

pub const EnqueueOutcome = enum {
    queued,
    dropped_mtu,
    dropped_loss,
    dropped_queue,
    dropped_blackhole,
};

const PacketSlot = struct {
    data: [max_datagram_bytes]u8 = undefined,
    len: usize = 0,
    deliver_at_ns: i96 = 0,
    dest: IpAddress = .{ .ip4 = .loopback(0) },
};

const DirectionQueue = struct {
    slots: [ring_capacity]PacketSlot = undefined,
    head: usize = 0,
    count: usize = 0,
    next_tx_ns: i96 = 0,

    fn isEmpty(self: *const DirectionQueue) bool {
        return self.count == 0;
    }

    fn isFull(self: *const DirectionQueue) bool {
        return self.count == ring_capacity;
    }

    fn peek(self: *const DirectionQueue) ?*const PacketSlot {
        if (self.count == 0) return null;
        return &self.slots[self.head];
    }

    fn push(self: *DirectionQueue, data: []const u8, deliver_at_ns: i96, dest: IpAddress) bool {
        if (self.isFull() or data.len > max_datagram_bytes) return false;
        const tail = (self.head + self.count) % ring_capacity;
        @memcpy(self.slots[tail].data[0..data.len], data);
        self.slots[tail].len = data.len;
        self.slots[tail].deliver_at_ns = deliver_at_ns;
        self.slots[tail].dest = dest;
        self.count += 1;
        return true;
    }

    fn pop(self: *DirectionQueue) ?*const PacketSlot {
        if (self.count == 0) return null;
        const idx = self.head;
        self.head = (self.head + 1) % ring_capacity;
        self.count -= 1;
        return &self.slots[idx];
    }
};

/// Pure, deterministic, bounded user-space packet impairment state machine.
/// Contains no OS sockets or wall-clock calls so both unit tests and the live
/// UDP proxy share the exact same packet decision logic.
pub const ImpairmentCore = struct {
    spec: ImpairmentSpec,
    prng: std.Random.DefaultPrng,
    queues: [2]DirectionQueue = .{ .{}, .{} },
    counters: ImpairmentCounters = .{},
    blackhole: bool = false,

    pub fn init(alloc: std.mem.Allocator, spec: ImpairmentSpec) !*ImpairmentCore {
        const core = try alloc.create(ImpairmentCore);
        core.* = .{
            .spec = spec,
            .prng = std.Random.DefaultPrng.init(spec.seed),
        };
        return core;
    }

    pub fn deinit(self: *ImpairmentCore, alloc: std.mem.Allocator) void {
        alloc.destroy(self);
    }

    pub fn ingest(
        self: *ImpairmentCore,
        dir: Direction,
        now_ns: i96,
        data: []const u8,
        dest: IpAddress,
    ) EnqueueOutcome {
        self.counters.rx_packets += 1;
        if (data.len > self.counters.max_udp_payload_seen) {
            self.counters.max_udp_payload_seen = data.len;
        }

        if (self.blackhole) {
            self.counters.blackhole_dropped += 1;
            return .dropped_blackhole;
        }

        if (self.spec.maxUdpPayload()) |max_payload| {
            if (data.len > max_payload) {
                self.counters.mtu_dropped += 1;
                return .dropped_mtu;
            }
        }

        if (self.spec.loss_ppm > 0) {
            const roll = self.prng.random().intRangeLessThan(u32, 0, 1_000_000);
            if (roll < self.spec.loss_ppm) {
                self.counters.loss_dropped += 1;
                return .dropped_loss;
            }
        }

        var q = &self.queues[@intFromEnum(dir)];
        if (q.isFull()) {
            self.counters.queue_dropped += 1;
            return .dropped_queue;
        }

        const wire_bytes: u64 = @as(u64, data.len) + ipv4_udp_overhead_bytes;
        var depart_ns: i96 = now_ns;
        if (self.spec.rate_bps > 0) {
            const start_tx_ns: i96 = @max(now_ns, q.next_tx_ns);
            const queue_wait_ns: i96 = start_tx_ns - now_ns;
            if (queue_wait_ns > self.spec.maxQueueDelayNs()) {
                self.counters.queue_dropped += 1;
                return .dropped_queue;
            }
            const tx_time_ns: i96 = @intCast((@as(u128, wire_bytes) * 8 * std.time.ns_per_s) / self.spec.rate_bps);
            depart_ns = start_tx_ns + tx_time_ns;
            q.next_tx_ns = depart_ns;
            self.counters.rate_paced_packets += 1;
        }

        const prop_delay_ns: i96 = @as(i96, self.spec.one_way_delay_ms) * std.time.ns_per_ms;
        const deliver_at_ns: i96 = depart_ns + prop_delay_ns;
        if (deliver_at_ns > now_ns) {
            self.counters.delayed_packets += 1;
        }

        if (!q.push(data, deliver_at_ns, dest)) {
            self.counters.queue_dropped += 1;
            return .dropped_queue;
        }
        return .queued;
    }

    pub fn nextDeliverNs(self: *const ImpairmentCore) ?i96 {
        var earliest: ?i96 = null;
        for (&self.queues) |*q| {
            if (q.peek()) |slot| {
                if (earliest == null or slot.deliver_at_ns < earliest.?) {
                    earliest = slot.deliver_at_ns;
                }
            }
        }
        return earliest;
    }

    pub fn popReady(self: *ImpairmentCore, dir: Direction, now_ns: i96) ?*const PacketSlot {
        var q = &self.queues[@intFromEnum(dir)];
        const head = q.peek() orelse return null;
        if (head.deliver_at_ns > now_ns) return null;
        const slot = q.pop().?;
        self.counters.tx_packets += 1;
        switch (dir) {
            .c2s => self.counters.c2s_tx_packets += 1,
            .s2c => self.counters.s2c_tx_packets += 1,
        }
        self.counters.tx_payload_bytes += slot.len;
        self.counters.tx_wire_bytes += slot.len + ipv4_udp_overhead_bytes;
        return slot;
    }
};

/// Real loopback UDP forwarding proxy that sits between ClientEngine and ListenerEngine.
/// All connections from the client endpoint share the same ClientEngine UDP socket and
/// therefore traverse the exact same shared c2s/s2c impairment queues and rate limiter.
pub const UdpImpairmentProxy = struct {
    io: std.Io,
    alloc: std.mem.Allocator,
    sock: std.Io.net.Socket,
    server_addr: IpAddress,
    client_addr: ?IpAddress = null,
    distinct_client_addrs: usize = 0,
    core: *ImpairmentCore,
    stop_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    blackhole_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    worker: ?std.Io.Future(void) = null,
    counters_mu: std.Io.Mutex = .init,
    snapshot: ImpairmentCounters = .{},

    pub fn start(
        io: std.Io,
        alloc: std.mem.Allocator,
        server_addr: IpAddress,
        spec: ImpairmentSpec,
    ) !*UdpImpairmentProxy {
        const proxy = try alloc.create(UdpImpairmentProxy);
        errdefer alloc.destroy(proxy);

        const core = try ImpairmentCore.init(alloc, spec);
        errdefer core.deinit(alloc);

        const sock = try (IpAddress{ .ip4 = .loopback(0) }).bind(io, .{
            .mode = .dgram,
            .protocol = .udp,
        });
        errdefer sock.close(io);

        proxy.* = .{
            .io = io,
            .alloc = alloc,
            .sock = sock,
            .server_addr = server_addr,
            .core = core,
        };
        proxy.worker = try io.concurrent(UdpImpairmentProxy.runLoop, .{proxy});
        return proxy;
    }

    pub fn address(self: *const UdpImpairmentProxy) IpAddress {
        return self.sock.address;
    }

    pub fn setBlackhole(self: *UdpImpairmentProxy, enabled: bool) void {
        self.blackhole_flag.store(enabled, .release);
    }

    pub fn counters(self: *UdpImpairmentProxy) ImpairmentCounters {
        self.counters_mu.lockUncancelable(self.io);
        defer self.counters_mu.unlock(self.io);
        return self.snapshot;
    }

pub const ProxySummary = struct {
    counters: ImpairmentCounters,
    distinct_client_addrs: usize,
};

    pub fn stopAndDeinit(self: *UdpImpairmentProxy) ProxySummary {
        self.stop_flag.store(true, .release);
        if (self.worker) |*fut| {
            fut.await(self.io);
            self.worker = null;
        }
        const summary = ProxySummary{
            .counters = self.core.counters,
            .distinct_client_addrs = self.distinct_client_addrs,
        };
        self.sock.close(self.io);
        self.core.deinit(self.alloc);
        self.alloc.destroy(self);
        return summary;
    }

    fn drainDue(self: *UdpImpairmentProxy, now_ns: i96) void {
        inline for (.{ Direction.c2s, Direction.s2c }) |dir| {
            while (self.core.popReady(dir, now_ns)) |slot| {
                self.sock.send(self.io, &slot.dest, slot.data[0..slot.len]) catch {};
            }
        }
    }

    fn publishCounters(self: *UdpImpairmentProxy) void {
        self.counters_mu.lockUncancelable(self.io);
        self.snapshot = self.core.counters;
        self.counters_mu.unlock(self.io);
    }

    fn runLoop(self: *UdpImpairmentProxy) void {
        var rx_buf: [max_datagram_bytes]u8 = undefined;
        while (!self.stop_flag.load(.acquire)) {
            self.core.blackhole = self.blackhole_flag.load(.acquire);
            const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            self.drainDue(now_ns);

            // Compute a short bounded wait so queued packets leave on schedule
            // without busy-spinning when idle.
            const wait_us: i64 = blk: {
                if (self.core.nextDeliverNs()) |next_ns| {
                    const rem_ns = next_ns - now_ns;
                    if (rem_ns <= 0) break :blk 50;
                    const rem_us: i64 = @intCast(@divTrunc(rem_ns, std.time.ns_per_us));
                    break :blk @max(@as(i64, 50), @min(rem_us, 500));
                }
                break :blk 1_000;
            };

            const msg = self.sock.receiveTimeout(self.io, &rx_buf, .{
                .duration = .{ .clock = .awake, .raw = .fromMicroseconds(wait_us) },
            }) catch |err| switch (err) {
                error.Timeout => {
                    self.publishCounters();
                    continue;
                },
                else => {
                    self.publishCounters();
                    continue;
                },
            };

            const recv_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
            self.core.blackhole = self.blackhole_flag.load(.acquire);

            if (IpAddress.eql(&msg.from, &self.server_addr)) {
                if (self.client_addr) |cli| {
                    _ = self.core.ingest(.s2c, recv_ns, msg.data, cli);
                }
            } else {
                if (self.client_addr == null) {
                    self.client_addr = msg.from;
                    self.distinct_client_addrs = 1;
                } else if (!IpAddress.eql(&self.client_addr.?, &msg.from)) {
                    self.client_addr = msg.from;
                    self.distinct_client_addrs += 1;
                }
                _ = self.core.ingest(.c2s, recv_ns, msg.data, self.server_addr);
            }

            self.drainDue(std.Io.Clock.awake.now(self.io).nanoseconds);
            self.publishCounters();
        }
        self.publishCounters();
    }
};

// ============================================================================
// Workload & Statistics Helpers (aligned with experiments/topology.zig & 4B)
// ============================================================================

const Topology = enum { single, separate };

const LatencyStats = struct {
    samples: usize = 0,
    timeouts: usize = 0,
    p50_us: u64 = 0,
    p95_us: u64 = 0,
    p99_us: u64 = 0,
    max_us: u64 = 0,
};

fn nearestRankIndex(n: usize, pct: usize) usize {
    std.debug.assert(n > 0);
    const rank = (pct * n + 99) / 100;
    return @min(rank - 1, n - 1);
}

fn computeLatencyStats(samples: []u64, timeouts: usize) LatencyStats {
    if (samples.len == 0) return .{ .samples = 0, .timeouts = timeouts };
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    return .{
        .samples = samples.len,
        .timeouts = timeouts,
        .p50_us = samples[nearestRankIndex(samples.len, 50)],
        .p95_us = samples[nearestRankIndex(samples.len, 95)],
        .p99_us = samples[nearestRankIndex(samples.len, 99)],
        .max_us = samples[samples.len - 1],
    };
}

fn admitAll(_: ?*anyopaque, _: net.PeerId, _: []const u8) net.AdmissionDecision {
    return .admit;
}

fn patternByte(pos: usize) u8 {
    return @truncate((pos *% 131) ^ (pos >> 7) ^ 0x5d);
}

fn fillPattern(buf: []u8, start_pos: usize) void {
    for (buf, 0..) |*b, i| b.* = patternByte(start_pos + i);
}

fn remainingTimeoutMs(io: std.Io, deadline_ns: i96) u32 {
    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
    const rem_ns = deadline_ns - now_ns;
    if (rem_ns <= 0) return 0;
    const rem_ms = @divTrunc(rem_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms);
    return @intCast(@min(rem_ms, std.math.maxInt(u32)));
}

fn readExact(stream: *net.Stream, dst: []u8, timeout_ms: u32) !void {
    var got: usize = 0;
    while (got < dst.len) {
        const n = try stream.readWithOptions(dst[got..], .{ .timeout_ms = timeout_ms });
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

fn writeUntilDeadline(io: std.Io, stream: *net.Stream, data: []const u8, total_timeout_ms: u32) !usize {
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, total_timeout_ms) * std.time.ns_per_ms;
    var committed: usize = 0;
    while (committed < data.len) {
        const rem_ms = remainingTimeoutMs(io, deadline_ns);
        if (rem_ms == 0) return committed;
        const n = stream.writeWithOptions(data[committed..], .{ .timeout_ms = rem_ms }) catch |err| switch (err) {
            error.DeadlineExceeded => return committed,
            else => return err,
        };
        if (n == 0) return committed;
        committed += n;
    }
    return committed;
}

fn readPartialUntilDeadline(io: std.Io, stream: *net.Stream, dst: []u8, total_timeout_ms: u32) !usize {
    const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, total_timeout_ms) * std.time.ns_per_ms;
    var got: usize = 0;
    while (got < dst.len) {
        const rem_ms = remainingTimeoutMs(io, deadline_ns);
        if (rem_ms == 0) return got;
        const n = stream.readWithOptions(dst[got..], .{ .timeout_ms = rem_ms }) catch |err| switch (err) {
            error.DeadlineExceeded => return got,
            else => return err,
        };
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
    return got;
}

fn drainAndVerify(stream: *net.Stream, total_len: usize, start_pos: usize, timeout_ms: u32) !void {
    var buf: [8192]u8 = undefined;
    var offset: usize = 0;
    while (offset < total_len) {
        const want = @min(buf.len, total_len - offset);
        const n = try stream.readWithOptions(buf[0..want], .{ .timeout_ms = timeout_ms });
        if (n == 0) return error.UnexpectedEof;
        for (buf[0..n], 0..) |b, i| {
            if (b != patternByte(start_pos + offset + i)) return error.DataMismatch;
        }
        offset += n;
    }
}

fn expectEof(stream: *net.Stream, timeout_ms: u32) !void {
    var b: [1]u8 = undefined;
    const n = try stream.readWithOptions(&b, .{ .timeout_ms = timeout_ms });
    if (n != 0) return error.ExpectedEof;
}

fn assertDirectPath(conn: *const net.Connection) !void {
    const st = conn.pathStatus() orelse return error.UnexpectedClosedPath;
    if (st.active != .direct or st.automatic or st.switches != 0) {
        return error.UnexpectedPathStatus;
    }
}

fn assertZeroLeaks(ep: *net.Endpoint) !void {
    const snap = ep.budgetSnapshot();
    if (snap.active_connections != 0 or
        snap.active_streams != 0 or
        snap.queued_bytes != 0 or
        snap.active_handshakes != 0)
    {
        std.debug.print(
            "LEAK_DETECTED conn={d} strm={d} queued={d} hs={d}\n",
            .{ snap.active_connections, snap.active_streams, snap.queued_bytes, snap.active_handshakes },
        );
        return error.BudgetLeak;
    }
}

fn fillTaggedEcho(buf: []u8, tag: u8, seq: u32) void {
    buf[0] = tag;
    std.mem.writeInt(u32, buf[1..5], seq, .big);
    for (buf[5..], 0..) |*b, i| {
        b.* = @truncate((seq *% 37) ^ @as(u32, @intCast(i * 13)) ^ tag);
    }
}

const EchoPendingRound = struct {
    req_committed: usize,
    rep_received: usize,
};

const EchoProbeOutcome = union(enum) {
    ok: u64,
    timed_out: EchoPendingRound,
};

/// Execute one tagged peer-echo round under ONE total round deadline across both
/// request write and reply read. On timeout, reports exact committed request bytes
/// and already-read reply bytes so callers can drain/complete the round without
/// frame misalignment on subsequent probes.
fn echoProbeOnce(
    io: std.Io,
    stream: *net.Stream,
    req: []u8,
    rep: []u8,
    tag: u8,
    seq: u32,
    total_timeout_ms: u32,
) !EchoProbeOutcome {
    std.debug.assert(req.len == rep.len);
    fillTaggedEcho(req, tag, seq);
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    const deadline_ns = t0 + @as(i96, total_timeout_ms) * std.time.ns_per_ms;

    var req_committed: usize = 0;
    while (req_committed < req.len) {
        const rem_ms = remainingTimeoutMs(io, deadline_ns);
        if (rem_ms == 0) {
            return .{ .timed_out = .{ .req_committed = req_committed, .rep_received = 0 } };
        }
        const n = stream.writeWithOptions(req[req_committed..], .{ .timeout_ms = rem_ms }) catch |err| switch (err) {
            error.DeadlineExceeded => return .{ .timed_out = .{ .req_committed = req_committed, .rep_received = 0 } },
            else => return err,
        };
        if (n == 0) return .{ .timed_out = .{ .req_committed = req_committed, .rep_received = 0 } };
        req_committed += n;
    }

    var rep_received: usize = 0;
    while (rep_received < rep.len) {
        const rem_ms = remainingTimeoutMs(io, deadline_ns);
        if (rem_ms == 0) {
            return .{ .timed_out = .{ .req_committed = req_committed, .rep_received = rep_received } };
        }
        const n = stream.readWithOptions(rep[rep_received..], .{ .timeout_ms = rem_ms }) catch |err| switch (err) {
            error.DeadlineExceeded => return .{ .timed_out = .{ .req_committed = req_committed, .rep_received = rep_received } },
            else => return err,
        };
        if (n == 0) return error.UnexpectedEof;
        rep_received += n;
    }

    if (!std.mem.eql(u8, req, rep)) return error.EchoMismatch;
    return .{ .ok = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us)) };
}

/// Finish any partially committed or late-replied echo round so the byte stream stays
/// frame-aligned before issuing a subsequent echo request.
fn finishPendingEchoRound(
    stream: *net.Stream,
    req: []const u8,
    rep: []u8,
    pending: EchoPendingRound,
    timeout_ms: u32,
) !void {
    std.debug.assert(req.len == rep.len);
    if (pending.req_committed == 0 and pending.rep_received == 0) return;
    if (pending.req_committed < req.len) {
        try stream.writeAllWithOptions(req[pending.req_committed..], .{ .timeout_ms = timeout_ms });
    }
    if (pending.rep_received < rep.len) {
        try readExact(stream, rep[pending.rep_received..], timeout_ms);
    }
    if (!std.mem.eql(u8, req, rep)) return error.EchoMismatch;
}

fn isSampleOverlappingBulk(active_before: bool, active_after: bool) bool {
    return active_before and active_after;
}

const EchoServerTask = struct {
    fn run(stream: *net.Stream, msg_len: usize, stop_flag: *std.atomic.Value(bool), out_err: *?anyerror) void {
        var buf: [512]u8 = undefined;
        std.debug.assert(msg_len <= buf.len);
        while (!stop_flag.load(.acquire)) {
            var got: usize = 0;
            while (got < msg_len) {
                const n = stream.readWithOptions(buf[got..msg_len], .{ .timeout_ms = 200 }) catch |err| switch (err) {
                    error.DeadlineExceeded => {
                        if (stop_flag.load(.acquire) and got == 0) return;
                        continue;
                    },
                    error.StreamReset, error.ConnectionLost => return,
                    error.Canceled => {
                        if (!stop_flag.load(.acquire)) out_err.* = err;
                        return;
                    },
                    else => {
                        out_err.* = err;
                        return;
                    },
                };
                if (n == 0) return;
                got += n;
            }
            stream.writeAllWithOptions(buf[0..msg_len], .{ .timeout_ms = 10_000 }) catch |err| {
                if (!stop_flag.load(.acquire)) out_err.* = err;
                return;
            };
        }
    }
};

// ============================================================================
// Part 1: Active Drained Bulk + True Peer-Echo RTT under Shared Impairment
// ============================================================================

const ActiveCase = struct {
    spec: ImpairmentSpec,
    /// Minimum bytes sent per bulk stream before finishing after echo sampling ends.
    min_per_bulk_bytes: usize,
    /// Hard upper bound per bulk stream so active supply stays strictly bounded.
    max_per_bulk_bytes: usize,
    /// Hard wall-clock upper bound (ms) for bulk supply.
    max_bulk_ms: u64 = 20_000,
    rpc_count: usize,
    rpc_timeout_ms: u32,
    io_timeout_ms: u32,
    expect_min_rtt_us: u64 = 0,
    expect_delayed: bool = false,
    expect_loss: bool = false,
    expect_rate_paced: bool = false,
    max_bulk_mbps: ?f64 = null,
};

fn runActiveCase(
    io: std.Io,
    alloc: std.mem.Allocator,
    ac: ActiveCase,
    topology: Topology,
    id_seed: u8,
) !void {
    const rt: net.Runtime = .{ .allocator = alloc, .io = io };
    const sid = try net.Identity.fromSeed(@splat(id_seed));
    const cid = try net.Identity.fromSeed(@splat(id_seed +% 1));
    const alpn = "impair-active/v1";

    var server = try net.Endpoint.initWithRuntime(rt, .{
        .identity = sid,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var client = try net.Endpoint.initWithRuntime(rt, .{
        .identity = cid,
    });
    defer client.deinit();

    const proxy = try UdpImpairmentProxy.start(io, alloc, server.listenAddress().?, ac.spec);
    var proxy_stopped = false;
    defer if (!proxy_stopped) {
        _ = proxy.stopAndDeinit();
    };

    try client.enrollPeer(sid.peerId(), &.{.{ .address = proxy.address() }});

    var c1_us: u64 = 0;
    var c2_us: u64 = 0;
    var ctrl_stats: LatencyStats = .{};
    var int_stats: LatencyStats = .{};
    var ctrl_idle_excluded: usize = 0;
    var int_idle_excluded: usize = 0;
    var echo_bulk_rx_bytes: usize = 0;
    var total_bulk_sent_0: usize = 0;
    var total_bulk_sent_1: usize = 0;
    var throughput_mibs: f64 = 0;
    var throughput_mbps: f64 = 0;
    var bulk_elapsed_ms: u64 = 0;
    var echo_elapsed_ms: u64 = 0;
    var live_client: net.BudgetSnapshot = undefined;

    {
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        var primary = try client.connectWithOptions(sid.peerId(), alpn, .{ .timeout_ms = 10_000 });
        defer primary.close();
        var primary_srv = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 10_000 });
        defer primary_srv.close();
        c1_us = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us));
        try assertDirectPath(&primary);
        try assertDirectPath(&primary_srv);

        var bulk_opt: ?net.Connection = null;
        var bulk_srv_opt: ?net.Connection = null;
        defer if (bulk_opt) |*c| c.close();
        defer if (bulk_srv_opt) |*c| c.close();
        if (topology == .separate) {
            const t1 = std.Io.Clock.awake.now(io).nanoseconds;
            bulk_opt = try client.connectWithOptions(sid.peerId(), alpn, .{ .timeout_ms = 10_000 });
            bulk_srv_opt = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 10_000 });
            c2_us = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t1, std.time.ns_per_us));
            try assertDirectPath(&bulk_opt.?);
            try assertDirectPath(&bulk_srv_opt.?);
        }

        const bulk_client: *net.Connection = if (bulk_opt) |*c| c else &primary;
        const bulk_server: *net.Connection = if (bulk_srv_opt) |*c| c else &primary_srv;

        var one: [1]u8 = undefined;
        var ctrl_c = try primary.openStreamWithOptions(.{ .class = .control });
        defer ctrl_c.close();
        try ctrl_c.writeAllWithOptions("C", .{ .timeout_ms = ac.io_timeout_ms });
        var ctrl_s = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = ac.io_timeout_ms });
        defer ctrl_s.close();
        try readExact(&ctrl_s, &one, ac.io_timeout_ms);

        var int_c = try primary.openStreamWithOptions(.{ .class = .interactive });
        defer int_c.close();
        try int_c.writeAllWithOptions("I", .{ .timeout_ms = ac.io_timeout_ms });
        var int_s = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = ac.io_timeout_ms });
        defer int_s.close();
        try readExact(&int_s, &one, ac.io_timeout_ms);

        var b_tx: [2]net.Stream = undefined;
        var b_rx: [2]net.Stream = undefined;
        var opened: usize = 0;
        defer for (0..opened) |i| {
            b_tx[i].close();
            b_rx[i].close();
        };
        for (0..2) |i| {
            const base = (i + 1) * 10_000_000;
            b_tx[i] = try bulk_client.openStreamWithOptions(.{ .class = .bulk });
            try b_tx[i].writeAllWithOptions(&.{patternByte(base)}, .{ .timeout_ms = ac.io_timeout_ms });
            b_rx[i] = try bulk_server.acceptStreamWithOptions(.{ .timeout_ms = ac.io_timeout_ms });
            try readExact(&b_rx[i], &one, ac.io_timeout_ms);
            if (one[0] != patternByte(base)) return error.DataMismatch;
            opened += 1;
        }

        // Dedicated per-task error slots (zero shared-write data races).
        var ctrl_echo_err: ?anyerror = null;
        var int_echo_err: ?anyerror = null;
        var drain_errs: [2]?anyerror = .{ null, null };
        var tx_errs: [2]?anyerror = .{ null, null };

        var stop_echo = std.atomic.Value(bool).init(false);
        var echo_done = std.atomic.Value(bool).init(false);
        var bulk_tx_active = std.atomic.Value(usize).init(2);
        var bulk_rx_done = std.atomic.Value(bool).init(false);
        var bulk_rx_remaining = std.atomic.Value(usize).init(2);
        var server_rx_bytes = [2]std.atomic.Value(usize){
            std.atomic.Value(usize).init(0),
            std.atomic.Value(usize).init(0),
        };
        var client_tx_bytes = [2]std.atomic.Value(usize){
            std.atomic.Value(usize).init(0),
            std.atomic.Value(usize).init(0),
        };
        var bulk_rx_done_ns: i96 = 0;

        var srv_group: std.Io.Group = .init;
        defer {
            stop_echo.store(true, .release);
            echo_done.store(true, .release);
            srv_group.cancel(io);
        }
        try srv_group.concurrent(io, EchoServerTask.run, .{ &ctrl_s, 64, &stop_echo, &ctrl_echo_err });
        try srv_group.concurrent(io, EchoServerTask.run, .{ &int_s, 256, &stop_echo, &int_echo_err });

        const DrainUntilEofTask = struct {
            fn run(
                c_io: std.Io,
                s: *net.Stream,
                base: usize,
                timeout_ms: u32,
                rx_counter: *std.atomic.Value(usize),
                remaining: *std.atomic.Value(usize),
                done_flag: *std.atomic.Value(bool),
                done_ns: *i96,
                out_err: *?anyerror,
            ) void {
                var buf: [8192]u8 = undefined;
                var offset: usize = 0;
                while (true) {
                    const n = s.readWithOptions(&buf, .{ .timeout_ms = timeout_ms }) catch |err| {
                        out_err.* = err;
                        done_flag.store(true, .release);
                        return;
                    };
                    if (n == 0) break;
                    for (buf[0..n], 0..) |b, i| {
                        if (b != patternByte(base + offset + i)) {
                            out_err.* = error.DataMismatch;
                            done_flag.store(true, .release);
                            return;
                        }
                    }
                    offset += n;
                    rx_counter.store(offset, .release);
                }
                if (remaining.fetchSub(1, .acq_rel) == 1) {
                    done_ns.* = std.Io.Clock.awake.now(c_io).nanoseconds;
                    done_flag.store(true, .release);
                }
            }
        };

        const t_bulk_start = std.Io.Clock.awake.now(io).nanoseconds;
        try srv_group.concurrent(io, DrainUntilEofTask.run, .{
            io,
            &b_rx[0],
            10_000_001,
            ac.io_timeout_ms,
            &server_rx_bytes[0],
            &bulk_rx_remaining,
            &bulk_rx_done,
            &bulk_rx_done_ns,
            &drain_errs[0],
        });
        try srv_group.concurrent(io, DrainUntilEofTask.run, .{
            io,
            &b_rx[1],
            20_000_001,
            ac.io_timeout_ms,
            &server_rx_bytes[1],
            &bulk_rx_remaining,
            &bulk_rx_done,
            &bulk_rx_done_ns,
            &drain_errs[1],
        });

        const ContinuousBulkWriteTask = struct {
            fn run(
                c_io: std.Io,
                s: *net.Stream,
                base: usize,
                min_bytes: usize,
                max_bytes: usize,
                max_ms: u64,
                timeout_ms: u32,
                echo_done_flag: *std.atomic.Value(bool),
                tx_active_count: *std.atomic.Value(usize),
                tx_counter: *std.atomic.Value(usize),
                out_err: *?anyerror,
            ) void {
                defer _ = tx_active_count.fetchSub(1, .acq_rel);
                const start_ns = std.Io.Clock.awake.now(c_io).nanoseconds;
                const hard_deadline_ns = start_ns + @as(i96, @intCast(max_ms)) * std.time.ns_per_ms;
                var buf: [16384]u8 = undefined;
                var sent: usize = 0;
                while (sent < max_bytes) {
                    const done_sampling = echo_done_flag.load(.acquire);
                    if (done_sampling and sent >= min_bytes) break;
                    if (std.Io.Clock.awake.now(c_io).nanoseconds >= hard_deadline_ns) break;
                    const want = @min(buf.len, max_bytes - sent);
                    fillPattern(buf[0..want], base + sent);
                    const n = s.writeWithOptions(buf[0..want], .{ .timeout_ms = timeout_ms }) catch |err| {
                        out_err.* = err;
                        return;
                    };
                    sent += n;
                    tx_counter.store(sent, .release);
                }
                s.finishWrite() catch |err| {
                    out_err.* = err;
                };
            }
        };

        var bulk_tx_group: std.Io.Group = .init;
        defer {
            echo_done.store(true, .release);
            bulk_tx_group.cancel(io);
        }
        try bulk_tx_group.concurrent(io, ContinuousBulkWriteTask.run, .{
            io,
            &b_tx[0],
            10_000_001,
            ac.min_per_bulk_bytes,
            ac.max_per_bulk_bytes,
            ac.max_bulk_ms,
            ac.io_timeout_ms,
            &echo_done,
            &bulk_tx_active,
            &client_tx_bytes[0],
            &tx_errs[0],
        });
        try bulk_tx_group.concurrent(io, ContinuousBulkWriteTask.run, .{
            io,
            &b_tx[1],
            20_000_001,
            ac.min_per_bulk_bytes,
            ac.max_per_bulk_bytes,
            ac.max_bulk_ms,
            ac.io_timeout_ms,
            &echo_done,
            &bulk_tx_active,
            &client_tx_bytes[1],
            &tx_errs[1],
        });

        // Wait until BOTH bulk streams are actively delivering bytes to the server before
        // starting echo contention measurements.
        const wait_start_deadline = std.Io.Clock.awake.now(io).nanoseconds + 3_000 * std.time.ns_per_ms;
        while (server_rx_bytes[0].load(.acquire) == 0 or server_rx_bytes[1].load(.acquire) == 0) {
            if (std.Io.Clock.awake.now(io).nanoseconds >= wait_start_deadline) return error.BulkDidNotStart;
            try io.sleep(.fromMilliseconds(2), .awake);
        }

        var ctrl_samples: [32]u64 = undefined;
        var int_samples: [32]u64 = undefined;
        var ctrl_n: usize = 0;
        var int_n: usize = 0;
        var ctrl_to: usize = 0;
        var int_to: usize = 0;

        var c_req: [64]u8 = undefined;
        var c_rep: [64]u8 = undefined;
        var i_req: [256]u8 = undefined;
        var i_rep: [256]u8 = undefined;

        const rx_before_echo = server_rx_bytes[0].load(.acquire) + server_rx_bytes[1].load(.acquire);
        const t_echo_start = std.Io.Clock.awake.now(io).nanoseconds;
        for (0..ac.rpc_count) |idx| {
            const seq: u32 = @intCast(idx + 1);

            const c_active_before = (bulk_tx_active.load(.acquire) == 2) and !bulk_rx_done.load(.acquire);
            switch (try echoProbeOnce(io, &ctrl_c, &c_req, &c_rep, 0xC1, seq, ac.rpc_timeout_ms)) {
                .ok => |us| {
                    const c_active_after = (bulk_tx_active.load(.acquire) == 2) and !bulk_rx_done.load(.acquire);
                    if (isSampleOverlappingBulk(c_active_before, c_active_after)) {
                        ctrl_samples[ctrl_n] = us;
                        ctrl_n += 1;
                    } else {
                        ctrl_idle_excluded += 1;
                    }
                },
                .timed_out => |pending| {
                    ctrl_to += 1;
                    try finishPendingEchoRound(&ctrl_c, &c_req, &c_rep, pending, ac.io_timeout_ms);
                },
            }

            const i_active_before = (bulk_tx_active.load(.acquire) == 2) and !bulk_rx_done.load(.acquire);
            switch (try echoProbeOnce(io, &int_c, &i_req, &i_rep, 0xA1, seq, ac.rpc_timeout_ms)) {
                .ok => |us| {
                    const i_active_after = (bulk_tx_active.load(.acquire) == 2) and !bulk_rx_done.load(.acquire);
                    if (isSampleOverlappingBulk(i_active_before, i_active_after)) {
                        int_samples[int_n] = us;
                        int_n += 1;
                    } else {
                        int_idle_excluded += 1;
                    }
                },
                .timed_out => |pending| {
                    int_to += 1;
                    try finishPendingEchoRound(&int_c, &i_req, &i_rep, pending, ac.io_timeout_ms);
                },
            }
        }
        echo_elapsed_ms = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t_echo_start, std.time.ns_per_ms));
        const rx_after_echo = server_rx_bytes[0].load(.acquire) + server_rx_bytes[1].load(.acquire);
        echo_bulk_rx_bytes = rx_after_echo - rx_before_echo;

        // Release bulk writers to finish (>= min_per_bulk_bytes) and send FIN.
        echo_done.store(true, .release);
        try bulk_tx_group.await(io);
        try ctrl_c.finishWrite();
        try int_c.finishWrite();
        stop_echo.store(true, .release);
        try srv_group.await(io);

        // Check every task's independent error slot after join.
        if (tx_errs[0]) |err| return err;
        if (tx_errs[1]) |err| return err;
        if (drain_errs[0]) |err| return err;
        if (drain_errs[1]) |err| return err;
        if (ctrl_echo_err) |err| return err;
        if (int_echo_err) |err| return err;

        total_bulk_sent_0 = client_tx_bytes[0].load(.acquire);
        total_bulk_sent_1 = client_tx_bytes[1].load(.acquire);
        if (server_rx_bytes[0].load(.acquire) != total_bulk_sent_0 or
            server_rx_bytes[1].load(.acquire) != total_bulk_sent_1)
        {
            return error.BulkByteCountMismatch;
        }

        // End-to-end bulk delivery time: from bulk start until BOTH server readers verified all bytes + FIN.
        const bulk_elapsed_ns: i96 = bulk_rx_done_ns - t_bulk_start;

        live_client = client.budgetSnapshot();
        ctrl_stats = computeLatencyStats(ctrl_samples[0..ctrl_n], ctrl_to);
        int_stats = computeLatencyStats(int_samples[0..int_n], int_to);

        const total_bytes: f64 = @floatFromInt(total_bulk_sent_0 + total_bulk_sent_1);
        const elapsed_s: f64 = @max(0.0001, @as(f64, @floatFromInt(bulk_elapsed_ns)) / @as(f64, @floatFromInt(std.time.ns_per_s)));
        throughput_mibs = (total_bytes / (1024.0 * 1024.0)) / elapsed_s;
        throughput_mbps = (total_bytes * 8.0 / 1_000_000.0) / elapsed_s;
        bulk_elapsed_ms = @intCast(@divTrunc(bulk_elapsed_ns, std.time.ns_per_ms));
    }

    const summary = proxy.stopAndDeinit();
    const ctrs = summary.counters;
    proxy_stopped = true;

    try assertZeroLeaks(&client);
    try assertZeroLeaks(&server);

    // Verify all connections traversed the single shared bottleneck (1 client UDP socket).
    if (summary.distinct_client_addrs != 1) return error.MultipleClientSockets;

    // Verify 100% of active-contention samples genuinely overlapped ongoing bulk transfer.
    if (ctrl_idle_excluded != 0 or int_idle_excluded != 0) return error.IdleSampleExcluded;
    if (ctrl_stats.samples != ac.rpc_count or int_stats.samples != ac.rpc_count) return error.IncompleteOverlapSamples;
    if (echo_bulk_rx_bytes == 0) return error.NoBulkProgressDuringEcho;

    // Verify injection actually took effect.
    if (ctrl_stats.timeouts != 0 or int_stats.timeouts != 0) return error.UnexpectedEchoTimeout;
    if (ac.expect_delayed and ctrs.delayed_packets == 0) return error.DelayNotInjected;
    if (ac.expect_loss and ctrs.loss_dropped == 0) return error.LossNotInjected;
    if (ac.expect_rate_paced and ctrs.rate_paced_packets == 0) return error.RateLimitNotInjected;
    if (ac.expect_min_rtt_us > 0) {
        if (ctrl_stats.p50_us < ac.expect_min_rtt_us or int_stats.p50_us < ac.expect_min_rtt_us) {
            return error.DelayBelowConfiguredRtt;
        }
    }
    if (ac.max_bulk_mbps) |cap_mbps| {
        if (throughput_mbps > cap_mbps) return error.RateCapExceeded;
    }

    std.debug.print(
        "ACTIVE case={s:<10} topo={s:<8} owd_ms={d} base_rtt_ms={d} loss_ppm={d} rate_mbps={d} ip_mtu={d}(udp={d}) " ++
            "conn_us={d}/{d} ctrl_rtt_us(n={d}/{d},to={d},idle={d},p50/p95/p99/max)={d}/{d}/{d}/{d} ",
        .{
            ac.spec.name,
            @tagName(topology),
            ac.spec.one_way_delay_ms,
            ac.spec.baseRttMs(),
            ac.spec.loss_ppm,
            ac.spec.rate_bps / 1_000_000,
            ac.spec.ip_mtu,
            ac.spec.maxUdpPayload() orelse 0,
            c1_us,
            c2_us,
            ctrl_stats.samples,
            ac.rpc_count,
            ctrl_stats.timeouts,
            ctrl_idle_excluded,
            ctrl_stats.p50_us,
            ctrl_stats.p95_us,
            ctrl_stats.p99_us,
            ctrl_stats.max_us,
        },
    );
    std.debug.print(
        "int_rtt_us(n={d}/{d},to={d},idle={d},p50/p95/p99/max)={d}/{d}/{d}/{d} " ++
            "bulk={d:.2}MiB/s({d:.2}Mbps,{d}ms,bytes={d}+{d},echo_rx={d}B) echo_ms={d} " ++
            "proxy(rx={d},tx={d},del={d},paced={d},loss={d},mtu={d},qdrop={d},max_udp={d}) peakQ={d}\n",
        .{
            int_stats.samples,
            ac.rpc_count,
            int_stats.timeouts,
            int_idle_excluded,
            int_stats.p50_us,
            int_stats.p95_us,
            int_stats.p99_us,
            int_stats.max_us,
            throughput_mibs,
            throughput_mbps,
            bulk_elapsed_ms,
            total_bulk_sent_0,
            total_bulk_sent_1,
            echo_bulk_rx_bytes,
            echo_elapsed_ms,
            ctrs.rx_packets,
            ctrs.tx_packets,
            ctrs.delayed_packets,
            ctrs.rate_paced_packets,
            ctrs.loss_dropped,
            ctrs.mtu_dropped,
            ctrs.queue_dropped,
            ctrs.max_udp_payload_seen,
            live_client.peak_queued_bytes,
        },
    );
}

// ============================================================================
// Part 2: Stalled Multi-Stream Bulk Readers under Shared Impairment
// ============================================================================

fn runStalledCase(
    io: std.Io,
    alloc: std.mem.Allocator,
    spec: ImpairmentSpec,
    topology: Topology,
    id_seed: u8,
) !void {
    const rt: net.Runtime = .{ .allocator = alloc, .io = io };
    const sid = try net.Identity.fromSeed(@splat(id_seed));
    const cid = try net.Identity.fromSeed(@splat(id_seed +% 1));
    const alpn = "impair-stalled/v1";
    const limits = net.Limits{};

    var server = try net.Endpoint.initWithRuntime(rt, .{
        .identity = sid,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = limits,
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var client = try net.Endpoint.initWithRuntime(rt, .{
        .identity = cid,
        .limits = limits,
    });
    defer client.deinit();

    const proxy = try UdpImpairmentProxy.start(io, alloc, server.listenAddress().?, spec);
    var proxy_stopped = false;
    defer if (!proxy_stopped) {
        _ = proxy.stopAndDeinit();
    };

    try client.enrollPeer(sid.peerId(), &.{.{ .address = proxy.address() }});

    var committed: [2]usize = .{ 0, 0 };
    var bulk_probe_pre_tx: usize = 0;
    var bulk_probe_pre_rx: usize = 0;
    var bulk_probe_orig_ok = false;
    var bulk_probe_post_ok = false;
    var pre_ctrl_stats: LatencyStats = .{};
    var pre_int_stats: LatencyStats = .{};
    var post_ctrl_ok = false;
    var post_int_ok = false;
    var stalled_snap: net.BudgetSnapshot = undefined;

    {
        var primary = try client.connectWithOptions(sid.peerId(), alpn, .{ .timeout_ms = 10_000 });
        defer primary.close();
        var primary_srv = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 10_000 });
        defer primary_srv.close();
        try assertDirectPath(&primary);

        var bulk_opt: ?net.Connection = null;
        var bulk_srv_opt: ?net.Connection = null;
        defer if (bulk_opt) |*c| c.close();
        defer if (bulk_srv_opt) |*c| c.close();
        if (topology == .separate) {
            bulk_opt = try client.connectWithOptions(sid.peerId(), alpn, .{ .timeout_ms = 10_000 });
            bulk_srv_opt = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 10_000 });
            try assertDirectPath(&bulk_opt.?);
        }

        const bulk_client: *net.Connection = if (bulk_opt) |*c| c else &primary;
        const bulk_server: *net.Connection = if (bulk_srv_opt) |*c| c else &primary_srv;

        var one: [1]u8 = undefined;
        var ctrl_c = try primary.openStreamWithOptions(.{ .class = .control });
        defer ctrl_c.close();
        try ctrl_c.writeAllWithOptions("C", .{ .timeout_ms = 5_000 });
        var ctrl_s = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = 5_000 });
        defer ctrl_s.close();
        try readExact(&ctrl_s, &one, 5_000);

        var int_c = try primary.openStreamWithOptions(.{ .class = .interactive });
        defer int_c.close();
        try int_c.writeAllWithOptions("I", .{ .timeout_ms = 5_000 });
        var int_s = try primary_srv.acceptStreamWithOptions(.{ .timeout_ms = 5_000 });
        defer int_s.close();
        try readExact(&int_s, &one, 5_000);

        // Independent small probe stream on the bulk connection to observe pre-drain stall vs post-drain recovery.
        var bp_tx = try bulk_client.openStreamWithOptions(.{ .class = .interactive });
        defer bp_tx.close();
        try bp_tx.writeAllWithOptions("P", .{ .timeout_ms = 5_000 });
        var bp_rx = try bulk_server.acceptStreamWithOptions(.{ .timeout_ms = 5_000 });
        defer bp_rx.close();
        try readExact(&bp_rx, &one, 5_000);

        var writers: [2]net.Stream = undefined;
        var readers: [2]net.Stream = undefined;
        var opened: usize = 0;
        defer for (0..opened) |i| {
            writers[i].close();
            readers[i].close();
        };
        for (0..2) |i| {
            const base = (i + 1) * 5_000_000;
            writers[i] = try bulk_client.openStreamWithOptions(.{ .class = .bulk });
            try writers[i].writeAllWithOptions(&.{patternByte(base)}, .{ .timeout_ms = 5_000 });
            committed[i] = 1;
            readers[i] = try bulk_server.acceptStreamWithOptions(.{ .timeout_ms = 5_000 });
            opened += 1;
        }

        // Write until sustained backpressure (bounded 2 MiB/stream safety cap, no fixed-window assumption).
        const max_per_stream: usize = 2 * 1024 * 1024;
        const step_timeout_ms: u32 = if (spec.one_way_delay_ms > 0) 120 else 30;
        var chunk: [4096]u8 = undefined;
        for (0..2) |i| {
            const base = (i + 1) * 5_000_000;
            var stalled_rounds: usize = 0;
            while (committed[i] < max_per_stream and stalled_rounds < 2) {
                const want = @min(chunk.len, max_per_stream - committed[i]);
                fillPattern(chunk[0..want], base + committed[i]);
                const n = writers[i].writeWithOptions(chunk[0..want], .{ .timeout_ms = step_timeout_ms }) catch |err| switch (err) {
                    error.DeadlineExceeded => {
                        stalled_rounds += 1;
                        continue;
                    },
                    else => return err,
                };
                if (n == 0) {
                    stalled_rounds += 1;
                } else {
                    stalled_rounds = 0;
                    committed[i] += n;
                }
            }
            if (stalled_rounds < 2) return error.DidNotReachBackpressure;
        }
        try io.sleep(.fromMilliseconds(40), .awake);

        stalled_snap = client.budgetSnapshot();
        if (stalled_snap.queued_bytes > limits.queueCeilingForClass(.bulk)) return error.BulkCeilingExceeded;

        // Start real peer echo responders for control and interactive streams on primary
        // with independent per-task error slots (zero data race).
        var ctrl_echo_err: ?anyerror = null;
        var int_echo_err: ?anyerror = null;
        var stop_echo = std.atomic.Value(bool).init(false);
        var echo_group: std.Io.Group = .init;
        defer {
            stop_echo.store(true, .release);
            echo_group.cancel(io);
        }
        try echo_group.concurrent(io, EchoServerTask.run, .{ &ctrl_s, 64, &stop_echo, &ctrl_echo_err });
        try echo_group.concurrent(io, EchoServerTask.run, .{ &int_s, 256, &stop_echo, &int_echo_err });

        // Probe the stalled bulk connection directly before drain, tracking exact
        // committed bytes vs pre-drain received bytes under bounded total deadlines.
        const bp_msg = "bulk-probe-pre!!";
        var bp_buf: [bp_msg.len]u8 = undefined;
        const pre_wait_ms: u32 = if (spec.one_way_delay_ms > 0) 350 else 150;
        bulk_probe_pre_tx = try writeUntilDeadline(io, &bp_tx, bp_msg, 500);
        bulk_probe_pre_rx = try readPartialUntilDeadline(io, &bp_rx, &bp_buf, pre_wait_ms);
        if (bulk_probe_pre_rx > bulk_probe_pre_tx) return error.UnexpectedProbeBytes;
        if (bulk_probe_pre_rx > 0 and !std.mem.eql(u8, bp_buf[0..bulk_probe_pre_rx], bp_msg[0..bulk_probe_pre_rx])) {
            return error.BulkProbePrefixMismatch;
        }

        // Run n=8 true peer-echo probes on primary control & interactive while bulk readers remain stalled.
        const probe_n: usize = 8;
        const probe_timeout_ms: u32 = if (spec.one_way_delay_ms > 0) 500 else 200;
        var ctrl_samples: [probe_n]u64 = undefined;
        var int_samples: [probe_n]u64 = undefined;
        var ctrl_ok: usize = 0;
        var int_ok: usize = 0;
        var ctrl_to: usize = 0;
        var int_to: usize = 0;
        var c_req: [64]u8 = undefined;
        var c_rep: [64]u8 = undefined;
        var i_req: [256]u8 = undefined;
        var i_rep: [256]u8 = undefined;

        var ctrl_pending: ?EchoPendingRound = null;
        var int_pending: ?EchoPendingRound = null;
        for (0..probe_n) |idx| {
            const seq: u32 = @intCast(idx + 1);
            if (ctrl_pending == null) {
                switch (try echoProbeOnce(io, &ctrl_c, &c_req, &c_rep, 0xC2, seq, probe_timeout_ms)) {
                    .ok => |us| {
                        ctrl_samples[ctrl_ok] = us;
                        ctrl_ok += 1;
                    },
                    .timed_out => |pending| {
                        ctrl_to += 1;
                        // Record exact pending round bytes so we never misalign framing.
                        ctrl_pending = pending;
                    },
                }
            }
            if (int_pending == null) {
                switch (try echoProbeOnce(io, &int_c, &i_req, &i_rep, 0xA2, seq, probe_timeout_ms)) {
                    .ok => |us| {
                        int_samples[int_ok] = us;
                        int_ok += 1;
                    },
                    .timed_out => |pending| {
                        int_to += 1;
                        int_pending = pending;
                    },
                }
            }
            if (ctrl_pending != null and int_pending != null) break;
        }
        pre_ctrl_stats = computeLatencyStats(ctrl_samples[0..ctrl_ok], ctrl_to);
        pre_int_stats = computeLatencyStats(int_samples[0..int_ok], int_to);

        // Under separate bulk connection, primary control & interactive MUST succeed pre-drain with zero timeouts!
        if (topology == .separate) {
            if (pre_ctrl_stats.samples != probe_n or pre_ctrl_stats.timeouts != 0) return error.SeparatePrimaryControlStalled;
            if (pre_int_stats.samples != probe_n or pre_int_stats.timeouts != 0) return error.SeparatePrimaryInteractiveStalled;
        }

        // Now drain all stalled bulk streams byte-exact.
        for (0..2) |i| {
            const base = (i + 1) * 5_000_000;
            try drainAndVerify(&readers[i], committed[i], base, 15_000);
        }

        // Complete any uncommitted suffix of the original bulk_probe and read the exact
        // remaining bytes into bp_buf[bulk_probe_pre_rx..], verifying spliced byte-exact equality.
        if (bulk_probe_pre_tx < bp_msg.len) {
            try bp_tx.writeAllWithOptions(bp_msg[bulk_probe_pre_tx..], .{ .timeout_ms = 5_000 });
        }
        if (bulk_probe_pre_rx < bp_msg.len) {
            try readExact(&bp_rx, bp_buf[bulk_probe_pre_rx..], 5_000);
        }
        bulk_probe_orig_ok = std.mem.eql(u8, &bp_buf, bp_msg);
        if (!bulk_probe_orig_ok) return error.BulkProbeOriginalMismatch;

        // Also verify a fresh post-drain probe on the same stream.
        const bp_post_msg = "bulk-probe-post!";
        var bp_post_buf: [bp_post_msg.len]u8 = undefined;
        try bp_tx.writeAllWithOptions(bp_post_msg, .{ .timeout_ms = 5_000 });
        try readExact(&bp_rx, &bp_post_buf, 5_000);
        bulk_probe_post_ok = std.mem.eql(u8, &bp_post_buf, bp_post_msg);
        if (!bulk_probe_post_ok) return error.BulkProbePostDrainFailed;

        // Complete any timed-out pre-drain echo rounds with exact byte-level frame synchronization
        // before verifying fresh post-drain control & interactive echoes.
        if (ctrl_pending) |pending| {
            try finishPendingEchoRound(&ctrl_c, &c_req, &c_rep, pending, 5_000);
        }
        if (int_pending) |pending| {
            try finishPendingEchoRound(&int_c, &i_req, &i_rep, pending, 5_000);
        }
        post_ctrl_ok = switch (try echoProbeOnce(io, &ctrl_c, &c_req, &c_rep, 0xC3, 999, 5_000)) {
            .ok => true,
            .timed_out => false,
        };
        post_int_ok = switch (try echoProbeOnce(io, &int_c, &i_req, &i_rep, 0xA3, 999, 5_000)) {
            .ok => true,
            .timed_out => false,
        };
        if (!post_ctrl_ok or !post_int_ok) return error.PostDrainEchoFailed;

        // Bulk tail + FIN EOF byte-exact verification.
        var tail: [4096]u8 = undefined;
        for (0..2) |i| {
            const next_pos = (i + 1) * 5_000_000 + committed[i];
            fillPattern(&tail, next_pos);
            try writers[i].writeAllWithOptions(&tail, .{ .timeout_ms = 10_000 });
            try writers[i].finishWrite();
            try drainAndVerify(&readers[i], tail.len, next_pos, 10_000);
            try expectEof(&readers[i], 5_000);
        }

        try ctrl_c.finishWrite();
        try int_c.finishWrite();
        stop_echo.store(true, .release);
        try echo_group.await(io);
        if (ctrl_echo_err) |err| return err;
        if (int_echo_err) |err| return err;
    }

    const summary = proxy.stopAndDeinit();
    const ctrs = summary.counters;
    proxy_stopped = true;

    try assertZeroLeaks(&client);
    try assertZeroLeaks(&server);
    if (summary.distinct_client_addrs != 1) return error.MultipleClientSockets;

    const bp_uncommitted: usize = 16 - bulk_probe_pre_tx;
    const bp_undelivered: usize = bulk_probe_pre_tx - bulk_probe_pre_rx;
    std.debug.print(
        "STALLED case={s:<10} topo={s:<8} committed={d}+{d}B stalledQ={d}B " ++
            "bulk_probe(pre_tx={d}/16,pre_rx={d}/16,uncommit={d},undeliv={d},orig_ok={},post_ok={}) " ++
            "pre_ctrl_rtt_us(n={d},to={d},p50/p95/p99/max)={d}/{d}/{d}/{d} ",
        .{
            spec.name,
            @tagName(topology),
            committed[0],
            committed[1],
            stalled_snap.queued_bytes,
            bulk_probe_pre_tx,
            bulk_probe_pre_rx,
            bp_uncommitted,
            bp_undelivered,
            bulk_probe_orig_ok,
            bulk_probe_post_ok,
            pre_ctrl_stats.samples,
            pre_ctrl_stats.timeouts,
            pre_ctrl_stats.p50_us,
            pre_ctrl_stats.p95_us,
            pre_ctrl_stats.p99_us,
            pre_ctrl_stats.max_us,
        },
    );
    std.debug.print(
        "pre_int_rtt_us(n={d},to={d},p50/p95/p99/max)={d}/{d}/{d}/{d} " ++
            "post_ok={}/{} proxy(rx={d},tx={d},del={d},paced={d},loss={d},mtu={d},qdrop={d})\n",
        .{
            pre_int_stats.samples,
            pre_int_stats.timeouts,
            pre_int_stats.p50_us,
            pre_int_stats.p95_us,
            pre_int_stats.p99_us,
            pre_int_stats.max_us,
            post_ctrl_ok,
            post_int_ok,
            ctrs.rx_packets,
            ctrs.tx_packets,
            ctrs.delayed_packets,
            ctrs.rate_paced_packets,
            ctrs.loss_dropped,
            ctrs.mtu_dropped,
            ctrs.queue_dropped,
        },
    );
}

// ============================================================================
// Part 3: Explicit Boundary Cases (Unusable MTU 1200 & Mid-Transfer Blackhole)
// ============================================================================

fn runMtuUnusableBoundary(io: std.Io, alloc: std.mem.Allocator, base_seed: u64) !void {
    const spec = ImpairmentSpec{
        .name = "mtu_1200_unusable",
        .seed = base_seed ^ 0xB1,
        .one_way_delay_ms = 5,
        .loss_ppm = 0,
        .rate_bps = 0,
        .ip_mtu = 1200, // max_udp_payload = 1172 B < RFC 9000 1200 B QUIC Initial floor
    };
    const rt: net.Runtime = .{ .allocator = alloc, .io = io };
    const sid = try net.Identity.fromSeed(@splat(0x91));
    const cid = try net.Identity.fromSeed(@splat(0x92));
    const alpn = "impair-mtu-fail/v1";

    var server = try net.Endpoint.initWithRuntime(rt, .{
        .identity = sid,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var client = try net.Endpoint.initWithRuntime(rt, .{ .identity = cid });
    defer client.deinit();

    const proxy = try UdpImpairmentProxy.start(io, alloc, server.listenAddress().?, spec);
    var proxy_stopped = false;
    defer if (!proxy_stopped) {
        _ = proxy.stopAndDeinit();
    };

    try client.enrollPeer(sid.peerId(), &.{.{ .address = proxy.address() }});

    if (client.connectWithOptions(sid.peerId(), alpn, .{ .timeout_ms = 600 })) |conn_val| {
        var conn = conn_val;
        conn.close();
        return error.ExpectedMtuHandshakeFailure;
    } else |err| {
        if (err != error.DeadlineExceeded) return err;
    }

    // Server must NOT have published any connection.
    if (server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 100 })) |conn_val| {
        var conn = conn_val;
        conn.close();
        return error.UnexpectedServerAccept;
    } else |err| {
        if (err != error.DeadlineExceeded) return err;
    }

    const ctrs = proxy.stopAndDeinit().counters;
    proxy_stopped = true;

    try assertZeroLeaks(&client);
    try assertZeroLeaks(&server);

    if (ctrs.mtu_dropped == 0) return error.MtuDropNotInjected;
    if (ctrs.max_udp_payload_seen < 1200) return error.ExpectedQuicInitialAtLeast1200;

    std.debug.print(
        "BOUNDARY case={s} ip_mtu={d}(udp={d}) result=DeadlineExceeded proxy(rx={d},tx={d},mtu_dropped={d},max_udp={d}) leaks=0\n",
        .{
            spec.name,
            spec.ip_mtu,
            spec.maxUdpPayload().?,
            ctrs.rx_packets,
            ctrs.tx_packets,
            ctrs.mtu_dropped,
            ctrs.max_udp_payload_seen,
        },
    );
}

fn runBlackholeBoundary(io: std.Io, alloc: std.mem.Allocator, base_seed: u64) !void {
    const spec = ImpairmentSpec{
        .name = "blackhole_timeout",
        .seed = base_seed ^ 0xB2,
        .one_way_delay_ms = 10,
        .loss_ppm = 0,
        .rate_bps = 0,
        .ip_mtu = 1280,
    };
    const rt: net.Runtime = .{ .allocator = alloc, .io = io };
    const sid = try net.Identity.fromSeed(@splat(0x93));
    const cid = try net.Identity.fromSeed(@splat(0x94));
    const alpn = "impair-blackhole/v1";

    var server = try net.Endpoint.initWithRuntime(rt, .{
        .identity = sid,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var client = try net.Endpoint.initWithRuntime(rt, .{ .identity = cid });
    defer client.deinit();

    const proxy = try UdpImpairmentProxy.start(io, alloc, server.listenAddress().?, spec);
    var proxy_stopped = false;
    defer if (!proxy_stopped) {
        _ = proxy.stopAndDeinit();
    };

    try client.enrollPeer(sid.peerId(), &.{.{ .address = proxy.address() }});

    var blackhole_err_name: []const u8 = "none";
    {
        var c_conn = try client.connectWithOptions(sid.peerId(), alpn, .{ .timeout_ms = 5_000 });
        defer c_conn.close();
        var s_conn = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 5_000 });
        defer s_conn.close();

        var c_s = try c_conn.openStreamWithOptions(.{ .class = .control });
        defer c_s.close();
        try c_s.writeAllWithOptions("B", .{ .timeout_ms = 3_000 });
        var s_s = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 3_000 });
        defer s_s.close();
        var one: [1]u8 = undefined;
        try readExact(&s_s, &one, 3_000);

        var echo_err: ?anyerror = null;
        var stop_echo = std.atomic.Value(bool).init(false);
        var grp: std.Io.Group = .init;
        defer {
            stop_echo.store(true, .release);
            grp.cancel(io);
        }
        try grp.concurrent(io, EchoServerTask.run, .{ &s_s, 64, &stop_echo, &echo_err });

        // First echo succeeds cleanly before blackhole.
        var req: [64]u8 = undefined;
        var rep: [64]u8 = undefined;
        switch (try echoProbeOnce(io, &c_s, &req, &rep, 0xB0, 1, 2_000)) {
            .ok => {},
            .timed_out => return error.PreBlackholeEchoFailed,
        }

        // Flip 100% blackhole mid-transfer.
        proxy.setBlackhole(true);

        // Next echo MUST fail explicitly with DeadlineExceeded or ConnectionLost within
        // the single round deadline, never silent replay.
        const outcome = echoProbeOnce(io, &c_s, &req, &rep, 0xB0, 2, 500) catch |err| switch (err) {
            error.ConnectionLost => blk: {
                blackhole_err_name = @errorName(err);
                break :blk EchoProbeOutcome{ .timed_out = .{ .req_committed = 0, .rep_received = 0 } };
            },
            else => return err,
        };
        switch (outcome) {
            .ok => return error.UnexpectedReplyDuringBlackhole,
            .timed_out => {
                if (std.mem.eql(u8, blackhole_err_name, "none")) {
                    blackhole_err_name = "DeadlineExceeded";
                }
            },
        }
        stop_echo.store(true, .release);
        try grp.await(io);
        if (echo_err) |err| return err;
    }

    const ctrs = proxy.stopAndDeinit().counters;
    proxy_stopped = true;

    try assertZeroLeaks(&client);
    try assertZeroLeaks(&server);
    if (ctrs.blackhole_dropped == 0) return error.BlackholeNotInjected;

    std.debug.print(
        "BOUNDARY case={s} result={s} proxy(rx={d},tx={d},blackhole_dropped={d}) leaks=0\n",
        .{ spec.name, blackhole_err_name, ctrs.rx_packets, ctrs.tx_packets, ctrs.blackhole_dropped },
    );
}

// ============================================================================
// Main Entrypoint
// ============================================================================

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const alloc = init.gpa;

    var base_seed: u64 = default_base_seed;
    var only_filter: ?[]const u8 = null;

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var arg_i: usize = 1;
    while (arg_i < args.len) : (arg_i += 1) {
        if (std.mem.eql(u8, args[arg_i], "--seed") and arg_i + 1 < args.len) {
            arg_i += 1;
            base_seed = try std.fmt.parseInt(u64, args[arg_i], 0);
        } else if (std.mem.eql(u8, args[arg_i], "--only") and arg_i + 1 < args.len) {
            arg_i += 1;
            only_filter = args[arg_i];
        }
    }

    std.debug.print(
        "=== Stage 4C Controlled User-Space UDP Network Impairment Suite (seed=0x{x}, transport=loopback_udp_proxy_direct_quic) ===\n",
        .{base_seed},
    );

    const active_cases = [_]ActiveCase{
        .{
            .spec = .{ .name = "baseline", .seed = base_seed ^ 0x11, .one_way_delay_ms = 0, .loss_ppm = 0, .rate_bps = 0, .ip_mtu = 1500 },
            .min_per_bulk_bytes = 2 * 1024 * 1024,
            .max_per_bulk_bytes = 32 * 1024 * 1024,
            .rpc_count = 20,
            .rpc_timeout_ms = 5_000,
            .io_timeout_ms = 15_000,
        },
        .{
            .spec = .{ .name = "high_delay", .seed = base_seed ^ 0x22, .one_way_delay_ms = 40, .loss_ppm = 0, .rate_bps = 0, .ip_mtu = 1500 },
            .min_per_bulk_bytes = 512 * 1024,
            .max_per_bulk_bytes = 8 * 1024 * 1024,
            .rpc_count = 20,
            .rpc_timeout_ms = 8_000,
            .io_timeout_ms = 20_000,
            .expect_min_rtt_us = 78_000, // 2 * 40ms = 80ms base RTT (2ms timer tolerance)
            .expect_delayed = true,
        },
        .{
            .spec = .{ .name = "loss_3pct", .seed = base_seed ^ 0x33, .one_way_delay_ms = 10, .loss_ppm = 30_000, .rate_bps = 0, .ip_mtu = 1500 },
            .min_per_bulk_bytes = 512 * 1024,
            .max_per_bulk_bytes = 8 * 1024 * 1024,
            .rpc_count = 20,
            .rpc_timeout_ms = 8_000,
            .io_timeout_ms = 25_000,
            .expect_min_rtt_us = 18_000,
            .expect_delayed = true,
            .expect_loss = true,
        },
        .{
            .spec = .{ .name = "rate_4m", .seed = base_seed ^ 0x44, .one_way_delay_ms = 10, .loss_ppm = 0, .rate_bps = 4_000_000, .max_queue_bytes = 24 * 1024, .ip_mtu = 1500 },
            .min_per_bulk_bytes = 256 * 1024,
            .max_per_bulk_bytes = 8 * 1024 * 1024,
            .rpc_count = 20,
            .rpc_timeout_ms = 8_000,
            .io_timeout_ms = 25_000,
            .expect_min_rtt_us = 18_000,
            .expect_delayed = true,
            .expect_rate_paced = true,
            .max_bulk_mbps = 4.4, // 4 Mbps wire cap + small framing/timing margin
        },
        .{
            .spec = .{ .name = "mtu_1280", .seed = base_seed ^ 0x55, .one_way_delay_ms = 10, .loss_ppm = 0, .rate_bps = 0, .ip_mtu = 1280 },
            .min_per_bulk_bytes = 512 * 1024,
            .max_per_bulk_bytes = 8 * 1024 * 1024,
            .rpc_count = 20,
            .rpc_timeout_ms = 8_000,
            .io_timeout_ms = 20_000,
            .expect_min_rtt_us = 18_000,
            .expect_delayed = true,
        },
        .{
            .spec = .{ .name = "mtu_1228", .seed = base_seed ^ 0x56, .one_way_delay_ms = 10, .loss_ppm = 0, .rate_bps = 0, .ip_mtu = 1228 },
            .min_per_bulk_bytes = 512 * 1024,
            .max_per_bulk_bytes = 8 * 1024 * 1024,
            .rpc_count = 20,
            .rpc_timeout_ms = 8_000,
            .io_timeout_ms = 20_000,
            .expect_min_rtt_us = 18_000,
            .expect_delayed = true,
        },
        .{
            .spec = .{ .name = "combined", .seed = base_seed ^ 0x66, .one_way_delay_ms = 25, .loss_ppm = 20_000, .rate_bps = 4_000_000, .max_queue_bytes = 32 * 1024, .ip_mtu = 1280 },
            .min_per_bulk_bytes = 256 * 1024,
            .max_per_bulk_bytes = 8 * 1024 * 1024,
            .rpc_count = 20,
            .rpc_timeout_ms = 10_000,
            .io_timeout_ms = 30_000,
            .expect_min_rtt_us = 48_000, // 2 * 25ms = 50ms base RTT
            .expect_delayed = true,
            .expect_loss = true,
            .expect_rate_paced = true,
            .max_bulk_mbps = 4.4,
        },
    };

    var seed_salt: u8 = 0x10;
    for (active_cases) |ac| {
        if (only_filter) |f| {
            if (!std.mem.eql(u8, f, ac.spec.name) and !std.mem.eql(u8, f, "active")) continue;
        }
        try runActiveCase(io, alloc, ac, .single, seed_salt);
        seed_salt +%= 2;
        try runActiveCase(io, alloc, ac, .separate, seed_salt);
        seed_salt +%= 2;
    }

    const stalled_specs = [_]ImpairmentSpec{
        .{ .name = "baseline", .seed = base_seed ^ 0x71, .one_way_delay_ms = 0, .loss_ppm = 0, .rate_bps = 0, .ip_mtu = 1500 },
        .{ .name = "combined", .seed = base_seed ^ 0x72, .one_way_delay_ms = 25, .loss_ppm = 20_000, .rate_bps = 4_000_000, .max_queue_bytes = 32 * 1024, .ip_mtu = 1280 },
    };
    for (stalled_specs) |sp| {
        if (only_filter) |f| {
            if (!std.mem.eql(u8, f, sp.name) and !std.mem.eql(u8, f, "stalled")) continue;
        }
        try runStalledCase(io, alloc, sp, .single, seed_salt);
        seed_salt +%= 2;
        try runStalledCase(io, alloc, sp, .separate, seed_salt);
        seed_salt +%= 2;
    }

    if (only_filter == null or std.mem.eql(u8, only_filter.?, "boundary")) {
        try runMtuUnusableBoundary(io, alloc, base_seed);
        try runBlackholeBoundary(io, alloc, base_seed);
    }

    std.debug.print("=== Stage 4C Suite PASSED ===\n", .{});
}

// ============================================================================
// Deterministic Unit Tests for ImpairmentCore
// ============================================================================

test "impairment core: IP MTU to UDP payload boundary enforcement" {
    const alloc = std.testing.allocator;
    const spec = ImpairmentSpec{
        .seed = 0x1234,
        .ip_mtu = 1280, // max UDP payload = 1280 - 28 = 1252 B
    };
    try std.testing.expectEqual(@as(?usize, 1252), spec.maxUdpPayload());

    const core = try ImpairmentCore.init(alloc, spec);
    defer core.deinit(alloc);

    const dest: IpAddress = .{ .ip4 = .loopback(4443) };
    var pkt_ok: [1252]u8 = @splat(0xaa);
    var pkt_over: [1253]u8 = @splat(0xbb);

    try std.testing.expectEqual(EnqueueOutcome.queued, core.ingest(.c2s, 1_000, &pkt_ok, dest));
    try std.testing.expectEqual(EnqueueOutcome.dropped_mtu, core.ingest(.c2s, 2_000, &pkt_over, dest));
    try std.testing.expectEqual(@as(u64, 1), core.counters.mtu_dropped);
    try std.testing.expectEqual(@as(usize, 1253), core.counters.max_udp_payload_seen);

    const slot = core.popReady(.c2s, 1_000).?;
    try std.testing.expectEqual(@as(usize, 1252), slot.len);
    try std.testing.expectEqual(@as(u64, 1), core.counters.tx_packets);
}

test "impairment core: seeded loss is deterministic and reproducible" {
    const alloc = std.testing.allocator;
    const spec = ImpairmentSpec{
        .seed = 0xdead_beef_cafe,
        .loss_ppm = 250_000, // 25%
        .ip_mtu = 1500,
    };
    const dest: IpAddress = .{ .ip4 = .loopback(4443) };
    var payload: [64]u8 = @splat(0x42);

    var outcomes_a: [64]EnqueueOutcome = undefined;
    var outcomes_b: [64]EnqueueOutcome = undefined;

    {
        const core = try ImpairmentCore.init(alloc, spec);
        defer core.deinit(alloc);
        for (0..64) |i| {
            outcomes_a[i] = core.ingest(.c2s, @intCast(i * 1_000), &payload, dest);
            _ = core.popReady(.c2s, @intCast(i * 1_000));
        }
        try std.testing.expect(core.counters.loss_dropped > 0);
        try std.testing.expect(core.counters.tx_packets > 0);
    }
    {
        const core = try ImpairmentCore.init(alloc, spec);
        defer core.deinit(alloc);
        for (0..64) |i| {
            outcomes_b[i] = core.ingest(.c2s, @intCast(i * 1_000), &payload, dest);
            _ = core.popReady(.c2s, @intCast(i * 1_000));
        }
    }
    try std.testing.expectEqualSlices(EnqueueOutcome, &outcomes_a, &outcomes_b);
}

test "impairment core: one-way delay scheduling and shared rate-limit pacing with bounded queue" {
    const alloc = std.testing.allocator;
    // 8 Mbps = 1,000,000 bytes/sec => 1000-byte wire packet takes 1ms to serialize.
    // max_queue_bytes = 2000 => max_queue_delay_ns = 2ms.
    const spec = ImpairmentSpec{
        .seed = 1,
        .one_way_delay_ms = 20,
        .rate_bps = 8_000_000,
        .max_queue_bytes = 2_000,
        .ip_mtu = 1500,
    };
    try std.testing.expectEqual(@as(u32, 40), spec.baseRttMs());
    try std.testing.expectEqual(@as(i96, 2 * std.time.ns_per_ms), spec.maxQueueDelayNs());

    const core = try ImpairmentCore.init(alloc, spec);
    defer core.deinit(alloc);

    const dest: IpAddress = .{ .ip4 = .loopback(4443) };
    var pkt: [972]u8 = @splat(0x55); // + 28 B IPv4/UDP = 1000 B wire => 1 ms serialization each
    const t0: i96 = 100 * std.time.ns_per_ms;

    // Packet 1: queue_wait=0ms -> depart t0+1ms -> deliver t0+21ms.
    try std.testing.expectEqual(EnqueueOutcome.queued, core.ingest(.c2s, t0, &pkt, dest));
    // Packet 2: queue_wait=1ms -> depart t0+2ms -> deliver t0+22ms.
    try std.testing.expectEqual(EnqueueOutcome.queued, core.ingest(.c2s, t0, &pkt, dest));
    // Packet 3: queue_wait=2ms (<= 2ms bound) -> depart t0+3ms -> deliver t0+23ms.
    try std.testing.expectEqual(EnqueueOutcome.queued, core.ingest(.c2s, t0, &pkt, dest));
    // Packet 4: queue_wait=3ms (> 2ms bound) -> tail-dropped by bounded router queue!
    try std.testing.expectEqual(EnqueueOutcome.dropped_queue, core.ingest(.c2s, t0, &pkt, dest));
    try std.testing.expectEqual(@as(u64, 1), core.counters.queue_dropped);
    try std.testing.expectEqual(@as(u64, 3), core.counters.rate_paced_packets);

    // Nothing deliverable before t0 + 21ms.
    try std.testing.expect(core.popReady(.c2s, t0 + 20 * std.time.ns_per_ms) == null);
    // Packet 1 ready at t0 + 21ms; packet 2 not yet.
    try std.testing.expect(core.popReady(.c2s, t0 + 21 * std.time.ns_per_ms) != null);
    try std.testing.expect(core.popReady(.c2s, t0 + 21 * std.time.ns_per_ms) == null);
    // Packets 2 & 3 ready by t0 + 23ms.
    try std.testing.expect(core.popReady(.c2s, t0 + 23 * std.time.ns_per_ms) != null);
    try std.testing.expect(core.popReady(.c2s, t0 + 23 * std.time.ns_per_ms) != null);
    try std.testing.expect(core.popReady(.c2s, t0 + 23 * std.time.ns_per_ms) == null);
    try std.testing.expectEqual(@as(u64, 3), core.counters.tx_packets);
    try std.testing.expectEqual(@as(u64, 3000), core.counters.tx_wire_bytes);
}

test "impairment core: nearest-rank percentile indexing matches exact rank" {
    var vals = [_]u64{ 10, 20, 30, 40, 50, 60, 70, 80, 90, 100 };
    const st = computeLatencyStats(&vals, 0);
    try std.testing.expectEqual(@as(u64, 50), st.p50_us);
    try std.testing.expectEqual(@as(u64, 100), st.p95_us); // ceil(0.95*10) = 10 -> idx 9 -> 100
    try std.testing.expectEqual(@as(u64, 100), st.max_us);

    var vals20: [20]u64 = undefined;
    for (0..20) |i| vals20[i] = @intCast((i + 1) * 10);
    const st20 = computeLatencyStats(&vals20, 1);
    try std.testing.expectEqual(@as(usize, 20), st20.samples);
    try std.testing.expectEqual(@as(usize, 1), st20.timeouts);
    try std.testing.expectEqual(@as(u64, 100), st20.p50_us); // ceil(0.5*20)=10 -> 100
    try std.testing.expectEqual(@as(u64, 190), st20.p95_us); // ceil(0.95*20)=19 -> 190 (NOT max 200!)
    try std.testing.expectEqual(@as(u64, 200), st20.p99_us); // ceil(0.99*20)=20 -> 200
    try std.testing.expectEqual(@as(u64, 200), st20.max_us);
}

test "impairment helpers: active overlap guard excludes idle samples" {
    try std.testing.expect(isSampleOverlappingBulk(true, true));
    try std.testing.expect(!isSampleOverlappingBulk(true, false));
    try std.testing.expect(!isSampleOverlappingBulk(false, true));
    try std.testing.expect(!isSampleOverlappingBulk(false, false));
}

test "impairment helpers: echoProbeOnce single deadline and late/partial reply frame-sync" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt: net.Runtime = .{ .allocator = alloc, .io = io };
    const sid = try net.Identity.fromSeed(@splat(0xe1));
    const cid = try net.Identity.fromSeed(@splat(0xe2));
    const alpn = "impair-unit-echo/v1";

    var server = try net.Endpoint.initWithRuntime(rt, .{
        .identity = sid,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var client = try net.Endpoint.initWithRuntime(rt, .{ .identity = cid });
    defer client.deinit();
    try client.enrollPeer(sid.peerId(), &.{.{ .address = server.listenAddress().? }});

    var c_conn = try client.connectWithOptions(sid.peerId(), alpn, .{ .timeout_ms = 3_000 });
    defer c_conn.close();
    var s_conn = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3_000 });
    defer s_conn.close();

    var c_s = try c_conn.openStreamWithOptions(.{ .class = .control });
    defer c_s.close();
    try c_s.writeAllWithOptions("E", .{ .timeout_ms = 2_000 });
    var s_s = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2_000 });
    defer s_s.close();
    var one: [1]u8 = undefined;
    try readExact(&s_s, &one, 2_000);

    // Server replies to frame 1 with a split/delayed response (20B immediately, then 44B after 120ms),
    // and replies immediately to frame 2.
    var srv_err: ?anyerror = null;
    const DelayedEcho = struct {
        fn run(c_io: std.Io, s: *net.Stream, out_err: *?anyerror) void {
            var b1: [64]u8 = undefined;
            readExact(s, &b1, 3_000) catch |err| {
                out_err.* = err;
                return;
            };
            s.writeAllWithOptions(b1[0..20], .{ .timeout_ms = 3_000 }) catch |err| {
                out_err.* = err;
                return;
            };
            c_io.sleep(.fromMilliseconds(120), .awake) catch {};
            s.writeAllWithOptions(b1[20..], .{ .timeout_ms = 3_000 }) catch |err| {
                out_err.* = err;
                return;
            };

            var b2: [64]u8 = undefined;
            readExact(s, &b2, 3_000) catch |err| {
                out_err.* = err;
                return;
            };
            s.writeAllWithOptions(&b2, .{ .timeout_ms = 3_000 }) catch |err| {
                out_err.* = err;
            };
        }
    };
    var grp: std.Io.Group = .init;
    defer grp.cancel(io);
    try grp.concurrent(io, DelayedEcho.run, .{ io, &s_s, &srv_err });

    var req: [64]u8 = undefined;
    var rep: [64]u8 = undefined;
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    const out1 = try echoProbeOnce(io, &c_s, &req, &rep, 0xD1, 1, 50);
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);

    // Must time out under the SINGLE 50ms round deadline (not 2*50ms), recording full commit + partial rx.
    switch (out1) {
        .ok => return error.ExpectedRoundTimeout,
        .timed_out => |pending| {
            try std.testing.expectEqual(@as(usize, 64), pending.req_committed);
            try std.testing.expect(pending.rep_received <= 20);
            try std.testing.expect(elapsed_ms >= 40 and elapsed_ms < 110);
            // Finish pending round (drains late remainder of frame 1 and verifies exact payload).
            try finishPendingEchoRound(&c_s, &req, &rep, pending, 2_000);
        },
    }

    // Subsequent frame 2 must arrive cleanly aligned with zero stale bytes from frame 1.
    switch (try echoProbeOnce(io, &c_s, &req, &rep, 0xD1, 2, 2_000)) {
        .ok => {},
        .timed_out => return error.ExpectedSecondEchoOk,
    }
    try grp.await(io);
    if (srv_err) |err| return err;
}

test "impairment helpers: spliced bulk_probe pre/post byte-exact verification" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const rt: net.Runtime = .{ .allocator = alloc, .io = io };
    const sid = try net.Identity.fromSeed(@splat(0xe3));
    const cid = try net.Identity.fromSeed(@splat(0xe4));
    const alpn = "impair-unit-probe/v1";

    var server = try net.Endpoint.initWithRuntime(rt, .{
        .identity = sid,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer server.deinit();
    try server.registerProtocol(alpn, .{ .admission_fn = admitAll });

    var client = try net.Endpoint.initWithRuntime(rt, .{ .identity = cid });
    defer client.deinit();
    try client.enrollPeer(sid.peerId(), &.{.{ .address = server.listenAddress().? }});

    var c_conn = try client.connectWithOptions(sid.peerId(), alpn, .{ .timeout_ms = 3_000 });
    defer c_conn.close();
    var s_conn = try server.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 3_000 });
    defer s_conn.close();

    var tx = try c_conn.openStreamWithOptions(.{ .class = .interactive });
    defer tx.close();
    try tx.writeAllWithOptions("P", .{ .timeout_ms = 2_000 });
    var rx = try s_conn.acceptStreamWithOptions(.{ .timeout_ms = 2_000 });
    defer rx.close();
    var one: [1]u8 = undefined;
    try readExact(&rx, &one, 2_000);

    // Simulate partial pre-drain commit (first 6 bytes) and partial pre-drain read,
    // then complete remaining suffix + read remainder and verify spliced equality.
    const msg = "bulk-probe-pre!!";
    var buf: [msg.len]u8 = @splat(0);
    const pre_tx = try writeUntilDeadline(io, &tx, msg[0..6], 500);
    try std.testing.expectEqual(@as(usize, 6), pre_tx);
    const pre_rx = try readPartialUntilDeadline(io, &rx, &buf, 40);
    try std.testing.expect(pre_rx <= pre_tx);
    try std.testing.expectEqualSlices(u8, msg[0..pre_rx], buf[0..pre_rx]);

    try tx.writeAllWithOptions(msg[pre_tx..], .{ .timeout_ms = 2_000 });
    try readExact(&rx, buf[pre_rx..], 2_000);
    try std.testing.expectEqualSlices(u8, msg, &buf);
}
