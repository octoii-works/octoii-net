const std = @import("std");
const PeerId = @import("../identity.zig").PeerId;

/// RFC 0001 §5: Local advisory stream service class hint. Confers no wire
/// privilege or protocol semantics; partitions local endpoint queue admission
/// ceilings so `.bulk` streams stay below `Limits.max_queued_bytes` and leave
/// queue admission headroom for `.interactive`/`.control` streams and transport
/// datagrams sharing the same endpoint.
pub const StreamClass = enum(u8) {
    control,
    interactive,
    bulk,
};

/// RFC 0004 §3 & ADR 0001: Finite default resource budgets enforced identically
/// in both `Endpoint.init` and `Endpoint.initWithRuntime` modes.
///
/// Accounting exclusions (per RFC 0004 §3 & ADR 0001):
/// - Kernel UDP socket send/receive buffers
/// - OpenSSL C library internal allocations (`CRYPTO_malloc`) for TLS/QUIC state
/// All Zig SDK allocations, queues, connections, handshakes, streams, workers,
/// and timers are explicitly bounded and accounted before acquisition.
pub const Limits = struct {
    /// Maximum tracked SDK heap bytes allocated through the endpoint's allocator.
    max_tracked_memory: usize = 16 * 1024 * 1024,
    /// Maximum live authenticated connections across the endpoint.
    max_connections: u32 = 64,
    /// Maximum live authenticated connections for a single remote peer.
    max_connections_per_peer: u32 = 8,
    /// Maximum concurrent in-flight handshakes (outbound + inbound) across the endpoint.
    max_handshakes: u32 = 32,
    /// Maximum concurrent in-flight handshakes for a single peer.
    max_handshakes_per_peer: u32 = 4,
    /// Maximum concurrent open streams across the entire endpoint.
    max_total_streams: u32 = 512,
    /// Maximum concurrent open streams on a single connection.
    max_streams_per_connection: u32 = 64,
    /// Maximum total queued application/copy bytes tracked across all streams.
    max_queued_bytes: usize = 4 * 1024 * 1024,
    /// Maximum queued bytes per individual stream.
    max_queued_bytes_per_stream: usize = 256 * 1024,
    /// Global endpoint queue bytes withheld from `.bulk` admission ceilings so
    /// `.interactive`, `.control`, and transport packets retain headroom below
    /// `max_queued_bytes`. `.control` and transport packets may still occupy up
    /// to 100% of `max_queued_bytes` under sustained contention. `null` defaults
    /// to `min(max_queued_bytes / 4, max_queued_bytes_per_stream)` (always
    /// strictly below `max_queued_bytes` so `.bulk` keeps a non-zero static ceiling).
    reserved_control_bytes: ?usize = null,
    /// Maximum worker tasks spawned by the endpoint runtime.
    max_workers: u32 = 8,
    /// Maximum active timers/deadlines tracked by the endpoint.
    max_timers: u32 = 128,
    /// Default dial timeout in milliseconds.
    dial_timeout_ms: u32 = 5_000,
    /// Default graceful drain deadline in milliseconds.
    drain_timeout_ms: u32 = 1_000,
    /// Maximum time allowed for an admission callback before failing closed (ms).
    admission_timeout_ms: u32 = 2_000,

    pub fn validate(self: Limits) error{InvalidLimits}!void {
        if (self.max_tracked_memory < 4096) return error.InvalidLimits;
        if (self.max_connections == 0 or self.max_connections_per_peer == 0) return error.InvalidLimits;
        if (self.max_connections_per_peer > self.max_connections) return error.InvalidLimits;
        if (self.max_handshakes == 0 or self.max_handshakes_per_peer == 0) return error.InvalidLimits;
        if (self.max_handshakes_per_peer > self.max_handshakes) return error.InvalidLimits;
        if (self.max_total_streams == 0 or self.max_streams_per_connection == 0) return error.InvalidLimits;
        if (self.max_streams_per_connection > self.max_total_streams) return error.InvalidLimits;
        if (self.max_queued_bytes == 0 or self.max_queued_bytes_per_stream == 0) return error.InvalidLimits;
        if (self.max_queued_bytes_per_stream > self.max_queued_bytes) return error.InvalidLimits;
        if (self.reserved_control_bytes) |reserved| {
            if (reserved >= self.max_queued_bytes) return error.InvalidLimits;
        }
        if (self.max_workers == 0 or self.max_timers == 0) return error.InvalidLimits;
        if (self.dial_timeout_ms == 0 or self.drain_timeout_ms == 0 or self.admission_timeout_ms == 0) return error.InvalidLimits;
    }

    /// Global endpoint queue bytes withheld from `.bulk` admission so `.interactive`,
    /// `.control`, and transport packets retain admission headroom above the `.bulk` ceiling.
    pub fn effectiveReservedNonBulkBytes(self: Limits) usize {
        if (self.reserved_control_bytes) |reserved| return @min(reserved, self.max_queued_bytes -| 1);
        if (self.max_queued_bytes <= 1) return 0;
        return @min(self.max_queued_bytes - 1, @min(self.max_queued_bytes / 4, self.max_queued_bytes_per_stream));
    }

    /// Global endpoint queue bytes withheld from `.interactive` admission so `.control`
    /// and transport packets retain a higher admission ceiling (`max_queued_bytes`).
    pub fn effectiveReservedControlOnlyBytes(self: Limits) usize {
        const non_bulk = self.effectiveReservedNonBulkBytes();
        if (non_bulk <= 1) return 0;
        return @max(@as(usize, 1), non_bulk / 4);
    }

    /// Global endpoint-wide queued-byte admission ceiling for writes of `class`.
    /// `.control` (and transport packets) may use up to `max_queued_bytes`.
    pub fn queueCeilingForClass(self: Limits, class: StreamClass) usize {
        return switch (class) {
            .control => self.max_queued_bytes,
            .interactive => self.max_queued_bytes - self.effectiveReservedControlOnlyBytes(),
            .bulk => self.max_queued_bytes - self.effectiveReservedNonBulkBytes(),
        };
    }
};

pub const BudgetSnapshot = struct {
    tracked_memory_bytes: usize,
    peak_tracked_memory_bytes: usize,
    allocation_count: u64,
    active_connections: u32,
    peak_connections: u32,
    active_handshakes: u32,
    peak_handshakes: u32,
    active_streams: u32,
    peak_streams: u32,
    queued_bytes: usize,
    peak_queued_bytes: usize,
    active_workers: u32,
    peak_workers: u32,
    active_timers: u32,
};

const PeerCounts = struct {
    connections: u32 = 0,
    handshakes: u32 = 0,
};

/// Thread-safe reservation tracker for endpoint totals and per-peer limits.
/// Always reserve BEFORE allocating or admitting work, and release on completion,
/// failure, or cancellation.
pub const BudgetTracker = struct {
    limits: Limits,
    io: std.Io,
    mutex: std.Io.Mutex = .init,

    tracked_memory: std.atomic.Value(usize) = .init(0),
    peak_tracked_memory: std.atomic.Value(usize) = .init(0),
    allocation_count: std.atomic.Value(u64) = .init(0),

    active_connections: u32 = 0,
    peak_connections: u32 = 0,
    active_handshakes: u32 = 0,
    peak_handshakes: u32 = 0,
    active_streams: u32 = 0,
    peak_streams: u32 = 0,
    queued_bytes: usize = 0,
    peak_queued_bytes: usize = 0,
    active_workers: u32 = 0,
    peak_workers: u32 = 0,
    active_timers: u32 = 0,

    peer_counts: std.AutoHashMapUnmanaged([32]u8, PeerCounts) = .empty,

    pub fn init(limits: Limits, io: std.Io) BudgetTracker {
        return .{
            .limits = limits,
            .io = io,
        };
    }

    pub fn deinit(self: *BudgetTracker, allocator: std.mem.Allocator) void {
        self.peer_counts.deinit(allocator);
    }

    pub fn snapshot(self: *BudgetTracker) BudgetSnapshot {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return .{
            .tracked_memory_bytes = self.tracked_memory.load(.acquire),
            .peak_tracked_memory_bytes = self.peak_tracked_memory.load(.acquire),
            .allocation_count = self.allocation_count.load(.acquire),
            .active_connections = self.active_connections,
            .peak_connections = self.peak_connections,
            .active_handshakes = self.active_handshakes,
            .peak_handshakes = self.peak_handshakes,
            .active_streams = self.active_streams,
            .peak_streams = self.peak_streams,
            .queued_bytes = self.queued_bytes,
            .peak_queued_bytes = self.peak_queued_bytes,
            .active_workers = self.active_workers,
            .peak_workers = self.peak_workers,
            .active_timers = self.active_timers,
        };
    }

    pub fn tryReserveMemory(self: *BudgetTracker, bytes: usize) bool {
        if (bytes == 0) return true;
        var cur = self.tracked_memory.load(.monotonic);
        while (true) {
            const next = std.math.add(usize, cur, bytes) catch return false;
            if (next > self.limits.max_tracked_memory) return false;
            if (self.tracked_memory.cmpxchgWeak(cur, next, .acq_rel, .monotonic)) |actual| {
                cur = actual;
            } else {
                updateAtomicPeak(&self.peak_tracked_memory, next);
                _ = self.allocation_count.fetchAdd(1, .monotonic);
                return true;
            }
        }
    }

    pub fn releaseMemory(self: *BudgetTracker, bytes: usize) void {
        if (bytes == 0) return;
        const prev = self.tracked_memory.fetchSub(bytes, .acq_rel);
        std.debug.assert(prev >= bytes);
    }

    pub fn reserveWorker(self: *BudgetTracker) error{ResourceExhausted}!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.active_workers >= self.limits.max_workers) return error.ResourceExhausted;
        self.active_workers += 1;
        if (self.active_workers > self.peak_workers) self.peak_workers = self.active_workers;
    }

    pub fn releaseWorker(self: *BudgetTracker) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        std.debug.assert(self.active_workers > 0);
        self.active_workers -= 1;
    }

    pub fn reserveTimer(self: *BudgetTracker) error{ResourceExhausted}!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.active_timers >= self.limits.max_timers) return error.ResourceExhausted;
        self.active_timers += 1;
    }

    pub fn releaseTimer(self: *BudgetTracker) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        std.debug.assert(self.active_timers > 0);
        self.active_timers -= 1;
    }

    pub fn reserveHandshake(self: *BudgetTracker, allocator: std.mem.Allocator, peer: ?PeerId) error{ ResourceExhausted, OutOfMemory }!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.active_handshakes >= self.limits.max_handshakes) return error.ResourceExhausted;
        if (peer) |p| {
            const gop = try self.peer_counts.getOrPut(allocator, p.bytes);
            if (!gop.found_existing) gop.value_ptr.* = .{};
            if (gop.value_ptr.handshakes >= self.limits.max_handshakes_per_peer) {
                if (gop.value_ptr.connections == 0 and gop.value_ptr.handshakes == 0) {
                    _ = self.peer_counts.remove(p.bytes);
                }
                return error.ResourceExhausted;
            }
            gop.value_ptr.handshakes += 1;
        }
        self.active_handshakes += 1;
        if (self.active_handshakes > self.peak_handshakes) self.peak_handshakes = self.active_handshakes;
    }

    pub fn releaseHandshake(self: *BudgetTracker, peer: ?PeerId) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        std.debug.assert(self.active_handshakes > 0);
        self.active_handshakes -= 1;
        if (peer) |p| {
            if (self.peer_counts.getPtr(p.bytes)) |counts| {
                std.debug.assert(counts.handshakes > 0);
                counts.handshakes -= 1;
                if (counts.connections == 0 and counts.handshakes == 0) {
                    _ = self.peer_counts.remove(p.bytes);
                }
            }
        }
    }

    pub fn reserveConnection(self: *BudgetTracker, allocator: std.mem.Allocator, peer: PeerId) error{ ResourceExhausted, OutOfMemory }!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.active_connections >= self.limits.max_connections) return error.ResourceExhausted;
        const gop = try self.peer_counts.getOrPut(allocator, peer.bytes);
        if (!gop.found_existing) gop.value_ptr.* = .{};
        if (gop.value_ptr.connections >= self.limits.max_connections_per_peer) {
            if (gop.value_ptr.connections == 0 and gop.value_ptr.handshakes == 0) {
                _ = self.peer_counts.remove(peer.bytes);
            }
            return error.ResourceExhausted;
        }
        gop.value_ptr.connections += 1;
        self.active_connections += 1;
        if (self.active_connections > self.peak_connections) self.peak_connections = self.active_connections;
    }

    pub fn releaseConnection(self: *BudgetTracker, peer: PeerId) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        std.debug.assert(self.active_connections > 0);
        self.active_connections -= 1;
        if (self.peer_counts.getPtr(peer.bytes)) |counts| {
            std.debug.assert(counts.connections > 0);
            counts.connections -= 1;
            if (counts.connections == 0 and counts.handshakes == 0) {
                _ = self.peer_counts.remove(peer.bytes);
            }
        }
    }

    pub fn reserveStream(self: *BudgetTracker, conn_streams: *u32) error{ResourceExhausted}!void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.active_streams >= self.limits.max_total_streams) return error.ResourceExhausted;
        if (conn_streams.* >= self.limits.max_streams_per_connection) return error.ResourceExhausted;
        conn_streams.* += 1;
        self.active_streams += 1;
        if (self.active_streams > self.peak_streams) self.peak_streams = self.active_streams;
    }

    pub fn releaseStream(self: *BudgetTracker, conn_streams: *u32) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        std.debug.assert(self.active_streams > 0);
        std.debug.assert(conn_streams.* > 0);
        conn_streams.* -= 1;
        self.active_streams -= 1;
    }

    // Encrypted transport datagrams share the endpoint queue cap but do
    // not belong to an application stream.
    pub fn tryReservePacket(self: *BudgetTracker, bytes: usize) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (bytes > self.limits.max_queued_bytes - self.queued_bytes) return false;
        self.queued_bytes += bytes;
        self.peak_queued_bytes = @max(self.peak_queued_bytes, self.queued_bytes);
        return true;
    }

    pub fn releasePacket(self: *BudgetTracker, bytes: usize) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.queued_bytes -= bytes;
    }

    pub fn availableQueueBytesForClass(self: *BudgetTracker, stream_queued: usize, class: StreamClass) usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const stream_room = self.limits.max_queued_bytes_per_stream -| stream_queued;
        const ceiling = self.limits.queueCeilingForClass(class);
        const total_room = ceiling -| self.queued_bytes;
        return @min(stream_room, total_room);
    }

    pub fn tryReserveQueueBytesForClass(self: *BudgetTracker, stream_queued: *usize, bytes: usize, class: StreamClass) bool {
        if (bytes == 0) return true;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const next_stream = std.math.add(usize, stream_queued.*, bytes) catch return false;
        if (next_stream > self.limits.max_queued_bytes_per_stream) return false;
        const next_total = std.math.add(usize, self.queued_bytes, bytes) catch return false;
        if (next_total > self.limits.queueCeilingForClass(class)) return false;
        stream_queued.* = next_stream;
        self.queued_bytes = next_total;
        if (self.queued_bytes > self.peak_queued_bytes) self.peak_queued_bytes = self.queued_bytes;
        return true;
    }

    pub fn tryReserveQueueBytes(self: *BudgetTracker, stream_queued: *usize, bytes: usize) bool {
        return self.tryReserveQueueBytesForClass(stream_queued, bytes, .control);
    }

    pub fn releaseQueueBytes(self: *BudgetTracker, stream_queued: *usize, bytes: usize) void {
        if (bytes == 0) return;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        std.debug.assert(stream_queued.* >= bytes);
        std.debug.assert(self.queued_bytes >= bytes);
        stream_queued.* -= bytes;
        self.queued_bytes -= bytes;
    }

    fn updateAtomicPeak(peak_atomic: *std.atomic.Value(usize), value: usize) void {
        var cur = peak_atomic.load(.monotonic);
        while (value > cur) {
            if (peak_atomic.cmpxchgWeak(cur, value, .acq_rel, .monotonic)) |actual| {
                cur = actual;
            } else {
                break;
            }
        }
    }
};

/// `std.mem.Allocator` wrapper that charges `BudgetTracker` before delegating
/// to the backing allocator and refunds on failure or free.
pub const BudgetedAllocator = struct {
    backing: std.mem.Allocator,
    tracker: *BudgetTracker,

    /// Keep policy denial distinct from a backing allocator failure. Free
    /// the result through allocator().destroy as for ordinary allocations.
    pub fn createTracked(self: *BudgetedAllocator, comptime T: type) !*T {
        if (!self.tracker.tryReserveMemory(@sizeOf(T))) return error.ResourceExhausted;
        errdefer self.tracker.releaseMemory(@sizeOf(T));
        return self.backing.create(T);
    }

    pub fn allocator(self: *BudgetedAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = resize,
                .remap = remap,
                .free = free,
            },
        };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *BudgetedAllocator = @ptrCast(@alignCast(ctx));
        if (!self.tracker.tryReserveMemory(len)) return null;
        const ptr = self.backing.rawAlloc(len, alignment, ret_addr) orelse {
            self.tracker.releaseMemory(len);
            return null;
        };
        return ptr;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *BudgetedAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            const delta = new_len - memory.len;
            if (!self.tracker.tryReserveMemory(delta)) return false;
            if (!self.backing.rawResize(memory, alignment, new_len, ret_addr)) {
                self.tracker.releaseMemory(delta);
                return false;
            }
            return true;
        } else {
            if (!self.backing.rawResize(memory, alignment, new_len, ret_addr)) return false;
            self.tracker.releaseMemory(memory.len - new_len);
            return true;
        }
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *BudgetedAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > memory.len) {
            const delta = new_len - memory.len;
            if (!self.tracker.tryReserveMemory(delta)) return null;
            const ptr = self.backing.rawRemap(memory, alignment, new_len, ret_addr) orelse {
                self.tracker.releaseMemory(delta);
                return null;
            };
            return ptr;
        } else {
            const ptr = self.backing.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
            self.tracker.releaseMemory(memory.len - new_len);
            return ptr;
        }
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *BudgetedAllocator = @ptrCast(@alignCast(ctx));
        self.backing.rawFree(memory, alignment, ret_addr);
        self.tracker.releaseMemory(memory.len);
    }
};

test "BudgetedAllocator enforces max_tracked_memory and refunds on free" {
    var tracker = BudgetTracker.init(.{ .max_tracked_memory = 4096 }, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    var ba = BudgetedAllocator{
        .backing = std.testing.allocator,
        .tracker = &tracker,
    };
    const alloc = ba.allocator();

    const a = try alloc.alloc(u8, 2048);
    try std.testing.expectEqual(@as(usize, 2048), tracker.snapshot().tracked_memory_bytes);

    // Exceeding 4096 must fail without allocating.
    try std.testing.expectError(error.OutOfMemory, alloc.alloc(u8, 3000));
    try std.testing.expectEqual(@as(usize, 2048), tracker.snapshot().tracked_memory_bytes);

    try std.testing.expectError(error.ResourceExhausted, ba.createTracked([3000]u8));
    const b = try ba.createTracked([2048]u8);
    try std.testing.expectEqual(@as(usize, 4096), tracker.snapshot().tracked_memory_bytes);
    alloc.destroy(b);
    alloc.free(a);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().tracked_memory_bytes);
    try std.testing.expectEqual(@as(usize, 4096), tracker.snapshot().peak_tracked_memory_bytes);
}

test "BudgetTracker enforces endpoint totals and per-peer limits" {
    var tracker = BudgetTracker.init(.{
        .max_connections = 3,
        .max_connections_per_peer = 2,
        .max_total_streams = 3,
        .max_streams_per_connection = 2,
        .max_queued_bytes = 100,
        .max_queued_bytes_per_stream = 60,
    }, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    const peer_a = PeerId{ .bytes = @splat(1) };
    const peer_b = PeerId{ .bytes = @splat(2) };

    try tracker.reserveConnection(std.testing.allocator, peer_a);
    try tracker.reserveConnection(std.testing.allocator, peer_a);
    try std.testing.expectError(error.ResourceExhausted, tracker.reserveConnection(std.testing.allocator, peer_a));
    // Another peer can still connect up to endpoint total.
    try tracker.reserveConnection(std.testing.allocator, peer_b);
    try std.testing.expectError(error.ResourceExhausted, tracker.reserveConnection(std.testing.allocator, peer_b));

    tracker.releaseConnection(peer_a);
    tracker.releaseConnection(peer_a);
    tracker.releaseConnection(peer_b);
    try std.testing.expectEqual(@as(u32, 0), tracker.snapshot().active_connections);

    var s1: u32 = 0;
    var s2: u32 = 0;
    try tracker.reserveStream(&s1);
    try tracker.reserveStream(&s1);
    try std.testing.expectError(error.ResourceExhausted, tracker.reserveStream(&s1));
    try tracker.reserveStream(&s2);
    try std.testing.expectError(error.ResourceExhausted, tracker.reserveStream(&s2));
    tracker.releaseStream(&s1);
    tracker.releaseStream(&s1);
    tracker.releaseStream(&s2);

    var q1: usize = 0;
    var q2: usize = 0;
    try std.testing.expect(tracker.tryReserveQueueBytes(&q1, 60));
    try std.testing.expect(!tracker.tryReserveQueueBytes(&q1, 1));
    try std.testing.expect(tracker.tryReserveQueueBytes(&q2, 40));
    try std.testing.expect(!tracker.tryReserveQueueBytes(&q2, 1));
    tracker.releaseQueueBytes(&q1, 60);
    tracker.releaseQueueBytes(&q2, 40);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().queued_bytes);
}

test "BudgetTracker enforces global admission ceilings across control, interactive and bulk" {
    const tight = Limits{
        .max_queued_bytes = 48 * 1024,
        .max_queued_bytes_per_stream = 16 * 1024,
    };
    try tight.validate();
    // Default headroom: min(48KiB/4, 16KiB) = 12KiB above bulk ceiling, 3KiB above interactive ceiling.
    try std.testing.expectEqual(@as(usize, 12 * 1024), tight.effectiveReservedNonBulkBytes());
    try std.testing.expectEqual(@as(usize, 3 * 1024), tight.effectiveReservedControlOnlyBytes());
    try std.testing.expectEqual(@as(usize, 36 * 1024), tight.queueCeilingForClass(.bulk));
    try std.testing.expectEqual(@as(usize, 45 * 1024), tight.queueCeilingForClass(.interactive));
    try std.testing.expectEqual(@as(usize, 48 * 1024), tight.queueCeilingForClass(.control));

    // Invalid: reserving entire endpoint budget leaves zero static ceiling for bulk.
    const bad = Limits{
        .max_queued_bytes = 48 * 1024,
        .max_queued_bytes_per_stream = 16 * 1024,
        .reserved_control_bytes = 48 * 1024,
    };
    try std.testing.expectError(error.InvalidLimits, bad.validate());

    var tracker = BudgetTracker.init(tight, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    var b1: usize = 0;
    var b2: usize = 0;
    var b3: usize = 0;
    var inter: usize = 0;
    var ctrl: usize = 0;

    // 3 bulk streams can claim up to 36 KiB total, leaving 12 KiB admission headroom.
    try std.testing.expect(tracker.tryReserveQueueBytesForClass(&b1, 16 * 1024, .bulk));
    try std.testing.expect(tracker.tryReserveQueueBytesForClass(&b2, 16 * 1024, .bulk));
    try std.testing.expectEqual(@as(usize, 4 * 1024), tracker.availableQueueBytesForClass(b3, .bulk));
    try std.testing.expect(!tracker.tryReserveQueueBytesForClass(&b3, 4 * 1024 + 1, .bulk));
    try std.testing.expect(tracker.tryReserveQueueBytesForClass(&b3, 4 * 1024, .bulk));
    try std.testing.expectEqual(@as(usize, 0), tracker.availableQueueBytesForClass(b3, .bulk));

    // Interactive can still admit up to 9 KiB above the bulk ceiling.
    try std.testing.expectEqual(@as(usize, 9 * 1024), tracker.availableQueueBytesForClass(inter, .interactive));
    try std.testing.expect(tracker.tryReserveQueueBytesForClass(&inter, 9 * 1024, .interactive));
    try std.testing.expectEqual(@as(usize, 0), tracker.availableQueueBytesForClass(inter, .interactive));

    // Control can still admit the remaining 3 KiB up to max_queued_bytes.
    try std.testing.expectEqual(@as(usize, 3 * 1024), tracker.availableQueueBytesForClass(ctrl, .control));
    try std.testing.expect(tracker.tryReserveQueueBytesForClass(&ctrl, 3 * 1024, .control));
    try std.testing.expectEqual(@as(usize, 48 * 1024), tracker.snapshot().queued_bytes);

    tracker.releaseQueueBytes(&ctrl, ctrl);
    tracker.releaseQueueBytes(&inter, inter);
    tracker.releaseQueueBytes(&b3, b3);
    tracker.releaseQueueBytes(&b2, b2);
    tracker.releaseQueueBytes(&b1, b1);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().queued_bytes);
}
