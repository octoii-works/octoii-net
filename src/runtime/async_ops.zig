// Bounded shared BufferPool, fixed-slot AsyncOpTable with O(1) lock-free cancellation,
// and HostWaker-backed batched EventQueue with reliable coalesced rearm (RFC-0006).
const std = @import("std");
const wake = @import("wake.zig");
const budget = @import("budget.zig");
const sync = @import("sync.zig");

pub const max_async_ops_default: u16 = 256;
pub const default_pool_chunk_bytes: usize = 16 * 1024;
pub const max_pool_cached_chunks: usize = 16;
pub const default_event_queue_cap: usize = 256;
pub const reserved_lifecycle_events: usize = 16;

/// Opaque generation-tagged asynchronous operation identifier.
/// Generation prevents ABA cancellation when slots are recycled.
pub const OpId = packed struct(u64) {
    index: u16,
    gen: u48,

    pub fn toInt(self: OpId) u64 {
        return @bitCast(self);
    }

    pub fn fromInt(v: u64) OpId {
        return @bitCast(v);
    }
};

/// Host-supplied non-blocking wakeup callback (e.g. writing 1 byte to a host pipe/eventfd
/// or triggering a kqueue `EVFILT_USER` event). Invoked strictly OUTSIDE SDK internal locks.
pub const HostWaker = struct {
    ctx: ?*anyopaque = null,
    wake_fn: *const fn (ctx: ?*anyopaque) void,

    pub fn trigger(self: HostWaker) void {
        self.wake_fn(self.ctx);
    }
};

/// Result of a budgeted `drainEvents` call.
/// - If `has_more == false`, the HostWaker is atomically rearmed before returning
///   so any subsequent SDK event is guaranteed to trigger a host wake.
/// - If `has_more == true`, the caller hit its per-turn drain budget and may
///   continue draining on the next tick or explicitly call `rearmHostWaker()`.
pub const DrainResult = struct {
    count: usize,
    has_more: bool,
};

/// Handle to a pooled buffer owned by the SDK's bounded `BufferPool`.
/// Always released back via `Endpoint.releaseEventBuffer` (or internally on cancel/error).
pub const EventBuffer = struct {
    storage: []u8 = &.{},
    len: usize = 0,

    pub fn slice(self: EventBuffer) []const u8 {
        return self.storage[0..self.len];
    }

    pub fn isEmpty(self: EventBuffer) bool {
        return self.storage.len == 0;
    }
};

/// On-demand bounded buffer pool backed by `BudgetedAllocator` (tracked in
/// `tracked_memory_bytes`, separate from `queued_bytes` so idle watches never
/// pre-reserve megabytes of queue budget).
pub const BufferPool = struct {
    mu: std.Io.Mutex = .init,
    free_list: [max_pool_cached_chunks][]u8 = undefined,
    free_count: usize = 0,
    live_buffers: usize = 0,
    peak_buffers: usize = 0,
    max_live_buffers: usize = 64,
    chunk_bytes: usize = default_pool_chunk_bytes,

    pub fn acquire(self: *BufferPool, io: std.Io, alloc: std.mem.Allocator, requested_len: usize) error{ OutOfMemory, ResourceExhausted }![]u8 {
        if (requested_len == 0) return &.{};
        const size = if (requested_len <= self.chunk_bytes) self.chunk_bytes else requested_len;

        self.mu.lockUncancelable(io);
        if (self.live_buffers >= self.max_live_buffers) {
            self.mu.unlock(io);
            return error.ResourceExhausted;
        }
        if (size == self.chunk_bytes and self.free_count > 0) {
            self.free_count -= 1;
            const buf = self.free_list[self.free_count];
            self.live_buffers += 1;
            if (self.live_buffers > self.peak_buffers) self.peak_buffers = self.live_buffers;
            self.mu.unlock(io);
            return buf;
        }
        self.live_buffers += 1;
        if (self.live_buffers > self.peak_buffers) self.peak_buffers = self.live_buffers;
        self.mu.unlock(io);

        return alloc.alloc(u8, size) catch |err| {
            self.mu.lockUncancelable(io);
            self.live_buffers -= 1;
            self.mu.unlock(io);
            return err;
        };
    }

    pub fn release(self: *BufferPool, io: std.Io, alloc: std.mem.Allocator, buf: []u8) void {
        if (buf.len == 0) return;
        self.mu.lockUncancelable(io);
        std.debug.assert(self.live_buffers > 0);
        self.live_buffers -= 1;
        if (buf.len == self.chunk_bytes and self.free_count < max_pool_cached_chunks) {
            self.free_list[self.free_count] = buf;
            self.free_count += 1;
            self.mu.unlock(io);
            return;
        }
        self.mu.unlock(io);
        alloc.free(buf);
    }

    pub fn deinit(self: *BufferPool, alloc: std.mem.Allocator) void {
        var i: usize = 0;
        while (i < self.free_count) : (i += 1) {
            alloc.free(self.free_list[i]);
        }
        self.free_count = 0;
    }
};

/// Single slot in the bounded asynchronous operation table.
/// `gen` and `cancel_requested` are atomic so `cancelOp(op_id)` is strictly O(1)
/// and lock-free (zero mutex acquisition, zero waiter scanning).
pub const OpSlotMeta = struct {
    /// Active generation (`0` = free; odd/non-zero = active).
    gen: std.atomic.Value(u64) = .init(0),
    /// Set atomically by `cancelOp(op_id)` without taking any mutex.
    cancel_requested: std.atomic.Value(bool) = .init(false),
    /// Monotonic generation counter for this slot (only mutated under table `mu`).
    next_gen: u48 = 1,
};

pub const OpSlotTable = struct {
    mu: std.Io.Mutex = .init,
    slots: []OpSlotMeta = &.{},
    active_count: usize = 0,
    cancel_signals: std.atomic.Value(u64) = .init(0),

    pub fn init(alloc: std.mem.Allocator, capacity: u16) !OpSlotTable {
        const slots = try alloc.alloc(OpSlotMeta, capacity);
        for (slots) |*s| s.* = .{};
        return .{ .slots = slots };
    }

    pub fn deinit(self: *OpSlotTable, alloc: std.mem.Allocator) void {
        if (self.slots.len > 0) {
            alloc.free(self.slots);
            self.slots = &.{};
        }
        self.active_count = 0;
    }

    pub fn allocateSlot(self: *OpSlotTable, io: std.Io) ?OpId {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        for (self.slots, 0..) |*s, idx| {
            if (s.gen.load(.acquire) == 0) {
                const g = s.next_gen;
                s.next_gen +%= 1;
                if (s.next_gen == 0) s.next_gen = 1;
                s.cancel_requested.store(false, .release);
                s.gen.store(g, .release);
                self.active_count += 1;
                return .{ .index = @intCast(idx), .gen = g };
            }
        }
        return null;
    }

    pub fn releaseSlot(self: *OpSlotTable, io: std.Io, id: OpId) void {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        if (id.index >= self.slots.len) return;
        const s = &self.slots[id.index];
        if (s.gen.load(.acquire) == id.gen) {
            s.gen.store(0, .release);
            s.cancel_requested.store(false, .release);
            if (self.active_count > 0) self.active_count -= 1;
        }
    }

    /// Strictly O(1), lock-free host cancellation.
    /// Never acquires any Endpoint, Reactor, or slot-table mutex, and never scans
    /// waiter lists. Sets the slot's atomic cancel flag if the generation matches
    /// and signals `reactor_wake` so the Reactor drains canceled ops in batches.
    pub fn cancelOpLockFree(self: *const OpSlotTable, id: OpId, reactor_wake: *wake.WakeSignal) bool {
        if (id.gen == 0 or id.index >= self.slots.len) return false;
        const s = &self.slots[id.index];
        if (s.gen.load(.acquire) != id.gen) return false;
        s.cancel_requested.store(true, .seq_cst);
        // Re-check generation after store to avoid flagging a recycled slot;
        // even if recycled concurrently, Reactor only observes cancel on active ops
        // whose `gen` matches before release.
        if (s.gen.load(.acquire) != id.gen) return false;
        _ = @constCast(&self.cancel_signals).fetchAdd(1, .monotonic);
        reactor_wake.signal();
        return true;
    }

    pub fn isCanceled(self: *const OpSlotTable, id: OpId) bool {
        if (id.gen == 0 or id.index >= self.slots.len) return true;
        const s = &self.slots[id.index];
        if (s.gen.load(.acquire) != id.gen) return true;
        return s.cancel_requested.load(.acquire);
    }
};

/// Bounded ring queue with coalescing `HostWaker` and reliable rearm semantics.
/// Reserves `reserved_lifecycle_events` slots exclusively for terminal lifecycle
/// completions (`revokePeer`, `shutdown`) so data bursts can never drop them.
pub fn EventRing(comptime EventType: type) type {
    return struct {
        const Self = @This();

        mu: std.Io.Mutex = .init,
        buf: []EventType = &.{},
        head: usize = 0,
        count: usize = 0,
        waker: ?HostWaker = null,
        waker_armed: bool = true,
        waker_fires: std.atomic.Value(u64) = .init(0),

        pub fn init(alloc: std.mem.Allocator, capacity: usize) !Self {
            std.debug.assert(capacity > reserved_lifecycle_events);
            const buf = try alloc.alloc(EventType, capacity);
            return .{ .buf = buf };
        }

        pub fn deinit(self: *Self, alloc: std.mem.Allocator) void {
            if (self.buf.len > 0) {
                alloc.free(self.buf);
                self.buf = &.{};
            }
            self.head = 0;
            self.count = 0;
            self.waker = null;
            self.waker_armed = true;
        }

        pub fn setWaker(self: *Self, io: std.Io, waker: ?HostWaker) void {
            var wake_now: ?HostWaker = null;
            self.mu.lockUncancelable(io);
            self.waker = waker;
            if (waker != null and self.count > 0) {
                self.waker_armed = false;
                wake_now = waker;
            } else {
                self.waker_armed = true;
            }
            self.mu.unlock(io);
            if (wake_now) |w| {
                _ = self.waker_fires.fetchAdd(1, .monotonic);
                w.trigger();
            }
        }

        /// Check if a non-lifecycle (data/stream) event currently fits without
        /// consuming the reserved lifecycle slots.
        pub fn hasDataSpace(self: *Self, io: std.Io) bool {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            if (self.buf.len <= reserved_lifecycle_events) return false;
            return self.count < (self.buf.len - reserved_lifecycle_events);
        }

        /// Push an event into the ring. When `is_lifecycle == false`, respects
        /// the reserved lifecycle headroom so terminal revoke/shutdown events
        /// always succeed. Triggers `HostWaker` strictly OUTSIDE `self.mu` when armed.
        pub fn push(self: *Self, io: std.Io, event: EventType, is_lifecycle: bool) bool {
            var wake_now: ?HostWaker = null;
            self.mu.lockUncancelable(io);
            const cap = self.buf.len;
            const limit = if (is_lifecycle) cap else (if (cap > reserved_lifecycle_events) cap - reserved_lifecycle_events else 0);
            if (self.count >= limit) {
                self.mu.unlock(io);
                return false;
            }
            const tail = (self.head + self.count) % cap;
            self.buf[tail] = event;
            self.count += 1;
            if (self.waker_armed) {
                if (self.waker) |w| {
                    self.waker_armed = false;
                    wake_now = w;
                }
            }
            self.mu.unlock(io);

            if (wake_now) |w| {
                _ = self.waker_fires.fetchAdd(1, .monotonic);
                w.trigger();
            }
            return true;
        }

        /// Drain up to `out.len` events. Atomically rearms `HostWaker` when the ring
        /// becomes empty so no event pushed concurrently can ever miss a host wakeup.
        pub fn drain(self: *Self, io: std.Io, out: []EventType) DrainResult {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            const n = @min(out.len, self.count);
            var i: usize = 0;
            while (i < n) : (i += 1) {
                out[i] = self.buf[self.head];
                self.head = (self.head + 1) % self.buf.len;
            }
            self.count -= n;
            const has_more = self.count > 0;
            if (!has_more) {
                self.waker_armed = true;
            }
            return .{ .count = n, .has_more = has_more };
        }

        /// Explicitly rearm `HostWaker` after a budgeted partial drain.
        /// Returns `true` if the queue was empty and the waker is now armed (safe to sleep
        /// in `kqueue`/`epoll`); returns `false` if events are already pending (caller should
        /// drain before sleeping, or wait for the immediately-triggered wake).
        pub fn rearm(self: *Self, io: std.Io) bool {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            if (self.count == 0) {
                self.waker_armed = true;
                return true;
            }
            return false;
        }
    };
}

test "BufferPool tracks on-demand allocations, reuses cached chunks, and enforces cap with zero leak" {
    const io = std.testing.io;
    var tracker = budget.BudgetTracker.init(.{ .max_tracked_memory = 2 * 1024 * 1024 }, io);
    defer tracker.deinit(std.testing.allocator);
    var ba = budget.BudgetedAllocator{ .backing = std.testing.allocator, .tracker = &tracker };
    const alloc = ba.allocator();

    var pool = BufferPool{ .max_live_buffers = 2, .chunk_bytes = 4096 };
    defer pool.deinit(alloc);

    // Idle pool consumes ZERO tracked memory and ZERO queued_bytes.
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().tracked_memory_bytes);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().queued_bytes);

    const b1 = try pool.acquire(io, alloc, 128);
    const b2 = try pool.acquire(io, alloc, 2048);
    try std.testing.expectError(error.ResourceExhausted, pool.acquire(io, alloc, 64));
    try std.testing.expectEqual(@as(usize, 2), pool.live_buffers);
    try std.testing.expectEqual(@as(usize, 8192), tracker.snapshot().tracked_memory_bytes);
    // Pool memory does NOT consume `queued_bytes`.
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().queued_bytes);

    pool.release(io, alloc, b1);
    const b3 = try pool.acquire(io, alloc, 512);
    // Reused cached chunk without growing tracked memory!
    try std.testing.expectEqual(@as(usize, 8192), tracker.snapshot().tracked_memory_bytes);
    pool.release(io, alloc, b2);
    pool.release(io, alloc, b3);
    pool.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().tracked_memory_bytes);
}

test "EventRing coalesces HostWaker, reserves lifecycle slots under data pressure, and rearms reliably" {
    const io = std.testing.io;
    var ring = try EventRing(u32).init(std.testing.allocator, 24);
    defer ring.deinit(std.testing.allocator);

    var wakes = std.atomic.Value(u32).init(0);
    const waker = HostWaker{
        .ctx = &wakes,
        .wake_fn = struct {
            fn go(ctx: ?*anyopaque) void {
                const c: *std.atomic.Value(u32) = @ptrCast(@alignCast(ctx.?));
                _ = c.fetchAdd(1, .acq_rel);
            }
        }.go,
    };
    ring.setWaker(io, waker);

    // Data cap = 24 - 16 = 8 events; pushing 10 data events accepts 8 and rejects 2,
    // coalescing all 8 pushes into exactly ONE HostWaker trigger.
    var accepted: usize = 0;
    for (0..10) |i| {
        if (ring.push(io, @intCast(i), false)) accepted += 1;
    }
    try std.testing.expectEqual(@as(usize, 8), accepted);
    try std.testing.expectEqual(@as(u32, 1), wakes.load(.acquire));

    // Terminal lifecycle event MUST STILL SUCCEED despite full data window!
    try std.testing.expect(ring.push(io, 999, true));

    // Budgeted drain of 4 events leaves 5 pending (`has_more = true`, waker NOT rearmed).
    var batch: [4]u32 = undefined;
    const d1 = ring.drain(io, &batch);
    try std.testing.expectEqual(@as(usize, 4), d1.count);
    try std.testing.expect(d1.has_more);
    try std.testing.expect(!ring.rearm(io));

    // Drain remaining 5 events -> empties ring and atomically rearms HostWaker.
    var batch2: [8]u32 = undefined;
    const d2 = ring.drain(io, &batch2);
    try std.testing.expectEqual(@as(usize, 5), d2.count);
    try std.testing.expect(!d2.has_more);
    try std.testing.expectEqual(@as(u32, 999), batch2[4]);
    try std.testing.expect(ring.rearm(io));

    // Next push fires HostWaker cleanly (wake #2).
    try std.testing.expect(ring.push(io, 1000, false));
    try std.testing.expectEqual(@as(u32, 2), wakes.load(.acquire));
}

test "O(1) lock-free async cancelOp vs sync CancelToken same-token lock and many-waiters contrast" {
    const io = std.testing.io;
    var w = try wake.WakeSignal.init();
    defer w.deinit();

    // Part A: Async OpSlotTable.cancelOpLockFree stays strictly O(1) and non-blocking even while
    // `table.mu` is paused for 80ms AND 256 slots are active.
    var table = try OpSlotTable.init(std.testing.allocator, 256);
    defer table.deinit(std.testing.allocator);

    var ids: [256]OpId = undefined;
    for (&ids) |*slot_id| {
        slot_id.* = table.allocateSlot(io).?;
    }
    try std.testing.expect(table.allocateSlot(io) == null);

    var lock_held = std.atomic.Value(bool).init(false);
    var g: std.Io.Group = .init;
    try g.concurrent(io, struct {
        fn hold(my_io: std.Io, tbl: *OpSlotTable, ready: *std.atomic.Value(bool)) void {
            tbl.mu.lockUncancelable(my_io);
            defer tbl.mu.unlock(my_io);
            ready.store(true, .release);
            my_io.sleep(.fromMilliseconds(80), .awake) catch {};
        }
    }.hold, .{ io, &table, &lock_held });
    while (!lock_held.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);

    const a0 = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expect(table.cancelOpLockFree(ids[128], &w));
    const a1 = std.Io.Clock.awake.now(io).nanoseconds;
    const async_cancel_us = @divTrunc(a1 - a0, std.time.ns_per_us);

    try g.await(io);
    // Lock-free async cancel MUST complete well under the 80ms paused `table.mu`!
    try std.testing.expect(async_cancel_us < 10_000);
    try std.testing.expect(table.isCanceled(ids[128]));
    try std.testing.expect(!table.isCanceled(ids[127]));

    // Stale-generation cancel after release+reuse must be ignored (no ABA).
    const old_id = ids[0];
    table.releaseSlot(io, old_id);
    const reused_id = table.allocateSlot(io).?;
    try std.testing.expectEqual(old_id.index, reused_id.index);
    try std.testing.expect(reused_id.gen != old_id.gen);
    try std.testing.expect(!table.cancelOpLockFree(old_id, &w));
    try std.testing.expect(!table.isCanceled(reused_id));

    // Part B: Honest measurement of sync `CancelToken` same-token lock contention & waiter scan.
    // Sync `CancelToken.cancel()` isolates distinct tokens, but acquires that token's own mutex
    // and scans waiters registered on that SAME token.
    var sync_tok = sync.CancelToken{};
    var sync_held = std.atomic.Value(bool).init(false);
    try g.concurrent(io, struct {
        fn hold(my_io: std.Io, tok: *sync.CancelToken, ready: *std.atomic.Value(bool)) void {
            tok.mu.lock();
            defer tok.mu.unlock();
            ready.store(true, .release);
            my_io.sleep(.fromMilliseconds(40), .awake) catch {};
        }
    }.hold, .{ io, &sync_tok, &sync_held });
    while (!sync_held.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);

    const s0 = std.Io.Clock.awake.now(io).nanoseconds;
    sync_tok.cancel();
    const s1 = std.Io.Clock.awake.now(io).nanoseconds;
    const sync_same_tok_us = @divTrunc(s1 - s0, std.time.ns_per_us);
    try g.await(io);

    // Sync same-token cancel waited on the 40ms token mutex (demonstrating why M2.2 async
    // cancellation uses lock-free O(1) `OpSlotTable.cancelOpLockFree` instead of sync waiters).
    try std.testing.expect(sync_same_tok_us >= 30_000);
    try std.testing.expect(sync_tok.isCanceled());
}
