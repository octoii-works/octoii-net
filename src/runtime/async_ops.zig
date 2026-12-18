// Bounded shared BufferPool, fixed-slot AsyncOpTable with O(1) lock-free cancellation,
// and HostWaker-backed batched EventQueue with reliable coalesced rearm (RFC-0006).
const std = @import("std");
const wake = @import("wake.zig");
const budget = @import("budget.zig");
const sync = @import("sync.zig");

pub const max_async_ops_default: u16 = 256;
pub const protected_async_ops_default: u16 = 48;
pub const accept_conn_async_ops_default: u16 = 16;
pub const accept_stream_async_ops_default: u16 = 32;
pub const close_async_ops_default: u16 = 32;
pub const revoke_async_ops_cap: u16 = 32;
pub const shutdown_async_ops_cap: u16 = 1;
pub const default_pool_chunk_bytes: usize = 16 * 1024;
pub const protected_chunk_bytes: usize = 4 * 1024;
pub const max_pool_cached_chunks: usize = 16;
pub const default_event_queue_cap: usize = 256;
pub const reserved_lifecycle_events: usize = 16;

pub const slot_lane_ordinary: u8 = 1 << 0;
pub const slot_lane_protected: u8 = 1 << 1;
pub const slot_lane_accept_conn: u8 = 1 << 2;
pub const slot_lane_accept_stream: u8 = 1 << 3;
pub const slot_lane_close: u8 = 1 << 4;
pub const slot_lane_revoke: u8 = 1 << 5;
pub const slot_lane_shutdown: u8 = 1 << 6;

/// Opaque generation- and endpoint-tagged asynchronous operation identifier.
/// 64-bit strictly monotonic non-wrapping `endpoint_tag` prevents cross-Endpoint handle
/// misdelivery forever (rejecting exhaustion instead of wrapping), and 48-bit non-wrapping
/// per-slot `gen` paired with a single-word atomic CAS prevents ABA cancellation.
pub const OpId = packed struct(u128) {
    index: u16,
    gen: u48,
    endpoint_tag: u64,

    pub fn toInt(self: OpId) u128 {
        return @bitCast(self);
    }

    pub fn fromInt(v: u128) OpId {
        return @bitCast(v);
    }

    pub fn eql(self: OpId, other: OpId) bool {
        return self.toInt() == other.toInt();
    }
};

var process_endpoint_tag_seq = std.atomic.Value(u64).init(0);

fn nextEndpointTag() error{ResourceExhausted}!u64 {
    var cur = process_endpoint_tag_seq.load(.acquire);
    while (true) {
        if (cur == std.math.maxInt(u64)) return error.ResourceExhausted;
        const next = cur + 1;
        if (process_endpoint_tag_seq.cmpxchgWeak(cur, next, .acq_rel, .acquire)) |actual| {
            cur = actual;
        } else {
            return next;
        }
    }
}

fn currentThreadIdU64() u64 {
    return @intCast(std.Thread.getCurrentId());
}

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
/// - `count`: number of events copied into caller's slice.
/// - `has_more`: `true` ONLY when additional buffered events remain ready to drain right now
///   (caller hit its per-turn batch budget and should yield/continue without sleeping).
/// - `contended`: `true` when the internal event ring lock was held by another thread; an
///   unlock wakeup is already armed on `HostWaker`, so the host MUST NOT busy-spin and may
///   proceed to other endpoints/tasks and sleep safely in `kqueue`/`epoll` until woken.
/// - `status_changed`: `true` when `Endpoint` Relay status or any `Connection` path status
///   changed since the previous `drainEvents` call (coalesced; checked atomically by
///   `rearmHostWaker` before sleeping so zero status transitions can be missed).
pub const DrainResult = struct {
    count: usize,
    has_more: bool,
    contended: bool = false,
    status_changed: bool = false,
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
/// Partitions capacity into an ordinary ceiling plus reserved protected headroom
/// (with per-owner cap so one connection cannot hoard protected buffers), supports
/// non-blocking `tryAcquireClassOrArmWake` and lock-free deferred `releaseNonBlocking`,
/// and guarantees coalesced capacity-return wakeups for both Reactor and `HostWaker`.
pub const BufferPool = struct {
    pub const max_pending_returns = 64;
    pub const CapacityWakeFn = *const fn (ctx: ?*anyopaque, io: std.Io) void;

    const PendingReturn = struct {
        state: std.atomic.Value(u8) = .init(0), // 0 = empty, 1 = writing, 2 = ready
        is_oom_cancel: bool = false,
        entry_idx: u8 = 0,
        ptr: ?[*]u8 = null,
        len: usize = 0,
    };

    const LiveBufMeta = struct {
        /// Reserved strictly under `pool.mu` BEFORE any off-lock allocation so
        /// per-owner protected counts include in-flight allocations immediately.
        in_use: bool = false,
        is_protected: bool = false,
        owner_id: usize = 0,
        /// Published atomically after off-lock `alloc.alloc` succeeds (zero second host lock).
        ptr: std.atomic.Value(usize) = .init(0),
    };

    const ReleasedMeta = struct {
        is_protected: bool,
        owner_id: usize,
    };

    const ReturnWakes = struct {
        wake_host: bool = false,
        wake_reactor: bool = false,

        fn merge(self: *ReturnWakes, other: ReturnWakes) void {
            self.wake_host = self.wake_host or other.wake_host;
            self.wake_reactor = self.wake_reactor or other.wake_reactor;
        }
    };

    const DrainPendingOut = struct {
        free_n: usize = 0,
        wakes: ReturnWakes = .{},
    };

    mu: sync.WakeableMutex = .{},
    free_list: [max_pool_cached_chunks][]u8 = undefined,
    free_count: usize = 0,
    small_free_list: [max_pool_cached_chunks][]u8 = undefined,
    small_free_count: usize = 0,
    live_entries: [max_pending_returns]LiveBufMeta = @splat(.{}),
    live_buffers: usize = 0,
    ordinary_live: usize = 0,
    protected_live: usize = 0,
    peak_buffers: usize = 0,
    max_live_buffers: usize = max_pending_returns,
    protected_reserve: usize = 0,
    max_protected_per_owner: usize = 0,
    chunk_bytes: usize = default_pool_chunk_bytes,
    small_chunk_bytes: usize = protected_chunk_bytes,
    // Exact wait-reason tracking prevents cross-connection spurious wakes / self-excitation:
    // - `*_total_wait`: armed ONLY when `live_buffers >= max_live_buffers`.
    // - `*_ordinary_wait`: armed ONLY when ordinary caller hit `ordinary_live >= ordinaryCap()`.
    // - `*_owner_waits`: distinct `owner_id`s waiting on their own per-owner protected cap
    //   while ordinary is full (woken ONLY when an ordinary buffer or THAT SAME owner's
    //   protected buffer is released, NEVER by another connection's `WANT_READ`!).
    host_total_wait: bool = false,
    host_ordinary_wait: bool = false,
    host_owner_waits: [max_pending_returns]usize = @splat(0),
    reactor_total_wait: bool = false,
    reactor_ordinary_wait: bool = false,
    reactor_owner_waits: [max_pending_returns]usize = @splat(0),
    reactor_wake: ?*wake.WakeSignal = null,
    capacity_wake_ctx: ?*anyopaque = null,
    capacity_wake_fn: ?CapacityWakeFn = null,
    has_pending_returns: std.atomic.Value(bool) = .init(false),
    pending_returns: [max_pending_returns]PendingReturn = @splat(.{}),

    pub fn setCapacityWakes(
        self: *BufferPool,
        io: std.Io,
        reactor_wake: ?*wake.WakeSignal,
        ctx: ?*anyopaque,
        wake_fn: ?CapacityWakeFn,
    ) void {
        self.mu.lockUncancelable(io);
        self.reactor_wake = reactor_wake;
        self.capacity_wake_ctx = ctx;
        self.capacity_wake_fn = wake_fn;
        self.mu.unlock(io);
    }

    pub fn ordinaryCap(self: *const BufferPool) usize {
        return self.max_live_buffers -| self.protected_reserve;
    }

    fn ownerProtectedCountLocked(self: *const BufferPool, owner_id: usize) usize {
        if (owner_id == 0) return 0;
        var count: usize = 0;
        for (&self.live_entries) |*e| {
            if (e.in_use and e.is_protected and e.owner_id == owner_id) count += 1;
        }
        return count;
    }

    fn addOwnerWait(list: *[max_pending_returns]usize, owner_id: usize) void {
        if (owner_id == 0) return;
        var free_slot: ?usize = null;
        for (list, 0..) |cur, idx| {
            if (cur == owner_id) return;
            if (cur == 0 and free_slot == null) free_slot = idx;
        }
        if (free_slot) |i| list[i] = owner_id;
    }

    fn consumeOwnerWait(list: *[max_pending_returns]usize, owner_id: usize) bool {
        if (owner_id == 0) return false;
        for (list) |*cur| {
            if (cur.* == owner_id) {
                cur.* = 0;
                return true;
            }
        }
        return false;
    }

    fn consumeAllOwnerWaits(list: *[max_pending_returns]usize) bool {
        var any = false;
        for (list) |*cur| {
            if (cur.* != 0) {
                cur.* = 0;
                any = true;
            }
        }
        return any;
    }

    fn reserveMetaLocked(self: *BufferPool, ptr_addr: usize, is_protected: bool, owner_id: usize) u8 {
        for (&self.live_entries, 0..) |*e, idx| {
            if (!e.in_use) {
                e.in_use = true;
                e.is_protected = is_protected;
                e.owner_id = owner_id;
                e.ptr.store(ptr_addr, .release);
                return @intCast(idx);
            }
        }
        unreachable;
    }

    fn releaseMetaByIdxLocked(self: *BufferPool, idx: u8) ReleasedMeta {
        const e = &self.live_entries[idx];
        std.debug.assert(e.in_use);
        const meta = ReleasedMeta{ .is_protected = e.is_protected, .owner_id = e.owner_id };
        if (e.is_protected) {
            std.debug.assert(self.protected_live > 0);
            self.protected_live -= 1;
        } else {
            std.debug.assert(self.ordinary_live > 0);
            self.ordinary_live -= 1;
        }
        e.in_use = false;
        e.is_protected = false;
        e.owner_id = 0;
        e.ptr.store(0, .release);
        return meta;
    }

    fn unrecordLiveLocked(self: *BufferPool, ptr: [*]u8) ReleasedMeta {
        const addr = @intFromPtr(ptr);
        for (&self.live_entries, 0..) |*e, idx| {
            if (e.in_use and e.ptr.load(.acquire) == addr) {
                return self.releaseMetaByIdxLocked(@intCast(idx));
            }
        }
        // Fallback only reachable if `max_live_buffers > max_pending_returns` (never true in SDK).
        if (self.ordinary_live > 0) {
            self.ordinary_live -= 1;
            return .{ .is_protected = false, .owner_id = 0 };
        }
        if (self.protected_live > 0) self.protected_live -= 1;
        return .{ .is_protected = true, .owner_id = 0 };
    }

    fn onBufferFreedLocked(self: *BufferPool, released: ReleasedMeta) ReturnWakes {
        var w: ReturnWakes = .{};
        const has_total = self.live_buffers < self.max_live_buffers;
        if (!has_total) return w;

        if (self.host_total_wait) {
            self.host_total_wait = false;
            w.wake_host = true;
        }
        if (self.reactor_total_wait) {
            self.reactor_total_wait = false;
            w.wake_reactor = true;
        }

        const has_ord = self.ordinary_live < self.ordinaryCap();
        if (!released.is_protected and has_ord) {
            if (self.host_ordinary_wait) {
                self.host_ordinary_wait = false;
                w.wake_host = true;
            }
            if (self.reactor_ordinary_wait) {
                self.reactor_ordinary_wait = false;
                w.wake_reactor = true;
            }
            // Ordinary space freed -> any per-owner capped waiter can now fall back to ordinary!
            if (consumeAllOwnerWaits(&self.host_owner_waits)) w.wake_host = true;
            if (consumeAllOwnerWaits(&self.reactor_owner_waits)) w.wake_reactor = true;
        } else if (released.is_protected and released.owner_id != 0) {
            // Protected buffer freed -> wake ONLY waiters belonging to THIS SAME owner!
            // Unrelated connections repeatedly acquiring/releasing on `WANT_READ` never wake it.
            if (consumeOwnerWait(&self.host_owner_waits, released.owner_id)) w.wake_host = true;
            if (consumeOwnerWait(&self.reactor_owner_waits, released.owner_id)) w.wake_reactor = true;
        }
        return w;
    }

    fn cacheOrQueueFreeLocked(self: *BufferPool, slice: []u8, to_free: *[max_pending_returns][]u8, free_n: *usize) void {
        if (slice.len == self.chunk_bytes and self.free_count < max_pool_cached_chunks) {
            self.free_list[self.free_count] = slice;
            self.free_count += 1;
        } else if (slice.len == self.small_chunk_bytes and self.small_chunk_bytes != self.chunk_bytes and self.small_free_count < max_pool_cached_chunks) {
            self.small_free_list[self.small_free_count] = slice;
            self.small_free_count += 1;
        } else {
            to_free[free_n.*] = slice;
            free_n.* += 1;
        }
    }

    fn drainPendingReturnsLocked(self: *BufferPool, to_free: *[max_pending_returns][]u8) DrainPendingOut {
        var out: DrainPendingOut = .{};
        if (!self.has_pending_returns.swap(false, .acq_rel)) return out;
        var any_in_progress = false;
        for (&self.pending_returns) |*slot| {
            const st = slot.state.load(.acquire);
            if (st == 1) {
                any_in_progress = true;
                continue;
            }
            if (st != 2) continue;
            const is_oom = slot.is_oom_cancel;
            const entry_idx = slot.entry_idx;
            const slice_ptr = slot.ptr;
            const slice_len = slot.len;
            slot.is_oom_cancel = false;
            slot.entry_idx = 0;
            slot.ptr = null;
            slot.len = 0;
            slot.state.store(0, .release);

            std.debug.assert(self.live_buffers > 0);
            self.live_buffers -= 1;
            const released = if (is_oom)
                self.releaseMetaByIdxLocked(entry_idx)
            else blk: {
                const slice = slice_ptr.?[0..slice_len];
                const meta = self.unrecordLiveLocked(slice.ptr);
                self.cacheOrQueueFreeLocked(slice, to_free, &out.free_n);
                break :blk meta;
            };
            out.wakes.merge(self.onBufferFreedLocked(released));
        }
        if (any_in_progress) self.has_pending_returns.store(true, .release);
        return out;
    }

    fn fireReturnWakes(self: *BufferPool, io: std.Io, wakes: ReturnWakes, rw: ?*wake.WakeSignal, ctx: ?*anyopaque, wfn: ?CapacityWakeFn) void {
        _ = self;
        if (wakes.wake_reactor) {
            if (rw) |sig| sig.signal();
        }
        if (wakes.wake_host) {
            if (wfn) |f| f(ctx, io);
        }
    }

    const ReserveChoice = struct {
        as_protected: bool,
        entry_idx: u8,
        alloc_size: usize,
        cached_buf: ?[]u8,
    };

    fn tryReserveSlotLocked(
        self: *BufferPool,
        requested_len: usize,
        want_protected: bool,
        owner_id: usize,
        for_reactor: bool,
    ) ?ReserveChoice {
        if (self.live_buffers >= self.max_live_buffers) {
            if (for_reactor) {
                self.reactor_total_wait = true;
            } else {
                self.host_total_wait = true;
            }
            return null;
        }
        var as_protected = false;
        if (want_protected) {
            const owner_ok = (self.max_protected_per_owner == 0 or owner_id == 0 or self.ownerProtectedCountLocked(owner_id) < self.max_protected_per_owner);
            if (owner_ok) {
                as_protected = true;
            } else if (self.ordinary_live < self.ordinaryCap()) {
                // Per-owner protected cap reached; fall back to ordinary headroom when available.
                as_protected = false;
            } else {
                // Wait ONLY on THIS owner's protected release OR an ordinary buffer release.
                if (for_reactor) {
                    addOwnerWait(&self.reactor_owner_waits, owner_id);
                } else {
                    addOwnerWait(&self.host_owner_waits, owner_id);
                }
                return null;
            }
        } else {
            if (self.ordinary_live >= self.ordinaryCap()) {
                if (for_reactor) {
                    self.reactor_ordinary_wait = true;
                } else {
                    self.host_ordinary_wait = true;
                }
                return null;
            }
        }

        const size = if (as_protected and requested_len <= self.small_chunk_bytes and self.small_chunk_bytes < self.chunk_bytes)
            self.small_chunk_bytes
        else if (requested_len <= self.chunk_bytes)
            self.chunk_bytes
        else
            requested_len;

        var cached: ?[]u8 = null;
        if (size == self.chunk_bytes and self.free_count > 0) {
            self.free_count -= 1;
            cached = self.free_list[self.free_count];
        } else if (size == self.small_chunk_bytes and self.small_chunk_bytes != self.chunk_bytes and self.small_free_count > 0) {
            self.small_free_count -= 1;
            cached = self.small_free_list[self.small_free_count];
        }

        self.live_buffers += 1;
        if (as_protected) self.protected_live += 1 else self.ordinary_live += 1;
        if (self.live_buffers > self.peak_buffers) self.peak_buffers = self.live_buffers;
        // Record `in_use` + `owner_id` IMMEDIATELY under `pool.mu` (even on cache miss!)
        // so concurrent acquisitions for the same owner can NEVER bypass `max_protected_per_owner`.
        const entry_idx = self.reserveMetaLocked(
            if (cached) |b| @intFromPtr(b.ptr) else 0,
            as_protected,
            if (as_protected) owner_id else 0,
        );
        return .{ .as_protected = as_protected, .entry_idx = entry_idx, .alloc_size = size, .cached_buf = cached };
    }

    fn rollbackReservationNonBlocking(self: *BufferPool, io: std.Io, alloc: std.mem.Allocator, entry_idx: u8) void {
        var to_free: [max_pending_returns][]u8 = undefined;
        if (self.mu.tryLock()) {
            var drained = self.drainPendingReturnsLocked(&to_free);
            std.debug.assert(self.live_buffers > 0);
            self.live_buffers -= 1;
            const released = self.releaseMetaByIdxLocked(entry_idx);
            drained.wakes.merge(self.onBufferFreedLocked(released));
            const rw = self.reactor_wake;
            const wctx = self.capacity_wake_ctx;
            const wfn = self.capacity_wake_fn;
            self.mu.unlock(io);
            for (to_free[0..drained.free_n]) |b| alloc.free(b);
            self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);
            return;
        }

        for (&self.pending_returns) |*slot| {
            if (slot.state.cmpxchgStrong(0, 1, .acquire, .monotonic) == null) {
                slot.is_oom_cancel = true;
                slot.entry_idx = entry_idx;
                slot.ptr = null;
                slot.len = 0;
                slot.state.store(2, .release);
                self.has_pending_returns.store(true, .seq_cst);
                if (self.mu.tryLockOrArmWake()) {
                    const drained = self.drainPendingReturnsLocked(&to_free);
                    const rw = self.reactor_wake;
                    const wctx = self.capacity_wake_ctx;
                    const wfn = self.capacity_wake_fn;
                    self.mu.unlock(io);
                    for (to_free[0..drained.free_n]) |b| alloc.free(b);
                    self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);
                } else {
                    if (self.reactor_wake) |sig| sig.signal();
                }
                return;
            }
        }
        // Fallback unreachable while `max_live_buffers <= max_pending_returns`.
        self.mu.lockUncancelable(io);
        var drained = self.drainPendingReturnsLocked(&to_free);
        self.live_buffers -= 1;
        const released = self.releaseMetaByIdxLocked(entry_idx);
        drained.wakes.merge(self.onBufferFreedLocked(released));
        const rw = self.reactor_wake;
        const wctx = self.capacity_wake_ctx;
        const wfn = self.capacity_wake_fn;
        self.mu.unlock(io);
        for (to_free[0..drained.free_n]) |b| alloc.free(b);
        self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);
    }

    pub fn acquire(self: *BufferPool, io: std.Io, alloc: std.mem.Allocator, requested_len: usize) error{ OutOfMemory, ResourceExhausted }![]u8 {
        return self.acquireClassForReactor(io, alloc, requested_len, false, 0) catch |err| switch (err) {
            error.CapacityUnavailable => error.ResourceExhausted,
            error.OutOfMemory => error.OutOfMemory,
        };
    }

    /// Reactor-side buffer acquisition with ordinary/protected partitioning and automatic
    /// Reactor capacity-return wake registration on temporary exhaustion.
    pub fn acquireClassForReactor(
        self: *BufferPool,
        io: std.Io,
        alloc: std.mem.Allocator,
        requested_len: usize,
        want_protected: bool,
        owner_id: usize,
    ) error{ OutOfMemory, CapacityUnavailable }![]u8 {
        if (requested_len == 0) return &.{};
        var to_free: [max_pending_returns][]u8 = undefined;

        self.mu.lockUncancelable(io);
        const drained = self.drainPendingReturnsLocked(&to_free);
        const rw = self.reactor_wake;
        const wctx = self.capacity_wake_ctx;
        const wfn = self.capacity_wake_fn;
        const choice = self.tryReserveSlotLocked(requested_len, want_protected, owner_id, true) orelse {
            self.mu.unlock(io);
            for (to_free[0..drained.free_n]) |b| alloc.free(b);
            self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);
            return error.CapacityUnavailable;
        };
        if (choice.cached_buf) |buf| {
            self.mu.unlock(io);
            for (to_free[0..drained.free_n]) |b| alloc.free(b);
            self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);
            return buf;
        }
        self.mu.unlock(io);
        for (to_free[0..drained.free_n]) |b| alloc.free(b);
        self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);

        const fresh = alloc.alloc(u8, choice.alloc_size) catch |err| {
            // Roll back reservation AND notify any capacity waiters registered while this slot was held!
            self.mu.lockUncancelable(io);
            var rb = self.drainPendingReturnsLocked(&to_free);
            std.debug.assert(self.live_buffers > 0);
            self.live_buffers -= 1;
            const released = self.releaseMetaByIdxLocked(choice.entry_idx);
            rb.wakes.merge(self.onBufferFreedLocked(released));
            const rb_rw = self.reactor_wake;
            const rb_ctx = self.capacity_wake_ctx;
            const rb_fn = self.capacity_wake_fn;
            self.mu.unlock(io);
            for (to_free[0..rb.free_n]) |b| alloc.free(b);
            self.fireReturnWakes(io, rb.wakes, rb_rw, rb_ctx, rb_fn);
            return err;
        };
        // Publish pointer lock-free into the already-reserved `live_entries[choice.entry_idx]` slot!
        self.live_entries[choice.entry_idx].ptr.store(@intFromPtr(fresh.ptr), .release);
        return fresh;
    }

    /// Bounded, single-lock retryable host acquisition (NEVER blocks on a second `pool.mu` lock
    /// on cache miss success OR OOM!).
    /// - `error.Busy`: `pool.mu` was contended (unlock wake armed on `HostWaker`).
    /// - `error.CapacityUnavailable`: pool temporarily saturated (exact capacity-return wake
    ///   atomically armed and rechecked under `pool.mu` before returning).
    /// - `error.OutOfMemory`: hard allocator / `Limits.max_tracked_memory` refusal (rolls back
    ///   non-blockingly and wakes any capacity waiter that raced against this reservation).
    pub fn tryAcquireClassOrArmWake(
        self: *BufferPool,
        io: std.Io,
        alloc: std.mem.Allocator,
        requested_len: usize,
        want_protected: bool,
        owner_id: usize,
    ) error{ Busy, OutOfMemory, CapacityUnavailable }![]u8 {
        if (requested_len == 0) return &.{};
        if (!self.mu.tryLockOrArmWake()) return error.Busy;

        var to_free: [max_pending_returns][]u8 = undefined;
        const drained = self.drainPendingReturnsLocked(&to_free);
        const rw = self.reactor_wake;
        const wctx = self.capacity_wake_ctx;
        const wfn = self.capacity_wake_fn;
        const choice = self.tryReserveSlotLocked(requested_len, want_protected, owner_id, false) orelse {
            self.mu.unlock(io);
            for (to_free[0..drained.free_n]) |b| alloc.free(b);
            self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);
            return error.CapacityUnavailable;
        };
        if (choice.cached_buf) |buf| {
            self.mu.unlock(io);
            for (to_free[0..drained.free_n]) |b| alloc.free(b);
            self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);
            return buf;
        }
        self.mu.unlock(io);
        for (to_free[0..drained.free_n]) |b| alloc.free(b);
        self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);

        const fresh = alloc.alloc(u8, choice.alloc_size) catch |err| {
            self.rollbackReservationNonBlocking(io, alloc, choice.entry_idx);
            return err;
        };
        // Lock-free pointer publication into the already-reserved metadata entry (zero second lock!).
        self.live_entries[choice.entry_idx].ptr.store(@intFromPtr(fresh.ptr), .release);
        return fresh;
    }

    pub fn tryAcquireOrArmWake(
        self: *BufferPool,
        io: std.Io,
        alloc: std.mem.Allocator,
        requested_len: usize,
    ) error{ Busy, OutOfMemory, CapacityUnavailable }![]u8 {
        return self.tryAcquireClassOrArmWake(io, alloc, requested_len, false, 0);
    }

    pub fn release(self: *BufferPool, io: std.Io, alloc: std.mem.Allocator, buf: []u8) void {
        if (buf.len == 0) return;
        var to_free: [max_pending_returns][]u8 = undefined;
        self.mu.lockUncancelable(io);
        var drained = self.drainPendingReturnsLocked(&to_free);
        std.debug.assert(self.live_buffers > 0);
        self.live_buffers -= 1;
        const released = self.unrecordLiveLocked(buf.ptr);
        self.cacheOrQueueFreeLocked(buf, &to_free, &drained.free_n);
        drained.wakes.merge(self.onBufferFreedLocked(released));
        const rw = self.reactor_wake;
        const wctx = self.capacity_wake_ctx;
        const wfn = self.capacity_wake_fn;
        self.mu.unlock(io);
        for (to_free[0..drained.free_n]) |b| alloc.free(b);
        self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);
    }

    /// Non-blocking host buffer release. Uses fast-path `tryLock`, falling back to a bounded
    /// lock-free return slot when `pool.mu` is contended so host threads never stall, while
    /// preserving zero-lost-wakeup capacity notification for both Reactor and `HostWaker`.
    pub fn releaseNonBlocking(self: *BufferPool, io: std.Io, alloc: std.mem.Allocator, buf: []u8) void {
        if (buf.len == 0) return;
        var to_free: [max_pending_returns][]u8 = undefined;
        if (self.mu.tryLock()) {
            var drained = self.drainPendingReturnsLocked(&to_free);
            std.debug.assert(self.live_buffers > 0);
            self.live_buffers -= 1;
            const released = self.unrecordLiveLocked(buf.ptr);
            self.cacheOrQueueFreeLocked(buf, &to_free, &drained.free_n);
            drained.wakes.merge(self.onBufferFreedLocked(released));
            const rw = self.reactor_wake;
            const wctx = self.capacity_wake_ctx;
            const wfn = self.capacity_wake_fn;
            self.mu.unlock(io);
            for (to_free[0..drained.free_n]) |b| alloc.free(b);
            self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);
            return;
        }

        // Contended path: deposit into a bounded lock-free return slot (at most `max_live_buffers <= 64`
        // buffers can ever be live simultaneously, so a free slot is guaranteed unless pool cap > 64).
        for (&self.pending_returns) |*slot| {
            if (slot.state.cmpxchgStrong(0, 1, .acquire, .monotonic) == null) {
                slot.is_oom_cancel = false;
                slot.entry_idx = 0;
                slot.ptr = buf.ptr;
                slot.len = buf.len;
                slot.state.store(2, .release);
                self.has_pending_returns.store(true, .seq_cst);
                // Dekker double-check: either acquire `pool.mu` now and fire wakes directly,
                // OR arm `wake_on_unlock` on `pool.mu` so the current holder fires `HostWaker`
                // on unlock AND wake the Reactor immediately to drain `pending_returns`.
                if (self.mu.tryLockOrArmWake()) {
                    const drained = self.drainPendingReturnsLocked(&to_free);
                    const rw = self.reactor_wake;
                    const wctx = self.capacity_wake_ctx;
                    const wfn = self.capacity_wake_fn;
                    self.mu.unlock(io);
                    for (to_free[0..drained.free_n]) |b| alloc.free(b);
                    self.fireReturnWakes(io, drained.wakes, rw, wctx, wfn);
                } else {
                    if (self.reactor_wake) |sig| sig.signal();
                }
                return;
            }
        }
        // Fallback only reachable if `max_live_buffers > max_pending_returns`.
        self.release(io, alloc, buf);
    }

    pub fn deinit(self: *BufferPool, alloc: std.mem.Allocator) void {
        var to_free: [max_pending_returns][]u8 = undefined;
        const drained = self.drainPendingReturnsLocked(&to_free);
        for (to_free[0..drained.free_n]) |b| alloc.free(b);
        var i: usize = 0;
        while (i < self.free_count) : (i += 1) {
            alloc.free(self.free_list[i]);
        }
        self.free_count = 0;
        var j: usize = 0;
        while (j < self.small_free_count) : (j += 1) {
            alloc.free(self.small_free_list[j]);
        }
        self.small_free_count = 0;
    }
};

/// Single slot in the bounded asynchronous operation table.
/// Generation and cancellation/completion status live in a SINGLE 64-bit atomic word:
///   - `0`: free slot
///   - `(gen << 2) | 0b00`: active, not canceled
///   - `(gen << 2) | 0b01`: active, cancel requested
///   - `(gen << 2) | 0b10`: completed (awaiting host drain; cannot be canceled or reused)
/// Packing generation and state in one word lets `cancelOpLockFree` perform a single
/// atomic CAS, eliminating load/store/load recycle races. Generations strictly increase
/// and never wrap; exhausted slots retire permanently.
pub const OpSlotMeta = struct {
    pub const state_active: u64 = 0b00;
    pub const state_canceled: u64 = 0b01;
    pub const state_completed: u64 = 0b10;
    pub const state_mask: u64 = 0b11;

    state: std.atomic.Value(u64) = .init(0),
    /// Monotonic generation counter for this slot (only mutated under table `mu`).
    next_gen: u48 = 1,
    /// Permanently set once `maxInt(u48)` has been issued so generation never wraps.
    exhausted: bool = false,

    pub inline fn pack(gen: u48, st: u64) u64 {
        return (@as(u64, gen) << 2) | st;
    }
};

pub const OpSlotTable = struct {
    pub const SlotFreedWakeFn = *const fn (ctx: ?*anyopaque, io: std.Io) void;

    mu: sync.WakeableMutex = .{},
    endpoint_tag: u64 = 1,
    slots: []OpSlotMeta = &.{},
    active_count: std.atomic.Value(usize) = .init(0),
    cancel_signals: std.atomic.Value(u64) = .init(0),
    /// Bitmask of slot lanes with registered host capacity-return interest (`slot_lane_*`).
    slot_wait_mask: std.atomic.Value(u8) = .init(0),
    /// Disjoint partition end offsets `[ordinary_end, protected_end, accept_conn_end, accept_stream_end, close_end, revoke_end]`.
    lane_ends: [6]u16 = .{ 0, 0, 0, 0, 0, 0 },
    on_slot_freed_ctx: ?*anyopaque = null,
    on_slot_freed_fn: ?SlotFreedWakeFn = null,

    pub fn init(alloc: std.mem.Allocator, capacity: u16) error{ OutOfMemory, ResourceExhausted }!OpSlotTable {
        const tag = try nextEndpointTag();
        const slots = try alloc.alloc(OpSlotMeta, capacity);
        for (slots) |*s| s.* = .{};
        return .{
            .endpoint_tag = tag,
            .slots = slots,
            .lane_ends = .{ capacity, capacity, capacity, capacity, capacity, capacity },
        };
    }

    pub fn configureLanes(
        self: *OpSlotTable,
        ordinary_end: u16,
        protected_end: u16,
        accept_conn_end: u16,
        accept_stream_end: u16,
        close_end: u16,
        revoke_end: u16,
        ctx: ?*anyopaque,
        wake_fn: ?SlotFreedWakeFn,
    ) void {
        self.lane_ends = .{ ordinary_end, protected_end, accept_conn_end, accept_stream_end, close_end, revoke_end };
        self.on_slot_freed_ctx = ctx;
        self.on_slot_freed_fn = wake_fn;
    }

    pub fn laneBitForIndex(self: *const OpSlotTable, idx: u16) u8 {
        if (idx < self.lane_ends[0]) return slot_lane_ordinary;
        if (idx < self.lane_ends[1]) return slot_lane_protected;
        if (idx < self.lane_ends[2]) return slot_lane_accept_conn;
        if (idx < self.lane_ends[3]) return slot_lane_accept_stream;
        if (idx < self.lane_ends[4]) return slot_lane_close;
        if (idx < self.lane_ends[5]) return slot_lane_revoke;
        return slot_lane_shutdown;
    }

    pub fn deinit(self: *OpSlotTable, alloc: std.mem.Allocator) void {
        if (self.slots.len > 0) {
            alloc.free(self.slots);
            self.slots = &.{};
        }
        self.active_count.store(0, .release);
        self.on_slot_freed_ctx = null;
        self.on_slot_freed_fn = null;
    }

    pub fn allocateSlot(self: *OpSlotTable, io: std.Io) ?OpId {
        return self.allocateSlotInRange(io, 0, self.slots.len);
    }

    const AllocScanResult = union(enum) {
        allocated: OpId,
        /// At least one non-exhausted slot is currently active/completed in this range.
        temporarily_full,
        /// Every slot in this range has permanently retired (`exhausted == true`) or range is empty.
        permanently_exhausted,
    };

    fn allocateSlotLocked(self: *OpSlotTable, start: usize, end: usize) AllocScanResult {
        const hi = @min(end, self.slots.len);
        if (start >= hi) return .permanently_exhausted;
        var any_non_exhausted = false;
        for (self.slots[start..hi], start..) |*s, idx| {
            if (!s.exhausted) any_non_exhausted = true;
            if (s.state.load(.acquire) == 0 and !s.exhausted) {
                const g = s.next_gen;
                if (g == std.math.maxInt(u48)) {
                    s.exhausted = true;
                } else {
                    s.next_gen = g + 1;
                }
                s.state.store(OpSlotMeta.pack(g, OpSlotMeta.state_active), .release);
                _ = self.active_count.fetchAdd(1, .monotonic);
                return .{ .allocated = .{
                    .index = @intCast(idx),
                    .gen = g,
                    .endpoint_tag = self.endpoint_tag,
                } };
            }
        }
        return if (any_non_exhausted) .temporarily_full else .permanently_exhausted;
    }

    pub fn allocateSlotInRange(self: *OpSlotTable, io: std.Io, start: usize, end: usize) ?OpId {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        return switch (self.allocateSlotLocked(start, end)) {
            .allocated => |id| id,
            .temporarily_full, .permanently_exhausted => null,
        };
    }

    /// Bounded, retryable host slot allocation with Dekker capacity-return registration:
    /// - `error.Busy`: `slots.mu` contended (unlock wake armed).
    /// - `error.CapacityUnavailable`: lane temporarily full; retry interest registered and
    ///   rechecked atomically against lock-free `releaseSlotWithWake` before returning.
    /// - `error.ResourceExhausted`: every slot in this lane permanently retired (hard refusal,
    ///   never arms a hopeless capacity wake).
    pub fn tryAllocateSlotInRange(
        self: *OpSlotTable,
        io: std.Io,
        start: usize,
        end: usize,
        lane_bit: u8,
    ) error{ Busy, CapacityUnavailable, ResourceExhausted }!OpId {
        if (!self.mu.tryLockOrArmWake()) return error.Busy;
        defer self.mu.unlock(io);
        switch (self.allocateSlotLocked(start, end)) {
            .allocated => |id| return id,
            .permanently_exhausted => return error.ResourceExhausted,
            .temporarily_full => {
                // Register capacity-return interest, then atomically recheck in case a
                // concurrent lock-free `releaseSlotWithWake` just freed a slot.
                _ = self.slot_wait_mask.fetchOr(lane_bit, .seq_cst);
                return switch (self.allocateSlotLocked(start, end)) {
                    .allocated => |id| id,
                    .permanently_exhausted => error.ResourceExhausted,
                    .temporarily_full => error.CapacityUnavailable,
                };
            },
        }
    }

    /// Atomically transition an active (or canceled) slot into `.state_completed`.
    /// The slot remains reserved until `releaseSlot` is called when the host drains
    /// (or drops on `deinit`) its completion event, preventing premature slot reuse
    /// and rejecting late `cancelOpLockFree` calls cleanly.
    pub fn markCompleted(self: *OpSlotTable, id: OpId) void {
        if (id.gen == 0 or id.endpoint_tag == 0 or id.endpoint_tag != self.endpoint_tag or id.index >= self.slots.len) return;
        const s = &self.slots[id.index];
        const target = OpSlotMeta.pack(id.gen, OpSlotMeta.state_completed);
        var cur = s.state.load(.acquire);
        while ((cur >> 2) == id.gen and (cur & OpSlotMeta.state_mask) != OpSlotMeta.state_completed) {
            if (s.state.cmpxchgWeak(cur, target, .acq_rel, .acquire)) |actual| {
                cur = actual;
            } else {
                return;
            }
        }
    }

    /// Strictly O(1), lock-free slot release via atomic CAS on the slot state word.
    /// Never acquires `slots.mu`, so `drainEvents` and submit rollbacks cannot block on slot allocation.
    pub fn releaseSlot(self: *OpSlotTable, id: OpId) void {
        self.releaseSlotInner(id, null);
    }

    /// Lock-free slot release that also fires any registered capacity-return `HostWaker`
    /// if a submission previously received `error.CapacityUnavailable` for this slot's lane.
    pub fn releaseSlotWithWake(self: *OpSlotTable, id: OpId, io: std.Io) void {
        self.releaseSlotInner(id, io);
    }

    fn releaseSlotInner(self: *OpSlotTable, id: OpId, maybe_io: ?std.Io) void {
        if (id.gen == 0 or id.endpoint_tag == 0 or id.endpoint_tag != self.endpoint_tag or id.index >= self.slots.len) return;
        const s = &self.slots[id.index];
        var cur = s.state.load(.acquire);
        while (cur != 0 and (cur >> 2) == id.gen) {
            if (s.state.cmpxchgWeak(cur, 0, .seq_cst, .acquire)) |actual| {
                cur = actual;
            } else {
                _ = self.active_count.fetchSub(1, .monotonic);
                if (maybe_io) |io| {
                    const lane_bit = self.laneBitForIndex(id.index);
                    if ((self.slot_wait_mask.load(.seq_cst) & lane_bit) != 0) {
                        const prev = self.slot_wait_mask.fetchAnd(~lane_bit, .acq_rel);
                        if ((prev & lane_bit) != 0) {
                            if (self.on_slot_freed_fn) |wfn| wfn(self.on_slot_freed_ctx, io);
                        }
                    }
                }
                return;
            }
        }
    }

    /// Strictly O(1), lock-free host cancellation via a single-word CAS over `(gen, state)`.
    /// Never acquires any Endpoint, Reactor, or slot-table mutex, never scans waiter lists,
    /// rejects cross-Endpoint `OpId` tags, and cannot corrupt a recycled slot under any
    /// thread interleaving.
    pub fn cancelOpLockFree(self: *const OpSlotTable, id: OpId, reactor_wake: *wake.WakeSignal) bool {
        return self.cancelOpLockFreeHooked(id, reactor_wake, null, null);
    }

    fn cancelOpLockFreeHooked(
        self: *const OpSlotTable,
        id: OpId,
        reactor_wake: *wake.WakeSignal,
        hook: ?*const fn (?*anyopaque) void,
        hook_ctx: ?*anyopaque,
    ) bool {
        if (id.gen == 0 or id.endpoint_tag == 0 or id.endpoint_tag != self.endpoint_tag or id.index >= self.slots.len) return false;
        const s = &self.slots[id.index];
        const expected = OpSlotMeta.pack(id.gen, OpSlotMeta.state_active);
        const desired = OpSlotMeta.pack(id.gen, OpSlotMeta.state_canceled);
        if (hook) |h| h(hook_ctx);
        if (s.state.cmpxchgStrong(expected, desired, .acq_rel, .acquire)) |_| {
            return false;
        }
        _ = @constCast(&self.cancel_signals).fetchAdd(1, .monotonic);
        reactor_wake.signal();
        return true;
    }

    pub fn isCanceled(self: *const OpSlotTable, id: OpId) bool {
        if (id.gen == 0 or id.endpoint_tag == 0 or id.endpoint_tag != self.endpoint_tag or id.index >= self.slots.len) return true;
        const s = &self.slots[id.index];
        const cur = s.state.load(.acquire);
        if ((cur >> 2) != id.gen) return true;
        return (cur & OpSlotMeta.state_mask) == OpSlotMeta.state_canceled;
    }
};

/// Bounded ring queue with coalescing `HostWaker` and reliable rearm semantics.
/// Reserves `reserved_lifecycle_events` slots exclusively for terminal lifecycle
/// completions (`revokePeer`, `shutdown`) so data bursts can never drop them.
pub fn EventRing(comptime EventType: type) type {
    return struct {
        const Self = @This();

        mu: sync.WakeableMutex = .{},
        buf: []EventType = &.{},
        reserved_headroom: usize = reserved_lifecycle_events,
        head: usize = 0,
        count: usize = 0,
        waker: ?HostWaker = null,
        waker_armed: bool = true,
        /// Set when a contended host lock unlocks and triggers a retry wakeup; forces
        /// the next `rearm` to return `false` once so a host cannot sleep past a retry.
        retry_wake_pending: bool = false,
        /// Number of `HostWaker.trigger()` invocations currently executing outside `self.mu`.
        /// `setWaker` waits for this count to reach 0 after replacing `self.waker` so host
        /// unregister (`setHostWaker(null)`) is a strict callback barrier before freeing `ctx`.
        test_push_cond: if (@import("builtin").is_test) sync.NotifyCond else void = if (@import("builtin").is_test) .{} else {},
        in_flight_wakes: usize = 0,
        waker_owner_tid: std.atomic.Value(u64) = .init(0),
        waker_barrier_cond: sync.NotifyCond = .{},
        waker_fires: std.atomic.Value(u64) = .init(0),
        /// Test-only hook invoked while holding `self.mu.inner` inside `invokeWakerWithBarrier`
        /// (after `w.trigger()` returns, right before `self.mu.inner.unlock(io)`).
        test_barrier_inner_hook_fn: ?*const fn (ctx: ?*anyopaque) void = null,
        test_barrier_inner_hook_ctx: ?*anyopaque = null,

        pub fn init(alloc: std.mem.Allocator, capacity: usize) !Self {
            std.debug.assert(capacity > reserved_lifecycle_events);
            const buf = try alloc.alloc(EventType, capacity);
            return .{ .buf = buf, .reserved_headroom = reserved_lifecycle_events };
        }

        /// Initialize a ring with exact 1-to-1 pre-reserved capacity (`reserved_headroom = 0`):
        /// every accepted operation holds a unique slot until its completion is drained,
        /// so `pushGuaranteed` can never overflow or drop a terminal event.
        pub fn initExact(alloc: std.mem.Allocator, capacity: usize) !Self {
            std.debug.assert(capacity > 0);
            const buf = try alloc.alloc(EventType, capacity);
            return .{ .buf = buf, .reserved_headroom = 0 };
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

        fn invokeWakerWithBarrierRaw(self: *Self, io: std.Io, w: HostWaker) void {
            const prev_tid = self.waker_owner_tid.swap(currentThreadIdU64(), .acq_rel);
            w.trigger();
            self.waker_owner_tid.store(prev_tid, .release);

            self.mu.inner.lockUncancelable(io);
            std.debug.assert(self.in_flight_wakes > 0);
            self.in_flight_wakes -= 1;
            if (self.in_flight_wakes == 0) {
                self.waker_barrier_cond.broadcast(io);
            }
            if (@import("builtin").is_test) {
                if (self.test_barrier_inner_hook_fn) |h| {
                    self.test_barrier_inner_hook_fn = null;
                    h(self.test_barrier_inner_hook_ctx);
                }
            }
            self.mu.inner.unlock(io);
        }

        fn invokeWakerWithBarrier(self: *Self, io: std.Io, w: HostWaker) void {
            self.invokeWakerWithBarrierRaw(io, w);
            // Dekker post-unlock check: if a host contender failed `tryLockOrArmWake()`
            // while `invokeWakerWithBarrierRaw` held `self.mu.inner`, wake it now!
            if (self.mu.wake_on_unlock.swap(false, .seq_cst)) {
                self.triggerRetryWake(io);
            }
        }

        /// Trigger the installed `HostWaker` (under the `in_flight_wakes` callback barrier)
        /// when a contended SDK lock releases after a host returned `error.Busy` / contended drain.
        /// Loops iteratively on post-unlock `wake_on_unlock` (zero stack recursion, zero lost wakes).
        pub fn triggerRetryWake(self: *Self, io: std.Io) void {
            while (true) {
                var wake_now: ?HostWaker = null;
                self.mu.inner.lockUncancelable(io);
                self.retry_wake_pending = true;
                if (self.waker) |w| {
                    self.waker_armed = false;
                    self.in_flight_wakes += 1;
                    wake_now = w;
                }
                self.mu.inner.unlock(io);

                if (wake_now) |w| {
                    _ = self.waker_fires.fetchAdd(1, .monotonic);
                    self.invokeWakerWithBarrierRaw(io, w);
                }
                if (!self.mu.wake_on_unlock.swap(false, .seq_cst)) break;
            }
        }

        /// Complete a waker trigger previously claimed under `self.mu` (via `pushGuaranteedLocked`).
        pub fn finishWakerTrigger(self: *Self, io: std.Io, w: HostWaker) void {
            _ = self.waker_fires.fetchAdd(1, .monotonic);
            self.invokeWakerWithBarrier(io, w);
        }

        /// Coalesced wakeup for non-blocking status observation (`tryRelayStatus` / `tryPathStatus`).
        /// Invokes `HostWaker` at most once per armed cycle strictly outside `self.mu`,
        /// avoiding redundant wakeups and re-entrancy while guaranteeing zero missed rechecks.
        pub fn triggerStatusWake(self: *Self, io: std.Io) void {
            var wake_now: ?HostWaker = null;
            self.mu.inner.lockUncancelable(io);
            if (self.waker_armed) {
                if (self.waker) |w| {
                    self.waker_armed = false;
                    self.in_flight_wakes += 1;
                    wake_now = w;
                }
            }
            self.mu.inner.unlock(io);

            if (wake_now) |w| {
                _ = self.waker_fires.fetchAdd(1, .monotonic);
                self.invokeWakerWithBarrier(io, w);
            }
        }

        /// Push an event while the caller ALREADY holds `self.mu`. Returns the `HostWaker`
        /// to invoke via `finishWakerTrigger` strictly AFTER releasing `self.mu`.
        pub fn pushGuaranteedLocked(self: *Self, event: EventType) ?HostWaker {
            const cap = self.buf.len;
            std.debug.assert(self.count < cap);
            const tail = (self.head + self.count) % cap;
            self.buf[tail] = event;
            self.count += 1;
            if (@import("builtin").is_test) self.test_push_cond.waiters.notifyAll();
            if (self.waker_armed) {
                if (self.waker) |w| {
                    self.waker_armed = false;
                    self.in_flight_wakes += 1;
                    return w;
                }
            }
            return null;
        }

        /// Install or unregister (`null`) the `HostWaker`.
        /// Strictly enforces a callback completion barrier: after replacing the old waker,
        /// waits until all in-flight invocations of the previous waker have returned (unless
        /// called re-entrantly from inside the waker callback itself), so freeing the old
        /// `waker.ctx` immediately after `setWaker(null)` is always safe.
        pub fn setWaker(self: *Self, io: std.Io, waker: ?HostWaker) void {
            var wake_now: ?HostWaker = null;
            const my_tid = currentThreadIdU64();

            self.mu.lockUncancelable(io);
            // Clear first so no concurrent `push` can pick up the old waker while we wait.
            self.waker = null;
            while (self.in_flight_wakes > 0 and self.waker_owner_tid.load(.acquire) != my_tid) {
                self.waker_barrier_cond.waitUncancelable(io, &self.mu);
            }
            self.waker = waker;
            if (waker != null and self.count > 0) {
                self.waker_armed = false;
                self.in_flight_wakes += 1;
                wake_now = waker;
            } else {
                self.waker_armed = true;
            }
            self.mu.unlock(io);

            if (wake_now) |w| {
                _ = self.waker_fires.fetchAdd(1, .monotonic);
                self.invokeWakerWithBarrier(io, w);
            }
        }

        /// Check if a non-lifecycle (data/stream) event currently fits without
        /// consuming the reserved lifecycle slots.
        pub fn hasDataSpace(self: *Self, io: std.Io) bool {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            if (self.buf.len <= self.reserved_headroom) return false;
            return self.count < (self.buf.len - self.reserved_headroom);
        }

        /// Push an event into the ring. When `is_lifecycle == false`, respects
        /// `reserved_headroom` so terminal lifecycle events always fit.
        /// Triggers `HostWaker` strictly OUTSIDE `self.mu` when armed.
        pub fn push(self: *Self, io: std.Io, event: EventType, is_lifecycle: bool) bool {
            var wake_now: ?HostWaker = null;
            self.mu.lockUncancelable(io);
            const cap = self.buf.len;
            const limit = if (is_lifecycle) cap else (if (cap > self.reserved_headroom) cap - self.reserved_headroom else 0);
            if (self.count >= limit) {
                self.mu.unlock(io);
                return false;
            }
            const tail = (self.head + self.count) % cap;
            self.buf[tail] = event;
            self.count += 1;
            if (@import("builtin").is_test) self.test_push_cond.waiters.notifyAll();
            if (self.waker_armed) {
                if (self.waker) |w| {
                    self.waker_armed = false;
                    self.in_flight_wakes += 1;
                    wake_now = w;
                }
            }
            self.mu.unlock(io);

            if (wake_now) |w| {
                _ = self.waker_fires.fetchAdd(1, .monotonic);
                self.invokeWakerWithBarrier(io, w);
            }
            return true;
        }

        /// Push a completion whose ring slot was pre-reserved at operation admission time.
        /// Asserts capacity invariant so no completion can ever be silently dropped.
        pub fn pushGuaranteed(self: *Self, io: std.Io, event: EventType) void {
            const ok = self.push(io, event, true);
            std.debug.assert(ok);
        }

        /// Drain up to `out.len` events. Atomically rearms `HostWaker` when the ring
        /// becomes empty so no event pushed concurrently can ever miss a host wakeup.
        pub fn drain(self: *Self, io: std.Io, out: []EventType) DrainResult {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            return self.drainLocked(out);
        }

        /// Bounded, non-blocking host drain. If `events.mu` is contended, arms a wake-on-unlock
        /// and returns `{ .count = 0, .has_more = false, .contended = true }` immediately without
        /// blocking so the host does not busy-spin and may sleep safely until woken on unlock.
        pub fn tryDrainOrArmWake(self: *Self, io: std.Io, out: []EventType) DrainResult {
            if (!self.mu.tryLockOrArmWake()) {
                return .{ .count = 0, .has_more = false, .contended = true };
            }
            defer self.mu.unlock(io);
            return self.drainLocked(out);
        }

        fn drainLocked(self: *Self, out: []EventType) DrainResult {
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
            return .{ .count = n, .has_more = has_more, .contended = false };
        }

        /// Explicitly rearm `HostWaker` before sleeping in `kqueue`/`epoll`.
        /// Returns `true` when it is safe to sleep: either the queue is empty with no pending
        /// retry wake (`waker_armed` set), OR `events.mu` is contended and an unlock wake has
        /// already been armed (`tryLockOrArmWake()`).
        /// Returns `false` ONLY when buffered events are ready right now (`count > 0`) or a
        /// retry wake already arrived (`retry_wake_pending`, cleared once), meaning the caller
        /// should perform work / retry without sleeping.
        pub fn rearm(self: *Self, io: std.Io) bool {
            self.mu.lockUncancelable(io);
            defer self.mu.unlock(io);
            return self.rearmLocked(null);
        }

        pub fn tryRearmOrArmWake(self: *Self, io: std.Io) bool {
            return self.tryRearmOrArmWakeWithStatus(io, null);
        }

        pub fn tryRearmOrArmWakeWithStatus(self: *Self, io: std.Io, status_dirty: ?*const std.atomic.Value(bool)) bool {
            if (!self.mu.tryLockOrArmWake()) return true;
            defer self.mu.unlock(io);
            return self.rearmLocked(status_dirty);
        }

        fn rearmLocked(self: *Self, status_dirty: ?*const std.atomic.Value(bool)) bool {
            if (self.retry_wake_pending) {
                self.retry_wake_pending = false;
                return false;
            }
            if (self.count == 0) {
                if (status_dirty) |sd| {
                    if (sd.load(.seq_cst)) return false;
                }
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
    table.releaseSlot(old_id);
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

test "P0-1: cancelOpLockFree single-word CAS defeats recycle interleaving, cross-Endpoint OpId, and gen exhaustion" {
    const io = std.testing.io;
    var w = try wake.WakeSignal.init();
    defer w.deinit();

    // 1. Exact recycle interleaving: pause stale cancel after initial check while slot 0
    //    is released and reallocated to a new op. Stale cancel MUST NOT cancel the new op.
    var tbl = try OpSlotTable.init(std.testing.allocator, 1);
    defer tbl.deinit(std.testing.allocator);
    const old_id = tbl.allocateSlot(io).?;

    const HookCtx = struct {
        io: std.Io,
        tbl: *OpSlotTable,
        old_id: OpId,
        new_id: ?OpId = null,
        fn recycle(raw: ?*anyopaque) void {
            const c: *@This() = @ptrCast(@alignCast(raw.?));
            c.tbl.releaseSlot(c.old_id);
            c.new_id = c.tbl.allocateSlot(c.io);
        }
    };
    var hctx = HookCtx{ .io = io, .tbl = &tbl, .old_id = old_id };
    const stale_res = tbl.cancelOpLockFreeHooked(old_id, &w, HookCtx.recycle, &hctx);
    const new_id = hctx.new_id.?;
    try std.testing.expect(!stale_res);
    try std.testing.expect(!tbl.isCanceled(new_id));
    tbl.releaseSlot(new_id);

    // 2. Cross-Endpoint OpId misdelivery: cancelling table B with an OpId from table A must fail.
    var tbl_a = try OpSlotTable.init(std.testing.allocator, 4);
    defer tbl_a.deinit(std.testing.allocator);
    var tbl_b = try OpSlotTable.init(std.testing.allocator, 4);
    defer tbl_b.deinit(std.testing.allocator);
    const id_a = tbl_a.allocateSlot(io).?;
    const id_b = tbl_b.allocateSlot(io).?;
    try std.testing.expect(!tbl_b.cancelOpLockFree(id_a, &w));
    try std.testing.expect(!tbl_b.isCanceled(id_b));

    // 3. Generation exhaustion: slot reaching max generation must retire permanently (never wrap to 1).
    var tbl_ex = try OpSlotTable.init(std.testing.allocator, 1);
    defer tbl_ex.deinit(std.testing.allocator);
    tbl_ex.slots[0].next_gen = std.math.maxInt(@TypeOf(tbl_ex.slots[0].next_gen));
    const last_id = tbl_ex.allocateSlot(io).?;
    tbl_ex.releaseSlot(last_id);
    try std.testing.expect(tbl_ex.allocateSlot(io) == null);
}

test "P0-1b: endpoint_tag rejects exhaustion without silent wraparound across active and destroyed endpoints" {
    const io = std.testing.io;
    var w = try wake.WakeSignal.init();
    defer w.deinit();

    // Save and restore global tag sequence so subsequent tests get fresh unique tags.
    const saved = process_endpoint_tag_seq.load(.acquire);
    defer process_endpoint_tag_seq.store(saved, .release);

    // Active endpoint `tbl_old` and destroyed endpoint `id_destroyed` both captured early tags.
    process_endpoint_tag_seq.store(0, .release);
    var tbl_old = try OpSlotTable.init(std.testing.allocator, 2);
    defer tbl_old.deinit(std.testing.allocator);
    const id_old = tbl_old.allocateSlot(io).?;

    var id_destroyed: OpId = undefined;
    {
        var tbl_dead = try OpSlotTable.init(std.testing.allocator, 2);
        defer tbl_dead.deinit(std.testing.allocator);
        id_destroyed = tbl_dead.allocateSlot(io).?;
    }

    // Jump sequence right to the last valid endpoint tag before exhaustion:
    // - allocating the last valid tag succeeds and stays distinct from old/destroyed tags,
    // - allocating past max MUST fail (`error.ResourceExhausted`), NEVER silently wrap to 1!
    const max_seq = std.math.maxInt(@TypeOf(tbl_old.endpoint_tag));
    process_endpoint_tag_seq.store(@intCast(max_seq - 1), .release);

    var tbl_last = try OpSlotTable.init(std.testing.allocator, 2);
    defer tbl_last.deinit(std.testing.allocator);
    const id_last = tbl_last.allocateSlot(io).?;
    try std.testing.expect(tbl_last.endpoint_tag != tbl_old.endpoint_tag);
    try std.testing.expect(!tbl_last.cancelOpLockFree(id_old, &w));
    try std.testing.expect(!tbl_last.cancelOpLockFree(id_destroyed, &w));
    try std.testing.expect(!tbl_last.isCanceled(id_last));

    // Past the maximum tag MUST return error.ResourceExhausted (zero silent wraparound!).
    try std.testing.expectError(error.ResourceExhausted, OpSlotTable.init(std.testing.allocator, 2));
}

test "M2-3b: EventRing inner.unlock in invokeWakerWithBarrier/triggerRetryWake does not lose armed contender wake" {
    const io = std.testing.io;
    var ring = try EventRing(u32).initExact(std.testing.allocator, 8);
    defer ring.deinit(std.testing.allocator);

    var wakes = std.atomic.Value(u32).init(0);
    const Waker = struct {
        fn wakeFn(raw: ?*anyopaque) void {
            const c: *std.atomic.Value(u32) = @ptrCast(@alignCast(raw.?));
            _ = c.fetchAdd(1, .acq_rel);
        }
    };
    ring.setWaker(io, .{ .ctx = &wakes, .wake_fn = Waker.wakeFn });

    const HookCtx = struct {
        io: std.Io,
        ring: *EventRing(u32),
        armed_contender: bool = false,
        fn contend(raw: ?*anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(raw.?));
            var out: [4]u32 = undefined;
            const dr = self.ring.tryDrainOrArmWake(self.io, &out);
            self.armed_contender = (dr.count == 0 and !dr.has_more and dr.contended);
        }
    };
    var hctx = HookCtx{ .io = io, .ring = &ring };
    ring.test_barrier_inner_hook_fn = HookCtx.contend;
    ring.test_barrier_inner_hook_ctx = &hctx;

    // 1. Contention during `push` -> `invokeWakerWithBarrier` holding `mu.inner`:
    ring.pushGuaranteed(io, 42);
    try std.testing.expect(hctx.armed_contender);
    // Releasing `mu.inner` MUST detect `wake_on_unlock` and fire wake #2 (ZERO lost wakeup!).
    try std.testing.expect(wakes.load(.acquire) >= 2);

    // 2. Contention during `triggerRetryWake` -> `invokeWakerWithBarrierRaw` holding `mu.inner`:
    const wakes_before_retry = wakes.load(.acquire);
    hctx.armed_contender = false;
    ring.test_barrier_inner_hook_fn = HookCtx.contend;
    ring.triggerRetryWake(io);
    try std.testing.expect(hctx.armed_contender);
    try std.testing.expect(wakes.load(.acquire) >= wakes_before_retry + 2);
}

test "S2.1: BufferPool partitions ordinary/protected capacity, enforces per-owner cap, and fires capacity-return wakes" {
    const io = std.testing.io;
    var tracker = budget.BudgetTracker.init(.{ .max_tracked_memory = 2 * 1024 * 1024 }, io);
    defer tracker.deinit(std.testing.allocator);
    var ba = budget.BudgetedAllocator{ .backing = std.testing.allocator, .tracker = &tracker };
    const alloc = ba.allocator();

    var rw = try wake.WakeSignal.init();
    defer rw.deinit();
    var host_wakes = std.atomic.Value(u32).init(0);
    const HostWake = struct {
        fn fire(raw: ?*anyopaque, _: std.Io) void {
            const c: *std.atomic.Value(u32) = @ptrCast(@alignCast(raw.?));
            _ = c.fetchAdd(1, .acq_rel);
        }
    };

    var pool = BufferPool{
        .max_live_buffers = 8,
        .protected_reserve = 4,
        .max_protected_per_owner = 2,
        .chunk_bytes = 16 * 1024,
        .small_chunk_bytes = 4 * 1024,
    };
    defer pool.deinit(alloc);
    pool.setCapacityWakes(io, &rw, &host_wakes, HostWake.fire);

    // 1. Ordinary writes saturate ordinary ceiling (4/4), leaving 4 protected buffers untouched.
    var ord: [4][]u8 = undefined;
    for (&ord) |*b| b.* = try pool.tryAcquireClassOrArmWake(io, alloc, 8192, false, 0);
    try std.testing.expectEqual(@as(usize, 4), pool.ordinary_live);
    try std.testing.expectEqual(@as(usize, 0), pool.protected_live);
    try std.testing.expectError(error.CapacityUnavailable, pool.tryAcquireClassOrArmWake(io, alloc, 128, false, 0));

    // 2. Owner A can claim at most 2 protected buffers (4 KiB small chunks); 3rd hits CapacityUnavailable
    //    (since ordinary is also full), while Owner B STILL claims 2 protected buffers!
    const pa1 = try pool.tryAcquireClassOrArmWake(io, alloc, 64, true, 0x100);
    const pa2 = try pool.tryAcquireClassOrArmWake(io, alloc, 64, true, 0x100);
    try std.testing.expectEqual(@as(usize, 4096), pa1.len);
    try std.testing.expectEqual(@as(usize, 4096), pa2.len);
    try std.testing.expectError(error.CapacityUnavailable, pool.tryAcquireClassOrArmWake(io, alloc, 64, true, 0x100));

    const pb1 = try pool.acquireClassForReactor(io, alloc, 64, true, 0x200);
    const pb2 = try pool.tryAcquireClassOrArmWake(io, alloc, 64, true, 0x200);
    try std.testing.expectEqual(@as(usize, 8), pool.live_buffers);

    // 3. Total-full Reactor read (`live_buffers == 8/8`) arms `reactor_total_wait`.
    //    Releasing Owner B's `pb2` wakes the total-full Reactor waiter (`rw`) WITHOUT spuriously
    //    waking Owner A's per-owner wait; releasing Owner A's `pa2` wakes Owner A's `host_wakes`!
    try std.testing.expectError(error.CapacityUnavailable, pool.acquireClassForReactor(io, alloc, 64, true, 0x200));
    const hw_before = host_wakes.load(.acquire);
    pool.releaseNonBlocking(io, alloc, pb2);
    try std.testing.expectEqual(hw_before, host_wakes.load(.acquire));
    try std.testing.expect(rw.pending.load(.acquire));
    pool.releaseNonBlocking(io, alloc, pa2);
    try std.testing.expect(host_wakes.load(.acquire) > hw_before);

    // 4. Releasing an ordinary buffer wakes armed ordinary host waiter cleanly.
    try std.testing.expectError(error.CapacityUnavailable, pool.tryAcquireClassOrArmWake(io, alloc, 128, false, 0));
    const hw_ord_before = host_wakes.load(.acquire);
    pool.releaseNonBlocking(io, alloc, ord[0]);
    try std.testing.expect(host_wakes.load(.acquire) > hw_ord_before);
    const ord_retry = try pool.tryAcquireClassOrArmWake(io, alloc, 128, false, 0);

    // Cleanup all buffers -> tracked memory drops back to 0 on deinit.
    pool.release(io, alloc, ord_retry);
    for (ord[1..]) |b| pool.release(io, alloc, b);
    pool.release(io, alloc, pa1);
    pool.release(io, alloc, pb1);
    pool.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 0), tracker.snapshot().tracked_memory_bytes);
}

test "S2.1: OpSlotTable distinguishes CapacityUnavailable vs retired ResourceExhausted and wakes on lock-free release" {
    const io = std.testing.io;
    var wakes = std.atomic.Value(u32).init(0);
    const SlotWake = struct {
        fn fire(raw: ?*anyopaque, _: std.Io) void {
            const c: *std.atomic.Value(u32) = @ptrCast(@alignCast(raw.?));
            _ = c.fetchAdd(1, .acq_rel);
        }
    };

    var tbl = try OpSlotTable.init(std.testing.allocator, 6);
    defer tbl.deinit(std.testing.allocator);
    // Lanes: ordinary [0..2), protected [2..4), accept_conn [4..4), accept_stream [4..4), close [4..6)
    tbl.configureLanes(2, 4, 4, 4, 6, 6, &wakes, SlotWake.fire);

    // Saturate ordinary lane [0..2) -> temporary CapacityUnavailable; protected [2..4) & close [4..6) still succeed!
    const o0 = try tbl.tryAllocateSlotInRange(io, 0, 2, slot_lane_ordinary);
    const o1 = try tbl.tryAllocateSlotInRange(io, 0, 2, slot_lane_ordinary);
    try std.testing.expectError(error.CapacityUnavailable, tbl.tryAllocateSlotInRange(io, 0, 2, slot_lane_ordinary));

    const p0 = try tbl.tryAllocateSlotInRange(io, 2, 4, slot_lane_protected);
    const c0 = try tbl.tryAllocateSlotInRange(io, 4, 6, slot_lane_close);

    // Releasing protected/close slots does NOT spuriously consume ordinary wait bit;
    // releasing ordinary slot o0 DOES fire capacity wake!
    const w0 = wakes.load(.acquire);
    tbl.releaseSlotWithWake(p0, io);
    try std.testing.expectEqual(w0, wakes.load(.acquire));
    tbl.releaseSlotWithWake(o0, io);
    try std.testing.expectEqual(w0 + 1, wakes.load(.acquire));

    // Retry ordinary allocation now succeeds.
    const o2 = try tbl.tryAllocateSlotInRange(io, 0, 2, slot_lane_ordinary);
    tbl.releaseSlotWithWake(o1, io);
    tbl.releaseSlotWithWake(o2, io);
    tbl.releaseSlotWithWake(c0, io);

    // Permanently retired lane returns hard `error.ResourceExhausted` (NOT `CapacityUnavailable`)!
    tbl.slots[4].exhausted = true;
    tbl.slots[5].exhausted = true;
    try std.testing.expectError(error.ResourceExhausted, tbl.tryAllocateSlotInRange(io, 4, 6, slot_lane_close));
    try std.testing.expectEqual(@as(u8, 0), tbl.slot_wait_mask.load(.acquire) & slot_lane_close);
}

test "S2.1 closure: BufferPool single-lock owner reserve, nonblocking cache-miss/OOM, OOM capacity wake, and anti-self-excitation" {
    const io = std.testing.io;
    var rw = try wake.WakeSignal.init();
    defer rw.deinit();
    var host_wakes = std.atomic.Value(u32).init(0);
    const HostWake = struct {
        fn fire(raw: ?*anyopaque, _: std.Io) void {
            const c: *std.atomic.Value(u32) = @ptrCast(@alignCast(raw.?));
            _ = c.fetchAdd(1, .acq_rel);
        }
    };

    // Custom gated allocator that pauses mid-alloc so we can deterministically test:
    //  1) concurrent same-owner reservation cap enforcement BEFORE alloc returns,
    //  2) host never blocks on a second `pool.mu` lock when another thread holds `pool.mu`
    //     across alloc return (BOTH success AND OOM!),
    //  3) OOM rollback on last slot wakes a registered capacity waiter with zero other traffic!
    const GatedAlloc = struct {
        backing: std.mem.Allocator,
        io: std.Io,
        entered: std.atomic.Value(bool) = .init(false),
        release_gate: std.atomic.Value(bool) = .init(false),
        fail_oom: std.atomic.Value(bool) = .init(false),

        fn allocator(self: *@This()) std.mem.Allocator {
            return .{
                .ptr = self,
                .vtable = &.{
                    .alloc = allocFn,
                    .resize = resizeFn,
                    .remap = remapFn,
                    .free = freeFn,
                },
            };
        }

        fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.entered.store(true, .release);
            while (!self.release_gate.load(.acquire)) {
                self.io.sleep(.fromMilliseconds(1), .awake) catch {};
            }
            if (self.fail_oom.load(.acquire)) return null;
            return self.backing.rawAlloc(len, alignment, ret_addr);
        }

        fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawResize(memory, alignment, new_len, ret_addr);
        }

        fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.backing.rawRemap(memory, alignment, new_len, ret_addr);
        }

        fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.backing.rawFree(memory, alignment, ret_addr);
        }
    };

    // --- Test A: Concurrent same-owner cap during alloc + zero second blocking lock on host (success & OOM) ---
    {
        var pool = BufferPool{
            .max_live_buffers = 4,
            .protected_reserve = 4,
            .max_protected_per_owner = 1,
            .chunk_bytes = 16 * 1024,
            .small_chunk_bytes = 4 * 1024,
        };
        defer pool.deinit(std.testing.allocator);
        pool.setCapacityWakes(io, &rw, &host_wakes, HostWake.fire);

        var ga = GatedAlloc{ .backing = std.testing.allocator, .io = io };
        var buf_res: ?[]u8 = null;
        var host_dt_us: i128 = 0;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn hostAcquire(p: *BufferPool, my_io: std.Io, a: std.mem.Allocator, out: *?[]u8, dt_out: *i128) void {
                const b = p.tryAcquireClassOrArmWake(my_io, a, 64, true, 0xAAA) catch return;
                out.* = b;
                dt_out.* = std.Io.Clock.awake.now(my_io).nanoseconds;
            }
        }.hostAcquire, .{ &pool, io, ga.allocator(), &buf_res, &host_dt_us });

        while (!ga.entered.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);

        // 1. While thread 1 is paused inside `alloc.alloc`, same-owner second acquire MUST ALREADY
        //    see `ownerProtectedCount == 1 >= max_protected_per_owner` (ordinaryCap == 0) -> CapacityUnavailable!
        try std.testing.expectError(
            error.CapacityUnavailable,
            pool.tryAcquireClassOrArmWake(io, std.testing.allocator, 64, true, 0xAAA),
        );

        // 2. Hold `pool.mu` for 80ms across the moment thread 1's `alloc.alloc` returns!
        //    Thread 1 MUST complete lock-free in < 20ms (ZERO second `pool.mu` lock!).
        pool.mu.lockUncancelable(io);
        const t_rel = std.Io.Clock.awake.now(io).nanoseconds;
        ga.release_gate.store(true, .release);
        try io.sleep(.fromMilliseconds(80), .awake);
        pool.mu.unlock(io);
        try g.await(io);

        try std.testing.expect(buf_res != null);
        try std.testing.expect(@divTrunc(host_dt_us - t_rel, std.time.ns_per_us) < 25_000);
        pool.release(io, std.testing.allocator, buf_res.?);
    }

    // --- Test B: Last-slot OOM rollback (BOTH host AND Reactor) wakes registered waiters with zero other traffic! ---
    {
        var pool = BufferPool{
            .max_live_buffers = 1,
            .protected_reserve = 0,
            .chunk_bytes = 4096,
            .small_chunk_bytes = 4096,
        };
        defer pool.deinit(std.testing.allocator);
        pool.setCapacityWakes(io, &rw, &host_wakes, HostWake.fire);

        // B1. Reactor last-slot alloc pauses -> host registers CapacityUnavailable -> Reactor OOMs -> HostWaker fires!
        var ga1 = GatedAlloc{ .backing = std.testing.allocator, .io = io, .fail_oom = .init(true) };
        var r_err: ?anyerror = null;
        var g: std.Io.Group = .init;
        try g.concurrent(io, struct {
            fn rAcq(p: *BufferPool, my_io: std.Io, a: std.mem.Allocator, out_e: *?anyerror) void {
                _ = p.acquireClassForReactor(my_io, a, 64, false, 0) catch |e| {
                    out_e.* = e;
                    return;
                };
            }
        }.rAcq, .{ &pool, io, ga1.allocator(), &r_err });
        while (!ga1.entered.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);

        try std.testing.expectError(error.CapacityUnavailable, pool.tryAcquireClassOrArmWake(io, std.testing.allocator, 64, false, 0));
        const hw0 = host_wakes.load(.acquire);
        ga1.release_gate.store(true, .release);
        try g.await(io);
        try std.testing.expectEqual(@as(?anyerror, error.OutOfMemory), r_err);
        try std.testing.expect(host_wakes.load(.acquire) > hw0);
        try std.testing.expectEqual(@as(usize, 0), pool.live_buffers);

        // B2. Host last-slot alloc pauses -> Reactor registers CapacityUnavailable -> host OOMs while
        //     `pool.mu` is held 80ms -> host returns OOM non-blockingly (<25ms) AND Reactor wake fires!
        var ga2 = GatedAlloc{ .backing = std.testing.allocator, .io = io, .fail_oom = .init(true) };
        var h_err: ?anyerror = null;
        var h_done_ns: i128 = 0;
        try g.concurrent(io, struct {
            fn hAcq(p: *BufferPool, my_io: std.Io, a: std.mem.Allocator, out_e: *?anyerror, done_ns: *i128) void {
                _ = p.tryAcquireClassOrArmWake(my_io, a, 64, false, 0) catch |e| {
                    out_e.* = e;
                    done_ns.* = std.Io.Clock.awake.now(my_io).nanoseconds;
                    return;
                };
            }
        }.hAcq, .{ &pool, io, ga2.allocator(), &h_err, &h_done_ns });
        while (!ga2.entered.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);

        rw.pending.store(false, .release);
        try std.testing.expectError(error.CapacityUnavailable, pool.acquireClassForReactor(io, std.testing.allocator, 64, false, 0));

        // Hold `pool.mu` across host OOM -> host takes deferred OOM rollback path without blocking!
        pool.mu.lockUncancelable(io);
        const t_oom = std.Io.Clock.awake.now(io).nanoseconds;
        ga2.release_gate.store(true, .release);
        try io.sleep(.fromMilliseconds(80), .awake);
        pool.mu.unlock(io);
        try g.await(io);
        try std.testing.expectEqual(@as(?anyerror, error.OutOfMemory), h_err);
        try std.testing.expect(@divTrunc(h_done_ns - t_oom, std.time.ns_per_us) < 25_000);
        try std.testing.expect(rw.pending.load(.acquire));

        // Next acquire drains the deferred OOM rollback cleanly and succeeds!
        const ok_buf = try pool.acquireClassForReactor(io, std.testing.allocator, 64, false, 0);
        pool.release(io, std.testing.allocator, ok_buf);
        try std.testing.expectEqual(@as(usize, 0), pool.live_buffers);
    }

    // --- Test C: Anti-self-excitation: Conn B repeated WANT_READ does NOT wake Conn A capped at per-owner limit! ---
    {
        var pool = BufferPool{
            .max_live_buffers = 6,
            .protected_reserve = 4,
            .max_protected_per_owner = 2,
            .chunk_bytes = 16 * 1024,
            .small_chunk_bytes = 4 * 1024,
        };
        defer pool.deinit(std.testing.allocator);
        pool.setCapacityWakes(io, &rw, &host_wakes, HostWake.fire);

        // Fill ordinary ceiling (2/2) + Conn A's protected cap (2/2) -> total live = 4/6.
        const o0 = try pool.tryAcquireClassOrArmWake(io, std.testing.allocator, 8192, false, 0);
        const o1 = try pool.tryAcquireClassOrArmWake(io, std.testing.allocator, 8192, false, 0);
        const a0 = try pool.tryAcquireClassOrArmWake(io, std.testing.allocator, 64, true, 0x100);
        const a1 = try pool.tryAcquireClassOrArmWake(io, std.testing.allocator, 64, true, 0x100);

        // Conn A registers BOTH host and Reactor per-owner waits.
        try std.testing.expectError(error.CapacityUnavailable, pool.tryAcquireClassOrArmWake(io, std.testing.allocator, 64, true, 0x100));
        try std.testing.expectError(error.CapacityUnavailable, pool.acquireClassForReactor(io, std.testing.allocator, 64, true, 0x100));

        // Conn B (0x200) repeatedly acquires & releases a protected buffer (20x WANT_READ):
        // MUST produce ZERO wakes for Conn A (no self-excitation / busy-spin)!
        const hw_before = host_wakes.load(.acquire);
        rw.pending.store(false, .release);
        for (0..20) |_| {
            const b_tmp = try pool.acquireClassForReactor(io, std.testing.allocator, 64, true, 0x200);
            pool.release(io, std.testing.allocator, b_tmp);
        }
        try std.testing.expectEqual(hw_before, host_wakes.load(.acquire));
        try std.testing.expect(!rw.pending.load(.acquire));

        // Now release ONE buffer belonging to Conn A -> BOTH host and Reactor wakes fire immediately!
        pool.releaseNonBlocking(io, std.testing.allocator, a0);
        try std.testing.expect(host_wakes.load(.acquire) > hw_before);
        try std.testing.expect(rw.pending.load(.acquire));

        pool.release(io, std.testing.allocator, a1);
        pool.release(io, std.testing.allocator, o0);
        pool.release(io, std.testing.allocator, o1);
    }
}
