// Per-Endpoint synchronization, cancellation, owned runtime, and scheduling telemetry primitives.
const std = @import("std");
const wake = @import("wake.zig");

/// Per-engine scheduling & wake diagnostics snapshot (internal/experimental observability).
pub const EngineWakeStats = struct {
    turns: u64 = 0,
    empty_turns: u64 = 0,
    udp_rx_wakes: u64 = 0,
    control_wakes: u64 = 0,
    pong_wakes: u64 = 0,
    timeout_empty_wakes: u64 = 0,
    timeout_work_wakes: u64 = 0,
    cancel_wakes: u64 = 0,
    infinite_waits: u64 = 0,
    min_wait_ms: u32 = 0,
    max_wait_ms: u32 = 0,
    last_wait_ms: u32 = 0,
    ssl_timeout_infinite: u64 = 0,
    ssl_timeout_gt20ms: u64 = 0,
};

/// Endpoint-wide scheduling & wake diagnostics snapshot across all internal loops.
pub const ScheduleSnapshot = struct {
    reactor: EngineWakeStats = .{},
    client: EngineWakeStats = .{},
    listener: EngineWakeStats = .{},
    relay_link: EngineWakeStats = .{},
    sync_wait_timeouts: u64 = 0,
    cmd_submits: u64 = 0,
    cmd_submit_wait_ns: u64 = 0,
    cmd_exec_ns: u64 = 0,
};

pub const AtomicEngineWakeStats = struct {
    turns: std.atomic.Value(u64) = .init(0),
    empty_turns: std.atomic.Value(u64) = .init(0),
    udp_rx_wakes: std.atomic.Value(u64) = .init(0),
    control_wakes: std.atomic.Value(u64) = .init(0),
    pong_wakes: std.atomic.Value(u64) = .init(0),
    timeout_empty_wakes: std.atomic.Value(u64) = .init(0),
    timeout_work_wakes: std.atomic.Value(u64) = .init(0),
    cancel_wakes: std.atomic.Value(u64) = .init(0),
    infinite_waits: std.atomic.Value(u64) = .init(0),
    min_wait_ms: std.atomic.Value(u32) = .init(std.math.maxInt(u32)),
    max_wait_ms: std.atomic.Value(u32) = .init(0),
    last_wait_ms: std.atomic.Value(u32) = .init(0),
    ssl_timeout_infinite: std.atomic.Value(u64) = .init(0),
    ssl_timeout_gt20ms: std.atomic.Value(u64) = .init(0),

    pub fn recordWait(self: *AtomicEngineWakeStats, maybe_wait_ms: ?u32) void {
        const wait_ms = maybe_wait_ms orelse {
            _ = self.infinite_waits.fetchAdd(1, .monotonic);
            return;
        };
        self.last_wait_ms.store(wait_ms, .monotonic);
        var cur_min = self.min_wait_ms.load(.monotonic);
        while (wait_ms < cur_min) {
            if (self.min_wait_ms.cmpxchgWeak(cur_min, wait_ms, .monotonic, .monotonic)) |actual| {
                cur_min = actual;
            } else break;
        }
        var cur_max = self.max_wait_ms.load(.monotonic);
        while (wait_ms > cur_max) {
            if (self.max_wait_ms.cmpxchgWeak(cur_max, wait_ms, .monotonic, .monotonic)) |actual| {
                cur_max = actual;
            } else break;
        }
    }

    pub fn snapshot(self: *const AtomicEngineWakeStats) EngineWakeStats {
        const min_v = self.min_wait_ms.load(.monotonic);
        return .{
            .turns = self.turns.load(.monotonic),
            .empty_turns = self.empty_turns.load(.monotonic),
            .udp_rx_wakes = self.udp_rx_wakes.load(.monotonic),
            .control_wakes = self.control_wakes.load(.monotonic),
            .pong_wakes = self.pong_wakes.load(.monotonic),
            .timeout_empty_wakes = self.timeout_empty_wakes.load(.monotonic),
            .timeout_work_wakes = self.timeout_work_wakes.load(.monotonic),
            .cancel_wakes = self.cancel_wakes.load(.monotonic),
            .infinite_waits = self.infinite_waits.load(.monotonic),
            .min_wait_ms = if (min_v == std.math.maxInt(u32)) 0 else min_v,
            .max_wait_ms = self.max_wait_ms.load(.monotonic),
            .last_wait_ms = self.last_wait_ms.load(.monotonic),
            .ssl_timeout_infinite = self.ssl_timeout_infinite.load(.monotonic),
            .ssl_timeout_gt20ms = self.ssl_timeout_gt20ms.load(.monotonic),
        };
    }

    pub fn reset(self: *AtomicEngineWakeStats) void {
        self.turns.store(0, .monotonic);
        self.empty_turns.store(0, .monotonic);
        self.udp_rx_wakes.store(0, .monotonic);
        self.control_wakes.store(0, .monotonic);
        self.pong_wakes.store(0, .monotonic);
        self.timeout_empty_wakes.store(0, .monotonic);
        self.timeout_work_wakes.store(0, .monotonic);
        self.cancel_wakes.store(0, .monotonic);
        self.infinite_waits.store(0, .monotonic);
        self.min_wait_ms.store(std.math.maxInt(u32), .monotonic);
        self.max_wait_ms.store(0, .monotonic);
        self.last_wait_ms.store(0, .monotonic);
        self.ssl_timeout_infinite.store(0, .monotonic);
        self.ssl_timeout_gt20ms.store(0, .monotonic);
    }
};

/// Host-provided runtime facilities for `Endpoint.initWithRuntime`.
/// Borrowed until `Endpoint.deinit()` returns; never destroyed by the SDK.
pub const Runtime = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
};

/// Stable heap-allocated runtime owned exclusively by an `Endpoint` created via `Endpoint.init`.
pub const OwnedRuntime = struct {
    safe_alloc: std.heap.SafeAllocator,
    threaded: std.Io.Threaded,

    pub fn create(max_workers: u32) error{OutOfMemory}!*OwnedRuntime {
        const self = try std.heap.page_allocator.create(OwnedRuntime);
        errdefer std.heap.page_allocator.destroy(self);

        self.safe_alloc = std.heap.SafeAllocator.init(std.heap.page_allocator, .{});
        errdefer _ = self.safe_alloc.deinit();

        // Allow endpoint workers plus headroom for any internal test/callback concurrency.
        const limit = @max(max_workers, 2);
        self.threaded = std.Io.Threaded.init(self.safe_alloc.allocator(), .{
            .concurrent_limit = .limited(limit),
        });
        return self;
    }

    pub fn runtime(self: *OwnedRuntime) Runtime {
        return .{
            .allocator = self.safe_alloc.allocator(),
            .io = self.threaded.io(),
        };
    }

    pub fn destroy(self: *OwnedRuntime) void {
        self.threaded.deinit();
        const leaks = self.safe_alloc.deinit();
        std.debug.assert(leaks == 0);
        std.heap.page_allocator.destroy(self);
    }
};

/// Stack-allocated per-operation waiter backed by a sticky `std.Io.Event`.
/// Woken via `ev.set` without acquiring any Endpoint, listener, or client mutex,
/// eliminating periodic timeout polling and lock-holding cancellation broadcasts.
pub const SyncWaiter = struct {
    io: std.Io,
    ev: std.Io.Event = .unset,
    next: ?*SyncWaiter = null,
    in_list: bool = false,
};

/// Intrusive waiter list protected strictly by a tiny leaf `OsMutex` (never held across
/// OpenSSL, I/O, allocators, or any Endpoint/Reactor mutex).
pub const WaitList = struct {
    mu: wake.OsMutex = .{},
    head: ?*SyncWaiter = null,

    pub fn push(self: *WaitList, w: *SyncWaiter) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (w.in_list) return;
        w.next = self.head;
        self.head = w;
        w.in_list = true;
    }

    pub fn remove(self: *WaitList, w: *SyncWaiter) void {
        self.mu.lock();
        defer self.mu.unlock();
        if (!w.in_list) return;
        var link = &self.head;
        while (link.*) |node| {
            if (node == w) {
                link.* = node.next;
                w.next = null;
                w.in_list = false;
                return;
            }
            link = &node.next;
        }
        w.in_list = false;
    }

    pub fn notifyAll(self: *WaitList) void {
        self.mu.lock();
        defer self.mu.unlock();
        var cur = self.head;
        while (cur) |w| : (cur = w.next) {
            w.ev.set(w.io);
        }
    }
};

/// Per-token registration linking a `CancelToken` to a stack-allocated `SyncWaiter`
/// and optional Reactor `WakeSignal`.
/// Sync-path isolation: zero global shared buckets and zero scan across unrelated tokens;
/// each `CancelToken` owns its own leaf `OsMutex` + waiter head, so canceling token A
/// never contends with other tokens or acquires Endpoint/Reactor transport locks.
pub const CancelLink = struct {
    tok: ?*CancelToken = null,
    waiter: ?*SyncWaiter = null,
    reactor_wake: ?*wake.WakeSignal = null,
    next: ?*CancelLink = null,

    pub fn register(
        self: *CancelLink,
        tok_opt: ?*CancelToken,
        waiter: ?*SyncWaiter,
        reactor_wake: ?*wake.WakeSignal,
    ) void {
        const tok = tok_opt orelse return;
        self.* = .{
            .tok = tok,
            .waiter = waiter,
            .reactor_wake = reactor_wake,
            .next = null,
        };
        tok.mu.lock();
        self.next = tok.head;
        tok.head = self;
        const already = tok.canceled.load(.acquire);
        tok.mu.unlock();
        if (already) {
            if (waiter) |w| w.ev.set(w.io);
            if (reactor_wake) |rw| rw.signal();
        }
    }

    pub fn unregister(self: *CancelLink) void {
        const tok = self.tok orelse return;
        tok.mu.lock();
        var link = &tok.head;
        while (link.*) |node| {
            if (node == self) {
                link.* = node.next;
                self.next = null;
                break;
            }
            link = &node.next;
        }
        tok.mu.unlock();
        self.tok = null;
    }
};

/// Callback invoked outside a `WakeableMutex` on `unlock()` when a non-blocking
/// host contender previously observed lock contention and armed a retry wakeup.
pub const RetryWakeFn = *const fn (ctx: ?*anyopaque, io: std.Io) void;

/// `std.Io.Mutex` wrapper supporting bounded, retryable, wake-on-unlock host
/// acquisition (`tryLockOrArmWake`) with Dekker `seq_cst` ordering so an unlock
/// following a failed `tryLock` is guaranteed to trigger the registered `HostWaker`
/// retry callback without lost wakeups.
pub const WakeableMutex = struct {
    inner: std.Io.Mutex = .init,
    wake_on_unlock: std.atomic.Value(bool) = .init(false),
    wake_ctx: std.atomic.Value(?*anyopaque) = .init(null),
    wake_fn: std.atomic.Value(?RetryWakeFn) = .init(null),

    pub fn setRetryWake(self: *WakeableMutex, ctx: ?*anyopaque, f: ?RetryWakeFn) void {
        if (f == null) {
            self.wake_fn.store(null, .release);
            self.wake_ctx.store(null, .release);
        } else {
            self.wake_ctx.store(ctx, .release);
            self.wake_fn.store(f, .release);
        }
    }

    pub fn lockUncancelable(self: *WakeableMutex, io: std.Io) void {
        self.inner.lockUncancelable(io);
    }

    pub fn tryLock(self: *WakeableMutex) bool {
        return self.inner.tryLock();
    }

    pub fn tryLockOrArmWake(self: *WakeableMutex) bool {
        if (self.inner.tryLock()) return true;
        self.wake_on_unlock.store(true, .seq_cst);
        if (self.inner.tryLock()) {
            self.wake_on_unlock.store(false, .release);
            return true;
        }
        return false;
    }

    pub fn notifyPendingWaiters(self: *WakeableMutex, io: std.Io) void {
        if (self.wake_on_unlock.swap(false, .seq_cst)) {
            if (self.wake_fn.load(.acquire)) |f| {
                f(self.wake_ctx.load(.acquire), io);
            }
        }
    }

    pub fn unlock(self: *WakeableMutex, io: std.Io) void {
        self.inner.unlock(io);
        self.notifyPendingWaiters(io);
    }

    pub fn waitTimeoutCond(
        self: *WakeableMutex,
        io: std.Io,
        cond: *std.Io.Condition,
        timeout: std.Io.Timeout,
    ) error{ Canceled, Timeout }!void {
        self.notifyPendingWaiters(io);
        return cond.waitTimeout(io, &self.inner, timeout);
    }
};

/// Event-driven condition primitive replacing periodic `std.Io.Condition.waitTimeout` loops.
/// Supports zero-timeout idle waits, exact user deadlines, and per-token `CancelToken` wakes.
pub const NotifyCond = struct {
    waiters: WaitList = .{},
    /// Test-only hook signalled after a cancelable waiter and its token links are registered.
    test_wait_registered_ev: if (@import("builtin").is_test) ?*std.Io.Event else void = if (@import("builtin").is_test) null else {},

    pub fn broadcast(self: *NotifyCond, _: std.Io) void {
        self.waiters.notifyAll();
    }

    pub fn waitUncancelable(self: *NotifyCond, io: std.Io, mutex: anytype) void {
        var waiter = SyncWaiter{ .io = io };
        self.waiters.push(&waiter);
        mutex.unlock(io);
        waiter.ev.waitUncancelable(io);
        self.waiters.remove(&waiter);
        mutex.lockUncancelable(io);
    }

    /// Release `mutex`, sleep until `broadcast()`, `cancel_a`/`cancel_b`, `std.Io` cancel,
    /// or exact monotonic `deadline_ns` (`null` = infinite kernel wait), then re-acquire `mutex`.
    /// Returns `true` if the wait ended due to `deadline_ns` expiring.
    pub fn waitCancelable(
        self: *NotifyCond,
        io: std.Io,
        mutex: anytype,
        deadline_ns: ?i96,
        cancel_a: ?*CancelToken,
        cancel_b: ?*CancelToken,
        reactor_wake: ?*wake.WakeSignal,
        timeout_counter: ?*std.atomic.Value(u64),
    ) error{Canceled}!bool {
        var waiter = SyncWaiter{ .io = io };
        var link_a: CancelLink = .{};
        var link_b: CancelLink = .{};

        self.waiters.push(&waiter);
        link_a.register(cancel_a, &waiter, reactor_wake);
        link_b.register(cancel_b, &waiter, reactor_wake);
        if (@import("builtin").is_test) {
            if (self.test_wait_registered_ev) |ev| ev.set(io);
        }

        mutex.unlock(io);

        var timed_out = false;
        var io_canceled = false;
        if (deadline_ns) |dl| {
            waiter.ev.waitTimeout(io, .{
                .deadline = .{ .clock = .awake, .raw = .{ .nanoseconds = dl } },
            }) catch |err| switch (err) {
                error.Timeout => {
                    timed_out = true;
                    if (timeout_counter) |ctr| _ = ctr.fetchAdd(1, .monotonic);
                },
                error.Canceled => {
                    io_canceled = true;
                },
            };
        } else {
            waiter.ev.wait(io) catch |err| switch (err) {
                error.Canceled => {
                    io_canceled = true;
                },
            };
        }

        // Unlink under per-token / waiter-list leaf locks BEFORE stack unwind so any
        // concurrent `ev.set()` finishes cleanly before `waiter` is destroyed.
        link_b.unregister();
        link_a.unregister();
        self.waiters.remove(&waiter);

        mutex.lockUncancelable(io);
        if (io_canceled) return error.Canceled;
        return timed_out;
    }
};

/// Lightweight cooperative cancellation token for synchronous SDK operations.
/// Per-token synchronized (no global shared bucket, no Endpoint/Reactor transport locks):
/// canceling this token wakes only waiters attached to this token (`O(k)` in waiters on
/// this token) and never contends with unrelated tokens.
/// Do not move/copy a `CancelToken` by value while operations hold pointers to it.
pub const CancelToken = struct {
    canceled: std.atomic.Value(bool) = .init(false),
    mu: wake.OsMutex = .{},
    head: ?*CancelLink = null,

    pub fn cancel(self: *CancelToken) void {
        self.canceled.store(true, .seq_cst);
        self.mu.lock();
        defer self.mu.unlock();
        var cur = self.head;
        while (cur) |item| : (cur = item.next) {
            if (item.waiter) |w| w.ev.set(w.io);
            if (item.reactor_wake) |rw| rw.signal();
        }
    }

    pub fn isCanceled(self: *const CancelToken) bool {
        return self.canceled.load(.acquire);
    }
};

test "CancelToken.cancel() is isolated from 1024 unrelated active tokens and paused unrelated token lock" {
    const io = std.testing.io;

    const unrelated_n = 1024;
    const unrelated_toks = try std.testing.allocator.alloc(CancelToken, unrelated_n);
    defer std.testing.allocator.free(unrelated_toks);
    const unrelated_waiters = try std.testing.allocator.alloc(SyncWaiter, unrelated_n);
    defer std.testing.allocator.free(unrelated_waiters);
    const unrelated_links = try std.testing.allocator.alloc(CancelLink, unrelated_n);
    defer std.testing.allocator.free(unrelated_links);

    for (0..unrelated_n) |i| {
        unrelated_toks[i] = .{};
        unrelated_waiters[i] = .{ .io = io };
        unrelated_links[i] = .{};
        unrelated_links[i].register(&unrelated_toks[i], &unrelated_waiters[i], null);
    }
    defer for (0..unrelated_n) |i| {
        unrelated_links[i].unregister();
    };

    var paused_entered = std.atomic.Value(bool).init(false);
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    try g.concurrent(io, struct {
        fn pauseUnrelated(my_io: std.Io, tok: *CancelToken, entered: *std.atomic.Value(bool)) void {
            tok.mu.lock();
            defer tok.mu.unlock();
            entered.store(true, .release);
            my_io.sleep(.fromMilliseconds(150), .awake) catch {};
        }
    }.pauseUnrelated, .{ io, &unrelated_toks[0], &paused_entered });

    while (!paused_entered.load(.acquire)) {
        try io.sleep(.fromMilliseconds(1), .awake);
    }

    var target_tok = CancelToken{};
    var target_waiter = SyncWaiter{ .io = io };
    var target_link = CancelLink{};
    target_link.register(&target_tok, &target_waiter, null);
    defer target_link.unregister();

    var woken = std.atomic.Value(bool).init(false);
    try g.concurrent(io, struct {
        fn waitTarget(my_io: std.Io, w: *SyncWaiter, flag: *std.atomic.Value(bool)) void {
            w.ev.wait(my_io) catch {};
            flag.store(true, .release);
        }
    }.waitTarget, .{ io, &target_waiter, &woken });

    try io.sleep(.fromMilliseconds(5), .awake);
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    target_tok.cancel();
    const t1 = std.Io.Clock.awake.now(io).nanoseconds;
    const cancel_us = @divTrunc(t1 - t0, std.time.ns_per_us);

    while (!woken.load(.acquire)) {
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    const wake_us = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_us);
    try std.testing.expect(cancel_us < 5_000);
    try std.testing.expect(wake_us < 50_000);

    try std.testing.expect(!unrelated_toks[0].isCanceled());
    try std.testing.expect(!unrelated_toks[unrelated_n - 1].isCanceled());
    try g.await(io);
}

/// Bounded lock-free snapshot box for plain value types (`T` must contain no borrowed pointers).
/// - Readers (`tryRead`) NEVER acquire any mutex, NEVER block, perform only atomic word reads
///   guarded by an even/odd sequence counter (seqlock), and return `error.Busy` after a strictly
///   bounded retry budget (`max_read_tries`) if a writer is concurrently mid-publish.
/// - Writers (`publish`) serialize via an internal leaf `std.Io.Mutex` held only across a few
///   nanoseconds of atomic word stores (never nested with any other lock) and return `true`
///   strictly when the published value actually changed (ignoring struct padding via `std.meta.eql`).
pub fn SeqBox(comptime T: type, comptime default_value: T) type {
    const byte_len = @sizeOf(T);
    const word_count = (byte_len + @sizeOf(u64) - 1) / @sizeOf(u64);
    return struct {
        const Self = @This();
        pub const max_read_tries: usize = 4;

        write_mu: std.Io.Mutex = .init,
        seq: std.atomic.Value(u64) = .init(0),
        words: [word_count]std.atomic.Value(u64) = @splat(.init(0)),
        has_value: std.atomic.Value(bool) = .init(false),
        last_value: T = default_value,
        last_initialized: bool = false,

        /// Publish a new snapshot. Returns `true` iff the value changed from the last published
        /// snapshot (allowing callers to suppress redundant wakeups).
        pub fn publish(self: *Self, io: std.Io, value: T) bool {
            self.write_mu.lockUncancelable(io);
            defer self.write_mu.unlock(io);

            if (self.last_initialized and std.meta.eql(self.last_value, value)) {
                return false;
            }
            var raw: [word_count]u64 = @splat(0);
            if (byte_len > 0) {
                const src = std.mem.asBytes(&value);
                const dst = std.mem.sliceAsBytes(&raw)[0..byte_len];
                @memcpy(dst, src);
            }

            const s0 = self.seq.load(.monotonic);
            std.debug.assert((s0 & 1) == 0);
            self.seq.store(s0 + 1, .release);
            for (0..word_count) |i| {
                self.words[i].store(raw[i], .release);
            }
            self.has_value.store(true, .release);
            self.seq.store(s0 + 2, .release);

            self.last_value = value;
            self.last_initialized = true;
            return true;
        }

        /// Bounded non-blocking lock-free read. Never waits on any lock.
        /// Returns `error.Busy` only when a writer is actively publishing across all `max_read_tries`.
        pub fn tryRead(self: *const Self) error{Busy}!T {
            var attempt: usize = 0;
            while (attempt < max_read_tries) : (attempt += 1) {
                const s1 = self.seq.load(.acquire);
                if ((s1 & 1) != 0) {
                    std.atomic.spinLoopHint();
                    continue;
                }
                if (s1 == 0 and !self.has_value.load(.acquire)) {
                    return default_value;
                }
                var raw: [word_count]u64 = @splat(0);
                for (0..word_count) |i| {
                    raw[i] = self.words[i].load(.acquire);
                }
                const s2 = self.seq.load(.acquire);
                if (s1 == s2) {
                    var out: T = undefined;
                    if (byte_len > 0) {
                        @memcpy(std.mem.asBytes(&out), std.mem.sliceAsBytes(&raw)[0..byte_len]);
                    }
                    return out;
                }
                std.atomic.spinLoopHint();
            }
            return error.Busy;
        }
    };
}

test "SeqBox publishes atomically, deduplicates unchanged values, and returns Busy under odd-seq contention" {
    const io = std.testing.io;
    const Snap = struct {
        phase: u8,
        gen: u64,
        rtt: ?u64,
    };
    var box = SeqBox(?Snap, null){};

    // Default read before any publish returns `null`.
    try std.testing.expectEqual(@as(?Snap, null), try box.tryRead());

    // First publish returns true; duplicate publish returns false (no spurious wake).
    const s1 = Snap{ .phase = 1, .gen = 7, .rtt = 1234 };
    try std.testing.expect(box.publish(io, s1));
    try std.testing.expect(!box.publish(io, s1));
    try std.testing.expectEqual(@as(?Snap, s1), try box.tryRead());

    // Changed value returns true and is immediately visible lock-free.
    const s2 = Snap{ .phase = 2, .gen = 8, .rtt = null };
    try std.testing.expect(box.publish(io, s2));
    try std.testing.expectEqual(@as(?Snap, s2), try box.tryRead());

    // Publishing null clears cleanly and deduplicates repeated null.
    try std.testing.expect(box.publish(io, null));
    try std.testing.expect(!box.publish(io, null));
    try std.testing.expectEqual(@as(?Snap, null), try box.tryRead());

    // Simulated mid-publish odd sequence returns `error.Busy` strictly within bounded tries.
    const cur = box.seq.load(.acquire);
    box.seq.store(cur + 1, .release);
    try std.testing.expectError(error.Busy, box.tryRead());
    box.seq.store(cur + 2, .release);
    try std.testing.expectEqual(@as(?Snap, null), try box.tryRead());
}
