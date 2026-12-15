// Single-writer Reactor command queue and phase-aware thread-ownership guard (RFC-0006).
// Zero heap allocation for synchronous callers: callers embed `CmdNode` on the stack,
// enqueue under a leaf mutex, wake the Reactor, and block until settled or closed.
// Host asynchronous APIs MUST NOT reuse blocking `submit` (`done_mu`); they enqueue onto
// the non-blocking bounded async inbox in `async_ops.zig` instead.
const std = @import("std");
const wake = @import("wake.zig");
const sync = @import("sync.zig");

pub const default_drain_batch_limit: usize = 32;

pub const ExecFn = *const fn (node: *CmdNode) void;

pub const CmdNode = struct {
    exec: ExecFn,
    next: ?*CmdNode = null,
    done_mu: std.Io.Mutex = .init,
    done_cond: sync.NotifyCond = .{},
    settled: bool = false,
    aborted_closing: bool = false,
    /// Optional diagnostic counter incremented on settlement to verify exact-once
    /// completion across concurrent `drainBatch` and `markStoppedAndAbortAll`.
    settle_counter: ?*std.atomic.Value(u32) = null,
};

pub fn currentThreadId() u64 {
    return @intCast(std.Thread.getCurrentId());
}

/// Phase-aware single-writer QUIC/SSL guard enforced in both Debug and ReleaseSafe builds:
/// - `.pre_init`: before Reactor startup (unpublished listener/client domain initialization).
/// - `.reactor_active`: handed off to the per-Endpoint Reactor; ONLY `owner_thread` may
///   mutate QUIC/SSL state. Any other thread triggers an immediate panic.
/// - `.post_stop`: after `group.cancel` joins the Reactor; teardown runs on the owning
///   lifecycle thread without any concurrent Reactor thread.
pub const WriterGuard = struct {
    pub const Phase = enum(u8) {
        pre_init = 0,
        reactor_active = 1,
        post_stop = 2,
    };

    phase: std.atomic.Value(u8) = .init(@backingInt(Phase.pre_init)),
    owner_thread: std.atomic.Value(u64) = .init(0),
    checked_calls: std.atomic.Value(u64) = .init(0),

    pub fn currentPhase(self: *const WriterGuard) Phase {
        return @fromBackingInt(@intCast(self.phase.load(.acquire)));
    }

    pub fn isActive(self: *const WriterGuard) bool {
        return self.currentPhase() == .reactor_active;
    }

    pub fn enter(self: *WriterGuard) void {
        self.owner_thread.store(currentThreadId(), .release);
        self.phase.store(@backingInt(Phase.reactor_active), .release);
    }

    pub fn leave(self: *WriterGuard) void {
        self.phase.store(@backingInt(Phase.post_stop), .release);
        self.owner_thread.store(0, .release);
    }

    pub fn isCurrentThread(self: *const WriterGuard) bool {
        if (!self.isActive()) return false;
        return self.owner_thread.load(.acquire) == currentThreadId();
    }

    pub fn assertWriter(self: *const WriterGuard) void {
        if (std.debug.runtime_safety) {
            switch (self.currentPhase()) {
                .reactor_active => {
                    const owner = self.owner_thread.load(.acquire);
                    const cur = currentThreadId();
                    if (owner != cur) {
                        @panic("octoii_net: QUIC/SSL state mutated outside owning Reactor thread (.reactor_active)");
                    }
                },
                .pre_init, .post_stop => {},
            }
            _ = @constCast(&self.checked_calls).fetchAdd(1, .monotonic);
        }
    }

    pub fn assertNotActive(self: *const WriterGuard) void {
        if (std.debug.runtime_safety) {
            if (self.isActive()) {
                @panic("octoii_net: init/teardown SSL path invoked while Reactor is active");
            }
        }
    }
};

pub const DrainBatchResult = struct {
    drained: usize,
    has_more: bool,
};

pub const Queue = struct {
    pub const State = enum(u8) {
        idle,
        starting,
        running,
        stopped,
    };

    mu: std.Io.Mutex = .init,
    state: State = .idle,
    head: ?*CmdNode = null,
    tail: ?*CmdNode = null,
    drained_count: std.atomic.Value(u64) = .init(0),
    /// Cumulative nanoseconds spent waiting in `submit` (queue wait + execution) for diagnostics.
    submit_wait_ns_total: std.atomic.Value(u64) = .init(0),
    submit_count: std.atomic.Value(u64) = .init(0),
    /// Cumulative nanoseconds spent inside `node.exec` on the Reactor thread for diagnostics.
    exec_ns_total: std.atomic.Value(u64) = .init(0),

    pub fn markStarting(self: *Queue, io: std.Io) void {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        if (self.state == .idle) {
            self.state = .starting;
        }
    }

    pub fn abortStart(self: *Queue, io: std.Io) void {
        self.mu.lockUncancelable(io);
        var list = self.head;
        if (self.state == .starting) {
            self.state = .idle;
            self.head = null;
            self.tail = null;
        } else {
            list = null;
        }
        self.mu.unlock(io);
        abortList(io, list);
    }

    pub fn markRunning(self: *Queue, io: std.Io) void {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        if (self.state == .starting or self.state == .idle) {
            self.state = .running;
        }
    }

    pub fn isActive(self: *Queue, io: std.Io) bool {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        return self.state == .starting or self.state == .running;
    }

    /// Submit a synchronous command to the owning Reactor thread and wait until executed
    /// or aborted by Reactor shutdown.
    ///
    /// - If called re-entrantly on the Reactor thread itself, executes inline and
    ///   returns `true` without touching the queue (prevents self-deadlock).
    /// - Returns `true` if `node.exec` ran; returns `false` if the Reactor is not
    ///   running (`.idle` or `.stopped`) or stopped before executing `node`.
    /// - Caller MUST NOT hold any engine or endpoint mutex while calling `submit`.
    /// - Non-blocking host async APIs MUST NOT call this function.
    pub fn submit(
        self: *Queue,
        io: std.Io,
        wake_sig: *wake.WakeSignal,
        guard: *const WriterGuard,
        node: *CmdNode,
    ) bool {
        if (guard.isCurrentThread()) {
            node.exec(node);
            node.settled = true;
            if (node.settle_counter) |ctr| _ = ctr.fetchAdd(1, .acq_rel);
            return true;
        }

        node.next = null;
        node.settled = false;
        node.aborted_closing = false;

        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        self.mu.lockUncancelable(io);
        if (self.state != .starting and self.state != .running) {
            self.mu.unlock(io);
            return false;
        }
        if (self.tail) |t| {
            t.next = node;
            self.tail = node;
        } else {
            self.head = node;
            self.tail = node;
        }
        self.mu.unlock(io);

        wake_sig.signal();

        node.done_mu.lockUncancelable(io);
        while (!node.settled) {
            node.done_cond.waitUncancelable(io, &node.done_mu);
        }
        const ok = !node.aborted_closing;
        node.done_mu.unlock(io);

        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        if (t1 >= t0) {
            _ = self.submit_wait_ns_total.fetchAdd(@intCast(@min(t1 - t0, std.math.maxInt(u64))), .monotonic);
        }
        _ = self.submit_count.fetchAdd(1, .monotonic);
        return ok;
    }

    /// Drain at most `max_batch` queued commands in strict FIFO order on the Reactor thread.
    /// Any remaining commands stay queued (`has_more == true`) so sockets, timers, and
    /// sibling streams are never starved by a command flood; the Reactor schedules an
    /// immediate continuation turn when `has_more == true`.
    ///
    /// Detached nodes are removed from `self.head..self.tail` BEFORE execution so each
    /// node is settled strictly ONCE — either here or by `markStoppedAndAbortAll`, never both.
    pub fn drainBatch(self: *Queue, io: std.Io, max_batch: usize) DrainBatchResult {
        const limit = @max(max_batch, 1);

        self.mu.lockUncancelable(io);
        const batch_head = self.head;
        var cur = batch_head;
        var taken: usize = 0;
        while (cur) |node| {
            taken += 1;
            const next = node.next;
            if (taken >= limit) {
                self.head = next;
                if (next == null) self.tail = null;
                node.next = null;
                break;
            }
            cur = next;
        } else {
            self.head = null;
            self.tail = null;
        }
        const has_more = (self.head != null);
        self.mu.unlock(io);

        var count: usize = 0;
        var run_node = batch_head;
        while (run_node) |node| {
            const next = node.next;
            node.next = null;
            const e0 = std.Io.Clock.awake.now(io).nanoseconds;
            node.exec(node);
            const e1 = std.Io.Clock.awake.now(io).nanoseconds;
            if (e1 >= e0) {
                _ = self.exec_ns_total.fetchAdd(@intCast(@min(e1 - e0, std.math.maxInt(u64))), .monotonic);
            }
            node.done_mu.lockUncancelable(io);
            node.settled = true;
            if (node.settle_counter) |ctr| _ = ctr.fetchAdd(1, .acq_rel);
            node.done_cond.broadcast(io);
            node.done_mu.unlock(io);
            count += 1;
            run_node = next;
        }
        if (count > 0) {
            _ = self.drained_count.fetchAdd(count, .monotonic);
        }
        return .{ .drained = count, .has_more = has_more };
    }

    /// Transition to `.stopped` and wake any remaining queued callers with `false`.
    /// Idempotent across both `reactorLoop` exit and `reactor.onGroupStopped`.
    pub fn markStoppedAndAbortAll(self: *Queue, io: std.Io) void {
        self.mu.lockUncancelable(io);
        self.state = .stopped;
        const list = self.head;
        self.head = null;
        self.tail = null;
        self.mu.unlock(io);
        abortList(io, list);
    }

    fn abortList(io: std.Io, head: ?*CmdNode) void {
        var cur = head;
        while (cur) |node| {
            const next = node.next;
            node.next = null;
            node.done_mu.lockUncancelable(io);
            node.aborted_closing = true;
            node.settled = true;
            if (node.settle_counter) |ctr| _ = ctr.fetchAdd(1, .acq_rel);
            node.done_cond.broadcast(io);
            node.done_mu.unlock(io);
            cur = next;
        }
    }
};

test "CmdQueue drainBatch preserves FIFO cap, phase transitions, and exact-once settlement on shutdown" {
    const io = std.testing.io;
    var w = try wake.WakeSignal.init();
    defer w.deinit();

    var q = Queue{};
    var guard = WriterGuard{};
    try std.testing.expectEqual(WriterGuard.Phase.pre_init, guard.currentPhase());

    q.markStarting(io);

    // Enqueue 10 commands BEFORE draining, then drain in batches of 3, and abort remaining 4 on stop.
    const Item = struct {
        node: CmdNode,
        idx: u32,
        order_log: *[10]u32,
        order_len: *usize,
        settle_ctr: std.atomic.Value(u32) = .init(0),
        ok: bool = false,
        fn exec(node: *CmdNode) void {
            const self: *@This() = @fieldParentPtr("node", node);
            self.order_log[self.order_len.*] = self.idx;
            self.order_len.* += 1;
        }
    };

    var order_log: [10]u32 = @splat(99);
    var order_len: usize = 0;
    var items: [10]Item = undefined;
    for (&items, 0..) |*it, i| {
        it.* = .{
            .node = .{ .exec = Item.exec },
            .idx = @intCast(i),
            .order_log = &order_log,
            .order_len = &order_len,
        };
        it.node.settle_counter = &it.settle_ctr;
    }

    // Spawn 10 submitter tasks concurrently (strictly FIFO relative to enqueue order).
    var grp: std.Io.Group = .init;
    for (&items) |*it| {
        try grp.concurrent(io, struct {
            fn go(my_io: std.Io, queue: *Queue, sig: *wake.WakeSignal, g: *const WriterGuard, item: *Item) void {
                item.ok = queue.submit(my_io, sig, g, &item.node);
            }
        }.go, .{ io, &q, &w, &guard, it });
    }

    // Wait until all 10 nodes are queued.
    for (0..200) |_| {
        q.mu.lockUncancelable(io);
        var queued: usize = 0;
        var p = q.head;
        while (p) |n| : (p = n.next) queued += 1;
        q.mu.unlock(io);
        if (queued == 10) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }

    guard.enter();
    try std.testing.expectEqual(WriterGuard.Phase.reactor_active, guard.currentPhase());
    q.markRunning(io);

    // Batch 1: drains 3, leaves 7 (`has_more == true`).
    const b1 = q.drainBatch(io, 3);
    try std.testing.expectEqual(@as(usize, 3), b1.drained);
    try std.testing.expect(b1.has_more);

    // Batch 2: drains 3, leaves 4 (`has_more == true`).
    const b2 = q.drainBatch(io, 3);
    try std.testing.expectEqual(@as(usize, 3), b2.drained);
    try std.testing.expect(b2.has_more);

    // Stop Reactor while 4 nodes remain queued: abort must settle all 4 exactly once!
    guard.leave();
    try std.testing.expectEqual(WriterGuard.Phase.post_stop, guard.currentPhase());
    q.markStoppedAndAbortAll(io);
    // Idempotent second stop must NOT double-settle any node.
    q.markStoppedAndAbortAll(io);

    try grp.await(io);

    try std.testing.expectEqual(@as(usize, 6), order_len);
    var ok_count: usize = 0;
    var aborted_count: usize = 0;
    for (&items) |*it| {
        try std.testing.expectEqual(@as(u32, 1), it.settle_ctr.load(.acquire));
        if (it.ok) ok_count += 1 else aborted_count += 1;
    }
    try std.testing.expectEqual(@as(usize, 6), ok_count);
    try std.testing.expectEqual(@as(usize, 4), aborted_count);

    // Subsequent submit after `.stopped` returns false immediately without blocking.
    var post = Item{
        .node = .{ .exec = Item.exec },
        .idx = 99,
        .order_log = &order_log,
        .order_len = &order_len,
    };
    try std.testing.expect(!q.submit(io, &w, &guard, &post.node));
}
