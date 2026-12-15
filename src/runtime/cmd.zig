// Single-writer Reactor command queue and thread-ownership guard (RFC-0006).
// Zero heap allocation for synchronous callers: callers embed `CmdNode` on the stack,
// enqueue under a leaf mutex, wake the Reactor, and block until settled or closed.
const std = @import("std");
const wake = @import("wake.zig");
const sync = @import("sync.zig");

pub const ExecFn = *const fn (node: *CmdNode) void;

pub const CmdNode = struct {
    exec: ExecFn,
    next: ?*CmdNode = null,
    done_mu: std.Io.Mutex = .init,
    done_cond: sync.NotifyCond = .{},
    settled: bool = false,
    aborted_closing: bool = false,
};

pub fn currentThreadId() u64 {
    return @intCast(std.Thread.getCurrentId());
}

/// Enforces single-writer QUIC/SSL execution in both Debug and ReleaseSafe builds.
/// While the per-Endpoint Reactor is active, ONLY the owning Reactor thread may
/// mutate QUIC/SSL state. Before Reactor start and after `group.cancel` join,
/// `active` is false so init/teardown may run on the owning lifecycle thread.
pub const WriterGuard = struct {
    active: std.atomic.Value(bool) = .init(false),
    owner_thread: std.atomic.Value(u64) = .init(0),
    checked_calls: std.atomic.Value(u64) = .init(0),

    pub fn enter(self: *WriterGuard) void {
        self.owner_thread.store(currentThreadId(), .release);
        self.active.store(true, .release);
    }

    pub fn leave(self: *WriterGuard) void {
        self.active.store(false, .release);
        self.owner_thread.store(0, .release);
    }

    pub fn isCurrentThread(self: *const WriterGuard) bool {
        if (!self.active.load(.acquire)) return false;
        return self.owner_thread.load(.acquire) == currentThreadId();
    }

    pub fn assertWriter(self: *const WriterGuard) void {
        if (std.debug.runtime_safety) {
            if (self.active.load(.acquire)) {
                const owner = self.owner_thread.load(.acquire);
                const cur = currentThreadId();
                if (owner != cur) {
                    @panic("octoii_net: QUIC/SSL state mutated outside owning Reactor thread");
                }
            }
            // Note: cast away const only for diagnostic counter increment.
            _ = @constCast(&self.checked_calls).fetchAdd(1, .monotonic);
        }
    }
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

    /// Submit a command to the owning Reactor thread and wait until executed or
    /// aborted by Reactor shutdown.
    ///
    /// - If called re-entrantly on the Reactor thread itself, executes inline and
    ///   returns `true` without touching the queue (prevents self-deadlock).
    /// - Returns `true` if `node.exec` ran; returns `false` if the Reactor is not
    ///   running (`.idle` or `.stopped`) or stopped before executing `node`.
    /// - Caller MUST NOT hold any engine or endpoint mutex while calling `submit`.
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
            return true;
        }

        node.next = null;
        node.settled = false;
        node.aborted_closing = false;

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
        return ok;
    }

    /// Drain all currently queued commands in FIFO order on the Reactor thread.
    /// Returns the number of commands executed.
    pub fn drain(self: *Queue, io: std.Io) usize {
        self.mu.lockUncancelable(io);
        var cur = self.head;
        self.head = null;
        self.tail = null;
        self.mu.unlock(io);

        var count: usize = 0;
        while (cur) |node| {
            const next = node.next;
            node.next = null;
            node.exec(node);
            node.done_mu.lockUncancelable(io);
            node.settled = true;
            node.done_cond.broadcast(io);
            node.done_mu.unlock(io);
            count += 1;
            cur = next;
        }
        if (count > 0) {
            _ = self.drained_count.fetchAdd(count, .monotonic);
        }
        return count;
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
            node.done_cond.broadcast(io);
            node.done_mu.unlock(io);
            cur = next;
        }
    }
};

test "CmdQueue executes submitted commands on owning Reactor thread in FIFO order and aborts on stop" {
    const io = std.testing.io;
    var w = try wake.WakeSignal.init();
    defer w.deinit();

    var q = Queue{};
    var guard = WriterGuard{};
    var stop_flag = std.atomic.Value(bool).init(false);
    var reactor_tid = std.atomic.Value(u64).init(0);

    q.markStarting(io);

    const Worker = struct {
        io: std.Io,
        w: *wake.WakeSignal,
        q: *Queue,
        guard: *WriterGuard,
        stop: *std.atomic.Value(bool),
        tid: *std.atomic.Value(u64),
        fn run(self: *@This()) void {
            self.tid.store(currentThreadId(), .release);
            self.guard.enter();
            self.q.markRunning(self.io);
            defer {
                self.q.markStoppedAndAbortAll(self.io);
                self.guard.leave();
            }
            while (!self.stop.load(.acquire)) {
                if (self.q.drain(self.io) > 0) continue;
                _ = self.w.waitControl(self.io, 100);
            }
        }
    };

    var worker = Worker{
        .io = io,
        .w = &w,
        .q = &q,
        .guard = &guard,
        .stop = &stop_flag,
        .tid = &reactor_tid,
    };
    var grp: std.Io.Group = .init;
    try grp.concurrent(io, Worker.run, .{&worker});

    const AddOp = struct {
        node: CmdNode,
        guard: *const WriterGuard,
        acc: *u64,
        add: u64,
        ran_tid: u64 = 0,
        fn exec(node: *CmdNode) void {
            const self: *@This() = @fieldParentPtr("node", node);
            self.guard.assertWriter();
            self.ran_tid = currentThreadId();
            self.acc.* += self.add;
        }
    };

    var acc: u64 = 0;
    var i: u64 = 1;
    while (i <= 8) : (i += 1) {
        var op = AddOp{
            .node = .{ .exec = AddOp.exec },
            .guard = &guard,
            .acc = &acc,
            .add = i,
        };
        try std.testing.expect(q.submit(io, &w, &guard, &op.node));
        try std.testing.expectEqual(reactor_tid.load(.acquire), op.ran_tid);
    }
    try std.testing.expectEqual(@as(u64, 36), acc);

    stop_flag.store(true, .release);
    w.signal();
    grp.await(io) catch {};

    // After Reactor stops, submit returns false immediately without hanging.
    var after = AddOp{
        .node = .{ .exec = AddOp.exec },
        .guard = &guard,
        .acc = &acc,
        .add = 100,
    };
    try std.testing.expect(!q.submit(io, &w, &guard, &after.node));
    try std.testing.expectEqual(@as(u64, 36), acc);
}
