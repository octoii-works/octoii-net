//! RFC-0009 S3 + S2.1 Deterministic Capacity-Return, Cancellation, and Revocation Replay.
//!
//! ## Production vs. Simulated Boundary
//! - **Production code executed directly (zero duplicate state machines)**:
//!   - `runtime/async_ops.zig` (`BufferPool`, `OpSlotTable`, `EventRing`, `OpId`, `HostWaker`,
//!     `tryAcquireClassOrArmWake`, `acquireClassForReactor`, `release`, `releaseNonBlocking`,
//!     `tryAllocateSlotInRange`, `cancelOpLockFree`, `markCompleted`, `releaseSlotWithWake`,
//!     `pushGuaranteed`, `tryDrainOrArmWake`, `rearmWaker`)
//!   - `runtime/budget.zig` (`BudgetTracker`, `BudgetedAllocator`, `Limits`)
//!   - `runtime/wake.zig` (`WakeSignal`)
//!   - `peer_address.zig` (`PeerAddress` UTC expiry, encode/decode)
//! - **Simulated environment only**:
//!   - `VirtualClock`, bounded `(at_ns, seq)` `EventQueue`, `TraceRecorder`, `ZeroProgressGuard`,
//!     simulated per-connection/per-peer metadata (revocation fence & 4 KiB initial-read counter),
//!     and simulated host loop waking ONLY on `HostWaker` notifications (zero polling timers).
const std = @import("std");
const engine = @import("engine.zig");
const async_ops = @import("../runtime/async_ops.zig");
const budget = @import("../runtime/budget.zig");
const wake = @import("../runtime/wake.zig");
const identity = @import("../identity.zig");
const peer_address = @import("../peer_address.zig");

const VirtualClock = engine.VirtualClock;
const TraceRecorder = engine.TraceRecorder;
const ZeroProgressGuard = engine.ZeroProgressGuard;

pub const ns_per_ms = engine.ns_per_ms;
pub const ns_per_s = engine.ns_per_s;

pub const CapTraceTag = enum(u16) {
    submit_accepted = 101,
    submit_capacity_unavail = 102,
    submit_oom = 103,
    cancel_requested = 104,
    op_settled = 105,
    op_drained = 106,
    buf_released = 107,
    host_waker_fired = 108,
    peer_revoked = 109,
    peer_reenrolled = 110,
    revoked_publish_fenced = 111,
    candidate_expiry_checked = 112,
    want_read_cycle = 113,
    shutdown = 114,
};

pub const LaneKind = enum(u8) {
    ordinary,
    protected,
    accept_conn,
    accept_stream,
    close,
    revoke,
    shutdown,
};

pub const SimCompletion = struct {
    op_id: async_ops.OpId,
    peer_idx: u8,
    owner_id: usize,
    start_rev_seq: u64,
    lane: LaneKind,
    canceled: bool,
    revoked: bool,
    buf: []u8 = &.{},
    read_bytes: usize = 0,
};

pub const CapEvent = union(enum) {
    submit_op: struct {
        tag: u32,
        peer_idx: u8,
        owner_id: usize,
        lane: LaneKind,
        buf_bytes: usize,
        is_initial_read: bool = false,
        complete_after_ms: u32 = 10,
    },
    cancel_tag: u32,
    complete_tag: u32,
    release_held_buf: u32,
    drain_host: usize,
    revoke_peer: u8,
    reenroll_peer: u8,
    /// Simulate another connection repeatedly hitting WANT_READ (acquire+release protected buffer).
    want_read_burst: struct {
        owner_id: usize,
        cycles: u16,
    },
    check_peer_address_expiry: struct {
        expires_at_unix_s: u64,
        virtual_utc_s: u64,
        expect_valid: bool,
    },
    shutdown,
};

pub const CapFaultInjection = struct {
    /// Bypass drain-time revocation-epoch fencing (ONLY for negative-control testing).
    bypass_drain_epoch_fence: bool = false,
};

/// Independent Simulation-Layer Audit Observer for S2.1 capacity & revocation replay.
/// Tracks its own peer revocation/epoch truth independently of `CapacityWorld`'s drain
/// gating, verifying BOTH `peer_revoked` AND `start_rev_seq < peer_last_revoke_seq`
/// (revocation epoch) whenever an event is delivered to the application.
pub const CapacityObserver = struct {
    pub const max_peers = 4;

    peer_revoked: [max_peers]bool = @splat(false),
    peer_last_revoke_seq: [max_peers]u64 = @splat(0),
    post_revoke_deliveries: u64 = 0,
    double_settle_attempts: u64 = 0,
    audited_claims: u64 = 0,
    audited_app_deliveries: u64 = 0,

    pub fn observeRevoke(self: *CapacityObserver, peer_idx: u8, revoke_seq: u64) void {
        if (peer_idx >= max_peers) return;
        self.peer_revoked[peer_idx] = true;
        self.peer_last_revoke_seq[peer_idx] = revoke_seq;
    }

    pub fn observeReenroll(self: *CapacityObserver, peer_idx: u8) void {
        if (peer_idx >= max_peers) return;
        self.peer_revoked[peer_idx] = false;
        // Preserve `peer_last_revoke_seq[peer_idx]` so pre-revocation ops remain fenced!
    }

    pub fn observeDuplicateSettle(self: *CapacityObserver) void {
        self.double_settle_attempts += 1;
    }

    pub fn observeHostClaim(self: *CapacityObserver, peer_idx: u8, start_rev_seq: u64, delivered_to_app: bool) void {
        self.audited_claims += 1;
        if (!delivered_to_app) return;
        self.audited_app_deliveries += 1;
        if (peer_idx < max_peers) {
            if (self.peer_revoked[peer_idx] or start_rev_seq < self.peer_last_revoke_seq[peer_idx]) {
                self.post_revoke_deliveries += 1;
            }
        }
    }

    pub fn checkInvariants(self: *const CapacityObserver) !void {
        if (self.post_revoke_deliveries > 0) return error.PostRevokeDeliveryDetected;
        if (self.double_settle_attempts > 0) return error.DoubleSettleDetected;
    }
};

pub const CapSummary = struct {
    seed: u64,
    final_now_ns: i96,
    total_turns: u64,
    trace_records: u64,
    digest: [32]u8,
    accepted: u64,
    rejected_capacity: u64,
    rejected_oom: u64,
    settled: u64,
    drained: u64,
    double_settle_attempts: u64,
    canceled_settlements: u64,
    revoked_fenced: u64,
    post_revoke_deliveries: u64,
    audited_claims: u64,
    audited_app_deliveries: u64,
    host_waker_fires: u64,
    final_live_buffers: usize,
    final_active_slots: u32,
    final_ring_count: usize,
    final_tracked_memory: usize,
    final_queued_bytes: usize,
    max_stagnant_turns: u32,
};

const PendingOp = struct {
    active: bool = false,
    settled: bool = false,
    tag: u32 = 0,
    op_id: async_ops.OpId = async_ops.OpId.fromInt(0),
    peer_idx: u8 = 0,
    owner_id: usize = 0,
    start_rev_seq: u64 = 0,
    lane: LaneKind = .ordinary,
    buf: []u8 = &.{},
    is_initial_read: bool = false,
    read_bytes: usize = 0,
};

const HeldBuf = struct {
    active: bool = false,
    tag: u32 = 0,
    buf: []u8 = &.{},
};

pub const CapacityWorld = struct {
    pub const Queue = engine.EventQueue(CapEvent, 512);
    pub const max_peers = 4;
    pub const max_tracked_ops = 128;

    // --- Production S2.1 runtime components ---
    backing_alloc: std.mem.Allocator,
    io: std.Io,
    tracker: budget.BudgetTracker,
    budget_alloc: budget.BudgetedAllocator,
    reactor_wake: wake.WakeSignal,
    pool: async_ops.BufferPool,
    slots: async_ops.OpSlotTable,
    ring: async_ops.EventRing(SimCompletion),

    // Lane boundaries inside `slots`.
    ordinary_end: u16,
    protected_end: u16,
    accept_conn_end: u16,
    accept_stream_end: u16,
    close_end: u16,
    revoke_end: u16,

    // --- Simulated peer trust & initial-read allowance state ---
    revocation_seq: u64 = 0,
    peer_revoked: [max_peers]bool = @splat(false),
    peer_last_revoke_seq: [max_peers]u64 = @splat(0),
    initial_read_remaining: [max_peers]usize = @splat(4096),
    ops: [max_tracked_ops]PendingOp = @splat(.{}),
    held_bufs: [max_tracked_ops]HeldBuf = @splat(.{}),

    // --- Simulated environment & independent audit observer ---
    clock: VirtualClock = VirtualClock.init(),
    queue: Queue = Queue.init(),
    trace: TraceRecorder,
    guard: ZeroProgressGuard = .{},
    shut_down: bool = false,
    faults: CapFaultInjection = .{},
    observer: CapacityObserver = .{},

    // --- Observable counters ---
    baseline_tracked_memory: usize = 0,
    host_wake_count: std.atomic.Value(u64) = .init(0),
    accepted: u64 = 0,
    rejected_capacity: u64 = 0,
    rejected_oom: u64 = 0,
    settled: u64 = 0,
    drained: u64 = 0,
    canceled_settlements: u64 = 0,
    revoked_fenced: u64 = 0,

    fn hostWakeCallback(ctx: ?*anyopaque) void {
        const self: *CapacityWorld = @ptrCast(@alignCast(ctx.?));
        const n = self.host_wake_count.fetchAdd(1, .acq_rel) + 1;
        self.trace.record(self.clock.now_ns, self.queue.next_seq, @intFromEnum(CapTraceTag.host_waker_fired), n, 0);
    }

    fn capacityWakeAdapter(ctx: ?*anyopaque, io: std.Io) void {
        const self: *CapacityWorld = @ptrCast(@alignCast(ctx.?));
        self.ring.triggerRetryWake(io);
    }

    pub fn init(
        backing_alloc: std.mem.Allocator,
        io: std.Io,
        seed: u64,
        limits: budget.Limits,
        max_live_bufs: usize,
        protected_bufs: usize,
        max_protected_per_owner: usize,
        ordinary_slots: u16,
        protected_slots: u16,
        accept_conn_slots: u16,
        accept_stream_slots: u16,
        close_slots: u16,
        revoke_slots: u16,
    ) !*CapacityWorld {
        const self = try backing_alloc.create(CapacityWorld);
        errdefer backing_alloc.destroy(self);

        const ordinary_end = ordinary_slots;
        const protected_end = ordinary_end + protected_slots;
        const accept_conn_end = protected_end + accept_conn_slots;
        const accept_stream_end = accept_conn_end + accept_stream_slots;
        const close_end = accept_stream_end + close_slots;
        const revoke_end = close_end + revoke_slots;
        const total_slots = revoke_end + 1;

        var rw = try wake.WakeSignal.init();
        errdefer rw.deinit();

        self.* = .{
            .backing_alloc = backing_alloc,
            .io = io,
            .tracker = budget.BudgetTracker.init(limits, io),
            .budget_alloc = undefined,
            .reactor_wake = rw,
            .pool = .{
                .max_live_buffers = max_live_bufs,
                .protected_reserve = protected_bufs,
                .max_protected_per_owner = max_protected_per_owner,
            },
            .slots = undefined,
            .ring = undefined,
            .ordinary_end = ordinary_end,
            .protected_end = protected_end,
            .accept_conn_end = accept_conn_end,
            .accept_stream_end = accept_stream_end,
            .close_end = close_end,
            .revoke_end = revoke_end,
            .trace = TraceRecorder.init(seed),
        };
        self.budget_alloc = .{ .backing = backing_alloc, .tracker = &self.tracker };
        const alloc = self.budget_alloc.allocator();

        self.slots = try async_ops.OpSlotTable.init(alloc, total_slots);
        errdefer self.slots.deinit(alloc);
        self.ring = try async_ops.EventRing(SimCompletion).initExact(alloc, total_slots);
        errdefer self.ring.deinit(alloc);

        self.slots.configureLanes(
            ordinary_end,
            protected_end,
            accept_conn_end,
            accept_stream_end,
            close_end,
            revoke_end,
            self,
            capacityWakeAdapter,
        );
        self.pool.setCapacityWakes(io, &self.reactor_wake, self, capacityWakeAdapter);
        self.ring.setWaker(io, .{ .ctx = self, .wake_fn = hostWakeCallback });
        self.baseline_tracked_memory = self.tracker.snapshot().tracked_memory_bytes;
        return self;
    }

    pub fn deinit(self: *CapacityWorld) void {
        const alloc = self.budget_alloc.allocator();
        // Release any undrained buffers or pending ops cleanly before checking balance.
        for (&self.ops) |*op| {
            if (op.active) {
                if (op.buf.len > 0) {
                    self.pool.release(self.io, alloc, op.buf);
                    op.buf = &.{};
                }
                self.slots.releaseSlot(op.op_id);
                op.active = false;
            }
        }
        for (&self.held_bufs) |*hb| {
            if (hb.active) {
                self.pool.release(self.io, alloc, hb.buf);
                hb.buf = &.{};
                hb.active = false;
            }
        }
        var drain_buf: [32]SimCompletion = undefined;
        while (true) {
            const dr = self.ring.tryDrainOrArmWake(self.io, &drain_buf);
            if (dr.count == 0) break;
            for (drain_buf[0..dr.count]) |ev| {
                if (ev.buf.len > 0) self.pool.release(self.io, alloc, ev.buf);
                self.slots.releaseSlot(ev.op_id);
            }
        }
        self.ring.setWaker(self.io, null);
        self.pool.deinit(alloc);
        self.ring.deinit(alloc);
        self.slots.deinit(alloc);
        const final_snap = self.tracker.snapshot();
        std.debug.assert(final_snap.tracked_memory_bytes == 0);
        std.debug.assert(final_snap.queued_bytes == 0);
        self.reactor_wake.deinit();
        const ba = self.backing_alloc;
        ba.destroy(self);
    }

    pub fn schedule(self: *CapacityWorld, at_ns: i96, ev: CapEvent) !u64 {
        return self.queue.push(at_ns, ev);
    }

    fn laneRange(self: *const CapacityWorld, lane: LaneKind) struct { start: usize, end: usize, bit: u8 } {
        return switch (lane) {
            .ordinary => .{ .start = 0, .end = self.ordinary_end, .bit = async_ops.slot_lane_ordinary },
            .protected => .{ .start = self.ordinary_end, .end = self.protected_end, .bit = async_ops.slot_lane_protected },
            .accept_conn => .{ .start = self.protected_end, .end = self.accept_conn_end, .bit = async_ops.slot_lane_accept_conn },
            .accept_stream => .{ .start = self.accept_conn_end, .end = self.accept_stream_end, .bit = async_ops.slot_lane_accept_stream },
            .close => .{ .start = self.accept_stream_end, .end = self.close_end, .bit = async_ops.slot_lane_close },
            .revoke => .{ .start = self.close_end, .end = self.revoke_end, .bit = async_ops.slot_lane_revoke },
            .shutdown => .{ .start = self.revoke_end, .end = self.slots.slots.len, .bit = async_ops.slot_lane_shutdown },
        };
    }

    fn findOpSlot(self: *CapacityWorld, tag: u32) ?*PendingOp {
        for (&self.ops) |*op| {
            if (op.active and op.tag == tag) return op;
        }
        return null;
    }

    fn allocOpTracker(self: *CapacityWorld) ?*PendingOp {
        for (&self.ops) |*op| {
            if (!op.active) return op;
        }
        return null;
    }

    fn storeHeldBuf(self: *CapacityWorld, tag: u32, buf: []u8) void {
        for (&self.held_bufs) |*hb| {
            if (!hb.active) {
                hb.* = .{ .active = true, .tag = tag, .buf = buf };
                return;
            }
        }
        unreachable;
    }

    fn isPeerOpRevoked(self: *const CapacityWorld, peer_idx: u8, start_rev_seq: u64) bool {
        if (peer_idx >= max_peers) return false;
        return self.peer_revoked[peer_idx] or self.peer_last_revoke_seq[peer_idx] > start_rev_seq;
    }

    fn settleOp(self: *CapacityWorld, op: *PendingOp, seq: u64) void {
        const alloc = self.budget_alloc.allocator();
        if (op.settled) {
            self.observer.observeDuplicateSettle();
            return;
        }
        op.settled = true;
        op.active = false;
        self.settled += 1;

        const was_canceled = self.slots.isCanceled(op.op_id);
        const was_revoked = self.isPeerOpRevoked(op.peer_idx, op.start_rev_seq);
        self.slots.markCompleted(op.op_id);

        var deliverable_buf = op.buf;
        op.buf = &.{};
        if (was_canceled or was_revoked) {
            if (deliverable_buf.len > 0) {
                self.pool.release(self.io, alloc, deliverable_buf);
                deliverable_buf = &.{};
            }
            if (was_canceled) self.canceled_settlements += 1;
            if (was_revoked) {
                self.revoked_fenced += 1;
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.revoked_publish_fenced), op.tag, op.peer_idx);
            }
        } else if (op.is_initial_read and op.read_bytes > 0 and op.peer_idx < max_peers) {
            // Deduct actual delivered read bytes from cumulative 4 KiB initial-read allowance.
            self.initial_read_remaining[op.peer_idx] -|= op.read_bytes;
        }

        const comp = SimCompletion{
            .op_id = op.op_id,
            .peer_idx = op.peer_idx,
            .owner_id = op.owner_id,
            .start_rev_seq = op.start_rev_seq,
            .lane = op.lane,
            .canceled = was_canceled,
            .revoked = was_revoked,
            .buf = deliverable_buf,
            .read_bytes = if (was_canceled or was_revoked) 0 else op.read_bytes,
        };
        self.ring.pushGuaranteed(self.io, comp);
        self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.op_settled), op.tag, @intFromBool(was_canceled or was_revoked));
    }

    fn stateHash(self: *CapacityWorld) u64 {
        var h = std.hash.Wyhash.init(0xCA9A_C177);
        const snap = self.tracker.snapshot();
        const vals = [_]u64{
            self.accepted,
            self.rejected_capacity,
            self.rejected_oom,
            self.settled,
            self.drained,
            self.revocation_seq,
            self.host_wake_count.load(.acquire),
            self.slots.active_count.load(.acquire),
            self.pool.live_buffers,
            self.ring.count,
            snap.tracked_memory_bytes,
            @intFromBool(self.shut_down),
        };
        h.update(std.mem.asBytes(&vals));
        return h.final();
    }

    fn processEvent(self: *CapacityWorld, item: Queue.Item) !void {
        const alloc = self.budget_alloc.allocator();
        const seq = item.seq;
        switch (item.payload) {
            .submit_op => |sub| {
                if (self.shut_down and sub.lane != .shutdown) return;
                // Submission-time revocation check (same as production `submitConnect`/`submitRead`).
                if (sub.lane != .revoke and sub.lane != .shutdown and sub.peer_idx < max_peers and self.peer_revoked[sub.peer_idx]) {
                    self.revoked_fenced += 1;
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.revoked_publish_fenced), sub.tag, sub.peer_idx);
                    return;
                }
                const want_protected = (sub.lane == .protected) or
                    (sub.is_initial_read and sub.peer_idx < max_peers and sub.buf_bytes <= self.initial_read_remaining[sub.peer_idx]);
                const effective_lane: LaneKind = if (sub.is_initial_read and want_protected) .protected else sub.lane;
                const lr = self.laneRange(effective_lane);

                const op_id = self.slots.tryAllocateSlotInRange(self.io, lr.start, lr.end, lr.bit) catch |err| switch (err) {
                    error.CapacityUnavailable => {
                        self.rejected_capacity += 1;
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.submit_capacity_unavail), sub.tag, @intFromEnum(effective_lane));
                        return;
                    },
                    error.ResourceExhausted, error.Busy => return,
                };

                var buf: []u8 = &.{};
                if (sub.buf_bytes > 0) {
                    buf = self.pool.tryAcquireClassOrArmWake(
                        self.io,
                        alloc,
                        sub.buf_bytes,
                        want_protected,
                        sub.owner_id,
                    ) catch |err| {
                        self.slots.releaseSlotWithWake(op_id, self.io);
                        switch (err) {
                            error.CapacityUnavailable => {
                                self.rejected_capacity += 1;
                                self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.submit_capacity_unavail), sub.tag, 99);
                                return;
                            },
                            error.OutOfMemory => {
                                self.rejected_oom += 1;
                                self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.submit_oom), sub.tag, 0);
                                return;
                            },
                            error.Busy => return,
                        }
                    };
                }

                const tracker = self.allocOpTracker() orelse {
                    if (buf.len > 0) self.pool.release(self.io, alloc, buf);
                    self.slots.releaseSlotWithWake(op_id, self.io);
                    return error.EventQueueFull;
                };
                tracker.* = .{
                    .active = true,
                    .settled = false,
                    .tag = sub.tag,
                    .op_id = op_id,
                    .peer_idx = sub.peer_idx,
                    .owner_id = sub.owner_id,
                    .start_rev_seq = self.revocation_seq,
                    .lane = effective_lane,
                    .buf = buf,
                    .is_initial_read = sub.is_initial_read,
                    .read_bytes = sub.buf_bytes,
                };
                self.accepted += 1;
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.submit_accepted), sub.tag, @intFromEnum(effective_lane));

                if (sub.complete_after_ms > 0) {
                    _ = try self.queue.push(self.clock.now_ns + @as(i96, sub.complete_after_ms) * ns_per_ms, .{ .complete_tag = sub.tag });
                }
            },
            .cancel_tag => |tag| {
                if (self.findOpSlot(tag)) |op| {
                    const ok = self.slots.cancelOpLockFree(op.op_id, &self.reactor_wake);
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.cancel_requested), tag, @intFromBool(ok));
                    if (ok) {
                        self.settleOp(op, seq);
                    }
                }
            },
            .complete_tag => |tag| {
                if (self.findOpSlot(tag)) |op| {
                    self.settleOp(op, seq);
                }
            },
            .drain_host => |max_batch| {
                var out: [32]SimCompletion = undefined;
                const want = @min(max_batch, out.len);
                const dr = self.ring.tryDrainOrArmWake(self.io, out[0..want]);
                for (out[0..dr.count]) |ev| {
                    self.drained += 1;
                    // Linearize claimed event against revocation & revocation epoch at drain time
                    // (same as production `drainEvents`), unless fault-injected for negative control.
                    const late_revoked = !self.faults.bypass_drain_epoch_fence and
                        !ev.revoked and !ev.canceled and self.isPeerOpRevoked(ev.peer_idx, ev.start_rev_seq);
                    if (late_revoked) {
                        self.revoked_fenced += 1;
                        if (ev.buf.len > 0) self.pool.releaseNonBlocking(self.io, alloc, ev.buf);
                        self.observer.observeHostClaim(ev.peer_idx, ev.start_rev_seq, false);
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.revoked_publish_fenced), ev.peer_idx, 1);
                    } else if (!ev.canceled and !ev.revoked) {
                        // Independent observer checks BOTH `peer_revoked` AND `start_rev_seq < peer_last_revoke_seq`!
                        self.observer.observeHostClaim(ev.peer_idx, ev.start_rev_seq, true);
                        if (ev.buf.len > 0) {
                            // Host holds the returned `EventBuffer` until explicit `release_held_buf` (or auto-releases if tag==0).
                            self.storeHeldBuf(@truncate(self.drained), ev.buf);
                        }
                    } else {
                        self.observer.observeHostClaim(ev.peer_idx, ev.start_rev_seq, false);
                    }
                    self.slots.releaseSlotWithWake(ev.op_id, self.io);
                    self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.op_drained), self.drained, @intFromEnum(ev.lane));
                }
                _ = self.ring.rearm(self.io);
            },
            .release_held_buf => |which| {
                for (&self.held_bufs) |*hb| {
                    if (hb.active and (which == 0 or hb.tag == which)) {
                        self.pool.releaseNonBlocking(self.io, alloc, hb.buf);
                        hb.buf = &.{};
                        hb.active = false;
                        self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.buf_released), hb.tag, 0);
                        if (which != 0) break;
                    }
                }
            },
            .revoke_peer => |peer_idx| {
                if (peer_idx >= max_peers) return;
                self.revocation_seq += 1;
                self.peer_revoked[peer_idx] = true;
                self.peer_last_revoke_seq[peer_idx] = self.revocation_seq;
                self.observer.observeRevoke(peer_idx, self.revocation_seq);
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.peer_revoked), peer_idx, self.revocation_seq);
                // Immediately settle all active in-flight ops for revoked peer with `revoked=true`.
                for (&self.ops) |*op| {
                    if (op.active and op.peer_idx == peer_idx) {
                        self.settleOp(op, seq);
                    }
                }
            },
            .reenroll_peer => |peer_idx| {
                if (peer_idx >= max_peers) return;
                self.peer_revoked[peer_idx] = false;
                self.observer.observeReenroll(peer_idx);
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.peer_reenrolled), peer_idx, self.revocation_seq);
            },
            .want_read_burst => |wb| {
                for (0..wb.cycles) |_| {
                    const b = self.pool.acquireClassForReactor(self.io, alloc, 1024, true, wb.owner_id) catch break;
                    self.pool.release(self.io, alloc, b);
                }
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.want_read_cycle), wb.owner_id, wb.cycles);
            },
            .check_peer_address_expiry => |chk| {
                const pid = (try identity.Identity.fromSeed(@splat(0xE3))).peerId();
                var pa = peer_address.PeerAddress.fromPeerId(pid);
                try pa.addDirect(.{ .ip4 = .loopback(4433) }, chk.expires_at_unix_s);
                var enc_buf: [peer_address.PeerAddress.max_encoded_len]u8 = undefined;
                const dec = try peer_address.PeerAddress.decode(try pa.encode(&enc_buf));
                const cands = dec.directEndpoints();
                const is_valid = cands.len == 1 and (if (cands[0].expires_at_unix_s) |exp| exp > chk.virtual_utc_s else true);
                if (chk.expect_valid != is_valid) return error.CandidateExpiryMismatch;
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.candidate_expiry_checked), chk.virtual_utc_s, @intFromBool(is_valid));
            },
            .shutdown => {
                self.shut_down = true;
                for (&self.ops) |*op| {
                    if (op.active) self.settleOp(op, seq);
                }
                self.trace.record(self.clock.now_ns, seq, @intFromEnum(CapTraceTag.shutdown), self.settled, 0);
            },
        }
    }

    pub fn runAll(self: *CapacityWorld) !void {
        while (self.queue.pop()) |item| {
            if (item.at_ns > self.clock.now_ns) {
                try self.clock.advanceTo(item.at_ns);
            }
            try self.processEvent(item);
            try self.guard.observe(self.clock.now_ns, self.stateHash());
        }
    }

    /// Drain all remaining completions and release all held buffers so post-teardown
    /// balances (`live_buffers`, `active_slots`, `ring.count`, `tracked_memory_bytes`)
    /// can be verified cleanly.
    pub fn drainAllAndRelease(self: *CapacityWorld) void {
        const alloc = self.budget_alloc.allocator();
        var out: [32]SimCompletion = undefined;
        while (true) {
            const dr = self.ring.tryDrainOrArmWake(self.io, &out);
            if (dr.count == 0) break;
            for (out[0..dr.count]) |ev| {
                self.drained += 1;
                const late_revoked = !self.faults.bypass_drain_epoch_fence and
                    !ev.revoked and !ev.canceled and self.isPeerOpRevoked(ev.peer_idx, ev.start_rev_seq);
                if (late_revoked) {
                    self.revoked_fenced += 1;
                    self.observer.observeHostClaim(ev.peer_idx, ev.start_rev_seq, false);
                } else {
                    self.observer.observeHostClaim(ev.peer_idx, ev.start_rev_seq, !ev.canceled and !ev.revoked);
                }
                if (ev.buf.len > 0) self.pool.releaseNonBlocking(self.io, alloc, ev.buf);
                self.slots.releaseSlotWithWake(ev.op_id, self.io);
            }
        }
        for (&self.held_bufs) |*hb| {
            if (hb.active) {
                self.pool.release(self.io, alloc, hb.buf);
                hb.buf = &.{};
                hb.active = false;
            }
        }
        // Flush any deferred non-blocking returns and free cached chunks so tracked memory settles.
        self.pool.deinit(alloc);
    }

    pub fn summary(self: *CapacityWorld) CapSummary {
        const snap = self.tracker.snapshot();
        return .{
            .seed = self.trace.seed,
            .final_now_ns = self.clock.now_ns,
            .total_turns = self.guard.total_turns,
            .trace_records = self.trace.total_records,
            .digest = self.trace.digest(),
            .accepted = self.accepted,
            .rejected_capacity = self.rejected_capacity,
            .rejected_oom = self.rejected_oom,
            .settled = self.settled,
            .drained = self.drained,
            .double_settle_attempts = self.observer.double_settle_attempts,
            .canceled_settlements = self.canceled_settlements,
            .revoked_fenced = self.revoked_fenced,
            .post_revoke_deliveries = self.observer.post_revoke_deliveries,
            .audited_claims = self.observer.audited_claims,
            .audited_app_deliveries = self.observer.audited_app_deliveries,
            .host_waker_fires = self.host_wake_count.load(.acquire),
            .final_live_buffers = self.pool.live_buffers,
            .final_active_slots = @intCast(self.slots.active_count.load(.acquire)),
            .final_ring_count = self.ring.count,
            .final_tracked_memory = snap.tracked_memory_bytes -| self.baseline_tracked_memory,
            .final_queued_bytes = snap.queued_bytes,
            .max_stagnant_turns = self.guard.max_observed_stagnant,
        };
    }
};

/// Run a deterministic fixed-seed S2.1 + S3 interleaved capacity, cancellation,
/// revocation, and UTC candidate-expiry workload and return its digest & balances.
pub fn runCombinedCapacityReplay(backing_alloc: std.mem.Allocator, io: std.Io, seed: u64) !CapSummary {
    var w = try CapacityWorld.init(
        backing_alloc,
        io,
        seed,
        .{ .max_tracked_memory = 1024 * 1024 },
        8, // max_live_bufs (ordinaryCap = 4, protected_reserve = 4)
        4, // protected_reserve
        2, // max_protected_per_owner
        4, // ordinary_slots
        4, // protected_slots
        2, // accept_conn_slots
        4, // accept_stream_slots
        4, // close_slots
        4, // revoke_slots
    );
    defer w.deinit();

    var prng = std.Random.DefaultPrng.init(seed ^ 0xA5A5_5A5A_1234_5678);
    const rng = prng.random();

    var t_ms: i96 = 10;
    var next_tag: u32 = 1;
    // Generate 80 interleaved operations across 3 peers with saturation, cancels,
    // WANT_READ bursts, revocations, re-enrollments, drains, and UTC expiry checks.
    for (0..80) |step| {
        const peer: u8 = @intCast(rng.uintLessThan(u8, 3));
        const lane: LaneKind = switch (rng.uintLessThan(u8, 5)) {
            0 => .ordinary,
            1 => .protected,
            2 => .accept_conn,
            3 => .accept_stream,
            else => .close,
        };
        const buf_sz: usize = switch (lane) {
            .ordinary => 8192,
            .protected => 2048,
            else => 0,
        };
        const tag = next_tag;
        next_tag += 1;
        _ = try w.schedule(t_ms * ns_per_ms, .{ .submit_op = .{
            .tag = tag,
            .peer_idx = peer,
            .owner_id = @as(usize, peer) + 1,
            .lane = lane,
            .buf_bytes = buf_sz,
            .is_initial_read = (lane == .protected and step % 4 == 0),
            .complete_after_ms = 5 + rng.uintLessThan(u32, 20),
        } });

        if (step % 5 == 0) {
            // Race cancel at exact completion or earlier.
            _ = try w.schedule((t_ms + 7) * ns_per_ms, .{ .cancel_tag = tag });
        }
        if (step % 7 == 0) {
            _ = try w.schedule((t_ms + 2) * ns_per_ms, .{ .want_read_burst = .{ .owner_id = 99, .cycles = 4 } });
        }
        if (step == 25) {
            _ = try w.schedule(t_ms * ns_per_ms, .{ .revoke_peer = 1 });
        }
        if (step == 40) {
            _ = try w.schedule(t_ms * ns_per_ms, .{ .reenroll_peer = 1 });
        }
        if (step % 6 == 0) {
            _ = try w.schedule((t_ms + 12) * ns_per_ms, .{ .drain_host = 16 });
            _ = try w.schedule((t_ms + 15) * ns_per_ms, .{ .release_held_buf = 0 });
        }
        if (step == 50) {
            _ = try w.schedule(t_ms * ns_per_ms, .{ .check_peer_address_expiry = .{
                .expires_at_unix_s = 1_700_000_100,
                .virtual_utc_s = 1_700_000_050,
                .expect_valid = true,
            } });
            _ = try w.schedule((t_ms + 1) * ns_per_ms, .{ .check_peer_address_expiry = .{
                .expires_at_unix_s = 1_700_000_100,
                .virtual_utc_s = 1_700_000_100,
                .expect_valid = false,
            } });
        }
        t_ms += 4 + @as(i96, rng.uintLessThan(u32, 8));
    }

    _ = try w.schedule((t_ms + 100) * ns_per_ms, .shutdown);
    try w.runAll();
    w.drainAllAndRelease();
    try w.observer.checkInvariants();
    return w.summary();
}

test "S3 M2: equal-timestamp dual orderings for cancelOpLockFree vs completion and revoke vs publish" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    // 1A & 1B: At exact T=50ms, (cancel, complete) AND (complete, cancel) both settle EXACTLY ONCE with 0 leaks!
    for ([_]bool{ true, false }) |cancel_first| {
        var w = try CapacityWorld.init(alloc, io, 0xA101, .{}, 8, 4, 2, 4, 4, 2, 4, 4, 4);
        defer w.deinit();

        _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{
            .tag = 7,
            .peer_idx = 0,
            .owner_id = 1,
            .lane = .ordinary,
            .buf_bytes = 4096,
            .complete_after_ms = 0, // we schedule complete explicitly at exact T=50ms
        } });
        if (cancel_first) {
            _ = try w.schedule(50 * ns_per_ms, .{ .cancel_tag = 7 });
            _ = try w.schedule(50 * ns_per_ms, .{ .complete_tag = 7 });
        } else {
            _ = try w.schedule(50 * ns_per_ms, .{ .complete_tag = 7 });
            _ = try w.schedule(50 * ns_per_ms, .{ .cancel_tag = 7 });
        }
        _ = try w.schedule(60 * ns_per_ms, .{ .drain_host = 16 });
        _ = try w.schedule(70 * ns_per_ms, .{ .release_held_buf = 0 });
        try w.runAll();
        w.drainAllAndRelease();

        const s = w.summary();
        try std.testing.expectEqual(@as(u64, 1), s.accepted);
        try std.testing.expectEqual(@as(u64, 1), s.settled);
        try std.testing.expectEqual(@as(u64, 1), s.drained);
        try std.testing.expectEqual(@as(u64, 0), s.double_settle_attempts);
        try std.testing.expectEqual(@as(u64, if (cancel_first) 1 else 0), s.canceled_settlements);
        try std.testing.expectEqual(@as(usize, 0), s.final_live_buffers);
        try std.testing.expectEqual(@as(u32, 0), s.final_active_slots);
    }

    // 2A & 2B: At exact T=50ms, revoke vs publish + immediate re-enroll NEVER resurrects pre-revocation op
    //          while sibling peer 1 continues unaffected!
    for ([_]bool{ true, false }) |revoke_first| {
        var w = try CapacityWorld.init(alloc, io, 0xA102, .{}, 8, 4, 2, 4, 4, 2, 4, 4, 4);
        defer w.deinit();

        _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{
            .tag = 10,
            .peer_idx = 0,
            .owner_id = 1,
            .lane = .ordinary,
            .buf_bytes = 4096,
            .complete_after_ms = 0,
        } });
        _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{
            .tag = 20,
            .peer_idx = 1, // sibling peer
            .owner_id = 2,
            .lane = .ordinary,
            .buf_bytes = 4096,
            .complete_after_ms = 0,
        } });
        if (revoke_first) {
            _ = try w.schedule(50 * ns_per_ms, .{ .revoke_peer = 0 });
            _ = try w.schedule(50 * ns_per_ms, .{ .complete_tag = 10 });
        } else {
            _ = try w.schedule(50 * ns_per_ms, .{ .complete_tag = 10 });
            _ = try w.schedule(50 * ns_per_ms, .{ .revoke_peer = 0 });
        }
        // Immediate re-enroll BEFORE host drains ring: pre-revocation op 10 MUST STILL be fenced at drain!
        _ = try w.schedule(51 * ns_per_ms, .{ .reenroll_peer = 0 });
        _ = try w.schedule(52 * ns_per_ms, .{ .complete_tag = 20 });
        _ = try w.schedule(60 * ns_per_ms, .{ .drain_host = 16 });
        _ = try w.schedule(70 * ns_per_ms, .{ .release_held_buf = 0 });
        try w.runAll();
        w.drainAllAndRelease();

        const s = w.summary();
        try std.testing.expectEqual(@as(u64, 2), s.accepted);
        try std.testing.expectEqual(@as(u64, 2), s.settled);
        try std.testing.expectEqual(@as(u64, 2), s.drained);
        try std.testing.expectEqual(@as(u64, 1), s.revoked_fenced);
        try std.testing.expectEqual(@as(u64, 0), s.post_revoke_deliveries);
        try std.testing.expectEqual(@as(usize, 0), s.final_live_buffers);
        try std.testing.expectEqual(@as(u32, 0), s.final_active_slots);
        try std.testing.expectEqual(@as(usize, 0), s.final_tracked_memory);
        try std.testing.expectEqual(@as(usize, 0), s.final_queued_bytes);
    }

    // 3A & 3B: Equal-timestamp dual ordering for capacity return vs ordinary submit at exact T=50ms:
    //   - release_first=true  (release before submit at T=50ms): submit succeeds immediately.
    //   - release_first=false (submit before release at T=50ms): submit returns CapacityUnavailable,
    //     arms the wake, and same-timestamp release fires HostWaker reliably -> retry at T=55ms succeeds.
    for ([_]bool{ true, false }) |release_first| {
        var w = try CapacityWorld.init(alloc, io, 0xA103, .{}, 4, 2, 1, 2, 2, 1, 1, 1, 1);
        defer w.deinit();

        // Fill ordinary buffers (ordinaryCap = 2) with ops 1 & 2, then complete & drain op 1 so
        // its buffer is held by the host while its slot is freed.
        _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{ .tag = 1, .peer_idx = 0, .owner_id = 1, .lane = .ordinary, .buf_bytes = 4096, .complete_after_ms = 5 } });
        _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{ .tag = 2, .peer_idx = 0, .owner_id = 1, .lane = .ordinary, .buf_bytes = 4096, .complete_after_ms = 0 } });
        _ = try w.schedule(20 * ns_per_ms, .{ .drain_host = 4 });
        try w.runAll();

        _ = w.ring.rearm(io);
        const wakes_before = w.host_wake_count.load(.acquire);
        if (release_first) {
            _ = try w.schedule(50 * ns_per_ms, .{ .release_held_buf = 1 });
            _ = try w.schedule(50 * ns_per_ms, .{ .submit_op = .{ .tag = 3, .peer_idx = 0, .owner_id = 1, .lane = .ordinary, .buf_bytes = 4096, .complete_after_ms = 5 } });
        } else {
            _ = try w.schedule(50 * ns_per_ms, .{ .submit_op = .{ .tag = 3, .peer_idx = 0, .owner_id = 1, .lane = .ordinary, .buf_bytes = 4096, .complete_after_ms = 5 } });
            _ = try w.schedule(50 * ns_per_ms, .{ .release_held_buf = 1 });
        }
        try w.runAll();

        if (release_first) {
            try std.testing.expectEqual(@as(u64, 3), w.accepted);
            try std.testing.expectEqual(@as(u64, 0), w.rejected_capacity);
        } else {
            try std.testing.expectEqual(@as(u64, 2), w.accepted);
            try std.testing.expectEqual(@as(u64, 1), w.rejected_capacity);
            try std.testing.expect(w.host_wake_count.load(.acquire) > wakes_before);
            // Retry after capacity-return wake succeeds cleanly.
            _ = try w.schedule(55 * ns_per_ms, .{ .submit_op = .{ .tag = 4, .peer_idx = 0, .owner_id = 1, .lane = .ordinary, .buf_bytes = 4096, .complete_after_ms = 5 } });
        }

        _ = try w.schedule(70 * ns_per_ms, .shutdown);
        try w.runAll();
        w.drainAllAndRelease();

        const s = w.summary();
        try std.testing.expectEqual(@as(u64, 3), s.accepted);
        try std.testing.expectEqual(@as(u64, 3), s.settled);
        try std.testing.expectEqual(@as(u64, 3), s.drained);
        try std.testing.expectEqual(@as(usize, 0), s.final_live_buffers);
        try std.testing.expectEqual(@as(u32, 0), s.final_active_slots);
        try std.testing.expectEqual(@as(usize, 0), s.final_tracked_memory);
        try std.testing.expectEqual(@as(usize, 0), s.final_queued_bytes);
    }
}

test "S3 M2: S2.1 saturation progress, acceptConnection isolation, anti-self-excitation, and zero-traffic capacity wake" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    var w = try CapacityWorld.init(
        alloc,
        io,
        0xB201,
        .{},
        6, // max_live_bufs: ordinaryCap = 2, protected_reserve = 4
        4, // protected_reserve
        2, // max_protected_per_owner
        2, // ordinary_slots
        4, // protected_slots
        2, // accept_conn_slots
        2, // accept_stream_slots
        2, // close_slots
        2, // revoke_slots
    );
    defer w.deinit();

    // 1. Saturate ALL ordinary slots (2/2), ALL ordinary buffers (2/2), AND ALL accept_conn slots (2/2) on Peer 0.
    _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{ .tag = 1, .peer_idx = 0, .owner_id = 10, .lane = .ordinary, .buf_bytes = 8192, .complete_after_ms = 0 } });
    _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{ .tag = 2, .peer_idx = 0, .owner_id = 10, .lane = .ordinary, .buf_bytes = 8192, .complete_after_ms = 0 } });
    _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{ .tag = 3, .peer_idx = 0, .owner_id = 10, .lane = .accept_conn, .buf_bytes = 0, .complete_after_ms = 0 } });
    _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{ .tag = 4, .peer_idx = 0, .owner_id = 10, .lane = .accept_conn, .buf_bytes = 0, .complete_after_ms = 0 } });
    // Additional ordinary op and accept_conn op MUST fail with CapacityUnavailable (arming exact wakes).
    _ = try w.schedule(15 * ns_per_ms, .{ .submit_op = .{ .tag = 5, .peer_idx = 0, .owner_id = 10, .lane = .ordinary, .buf_bytes = 8192, .complete_after_ms = 0 } });
    _ = try w.schedule(15 * ns_per_ms, .{ .submit_op = .{ .tag = 6, .peer_idx = 0, .owner_id = 10, .lane = .accept_conn, .buf_bytes = 0, .complete_after_ms = 0 } });

    // Also cap Peer 0's per-owner protected buffers (2/2) and trigger a 3rd protected op for Peer 0 -> CapacityUnavailable.
    _ = try w.schedule(20 * ns_per_ms, .{ .submit_op = .{ .tag = 7, .peer_idx = 0, .owner_id = 10, .lane = .protected, .buf_bytes = 2048, .complete_after_ms = 0 } });
    _ = try w.schedule(20 * ns_per_ms, .{ .submit_op = .{ .tag = 8, .peer_idx = 0, .owner_id = 10, .lane = .protected, .buf_bytes = 2048, .complete_after_ms = 0 } });
    _ = try w.schedule(21 * ns_per_ms, .{ .submit_op = .{ .tag = 9, .peer_idx = 0, .owner_id = 10, .lane = .protected, .buf_bytes = 2048, .complete_after_ms = 0 } });

    try w.runAll();
    try std.testing.expectEqual(@as(u64, 6), w.accepted);
    try std.testing.expectEqual(@as(u64, 3), w.rejected_capacity);

    // 2. Anti-self-excitation: another connection (owner 77) repeatedly hitting WANT_READ
    //    MUST NOT spuriously wake Peer 0 (owner 10) while ordinary is full!
    _ = w.ring.rearm(io);
    const wakes_before_burst = w.host_wake_count.load(.acquire);
    _ = try w.schedule(30 * ns_per_ms, .{ .want_read_burst = .{ .owner_id = 77, .cycles = 10 } });
    try w.runAll();
    try std.testing.expectEqual(wakes_before_burst, w.host_wake_count.load(.acquire));

    // 3. While ALL ordinary + accept_conn slots are full, Peer 1 (owner 20) STILL completes
    //    accept_stream + 2x 2 KiB fragmented initial reads (4 KiB cumulative) + close!
    _ = try w.schedule(40 * ns_per_ms, .{ .submit_op = .{ .tag = 10, .peer_idx = 1, .owner_id = 20, .lane = .accept_stream, .buf_bytes = 0, .complete_after_ms = 1 } });
    _ = try w.schedule(42 * ns_per_ms, .{ .submit_op = .{ .tag = 11, .peer_idx = 1, .owner_id = 20, .lane = .ordinary, .buf_bytes = 2048, .is_initial_read = true, .complete_after_ms = 1 } });
    _ = try w.schedule(44 * ns_per_ms, .{ .submit_op = .{ .tag = 12, .peer_idx = 1, .owner_id = 20, .lane = .ordinary, .buf_bytes = 2048, .is_initial_read = true, .complete_after_ms = 1 } });
    _ = try w.schedule(46 * ns_per_ms, .{ .submit_op = .{ .tag = 13, .peer_idx = 1, .owner_id = 20, .lane = .close, .buf_bytes = 0, .complete_after_ms = 1 } });
    _ = try w.schedule(50 * ns_per_ms, .{ .drain_host = 16 });
    _ = try w.schedule(52 * ns_per_ms, .{ .release_held_buf = 0 });
    try w.runAll();
    try std.testing.expectEqual(@as(usize, 0), w.initial_read_remaining[1]);
    try std.testing.expectEqual(@as(u64, 10), w.accepted);

    // 4. Return ordinary capacity (complete & drain op 1 + release its held buffer with ZERO new packets)
    //    -> HostWaker fires reliably -> retry of previously rejected ordinary op succeeds!
    _ = w.ring.rearm(io);
    const wakes_before_return = w.host_wake_count.load(.acquire);
    _ = try w.schedule(60 * ns_per_ms, .{ .complete_tag = 1 });
    _ = try w.schedule(61 * ns_per_ms, .{ .drain_host = 4 });
    _ = try w.schedule(62 * ns_per_ms, .{ .release_held_buf = 0 });
    try w.runAll();
    try std.testing.expect(w.host_wake_count.load(.acquire) > wakes_before_return);

    // Retry previously rejected ordinary op now succeeds cleanly!
    _ = try w.schedule(70 * ns_per_ms, .{ .submit_op = .{ .tag = 14, .peer_idx = 0, .owner_id = 10, .lane = .ordinary, .buf_bytes = 8192, .complete_after_ms = 5 } });
    _ = try w.schedule(90 * ns_per_ms, .shutdown);
    try w.runAll();
    w.drainAllAndRelease();

    const s = w.summary();
    try std.testing.expectEqual(@as(u64, 11), s.accepted);
    try std.testing.expectEqual(@as(u64, 11), s.settled);
    try std.testing.expectEqual(@as(u64, 11), s.drained);
    try std.testing.expectEqual(@as(u64, 0), s.double_settle_attempts);
    try std.testing.expectEqual(@as(usize, 0), s.final_live_buffers);
    try std.testing.expectEqual(@as(u32, 0), s.final_active_slots);
    try std.testing.expectEqual(@as(usize, 0), s.final_ring_count);
    try std.testing.expectEqual(@as(usize, 0), s.final_tracked_memory);
    try std.testing.expectEqual(@as(usize, 0), s.final_queued_bytes);
}

test "S3 M2: fixed-seed combined S2.1 capacity + cancel + revoke + PeerAddress expiry bit-identical replay" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;
    const seed: u64 = 0x5210_C0DE_0003_2026;

    const r1 = try runCombinedCapacityReplay(alloc, io, seed);
    const r2 = try runCombinedCapacityReplay(alloc, io, seed);

    try std.testing.expectEqualSlices(u8, &r1.digest, &r2.digest);
    try std.testing.expectEqual(r1.accepted, r2.accepted);
    try std.testing.expectEqual(r1.rejected_capacity, r2.rejected_capacity);
    try std.testing.expectEqual(r1.settled, r2.settled);
    try std.testing.expectEqual(r1.drained, r2.drained);
    try std.testing.expectEqual(r1.revoked_fenced, r2.revoked_fenced);

    try std.testing.expect(r1.accepted > 20);
    try std.testing.expect(r1.rejected_capacity > 0);
    try std.testing.expect(r1.revoked_fenced > 0);
    try std.testing.expectEqual(r1.accepted, r1.settled);
    try std.testing.expectEqual(r1.accepted, r1.drained);
    try std.testing.expectEqual(r1.drained, r1.audited_claims);
    try std.testing.expect(r1.audited_app_deliveries > 0);
    try std.testing.expectEqual(@as(u64, 0), r1.double_settle_attempts);
    try std.testing.expectEqual(@as(u64, 0), r1.post_revoke_deliveries);
    try std.testing.expectEqual(@as(usize, 0), r1.final_live_buffers);
    try std.testing.expectEqual(@as(u32, 0), r1.final_active_slots);
    try std.testing.expectEqual(@as(usize, 0), r1.final_ring_count);
    try std.testing.expectEqual(@as(usize, 0), r1.final_tracked_memory);
    try std.testing.expectEqual(@as(usize, 0), r1.final_queued_bytes);
    try std.testing.expect(r1.max_stagnant_turns < 16);

    // Different seed yields a distinct digest while still maintaining all invariants.
    const r_other = try runCombinedCapacityReplay(alloc, io, seed ^ 0xFF);
    try std.testing.expect(!std.mem.eql(u8, &r1.digest, &r_other.digest));
    try std.testing.expectEqual(r_other.accepted, r_other.settled);
    try std.testing.expectEqual(@as(u64, 0), r_other.post_revoke_deliveries);
    try std.testing.expectEqual(@as(usize, 0), r_other.final_live_buffers);
    try std.testing.expectEqual(@as(u32, 0), r_other.final_active_slots);
    try std.testing.expectEqual(@as(usize, 0), r_other.final_tracked_memory);
    try std.testing.expectEqual(@as(usize, 0), r_other.final_queued_bytes);
}

test "S3 M2 negative controls: observer catches post-reenroll revocation-epoch leak (even when peer_revoked=false) and double settlement" {
    const io = std.testing.io;
    const alloc = std.testing.allocator;

    // Negative control 1: Pre-revocation op completes into ring at T=50ms -> revoke at T=50ms ->
    // immediate re-enroll at T=51ms (so `peer_revoked[0]` is FALSE again!) -> drain at T=60ms with
    // `bypass_drain_epoch_fence = true`. Observer MUST catch it via `start_rev_seq < peer_last_revoke_seq`!
    {
        var w = try CapacityWorld.init(alloc, io, 0xC001, .{}, 8, 4, 2, 4, 4, 2, 4, 4, 4);
        defer w.deinit();
        w.faults.bypass_drain_epoch_fence = true;

        _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{
            .tag = 10,
            .peer_idx = 0,
            .owner_id = 1,
            .lane = .ordinary,
            .buf_bytes = 4096,
            .complete_after_ms = 0,
        } });
        // Complete BEFORE revoke so completion sits in ring with `revoked=false`, then revoke + immediate re-enroll!
        _ = try w.schedule(50 * ns_per_ms, .{ .complete_tag = 10 });
        _ = try w.schedule(50 * ns_per_ms, .{ .revoke_peer = 0 });
        _ = try w.schedule(51 * ns_per_ms, .{ .reenroll_peer = 0 });
        _ = try w.schedule(60 * ns_per_ms, .{ .drain_host = 16 });
        _ = try w.schedule(70 * ns_per_ms, .{ .release_held_buf = 0 });
        try w.runAll();
        w.drainAllAndRelease();

        // Confirm `peer_revoked[0]` is FALSE (re-enrolled), yet epoch check caught the violation!
        try std.testing.expectEqual(false, w.peer_revoked[0]);
        try std.testing.expectEqual(false, w.observer.peer_revoked[0]);
        try std.testing.expectEqual(@as(u64, 1), w.observer.post_revoke_deliveries);
        try std.testing.expectError(error.PostRevokeDeliveryDetected, w.observer.checkInvariants());
    }

    // Negative control 2: Attempting duplicate settlement on an already-settled op fails with DoubleSettleDetected!
    {
        var w = try CapacityWorld.init(alloc, io, 0xC002, .{}, 8, 4, 2, 4, 4, 2, 4, 4, 4);
        defer w.deinit();
        _ = try w.schedule(10 * ns_per_ms, .{ .submit_op = .{
            .tag = 77,
            .peer_idx = 0,
            .owner_id = 1,
            .lane = .ordinary,
            .buf_bytes = 4096,
            .complete_after_ms = 5,
        } });
        try w.runAll();
        // Force a direct second `settleOp` call on the already-settled PendingOp entry!
        var found: ?*PendingOp = null;
        for (&w.ops) |*op| {
            if (op.tag == 77) {
                found = op;
                break;
            }
        }
        try std.testing.expect(found != null);
        w.settleOp(found.?, 999);
        w.drainAllAndRelease();

        try std.testing.expectEqual(@as(u64, 1), w.observer.double_settle_attempts);
        try std.testing.expectError(error.DoubleSettleDetected, w.observer.checkInvariants());
    }
}
