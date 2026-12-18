// Single SDK-driven non-blocking host API: HostWaker, batched drainEvents with reliable
// rearm, bounded shared BufferPool, O(1) lock-free cancelOp, and reserved lifecycle events.
const std = @import("std");
const builtin = @import("builtin");
const identity = @import("../identity.zig");
const admission_policy = @import("../routing/admission_policy.zig");
const contact_sync = @import("../routing/contact_sync.zig");
const invite_window = @import("../routing/invite_window.zig");
const path_policy = @import("../routing/path_policy.zig");
const peer_address = @import("../peer_address.zig");
const budget = @import("../runtime/budget.zig");
const sync = @import("../runtime/sync.zig");
const async_ops = @import("../runtime/async_ops.zig");
const openssl = @import("../transport/openssl.zig");
const relay = @import("../transport/relay_client.zig");
const relay_control = @import("../transport/relay_control.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const ephemeral = @import("ephemeral.zig");
const stream_mod = @import("stream.zig");
const connection_mod = @import("connection.zig");
const endpoint_state = @import("endpoint_state.zig");
const relay_session = @import("relay_session.zig");
const admission = @import("admission.zig");
const peers = @import("peers.zig");
const dial = @import("dial.zig");
const datapath = @import("datapath.zig");
const probe = @import("../routing/probe.zig");
const direct_probe = @import("../routing/direct_probe.zig");

const c = openssl.c;
const PeerId = identity.PeerId;
const PeerAddress = peer_address.PeerAddress;
const StreamClass = budget.StreamClass;
const StreamOptions = types.StreamOptions;
const AsyncConnectOptions = types.AsyncConnectOptions;
const AsyncConnectAddressOptions = types.AsyncConnectAddressOptions;
const Stream = stream_mod.Stream;
const StreamState = stream_mod.StreamState;
const Connection = connection_mod.Connection;
const ConnectionState = connection_mod.ConnectionState;
const EndpointState = endpoint_state.EndpointState;

pub const OpId = async_ops.OpId;
pub const HostWaker = async_ops.HostWaker;
pub const DrainResult = async_ops.DrainResult;
pub const EventBuffer = async_ops.EventBuffer;

pub const SubmitError = error{
    EndpointClosed,
    ConnectionClosed,
    StreamClosed,
    WrongDirection,
    PeerRevoked,
    InvalidAlpn,
    ProtocolNotRegistered,
    Canceled,
    Busy,
    CapacityUnavailable,
    ResourceExhausted,
    OutOfMemory,
    ConcurrencyUnavailable,
};

/// Observed non-consuming termination/lifecycle reason reported by `submitWatchConnection`.
pub const ConnectionWatchEvent = enum {
    /// Connection was closed locally.
    closed_local,
    /// Peer or transport terminated the connection.
    connection_lost,
    /// Peer was revoked locally.
    peer_revoked,
    /// Endpoint is shutting down.
    endpoint_closed,
};

/// Observed non-consuming directional/lifecycle state reported by `submitWatchStream`.
/// Watching a stream never consumes buffered unread bytes and never steals EOF from `submitRead`.
pub const StreamWatchEvent = enum {
    /// Remote peer sent FIN on the read side (buffered unread bytes may still be read via `submitRead`).
    read_finished,
    /// Remote peer aborted the read side via QUIC `RESET_STREAM`.
    read_reset_remote,
    /// Remote peer stopped reading the write side via QUIC `STOP_SENDING`.
    write_stopped_remote,
    /// Stream (or its owning connection) was closed locally.
    closed_local,
    /// Underlying connection terminated remotely or due to transport loss.
    connection_lost,
    /// Peer was revoked locally.
    peer_revoked,
    /// Endpoint is shutting down.
    endpoint_closed,
};

pub const RelayContactsSyncResult = relay_session.RelayContactsSyncResult;

pub const AsyncRelayOpOptions = struct {
    /// Optional synchronization acknowledgement timeout in milliseconds (default: 5,000 ms).
    timeout_ms: ?u32 = null,
};

/// Options for one-shot coalesced Direct connection probing (`Endpoint.submitProbeConnection`).
pub const ConnectionProbeOptions = direct_probe.Options;

/// Outcome of a completed ordinary Direct connection probe (`OpResult.connection_probed`).
pub const ConnectionProbeOutcome = direct_probe.Outcome;

/// Evidence record returned via `OpResult.connection_probed`.
pub const ConnectionProbeResult = struct {
    outcome: ConnectionProbeOutcome,
    rtt_ns: ?u64 = null,
    path_gen: u64,
    revocation_epoch: u64,
};

/// Synchronous submission error set for `Endpoint.submitProbeConnection`.
/// Budget conflicts against an active round on the same connection (`error.ConflictingProbeOptions`)
/// are evaluated on the single-writer Reactor and delivered via `OpResult.err`.
pub const SubmitProbeError = SubmitError || error{
    InvalidOptions,
    UnsupportedCapability,
};

pub const OpResult = union(enum) {
    connected: Connection,
    connection_accepted: Connection,
    stream_opened: Stream,
    stream_accepted: Stream,
    stream_read: struct {
        buf: EventBuffer,
        eof: bool,
    },
    stream_written: usize,
    stream_finished: void,
    stream_reset: void,
    stream_read_stopped: void,
    stream_closed: void,
    connection_closed: void,
    connection_watch: ConnectionWatchEvent,
    stream_watch: StreamWatchEvent,
    peer_revoked: error{OutOfMemory}!void,
    relay_host_attached: void,
    relay_contacts_synced: RelayContactsSyncResult,
    relay_dialer_attached: void,
    relay_invite_opened: relay_session.RelayInviteOpened,
    relay_invite_closed: void,
    direct_window_opened: types.DirectPairingWindowOpened,
    direct_window_closed: void,
    connection_probed: ConnectionProbeResult,
    shutdown_complete: void,
    err: anyerror,
};

pub const EndpointEvent = union(enum) {
    op_completed: struct {
        op_id: OpId,
        result: OpResult,
    },
};

/// Internal ring entry carrying a retained `ConnectionState` provenance ref so
/// `drainEvents` and Reactor revocation share ONE atomic linearization point
/// (`cs.revoked_atomic`) with exact-once resource reclamation and zero host blocking.
pub const QueuedEvent = struct {
    event: EndpointEvent,
    conn: ?*ConnectionState = null,
};

const OpKind = enum(u8) {
    none,
    connect,
    accept_connection,
    open_stream,
    accept_stream,
    read,
    write,
    finish_write,
    reset_write,
    stop_read,
    close_stream,
    close_connection,
    watch_connection,
    watch_stream,
    revoke_peer,
    relay_host_attach,
    relay_dialer_attach,
    relay_invite_dialer_attach,
    relay_contacts_sync,
    relay_invite_open,
    relay_invite_close,
    direct_window_open,
    direct_window_close,
    direct_probe,
};

const AsyncOpRecord = struct {
    active: bool = false,
    id: OpId = .{ .index = 0, .endpoint_tag = 0, .gen = 0 },
    kind: OpKind = .none,
    conn: ?*ConnectionState = null,
    stream: ?*StreamState = null,
    dial_machine: ?*dial.AsyncDialMachine = null,
    alpn_buf: [255]u8 = undefined,
    alpn_len: u8 = 0,
    protocol_gen: ?u64 = null,
    deadline_ns: i96 = 0,
    peer_id: PeerId = .{ .bytes = @splat(0) },
    target_seq: u64 = 0,
    persist_failed: bool = false,
    unidirectional: bool = false,
    class: StreamClass = .interactive,
    max_read_bytes: usize = 0,
    app_error_code: u64 = 0,
    buf_storage: []u8 = &.{},
    buf_len: usize = 0,
    retry_len: ?usize = null,
    pinned_class: ?StreamClass = null,
    /// True once this write op holds `st.write_in_progress`.
    holds_write_lock: bool = false,
    /// True when this read op is eligible to draw from `BufferPool`'s protected reserve.
    use_protected_buf: bool = false,
    /// True while this read op holds `st.initial_read_active` for the 4 KiB cumulative prefix.
    is_initial_read: bool = false,
    /// Non-null when this op incremented `cs.active_protected_ops` (decremented on finish/abort).
    counted_protected_conn: ?*ConnectionState = null,
    /// Non-null when this op incremented `cs.active_accept_stream_ops` (decremented on finish/abort).
    counted_accept_stream_conn: ?*ConnectionState = null,
    /// Managed Relay contact sync payload (owned by op until dispatched/canceled/aborted).
    sync_revision: u64 = 0,
    sync_contacts: ?[]PeerId = null,
    sync_timeout_ns: i96 = 0,
    sync_token: u64 = 0,
    sync_dispatched: bool = false,
    /// Non-blocking async Relay attach state (owned by op until started/canceled/adopted).
    attach_cfg: ?relay_session.SavedRelay = null,
    attach_started: bool = false,
    attach_reg: ?*relay_session.RelayRegistration = null,
    /// F2 single-use invite / targeted-repair op state (secrets wiped immediately on dispatch/finish).
    invite_claim_secret: [relay_control.invite_secret_bytes]u8 = @splat(0),
    invite_id: u64 = 0,
    invite_ttl_ms: u32 = 0,
    invite_target_peer: ?PeerId = null,
    invite_repair_rev_seq: ?u64 = null,
    /// Direct-only coalesced connection probe state (owned by Reactor writer once active).
    probe_opts: ConnectionProbeOptions = .{},
    probe_dispatched: bool = false,
    probe_settled: bool = false,
    probe_settled_err: ?anyerror = null,
    probe_settled_res: ConnectionProbeResult = .{ .outcome = .unsupported_or_unknown, .path_gen = 0, .revocation_epoch = 0 },
};

// Workers can only report failure. Success requires reactor-side adoption.
const AttachDoneEntry = struct {
    op_id: OpId,
    err: anyerror,
};

const LaneInbox = struct {
    mu: sync.WakeableMutex = .{},
    buf: []u16 = &.{},
    head: usize = 0,
    count: usize = 0,

    fn tryPush(self: *LaneInbox, io: std.Io, slot_idx: u16) error{ Busy, CapacityUnavailable }!void {
        if (!self.mu.tryLockOrArmWake()) return error.Busy;
        defer self.mu.unlock(io);
        if (self.count >= self.buf.len) return error.CapacityUnavailable;
        const tail = (self.head + self.count) % self.buf.len;
        self.buf[tail] = slot_idx;
        self.count += 1;
    }

    fn pop(self: *LaneInbox, io: std.Io) ?u16 {
        self.mu.lockUncancelable(io);
        defer self.mu.unlock(io);
        if (self.count == 0) return null;
        const idx = self.buf[self.head];
        self.head = (self.head + 1) % self.buf.len;
        self.count -= 1;
        return idx;
    }
};

pub const AsyncState = struct {
    normal_cap: u16,
    protected_cap: u16,
    accept_conn_cap: u16,
    accept_stream_cap: u16,
    close_cap: u16,
    revoke_cap: u16,
    protected_end: u16,
    accept_conn_end: u16,
    accept_stream_end: u16,
    close_end: u16,
    revoke_end: u16,
    max_protected_ops_per_conn: u32,
    max_accept_stream_ops_per_conn: u32,
    slots: async_ops.OpSlotTable,
    ops: []AsyncOpRecord,
    pool: async_ops.BufferPool,
    events: async_ops.EventRing(QueuedEvent),

    /// Non-blocking bounded inbox of newly submitted ordinary slot indices.
    inbox_mu: sync.WakeableMutex = .{},
    inbox: []u16,
    inbox_head: usize = 0,
    inbox_count: usize = 0,

    /// Disjoint bounded inboxes for protected (initial read / short control / interactive),
    /// `acceptConnection`, `acceptStream` (isolated so long-lived `acceptConnection` ops
    /// cannot starve `acceptStream` on existing connections!), and close/abort ops.
    protected_inbox: LaneInbox = .{},
    accept_conn_inbox: LaneInbox = .{},
    accept_stream_inbox: LaneInbox = .{},
    close_inbox: LaneInbox = .{},

    /// Dedicated priority inbox for `submitRevokePeer` Reactor teardowns (never blocked by normal ops).
    revoke_inbox_mu: sync.WakeableMutex = .{},
    revoke_inbox: []u16,
    revoke_inbox_head: usize = 0,
    revoke_inbox_count: usize = 0,

    /// Bounded ABA-safe completion queue for off-Reactor `submitAttachRelayHost` /
    /// `submitAttachRelayDialer` workers (matches exact `OpId` on Reactor before settling).
    attach_done_mu: sync.WakeableMutex = .{},
    attach_done: [16]AttachDoneEntry = undefined,
    attach_done_head: usize = 0,
    attach_done_count: usize = 0,

    /// Only the Reactor touches this set. Never scan host-owned slots on completion.
    pending_probes: std.StaticBitSet(async_ops.max_async_ops_default) = .empty,

    /// Intrusive lock-free Treiber stacks handed off from host `drainEvents` (scrubbed
    /// handles and final `ConnectionState` reference drops) to the single-writer Reactor.
    /// Bounded strictly by live `Limits` objects, zero heap allocation, zero mutexes,
    /// and mathematically infallible (no blocking fallback possible on the host thread).
    deferred_close_streams_head: std.atomic.Value(?*StreamState) = .init(null),
    deferred_close_conns_head: std.atomic.Value(?*ConnectionState) = .init(null),
    deferred_release_conns_head: std.atomic.Value(?*ConnectionState) = .init(null),
    /// Reactor-private continuation heads for bounded per-turn draining of detached stacks.
    reactor_close_streams: ?*StreamState = null,
    reactor_close_conns: ?*ConnectionState = null,
    reactor_release_conns: ?*ConnectionState = null,

    /// Per-lane round-robin cursors for weighted fair stepping across connections and lanes.
    rr_cursor: usize = 0,
    protected_rr_cursor: usize = 0,
    accept_conn_rr_cursor: usize = 0,
    accept_stream_rr_cursor: usize = 0,
    close_rr_cursor: usize = 0,

    /// Zero-spawn Reactor-driven shutdown coordination (`submitShutdown` never calls `std.Thread.spawn`).
    shutdown_mu: sync.WakeableMutex = .{},
    shutdown_requested: bool = false,
    shutdown_completed: bool = false,
    shutdown_op_id: OpId = .{ .index = 0, .endpoint_tag = 0, .gen = 0 },
    shutdown_pending: std.atomic.Value(bool) = .init(false),

    /// Test-only deterministic hook invoked in `finishOpOnReactor` AFTER trust check
    /// and right BEFORE `events.pushGuaranteed`.
    test_before_publish_fn: ?*const fn (ctx: ?*anyopaque, op_id: OpId) void = null,
    test_before_publish_ctx: ?*anyopaque = null,
    /// Test-only fault injection for `SSL_new_stream` returning `null` with a specific
    /// OpenSSL error reason (0 = disabled).
    test_force_new_stream_null_reason: std.atomic.Value(c_int) = .init(0),
    /// Test-only gate suspending `stepOnReactor` inbox/op execution without blocking Reactor commands.
    test_pause_step: std.atomic.Value(bool) = .init(false),

    pub fn create(ep: *EndpointState) error{ OutOfMemory, ResourceExhausted }!*AsyncState {
        const alloc = ep.allocator();

        // Scale disjoint lane capacities cleanly inside `Limits.max_tracked_memory` so small
        // budgets (e.g. 256 KiB - 512 KiB) preserve all 7 isolated partitions and 1-to-1
        // completion guarantees without exhausting tracked memory on metadata alone.
        var normal_cap: u16 = async_ops.max_async_ops_default;
        var protected_cap: u16 = async_ops.protected_async_ops_default;
        var accept_conn_cap: u16 = async_ops.accept_conn_async_ops_default;
        var accept_stream_cap: u16 = async_ops.accept_stream_async_ops_default;
        var close_cap: u16 = async_ops.close_async_ops_default;
        var revoke_cap: u16 = async_ops.revoke_async_ops_cap;
        if (ep.limits.max_tracked_memory < 1024 * 1024) {
            const per_slot = @sizeOf(async_ops.OpSlotMeta) + @sizeOf(AsyncOpRecord) + @sizeOf(QueuedEvent) + @sizeOf(u16);
            const max_slots = (ep.limits.max_tracked_memory / 3) / @max(per_slot, 1);
            if (max_slots < 417) {
                if (max_slots >= 128) {
                    normal_cap = 64;
                    protected_cap = 20;
                    accept_conn_cap = 8;
                    accept_stream_cap = 12;
                    close_cap = 12;
                    revoke_cap = 8;
                } else {
                    normal_cap = 16;
                    protected_cap = 8;
                    accept_conn_cap = 4;
                    accept_stream_cap = 8;
                    close_cap = 8;
                    revoke_cap = 4;
                }
            }
        }
        const protected_end: u16 = normal_cap + protected_cap;
        const accept_conn_end: u16 = protected_end + accept_conn_cap;
        const accept_stream_end: u16 = accept_conn_end + accept_stream_cap;
        const close_end: u16 = accept_stream_end + close_cap;
        const revoke_end: u16 = close_end + revoke_cap;
        const total_cap: u16 = revoke_end + async_ops.shutdown_async_ops_cap;

        const self = try alloc.create(AsyncState);
        errdefer alloc.destroy(self);

        var slots = try async_ops.OpSlotTable.init(alloc, total_cap);
        errdefer slots.deinit(alloc);

        const ops = try alloc.alloc(AsyncOpRecord, total_cap);
        errdefer alloc.free(ops);
        for (ops) |*o| o.* = .{};

        const inbox = try alloc.alloc(u16, normal_cap);
        errdefer alloc.free(inbox);

        const protected_inbox_buf = try alloc.alloc(u16, protected_cap);
        errdefer alloc.free(protected_inbox_buf);

        const accept_conn_inbox_buf = try alloc.alloc(u16, accept_conn_cap);
        errdefer alloc.free(accept_conn_inbox_buf);

        const accept_stream_inbox_buf = try alloc.alloc(u16, accept_stream_cap);
        errdefer alloc.free(accept_stream_inbox_buf);

        const close_inbox_buf = try alloc.alloc(u16, close_cap);
        errdefer alloc.free(close_inbox_buf);

        const revoke_inbox = try alloc.alloc(u16, revoke_cap);
        errdefer alloc.free(revoke_inbox);

        // Exact 1-to-1 completion ring capacity matching total disjoint op slots:
        // every accepted op owns its completion slot until drained or reclaimed in `deinit`.
        var events = try async_ops.EventRing(QueuedEvent).initExact(alloc, total_cap);
        errdefer events.deinit(alloc);

        const max_pool_bufs = @max(
            @as(usize, 6),
            @min(@as(usize, async_ops.BufferPool.max_pending_returns), ep.limits.max_tracked_memory / (async_ops.default_pool_chunk_bytes * 4)),
        );
        const protected_bufs = @max(@as(usize, 2), @min(max_pool_bufs / 4, max_pool_bufs -| 2));
        const max_prot_per_owner = @max(@as(usize, 1), protected_bufs / 2);

        self.* = .{
            .normal_cap = normal_cap,
            .protected_cap = protected_cap,
            .accept_conn_cap = accept_conn_cap,
            .accept_stream_cap = accept_stream_cap,
            .close_cap = close_cap,
            .revoke_cap = revoke_cap,
            .protected_end = protected_end,
            .accept_conn_end = accept_conn_end,
            .accept_stream_end = accept_stream_end,
            .close_end = close_end,
            .revoke_end = revoke_end,
            .max_protected_ops_per_conn = @max(@as(u32, 2), @as(u32, protected_cap / 4)),
            .max_accept_stream_ops_per_conn = @max(@as(u32, 2), @as(u32, accept_stream_cap / 8)),
            .slots = slots,
            .ops = ops,
            .pool = .{
                .max_live_buffers = max_pool_bufs,
                .protected_reserve = protected_bufs,
                .max_protected_per_owner = max_prot_per_owner,
            },
            .events = events,
            .inbox = inbox,
            .protected_inbox = .{ .buf = protected_inbox_buf },
            .accept_conn_inbox = .{ .buf = accept_conn_inbox_buf },
            .accept_stream_inbox = .{ .buf = accept_stream_inbox_buf },
            .close_inbox = .{ .buf = close_inbox_buf },
            .revoke_inbox = revoke_inbox,
        };
        self.slots.configureLanes(normal_cap, protected_end, accept_conn_end, accept_stream_end, close_end, revoke_end, self, retryWakeEvents);
        self.pool.setCapacityWakes(ep.io, &ep.reactor_wake, self, retryWakeEvents);
        self.events.mu.setRetryWake(self, retryWakeEvents);
        self.slots.mu.setRetryWake(self, retryWakeEvents);
        self.pool.mu.setRetryWake(self, retryWakeEvents);
        self.inbox_mu.setRetryWake(self, retryWakeEvents);
        self.protected_inbox.mu.setRetryWake(self, retryWakeEvents);
        self.accept_conn_inbox.mu.setRetryWake(self, retryWakeEvents);
        self.accept_stream_inbox.mu.setRetryWake(self, retryWakeEvents);
        self.close_inbox.mu.setRetryWake(self, retryWakeEvents);
        self.revoke_inbox_mu.setRetryWake(self, retryWakeEvents);
        self.shutdown_mu.setRetryWake(self, retryWakeEvents);
        ep.mutex.setRetryWake(self, retryWakeEvents);
        ep.client_init_mutex.setRetryWake(self, retryWakeEvents);
        return self;
    }

    fn retryWakeEvents(raw: ?*anyopaque, io: std.Io) void {
        const self: *AsyncState = @ptrCast(@alignCast(raw orelse return));
        self.events.triggerRetryWake(io);
    }

    fn tryClaimPerConnQuota(counter: *std.atomic.Value(u32), max_cap: u32) bool {
        var cur = counter.load(.acquire);
        while (cur < max_cap) {
            if (counter.cmpxchgWeak(cur, cur + 1, .acq_rel, .acquire)) |actual| {
                cur = actual;
            } else return true;
        }
        return false;
    }

    fn releasePerConnQuota(
        self: *AsyncState,
        counter: *std.atomic.Value(u32),
        wait_flag: *std.atomic.Value(bool),
        io: std.Io,
    ) void {
        const prev = counter.fetchSub(1, .seq_cst);
        std.debug.assert(prev > 0);
        // Wake ONLY if THIS SAME connection previously armed its per-connection cap wait flag
        // (eliminating cross-connection spurious wakes when another connection finishes an op).
        if (wait_flag.swap(false, .acq_rel)) {
            self.events.triggerRetryWake(io);
        }
    }

    pub fn tryAllocateNormalSlot(self: *AsyncState, io: std.Io) error{ Busy, CapacityUnavailable, ResourceExhausted }!OpId {
        return self.slots.tryAllocateSlotInRange(io, 0, self.normal_cap, async_ops.slot_lane_ordinary);
    }

    pub fn tryAllocateProtectedSlot(self: *AsyncState, io: std.Io) error{ Busy, CapacityUnavailable, ResourceExhausted }!OpId {
        return self.slots.tryAllocateSlotInRange(io, self.normal_cap, self.protected_end, async_ops.slot_lane_protected);
    }

    pub fn tryAllocateAcceptConnSlot(self: *AsyncState, io: std.Io) error{ Busy, CapacityUnavailable, ResourceExhausted }!OpId {
        return self.slots.tryAllocateSlotInRange(io, self.protected_end, self.accept_conn_end, async_ops.slot_lane_accept_conn);
    }

    pub fn tryAllocateAcceptStreamSlot(self: *AsyncState, io: std.Io) error{ Busy, CapacityUnavailable, ResourceExhausted }!OpId {
        return self.slots.tryAllocateSlotInRange(io, self.accept_conn_end, self.accept_stream_end, async_ops.slot_lane_accept_stream);
    }

    pub fn tryAllocateCloseSlot(self: *AsyncState, io: std.Io) error{ Busy, CapacityUnavailable, ResourceExhausted }!OpId {
        return self.slots.tryAllocateSlotInRange(io, self.accept_stream_end, self.close_end, async_ops.slot_lane_close);
    }

    pub fn tryAllocateRevokeSlot(self: *AsyncState, io: std.Io) error{ Busy, CapacityUnavailable, ResourceExhausted }!OpId {
        return self.slots.tryAllocateSlotInRange(io, self.close_end, self.revoke_end, async_ops.slot_lane_revoke);
    }

    pub fn tryAllocateShutdownSlot(self: *AsyncState, io: std.Io) error{ Busy, CapacityUnavailable, ResourceExhausted }!OpId {
        return self.slots.tryAllocateSlotInRange(io, self.revoke_end, self.revoke_end + async_ops.shutdown_async_ops_cap, async_ops.slot_lane_shutdown);
    }

    const SlotLease = struct {
        id: OpId,
        is_protected: bool = false,
        is_accept_stream: bool = false,
        counted_protected: bool = false,
        counted_accept_stream: bool = false,
    };

    /// Allocate a slot in the `protected` lane subject to `cs`'s per-connection cap; if either
    /// the per-connection cap or `protected` lane is temporarily full, transparently falls back
    /// to the `ordinary` lane before returning `CapacityUnavailable` (arming `cs.protected_cap_wait`
    /// with Dekker recheck so ONLY this connection's release or an ordinary release wakes it!).
    fn tryAllocateProtectedOrOrdinary(
        self: *AsyncState,
        io: std.Io,
        cs: *ConnectionState,
    ) error{ Busy, CapacityUnavailable, ResourceExhausted }!SlotLease {
        if (tryClaimPerConnQuota(&cs.active_protected_ops, self.max_protected_ops_per_conn)) {
            if (self.tryAllocateProtectedSlot(io)) |id| {
                return .{ .id = id, .is_protected = true, .counted_protected = true };
            } else |err| switch (err) {
                error.Busy => {
                    _ = cs.active_protected_ops.fetchSub(1, .acq_rel);
                    return error.Busy;
                },
                error.CapacityUnavailable, error.ResourceExhausted => {
                    _ = cs.active_protected_ops.fetchSub(1, .acq_rel);
                    // Protected lane full; try ordinary lane before returning pressure.
                },
            }
        } else {
            // Register per-connection wait flag and Dekker-recheck per-conn quota once.
            cs.protected_cap_wait.store(true, .seq_cst);
            if (tryClaimPerConnQuota(&cs.active_protected_ops, self.max_protected_ops_per_conn)) {
                cs.protected_cap_wait.store(false, .release);
                if (self.tryAllocateProtectedSlot(io)) |id| {
                    return .{ .id = id, .is_protected = true, .counted_protected = true };
                } else |err| switch (err) {
                    error.Busy => {
                        _ = cs.active_protected_ops.fetchSub(1, .acq_rel);
                        return error.Busy;
                    },
                    error.CapacityUnavailable, error.ResourceExhausted => {
                        _ = cs.active_protected_ops.fetchSub(1, .acq_rel);
                    },
                }
            }
        }
        const id = try self.tryAllocateNormalSlot(io);
        return .{ .id = id };
    }

    /// Allocate a slot in the dedicated `accept_stream` lane for `submitAcceptStream` (completely
    /// isolated from long-lived `submitAcceptConnection` ops!), subject to `cs`'s per-connection cap,
    /// falling back to `ordinary` when `cs` already holds its per-connection `accept_stream` cap.
    fn tryAllocateAcceptStreamOrOrdinary(
        self: *AsyncState,
        io: std.Io,
        cs: *ConnectionState,
    ) error{ Busy, CapacityUnavailable, ResourceExhausted }!SlotLease {
        if (tryClaimPerConnQuota(&cs.active_accept_stream_ops, self.max_accept_stream_ops_per_conn)) {
            if (self.tryAllocateAcceptStreamSlot(io)) |id| {
                return .{ .id = id, .is_accept_stream = true, .counted_accept_stream = true };
            } else |err| switch (err) {
                error.Busy => {
                    _ = cs.active_accept_stream_ops.fetchSub(1, .acq_rel);
                    return error.Busy;
                },
                error.CapacityUnavailable, error.ResourceExhausted => {
                    _ = cs.active_accept_stream_ops.fetchSub(1, .acq_rel);
                },
            }
        } else {
            cs.accept_stream_cap_wait.store(true, .seq_cst);
            if (tryClaimPerConnQuota(&cs.active_accept_stream_ops, self.max_accept_stream_ops_per_conn)) {
                cs.accept_stream_cap_wait.store(false, .release);
                if (self.tryAllocateAcceptStreamSlot(io)) |id| {
                    return .{ .id = id, .is_accept_stream = true, .counted_accept_stream = true };
                } else |err| switch (err) {
                    error.Busy => {
                        _ = cs.active_accept_stream_ops.fetchSub(1, .acq_rel);
                        return error.Busy;
                    },
                    error.CapacityUnavailable, error.ResourceExhausted => {
                        _ = cs.active_accept_stream_ops.fetchSub(1, .acq_rel);
                    },
                }
            }
        }
        const id = try self.tryAllocateNormalSlot(io);
        return .{ .id = id };
    }

    fn tryPushInbox(self: *AsyncState, io: std.Io, slot_idx: u16) error{ Busy, CapacityUnavailable }!void {
        if (!self.inbox_mu.tryLockOrArmWake()) return error.Busy;
        defer self.inbox_mu.unlock(io);
        if (self.inbox_count >= self.inbox.len) return error.CapacityUnavailable;
        const tail = (self.inbox_head + self.inbox_count) % self.inbox.len;
        self.inbox[tail] = slot_idx;
        self.inbox_count += 1;
    }

    fn tryPushLaneInbox(self: *AsyncState, io: std.Io, lease: SlotLease) error{ Busy, CapacityUnavailable }!void {
        if (lease.is_protected) return self.protected_inbox.tryPush(io, lease.id.index);
        if (lease.is_accept_stream) return self.accept_stream_inbox.tryPush(io, lease.id.index);
        return self.tryPushInbox(io, lease.id.index);
    }

    fn popInbox(self: *AsyncState, io: std.Io) ?u16 {
        self.inbox_mu.lockUncancelable(io);
        defer self.inbox_mu.unlock(io);
        if (self.inbox_count == 0) return null;
        const idx = self.inbox[self.inbox_head];
        self.inbox_head = (self.inbox_head + 1) % self.inbox.len;
        self.inbox_count -= 1;
        return idx;
    }

    fn pushRevokeInboxLocked(self: *AsyncState, slot_idx: u16) bool {
        if (self.revoke_inbox_count >= self.revoke_inbox.len) return false;
        const tail = (self.revoke_inbox_head + self.revoke_inbox_count) % self.revoke_inbox.len;
        self.revoke_inbox[tail] = slot_idx;
        self.revoke_inbox_count += 1;
        return true;
    }

    fn popRevokeInbox(self: *AsyncState, io: std.Io) ?u16 {
        self.revoke_inbox_mu.lockUncancelable(io);
        defer self.revoke_inbox_mu.unlock(io);
        if (self.revoke_inbox_count == 0) return null;
        const idx = self.revoke_inbox[self.revoke_inbox_head];
        self.revoke_inbox_head = (self.revoke_inbox_head + 1) % self.revoke_inbox.len;
        self.revoke_inbox_count -= 1;
        return idx;
    }

    pub fn pushAttachDone(self: *AsyncState, io: std.Io, op_id: OpId, err: anyerror) void {
        self.attach_done_mu.lockUncancelable(io);
        if (self.attach_done_count < self.attach_done.len) {
            const tail = (self.attach_done_head + self.attach_done_count) % self.attach_done.len;
            self.attach_done[tail] = .{ .op_id = op_id, .err = err };
            self.attach_done_count += 1;
        }
        self.attach_done_mu.unlock(io);
    }

    pub fn popAttachDone(self: *AsyncState, io: std.Io) ?AttachDoneEntry {
        self.attach_done_mu.lockUncancelable(io);
        defer self.attach_done_mu.unlock(io);
        if (self.attach_done_count == 0) return null;
        const item = self.attach_done[self.attach_done_head];
        self.attach_done_head = (self.attach_done_head + 1) % self.attach_done.len;
        self.attach_done_count -= 1;
        return item;
    }

    /// Infallible O(1) lock-free intrusive push for scrubbed stream handles (zero mutex, never full).
    fn pushDeferredCloseStream(self: *AsyncState, st: *StreamState) void {
        const already = st.deferred_close_queued.swap(true, .acq_rel);
        std.debug.assert(!already);
        var head = self.deferred_close_streams_head.load(.acquire);
        while (true) {
            st.deferred_close_next = head;
            if (self.deferred_close_streams_head.cmpxchgWeak(head, st, .acq_rel, .acquire)) |actual| {
                head = actual;
            } else return;
        }
    }

    fn popDeferredCloseStream(self: *AsyncState) ?*StreamState {
        if (self.reactor_close_streams == null) {
            self.reactor_close_streams = self.deferred_close_streams_head.swap(null, .acq_rel);
        }
        const st = self.reactor_close_streams orelse return null;
        self.reactor_close_streams = st.deferred_close_next;
        st.deferred_close_next = null;
        return st;
    }

    /// Infallible O(1) lock-free intrusive push for scrubbed connection handles (zero mutex, never full).
    fn pushDeferredCloseConn(self: *AsyncState, cs: *ConnectionState) void {
        const already = cs.deferred_close_queued.swap(true, .acq_rel);
        std.debug.assert(!already);
        var head = self.deferred_close_conns_head.load(.acquire);
        while (true) {
            cs.deferred_close_next = head;
            if (self.deferred_close_conns_head.cmpxchgWeak(head, cs, .acq_rel, .acquire)) |actual| {
                head = actual;
            } else return;
        }
    }

    fn popDeferredCloseConn(self: *AsyncState) ?*ConnectionState {
        if (self.reactor_close_conns == null) {
            self.reactor_close_conns = self.deferred_close_conns_head.swap(null, .acq_rel);
        }
        const cs = self.reactor_close_conns orelse return null;
        self.reactor_close_conns = cs.deferred_close_next;
        cs.deferred_close_next = null;
        return cs;
    }

    /// Infallible O(1) lock-free intrusive push for final `ConnectionState` ref drops (`refs == 1`)
    /// so `drainEvents` never calls `unregisterOwnedConnection` / `freeResources` on the host thread.
    fn pushDeferredReleaseConn(self: *AsyncState, cs: *ConnectionState) void {
        var head = self.deferred_release_conns_head.load(.acquire);
        while (true) {
            cs.deferred_release_next = head;
            if (self.deferred_release_conns_head.cmpxchgWeak(head, cs, .acq_rel, .acquire)) |actual| {
                head = actual;
            } else return;
        }
    }

    fn popDeferredReleaseConn(self: *AsyncState) ?*ConnectionState {
        if (self.reactor_release_conns == null) {
            self.reactor_release_conns = self.deferred_release_conns_head.swap(null, .acq_rel);
        }
        const cs = self.reactor_release_conns orelse return null;
        self.reactor_release_conns = cs.deferred_release_next;
        cs.deferred_release_next = null;
        return cs;
    }

    /// Single-pass Reactor-thread scrub of still-undrained `QueuedEvent` entries bound to a
    /// closed, expired, disconnected, or second-revoked F2 invite route `r`. Runs strictly on
    /// the single-writer Reactor (serialized by `events.mu`) so `drainEvents` and this scrub
    /// execute exact-once reclamation with zero double-free, zero double-close, and zero host
    /// blocking while leaving sibling ordinary connections completely untouched.
    pub fn scrubInviteRouteEventsOnReactor(self: *AsyncState, ep: *EndpointState, r: *ephemeral.EphemeralRelayRoute, term_err: anyerror) void {
        ep.assertReactorWriter();
        var bufs_to_free: [32][]u8 = undefined;
        var streams_to_close: [32]*StreamState = undefined;
        var conns_to_close: [32]*ConnectionState = undefined;
        var conns_to_release: [32]*ConnectionState = undefined;

        while (true) {
            var buf_count: usize = 0;
            var stream_count: usize = 0;
            var close_conn_count: usize = 0;
            var conn_count: usize = 0;
            var more = false;

            self.events.mu.lockUncancelable(ep.io);
            const cap = self.events.buf.len;
            var i: usize = 0;
            while (i < self.events.count) : (i += 1) {
                const idx = (self.events.head + i) % cap;
                const entry = &self.events.buf[idx];
                const cs = entry.conn orelse continue;
                if (cs.ephemeral_route != r) continue;

                if (conn_count >= conns_to_release.len) {
                    more = true;
                    break;
                }
                const err_out: anyerror = if (cs.revoked_atomic.load(.acquire)) error.PeerRevoked else term_err;
                switch (entry.event.op_completed.result) {
                    .stream_read => |rd| {
                        if (rd.buf.storage.len > 0) {
                            if (buf_count >= bufs_to_free.len) {
                                more = true;
                                break;
                            }
                            bufs_to_free[buf_count] = rd.buf.storage;
                            buf_count += 1;
                        }
                        entry.event.op_completed.result = .{ .err = err_out };
                    },
                    .stream_opened, .stream_accepted => |s_val| {
                        if (s_val.state) |st| {
                            if (stream_count >= streams_to_close.len) {
                                more = true;
                                break;
                            }
                            streams_to_close[stream_count] = st;
                            stream_count += 1;
                        }
                        entry.event.op_completed.result = .{ .err = err_out };
                    },
                    .connected, .connection_accepted => |c_val| {
                        if (c_val.state) |c_st| {
                            if (close_conn_count >= conns_to_close.len) {
                                more = true;
                                break;
                            }
                            conns_to_close[close_conn_count] = c_st;
                            close_conn_count += 1;
                        }
                        entry.event.op_completed.result = .{ .err = err_out };
                    },
                    .connection_probed => {
                        entry.event.op_completed.result = .{ .err = err_out };
                    },
                    else => {},
                }
                entry.conn = null;
                conns_to_release[conn_count] = cs;
                conn_count += 1;
            }
            self.events.mu.unlock(ep.io);

            for (bufs_to_free[0..buf_count]) |b| self.pool.release(ep.io, ep.allocator(), b);
            for (streams_to_close[0..stream_count]) |st| stream_mod.closeStateOnWriter(ep, st);
            for (conns_to_close[0..close_conn_count]) |c_st| connection_mod.closeStateOnWriter(ep, c_st);
            for (conns_to_release[0..conn_count]) |cs| cs.release();
            if (!more) break;
        }
    }

    /// Single-pass Reactor-thread scrub of still-undrained `QueuedEvent` entries bound to a
    /// closed, expired, replaced, or second-revoked local Direct pairing/repair window.
    pub fn scrubDirectWindowEventsOnReactor(self: *AsyncState, ep: *EndpointState, window_id: u64, term_err: anyerror) void {
        ep.assertReactorWriter();
        var bufs_to_free: [32][]u8 = undefined;
        var streams_to_close: [32]*StreamState = undefined;
        var conns_to_close: [32]*ConnectionState = undefined;
        var conns_to_release: [32]*ConnectionState = undefined;

        while (true) {
            var buf_count: usize = 0;
            var stream_count: usize = 0;
            var close_conn_count: usize = 0;
            var conn_count: usize = 0;
            var more = false;

            self.events.mu.lockUncancelable(ep.io);
            const cap = self.events.buf.len;
            var i: usize = 0;
            while (i < self.events.count) : (i += 1) {
                const idx = (self.events.head + i) % cap;
                const entry = &self.events.buf[idx];
                const cs = entry.conn orelse continue;
                if (cs.origin != .direct_window or cs.origin.direct_window.window_id != window_id) continue;

                if (conn_count >= conns_to_release.len) {
                    more = true;
                    break;
                }
                const err_out: anyerror = if (cs.revoked_atomic.load(.acquire)) error.PeerRevoked else term_err;
                switch (entry.event.op_completed.result) {
                    .stream_read => |rd| {
                        if (rd.buf.storage.len > 0) {
                            if (buf_count >= bufs_to_free.len) {
                                more = true;
                                break;
                            }
                            bufs_to_free[buf_count] = rd.buf.storage;
                            buf_count += 1;
                        }
                        entry.event.op_completed.result = .{ .err = err_out };
                    },
                    .stream_opened, .stream_accepted => |s_val| {
                        if (s_val.state) |st| {
                            if (stream_count >= streams_to_close.len) {
                                more = true;
                                break;
                            }
                            streams_to_close[stream_count] = st;
                            stream_count += 1;
                        }
                        entry.event.op_completed.result = .{ .err = err_out };
                    },
                    .connected, .connection_accepted => |c_val| {
                        if (c_val.state) |c_st| {
                            if (close_conn_count >= conns_to_close.len) {
                                more = true;
                                break;
                            }
                            conns_to_close[close_conn_count] = c_st;
                            close_conn_count += 1;
                        }
                        entry.event.op_completed.result = .{ .err = err_out };
                    },
                    .connection_probed => {
                        entry.event.op_completed.result = .{ .err = err_out };
                    },
                    else => {},
                }
                entry.conn = null;
                conns_to_release[conn_count] = cs;
                conn_count += 1;
            }
            self.events.mu.unlock(ep.io);

            for (bufs_to_free[0..buf_count]) |b| self.pool.release(ep.io, ep.allocator(), b);
            for (streams_to_close[0..stream_count]) |st| stream_mod.closeStateOnWriter(ep, st);
            for (conns_to_close[0..close_conn_count]) |c_st| connection_mod.closeStateOnWriter(ep, c_st);
            for (conns_to_release[0..conn_count]) |cs| cs.release();
            if (!more) break;
        }
    }
};

pub fn isShutdownPending(ep: *EndpointState) bool {
    const as = ep.async_state_atomic.load(.acquire) orelse return false;
    return as.shutdown_pending.load(.acquire);
}

/// Complete the pending `submitShutdown` op exactly once (safe to call from either
/// `shutdownFromReactor` or `shutdownAll` when racing with `deinit`).
pub fn completeShutdownOp(ep: *EndpointState) void {
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    as.shutdown_mu.lockUncancelable(ep.io);
    if (!as.shutdown_requested or as.shutdown_completed) {
        as.shutdown_mu.unlock(ep.io);
        return;
    }
    const id = as.shutdown_op_id;
    as.shutdown_completed = true;
    as.shutdown_pending.store(false, .release);
    as.shutdown_mu.unlock(ep.io);

    as.slots.markCompleted(id);
    as.events.pushGuaranteed(ep.io, .{
        .event = .{
            .op_completed = .{
                .op_id = id,
                .result = .shutdown_complete,
            },
        },
    });
}

pub fn ensureAsyncState(ep: *EndpointState) error{ EndpointClosed, OutOfMemory, ResourceExhausted }!*AsyncState {
    if (ep.isClosing()) return error.EndpointClosed;
    if (ep.async_state_atomic.load(.acquire)) |existing| return existing;

    // Dedicated init mutex — never blocks on `client_init_mutex` or `ep.mutex`!
    ep.async_init_mu.lock();
    defer ep.async_init_mu.unlock();
    if (ep.isClosing()) return error.EndpointClosed;
    if (ep.async_state) |existing| return existing;

    const created = try AsyncState.create(ep);
    ep.async_state = created;
    ep.async_state_atomic.store(created, .release);
    return created;
}

/// Bounded, retryable host helper: lock-free once `AsyncState` is initialized (e.g. via
/// `setHostWaker` setup barrier); returns `error.Busy` if another thread is initializing it.
pub fn tryEnsureAsyncState(ep: *EndpointState) error{ Busy, EndpointClosed, OutOfMemory, ResourceExhausted }!*AsyncState {
    if (ep.isClosing()) return error.EndpointClosed;
    if (ep.async_state_atomic.load(.acquire)) |existing| return existing;

    if (!ep.async_init_mu.tryLock()) return error.Busy;
    defer ep.async_init_mu.unlock();
    if (ep.isClosing()) return error.EndpointClosed;
    if (ep.async_state) |existing| return existing;

    const created = try AsyncState.create(ep);
    ep.async_state = created;
    ep.async_state_atomic.store(created, .release);
    return created;
}

/// Explicit offline setup/teardown barrier for host event-loop integration:
/// - Installing a non-null `HostWaker` eagerly initializes `AsyncState` and starts the
///   single-writer Reactor so subsequent hot-loop `submit*` calls never touch init locks.
/// - Passing `null` enforces a strict callback completion barrier (waiting for all in-flight
///   `HostWaker.trigger()` invocations to finish before returning) without starting a Reactor.
pub fn setHostWaker(ep: *EndpointState, waker: ?HostWaker) error{ EndpointClosed, OutOfMemory, ResourceExhausted, ConcurrencyUnavailable }!void {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const as = try ensureAsyncState(ep);
    if (waker != null) {
        try dial.ensureReactorStarted(ep);
    }
    as.events.setWaker(ep.io, waker);
    if (waker != null and ep.status_dirty.load(.acquire)) {
        as.events.triggerStatusWake(ep.io);
    }
}

pub fn triggerStatusWake(ep: *EndpointState) void {
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    as.events.triggerStatusWake(ep.io);
}

pub fn drainEvents(ep: *EndpointState, out: []EndpointEvent) DrainResult {
    ep.status_wake_needed.store(false, .seq_cst);
    const status_changed = ep.status_dirty.swap(false, .seq_cst);
    const as = ep.async_state_atomic.load(.acquire) orelse return .{
        .count = 0,
        .has_more = false,
        .contended = false,
        .status_changed = status_changed,
    };
    var total_drained: usize = 0;
    var has_more = false;
    var contended = false;
    var wake_reactor = false;
    var cached_now_ns: ?i96 = null;
    var tmp: [32]QueuedEvent = undefined;

    while (total_drained < out.len) {
        const want = @min(tmp.len, out.len - total_drained);
        const dr = as.events.tryDrainOrArmWake(ep.io, tmp[0..want]);
        for (tmp[0..dr.count]) |qev| {
            var ev = qev.event;
            // Single atomic linearization point on claim: if `cs.revoked_atomic` was set
            // synchronously by `fencePeerRevocationSync` OR an invite route was closed/expired
            // (even BEFORE Reactor's scrub pass), scrub exact-once here without ever blocking
            // the host thread on `s.close()` or `ep.mutex`!
            if (qev.conn) |cs| {
                const scrub_err: ?anyerror = blk: {
                    if (cs.revoked_atomic.load(.acquire)) break :blk error.PeerRevoked;
                    if (cs.ephemeral_route) |r| {
                        if (r.isInviteRoute()) {
                            if (r.invite_closed_atomic.load(.acquire)) break :blk error.ConnectionLost;
                            const now_ns = cached_now_ns orelse nblk: {
                                const t = std.Io.Clock.awake.now(ep.io).nanoseconds;
                                cached_now_ns = t;
                                break :nblk t;
                            };
                            if (r.isInviteExpired(now_ns)) break :blk error.ConnectionLost;
                        }
                    }
                    if (cs.origin == .direct_window) {
                        if (cs.direct_window_closed_atomic.load(.acquire)) break :blk error.ConnectionLost;
                        const now_ns = cached_now_ns orelse nblk: {
                            const t = std.Io.Clock.awake.now(ep.io).nanoseconds;
                            cached_now_ns = t;
                            break :nblk t;
                        };
                        if (cs.isDirectWindowClosedOrExpired(now_ns)) break :blk error.ConnectionLost;
                    }
                    break :blk null;
                };
                if (scrub_err) |se| {
                    switch (ev.op_completed.result) {
                        .stream_read => |rd| {
                            if (rd.buf.storage.len > 0) as.pool.releaseNonBlocking(ep.io, ep.allocator(), rd.buf.storage);
                            ev.op_completed.result = .{ .err = se };
                        },
                        .stream_opened, .stream_accepted => |s_val| {
                            if (s_val.state) |st| {
                                as.pushDeferredCloseStream(st);
                                wake_reactor = true;
                            }
                            ev.op_completed.result = .{ .err = se };
                        },
                        .connected, .connection_accepted => |c_val| {
                            if (c_val.state) |c_st| {
                                as.pushDeferredCloseConn(c_st);
                                wake_reactor = true;
                            }
                            ev.op_completed.result = .{ .err = se };
                        },
                        .connection_probed => {
                            ev.op_completed.result = .{ .err = se };
                        },
                        else => {},
                    }
                }
                // Never drop the very last `ConnectionState` reference (`1 -> 0`) on the host
                // thread (avoids acquiring `ep.owned_mutex` or `tracker.mutex` in `drainEvents`).
                if (!cs.tryReleaseNonLast()) {
                    as.pushDeferredReleaseConn(cs);
                    wake_reactor = true;
                }
            }
            // An unclaimed result can outlive a network change. Preserve the
            // evidence generation, but never present stale RTT or health as current.
            if (ev.op_completed.result == .connection_probed) {
                const result = &ev.op_completed.result.connection_probed;
                if (result.path_gen != ep.direct_network_epoch.load(.acquire)) {
                    result.outcome = .invalidated;
                    result.rtt_ns = null;
                }
            }
            out[total_drained] = ev;
            total_drained += 1;
            // Lock-free O(1) slot release ONLY AFTER the host has claimed its completion event,
            // waking any host submission waiting on `CapacityUnavailable` for this slot's lane.
            as.slots.releaseSlotWithWake(ev.op_completed.op_id, ep.io);
        }
        has_more = dr.has_more;
        contended = dr.contended;
        if (dr.count == 0 or !has_more) break;
    }
    if (total_drained > 0 or wake_reactor) ep.reactor_wake.signal();
    return .{
        .count = total_drained,
        .has_more = has_more,
        .contended = contended,
        .status_changed = status_changed,
    };
}

/// Single-pass Reactor-thread scrub of still-undrained `QueuedEvent` entries matching
/// `(peer_id, started_rev_seq < target_seq)`. Runs strictly on the single-writer Reactor
/// so closing scrubbed streams executes inline (`Stream.closeStateOnWriter`) with zero
/// `submitReactorCmd` blocking and exact-once reclamation serialized by `events.mu`.
fn scrubRevokedEventsOnReactor(ep: *EndpointState, as: *AsyncState, peer_id: PeerId, target_seq: u64) void {
    ep.assertReactorWriter();
    var bufs_to_free: [32][]u8 = undefined;
    var streams_to_close: [32]*StreamState = undefined;
    var conns_to_close: [32]*ConnectionState = undefined;
    var conns_to_release: [32]*ConnectionState = undefined;

    while (true) {
        var buf_count: usize = 0;
        var stream_count: usize = 0;
        var close_conn_count: usize = 0;
        var conn_count: usize = 0;
        var more = false;

        as.events.mu.lockUncancelable(ep.io);
        const cap = as.events.buf.len;
        var i: usize = 0;
        while (i < as.events.count) : (i += 1) {
            const idx = (as.events.head + i) % cap;
            const entry = &as.events.buf[idx];
            const cs = entry.conn orelse continue;
            if (!cs.peer_id.eql(peer_id) or cs.started_rev_seq >= target_seq) continue;

            if (conn_count >= conns_to_release.len) {
                more = true;
                break;
            }
            switch (entry.event.op_completed.result) {
                .stream_read => |rd| {
                    if (rd.buf.storage.len > 0) {
                        if (buf_count >= bufs_to_free.len) {
                            more = true;
                            break;
                        }
                        bufs_to_free[buf_count] = rd.buf.storage;
                        buf_count += 1;
                    }
                    entry.event.op_completed.result = .{ .err = error.PeerRevoked };
                },
                .stream_opened, .stream_accepted => |s_val| {
                    if (s_val.state) |st| {
                        if (stream_count >= streams_to_close.len) {
                            more = true;
                            break;
                        }
                        streams_to_close[stream_count] = st;
                        stream_count += 1;
                    }
                    entry.event.op_completed.result = .{ .err = error.PeerRevoked };
                },
                .connected, .connection_accepted => |c_val| {
                    if (c_val.state) |c_st| {
                        if (close_conn_count >= conns_to_close.len) {
                            more = true;
                            break;
                        }
                        conns_to_close[close_conn_count] = c_st;
                        close_conn_count += 1;
                    }
                    entry.event.op_completed.result = .{ .err = error.PeerRevoked };
                },
                .connection_probed => {
                    entry.event.op_completed.result = .{ .err = error.PeerRevoked };
                },
                else => {},
            }
            entry.conn = null;
            conns_to_release[conn_count] = cs;
            conn_count += 1;
        }
        as.events.mu.unlock(ep.io);

        for (bufs_to_free[0..buf_count]) |b| as.pool.release(ep.io, ep.allocator(), b);
        for (streams_to_close[0..stream_count]) |st| stream_mod.closeStateOnWriter(ep, st);
        for (conns_to_close[0..close_conn_count]) |c_st| connection_mod.closeStateOnWriter(ep, c_st);
        for (conns_to_release[0..conn_count]) |cs| cs.release();
        if (!more) break;
    }
}

pub fn rearmHostWaker(ep: *EndpointState) bool {
    const as = ep.async_state_atomic.load(.acquire) orelse return !ep.status_dirty.load(.seq_cst);
    return as.events.tryRearmOrArmWakeWithStatus(ep.io, &ep.status_dirty);
}

pub fn releaseEventBuffer(ep: *EndpointState, buf: EventBuffer) void {
    if (buf.storage.len == 0) return;
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    as.pool.releaseNonBlocking(ep.io, ep.allocator(), buf.storage);
}

pub fn cancelOp(ep: *EndpointState, op_id: OpId) void {
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    _ = as.slots.cancelOpLockFree(op_id, &ep.reactor_wake);
}

/// Non-blocking outbound dial to an enrolled peer (or Relay-bound peer).
/// Owns a cloned copy of `opts.candidates` when provided, honors `opts.timeout_ms` total deadline,
/// and cancels uniformly via O(1) lock-free `Endpoint.cancelOp(op_id)`.
pub fn submitConnect(ep: *EndpointState, peer_id: PeerId, alpn: []const u8, opts: AsyncConnectOptions) SubmitError!OpId {
    return submitConnectInner(ep, peer_id, null, opts.candidates, alpn, opts.timeout_ms);
}

/// Non-blocking outbound dial to a portable `PeerAddress` without mutating enrollment.
/// Honors `opts.timeout_ms` total deadline and cancels uniformly via O(1) lock-free `Endpoint.cancelOp(op_id)`.
pub fn submitConnectAddress(ep: *EndpointState, peer_addr: PeerAddress, alpn: []const u8, opts: AsyncConnectAddressOptions) SubmitError!OpId {
    return submitConnectInner(ep, peer_addr.peer_id, peer_addr, null, alpn, opts.timeout_ms);
}

fn submitConnectInner(
    ep: *EndpointState,
    peer_id: PeerId,
    explicit_addr: ?PeerAddress,
    override_cands: ?[]const identity.AddressCandidate,
    alpn: []const u8,
    timeout_ms_opt: ?u32,
) SubmitError!OpId {
    identity.validateAlpn(alpn) catch return error.InvalidAlpn;
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();

    const as = try tryEnsureAsyncState(ep);
    try dial.tryEnsureReactorStarted(ep);

    // Bind revocation generation AT SUBMISSION TIME so a revoke + re-enroll occurring
    // before the Reactor's first step cannot revive this pre-revocation dial.
    const start_rev_seq: u64 = blk: {
        if (!ep.mutex.tryLockOrArmWake()) return error.Busy;
        defer ep.mutex.unlock(ep.io);
        if (ep.isClosing()) return error.EndpointClosed;
        if (ep.peers.get(peer_id.bytes)) |entry| {
            if (entry.revoked) return error.PeerRevoked;
        }
        break :blk ep.revocation_seq.load(.acquire);
    };

    const timeout_ms = timeout_ms_opt orelse ep.limits.dial_timeout_ms;
    const deadline_ns = std.Io.Clock.awake.now(ep.io).nanoseconds +
        @as(i96, timeout_ms) * std.time.ns_per_ms;

    const dm = try dial.AsyncDialMachine.create(
        ep.allocator(),
        peer_id,
        alpn,
        explicit_addr,
        override_cands,
        deadline_ns,
        start_rev_seq,
    );
    errdefer dm.cleanupAndDestroy(ep);

    const id = try as.tryAllocateNormalSlot(ep.io);
    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .connect,
        .dial_machine = dm,
        .deadline_ns = deadline_ns,
    };
    as.tryPushInbox(ep.io, id.index) catch |err| {
        as.ops[id.index] = .{};
        as.slots.releaseSlot(id);
        return err;
    };
    ep.reactor_wake.signal();
    return id;
}

/// Non-blocking inbound connection accept for a registered ALPN.
/// Generation-fenced across `unregisterProtocol` / re-register and cancelable via `cancelOp`.
pub fn submitAcceptConnection(ep: *EndpointState, alpn: []const u8) SubmitError!OpId {
    identity.validateAlpn(alpn) catch return error.InvalidAlpn;
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();

    const as = try tryEnsureAsyncState(ep);
    try dial.tryEnsureReactorStarted(ep);

    // Bind ALPN registration generation AT SUBMISSION TIME so an `unregisterProtocol`
    // + `registerProtocol` occurring before the Reactor's first step fences this op.
    const bound_gen: u64 = blk: {
        if (!ep.mutex.tryLockOrArmWake()) return error.Busy;
        defer ep.mutex.unlock(ep.io);
        const entry = ep.protocols.get(alpn);
        const snap = admission_policy.ProtocolSnapshot{
            .exists = entry != null,
            .removed = if (entry) |e| e.removed else false,
            .generation = if (entry) |e| e.generation else 0,
            .allow_direct_ice = if (entry) |e| e.config.allow_direct_ice else false,
            .has_handler = if (entry) |e| e.config.handler_fn != null else false,
        };
        switch (admission_policy.decideBindAccept(ep.isClosing(), snap)) {
            .bound => |gen| break :blk gen,
            .reject => |r| return switch (r) {
                .endpoint_closed => error.EndpointClosed,
                .protocol_not_registered => error.ProtocolNotRegistered,
            },
        }
    };

    const id = try as.tryAllocateAcceptConnSlot(ep.io);
    var rec = AsyncOpRecord{
        .active = false,
        .id = id,
        .kind = .accept_connection,
        .alpn_len = @intCast(alpn.len),
        .protocol_gen = bound_gen,
    };
    @memcpy(rec.alpn_buf[0..alpn.len], alpn);
    as.ops[id.index] = rec;
    as.accept_conn_inbox.tryPush(ep.io, id.index) catch |err| {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
        return err;
    };
    ep.reactor_wake.signal();
    return id;
}

/// Non-blocking accept of the next peer-initiated stream on `conn`.
/// Uses its own `accept_stream` lane completely isolated from long-lived `submitAcceptConnection`
/// and saturated ordinary ops.
pub fn submitAcceptStream(ep: *EndpointState, conn: *Connection) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const cs = conn.state orelse return error.ConnectionClosed;
    if (cs.endpoint != ep) return error.ConnectionClosed;
    if (cs.revoked_atomic.load(.acquire)) return error.PeerRevoked;

    const as = try tryEnsureAsyncState(ep);
    const lease = try as.tryAllocateAcceptStreamOrOrdinary(ep.io, cs);
    cs.retain();
    as.ops[lease.id.index] = .{
        .active = false,
        .id = lease.id,
        .kind = .accept_stream,
        .conn = cs,
        .counted_accept_stream_conn = if (lease.counted_accept_stream) cs else null,
    };
    as.tryPushLaneInbox(ep.io, lease) catch |err| {
        as.ops[lease.id.index] = .{};
        if (lease.counted_accept_stream) as.releasePerConnQuota(&cs.active_accept_stream_ops, &cs.accept_stream_cap_wait, ep.io);
        as.slots.releaseSlotWithWake(lease.id, ep.io);
        cs.release();
        return err;
    };
    ep.reactor_wake.signal();
    return lease.id;
}

/// Non-blocking stream close taking ownership of `stream` (never blocks host on Reactor).
/// Uses the dedicated `close` lane so saturated ordinary/protected/admission traffic
/// cannot block handle reclamation; leaves `stream` intact if rejected.
pub fn submitCloseStream(ep: *EndpointState, stream: *Stream) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const st = stream.state orelse return error.StreamClosed;
    if (st.conn.endpoint != ep) return error.StreamClosed;

    const as = try tryEnsureAsyncState(ep);
    const id = try as.tryAllocateCloseSlot(ep.io);
    // Transfer caller handle's ref into the async close op only after slot reservation.
    stream.state = null;
    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .close_stream,
        .stream = st,
    };
    as.close_inbox.tryPush(ep.io, id.index) catch |err| {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
        stream.state = st;
        return err;
    };
    ep.reactor_wake.signal();
    return id;
}

/// Non-blocking connection close taking ownership of `conn` (never blocks host on Reactor).
/// Uses the dedicated `close` lane so saturated ordinary/protected/admission traffic
/// cannot block handle reclamation; leaves `conn` intact if rejected.
pub fn submitCloseConnection(ep: *EndpointState, conn: *Connection) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const cs = conn.state orelse return error.ConnectionClosed;
    if (cs.endpoint != ep) return error.ConnectionClosed;

    const as = try tryEnsureAsyncState(ep);
    const id = try as.tryAllocateCloseSlot(ep.io);
    // Transfer caller handle's ref into the async close op only after slot reservation.
    conn.state = null;
    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .close_connection,
        .conn = cs,
    };
    as.close_inbox.tryPush(ep.io, id.index) catch |err| {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
        conn.state = cs;
        return err;
    };
    ep.reactor_wake.signal();
    return id;
}

pub fn submitOpenStream(ep: *EndpointState, conn: *Connection, unidirectional: bool, opts: StreamOptions) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const cs = conn.state orelse return error.ConnectionClosed;
    if (cs.endpoint != ep) return error.ConnectionClosed;
    if (cs.revoked_atomic.load(.acquire)) return error.PeerRevoked;

    const as = try tryEnsureAsyncState(ep);
    const lease: AsyncState.SlotLease = if (opts.class != .bulk)
        try as.tryAllocateProtectedOrOrdinary(ep.io, cs)
    else
        .{ .id = try as.tryAllocateNormalSlot(ep.io) };
    cs.retain();
    as.ops[lease.id.index] = .{
        .active = false,
        .id = lease.id,
        .kind = .open_stream,
        .conn = cs,
        .unidirectional = unidirectional,
        .class = opts.class,
        .counted_protected_conn = if (lease.counted_protected) cs else null,
    };
    as.tryPushLaneInbox(ep.io, lease) catch |err| {
        as.ops[lease.id.index] = .{};
        if (lease.counted_protected) as.releasePerConnQuota(&cs.active_protected_ops, &cs.protected_cap_wait, ep.io);
        as.slots.releaseSlotWithWake(lease.id, ep.io);
        cs.release();
        return err;
    };
    ep.reactor_wake.signal();
    return lease.id;
}

pub fn submitRead(ep: *EndpointState, stream: *Stream, max_bytes: usize) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const st = stream.state orelse return error.StreamClosed;
    if (st.conn.endpoint != ep) return error.StreamClosed;
    if (!st.can_read) return error.WrongDirection;
    if (st.conn.revoked_atomic.load(.acquire)) return error.PeerRevoked;

    const as = try tryEnsureAsyncState(ep);
    const cs = st.conn;
    const cls = st.service_class.load(.acquire);
    const rem_prefix = st.initial_read_budget.load(.acquire);

    // Cumulative 4 KiB initial-read prefix (at most one active protected initial read per stream;
    // never burned on Busy/CapacityUnavailable/empty read/cancel, never refreshed on resubmit).
    var claimed_initial = false;
    if (rem_prefix > 0 and max_bytes > 0) {
        if (st.initial_read_active.cmpxchgStrong(false, true, .acq_rel, .acquire) == null) {
            claimed_initial = true;
        }
    }
    errdefer if (claimed_initial) st.initial_read_active.store(false, .release);

    const short_class_eligible = (cls != .bulk and max_bytes <= async_ops.protected_chunk_bytes);
    const want_protected = claimed_initial or short_class_eligible;

    const lease: AsyncState.SlotLease = if (want_protected)
        try as.tryAllocateProtectedOrOrdinary(ep.io, cs)
    else
        .{ .id = try as.tryAllocateNormalSlot(ep.io) };

    const effective_max: usize = if (claimed_initial and lease.is_protected)
        @min(max_bytes, @as(usize, rem_prefix))
    else
        @min(max_bytes, as.pool.chunk_bytes);

    st.retain();
    as.ops[lease.id.index] = .{
        .active = false,
        .id = lease.id,
        .kind = .read,
        .stream = st,
        .max_read_bytes = effective_max,
        .use_protected_buf = lease.is_protected,
        .is_initial_read = claimed_initial,
        .counted_protected_conn = if (lease.counted_protected) cs else null,
    };
    as.tryPushLaneInbox(ep.io, lease) catch |err| {
        as.ops[lease.id.index] = .{};
        if (lease.counted_protected) as.releasePerConnQuota(&cs.active_protected_ops, &cs.protected_cap_wait, ep.io);
        as.slots.releaseSlotWithWake(lease.id, ep.io);
        st.release();
        return err;
    };
    ep.reactor_wake.signal();
    return lease.id;
}

/// Non-blocking single bounded stream write: copies at most `min(data.len, 16 KiB)`
/// into a pooled chunk and completes on the FIRST `SSL_write_ex` progress with the
/// exact committed byte count (`1 <= n <= min(data.len, 16 KiB)`, respecting lower
/// stream/class queue budgets; never returns `0` for non-empty writes). Empty-slice
/// writes still validate stream state and return `0` when active and writable.
pub fn submitWrite(ep: *EndpointState, stream: *Stream, data: []const u8) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const st = stream.state orelse return error.StreamClosed;
    if (st.conn.endpoint != ep) return error.StreamClosed;
    if (!st.can_write) return error.WrongDirection;
    if (st.conn.revoked_atomic.load(.acquire)) return error.PeerRevoked;

    const as = try tryEnsureAsyncState(ep);
    const cs = st.conn;
    const take = @min(data.len, as.pool.chunk_bytes);
    const cls = st.service_class.load(.acquire);
    const short_eligible = (cls != .bulk and take <= async_ops.protected_chunk_bytes);

    const lease: AsyncState.SlotLease = if (short_eligible)
        try as.tryAllocateProtectedOrOrdinary(ep.io, cs)
    else
        .{ .id = try as.tryAllocateNormalSlot(ep.io) };
    errdefer {
        if (lease.counted_protected) as.releasePerConnQuota(&cs.active_protected_ops, &cs.protected_cap_wait, ep.io);
        as.slots.releaseSlotWithWake(lease.id, ep.io);
    }

    const buf: []u8 = if (take > 0)
        try as.pool.tryAcquireClassOrArmWake(
            ep.io,
            ep.allocator(),
            take,
            lease.is_protected,
            if (lease.is_protected) @intFromPtr(cs) else 0,
        )
    else
        &.{};
    errdefer if (buf.len > 0) as.pool.releaseNonBlocking(ep.io, ep.allocator(), buf);
    if (take > 0) @memcpy(buf[0..take], data[0..take]);

    st.retain();
    as.ops[lease.id.index] = .{
        .active = false,
        .id = lease.id,
        .kind = .write,
        .stream = st,
        .buf_storage = buf,
        .buf_len = take,
        .counted_protected_conn = if (lease.counted_protected) cs else null,
    };
    as.tryPushLaneInbox(ep.io, lease) catch |err| {
        as.ops[lease.id.index] = .{};
        st.release();
        return err;
    };
    ep.reactor_wake.signal();
    return lease.id;
}

pub fn submitFinishWrite(ep: *EndpointState, stream: *Stream) SubmitError!OpId {
    return submitStreamCtrl(ep, stream, .finish_write, 0);
}

pub fn submitResetWrite(ep: *EndpointState, stream: *Stream, app_error_code: u64) SubmitError!OpId {
    return submitStreamCtrl(ep, stream, .reset_write, app_error_code);
}

pub fn submitStopRead(ep: *EndpointState, stream: *Stream, app_error_code: u64) SubmitError!OpId {
    return submitStreamCtrl(ep, stream, .stop_read, app_error_code);
}

/// Non-blocking one-shot termination watch for an idle `Connection`.
/// Uses the ordinary op lane (never occupies the protected short-control pool), shares
/// `OpId`/`cancelOp`/`HostWaker`/1:1 completion semantics, rechecks state immediately on
/// registration, and settles exact-once on connection termination, revocation, cancel, or shutdown.
pub fn submitWatchConnection(ep: *EndpointState, conn: *Connection) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const cs = conn.state orelse return error.ConnectionClosed;
    if (cs.endpoint != ep) return error.ConnectionClosed;

    const as = try tryEnsureAsyncState(ep);
    const id = try as.tryAllocateNormalSlot(ep.io);
    cs.retain();
    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .watch_connection,
        .conn = cs,
    };
    as.tryPushInbox(ep.io, id.index) catch |err| {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
        cs.release();
        return err;
    };
    ep.reactor_wake.signal();
    return id;
}

/// Non-blocking one-shot directional/lifecycle watch for an idle `Stream`.
/// Never consumes unread data and never steals EOF from `submitRead`. Uses the ordinary op
/// lane (never occupies the protected short-control pool), shares `OpId`/`cancelOp`/`HostWaker`/1:1
/// completion semantics, rechecks state immediately on registration, and settles exact-once.
pub fn submitWatchStream(ep: *EndpointState, stream: *Stream) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const st = stream.state orelse return error.StreamClosed;
    if (st.conn.endpoint != ep) return error.StreamClosed;

    const as = try tryEnsureAsyncState(ep);
    const id = try as.tryAllocateNormalSlot(ep.io);
    st.retain();
    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .watch_stream,
        .stream = st,
    };
    as.tryPushInbox(ep.io, id.index) catch |err| {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
        st.release();
        return err;
    };
    ep.reactor_wake.signal();
    return id;
}

fn submitStreamCtrl(ep: *EndpointState, stream: *Stream, kind: OpKind, code: u64) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const st = stream.state orelse return error.StreamClosed;
    if (st.conn.endpoint != ep) return error.StreamClosed;
    if ((kind == .finish_write or kind == .reset_write) and !st.can_write) return error.WrongDirection;
    if (kind == .stop_read and !st.can_read) return error.WrongDirection;
    if (st.conn.revoked_atomic.load(.acquire)) return error.PeerRevoked;

    const as = try tryEnsureAsyncState(ep);
    const cs = st.conn;

    // Aborts (`reset_write` / `stop_read`) shed load via the dedicated `close` lane;
    // `finish_write` on non-bulk streams uses protected/ordinary fallback.
    if (kind == .reset_write or kind == .stop_read) {
        const id = try as.tryAllocateCloseSlot(ep.io);
        st.retain();
        as.ops[id.index] = .{
            .active = false,
            .id = id,
            .kind = kind,
            .stream = st,
            .app_error_code = code,
        };
        as.close_inbox.tryPush(ep.io, id.index) catch |err| {
            as.ops[id.index] = .{};
            as.slots.releaseSlotWithWake(id, ep.io);
            st.release();
            return err;
        };
        ep.reactor_wake.signal();
        return id;
    }

    const lease: AsyncState.SlotLease = if (st.service_class.load(.acquire) != .bulk)
        try as.tryAllocateProtectedOrOrdinary(ep.io, cs)
    else
        .{ .id = try as.tryAllocateNormalSlot(ep.io) };
    st.retain();
    as.ops[lease.id.index] = .{
        .active = false,
        .id = lease.id,
        .kind = kind,
        .stream = st,
        .app_error_code = code,
        .counted_protected_conn = if (lease.counted_protected) cs else null,
    };
    as.tryPushLaneInbox(ep.io, lease) catch |err| {
        as.ops[lease.id.index] = .{};
        if (lease.counted_protected) as.releasePerConnQuota(&cs.active_protected_ops, &cs.protected_cap_wait, ep.io);
        as.slots.releaseSlotWithWake(lease.id, ep.io);
        st.release();
        return err;
    };
    ep.reactor_wake.signal();
    return lease.id;
}

/// Non-blocking peer revocation with synchronous logical fencing BEFORE return,
/// zero worker-pool dependency, dedicated revoke slot pool (unaffected by normal
/// op saturation), queued read/handle scrubbing, and guaranteed terminal result
/// delivery (`.peer_revoked: error{OutOfMemory}!void`).
/// Returns `error.Busy` (and arms unlock wake) with ZERO partial state mutation
/// if any required lock is currently contended.
pub fn submitRevokePeer(ep: *EndpointState, peer_id: PeerId) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();

    const as = try tryEnsureAsyncState(ep);
    const id = try as.tryAllocateRevokeSlot(ep.io);
    errdefer as.slots.releaseSlot(id);

    // Fast path: Reactor is already permanently started -> never touch `client_init_mutex`!
    // Acquire `ep.mutex` then `revoke_inbox_mu` non-blockingly BEFORE mutating any state so
    // `error.Busy` leaves zero partial fence and `Ok(id)` strictly guarantees synchronous fencing.
    if (ep.reactor_started_atomic.load(.acquire)) {
        if (!ep.mutex.tryLockOrArmWake()) return error.Busy;
        if (!as.revoke_inbox_mu.tryLockOrArmWake()) {
            ep.mutex.unlock(ep.io);
            return error.Busy;
        }
        const fence = peers.fencePeerRevocationLocked(ep, peer_id);
        if (fence.closing) {
            as.revoke_inbox_mu.unlock(ep.io);
            ep.mutex.unlock(ep.io);
            return error.EndpointClosed;
        }
        as.ops[id.index] = .{
            .active = false,
            .id = id,
            .kind = .revoke_peer,
            .peer_id = peer_id,
            .target_seq = fence.target_seq,
            .persist_failed = (fence.persist_err != null),
        };
        const queued = as.pushRevokeInboxLocked(id.index);
        std.debug.assert(queued);
        as.revoke_inbox_mu.unlock(ep.io);
        ep.mutex.unlock(ep.io);
        ep.reactor_wake.signal();
        return id;
    }

    // Slow path (Reactor not started yet): strictly respects global lock order
    // `client_init_mutex -> ep.mutex -> leaf (revoke_inbox_mu / events.mu)`.
    if (!ep.client_init_mutex.tryLockOrArmWake()) return error.Busy;
    if (ep.reactor_started) {
        if (!ep.mutex.tryLockOrArmWake()) {
            ep.client_init_mutex.unlock(ep.io);
            return error.Busy;
        }
        if (!as.revoke_inbox_mu.tryLockOrArmWake()) {
            ep.mutex.unlock(ep.io);
            ep.client_init_mutex.unlock(ep.io);
            return error.Busy;
        }
        const fence = peers.fencePeerRevocationLocked(ep, peer_id);
        if (fence.closing) {
            as.revoke_inbox_mu.unlock(ep.io);
            ep.mutex.unlock(ep.io);
            ep.client_init_mutex.unlock(ep.io);
            return error.EndpointClosed;
        }
        as.ops[id.index] = .{
            .active = false,
            .id = id,
            .kind = .revoke_peer,
            .peer_id = peer_id,
            .target_seq = fence.target_seq,
            .persist_failed = (fence.persist_err != null),
        };
        const queued = as.pushRevokeInboxLocked(id.index);
        std.debug.assert(queued);
        as.revoke_inbox_mu.unlock(ep.io);
        ep.mutex.unlock(ep.io);
        ep.client_init_mutex.unlock(ep.io);
        ep.reactor_wake.signal();
        return id;
    }

    // No Reactor / listener / client engines exist yet -> acquire `ep.mutex` + `events.mu`
    // non-blockingly before fencing so `Busy` causes zero partial state mutation.
    if (!ep.mutex.tryLockOrArmWake()) {
        ep.client_init_mutex.unlock(ep.io);
        return error.Busy;
    }
    if (!as.events.mu.tryLockOrArmWake()) {
        ep.mutex.unlock(ep.io);
        ep.client_init_mutex.unlock(ep.io);
        return error.Busy;
    }
    const fence = peers.fencePeerRevocationLocked(ep, peer_id);
    ep.mutex.unlock(ep.io);
    if (fence.closing) {
        as.events.mu.unlock(ep.io);
        ep.client_init_mutex.unlock(ep.io);
        return error.EndpointClosed;
    }
    const result: error{OutOfMemory}!void = if (fence.persist_err) |e| e else {};
    as.slots.markCompleted(id);
    const wake_now = as.events.pushGuaranteedLocked(.{
        .event = .{
            .op_completed = .{
                .op_id = id,
                .result = .{ .peer_revoked = result },
            },
        },
    });
    as.events.mu.unlock(ep.io);
    ep.client_init_mutex.unlock(ep.io);
    if (wake_now) |w| as.events.finishWakerTrigger(ep.io, w);
    return id;
}

pub const AsyncStepResult = struct {
    did_work: bool = false,
    has_more: bool = false,
};

fn stepLaneRange(
    ep: *EndpointState,
    as: *AsyncState,
    start_idx: usize,
    end_idx: usize,
    cursor: *usize,
    budget_limit: usize,
    res: *AsyncStepResult,
) usize {
    if (budget_limit == 0 or start_idx >= end_idx) return 0;
    const len = end_idx - start_idx;
    var stepped: usize = 0;
    var scanned: usize = 0;
    const start = cursor.* % len;
    while (scanned < len and stepped < budget_limit) : (scanned += 1) {
        const idx = start_idx + ((start + scanned) % len);
        const op = &as.ops[idx];
        if (!op.active) continue;

        // Check O(1) lock-free cancel flag FIRST (except ownership-taking close ops which always finish closing).
        if (op.kind != .close_stream and op.kind != .close_connection and as.slots.isCanceled(op.id)) {
            if (op.kind == .relay_contacts_sync and op.sync_token != 0) {
                const tok = op.sync_token;
                op.sync_token = 0;
                relay_session.cancelSyncTokenOnReactor(ep, tok);
                if (op.active and op.id.index == idx) {
                    finishOpOnReactor(ep, as, op, .{ .err = error.Canceled });
                }
            } else if (op.kind == .relay_invite_open and op.sync_token != 0) {
                const tok = op.sync_token;
                op.sync_token = 0;
                relay_session.cancelInviteOpenTokenOnReactor(ep, tok);
                if (op.active and op.id.index == idx) {
                    finishOpOnReactor(ep, as, op, .{ .err = error.Canceled });
                }
            } else if (op.kind == .relay_invite_close and op.sync_token != 0) {
                const tok = op.sync_token;
                op.sync_token = 0;
                relay_session.cancelInviteCloseTokenOnReactor(ep, tok);
                if (op.active and op.id.index == idx) {
                    finishOpOnReactor(ep, as, op, .{ .err = error.Canceled });
                }
            } else if (op.kind == .relay_host_attach or op.kind == .relay_dialer_attach or op.kind == .relay_invite_dialer_attach) {
                if (op.attach_reg) |reg| {
                    op.attach_reg = null;
                    switch (relay_session.cancelAsyncAttachOnReactor(ep, reg)) {
                        .canceled => finishOpOnReactor(ep, as, op, .{ .err = error.Canceled }),
                        .already_adopted_ok => {},
                    }
                } else {
                    finishOpOnReactor(ep, as, op, .{ .err = error.Canceled });
                }
            } else if (op.kind == .direct_probe) {
                if (op.probe_dispatched and !op.probe_settled) {
                    if (op.conn) |cs| {
                        const m = cs.owner.mutex();
                        m.lockUncancelable(ep.io);
                        _ = cs.direct_probe_machine.cancelWaiter(waiterIdFromOpId(op.id), &ep.tracker);
                        m.unlock(ep.io);
                    }
                }
                if (op.active and op.id.index == idx) {
                    finishOpOnReactor(ep, as, op, .{ .err = error.Canceled });
                }
            } else {
                finishOpOnReactor(ep, as, op, .{ .err = error.Canceled });
            }
            res.did_work = true;
            stepped += 1;
            continue;
        }

        if (advanceOpOnReactor(ep, as, op)) {
            res.did_work = true;
            stepped += 1;
        }
    }
    cursor.* = (start + @max(scanned, 1)) % len;
    return stepped;
}

/// Bounded per-turn Reactor stepping for non-blocking async operations with weighted
/// per-lane fairness: `close`, `admission`, and `protected` progress immediately under
/// ordinary saturation while reserving guaranteed per-turn stepping budget for `ordinary`
/// work so sustained protected traffic cannot permanently starve bulk transfers or watches.
/// Executes strictly on the owning Reactor thread (`ep.assertReactorWriter()`).
pub fn stepOnReactor(ep: *EndpointState, max_batch: usize) AsyncStepResult {
    ep.assertReactorWriter();
    const as = ep.async_state_atomic.load(.acquire) orelse return .{};
    if (builtin.is_test and as.test_pause_step.load(.acquire)) return .{};
    var res: AsyncStepResult = .{};

    // 0a. Drain deferred non-blocking stream/connection closes and final ConnectionState
    //     reference drops handed off lock-free from host `drainEvents`.
    var drained_closes: usize = 0;
    while (drained_closes < max_batch) : (drained_closes += 1) {
        if (as.popDeferredCloseStream()) |st_close| {
            stream_mod.closeStateOnWriter(ep, st_close);
            res.did_work = true;
            continue;
        }
        if (as.popDeferredCloseConn()) |cs_close| {
            connection_mod.closeStateOnWriter(ep, cs_close);
            res.did_work = true;
            continue;
        }
        if (as.popDeferredReleaseConn()) |cs_rel| {
            cs_rel.release();
            res.did_work = true;
            continue;
        }
        break;
    }
    if (drained_closes == max_batch) res.has_more = true;

    // 0b. Drain priority `revoke_inbox` FIRST so revocation teardowns never wait behind normal ops.
    var drained_rev: usize = 0;
    while (drained_rev < max_batch) : (drained_rev += 1) {
        const ridx = as.popRevokeInbox(ep.io) orelse break;
        const rop = &as.ops[ridx];
        rop.active = true;
        peers.teardownRevokedPeerOnWriter(ep, rop.peer_id, rop.target_seq, rop.persist_failed);
        scrubRevokedEventsOnReactor(ep, as, rop.peer_id, rop.target_seq);
        const res_val: error{OutOfMemory}!void = if (rop.persist_failed) error.OutOfMemory else {};
        finishOpOnReactor(ep, as, rop, .{ .peer_revoked = res_val });
        res.did_work = true;
    }
    if (drained_rev == max_batch) res.has_more = true;

    // 1. Drain newly submitted slot indices from each disjoint lane inbox (bounded).
    var drained_close_in: usize = 0;
    while (drained_close_in < max_batch) : (drained_close_in += 1) {
        const idx = as.close_inbox.pop(ep.io) orelse break;
        as.ops[idx].active = true;
        res.did_work = true;
    }
    if (drained_close_in == max_batch) res.has_more = true;

    var drained_ac_in: usize = 0;
    while (drained_ac_in < max_batch) : (drained_ac_in += 1) {
        const idx = as.accept_conn_inbox.pop(ep.io) orelse break;
        as.ops[idx].active = true;
        res.did_work = true;
    }
    if (drained_ac_in == max_batch) res.has_more = true;

    var drained_as_in: usize = 0;
    while (drained_as_in < max_batch) : (drained_as_in += 1) {
        const idx = as.accept_stream_inbox.pop(ep.io) orelse break;
        as.ops[idx].active = true;
        res.did_work = true;
    }
    if (drained_as_in == max_batch) res.has_more = true;

    var drained_prot_in: usize = 0;
    while (drained_prot_in < max_batch) : (drained_prot_in += 1) {
        const idx = as.protected_inbox.pop(ep.io) orelse break;
        as.ops[idx].active = true;
        res.did_work = true;
    }
    if (drained_prot_in == max_batch) res.has_more = true;

    var drained_in: usize = 0;
    while (drained_in < max_batch) : (drained_in += 1) {
        const idx = as.popInbox(ep.io) orelse break;
        as.ops[idx].active = true;
        res.did_work = true;
    }
    if (drained_in == max_batch) res.has_more = true;

    // 0. Flush any Direct probe settlements queued while engine locks were held.
    if (flushPendingProbeSettlementsOnReactor(ep)) res.did_work = true;

    // 1b. Drain failed off-Reactor managed Relay attach handshakes (`submitAttachRelayHost` /
    //     `submitAttachRelayDialer`), settling strictly matching live `OpId`s on the Reactor.
    //     (Successful adoptions settle inline inside `stepRelayRecoveryOnReactor`.)
    var drained_att: usize = 0;
    while (drained_att < max_batch) : (drained_att += 1) {
        const item = as.popAttachDone(ep.io) orelse break;
        res.did_work = true;
        if (item.op_id.index < as.ops.len) {
            const op = &as.ops[item.op_id.index];
            if (op.active and op.id.eql(item.op_id)) {
                if (op.attach_reg) |reg| {
                    op.attach_reg = null;
                    relay_session.releaseAsyncRegistrationOnReactor(ep, reg);
                }
                const outcome: OpResult = .{ .err = if (ep.isClosing()) error.EndpointClosed else item.err };
                finishOpOnReactor(ep, as, op, outcome);
            }
        }
    }

    // 2. Weighted fair stepping across disjoint lanes (reserving at least 25% of `max_batch`
    //    for `ordinary` so sustained protected traffic cannot starve ordinary ops/watches, while
    //    rolling any unused quota to remaining lanes).
    const ord_floor = @max(@as(usize, 1), max_batch / 4);
    const non_ord_cap = max_batch -| ord_floor;
    const close_q = @max(@as(usize, 1), non_ord_cap / 4);
    const ac_q = @max(@as(usize, 1), non_ord_cap / 8);
    const as_q = @max(@as(usize, 1), non_ord_cap / 4);
    const prot_q = non_ord_cap -| close_q -| ac_q -| as_q;

    var total_stepped: usize = 0;
    total_stepped += stepLaneRange(ep, as, as.accept_stream_end, as.close_end, &as.close_rr_cursor, close_q, &res);
    total_stepped += stepLaneRange(ep, as, as.accept_conn_end, as.accept_stream_end, &as.accept_stream_rr_cursor, as_q, &res);
    total_stepped += stepLaneRange(ep, as, as.protected_end, as.accept_conn_end, &as.accept_conn_rr_cursor, ac_q, &res);
    total_stepped += stepLaneRange(ep, as, as.normal_cap, as.protected_end, &as.protected_rr_cursor, @max(prot_q, non_ord_cap -| total_stepped), &res);

    const ord_budget = max_batch -| total_stepped;
    total_stepped += stepLaneRange(ep, as, 0, as.normal_cap, &as.rr_cursor, ord_budget, &res);

    // Roll leftover turn budget back to remaining lanes if ordinary had spare capacity.
    if (total_stepped < max_batch) {
        total_stepped += stepLaneRange(ep, as, as.accept_stream_end, as.close_end, &as.close_rr_cursor, max_batch - total_stepped, &res);
    }
    if (total_stepped < max_batch) {
        total_stepped += stepLaneRange(ep, as, as.normal_cap, as.protected_end, &as.protected_rr_cursor, max_batch - total_stepped, &res);
    }
    if (total_stepped < max_batch) {
        total_stepped += stepLaneRange(ep, as, as.accept_conn_end, as.accept_stream_end, &as.accept_stream_rr_cursor, max_batch - total_stepped, &res);
    }
    if (total_stepped < max_batch) {
        total_stepped += stepLaneRange(ep, as, as.protected_end, as.accept_conn_end, &as.accept_conn_rr_cursor, max_batch - total_stepped, &res);
    }

    if (total_stepped >= max_batch) res.has_more = true;
    return res;
}

/// Nearest monotonic deadline across active async operations (e.g. `submitConnect` timeouts)
/// so the Reactor sleeps directly to the exact deadline without polling.
pub fn nextDeadlineNs(ep: *EndpointState) ?i96 {
    ep.assertReactorWriter();
    const as = ep.async_state_atomic.load(.acquire) orelse return null;
    var earliest: ?i96 = null;
    for (as.ops[0..as.close_end]) |*op| {
        if (!op.active) continue;
        const dl: i96 = if (op.dial_machine) |dm| dm.nextEffectiveDeadlineNs() else op.deadline_ns;
        if (dl == 0) continue;
        earliest = if (earliest) |e| @min(e, dl) else dl;
    }
    return earliest;
}

fn finishOpOnReactor(ep: *EndpointState, as: *AsyncState, op: *AsyncOpRecord, result_in: OpResult) void {
    ep.assertReactorWriter();
    const id = op.id;
    if (op.kind == .direct_probe) as.pending_probes.unset(id.index);
    const conn_ref = op.conn;
    const st_ref = op.stream;
    const dial_m = op.dial_machine;
    const buf = op.buf_storage;
    const held_write = op.holds_write_lock;
    const was_initial_read = op.is_initial_read;
    const counted_prot_conn = op.counted_protected_conn;
    const counted_as_conn = op.counted_accept_stream_conn;
    const sync_contacts_opt = op.sync_contacts;
    const attach_cfg_opt = op.attach_cfg;
    const result_conn: ?*ConnectionState = switch (result_in) {
        .connected, .connection_accepted => |c_val| c_val.state,
        else => null,
    };
    const ev_conn: ?*ConnectionState = result_conn orelse conn_ref orelse (if (st_ref) |st| st.conn else null);

    std.crypto.secureZero(u8, &op.invite_claim_secret);
    op.* = .{};
    as.slots.markCompleted(id);
    if (sync_contacts_opt) |sc| ep.allocator().free(sc);
    if (attach_cfg_opt) |ac| ac.deinit(ep.allocator());

    if (was_initial_read) {
        if (st_ref) |st| {
            // Deduct ONLY actual bytes delivered from the 4 KiB cumulative initial-read prefix;
            // canceled/empty reads deduct 0 bytes, and resubmission never refreshes the budget.
            switch (result_in) {
                .stream_read => |rd| {
                    if (rd.buf.len > 0) {
                        var cur = st.initial_read_budget.load(.acquire);
                        while (cur > 0) {
                            const deduct: u16 = @intCast(@min(@as(usize, cur), rd.buf.len));
                            if (st.initial_read_budget.cmpxchgWeak(cur, cur - deduct, .acq_rel, .acquire)) |actual| {
                                cur = actual;
                            } else break;
                        }
                    }
                },
                else => {},
            }
            st.initial_read_active.store(false, .release);
        }
    }
    if (counted_prot_conn) |cs| {
        as.releasePerConnQuota(&cs.active_protected_ops, &cs.protected_cap_wait, ep.io);
    }
    if (counted_as_conn) |cs| {
        as.releasePerConnQuota(&cs.active_accept_stream_ops, &cs.accept_stream_cap_wait, ep.io);
    }

    if (dial_m) |dm| {
        dm.cleanupAndDestroy(ep);
    }

    if (held_write) {
        if (st_ref) |st| {
            const m = st.conn.owner.mutex();
            m.lockUncancelable(ep.io);
            st.write_in_progress = false;
            st.conn.owner.bumpIoProgressLocked();
            st.conn.owner.cond().broadcast(ep.io);
            m.unlock(ep.io);
        }
    }

    // Release pooled write buffer if we still hold it (read buffers transfer ownership inside `result`).
    if (buf.len > 0) {
        as.pool.release(ep.io, ep.allocator(), buf);
    }

    // Trust fence before publishing any handle or read buffer into `EventRing`:
    // if the peer was revoked concurrently, discard the payload/handle immediately on the
    // single-writer Reactor (`closeStateOnWriter`, zero `submitReactorCmd`!).
    var final_result = result_in;
    var retain_conn_for_event = false;
    if (ev_conn) |cs| {
        const carries_sensitive = switch (final_result) {
            .stream_read, .stream_opened, .stream_accepted, .connected, .connection_accepted, .connection_probed => true,
            else => false,
        };
        if (carries_sensitive) {
            const fence_now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
            if (ephemeral.connFenceError(ep, cs, fence_now_ns)) |fence_err| {
                switch (final_result) {
                    .stream_read => |rd| {
                        if (rd.buf.storage.len > 0) as.pool.release(ep.io, ep.allocator(), rd.buf.storage);
                        final_result = .{ .err = fence_err };
                    },
                    .stream_opened, .stream_accepted => |s_val| {
                        if (s_val.state) |st| stream_mod.closeStateOnWriter(ep, st);
                        final_result = .{ .err = fence_err };
                    },
                    .connected, .connection_accepted => |c_val| {
                        if (c_val.state) |c_st| connection_mod.closeStateOnWriter(ep, c_st);
                        final_result = .{ .err = fence_err };
                    },
                    .connection_probed => {
                        final_result = .{ .err = fence_err };
                    },
                    else => {},
                }
            } else {
                retain_conn_for_event = true;
            }
        }
    }

    if (builtin.is_test) {
        if (as.test_before_publish_fn) |hook| {
            hook(as.test_before_publish_ctx, id);
        }
    }

    // Attach retained `ConnectionState` so `drainEvents` linearizes against `cs.revoked_atomic`
    // even if revocation occurs between the check above and `pushGuaranteed`!
    const attached_conn: ?*ConnectionState = if (retain_conn_for_event) blk: {
        const cs = ev_conn.?;
        cs.retain();
        break :blk cs;
    } else null;

    // Pre-reserved 1-to-1 completion capacity guarantees this push never drops.
    as.events.pushGuaranteed(ep.io, .{
        .event = .{
            .op_completed = .{
                .op_id = id,
                .result = final_result,
            },
        },
        .conn = attached_conn,
    });

    if (st_ref) |st| st.release();
    if (conn_ref) |cs| cs.release();
}

/// Classify `SSL_new_stream(..., SSL_STREAM_FLAG_NO_BLOCK) == null` honestly:
/// Returns `null` ONLY when the connection is still open, OpenSSL reports zero available
/// local-initiated stream credit (`avail == 0`), AND the error queue is either empty or
/// specifically `SSL_R_STREAM_COUNT_LIMITED`. Every other failure (closed connection,
/// OOM, permanent OpenSSL error, or `avail > 0`) returns an immediate terminal error so
/// `submitOpenStream` can never park forever.
pub fn classifyNewStreamNull(
    conn_closed: bool,
    got_avail: bool,
    avail: u64,
    last_err: c_ulong,
) ?anyerror {
    if (conn_closed) return error.ConnectionLost;
    if (last_err != 0) {
        const lib = c.ERR_GET_LIB(last_err);
        const reason = c.ERR_GET_REASON(last_err);
        if (reason == c.ERR_R_MALLOC_FAILURE) return error.OutOfMemory;
        if (lib == c.ERR_LIB_SSL and reason == c.SSL_R_STREAM_COUNT_LIMITED) {
            if (got_avail and avail == 0) return null;
        }
        return error.OpenSslError;
    }
    if (got_avail and avail == 0) return null;
    return error.OpenSslError;
}

fn advanceOpOnReactor(ep: *EndpointState, as: *AsyncState, op: *AsyncOpRecord) bool {
    ep.assertReactorWriter();

    switch (op.kind) {
        .none, .revoke_peer => return false,
        .relay_host_attach, .relay_dialer_attach, .relay_invite_dialer_attach => {
            if (!op.attach_started) {
                op.attach_started = true;
                const owned_cfg = op.attach_cfg orelse {
                    finishOpOnReactor(ep, as, op, .{ .err = error.InvalidConfig });
                    return true;
                };
                op.attach_cfg = null;
                const attach_kind: relay_session.AttachKind = switch (op.kind) {
                    .relay_host_attach => .{ .managed_host = {} },
                    .relay_dialer_attach => .{ .scoped_dialer = op.peer_id },
                    .relay_invite_dialer_attach => blk: {
                        const sec = op.invite_claim_secret;
                        std.crypto.secureZero(u8, &op.invite_claim_secret);
                        break :blk .{ .invite_dialer = .{ .target = op.peer_id, .claim_secret = sec } };
                    },
                    else => unreachable,
                };
                const reg = relay_session.startAsyncAttachOnReactor(
                    ep,
                    attach_kind,
                    owned_cfg,
                    op.target_seq,
                    op.id,
                    completeAttachRelayAsync,
                    isOpCanceledOnReactor,
                    settleAttachResultOnReactor,
                ) catch |err| {
                    finishOpOnReactor(ep, as, op, .{ .err = err });
                    return true;
                };
                op.attach_reg = reg;
                return true;
            }
            return false;
        },
        .relay_invite_open => {
            if (!op.sync_dispatched) {
                op.sync_dispatched = true;
                const id = op.id;
                const alpn = op.alpn_buf[0..op.alpn_len];
                const tok = relay_session.submitOpenInviteOnReactor(
                    ep,
                    id,
                    alpn,
                    op.invite_ttl_ms,
                    op.invite_target_peer,
                    op.invite_repair_rev_seq,
                    op.sync_timeout_ns,
                    completeInviteOpenOnReactor,
                    isOpCanceledOnReactor,
                );
                if (op.active and op.id.eql(id)) {
                    op.sync_token = tok;
                }
                return true;
            }
            return false;
        },
        .relay_invite_close => {
            if (!op.sync_dispatched) {
                op.sync_dispatched = true;
                const id = op.id;
                const tok = relay_session.submitCloseInviteOnReactor(
                    ep,
                    id,
                    op.invite_id,
                    op.sync_timeout_ns,
                    completeInviteCloseOnReactor,
                    isOpCanceledOnReactor,
                );
                if (op.active and op.id.eql(id)) {
                    op.sync_token = tok;
                }
                return true;
            }
            return false;
        },
        .direct_window_open => {
            const alpn = op.alpn_buf[0..op.alpn_len];
            const res = admission.openDirectPairingWindowInternal(ep, .{
                .alpn = alpn,
                .ttl_ms = op.invite_ttl_ms,
                .target_peer = op.invite_target_peer,
            }, op.invite_repair_rev_seq) catch |err| {
                finishOpOnReactor(ep, as, op, .{ .err = err });
                return true;
            };
            finishOpOnReactor(ep, as, op, .{ .direct_window_opened = res });
            return true;
        },
        .direct_window_close => {
            admission.closeDirectPairingWindowInternal(ep, op.invite_id) catch |err| {
                finishOpOnReactor(ep, as, op, .{ .err = err });
                return true;
            };
            finishOpOnReactor(ep, as, op, .direct_window_closed);
            return true;
        },
        .direct_probe => {
            if (op.probe_dispatched) return false;
            op.probe_dispatched = true;
            const cs = op.conn orelse {
                finishOpOnReactor(ep, as, op, .{ .err = error.ConnectionClosed });
                return true;
            };
            const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
            if (ep.isClosing()) {
                finishOpOnReactor(ep, as, op, .{ .err = error.EndpointClosed });
                return true;
            }
            if (ephemeral.connFenceError(ep, cs, now_ns)) |fe| {
                finishOpOnReactor(ep, as, op, .{ .err = fe });
                return true;
            }
            const id = op.id;
            const opts = op.probe_opts;
            var fresh_tx: probe.Tx = undefined;
            ep.io.random(&fresh_tx);

            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            if (cs.closed) {
                const close_err: anyerror = if (cs.revoked_atomic.load(.acquire))
                    error.PeerRevoked
                else if (cs.terminal_err) |e|
                    if (e == error.EndpointClosed or e == error.ConnectionLost or e == error.ConnectionClosed) e else error.ConnectionClosed
                else
                    error.ConnectionClosed;
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = close_err });
                return true;
            }
            _ = datapath.syncDirectProbeNetworkEpochLocked(ep, cs);
            var settled = direct_probe.CompletionBatch{};
            const act = cs.direct_probe_machine.submit(
                now_ns,
                waiterIdFromOpId(id),
                opts,
                fresh_tx,
                &ep.tracker,
                &settled,
            );
            if (settled.len > 0) {
                queueDirectProbeCompletionBatchOnReactor(ep, &settled);
            }
            switch (act) {
                .start_send => {
                    _ = datapath.trySendDirectProbeLocked(ep, cs, now_ns);
                    m.unlock(ep.io);
                    _ = flushPendingProbeSettlementsOnReactor(ep);
                },
                .coalesced => {
                    m.unlock(ep.io);
                    _ = flushPendingProbeSettlementsOnReactor(ep);
                },
                .immediate => |comp| {
                    m.unlock(ep.io);
                    _ = flushPendingProbeSettlementsOnReactor(ep);
                    if (op.active and op.id.eql(id)) {
                        finishOpOnReactor(ep, as, op, .{ .connection_probed = .{
                            .outcome = comp.outcome,
                            .rtt_ns = comp.rtt_ns,
                            .path_gen = comp.path_gen,
                            .revocation_epoch = comp.revocation_epoch,
                        } });
                    }
                },
                .rejected => |reason| {
                    m.unlock(ep.io);
                    _ = flushPendingProbeSettlementsOnReactor(ep);
                    const err_val: anyerror = switch (reason) {
                        .conflicting_options => error.ConflictingProbeOptions,
                        .invalid_options => error.InvalidOptions,
                        .capacity_full => error.CapacityUnavailable,
                        .timer_budget_exhausted => error.ResourceExhausted,
                        .duplicate_waiter => error.Busy,
                    };
                    if (op.active and op.id.eql(id)) {
                        finishOpOnReactor(ep, as, op, .{ .err = err_val });
                    }
                },
            }
            return true;
        },
        .relay_contacts_sync => {
            if (!op.sync_dispatched) {
                op.sync_dispatched = true;
                const contacts = op.sync_contacts orelse &.{};
                op.sync_contacts = null;
                defer if (contacts.len > 0) ep.allocator().free(contacts);
                const id = op.id;
                const tok = relay_session.submitSyncContactsOnReactor(
                    ep,
                    id,
                    op.sync_revision,
                    contacts,
                    op.sync_timeout_ns,
                    completeSyncContactsOnReactor,
                    isOpCanceledOnReactor,
                );
                if (op.active and op.id.eql(id)) {
                    op.sync_token = tok;
                }
                return true;
            }
            return false;
        },
        .connect => {
            const dm = op.dial_machine orelse {
                finishOpOnReactor(ep, as, op, .{ .err = error.ConnectionLost });
                return true;
            };
            const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
            switch (dm.stepOnReactor(ep, now_ns)) {
                .pending => return false,
                .connected => |conn| {
                    finishOpOnReactor(ep, as, op, .{ .connected = conn });
                    return true;
                },
                .err => |e| {
                    finishOpOnReactor(ep, as, op, .{ .err = e });
                    return true;
                },
            }
        },
        .accept_connection => {
            const alpn = op.alpn_buf[0..op.alpn_len];
            const now_ns = std.Io.Clock.awake.now(ep.io).nanoseconds;
            while (true) {
                ep.mutex.lockUncancelable(ep.io);
                const entry = ep.protocols.get(alpn);
                const snap = admission_policy.ProtocolSnapshot{
                    .exists = entry != null,
                    .removed = if (entry) |e| e.removed else false,
                    .generation = if (entry) |e| e.generation else 0,
                    .allow_direct_ice = if (entry) |e| e.config.allow_direct_ice else false,
                    .has_handler = if (entry) |e| e.config.handler_fn != null else false,
                };
                if (op.protocol_gen == null and snap.isActive()) {
                    op.protocol_gen = snap.generation;
                }
                const expected_gen = op.protocol_gen orelse snap.generation;
                const queue_len: usize = if (entry) |e| e.accept_queue.items.len else 0;
                switch (admission_policy.decideWaitAccept(.{
                    .closing = ep.isClosing(),
                    .canceled = false,
                    .proto = snap,
                    .expected_gen = expected_gen,
                    .queue_len = queue_len,
                })) {
                    .endpoint_closed => {
                        ep.mutex.unlock(ep.io);
                        finishOpOnReactor(ep, as, op, .{ .err = error.EndpointClosed });
                        return true;
                    },
                    .canceled => {
                        ep.mutex.unlock(ep.io);
                        finishOpOnReactor(ep, as, op, .{ .err = error.Canceled });
                        return true;
                    },
                    .protocol_not_registered => {
                        ep.mutex.unlock(ep.io);
                        finishOpOnReactor(ep, as, op, .{ .err = error.ProtocolNotRegistered });
                        return true;
                    },
                    .deadline_exceeded => {
                        ep.mutex.unlock(ep.io);
                        finishOpOnReactor(ep, as, op, .{ .err = error.DeadlineExceeded });
                        return true;
                    },
                    .wait => {
                        ep.mutex.unlock(ep.io);
                        return false;
                    },
                    .pop_candidate => {
                        const conn = entry.?.accept_queue.orderedRemove(0);
                        switch (admission_policy.decideDeliverQueued(.{
                            .conn_revoked = conn.revoked_atomic.load(.acquire),
                            .peer_op_revoked = ephemeral.isInboundConnRevokedLocked(ep, conn.peer_id, conn.started_rev_seq, conn.ephemeral_route, conn.alpnSlice(), conn.origin, false, now_ns),
                            .conn_lost = conn.lost.load(.acquire),
                            .conn_closed = conn.closed_atomic.load(.acquire),
                            .origin_allowed = admission_policy.originMatches(entry.?.config.allowed_origin, conn.origin.kind()),
                        })) {
                            .deliver => {
                                conn.published = true;
                                ep.mutex.unlock(ep.io);
                                finishOpOnReactor(ep, as, op, .{ .connection_accepted = .{ .state = conn } });
                                return true;
                            },
                            .discard_revoked, .discard_lost => {
                                ep.mutex.unlock(ep.io);
                                connection_mod.closeStateOnWriter(ep, conn);
                                continue;
                            },
                        }
                    },
                }
            }
        },
        .accept_stream => {
            const cs = op.conn.?;
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                finishOpOnReactor(ep, as, op, .{ .err = fe });
                return true;
            }
            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            if (ep.isClosing()) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.EndpointClosed });
                return true;
            }
            if (cs.closed) {
                const e = types.mapAcceptTerminalError(cs.terminal_err);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = e });
                return true;
            }
            cs.pollIncomingStreamsLocked();
            if (cs.incoming_streams.items.len > 0) {
                const st = cs.incoming_streams.orderedRemove(0);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .stream_accepted = .{ .state = st } });
                return true;
            }
            m.unlock(ep.io);
            return false;
        },
        .close_stream => {
            const st = op.stream.?;
            op.stream = null;
            stream_mod.closeStateOnWriter(ep, st);
            finishOpOnReactor(ep, as, op, .stream_closed);
            return true;
        },
        .close_connection => {
            const cs = op.conn.?;
            op.conn = null;
            connection_mod.closeStateOnWriter(ep, cs);
            finishOpOnReactor(ep, as, op, .connection_closed);
            return true;
        },
        .watch_connection => {
            const cs = op.conn.?;
            if (ep.isClosing()) {
                finishOpOnReactor(ep, as, op, .{ .connection_watch = .endpoint_closed });
                return true;
            }
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                finishOpOnReactor(ep, as, op, .{ .connection_watch = if (fe == error.PeerRevoked) .peer_revoked else .connection_lost });
                return true;
            }
            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            if (cs.closed) {
                const ev: ConnectionWatchEvent = if (cs.terminal_err) |e| switch (e) {
                    error.PeerRevoked => .peer_revoked,
                    error.EndpointClosed => .endpoint_closed,
                    error.ConnectionClosed => .closed_local,
                    else => .connection_lost,
                } else .connection_lost;
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .connection_watch = ev });
                return true;
            }
            m.unlock(ep.io);
            return false;
        },
        .watch_stream => {
            const st = op.stream.?;
            const cs = st.conn;
            if (ep.isClosing()) {
                finishOpOnReactor(ep, as, op, .{ .stream_watch = .endpoint_closed });
                return true;
            }
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                finishOpOnReactor(ep, as, op, .{ .stream_watch = if (fe == error.PeerRevoked) .peer_revoked else .connection_lost });
                return true;
            }
            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            if (cs.closed) {
                const ev: StreamWatchEvent = if (cs.terminal_err) |e| switch (e) {
                    error.PeerRevoked => .peer_revoked,
                    error.EndpointClosed => .endpoint_closed,
                    error.ConnectionClosed => .closed_local,
                    else => .connection_lost,
                } else .connection_lost;
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .stream_watch = ev });
                return true;
            }
            if (st.closed_local) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .stream_watch = .closed_local });
                return true;
            }
            const stream_ssl = st.ssl orelse {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .stream_watch = .closed_local });
                return true;
            };
            // Strictly non-consuming directional inspection via OpenSSL QUIC state queries
            // and zero-timeout `SSL_poll(..., SSL_POLL_FLAG_NO_HANDLE_EVENTS)`:
            // never calls `SSL_read_ex` and never mutates `st.remote_fin`, preserving unread
            // residual bytes and EOF for subsequent `submitRead` calls.
            var poll_item = c.SSL_POLL_ITEM{
                .desc = c.SSL_as_poll_descriptor(stream_ssl),
                .events = c.SSL_POLL_EVENT_R | c.SSL_POLL_EVENT_ER | c.SSL_POLL_EVENT_EW | c.SSL_POLL_EVENT_EC,
                .revents = 0,
            };
            const zero_tv = c.struct_timeval{ .tv_sec = 0, .tv_usec = 0 };
            var poll_res_count: usize = 0;
            const poll_ok = (c.SSL_poll(&poll_item, 1, @sizeOf(c.SSL_POLL_ITEM), &zero_tv, c.SSL_POLL_FLAG_NO_HANDLE_EVENTS, &poll_res_count) == 1);
            const revents: u64 = if (poll_ok) poll_item.revents else 0;

            if (st.can_read and !st.read_stopped_local) {
                if (st.remote_reset or (revents & c.SSL_POLL_EVENT_ER) != 0) {
                    st.remote_reset = true;
                    m.unlock(ep.io);
                    finishOpOnReactor(ep, as, op, .{ .stream_watch = .read_reset_remote });
                    return true;
                }
                const rstate = c.SSL_get_stream_read_state(stream_ssl);
                if (rstate == c.SSL_STREAM_STATE_RESET_REMOTE) {
                    st.remote_reset = true;
                    m.unlock(ep.io);
                    finishOpOnReactor(ep, as, op, .{ .stream_watch = .read_reset_remote });
                    return true;
                }
                if (rstate == c.SSL_STREAM_STATE_CONN_CLOSED) {
                    m.unlock(ep.io);
                    finishOpOnReactor(ep, as, op, .{ .stream_watch = .connection_lost });
                    return true;
                }
                // Detect remote FIN non-consumingly: either already finished (`st.remote_fin` /
                // `SSL_STREAM_STATE_FINISHED`) OR `SSL_POLL_EVENT_R` is asserted with 0 pending
                // unread bytes (empty FIN waiting at head of receive stream; when unread payload
                // precedes FIN, `SSL_pending > 0` so watch waits rather than consuming data).
                if (st.remote_fin or rstate == c.SSL_STREAM_STATE_FINISHED or
                    ((revents & c.SSL_POLL_EVENT_R) != 0 and c.SSL_pending(stream_ssl) == 0))
                {
                    m.unlock(ep.io);
                    finishOpOnReactor(ep, as, op, .{ .stream_watch = .read_finished });
                    return true;
                }
            }
            if (st.can_write and !st.write_concluded and !st.write_reset_local) {
                const wstate = c.SSL_get_stream_write_state(stream_ssl);
                // Per RFC 9000 §3.5, OpenSSL 3.6.3 responds to peer `STOP_SENDING` by
                // auto-resetting the local send stream (`SSL_STREAM_STATE_RESET_LOCAL`),
                // while `!st.write_reset_local` distinguishes that from local `resetWrite()`.
                if ((revents & c.SSL_POLL_EVENT_EW) != 0 or
                    wstate == c.SSL_STREAM_STATE_RESET_REMOTE or
                    wstate == c.SSL_STREAM_STATE_RESET_LOCAL)
                {
                    m.unlock(ep.io);
                    finishOpOnReactor(ep, as, op, .{ .stream_watch = .write_stopped_remote });
                    return true;
                }
                if (wstate == c.SSL_STREAM_STATE_CONN_CLOSED) {
                    m.unlock(ep.io);
                    finishOpOnReactor(ep, as, op, .{ .stream_watch = .connection_lost });
                    return true;
                }
            }
            m.unlock(ep.io);
            return false;
        },
        .open_stream => {
            const cs = op.conn.?;
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                finishOpOnReactor(ep, as, op, .{ .err = fe });
                return true;
            }
            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            if (ep.isClosing()) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.EndpointClosed });
                return true;
            }
            if (cs.closed) {
                const e = types.mapConnectionTerminalError(cs.terminal_err);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = e });
                return true;
            }
            const conn_ssl = cs.ssl orelse {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.ConnectionClosed });
                return true;
            };

            // Enforce active stream-open quota atomically BEFORE `SSL_new_stream`.
            ep.tracker.reserveStream(&cs.active_streams) catch {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.ResourceExhausted });
                return true;
            };
            var flags: u64 = c.SSL_STREAM_FLAG_NO_BLOCK;
            if (op.unidirectional) flags |= c.SSL_STREAM_FLAG_UNI;
            openssl.drainOpenSslErrors();
            const forced_reason: c_int = if (builtin.is_test) as.test_force_new_stream_null_reason.load(.acquire) else 0;
            const stream_ssl: ?*c.SSL = if (forced_reason != 0) null else c.SSL_new_stream(conn_ssl, flags);
            if (stream_ssl == null) {
                ep.tracker.releaseStream(&cs.active_streams);
                const last_err: c_ulong = if (forced_reason != 0)
                    @intCast((@as(u64, @intCast(c.ERR_LIB_SSL)) << c.ERR_LIB_OFFSET) | @as(u64, @intCast(forced_reason)))
                else
                    c.ERR_peek_last_error();
                openssl.drainOpenSslErrors();

                var close_info: c.SSL_CONN_CLOSE_INFO = undefined;
                const conn_closed = (c.SSL_get_shutdown(conn_ssl) != 0) or
                    (c.SSL_get_conn_close_info(conn_ssl, &close_info, @sizeOf(c.SSL_CONN_CLOSE_INFO)) == 1);
                var avail: u64 = 0;
                const avail_id: u32 = if (op.unidirectional)
                    c.SSL_VALUE_QUIC_STREAM_UNI_LOCAL_AVAIL
                else
                    c.SSL_VALUE_QUIC_STREAM_BIDI_LOCAL_AVAIL;
                const got_avail = (c.SSL_get_value_uint(conn_ssl, c.SSL_VALUE_CLASS_GENERIC, avail_id, &avail) == 1);
                m.unlock(ep.io);

                if (classifyNewStreamNull(conn_closed, got_avail, avail, last_err)) |term_err| {
                    finishOpOnReactor(ep, as, op, .{ .err = term_err });
                    return true;
                }
                return false;
            }
            const opened_ssl = stream_ssl.?;
            _ = c.SSL_set_mode(opened_ssl, c.SSL_MODE_ENABLE_PARTIAL_WRITE | c.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

            const alloc = ep.allocator();
            const st = alloc.create(StreamState) catch {
                c.SSL_free(opened_ssl);
                ep.tracker.releaseStream(&cs.active_streams);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.OutOfMemory });
                return true;
            };
            st.* = .{
                .refs = .init(2),
                .conn = cs,
                .ssl = opened_ssl,
                .stream_id = c.SSL_get_stream_id(opened_ssl),
                .unidirectional = op.unidirectional,
                .can_read = !op.unidirectional,
                .can_write = true,
                .service_class = .init(op.class),
            };
            cs.retain();
            cs.streams.append(alloc, st) catch {
                cs.release();
                alloc.destroy(st);
                c.SSL_free(opened_ssl);
                ep.tracker.releaseStream(&cs.active_streams);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.OutOfMemory });
                return true;
            };
            ep.registerOwnedStream(st) catch {
                _ = cs.streams.pop();
                cs.release();
                alloc.destroy(st);
                c.SSL_free(opened_ssl);
                ep.tracker.releaseStream(&cs.active_streams);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.OutOfMemory });
                return true;
            };
            _ = c.SSL_handle_events(conn_ssl);
            _ = cs.owner.flushOutgoingLocked(ep.io);
            cs.owner.bumpIoProgressLocked();
            m.unlock(ep.io);

            finishOpOnReactor(ep, as, op, .{ .stream_opened = .{ .state = st } });
            return true;
        },
        .read => {
            const st = op.stream.?;
            const cs = st.conn;
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                finishOpOnReactor(ep, as, op, .{ .err = fe });
                return true;
            }
            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            if (ep.isClosing()) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.EndpointClosed });
                return true;
            }
            if (cs.closed) {
                const e = types.mapReadTerminalError(cs.terminal_err);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = e });
                return true;
            }
            if (st.closed_local or st.read_stopped_local) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamClosed });
                return true;
            }
            if (st.remote_reset) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamReset });
                return true;
            }
            if (st.remote_fin) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .stream_read = .{ .buf = .{}, .eof = true } });
                return true;
            }
            const stream_ssl = st.ssl orelse {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamClosed });
                return true;
            };
            if (op.max_read_bytes == 0) {
                const rstate_empty = c.SSL_get_stream_read_state(stream_ssl);
                m.unlock(ep.io);
                if (rstate_empty == c.SSL_STREAM_STATE_RESET_REMOTE) {
                    finishOpOnReactor(ep, as, op, .{ .err = error.StreamReset });
                } else if (rstate_empty == c.SSL_STREAM_STATE_CONN_CLOSED) {
                    finishOpOnReactor(ep, as, op, .{ .err = error.ConnectionLost });
                } else {
                    finishOpOnReactor(ep, as, op, .{ .stream_read = .{ .buf = .{}, .eof = false } });
                }
                return true;
            }

            // Acquire a pooled read buffer ONLY when attempting to read (never statically
            // pinned per idle watch!). Protected initial reads and short control/interactive
            // reads draw from reserved protected buffer headroom with per-connection fairness.
            // Temporary pool saturation arms Reactor capacity-return wake and parks cleanly;
            // hard allocator OOM fails immediately rather than parking forever.
            const raw_buf = as.pool.acquireClassForReactor(
                ep.io,
                ep.allocator(),
                op.max_read_bytes,
                op.use_protected_buf,
                if (op.use_protected_buf) @intFromPtr(cs) else 0,
            ) catch |err| switch (err) {
                error.CapacityUnavailable => {
                    m.unlock(ep.io);
                    return false;
                },
                error.OutOfMemory => {
                    m.unlock(ep.io);
                    finishOpOnReactor(ep, as, op, .{ .err = error.OutOfMemory });
                    return true;
                },
            };
            var read_bytes: usize = 0;
            const rc = c.SSL_read_ex(stream_ssl, raw_buf.ptr, op.max_read_bytes, &read_bytes);
            if (rc == 1 and read_bytes > 0) {
                _ = c.SSL_handle_events(cs.ssl.?);
                cs.syncStreamWriteUsageLocked(st);
                _ = cs.owner.flushOutgoingLocked(ep.io);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .stream_read = .{
                    .buf = .{ .storage = raw_buf, .len = read_bytes },
                    .eof = false,
                } });
                return true;
            }
            as.pool.release(ep.io, ep.allocator(), raw_buf);

            const rstate = c.SSL_get_stream_read_state(stream_ssl);
            if (rstate == c.SSL_STREAM_STATE_FINISHED) {
                st.remote_fin = true;
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .stream_read = .{ .buf = .{}, .eof = true } });
                return true;
            }
            if (rstate == c.SSL_STREAM_STATE_RESET_REMOTE) {
                st.remote_reset = true;
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamReset });
                return true;
            }
            if (rstate == c.SSL_STREAM_STATE_CONN_CLOSED) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.ConnectionLost });
                return true;
            }
            const err_code = c.SSL_get_error(stream_ssl, rc);
            if (err_code == c.SSL_ERROR_ZERO_RETURN) {
                st.remote_fin = true;
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .stream_read = .{ .buf = .{}, .eof = true } });
                return true;
            }
            if (err_code != c.SSL_ERROR_WANT_READ and err_code != c.SSL_ERROR_WANT_WRITE) {
                openssl.drainOpenSslErrors();
                const is_rst = (c.SSL_get_stream_read_state(stream_ssl) == c.SSL_STREAM_STATE_RESET_REMOTE);
                if (is_rst) st.remote_reset = true;
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = if (is_rst) error.StreamReset else error.ConnectionLost });
                return true;
            }
            m.unlock(ep.io);
            return false;
        },
        .write => {
            const st = op.stream.?;
            const cs = st.conn;
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                finishOpOnReactor(ep, as, op, .{ .err = fe });
                return true;
            }
            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            if (ep.isClosing()) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.EndpointClosed });
                return true;
            }
            if (cs.closed) {
                const e = types.mapWriteTerminalError(cs.terminal_err);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = e });
                return true;
            }
            if (st.closed_local or st.write_concluded) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamClosed });
                return true;
            }
            if (st.write_reset_local) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamReset });
                return true;
            }
            const stream_ssl = st.ssl orelse {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamClosed });
                return true;
            };
            if (op.buf_len == 0) {
                const ws_err = stream_mod.classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl));
                m.unlock(ep.io);
                if (ws_err) |e| {
                    finishOpOnReactor(ep, as, op, .{ .err = e });
                } else {
                    finishOpOnReactor(ep, as, op, .{ .stream_written = 0 });
                }
                return true;
            }
            // Serialize per-stream writes cleanly with any concurrent sync or async writer.
            if (!op.holds_write_lock) {
                if (st.write_in_progress) {
                    m.unlock(ep.io);
                    return false;
                }
                st.write_in_progress = true;
                op.holds_write_lock = true;
            }

            cs.syncStreamWriteUsageLocked(st);
            if (stream_mod.classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = term_err });
                return true;
            }

            const slice = op.buf_storage[0..op.buf_len];
            const write_class = stream_mod.effectiveWriteClass(st.service_class.load(.acquire), op.pinned_class);
            const avail_cap = @min(slice.len, ep.tracker.availableQueueBytesForClass(st.tracked_queued_bytes, write_class));
            const chunk_cap = stream_mod.writeChunkSize(avail_cap, op.retry_len);
            if (chunk_cap > 0 and ep.tracker.tryReserveQueueBytesForClass(&st.tracked_queued_bytes, chunk_cap, write_class)) {
                if (op.pinned_class == null) op.pinned_class = write_class;
                var written: usize = 0;
                const rc = c.SSL_write_ex(stream_ssl, slice.ptr, chunk_cap, &written);
                const err_code = if (rc == 1) c.SSL_ERROR_NONE else c.SSL_get_error(stream_ssl, rc);
                if (written < chunk_cap) {
                    ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, chunk_cap - written);
                }
                if (rc == 1 and written > 0) {
                    op.retry_len = null;
                    op.pinned_class = null;
                    _ = c.SSL_handle_events(cs.ssl.?);
                    cs.syncStreamWriteUsageLocked(st);
                    _ = cs.owner.flushOutgoingLocked(ep.io);
                    cs.owner.bumpIoProgressLocked();
                    cs.owner.cond().broadcast(ep.io);
                    m.unlock(ep.io);
                    // B1: Complete immediately on FIRST progress (`1 <= written <= min(data.len, 16 KiB)`).
                    // A late `cancelOp` after this commit cannot erase already-committed bytes.
                    finishOpOnReactor(ep, as, op, .{ .stream_written = written });
                    return true;
                }
                if (rc == 1 and written == 0) {
                    // Non-empty write MUST NEVER succeed with 0 bytes.
                    _ = c.SSL_handle_events(cs.ssl.?);
                    cs.syncStreamWriteUsageLocked(st);
                    _ = cs.owner.flushOutgoingLocked(ep.io);
                    const ws_err = stream_mod.classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl));
                    m.unlock(ep.io);
                    finishOpOnReactor(ep, as, op, .{ .err = ws_err orelse error.ConnectionLost });
                    return true;
                }
                if (err_code != c.SSL_ERROR_WANT_WRITE and err_code != c.SSL_ERROR_WANT_READ) {
                    openssl.drainOpenSslErrors();
                    _ = c.SSL_handle_events(cs.ssl.?);
                    cs.syncStreamWriteUsageLocked(st);
                    _ = cs.owner.flushOutgoingLocked(ep.io);
                    const ws_err = stream_mod.classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl));
                    m.unlock(ep.io);
                    if (ws_err) |e| {
                        finishOpOnReactor(ep, as, op, .{ .err = e });
                    } else if (err_code == c.SSL_ERROR_ZERO_RETURN) {
                        finishOpOnReactor(ep, as, op, .{ .err = error.StreamClosed });
                    } else {
                        finishOpOnReactor(ep, as, op, .{ .err = error.ConnectionLost });
                    }
                    return true;
                }
                op.retry_len = chunk_cap;
                _ = c.SSL_handle_events(cs.ssl.?);
                cs.syncStreamWriteUsageLocked(st);
                _ = cs.owner.flushOutgoingLocked(ep.io);
            }
            m.unlock(ep.io);
            return false;
        },
        .finish_write => {
            const st = op.stream.?;
            const cs = st.conn;
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                finishOpOnReactor(ep, as, op, .{ .err = fe });
                return true;
            }
            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            if (ep.isClosing()) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.EndpointClosed });
                return true;
            }
            if (cs.closed) {
                const e = types.mapWriteTerminalError(cs.terminal_err);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = e });
                return true;
            }
            if (st.closed_local) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamClosed });
                return true;
            }
            if (st.write_reset_local) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamReset });
                return true;
            }
            if (st.write_concluded) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .stream_finished);
                return true;
            }
            const stream_ssl = st.ssl orelse {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamClosed });
                return true;
            };
            if (c.SSL_stream_conclude(stream_ssl, 0) != 1) {
                openssl.drainOpenSslErrors();
                const ws_err = stream_mod.classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl));
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = ws_err orelse error.ConnectionLost });
                return true;
            }
            st.write_concluded = true;
            stream_mod.releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
            if (cs.ssl) |conn_ssl| {
                _ = c.SSL_handle_events(conn_ssl);
                _ = cs.owner.flushOutgoingLocked(ep.io);
            }
            cs.owner.bumpIoProgressLocked();
            cs.owner.cond().broadcast(ep.io);
            m.unlock(ep.io);
            finishOpOnReactor(ep, as, op, .stream_finished);
            return true;
        },
        .reset_write => {
            const st = op.stream.?;
            const cs = st.conn;
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                finishOpOnReactor(ep, as, op, .{ .err = fe });
                return true;
            }
            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            if (ep.isClosing()) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.EndpointClosed });
                return true;
            }
            if (cs.closed) {
                const e = types.mapWriteTerminalError(cs.terminal_err);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = e });
                return true;
            }
            if (st.closed_local or st.write_concluded) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamClosed });
                return true;
            }
            if (st.write_reset_local) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .stream_reset);
                return true;
            }
            const stream_ssl = st.ssl orelse {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamClosed });
                return true;
            };
            if (st.tracked_queued_bytes > 0) {
                ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
            }
            const max_code: u64 = (@as(u64, 1) << 62) - 1;
            const rargs = c.SSL_STREAM_RESET_ARGS{ .quic_error_code = @min(op.app_error_code, max_code) };
            if (c.SSL_stream_reset(stream_ssl, &rargs, @sizeOf(c.SSL_STREAM_RESET_ARGS)) != 1) {
                openssl.drainOpenSslErrors();
                const ws = c.SSL_get_stream_write_state(stream_ssl);
                if (ws != c.SSL_STREAM_STATE_RESET_LOCAL and ws != c.SSL_STREAM_STATE_RESET_REMOTE) {
                    const ws_err = stream_mod.classifyStreamWriteState(ws);
                    m.unlock(ep.io);
                    finishOpOnReactor(ep, as, op, .{ .err = ws_err orelse error.ConnectionLost });
                    return true;
                }
            }
            st.write_reset_local = true;
            stream_mod.releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
            if (cs.ssl) |conn_ssl| {
                _ = c.SSL_handle_events(conn_ssl);
                _ = cs.owner.flushOutgoingLocked(ep.io);
            }
            cs.owner.bumpIoProgressLocked();
            cs.owner.cond().broadcast(ep.io);
            m.unlock(ep.io);
            finishOpOnReactor(ep, as, op, .stream_reset);
            return true;
        },
        .stop_read => {
            const st = op.stream.?;
            const cs = st.conn;
            if (ephemeral.connFenceError(ep, cs, std.Io.Clock.awake.now(ep.io).nanoseconds)) |fe| {
                finishOpOnReactor(ep, as, op, .{ .err = fe });
                return true;
            }
            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            if (ep.isClosing()) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.EndpointClosed });
                return true;
            }
            if (cs.closed) {
                const e = types.mapReadTerminalError(cs.terminal_err);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = e });
                return true;
            }
            if (st.closed_local) {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.StreamClosed });
                return true;
            }
            if (!st.read_stopped_local) {
                st.read_stopped_local = true;
                stream_mod.releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
                if (cs.ssl) |conn_ssl| {
                    _ = c.SSL_handle_events(conn_ssl);
                    _ = cs.owner.flushOutgoingLocked(ep.io);
                }
                cs.owner.bumpIoProgressLocked();
                cs.owner.cond().broadcast(ep.io);
            }
            m.unlock(ep.io);
            finishOpOnReactor(ep, as, op, .stream_read_stopped);
            return true;
        },
    }
}

/// Abort all pending async operations after Reactor and workers have stopped during shutdown.
pub fn abortAllOnShutdown(ep: *EndpointState) void {
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    while (as.popDeferredCloseStream()) |st| {
        var s = Stream{ .state = st };
        s.close();
    }
    while (as.popDeferredCloseConn()) |cs| {
        var cn = Connection{ .state = cs };
        cn.close();
    }
    while (as.popDeferredReleaseConn()) |cs| {
        cs.release();
    }
    while (as.popRevokeInbox(ep.io)) |idx| {
        as.ops[idx].active = true;
    }
    while (as.close_inbox.pop(ep.io)) |idx| {
        as.ops[idx].active = true;
    }
    while (as.accept_conn_inbox.pop(ep.io)) |idx| {
        as.ops[idx].active = true;
    }
    while (as.accept_stream_inbox.pop(ep.io)) |idx| {
        as.ops[idx].active = true;
    }
    while (as.protected_inbox.pop(ep.io)) |idx| {
        as.ops[idx].active = true;
    }
    while (as.popInbox(ep.io)) |idx| {
        as.ops[idx].active = true;
    }
    while (as.popAttachDone(ep.io)) |_| {}
    for (as.ops) |*op| {
        if (!op.active) continue;
        const id = op.id;
        const kind = op.kind;
        const persist_failed = op.persist_failed;
        const conn_ref = op.conn;
        const st_ref = op.stream;
        const dial_m = op.dial_machine;
        const buf = op.buf_storage;
        const held_write = op.holds_write_lock;
        const was_initial_read = op.is_initial_read;
        const counted_prot_conn = op.counted_protected_conn;
        const counted_as_conn = op.counted_accept_stream_conn;
        const sync_contacts_opt = op.sync_contacts;
        const attach_cfg_opt = op.attach_cfg;
        const attach_reg_opt = op.attach_reg;
        op.* = .{};
        as.slots.markCompleted(id);
        if (sync_contacts_opt) |sc| ep.allocator().free(sc);
        if (attach_cfg_opt) |ac| ac.deinit(ep.allocator());
        if (attach_reg_opt) |reg| relay_session.releaseAsyncRegistrationOnReactor(ep, reg);
        if (was_initial_read) {
            if (st_ref) |st| st.initial_read_active.store(false, .release);
        }
        if (counted_prot_conn) |cs| _ = cs.active_protected_ops.fetchSub(1, .acq_rel);
        if (counted_as_conn) |cs| _ = cs.active_accept_stream_ops.fetchSub(1, .acq_rel);
        if (dial_m) |dm| dm.cleanupAndDestroy(ep);
        if (held_write) {
            if (st_ref) |st| {
                const m = st.conn.owner.mutex();
                m.lockUncancelable(ep.io);
                st.write_in_progress = false;
                st.conn.owner.cond().broadcast(ep.io);
                m.unlock(ep.io);
            }
        }
        if (buf.len > 0) as.pool.release(ep.io, ep.allocator(), buf);
        if (kind == .direct_probe) {
            if (conn_ref) |cs| {
                const m = cs.owner.mutex();
                m.lockUncancelable(ep.io);
                _ = cs.direct_probe_machine.cancelWaiter(waiterIdFromOpId(id), &ep.tracker);
                m.unlock(ep.io);
            }
        }
        const term_res: OpResult = switch (kind) {
            .revoke_peer => .{ .peer_revoked = if (persist_failed) error.OutOfMemory else {} },
            .close_stream => .stream_closed,
            .close_connection => .connection_closed,
            .watch_connection => .{ .connection_watch = .endpoint_closed },
            .watch_stream => .{ .stream_watch = .endpoint_closed },
            else => .{ .err = error.EndpointClosed },
        };
        if (kind == .close_stream) {
            if (st_ref) |st| {
                var s = Stream{ .state = st };
                s.close();
            }
        } else if (kind == .close_connection) {
            if (conn_ref) |cs| {
                var cn = Connection{ .state = cs };
                cn.close();
            }
        } else {
            if (st_ref) |st| st.release();
            if (conn_ref) |cs| cs.release();
        }
        as.events.pushGuaranteed(ep.io, .{
            .event = .{
                .op_completed = .{
                    .op_id = id,
                    .result = term_res,
                },
            },
        });
    }
}

/// Release all `AsyncState` memory cleanly during `destroy()` after Reactor & workers joined.
pub fn deinit(ep: *EndpointState) void {
    const as = ep.async_state orelse return;

    // Enforce HostWaker callback completion barrier before destroying AsyncState.
    as.events.setWaker(ep.io, null);
    as.pool.setCapacityWakes(ep.io, null, null, null);
    as.slots.on_slot_freed_ctx = null;
    as.slots.on_slot_freed_fn = null;
    ep.mutex.setRetryWake(null, null);
    ep.client_init_mutex.setRetryWake(null, null);
    as.events.mu.setRetryWake(null, null);
    as.slots.mu.setRetryWake(null, null);
    as.pool.mu.setRetryWake(null, null);
    as.inbox_mu.setRetryWake(null, null);
    as.protected_inbox.mu.setRetryWake(null, null);
    as.accept_conn_inbox.mu.setRetryWake(null, null);
    as.accept_stream_inbox.mu.setRetryWake(null, null);
    as.close_inbox.mu.setRetryWake(null, null);
    as.revoke_inbox_mu.setRetryWake(null, null);
    as.attach_done_mu.setRetryWake(null, null);
    as.shutdown_mu.setRetryWake(null, null);

    // Drain any deferred closes or final releases pushed from host `drainEvents` after shutdown.
    while (as.popDeferredCloseStream()) |st| {
        var s = Stream{ .state = st };
        s.close();
    }
    while (as.popDeferredCloseConn()) |cs| {
        var cn = Connection{ .state = cs };
        cn.close();
    }
    while (as.popDeferredReleaseConn()) |cs| {
        cs.release();
    }

    // Release any undrained pooled read buffers, opened streams/connections, and provenance refs!
    var tmp: [32]QueuedEvent = undefined;
    while (true) {
        const dr = as.events.drain(ep.io, &tmp);
        if (dr.count == 0) break;
        for (tmp[0..dr.count]) |qev| {
            const ev = qev.event;
            as.slots.releaseSlot(ev.op_completed.op_id);
            switch (ev) {
                .op_completed => |c_ev| switch (c_ev.result) {
                    .stream_opened, .stream_accepted => |s_val| {
                        var s = s_val;
                        s.close();
                    },
                    .connected, .connection_accepted => |c_val| {
                        var cn = c_val;
                        cn.close();
                    },
                    .stream_read => |rd| {
                        if (rd.buf.storage.len > 0) as.pool.release(ep.io, ep.allocator(), rd.buf.storage);
                    },
                    else => {},
                },
            }
            if (qev.conn) |cs| cs.release();
        }
    }

    const alloc = ep.allocator();
    ep.async_state = null;
    ep.async_state_atomic.store(null, .release);
    as.events.deinit(alloc);
    as.pool.deinit(alloc);
    alloc.free(as.revoke_inbox);
    alloc.free(as.close_inbox.buf);
    alloc.free(as.accept_stream_inbox.buf);
    alloc.free(as.accept_conn_inbox.buf);
    alloc.free(as.protected_inbox.buf);
    alloc.free(as.inbox);
    alloc.free(as.ops);
    as.slots.deinit(alloc);
    alloc.destroy(as);
}

// ===========================================================================
// RFC-0004 F1 Non-Blocking Host-Loop Managed Relay Operations
// ===========================================================================

fn completeAttachRelayAsync(ep: *EndpointState, op_id: OpId, err: anyerror) void {
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    as.pushAttachDone(ep.io, op_id, err);
    ep.reactor_wake.signal();
}

fn isOpCanceledOnReactor(ep: *EndpointState, op_id: OpId) bool {
    ep.assertReactorWriter();
    const as = ep.async_state_atomic.load(.acquire) orelse return true;
    return as.slots.isCanceled(op_id);
}

fn settleAttachResultOnReactor(ep: *EndpointState, op_id: OpId, err: ?anyerror) void {
    ep.assertReactorWriter();
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    if (op_id.index >= as.ops.len) return;
    const op = &as.ops[op_id.index];
    if (!op.active or !op.id.eql(op_id)) return;
    op.attach_reg = null;
    const outcome: OpResult = if (err) |e|
        .{ .err = e }
    else if (op.kind == .relay_host_attach)
        .relay_host_attached
    else
        .relay_dialer_attached;
    finishOpOnReactor(ep, as, op, outcome);
}

fn completeSyncContactsOnReactor(
    ep: *EndpointState,
    op_id: OpId,
    res: ?RelayContactsSyncResult,
    err: ?anyerror,
) void {
    ep.assertReactorWriter();
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    if (op_id.index >= as.ops.len) return;
    const op = &as.ops[op_id.index];
    if (!op.active or !op.id.eql(op_id)) return;
    const outcome: OpResult = if (err) |e|
        .{ .err = e }
    else if (res) |r|
        .{ .relay_contacts_synced = r }
    else
        .{ .err = error.ConnectionLost };
    finishOpOnReactor(ep, as, op, outcome);
}

/// Strictly non-blocking M2 host-loop submission to attach a managed Host
/// (`octoii-relay-control.v1` + bound `octoii-relay.v1` listener, zero initial contacts).
/// Never acquires blocking locks, creates engines, or spawns handshakes on the host thread:
/// clones `config`, pre-reserves a bounded op slot, enqueues via `tryPushInbox`, and returns
/// `error.Busy` / `error.CapacityUnavailable` with zero partial state and unlock/capacity wake armed.
/// Cancellable via O(1) `cancelOp(op_id)`; settles exactly once via `.relay_host_attached` or `.err`.
pub fn submitAttachRelayHost(ep: *EndpointState, config: relay.Config) !OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();

    var relay_cfg = config;
    if (relay_cfg.role) |r| {
        if (r != .listener) return error.InvalidConfig;
    }
    if (relay_cfg.backend == .cloudflare) try relay.validateBackendConfig(relay_cfg);
    relay_cfg.role = .listener;
    try path_policy.checkRelayAttach(ep.path_policy, false, false, false);
    if (relay_cfg.reconnect) |policy| try policy.validate();

    const as = try tryEnsureAsyncState(ep);
    try dial.tryEnsureReactorStarted(ep);

    const alloc = ep.allocator();
    const owned_cfg = try relay_session.SavedRelay.init(alloc, relay_cfg);
    errdefer owned_cfg.deinit(alloc);

    const id = try as.tryAllocateNormalSlot(ep.io);
    errdefer {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
    }

    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .relay_host_attach,
        .attach_cfg = owned_cfg,
    };
    try as.tryPushInbox(ep.io, id.index);
    ep.reactor_wake.signal();
    return id;
}

/// Strictly non-blocking M2 host-loop submission to attach a scoped managed dialer targeting
/// one Host (`X-Octoii-Relay-Target` + mandatory `X-Octoii-Relay-Scope` echo).
/// Never acquires blocking locks, creates engines, or spawns handshakes on the host thread:
/// snapshots revocation generation non-blockingly, clones `config`, pre-reserves a bounded op slot,
/// enqueues via `tryPushInbox`, and returns `error.Busy` / `error.CapacityUnavailable` with zero
/// partial state and unlock/capacity wake armed.
pub fn submitAttachRelayDialer(ep: *EndpointState, config: relay.Config, target: PeerId) !OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();

    var relay_cfg = config;
    if (relay_cfg.role) |r| {
        if (r != .dialer) return error.InvalidConfig;
    }
    if (relay_cfg.backend == .cloudflare) try relay.validateBackendConfig(relay_cfg);
    relay_cfg.role = .dialer;
    try path_policy.checkRelayAttach(ep.path_policy, false, false, false);
    if (relay_cfg.reconnect) |policy| try policy.validate();
    if (target.eql(ep.id.peerId())) return error.InvalidRoute;

    const as = try tryEnsureAsyncState(ep);
    try dial.tryEnsureReactorStarted(ep);

    const start_rev_seq: u64 = blk: {
        if (!ep.mutex.tryLockOrArmWake()) return error.Busy;
        defer ep.mutex.unlock(ep.io);
        if (ep.isClosing()) return error.EndpointClosed;
        if (ep.peers.get(target.bytes)) |entry| {
            if (entry.revoked) return error.PeerRevoked;
        }
        break :blk ep.revocation_seq.load(.acquire);
    };

    const alloc = ep.allocator();
    const owned_cfg = try relay_session.SavedRelay.init(alloc, relay_cfg);
    errdefer owned_cfg.deinit(alloc);

    const id = try as.tryAllocateNormalSlot(ep.io);
    errdefer {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
    }

    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .relay_dialer_attach,
        .peer_id = target,
        .target_seq = start_rev_seq,
        .attach_cfg = owned_cfg,
    };
    try as.tryPushInbox(ep.io, id.index);
    ep.reactor_wake.signal();
    return id;
}

/// Non-blocking host-loop submission to reconcile a bounded desired contact snapshot on a
/// managed Host. Copies `contacts` into op-owned budgeted storage before returning so caller
/// slices need not outlive submission. Cancellable via `cancelOp(op_id)`.
pub fn submitSyncRelayContacts(
    ep: *EndpointState,
    revision: u64,
    contacts: []const PeerId,
    opts: AsyncRelayOpOptions,
) (SubmitError || error{ InvalidRevision, QuotaExceeded })!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    if (revision == 0) return error.InvalidRevision;
    if (contacts.len > contact_sync.max_local_contacts) return error.QuotaExceeded;

    const as = try tryEnsureAsyncState(ep);
    const id = try as.tryAllocateNormalSlot(ep.io);
    errdefer as.slots.releaseSlot(id);

    // If the Reactor has not started yet, no Relay session can be attached; settle
    // immediately without waiting for a non-existent Reactor thread.
    if (!ep.reactor_started_atomic.load(.acquire)) {
        if (!as.events.mu.tryLockOrArmWake()) return error.Busy;
        as.slots.markCompleted(id);
        const wake_now = as.events.pushGuaranteedLocked(.{
            .event = .{
                .op_completed = .{
                    .op_id = id,
                    .result = .{ .err = error.RelayNotAttached },
                },
            },
        });
        as.events.mu.unlock(ep.io);
        if (wake_now) |w| as.events.finishWakerTrigger(ep.io, w);
        return id;
    }

    const contacts_copy: ?[]PeerId = if (contacts.len > 0)
        try ep.allocator().dupe(PeerId, contacts)
    else
        null;
    errdefer if (contacts_copy) |c_slice| ep.allocator().free(c_slice);

    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .relay_contacts_sync,
        .sync_revision = revision,
        .sync_contacts = contacts_copy,
        .sync_timeout_ns = @as(i96, opts.timeout_ms orelse 5000) * std.time.ns_per_ms,
    };
    try as.tryPushInbox(ep.io, id.index);
    ep.reactor_wake.signal();
    return id;
}

fn completeInviteOpenOnReactor(
    ep: *EndpointState,
    op_id: OpId,
    res: ?relay_session.RelayInviteOpened,
    err: ?anyerror,
) void {
    ep.assertReactorWriter();
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    if (op_id.index >= as.ops.len) return;
    const op = &as.ops[op_id.index];
    if (!op.active or !op.id.eql(op_id)) return;
    const outcome: OpResult = if (err) |e|
        .{ .err = e }
    else if (res) |r|
        .{ .relay_invite_opened = r }
    else
        .{ .err = error.ConnectionLost };
    finishOpOnReactor(ep, as, op, outcome);
}

fn completeInviteCloseOnReactor(
    ep: *EndpointState,
    op_id: OpId,
    err: ?anyerror,
) void {
    ep.assertReactorWriter();
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    if (op_id.index >= as.ops.len) return;
    const op = &as.ops[op_id.index];
    if (!op.active or !op.id.eql(op_id)) return;
    const outcome: OpResult = if (err) |e|
        .{ .err = e }
    else
        .relay_invite_closed;
    finishOpOnReactor(ep, as, op, outcome);
}

/// Strictly non-blocking M2 host-loop submission to attach a single-use F2 invite dialer
/// (`X-Octoii-Relay-Target` + `X-Octoii-Relay-Invite-Claim` + mandatory `X-Octoii-Relay-Scope`).
/// Forbids `config.reconnect != null` (`error.InvalidConfig`) so single-use claim secrets are
/// never replayed. Cancellable via O(1) `cancelOp(op_id)`; settles via `.relay_dialer_attached` or `.err`.
pub fn submitAttachRelayDialerInvite(
    ep: *EndpointState,
    config: relay.Config,
    target: PeerId,
    claim_secret: [relay_control.invite_secret_bytes]u8,
) !OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();

    var relay_cfg = config;
    if (relay_cfg.role) |r| {
        if (r != .dialer) return error.InvalidConfig;
    }
    if (relay_cfg.reconnect != null) return error.InvalidConfig;
    if (relay_control.isAllZero32(claim_secret)) return error.InvalidConfig;
    if (relay_cfg.backend == .cloudflare) try relay.validateBackendConfig(relay_cfg);
    relay_cfg.role = .dialer;
    try path_policy.checkRelayAttach(ep.path_policy, false, false, false);
    if (target.eql(ep.id.peerId())) return error.InvalidRoute;

    const as = try tryEnsureAsyncState(ep);
    try dial.tryEnsureReactorStarted(ep);

    const start_rev_seq: u64 = blk: {
        if (!ep.mutex.tryLockOrArmWake()) return error.Busy;
        defer ep.mutex.unlock(ep.io);
        if (ep.isClosing()) return error.EndpointClosed;
        if (ep.peers.get(target.bytes)) |entry| {
            if (entry.revoked) return error.PeerRevoked;
        }
        break :blk ep.revocation_seq.load(.acquire);
    };

    const alloc = ep.allocator();
    const owned_cfg = try relay_session.SavedRelay.init(alloc, relay_cfg);
    errdefer owned_cfg.deinit(alloc);

    const id = try as.tryAllocateNormalSlot(ep.io);
    errdefer {
        std.crypto.secureZero(u8, &as.ops[id.index].invite_claim_secret);
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
    }

    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .relay_invite_dialer_attach,
        .peer_id = target,
        .target_seq = start_rev_seq,
        .attach_cfg = owned_cfg,
        .invite_claim_secret = claim_secret,
    };
    try as.tryPushInbox(ep.io, id.index);
    ep.reactor_wake.signal();
    return id;
}

/// Strictly non-blocking M2 host-loop submission to open a single-use Relay invitation
/// (or targeted revocation repair window when `opts.target_peer != null`) on the managed Host.
/// Cancellable via O(1) `cancelOp(op_id)`; settles via `.relay_invite_opened` or `.err`.
pub fn submitOpenRelayInvite(
    ep: *EndpointState,
    opts: relay_session.RelayInviteOptions,
) !OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();

    try identity.validateAlpn(opts.alpn);
    if (opts.alpn.len > invite_window.max_pairing_alpn_bytes) return error.InvalidAlpn;
    if (opts.ttl_ms < relay_control.min_invite_ttl_ms or opts.ttl_ms > relay_control.max_invite_ttl_ms) {
        return error.InvalidInviteTtl;
    }
    if (opts.target_peer) |tp| {
        if (tp.eql(ep.id.peerId())) return error.InvalidRoute;
    }

    const as = try tryEnsureAsyncState(ep);

    // Non-blocking snapshot of protocol registration & targeted-repair revocation generation.
    var expected_repair_seq: ?u64 = null;
    {
        if (!ep.mutex.tryLockOrArmWake()) return error.Busy;
        defer ep.mutex.unlock(ep.io);
        if (ep.isClosing()) return error.EndpointClosed;
        const pentry = ep.protocols.get(opts.alpn);
        if (pentry == null or pentry.?.removed) return error.ProtocolNotRegistered;
        if (pentry.?.config.allowed_origin != .any and pentry.?.config.allowed_origin != .relay_invite_only) {
            return error.InvalidConfig;
        }
        if (opts.target_peer) |tp| {
            expected_repair_seq = ep.currentRevokeSeqLocked(tp) orelse return error.PeerNotRevoked;
        }
    }

    const id = try as.tryAllocateNormalSlot(ep.io);
    errdefer {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
    }

    if (!ep.reactor_started_atomic.load(.acquire)) {
        if (!as.events.mu.tryLockOrArmWake()) return error.Busy;
        as.slots.markCompleted(id);
        const wake_now = as.events.pushGuaranteedLocked(.{
            .event = .{
                .op_completed = .{
                    .op_id = id,
                    .result = .{ .err = error.RelayNotAttached },
                },
            },
        });
        as.events.mu.unlock(ep.io);
        if (wake_now) |w| as.events.finishWakerTrigger(ep.io, w);
        return id;
    }

    var rec = AsyncOpRecord{
        .active = false,
        .id = id,
        .kind = .relay_invite_open,
        .alpn_len = @intCast(opts.alpn.len),
        .invite_ttl_ms = opts.ttl_ms,
        .invite_target_peer = opts.target_peer,
        .invite_repair_rev_seq = expected_repair_seq,
        .sync_timeout_ns = @as(i96, opts.timeout_ms orelse 5000) * std.time.ns_per_ms,
    };
    @memcpy(rec.alpn_buf[0..opts.alpn.len], opts.alpn);
    as.ops[id.index] = rec;
    try as.tryPushInbox(ep.io, id.index);
    ep.reactor_wake.signal();
    return id;
}

/// Strictly non-blocking M2 host-loop submission to close an open or active single-use Relay
/// invite on the managed Host. Cancellable via O(1) `cancelOp(op_id)`; settles via `.relay_invite_closed` or `.err`.
pub fn submitCloseRelayInvite(
    ep: *EndpointState,
    invite_id: u64,
    opts: AsyncRelayOpOptions,
) (SubmitError || error{InvalidInviteId})!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    if (invite_id == 0) return error.InvalidInviteId;

    const as = try tryEnsureAsyncState(ep);
    const id = try as.tryAllocateNormalSlot(ep.io);
    errdefer {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
    }

    if (!ep.reactor_started_atomic.load(.acquire)) {
        if (!as.events.mu.tryLockOrArmWake()) return error.Busy;
        as.slots.markCompleted(id);
        const wake_now = as.events.pushGuaranteedLocked(.{
            .event = .{
                .op_completed = .{
                    .op_id = id,
                    .result = .{ .err = error.RelayNotAttached },
                },
            },
        });
        as.events.mu.unlock(ep.io);
        if (wake_now) |w| as.events.finishWakerTrigger(ep.io, w);
        return id;
    }

    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .relay_invite_close,
        .invite_id = invite_id,
        .sync_timeout_ns = @as(i96, opts.timeout_ms orelse 5000) * std.time.ns_per_ms,
    };
    try as.tryPushInbox(ep.io, id.index);
    ep.reactor_wake.signal();
    return id;
}

/// Strictly non-blocking M2 host-loop submission to open a bounded local Direct UDP pairing
/// or targeted revocation-repair window on the existing Host Endpoint's fixed UDP listener.
/// Cancellable via O(1) `cancelOp(op_id)` before Reactor dispatch; settles via
/// `.direct_window_opened` or `.err`.
pub fn submitOpenDirectPairingWindow(
    ep: *EndpointState,
    opts: types.DirectPairingWindowOptions,
) !OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();

    try identity.validateAlpn(opts.alpn);
    if (opts.alpn.len > invite_window.max_pairing_alpn_bytes) return error.InvalidAlpn;
    if (opts.ttl_ms < relay_control.min_invite_ttl_ms or opts.ttl_ms > relay_control.max_invite_ttl_ms) {
        return error.InvalidInviteTtl;
    }
    if (!ep.path_policy.allow_direct) return error.PathPolicyDenied;
    const l = ep.listener_atomic.load(.acquire) orelse return error.PathPolicyDenied;
    if (l.port.socket == null or l.port.direct_disabled) return error.PathPolicyDenied;
    if (opts.target_peer) |tp| {
        if (tp.eql(ep.id.peerId())) return error.InvalidConfig;
    }

    const as = try tryEnsureAsyncState(ep);

    var expected_repair_seq: ?u64 = null;
    {
        if (!ep.mutex.tryLockOrArmWake()) return error.Busy;
        defer ep.mutex.unlock(ep.io);
        if (ep.isClosing()) return error.EndpointClosed;
        const pentry = ep.protocols.get(opts.alpn);
        if (pentry == null or pentry.?.removed) return error.ProtocolNotRegistered;
        const allowed = pentry.?.config.allowed_origin;
        if (allowed != .any and allowed != .direct_window_only) return error.InvalidConfig;
        if (opts.target_peer) |tp| {
            expected_repair_seq = ep.currentRevokeSeqLocked(tp) orelse return error.PeerNotRevoked;
        }
    }

    const id = try as.tryAllocateNormalSlot(ep.io);
    errdefer {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
    }

    var rec = AsyncOpRecord{
        .active = false,
        .id = id,
        .kind = .direct_window_open,
        .alpn_len = @intCast(opts.alpn.len),
        .invite_ttl_ms = opts.ttl_ms,
        .invite_target_peer = opts.target_peer,
        .invite_repair_rev_seq = expected_repair_seq,
    };
    @memcpy(rec.alpn_buf[0..opts.alpn.len], opts.alpn);
    as.ops[id.index] = rec;
    try as.tryPushInbox(ep.io, id.index);
    ep.reactor_wake.signal();
    return id;
}

/// Strictly non-blocking M2 host-loop submission to close an active local Direct pairing
/// or targeted revocation-repair window and immediately tear down its bound connections.
pub fn submitCloseDirectPairingWindow(
    ep: *EndpointState,
    window_id: u64,
) (SubmitError || error{InvalidInviteId})!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    if (window_id == 0) return error.InvalidInviteId;

    const as = try tryEnsureAsyncState(ep);
    const id = try as.tryAllocateNormalSlot(ep.io);
    errdefer {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
    }

    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .direct_window_close,
        .invite_id = window_id,
    };
    try as.tryPushInbox(ep.io, id.index);
    ep.reactor_wake.signal();
    return id;
}

// ===========================================================================
// 0.6.2 Coalesced One-Shot Direct Connection Probe Submission & Settlement
// ===========================================================================

fn waiterIdFromOpId(id: OpId) direct_probe.WaiterId {
    return (@as(u64, id.gen) << 16) | @as(u64, id.index);
}

/// Queue a batch of pure `direct_probe.Completion` entries into their owning `AsyncOpRecord`s
/// while holding `conn.owner.mutex()` (zero locks, zero allocs, zero `HostWaker` re-entrancy).
/// Settled strictly outside engine locks by `flushPendingProbeSettlementsOnReactor`.
pub fn queueDirectProbeCompletionBatchOnReactor(ep: *EndpointState, batch: *const direct_probe.CompletionBatch) void {
    ep.assertReactorWriter();
    if (batch.len == 0) return;
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    for (batch.slice()) |comp| {
        const slot_idx: u16 = @truncate(comp.waiter_id & 0xFFFF);
        if (slot_idx >= as.normal_cap) continue;
        const op = &as.ops[slot_idx];
        if (!op.active or op.kind != .direct_probe or op.probe_settled) continue;
        if (waiterIdFromOpId(op.id) != comp.waiter_id) continue;
        op.probe_settled = true;
        op.probe_settled_err = null;
        op.probe_settled_res = .{
            .outcome = comp.outcome,
            .rtt_ns = comp.rtt_ns,
            .path_gen = comp.path_gen,
            .revocation_epoch = comp.revocation_epoch,
        };
        as.pending_probes.set(slot_idx);
    }
}

/// Queue a terminal M2 error (e.g. `error.PeerRevoked`, `error.ConnectionClosed`,
/// `error.ConnectionLost`, `error.EndpointClosed`) for all active probe waiters on a closing
/// connection while holding `conn.owner.mutex()`.
pub fn queueDirectProbeErrorBatchOnReactor(
    ep: *EndpointState,
    batch: *const direct_probe.CompletionBatch,
    term_err: anyerror,
) void {
    ep.assertReactorWriter();
    if (batch.len == 0) return;
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    for (batch.slice()) |comp| {
        const slot_idx: u16 = @truncate(comp.waiter_id & 0xFFFF);
        if (slot_idx >= as.normal_cap) continue;
        const op = &as.ops[slot_idx];
        if (!op.active or op.kind != .direct_probe or op.probe_settled) continue;
        if (waiterIdFromOpId(op.id) != comp.waiter_id) continue;
        op.probe_settled = true;
        op.probe_settled_err = term_err;
        as.pending_probes.set(slot_idx);
    }
}

/// Flush all queued `.direct_probe` settlements into the unified `EventRing` via standard
/// `finishOpOnReactor` strictly OUTSIDE all engine mutexes.
pub fn flushPendingProbeSettlementsOnReactor(ep: *EndpointState) bool {
    ep.assertReactorWriter();
    const as = ep.async_state_atomic.load(.acquire) orelse return false;
    var flushed = false;
    while (as.pending_probes.findFirstSet()) |idx| {
        const op = &as.ops[idx];
        std.debug.assert(op.active and op.kind == .direct_probe and op.probe_settled);
        const res: OpResult = if (op.probe_settled_err) |e|
            .{ .err = e }
        else
            .{ .connection_probed = op.probe_settled_res };
        finishOpOnReactor(ep, as, op, res);
        flushed = true;
    }
    return flushed;
}

/// Non-blocking M2 host-loop submission of a coalesced one-shot Direct connection probe.
/// Allocates from the ordinary op lane (preserving protected interactive and close/revoke lanes),
/// returns an `OpId` cancelable via `Endpoint.cancelOp(op_id)` (settling as `error.Canceled`),
/// and delivers results via `Endpoint.drainEvents` as `OpResult.connection_probed` or `OpResult.err`.
pub fn submitProbeConnection(
    ep: *EndpointState,
    conn: *Connection,
    opts: ConnectionProbeOptions,
) SubmitProbeError!OpId {
    if (!ep.enable_direct_probe) return error.UnsupportedCapability;
    opts.validate() catch return error.InvalidOptions;
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();

    const cs = conn.state orelse return error.ConnectionClosed;
    if (cs.endpoint != ep) return error.ConnectionClosed;
    if (cs.revoked_atomic.load(.acquire)) return error.PeerRevoked;
    if (cs.closed_atomic.load(.acquire)) return error.ConnectionClosed;

    const as = try tryEnsureAsyncState(ep);
    const id = try as.tryAllocateNormalSlot(ep.io);
    errdefer {
        as.ops[id.index] = .{};
        as.slots.releaseSlotWithWake(id, ep.io);
    }

    cs.retain();
    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .direct_probe,
        .conn = cs,
        .probe_opts = opts,
        .probe_dispatched = false,
    };
    as.tryPushInbox(ep.io, id.index) catch |err| {
        cs.release();
        return err;
    };
    ep.reactor_wake.signal();
    return id;
}
