// Single SDK-driven non-blocking host API: HostWaker, batched drainEvents with reliable
// rearm, bounded shared BufferPool, O(1) lock-free cancelOp, and reserved lifecycle events.
const std = @import("std");
const identity = @import("../identity.zig");
const budget = @import("../runtime/budget.zig");
const async_ops = @import("../runtime/async_ops.zig");
const openssl = @import("../transport/openssl.zig");
const types = @import("types.zig");
const engines = @import("engines.zig");
const stream_mod = @import("stream.zig");
const connection_mod = @import("connection.zig");
const endpoint_state = @import("endpoint_state.zig");
const peers = @import("peers.zig");

const c = openssl.c;
const PeerId = identity.PeerId;
const StreamClass = budget.StreamClass;
const StreamOptions = types.StreamOptions;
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
    ResourceExhausted,
    OutOfMemory,
    ConcurrencyUnavailable,
};

pub const OpResult = union(enum) {
    stream_opened: Stream,
    stream_read: struct {
        buf: EventBuffer,
        eof: bool,
    },
    stream_written: usize,
    stream_finished: void,
    stream_reset: void,
    stream_read_stopped: void,
    peer_revoked: error{OutOfMemory}!void,
    shutdown_complete: void,
    err: anyerror,
};

pub const EndpointEvent = union(enum) {
    op_completed: struct {
        op_id: OpId,
        result: OpResult,
    },
};

const OpKind = enum(u8) {
    none,
    open_stream,
    read,
    write,
    finish_write,
    reset_write,
    stop_read,
};

const AsyncOpRecord = struct {
    active: bool = false,
    id: OpId = .{ .index = 0, .endpoint_tag = 0, .gen = 0 },
    kind: OpKind = .none,
    conn: ?*ConnectionState = null,
    stream: ?*StreamState = null,
    unidirectional: bool = false,
    class: StreamClass = .interactive,
    max_read_bytes: usize = 0,
    app_error_code: u64 = 0,
    buf_storage: []u8 = &.{},
    buf_len: usize = 0,
    write_offset: usize = 0,
    retry_len: ?usize = null,
    pinned_class: ?StreamClass = null,
    /// True once this write op holds `st.write_in_progress`.
    holds_write_lock: bool = false,
};

pub const AsyncState = struct {
    normal_cap: u16,
    revoke_cap: u16,
    slots: async_ops.OpSlotTable,
    ops: []AsyncOpRecord,
    pool: async_ops.BufferPool,
    events: async_ops.EventRing(EndpointEvent),

    /// Non-blocking bounded inbox of newly submitted slot indices (never blocks on `CmdNode.done_mu`).
    inbox_mu: std.Io.Mutex = .init,
    inbox: []u16,
    inbox_head: usize = 0,
    inbox_count: usize = 0,

    /// Round-robin cursor for fair per-turn stepping across active async ops.
    rr_cursor: usize = 0,

    /// Single optional shutdown helper thread spawned by `submitShutdown` (joined in `deinit`).
    shutdown_mu: std.Io.Mutex = .init,
    shutdown_thread: ?std.Thread = null,
    shutdown_requested: bool = false,

    pub fn create(ep: *EndpointState) error{ OutOfMemory, ResourceExhausted }!*AsyncState {
        const alloc = ep.allocator();
        const normal_cap: u16 = async_ops.max_async_ops_default;
        const revoke_cap: u16 = async_ops.revoke_async_ops_cap;
        const total_cap: u16 = normal_cap + revoke_cap + async_ops.shutdown_async_ops_cap;

        const self = try alloc.create(AsyncState);
        errdefer alloc.destroy(self);

        var slots = try async_ops.OpSlotTable.init(alloc, total_cap);
        errdefer slots.deinit(alloc);

        const ops = try alloc.alloc(AsyncOpRecord, total_cap);
        errdefer alloc.free(ops);
        for (ops) |*o| o.* = .{};

        const inbox = try alloc.alloc(u16, total_cap);
        errdefer alloc.free(inbox);

        // Exact 1-to-1 completion ring capacity matching total disjoint op slots:
        // every accepted op owns its completion slot until drained or reclaimed in `deinit`.
        var events = try async_ops.EventRing(EndpointEvent).initExact(alloc, total_cap);
        errdefer events.deinit(alloc);

        const max_pool_bufs = @max(@as(usize, 16), @min(@as(usize, 64), ep.limits.max_tracked_memory / (async_ops.default_pool_chunk_bytes * 4)));

        self.* = .{
            .normal_cap = normal_cap,
            .revoke_cap = revoke_cap,
            .slots = slots,
            .ops = ops,
            .pool = .{ .max_live_buffers = max_pool_bufs },
            .events = events,
            .inbox = inbox,
        };
        return self;
    }

    pub fn allocateNormalSlot(self: *AsyncState, io: std.Io) ?OpId {
        return self.slots.allocateSlotInRange(io, 0, self.normal_cap);
    }

    pub fn allocateRevokeSlot(self: *AsyncState, io: std.Io) ?OpId {
        return self.slots.allocateSlotInRange(io, self.normal_cap, self.normal_cap + self.revoke_cap);
    }

    pub fn allocateShutdownSlot(self: *AsyncState, io: std.Io) ?OpId {
        const start = self.normal_cap + self.revoke_cap;
        return self.slots.allocateSlotInRange(io, start, start + async_ops.shutdown_async_ops_cap);
    }

    fn pushInbox(self: *AsyncState, io: std.Io, slot_idx: u16) bool {
        self.inbox_mu.lockUncancelable(io);
        defer self.inbox_mu.unlock(io);
        if (self.inbox_count >= self.inbox.len) return false;
        const tail = (self.inbox_head + self.inbox_count) % self.inbox.len;
        self.inbox[tail] = slot_idx;
        self.inbox_count += 1;
        return true;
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
};

pub fn ensureAsyncState(ep: *EndpointState) error{ EndpointClosed, OutOfMemory, ResourceExhausted }!*AsyncState {
    if (ep.isClosing()) return error.EndpointClosed;
    if (ep.async_state_atomic.load(.acquire)) |existing| return existing;

    ep.client_init_mutex.lockUncancelable(ep.io);
    defer ep.client_init_mutex.unlock(ep.io);
    if (ep.isClosing()) return error.EndpointClosed;
    if (ep.async_state) |existing| return existing;

    const created = try AsyncState.create(ep);
    ep.async_state = created;
    ep.async_state_atomic.store(created, .release);
    return created;
}

pub fn setHostWaker(ep: *EndpointState, waker: ?HostWaker) error{ EndpointClosed, OutOfMemory, ResourceExhausted }!void {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const as = try ensureAsyncState(ep);
    as.events.setWaker(ep.io, waker);
}

pub fn drainEvents(ep: *EndpointState, out: []EndpointEvent) DrainResult {
    const as = ep.async_state_atomic.load(.acquire) orelse return .{ .count = 0, .has_more = false };
    const res = as.events.drain(ep.io, out);
    // Release each drained operation's pre-reserved slot ONLY AFTER the host has
    // claimed its completion event (prevents premature slot/completion reuse).
    for (out[0..res.count]) |ev| {
        as.slots.releaseSlot(ep.io, ev.op_completed.op_id);
    }
    // Wake Reactor when draining frees event-ring headroom for paused async ops.
    if (res.count > 0) ep.reactor_wake.signal();
    return res;
}

pub fn rearmHostWaker(ep: *EndpointState) bool {
    const as = ep.async_state_atomic.load(.acquire) orelse return true;
    return as.events.rearm(ep.io);
}

pub fn releaseEventBuffer(ep: *EndpointState, buf: EventBuffer) void {
    if (buf.storage.len == 0) return;
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    as.pool.release(ep.io, ep.allocator(), buf.storage);
}

pub fn cancelOp(ep: *EndpointState, op_id: OpId) void {
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    _ = as.slots.cancelOpLockFree(op_id, &ep.reactor_wake);
}

pub fn submitOpenStream(ep: *EndpointState, conn: *Connection, unidirectional: bool, opts: StreamOptions) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const cs = conn.state orelse return error.ConnectionClosed;
    if (cs.endpoint != ep) return error.ConnectionClosed;
    if (ep.isPeerOpRevoked(cs.peer_id, cs.started_rev_seq, null)) return error.PeerRevoked;

    const as = try ensureAsyncState(ep);
    const id = as.allocateNormalSlot(ep.io) orelse return error.ResourceExhausted;
    cs.retain();
    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .open_stream,
        .conn = cs,
        .unidirectional = unidirectional,
        .class = opts.class,
    };
    if (!as.pushInbox(ep.io, id.index)) {
        as.ops[id.index] = .{};
        as.slots.releaseSlot(ep.io, id);
        cs.release();
        return error.ResourceExhausted;
    }
    ep.reactor_wake.signal();
    return id;
}

pub fn submitRead(ep: *EndpointState, stream: *Stream, max_bytes: usize) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const st = stream.state orelse return error.StreamClosed;
    if (st.conn.endpoint != ep) return error.StreamClosed;
    if (!st.can_read) return error.WrongDirection;

    const as = try ensureAsyncState(ep);
    const id = as.allocateNormalSlot(ep.io) orelse return error.ResourceExhausted;
    st.retain();
    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .read,
        .stream = st,
        .max_read_bytes = @min(max_bytes, as.pool.chunk_bytes),
    };
    if (!as.pushInbox(ep.io, id.index)) {
        as.ops[id.index] = .{};
        as.slots.releaseSlot(ep.io, id);
        st.release();
        return error.ResourceExhausted;
    }
    ep.reactor_wake.signal();
    return id;
}

pub fn submitWrite(ep: *EndpointState, stream: *Stream, data: []const u8) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const st = stream.state orelse return error.StreamClosed;
    if (st.conn.endpoint != ep) return error.StreamClosed;
    if (!st.can_write) return error.WrongDirection;

    const as = try ensureAsyncState(ep);
    const buf: []u8 = if (data.len > 0) try as.pool.acquire(ep.io, ep.allocator(), data.len) else &.{};
    errdefer if (buf.len > 0) as.pool.release(ep.io, ep.allocator(), buf);
    if (data.len > 0) @memcpy(buf[0..data.len], data);

    const id = as.allocateNormalSlot(ep.io) orelse return error.ResourceExhausted;
    st.retain();
    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = .write,
        .stream = st,
        .buf_storage = buf,
        .buf_len = data.len,
    };
    if (!as.pushInbox(ep.io, id.index)) {
        as.ops[id.index] = .{};
        as.slots.releaseSlot(ep.io, id);
        st.release();
        return error.ResourceExhausted;
    }
    ep.reactor_wake.signal();
    return id;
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

fn submitStreamCtrl(ep: *EndpointState, stream: *Stream, kind: OpKind, code: u64) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    defer ep.endOp();
    const st = stream.state orelse return error.StreamClosed;
    if (st.conn.endpoint != ep) return error.StreamClosed;
    if ((kind == .finish_write or kind == .reset_write) and !st.can_write) return error.WrongDirection;
    if (kind == .stop_read and !st.can_read) return error.WrongDirection;

    const as = try ensureAsyncState(ep);
    const id = as.allocateNormalSlot(ep.io) orelse return error.ResourceExhausted;
    st.retain();
    as.ops[id.index] = .{
        .active = false,
        .id = id,
        .kind = kind,
        .stream = st,
        .app_error_code = code,
    };
    if (!as.pushInbox(ep.io, id.index)) {
        as.ops[id.index] = .{};
        as.slots.releaseSlot(ep.io, id);
        st.release();
        return error.ResourceExhausted;
    }
    ep.reactor_wake.signal();
    return id;
}

/// Non-blocking peer revocation with guaranteed terminal lifecycle delivery
/// (`.peer_revoked: error{OutOfMemory}!void`) via reserved lifecycle event slots.
pub fn submitRevokePeer(ep: *EndpointState, peer_id: PeerId) SubmitError!OpId {
    if (!ep.beginOp()) return error.EndpointClosed;
    errdefer ep.endOp();

    const as = try ensureAsyncState(ep);
    const id = as.allocateRevokeSlot(ep.io) orelse return error.ResourceExhausted;
    errdefer as.slots.releaseSlot(ep.io, id);

    try ep.tracker.reserveWorker();
    errdefer ep.tracker.releaseWorker();

    const Args = struct { ep: *EndpointState, as: *AsyncState, id: OpId, peer_id: PeerId };
    ep.group.concurrent(ep.io, struct {
        fn run(a: Args) void {
            defer a.ep.endOp();
            defer a.ep.tracker.releaseWorker();
            const res = peers.revokePeer(a.ep, a.peer_id);
            a.as.slots.markCompleted(a.id);
            a.as.events.pushGuaranteed(a.ep.io, .{
                .op_completed = .{
                    .op_id = a.id,
                    .result = .{ .peer_revoked = res },
                },
            });
        }
    }.run, .{Args{ .ep = ep, .as = as, .id = id, .peer_id = peer_id }}) catch |err| switch (err) {
        error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
    };
    return id;
}

pub const AsyncStepResult = struct {
    did_work: bool = false,
    has_more: bool = false,
};

/// Bounded per-turn Reactor stepping for non-blocking async operations.
/// Executes strictly on the owning Reactor thread (`ep.assertReactorWriter()`).
pub fn stepOnReactor(ep: *EndpointState, max_batch: usize) AsyncStepResult {
    ep.assertReactorWriter();
    const as = ep.async_state_atomic.load(.acquire) orelse return .{};
    var res: AsyncStepResult = .{};

    // 1. Drain newly submitted slot indices from bounded inbox.
    // `inbox_mu` provides the release/acquire ownership handoff from host thread to Reactor;
    // the Reactor NEVER touches `as.ops[idx]` until `popInbox` activates it here.
    var drained_in: usize = 0;
    while (drained_in < max_batch) : (drained_in += 1) {
        const idx = as.popInbox(ep.io) orelse break;
        as.ops[idx].active = true;
        res.did_work = true;
    }
    if (drained_in == max_batch) res.has_more = true;

    // 2. Advance active async ops in round-robin order up to `max_batch` completions/steps.
    const cap = as.ops.len;
    if (cap == 0) return res;
    var stepped: usize = 0;
    var scanned: usize = 0;
    const start = as.rr_cursor % cap;
    while (scanned < cap and stepped < max_batch) : (scanned += 1) {
        const idx = (start + scanned) % cap;
        const op = &as.ops[idx];
        if (!op.active) continue;

        // Check O(1) lock-free cancel flag FIRST.
        if (as.slots.isCanceled(op.id)) {
            finishOpOnReactor(ep, as, op, .{ .err = error.Canceled });
            res.did_work = true;
            stepped += 1;
            continue;
        }

        if (advanceOpOnReactor(ep, as, op)) {
            res.did_work = true;
            stepped += 1;
        }
    }
    as.rr_cursor = (start + @max(scanned, 1)) % cap;
    if (stepped >= max_batch) res.has_more = true;
    return res;
}

fn finishOpOnReactor(ep: *EndpointState, as: *AsyncState, op: *AsyncOpRecord, result: OpResult) void {
    ep.assertReactorWriter();
    const id = op.id;
    const conn_ref = op.conn;
    const st_ref = op.stream;
    const buf = op.buf_storage;
    const held_write = op.holds_write_lock;

    op.* = .{};
    as.slots.markCompleted(id);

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

    // Pre-reserved 1-to-1 completion capacity guarantees this push never drops.
    as.events.pushGuaranteed(ep.io, .{
        .op_completed = .{
            .op_id = id,
            .result = result,
        },
    });

    if (st_ref) |st| st.release();
    if (conn_ref) |cs| cs.release();
}

fn advanceOpOnReactor(ep: *EndpointState, as: *AsyncState, op: *AsyncOpRecord) bool {
    ep.assertReactorWriter();

    switch (op.kind) {
        .none => return false,
        .open_stream => {
            const cs = op.conn.?;
            if (ep.isPeerOpRevoked(cs.peer_id, cs.started_rev_seq, null)) {
                finishOpOnReactor(ep, as, op, .{ .err = error.PeerRevoked });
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
            const stream_ssl = c.SSL_new_stream(conn_ssl, flags) orelse {
                ep.tracker.releaseStream(&cs.active_streams);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.ResourceExhausted });
                return true;
            };
            _ = c.SSL_set_mode(stream_ssl, c.SSL_MODE_ENABLE_PARTIAL_WRITE | c.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

            const alloc = ep.allocator();
            const st = alloc.create(StreamState) catch {
                c.SSL_free(stream_ssl);
                ep.tracker.releaseStream(&cs.active_streams);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.OutOfMemory });
                return true;
            };
            st.* = .{
                .refs = .init(2),
                .conn = cs,
                .ssl = stream_ssl,
                .stream_id = c.SSL_get_stream_id(stream_ssl),
                .unidirectional = op.unidirectional,
                .can_read = !op.unidirectional,
                .can_write = true,
                .service_class = op.class,
            };
            cs.retain();
            cs.streams.append(alloc, st) catch {
                cs.release();
                alloc.destroy(st);
                c.SSL_free(stream_ssl);
                ep.tracker.releaseStream(&cs.active_streams);
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = error.OutOfMemory });
                return true;
            };
            ep.registerOwnedStream(st) catch {
                _ = cs.streams.pop();
                cs.release();
                alloc.destroy(st);
                c.SSL_free(stream_ssl);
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
            // pinned per idle watch!). Return to pool immediately on WANT_READ.
            const raw_buf = as.pool.acquire(ep.io, ep.allocator(), op.max_read_bytes) catch {
                m.unlock(ep.io);
                return false;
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
                const ws_err = Stream.classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl));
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
            if (Stream.classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = term_err });
                return true;
            }

            const remaining = op.buf_storage[op.write_offset..op.buf_len];
            const write_class = Stream.effectiveWriteClass(st.service_class, op.pinned_class);
            const avail_cap = @min(remaining.len, ep.tracker.availableQueueBytesForClass(st.tracked_queued_bytes, write_class));
            const chunk_cap = Stream.writeChunkSize(avail_cap, op.retry_len);
            if (chunk_cap > 0 and ep.tracker.tryReserveQueueBytesForClass(&st.tracked_queued_bytes, chunk_cap, write_class)) {
                if (op.pinned_class == null) op.pinned_class = write_class;
                var written: usize = 0;
                const rc = c.SSL_write_ex(stream_ssl, remaining.ptr, chunk_cap, &written);
                const err_code = if (rc == 1) c.SSL_ERROR_NONE else c.SSL_get_error(stream_ssl, rc);
                if (written < chunk_cap) {
                    ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, chunk_cap - written);
                }
                if (rc == 1 and written > 0) {
                    op.write_offset += written;
                    op.retry_len = null;
                    op.pinned_class = null;
                    _ = c.SSL_handle_events(cs.ssl.?);
                    cs.syncStreamWriteUsageLocked(st);
                    _ = cs.owner.flushOutgoingLocked(ep.io);
                    cs.owner.bumpIoProgressLocked();
                    cs.owner.cond().broadcast(ep.io);
                    if (op.write_offset >= op.buf_len) {
                        const total = op.buf_len;
                        m.unlock(ep.io);
                        finishOpOnReactor(ep, as, op, .{ .stream_written = total });
                        return true;
                    }
                    m.unlock(ep.io);
                    return true;
                }
                if (err_code != c.SSL_ERROR_WANT_WRITE and err_code != c.SSL_ERROR_WANT_READ) {
                    openssl.drainOpenSslErrors();
                    _ = c.SSL_handle_events(cs.ssl.?);
                    cs.syncStreamWriteUsageLocked(st);
                    _ = cs.owner.flushOutgoingLocked(ep.io);
                    const ws_err = Stream.classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl));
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
                const ws_err = Stream.classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl));
                m.unlock(ep.io);
                finishOpOnReactor(ep, as, op, .{ .err = ws_err orelse error.ConnectionLost });
                return true;
            }
            st.write_concluded = true;
            Stream.releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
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
                    const ws_err = Stream.classifyStreamWriteState(ws);
                    m.unlock(ep.io);
                    finishOpOnReactor(ep, as, op, .{ .err = ws_err orelse error.ConnectionLost });
                    return true;
                }
            }
            st.write_reset_local = true;
            Stream.releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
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
                Stream.releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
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

/// Abort all pending async operations after `group.cancel` joins the Reactor during shutdown.
pub fn abortAllOnShutdown(ep: *EndpointState) void {
    const as = ep.async_state_atomic.load(.acquire) orelse return;
    while (as.popInbox(ep.io)) |idx| {
        as.ops[idx].active = true;
    }
    for (as.ops) |*op| {
        if (!op.active) continue;
        const id = op.id;
        const conn_ref = op.conn;
        const st_ref = op.stream;
        const buf = op.buf_storage;
        const held_write = op.holds_write_lock;
        op.* = .{};
        as.slots.markCompleted(id);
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
        as.events.pushGuaranteed(ep.io, .{
            .op_completed = .{
                .op_id = id,
                .result = .{ .err = error.EndpointClosed },
            },
        });
        if (st_ref) |st| st.release();
        if (conn_ref) |cs| cs.release();
    }
}

/// Join any `submitShutdown` thread and release all `AsyncState` memory cleanly during `destroy()`.
pub fn deinit(ep: *EndpointState) void {
    const as = ep.async_state orelse return;

    // Join `submitShutdown` thread BEFORE freeing `AsyncState` (unless we are on it).
    as.shutdown_mu.lockUncancelable(ep.io);
    const maybe_th = as.shutdown_thread;
    as.shutdown_thread = null;
    as.shutdown_mu.unlock(ep.io);
    if (maybe_th) |th| th.join();

    // Release any undrained pooled read buffers or opened streams left in the event ring!
    var tmp: [32]EndpointEvent = undefined;
    while (true) {
        const dr = as.events.drain(ep.io, &tmp);
        if (dr.count == 0) break;
        for (tmp[0..dr.count]) |ev| {
            as.slots.releaseSlot(ep.io, ev.op_completed.op_id);
            switch (ev) {
                .op_completed => |c_ev| switch (c_ev.result) {
                    .stream_opened => |s_val| {
                        var s = s_val;
                        s.close();
                    },
                    .stream_read => |rd| {
                        if (rd.buf.storage.len > 0) as.pool.release(ep.io, ep.allocator(), rd.buf.storage);
                    },
                    else => {},
                },
            }
        }
    }

    const alloc = ep.allocator();
    ep.async_state = null;
    ep.async_state_atomic.store(null, .release);
    as.events.deinit(alloc);
    as.pool.deinit(alloc);
    alloc.free(as.inbox);
    alloc.free(as.ops);
    as.slots.deinit(alloc);
    alloc.destroy(as);
}
