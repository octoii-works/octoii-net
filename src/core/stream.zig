// QUIC stream state and public `Stream` handle: read/write, directional half-close/reset, and StreamClass.
const std = @import("std");
const budget = @import("../runtime/budget.zig");
const sync = @import("../runtime/sync.zig");
const cmd = @import("../runtime/cmd.zig");
const openssl = @import("../transport/openssl.zig");
const types = @import("types.zig");
const endpoint_state = @import("endpoint_state.zig");
const connection_mod = @import("connection.zig");
const c = openssl.c;
const Limits = budget.Limits;
const StreamClass = budget.StreamClass;
const CancelToken = sync.CancelToken;
const IoOptions = types.IoOptions;
const StreamReadError = types.StreamReadError;
const StreamWriteError = types.StreamWriteError;
const mapReadTerminalError = types.mapReadTerminalError;
const mapWriteTerminalError = types.mapWriteTerminalError;
const EndpointState = endpoint_state.EndpointState;
const ConnectionState = connection_mod.ConnectionState;

/// Cumulative initial-read prefix budget granted once per peer-initiated inbound stream
/// before host classification (RFC-0009 S2.1).
pub const initial_read_prefix_bytes: u16 = 4096;

pub const StreamState = struct {
    refs: std.atomic.Value(u32) = .init(1),
    conn: *ConnectionState,
    ssl: ?*c.SSL,
    stream_id: u64,
    unidirectional: bool,
    can_read: bool,
    can_write: bool,
    service_class: std.atomic.Value(StreamClass) = .init(.interactive),
    /// Remaining cumulative protected initial-read bytes for an unclassified inbound stream.
    /// Initialized to `initial_read_prefix_bytes` on peer-initiated accept, decremented only
    /// by actual read bytes delivered, cleared on explicit `setClass`, and never refreshed.
    initial_read_budget: std.atomic.Value(u16) = .init(0),
    /// Guards at most one active protected initial read per stream at a time.
    initial_read_active: std.atomic.Value(bool) = .init(false),
    write_in_progress: bool = false,
    write_concluded: bool = false,
    write_reset_local: bool = false,
    read_stopped_local: bool = false,
    closed_local: bool = false,
    remote_reset: bool = false,
    remote_fin: bool = false,
    // Only populated while negotiateIce borrows this stream. Engine locked.
    ice_epoch: ?u64 = null,
    tracked_queued_bytes: usize = 0,
    budget_held: bool = true,
    /// Intrusive lock-free Treiber stack link for deferred host-side `drainEvents` close handoff.
    deferred_close_next: ?*StreamState = null,
    deferred_close_queued: std.atomic.Value(bool) = .init(false),
    /// Test-only hook signalled when a synchronous writer parks in `waitWriteCondLocked`.
    test_write_wait_ev: if (@import("builtin").is_test) ?*std.Io.Event else void = if (@import("builtin").is_test) null else {},

    pub fn staleIceLocked(self: *StreamState) bool {
        const epoch = self.ice_epoch orelse return false;
        if (self.conn.ephemeral_route) |r| {
            return epoch != r.ice_epoch;
        }
        const route = self.conn.owner.port().findRouteByPeer(self.conn.peer_id) orelse return true;
        return epoch != route.ice_epoch;
    }

    pub fn retain(self: *StreamState) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    pub fn release(self: *StreamState) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const cs = self.conn;
            const ep = cs.endpoint;
            if (ep.writer_guard.isActive()) {
                std.debug.assert(self.ssl == null);
            }
            ep.unregisterOwnedStream(self);
            ep.allocator().destroy(self);
            cs.release();
        }
    }
};

pub const Stream = struct {
    state: ?*StreamState,

    pub fn id(self: *const Stream) u64 {
        return self.state.?.stream_id;
    }

    pub fn isUnidirectional(self: *const Stream) bool {
        return self.state.?.unidirectional;
    }

    /// Return the local advisory service class for this stream (lock-free, nonblocking).
    pub fn class(self: *const Stream) StreamClass {
        const st = self.state orelse return .interactive;
        return st.service_class.load(.acquire);
    }

    /// Update the local advisory service class for this stream without blocking on any
    /// engine or Reactor lock (useful for classifying accepted inbound streams as
    /// `.control`, `.interactive`, or `.bulk`). Any in-flight write retry keeps its
    /// pinned class until completion; subsequent writes observe the new class.
    pub fn setClass(self: *Stream, new_class: StreamClass) void {
        const st = self.state orelse return;
        st.initial_read_budget.store(0, .release);
        const prev = st.service_class.swap(new_class, .acq_rel);
        if (prev == new_class) return;
        st.conn.owner.notifyClassChanged();
    }

    /// Write at least one byte (unless `data.len == 0`) from caller-owned `data`.
    /// Borrows `data` strictly for the duration of this call (RFC 0004 §3).
    pub fn write(self: *Stream, data: []const u8) StreamWriteError!usize {
        return self.writeWithOptions(data, .{});
    }

    pub fn writeWithOptions(self: *Stream, data: []const u8, opts: IoOptions) StreamWriteError!usize {
        const st = self.state orelse return error.StreamClosed;
        const ep = st.conn.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();
        st.retain();
        defer st.release();

        const deadline_ns: ?i96 = if (opts.timeout_ms) |ms|
            std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;
        return writeWithDeadline(st, data, opts.cancel, deadline_ns, opts.timeout_ms == 0);
    }

    fn writeWithDeadline(
        st: *StreamState,
        data: []const u8,
        cancel: ?*CancelToken,
        deadline_ns: ?i96,
        allow_poll: bool,
    ) StreamWriteError!usize {
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!st.can_write) return error.WrongDirection;

        // Empty-slice writes validate state & cancellation immediately without waiting on
        // an unrelated backpressured writer holding `st.write_in_progress`.
        if (data.len == 0) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;

            const EmptyWriteOp = struct {
                node: cmd.CmdNode,
                ep: *EndpointState,
                cs: *ConnectionState,
                st: *StreamState,
                cancel: ?*CancelToken,
                result: StreamWriteError!usize = 0,
                fn exec(node: *cmd.CmdNode) void {
                    const self: *@This() = @fieldParentPtr("node", node);
                    self.ep.assertReactorWriter();
                    const m = self.cs.owner.mutex();
                    m.lockUncancelable(self.ep.io);
                    defer m.unlock(self.ep.io);
                    if (self.ep.isClosing()) {
                        self.result = error.EndpointClosed;
                        return;
                    }
                    if (self.cancel) |tok| if (tok.isCanceled()) {
                        self.result = error.Canceled;
                        return;
                    };
                    if (self.cs.closed) {
                        self.result = mapWriteTerminalError(self.cs.terminal_err);
                        return;
                    }
                    if (self.st.staleIceLocked()) {
                        self.result = error.Canceled;
                        return;
                    }
                    if (self.st.closed_local) {
                        self.result = error.StreamClosed;
                        return;
                    }
                    if (self.st.write_reset_local) {
                        self.result = error.StreamReset;
                        return;
                    }
                    if (self.st.write_concluded) {
                        self.result = error.StreamClosed;
                        return;
                    }
                    const stream_ssl = self.st.ssl orelse {
                        self.result = error.StreamClosed;
                        return;
                    };
                    if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                        self.result = term_err;
                        return;
                    }
                    self.result = 0;
                }
            };
            var op = EmptyWriteOp{
                .node = .{ .exec = EmptyWriteOp.exec },
                .ep = ep,
                .cs = cs,
                .st = st,
                .cancel = cancel,
            };
            if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;
            return op.result;
        }

        // Serialize concurrent writes on the same stream so OpenSSL SSL_write_ex
        // retries and stream queue reservations never race on one stream SSL object.
        const m = cs.owner.mutex();
        {
            m.lockUncancelable(ep.io);
            defer m.unlock(ep.io);
            while (st.write_in_progress) {
                if (ep.isClosing()) return error.EndpointClosed;
                if (cancel) |tok| if (tok.isCanceled()) return error.Canceled;
                ep.io.checkCancel() catch return error.Canceled;
                if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
                if (st.staleIceLocked()) return error.Canceled;
                if (st.closed_local) return error.StreamClosed;
                if (st.write_reset_local) return error.StreamReset;
                if (st.write_concluded) return error.StreamClosed;
                if (@import("builtin").is_test) if (st.test_write_wait_ev) |ev| ev.set(ep.io);
                try waitWriteCondLocked(ep, cs, m, deadline_ns, cancel);
            }
            st.write_in_progress = true;
        }
        defer {
            m.lockUncancelable(ep.io);
            st.write_in_progress = false;
            cs.owner.bumpIoProgressLocked();
            cs.owner.cond().broadcast(ep.io);
            m.unlock(ep.io);
        }

        const WriteOutcome = union(enum) {
            written: usize,
            want_io: u64,
            err: StreamWriteError,
        };
        const WriteAttemptOp = struct {
            node: cmd.CmdNode,
            ep: *EndpointState,
            cs: *ConnectionState,
            st: *StreamState,
            data: []const u8,
            cancel: ?*CancelToken,
            retry_len: ?usize,
            pinned_class: ?StreamClass,
            outcome: WriteOutcome = .{ .err = error.EndpointClosed },

            fn exec(node: *cmd.CmdNode) void {
                const self: *@This() = @fieldParentPtr("node", node);
                self.ep.assertReactorWriter();
                const mu = self.cs.owner.mutex();
                mu.lockUncancelable(self.ep.io);
                defer mu.unlock(self.ep.io);

                if (self.ep.isClosing()) {
                    self.outcome = .{ .err = error.EndpointClosed };
                    return;
                }
                if (self.cancel) |tok| if (tok.isCanceled()) {
                    self.outcome = .{ .err = error.Canceled };
                    return;
                };
                if (self.cs.closed) {
                    self.outcome = .{ .err = mapWriteTerminalError(self.cs.terminal_err) };
                    return;
                }
                if (self.st.staleIceLocked()) {
                    self.outcome = .{ .err = error.Canceled };
                    return;
                }
                if (self.st.closed_local) {
                    self.outcome = .{ .err = error.StreamClosed };
                    return;
                }
                if (self.st.write_reset_local) {
                    self.outcome = .{ .err = error.StreamReset };
                    return;
                }
                if (self.st.write_concluded) {
                    self.outcome = .{ .err = error.StreamClosed };
                    return;
                }

                const stream_ssl = self.st.ssl orelse {
                    self.outcome = .{ .err = error.StreamClosed };
                    return;
                };
                self.cs.syncStreamWriteUsageLocked(self.st);

                if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                    self.outcome = .{ .err = term_err };
                    return;
                }

                // Compute available queue budget under per-stream limit and class-partitioned endpoint ceiling.
                // Once an attempt is submitted to OpenSSL, keep its class pinned until this call completes.
                const write_class = effectiveWriteClass(self.st.service_class.load(.acquire), self.pinned_class);
                const avail_cap = @min(self.data.len, self.ep.tracker.availableQueueBytesForClass(self.st.tracked_queued_bytes, write_class));
                const chunk_cap = writeChunkSize(avail_cap, self.retry_len);

                if (chunk_cap > 0 and self.ep.tracker.tryReserveQueueBytesForClass(&self.st.tracked_queued_bytes, chunk_cap, write_class)) {
                    if (self.pinned_class == null) self.pinned_class = write_class;
                    var written: usize = 0;
                    const rc = c.SSL_write_ex(stream_ssl, self.data.ptr, chunk_cap, &written);
                    const err_code = if (rc == 1) c.SSL_ERROR_NONE else c.SSL_get_error(stream_ssl, rc);
                    if (written < chunk_cap) {
                        self.ep.tracker.releaseQueueBytes(&self.st.tracked_queued_bytes, chunk_cap - written);
                    }
                    if (rc == 1 and written > 0) {
                        _ = c.SSL_handle_events(self.cs.ssl.?);
                        self.cs.syncStreamWriteUsageLocked(self.st);
                        _ = self.cs.owner.flushOutgoingLocked(self.ep.io);
                        self.cs.owner.bumpIoProgressLocked();
                        self.cs.owner.cond().broadcast(self.ep.io);
                        self.outcome = .{ .written = written };
                        return;
                    }
                    if (err_code != c.SSL_ERROR_WANT_WRITE and err_code != c.SSL_ERROR_WANT_READ) {
                        openssl.drainOpenSslErrors();
                        _ = c.SSL_handle_events(self.cs.ssl.?);
                        self.cs.syncStreamWriteUsageLocked(self.st);
                        _ = self.cs.owner.flushOutgoingLocked(self.ep.io);
                        if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                            self.outcome = .{ .err = term_err };
                            return;
                        }
                        if (err_code == c.SSL_ERROR_ZERO_RETURN) {
                            self.outcome = .{ .err = error.StreamClosed };
                            return;
                        }
                        self.outcome = .{ .err = error.ConnectionLost };
                        return;
                    }
                    self.retry_len = chunk_cap;
                    _ = c.SSL_handle_events(self.cs.ssl.?);
                    self.cs.syncStreamWriteUsageLocked(self.st);
                    _ = self.cs.owner.flushOutgoingLocked(self.ep.io);
                }

                self.outcome = .{ .want_io = self.cs.owner.ioProgressSeqLocked() };
            }
        };

        // A zero timeout allows one immediate attempt across the entire call.
        var poll_once = allow_poll;
        var retry_len: ?usize = null;
        var pinned_class: ?StreamClass = null;

        while (true) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (!poll_once) {
                if (deadline_ns) |dl| {
                    if (std.Io.Clock.awake.now(ep.io).nanoseconds >= dl) return error.DeadlineExceeded;
                }
            }
            poll_once = false;

            var op = WriteAttemptOp{
                .node = .{ .exec = WriteAttemptOp.exec },
                .ep = ep,
                .cs = cs,
                .st = st,
                .data = data,
                .cancel = cancel,
                .retry_len = retry_len,
                .pinned_class = pinned_class,
            };
            if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;
            retry_len = op.retry_len;
            pinned_class = op.pinned_class;

            switch (op.outcome) {
                .written => |n| return n,
                .err => |e| return e,
                .want_io => |before_seq| {
                    m.lockUncancelable(ep.io);
                    defer m.unlock(ep.io);
                    if (ep.isClosing()) return error.EndpointClosed;
                    if (cancel) |tok| if (tok.isCanceled()) return error.Canceled;
                    ep.io.checkCancel() catch return error.Canceled;
                    if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
                    if (st.staleIceLocked()) return error.Canceled;
                    if (st.closed_local) return error.StreamClosed;
                    if (st.write_reset_local) return error.StreamReset;
                    if (st.write_concluded) return error.StreamClosed;
                    if (cs.owner.ioProgressSeqLocked() != before_seq) continue;
                    // Backpressure: wait for ACKs/flow-control credit, cancellation, or deadline.
                    if (@import("builtin").is_test) if (st.test_write_wait_ev) |ev| ev.set(ep.io);
                    try waitWriteCondLocked(ep, cs, m, deadline_ns, cancel);
                },
            }
        }
    }

    pub fn writeAll(self: *Stream, data: []const u8) StreamWriteError!void {
        return self.writeAllWithOptions(data, .{});
    }

    /// Write all bytes in `data` within a single total deadline (`opts.timeout_ms`, if set).
    ///
    /// Partial progress & no-replay contract:
    /// - When returning an error (such as `DeadlineExceeded`, `Canceled`, `StreamReset`,
    ///   `StreamClosed`, or `ConnectionLost`), a non-empty prefix of `data` may already
    ///   have been accepted into the QUIC stream.
    /// - The SDK never recalls committed bytes and never replays data automatically.
    /// - Callers that require exact committed-byte accounting on timeout or cancellation
    ///   should loop over `writeWithOptions`, which commits either `n > 0` or `0` bytes.
    pub fn writeAllWithOptions(self: *Stream, data: []const u8, opts: IoOptions) StreamWriteError!void {
        const st = self.state orelse return error.StreamClosed;
        const ep = st.conn.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();
        st.retain();
        defer st.release();

        const deadline_ns: ?i96 = if (opts.timeout_ms) |ms|
            std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;
        if (data.len == 0) {
            _ = try writeWithDeadline(st, data, opts.cancel, deadline_ns, true);
            return;
        }
        var offset: usize = 0;
        while (offset < data.len) {
            const n = try writeWithDeadline(st, data[offset..], opts.cancel, deadline_ns, offset == 0 and opts.timeout_ms == 0);
            if (n == 0) return error.ConnectionLost;
            offset += n;
        }
    }

    /// Read directly into caller-provided `buf` (ADR 0001).
    /// Returns `0` on clean peer FIN; returns `error.StreamReset` on abnormal peer reset.
    pub fn read(self: *Stream, buf: []u8) StreamReadError!usize {
        return self.readWithOptions(buf, .{});
    }

    pub fn readWithOptions(self: *Stream, buf: []u8, opts: IoOptions) StreamReadError!usize {
        const st = self.state orelse return error.StreamClosed;
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        if (!st.can_read) return error.WrongDirection;

        // Keep StreamState alive until after return even if another task closes the handle.
        st.retain();
        defer st.release();

        const deadline_ns: ?i96 = if (opts.timeout_ms) |ms|
            std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;

        const ReadOutcome = union(enum) {
            done: usize,
            want_io: u64,
            err: StreamReadError,
        };
        const ReadAttemptOp = struct {
            node: cmd.CmdNode,
            ep: *EndpointState,
            cs: *ConnectionState,
            st: *StreamState,
            buf: []u8,
            cancel: ?*CancelToken,
            outcome: ReadOutcome = .{ .err = error.EndpointClosed },

            fn exec(node: *cmd.CmdNode) void {
                const self_op: *@This() = @fieldParentPtr("node", node);
                self_op.ep.assertReactorWriter();
                const mu = self_op.cs.owner.mutex();
                mu.lockUncancelable(self_op.ep.io);
                defer mu.unlock(self_op.ep.io);

                if (self_op.ep.isClosing()) {
                    self_op.outcome = .{ .err = error.EndpointClosed };
                    return;
                }
                if (self_op.cancel) |tok| if (tok.isCanceled()) {
                    self_op.outcome = .{ .err = error.Canceled };
                    return;
                };
                if (self_op.cs.closed) {
                    self_op.outcome = .{ .err = mapReadTerminalError(self_op.cs.terminal_err) };
                    return;
                }
                if (self_op.st.staleIceLocked()) {
                    self_op.outcome = .{ .err = error.Canceled };
                    return;
                }
                if (self_op.st.closed_local or self_op.st.read_stopped_local) {
                    self_op.outcome = .{ .err = error.StreamClosed };
                    return;
                }
                if (self_op.st.remote_reset) {
                    self_op.outcome = .{ .err = error.StreamReset };
                    return;
                }
                if (self_op.st.remote_fin) {
                    self_op.outcome = .{ .done = 0 };
                    return;
                }

                const stream_ssl = self_op.st.ssl orelse {
                    self_op.outcome = .{ .err = error.StreamClosed };
                    return;
                };
                if (self_op.buf.len == 0) {
                    const rstate_empty = c.SSL_get_stream_read_state(stream_ssl);
                    if (rstate_empty == c.SSL_STREAM_STATE_RESET_REMOTE) {
                        self_op.st.remote_reset = true;
                        self_op.outcome = .{ .err = error.StreamReset };
                        return;
                    }
                    if (rstate_empty == c.SSL_STREAM_STATE_CONN_CLOSED) {
                        self_op.outcome = .{ .err = error.ConnectionLost };
                        return;
                    }
                    self_op.outcome = .{ .done = 0 };
                    return;
                }
                var read_bytes: usize = 0;
                const rc = c.SSL_read_ex(stream_ssl, self_op.buf.ptr, self_op.buf.len, &read_bytes);
                if (rc == 1 and read_bytes > 0) {
                    // Reading advances QUIC flow-control window: flush MAX_STREAM_DATA immediately.
                    _ = c.SSL_handle_events(self_op.cs.ssl.?);
                    self_op.cs.syncStreamWriteUsageLocked(self_op.st);
                    _ = self_op.cs.owner.flushOutgoingLocked(self_op.ep.io);
                    self_op.outcome = .{ .done = read_bytes };
                    return;
                }

                const rstate = c.SSL_get_stream_read_state(stream_ssl);
                if (rstate == c.SSL_STREAM_STATE_FINISHED) {
                    self_op.st.remote_fin = true;
                    self_op.outcome = .{ .done = 0 };
                    return;
                }
                if (rstate == c.SSL_STREAM_STATE_RESET_REMOTE) {
                    self_op.st.remote_reset = true;
                    self_op.outcome = .{ .err = error.StreamReset };
                    return;
                }
                if (rstate == c.SSL_STREAM_STATE_CONN_CLOSED) {
                    self_op.outcome = .{ .err = error.ConnectionLost };
                    return;
                }

                const err_code = c.SSL_get_error(stream_ssl, rc);
                if (err_code == c.SSL_ERROR_ZERO_RETURN) {
                    self_op.st.remote_fin = true;
                    self_op.outcome = .{ .done = 0 };
                    return;
                }
                if (err_code != c.SSL_ERROR_WANT_READ and err_code != c.SSL_ERROR_WANT_WRITE) {
                    openssl.drainOpenSslErrors();
                    if (c.SSL_get_stream_read_state(stream_ssl) == c.SSL_STREAM_STATE_RESET_REMOTE) {
                        self_op.st.remote_reset = true;
                        self_op.outcome = .{ .err = error.StreamReset };
                        return;
                    }
                    self_op.outcome = .{ .err = error.ConnectionLost };
                    return;
                }

                self_op.outcome = .{ .want_io = self_op.cs.owner.ioProgressSeqLocked() };
            }
        };

        const m = cs.owner.mutex();
        while (true) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (opts.cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;

            var op = ReadAttemptOp{
                .node = .{ .exec = ReadAttemptOp.exec },
                .ep = ep,
                .cs = cs,
                .st = st,
                .buf = buf,
                .cancel = opts.cancel,
            };
            if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;

            switch (op.outcome) {
                .done => |n| return n,
                .err => |e| return e,
                .want_io => |before_seq| {
                    if (deadline_ns) |dl| {
                        const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
                        if (now >= dl) return error.DeadlineExceeded;
                    }
                    m.lockUncancelable(ep.io);
                    defer m.unlock(ep.io);
                    if (ep.isClosing()) return error.EndpointClosed;
                    if (opts.cancel) |tok| if (tok.isCanceled()) return error.Canceled;
                    ep.io.checkCancel() catch return error.Canceled;
                    if (cs.closed) return mapReadTerminalError(cs.terminal_err);
                    if (st.staleIceLocked()) return error.Canceled;
                    if (st.closed_local or st.read_stopped_local) return error.StreamClosed;
                    if (st.remote_reset) return error.StreamReset;
                    if (st.remote_fin) return 0;
                    if (cs.owner.ioProgressSeqLocked() != before_seq) continue;
                    _ = try cs.owner.cond().waitCancelable(ep.io, m, deadline_ns, opts.cancel, null, cs.owner.wakeSignal(), &ep.sync_wait_timeouts);
                },
            }
        }
    }

    /// Half-close the write direction cleanly by sending QUIC FIN while preserving
    /// the read direction on bidirectional streams. Idempotent after a prior `finishWrite`;
    /// returns `error.StreamReset` if the write direction was already reset locally.
    pub fn finishWrite(self: *Stream) StreamWriteError!void {
        const st = self.state orelse return error.StreamClosed;
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        if (!st.can_write) return error.WrongDirection;

        st.retain();
        defer st.release();

        const FinishOp = struct {
            node: cmd.CmdNode,
            ep: *EndpointState,
            cs: *ConnectionState,
            st: *StreamState,
            result: StreamWriteError!void = {},
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.ep.assertReactorWriter();
                const m = op.cs.owner.mutex();
                m.lockUncancelable(op.ep.io);
                defer m.unlock(op.ep.io);

                if (op.ep.isClosing()) {
                    op.result = error.EndpointClosed;
                    return;
                }
                if (op.cs.closed) {
                    op.result = mapWriteTerminalError(op.cs.terminal_err);
                    return;
                }
                if (op.st.closed_local) {
                    op.result = error.StreamClosed;
                    return;
                }
                if (op.st.write_reset_local) {
                    op.result = error.StreamReset;
                    return;
                }
                if (op.st.write_concluded) {
                    op.result = {};
                    return;
                }
                const stream_ssl = op.st.ssl orelse {
                    op.result = error.StreamClosed;
                    return;
                };

                if (c.SSL_stream_conclude(stream_ssl, 0) != 1) {
                    openssl.drainOpenSslErrors();
                    if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                        op.result = term_err;
                        return;
                    }
                    op.result = error.ConnectionLost;
                    return;
                }
                op.st.write_concluded = true;
                releaseSslIfReadStoppedAndWriteDoneLocked(op.ep, op.st);
                if (op.cs.ssl) |conn_ssl| {
                    _ = c.SSL_handle_events(conn_ssl);
                    _ = op.cs.owner.flushOutgoingLocked(op.ep.io);
                }
                op.cs.owner.bumpIoProgressLocked();
                op.cs.owner.cond().broadcast(op.ep.io);
                op.result = {};
            }
        };
        var op = FinishOp{
            .node = .{ .exec = FinishOp.exec },
            .ep = ep,
            .cs = cs,
            .st = st,
        };
        if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;
        return op.result;
    }

    /// Abnormally reset the write direction of this stream with a QUIC `RESET_STREAM`
    /// frame (`app_error_code` clamped to `[0, 2^62 - 1]`), releasing locally tracked
    /// write queue bytes while preserving the read direction on bidirectional streams.
    /// Idempotent after a prior `resetWrite`; returns `error.StreamClosed` if `finishWrite`
    /// already concluded the write direction cleanly.
    pub fn resetWrite(self: *Stream, app_error_code: u64) StreamWriteError!void {
        const st = self.state orelse return error.StreamClosed;
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        if (!st.can_write) return error.WrongDirection;

        st.retain();
        defer st.release();

        const ResetOp = struct {
            node: cmd.CmdNode,
            ep: *EndpointState,
            cs: *ConnectionState,
            st: *StreamState,
            app_error_code: u64,
            result: StreamWriteError!void = {},
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.ep.assertReactorWriter();
                const m = op.cs.owner.mutex();
                m.lockUncancelable(op.ep.io);
                defer m.unlock(op.ep.io);

                if (op.ep.isClosing()) {
                    op.result = error.EndpointClosed;
                    return;
                }
                if (op.cs.closed) {
                    op.result = mapWriteTerminalError(op.cs.terminal_err);
                    return;
                }
                if (op.st.closed_local) {
                    op.result = error.StreamClosed;
                    return;
                }
                if (op.st.write_reset_local) {
                    op.result = {};
                    return;
                }
                if (op.st.write_concluded) {
                    op.result = error.StreamClosed;
                    return;
                }
                const stream_ssl = op.st.ssl orelse {
                    op.result = error.StreamClosed;
                    return;
                };

                if (op.st.tracked_queued_bytes > 0) {
                    op.ep.tracker.releaseQueueBytes(&op.st.tracked_queued_bytes, op.st.tracked_queued_bytes);
                }
                const rargs = c.SSL_STREAM_RESET_ARGS{
                    .quic_error_code = @min(op.app_error_code, max_quic_app_error_code),
                };
                if (c.SSL_stream_reset(stream_ssl, &rargs, @sizeOf(c.SSL_STREAM_RESET_ARGS)) != 1) {
                    openssl.drainOpenSslErrors();
                    const ws = c.SSL_get_stream_write_state(stream_ssl);
                    if (ws == c.SSL_STREAM_STATE_RESET_LOCAL or ws == c.SSL_STREAM_STATE_RESET_REMOTE) {
                        op.st.write_reset_local = true;
                        releaseSslIfReadStoppedAndWriteDoneLocked(op.ep, op.st);
                        if (op.cs.ssl) |conn_ssl| {
                            _ = c.SSL_handle_events(conn_ssl);
                            _ = op.cs.owner.flushOutgoingLocked(op.ep.io);
                        }
                        op.cs.owner.bumpIoProgressLocked();
                        op.cs.owner.cond().broadcast(op.ep.io);
                        op.result = {};
                        return;
                    }
                    if (classifyStreamWriteState(ws)) |term_err| {
                        op.result = term_err;
                        return;
                    }
                    op.result = error.ConnectionLost;
                    return;
                }
                op.st.write_reset_local = true;
                releaseSslIfReadStoppedAndWriteDoneLocked(op.ep, op.st);
                if (op.cs.ssl) |conn_ssl| {
                    _ = c.SSL_handle_events(conn_ssl);
                    _ = op.cs.owner.flushOutgoingLocked(op.ep.io);
                }
                op.cs.owner.bumpIoProgressLocked();
                op.cs.owner.cond().broadcast(op.ep.io);
                op.result = {};
            }
        };
        var op = ResetOp{
            .node = .{ .exec = ResetOp.exec },
            .ep = ep,
            .cs = cs,
            .st = st,
            .app_error_code = app_error_code,
        };
        if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;
        return op.result;
    }

    /// Stop reading on this stream, waking any blocked `readWithOptions` callers
    /// immediately with `error.StreamClosed` while preserving the write direction on
    /// bidirectional streams. Idempotent after a prior `stopRead`.
    ///
    /// OpenSSL 3.6.3 wire limitation:
    /// - OpenSSL 3.6.3 provides no standalone `SSL_stream_stop_sending` API with a
    ///   custom error code; QUIC `STOP_SENDING(0)` is emitted via `SSL_free`.
    /// - Therefore, `STOP_SENDING(0)` is sent immediately on peer-initiated
    ///   unidirectional streams and on bidirectional streams whose write direction is
    ///   already concluded/reset; if a bidirectional stream's write direction is still
    ///   open, reads fail locally immediately and `STOP_SENDING(0)` is emitted once
    ///   `finishWrite`, `resetWrite`, or `close` ends the write side.
    pub fn stopRead(self: *Stream, app_error_code: u64) StreamReadError!void {
        _ = app_error_code;
        const st = self.state orelse return error.StreamClosed;
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return error.EndpointClosed;
        defer ep.endOp();

        if (!st.can_read) return error.WrongDirection;

        st.retain();
        defer st.release();

        const StopReadOp = struct {
            node: cmd.CmdNode,
            ep: *EndpointState,
            cs: *ConnectionState,
            st: *StreamState,
            result: StreamReadError!void = {},
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.ep.assertReactorWriter();
                const m = op.cs.owner.mutex();
                m.lockUncancelable(op.ep.io);
                defer m.unlock(op.ep.io);

                if (op.ep.isClosing()) {
                    op.result = error.EndpointClosed;
                    return;
                }
                if (op.cs.closed) {
                    op.result = mapReadTerminalError(op.cs.terminal_err);
                    return;
                }
                if (op.st.closed_local) {
                    op.result = error.StreamClosed;
                    return;
                }
                if (op.st.read_stopped_local) {
                    op.result = {};
                    return;
                }

                op.st.read_stopped_local = true;
                releaseSslIfReadStoppedAndWriteDoneLocked(op.ep, op.st);
                if (op.cs.ssl) |conn_ssl| {
                    _ = c.SSL_handle_events(conn_ssl);
                    _ = op.cs.owner.flushOutgoingLocked(op.ep.io);
                }
                op.cs.owner.bumpIoProgressLocked();
                op.cs.owner.cond().broadcast(op.ep.io);
                op.result = {};
            }
        };
        var op = StopReadOp{
            .node = .{ .exec = StopReadOp.exec },
            .ep = ep,
            .cs = cs,
            .st = st,
        };
        if (!ep.submitReactorCmd(&op.node)) return error.EndpointClosed;
        return op.result;
    }

    /// Backward-compatible wrapper around `resetWrite(app_error_code)` that ignores
    /// errors. Prefer `resetWrite` for explicit direction and error reporting.
    pub fn reset(self: *Stream, app_error_code: u64) void {
        self.resetWrite(app_error_code) catch {};
    }

    fn closeStreamOnWriter(ep: *EndpointState, cs: *ConnectionState, st: *StreamState) bool {
        ep.assertReactorWriter();
        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        if (st.tracked_queued_bytes > 0) {
            ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
        }
        if (st.ssl) |stream_ssl| {
            if (!cs.closed and st.can_write and !st.write_concluded and !st.write_reset_local) {
                _ = c.SSL_stream_conclude(stream_ssl, 0);
            }
            c.SSL_free(stream_ssl);
            st.ssl = null;
            if (!cs.closed) {
                if (cs.ssl) |conn_ssl| {
                    _ = c.SSL_handle_events(conn_ssl);
                    _ = cs.owner.flushOutgoingLocked(ep.io);
                }
            }
        }
        if (st.budget_held) {
            ep.tracker.releaseStream(&cs.active_streams);
            st.budget_held = false;
        }
        st.closed_local = true;

        var removed_from_conn = false;
        for (cs.streams.items, 0..) |item, idx| {
            if (item == st) {
                _ = cs.streams.swapRemove(idx);
                removed_from_conn = true;
                break;
            }
        }
        cs.owner.bumpIoProgressLocked();
        cs.owner.cond().broadcast(ep.io);
        return removed_from_conn;
    }

    pub fn close(self: *Stream) void {
        const st = self.state orelse return;
        self.state = null;
        const cs = st.conn;
        const ep = cs.endpoint;

        const CloseOp = struct {
            node: cmd.CmdNode,
            ep: *EndpointState,
            cs: *ConnectionState,
            st: *StreamState,
            removed_from_conn: bool = false,
            fn exec(node: *cmd.CmdNode) void {
                const op: *@This() = @fieldParentPtr("node", node);
                op.removed_from_conn = closeStreamOnWriter(op.ep, op.cs, op.st);
            }
        };
        var op = CloseOp{
            .node = .{ .exec = CloseOp.exec },
            .ep = ep,
            .cs = cs,
            .st = st,
        };
        const removed_from_conn = if (ep.submitReactorCmd(&op.node))
            op.removed_from_conn
        else blk: {
            // Reactor is stopped (closing/shutdown); safely detach locally once Reactor has joined.
            // If shutdown is still draining `group.cancel` on another thread, do NOT touch `st.ssl`
            // here — `shutdownAll` / `destroy` owns final SSL teardown after `group.cancel`.
            const m = cs.owner.mutex();
            m.lockUncancelable(ep.io);
            defer m.unlock(ep.io);
            st.closed_local = true;
            if (!ep.writer_guard.isActive()) {
                if (st.tracked_queued_bytes > 0) {
                    ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
                }
                if (st.ssl) |stream_ssl| {
                    c.SSL_free(stream_ssl);
                    st.ssl = null;
                }
                if (st.budget_held) {
                    ep.tracker.releaseStream(&cs.active_streams);
                    st.budget_held = false;
                }
            }
            var removed = false;
            for (cs.streams.items, 0..) |item, idx| {
                if (item == st) {
                    _ = cs.streams.swapRemove(idx);
                    removed = true;
                    break;
                }
            }
            cs.owner.bumpIoProgressLocked();
            cs.owner.cond().broadcast(ep.io);
            break :blk removed;
        };

        if (removed_from_conn) {
            st.release();
        }
        // Release caller handle's ref (may destroy `st` and release its ref on `cs`).
        st.release();
    }
};

const max_quic_app_error_code: u64 = (@as(u64, 1) << 62) - 1;

// After WANT, wait for room for the entire original attempt.
pub fn writeChunkSize(available: usize, retry_len: ?usize) usize {
    const len = retry_len orelse return available;
    return if (available >= len) len else 0;
}

// Once a write attempt has been submitted to OpenSSL (`pinned_class != null`),
// keep its admission class fixed until that write call finishes so a concurrent
// `setClass` downgrade cannot shrink the ceiling below `retry_len` and strand
// the retry forever. Subsequent write calls use the updated `current_class`.
pub fn effectiveWriteClass(current_class: StreamClass, pinned_class: ?StreamClass) StreamClass {
    return pinned_class orelse current_class;
}

pub fn classifyStreamWriteState(ws: c_int) ?StreamWriteError {
    return switch (ws) {
        c.SSL_STREAM_STATE_RESET_REMOTE, c.SSL_STREAM_STATE_RESET_LOCAL => error.StreamReset,
        c.SSL_STREAM_STATE_FINISHED => error.StreamClosed,
        c.SSL_STREAM_STATE_WRONG_DIR => error.WrongDirection,
        c.SSL_STREAM_STATE_CONN_CLOSED => error.ConnectionLost,
        else => null,
    };
}

fn waitWriteCondLocked(
    ep: *EndpointState,
    cs: *ConnectionState,
    m: *std.Io.Mutex,
    deadline_ns: ?i96,
    cancel: ?*CancelToken,
) StreamWriteError!void {
    if (deadline_ns) |dl| {
        const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
        if (now >= dl) return error.DeadlineExceeded;
    }
    _ = try cs.owner.cond().waitCancelable(ep.io, m, deadline_ns, cancel, null, cs.owner.wakeSignal(), &ep.sync_wait_timeouts);
}

/// Release `st.ssl` once both local directions are inactive so OpenSSL 3.6.3
/// emits QUIC STOP_SENDING(0) for an unfinished receive side while preserving
/// any already-concluded write buffer + FIN. Caller holds `cs.owner.mutex()`.
pub fn releaseSslIfReadStoppedAndWriteDoneLocked(ep: *EndpointState, st: *StreamState) void {
    ep.assertReactorWriter();
    if (!st.read_stopped_local) return;
    const write_done = !st.can_write or st.write_concluded or st.write_reset_local;
    if (!write_done) return;
    if (st.tracked_queued_bytes > 0) {
        ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
    }
    if (st.ssl) |stream_ssl| {
        c.SSL_free(stream_ssl);
        st.ssl = null;
    }
}

/// Close and release a caller-owned `StreamState` directly on the single-writer
/// Reactor thread (used by non-blocking deferred/async close paths so the host
/// thread never blocks waiting on `submitReactorCmd`).
pub fn closeStateOnWriter(ep: *EndpointState, st: *StreamState) void {
    ep.assertReactorWriter();
    const removed_from_conn = Stream.closeStreamOnWriter(ep, st.conn, st);
    if (removed_from_conn) {
        st.release();
    }
    st.release();
}

test "write retry waits for the original length across budget changes" {
    const initial = writeChunkSize(11630, null);
    try std.testing.expectEqual(@as(usize, 11630), initial);
    try std.testing.expectEqual(@as(usize, 0), writeChunkSize(8192, initial));
    try std.testing.expectEqual(initial, writeChunkSize(11630, initial));
    try std.testing.expectEqual(initial, writeChunkSize(16384, initial));
}

test "in-flight write pins its admission class across setClass downgrade without altering retry_len" {
    const limits = Limits{
        .max_queued_bytes = 24 * 1024,
        .max_queued_bytes_per_stream = 20 * 1024,
        .reserved_control_bytes = 6 * 1024,
    };
    try limits.validate();
    // bulk ceiling = 18 KiB < 20 KiB retry_len, control ceiling = 24 KiB >= 20 KiB.
    try std.testing.expectEqual(@as(usize, 18 * 1024), limits.queueCeilingForClass(.bulk));
    try std.testing.expectEqual(@as(usize, 24 * 1024), limits.queueCeilingForClass(.control));

    var tracker = budget.BudgetTracker.init(limits, std.testing.io);
    defer tracker.deinit(std.testing.allocator);

    // Before OpenSSL submission (pinned == null), upgrading bulk -> control takes effect immediately.
    var current: StreamClass = .bulk;
    var pinned: ?StreamClass = null;
    try std.testing.expectEqual(StreamClass.bulk, effectiveWriteClass(current, pinned));
    current = .control;
    try std.testing.expectEqual(StreamClass.control, effectiveWriteClass(current, pinned));

    // First OpenSSL attempt submits 20 KiB under `.control` and hits WANT_WRITE.
    const first_class = effectiveWriteClass(current, pinned);
    const first_avail = tracker.availableQueueBytesForClass(0, first_class);
    const retry_len = writeChunkSize(first_avail, null);
    try std.testing.expectEqual(@as(usize, 20 * 1024), retry_len);
    pinned = first_class;

    // Concurrent `setClass(.bulk)` downgrades the stream while WANT_WRITE retry is pending.
    current = .bulk;
    // Without pinning, bulk ceiling (18 KiB) < retry_len (20 KiB) would return 0 forever:
    try std.testing.expectEqual(@as(usize, 0), writeChunkSize(tracker.availableQueueBytesForClass(0, .bulk), retry_len));
    // With pinning, the in-flight retry keeps `.control` and retries the exact same 20 KiB length:
    const retry_class = effectiveWriteClass(current, pinned);
    try std.testing.expectEqual(StreamClass.control, retry_class);
    try std.testing.expectEqual(retry_len, writeChunkSize(tracker.availableQueueBytesForClass(0, retry_class), retry_len));

    // Subsequent write call starts unpinned and observes the new `.bulk` class (18 KiB ceiling).
    pinned = null;
    const next_class = effectiveWriteClass(current, pinned);
    try std.testing.expectEqual(StreamClass.bulk, next_class);
    try std.testing.expectEqual(@as(usize, 18 * 1024), tracker.availableQueueBytesForClass(0, next_class));
}
