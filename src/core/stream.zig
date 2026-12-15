// QUIC stream state and public `Stream` handle: read/write, directional half-close/reset, and StreamClass.
const std = @import("std");
const budget = @import("../runtime/budget.zig");
const sync = @import("../runtime/sync.zig");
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

pub const StreamState = struct {
    refs: std.atomic.Value(u32) = .init(1),
    conn: *ConnectionState,
    ssl: ?*c.SSL,
    stream_id: u64,
    unidirectional: bool,
    can_read: bool,
    can_write: bool,
    service_class: StreamClass = .interactive,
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

    /// Return the local advisory service class for this stream.
    pub fn class(self: *const Stream) StreamClass {
        const st = self.state orelse return .interactive;
        const cs = st.conn;
        const m = cs.owner.mutex();
        m.lockUncancelable(cs.endpoint.io);
        defer m.unlock(cs.endpoint.io);
        return st.service_class;
    }

    /// Update the local advisory service class for this stream (useful for tagging
    /// accepted inbound streams as `.control`, `.interactive`, or `.bulk`).
    pub fn setClass(self: *Stream, new_class: StreamClass) void {
        const st = self.state orelse return;
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!ep.beginOp()) return;
        defer ep.endOp();

        st.retain();
        defer st.release();

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        st.service_class = new_class;
        cs.owner.cond().broadcast(ep.io);
        m.unlock(ep.io);
    }

    /// Write at least one byte (unless `data.len == 0`) from caller-owned `data`.
    /// Borrows `data` strictly for the duration of this call (RFC 0004 §3).
    pub fn write(self: *Stream, data: []const u8) StreamWriteError!usize {
        return self.writeWithOptions(data, .{});
    }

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

    pub fn classifyStreamWriteState(ws: c_int) ?StreamWriteError {
        return switch (ws) {
            c.SSL_STREAM_STATE_RESET_REMOTE, c.SSL_STREAM_STATE_RESET_LOCAL => error.StreamReset,
            c.SSL_STREAM_STATE_FINISHED => error.StreamClosed,
            c.SSL_STREAM_STATE_WRONG_DIR => error.WrongDirection,
            c.SSL_STREAM_STATE_CONN_CLOSED => error.ConnectionLost,
            else => null,
        };
    }

    pub fn waitWriteCondLocked(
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

    const max_quic_app_error_code: u64 = (@as(u64, 1) << 62) - 1;

    /// Release `st.ssl` once both local directions are inactive so OpenSSL 3.6.3
    /// emits QUIC STOP_SENDING(0) for an unfinished receive side while preserving
    /// any already-concluded write buffer + FIN. Caller holds `cs.owner.mutex()`.
    pub fn releaseSslIfReadStoppedAndWriteDoneLocked(ep: *EndpointState, st: *StreamState) void {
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

    pub fn writeWithDeadline(
        st: *StreamState,
        data: []const u8,
        cancel: ?*CancelToken,
        deadline_ns: ?i96,
        allow_poll: bool,
    ) StreamWriteError!usize {
        const cs = st.conn;
        const ep = cs.endpoint;
        if (!st.can_write) return error.WrongDirection;

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        // Empty-slice writes validate state & cancellation immediately without waiting on
        // an unrelated backpressured writer holding `st.write_in_progress`.
        if (data.len == 0) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
            if (st.staleIceLocked()) return error.Canceled;
            if (st.closed_local) return error.StreamClosed;
            if (st.write_reset_local) return error.StreamReset;
            if (st.write_concluded) return error.StreamClosed;
            const stream_ssl = st.ssl orelse return error.StreamClosed;
            if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                return term_err;
            }
            return 0;
        }

        // Serialize concurrent writes on the same stream so OpenSSL SSL_write_ex
        // retries and stream queue reservations never race on one stream SSL object.
        while (st.write_in_progress) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
            if (st.staleIceLocked()) return error.Canceled;
            if (st.closed_local) return error.StreamClosed;
            if (st.write_reset_local) return error.StreamReset;
            if (st.write_concluded) return error.StreamClosed;
            try waitWriteCondLocked(ep, cs, m, deadline_ns, cancel);
        }
        st.write_in_progress = true;
        defer {
            st.write_in_progress = false;
            cs.owner.cond().broadcast(ep.io);
        }

        // A zero timeout allows one immediate attempt across the entire call.
        var poll_once = allow_poll;
        var retry_len: ?usize = null;
        var pinned_class: ?StreamClass = null;

        while (true) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
            if (st.staleIceLocked()) return error.Canceled;
            if (st.closed_local) return error.StreamClosed;
            if (st.write_reset_local) return error.StreamReset;
            if (st.write_concluded) return error.StreamClosed;

            if (!poll_once) {
                if (deadline_ns) |dl| {
                    if (std.Io.Clock.awake.now(ep.io).nanoseconds >= dl) return error.DeadlineExceeded;
                }
            }
            poll_once = false;
            const stream_ssl = st.ssl orelse return error.StreamClosed;
            cs.syncStreamWriteUsageLocked(st);

            if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                return term_err;
            }

            // Compute available queue budget under per-stream limit and class-partitioned endpoint ceiling.
            // Once an attempt is submitted to OpenSSL, keep its class pinned until this call completes.
            const write_class = effectiveWriteClass(st.service_class, pinned_class);
            const avail_cap = @min(data.len, ep.tracker.availableQueueBytesForClass(st.tracked_queued_bytes, write_class));
            const chunk_cap = writeChunkSize(avail_cap, retry_len);

            if (chunk_cap > 0 and ep.tracker.tryReserveQueueBytesForClass(&st.tracked_queued_bytes, chunk_cap, write_class)) {
                if (pinned_class == null) pinned_class = write_class;
                var written: usize = 0;
                const rc = c.SSL_write_ex(stream_ssl, data.ptr, chunk_cap, &written);
                const err_code = if (rc == 1) c.SSL_ERROR_NONE else c.SSL_get_error(stream_ssl, rc);
                if (written < chunk_cap) {
                    ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, chunk_cap - written);
                }
                if (rc == 1 and written > 0) {
                    _ = c.SSL_handle_events(cs.ssl.?);
                    cs.syncStreamWriteUsageLocked(st);
                    cs.owner.flushAndWakeLocked(ep.io);
                    cs.owner.cond().broadcast(ep.io);
                    return written;
                }
                if (err_code != c.SSL_ERROR_WANT_WRITE and err_code != c.SSL_ERROR_WANT_READ) {
                    openssl.drainOpenSslErrors();
                    _ = c.SSL_handle_events(cs.ssl.?);
                    cs.syncStreamWriteUsageLocked(st);
                    cs.owner.flushAndWakeLocked(ep.io);
                    if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                        return term_err;
                    }
                    if (err_code == c.SSL_ERROR_ZERO_RETURN) return error.StreamClosed;
                    return error.ConnectionLost;
                }
                retry_len = chunk_cap;
                _ = c.SSL_handle_events(cs.ssl.?);
                cs.syncStreamWriteUsageLocked(st);
                cs.owner.flushAndWakeLocked(ep.io);
            }

            // Backpressure: wait for ACKs/flow-control credit, cancellation, or deadline.
            try waitWriteCondLocked(ep, cs, m, deadline_ns, cancel);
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

        // Keep StreamState alive until after mutex unlock even if another task closes the handle.
        st.retain();
        defer st.release();

        const deadline_ns: ?i96 = if (opts.timeout_ms) |ms|
            std.Io.Clock.awake.now(ep.io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        while (true) {
            if (ep.isClosing()) return error.EndpointClosed;
            if (opts.cancel) |tok| if (tok.isCanceled()) return error.Canceled;
            ep.io.checkCancel() catch return error.Canceled;
            if (cs.closed) return mapReadTerminalError(cs.terminal_err);
            if (st.staleIceLocked()) return error.Canceled;
            if (st.closed_local or st.read_stopped_local) return error.StreamClosed;
            if (st.remote_reset) return error.StreamReset;
            if (st.remote_fin) return 0;

            const stream_ssl = st.ssl orelse return error.StreamClosed;
            if (buf.len == 0) {
                const rstate_empty = c.SSL_get_stream_read_state(stream_ssl);
                if (rstate_empty == c.SSL_STREAM_STATE_RESET_REMOTE) {
                    st.remote_reset = true;
                    return error.StreamReset;
                }
                if (rstate_empty == c.SSL_STREAM_STATE_CONN_CLOSED) {
                    return error.ConnectionLost;
                }
                return 0;
            }
            var read_bytes: usize = 0;
            const rc = c.SSL_read_ex(stream_ssl, buf.ptr, buf.len, &read_bytes);
            if (rc == 1 and read_bytes > 0) {
                // Reading advances QUIC flow-control window: flush MAX_STREAM_DATA immediately.
                _ = c.SSL_handle_events(cs.ssl.?);
                cs.syncStreamWriteUsageLocked(st);
                cs.owner.flushAndWakeLocked(ep.io);
                return read_bytes;
            }

            const rstate = c.SSL_get_stream_read_state(stream_ssl);
            if (rstate == c.SSL_STREAM_STATE_FINISHED) {
                st.remote_fin = true;
                return 0;
            }
            if (rstate == c.SSL_STREAM_STATE_RESET_REMOTE) {
                st.remote_reset = true;
                return error.StreamReset;
            }
            if (rstate == c.SSL_STREAM_STATE_CONN_CLOSED) {
                return error.ConnectionLost;
            }

            const err_code = c.SSL_get_error(stream_ssl, rc);
            if (err_code == c.SSL_ERROR_ZERO_RETURN) {
                st.remote_fin = true;
                return 0;
            }
            if (err_code != c.SSL_ERROR_WANT_READ and err_code != c.SSL_ERROR_WANT_WRITE) {
                openssl.drainOpenSslErrors();
                if (c.SSL_get_stream_read_state(stream_ssl) == c.SSL_STREAM_STATE_RESET_REMOTE) {
                    st.remote_reset = true;
                    return error.StreamReset;
                }
                return error.ConnectionLost;
            }

            if (deadline_ns) |dl| {
                const now = std.Io.Clock.awake.now(ep.io).nanoseconds;
                if (now >= dl) return error.DeadlineExceeded;
            }
            _ = try cs.owner.cond().waitCancelable(ep.io, m, deadline_ns, opts.cancel, null, cs.owner.wakeSignal(), &ep.sync_wait_timeouts);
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

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        if (ep.isClosing()) return error.EndpointClosed;
        if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
        if (st.closed_local) return error.StreamClosed;
        if (st.write_reset_local) return error.StreamReset;
        if (st.write_concluded) return;
        const stream_ssl = st.ssl orelse return error.StreamClosed;

        if (c.SSL_stream_conclude(stream_ssl, 0) != 1) {
            openssl.drainOpenSslErrors();
            if (classifyStreamWriteState(c.SSL_get_stream_write_state(stream_ssl))) |term_err| {
                return term_err;
            }
            return error.ConnectionLost;
        }
        st.write_concluded = true;
        releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
        if (cs.ssl) |conn_ssl| {
            _ = c.SSL_handle_events(conn_ssl);
            cs.owner.flushAndWakeLocked(ep.io);
        }
        cs.owner.cond().broadcast(ep.io);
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

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        if (ep.isClosing()) return error.EndpointClosed;
        if (cs.closed) return mapWriteTerminalError(cs.terminal_err);
        if (st.closed_local) return error.StreamClosed;
        if (st.write_reset_local) return;
        if (st.write_concluded) return error.StreamClosed;
        const stream_ssl = st.ssl orelse return error.StreamClosed;

        if (st.tracked_queued_bytes > 0) {
            ep.tracker.releaseQueueBytes(&st.tracked_queued_bytes, st.tracked_queued_bytes);
        }
        const rargs = c.SSL_STREAM_RESET_ARGS{
            .quic_error_code = @min(app_error_code, max_quic_app_error_code),
        };
        if (c.SSL_stream_reset(stream_ssl, &rargs, @sizeOf(c.SSL_STREAM_RESET_ARGS)) != 1) {
            openssl.drainOpenSslErrors();
            const ws = c.SSL_get_stream_write_state(stream_ssl);
            if (ws == c.SSL_STREAM_STATE_RESET_LOCAL or ws == c.SSL_STREAM_STATE_RESET_REMOTE) {
                st.write_reset_local = true;
                releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
                if (cs.ssl) |conn_ssl| {
                    _ = c.SSL_handle_events(conn_ssl);
                    cs.owner.flushAndWakeLocked(ep.io);
                }
                cs.owner.cond().broadcast(ep.io);
                return;
            }
            if (classifyStreamWriteState(ws)) |term_err| return term_err;
            return error.ConnectionLost;
        }
        st.write_reset_local = true;
        releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
        if (cs.ssl) |conn_ssl| {
            _ = c.SSL_handle_events(conn_ssl);
            cs.owner.flushAndWakeLocked(ep.io);
        }
        cs.owner.cond().broadcast(ep.io);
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

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);
        defer m.unlock(ep.io);

        if (ep.isClosing()) return error.EndpointClosed;
        if (cs.closed) return mapReadTerminalError(cs.terminal_err);
        if (st.closed_local) return error.StreamClosed;
        if (st.read_stopped_local) return;

        st.read_stopped_local = true;
        releaseSslIfReadStoppedAndWriteDoneLocked(ep, st);
        if (cs.ssl) |conn_ssl| {
            _ = c.SSL_handle_events(conn_ssl);
            cs.owner.flushAndWakeLocked(ep.io);
        }
        cs.owner.cond().broadcast(ep.io);
    }

    /// Backward-compatible wrapper around `resetWrite(app_error_code)` that ignores
    /// errors. Prefer `resetWrite` for explicit direction and error reporting.
    pub fn reset(self: *Stream, app_error_code: u64) void {
        self.resetWrite(app_error_code) catch {};
    }

    pub fn close(self: *Stream) void {
        const st = self.state orelse return;
        self.state = null;
        const cs = st.conn;
        const ep = cs.endpoint;

        const m = cs.owner.mutex();
        m.lockUncancelable(ep.io);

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
                    cs.owner.flushAndWakeLocked(ep.io);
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
        cs.owner.cond().broadcast(ep.io);
        m.unlock(ep.io);

        if (removed_from_conn) {
            st.release();
        }
        // Release caller handle's ref (may destroy `st` and release its ref on `cs`).
        st.release();
    }
};
