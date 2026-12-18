// Cross-platform non-blocking wakeup & multi-socket readiness primitive for the
// per-Endpoint unified Reactor (RFC-0006).
//
// Supported platforms:
// - POSIX (macOS, Linux, BSDs): `poll()` over up to `max_wait_sockets` descriptors +
//   `eventfd` (Linux) or non-blocking `pipe` (other POSIX) coalescing wake descriptor.
// - Windows: `WSAPoll()` over up to `max_wait_sockets` sockets + a non-blocking IPv4
//   loopback UDP self-wake socket.
// - Other targets: fail explicitly at compile/init time (never silently ignore sockets).
const std = @import("std");
const builtin = @import("builtin");

pub const max_wait_sockets = 8;

pub const is_windows = builtin.os.tag == .windows;
pub const is_posix = !is_windows and builtin.os.tag != .wasi and builtin.os.tag != .freestanding;

pub const SocketInterest = struct {
    fd: std.Io.net.Socket.Handle,
    want_read: bool = true,
    want_write: bool = false,
};

pub const MultiWaitOutcome = struct {
    readable_mask: u8 = 0,
    writable_mask: u8 = 0,
    err_mask: u8 = 0,
    control_ready: bool = false,
    timed_out: bool = false,

    pub fn isReadable(self: MultiWaitOutcome, idx: usize) bool {
        return idx < max_wait_sockets and (self.readable_mask & (@as(u8, 1) << @intCast(idx))) != 0;
    }

    pub fn isWritable(self: MultiWaitOutcome, idx: usize) bool {
        return idx < max_wait_sockets and (self.writable_mask & (@as(u8, 1) << @intCast(idx))) != 0;
    }

    pub fn hasError(self: MultiWaitOutcome, idx: usize) bool {
        return idx < max_wait_sockets and (self.err_mask & (@as(u8, 1) << @intCast(idx))) != 0;
    }

    pub fn anySocketReady(self: MultiWaitOutcome) bool {
        return (self.readable_mask | self.writable_mask | self.err_mask) != 0;
    }
};

pub const WaitOutcome = struct {
    socket_readable: bool = false,
    socket_writable: bool = false,
    socket_err: bool = false,
    control_ready: bool = false,
    timed_out: bool = false,
};

/// Static-initializable OS-blocking mutex (does not require `std.Io` at lock/unlock sites).
pub const OsMutex = struct {
    impl: if (is_posix) std.c.pthread_mutex_t else if (is_windows) std.os.windows.SRWLOCK else std.atomic.Mutex =
        if (is_posix) std.c.PTHREAD_MUTEX_INITIALIZER else if (is_windows) .{} else .unlocked,

    pub fn lock(self: *OsMutex) void {
        if (is_posix) {
            _ = std.c.pthread_mutex_lock(&self.impl);
        } else if (is_windows) {
            std.os.windows.ntdll.RtlAcquireSRWLockExclusive(&self.impl);
        } else {
            while (!self.impl.tryLock()) std.atomic.spinLoopHint();
        }
    }

    pub fn tryLock(self: *OsMutex) bool {
        if (is_posix) {
            return std.c.pthread_mutex_trylock(&self.impl) == .SUCCESS;
        } else if (is_windows) {
            return std.os.windows.ntdll.RtlTryAcquireSRWLockExclusive(&self.impl) != .FALSE;
        } else {
            return self.impl.tryLock();
        }
    }

    pub fn unlock(self: *OsMutex) void {
        if (is_posix) {
            _ = std.c.pthread_mutex_unlock(&self.impl);
        } else if (is_windows) {
            std.os.windows.ntdll.RtlReleaseSRWLockExclusive(&self.impl);
        } else {
            self.impl.unlock();
        }
    }
};

const win = if (is_windows) struct {
    const ws2 = std.os.windows.ws2_32;
    const SOCKET = std.os.windows.SOCKET;
    const INVALID_SOCKET: SOCKET = @ptrFromInt(@as(usize, @bitCast(@as(isize, -1))));
    const SOCKET_ERROR: c_int = -1;
    const FIONBIO: c_long = @bitCast(@as(u32, 0x8004667e));
    const WSAEWOULDBLOCK: c_int = 10035;
    const POLLRDNORM: i16 = 0x0100;
    const POLLWRNORM: i16 = 0x0010;
    const POLLERR: i16 = 0x0001;
    const POLLHUP: i16 = 0x0002;
    const POLLNVAL: i16 = 0x0004;

    const WSAPOLLFD = extern struct {
        fd: SOCKET,
        events: i16,
        revents: i16,
    };

    extern "ws2_32" fn WSAPoll(fdArray: [*]WSAPOLLFD, fds: u32, timeout: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn socket(af: c_int, sock_type: c_int, protocol: c_int) callconv(.winapi) SOCKET;
    extern "ws2_32" fn bind(s: SOCKET, name: *const ws2.sockaddr, namelen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn getsockname(s: SOCKET, name: *ws2.sockaddr, namelen: *c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn ioctlsocket(s: SOCKET, cmd: c_long, argp: *u32) callconv(.winapi) c_int;
    extern "ws2_32" fn sendto(s: SOCKET, buf: [*]const u8, len: c_int, flags: c_int, to: *const ws2.sockaddr, tolen: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn recvfrom(s: SOCKET, buf: [*]u8, len: c_int, flags: c_int, from: ?*ws2.sockaddr, fromlen: ?*c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn closesocket(s: SOCKET) callconv(.winapi) c_int;
    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) c_int;
} else struct {};

pub const WakeSignal = struct {
    const is_linux = builtin.os.tag == .linux;
    const closing_bit: u32 = 0x8000_0000;

    rd_fd: if (is_posix) std.posix.fd_t else if (is_windows) win.SOCKET else void =
        if (is_posix) -1 else if (is_windows) win.INVALID_SOCKET else {},
    wr_fd: if (is_posix) std.posix.fd_t else void = if (is_posix) -1 else {},
    win_addr: if (is_windows) std.os.windows.ws2_32.sockaddr.in else void =
        if (is_windows) .{ .port = 0, .addr = 0 } else {},

    /// High bit = closing; low 31 bits = active concurrent `signal()` writers.
    /// Ensures `deinit()` never closes the underlying OS handle while a writer is mid-syscall.
    sig_state: std.atomic.Value(u32) = .init(0),
    pending: std.atomic.Value(bool) = .init(false),
    write_errors: std.atomic.Value(u64) = .init(0),

    pub fn init() error{ SystemResources, UnsupportedPlatform }!WakeSignal {
        if (is_posix) {
            if (is_linux) {
                const efd = std.c.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
                if (efd < 0) return error.SystemResources;
                return .{ .rd_fd = efd, .wr_fd = efd };
            } else {
                var fds: [2]std.posix.fd_t = .{ -1, -1 };
                if (std.c.pipe(&fds) != 0) return error.SystemResources;
                errdefer {
                    _ = std.c.close(fds[0]);
                    _ = std.c.close(fds[1]);
                }
                for (fds) |fd| {
                    const fd_flags = std.c.fcntl(fd, std.c.F.GETFD, @as(c_int, 0));
                    if (fd_flags < 0 or std.c.fcntl(fd, std.c.F.SETFD, fd_flags | @as(c_int, std.c.FD_CLOEXEC)) < 0) {
                        return error.SystemResources;
                    }
                    const fl = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
                    if (fl < 0) return error.SystemResources;
                    const nonblock_bit: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
                    if (std.c.fcntl(fd, std.c.F.SETFL, fl | nonblock_bit) < 0) {
                        return error.SystemResources;
                    }
                }
                return .{ .rd_fd = fds[0], .wr_fd = fds[1] };
            }
        } else if (is_windows) {
            const s = win.socket(win.ws2.AF.INET, win.ws2.SOCK.DGRAM, win.ws2.IPPROTO.UDP);
            if (s == win.INVALID_SOCKET) return error.SystemResources;
            errdefer _ = win.closesocket(s);

            var nonblock: u32 = 1;
            if (win.ioctlsocket(s, win.FIONBIO, &nonblock) != 0) return error.SystemResources;

            var bind_in = win.ws2.sockaddr.in{
                .family = win.ws2.AF.INET,
                .port = 0,
                .addr = @bitCast([4]u8{ 127, 0, 0, 1 }),
            };
            if (win.bind(s, @ptrCast(&bind_in), @sizeOf(win.ws2.sockaddr.in)) != 0) {
                return error.SystemResources;
            }
            var bound_in: win.ws2.sockaddr.in = undefined;
            var bound_len: c_int = @sizeOf(win.ws2.sockaddr.in);
            if (win.getsockname(s, @ptrCast(&bound_in), &bound_len) != 0 or bound_in.port == 0) {
                return error.SystemResources;
            }
            return .{
                .rd_fd = s,
                .win_addr = bound_in,
            };
        } else {
            return error.UnsupportedPlatform;
        }
    }

    /// Returns the OS descriptor suitable for host event-loop readiness polling (read interest).
    pub fn readHandle(self: *const WakeSignal) if (is_posix) std.posix.fd_t else if (is_windows) win.SOCKET else void {
        return self.rd_fd;
    }

    pub fn deinit(self: *WakeSignal) void {
        // Fence new `signal()` callers and wait for any in-flight write syscall to exit
        // before closing the underlying OS descriptor (prevents EBADF/fd-reuse races).
        _ = self.sig_state.fetchOr(closing_bit, .seq_cst);
        while ((self.sig_state.load(.acquire) & ~closing_bit) != 0) {
            std.atomic.spinLoopHint();
        }
        self.pending.store(false, .seq_cst);

        if (is_posix) {
            if (is_linux) {
                if (self.rd_fd >= 0) {
                    _ = std.c.close(self.rd_fd);
                    self.rd_fd = -1;
                    self.wr_fd = -1;
                }
            } else {
                if (self.rd_fd >= 0) {
                    _ = std.c.close(self.rd_fd);
                    self.rd_fd = -1;
                }
                if (self.wr_fd >= 0) {
                    _ = std.c.close(self.wr_fd);
                    self.wr_fd = -1;
                }
            }
        } else if (is_windows) {
            if (self.rd_fd != win.INVALID_SOCKET) {
                _ = win.closesocket(self.rd_fd);
                self.rd_fd = win.INVALID_SOCKET;
            }
        }
    }

    /// Coalescing, non-blocking wakeup signal. Safe to call concurrently with `deinit()`.
    /// Callers MUST publish state mutations BEFORE calling `signal()`.
    /// On permanent non-EAGAIN write error, clears `pending` so future signals are never stuck.
    pub fn signal(self: *WakeSignal) void {
        // Enter active-writer gate; abort immediately if closing.
        var cur = self.sig_state.load(.acquire);
        while (true) {
            if ((cur & closing_bit) != 0) return;
            if (self.sig_state.cmpxchgWeak(cur, cur + 1, .acq_rel, .acquire)) |actual| {
                cur = actual;
            } else break;
        }
        defer _ = self.sig_state.fetchSub(1, .acq_rel);

        if (self.pending.swap(true, .seq_cst)) return;

        if (is_posix) {
            const fd = self.wr_fd;
            if (fd < 0) {
                self.pending.store(false, .seq_cst);
                _ = self.write_errors.fetchAdd(1, .monotonic);
                return;
            }
            if (is_linux) {
                const val: u64 = 1;
                while (true) {
                    const rc = std.c.write(fd, @ptrCast(&val), @sizeOf(u64));
                    if (rc >= 0) return;
                    const e = std.posix.errno(rc);
                    if (e == .INTR) continue;
                    if (e == .AGAIN) return; // eventfd already non-zero / readable.
                    self.pending.store(false, .seq_cst);
                    _ = self.write_errors.fetchAdd(1, .monotonic);
                    return;
                }
            } else {
                const byte: [1]u8 = .{1};
                while (true) {
                    const rc = std.c.write(fd, &byte, 1);
                    if (rc >= 0) return;
                    const e = std.posix.errno(rc);
                    if (e == .INTR) continue;
                    if (e == .AGAIN) return; // pipe buffer already non-empty / readable.
                    self.pending.store(false, .seq_cst);
                    _ = self.write_errors.fetchAdd(1, .monotonic);
                    return;
                }
            }
        } else if (is_windows) {
            if (self.rd_fd == win.INVALID_SOCKET) {
                self.pending.store(false, .seq_cst);
                _ = self.write_errors.fetchAdd(1, .monotonic);
                return;
            }
            const byte: [1]u8 = .{1};
            const rc = win.sendto(
                self.rd_fd,
                &byte,
                1,
                0,
                @ptrCast(&self.win_addr),
                @sizeOf(win.ws2.sockaddr.in),
            );
            if (rc == win.SOCKET_ERROR) {
                const err = win.WSAGetLastError();
                if (err != win.WSAEWOULDBLOCK) {
                    self.pending.store(false, .seq_cst);
                    _ = self.write_errors.fetchAdd(1, .monotonic);
                }
            }
        }
    }

    pub fn signalWithIo(self: *WakeSignal, _: std.Io) void {
        self.signal();
    }

    fn drainUnderlying(self: *WakeSignal) void {
        if (is_posix) {
            const fd = self.rd_fd;
            if (fd < 0) return;
            if (is_linux) {
                var val: u64 = 0;
                while (true) {
                    const rc = std.c.read(fd, @ptrCast(&val), @sizeOf(u64));
                    if (rc > 0) continue;
                    if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
                    break;
                }
            } else {
                var scratch: [64]u8 = undefined;
                while (true) {
                    const rc = std.c.read(fd, &scratch, scratch.len);
                    if (rc > 0) continue;
                    if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
                    break;
                }
            }
        } else if (is_windows) {
            if (self.rd_fd == win.INVALID_SOCKET) return;
            var scratch: [64]u8 = undefined;
            while (true) {
                const rc = win.recvfrom(self.rd_fd, &scratch, scratch.len, 0, null, null);
                if (rc <= 0) break;
            }
        }
    }

    /// Drain queued wake bytes and reset `pending = false` BEFORE the Reactor inspects all state.
    /// Zero lost-wakeup ordering: every `publish(); signal();` either happens-before
    /// `pending.store(false)` (seen by immediate state inspection) or happens-after (flips
    /// `pending` to `true` and writes the OS wake handle).
    pub fn drainAndReset(self: *WakeSignal) void {
        self.drainUnderlying();
        self.pending.store(false, .seq_cst);
    }

    /// Multiplex up to `max_wait_sockets` sockets + coalescing control wake + exact monotonic
    /// deadline (`null` = infinite OS sleep with zero fixed-interval ticks).
    pub fn waitMulti(
        self: *WakeSignal,
        io: std.Io,
        interests: []const SocketInterest,
        deadline_ns: ?i96,
    ) MultiWaitOutcome {
        std.debug.assert(interests.len <= max_wait_sockets);

        if (is_posix) {
            const n = interests.len;
            var pollfds: [max_wait_sockets + 1]std.posix.pollfd = undefined;
            for (interests, 0..) |intr, i| {
                var ev: i16 = 0;
                if (intr.want_read) ev |= std.posix.POLL.IN;
                if (intr.want_write) ev |= std.posix.POLL.OUT;
                pollfds[i] = .{ .fd = intr.fd, .events = ev, .revents = 0 };
            }
            pollfds[n] = .{ .fd = self.rd_fd, .events = std.posix.POLL.IN, .revents = 0 };

            var pre_signaled = false;
            if (self.pending.load(.seq_cst)) {
                self.drainAndReset();
                pre_signaled = true;
            }

            while (true) {
                var poll_timeout: c_int = -1;
                if (pre_signaled) {
                    poll_timeout = 0;
                } else if (deadline_ns) |dl| {
                    const now = std.Io.Clock.awake.now(io).nanoseconds;
                    if (now >= dl) {
                        poll_timeout = 0;
                    } else {
                        const rem_ms = @divTrunc((dl - now) + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
                        poll_timeout = @intCast(@min(rem_ms, std.math.maxInt(c_int)));
                    }
                }

                for (0..n + 1) |i| pollfds[i].revents = 0;
                const rc = std.c.poll(&pollfds, @intCast(n + 1), poll_timeout);
                if (rc < 0) {
                    const e = std.posix.errno(rc);
                    if (e == .INTR) continue;
                    return .{ .control_ready = pre_signaled, .err_mask = 0xff };
                }

                var out: MultiWaitOutcome = .{ .control_ready = pre_signaled };
                if (rc == 0) {
                    if (!pre_signaled) out.timed_out = true;
                    return out;
                }

                if ((pollfds[n].revents & std.posix.POLL.IN) != 0) {
                    self.drainAndReset();
                    out.control_ready = true;
                }
                for (interests, 0..) |intr, i| {
                    const bit: u8 = @as(u8, 1) << @intCast(i);
                    const rev = pollfds[i].revents;
                    if ((rev & std.posix.POLL.IN) != 0) out.readable_mask |= bit;
                    if ((rev & std.posix.POLL.OUT) != 0) out.writable_mask |= bit;
                    if ((rev & (std.posix.POLL.ERR | std.posix.POLL.HUP | std.posix.POLL.NVAL)) != 0) {
                        if (intr.want_read) out.readable_mask |= bit;
                        if (intr.want_write) out.writable_mask |= bit;
                        if ((rev & std.posix.POLL.NVAL) != 0) out.err_mask |= bit;
                    }
                }
                return out;
            }
        } else if (is_windows) {
            const n = interests.len;
            var pollfds: [max_wait_sockets + 1]win.WSAPOLLFD = undefined;
            for (interests, 0..) |intr, i| {
                var ev: i16 = 0;
                if (intr.want_read) ev |= win.POLLRDNORM;
                if (intr.want_write) ev |= win.POLLWRNORM;
                pollfds[i] = .{ .fd = intr.fd, .events = ev, .revents = 0 };
            }
            pollfds[n] = .{ .fd = self.rd_fd, .events = win.POLLRDNORM, .revents = 0 };

            var pre_signaled = false;
            if (self.pending.load(.seq_cst)) {
                self.drainAndReset();
                pre_signaled = true;
            }

            var poll_timeout: c_int = -1;
            if (pre_signaled) {
                poll_timeout = 0;
            } else if (deadline_ns) |dl| {
                const now = std.Io.Clock.awake.now(io).nanoseconds;
                if (now >= dl) {
                    poll_timeout = 0;
                } else {
                    const rem_ms = @divTrunc((dl - now) + (std.time.ns_per_ms - 1), std.time.ns_per_ms);
                    poll_timeout = @intCast(@min(rem_ms, std.math.maxInt(c_int)));
                }
            }

            const rc = win.WSAPoll(&pollfds, @intCast(n + 1), poll_timeout);
            if (rc == win.SOCKET_ERROR) {
                return .{ .control_ready = pre_signaled, .err_mask = 0xff };
            }
            var out: MultiWaitOutcome = .{ .control_ready = pre_signaled };
            if (rc == 0) {
                if (!pre_signaled) out.timed_out = true;
                return out;
            }
            if ((pollfds[n].revents & win.POLLRDNORM) != 0) {
                self.drainAndReset();
                out.control_ready = true;
            }
            for (interests, 0..) |intr, i| {
                const bit: u8 = @as(u8, 1) << @intCast(i);
                const rev = pollfds[i].revents;
                if ((rev & win.POLLRDNORM) != 0) out.readable_mask |= bit;
                if ((rev & win.POLLWRNORM) != 0) out.writable_mask |= bit;
                if ((rev & (win.POLLERR | win.POLLHUP | win.POLLNVAL)) != 0) {
                    if (intr.want_read) out.readable_mask |= bit;
                    if (intr.want_write) out.writable_mask |= bit;
                    if ((rev & win.POLLNVAL) != 0) out.err_mask |= bit;
                }
            }
            return out;
        } else {
            @compileError("WakeSignal.waitMulti is only supported on POSIX and Windows targets");
        }
    }

    pub fn waitControl(self: *WakeSignal, io: std.Io, wait_ms: ?u32) bool {
        const dl: ?i96 = if (wait_ms) |ms|
            std.Io.Clock.awake.now(io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;
        return self.waitMulti(io, &.{}, dl).control_ready;
    }

    pub fn waitSocket(
        self: *WakeSignal,
        io: std.Io,
        sock_fd: std.Io.net.Socket.Handle,
        want_read: bool,
        want_write: bool,
        wait_ms: ?u32,
    ) WaitOutcome {
        const dl: ?i96 = if (wait_ms) |ms|
            std.Io.Clock.awake.now(io).nanoseconds + @as(i96, ms) * std.time.ns_per_ms
        else
            null;
        const m = self.waitMulti(io, &.{.{
            .fd = sock_fd,
            .want_read = want_read,
            .want_write = want_write,
        }}, dl);
        return .{
            .socket_readable = m.isReadable(0),
            .socket_writable = m.isWritable(0),
            .socket_err = m.hasError(0),
            .control_ready = m.control_ready,
            .timed_out = m.timed_out,
        };
    }
};

pub const UdpSendStatus = enum {
    sent,
    would_block,
    failed,
};

/// Non-blocking single UDP datagram send (`MSG_DONTWAIT` on POSIX) distinguishing
/// confirmed transmission, transient local send-buffer backpressure (`EAGAIN`/`EWOULDBLOCK`/
/// `ENOBUFS`), and hard transport failure.
pub fn trySendUdpNonBlock(sock_fd: std.Io.net.Socket.Handle, dest: std.Io.net.IpAddress, data: []const u8) UdpSendStatus {
    if (is_posix) {
        var storage: std.c.sockaddr.storage = std.mem.zeroes(std.c.sockaddr.storage);
        var addr_len: std.c.socklen_t = 0;
        switch (dest) {
            .ip4 => |v4| {
                const sin: *std.c.sockaddr.in = @ptrCast(@alignCast(&storage));
                sin.family = std.c.AF.INET;
                sin.port = std.mem.nativeToBig(u16, v4.port);
                sin.addr = @bitCast(v4.bytes);
                addr_len = @sizeOf(std.c.sockaddr.in);
            },
            .ip6 => |v6| {
                const sin6: *std.c.sockaddr.in6 = @ptrCast(@alignCast(&storage));
                sin6.family = std.c.AF.INET6;
                sin6.port = std.mem.nativeToBig(u16, v6.port);
                sin6.addr = v6.bytes;
                sin6.scope_id = v6.interface.index;
                addr_len = @sizeOf(std.c.sockaddr.in6);
            },
        }
        while (true) {
            const rc = std.c.sendto(
                sock_fd,
                data.ptr,
                data.len,
                std.c.MSG.DONTWAIT,
                @ptrCast(&storage),
                addr_len,
            );
            if (rc < 0) {
                const e = std.posix.errno(rc);
                if (e == .INTR) continue;
                if (e == .AGAIN or e == .NOBUFS) return .would_block;
                return .failed;
            }
            return if (@as(usize, @intCast(rc)) == data.len) .sent else .failed;
        }
    } else if (is_windows) {
        var storage: win.ws2.sockaddr.storage = std.mem.zeroes(win.ws2.sockaddr.storage);
        var addr_len: c_int = 0;
        switch (dest) {
            .ip4 => |v4| {
                const sin: *win.ws2.sockaddr.in = @ptrCast(@alignCast(&storage));
                sin.family = win.ws2.AF.INET;
                sin.port = std.mem.nativeToBig(u16, v4.port);
                sin.addr = @bitCast(v4.bytes);
                addr_len = @sizeOf(win.ws2.sockaddr.in);
            },
            .ip6 => |v6| {
                const sin6: *win.ws2.sockaddr.in6 = @ptrCast(@alignCast(&storage));
                sin6.family = win.ws2.AF.INET6;
                sin6.port = std.mem.nativeToBig(u16, v6.port);
                sin6.addr = v6.bytes;
                sin6.scope_id = v6.interface.index;
                addr_len = @sizeOf(win.ws2.sockaddr.in6);
            },
        }
        const rc = win.sendto(
            sock_fd,
            data.ptr,
            @intCast(@min(data.len, std.math.maxInt(c_int))),
            0,
            @ptrCast(&storage),
            addr_len,
        );
        if (rc < 0) {
            const werr = win.ws2.WSAGetLastError();
            if (werr == .WSAEWOULDBLOCK or werr == .WSAENOBUFS) return .would_block;
            return .failed;
        }
        return if (@as(usize, @intCast(rc)) == data.len) .sent else .failed;
    } else {
        return .failed;
    }
}

/// Non-blocking single UDP datagram read (zero timeout stall).
/// Returns `null` when no datagram is queued.
pub fn tryRecvUdpNonBlock(sock_fd: std.Io.net.Socket.Handle, rx_buf: []u8) ?std.Io.net.IncomingMessage {
    if (is_posix) {
        var storage: std.c.sockaddr.storage = undefined;
        var addr_len: std.c.socklen_t = @sizeOf(std.c.sockaddr.storage);
        while (true) {
            const rc = std.c.recvfrom(
                sock_fd,
                rx_buf.ptr,
                rx_buf.len,
                std.c.MSG.DONTWAIT,
                @ptrCast(&storage),
                &addr_len,
            );
            if (rc < 0) {
                const e = std.posix.errno(rc);
                if (e == .INTR) continue;
                return null;
            }
            const n: usize = @intCast(rc);
            const from = sockaddrToIpAddress(&storage, addr_len) orelse return null;
            var msg: std.Io.net.IncomingMessage = .init;
            msg.from = from;
            msg.data = rx_buf[0..n];
            return msg;
        }
    } else if (is_windows) {
        var pfd = [1]win.WSAPOLLFD{.{ .fd = sock_fd, .events = win.POLLRDNORM, .revents = 0 }};
        const prc = win.WSAPoll(&pfd, 1, 0);
        if (prc <= 0 or (pfd[0].revents & win.POLLRDNORM) == 0) return null;
        var storage: win.ws2.sockaddr.storage = undefined;
        var addr_len: c_int = @sizeOf(win.ws2.sockaddr.storage);
        const rc = win.recvfrom(
            sock_fd,
            rx_buf.ptr,
            @intCast(@min(rx_buf.len, std.math.maxInt(c_int))),
            0,
            @ptrCast(&storage),
            &addr_len,
        );
        if (rc <= 0) return null;
        const from = winSockaddrToIpAddress(&storage, addr_len) orelse return null;
        var msg: std.Io.net.IncomingMessage = .init;
        msg.from = from;
        msg.data = rx_buf[0..@intCast(rc)];
        return msg;
    } else {
        return null;
    }
}

fn sockaddrToIpAddress(storage: *const std.c.sockaddr.storage, len: std.c.socklen_t) ?std.Io.net.IpAddress {
    const family = storage.family;
    if (family == std.c.AF.INET and len >= @sizeOf(std.c.sockaddr.in)) {
        const sin: *const std.c.sockaddr.in = @ptrCast(@alignCast(storage));
        const ip_bytes: [4]u8 = @bitCast(sin.addr);
        return .{ .ip4 = .{
            .bytes = ip_bytes,
            .port = std.mem.bigToNative(u16, sin.port),
        } };
    }
    if (family == std.c.AF.INET6 and len >= @sizeOf(std.c.sockaddr.in6)) {
        const sin6: *const std.c.sockaddr.in6 = @ptrCast(@alignCast(storage));
        return .{ .ip6 = .{
            .bytes = sin6.addr,
            .port = std.mem.bigToNative(u16, sin6.port),
            .interface = .{ .index = sin6.scope_id },
        } };
    }
    return null;
}

fn winSockaddrToIpAddress(storage: *const std.os.windows.ws2_32.sockaddr.storage, len: c_int) ?std.Io.net.IpAddress {
    if (!is_windows) return null;
    const family = storage.family;
    if (family == win.ws2.AF.INET and len >= @sizeOf(win.ws2.sockaddr.in)) {
        const sin: *const win.ws2.sockaddr.in = @ptrCast(@alignCast(storage));
        const ip_bytes: [4]u8 = @bitCast(sin.addr);
        return .{ .ip4 = .{
            .bytes = ip_bytes,
            .port = std.mem.bigToNative(u16, sin.port),
        } };
    }
    if (family == win.ws2.AF.INET6 and len >= @sizeOf(win.ws2.sockaddr.in6)) {
        const sin6: *const win.ws2.sockaddr.in6 = @ptrCast(@alignCast(storage));
        return .{ .ip6 = .{
            .bytes = sin6.addr,
            .port = std.mem.bigToNative(u16, sin6.port),
            .interface = .{ .index = sin6.scope_id },
        } };
    }
    return null;
}

test "WakeSignal waitMulti multiplexes multiple UDP sockets, control wake, and exact deadlines" {
    if (!is_posix) return error.SkipZigTest;
    const io = std.testing.io;

    var sock_a = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sock_a.close(io);
    var sock_b = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sock_b.close(io);
    var sender = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sender.close(io);

    var wake = try WakeSignal.init();
    defer wake.deinit();

    const interests = [_]SocketInterest{
        .{ .fd = sock_a.handle, .want_read = true },
        .{ .fd = sock_b.handle, .want_read = true },
    };

    // 1. Pre-wait coalesced control wake returns immediately on infinite deadline.
    for (0..64) |_| wake.signal();
    const out1 = wake.waitMulti(io, &interests, null);
    try std.testing.expect(out1.control_ready);
    try std.testing.expect(!out1.timed_out);
    try std.testing.expect(!wake.pending.load(.acquire));

    // 2. UDP datagram on socket B wakes waitMulti with bit 1 set (and bit 0 clear).
    try sender.send(io, &sock_b.address, "ping-b");
    const out2 = wake.waitMulti(io, &interests, null);
    try std.testing.expect(!out2.isReadable(0));
    try std.testing.expect(out2.isReadable(1));
    var rx: [64]u8 = undefined;
    const msg = tryRecvUdpNonBlock(sock_b.handle, &rx) orelse return error.ExpectedPacket;
    try std.testing.expectEqualStrings("ping-b", msg.data);
    try std.testing.expect(tryRecvUdpNonBlock(sock_b.handle, &rx) == null);

    // 3. Exact finite deadline expires cleanly without premature ticks.
    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    const out3 = wake.waitMulti(io, &interests, t0 + 20 * std.time.ns_per_ms);
    const t1 = std.Io.Clock.awake.now(io).nanoseconds;
    try std.testing.expect(out3.timed_out);
    try std.testing.expect(!out3.control_ready);
    try std.testing.expect(!out3.anySocketReady());
    try std.testing.expect(t1 - t0 >= 15 * std.time.ns_per_ms);

    // 4. Cross-thread signal interrupts infinite multi-socket wait promptly.
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    try g.concurrent(io, struct {
        fn run(w: *WakeSignal, my_io: std.Io) void {
            my_io.sleep(.fromMilliseconds(15), .awake) catch {};
            w.signal();
        }
    }.run, .{ &wake, io });

    const s0 = std.Io.Clock.awake.now(io).nanoseconds;
    const out4 = wake.waitMulti(io, &interests, null);
    const s1 = std.Io.Clock.awake.now(io).nanoseconds;
    try g.await(io);
    try std.testing.expect(out4.control_ready);
    try std.testing.expect(!out4.timed_out);
    try std.testing.expect(s1 - s0 < 200 * std.time.ns_per_ms);
}

test "WakeSignal permanent write error clears pending and recovers without sticking, and signal-vs-deinit race is safe" {
    if (!is_posix) return error.SkipZigTest;
    const io = std.testing.io;

    // 1. Permanent write error (invalid wr_fd) MUST clear `pending` and record `write_errors`
    //    so subsequent valid signals are never permanently wedged.
    var wake = try WakeSignal.init();
    defer wake.deinit();

    const saved_wr = wake.wr_fd;
    wake.wr_fd = -1;
    wake.signal();
    try std.testing.expect(!wake.pending.load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), wake.write_errors.load(.acquire));

    // Also test closed-fd EBADF (non-negative invalid fd).
    var tmp_fds: [2]std.posix.fd_t = .{ -1, -1 };
    try std.testing.expectEqual(@as(c_int, 0), std.c.pipe(&tmp_fds));
    const bad_fd = tmp_fds[1];
    _ = std.c.close(tmp_fds[0]);
    _ = std.c.close(tmp_fds[1]);
    wake.wr_fd = bad_fd;
    wake.signal();
    try std.testing.expect(!wake.pending.load(.acquire));
    try std.testing.expectEqual(@as(u64, 2), wake.write_errors.load(.acquire));

    // Restoring valid `wr_fd` wakes `waitMulti` immediately.
    wake.wr_fd = saved_wr;
    wake.signal();
    const out = wake.waitMulti(io, &.{}, null);
    try std.testing.expect(out.control_ready);
    try std.testing.expect(!wake.pending.load(.acquire));

    // 2. Concurrent `signal()` storm racing with `deinit()` must not crash, hang, or write closed fd.
    var race_wake = try WakeSignal.init();
    var stop = std.atomic.Value(bool).init(false);
    var g: std.Io.Group = .init;
    defer g.cancel(io);
    for (0..3) |_| {
        try g.concurrent(io, struct {
            fn hammer(w: *WakeSignal, flag: *std.atomic.Value(bool)) void {
                var i: usize = 0;
                while (!flag.load(.acquire) and i < 20_000) : (i += 1) {
                    w.signal();
                }
            }
        }.hammer, .{ &race_wake, &stop });
    }
    try io.sleep(.fromMilliseconds(2), .awake);
    race_wake.deinit();
    stop.store(true, .release);
    try g.await(io);
    try std.testing.expect(!race_wake.pending.load(.acquire));
}
