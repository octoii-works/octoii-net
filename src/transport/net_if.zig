//! OS-level network interface pinning for `PathPolicy.required_interface` (0.4.0 E2).
//!
//! ## Platform Enforcement
//! - **Darwin (`macos`, `ios`, `tvos`, `watchos`, `visionos`)**:
//!   Resolves interface index via `if_nametoindex` and binds sockets BEFORE `bind()` / `connect()`
//!   using `IP_BOUND_IF` (IPv4) and `IPV6_BOUND_IF` (IPv6).
//! - **Linux**:
//!   Verifies interface existence via `if_nametoindex` and binds sockets BEFORE `bind()` / `connect()`
//!   using `SO_BINDTODEVICE`. Fails explicitly with `error.InterfaceNotFound` (`ENODEV`) or
//!   `error.InterfacePinDenied` (`EPERM`/`EACCES`); never silently ignores `setsockopt` errors.
//! - **Windows and other targets**:
//!   `supports_interface_pinning == false`; fails explicitly with `error.UnsupportedPathPolicy`.
//!
//! ## Boundary
//! - Candidate address filtering is NOT interface confinement; every socket owned by a pinned
//!   Endpoint (listener UDP, client IPv4/IPv6 UDP, and Relay TCP initial + reconnect sockets)
//!   must pass through this module.
//! - Unmodified opt-in `libjuice` owns its own sockets and is rejected at policy level
//!   (`error.PathPolicyDenied`) whenever `required_interface != null`.

const std = @import("std");
const builtin = @import("builtin");

pub const is_darwin = builtin.os.tag.isDarwin();
pub const is_linux = builtin.os.tag == .linux;
pub const supports_interface_pinning: bool = is_darwin or is_linux;

pub const PinError = error{
    InterfaceNotFound,
    InterfacePinDenied,
    UnsupportedPathPolicy,
    SystemResources,
};

pub const PinResult = struct {
    bound_ifindex: u32,
    is_loopback: bool,
};

pub const PinnedSocket = struct {
    socket: std.Io.net.Socket,
    bound_ifindex: u32 = 0,
    is_loopback: bool = false,
};

pub const PinnedStream = struct {
    stream: std.Io.net.Stream,
    bound_ifindex: u32 = 0,
};

const PosixAddress = extern union {
    any: std.posix.sockaddr,
    in: std.posix.sockaddr.in,
    in6: std.posix.sockaddr.in6,
};

const c_if = if (supports_interface_pinning) struct {
    extern "c" fn if_nametoindex(ifname: [*:0]const u8) callconv(.c) c_uint;
    extern "c" fn ioctl(fd: c_int, request: c_ulong, ...) callconv(.c) c_int;
} else struct {};

const iff_loopback: u16 = 0x8;

fn queryInterfaceIsLoopback(fd: std.posix.fd_t, iface: []const u8) bool {
    if (!supports_interface_pinning) return false;
    if (iface.len == 0 or iface.len >= 16) return false;
    const IfReq = extern struct {
        name: [16]u8 = @splat(0),
        flags: u16 = 0,
        pad: [22]u8 = @splat(0),
    };
    var req = IfReq{};
    @memcpy(req.name[0..iface.len], iface);
    const siocgifflags: c_ulong = if (is_darwin) 0xc0206911 else 0x8913;
    if (c_if.ioctl(fd, siocgifflags, &req) != 0) return false;
    return (req.flags & iff_loopback) != 0;
}

fn copyIfNameZ(iface: []const u8, buf: *[64]u8) PinError![:0]const u8 {
    if (iface.len == 0 or iface.len >= buf.len) return error.InterfaceNotFound;
    if (std.mem.indexOfScalar(u8, iface, 0) != null) return error.InterfaceNotFound;
    @memcpy(buf[0..iface.len], iface);
    buf[iface.len] = 0;
    return buf[0..iface.len :0];
}

/// Resolve an OS interface name to its non-zero kernel interface index.
/// Fails with `error.InterfaceNotFound` if the interface does not exist, or
/// `error.UnsupportedPathPolicy` on unsupported platforms.
pub fn resolveInterfaceIndex(iface: []const u8) PinError!u32 {
    if (!supports_interface_pinning) return error.UnsupportedPathPolicy;
    var buf: [64]u8 = undefined;
    const name_z = try copyIfNameZ(iface, &buf);
    const idx = c_if.if_nametoindex(name_z.ptr);
    if (idx == 0) return error.InterfaceNotFound;
    return @intCast(idx);
}

fn mapPinErrno(err: std.posix.E) PinError {
    return switch (err) {
        .NODEV, .NXIO, .ADDRNOTAVAIL => error.InterfaceNotFound,
        .PERM, .ACCES => error.InterfacePinDenied,
        .NOPROTOOPT, .OPNOTSUPP => error.UnsupportedPathPolicy,
        else => error.SystemResources,
    };
}

/// Pin an already-created OS socket handle to `iface` (may be called before `bind()`/`connect()`
/// or during `networkChanged()` to re-pin an existing socket after an interface index change).
/// Returns the resolved kernel interface index (`> 0`) and whether the interface is loopback (`IFF_LOOPBACK`).
pub fn pinSocketHandle(
    fd: std.Io.net.Socket.Handle,
    family: std.Io.net.IpAddress.Family,
    iface: []const u8,
) PinError!PinResult {
    if (!supports_interface_pinning) return error.UnsupportedPathPolicy;
    if (is_darwin) {
        const idx = try resolveInterfaceIndex(iface);
        var idx_c: c_uint = idx;
        const level: c_int = switch (family) {
            .ip4 => std.c.IPPROTO.IP,
            .ip6 => std.c.IPPROTO.IPV6,
        };
        const opt: u32 = switch (family) {
            .ip4 => std.c.IP.BOUND_IF,
            .ip6 => std.c.IPV6.BOUND_IF,
        };
        if (std.c.setsockopt(fd, level, opt, @ptrCast(&idx_c), @sizeOf(c_uint)) != 0) {
            return mapPinErrno(std.posix.errno(-1));
        }
        return .{ .bound_ifindex = idx, .is_loopback = queryInterfaceIsLoopback(fd, iface) };
    } else if (is_linux) {
        var name_buf: [64]u8 = undefined;
        const name_z = try copyIfNameZ(iface, &name_buf);
        const idx = try resolveInterfaceIndex(iface);
        if (std.c.setsockopt(
            fd,
            std.c.SOL.SOCKET,
            std.c.SO.BINDTODEVICE,
            @ptrCast(name_z.ptr),
            @intCast(name_z.len + 1),
        ) != 0) {
            return mapPinErrno(std.posix.errno(-1));
        }
        return .{ .bound_ifindex = idx, .is_loopback = queryInterfaceIsLoopback(fd, iface) };
    } else {
        return error.UnsupportedPathPolicy;
    }
}

/// Query the kernel-bound interface index on Darwin (`IP_BOUND_IF` / `IPV6_BOUND_IF`).
/// Returns `null` on targets without numeric `getsockopt` interface-index readback.
pub fn queryBoundIfIndex(fd: std.Io.net.Socket.Handle, family: std.Io.net.IpAddress.Family) ?u32 {
    if (is_darwin) {
        var idx_c: c_uint = 0;
        var len: std.posix.socklen_t = @sizeOf(c_uint);
        const level: c_int = switch (family) {
            .ip4 => std.c.IPPROTO.IP,
            .ip6 => std.c.IPPROTO.IPV6,
        };
        const opt: u32 = switch (family) {
            .ip4 => std.c.IP.BOUND_IF,
            .ip6 => std.c.IPV6.BOUND_IF,
        };
        if (std.c.getsockopt(fd, level, opt, @ptrCast(&idx_c), &len) != 0) return null;
        return @intCast(idx_c);
    }
    return null;
}

/// Query the kernel-bound interface name on Linux via `getsockopt(SO_BINDTODEVICE)`.
/// Requires zero elevated capabilities. Returns the live interface name slice inside `buf`,
/// or `null` if the socket is unbound, its previously bound interface was deleted, or unsupported.
pub fn queryBoundIfName(fd: std.Io.net.Socket.Handle, buf: *[64]u8) ?[]const u8 {
    if (is_linux) {
        var len: std.posix.socklen_t = @intCast(buf.len);
        if (std.c.getsockopt(fd, std.c.SOL.SOCKET, std.c.SO.BINDTODEVICE, @ptrCast(buf.ptr), &len) != 0) {
            return null;
        }
        var n: usize = @min(@as(usize, @intCast(len)), buf.len);
        while (n > 0 and buf[n - 1] == 0) n -= 1;
        if (n == 0) return null;
        return buf[0..n];
    }
    return null;
}

/// Verify against the live OS kernel whether an already-pinned socket `fd` is STILL bound to
/// `iface` at the exact `expected_ifindex`.
///
/// - If `iface` no longer exists in the kernel -> fails closed with `error.InterfaceNotFound`.
/// - If `expected_ifindex == 0` or `cur_idx != expected_ifindex` (real interface generation change)
///   or the kernel's `getsockopt` binding disagrees -> returns `false` (caller MUST re-pin via
///   `pinSocketHandle`, failing closed if the OS refuses re-pinning).
/// - Returns `true` ONLY when `cur_idx == expected_ifindex` AND the kernel confirms `fd` is still
///   bound to that exact live interface (avoiding redundant `SO_BINDTODEVICE` `setsockopt` calls
///   that Linux 5.7+ rejects with `EPERM` for unprivileged processes when `sk_bound_dev_if != 0`).
pub fn verifyExistingPin(
    fd: std.Io.net.Socket.Handle,
    family: std.Io.net.IpAddress.Family,
    iface: []const u8,
    expected_ifindex: u32,
) PinError!bool {
    if (!supports_interface_pinning) return error.UnsupportedPathPolicy;
    const cur_idx = try resolveInterfaceIndex(iface);
    if (expected_ifindex == 0 or cur_idx != expected_ifindex) return false;
    if (is_darwin) {
        const bound_idx = queryBoundIfIndex(fd, family) orelse return false;
        return bound_idx == cur_idx;
    } else if (is_linux) {
        var name_buf: [64]u8 = undefined;
        const bound_name = queryBoundIfName(fd, &name_buf) orelse return false;
        if (!std.mem.eql(u8, bound_name, iface)) return false;
        // Re-check index after getsockopt to guard against concurrent delete+recreate swap.
        const post_idx = try resolveInterfaceIndex(iface);
        return post_idx == cur_idx;
    } else {
        return error.UnsupportedPathPolicy;
    }
}

fn addressToPosix(addr: std.Io.net.IpAddress, storage: *PosixAddress) std.posix.socklen_t {
    return switch (addr) {
        .ip4 => |ip4| blk: {
            const raw: *align(1) const u32 = @ptrCast(&ip4.bytes);
            storage.in = .{
                .port = std.mem.nativeToBig(u16, ip4.port),
                .addr = raw.*,
            };
            break :blk @sizeOf(std.posix.sockaddr.in);
        },
        .ip6 => |ip6| blk: {
            storage.in6 = .{
                .port = std.mem.nativeToBig(u16, ip6.port),
                .flowinfo = ip6.flow,
                .addr = ip6.bytes,
                .scope_id = ip6.interface.index,
            };
            break :blk @sizeOf(std.posix.sockaddr.in6);
        },
    };
}

fn addressFromPosix(storage: *const PosixAddress) std.Io.net.IpAddress {
    return switch (storage.any.family) {
        std.posix.AF.INET => blk: {
            const bytes: *const [4]u8 = @ptrCast(&storage.in.addr);
            break :blk .{ .ip4 = .{
                .port = std.mem.bigToNative(u16, storage.in.port),
                .bytes = bytes.*,
            } };
        },
        std.posix.AF.INET6 => .{ .ip6 = .{
            .port = std.mem.bigToNative(u16, storage.in6.port),
            .bytes = storage.in6.addr,
            .flow = storage.in6.flowinfo,
            .interface = .{ .index = storage.in6.scope_id },
        } },
        else => .{ .ip4 = .loopback(0) },
    };
}

fn setCloexec(fd: std.posix.fd_t) PinError!void {
    const fdfl = std.c.fcntl(fd, std.c.F.GETFD, @as(c_int, 0));
    if (fdfl < 0 or std.c.fcntl(fd, std.c.F.SETFD, fdfl | @as(c_int, std.c.FD_CLOEXEC)) < 0) {
        return error.SystemResources;
    }
}

fn setNonBlock(fd: std.posix.fd_t, nonblock: bool) PinError!void {
    const fl = std.c.fcntl(fd, std.c.F.GETFL, @as(c_int, 0));
    if (fl < 0) return error.SystemResources;
    const bit: c_int = @intCast(@as(u32, @bitCast(std.c.O{ .NONBLOCK = true })));
    const next = if (nonblock) (fl | bit) else (fl & ~bit);
    if (std.c.fcntl(fd, std.c.F.SETFL, next) < 0) return error.SystemResources;
}

/// Bind a UDP socket, pinning it at the OS socket layer BEFORE `bind()` when `iface != null`.
/// When `iface == null`, delegates directly to `addr.bind()` with zero behavior change.
pub fn bindUdpPinned(
    io: std.Io,
    addr: std.Io.net.IpAddress,
    ip6_only: bool,
    iface: ?[]const u8,
) (PinError || std.Io.net.IpAddress.BindError)!PinnedSocket {
    const req_iface = iface orelse {
        const sock = try addr.bind(io, .{
            .mode = .dgram,
            .protocol = .udp,
            .ip6_only = if (ip6_only) true else null,
        });
        return .{ .socket = sock, .bound_ifindex = 0 };
    };
    if (!supports_interface_pinning) return error.UnsupportedPathPolicy;

    const family = std.meta.activeTag(addr);
    const af: c_uint = switch (family) {
        .ip4 => std.posix.AF.INET,
        .ip6 => std.posix.AF.INET6,
    };
    const fd: std.posix.fd_t = std.c.socket(af, std.posix.SOCK.DGRAM, std.c.IPPROTO.UDP);
    if (fd < 0) return error.SystemResources;
    errdefer _ = std.c.close(fd);

    try setCloexec(fd);

    if (family == .ip6 and ip6_only) {
        var one: c_int = 1;
        if (std.c.setsockopt(fd, std.c.IPPROTO.IPV6, std.c.IPV6.V6ONLY, @ptrCast(&one), @sizeOf(c_int)) != 0) {
            return error.SystemResources;
        }
    }

    // Strict OS interface pin MUST succeed BEFORE bind()!
    const pin_res = try pinSocketHandle(fd, family, req_iface);

    var storage: PosixAddress = undefined;
    var addr_len = addressToPosix(addr, &storage);
    if (std.c.bind(fd, &storage.any, addr_len) != 0) {
        return switch (std.posix.errno(-1)) {
            .ADDRINUSE => error.AddressInUse,
            .ADDRNOTAVAIL => error.AddressUnavailable,
            .ACCES => error.AccessDenied,
            .AFNOSUPPORT => error.AddressFamilyUnsupported,
            .NOBUFS, .NOMEM => error.SystemResources,
            else => error.Unexpected,
        };
    }

    addr_len = @sizeOf(PosixAddress);
    if (std.c.getsockname(fd, &storage.any, &addr_len) != 0) {
        return error.SystemResources;
    }

    return .{
        .socket = .{
            .handle = fd,
            .address = addressFromPosix(&storage),
        },
        .bound_ifindex = pin_res.bound_ifindex,
        .is_loopback = pin_res.is_loopback,
    };
}

pub const ConnectPinnedError = PinError || std.Io.net.IpAddress.ConnectError || error{
    DeadlineExceeded,
    Canceled,
};

fn mapConnectErrno(err: std.posix.E) ConnectPinnedError {
    return switch (err) {
        .CONNREFUSED => error.ConnectionRefused,
        .CONNRESET => error.ConnectionResetByPeer,
        .NETUNREACH => error.NetworkUnreachable,
        .HOSTUNREACH => error.HostUnreachable,
        .NETDOWN => error.NetworkDown,
        .ADDRNOTAVAIL => error.AddressUnavailable,
        .TIMEDOUT => error.DeadlineExceeded,
        .ACCES, .PERM => error.AccessDenied,
        .AFNOSUPPORT => error.AddressFamilyUnsupported,
        .NOBUFS, .NOMEM => error.SystemResources,
        else => error.Unexpected,
    };
}

/// Connect a TCP socket strictly pinned to `iface` BEFORE `connect()` (so not even the initial
/// TCP SYN can escape onto another interface). Uses non-blocking connect + bounded `poll(POLLOUT)`
/// so deadlines and `closing` cancellation are honored immediately with zero hung helper threads.
pub fn connectTcpPinnedWithDeadline(
    io: std.Io,
    addr: std.Io.net.IpAddress,
    iface: []const u8,
    deadline_ns: i96,
    closing: ?*const std.atomic.Value(bool),
    attempt_cancel: ?*const std.atomic.Value(bool),
) ConnectPinnedError!PinnedStream {
    if (!supports_interface_pinning) return error.UnsupportedPathPolicy;
    if (closing) |stop| if (stop.load(.acquire)) return error.Canceled;
    if (attempt_cancel) |ac| if (ac.load(.acquire)) return error.Canceled;
    io.checkCancel() catch return error.Canceled;

    const family = std.meta.activeTag(addr);
    const af: c_uint = switch (family) {
        .ip4 => std.posix.AF.INET,
        .ip6 => std.posix.AF.INET6,
    };
    const fd: std.posix.fd_t = std.c.socket(af, std.posix.SOCK.STREAM, std.c.IPPROTO.TCP);
    if (fd < 0) return error.SystemResources;
    errdefer _ = std.c.close(fd);

    try setCloexec(fd);
    if (is_darwin and @hasDecl(std.c.SO, "NOSIGPIPE")) {
        var one: c_int = 1;
        _ = std.c.setsockopt(fd, std.c.SOL.SOCKET, std.c.SO.NOSIGPIPE, @ptrCast(&one), @sizeOf(c_int));
    }

    // Strict OS interface pin MUST succeed BEFORE connect() (before any SYN leaves the kernel)!
    const pin_res = try pinSocketHandle(fd, family, iface);
    const ifindex = pin_res.bound_ifindex;

    try setNonBlock(fd, true);

    var storage: PosixAddress = undefined;
    const addr_len = addressToPosix(addr, &storage);
    const rc = std.c.connect(fd, &storage.any, addr_len);
    if (rc != 0) {
        const err = std.posix.errno(-1);
        if (err != .INPROGRESS and err != .INTR) {
            return mapConnectErrno(err);
        }
        // Bounded cancelable poll wait for TCP connect completion.
        while (true) {
            if (closing) |stop| if (stop.load(.acquire)) return error.Canceled;
            if (attempt_cancel) |ac| if (ac.load(.acquire)) return error.Canceled;
            io.checkCancel() catch return error.Canceled;
            const now = std.Io.Clock.awake.now(io).nanoseconds;
            if (now >= deadline_ns) return error.DeadlineExceeded;
            const rem_ms: i32 = @intCast(@min(@divTrunc(deadline_ns - now, std.time.ns_per_ms) + 1, 20));
            var pfd = [1]std.posix.pollfd{.{
                .fd = fd,
                .events = std.posix.POLL.OUT,
                .revents = 0,
            }};
            const prc = std.c.poll(&pfd, 1, rem_ms);
            if (prc < 0) {
                if (std.posix.errno(-1) == .INTR) continue;
                return error.SystemResources;
            }
            if (prc == 0) continue;

            var so_err: c_int = 0;
            var so_len: std.posix.socklen_t = @sizeOf(c_int);
            if (std.c.getsockopt(fd, std.c.SOL.SOCKET, std.c.SO.ERROR, @ptrCast(&so_err), &so_len) != 0) {
                return error.SystemResources;
            }
            if (so_err != 0) {
                return mapConnectErrno(@enumFromInt(@as(u16, @intCast(so_err))));
            }
            break;
        }
    }

    // Restore blocking mode to match unpinned `addr.connect()` before TLS handshake.
    try setNonBlock(fd, false);

    var local_storage: PosixAddress = undefined;
    var local_len: std.posix.socklen_t = @sizeOf(PosixAddress);
    if (std.c.getsockname(fd, &local_storage.any, &local_len) != 0) {
        return error.SystemResources;
    }

    return .{
        .stream = .{
            .socket = .{
                .handle = fd,
                .address = addressFromPosix(&local_storage),
            },
        },
        .bound_ifindex = ifindex,
    };
}

// ---------------------------------------------------------------------------
// Unit tests (real OS kernel interface pinning on loopback + negative controls)
// ---------------------------------------------------------------------------

test "net_if: real OS UDP IPv4/IPv6 + TCP pinning on loopback and nonexistent interface rejection" {
    if (!supports_interface_pinning) return;
    const io = std.testing.io;
    const lo_name: []const u8 = if (is_darwin) "lo0" else "lo";

    // 1. Interface resolution positive & negative controls.
    const lo_idx = try resolveInterfaceIndex(lo_name);
    try std.testing.expect(lo_idx > 0);
    try std.testing.expectError(error.InterfaceNotFound, resolveInterfaceIndex("no_such_if99"));
    try std.testing.expectError(error.InterfaceNotFound, resolveInterfaceIndex(""));

    // 2. UDP IPv4 pinned to loopback: verify kernel getsockopt index + real packet exchange.
    {
        const s1 = try bindUdpPinned(io, .{ .ip4 = .loopback(0) }, false, lo_name);
        defer s1.socket.close(io);
        const s2 = try bindUdpPinned(io, .{ .ip4 = .loopback(0) }, false, lo_name);
        defer s2.socket.close(io);
        try std.testing.expectEqual(lo_idx, s1.bound_ifindex);
        try std.testing.expect(try verifyExistingPin(s1.socket.handle, .ip4, lo_name, lo_idx));
        try std.testing.expect(!(try verifyExistingPin(s1.socket.handle, .ip4, lo_name, lo_idx + 999)));
        try std.testing.expectError(error.InterfaceNotFound, verifyExistingPin(s1.socket.handle, .ip4, "no_such_if99", lo_idx));
        if (is_darwin) {
            try std.testing.expectEqual(@as(?u32, lo_idx), queryBoundIfIndex(s1.socket.handle, .ip4));
            try std.testing.expectEqual(@as(?u32, lo_idx), queryBoundIfIndex(s2.socket.handle, .ip4));
        } else if (is_linux) {
            var nbuf: [64]u8 = undefined;
            try std.testing.expectEqualStrings(lo_name, queryBoundIfName(s1.socket.handle, &nbuf).?);
        }
        try s1.socket.send(io, &s2.socket.address, "pin-v4-ok");
        var buf: [32]u8 = undefined;
        const msg = try s2.socket.receive(io, &buf);
        try std.testing.expectEqualStrings("pin-v4-ok", msg.data);
    }

    // 3. UDP IPv6 pinned to loopback: verify kernel getsockopt index + real packet exchange.
    {
        const s1 = try bindUdpPinned(io, .{ .ip6 = .loopback(0) }, true, lo_name);
        defer s1.socket.close(io);
        const s2 = try bindUdpPinned(io, .{ .ip6 = .loopback(0) }, true, lo_name);
        defer s2.socket.close(io);
        try std.testing.expectEqual(lo_idx, s1.bound_ifindex);
        if (is_darwin) {
            try std.testing.expectEqual(@as(?u32, lo_idx), queryBoundIfIndex(s1.socket.handle, .ip6));
            try std.testing.expectEqual(@as(?u32, lo_idx), queryBoundIfIndex(s2.socket.handle, .ip6));
        }
        try s1.socket.send(io, &s2.socket.address, "pin-v6-ok");
        var buf: [32]u8 = undefined;
        const msg = try s2.socket.receive(io, &buf);
        try std.testing.expectEqualStrings("pin-v6-ok", msg.data);
    }

    // 4. Nonexistent interface fails closed at bindUdpPinned & connectTcpPinnedWithDeadline.
    try std.testing.expectError(error.InterfaceNotFound, bindUdpPinned(io, .{ .ip4 = .loopback(0) }, false, "no_such_if99"));
    try std.testing.expectError(error.InterfaceNotFound, bindUdpPinned(io, .{ .ip6 = .loopback(0) }, true, "no_such_if99"));
    const dl = std.Io.Clock.awake.now(io).nanoseconds + 500 * std.time.ns_per_ms;
    try std.testing.expectError(error.InterfaceNotFound, connectTcpPinnedWithDeadline(io, .{ .ip4 = .loopback(1) }, "no_such_if99", dl, null, null));

    // 5. TCP IPv4 + IPv6 pinned to loopback: connects cleanly and verifies kernel bound index.
    for ([_]std.Io.net.IpAddress{ .{ .ip4 = .loopback(0) }, .{ .ip6 = .loopback(0) } }) |bind_a| {
        var srv = try bind_a.listen(io, .{ .reuse_address = true });
        defer srv.deinit(io);
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        const pinned = try connectTcpPinnedWithDeadline(io, srv.socket.address, lo_name, now + 2000 * std.time.ns_per_ms, null, null);
        defer pinned.stream.close(io);
        try std.testing.expectEqual(lo_idx, pinned.bound_ifindex);
        if (is_darwin) {
            try std.testing.expectEqual(@as(?u32, lo_idx), queryBoundIfIndex(pinned.stream.socket.handle, std.meta.activeTag(bind_a)));
        }
        const accepted = try srv.accept(io);
        accepted.close(io);
    }

    // 6. Cross-interface confinement negative control (Darwin):
    //    - Pinning TCP to `lo0` and targeting non-loopback RFC 5737 TEST-NET (192.0.2.1:9999)
    //      MUST fail at the OS kernel level without reaching any external interface.
    //    - If `gif0` exists on host, pinning TCP to `gif0` and targeting a live `127.0.0.1` loopback
    //      listener MUST fail without connecting!
    if (is_darwin) {
        const test_net = std.Io.net.IpAddress{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 9999 } };
        const dl_ext = std.Io.Clock.awake.now(io).nanoseconds + 300 * std.time.ns_per_ms;
        if (connectTcpPinnedWithDeadline(io, test_net, lo_name, dl_ext, null, null)) |unexpected| {
            unexpected.stream.close(io);
            return error.UnexpectedCrossInterfaceSuccess;
        } else |_| {}

        if (resolveInterfaceIndex("gif0")) |_| {
            var lo_srv = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
            defer lo_srv.deinit(io);
            const dl_gif = std.Io.Clock.awake.now(io).nanoseconds + 300 * std.time.ns_per_ms;
            if (connectTcpPinnedWithDeadline(io, lo_srv.socket.address, "gif0", dl_gif, null, null)) |unexpected| {
                unexpected.stream.close(io);
                return error.UnexpectedGif0LoopbackSuccess;
            } else |_| {}
        } else |_| {}
    }
}

test "net_if: unsupported platform fails explicitly with UnsupportedPathPolicy" {
    if (supports_interface_pinning) return;
    const io = std.testing.io;
    try std.testing.expectError(error.UnsupportedPathPolicy, resolveInterfaceIndex("eth0"));
    try std.testing.expectError(error.UnsupportedPathPolicy, bindUdpPinned(io, .{ .ip4 = .loopback(0) }, false, "eth0"));
    const dl = std.Io.Clock.awake.now(io).nanoseconds + 100 * std.time.ns_per_ms;
    try std.testing.expectError(error.UnsupportedPathPolicy, connectTcpPinnedWithDeadline(io, .{ .ip4 = .loopback(1) }, "eth0", dl, null, null));
}
