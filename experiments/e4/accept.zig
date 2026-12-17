// Standalone cross-device / cross-interface E4 acceptance tool (`octoii-e4-accept`).
//
// Uses ONLY the public `octoii_net` SDK API. Works identically across:
//   - Two processes on the same host (macOS / Linux, IPv4 / IPv6)
//   - Isolated ARM64 Linux VM multi-interface setups (lo / octoii0 / octoii1)
//   - Two separate physical devices over LAN or an existing VPN
//
// Security & operational hygiene:
//   - Zero network scanning, zero broadcast discovery, zero implicit public STUN/Relay.
//   - Explicit allowlisted `--allow-peer <64-hex>` (strict fail-closed AdmissionFn).
//   - Exclusive `0600` (`O_CREAT|O_EXCL|O_NOFOLLOW`) ephemeral seed generation (`gen-id`).
//
// Subcommands:
//   gen-id --out <path>
//   host   --identity <seed> --allow-peer <64-hex> [--listen <ip:port>] [--iface <name>]
//          [--relay-only] [--direct-only] [--relay-addr <ip:port> --relay-ca <pem>
//          --relay-sni <host> --relay-logical <ip:port>] [--ready-file <path>]
//          [--max-runtime-s <sec>]
//   client --identity <seed> (--ticket <octoii1_...> | --peer <64-hex>) [--iface <name>]
//          [--relay-only] [--direct-only] [--relay-addr <ip:port> --relay-ca <pem>
//          --relay-sni <host> --relay-logical <ip:port>] [--forbidden-trap <ip:port>]
//          [--echo-count <N>] [--stall-echo-count <N>] [--stall-ms <ms>]
//          [--expect-outage-ms <ms>] [--skip-revoke] [--label <name>]
const std = @import("std");
const builtin = @import("builtin");
const net = @import("octoii_net");

const Address = std.Io.net.IpAddress;
const alpn_ctrl = "octoii.e4.ctrl/v1";
const alpn_bulk = "octoii.e4.bulk/v1";
const io_timeout = net.IoOptions{ .timeout_ms = 5000 };

const Op = enum(u8) {
    ping = 1,
    stall_bulk = 2,
    resume_bulk = 3,
    host_net_change = 4,
    host_revoke_me = 5,
    wait_bulk_done = 6,
    shutdown = 7,
};

fn countOpenFds() ?usize {
    const dir_path: [*:0]const u8 = if (builtin.os.tag.isDarwin()) "/dev/fd" else "/proc/self/fd";
    const d = std.c.opendir(dir_path) orelse return null;
    defer _ = std.c.closedir(d);
    var count: usize = 0;
    while (std.c.readdir(d)) |ent| {
        const name: [*:0]const u8 = @ptrCast(&ent.name);
        if (name[0] == '.' and (name[1] == 0 or (name[1] == '.' and name[2] == 0))) continue;
        count += 1;
    }
    return if (count > 0) count - 1 else 0; // exclude opendir's own fd
}

fn maxRssKib() u64 {
    const ru = std.posix.getrusage(std.posix.rusage.SELF);
    const raw: u64 = @intCast(@max(ru.maxrss, 0));
    // Darwin reports bytes; Linux reports KiB.
    return if (builtin.os.tag.isDarwin()) raw / 1024 else raw;
}

fn parsePeerIdHex(hex: []const u8) !net.PeerId {
    if (hex.len != 64) return error.InvalidPeerIdHex;
    var out: net.PeerId = undefined;
    _ = try std.fmt.hexToBytes(&out.bytes, hex);
    return out;
}

fn formatPeerIdHex(id: net.PeerId, buf: *[64]u8) []const u8 {
    const alphabet = "0123456789abcdef";
    for (id.bytes, 0..) |b, i| {
        buf[i * 2] = alphabet[b >> 4];
        buf[i * 2 + 1] = alphabet[b & 0x0f];
    }
    return buf[0..64];
}

fn parseIpPort(text: []const u8) !Address {
    if (text.len == 0) return error.InvalidAddress;
    if (text[0] == '[') {
        const close = std.mem.indexOfScalar(u8, text, ']') orelse return error.InvalidAddress;
        if (close + 2 > text.len or text[close + 1] != ':') return error.InvalidAddress;
        const host = text[1..close];
        const port = try std.fmt.parseInt(u16, text[close + 2 ..], 10);
        return .{ .ip6 = try std.Io.net.Ip6Address.parse(host, port) };
    }
    const colon = std.mem.lastIndexOfScalar(u8, text, ':') orelse return error.InvalidAddress;
    const host = text[0..colon];
    const port = try std.fmt.parseInt(u16, text[colon + 1 ..], 10);
    return .{ .ip4 = try std.Io.net.Ip4Address.parse(host, port) };
}

fn formatAddr(addr: Address, buf: *[64]u8) ![]const u8 {
    return switch (addr) {
        .ip4 => |v4| try std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}:{d}", .{
            v4.bytes[0], v4.bytes[1], v4.bytes[2], v4.bytes[3], v4.port,
        }),
        .ip6 => |v6| try std.fmt.bufPrint(buf, "[{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}:{x:0>2}{x:0>2}]:{d}", .{
            v6.bytes[0],  v6.bytes[1],  v6.bytes[2],  v6.bytes[3],
            v6.bytes[4],  v6.bytes[5],  v6.bytes[6],  v6.bytes[7],
            v6.bytes[8],  v6.bytes[9],  v6.bytes[10], v6.bytes[11],
            v6.bytes[12], v6.bytes[13], v6.bytes[14], v6.bytes[15],
            v6.port,
        }),
    };
}

fn writeExclusive0600(path_z: [:0]const u8, data: []const u8) !void {
    const flags: std.c.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
    };
    const fd = std.c.open(path_z.ptr, flags, @as(std.c.mode_t, 0o600));
    if (fd < 0) return error.ExclusiveCreateFailed;
    defer _ = std.c.close(fd);
    var off: usize = 0;
    while (off < data.len) {
        const n = std.c.write(fd, data.ptr + off, data.len - off);
        if (n <= 0) return error.WriteFailed;
        off += @intCast(n);
    }
}

fn readSeedFile(path_z: [:0]const u8) ![32]u8 {
    const flags: std.c.O = .{ .ACCMODE = .RDONLY, .NOFOLLOW = true };
    const fd = std.c.open(path_z.ptr, flags, @as(std.c.mode_t, 0));
    if (fd < 0) return error.OpenSeedFailed;
    defer _ = std.c.close(fd);
    var buf: [64]u8 = undefined;
    var got: usize = 0;
    while (got < buf.len) {
        const n = std.c.read(fd, buf[got..].ptr, buf.len - got);
        if (n < 0) return error.ReadSeedFailed;
        if (n == 0) break;
        got += @intCast(n);
    }
    if (got != 32) return error.InvalidSeedLength;
    return buf[0..32].*;
}

fn readExact(stream: *net.Stream, out: []u8, opts: net.IoOptions) !void {
    var got: usize = 0;
    while (got < out.len) {
        const n = try stream.readWithOptions(out[got..], opts);
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

fn sendCtrlReq(stream: *net.Stream, op: Op, seq: u32, arg: u32, payload: []const u8, opts: net.IoOptions) !void {
    var hdr: [12]u8 = undefined;
    hdr[0] = @intFromEnum(op);
    std.mem.writeInt(u32, hdr[1..5], seq, .big);
    std.mem.writeInt(u32, hdr[5..9], arg, .big);
    std.mem.writeInt(u16, hdr[9..11], @intCast(payload.len), .big);
    hdr[11] = 0;
    try stream.writeAllWithOptions(&hdr, opts);
    if (payload.len > 0) try stream.writeAllWithOptions(payload, opts);
}

const CtrlReply = struct {
    op: u8,
    seq: u32,
    bulk_rx_bytes: u64,
    status: u8,
};

fn recvCtrlReply(stream: *net.Stream, opts: net.IoOptions) !CtrlReply {
    var buf: [14]u8 = undefined;
    try readExact(stream, &buf, opts);
    return .{
        .op = buf[0],
        .seq = std.mem.readInt(u32, buf[1..5], .big),
        .bulk_rx_bytes = std.mem.readInt(u64, buf[5..13], .big),
        .status = buf[13],
    };
}

fn sendCtrlReply(stream: *net.Stream, op: u8, seq: u32, bulk_rx_bytes: u64, status: u8, opts: net.IoOptions) !void {
    var buf: [14]u8 = undefined;
    buf[0] = op;
    std.mem.writeInt(u32, buf[1..5], seq, .big);
    std.mem.writeInt(u64, buf[5..13], bulk_rx_bytes, .big);
    buf[13] = status;
    try stream.writeAllWithOptions(&buf, opts);
}

fn bulkPatternByte(offset: u64) u8 {
    return @truncate((offset *% 131) +% 17);
}

fn percentileUs(sorted: []const u64, pct: u64) u64 {
    if (sorted.len == 0) return 0;
    const idx = ((sorted.len - 1) * pct) / 100;
    return sorted[idx];
}

// ===========================================================================
// SIGUSR1 wakeup / networkChanged() hook (safe async-signal flag)
// ===========================================================================
var g_sigusr1_count = std.atomic.Value(u32).init(0);
var g_sigterm_flag = std.atomic.Value(bool).init(false);

fn handleSigUsr1(_: std.c.SIG) callconv(.c) void {
    _ = g_sigusr1_count.fetchAdd(1, .release);
}

fn handleSigTerm(_: std.c.SIG) callconv(.c) void {
    g_sigterm_flag.store(true, .release);
}

fn installSignalHandlers() void {
    var sa1: std.posix.Sigaction = .{
        .handler = .{ .handler = handleSigUsr1 },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.USR1, &sa1, null);

    var sat: std.posix.Sigaction = .{
        .handler = .{ .handler = handleSigTerm },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(std.posix.SIG.TERM, &sat, null);
    std.posix.sigaction(std.posix.SIG.INT, &sat, null);
}

// ===========================================================================
// Subcommand: gen-id
// ===========================================================================
fn runGenId(io: std.Io, arena: std.mem.Allocator, args: []const [:0]const u8) !void {
    var out_path: ?[:0]const u8 = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--out") and i + 1 < args.len) {
            i += 1;
            out_path = try arena.dupeSentinel(u8, args[i], 0);
        } else {
            return error.InvalidArguments;
        }
    }
    const p = out_path orelse return error.MissingOutPath;
    var seed: [32]u8 = undefined;
    io.random(&seed);
    const id = try net.Identity.fromSeed(seed);
    try writeExclusive0600(p, &seed);
    var hex: [64]u8 = undefined;
    std.debug.print("PEER_ID={s}\n", .{formatPeerIdHex(id.peerId(), &hex)});
}

// ===========================================================================
// Subcommand: host
// ===========================================================================
const HostState = struct {
    io: std.Io,
    ep: *net.Endpoint,
    allowed_peer: net.PeerId,
    revoked: std.atomic.Value(bool) = .init(false),
    stop: std.atomic.Value(bool) = .init(false),
    admitted_count: std.atomic.Value(u32) = .init(0),
    post_revoke_admissions: std.atomic.Value(u32) = .init(0),
    denied_count: std.atomic.Value(u32) = .init(0),
    bulk_rx_bytes: std.atomic.Value(u64) = .init(0),
    bulk_stall_until_ns: std.atomic.Value(i64) = .init(0),
    bulk_done: std.atomic.Value(bool) = .init(false),
    bulk_pattern_ok: std.atomic.Value(bool) = .init(true),
    bulk_streams_completed: std.atomic.Value(u32) = .init(0),

    fn admit(ctx: ?*anyopaque, info: net.AdmissionInfo) net.AdmissionDecision { const peer = info.peer_id; const alpn = info.alpn;
        const self: *HostState = @ptrCast(@alignCast(ctx.?));
        if (!peer.eql(self.allowed_peer)) {
            _ = self.denied_count.fetchAdd(1, .monotonic);
            return .deny;
        }
        if (!std.mem.eql(u8, alpn, alpn_ctrl) and !std.mem.eql(u8, alpn, alpn_bulk)) {
            _ = self.denied_count.fetchAdd(1, .monotonic);
            return .deny;
        }
        if (self.revoked.load(.acquire)) {
            _ = self.post_revoke_admissions.fetchAdd(1, .monotonic);
            return .deny;
        }
        _ = self.admitted_count.fetchAdd(1, .monotonic);
        return .admit;
    }
};

fn runHostBulkConn(hs: *HostState, conn_in: net.Connection) void {
    var conn = conn_in;
    defer conn.close();
    while (!hs.stop.load(.acquire)) {
        var st = conn.acceptStreamWithOptions(.{ .timeout_ms = 200 }) catch |err| switch (err) {
            error.DeadlineExceeded => continue,
            else => break,
        };
        defer st.close();

        hs.bulk_rx_bytes.store(0, .release);
        hs.bulk_done.store(false, .release);
        hs.bulk_pattern_ok.store(true, .release);

        var offset: u64 = 0;
        var buf: [16 * 1024]u8 = undefined;
        while (!hs.stop.load(.acquire)) {
            const stall_until = hs.bulk_stall_until_ns.load(.acquire);
            if (stall_until > 0) {
                const now: i64 = @intCast(std.Io.Clock.awake.now(hs.io).nanoseconds);
                if (now < stall_until) {
                    hs.io.sleep(.fromMilliseconds(10), .awake) catch break;
                    continue;
                }
                hs.bulk_stall_until_ns.store(0, .release);
            }
            const n = st.readWithOptions(&buf, .{ .timeout_ms = 200 }) catch |err| switch (err) {
                error.DeadlineExceeded => continue,
                else => break,
            };
            if (n == 0) {
                _ = hs.bulk_streams_completed.fetchAdd(1, .acq_rel);
                hs.bulk_done.store(true, .release);
                break;
            }
            for (buf[0..n], 0..) |b, idx| {
                if (b != bulkPatternByte(offset + idx)) {
                    hs.bulk_pattern_ok.store(false, .release);
                }
            }
            offset += n;
            hs.bulk_rx_bytes.store(offset, .release);
        }
    }
}

fn runHostCtrlConn(hs: *HostState, conn_in: net.Connection) void {
    var conn = conn_in;
    defer conn.close();
    while (!hs.stop.load(.acquire)) {
        var st = conn.acceptStreamWithOptions(.{ .timeout_ms = 200 }) catch |err| switch (err) {
            error.DeadlineExceeded => continue,
            else => break,
        };
        defer st.close();

        var hdr: [12]u8 = undefined;
        var scratch: [2048]u8 = undefined;
        while (!hs.stop.load(.acquire)) {
            readExact(&st, &hdr, .{ .timeout_ms = 200 }) catch |err| switch (err) {
                error.DeadlineExceeded => continue,
                else => break,
            };
            const op_raw = hdr[0];
            const seq = std.mem.readInt(u32, hdr[1..5], .big);
            const arg = std.mem.readInt(u32, hdr[5..9], .big);
            const plen = std.mem.readInt(u16, hdr[9..11], .big);
            if (plen > scratch.len) break;
            if (plen > 0) {
                readExact(&st, scratch[0..plen], io_timeout) catch break;
            }
            const op = std.enums.fromInt(Op, op_raw) orelse break;
            switch (op) {
                .ping => {
                    const rx = hs.bulk_rx_bytes.load(.acquire);
                    sendCtrlReply(&st, op_raw, seq, rx, 1, io_timeout) catch break;
                },
                .stall_bulk => {
                    const now: i64 = @intCast(std.Io.Clock.awake.now(hs.io).nanoseconds);
                    const until = now + @as(i64, arg) * std.time.ns_per_ms;
                    hs.bulk_stall_until_ns.store(until, .release);
                    const rx = hs.bulk_rx_bytes.load(.acquire);
                    sendCtrlReply(&st, op_raw, seq, rx, 1, io_timeout) catch break;
                },
                .resume_bulk => {
                    hs.bulk_stall_until_ns.store(0, .release);
                    const rx = hs.bulk_rx_bytes.load(.acquire);
                    sendCtrlReply(&st, op_raw, seq, rx, 1, io_timeout) catch break;
                },
                .host_net_change => {
                    hs.ep.networkChanged();
                    const rx = hs.bulk_rx_bytes.load(.acquire);
                    sendCtrlReply(&st, op_raw, seq, rx, 1, io_timeout) catch break;
                },
                .host_revoke_me => {
                    hs.revoked.store(true, .release);
                    hs.ep.revokePeer(hs.allowed_peer) catch {};
                    break;
                },
                .wait_bulk_done => {
                    const dl = std.Io.Clock.awake.now(hs.io).nanoseconds + 5 * std.time.ns_per_s;
                    while (!hs.bulk_done.load(.acquire) and std.Io.Clock.awake.now(hs.io).nanoseconds < dl) {
                        hs.io.sleep(.fromMilliseconds(10), .awake) catch break;
                    }
                    const ok: u8 = if (hs.bulk_done.load(.acquire) and hs.bulk_pattern_ok.load(.acquire)) 1 else 0;
                    const rx = hs.bulk_rx_bytes.load(.acquire);
                    sendCtrlReply(&st, op_raw, seq, rx, ok, io_timeout) catch break;
                },
                .shutdown => {
                    const rx = hs.bulk_rx_bytes.load(.acquire);
                    sendCtrlReply(&st, op_raw, seq, rx, 1, io_timeout) catch {};
                    hs.stop.store(true, .release);
                    break;
                },
            }
        }
    }
}

fn runHost(io: std.Io, gpa: std.mem.Allocator, arena: std.mem.Allocator, args: []const [:0]const u8) !void {
    installSignalHandlers();
    var id_path: ?[:0]const u8 = null;
    var allow_peer: ?net.PeerId = null;
    var listen_addr: ?Address = null;
    var iface: ?[]const u8 = null;
    var relay_only = false;
    var direct_only = false;
    var relay_addr: ?Address = null;
    var relay_ca: ?[:0]const u8 = null;
    var relay_sni: [:0]const u8 = "localhost";
    var relay_logical: Address = .{ .ip4 = .loopback(2) };
    var ready_file: ?[:0]const u8 = null;
    var max_runtime_s: u32 = 120;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--identity") and i + 1 < args.len) {
            i += 1;
            id_path = try arena.dupeSentinel(u8, args[i], 0);
        } else if (std.mem.eql(u8, a, "--allow-peer") and i + 1 < args.len) {
            i += 1;
            allow_peer = try parsePeerIdHex(args[i]);
        } else if (std.mem.eql(u8, a, "--listen") and i + 1 < args.len) {
            i += 1;
            listen_addr = try parseIpPort(args[i]);
        } else if (std.mem.eql(u8, a, "--iface") and i + 1 < args.len) {
            i += 1;
            iface = args[i];
        } else if (std.mem.eql(u8, a, "--relay-only")) {
            relay_only = true;
        } else if (std.mem.eql(u8, a, "--direct-only")) {
            direct_only = true;
        } else if (std.mem.eql(u8, a, "--relay-addr") and i + 1 < args.len) {
            i += 1;
            relay_addr = try parseIpPort(args[i]);
        } else if (std.mem.eql(u8, a, "--relay-ca") and i + 1 < args.len) {
            i += 1;
            relay_ca = try arena.dupeSentinel(u8, args[i], 0);
        } else if (std.mem.eql(u8, a, "--relay-sni") and i + 1 < args.len) {
            i += 1;
            relay_sni = try arena.dupeSentinel(u8, args[i], 0);
        } else if (std.mem.eql(u8, a, "--relay-logical") and i + 1 < args.len) {
            i += 1;
            relay_logical = try parseIpPort(args[i]);
        } else if (std.mem.eql(u8, a, "--ready-file") and i + 1 < args.len) {
            i += 1;
            ready_file = try arena.dupeSentinel(u8, args[i], 0);
        } else if (std.mem.eql(u8, a, "--max-runtime-s") and i + 1 < args.len) {
            i += 1;
            max_runtime_s = try std.fmt.parseInt(u32, args[i], 10);
        } else {
            return error.InvalidArguments;
        }
    }

    const allowed = allow_peer orelse return error.MissingAllowPeer;
    const id = if (id_path) |p|
        try net.Identity.fromSeed(try readSeedFile(p))
    else
        net.Identity.generate(io);

    const fd_before = countOpenFds();

    var ep = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = gpa }, .{
        .identity = id,
        .listen_address = listen_addr,
        .path_policy = .{
            .allow_direct = !relay_only,
            .allow_relay = !direct_only,
            .required_interface = iface,
        },
        .limits = .{
            .max_workers = 16,
            .max_connections = 32,
            .max_connections_per_peer = 16,
        },
    });
    defer ep.deinit();

    var hs = HostState{
        .io = io,
        .ep = &ep,
        .allowed_peer = allowed,
    };

    try ep.registerProtocol(alpn_ctrl, .{ .admission_fn = HostState.admit, .admission_ctx = &hs });
    try ep.registerProtocol(alpn_bulk, .{ .admission_fn = HostState.admit, .admission_ctx = &hs });

    if (relay_addr) |raddr| {
        try ep.attachRelay(.{
            .address = raddr,
            .server_name = relay_sni,
            .ca_file = relay_ca,
            .path = "/relay",
            .timeout_ms = 3000,
            .reconnect = .{
                .initial_ms = 80,
                .max_ms = 300,
                .max_attempts = 40,
            },
        }, .{
            .remote = allowed,
            .logical = relay_logical,
            .role = .listener,
            .initial = .relay,
        });
    }

    var pa = try ep.address();
    if (relay_addr) |raddr| {
        const now_s: u64 = @intCast(std.Io.Clock.real.now(io).toSeconds());
        try pa.setRelayHint(.{ .address = raddr, .expires_at_unix_s = now_s + 600 });
    }
    var ticket_buf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const ticket = try pa.encode(&ticket_buf);
    var pid_hex: [64]u8 = undefined;
    var ready_line_buf: [768]u8 = undefined;
    const ready_line = try std.fmt.bufPrint(&ready_line_buf, "HOST_READY peer={s} ticket={s} identity_only={any} listen_present={any}\n", .{
        formatPeerIdHex(ep.peerId(), &pid_hex),
        ticket,
        pa.isIdentityOnly(),
        ep.listenAddress() != null,
    });
    if (ready_file) |rf| {
        try writeExclusive0600(rf, ready_line);
    }
    try std.Io.File.stdout().writeStreamingAll(io, ready_line);

    var grp: std.Io.Group = .init;
    defer grp.cancel(io);

    // Accept loop for control ALPN
    try grp.concurrent(io, struct {
        fn loop(state: *HostState) void {
            var conns: std.Io.Group = .init;
            defer conns.cancel(state.io);
            while (!state.stop.load(.acquire)) {
                const conn = state.ep.acceptConnectionWithOptions(alpn_ctrl, .{ .timeout_ms = 200 }) catch |err| switch (err) {
                    error.DeadlineExceeded => continue,
                    else => break,
                };
                conns.concurrent(state.io, runHostCtrlConn, .{ state, conn }) catch {
                    var c = conn;
                    c.close();
                };
            }
        }
    }.loop, .{&hs});

    // Accept loop for bulk ALPN
    try grp.concurrent(io, struct {
        fn loop(state: *HostState) void {
            var conns: std.Io.Group = .init;
            defer conns.cancel(state.io);
            while (!state.stop.load(.acquire)) {
                const conn = state.ep.acceptConnectionWithOptions(alpn_bulk, .{ .timeout_ms = 200 }) catch |err| switch (err) {
                    error.DeadlineExceeded => continue,
                    else => break,
                };
                conns.concurrent(state.io, runHostBulkConn, .{ state, conn }) catch {
                    var c = conn;
                    c.close();
                };
            }
        }
    }.loop, .{&hs});

    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, max_runtime_s) * std.time.ns_per_s;
    var seen_usr1: u32 = 0;
    while (!hs.stop.load(.acquire) and !g_sigterm_flag.load(.acquire)) {
        const cur_usr1 = g_sigusr1_count.load(.acquire);
        if (cur_usr1 != seen_usr1) {
            seen_usr1 = cur_usr1;
            ep.networkChanged();
        }
        if (std.Io.Clock.awake.now(io).nanoseconds >= deadline) break;
        io.sleep(.fromMilliseconds(20), .awake) catch break;
    }

    hs.stop.store(true, .release);
    ep.shutdown();
    grp.cancel(io);

    const snap = ep.budgetSnapshot();
    ep.deinit();
    const fd_after = countOpenFds();
    const fd_delta: i64 = if (fd_before != null and fd_after != null)
        @as(i64, @intCast(fd_after.?)) - @as(i64, @intCast(fd_before.?))
    else
        0;

    std.debug.print(
        "HOST_SUMMARY admitted={d} denied={d} post_revoke_admitted={d} bulk_streams={d} final_conns/streams/q/w/t={d}/{d}/{d}/{d}/{d} fd_delta={d} max_rss_kib={d}\n",
        .{
            hs.admitted_count.load(.acquire),
            hs.denied_count.load(.acquire),
            hs.post_revoke_admissions.load(.acquire),
            hs.bulk_streams_completed.load(.acquire),
            snap.active_connections,
            snap.active_streams,
            snap.queued_bytes,
            snap.active_workers,
            snap.active_timers,
            fd_delta,
            maxRssKib(),
        },
    );
    if (hs.post_revoke_admissions.load(.acquire) != 0) return error.PostRevokeAdmissionLeak;
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_workers != 0 or snap.active_timers != 0) {
        return error.HostBudgetLeak;
    }
}

// ===========================================================================
// Subcommand: client
// ===========================================================================
fn runClient(io: std.Io, gpa: std.mem.Allocator, arena: std.mem.Allocator, args: []const [:0]const u8) !void {
    installSignalHandlers();
    var id_path: ?[:0]const u8 = null;
    var ticket_str: ?[]const u8 = null;
    var peer_hex: ?[]const u8 = null;
    var iface: ?[]const u8 = null;
    var relay_only = false;
    var direct_only = false;
    var relay_addr: ?Address = null;
    var relay_ca: ?[:0]const u8 = null;
    var relay_sni: [:0]const u8 = "localhost";
    var relay_logical: Address = .{ .ip4 = .loopback(1) };
    var forbidden_trap: ?Address = null;
    var echo_count: usize = 30;
    var stall_echo_count: usize = 15;
    var stall_ms: u32 = 450;
    var expect_outage_ms: u32 = 0;
    var skip_revoke = false;
    var expect_fail_connect = false;
    var expect_unapproved = false;
    var label: []const u8 = "default";

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--identity") and i + 1 < args.len) {
            i += 1;
            id_path = try arena.dupeSentinel(u8, args[i], 0);
        } else if (std.mem.eql(u8, a, "--ticket") and i + 1 < args.len) {
            i += 1;
            ticket_str = args[i];
        } else if (std.mem.eql(u8, a, "--peer") and i + 1 < args.len) {
            i += 1;
            peer_hex = args[i];
        } else if (std.mem.eql(u8, a, "--iface") and i + 1 < args.len) {
            i += 1;
            iface = args[i];
        } else if (std.mem.eql(u8, a, "--relay-only")) {
            relay_only = true;
        } else if (std.mem.eql(u8, a, "--direct-only")) {
            direct_only = true;
        } else if (std.mem.eql(u8, a, "--relay-addr") and i + 1 < args.len) {
            i += 1;
            relay_addr = try parseIpPort(args[i]);
        } else if (std.mem.eql(u8, a, "--relay-ca") and i + 1 < args.len) {
            i += 1;
            relay_ca = try arena.dupeSentinel(u8, args[i], 0);
        } else if (std.mem.eql(u8, a, "--relay-sni") and i + 1 < args.len) {
            i += 1;
            relay_sni = try arena.dupeSentinel(u8, args[i], 0);
        } else if (std.mem.eql(u8, a, "--relay-logical") and i + 1 < args.len) {
            i += 1;
            relay_logical = try parseIpPort(args[i]);
        } else if (std.mem.eql(u8, a, "--forbidden-trap") and i + 1 < args.len) {
            i += 1;
            forbidden_trap = try parseIpPort(args[i]);
        } else if (std.mem.eql(u8, a, "--echo-count") and i + 1 < args.len) {
            i += 1;
            echo_count = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, a, "--stall-echo-count") and i + 1 < args.len) {
            i += 1;
            stall_echo_count = try std.fmt.parseInt(usize, args[i], 10);
        } else if (std.mem.eql(u8, a, "--stall-ms") and i + 1 < args.len) {
            i += 1;
            stall_ms = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, a, "--expect-outage-ms") and i + 1 < args.len) {
            i += 1;
            expect_outage_ms = try std.fmt.parseInt(u32, args[i], 10);
        } else if (std.mem.eql(u8, a, "--skip-revoke")) {
            skip_revoke = true;
        } else if (std.mem.eql(u8, a, "--expect-fail-connect")) {
            expect_fail_connect = true;
        } else if (std.mem.eql(u8, a, "--expect-unapproved")) {
            expect_unapproved = true;
        } else if (std.mem.eql(u8, a, "--label") and i + 1 < args.len) {
            i += 1;
            label = args[i];
        } else {
            return error.InvalidArguments;
        }
    }

    const target_pa: net.PeerAddress = if (ticket_str) |t|
        try net.PeerAddress.decode(t)
    else if (peer_hex) |ph|
        net.PeerAddress.fromPeerId(try parsePeerIdHex(ph))
    else
        return error.MissingTarget;

    const id = if (id_path) |p|
        try net.Identity.fromSeed(try readSeedFile(p))
    else
        net.Identity.generate(io);

    const fd_before = countOpenFds();

    var ep = try net.Endpoint.initWithRuntime(.{ .io = io, .allocator = gpa }, .{
        .identity = id,
        .path_policy = .{
            .allow_direct = !relay_only,
            .allow_relay = !direct_only,
            .required_interface = iface,
        },
        .limits = .{
            .max_workers = 16,
            .max_connections = 16,
            .max_connections_per_peer = 16,
        },
    });
    defer ep.deinit();

    if (relay_addr) |raddr| {
        try ep.attachRelay(.{
            .address = raddr,
            .server_name = relay_sni,
            .ca_file = relay_ca,
            .path = "/relay",
            .timeout_ms = 3000,
            .reconnect = .{
                .initial_ms = 80,
                .max_ms = 300,
                .max_attempts = 40,
            },
        }, .{
            .remote = target_pa.peer_id,
            .logical = relay_logical,
            .role = .dialer,
            .initial = .relay,
        });
    }

    // Forbidden-egress negative control (runs BEFORE expect_fail_connect and before live session).
    // Uses a distinct dummy PeerId so Relay-only mode cannot fall back to the live target over Relay.
    if (forbidden_trap) |trap| {
        const dummy_peer: net.PeerId = .{ .bytes = @splat(0xE4) };
        var trap_pa = net.PeerAddress.fromPeerId(dummy_peer);
        try trap_pa.addDirect(trap, null);
        if (ep.connectAddressWithOptions(trap_pa, alpn_ctrl, .{ .timeout_ms = 300 })) |u| {
            var c = u;
            c.close();
            return error.UnexpectedForbiddenTrapConnect;
        } else |_| {}
    }

    // Optional negative-control mode: unapproved peer must never receive a verified service reply (RFC-0003).
    if (expect_unapproved) {
        var observed: []const u8 = "connect_rejected";
        if (ep.connectAddressWithOptions(target_pa, alpn_ctrl, .{ .timeout_ms = 1200 })) |u| {
            var c = u;
            defer c.close();
            if (c.openStreamWithOptions(.{ .class = .interactive })) |s_u| {
                var s = s_u;
                defer s.close();
                sendCtrlReq(&s, .ping, 1, 0, "rogue", .{ .timeout_ms = 600 }) catch |err| {
                    observed = @errorName(err);
                };
                if (recvCtrlReply(&s, .{ .timeout_ms = 800 })) |_| {
                    return error.UnapprovedPeerReceivedReply;
                } else |err| {
                    observed = @errorName(err);
                }
            } else |err| {
                observed = @errorName(err);
            }
        } else |err| {
            observed = @errorName(err);
        }
        ep.shutdown();
        const neg_snap = ep.budgetSnapshot();
        ep.deinit();
        if (neg_snap.active_connections != 0 or neg_snap.active_streams != 0 or neg_snap.queued_bytes != 0 or neg_snap.active_workers != 0 or neg_snap.active_timers != 0) {
            return error.ClientBudgetLeak;
        }
        std.debug.print("E4_NEG_PASS label={s} err={s}\n", .{ label, observed });
        return;
    }

    // Optional negative-control mode: expect connect to target to FAIL cleanly (e.g. wrong/missing interface).
    if (expect_fail_connect) {
        if (ep.connectAddressWithOptions(target_pa, alpn_ctrl, .{ .timeout_ms = 600 })) |u| {
            var c = u;
            c.close();
            return error.UnexpectedConnectSuccess;
        } else |err| {
            ep.shutdown();
            const neg_snap = ep.budgetSnapshot();
            ep.deinit();
            if (neg_snap.active_connections != 0 or neg_snap.active_streams != 0 or neg_snap.queued_bytes != 0 or neg_snap.active_workers != 0 or neg_snap.active_timers != 0) {
                return error.ClientBudgetLeak;
            }
            std.debug.print("E4_NEG_PASS label={s} err={s}\n", .{ label, @errorName(err) });
            return;
        }
    }

    // Phase 1: Cold start to first verified reply!
    const t_cold0 = std.Io.Clock.awake.now(io).nanoseconds;
    var ctrl_conn = try ep.connectAddressWithOptions(target_pa, alpn_ctrl, .{ .timeout_ms = 5000 });
    defer ctrl_conn.close();
    var ctrl_st = try ctrl_conn.openStreamWithOptions(.{ .class = .interactive });
    defer ctrl_st.close();

    var seq: u32 = 1;
    try sendCtrlReq(&ctrl_st, .ping, seq, 0, "cold", io_timeout);
    const r0 = try recvCtrlReply(&ctrl_st, io_timeout);
    if (r0.seq != seq or r0.status != 1) return error.ColdPingFailed;
    const cold_start_us: u64 = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t_cold0, 1000));
    const path_st = ctrl_conn.pathStatus() orelse return error.MissingPathStatus;

    // Phase 2: Sustained Bulk + Active-Overlap Echoes + Stalled-Reader Coexistence!
    var bulk_conn = try ep.connectAddressWithOptions(target_pa, alpn_bulk, .{ .timeout_ms = 5000 });
    defer bulk_conn.close();
    var bulk_st = try bulk_conn.openStreamWithOptions(.{ .class = .bulk });
    defer bulk_st.close();

    var bulk_stop = std.atomic.Value(bool).init(false);
    var bulk_writer_active = std.atomic.Value(bool).init(false);
    var bulk_sent_bytes = std.atomic.Value(u64).init(0);
    var bulk_writer_err: ?anyerror = null;

    var bulk_grp: std.Io.Group = .init;
    defer bulk_grp.cancel(io);

    const t_bulk_start = std.Io.Clock.awake.now(io).nanoseconds;
    try bulk_grp.concurrent(io, struct {
        fn writer(
            w_io: std.Io,
            st: *net.Stream,
            stop_flag: *std.atomic.Value(bool),
            active_flag: *std.atomic.Value(bool),
            sent_out: *std.atomic.Value(u64),
            err_slot: *?anyerror,
        ) void {
            var chunk: [16 * 1024]u8 = undefined;
            var offset: u64 = 0;
            const max_bytes: u64 = 512 * 1024 * 1024;
            const max_dl = std.Io.Clock.awake.now(w_io).nanoseconds + 15 * std.time.ns_per_s;
            active_flag.store(true, .release);
            defer active_flag.store(false, .release);

            while (!stop_flag.load(.acquire) and offset < max_bytes and std.Io.Clock.awake.now(w_io).nanoseconds < max_dl) {
                for (&chunk, 0..) |*b, idx| {
                    b.* = bulkPatternByte(offset + idx);
                }
                const n = st.writeWithOptions(&chunk, .{ .timeout_ms = 200 }) catch |err| switch (err) {
                    error.DeadlineExceeded => continue,
                    else => {
                        err_slot.* = err;
                        return;
                    },
                };
                offset += n;
                sent_out.store(offset, .release);
            }
            st.finishWrite() catch |err| {
                err_slot.* = err;
            };
        }
    }.writer, .{ io, &bulk_st, &bulk_stop, &bulk_writer_active, &bulk_sent_bytes, &bulk_writer_err });

    // Wait until host confirms real bulk progress (`bulk_rx_bytes > 0`) before sampling overlap!
    const wait_bulk_dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    var start_host_rx: u64 = 0;
    while (start_host_rx == 0 and std.Io.Clock.awake.now(io).nanoseconds < wait_bulk_dl) {
        seq += 1;
        try sendCtrlReq(&ctrl_st, .ping, seq, 0, "warm", io_timeout);
        const rw = try recvCtrlReply(&ctrl_st, io_timeout);
        start_host_rx = rw.bulk_rx_bytes;
        if (start_host_rx == 0) try io.sleep(.fromMilliseconds(5), .awake);
    }
    if (start_host_rx == 0) return error.BulkNeverProgressed;

    // 2A: Active bulk overlap echo samples
    const active_rtts = try arena.alloc(u64, echo_count);
    var overlap_samples: usize = 0;
    var prev_host_rx = start_host_rx;
    for (0..echo_count) |idx| {
        const w_active_before = bulk_writer_active.load(.acquire);
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        seq += 1;
        try sendCtrlReq(&ctrl_st, .ping, seq, @intCast(idx), "active", io_timeout);
        const rep = try recvCtrlReply(&ctrl_st, io_timeout);
        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        if (rep.seq != seq or rep.status != 1) return error.ActiveEchoFailed;
        active_rtts[idx] = @intCast(@divTrunc(t1 - t0, 1000));
        if (w_active_before and bulk_writer_active.load(.acquire)) {
            overlap_samples += 1;
        }
        prev_host_rx = rep.bulk_rx_bytes;
    }
    const overlap_host_advance = prev_host_rx - start_host_rx;
    if (overlap_samples == 0 or overlap_host_advance == 0) return error.NoRealBulkOverlap;

    // 2B: Stalled bulk reader coexistence!
    seq += 1;
    try sendCtrlReq(&ctrl_st, .stall_bulk, seq, stall_ms, "", io_timeout);
    const rep_stall = try recvCtrlReply(&ctrl_st, io_timeout);
    if (rep_stall.seq != seq) return error.StallCmdFailed;
    try io.sleep(.fromMilliseconds(60), .awake); // let bulk writer hit real backpressure

    const stall_rtts = try arena.alloc(u64, stall_echo_count);
    for (0..stall_echo_count) |idx| {
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        seq += 1;
        try sendCtrlReq(&ctrl_st, .ping, seq, @intCast(idx), "stall", io_timeout);
        const rep = try recvCtrlReply(&ctrl_st, io_timeout);
        const t1 = std.Io.Clock.awake.now(io).nanoseconds;
        if (rep.seq != seq or rep.status != 1) return error.StallEchoFailed;
        stall_rtts[idx] = @intCast(@divTrunc(t1 - t0, 1000));
    }

    // Resume bulk reader, stop writer cleanly, verify exact byte-for-byte integrity on Host!
    seq += 1;
    try sendCtrlReq(&ctrl_st, .resume_bulk, seq, 0, "", io_timeout);
    _ = try recvCtrlReply(&ctrl_st, io_timeout);
    bulk_stop.store(true, .release);
    try bulk_grp.await(io);
    if (bulk_writer_err) |e| return e;
    const t_bulk_end = std.Io.Clock.awake.now(io).nanoseconds;

    seq += 1;
    try sendCtrlReq(&ctrl_st, .wait_bulk_done, seq, 0, "", io_timeout);
    const rep_done = try recvCtrlReply(&ctrl_st, io_timeout);
    const total_sent = bulk_sent_bytes.load(.acquire);
    if (rep_done.status != 1 or rep_done.bulk_rx_bytes != total_sent) return error.BulkIntegrityMismatch;
    const bulk_elapsed_ms: f64 = @as(f64, @floatFromInt(@max(@divTrunc(t_bulk_end - t_bulk_start, std.time.ns_per_ms), 1)));
    const bulk_mib_s: f64 = (@as(f64, @floatFromInt(total_sent)) / (1024.0 * 1024.0)) / (bulk_elapsed_ms / 1000.0);

    bulk_st.close();
    bulk_conn.close();

    // Phase 3: Explicit CancelToken cancellation under parked read + sibling continuity!
    var cancel_us: u64 = 0;
    {
        var parked = try ctrl_conn.openStreamWithOptions(.{ .class = .interactive });
        defer parked.close();
        var tok = net.CancelToken{};
        var cancel_grp: std.Io.Group = .init;
        defer cancel_grp.cancel(io);
        var cancel_t0 = std.atomic.Value(i64).init(0);
        try cancel_grp.concurrent(io, struct {
            fn trigger(c_io: std.Io, ct: *net.CancelToken, t0_out: *std.atomic.Value(i64)) void {
                c_io.sleep(.fromMilliseconds(25), .awake) catch return;
                t0_out.store(@intCast(std.Io.Clock.awake.now(c_io).nanoseconds), .release);
                ct.cancel();
            }
        }.trigger, .{ io, &tok, &cancel_t0 });

        var dummy: [16]u8 = undefined;
        if (parked.readWithOptions(&dummy, .{ .timeout_ms = 3000, .cancel = &tok })) |_| {
            return error.ExpectedCanceledRead;
        } else |err| {
            if (err != error.Canceled) return err;
        }
        const t_done: i64 = @intCast(std.Io.Clock.awake.now(io).nanoseconds);
        try cancel_grp.await(io);
        const t0_c = cancel_t0.load(.acquire);
        cancel_us = @intCast(@divTrunc(@max(t_done - t0_c, 0), 1000));

        // Prove sibling control stream is completely healthy after cancel!
        seq += 1;
        try sendCtrlReq(&ctrl_st, .ping, seq, 0, "post-cancel", io_timeout);
        const rc = try recvCtrlReply(&ctrl_st, io_timeout);
        if (rc.seq != seq or rc.status != 1) return error.PostCancelPingFailed;
    }

    // Phase 4: Dual-side `networkChanged()` & wakeup continuity!
    const t_nc0 = std.Io.Clock.awake.now(io).nanoseconds;
    ep.networkChanged();
    seq += 1;
    try sendCtrlReq(&ctrl_st, .host_net_change, seq, 0, "", io_timeout);
    const r_nc = try recvCtrlReply(&ctrl_st, io_timeout);
    if (r_nc.seq != seq or r_nc.status != 1) return error.NetChangePingFailed;
    const net_change_us: u64 = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t_nc0, 1000));

    // Phase 5 (optional): Real outage & recovery measurement (Relay restart or kernel link del/add)!
    var outage_interrupt_ms: i64 = -1;
    if (expect_outage_ms > 0) {
        try std.Io.File.stdout().writeStreamingAll(io, "E4_OUTAGE_READY\n");
        const outage_dl = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, expect_outage_ms) * std.time.ns_per_ms;
        // Wait for live stream/connection to observe real ConnectionLost (also react to SIGUSR1 networkChanged).
        var seen_usr1 = g_sigusr1_count.load(.acquire);
        var t_lost_ns: i96 = 0;
        var probe_buf: [14]u8 = undefined;
        while (true) {
            const cur_u = g_sigusr1_count.load(.acquire);
            if (cur_u != seen_usr1) {
                seen_usr1 = cur_u;
                ep.networkChanged();
            }
            if (ctrl_st.readWithOptions(&probe_buf, .{ .timeout_ms = 100 })) |_| {
                return error.UnexpectedDataDuringOutage;
            } else |err| switch (err) {
                error.DeadlineExceeded => {
                    if (std.Io.Clock.awake.now(io).nanoseconds >= outage_dl) return error.OutageNotObserved;
                    continue;
                },
                error.ConnectionLost, error.ConnectionClosed, error.StreamReset => {
                    t_lost_ns = std.Io.Clock.awake.now(io).nanoseconds;
                    break;
                },
                else => return err,
            }
        }
        // Old handle must be closed; close locally and dial a brand-new connection until recovery succeeds!
        ctrl_st.close();
        ctrl_conn.close();

        var recovered_conn: ?net.Connection = null;
        while (std.Io.Clock.awake.now(io).nanoseconds < outage_dl) {
            const cur_u = g_sigusr1_count.load(.acquire);
            if (cur_u != seen_usr1) {
                seen_usr1 = cur_u;
                ep.networkChanged();
            }
            if (ep.connectAddressWithOptions(target_pa, alpn_ctrl, .{ .timeout_ms = 500 })) |c_new| {
                recovered_conn = c_new;
                break;
            } else |_| {
                try io.sleep(.fromMilliseconds(60), .awake);
            }
        }
        ctrl_conn = recovered_conn orelse return error.OutageRecoveryTimeout;
        ctrl_st = try ctrl_conn.openStreamWithOptions(.{ .class = .interactive });
        seq += 1;
        try sendCtrlReq(&ctrl_st, .ping, seq, 0, "post-outage", io_timeout);
        const r_rec = try recvCtrlReply(&ctrl_st, io_timeout);
        if (r_rec.seq != seq or r_rec.status != 1) return error.PostOutagePingFailed;
        outage_interrupt_ms = @intCast(@divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t_lost_ns, std.time.ns_per_ms));
    }

    // Phase 6: Revocation (or clean shutdown if --skip-revoke)!
    var revoke_enforced = false;
    if (!skip_revoke) {
        try sendCtrlReq(&ctrl_st, .host_revoke_me, seq + 1, 0, "", io_timeout);
        // Active control stream MUST NOT yield any further verified service reply after Host revocation
        // (either closed immediately via CONNECTION_CLOSE, or silent after Host drops the revoked route).
        try io.sleep(.fromMilliseconds(100), .awake);
        sendCtrlReq(&ctrl_st, .ping, seq + 2, 0, "post-revoke-same-stream", .{ .timeout_ms = 500 }) catch {};
        if (recvCtrlReply(&ctrl_st, .{ .timeout_ms = 1000 })) |_| {
            return error.ExpectedRevokeTermination;
        } else |err| switch (err) {
            error.ConnectionLost, error.ConnectionClosed, error.StreamReset, error.PeerRevoked, error.DeadlineExceeded => {},
            else => return err,
        }
        ctrl_st.close();
        ctrl_conn.close();

        // RFC-0003 §3.2: Fresh dial after revocation MUST NEVER obtain a verified service reply!
        if (ep.connectAddressWithOptions(target_pa, alpn_ctrl, .{ .timeout_ms = 1000 })) |c_after| {
            var ca = c_after;
            defer ca.close();
            if (ca.openStream()) |s_after| {
                var sa = s_after;
                defer sa.close();
                sendCtrlReq(&sa, .ping, 9999, 0, "revoked", .{ .timeout_ms = 500 }) catch {};
                if (recvCtrlReply(&sa, .{ .timeout_ms = 600 })) |_| {
                    return error.RevokedClientReceivedVerifiedReply;
                } else |_| {}
            } else |_| {}
        } else |_| {}
        revoke_enforced = true;
    } else {
        seq += 1;
        try sendCtrlReq(&ctrl_st, .shutdown, seq, 0, "", io_timeout);
        _ = recvCtrlReply(&ctrl_st, .{ .timeout_ms = 1000 }) catch {};
        ctrl_st.close();
        ctrl_conn.close();
    }

    std.mem.sort(u64, active_rtts, {}, std.sort.asc(u64));
    std.mem.sort(u64, stall_rtts, {}, std.sort.asc(u64));

    ep.shutdown();
    const snap = ep.budgetSnapshot();
    ep.deinit();
    const fd_after = countOpenFds();
    const fd_delta: i64 = if (fd_before != null and fd_after != null)
        @as(i64, @intCast(fd_after.?)) - @as(i64, @intCast(fd_before.?))
    else
        0;

    std.debug.print(
        "E4_PASS label={s} os={s} arch={s} path={s} cold_us={d} active_p50/p95/p99_us={d}/{d}/{d} overlap={d}/{d} overlap_rx_kib={d} stalled_p50/p95/p99_us={d}/{d}/{d} bulk_mib={d:.2} bulk_mib_s={d:.2} cancel_us={d} net_change_us={d} outage_ms={d} revoke_ok={any} final_c/s/q/w/t={d}/{d}/{d}/{d}/{d} fd_delta={d} max_rss_kib={d}\n",
        .{
            label,
            @tagName(builtin.os.tag),
            @tagName(builtin.cpu.arch),
            @tagName(path_st.active),
            cold_start_us,
            percentileUs(active_rtts, 50),
            percentileUs(active_rtts, 95),
            percentileUs(active_rtts, 99),
            overlap_samples,
            echo_count,
            overlap_host_advance / 1024,
            percentileUs(stall_rtts, 50),
            percentileUs(stall_rtts, 95),
            percentileUs(stall_rtts, 99),
            @as(f64, @floatFromInt(total_sent)) / (1024.0 * 1024.0),
            bulk_mib_s,
            cancel_us,
            net_change_us,
            outage_interrupt_ms,
            revoke_enforced,
            snap.active_connections,
            snap.active_streams,
            snap.queued_bytes,
            snap.active_workers,
            snap.active_timers,
            fd_delta,
            maxRssKib(),
        },
    );
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_workers != 0 or snap.active_timers != 0) {
        return error.ClientBudgetLeak;
    }
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2) {
        std.debug.print("Usage: exp-e4-accept <gen-id|host|client> [options]\n", .{});
        return error.InvalidArguments;
    }
    const sub = args[1];
    if (std.mem.eql(u8, sub, "gen-id")) {
        try runGenId(init.io, init.arena.allocator(), args[2..]);
    } else if (std.mem.eql(u8, sub, "host")) {
        try runHost(init.io, init.gpa, init.arena.allocator(), args[2..]);
    } else if (std.mem.eql(u8, sub, "client")) {
        try runClient(init.io, init.gpa, init.arena.allocator(), args[2..]);
    } else {
        return error.UnknownSubcommand;
    }
}
