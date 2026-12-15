// Stage 5F Batch 3: Multi-Process Controlled Weak-Network Impairment & Concurrent Stress Peer.
//
// Reuses:
//   - Stage 4C deterministic user-space `ImpairmentCore` (`experiments/impairment.zig`)
//   - Stage 4D loopback STUN + host-stripped `typ srflx` proxy pattern (`ImpairedIceMapper`)
//   - Stage 5F `octoii-relay.draft2` multi-process shared device identity
//
// Strictly loopback-only (`127.0.0.1`). Never touches WAN, public STUN, OS network
// settings, or private keys in logs.
const std = @import("std");
const net = @import("octoii_net");
const imp = @import("impairment");
const IpAddress = std.Io.net.IpAddress;

const io_timeout = net.IoOptions{ .timeout_ms = 6_000 };
const stun_magic_cookie: u32 = 0x2112A442;
const stun_magic_bytes: [4]u8 = .{ 0x21, 0x12, 0xA4, 0x42 };

// Probe tuning for impaired links (up to 40 ms OWD / 80 ms RTT + jitter/loss)
// while detecting MTU drops (<1200 B) and blackholes in ~500-900 ms.
const impaired_checks = net.AutoPathConfig{
    .interval_ms = 220,
    .timeout_ms = 200,
    .min_dwell_ms = 400,
    .promote_after = 2,
    .fail_after = 2,
};

fn seedFromByte(b: u8) !net.Identity {
    return net.Identity.fromSeed(@splat(b));
}

fn parseSeedByte(s: []const u8) !u8 {
    return std.fmt.parseInt(u8, s, 0);
}

fn writeStdout(io: std.Io, line: []const u8) !void {
    const stdout_file = std.Io.File.stdout();
    var off: usize = 0;
    while (off < line.len) {
        const n = try stdout_file.writeStreaming(io, "", &.{line[off..]}, 1);
        if (n == 0) return error.WriteFailed;
        off += n;
    }
}

fn printStdout(io: std.Io, comptime fmt: []const u8, args: anytype) !void {
    var buf: [1024]u8 = undefined;
    const s = try std.fmt.bufPrint(&buf, fmt, args);
    try writeStdout(io, s);
}

fn readStdinLine(io: std.Io, buf: []u8) !?[]const u8 {
    const stdin_file = std.Io.File.stdin();
    var len: usize = 0;
    while (len < buf.len) {
        var one: [1]u8 = undefined;
        const n = stdin_file.readStreaming(io, &.{&one}) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        if (n == 0) break;
        if (one[0] == '\n') return std.mem.trimEnd(u8, buf[0..len], "\r");
        buf[len] = one[0];
        len += 1;
    }
    if (len == 0) return null;
    return std.mem.trimEnd(u8, buf[0..len], "\r");
}

fn remainingMs(io: std.Io, deadline_ns: i96) !u32 {
    const now = std.Io.Clock.awake.now(io).nanoseconds;
    if (now >= deadline_ns) return error.DeadlineExceeded;
    const rem_ms = @divTrunc(deadline_ns - now + std.time.ns_per_ms - 1, std.time.ns_per_ms);
    return @intCast(@max(@as(i96, 1), @min(rem_ms, 60_000)));
}

fn readExactDeadline(io: std.Io, stream: *net.Stream, dst: []u8, deadline_ns: i96) !void {
    var got: usize = 0;
    while (got < dst.len) {
        const rem = try remainingMs(io, deadline_ns);
        const n = try stream.readWithOptions(dst[got..], .{ .timeout_ms = rem });
        if (n == 0) return error.UnexpectedEof;
        got += n;
    }
}

fn readLineDeadline(io: std.Io, stream: *net.Stream, buf: []u8, deadline_ns: i96) !?[]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        const rem = try remainingMs(io, deadline_ns);
        var one: [1]u8 = undefined;
        const n = try stream.readWithOptions(&one, .{ .timeout_ms = rem });
        if (n == 0) {
            if (len == 0) return null;
            return buf[0..len];
        }
        if (one[0] == '\n') return buf[0..len];
        buf[len] = one[0];
        len += 1;
    }
    return error.LineTooLong;
}

fn readLineIdleSafe(conn: *const net.Connection, stream: *net.Stream, buf: []u8) !?[]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        var one: [1]u8 = undefined;
        const n = stream.readWithOptions(&one, .{ .timeout_ms = 200 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (conn.isClosed()) return error.ConnectionLost;
                continue;
            },
            else => return err,
        };
        if (n == 0) {
            if (len == 0) return null;
            return buf[0..len];
        }
        if (one[0] == '\n') return buf[0..len];
        buf[len] = one[0];
        len += 1;
    }
    return error.LineTooLong;
}

fn readControlRecord(io: std.Io, stream: *net.Stream, payload_buf: []u8, deadline_ns: i96) !struct { ver: u8, typ: u8, len: u16 } {
    var hdr: [4]u8 = undefined;
    try readExactDeadline(io, stream, &hdr, deadline_ns);
    const len = std.mem.readInt(u16, hdr[2..4], .big);
    if (len > payload_buf.len) return error.RecordTooLarge;
    if (len > 0) try readExactDeadline(io, stream, payload_buf[0..len], deadline_ns);
    return .{ .ver = hdr[0], .typ = hdr[1], .len = len };
}

fn writeControlRecord(io: std.Io, stream: *net.Stream, ver: u8, typ: u8, payload: []const u8, deadline_ns: i96) !void {
    var hdr: [4]u8 = .{ ver, typ, 0, 0 };
    std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
    try stream.writeAllWithOptions(&hdr, .{ .timeout_ms = try remainingMs(io, deadline_ns) });
    if (payload.len > 0) {
        try stream.writeAllWithOptions(payload, .{ .timeout_ms = try remainingMs(io, deadline_ns) });
    }
}

fn stripHostCandidates(raw: []const u8, out: []u8) ![]const u8 {
    var pos: usize = 0;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = std.mem.trimEnd(u8, line_raw, "\r");
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "a=candidate:") and std.mem.indexOf(u8, line, " typ host") != null) {
            continue;
        }
        if (pos + line.len + 2 > out.len) return error.BufferTooSmall;
        @memcpy(out[pos .. pos + line.len], line);
        pos += line.len;
        out[pos] = '\r';
        out[pos + 1] = '\n';
        pos += 2;
    }
    return out[0..pos];
}

fn patternByte(offset: usize) u8 {
    return @truncate((offset *% 31 +% 17) & 0xff);
}

fn percentileUs(sorted: []const u64, pct: usize) u64 {
    if (sorted.len == 0) return 0;
    const rank = (sorted.len * pct + 99) / 100;
    const idx = if (rank == 0) 0 else @min(rank - 1, sorted.len - 1);
    return sorted[idx];
}

// ============================================================================
// Standalone Loopback STUN + Impaired ICE Port-Mapping Proxy (Reusing 4C Core)
// ============================================================================

const WirePacketKind = enum { stun, probe, quic, other };

fn classifyWirePacket(data: []const u8) WirePacketKind {
    if (data.len == 0) return .other;
    if ((data[0] & 0xC0) == 0) {
        if (data.len == 1200 and std.mem.eql(u8, data[4..8], "OCP1")) return .probe;
        if (data.len >= 20 and std.mem.eql(u8, data[4..8], &stun_magic_bytes)) return .stun;
        return .other;
    }
    return .quic;
}

const DeliveryCounters = struct {
    c2s_quic: u64 = 0,
    s2c_quic: u64 = 0,
    c2s_probe: u64 = 0,
    s2c_probe: u64 = 0,
    c2s_stun: u64 = 0,
    s2c_stun: u64 = 0,
    send_errors: u64 = 0,
};

const LocalStunServer = struct {
    io: std.Io,
    alloc: std.mem.Allocator,
    sock: std.Io.net.Socket,
    stop_flag: std.atomic.Value(bool) = .init(false),
    worker: ?std.Io.Future(void) = null,

    fn start(io: std.Io, alloc: std.mem.Allocator) !*LocalStunServer {
        const self = try alloc.create(LocalStunServer);
        errdefer alloc.destroy(self);
        const sock = try (IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer sock.close(io);
        self.* = .{ .io = io, .alloc = alloc, .sock = sock };
        self.worker = try io.concurrent(LocalStunServer.runLoop, .{self});
        return self;
    }

    fn stopAndDeinit(self: *LocalStunServer) void {
        self.stop_flag.store(true, .release);
        if (self.worker) |*fut| {
            fut.await(self.io);
            self.worker = null;
        }
        self.sock.close(self.io);
        self.alloc.destroy(self);
    }

    fn runLoop(self: *LocalStunServer) void {
        var rx_buf: [2048]u8 = undefined;
        while (!self.stop_flag.load(.acquire)) {
            const msg = self.sock.receiveTimeout(self.io, &rx_buf, .{
                .duration = .{ .clock = .awake, .raw = .fromMilliseconds(10) },
            }) catch continue;
            if (msg.data.len < 20) continue;
            if (std.mem.readInt(u16, msg.data[0..2], .big) != 0x0001) continue;
            if (!std.mem.eql(u8, msg.data[4..8], &stun_magic_bytes)) continue;

            var resp: [32]u8 = @splat(0);
            std.mem.writeInt(u16, resp[0..2], 0x0101, .big);
            std.mem.writeInt(u16, resp[2..4], 12, .big);
            @memcpy(resp[4..8], &stun_magic_bytes);
            @memcpy(resp[8..20], msg.data[8..20]);
            std.mem.writeInt(u16, resp[20..22], 0x0020, .big);
            std.mem.writeInt(u16, resp[22..24], 8, .big);
            resp[25] = 0x01;
            const xport: u16 = msg.from.getPort() ^ @as(u16, @truncate(stun_magic_cookie >> 16));
            std.mem.writeInt(u16, resp[26..28], xport, .big);
            const v4 = msg.from.ip4;
            for (0..4) |i| resp[28 + i] = v4.bytes[i] ^ stun_magic_bytes[i];
            self.sock.send(self.io, &msg.from, &resp) catch {};
        }
    }
};

const ImpairedIceMapper = struct {
    io: std.Io,
    alloc: std.mem.Allocator,
    stun_server_addr: IpAddress,
    stun_in_a: std.Io.net.Socket,
    stun_in_b: std.Io.net.Socket,
    ext_a: std.Io.net.Socket,
    ext_b: std.Io.net.Socket,
    addr_mu: std.Io.Mutex = .init,
    host_a: ?IpAddress = null,
    host_b: ?IpAddress = null,
    core_mu: std.Io.Mutex = .init,
    core: *imp.ImpairmentCore,
    delivered: DeliveryCounters = .{},
    stop_flag: std.atomic.Value(bool) = .init(false),
    workers: std.Io.Group = .init,

    fn start(io: std.Io, alloc: std.mem.Allocator, stun_addr: IpAddress) !*ImpairedIceMapper {
        const self = try alloc.create(ImpairedIceMapper);
        errdefer alloc.destroy(self);
        const core = try imp.ImpairmentCore.init(alloc, .{
            .name = "mp-clean",
            .seed = 0x5f_b3_2026_0001,
            .ip_mtu = 1500,
        });
        errdefer core.deinit(alloc);
        const lo: IpAddress = .{ .ip4 = .loopback(0) };
        const s_a = try lo.bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer s_a.close(io);
        const s_b = try lo.bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer s_b.close(io);
        const e_a = try lo.bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer e_a.close(io);
        const e_b = try lo.bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer e_b.close(io);

        self.* = .{
            .io = io,
            .alloc = alloc,
            .stun_server_addr = stun_addr,
            .stun_in_a = s_a,
            .stun_in_b = s_b,
            .ext_a = e_a,
            .ext_b = e_b,
            .core = core,
        };
        try self.workers.concurrent(io, ImpairedIceMapper.runStunIn, .{ self, true });
        try self.workers.concurrent(io, ImpairedIceMapper.runStunIn, .{ self, false });
        try self.workers.concurrent(io, ImpairedIceMapper.runExt, .{ self, true });
        try self.workers.concurrent(io, ImpairedIceMapper.runExt, .{ self, false });
        try self.workers.concurrent(io, ImpairedIceMapper.runDeliveryPump, .{self});
        return self;
    }

    fn stopAndDeinit(self: *ImpairedIceMapper) void {
        self.stop_flag.store(true, .release);
        self.workers.await(self.io) catch {};
        self.stun_in_a.close(self.io);
        self.stun_in_b.close(self.io);
        self.ext_a.close(self.io);
        self.ext_b.close(self.io);
        self.core.deinit(self.alloc);
        self.alloc.destroy(self);
    }

    fn runStunIn(self: *ImpairedIceMapper, is_a: bool) void {
        var buf: [2048]u8 = undefined;
        const in_sock = if (is_a) self.stun_in_a else self.stun_in_b;
        const ext_sock = if (is_a) self.ext_a else self.ext_b;
        while (!self.stop_flag.load(.acquire)) {
            const msg = in_sock.receiveTimeout(self.io, &buf, .{
                .duration = .{ .clock = .awake, .raw = .fromMilliseconds(10) },
            }) catch continue;
            self.addr_mu.lockUncancelable(self.io);
            if (is_a) self.host_a = msg.from else self.host_b = msg.from;
            self.addr_mu.unlock(self.io);
            ext_sock.send(self.io, &self.stun_server_addr, msg.data) catch {};
        }
    }

    fn runExt(self: *ImpairedIceMapper, is_a: bool) void {
        var buf: [2048]u8 = undefined;
        const my_ext = if (is_a) self.ext_a else self.ext_b;
        const my_stun_in = if (is_a) self.stun_in_a else self.stun_in_b;
        while (!self.stop_flag.load(.acquire)) {
            const msg = my_ext.receiveTimeout(self.io, &buf, .{
                .duration = .{ .clock = .awake, .raw = .fromMilliseconds(10) },
            }) catch continue;
            if (IpAddress.eql(&msg.from, &self.stun_server_addr)) {
                self.addr_mu.lockUncancelable(self.io);
                const dest_opt = if (is_a) self.host_a else self.host_b;
                self.addr_mu.unlock(self.io);
                const dest = dest_opt orelse continue;
                my_stun_in.send(self.io, &dest, msg.data) catch {};
            } else {
                self.addr_mu.lockUncancelable(self.io);
                const dest_opt = if (is_a) self.host_a else self.host_b;
                self.addr_mu.unlock(self.io);
                const dest = dest_opt orelse continue;
                const dir: imp.Direction = if (is_a) .s2c else .c2s;
                const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                self.core_mu.lockUncancelable(self.io);
                _ = self.core.ingest(dir, now_ns, msg.data, dest);
                self.core_mu.unlock(self.io);
            }
        }
    }

    fn runDeliveryPump(self: *ImpairedIceMapper) void {
        var pkt_buf: [2048]u8 = undefined;
        while (!self.stop_flag.load(.acquire)) {
            var delivered_any = false;
            inline for ([_]imp.Direction{ .c2s, .s2c }) |dir| {
                while (true) {
                    const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                    var len: usize = 0;
                    var dest: IpAddress = .{ .ip4 = .loopback(0) };
                    {
                        self.core_mu.lockUncancelable(self.io);
                        defer self.core_mu.unlock(self.io);
                        if (self.core.popReady(dir, now_ns)) |slot| {
                            len = slot.len;
                            @memcpy(pkt_buf[0..len], slot.data[0..len]);
                            dest = slot.dest;
                        } else break;
                    }
                    const tx_sock = if (dir == .c2s) self.ext_a else self.ext_b;
                    const kind = classifyWirePacket(pkt_buf[0..len]);
                    if (tx_sock.send(self.io, &dest, pkt_buf[0..len])) |_| {
                        self.core_mu.lockUncancelable(self.io);
                        switch (kind) {
                            .quic => if (dir == .c2s) {
                                self.delivered.c2s_quic += 1;
                            } else {
                                self.delivered.s2c_quic += 1;
                            },
                            .probe => if (dir == .c2s) {
                                self.delivered.c2s_probe += 1;
                            } else {
                                self.delivered.s2c_probe += 1;
                            },
                            .stun => if (dir == .c2s) {
                                self.delivered.c2s_stun += 1;
                            } else {
                                self.delivered.s2c_stun += 1;
                            },
                            .other => {},
                        }
                        self.core_mu.unlock(self.io);
                    } else |_| {
                        self.core_mu.lockUncancelable(self.io);
                        self.delivered.send_errors += 1;
                        self.core_mu.unlock(self.io);
                    }
                    delivered_any = true;
                }
            }
            if (!delivered_any) {
                self.core_mu.lockUncancelable(self.io);
                const next_ns = self.core.nextDeliverNs();
                self.core_mu.unlock(self.io);
                const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
                const sleep_us: u64 = if (next_ns) |t| blk: {
                    if (t <= now_ns) break :blk 0;
                    const diff_us: u64 = @intCast(@divTrunc(t - now_ns, std.time.ns_per_us));
                    break :blk @min(diff_us, 1000);
                } else 1000;
                if (sleep_us > 0) self.io.sleep(.fromMicroseconds(@intCast(sleep_us)), .awake) catch {};
            }
        }
    }
};

fn runIceProxy(io: std.Io, alloc: std.mem.Allocator) !void {
    const stun = try LocalStunServer.start(io, alloc);
    defer stun.stopAndDeinit();
    const mapper = try ImpairedIceMapper.start(io, alloc, stun.sock.address);
    defer mapper.stopAndDeinit();

    try printStdout(io, "PROXY_READY {d} {d}\n", .{ mapper.stun_in_a.address.getPort(), mapper.stun_in_b.address.getPort() });

    var cmd_buf: [256]u8 = undefined;
    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.startsWith(u8, line, "SPEC ")) {
            // SPEC <delay_ms> <loss_ppm> <rate_bps> <ip_mtu> <blackhole_0_1>
            var it = std.mem.splitScalar(u8, line[5..], ' ');
            const delay_ms = try std.fmt.parseInt(u32, it.next() orelse return error.InvalidArgs, 10);
            const loss_ppm = try std.fmt.parseInt(u32, it.next() orelse return error.InvalidArgs, 10);
            const rate_bps = try std.fmt.parseInt(u64, it.next() orelse return error.InvalidArgs, 10);
            const ip_mtu = try std.fmt.parseInt(u16, it.next() orelse return error.InvalidArgs, 10);
            const bh = try std.fmt.parseInt(u8, it.next() orelse return error.InvalidArgs, 10);

            mapper.core_mu.lockUncancelable(io);
            mapper.core.spec.one_way_delay_ms = delay_ms;
            mapper.core.spec.loss_ppm = loss_ppm;
            mapper.core.spec.rate_bps = rate_bps;
            mapper.core.spec.ip_mtu = ip_mtu;
            mapper.core.blackhole = (bh != 0);
            mapper.core_mu.unlock(io);
            try printStdout(io, "SPEC_OK\n", .{});
        } else if (std.mem.eql(u8, line, "STATS")) {
            mapper.core_mu.lockUncancelable(io);
            const c = mapper.core.counters;
            const d = mapper.delivered;
            mapper.core_mu.unlock(io);
            try printStdout(
                io,
                "PROXY_STATS c2s_quic={d} s2c_quic={d} c2s_probe={d} s2c_probe={d} c2s_stun={d} s2c_stun={d} send_err={d} loss={d} qdrop={d} mtu_drop={d} bh_drop={d} paced={d} delayed={d}\n",
                .{
                    d.c2s_quic, d.s2c_quic, d.c2s_probe, d.s2c_probe, d.c2s_stun, d.s2c_stun, d.send_errors,
                    c.loss_dropped, c.queue_dropped, c.mtu_dropped, c.blackhole_dropped, c.rate_paced_packets, c.delayed_packets,
                },
            );
        } else if (std.mem.eql(u8, line, "QUIT")) {
            break;
        }
    }
}

// ============================================================================
// Server & Dialer Modes with Host-Stripped Signaling, Bulk Overlap & Stall
// ============================================================================

const AllowList = struct {
    peers: [2]net.PeerId,
    count: usize,
    fn admit(ctx: ?*anyopaque, peer: net.PeerId, _: []const u8) net.AdmissionDecision {
        const self: *const AllowList = @ptrCast(@alignCast(ctx.?));
        for (self.peers[0..self.count]) |p| if (p.eql(peer)) return .admit;
        return .deny;
    }
};

const ServerState = struct {
    bulk_unstall: std.Io.Event = .unset,
    bulk_rx_bytes: std.atomic.Value(usize) = .init(0),
    bulk_rx_active: std.atomic.Value(bool) = .init(false),
};

fn acceptStreamIdleSafe(conn: *net.Connection) !net.Stream {
    while (true) {
        return conn.acceptStreamWithOptions(.{ .timeout_ms = 200 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (conn.isClosed()) return error.ConnectionLost;
                continue;
            },
            else => return err,
        };
    }
}

fn handleImpairConn(io: std.Io, conn_in: net.Connection, srv_st: *ServerState) void {
    var conn = conn_in;
    defer conn.close();

    var st = acceptStreamIdleSafe(&conn) catch return;
    defer st.close();

    var line_buf: [512]u8 = undefined;
    while (true) {
        const maybe_line = readLineIdleSafe(&conn, &st, &line_buf) catch break;
        const line = maybe_line orelse break;

        if (std.mem.eql(u8, line, "PATH")) {
            var pbuf: [128]u8 = undefined;
            const resp = if (conn.pathStatus()) |ps|
                std.fmt.bufPrint(&pbuf, "SRV_PATH {s} {s} {d}\n", .{ @tagName(ps.active), @tagName(ps.reason), ps.switches }) catch break
            else
                "SRV_PATH none none 0\n";
            st.writeAllWithOptions(resp, io_timeout) catch break;
        } else if (std.mem.eql(u8, line, "DIRECT_ICE")) {
            // Pure loopback `typ host` ICE negotiation on a dedicated control stream.
            var ctrl = conn.acceptStreamWithOptions(.{ .timeout_ms = 5_000 }) catch |err| {
                var ebuf: [96]u8 = undefined;
                const s = std.fmt.bufPrint(&ebuf, "ICE_ERR {s}\n", .{@errorName(err)}) catch break;
                st.writeAllWithOptions(s, io_timeout) catch {};
                continue;
            };
            defer ctrl.close();
            if (conn.negotiateIce(&ctrl, .{ .timeout_ms = 6_000 })) |_| {
                st.writeAllWithOptions("ICE_OK\n", io_timeout) catch break;
            } else |err| {
                var ebuf: [96]u8 = undefined;
                const s = std.fmt.bufPrint(&ebuf, "ICE_ERR {s}\n", .{@errorName(err)}) catch break;
                st.writeAllWithOptions(s, io_timeout) catch break;
            }
        } else if (std.mem.eql(u8, line, "PROXY_ICE")) {
            // Two-process host-stripped ICE bridge so ONLY proxy-mapped `typ srflx`
            // candidates (`ext_a <-> ext_b`) are negotiated on this connection!
            const dl = std.Io.Clock.awake.now(io).nanoseconds + 8 * std.time.ns_per_s;
            var c_sig_srv = conn.acceptStreamWithOptions(.{ .timeout_ms = 5_000 }) catch break;
            defer c_sig_srv.close();

            var buf1: [4096]u8 = undefined;
            var buf2: [4096]u8 = undefined;
            var stripped: [4096]u8 = undefined;

            const req = readControlRecord(io, &c_sig_srv, &buf1, dl) catch break;
            if (req.typ != 1) break;
            st.writeAllWithOptions("FWD_REQ\n", io_timeout) catch break;

            var s_sig_srv = conn.acceptStreamWithOptions(.{ .timeout_ms = 5_000 }) catch break;
            defer s_sig_srv.close();

            var srv_err: ?anyerror = null;
            var grp: std.Io.Group = .init;
            grp.concurrent(io, struct {
                fn run(c: *net.Connection, s: *net.Stream, out: *?anyerror) void {
                    c.negotiateIce(s, .{ .timeout_ms = 6_000 }) catch |e| {
                        out.* = e;
                    };
                }
            }.run, .{ &conn, &s_sig_srv, &srv_err }) catch break;

            // Read host-stripped OFFER from client bridge, deliver to client's `c_sig_srv`.
            const offer_hdr = (readLineDeadline(io, &st, &line_buf, dl) catch {
                grp.await(io) catch {};
                break;
            }) orelse {
                grp.await(io) catch {};
                break;
            };
            if (!std.mem.startsWith(u8, offer_hdr, "OFFER ")) {
                grp.await(io) catch {};
                break;
            }
            const offer_len = std.fmt.parseInt(usize, offer_hdr[6..], 10) catch {
                grp.await(io) catch {};
                break;
            };
            if (offer_len > buf1.len) {
                grp.await(io) catch {};
                break;
            }
            readExactDeadline(io, &st, buf1[0..offer_len], dl) catch {
                grp.await(io) catch {};
                break;
            };
            writeControlRecord(io, &c_sig_srv, 1, 2, buf1[0..offer_len], dl) catch {
                grp.await(io) catch {};
                break;
            };
            c_sig_srv.finishWrite() catch {};

            // Read client's ANSWER from `c_sig_srv`, strip `typ host`, send back over echo stream.
            const ans = readControlRecord(io, &c_sig_srv, &buf2, dl) catch {
                grp.await(io) catch {};
                break;
            };
            const ans_payload = if (ans.typ == 3)
                (stripHostCandidates(buf2[0..ans.len], &stripped) catch {
                    grp.await(io) catch {};
                    break;
                })
            else
                buf2[0..ans.len];
            var ahdr_buf: [64]u8 = undefined;
            const ahdr = std.fmt.bufPrint(&ahdr_buf, "ANSWER {d} {d}\n", .{ ans.typ, ans_payload.len }) catch {
                grp.await(io) catch {};
                break;
            };
            st.writeAllWithOptions(ahdr, io_timeout) catch {
                grp.await(io) catch {};
                break;
            };
            if (ans_payload.len > 0) {
                st.writeAllWithOptions(ans_payload, io_timeout) catch {
                    grp.await(io) catch {};
                    break;
                };
            }

            grp.await(io) catch {};
            if (srv_err) |e| {
                var ebuf: [96]u8 = undefined;
                const es = std.fmt.bufPrint(&ebuf, "ICE_ERR {s}\n", .{@errorName(e)}) catch break;
                st.writeAllWithOptions(es, io_timeout) catch break;
            } else {
                st.writeAllWithOptions("ICE_OK\n", io_timeout) catch break;
            }
        } else if (std.mem.eql(u8, line, "RESET_BULK_RX")) {
            srv_st.bulk_rx_bytes.store(0, .release);
            srv_st.bulk_rx_active.store(false, .release);
            st.writeAllWithOptions("BULK_RX_RESET\n", io_timeout) catch break;
        } else if (std.mem.startsWith(u8, line, "EB:")) {
            // Primary echo carrying live server-observed bulk RX progress & active flag.
            const rx_now = srv_st.bulk_rx_bytes.load(.acquire);
            const act_now: u8 = if (srv_st.bulk_rx_active.load(.acquire)) 1 else 0;
            var resp_buf: [560]u8 = undefined;
            const resp = std.fmt.bufPrint(&resp_buf, "EB_OK:{s}:{d}:{d}\n", .{ line[3..], rx_now, act_now }) catch break;
            st.writeAllWithOptions(resp, io_timeout) catch break;
        } else if (std.mem.eql(u8, line, "BULK_ACTIVE")) {
            // Drain deterministic bulk stream to exact EOF and verify every single byte,
            // updating server-side live receive counters as bytes arrive.
            srv_st.bulk_rx_active.store(true, .release);
            defer srv_st.bulk_rx_active.store(false, .release);
            var rx: [8192]u8 = undefined;
            var total: usize = 0;
            var ok = true;
            while (true) {
                const n = st.readWithOptions(&rx, .{ .timeout_ms = 10_000 }) catch {
                    ok = false;
                    break;
                };
                if (n == 0) break;
                for (rx[0..n]) |b| {
                    if (b != patternByte(total)) {
                        ok = false;
                        break;
                    }
                    total += 1;
                }
                srv_st.bulk_rx_bytes.store(total, .release);
                if (!ok) break;
            }
            var rbuf: [96]u8 = undefined;
            const resp = if (ok)
                std.fmt.bufPrint(&rbuf, "BULK_VERIFIED {d}\n", .{total}) catch break
            else
                "BULK_CORRUPT\n";
            st.writeAllWithOptions(resp, io_timeout) catch break;
            st.finishWrite() catch {};
            break;
        } else if (std.mem.eql(u8, line, "BULK_STALL")) {
            // Deliberately stop reading until client releases `bulk_unstall` via its primary stream!
            st.writeAllWithOptions("STALL_ARMED\n", io_timeout) catch break;
            srv_st.bulk_unstall.waitUncancelable(io);
            var rx: [8192]u8 = undefined;
            var total: usize = 0;
            var ok = true;
            while (true) {
                const n = st.readWithOptions(&rx, .{ .timeout_ms = 10_000 }) catch {
                    ok = false;
                    break;
                };
                if (n == 0) break;
                for (rx[0..n]) |b| {
                    if (b != patternByte(total)) {
                        ok = false;
                        break;
                    }
                    total += 1;
                }
                if (!ok) break;
            }
            var rbuf: [96]u8 = undefined;
            const resp = if (ok)
                std.fmt.bufPrint(&rbuf, "STALL_VERIFIED {d}\n", .{total}) catch break
            else
                "STALL_CORRUPT\n";
            st.writeAllWithOptions(resp, io_timeout) catch break;
            st.finishWrite() catch {};
            break;
        } else if (std.mem.eql(u8, line, "UNSTALL_BULK")) {
            srv_st.bulk_unstall.set(io);
            st.writeAllWithOptions("UNSTALLED\n", io_timeout) catch break;
        } else if (std.mem.eql(u8, line, "RESET_STALL")) {
            srv_st.bulk_unstall.reset();
            st.writeAllWithOptions("STALL_RESET\n", io_timeout) catch break;
        } else if (std.mem.eql(u8, line, "BARRIER")) {
            const dl = std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s;
            if (readLineDeadline(io, &st, &line_buf, dl) catch break) |_| break;
            st.writeAllWithOptions("BYE\n", io_timeout) catch break;
            st.finishWrite() catch {};
            break;
        } else {
            var resp_buf: [528]u8 = undefined;
            const resp = std.fmt.bufPrint(&resp_buf, "ECHO:{s}\n", .{line}) catch break;
            st.writeAllWithOptions(resp, io_timeout) catch break;
        }
    }

    while (true) {
        var extra = conn.acceptStreamWithOptions(.{ .timeout_ms = 200 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (conn.isClosed()) break;
                continue;
            },
            else => break,
        };
        extra.close();
    }
}

fn acceptImpairLoop(io: std.Io, ep: *net.Endpoint, alpn: []const u8, srv_st: *ServerState) void {
    var workers: std.Io.Group = .init;
    defer workers.cancel(io);
    while (true) {
        const conn = ep.acceptConnectionWithOptions(alpn, .{ .timeout_ms = 100 }) catch |err| switch (err) {
            error.DeadlineExceeded => continue,
            else => break,
        };
        workers.concurrent(io, handleImpairConn, .{ io, conn, srv_st }) catch {
            var c = conn;
            c.close();
        };
    }
}

fn runRelayServerImpair(io: std.Io, args: []const [:0]const u8) !void {
    const srv_id = try seedFromByte(try parseSeedByte(args[2]));
    const relay_port = try std.fmt.parseInt(u16, args[3], 10);
    const ca_file = args[4];
    const alpn = args[5];
    const dev_id = (try seedFromByte(try parseSeedByte(args[6]))).peerId();
    const unrel_id = (try seedFromByte(try parseSeedByte(args[7]))).peerId();
    const stun_port = try std.fmt.parseInt(u16, args[8], 10);

    var allow = AllowList{ .peers = .{ dev_id, unrel_id }, .count = 2 };
    var ep = try net.Endpoint.init(.{
        .identity = srv_id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{
            .max_workers = 32,
            .max_connections = 24,
            .max_connections_per_peer = 16,
            .max_timers = 64,
            .dial_timeout_ms = 5000,
        },
    });
    defer ep.deinit();

    try ep.registerProtocol(alpn, .{ .admission_fn = AllowList.admit, .admission_ctx = &allow });
    try ep.enrollPeer(dev_id, &.{.{ .address = .{ .ip4 = .loopback(11) } }});
    try ep.enrollPeer(unrel_id, &.{.{ .address = .{ .ip4 = .loopback(12) } }});

    const dev_ice = net.IceConfig{
        .loopback_family = .ip4,
        .checks = impaired_checks,
        .allow_srflx = stun_port != 0,
        .stun = if (stun_port != 0) .{ .server = .{ .ip4 = .loopback(stun_port) }, .gather_timeout_ms = 1500 } else null,
    };
    const unrel_ice = net.IceConfig{
        .loopback_family = .ip4,
        .checks = impaired_checks,
    };

    const cfg = net.RelayConfig{
        .address = .{ .ip4 = .loopback(relay_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
        .protocol = .draft2,
        .role = .listener,
        .reconnect = .{ .initial_ms = 40, .max_ms = 200, .max_attempts = 40 },
    };
    const peers = [_]net.RelayPeer{
        .{ .remote = dev_id, .listen_address = .{ .ip4 = .loopback(11) }, .dial_address = .{ .ip4 = .loopback(21) }, .initial = .relay, .ice = dev_ice },
        .{ .remote = unrel_id, .listen_address = .{ .ip4 = .loopback(12) }, .dial_address = .{ .ip4 = .loopback(22) }, .initial = .relay, .ice = unrel_ice },
    };
    try ep.attachRelayPeers(cfg, &peers);
    try printStdout(io, "READY\n", .{});

    var srv_st = ServerState{};
    var g: std.Io.Group = .init;
    try g.concurrent(io, acceptImpairLoop, .{ io, &ep, alpn, &srv_st });

    var cmd_buf: [256]u8 = undefined;
    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.eql(u8, line, "REVOKE_DEVICE")) {
            try ep.revokePeer(dev_id);
            try printStdout(io, "REVOKED\n", .{});
        } else if (std.mem.eql(u8, line, "BUDGET_TIMERS")) {
            const snap = ep.budgetSnapshot();
            try printStdout(io, "BUDGET_TIMERS conns={d} streams={d} queued={d} hs={d} timers={d}\n", .{
                snap.active_connections,
                snap.active_streams,
                snap.queued_bytes,
                snap.active_handshakes,
                snap.active_timers,
            });
        } else if (std.mem.eql(u8, line, "QUIT")) {
            srv_st.bulk_unstall.set(io);
            break;
        }
    }

    ep.shutdown();
    g.cancel(io);
    const snap = ep.budgetSnapshot();
    try printStdout(io, "FINAL_BUDGET conns={d} streams={d} queued={d} hs={d} timers={d}\n", .{
        snap.active_connections,
        snap.active_streams,
        snap.queued_bytes,
        snap.active_handshakes,
        snap.active_timers,
    });
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_handshakes != 0 or snap.active_timers != 0) {
        return error.BudgetLeak;
    }
}

fn echoRoundTrip(io: std.Io, stream: *net.Stream, tag: []const u8, seq: usize, timeout_ms: u32) !u64 {
    const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
    const dl = start_ns + @as(i96, timeout_ms) * std.time.ns_per_ms;
    var req_buf: [128]u8 = undefined;
    const req = try std.fmt.bufPrint(&req_buf, "{s}:rtt-{d}\n", .{ tag, seq });
    try stream.writeAllWithOptions(req, .{ .timeout_ms = try remainingMs(io, dl) });
    var rep_buf: [256]u8 = undefined;
    const reply = (try readLineDeadline(io, stream, &rep_buf, dl)) orelse return error.UnexpectedEof;
    var exp_buf: [144]u8 = undefined;
    const exp = try std.fmt.bufPrint(&exp_buf, "ECHO:{s}:rtt-{d}", .{ tag, seq });
    if (!std.mem.eql(u8, reply, exp)) return error.CrossTalk;
    const elapsed_ns = std.Io.Clock.awake.now(io).nanoseconds - start_ns;
    return @intCast(@max(@as(i96, 0), @divTrunc(elapsed_ns, std.time.ns_per_us)));
}

fn runRelayDialerImpair(io: std.Io, args: []const [:0]const u8) !void {
    const cli_id = try seedFromByte(try parseSeedByte(args[2]));
    const srv_id = (try seedFromByte(try parseSeedByte(args[3]))).peerId();
    const relay_port = try std.fmt.parseInt(u16, args[4], 10);
    const ca_file = args[5];
    const alpn = args[6];
    const tag = args[7];
    const stun_port = try std.fmt.parseInt(u16, args[8], 10);
    const expect_quota_fail = args.len > 9 and std.mem.eql(u8, args[9], "expect-quota");

    var ep = try net.Endpoint.init(.{
        .identity = cli_id,
        .limits = .{
            .max_workers = 16,
            .max_connections = 8,
            .max_connections_per_peer = 8,
            .max_timers = 32,
            .max_queued_bytes = 512 * 1024,
            .max_queued_bytes_per_stream = 256 * 1024,
        },
    });
    defer ep.deinit();

    const synth_addr = IpAddress{ .ip4 = .loopback(1) };
    try ep.enrollPeer(srv_id, &.{.{ .address = synth_addr }});
    const ice_cfg = net.IceConfig{
        .loopback_family = .ip4,
        .checks = impaired_checks,
        .allow_srflx = stun_port != 0,
        .stun = if (stun_port != 0) .{ .server = .{ .ip4 = .loopback(stun_port) }, .gather_timeout_ms = 1500 } else null,
    };

    const attach_res = ep.attachRelay(.{
        .address = .{ .ip4 = .loopback(relay_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
        .protocol = .draft2,
        .role = .dialer,
        .reconnect = if (expect_quota_fail) null else .{ .initial_ms = 40, .max_ms = 200, .max_attempts = 40 },
    }, .{
        .remote = srv_id,
        .logical = synth_addr,
        .role = .dialer,
        .initial = .relay,
        .ice = ice_cfg,
    });
    if (expect_quota_fail) {
        if (attach_res) |_| return error.ExpectedQuotaRejection else |err| {
            // Strictly require RelayUnavailable (HTTP 503 session quota exceeded);
            // TLS/auth/connect failures must NOT pass as quota rejection!
            if (err != error.RelayUnavailable) return err;
            try printStdout(io, "QUOTA_REJECTED RelayUnavailable\n", .{});
            return;
        }
    }
    try attach_res;

    var conn = try ep.connectWithOptions(srv_id, alpn, .{ .timeout_ms = 5_000 });
    var conn_open = true;
    defer if (conn_open) conn.close();

    var stream = try conn.openStreamWithOptions(.{ .class = .control });
    var stream_open = true;
    defer if (stream_open) stream.close();

    try printStdout(io, "CONNECTED\n", .{});

    var buf: [512]u8 = undefined;
    var cmd_buf: [256]u8 = undefined;
    var seq_counter: usize = 0;

    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.startsWith(u8, line, "ECHO ")) {
            const payload = line[5..];
            var req_buf: [512]u8 = undefined;
            const req = try std.fmt.bufPrint(&req_buf, "{s}:{s}\n", .{ tag, payload });
            const dl = std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s;
            stream.writeAllWithOptions(req, .{ .timeout_ms = remainingMs(io, dl) catch 1 }) catch |err| {
                try printStdout(io, "ECHO_ERR {s}\n", .{@errorName(err)});
                continue;
            };
            const maybe_reply = readLineDeadline(io, &stream, &buf, dl) catch |err| {
                try printStdout(io, "ECHO_ERR {s}\n", .{@errorName(err)});
                continue;
            };
            const reply = maybe_reply orelse {
                try printStdout(io, "ECHO_ERR EOF\n", .{});
                continue;
            };
            var exp_buf: [528]u8 = undefined;
            const expected = try std.fmt.bufPrint(&exp_buf, "ECHO:{s}:{s}", .{ tag, payload });
            if (!std.mem.eql(u8, reply, expected)) return error.CrossTalk;
            try printStdout(io, "ECHO_OK {s}\n", .{payload});
        } else if (std.mem.startsWith(u8, line, "ECHO_RTT ")) {
            var it = std.mem.splitScalar(u8, line[9..], ' ');
            const count = try std.fmt.parseInt(usize, it.next() orelse return error.InvalidArgs, 10);
            const tmo_ms = try std.fmt.parseInt(u32, it.next() orelse "2500", 10);
            var samples: [64]u64 = undefined;
            const capped = @min(count, samples.len);
            var ok_n: usize = 0;
            var to_n: usize = 0;
            for (0..capped) |_| {
                seq_counter += 1;
                if (echoRoundTrip(io, &stream, tag, seq_counter, tmo_ms)) |us| {
                    samples[ok_n] = us;
                    ok_n += 1;
                } else |err| switch (err) {
                    error.DeadlineExceeded => to_n += 1,
                    else => return err,
                }
            }
            std.mem.sort(u64, samples[0..ok_n], {}, std.sort.asc(u64));
            try printStdout(
                io,
                "RTT n={d} ok={d} to={d} p50={d} p95={d} p99={d} max={d}\n",
                .{
                    capped,
                    ok_n,
                    to_n,
                    percentileUs(samples[0..ok_n], 50),
                    percentileUs(samples[0..ok_n], 95),
                    percentileUs(samples[0..ok_n], 99),
                    percentileUs(samples[0..ok_n], 100),
                },
            );
        } else if (std.mem.eql(u8, line, "NEGOTIATE_DIRECT")) {
            try stream.writeAllWithOptions("DIRECT_ICE\n", io_timeout);
            var ctrl = try conn.openStream();
            defer ctrl.close();
            try conn.negotiateIce(&ctrl, .{ .timeout_ms = 6_000 });
            const dl = std.Io.Clock.awake.now(io).nanoseconds + 6 * std.time.ns_per_s;
            const srv_ack = (try readLineDeadline(io, &stream, &buf, dl)) orelse return error.UnexpectedEof;
            if (!std.mem.eql(u8, srv_ack, "ICE_OK")) return error.ServerIceFailed;
            var promoted = false;
            var sw: u64 = 0;
            for (0..250) |_| {
                if (conn.pathStatus()) |ps| {
                    if (ps.active == .direct) {
                        promoted = true;
                        sw = ps.switches;
                        break;
                    }
                }
                try io.sleep(.fromMilliseconds(20), .awake);
            }
            if (!promoted) return error.PromoteTimeout;
            try printStdout(io, "ICE_DIRECT {d}\n", .{sw});
        } else if (std.mem.eql(u8, line, "NEGOTIATE_PROXY")) {
            const dl = std.Io.Clock.awake.now(io).nanoseconds + 8 * std.time.ns_per_s;
            try stream.writeAllWithOptions("PROXY_ICE\n", io_timeout);
            var c_sig = try conn.openStream();
            defer c_sig.close();

            var cli_err: ?anyerror = null;
            var grp: std.Io.Group = .init;
            try grp.concurrent(io, struct {
                fn run(c: *net.Connection, s: *net.Stream, out: *?anyerror) void {
                    c.negotiateIce(s, .{ .timeout_ms = 6_000 }) catch |e| {
                        out.* = e;
                    };
                }
            }.run, .{ &conn, &c_sig, &cli_err });

            const fwd = (try readLineDeadline(io, &stream, &buf, dl)) orelse {
                grp.await(io) catch {};
                return error.UnexpectedEof;
            };
            if (!std.mem.eql(u8, fwd, "FWD_REQ")) {
                grp.await(io) catch {};
                return error.BadBridgeState;
            }

            var s_sig_cli = try conn.openStream();
            defer s_sig_cli.close();
            try writeControlRecord(io, &s_sig_cli, 1, 1, &.{}, dl);

            var buf1: [4096]u8 = undefined;
            var stripped: [4096]u8 = undefined;
            const offer = try readControlRecord(io, &s_sig_cli, &buf1, dl);
            const offer_payload = if (offer.typ == 2)
                try stripHostCandidates(buf1[0..offer.len], &stripped)
            else
                buf1[0..offer.len];

            var ohdr_buf: [64]u8 = undefined;
            const ohdr = try std.fmt.bufPrint(&ohdr_buf, "OFFER {d}\n", .{offer_payload.len});
            try stream.writeAllWithOptions(ohdr, io_timeout);
            if (offer_payload.len > 0) try stream.writeAllWithOptions(offer_payload, io_timeout);

            const ans_hdr = (try readLineDeadline(io, &stream, &buf, dl)) orelse return error.UnexpectedEof;
            if (!std.mem.startsWith(u8, ans_hdr, "ANSWER ")) return error.BadBridgeState;
            var ait = std.mem.splitScalar(u8, ans_hdr[7..], ' ');
            const ans_typ = try std.fmt.parseInt(u8, ait.next() orelse return error.BadBridgeState, 10);
            const ans_len = try std.fmt.parseInt(usize, ait.next() orelse return error.BadBridgeState, 10);
            if (ans_len > buf1.len) return error.RecordTooLarge;
            if (ans_len > 0) try readExactDeadline(io, &stream, buf1[0..ans_len], dl);
            try writeControlRecord(io, &s_sig_cli, 1, ans_typ, buf1[0..ans_len], dl);
            try s_sig_cli.finishWrite();

            const srv_ack = (try readLineDeadline(io, &stream, &buf, dl)) orelse return error.UnexpectedEof;
            grp.await(io) catch {};
            if (cli_err) |e| return e;
            if (!std.mem.eql(u8, srv_ack, "ICE_OK")) return error.ServerIceFailed;

            var promoted = false;
            var sw: u64 = 0;
            for (0..250) |_| {
                if (conn.pathStatus()) |ps| {
                    if (ps.active == .direct) {
                        promoted = true;
                        sw = ps.switches;
                        break;
                    }
                }
                try io.sleep(.fromMilliseconds(20), .awake);
            }
            if (!promoted) return error.PromoteTimeout;
            try printStdout(io, "ICE_DIRECT {d}\n", .{sw});
        } else if (std.mem.eql(u8, line, "CLI_PATH")) {
            if (conn.pathStatus()) |ps| {
                try printStdout(io, "CLI_PATH {s} {s} {d}\n", .{ @tagName(ps.active), @tagName(ps.reason), ps.switches });
            } else {
                try printStdout(io, "CLI_PATH none none 0\n", .{});
            }
        } else if (std.mem.eql(u8, line, "SRV_PATH")) {
            const dl = std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s;
            try stream.writeAllWithOptions("PATH\n", io_timeout);
            const reply = (try readLineDeadline(io, &stream, &buf, dl)) orelse return error.UnexpectedEof;
            try printStdout(io, "{s}\n", .{reply});
        } else if (std.mem.startsWith(u8, line, "WAIT_BOTH_PATH ")) {
            // Shared monotonic deadline across BOTH client and server path convergence!
            var it = std.mem.splitScalar(u8, line[15..], ' ');
            const want = it.next() orelse return error.InvalidArgs;
            const tmo_ms = try std.fmt.parseInt(u32, it.next() orelse "6000", 10);
            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            const dl = t0 + @as(i96, tmo_ms) * std.time.ns_per_ms;
            var pfx_buf: [64]u8 = undefined;
            const pfx = try std.fmt.bufPrint(&pfx_buf, "SRV_PATH {s} ", .{want});
            var ok = false;
            var cli_sw: u64 = 0;
            var srv_line_buf: [128]u8 = undefined;
            var srv_line_len: usize = 0;
            // Strictly 1 in-flight PATH request at a time + persistent partial line buffer
            // so a blackholed reply that arrives after Server fallback never leaves an
            // unconsumed SRV_PATH line in the stream for subsequent ECHO_RTT commands.
            var pending_path = false;
            var partial_len: usize = 0;
            while (std.Io.Clock.awake.now(io).nanoseconds < dl) {
                const cli_ok = if (conn.pathStatus()) |ps| blk: {
                    cli_sw = ps.switches;
                    break :blk std.mem.eql(u8, @tagName(ps.active), want);
                } else false;
                if (cli_ok or pending_path) {
                    if (!pending_path) {
                        const rem = remainingMs(io, dl) catch break;
                        stream.writeAllWithOptions("PATH\n", .{ .timeout_ms = @min(rem, 500) }) catch {
                            try io.sleep(.fromMilliseconds(20), .awake);
                            continue;
                        };
                        pending_path = true;
                        partial_len = 0;
                    }
                    const slice_dl = @min(dl, std.Io.Clock.awake.now(io).nanoseconds + 100 * std.time.ns_per_ms);
                    var got_line = false;
                    while (partial_len < buf.len) {
                        const rem = remainingMs(io, slice_dl) catch break;
                        var one: [1]u8 = undefined;
                        const n = stream.readWithOptions(&one, .{ .timeout_ms = rem }) catch |err| switch (err) {
                            error.DeadlineExceeded => break,
                            else => return err,
                        };
                        if (n == 0) return error.UnexpectedEof;
                        if (one[0] == '\n') {
                            got_line = true;
                            break;
                        }
                        buf[partial_len] = one[0];
                        partial_len += 1;
                    }
                    if (got_line) {
                        const rline = buf[0..partial_len];
                        pending_path = false;
                        partial_len = 0;
                        if (cli_ok and std.mem.startsWith(u8, rline, pfx)) {
                            @memcpy(srv_line_buf[0..rline.len], rline);
                            srv_line_len = rline.len;
                            ok = true;
                            break;
                        }
                        try io.sleep(.fromMilliseconds(25), .awake);
                    }
                } else {
                    try io.sleep(.fromMilliseconds(25), .awake);
                }
            }
            if (!ok) return error.BothPathWaitTimeout;
            const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
            try printStdout(io, "BOTH_PATH {s} elapsed_ms={d} cli_sw={d} srv=\"{s}\"\n", .{ want, elapsed_ms, cli_sw, srv_line_buf[0..srv_line_len] });
        } else if (std.mem.startsWith(u8, line, "THROUGHPUT ")) {
            // Transfer exact bytes over a separate stream/connection sharing this endpoint's
            // current `.direct` route to prove rate-limit pacing & throughput ceiling!
            const target_bytes = try std.fmt.parseInt(usize, line[11..], 10);
            var thru_conn = try ep.connectWithOptions(srv_id, alpn, .{ .timeout_ms = 4_000 });
            defer thru_conn.close();
            var thru_st = try thru_conn.openStreamWithOptions(.{ .class = .bulk });
            defer thru_st.close();
            try thru_st.writeAllWithOptions("BULK_ACTIVE\n", io_timeout);

            const t0 = std.Io.Clock.awake.now(io).nanoseconds;
            var chunk: [8192]u8 = undefined;
            var off: usize = 0;
            while (off < target_bytes) {
                const take = @min(chunk.len, target_bytes - off);
                for (0..take) |i| chunk[i] = patternByte(off + i);
                const n = try thru_st.writeWithOptions(chunk[0..take], .{ .timeout_ms = 6_000 });
                off += n;
            }
            try thru_st.finishWrite();
            const vdl = std.Io.Clock.awake.now(io).nanoseconds + 10 * std.time.ns_per_s;
            const rep = (try readLineDeadline(io, &thru_st, &buf, vdl)) orelse return error.UnexpectedEof;
            if (!std.mem.startsWith(u8, rep, "BULK_VERIFIED ")) return error.BulkVerifyFailed;
            const verified = try std.fmt.parseInt(usize, rep[14..], 10);
            if (verified != target_bytes) return error.BulkByteMismatch;
            const elapsed_ns = @max(@as(i96, 1), std.Io.Clock.awake.now(io).nanoseconds - t0);
            const elapsed_ms: u64 = @intCast(@max(@as(i96, 1), @divTrunc(elapsed_ns, std.time.ns_per_ms)));
            const kbps: u64 = @intCast((@as(u128, target_bytes) * 8 * std.time.ns_per_s) / (@as(u128, @intCast(elapsed_ns)) * 1000));
            try printStdout(io, "THRU_OK bytes={d} elapsed_ms={d} kbps={d}\n", .{ verified, elapsed_ms, kbps });
        } else if (std.mem.startsWith(u8, line, "BULK_OVERLAP ")) {
            // Active separate `.bulk` connection overlapped with real primary interactive echoes.
            // Strictly separates writer_active (cleared BEFORE finishWrite / BULK_VERIFIED wait)
            // and verifies real server-side RX byte progression before, during, and after sampling.
            var it = std.mem.splitScalar(u8, line[13..], ' ');
            const echo_n = try std.fmt.parseInt(usize, it.next() orelse "20", 10);
            const max_bulk_bytes = try std.fmt.parseInt(usize, it.next() orelse "16777216", 10);

            const rst_dl = std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s;
            try stream.writeAllWithOptions("RESET_BULK_RX\n", io_timeout);
            const rst_rep = (try readLineDeadline(io, &stream, &buf, rst_dl)) orelse return error.UnexpectedEof;
            if (!std.mem.eql(u8, rst_rep, "BULK_RX_RESET")) return error.BadReply;

            var bulk_conn = try ep.connectWithOptions(srv_id, alpn, .{ .timeout_ms = 4_000 });
            defer bulk_conn.close();
            var bulk_st = try bulk_conn.openStreamWithOptions(.{ .class = .bulk });
            defer bulk_st.close();
            try bulk_st.writeAllWithOptions("BULK_ACTIVE\n", io_timeout);

            var writer_active = std.atomic.Value(bool).init(false);
            var writer_stopped = std.atomic.Value(bool).init(false);
            var cap_hit = std.atomic.Value(bool).init(false);
            var echoes_done = std.atomic.Value(bool).init(false);
            var bulk_verified = std.atomic.Value(usize).init(0);
            var bulk_err: ?anyerror = null;

            const BulkArgs = struct {
                io: std.Io,
                st: *net.Stream,
                writer_active: *std.atomic.Value(bool),
                writer_stopped: *std.atomic.Value(bool),
                cap_hit: *std.atomic.Value(bool),
                stop: *std.atomic.Value(bool),
                verified: *std.atomic.Value(usize),
                max_bytes: usize,
                err_out: *?anyerror,
            };
            var b_args = BulkArgs{
                .io = io,
                .st = &bulk_st,
                .writer_active = &writer_active,
                .writer_stopped = &writer_stopped,
                .cap_hit = &cap_hit,
                .stop = &echoes_done,
                .verified = &bulk_verified,
                .max_bytes = max_bulk_bytes,
                .err_out = &bulk_err,
            };
            var bg: std.Io.Group = .init;
            try bg.concurrent(io, struct {
                fn run(a: *BulkArgs) void {
                    var chunk: [8192]u8 = undefined;
                    var off: usize = 0;
                    const t_limit = std.Io.Clock.awake.now(a.io).nanoseconds + 12 * std.time.ns_per_s;
                    {
                        // Clear writer_active IMMEDIATELY when the write loop finishes,
                        // BEFORE finishWrite() and BEFORE waiting for BULK_VERIFIED!
                        defer {
                            a.writer_active.store(false, .release);
                            a.writer_stopped.store(true, .release);
                        }
                        while (off < a.max_bytes and std.Io.Clock.awake.now(a.io).nanoseconds < t_limit) {
                            if (a.stop.load(.acquire) and off >= 256 * 1024) break;
                            const take = @min(chunk.len, a.max_bytes - off);
                            for (0..take) |i| chunk[i] = patternByte(off + i);
                            const n = a.st.writeWithOptions(chunk[0..take], .{ .timeout_ms = 2000 }) catch |e| {
                                a.err_out.* = e;
                                return;
                            };
                            off += n;
                            a.writer_active.store(true, .release);
                        }
                        if (!a.stop.load(.acquire)) {
                            a.cap_hit.store(true, .release);
                        }
                    }
                    a.st.finishWrite() catch |e| {
                        a.err_out.* = e;
                        return;
                    };
                    var rbuf: [128]u8 = undefined;
                    const dl = std.Io.Clock.awake.now(a.io).nanoseconds + 8 * std.time.ns_per_s;
                    const rep = (readLineDeadline(a.io, a.st, &rbuf, dl) catch |e| {
                        a.err_out.* = e;
                        return;
                    }) orelse {
                        a.err_out.* = error.UnexpectedEof;
                        return;
                    };
                    if (!std.mem.startsWith(u8, rep, "BULK_VERIFIED ")) {
                        a.err_out.* = error.BulkVerifyFailed;
                        return;
                    }
                    const v = std.fmt.parseInt(usize, rep[14..], 10) catch {
                        a.err_out.* = error.BulkVerifyFailed;
                        return;
                    };
                    if (v != off) {
                        a.err_out.* = error.BulkByteMismatch;
                        return;
                    }
                    a.verified.store(v, .release);
                }
            }.run, .{&b_args});

            const EbResult = struct { us: u64, srv_rx: usize, srv_active: bool };
            const doEbEcho = struct {
                fn call(cio: std.Io, cst: *net.Stream, ctag: []const u8, seq: usize, timeout_ms: u32) !EbResult {
                    const s_ns = std.Io.Clock.awake.now(cio).nanoseconds;
                    const dl = s_ns + @as(i96, timeout_ms) * std.time.ns_per_ms;
                    var req_buf: [128]u8 = undefined;
                    const req = try std.fmt.bufPrint(&req_buf, "EB:{s}:rtt-{d}\n", .{ ctag, seq });
                    try cst.writeAllWithOptions(req, .{ .timeout_ms = try remainingMs(cio, dl) });
                    var rep_buf: [256]u8 = undefined;
                    const reply = (try readLineDeadline(cio, cst, &rep_buf, dl)) orelse return error.UnexpectedEof;
                    var exp_pfx_buf: [144]u8 = undefined;
                    const exp_pfx = try std.fmt.bufPrint(&exp_pfx_buf, "EB_OK:{s}:rtt-{d}:", .{ ctag, seq });
                    if (!std.mem.startsWith(u8, reply, exp_pfx)) return error.CrossTalk;
                    const tail = reply[exp_pfx.len..];
                    const sep = std.mem.indexOfScalar(u8, tail, ':') orelse return error.BadReply;
                    const srv_rx = try std.fmt.parseInt(usize, tail[0..sep], 10);
                    const srv_act = try std.fmt.parseInt(u8, tail[sep + 1 ..], 10);
                    const el_ns = std.Io.Clock.awake.now(cio).nanoseconds - s_ns;
                    return .{
                        .us = @intCast(@max(@as(i96, 0), @divTrunc(el_ns, std.time.ns_per_us))),
                        .srv_rx = srv_rx,
                        .srv_active = srv_act != 0,
                    };
                }
            }.call;

            // Confirm BOTH writer_active AND server already received >0 bulk bytes BEFORE sampling starts!
            var srv_rx_start: usize = 0;
            for (0..500) |_| {
                if (writer_stopped.load(.acquire)) break;
                if (writer_active.load(.acquire)) {
                    seq_counter += 1;
                    const pre = try doEbEcho(io, &stream, tag, seq_counter, 2500);
                    if (pre.srv_rx > 0 and pre.srv_active) {
                        srv_rx_start = pre.srv_rx;
                        break;
                    }
                }
                try io.sleep(.fromMilliseconds(1), .awake);
            }

            var samples: [64]u64 = undefined;
            const capped = @min(echo_n, samples.len);
            var ok_n: usize = 0;
            var to_n: usize = 0;
            var overlap_n: usize = 0;
            var non_overlap_n: usize = 0;
            var rx_adv_n: usize = 0;
            var prev_srv_rx: usize = srv_rx_start;
            var srv_rx_end: usize = srv_rx_start;
            for (0..capped) |_| {
                seq_counter += 1;
                const w_before = writer_active.load(.acquire);
                if (doEbEcho(io, &stream, tag, seq_counter, 2500)) |eb| {
                    const w_after = writer_active.load(.acquire);
                    const rx_progressed = eb.srv_rx > prev_srv_rx;
                    if (rx_progressed) {
                        rx_adv_n += 1;
                        prev_srv_rx = eb.srv_rx;
                    }
                    srv_rx_end = @max(srv_rx_end, eb.srv_rx);
                    if (w_before and w_after and eb.srv_active and srv_rx_start > 0) {
                        samples[ok_n] = eb.us;
                        ok_n += 1;
                        overlap_n += 1;
                    } else {
                        non_overlap_n += 1;
                    }
                } else |err| switch (err) {
                    error.DeadlineExceeded => to_n += 1,
                    else => {
                        echoes_done.store(true, .release);
                        bg.await(io) catch {};
                        return err;
                    },
                }
            }
            echoes_done.store(true, .release);
            bg.await(io) catch {};
            if (bulk_err) |e| return e;
            const srv_rx_delta = if (srv_rx_end >= srv_rx_start) srv_rx_end - srv_rx_start else 0;
            std.mem.sort(u64, samples[0..ok_n], {}, std.sort.asc(u64));
            try printStdout(
                io,
                "BULK_OVERLAP_OK bulk_verified={d} cap_hit={d} srv_rx_start={d} srv_rx_end={d} srv_rx_delta={d} overlap={d}/{d} non_overlap={d} rx_adv={d} to={d} p50={d} p95={d} p99={d} max={d}\n",
                .{
                    bulk_verified.load(.acquire),
                    @as(u8, if (cap_hit.load(.acquire)) 1 else 0),
                    srv_rx_start,
                    srv_rx_end,
                    srv_rx_delta,
                    overlap_n,
                    capped,
                    non_overlap_n,
                    rx_adv_n,
                    to_n,
                    percentileUs(samples[0..ok_n], 50),
                    percentileUs(samples[0..ok_n], 95),
                    percentileUs(samples[0..ok_n], 99),
                    percentileUs(samples[0..ok_n], 100),
                },
            );
        } else if (std.mem.eql(u8, line, "BULK_STALL_TEST")) {
            // Separate `.bulk` connection stalled on server read until client hits real backpressure,
            // proving primary connection keeps delivering echoes with 0 timeouts, then unstalling
            // and verifying exact pre+post-drain byte stream!
            const dl0 = std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s;
            try stream.writeAllWithOptions("RESET_STALL\n", io_timeout);
            const rst = (try readLineDeadline(io, &stream, &buf, dl0)) orelse return error.UnexpectedEof;
            if (!std.mem.eql(u8, rst, "STALL_RESET")) return error.BadReply;

            var bulk_conn = try ep.connectWithOptions(srv_id, alpn, .{ .timeout_ms = 4_000 });
            defer bulk_conn.close();
            var bulk_st = try bulk_conn.openStreamWithOptions(.{ .class = .bulk });
            defer bulk_st.close();
            try bulk_st.writeAllWithOptions("BULK_STALL\n", io_timeout);
            const armed = (try readLineDeadline(io, &bulk_st, &buf, std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s)) orelse return error.UnexpectedEof;
            if (!std.mem.eql(u8, armed, "STALL_ARMED")) return error.BadReply;

            // Push bounded chunks until bulk write hits sustained backpressure (`DeadlineExceeded`).
            var committed: usize = 0;
            var hit_backpressure = false;
            var chunk: [16384]u8 = undefined;
            const fill_limit: usize = 2 * 1024 * 1024;
            while (committed < fill_limit) {
                for (0..chunk.len) |i| chunk[i] = patternByte(committed + i);
                if (bulk_st.writeWithOptions(&chunk, .{ .timeout_ms = 120 })) |n| {
                    committed += n;
                } else |err| switch (err) {
                    error.DeadlineExceeded => {
                        hit_backpressure = true;
                        break;
                    },
                    else => return err,
                }
            }
            if (!hit_backpressure) return error.ExpectedBulkBackpressure;

            // While bulk connection is completely stalled under backpressure, primary echoes MUST succeed!
            var prim_ok: usize = 0;
            for (0..10) |_| {
                seq_counter += 1;
                _ = try echoRoundTrip(io, &stream, tag, seq_counter, 2000);
                prim_ok += 1;
            }

            // Unstall server bulk reader, send final tail bytes, FIN, and verify exact byte stream!
            try stream.writeAllWithOptions("UNSTALL_BULK\n", io_timeout);
            const unst = (try readLineDeadline(io, &stream, &buf, std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s)) orelse return error.UnexpectedEof;
            if (!std.mem.eql(u8, unst, "UNSTALLED")) return error.BadReply;

            var tail: [4096]u8 = undefined;
            for (0..tail.len) |i| tail[i] = patternByte(committed + i);
            try bulk_st.writeAllWithOptions(&tail, .{ .timeout_ms = 6_000 });
            committed += tail.len;
            try bulk_st.finishWrite();

            const vrep = (try readLineDeadline(io, &bulk_st, &buf, std.Io.Clock.awake.now(io).nanoseconds + 8 * std.time.ns_per_s)) orelse return error.UnexpectedEof;
            if (!std.mem.startsWith(u8, vrep, "STALL_VERIFIED ")) return error.StallVerifyFailed;
            const verified = try std.fmt.parseInt(usize, vrep[15..], 10);
            if (verified != committed) return error.StallByteMismatch;

            try printStdout(io, "BULK_STALL_OK committed={d} primary_ok={d}/10 backpressure=1 post_ok=1\n", .{ committed, prim_ok });
        } else if (std.mem.eql(u8, line, "WAIT_CLOSED")) {
            var closed = false;
            for (0..450) |_| {
                if (conn.isClosed()) {
                    closed = true;
                    break;
                }
                var tmp: [16]u8 = undefined;
                _ = stream.readWithOptions(&tmp, .{ .timeout_ms = 20 }) catch |err| switch (err) {
                    error.DeadlineExceeded => continue,
                    else => {
                        closed = true;
                        break;
                    },
                };
            }
            if (!closed) return error.ExpectedClosed;
            try printStdout(io, "OBSERVED_CLOSED\n", .{});
        } else if (std.mem.eql(u8, line, "CLOSE_BARRIER")) {
            try stream.writeAllWithOptions("BARRIER\n", io_timeout);
            try stream.finishWrite();
            const dl = std.Io.Clock.awake.now(io).nanoseconds + 4 * std.time.ns_per_s;
            const reply = (try readLineDeadline(io, &stream, &buf, dl)) orelse return error.UnexpectedEof;
            if (!std.mem.eql(u8, reply, "BYE")) return error.BadReply;
            if ((try readLineDeadline(io, &stream, &buf, dl)) != null) return error.UnexpectedTrailingData;
            stream.close();
            stream_open = false;
            conn.close();
            conn_open = false;
            try printStdout(io, "CLOSED\n", .{});
            break;
        } else if (std.mem.eql(u8, line, "QUIT")) {
            break;
        }
    }

    if (stream_open) stream.close();
    if (conn_open) conn.close();
    ep.shutdown();
    const snap = ep.budgetSnapshot();
    if (snap.active_connections != 0 or snap.active_streams != 0 or snap.queued_bytes != 0 or snap.active_handshakes != 0 or snap.active_timers != 0) {
        return error.BudgetLeak;
    }
}

fn runRelayListenerHold(io: std.Io, args: []const [:0]const u8) !void {
    const id = try seedFromByte(try parseSeedByte(args[2]));
    const peer_id = (try seedFromByte(try parseSeedByte(args[3]))).peerId();
    const relay_port = try std.fmt.parseInt(u16, args[4], 10);
    const ca_file = args[5];

    var ep = try net.Endpoint.init(.{
        .identity = id,
        .listen_address = .{ .ip4 = .loopback(0) },
        .limits = .{ .max_workers = 8 },
    });
    defer ep.deinit();

    try ep.attachRelay(.{
        .address = .{ .ip4 = .loopback(relay_port) },
        .server_name = "localhost",
        .ca_file = ca_file,
        .protocol = .draft2,
        .role = .listener,
    }, .{
        .remote = peer_id,
        .logical = .{ .ip4 = .loopback(2) },
        .role = .listener,
        .initial = .relay,
    });
    try printStdout(io, "LISTENER_READY\n", .{});
    var cmd_buf: [128]u8 = undefined;
    while (try readStdinLine(io, &cmd_buf)) |line| {
        if (std.mem.eql(u8, line, "QUIT")) break;
    }
    ep.shutdown();
}

fn runIceProbe(io: std.Io) !void {
    const id_a = try seedFromByte(0xA1);
    const id_b = (try seedFromByte(0xA2)).peerId();
    var ep = try net.Endpoint.init(.{
        .identity = id_a,
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer ep.deinit();
    const ip = IpAddress{ .ip4 = .loopback(1) };
    const res = ep.attachRelay(
        .{ .address = ip, .server_name = "localhost", .protocol = .draft2, .role = .dialer },
        .{ .remote = id_b, .logical = ip, .role = .dialer, .initial = .direct, .ice = .{} },
    );
    if (res) |_| {
        return error.UnexpectedSuccess;
    } else |err| switch (err) {
        error.IceUnavailable => try printStdout(io, "ICE_DISABLED\n", .{}),
        error.InvalidRoute => try printStdout(io, "ICE_ENABLED\n", .{}),
        else => return err,
    }
}

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2) return error.InvalidArgs;
    const mode = args[1];
    if (std.mem.eql(u8, mode, "ice-probe")) {
        try runIceProbe(init.io);
    } else if (std.mem.eql(u8, mode, "ice-proxy")) {
        try runIceProxy(init.io, alloc);
    } else if (std.mem.eql(u8, mode, "relay-server-impair")) {
        try runRelayServerImpair(init.io, args);
    } else if (std.mem.eql(u8, mode, "relay-dialer-impair")) {
        try runRelayDialerImpair(init.io, args);
    } else if (std.mem.eql(u8, mode, "relay-listener-hold")) {
        try runRelayListenerHold(init.io, args);
    } else {
        return error.UnknownMode;
    }
}
