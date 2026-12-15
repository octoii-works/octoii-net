// Controlled-experiment-only wildcard dual-stack (`[::]:P`, `IPV6_V6ONLY=0`) ICE probe.
// NEVER exposed by default or in the public SDK (public SDK binds strictly `127.0.0.1` or `::1`).
// Uses unmodified pinned libjuice 1.7.6 and reuses `src/ice/agent.zig`'s sanitizer and selected-pair verifier.
const std = @import("std");
const c = @import("c_openssl");
const ice = @import("src/ice/agent.zig");
const control = @import("src/ice/control.zig");

const Peer = struct {
    handle: *c.juice_agent_t,
    policy: ice.PolicyFamily,
    port: u16,
    allowed: [ice.max_candidates]ice.LoopbackCandidate = undefined,
    allowed_count: usize = 0,
    recv_count: std.atomic.Value(usize) = .init(0),

    fn onRecv(_: ?*c.juice_agent_t, _: [*c]const u8, _: usize, ctx: ?*anyopaque) callconv(.c) void {
        const self: *Peer = @ptrCast(@alignCast(ctx.?));
        _ = self.recv_count.fetchAdd(1, .monotonic);
    }

    fn deinit(self: *Peer) void {
        c.juice_destroy(self.handle);
    }
};

fn pickDualPort(io: std.Io) !u16 {
    const addr: std.Io.net.IpAddress = .{ .ip6 = .unspecified(0) };
    const sock = try addr.bind(io, .{ .mode = .dgram, .protocol = .udp, .ip6_only = false });
    defer sock.close(io);
    return sock.address.getPort();
}

fn extractCred(sdp: []const u8, prefix: []const u8) ![]const u8 {
    var lines = std.mem.splitScalar(u8, sdp, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.startsWith(u8, line, prefix)) return line[prefix.len..];
    }
    return error.MissingCred;
}

fn initPeer(io: std.Io, policy: ice.PolicyFamily, out: *Peer) !void {
    const port: u16 = if (policy == .wildcard_dual_stack) try pickDualPort(io) else 0;
    const bind_addr: [*:0]const u8 = switch (policy) {
        .ip4 => "127.0.0.1",
        .ip6 => "::1",
        .wildcard_dual_stack => "::",
    };
    out.* = .{
        .handle = undefined,
        .policy = policy,
        .port = port,
    };
    const cfg = c.juice_config_t{
        .bind_address = bind_addr,
        .local_port_range_begin = port,
        .local_port_range_end = port,
        .concurrency_mode = c.JUICE_CONCURRENCY_MODE_POLL,
        .cb_recv = Peer.onRecv,
        .user_ptr = out,
    };
    out.handle = c.juice_create(&cfg) orelse return error.IceUnavailable;
}

fn gatherLoopbackSdp(peer: *Peer, out_buf: *control.Buffer) ![:0]const u8 {
    var raw_buf: control.Buffer = @splat(0);
    if (c.juice_gather_candidates(peer.handle) != 0 or
        c.juice_get_local_description(peer.handle, &raw_buf, raw_buf.len) != 0)
    {
        return error.IceGatherFailed;
    }
    const raw = std.mem.sliceTo(&raw_buf, 0);
    if (peer.policy != .wildcard_dual_stack) {
        return (try ice.parseAndSanitizeLoopbackPolicy(raw, peer.policy, out_buf)).sdp;
    }
    const ufrag = try extractCred(raw, "a=ice-ufrag:");
    const pwd = try extractCred(raw, "a=ice-pwd:");
    var synth_buf: control.Buffer = undefined;
    const synth = try std.fmt.bufPrint(
        &synth_buf,
        "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\n" ++
            "a=candidate:1 1 UDP 2130706431 ::1 {d} typ host\r\n" ++
            "a=candidate:2 1 UDP 2113929215 127.0.0.1 {d} typ host\r\n" ++
            "a=end-of-candidates\r\na=ice-options:ice2\r\n",
        .{ ufrag, pwd, peer.port, peer.port },
    );
    return (try ice.parseAndSanitizeLoopbackPolicy(synth, .wildcard_dual_stack, out_buf)).sdp;
}

fn applyRemote(peer: *Peer, remote_sdp: []const u8) !void {
    var clean_buf: control.Buffer = undefined;
    const sanitized = try ice.parseAndSanitizeLoopbackPolicy(remote_sdp, peer.policy, &clean_buf);
    peer.allowed_count = sanitized.usable_candidates;
    @memcpy(peer.allowed[0..sanitized.usable_candidates], sanitized.candidates[0..sanitized.usable_candidates]);
    if (c.juice_set_remote_description(peer.handle, sanitized.sdp.ptr) != 0) return error.InvalidDescription;
}

fn verifyPeerSelected(peer: *Peer) !ice.SelectedEndpoint {
    if (c.juice_get_state(peer.handle) != c.JUICE_STATE_COMPLETED) return error.SelectedCandidateDisallowed;
    var local_buf: [c.JUICE_MAX_ADDRESS_STRING_LEN]u8 = @splat(0);
    var remote_buf: [c.JUICE_MAX_ADDRESS_STRING_LEN]u8 = @splat(0);
    const rc = if (peer.policy == .wildcard_dual_stack)
        c.juice_get_selected_addresses(peer.handle, null, 0, &remote_buf, remote_buf.len)
    else
        c.juice_get_selected_addresses(peer.handle, &local_buf, local_buf.len, &remote_buf, remote_buf.len);
    if (rc != c.JUICE_ERR_SUCCESS) return error.SelectedCandidateDisallowed;

    var cand_buf: [c.JUICE_MAX_CANDIDATE_SDP_STRING_LEN]u8 = @splat(0);
    if (c.juice_get_selected_candidates(peer.handle, null, 0, &cand_buf, cand_buf.len) != c.JUICE_ERR_SUCCESS) {
        return error.SelectedCandidateDisallowed;
    }

    const local_slice: ?[]const u8 = if (peer.policy == .wildcard_dual_stack) null else std.mem.sliceTo(&local_buf, 0);
    const remote_slice = std.mem.sliceTo(&remote_buf, 0);
    const cand_slice = std.mem.sliceTo(&cand_buf, 0);
    try ice.verifySelectedPair(peer.policy, peer.allowed[0..peer.allowed_count], local_slice, remote_slice, cand_slice);
    return try ice.parseSelectedAddress(remote_slice);
}

fn waitCompleted(io: std.Io, a: *Peer, b: *Peer) !void {
    for (0..400) |_| {
        const sa = c.juice_get_state(a.handle);
        const sb = c.juice_get_state(b.handle);
        if (sa == c.JUICE_STATE_COMPLETED and sb == c.JUICE_STATE_COMPLETED) return;
        if (sa == c.JUICE_STATE_FAILED or sb == c.JUICE_STATE_FAILED) return error.IceFailed;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return error.IceTimeout;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const dead_v6 = try (std.Io.net.IpAddress{ .ip6 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp, .ip6_only = true });
    defer dead_v6.close(io);
    const dead_v4 = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer dead_v4.close(io);

    // 1. Dual-stack <-> Dual-stack (prefers ::1)
    {
        var a: Peer = undefined;
        var b: Peer = undefined;
        try initPeer(io, .wildcard_dual_stack, &a);
        defer a.deinit();
        try initPeer(io, .wildcard_dual_stack, &b);
        defer b.deinit();
        var sb: control.Buffer = undefined;
        var sa: control.Buffer = undefined;
        const sdp_b = try gatherLoopbackSdp(&b, &sb);
        try applyRemote(&a, sdp_b);
        const sdp_a = try gatherLoopbackSdp(&a, &sa);
        try applyRemote(&b, sdp_a);
        try waitCompleted(io, &a, &b);
        const sel_a = try verifyPeerSelected(&a);
        const sel_b = try verifyPeerSelected(&b);
        if (sel_a.family != .ip6 or sel_b.family != .ip6) return error.ExpectedIpv6Preferred;
        _ = c.juice_send(a.handle, "\x40v6", 3);
        _ = c.juice_send(b.handle, "\x40v6", 3);
        try io.sleep(.fromMilliseconds(30), .awake);
        if (a.recv_count.load(.monotonic) == 0 or b.recv_count.load(.monotonic) == 0) return error.NoTraffic;
        std.debug.print("EXP dual_stack <-> dual_stack: selected ::1:{d} <-> ::1:{d} ok\n", .{ sel_a.port, sel_b.port });
    }

    // 2. Cross-family fallback: IPv6 unreachable (both peers see dead ::1) + duplicate 127.0.0.1 -> selects 127.0.0.1
    {
        var a: Peer = undefined;
        var b: Peer = undefined;
        try initPeer(io, .wildcard_dual_stack, &a);
        defer a.deinit();
        try initPeer(io, .wildcard_dual_stack, &b);
        defer b.deinit();
        var sb: control.Buffer = undefined;
        var sa: control.Buffer = undefined;
        const sdp_b = try gatherLoopbackSdp(&b, &sb);
        const ub = try extractCred(sdp_b, "a=ice-ufrag:");
        const pb = try extractCred(sdp_b, "a=ice-pwd:");
        var mod_b_buf: control.Buffer = undefined;
        const mod_b = try std.fmt.bufPrint(
            &mod_b_buf,
            "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\n" ++
                "a=candidate:1 1 UDP 2130706431 ::1 {d} typ host\r\n" ++
                "a=candidate:2 1 UDP 2113929200 127.0.0.1 {d} typ host\r\n" ++
                "a=candidate:3 1 UDP 2113929215 127.0.0.1 {d} typ host\r\n" ++
                "a=end-of-candidates\r\na=ice-options:ice2\r\n",
            .{ ub, pb, dead_v6.address.getPort(), b.port, b.port },
        );
        try applyRemote(&a, mod_b);
        const sdp_a = try gatherLoopbackSdp(&a, &sa);
        const ua = try extractCred(sdp_a, "a=ice-ufrag:");
        const pa = try extractCred(sdp_a, "a=ice-pwd:");
        var mod_a_buf: control.Buffer = undefined;
        const mod_a = try std.fmt.bufPrint(
            &mod_a_buf,
            "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\n" ++
                "a=candidate:1 1 UDP 2130706431 ::1 {d} typ host\r\n" ++
                "a=candidate:2 1 UDP 2113929215 127.0.0.1 {d} typ host\r\n" ++
                "a=end-of-candidates\r\na=ice-options:ice2\r\n",
            .{ ua, pa, dead_v6.address.getPort(), a.port },
        );
        try applyRemote(&b, mod_a);
        try waitCompleted(io, &a, &b);
        const sel_a = try verifyPeerSelected(&a);
        const sel_b = try verifyPeerSelected(&b);
        if (sel_a.family != .ip4 or sel_a.port != b.port or sel_b.family != .ip4 or sel_b.port != a.port) {
            return error.ExpectedIpv4Fallback;
        }
        std.debug.print("EXP dual_stack fallback (unreach ::1 -> 127.0.0.1:{d}): selected verified ok\n", .{sel_a.port});
    }

    // 3. Cross-family fallback: IPv4 unreachable (both peers see dead 127.0.0.1) -> selects ::1
    {
        var a: Peer = undefined;
        var b: Peer = undefined;
        try initPeer(io, .wildcard_dual_stack, &a);
        defer a.deinit();
        try initPeer(io, .wildcard_dual_stack, &b);
        defer b.deinit();
        var sb: control.Buffer = undefined;
        var sa: control.Buffer = undefined;
        const sdp_b = try gatherLoopbackSdp(&b, &sb);
        const ub = try extractCred(sdp_b, "a=ice-ufrag:");
        const pb = try extractCred(sdp_b, "a=ice-pwd:");
        var mod_b_buf: control.Buffer = undefined;
        const mod_b = try std.fmt.bufPrint(
            &mod_b_buf,
            "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\n" ++
                "a=candidate:1 1 UDP 2130706431 127.0.0.1 {d} typ host\r\n" ++
                "a=candidate:2 1 UDP 2113929215 ::1 {d} typ host\r\n" ++
                "a=end-of-candidates\r\na=ice-options:ice2\r\n",
            .{ ub, pb, dead_v4.address.getPort(), b.port },
        );
        try applyRemote(&a, mod_b);
        const sdp_a = try gatherLoopbackSdp(&a, &sa);
        const ua = try extractCred(sdp_a, "a=ice-ufrag:");
        const pa = try extractCred(sdp_a, "a=ice-pwd:");
        var mod_a_buf: control.Buffer = undefined;
        const mod_a = try std.fmt.bufPrint(
            &mod_a_buf,
            "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\n" ++
                "a=candidate:1 1 UDP 2130706431 127.0.0.1 {d} typ host\r\n" ++
                "a=candidate:2 1 UDP 2113929215 ::1 {d} typ host\r\n" ++
                "a=end-of-candidates\r\na=ice-options:ice2\r\n",
            .{ ua, pa, dead_v4.address.getPort(), a.port },
        );
        try applyRemote(&b, mod_a);
        try waitCompleted(io, &a, &b);
        const sel_a = try verifyPeerSelected(&a);
        const sel_b = try verifyPeerSelected(&b);
        if (sel_a.family != .ip6 or sel_a.port != b.port or sel_b.family != .ip6 or sel_b.port != a.port) {
            return error.ExpectedIpv6Fallback;
        }
        std.debug.print("EXP dual_stack fallback (unreach 127.0.0.1 -> ::1:{d}): selected verified ok\n", .{sel_a.port});
    }

    // 4. Interop: dual_stack <-> ip4 and dual_stack <-> ip6
    for ([_]ice.PolicyFamily{ .ip4, .ip6 }) |other_policy| {
        var a: Peer = undefined;
        var b: Peer = undefined;
        try initPeer(io, .wildcard_dual_stack, &a);
        defer a.deinit();
        try initPeer(io, other_policy, &b);
        defer b.deinit();
        var sb: control.Buffer = undefined;
        var sa: control.Buffer = undefined;
        const sdp_b = try gatherLoopbackSdp(&b, &sb);
        try applyRemote(&a, sdp_b);
        const sdp_a = try gatherLoopbackSdp(&a, &sa);
        try applyRemote(&b, sdp_a);
        try waitCompleted(io, &a, &b);
        _ = try verifyPeerSelected(&a);
        _ = try verifyPeerSelected(&b);
        std.debug.print("EXP dual_stack <-> {s}: selected verified ok\n", .{@tagName(other_policy)});
    }

    // 5. Wildcard `::` prflx rejection: B sends STUN checks from its real port while A only
    //    negotiated `dead_v4`; libjuice completes via `typ prflx` and `verifyPeerSelected` MUST reject!
    {
        var a: Peer = undefined;
        var b: Peer = undefined;
        try initPeer(io, .wildcard_dual_stack, &a);
        defer a.deinit();
        try initPeer(io, .wildcard_dual_stack, &b);
        defer b.deinit();
        var sb: control.Buffer = undefined;
        var sa: control.Buffer = undefined;
        const sdp_b = try gatherLoopbackSdp(&b, &sb);
        const ub = try extractCred(sdp_b, "a=ice-ufrag:");
        const pb = try extractCred(sdp_b, "a=ice-pwd:");
        var fake_buf: control.Buffer = undefined;
        const fake_b = try std.fmt.bufPrint(
            &fake_buf,
            "a=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\na=candidate:1 1 UDP 2113929215 127.0.0.1 {d} typ host\r\na=end-of-candidates\r\na=ice-options:ice2\r\n",
            .{ ub, pb, dead_v4.address.getPort() },
        );
        try applyRemote(&a, fake_b);
        const sdp_a = try gatherLoopbackSdp(&a, &sa);
        try applyRemote(&b, sdp_a);
        try waitCompleted(io, &a, &b);
        if (verifyPeerSelected(&a)) |_| return error.WildcardPrflxAccepted else |err| {
            if (err != error.SelectedCandidateDisallowed) return err;
        }
        std.debug.print("EXP dual_stack wildcard prflx rejected (SelectedCandidateDisallowed): ok\n", .{});
    }
}
