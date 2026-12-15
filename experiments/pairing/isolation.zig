//! Stage 6B: Dual-ALPN First-Pairing, Invitation Closure, and Same-Identity Re-Pairing Isolation.
//!
//! Public-API-only application fixture importing ONLY `@import("octoii_net")` and `std`.
//! Exercises real local loopback QUIC (`127.0.0.1`), Stage 6A `PeerAddress` ticket
//! encode/decode (simulating QR/copy-paste scan), separate bounded single-use application
//! invitations, fresh per-attempt challenges, and simulated Host user approval — with
//! zero Ark business logic and zero custom production cryptographic protocols.
//!
//! Explicit boundaries:
//! - Controlled loopback (`127.0.0.1`) only; no real LAN/WAN/NAT/public services.
//! - Stage 6C strict network/interface policy and Stage 6D dynamic Relay pairing remain
//!   unimplemented design boundaries.
const std = @import("std");
const net = @import("octoii_net");

const exec_alpn = "ark/v1";
const pair_alpn = "ark-pair/v1";
const io_timeout = net.IoOptions{ .timeout_ms = 4000 };

const InviteState = enum {
    closed,
    open,
    claimed,
    approved,
};

const ApprovalOutcome = enum {
    approve,
    deny,
};

const ApprovalFn = *const fn (ctx: ?*anyopaque, peer: net.PeerId, invite_id: u64, challenge: [16]u8) ApprovalOutcome;

/// Bounded, expiring, single-use application invitation held SEPARATELY from `PeerAddress`.
const PairingInvitation = struct {
    id: u64 = 0,
    token: [16]u8 = @splat(0),
    expires_at_ns: i96 = 0,
    state: InviteState = .closed,
    claimed_peer: ?net.PeerId = null,
    approve_fn: ApprovalFn = defaultApprove,
    approve_ctx: ?*anyopaque = null,

    fn defaultApprove(_: ?*anyopaque, _: net.PeerId, _: u64, _: [16]u8) ApprovalOutcome {
        return .approve;
    }
};

const IssuedInvitation = struct {
    id: u64,
    token: [16]u8,
    ticket_buf: [net.PeerAddress.max_encoded_len]u8,
    ticket_len: usize,

    fn ticket(self: *const IssuedInvitation) []const u8 {
        return self.ticket_buf[0..self.ticket_len];
    }
};

const ActivePairSlot = struct {
    in_use: bool = false,
    invite_id: u64 = 0,
    cancel: net.CancelToken = .{},
};

const max_approved_peers: usize = 16;
const max_active_pair_conns: usize = 8;

/// Simulated application-layer Host owning one primary Service `Endpoint`
/// (serving `ark/v1` and temporarily `ark-pair/v1` on the same listening port).
const DemoHost = struct {
    io: std.Io,
    id: net.Identity,
    endpoint: net.Endpoint,

    mu: std.Io.Mutex = .init,
    approved: [max_approved_peers]net.PeerId = undefined,
    approved_len: usize = 0,

    invite_seq: u64 = 0,
    invite: PairingInvitation = .{},
    pair_slots: [max_active_pair_conns]ActivePairSlot = @splat(.{}),

    // Observable application-layer counters (never rely solely on client connect() return!).
    exec_admitted: std.atomic.Value(u32) = .init(0),
    exec_denied: std.atomic.Value(u32) = .init(0),
    exec_handler_entries: std.atomic.Value(u32) = .init(0),
    exec_echoes_served: std.atomic.Value(u32) = .init(0),
    pair_admitted: std.atomic.Value(u32) = .init(0),
    pair_denied: std.atomic.Value(u32) = .init(0),
    pair_approvals: std.atomic.Value(u32) = .init(0),
    pair_rejections: std.atomic.Value(u32) = .init(0),

    // Optional deterministic admission hook for late-admission race tests.
    pair_admission_hook: ?*const fn (ctx: ?*anyopaque, peer: net.PeerId) void = null,
    pair_admission_hook_ctx: ?*anyopaque = null,

    exec_group: std.Io.Group = .init,
    pair_group: std.Io.Group = .init,
    pair_loop_running: bool = false,

    fn init(alloc: std.mem.Allocator, io: std.Io, id: net.Identity) !*DemoHost {
        const self = try alloc.create(DemoHost);
        errdefer alloc.destroy(self);

        const ep = try net.Endpoint.initWithRuntime(
            .{ .allocator = alloc, .io = io },
            .{
                .identity = id,
                .listen_address = .{ .ip4 = .loopback(0) },
                .limits = .{
                    .max_workers = 32,
                    .max_connections = 24,
                    .max_connections_per_peer = 8,
                    .max_handshakes = 16,
                    .max_handshakes_per_peer = 4,
                    .dial_timeout_ms = 3000,
                },
            },
        );

        self.* = .{
            .io = io,
            .id = id,
            .endpoint = ep,
        };
        errdefer self.endpoint.deinit();

        // Default posture: ONLY execution ALPN (`ark/v1`) is registered; pairing (`ark-pair/v1`) is CLOSED!
        try self.endpoint.registerProtocol(exec_alpn, .{
            .admission_fn = admitExec,
            .admission_ctx = self,
        });
        try self.exec_group.concurrent(io, execAcceptLoop, .{self});
        return self;
    }

    fn deinit(self: *DemoHost, alloc: std.mem.Allocator) void {
        self.closeInvitation();
        self.endpoint.shutdown();
        self.exec_group.cancel(self.io);
        self.endpoint.deinit();
        alloc.destroy(self);
    }

    fn isApprovedLocked(self: *const DemoHost, peer: net.PeerId) bool {
        for (self.approved[0..self.approved_len]) |p| {
            if (p.eql(peer)) return true;
        }
        return false;
    }

    fn addApprovedLocked(self: *DemoHost, peer: net.PeerId) !void {
        if (self.isApprovedLocked(peer)) return;
        if (self.approved_len >= max_approved_peers) return error.TooManyApprovedPeers;
        self.approved[self.approved_len] = peer;
        self.approved_len += 1;
    }

    fn removeApprovedLocked(self: *DemoHost, peer: net.PeerId) void {
        for (self.approved[0..self.approved_len], 0..) |p, idx| {
            if (p.eql(peer)) {
                self.approved_len -= 1;
                self.approved[idx] = self.approved[self.approved_len];
                return;
            }
        }
    }

    fn approveDirectForFixture(self: *DemoHost, peer: net.PeerId) !void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        try self.addApprovedLocked(peer);
    }

    fn revokeDevice(self: *DemoHost, peer: net.PeerId) !void {
        // RFC 0005 §6 / RFC 0003: block application admission FIRST, then revoke on SDK Endpoint.
        self.mu.lockUncancelable(self.io);
        self.removeApprovedLocked(peer);
        self.mu.unlock(self.io);
        try self.endpoint.revokePeer(peer);
    }

    fn exportServiceTicket(self: *const DemoHost, out: *[net.PeerAddress.max_encoded_len]u8) ![]const u8 {
        const addr = try self.endpoint.address();
        return addr.encode(out);
    }

    /// Open a bounded, expiring, single-use pairing invitation on the SAME Host Endpoint
    /// by temporarily registering `ark-pair/v1` (without touching `ark/v1`).
    fn openInvitation(
        self: *DemoHost,
        ttl_ms: u32,
        approve_fn: ApprovalFn,
        approve_ctx: ?*anyopaque,
    ) !IssuedInvitation {
        self.closeInvitation();

        var token: [16]u8 = undefined;
        self.io.random(&token);
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        const exp_ns = now_ns + @as(i96, ttl_ms) * std.time.ns_per_ms;

        var inv_id: u64 = 0;
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            self.invite_seq += 1;
            inv_id = self.invite_seq;
            self.invite = .{
                .id = inv_id,
                .token = token,
                .expires_at_ns = exp_ns,
                .state = .open,
                .claimed_peer = null,
                .approve_fn = approve_fn,
                .approve_ctx = approve_ctx,
            };
        }

        // Register temporary pairing ALPN on the same Host Endpoint & port.
        try self.endpoint.registerProtocol(pair_alpn, .{
            .admission_fn = admitPair,
            .admission_ctx = self,
        });
        try self.pair_group.concurrent(self.io, pairAcceptLoop, .{ self, inv_id });
        self.pair_loop_running = true;

        var issued = IssuedInvitation{
            .id = inv_id,
            .token = token,
            .ticket_buf = undefined,
            .ticket_len = 0,
        };
        const t = try self.exportServiceTicket(&issued.ticket_buf);
        issued.ticket_len = t.len;
        return issued;
    }

    /// Close/cancel the active pairing invitation:
    /// 1. Mark invitation closed and cancel every active delivered pairing slot under mutex.
    /// 2. Unregister `ark-pair/v1` (drains queued accepts & fences in-flight admissions; leaves `ark/v1` untouched!).
    /// 3. Join pairing accept & handler tasks — each handler immediately wakes with `error.Canceled`
    ///    and closes its owned pairing `Connection` (actively sending QUIC `CONNECTION_CLOSE`) before return.
    fn closeInvitation(self: *DemoHost) void {
        {
            self.mu.lockUncancelable(self.io);
            self.invite.state = .closed;
            for (&self.pair_slots) |*slot| {
                if (slot.in_use) {
                    slot.cancel.cancel();
                }
            }
            self.mu.unlock(self.io);
        }

        self.endpoint.unregisterProtocol(pair_alpn);
        if (self.pair_loop_running) {
            self.pair_group.cancel(self.io);
            self.pair_loop_running = false;
        }
    }

    fn admitExec(ctx_ptr: ?*anyopaque, peer: net.PeerId, proto: []const u8) net.AdmissionDecision {
        const self: *DemoHost = @ptrCast(@alignCast(ctx_ptr.?));
        if (!std.mem.eql(u8, proto, exec_alpn)) {
            _ = self.exec_denied.fetchAdd(1, .acq_rel);
            return .deny;
        }
        self.mu.lockUncancelable(self.io);
        const ok = self.isApprovedLocked(peer);
        self.mu.unlock(self.io);
        if (ok) {
            _ = self.exec_admitted.fetchAdd(1, .acq_rel);
            return .admit;
        }
        _ = self.exec_denied.fetchAdd(1, .acq_rel);
        return .deny;
    }

    fn admitPair(ctx_ptr: ?*anyopaque, peer: net.PeerId, proto: []const u8) net.AdmissionDecision {
        const self: *DemoHost = @ptrCast(@alignCast(ctx_ptr.?));
        if (!std.mem.eql(u8, proto, pair_alpn)) {
            _ = self.pair_denied.fetchAdd(1, .acq_rel);
            return .deny;
        }
        if (self.pair_admission_hook) |hook| {
            hook(self.pair_admission_hook_ctx, peer);
        }
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        self.mu.lockUncancelable(self.io);
        const open_ok = (self.invite.state == .open) and (now_ns < self.invite.expires_at_ns);
        self.mu.unlock(self.io);
        if (open_ok) {
            _ = self.pair_admitted.fetchAdd(1, .acq_rel);
            return .admit;
        }
        _ = self.pair_denied.fetchAdd(1, .acq_rel);
        return .deny;
    }

    fn execAcceptLoop(self: *DemoHost) void {
        var workers: std.Io.Group = .init;
        defer workers.cancel(self.io);
        while (true) {
            const conn = self.endpoint.acceptConnectionWithOptions(exec_alpn, .{ .timeout_ms = 50 }) catch |err| switch (err) {
                error.DeadlineExceeded => continue,
                else => break,
            };
            workers.concurrent(self.io, handleExecConn, .{ self, conn }) catch {
                var c = conn;
                c.close();
            };
        }
    }

    fn handleExecConn(self: *DemoHost, conn_in: net.Connection) void {
        var conn = conn_in;
        defer conn.close();
        _ = self.exec_handler_entries.fetchAdd(1, .acq_rel);

        var st = acceptStreamIdleSafe(&conn) catch return;
        defer st.close();

        var line_buf: [512]u8 = undefined;
        while (true) {
            const maybe_line = readLineIdleSafe(&conn, &st, &line_buf) catch break;
            const line = maybe_line orelse break;
            if (!std.mem.startsWith(u8, line, "SEQ:")) break;
            // Side-effect-free sequenced echo: `SEQ:<n>:<payload>` -> `ACK:<n>:<payload>\n`
            var resp_buf: [528]u8 = undefined;
            const resp = std.fmt.bufPrint(&resp_buf, "ACK:{s}\n", .{line[4..]}) catch break;
            st.writeAllWithOptions(resp, io_timeout) catch break;
            _ = self.exec_echoes_served.fetchAdd(1, .acq_rel);
        }
    }

    fn acquirePairSlot(self: *DemoHost, invite_id: u64) ?usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.invite.id != invite_id or self.invite.state == .closed) return null;
        for (&self.pair_slots, 0..) |*slot, idx| {
            if (!slot.in_use) {
                slot.* = .{ .in_use = true, .invite_id = invite_id, .cancel = .{} };
                return idx;
            }
        }
        return null;
    }

    fn releasePairSlot(self: *DemoHost, idx: usize) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.pair_slots[idx].in_use = false;
    }

    fn pairAcceptLoop(self: *DemoHost, invite_id: u64) void {
        var workers: std.Io.Group = .init;
        defer workers.cancel(self.io);
        while (true) {
            const conn = self.endpoint.acceptConnectionWithOptions(pair_alpn, .{ .timeout_ms = 50 }) catch |err| switch (err) {
                error.DeadlineExceeded => {
                    self.mu.lockUncancelable(self.io);
                    const done = self.invite.id != invite_id or self.invite.state == .closed or self.invite.state == .approved;
                    self.mu.unlock(self.io);
                    if (done) break;
                    continue;
                },
                else => break,
            };
            const slot_idx = self.acquirePairSlot(invite_id) orelse {
                var c = conn;
                c.close();
                continue;
            };
            workers.concurrent(self.io, handlePairConn, .{ self, invite_id, slot_idx, conn }) catch {
                self.releasePairSlot(slot_idx);
                var c = conn;
                c.close();
            };
        }
    }

    fn handlePairConn(self: *DemoHost, invite_id: u64, slot_idx: usize, conn_in: net.Connection) void {
        var conn = conn_in;
        defer {
            conn.close();
            self.releasePairSlot(slot_idx);
        }
        const cancel_tok = &self.pair_slots[slot_idx].cancel;
        const pair_io = net.IoOptions{ .timeout_ms = 3000, .cancel = cancel_tok };
        const peer = conn.peerId();
        var st = conn.acceptStreamWithOptions(pair_io) catch return;
        defer st.close();

        var buf: [512]u8 = undefined;
        const req_line = (readLineCancelable(self.io, &st, &buf, std.Io.Clock.awake.now(self.io).nanoseconds + 3 * std.time.ns_per_s, cancel_tok) catch return) orelse return;
        if (!std.mem.startsWith(u8, req_line, "PAIR_REQ:")) {
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_req\n", pair_io) catch {};
            return;
        }
        const rest = req_line["PAIR_REQ:".len..];
        const sep = std.mem.indexOfScalar(u8, rest, ':') orelse {
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_req\n", pair_io) catch {};
            return;
        };
        const token_hex = rest[0..sep];
        var presented_token: [16]u8 = undefined;
        if (token_hex.len != 32) {
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_token\n", pair_io) catch {};
            return;
        }
        _ = std.fmt.hexToBytes(&presented_token, token_hex) catch {
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_token\n", pair_io) catch {};
            return;
        };

        // Atomically claim the single-use invitation for this transport-authenticated `peer`.
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        var approve_fn: ApprovalFn = undefined;
        var approve_ctx: ?*anyopaque = null;
        var expires_at_ns: i96 = 0;
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.invite.id != invite_id or self.invite.state != .open) {
                _ = self.pair_rejections.fetchAdd(1, .acq_rel);
                st.writeAllWithOptions("PAIR_DENY:not_open\n", pair_io) catch {};
                return;
            }
            if (now_ns >= self.invite.expires_at_ns) {
                self.invite.state = .closed;
                _ = self.pair_rejections.fetchAdd(1, .acq_rel);
                st.writeAllWithOptions("PAIR_DENY:expired\n", pair_io) catch {};
                return;
            }
            if (!std.crypto.timing_safe.eql([16]u8, self.invite.token, presented_token)) {
                _ = self.pair_rejections.fetchAdd(1, .acq_rel);
                st.writeAllWithOptions("PAIR_DENY:bad_token\n", pair_io) catch {};
                return;
            }
            self.invite.state = .claimed;
            self.invite.claimed_peer = peer;
            approve_fn = self.invite.approve_fn;
            approve_ctx = self.invite.approve_ctx;
            expires_at_ns = self.invite.expires_at_ns;
        }

        // Issue fresh per-connection challenge bound to invitation ID + Host's PeerId.
        var challenge: [16]u8 = undefined;
        self.io.random(&challenge);
        const chall_hex = std.fmt.bytesToHex(challenge, .lower);
        const host_hex = self.id.peerId().toHex();
        var ch_buf: [256]u8 = undefined;
        const ch_line = std.fmt.bufPrint(&ch_buf, "CHALLENGE:{d}:{s}:{s}\n", .{ invite_id, &chall_hex, &host_hex }) catch return;
        st.writeAllWithOptions(ch_line, pair_io) catch {
            self.retireClaimed(invite_id);
            return;
        };

        // Read client proof bound to exact invitation ID, fresh challenge, and authenticated `peer`.
        const proof_dl = @min(expires_at_ns, std.Io.Clock.awake.now(self.io).nanoseconds + 3 * std.time.ns_per_s);
        const proof_line = (readLineCancelable(self.io, &st, &buf, proof_dl, cancel_tok) catch {
            self.retireClaimed(invite_id);
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            return;
        }) orelse {
            self.retireClaimed(invite_id);
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            return;
        };

        const peer_hex = peer.toHex();
        var exp_proof_buf: [256]u8 = undefined;
        const exp_proof = std.fmt.bufPrint(&exp_proof_buf, "PROOF:{d}:{s}:{s}", .{ invite_id, &chall_hex, &peer_hex }) catch return;
        if (!std.mem.eql(u8, proof_line, exp_proof)) {
            self.retireClaimed(invite_id);
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:bad_proof\n", pair_io) catch {};
            return;
        }

        // Invoke simulated Host user verification & approval outside mutex.
        const decision = approve_fn(approve_ctx, peer, invite_id, challenge);

        const commit_now = std.Io.Clock.awake.now(self.io).nanoseconds;
        var approved_ok = false;
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (decision == .approve and
                !cancel_tok.isCanceled() and
                self.invite.id == invite_id and
                self.invite.state == .claimed and
                self.invite.claimed_peer != null and
                self.invite.claimed_peer.?.eql(peer) and
                commit_now < self.invite.expires_at_ns)
            {
                self.addApprovedLocked(peer) catch {};
                self.invite.state = .approved;
                approved_ok = true;
            } else if (self.invite.id == invite_id and self.invite.state == .claimed) {
                self.invite.state = .closed;
            }
        }

        if (approved_ok) {
            _ = self.pair_approvals.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_APPROVED\n", pair_io) catch {};
            st.finishWrite() catch {};
            var ack_buf: [32]u8 = undefined;
            _ = readLineCancelable(self.io, &st, &ack_buf, std.Io.Clock.awake.now(self.io).nanoseconds + 500 * std.time.ns_per_ms, cancel_tok) catch {};
            // Immediately retire pairing ALPN on approval so no second device can enter.
            self.endpoint.unregisterProtocol(pair_alpn);
        } else {
            _ = self.pair_rejections.fetchAdd(1, .acq_rel);
            st.writeAllWithOptions("PAIR_DENY:rejected_or_closed\n", pair_io) catch {};
            st.finishWrite() catch {};
        }
    }

    fn retireClaimed(self: *DemoHost, invite_id: u64) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.invite.id == invite_id and self.invite.state == .claimed) {
            self.invite.state = .closed;
        }
    }
};

// ============================================================================
// Stream & Client Helpers (Public SDK Only)
// ============================================================================

fn acceptStreamIdleSafe(conn: *net.Connection) !net.Stream {
    while (true) {
        return conn.acceptStreamWithOptions(.{ .timeout_ms = 100 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (conn.isClosed()) return error.ConnectionLost;
                continue;
            },
            else => return err,
        };
    }
}

fn readLineIdleSafe(conn: *const net.Connection, stream: *net.Stream, buf: []u8) !?[]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        var one: [1]u8 = undefined;
        const n = stream.readWithOptions(&one, .{ .timeout_ms = 100 }) catch |err| switch (err) {
            error.DeadlineExceeded => {
                if (conn.isClosed()) return error.ConnectionLost;
                continue;
            },
            else => return err,
        };
        if (n == 0) return if (len == 0) null else buf[0..len];
        if (one[0] == '\n') return buf[0..len];
        buf[len] = one[0];
        len += 1;
    }
    return error.LineTooLong;
}

fn readLineDeadline(io: std.Io, stream: *net.Stream, buf: []u8, deadline_ns: i96) !?[]const u8 {
    return readLineCancelable(io, stream, buf, deadline_ns, null);
}

fn readLineCancelable(io: std.Io, stream: *net.Stream, buf: []u8, deadline_ns: i96, cancel: ?*const net.CancelToken) !?[]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (now >= deadline_ns) return error.DeadlineExceeded;
        const rem_ms: u32 = @intCast(@max(@as(i96, 1), @divTrunc(deadline_ns - now + std.time.ns_per_ms - 1, std.time.ns_per_ms)));
        var one: [1]u8 = undefined;
        const n = try stream.readWithOptions(&one, .{ .timeout_ms = rem_ms, .cancel = cancel });
        if (n == 0) return if (len == 0) null else buf[0..len];
        if (one[0] == '\n') return buf[0..len];
        buf[len] = one[0];
        len += 1;
    }
    return error.LineTooLong;
}

fn execEchoOnce(io: std.Io, stream: *net.Stream, seq: u64, payload: []const u8) !void {
    var req_buf: [256]u8 = undefined;
    const req = try std.fmt.bufPrint(&req_buf, "SEQ:{d}:{s}\n", .{ seq, payload });
    try stream.writeAllWithOptions(req, io_timeout);
    var rep_buf: [256]u8 = undefined;
    const rep = (try readLineDeadline(io, stream, &rep_buf, std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s)) orelse return error.UnexpectedEof;
    var exp_buf: [256]u8 = undefined;
    const exp = try std.fmt.bufPrint(&exp_buf, "ACK:{d}:{s}", .{ seq, payload });
    if (!std.mem.eql(u8, rep, exp)) return error.BadEchoReply;
}

/// Verify an unauthorized client CANNOT execute on `exec_alpn` — never relies solely on
/// `connectAddress` returning an error, because per `docs/api.md` §5 local QUIC handshake
/// completion can race with server-side `AdmissionDenied` `CONNECTION_CLOSE`!
fn assertExecBlocked(io: std.Io, client: *net.Endpoint, peer_addr: net.PeerAddress, host: *const DemoHost) !void {
    const entries_before = host.exec_handler_entries.load(.acquire);
    const echoes_before = host.exec_echoes_served.load(.acquire);

    if (client.connectAddressWithOptions(peer_addr, exec_alpn, .{ .timeout_ms = 1200 })) |c_in| {
        var conn = c_in;
        defer conn.close();
        // If local handshake raced ahead of server CONNECTION_CLOSE, opening/writing/reading
        // MUST fail without receiving any execution reply!
        if (conn.openStream()) |s_in| {
            var st = s_in;
            defer st.close();
            if (execEchoOnce(io, &st, 999, "unauthorized")) |_| {
                return error.UnauthorizedExecutionSucceeded;
            } else |_| {}
        } else |_| {}
    } else |_| {}

    // Give server a brief moment to settle any rejected handshake and verify 0 handler entries!
    try io.sleep(.fromMilliseconds(25), .awake);
    if (host.exec_handler_entries.load(.acquire) != entries_before) return error.UnauthorizedHandlerEntered;
    if (host.exec_echoes_served.load(.acquire) != echoes_before) return error.UnauthorizedEchoServed;
}

/// Client-side pairing over `ark-pair/v1` using decoded `PeerAddress` + separate invitation token.
fn runClientPairing(
    io: std.Io,
    client: *net.Endpoint,
    ticket: []const u8,
    token: [16]u8,
    spoof_peer_in_proof: ?net.PeerId,
    corrupt_challenge: bool,
) !net.PeerAddress {
    const peer = try net.PeerAddress.decode(ticket);
    var conn = try client.connectAddressWithOptions(peer, pair_alpn, .{ .timeout_ms = 3000 });
    defer conn.close();
    if (!conn.peerId().eql(peer.peer_id)) return error.HostIdentityMismatch;

    var st = try conn.openStream();
    defer st.close();

    const tok_hex = std.fmt.bytesToHex(token, .lower);
    var req_buf: [128]u8 = undefined;
    const req = try std.fmt.bufPrint(&req_buf, "PAIR_REQ:{s}:demo-client\n", .{&tok_hex});
    try st.writeAllWithOptions(req, io_timeout);

    var line_buf: [256]u8 = undefined;
    const dl = std.Io.Clock.awake.now(io).nanoseconds + 3 * std.time.ns_per_s;
    const ch_line = (try readLineDeadline(io, &st, &line_buf, dl)) orelse return error.PairingRejected;
    if (std.mem.startsWith(u8, ch_line, "PAIR_DENY:")) return error.PairingDenied;
    if (!std.mem.startsWith(u8, ch_line, "CHALLENGE:")) return error.BadChallenge;

    // Parse `CHALLENGE:<invite_id>:<challenge_hex>:<host_peer_id_hex>`
    var it = std.mem.splitScalar(u8, ch_line["CHALLENGE:".len..], ':');
    const inv_id_s = it.next() orelse return error.BadChallenge;
    const chall_hex_in = it.next() orelse return error.BadChallenge;
    const host_hex_in = it.next() orelse return error.BadChallenge;
    const expected_host_hex = conn.peerId().toHex();
    if (!std.mem.eql(u8, host_hex_in, &expected_host_hex)) return error.HostIdentityMismatch;

    var chall_mut: [32]u8 = undefined;
    if (chall_hex_in.len != 32) return error.BadChallenge;
    @memcpy(&chall_mut, chall_hex_in);
    if (corrupt_challenge) chall_mut[0] = if (chall_mut[0] == 'a') 'b' else 'a';

    const claimed_peer = spoof_peer_in_proof orelse client.peerId();
    const claimed_hex = claimed_peer.toHex();
    var proof_buf: [256]u8 = undefined;
    const proof = try std.fmt.bufPrint(&proof_buf, "PROOF:{s}:{s}:{s}\n", .{ inv_id_s, &chall_mut, &claimed_hex });
    try st.writeAllWithOptions(proof, io_timeout);

    const res_line = (try readLineDeadline(io, &st, &line_buf, dl)) orelse return error.PairingRejected;
    if (!std.mem.eql(u8, res_line, "PAIR_APPROVED")) return error.PairingDenied;
    // Acknowledge receipt so Host can close pairing connection cleanly.
    st.writeAllWithOptions("PAIR_ACK\n", io_timeout) catch {};
    st.finishWrite() catch {};
    return peer;
}

// ============================================================================
// Scenario 1: Minimal Runnable Closed Loop (Default Closed -> Pair -> Fresh Exec -> Rebuild Client)
// ============================================================================

fn runScenarioMinimalClosedLoop(alloc: std.mem.Allocator, io: std.Io) !void {
    const host_id = try net.Identity.fromSeed(@splat(0x6B));
    const client_seed: [32]u8 = @splat(0x6C);
    const client_id = try net.Identity.fromSeed(client_seed);

    var host = try DemoHost.init(alloc, io, host_id);
    defer host.deinit(alloc);

    var client = try net.Endpoint.initWithRuntime(
        .{ .allocator = alloc, .io = io },
        .{ .identity = client_id },
    );
    defer client.deinit();

    // 1. Default state: pairing ALPN is CLOSED and unknown client is denied on BOTH ALPNs.
    var srv_tbuf: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const srv_ticket = try host.exportServiceTicket(&srv_tbuf);
    const srv_peer_addr = try net.PeerAddress.decode(srv_ticket);

    try assertExecBlocked(io, &client, srv_peer_addr, host);
    if (client.connectAddressWithOptions(srv_peer_addr, pair_alpn, .{ .timeout_ms = 1000 })) |c| {
        var uc = c;
        uc.close();
        return error.PairingShouldBeClosedByDefault;
    } else |err| {
        if (err != error.ProtocolMismatch) return err;
    }

    // 2. Host opens bounded, single-use invitation (separate from PeerAddress ticket!).
    const inv = try host.openInvitation(5000, PairingInvitation.defaultApprove, null);

    // 3. Before approval: scanning the ticket alone still CANNOT execute on `ark/v1`!
    const scanned_peer = try net.PeerAddress.decode(inv.ticket());
    try assertExecBlocked(io, &client, scanned_peer, host);

    // 4. Client pairs on `ark-pair/v1` with fresh challenge + simulated user approval.
    const approved_host = try runClientPairing(io, &client, inv.ticket(), inv.token, null, false);
    if (!approved_host.peer_id.eql(host_id.peerId())) return error.HostIdentityMismatch;
    if (host.pair_approvals.load(.acquire) != 1) return error.ExpectedOneApproval;
    host.closeInvitation();

    // 5. After approval: client opens a BRAND-NEW `ark/v1` execution connection and exchanges sequenced echo!
    {
        var conn = try client.connectAddressWithOptions(approved_host, exec_alpn, .{ .timeout_ms = 3000 });
        defer conn.close();
        var st = try conn.openStream();
        defer st.close();
        try execEchoOnce(io, &st, 1, "first-exec-after-pair");
        try execEchoOnce(io, &st, 2, "second-exec-after-pair");
    }

    // 6. Rebuild a fresh client Endpoint with the SAME long-term Identity:
    //    reconnects to `ark/v1` using only Host's public PeerAddress (NO old invitation needed!).
    {
        var rebuilt = try net.Endpoint.initWithRuntime(
            .{ .allocator = alloc, .io = io },
            .{ .identity = try net.Identity.fromSeed(client_seed) },
        );
        defer rebuilt.deinit();
        var conn = try rebuilt.connectAddressWithOptions(srv_peer_addr, exec_alpn, .{ .timeout_ms = 3000 });
        defer conn.close();
        var st = try conn.openStream();
        defer st.close();
        try execEchoOnce(io, &st, 3, "rebuilt-client-no-invite");
        st.close();
        conn.close();
        if (rebuilt.budgetSnapshot().active_connections != 0) return error.ClientBudgetLeak;
    }

    if (client.budgetSnapshot().active_connections != 0) return error.ClientBudgetLeak;
    std.debug.print("[PASS] S1 minimal dual-ALPN first-pairing closed loop (default-closed, ticket+separate-invite, fresh exec, rebuilt client no-invite)\n", .{});
}

pub fn main(init: std.process.Init) !void {
    try runScenarioMinimalClosedLoop(init.gpa, init.io);
    std.debug.print("PASS: Stage 6B minimal closed loop verified (public API only, loopback QUIC)\n", .{});
}
