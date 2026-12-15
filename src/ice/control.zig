// Experimental RFC 0002 §6 records on a caller-designated QUIC stream.
// No libjuice dependency. No stream discovery, gathering or path changes here.
const std = @import("std");
const types = @import("../core/types.zig");
const sync = @import("../runtime/sync.zig");

pub const Role = enum { dialer, listener };

const Kind = enum(u8) { request = 1, offer = 2, answer = 3, decline = 4 };
const version = 1;
pub const Buffer = [4096]u8;
pub const max_description_bytes = @sizeOf(Buffer) - 1;
pub const max_candidates: usize = 16;
const max_description = max_description_bytes;

fn checkLength(kind: Kind, n: usize) !void {
    switch (kind) {
        .request, .decline => if (n != 0) return error.InvalidLength,
        .offer, .answer => if (n == 0 or n > max_description) return error.InvalidLength,
    }
}

// Bound the envelope before handing it to an ICE parser. Candidate syntax
// and the host's address policy must still be checked by the adapter.
fn validate(body: []const u8) !void {
    if (std.mem.indexOfScalar(u8, body, 0) != null) return error.InvalidDescription;
    var lines = std.mem.splitScalar(u8, body, '\n');
    var candidates: usize = 0;
    var ufrag = false;
    var password = false;
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.startsWith(u8, line, "a=candidate:")) {
            if (line.len == "a=candidate:".len) return error.InvalidDescription;
            candidates += 1;
            if (candidates > max_candidates) return error.TooManyCandidates;
        }
        inline for (.{ "a=ice-ufrag:", "a=ice-pwd:" }, .{ &ufrag, &password }) |prefix, seen| {
            if (std.mem.startsWith(u8, line, prefix)) {
                if (seen.* or line.len == prefix.len) return error.InvalidDescription;
                seen.* = true;
            }
        }
    }
    if (!ufrag or !password or candidates == 0) return error.InvalidDescription;
}

pub fn Channel(comptime StreamType: type) type {
    return struct {
        const Self = @This();
        stream: *StreamType,
        io: std.Io,
        deadline: i96,
        cancel: ?*sync.CancelToken,
        busy: *std.atomic.Value(bool),
        next: enum { send_request, read_request, send_offer, read_offer, send_answer, read_answer, done },

        // The caller validates stream/connection ownership and retains the stream handle until deinit.
        pub fn init(stream: *StreamType, io: std.Io, role: Role, busy: *std.atomic.Value(bool), opts: types.IoOptions) !Self {
            if (busy.swap(true, .acq_rel)) return error.AttemptInProgress;
            return .{
                .stream = stream,
                .io = io,
                .deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, opts.timeout_ms orelse 5000) * std.time.ns_per_ms,
                .cancel = opts.cancel,
                .busy = busy,
                .next = if (role == .dialer) .send_request else .read_request,
            };
        }

        pub fn deinit(self: *Self) void {
            self.busy.store(false, .release);
            self.* = undefined;
        }

        pub fn remaining(self: *Self) !types.IoOptions {
            if (self.cancel) |token| if (token.isCanceled()) return error.Canceled;
            const ns = self.deadline - std.Io.Clock.awake.now(self.io).nanoseconds;
            if (ns <= 0) return error.DeadlineExceeded;
            return .{ .timeout_ms = @intCast(@divTrunc(ns + std.time.ns_per_ms - 1, std.time.ns_per_ms)), .cancel = self.cancel };
        }

        fn transfer(self: *Self, bytes: anytype, comptime writing: bool) !void {
            var pos: usize = 0;
            while (pos < bytes.len) {
                const opts = try self.remaining();
                const n = if (writing) try self.stream.writeWithOptions(bytes[pos..], opts) else try self.stream.readWithOptions(bytes[pos..], opts);
                if (n == 0) return error.TruncatedRecord;
                pos += n;
            }
        }

        fn send(self: *Self, kind: Kind, body: []const u8) !void {
            try checkLength(kind, body.len);
            if (body.len != 0) try validate(body);
            var header = [4]u8{ version, @backingInt(kind), 0, 0 };
            std.mem.writeInt(u16, header[2..4], @intCast(body.len), .big);
            try self.transfer(&header, true);
            try self.transfer(body, true);
            if (kind != .request) try self.stream.finishWrite();
            _ = try self.remaining();
        }

        fn expectFin(self: *Self) !void {
            var last: [1]u8 = undefined;
            if (try self.stream.readWithOptions(&last, try self.remaining()) != 0) return error.TrailingData;
            _ = try self.remaining();
        }

        fn readHeader(self: *Self, expected: Kind) !struct { kind: Kind, len: usize } {
            var h: [4]u8 = undefined;
            try self.transfer(&h, false);
            if (h[0] != version) return error.UnsupportedVersion;
            const kind: Kind = if (h[1] == @backingInt(expected))
                expected
            else if (expected != .request and h[1] == @backingInt(Kind.decline))
                .decline
            else
                return error.UnexpectedRecord;
            const len = std.mem.readInt(u16, h[2..4], .big);
            try checkLength(kind, len);
            return .{ .kind = kind, .len = len };
        }

        pub fn request(self: *Self) !void {
            const state = self.next;
            self.next = .done;
            switch (state) {
                .send_request => {
                    try self.send(.request, "");
                    self.next = .read_offer;
                },
                .read_request => {
                    _ = try self.readHeader(.request);
                    self.next = .send_offer;
                },
                else => return error.UnexpectedRecord,
            }
        }

        // null declines traversal without terminating the connection.
        pub fn writeDescription(self: *Self, body: ?[]const u8) !void {
            const state = self.next;
            self.next = .done;
            const kind: Kind = switch (state) {
                .send_offer => .offer,
                .send_answer => .answer,
                else => return error.UnexpectedRecord,
            };
            try self.send(if (body != null) kind else .decline, body orelse "");
            if (kind == .offer and body != null) self.next = .read_answer;
            if (kind == .offer and body == null) try self.expectFin();
        }

        pub fn readDescription(self: *Self, buf: *Buffer) ![:0]const u8 {
            const state = self.next;
            self.next = .done;
            const expected: Kind = switch (state) {
                .read_offer => .offer,
                .read_answer => .answer,
                else => return error.UnexpectedRecord,
            };
            const record = try self.readHeader(expected);
            try self.transfer(buf[0..record.len], false);
            try self.expectFin();
            if (record.kind == .decline) {
                if (expected == .offer) try self.stream.finishWrite();
                return error.Declined;
            }
            try validate(buf[0..record.len]);
            buf[record.len] = 0;
            if (expected == .offer) self.next = .send_answer;
            return buf[0..record.len :0];
        }
    };
}

const credentials = "a=ice-ufrag:test\r\na=ice-pwd:abcdefghijklmnopqrstuv\r\n";
const candidate = "a=candidate:1 1 UDP 123 127.0.0.1 1234 typ host\r\n";

test "ICE description bounds before parser handoff" {
    try checkLength(.answer, 4095);
    try std.testing.expectError(error.InvalidLength, checkLength(.answer, 4096));
    const sixteen = comptime blk: {
        var s: []const u8 = credentials;
        for (0..16) |_| s = s ++ candidate;
        break :blk s;
    };
    try validate(sixteen);
    try std.testing.expectError(error.TooManyCandidates, validate(sixteen ++ candidate));
    try std.testing.expectError(error.InvalidDescription, validate(credentials ++ candidate ++ "\x00"));
    try std.testing.expectError(error.InvalidDescription, validate(credentials ++ credentials ++ candidate));
    try std.testing.expectError(error.InvalidDescription, validate(credentials));
    try std.testing.expectError(error.InvalidDescription, validate(candidate));
}

test "ICE control on real streams isolates failed negotiations and never consumes application data" {
    const net = @import("../endpoint.zig");
    const conn_mod = @import("../core/connection.zig");
    const timeout = types.IoOptions{ .timeout_ms = 3000 };
    const Helpers = struct {
        fn admit(_: ?*anyopaque, _: types.PeerId, _: []const u8) types.AdmissionDecision {
            return .admit;
        }
        fn readBytes(s: *net.Stream, expected: []const u8) !void {
            var byte: [1]u8 = undefined;
            for (expected) |value| {
                try std.testing.expectEqual(1, try s.readWithOptions(&byte, timeout));
                try std.testing.expectEqual(value, byte[0]);
            }
        }
    };
    const alpn = "ice-control-test/v1";
    var a = try net.Endpoint.init(.{ .identity = try net.Identity.fromSeed(@splat(31)) });
    defer a.deinit();
    var b = try net.Endpoint.initWithRuntime(.{ .allocator = std.testing.allocator, .io = std.testing.io }, .{
        .identity = try net.Identity.fromSeed(@splat(32)),
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer b.deinit();
    try b.registerProtocol(alpn, .{ .admission_fn = Helpers.admit });
    try a.enrollPeer(b.peerId(), &.{.{ .address = b.listenAddress().? }});
    var out = try a.connect(b.peerId(), alpn);
    defer out.close();
    var incoming = try b.acceptConnectionWithOptions(alpn, timeout);
    defer incoming.close();
    var app = try out.openStream();
    defer app.close();
    const request_bytes = "\x01\x01\x00\x00";
    try app.writeAllWithOptions(request_bytes, timeout);
    var reader = try incoming.acceptStreamWithOptions(timeout);
    defer reader.close();
    try std.testing.expectError(error.WrongConnection, conn_mod.openIceControl(&out, &reader, timeout));
    {
        var uni = try out.openUniStream();
        defer uni.close();
        try std.testing.expectError(error.WrongDirection, conn_mod.openIceControl(&out, &uni, timeout));
        try uni.writeAllWithOptions("u", timeout);
        var remote_uni = try incoming.acceptStreamWithOptions(timeout);
        defer remote_uni.close();
        try Helpers.readBytes(&remote_uni, "u");
    }
    // Hand-encoded peer records, independent of the encoder under test.
    const cases = [_]struct { bytes: []const u8, err: anyerror }{
        .{ .bytes = "\x02\x02\x00\x01", .err = error.UnsupportedVersion },
        .{ .bytes = "\x01\x03\x00\x01", .err = error.UnexpectedRecord },
        .{ .bytes = "\x01\xff\x00\x00", .err = error.UnexpectedRecord },
        .{ .bytes = "\x01\x02\x10\x00", .err = error.InvalidLength },
        .{ .bytes = "\x01\x02\x00\x00", .err = error.InvalidLength },
        .{ .bytes = "\x01\x02\x00", .err = error.TruncatedRecord },
        .{ .bytes = "\x01\x02\x00\x02x", .err = error.TruncatedRecord },
        .{ .bytes = "\x01\x02\x00\x01x", .err = error.InvalidDescription },
        .{ .bytes = "\x01\x04\x00\x01x", .err = error.InvalidLength },
        .{ .bytes = "\x01\x04\x00\x00x", .err = error.TrailingData },
        .{ .bytes = "\x01\x04\x00\x00", .err = error.Declined },
    };
    var buf: Buffer = undefined;
    for (cases) |case| {
        var s = try out.openStream();
        defer s.close();
        var control = try conn_mod.openIceControl(&out, &s, timeout);
        defer control.deinit();
        try std.testing.expectError(error.AttemptInProgress, conn_mod.openIceControl(&out, &app, timeout));
        try control.request();
        var peer = try incoming.acceptStreamWithOptions(timeout);
        defer peer.close();
        try Helpers.readBytes(&peer, request_bytes);
        for (case.bytes) |byte| try peer.writeAllWithOptions(&.{byte}, timeout);
        try peer.finishWrite();
        try std.testing.expectError(case.err, control.readDescription(&buf));
        try std.testing.expectError(error.UnexpectedRecord, control.request());
    }
    // A partial header may not extend the deadline. Cancellation is scoped
    // to this attempt and a later stream can acquire the same connection.
    for ([_]bool{ true, false }) |cancel| {
        var token = net.CancelToken{};
        var s = try out.openStream();
        defer s.close();
        var control = try conn_mod.openIceControl(&out, &s, .{ .timeout_ms = if (cancel) 3000 else 150, .cancel = &token });
        defer control.deinit();
        try control.request();
        var peer = try incoming.acceptStreamWithOptions(timeout);
        defer peer.close();
        try peer.writeAllWithOptions("\x01", timeout);
        if (cancel) token.cancel();
        try std.testing.expectError(if (cancel) error.Canceled else error.DeadlineExceeded, control.readDescription(&buf));
    }
    // A peer that implements just the documented bytes must interoperate.
    {
        var s = try out.openStream();
        defer s.close();
        var control = try conn_mod.openIceControl(&out, &s, timeout);
        defer control.deinit();
        try control.request();
        var peer = try incoming.acceptStreamWithOptions(timeout);
        defer peer.close();
        try Helpers.readBytes(&peer, request_bytes);
        const offer = credentials ++ candidate;
        const answer = credentials ++ candidate ++ candidate;
        try peer.writeAllWithOptions(&.{ 1, 2, 0, offer.len }, timeout);
        try peer.writeAllWithOptions(offer, timeout);
        try peer.finishWrite();
        try std.testing.expectEqualSlices(u8, offer, try control.readDescription(&buf));
        try control.writeDescription(answer);
        try Helpers.readBytes(&peer, &.{ 1, 3, 0, answer.len });
        try Helpers.readBytes(&peer, answer);
        try std.testing.expectEqual(0, try peer.readWithOptions(buf[0..1], timeout));
    }
    try Helpers.readBytes(&reader, request_bytes);
    try reader.writeAllWithOptions("still open", timeout);
    try Helpers.readBytes(&app, "still open");
}
