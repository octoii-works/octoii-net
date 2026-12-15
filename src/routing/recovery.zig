const std = @import("std");

/// Retry an established relay registration, never the application operation.
pub const Policy = struct {
    initial_ms: u32 = 250,
    max_ms: u32 = 8000,
    max_attempts: u32 = 8,

    pub fn validate(self: Policy) !void {
        if (self.initial_ms == 0 or self.initial_ms > self.max_ms or self.max_attempts == 0)
            return error.InvalidConfig;
    }

    /// Exponential backoff with independent jitter in the upper half of each window.
    pub fn delay(self: Policy, attempt: u32, random: u8) u32 {
        const shift: u5 = @intCast(@min(attempt, 31));
        const window = @min(self.max_ms, self.initial_ms <<| shift);
        return window - @as(u32, @intCast(@as(u64, window) * random / 512));
    }
};

pub const Status = struct {
    phase: enum { connecting, online, backoff, offline } = .connecting,
    generation: u64 = 0,
    attempts: u32 = 0,
    last_error: ?anyerror = null,
};

pub fn retryable(err: anyerror) bool {
    return switch (err) {
        error.ConnectionRefused, error.ConnectionResetByPeer, error.NetworkUnreachable, error.HostUnreachable, error.NetworkDown, error.AddressUnavailable => true,
        error.ConnectionLost, error.DeadlineExceeded, error.RelayClosed, error.RelayUnavailable, error.DuplicateRegistration, error.Timeout => true,
        error.ConcurrencyUnavailable, error.ResourceExhausted => true,
        else => false,
    };
}

test "bounded retry windows and terminal trust failures" {
    const p = Policy{ .initial_ms = 200, .max_ms = 1000 };
    try std.testing.expectEqual(200, p.delay(0, 0));
    try std.testing.expectEqual(400, p.delay(1, 0));
    try std.testing.expectEqual(1000, p.delay(1000, 0));
    try std.testing.expect(p.delay(1000, 255) >= 500);
    try std.testing.expectError(error.InvalidConfig, (Policy{ .max_attempts = 0 }).validate());
    try std.testing.expectError(error.InvalidConfig, (Policy{ .initial_ms = 50, .max_ms = 49 }).validate());
    try std.testing.expect(retryable(error.ConnectionRefused));
    try std.testing.expect(!retryable(error.TlsHandshakeFailed));
    try std.testing.expect(!retryable(error.Unauthorized));
    try std.testing.expect(!retryable(error.ProtocolError));
    try std.testing.expect(!retryable(error.Canceled));
}
