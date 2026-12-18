const std = @import("std");
const contact_sync = @import("contact_sync.zig");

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
    /// Present for managed Host sessions (`attachRelayHost` / `submitAttachRelayHost`).
    /// Exposes desired vs. applied contact revisions separately from transport connectivity:
    /// `phase == .online` alone NEVER implies `applied_revision == desired_revision`.
    managed_contacts: ?contact_sync.Status = null,
};

pub fn retryable(err: anyerror) bool {
    return switch (err) {
        error.ConnectionRefused, error.ConnectionResetByPeer, error.NetworkUnreachable, error.HostUnreachable, error.NetworkDown, error.AddressUnavailable, error.InterfaceNotFound => true,
        error.ConnectionLost, error.DeadlineExceeded, error.RelayClosed, error.RelayUnavailable, error.DuplicateRegistration, error.Timeout => true,
        error.ConcurrencyUnavailable, error.ResourceExhausted => true,
        else => false,
    };
}

/// Bounded registration-recovery action emitted by `Machine` for the runtime adapter
/// to execute. Registration recovery never replays application data or streams.
pub const Action = union(enum) {
    /// Tear down or fence Relay-only routes for the lost WSS generation (validated
    /// direct paths survive; zero application replay).
    mark_link_lost: struct {
        err: anyerror,
        will_retry: bool,
    },
    /// Dispatch at most one off-Reactor registration attempt tagged with `token`.
    start_attempt: struct {
        token: u64,
        attempt: u32,
    },
    /// Install a freshly registered Relay client on the single-writer Reactor for
    /// `generation` (`initial` is true only for the first registration `generation == 1`).
    install_client: struct {
        generation: u64,
        initial: bool,
    },
    /// Dispose of a stale, superseded, or post-shutdown registered client without
    /// installing it or mutating active routes.
    discard_client,
};

/// Bounded value result of one pure transition in `Machine`: zero heap allocation,
/// explicit next monotonic deadline (`null` means no timed work).
pub const Step = struct {
    actions_buf: [2]Action = undefined,
    actions_len: u8 = 0,
    next_deadline_ns: ?i96 = null,

    pub fn actions(self: *const Step) []const Action {
        return self.actions_buf[0..self.actions_len];
    }

    fn push(self: *Step, action: Action) void {
        std.debug.assert(self.actions_len < self.actions_buf.len);
        self.actions_buf[self.actions_len] = action;
        self.actions_len += 1;
    }
};

/// Pure Sans-I/O Relay registration recovery state machine (RFC-0009 S1 + S2).
///
/// Consumes explicit monotonic timestamps (`now_ns`), explicit jitter samples (`u8`),
/// and explicit lifecycle/completion events; returns bounded actions and the exact
/// next monotonic deadline (`null` when idle, in-flight, or offline).
///
/// The exact same implementation drives production `RelaySession` recovery on the
/// per-Endpoint Reactor and deterministic virtual-clock replay tests.
pub const Machine = struct {
    pub const initial_attempt_token: u64 = 1;

    policy: ?Policy = null,
    status: Status = .{},
    attempt_token: u64 = initial_attempt_token,
    in_flight_token: ?u64 = initial_attempt_token,
    retry_deadline_ns: ?i96 = null,
    network_changed_during_attempt: bool = false,
    /// True while a scoped dialer's target Host is locally revoked: suppresses all new
    /// reconnect attempts and backoff timers until explicit `onTargetReenrolled`.
    target_revoked: bool = false,
    /// True when the sole in-flight reconnect attempt started BEFORE a revocation event
    /// and therefore MUST be discarded even if `onTargetReenrolled` ran before it returned.
    in_flight_revoked: bool = false,
    shut_down: bool = false,

    /// Create a recovery machine whose initial registration (`attachRelay` / `attachRelayPeers`)
    /// is in flight under `initial_attempt_token`. `policy` must already be validated when non-null.
    pub fn init(policy: ?Policy) Machine {
        return .{
            .policy = policy,
            .status = .{ .phase = .connecting, .generation = 0, .attempts = 0, .last_error = null },
            .attempt_token = initial_attempt_token,
            .in_flight_token = initial_attempt_token,
            .retry_deadline_ns = null,
            .network_changed_during_attempt = false,
            .target_revoked = false,
            .in_flight_revoked = false,
            .shut_down = false,
        };
    }

    /// Nearest monotonic deadline required by this machine, or `null` if no timed work is armed.
    pub fn nextDeadlineNs(self: *const Machine) ?i96 {
        if (self.shut_down or self.target_revoked or self.status.phase != .backoff) return null;
        return self.retry_deadline_ns;
    }

    /// True iff `token` matches the sole active, non-revoked in-flight registration attempt.
    pub fn canAcceptAttempt(self: *const Machine, token: u64) bool {
        return !self.shut_down and
            !self.target_revoked and
            !self.in_flight_revoked and
            self.status.phase == .connecting and
            self.in_flight_token == token;
    }

    /// Established online WSS link failed with `err` at `now_ns`.
    pub fn onLinkLost(self: *Machine, err: anyerror, now_ns: i96, jitter: u8) Step {
        var step = Step{ .next_deadline_ns = self.nextDeadlineNs() };
        if (self.status.phase != .online) return step;

        self.in_flight_token = null;
        self.in_flight_revoked = false;
        self.network_changed_during_attempt = false;
        self.status.last_error = err;

        const can_retry = !self.shut_down and self.policy != null and retryable(err);
        if (can_retry) {
            const pol = self.policy.?;
            self.status.phase = .backoff;
            self.status.attempts = 0;
            if (self.target_revoked) {
                // Keep reconnect paused with zero timer/attempts until explicit `onTargetReenrolled`.
                self.retry_deadline_ns = null;
                self.status.last_error = error.PeerRevoked;
            } else {
                const delay_ns: i96 = @as(i96, pol.delay(0, jitter)) * std.time.ns_per_ms;
                self.retry_deadline_ns = now_ns +| delay_ns;
            }
            step.push(.{ .mark_link_lost = .{ .err = err, .will_retry = true } });
        } else {
            self.status.phase = .offline;
            self.retry_deadline_ns = null;
            step.push(.{ .mark_link_lost = .{ .err = err, .will_retry = false } });
        }
        step.next_deadline_ns = self.nextDeadlineNs();
        return step;
    }

    /// Advance the machine when the monotonic clock reaches `now_ns`.
    /// Spurious wakes prior to `retry_deadline_ns` emit zero actions and preserve the deadline.
    pub fn onDeadline(self: *Machine, now_ns: i96) Step {
        var step = Step{ .next_deadline_ns = self.nextDeadlineNs() };
        if (self.shut_down or self.target_revoked or self.status.phase != .backoff) return step;
        const dl = self.retry_deadline_ns orelse return step;
        if (now_ns < dl) return step;

        self.beginReconnectAttempt(&step);
        return step;
    }

    /// Host reported a wake or network change at `now_ns`.
    /// - In `.backoff`: cancels the remaining sleep and emits one immediate attempt (unless suppressed by target revocation).
    /// - In `.connecting`: records the change without spawning a second concurrent attempt.
    /// - In `.online` or `.offline`: no recovery transition (online reachability is probed separately;
    ///   terminal `.offline` is never resurrected).
    pub fn onNetworkChanged(self: *Machine, now_ns: i96) Step {
        _ = now_ns;
        var step = Step{ .next_deadline_ns = self.nextDeadlineNs() };
        if (self.shut_down or self.target_revoked) return step;
        switch (self.status.phase) {
            .backoff => self.beginReconnectAttempt(&step),
            .connecting => {
                if (self.status.generation > 0 and self.in_flight_token != null) {
                    self.network_changed_during_attempt = true;
                }
            },
            .online, .offline => {},
        }
        return step;
    }

    /// Scoped dialer target Host was locally revoked. Immediately suppresses any armed
    /// backoff timer and marks any in-flight reconnect attempt as stale so zero new Relay
    /// registration attempts occur while the target remains revoked.
    pub fn onTargetRevoked(self: *Machine) Step {
        if (self.shut_down) return .{ .next_deadline_ns = null };
        self.target_revoked = true;
        self.retry_deadline_ns = null;
        self.network_changed_during_attempt = false;
        if (self.status.phase == .connecting and self.status.generation > 0 and self.in_flight_token != null) {
            self.in_flight_revoked = true;
        }
        if (self.status.phase == .backoff) {
            self.status.last_error = error.PeerRevoked;
        }
        return .{ .next_deadline_ns = null };
    }

    /// Scoped dialer target Host was explicitly re-enrolled (`enrollPeer`). Clears revocation
    /// suppression and, if reconnect was paused in `.backoff` waiting for re-authorization,
    /// dispatches ONE fresh authorized reconnect attempt (still preserving `in_flight_revoked`
    /// so an older pre-revocation attempt already in flight is still discarded).
    pub fn onTargetReenrolled(self: *Machine, now_ns: i96) Step {
        _ = now_ns;
        var step = Step{ .next_deadline_ns = self.nextDeadlineNs() };
        if (self.shut_down) return step;
        const was_revoked = self.target_revoked;
        self.target_revoked = false;
        if (self.status.phase == .backoff and self.retry_deadline_ns == null and (was_revoked or self.status.last_error == @as(?anyerror, error.PeerRevoked))) {
            self.status.attempts = 0;
            self.status.last_error = null;
            self.beginReconnectAttempt(&step);
        }
        step.next_deadline_ns = self.nextDeadlineNs();
        return step;
    }

    /// Runtime observed that `token` cannot be dispatched or adopted because the scoped
    /// dialer's target Host is currently revoked. Transitions to suppressed `.backoff`
    /// with zero timer/attempt burn until explicit `onTargetReenrolled`.
    pub fn onAttemptTargetRevoked(self: *Machine, token: u64) Step {
        var step = Step{ .next_deadline_ns = self.nextDeadlineNs() };
        if (self.shut_down or self.status.phase != .connecting or self.in_flight_token != token) {
            return step;
        }
        self.target_revoked = true;
        self.in_flight_token = null;
        self.in_flight_revoked = false;
        self.retry_deadline_ns = null;
        self.network_changed_during_attempt = false;
        if (self.status.generation == 0 or self.policy == null) {
            self.status.phase = .offline;
            self.status.last_error = error.PeerRevoked;
        } else {
            self.status.phase = .backoff;
            self.status.attempts = 0;
            self.status.last_error = error.PeerRevoked;
        }
        step.next_deadline_ns = null;
        return step;
    }

    /// Runtime discarded stale pre-revocation reconnect attempt `token` AFTER the target
    /// Host was already explicitly re-enrolled (`entry.revoked == false`). Emits ONE fresh
    /// authorized reconnect attempt bounded by `Policy.max_attempts` instead of permanently
    /// bricking the session offline.
    pub fn onAttemptSupersededByReenroll(self: *Machine, token: u64, now_ns: i96, jitter: u8) Step {
        _ = now_ns;
        _ = jitter;
        var step = Step{ .next_deadline_ns = self.nextDeadlineNs() };
        if (self.shut_down or self.status.phase != .connecting or self.in_flight_token != token) {
            return step;
        }
        self.in_flight_token = null;
        self.in_flight_revoked = false;
        self.target_revoked = false;
        self.retry_deadline_ns = null;
        self.network_changed_during_attempt = false;
        if (self.status.generation == 0 or self.policy == null) {
            self.status.phase = .offline;
            self.status.last_error = error.PeerRevoked;
            step.next_deadline_ns = null;
            return step;
        }
        self.status.last_error = error.PeerRevoked;
        self.beginReconnectAttempt(&step);
        return step;
    }

    /// Runtime could not arm a bounded timer slot for `.backoff` (e.g. `Limits.max_timers` exhausted).
    /// Fails closed to `.offline` without spinning or bypassing timer budgets.
    pub fn onBackoffTimerUnavailable(self: *Machine, err: anyerror) Step {
        var step = Step{};
        if (self.status.phase != .backoff) {
            step.next_deadline_ns = self.nextDeadlineNs();
            return step;
        }
        self.retry_deadline_ns = null;
        self.in_flight_token = null;
        self.network_changed_during_attempt = false;
        self.status.phase = .offline;
        self.status.last_error = err;
        step.next_deadline_ns = null;
        return step;
    }

    /// Runtime could not dispatch the emitted `.start_attempt` (e.g. worker/timer capacity exhausted).
    /// Reschedules under the existing retry policy without spinning, or transitions to `.offline`
    /// when non-retryable or `max_attempts` is reached.
    pub fn onDispatchFailed(self: *Machine, token: u64, err: anyerror, now_ns: i96, jitter: u8) Step {
        // Never allow a recorded network change to turn capacity exhaustion into a tight spin loop.
        if (self.in_flight_token == token) {
            self.network_changed_during_attempt = false;
        }
        return self.finishAttemptFailure(token, err, now_ns, jitter);
    }

    /// Off-Reactor registration attempt `token` failed with `err` at `now_ns`.
    /// Stale or post-shutdown tokens are ignored without mutating state.
    pub fn onAttemptFailed(self: *Machine, token: u64, err: anyerror, now_ns: i96, jitter: u8) Step {
        return self.finishAttemptFailure(token, err, now_ns, jitter);
    }

    /// Off-Reactor registration attempt `token` succeeded at `now_ns`.
    /// Authorizes installation ONLY if `token` matches the sole active non-revoked in-flight
    /// attempt and the machine has not shut down; otherwise instructs the runtime to discard
    /// the client (and starts a fresh post-re-enroll attempt when superseded by re-enrollment).
    pub fn onAttemptSucceeded(self: *Machine, token: u64, now_ns: i96) Step {
        _ = now_ns;
        var step = Step{};
        if (self.shut_down or self.status.phase != .connecting or self.in_flight_token != token) {
            step.push(.discard_client);
            step.next_deadline_ns = self.nextDeadlineNs();
            return step;
        }
        if (self.target_revoked) {
            step.push(.discard_client);
            self.in_flight_token = null;
            self.in_flight_revoked = false;
            self.retry_deadline_ns = null;
            self.network_changed_during_attempt = false;
            if (self.status.generation == 0 or self.policy == null) {
                self.status.phase = .offline;
            } else {
                self.status.phase = .backoff;
                self.status.attempts = 0;
            }
            self.status.last_error = error.PeerRevoked;
            step.next_deadline_ns = null;
            return step;
        }
        if (self.in_flight_revoked) {
            step.push(.discard_client);
            self.in_flight_token = null;
            self.in_flight_revoked = false;
            self.retry_deadline_ns = null;
            self.network_changed_during_attempt = false;
            self.status.last_error = error.PeerRevoked;
            self.beginReconnectAttempt(&step);
            return step;
        }
        const is_initial = (self.status.generation == 0);
        self.in_flight_token = null;
        self.in_flight_revoked = false;
        self.retry_deadline_ns = null;
        self.network_changed_during_attempt = false;
        const next_gen = self.status.generation +| 1;
        self.status = .{
            .phase = .online,
            .generation = next_gen,
            .attempts = 0,
            .last_error = null,
        };
        step.push(.{ .install_client = .{ .generation = next_gen, .initial = is_initial } });
        step.next_deadline_ns = null;
        return step;
    }

    /// Endpoint is shutting down. Invalidates any pending backoff or in-flight attempt so
    /// late completions are discarded and no further timed work is armed.
    pub fn onShutdown(self: *Machine) Step {
        self.shut_down = true;
        self.in_flight_token = null;
        self.in_flight_revoked = false;
        self.retry_deadline_ns = null;
        self.network_changed_during_attempt = false;
        self.status.phase = .offline;
        if (self.status.last_error == null) self.status.last_error = error.EndpointClosed;
        return .{ .next_deadline_ns = null };
    }

    fn nextToken(self: *Machine) u64 {
        self.attempt_token +|= 1;
        if (self.attempt_token == 0) self.attempt_token = 1;
        return self.attempt_token;
    }

    fn beginReconnectAttempt(self: *Machine, step: *Step) void {
        const pol = self.policy orelse {
            self.retry_deadline_ns = null;
            self.status.phase = .offline;
            step.next_deadline_ns = null;
            return;
        };
        if (self.status.attempts >= pol.max_attempts) {
            self.retry_deadline_ns = null;
            self.status.phase = .offline;
            step.next_deadline_ns = null;
            return;
        }
        self.retry_deadline_ns = null;
        self.network_changed_during_attempt = false;
        self.status.phase = .connecting;
        self.status.attempts +|= 1;
        const token = self.nextToken();
        self.in_flight_token = token;
        step.push(.{ .start_attempt = .{ .token = token, .attempt = self.status.attempts } });
        step.next_deadline_ns = null;
    }

    fn finishAttemptFailure(self: *Machine, token: u64, err: anyerror, now_ns: i96, jitter: u8) Step {
        var step = Step{ .next_deadline_ns = self.nextDeadlineNs() };
        if (self.shut_down or self.status.phase != .connecting or self.in_flight_token != token) {
            return step;
        }
        const was_in_flight_revoked = self.in_flight_revoked;
        self.in_flight_token = null;
        self.in_flight_revoked = false;
        self.status.last_error = err;

        // Initial registration (generation == 0) is never retried; caller observes failure directly.
        if (self.status.generation == 0) {
            self.network_changed_during_attempt = false;
            self.retry_deadline_ns = null;
            self.status.phase = .offline;
            step.next_deadline_ns = null;
            return step;
        }

        const pol = self.policy orelse {
            self.network_changed_during_attempt = false;
            self.retry_deadline_ns = null;
            self.status.phase = .offline;
            step.next_deadline_ns = null;
            return step;
        };

        if (self.target_revoked) {
            // Remain paused with zero timer/attempt burn until explicit `onTargetReenrolled`.
            self.network_changed_during_attempt = false;
            self.retry_deadline_ns = null;
            self.status.phase = .backoff;
            self.status.attempts = 0;
            self.status.last_error = error.PeerRevoked;
            step.next_deadline_ns = null;
            return step;
        }

        if (was_in_flight_revoked) {
            // Prior pre-revocation attempt failed after explicit re-enrollment: start ONE
            // fresh authorized attempt (bounded by `pol.max_attempts`).
            self.beginReconnectAttempt(&step);
            return step;
        }

        if (!retryable(err) or self.status.attempts >= pol.max_attempts) {
            self.network_changed_during_attempt = false;
            self.retry_deadline_ns = null;
            self.status.phase = .offline;
            step.next_deadline_ns = null;
            return step;
        }

        // If a network change occurred while this failed attempt was in flight, consume it
        // once to retry immediately without waiting a stale backoff window (still bounded by
        // `max_attempts`, and capacity exhaustion clears this flag to prevent spin loops).
        if (self.network_changed_during_attempt) {
            self.beginReconnectAttempt(&step);
            return step;
        }

        self.status.phase = .backoff;
        const delay_ns: i96 = @as(i96, pol.delay(self.status.attempts, jitter)) * std.time.ns_per_ms;
        self.retry_deadline_ns = now_ns +| delay_ns;
        step.next_deadline_ns = self.nextDeadlineNs();
        return step;
    }
};

test "bounded retry windows and terminal trust failures" {
    const p = Policy{ .initial_ms = 200, .max_ms = 1000 };
    try std.testing.expectEqual(200, p.delay(0, 0));
    try std.testing.expectEqual(400, p.delay(1, 0));
    try std.testing.expectEqual(1000, p.delay(1000, 0));
    try std.testing.expect(p.delay(1000, 255) >= 500);
    try std.testing.expectError(error.InvalidConfig, (Policy{ .max_attempts = 0 }).validate());
    try std.testing.expectError(error.InvalidConfig, (Policy{ .initial_ms = 50, .max_ms = 49 }).validate());
    try std.testing.expect(retryable(error.ConnectionRefused));
    try std.testing.expect(retryable(error.ResourceExhausted));
    try std.testing.expect(retryable(error.ConcurrencyUnavailable));
    try std.testing.expect(!retryable(error.TlsHandshakeFailed));
    try std.testing.expect(!retryable(error.Unauthorized));
    try std.testing.expect(!retryable(error.ProtocolError));
    try std.testing.expect(!retryable(error.Canceled));
    try std.testing.expect(!retryable(error.OutOfMemory));
    try std.testing.expect(!retryable(error.InvalidConfig));
}

test "S1+S2 recovery.Machine: backoff boundaries, jitter floor, maxInt saturation, and reset on online" {
    // Minimum legal window (1ms) with max jitter (255) still produces >= 1ms delay (never 0).
    const min_pol = Policy{ .initial_ms = 1, .max_ms = 1, .max_attempts = 1 };
    try min_pol.validate();
    try std.testing.expectEqual(@as(u32, 1), min_pol.delay(0, 0));
    try std.testing.expectEqual(@as(u32, 1), min_pol.delay(0, 255));

    // Extreme maxInt(u32) policy + huge attempt never overflows.
    const huge_pol = Policy{
        .initial_ms = std.math.maxInt(u32),
        .max_ms = std.math.maxInt(u32),
        .max_attempts = 2,
    };
    try huge_pol.validate();
    try std.testing.expectEqual(std.math.maxInt(u32), huge_pol.delay(1000, 0));
    try std.testing.expect(huge_pol.delay(1000, 255) >= std.math.maxInt(u32) / 2);

    // max_attempts == 1 executes exactly one attempt and stops offline on failure.
    var m1 = Machine.init(min_pol);
    const s_init = m1.onAttemptSucceeded(Machine.initial_attempt_token, 0);
    try std.testing.expectEqual(@as(usize, 1), s_init.actions().len);
    try std.testing.expectEqual(Action{ .install_client = .{ .generation = 1, .initial = true } }, s_init.actions()[0]);
    try std.testing.expectEqual(@as(?i96, null), s_init.next_deadline_ns);

    const s_lost = m1.onLinkLost(error.ConnectionLost, 100 * std.time.ns_per_ms, 255);
    try std.testing.expectEqual(Action{ .mark_link_lost = .{ .err = error.ConnectionLost, .will_retry = true } }, s_lost.actions()[0]);
    try std.testing.expectEqual(@as(?i96, 101 * std.time.ns_per_ms), s_lost.next_deadline_ns);
    // Early spurious wake emits zero actions and keeps exact deadline.
    const s_early = m1.onDeadline(100 * std.time.ns_per_ms + 999_999);
    try std.testing.expectEqual(@as(usize, 0), s_early.actions().len);
    try std.testing.expectEqual(@as(?i96, 101 * std.time.ns_per_ms), s_early.next_deadline_ns);

    const s_due = m1.onDeadline(101 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(usize, 1), s_due.actions().len);
    const tok1 = s_due.actions()[0].start_attempt.token;
    try std.testing.expectEqual(@as(u32, 1), s_due.actions()[0].start_attempt.attempt);
    try std.testing.expectEqual(@as(?i96, null), s_due.next_deadline_ns);

    const s_fail = m1.onAttemptFailed(tok1, error.ConnectionRefused, 105 * std.time.ns_per_ms, 0);
    try std.testing.expectEqual(@as(usize, 0), s_fail.actions().len);
    try std.testing.expectEqual(@as(?i96, null), s_fail.next_deadline_ns);
    try std.testing.expectEqual(@FieldType(Status, "phase").offline, m1.status.phase);
    try std.testing.expectEqual(@as(u32, 1), m1.status.attempts);
    try std.testing.expectEqual(@as(?anyerror, error.ConnectionRefused), m1.status.last_error);

    // Healthy recovery resets attempts and backoff window back to initial_ms.
    const pol = Policy{ .initial_ms = 200, .max_ms = 1600, .max_attempts = 4 };
    var m2 = Machine.init(pol);
    _ = m2.onAttemptSucceeded(Machine.initial_attempt_token, 0);
    const l1 = m2.onLinkLost(error.RelayClosed, 0, 0);
    try std.testing.expectEqual(@as(?i96, 200 * std.time.ns_per_ms), l1.next_deadline_ns);
    const d1 = m2.onDeadline(200 * std.time.ns_per_ms);
    const f1 = m2.onAttemptFailed(d1.actions()[0].start_attempt.token, error.ConnectionRefused, 210 * std.time.ns_per_ms, 0);
    try std.testing.expectEqual(@as(?i96, (210 + 400) * std.time.ns_per_ms), f1.next_deadline_ns);
    const d2 = m2.onDeadline(610 * std.time.ns_per_ms);
    const ok2 = m2.onAttemptSucceeded(d2.actions()[0].start_attempt.token, 620 * std.time.ns_per_ms);
    try std.testing.expectEqual(Action{ .install_client = .{ .generation = 2, .initial = false } }, ok2.actions()[0]);
    try std.testing.expectEqual(@as(u32, 0), m2.status.attempts);
    try std.testing.expectEqual(@as(?anyerror, null), m2.status.last_error);
    try std.testing.expectEqual(@as(?i96, null), ok2.next_deadline_ns);
    // Next outage starts fresh from initial_ms (200ms), NOT 800ms.
    const l2 = m2.onLinkLost(error.ConnectionLost, 10_000 * std.time.ns_per_ms, 0);
    try std.testing.expectEqual(@as(?i96, 10_200 * std.time.ns_per_ms), l2.next_deadline_ns);
}

test "S1+S2 recovery.Machine: same-timestamp event orderings (deadline/shutdown/networkChanged/completion)" {
    const pol = Policy{ .initial_ms = 100, .max_ms = 1000, .max_attempts = 4 };
    const t_due: i96 = 100 * std.time.ns_per_ms;

    // 1a. Equal timestamp T: onDeadline(T) -> onShutdown() -> late onAttemptSucceeded(tok, T) MUST discard.
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        _ = m.onLinkLost(error.ConnectionLost, 0, 0);
        const s_due = m.onDeadline(t_due);
        const tok = s_due.actions()[0].start_attempt.token;
        const s_sd = m.onShutdown();
        try std.testing.expectEqual(@as(?i96, null), s_sd.next_deadline_ns);
        const s_late = m.onAttemptSucceeded(tok, t_due);
        try std.testing.expectEqual(@as(usize, 1), s_late.actions().len);
        try std.testing.expectEqual(Action.discard_client, s_late.actions()[0]);
        try std.testing.expectEqual(@as(u64, 1), m.status.generation);
        try std.testing.expectEqual(@FieldType(Status, "phase").offline, m.status.phase);
    }

    // 1b. Equal timestamp T: onShutdown() -> onDeadline(T) MUST emit zero actions.
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        _ = m.onLinkLost(error.ConnectionLost, 0, 0);
        _ = m.onShutdown();
        const s_due = m.onDeadline(t_due);
        try std.testing.expectEqual(@as(usize, 0), s_due.actions().len);
        try std.testing.expectEqual(@as(?i96, null), s_due.next_deadline_ns);
    }

    // 2a. Equal timestamp T during backoff: onNetworkChanged(T) -> onDeadline(T) emits at most ONE attempt.
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        _ = m.onLinkLost(error.ConnectionLost, 0, 0);
        const s_nc = m.onNetworkChanged(t_due);
        try std.testing.expectEqual(@as(usize, 1), s_nc.actions().len);
        try std.testing.expectEqual(@as(u32, 1), s_nc.actions()[0].start_attempt.attempt);
        const s_due = m.onDeadline(t_due);
        try std.testing.expectEqual(@as(usize, 0), s_due.actions().len);
        try std.testing.expectEqual(@as(u32, 1), m.status.attempts);
    }

    // 2b. Equal timestamp T during backoff: onDeadline(T) -> onNetworkChanged(T) emits ONE attempt,
    //     records pending change without double-spawning, and consumes it once if the attempt fails.
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        _ = m.onLinkLost(error.ConnectionLost, 0, 0);
        const s_due = m.onDeadline(t_due);
        try std.testing.expectEqual(@as(usize, 1), s_due.actions().len);
        const tok1 = s_due.actions()[0].start_attempt.token;
        const s_nc = m.onNetworkChanged(t_due);
        try std.testing.expectEqual(@as(usize, 0), s_nc.actions().len);
        try std.testing.expectEqual(@as(u32, 1), m.status.attempts);
        // If tok1 fails with retryable error, the recorded network change triggers attempt 2 immediately,
        // and clears the flag so attempt 2 failure returns to normal bounded backoff.
        const s_f1 = m.onAttemptFailed(tok1, error.ConnectionRefused, t_due, 0);
        try std.testing.expectEqual(@as(usize, 1), s_f1.actions().len);
        const tok2 = s_f1.actions()[0].start_attempt.token;
        try std.testing.expectEqual(@as(u32, 2), s_f1.actions()[0].start_attempt.attempt);
        const s_f2 = m.onAttemptFailed(tok2, error.ConnectionRefused, t_due, 0);
        try std.testing.expectEqual(@as(usize, 0), s_f2.actions().len);
        try std.testing.expect(s_f2.next_deadline_ns.? > t_due);
    }

    // 3a/3b. Equal timestamp T during connecting: completion vs shutdown in both orders.
    {
        var ma = Machine.init(pol);
        _ = ma.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        _ = ma.onLinkLost(error.ConnectionLost, 0, 0);
        const tok_a = ma.onDeadline(t_due).actions()[0].start_attempt.token;
        const ok_a = ma.onAttemptSucceeded(tok_a, t_due);
        try std.testing.expectEqual(Action{ .install_client = .{ .generation = 2, .initial = false } }, ok_a.actions()[0]);
        const sd_a = ma.onShutdown();
        try std.testing.expectEqual(@as(?i96, null), sd_a.next_deadline_ns);
        try std.testing.expectEqual(@as(u64, 2), ma.status.generation);

        var mb = Machine.init(pol);
        _ = mb.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        _ = mb.onLinkLost(error.ConnectionLost, 0, 0);
        const tok_b = mb.onDeadline(t_due).actions()[0].start_attempt.token;
        _ = mb.onShutdown();
        const late_b = mb.onAttemptSucceeded(tok_b, t_due);
        try std.testing.expectEqual(Action.discard_client, late_b.actions()[0]);
        try std.testing.expectEqual(@as(u64, 1), mb.status.generation);
        try std.testing.expectEqual(@FieldType(Status, "phase").offline, mb.status.phase);
    }
}

test "S1+S2 recovery.Machine: capacity exhaustion reschedules without spinning and settles cleanly" {
    const pol = Policy{ .initial_ms = 100, .max_ms = 800, .max_attempts = 3 };

    // 1. Worker/concurrency exhaustion reschedules under existing backoff policy (NEVER spins at now_ns),
    //    even if networkChanged arrived during the attempt, and succeeds once capacity returns.
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        const l = m.onLinkLost(error.ConnectionLost, 0, 0);
        var now = l.next_deadline_ns.?;

        // Attempt 1 fails dispatch with ResourceExhausted.
        const a1 = m.onDeadline(now);
        const tok1 = a1.actions()[0].start_attempt.token;
        _ = m.onNetworkChanged(now); // must NOT cause spin on capacity failure
        const d1 = m.onDispatchFailed(tok1, error.ResourceExhausted, now, 128);
        try std.testing.expectEqual(@as(usize, 0), d1.actions().len);
        try std.testing.expectEqual(@FieldType(Status, "phase").backoff, m.status.phase);
        try std.testing.expectEqual(@as(?anyerror, error.ResourceExhausted), m.status.last_error);
        try std.testing.expect(d1.next_deadline_ns.? > now);

        // Attempt 2 fails dispatch with ConcurrencyUnavailable.
        now = d1.next_deadline_ns.?;
        const a2 = m.onDeadline(now);
        const tok2 = a2.actions()[0].start_attempt.token;
        const d2 = m.onDispatchFailed(tok2, error.ConcurrencyUnavailable, now, 64);
        try std.testing.expectEqual(@FieldType(Status, "phase").backoff, m.status.phase);
        try std.testing.expect(d2.next_deadline_ns.? > now);

        // Attempt 3 succeeds once capacity recovers.
        now = d2.next_deadline_ns.?;
        const a3 = m.onDeadline(now);
        const tok3 = a3.actions()[0].start_attempt.token;
        const ok3 = m.onAttemptSucceeded(tok3, now + 5 * std.time.ns_per_ms);
        try std.testing.expectEqual(Action{ .install_client = .{ .generation = 2, .initial = false } }, ok3.actions()[0]);
        try std.testing.expectEqual(@as(u32, 0), m.status.attempts);
        try std.testing.expectEqual(@as(?anyerror, null), m.status.last_error);
    }

    // 2. Sustained worker exhaustion stops at max_attempts with phase == .offline and next_deadline == null.
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        var now = m.onLinkLost(error.ConnectionLost, 0, 0).next_deadline_ns.?;
        for (0..pol.max_attempts) |i| {
            const a = m.onDeadline(now);
            const tok = a.actions()[0].start_attempt.token;
            const d = m.onDispatchFailed(tok, error.ResourceExhausted, now, 0);
            if (i + 1 < pol.max_attempts) {
                try std.testing.expectEqual(@FieldType(Status, "phase").backoff, m.status.phase);
                try std.testing.expect(d.next_deadline_ns.? > now);
                now = d.next_deadline_ns.?;
            } else {
                try std.testing.expectEqual(@FieldType(Status, "phase").offline, m.status.phase);
                try std.testing.expectEqual(@as(?i96, null), d.next_deadline_ns);
                try std.testing.expectEqual(pol.max_attempts, m.status.attempts);
            }
        }
        // Network change cannot resurrect terminal offline.
        try std.testing.expectEqual(@as(usize, 0), m.onNetworkChanged(now + 1000).actions().len);
    }

    // 3. Backoff timer budget exhaustion fails closed to .offline with zero spin.
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        _ = m.onLinkLost(error.ConnectionLost, 0, 0);
        const tu = m.onBackoffTimerUnavailable(error.ResourceExhausted);
        try std.testing.expectEqual(@FieldType(Status, "phase").offline, m.status.phase);
        try std.testing.expectEqual(@as(?anyerror, error.ResourceExhausted), m.status.last_error);
        try std.testing.expectEqual(@as(?i96, null), tu.next_deadline_ns);
    }
}

test "S1+S2 recovery.Machine: non-retryable errors, initial failure, and zero application replay" {
    const pol = Policy{ .initial_ms = 100, .max_ms = 1000, .max_attempts = 8 };
    const terminal_errs = [_]anyerror{
        error.Unauthorized,
        error.TlsHandshakeFailed,
        error.ProtocolError,
        error.InvalidConfig,
        error.Canceled,
        error.EndpointClosed,
        error.OutOfMemory,
        error.PeerRevoked,
    };

    for (terminal_errs) |err| {
        // Non-retryable on established link loss -> immediate offline, will_retry=false, no deadline.
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        const s = m.onLinkLost(err, 1000, 0);
        try std.testing.expectEqual(@as(usize, 1), s.actions().len);
        try std.testing.expectEqual(Action{ .mark_link_lost = .{ .err = err, .will_retry = false } }, s.actions()[0]);
        try std.testing.expectEqual(@FieldType(Status, "phase").offline, m.status.phase);
        try std.testing.expectEqual(@as(?i96, null), s.next_deadline_ns);

        // Non-retryable during reconnect attempt -> immediate offline even on attempt 1 of 8.
        var m2 = Machine.init(pol);
        _ = m2.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        const dl = m2.onLinkLost(error.ConnectionLost, 0, 0).next_deadline_ns.?;
        const tok = m2.onDeadline(dl).actions()[0].start_attempt.token;
        const sf = m2.onAttemptFailed(tok, err, dl + 5, 0);
        try std.testing.expectEqual(@as(usize, 0), sf.actions().len);
        try std.testing.expectEqual(@FieldType(Status, "phase").offline, m2.status.phase);
        try std.testing.expectEqual(@as(?i96, null), sf.next_deadline_ns);
        try std.testing.expectEqual(@as(u32, 1), m2.status.attempts);
    }

    // Initial registration failure (generation == 0) is never retried even for retryable errors.
    {
        var m = Machine.init(pol);
        const sf = m.onAttemptFailed(Machine.initial_attempt_token, error.ConnectionRefused, 100, 0);
        try std.testing.expectEqual(@as(usize, 0), sf.actions().len);
        try std.testing.expectEqual(@FieldType(Status, "phase").offline, m.status.phase);
        try std.testing.expectEqual(@as(u64, 0), m.status.generation);
        try std.testing.expectEqual(@as(?i96, null), sf.next_deadline_ns);
    }

    // No reconnect policy (policy == null) -> established link loss goes straight to offline.
    {
        var m = Machine.init(null);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        const s = m.onLinkLost(error.ConnectionLost, 100, 0);
        try std.testing.expectEqual(Action{ .mark_link_lost = .{ .err = error.ConnectionLost, .will_retry = false } }, s.actions()[0]);
        try std.testing.expectEqual(@FieldType(Status, "phase").offline, m.status.phase);
        try std.testing.expectEqual(@as(?i96, null), s.next_deadline_ns);
    }
}

test "S1+S2+S3 recovery.Machine: 30-day deterministic virtual-clock replay with zero busy-spin and exact reproducibility" {
    const ReplaySummary = struct {
        final_gen: u64,
        total_turns: usize,
        total_attempts: usize,
        total_installs: usize,
        total_discards: usize,
        hash: u64,
    };

    const runTrace = struct {
        fn exec(seed: u64) !ReplaySummary {
            var prng = std.Random.DefaultPrng.init(seed);
            const rand = prng.random();
            const pol = Policy{ .initial_ms = 250, .max_ms = 8000, .max_attempts = 8 };
            var m = Machine.init(pol);

            const one_day_ns: i96 = 86_400 * std.time.ns_per_s;
            const horizon_ns: i96 = 30 * one_day_ns;
            var now_ns: i96 = 0;

            var total_turns: usize = 0;
            var total_attempts: usize = 0;
            var total_installs: usize = 0;
            var total_discards: usize = 0;
            var stale_tokens: [4]u64 = .{ 0, 0, 0, 0 };
            var stale_cursor: usize = 0;
            var hasher = std.hash.Wyhash.init(seed);

            // Initial registration succeeds at t = 10ms.
            now_ns = 10 * std.time.ns_per_ms;
            const init_step = m.onAttemptSucceeded(Machine.initial_attempt_token, now_ns);
            try std.testing.expectEqual(@as(usize, 1), init_step.actions().len);
            try std.testing.expectEqual(@as(?i96, null), init_step.next_deadline_ns);
            total_installs += 1;

            // Simulate 30 days of virtual time with repeated outages, capacity stalls,
            // network changes, spurious early wakes, and late stale completions — ZERO sleeps!
            var outage_idx: usize = 0;
            while (now_ns < horizon_ns) : (outage_idx += 1) {
                // Idle online period (several hours): nextDeadlineNs() MUST be null (infinite wait).
                try std.testing.expectEqual(@FieldType(Status, "phase").online, m.status.phase);
                try std.testing.expectEqual(@as(?i96, null), m.nextDeadlineNs());
                const idle_hours: i96 = @as(i96, rand.intRangeAtMost(u32, 6, 18)) * 3600 * std.time.ns_per_s;
                now_ns += idle_hours;
                if (now_ns >= horizon_ns) break;

                // Inject an occasional stale late completion while online -> MUST discard, never disturb gen!
                if (stale_tokens[0] != 0) {
                    const ds = m.onAttemptSucceeded(stale_tokens[0], now_ns);
                    try std.testing.expectEqual(Action.discard_client, ds.actions()[0]);
                    try std.testing.expectEqual(@as(?i96, null), ds.next_deadline_ns);
                    total_discards += 1;
                }

                // Trigger established link loss.
                const loss_step = m.onLinkLost(error.ConnectionLost, now_ns, rand.int(u8));
                total_turns += 1;
                try std.testing.expectEqual(@as(usize, 1), loss_step.actions().len);
                try std.testing.expect(loss_step.next_deadline_ns.? > now_ns);

                // Drive recovery until back online with strict finite turn guard (detects any busy-spin).
                var recovery_turns: usize = 0;
                const fail_count: usize = rand.intRangeAtMost(usize, 0, pol.max_attempts - 1);
                var failed_so_far: usize = 0;
                while (m.status.phase != .online) {
                    recovery_turns += 1;
                    try std.testing.expect(recovery_turns <= 64);
                    total_turns += 1;

                    const dl = m.nextDeadlineNs() orelse return error.MissingBackoffDeadline;
                    // Strict anti-spin invariant: every armed deadline MUST advance virtual time!
                    try std.testing.expect(dl > now_ns);

                    // Spurious early wake halfway through backoff MUST NOT emit actions or mutate deadline.
                    const mid = now_ns + @divTrunc(dl - now_ns, 2);
                    if (mid < dl) {
                        const sp = m.onDeadline(mid);
                        try std.testing.expectEqual(@as(usize, 0), sp.actions().len);
                        try std.testing.expectEqual(@as(?i96, dl), sp.next_deadline_ns);
                    }

                    // Occasionally fire networkChanged early to cut backoff short.
                    const step = if ((outage_idx + recovery_turns) % 5 == 0) blk: {
                        now_ns = mid;
                        break :blk m.onNetworkChanged(now_ns);
                    } else blk: {
                        now_ns = dl;
                        break :blk m.onDeadline(now_ns);
                    };

                    try std.testing.expectEqual(@as(usize, 1), step.actions().len);
                    try std.testing.expectEqual(@as(?i96, null), step.next_deadline_ns);
                    const start = step.actions()[0].start_attempt;
                    total_attempts += 1;
                    stale_tokens[stale_cursor % stale_tokens.len] = start.token;
                    stale_cursor += 1;

                    const tag_bytes = std.mem.asBytes(&start.token);
                    hasher.update(tag_bytes);

                    if (failed_so_far < fail_count) {
                        failed_so_far += 1;
                        if (failed_so_far % 2 == 1) {
                            // Simulate worker capacity exhaustion on dispatch.
                            const df = m.onDispatchFailed(start.token, error.ResourceExhausted, now_ns, rand.int(u8));
                            try std.testing.expect(df.next_deadline_ns.? > now_ns);
                        } else {
                            // Simulate transient dial failure after 15ms.
                            now_ns += 15 * std.time.ns_per_ms;
                            const af = m.onAttemptFailed(start.token, error.ConnectionRefused, now_ns, rand.int(u8));
                            try std.testing.expect(af.next_deadline_ns.? > now_ns);
                        }
                    } else {
                        now_ns += 10 * std.time.ns_per_ms;
                        const ok = m.onAttemptSucceeded(start.token, now_ns);
                        try std.testing.expectEqual(@as(usize, 1), ok.actions().len);
                        try std.testing.expectEqual(false, ok.actions()[0].install_client.initial);
                        try std.testing.expectEqual(@as(?i96, null), ok.next_deadline_ns);
                        total_installs += 1;
                    }
                }
            }

            // Final shutdown leaves zero deadlines and discards any late completion.
            const sd = m.onShutdown();
            try std.testing.expectEqual(@as(?i96, null), sd.next_deadline_ns);
            if (stale_tokens[0] != 0) {
                const ds = m.onAttemptSucceeded(stale_tokens[0], now_ns);
                try std.testing.expectEqual(Action.discard_client, ds.actions()[0]);
                total_discards += 1;
            }

            return .{
                .final_gen = m.status.generation,
                .total_turns = total_turns,
                .total_attempts = total_attempts,
                .total_installs = total_installs,
                .total_discards = total_discards,
                .hash = hasher.final(),
            };
        }
    }.exec;

    const r1 = try runTrace(0x5EED_0009_0300);
    const r2 = try runTrace(0x5EED_0009_0300);
    try std.testing.expectEqual(r1, r2);
    try std.testing.expect(r1.final_gen >= 40);
    try std.testing.expect(r1.total_attempts >= 80);
    try std.testing.expect(r1.total_discards >= 40);
}

test "F1 recovery.Machine: scoped-dialer target revocation suppresses attempts and re-enroll resumes cleanly" {
    const pol = Policy{ .initial_ms = 100, .max_ms = 800, .max_attempts = 4 };

    // 1. Revoked while online -> link lost -> suppressed backoff (zero deadline, zero attempts
    //    even on networkChanged) -> explicit re-enroll -> fresh attempt succeeds on gen 2.
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        const s_rev = m.onTargetRevoked();
        try std.testing.expectEqual(@as(?i96, null), s_rev.next_deadline_ns);
        const s_lost = m.onLinkLost(error.RelayClosed, 100 * std.time.ns_per_ms, 0);
        try std.testing.expectEqual(@as(usize, 1), s_lost.actions().len);
        try std.testing.expectEqual(Action{ .mark_link_lost = .{ .err = error.RelayClosed, .will_retry = true } }, s_lost.actions()[0]);
        try std.testing.expectEqual(@as(?i96, null), s_lost.next_deadline_ns);
        try std.testing.expectEqual(@FieldType(Status, "phase").backoff, m.status.phase);
        try std.testing.expectEqual(@as(?anyerror, error.PeerRevoked), m.status.last_error);

        // Neither deadline nor networkChanged may dispatch an attempt while revoked.
        try std.testing.expectEqual(@as(usize, 0), m.onDeadline(10_000 * std.time.ns_per_ms).actions().len);
        try std.testing.expectEqual(@as(usize, 0), m.onNetworkChanged(10_000 * std.time.ns_per_ms).actions().len);
        try std.testing.expectEqual(@as(u32, 0), m.status.attempts);

        // Explicit re-enrollment immediately dispatches ONE fresh authorized attempt.
        const s_re = m.onTargetReenrolled(20_000 * std.time.ns_per_ms);
        try std.testing.expectEqual(@as(usize, 1), s_re.actions().len);
        const tok = s_re.actions()[0].start_attempt.token;
        try std.testing.expect(m.canAcceptAttempt(tok));
        const s_ok = m.onAttemptSucceeded(tok, 20_050 * std.time.ns_per_ms);
        try std.testing.expectEqual(Action{ .install_client = .{ .generation = 2, .initial = false } }, s_ok.actions()[0]);
        try std.testing.expectEqual(@FieldType(Status, "phase").online, m.status.phase);
    }

    // 2. Stale in-flight reconnect attempt during revoke + immediate re-enroll:
    //    old attempt MUST be discarded (NEVER installed!), and ONE fresh attempt starts
    //    immediately without bricking the session offline.
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        _ = m.onLinkLost(error.ConnectionLost, 0, 0);
        const d1 = m.onDeadline(100 * std.time.ns_per_ms);
        const old_tok = d1.actions()[0].start_attempt.token;

        _ = m.onTargetRevoked();
        const re_mid = m.onTargetReenrolled(120 * std.time.ns_per_ms);
        // Must NOT spawn a second concurrent worker while `old_tok` is still in flight.
        try std.testing.expectEqual(@as(usize, 0), re_mid.actions().len);
        try std.testing.expect(!m.canAcceptAttempt(old_tok));

        // When `old_tok` returns succeeded, it is discarded AND a fresh attempt starts!
        const s_stale = m.onAttemptSucceeded(old_tok, 150 * std.time.ns_per_ms);
        try std.testing.expectEqual(@as(usize, 2), s_stale.actions().len);
        try std.testing.expectEqual(Action.discard_client, s_stale.actions()[0]);
        const new_tok = s_stale.actions()[1].start_attempt.token;
        try std.testing.expect(new_tok != old_tok);
        try std.testing.expect(m.canAcceptAttempt(new_tok));

        const s_ok = m.onAttemptSucceeded(new_tok, 180 * std.time.ns_per_ms);
        try std.testing.expectEqual(Action{ .install_client = .{ .generation = 2, .initial = false } }, s_ok.actions()[0]);
        try std.testing.expectEqual(@as(u64, 2), m.status.generation);
    }

    // 3. Repeated mid-flight supersessions remain strictly bounded by `max_attempts` (zero spin).
    {
        var m = Machine.init(.{ .initial_ms = 50, .max_ms = 200, .max_attempts = 2 });
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        _ = m.onLinkLost(error.ConnectionLost, 0, 0);
        const tok1 = m.onDeadline(50 * std.time.ns_per_ms).actions()[0].start_attempt.token;
        const sup1 = m.onAttemptSupersededByReenroll(tok1, 60 * std.time.ns_per_ms, 0);
        try std.testing.expectEqual(@as(usize, 1), sup1.actions().len);
        const tok2 = sup1.actions()[0].start_attempt.token;
        const sup2 = m.onAttemptSupersededByReenroll(tok2, 70 * std.time.ns_per_ms, 0);
        try std.testing.expectEqual(@as(usize, 0), sup2.actions().len);
        try std.testing.expectEqual(@FieldType(Status, "phase").offline, m.status.phase);
    }
}

test "Sans-I/O virtual clock: exact backoff deadline (dl-1 vs dl), revocation suppression, and same-instant dual orderings" {
    const ns_ms = std.time.ns_per_ms;
    const pol = Policy{ .initial_ms = 25, .max_ms = 50, .max_attempts = 10 };

    // 1. Normal backoff exact boundary: `dl - 1` emits 0 actions; `dl` emits exactly one `start_attempt`.
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        const lost = m.onLinkLost(error.ConnectionLost, 100 * ns_ms, 0);
        const dl = lost.next_deadline_ns.?;
        try std.testing.expectEqual(@as(i96, 125 * ns_ms), dl);
        try std.testing.expectEqual(@as(usize, 0), m.onDeadline(dl - 1).actions().len);
        try std.testing.expectEqual(@as(?i96, dl), m.nextDeadlineNs());
        const fired = m.onDeadline(dl);
        try std.testing.expectEqual(@as(usize, 1), fired.actions().len);
        try std.testing.expectEqual(@as(u32, 1), fired.actions()[0].start_attempt.attempt);
        try std.testing.expectEqual(@as(?i96, null), m.nextDeadlineNs());
    }

    // 2. Revocation suppresses backoff timers & repeated networkChanged across >4x initial_ms (exact F1 race 3A policy).
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        _ = m.onTargetRevoked();
        const lost = m.onLinkLost(error.ConnectionLost, 100 * ns_ms, 0);
        try std.testing.expectEqual(@FieldType(Status, "phase").backoff, m.status.phase);
        try std.testing.expectEqual(@as(?i96, null), lost.next_deadline_ns);
        try std.testing.expectEqual(@as(?anyerror, error.PeerRevoked), m.status.last_error);

        for ([_]i96{ 124 * ns_ms, 125 * ns_ms, 160 * ns_ms, 220 * ns_ms, 10_000 * ns_ms }) |t| {
            try std.testing.expectEqual(@as(usize, 0), m.onNetworkChanged(t).actions().len);
            try std.testing.expectEqual(@as(usize, 0), m.onDeadline(t).actions().len);
            try std.testing.expectEqual(@as(?i96, null), m.nextDeadlineNs());
            try std.testing.expectEqual(@as(u32, 0), m.status.attempts);
        }
    }

    // 3. Same-instant dual orderings at exact backoff deadline `t == dl`:
    //    Order A: revoke BEFORE deadline at `t == dl` -> zero attempt, zero timer; re-enroll at `t == dl` resumes!
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        const dl = m.onLinkLost(error.ConnectionLost, 100 * ns_ms, 0).next_deadline_ns.?;
        try std.testing.expectEqual(@as(?i96, null), m.onTargetRevoked().next_deadline_ns);
        try std.testing.expectEqual(@as(usize, 0), m.onDeadline(dl).actions().len);
        try std.testing.expectEqual(@as(usize, 0), m.onNetworkChanged(dl).actions().len);
        try std.testing.expectEqual(@as(u32, 0), m.status.attempts);
        const re = m.onTargetReenrolled(dl);
        try std.testing.expectEqual(@as(usize, 1), re.actions().len);
        try std.testing.expect(m.canAcceptAttempt(re.actions()[0].start_attempt.token));
    }
    //    Order B: deadline fires BEFORE revoke at `t == dl` -> attempt fenced (`canAcceptAttempt == false`),
    //    `onAttemptTargetRevoked` returns to suppressed `.backoff` with zero timer/attempts!
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        const dl = m.onLinkLost(error.ConnectionLost, 100 * ns_ms, 0).next_deadline_ns.?;
        const fired = m.onDeadline(dl);
        try std.testing.expectEqual(@as(usize, 1), fired.actions().len);
        const tok = fired.actions()[0].start_attempt.token;
        _ = m.onTargetRevoked();
        try std.testing.expect(!m.canAcceptAttempt(tok));
        const rev_s = m.onAttemptTargetRevoked(tok);
        try std.testing.expectEqual(@FieldType(Status, "phase").backoff, m.status.phase);
        try std.testing.expectEqual(@as(?i96, null), rev_s.next_deadline_ns);
        try std.testing.expectEqual(@as(u32, 0), m.status.attempts);
        try std.testing.expectEqual(@as(?anyerror, error.PeerRevoked), m.status.last_error);
    }
    //    Order C: `onNetworkChanged(dl)` BEFORE `onDeadline(dl)` at exact `dl` -> single attempt (no duplicate).
    {
        var m = Machine.init(pol);
        _ = m.onAttemptSucceeded(Machine.initial_attempt_token, 0);
        const dl = m.onLinkLost(error.ConnectionLost, 100 * ns_ms, 0).next_deadline_ns.?;
        const nc = m.onNetworkChanged(dl);
        try std.testing.expectEqual(@as(usize, 1), nc.actions().len);
        try std.testing.expectEqual(@as(usize, 0), m.onDeadline(dl).actions().len);
        try std.testing.expectEqual(@as(u32, 1), m.status.attempts);
    }
}
