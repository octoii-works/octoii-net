// Pure Sans-I/O Host-managed Relay contact synchronization state machine (RFC-0004 F1).
//
// Zero sockets, zero syscalls, zero heap allocations, explicit monotonic clock (`now_ns`),
// finite bounded storage, and exact-once operation settlement. Shared identically by the
// production per-Endpoint Reactor and deterministic virtual-clock replay.
const std = @import("std");
const identity = @import("../identity.zig");
const rc = @import("../transport/relay_control.zig");

const PeerId = identity.PeerId;

/// Bounded local storage cap for desired/applied contact snapshots per managed Host.
pub const max_local_contacts: usize = 256;

pub const SyncError = error{
    NotBound,
    InvalidRevision,
    StaleRevision,
    ConflictingRevision,
    QuotaExceeded,
    InvalidContact,
    SyncInProgress,
    RateLimited,
    LeaseMismatch,
    DeadlineExceeded,
    ConnectionLost,
    Canceled,
};

pub const LastSyncFailure = enum(u8) {
    none,
    not_bound,
    lease_mismatch,
    stale_revision,
    conflicting_revision,
    quota_exceeded,
    invalid_contact,
    rate_limited,
    ack_timeout,
    transport_lost,
    canceled,
};

/// Publicly inspectable managed-contact synchronization status (separate from transport online).
/// Online transport alone NEVER implies `applied_revision == desired_revision`.
pub const Status = struct {
    /// Local monotonic Relay WSS generation (`0` until first listener lease binds).
    listener_generation: u64 = 0,
    /// Server-assigned listener lease ID on the current generation (`0` when unbound/offline).
    bound_lease_id: u64 = 0,
    /// Operator-advertised contact cap from `CTRL_HELLO` (`0` before first hello).
    max_contacts: u32 = 0,
    /// Latest desired snapshot revision submitted by the local Host application (`0` if none).
    desired_revision: u64 = 0,
    /// Number of contacts in the local desired snapshot.
    desired_count: u16 = 0,
    /// Latest revision confirmed by `CTRL_SYNC_ACK` on the CURRENT `bound_lease_id`.
    /// Always resets to `0` on control/transport loss or a new listener generation, even
    /// when `desired_revision` is unchanged.
    applied_revision: u64 = 0,
    /// Number of contacts currently confirmed active on the Relay for this lease.
    applied_count: u16 = 0,
    /// True while a `CTRL_SYNC_CONTACTS` frame is awaiting `CTRL_SYNC_ACK` on the wire.
    sync_pending: bool = false,
    /// True when an in-flight sync timed out or was canceled after dispatch, leaving the
    /// remote Relay state uncertain until a subsequent reconciliation succeeds.
    remote_outcome_unknown: bool = false,
    /// Most recent synchronization failure reason (cleared on next confirmed `CTRL_SYNC_ACK`).
    last_failure: LastSyncFailure = .none,

    pub fn isSynchronized(self: Status) bool {
        return self.bound_lease_id != 0 and
            !self.sync_pending and
            !self.remote_outcome_unknown and
            self.desired_revision != 0 and
            self.applied_revision == self.desired_revision;
    }
};

pub const InFlight = struct {
    op_token: u64,
    request_id: u64,
    lease_id: u64,
    generation: u64,
    revision: u64,
    content_hash: [32]u8,
    contact_count: u16,
    deadline_ns: i96,
    /// True ONLY once the encoded `0x12 CTRL_SYNC_CONTACTS` frame has actually been handed
    /// to the TLS/WebSocket transport (`queueControlFrameNonBlock` returned ok, not `WouldBlock`).
    /// While `false`, cancellation or timeout discards the unsent frame cleanly without setting
    /// `remote_outcome_unknown = true`.
    handed_to_transport: bool = false,
    canceled: bool = false,
};

pub const SubmitOutcome = union(enum) {
    /// Caller must encode and transmit `0x12 CTRL_SYNC_CONTACTS` for `(request_id, lease_id, revision)`
    /// using the machine's current canonical `desiredContacts()`.
    send_sync: struct {
        request_id: u64,
        lease_id: u64,
        revision: u64,
    },
    /// The exact `(revision, contacts)` snapshot is already confirmed active on the
    /// current `bound_lease_id` with no uncertainty; caller may settle immediately.
    already_applied: struct {
        listener_generation: u64,
        bound_lease_id: u64,
        applied_revision: u64,
        contact_count: u16,
    },
};

pub const TransitionOutcome = union(enum) {
    none,
    complete_ok: struct {
        op_token: u64,
        listener_generation: u64,
        bound_lease_id: u64,
        applied_revision: u64,
        contact_count: u16,
    },
    complete_err: struct {
        op_token: u64,
        err: SyncError,
    },
    /// A late `CTRL_SYNC_ACK` matched an already-canceled in-flight dispatch and updated
    /// `applied_*`. Caller was already settled with `Canceled` (must NOT double-settle),
    /// but the Host MUST still prune removed contacts' ephemeral routes and refresh status.
    applied_canceled: struct {
        listener_generation: u64,
        bound_lease_id: u64,
        applied_revision: u64,
        contact_count: u16,
    },
};

pub const Machine = struct {
    host_peer: PeerId,
    listener_generation: u64 = 0,
    bound_lease_id: u64 = 0,
    max_contacts: u32 = 0,
    /// Strictly monotonic per-dispatch request identifier across the Endpoint's entire
    /// lifetime (never resets on reconnect or Relay restart).
    next_request_id: u64 = 1,

    desired_revision: u64 = 0,
    desired_count: u16 = 0,
    desired_hash: [32]u8 = @splat(0),
    desired_buf: [max_local_contacts]PeerId = undefined,

    applied_revision: u64 = 0,
    applied_count: u16 = 0,
    applied_hash: [32]u8 = @splat(0),
    applied_buf: [max_local_contacts]PeerId = undefined,

    in_flight: ?InFlight = null,
    remote_outcome_unknown: bool = false,
    last_failure: LastSyncFailure = .none,

    pub fn init(host_peer: PeerId) Machine {
        return .{ .host_peer = host_peer };
    }

    pub fn status(self: *const Machine) Status {
        return .{
            .listener_generation = self.listener_generation,
            .bound_lease_id = self.bound_lease_id,
            .max_contacts = self.max_contacts,
            .desired_revision = self.desired_revision,
            .desired_count = self.desired_count,
            .applied_revision = self.applied_revision,
            .applied_count = self.applied_count,
            .sync_pending = if (self.in_flight) |f| !f.canceled else false,
            .remote_outcome_unknown = self.remote_outcome_unknown,
            .last_failure = self.last_failure,
        };
    }

    pub fn desiredContacts(self: *const Machine) []const PeerId {
        return self.desired_buf[0..self.desired_count];
    }

    pub fn appliedContacts(self: *const Machine) []const PeerId {
        return self.applied_buf[0..self.applied_count];
    }

    /// True iff `peer` is in the currently confirmed Relay contact set on the live lease.
    pub fn isAppliedContact(self: *const Machine, peer: PeerId) bool {
        if (self.bound_lease_id == 0) return false;
        return containsSorted(self.appliedContacts(), peer);
    }

    /// True iff `peer` is in the local application's desired contact set.
    pub fn isDesiredContact(self: *const Machine, peer: PeerId) bool {
        if (self.desired_revision == 0) return false;
        return containsSorted(self.desiredContacts(), peer);
    }

    /// Next monotonic deadline (`ns`) that the Reactor must wake for, or `null` if idle.
    pub fn nextDeadlineNs(self: *const Machine) ?i96 {
        const f = self.in_flight orelse return null;
        return f.deadline_ns;
    }

    /// Called when a new control+listener pair binds (`0x11 CTRL_BOUND`).
    /// Starts the new generation strictly UNSYNCHRONIZED (`applied_revision = 0`, 0 applied
    /// contacts) even if `desired_revision` is already non-zero from a previous generation.
    /// Any unsettled in-flight op from an older generation is failed with `ConnectionLost`.
    pub fn onBound(self: *Machine, generation: u64, lease_id: u64, max_contacts: u32) TransitionOutcome {
        var out: TransitionOutcome = .none;
        if (self.in_flight) |old| {
            if (!old.canceled) {
                out = .{ .complete_err = .{ .op_token = old.op_token, .err = error.ConnectionLost } };
            }
            self.in_flight = null;
        }
        self.listener_generation = generation;
        self.bound_lease_id = lease_id;
        self.max_contacts = @min(max_contacts, @as(u32, max_local_contacts));
        // RFC-0004: every new listener generation starts with an empty Relay grant table.
        self.applied_revision = 0;
        self.applied_count = 0;
        self.applied_hash = @splat(0);
        self.remote_outcome_unknown = false;
        return out;
    }

    /// Called when either the control channel or the bound listener drops.
    /// Immediately clears applied state (Relay expires grants on control/lease loss) while
    /// preserving `desired_revision` and `desired_contacts` so the application knows it must
    /// reconcile once the next generation binds.
    pub fn onTransportLost(self: *Machine) TransitionOutcome {
        var out: TransitionOutcome = .none;
        if (self.in_flight) |old| {
            if (!old.canceled) {
                out = .{ .complete_err = .{ .op_token = old.op_token, .err = error.ConnectionLost } };
            }
            self.in_flight = null;
        }
        self.bound_lease_id = 0;
        self.applied_revision = 0;
        self.applied_count = 0;
        self.applied_hash = @splat(0);
        self.remote_outcome_unknown = false;
        self.last_failure = .transport_lost;
        return out;
    }

    /// Submit a bounded desired contact snapshot `(revision, contacts)` for reconciliation.
    /// Contacts may be passed in any order; this method canonicalizes them into a local
    /// temporary buffer and rejects duplicates, self-entries, over-quota sets, stale revisions,
    /// and conflicting same-revision payloads BEFORE mutating desired state.
    pub fn onSubmitSync(
        self: *Machine,
        op_token: u64,
        revision: u64,
        contacts: []const PeerId,
        now_ns: i96,
        timeout_ns: i96,
    ) SyncError!SubmitOutcome {
        if (revision == 0) return error.InvalidRevision;
        if (self.bound_lease_id == 0) {
            self.last_failure = .not_bound;
            return error.NotBound;
        }
        if (self.in_flight) |cur| {
            if (!cur.canceled) return error.SyncInProgress;
        }

        const effective_cap: usize = @min(@as(usize, self.max_contacts), max_local_contacts);
        if (contacts.len > effective_cap) {
            self.last_failure = .quota_exceeded;
            return error.QuotaExceeded;
        }

        var tmp: [max_local_contacts]PeerId = undefined;
        @memcpy(tmp[0..contacts.len], contacts);
        rc.canonicalizeContactsInPlace(tmp[0..contacts.len], self.host_peer) catch |err| switch (err) {
            error.TooManyContacts => {
                self.last_failure = .quota_exceeded;
                return error.QuotaExceeded;
            },
            error.UnsortedOrDuplicateContacts, error.SelfContactForbidden => {
                self.last_failure = .invalid_contact;
                return error.InvalidContact;
            },
            else => return error.InvalidContact,
        };
        const new_hash = rc.hashCanonicalContacts(tmp[0..contacts.len]);

        // Enforce monotonic desired revisions and reject conflicting same-revision content.
        if (self.desired_revision != 0) {
            if (revision < self.desired_revision) {
                self.last_failure = .stale_revision;
                return error.StaleRevision;
            }
            if (revision == self.desired_revision and !std.mem.eql(u8, &new_hash, &self.desired_hash)) {
                self.last_failure = .conflicting_revision;
                return error.ConflictingRevision;
            }
        }
        // Also fence against already-applied revision on this lease.
        if (self.applied_revision != 0) {
            if (revision < self.applied_revision) {
                self.last_failure = .stale_revision;
                return error.StaleRevision;
            }
            if (revision == self.applied_revision and !std.mem.eql(u8, &new_hash, &self.applied_hash)) {
                self.last_failure = .conflicting_revision;
                return error.ConflictingRevision;
            }
        }

        // Commit desired snapshot locally.
        self.desired_revision = revision;
        self.desired_count = @intCast(contacts.len);
        self.desired_hash = new_hash;
        @memcpy(self.desired_buf[0..contacts.len], tmp[0..contacts.len]);

        // If already confirmed on this exact lease with no remote uncertainty, idempotent fast-path.
        if (!self.remote_outcome_unknown and
            self.applied_revision == revision and
            std.mem.eql(u8, &self.applied_hash, &new_hash) and
            self.in_flight == null)
        {
            self.last_failure = .none;
            return .{ .already_applied = .{
                .listener_generation = self.listener_generation,
                .bound_lease_id = self.bound_lease_id,
                .applied_revision = self.applied_revision,
                .contact_count = self.applied_count,
            } };
        }

        // Supersede any previously canceled in-flight slot and arm the new dispatch with a
        // strictly unique, never-reused per-dispatch `request_id`.
        const req_id = self.next_request_id;
        self.next_request_id +%= 1;
        if (self.next_request_id == 0) self.next_request_id = 1;
        const effective_timeout: i96 = if (timeout_ns > 0) timeout_ns else 5 * std.time.ns_per_s;
        self.in_flight = .{
            .op_token = op_token,
            .request_id = req_id,
            .lease_id = self.bound_lease_id,
            .generation = self.listener_generation,
            .revision = revision,
            .content_hash = new_hash,
            .contact_count = @intCast(contacts.len),
            .deadline_ns = now_ns + effective_timeout,
            .canceled = false,
        };
        return .{ .send_sync = .{
            .request_id = req_id,
            .lease_id = self.bound_lease_id,
            .revision = revision,
        } };
    }

    /// True iff `(op_token, request_id)` is still the active, uncanceled, unsent in-flight
    /// dispatch awaiting transport handoff. Used before flushing any `WouldBlock`-staged
    /// control frame so canceled/timed-out/stale frames are NEVER transmitted.
    pub fn isUnsentInFlight(self: *const Machine, op_token: u64, request_id: u64) bool {
        const f = self.in_flight orelse return false;
        return !f.canceled and !f.handed_to_transport and f.op_token == op_token and f.request_id == request_id;
    }

    /// Record that the active in-flight dispatch for `request_id` has been handed to the
    /// TLS/WebSocket transport. From this point on, cancellation or timeout marks
    /// `remote_outcome_unknown = true` because the Relay may still apply the frame.
    pub fn markTransmitted(self: *Machine, request_id: u64) bool {
        var f = &(self.in_flight orelse return false);
        if (f.request_id != request_id or f.canceled) return false;
        f.handed_to_transport = true;
        return true;
    }

    /// Process a `0x13 CTRL_SYNC_ACK` frame from the Relay.
    /// Strictly correlates by local `recv_generation`, exact per-dispatch `request_id`,
    /// exact `bound_lease_id`, exact `revision`, and exact `contact_count`. Rejects any
    /// stale, cross-generation, unsent, or prior-attempt ACK without ever mis-settling a newer op.
    pub fn onSyncAck(self: *Machine, recv_generation: u64, ack: rc.SyncAck) TransitionOutcome {
        if (self.bound_lease_id == 0 or recv_generation != self.listener_generation) {
            return .none;
        }
        if (ack.request_id == 0 or ack.listener_lease_id != self.bound_lease_id) {
            return .none;
        }
        const f = self.in_flight orelse return .none;
        if (!f.handed_to_transport or
            f.generation != recv_generation or
            ack.request_id != f.request_id or
            ack.listener_lease_id != f.lease_id or
            ack.applied_revision != f.revision or
            ack.contact_count != f.contact_count)
        {
            // Late, unsent, or mismatched ACK from a prior attempt/generation: ignore cleanly.
            return .none;
        }

        // Confirm applied snapshot on this exact lease & dispatch.
        self.in_flight = null;
        if (ack.applied_revision >= self.applied_revision) {
            self.applied_revision = ack.applied_revision;
            self.applied_count = f.contact_count;
            self.applied_hash = f.content_hash;
            if (self.desired_revision == f.revision and std.mem.eql(u8, &self.desired_hash, &f.content_hash)) {
                @memcpy(self.applied_buf[0..f.contact_count], self.desired_buf[0..f.contact_count]);
            }
        }
        if (f.canceled) {
            // Caller already received Canceled; do NOT double-complete. Clear uncertainty
            // only if confirmed applied snapshot matches current desired snapshot, and signal
            // `.applied_canceled` so the Host prunes any removed contacts' routes!
            if (self.desired_revision == self.applied_revision and std.mem.eql(u8, &self.desired_hash, &self.applied_hash)) {
                self.remote_outcome_unknown = false;
            }
            return .{ .applied_canceled = .{
                .listener_generation = f.generation,
                .bound_lease_id = f.lease_id,
                .applied_revision = self.applied_revision,
                .contact_count = self.applied_count,
            } };
        }

        self.remote_outcome_unknown = false;
        self.last_failure = .none;
        return .{ .complete_ok = .{
            .op_token = f.op_token,
            .listener_generation = f.generation,
            .bound_lease_id = f.lease_id,
            .applied_revision = self.applied_revision,
            .contact_count = self.applied_count,
        } };
    }

    /// Process a `0x14 CTRL_ERROR` frame from the Relay.
    /// Zero wildcard matching: strictly requires exact local `recv_generation`, non-zero
    /// `request_id`, exact `listener_lease_id`, and exact `revision` matching a transmitted
    /// live in-flight dispatch. Preserves `remote_outcome_unknown` if already true from an
    /// earlier timeout/cancel.
    pub fn onSyncError(self: *Machine, recv_generation: u64, err_frame: rc.ControlErrorFrame) TransitionOutcome {
        if (self.bound_lease_id == 0 or recv_generation != self.listener_generation) return .none;
        if (err_frame.request_id == 0) return .none;
        const f = self.in_flight orelse return .none;
        if (!f.handed_to_transport or
            f.generation != recv_generation or
            err_frame.request_id != f.request_id or
            err_frame.listener_lease_id != f.lease_id or
            err_frame.revision != f.revision)
        {
            return .none;
        }

        self.in_flight = null;
        const mapped = mapControlError(err_frame.code);
        self.last_failure = mapFailureReason(err_frame.code);

        if (f.canceled) return .none;
        return .{ .complete_err = .{
            .op_token = f.op_token,
            .err = mapped,
        } };
    }

    /// Cancel an active in-flight sync operation by `op_token`.
    /// - If the frame was NOT yet handed to transport (`WouldBlock`-staged), drops `in_flight`
    ///   immediately and leaves `remote_outcome_unknown` unchanged (caller MUST also discard
    ///   the staged buffer so it is never transmitted later).
    /// - If already handed to transport, marks `remote_outcome_unknown = true` so subsequent
    ///   reconciliation or a late `.applied_canceled` ACK restores certainty.
    pub fn onCancel(self: *Machine, op_token: u64) TransitionOutcome {
        var f = &(self.in_flight orelse return .none);
        if (f.op_token != op_token or f.canceled) return .none;
        self.last_failure = .canceled;
        if (!f.handed_to_transport) {
            self.in_flight = null;
            return .{ .complete_err = .{
                .op_token = op_token,
                .err = error.Canceled,
            } };
        }
        f.canceled = true;
        self.remote_outcome_unknown = true;
        return .{ .complete_err = .{
            .op_token = op_token,
            .err = error.Canceled,
        } };
    }

    /// Advance explicit monotonic time; fires lost-ACK / unsent-staging timeout if elapsed.
    /// Only marks `remote_outcome_unknown = true` if the frame had actually been handed to
    /// transport before expiring.
    pub fn onTick(self: *Machine, now_ns: i96) TransitionOutcome {
        const f = self.in_flight orelse return .none;
        if (now_ns < f.deadline_ns) return .none;
        self.in_flight = null;
        self.last_failure = .ack_timeout;
        if (f.handed_to_transport) {
            self.remote_outcome_unknown = true;
        }
        if (f.canceled) return .none;
        return .{ .complete_err = .{
            .op_token = f.op_token,
            .err = error.DeadlineExceeded,
        } };
    }
};

fn containsSorted(haystack: []const PeerId, needle: PeerId) bool {
    var lo: usize = 0;
    var hi: usize = haystack.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        switch (rc.comparePeerId(haystack[mid], needle)) {
            .eq => return true,
            .lt => lo = mid + 1,
            .gt => hi = mid,
        }
    }
    return false;
}

fn mapControlError(code: rc.ControlErrorCode) SyncError {
    return switch (code) {
        .not_bound => error.NotBound,
        .lease_mismatch => error.LeaseMismatch,
        .stale_revision => error.StaleRevision,
        .conflicting_revision => error.ConflictingRevision,
        .quota_exceeded => error.QuotaExceeded,
        .invalid_contact => error.InvalidContact,
        .rate_limited => error.RateLimited,
        .invite_conflict, .invite_not_found, .invite_expired => error.InvalidContact,
    };
}

fn mapFailureReason(code: rc.ControlErrorCode) LastSyncFailure {
    return switch (code) {
        .not_bound => .not_bound,
        .lease_mismatch => .lease_mismatch,
        .stale_revision => .stale_revision,
        .conflicting_revision => .conflicting_revision,
        .quota_exceeded => .quota_exceeded,
        .invalid_contact => .invalid_contact,
        .rate_limited => .rate_limited,
        .invite_conflict, .invite_not_found, .invite_expired => .invalid_contact,
    };
}

// ===========================================================================
// Deterministic Sans-I/O Unit Tests
// ===========================================================================

test "contact_sync separates desired vs applied across generations, lost ACK, conflicts, cancel, and late ACKs" {
    const host: PeerId = .{ .bytes = @splat(0x01) };
    const peer_a: PeerId = .{ .bytes = @splat(0xaa) };
    const peer_b: PeerId = .{ .bytes = @splat(0xbb) };
    const peer_c: PeerId = .{ .bytes = @splat(0xcc) };

    var m = Machine.init(host);
    // Unbound Host cannot sync yet.
    try std.testing.expectError(error.NotBound, m.onSubmitSync(1, 1, &.{peer_a}, 100, 1000));

    // Generation 1 binds with lease=10, max=2: starts EMPTY (applied_revision=0).
    try std.testing.expectEqual(TransitionOutcome.none, m.onBound(1, 10, 2));
    try std.testing.expectEqual(@as(u64, 0), m.status().applied_revision);
    try std.testing.expect(!m.status().isSynchronized());
    try std.testing.expect(!m.isAppliedContact(peer_a));

    // Quota > 2 and self-contact and duplicate rejected cleanly before mutating desired.
    try std.testing.expectError(error.QuotaExceeded, m.onSubmitSync(2, 1, &.{ peer_a, peer_b, peer_c }, 100, 1000));
    try std.testing.expectError(error.InvalidContact, m.onSubmitSync(2, 1, &.{host}, 100, 1000));
    try std.testing.expectError(error.InvalidContact, m.onSubmitSync(2, 1, &.{ peer_a, peer_a }, 100, 1000));
    try std.testing.expectEqual(@as(u64, 0), m.status().desired_revision);

    // Submit rev 1 [B, A] (unsorted input -> canonicalized to [A, B]).
    const s1 = try m.onSubmitSync(10, 1, &.{ peer_b, peer_a }, 1000, 500);
    const req1 = s1.send_sync.request_id;
    try std.testing.expect(m.isUnsentInFlight(10, req1));
    try std.testing.expect(m.markTransmitted(req1));
    try std.testing.expect(!m.isUnsentInFlight(10, req1));
    try std.testing.expect(req1 >= 1);
    try std.testing.expectEqual(@as(u64, 10), s1.send_sync.lease_id);
    try std.testing.expectEqual(@as(u64, 1), s1.send_sync.revision);
    try std.testing.expectEqual(@as(u64, 1), m.status().desired_revision);
    try std.testing.expectEqual(@as(u64, 0), m.status().applied_revision);
    try std.testing.expect(m.status().sync_pending);
    try std.testing.expect(m.desiredContacts()[0].eql(peer_a));
    try std.testing.expect(m.desiredContacts()[1].eql(peer_b));

    // Concurrent second sync while in-flight rejected cleanly.
    try std.testing.expectError(error.SyncInProgress, m.onSubmitSync(11, 2, &.{peer_b}, 1100, 500));

    // Wrong-gen, wrong-request-id, wrong-lease, or wrong-revision ACK ignored!
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncAck(2, .{ .request_id = req1, .listener_lease_id = 10, .applied_revision = 1, .contact_count = 2 }));
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncAck(1, .{ .request_id = req1 + 1, .listener_lease_id = 10, .applied_revision = 1, .contact_count = 2 }));
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncAck(1, .{ .request_id = req1, .listener_lease_id = 99, .applied_revision = 1, .contact_count = 2 }));
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncAck(1, .{ .request_id = req1, .listener_lease_id = 10, .applied_revision = 2, .contact_count = 2 }));
    try std.testing.expectEqual(@as(u64, 0), m.status().applied_revision);

    // Exact ACK confirms applied_revision=1!
    const ok1 = m.onSyncAck(1, .{ .request_id = req1, .listener_lease_id = 10, .applied_revision = 1, .contact_count = 2 });
    try std.testing.expectEqual(@as(u64, 10), ok1.complete_ok.op_token);
    try std.testing.expectEqual(@as(u64, 1), ok1.complete_ok.applied_revision);
    try std.testing.expect(m.status().isSynchronized());
    try std.testing.expect(m.isAppliedContact(peer_a));
    try std.testing.expect(m.isAppliedContact(peer_b));

    // Conflicting same revision rejected; identical same revision is idempotent!
    try std.testing.expectError(error.ConflictingRevision, m.onSubmitSync(12, 1, &.{peer_b}, 1200, 500));
    const idem = try m.onSubmitSync(13, 1, &.{ peer_a, peer_b }, 1200, 500);
    try std.testing.expectEqual(@as(u64, 1), idem.already_applied.applied_revision);

    // Lost ACK + same-lease, same-revision, same-content retry + late error & late ACK from attempt 1!
    const s2a = try m.onSubmitSync(20, 2, &.{peer_b}, 1200, 500);
    const req2a = s2a.send_sync.request_id;
    try std.testing.expect(m.markTransmitted(req2a));
    try std.testing.expectEqual(@as(i96, 1700), m.nextDeadlineNs().?);
    try std.testing.expectEqual(TransitionOutcome.none, m.onTick(1699));
    const to2 = m.onTick(1700);
    try std.testing.expectEqual(@as(u64, 20), to2.complete_err.op_token);
    try std.testing.expectEqual(error.DeadlineExceeded, to2.complete_err.err);
    try std.testing.expectEqual(@as(u64, 1), m.status().applied_revision);
    try std.testing.expectEqual(@as(u64, 2), m.status().desired_revision);
    try std.testing.expect(m.status().remote_outcome_unknown);
    try std.testing.expect(!m.status().isSynchronized());

    // Reconcile SAME (lease=10, rev=2, [B]) -> gets distinct req2b!
    const s2b = try m.onSubmitSync(21, 2, &.{peer_b}, 1800, 500);
    const req2b = s2b.send_sync.request_id;
    try std.testing.expect(m.markTransmitted(req2b));
    try std.testing.expect(req2b > req2a);
    // Late rate-limited error AND late ACK from attempt 1 (req2a, SAME lease=10 & SAME rev=2!)
    // MUST BOTH be ignored so attempt 2 (op 21) is never mis-settled!
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncError(1, .{ .request_id = req2a, .listener_lease_id = 10, .revision = 2, .code = .rate_limited }));
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncError(1, .{ .request_id = 0, .listener_lease_id = 0, .revision = 0, .code = .rate_limited }));
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncAck(1, .{ .request_id = req2a, .listener_lease_id = 10, .applied_revision = 2, .contact_count = 1 }));
    try std.testing.expect(m.status().sync_pending);
    // Matched rate-limit error on req2b fails op 21 cleanly AND preserves remote_outcome_unknown=true!
    const rl2b = m.onSyncError(1, .{ .request_id = req2b, .listener_lease_id = 10, .revision = 2, .code = .rate_limited });
    try std.testing.expectEqual(@as(u64, 21), rl2b.complete_err.op_token);
    try std.testing.expectEqual(error.RateLimited, rl2b.complete_err.err);
    try std.testing.expect(m.status().remote_outcome_unknown);

    // Third attempt (req2c) succeeds cleanly and clears remote_outcome_unknown!
    const s2c = try m.onSubmitSync(22, 2, &.{peer_b}, 1850, 500);
    const req2c = s2c.send_sync.request_id;
    try std.testing.expect(m.markTransmitted(req2c));
    const ok2 = m.onSyncAck(1, .{ .request_id = req2c, .listener_lease_id = 10, .applied_revision = 2, .contact_count = 1 });
    try std.testing.expectEqual(@as(u64, 22), ok2.complete_ok.op_token);
    try std.testing.expect(!m.isAppliedContact(peer_a));
    try std.testing.expect(m.isAppliedContact(peer_b));
    try std.testing.expect(m.status().isSynchronized());

    // Stale revision rejected!
    try std.testing.expectError(error.StaleRevision, m.onSubmitSync(23, 1, &.{peer_b}, 1900, 500));

    // Cancel after dispatch (req3) -> submit req4 -> late rate-limit error & late ACK for req3
    // MUST NEVER settle req4!
    const s3 = try m.onSubmitSync(30, 3, &.{}, 2000, 500);
    const req3 = s3.send_sync.request_id;
    try std.testing.expect(m.markTransmitted(req3));
    const c3 = m.onCancel(30);
    try std.testing.expectEqual(@as(u64, 30), c3.complete_err.op_token);
    try std.testing.expectEqual(error.Canceled, c3.complete_err.err);
    try std.testing.expect(m.status().remote_outcome_unknown);
    const s4 = try m.onSubmitSync(31, 4, &.{peer_b}, 2100, 500);
    const req4 = s4.send_sync.request_id;
    try std.testing.expect(m.markTransmitted(req4));
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncError(1, .{ .request_id = req3, .listener_lease_id = 10, .revision = 3, .code = .rate_limited }));
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncAck(1, .{ .request_id = req3, .listener_lease_id = 10, .applied_revision = 3, .contact_count = 0 }));
    const ok4 = m.onSyncAck(1, .{ .request_id = req4, .listener_lease_id = 10, .applied_revision = 4, .contact_count = 1 });
    try std.testing.expectEqual(@as(u64, 31), ok4.complete_ok.op_token);
    try std.testing.expect(m.status().isSynchronized());

    // Transport loss + Relay restart REUSING exact same lease_id=10 on local generation 2!
    try std.testing.expectEqual(TransitionOutcome.none, m.onTransportLost());
    try std.testing.expectEqual(@as(u64, 0), m.status().applied_revision);
    try std.testing.expectEqual(@as(u64, 4), m.status().desired_revision);
    try std.testing.expect(!m.isAppliedContact(peer_b));

    try std.testing.expectEqual(TransitionOutcome.none, m.onBound(2, 10, 2)); // SAME lease_id=10 after Relay restart!
    try std.testing.expectEqual(@as(u64, 0), m.status().applied_revision);
    try std.testing.expect(!m.status().isSynchronized());
    const g2 = try m.onSubmitSync(40, 4, &.{peer_b}, 3000, 500);
    const req_g2 = g2.send_sync.request_id;
    try std.testing.expect(m.markTransmitted(req_g2));
    try std.testing.expectEqual(@as(u64, 10), g2.send_sync.lease_id);
    try std.testing.expect(req_g2 > req4);
    // Stale gen-1 ACK and ERROR carrying the REUSED lease_id=10 are BOTH rejected by gen AND request_id!
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncAck(1, .{ .request_id = req_g2, .listener_lease_id = 10, .applied_revision = 4, .contact_count = 1 }));
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncError(1, .{ .request_id = req_g2, .listener_lease_id = 10, .revision = 4, .code = .rate_limited }));
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncAck(2, .{ .request_id = req4, .listener_lease_id = 10, .applied_revision = 4, .contact_count = 1 }));
    // Exact gen-2 + req_g2 ACK confirms!
    const ok_g2 = m.onSyncAck(2, .{ .request_id = req_g2, .listener_lease_id = 10, .applied_revision = 4, .contact_count = 1 });
    try std.testing.expectEqual(@as(u64, 40), ok_g2.complete_ok.op_token);
    try std.testing.expect(m.status().isSynchronized());
    try std.testing.expect(m.isAppliedContact(peer_b));
}

test "contact_sync distinguishes unsent staged cancel/timeout vs handed-to-transport late applied_canceled" {
    const host: PeerId = .{ .bytes = @splat(0x02) };
    const peer_a: PeerId = .{ .bytes = @splat(0xaa) };
    const peer_b: PeerId = .{ .bytes = @splat(0xbb) };

    var m = Machine.init(host);
    _ = m.onBound(1, 20, 4);

    // Apply rev 1 [A, B] first.
    const s1 = try m.onSubmitSync(1, 1, &.{ peer_a, peer_b }, 1000, 500);
    try std.testing.expect(m.markTransmitted(s1.send_sync.request_id));
    _ = m.onSyncAck(1, .{ .request_id = s1.send_sync.request_id, .listener_lease_id = 20, .applied_revision = 1, .contact_count = 2 });
    try std.testing.expect(m.status().isSynchronized());
    try std.testing.expect(!m.status().remote_outcome_unknown);

    // 1. Staged unsent cancel: submit rev 2 [B], do NOT call markTransmitted, cancel!
    const s2 = try m.onSubmitSync(2, 2, &.{peer_b}, 1100, 500);
    try std.testing.expect(m.isUnsentInFlight(2, s2.send_sync.request_id));
    // Synthetic ACK before transmission MUST be ignored!
    try std.testing.expectEqual(TransitionOutcome.none, m.onSyncAck(1, .{
        .request_id = s2.send_sync.request_id,
        .listener_lease_id = 20,
        .applied_revision = 2,
        .contact_count = 1,
    }));
    const c2 = m.onCancel(2);
    try std.testing.expectEqual(error.Canceled, c2.complete_err.err);
    try std.testing.expect(!m.isUnsentInFlight(2, s2.send_sync.request_id));
    try std.testing.expect(!m.status().remote_outcome_unknown);
    try std.testing.expect(!m.status().sync_pending);
    try std.testing.expectEqual(@as(u64, 1), m.status().applied_revision);

    // 2. Staged unsent timeout: retry same rev 2 [B], expire BEFORE markTransmitted!
    const s2_retry = try m.onSubmitSync(3, 2, &.{peer_b}, 1200, 100);
    try std.testing.expect(m.isUnsentInFlight(3, s2_retry.send_sync.request_id));
    const t2 = m.onTick(1300);
    try std.testing.expectEqual(error.DeadlineExceeded, t2.complete_err.err);
    try std.testing.expect(!m.isUnsentInFlight(3, s2_retry.send_sync.request_id));
    try std.testing.expect(!m.status().remote_outcome_unknown);
    try std.testing.expect(!m.status().sync_pending);

    // 3. Handed-to-transport cancel + late ACK -> returns `.applied_canceled`, updates applied_buf
    //    (removing peer_a while keeping peer_b) and clears remote_outcome_unknown without double-settle!
    const s2_tx = try m.onSubmitSync(4, 2, &.{peer_b}, 1400, 500);
    try std.testing.expect(m.markTransmitted(s2_tx.send_sync.request_id));
    const c4 = m.onCancel(4);
    try std.testing.expectEqual(error.Canceled, c4.complete_err.err);
    try std.testing.expect(m.status().remote_outcome_unknown);
    const late_ack = m.onSyncAck(1, .{
        .request_id = s2_tx.send_sync.request_id,
        .listener_lease_id = 20,
        .applied_revision = 2,
        .contact_count = 1,
    });
    try std.testing.expectEqual(@as(u64, 2), late_ack.applied_canceled.applied_revision);
    try std.testing.expectEqual(@as(u16, 1), late_ack.applied_canceled.contact_count);
    try std.testing.expect(!m.isAppliedContact(peer_a));
    try std.testing.expect(m.isAppliedContact(peer_b));
    try std.testing.expect(!m.status().remote_outcome_unknown);
    try std.testing.expect(m.status().isSynchronized());
}

test "Sans-I/O virtual clock: exact deadline boundary (dl-1 vs dl) and same-instant dual orderings" {
    const host = PeerId{ .bytes = @splat(0x71) };
    const peer_a = PeerId{ .bytes = @splat(0x72) };
    const peer_b = PeerId{ .bytes = @splat(0x73) };
    const ns_ms = std.time.ns_per_ms;

    // 1. Exact boundary dl - 1 does NOT expire; handed-to-transport ACK at dl - 1 succeeds cleanly.
    {
        var m = Machine.init(host);
        _ = m.onBound(1, 30, 8);
        const t0: i96 = 10_000 * ns_ms;
        const dl: i96 = t0 + 25 * ns_ms;
        const s1 = try m.onSubmitSync(1, 1, &.{peer_a}, t0, 25 * ns_ms);
        try std.testing.expectEqual(TransitionOutcome.none, m.onTick(dl - 1));
        try std.testing.expect(m.isUnsentInFlight(1, s1.send_sync.request_id));
        try std.testing.expect(m.markTransmitted(s1.send_sync.request_id));
        try std.testing.expectEqual(TransitionOutcome.none, m.onTick(dl - 1));
        const ok = m.onSyncAck(1, .{
            .request_id = s1.send_sync.request_id,
            .listener_lease_id = 30,
            .applied_revision = 1,
            .contact_count = 1,
        });
        try std.testing.expectEqual(@as(u64, 1), ok.complete_ok.applied_revision);
        try std.testing.expectEqual(TransitionOutcome.none, m.onTick(dl));
        try std.testing.expect(m.status().isSynchronized());
    }

    // 2. Unsent staged frame at exact deadline `now == dl`: BOTH dual orderings (cancel-first vs tick-first).
    {
        // Order A: cancel before tick at `now == dl` -> Canceled exact-once, remote_outcome_unknown == false, retry allowed.
        var m = Machine.init(host);
        _ = m.onBound(1, 30, 8);
        const t0: i96 = 20_000 * ns_ms;
        const dl: i96 = t0 + 25 * ns_ms;
        const s = try m.onSubmitSync(10, 1, &.{peer_a}, t0, 25 * ns_ms);
        try std.testing.expectEqual(TransitionOutcome.none, m.onTick(dl - 1));
        const c_res = m.onCancel(10);
        try std.testing.expectEqual(error.Canceled, c_res.complete_err.err);
        try std.testing.expect(!m.isUnsentInFlight(10, s.send_sync.request_id));
        try std.testing.expectEqual(TransitionOutcome.none, m.onTick(dl));
        try std.testing.expect(!m.status().remote_outcome_unknown);
        // Same-revision retry succeeds cleanly after unsent cancel.
        const retry = try m.onSubmitSync(11, 1, &.{peer_a}, dl, 25 * ns_ms);
        try std.testing.expect(retry.send_sync.request_id != s.send_sync.request_id);
    }
    {
        // Order B: tick before cancel at `now == dl` -> DeadlineExceeded exact-once, remote_outcome_unknown == false, retry allowed.
        var m = Machine.init(host);
        _ = m.onBound(1, 30, 8);
        const t0: i96 = 20_000 * ns_ms;
        const dl: i96 = t0 + 25 * ns_ms;
        const s = try m.onSubmitSync(12, 1, &.{peer_a}, t0, 25 * ns_ms);
        try std.testing.expectEqual(TransitionOutcome.none, m.onTick(dl - 1));
        const t_res = m.onTick(dl);
        try std.testing.expectEqual(error.DeadlineExceeded, t_res.complete_err.err);
        try std.testing.expect(!m.isUnsentInFlight(12, s.send_sync.request_id));
        try std.testing.expectEqual(TransitionOutcome.none, m.onCancel(12));
        try std.testing.expect(!m.status().remote_outcome_unknown);
        const retry = try m.onSubmitSync(13, 1, &.{peer_a}, dl, 25 * ns_ms);
        try std.testing.expect(retry.send_sync.request_id != s.send_sync.request_id);
    }

    // 3. Handed-to-transport frame at exact deadline `now == dl`: BOTH dual orderings (ACK-first vs tick-first).
    {
        // Order A: ACK arrives at `now == dl` before tick -> complete_ok, tick is no-op, certainty preserved.
        var m = Machine.init(host);
        _ = m.onBound(1, 30, 8);
        const t0: i96 = 30_000 * ns_ms;
        const dl: i96 = t0 + 25 * ns_ms;
        const s = try m.onSubmitSync(20, 1, &.{peer_b}, t0, 25 * ns_ms);
        try std.testing.expect(m.markTransmitted(s.send_sync.request_id));
        const ack_res = m.onSyncAck(1, .{
            .request_id = s.send_sync.request_id,
            .listener_lease_id = 30,
            .applied_revision = 1,
            .contact_count = 1,
        });
        try std.testing.expectEqual(@as(u64, 1), ack_res.complete_ok.applied_revision);
        try std.testing.expectEqual(TransitionOutcome.none, m.onTick(dl));
        try std.testing.expect(!m.status().remote_outcome_unknown);
        try std.testing.expect(m.status().isSynchronized());
    }
    {
        // Order B: tick fires at `now == dl` before ACK -> DeadlineExceeded, remote_outcome_unknown == true, late ACK no double-settle.
        var m = Machine.init(host);
        _ = m.onBound(1, 30, 8);
        const t0: i96 = 30_000 * ns_ms;
        const dl: i96 = t0 + 25 * ns_ms;
        const s = try m.onSubmitSync(21, 1, &.{peer_b}, t0, 25 * ns_ms);
        try std.testing.expect(m.markTransmitted(s.send_sync.request_id));
        const t_res = m.onTick(dl);
        try std.testing.expectEqual(error.DeadlineExceeded, t_res.complete_err.err);
        try std.testing.expect(m.status().remote_outcome_unknown);
        try std.testing.expectEqual(TransitionOutcome.none, m.onSyncAck(1, .{
            .request_id = s.send_sync.request_id,
            .listener_lease_id = 30,
            .applied_revision = 1,
            .contact_count = 1,
        }));
        try std.testing.expectEqual(TransitionOutcome.none, m.onCancel(21));
    }
}
