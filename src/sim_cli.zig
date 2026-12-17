// RFC-0009 S3 Deterministic Network Simulation & Replay CLI (`zig build exp-sim`).
//
// Runs the exact production Sans-I/O protocol decisions and runtime accounting
// structures inside a virtual-clock, fixed-seed, zero-sleep environment with
// bit-identical SHA-256 replay verification.
//
// Zero OpenSSL, zero libjuice, zero OS network sockets, zero wall-clock sleeps.
const std = @import("std");
const builtin = @import("builtin");
const recovery_sim = @import("sim/recovery_sim.zig");
const capacity_sim = @import("sim/capacity_sim.zig");
const dial_sim = @import("sim/dial_sim.zig");
const admission_probe_sim = @import("sim/admission_probe_sim.zig");
const contact_sync_sim = @import("sim/contact_sync_sim.zig");
const invite_sim = @import("sim/invite_sim.zig");

const Scenario = enum {
    all,
    thirty_day,
    capacity,
    dial,
    admission_probe,
    contact_sync,
    invite,
};

fn formatDigestHex(digest: [32]u8, out: *[64]u8) []const u8 {
    const alphabet = "0123456789abcdef";
    for (digest, 0..) |b, i| {
        out[i * 2] = alphabet[b >> 4];
        out[i * 2 + 1] = alphabet[b & 0x0f];
    }
    return out[0..64];
}

pub fn main(init: std.process.Init) !void {
    const alloc = init.gpa;
    const io = init.io;

    var seed: u64 = 0x5303_0030_2026_0001;
    var days: u32 = 30;
    var scenario: Scenario = .all;
    var replay_check: bool = true;

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--seed") and i + 1 < args.len) {
            i += 1;
            seed = try std.fmt.parseInt(u64, args[i], 0);
        } else if (std.mem.eql(u8, arg, "--days") and i + 1 < args.len) {
            i += 1;
            days = try std.fmt.parseInt(u32, args[i], 10);
            if (days == 0 or days > 365) return error.InvalidDays;
        } else if (std.mem.eql(u8, arg, "--scenario") and i + 1 < args.len) {
            i += 1;
            if (std.mem.eql(u8, args[i], "all")) {
                scenario = .all;
            } else if (std.mem.eql(u8, args[i], "30day")) {
                scenario = .thirty_day;
            } else if (std.mem.eql(u8, args[i], "capacity")) {
                scenario = .capacity;
            } else if (std.mem.eql(u8, args[i], "dial")) {
                scenario = .dial;
            } else if (std.mem.eql(u8, args[i], "admission-probe")) {
                scenario = .admission_probe;
            } else if (std.mem.eql(u8, args[i], "contact-sync")) {
                scenario = .contact_sync;
            } else if (std.mem.eql(u8, args[i], "invite")) {
                scenario = .invite;
            } else {
                return error.InvalidScenario;
            }
        } else if (std.mem.eql(u8, arg, "--replay-check")) {
            replay_check = true;
        } else if (std.mem.eql(u8, arg, "--no-replay-check")) {
            replay_check = false;
        } else {
            return error.UnknownArgument;
        }
    }

    std.debug.print(
        \\=== Octoii Net RFC-0009 S3 Deterministic Simulation & Replay ===
        \\mode={s} os={s} arch={s} seed=0x{x:0>16} days={d} scenario={s} replay_check={any}
        \\production_layer: recovery.Machine, contact_sync.Machine, invite_window.Machine, relay_control(octoii-relay-control.v1), adaptive.State, liveness.Machine+PendingFlushQueue, admission_policy, path_decision, path_policy, dial_machine.DialMachine, probe(1200B HMAC-SHA256), ws(octoii-relay.v1), BudgetTracker, BudgetedAllocator, BufferPool, OpSlotTable, EventRing, PeerAddress(UTC expiry), Identity/PeerId
        \\sim_harness_and_observer_layer: VirtualClock(0-start + suspendJump), bounded (time_ns,seq) EventQueue, SimLink(loss/delay/reorder/dup/blackhole), ZeroProgressGuard, AppEnvelope(req_id,gen,tx_seq), RecoveryObserver, CapacityObserver, DialObserver, AdmissionProbeObserver, ContactSyncObserver, InviteObserver
        \\outside_s3_scope: OpenSSL QUIC, real OS sockets, Go octoii-relay, optional libjuice ICE (verified by live loopback suites)
        \\
    , .{
        @tagName(builtin.mode),
        @tagName(builtin.os.tag),
        @tagName(builtin.cpu.arch),
        seed,
        days,
        @tagName(scenario),
        replay_check,
    });

    if (scenario == .all or scenario == .thirty_day) {
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        const r1 = try recovery_sim.runThirtyDayScenario(io, seed, days);
        const wall1_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);

        if (r1.final_queued_bytes != 0 or r1.final_timers != 0 or r1.final_workers != 0) {
            return error.ResourceImbalance;
        }
        if (r1.app_requests_replayed != 0 or
            r1.post_revoke_deliveries != 0 or
            r1.wrong_identity_deliveries != 0 or
            r1.cross_gen_misdeliveries != 0 or
            r1.duplicate_app_deliveries != 0 or
            !r1.identity_preserved)
        {
            return error.SecurityInvariantViolation;
        }
        // Require non-zero defense coverage (never pass vacuously with unexercised paths).
        if (r1.revocation_events == 0 or
            r1.reenroll_events == 0 or
            r1.revoked_frames_fenced == 0 or
            r1.stale_relay_frames_dropped == 0 or
            r1.wrong_identity_frames_rejected == 0 or
            r1.forged_probes_rejected == 0 or
            r1.audited_emits == 0 or
            r1.audited_accepts == 0)
        {
            return error.InsufficientCoverage;
        }
        if (r1.max_stagnant_turns >= 16) return error.ExcessiveStagnation;

        var hex_buf: [64]u8 = undefined;
        const hex = formatDigestHex(r1.digest, &hex_buf);

        var replay_wall_ms: i96 = 0;
        if (replay_check) {
            const t1 = std.Io.Clock.awake.now(io).nanoseconds;
            const r2 = try recovery_sim.runThirtyDayScenario(io, seed, days);
            replay_wall_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t1, std.time.ns_per_ms);
            if (!std.mem.eql(u8, &r1.digest, &r2.digest)) return error.ReplayDigestMismatch;
            if (r1.total_turns != r2.total_turns or r1.trace_records != r2.trace_records or r1.final_now_ns != r2.final_now_ns) {
                return error.ReplayCounterMismatch;
            }
        }

        const ns_per_day: i96 = 24 * 60 * 60 * std.time.ns_per_s;
        const virtual_days = @divTrunc(r1.final_now_ns, ns_per_day);
        std.debug.print(
            "[30DAY] PASS virtual_days={d} wall_ms={d} replay_wall_ms={d} turns={d} trace={d} max_stagnant={d} gen={d} installs={d} discards={d} promotions={d} fallbacks={d} suspends={d} rev/reenroll={d}/{d} fenced_rev={d} stale_drop={d} wrong_id_rej={d} forged_rej={d} link_dup_drop={d} audited_emit/acc={d}/{d} viol_replay/rev/id/gen/dup={d}/{d}/{d}/{d}/{d} id_ok={any} final_q/t/w={d}/{d}/{d} sha256={s}\n",
            .{
                virtual_days,
                wall1_ms,
                replay_wall_ms,
                r1.total_turns,
                r1.trace_records,
                r1.max_stagnant_turns,
                r1.final_generation,
                r1.installs,
                r1.discards,
                r1.promotions,
                r1.fallbacks,
                r1.suspend_count,
                r1.revocation_events,
                r1.reenroll_events,
                r1.revoked_frames_fenced,
                r1.stale_relay_frames_dropped,
                r1.wrong_identity_frames_rejected,
                r1.forged_probes_rejected,
                r1.link_duplicates_dropped,
                r1.audited_emits,
                r1.audited_accepts,
                r1.app_requests_replayed,
                r1.post_revoke_deliveries,
                r1.wrong_identity_deliveries,
                r1.cross_gen_misdeliveries,
                r1.duplicate_app_deliveries,
                r1.identity_preserved,
                r1.final_queued_bytes,
                r1.final_timers,
                r1.final_workers,
                hex,
            },
        );
    }

    if (scenario == .all or scenario == .capacity) {
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        const c1 = try capacity_sim.runCombinedCapacityReplay(alloc, io, seed);
        const wall1_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);

        if (c1.accepted != c1.settled or c1.accepted != c1.drained or c1.double_settle_attempts != 0) {
            return error.ExactOnceSettlementViolation;
        }
        if (c1.post_revoke_deliveries != 0) return error.RevocationFencingViolation;
        if (c1.revoked_fenced == 0 or c1.audited_claims != c1.drained or c1.audited_app_deliveries == 0) {
            return error.InsufficientCoverage;
        }
        if (c1.final_live_buffers != 0 or c1.final_active_slots != 0 or c1.final_ring_count != 0 or c1.final_tracked_memory != 0 or c1.final_queued_bytes != 0) {
            return error.ResourceImbalance;
        }
        if (c1.max_stagnant_turns >= 16) return error.ExcessiveStagnation;

        var hex_buf: [64]u8 = undefined;
        const hex = formatDigestHex(c1.digest, &hex_buf);

        var replay_wall_ms: i96 = 0;
        if (replay_check) {
            const t1 = std.Io.Clock.awake.now(io).nanoseconds;
            const c2 = try capacity_sim.runCombinedCapacityReplay(alloc, io, seed);
            replay_wall_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t1, std.time.ns_per_ms);
            if (!std.mem.eql(u8, &c1.digest, &c2.digest)) return error.ReplayDigestMismatch;
            if (c1.accepted != c2.accepted or c1.rejected_capacity != c2.rejected_capacity or c1.settled != c2.settled) {
                return error.ReplayCounterMismatch;
            }
        }

        std.debug.print(
            "[CAPACITY] PASS wall_ms={d} replay_wall_ms={d} turns={d} trace={d} max_stagnant={d} accepted={d} cap_rej={d} settled={d} drained={d} audited_claim/app={d}/{d} canceled={d} revoked_fenced={d} viol_dbl/rev={d}/{d} host_wakes={d} final_buf/slot/ring/mem/q={d}/{d}/{d}/{d}/{d} sha256={s}\n",
            .{
                wall1_ms,
                replay_wall_ms,
                c1.total_turns,
                c1.trace_records,
                c1.max_stagnant_turns,
                c1.accepted,
                c1.rejected_capacity,
                c1.settled,
                c1.drained,
                c1.audited_claims,
                c1.audited_app_deliveries,
                c1.canceled_settlements,
                c1.revoked_fenced,
                c1.double_settle_attempts,
                c1.post_revoke_deliveries,
                c1.host_waker_fires,
                c1.final_live_buffers,
                c1.final_active_slots,
                c1.final_ring_count,
                c1.final_tracked_memory,
                c1.final_queued_bytes,
                hex,
            },
        );
    }

    if (scenario == .all or scenario == .dial) {
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        const d1 = try dial_sim.runCombinedDialReplay(alloc, io, seed);
        const wall1_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);

        if (d1.double_settlements != 0 or d1.leaked_connections != 0 or d1.enrollment_mutations != 0 or d1.post_revoke_winners != 0 or d1.disallowed_direct_attempts != 0) {
            return error.SecurityInvariantViolation;
        }
        if (d1.final_active_handshakes != 0) return error.ResourceImbalance;
        if (d1.scenarios_run == 0 or d1.aborted_attempts == 0 or d1.discarded_late_successes == 0 or
            d1.dispatch_cap_failures == 0 or d1.revocations_enforced == 0 or d1.cancels_enforced == 0 or
            d1.expiries_enforced == 0 or d1.route_rejections == 0 or
            d1.policy_relay_only_wins == 0 or d1.policy_rejections == 0)
        {
            return error.InsufficientCoverage;
        }
        if (d1.max_stagnant_turns >= 16) return error.ExcessiveStagnation;

        var hex_buf: [64]u8 = undefined;
        const hex = formatDigestHex(d1.digest, &hex_buf);

        var replay_wall_ms: i96 = 0;
        if (replay_check) {
            const t1 = std.Io.Clock.awake.now(io).nanoseconds;
            const d2 = try dial_sim.runCombinedDialReplay(alloc, io, seed);
            replay_wall_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t1, std.time.ns_per_ms);
            if (!std.mem.eql(u8, &d1.digest, &d2.digest)) return error.ReplayDigestMismatch;
            if (d1.wins != d2.wins or d1.failures != d2.failures or d1.attempts_started != d2.attempts_started) {
                return error.ReplayCounterMismatch;
            }
        }

        std.debug.print(
            "[DIAL] PASS wall_ms={d} replay_wall_ms={d} scenarios={d} wins/fails={d}/{d} started={d} aborted={d} late_disc={d} cap_rej={d} rev/cancel/exp/route/pol_win/pol_rej={d}/{d}/{d}/{d}/{d}/{d} viol_dbl/leak/enroll/rev/dir={d}/{d}/{d}/{d}/{d} final_hs={d} sha256={s}\n",
            .{
                wall1_ms,
                replay_wall_ms,
                d1.scenarios_run,
                d1.wins,
                d1.failures,
                d1.attempts_started,
                d1.aborted_attempts,
                d1.discarded_late_successes,
                d1.dispatch_cap_failures,
                d1.revocations_enforced,
                d1.cancels_enforced,
                d1.expiries_enforced,
                d1.route_rejections,
                d1.policy_relay_only_wins,
                d1.policy_rejections,
                d1.double_settlements,
                d1.leaked_connections,
                d1.enrollment_mutations,
                d1.post_revoke_winners,
                d1.disallowed_direct_attempts,
                d1.final_active_handshakes,
                hex,
            },
        );
    }

    if (scenario == .all or scenario == .admission_probe) {
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        const a1 = try admission_probe_sim.runCombinedAdmissionProbeReplay(io, seed);
        const wall1_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);

        if (a1.stale_gen_deliveries != 0 or a1.post_revoke_deliveries != 0 or a1.disallowed_ice_admissions != 0 or
            a1.premature_liveness_timeouts != 0 or a1.missed_half_timeout_retries != 0 or
            a1.stale_net_gen_accepts != 0 or a1.unsent_false_misses != 0 or a1.stale_04_teardowns != 0)
        {
            return error.SecurityInvariantViolation;
        }
        if (a1.final_queued_bytes != 0 or a1.final_active_timers != 0) return error.ResourceImbalance;
        if (a1.stale_gen_fenced == 0 or a1.revoked_fenced == 0 or a1.ice_downgrade_fenced == 0 or
            a1.wss_gen_fenced == 0 or a1.liveness_budget_defers == 0 or a1.liveness_queued_expiries == 0 or
            a1.liveness_partial_tcp_waits == 0 or a1.liveness_half_retries == 0 or a1.liveness_forged_rejected == 0 or
            a1.liveness_dead_reclaims == 0 or a1.adaptive_unsent_cancels == 0 or
            a1.adaptive_local_unavail_fallbacks == 0 or a1.adaptive_net_invalidations == 0 or
            a1.path_direct_survivals == 0 or a1.path_stale_04_ignored == 0 or a1.equal_ts_cases == 0)
        {
            return error.InsufficientCoverage;
        }
        if (a1.max_stagnant_turns >= 16) return error.ExcessiveStagnation;

        var hex_buf: [64]u8 = undefined;
        const hex = formatDigestHex(a1.digest, &hex_buf);

        var replay_wall_ms: i96 = 0;
        if (replay_check) {
            const t1 = std.Io.Clock.awake.now(io).nanoseconds;
            const a2 = try admission_probe_sim.runCombinedAdmissionProbeReplay(io, seed);
            replay_wall_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t1, std.time.ns_per_ms);
            if (!std.mem.eql(u8, &a1.digest, &a2.digest)) return error.ReplayDigestMismatch;
            if (a1.trace_records != a2.trace_records) return error.ReplayCounterMismatch;
        }

        std.debug.print(
            "[ADMISSION-PROBE] PASS wall_ms={d} replay_wall_ms={d} trace={d} fence_gen/rev/ice/wss={d}/{d}/{d}/{d} live_defer/qexp/ptcp/retry/forged/dead={d}/{d}/{d}/{d}/{d}/{d} adapt_unsent/unavail/netgen={d}/{d}/{d} path_surv/s04={d}/{d} eq_ts={d} viol={d}/{d}/{d}/{d}/{d}/{d}/{d}/{d} final_q/t={d}/{d} sha256={s}\n",
            .{
                wall1_ms,
                replay_wall_ms,
                a1.trace_records,
                a1.stale_gen_fenced,
                a1.revoked_fenced,
                a1.ice_downgrade_fenced,
                a1.wss_gen_fenced,
                a1.liveness_budget_defers,
                a1.liveness_queued_expiries,
                a1.liveness_partial_tcp_waits,
                a1.liveness_half_retries,
                a1.liveness_forged_rejected,
                a1.liveness_dead_reclaims,
                a1.adaptive_unsent_cancels,
                a1.adaptive_local_unavail_fallbacks,
                a1.adaptive_net_invalidations,
                a1.path_direct_survivals,
                a1.path_stale_04_ignored,
                a1.equal_ts_cases,
                a1.stale_gen_deliveries,
                a1.post_revoke_deliveries,
                a1.disallowed_ice_admissions,
                a1.premature_liveness_timeouts,
                a1.missed_half_timeout_retries,
                a1.stale_net_gen_accepts,
                a1.unsent_false_misses,
                a1.stale_04_teardowns,
                a1.final_queued_bytes,
                a1.final_active_timers,
                hex,
            },
        );
    }

    if (scenario == .all or scenario == .contact_sync) {
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        const s1 = try contact_sync_sim.runCombinedContactSyncReplay(seed);
        const wall1_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);

        if (s1.stale_or_unattributed_settlements != 0 or
            s1.double_settlements != 0 or
            s1.false_sync_claims != 0 or
            s1.unauthorized_contact_accepts != 0 or
            s1.non_monotonic_applied_within_gen != 0 or
            s1.final_pending)
        {
            return error.SecurityInvariantViolation;
        }
        if (s1.late_err_fenced == 0 or
            s1.late_ack_fenced == 0 or
            s1.reused_lease_fenced == 0 or
            s1.cancel_fenced == 0 or
            s1.unsent_cancel_discarded == 0 or
            s1.unsent_timeout_discarded == 0 or
            s1.applied_canceled_pruned == 0 or
            s1.timeouts == 0 or
            s1.reconciled_after_unknown == 0 or
            s1.quota_rejections == 0 or
            s1.conflict_rejections == 0 or
            s1.stale_rejections == 0 or
            s1.unauthorized_dials_blocked == 0 or
            s1.authorized_dials_allowed == 0)
        {
            return error.InsufficientCoverage;
        }

        var hex_buf: [64]u8 = undefined;
        const hex = formatDigestHex(s1.digest, &hex_buf);

        var replay_wall_ms: i96 = 0;
        if (replay_check) {
            const t1 = std.Io.Clock.awake.now(io).nanoseconds;
            const s2 = try contact_sync_sim.runCombinedContactSyncReplay(seed);
            replay_wall_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t1, std.time.ns_per_ms);
            if (!std.mem.eql(u8, &s1.digest, &s2.digest)) return error.ReplayDigestMismatch;
            if (s1.trace_records != s2.trace_records or s1.ops_submitted != s2.ops_submitted) {
                return error.ReplayCounterMismatch;
            }
        }

        std.debug.print(
            "[CONTACT-SYNC] PASS wall_ms={d} replay_wall_ms={d} turns={d} trace={d} gens={d} reused_lease_restarts={d} ops_sub/ok/err={d}/{d}/{d} fence_err/ack/reused/cancel={d}/{d}/{d}/{d} to/rec={d}/{d} rej_q/c/s={d}/{d}/{d} dial_ok/blk={d}/{d} viol={d}/{d}/{d}/{d}/{d} sha256={s}\n",
            .{
                wall1_ms,
                replay_wall_ms,
                s1.total_turns,
                s1.trace_records,
                s1.generations_bound,
                s1.restarts_with_reused_lease,
                s1.ops_submitted,
                s1.ops_settled_ok,
                s1.ops_settled_err,
                s1.late_err_fenced,
                s1.late_ack_fenced,
                s1.reused_lease_fenced,
                s1.cancel_fenced,
                s1.timeouts,
                s1.reconciled_after_unknown,
                s1.quota_rejections,
                s1.conflict_rejections,
                s1.stale_rejections,
                s1.authorized_dials_allowed,
                s1.unauthorized_dials_blocked,
                s1.stale_or_unattributed_settlements,
                s1.double_settlements,
                s1.false_sync_claims,
                s1.unauthorized_contact_accepts,
                s1.non_monotonic_applied_within_gen,
                hex,
            },
        );
    }

    if (scenario == .all or scenario == .invite) {
        const t0 = std.Io.Clock.awake.now(io).nanoseconds;
        const iv1 = try invite_sim.runCombinedInviteReplay(seed);
        const wall1_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);

        if (iv1.pre_confirm_forward_violations != 0 or
            iv1.double_claim_violations != 0 or
            iv1.wrong_target_violations != 0 or
            iv1.post_expiry_forward_violations != 0 or
            iv1.double_settlement_violations != 0 or
            iv1.final_active_invites != 0)
        {
            return error.SecurityInvariantViolation;
        }
        if (iv1.invites_opened == 0 or
            iv1.invites_claimed == 0 or
            iv1.invites_confirmed == 0 or
            iv1.racing_claims_rejected == 0 or
            iv1.wrong_target_non_consuming_rejects == 0 or
            iv1.pre_confirm_forwards_blocked == 0 or
            iv1.exact_boundary_expiries == 0 or
            iv1.second_revoke_invalidations == 0 or
            iv1.unsent_cancels_discarded == 0 or
            iv1.post_tx_cancel_cleanups == 0 or
            iv1.stale_gen_frames_fenced == 0)
        {
            return error.InsufficientCoverage;
        }

        var hex_buf: [64]u8 = undefined;
        const hex = formatDigestHex(iv1.digest, &hex_buf);

        var replay_wall_ms: i96 = 0;
        if (replay_check) {
            const t1 = std.Io.Clock.awake.now(io).nanoseconds;
            const iv2 = try invite_sim.runCombinedInviteReplay(seed);
            replay_wall_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t1, std.time.ns_per_ms);
            if (!std.mem.eql(u8, &iv1.digest, &iv2.digest)) return error.ReplayDigestMismatch;
            if (iv1.trace_records != iv2.trace_records or iv1.invites_opened != iv2.invites_opened) {
                return error.ReplayCounterMismatch;
            }
        }

        std.debug.print(
            "[INVITE] PASS wall_ms={d} replay_wall_ms={d} turns={d} trace={d} gens={d} open/claim/conf/close={d}/{d}/{d}/{d} race_rej={d} wrong_tgt_nc={d} pre_conf_blk={d} exp={d} rev2={d} cancel_u/p={d}/{d} stale_gen={d} viol={d}/{d}/{d}/{d}/{d} sha256={s}\n",
            .{
                wall1_ms,
                replay_wall_ms,
                iv1.total_turns,
                iv1.trace_records,
                iv1.generations_bound,
                iv1.invites_opened,
                iv1.invites_claimed,
                iv1.invites_confirmed,
                iv1.invites_closed,
                iv1.racing_claims_rejected,
                iv1.wrong_target_non_consuming_rejects,
                iv1.pre_confirm_forwards_blocked,
                iv1.exact_boundary_expiries,
                iv1.second_revoke_invalidations,
                iv1.unsent_cancels_discarded,
                iv1.post_tx_cancel_cleanups,
                iv1.stale_gen_frames_fenced,
                iv1.pre_confirm_forward_violations,
                iv1.double_claim_violations,
                iv1.wrong_target_violations,
                iv1.post_expiry_forward_violations,
                iv1.double_settlement_violations,
                hex,
            },
        );
    }

    std.debug.print("=== S3 DETERMINISTIC REPLAY COMPLETE (ALL INVARIANTS VERIFIED) ===\n", .{});
}

test {
    _ = @import("sim/engine.zig");
    _ = recovery_sim;
    _ = capacity_sim;
    _ = dial_sim;
    _ = admission_probe_sim;
    _ = contact_sync_sim;
    _ = invite_sim;
}
