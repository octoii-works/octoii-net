# RFC-0009 — Deterministic protocol decisions for 0.3.0

**Status** — Active in 0.3.0 (S1, S2, S2 follow-up, and S3 implemented; S4/S5 remain independent experiments). [RFC-0006](0006-endpoint-reactor.md) defines the executor. This RFC defines the boundary between that executor and the protocol logic Net owns.

## What changes for a caller?

Keep the managed endpoint, public operation IDs, wake protocol and wire formats. Both synchronous and event-driven operations must take the same policy decisions. The application still owns service approval, operation receipts and recovery after an uncertain result. No host-driven runtime or backend registry is required.

## S1. Separate decisions from effects

A state machine consumes an event with an explicitly supplied monotonic timestamp. It may change its owned state, return a bounded number of actions and identify its next deadline. A missing deadline means no timed work. Only an immediately executable action may request another turn at the current time.

The runtime owns clocks, sockets, randomness, threads, locks and platform waits. It converts UTC expiry at the boundary and supplies jitter samples explicitly. The machine owns retry rules, generations and which action may run next. Use ordinary Zig values and small domain-specific functions. Avoid a generic event framework.

For each deferred action, define its owner, operation identity, generation, byte charge and release condition. If the output batch fills, preserve remaining work in bounded state. Resume when capacity becomes available. Never discard a terminal result or retain a borrowed caller buffer after its lifetime.

## S2. First production slice

Start with Relay registration recovery. Drive the same transition functions from both the managed reactor and a deterministic test. Keep the current retry policy, limits and wire behavior.

| Event | Decision | Runtime responsibility |
| --- | --- | --- |
| Established link lost | Classify the error and choose a retry deadline using the supplied jitter | Arm the nearest deadline |
| Deadline reached | Emit at most one registration attempt for the current generation | Recheck local permission and dispatch bounded work |
| No worker capacity | Preserve or reschedule work under the existing retry policy | Report capacity without spinning |
| Registration completes | Install only a current, authorized result | Dispose of stale or abandoned resources |
| Shutdown | Invalidate pending work | Join outside the host loop and prevent late publication |

A retry concerns registration only. Never replay an application request. Next apply the boundary to candidate expiry, dialing, admission decisions, probes, path selection and Relay framing. A network change invalidates outstanding path evidence. Start a probe response timer on successful transmission, not when an action is queued.

## S2 follow-up. Endpoint progress under ordinary load (P0)

**Implemented for 0.3.0.** Contention was reproduced against the 0.2.0 baseline, the partitioned capacity and `CapacityUnavailable` wake contract (including cumulative 4 KiB initial-read allowance, non-blocking `Stream.setClass` and `Connection.isClosed`, and one-shot `submitWatchConnection`/`submitWatchStream`) was implemented and verified on real loopback and multi-process endpoints, and the same capacity-return and cancel/revoke scenarios are carried into S3 deterministic replay.

### Scope of the guarantee

Assume that the host drains completions fairly and releases buffers, the runtime runs, and the peer and network can make progress on the protected connection. Ordinary operations on one connection must not monopolize the endpoint resources needed to accept an incoming stream on another connection, read enough to classify it, exchange a short control message, or finish cancellation and close. Continue serving existing interactive work. Bound protected work too. No guarantees apply beyond configured hard limits or when the protected traffic itself exceeds available capacity.

QUIC flow control still applies. A stalled reader can exhaust connection-wide credit in one direction. Applications choose a separate connection for heavy transfers and decide whether to discard obsolete views and request fresh snapshots. Net owns endpoint accounting. Callers must never have to duplicate private pool counters.

### Baseline and risks to reproduce

A macOS loopback integration with two connections sharing one endpoint, peer and protocol observed a pending response header after 120 ms on the stalled connection in three runs. In each run, a request on the second connection completed in under 1 ms. The first recovered after draining. This experiment demonstrates connection isolation at that load. It did not exhaust the endpoint's operation table or buffer pool.

In 0.2.0, pending writes can retain buffers from the pool that reads also need. Accept and close requests compete with ordinary operations for slots. Revocation and shutdown have separate capacity. A host wake after lock contention does not guarantee a wake after pool exhaustion. Test these risks independently before changing the API.

### Minimum contract to evaluate

- Reserve bounded operation, completion and buffer capacity for admission, initial reads and short control traffic. Ensure that ordinary streams cannot claim all such capacity by staying unclassified. Limit the initial allowance and schedule fairly across connections. Charge reservations to existing endpoint limits.
- Preserve independent progress for closing handles, canceling accepted work, revocation and shutdown. Rejecting a submission leaves handles with the caller. Every accepted operation settles exactly once, including under pressure.
- Distinguish lock contention, temporary lack of capacity and hard refusal. For temporary pressure, retain accepted work internally or register retry interest before returning. Recheck availability atomically with registration. A capacity return must wake the reactor for parked work and notify the host when a rejected submission becomes retryable, even without another packet. Coalesce notifications and recheck after each wake. Hard refusal requires a change in demand or configuration.
- Keep stream class local. Allow a bounded initial read before classification. Provide a nonblocking way to change class for subsequent work without changing an in-flight retry. Prefer terminal operation results for reset, loss and revocation. Define how an idle handle can report termination without a blocking query or a permanent polling loop.
- Prefer existing submissions and the host waker. Add a distinct retry outcome only if needed to avoid ambiguous retries. Keep method names, service-specific priority rules and snapshot recovery in the application. No wire changes.

### Evidence required

Use deterministic small limits and real loopback connections. Saturate buffers alone, ordinary slots alone, then both. Verify that pressure actually occurred. Before draining bulk traffic, require progress on a separate connection for an incoming stream, first read, request and reply. Exercise cancellation, close and revocation independently. Return capacity with no unrelated traffic and verify automatic progress without a retry timer. Cover returns before, during and after registration, stale generations, held read buffers, hard limits and shutdown. Repeat with separate processes sharing a peer identity. Record terminal counts, maximum wait, wake causes, byte offsets and final resource balances.

## S3. Replay failures without sleeping

Start the virtual clock at zero. Order inputs by timestamp and a recorded sequence number. At equal times, run both relevant orderings of cancellation, revocation, completion and expiry. Drive deadlines in order, including intermediate deadlines during large time jumps. Model suspend and resume separately from ordinary elapsed time.

Record the seed, input trace, clock values and action sequence. Replaying the same trace must yield the same observable results. Limit turns without time or state progress so a busy loop produces a finite failure report. Include loss, reordering, duplication, queue exhaustion, interface changes and stale completions. Exercise a month of virtual time and repeated handovers without wall-clock sleeps.

Check that resource reservations balance, each accepted operation settles exactly once, revoked peers receive no new delivery and a failed path never changes the approved identity. Keep real socket, power, interoperability and endurance checks alongside simulation.

### Implemented S3 boundary and replay contract

The deterministic simulator (`zig build exp-sim`, accepting optional `-Dsim-seed=<u64>`, `-Dsim-days=<1..365>`, and `-Dsim-scenario=<all|30day|capacity|dial|admission-probe>`) requires zero OpenSSL linkage, zero `libjuice` linkage, zero OS sockets, and zero wall-clock sleeps. It maintains an explicit separation between real production logic and the simulated environment:

| Layer | What executes | Guarantee |
| --- | --- | --- |
| **Production logic (single implementation)** | Relay registration recovery state machine, shared composable `PathPolicy` validation and control rules, shared candidate-selection / route-policy / bounded multi-candidate dialing state machine (used identically by synchronous calls, single-writer Reactor async submissions, and deterministic replay), shared inbound admission generation-fencing / accept-waiter / revocation-delivery policy, transmission-gated ephemeral Relay liveness probe machine with bounded local-TCP tail-byte flush confirmation (starting remote reply deadlines only once the frame's last ciphertext byte is accepted by local TCP, and scheduling half-timeout retries via a single nearest-deadline calculation), adaptive direct-path probe state machine (distinguishing local send rejection vs. backend acceptance, returning timers without remote misses on transient failure, triggering explicit fallback on persistent local unavailability, and invalidating path evidence across `networkChanged` generations), shared direct-loss / Relay-outage / stale-`0x04` path-switch decision table, 1,200 B HMAC-SHA256 probe framing and verification, `octoii-relay.v1` WebSocket framing and control parsing, `BudgetTracker` and budgeted allocation accounting, partitioned operation slot table, protected buffer pool and capacity-return wakes, completion event ring, `PeerAddress` UTC expiry filtering, and Ed25519 `Identity`/`PeerId` pinning | Exact same transition functions and accounting rules run in production endpoints and in deterministic replay — zero duplicate state machines. |
| **Simulated harness and independent audit observers** | Zero-origin monotonic virtual clock with separate OS suspend/resume jumps, bounded `(timestamp, sequence)` ordered event queue, fixed-seed PRNG packet link (loss, delay, reordering, duplication, blackhole), generation- and sequence-tagged test application envelopes (separating link-level wire duplicates from sender application replays), synthetic host drain/waker observer, finite zero-progress busy-loop guard, and independent audit observers checking actual emitted/accepted traffic against generation, approved identity, and revocation epoch (including pre-revocation completions or frames arriving after immediate re-enrollment) | Replaying the same seed and input sequence produces a bit-identical SHA-256 trace digest, non-zero defense coverage across revocations, re-enrollments, cross-generation stale frames, wrong-identity rejections, forged probes, and link duplicates, exact final resource balances of zero, exact-once operation settlement, zero audited violations, and deliberate fault-injection negative controls proving each invariant assertion fails when violated. |
| **Outside S3 scope (verified live)** | OpenSSL QUIC state machine and TLS handshake, kernel UDP/TCP sockets and `kqueue`/`epoll` readiness, standalone Go `octoii-relay` server, and optional `libjuice` ICE | Validated alongside S3 by real loopback, multi-process, impairment, and external host-loop verification suites (see [RFC-0005](0005-verification-and-roadmap.md)). |

## S4 and S5. Independent experiments

- **ICE** — Unmodified libjuice 1.7.6 and an isolated minimal external-I/O C boundary prototype have been measured at 1, 8, and 32 peers with dual-role interoperability and pre-egress trap verification (see [RFC-0007](0007-reactor-library-evaluation.md#ice)). Unmodified libjuice remains the opt-in default for supported configurations; strict ICE egress confinement remains gated on adopting an external-I/O boundary and verifying physical interface policy.
- **QUIC** — Compare ngtcp2 with OpenSSL QUIC under the same identity, TLS, flow control, Relay and congestion scenarios. Measure retained bytes, cold start, interactive tails, throughput and recovery. Preserve the default until the evidence justifies a change.

Neither experiment blocks 0.3.0. OpenSSL and libjuice may still own internal time or I/O. Describe those exceptions explicitly. The deterministic guarantee applies only to migrated Net logic.

## Release criteria

Require replayable transition tests and the same production decisions on macOS and Linux, including local Direct pairing and targeted revocation-repair window state transitions (`DirectWindowMachine`) alongside Relay contact synchronization and single-use invitations. Compare steady idle wakeups, stalled bulk traffic, cancellation, service responsiveness, Relay recovery and shutdown against 0.2.0. Re-run packaged consumers and the independent Ark integration. Document remaining adapter limitations before proceeding to strict network policy.
