# RFC-0009 — Deterministic protocol decisions for 0.3.0

**Status** — Design target. [RFC-0006](0006-endpoint-reactor.md) defines the executor. This RFC defines the boundary between that executor and the protocol logic Net owns.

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

## S3. Replay failures without sleeping

Start the virtual clock at zero. Order inputs by timestamp and a recorded sequence number. At equal times, run both relevant orderings of cancellation, revocation, completion and expiry. Drive deadlines in order, including intermediate deadlines during large time jumps. Model suspend and resume separately from ordinary elapsed time.

Record the seed, input trace, clock values and action sequence. Replaying the same trace must yield the same observable results. Limit turns without time or state progress so a busy loop produces a finite failure report. Include loss, reordering, duplication, queue exhaustion, interface changes and stale completions. Exercise a month of virtual time and repeated handovers without wall-clock sleeps.

Check that resource reservations balance, each accepted operation settles exactly once, revoked peers receive no new delivery and a failed path never changes the approved identity. Keep real socket, power, interoperability and endurance checks alongside simulation.

## S4 and S5. Independent experiments

- **ICE** — Measure unmodified libjuice first. Evaluate a maintainable external-I/O boundary in C, then a restricted Zig implementation if necessary. Require interoperability in both roles and verify actual packet egress before claiming strict interface policy.
- **QUIC** — Compare ngtcp2 with OpenSSL QUIC under the same identity, TLS, flow control, Relay and congestion scenarios. Measure retained bytes, cold start, interactive tails, throughput and recovery. Preserve the default until the evidence justifies a change.

Neither experiment blocks 0.3.0. OpenSSL and libjuice may still own internal time or I/O. Describe those exceptions explicitly. The deterministic guarantee applies only to migrated Net logic.

## Release criteria

Require replayable transition tests and the same production decisions on macOS and Linux. Compare steady idle wakeups, stalled bulk traffic, cancellation, service responsiveness, Relay recovery and shutdown against 0.2.0. Re-run packaged consumers and the independent Ark integration. Document remaining adapter limitations before proceeding to strict network policy.
