# Octoii Net roadmap

**0.2.0 qualification.** The goal is to run an interactive Ark session through a single host event loop, keep it responsive during file transfers, and shut it down cleanly. A standalone consumer must demonstrate the same transport behavior without Ark.

This roadmap sets priorities. The [README](README.md) describes the current interfaces. The [verification RFC](rfcs/0005-verification-and-roadmap.md) defines how to evaluate changes. Version numbers below are planning targets, with no promised dates.

## What is ready for integration

The following milestones describe changes since **0.1.0**.

| Milestone | Evidence | Remaining boundary |
| --- | --- | --- |
| A. Separate responsibilities | Peer management, admission, dialing, streams, transport and scheduling have distinct owners. Existing tests run after the split. | Review the public surface and document migration costs. |
| B. Drive an endpoint from one reactor | An independent consumer drives three endpoints on one host loop. It exercises cancellation, stream credit recovery, half-close, revocation and shutdown on macOS kqueue and Linux epoll. | Confirm the same behavior in Ark. |
| C. Integrate relayed traffic | The reactor drives steady-state Relay traffic and processes ICE notifications. Loopback tests cover partial frames, backpressure, path transitions and recovery. | Measure long-running behavior and test physical networks. |

Linux epoll evidence here comes from an ARM64 Linux virtual machine. The tests used controlled local traffic. Windows wake primitives have been cross-compiled. Windows runtime behavior, mobile power use and public NAT traversal remain open.

## D. Qualify 0.2.0

Use this checklist for each candidate. Record results against the exact commit or an identical implementation tree, with the platform and procedure in the release evidence.

- [ ] **Public API.** Review the smallest useful set of identity, address, endpoint, connection and stream operations. Document changes since 0.1.0, including cancellation token ownership, callback lifetimes, buffer release, partial writes and retry behavior. Verify both synchronous and event-driven consumers against the packaged library.
- [ ] **Ark integration.** Run independent clients against the same host identity, including a real CLI and a single-loop integration harness. Verify service admission, a terminal request and reply, continuous logs, cancellation, revocation and a client restart. Confirm that a second client still works after the first exits. Keep the application responsible for execution approval and task recovery. Native GUI integration is a separate application milestone. Report any test adapter used.
- [ ] **Responsiveness.** Measure cold start to first verified reply, active echo p50/p95/p99, timeouts and useful throughput. Compare idle, sustained bulk and stalled readers. Record overlap with actual receiver progress. Verify that losing a connection never causes an operation to be replayed automatically.
- [ ] **Endurance.** Run at least one hour with repeated connection churn, cancellation, Relay interruption and ICE renegotiation. Record resource trends by segment. Verify bounded waits, no unexplained growth, no stranded workers and return of tracked allocations, descriptors and threads to baseline after teardown.
- [ ] **Platform evidence.** Require green push checks including native Linux x86_64. Record macOS and Linux ARM64 results separately. Distinguish default builds from optional ICE, and cross-link checks from execution. Publish only the platform claims backed by those results.
- [ ] **Release.** Rehearse packaging from the candidate commit, compare two independent builds, verify the extracted package and Relay, and publish migration notes and known limitations. Tag and publish only after the preceding checks pass.

## After 0.2.0

Each milestone has a user-visible acceptance test. Start real-device trials as soon as hardware is available. A failed trial feeds back into the capability it exercises.

| Priority | Outcome | Acceptance test |
| --- | --- | --- |
| S · 0.3.0 | [Deterministic protocol core](rfcs/0009-deterministic-protocol-core.md) | Replay network changes, cancellation and recovery with explicit time and bounded actions. Use the same logic in production. ICE and QUIC replacement trials remain independent. |
| E · 0.4.0 | Enforce local network policy | A Relay-only endpoint emits no direct probes or STUN. A restricted endpoint uses the specified interface across reconnects and wake. Unsupported restrictions fail explicitly. Test ordinary VPN reachability separately from strict interface enforcement. |
| F · 0.5.0 | Pair through a self-hosted Relay | With direct UDP blocked, a previously unknown phone can pair with a provisioned host. Close the invitation, restart both sides and reconnect. Revoke the phone, then allow only a targeted re-pairing attempt through the same stable listener. Execution remains denied until fresh approval is durable. |
| G · 0.6.0 | Verify real networks and evaluate UDP Relay | Compare UDP and WSS under impairment. Use separate devices on LAN, home broadband, cellular, CGNAT, existing VPNs and IPv4/IPv6 networks. Record the actual path, interruption duration, stream continuity and recovery after sleep. Account for Windows, iOS and Android results independently. |
| H · 0.7.0 | Offer opt-in nearby discovery | Opening a pairing window lets a nearby device discover a candidate. Closing it stops the associated announcements. Discovery alone never approves a peer. |
| I · 0.7.0 | Connect an existing service | Reach a single authorized TCP service from an unmodified client. Verify destination binding, local caller isolation, backpressure and revocation. Use those results to decide whether local clients need a shared process (Octoii Net Daemon). |
| 0.8.0 | Evaluate Zig Relay and C ABI | Require cross-implementation parity, rollback and explicit ownership across the ABI. |
| 0.9.0 | Stabilize compatibility | Rehearse upgrades, publish compatibility guarantees and resolve performance regressions. |
| J · Future | Add optional Control Plane integration | Resolve a service name to an expected identity and permitted routes. Reject stale authorization and silent identity replacement. Show that an independently configured local deployment still works without a hosted account. |

### 0.3.0 priority after the initial recovery slice

Verify [endpoint progress under ordinary load](rfcs/0009-deterministic-protocol-core.md#s2-follow-up-endpoint-progress-under-ordinary-load-p0). Saturate ordinary operations on a bulk connection. A separate connection on the same endpoint must still accept a stream, classify its first request and return a short reply. Cancellation and close must progress. Returning capacity must restore eligible work without polling or unrelated traffic. Test each resource separately before combining them.

### S2.2 · Establish the first Relay wire baseline

After the endpoint progress checks, migrate the Zig client and Go server together to [Relay v1](rfcs/0004-relay-and-path-selection.md#relay-v1-transition-for-030). Verify the shared wire vectors, deliberate rejection of draft clients and servers, and a coordinated upgrade or rollback. Keep independent version numbers for the software and each protocol.

## Long-term transport work

The [long-term architecture](rfcs/0008-long-term-architecture.md) targets a Zig networking core and a separately deployable Zig Relay. Go remains the supported Relay and interoperability reference. These tracks have independent acceptance criteria and do not block 0.2.0.

| Track | First comparison | Decision criterion |
| --- | --- | --- |
| Relay transport | UDP and WSS on the same server under loss and congestion | Improve interactive tail latency where UDP is reachable. Preserve WSS fallback, peer authorization and quotas. |
| QUIC paths | A validated standby path versus switching after failure | Shorten handover interruptions within device power, data and local policy limits. |
| Relay implementation | Go and Zig with identical WSS clients, workloads and limits | Demonstrate protocol parity, predictable memory, sustained throughput, tail latency and a tested rollback before changing the default. |

## What would justify 1.0?

An application can upgrade using documented API and wire compatibility rules. Operators can reproduce a release, identify supported platforms and diagnose failed connections. Physical network tests establish the recovery limits. Developers can choose embedding or independent processes without inheriting a mandatory hosted service.

Keep [library evaluation](rfcs/0007-reactor-library-evaluation.md) tied to measured problems. Reconsider platform I/O when maintenance costs justify it, ICE ownership before promising strict egress controls, and QUIC backends only after identifying a transport bottleneck. A dependency change must preserve [reactor ownership](rfcs/0006-endpoint-reactor.md) and pass the same application tests.
