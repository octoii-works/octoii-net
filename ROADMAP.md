# Octoii Net roadmap

**0.6.1** adds same-port Direct repair, origin-aware admission, standalone Linux Relay binaries and an optional Cloudflare backend. Controlled evidence covers deterministic replay, macOS loopback and an isolated ARM64 Linux VM. Physical LAN, VPN and public network trials remain open.

This roadmap sets priorities. The [README](README.md) describes the current interfaces. The [verification RFC](rfcs/0005-verification-and-roadmap.md) defines how to evaluate changes. Version numbers below are planning targets, with no promised dates.

## 0.6.2 candidate · Early loss detection for interactive connections

**P0 proposal, pending validation.** Detect a silent Direct path before QUIC declares the connection closed. Let applications prepare a replacement while keeping a healthy original connection. Keep the default idle behavior unchanged.

**Baseline.** In two macOS loopback trials with bidirectional Direct UDP loss and sockets left open, the application observed closure after 44.94 s while idle and 31.51 s with a request outstanding. The request timed out at 6.51 s. Reconnecting over a separate WSS Relay endpoint and resuming the original resource took about 1.52 s after closure in each case. These samples describe one setup. They establish neither a QUIC timeout constant nor an early recovery guarantee.

### What applications can do on 0.6.1

- Keep `submitWatchConnection` for terminal events. `isClosed()` reports closure or revocation. `tryPathStatus()` describes routing. A Direct-only path can stay marked active throughout a black hole. Relay synchronization, a local write, socket readiness and a sibling connection's probe cannot establish authenticated progress on this connection.
- On an independent trigger, keep the original connection open and call `submitConnectAddress` on a prepared, policy-compliant endpoint using the same identity. Allow for handshake, per-peer connection and Relay quotas, and remote admission. Reuse a scoped dialer where applicable. Do not create a duplicate stable listener. A warm standby costs sockets and potentially keepalives. Measure cold start separately.
- Keep one candidate per recovery attempt. If the original recovers before commitment, call `cancelOp`, drain the completion and `submitCloseConnection` on any successful loser. Retry transient submission failures through the existing waker contract. An attempt can consume quota, trigger remote admission and leave logs. Keep it free of application mutations. Revoke on every endpoint and invalidate pending attempts before switching.
- Verify the expected identity, current authorization and a read-only service response. Commit exactly one winner under an application generation guard. Transfer ownership of the session only after that decision. A new connection requires explicit application resumption. Never replay terminal input or an operation with unknown outcome. A late original response cannot reclaim the session.

### Minimal SDK proposal

1. **One-shot check.** Prototype `Endpoint.submitProbeConnection(&conn, options)` returning an `OpId`. Start with established ordinary Direct connections. Coalesce concurrent callers on one physical connection into one bounded challenge with independent cancellations and exactly one completion per accepted operation. A canceled waiter cannot cancel another. Use existing `HostWaker` and event draining. Keep periodic scheduling, foreground policy and user prompts in the application.
2. **Evidence.** Evaluate reusing the authenticated Direct probe codec and connection-specific exporter keys. Plain Direct needs a receive and reply path independent of automatic route selection. Bind replies to the exact connection, fresh challenge, path generation and revocation epoch. Bound lookup, reply rate, memory and timers. Require known responder support on both ends. Report unsupported or unknown capability explicitly. A matching response proves a round trip to the peer transport only. It cannot attest to application responsiveness or QUIC stream credit.
3. **Outcomes.** Distinguish local send deferral or rejection, sent without a timely response (suspect), and a fresh authenticated response (reachable or recovered). Bound the local wait separately. Start peer timing only on successful local transport submission. A local backlog cannot count as a remote miss. Keep terminal state on the existing connection watch. Suspicion alone never closes, migrates or revokes. Ignore stale results after close, replacement, revocation or network change. Invalidate outstanding evidence on network change and coalesce one immediate foreground recheck. Keep synchronous interface revalidation off the host loop.
4. **Power.** With no traffic, probes or external signal there is no finite passive detection bound. For an optional idle interval I and response budget R, worst-case suspicion takes about I + R plus local scheduling and transmit delay. One request and one reply every I seconds cost up to 2/I packets per second per checked connection without retries. At I = 5 s the existing 1,200-byte probe format would cost about 480 payload bytes/s. Default to no periodic probes. Cancel background checks and recheck on resume. Avoid pane timers, heartbeat RPCs and a global reduction in QUIC idle timeout.

### Acceptance and sequencing

- **First, on 0.6.1.** Exercise a live Direct connection and parallel Relay candidate in two processes with independent endpoint policies. Verify successful abandonment before handover, cancellation racing success, no duplicate ownership or input, sibling continuity and resource recovery. This exact early handover remains to be demonstrated.
- **Then, for 0.6.2.** Use the same decision logic in Sans-I/O replay and the Reactor. Cover deadline minus one tick, exact deadline, both event orders, local pressure, late replies, cancellation, network change and revoke followed by re-enrollment. A revoked generation must never regain access. Confirm feasibility of responder detection and bounded Direct demultiplexing before freezing the API.
- **Real loopback.** Drop both UDP directions without closing sockets. Measure from the first local demand or network signal. Target a provisional warning and check near 1 s, a candidate attempt near 3 s if still suspect, and verified resource resumption near 5 s with a healthy warm alternative. Separate these targets from idle detection. Record timestamps, p50/p95, failures, application bytes replayed, packets, timer fires and host/Reactor wakeups. Compare 1 and 32 views on one connection. Require one shared probe per round, zero added idle probe wakes when disabled, zero replay and no sibling interruption. Include healthy silence, high RTT, brief loss, local send saturation, background/resume, unavailable Relay, late original recovery and concurrent revocation.

## 0.6.1 · Application integration and Relay deployment

**0.6.1** prioritizes application admission and the standalone Go Relay on Linux VPS hosts. Cloudflare Workers and Durable Objects are an optional deployment target. Keep real-network verification on the critical path. The [integration and deployment assessment](rfcs/0004-relay-and-path-selection.md#application-integration-and-relay-deployment) describes the deployment boundaries.

| Priority | Target | Exit condition |
| --- | --- | --- |
| P0 | 0.6.1 admission and observation | Re-pair a revoked identity on the existing Direct port without restoring service access. Enforce the selected entry path before delivery. Observe connection origin, current path and current Relay synchronization from one nonblocking host loop. |
| P0 | 0.6.1 standalone distribution | Publish verified Linux amd64 and arm64 Relay binaries with checksums. Leave deployment to the operator. |
| P0 | 0.6.1 VPS setup | Verify the release binary, configure TLS and authorize the Host once. Add and revoke devices through the application without editing the Relay configuration. Document startup, diagnosis, upgrades and rollback. |
| P1 | 0.6.x operations | Reload certificate and Host policy safely. Validate key rotation, optional ACME and a domain-free trust path. |
| Conditional | 0.6.x or later | Evaluate UDP Relay after measuring WSS under impairment. Validate hosted Worker behavior separately from local emulation. |

### First acceptance checkpoints

1. **Admission origin (implemented and verified on loopback & ARM64 Linux VM).** On one endpoint, accept Direct, ordinary managed Relay and invitation connections. Verify that admission (`AdmissionInfo.origin`) and delivery (`Connection.origin()`) report the same immutable origin after a path change. Reject the wrong entry (`ProtocolConfig.allowed_origin`) before the application callback. Exercise window replacement while a callback is pending and while an event awaits collection.
2. **Direct repair (implemented and verified on loopback & ARM64 Linux VM).** Keep the original UDP listener and a sibling terminal open. Admit only the target identity on the pairing protocol until the deadline via `openDirectPairingWindow` / `submitOpenDirectPairingWindow` without early enrollment. Repeat after restoring application revocations on restart. Require a new service connection after durable approval. Confirm that a second revocation immediately invalidates the window and that Relay-only mode preserves zero UDP sockets.
3. **Host loop (implemented and verified on loopback & ARM64 Linux VM).** Under lock contention, observe path changes (`Connection.tryPathStatus`), Relay generation and contact synchronization (`Endpoint.tryRelayStatus`, `Endpoint.statusVersion`, `DrainResult.status_changed`) without blocking or polling, with coalesced `HostWaker` recheck. Separate a validated fallback on a live dual-path connection from a fresh authenticated dial after ordinary Direct loss. Never replay an application operation.
4. **Linux VPS deployment.** Verify the matching amd64 and arm64 binaries and checksums. Start the Relay with TLS and a single managed Host. Synchronize an empty contact set, pair one device and verify a fresh service connection. Restart the Relay, reconcile contacts, revoke the device and verify denial. Distinguish local and VM rehearsals from a live VPS trial.
5. **Optional Worker deployment (verified locally).** Run the matching SDK against workerd and SQLite Durable Objects with no Go Relay. Verify single-use pairing, sibling continuity, revocation, targeted repair and three restarts. Measure hosted limits, billing, hibernation and recovery separately before recommending this backend for sustained traffic.

## 0.5.0 · Self-hosted Relay contacts and pairing

An operator provisions a Host once. The application on that Host manages subsequent device changes without editing a Relay allowlist or restarting the service. The [contact protocol](rfcs/0004-relay-and-path-selection.md#host-managed-contact-permissions) defines the trust boundary.

### F1 · Manage known contacts on a running Host

1. Define one current contract for data and control. Keep both protocol identifiers at v1. Update the Zig and Go implementations, consumers and golden vectors together. Use the same forwarding checks for operator-provisioned and Host-managed contacts. Require an explicit capability for managed mode and reject unsupported configurations before forwarding.
2. Start a single stable listener with zero contacts. Apply a versioned snapshot, add a second device and remove the first while the second keeps its stream. Test two Host identities on one Relay and concurrent dialers sharing a device identity. Verify that operator limits and target scope apply to every route.
3. Expose desired and applied revisions separately from transport connectivity. Exercise a lost acknowledgement, conflicting revisions, cancellation and restarts. Start each listener generation empty and restore it from the application's durable contacts. Reject stale results. Verify these transitions in replay and with an independent Relay process.

### F2 · Pair a previously unknown device

Block direct UDP, ICE and STUN. Require an invitation scoped to one Host, an authenticated pairing exchange and durable local approval before opening a fresh service connection. Verify expiry, cancellation, concurrent claims, denial and revocation. Permit targeted repair through the same listener while ordinary access stays closed. Repeat after restarting the Host, client and Relay without reusing the invitation.

### Release evidence

Run both slices through a public-API consumer on a single event loop. Measure latency and resource recovery during churn, stalled transfers and control loss. Record the actual network used and distinguish deterministic simulation and disk fixtures, controlled macOS loopback, isolated ARM64 Linux VM runs, and unexecuted physical cross-network trials and Ark application integration. The application owns service approval and persistence. Self-hosting requires no external account or directory. See [RFC-0005](rfcs/0005-verification-and-roadmap.md#43-host-managed-relay-contacts-and-single-use-invitations-050-f1--f2-pre-release-evidence) for current pre-release evidence and remaining boundaries.

## 0.4.0 scope and verification

### E1 · Share network decisions across execution modes

Start with candidate eligibility, expiry and dialing. Give the decision logic an explicit clock and bounded inputs. Let the reactor own sockets, I/O, timers and resource release. Use the same transitions for synchronous calls, host-loop submissions and deterministic replay. Preserve revocation priority, route constraints and exactly-once completion. Exercise cancellation at the same instant as success or expiry, including capacity pressure and late results. Then apply the same boundary to admission, probe timing, path changes and Relay framing where decisions still depend on I/O.

### E3 · Establish the ICE boundary alongside E1

Measure unmodified libjuice at 1, 8 and 32 peers. Record idle wakes, threads, descriptors, memory and actual packet egress. Compare a small externally driven C integration against the baseline before investing in a restricted Zig prototype. Require interoperability with unmodified peers in both roles. Keep the existing backend for supported configurations. Reject restrictions that cannot be enforced.

### E2 · Enforce local path policy

Use the E1 decision boundary to filter candidates and enforce the same constraints at the point of transmission. Cover direct traffic, Relay connections, STUN, ICE, probes, discovery, reconnects and resume. A ticket cannot expand local permission. Verify that Relay-only mode produces no direct traffic. A strict interface restriction must hold when that interface disappears. Ordinary VPN reachability alone cannot prove this.

Keep contact scope separate from address eligibility. Carry the authenticated peer, route, listener generation and local admission generation through to publication. A future pairing-only route must never widen path policy or clear a device revocation. No public invitation API is required in 0.4.0.

### E4 · Verify on separate devices

Run a real interactive session and a stalled bulk transfer across LAN and existing VPNs. Check actual interfaces, loss of connectivity, recovery after sleep, revocation and resource cleanup. Record operating systems, networks, unsupported cases and the difference between virtual and physical hosts. Begin device trials as soon as suitable equipment is available.

## Earlier milestones

The following milestones describe changes since **0.1.0**.

| Milestone | Evidence | Remaining boundary |
| --- | --- | --- |
| A. Separate responsibilities | Peer management, admission, dialing, streams, transport and scheduling have distinct owners. Existing tests run after the split. | Review the public surface and document migration costs. |
| B. Drive an endpoint from one reactor | An independent consumer drives three endpoints on one host loop. It exercises cancellation, stream credit recovery, half-close, revocation and shutdown on macOS kqueue and Linux epoll. | Confirm the same behavior in Ark. |
| C. Integrate relayed traffic | The reactor drives steady-state Relay traffic and processes ICE notifications. Loopback tests cover partial frames, backpressure, path transitions and recovery. | Measure long-running behavior and test physical networks. |

Linux epoll evidence here comes from an ARM64 Linux virtual machine. The tests used controlled local traffic. Windows wake primitives have been cross-compiled. Windows runtime behavior, mobile power use and public NAT traversal remain open.

## Release qualification checklist

Use this checklist for each candidate. Record results against the exact commit or an identical implementation tree, with the platform and procedure in the release evidence.

- [ ] **Public API.** Review the smallest useful set of identity, address, endpoint, connection and stream operations. Document changes since 0.1.0, including cancellation token ownership, callback lifetimes, buffer release, partial writes and retry behavior. Verify both synchronous and event-driven consumers against the packaged library.
- [ ] **Ark integration.** Run independent clients against the same host identity, including a real CLI and a single-loop integration harness. Verify service admission, a terminal request and reply, continuous logs, cancellation, revocation and a client restart. Confirm that a second client still works after the first exits. Keep the application responsible for execution approval and task recovery. Native GUI integration is a separate application milestone. Report any test adapter used.
- [ ] **Responsiveness.** Measure cold start to first verified reply, active echo p50/p95/p99, timeouts and useful throughput. Compare idle, sustained bulk and stalled readers. Record overlap with actual receiver progress. Verify that losing a connection never causes an operation to be replayed automatically.
- [ ] **Endurance.** Run at least one hour with repeated connection churn, cancellation, Relay interruption and ICE renegotiation. Record resource trends by segment. Verify bounded waits, no unexplained growth, no stranded workers and return of tracked allocations, descriptors and threads to baseline after teardown.
- [ ] **Platform evidence.** Require green push checks including native Linux x86_64. Record macOS and Linux ARM64 results separately. Distinguish default builds from optional ICE, and cross-link checks from execution. Publish only the platform claims backed by those results.
- [ ] **Release.** Rehearse packaging from the candidate commit, compare two independent builds, verify the extracted package and Relay, and publish migration notes and known limitations. Tag and publish only after the preceding checks pass.

## Version roadmap

Each milestone has a user-visible acceptance test. Start real-device trials as soon as hardware is available. A failed trial feeds back into the capability it exercises.

| Priority | Outcome | Acceptance test |
| --- | --- | --- |
| S · 0.3.0 | [Deterministic protocol core](rfcs/0009-deterministic-protocol-core.md) | Replay network changes, cancellation and recovery with explicit time and bounded actions. Use the same logic in production. ICE and QUIC replacement trials remain independent. |
| E · 0.4.0 | Enforce local network policy | A Relay-only endpoint emits no direct probes or STUN. A restricted endpoint uses the specified interface across reconnects and wake. Unsupported restrictions fail explicitly. Test ordinary VPN reachability separately from strict interface enforcement. |
| F · 0.5.0 | [Pair through a self-hosted Relay](rfcs/0004-relay-and-path-selection.md#host-managed-contact-permissions) | Provision only the Host. Start with zero contacts, reconcile approved devices without a restart, then pair an unknown phone with direct UDP blocked. Close the invitation, restart both sides and reconnect. Revoke the phone, then allow only a targeted re-pairing attempt through the same stable listener. Execution remains denied until fresh approval is durable. |
| G · Follow-up | Verify real networks and evaluate UDP Relay | Compare UDP and WSS under impairment. Use separate devices on LAN, home broadband, cellular, CGNAT, existing VPNs and IPv4/IPv6 networks. Record the actual path, interruption duration, stream continuity and recovery after sleep. Account for Windows, iOS and Android results independently. |
| H · 0.7.0 | Offer opt-in nearby discovery | Opening a pairing window lets a nearby device discover a candidate. Closing it stops the associated announcements. Discovery alone never approves a peer. |
| I · 0.7.0 | Connect an existing service | Reach a single authorized TCP service from an unmodified client. Verify destination binding, local caller isolation, backpressure and revocation. Use those results to decide whether local clients need a shared process (Octoii Net Daemon). |
| 0.8.0 | Evaluate Zig Relay and C ABI | Require cross-implementation parity, rollback and explicit ownership across the ABI. |
| 0.9.0 | Qualify coordinated upgrades | Rehearse matched upgrades and rollbacks, document deployment requirements and resolve performance regressions. |
| J · Future | Add optional Control Plane integration | Resolve a service name to an expected identity and permitted routes. Reject stale authorization and silent identity replacement. Show that an independently configured local deployment still works without a hosted account. |

### 0.3.0 regression checks

Verify [endpoint progress under ordinary load](rfcs/0009-deterministic-protocol-core.md#s2-follow-up-endpoint-progress-under-ordinary-load-p0). Saturate ordinary operations on a bulk connection. A separate connection on the same endpoint must still accept a stream, classify its first request and return a short reply. Cancellation and close must progress. Returning capacity must restore eligible work without polling or unrelated traffic. Test each resource separately before combining them.

### Relay contract

Keep a single [Relay v1 contract](rfcs/0004-relay-and-path-selection.md#relay-v1-contract). Replace superseded encodings and APIs in the same change as their consumers. Verify rejection of incomplete or ambiguous requests and rehearse coordinated upgrades and rollbacks.

## Long-term transport work

The [long-term architecture](rfcs/0008-long-term-architecture.md) targets a Zig networking core and a separately deployable Zig Relay. Go remains the supported Relay and interoperability reference. These tracks have independent acceptance criteria and can proceed independently of the 0.4.0 policy work.

| Track | First comparison | Decision criterion |
| --- | --- | --- |
| Relay transport | UDP and WSS on the same server under loss and congestion | Improve interactive tail latency where UDP is reachable. Preserve WSS fallback, peer authorization and quotas. |
| QUIC paths | A validated standby path versus switching after failure | Shorten handover interruptions within device power, data and local policy limits. |
| Relay implementation | Go and Zig with identical WSS clients, workloads and limits | Demonstrate protocol parity, predictable memory, sustained throughput, tail latency and a tested rollback before changing the default. |

## What would justify 1.0?

Operators can deploy and roll back matching builds using documented API and wire contracts. Operators can reproduce a release, identify supported platforms and diagnose failed connections. Physical network tests establish the recovery limits. Developers can choose embedding or independent processes without inheriting a mandatory hosted service.

Keep [library evaluation](rfcs/0007-reactor-library-evaluation.md) tied to measured problems. Reconsider platform I/O when maintenance costs justify it, ICE ownership before promising strict egress controls, and QUIC backends only after identifying a transport bottleneck. A dependency change must preserve [reactor ownership](rfcs/0006-endpoint-reactor.md) and pass the same application tests.
