# RFC-0008 — Long-term architecture of Octoii Net

- **Status** — Accepted design principles and proposed experiments
- **Decision date** — 2026-12-16
- **Horizon** — Five to ten years

Octoii Net is an open-source networking component for interactive applications that connect devices. Its job is to reach a specific service on a verified device over a locally permitted path, keep interactive work responsive under load, and tell the application when progress stops.

We design for developers outside Octoii and use real product needs to decide what to build. Ark is the first integration test. A file synchronization application such as Siphon and an existing TCP service are useful tests of whether the design generalizes. They are prospective use cases, not claims of shipped integrations.

## 1. Decisions that should outlive individual libraries

| Decision | Consequence |
| --- | --- |
| Keep the networking core in Zig with C dependencies. | A consumer building the core should need no Rust or Go toolchain. The current Go Relay builds and ships separately. Other languages can drive clients or serve as research references. |
| Adopt Sans-I/O for protocol logic we own. | Supply time, network input and local decisions explicitly. Return work, events and deadlines to the runtime. Isolate dependencies that require their own sockets, clocks or threads. |
| Keep one logical reactor per endpoint. | A single executor advances mutable transport state. Blocking and event-driven callers submit work to that same owner. |
| Permit replacement of OpenSSL QUIC. | Compare complete implementations against identical workloads. Retain the current transport until a candidate demonstrates a material advantage and passes the correctness gates. |
| Target a Zig Relay alongside the Zig core. | Preserve independent deployment and protocol compatibility. Keep Go as the supported server and reference implementation until a Zig candidate passes the migration gates. |
| Keep deployment independent. | Applications may embed Net, run it in a separate process or integrate with an optional Control Plane. An Octoii account, an always-on proxy and a virtual network interface are never prerequisites for core operation. |

The implementation language and the choice of relay transport are separate decisions. A different QUIC implementation, externally driven ICE, UDP relay transport, host-driven execution and a stable C ABI remain proposals. This RFC introduces no new wire format or public API.

## 2. One service, from lookup to recovery

Consider a phone opening a terminal on a computer named `studio` while a file synchronization job is running.

1. The application resolves `studio/ark` through local records or an authorized directory. It obtains an expected device public key, a service binding, an application protocol and any usable address hints. The operating system can resolve DNS or MagicDNS names. A name change must never silently replace the approved key.
2. The endpoint filters candidates against local policy. A cached success can help order attempts. An expired mapping needs fresh evidence. With no usable address, discovery source or configured relay route, dialing ends with `NoRoute`.
3. The transport verifies the peer. The host independently admits the requested protocol and authorizes the service. A client can finish its handshake before learning about a denial. Ark should verify a service response such as `host.info` before showing the terminal as ready.
4. Each operation uses a stream. A second connection can isolate a stalled bulk reader from the terminal's connection-level flow control. The two connections still share link capacity.
5. If the network changes, the endpoint invalidates stale path evidence and attempts recovery within policy. It preserves stream offsets while the same connection survives. If the connection fails, Ark reconciles requests against its own operation IDs and acknowledgments. A lost reply can mean the command ran. Net never silently resubmits it.

Pairing establishes an application-scoped relationship with a specific identity. An invitation is temporary. A ticket supplies contact information. Neither grants permission to execute commands. The application owns approval storage, key custody, task recovery and business-level retries.

## 3. What Net owns

| Boundary | Responsibilities |
| --- | --- |
| Application integration | Present identity, peer address, endpoint, connection and stream operations. Translate completion and ownership rules for each language or process boundary. |
| Network core | Own peer registration, admission sequencing, revocation, candidate selection, connection and stream lifetimes, resource accounting and fairness. |
| Protocol engines | Process transport packets, ICE checks, relay framing and recovery transitions. Keep library-specific objects inside their adapters. |
| Runtime | Advance the reactor, schedule deadlines, manage bounded queues and buffers, and deliver wakeups and terminal results. |
| Platform I/O | Wait for actual readiness or completion, bind permitted interfaces, move bytes and report OS failures. |

Net owns device identity semantics and the relay protocol. Reuse reviewed implementations of cryptographic primitives, TLS and QUIC. Give each library a narrow integration boundary. A comparison build can contain competing implementations. Shipping several interchangeable engines indefinitely would multiply the test matrix and complicate ownership.

Keep three scopes distinct. A **peer** identifies a device. A **route** identifies a compatible communication context, including its instance and registration generation. A **path** describes the carrier currently moving packets. Two processes with one device identity can have independent return routes. Closing one process must leave the other usable.

The current Relay allows one stable listener per identity and multiple draft2 dialers. Applications that publish independently must coordinate the listener or use separate application identities. Revoking access to a terminal service must leave an independently authorized sync service intact. Endpoint-wide peer revocation affects all protocols on that endpoint.

## 4. How the reactor drives protocol state

A protocol transition should be testable with a supplied timestamp, an input and a bounded amount of output space. A path probe illustrates the rule.

| Input | State transition | Runtime action |
| --- | --- | --- |
| A candidate becomes eligible | Record a pending check for the current network generation | Check egress policy, then attempt transmission |
| The local queue is full | Keep the check unsent | Wake when capacity returns, without starting a remote timeout |
| Transmission succeeds | Record the send time and challenge | Schedule the response deadline |
| An authenticated reply arrives | Match the challenge, connection and generation | Update path quality and notify the application if the active path changes |
| A network change races with the reply | Retire the old generation | Ignore stale evidence and re-evaluate permitted paths |

Use monotonic time for local deadlines. Convert portable UTC expirations at the boundary. Keep packet receipt, timer expiry, transmission completion and application cancellation distinct. An event queued locally is not evidence that a remote peer received it.

The runtime waits on sockets, a coalescing control signal and the nearest real deadline. Per-turn work budgets cover incoming data, control frames, command batches and timer processing. Remaining runnable work schedules another turn. An incomplete frame that needs more bytes waits for readiness. A stalled writer must not spin or grow an unbounded queue.

One logical reactor does not imply one OS thread for the entire process. Slow admission callbacks, handshakes that cannot progress incrementally and blocking library teardown need bounded isolation. Never execute them inline on the reactor when worker capacity runs out. Late completions must carry enough identity and generation information to release resources without publishing obsolete results.

### Host integration

The current model is managed execution. Net owns the reactor. An application can wait synchronously or receive a host wakeup, drain a bounded batch and rearm before sleeping. A wakeup indicates possible work. The completion queue holds the results. Each accepted operation needs capacity for exactly one terminal outcome, even under saturation.

A future host-driven model could let an application advance the same state machines directly. Consider it only if removing a dedicated executor measurably improves a real deployment. Require equivalent fairness, cancellation, deadline handling, teardown barriers and resource limits. Keep one public execution model until that evidence exists.

### Memory and scheduling

Track the owner, charged bytes and release condition of every buffer crossing a boundary. Distinguish bytes copied into a local queue, bytes accepted by the transport, bytes acknowledged by the peer transport and business operations confirmed by the application. Report third-party memory separately where exact accounting is unavailable.

Prioritize timely control and interactive work while guaranteeing progress for eligible bulk traffic. Limit queued bulk data before handing it to the transport. Respect congestion control, pacing and peer credit. Measure the wait added to a terminal request during a transfer, including the slowest requests. Stream classes alone cannot guarantee bandwidth or latency.

## 5. Technology choices and replacement tests

The current baseline uses a Zig reactor, native platform waits, OpenSSL QUIC and TLS, Ed25519 device identity, optional libjuice, Zig WebSocket framing and a standalone Go Relay. The following tests decide where to invest next.

### Platform I/O

Keep the native backend while the wait set remains small. Many QUIC streams can share a few UDP sockets. Compare libuv when Windows or mobile maintenance costs become material. Keep libxev as a Zig reference. Existing cross-thread wake measurements cover one producer and one outstanding notification. They cannot predict interactive network latency. Repeat with real sockets, contention, cancellation and close races before changing the backend.

### QUIC and TLS

Build a separate ngtcp2 prototype with OpenSSL as the TLS provider. A successful build and crypto initialization establish toolchain feasibility only. First demonstrate a real handshake in both directions with the existing implementation, pinned device identity, negotiated protocol, required key exchange and exporter-based path authentication.

Then compare cold start, time to first verified response, stream opening, per-peer and per-stream memory, retained unacknowledged bytes, transfer throughput, interactive p99 under load, packet loss recovery and direct-to-Relay continuity. Include binary size, build reproducibility and maintenance cost across supported targets. Exercise reset and cancellation while the transport still references submitted bytes. Retire the comparison backend if it offers no clear advantage.

### ICE and address discovery

The immediate question is whether Net can enforce local policy on every ICE packet. libjuice currently manages sockets and background work. Waking Net on receipt improves scheduling but leaves the library in control of its own transmissions.

Evaluate these approaches in order.

1. Keep unmodified libjuice wherever its behavior satisfies the requested policy. Reject a stricter configuration if its guarantees cannot be enforced.
2. Assess a small, maintainable C integration that drives libjuice externally. Estimate patch size, upgrade burden and upstream acceptance before committing to a fork.
3. If that boundary proves impractical, prototype a narrowly scoped Zig ICE state machine. Use the Rust agent extracted from str0m as a design reference only.

A prototype must cover UDP over IPv4 and IPv6, host and server-reflexive candidates, policy-constrained peer-reflexive behavior, checklist pacing, nomination, role conflicts, restart and STUN message integrity. Account for address gathering separately. Test both roles against unchanged libjuice peers. Measure idle wakes, threads, descriptors and memory at 1, 8 and 32 peers. TURN, ICE over TCP, multimedia negotiation and full browser compatibility are outside the initial scope.

### Relay transport and WebSocket framing

Retain secure WebSocket transport for environments where direct UDP is unavailable. Wslay becomes a candidate if maintaining frame parsing, fragmentation and control handling becomes costly. It would leave TLS, HTTP upgrade, relay authorization, backpressure and reconnection to Net.

Evaluate a UDP Relay only for networks where both devices can reach a public UDP service but cannot reach each other directly. Compare it with WSS under loss and congestion, especially when TCP retransmission delays unrelated inner streams. Require authenticated routing, bounded queues, quotas, congestion behavior, revocation and generation isolation before deployment. Keep application traffic encrypted end to end.

### Relay implementation and migration

The long-term target is a standalone Zig Relay with a forwarding core that an application could also embed. Embedding must require an explicit operator decision. An ordinary endpoint never becomes a relay by joining a network.

Separate session control from packet forwarding within one deployable service. Session control owns registration, leases, contact permissions and revocation. Forwarding enforces those decisions, accounts for queue space and schedules traffic fairly. The optional Control Plane stays outside the packet path. Reuse framing, clocks, buffer accounting and platform I/O where their contracts match. A relay handles many independent sessions, so measure its concurrency needs separately from the per-endpoint reactor.

1. **Establish a Go baseline.** Record idle memory per session, CPU per delivered byte, useful throughput, p99 forwarding delay during bulk traffic, queue drops and recovery time under reconnect churn. Include a small self-hosted machine.
2. **Compare like for like.** Run both servers against unchanged clients over WSS with identical quotas, TLS requirements, payloads and link conditions. Exercise both relay drafts, duplicate registration, stale return routes, cancellation, slow readers and restart. Verify that neither implementation needs the inner traffic keys.
3. **Switch only after parity.** Require equivalent behavior, bounded resource use and a demonstrated operational or maintenance benefit. Rehearse rolling back to Go with the same client configuration. Document which sessions need to reconnect. Keep the Go default if the evidence is inconclusive.

A UDP prototype can proceed independently. Compare WSS and UDP on the same implementation before attributing any improvement to a language change. Preserve WSS for networks that block UDP. Evaluate MASQUE [CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298.html) as a design reference while retaining peer-scoped routing and explicit destination authorization.

### Multipath and delivery semantics

Evaluate [Multipath QUIC](https://www.rfc-editor.org/rfc/rfc10069.html) as a transport capability when comparing QUIC implementations. The existing carrier switch selects one active path. Simultaneous QUIC paths require negotiated support, explicit mapping to locally permitted carriers and a scheduler. Address discovery remains a separate responsibility.

Start with a validated standby path during Wi-Fi to cellular handover. Compare interruption time, terminal p99, battery cost and cellular bytes against single-path recovery. Verify fallback with a single-path peer. Only then evaluate stream placement, selective redundancy or bandwidth aggregation. Never duplicate application operations to test packet redundancy.

Use reliable streams for commands, terminal bytes, files and approvals. Consider [QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221.html) for replaceable updates such as cursor positions. Evaluate expiry, forward error correction and congestion algorithms separately when a workload justifies their bandwidth and CPU costs. Protocol version changes alone do not establish performance gains.

## 6. Path policy and optional coordination

Local policy determines which paths are eligible. Apply it to discovery, candidate exchange, STUN, ICE, direct traffic, relay connections, reconnects and wake from sleep. A Relay-only endpoint should emit no direct probes. Strict interface requirements must fail explicitly when the platform cannot enforce them. A VPN address alone proves neither interface confinement nor physical peer-to-peer delivery.

Among eligible paths, consider availability, recent latency, loss, jitter, network cost, stability and the cost of switching. A recently validated path can become stale after a network change. Revalidate it before relying on cached evidence. Avoid oscillation between paths with similar performance.

A self-hosted Relay should eventually let a provisioned host accept a limited first contact without pre-enrolling the phone. With UDP blocked, it must carry the pairing exchange and subsequent application traffic. Re-pairing a revoked identity must preserve the denial on the execution service until a fresh, targeted approval is durable. Keep the host's desired authorization version separate from the version applied by the Relay.

An optional Control Plane can distribute scoped service names, public identities, expiring contact hints, policy restrictions and relay choices. It cannot widen local policy or replace host approval. Endpoint keys remain on devices. Independently configured deployments must remain usable without a hosted directory. Account management, billing and subscriptions belong outside the networking core.

## 7. Verification over the lifetime of the project

Build deterministic tests for the state machines Net owns. Inject time, packet order, queue capacity, network changes and delayed callbacks. Advance through a month of idle time, thousands of handovers or a relay outage without waiting for wall-clock time. Preserve a seed and event trace for every failure. Real sockets, third-party timers, resource leaks and mobile power still require real execution.

| Scenario | Required observation |
| --- | --- |
| Revoke during admission, then re-enroll | Old callbacks and buffered data cannot cross the revocation boundary. Unrelated peers continue. |
| Cancel while a slot is reused | Exactly one result reaches the correct operation. Older IDs cannot affect the new owner. |
| Switch paths while sending | Stream bytes remain ordered and complete or the application receives an explicit interruption. |
| Stall a bulk reader during terminal input | Report successful samples, timeouts and both traffic classes' progress over the same window. |
| Sleep and resume on a different network | No packet leaves on a forbidden path. Record time to the first verified service response. |
| Stop the endpoint under pressure | No callbacks after the teardown barrier. Tracked allocations, descriptors and threads return to baseline. |

## 8. Three workstreams toward 1.0

**Delivery.** Qualify the public API with Ark and an independent consumer. Complete local path enforcement, self-hosted pairing and real-network validation. Publish explicit migration guidance and platform limits.

**Transport research.** Evaluate externally driven ICE, ngtcp2, UDP relay transport and platform waits one at a time. Keep experiments out of the default dependency graph. Require an application-level benefit or a demonstrated reduction in maintenance cost.

**Integration.** Validate one fixed TCP service before building a general local Agent. Once handle ownership and completion semantics are stable, evaluate a versioned C ABI with opaque handles, explicit buffer release and a callback lifetime barrier. Swift, Kotlin, Rust, Go and other bindings can then share the same implementation. An Agent must isolate local callers and restrict each forwarded service to an authorized target.

Use the [roadmap](../ROADMAP.md) for sequencing, the [reactor contract](0006-endpoint-reactor.md) for execution rules and the [library evaluation](0007-reactor-library-evaluation.md) for measured results. This document records the long-term design rationale. A release claim requires evidence from the corresponding implementation.
