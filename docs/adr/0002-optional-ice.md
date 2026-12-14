# ADR 0002 · Optional ICE for an admitted connection

**Status** — Explicit stream handoff accepted as the design direction.
The [public prototype](../../experiments/consumer/ice.zig) implements
`RelayBinding.ice` (`IceConfig.loopback_family`: `.ip4` default binding
`127.0.0.1`, or `.ip6` binding `::1`) and `Connection.negotiateIce` for
single-peer strictly loopback-bound multi-candidate tests with a dedicated POLL
socket and runtime selected-address enforcement. Wildcard dual-stack (`::`)
binds remain restricted to the controlled experiment
(`experiments/ice/dual_stack.sh`) and are not exposed in the public SDK. The
default build has no libjuice dependency. Multi-peer MUX and conflict handling
remain [experiments](../../experiments/ice/README.md).

## What a caller needs

A caller with a working relay connection may want to try a direct path
without interrupting application streams. Keep the enrolled key, application
ALPN, admission policy, connection handle and stream offsets unchanged.
[RFC 0002](../rfcs/0002-paths-and-relay.md#6-optional-ice-signaling-proposal)
describes the proposed peer contract. The Go relay needs no ICE awareness.

| Host intent | Surface |
|---|---|
| Direct only | Existing enrollment and connect APIs |
| Stay on relay | Existing relay binding with no automatic checks |
| Probe a known UDP address | Existing `.automatic` on a permitted real tuple |
| Try ICE after admission | Single-peer opt-in and a dedicated stream on that connection |
| Observe or recover | Existing `pathStatus()`, `networkChanged()` and connection loss handling |

## Experimental Zig API

Build ICE support explicitly. Both the dialer and listener must opt in on
the corresponding peer binding. The example assumes a trusted peer, a
configured relay, and an application protocol that has agreed on a
dedicated bidirectional stream. The host owns the stream handle throughout.

```zig
// Dedicated binding. Omitted means disabled.
const binding = net.RelayBinding{
    .remote = peer,
    .logical = logical_address,
    .role = .dialer,
    .ice = .{},
};
try endpoint.attachRelay(relay_config, binding);

// Both peers call this after routing the agreed stream to the SDK.
// The caller closes the control stream on every outcome.
{
    defer control.close();
    try conn.negotiateIce(&control, .{ .timeout_ms = 5000, .cancel = cancel });
}
// An accepted candidate still needs authenticated direct path checks.
const status = conn.pathStatus();
```

- Reuse `IoOptions`. The call borrows the stream exclusively until return.
  Reject a different connection's stream or a unidirectional stream before
  I/O. Do not retain application buffers, cancel tokens or stream handles.
  Normal completion means the local agent has processed the exchange
  and selected a candidate. It says nothing about remote readiness. Path status remains authoritative.
- For this loopback profile require a relay-first binding. Reject simultaneous
  `.automatic`, direct initial selection or an unavailable ICE build at
  registration. Public SDK sockets bind strictly to loopback (`127.0.0.1` for
  default `.ip4`, `::1` for `.ip6`); bounded multi-candidate loopback host
  descriptions (1–16 UDP `typ host` candidates on `127.0.0.1` or `::1`, ≤ 4,095
  bytes) are sanitized, deduplicated, and family-filtered before `libjuice`,
  and the actually selected remote address/port and `typ host` candidate are
  verified before carrier installation and continuously at runtime (rejecting
  `prflx` or un-negotiated drift back to relay). Wildcard dual-stack (`::`) is
  not exposed in the public SDK and lives only in the controlled experiment. A
  future profile may copy explicitly approved STUN addresses into endpoint
  storage. No implicit public servers, broadcast discovery or TURN. The IPv4 or
  IPv6 logical address is only a QUIC routing key. Never send a UDP probe or
  application packet to it on this binding, including before setup and after an
  unsuccessful attempt.
- Bound the whole attempt with one finite deadline. Unsupported profile,
  resource exhaustion, timeout or cancellation ends only that attempt.
  A caller may continue using the existing connection if it is still live.
  Report revocation and connection loss independently. Never redial or
  replay writes inside the operation. A service that does not permit
  direct traffic must not share an ICE-enabled peer route. Reject an
  implicit downgrade to ordinary UDP through manual address updates.
- Single-connection remains the default. Phase 4B extends route-owned ICE
  lifecycle so explicit additional connections (such as a primary + separate
  bulk connection) may share an ICE-enabled peer route **only** when they match
  the same `PeerId`, exact same ALPN, and compatible direct-path policy
  (`ProtocolConfig.allow_direct_ice = true`), each running independent mutual
  authentication and `admission_fn`. Different ALPNs fail with
  `error.ProtocolMismatch` and `allow_direct_ice = false` services are rejected
  from the ICE route. ICE agent/carrier ownership lives on `path.Route`:
  negotiation mutual exclusion (`AttemptInProgress` / `AlreadyNegotiated`) is
  route-scoped, closing either connection zeroes its TLS exporter probe keys
  and keeps surviving connections authenticated with their own independent
  exporter keys (or detaches to authenticated relay for renegotiation when no
  surviving connection can derive valid probe keys), and closing the last
  connection detaches/destroys the agent and refunds budgets. Updating a
  protocol to `allow_direct_ice = false` (or calling `unregisterProtocol`)
  atomically rejects new/in-flight ICE-route admissions and `negotiateIce`
  installs under `ep.mutex` and detaches any active ICE carrier serving that
  ALPN back to authenticated relay without closing already-established
  connections. Other peers and existing direct or relay bindings keep their
  current behavior.

## Ownership and backend direction

Keep the adapter private. Prefer a pinned, unmodified libjuice release in
an optional build. Retain the current OpenSSL backend. MUX, POLL, sockets,
candidate descriptions and callback queues do not appear in the public API.

1. Reserve capacity for an attempt and its bounded queues before gathering.
   Track endpoint totals and per-peer limits. Account for SDK storage via the
   endpoint allocator. Report libjuice allocations, threads and kernel buffers
   separately. Limit the number of agents and fallback sockets.
2. Identify an attempt by its endpoint, peer, connection and local generation.
   A callback can only enqueue a bounded copy into its own generation.
   Drop excess packets. An engine drains a bounded batch and verifies path
   probes before choosing direct. Never block an engine on negotiation or
   destruction. Do not call the host under an engine lock.
3. Prefer sharing a socket for distinct remote addresses. If a candidate
   overlaps an existing selected remote, use an independent socket for the
   newcomer when budget permits. Otherwise keep relay. Reserve the choice
   before concurrent attempts can claim it. Recheck the selected address.
   Preserve the established route if the address is ambiguous.
4. On wake or address change invalidate old attempts and revalidate under
   current policy. Close the carrier when the bound connection ends.
  On cancellation, revocation or shutdown prevent publication,
   detach the carrier under its engine lock, then stop the agent and drain
   callbacks outside the lock before releasing queues. Follow
   [RFC 0004](../rfcs/0004-endpoint-embedding.md) in both runtime modes.

## Why explicit stream handoff

Reserving the first application stream would collide with existing ALPN
protocols. A separate control ALPN would need another authenticated
connection and a way to bind it to the application connection. Explicit
handoff adds one integration point to applications that want traversal.
It leaves direct-only peers and applications without stream negotiation
unchanged. An application that cannot identify a dedicated stream cannot
use this profile.

## Independent acceptance gates

1. **Control stream.** Test a bounded versioned exchange between two
   independent implementations. Include unsupported versions, short reads,
   bad lengths, cancellation, simultaneous starts and an older peer. Verify
   that ordinary application bytes are never consumed by the SDK.
2. **Single route.** Replace private test wiring with the proposed API.
   An external Zig package must preserve an open stream through promotion,
   loss and recovery. Reject another connection's stream and mixed policies.
   Confirm zero UDP to synthetic tuples even after allocation failure.
3. **Lifetime and isolation.** Exercise concurrent teardown, stale callbacks,
   two peers racing for one tuple, resource exhaustion and revocation during
   setup. Verify budget refunds and no post-deinit access in both runtimes.
4. **Deployment.** Validate multi-candidate and IPv6 behavior, real NAT,
   interface changes, different path MTUs and mobile resource costs. Keep
   direct-only builds and the relay independently usable throughout.

### Deployment evidence

Run the [device trust failure cases](../rfcs/0003-device-trust.md#5-acceptance-cases)
before 4B. Keep the following evidence separate by environment.

| Stage | Environment and status | Required evidence |
| --- | --- | --- |
| 4A | Local sockets, exercised | Run `bash experiments/consumer/run.sh --ice` for IPv4 and IPv6 loopback. Wildcard dual-stack is a separate controlled experiment. Post-completion policy drift was simulated. |
| 4B | Shared ICE route (local loopback), exercised | Run `bash experiments/consumer/run.sh --ice` (`multi_conn_v4`, `multi_conn_v6`) with real `libjuice` 1.7.6 and standalone Go relay on `127.0.0.1` and `::1`: concurrent primary + bulk dials, independent admission, incompatible ALPN/policy (`allow_direct_ice = false`) rejection, dynamic `registerProtocol` policy downgrade/re-enable, route-scoped `negotiateIce` race/cancel, sustained bulk backpressure + independent bulk-connection small probe (pre-drain observation + post-drain recovery), separate peer-echo RTTs for `control` and `interactive` (n=40, nearest-rank p50/p95/p99/max, timeouts=0, `.direct` held throughout), `networkChanged` + bulk-side renegotiation, closing either connection first (negotiator first and primary first), last-owner budget refund, revocation + re-enrollment without rebinding, and unrelated peer isolation. Probe-key-unavailable detach, policy-toggle unit checks, and post-completion policy drift are verified via deterministic unit tests (`src/endpoint.zig`). |
| Network impairment | Controlled simulation (local UDP proxy), exercised | Run `zig build exp-impairment` (`-Doptimize=ReleaseSafe`, fixed PRNG seed `0x4c0c701120260001`, plus 7 deterministic unit tests in `zig build test`) over a bounded user-space loopback UDP impairment proxy between local SDK direct UDP QUIC endpoints (`127.0.0.1`). Covers baseline, high delay (`40 ms` OWD / `80 ms` base RTT), seeded loss (`3%`), shared bottleneck rate limit (`4 Mbps`, `24 KiB` queue with real `qdrop`), IPv4 MTU boundaries (`1500/1280/1228` succeed at `max_udp=1200 B`; `1200/1172 B` fails with `mtu_dropped>0` and `DeadlineExceeded`), combined (`25 ms` OWD + `2%` loss + `4 Mbps` + MTU `1280`), active drained bulk with continuous bounded supply guaranteeing `100%` per-sample overlap (`idle=0`, live server `echo_rx > 0`) and stalled multi-stream bulk readers with exact `bulk_probe` pre-drain commit/rx tracking and spliced pre+post verification on one versus two connections, separate single-round-deadline peer-echo RTTs (`control` and `interactive`, nearest-rank p50/p95/p99/max, frame-aligned timeout handling), mid-transfer blackhole timeout with no replay, and zero-leak budget checks. Local user-space UDP simulation only; does not cover real WAN, real NAT/STUN, mobile handovers, or `libjuice` ICE over impaired links. |
| Real networks | Unverified, requires separate networks | Record actual IPv4 NAT behavior, approved STUN configuration, IPv6 reachability, rebinding, direct promotion and relay fallback. Verify selected paths and distinguish a failed direct attempt from successful relay delivery. |
| Mobile | Unverified, requires physical devices | Exercise Wi-Fi to cellular and back, suspend/resume and path loss during concurrent transfers. Record device, OS, network type, recovery time, memory and energy use. |

For each run retain the revision, build options, exact commands, topology,
sample count, peer-observed byte sequence, RTT p50/p95/p99, timeout count,
bulk throughput and resource counts after teardown where applicable. Check
for duplicate or missing bytes on surviving streams and explicit failure
without replay on lost connections. Report unavailable environments and
missing measurements separately. Local path changes cannot establish mobile
handover or NAT traversal.
