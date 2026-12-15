# Octoii Net

**A networking component for interactive, cross-device applications like Ark.**

Octoii Net authenticates devices, selects a network path and carries encrypted
streams. We design for applications that reconnect to familiar devices as
networks change and need responsive terminals during large file transfers.
The Zig SDK provides direct access to this functionality without an account,
a local daemon, a virtual network interface, or changes to system routes.

[项目总纲 · Product vision (中文)](docs/vision.md) covers user scenarios,
integration options, design principles and acceptance criteria.

## Components

- **Identity and trust** binds device keys to locally approved peers. Optional
  cryptographic operations verify signatures and protect short secrets for
  a specific recipient without opening a network connection.
- **Networking core** establishes encrypted application connections, serves reliable
  streams, and negotiates optional datagrams. It reports when a path change
  preserves the connection and when the application must reconnect.
- **Relay Server** forwards encrypted packets when peers cannot connect directly.
  Operators can self-host it. The relay can observe routing metadata and traffic
  patterns, but endpoint traffic keys stay on the devices.

## Choosing an integration

The Zig SDK and standalone Go Relay are available today. A local Agent,
CLI forwarding and integration with Octoii Control Plane are planned.

| Goal | Integration | Status |
| --- | --- | --- |
| Own identity, connections and streams in your process | [Zig SDK](docs/api.md) | Available |
| Carry encrypted traffic over a self-hosted intermediary | [Standalone Relay](relay/README.md) with preconfigured peers | Available |
| Use the SDK from another process or language | Optional local Agent over IPC | Planned |
| Connect an existing TCP service without modifying it | CLI forwarding through an explicitly authorized service | Planned |
| Find a service by name, such as `studio/ark` | Optional Control Plane directory client | Planned |

An application can keep local names and approvals even when it uses a Relay.
The receiving application decides what a connected peer may do. See
[ADR 0004](docs/adr/0004-sdk-agent-control-plane.md) for the integration
boundaries and how these options fit together.

## Embedding the SDK

Each application can own an endpoint without a system daemon or account.
Services in one process can share an endpoint and admit peers separately
for each application protocol.

The proposed Zig API keeps allocation and I/O setup inside the endpoint.

```zig
var endpoint = try net.Endpoint.init(config);
defer endpoint.deinit();
```

For zero-directory peer exchange, an endpoint with an explicitly bound shareable
listener can export a bounded portable ASCII ticket (`octoii1_...`) and another
endpoint can decode, verify the expected `PeerId`, and dial without mutating
persistent enrollment:

```zig
// Host
var buf: [net.PeerAddress.max_encoded_len]u8 = undefined;
const ticket = try (try host.address()).encode(&buf);

// Client (always verify expected_id before dialing an execution ALPN)
const peer = try net.PeerAddress.decode(ticket);
if (!peer.peer_id.eql(expected_id)) return error.IdentityMismatch;
var conn = try client.connectAddress(peer, "example/v1");
defer conn.close();
```

Hosts that manage their own runtime can opt into `initWithRuntime`.
Both modes enforce the same resource limits. Close streams and connections
when finished. After `shutdown()` you can still close outstanding handles.
`deinit()` reclaims the remaining state and invalidates every child handle.
Do not use or close those handles after it returns. See the
[Public API & error contract](docs/api.md#8-bounded-peeraddress-portable-tickets-octoii1_-and-simplified-dialing)
(distributed with the package via `build.zig.zon` `.paths`) for stability tiers,
portable ticket format, resolution precedence, ownership/concurrency rules,
error semantics, and retryability boundaries, and the
[SDK runtime decision](docs/adr/0001-sdk-runtime.md) for stream examples
and shutdown rules.

## Draft RFCs & ADRs

1. [Endpoints and authenticated connections](docs/rfcs/0001-endpoints-and-connections.md)
2. [Adaptive paths and blind relay](docs/rfcs/0002-paths-and-relay.md)
3. [Device trust and cryptographic operations](docs/rfcs/0003-device-trust.md)
4. [Embedding and resource ownership](docs/rfcs/0004-endpoint-embedding.md)
5. [Self-hosted Relay first-pairing and dynamic peer routes (6D design)](docs/rfcs/0005-self-hosted-relay-pairing.md)
6. [ADR 0003: Endpoint path policy and scope boundaries (6C design)](docs/adr/0003-path-policy-and-scope.md)

## Status

The Zig SDK is a prototype. Run `zig build test` with Zig 0.17.1 and OpenSSL
3.6.3 to exercise authenticated QUIC connections over loopback (or `zig build check`
to compile and link the SDK and tests without executing them, including cross-targets).
Host Homebrew OpenSSL paths and host `pkg-config` are used **only** for native
builds without an explicit prefix; cross-compilation and custom prefixes require
`-Dopenssl-prefix=/path/to/target-openssl` (supporting both `lib/` and `lib64/`
layouts) and never pull host OpenSSL headers or libraries.

For external consumer checks outside the repository (`build.zig.zon` path
dependency importing only the public `octoii_net` module):

- Minimal public-API consumer (direct connection, bidirectional stream send/recv,
  FIN/EOF, zero-leak shutdown, zero `libjuice` symbols):
  `bash experiments/consumer/run.sh --minimal`
- Public API & error-semantics contract suite (compile-time signature/error-set
  assertions + positive/negative runtime paths in default zero-ICE or `--ice` mode):
  `bash experiments/consumer/run.sh --contract`
- Full framing regression: `bash experiments/consumer/run.sh`
- Reproducible Stage 5A compatibility matrix (native Debug/ReleaseSafe,
  dynamic/static OpenSSL, default/ICE with positive/negative symbol & runtime
  controls, real `build.zig.zon` `.paths` packaging via `zig fetch`, host-aware
  foreign cross-target `negative-guard`, plus optional cross-link targets):
  `bash experiments/consumer/matrix.sh --with-ice`
- Reproducible zero-global-install builder for target-native OpenSSL 3.6.3 and
  optional `libjuice` 1.7.6 cross-link dependencies:
  `bash experiments/consumer/build_cross_deps.sh --out /tmp/octoii-cross-deps`
- Stage 5B SDK lifecycle & bounded soak verification (separate from default
  `zig build test`, which includes only a fast deterministic short lifecycle
  regression):
  `bash experiments/soak/run.sh --mode short` (one-click short regression) or
  `bash experiments/soak/run.sh --mode soak --duration-s 60 --optimize ReleaseSafe --ice`
  (configurable bounded soak). See
  [Stage 5B lifecycle & soak measurements](experiments/README.md#sdk-lifecycle-and-bounded-soak-stage-5b).
- Stage 5D local release rehearsal & delivery verification (builds & verifies
  reproducible Zig SDK `.paths` source package + standalone Go Relay from an
  explicit commit, validates outside-repo consumers and negative integrity
  checks without creating tags or uploading):
  `bash experiments/release/rehearsal.sh`. See
  [Release engineering & local rehearsal](docs/release.md).
- Stage 5E native Linux (`x86_64` / `arm64`) verification runner & isolated
  macOS VZ ARM64 Linux VM runner (`experiments/linux/run.sh` runs natively on
  Linux only, verifies OpenSSL `>= 3.5.0` in `lib/`, `lib64/`, or static-only
  layouts, protects `--openssl-out` caches with a build marker, scopes orphan
  checks to the current run, and supports offline `--source-cache`, optional
  ICE, and Stage 5B short soak; `experiments/linux/vz_arm64.sh` runs the full
  suite inside an airgapped Ubuntu 24.04 ARM64 VM on macOS arm64):
  `bash experiments/linux/run.sh --mode full --build-openssl --with-ice --with-soak`.
  See [Native Linux verification & CI](docs/linux.md) for full-tooling ARM64
  Linux VM evidence, remaining `x86_64`/bare-metal/CI boundaries, and Linux CI jobs.

Static OpenSSL linkage is opt-in via `-Dstatic-openssl=true` with a target prefix
containing `include/` and `lib/` (or `lib64/`) archives (`libssl.a`/`libcrypto.a`,
or `libssl.lib`/`libcrypto.lib` on MSVC). This does not build OpenSSL itself.
To build pinned OpenSSL sources in a temporary directory and run both
the SDK tests and external consumer, use `bash experiments/consumer/static.sh`.
See the [cross-platform build & consumer compatibility matrix](experiments/README.md#cross-platform-build-and-consumer-compatibility-stage-5a)
for verified `native-run` vs `cross-link` vs `missing-target-deps` coverage and
limitations, and the [resource probe](experiments/idle/README.md) for macOS measurements.

The SDK includes a native Zig WSS client for the [standalone Go
relay](relay/README.md). Both support the experimental `octoii-relay.draft1`
profile (default) and opt-in `octoii-relay.draft2` multi-instance shared-identity
routing (one stable listener + multiple concurrent ephemeral dialers per `PeerId`).
Run `zig build exp-relay-switch` with Go 1.26+ to test both transports and relay
failure against a separate relay process, or `zig build exp-multi-process` to run
the Stage 5F true multi-process direct UDP + standalone `draft2` Relay E2E suite.

## Sharing one relay registration

An endpoint can initiate and accept connections through one authenticated
WSS connection. Call `attachRelayPeers` once before traffic starts. The local
endpoint needs a listener, an ALPN admission policy and a trusted key for
each remote endpoint. The relay operator must allow the endpoint keys.

```zig
const peers = [_]net.RelayPeer{
    .{ .remote = b_key, .listen_address = b_listener, .dial_address = b_source },
    .{ .remote = c_key, .listen_address = c_listener, .dial_address = c_source, .initial = .direct },
};
for (peers) |peer| {
    try endpoint.enrollPeer(peer.remote, &.{.{ .address = peer.listen_address }});
}
try endpoint.attachRelayPeers(relay_config, &peers);
var conn = try endpoint.connect(b_key, "example/v1");
defer conn.close();
```

Both addresses describe the **remote** peer. Use its listening address
when dialing and its outgoing UDP source address when accepting. For a
relay-only pair these can be distinct logical addresses that never receive
UDP. Use unique addresses within each role. All listening addresses must
use one IP family, and outgoing source addresses must match the family of
the local listener. The [three-endpoint example](experiments/relay/mesh.zig) uses
`prepareOutbound` to learn the source port on loopback.

By default the host verifies and coordinates each change. Use
`try endpoint.selectPeerPath(c_key, .relay)` to move only C's traffic.
A global `selectPath` is ambiguous with several peers.

Run `zig build exp-relay-mesh` for simultaneous dials, independent path
selection, revocation and relay shutdown. See the
[transport experiments](experiments/README.md) for test conditions.

## Optional direct path checks

Set `.automatic = .{}` on the corresponding `RelayPeer` or `RelayBinding`
at **both** ends before registration. Leave `.initial` at its relay default.
Only enable this on real peer UDP addresses that the host permits probing.
The first QUIC connection still needs a working relay.

```zig
const peer = net.RelayPeer{
    .remote = b_key,
    .listen_address = b_listener,
    .dial_address = b_source,
    .automatic = .{},
};
try endpoint.attachRelayPeers(relay_config, &.{peer});
```

After authentication, the SDK tests the configured UDP tuple. Repeated
valid replies move outgoing traffic to UDP. Repeated timeouts return it
to the existing relay. Both paths carry the same encrypted QUIC packets.
Read `conn.pathStatus()` for the selected direction's path, switch count,
reason and last measured direct round trip. A closed connection returns
`null`. Explicit selection disables automatic checks for that peer until
a new registration. Coordinate manual overrides at both ends.

This is an opt-in reachability policy. It does not discover addresses,
compare congestion or network costs, or perform ICE. Use `zig build exp-auto-path` for the [fault injection
experiment](experiments/README.md#automatic-direct-checks).

## Experimental single-peer ICE

The public prototype defaults strictly to **loopback-bound sockets** (`127.0.0.1`
for `.ip4`, or `::1` for `.ip6`, `typ host` only, no STUN) using pinned `libjuice`
1.7.6. Stage 4D Batch 1 adds opt-in, fail-closed `IceConfig` fields
(`bind_address`, `stun`, `allow_srflx`, `allowed_prefixes`) copied into route
storage for explicit single-interface LAN binding and approved numeric STUN
servers (no wildcard `0.0.0.0`/`::`, no DNS, no implicit public STUN, no broadcast
scanning, and no TURN; verified locally with `bash experiments/ice/stun_lan.sh`,
the separate-process loopback rehearsal `bash experiments/ice/lan_rehearsal.sh`,
and real ICE over the loopback impairment proxy `bash experiments/ice/impairment.sh`
(all defaulting to loopback-only; non-loopback same-host testing requires explicit
`--lan-ip`/`--lan-prefix` pairs without claiming physical NIC transit, while
dual-host physical LAN — missing a second physical host — and real WAN/NAT remain
unverified). It accepts
bounded multi-candidate descriptions (1–16 UDP `typ host` / `typ srflx`
candidates, ≤ 255 bytes per candidate line, ≤ 4,095 bytes total, deduplicated
and policy-filtered) and verifies both before carrier installation and
continuously at runtime that `libjuice`'s actually selected local/remote
addresses and candidate SDP IP/port/type agree and match the negotiated policy
(normalizing IPv4-mapped addresses and rejecting mismatches, un-negotiated
`prflx`, disallowed `srflx`, `relay`, or drifted pairs while keeping the
authenticated relay active; upstream `libjuice` handles raw STUN packets on its
bound socket prior to completion, while SDK data-plane admission requires both
selected-pair verification and 1200 B authenticated path probes). Wildcard
dual-stack (`::`) sockets are **not** exposed in the public SDK or default
builds; they remain restricted to the explicit controlled experiment
(`sh experiments/ice/dual_stack.sh`). Single-connection remains the default;
explicit additional connections to the **same `PeerId`, same ALPN, and compatible
policy (`ProtocolConfig.allow_direct_ice = true`)** may share an ICE-enabled peer
route (bounded by `Limits.max_connections_per_peer`, with independent
authentication and admission per connection), while incompatible ALPNs or
`allow_direct_ice = false` services are rejected. The default build has no
`libjuice` dependency. To exercise the opt-in build on macOS, run the
[external Zig consumer](experiments/consumer/ice.zig) against a temporary relay
from the checkout root.

```sh
bash experiments/consumer/run.sh --ice --static-openssl --optimize ReleaseSafe
```

The script verifies and builds a pinned upstream archive. For your own build,
pass `-Dlibjuice-prefix=/path/to/prefix` with `include/juice/juice.h` and
`lib/libjuice.a` for the target. Without that option an ICE binding fails
with `error.IceUnavailable` before registration.

Use `attachRelay` with `.ice = .{}` (default `.loopback_family = .ip4`) or
`.ice = .{ .loopback_family = .ip6 }` at both ends, once with `.role = .dialer`
and once with `.role = .listener`. Leave the initial path on relay and omit
`.automatic`. The IPv4 or IPv6 logical address identifies the route (matching
the endpoint's bound family). ICE does not send UDP to this placeholder. After
admission the application protocol must identify a dedicated bidirectional
stream on that connection. Both peers call the following with their own end of
the stream.

```zig
{
    defer control.close();
    try conn.negotiateIce(&control, .{ .timeout_ms = 5000 });
}
```

Keep both handles alive until the call returns. The SDK borrows the stream
exclusively and closes its write direction during signaling. Success means
ICE selected a candidate. Only authenticated path checks can move traffic
to direct. Check `conn.pathStatus()` for the current decision. Cancellation
or failed negotiation leaves a healthy relay connection usable. Retry on a
fresh control stream. An overlapping attempt returns `AttemptInProgress`.
An established agent rejects duplicate negotiation. The SDK reserves the
agent and receive queue before signaling. A tracked budget denial returns
`ResourceExhausted`. A network change interrupts a blocked control exchange
with `NetworkChanged`, without canceling unrelated application streams.

ICE agent and carrier ownership is route-scoped: overlapping `negotiateIce`
calls on any connection sharing the route return `AttemptInProgress`, an
already-established route returns `AlreadyNegotiated`, closing either
connection keeps surviving connections working using their own independent TLS
exporter probe keys (or detaches back to authenticated relay for renegotiation
if no surviving connection can authenticate probes), and closing the last
connection detaches and destroys the agent and refunds tracked budgets. Updating
a registered protocol to `allow_direct_ice = false` (or calling
`unregisterProtocol`) atomically rejects new/in-flight ICE-route admissions and
`negotiateIce` installs under `ep.mutex`, and detaches any active ICE carrier
serving live connections of that ALPN back to authenticated relay without
closing already-established connections. Manual selection and direct address
replacement are disabled. A network change
invalidates pending results. With relay available, both endpoints should call
`networkChanged()` and negotiate again on a fresh stream on any surviving
connection. The SDK owns the agent and its bounded queue. See
[ADR 0002](docs/adr/0002-optional-ice.md) for lifecycle and
[ICE experiments](experiments/ice/README.md) for multi-peer work that still uses
private adapters.

## Network changes and relay recovery

The host calls `endpoint.networkChanged()` after wake or an interface
change. This cancels stale UDP checks, rechecks automatic routes, and
checks the existing WSS link with a WebSocket ping. If a retry is waiting,
the notification wakes it. The SDK does not install an OS network monitor.

If the host learns a new permitted peer UDP address, call
`try endpoint.updateDirectAddress(peer_key, .dialer, new_listener)` for
outgoing connections or use `.listener` with the peer's new source address
for incoming connections. This requires an automatic route and the same
IP family. A change moves traffic to the available relay while fresh
checks validate the new tuple. The original logical address and stream
offsets stay intact. The SDK rejects a conflicting address or a move
that would abandon a working path without an available relay.

Enable recovery in the relay config passed to either attach method.

```zig
const relay_config = net.RelayConfig{
    .address = relay_address,
    .server_name = "relay.example.org",
    .reconnect = .{ .initial_ms = 250, .max_ms = 8000, .max_attempts = 8 },
};
```

The initial registration reports errors directly. After an established
link fails, the SDK retries transient failures with bounded exponential
backoff and jitter. It reuses the same resolved relay address and trust
settings. A TLS authentication failure or admission denial ends retries.
With recovery disabled or exhausted, create a new endpoint to register
again. The host can inspect `endpoint.relayStatus()` for the phase,
registration generation, current retry count and last error.

A healthy direct connection stays usable. A connection lost on the
relay ends with `ConnectionLost`. Once both peers register again, dial
with `endpoint.connect` for a new authenticated connection. The SDK
never resubmits old application bytes. See the [restart test](experiments/relay/recovery.zig).

## Single-peer compatibility API

Use a dedicated endpoint for each side of a pair. The host supplies a
resolved relay address and its TLS service name. Both endpoint keys must
be allowed by the relay. The listener still requires its own ALPN admission
policy. See the [two-endpoint example](experiments/relay/endpoints.zig).

```zig
try endpoint.attachRelay(.{
    .address = relay_address,
    .server_name = "relay.example.org",
    .ca_file = ca_path, // null uses OpenSSL's default trust paths
}, .{
    .role = .dialer,
    .remote = peer_key,
    .logical = peer_address,
});
try endpoint.enrollPeer(peer_key, &.{.{ .address = peer_address }});
var conn = try endpoint.connect(peer_key, "example/v1");
defer conn.close();
```

Call `attachRelay` before connecting. The other side uses `.listener` with
a configured listen address and the dialer's key and logical address.
The logical tuple is local routing metadata. A relay-only pair can use
unreachable tuples. To also use direct UDP, provide actual peer tuples
from the start. `prepareOutbound` exposes the bound port for local tests.
A wildcard bind address does not tell you the public address.

Manual mode defaults to `.relay`. Only call `selectPath(.direct)` or
`selectPath(.relay)` after the host has verified the route and coordinated
the change with the peer. This API binds one peer and one direction.
Relay re-registration is opt-in for both APIs.
[Experiment details](experiments/README.md) cover limits and failure cases.

## Stream lifecycle

Connections support bidirectional (`openStream`) and unidirectional
(`openUniStream`) QUIC streams. Calling a write operation on a receive-only
stream or a read operation on a send-only stream returns `error.WrongDirection`.

- **`finishWrite()`** concludes the sending direction with QUIC FIN while
  keeping the receive direction open on bidirectional streams. Repeated calls
  are idempotent; calling `finishWrite()` after `resetWrite()` returns
  `error.StreamReset`.
- **`resetWrite(app_error_code)`** resets the sending direction with a QUIC
  `RESET_STREAM` frame (`app_error_code` clamped to `[0, 2^62 - 1]`), releases
  locally tracked write queue bytes, and wakes blocked writers with
  `error.StreamReset` while keeping the receive direction open. Repeated calls
  are idempotent; calling `resetWrite()` after `finishWrite()` returns
  `error.StreamClosed`. The legacy `reset(app_error_code)` wrapper delegates to
  `resetWrite`.
- **`stopRead(app_error_code)`** stops local reading immediately (waking blocked
  readers with `error.StreamClosed`) while keeping the sending direction open on
  bidirectional streams. Repeated calls are idempotent. Because OpenSSL 3.6.3
  exposes QUIC `STOP_SENDING(0)` only via `SSL_free` (with no standalone custom
  error-code API), `STOP_SENDING(0)` is emitted immediately on receive-only
  unidirectional streams and on bidirectional streams whose write side is
  already concluded or reset; when a bidirectional stream's write side is still
  open, `STOP_SENDING(0)` is deferred until `finishWrite()`, `resetWrite()`, or
  `close()`.
- **`writeWithOptions` / `writeAllWithOptions`** never replay bytes
  automatically. `writeWithOptions` commits either `n > 0` bytes on success or
  `0` bytes on error (leaving caller buffers free to release after timeout or
  cancellation). `writeAllWithOptions` enforces one total deadline across all
  chunks. A zero timeout permits one immediate write attempt. The call may have committed a prefix before returning `DeadlineExceeded`,
  `Canceled`, `StreamReset`, `StreamClosed`, or `ConnectionLost`.
- **`close()`** releases the stream handle, stream slot, and tracked queue
  bytes, wakes any blocked readers/writers with `error.StreamClosed`, concludes
  an un-reset write side with FIN, and flushes `STOP_SENDING(0)` for an
  unfinished receive side.
- **Service classes & endpoint queue admission ceilings** (`StreamClass`:
  `.control`, `.interactive`, `.bulk`; `openStreamWithOptions`,
  `openUniStreamWithOptions`, `Stream.setClass`, `Limits.reserved_control_bytes`):
  `StreamClass` is a local advisory hint (not transmitted on the wire). Streams
  opened with `openStream` / `openUniStream` or accepted with `acceptStream`
  default to `.interactive`. Global queue admission ceilings partition
  `Limits.max_queued_bytes` so `.bulk` streams cannot fill the endpoint queue
  past `max_queued_bytes - reserved_non_bulk` (default reserve:
  `min(max_queued_bytes / 4, max_queued_bytes_per_stream)`, always strictly
  less than `max_queued_bytes` so `.bulk` keeps a non-zero static ceiling and
  recovers once queued bytes drain), `.interactive` admits up to
  `max_queued_bytes - reserved_control_only` (a quarter of the non-bulk
  reserve), and `.control` plus encrypted transport datagrams share the full
  `max_queued_bytes` pool. Because `.control` and transport packets share the
  same global ceiling, this mechanism provides SDK queue admission headroom
  against stalled `.bulk` streams rather than guaranteed fairness under
  sustained contention or exclusive per-connection isolation. Changing a
  stream's class via `setClass` applies to subsequent write calls (and any
  waiting write that has not yet submitted to OpenSSL); an in-flight OpenSSL
  retry keeps its submitted class until completion.
  **Measured OpenSSL 3.6.3 single-connection initial flow-control condition**:
  OpenSSL 3.6.3 exposes no public API to tune QUIC flow-control windows or
  stream priority; in loopback measurements on OpenSSL 3.6.3, initial receive
  windows were observed at `512 KiB` per remote bidirectional stream and
  `768 KiB` for connection-level `MAX_DATA`. Under those initial conditions on
  a single QUIC connection, one stalled bulk stream left `256 KiB` of
  connection window for other streams to deliver immediately, whereas two or
  more concurrently unread bulk streams filled `MAX_DATA` until at least one
  stalled reader drained (while another connection on the same endpoint kept
  its own QUIC flow-control window).
- **Explicit on-demand bulk connection (same `PeerId`, same ALPN)**:
  Single-connection remains the default. When an application needs pre-drain
  `.control` / `.interactive` delivery across multiple concurrently stalled
  `.bulk` readers without waiting for bulk streams to drain, it can open a
  second authenticated QUIC connection on demand to the same `PeerId` and same
  ALPN via the existing `Endpoint.connect` / `Endpoint.acceptConnection` APIs
  (subject to `Limits.max_connections_per_peer`, default `8`) and keep
  `.control` / `.interactive` streams on the primary connection while placing
  `.bulk` streams on the separate connection. Each connection runs independent
  peer authentication and `admission_fn`, is isolated against the other
  connection closing or timing out (with no automatic cross-connection replay),
  and shares the existing engine pumps (zero extra worker threads). Shared
  failure domains remain un-isolated: endpoint `max_queued_bytes` under
  `.control` + transport packet contention, peer/global connection limits,
  `revokePeer(...) error{OutOfMemory}!void` (terminates all connections, queued
  accepts, in-flight admissions/dials, and relay routes to that `PeerId` with
  zero heap allocation; returns `error.OutOfMemory` only if persisting a new
  tombstone for an unenrolled peer fails, while still completing all immediate
  teardown; explicit `enrollPeer` on a Relay-attached endpoint restores that
  peer's existing bound relay routes without rebinding), `Endpoint.shutdown`,
  and shared UDP/Relay/CPU path congestion or carrier outages. Experimental
  loopback ICE routes (`route.ice_checks != null`) now also support explicit
  on-demand multi-connection sharing for the **same `PeerId`, same ALPN, and
  `ProtocolConfig.allow_direct_ice = true`** with route-owned ICE lifecycle and
  last-owner cleanup (`bash experiments/consumer/run.sh --ice`, scenarios
  `multi_conn_v4` and `multi_conn_v6`). See
  [experiments/README.md](experiments/README.md#connection-topology-isolation)
  (`zig build exp-topology`, `zig build exp-relay-topology`, and controlled
  user-space UDP impairment suite `zig build exp-impairment`).

## License

[MIT](LICENSE)
