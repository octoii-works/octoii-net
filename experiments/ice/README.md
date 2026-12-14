# One ICE agent per peer pair

From the repository root on macOS arm64, use Zig 0.17.1, Go 1.27, Clang and an
OpenSSL 3.6.3 prefix containing static archives. Set OPENSSL_PREFIX if
Homebrew's openssl@3 is not the desired installation.

```sh
sh experiments/ice/run.sh
ROUNDS=5 sh experiments/ice/run.sh
OPTIMIZE=Debug sh experiments/ice/run.sh
```

The script fetches [libjuice v1.7.6](https://github.com/paullouisageneau/libjuice/releases/tag/v1.7.6),
checks its SHA-256 and builds the unmodified static library in a temporary
directory. It uses the same pinned source as the [idle probe](../idle/README.md).
The default SDK build has no libjuice dependency.

## Public API check

Run `bash experiments/consumer/run.sh --ice --static-openssl` separately.
The [external package](../consumer/ice.zig) uses the public single-peer
binding and negotiation API across four independent relay runs. Each run
checks for accidental UDP sends to the logical placeholder after teardown.

- **Normal.** Cancel a pending exchange and interrupt another during a
  partial header by changing networks. Deliver the rest of the old decline,
  negotiate on a fresh stream, change paths with outstanding data, negotiate
  again and revoke the established peer.
- **Revoke.** Revoke the peer while its offer is outstanding. The pending
  operation must return `PeerRevoked` and release its agent and timer.
- **Shutdown.** Two callers shut down a borrowed-runtime endpoint during
  negotiation. Both must complete, the attempt must return `EndpointClosed`
  and the host can still close its handles before deinitialization.
- **Budget.** Limit tracked heap memory to 256 KiB in this macOS fixture.
  Three consecutive negotiations must return `ResourceExhausted` before
  emitting a request. Check memory and timer refunds and keep exchanging
  data on the same relay stream.

The interruption tests bound cleanup to one second against a four-second
negotiation deadline. An ICE-enabled SDK unit test injects a delayed callback
into a detached agent while both queues are alive. It checks queue isolation
and memory refunds. It does not simulate calling into already freed memory.

The private tests
below share the SDK packet queue and probe encoding. They retain their
own wiring for fault injection, multiple peers and MUX.

## Bidirectional QUIC over ICE

Two processes each own one SDK endpoint, one local UDP forwarding socket
and one ICE agent. A private socketpair exchanges only SDP and barriers.
One side sends its offer first. The answerer applies it before gathering.
Both ICE agents bind to IPv4 loopback. No external STUN or TURN service
is configured.

Once ICE completes, both endpoints initiate QUIC connections to their
respective local forwarders. Neither endpoint is given the other process's
SDK ports. The forwarders call juice_send on the original encrypted
datagrams. The receive callback uses the SDK's QUIC header parser to
distinguish replies to the local dial from incoming connections. No
direction byte or application framing is added to the ICE payload.

Both connections must authenticate the expected Ed25519 peer, negotiate
the test ALPN and require hybrid key exchange. Each sends 32 × 32 KiB of
patterned data with per-frame acknowledgments. After one connection closes,
the other must deliver additional data on the existing stream and complete
both halves with FIN. Both processes check that ICE delivered datagrams to
both roles. Each run has a 25-second process deadline.

## Relay → ICE → Relay

Each round also runs the standalone Go relay with temporary TLS credentials
and two test peers. One client opens a QUIC connection via WSS relay and
starts a bidirectional data stream. A second stream on that authenticated
connection carries the [experimental version 1 records](../../docs/rfcs/0002-paths-and-relay.md#61-experimental-control-records).
The dialer sends a request. The listener sends the offer, and the dialer
answers. Each description uses only its actual byte length. The SDK test
suite exercises hand-encoded records, cancellation, competing attempts,
short reads, trailing bytes and isolation of an application stream.
The control deadline covers record I/O. The test driver still times ICE
completion separately.
The socketpair only synchronizes test phases here. No ICE signaling fields
are added to the relay protocol.

The switching runs use a private per-route carrier in place of the
forwarder. Each process installs it under the engine lock before connecting.
The ordinary UDP socket cannot inject into the carrier's synthetic tuple.
The SDK sends directly through juice_send. One libjuice callback produces
packets for one engine through a 32-slot queue (64 KiB payload storage per
process, outside the SDK budget). A full queue drops the new packet. The
existing engine drains at most 32 per route per tick. There is no extra
forwarding thread or forwarding socket in these runs. The SDK UDP sockets
and libjuice's own socket and worker remain. The callback never enters the
SDK. No public registration API is exposed.

Both endpoints explicitly select the ICE carrier once ICE completes (POLL
mode). Each verifies at least 32 incoming ICE datagrams during transfer.
Both then select relay again and destroy the agents before the final
transfer. The same data stream carries 64 KiB in each direction per phase
with phase-specific patterns and a final FIN in both directions. The fixed
dialer and listener roles in this test require no CID capture.

## Automatic fallback and recovery

The second CLI run enables automatic paths on both ends (120 ms interval,
90 ms timeout, two hits or misses, 600 ms minimum dwell). No manual switch
is issued. After the first verified direct phase, both carriers drop outgoing
SDK traffic while libjuice's own connectivity checks continue. The client
writes a marker once during the outage. The test requires an actual dropped
QUIC packet, a direct timeout on each end, and exact delivery of the marker
and the next 64 KiB each way via relay. Forwarding resumes and both peers
must validate the direct route again. The fourth phase repeats the data
check on the original stream before FIN. Switch counts must be 1, 2 and 3.

Raw SDK STUN probes failed to reach the receive callback with libjuice
1.7.6. The agent reported invalid STUN usernames and both peers timed out
waiting for promotion. On the ICE leg only, the experiment
replaces the four-byte STUN cookie with the test tag `OCP1`. It restores
the cookie before SDK authentication. Probes stay exactly 1200 bytes and
the adapter leaves ordinary QUIC packets unchanged. Delivery counts exclude
probes. The queue test checks invalid tags and lengths, tamper rejection,
FIFO order and overflow. This assumes the test's QUIC fixed bit. The tag
has no negotiated wire assignment and is not a production protocol.

## Two peers sharing one dialer

Two more CLI runs put three endpoints in one process. The control uses
POLL everywhere. The second uses MUX for both agents at A and POLL for
B and C so the two remote UDP ports are distinct. Before injecting loss,
the harness queries juice_get_selected_addresses and checks that A has
two different local addresses in POLL and exactly one in MUX. In both
runs A must see different remote addresses. A uses a single
outbound SDK engine and one WSS registration to dial B and C. The harness
counts exactly three relay TCP connections across all three endpoints.
Each edge starts on relay and exchanges its own SDP over a separate
authenticated QUIC stream. Both edges must promote independently. The test
compares SDK worker counts before and after adding C.

The fixture drops A–B traffic on both ICE legs and writes a marker once.
A–C carries a distinct pattern during the interruption. A–B must fall back
to relay and deliver the marker. After another exchange on both streams, A
revokes B and the harness destroys both A–B agents and B's endpoint.
Redialing the revoked identity must fail. The original A–C stream must
still deliver data both ways, with its switch count unchanged at one and
fresh ICE packet deliveries.

Each of the four agents has its own single-producer queue. The mesh
allocates the queue from the corresponding endpoint's budget before agent
creation (65,840 bytes per queue on macOS arm64). The allocation test limits
the budget to one queue and checks denial, refund and reuse. On teardown
the fixture revokes the route, detaches the carrier under the engine lock,
then destroys the agent before freeing the callback's queue. The SDK
worker and heap counts exclude libjuice internals. The queue is charged
as fixed storage, without charging each datagram again.

This test covers one connection direction per peer. The bidirectional
experiment above still uses a forwarder. The separate [idle benchmark](../idle/README.md)
checks port sharing at larger counts without moving QUIC over ICE.
Concurrent host teardown and a public carrier API remain open.

## Two identities sharing a remote UDP address

The last two CLI runs place A's MUX agents in ports 30000–30999 and
B and C in a separate MUX pool on ports 31000–31999. This models two
hosts within a single process. B and C have distinct authenticated keys
but advertise the same UDP address. A first establishes A–B over MUX.
For each new edge the remote sends its offer on the authenticated relay
stream before A creates its local agent. The fixture compares the single
IPv4 loopback host candidate with the existing selected remote address.

- On a match A allocates an independent POLL agent for C. The test queries
  both selected pairs and requires equal remote and different local addresses.
- With the same offer, the negative test injects a failure at POLL agent
  creation. A signals the decision over the control stream. C releases its
  unused agent. Both data stream endpoints must stay on relay with zero
  switches and zero ICE data deliveries.

In both cases the harness interleaves four bidirectional exchanges on each
edge, destroys C and exchanges another pattern over the original A–B stream.
A–B must keep exactly one promotion and fresh ICE traffic throughout.
The decision is made before any C connectivity checks against A's shared
socket. It avoids the collision in this fixture. It does not repair a failed
MUX session in place. The unmodified two-process same-tuple control in
[the idle probe](../idle/README.md) still times out on its second pair.

The single-candidate parser and fixed-size signaling records are test code.
A multi-candidate offer, concurrent attempts, trickle ICE, NAT rebinding or
a peer-reflexive candidate can invalidate an early address comparison.
A production adapter needs a bounded negotiation deadline and a way to
abandon an ambiguous attempt while keeping the authenticated relay path.
Keep socket sharing and fallback policy internal. The peer key remains the
identity and only authenticated path probes can promote a route.

## Result and limits

Five consecutive ReleaseSafe runs passed in each of POLL and MUX mode on
macOS arm64. This avoids the earlier two-agent same-address case by sharing
one ICE session between the two QUIC directions. It does not fix that
upstream case.

The bidirectional fixture tracks one outbound connection ID per process, does not handle
CID rotation, and uses a forwarding thread and extra local UDP hop for
isolation. The SDK must continue using its live connection registry for
multi-connection dispatch. The fixture's public identities and local SDP
exchange are for testing only. The switching test also passed five consecutive ReleaseSafe rounds
on loopback. The outage simulates a silent data-path failure. ICE consent loss,
agent restart, real NAT traversal, mobility and mobile power use remain
unverified.

## Controlled multi-candidate and IPv6 loopback (Phase 4A)

Run `bash experiments/consumer/run.sh --ice` from the repository root (builds
pinned `libjuice-1.7.6` in a scratch directory and keeps the default SDK build
free of `libjuice`). The external consumer exercises six strictly
loopback-bound public SDK scenarios over the standalone Go WSS relay using real
sockets and real `libjuice`:

- Existing IPv4 loopback compatibility: `normal`, `revoke`, `shutdown`, `budget`.
- `ipv6`: pure IPv6 loopback (`IceLoopbackFamily.ip6`, socket bound strictly to
  `::1`) with an IPv6 logical trap socket (asserting zero UDP leaks),
  authenticated direct probe promotion (`reason == .direct_validated`),
  `networkChanged()` fallback to relay, fresh IPv6 ICE re-negotiation, and
  `revokePeer()`.
- `multi_candidate`: exercises the RFC 0002 §6.1 wire protocol on real streams
  for both strictly loopback-bound `.ip4` (`127.0.0.1`) and `.ip6` (`::1`)
  public SDK endpoints:
  - Mixed-family multi-candidate offers with an unreachable other-family
    candidate, an unreachable same-family preferred candidate, and duplicate
    reachable same-family candidates -> filters, deduplicates, falls back,
    verifies selected `typ host` address/port, and promotes only after
    authenticated direct probes.
  - Incompatible family rejection (`.ip4 <-> .ip6` -> `error.NoUsableCandidates`)
    with zero budget leaks and relay stream continuity.
  - Real end-to-end peer-reflexive (`prflx`) rejection: when `libjuice` reaches
    `JUICE_STATE_COMPLETED` on an un-negotiated remote loopback port,
    `negotiateIce` fails with `error.SelectedCandidateDisallowed`, refuses
    carrier installation, refunds budgets, and preserves the relay stream.
  - Negative bounds (non-loopback IPv4/IPv6, hostnames, 17 candidates
    `TooManyCandidates`, 4096 B `InvalidLength`, all-unreachable 250 ms
    deadline), `networkChanged()`, and `revokePeer()`.

For explicit wildcard dual-stack (`[::]:P`, `IPV6_V6ONLY = 0`) verification —
**intentionally excluded from the public SDK and default builds** because a
single POSIX socket cannot bind both `127.0.0.1` and `::1` without wildcard
listening — run `sh experiments/ice/dual_stack.sh`. It verifies cross-family
fallback (`::1:<dead> -> 127.0.0.1:<live>` and `127.0.0.1:<dead> -> ::1:<live>`),
`dual_stack <-> ip4`/`ip6` interop, IPv4-mapped selected-address normalization
without trusting `libjuice`'s wildcard local candidate slot, and wildcard
`prflx` rejection.

Enforced bounds and runtime checks in `src/ice.zig`, `src/ice_control.zig`, and
`src/endpoint.zig`:

- `max_description_bytes = 4095`, `max_candidates = 16`,
  `max_candidate_line_bytes = 255`, single finite total deadline
  (`IoOptions.timeout_ms orelse 5000`), and pre-request `BudgetedAllocator` +
  `max_timers` reservation.
- Strictly allows literal `127.0.0.1` and `::1` UDP `typ host` component-1
  candidates, deduplicates by `(family, port)` keeping highest priority, and
  filters by local socket family (`.ip4` or `.ip6` in the public SDK).
- Selected-pair verification (`verifySelectedPair`): normalizes IPv4-mapped
  `::ffff:127.0.0.1`, verifies `typ host` (rejecting `typ prflx`), verifies
  normalized remote IP/port matches the negotiated candidate set and local
  family, verifies loopback local address on public sockets (never trusting
  wildcard local info), and re-checks before installation and continuously in
  `tickPaths` / `send` / `receive` (detaching back to `.relay` and retiring the
  agent outside engine locks via `drainIce()` on any post-completion drift).

### Unverified deployment items and Phase 4B shared ICE route

- **Phase 4B (shared ICE route on strictly loopback-bound IPv4/IPv6)**:
  `path.Route` now owns the ICE agent/carrier (`route.ice_agent`,
  `route.ice_negotiating`, `route.probe_cursor`), allowing explicit additional
  connections (such as P2 primary + separate bulk) to share an ICE-enabled peer
  route **only** for the same `PeerId`, exact same ALPN, and
  `ProtocolConfig.allow_direct_ice = true` (each independently authenticated and
  admitted; incompatible ALPNs return `error.ProtocolMismatch` and relay-only
  protocols are rejected). Run `bash experiments/consumer/run.sh --ice` to
  execute `multi_conn_v4` (`127.0.0.1`) and `multi_conn_v6` (`::1`) with real
  `libjuice-1.7.6` and the standalone Go WSS relay, covering concurrent dials,
  incompatible ALPN/policy rejection, dynamic `registerProtocol` policy
  downgrade/re-enable (`allow_direct_ice: true -> false -> true`, detaching
  active ICE back to relay without closing live connections), route-scoped
  `negotiateIce` races, sustained bulk backpressure (bounded writes without
  fixed window assumptions) with an independent small bulk-connection probe
  (pre-drain observation and post-drain exact recovery), separate peer-echo RTT
  measurements for `control` and `interactive` (`n=40`, nearest-rank
  `p50/p95/p99/max`, timeout counts, `.direct` verified before and after),
  `networkChanged()` -> relay -> bulk-side renegotiation -> direct, closing
  either connection first (negotiator first and primary first), last-owner
  cleanup & budget refund, `revokePeer` + `enrollPeer` without relay rebinding,
  and unrelated peer isolation on the same endpoint. Probe-key-unavailable
  detach (`surviving_with_keys == 0`), dynamic policy downgrade/unregister
  detach, and invalidated-agent runtime drift are additionally exercised as
  deterministic unit tests in `src/endpoint.zig`.
- **Phase 4D Batch 1 (controlled STUN, explicit non-loopback candidate policy, and
  reproducible LAN interop)**:
  Public SDK defaults (`IceConfig{}`) remain **strictly loopback-bound**
  (`127.0.0.1` or `::1`, `typ host` only, no STUN), and default builds retain
  zero `libjuice` dependency. Opt-in `IceConfig` fields (`bind_address`, `stun`,
  `allow_srflx`, `allowed_prefixes`) are validated fail-closed at `attachRelay`
  and copied into route-owned `path.IcePolicy` storage (zero heap alloc, zero
  wildcard `0.0.0.0`/`::`, zero DNS, zero `getifaddrs()` interface disclosure
  when bound to an explicit unicast IP in `libjuice 1.7.6`).

  Run `bash experiments/ice/stun_lan.sh` (or `--optimize ReleaseSafe`) from the
  repository root to compile `experiments/ice/stun_lan.zig` against pinned
  `libjuice 1.7.6` and run the four default loopback/simulation scenarios against
  the standalone Go WSS relay and a self-built RFC 8489 UDP STUN test server
  (the script never auto-reads host interfaces or infers CIDR prefixes; pass both
  `--lan-ip <IP> --lan-prefix <CIDR>` explicitly as a pair to also run the
  same-host non-loopback `local_lan` case):

  | Environment | Status | What was verified (`Debug` and `ReleaseSafe`, macOS arm64, `libjuice 1.7.6`) |
  | --- | --- | --- |
  | Loopback controlled STUN (`127.0.0.1`) | Exercised | `loopback_stun`: real STUN Binding (`rx=3,tx=3`), redundant `srflx==host` deduped per RFC 8445 §5.1.3, zero non-loopback disclosure, authenticated 1200 B probes promote `.relay -> .direct`, logical UDP trap receives 0 packets. `stun_faults`: spoofed disallowed mapped IP (`198.51.100.77:9999`) stripped locally before SDP emission, STUN Error 500, malformed UDP garbage, wrong TXID, and unresponsive blackhole STUN all degrade cleanly to `host` within `gather_timeout_ms`. `stun_lifecycle`: `CancelToken`, short `IoOptions.timeout_ms`, `networkChanged()`, and `revokePeer()` during unresponsive STUN gathering all abort promptly, refund timers/memory (`leaks=0`), preserve Relay stream (on non-revoke), and never restore trust via address discovery. |
  | Local simulated port-mapping (`127.0.0.1`, **NOT real NAT**) | Exercised (simulation only) | `sim_srflx`: local UDP port-mapper gives each peer a distinct STUN-discovered `srflx` port (`E_a != P_host_A`, `E_b != P_host_B`). With `typ host` stripped on signaling, both peers negotiate and validate `typ srflx` (`forwarded=16`, authenticated 1200 B probes -> `.direct`); `allow_srflx=false` rejects `srflx`-only offers (`NoUsableCandidates`) while preserving Relay; blocking 1200 B authenticated probes keeps both peers on `.relay` with stream intact (`probes_dropped=6`). |
  | Same-host non-loopback LAN (opt-in `--lan-ip <IP> --lan-prefix <CIDR>`, e.g. `192.0.2.10`, `192.0.2.0/24`) | Exercised (single host, **NOT dual-host LAN**; **does NOT prove traffic traversed a physical NIC/switch**) | `local_lan`: explicitly binds the caller-supplied host non-loopback IPv4 + explicit CIDR allowlist + local STUN on that same host IP. Intercepted SDP contains only the bound IP (zero `127.0.0.1`/`::1`/`fe80:`/other-interface leakage); out-of-prefix remote offer (`10.255.255.1`, `127.0.0.1`) rejected (`NoUsableCandidates`) with Relay intact; authenticated 1200 B probes promote `.relay -> .direct`, survive `networkChanged()` -> `.relay` -> fresh ICE -> `.direct`, and terminate cleanly on `revokePeer`. Because both endpoints bind the same local host IP, kernel local routing handles traffic without proving physical NIC or switch traversal. |
  | Dual-host physical LAN | **Unverified** (single-host session) | Copyable CLI commands below; requires two physical machines on a shared LAN. |
  | Real WAN / external NAT / mobile | **Unverified** | Deferred beyond 4D Batch 1. |

  **Observed `libjuice 1.7.6` constraints and enforcement boundary**:
  1. One `bind_address` and one `stun_server_host` per agent; binding an explicit
     unicast numeric IP avoids `getifaddrs()` interface enumeration (`udp.c:458`)
     and avoids DNS resolver threads (`agent.c:201`).
  2. **Upstream `libjuice` STUN vs SDK data-plane admission boundary**: upstream
     `libjuice` handles raw STUN packets directly on its bound UDP socket before
     `verifySelected()` completes (e.g., connectivity checks and responses); the
     SDK cannot promise every upstream `libjuice` STUN packet is pre-filtered by
     SDK code. Instead, the SDK enforces strict pre-`libjuice` SDP sanitization,
     cross-checked selected-pair verification (`remote_addr_port` == selected
     candidate SDP IP:port, normalized and policy-checked) before carrier
     installation and continuously at runtime (`isPolicyValid()`), plus mandatory
     1200 B TLS-exporter-authenticated path probes before `.relay -> .direct`
     promotion.
  3. RFC 8445 §5.1.2.2 recommends type preference `110` for `prflx` over `100`
     for `srflx`; in `libjuice 1.7.6`, an answerer's STUN check from its exact
     negotiated `srflx` IP:port can arrive over UDP before the WSS signaling
     answer, leaving a `typ prflx` label on that exact `(ip, port)`. As **this
     project's compatibility policy** (not an RFC mandate), `verifySelectedPairPolicy`
     tolerates `.prflx` **only** when `policy.allow_srflx == true` AND the
     normalized `(ip, port)` in both `remote_addr_port` and `remote_cand_sdp`
     exactly matches an explicitly negotiated `.srflx` entry in `allowed_remotes`;
     un-negotiated `prflx`, candidate/address mismatches, `prflx` on `host`-only
     policies, and `typ relay` remain unconditionally rejected.
  4. If an approved STUN server is unresponsive and gathering degrades to `host`
     at `gather_timeout_ms`, `libjuice`'s internal STUN entry continues its
     bounded RFC 8445 retries (up to 5 retries / 23.5 s) solely to that approved
     STUN IP until `juice_destroy` (cancel/timeout/close destroys immediately).
  5. The public SDK does **not** call process-global `juice_set_log_level(...)`;
     only the standalone `experiments/ice/stun_lan.zig` harness sets
     `JUICE_LOG_LEVEL_NONE` so Go `TestStandalone` stdout verification is not
     disturbed during intentional STUN fault injection.

  **Phase 4D Batch 2 (multi-process loopback rehearsal & executable dual-host LAN runbook)**:
  Run `bash experiments/ice/lan_rehearsal.sh` (or `--optimize ReleaseSafe`) from
  the repository root for a one-click same-host multi-process loopback rehearsal
  running **four separate OS processes** (`octoii-relay`, `stun_lan --mode stun-server`,
  `stun_lan --mode listener`, `stun_lan --mode dialer`) with ephemeral `0600`
  Ed25519 keys created exclusively via `O_CREAT | O_EXCL` per process (`--mode gen-identity`,
  refusing existing files and symlinks, exchanging only 64-hex public `PeerId`s
  and `ca.pem`, never fixed seeds or private keys). Default mode is strictly
  loopback-only; non-loopback requires an explicit `--lan-ip <IP> --lan-prefix <CIDR>`
  pair (same-host non-loopback still does **not** prove physical NIC/switch
  traversal or dual-host LAN).

  | Rehearsal topology (`ReleaseSafe`, macOS arm64, `libjuice 1.7.6`, separate OS processes) | Status | Verified evidence (`samples=20`, `min_bulk=512 KiB`, continuous bounded supply, `timeout=20s`) |
  | --- | --- | --- |
  | `gen-identity` security negative checks | Exercised | `mode=600`, `size=32`, refuses overwriting existing key (`PathAlreadyExists`, bytes unchanged), refuses dangling and live symlinks without touching targets, rejects deprecated `--seed`/`--peer-seed` (`DeprecatedInsecureFlag`). |
  | `relay=ip4 (127.0.0.1)` + `ice=ip4 (127.0.0.1/32)` + `stun=ip4` | Exercised (same-host loopback, **NOT dual-host LAN**) | `STUN rx=4,tx=4`; `52` continuous sequenced echoes across `relay -> direct -> networkChanged -> relay -> fresh ICE -> direct + independent bulk`; `direct_rtt_us(n=20, p50/p95/p99/max=1312/2564/3838/3838, to=0)`; `overlap_echo_rtt_us(n=20, p50/p95/p99/max=2534/3805/5991/5991, to=0)`, `non_overlap_echo(n=0)`; `bulk_verified=524288B`, `bulk_rx_during_echo=186107B`; `switches=3`; strict bidirectional `DONE/DACK` + `BYE!` EOF (`eof_verified=1`, zero swallowed errors) -> live `revokePeer` + post-revoke `PeerRevoked`; same live relay `--mode check-relay-auth` positive (`admitted`) and negative (`Unauthorized`) controls; `leaks=0`, `logical_udp=0`, clean process exit. |
  | `relay=ip4 (127.0.0.1)` + `ice=ip6 (::1/128)` + `stun=ip6` | Exercised (same-host loopback, **NOT dual-host LAN**) | Explicitly separates IPv4 Relay transport from IPv6 ICE direct path: `STUN rx=4,tx=4` on `[::1]`; `52` echoes; `direct_rtt_us(n=20, p50/p95/p99/max=2339/3874/6292/6292, to=0)`; `overlap_echo_rtt_us(n=20, p50/p95/p99/max=1314/2569/2605/2605, to=0)`, `non_overlap_echo(n=0)`; `bulk_verified=524288B`, `bulk_rx_during_echo=173314B`; `switches=3`; `eof_verified=1`, `revoke_ok=1`, `leaks=0`, `logical_udp=0`, clean process exit. |
  | `relay=ip6 ([::1])` + `ice=ip6 (::1/128)` + `stun=ip6` | Exercised (same-host loopback, **NOT dual-host LAN**) | Full IPv6 Relay TLS (IPv6 SAN `IP:::1`) + IPv6 ICE + IPv6 STUN (`rx=4,tx=4`): `52` echoes; `direct_rtt_us(n=20, p50/p95/p99/max=2557/3864/5121/5121, to=0)`; `overlap_echo_rtt_us(n=20, p50/p95/p99/max=2502/3803/3810/3810, to=0)`, `non_overlap_echo(n=0)`; `bulk_verified=524288B`, `bulk_rx_during_echo=175625B`; `switches=3`; `eof_verified=1`, `revoke_ok=1`, `leaks=0`, `logical_udp=0`, clean process exit. |
  | Dual-host physical LAN (Host A <-> Host B) | **Unverified — missing second physical host** | Copyable executable commands below (private `0700` `mktemp -d` workspace, exclusive `0600` ephemeral keys, public `PeerId` & CA exchange only). |

  **Copyable executable dual-host physical LAN commands** (example RFC 5737
  addresses on `192.0.2.0/24`: replace Host A = `192.0.2.10`, Host B = `192.0.2.20`,
  and `192.0.2.0/24` with your two physical hosts' LAN addresses/CIDR; for IPv6
  LAN e.g. `fd00::10` / `fd00::20` / `fd00::/64`, bracket `--relay` and `--stun`
  as `[fd00::10]:8443` / `[fd00::10]:3478` and use `IP:fd00::10` in the SAN):

  ```sh
  # === Step 1: Create private 0700 working directories & build standalone binaries ===
  # Avoid predictable shared /tmp paths for keys, certs, or ready files.
  # On Host A:
  LAN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-lan-a.XXXXXX")" && chmod 700 "$LAN_DIR"
  (cd relay && CGO_ENABLED=0 go build -o "$LAN_DIR/octoii-relay" ./cmd/octoii-relay)
  bash experiments/ice/stun_lan.sh --build-only "$LAN_DIR/octoii-4d-lan" --optimize ReleaseSafe

  # On Host B:
  LAN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-lan-b.XXXXXX")" && chmod 700 "$LAN_DIR"
  bash experiments/ice/stun_lan.sh --build-only "$LAN_DIR/octoii-4d-lan" --optimize ReleaseSafe

  # === Step 2: Generate ephemeral TLS CA + Relay SAN cert on Host A ===
  # Works with both OpenSSL 3 and macOS LibreSSL. Copy ONLY "$LAN_DIR/ca.pem"
  # to Host B's "$LAN_DIR/ca.pem"; NEVER copy ca.key or relay.key!
  cat > "$LAN_DIR/ca.cnf" <<'EOF'
  [req]
  distinguished_name = dn
  x509_extensions = v3_ca
  prompt = no
  [dn]
  CN = octoii-lan-ca
  [v3_ca]
  basicConstraints = critical,CA:TRUE
  keyUsage = critical,keyCertSign,cRLSign
  subjectKeyIdentifier = hash
  EOF
  cat > "$LAN_DIR/relay.cnf" <<'EOF'
  [req]
  distinguished_name = dn
  prompt = no
  [dn]
  CN = octoii-lan-relay
  [v3_req]
  basicConstraints = critical,CA:FALSE
  keyUsage = critical,digitalSignature
  extendedKeyUsage = serverAuth
  subjectAltName = IP:192.0.2.10
  EOF
  (
    umask 077
    openssl ecparam -name prime256v1 -genkey -noout -out "$LAN_DIR/ca.key"
    openssl req -x509 -new -key "$LAN_DIR/ca.key" -sha256 -days 1 \
      -out "$LAN_DIR/ca.pem" -config "$LAN_DIR/ca.cnf"
    openssl ecparam -name prime256v1 -genkey -noout -out "$LAN_DIR/relay.key"
    openssl req -new -key "$LAN_DIR/relay.key" \
      -out "$LAN_DIR/relay.csr" -config "$LAN_DIR/relay.cnf"
    openssl x509 -req -in "$LAN_DIR/relay.csr" \
      -CA "$LAN_DIR/ca.pem" -CAkey "$LAN_DIR/ca.key" -CAcreateserial \
      -out "$LAN_DIR/relay.crt" -days 1 -sha256 \
      -extfile "$LAN_DIR/relay.cnf" -extensions v3_req
  )

  # === Step 3: Generate local ephemeral identities (O_EXCL 0600; NEVER share key files!) ===
  # On Host A (refuses existing files/symlinks; prints ONLY 64-hex public PeerId):
  LISTENER_ID=$("$LAN_DIR/octoii-4d-lan" --mode gen-identity --key-file "$LAN_DIR/listener.key")
  echo "Host A public PeerId: $LISTENER_ID"

  # On Host B (refuses existing files/symlinks; prints ONLY 64-hex public PeerId):
  DIALER_ID=$("$LAN_DIR/octoii-4d-lan" --mode gen-identity --key-file "$LAN_DIR/dialer.key")
  echo "Host B public PeerId: $DIALER_ID"

  # Exchange ONLY the public 64-hex PeerIds ($LISTENER_ID, $DIALER_ID) and ca.pem!
  # Verify these over a trusted channel. In each host's original shell, run the
  # matching line and paste the other host's public ID when prompted.
  read -r DIALER_ID   # Host A only
  read -r LISTENER_ID # Host B only
  # On Host A, print these assignments and paste them into terminals 2 and 3.
  printf 'LAN_DIR=%q\nDIALER_ID=%q\n' "$LAN_DIR" "$DIALER_ID"
  # Keep Host B's original shell for the dialer. Start it within 30 seconds
  # of listener readiness. If omitting STUN, omit --stun on both hosts.

  # === Step 4: Start Relay, optional controlled STUN, Listener, and Dialer ===
  # Host A (terminal 1): write allow-file containing ONLY public PeerIds & start relay:
  printf '%s\n%s\n' "$LISTENER_ID" "$DIALER_ID" > "$LAN_DIR/allow.txt"
  "$LAN_DIR/octoii-relay" \
    -listen 192.0.2.10:8443 \
    -tls-cert "$LAN_DIR/relay.crt" \
    -tls-key "$LAN_DIR/relay.key" \
    -allow-file "$LAN_DIR/allow.txt"

  # Host A (terminal 2, optional controlled STUN server):
  "$LAN_DIR/octoii-4d-lan" --mode stun-server --bind 192.0.2.10:3478

  # Host A (terminal 3, listener):
  "$LAN_DIR/octoii-4d-lan" --mode listener \
    --key-file "$LAN_DIR/listener.key" --peer-id "$DIALER_ID" \
    --bind 192.0.2.10 --allow-prefix 192.0.2.0/24 \
    --relay 192.0.2.10:8443 --relay-name 192.0.2.10 --ca "$LAN_DIR/ca.pem" \
    --stun 192.0.2.10:3478 --timeout-ms 30000

  # Host B (dialer; expects ca.pem copied into $LAN_DIR/ca.pem and $LISTENER_ID):
  "$LAN_DIR/octoii-4d-lan" --mode dialer \
    --key-file "$LAN_DIR/dialer.key" --peer-id "$LISTENER_ID" \
    --bind 192.0.2.20 --allow-prefix 192.0.2.0/24 \
    --relay 192.0.2.10:8443 --relay-name 192.0.2.10 --ca "$LAN_DIR/ca.pem" \
    --stun 192.0.2.10:3478 --timeout-ms 30000
  ```

- **Real ICE over Impaired Loopback Links (`experiments/ice/impairment.sh`)**:
  Reuses 4C's deterministic user-space `ImpairmentCore` (`experiments/impairment.zig`)
  inside a controlled loopback UDP port-mapper (`experiments/ice/impairment.zig`)
  with real pinned `libjuice 1.7.6`, SDK QUIC, and the standalone Go WSS Relay
  (`127.0.0.1` loopback-only; zero OS network changes, zero LAN/WAN/NAT/mobile).
  Signaling strips `typ host` so only mapped `typ srflx` proxy ports (`ext_a <-> ext_b`)
  can be negotiated. Every stable measurement window (`StableWindow`) checks **all**
  participating connections at both ends (primary + bulk on client & server in `combined`)
  for unchanged `pathStatus().active` AND exact unchanged `switches` (catching any
  hidden `.direct -> .relay -> .direct` flap), counts only **actually succeeded**
  socket `send()` deliveries separated by wire type (`quic` vs 1200 B `OCP1` `probe`
  vs `stun`, asserting `send_errors == 0`), requires `c2s_quic > 0` & `s2c_quic > 0`
  on `.direct` windows and `c2s_quic == 0` & `s2c_quic == 0` & `probe == 0` on
  blackhole `.relay` windows, times dual-endpoint transitions from one shared
  monotonic trigger origin with a shared deadline (`waitAllPathsFrom`), and enforces
  a single shared write+read deadline per echo round.

  Run `bash experiments/ice/impairment.sh [--optimize Debug|ReleaseSafe] [--case all|baseline|delay|loss|rate_mtu|combined|blackhole]`
  from the repository root (fixed base PRNG seed `0x4d1ce020260001`, bounded
  512-slot per-direction queues, finite deadlines, `AutoPathConfig` probe tuning
  `interval=250ms, timeout=220ms, min_dwell=500ms, promote_after=2, fail_after=2`):

  | Scenario (`ReleaseSafe`, macOS arm64, `libjuice 1.7.6`) | Verified evidence (`to=0`, `leaks=0`, `logical_udp=0`, `send_err=0`) |
  | --- | --- |
  | Deterministic measurement-guard negatives | `flap_rejected=1` (`.direct->.relay->.direct` `switches 1->3`), `one_sided_drift_rejected=1`, `probe_only_rejected=1` (probes/STUN without bidirectional QUIC), `send_err_rejected=1`, `relay_quic_leak_rejected=1`. |
  | `baseline` (`0ms`, `0%`, `MTU 1500`) | `direct_stable=1`, `quic_delivered(c2s=59,s2c=60)`, `probes(c2s=0,s2c=0)`, `max_udp=1200B`, `ctrl(n=20,p50/p95/p99/max=3675/5167/5302/5302us,to=0)`, `int(n=20,p50/p95/p99/max=3823/5350/6957/6957us,to=0)`. |
  | `delay` (`40ms` OWD / `80ms` RTT) | `direct_stable=1`, `probe_rtt_us=82529/83512`, `quic_delivered(c2s=81,s2c=81,delayed=212)`, `ctrl(n=20,p50/p95/p99/max=82793/83433/84338/84338us,to=0)`, `int(n=20,p50/p95/p99/max=83057/84439/84460/84460us,to=0)` (proving traffic traversed the delayed ICE proxy, not 1 ms Relay). |
  | `loss` (`3%` seeded, `10ms` OWD) | `direct_stable=1`, `quic_delivered(c2s=260,s2c=93,loss_drop=15)`, verified `262144B` transfer (0 corruption), `ctrl(n=20,p50/p95/p99/max=23156/24640/131107/131107us,to=0)`. |
  | `rate_mtu` (neg vs post-promo MTU + `2 Mbps / 8 KiB`) | Negotiation-time `MTU=1200` (`1172B` max UDP) drops 1200 B authenticated probes (`mtu_drop=6`) and stays stably on `.relay` with stream intact; raising to exact RFC 9000 boundary `MTU=1228` (`1200B` UDP) promotes both ends to `.direct` (`prom_mtu1228_both_ms=2410`); post-promotion shrink to `MTU=1200` demotes both ends `.direct->.relay` (`post_mtu1200_fallback_both_ms=726`) with original stream continuous on stable `.relay`; restoring `MTU=1280` recovers both ends to `.direct` (`recover_mtu1280_both_ms=619`); `2 Mbps / 8 KiB` bottleneck verifies `512 KiB` (`quic_del(c2s=456,s2c=233)`, `paced=726`, `qdrop=9`, `direct_stable=1`). |
  | `combined` (`25ms` OWD + `2%` loss + `4 Mbps / 12 KiB` + `MTU 1280`, primary + independent bulk) | **Active drained bulk** (all 4 handles verified `direct_stable=1`): `bulk=557056B`, `rx_during_echo=293042B`, `quic_del(c2s=318,s2c=197,loss=12)`, `ctrl(ov=15/15,non_ov=0,p50/p95/p99/max=57600/144395/144395/144395us,to=0)`, `int(ov=15/15,non_ov=0,p50/p95/p99/max=54669/243597/243597/243597us,to=0)`. **Stalled unread multi-stream bulk** (all 4 handles `direct_stable=1`): `quic_del(c2s=39,s2c=39)`, `stalled_bulk=524287+404009B`, `probe(commit=21,pre_rx=0,spliced_ok=1)`, `primary_ctrl(n=10,p50/p95/p99/max=53053/53718/53718/53718us,to=0)`, `primary_int(n=10,p50/p95/p99/max=53285/54330/54330/54330us,to=0)`. |
  | `blackhole` + `cancel` + `revoke` | Negotiation-time blackhole fails cleanly and stays `.relay` (`leaks=0`); post-promotion blackhole demotes both ends `.direct->.relay` in `post_bh_fallback_both_ms=561` -> `relay_echo(stable=1,n=6,p50=2669us,proxy_quic=0)` on original stream -> clearing blackhole automatically re-promotes both ends `.relay->.direct` in `recover_direct_both_ms=605` -> `direct2_echo(stable=1,n=6,p50=22498us,c2s_q=8,s2c_q=9)` with exact sequence continuity -> `revokePeer` closes cleanly with no silent replay; `CancelToken` during blackholed negotiation aborts in `158ms` with Relay intact and `leaks=0`. |

- **Deferred beyond 4D Batch 2 & Impaired-ICE loopback**: physical dual-host LAN
  execution (blocked on second physical host availability), real WAN / external
  IPv4 & IPv6 NAT traversal, OS/mobile interface transitions, multi-peer ICE MUX
  in the public SDK, and mobile power/memory budgets.
