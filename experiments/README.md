# QUIC backend probes

Run from the repository root. These observations used Zig 0.17.1, macOS
arm64 and unmodified OpenSSL 3.6.3. The probes do not change the SDK.

## External consumer

Run `bash experiments/consumer/run.sh` from the project root. Add
`--static-openssl --optimize ReleaseSafe` to verify archive linkage or
`--openssl-prefix PATH` for an explicit OpenSSL installation. The script
builds a temporary Zig package outside the repository, uses a relative
path dependency and imports only the public SDK module.

The two endpoints require hybrid key exchange and verify identity and
ALPN. The consumer owns its framing. It checks split and coalesced reads,
32 × 32 KiB payloads with per-frame credit, slow reads under a 16 KiB
stream limit, FIN and truncated frames. The SDK tests cover cancellation,
revocation, a classical-only server and isolation between streams.

The [macOS resource benchmark](idle/README.md) separately measures the
dialer in its own process and optionally starts upstream ICE agents.

## Static OpenSSL

Run `bash experiments/consumer/static.sh` from the checkout root with Zig,
Bash, curl, shasum, tar, Perl, make, a native C toolchain and an object
inspector (otool on macOS or readelf on Linux). Set JOBS to limit parallel
compilation. The script checks the SHA-256 of the OpenSSL 3.6.3 release
before extraction and builds with `no-shared no-tests no-module -Os`.
It runs the SDK tests against these archives, then builds a ReleaseSmall
consumer outside the checkout, lists its direct dynamic dependencies and
runs that exact executable. A dynamic libssl or libcrypto fails the check.
No system installation is performed. The version pin is a test baseline.
Update the version and digest together and rebuild consumers for patches.

The byte count covers the entire consumer including the test program and
Zig runtime. Toolchain and OpenSSL flags affect the result. This checks
the build procedure and linkage, without requiring byte-identical output.

- macOS arm64 measured 4,851,104 bytes from pinned sources and
  4,857,664 bytes with Homebrew OpenSSL 3.6.3. Both passed with
  only libSystem linked dynamically.
- Linux has a readelf check but no recorded native run.
- Windows archive naming, system libraries and runtime checks remain open.
- The [iOS link probe](#ios-device-link-size) uses a separate executable.

## Path continuity

Run `zig build exp-path-migration`. The exit code checks the baseline and
outer socket swap. Inspect the other scenarios even when the command succeeds.

- With fixed logical addresses, moving encrypted datagrams to a second pair
  of loopback UDP sockets preserved the same bidirectional stream.
- With changed client port or IP and port injected into the datagram BIO,
  the server received 34 bytes but sent all replies to the old address.
  Dropping those replies left the reverse direction at zero after 1.5 s.
  Forwarding old-address replies made both directions succeed.
- The post-handshake initial peer address setter returned zero.

[OpenSSL 3.6.3's QUIC guide](https://github.com/openssl/openssl/blob/openssl-3.6.3/doc/man7/ossl-guide-quic-introduction.pod#L54-L58)
describes migration as future work. The successful control used a prearranged
mapping at both ends. It does not validate a new route, adapt congestion or
MTU state, or demonstrate ICE or relay support. Keep explicit connection
loss and fresh admission available when route validation fails.

## Connection cost

Run `sh experiments/macos.sh`. Override OPENSSL_PREFIX for a non-Homebrew
installation. The first probe raises the per-peer cap to 16 and leaves the
worker budget at eight. With 16 live IPv4 loopback connections the SDK used
one client pump and one server pump. A run peaked at 10,371,072 bytes RSS
for both endpoints together. SDK tracked bytes exclude OpenSSL and kernel
buffers. RSS includes runtime and library overhead and varies between runs.

The SDK creates one outbound UDP socket and worker per active IP family,
retained until shutdown. Listener and admission tasks have separate costs.
The acceptance suite exercises three peers, simultaneous dials, wrong pins,
cancellation, connection isolation, dual-stack reuse and teardown.

The second probe uses [SSL_new_from_listener](https://github.com/openssl/openssl/blob/openssl-3.6.3/doc/man3/SSL_new_listener.pod#L161-L186)
to complete four outbound handshakes and deliver four distinct bytes to
one SDK listener through one UDP socket and one polling loop. It shares a
single expected peer key. The SDK additionally binds each outgoing
connection to its own expected peer and rotates the polling order.

## iOS device link size

With Xcode's iPhoneOS 27.2 SDK, build an upstream OpenSSL 3.6.3 source
tree outside this checkout. In that tree run

```sh
./Configure ios64-xcrun no-shared no-tests no-module -miphoneos-version-min=17.0 -Os
make -j8 build_libs
```

From the repository root run `sh experiments/ios-size.sh /path/to/openssl-3.6.3`.
The stripped arm64 iOS 17+ executable with the loopback probe was 4,456,808
bytes. The empty C executable was 32,944 bytes under the same linker flags.
The 4,423,864-byte difference includes Zig, test logic and static OpenSSL.
Only libSystem was dynamically linked. This is a link check. Device execution,
mobile memory use, compressed app size and Android remain unmeasured.

## Direct and relay continuity

Run `zig build exp-relay-switch` with Go 1.26+ and the Zig prerequisites
above. The Go harness builds the [standalone server](../relay/README.md)
with cgo disabled and starts it on loopback with temporary credentials.
A separate process runs two Zig SDK endpoints. Each uses its endpoint
identity for the outer mTLS registration and verifies its peer again in
the inner QUIC handshake. No client bridge is involved. The fixture uses
public test seeds. Never reuse them for live endpoints.

The probe checks an invalid service name and an unlisted client key. TLS
errors in the relay log are expected for negative cases. It tests three
runs, each starting with a fresh pair and one bidirectional stream.

- Relay only, with no SDK listener at either logical address.
- Direct → relay → direct using a borrowed runtime.
- Relay → direct → relay using SDK-owned runtimes.

Each phase checks 64 KiB in each direction at the expected offsets. Both
ends require FIN with no trailing bytes. In the last run the harness stops
the relay while another stream awaits data. The read must report
`ConnectionLost` and the endpoint must reject the failed relay path.

A dedicated UDP port continues to drive QUIC timers. Relay mode sends the
encrypted packets over WSS and drops incoming UDP on that port. One relay
worker serializes TLS, WebSocket control frames and data. Registration
temporarily reserves another worker for a cancelable TCP connect. With
the UDP pump this requires at least three available worker slots per
endpoint during startup. The SDK accounts for the relay client's fixed
buffers and a 32-packet outbound queue in the endpoint allocator. Queued
bytes also count against the endpoint queue cap. Under pressure or after
one second, whole packets may be dropped. OpenSSL and kernel memory remain
outside the Zig allocator budget.

Run `(cd experiments/relay && go test -race ./...)` separately for the
independent Go client checks. Host-directed loopback switching does not
demonstrate automatic path validation, native QUIC migration, NAT traversal,
mobile runtime behavior, or recovery after the relay disappears.

## Three endpoints sharing a relay

Run `zig build exp-relay-mesh` with the same prerequisites. The harness
launches the standalone Go CLI with a three-peer limit. A loopback TCP
forwarder counts connections without terminating TLS. The readiness check
bypasses this counter. A successful run requires exactly three connections
to the relay, including any attempts to reconnect.

A and C own their runtimes. B borrows the test process's runtime. Each
endpoint dials the other two concurrently and accepts connections by
authenticated key. Six streams carry distinct byte sequences in both
directions across the following checks.

1. A–B and B–C use the relay while A–C starts on UDP. B–C has no usable
   direct address. A fourth, offline destination exercises frame `04`.
2. A creates and closes 72 additional connections to C before switching
   their original streams to the relay. This checks that older live
   connections remain routable despite a succession of newer ones.
3. A revokes B. The two A–B connections must terminate locally, new dials
   must fail, and the existing A–C and B–C streams must continue.
4. A–C returns to UDP. When the CLI stops, both B–C streams must report
   connection loss and both A–C streams must still exchange bytes.

Each endpoint reserves one listener worker, one outbound UDP worker, one
relay worker and a temporary TCP connect worker during registration. The
current implementation allocates two 32-packet queues per peer (about
128 KiB of payload capacity per peer) under the endpoint's memory limit.
The relay reads the same draft1 frames as in the single-pair case. The SDK
uses the QUIC destination connection ID to route replies to active outbound
connections and lets the listener handle new inbound connections. The ID
only selects an engine. The inner handshake authenticates the peer.

The host supplies all addresses and synchronizes the path changes. This
does not test discovery, NAT rebinding, automatic failover or public networks.

## Automatic direct checks

Run `zig build exp-auto-path`. The paired Zig endpoints start on the
standalone WSS relay and have a second, controlled UDP path through a
loopback forwarder. The forwarder does not hold endpoint keys. It first
corrupts responses in both directions, then in just one direction. It
verifies asymmetric transfer, permits UDP in both directions, drops it during
a write, and restores it. The same stream must preserve offsets without
application retries. The host replaces the forwarder with another UDP
port and the endpoints verify it before sending data over the new path.
The harness then stops the relay during direct transfer and finally drops UDP too. Only the last failure should end the
connection.

The prototype uses a private subset of [STUN Binding](https://www.rfc-editor.org/rfc/rfc8489.html)
between SDK endpoints, independently of relay framing. Each admitted
inner QUIC connection supplies 64 bytes of [TLS exporter material](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5)
using label `EXPORTER-octoii-net-direct-check-v1` and empty context.
The first half authenticates client-to-server checks and the second
server-to-client checks. Both directions use full MESSAGE-INTEGRITY-SHA256.
Requests and replies are padded to 1,200 bytes. Only a reply matching an
outstanding random 96-bit transaction on the configured tuple before its
deadline counts. A received request alone cannot promote a path.
Checks disclose UDP addresses, sizes and timing to the network.

The default interval is two seconds plus jitter with a 750 ms deadline.
Three consecutive successes promote UDP. Two misses demote it, with a
five-second hold before promotion is allowed again. Unreachable candidates
back off. The test uses shorter intervals. The two endpoints may reach
their decisions at different times. Automatic mode accepts inner packets
from the authenticated relay while sending over validated UDP. A recent
valid request also permits reception of inner QUIC packets over the known
UDP tuple for three local probe intervals, even if the reply path is
impaired. This does not change the local transmit path. Manual mode
retains the original single-carrier receive policy.

This validates reachability on one configured tuple per peer and direction.
It does not perform native QUIC migration, full path MTU discovery, or
keep the session alive after all carriers fail.

## Relay restart

Run `zig build exp-relay-recovery`. Three Zig endpoints register against
a standalone Go relay. The harness overwrites and frees the borrowed
configuration strings immediately after registration. A and B keep
relay-only streams open in both directions. A and C use direct UDP.

The first interruption stops the real relay process. A and B must see
`ConnectionLost`. After restart on the same port with the same service
certificate, the three original endpoints must reach generation two.
An unaccepted connection queued before the outage must not be published.
New dials must run admission again and transfer only fresh bytes. The
original A–C stream is checked throughout.

The second interruption leaves the service down. B shuts down during
backoff and releases workers and timers. A exhausts the test's six retry
attempts, reports `offline`, and continues transferring data directly to C.
The test uses local sockets and does not simulate device suspension,
DNS changes or a system-wide interface replacement.

## QUIC over libjuice

Run `sh experiments/ice/run.sh` for the [single-agent pair
experiment](ice/README.md). Each endpoint uses one ICE agent for two
oppositely initiated QUIC connections. This optional test exercises
actual encrypted traffic over ICE independently of the idle resource probe.
Each round also runs the Go relay CLI and checks encrypted ICE signaling
and stream continuity across a manual Relay → ICE → Relay switch.
A second run injects packet loss and verifies automatic fallback and recovery.
A three-endpoint run checks that a shared dialer keeps one ICE stream
alive while the other peer falls back to relay, is revoked and shuts down.
Two additional cases exercise [same-address fallback](ice/README.md#two-identities-sharing-a-remote-udp-address)
to an independent POLL socket or the existing relay stream.

## Connection topology isolation

Run `zig build exp-topology` for the pure-Zig loopback comparison and
`zig build exp-relay-topology` (with Go 1.26+) for the standalone WSS relay
and path-switch check.

Both experiments compare the default **single QUIC connection** against an
**explicit on-demand separate bulk connection** opened with the existing
`Endpoint.connect` / `Endpoint.acceptConnection` APIs to the **same `PeerId`
and same ALPN**, keeping `.control` and `.interactive` streams on the primary
connection and `.bulk` streams on the second connection (no fixed dual
connections, no implicit connection pool, no automatic class-based rerouting,
and no wire or application protocol changes).

### Reproducible commands

```sh
zig build exp-topology
zig build exp-relay-topology
zig build test --summary all
```

### Loopback comparison (`zig build exp-topology`)

1. **Stalled bulk readers** (OpenSSL 3.6.3 loopback, macOS arm64, 200 ms
   pre-drain peer read probe):
   - Default limits (`256 KiB / 4 MiB`, 2 stalled `.bulk` streams): single
     connection blocked pre-drain (`pre_recv(c/i)=0/0`, `202 / 200 ms` probe
     timeout) and delivered only after drain (`post_ok=1`); separate bulk
     connection delivered both `.control` and `.interactive` pre-drain
     (`pre_recv(c/i)=1/1`, `0.39 / 0.14 ms`) while keeping `queued <= bulk_cap`,
     recovering bulk streams byte-exact with FIN, and releasing all counts to 0.
   - Tight limits (`16 KiB / 48 KiB`, 4 and 5 stalled `.bulk` streams): single
     connection blocked pre-drain (`pre_recv(c/i)=0/0`) and recovered after
     drain; separate bulk connection delivered pre-drain (`pre_recv(c/i)=1/1`,
     `0.28–0.33 / 0.22 ms`), capped queued bytes at `36,864 / 49,152`, recovered
     all bulk streams byte-exact, and released all counts to 0.
2. **Active drained bulk contention & resource cost** (default limits, 2 active
   drained `.bulk` streams transferring 8 MiB total alongside 40 `.control`
   64 B and 40 `.interactive` 256 B echo RPCs):
   - Extra on-demand handshake cost: `~2.4–4.0 ms` on loopback.
   - Worker threads: **0 additional workers** (`1` client pump, `1` server pump).
   - SDK tracked heap delta: `+632 B` (`3,272 -> 3,904 B` on client; OpenSSL's
     per-connection QUIC state and kernel buffers remain outside the Zig
     allocator budget; process `maxrss ~15.9 MB` across all scenarios).
   - Active RTT & throughput: `ctrl` p50 `493 -> 401 µs` (p95 `1,623 -> 1,351 µs`,
     max `3,130 -> 1,605 µs`), `int` p50 `525 -> 381 µs` (p95 `2,601 -> 2,994 µs`,
     max `2,742 -> 3,674 µs`), aggregate bulk throughput `151.4` vs `163.9 MiB/s`.
     Tail jitter under active load shows that separate connections isolate
     QUIC connection-level `MAX_DATA` flow control from stalled readers, while
     active traffic still shares the host CPU, single engine mutex/UDP socket,
     loopback path, and endpoint `max_queued_bytes`.

### Relay & path switching (`zig build exp-relay-topology`)

Exercises two concurrent connections to the **same `PeerId` and same ALPN**
over one standalone Go WSS relay:

1. Concurrent outbound dials to the same `PeerId` and ALPN over WSS relay
   (capturing distinct Initial SCIDs per dial so relay demux routes both cleanly).
2. Two stalled `.bulk` streams on the bulk connection over the shared relay
   while the primary connection's `.control` and `.interactive` streams deliver
   pre-drain end-to-end.
3. Manual `relay -> direct -> relay -> direct` path switches with both
   connections live and verifying byte-exact continuity.
4. Closing the bulk connection leaves the primary connection unaffected; both
   connections survive relay shutdown while on `.direct`; `revokePeer`
   terminates both connections and blocks subsequent dials with zero resource leaks.

### Shared failure domains and current limits

A separate bulk connection cannot isolate:

- Shared endpoint queue budget (`Limits.max_queued_bytes`) under sustained
  `.control` + transport packet contention.
- Shared per-peer/global connection, stream, and worker caps
  (`max_connections_per_peer`, `max_connections`, `max_workers`).
- Shared peer trust and revocation (`revokePeer` terminates all connections to
  that `PeerId`) and endpoint lifecycle (`shutdown` / `deinit`).
- Shared physical/carrier bottlenecks: single client/listener engine lock and
  UDP socket, host CPU, NIC/network congestion, single WSS relay connection and
  its 32-packet per-peer outbound queue, or carrier outage while active on relay.
- Experimental loopback ICE routes (`route.ice_checks != null`) currently remain
  limited to a single active connection per peer route (`error.ResourceExhausted`).
