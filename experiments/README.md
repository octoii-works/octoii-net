# QUIC backend probes

Run from the repository root. These observations used Zig 0.17.1, macOS
arm64 and unmodified OpenSSL 3.6.3. The probes do not change the SDK.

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
