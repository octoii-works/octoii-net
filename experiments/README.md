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
