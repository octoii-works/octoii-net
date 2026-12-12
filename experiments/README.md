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
above. The Go module downloads its pinned WebSocket dependency on first use.
Run `(cd experiments/relay && go test -race ./...)` to check rejection of
unregistered clients and malformed frames. This also builds the standalone
relay with cgo disabled and tests a real subprocess with temporary TLS
credentials, two pinned peers and one pending-upgrade slot.

The SDK keeps the logical QUIC addresses stable. Two Zig endpoints exchange
UDP packets directly during direct phases. The test selects one prearranged
alternate mapping per socket under the engine lock. During relay phases the
SDK redirects those packets to a local Go bridge and rejects direct packets
from the mapped address. The bridge forwards each datagram through two WSS
connections to the [Go relay handler](../relay/README.md) and checks the
sender key and payload before injection. A plaintext marker check detects
accidental exposure of the test string only.

Each run dials once and opens one bidirectional stream. The harness tests
UDP → WSS → UDP and WSS → UDP → WSS, each with and without dropping the
first packet larger than 512 bytes per direction on switching to WSS.
Each phase checks 64 KiB per direction at the expected offsets. Both ends
require FIN with no trailing bytes. A 25-second deadline bounds each run.

Only the experiment installs mappings. It uses fixed public test identities,
a dedicated loopback socket pair and an out-of-band control pipe. Do not use
these keys or the bridge outside this experiment. These results do not
establish automatic path validation, native QUIC migration, NAT traversal,
throughput or recovery after the relay disappears.
