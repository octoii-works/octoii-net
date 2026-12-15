# QUIC backend probes

Run from the repository root. These observations used Zig 0.17.1, macOS
arm64 and unmodified OpenSSL 3.6.3. The probes do not change the SDK.

## External consumer

Run `bash experiments/consumer/run.sh` from the project root for the full framing
consumer (`experiments/consumer/main.zig`), or add `--minimal` for the minimal
public-API consumer (`experiments/consumer/minimal.zig`: `Identity`, `Endpoint.init`
+ `Endpoint.initWithRuntime`, `registerProtocol` admission, `enrollPeer`,
`connectWithOptions`/`acceptConnectionWithOptions`, bidirectional stream send/recv
with `finishWrite` + EOF, `pathStatus`, positive/negative `Connection.negotiateIce`
ICE availability control, and zero-leak `budgetSnapshot`/`shutdown`).
Add `--static-openssl --optimize ReleaseSafe` to verify archive linkage,
`--openssl-prefix PATH` / `--libjuice-prefix PATH` for explicit target prefixes,
or `--target TRIPLE --build-only` (with optional `--sysroot PATH`) for cross-link
inspection without executing foreign binaries. The script builds a temporary Zig
package outside the repository, uses a relative `build.zig.zon` path dependency,
imports only the public `octoii_net` module, verifies target binary format
(Mach-O / ELF / PE32+) and **both** `libssl` and `libcrypto` dynamic/static
linkage, and performs SIGPIPE-safe symbol inspection (`llvm-nm` captured to a
file with separate exit-code and OpenSSL anchor checks, rejecting stripped or
unreadable binaries as `unverifiable`): asserting `juice_create` is absent on
default builds and present on explicit `--ice` builds (on Windows PE32+, where
symbols live in `.pdb`, inspecting the linked COFF object `octoii-consumer_zcu.obj`).

The two endpoints require hybrid key exchange and verify identity and
ALPN. The framing consumer owns its framing. It checks split and coalesced reads,
32 × 32 KiB payloads with per-frame credit, slow reads under a 16 KiB
stream limit, FIN and truncated frames. The SDK tests cover cancellation,
revocation, a classical-only server and isolation between streams.

The [macOS resource benchmark](idle/README.md) separately measures the
dialer in its own process and optionally starts upstream ICE agents.

## Static OpenSSL

Run `bash experiments/consumer/static.sh` from the checkout root with Zig,
Bash, curl, `sha256sum` or `shasum`, tar, Perl, make, a native C toolchain and
an object inspector (`otool` on macOS, `readelf` or `llvm-objdump` on Linux).
Set `JOBS` to limit parallel compilation. The script checks the SHA-256 of the
OpenSSL 3.6.3 release (`243a86649cf6f23eeb6a2ff2456e09e5d77dd9018a54d3d96b0c6bdd6ba6c7f1`)
before extraction and builds with `no-shared no-tests no-module -Os`.
It runs the SDK tests against these archives, then builds a ReleaseSmall
consumer outside the checkout, lists its direct dynamic dependencies and
runs that exact executable. A dynamic `libssl` or `libcrypto` fails the check.
No system installation is performed. The version pin is a test baseline.
Update the version and digest together and rebuild consumers for patches.

The byte count covers the entire consumer including the test program and
Zig runtime. Toolchain and OpenSSL flags affect the result. This checks
the build procedure and linkage, without requiring byte-identical output.

- macOS arm64 measured 4,851,104 bytes from pinned sources and
  4,857,664 bytes with Homebrew OpenSSL 3.6.3. Both passed with
  only `libSystem` linked dynamically.
- Linux (`x86_64-linux-gnu`, `aarch64-linux-gnu`), Windows (`x86_64-windows-gnu`),
  and iOS (`aarch64-ios.17.0`) cross-link measurements and missing execution
  environments are recorded below under Stage 5A.

## Cross-platform build and consumer compatibility (Stage 5A)

Run `bash experiments/consumer/matrix.sh --with-ice` from the repository root
for the reproducible native matrix and host-aware cross-target `negative-guard`
(on native Linux without Homebrew static archives, pass `--native-openssl-prefix PATH`
containing `libssl.a`/`libcrypto.a`, or native static rows are skipped cleanly as
`missing-target-deps` with instructions). To build pinned target-native OpenSSL
`3.6.3` and optional `libjuice` `1.7.6` outside the repository without any global
installs, run:

```sh
bash experiments/consumer/build_cross_deps.sh --out /tmp/octoii-cross-deps
```

and execute the printed `bash experiments/consumer/matrix.sh --skip-native ...`
command (never mixing host libraries).

### Host toolchain and before/after build fixes

Recorded on macOS 27.2 arm64 (`Darwin 27.2.0`), Zig `0.17.1`, OpenSSL `3.6.3`
(Homebrew & pinned upstream source), Go `1.27.3`, Apple clang `21.0.0`, Xcode
`iPhoneOS27.2.sdk`, and pinned `libjuice` `1.7.6` (opt-in only; no Docker/Linux
VM, no Windows runtime, no physical iOS device, and no Android NDK installed).

1. **Host OpenSSL and `pkg-config` leakage on cross-targets (`build.zig`)**:
   - *Before*: `detectOpenSslPrefix` probed `/opt/homebrew/opt/openssl@3` on all
     targets and `linkSystemLibrary("ssl", .{})` kept `.use_pkg_config = .yes`,
     injecting macOS Cellar paths into cross-compiles (`error: not an ELF file`
     on `x86_64-linux-gnu`; `error: invalid platform: aarch64-macos` on
     `aarch64-ios`).
   - *After*: host prefix auto-detection runs only when target OS, CPU arch, and
     ABI all match the host; `.use_pkg_config` is `.no` whenever `-Dopenssl-prefix`
     is explicit or the target is non-native. `matrix.sh` automatically selects a
     guaranteed foreign cross-target (`x86_64-linux-gnu` on Darwin,
     `aarch64-linux-gnu` on Linux x86_64, `x86_64-linux-gnu` on Linux arm64) and
     verifies as `negative-guard` that building without `-Dopenssl-prefix` fails
     because the selected target lacks OpenSSL headers. The guard checks the
     target in the compiler invocation and rejects unrelated failures, host
     OpenSSL or Darwin SDK paths, and incompatible binary formats.
2. **Windows C headers, static archives, and socket handle (`src/c_openssl.h`,
   `src/relay_client.zig`, `build.zig`)**:
   - *Before*: `src/c_openssl.h` unconditionally included `<sys/socket.h>`, which
     does not exist on Windows (`fatal error: 'sys/socket.h' file not found` and
     62 Darwin/MinGW typedef collisions); `build.zig` emitted `-rpath` on
     Windows, lacked Windows static OpenSSL/libjuice system libraries, and
     omitted `-DJUICE_STATIC=1` (causing `__declspec(dllimport)` mismatches on
     Windows static `libjuice.a`); `src/relay_client.zig` unit-test mock server
     passed Windows `SOCKET` (`*anyopaque`) directly to `SSL_set_fd`.
   - *After*: `src/c_openssl.h` uses `<winsock2.h>` under `_WIN32`; `build.zig`
     supports `lib/` and `lib64/` prefixes (`resolveLibDir`), guards `addRPath`
     off Windows and non-macOS Darwin, links `ws2_32`/`crypt32`/`advapi32`/`bcrypt`
     for Windows static OpenSSL and `ws2_32`/`iphlpapi`/`bcrypt` + `-DJUICE_STATIC=1`
     for static `libjuice.a`, exposes `zig build check` (build+link tests without
     running), and removes duplicated internal `configureOpenSslLink` calls so
     module propagation matches external consumers.
3. **Consumer & script portability (`experiments/consumer/run.sh`, `minimal.zig`,
   `matrix.sh`, `build_cross_deps.sh`, `static.sh`, `experiments/ice/upstream.sh`)**:
   - Added `minimal.zig` (with positive/negative runtime `negotiateIce` checks),
     `build_cross_deps.sh`, real `build.zig.zon` `.paths` packaging via
     `zig fetch --debug-hash` (verifying hash parity and explicit `--native-openssl-prefix`
     propagation), target-aware Mach-O/ELF/PE inspection verifying **both** `libssl`
     and `libcrypto`, SIGPIPE-safe `llvm-nm` positive/negative `juice_create`
     symbol checks (rejecting stripped/unreadable binaries as `unverifiable`),
     and `sha256sum`/`CC` fallbacks for Linux hosts.

### Recorded verification matrix (strictly separated levels)

Cross-link checks used `experiments/consumer/build_cross_deps.sh` outside the
repository (`zig cc` for `x86_64-linux-gnu`, `aarch64-linux-gnu`,
`x86_64-windows-gnu`; `ios64-xcrun` / `xcrun --sdk iphoneos clang` for `aarch64-ios.17.0`).

| Target & Configuration | Level | Result | Observed binary, linkage & symbol control details |
| --- | --- | --- | --- |
| Foreign cross guard (`x86_64-linux-gnu` on Darwin, no prefix) | `negative-guard` | PASS | Expected non-zero failure (`rc=1`), 0 host OpenSSL / `pkg-config` / Darwin SDK leakage |
| `macos-arm64` SDK `zig build test` (Debug/ReleaseSafe × dyn/static) | `native-run` | PASS | 93/96 pass (3 ICE tests skipped), 0 leaks |
| `macos-arm64` SDK `zig build test` (+ICE, Debug dyn / ReleaseSafe static) | `native-run` | PASS | 96/96 pass, 0 leaks |
| `macos-arm64` minimal consumer (Debug dyn / static) | `native-run` | PASS | 2,675,232 B (both `libssl`+`libcrypto.3.dylib`, 5,352 syms, `juice_create=absent`) / 7,791,888 B (`libSystem` only, 22,848 syms, `juice_create=absent`) |
| `macos-arm64` minimal consumer (ReleaseSafe dyn / static) | `native-run` | PASS | 742,704 B / 5,294,672 B (`libSystem` only, `juice_create=absent`, runtime `IceUnavailable`) |
| `macos-arm64` framing consumer (Debug dyn / ReleaseSafe static) | `native-run` | PASS | 2,713,664 B / 5,313,600 B (`juice_create=absent`) |
| `macos-arm64` real `build.zig.zon` `.paths` package (`zig fetch`) | `native-run` | PASS | `zig fetch --debug-hash` verified hash parity (`octoii_net-0.1.0-_9nFPTtECAB2suZ93-45LWhU74EwqH0lBaF1ARShLqMv`), excluded `tests/`/`experiments/`, verified explicit `--native-openssl-prefix` RPATH |
| `macos-arm64` minimal + ICE consumer (Debug dyn / ReleaseSafe static) | `native-run` | PASS | 3,073,600 B / 5,460,512 B (positive control: `juice_create=present`, runtime `InvalidRoute` not `IceUnavailable`) |
| `macos-arm64` full ICE relay consumer (Debug dyn / ReleaseSafe static) | `native-run` | PASS | 8/8 scenarios pass (`normal`, `revoke`, `shutdown`, `budget`, `ipv6`, `multi_candidate`, `multi_conn_v4`, `multi_conn_v6`), `juice_create=present` |
| `x86_64-linux-gnu` `zig build check` + minimal (ReleaseSafe static / dyn / static+ICE + `lib64/` check) | `cross-link` | PASS | ELF64 x86-64: static (`libc`/`ld-linux`/`libpthread`/`libdl`, `juice_create=absent`); dyn 4,874,080 B (both `libssl.so.3`+`libcrypto.so.3`, `juice_create=absent`); static+ICE 11,583,824 B (`juice_create=present`); **not executed on host** |
| `aarch64-linux-gnu` `zig build check` + minimal (ReleaseSafe static / dyn / static+ICE) | `cross-link` | PASS | ELF64 aarch64: static 10,241,296 B (`juice_create=absent`); dyn 4,723,208 B (both `libssl.so.3`+`libcrypto.so.3`, `juice_create=absent`); static+ICE 11,100,960 B (`juice_create=present`); **not executed on host** |
| `x86_64-windows-gnu` `zig build check` + minimal (ReleaseSafe static / static+ICE) | `cross-link` | PASS | PE32+ x86-64: static 6,126,592 B (system DLLs only, linked COFF obj 1,375 syms `juice_create=absent`); static+ICE 6,304,256 B (+`bcrypt.dll`, COFF obj 1,464 syms `juice_create=present`); **not executed on host** |
| `aarch64-ios.17.0` minimal consumer via `build.zig.zon` obj + Xcode `iphoneos` `ld64` (ReleaseSafe static / static+ICE) | `cross-link` | PASS | Mach-O arm64 `platform IOS minos 17.0`: static 5,226,568 B (`libSystem.B.dylib` only, 14,916 syms `juice_create=absent`) / static+ICE 5,405,056 B (15,273 syms `juice_create=present`); **not executed on device** |
| `aarch64-linux-android` | `missing-target-deps` | SKIP | Android NDK sysroot and target OpenSSL 3.5+ not installed locally |

### Missing environments and explicit boundaries

- **Linux (`x86_64`, `arm64`)**: cross-link and ELF dependency checks pass, but **native Linux execution is unverified** (no Linux host, Docker, or VM runtime on this machine).
- **Windows**: `x86_64-windows-gnu` static cross-link passes, but **Windows runtime execution, dynamic OpenSSL DLL builds, and MSVC (`x86_64-windows-msvc`) remain unverified**.
- **iOS**: `aarch64-ios.17.0` cross-link passes when Zig compiles the consumer + `octoii_net` object and Xcode `iphoneos` `ld64` performs the final link. **Known toolchain limit**: Zig `0.17.1`'s built-in Mach-O linker fails to resolve `iPhoneOS27.2.sdk/usr/lib/libSystem.B.tbd` directly (reproducible on a standalone `std.c.getpid()` program), so direct `zig build check -Dtarget=aarch64-ios.17.0` linking fails under Zig `0.17.1` + Xcode `27.2`; **physical iOS device and simulator runtime execution remain unverified**.
- **Android**: **unverified (`missing-target-deps`)** — requires an Android NDK sysroot and target-built OpenSSL 3.5+ (plus optional `libjuice`).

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
- Experimental loopback ICE routes (`route.ice_checks != null`) support
  explicit on-demand multi-connection sharing only for the **same `PeerId`,
  same ALPN, and `ProtocolConfig.allow_direct_ice = true`** (verified in
  `bash experiments/consumer/run.sh --ice`, `multi_conn_v4` / `multi_conn_v6`);
  incompatible ALPNs or `allow_direct_ice = false` protocols are rejected.

## Controlled network impairment (Stage 4C)

Run `zig build exp-impairment` (or `zig build exp-impairment -Doptimize=ReleaseSafe`)
for the single-command controlled user-space UDP network impairment suite.
Optional build options `-Dimpairment-seed=<u64>` and `-Dimpairment-only=<name>`
override the PRNG seed or filter scenarios. Seven deterministic unit tests in
`experiments/impairment.zig` (IP MTU -> UDP payload filtering, seeded loss
reproducibility, one-way delay & shared serialization pacing / bounded queue
tail-drop, nearest-rank percentile indexing, active overlap exclusion guard,
single-deadline `echoProbeOnce` + late/partial reply frame synchronization, and
spliced `bulk_probe` pre/post byte-exact verification) are wired directly into
`zig build test`.

### Transport path and scope boundaries

- **Actual path exercised**: local SDK `ClientEngine` UDP socket <-> user-space
  loopback UDP impairment proxy (`127.0.0.1`) <-> local SDK `ListenerEngine`
  UDP socket (direct UDP QUIC on IPv4 loopback). Both `single` and `separate`
  topologies share the exact same `ClientEngine` UDP socket and therefore
  traverse the **exact same shared bidirectional proxy queues and rate limiter**
  (verified via `distinct_client_addrs == 1`).
- **No OS changes / no external network**: does not modify system network
  settings (`pfctl`/`dnctl`/`tc`), does not contact external STUN/relay servers,
  and does **not** exercise real WAN paths, real NAT traversal, mobile
  handovers, or `libjuice` ICE over impaired links.
- **Explicit parameter, overlap, percentile, and timeout definitions**:
  - **PRNG seed**: fixed base seed `0x4c0c701120260001` (per-scenario derived
    sub-seed via XOR salt) using `std.Random.DefaultPrng`.
  - **One-way delay vs RTT**: `owd_ms` is applied per direction (`c2s` and
    `s2c`), so `base_rtt_ms = 2 * owd_ms` plus stack/queueing overhead.
  - **IP MTU vs UDP payload**: IPv4 overhead is `28 B` (`20 B` IPv4 + `8 B`
    UDP), so `max_udp_payload = ip_mtu - 28` (`ip_mtu=1500 -> 1472 B`,
    `1280 -> 1252 B`, `1228 -> 1200 B`, `1200 -> 1172 B`).
  - **Shared bandwidth bottleneck**: per-direction FIFO serialization pacing at
    `rate_bps` (counting `udp_payload + 28 B` wire bytes) with a bounded router
    queue (`max_queue_bytes` converted to max queue wait) that tail-drops excess
    packets (`qdrop`).
  - **Active-contention overlap guarantee**: both `.bulk` writers continuously
    supply deterministic pattern bytes until **after** echo sampling finishes
    (subject to a minimum volume floor and strict per-stream byte/time ceilings:
    `max_per_bulk_bytes = 32 MiB` baseline / `8 MiB` impaired, `max_bulk_ms = 20 s`),
    and echo sampling starts only after both server bulk readers have received
    live bytes. Every individual echo sample checks that both bulk writers are
    still active **before and after** the probe (`idle=0`, `n=20/20`) and
    records actual server-received bulk progress during the echo window
    (`echo_rx > 0`), preventing idle-link samples from entering active-contention
    percentiles. End-to-end bulk goodput is timed until both server readers
    verify every byte + FIN.
  - **Single-round echo deadline, percentiles, and timeouts**: each `.control`
    (`64 B`) and `.interactive` (`256 B`) peer-echo round enforces **one total
    deadline** across request commit and verified echo reply (`echoProbeOnce`).
    `to` counts rounds that fail to complete within that single deadline; any
    timed-out round records exact `(req_committed, rep_received)` and is
    completed/drained (`finishPendingEchoRound`) before subsequent echoes to
    prevent frame misalignment. Percentiles use **nearest-rank indexing**
    (`idx = min(ceil(pct * n / 100) - 1, n - 1)`): at `n=20`, `p50` is rank 10,
    `p95` is rank 19 (distinct from `max`), and `p99 == max` (rank 20); at
    `n=8` (stalled pre-drain), `p50` is rank 4 and `p95 == p99 == max` (rank 8);
    at `n=0`, percentiles report `0` with `to > 0`.
  - **Stalled `bulk_probe` byte accounting**: tracks exact pre-drain committed
    bytes (`pre_tx/16`), pre-drain received bytes (`pre_rx/16`), uncommitted
    bytes (`16 - pre_tx`), and committed-but-undelivered bytes (`pre_tx - pre_rx`),
    then completes any remaining suffix post-drain and verifies the spliced
    pre+post bytes equal the original `16 B` probe (`orig_ok=true`) before
    verifying a fresh post-drain probe (`post_ok=true`).

### Measured results (`zig build exp-impairment -Doptimize=ReleaseSafe`, macOS arm64, OpenSSL 3.6.3, seed `0x4c0c701120260001`)

#### 1. Active drained bulk + concurrent peer-echo RTT (`single` vs `separate`, `n=20/20`, `to=0`, `idle=0` everywhere, `max_udp=1200 B`)

| Scenario (parameters) | Topo | `ctrl` RTT p50/p95/max (ms) | `int` RTT p50/p95/max (ms) | Bulk delivered (`echo_rx` during echoes) | Injected proxy counts |
| --- | --- | --- | --- | --- | --- |
| `baseline` (`0 ms`, `0%`, unlim, MTU `1500/1472`) | `single` | `0.55 / 0.79 / 0.96` | `0.66 / 0.90 / 0.93` | `109.21 MiB/s` (`916.1 Mbps`, `echo_rx=2.38 MB`) | `rx=4063 tx=4063` |
| `baseline` | `separate` | `0.25 / 0.65 / 0.89` | `0.26 / 0.45 / 0.58` | `130.94 MiB/s` (`1098.4 Mbps`, `echo_rx=1.40 MB`) | `rx=4158 tx=4158` |
| `high_delay` (`owd=40 ms` / `RTT=80 ms`, `0%`, unlim, MTU `1500`) | `single` | `160.78 / 160.93 / 160.95` | `160.78 / 160.91 / 160.96` | `0.24 MiB/s` (`1.99 Mbps`, `echo_rx=1.44 MB`) | `del=1981` |
| `high_delay` | `separate` | `80.27 / 80.34 / 80.38` | `80.29 / 80.37 / 80.38` | `0.27 MiB/s` (`2.24 Mbps`, `echo_rx=757 KB`) | `del=1503` |
| `loss_3pct` (`owd=10 ms` / `RTT=20 ms`, `3%`, unlim, MTU `1500`) | `single` | `40.57 / 60.84 / 94.12` | `40.54 / 43.54 / 45.59` | `0.23 MiB/s` (`1.90 Mbps`, `echo_rx=364 KB`) | `del=1232 loss=43` |
| `loss_3pct` | `separate` | `20.31 / 20.43 / 87.65` | `20.31 / 92.12 / 94.36` | `0.23 MiB/s` (`1.95 Mbps`, `echo_rx=243 KB`) | `del=1296 loss=45` |
| `rate_4m` (`owd=10 ms` / `RTT=20 ms`, `0%`, **shared `4 Mbps`**, `24 KiB` q, MTU `1500`) | `single` | `46.45 / 71.06 / 75.88` | `51.90 / 76.41 / 78.96` | `0.44 MiB/s` (`3.69 Mbps`, `echo_rx=970 KB`) | `paced=2075 qdrop=8` |
| `rate_4m` | `separate` | `41.67 / 66.34 / 68.66` | `42.86 / 62.44 / 67.33` | `0.44 MiB/s` (`3.68 Mbps`, `echo_rx=798 KB`) | `paced=1948 qdrop=4` |
| `mtu_1280` (`owd=10 ms` / `RTT=20 ms`, `0%`, unlim, MTU `1280/1252`) | `single` | `40.46 / 40.85 / 40.92` | `40.52 / 40.77 / 40.81` | `1.08 MiB/s` (`9.10 Mbps`, `echo_rx=1.45 MB`) | `del=2051 mtu=0` |
| `mtu_1280` | `separate` | `20.22 / 20.26 / 20.26` | `20.23 / 20.27 / 20.27` | `0.84 MiB/s` (`7.03 Mbps`, `echo_rx=579 KB`) | `del=1247 mtu=0` |
| `mtu_1228` (`owd=10 ms` / `RTT=20 ms`, `0%`, unlim, MTU `1228/1200`) | `single` | `40.65 / 40.78 / 40.86` | `40.67 / 40.81 / 40.85` | `0.97 MiB/s` (`8.17 Mbps`, `echo_rx=1.47 MB`) | `del=1982 mtu=0` |
| `mtu_1228` | `separate` | `20.23 / 20.32 / 20.35` | `20.24 / 20.36 / 20.37` | `0.91 MiB/s` (`7.66 Mbps`, `echo_rx=620 KB`) | `del=1343 mtu=0` |
| `combined` (`owd=25 ms` / `RTT=50 ms`, `2%`, **shared `4 Mbps`**, `32 KiB` q, MTU `1280/1252`) | `single` | `62.27 / 105.26 / 107.70` | `69.67 / 108.38 / 110.85` | `0.13 MiB/s` (`1.05 Mbps`, `echo_rx=528 KB`) | `paced=1535 loss=27` |
| `combined` | `separate` | `50.77 / 56.92 / 56.92` | `51.52 / 56.08 / 58.49` | `0.13 MiB/s` (`1.06 Mbps`, `echo_rx=217 KB`) | `paced=1213 loss=23` |

#### 2. Stalled multi-stream bulk readers (`single` vs `separate`, bounded 2 MiB/stream safety cap until sustained backpressure)

| Scenario | Topo | Committed (2 bulk streams) | `bulk_probe` (`pre_tx/rx`, `uncommit/undeliv`, `orig/post`) | Pre-drain `ctrl` (`n/to`, p50/max) | Pre-drain `int` (`n/to`, p50/max) | Post-drain recovery & proxy |
| --- | --- | --- | --- | --- | --- | --- |
| `baseline` | `single` | `524,288 + 524,285 B` (`Q=262,144 B`) | `16/0`, `0/16`, `true/true` | `0/1` (stalled) | `0/1` (stalled) | byte-exact + FIN, `post_ok=true/true` |
| `baseline` | `separate` | `524,288 + 524,287 B` (`Q=262,144 B`) | `16/0`, `0/16`, `true/true` | `8/0`, `0.23 / 0.38 ms` | `8/0`, `0.28 / 0.31 ms` | byte-exact + FIN, `post_ok=true/true` |
| `combined` (`owd=25 ms`, `2%`, `4 Mbps`, MTU `1280`) | `single` | `524,288 + 524,285 B` (`Q=262,144 B`) | `16/0`, `0/16`, `true/true` | `0/1` (stalled) | `0/1` (stalled) | byte-exact + FIN, `loss=24 paced=1451` |
| `combined` | `separate` | `524,288 + 524,287 B` (`Q=262,144 B`) | `16/0`, `0/16`, `true/true` | `8/0`, `50.81 / 214.86 ms` | `8/0`, `51.54 / 211.47 ms` | byte-exact + FIN, `loss=24 paced=1525` |

#### 3. Explicit timeout & unusable-path boundaries

- `mtu_1200_unusable` (`ip_mtu=1200`, `max_udp_payload=1172 B` — below RFC 9000's `1200 B` QUIC Initial floor): `connectWithOptions(..., 600 ms)` fails cleanly with `error.DeadlineExceeded`; server accepts no connection; proxy records `rx=3, tx=0, mtu_dropped=3, max_udp=1200`; zero budget leaks.
- `blackhole_timeout` (`100%` mid-transfer drop after 1 verified echo): subsequent probe fails explicitly with `error.DeadlineExceeded` within the single round deadline (no silent replay); proxy records `rx=32, tx=17, blackhole_dropped=15`; zero budget leaks.

### Observations and limits

1. **Where `separate` helps under impairment**: Under non-saturated high-delay/MTU links (`high_delay`, `mtu_1280`, `mtu_1228`, `loss_3pct`), active bulk on a `single` connection adds ~1 full RTT of connection-level window/congestion queueing (`p50 ~2x base_rtt`), whereas `separate` keeps `control`/`interactive` median RTT at `~1x base_rtt` across all 20 overlapping samples. Under stalled multi-stream bulk readers (both `baseline` and `combined`), `separate` delivers `8/8` pre-drain echoes with `0` timeouts while `single` stalls both classes until bulk drains (`bulk_probe` confirms `pre_tx=16/16`, `pre_rx=0/16` committed-but-undelivered pre-drain and spliced byte-exact delivery post-drain).
2. **Where `separate` cannot bypass a shared bottleneck**: On `rate_4m` (shared `4 Mbps` link with a `24 KiB` FIFO router buffer under continuous active bulk), **both** `single` (`qdrop=8`, `ctrl p50/max = 46.5/75.9 ms`) and `separate` (`qdrop=4`, `ctrl p50/max = 41.7/68.7 ms`) incur real shared-queue latency and tail drops because both connections share the same physical queue. Under `loss_3pct` / `combined`, packet loss still causes QUIC retransmission tail spikes (`87–215 ms`) on whichever connection loses a packet.
3. **Observed MTU floor**: OpenSSL 3.6.3 capped UDP datagrams at `1200 B` (`max_udp=1200`), so IPv4 `ip_mtu >= 1228 B` (`max_udp >= 1200 B`) completes with `mtu_dropped=0`, while `ip_mtu = 1200 B` (`max_udp = 1172 B`) is cleanly rejected at handshake (`mtu_dropped=3`, `DeadlineExceeded`).
4. **Still unverified**: real WAN links, real IPv4/IPv6 NAT & approved STUN traversal, mobile Wi-Fi/cellular handovers and suspend/resume, and `libjuice` ICE over impaired links.

## SDK lifecycle and bounded soak (Stage 5B)

Long-running soak workloads stay **outside** default `zig build test` (which
includes a fast, deterministic short lifecycle regression in
`tests/acceptance.zig`). Use `experiments/soak/run.sh` (`experiments/soak/soak.zig`
+ `experiments/soak/metrics.c`) for one-click short regressions and configurable
bounded soaks strictly on loopback (`127.0.0.1`):

```sh
# One-click short lifecycle regression (owned + borrowed + Relay, ~2.8s)
bash experiments/soak/run.sh --mode short --optimize Debug

# Short regression with static OpenSSL + optional libjuice ICE (~4.1s)
bash experiments/soak/run.sh --mode short --optimize ReleaseSafe --static-openssl --ice

# Configurable bounded soak (example: 60s ReleaseSafe + standalone Go Relay + ICE; default hard-timeout=duration+90s)
bash experiments/soak/run.sh --mode soak --duration-s 60 --segment-s 10 --optimize ReleaseSafe --ice
```

### Method and invariants

Both tracks execute inside **one process** importing only the public `octoii_net`
module, reusing standalone `octoii-relay` (`CGO_ENABLED=0`), pinned `libjuice`
`1.7.6` (opt-in), a thread-safe `CountingAllocator` on borrowed runtimes
(`Endpoint.initWithRuntime`), and in-process `libproc` / `/proc/self` sampling
(`curr_rss`, `peak_rss`, open FDs, OS threads):

1. **Unified relay controller & independent hard watchdog (`run.sh`)**: a single
   controller subshell owns, stops, and strictly `wait`-reaps its own direct
   `octoii-relay` child (including the initial instance) before replying `OK` to
   `STOP`. An independent wall-clock watchdog (`--hard-timeout-s`, default `60s`
   for `short`, `duration_s + 90s` for `soak`) covers the entire run phase
   (including FIFO open/command stalls, `await` hangs, and `shutdown` hangs) and
   `SIGINT`/`SIGTERM` handlers terminate and reap **only** processes spawned by
   that invocation.
2. **Scoped host-pool destruction & honest telemetry (`soak.zig`)**: each full
   workload phase (Warmup, Track A, ICE, Track B) runs its borrowed endpoints on
   a dedicated scoped `std.Io.Threaded` pool that is explicitly destroyed after
   endpoint `deinit()`, asserting exact return to process baseline (`threads ==
   pre_init.threads`, `fds == pre_init.fds`, `host_live == 0 B / 0 allocs`).
   Live-quiesce checkpoints strictly assert `conns == 0`, `handshakes == 0`,
   `streams == 0`, `queued == 0`, and `timers == 0` while reporting/bounding
   `resident_workers`. Post-deinit checkpoints with zero live endpoints report
   `sdk_budget=N/A(no_live_endpoints)` instead of synthetic zeroed SDK budgets,
   and report real verified negative/waiter checks (`neg_verified`).
3. **Strict blocked-waiter verification (`soak.zig` & `tests/acceptance.zig`)**:
   every blocked read/write/accept/ICE waiter verifies `entered == true`,
   settles briefly, asserts `!finished` **before** triggering cancel/close/revoke/
   relay-stop/shutdown, rejects early completion (`done_ns < trig_ns`), checks
   exact post-trigger `wake_ms`, and matches the terminal error against an
   explicit per-operation allowed whitelist.
4. **Workload coverage**:
   - **Track A (long-lived owned + borrowed endpoints)**: surviving primary
     bidirectional stream verifying exact running byte offsets across ephemeral
     connect/stream churn (`finishWrite`/EOF, `resetWrite`, `stopRead`), primary
     + on-demand separate `.bulk` connections, concurrent blocked-read cancel/close
     and blocked-write cancel under flow-control backpressure, `revokePeer` +
     explicit `enrollPeer` (`error.PeerRevoked`, zero replay), and repeated real
     standalone WSS Relay stop/restart cycles (`ConnectionLost`, generation
     advance, surviving direct stream intact).
   - **Optional ICE renegotiation phase (`--ice`)**: dedicated long-lived
     ICE-bound endpoints keep a surviving stream byte-continuous across repeated
     Relay → ICE `.direct` → `networkChanged()` → Relay → canceled `negotiateIce`
     → fresh ICE renegotiation cycles.
   - **Track B (repeated Endpoint init/shutdown/deinit churn)**: alternates
     owned (`Endpoint.init`) and borrowed (`Endpoint.initWithRuntime`) endpoint
     pairs with 16 KiB stream transfers and concurrent blocked `readWithOptions`
     + `acceptStreamWithOptions` during `shutdown()`.

### Multi-point telemetry (distinguishing peak, live baseline, and zero residual)

Recorded on macOS 27.2 arm64 (`Darwin 27.2.0`), Zig `0.17.1`, OpenSSL `3.6.3`,
Go `1.27.3`, pinned `libjuice` `1.7.6`.

#### 1. 60s ReleaseSafe + Relay + ICE bounded soak (`elapsed=62,241 ms`, wall-clock `1m15.38s` incl. build, `max_wake=10 ms`, `neg_verified=2,814`)

Workload: **204** Track A rounds, **468** surviving stream chunks (`479,232 B`
verified byte-continuous), **204** separate `.bulk` rounds, **612** concurrent
read/write cancel & close checks, **68** revoke/re-enroll cycles, **34** real
standalone Go WSS Relay stop/restart recoveries, **6** ICE renegotiation +
cancel cycles, and **790** Track B endpoint-pair lifecycles (**1,580** `Endpoint`
init/deinit cycles; **25,806** host-allocator allocations).

| Checkpoint | Category | `sdk_mem` (B) | `host_live` (B / allocs) | `conns/hs/streams/queued/timers` | Open FDs | OS Threads | Current / Peak RSS (KiB) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `pre_init` (0.0s) | Process baseline | `N/A` (0 live eps) | `0 / 0` | `N/A` | `6` | `1` | `2,592 / 2,592` |
| `post_warmup_post_deinit` (0.1s) | Post-warmup scoped-pool teardown | `N/A` (0 live eps) | `0 / 0` | `N/A` | `6` | `1` | `8,304 / 8,560` |
| `track_a_seg_1` (10.2s, r=51) | Active long-lived segment (`live_eps=3`) | `1,049,790` | `745,748 / 53` | `2/0/2/161/0` | `15` | `13` | `14,816 / 14,832` |
| `track_a_seg_2` (20.3s, r=107) | Active long-lived segment (`live_eps=3`) | `1,049,790` | `745,748 / 53` | `2/0/2/161/0` | `15` | `13` | `14,816 / 14,864` |
| `track_a_seg_3` (30.4s, r=160) | Active long-lived segment (`live_eps=3`) | `1,049,790` | `745,748 / 53` | `2/0/2/0/0` | `15` | `13` | `14,864 / 14,880` |
| `track_a_live_quiesce` (39.2s, r=204) | Live 3-endpoint quiesce (`resident_workers=9`) | `1,048,262` | `745,052 / 50` | `0/0/0/0/0` | `15` (`+9`) | `13` (`+12`) | `13,744 / 14,912` |
| `track_a_post_deinit` (39.2s) | Post-Track-A scoped-pool teardown | `N/A` (0 live eps) | `0 / 0` | `N/A` | `6` (`+0`) | `1` (`+0`) | `12,432 / 14,912` |
| `ice_seg_3` → `ice_seg_6` (40.0–40.9s) | Active ICE renegotiation (`live_eps=2`) | `473,724 → 473,724` | `236,166 / 21` | `2/0/2/546→547/0` | `10` | `7` | `13,792 → 13,808` |
| `ice_live_quiesce` (41.1s) | Live 2-endpoint ICE quiesce (`resident_workers=4`) | `472,196` | `235,470 / 18` | `0/0/0/0/0` | `10` | `7` | `13,824 / 14,912` |
| `ice_post_deinit` (41.1s) | Post-ICE scoped-pool teardown | `N/A` (0 live eps) | `0 / 0` | `N/A` | `6` (`+0`) | `1` (`+0`) | `13,040 / 14,912` |
| `track_b_seg_1` (51.1s, c=382) | Repeated init/deinit churn (scoped pool live) | `N/A` (0 live eps) | `0 / 0` | `N/A` | `6` | `6` | `13,312 / 14,912` |
| `track_b_seg_2` (61.1s, c=755) | Repeated init/deinit churn (scoped pool live) | `N/A` (0 live eps) | `0 / 0` | `N/A` | `6` | `5` | `13,328 / 14,912` |
| `final_post_deinit` (62.2s, c=790) | **Final post-deinit & scoped-pool teardown** | **`N/A` (0 live eps)** | **`0 / 0`** | **`N/A`** | **`6` (`delta=0`)** | **`1` (`delta_vs_pre=0`)** | **`13,200 / 14,912`** |

#### 2. Short regressions & runner watchdog/interrupt negative verification

- **Short Debug + Relay**: `elapsed=2,797 ms`, `neg_verified=100`, `max_wake=1 ms`, `host_residual=0/0`, `fds=6→6`, `threads=1→1`, `final curr_rss=15,008 KiB` (`peak=16,480 KiB`).
- **Short ReleaseSafe + static OpenSSL + Relay + ICE**: `elapsed=4,079 ms`, `neg_verified=103`, `max_wake=2 ms`, `host_residual=0/0`, `fds=6→6`, `threads=1→1`, `final curr_rss=13,040 KiB` (`peak=14,160 KiB`).
- **Unresponsive relay controller negative (`--hard-timeout-s 5 --inject-ctl-stall --pid-log ...`)**: independent hard watchdog fired at `5s` (`HARD_WATCHDOG_EXPIRED`), exited non-zero (`124`), and all `4/4` recorded spawned PIDs (`CTL_PID`, `RELAY_PID`, `SOAK_PID`, `WATCHDOG_PID`) were verified dead (`! kill -0`).
- **External `SIGTERM` interrupt negative (active soak + `--pid-log ...`)**: sending `SIGTERM` to `run.sh` while `octoii-soak` and `octoii-relay` were active exited non-zero (`143`) and all `4/4` recorded spawned PIDs were verified dead (`! kill -0`), with `ZERO_ORPHAN_PROCESSES`.

### Scope boundaries and unverified items

- **Baseline vs cache vs residual**: While 3 Relay-attached endpoints remain alive, the expected live baseline is `+9` FDs (listener UDP + outbound UDP + WSS TCP per endpoint) and `9` resident SDK workers (`conns=0`, `handshakes=0`, `streams=0`, `queued=0`, `timers=0` at quiesce). Destroying each phase's scoped `std.Io.Threaded` pool after endpoint `deinit()` proves exact `1 → 1` OS threads and `6 → 6` FDs across full Track A, ICE, and Track B load; allocator page retention accounts for the bounded RSS plateau (`12,432–13,200 KiB` vs `8,304 KiB` post-warmup).
- **Unverified in Stage 5B**: multi-hour / multi-day endurance runs, non-macOS native runtime soaks (Linux/Windows/iOS/Android), real WAN/NAT/mobile network handovers and OS sleep/wake suspension.

## Multi-process shared device identity (Stage 5F)

Run `zig build exp-multi-process` (default zero-ICE build) or `zig build exp-multi-process -Dlibjuice-prefix=<path-to-libjuice>` (Debug or `-Doptimize=ReleaseSafe` with opt-in ICE) from the repository root (requires Zig 0.17.1, OpenSSL 3.6.3, and Go 1.26+) to execute the true multi-process loopback suite (`experiments/relay/multi_process.zig` orchestrated by `experiments/relay/multiprocess_test.go` against the standalone `octoii-relay` binary, using ephemeral test seeds and never logging private keys):

- **Direct UDP (`DirectUDP_SamePeerSameALPN_BarrierAndNoBarrier`)**: separate Server, Client A, and Client B OS processes where A and B share one Ed25519 `PeerId` and ALPN. Verifies concurrent bidirectional traffic, clean `EOF` with an application-level confirmation barrier (`0` `ConnectionLost`), and early-close `finishWrite()` + immediate `close()` without a barrier (recording `ConnectionLost` / `EOF` on A while proving Client B stays 100% healthy with zero errors and zero residual server budget).
- **Same-Relay `octoii-relay.draft2` (`SameRelay_Draft2_MultiProcess_FullLifecycle`)**: separate OS processes for Target Server S (`draft2 listener`), Device-local listener L (`route_id = 0`), Duplicate listener L2 (verified `409 Conflict` / `error.DuplicateRegistration`), Client A (`draft2 dialer`, same `PeerId`), Client B (`draft2 dialer`, same `PeerId`), and Unrelated Client U (`draft2 dialer`, distinct `PeerId`) all on one standalone `octoii-relay` process. Verifies coexistence without eviction, concurrent bidirectional traffic without cross-talk, single-side close + reconnect with fresh `route_id`, standalone Relay restart clearing old WSS generations (no auto-replay), `revokePeer(device_id)` tearing down all same-`PeerId` connections while keeping unrelated U alive, explicit `enrollPeer` restoring Relay routes without rebinding, and zero residual SDK budgets / zero orphan processes.
- **Silent exit & control budget saturation (`SameRelay_Draft2_SilentExitSigkillAndHealthyIdleStream`)**: verifies `SIGKILL` (no FIN / `CONNECTION_CLOSE`) reclamation in bounded time while a healthy sibling client has 100% of its remaining local queue budget saturated for `8.3 s` across an `8.7 s` window (`> 5 s quiet + 2.5 s timeout`), proving pre-reserved `1,200 B` `draft2` control slots keep healthy streams alive and return `FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0`.
- **Per-instance ephemeral ICE — IPv4 loopback (`SameRelay_Draft2_MultiProcess_ICE_IPv4_FullLifecycle`)** (verifies `error.IceUnavailable` and skips cleanly in zero-ICE builds): separate OS processes for Server S (`draft2 listener` + `RelayPeer.ice`), Device-local listener L (`route_id = 0`), Client A & Client B (same `PeerId`, same ALPN, both with `.reconnect`), and Unrelated U on standalone `octoii-relay` + `libjuice`. Verifies canceled `negotiateIce` leaving Relay intact, A upgrading to `.direct` while B stays `.relay` (checking BOTH sides' `pathStatus`), B upgrading concurrently to `.direct`, a 2nd bulk connection sharing A's `.direct` route (same ALPN) while mismatched ALPN is rejected with `error.ProtocolMismatch`, single-side `networkChanged()` on A falling back to `.relay` (server `.direct_timeout`) while B stays `.direct` and A's original stream stays byte-continuous, fresh-stream ICE re-negotiation back to `.direct`, Relay WSS outage/restart with **both Server S and original dialer Endpoints A & B auto-reconnecting to generation 2** while surviving gen-1 `.direct` streams keep flowing uninterrupted, explicit `error.NoRoute` when the same dialer Endpoint A attempts a new `connect` while its fenced gen-1 `.direct` connection is still active, forced direct failure on A terminating the old stream with `error.ConnectionLost` (zero fallback/replay onto gen-2 Relay) while sibling B stays `.direct` and the **same** Endpoint A cleanly redials and re-upgrades on gen 2, `SIGKILL` of surviving-direct B reclaiming cleanly, `revokePeer(device_id)` terminating both `.direct` and `.relay` same-`PeerId` instances while keeping unrelated U alive, and `FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0`.
- **Per-instance ephemeral ICE — IPv6 loopback (`SameRelay_Draft2_MultiProcess_ICE_IPv6_Loopback`)**: verifies independent IPv6 loopback (`::1`) ICE upgrade on A & B (same `PeerId`), single-side `networkChanged()` fallback and re-negotiation on the original stream, and `FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0`.

### Multi-process controlled weak-network impairment & concurrent stress (Stage 5F Batch 3)

Run `zig build exp-multi-process-impair -Doptimize=ReleaseSafe -Dlibjuice-prefix=<path-to-libjuice>` (or Debug; default zero-ICE `zig build exp-multi-process-impair` probes `error.IceUnavailable` and skips cleanly with zero ICE dependency) to execute `experiments/relay/multi_process_impair.zig` orchestrated by `experiments/relay/multiprocess_impair_test.go` against standalone `octoii-relay` + `libjuice 1.7.6` + a dedicated loopback `LocalStunServer` / `ImpairedIceMapper` process reusing Stage 4C `ImpairmentCore`:

- **`PerInstanceImpairment_A_Only_B_Unaffected`**: runs Target Server S (`draft2 listener`), coexisting Device listener L (`route_id = 0`), same-`PeerId` same-ALPN dialer **B** (pure loopback `typ host`), same-`PeerId` same-ALPN dialer **A** (host-stripped `typ srflx` transiting `ice-proxy`), and unrelated dialer **U** (`.relay`) as separate OS processes. Applies impairment **exclusively to A's UDP proxy**:
  - **W1 clean baseline**: verifies bidirectional QUIC datagram transit (`quic > 0`, `send_err == 0`) on A's proxy while both A and B hold `switches=1/1`.
  - **W2 delay (`25 ms` OWD = `50 ms` base RTT) + loss (`5%`) on A only**: proves A's p50 RTT jumps to `~52 ms` with real proxy delay/loss counters (`delayed > 0`, `loss > 0`, `to == 0`) while sibling **B** keeps sub-`3 ms` p50 RTT and `switches=1/1`.
  - **Rate only**: A sends 256 KiB on a separate bulk connection with a 1.5 Mbps limit and 1500-byte MTU. Both peers must stay direct. Verify pacing, successful forwarding in both directions, the acknowledged byte count and the throughput ceiling before reducing the MTU.
  - **W3 rate (`1.5 Mbps`) + MTU (`900 B < 1200 B` probe) on A only**: proves A falls back to `.relay` (`mtu_drop > 0`, `switches=2/2`, shared-clock dual-end timing), keeps its original stream continuous, and recovers back to `.direct` (`switches=3/3`, `quic > 0`) when MTU returns to `1500 B`, while **B** stays `.direct (1/1)`.
  - **W4 blackhole on A only (Relay UP)**: proves A falls back to `.relay` (`switches=4/4`) with **zero proxy delivery** (`quic=0/0 probe=0/0`) during the Relay window and recovers to `.direct` (`switches=5/5`) when cleared, while **B** (`1/1`) and **U** remain unaffected.
  - **W5 Relay DOWN + blackhole on A only**: stops `octoii-relay` (U closes cleanly; A and B survive on `.direct`), then blackholes A only — proves A hits explicit `error.ConnectionLost` (zero replay) and Server S reaps A (`conns=1 streams=1`), while sibling **B** continues exchanging echoes uninterrupted until clean `FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0`.
- **`ConcurrentStress_BulkStall_Churn_Revoke_And_AggregateQuota`**: runs standalone `octoii-relay -max-sessions-per-peer 4` with L (`route_id = 0`) + concurrent same-`PeerId` same-ALPN dialers A (`.direct`), B (`.direct`), C (`.relay`), plus unrelated U (`.relay`):
  - Verifies 4/4 aggregate per-`PeerId` sessions are admitted and the 5th same-`PeerId` session is cleanly rejected (`QUOTA_REJECTED RelayUnavailable`) without evicting any active session. After the listener releases a slot, the same fifth dialer must connect and exchange an echo on the same Relay.
  - Runs active separate `.bulk` overlap (`BULK_OVERLAP`) on A concurrently with B and C, verifying at least 256 KiB byte-for-byte, progress measured by the receiver, and at least 10 of 20 echoes overlapping active transmission. Waiting for the final acknowledgement is excluded.
  - Runs stalled-read `.bulk` backpressure (`BULK_STALL_TEST`) on A, proving sustained write backpressure (`backpressure=1`), `primary_ok=10/10` primary echoes delivered while stalled, and exact pre+post-unstall byte verification (`post_ok=1`) with A & B holding `direct(1/1)`.
  - Runs 3 repeated exit (`CLOSE_BARRIER` + `SIGKILL`) and reconnect churn rounds on C while A (`.direct`), B (`.direct`), and U (`.relay`) remain unaffected.
  - Runs live `revokePeer(0x42)`, tearing down all `.direct` + `.relay` same-`PeerId` instances immediately while U survives, followed by `FINAL_BUDGET conns=0 streams=0 queued=0 hs=0 timers=0`.

#### Release verification (macOS arm64, ReleaseSafe + ICE)

The stricter checks measured 1,315 kbps with 393 paced packets. During 20
overlapping echoes the receiver advanced by 281,453 bytes. During the
blackhole with Relay offline, B completed six echoes before A observed
closure at 623 ms. Server budget recovery is measured separately.

The isolated ARM64 Linux VM ran the same updated impairment tests on top
of `634dcef`. It measured 1,314 kbps with 395 paced packets and 281,453 bytes
of receiver progress over 20 overlapping echoes. B completed four echoes
before A observed closure at 450 ms. Both processes used loopback only.

#### Earlier baseline: macOS arm64 native vs isolated ARM64 Linux VM (ReleaseSafe + ICE)

| Suite / Metric | macOS arm64 native (`Darwin 27.2.0`, OpenSSL `3.6.3`, `libjuice 1.7.6`) | Isolated macOS-VZ ARM64 Linux VM (`Ubuntu 24.04.5`, `Linux 6.8.0 aarch64`, `net_ifaces=lo`, **NOT bare-metal, NOT `x86_64`**) |
| --- | --- | --- |
| `relay/` `go test -race -count=1 ./...` | PASS (`1.959s`) | PASS (`1.685s`) |
| `zig build test` (zero-ICE / ICE) | `111/115` (`4` skipped) / `115/115` | `111/115` (`4` skipped) / `115/115` |
| `exp-multi-process` (zero-ICE / ReleaseSafe+ICE) | `3/3` (`12.79s`) / `5/5` | `3/3` / `5/5` (`19.59s`, `srv/cliA/cliB ONLINE 2`, `FINAL_BUDGET` all `0`) |
| `exp-multi-process-impair` W1 baseline (`p50` A / B) | `3.71 ms` / `1.31 ms` (`quic=31/31`, `to=0`) | `3.81 ms` / `2.36 ms` (`quic=31/31`, `to=0`) |
| `exp-multi-process-impair` W2 delay+loss A-only (`p50` A / B) | `52.88 ms` (`loss=7`) / `1.32 ms` (`B sw=1/1`) | `52.85 ms` (`loss=7`) / `2.40 ms` (`B sw=1/1`) |
| `exp-multi-process-impair` W3 MTU=900 fallback / recover (`A`) | `589 ms` (`mtu_drop=4`) / `525 ms` (`B=1/1`) | `634 ms` (`mtu_drop=4`) / `456 ms` (`B=1/1`) |
| `exp-multi-process-impair` W4 blackhole fallback / recover (`A`) | `631 ms` (`0` proxy) / `497 ms` (`B=1/1`) | `684 ms` (`0` proxy) / `304 ms` (`B=1/1`) |
| `exp-multi-process-impair` W5 Relay DOWN + blackhole A reap | `5.987 s` (`A ConnectionLost`, B survives) | `5.808 s` (`A ConnectionLost`, B survives) |
| `exp-multi-process-impair` Concurrent stress (`quota`, `overlap`, `stall`, `churn`, `revoke`) | `4/4+reject`, `584 KiB overlap=20/20 p50=2.45 ms`, `stall=10/10`, `FINAL_BUDGET` all `0` | `4/4+reject`, `463 KiB overlap=20/20 p50=2.40 ms`, `stall=10/10`, `FINAL_BUDGET` all `0` |

Explicit boundaries (strictly distinguished):
- In-process unit tests (`zig build test`) validate protocol state machines, bounded budgets, and deterministic edge cases; `exp-multi-process` and `exp-multi-process-impair` validate real multi-process OS isolation, standalone `octoii-relay`, and controlled loopback UDP impairment on both **macOS arm64 native** and an **airgapped macOS-VZ ARM64 Linux VM** (`experiments/linux/vz_arm64.sh --mode multi-process`).
- **Not verified**: bare-metal Linux, native `x86_64` Linux execution, Windows/iOS/Android hosts, real WAN/NAT/carrier-grade NAT traversal, or real multi-host LAN/mobile network handovers.

## Dual-ALPN first-pairing, invitation closure, and re-pairing isolation (Stage 6B)

Run `zig build exp-pairing-isolation` (Debug, `-Doptimize=ReleaseSafe`, or with `-Dlibjuice-prefix=<path-to-libjuice>`) to execute [experiments/pairing/isolation.zig](pairing/isolation.zig), a public-API-only (`@import("octoii_net")`) application fixture validating dual-ALPN pairing isolation over real loopback QUIC (`127.0.0.1`):

- **Simulated vs real-measured components**:
  - **Real measured transport & SDK**: loopback QUIC + TLS 1.3 mutual Ed25519 authentication, dual-ALPN dispatch (`ark/v1` execution + temporary `ark-pair/v1` pairing) on one Host `Endpoint` and port, Stage 6A `PeerAddress` (`octoii1_...`) ticket export/encode/decode/dial without pre-enrollment, SDK ALPN registration generation fencing (`unregisterProtocol`/`registerProtocol`), device-level `revokePeer`/`enrollPeer`, a short-lived separate pairing `Endpoint` reusing Host's `Identity` for post-revocation re-pairing, and zero-leak host allocator + SDK budget assertions.
  - **Simulated application layer**: QR/copy-paste handoff (in-memory ticket string), out-of-band separate single-use invitation token, user verification/approval callbacks (`testOnlyAutoApprove` / `alwaysDeny` / gated callbacks — fail-closed by default), and side-effect-free sequenced echo (`SEQ:<n>:<payload>` -> `ACK:<n>:<payload>`).
- **Scenarios verified (`8/8`, `host_residual=0/0`, zero SDK budget leaks)**:
  - **S1 (minimal closed loop)**: default pairing closed (`ProtocolMismatch` on `ark-pair/v1`; `ark/v1` denied with 0 server handler entries/echoes); opening invitation + scanning `PeerAddress` alone grants no execution; fresh-challenge pairing + approval closes pairing connection & unregisters `ark-pair/v1`; fresh `ark/v1` succeeds; rebuilt client `Endpoint` with same long-term `Identity` reconnects without the old invitation.
  - **S2 (negatives, replay & sibling continuity)**: wrong token, corrupted challenge, spoofed self-reported `PeerId`, expired invitation, user denial, and replaying a spent token (while closed or after reopening a new invitation) all fail with 0 unauthorized handler entries, while a sibling approved device's `ark/v1` stream stays byte-continuous across every open, close, and reopen cycle.
  - **S3 (concurrent invitation contention)**: 3 rounds of 2 distinct devices racing a single-use invitation simultaneously -> strictly 1 approval per round; winner executes on `ark/v1`, loser is blocked (`0` unauthorized handler entries).
  - **S4 (active teardown & late admission fencing)**: closing an invitation actively cancels and closes already-delivered pairing connections blocked in approval; a stale `admission_fn` blocked during `closeInvitation()` + immediate `openInvitation()` is fenced by SDK ALPN generation and cannot publish onto the new invitation, while a fresh client succeeds and sibling `ark/v1` stays continuous.
  - **S5 (device `revokePeer` vs invitation close & same-identity re-pairing)**: closing an invitation never disrupts approved devices; `revokeDevice` blocks existing streams, fresh tickets, and both ALPNs on the primary Service `Endpoint` while sibling `dev_s` stays uninterrupted; re-pairing the revoked `PeerId` runs on a **short-lived separate pairing `Endpoint` reusing Host's `Identity`** (controlled loopback direct, registers ONLY `ark-pair/v1`, never touches Relay listeners), proving `host` keeps `dev_a` revoked throughout the in-progress re-pairing handshake (zero premature execution window), denied re-pairing keeps `host` revoked, and only after fresh Host approval does `host` explicitly commit `enrollPeer(dev_a, &.{})` before publishing application approval, restoring `ark/v1` execution (including after rebuilding `dev_a`).
  - **S6 (capacity, late post-TTL approval & delayed `PAIR_ACK` reopen isolation)**: full approved table (`16/16`) fails closed (`PAIR_DENY:capacity_full`) without sending `PAIR_APPROVED` or disrupting existing devices; late approval returning `.approve` after TTL expiry (checked under mutex) fails closed; delayed `PAIR_ACK` from an old approved invitation never unregisters a newly reopened invitation generation.
  - **S7 (target-bound re-pairing failure isolation & atomic commit-point races)**: all trust mutations (`revokeDevice`, normal pairing approval commit, and `commitRepairApproval`) serialize through a single primary-Host commit lock with globally acyclic lock order `trust_commit_mu -> self.mu -> repair_ep.mu`, never holding `self.mu` or `repair_ep.mu` across SDK `enrollPeer`/`revokePeer` calls. Each `ShortLivedRepairEndpoint` binds explicitly at issuance to ONE revoked, currently-unapproved `target_peer` and its Host-fixture `issued_revoke_gen`; admission, claim, and final commit verify the transport-authenticated `PeerId` (never self-reported wire identity) and revocation generation so non-target peers cannot consume the invitation, write approval, or trigger rollback, and a newer revocation invalidates older repair tickets. Final publication re-reads monotonic clock, cancel token, target revocation generation, and invitation/approval state while holding both `self.mu` and `repair_ep.mu` simultaneously and atomically commits both `self.approved` and `invite.state = .approved` in the same critical section (with `stopAndDeinit` cancelling under the same `repair_ep.mu` and rollback errors propagated rather than swallowed). Verifies: (A) re-pairing against a 16/16 full approved table fails closed without leaking `self.mu` or disrupting sibling streams; (B) simulated `enrollPeer` failure (`inject_enroll_fail`, distinct from real SDK allocator OOM verified in `src/endpoint.zig`) leaves zero half-approval and keeps primary `ark/v1` blocked; (C) concurrent `revokeDevice` after `approve_fn` returned `.approve` (paused at primary commit point) fails closed (`revoked`); (D) pre-commit TTL expiry and cancellation during re-pairing fail closed; (E) normal pairing concurrent `revokeDevice` after `.approve` leaves zero stale approval; (G) post-`enrollPeer` TTL expiry, concurrent `stopAndDeinit` close/cancel, simulated rollback error propagation (`inject_rollback_fail`, distinct from real SDK OOM), and already-approved sibling rejection without revoking existing approval; (H) target-bound negatives: never-enrolled `fresh_cli` (with valid token, normal and spoofing `dev_a`'s self-reported PeerId) and another revoked peer `dev_c` (with valid token) are both denied without consuming the invitation or last slot, original bound target `dev_a` succeeds on that same unconsumed invitation, and a newer `revokeDevice(dev_a)` invalidates an older repair ticket; and (F) clean recovery on a fresh ticket issued at the latest revocation generation.
  - **S8 (full revocation history)**: fill all 64 application history slots, then revoke a device with an active execution stream. The fixture removes approval and invokes SDK revocation even when recording the new recovery generation fails. It reports `TooManyRevokedPeers`, confirms the old connection is closed and rejects fresh execution. The missing record cannot be used to issue a recovery invitation. This tests a bounded in-memory fixture, not durable application storage.

Explicit boundaries: controlled loopback (`127.0.0.1`) on macOS arm64 only; Stage 6C strict network/interface policy enforcement, Stage 6D dynamic Relay / UDP-blocked re-pairing, real LAN/VPN/WAN, non-macOS hosts, and Ark business logic remain outside Stage 6B.
