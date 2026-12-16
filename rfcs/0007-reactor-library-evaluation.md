# RFC-0007 — Library choices for the endpoint reactor

**Status** — Research note, 2026-12-15. This report proposes experiments. It changes no dependencies, wire formats or public guarantees.

## Decision in brief

Keep the native wait backend, OpenSSL QUIC, optional libjuice and the existing WebSocket implementation for the next integration milestone. Test **libuv** first if platform maintenance or Windows support becomes the limiting factor. Evaluate **Sans-I/O ICE** first if socket ownership prevents enforcing local network policy. Use **ngtcp2** as a QUIC comparison only after measuring a specific limitation in the current transport.

The key constraint from [RFC-0006](0006-endpoint-reactor.md) is one owner for each endpoint's mutable transport state. A fast wake primitive helps only if an application can also cancel work, recover stream credit and close handles under load. Replacing all three layers at once would make regressions difficult to attribute.

## What an event backend must do

A terminal and a file transfer can use hundreds of streams while sharing a handful of sockets. The current wait set has room for eight sockets plus a control signal. Evaluate the cost of waking a small set and processing a fair batch before optimizing for large descriptor counts.

| Candidate | What fits | What still needs proof |
| --- | --- | --- |
| Native wait backend | Already integrates with the endpoint's wake, deadline and budget accounting. No additional dependency. | Race-free close, fair dispatch and platform-specific error handling remain our responsibility. |
| [libxev](https://github.com/mitchellh/libxev) (MIT) | Zig implementation with caller-owned completion storage. The C async API built with our Zig compiler. | The upstream interface does not directly implement Zig's standard I/O runtime. Verify UDP cancellation, completion lifetimes and Windows behavior on pinned builds. |
| [libuv](https://github.com/libuv/libuv) (MIT) | A [single-threaded network loop](https://docs.libuv.org/en/v1.x/design.html) with kqueue, epoll and IOCP. Best candidate for reducing platform-specific maintenance. | Async notifications [can coalesce](https://docs.libuv.org/en/v1.x/async.html). Keep work in a bounded queue and verify handle closure, callback barriers and allocation accounting. |

The installed Zig 0.17.1 standard library selects Dispatch on macOS. Some batched network operations in that implementation are unfinished. Test the exact operations required before adopting a standard-library-only backend. This observation is specific to the inspected toolchain.

## A controlled wake-up measurement

**Question.** How long does a single notification from another thread take to reach the receiving loop?

**Environment.** Apple M4, macOS 27.2 arm64, Zig 0.17.1, Apple Clang 21.0.0. The native primitive was taken from Octoii Net revision `4a28257`. The alternatives were libxev revision `451a2bc03644c2b70fb28a808313d12989bfa8e3` and libuv 1.53.0. The native and libxev adapters used Zig ReleaseFast. The common C driver used Clang -O2 and the libuv archive used Clang -O3.

**Method.** One producer waits for the preceding acknowledgment, sleeps for approximately 1 ms, records a monotonic raw timestamp and signals the loop. The receiver records elapsed time at callback entry or immediately after the native wait returns. The native wait has only its control descriptor. Each process discards 200 warm-up notifications and records 1,000 more. Run three rounds in rotating order, with one process at a time. All nine processes completed. The 10-second watchdog never fired.

| Backend | Median p50 (µs) | Median p95 (µs) | Median p99 (µs) | Worst observed (µs) |
| --- | ---: | ---: | ---: | ---: |
| Native | 13.62 | 27.92 | 54.71 | 3,816.58 |
| libxev | 13.00 | 25.04 | 54.50 | 343.58 |
| libuv | 8.96 | 17.96 | 64.21 | 4,273.83 |

Each percentile column gives the median of three per-process nearest-rank percentiles. The last column reports the largest individual sample. The following table preserves the run summaries in execution order. All times are microseconds.

| Round | Backend | p50 | p95 | p99 | Max |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | Native | 13.25 | 32.88 | 92.58 | 3,816.58 |
| 1 | libxev | 13.00 | 27.42 | 54.50 | 321.71 |
| 1 | libuv | 8.96 | 17.96 | 28.46 | 358.79 |
| 2 | libuv | 8.38 | 17.12 | 64.58 | 4,273.83 |
| 2 | Native | 13.62 | 27.92 | 54.71 | 187.54 |
| 2 | libxev | 12.33 | 23.79 | 46.79 | 343.58 |
| 3 | libxev | 13.62 | 25.04 | 59.54 | 271.50 |
| 3 | libuv | 9.92 | 19.50 | 64.21 | 360.75 |
| 3 | Native | 13.79 | 26.75 | 50.12 | 272.75 |

libuv saved about 4.7 µs at the median in this setup. Its p99 varied substantially. Three runs cannot distinguish scheduler noise from a backend effect. The producer allowed only one notification in flight, so the test does not exercise coalescing under contention. It also excludes sockets carrying application traffic, QUIC handshakes, idle power and shutdown races. Do not extrapolate these numbers to terminal RTT or other platforms.

## Protocol ownership

Keep protocol decisions separate from socket access where practical. The reactor provides time and incoming packets. A protocol component reports outgoing work, state transitions and its next deadline. A local policy check can then run before the socket sends a packet. This separation also lets tests advance time without sleeping. [Quinn-proto](https://docs.rs/quinn-proto/latest/quinn_proto/) demonstrates this design for QUIC.

### QUIC and TLS

[OpenSSL QUIC](https://docs.openssl.org/3.6/man7/openssl-quic/) supports an application-managed event loop. Recompute I/O interest and deadlines after advancing protocol state. Retaining OpenSSL preserves the existing peer verification and authenticated path checks while the runtime changes.

[ngtcp2](https://nghttp2.org/ngtcp2/programmers-guide.html) (MIT) exposes packet processing, expiry and pacing to the application. We built ngtcp2 1.26.0 and its OpenSSL adapter as static libraries on the M4. A C probe linked against OpenSSL 3.6.3, reported the expected ngtcp2 version and returned zero from crypto initialization. No handshake or stream transfer was tested. The upstream guide marks OpenSSL integration experimental. The [stream write contract](https://nghttp2.org/ngtcp2/ngtcp2_conn_writev_stream.html) also requires retaining submitted bytes until acknowledgment or release. Measure retained memory under loss before attributing any advantage to fewer copies.

Other options received a source and documentation review only. [quiche](https://github.com/cloudflare/quiche) provides a C API but brings a Rust build and normally BoringSSL. [picoquic](https://github.com/private-octopus/picoquic) adds a Picotls integration. [MsQuic](https://github.com/microsoft/msquic) manages scheduling and callbacks that would need explicit coordination with endpoint ownership. None has yet demonstrated a benefit that warrants migrating the existing identity and Relay contracts.

### ICE

[libjuice](https://github.com/paullouisageneau/libjuice) 1.7.6 (MPL-2.0) manages its own sockets. Its poll mode starts a worker for a connection registry. A single Net reactor therefore does not imply one OS thread. Measure incremental cost across peers before blaming ICE for aggregate process CPU.

#### E3 measurement: unmodified libjuice 1.7.6 vs. minimal external-I/O C boundary

**Environment and method.** Measured on macOS 27.2 arm64 (Apple Clang 21.0.0) using the pinned libjuice 1.7.6 release archive (SHA-256 `eeff67ebd5c163e219d93dc1957ec0c60bf9d9e3df5fcf4e7560fdd71d4db062`) strictly over IPv4 loopback (`127.0.0.1`). Remote peers, a local RFC 5389 STUN responder, and a forbidden-egress UDP trap socket ran in a separate child process so every measured OS metric (resident memory, descriptors, OS threads, CPU microseconds, Mach task context switches, and interrupt wakeups) belongs solely to the measured local endpoint. Each run separated pre-agent baseline, candidate gathering (with numeric loopback STUN on peer 0), connectivity and bidirectional echo verification, a 6,500 ms steady-state idle window spanning RFC 7675 consent-freshness timers (4–6 s), and teardown cleanup. An isolated prototype added an external-I/O concurrency mode (~42 added lines across four upstream files and ~204 lines for the external backend, zero changes to ICE/STUN protocol logic) driven by a single host `poll` loop and interoperated cross-process against unmodified libjuice 1.7.6 in both controlling and controlled roles.

| Variant & role | Peers | Active threads | Active FDs | Steady RSS / peer (KiB) | 6.5 s idle CPU u/s (µs) | 6.5 s idle csw / irq wakes | Idle consent tx/rx | Forbidden trap rx | Non-loopback host cands |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Unmodified (`poll`) | 1 | +1 | +3 (1 UDP + 2 pipe) | 272.0 | 103 / 374 | 4 / 2 | n/a (internal) | **1** (escaped) | **3** (wildcard bind) |
| Unmodified (`poll`) | 8 | +1 | +10 (8 UDP + 2 pipe) | 136.0 | 686 / 2,415 | 25 / 9 | n/a (internal) | — | — |
| Unmodified (`poll`) | 32 | +1 | +34 (32 UDP + 2 pipe) | 87.5 | 2,771 / 10,836 | 113 / 44 | n/a (internal) | — | — |
| Unmodified (`thread`) | 1 | +1 | +1 (1 UDP) | 512.0 | 72 / 239 | 4 / 2 | n/a (internal) | — | — |
| Unmodified (`thread`) | 8 | +8 | +8 (8 UDP) | 158.0 | 665 / 2,365 | 31 / 15 | n/a (internal) | — | — |
| Unmodified (`thread`) | 32 | +32 | +32 (32 UDP) | 115.5 | 1,916 / 6,452 | 113 / 44 | n/a (internal) | — | — |
| External-I/O C proto (controlling) | 1 | **+0** | +1 (host UDP) | 288.0 | 103 / 336 | 6 / 2 | 2 / 2 (4 poll turns) | **0** (1 blocked) | **0** (host-supplied) |
| External-I/O C proto (controlled) | 1 | **+0** | +1 (host UDP) | 288.0 | 105 / 377 | 4 / 2 | 2 / 2 (4 poll turns) | **0** (1 blocked) | **0** (host-supplied) |
| External-I/O C proto (controlling) | 8 | **+0** | +8 (host UDP) | 122.0 | 528 / 1,477 | 24 / 9 | 16 / 16 (25 turns) | — | **0** |
| External-I/O C proto (controlled) | 8 | **+0** | +8 (host UDP) | 122.0 | 624 / 1,992 | 25 / 9 | 16 / 16 (25 turns) | — | **0** |
| External-I/O C proto (controlling) | 32 | **+0** | +32 (host UDP) | 81.5 | 4,048 / 9,675 | 96 / 30 | 64 / 64 (94 turns) | — | **0** |

All configurations returned threads and descriptors cleanly to baseline after teardown (`post_delta = 0`), gathered a server-reflexive candidate (`srflx = 1`) through the loopback STUN responder, and passed byte-for-byte bidirectional echo across every peer.

**Controllable vs. uncontrollable boundary and gap to true Sans-I/O.** The external-I/O boundary eliminates all libjuice background threads, internal interrupt pipes, internal UDP sockets, and implicit host interface enumeration, and places a host policy gate directly in front of every outbound STUN and data datagram (`trap_rx = 0`). It is **not** yet full Sans-I/O: libjuice still reads the OS monotonic clock internally, allocates per-agent state (~81–88 KiB/peer at 32 peers) directly from the C heap outside Net's `BudgetTracker`, draws transaction randomness from its own PRNG, and would spawn a resolver thread if ever given a non-numeric STUN/TURN hostname (so Net must continue rejecting non-numeric server hostnames). ICE-TCP remains disabled.

**Uncovered scope.** These measurements cover macOS arm64 IPv4 loopback only; they do not validate Linux, Windows, iOS, Android, IPv6 dual-stack ICE, OS-level interface pinning under disappearing interfaces, VPN tunnels, cellular handovers, or CGNAT traversal.

**Comparison and recommendation.**

| Option | Benefit | Cost and risk | Recommendation |
| --- | --- | --- | --- |
| **Keep unmodified libjuice 1.7.6** | Zero patch burden, proven RFC 8445/7675 interop, low idle overhead (+1 thread, ~88 KiB/peer at 32 peers). | Cannot prevent pre-selection STUN egress (`trap_rx = 1`) or internal socket ownership; wildcard bind discloses host interfaces. | **Retain as the current opt-in default** for supported configurations; reject strict egress / strict interface policy claims when unmodified libjuice is active. |
| **Minimal external-I/O C adapter** | Eliminates libjuice threads/pipes/sockets, enforces pre-egress policy (`trap_rx = 0`) and host candidate control (`nonloop = 0`) with ~42 upstream lines and zero protocol changes; proven dual-role interop with unmodified libjuice. | Small upstream patch to maintain unless accepted upstream; internal clock/heap/PRNG remain outside Net's virtual-clock replay. | **Preferred path when E2 strict ICE egress/interface enforcement is required.** Explore upstreaming the external-I/O mode before committing to a permanent fork; do not switch the default backend yet. |
| **Narrow-scope Zig ICE rewrite** | Full Sans-I/O (explicit clock, PRNG, `BudgetTracker` accounting) and zero C ICE dependency. | High implementation and interop surface (~4,000+ lines of STUN/ICE state, nomination, role conflicts, consent freshness, restart). | **Defer.** Revisit only if upstream rejects external-I/O and patch maintenance becomes untenable, or if virtual-clock ICE replay becomes a hard requirement. |

The Rust [is 0.12.1 ICE agent](https://docs.rs/is/0.12.1/is/) (MIT OR Apache-2.0) exposes packet input, outbound STUN, timeout and nomination events. That could let Net check every outbound candidate pair and own the UDP socket. **Address discovery is external.** The application must still gather local and mapped addresses and supply any required STUN or TURN integration. The crate manifest requires Rust 1.89 or newer. This host had no Rust toolchain, so this assessment covers source and API only.

### WebSocket

[Wslay](https://github.com/tatsuhiro-t/wslay) (MIT) can parse and emit WebSocket frames under an external event loop. It would still leave TLS, the HTTP upgrade, Relay authorization, queue budgets and reconnect generations to Net. Revisit it if frame handling becomes a significant maintenance burden.

## Next experiments and adoption criteria

1. **Exercise the same host workload.** Run direct UDP echo during a sustained bulk transfer. Include simultaneous wake producers, an earlier timer inserted during sleep, a full event queue, and close during pending I/O. Record p99, timeouts, CPU, wake causes, live memory, descriptors and thread counts. Repeat on macOS and Linux, then check Windows on a real runner.
2. **Prove ownership before optimizing throughput.** A canceled operation must settle once. Revocation must stop delivery from buffered data. No late callback may touch a reused handle. A stalled flow must leave unrelated eligible work able to progress.
3. **Measure one change at a time.** For QUIC, require matching identity checks, bidirectional half-close, loss recovery and continuity through direct-to-Relay transitions. For ICE, test policy enforcement at actual egress. Keep simulation and physical network results separate.
4. **Choose one default.** A backend replacement must improve a measured bottleneck or remove substantial platform code while preserving the above behavior. Keep experimental adapters outside the public API.
