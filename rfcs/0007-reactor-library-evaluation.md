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

The Rust [is 0.12.1 ICE agent](https://docs.rs/is/0.12.1/is/) (MIT OR Apache-2.0) exposes packet input, outbound STUN, timeout and nomination events. That could let Net check every outbound candidate pair and own the UDP socket. **Address discovery is external.** The application must still gather local and mapped addresses and supply any required STUN or TURN integration. The crate manifest requires Rust 1.89 or newer. This host had no Rust toolchain, so this assessment covers source and API only.

Test a small adapter against an unchanged libjuice peer in both roles. Check IPv4 and IPv6, disallowed candidates, selected-pair changes, failed authentication, cancellation and re-negotiation after a network change. Measure wake causes, threads, descriptors and retained bytes at 1, 8 and 32 peers. Require a measurable policy or resource benefit before adding a Rust toolchain and maintaining a C boundary.

### WebSocket

[Wslay](https://github.com/tatsuhiro-t/wslay) (MIT) can parse and emit WebSocket frames under an external event loop. It would still leave TLS, the HTTP upgrade, Relay authorization, queue budgets and reconnect generations to Net. Revisit it if frame handling becomes a significant maintenance burden.

## Next experiments and adoption criteria

1. **Exercise the same host workload.** Run direct UDP echo during a sustained bulk transfer. Include simultaneous wake producers, an earlier timer inserted during sleep, a full event queue, and close during pending I/O. Record p99, timeouts, CPU, wake causes, live memory, descriptors and thread counts. Repeat on macOS and Linux, then check Windows on a real runner.
2. **Prove ownership before optimizing throughput.** A canceled operation must settle once. Revocation must stop delivery from buffered data. No late callback may touch a reused handle. A stalled flow must leave unrelated eligible work able to progress.
3. **Measure one change at a time.** For QUIC, require matching identity checks, bidirectional half-close, loss recovery and continuity through direct-to-Relay transitions. For ICE, test policy enforcement at actual egress. Keep simulation and physical network results separate.
4. **Choose one default.** A backend replacement must improve a measured bottleneck or remove substantial platform code while preserving the above behavior. Keep experimental adapters outside the public API.
