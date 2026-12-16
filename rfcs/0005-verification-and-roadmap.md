# RFC-0005: Verification Methodology, Release Hygiene, and Evolution Roadmap

- **RFC**: 0005
- **Status**: Living (Informational)
- **Applies To**: Verification discipline, pinned toolchains, release packaging invariants, and planned capability gates

---

## 1. Verification and Measurement Discipline

Octoii Net treats correctness claims and performance measurements as bounded evidence rather than broad extrapolations:

1. **Distinguish simulated tests from real transport runs.** Unit tests and deterministic fault injections validate state machines (revocation tombstones, OOM failure paths, budget ceilings, ALPN generation fencing). Real QUIC, standalone `octoii-relay`, opt-in `libjuice` ICE, and user-space UDP impairment runs validate live transport behavior.
2. **Never count local write acceptance as remote delivery.** Latency and isolation measurements verify actual peer receipt and byte-for-byte payload integrity, distinguishing uncommitted writes, locally queued bytes, and remotely delivered bytes.
3. **Measure true overlap under contention.** Interactive latency percentiles (`p50`/`p95`/`p99`/`max`) under bulk load only count echo samples whose entire request-response round trip overlaps active server-observed bulk transfer progress—never idle tail samples after the bulk writer finishes.
4. **State platform coverage honestly.** Passing tests on macOS or inside an isolated ARM64 Linux virtual machine proves behavior on those exact environments; it does not claim bare-metal Linux x86_64 or Windows validation without executing on those targets.

---

## 2. Pinned Toolchain and Dependency Baseline

External build and verification dependencies are pinned to exact versions and SHA-256 digests so local runs, Linux guest runs, and release checks cannot drift silently:

| Component | Requirement / Pinned Version | Notes |
| --- | --- | --- |
| **Zig** | Minimum `0.17.0`, tested `0.17.1` | Core SDK build and test toolchain. |
| **OpenSSL** | `3.5+` QUIC server support; pinned `3.6.3` | SHA-256 `243a86649cf6f23eeb6a2ff2456e09e5d77dd9018a54d3d96b0c6bdd6ba6c7f1`. |
| **Go** | Minimum `1.26` | Standalone `octoii-relay` binary and race-detector test suite (`CGO_ENABLED=0`). |
| **`libjuice` (Optional)** | Pinned `1.7.6` | SHA-256 `eeff67ebd5c163e219d93dc1957ec0c60bf9d9e3df5fcf4e7560fdd71d4db062`. Unused in default builds. |

---

## 3. Standard Verification Targets

All core and scenario suites are exposed as path-free build targets:

| Command | Scope |
| --- | --- |
| `zig build test --summary all` | Unit and loopback acceptance suite (default zero-ICE build; add `-Dlibjuice-prefix=<prefix>` to include ICE suites). |
| `zig build check` | Compile-and-link check for tests without execution (useful for cross-compile verification). |
| `zig build exp-topology` | Single-connection vs. separate bulk-connection isolation on the same peer and ALPN. |
| `zig build exp-impairment` | Controlled user-space UDP impairment suite (latency, loss, rate/MTU caps, stalled bulk reader) comparing single vs. separate connections. |
| `zig build exp-relay-switch` | Live QUIC stream continuity across direct UDP and standalone loopback WSS Relay routes. |
| `zig build exp-relay-recovery` | Relay restart, WSS generation fencing, fresh admission, and existing direct continuity. |
| `zig build exp-auto-path` | Authenticated 1,200 B UDP direct path promotion, fallback, and recovery on a live QUIC stream. |
| `zig build exp-relay-mesh` | Three-peer concurrent Relay mesh, mixed direct/relay routes, and revocation isolation. |
| `zig build exp-relay-topology` | Same-peer, same-ALPN primary + bulk connections across Relay, path switching, and revocation. |
| `zig build exp-multi-process` | Multi-process shared-identity (`octoii-relay.v1`) listener + ephemeral dialers E2E suite. |
| `zig build exp-multi-process-impair -Dlibjuice-prefix=<prefix>` | Multi-process `octoii-relay.v1` impairment, quota rejection, and concurrent stress suite. |
| `zig build exp-pairing-isolation` | Dual-ALPN first-pairing, invitation closure, and target-bound same-identity re-pairing isolation suite. |
| `zig build exp-host-loop` | Independent `kqueue`/`epoll` external consumer proving `HostWaker`, budgeted `drainEvents`, reliable rearm, and S2.1 capacity isolation. |
| `zig build exp-sim` | Deterministic virtual-clock simulation and bit-identical SHA-256 replay of production recovery, probing, framing, and S2.1 capacity/cancel/revoke logic across 30 virtual days with independent audit observers, non-zero defense coverage checks, and zero sockets or wall-clock sleeps (supports `-Dsim-seed`, `-Dsim-days`, `-Dsim-scenario`). |
| `go test -race` | Standalone Go Relay protocol, quota, return-route authorization, and race-detector suite (run from the Relay Go module directory). |

### Release Packaging and Hygiene Invariants

Release verification builds both the Zig SDK source package and the `octoii-relay` binary twice from a clean commit snapshot and enforces:

- **Reproducibility**: Both SDK tarball builds and both Relay binary builds must match byte-for-byte by SHA-256 digest and Zig package hash.
- **Package completeness and hygiene**: The packaged Zig archive must include the SDK build metadata, SDK sources, `README.md`, `ROADMAP.md`, all RFC documents, and [LICENSE](../LICENSE), and must strictly exclude test suites, experiments, Relay sources, VCS metadata, private keys/certificates, symlinks, path traversals, and host-specific filesystem paths.
- **External consumer validation**: An out-of-tree Zig consumer project must compile and execute against the extracted package archive in both dynamic default (zero-ICE) and static builds.
- **Relay TLS smoke check**: The compiled `octoii-relay` binary must serve TLS 1.3 with verified certificate/hostname matching and terminate cleanly on `SIGINT`.
- **Integrity vs. provenance**: Release checksums (`SHA256SUMS`) and manifests verify artifact integrity and build reproducibility; they do **not** establish cryptographic publisher provenance on their own.

---

## 4. Evolution Roadmap and Acceptance Gates

The following criteria cover the implemented event loop and proposed networking features.

### 4.1 Single-Loop Non-Blocking Event-Loop Integration (**Implemented in 0.2.0**)

- **Specification**: See [RFC-0006](0006-endpoint-reactor.md) for the per-Endpoint single-Reactor design, callback isolation, non-blocking cancellation, and quantitative acceptance gates.
- **Goal**: Replace fixed-interval polling wakes with a unified per-Endpoint Reactor using exact-deadline event-driven scheduling and non-blocking host wake handoffs so idle endpoints consume negligible CPU while preserving tail latency and thread safety.
- **Acceptance Gates**:
  - Separate accounting for scheduled turns, real timer expirations, spurious wakeups, and host wake signals across long idle windows spanning Relay keepalive intervals.
  - Exact nearest-deadline calculation covering both primary listeners and dynamic `octoii-relay.v1` ephemeral routes.
  - Non-blocking lock-contention regressions proving wake signaling never deadlocks or loses notifications.
  - Bounded pooled buffering (no large per-watch fixed allocations) properly accounted inside `Limits`.
  - Reliable terminal results for asynchronous revocation requests without weakening existing `revokePeer` guarantees.

### 4.2 Strict Interface / VPN-Aware Binding and UDP-Blocked First Contact (**Planned**)

- **Goal**: Give applications deterministic control over interface selection on multi-homed/VPN hosts and allow initial peer contact when direct UDP is completely blocked from the first packet.
- **Acceptance Gates**:
  - Explicit OS-level interface/bind validation without silent fallback to unintended interfaces.
  - End-to-end verification under simulated UDP-blackhole conditions from cold start through Relay establishment and optional later direct promotion.

### 4.3 Octoii Net Daemon (**Planned**)

- **Goal**: Let applications use authenticated connections and Relay transport through a separate local process. Keep direct library integration available without the daemon.
- **Acceptance Gates**:
  - Strict local IPC authentication and per-client resource isolation.
  - Full preservation of `PeerId` identity visibility, honest failure reporting, and revocation enforcement across the process boundary.

### 4.4 Optional Self-Hosted Control Plane (**Planned**)

- **Goal**: Provide an optional, self-hosted coordination service for device directory metadata, signed `PeerAddress` distribution, Relay assignment, and revocation fan-out.
- **Acceptance Gates**:
  - Strictly advisory security model: compromising the Control Plane must never expose application plaintext, forge a `PeerId`, or bypass local device approval and revocation policies.
  - Zero mandatory runtime dependency for direct or self-hosted Relay users.
