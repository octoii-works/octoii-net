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
| `zig build exp-sim` | Deterministic virtual-clock simulation and bit-identical SHA-256 replay across all six production state-machine scenarios (`30day` recovery, `capacity` S2.1 saturation/cancel/revoke, `dial` racing, `admission-probe` fencing/liveness, `contact-sync` F1 managed contact synchronization, and `invite` F2 single-use invite/repair lifecycle) with independent audit observers, non-zero defense coverage checks, and zero sockets or wall-clock sleeps (supports `-Dsim-seed`, `-Dsim-days`, `-Dsim-scenario`). |
| `zig build exp-relay-policy` | Live `PathPolicy` verification against standalone `octoii-relay`: Relay-only zero-UDP enforcement, OS-level `required_interface` pinning, and negative controls. |
| `zig build exp-relay-managed` | End-to-end public-API verification of F1 Host-managed contact permissions (`octoii-relay-control.v1` + scoped `octoii-relay.v1` dialers) against standalone `octoii-relay`: static-only `UnsupportedCapability` rejection, empty initial listener, contact != ALPN admission, online add/remove with concurrent shared-identity dialers and uninterrupted sibling streams, multi-Host isolation, static `-allow` non-bypass, structured sync rejections, `cancelOp` + reconcile, real Relay restart (gen 1 -> 2 empty reset + zero-admin-edit restore), dialer-before-host `503` recovery window and confirmed-empty `403`, immediate local `submitRevokePeer`, and zero resource leaks. |
| `zig build exp-relay-invite` | End-to-end public-API verification of F2 single-use Relay invitations and targeted revocation repair (`octoii-relay-control.v1` `0x20..0x25` + `X-Octoii-Relay-Invite-Claim`) against standalone `octoii-relay`: static-only `501` rejection, idle invite survival beyond ordinary ephemeral TTL, temporary disk-backed approval fixture fail-closed write/capacity errors, disjoint invite `route_id` isolation before and after `syncRelayContacts`, full Host/Client destroy/rebuild across Relay restarts without reusing invites, multi-Host isolation, 4-way concurrent racing claims, pure single-loop M2 async targeted revocation repair, second-revocation invalidation, quota/TTL/cancel enforcement, and zero resource leaks. |
| `zig build exp-e4-accept` | Standalone public-API Host/Client cross-device acceptance CLI (`gen-id`, `host`, `client`) measuring actual path, cold start, interactive tail latency under active and stalled bulk transfer, cancellation, `networkChanged()`, outage recovery, revocation, forbidden-egress rejection, and resource reclamation. |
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

### 4.2 Strict Local Path Policy and Cross-Device Acceptance (**0.4.0 E2 & E4**)

- **Goal**: Give applications deterministic, fail-closed control over local path selection (`PathPolicy`: `allow_direct`, `allow_relay`, `required_interface`) across direct UDP and Relay TCP/WSS without silent fallback to unintended interfaces, and provide a reproducible standalone Host/Client acceptance procedure across loopback, isolated multi-interface Linux virtual networks, and physical two-device deployments.
- **Implementation & Runtime Boundaries**:
  - **Relay-only zero-UDP mode** (`allow_direct = false, allow_relay = true`) creates no UDP listener or dialer sockets and sends zero UDP/STUN/ICE packets.
  - **OS-level `required_interface` pinning** binds UDP and Relay TCP sockets before packet transmission (`IP_BOUND_IF` / `IPV6_BOUND_IF` plus a non-loopback UDP loopback-shortcut fence on Darwin; `SO_BINDTODEVICE` on Linux, verifying the live bound device and interface index before re-issuing `setsockopt` so unprivileged Linux processes without `CAP_NET_RAW` preserve active pins across `networkChanged()` while still failing closed on disappearance or index change). Unsupported platforms (such as Windows) and incompatible optional ICE configurations fail explicitly with `UnsupportedPathPolicy`.
  - **Worker teardown risk mitigation**: Worker threads that invoke OpenSSL now perform thread-local cleanup on exit as a risk mitigation against an intermittent Linux process-exit teardown fault observed during repeated transient-interface trials; because the underlying race was intermittent, this change is tracked as a mitigation (backed by separated-log exit/crash gates across repeated Linux VM runs) rather than a proven sole root cause.
- **Reproducible Public-API Acceptance Procedure (`zig build exp-e4-accept`)**:
  - Uses only public `octoii_net` symbols (`Identity`, `PeerAddress`, `Endpoint`, `Connection`, `Stream`, `CancelToken`, `PathPolicy`, `BudgetSnapshot`).
  - Generates ephemeral `0600` test identities (`gen-id`), runs `host` with mandatory fail-closed `--allow-peer <64-hex>` admission, and runs `client` in a separate OS process (or on a separate authorized machine) against explicit target addresses/tickets and optional `--iface`, `--relay-only`, `--relay-addr`, `--forbidden-trap`, and `--expect-outage-ms` flags.
  - Measures cold start to first verified reply, active-overlap interactive echo `p50`/`p95`/`p99` (requiring Host-confirmed bulk progress overlap), stalled-bulk-reader echo `p50`/`p95`/`p99`, byte-for-byte bulk integrity and effective throughput, `CancelToken` wake latency, dual-side `networkChanged()` latency, real outage interruption duration (Relay stop/restart or Linux kernel interface deletion/recreation), post-revocation rejection (zero verified replies on existing and fresh dials, Host `post_revoke_admitted = 0`), forbidden-egress live UDP trap count (zero packets after positive self-check drain), and clean teardown (`BudgetSnapshot` counters all zero, file-descriptor delta, peak RSS).

#### Evidence Tier 1: Same-Host Separate Processes (macOS Darwin arm64, Loopback)

Measured with separate Host, Client, and standalone `octoii-relay` processes on macOS arm64 (`ReleaseSafe` and `Debug` both passed all cases with `BudgetSnapshot = 0/0/0/0/0` and `fd_delta = 0`; `ReleaseSafe` figures below; **loopback same-host evidence only, NOT LAN or VPN**):

| Scenario | Path | Cold Start | Active Echo `p50`/`p95`/`p99` (Overlap) | Stalled-Bulk Echo `p50`/`p95`/`p99` | Bulk Verified (Eff. Rate) | Cancel / `networkChanged` | Outage / Revoke / Trap |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Ordinary IPv4 Direct | `direct` | 4.80 ms | 519 / 727 / 790 us (30/30, 1,360 KiB) | 214 / 272 / 272 us | 2.28 MiB (23.04 MiB/s) | 48 us / 218 us | N/A / ok / N/A |
| Ordinary IPv6 Direct | `direct` | 4.26 ms | 396 / 466 / 489 us (30/30, 1,392 KiB) | 180 / 224 / 224 us | 2.66 MiB (25.79 MiB/s) | 17 us / 197 us | N/A / ok / N/A |
| Pinned `lo0` IPv4 Direct | `direct` | 4.87 ms | 478 / 652 / 691 us (30/30, 1,360 KiB) | 183 / 217 / 217 us | 2.30 MiB (24.70 MiB/s) | 12 us / 386 us | N/A / ok / N/A |
| Pinned `lo0` IPv6 Direct | `direct` | 4.16 ms | 704 / 1,071 / 1,215 us (30/30, 1,825 KiB) | 252 / 335 / 335 us | 3.19 MiB (28.74 MiB/s) | 15 us / 304 us | N/A / ok / N/A |
| Relay-only + `lo0` + Relay Restart | `relay` | 5.24 ms | 808 / 1,260 / 1,580 us (25/25, 1,293 KiB) | 377 / 453 / 453 us | 1.93 MiB (19.31 MiB/s) | 32 us / 2,453 us | 342 ms (incl. 200 ms stop) / ok / 0 UDP trap pkts |
| Negative Controls (Darwin) | — | — | Missing iface -> `InterfaceNotFound`; `gif0` vs `lo0` -> blocked, 0 UDP trap pkts; unapproved 3rd peer -> `ConnectionLost` (`admitted=0, denied=1`) | — | — | — | Clean teardown (`fd_delta = 0`, RSS ~7.8–9.9 MiB) |

#### Evidence Tier 2: Isolated Virtual Network (Airgapped ARM64 Linux 6.8 VM, Multi-Interface)

Measured inside an airgapped macOS Virtualization ARM64 Ubuntu 24.04 (Linux 6.8) guest from a pure committed snapshot (`overlay_files = 0`, `ReleaseSafe`, OpenSSL 3.6.3, **NOT bare-metal, NOT x86_64, NOT physical LAN/VPN**). All Host, Client, and `octoii-relay` processes exited cleanly with `BudgetSnapshot = 0/0/0/0/0` and `fd_delta = 0`, alongside packaged `minimal` external consumer PASS and `212/216` (4 skipped) native Linux unit tests PASS:

| Scenario | Path | Cold Start | Active Echo `p50`/`p95`/`p99` (Overlap) | Stalled-Bulk Echo `p50`/`p95`/`p99` | Bulk Verified (Eff. Rate) | Cancel / `networkChanged` | Outage / Revoke / Traps |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Ordinary IPv4 Direct (`lo`) | `direct` | 3.73 ms | 277 / 355 / 360 us (30/30, 1,872 KiB) | 204 / 225 / 225 us | 3.42 MiB (38.45 MiB/s) | 18 us / 205 us | N/A / ok / N/A |
| Ordinary IPv6 Direct (`lo`) | `direct` | 5.99 ms | 454 / 753 / 761 us (30/30, 1,974 KiB) | 302 / 352 / 352 us | 2.53 MiB (26.37 MiB/s) | 196 us / 332 us | N/A / ok / N/A |
| Pinned `lo` IPv4 Direct | `direct` | 5.86 ms | 379 / 522 / 630 us (30/30, 1,840 KiB) | 308 / 347 / 347 us | 3.03 MiB (32.59 MiB/s) | 31 us / 401 us | N/A / ok / N/A |
| Pinned `lo` IPv6 Direct | `direct` | 5.62 ms | 425 / 638 / 851 us (30/30, 1,932 KiB) | 284 / 346 / 346 us | 3.05 MiB (31.09 MiB/s) | 226 us / 395 us | N/A / ok / N/A |
| Relay-only + `lo` + Relay Restart | `relay` | 4.03 ms | 502 / 672 / 749 us (25/25, 1,151 KiB) | 319 / 377 / 377 us | 1.93 MiB (20.52 MiB/s) | 2 us / 516 us | 261 ms (incl. 200 ms stop) / ok / 0 UDP trap pkts |
| Multi-If `octoii0` (`ifindex=2`) IPv4 Direct | `direct` | 3.33 ms | 291 / 468 / 511 us (30/30, 1,812 KiB) | 274 / 549 / 549 us | 2.27 MiB (27.30 MiB/s) | 151 us / 379 us | N/A / ok / `lo` & `octoii1` traps = 0 |
| Multi-If `octoii0` (`ifindex=2`) IPv6 Direct | `direct` | 6.28 ms | 372 / 660 / 707 us (30/30, 1,661 KiB) | 324 / 469 / 469 us | 2.19 MiB (23.78 MiB/s) | 352 us / 352 us | N/A / ok / `lo` & `octoii1` traps = 0 |
| Relay-only + `octoii0` Real Link Deletion (`ifindex 2 -> 4`) | `relay` | 4.16 ms | 450 / 668 / 807 us (25/25, 776 KiB) | 509 / 589 / 589 us | 1.29 MiB (14.70 MiB/s) | 40 us / 624 us | 946 ms (incl. 350 ms link absent) / ok / `lo` & `octoii1` traps = 0 |
| Negative Controls (Linux Multi-If) | — | — | Missing iface -> `InterfaceNotFound`; unapproved 3rd peer -> `ConnectionLost` (`admitted=0, denied=1`); `octoii0` targeting `octoii1` (`203.0.113.1`) + `lo` trap -> blocked, 0 trap pkts | — | — | — | Clean teardown (`fd_delta = 0`, RSS ~9.7–11.8 MiB) |

#### Evidence Tier 3: Physical LAN, Existing VPN, and Two-Device Trials (**Not Yet Executed**)

No second authorized physical host or live VPN tunnel was provisioned in this workspace. Consequently, physical Wi-Fi/Ethernet LAN jitter, real OS sleep/wake suspension, real VPN daemon teardown (e.g. WireGuard / Tailscale / corporate VPN), Windows runtime execution, and bare-metal Linux x86_64 execution remain **unverified** by the tables above.

**Minimal Prerequisites to Execute Physical Two-Device Trials**:
1. **Two authorized machines** (e.g., macOS + Linux or two laptops) on an explicit LAN subnet or existing user-managed VPN, with known static or explicitly inspected interface names and IPv4/IPv6 addresses (no network scanning or broadcast discovery).
2. **Built standalone binaries** on both machines: `zig build exp-e4-accept -Doptimize=ReleaseSafe` (plus standalone `octoii-relay` with a test TLS certificate if testing Relay-only or UDP-blocked paths).
3. **Ephemeral `0600` test identities** generated via `exp-e4-accept gen-id` on each machine, exchanging only the two 64-hex `PeerId` strings and explicit `PeerAddress` ticket out-of-band.
4. **Controlled negative & recovery checks**: run `exp-e4-accept host` with `--allow-peer <client_peer_id>` and optional `--iface <ifname>`, run `exp-e4-accept client` from the second machine (first ordinary reachability, then `--iface <vpn_if>`, then a mismatched `--iface` and `--forbidden-trap` listener on the non-VPN interface), toggle the VPN/link or suspend/resume one device while `--expect-outage-ms` is active, and verify clean zero-leak `HOST_SUMMARY` and `E4_PASS` outputs on both machines.

### 4.3 Host-Managed Relay Contacts and Single-Use Invitations (**0.5.0 F1 & F2 Pre-Release Evidence**)

- **Scope**: Validates Host-managed contact synchronization (`octoii-relay-control.v1` `0x10..0x14`, scoped `octoii-relay.v1` dialers) and single-use first-contact / targeted revocation-repair invitations (`0x20..0x25`, `X-Octoii-Relay-Invite-Claim`, disjoint `bit 63` `route_id` namespace, Host-confirmed route-installation barrier) with a single current v1 contract and zero compatibility layers.
- **Evidence by Environment Boundary**:
  1. **Deterministic Simulation & Local Fixtures (Zero Sockets)**: Six-scenario `exp-sim` virtual-clock replay (`30day`, `capacity`, `dial`, `admission-probe`, `contact-sync`, `invite`) passes with zero invariant violations and bit-identical SHA-256 digests on both macOS arm64 and an isolated ARM64 Linux VM; F2 E2E exercises an isolated temporary file-backed approval fixture (atomic write, fsync, rename, fail-closed write/capacity errors), demonstrating the SDK/application persistence boundary without embedding storage in the SDK.
  2. **Controlled Loopback (macOS Darwin arm64, OpenSSL 3.6.3, Zig 0.17.1)**: Standalone Go `octoii-relay` `go vet` + `go test -race`, default Debug and `ReleaseSafe` + opt-in `libjuice 1.7.6` (`239/239` tests), `exp-relay-managed` (11/11), `exp-relay-invite` (10/10, verified across Debug and 10 consecutive ReleaseSafe runs), `exp-host-loop` (`kqueue`), `exp-relay-policy`, `exp-relay-recovery`, `exp-multi-process` (zero-ICE and +ICE IPv4/IPv6), `exp-multi-process-impair` (+ICE weak-network & concurrent stress), out-of-tree consumers (`minimal`, `contract` zero-ICE negative and +ICE positive controls, `host-loop`), short lifecycle soak (+ICE, zero residual allocations/FDs/threads), and reproducible dual-build release packaging with standalone bundle verification.
  3. **Isolated Virtual Machine (Airgapped ARM64 Ubuntu 24.04 / Linux 6.8, Pure Committed Snapshot, Zero Overlay, 4 vCPUs, Loopback Only)**: Standalone Go `octoii-relay` `go vet` + `go test -race`, `exp-relay-managed` (11/11), `exp-relay-invite` (10/10), `exp-sim` (all 6 scenarios bit-identical to macOS), `exp-host-loop` (`epoll`), native Linux ReleaseSafe unit/acceptance suite (`235/239`, 4 ICE tests skipped in default zero-ICE build), and out-of-tree consumers (`minimal`, `contract` F1/F2, `host-loop` `epoll`) with zero residual processes and zero kernel fault or OOM signatures.
  4. **Explicitly Unverified Boundaries**: Physical two-device LAN, home broadband, cellular, CGNAT, and real VPN deployments; native bare-metal Linux x86_64 execution; Windows runtime execution; iOS/Android power and network transitions; one-hour endurance soak runs; and real Ark application integration (only the isolated temporary approval fixture and public-API harnesses were exercised here).

### 4.4 Admission Origin, Same-Port Direct Repair, and Non-Blocking Observation (**0.6.1 Evidence**)

- **Scope**: Validates immutable `ConnectionOrigin` across `AdmissionInfo` and `Connection.origin()`, pre-callback `AllowedOrigin` enforcement in mixed Direct + managed Relay + F2 invite mode on one Endpoint, same-port local Direct pairing and targeted revocation-repair windows without early enrollment, and bounded lock-free status observation (`tryRelayStatus`, `tryPathStatus`, `statusVersion`, `DrainResult.status_changed`) with coalesced `HostWaker` recheck.
- **Evidence by Environment Boundary**:
  1. **Deterministic Simulation & Local Fixtures (Zero Sockets)**: Six-scenario `exp-sim` virtual-clock replay (extended to exercise the production Direct window state machine alongside `invite_window.Machine`, exact expiry boundaries, second revocation, protocol-generation replacement, and conflict/quota limits) passes with zero invariant violations and bit-identical SHA-256 digests across macOS arm64 and the isolated ARM64 Linux VM. E2E targeted Direct repair uses a temporary disk-backed application state fixture across full Host restarts on the same fixed UDP port, verifying that durable storage and approval remain strictly outside the SDK.
  2. **Controlled Loopback (macOS Darwin arm64, OpenSSL 3.6.3, Zig 0.17.1)**: Standalone Go `octoii-relay` `go vet` + `go test -race`, default Debug (`242/246`, 4 ICE skipped) and `ReleaseSafe` + pinned `libjuice 1.7.6` (`246/246`), `exp-origin-repair` (7/7 covering mixed Direct+Relay+invite, live path switch origin immutability, same-port Direct targeted repair + sibling continuity + restart non-revival, second revocation + Reactor expiry + protocol replacement, Relay-only zero-UDP denial, single-loop `HostWaker` Relay & dual-path observation across Relay restart gen 1->2, and ordinary Direct disconnect with zero automatic replay + fresh re-dial), `exp-relay-managed` (11/11), `exp-relay-invite` (10/10), `exp-relay-policy`, `exp-relay-recovery`, and out-of-tree consumers (`minimal`, `contract` zero-ICE negative and +ICE positive controls, `host-loop` `kqueue`) with zero leaks.
  3. **Isolated Virtual Machine (Airgapped ARM64 Ubuntu 24.04 / Linux 6.8, Pure Committed Snapshot, Zero Overlay, 4 vCPUs, Loopback Only)**: Standalone Go `octoii-relay` `go vet` + `go test -race`, `exp-relay-managed` (11/11), `exp-relay-invite` (10/10), `exp-origin-repair` (7/7), `exp-sim` (all 6 scenarios bit-identical to macOS), `exp-host-loop` (`epoll`), native Linux `ReleaseSafe` unit/acceptance suite (`242/246`, 4 ICE tests skipped in default zero-ICE build), out-of-tree consumers (`minimal`, `contract`, `host-loop` `epoll`), and standalone dual-architecture Linux Relay distribution rehearsal (`CGO_ENABLED=0` 2x reproducible `linux-amd64` cross-build + `linux-arm64` native build, GNU `readelf` static ELF64 checks, strict bundle verification + negatives, native `linux-arm64` TLS 1.3 + mTLS + `-allow` + `-managed-host-file` empty-table startup + `SIGINT`/`SIGTERM` upgrade/rollback restart smoke) with zero residual processes, zero kernel fault/OOM signatures, and clean exit (`OCTOII_VM_EXIT_CODE=0`).
  4. **Explicitly Unverified Boundaries**: Real public VPS deployments and internet firewalls; physical two-device LAN, home broadband, cellular, CGNAT, and real VPN deployments; native bare-metal Linux x86_64 execution (verified separately on Linux x86_64 CI runners, not inside this ARM64 VM); Windows runtime execution; iOS/Android power and network transitions; one-hour endurance soak runs; real Ark application integration; and hosted Cloudflare Workers / Durable Objects (local workerd verification is separate).

### 4.5 Octoii Net Daemon (**Planned**)

- **Goal**: Let applications use authenticated connections and Relay transport through a separate local process. Keep direct library integration available without the daemon.
- **Acceptance Gates**:
  - Strict local IPC authentication and per-client resource isolation.
  - Full preservation of `PeerId` identity visibility, honest failure reporting, and revocation enforcement across the process boundary.

### 4.6 Optional Self-Hosted Control Plane (**Planned**)

- **Goal**: Provide an optional, self-hosted coordination service for device directory metadata, signed `PeerAddress` distribution, Relay assignment, and revocation fan-out.
- **Acceptance Gates**:
  - Strictly advisory security model: compromising the Control Plane must never expose application plaintext, forge a `PeerId`, or bypass local device approval and revocation policies.
  - Zero mandatory runtime dependency for direct or self-hosted Relay users.
