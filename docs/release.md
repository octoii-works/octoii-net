# Release Engineering & Local Delivery Rehearsal (Stage 5D)

This runbook defines the deliverable boundary, single-source toolchain/dependency
pins, reproducible local release rehearsal procedure, and least-privilege CI
acceptance configuration for Octoii Net.

> **Current status**: Rehearsal only (`version = "0.1.0"`). No git tags, remote
> pushes, release uploads, or remote CI executions are performed by these tools.
> **Trust boundary**: `SHA256SUMS` and `manifest.txt` verify artifact **integrity
> and internal consistency only**; they do **not** establish cryptographic origin
> or provenance (no GPG/Sigstore signing or notarization is configured yet).

---

## 1. Deliverable Boundary

Octoii Net produces **two cleanly separated deliverables** from an explicit Git
commit (`git archive <commit>`), never from an uncommitted working tree:

| Deliverable | Artifact Name | Contents & Exclusions | Consumer / Operator Verification |
| --- | --- | --- | --- |
| **Zig SDK Source Package** | `octoii-net-<ver>-<sha>-sdk.tar.gz` | Strictly the `build.zig.zon` `.paths` set resolved by Zig's own `zig fetch --debug-hash`: `build.zig`, `build.zig.zon`, `src/**`, `docs/api.md`, `LICENSE`, `README.md` (20 files at `ea9ced8`). Explicitly excludes `tests/`, `experiments/`, `relay/`, `docs/rfcs/`, `docs/adr/`, `.github/`, `.git/`, private keys (`*.key`/`*.pem`), and build-host paths. | Two independent deterministic builds verified for identical file list, `zig fetch` package hash, and tarball SHA-256; pre-extraction safe tarball inspection (single root dir, regular files only, no symlinks/links/traversal); extracted outside the repo and verified with both `minimal.zig` and `contract.zig` (default zero-ICE and optional `--libjuice-prefix`). |
| **Standalone Go Relay** | `octoii-relay-<ver>-<sha>-<goos>-<goarch>` | Self-contained `CGO_ENABLED=0` binary built from committed `relay/` (`-trimpath -buildvcs=false -ldflags="-s -w"`). | `go mod verify`, `go vet ./...`, `go test -race -count=1 ./...`, two independent builds in clean temp trees asserting exact SHA-256 equality (**fails non-zero on mismatch**), and a built-binary TLS 1.3 + hostname/CA verification + wrong-hostname rejection + bounded 5s `SIGINT` shutdown smoke test. |

Companion verification files emitted alongside the deliverables (always outside
the Git checkout; `--out` refuses to write inside the repo or into any existing
non-empty directory so unrelated files and stale artifacts cannot mix):
- `manifest.txt`: unique required key-value metadata (commit SHA, `short_sha`,
  commit epoch, version, Zig/Go min & build versions, **pinned source-build
  inputs** vs **actual host consumer dependencies**, `sdk_tarball` + SHA-256 +
  `sdk_zig_hash` + `sdk_reproducible`, `relay_included` + `relay_binary` +
  SHA-256 + `relay_reproducible`) plus sorted `sdk_files`.
- `SHA256SUMS`: exact SHA-256 coverage of **every** emitted artifact **and**
  `manifest.txt` itself (strictly no missing entries, no duplicates, no extras,
  no nested/traversal paths).

---

## 2. Single-Source Toolchain & Dependency Pins (Pinned Source vs Host Runtime)

All pinned versions and upstream source SHA-256 checksums live in one
POSIX-compatible file, [`experiments/release/deps.env`](../experiments/release/deps.env),
which is sourced across all `experiments/**/*.sh` scripts (zero hardcoded
`libjuice-1.7.6` paths remain) and `.github/workflows/ci.yml`:

| Component | Pin / Constraint | Role (Pinned Source vs Host Runtime) |
| --- | --- | --- |
| Zig | `>= 0.17.0` (tested `0.17.1`) | Cross-checked against `build.zig.zon` `.minimum_zig_version` |
| Go | `>= 1.26` (tested `go1.27.3`) | Cross-checked against `relay/go.mod` (`go 1.26`) + `relay/go.sum` (`go mod verify`) |
| OpenSSL | `3.6.3` (`sha256: 243a86649cf6f23eeb6a2ff2456e09e5d77dd9018a54d3d96b0c6bdd6ba6c7f1`) | **Pinned source-build input** for `static.sh` / `build_cross_deps.sh`. Local consumer checks record the **actual host OpenSSL** used in `manifest.txt` (`host_openssl_info`, e.g. `homebrew-auto(OpenSSL 3.6.3 ...)` or `explicit-prefix(...)`). |
| `libjuice` (opt-in ICE) | `1.7.6` (`sha256: eeff67ebd5c163e219d93dc1957ec0c60bf9d9e3df5fcf4e7560fdd71d4db062`) | **Pinned source-build input** for `upstream.sh` / `build_cross_deps.sh`. `manifest.txt` records `consumer_libjuice_mode` (`disabled` vs `explicit-prefix`) separately from the source pin. |

`rehearsal.sh` fails immediately if `build.zig.zon` or `relay/go.mod` drifts
from `experiments/release/deps.env`.

---

## 3. Relay Verification Hierarchy

1. **Protocol, mTLS, allowlist & WebSocket unit/race tests**: `cd relay && go test -race -count=1 ./...` (covers Ed25519 self-signed leaf verification, allowlist enforcement, draft1 framing, rate/queue bounds, concurrent lifecycle).
2. **End-to-end Zig SDK <-> standalone Go Relay tests**: `zig build exp-relay-switch` / `experiments/soak/run.sh` (covers real Zig SDK mTLS registration, WSS forwarding, QUIC streams, disconnect/recovery).
3. **Built release-binary smoke test (`rehearsal.sh`)**: executes the exact emitted `octoii-relay-...` binary on `127.0.0.1`, verifies a real TLS 1.3 handshake with CA + IP SAN hostname verification (`check_hostname=True`), confirms active HTTP 4xx rejection without client cert/WS upgrade over verified TLS, confirms wrong-hostname (`wrong.example.invalid`) is rejected with `SSLCertVerificationError`, and asserts clean exit within a bounded 5s `SIGINT` window (no `SIGKILL`, zero orphan).

---

## 4. Local Release Rehearsal Commands

```sh
# Full local rehearsal from HEAD (SDK 2x repro + Relay tests/2x repro/TLS smoke +
# outside-repo minimal & contract checks + 9 negative integrity/hygiene checks)
bash experiments/release/rehearsal.sh

# Keep emitted bundle in an explicit empty/new directory OUTSIDE the repository
bash experiments/release/rehearsal.sh --ref HEAD --out /tmp/octoii-release-rehearsal

# Also verify ICE-enabled public API contract against the packaged SDK tarball
bash experiments/release/rehearsal.sh --libjuice-prefix /path/to/libjuice-1.7.6

# Independently verify an existing bundle directory (optionally pinning expected --ref commit)
bash experiments/release/rehearsal.sh --verify-bundle /tmp/octoii-release-rehearsal --ref HEAD
```

---

## 5. Measured Local Rehearsal Evidence

Recorded locally on macOS 27.2 arm64 (`Darwin 27.2.0`), Zig `0.17.1`, Go
`go1.27.3`, OpenSSL `3.6.3`, pinned `libjuice` `1.7.6`, against commit
`ea9ced883022b9a1ac70e2a292d4f7a340689843` (`ea9ced8`, `version = "0.1.0"`):

| Check | Status | Measured Evidence |
| --- | --- | --- |
| Pin & metadata consistency | **PASS (local)** | `build.zig.zon` (`0.1.0`, `minimum_zig_version = 0.17.0`) and `relay/go.mod` (`go 1.26`) match `deps.env`; `go mod verify` passed; zero hardcoded `libjuice-1.7.6` paths across `experiments/**/*.sh`. |
| Zig SDK 2x source packaging | **PASS (local)** | `octoii-net-0.1.0-ea9ced8-sdk.tar.gz` (`20` files, includes `docs/api.md` and `LICENSE`, excludes `tests/`/`experiments/`/`relay/`/`docs/rfcs/`/`docs/adr/`/`.github/`). Two independent builds matched bit-for-bit (`EXACT_MATCH`): `zig_hash = octoii_net-0.1.0-_9nFPYu5CAA-mkvXYTkn0WC5dM31KHT5fW9ujzyK6UKU`, `sha256 = c5f53d4a2c7e9c917acfb740c094767417d522d9c0d5b8b150298537a987d330`. |
| Standalone Go Relay build, tests & 2x repro | **PASS (local)** | `go vet ./...` clean; `go test -race -count=1 ./...` passed; TLS 1.3 + IP SAN hostname + wrong-hostname negative + bounded 5s `SIGINT` smoke passed. Two independent `CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags="-s -w"` builds of `octoii-relay-0.1.0-ea9ced8-darwin-arm64` matched bit-for-bit (`EXACT_MATCH`, `sha256 = 166e112b9015520c6aead429e8f7b41dd39b63371870f948682b70cd521dc0fa`). |
| Strict bundle verifier (`--verify-bundle --ref HEAD`) | **PASS (local)** | Verified exact `SHA256SUMS` coverage (SDK + Relay + `manifest.txt`), unique manifest schema, version/zon/filename/commit consistency, pre-extraction safe tar validation, `zig fetch` hash, and hygiene. Also verified `--skip-relay` bundle consistency. |
| Outside-repo consumer verification from tarball | **PASS (local)** | Built & executed against extracted tarball ONLY: `minimal_default` (ReleaseSafe, zero-ICE), `contract_default` (Debug, zero-ICE, `host_residual=0/0`), and `contract_ice` (ReleaseSafe, `--libjuice-prefix`, `host_residual=0/0`). |
| Negative integrity, safety & repro tests | **PASS (local)** | All 9 negative suites rejected non-zero: (1) 1-byte corrupted tarball, (2a/2b) `manifest.txt` `version=9.9.9` both with and without recomputed `SHA256SUMS`, (3) deleted Relay line in `SHA256SUMS`, (4) tampered `sdk_zig_hash`, (5) explicit `--ref` commit mismatch, (6) symlink / extra root dir / `../` traversal tarballs rejected before extraction, (7) Relay 2x reproducibility 1-byte mismatch, (8) non-empty `--out` dir rejected without modifying existing files, (9a–9d) `experiments/` inclusion, `.key`/`BEGIN PRIVATE KEY`, `/Users/...` host path leak, missing `docs/api.md`. |
| CI workflow static validation | **PASS (local)** | `actionlint .github/workflows/ci.yml` exited `0` with zero warnings/errors; `.github/workflows/ci.yml` keeps `permissions: {contents: read}` across 6 jobs (`relay-fast`, `sdk-fast`, `linux-x86_64-fast`, `optional-ice-and-matrix`, `optional-short-soak`, `optional-linux-ice-and-soak`). See [Native Linux verification & CI](linux.md). |

---

## 6. Executed vs Skipped / Unverified Boundaries

- **Verified locally**:
  - `rehearsal.sh` (full + `--skip-relay` + `--verify-bundle --ref HEAD`), all 9 negative tests, `actionlint .github/workflows/ci.yml`, `zig build test` (Debug & ReleaseSafe + ICE), `run.sh --minimal` & `--contract`, and Stage 5B short soak (`experiments/soak/run.sh --mode short`).
- **Not executed / out of scope for Stage 5D local rehearsal**:
  - **Remote GitHub Actions execution**: `.github/workflows/ci.yml` has been validated locally with `actionlint` only; it has **not** been pushed or triggered on remote GitHub runners.
  - **Tagging, publishing, signing & notarization**: no Git tag created, no release uploaded, no GPG/Sigstore/Apple notarization credentials configured (integrity checksums do not prove origin).
  - **Non-macOS native runners & real-network release trials**: Linux `x86_64`, bare-metal Linux, remote GitHub Actions runners (`ubuntu-24.04` / `ubuntu-24.04-arm`), Windows/mobile native runners, and multi-host WAN/NAT deployments remain unexecuted locally (full-tooling ARM64 Linux VM evidence — including bit-for-bit identical cross-OS SDK tarball SHA-256 and `linux/arm64` Relay `go test -race` + 2x reproducibility — is recorded in [docs/linux.md](linux.md)); local Go Relay reproducibility is evidenced for `go1.27.3 darwin/arm64` and `go1.27.5 linux/arm64` (inside the isolated ARM64 Linux VM).
