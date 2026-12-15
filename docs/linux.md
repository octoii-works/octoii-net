# Native Linux Verification & CI Acceptance (Stage 5E)

This runbook documents the reproducible native Linux (`x86_64` and `arm64`)
verification workflow (`experiments/linux/run.sh`), the reproducible macOS
`Virtualization.framework` isolated ARM64 Linux VM runner
(`experiments/linux/vz_arm64.sh`), OpenSSL 3.5+ (`lib/`, `lib64/`, dynamic and
static-only) requirements, GitHub Actions Linux CI jobs, measured full-tooling
**ARM64 Linux VM** evidence, and remaining `x86_64`/bare-metal/remote-CI
boundaries.

> **Execution boundary**: Local Linux runtime verification was executed inside
> a reproducible, airgapped **ARM64 Linux virtual machine** via macOS built-in
> `Virtualization.framework` (`Ubuntu 24.04.5 LTS`, kernel `6.8.0-155-generic
> aarch64`, glibc `2.39`, loopback `lo` only, zero host shares). This is
> **ARM64 Linux VM** evidence — **not** bare-metal Linux, **not** Linux
> `x86_64`, and **not** remote GitHub Actions execution.

---

## 1. Reproducible Isolated ARM64 Linux VM Runner on macOS arm64

To verify full-tooling Linux execution locally on macOS arm64 without Docker,
QEMU, global installs, `sudo`, or OS setting changes, Stage 5E Batch 2 provides
three auditable files under `experiments/linux/`:

- [`experiments/linux/vz_arm64.sh`](../experiments/linux/vz_arm64.sh): host
  orchestrator that downloads & SHA-256-verifies official Ubuntu 24.04 Noble
  ARM64 kernel, initrd, cloudimg rootfs (`noble-server-cloudimg-arm64-root.tar.xz`),
  10 Ubuntu 24.04 `make` + `binutils` `.deb` packages (verified against
  `dists/noble/Release` -> `Packages.gz` SHA-256), official Zig `0.17.1`,
  official Go `1.27.5`, plus `deps.env` OpenSSL `3.6.3` and `libjuice` `1.7.6`
  source tarballs into private download temps (never symlinked or predictable
  `.tmp` paths inside shared caches); always decompresses the verified kernel
  freshly per-run into a private working directory (never trusts cached
  uncompressed `Image`); copies **only** individually verified manifest `.deb`s
  and required source tarballs (ignoring any stray cache files); builds a pure
  sanitized Git snapshot of committed `--ref` (default `HEAD`, stripping
  remotes/config/hooks/logs) with **zero** working-tree files unless explicitly
  opted in via `--overlay-worktree` (fixed allowlist of Stage 5E scripts/docs)
  or `--overlay-file REL` (rejects symlinks, traversal, `.git`, and unrelated
  untracked files like `.env`, and logs an explicit SHA-256 overlay manifest);
  populates and `go mod verify`s a **fresh per-run `GOMODCACHE`** strictly from
  the guest snapshot's `relay/go.mod`+`go.sum` without copying or `chmod`ding
  user caches; protects `--log-file` against overwriting existing files or
  following symlinks; validates strict numeric bounds (`--cpus [1..16]`,
  `--mem-mib [512..16384]`, `--tmpfs-mib [512..12288, < mem-mib]`,
  `--timeout-s [10..3600]`); and cleans up child VMs and temporary directories
  on exit/signal.
- [`experiments/linux/vz_runner.swift`](../experiments/linux/vz_runner.swift):
  minimal `Virtualization.framework` launcher ad-hoc signed with Apple's
  documented `com.apple.security.virtualization` entitlement. Enforces
  `networkDevices = []` (airgapped `lo` only), `directorySharingDevices = []`
  (zero host shares or credentials), `readOnly: true` `/dev/vda` block disk,
  strict integer argument bounds, and a dual-stage hard watchdog (independent
  global-queue timer requests `vm.stop()` and arms a 5-second `Darwin._exit(124)`
  fallback so a hung stop callback can never stall).
- [`experiments/linux/vz_untar.c`](../experiments/linux/vz_untar.c): minimal
  static `aarch64-linux-musl` tar extractor compiled `-Wall -Wextra -Werror`
  for the initramfs overlay.

```sh
# Deterministic offline input-boundary self-test (no VM boot, no network):
bash experiments/linux/vz_arm64.sh --self-test

# Pure committed --ref HEAD smoke boot (~2s guest time; zero working-tree overlay):
bash experiments/linux/vz_arm64.sh --mode smoke --ref HEAD --timeout-s 180

# Explicit opt-in Stage 5E script overlay smoke (~2.5s guest time; logs overlay SHA-256 manifest):
bash experiments/linux/vz_arm64.sh --mode smoke --ref HEAD --overlay-worktree --timeout-s 180

# Full Stage 5E Linux acceptance inside isolated ARM64 Linux VM
# (native Linux OpenSSL 3.6.3 & libjuice 1.7.6 source builds, ELF symbol/dep checks,
#  default/static/ICE SDK + consumer contracts, live Go Relay short soak, go test -race,
#  Stage 5D release rehearsal + 9 negatives, persistent cache reuse/negatives, static-only run):
bash experiments/linux/vz_arm64.sh \
  --mode full \
  --ref HEAD \
  --overlay-worktree \
  --cpus 4 \
  --mem-mib 8192 \
  --tmpfs-mib 5120 \
  --timeout-s 900
```

Pass `--cache-dir /tmp/octoii-vz-cache` (must resolve outside the checkout) to
reuse verified downloads across runs; omitting `--cache-dir` stores downloads
in a temporary directory that is automatically deleted on exit.

---

## 2. Linux Requirements & OpenSSL 3.5+ (`lib/`, `lib64/`, Static-Only)

All pinned toolchain and upstream source versions/checksums are reused from
[`experiments/release/deps.env`](../experiments/release/deps.env):

| Dependency | Requirement / Pin | Linux Notes |
| --- | --- | --- |
| **Zig** | `>= 0.17.0` (tested `0.17.1`) | Matches `build.zig.zon` `.minimum_zig_version`. |
| **Go** | `>= 1.26` | Matches `relay/go.mod`; builds standalone `CGO_ENABLED=0` `octoii-relay` and runs `go test -race`. |
| **OpenSSL** | `>= 3.5.0` (pinned source `3.6.3`) | Ubuntu 24.04 ships OpenSSL `3.0.13` (lacks `quic.h`); OpenSSL `3.2`–`3.4` ship client-only `quic.h` without server QUIC APIs. `experiments/linux/run.sh` verifies **both** `include/openssl/quic.h` **and** `OPENSSL_VERSION_{MAJOR,MINOR}` `>= 3.5` (handling real `# define` and `#define` formats, plus `bin/openssl` / `pkg-config` cross-checks) for `--build-openssl`, explicit `--openssl-prefix`, and system OpenSSL. |
| **`libjuice`** (opt-in ICE) | `1.7.6` | Disabled by default (zero ICE dependency). Enabled only via `--with-ice` or `--libjuice-prefix`. |
| **ELF / digest tools** | `readelf` / `objdump` / `llvm-objdump`, `nm` / `llvm-nm`, `ldd`, `sha256sum` | Consumer and rehearsal scripts handle GNU binutils and LLVM equivalents without macOS-only `otool`/`shasum` assumptions. |

### Safeguards & Real Linux Bugs Caught During Live Execution

1. **Managed `--openssl-out` path & cache protection (`experiments/linux/run.sh`)**:
   - `resolve_managed_out` resolves existing physical ancestors before creating
     directories, rejecting symlink or `..` aliases inside the repository checkout.
   - `--build-openssl` writes `.octoii-openssl-build-marker` (`schema=1`,
     `status=complete`, `version`, `sha256`, `arch`, `libdir`) after verifying
     the installed prefix. Reuse requires an exact match on all marker fields
     **and** actual `opensslv.h` + `libdir`; unmarked or mismatched non-empty
     directories are refused without modifying existing files.
   - Optional `--source-cache DIR` (or `OCTOII_SOURCE_CACHE_DIR`) supports
     airgapped builds while still enforcing exact SHA-256 verification on both
     `openssl-<ver>.tar.gz` and `libjuice-<ver>.tar.gz`.
2. **Scoped orphan process check**:
   - Scoped strictly to this run's unique `OCTOII_LINUX_RUN_TOKEN` and isolated
     `TMPDIR` work path via Linux `/proc` (skipping kernel threads without noisy
     `ESRCH`) or `ps` on non-Linux hosts; fails closed (`rc=2`) if process
     inspection is unavailable.
3. **Static-only OpenSSL prefix support**:
   - Static-only prefixes (`libssl.a` + `libcrypto.a` in `lib/` or `lib64/`, no
     `.so`) run the full pipeline: `zig build test` (Debug + ReleaseSafe),
     `minimal` + default `contract` consumers (`--static-openssl`), Stage 5B
     `soak/run.sh --static-openssl`, and Stage 5D `rehearsal.sh --static-openssl`.
     (Relay test cert generation falls back to system `openssl` CLI when
     `$OPENSSL_PREFIX/bin/openssl` is absent.)
4. **Real Linux bugs caught and fixed via live ARM64 Linux VM runs**:
   - `experiments/linux/run.sh`: `/proc/<pid>/environ` read on Linux kernel
     threads emitted `ESRCH` noise -> fixed by checking non-empty `/proc/<pid>/cmdline`
     and silencing per-pid redirect errors.
   - `experiments/linux/run.sh`: `parse_openssl_header_version` used `awk '{print $3}'`,
     which failed on real OpenSSL 3.6.3's `# define OPENSSL_VERSION_MAJOR  3`
     (space after `#`) -> fixed with `sed -nE` and covered in `--self-test`.
   - `experiments/consumer/run.sh`: `find_llvm_tool` returned `0` with empty
     stdout when neither `llvm-nm` nor Xcode was present on Linux, bypassing
     GNU `nm` fallback and failing `exit 127` -> fixed with explicit `else return 1`.

---

## 3. Reproducible Native Linux Commands (`experiments/linux/run.sh`)

`experiments/linux/run.sh` enforces `uname -s == Linux` (exiting `2` on non-Linux
hosts unless `--self-test` is passed).

```sh
# 1. Fast native Linux check (builds pinned OpenSSL 3.6.3 into lib64/ outside checkout):
bash experiments/linux/run.sh \
  --mode fast \
  --build-openssl \
  --openssl-libdir lib64 \
  --openssl-out /tmp/octoii-openssl-3.6.3

# 2. Full native Linux acceptance including opt-in libjuice 1.7.6 ICE and Stage 5B short soak:
bash experiments/linux/run.sh \
  --mode full \
  --build-openssl \
  --openssl-libdir lib64 \
  --openssl-out /tmp/octoii-openssl-3.6.3 \
  --with-ice \
  --with-soak

# 3. Offline / airgapped Linux host with pre-verified upstream source tarballs:
bash experiments/linux/run.sh \
  --mode full \
  --build-openssl \
  --openssl-libdir lib64 \
  --openssl-out /tmp/octoii-openssl-3.6.3 \
  --with-ice \
  --with-soak \
  --source-cache /path/to/verified-src-cache

# 4. Prebuilt OpenSSL 3.5+ prefix (lib/, lib64/, or static-only auto-detected):
bash experiments/linux/run.sh \
  --mode full \
  --openssl-prefix /opt/openssl-3.6.3 \
  --with-ice \
  --with-soak

# 5. Multi-process shared device identity (Stage 5F) on native Linux (zero-ICE + ICE + impairment):
bash experiments/linux/run.sh \
  --mode fast \
  --build-openssl \
  --openssl-libdir lib64 \
  --with-ice \
  --with-multi-process \
  --skip-relay

# 6. Deterministic detector, cache-marker, scoped-orphan, and metrics.c checks (macOS or Linux):
bash experiments/linux/run.sh --self-test
```

---

## 4. Linux CI Jobs in `.github/workflows/ci.yml`

All jobs inherit top-level `permissions: contents: read` (no write scopes, no
release secrets, no artifact publishing) and load versions from
`experiments/release/deps.env`:

| Job | Trigger | Runner / Layout | Scope |
| --- | --- | --- | --- |
| `linux-x86_64-fast` | `push` (`main`), `pull_request` | `ubuntu-24.04` (`x86_64`, `lib64`) | Caches pinned OpenSSL `3.6.3` in `${{ runner.temp }}`; runs `experiments/linux/run.sh --mode fast --build-openssl --openssl-libdir lib64`. |
| `optional-linux-ice-and-soak` | Weekly `schedule`, `workflow_dispatch` (`run_optional_linux: true`) | Matrix: `ubuntu-24.04` (`x86_64`, `lib64`) & `ubuntu-24.04-arm` (`arm64`, `lib`) | Caches pinned OpenSSL `3.6.3` per arch/layout; runs `experiments/linux/run.sh --mode full --build-openssl --with-ice --with-soak`. |

`sdk-fast` on macOS also executes `bash experiments/linux/run.sh --self-test`.

---

## 5. Measured Evidence (Full-Tooling ARM64 Linux VM vs macOS vs Unexecuted)

### A. Executed inside Full-Tooling Isolated ARM64 Linux VM (macOS VZ — NOT bare-metal, NOT `x86_64`)

Command: `bash experiments/linux/vz_arm64.sh --mode full --ref HEAD --overlay-worktree --cpus 4 --mem-mib 8192 --tmpfs-mib 5120 --timeout-s 900`

Guest environment: `Linux (none) 6.8.0-155-generic #155-Ubuntu SMP PREEMPT_DYNAMIC aarch64 GNU/Linux`,
`Ubuntu 24.04.5 LTS`, `glibc 2.39`, `GNU readelf 2.42`, `GNU nm 2.42`, `GNU Make 4.3`,
`git 2.43.0`, `Python 3.12.3`, `perl v5.38.2`, system `OpenSSL 3.0.13`, `zig 0.17.1`,
`go1.27.5 linux/arm64`, `net_ifaces=lo`, `4 vCPUs`, `8114840 KiB RAM`.
Committed `HEAD`: `a32534948602664549fab357768e3c2387b7cfe6` (packaged by `rehearsal.sh --ref HEAD`),
explicitly distinguished from the 15 allowlisted Stage 5E files logged in
`overlay_manifest.txt` (with SHA-256 per file). Also verified separately with
pure `--ref HEAD --mode smoke` (`overlaid_files=0`, `2.10s`) and planted stray
cache files (`evil_extra.deb` / `Image-stale`, both ignored).
Result: **`OCTOII_VM_EXIT_CODE=0`**, clean PSCI power-off at `415.66s`, zero residual processes, all temporary VM directories cleaned.

| Check (inside Full-Tooling ARM64 Linux VM) | Status | Measured Result |
| --- | --- | --- |
| `[A] linux/run.sh --self-test` on live Linux `/proc` | **PASS** | `resolve_managed_out`, OpenSSL `>=3.5.0` / `3.4+quic.h`, 6 cache-marker negatives, `/proc` scoped-orphan checks, `metrics.c` cross-compile, and `deps.env` parity all passed (zero `/proc` warnings). |
| `[B] Native Linux source builds (--build-openssl --with-ice)` | **PASS** | Built OpenSSL `3.6.3` (`lib64/`, `dyn=true`, `static=true`, `bin/openssl`) and `libjuice 1.7.6` natively from SHA-256-verified tarballs; wrote valid `.octoii-openssl-build-marker`. |
| `[B] zig build test` (Debug dyn, ReleaseSafe dyn, ReleaseSafe static, ReleaseSafe static + ICE) | **PASS** | Default zero-ICE: `100/103` passed (`3` ICE skipped) across all 3 builds; ICE enabled: **`103/103` passed** (`0` skipped). |
| `[B] External consumers (`experiments/consumer/run.sh` with GNU `readelf 2.42` + `/usr/bin/nm 2.42`)` | **PASS** | `minimal` dyn (`[libssl.so.3]`, `[libcrypto.so.3]`, `[libc.so.6]`, 1284 syms, `juice_create=absent`); `contract` dyn (5881 syms, `host_residual=0/0`); `minimal` static (`[libc.so.6]` only, 18026 syms); `contract` static + ICE (18598 syms, `juice_create=present`, `expect_ice=true`, `host_residual=0/0`). |
| `[B] Stage 5B short soak WITH live standalone Go Relay + ICE (Linux `/proc/self`)` | **PASS** | `4813ms`, `trackA=12`, `trackB=12`, `relay_restarts=2`, `ice_reneg_cycles=3`, `neg_verified=103`, `max_wake_ms=1`, `host_residual=0/0`, `fds 5->5 (delta=0)`, `threads 1->1 (delta=0)`, `rss_kib 4188->13964 (peak 17680)`. |
| `[B] Stage 5D local release rehearsal (`rehearsal.sh --ref HEAD` + ICE)` | **PASS** | SDK `octoii-net-0.1.0-a325349-sdk.tar.gz` 2x `EXACT_MATCH` (`sha256=207ba7b21855b2352d7edc44ec3a38edd5ef0db2a9b7e4616bcdfd6ba54325cc`, **bit-for-bit identical cross-OS to macOS arm64**); Go Relay `octoii-relay-0.1.0-a325349-linux-arm64` passed `go mod verify`, `go vet`, **`go test -race -count=1 ./...` (1.468s)**, TLS 1.3 mTLS + IP SAN + wrong-hostname + missing-cert + 5s `SIGINT` smoke, 2x `EXACT_MATCH` (`sha256=2aee8e88c9340b557c4bcc2a1ad9881cad37880b8421f1bc414e12e6183652d3`); packaged tarball `minimal_default`/`contract_default`/`contract_ice` + all 9 negative integrity suites passed. |
| `[C] Persistent OpenSSL cache reuse & overwrite negatives` | **PASS** | Verified cache hit (`Reusing verified OpenSSL cache at /tmp/octoii-ossl-lib64`, zero rebuild); rejected `--openssl-libdir lib` mismatch; rejected non-empty unmanaged directory without modifying files. |
| `[D] Static-only OpenSSL prefix full run (`dyn=false, static=true`, `lib64/`)` | **PASS** | Full `experiments/linux/run.sh --mode full --openssl-prefix ... --with-soak` passed: Debug & ReleaseSafe `zig build test` (`100/103`), `minimal` (18026 syms) + default `contract` (22607 syms, `host_residual=0/0`), Stage 5B short soak with live Go Relay (`3650ms`, `relay_restarts=2`, `fds 5->5`, `threads 1->1`, `host_residual=0/0`), Stage 5D `rehearsal.sh --ref HEAD --static-openssl` (`go test -race` 1.468s, 2x repro, 9 negatives), and scoped `/proc` orphan check. |
| `[E] Stage 5F multi-process baseline on committed `25b79e1` (`--mode multi-process --ref HEAD --overlay-file experiments/linux/run.sh`)` | **PASS** | `relay` `go vet` + `go test -race -count=1 ./...` (`1.707s`), `zig build test` (`111/115` zero-ICE / `115/115` ICE), consumers (`host_residual=0/0`), `exp-multi-process` zero-ICE `3/3` (`13.17s`) & ReleaseSafe+ICE `5/5` (`19.17s`, `srv/cliA/cliB ONLINE 2`, `SIGKILL` `2.04s` / `4.83s`, `FINAL_BUDGET` all `0`), scoped `/proc` orphan check `0` (`OCTOII_VM_EXIT_CODE=0`, `318.43s`). |
| `[F] Stage 5F Batch 3 weak-network & concurrent stress (`--mode multi-process --ref HEAD` + 4 explicit `--overlay-file`s)` | **PASS** | Full `[E]` baseline plus `exp-multi-process-impair` ReleaseSafe+ICE `2/2` (`13.19s`): A-only W1–W5 impairment (`W2 p50=52.85ms/loss=7` vs `B p50=2.40ms/sw=1/1`, `W3 MTU=900` fallback `634ms`/recover `456ms`, `W4 blackhole` `0` proxy delivery fallback `684ms`/recover `304ms`, `W5 Relay DOWN + blackhole A` reap `5.808s` while B survives) + concurrent stress (`quota 4/4+reject`, `bulk_verified=463420B overlap=20/20 p50=2.40ms`, `stall primary_ok=10/10`, 3 churn rounds, live `revokePeer`, `FINAL_BUDGET` all `0`), scoped `/proc` orphan check `0` (`OCTOII_VM_EXIT_CODE=0`, `331.13s`). |

### B. Evaluation of Local `x86_64` Linux Execution Path (Honest Boundary)

- **No linked `x86_64` Linux host** (`t3_environment_links` is empty; no
  `qemu-system-x86_64`, Docker, Podman, Colima, Lima, OrbStack, or UTM installed).
- **Apple Rosetta for Linux (`VZLinuxRosettaDirectoryShare`)**:
  - `VZLinuxRosettaDirectoryShare.availability == .installed` (`2`) on this macOS
    27.2 arm64 host.
  - Even if paired with `linux-modules` (`virtiofs.ko`) and `binfmt_misc` inside
    an ARM64 VZ guest, Rosetta is **user-space binary translation/emulation on
    an ARM64 Linux kernel (`uname -m == aarch64`)**, **not** native `x86_64`
    Linux execution (different kernel arch, memory model, syscall/timing behavior,
    and no native `x86_64` `go test -race` / kernel validation).
  - Accordingly, we do **not** count Rosetta translation or Stage 5A
    `x86_64-linux-gnu` cross-linking as native `x86_64` Linux execution. Native
    `x86_64` Linux coverage is wired into `.github/workflows/ci.yml`
    (`linux-x86_64-fast` and `optional-linux-ice-and-soak` on `ubuntu-24.04`)
    without blocking independent work on other platforms.

### C. GitHub Actions and remaining verification

The [Linux x86_64 job on ebe66fa](https://github.com/octoii-works/octoii-net/actions/runs/49496157448/job/152374622268)
ran the default SDK suites with dynamic and static OpenSSL. The external
consumer failed its registration-generation check in that run. Check the
[CI history](https://github.com/octoii-works/octoii-net/actions/workflows/ci.yml)
for the exact release commit and the outcome of each subsequent job.
The guest results above cover separate ARM64 runs.


- **Bare-metal Linux** (`arm64` or `x86_64`).
- **Optional Linux ICE and soak jobs** on hosted runners.
- **Windows and mobile (`iOS`/`Android`)** native execution (deferred to
  subsequent Stage 5E batches).
