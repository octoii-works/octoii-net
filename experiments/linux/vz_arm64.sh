#!/usr/bin/env bash
set -euo pipefail

# Stage 5E Batch 2: Reproducible Isolated ARM64 Linux VM Runner on macOS arm64.
#
# Uses macOS built-in Virtualization.framework (ad-hoc signed with Apple's
# documented `com.apple.security.virtualization` entitlement) to boot a
# checksum-verified Ubuntu 24.04 Noble ARM64 Linux guest with full tooling
# (`binutils`, `git`, `python3`, `perl`, `make`, `zig cc`, `openssl` CLI,
# `zig`, `go`) and run `experiments/linux/run.sh` end-to-end inside an
# airgapped loopback-only Linux ARM64 VM.
#
# Strict isolation & input-boundary guarantees:
#   - Clearly ARM64 Linux VM (NOT bare-metal Linux, NOT x86_64).
#   - ZERO global installs, ZERO sudo/privilege escalation, ZERO OS changes.
#   - ZERO network devices (`net_ifaces=lo` only; no exposed ports, no WAN).
#   - ZERO host directory shares (`directorySharingDevices = []`); read-only
#     `/dev/vda` payload unpacked into bounded guest RAM tmpfs.
#   - Default guest repo is a pure sanitized snapshot of committed `--ref`
#     (default: HEAD) with ZERO working-tree files. Uncommitted verification
#     scripts are overlaid ONLY when explicitly requested (`--overlay-worktree`
#     allowlist or `--overlay-file REL_PATH`), rejecting symlinks, traversal,
#     and unrelated untracked files, and recording exact file SHA-256 manifest.
#   - Verified kernel is decompressed per-run into private workdir (never
#     reuses unverified cached Image); only manifest-listed verified .debs and
#     source tarballs are copied; fresh per-run GOMODCACHE is populated and
#     verified from the guest snapshot's relay/go.mod+go.sum without copying
#     or chmodding user caches.
#   - Strict integer bounds, symlink/overwrite protection for --log-file and
#     downloads, dual-stage hard watchdog, and signal-safe host cleanup.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
REPO_ROOT_PHYS="$(cd -P "$REPO_ROOT" && pwd -P)"

# shellcheck source=../release/deps.env
source "$REPO_ROOT/experiments/release/deps.env"

MODE="full" # smoke | multi-process | path-policy | e4 | managed-relay | relay-dist | full
GIT_REF="HEAD"
OVERLAY_WORKTREE="false"
OVERLAY_FILES=()
CACHE_DIR=""
CPUS="4"
MEM_MIB="8192"
TMPFS_MIB="5120"
TIMEOUT_S="900"
LOG_FILE=""
SELF_TEST="false"

# Explicit allowlist of Stage 5E verification scripts/docs overlaid ONLY when
# `--overlay-worktree` is passed. Unrelated untracked files (e.g. .env, local
# configs, scratch notes) are NEVER copied.
WORKTREE_OVERLAY_ALLOWLIST=(
    ".github/workflows/ci.yml"
    "build.zig.zon"
    "README.md"
    "ROADMAP.md"
    "rfcs/0001-architecture-and-trust.md"
    "rfcs/0002-addressing-and-pairing.md"
    "rfcs/0003-zig-sdk-contract.md"
    "rfcs/0004-relay-and-path-selection.md"
    "rfcs/0005-verification-and-roadmap.md"
    "rfcs/0006-endpoint-reactor.md"
    "rfcs/0007-reactor-library-evaluation.md"
    "rfcs/0008-long-term-architecture.md"
    "rfcs/0009-deterministic-protocol-core.md"
    "experiments/consumer/matrix.sh"
    "experiments/consumer/run.sh"
    "experiments/ice/upstream.sh"
    "experiments/linux/run.sh"
    "experiments/linux/vz_arm64.sh"
    "experiments/linux/vz_runner.swift"
    "experiments/linux/vz_untar.c"
    "experiments/release/deps.env"
    "experiments/release/rehearsal.sh"
    "experiments/soak/metrics.c"
    "experiments/soak/run.sh"
)

require_opt_val() {
    local opt="$1"
    local argc="$2"
    if [[ "$argc" -lt 2 ]]; then
        echo "ERROR: missing value for ${opt}" >&2
        exit 2
    fi
}

parse_pos_int_range() {
    local raw="$1"
    local name="$2"
    local min_v="$3"
    local max_v="$4"
    if [[ ! "$raw" =~ ^[1-9][0-9]*$ ]]; then
        echo "ERROR: ${name} must be a positive integer in [${min_v}, ${max_v}], got '${raw}'" >&2
        return 1
    fi
    if (( raw < min_v || raw > max_v )); then
        echo "ERROR: ${name} out of range [${min_v}, ${max_v}], got '${raw}'" >&2
        return 1
    fi
    printf '%s\n' "$raw"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode) require_opt_val "$1" "$#"; MODE="$2"; shift 2 ;;
        --ref) require_opt_val "$1" "$#"; GIT_REF="$2"; shift 2 ;;
        --overlay-worktree) OVERLAY_WORKTREE="true"; shift ;;
        --overlay-file) require_opt_val "$1" "$#"; OVERLAY_FILES+=("$2"); shift 2 ;;
        --cache-dir) require_opt_val "$1" "$#"; CACHE_DIR="$2"; shift 2 ;;
        --cpus) require_opt_val "$1" "$#"; CPUS="$2"; shift 2 ;;
        --mem-mib) require_opt_val "$1" "$#"; MEM_MIB="$2"; shift 2 ;;
        --tmpfs-mib) require_opt_val "$1" "$#"; TMPFS_MIB="$2"; shift 2 ;;
        --timeout-s) require_opt_val "$1" "$#"; TIMEOUT_S="$2"; shift 2 ;;
        --log-file) require_opt_val "$1" "$#"; LOG_FILE="$2"; shift 2 ;;
        --self-test) SELF_TEST="true"; shift ;;
        -h|--help)
            cat <<'USAGE'
Usage: experiments/linux/vz_arm64.sh [options]
  --mode smoke|multi-process|path-policy|e4|managed-relay|relay-dist|full
                          Verification scope inside ARM64 Linux VM (default: full;
                          multi-process runs Stage 5F multi-process zero-ICE & ICE + Go race;
                          path-policy runs 0.4.0 E2 Linux SO_BINDTODEVICE + real interface deletion/recovery;
                          e4 runs 0.4.0 E4 cross-interface acceptance rehearsal + multi-interface octoii0/octoii1 + minimal consumer + unit tests;
                          managed-relay runs 0.5.0/0.6.0 F1/F2 + origin/direct-repair/status standalone Go Relay + exp-relay-managed + exp-relay-invite + exp-origin-repair + exp-sim + epoll host-loop + ReleaseSafe unit tests + out-of-tree consumers;
                          relay-dist runs 0.6.0 Linux amd64/arm64 CGO_ENABLED=0 release rehearsal + ELF readelf audit + --verify-bundle --smoke-matching-relay + minimal VPS managed-host-file startup & restart lifecycle on native linux/arm64)
  --ref GIT_REF           Committed Git ref for guest repo snapshot (default: HEAD)
  --overlay-worktree      Explicitly overlay ONLY the allowlisted Stage 5E verification
                          scripts/docs from the working tree onto the --ref snapshot
                          (rejects symlinks/traversal; records overlay SHA-256 manifest)
  --overlay-file REL      Explicitly overlay a specific project-relative regular file
                          (repeatable; rejects symlinks, traversal, and .git paths)
  --cache-dir DIR         Optional persistent download cache outside checkout
                          (if omitted, downloads go into a temporary dir cleaned on exit)
  --cpus N                Guest vCPU limit [1..16] (default: 4)
  --mem-mib N             Guest RAM limit in MiB [512..16384] (default: 8192)
  --tmpfs-mib N           Guest RAM rootfs tmpfs cap in MiB [512..12288, < mem-mib] (default: 5120)
  --timeout-s N           Hard wall-clock watchdog timeout in seconds [10..3600] (default: 900)
  --log-file PATH         Optional NEW file path outside checkout to save guest console log
                          (refuses existing files and symlinks)
  --self-test             Run deterministic offline input-boundary, cache, overlay, arg, and
                          log-file negative tests without booting a VM or hitting the network
USAGE
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$MODE" != "smoke" && "$MODE" != "multi-process" && "$MODE" != "path-policy" && "$MODE" != "e4" && "$MODE" != "managed-relay" && "$MODE" != "relay-dist" && "$MODE" != "full" ]]; then
    echo "ERROR: --mode must be 'smoke', 'multi-process', 'path-policy', 'e4', 'managed-relay', 'relay-dist', or 'full', got '$MODE'" >&2
    exit 2
fi

CPUS="$(parse_pos_int_range "$CPUS" "--cpus" 1 16)" || exit 2
MEM_MIB="$(parse_pos_int_range "$MEM_MIB" "--mem-mib" 512 16384)" || exit 2
TMPFS_MIB="$(parse_pos_int_range "$TMPFS_MIB" "--tmpfs-mib" 512 12288)" || exit 2
TIMEOUT_S="$(parse_pos_int_range "$TIMEOUT_S" "--timeout-s" 10 3600)" || exit 2
if (( TMPFS_MIB >= MEM_MIB )); then
    echo "ERROR: --tmpfs-mib (${TMPFS_MIB}) must be strictly less than --mem-mib (${MEM_MIB})" >&2
    exit 2
fi

# ---------------------------------------------------------------------------
# Pinned official upstream ARM64 Linux guest inputs (all SHA-256 verified)
# ---------------------------------------------------------------------------
UBUNTU_NOBLE_BUILD="20261215"
UBUNTU_VMLINUZ_URL="https://cloud-images.ubuntu.com/noble/${UBUNTU_NOBLE_BUILD}/unpacked/noble-server-cloudimg-arm64-vmlinuz-generic"
UBUNTU_VMLINUZ_SHA="73d8d133e8992c398b0295ee4f2398f589a746e4ec6afad5407ae5b8e556865c"

UBUNTU_INITRD_URL="https://cloud-images.ubuntu.com/noble/${UBUNTU_NOBLE_BUILD}/unpacked/noble-server-cloudimg-arm64-initrd-generic"
UBUNTU_INITRD_SHA="3c2fa4715670ea9f84ac3064bbc74c1a5837a86acbcf76086abedd0ab17f5d80"

UBUNTU_ROOTFS_URL="https://cloud-images.ubuntu.com/noble/${UBUNTU_NOBLE_BUILD}/noble-server-cloudimg-arm64-root.tar.xz"
UBUNTU_ROOTFS_SHA="4d9ef4fc380bf8f501e98a0457473d10f673d3f3ace5e29bc6187b9a3e7d2b29"

ZIG_LINUX_URL="https://ziglang.org/download/${ZIG_TESTED_VERSION}/zig-aarch64-linux-${ZIG_TESTED_VERSION}.tar.xz"
ZIG_LINUX_SHA="a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795"

GO_LINUX_VER="1.27.5"
GO_LINUX_URL="https://go.dev/dl/go${GO_LINUX_VER}.linux-arm64.tar.gz"
GO_LINUX_SHA="6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb"

PORTS_BASE="https://ports.ubuntu.com/ubuntu-ports"
# Official Ubuntu 24.04 noble/main/binary-arm64 make + binutils packages
# verified against dists/noble/Release -> main/binary-arm64/Packages.gz SHA-256.
UBUNTU_DEBS=(
    "pool/main/m/make-dfsg/make_4.3-4.1build2_arm64.deb|3bbbf5d426bc68fc232fc4e20f135aaf3eb76a514839acf82eeffa0dce9c81d4"
    "pool/main/b/binutils/binutils_2.42-4ubuntu2_arm64.deb|c6651ac4cee5b151c21f7c781f3918b233aa5fa4d40404a3304cc6ab557b6729"
    "pool/main/b/binutils/binutils-common_2.42-4ubuntu2_arm64.deb|41573b1954447002ab707baacb9b9e1c30a3b78be0165dc14a805e88cb906b74"
    "pool/main/b/binutils/binutils-aarch64-linux-gnu_2.42-4ubuntu2_arm64.deb|588fb547a21582c0be546db0fb2de4b1edef705dd7069e2dfdd45708b36d9a98"
    "pool/main/b/binutils/libbinutils_2.42-4ubuntu2_arm64.deb|f38ec0d006bf89d5b07f6dd2cf0f6206e78c79a04f4d6e41f680cddd75c13108"
    "pool/main/b/binutils/libctf0_2.42-4ubuntu2_arm64.deb|921f29e63209d1ca4c6b4391132139c567121c6e2ebc2c1de25b25528dc713ea"
    "pool/main/b/binutils/libctf-nobfd0_2.42-4ubuntu2_arm64.deb|b8522683a59e988f2ea5db0fafe9f508780cc4e125e27e9a4f2d24bbcc6b9029"
    "pool/main/b/binutils/libgprofng0_2.42-4ubuntu2_arm64.deb|c0f3ff9f8407b185ffeaac43faebc66f63b01cc85896e8040c075f18ce063acd"
    "pool/main/b/binutils/libsframe1_2.42-4ubuntu2_arm64.deb|566a415cccb36807b88d5339b463cfe9c3c3890bdb6d097fb5d7a172f95f2b97"
    "pool/main/j/jansson/libjansson4_2.14-2build2_arm64.deb|a9d513eae76f4efb1c7370413bd21634fcfc0955e103d26af95f298af6c90abd"
)

# ---------------------------------------------------------------------------
# Path, Symlink, Download, Repo-Snapshot & Explicit-Overlay Helpers
# ---------------------------------------------------------------------------
sha256_of_file() {
    local f="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$f" | awk '{print $1}'
    else
        shasum -a 256 "$f" | awk '{print $1}'
    fi
}

verify_sha256_file() {
    local sha="$1"
    local f="$2"
    if [[ -L "$f" || ! -f "$f" ]]; then
        echo "ERROR: expected regular file (non-symlink) for checksum check: $f" >&2
        return 1
    fi
    local actual
    actual="$(sha256_of_file "$f")"
    if [[ "$actual" != "$sha" ]]; then
        echo "ERROR: SHA-256 mismatch for $f (expected=$sha actual=$actual)" >&2
        return 1
    fi
}

is_macos_system_symlink() {
    case "$1" in
        /tmp|/var|/etc) return 0 ;;
        *) return 1 ;;
    esac
}

resolve_outside_checkout() {
    local path="$1" suffix="" physical
    [[ "$path" == /* ]] || path="$(pwd -P)/$path"
    while [[ ! -d "$path" ]]; do
        local base parent
        if [[ -e "$path" || -L "$path" ]]; then
            echo "ERROR: path exists and is not a directory (or is a symlink): $path" >&2
            return 1
        fi
        base="$(basename "$path")"
        if [[ "$base" == "." || "$base" == ".." ]]; then
            echo "ERROR: path must not contain '.' or '..' beyond existing dirs: $path" >&2
            return 1
        fi
        suffix="/$base$suffix"
        parent="$(dirname "$path")"
        [[ "$parent" != "$path" ]] || return 1
        path="$parent"
    done
    if [[ -L "$path" ]] && ! is_macos_system_symlink "$path"; then
        echo "ERROR: directory must not be a symlink: $path" >&2
        return 1
    fi
    physical="$(cd -P "$path" && pwd -P)$suffix"
    case "$physical" in
        "$REPO_ROOT_PHYS"|"$REPO_ROOT_PHYS"/*)
            echo "ERROR: path must be outside repository checkout: $physical" >&2
            return 1
            ;;
    esac
    printf '%s\n' "$physical"
}

validate_safe_log_file() {
    local raw="$1"
    local abs="$raw"
    [[ "$abs" == /* ]] || abs="$(pwd -P)/$abs"
    local base parent parent_phys
    base="$(basename "$abs")"
    if [[ -z "$base" || "$base" == "." || "$base" == ".." ]]; then
        echo "ERROR: invalid --log-file basename: $raw" >&2
        return 1
    fi
    if [[ -L "$abs" ]]; then
        echo "ERROR: --log-file must not be a symlink: $raw" >&2
        return 1
    fi
    if [[ -e "$abs" ]]; then
        echo "ERROR: --log-file already exists (refusing to overwrite): $raw" >&2
        return 1
    fi
    parent="$(dirname "$abs")"
    if [[ -L "$parent" ]] && ! is_macos_system_symlink "$parent"; then
        echo "ERROR: --log-file parent directory must not be a symlink: $parent" >&2
        return 1
    fi
    parent_phys="$(resolve_outside_checkout "$parent")" || return 1
    local final_path="${parent_phys}/${base}"
    if [[ -L "$final_path" || -e "$final_path" ]]; then
        echo "ERROR: --log-file already exists or is a symlink: $final_path" >&2
        return 1
    fi
    printf '%s\n' "$final_path"
}

write_log_file_exclusive() {
    local src_log="$1"
    local dst_log="$2"
    mkdir -p "$(dirname "$dst_log")"
    if [[ -L "$dst_log" || -e "$dst_log" ]]; then
        echo "ERROR: refusing to overwrite existing or symlinked log file: $dst_log" >&2
        return 1
    fi
    (
        set -C
        cat "$src_log" > "$dst_log"
    )
}

prepare_cache_dirs() {
    local root="$1" sub
    for sub in debs src; do
        if [[ -L "$root/$sub" ]]; then
            echo "ERROR: refusing symlinked cache directory: $root/$sub" >&2
            return 1
        fi
    done
    mkdir -p "$root/debs" "$root/src"
}

fetch_verified() {
    local url="$1"
    local sha="$2"
    local dst="$3"
    local tmp_root="$4"

    if [[ -L "$dst" ]]; then
        echo "ERROR: refusing to read or write symlinked cache path: $dst" >&2
        return 1
    fi
    if [[ -f "$dst" ]]; then
        if verify_sha256_file "$sha" "$dst" 2>/dev/null; then
            return 0
        fi
        rm -f "$dst"
    elif [[ -e "$dst" ]]; then
        echo "ERROR: cache target exists and is not a regular file: $dst" >&2
        return 1
    fi

    echo "==> Downloading $(basename "$dst")..."
    local dl_tmp
    dl_tmp="$(mktemp "$tmp_root/dl.XXXXXX")"
    if ! curl -fsSL --max-time 300 "$url" -o "$dl_tmp"; then
        rm -f "$dl_tmp"
        return 1
    fi
    if ! verify_sha256_file "$sha" "$dl_tmp"; then
        rm -f "$dl_tmp"
        return 1
    fi
    if [[ -L "$dst" ]]; then
        rm -f "$dl_tmp"
        echo "ERROR: cache target became a symlink during download: $dst" >&2
        return 1
    fi
    cp -P "$dl_tmp" "$dst"
    rm -f "$dl_tmp"
    verify_sha256_file "$sha" "$dst"
}

stage_sanitized_repo() {
    local src_repo="$1"
    local git_ref="$2"
    local dst_repo="$3"

    local commit_sha
    commit_sha="$(git -C "$src_repo" rev-parse --verify "${git_ref}^{commit}")" || {
        echo "ERROR: invalid --ref '${git_ref}' in ${src_repo}" >&2
        return 1
    }
    mkdir -p "$dst_repo"
    git -C "$dst_repo" init --quiet
    git -C "$dst_repo" fetch --quiet --depth=1 "file://${src_repo}" "$commit_sha"
    git -C "$dst_repo" checkout --quiet FETCH_HEAD
    cat > "$dst_repo/.git/config" <<'EOF'
[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
	logallrefupdates = true
EOF
    rm -rf "$dst_repo/.git/hooks" "$dst_repo/.git/logs" "$dst_repo/.git/FETCH_HEAD"

    local actual_head
    actual_head="$(git -C "$dst_repo" rev-parse HEAD)"
    if [[ "$actual_head" != "$commit_sha" ]]; then
        echo "ERROR: sanitized repo HEAD mismatch ($actual_head != $commit_sha)" >&2
        return 1
    fi
    printf '%s\n' "$commit_sha"
}

validate_and_overlay_one_file() {
    local src_root_phys="$1"
    local dst_repo="$2"
    local rel_path="$3"
    local manifest_file="$4"

    # Reject empty, absolute, traversal, or .git paths
    if [[ -z "$rel_path" || "$rel_path" == /* || "$rel_path" == *[[:cntrl:]]* ]]; then
        echo "ERROR: overlay path must be project-relative: '$rel_path'" >&2
        return 1
    fi
    local IFS='/'
    local segs=()
    read -r -a segs <<< "$rel_path"
    local cur="$src_root_phys" dst_cur="$dst_repo"
    local seg
    for seg in "${segs[@]}"; do
        if [[ -z "$seg" || "$seg" == "." || "$seg" == ".." || "$seg" == ".git" ]]; then
            echo "ERROR: disallowed segment '${seg}' in overlay path: '$rel_path'" >&2
            return 1
        fi
        cur="${cur}/${seg}"
        dst_cur="$dst_cur/$seg"
        if [[ -L "$cur" || -L "$dst_cur" ]]; then
            echo "ERROR: refusing symlink in overlay source or destination: '$rel_path'" >&2
            return 1
        fi
    done

    local src_file="${src_root_phys}/${rel_path}"
    if [[ ! -f "$src_file" || -L "$src_file" ]]; then
        echo "ERROR: overlay target must be an existing regular file (non-symlink): '$rel_path'" >&2
        return 1
    fi
    local parent_phys
    parent_phys="$(cd -P "$(dirname "$src_file")" && pwd -P)"
    case "$parent_phys" in
        "$src_root_phys"|"$src_root_phys"/*) ;;
        *)
            echo "ERROR: overlay target escapes repository root: '$rel_path'" >&2
            return 1
            ;;
    esac

    local dst_file="${dst_repo}/${rel_path}"
    mkdir -p "$(dirname "$dst_file")"
    if [[ -e "$dst_file" && ! -f "$dst_file" ]]; then
        echo "ERROR: overlay destination is not a regular file: $rel_path" >&2
        return 1
    fi
    cp -P "$src_file" "$dst_file"
    local fsha
    fsha="$(sha256_of_file "$dst_file")"
    printf '%s  %s\n' "$fsha" "$rel_path" >> "$manifest_file"
}

stage_verified_debs_subset() {
    local cache_debs_dir="$1"
    local dst_debs_dir="$2"
    shift 2
    local manifest_entries=("$@")
    mkdir -p "$dst_debs_dir"
    local entry rel sha name src
    for entry in "${manifest_entries[@]}"; do
        rel="${entry%%|*}"
        sha="${entry##*|}"
        name="$(basename "$rel")"
        src="${cache_debs_dir}/${name}"
        verify_sha256_file "$sha" "$src" || return 1
        cp -P "$src" "${dst_debs_dir}/${name}"
    done
}

# ---------------------------------------------------------------------------
# Deterministic Offline Self-Tests (no VM boot, no network required)
# ---------------------------------------------------------------------------
run_self_tests() {
    echo "=== Stage 5E VZ Runner Offline Input-Boundary Self-Tests (host=$(uname -sm)) ==="
    local stmp
    stmp="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5e-vz-selftest.XXXXXX")"
    trap 'chmod -R u+rwx "$stmp" 2>/dev/null || true; rm -rf "$stmp"' RETURN

    # 1. Parameter bounds negatives (non-integer, out-of-range, tmpfs >= mem)
    local bad_calls=(
        "--cpus 0"
        "--cpus abc"
        "--cpus 99"
        "--mem-mib 64"
        "--mem-mib 99999"
        "--tmpfs-mib 4096 --mem-mib 4096"
        "--tmpfs-mib 5000 --mem-mib 4096"
        "--timeout-s 5"
        "--timeout-s 99999"
        "--mode bogus"
    )
    local call rc
    for call in "${bad_calls[@]}"; do
        set +e
        # shellcheck disable=SC2086
        bash "$SCRIPT_DIR/vz_arm64.sh" $call --self-test >/dev/null 2>&1
        rc=$?
        set -e
        if [[ "$rc" -ne 2 ]]; then
            echo "FAIL: invalid args '${call}' expected rc=2, got $rc" >&2
            return 1
        fi
    done
    echo "[ok] Parameter bounds negatives: 10 invalid numeric/range/mode invocations rejected (rc=2)"

    # 2. Pure --ref snapshot excludes unrelated untracked files (.env, private configs)
    local mock_repo="$stmp/mock_repo"
    mkdir -p "$mock_repo/experiments/linux"
    git -C "$mock_repo" init --quiet
    git -C "$mock_repo" config user.email "test@example.invalid"
    git -C "$mock_repo" config user.name "test"
    echo "committed-v1" > "$mock_repo/README.md"
    echo "runner-v1" > "$mock_repo/experiments/linux/run.sh"
    git -C "$mock_repo" add README.md experiments/linux/run.sh
    git -C "$mock_repo" commit --quiet -m "init"

    # Drop unrelated untracked secret + symlink + modified tracked script in mock_repo
    echo "SECRET_TOKEN=do-not-leak" > "$mock_repo/.env"
    echo "PRIVATE_CFG=1" > "$mock_repo/private.local.conf"
    echo "runner-v2-overlay" > "$mock_repo/experiments/linux/run.sh"
    echo "host-outside" > "$stmp/outside.txt"
    ln -s "$stmp/outside.txt" "$mock_repo/link_out.txt"
    mkdir -p "$mock_repo/link_dir_real"
    echo "inside" > "$mock_repo/link_dir_real/f.txt"
    ln -s "$mock_repo/link_dir_real" "$mock_repo/link_dir"

    local snap_pure="$stmp/snap_pure"
    stage_sanitized_repo "$mock_repo" "HEAD" "$snap_pure" >/dev/null
    if [[ -e "$snap_pure/.env" || -e "$snap_pure/private.local.conf" || -e "$snap_pure/link_out.txt" ]]; then
        echo "FAIL: pure --ref snapshot leaked untracked files" >&2
        return 1
    fi
    if [[ "$(cat "$snap_pure/experiments/linux/run.sh")" != "runner-v1" ]]; then
        echo "FAIL: pure --ref snapshot unexpectedly included working-tree edit" >&2
        return 1
    fi
    echo "[ok] Pure --ref snapshot excludes untracked .env/private files and uncommitted edits"

    # 3. Explicit overlay allows vetted regular file, records SHA-256, rejects symlinks & traversal
    local ov_manifest="$stmp/ov_manifest.txt"
    : > "$ov_manifest"
    validate_and_overlay_one_file "$(cd -P "$mock_repo" && pwd -P)" "$snap_pure" "experiments/linux/run.sh" "$ov_manifest"
    [[ "$(cat "$snap_pure/experiments/linux/run.sh")" == "runner-v2-overlay" ]] || { echo "FAIL: explicit overlay did not update file" >&2; return 1; }
    grep -q "  experiments/linux/run.sh$" "$ov_manifest" || { echo "FAIL: overlay manifest missing entry" >&2; return 1; }
    [[ ! -e "$snap_pure/.env" ]] || { echo "FAIL: unrelated .env appeared after explicit overlay" >&2; return 1; }

    mkdir "$stmp/outside_dir"
    ln -s "$stmp/outside_dir" "$snap_pure/link_dir_real"
    for bad_ov in "link_out.txt" "link_dir/f.txt" "link_dir_real/f.txt" "../outside.txt" "/etc/hosts" ".git/config" "does_not_exist.txt"; do
        if validate_and_overlay_one_file "$(cd -P "$mock_repo" && pwd -P)" "$snap_pure" "$bad_ov" "$ov_manifest" 2>/dev/null; then
            echo "FAIL: unsafe overlay path '${bad_ov}' was unexpectedly accepted" >&2
            return 1
        fi
    done
    echo "[ok] Explicit overlay: regular file copied+hashed; symlinks, dir-symlinks, traversal, .git, and missing files rejected"

    # 4. Cache isolation: extra stray .deb ignored; symlinked download target rejected; unverified Image ignored
    local mock_cache="$stmp/cache"
    prepare_cache_dirs "$mock_cache"
    mkdir "$stmp/linked-cache"
    ln -s "$stmp/outside_dir" "$stmp/linked-cache/src"
    if prepare_cache_dirs "$stmp/linked-cache" 2>/dev/null || [[ -e "$stmp/outside_dir/f.txt" ]]; then
        echo "FAIL: symlinked cache or overlay destination was not isolated" >&2
        return 1
    fi
    echo "good-deb-bytes" > "$mock_cache/debs/pkg_a.deb"
    echo "evil-unlisted-deb" > "$mock_cache/debs/evil_extra.deb"
    echo "unverified-stale-image" > "$mock_cache/Image-stale"
    local good_sha
    good_sha="$(sha256_of_file "$mock_cache/debs/pkg_a.deb")"
    stage_verified_debs_subset "$mock_cache/debs" "$stmp/staged_debs" "pool/main/p/pkg_a.deb|${good_sha}"
    [[ -f "$stmp/staged_debs/pkg_a.deb" ]] || { echo "FAIL: manifest deb not staged" >&2; return 1; }
    [[ ! -e "$stmp/staged_debs/evil_extra.deb" ]] || { echo "FAIL: unlisted extra .deb leaked into guest staging" >&2; return 1; }
    if stage_verified_debs_subset "$mock_cache/debs" "$stmp/staged_debs_bad" "pool/main/p/pkg_a.deb|0000000000000000" 2>/dev/null; then
        echo "FAIL: corrupted deb checksum unexpectedly accepted" >&2
        return 1
    fi
    ln -s "$stmp/outside.txt" "$mock_cache/symlink_artifact"
    if fetch_verified "https://invalid.example/none" "$good_sha" "$mock_cache/symlink_artifact" "$stmp" 2>/dev/null; then
        echo "FAIL: symlinked cache target unexpectedly accepted" >&2
        return 1
    fi
    echo "[ok] Cache hygiene: extra stray .debs ignored, corrupted checksum rejected, symlinked cache target rejected"

    # 5. --log-file protection: refuses existing files, symlinks, symlinked parent dirs, and in-checkout paths
    echo "do-not-overwrite" > "$stmp/existing.log"
    ln -s "$stmp/existing.log" "$stmp/link.log"
    mkdir -p "$stmp/real_log_dir"
    ln -s "$stmp/real_log_dir" "$stmp/sym_log_dir"
    if validate_safe_log_file "$stmp/existing.log" 2>/dev/null; then
        echo "FAIL: existing --log-file unexpectedly accepted" >&2
        return 1
    fi
    if validate_safe_log_file "$stmp/link.log" 2>/dev/null; then
        echo "FAIL: symlinked --log-file unexpectedly accepted" >&2
        return 1
    fi
    if validate_safe_log_file "$stmp/sym_log_dir/out.log" 2>/dev/null ||
       validate_safe_log_file "$stmp/sym_log_dir/nested/out.log" 2>/dev/null; then
        echo "FAIL: --log-file under symlinked parent dir unexpectedly accepted" >&2
        return 1
    fi
    if validate_safe_log_file "$REPO_ROOT_PHYS/in_repo.log" 2>/dev/null; then
        echo "FAIL: in-checkout --log-file unexpectedly accepted" >&2
        return 1
    fi
    validate_safe_log_file "/tmp/octoii-vz-selftest-nonexistent-$$.log" >/dev/null
    [[ "$(cat "$stmp/existing.log")" == "do-not-overwrite" ]] || { echo "FAIL: existing log file modified" >&2; return 1; }
    local ok_log
    ok_log="$(validate_safe_log_file "$stmp/fresh_dir/new.log")"
    echo "hello-log" > "$stmp/src.log"
    write_log_file_exclusive "$stmp/src.log" "$ok_log"
    [[ "$(cat "$ok_log")" == "hello-log" ]] || { echo "FAIL: fresh log write failed" >&2; return 1; }
    echo "[ok] --log-file protection: existing file, symlink, symlinked parent, and checkout paths rejected; /tmp and fresh exclusive write succeeded"

    # 6. Compile vz_runner.swift & vz_untar.c and verify vz_runner arg validation negatives
    if [[ "$(uname -s)" == "Darwin" ]]; then
        swiftc -O "$SCRIPT_DIR/vz_runner.swift" -o "$stmp/vz_runner"
        for vbad in "--cpus 0" "--cpus 99" "--mem-mib 128" "--timeout-s 5" "--timeout-s -1"; do
            set +e
            # shellcheck disable=SC2086
            "$stmp/vz_runner" --kernel /nonexistent --initrd /nonexistent --disk /nonexistent $vbad >/dev/null 2>&1
            rc=$?
            set -e
            if [[ "$rc" -ne 2 ]]; then
                echo "FAIL: vz_runner invalid args '${vbad}' expected rc=2, got $rc" >&2
                return 1
            fi
        done
    fi
    zig cc -target aarch64-linux-musl -static -O2 -Wall -Wextra -Werror "$SCRIPT_DIR/vz_untar.c" -o "$stmp/vz_untar"
    echo "[ok] vz_runner.swift arg bounds + vz_untar.c (-Wall -Wextra -Werror) verified"
    echo "PASS: Stage 5E VZ runner offline input-boundary self-tests complete"
}

if [[ "$SELF_TEST" == "true" ]]; then
    run_self_tests
    exit 0
fi

# ---------------------------------------------------------------------------
# Strict macOS arm64 Host & Hypervisor Guard
# ---------------------------------------------------------------------------
if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
    echo "ERROR: experiments/linux/vz_arm64.sh requires a macOS arm64 host (detected: $(uname -sm))" >&2
    exit 2
fi
if [[ "$(sysctl -n kern.hv_support 2>/dev/null || echo 0)" != "1" ]]; then
    echo "ERROR: macOS hypervisor support (kern.hv_support=1) is unavailable" >&2
    exit 2
fi
HOST_NCPUS="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
if (( CPUS > HOST_NCPUS )); then
    echo "ERROR: --cpus (${CPUS}) exceeds host logical CPUs (${HOST_NCPUS})" >&2
    exit 2
fi

if [[ -n "$LOG_FILE" ]]; then
    LOG_FILE="$(validate_safe_log_file "$LOG_FILE")" || exit 2
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5e-vz.XXXXXX")"
WORK_DIR_PHYS="$(cd -P "$WORK_DIR" && pwd -P)"
mkdir -p "$WORK_DIR_PHYS/dl"
TEMP_CACHE="false"
if [[ -n "$CACHE_DIR" ]]; then
    CACHE_DIR="$(resolve_outside_checkout "$CACHE_DIR")" || exit 2
else
    CACHE_DIR="$WORK_DIR_PHYS/cache"
    TEMP_CACHE="true"
fi

VZ_PID=""
cleanup() {
    local sig_rc=$?
    if [[ -n "$VZ_PID" ]] && kill -0 "$VZ_PID" 2>/dev/null; then
        kill -TERM "$VZ_PID" 2>/dev/null || true
        sleep 0.5
        if kill -0 "$VZ_PID" 2>/dev/null; then
            kill -KILL "$VZ_PID" 2>/dev/null || true
        fi
        wait "$VZ_PID" 2>/dev/null || true
    fi
    chmod -R u+rwx "$WORK_DIR_PHYS" 2>/dev/null || true
    rm -rf "$WORK_DIR_PHYS"
    return "$sig_rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
prepare_cache_dirs "$CACHE_DIR"

echo "=== Stage 5E Batch 2: Preparing Verified Isolated ARM64 Linux VM ==="
echo "host=$(uname -sm) mode=${MODE} ref=${GIT_REF} overlay_worktree=${OVERLAY_WORKTREE} extra_overlays=${#OVERLAY_FILES[@]} cpus=${CPUS} mem_mib=${MEM_MIB} tmpfs_mib=${TMPFS_MIB} timeout_s=${TIMEOUT_S} temp_cache=${TEMP_CACHE}"

# 1. Fetch & SHA-256 verify all official guest inputs (never writing predictable .tmp in shared cache)
fetch_verified "$UBUNTU_VMLINUZ_URL" "$UBUNTU_VMLINUZ_SHA" "$CACHE_DIR/vmlinuz-generic" "$WORK_DIR_PHYS/dl"
fetch_verified "$UBUNTU_INITRD_URL" "$UBUNTU_INITRD_SHA" "$CACHE_DIR/initrd-generic" "$WORK_DIR_PHYS/dl"
fetch_verified "$UBUNTU_ROOTFS_URL" "$UBUNTU_ROOTFS_SHA" "$CACHE_DIR/noble-server-cloudimg-arm64-root.tar.xz" "$WORK_DIR_PHYS/dl"
fetch_verified "$ZIG_LINUX_URL" "$ZIG_LINUX_SHA" "$CACHE_DIR/zig-aarch64-linux-${ZIG_TESTED_VERSION}.tar.xz" "$WORK_DIR_PHYS/dl"
fetch_verified "$GO_LINUX_URL" "$GO_LINUX_SHA" "$CACHE_DIR/go${GO_LINUX_VER}.linux-arm64.tar.gz" "$WORK_DIR_PHYS/dl"
fetch_verified "$OPENSSL_URL" "$OPENSSL_SHA256" "$CACHE_DIR/src/openssl-${OPENSSL_VERSION}.tar.gz" "$WORK_DIR_PHYS/dl"
fetch_verified "$LIBJUICE_URL" "$LIBJUICE_SHA256" "$CACHE_DIR/src/libjuice-${LIBJUICE_VERSION}.tar.gz" "$WORK_DIR_PHYS/dl"

for entry in "${UBUNTU_DEBS[@]}"; do
    rel="${entry%%|*}"
    sha="${entry##*|}"
    fetch_verified "${PORTS_BASE}/${rel}" "$sha" "$CACHE_DIR/debs/$(basename "$rel")" "$WORK_DIR_PHYS/dl"
done
echo "[ok] All official Ubuntu 24.04 kernel/initrd/rootfs/debs, Zig, Go, OpenSSL, and libjuice inputs SHA-256 verified"

# 2. Always decompress SHA-256-verified vmlinuz-generic into per-run private WORK_DIR (never trust cached uncompressed Image)
KERNEL_IMG="$WORK_DIR_PHYS/Image"
gunzip -c "$CACHE_DIR/vmlinuz-generic" > "$KERNEL_IMG"

cat > "$WORK_DIR_PHYS/entitlements.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.virtualization</key>
    <true/>
</dict>
</plist>
EOF

swiftc -O "$SCRIPT_DIR/vz_runner.swift" -o "$WORK_DIR_PHYS/vz_runner"
codesign --sign - --entitlements "$WORK_DIR_PHYS/entitlements.plist" --force "$WORK_DIR_PHYS/vz_runner" >/dev/null 2>&1

zig cc -target aarch64-linux-musl -static -O2 -Wall -Wextra -Werror "$SCRIPT_DIR/vz_untar.c" -o "$WORK_DIR_PHYS/octoii-untar"

# 3. Build initramfs overlay
OV_DIR="$WORK_DIR_PHYS/ov"
mkdir -p "$OV_DIR"
cp "$WORK_DIR_PHYS/octoii-untar" "$OV_DIR/octoii-untar"
cat > "$OV_DIR/octoii-init" <<INITEOF
#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /proc /sys /dev /dev/pts /run /newroot
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts
mount -t devpts devpts /dev/pts 2>/dev/null || true

ip link set lo up 2>/dev/null || true

mount -t tmpfs -o size=${TMPFS_MIB}M tmpfs /newroot
/octoii-untar /dev/vda /newroot || {
    echo "OCTOII_UNTAR_FAILED"
    echo "OCTOII_VM_EXIT_CODE=2"
    echo o > /proc/sysrq-trigger 2>/dev/null || poweroff -f
    sleep 10
}

mkdir -p /newroot/proc /newroot/sys /newroot/dev /newroot/dev/pts /newroot/run /newroot/tmp
mount --bind /proc /newroot/proc
mount --bind /sys /newroot/sys
mount --bind /dev /newroot/dev
mount --bind /dev/pts /newroot/dev/pts
chmod 1777 /newroot/tmp

chroot /newroot /bin/bash /work/guest_verify.sh
rc=\$?
echo "OCTOII_VM_EXIT_CODE=\$rc"

sync
echo o > /proc/sysrq-trigger 2>/dev/null || poweroff -f 2>/dev/null || halt -f
sleep 10
INITEOF
chmod +x "$OV_DIR/octoii-init" "$OV_DIR/octoii-untar"
(cd "$OV_DIR" && printf 'octoii-init\noctoii-untar\n' | cpio -o -H newc --quiet) | gzip -9 > "$WORK_DIR_PHYS/overlay.cpio.gz"

INITRD_OUT="$WORK_DIR_PHYS/initrd-octoii"
cp "$CACHE_DIR/initrd-generic" "$INITRD_OUT"
sz="$(stat -f %z "$INITRD_OUT")"
pad=$(( (4 - (sz % 4)) % 4 ))
if [[ "$pad" -gt 0 ]]; then
    dd if=/dev/zero bs=1 count="$pad" status=none >> "$INITRD_OUT"
fi
cat "$WORK_DIR_PHYS/overlay.cpio.gz" >> "$INITRD_OUT"

# 4. Assemble isolated read-only rootfs + strictly verified per-manifest artifacts
ROOT_STAGE="$WORK_DIR_PHYS/root"
mkdir -p "$ROOT_STAGE/work/zig" "$ROOT_STAGE/work/go" "$ROOT_STAGE/work/debs" "$ROOT_STAGE/work/src-cache" "$ROOT_STAGE/work/gomodcache" "$ROOT_STAGE/usr/local/bin"

echo "==> Staging Ubuntu 24.04 ARM64 cloudimg rootfs + verified toolchains + sanitized repo snapshot..."
tar -xJf "$CACHE_DIR/noble-server-cloudimg-arm64-root.tar.xz" \
    --exclude='./dev/*' --exclude='dev/*' \
    --exclude='./var/lib/snapd/void' --exclude='var/lib/snapd/void' \
    -C "$ROOT_STAGE"
chmod -R u+rwX "$ROOT_STAGE" 2>/dev/null || true

tar -xJf "$CACHE_DIR/zig-aarch64-linux-${ZIG_TESTED_VERSION}.tar.xz" --strip-components=1 -C "$ROOT_STAGE/work/zig"
tar -xzf "$CACHE_DIR/go${GO_LINUX_VER}.linux-arm64.tar.gz" --strip-components=1 -C "$ROOT_STAGE/work/go"

# Copy ONLY the manifest-listed, individually SHA-256-verified .debs and source tarballs
stage_verified_debs_subset "$CACHE_DIR/debs" "$ROOT_STAGE/work/debs" "${UBUNTU_DEBS[@]}"
verify_sha256_file "$OPENSSL_SHA256" "$CACHE_DIR/src/openssl-${OPENSSL_VERSION}.tar.gz"
verify_sha256_file "$LIBJUICE_SHA256" "$CACHE_DIR/src/libjuice-${LIBJUICE_VERSION}.tar.gz"
cp -P "$CACHE_DIR/src/openssl-${OPENSSL_VERSION}.tar.gz" "$ROOT_STAGE/work/src-cache/"
cp -P "$CACHE_DIR/src/libjuice-${LIBJUICE_VERSION}.tar.gz" "$ROOT_STAGE/work/src-cache/"

cat > "$ROOT_STAGE/usr/local/bin/cc" <<'EOF'
#!/bin/sh
exec /work/zig/zig cc "$@"
EOF
cat > "$ROOT_STAGE/usr/local/bin/gcc" <<'EOF'
#!/bin/sh
exec /work/zig/zig cc "$@"
EOF
cat > "$ROOT_STAGE/usr/local/bin/c++" <<'EOF'
#!/bin/sh
exec /work/zig/zig c++ "$@"
EOF
chmod +x "$ROOT_STAGE/usr/local/bin/cc" "$ROOT_STAGE/usr/local/bin/gcc" "$ROOT_STAGE/usr/local/bin/c++"

# Sanitized Git snapshot of ONLY the requested committed --ref (default: HEAD)
HOST_EPOCH="$(date -u +%s)"
RESOLVED_COMMIT_SHA="$(stage_sanitized_repo "$REPO_ROOT_PHYS" "$GIT_REF" "$ROOT_STAGE/work/repo")"

# Explicit opt-in overlay ONLY (never traverses git status --untracked-files=all)
OVERLAY_MANIFEST="$ROOT_STAGE/work/overlay_manifest.txt"
: > "$OVERLAY_MANIFEST"
OVERLAY_COUNT=0
REQUESTED_OVERLAYS=()
if [[ "$OVERLAY_WORKTREE" == "true" ]]; then
    for rel_f in "${WORKTREE_OVERLAY_ALLOWLIST[@]}"; do
        if [[ -e "$REPO_ROOT_PHYS/$rel_f" || -L "$REPO_ROOT_PHYS/$rel_f" ]]; then
            REQUESTED_OVERLAYS+=("$rel_f")
        fi
    done
fi
if [[ "${#OVERLAY_FILES[@]}" -gt 0 ]]; then
    for rel_f in "${OVERLAY_FILES[@]}"; do
        REQUESTED_OVERLAYS+=("$rel_f")
    done
fi
if [[ "${#REQUESTED_OVERLAYS[@]}" -gt 0 ]]; then
    SEEN_OVERLAYS=""
    for rel_f in "${REQUESTED_OVERLAYS[@]}"; do
        case $'\n'"$SEEN_OVERLAYS"$'\n' in
            *$'\n'"$rel_f"$'\n'*) continue ;;
        esac
        SEEN_OVERLAYS+="${rel_f}"$'\n'
        validate_and_overlay_one_file "$REPO_ROOT_PHYS" "$ROOT_STAGE/work/repo" "$rel_f" "$OVERLAY_MANIFEST"
        OVERLAY_COUNT=$((OVERLAY_COUNT + 1))
    done
fi
echo "[ok] Sanitized guest repo staged (ref=${GIT_REF} commit=${RESOLVED_COMMIT_SHA}, overlaid_files=${OVERLAY_COUNT})"
if [[ "$OVERLAY_COUNT" -gt 0 ]]; then
    sed 's/^/     overlay: /' "$OVERLAY_MANIFEST"
fi

# Populate a FRESH per-run GOMODCACHE strictly from the guest snapshot's relay/go.mod + go.sum
# and experiments/relay/go.mod + go.sum, running `go mod verify` on each (never copies or
# chmods the user's GOMODCACHE!).
FRESH_GOMODCACHE="$WORK_DIR_PHYS/gomodcache"
mkdir -p "$FRESH_GOMODCACHE"
HOST_GOMODCACHE="$(go env GOMODCACHE 2>/dev/null || true)"
LOCAL_GOPROXY="https://proxy.golang.org,direct"
if [[ -n "$HOST_GOMODCACHE" && -d "$HOST_GOMODCACHE/cache/download" ]]; then
    LOCAL_GOPROXY="file://${HOST_GOMODCACHE}/cache/download,https://proxy.golang.org,direct"
fi
(
    cd "$ROOT_STAGE/work/repo/relay"
    GOMODCACHE="$FRESH_GOMODCACHE" GOPROXY="$LOCAL_GOPROXY" go mod download
    GOMODCACHE="$FRESH_GOMODCACHE" GOPROXY="off" go mod verify >/dev/null
)
if [[ -f "$ROOT_STAGE/work/repo/experiments/relay/go.mod" ]]; then
    (
        cd "$ROOT_STAGE/work/repo/experiments/relay"
        GOMODCACHE="$FRESH_GOMODCACHE" GOPROXY="$LOCAL_GOPROXY" go mod download
        GOMODCACHE="$FRESH_GOMODCACHE" GOPROXY="off" go mod verify >/dev/null
    )
fi
cp -R "$FRESH_GOMODCACHE/"* "$ROOT_STAGE/work/gomodcache/"
chmod -R u+rwX "$ROOT_STAGE/work/gomodcache" 2>/dev/null || true
echo "[ok] Fresh per-run Go module cache populated and verified from guest snapshot relay + experiments/relay go.sum"

# 5. Write guest verification script
cat > "$ROOT_STAGE/work/guest_verify.sh" <<GUESTEOF
#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/bin:/work/zig:/work/go/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export HOME="/tmp/home"
export XDG_CACHE_HOME="/tmp/cache"
export ZIG_GLOBAL_CACHE_DIR="/tmp/zig-cache"
export GOCACHE="/tmp/go-cache"
export GOPATH="/tmp/gopath"
export GOMODCACHE="/work/gomodcache"
export GOPROXY="off"
export CC="/usr/local/bin/cc"
export TMPDIR="/tmp"
mkdir -p "\$HOME" "\$XDG_CACHE_HOME" "\$ZIG_GLOBAL_CACHE_DIR" "\$GOCACHE" "\$GOPATH"

# Sync airgapped guest clock from host UTC epoch so make mtimes and X.509 cert validity match
date -u -s "@${HOST_EPOCH}" >/dev/null

# Unpack verified Ubuntu 24.04 make + binutils .debs into guest rootfs
for deb in /work/debs/*.deb; do
    dpkg-deb -x "\$deb" /
done
ldconfig 2>/dev/null || true

echo "=== LINUX_ARM64_VM_FULL_ENV ==="
echo "classification=macOS-VZ-ARM64-Linux-VM (NOT bare-metal, NOT x86_64)"
echo "uname=\$(uname -a)"
echo "os_release=\$(. /etc/os-release && printf '%s' "\${PRETTY_NAME:-unknown}")"
echo "ldd=\$(ldd --version | head -n 1)"
echo "tools: readelf=\$(readelf --version | head -n 1) | nm=\$(nm --version | head -n 1) | make=\$(make --version | head -n 1)"
echo "tools: git=\$(git --version) | python3=\$(python3 --version) | perl=\$(perl -e 'print \$^V') | sys_openssl=\$(openssl version)"
echo "tools: zig=\$(zig version) | go=\$(go version)"
echo "net_ifaces=\$(ls /sys/class/net | tr '\n' ' ')"
echo "nproc=\$(nproc) mem_kib=\$(awk '/^MemTotal:/{print \$2}' /proc/meminfo)"

cd /work/repo

GUEST_HEAD="\$(git rev-parse HEAD)"
echo "git_head_guest=\${GUEST_HEAD} expected_commit=${RESOLVED_COMMIT_SHA} overlaid_files=${OVERLAY_COUNT}"
if [[ "\$GUEST_HEAD" != "${RESOLVED_COMMIT_SHA}" ]]; then
    echo "ERROR: guest git HEAD mismatch (\$GUEST_HEAD != ${RESOLVED_COMMIT_SHA})" >&2
    exit 1
fi
if [[ -s /work/overlay_manifest.txt ]]; then
    echo "overlay_manifest_begin"
    cat /work/overlay_manifest.txt
    echo "overlay_manifest_end"
else
    echo "overlay_manifest=none (pure committed snapshot)"
fi
git status --short

if [[ ! -f experiments/linux/run.sh ]]; then
    if [[ "${MODE}" == "smoke" ]]; then
        echo "[info] experiments/linux/run.sh is not yet in committed ref ${RESOLVED_COMMIT_SHA} (pure snapshot smoke); verifying clean committed snapshot only"
        echo "ALL_LINUX_ARM64_VM_PURE_SNAPSHOT_SMOKE_PASSED"
        exit 0
    else
        echo "ERROR: experiments/linux/run.sh not present in committed ref ${RESOLVED_COMMIT_SHA}; pass --overlay-worktree to test uncommitted Stage 5E scripts on top of --ref" >&2
        exit 2
    fi
fi

echo "=== [A] linux/run.sh --self-test natively on Linux /proc ==="
bash experiments/linux/run.sh --self-test

if [[ "${MODE}" == "smoke" ]]; then
    echo "ALL_LINUX_ARM64_VM_SMOKE_CHECKS_PASSED"
    exit 0
fi

if [[ "${MODE}" == "managed-relay" ]]; then
    echo "=== [F1F2-VM] Native Linux ARM64 VM 0.5.0 F1/F2 Managed Relay + Single-Use Invite Verification ==="
    OSSL_CACHE="/tmp/octoii-ossl-lib64"
    OSSL_BUILD="/tmp/octoii-ossl-build"
    F1F2_LOG_DIR="\$(mktemp -d /tmp/octoii-f1f2-logs.XXXXXX)"
    F1F2_RUN_TOKEN="octoii-f1f2-vm-\$\$-\$(date +%s)"
    export OCTOII_LINUX_RUN_TOKEN="\$F1F2_RUN_TOKEN"
    mkdir -p "\$OSSL_CACHE" "\$OSSL_BUILD"
    echo "${OPENSSL_SHA256}  /work/src-cache/openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c -
    tar -xzf /work/src-cache/openssl-${OPENSSL_VERSION}.tar.gz -C "\$OSSL_BUILD"
    (
        cd "\$OSSL_BUILD/openssl-${OPENSSL_VERSION}"
        ./Configure linux-aarch64 --prefix="\$OSSL_CACHE" --libdir=lib64 no-tests no-docs "-Wl,-rpath,\$OSSL_CACHE/lib64" >/dev/null
        make -j"${CPUS}" >/dev/null
        make install_sw >/dev/null
    )
    rm -rf "\$OSSL_BUILD"
    echo "[ok] Built pinned OpenSSL ${OPENSSL_VERSION} into \$OSSL_CACHE (\$("\$OSSL_CACHE/bin/openssl" version))"

    check_f1f2_log_clean() {
        local label="\$1" rc="\$2" log_file="\$3"
        if [[ "\$rc" -ne 0 ]]; then
            echo "FAIL: \${label} exited with non-zero status rc=\${rc}" >&2
            return 1
        fi
        if grep -Eiq '(segmentation fault|sigsegv|sigabrt|sigbus|(^|[[:space:]])aborted([[:space:]]*\(core dumped\)|[[:space:]]*\$)|panic:|fatal error:|reached unreachable|stack trace|core dumped|WARNING: DATA RACE)' "\$log_file"; then
            echo "FAIL: \${label} emitted crash/panic/race signature in log despite rc=\${rc}" >&2
            return 1
        fi
        return 0
    }

    # Negative controls: verify check_f1f2_log_clean rejects rc=0 + crash signature AND non-zero rc
    printf 'PASS_ALL_F2_INVITE\nSegmentation fault at address 0x0\n' > "\$F1F2_LOG_DIR/neg_crash.log"
    if check_f1f2_log_clean "neg-crash-text" 0 "\$F1F2_LOG_DIR/neg_crash.log" >/dev/null 2>&1; then
        echo "FAIL: negative control did not catch rc=0 + segfault text" >&2
        exit 1
    fi
    printf 'clean output\n' > "\$F1F2_LOG_DIR/neg_rc.log"
    if check_f1f2_log_clean "neg-nonzero-rc" 139 "\$F1F2_LOG_DIR/neg_rc.log" >/dev/null 2>&1; then
        echo "FAIL: negative control did not catch non-zero rc=139" >&2
        exit 1
    fi
    echo "[ok] F1/F2 exit-code & crash/race-signature gate negative controls verified"

    run_f1f2_step() {
        local step_id="\$1"
        local expected_marker="\$2"
        shift 2
        local log_file="\$F1F2_LOG_DIR/\${step_id}.log"
        local rc=0
        set +e
        "\$@" >"\$log_file" 2>&1
        rc=\$?
        set -e
        cat "\$log_file"
        if ! check_f1f2_log_clean "\$step_id" "\$rc" "\$log_file"; then
            echo "=== [F1F2-VM FAIL] step=\${step_id} rc=\${rc} ===" >&2
            dmesg | tail -n 20 >&2 || true
            exit 1
        fi
        if [[ -n "\$expected_marker" ]] && ! grep -Fq "\$expected_marker" "\$log_file"; then
            echo "FAIL: \${step_id} exited 0 without expected marker '\${expected_marker}'" >&2
            exit 1
        fi
        echo "[ok] \${step_id}: rc=\${rc}, clean log, marker verified"
    }

    echo "=== [F1F2-VM.1] Standalone Go Relay go vet & go test -race ==="
    run_f1f2_step "go-relay-race" "" bash -euo pipefail -c 'cd relay && go vet ./... && go test -race -count=1 ./... && cd ../experiments/relay && go vet ./...'

    echo "=== [F1F2-VM.2] Real standalone Go Relay + zig build exp-relay-managed (ReleaseSafe) ==="
    run_f1f2_step "exp-relay-managed" "PASS 11/11" zig build exp-relay-managed -j2 -Doptimize=ReleaseSafe -Dopenssl-prefix="\$OSSL_CACHE"

    echo "=== [F1F2-VM.3] Real standalone Go Relay + zig build exp-relay-invite (ReleaseSafe) ==="
    run_f1f2_step "exp-relay-invite" "PASS_ALL_F2_INVITE" zig build exp-relay-invite -j2 -Doptimize=ReleaseSafe -Dopenssl-prefix="\$OSSL_CACHE"

    echo "=== [F1F2-VM.3b] Real standalone Go Relay + zig build exp-origin-repair (0.6.0 Checkpoints 1-3, ReleaseSafe) ==="
    run_f1f2_step "exp-origin-repair" "PASS_ALL_060_ORIGIN_REPAIR" zig build exp-origin-repair -j2 -Doptimize=ReleaseSafe -Dopenssl-prefix="\$OSSL_CACHE"

    echo "=== [F1F2-VM.4] Deterministic S3 replay (all 6 scenarios incl. contact-sync + invite, ReleaseSafe) ==="
    run_f1f2_step "exp-sim" "=== S3 DETERMINISTIC REPLAY COMPLETE (ALL INVARIANTS VERIFIED) ===" zig build exp-sim -j2 -Doptimize=ReleaseSafe -Dopenssl-prefix="\$OSSL_CACHE"

    echo "=== [F1F2-VM.5] Single-loop Linux epoll host consumer (zig build exp-host-loop, ReleaseSafe) ==="
    run_f1f2_step "exp-host-loop" "PASS: single-loop both-ends OS multiplexer (epoll)" zig build exp-host-loop -j2 -Doptimize=ReleaseSafe -Dopenssl-prefix="\$OSSL_CACHE"

    echo "=== [F1F2-VM.6] Native Linux ReleaseSafe zig build test -j2 ==="
    run_f1f2_step "zig-build-test" "" zig build test -j2 -Doptimize=ReleaseSafe -Dopenssl-prefix="\$OSSL_CACHE" --summary all

    echo "=== [F1F2-VM.7] Standalone out-of-tree package consumers (minimal + contract F1/F2 + epoll host-loop, ReleaseSafe) ==="
    run_f1f2_step "consumer-minimal" "PASS: minimal external consumer verified" bash experiments/consumer/run.sh --minimal --optimize ReleaseSafe --openssl-prefix "\$OSSL_CACHE"
    run_f1f2_step "consumer-contract" "PASS: Stage 5C external consumer public API & error contract verified" bash experiments/consumer/run.sh --contract --optimize ReleaseSafe --openssl-prefix "\$OSSL_CACHE"
    run_f1f2_step "consumer-host-loop" "PASS: single-loop both-ends OS multiplexer (epoll)" bash experiments/consumer/run.sh --host-loop --optimize ReleaseSafe --openssl-prefix "\$OSSL_CACHE"

    echo "=== [F1F2-VM.8] Residual process & kernel fault audit ==="
    RESIDUAL=""
    SELF_PID="\$\$"
    for p in /proc/[0-9]*; do
        pid="\${p#/proc/}"
        [[ "\$pid" == "\$SELF_PID" ]] && continue
        [[ -r "\$p/cmdline" ]] || continue
        cmd="\$({ tr '\0' ' ' < "\$p/cmdline"; } 2>/dev/null || true)"
        env_data=""
        if [[ -n "\$cmd" && -r "\$p/environ" ]]; then
            env_data="\$({ tr '\0' '\n' < "\$p/environ"; } 2>/dev/null || true)"
        fi
        if [[ "\$cmd" == *octoii-relay* || "\$cmd" == *exp-relay-* || "\$cmd" == *exp-origin-repair* || "\$cmd" == *exp-host-loop* || "\$cmd" == *octoii-consumer* || "\$env_data" == *"OCTOII_LINUX_RUN_TOKEN=\${F1F2_RUN_TOKEN}"* ]]; then
            ppid="\$(awk '/^PPid:/{print \$2; exit}' "\$p/status" 2>/dev/null || true)"
            if [[ "\$ppid" == "\$SELF_PID" && "\$cmd" == *"/bin/bash"* ]]; then
                continue
            fi
            RESIDUAL+="\${pid} \${cmd}"\$'\n'
        fi
    done
    if [[ -n "\$RESIDUAL" ]]; then
        echo "FAIL: residual octoii processes detected after F1/F2 Linux VM verification:" >&2
        printf '%s' "\$RESIDUAL" >&2
        exit 1
    fi
    if dmesg 2>/dev/null | grep -Eiq '(segfault at|unhandled.*fault|Out of memory: Killed process|traps:.*general protection)'; then
        echo "FAIL: kernel fault/OOM signature detected in dmesg:" >&2
        dmesg | grep -Ei '(segfault at|unhandled.*fault|Out of memory: Killed process|traps:.*general protection)' >&2
        exit 1
    fi
    echo "[ok] Cleanup audit: 0 residual octoii/relay/consumer processes, 0 kernel fault/OOM signatures in dmesg"

    rm -rf "\$OSSL_CACHE" "\$F1F2_LOG_DIR"
    echo "ALL_LINUX_ARM64_VM_MANAGED_RELAY_CHECKS_PASSED"
    exit 0
fi

if [[ "${MODE}" == "relay-dist" ]]; then
    echo "=== [RELAY-DIST-VM] Native Linux ARM64 VM 0.6.0 Dual-Arch Linux Relay Release & Minimal VPS Rehearsal ==="
    OSSL_CACHE="/tmp/octoii-ossl-lib64"
    OSSL_BUILD="/tmp/octoii-ossl-build"
    DIST_OUT="/tmp/octoii-dist-vm"
    VPS_TMP="/tmp/octoii-vps-rehearsal"
    rm -rf "\$OSSL_CACHE" "\$OSSL_BUILD" "\$DIST_OUT" "\$VPS_TMP"
    mkdir -p "\$OSSL_CACHE" "\$OSSL_BUILD" "\$VPS_TMP"
    echo "${OPENSSL_SHA256}  /work/src-cache/openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c -
    tar -xzf /work/src-cache/openssl-${OPENSSL_VERSION}.tar.gz -C "\$OSSL_BUILD"
    (
        cd "\$OSSL_BUILD/openssl-${OPENSSL_VERSION}"
        ./Configure linux-aarch64 --prefix="\$OSSL_CACHE" --libdir=lib64 no-tests no-docs "-Wl,-rpath,\$OSSL_CACHE/lib64" >/dev/null
        make -j"${CPUS}" >/dev/null
        make install_sw >/dev/null
    )
    rm -rf "\$OSSL_BUILD"
    echo "[ok] Built pinned OpenSSL ${OPENSSL_VERSION} into \$OSSL_CACHE (\$("\$OSSL_CACHE/bin/openssl" version))"

    echo "=== [RELAY-DIST-VM.1] Full Stage 5D release rehearsal on native Linux aarch64 (2x repro linux/amd64+arm64, epoll consumers, Negatives 1-10) ==="
    bash experiments/release/rehearsal.sh --ref HEAD --out "\$DIST_OUT" --openssl-prefix "\$OSSL_CACHE"

    echo "=== [RELAY-DIST-VM.2] Independent GNU readelf ELF64 arch & static (zero INTERP/DYNAMIC) check ==="
    AMD64_BIN="\$(awk -F= '\$1=="relay_linux_amd64_binary"{print \$2; exit}' "\$DIST_OUT/manifest.txt")"
    ARM64_BIN="\$(awk -F= '\$1=="relay_linux_arm64_binary"{print \$2; exit}' "\$DIST_OUT/manifest.txt")"
    for spec in "\${AMD64_BIN}:Advanced Micro Devices X86-64" "\${ARM64_BIN}:AArch64"; do
        bname="\${spec%%:*}"
        bmach="\${spec#*:}"
        echo "--- readelf -h \$bname ---"
        readelf -h "\$DIST_OUT/\$bname" | grep -E 'Class:|Data:|Type:|Machine:'
        readelf -h "\$DIST_OUT/\$bname" | grep -q "Class:.*ELF64"
        readelf -h "\$DIST_OUT/\$bname" | grep -q "Machine:.*\${bmach}"
        if readelf -l "\$DIST_OUT/\$bname" | grep -Eq 'INTERP|DYNAMIC'; then
            echo "FAIL: dynamic INTERP/DYNAMIC segment found in \$bname" >&2
            exit 1
        fi
        echo "[ok] GNU readelf verified static ELF64 (\${bmach}): \$bname"
    done

    echo "=== [RELAY-DIST-VM.3] Standalone --verify-bundle --smoke-matching-relay on native Linux aarch64 ==="
    bash experiments/release/rehearsal.sh --verify-bundle "\$DIST_OUT" --ref HEAD --smoke-matching-relay --openssl-prefix "\$OSSL_CACHE"

    echo "=== [RELAY-DIST-VM.4] Minimal VPS operator lifecycle (-managed-host-file only, empty table, SIGTERM upgrade/rollback restart) ==="
    LD_LIBRARY_PATH="\$OSSL_CACHE/lib64" "\$OSSL_CACHE/bin/openssl" ecparam -name prime256v1 -genkey -noout -out "\$VPS_TMP/server.key"
    chmod 600 "\$VPS_TMP/server.key"
    cat > "\$VPS_TMP/srv.cnf" <<'VEOF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = relay.example.invalid
[v3_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,keyCertSign
extendedKeyUsage = serverAuth
subjectAltName = DNS:relay.example.invalid,IP:127.0.0.1
VEOF
    LD_LIBRARY_PATH="\$OSSL_CACHE/lib64" "\$OSSL_CACHE/bin/openssl" req -new -x509 -key "\$VPS_TMP/server.key" -out "\$VPS_TMP/server.crt" -days 1 -config "\$VPS_TMP/srv.cnf" 2>/dev/null
    cat > "\$VPS_TMP/cli.cnf" <<'VEOF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = host-device
[v3_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
VEOF
    LD_LIBRARY_PATH="\$OSSL_CACHE/lib64" "\$OSSL_CACHE/bin/openssl" genpkey -algorithm ED25519 -out "\$VPS_TMP/host.key" 2>/dev/null
    chmod 600 "\$VPS_TMP/host.key"
    LD_LIBRARY_PATH="\$OSSL_CACHE/lib64" "\$OSSL_CACHE/bin/openssl" req -new -x509 -key "\$VPS_TMP/host.key" -out "\$VPS_TMP/host.crt" -days 1 -config "\$VPS_TMP/cli.cnf" 2>/dev/null
    LD_LIBRARY_PATH="\$OSSL_CACHE/lib64" "\$OSSL_CACHE/bin/openssl" genpkey -algorithm ED25519 -out "\$VPS_TMP/dialer.key" 2>/dev/null
    chmod 600 "\$VPS_TMP/dialer.key"
    LD_LIBRARY_PATH="\$OSSL_CACHE/lib64" "\$OSSL_CACHE/bin/openssl" req -new -x509 -key "\$VPS_TMP/dialer.key" -out "\$VPS_TMP/dialer.crt" -days 1 -config "\$VPS_TMP/cli.cnf" 2>/dev/null
    HOST_HEX="\$(LD_LIBRARY_PATH="\$OSSL_CACHE/lib64" "\$OSSL_CACHE/bin/openssl" x509 -in "\$VPS_TMP/host.crt" -pubkey -noout | LD_LIBRARY_PATH="\$OSSL_CACHE/lib64" "\$OSSL_CACHE/bin/openssl" pkey -pubin -outform DER 2>/dev/null | python3 -c 'import sys; d=sys.stdin.buffer.read(); assert len(d)==44; print(d[12:].hex())')"
    printf '# Provision Host once (no -allow file needed)\n%s\n' "\$HOST_HEX" > "\$VPS_TMP/managed-hosts.txt"
    VPS_PORT="\$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

    # Start generation 1 with ONLY -managed-host-file, verify CTRL_HELLO + graceful SIGTERM, then restart generation 2 on same port/files!
    for gen in 1 2; do
        "\$DIST_OUT/\$ARM64_BIN" \
            -listen "127.0.0.1:\$VPS_PORT" \
            -path /relay \
            -tls-cert "\$VPS_TMP/server.crt" \
            -tls-key "\$VPS_TMP/server.key" \
            -managed-host-file "\$VPS_TMP/managed-hosts.txt" \
            2>"\$VPS_TMP/relay_gen\${gen}.log" &
        VPID=\$!
        VOK="false"
        for _ in \$(seq 1 60); do
            kill -0 "\$VPID" 2>/dev/null || break
            if python3 -E - "\$VPS_PORT" "\$VPS_TMP/server.crt" "\$VPS_TMP/host.crt" "\$VPS_TMP/host.key" "\$VPS_TMP/dialer.crt" "\$VPS_TMP/dialer.key" "\$HOST_HEX" <<'PY' 2>"\$VPS_TMP/vps_gen\${gen}.err"
import base64, hashlib, os, socket, ssl, struct, sys
port = int(sys.argv[1])
ca, hcrt, hkey, dcrt, dkey, hhex = sys.argv[2:8]
def mk(crt, key):
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(certfile=crt, keyfile=key)
    return ctx
hctx = mk(hcrt, hkey)
dctx = mk(dcrt, dkey)
# 1. Empty-table readiness: distinct dialer targeting configured-but-unsynced Host receives 503; unknown target receives 403
with socket.create_connection(("127.0.0.1", port), timeout=1.5) as s:
    with dctx.wrap_socket(s, server_hostname="127.0.0.1") as tls:
        tls.sendall((f"GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-WebSocket-Protocol: octoii-relay.v1\r\nX-Octoii-Relay-Role: dialer\r\nX-Octoii-Relay-Target: {hhex}\r\nConnection: close\r\n\r\n").encode())
        resp = tls.recv(256)
        assert resp.startswith(b"HTTP/1.1 503"), f"expected 503, got {resp!r}"
with socket.create_connection(("127.0.0.1", port), timeout=1.5) as s:
    with dctx.wrap_socket(s, server_hostname="127.0.0.1") as tls:
        tls.sendall(("GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\nSec-WebSocket-Protocol: octoii-relay.v1\r\nX-Octoii-Relay-Role: dialer\r\nX-Octoii-Relay-Target: " + "00"*31 + "01\r\nConnection: close\r\n\r\n").encode())
        resp = tls.recv(256)
        assert resp.startswith(b"HTTP/1.1 403"), f"expected 403, got {resp!r}"
# 2. Managed Host control channel connects and receives 41B 0x10 CTRL_HELLO
k = base64.b64encode(os.urandom(16)).decode()
with socket.create_connection(("127.0.0.1", port), timeout=1.5) as s:
    with hctx.wrap_socket(s, server_hostname="127.0.0.1") as tls:
        tls.sendall((f"GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {k}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: octoii-relay-control.v1\r\n\r\n").encode())
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            c = tls.recv(1024)
            if not c: raise EOFError()
            raw.extend(c)
        i = raw.index(b"\r\n\r\n")
        assert raw[:i].startswith(b"HTTP/1.1 101"), f"expected 101, got {raw[:i]!r}"
        rest = bytearray(raw[i+4:])
        while len(rest) < 43:
            c = tls.recv(256)
            if not c: raise EOFError()
            rest.extend(c)
        assert rest[0] == 0x82 and rest[1] == 41 and rest[2] == 0x10, f"bad CTRL_HELLO {rest[:4].hex()}"
PY
            then
                VOK="true"
                break
            fi
            sleep 0.05
        done
        kill -TERM "\$VPID" 2>/dev/null || true
        wait "\$VPID"
        if [[ "\$VOK" != "true" ]]; then
            echo "FAIL: minimal VPS gen \${gen} check failed" >&2
            cat "\$VPS_TMP/vps_gen\${gen}.err" >&2 || true
            cat "\$VPS_TMP/relay_gen\${gen}.log" >&2 || true
            exit 1
        fi
        grep -q "allowed_peers=0 managed_hosts=1" "\$VPS_TMP/relay_gen\${gen}.log"
        grep -q "octoii-relay shutting down" "\$VPS_TMP/relay_gen\${gen}.log"
        echo "[ok] Minimal VPS gen \${gen} verified (managed-host-file only, allowed_peers=0 managed_hosts=1, empty-table 503, CTRL_HELLO, graceful SIGTERM)"
    done

    echo "=== [RELAY-DIST-VM.5] Residual process & kernel fault audit ==="
    if ps aux | grep -E 'octoii-relay|octoii-consumer' | grep -v grep >/dev/null 2>&1; then
        echo "FAIL: residual octoii process found after relay-dist run" >&2
        exit 1
    fi
    if dmesg 2>/dev/null | grep -Eiq '(segfault at|unhandled.*fault|Out of memory: Killed process|traps:.*general protection)'; then
        echo "FAIL: kernel fault/OOM signature detected in dmesg" >&2
        exit 1
    fi
    echo "[ok] Cleanup audit: 0 residual octoii processes, 0 kernel fault/OOM signatures in dmesg"

    rm -rf "\$OSSL_CACHE" "\$DIST_OUT" "\$VPS_TMP"
    echo "ALL_LINUX_ARM64_VM_RELAY_DIST_CHECKS_PASSED"
    exit 0
fi

if [[ "${MODE}" == "e4" ]]; then
    echo "=== [E4-VM] Native Linux ARM64 VM 0.4.0 E4 Cross-Interface Acceptance Rehearsal ==="
    OSSL_CACHE="/tmp/octoii-ossl-lib64"
    OSSL_BUILD="/tmp/octoii-ossl-build"
    mkdir -p "\$OSSL_CACHE" "\$OSSL_BUILD"
    tar -xzf /work/src-cache/openssl-${OPENSSL_VERSION}.tar.gz -C "\$OSSL_BUILD"
    (
        cd "\$OSSL_BUILD/openssl-${OPENSSL_VERSION}"
        ./Configure linux-aarch64 --prefix="\$OSSL_CACHE" --libdir=lib64 no-tests no-docs >/dev/null
        make -j"${CPUS}" >/dev/null
        make install_sw >/dev/null
    )
    rm -rf "\$OSSL_BUILD"
    echo "[ok] Built pinned OpenSSL ${OPENSSL_VERSION} into \$OSSL_CACHE"

    echo "=== [E4-VM.1] Standalone public-API exp-e4-accept + octoii-relay + multi-interface (lo / octoii0 / octoii1) + real ip link del/add ==="
    ./experiments/e4/rehearse.sh --optimize ReleaseSafe --openssl-prefix "\$OSSL_CACHE" --linux-multi-if

    echo "=== [E4-VM.2] Native Linux packaged minimal consumer (zero-ICE, PathPolicy + SO_BINDTODEVICE(lo)) ==="
    ./experiments/consumer/run.sh --minimal --optimize ReleaseSafe --openssl-prefix "\$OSSL_CACHE"

    echo "=== [E4-VM.3] Native Linux ReleaseSafe zig build test -j2 ==="
    zig build test -j2 -Doptimize=ReleaseSafe -Dopenssl-prefix="\$OSSL_CACHE" --summary all

    rm -rf "\$OSSL_CACHE"
    echo "ALL_LINUX_ARM64_VM_E4_CHECKS_PASSED"
    exit 0
fi

if [[ "${MODE}" == "path-policy" ]]; then
    echo "=== [B-E2] Native Linux ARM64 VM 0.4.0 E2 PathPolicy + SO_BINDTODEVICE + Real Interface Deletion ==="
    OSSL_CACHE="/tmp/octoii-ossl-lib64"
    OSSL_BUILD="/tmp/octoii-ossl-build"
    mkdir -p "\$OSSL_CACHE" "\$OSSL_BUILD"
    tar -xzf /work/src-cache/openssl-${OPENSSL_VERSION}.tar.gz -C "\$OSSL_BUILD"
    (
        cd "\$OSSL_BUILD/openssl-${OPENSSL_VERSION}"
        ./Configure linux-aarch64 --prefix="\$OSSL_CACHE" --libdir=lib64 no-tests no-docs >/dev/null
        make -j"${CPUS}" >/dev/null
        make install_sw >/dev/null
    )
    rm -rf "\$OSSL_BUILD"
    echo "[ok] Built pinned OpenSSL ${OPENSSL_VERSION} into \$OSSL_CACHE"

    echo "=== [B-E2.1] Native Linux ReleaseSafe zig build test -j2 (includes net_if SO_BINDTODEVICE IPv4/IPv6) ==="
    zig build test -j2 -Doptimize=ReleaseSafe -Dopenssl-prefix="\$OSSL_CACHE" --summary all

    echo "=== [B-E2.1b] Unprivileged Linux (UID nobody, zero CAP_NET_RAW) SO_BINDTODEVICE EPERM proof + full src unit tests ==="
    UNPRIV_HOME="/tmp/octoii-unpriv-home"
    mkdir -p "\$UNPRIV_HOME"
    chmod 0777 "\$UNPRIV_HOME"
    cat > "\$UNPRIV_HOME/probe_unpriv.py" <<'PYUNPRIV'
import socket, errno, os
assert os.geteuid() != 0, "expected unprivileged uid"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lo\0")
got = s.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\0")
assert got == b"lo", f"expected lo, got {got!r}"
try:
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lo\0")
    raise AssertionError("expected EPERM on second SO_BINDTODEVICE without CAP_NET_RAW")
except OSError as e:
    assert e.errno == errno.EPERM, f"expected EPERM, got {e}"
    print(f"[ok] Confirmed Linux unprivileged uid={os.geteuid()}: 1st SO_BINDTODEVICE=ok, getsockopt={got.decode()}, 2nd SO_BINDTODEVICE=EPERM({e.errno})")
s.close()
PYUNPRIV
    chmod 0644 "\$UNPRIV_HOME/probe_unpriv.py"
    su -s /bin/sh nobody -c "python3 \$UNPRIV_HOME/probe_unpriv.py"
    # Build standalone src test binary and execute it directly as unprivileged nobody (no CAP_NET_RAW).
    mkdir -p "\$UNPRIV_HOME/cache"
    chmod 0777 "\$UNPRIV_HOME/cache"
    zig test -lssl -lcrypto -Osafe -I "\$OSSL_CACHE/include" -L "\$OSSL_CACHE/lib64" -rpath "\$OSSL_CACHE/lib64" \
        -lc -femit-bin="\$UNPRIV_HOME/octoii-src-test" \
        --dep c_openssl -Mroot=src/root.zig \
        -Mc_openssl="\$(find .zig-cache/o -name c_openssl.zig | head -n 1)"
    chmod 0755 "\$UNPRIV_HOME/octoii-src-test"
    su -s /bin/sh nobody -c "cd \$UNPRIV_HOME && HOME=\$UNPRIV_HOME TMPDIR=\$UNPRIV_HOME \$UNPRIV_HOME/octoii-src-test --cache-dir=\$UNPRIV_HOME/cache"
    echo "[ok] Full src unit test suite (including E2 Slice 2 repeated networkChanged + EPERM index-mismatch fail-closed) PASSED as unprivileged nobody"
    rm -rf "\$UNPRIV_HOME"

    echo "=== [B-E2.2] Native Linux exp-relay-policy (standalone Go octoii-relay + SO_BINDTODEVICE(lo) + Relay-only) ==="
    zig build exp-relay-policy -j2 -Doptimize=ReleaseSafe -Dopenssl-prefix="\$OSSL_CACHE"

    echo "=== [B-E2.3] Native Linux packaged minimal consumer (zero-ICE, PathPolicy + SO_BINDTODEVICE(lo)) ==="
    ./experiments/consumer/run.sh --minimal --optimize ReleaseSafe --openssl-prefix "\$OSSL_CACHE"

    echo "=== [B-E2.4] Real Linux kernel interface creation, deletion (ip link del), and recreation (new ifindex) ==="
    zig build exp-if-disappear -j2 -Doptimize=ReleaseSafe -Dopenssl-prefix="\$OSSL_CACHE"
    IF_TMP="\$(mktemp -d /tmp/octoii-e2-if.XXXXXX)"
    (cd relay && CGO_ENABLED=0 go build -o "\$IF_TMP/octoii-relay" ./cmd/octoii-relay)
    # Generate self-signed server cert valid for localhost + 198.51.100.1 and allowlist for seeds 0x41 & 0x42
    /usr/bin/openssl genpkey -algorithm ED25519 -out "\$IF_TMP/tls.key"
    /usr/bin/openssl req -x509 -new -key "\$IF_TMP/tls.key" -out "\$IF_TMP/tls.crt" \
        -days 1 -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:198.51.100.1" \
        -addext "extendedKeyUsage=serverAuth"
    python3 - "\$IF_TMP" <<'PYEOF'
import os, subprocess, sys
d = sys.argv[1]
# Compute exact Ed25519 public keys for seeds 0x41*32 and 0x42*32 via OpenSSL
with open(os.path.join(d, "peers"), "w") as out:
    for b in (0x41, 0x42):
        # PKCS8 DER prefix for raw 32-byte Ed25519 private key
        pkcs8 = bytes.fromhex("302e020100300506032b657004220420") + bytes([b] * 32)
        p = os.path.join(d, f"id_{b:02x}.der")
        open(p, "wb").write(pkcs8)
        pub_der = subprocess.check_output(["/usr/bin/openssl", "pkey", "-inform", "DER", "-in", p, "-pubout", "-outform", "DER"])
        pub_raw = pub_der[-32:]
        out.write(pub_raw.hex() + "\n")
PYEOF
    create_if() {
        modprobe dummy 2>/dev/null || true
        modprobe veth 2>/dev/null || true
        if ip link add octoii0 type dummy 2>/dev/null; then
            IF_KIND="dummy"
        elif ip link add octoii0 type veth peer name octoii1 2>/dev/null; then
            ip link set octoii1 up
            IF_KIND="veth"
        elif ip tuntap add dev octoii0 mode tun 2>/dev/null; then
            IF_KIND="tun"
        elif ip link add octoii0 type bridge 2>/dev/null; then
            IF_KIND="bridge"
        else
            echo "[guest] FAIL: could not create transient Linux interface (dummy/veth/tun/bridge unavailable); net_ifaces=\$(ls /sys/class/net)" >&2
            return 1
        fi
        ip addr add 198.51.100.1/24 dev octoii0
        ip link set octoii0 up
        echo "[guest] created octoii0 (kind=\$IF_KIND, ifindex=\$(cat /sys/class/net/octoii0/ifindex))"
    }
    delete_if() {
        ip link del octoii0 2>/dev/null || ip tuntap del dev octoii0 mode tun
        echo "[guest] deleted octoii0 from Linux kernel"
    }
    check_process_logs_clean() {
        local label="\$1" rc="\$2" log_file="\$3"
        if [[ "\$rc" -ne 0 ]]; then
            echo "FAIL: \${label} exited with non-zero status rc=\${rc}" >&2
            cat "\$log_file" >&2
            return 1
        fi
        if grep -Eiq '(segmentation fault|sigsegv|sigabrt|sigbus|aborted|panic:|fatal error|reached unreachable|stack trace|core dumped)' "\$log_file"; then
            echo "FAIL: \${label} emitted crash/panic signature in log despite rc=\${rc}" >&2
            cat "\$log_file" >&2
            return 1
        fi
        return 0
    }

    # Negative control: prove check_process_logs_clean rejects BOTH non-zero exit AND rc=0 with crash text!
    NEG_LOG="\$IF_TMP/neg_crash.log"
    printf 'PROBE_CLEANUP_COMPLETE\nSegmentation fault at address 0x0\n' > "\$NEG_LOG"
    if check_process_logs_clean "neg-crash-text" 0 "\$NEG_LOG" >/dev/null 2>&1; then
        echo "FAIL: negative control did not catch rc=0 + segfault text" >&2
        exit 1
    fi
    printf 'clean output\n' > "\$NEG_LOG"
    if check_process_logs_clean "neg-nonzero-rc" 139 "\$NEG_LOG" >/dev/null 2>&1; then
        echo "FAIL: negative control did not catch non-zero rc=139" >&2
        exit 1
    fi
    echo "[ok] Process-exit & crash-signature gate negative controls verified"

    run_if_disappear_iter() {
        local iter="\$1"
        local iter_dir="\$IF_TMP/iter_\${iter}"
        mkdir -p "\$iter_dir"
        local relay_out="\$iter_dir/relay.stdout"
        local relay_err="\$iter_dir/relay.stderr"
        local probe_err="\$iter_dir/probe.stderr"
        create_if
        "\$IF_TMP/octoii-relay" -listen 0.0.0.0:19443 -tls-cert "\$IF_TMP/tls.crt" -tls-key "\$IF_TMP/tls.key" -allow-file "\$IF_TMP/peers" -max-live-peers 4 >"\$relay_out" 2>"\$relay_err" &
        local relay_pid=\$!
        sleep 0.3
        mkfifo "\$iter_dir/to_zig" "\$iter_dir/from_zig"
        ./zig-out/bin/exp-if-disappear octoii0 198.51.100.1 19443 "\$IF_TMP/tls.crt" <"\$iter_dir/to_zig" >"\$iter_dir/from_zig" 2>"\$probe_err" &
        local zig_pid=\$!
        exec 3>"\$iter_dir/to_zig"
        exec 4<"\$iter_dir/from_zig"
        local sig_d="" sig_r=""
        IFS= read -r -n 1 -t 20 sig_d <&4 || true
        if [[ "\$sig_d" != "D" ]]; then
            echo "FAIL(iter=\${iter}): expected D signal, got '\${sig_d}'" >&2
            kill "\$relay_pid" "\$zig_pid" 2>/dev/null || true
            wait "\$zig_pid" 2>/dev/null || true
            wait "\$relay_pid" 2>/dev/null || true
            echo "--- probe.stderr ---" >&2; cat "\$probe_err" >&2
            echo "--- relay.stderr ---" >&2; cat "\$relay_err" >&2
            return 1
        fi
        delete_if
        printf 'D' >&3
        IFS= read -r -n 1 -t 20 sig_r <&4 || true
        if [[ "\$sig_r" != "R" ]]; then
            echo "FAIL(iter=\${iter}): expected R signal, got '\${sig_r}'" >&2
            kill "\$relay_pid" "\$zig_pid" 2>/dev/null || true
            wait "\$zig_pid" 2>/dev/null || true
            wait "\$relay_pid" 2>/dev/null || true
            echo "--- probe.stderr ---" >&2; cat "\$probe_err" >&2
            echo "--- relay.stderr ---" >&2; cat "\$relay_err" >&2
            return 1
        fi
        create_if
        printf 'R' >&3
        exec 3>&-
        exec 4<&-

        local zig_rc=0 relay_rc=0
        set +e
        wait "\$zig_pid"
        zig_rc=\$?
        kill -INT "\$relay_pid" 2>/dev/null
        wait "\$relay_pid"
        relay_rc=\$?
        set -e

        if ! check_process_logs_clean "exp-if-disappear(iter=\${iter})" "\$zig_rc" "\$probe_err"; then
            echo "=== [REPRO CAPTURED iter=\${iter}] zig_rc=\${zig_rc} relay_rc=\${relay_rc} ===" >&2
            echo "--- FULL probe.stderr ---" >&2
            cat "\$probe_err" >&2
            echo "--- FULL relay.stderr ---" >&2
            cat "\$relay_err" >&2
            dmesg | tail -n 20 >&2 || true
            return 1
        fi
        if ! check_process_logs_clean "octoii-relay(iter=\${iter})" "\$relay_rc" "\$relay_err"; then
            echo "=== [RELAY FAIL iter=\${iter}] zig_rc=\${zig_rc} relay_rc=\${relay_rc} ===" >&2
            cat "\$relay_err" >&2
            return 1
        fi
        if ! grep -q "PROBE_CLEANUP_COMPLETE" "\$probe_err"; then
            echo "FAIL(iter=\${iter}): missing PROBE_CLEANUP_COMPLETE marker in probe.stderr" >&2
            cat "\$probe_err" >&2
            return 1
        fi
        echo "[ok] B-E2.4 iter=\${iter} zig_rc=\${zig_rc} relay_rc=\${relay_rc} (separated probe/relay logs clean)"
        delete_if
    }

    for iter in \$(seq 1 5); do
        run_if_disappear_iter "\$iter"
    done
    rm -rf "\$IF_TMP"
    echo "PASS: REAL_LINUX_IF_DISAPPEAR_AND_RECOVER_VERIFIED (5/5 iterations clean exit, zig_rc=0, relay_rc=0, 0 crash signatures)"
    echo "ALL_LINUX_ARM64_VM_PATH_POLICY_CHECKS_PASSED"
    exit 0
fi

if [[ "${MODE}" == "multi-process" ]]; then
    echo "=== [B-5F] Native Linux ARM64 VM Stage 5F multi-process verification (zero-ICE + ICE + Go race) ==="
    (cd relay && go vet ./... && go test -race -count=1 ./...)
    bash experiments/linux/run.sh \
        --mode fast \
        --build-openssl \
        --openssl-libdir lib64 \
        --with-ice \
        --with-multi-process \
        --skip-relay \
        --source-cache /work/src-cache \
        --jobs "${CPUS}"
    echo "ALL_LINUX_ARM64_VM_MULTI_PROCESS_CHECKS_PASSED"
    exit 0
fi

echo "=== [B] Full native Linux run: experiments/linux/run.sh --mode full --build-openssl --openssl-libdir lib64 --with-ice --with-soak ==="
OSSL_CACHE="/tmp/octoii-ossl-lib64"
bash experiments/linux/run.sh \
    --mode full \
    --build-openssl \
    --openssl-libdir lib64 \
    --openssl-out "\$OSSL_CACHE" \
    --with-ice \
    --with-soak \
    --source-cache /work/src-cache \
    --jobs "${CPUS}"

echo "=== [C] Persistent OpenSSL cache reuse & negative overwrite protection ==="
cat "\$OSSL_CACHE/.octoii-openssl-build-marker"

REUSE_LOG="/tmp/cache-reuse.log"
bash experiments/linux/run.sh \
    --mode fast \
    --build-openssl \
    --openssl-libdir lib64 \
    --openssl-out "\$OSSL_CACHE" \
    --skip-relay \
    --source-cache /work/src-cache >"\$REUSE_LOG" 2>&1
grep -q "Reusing verified OpenSSL cache at \$OSSL_CACHE" "\$REUSE_LOG" || {
    echo "FAIL: expected verified OpenSSL cache reuse message" >&2
    cat "\$REUSE_LOG" >&2
    exit 1
}
if grep -q "Building pinned OpenSSL" "\$REUSE_LOG"; then
    echo "FAIL: OpenSSL was unexpectedly rebuilt instead of reused" >&2
    cat "\$REUSE_LOG" >&2
    exit 1
fi
echo "[ok] Persistent OpenSSL cache hit verified (reused \$OSSL_CACHE without rebuilding)"

if bash experiments/linux/run.sh \
    --mode fast \
    --build-openssl \
    --openssl-libdir lib \
    --openssl-out "\$OSSL_CACHE" \
    --skip-relay \
    --source-cache /work/src-cache >/dev/null 2>&1; then
    echo "FAIL: mismatched --openssl-libdir lib unexpectedly succeeded against lib64 cache" >&2
    exit 1
fi
echo "[ok] Negative: mismatched --openssl-libdir rejected against existing lib64 cache"

UNMANAGED="/tmp/unmanaged-ossl"
mkdir -p "\$UNMANAGED"
echo "keep-me" > "\$UNMANAGED/user.txt"
if bash experiments/linux/run.sh \
    --mode fast \
    --build-openssl \
    --openssl-libdir lib64 \
    --openssl-out "\$UNMANAGED" \
    --skip-relay \
    --source-cache /work/src-cache >/dev/null 2>&1; then
    echo "FAIL: non-empty unmanaged --openssl-out unexpectedly succeeded" >&2
    exit 1
fi
[[ "\$(cat "\$UNMANAGED/user.txt")" == "keep-me" ]] || { echo "FAIL: unmanaged file was modified" >&2; exit 1; }
rm -rf "\$UNMANAGED"
echo "[ok] Negative: non-empty unmanaged --openssl-out rejected without modifying files"

echo "=== [D] Static-only OpenSSL prefix full end-to-end check (incl. default contract + soak + rehearsal) ==="
STATIC_OSSL="/tmp/octoii-ossl-static-lib64"
mkdir -p "\$STATIC_OSSL/include" "\$STATIC_OSSL/lib64"
cp -R "\$OSSL_CACHE/include/openssl" "\$STATIC_OSSL/include/"
cp "\$OSSL_CACHE/lib64/libssl.a" "\$OSSL_CACHE/lib64/libcrypto.a" "\$STATIC_OSSL/lib64/"
bash experiments/linux/run.sh \
    --mode full \
    --openssl-prefix "\$STATIC_OSSL" \
    --with-soak
rm -rf "\$STATIC_OSSL" "\$OSSL_CACHE"

echo "ALL_LINUX_ARM64_VM_FULL_CHECKS_PASSED"
GUESTEOF
chmod +x "$ROOT_STAGE/work/guest_verify.sh"

# 6. Pack read-only payload tar disk and run airgapped ARM64 Linux VM
PAYLOAD_TAR="$WORK_DIR_PHYS/payload.tar"
COPYFILE_DISABLE=1 tar --no-xattrs -cf "$PAYLOAD_TAR" -C "$ROOT_STAGE" .
chmod -R u+rwx "$ROOT_STAGE" 2>/dev/null || true
rm -rf "$ROOT_STAGE"
echo "==> Read-only guest payload packed: $(ls -lh "$PAYLOAD_TAR" | awk '{print $5}')"

GUEST_LOG="$WORK_DIR_PHYS/guest.log"
set +e
"$WORK_DIR_PHYS/vz_runner" \
    --kernel "$KERNEL_IMG" \
    --initrd "$INITRD_OUT" \
    --disk "$PAYLOAD_TAR" \
    --cmdline "console=hvc0 rdinit=/octoii-init panic=1 quiet" \
    --cpus "$CPUS" \
    --mem-mib "$MEM_MIB" \
    --timeout-s "$TIMEOUT_S" >"$GUEST_LOG" 2>&1 &
VZ_PID=$!
wait "$VZ_PID"
VZ_RC=$?
VZ_PID=""
set -e

cat "$GUEST_LOG"
if [[ -n "$LOG_FILE" ]]; then
    write_log_file_exclusive "$GUEST_LOG" "$LOG_FILE"
fi

if [[ "$VZ_RC" -ne 0 ]]; then
    echo "ERROR: vz_runner exited with code $VZ_RC" >&2
    exit "$VZ_RC"
fi

if ! tr -d '\r' < "$GUEST_LOG" | grep -qx "OCTOII_VM_EXIT_CODE=0"; then
    echo "ERROR: guest did not report OCTOII_VM_EXIT_CODE=0" >&2
    exit 1
fi
echo "PASS: Stage 5E isolated ARM64 Linux VM verification complete (mode=${MODE}, ref=${GIT_REF}, overlay_files=${OVERLAY_COUNT}, NOT bare-metal, NOT x86_64)"
