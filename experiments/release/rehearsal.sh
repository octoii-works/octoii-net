#!/usr/bin/env bash
set -euo pipefail

# Stage 5D: Reproducible Local Release Rehearsal & Delivery Verification.
#
# Builds and verifies TWO cleanly separated deliverables from an explicit git commit:
#   1. Zig SDK source package (`octoii-net-<ver>-<sha>-sdk.tar.gz`) containing ONLY
#      `build.zig.zon` `.paths` (verified by Zig's own `zig fetch --debug-hash`),
#      including `README.md`, `rfcs/`, and `LICENSE`, excluding development and relay
#      trees, private keys, and build-host paths.
#   2. Standalone Go Relay binary (`octoii-relay-<ver>-<sha>-<goos>-<goarch>`)
#      built with `CGO_ENABLED=0 -trimpath -buildvcs=false` and verified with
#      `go mod verify`, `go vet`, `go test -race`, 2x build SHA-256 equality
#      assertion (fails non-zero on mismatch), and a TLS+hostname+bounded-SIGINT
#      loopback smoke test.
#
# Note: SHA256SUMS and manifest.txt verify artifact integrity and internal
# consistency only; they do NOT prove cryptographic origin/provenance.
# Never creates git tags, never pushes, never uploads releases, never modifies
# system settings, and refuses to write into the checkout or a non-empty --out dir.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
REPO_ROOT_PHYS="$(cd -P "$REPO_ROOT" && pwd -P)"

# shellcheck source=./deps.env
source "$SCRIPT_DIR/deps.env"

REF="HEAD"
REF_EXPLICIT="false"
OUT_DIR=""
KEEP_OUT="false"
OPENSSL_PREFIX=""
STATIC_OPENSSL="false"
LIBJUICE_PREFIX=""
SKIP_RELAY="false"
SKIP_NEGATIVES="false"
VERIFY_BUNDLE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ref) REF="$2"; REF_EXPLICIT="true"; shift 2 ;;
        --out) OUT_DIR="$2"; KEEP_OUT="true"; shift 2 ;;
        --keep-out) KEEP_OUT="true"; shift ;;
        --openssl-prefix) OPENSSL_PREFIX="$2"; shift 2 ;;
        --static-openssl) STATIC_OPENSSL="true"; shift ;;
        --libjuice-prefix) LIBJUICE_PREFIX="$2"; shift 2 ;;
        --skip-relay) SKIP_RELAY="true"; shift ;;
        --skip-negatives) SKIP_NEGATIVES="true"; shift ;;
        --verify-bundle) VERIFY_BUNDLE="$2"; shift 2 ;;
        -h|--help)
            cat <<'USAGE'
Usage: rehearsal.sh [options]
  --ref GIT_REF            Commit/ref to package via `git archive` (default: HEAD);
                           when combined with --verify-bundle, asserts manifest commit matches.
  --out DIR                Output directory outside repository (must not exist or must be empty; kept on exit)
  --keep-out               Keep temporary output directory on exit
  --openssl-prefix PATH    Explicit OpenSSL prefix for outside-repo consumer checks
  --static-openssl         Link outside-repo consumer checks statically against OpenSSL (.a archives)
  --libjuice-prefix PATH   Optional prebuilt libjuice prefix (adds ICE contract check on packaged SDK)
  --skip-relay             Skip standalone Go Relay build/test/reproducibility check
  --skip-negatives         Skip negative verification tests
  --verify-bundle DIR      Strictly verify an existing release bundle directory (SHA256SUMS + manifest + zig hash + safe tar + hygiene)
USAGE
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

sha256_file() {
    local f="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$f" | awk '{print $1}'
    else
        shasum -a 256 "$f" | awk '{print $1}'
    fi
}

compare_relay_builds() {
    local bin1="$1"
    local bin2="$2"
    local s1 s2
    s1="$(sha256_file "$bin1")"
    s2="$(sha256_file "$bin2")"
    if [[ "$s1" != "$s2" ]]; then
        echo "ERROR: Go Relay 2x build reproducibility mismatch (b1=$s1 != b2=$s2)" >&2
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Hygiene validator (used for both positive builds and negative injection tests)
# ---------------------------------------------------------------------------
verify_sdk_tree_hygiene() {
    local file_list="$1"
    local root_dir="$2"

    for req in \
        build.zig \
        build.zig.zon \
        src/root.zig \
        LICENSE \
        README.md \
        ROADMAP.md \
        rfcs/0001-architecture-and-trust.md \
        rfcs/0002-addressing-and-pairing.md \
        rfcs/0003-zig-sdk-contract.md \
        rfcs/0004-relay-and-path-selection.md \
        rfcs/0005-verification-and-roadmap.md \
        rfcs/0006-endpoint-reactor.md \
        rfcs/0007-reactor-library-evaluation.md \
        rfcs/0008-long-term-architecture.md \
        rfcs/0009-deterministic-protocol-core.md
    do
        if ! grep -qx "$req" "$file_list"; then
            echo "HYGIENE FAIL: required package file missing: $req" >&2
            return 1
        fi
        if [[ ! -f "$root_dir/$req" ]]; then
            echo "HYGIENE FAIL: required file not materialized on disk: $req" >&2
            return 1
        fi
    done

    if grep -Eq '^(tests|experiments|relay|docs|\.github|\.git)/' "$file_list"; then
        echo "HYGIENE FAIL: disallowed development/internal directory in package:" >&2
        grep -E '^(tests|experiments|relay|docs|\.github|\.git)/' "$file_list" >&2
        return 1
    fi

    if grep -Eqi '(^|/)\.(env|DS_Store)|(\.(key|pem|crt|p12|pfx)$)|secret' "$file_list"; then
        echo "HYGIENE FAIL: disallowed key/cert/secret/hidden file in package:" >&2
        grep -Ei '(^|/)\.(env|DS_Store)|(\.(key|pem|crt|p12|pfx)$)|secret' "$file_list" >&2
        return 1
    fi

    python3 - "$file_list" "$root_dir" <<'PY'
import os, re, sys

file_list_path, root_dir = sys.argv[1], sys.argv[2]
global_patterns = [
    ("private key header", re.compile(rb"BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("macOS user home path", re.compile(rb"/Users/[A-Za-z0-9._-]+/")),
    ("Linux user home path", re.compile(rb"/home/[A-Za-z0-9._-]+/")),
    ("macOS temp dir path", re.compile(rb"/var/folders/")),
    ("macOS private temp dir path", re.compile(rb"/private/tmp/")),
    ("Windows user path", re.compile(rb"C:\\\\Users\\\\")),
]
code_only_patterns = [
    ("hardcoded /tmp/ path in build/source", re.compile(rb"/tmp/")),
]

with open(file_list_path, "r", encoding="utf-8") as f:
    rel_files = [line.strip() for line in f if line.strip()]

for rel in rel_files:
    full = os.path.join(root_dir, rel)
    if os.path.islink(full) or not os.path.isfile(full):
        sys.stderr.write(f"HYGIENE FAIL: non-regular file or symlink in SDK tree: {rel}\n")
        sys.exit(1)
    with open(full, "rb") as rf:
        data = rf.read()
    for label, rx in global_patterns:
        m = rx.search(data)
        if m:
            sys.stderr.write(f"HYGIENE FAIL: {label} found in {rel}: {m.group(0)!r}\n")
            sys.exit(1)
    if rel == "build.zig" or rel == "build.zig.zon" or rel.startswith("src/"):
        for label, rx in code_only_patterns:
            m = rx.search(data)
            if m:
                sys.stderr.write(f"HYGIENE FAIL: {label} found in {rel}: {m.group(0)!r}\n")
                sys.exit(1)
PY
}

# ---------------------------------------------------------------------------
# Strict bundle verifier:
#   - Validates manifest.txt required unique keys, commit/short_sha/version/filename consistency
#   - Validates SHA256SUMS exact coverage of ALL artifacts + manifest.txt (no missing/extra/dup/traversal)
#   - Validates no unexpected files or symlinks inside bundle dir
#   - Pre-validates tarball members (single root dir, regular files only, no symlinks/links/traversal)
#     BEFORE safely extracting regular files into a temp dir
#   - Cross-checks extracted build.zig.zon version & min_zig, zig fetch hash, file list, and hygiene
#   - When expected_commit is non-empty, asserts manifest commit == expected_commit
# ---------------------------------------------------------------------------
verify_release_bundle() (
    local bdir="$1"
    local expected_commit="${2:-}"
    local vtmp
    vtmp="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5d-vrfy.XXXXXX")"
    trap 'rm -rf "$vtmp"' EXIT

    local extract_root="$vtmp/extract_pkg"
    local actual_files_txt="$vtmp/actual_files.txt"

    python3 - "$bdir" "$expected_commit" "$extract_root" "$actual_files_txt" <<'PY' || return 1
import hashlib, os, re, sys, tarfile

bdir, expected_commit, extract_root, actual_files_txt = sys.argv[1:5]

def fail(msg):
    sys.stderr.write(f"VERIFY FAIL: {msg}\n")
    sys.exit(1)

def sha256_path(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

manifest_path = os.path.join(bdir, "manifest.txt")
sums_path = os.path.join(bdir, "SHA256SUMS")
if not os.path.isfile(manifest_path) or os.path.islink(manifest_path):
    fail("missing or invalid manifest.txt")
if not os.path.isfile(sums_path) or os.path.islink(sums_path):
    fail("missing or invalid SHA256SUMS")

# 1. Strict manifest.txt parsing: single separator, unique required keys, no unknown keys.
with open(manifest_path, "r", encoding="utf-8") as f:
    raw_lines = [line.rstrip("\n") for line in f]

sep_indices = [i for i, l in enumerate(raw_lines) if l == "--- sdk_files ---"]
if len(sep_indices) != 1:
    fail(f"manifest.txt must contain exactly one '--- sdk_files ---' separator (found {len(sep_indices)})")
sep_idx = sep_indices[0]

required_keys = {
    "commit",
    "short_sha",
    "commit_epoch",
    "version",
    "zig_min_version",
    "zig_build_version",
    "go_min_version",
    "go_build_version",
    "pinned_openssl_version",
    "pinned_openssl_sha256",
    "pinned_libjuice_version",
    "pinned_libjuice_sha256",
    "host_openssl_info",
    "consumer_libjuice_mode",
    "sdk_tarball",
    "sdk_tarball_sha256",
    "sdk_zig_hash",
    "sdk_reproducible",
    "relay_included",
    "relay_binary",
    "relay_binary_sha256",
    "relay_reproducible",
}

kv = {}
for line in raw_lines[:sep_idx]:
    if "=" not in line:
        fail(f"malformed manifest line: {line!r}")
    k, v = line.split("=", 1)
    if not k or not v:
        fail(f"empty key or value in manifest line: {line!r}")
    if k in kv:
        fail(f"duplicate manifest key: {k}")
    if k not in required_keys:
        fail(f"unexpected manifest key: {k}")
    kv[k] = v

missing_keys = sorted(required_keys - set(kv.keys()))
if missing_keys:
    fail(f"missing required manifest keys: {missing_keys}")

hex40 = re.compile(r"^[0-9a-f]{40}$")
hex64 = re.compile(r"^[0-9a-f]{64}$")
ver_rx = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$")
base_rx = re.compile(r"^[A-Za-z0-9._-]+$")

if not hex40.match(kv["commit"]):
    fail(f"invalid commit SHA: {kv['commit']}")
if kv["short_sha"] != kv["commit"][:7]:
    fail(f"short_sha mismatch: {kv['short_sha']} != {kv['commit'][:7]}")
if expected_commit and kv["commit"] != expected_commit:
    fail(f"commit mismatch vs requested --ref: manifest={kv['commit']} expected={expected_commit}")
if not kv["commit_epoch"].isdigit():
    fail(f"invalid commit_epoch: {kv['commit_epoch']}")
if not ver_rx.match(kv["version"]):
    fail(f"invalid version: {kv['version']}")

expected_sdk_name = f"octoii-net-{kv['version']}-{kv['short_sha']}-sdk.tar.gz"
if kv["sdk_tarball"] != expected_sdk_name or not base_rx.match(kv["sdk_tarball"]):
    fail(f"sdk_tarball filename mismatch: {kv['sdk_tarball']} != {expected_sdk_name}")
if not hex64.match(kv["sdk_tarball_sha256"]):
    fail(f"invalid sdk_tarball_sha256: {kv['sdk_tarball_sha256']}")
if not kv["sdk_zig_hash"].startswith(f"octoii_net-{kv['version']}-"):
    fail(f"sdk_zig_hash version prefix mismatch: {kv['sdk_zig_hash']}")
if kv["sdk_reproducible"] != "EXACT_MATCH":
    fail(f"sdk_reproducible must be EXACT_MATCH, got: {kv['sdk_reproducible']}")

relay_included = kv["relay_included"]
if relay_included == "false":
    if kv["relay_binary"] != "SKIPPED" or kv["relay_binary_sha256"] != "SKIPPED" or kv["relay_reproducible"] != "SKIPPED":
        fail("relay_included=false requires relay_binary/sha256/reproducible to be SKIPPED")
elif relay_included == "true":
    relay_name_rx = re.compile(
        r"^octoii-relay-" + re.escape(kv["version"]) + r"-" + re.escape(kv["short_sha"]) + r"-[a-z0-9]+-[a-z0-9]+$"
    )
    if not relay_name_rx.match(kv["relay_binary"]) or not base_rx.match(kv["relay_binary"]):
        fail(f"relay_binary filename mismatch: {kv['relay_binary']}")
    if not hex64.match(kv["relay_binary_sha256"]):
        fail(f"invalid relay_binary_sha256: {kv['relay_binary_sha256']}")
    if kv["relay_reproducible"] != "EXACT_MATCH":
        fail(f"relay_reproducible must be EXACT_MATCH, got: {kv['relay_reproducible']}")
else:
    fail(f"invalid relay_included value: {relay_included}")

manifest_files = raw_lines[sep_idx + 1:]
if not manifest_files:
    fail("manifest sdk_files list is empty")
if manifest_files != sorted(set(manifest_files)):
    fail("manifest sdk_files list must be strictly sorted and unique")
for rel in manifest_files:
    if not rel or rel.startswith("/") or "\\" in rel or ".." in rel.split("/") or "." in rel.split("/"):
        fail(f"illegal relative path in manifest sdk_files: {rel!r}")

# 2. Strict SHA256SUMS verification: exact coverage of all artifacts + manifest.txt, no extras/dups/traversals.
expected_sum_targets = {kv["sdk_tarball"], "manifest.txt"}
if relay_included == "true":
    expected_sum_targets.add(kv["relay_binary"])

sum_line_rx = re.compile(r"^([0-9a-f]{64})  ([^/\0]+)$")
sums = {}
with open(sums_path, "r", encoding="utf-8") as f:
    for lineno, raw in enumerate(f, 1):
        line = raw.rstrip("\n")
        m = sum_line_rx.match(line)
        if not m:
            fail(f"malformed or unsafe SHA256SUMS line {lineno}: {line!r}")
        digest, fname = m.group(1), m.group(2)
        if fname in (".", "..") or not base_rx.match(fname):
            fail(f"illegal filename in SHA256SUMS line {lineno}: {fname!r}")
        if fname in sums:
            fail(f"duplicate entry in SHA256SUMS: {fname}")
        sums[fname] = digest

if set(sums.keys()) != expected_sum_targets:
    fail(f"SHA256SUMS coverage mismatch: got={sorted(sums.keys())} expected={sorted(expected_sum_targets)}")

# Reject any unexpected extra files or symlinks inside the bundle directory.
expected_dir_entries = expected_sum_targets | {"SHA256SUMS"}
actual_dir_entries = set(os.listdir(bdir))
if actual_dir_entries != expected_dir_entries:
    fail(f"bundle directory entries mismatch: got={sorted(actual_dir_entries)} expected={sorted(expected_dir_entries)}")

for fname in sorted(expected_dir_entries):
    fpath = os.path.join(bdir, fname)
    if os.path.islink(fpath) or not os.path.isfile(fpath):
        fail(f"bundle entry is symlink or non-regular file: {fname}")

for fname, expected_digest in sorted(sums.items()):
    actual_digest = sha256_path(os.path.join(bdir, fname))
    if actual_digest != expected_digest:
        fail(f"SHA256SUMS mismatch for {fname}: actual={actual_digest} expected={expected_digest}")

if sums[kv["sdk_tarball"]] != kv["sdk_tarball_sha256"]:
    fail("sdk_tarball digest differs between SHA256SUMS and manifest.txt")
if relay_included == "true" and sums[kv["relay_binary"]] != kv["relay_binary_sha256"]:
    fail("relay_binary digest differs between SHA256SUMS and manifest.txt")

# 3. Pre-extraction safe tarball inspection + safe regular-file-only extraction.
tgz_path = os.path.join(bdir, kv["sdk_tarball"])
expected_prefix = f"octoii-net-{kv['version']}/"
seen_members = set()
extracted_rel = []

try:
    with tarfile.open(tgz_path, "r:gz") as tf:
        members = tf.getmembers()
        if not members:
            fail("SDK tarball is empty")
        # First pass: validate EVERY member BEFORE writing anything to disk.
        for m in members:
            name = m.name
            if not m.isreg():
                fail(f"disallowed non-regular tar member (type={m.type!r}): {name!r}")
            if name.startswith("/") or "\\" in name:
                fail(f"absolute or backslash tar path: {name!r}")
            parts = name.split("/")
            if any(p in ("", ".", "..") for p in parts):
                fail(f"illegal tar path component: {name!r}")
            if not name.startswith(expected_prefix):
                fail(f"tar member outside expected single root {expected_prefix!r}: {name!r}")
            rel = name[len(expected_prefix):]
            if rel in seen_members:
                fail(f"duplicate tar member: {rel!r}")
            seen_members.add(rel)

        # Second pass: safely write validated regular files to extract_root.
        os.makedirs(extract_root, exist_ok=True)
        for m in members:
            rel = m.name[len(expected_prefix):]
            dst = os.path.join(extract_root, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            src_f = tf.extractfile(m)
            if src_f is None:
                fail(f"unable to read regular tar member: {rel}")
            with src_f, open(dst, "wb") as out_f:
                out_f.write(src_f.read())
            extracted_rel.append(rel)
except tarfile.TarError as e:
    fail(f"corrupted or invalid tar.gz archive: {e}")
except EOFError as e:
    fail(f"truncated gzip archive: {e}")

extracted_rel.sort()
if extracted_rel != manifest_files:
    fail(f"extracted tarball file list differs from manifest sdk_files")

with open(actual_files_txt, "w", encoding="utf-8") as f:
    for rel in extracted_rel:
        f.write(rel + "\n")

# 4. Cross-check version & minimum_zig_version inside the extracted build.zig.zon!
zon_path = os.path.join(extract_root, "build.zig.zon")
with open(zon_path, "r", encoding="utf-8") as f:
    zon_text = f.read()
m_ver = re.search(r'^\s*\.version\s*=\s*"([^"]+)"', zon_text, re.M)
m_zig = re.search(r'^\s*\.minimum_zig_version\s*=\s*"([^"]+)"', zon_text, re.M)
if not m_ver or not m_zig:
    fail("extracted build.zig.zon missing .version or .minimum_zig_version")
if m_ver.group(1) != kv["version"]:
    fail(f"version mismatch: manifest={kv['version']} vs build.zig.zon={m_ver.group(1)}")
if m_zig.group(1) != kv["zig_min_version"]:
    fail(f"zig_min_version mismatch: manifest={kv['zig_min_version']} vs build.zig.zon={m_zig.group(1)}")
PY

    local m_sdk m_zig_hash actual_zig_hash
    m_sdk="$(awk -F= '$1=="sdk_tarball"{print $2; exit}' "$bdir/manifest.txt")"
    m_zig_hash="$(awk -F= '$1=="sdk_zig_hash"{print $2; exit}' "$bdir/manifest.txt")"
    actual_zig_hash="$(zig fetch "$bdir/$m_sdk")" || return 1
    if [[ "$actual_zig_hash" != "$m_zig_hash" ]]; then
        echo "VERIFY FAIL: zig fetch hash mismatch ($actual_zig_hash != $m_zig_hash)" >&2
        return 1
    fi

    verify_sdk_tree_hygiene "$actual_files_txt" "$extract_root"
)

if [[ -n "$VERIFY_BUNDLE" ]]; then
    EXPECTED_COMMIT=""
    if [[ "$REF_EXPLICIT" == "true" ]]; then
        EXPECTED_COMMIT="$(git -C "$REPO_ROOT" rev-parse --verify "${REF}^{commit}")"
    fi
    verify_release_bundle "$(cd -P "$VERIFY_BUNDLE" && pwd -P)" "$EXPECTED_COMMIT"
    echo "PASS: verified existing release bundle at $VERIFY_BUNDLE${EXPECTED_COMMIT:+ (commit=$EXPECTED_COMMIT)}"
    exit 0
fi

# ---------------------------------------------------------------------------
# Resolve explicit commit & safely prepare output directory
# ---------------------------------------------------------------------------
COMMIT_SHA="$(git -C "$REPO_ROOT" rev-parse --verify "${REF}^{commit}")"
SHORT_SHA="$(git -C "$REPO_ROOT" rev-parse --short=7 "$COMMIT_SHA")"
COMMIT_EPOCH="$(git -C "$REPO_ROOT" show -s --format=%ct "$COMMIT_SHA")"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5d-work.XXXXXX")"
WORK_DIR_PHYS="$(cd -P "$WORK_DIR" && pwd -P)"

if [[ -z "$OUT_DIR" ]]; then
    OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5d-dist.XXXXXX")"
else
    if [[ -e "$OUT_DIR" ]]; then
        if [[ ! -d "$OUT_DIR" ]]; then
            echo "ERROR: --out path exists and is not a directory: $OUT_DIR" >&2
            rm -rf "$WORK_DIR_PHYS"
            exit 2
        fi
        if [[ -n "$(ls -A "$OUT_DIR")" ]]; then
            echo "ERROR: --out directory must be empty to prevent overwriting unrelated files or mixing stale artifacts: $OUT_DIR" >&2
            rm -rf "$WORK_DIR_PHYS"
            exit 2
        fi
    else
        mkdir -p "$OUT_DIR"
    fi
fi
OUT_DIR_PHYS="$(cd -P "$OUT_DIR" && pwd -P)"

case "$OUT_DIR_PHYS" in
    "$REPO_ROOT_PHYS"|"$REPO_ROOT_PHYS"/*)
        echo "ERROR: --out directory must be outside the repository checkout ($REPO_ROOT_PHYS)" >&2
        rm -rf "$WORK_DIR_PHYS"
        exit 2
        ;;
esac

if [[ -n "$OPENSSL_PREFIX" ]]; then
    OPENSSL_PREFIX="$(cd -P "$OPENSSL_PREFIX" && pwd -P)"
fi
if [[ -n "$LIBJUICE_PREFIX" ]]; then
    LIBJUICE_PREFIX="$(cd -P "$LIBJUICE_PREFIX" && pwd -P)"
fi

cleanup() {
    rm -rf "$WORK_DIR_PHYS"
    if [[ "$KEEP_OUT" != "true" ]]; then
        rm -rf "$OUT_DIR_PHYS"
    fi
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# 1. Verify single-source version & dependency pins against committed metadata
# ---------------------------------------------------------------------------
ZON_CONTENT="$(git -C "$REPO_ROOT" show "${COMMIT_SHA}:build.zig.zon")"
VERSION="$(printf '%s\n' "$ZON_CONTENT" | sed -n 's/^[[:space:]]*\.version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
ZON_MIN_ZIG="$(printf '%s\n' "$ZON_CONTENT" | sed -n 's/^[[:space:]]*\.minimum_zig_version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
RELAY_GOMOD="$(git -C "$REPO_ROOT" show "${COMMIT_SHA}:relay/go.mod")"
RELAY_GO_VER="$(printf '%s\n' "$RELAY_GOMOD" | awk '$1=="go"{print $2; exit}')"

if [[ -z "$VERSION" || -z "$ZON_MIN_ZIG" || -z "$RELAY_GO_VER" ]]; then
    echo "ERROR: failed to parse version metadata from $COMMIT_SHA" >&2
    exit 1
fi
if [[ "$ZON_MIN_ZIG" != "$ZIG_MIN_VERSION" ]]; then
    echo "ERROR: pin drift: build.zig.zon minimum_zig_version=$ZON_MIN_ZIG != deps.env ZIG_MIN_VERSION=$ZIG_MIN_VERSION" >&2
    exit 1
fi
if [[ "$RELAY_GO_VER" != "$GO_MIN_VERSION" ]]; then
    echo "ERROR: pin drift: relay/go.mod go=$RELAY_GO_VER != deps.env GO_MIN_VERSION=$GO_MIN_VERSION" >&2
    exit 1
fi

HOST_OPENSSL_INFO="host-auto"
if [[ -n "$OPENSSL_PREFIX" ]]; then
    if [[ -x "$OPENSSL_PREFIX/bin/openssl" ]]; then
        HOST_OPENSSL_INFO="explicit-prefix($("$OPENSSL_PREFIX/bin/openssl" version 2>/dev/null | head -n 1))"
    else
        HOST_OPENSSL_INFO="explicit-prefix"
    fi
elif [[ -x "/opt/homebrew/opt/openssl@3/bin/openssl" ]]; then
    HOST_OPENSSL_INFO="homebrew-auto($(/opt/homebrew/opt/openssl@3/bin/openssl version 2>/dev/null | head -n 1))"
elif command -v openssl >/dev/null 2>&1; then
    HOST_OPENSSL_INFO="system-auto($(openssl version 2>/dev/null | head -n 1))"
fi
CONSUMER_LIBJUICE_MODE="disabled"
if [[ -n "$LIBJUICE_PREFIX" ]]; then
    CONSUMER_LIBJUICE_MODE="explicit-prefix"
fi

echo "=== Stage 5D Local Release Rehearsal ==="
echo "commit=$COMMIT_SHA ($SHORT_SHA) epoch=$COMMIT_EPOCH version=$VERSION"
echo "toolchains: zig=$(zig version) (min=$ZIG_MIN_VERSION, tested=$ZIG_TESTED_VERSION), go=$(go version | awk '{print $3}') (min=$GO_MIN_VERSION)"
echo "pinned source deps (deps.env): openssl=${OPENSSL_VERSION} (sha256=${OPENSSL_SHA256:0:16}...), libjuice=${LIBJUICE_VERSION} (sha256=${LIBJUICE_SHA256:0:16}...)"
echo "actual host consumer deps: openssl=${HOST_OPENSSL_INFO}, libjuice=${CONSUMER_LIBJUICE_MODE}"

# ---------------------------------------------------------------------------
# Deterministic SDK source package builder from committed git archive
# ---------------------------------------------------------------------------
build_sdk_package() {
    local build_dir="$1"
    local out_tgz="$2"
    local out_hash_file="$3"
    local out_list_file="$4"
    local pkg_prefix="octoii-net-${VERSION}"

    mkdir -p "$build_dir/stage" "$build_dir/pkg"

    git -C "$REPO_ROOT" archive --format=tar --prefix=octoii-net/ "$COMMIT_SHA" | gzip -n > "$build_dir/commit-raw.tar.gz"

    local fetch_out
    fetch_out="$(zig fetch --debug-hash "$build_dir/commit-raw.tar.gz" 2>&1)"
    local zig_hash
    zig_hash="$(printf '%s\n' "$fetch_out" | tail -n 1)"
    printf '%s\n' "$fetch_out" | awk '/^file: [0-9a-f]+: / {sub(/^file: [0-9a-f]+: /, ""); print}' | LC_ALL=C sort > "$out_list_file"

    if [[ -z "$zig_hash" || ! -s "$out_list_file" ]]; then
        echo "ERROR: zig fetch --debug-hash returned empty hash or file list" >&2
        printf '%s\n' "$fetch_out" >&2
        return 1
    fi

    tar -xzf "$build_dir/commit-raw.tar.gz" -C "$build_dir/stage"
    while IFS= read -r rel; do
        [[ -n "$rel" ]] || continue
        mkdir -p "$build_dir/pkg/$(dirname "$rel")"
        cp "$build_dir/stage/octoii-net/$rel" "$build_dir/pkg/$rel"
    done < "$out_list_file"

    verify_sdk_tree_hygiene "$out_list_file" "$build_dir/pkg"

    python3 - "$build_dir/pkg" "$out_list_file" "$pkg_prefix" "$COMMIT_EPOCH" "$out_tgz" <<'PY'
import gzip, os, stat, sys, tarfile

pkg_dir, list_path, prefix, epoch_str, out_tgz = sys.argv[1:6]
epoch = int(epoch_str)

with open(list_path, "r", encoding="utf-8") as f:
    rel_files = sorted(line.strip() for line in f if line.strip())

with open(out_tgz, "wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for rel in rel_files:
                full = os.path.join(pkg_dir, rel)
                st = os.lstat(full)
                if not stat.S_ISREG(st.st_mode):
                    sys.stderr.write(f"ERROR: non-regular file in SDK package: {rel}\n")
                    sys.exit(1)
                ti = tarfile.TarInfo(name=f"{prefix}/{rel}")
                ti.size = st.st_size
                ti.mtime = epoch
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                ti.mode = 0o755 if (st.st_mode & 0o111) else 0o644
                with open(full, "rb") as rf:
                    tf.addfile(ti, rf)
PY

    local final_hash
    final_hash="$(zig fetch "$out_tgz")"
    if [[ "$final_hash" != "$zig_hash" ]]; then
        echo "ERROR: final SDK tarball Zig hash mismatch ($final_hash != $zig_hash)" >&2
        return 1
    fi
    printf '%s\n' "$final_hash" > "$out_hash_file"
}

# ---------------------------------------------------------------------------
# 2. Run TWO independent SDK package builds and assert bit-for-bit reproducibility
# ---------------------------------------------------------------------------
SDK_NAME="octoii-net-${VERSION}-${SHORT_SHA}-sdk.tar.gz"
echo "==> Building Zig SDK source package independently twice (reproducibility check)..."
build_sdk_package "$WORK_DIR_PHYS/sdk_b1" "$WORK_DIR_PHYS/sdk_b1/$SDK_NAME" "$WORK_DIR_PHYS/sdk_b1/zig.hash" "$WORK_DIR_PHYS/sdk_b1/files.txt"
build_sdk_package "$WORK_DIR_PHYS/sdk_b2" "$WORK_DIR_PHYS/sdk_b2/$SDK_NAME" "$WORK_DIR_PHYS/sdk_b2/zig.hash" "$WORK_DIR_PHYS/sdk_b2/files.txt"

SDK_HASH_1="$(cat "$WORK_DIR_PHYS/sdk_b1/zig.hash")"
SDK_HASH_2="$(cat "$WORK_DIR_PHYS/sdk_b2/zig.hash")"
SDK_SHA_1="$(sha256_file "$WORK_DIR_PHYS/sdk_b1/$SDK_NAME")"
SDK_SHA_2="$(sha256_file "$WORK_DIR_PHYS/sdk_b2/$SDK_NAME")"

if ! diff -u "$WORK_DIR_PHYS/sdk_b1/files.txt" "$WORK_DIR_PHYS/sdk_b2/files.txt"; then
    echo "ERROR: SDK package file list differed between independent builds" >&2
    exit 1
fi
if [[ "$SDK_HASH_1" != "$SDK_HASH_2" ]]; then
    echo "ERROR: SDK Zig package hash differed ($SDK_HASH_1 != $SDK_HASH_2)" >&2
    exit 1
fi
if [[ "$SDK_SHA_1" != "$SDK_SHA_2" ]]; then
    echo "ERROR: SDK tarball SHA-256 differed between independent builds ($SDK_SHA_1 != $SDK_SHA_2)" >&2
    exit 1
fi

SDK_FILE_COUNT="$(wc -l < "$WORK_DIR_PHYS/sdk_b1/files.txt" | tr -d ' ')"
cp "$WORK_DIR_PHYS/sdk_b1/$SDK_NAME" "$OUT_DIR_PHYS/$SDK_NAME"
echo "[ok] Zig SDK source package reproducible (2x exact SHA-256 match): $SDK_NAME"
echo "     files=$SDK_FILE_COUNT zig_hash=$SDK_HASH_1 sha256=$SDK_SHA_1"

# ---------------------------------------------------------------------------
# 3. Standalone Go Relay: verify, test, 2x strict reproducibility & TLS smoke test
# ---------------------------------------------------------------------------
RELAY_INCLUDED="false"
RELAY_NAME="SKIPPED"
RELAY_SHA_1="SKIPPED"
RELAY_REPRO="SKIPPED"

if [[ "$SKIP_RELAY" != "true" ]]; then
    RELAY_INCLUDED="true"
    GOOS="$(go env GOOS)"
    GOARCH="$(go env GOARCH)"
    RELAY_NAME="octoii-relay-${VERSION}-${SHORT_SHA}-${GOOS}-${GOARCH}"

    echo "==> Building & testing standalone Go Relay independently twice..."
    mkdir -p "$WORK_DIR_PHYS/relay_b1" "$WORK_DIR_PHYS/relay_b2"
    git -C "$REPO_ROOT" archive "$COMMIT_SHA" relay | tar -x -C "$WORK_DIR_PHYS/relay_b1"
    git -C "$REPO_ROOT" archive "$COMMIT_SHA" relay | tar -x -C "$WORK_DIR_PHYS/relay_b2"

    (
        cd "$WORK_DIR_PHYS/relay_b1/relay"
        go mod verify
        go vet ./...
        go test -race -count=1 ./...
        CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$WORK_DIR_PHYS/relay_b1/$RELAY_NAME" ./cmd/octoii-relay
    )
    (
        cd "$WORK_DIR_PHYS/relay_b2/relay"
        CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$WORK_DIR_PHYS/relay_b2/$RELAY_NAME" ./cmd/octoii-relay
    )

    compare_relay_builds "$WORK_DIR_PHYS/relay_b1/$RELAY_NAME" "$WORK_DIR_PHYS/relay_b2/$RELAY_NAME"
    RELAY_SHA_1="$(sha256_file "$WORK_DIR_PHYS/relay_b1/$RELAY_NAME")"
    RELAY_REPRO="EXACT_MATCH"
    cp "$WORK_DIR_PHYS/relay_b1/$RELAY_NAME" "$OUT_DIR_PHYS/$RELAY_NAME"

    # Built-binary TLS + hostname verification + wrong-hostname negative + bounded SIGINT shutdown smoke test.
    SMOKE_DIR="$WORK_DIR_PHYS/relay_smoke"
    mkdir -p "$SMOKE_DIR"
    OPENSSL_BIN="openssl"
    OPENSSL_LD_PATH=""
    if [[ -n "$OPENSSL_PREFIX" && -x "$OPENSSL_PREFIX/bin/openssl" ]]; then
        OPENSSL_BIN="$OPENSSL_PREFIX/bin/openssl"
        OPENSSL_LD_PATH="$OPENSSL_PREFIX/lib:$OPENSSL_PREFIX/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    elif [[ -x "/opt/homebrew/opt/openssl@3/bin/openssl" ]]; then
        OPENSSL_BIN="/opt/homebrew/opt/openssl@3/bin/openssl"
    fi
    cat > "$SMOKE_DIR/cert.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = localhost
[v3_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,keyCertSign
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF
    LD_LIBRARY_PATH="${OPENSSL_LD_PATH:-${LD_LIBRARY_PATH:-}}" "$OPENSSL_BIN" ecparam -name prime256v1 -genkey -noout -out "$SMOKE_DIR/tls.key"
    chmod 600 "$SMOKE_DIR/tls.key"
    LD_LIBRARY_PATH="${OPENSSL_LD_PATH:-${LD_LIBRARY_PATH:-}}" "$OPENSSL_BIN" req -new -x509 -key "$SMOKE_DIR/tls.key" -out "$SMOKE_DIR/tls.crt" -days 1 -config "$SMOKE_DIR/cert.cnf" 2>/dev/null

    # Generate an unlisted Ed25519 client leaf cert to exercise real TLS 1.3 mTLS + HTTP response.
    cat > "$SMOKE_DIR/cli.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = smoke-client
[v3_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
EOF
    LD_LIBRARY_PATH="${OPENSSL_LD_PATH:-${LD_LIBRARY_PATH:-}}" "$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$SMOKE_DIR/cli.key" 2>/dev/null
    chmod 600 "$SMOKE_DIR/cli.key"
    LD_LIBRARY_PATH="${OPENSSL_LD_PATH:-${LD_LIBRARY_PATH:-}}" "$OPENSSL_BIN" req -new -x509 -key "$SMOKE_DIR/cli.key" -out "$SMOKE_DIR/cli.crt" -days 1 -config "$SMOKE_DIR/cli.cnf" 2>/dev/null
    SMOKE_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

    "$OUT_DIR_PHYS/$RELAY_NAME" \
        -listen "127.0.0.1:$SMOKE_PORT" \
        -tls-cert "$SMOKE_DIR/tls.crt" \
        -tls-key "$SMOKE_DIR/tls.key" \
        -allow "0000000000000000000000000000000000000000000000000000000000000001" \
        2>"$SMOKE_DIR/relay.log" &
    SMOKE_PID=$!

    SMOKE_TLS_OK="false"
    for _ in $(seq 1 60); do
        if ! kill -0 "$SMOKE_PID" 2>/dev/null; then
            break
        fi
        if python3 -E - "$SMOKE_PORT" "$SMOKE_DIR/tls.crt" "$SMOKE_DIR/cli.crt" "$SMOKE_DIR/cli.key" <<'PY' 2>/dev/null
import socket, ssl, sys

port = int(sys.argv[1])
ca, cli_crt, cli_key = sys.argv[2], sys.argv[3], sys.argv[4]

# 1. Verified TLS 1.3 mTLS handshake + IP SAN hostname check + HTTP 403 for unlisted peer on octoii-relay.v1
ctx = ssl.create_default_context(cafile=ca)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.check_hostname = True
ctx.verify_mode = ssl.CERT_REQUIRED
ctx.load_cert_chain(certfile=cli_crt, keyfile=cli_key)
with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
    with ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
        assert tls.version() == "TLSv1.3", f"expected TLSv1.3, got {tls.version()}"
        tls.sendall(
            b"GET /relay HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Sec-WebSocket-Protocol: octoii-relay.v1\r\n"
            b"X-Octoii-Relay-Role: listener\r\n"
            b"Connection: close\r\n\r\n"
        )
        resp = tls.recv(512)
        assert resp.startswith(b"HTTP/1.1 403"), f"expected HTTP 403 for unlisted peer over verified mTLS, got: {resp!r}"

# 1b. Strict fail-closed subprotocol negotiation: missing Sec-WebSocket-Protocol must return HTTP 400
with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
    with ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
        tls.sendall(b"GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        resp = tls.recv(512)
        assert resp.startswith(b"HTTP/1.1 400"), f"expected HTTP 400 for missing subprotocol, got: {resp!r}"

# 2. Negative check: mismatched hostname must be rejected by server cert verification
bad_host_rejected = False
try:
    with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
        with ctx.wrap_socket(sock, server_hostname="wrong.example.invalid"):
            pass
except ssl.SSLCertVerificationError:
    bad_host_rejected = True
assert bad_host_rejected, "hostname mismatch was not rejected"

# 3. Negative check: missing client certificate must be rejected by server mTLS
no_cli_ctx = ssl.create_default_context(cafile=ca)
no_cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
no_cli_ctx.check_hostname = True
no_cli_ctx.verify_mode = ssl.CERT_REQUIRED
no_cli_rejected = False
try:
    with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
        with no_cli_ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
            tls.sendall(b"GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            data = tls.recv(64)
            if not data:
                no_cli_rejected = True
except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
    no_cli_rejected = True
assert no_cli_rejected, "missing client cert was not rejected"
PY
        then
            SMOKE_TLS_OK="true"
            break
        fi
        sleep 0.05
    done

    # Bounded graceful SIGINT shutdown & reap (must exit cleanly within 5s without SIGKILL).
    kill -INT "$SMOKE_PID" 2>/dev/null || true
    STOPPED_CLEAN="false"
    for _ in $(seq 1 100); do
        if ! kill -0 "$SMOKE_PID" 2>/dev/null; then
            STOPPED_CLEAN="true"
            break
        fi
        sleep 0.05
    done
    if [[ "$STOPPED_CLEAN" != "true" ]]; then
        kill -KILL "$SMOKE_PID" 2>/dev/null || true
        wait "$SMOKE_PID" 2>/dev/null || true
        echo "ERROR: Relay smoke process did not exit within 5s after SIGINT" >&2
        exit 1
    fi
    if ! wait "$SMOKE_PID"; then
        echo "ERROR: Relay exited unsuccessfully after SIGINT" >&2
        exit 1
    fi
    if [[ "$SMOKE_TLS_OK" != "true" ]]; then
        echo "ERROR: Relay TLS/hostname smoke test failed on 127.0.0.1:$SMOKE_PORT" >&2
        cat "$SMOKE_DIR/relay.log" >&2 || true
        exit 1
    fi
    echo "[ok] Standalone Go Relay verified (go mod verify, go vet, go test -race, TLS1.3+hostname+SIGINT smoke, repro=${RELAY_REPRO}): $RELAY_NAME"
    echo "     sha256=$RELAY_SHA_1"
fi

# ---------------------------------------------------------------------------
# 4. Write manifest.txt and SHA256SUMS (covering ALL artifacts + manifest.txt)
# ---------------------------------------------------------------------------
{
    echo "commit=$COMMIT_SHA"
    echo "short_sha=$SHORT_SHA"
    echo "commit_epoch=$COMMIT_EPOCH"
    echo "version=$VERSION"
    echo "zig_min_version=$ZIG_MIN_VERSION"
    echo "zig_build_version=$(zig version)"
    echo "go_min_version=$GO_MIN_VERSION"
    echo "go_build_version=$(go version | awk '{print $3}')"
    echo "pinned_openssl_version=$OPENSSL_VERSION"
    echo "pinned_openssl_sha256=$OPENSSL_SHA256"
    echo "pinned_libjuice_version=$LIBJUICE_VERSION"
    echo "pinned_libjuice_sha256=$LIBJUICE_SHA256"
    echo "host_openssl_info=$HOST_OPENSSL_INFO"
    echo "consumer_libjuice_mode=$CONSUMER_LIBJUICE_MODE"
    echo "sdk_tarball=$SDK_NAME"
    echo "sdk_tarball_sha256=$SDK_SHA_1"
    echo "sdk_zig_hash=$SDK_HASH_1"
    echo "sdk_reproducible=EXACT_MATCH"
    echo "relay_included=$RELAY_INCLUDED"
    echo "relay_binary=$RELAY_NAME"
    echo "relay_binary_sha256=$RELAY_SHA_1"
    echo "relay_reproducible=$RELAY_REPRO"
    echo "--- sdk_files ---"
    cat "$WORK_DIR_PHYS/sdk_b1/files.txt"
} > "$OUT_DIR_PHYS/manifest.txt"

MANIFEST_SHA="$(sha256_file "$OUT_DIR_PHYS/manifest.txt")"
{
    printf '%s  %s\n' "$SDK_SHA_1" "$SDK_NAME"
    if [[ "$RELAY_INCLUDED" == "true" ]]; then
        printf '%s  %s\n' "$RELAY_SHA_1" "$RELAY_NAME"
    fi
    printf '%s  manifest.txt\n' "$MANIFEST_SHA"
} > "$OUT_DIR_PHYS/SHA256SUMS"

verify_release_bundle "$OUT_DIR_PHYS" "$COMMIT_SHA"
echo "[ok] Release bundle integrity verified (SHA256SUMS exact coverage + manifest.txt + zig fetch hash + safe tar + hygiene)"

# ---------------------------------------------------------------------------
# 5. Outside-repo consumer verification using ONLY the extracted SDK tarball
# ---------------------------------------------------------------------------
run_packaged_consumer() {
    local label="$1"
    local source_zig="$2"
    local opt_mode="$3"
    local expect_ice="$4"
    local cdir="$WORK_DIR_PHYS/consumer_${label}"

    mkdir -p "$cdir/pkg" "$cdir/app/src"
    tar -xzf "$OUT_DIR_PHYS/$SDK_NAME" --strip-components=1 -C "$cdir/pkg"
    cp "$source_zig" "$cdir/app/src/main.zig"

    cat > "$cdir/app/build.zig.zon" <<'EOF'
.{
    .name = .octoii_release_consumer,
    .version = "0.1.0",
    .fingerprint = 0xf0fbb771489a2f1b,
    .minimum_zig_version = "0.17.0",
    .dependencies = .{
        .octoii_net = .{ .path = "../pkg" },
    },
    .paths = .{ "build.zig", "build.zig.zon", "src" },
}
EOF

    local dep_args=".target = target, .optimize = optimize"
    if [[ -n "$OPENSSL_PREFIX" ]]; then
        dep_args="$dep_args, .@\"openssl-prefix\" = \"$OPENSSL_PREFIX\""
    fi
    if [[ "$STATIC_OPENSSL" == "true" ]]; then
        dep_args="$dep_args, .@\"static-openssl\" = true"
    fi
    if [[ "$expect_ice" == "true" ]]; then
        dep_args="$dep_args, .@\"libjuice-prefix\" = \"$LIBJUICE_PREFIX\""
    fi

    cat > "$cdir/app/build.zig" <<EOF
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const dep = b.dependency("octoii_net", .{ $dep_args });
    const opts = b.addOptions();
    opts.addOption(bool, "expect_ice", $expect_ice);

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "octoii_net", .module = dep.module("octoii_net") }},
    });
    mod.addOptions("build_options", opts);

    const exe = b.addExecutable(.{
        .name = "release-consumer",
        .root_module = mod,
    });
    b.installArtifact(exe);
}
EOF

    (
        cd "$cdir/app"
        zig build "-Doptimize=$opt_mode"
        ./zig-out/bin/release-consumer
    )
    echo "[ok] Outside-repo packaged SDK consumer verified: $label (optimize=$opt_mode, expect_ice=$expect_ice)"
}

echo "==> Verifying packaged SDK tarball outside repo (minimal + contract + single-loop host_loop)..."
run_packaged_consumer "minimal_default" "$REPO_ROOT_PHYS/experiments/consumer/minimal.zig" "ReleaseSafe" "false"
run_packaged_consumer "contract_default" "$REPO_ROOT_PHYS/experiments/consumer/contract.zig" "Debug" "false"
run_packaged_consumer "host_loop_default" "$REPO_ROOT_PHYS/experiments/consumer/host_loop.zig" "ReleaseSafe" "false"
if [[ -n "$LIBJUICE_PREFIX" ]]; then
    run_packaged_consumer "contract_ice" "$REPO_ROOT_PHYS/experiments/consumer/contract.zig" "ReleaseSafe" "true"
fi

# ---------------------------------------------------------------------------
# 6. Deterministic negative tests (corrupt tarball, manifest/SHA256SUMS tampering,
#    unsafe tar entries, ref mismatch, relay repro mismatch, non-empty --out, hygiene)
# ---------------------------------------------------------------------------
if [[ "$SKIP_NEGATIVES" != "true" ]]; then
    echo "==> Running negative release-integrity tests..."

    # Negative 1: Corrupt 1 byte in SDK tarball -> verifier MUST fail.
    NEG1="$WORK_DIR_PHYS/neg_corrupt"
    cp -R "$OUT_DIR_PHYS" "$NEG1"
    python3 - "$NEG1/$SDK_NAME" <<'PY'
import sys
p = sys.argv[1]
with open(p, "r+b") as f:
    f.seek(0, 2)
    sz = f.tell()
    f.seek(max(0, sz // 2))
    b = f.read(1)
    f.seek(max(0, sz // 2))
    f.write(bytes([b[0] ^ 0xff]))
PY
    if verify_release_bundle "$NEG1" 2>/dev/null; then
        echo "ERROR: Negative 1 (corrupt tarball) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 2a: Mutate ONLY manifest version=9.9.9 (WITHOUT updating SHA256SUMS) -> MUST fail.
    NEG2A="$WORK_DIR_PHYS/neg_ver_only"
    cp -R "$OUT_DIR_PHYS" "$NEG2A"
    sed 's/^version=.*/version=9.9.9/' "$NEG2A/manifest.txt" > "$NEG2A/manifest.tmp"
    mv "$NEG2A/manifest.tmp" "$NEG2A/manifest.txt"
    if verify_release_bundle "$NEG2A" 2>/dev/null; then
        echo "ERROR: Negative 2a (manifest version=9.9.9) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 2b: Mutate manifest version=9.9.9 AND recompute manifest SHA256SUMS -> MUST still fail on zon/filename/zig_hash!
    NEW_M_SHA="$(sha256_file "$NEG2A/manifest.txt")"
    sed "s/^[0-9a-f]*  manifest\.txt$/${NEW_M_SHA}  manifest.txt/" "$NEG2A/SHA256SUMS" > "$NEG2A/SHA256SUMS.tmp"
    mv "$NEG2A/SHA256SUMS.tmp" "$NEG2A/SHA256SUMS"
    if verify_release_bundle "$NEG2A" 2>/dev/null; then
        echo "ERROR: Negative 2b (manifest version=9.9.9 with recomputed SHA256SUMS) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 3: Delete Relay line from SHA256SUMS -> MUST fail on exact coverage check.
    if [[ "$RELAY_INCLUDED" == "true" ]]; then
        NEG3="$WORK_DIR_PHYS/neg_drop_relay_sum"
        cp -R "$OUT_DIR_PHYS" "$NEG3"
        grep -v "  ${RELAY_NAME}$" "$NEG3/SHA256SUMS" > "$NEG3/SHA256SUMS.tmp"
        mv "$NEG3/SHA256SUMS.tmp" "$NEG3/SHA256SUMS"
        if verify_release_bundle "$NEG3" 2>/dev/null; then
            echo "ERROR: Negative 3 (deleted Relay line in SHA256SUMS) unexpectedly passed!" >&2
            exit 1
        fi
    fi

    # Negative 4: Tampered Zig package hash in manifest.txt (even with recomputed SHA256SUMS) -> MUST fail.
    NEG4="$WORK_DIR_PHYS/neg_zig_hash"
    cp -R "$OUT_DIR_PHYS" "$NEG4"
    sed "s/^sdk_zig_hash=.*/sdk_zig_hash=octoii_net-${VERSION}-INVALIDHASH0000000000000000000000000000000000/" "$NEG4/manifest.txt" > "$NEG4/manifest.tmp"
    mv "$NEG4/manifest.tmp" "$NEG4/manifest.txt"
    NEW_M4_SHA="$(sha256_file "$NEG4/manifest.txt")"
    sed "s/^[0-9a-f]*  manifest\.txt$/${NEW_M4_SHA}  manifest.txt/" "$NEG4/SHA256SUMS" > "$NEG4/SHA256SUMS.tmp"
    mv "$NEG4/SHA256SUMS.tmp" "$NEG4/SHA256SUMS"
    if verify_release_bundle "$NEG4" 2>/dev/null; then
        echo "ERROR: Negative 4 (tampered manifest zig hash) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 5: Explicit --ref commit mismatch -> MUST fail.
    if verify_release_bundle "$OUT_DIR_PHYS" "0000000000000000000000000000000000000000" 2>/dev/null; then
        echo "ERROR: Negative 5 (expected commit mismatch) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 6: Unsafe tarballs (symlink member, extra root dir, ../ path traversal) with valid SHA256SUMS -> MUST fail before extraction.
    for kind in symlink extra_root traversal; do
        NEG6="$WORK_DIR_PHYS/neg_tar_${kind}"
        cp -R "$OUT_DIR_PHYS" "$NEG6"
        python3 - "$NEG6/$SDK_NAME" "$VERSION" "$kind" <<'PY'
import io, sys, tarfile
tgz, ver, kind = sys.argv[1:4]
with tarfile.open(tgz, "w:gz") as tf:
    if kind == "symlink":
        ti = tarfile.TarInfo(name=f"octoii-net-{ver}/src/evil")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    elif kind == "extra_root":
        ti = tarfile.TarInfo(name="other-root/README.md")
        data = b"hi"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    elif kind == "traversal":
        ti = tarfile.TarInfo(name=f"octoii-net-{ver}/../../escape.txt")
        data = b"bad"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
PY
        BAD_SHA="$(sha256_file "$NEG6/$SDK_NAME")"
        sed "s/^sdk_tarball_sha256=.*/sdk_tarball_sha256=${BAD_SHA}/" "$NEG6/manifest.txt" > "$NEG6/manifest.tmp"
        mv "$NEG6/manifest.tmp" "$NEG6/manifest.txt"
        BAD_MSHA="$(sha256_file "$NEG6/manifest.txt")"
        sed -e "s/^[0-9a-f]*  ${SDK_NAME}$/${BAD_SHA}  ${SDK_NAME}/" -e "s/^[0-9a-f]*  manifest\.txt$/${BAD_MSHA}  manifest.txt/" "$NEG6/SHA256SUMS" > "$NEG6/SHA256SUMS.tmp"
        mv "$NEG6/SHA256SUMS.tmp" "$NEG6/SHA256SUMS"
        if verify_release_bundle "$NEG6" 2>/dev/null; then
            echo "ERROR: Negative 6 ($kind tarball) unexpectedly passed!" >&2
            exit 1
        fi
    done

    # Negative 7: Relay 2x reproducibility mismatch -> compare_relay_builds MUST fail non-zero.
    if [[ "$RELAY_INCLUDED" == "true" ]]; then
        NEG7_BIN="$WORK_DIR_PHYS/relay_mutated"
        cp "$WORK_DIR_PHYS/relay_b2/$RELAY_NAME" "$NEG7_BIN"
        python3 - "$NEG7_BIN" <<'PY'
import sys
with open(sys.argv[1], "r+b") as f:
    f.seek(0, 2)
    sz = f.tell()
    f.seek(sz - 1)
    b = f.read(1)
    f.seek(sz - 1)
    f.write(bytes([b[0] ^ 0x01]))
PY
        if compare_relay_builds "$WORK_DIR_PHYS/relay_b1/$RELAY_NAME" "$NEG7_BIN" 2>/dev/null; then
            echo "ERROR: Negative 7 (Relay reproducibility mismatch) unexpectedly passed!" >&2
            exit 1
        fi
    fi

    # Negative 8: Non-empty --out directory rejected non-zero without touching existing file.
    NEG8_DIR="$WORK_DIR_PHYS/neg_nonempty_out"
    mkdir -p "$NEG8_DIR"
    echo "sentinel" > "$NEG8_DIR/existing.txt"
    if bash "$SCRIPT_DIR/rehearsal.sh" --out "$NEG8_DIR" >/dev/null 2>&1; then
        echo "ERROR: Negative 8 (non-empty --out dir) unexpectedly passed!" >&2
        exit 1
    fi
    if [[ "$(cat "$NEG8_DIR/existing.txt")" != "sentinel" ]]; then
        echo "ERROR: Negative 8 modified existing file in --out dir!" >&2
        exit 1
    fi

    # Negative 9a-9d: Hygiene checks (experiments/, private key, host path leak, missing required RFC doc).
    NEG9="$WORK_DIR_PHYS/neg_hygiene"
    mkdir -p "$NEG9/pkg"
    tar -xzf "$OUT_DIR_PHYS/$SDK_NAME" --strip-components=1 -C "$NEG9/pkg"
    cp "$WORK_DIR_PHYS/sdk_b1/files.txt" "$NEG9/files_exp.txt"
    mkdir -p "$NEG9/pkg/experiments"
    echo "leak" > "$NEG9/pkg/experiments/leak.zig"
    echo "experiments/leak.zig" >> "$NEG9/files_exp.txt"
    if verify_sdk_tree_hygiene "$NEG9/files_exp.txt" "$NEG9/pkg" 2>/dev/null; then
        echo "ERROR: Negative 9a (experiments/ inclusion) unexpectedly passed!" >&2
        exit 1
    fi

    rm -rf "$NEG9/pkg/experiments"
    cp "$WORK_DIR_PHYS/sdk_b1/files.txt" "$NEG9/files_key.txt"
    printf -- '-----BEGIN PRIVATE KEY-----\nfake\n' > "$NEG9/pkg/src/leaked.key"
    echo "src/leaked.key" >> "$NEG9/files_key.txt"
    if verify_sdk_tree_hygiene "$NEG9/files_key.txt" "$NEG9/pkg" 2>/dev/null; then
        echo "ERROR: Negative 9b (private key file) unexpectedly passed!" >&2
        exit 1
    fi
    rm -f "$NEG9/pkg/src/leaked.key"

    cp "$WORK_DIR_PHYS/sdk_b1/files.txt" "$NEG9/files_path.txt"
    echo "// /Users/buildhost/secret/openssl" >> "$NEG9/pkg/src/root.zig"
    if verify_sdk_tree_hygiene "$NEG9/files_path.txt" "$NEG9/pkg" 2>/dev/null; then
        echo "ERROR: Negative 9c (host path leak) unexpectedly passed!" >&2
        exit 1
    fi

    grep -vx 'rfcs/0003-zig-sdk-contract.md' "$WORK_DIR_PHYS/sdk_b1/files.txt" > "$NEG9/files_nodoc.txt"
    if verify_sdk_tree_hygiene "$NEG9/files_nodoc.txt" "$NEG9/pkg" 2>/dev/null; then
        echo "ERROR: Negative 9d (missing rfcs/0003-zig-sdk-contract.md) unexpectedly passed!" >&2
        exit 1
    fi
    echo "[ok] Negatives 1-9: corrupt tarball, manifest version=9.9.9, dropped Relay SHA256SUMS, zig hash mismatch, --ref mismatch, symlink/extra-root/traversal tar, Relay repro mismatch, non-empty --out, and hygiene leaks all rejected"
fi

echo "=== PASS: Stage 5D local release rehearsal complete ==="
echo "RELEASE_SUMMARY commit=$COMMIT_SHA version=$VERSION sdk_tarball=$SDK_NAME sdk_sha256=$SDK_SHA_1 sdk_zig_hash=$SDK_HASH_1 sdk_repro=EXACT_MATCH relay_binary=$RELAY_NAME relay_sha256=$RELAY_SHA_1 relay_repro=$RELAY_REPRO out_dir=$OUT_DIR_PHYS"
