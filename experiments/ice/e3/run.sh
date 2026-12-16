#!/usr/bin/env bash
# Reproducible RFC-0008 / 0.4.0 E3 ICE Feasibility & External-I/O C Boundary Runner.
#
# Usage:
#   bash experiments/ice/e3/run.sh --tarball /path/to/libjuice-1.7.6.tar.gz [--idle-ms 6500]
#
# Security & isolation guarantees:
#   - Verifies exact SHA-256 of pinned libjuice 1.7.6 source tarball before unpacking.
#   - Builds BOTH unmodified libjuice 1.7.6 and the isolated external-I/O C prototype
#     in a private temporary directory removed automatically on exit.
#   - Loopback only (127.0.0.1); zero public STUN, zero external network traffic,
#     zero changes to default SDK builds or permanent forks.
set -euo pipefail

EXPECTED_SHA256="eeff67ebd5c163e219d93dc1957ec0c60bf9d9e3df5fcf4e7560fdd71d4db062"
TARBALL=""
IDLE_MS="6500"
BASELINE_ONLY="0"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --tarball) TARBALL="$2"; shift 2 ;;
        --idle-ms) IDLE_MS="$2"; shift 2 ;;
        --baseline-only) BASELINE_ONLY="1"; shift ;;
        *) echo "Unknown arg: $1" >&2; exit 2 ;;
    esac
done

if [[ -z "$TARBALL" || ! -f "$TARBALL" ]]; then
    echo "Error: pass --tarball /path/to/libjuice-1.7.6.tar.gz (SHA-256 $EXPECTED_SHA256)" >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ACTUAL_SHA256="$(shasum -a 256 "$TARBALL" | awk '{print $1}')"
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
    echo "Error: tarball SHA-256 mismatch! expected=$EXPECTED_SHA256 actual=$ACTUAL_SHA256" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

echo "=== E3 ICE Evaluation (libjuice 1.7.6 verified SHA-256=$ACTUAL_SHA256, idle_ms=$IDLE_MS) ==="
echo "host=$(uname -srm) cc=$(cc --version | head -n 1)"

# 1. Build unmodified libjuice 1.7.6 from verified tarball in isolated dir.
mkdir -p "$WORK_DIR/unmod" "$WORK_DIR/ext" "$WORK_DIR/bin"
tar -xzf "$TARBALL" -C "$WORK_DIR/unmod" --strip-components=1

UNMOD_SRCS=(
    addr.c agent.c base64.c conn.c conn_mux.c conn_poll.c conn_thread.c
    const_time.c crc32.c hash.c hmac.c ice.c juice.c log.c random.c
    stun.c tcp.c timestamp.c turn.c udp.c
)

build_libjuice() {
    local src_root="$1"
    local out_a="$2"
    shift 2
    local extra_srcs=("$@")
    local objs=()
    for f in "${UNMOD_SRCS[@]}" "${extra_srcs[@]}"; do
        [[ -z "$f" ]] && continue
        local obj="$src_root/src/${f%.c}.o"
        cc -O2 -DJUICE_STATIC -DNO_SERVER -DUSE_NET=1 \
            -I"$src_root/include" -I"$src_root/include/juice" -I"$src_root/src" \
            -c "$src_root/src/$f" -o "$obj"
        objs+=("$obj")
    done
    ar rcs "$out_a" "${objs[@]}"
}

build_libjuice "$WORK_DIR/unmod" "$WORK_DIR/bin/libjuice_unmod.a" ""

cc -O2 -Wall -Wextra -DJUICE_STATIC \
    -I"$WORK_DIR/unmod/include" -I"$SCRIPT_DIR" \
    "$SCRIPT_DIR/baseline_bench.c" "$SCRIPT_DIR/metrics.c" \
    "$WORK_DIR/bin/libjuice_unmod.a" -lpthread \
    -o "$WORK_DIR/bin/baseline_bench"

echo ""
echo "--- Part 1: Unmodified libjuice 1.7.6 (POLL mode: 1, 8, 32 peers) ---"
"$WORK_DIR/bin/baseline_bench" --mode poll --peers 1 --idle-ms "$IDLE_MS" --audit-null-bind
"$WORK_DIR/bin/baseline_bench" --mode poll --peers 8 --idle-ms "$IDLE_MS"
"$WORK_DIR/bin/baseline_bench" --mode poll --peers 32 --idle-ms "$IDLE_MS"

echo ""
echo "--- Part 1B: Unmodified libjuice 1.7.6 (THREAD mode contrast: 1, 8, 32 peers) ---"
"$WORK_DIR/bin/baseline_bench" --mode thread --peers 1 --idle-ms "$IDLE_MS"
"$WORK_DIR/bin/baseline_bench" --mode thread --peers 8 --idle-ms "$IDLE_MS"
"$WORK_DIR/bin/baseline_bench" --mode thread --peers 32 --idle-ms "$IDLE_MS"

if [[ "$BASELINE_ONLY" == "1" ]]; then
    exit 0
fi

# 2. Apply minimal external-I/O patch + conn_ext.{h,c} in separate isolated temp copy.
tar -xzf "$TARBALL" -C "$WORK_DIR/ext" --strip-components=1
(cd "$WORK_DIR/ext" && patch -p1 < "$SCRIPT_DIR/minimal_ext_io.patch" >/dev/null)
cp "$SCRIPT_DIR/conn_ext.h" "$SCRIPT_DIR/conn_ext.c" "$WORK_DIR/ext/src/"

echo ""
echo "--- Part 2: Minimal External-I/O C Patch Footprint ---"
echo "upstream_patch_lines=$(wc -l < "$SCRIPT_DIR/minimal_ext_io.patch") conn_ext_h_lines=$(wc -l < "$SCRIPT_DIR/conn_ext.h") conn_ext_c_lines=$(wc -l < "$SCRIPT_DIR/conn_ext.c")"
echo "upstream_files_touched=4 (include/juice/juice.h, src/agent.h, src/conn.c, src/juice.c; 0 lines touched in agent.c/ice.c/stun.c/turn.c/udp.c)"

build_libjuice "$WORK_DIR/ext" "$WORK_DIR/bin/libjuice_ext.a" "conn_ext.c"

cc -O2 -Wall -Wextra -DJUICE_STATIC \
    -I"$WORK_DIR/ext/include" -I"$SCRIPT_DIR" \
    "$SCRIPT_DIR/ext_bench.c" "$SCRIPT_DIR/metrics.c" \
    "$WORK_DIR/bin/libjuice_ext.a" -lpthread \
    -o "$WORK_DIR/bin/ext_bench"

echo ""
echo "--- Part 3: External-I/O C Prototype vs UNMODIFIED libjuice 1.7.6 (Dual-Role Interop & 1/8/32 Scale) ---"
"$WORK_DIR/bin/ext_bench" --peer-helper-bin "$WORK_DIR/bin/baseline_bench" --role controlling --peers 1  --idle-ms "$IDLE_MS" --audit-trap
"$WORK_DIR/bin/ext_bench" --peer-helper-bin "$WORK_DIR/bin/baseline_bench" --role controlled  --peers 1  --idle-ms "$IDLE_MS" --audit-trap
"$WORK_DIR/bin/ext_bench" --peer-helper-bin "$WORK_DIR/bin/baseline_bench" --role controlling --peers 8  --idle-ms "$IDLE_MS"
"$WORK_DIR/bin/ext_bench" --peer-helper-bin "$WORK_DIR/bin/baseline_bench" --role controlled  --peers 8  --idle-ms "$IDLE_MS"
"$WORK_DIR/bin/ext_bench" --peer-helper-bin "$WORK_DIR/bin/baseline_bench" --role controlling --peers 32 --idle-ms "$IDLE_MS"
"$WORK_DIR/bin/ext_bench" --peer-helper-bin "$WORK_DIR/bin/baseline_bench" --role controlled  --peers 32 --idle-ms "$IDLE_MS"

echo ""
echo "--- Part 4: Negative Controls (assertions MUST fail non-zero on injected faults) ---"
expect_fail() {
    local label="$1"
    shift
    set +e
    "$@" >/dev/null 2>&1
    local rc=$?
    set -e
    if [[ "$rc" -eq 0 ]]; then
        echo "FAIL: negative control '$label' unexpectedly exited 0!" >&2
        exit 1
    fi
    echo "[NEG-CONTROL PASS] $label exited non-zero (rc=$rc)"
}

expect_fail "baseline_bench missing STATS / early child failure" \
    "$WORK_DIR/bin/baseline_bench" --mode poll --peers 1 --idle-ms 200 --audit-null-bind --neg-child-fail
expect_fail "ext_bench missing STATS / early child failure" \
    "$WORK_DIR/bin/ext_bench" --peer-helper-bin "$WORK_DIR/bin/baseline_bench" --role controlling --peers 1 --idle-ms 200 --audit-trap --neg-child-fail
expect_fail "disabled pre-egress trap deny leaks packet" \
    "$WORK_DIR/bin/ext_bench" --peer-helper-bin "$WORK_DIR/bin/baseline_bench" --role controlling --peers 1 --idle-ms 200 --audit-trap --neg-allow-trap
expect_fail "wire STUN role mismatch check" \
    "$WORK_DIR/bin/ext_bench" --peer-helper-bin "$WORK_DIR/bin/baseline_bench" --role controlling --peers 1 --idle-ms 200 --neg-expect-wrong-role

echo ""
echo "=== E3 REPRODUCIBLE SUITE COMPLETE (ALL INTEROP, POLICY, AND NEGATIVE CONTROLS PASSED) ==="
