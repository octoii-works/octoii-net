#!/usr/bin/env bash
# Stage 4D Batch 1 reproducible runner:
# Builds pinned libjuice 1.7.6 in a temporary workspace, compiles `experiments/ice/stun_lan.zig`
# against `octoii_net` with `-Dlibjuice-prefix`, and runs all controlled STUN, simulated
# port-mapping (`srflx`), STUN fault/lifecycle, and local non-loopback LAN interface cases
# against the standalone Go WSS relay.
#
# Usage (from repository root):
#   bash experiments/ice/stun_lan.sh [--optimize Debug|ReleaseSafe] [--lan-ip IP --lan-prefix CIDR]
#   bash experiments/ice/stun_lan.sh --build-only /tmp/octoii-4d-lan [--optimize ReleaseSafe]
#
# By default (no --lan-ip / --lan-prefix), only loopback and local simulation scenarios
# run; the script never auto-reads host interfaces or infers CIDR prefixes. Pass BOTH
# --lan-ip and --lan-prefix explicitly as a pair to also run the same-host non-loopback test.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OPTIMIZE="Debug"
LAN_IP=""
LAN_PREFIX=""
BUILD_ONLY=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --optimize) OPTIMIZE="$2"; shift 2 ;;
        --lan-ip) LAN_IP="$2"; shift 2 ;;
        --lan-prefix) LAN_PREFIX="$2"; shift 2 ;;
        --build-only) BUILD_ONLY="$2"; shift 2 ;;
        *) echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

if [[ -n "$LAN_IP" && -z "$LAN_PREFIX" ]] || [[ -z "$LAN_IP" && -n "$LAN_PREFIX" ]]; then
    echo "Error: --lan-ip and --lan-prefix must be provided together as an explicit pair." >&2
    exit 2
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-net-4d.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT
WORK_DIR_PHYS="$(cd -P "$WORK_DIR" && pwd -P)"
REPO_ROOT_PHYS="$(cd -P "$REPO_ROOT" && pwd -P)"

# shellcheck source=../release/deps.env
source "$REPO_ROOT/experiments/release/deps.env"
sh "$SCRIPT_DIR/upstream.sh" "$WORK_DIR_PHYS"
JUICE_PREFIX="$WORK_DIR_PHYS/libjuice-${LIBJUICE_VERSION}"
mkdir -p "$JUICE_PREFIX/lib"
ln -s ../libjuice.a "$JUICE_PREFIX/lib/libjuice.a"

OPENSSL_PREFIX="${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || true)}"
OPENSSL_FLAGS=()
if [[ -n "$OPENSSL_PREFIX" ]]; then
    OPENSSL_FLAGS=(-I "$OPENSSL_PREFIX/include" -L "$OPENSSL_PREFIX/lib" -rpath "$OPENSSL_PREFIX/lib")
fi

zig translate-c -lc \
    ${OPENSSL_PREFIX:+-I "$OPENSSL_PREFIX/include"} \
    -I "$JUICE_PREFIX/include" \
    -D OCTOII_WITH_ICE=1 \
    "$REPO_ROOT_PHYS/src/transport/c_openssl.h" > "$WORK_DIR_PHYS/c_openssl.zig"

BIN="$WORK_DIR_PHYS/stun_lan"
zig build-exe -O"$OPTIMIZE" -lc \
    --dep octoii_net \
    --dep c_openssl \
    -Mroot="$REPO_ROOT_PHYS/experiments/ice/stun_lan.zig" \
    --dep c_openssl \
    -Moctoii_net="$REPO_ROOT_PHYS/src/root.zig" \
    -Mc_openssl="$WORK_DIR_PHYS/c_openssl.zig" \
    "$JUICE_PREFIX/lib/libjuice.a" \
    "${OPENSSL_FLAGS[@]}" -lssl -lcrypto \
    -femit-bin="$BIN"

if [[ -n "$BUILD_ONLY" ]]; then
    cp "$BIN" "$BUILD_ONLY"
    chmod +x "$BUILD_ONLY"
    echo "==> Built Stage 4D Batch 1 dual-host CLI at: $BUILD_ONLY (optimize=$OPTIMIZE)"
    exit 0
fi

echo "==> Running Stage 4D Batch 1 suite (optimize=$OPTIMIZE)"
cd "$REPO_ROOT_PHYS/experiments/relay"
for scenario in loopback_stun sim_srflx stun_faults stun_lifecycle; do
    echo "--- Scenario: $scenario ---"
    OCTOII_4D_CASE="$scenario" go test -v -count=1 -run '^TestStandalone$' -args -endpoints "$BIN"
done

if [[ -n "$LAN_IP" && -n "$LAN_PREFIX" ]]; then
    echo "--- Scenario: local_lan (same-host non-loopback bind=$LAN_IP prefix=$LAN_PREFIX; does NOT prove physical NIC transit) ---"
    OCTOII_4D_CASE="local_lan" \
    OCTOII_4D_LAN_IP="$LAN_IP" \
    OCTOII_4D_LAN_PREFIX="$LAN_PREFIX" \
        go test -v -count=1 -run '^TestStandalone$' -args -endpoints "$BIN"
else
    echo "--- Scenario: local_lan SKIPPED (default is loopback-only; pass --lan-ip IP --lan-prefix CIDR explicitly to run same-host non-loopback test) ---"
fi

echo "==> Stage 4D Batch 1 suite PASSED"
