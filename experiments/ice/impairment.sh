#!/usr/bin/env bash
# Controlled loopback ICE network-impairment verification runner.
#
# Reuses:
#   - 4C deterministic user-space `ImpairmentCore` (`experiments/impairment.zig`)
#   - 4D controlled loopback UDP port-mapping (`typ srflx` only, `typ host` stripped)
#   - Pinned unmodified `libjuice 1.7.6`
#   - SDK QUIC (`octoii_net`) + standalone Go WSS Relay (`TestStandalone`)
#
# Strictly loopback-only (`127.0.0.1`): does NOT modify OS network settings, does NOT
# touch LAN interfaces, and does NOT contact external STUN, WAN, NAT, or mobile networks.
#
# Usage (from repository root):
#   bash experiments/ice/impairment.sh [--optimize Debug|ReleaseSafe] [--case all|baseline|delay|loss|rate_mtu|combined|blackhole]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OPTIMIZE="Debug"
CASE_ARG="all"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --optimize) OPTIMIZE="$2"; shift 2 ;;
        --case) CASE_ARG="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,16p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-ice-imp.XXXXXX")"
chmod 700 "$WORK_DIR"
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

BIN="$WORK_DIR_PHYS/ice_impairment"
zig build-exe -O"$OPTIMIZE" -lc \
    --dep octoii_net \
    --dep impairment \
    --dep c_openssl \
    -Mroot="$REPO_ROOT_PHYS/experiments/ice/impairment.zig" \
    --dep c_openssl \
    -Moctoii_net="$REPO_ROOT_PHYS/src/root.zig" \
    --dep octoii_net \
    -Mimpairment="$REPO_ROOT_PHYS/experiments/impairment.zig" \
    -Mc_openssl="$WORK_DIR_PHYS/c_openssl.zig" \
    "$JUICE_PREFIX/lib/libjuice.a" \
    "${OPENSSL_FLAGS[@]}" -lssl -lcrypto \
    -femit-bin="$BIN"

if [[ "$CASE_ARG" == "all" ]]; then
    CASES=(baseline delay loss rate_mtu combined blackhole)
else
    CASES=("$CASE_ARG")
fi

echo "==> Running Real ICE over Impaired Loopback Proxy suite (optimize=$OPTIMIZE)"
cd "$REPO_ROOT_PHYS/experiments/relay"
for scenario in "${CASES[@]}"; do
    echo "--- ICE Impairment Scenario: $scenario ---"
    OCTOII_ICE_IMP_CASE="$scenario" go test -v -count=1 -run '^TestStandalone$' -args -endpoints "$BIN"
done

echo "==> Real ICE Impairment suite PASSED (optimize=$OPTIMIZE)"
echo "    Scope note: local loopback user-space UDP impairment proxy only (NOT real WAN/NAT/LAN/mobile)."
