#!/bin/sh
# Controlled-experiment-only wildcard dual-stack (`[::]:P`) ICE probe.
# Run from the repository root. Keeps the default and public SDK strictly loopback-bound.
set -eu
. experiments/release/deps.env
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
p=${OPENSSL_PREFIX:-$(brew --prefix openssl@3)}
sh experiments/ice/upstream.sh "$d"
j="$d/libjuice-${LIBJUICE_VERSION}"
ln -s "$PWD/src" "$d/src"
cp experiments/ice/dual_stack.zig "$d/dual_stack.zig"
zig translate-c -lc -I "$p/include" -I "$j/include" -D OCTOII_WITH_ICE=1 src/transport/c_openssl.h > "$d/c_openssl.zig"
zig build-exe -O"${OPTIMIZE:-Debug}" -lc \
    --dep c_openssl \
    -Mroot="$d/dual_stack.zig" \
    -Mc_openssl="$d/c_openssl.zig" \
    "$j/libjuice.a" \
    -I "$p/include" -L "$p/lib" -rpath "$p/lib" -lssl -lcrypto \
    -femit-bin="$d/dual_stack"
"$d/dual_stack"
