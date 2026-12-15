#!/bin/sh
# macOS. Run from the repository root. No dependency is added to the SDK.
set -eu
. experiments/release/deps.env
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
p=${OPENSSL_PREFIX:-$(brew --prefix openssl@3)}
sh experiments/ice/upstream.sh "$d"
j="$d/libjuice-${LIBJUICE_VERSION}"
# Stage a single Zig module so the probe can reuse the private QUIC header
# parser without making it part of the SDK's public interface.
ln -s "$PWD/src" "$d/src"
cp experiments/ice/mesh.zig experiments/ice/carrier.zig experiments/ice/pair.zig "$d/"
zig translate-c -lc -I "$p/include" src/transport/c_openssl.h > "$d/openssl.zig"
opt=${OPTIMIZE:-ReleaseSafe}
zig test -lc --dep c_openssl -Mroot="$d/carrier.zig" -Mc_openssl="$d/openssl.zig" --test-filter "bounded FIFO"
zig build-obj -O"$opt" -lc --dep c_openssl -Mroot="$d/pair.zig" -Mc_openssl="$d/openssl.zig" -femit-bin="$d/pair.o"
clang -std=c11 -Wall -Wextra -Werror -O2 -pthread -I"$j/include" experiments/ice/bridge.c "$d/pair.o" "$j/libjuice.a" "$p/lib/libssl.a" "$p/lib/libcrypto.a" -o "$d/pair"
round=0
while [ "$round" -lt "${ROUNDS:-1}" ]; do
    for mode in poll mux; do "$d/pair" "$mode"; done
    for auto in 0 1; do
        (cd experiments/relay && ICE_AUTO="$auto" go test -v -count=1 -run "^TestStandalone$" -args -endpoints "$d/pair")
    done
    for mode in poll mux conflict relay; do
        (cd experiments/relay && ICE_MESH="$mode" go test -v -count=1 -run "^TestStandalone$" -args -endpoints "$d/pair" -check-links)
    done
    round=$((round + 1))
done
