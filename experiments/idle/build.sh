#!/bin/sh
# Usage from project root: sh experiments/idle/build.sh OUTPUT [LIBJUICE_SOURCE]
set -eu
d=${1:?provide a scratch output directory}
mkdir -p "$d"
p=${OPENSSL_PREFIX:-$(brew --prefix openssl@3)}
zig translate-c -lc -I "$p/include" src/transport/c_openssl.h > "$d/openssl.zig"
zig build-obj -OReleaseFast -lc --dep octoii_net -Mroot=experiments/idle/main.zig -OReleaseFast --dep c_openssl -Moctoii_net=src/root.zig -Mc_openssl="$d/openssl.zig" -femit-bin="$d/bench.o"
link_bench() {
    output=$1
    shift
    clang -O2 -Wl,-dead_strip experiments/idle/measure.c "$d/bench.o" "$p/lib/libssl.a" "$p/lib/libcrypto.a" "$@" -o "$d/$output"
    strip -x "$d/$output"
}
link_bench direct
if [ "$#" -eq 2 ]; then
    link_bench with-ice -DWITH_JUICE -I"$2/include" "$2/libjuice.a"
fi
