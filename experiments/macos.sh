#!/bin/sh
# Run from the project root with Zig 0.17.1 and OpenSSL 3.6.
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
p=${OPENSSL_PREFIX:-$(brew --prefix openssl@3)}
zig translate-c -lc -I "$p/include" src/transport/c_openssl.h > "$d/mac.zig"
zig build-obj -OReleaseSmall -lc --dep octoii_net -Mroot=experiments/footprint.zig -OReleaseSmall --dep c_openssl -Moctoii_net=src/root.zig -Mc_openssl="$d/mac.zig" -femit-bin="$d/mac.o"
echo 'extern int probe(void);int main(void){return probe();}' > "$d/mac.c"
clang "$d/mac.c" "$d/mac.o" -L"$p/lib" -lssl -lcrypto -o "$d/mac"
/usr/bin/time -l "$d/mac"
zig test -lc -L"$p/lib" -lssl -lcrypto --dep octoii_net -Mroot=experiments/shared.zig --dep c_openssl -Moctoii_net=src/root.zig -Mc_openssl="$d/mac.zig"
