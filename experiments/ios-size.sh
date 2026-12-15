#!/bin/sh
# Pass the path to an OpenSSL tree already built for ios64-xcrun.
set -eu
ssl=${1:?expected path to iOS OpenSSL build}
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
zig translate-c -target aarch64-ios.17.0 -lc --sysroot "$sdk" -isystem "$sdk/usr/include" -I "$ssl/include" src/transport/c_openssl.h > "$d/ios.zig"
zig build-obj -OReleaseSmall -target aarch64-ios.17.0 -lc --sysroot "$sdk" --dep octoii_net -Mroot=experiments/footprint.zig -OReleaseSmall -target aarch64-ios.17.0 --dep c_openssl -Moctoii_net=src/root.zig -target aarch64-ios.17.0 -Mc_openssl="$d/ios.zig" -femit-bin="$d/probe.o"
echo 'extern int probe(void);int main(void){return probe();}' > "$d/main.c"
echo 'int main(void){return 0;}' > "$d/empty.c"
xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=17.0 -Os -Wl,-dead_strip "$d/empty.c" -o "$d/empty"
xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=17.0 -Os -Wl,-dead_strip "$d/main.c" "$d/probe.o" "$ssl/libssl.a" "$ssl/libcrypto.a" -o "$d/probe"
strip -x "$d/empty" "$d/probe"
wc -c "$d/probe" "$d/empty"
xcrun vtool -show-build "$d/probe"
otool -L "$d/probe"
