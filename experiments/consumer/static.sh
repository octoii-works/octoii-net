#!/usr/bin/env bash
# Native release-source check. All build products stay outside the checkout.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
work=$(cd "$work" && pwd -P)
version=3.6.3
digest=243a86649cf6f23eeb6a2ff2456e09e5d77dd9018a54d3d96b0c6bdd6ba6c7f1
source_dir="$work/openssl-$version"
curl -fsSL --max-time 180 "https://github.com/openssl/openssl/releases/download/openssl-$version/openssl-$version.tar.gz" -o "$work/src.tgz"
if command -v sha256sum >/dev/null 2>&1; then
    echo "$digest  $work/src.tgz" | sha256sum -c -
else
    echo "$digest  $work/src.tgz" | shasum -a 256 -c -
fi
tar -xzf "$work/src.tgz" -C "$work"
(
    cd "$source_dir"
    ./Configure no-shared no-tests no-module --libdir=lib -Os
    make -s -j"${JOBS:-6}" build_libs
    mkdir -p lib
    ln -s ../libssl.a ../libcrypto.a lib/
)
zig build test -Dstatic-openssl=true -Dopenssl-prefix="$source_dir" --summary all
bash experiments/consumer/run.sh --openssl-prefix "$source_dir" --static-openssl --optimize ReleaseSmall
