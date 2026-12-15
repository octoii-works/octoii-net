#!/usr/bin/env bash
# Native release-source check. All build products stay outside the checkout.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=../release/deps.env
source experiments/release/deps.env
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
work=$(cd "$work" && pwd -P)
source_dir="$work/openssl-$OPENSSL_VERSION"
curl -fsSL --max-time 180 "$OPENSSL_URL" -o "$work/src.tgz"
if command -v sha256sum >/dev/null 2>&1; then
    echo "$OPENSSL_SHA256  $work/src.tgz" | sha256sum -c -
else
    echo "$OPENSSL_SHA256  $work/src.tgz" | shasum -a 256 -c -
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
