#!/bin/sh
# Build the pinned upstream release in the supplied scratch directory.
set -eu
d=${1:?missing scratch directory}
script_dir="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../release/deps.env
. "$script_dir/../release/deps.env"
curl -fsSL --max-time 60 "$LIBJUICE_URL" -o "$d/juice.tgz"
if command -v sha256sum >/dev/null 2>&1; then
    echo "$LIBJUICE_SHA256  $d/juice.tgz" | sha256sum -c - >&2
else
    echo "$LIBJUICE_SHA256  $d/juice.tgz" | shasum -a 256 -c - >&2
fi
tar -xzf "$d/juice.tgz" -C "$d"
cc_bin="${CC:-$(command -v clang || command -v cc)}"
make -s -C "$d/libjuice-${LIBJUICE_VERSION}" -j4 CC="$cc_bin" NO_SERVER=1 libjuice.a >&2
