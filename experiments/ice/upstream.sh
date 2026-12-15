#!/bin/sh
# Build the pinned upstream release in the supplied scratch directory.
set -eu
d=${1:?missing scratch directory}
script_dir="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=../release/deps.env
. "$script_dir/../release/deps.env"
if [ -n "${OCTOII_SOURCE_CACHE_DIR:-}" ]; then
    cached_tgz="${OCTOII_SOURCE_CACHE_DIR}/libjuice-${LIBJUICE_VERSION}.tar.gz"
    if [ ! -f "$cached_tgz" ]; then
        echo "ERROR: OCTOII_SOURCE_CACHE_DIR missing expected archive: $cached_tgz" >&2
        exit 1
    fi
    cp "$cached_tgz" "$d/juice.tgz"
else
    curl -fsSL --max-time 60 "$LIBJUICE_URL" -o "$d/juice.tgz"
fi
if command -v sha256sum >/dev/null 2>&1; then
    echo "$LIBJUICE_SHA256  $d/juice.tgz" | sha256sum -c - >&2
else
    echo "$LIBJUICE_SHA256  $d/juice.tgz" | shasum -a 256 -c - >&2
fi
tar -xzf "$d/juice.tgz" -C "$d"
cc_bin="${CC:-$(command -v clang || command -v cc)}"
make -s -C "$d/libjuice-${LIBJUICE_VERSION}" -j4 CC="$cc_bin" NO_SERVER=1 libjuice.a >&2
