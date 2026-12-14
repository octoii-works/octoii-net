#!/bin/sh
# Build the pinned upstream release in the supplied scratch directory.
set -eu
d=${1:?missing scratch directory}
curl -fsSL --max-time 60 https://codeload.github.com/paullouisageneau/libjuice/tar.gz/refs/tags/v1.7.6 -o "$d/juice.tgz"
if command -v sha256sum >/dev/null 2>&1; then
    echo "eeff67ebd5c163e219d93dc1957ec0c60bf9d9e3df5fcf4e7560fdd71d4db062  $d/juice.tgz" | sha256sum -c - >&2
else
    echo "eeff67ebd5c163e219d93dc1957ec0c60bf9d9e3df5fcf4e7560fdd71d4db062  $d/juice.tgz" | shasum -a 256 -c - >&2
fi
tar -xzf "$d/juice.tgz" -C "$d"
cc_bin="${CC:-$(command -v clang || command -v cc)}"
make -s -C "$d/libjuice-1.7.6" -j4 CC="$cc_bin" NO_SERVER=1 libjuice.a >&2
