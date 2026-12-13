#!/bin/sh
# Build the pinned upstream release in the supplied scratch directory.
set -eu
d=${1:?missing scratch directory}
curl -fsSL --max-time 60 https://codeload.github.com/paullouisageneau/libjuice/tar.gz/refs/tags/v1.7.6 -o "$d/juice.tgz"
echo "eeff67ebd5c163e219d93dc1957ec0c60bf9d9e3df5fcf4e7560fdd71d4db062  $d/juice.tgz" | shasum -a 256 -c - >&2
tar -xzf "$d/juice.tgz" -C "$d"
make -s -C "$d/libjuice-1.7.6" -j4 CC=clang NO_SERVER=1 libjuice.a >&2
