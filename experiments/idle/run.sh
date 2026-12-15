#!/bin/sh
# macOS arm64. Pass --ice to fetch the pinned upstream tarball in a scratch directory.
set -eu
. experiments/release/deps.env
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
if [ "${1:-}" = --ice ]; then
    sh experiments/ice/upstream.sh "$d"
    sh experiments/idle/build.sh "$d" "$d/libjuice-${LIBJUICE_VERSION}"
else
    sh experiments/idle/build.sh "$d"
fi
echo 'mode,count,cpu_pct,interrupt_wakeups_per_s,fd,threads,rss_mib,workers,tracked_bytes,rtt_p99_ms,cancel_max_ms'
for n in 0 1 16 64; do "$d/direct" direct "$n" 0; done
for n in 16 64; do "$d/direct" multi "$n" 1; done
if [ -x "$d/with-ice" ]; then
    wc -c "$d/direct" "$d/with-ice" >&2
    for mode in poll mux; do
        for n in 1 16 64; do "$d/with-ice" "$mode" "$n" 1; done
    done
fi
if [ "${1:-}" = --ice ] && [ "${2:-}" = --same-tuple ]; then
    # Explicit compatibility check for two agents using the same remote tuple.
    if "$d/with-ice" mux-both 2 1; then
        echo "same-tuple MUX check passed" >&2
    else
        echo "same-tuple MUX check failed" >&2
        exit 2
    fi
fi
