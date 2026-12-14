#!/usr/bin/env bash
set -euo pipefail

# Standalone external consumer verification for `octoii_net`.
# Creates a temporary Zig package OUTSIDE this repository, imports `octoii_net`
# via standard `build.zig.zon` path dependency + `b.dependency("octoii_net", ...)`,
# builds it, inspects dynamic/static linkage, and runs the framing regression.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

STATIC_OPENSSL="false"
OPTIMIZE="Debug"
OPENSSL_PREFIX=""
KEEP_TMP="false"
ICE=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --static-openssl|-Dstatic-openssl=true)
            STATIC_OPENSSL="true"
            shift
            ;;
        --dynamic-openssl|-Dstatic-openssl=false)
            STATIC_OPENSSL="false"
            shift
            ;;
        --optimize)
            OPTIMIZE="$2"
            shift 2
            ;;
        --openssl-prefix)
            OPENSSL_PREFIX="$2"
            shift 2
            ;;
        --ice) ICE=true; shift ;;
        --keep-tmp)
            KEEP_TMP="true"
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--static-openssl] [--optimize Debug|ReleaseSafe|ReleaseFast|ReleaseSmall] [--openssl-prefix PATH] [--keep-tmp]"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-net-consumer.XXXXXX")"
if [[ "$KEEP_TMP" != "true" ]]; then
    trap 'rm -rf "$WORK_DIR"' EXIT
else
    echo "Keeping temporary consumer workspace: $WORK_DIR"
fi

# Resolve physical paths and compute a relative path from WORK_DIR to REPO_ROOT,
# since Zig 0.17 `build.zig.zon` requires `.path` dependencies to be relative.
WORK_DIR_PHYS="$(cd -P "$WORK_DIR" && pwd -P)"
REPO_ROOT_PHYS="$(cd -P "$REPO_ROOT" && pwd -P)"
relpath() {
    local target="$1"
    local base="$2"
    local common="$base"
    local up=""
    while [[ "$common" != "/" && "$target" != "$common" && "${target#"$common"/}" == "$target" ]]; do
        common="$(dirname "$common")"
        if [[ -z "$up" ]]; then
            up=".."
        else
            up="../$up"
        fi
    done
    local suffix="${target#"$common"}"
    suffix="${suffix#/}"
    if [[ -n "$up" && -n "$suffix" ]]; then
        printf '%s/%s\n' "$up" "$suffix"
    elif [[ -n "$up" ]]; then
        printf '%s\n' "$up"
    elif [[ -n "$suffix" ]]; then
        printf '%s\n' "$suffix"
    else
        printf '.\n'
    fi
}
REL_REPO_PATH="$(relpath "$REPO_ROOT_PHYS" "$WORK_DIR_PHYS")"

mkdir -p "$WORK_DIR/src"
if [[ "$ICE" == true ]]; then
    cp "$SCRIPT_DIR/ice.zig" "$WORK_DIR/src/main.zig"
    sh "$SCRIPT_DIR/../ice/upstream.sh" "$WORK_DIR"
    JUICE_PREFIX="$WORK_DIR_PHYS/libjuice-1.7.6"
    mkdir -p "$JUICE_PREFIX/lib"
    ln -s ../libjuice.a "$JUICE_PREFIX/lib/libjuice.a"
else
    cp "$SCRIPT_DIR/main.zig" "$WORK_DIR/src/main.zig"
fi

cat > "$WORK_DIR/build.zig.zon" <<EOF
.{
    .name = .octoii_consumer,
    .version = "0.1.0",
    .fingerprint = 0xafab2beed9e232a7,
    .minimum_zig_version = "0.17.0",
    .dependencies = .{
        .octoii_net = .{
            .path = "$REL_REPO_PATH",
        },
    },
    .paths = .{
        "build.zig",
        "build.zig.zon",
        "src",
    },
}
EOF

DEP_ARGS=".target = target, .optimize = optimize"
if [[ "$STATIC_OPENSSL" == "true" ]]; then
    DEP_ARGS="$DEP_ARGS, .@\"static-openssl\" = true"
fi
if [[ "$ICE" == true ]]; then
    DEP_ARGS="$DEP_ARGS, .@\"libjuice-prefix\" = \"$JUICE_PREFIX\""
fi
if [[ -n "$OPENSSL_PREFIX" ]]; then
    DEP_ARGS="$DEP_ARGS, .@\"openssl-prefix\" = \"$OPENSSL_PREFIX\""
fi

cat > "$WORK_DIR/build.zig" <<EOF
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const octoii_dep = b.dependency("octoii_net", .{
        $DEP_ARGS,
    });

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "octoii_net", .module = octoii_dep.module("octoii_net") },
        },
    });

    const exe = b.addExecutable(.{
        .name = "octoii-consumer",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    b.step("run", "Run the standalone octoii_net consumer regression").dependOn(&run_cmd.step);
}
EOF

echo "==> Consumer workspace: $WORK_DIR"
echo "==> Mode: static-openssl=$STATIC_OPENSSL optimize=$OPTIMIZE"

(
    cd "$WORK_DIR"
    zig build -Doptimize="$OPTIMIZE"
    binary=zig-out/bin/octoii-consumer
    echo "==> $(uname -sm), Zig $(zig version), executable bytes: $(wc -c < "$binary" | tr -d ' ')"
    case "$(uname -s)" in
        Darwin) deps=$(otool -L "$binary") ;;
        Linux)  deps=$(readelf -d "$binary" | awk '/NEEDED/ {print $NF}') ;;
        *)
            echo "No dependency inspector for this host" >&2
            if [[ "$STATIC_OPENSSL" == true ]]; then exit 1; fi
            deps=""
            ;;
    esac
    printf '%s\n' "$deps"
    if [[ "$STATIC_OPENSSL" == true ]] &&
        grep -Eq 'lib(ssl|crypto)([.][0-9]+)*[.](dylib|so)([^[:alnum:]]|$)' <<< "$deps"; then
        echo "Unexpected dynamic OpenSSL dependency" >&2
        exit 1
    fi
    if [[ "$ICE" == true ]]; then
        cd "$REPO_ROOT/experiments/relay"
        for scenario in normal revoke shutdown budget ipv6 multi_candidate multi_conn_v4 multi_conn_v6; do
            OCTOII_ICE_CASE="$scenario" go test -v -count=1 -run '^TestStandalone$' -args -endpoints "$WORK_DIR_PHYS/$binary"
        done
    else
        "$binary"
    fi
)
