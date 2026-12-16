#!/usr/bin/env bash
set -euo pipefail

# Stage 5B: One-click reproducible SDK lifecycle & bounded soak runner.
# Runs strictly on local loopback (127.0.0.1), never modifies OS settings,
# never starts real-network probes, enforces an independent hard process
# watchdog across the entire run phase (including FIFO open/command, await,
# and shutdown), unifies relay process ownership inside one controller so
# STOP strictly reaps its own child before replying OK, and terminates/reaps
# only processes spawned by this invocation.
#
# Usage:
#   bash experiments/soak/run.sh [--mode short|soak] [--duration-s N] [--segment-s N]
#                                [--hard-timeout-s N] [--optimize Debug|ReleaseSafe]
#                                [--ice] [--libjuice-prefix PATH] [--static-openssl]
#                                [--openssl-prefix PATH] [--no-relay]
#                                [--inject-ctl-stall] [--pid-log PATH]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

MODE="short"
DURATION_S="0"
SEGMENT_S="10"
HARD_TIMEOUT_S="0"
OPTIMIZE="Debug"
ICE="false"
LIBJUICE_PREFIX=""
STATIC_OPENSSL="false"
OPENSSL_PREFIX=""
USE_RELAY="true"
INJECT_CTL_STALL="false"
PID_LOG=""
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode) MODE="$2"; shift 2 ;;
        --duration-s) DURATION_S="$2"; shift 2 ;;
        --segment-s) SEGMENT_S="$2"; shift 2 ;;
        --hard-timeout-s) HARD_TIMEOUT_S="$2"; shift 2 ;;
        --optimize) OPTIMIZE="$2"; shift 2 ;;
        --ice) ICE="true"; shift ;;
        --libjuice-prefix) LIBJUICE_PREFIX="$2"; ICE="true"; shift 2 ;;
        --static-openssl) STATIC_OPENSSL="true"; shift ;;
        --openssl-prefix) OPENSSL_PREFIX="$2"; shift 2 ;;
        --no-relay) USE_RELAY="false"; shift ;;
        --inject-ctl-stall) INJECT_CTL_STALL="true"; shift ;;
        --pid-log) PID_LOG="$2"; shift 2 ;;
        --track-a-rounds|--track-b-cycles|--ice-rounds) EXTRA_ARGS+=("$1" "$2"); shift 2 ;;
        -h|--help)
            sed -n '12,18p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$ICE" == "true" && "$USE_RELAY" != "true" ]]; then
    echo "Error: --ice requires standalone relay (do not combine with --no-relay)" >&2
    exit 2
fi

if [[ "$HARD_TIMEOUT_S" == "0" ]]; then
    if [[ "$MODE" == "soak" ]]; then
        eff_dur="$DURATION_S"
        if [[ "$eff_dur" == "0" ]]; then eff_dur=60; fi
        if [[ "$ICE" == "true" ]]; then
            # Track A (65%) + Track B (35%) already equal eff_dur, plus ICE renegotiation phase (eff_dur/10 rounds).
            HARD_TIMEOUT_S=$(( eff_dur + (eff_dur / 3) + 180 ))
        else
            HARD_TIMEOUT_S=$(( eff_dur + 120 ))
        fi
    else
        HARD_TIMEOUT_S=60
    fi
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-soak.XXXXXX")"
chmod 700 "$WORK_DIR"
WORK_DIR_PHYS="$(cd -P "$WORK_DIR" && pwd -P)"
REPO_ROOT_PHYS="$(cd -P "$REPO_ROOT" && pwd -P)"

SOAK_PID=""
CTL_PID=""
WATCHDOG_PID=""
RELAY_PID_FILE="$WORK_DIR_PHYS/relay.pid"
WATCHDOG_FIRED_FILE="$WORK_DIR_PHYS/watchdog.fired"
SIGNAL_RC=0

record_pid() {
    local name="$1"
    local pid="$2"
    if [[ -n "$PID_LOG" && -n "$pid" ]]; then
        printf '%s=%s\n' "$name" "$pid" >> "$PID_LOG"
    fi
}

terminate_pid_strict() {
    local pid="$1"
    local sig="${2:-TERM}"
    if [[ -z "$pid" ]]; then return 0; fi
    if kill -0 "$pid" 2>/dev/null; then
        kill "-$sig" "$pid" 2>/dev/null || true
        for _ in $(seq 1 20); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
            for _ in $(seq 1 10); do
                kill -0 "$pid" 2>/dev/null || break
                sleep 0.05
            done
        fi
    fi
}

cleanup() {
    # Stop watchdog first so it cannot race with teardown.
    if [[ -n "$WATCHDOG_PID" ]]; then
        kill -TERM "$WATCHDOG_PID" 2>/dev/null || true
        wait "$WATCHDOG_PID" 2>/dev/null || true
        WATCHDOG_PID=""
    fi

    # Terminate and reap soak child if still alive.
    if [[ -n "$SOAK_PID" ]]; then
        terminate_pid_strict "$SOAK_PID" TERM
        wait "$SOAK_PID" 2>/dev/null || true
        SOAK_PID=""
    fi

    # Terminate and reap controller (which owns & reaps its own octoii-relay child).
    if [[ -n "$CTL_PID" ]]; then
        terminate_pid_strict "$CTL_PID" TERM
        wait "$CTL_PID" 2>/dev/null || true
        CTL_PID=""
    fi

    # Safety net: if controller was killed abruptly before reaping octoii-relay,
    # terminate ONLY the exact PID recorded by this run.
    if [[ -f "$RELAY_PID_FILE" ]]; then
        local rpid
        rpid="$(cat "$RELAY_PID_FILE" 2>/dev/null || true)"
        if [[ -n "$rpid" ]]; then
            terminate_pid_strict "$rpid" INT
        fi
    fi

    rm -rf "$WORK_DIR_PHYS"
}

handle_signal() {
    local sig="$1"
    echo "ERROR: Stage 5B runner interrupted by SIG${sig}; cleaning up spawned processes" >&2
    if [[ "$sig" == "INT" ]]; then
        SIGNAL_RC=130
    else
        SIGNAL_RC=143
    fi
    cleanup
    exit "$SIGNAL_RC"
}

trap cleanup EXIT
trap 'handle_signal INT' INT
trap 'handle_signal TERM' TERM

# Resolve relative path from WORK_DIR_PHYS to REPO_ROOT_PHYS for build.zig.zon
relpath() {
    local target="$1"
    local base="$2"
    local common="$base"
    local up=""
    while [[ "$common" != "/" && "$target" != "$common" && "${target#"$common"/}" == "$target" ]]; do
        common="$(dirname "$common")"
        up="${up:+../$up}"
        up="${up:-..}"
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
REL_REPO="$(relpath "$REPO_ROOT_PHYS" "$WORK_DIR_PHYS")"

JUICE_PREFIX=""
if [[ "$ICE" == "true" ]]; then
    if [[ -n "$LIBJUICE_PREFIX" ]]; then
        JUICE_PREFIX="$(cd -P "$LIBJUICE_PREFIX" && pwd -P)"
    else
        # shellcheck source=../release/deps.env
        source "$REPO_ROOT/experiments/release/deps.env"
        sh "$REPO_ROOT/experiments/ice/upstream.sh" "$WORK_DIR_PHYS"
        JUICE_PREFIX="$WORK_DIR_PHYS/libjuice-${LIBJUICE_VERSION}"
        mkdir -p "$JUICE_PREFIX/lib"
        ln -sf ../libjuice.a "$JUICE_PREFIX/lib/libjuice.a"
    fi
fi

if [[ -n "$OPENSSL_PREFIX" ]]; then
    OPENSSL_PREFIX="$(cd -P "$OPENSSL_PREFIX" && pwd -P)"
fi

mkdir -p "$WORK_DIR_PHYS/src"
cp "$SCRIPT_DIR/soak.zig" "$WORK_DIR_PHYS/src/main.zig"
cp "$SCRIPT_DIR/metrics.c" "$WORK_DIR_PHYS/src/metrics.c"

cat > "$WORK_DIR_PHYS/build.zig.zon" <<EOF
.{
    .name = .octoii_soak,
    .version = "0.1.0",
    .fingerprint = 0x21ee224880e649df,
    .minimum_zig_version = "0.17.0",
    .dependencies = .{
        .octoii_net = .{ .path = "$REL_REPO" },
    },
    .paths = .{ "build.zig", "build.zig.zon", "src" },
}
EOF

DEP_ARGS=".target = target, .optimize = optimize"
if [[ "$STATIC_OPENSSL" == "true" ]]; then
    DEP_ARGS="$DEP_ARGS, .@\"static-openssl\" = true"
fi
if [[ "$ICE" == "true" ]]; then
    DEP_ARGS="$DEP_ARGS, .@\"libjuice-prefix\" = \"$JUICE_PREFIX\""
fi
if [[ -n "$OPENSSL_PREFIX" ]]; then
    DEP_ARGS="$DEP_ARGS, .@\"openssl-prefix\" = \"$OPENSSL_PREFIX\""
fi

cat > "$WORK_DIR_PHYS/build.zig" <<EOF
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const dep = b.dependency("octoii_net", .{ $DEP_ARGS });
    const opts = b.addOptions();
    opts.addOption(bool, "with_ice", $ICE);

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "octoii_net", .module = dep.module("octoii_net") }},
    });
    mod.addOptions("build_options", opts);
    mod.addCSourceFile(.{ .file = b.path("src/metrics.c"), .flags = &.{"-O2"} });

    const exe = b.addExecutable(.{
        .name = "octoii-soak",
        .root_module = mod,
    });
    b.installArtifact(exe);
}
EOF

echo "==> Building Stage 5B soak runner (mode=$MODE optimize=$OPTIMIZE ice=$ICE static-openssl=$STATIC_OPENSSL relay=$USE_RELAY hard-timeout=${HARD_TIMEOUT_S}s)"
(cd "$WORK_DIR_PHYS" && zig build "-Doptimize=$OPTIMIZE")
SOAK_BIN="$WORK_DIR_PHYS/zig-out/bin/octoii-soak"

RUN_ARGS=(--mode "$MODE" --segment-s "$SEGMENT_S")
if [[ "$DURATION_S" != "0" ]]; then
    RUN_ARGS+=(--duration-s "$DURATION_S")
fi
if [[ "$ICE" == "true" ]]; then
    RUN_ARGS+=(--ice)
fi
if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
    RUN_ARGS+=("${EXTRA_ARGS[@]}")
fi

if [[ "$USE_RELAY" == "true" ]]; then
    RELAY_BIN="$WORK_DIR_PHYS/octoii-relay"
    (cd "$REPO_ROOT/relay" && CGO_ENABLED=0 go build -o "$RELAY_BIN" ./cmd/octoii-relay)

    "$SOAK_BIN" --print-allow > "$WORK_DIR_PHYS/peers.allow"

    OPENSSL_BIN="openssl"
    OPENSSL_LD_PATH=""
    if [[ -n "$OPENSSL_PREFIX" && -x "$OPENSSL_PREFIX/bin/openssl" ]]; then
        OPENSSL_BIN="$OPENSSL_PREFIX/bin/openssl"
        OPENSSL_LD_PATH="$OPENSSL_PREFIX/lib:$OPENSSL_PREFIX/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    elif [[ -x "/opt/homebrew/opt/openssl@3/bin/openssl" ]]; then
        OPENSSL_BIN="/opt/homebrew/opt/openssl@3/bin/openssl"
    fi
    cat > "$WORK_DIR_PHYS/cert.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = localhost
[v3_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,digitalSignature,keyCertSign
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF
    LD_LIBRARY_PATH="${OPENSSL_LD_PATH:-${LD_LIBRARY_PATH:-}}" "$OPENSSL_BIN" ecparam -name prime256v1 -genkey -noout -out "$WORK_DIR_PHYS/tls.key"
    chmod 600 "$WORK_DIR_PHYS/tls.key"
    LD_LIBRARY_PATH="${OPENSSL_LD_PATH:-${LD_LIBRARY_PATH:-}}" "$OPENSSL_BIN" req -new -x509 -key "$WORK_DIR_PHYS/tls.key" -out "$WORK_DIR_PHYS/tls.crt" \
        -days 1 -config "$WORK_DIR_PHYS/cert.cnf" 2>/dev/null

    RELAY_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

    CTL_IN="$WORK_DIR_PHYS/ctl.in"
    CTL_OUT="$WORK_DIR_PHYS/ctl.out"
    READY_FILE="$WORK_DIR_PHYS/relay.ready"
    mkfifo "$CTL_IN" "$CTL_OUT"

    # Single-owner relay controller subshell: spawns, stops, and strictly reaps
    # ITS OWN direct octoii-relay child (including the initial instance) before
    # replying OK to STOP, and cleans up its child on TERM/INT/EXIT.
    (
        set -euo pipefail
        OWNED_RELAY_PID=""

        ctl_start_relay() {
            "$RELAY_BIN" \
                -listen "127.0.0.1:$RELAY_PORT" \
                -tls-cert "$WORK_DIR_PHYS/tls.crt" \
                -tls-key "$WORK_DIR_PHYS/tls.key" \
                -allow-file "$WORK_DIR_PHYS/peers.allow" \
                -max-pending-upgrades 4 \
                -max-live-peers 8 \
                2>>"$WORK_DIR_PHYS/relay.log" &
            OWNED_RELAY_PID=$!
            echo "$OWNED_RELAY_PID" > "$RELAY_PID_FILE"
            if [[ -n "$PID_LOG" ]]; then
                printf 'RELAY_PID=%s\n' "$OWNED_RELAY_PID" >> "$PID_LOG"
            fi
            for _ in $(seq 1 100); do
                if ! kill -0 "$OWNED_RELAY_PID" 2>/dev/null; then
                    return 1
                fi
                if python3 -c "import socket; s=socket.create_connection(('127.0.0.1',$RELAY_PORT),0.1); s.close()" 2>/dev/null; then
                    return 0
                fi
                sleep 0.05
            done
            return 1
        }

        ctl_stop_relay() {
            if [[ -z "$OWNED_RELAY_PID" ]]; then return 0; fi
            if kill -0 "$OWNED_RELAY_PID" 2>/dev/null; then
                kill -INT "$OWNED_RELAY_PID" 2>/dev/null || true
                for _ in $(seq 1 30); do
                    kill -0 "$OWNED_RELAY_PID" 2>/dev/null || break
                    sleep 0.1
                done
                if kill -0 "$OWNED_RELAY_PID" 2>/dev/null; then
                    kill -KILL "$OWNED_RELAY_PID" 2>/dev/null || true
                fi
            fi
            # OWNED_RELAY_PID is ALWAYS a direct child of this subshell -> wait truly reaps it!
            wait "$OWNED_RELAY_PID" 2>/dev/null || true
            if kill -0 "$OWNED_RELAY_PID" 2>/dev/null; then
                return 1
            fi
            OWNED_RELAY_PID=""
            rm -f "$RELAY_PID_FILE"
            return 0
        }

        ctl_cleanup() {
            ctl_stop_relay || true
        }
        trap ctl_cleanup EXIT
        trap 'ctl_cleanup; exit 143' TERM
        trap 'ctl_cleanup; exit 130' INT

        ctl_start_relay
        echo "READY" > "$READY_FILE"

        # Open FIFOs in matching order with soak (soak opens ctl.in WR, ctl.out RD)
        exec 3<"$CTL_IN"
        exec 4>"$CTL_OUT"
        while IFS= read -r cmd <&3; do
            case "$cmd" in
                STOP)
                    if [[ "$INJECT_CTL_STALL" == "true" ]]; then
                        # Fault-injection negative mode: intentionally stall without replying
                        # so the independent hard watchdog must fire and reap all processes.
                        while true; do sleep 1; done
                    fi
                    if ctl_stop_relay; then
                        printf 'OK\n' >&4
                    else
                        printf 'ERR\n' >&4
                    fi
                    ;;
                START)
                    sleep 0.15
                    if ctl_start_relay; then
                        printf 'OK\n' >&4
                    else
                        printf 'ERR\n' >&4
                    fi
                    ;;
                QUIT)
                    ctl_stop_relay || true
                    printf 'OK\n' >&4
                    break
                    ;;
                *)
                    printf 'ERR\n' >&4
                    ;;
            esac
        done
        exec 3<&-
        exec 4>&-
    ) &
    CTL_PID=$!
    record_pid "CTL_PID" "$CTL_PID"

    # Wait boundedly for initial relay startup from the single-owner controller.
    ready_ok="false"
    for _ in $(seq 1 100); do
        if [[ -f "$READY_FILE" ]]; then
            ready_ok="true"
            break
        fi
        if ! kill -0 "$CTL_PID" 2>/dev/null; then
            break
        fi
        sleep 0.05
    done
    if [[ "$ready_ok" != "true" ]]; then
        echo "ERROR: relay controller failed to start initial octoii-relay on 127.0.0.1:$RELAY_PORT" >&2
        exit 1
    fi

    RUN_ARGS+=(
        --relay-port "$RELAY_PORT"
        --ca-file "$WORK_DIR_PHYS/tls.crt"
        --ctl-in "$CTL_IN"
        --ctl-out "$CTL_OUT"
    )
fi

# Launch soak binary under an independent hard wall-clock watchdog covering FIFO
# open/command blocks, await hangs, and shutdown hangs.
"$SOAK_BIN" "${RUN_ARGS[@]}" &
SOAK_PID=$!
record_pid "SOAK_PID" "$SOAK_PID"

(
    # Independent hard watchdog process: sleeps in short slices so cleanup kills it promptly.
    deadline=$(( $(date +%s) + HARD_TIMEOUT_S ))
    while [[ $(date +%s) -lt $deadline ]]; do
        sleep 1
    done
    echo "ERROR: HARD_WATCHDOG_EXPIRED after ${HARD_TIMEOUT_S}s (terminating soak pid=${SOAK_PID}, ctl pid=${CTL_PID:-none})" >&2
    echo "EXPIRED" > "$WATCHDOG_FIRED_FILE"
    kill -TERM "$SOAK_PID" 2>/dev/null || true
    if [[ -n "$CTL_PID" ]]; then
        kill -TERM "$CTL_PID" 2>/dev/null || true
    fi
    sleep 2
    kill -KILL "$SOAK_PID" 2>/dev/null || true
    if [[ -n "$CTL_PID" ]]; then
        kill -KILL "$CTL_PID" 2>/dev/null || true
    fi
) &
WATCHDOG_PID=$!
record_pid "WATCHDOG_PID" "$WATCHDOG_PID"

SOAK_RC=0
set +e
wait "$SOAK_PID"
SOAK_RC=$?
set -e
SOAK_PID=""

# Cancel watchdog immediately on soak completion
if [[ -n "$WATCHDOG_PID" ]]; then
    kill -TERM "$WATCHDOG_PID" 2>/dev/null || true
    wait "$WATCHDOG_PID" 2>/dev/null || true
    WATCHDOG_PID=""
fi

if [[ -f "$WATCHDOG_FIRED_FILE" ]]; then
    echo "ERROR: Stage 5B run aborted by independent hard watchdog (${HARD_TIMEOUT_S}s)" >&2
    exit 124
fi

if [[ "$SOAK_RC" -ne 0 ]]; then
    exit "$SOAK_RC"
fi
