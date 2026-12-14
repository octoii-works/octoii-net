#!/usr/bin/env bash
# Stage 4D Batch 2: One-click reproducible same-host multi-process loopback rehearsal
# using separate OS processes for:
#   1. Standalone Go `octoii-relay` (real TLS 1.3 mTLS WSS relay with `-allow-file`)
#   2. Self-built controlled UDP STUN server (`stun_lan --mode stun-server`)
#   3. Listener endpoint (`stun_lan --mode listener`)
#   4. Dialer endpoint (`stun_lan --mode dialer`)
#
# Security & scope guarantees:
# - Default mode is STRICTLY loopback-only (`127.0.0.1` and `::1`), NEVER reads host
#   interfaces, NEVER scans the LAN, NEVER contacts external STUN or unknown hosts.
# - Generates fresh ephemeral Ed25519 keys per process (`0600`, never printed/logged),
#   exchanging ONLY public 64-hex PeerIds and the trusted CA certificate (`ca.pem`).
# - Same-host multi-process rehearsal does NOT prove physical NIC/switch traversal or
#   dual-host physical LAN interop (missing second physical host is documented separately).
#
# Usage (from repository root):
#   bash experiments/ice/lan_rehearsal.sh [--optimize Debug|ReleaseSafe] [--samples N] [--bulk-bytes N]
#   bash experiments/ice/lan_rehearsal.sh --lan-ip <IP> --lan-prefix <CIDR> [--optimize ReleaseSafe]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OPTIMIZE="Debug"
LAN_IP=""
LAN_PREFIX=""
SAMPLES="20"
BULK_BYTES="524288"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --optimize) OPTIMIZE="$2"; shift 2 ;;
        --lan-ip) LAN_IP="$2"; shift 2 ;;
        --lan-prefix) LAN_PREFIX="$2"; shift 2 ;;
        --samples) SAMPLES="$2"; shift 2 ;;
        --bulk-bytes) BULK_BYTES="$2"; shift 2 ;;
        -h|--help)
            sed -n '2,21p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -n "$LAN_IP" && -z "$LAN_PREFIX" ]] || [[ -z "$LAN_IP" && -n "$LAN_PREFIX" ]]; then
    echo "Error: --lan-ip and --lan-prefix must be provided together as an explicit pair." >&2
    exit 2
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-4d2-rehearsal.XXXXXX")"
chmod 700 "$WORK_DIR"
CHILD_PIDS=()

stop_pid() {
    local pid="$1"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        for _ in $(seq 1 30); do
            if ! kill -0 "$pid" 2>/dev/null; then
                break
            fi
            sleep 0.05
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
        fi
        wait "$pid" 2>/dev/null || true
    fi
}

cleanup() {
    local rc=$?
    for pid in "${CHILD_PIDS[@]:-}"; do
        stop_pid "$pid"
    done
    rm -rf "$WORK_DIR"
    exit "$rc"
}
trap cleanup EXIT INT TERM

pick_free_tcp_port() {
    local family="$1"
    python3 - "$family" <<'PY'
import socket, sys
fam = sys.argv[1]
if fam == "ip6":
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.bind(("::1", 0))
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

wait_tcp_ready() {
    local family="$1"
    local host="$2"
    local port="$3"
    local pid="$4"
    local timeout_ticks=100
    for _ in $(seq 1 "$timeout_ticks"); do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "Error: background process (pid=$pid) exited before TCP port $host:$port became ready" >&2
            return 1
        fi
        if python3 - "$family" "$host" "$port" <<'PY'
import socket, sys
fam, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
af = socket.AF_INET6 if fam == "ip6" else socket.AF_INET
s = socket.socket(af, socket.SOCK_STREAM)
s.settimeout(0.1)
try:
    s.connect((host, port))
    s.close()
    sys.exit(0)
except OSError:
    sys.exit(1)
PY
        then
            return 0
        fi
        sleep 0.05
    done
    echo "Error: timed out waiting for TCP readiness on $host:$port" >&2
    return 1
}

wait_file_ready() {
    local path="$1"
    local pid="$2"
    local label="$3"
    local timeout_ticks=200
    for _ in $(seq 1 "$timeout_ticks"); do
        if [[ -s "$path" ]]; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "Error: $label (pid=$pid) exited before writing $path" >&2
            return 1
        fi
        sleep 0.05
    done
    echo "Error: timed out waiting for $label readiness file $path" >&2
    return 1
}

echo "==> [4D Batch 2] Building standalone Go octoii-relay & Zig stun_lan CLI (optimize=$OPTIMIZE)"
RELAY_BIN="$WORK_DIR/octoii-relay"
STUN_LAN_BIN="$WORK_DIR/stun_lan"

(
    cd "$REPO_ROOT/relay"
    CGO_ENABLED=0 go build -o "$RELAY_BIN" ./cmd/octoii-relay
)
bash "$SCRIPT_DIR/stun_lan.sh" --build-only "$STUN_LAN_BIN" --optimize "$OPTIMIZE" >/dev/null

file_mode_octal() {
    if stat -f '%Lp' "$1" >/dev/null 2>&1; then
        stat -f '%Lp' "$1"
    else
        stat -c '%a' "$1"
    fi
}

verify_gen_identity_security() {
    local tdir="$WORK_DIR/gen_id_checks"
    mkdir -p "$tdir"
    chmod 700 "$tdir"

    local k1="$tdir/k1.key"
    local id1
    id1="$("$STUN_LAN_BIN" --mode gen-identity --key-file "$k1")"
    if [[ "${#id1}" -ne 64 ]]; then
        echo "Error: gen-identity returned invalid PeerId length" >&2
        return 1
    fi
    local mode1 size1
    mode1="$(file_mode_octal "$k1")"
    size1="$(wc -c < "$k1" | tr -d ' ')"
    if [[ "$mode1" != "600" || "$size1" != "32" ]]; then
        echo "Error: expected key mode=600 size=32, got mode=$mode1 size=$size1" >&2
        return 1
    fi
    cp "$k1" "$tdir/k1.orig"

    # Must refuse overwriting an existing key file (O_EXCL) and keep original bytes intact.
    if "$STUN_LAN_BIN" --mode gen-identity --key-file "$k1" >"$tdir/dup.log" 2>&1; then
        echo "Error: gen-identity unexpectedly overwrote existing key file" >&2
        return 1
    fi
    if ! grep -q "PathAlreadyExists" "$tdir/dup.log"; then
        echo "Error: gen-identity existing file did not fail with PathAlreadyExists:" >&2
        cat "$tdir/dup.log" >&2
        return 1
    fi
    if ! cmp -s "$k1" "$tdir/k1.orig"; then
        echo "Error: gen-identity modified existing key file contents" >&2
        return 1
    fi

    # Must refuse dangling symlink (O_EXCL does not follow symlinks) and never create target.
    local dangling_target="$tdir/dangling_target.key"
    local dangling_link="$tdir/dangling.link"
    ln -s "$dangling_target" "$dangling_link"
    if "$STUN_LAN_BIN" --mode gen-identity --key-file "$dangling_link" >"$tdir/sym_dangling.log" 2>&1; then
        echo "Error: gen-identity followed dangling symlink" >&2
        return 1
    fi
    if [[ -e "$dangling_target" ]]; then
        echo "Error: gen-identity created dangling symlink target" >&2
        return 1
    fi

    # Must refuse symlink to existing file and leave target untouched.
    local live_target="$tdir/live_target.txt"
    printf 'sentinel-do-not-overwrite\n' > "$live_target"
    local live_link="$tdir/live.link"
    ln -s "$live_target" "$live_link"
    if "$STUN_LAN_BIN" --mode gen-identity --key-file "$live_link" >"$tdir/sym_live.log" 2>&1; then
        echo "Error: gen-identity followed live symlink" >&2
        return 1
    fi
    if [[ "$(cat "$live_target")" != "sentinel-do-not-overwrite" ]]; then
        echo "Error: gen-identity modified live symlink target" >&2
        return 1
    fi

    # Deprecated insecure fixed-seed flags must be rejected.
    if "$STUN_LAN_BIN" --mode listener --seed 0x41 >"$tdir/seed.log" 2>&1; then
        echo "Error: deprecated --seed flag was accepted" >&2
        return 1
    fi
    if ! grep -q "DeprecatedInsecureFlag" "$tdir/seed.log"; then
        cat "$tdir/seed.log" >&2
        return 1
    fi

    echo "4D2_GEN_IDENTITY_SECURITY_OK mode=600 size=32 no_overwrite=1 no_dangling_symlink=1 no_live_symlink=1 no_fixed_seed=1"
}

verify_gen_identity_security

echo "==> Generating ephemeral TLS CA + Relay server certificate (SAN: localhost, 127.0.0.1, ::1${LAN_IP:+, $LAN_IP})"
CERT_DIR="$WORK_DIR/certs"
mkdir -p "$CERT_DIR"
chmod 700 "$CERT_DIR"

SAN_ENTRIES="DNS:localhost,IP:127.0.0.1,IP:::1"
if [[ -n "$LAN_IP" ]]; then
    SAN_ENTRIES="${SAN_ENTRIES},IP:${LAN_IP}"
fi

cat > "$CERT_DIR/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = octoii-rehearsal-ca
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

cat > "$CERT_DIR/relay.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = octoii-rehearsal-relay
[v3_req]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = ${SAN_ENTRIES}
EOF

OPENSSL_BIN="${OPENSSL_BIN:-}"
if [[ -z "$OPENSSL_BIN" ]]; then
    BREW_OSSL="$(brew --prefix openssl@3 2>/dev/null || true)"
    if [[ -n "$BREW_OSSL" && -x "$BREW_OSSL/bin/openssl" ]]; then
        OPENSSL_BIN="$BREW_OSSL/bin/openssl"
    else
        OPENSSL_BIN="openssl"
    fi
fi

(
    umask 077
    "$OPENSSL_BIN" ecparam -name prime256v1 -genkey -noout -out "$CERT_DIR/ca.key"
    "$OPENSSL_BIN" req -x509 -new -key "$CERT_DIR/ca.key" -sha256 -days 1 \
        -out "$CERT_DIR/ca.pem" -config "$CERT_DIR/ca.cnf"
    "$OPENSSL_BIN" ecparam -name prime256v1 -genkey -noout -out "$CERT_DIR/relay.key"
    "$OPENSSL_BIN" req -new -key "$CERT_DIR/relay.key" \
        -out "$CERT_DIR/relay.csr" -config "$CERT_DIR/relay.cnf"
    "$OPENSSL_BIN" x509 -req -in "$CERT_DIR/relay.csr" \
        -CA "$CERT_DIR/ca.pem" -CAkey "$CERT_DIR/ca.key" -CAcreateserial \
        -out "$CERT_DIR/relay.crt" -days 1 -sha256 \
        -extfile "$CERT_DIR/relay.cnf" -extensions v3_req
) > "$CERT_DIR/openssl.log" 2>&1 || { cat "$CERT_DIR/openssl.log" >&2; exit 1; }
chmod 644 "$CERT_DIR/ca.pem" "$CERT_DIR/relay.crt"

run_case() {
    local case_name="$1"
    local relay_family="$2"
    local relay_host="$3"
    local relay_name="$4"
    local ice_bind="$5"
    local ice_prefix="$6"
    local stun_bind_zero="$7"

    echo ""
    echo "=== Rehearsal Case: $case_name (relay=${relay_family}:${relay_host}, ice=${ice_bind}, prefix=${ice_prefix}) ==="
    local cdir="$WORK_DIR/case_${case_name}"
    mkdir -p "$cdir"
    chmod 700 "$cdir"

    local listener_key="$cdir/listener.key"
    local dialer_key="$cdir/dialer.key"
    local listener_id dialer_id
    listener_id="$("$STUN_LAN_BIN" --mode gen-identity --key-file "$listener_key")"
    dialer_id="$("$STUN_LAN_BIN" --mode gen-identity --key-file "$dialer_key")"

    if [[ "${#listener_id}" -ne 64 || "${#dialer_id}" -ne 64 || "$listener_id" == "$dialer_id" ]]; then
        echo "Error: invalid ephemeral PeerIds generated" >&2
        return 1
    fi
    printf '%s\n%s\n' "$listener_id" "$dialer_id" > "$cdir/allow.txt"

    local relay_port relay_listen relay_arg
    relay_port="$(pick_free_tcp_port "$relay_family")"
    if [[ "$relay_family" == "ip6" ]]; then
        relay_listen="[${relay_host}]:${relay_port}"
        relay_arg="[${relay_host}]:${relay_port}"
    else
        relay_listen="${relay_host}:${relay_port}"
        relay_arg="${relay_host}:${relay_port}"
    fi

    # 1. Start standalone Go octoii-relay process
    "$RELAY_BIN" \
        -listen "$relay_listen" \
        -tls-cert "$CERT_DIR/relay.crt" \
        -tls-key "$CERT_DIR/relay.key" \
        -allow-file "$cdir/allow.txt" \
        -max-live-peers 8 \
        -max-pending-upgrades 8 \
        > "$cdir/relay.log" 2>&1 &
    local relay_pid=$!
    CHILD_PIDS+=("$relay_pid")
    if ! wait_tcp_ready "$relay_family" "$relay_host" "$relay_port" "$relay_pid"; then
        cat "$cdir/relay.log" >&2
        return 1
    fi

    # 2. Start standalone controlled STUN server process
    "$STUN_LAN_BIN" \
        --mode stun-server \
        --bind "$stun_bind_zero" \
        --ready-file "$cdir/stun.ready" \
        > "$cdir/stun.log" 2>&1 &
    local stun_pid=$!
    CHILD_PIDS+=("$stun_pid")
    if ! wait_file_ready "$cdir/stun.ready" "$stun_pid" "stun-server"; then
        cat "$cdir/stun.log" >&2
        return 1
    fi
    local stun_addr
    stun_addr="$(tr -d '\r\n' < "$cdir/stun.ready")"

    # 3. Start standalone listener process (receives ONLY its own local key + dialer public PeerId + CA)
    "$STUN_LAN_BIN" \
        --mode listener \
        --key-file "$listener_key" \
        --peer-id "$dialer_id" \
        --bind "$ice_bind" \
        --allow-prefix "$ice_prefix" \
        --relay "$relay_arg" \
        --relay-name "$relay_name" \
        --ca "$CERT_DIR/ca.pem" \
        --stun "$stun_addr" \
        --ready-file "$cdir/listener.ready" \
        --samples "$SAMPLES" \
        --bulk-bytes "$BULK_BYTES" \
        --timeout-ms 20000 \
        > "$cdir/listener.log" 2>&1 &
    local listener_pid=$!
    CHILD_PIDS+=("$listener_pid")
    if ! wait_file_ready "$cdir/listener.ready" "$listener_pid" "listener"; then
        echo "--- listener.log ---" >&2; cat "$cdir/listener.log" >&2
        echo "--- relay.log ---" >&2; cat "$cdir/relay.log" >&2
        return 1
    fi

    # 4. Run standalone dialer process (receives ONLY its own local key + listener public PeerId + CA)
    local dialer_rc=0
    "$STUN_LAN_BIN" \
        --mode dialer \
        --key-file "$dialer_key" \
        --peer-id "$listener_id" \
        --bind "$ice_bind" \
        --allow-prefix "$ice_prefix" \
        --relay "$relay_arg" \
        --relay-name "$relay_name" \
        --ca "$CERT_DIR/ca.pem" \
        --stun "$stun_addr" \
        --samples "$SAMPLES" \
        --bulk-bytes "$BULK_BYTES" \
        --timeout-ms 20000 \
        > "$cdir/dialer.log" 2>&1 || dialer_rc=$?

    local listener_rc=0
    if [[ "$dialer_rc" -ne 0 ]]; then
        stop_pid "$listener_pid"
        listener_rc=1
    else
        wait "$listener_pid" || listener_rc=$?
    fi

    if [[ "$dialer_rc" -ne 0 || "$listener_rc" -ne 0 ]]; then
        echo "FAILED case=$case_name (dialer_rc=$dialer_rc listener_rc=$listener_rc)" >&2
        echo "--- dialer.log ---" >&2; cat "$cdir/dialer.log" >&2
        echo "--- listener.log ---" >&2; cat "$cdir/listener.log" >&2
        echo "--- stun.log ---" >&2; cat "$cdir/stun.log" >&2
        echo "--- relay.log ---" >&2; cat "$cdir/relay.log" >&2
        return 1
    fi

    local stun_last
    stun_last="$(grep 'STUN_RX_TX' "$cdir/stun.log" | tail -n 1 || true)"
    if [[ -z "$stun_last" ]]; then
        echo "FAILED case=$case_name: controlled STUN server recorded 0 Binding exchanges" >&2
        cat "$cdir/stun.log" >&2
        return 1
    fi

    cat "$cdir/listener.log"
    cat "$cdir/dialer.log"
    echo "4D2_STUN_OK case=$case_name addr=$stun_addr $stun_last"

    # Verify allow-file enforcement against the SAME live octoii-relay:
    # 1) Positive control: authorized `dialer_key` MUST attach cleanly (`admitted`).
    # 2) Negative check: unlisted ephemeral `rogue_key` MUST fail specifically with `error.Unauthorized`
    #    (timeouts, TLS failures, or generic non-zero exits are rejected).
    if [[ "$case_name" == "loopback_r4_i4" ]]; then
        if ! "$STUN_LAN_BIN" \
            --mode check-relay-auth \
            --key-file "$dialer_key" \
            --peer-id "$listener_id" \
            --bind "$ice_bind" \
            --allow-prefix "$ice_prefix" \
            --relay "$relay_arg" \
            --relay-name "$relay_name" \
            --ca "$CERT_DIR/ca.pem" \
            --expect allow \
            --timeout-ms 5000 \
            > "$cdir/auth_allow.log" 2>&1; then
            echo "Error: positive control check-relay-auth failed:" >&2
            cat "$cdir/auth_allow.log" >&2
            cat "$cdir/relay.log" >&2
            return 1
        fi
        cat "$cdir/auth_allow.log"

        local rogue_key="$cdir/rogue.key"
        local rogue_id
        rogue_id="$("$STUN_LAN_BIN" --mode gen-identity --key-file "$rogue_key")"
        if ! "$STUN_LAN_BIN" \
            --mode check-relay-auth \
            --key-file "$rogue_key" \
            --peer-id "$listener_id" \
            --bind "$ice_bind" \
            --allow-prefix "$ice_prefix" \
            --relay "$relay_arg" \
            --relay-name "$relay_name" \
            --ca "$CERT_DIR/ca.pem" \
            --expect deny \
            --timeout-ms 5000 \
            > "$cdir/auth_deny.log" 2>&1; then
            echo "Error: negative check-relay-auth did not return explicit error.Unauthorized:" >&2
            cat "$cdir/auth_deny.log" >&2
            cat "$cdir/relay.log" >&2
            return 1
        fi
        cat "$cdir/auth_deny.log"
    fi

    # Cleanly shut down this case's background STUN and Relay processes
    stop_pid "$stun_pid"
    stop_pid "$relay_pid"
    CHILD_PIDS=()
    echo "4D2_CLEANUP_OK case=$case_name processes_stopped=1"
}

# Default strictly loopback multi-process rehearsal matrix:
#   1. IPv4 Relay + IPv4 ICE + IPv4 STUN
#   2. IPv4 Relay + IPv6 ICE + IPv6 STUN (explicitly separates Relay family from ICE family)
#   3. IPv6 Relay + IPv6 ICE + IPv6 STUN
run_case "loopback_r4_i4" "ip4" "127.0.0.1" "127.0.0.1" "127.0.0.1" "127.0.0.1/32" "127.0.0.1:0"
run_case "loopback_r4_i6" "ip4" "127.0.0.1" "127.0.0.1" "::1"       "::1/128"      "[::1]:0"
run_case "loopback_r6_i6" "ip6" "::1"       "::1"       "::1"       "::1/128"      "[::1]:0"

if [[ -n "$LAN_IP" && -n "$LAN_PREFIX" ]]; then
    echo ""
    echo "==> Opt-in same-host non-loopback rehearsal (bind=$LAN_IP prefix=$LAN_PREFIX)"
    echo "    NOTE: Same-host binding uses local kernel routing and does NOT prove physical NIC/switch traversal or dual-host LAN."
    run_case "same_host_non_loopback" "ip4" "$LAN_IP" "$LAN_IP" "$LAN_IP" "$LAN_PREFIX" "${LAN_IP}:0"
else
    echo ""
    echo "==> Non-loopback rehearsal SKIPPED (default is strictly loopback-only; pass --lan-ip IP --lan-prefix CIDR explicitly)"
fi

echo ""
echo "==> Stage 4D Batch 2 multi-process loopback rehearsal PASSED (optimize=$OPTIMIZE)"
echo "    Scope note: same-host multi-process loopback rehearsal != physical dual-host LAN (second physical host not available)."
