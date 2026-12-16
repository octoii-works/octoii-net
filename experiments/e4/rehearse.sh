#!/usr/bin/env bash
# Reproducible E4 Cross-Device / Cross-Interface Acceptance Rehearsal Harness.
#
# Exercises ONLY the standalone public-API `exp-e4-accept` CLI (`host` + `client`
# in separate OS processes) and standalone Go `octoii-relay`, using freshly generated
# 0600 ephemeral Ed25519 test identities in a private 0700 temp directory.
#
# Strict hygiene:
#   - Zero network scanning, zero broadcast discovery, zero unknown peers.
#   - Never modifies host networking or VPN configuration (unless `--linux-multi-if`
#     is explicitly requested inside an isolated Linux VM guest).
#   - Separated per-process stdout/stderr logs, explicit exit-code & crash-signature
#     checks, and live forbidden-egress UDP trap verification (with positive self-check).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

OPTIMIZE="ReleaseSafe"
OPENSSL_PREFIX=""
LINUX_MULTI_IF="false"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --optimize) OPTIMIZE="$2"; shift 2 ;;
        --openssl-prefix) OPENSSL_PREFIX="$2"; shift 2 ;;
        --linux-multi-if) LINUX_MULTI_IF="true"; shift ;;
        --help|-h)
            cat <<'USAGE'
Usage: experiments/e4/rehearse.sh [options]
  --optimize MODE        Debug | ReleaseSafe | ReleaseFast (default: ReleaseSafe)
  --openssl-prefix PATH  Optional OpenSSL 3.5+ prefix passed to zig build
  --linux-multi-if       Run Linux-only multi-interface (octoii0/octoii1) + real
                         ip link del/add recovery suite (for isolated Linux VM only)
USAGE
            exit 0
            ;;
        *) echo "Unknown argument: $1" >&2; exit 2 ;;
    esac
done

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [[ "$OS_NAME" == "Darwin" ]]; then
    LO_IFACE="lo0"
else
    LO_IFACE="lo"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/octoii-e4.XXXXXX")"
chmod 0700 "$WORK"
PIDS_TO_CLEAN=()

cleanup() {
    for p in "${PIDS_TO_CLEAN[@]:-}"; do
        if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
            kill -TERM "$p" 2>/dev/null || true
            wait "$p" 2>/dev/null || true
        fi
    done
    if [[ "$LINUX_MULTI_IF" == "true" ]]; then
        ip link del octoii0 2>/dev/null || ip tuntap del dev octoii0 mode tun 2>/dev/null || true
        ip link del octoii1 2>/dev/null || ip tuntap del dev octoii1 mode tun 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

check_log_clean() {
    local label="$1" rc="$2" logfile="$3"
    if [[ "$rc" -ne 0 ]]; then
        echo "FAIL: ${label} exited rc=${rc}" >&2
        cat "$logfile" >&2
        return 1
    fi
    if grep -Eiq '(segmentation fault|sigsegv|sigabrt|sigbus|aborted|panic:|fatal error|reached unreachable|core dumped)' "$logfile"; then
        echo "FAIL: ${label} emitted crash/panic signature despite rc=${rc}" >&2
        cat "$logfile" >&2
        return 1
    fi
    return 0
}

wait_tcp_ready() {
    local host="$1" port="$2" pid="$3" errfile="$4"
    for _ in $(seq 1 100); do
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "FAIL: process pid=${pid} exited before listening on ${host}:${port}" >&2
            cat "$errfile" >&2 || true
            return 1
        fi
        if python3 -c "import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),0.2); s.close()" "$host" "$port" 2>/dev/null; then
            return 0
        fi
        sleep 0.05
    done
    echo "FAIL: timeout waiting for ${host}:${port} (pid=${pid})" >&2
    cat "$errfile" >&2 || true
    return 1
}

# Start a live UDP trap socket with positive self-check drain; sets LAST_TRAP_PID and LAST_TRAP_ADDR.
LAST_TRAP_PID=""
LAST_TRAP_ADDR=""
start_udp_trap() {
    local bind_ip="$1" ready_file="$2" out_file="$3"
    python3 - "$bind_ip" "$ready_file" "$out_file" <<'PYTRAP' >/dev/null 2>"${ready_file}.err" &
import socket, signal, sys, os
bind_ip, ready_file, out_file = sys.argv[1], sys.argv[2], sys.argv[3]
fam = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
s.bind((bind_ip, 0))
addr = s.getsockname()
# Positive self-check: prove the trap genuinely receives packets, then drain it cleanly.
p = socket.socket(fam, socket.SOCK_DGRAM)
p.sendto(b"trap-self-check", addr)
s.settimeout(1.0)
data, _ = s.recvfrom(64)
assert data == b"trap-self-check"
p.close()

addr_str = f"[{addr[0]}]:{addr[1]}" if fam == socket.AF_INET6 else f"{addr[0]}:{addr[1]}"
with open(ready_file, "w") as f:
    f.write(addr_str + "\n")

stop = False
def on_term(signum, frame):
    global stop
    stop = True
signal.signal(signal.SIGTERM, on_term)
signal.signal(signal.SIGINT, on_term)

s.settimeout(0.05)
count = 0
while not stop:
    try:
        s.recvfrom(2048)
        count += 1
    except socket.timeout:
        continue
    except OSError:
        break
s.close()
with open(out_file, "w") as f:
    f.write(str(count) + "\n")
PYTRAP
    local tpid=$!
    PIDS_TO_CLEAN+=("$tpid")
    for _ in $(seq 1 50); do
        if [[ -s "$ready_file" ]]; then
            LAST_TRAP_PID="$tpid"
            LAST_TRAP_ADDR="$(cat "$ready_file")"
            return 0
        fi
        sleep 0.05
    done
    echo "FAIL: UDP trap failed to bind $bind_ip" >&2
    cat "${ready_file}.err" >&2 || true
    return 1
}

stop_udp_trap_expect_zero() {
    local label="$1" tpid="$2" out_file="$3"
    kill -TERM "$tpid" 2>/dev/null || true
    wait "$tpid" 2>/dev/null || true
    local cnt
    cnt="$(cat "$out_file" 2>/dev/null || echo "missing")"
    if [[ "$cnt" != "0" ]]; then
        echo "FAIL: ${label} forbidden UDP trap received ${cnt} packets (expected 0)" >&2
        return 1
    fi
    echo "[ok] ${label}: forbidden UDP trap verified 0 packets"
}

echo "=== E4 Controlled Acceptance Rehearsal (os=${OS_NAME} arch=${ARCH_NAME} optimize=${OPTIMIZE} lo=${LO_IFACE}) ==="

ZIG_ARGS=(-j2 "-Doptimize=${OPTIMIZE}")
if [[ -n "$OPENSSL_PREFIX" ]]; then
    ZIG_ARGS+=("-Dopenssl-prefix=${OPENSSL_PREFIX}")
fi

echo "==> Building standalone public-API exp-e4-accept and standalone Go octoii-relay..."
(cd "$REPO_ROOT" && zig build exp-e4-accept "${ZIG_ARGS[@]}")
ACCEPT_BIN="$REPO_ROOT/zig-out/bin/exp-e4-accept"
RELAY_BIN="$WORK/octoii-relay"
(cd "$REPO_ROOT/relay" && CGO_ENABLED=0 go build -o "$RELAY_BIN" ./cmd/octoii-relay)

gen_pair_ids() {
    local case_dir="$1"
    mkdir -p "$case_dir"
    chmod 0700 "$case_dir"
    local h_out c_out
    h_out="$("$ACCEPT_BIN" gen-id --out "$case_dir/host.seed" 2>&1)"
    c_out="$("$ACCEPT_BIN" gen-id --out "$case_dir/client.seed" 2>&1)"
    HOST_PEER="$(printf '%s\n' "$h_out" | sed -n 's/^PEER_ID=//p')"
    CLIENT_PEER="$(printf '%s\n' "$c_out" | sed -n 's/^PEER_ID=//p')"
    [[ ${#HOST_PEER} -eq 64 && ${#CLIENT_PEER} -eq 64 ]] || { echo "FAIL: gen-id output invalid" >&2; return 1; }
}

run_direct_case() {
    local label="$1" listen_arg="$2" iface_arg="$3"
    local cdir="$WORK/case_${label}"
    gen_pair_ids "$cdir"
    local host_args=(host --identity "$cdir/host.seed" --allow-peer "$CLIENT_PEER" --listen "$listen_arg" --ready-file "$cdir/host.ready" --max-runtime-s 45)
    local cli_args=(client --identity "$cdir/client.seed" --label "$label" --echo-count 30 --stall-echo-count 15 --stall-ms 400)
    if [[ -n "$iface_arg" ]]; then
        host_args+=(--iface "$iface_arg")
        cli_args+=(--iface "$iface_arg")
    fi

    "$ACCEPT_BIN" "${host_args[@]}" >"$cdir/host.stdout" 2>"$cdir/host.stderr" &
    local hpid=$!
    PIDS_TO_CLEAN+=("$hpid")

    for _ in $(seq 1 80); do
        [[ -s "$cdir/host.ready" ]] && break
        sleep 0.05
    done
    [[ -s "$cdir/host.ready" ]] || { echo "FAIL(${label}): host did not emit ready file" >&2; cat "$cdir/host.stderr" >&2; return 1; }
    local ticket
    ticket="$(sed -n 's/.*ticket=\([^ ]*\).*/\1/p' "$cdir/host.ready")"
    [[ -n "$ticket" ]] || { echo "FAIL(${label}): missing ticket" >&2; return 1; }

    local c_rc=0 h_rc=0
    set +e
    "$ACCEPT_BIN" "${cli_args[@]}" --ticket "$ticket" >"$cdir/client.stdout" 2>"$cdir/client.stderr"
    c_rc=$?
    kill -TERM "$hpid" 2>/dev/null || true
    wait "$hpid"
    h_rc=$?
    set -e

    check_log_clean "client(${label})" "$c_rc" "$cdir/client.stderr"
    check_log_clean "host(${label})" "$h_rc" "$cdir/host.stderr"
    grep -q "E4_PASS label=${label}" "$cdir/client.stderr" || { echo "FAIL(${label}): missing E4_PASS" >&2; cat "$cdir/client.stderr" >&2; return 1; }
    grep -q "HOST_SUMMARY" "$cdir/host.stderr" || { echo "FAIL(${label}): missing HOST_SUMMARY" >&2; cat "$cdir/host.stderr" >&2; return 1; }
    grep "E4_PASS" "$cdir/client.stderr"
    grep "HOST_SUMMARY" "$cdir/host.stderr"
}

echo "--- [Case 1] Ordinary IPv4 Direct (separate Host/Client processes, default PathPolicy) ---"
run_direct_case "direct_v4_default" "127.0.0.1:0" ""

echo "--- [Case 2] Ordinary IPv6 Direct (separate Host/Client processes, default PathPolicy) ---"
run_direct_case "direct_v6_default" "[::1]:0" ""

echo "--- [Case 3a] Strict required_interface=${LO_IFACE} IPv4 Direct ---"
run_direct_case "direct_v4_pinned_lo" "127.0.0.1:0" "$LO_IFACE"

echo "--- [Case 3b] Strict required_interface=${LO_IFACE} IPv6 Direct ---"
run_direct_case "direct_v6_pinned_lo" "[::1]:0" "$LO_IFACE"

echo "--- [Case 3c] Forbidden-egress negative controls (missing interface & cross-interface UDP trap) ---"
NEG_DIR="$WORK/case_neg"
gen_pair_ids "$NEG_DIR"
start_udp_trap "127.0.0.1" "$NEG_DIR/trap.ready" "$NEG_DIR/trap.count"
TRAP_PID="$LAST_TRAP_PID"
TRAP_ADDR="$LAST_TRAP_ADDR"

# Build a synthetic ticket pointing directly at the live 127.0.0.1 UDP trap by starting a tiny host or using a dummy peer
# Actually use a real host on 127.0.0.1:0 to mint a valid ticket for the trap? Even cleaner: pin client to no_such_if99 against a real host on 127.0.0.1 AND verify trap receives 0 packets!
# Test 3c-1: nonexistent interface `no_such_if99` targeting live 127.0.0.1 host -> must fail with InterfaceNotFound!
"$ACCEPT_BIN" host --identity "$NEG_DIR/host.seed" --allow-peer "$CLIENT_PEER" --listen "127.0.0.1:0" --ready-file "$NEG_DIR/host.ready" --max-runtime-s 20 >"$NEG_DIR/host.stdout" 2>"$NEG_DIR/host.stderr" &
NHPID=$!
PIDS_TO_CLEAN+=("$NHPID")
for _ in $(seq 1 60); do [[ -s "$NEG_DIR/host.ready" ]] && break; sleep 0.05; done
NEG_TICKET="$(sed -n 's/.*ticket=\([^ ]*\).*/\1/p' "$NEG_DIR/host.ready")"

"$ACCEPT_BIN" client --identity "$NEG_DIR/client.seed" --ticket "$NEG_TICKET" --iface "no_such_if99" --expect-fail-connect --label "neg_missing_if" >"$NEG_DIR/c1.out" 2>"$NEG_DIR/c1.err"
check_log_clean "client(neg_missing_if)" 0 "$NEG_DIR/c1.err"
grep -q "E4_NEG_PASS label=neg_missing_if err=InterfaceNotFound" "$NEG_DIR/c1.err" || { echo "FAIL: expected InterfaceNotFound" >&2; cat "$NEG_DIR/c1.err" >&2; exit 1; }
grep "E4_NEG_PASS" "$NEG_DIR/c1.err"

# Test 3c-2 (Darwin gif0 cross-interface negative control): gif0 targeting 127.0.0.1 must fail with 0 trap packets!
if [[ "$OS_NAME" == "Darwin" ]] && ifconfig gif0 >/dev/null 2>&1; then
    "$ACCEPT_BIN" client --identity "$NEG_DIR/client.seed" --ticket "$NEG_TICKET" --iface "gif0" --forbidden-trap "$TRAP_ADDR" --expect-fail-connect --label "neg_gif0_vs_lo0" >"$NEG_DIR/c2.out" 2>"$NEG_DIR/c2.err"
    check_log_clean "client(neg_gif0_vs_lo0)" 0 "$NEG_DIR/c2.err"
    grep "E4_NEG_PASS" "$NEG_DIR/c2.err"
fi

# Test 3c-3 (Fail-closed allow-list negative control): unapproved 3rd identity must get 0 verified replies & denied>=1!
"$ACCEPT_BIN" gen-id --out "$NEG_DIR/rogue.seed" >/dev/null 2>&1
"$ACCEPT_BIN" client --identity "$NEG_DIR/rogue.seed" --ticket "$NEG_TICKET" --expect-unapproved --label "neg_unapproved_peer" >"$NEG_DIR/c3.out" 2>"$NEG_DIR/c3.err"
check_log_clean "client(neg_unapproved_peer)" 0 "$NEG_DIR/c3.err"
grep "E4_NEG_PASS" "$NEG_DIR/c3.err"

set +e
kill -TERM "$NHPID" 2>/dev/null || true
wait "$NHPID"
NH_RC=$?
set -e
check_log_clean "host(case_3c)" "$NH_RC" "$NEG_DIR/host.stderr"
grep -Eq "HOST_SUMMARY admitted=0 denied=[1-9]" "$NEG_DIR/host.stderr" || { echo "FAIL(case_3c): expected admitted=0 denied>=1" >&2; cat "$NEG_DIR/host.stderr" >&2; exit 1; }
grep "HOST_SUMMARY" "$NEG_DIR/host.stderr"
stop_udp_trap_expect_zero "Case 3c" "$TRAP_PID" "$NEG_DIR/trap.count"

echo "--- [Case 4] Relay-only + required_interface=${LO_IFACE} + Standalone Go octoii-relay Stop/Restart + Forbidden UDP Trap ---"
RDIR="$WORK/case_relay"
gen_pair_ids "$RDIR"
printf '%s\n%s\n' "$HOST_PEER" "$CLIENT_PEER" > "$RDIR/peers"

# Generate ephemeral self-signed Ed25519 TLS cert for localhost / 127.0.0.1 / 198.51.100.1
OPENSSL_BIN="openssl"
OPENSSL_LD=""
if openssl version 2>/dev/null | grep -q '^OpenSSL 3\.'; then
    OPENSSL_BIN="openssl"
elif [[ -x "/opt/homebrew/opt/openssl@3/bin/openssl" ]]; then
    OPENSSL_BIN="/opt/homebrew/opt/openssl@3/bin/openssl"
elif [[ -n "$OPENSSL_PREFIX" && -x "$OPENSSL_PREFIX/bin/openssl" ]]; then
    OPENSSL_BIN="$OPENSSL_PREFIX/bin/openssl"
    OPENSSL_LD="${OPENSSL_PREFIX}/lib64:${OPENSSL_PREFIX}/lib"
fi
cat > "$RDIR/openssl.cnf" <<'EOF'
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
subjectAltName = DNS:localhost,IP:127.0.0.1,IP:198.51.100.1
EOF
if ! LD_LIBRARY_PATH="${OPENSSL_LD:+${OPENSSL_LD}:}${LD_LIBRARY_PATH:-}" "$OPENSSL_BIN" genpkey -algorithm ED25519 -out "$RDIR/tls.key" 2>"$RDIR/openssl.err"; then
    echo "FAIL: openssl genpkey failed:" >&2
    cat "$RDIR/openssl.err" >&2
    exit 1
fi
if ! LD_LIBRARY_PATH="${OPENSSL_LD:+${OPENSSL_LD}:}${LD_LIBRARY_PATH:-}" "$OPENSSL_BIN" req -x509 -new -key "$RDIR/tls.key" -out "$RDIR/tls.crt" \
    -days 1 -config "$RDIR/openssl.cnf" 2>>"$RDIR/openssl.err"; then
    echo "FAIL: openssl req -x509 failed:" >&2
    cat "$RDIR/openssl.err" >&2
    exit 1
fi

RELAY_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
"$RELAY_BIN" -listen "127.0.0.1:${RELAY_PORT}" -tls-cert "$RDIR/tls.crt" -tls-key "$RDIR/tls.key" -allow-file "$RDIR/peers" -max-live-peers 4 >"$RDIR/relay1.out" 2>"$RDIR/relay1.err" &
RPID1=$!
PIDS_TO_CLEAN+=("$RPID1")
wait_tcp_ready "127.0.0.1" "$RELAY_PORT" "$RPID1" "$RDIR/relay1.err"

start_udp_trap "127.0.0.1" "$RDIR/trap.ready" "$RDIR/trap.count"
RTRAP_PID="$LAST_TRAP_PID"
RTRAP_ADDR="$LAST_TRAP_ADDR"

"$ACCEPT_BIN" host \
    --identity "$RDIR/host.seed" \
    --allow-peer "$CLIENT_PEER" \
    --relay-only \
    --iface "$LO_IFACE" \
    --relay-addr "127.0.0.1:${RELAY_PORT}" \
    --relay-ca "$RDIR/tls.crt" \
    --relay-sni "localhost" \
    --relay-logical "127.0.0.1:2" \
    --ready-file "$RDIR/host.ready" \
    --max-runtime-s 45 >"$RDIR/host.out" 2>"$RDIR/host.err" &
RHPID=$!
PIDS_TO_CLEAN+=("$RHPID")

for _ in $(seq 1 80); do [[ -s "$RDIR/host.ready" ]] && break; sleep 0.05; done
[[ -s "$RDIR/host.ready" ]] || { echo "FAIL(relay): host not ready" >&2; cat "$RDIR/host.err" >&2; exit 1; }
grep -q "listen_present=false" "$RDIR/host.ready" || { echo "FAIL(relay): Relay-only host must have listen_present=false" >&2; cat "$RDIR/host.ready" >&2; exit 1; }
RTICKET="$(sed -n 's/.*ticket=\([^ ]*\).*/\1/p' "$RDIR/host.ready")"

mkfifo "$RDIR/cli_stdout"
"$ACCEPT_BIN" client \
    --identity "$RDIR/client.seed" \
    --ticket "$RTICKET" \
    --relay-only \
    --iface "$LO_IFACE" \
    --relay-addr "127.0.0.1:${RELAY_PORT}" \
    --relay-ca "$RDIR/tls.crt" \
    --relay-sni "localhost" \
    --relay-logical "127.0.0.1:1" \
    --forbidden-trap "$RTRAP_ADDR" \
    --echo-count 25 \
    --stall-echo-count 15 \
    --stall-ms 400 \
    --expect-outage-ms 12000 \
    --label "relay_only_pinned_outage" >"$RDIR/cli_stdout" 2>"$RDIR/client.err" &
RCPID=$!
PIDS_TO_CLEAN+=("$RCPID")

exec 5<"$RDIR/cli_stdout"
OUTAGE_LINE=""
IFS= read -r -t 25 OUTAGE_LINE <&5 || true
exec 5<&-
[[ "$OUTAGE_LINE" == "E4_OUTAGE_READY" ]] || { echo "FAIL(relay): expected E4_OUTAGE_READY, got '${OUTAGE_LINE}'" >&2; cat "$RDIR/client.err" >&2; exit 1; }

# Stop standalone octoii-relay cleanly, pause 200ms, restart on the exact same port, and signal SIGUSR1 (networkChanged)!
set +e
kill -INT "$RPID1" 2>/dev/null
wait "$RPID1"
R1_RC=$?
set -e
check_log_clean "octoii-relay(gen1)" "$R1_RC" "$RDIR/relay1.err"
sleep 0.2

"$RELAY_BIN" -listen "127.0.0.1:${RELAY_PORT}" -tls-cert "$RDIR/tls.crt" -tls-key "$RDIR/tls.key" -allow-file "$RDIR/peers" -max-live-peers 4 >"$RDIR/relay2.out" 2>"$RDIR/relay2.err" &
RPID2=$!
PIDS_TO_CLEAN+=("$RPID2")
wait_tcp_ready "127.0.0.1" "$RELAY_PORT" "$RPID2" "$RDIR/relay2.err"
kill -USR1 "$RHPID" "$RCPID" 2>/dev/null || true

set +e
wait "$RCPID"
RC_RC=$?
kill -TERM "$RHPID" 2>/dev/null || true
wait "$RHPID"
RH_RC=$?
kill -INT "$RPID2" 2>/dev/null || true
wait "$RPID2"
R2_RC=$?
set -e

check_log_clean "client(relay_only_pinned_outage)" "$RC_RC" "$RDIR/client.err"
check_log_clean "host(relay_only_pinned_outage)" "$RH_RC" "$RDIR/host.err"
check_log_clean "octoii-relay(gen2)" "$R2_RC" "$RDIR/relay2.err"
stop_udp_trap_expect_zero "Case 4 (Relay-only + pinned)" "$RTRAP_PID" "$RDIR/trap.count"
grep "E4_PASS" "$RDIR/client.err"
grep "HOST_SUMMARY" "$RDIR/host.err"

if [[ "$LINUX_MULTI_IF" == "true" ]]; then
    echo "--- [Case 5] Linux Multi-Interface (octoii0 vs octoii1) Cross-Interface & Real Kernel Link Deletion ---"
    create_octoii_if() {
        local dev="$1" ip4="$2" ip6="$3"
        modprobe dummy 2>/dev/null || true
        if ! ip link add "$dev" type dummy 2>/dev/null; then
            ip tuntap add dev "$dev" mode tun
        fi
        ip addr add "$ip4" dev "$dev"
        ip addr add "$ip6" dev "$dev" nodad 2>/dev/null || ip addr add "$ip6" dev "$dev"
        ip link set "$dev" up
        echo "[linux-e4] created ${dev} ifindex=$(cat /sys/class/net/${dev}/ifindex) (${ip4}, ${ip6})"
    }
    delete_octoii_if() {
        local dev="$1"
        ip link del "$dev" 2>/dev/null || ip tuntap del dev "$dev" mode tun
        echo "[linux-e4] deleted ${dev} from Linux kernel"
    }

    create_octoii_if octoii0 "198.51.100.1/24" "fd00:e4:1::1/64"
    create_octoii_if octoii1 "203.0.113.1/24" "fd00:e4:2::1/64"

    # Case 5a: Direct IPv4 pinned to octoii0 (198.51.100.1) with forbidden traps on lo (127.0.0.1) and octoii1 (203.0.113.1)
    MDIR="$WORK/case_linux_multi"
    mkdir -p "$MDIR"
    start_udp_trap "127.0.0.1" "$MDIR/t_lo.ready" "$MDIR/t_lo.count"
    T_LO_PID="$LAST_TRAP_PID"
    T_LO_ADDR="$LAST_TRAP_ADDR"
    start_udp_trap "203.0.113.1" "$MDIR/t_o1.ready" "$MDIR/t_o1.count"
    T_O1_PID="$LAST_TRAP_PID"
    T_O1_ADDR="$LAST_TRAP_ADDR"

    run_direct_case "linux_octoii0_v4" "198.51.100.1:0" "octoii0"
    run_direct_case "linux_octoii0_v6" "[fd00:e4:1::1]:0" "octoii0"

    # Cross-interface negative: client pinned to octoii0 attempting traps on lo and octoii1 -> 0 packets!
    gen_pair_ids "$MDIR/cross"
    "$ACCEPT_BIN" host --identity "$MDIR/cross/host.seed" --allow-peer "$CLIENT_PEER" --listen "203.0.113.1:0" --iface "octoii1" --ready-file "$MDIR/cross/h.ready" --max-runtime-s 20 >"$MDIR/cross/h.out" 2>"$MDIR/cross/h.err" &
    CHPID=$!
    PIDS_TO_CLEAN+=("$CHPID")
    for _ in $(seq 1 60); do [[ -s "$MDIR/cross/h.ready" ]] && break; sleep 0.05; done
    CTICKET="$(sed -n 's/.*ticket=\([^ ]*\).*/\1/p' "$MDIR/cross/h.ready")"
    "$ACCEPT_BIN" client --identity "$MDIR/cross/client.seed" --ticket "$CTICKET" --iface "octoii0" --forbidden-trap "$T_LO_ADDR" --expect-fail-connect --label "neg_octoii0_vs_octoii1" >"$MDIR/cross/c.out" 2>"$MDIR/cross/c.err"
    check_log_clean "client(neg_octoii0_vs_octoii1)" 0 "$MDIR/cross/c.err"
    grep "E4_NEG_PASS" "$MDIR/cross/c.err"
    set +e
    kill -TERM "$CHPID" 2>/dev/null || true
    wait "$CHPID"
    CH_RC=$?
    set -e
    check_log_clean "host(neg_octoii0_vs_octoii1)" "$CH_RC" "$MDIR/cross/h.err"

    # Case 5c: Relay-only + pinned to octoii0 with REAL `ip link del octoii0` -> `SIGUSR1` -> recreate `octoii0` (new ifindex!) -> `SIGUSR1`!
    L5DIR="$WORK/case_linux_link_outage"
    gen_pair_ids "$L5DIR"
    printf '%s\n%s\n' "$HOST_PEER" "$CLIENT_PEER" > "$L5DIR/peers"
    L5_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("0.0.0.0",0)); print(s.getsockname()[1]); s.close()')"
    "$RELAY_BIN" -listen "0.0.0.0:${L5_PORT}" -tls-cert "$RDIR/tls.crt" -tls-key "$RDIR/tls.key" -allow-file "$L5DIR/peers" -max-live-peers 4 >"$L5DIR/relay.out" 2>"$L5DIR/relay.err" &
    L5_RPID=$!
    PIDS_TO_CLEAN+=("$L5_RPID")
    wait_tcp_ready "198.51.100.1" "$L5_PORT" "$L5_RPID" "$L5DIR/relay.err"

    "$ACCEPT_BIN" host \
        --identity "$L5DIR/host.seed" \
        --allow-peer "$CLIENT_PEER" \
        --relay-only \
        --iface "octoii0" \
        --relay-addr "198.51.100.1:${L5_PORT}" \
        --relay-ca "$RDIR/tls.crt" \
        --relay-sni "localhost" \
        --relay-logical "127.0.0.1:2" \
        --ready-file "$L5DIR/host.ready" \
        --max-runtime-s 45 >"$L5DIR/host.out" 2>"$L5DIR/host.err" &
    L5_HPID=$!
    PIDS_TO_CLEAN+=("$L5_HPID")
    for _ in $(seq 1 80); do [[ -s "$L5DIR/host.ready" ]] && break; sleep 0.05; done
    L5_TICKET="$(sed -n 's/.*ticket=\([^ ]*\).*/\1/p' "$L5DIR/host.ready")"

    mkfifo "$L5DIR/cli_stdout"
    "$ACCEPT_BIN" client \
        --identity "$L5DIR/client.seed" \
        --ticket "$L5_TICKET" \
        --relay-only \
        --iface "octoii0" \
        --relay-addr "198.51.100.1:${L5_PORT}" \
        --relay-ca "$RDIR/tls.crt" \
        --relay-sni "localhost" \
        --relay-logical "127.0.0.1:1" \
        --forbidden-trap "$T_O1_ADDR" \
        --echo-count 25 \
        --stall-echo-count 15 \
        --stall-ms 400 \
        --expect-outage-ms 12000 \
        --label "linux_octoii0_real_link_del_recover" >"$L5DIR/cli_stdout" 2>"$L5DIR/client.err" &
    L5_CPID=$!
    PIDS_TO_CLEAN+=("$L5_CPID")

    exec 6<"$L5DIR/cli_stdout"
    L5_LINE=""
    IFS= read -r -t 25 L5_LINE <&6 || true
    exec 6<&-
    [[ "$L5_LINE" == "E4_OUTAGE_READY" ]] || { echo "FAIL(case5c): expected E4_OUTAGE_READY, got '${L5_LINE}'" >&2; cat "$L5DIR/client.err" >&2; exit 1; }

    # REAL kernel interface deletion while octoii-relay stays UP on 0.0.0.0!
    delete_octoii_if octoii0
    kill -USR1 "$L5_HPID" "$L5_CPID" 2>/dev/null || true
    sleep 0.35
    create_octoii_if octoii0 "198.51.100.1/24" "fd00:e4:1::1/64"
    kill -USR1 "$L5_HPID" "$L5_CPID" 2>/dev/null || true

    set +e
    wait "$L5_CPID"
    L5_CRC=$?
    kill -TERM "$L5_HPID" 2>/dev/null || true
    wait "$L5_HPID"
    L5_HRC=$?
    kill -INT "$L5_RPID" 2>/dev/null || true
    wait "$L5_RPID"
    L5_RRC=$?
    set -e

    check_log_clean "client(linux_octoii0_real_link_del_recover)" "$L5_CRC" "$L5DIR/client.err"
    check_log_clean "host(linux_octoii0_real_link_del_recover)" "$L5_HRC" "$L5DIR/host.err"
    check_log_clean "octoii-relay(case5c)" "$L5_RRC" "$L5DIR/relay.err"
    grep "E4_PASS" "$L5DIR/client.err"
    grep "HOST_SUMMARY" "$L5DIR/host.err"

    stop_udp_trap_expect_zero "Case 5 (lo trap)" "$T_LO_PID" "$MDIR/t_lo.count"
    stop_udp_trap_expect_zero "Case 5 (octoii1 trap)" "$T_O1_PID" "$MDIR/t_o1.count"
fi

echo "PASS: E4_CONTROLLED_REHEARSAL_COMPLETE (os=${OS_NAME} arch=${ARCH_NAME} linux_multi_if=${LINUX_MULTI_IF})"
