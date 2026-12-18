#!/usr/bin/env bash
set -euo pipefail

# Stage 5D: Reproducible Local Release Rehearsal & Delivery Verification.
#
# Builds and verifies TWO cleanly separated deliverables from an explicit git commit:
#   1. Zig SDK source package (`octoii-net-<ver>-<sha>-sdk.tar.gz`) containing ONLY
#      `build.zig.zon` `.paths` (verified by Zig's own `zig fetch --debug-hash`),
#      including `README.md`, `rfcs/`, and `LICENSE`, excluding development and relay
#      trees, private keys, and build-host paths.
#   2. Standalone Go Relay binaries built with `CGO_ENABLED=0 -trimpath -buildvcs=false`:
#      - Dual-architecture Linux release binaries (`linux-amd64` and `linux-arm64`),
#        each built independently twice with strict SHA-256 reproducibility equality
#        and ELF64 architecture + static zero-PT_INTERP/PT_DYNAMIC verification.
#      - Native host binary (e.g. `darwin-arm64` on Apple Silicon; shared with the
#        matching Linux target when running natively on Linux `amd64`/`arm64`),
#        verified with `go mod verify`, `go vet`, `go test -race`, and a real
#        TLS 1.3 mTLS + auth (`-allow` & `-managed-host`) + WebSocket framing +
#        bounded `SIGINT`/`SIGTERM` graceful-shutdown loopback smoke test.
#
# Note: SHA256SUMS and manifest.txt verify artifact integrity and internal
# consistency only; they do NOT prove cryptographic origin/provenance.
# Never creates git tags, never pushes, never uploads releases, never modifies
# system settings, and refuses to write into the checkout or a non-empty --out dir.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
REPO_ROOT_PHYS="$(cd -P "$REPO_ROOT" && pwd -P)"

# shellcheck source=./deps.env
source "$SCRIPT_DIR/deps.env"

REF="HEAD"
REF_EXPLICIT="false"
OUT_DIR=""
KEEP_OUT="false"
OPENSSL_PREFIX=""
STATIC_OPENSSL="false"
LIBJUICE_PREFIX=""
WITH_CLOUDFLARE="false"
SKIP_RELAY="false"
SKIP_NEGATIVES="false"
VERIFY_BUNDLE=""
SMOKE_MATCHING_RELAY="false"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ref) REF="$2"; REF_EXPLICIT="true"; shift 2 ;;
        --out) OUT_DIR="$2"; KEEP_OUT="true"; shift 2 ;;
        --keep-out) KEEP_OUT="true"; shift ;;
        --openssl-prefix) OPENSSL_PREFIX="$2"; shift 2 ;;
        --static-openssl) STATIC_OPENSSL="true"; shift ;;
        --libjuice-prefix) LIBJUICE_PREFIX="$2"; shift 2 ;;
        --with-cloudflare) WITH_CLOUDFLARE="true"; shift ;;
        --skip-relay) SKIP_RELAY="true"; shift ;;
        --skip-negatives) SKIP_NEGATIVES="true"; shift ;;
        --verify-bundle) VERIFY_BUNDLE="$2"; shift 2 ;;
        --smoke-matching-relay) SMOKE_MATCHING_RELAY="true"; shift ;;
        -h|--help)
            cat <<'USAGE'
Usage: rehearsal.sh [options]
  --ref GIT_REF            Commit/ref to package via `git archive` (default: HEAD);
                           when combined with --verify-bundle, asserts manifest commit matches.
  --out DIR                Output directory outside repository (must not exist or must be empty; kept on exit)
  --keep-out               Keep temporary output directory on exit
  --openssl-prefix PATH    Explicit OpenSSL prefix for outside-repo consumer checks
  --static-openssl         Link outside-repo consumer checks statically against OpenSSL (.a archives)
  --libjuice-prefix PATH   Optional prebuilt libjuice prefix (adds ICE contract check on packaged SDK)
  --with-cloudflare        Include or require the optional Cloudflare Worker source archive
  --skip-relay             Skip standalone Go Relay build/test/reproducibility check
  --skip-negatives         Skip negative verification tests
  --verify-bundle DIR      Strictly verify an existing release bundle directory (SHA256SUMS + manifest + ELF/Mach-O + zig hash + safe tar + hygiene)
  --smoke-matching-relay   With --verify-bundle, also execute the matching host-arch packaged octoii-relay binary TLS/auth/SIGINT/SIGTERM smoke test
USAGE
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

sha256_file() {
    local f="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$f" | awk '{print $1}'
    else
        shasum -a 256 "$f" | awk '{print $1}'
    fi
}

compare_relay_builds() {
    local bin1="$1"
    local bin2="$2"
    local label="${3:-relay}"
    local s1 s2
    s1="$(sha256_file "$bin1")"
    s2="$(sha256_file "$bin2")"
    if [[ "$s1" != "$s2" ]]; then
        echo "ERROR: Go Relay 2x build reproducibility mismatch [${label}] (b1=$s1 != b2=$s2)" >&2
        return 1
    fi
    return 0
}

detect_host_goos_goarch() {
    local raw_os raw_arch gos garch
    raw_os="$(uname -s)"
    raw_arch="$(uname -m)"
    case "$raw_os" in
        Linux) gos="linux" ;;
        Darwin) gos="darwin" ;;
        *) echo "ERROR: unsupported host OS for native Relay smoke: $raw_os" >&2; return 1 ;;
    esac
    case "$raw_arch" in
        x86_64|amd64) garch="amd64" ;;
        aarch64|arm64) garch="arm64" ;;
        *) echo "ERROR: unsupported host arch for native Relay smoke: $raw_arch" >&2; return 1 ;;
    esac
    printf '%s-%s\n' "$gos" "$garch"
}

verify_relay_binary_format() {
    local bin_path="$1"
    local expected_os="$2"
    local expected_arch="$3"
    python3 - "$bin_path" "$expected_os" "$expected_arch" <<'PY'
import os, stat, struct, sys

path, exp_os, exp_arch = sys.argv[1:4]
def fail(msg):
    sys.stderr.write(f"BINARY FORMAT FAIL ({os.path.basename(path)}): {msg}\n")
    sys.exit(1)

if os.path.islink(path) or not os.path.isfile(path):
    fail("not a regular file")
st = os.stat(path)
if (st.st_mode & 0o111) == 0:
    fail(f"missing executable permission bits (mode={oct(st.st_mode)})")
if st.st_size < 64:
    fail(f"file too small ({st.st_size} bytes)")

with open(path, "rb") as f:
    head = f.read(64)
    if exp_os == "linux":
        if head[:4] != b"\x7fELF":
            fail(f"expected ELF magic, got {head[:4]!r}")
        ei_class, ei_data = head[4], head[5]
        if ei_class != 2:
            fail(f"expected ELFCLASS64 (2), got {ei_class}")
        if ei_data != 1:
            fail(f"expected little-endian ELFDATA2LSB (1), got {ei_data}")
        e_type, e_machine = struct.unpack_from("<HH", head, 16)
        if e_type not in (2, 3):
            fail(f"expected ET_EXEC(2) or ET_DYN(3), got e_type={e_type}")
        exp_machine = {"amd64": 62, "arm64": 183}.get(exp_arch)
        if exp_machine is None:
            fail(f"unsupported expected Linux arch: {exp_arch}")
        if e_machine != exp_machine:
            fail(f"ELF e_machine mismatch: got {e_machine}, expected {exp_machine} ({exp_arch})")
        e_phoff = struct.unpack_from("<Q", head, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", head, 54)
        if e_phnum == 0 or e_phentsize < 56:
            fail(f"invalid ELF program headers (phnum={e_phnum}, phentsize={e_phentsize})")
        if e_phoff + e_phnum * e_phentsize > st.st_size:
            fail("ELF program header table extends past EOF")
        f.seek(e_phoff)
        ph_bytes = f.read(e_phnum * e_phentsize)
        for i in range(e_phnum):
            p_type = struct.unpack_from("<I", ph_bytes, i * e_phentsize)[0]
            if p_type == 3:  # PT_INTERP
                fail("found PT_INTERP segment; binary is dynamically linked (expected static CGO_ENABLED=0 ELF)")
            if p_type == 2:  # PT_DYNAMIC
                fail("found PT_DYNAMIC segment; binary is dynamically linked (expected static CGO_ENABLED=0 ELF)")
    elif exp_os == "darwin":
        magic = struct.unpack_from("<I", head, 0)[0]
        if magic != 0xfeedfacf:
            fail(f"expected 64-bit Mach-O magic 0xfeedfacf, got 0x{magic:08x}")
        cputype = struct.unpack_from("<I", head, 4)[0]
        exp_cpu = {"arm64": 0x0100000c, "amd64": 0x01000007}.get(exp_arch)
        if exp_cpu is None:
            fail(f"unsupported expected Darwin arch: {exp_arch}")
        if cputype != exp_cpu:
            fail(f"Mach-O cputype mismatch: got 0x{cputype:08x}, expected 0x{exp_cpu:08x} ({exp_arch})")
    else:
        fail(f"unsupported expected OS: {exp_os}")
PY
}

# Native-architecture loopback smoke verification for a standalone octoii-relay binary:
#   - Instance A (-allow <authorized_key>):
#       1. Verified TLS 1.3 mTLS + IP SAN + authorized octoii-relay.v1 WS upgrade -> 101 + 9B 0x01 REGISTERED
#       2. Unlisted peer over verified TLS 1.3 mTLS -> HTTP 403
#       3. Missing Sec-WebSocket-Protocol -> HTTP 400
#       4. Mismatched TLS server hostname -> SSLCertVerificationError
#       5. Missing client certificate -> mTLS rejection
#       6. Bounded graceful SIGINT shutdown (rc=0 within 5s, no SIGKILL)
#   - Instance B (-managed-host <authorized_key>):
#       1. Authorized managed Host octoii-relay-control.v1 WS upgrade -> 101 + 41B 0x10 CTRL_HELLO
#       2. Unlisted peer on octoii-relay-control.v1 -> HTTP 403
#       3. Bounded graceful SIGTERM shutdown (rc=0 within 5s, no SIGKILL)
smoke_test_relay_binary() (
    local relay_bin="$1"
    local smoke_dir="$2"
    mkdir -p "$smoke_dir"

    local openssl_bin="openssl"
    local openssl_ld_path=""
    if [[ -n "$OPENSSL_PREFIX" && -x "$OPENSSL_PREFIX/bin/openssl" ]]; then
        openssl_bin="$OPENSSL_PREFIX/bin/openssl"
        openssl_ld_path="$OPENSSL_PREFIX/lib:$OPENSSL_PREFIX/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    elif [[ -x "/opt/homebrew/opt/openssl@3/bin/openssl" ]]; then
        openssl_bin="/opt/homebrew/opt/openssl@3/bin/openssl"
    fi

    cat > "$smoke_dir/cert.cnf" <<'EOF'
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
    LD_LIBRARY_PATH="${openssl_ld_path:-${LD_LIBRARY_PATH:-}}" "$openssl_bin" ecparam -name prime256v1 -genkey -noout -out "$smoke_dir/tls.key"
    chmod 600 "$smoke_dir/tls.key"
    LD_LIBRARY_PATH="${openssl_ld_path:-${LD_LIBRARY_PATH:-}}" "$openssl_bin" req -new -x509 -key "$smoke_dir/tls.key" -out "$smoke_dir/tls.crt" -days 1 -config "$smoke_dir/cert.cnf" 2>/dev/null

    cat > "$smoke_dir/cli.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = smoke-client
[v3_ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
EOF
    for role in allow deny; do
        LD_LIBRARY_PATH="${openssl_ld_path:-${LD_LIBRARY_PATH:-}}" "$openssl_bin" genpkey -algorithm ED25519 -out "$smoke_dir/cli_${role}.key" 2>/dev/null
        chmod 600 "$smoke_dir/cli_${role}.key"
        LD_LIBRARY_PATH="${openssl_ld_path:-${LD_LIBRARY_PATH:-}}" "$openssl_bin" req -new -x509 -key "$smoke_dir/cli_${role}.key" -out "$smoke_dir/cli_${role}.crt" -days 1 -config "$smoke_dir/cli.cnf" 2>/dev/null
    done

    local allow_hex
    allow_hex="$(
        LD_LIBRARY_PATH="${openssl_ld_path:-${LD_LIBRARY_PATH:-}}" "$openssl_bin" x509 -in "$smoke_dir/cli_allow.crt" -pubkey -noout \
        | LD_LIBRARY_PATH="${openssl_ld_path:-${LD_LIBRARY_PATH:-}}" "$openssl_bin" pkey -pubin -outform DER 2>/dev/null \
        | python3 -c 'import sys; d=sys.stdin.buffer.read(); assert len(d)==44 and d[:12]==b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00", f"bad ed25519 spki len={len(d)}"; print(d[12:].hex())'
    )"

    stop_and_reap() {
        local pid="$1"
        local sig="$2"
        local label="$3"
        kill "-${sig}" "$pid" 2>/dev/null || true
        local stopped="false"
        for _ in $(seq 1 100); do
            if ! kill -0 "$pid" 2>/dev/null; then
                stopped="true"
                break
            fi
            sleep 0.05
        done
        if [[ "$stopped" != "true" ]]; then
            kill -KILL "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            echo "ERROR: Relay smoke process (${label}) did not exit within 5s after SIG${sig}" >&2
            return 1
        fi
        if ! wait "$pid"; then
            echo "ERROR: Relay smoke process (${label}) exited non-zero after SIG${sig}" >&2
            return 1
        fi
        return 0
    }

    # --- Instance A: static -allow mode + SIGINT graceful shutdown ---
    local port_a
    port_a="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
    "$relay_bin" \
        -listen "127.0.0.1:$port_a" \
        -tls-cert "$smoke_dir/tls.crt" \
        -tls-key "$smoke_dir/tls.key" \
        -allow "$allow_hex" \
        2>"$smoke_dir/relay_allow.log" &
    local pid_a=$!

    local ok_a="false"
    for _ in $(seq 1 60); do
        if ! kill -0 "$pid_a" 2>/dev/null; then
            break
        fi
        if python3 -E - "$port_a" "$smoke_dir/tls.crt" "$smoke_dir/cli_allow.crt" "$smoke_dir/cli_allow.key" "$smoke_dir/cli_deny.crt" "$smoke_dir/cli_deny.key" <<'PY' 2>"$smoke_dir/smoke_allow_last.err"
import base64, hashlib, os, socket, ssl, struct, sys

port = int(sys.argv[1])
ca, allow_crt, allow_key, deny_crt, deny_key = sys.argv[2:7]

def make_ctx(crt=None, key=None):
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if crt and key:
        ctx.load_cert_chain(certfile=crt, keyfile=key)
    return ctx

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"short read {len(buf)}/{n}")
        buf.extend(chunk)
    return bytes(buf)

def read_ws_binary_frame(sock, initial):
    buf = bytearray(initial)
    def ensure(n):
        while len(buf) < n:
            c = sock.recv(max(64, n - len(buf)))
            if not c:
                raise EOFError("ws frame eof")
            buf.extend(c)
    ensure(2)
    b0, b1 = buf[0], buf[1]
    assert b0 == 0x82, f"expected FIN+binary 0x82, got 0x{b0:02x}"
    assert (b1 & 0x80) == 0, "server WS frame must not be masked"
    length = b1 & 0x7f
    off = 2
    if length == 126:
        ensure(4)
        length = struct.unpack_from("!H", buf, 2)[0]
        off = 4
    elif length == 127:
        ensure(10)
        length = struct.unpack_from("!Q", buf, 2)[0]
        off = 10
    ensure(off + length)
    return bytes(buf[off:off + length])

# 1. Authorized peer completes TLS 1.3 mTLS + octoii-relay.v1 WS upgrade -> 101 + 9-byte 0x01 REGISTERED
ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
expected_accept = base64.b64encode(
    hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
).decode("ascii")
allow_ctx = make_ctx(allow_crt, allow_key)
with socket.create_connection(("127.0.0.1", port), timeout=1.5) as sock:
    with allow_ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
        assert tls.version() == "TLSv1.3", f"expected TLSv1.3, got {tls.version()}"
        req = (
            "GET /relay HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Protocol: octoii-relay.v1\r\n"
            "X-Octoii-Relay-Role: listener\r\n\r\n"
        ).encode("ascii")
        tls.sendall(req)
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            c = tls.recv(1024)
            if not c:
                raise EOFError("no http upgrade response")
            raw.extend(c)
        hdr_end = raw.index(b"\r\n\r\n")
        hdrs = raw[:hdr_end].decode("ascii", errors="replace")
        rest = bytes(raw[hdr_end + 4:])
        assert hdrs.startswith("HTTP/1.1 101"), f"expected 101, got: {hdrs!r}"
        hdr_map = {}
        for line in hdrs.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdr_map[k.strip().lower()] = v.strip()
        assert hdr_map.get("sec-websocket-accept") == expected_accept, f"bad ws accept: {hdr_map!r}"
        assert hdr_map.get("sec-websocket-protocol") == "octoii-relay.v1", f"missing proto echo: {hdr_map!r}"
        payload = read_ws_binary_frame(tls, rest)
        assert payload == b"\x01" + b"\x00" * 8, f"unexpected REGISTERED frame: {payload.hex()}"

# 2. Unlisted peer rejected with HTTP 403 over verified TLS 1.3 mTLS
deny_ctx = make_ctx(deny_crt, deny_key)
with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
    with deny_ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
        assert tls.version() == "TLSv1.3"
        tls.sendall(
            b"GET /relay HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Sec-WebSocket-Protocol: octoii-relay.v1\r\n"
            b"X-Octoii-Relay-Role: listener\r\n"
            b"Connection: close\r\n\r\n"
        )
        resp = tls.recv(512)
        assert resp.startswith(b"HTTP/1.1 403"), f"expected HTTP 403 for unlisted peer, got: {resp!r}"

# 3. Missing Sec-WebSocket-Protocol rejected with HTTP 400
with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
    with allow_ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
        tls.sendall(b"GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        resp = tls.recv(512)
        assert resp.startswith(b"HTTP/1.1 400"), f"expected HTTP 400 for missing subprotocol, got: {resp!r}"

# 4. Mismatched TLS server hostname rejected
bad_host_rejected = False
try:
    with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
        with allow_ctx.wrap_socket(sock, server_hostname="wrong.example.invalid"):
            pass
except ssl.SSLCertVerificationError:
    bad_host_rejected = True
assert bad_host_rejected, "hostname mismatch was not rejected"

# 5. Missing client certificate rejected by server mTLS
no_cli_ctx = make_ctx()
no_cli_rejected = False
try:
    with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
        with no_cli_ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
            tls.sendall(b"GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            data = tls.recv(64)
            if not data:
                no_cli_rejected = True
except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
    no_cli_rejected = True
assert no_cli_rejected, "missing client cert was not rejected"
PY
        then
            ok_a="true"
            break
        fi
        sleep 0.05
    done
    stop_and_reap "$pid_a" "INT" "allow-mode" || return 1
    if [[ "$ok_a" != "true" ]]; then
        echo "ERROR: Relay allow-mode TLS/WS/auth smoke test failed on 127.0.0.1:$port_a" >&2
        cat "$smoke_dir/smoke_allow_last.err" >&2 || true
        cat "$smoke_dir/relay_allow.log" >&2 || true
        return 1
    fi

    # --- Instance B: -managed-host mode (octoii-relay-control.v1) + SIGTERM graceful shutdown ---
    local port_b
    port_b="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
    "$relay_bin" \
        -listen "127.0.0.1:$port_b" \
        -tls-cert "$smoke_dir/tls.crt" \
        -tls-key "$smoke_dir/tls.key" \
        -managed-host "$allow_hex" \
        2>"$smoke_dir/relay_managed.log" &
    local pid_b=$!

    local ok_b="false"
    for _ in $(seq 1 60); do
        if ! kill -0 "$pid_b" 2>/dev/null; then
            break
        fi
        if python3 -E - "$port_b" "$smoke_dir/tls.crt" "$smoke_dir/cli_allow.crt" "$smoke_dir/cli_allow.key" "$smoke_dir/cli_deny.crt" "$smoke_dir/cli_deny.key" "$allow_hex" <<'PY' 2>"$smoke_dir/smoke_managed_last.err"
import base64, hashlib, os, socket, ssl, struct, sys

port = int(sys.argv[1])
ca, allow_crt, allow_key, deny_crt, deny_key, managed_host_hex = sys.argv[2:8]

def make_ctx(crt, key):
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(certfile=crt, keyfile=key)
    return ctx

def read_ws_binary_frame(sock, initial):
    buf = bytearray(initial)
    def ensure(n):
        while len(buf) < n:
            c = sock.recv(max(64, n - len(buf)))
            if not c:
                raise EOFError("ws frame eof")
            buf.extend(c)
    ensure(2)
    b0, b1 = buf[0], buf[1]
    assert b0 == 0x82 and (b1 & 0x80) == 0
    length = b1 & 0x7f
    off = 2
    if length == 126:
        ensure(4)
        length = struct.unpack_from("!H", buf, 2)[0]
        off = 4
    ensure(off + length)
    return bytes(buf[off:off + length])

# 1. Authorized managed Host upgrades octoii-relay-control.v1 and receives 41-byte 0x10 CTRL_HELLO
ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
expected_accept = base64.b64encode(
    hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
).decode("ascii")
allow_ctx = make_ctx(allow_crt, allow_key)
with socket.create_connection(("127.0.0.1", port), timeout=1.5) as sock:
    with allow_ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
        assert tls.version() == "TLSv1.3"
        req = (
            "GET /relay HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Protocol: octoii-relay-control.v1\r\n\r\n"
        ).encode("ascii")
        tls.sendall(req)
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            c = tls.recv(1024)
            if not c:
                raise EOFError("no control upgrade response")
            raw.extend(c)
        hdr_end = raw.index(b"\r\n\r\n")
        hdrs = raw[:hdr_end].decode("ascii", errors="replace")
        rest = bytes(raw[hdr_end + 4:])
        assert hdrs.startswith("HTTP/1.1 101"), f"expected 101, got: {hdrs!r}"
        hdr_map = {}
        for line in hdrs.split("\r\n")[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdr_map[k.strip().lower()] = v.strip()
        assert hdr_map.get("sec-websocket-accept") == expected_accept, f"bad ws accept: {hdr_map!r}"
        assert hdr_map.get("sec-websocket-protocol") == "octoii-relay-control.v1", f"bad proto echo: {hdr_map!r}"
        hello = read_ws_binary_frame(tls, rest)
        assert len(hello) == 41 and hello[0] == 0x10, f"bad CTRL_HELLO len={len(hello)} type=0x{hello[0]:02x}"
        flags, max_contacts = struct.unpack_from("!II", hello, 1)
        assert flags == 0x00000007 and max_contacts == 128, f"bad CTRL_HELLO flags=0x{flags:x} max={max_contacts}"

# 2. Unlisted peer attempting octoii-relay-control.v1 rejected with HTTP 403
deny_ctx = make_ctx(deny_crt, deny_key)
with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
    with deny_ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
        tls.sendall(
            b"GET /relay HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Sec-WebSocket-Protocol: octoii-relay-control.v1\r\n"
            b"Connection: close\r\n\r\n"
        )
        resp = tls.recv(512)
        assert resp.startswith(b"HTTP/1.1 403"), f"expected HTTP 403 for unauthorized managed control, got: {resp!r}"

# 3. Empty-table managed Host startup: scoped dialer targeting unknown Host rejected 403;
#    scoped dialer targeting configured-but-unsynced Host rejected 503 (zero route granted)
with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
    with deny_ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
        tls.sendall(
            b"GET /relay HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Sec-WebSocket-Protocol: octoii-relay.v1\r\n"
            b"X-Octoii-Relay-Role: dialer\r\n"
            b"X-Octoii-Relay-Target: " + b"00" * 31 + b"01\r\n"
            b"Connection: close\r\n\r\n"
        )
        resp = tls.recv(512)
        assert resp.startswith(b"HTTP/1.1 403"), f"expected HTTP 403 for unknown target host, got: {resp!r}"

with socket.create_connection(("127.0.0.1", port), timeout=1.0) as sock:
    with deny_ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
        tls.sendall(
            (
                "GET /relay HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                "Sec-WebSocket-Protocol: octoii-relay.v1\r\n"
                "X-Octoii-Relay-Role: dialer\r\n"
                f"X-Octoii-Relay-Target: {managed_host_hex}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
        )
        resp = tls.recv(512)
        assert resp.startswith(b"HTTP/1.1 503"), f"expected HTTP 503 for unsynchronized managed host, got: {resp!r}"
PY
        then
            ok_b="true"
            break
        fi
        sleep 0.05
    done
    stop_and_reap "$pid_b" "TERM" "managed-host-mode" || return 1
    if [[ "$ok_b" != "true" ]]; then
        echo "ERROR: Relay managed-host TLS/WS/auth smoke test failed on 127.0.0.1:$port_b" >&2
        cat "$smoke_dir/smoke_managed_last.err" >&2 || true
        cat "$smoke_dir/relay_managed.log" >&2 || true
        return 1
    fi
)

# ---------------------------------------------------------------------------
# Hygiene validator (used for both positive builds and negative injection tests)
# ---------------------------------------------------------------------------
verify_sdk_tree_hygiene() {
    local file_list="$1"
    local root_dir="$2"

    for req in \
        build.zig \
        build.zig.zon \
        src/root.zig \
        LICENSE \
        README.md \
        ROADMAP.md \
        rfcs/0001-architecture-and-trust.md \
        rfcs/0002-addressing-and-pairing.md \
        rfcs/0003-zig-sdk-contract.md \
        rfcs/0004-relay-and-path-selection.md \
        rfcs/0005-verification-and-roadmap.md \
        rfcs/0006-endpoint-reactor.md \
        rfcs/0007-reactor-library-evaluation.md \
        rfcs/0008-long-term-architecture.md \
        rfcs/0009-deterministic-protocol-core.md
    do
        if ! grep -qx "$req" "$file_list"; then
            echo "HYGIENE FAIL: required package file missing: $req" >&2
            return 1
        fi
        if [[ ! -f "$root_dir/$req" ]]; then
            echo "HYGIENE FAIL: required file not materialized on disk: $req" >&2
            return 1
        fi
    done

    if grep -Eq '^(tests|experiments|relay|docs|\.github|\.git)/' "$file_list"; then
        echo "HYGIENE FAIL: disallowed development/internal directory in package:" >&2
        grep -E '^(tests|experiments|relay|docs|\.github|\.git)/' "$file_list" >&2
        return 1
    fi

    if grep -Eqi '(^|/)\.(env|DS_Store)|(\.(key|pem|crt|p12|pfx)$)|secret' "$file_list"; then
        echo "HYGIENE FAIL: disallowed key/cert/secret/hidden file in package:" >&2
        grep -Ei '(^|/)\.(env|DS_Store)|(\.(key|pem|crt|p12|pfx)$)|secret' "$file_list" >&2
        return 1
    fi

    python3 - "$file_list" "$root_dir" <<'PY'
import os, re, sys

file_list_path, root_dir = sys.argv[1], sys.argv[2]
global_patterns = [
    ("private key header", re.compile(rb"BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("macOS user home path", re.compile(rb"/Users/[A-Za-z0-9._-]+/")),
    ("Linux user home path", re.compile(rb"/home/[A-Za-z0-9._-]+/")),
    ("macOS temp dir path", re.compile(rb"/var/folders/")),
    ("macOS private temp dir path", re.compile(rb"/private/tmp/")),
    ("Windows user path", re.compile(rb"C:\\\\Users\\\\")),
]
code_only_patterns = [
    ("hardcoded /tmp/ path in build/source", re.compile(rb"/tmp/")),
]

with open(file_list_path, "r", encoding="utf-8") as f:
    rel_files = [line.strip() for line in f if line.strip()]

for rel in rel_files:
    full = os.path.join(root_dir, rel)
    if os.path.islink(full) or not os.path.isfile(full):
        sys.stderr.write(f"HYGIENE FAIL: non-regular file or symlink in SDK tree: {rel}\n")
        sys.exit(1)
    with open(full, "rb") as rf:
        data = rf.read()
    for label, rx in global_patterns:
        m = rx.search(data)
        if m:
            sys.stderr.write(f"HYGIENE FAIL: {label} found in {rel}: {m.group(0)!r}\n")
            sys.exit(1)
    if rel == "build.zig" or rel == "build.zig.zon" or rel.startswith("src/"):
        for label, rx in code_only_patterns:
            m = rx.search(data)
            if m:
                sys.stderr.write(f"HYGIENE FAIL: {label} found in {rel}: {m.group(0)!r}\n")
                sys.exit(1)
PY
}

# ---------------------------------------------------------------------------
# Strict bundle verifier:
#   - Validates manifest.txt required unique keys, commit/short_sha/version/filename consistency
#   - Validates SHA256SUMS exact coverage of ALL artifacts + manifest.txt (no missing/extra/dup/traversal)
#   - Validates no unexpected files or symlinks inside bundle dir
#   - Pre-validates tarball members (single root dir, regular files only, no symlinks/links/traversal)
#     BEFORE safely extracting regular files into a temp dir
#   - Cross-checks extracted build.zig.zon version & min_zig, zig fetch hash, file list, and hygiene
#   - When expected_commit is non-empty, asserts manifest commit == expected_commit
# ---------------------------------------------------------------------------
verify_release_bundle() (
    local bdir="$1"
    local expected_commit="${2:-}"
    local vtmp
    vtmp="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5d-vrfy.XXXXXX")"
    trap 'rm -rf "$vtmp"' EXIT

    local extract_root="$vtmp/extract_pkg"
    local actual_files_txt="$vtmp/actual_files.txt"

    python3 - "$bdir" "$expected_commit" "$extract_root" "$actual_files_txt" "$WITH_CLOUDFLARE" <<'PY' || return 1
import hashlib, os, re, sys, tarfile

bdir, expected_commit, extract_root, actual_files_txt = sys.argv[1:5]

def fail(msg):
    sys.stderr.write(f"VERIFY FAIL: {msg}\n")
    sys.exit(1)

def sha256_path(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

manifest_path = os.path.join(bdir, "manifest.txt")
sums_path = os.path.join(bdir, "SHA256SUMS")
if not os.path.isfile(manifest_path) or os.path.islink(manifest_path):
    fail("missing or invalid manifest.txt")
if not os.path.isfile(sums_path) or os.path.islink(sums_path):
    fail("missing or invalid SHA256SUMS")

# 1. Strict manifest.txt parsing: single separator, unique required keys, no unknown keys.
with open(manifest_path, "r", encoding="utf-8") as f:
    raw_lines = [line.rstrip("\n") for line in f]

sep_indices = [i for i, l in enumerate(raw_lines) if l == "--- sdk_files ---"]
if len(sep_indices) != 1:
    fail(f"manifest.txt must contain exactly one '--- sdk_files ---' separator (found {len(sep_indices)})")
sep_idx = sep_indices[0]

required_keys = {
    "commit",
    "short_sha",
    "commit_epoch",
    "version",
    "zig_min_version",
    "zig_build_version",
    "go_min_version",
    "go_build_version",
    "pinned_openssl_version",
    "pinned_openssl_sha256",
    "pinned_libjuice_version",
    "pinned_libjuice_sha256",
    "host_openssl_info",
    "consumer_libjuice_mode",
    "sdk_tarball",
    "sdk_tarball_sha256",
    "sdk_zig_hash",
    "sdk_reproducible",
    "relay_included",
    "relay_binary",
    "relay_binary_sha256",
    "relay_linux_amd64_binary",
    "relay_linux_amd64_sha256",
    "relay_linux_amd64_smoke",
    "relay_linux_arm64_binary",
    "relay_linux_arm64_sha256",
    "relay_linux_arm64_smoke",
    "relay_reproducible",
}

worker_keys = {"worker_archive", "worker_sha256"}
with_worker = any(line.startswith("worker_") for line in raw_lines[:sep_idx])
if sys.argv[5] == "true" and not with_worker:
    fail("missing requested Worker archive")
if with_worker:
    required_keys.update(worker_keys)
kv = {}
for line in raw_lines[:sep_idx]:
    if "=" not in line:
        fail(f"malformed manifest line: {line!r}")
    k, v = line.split("=", 1)
    if not k or not v:
        fail(f"empty key or value in manifest line: {line!r}")
    if k in kv:
        fail(f"duplicate manifest key: {k}")
    if k not in required_keys:
        fail(f"unexpected manifest key: {k}")
    kv[k] = v

missing_keys = sorted(required_keys - set(kv.keys()))
if missing_keys:
    fail(f"missing required manifest keys: {missing_keys}")

hex40 = re.compile(r"^[0-9a-f]{40}$")
hex64 = re.compile(r"^[0-9a-f]{64}$")
ver_rx = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$")
base_rx = re.compile(r"^[A-Za-z0-9._-]+$")

if not hex40.match(kv["commit"]):
    fail(f"invalid commit SHA: {kv['commit']}")
if kv["short_sha"] != kv["commit"][:7]:
    fail(f"short_sha mismatch: {kv['short_sha']} != {kv['commit'][:7]}")
if expected_commit and kv["commit"] != expected_commit:
    fail(f"commit mismatch vs requested --ref: manifest={kv['commit']} expected={expected_commit}")
if not kv["commit_epoch"].isdigit():
    fail(f"invalid commit_epoch: {kv['commit_epoch']}")
if not ver_rx.match(kv["version"]):
    fail(f"invalid version: {kv['version']}")

expected_sdk_name = f"octoii-net-{kv['version']}-{kv['short_sha']}-sdk.tar.gz"
if kv["sdk_tarball"] != expected_sdk_name or not base_rx.match(kv["sdk_tarball"]):
    fail(f"sdk_tarball filename mismatch: {kv['sdk_tarball']} != {expected_sdk_name}")
if not hex64.match(kv["sdk_tarball_sha256"]):
    fail(f"invalid sdk_tarball_sha256: {kv['sdk_tarball_sha256']}")
if not kv["sdk_zig_hash"].startswith(f"octoii_net-{kv['version']}-"):
    fail(f"sdk_zig_hash version prefix mismatch: {kv['sdk_zig_hash']}")
if kv["sdk_reproducible"] != "EXACT_MATCH":
    fail(f"sdk_reproducible must be EXACT_MATCH, got: {kv['sdk_reproducible']}")

relay_included = kv["relay_included"]
expected_sum_targets = {kv["sdk_tarball"], "manifest.txt"}
if with_worker:
    name = f"octoii-relay-{kv['version']}-{kv['short_sha']}-cloudflare.tar.gz"
    if kv["worker_archive"] != name or not hex64.fullmatch(kv["worker_sha256"]):
        fail("invalid Worker archive metadata")
    expected_sum_targets.add(name)
relay_binaries_to_check = []  # list of (fname, exp_os, exp_arch, expected_sha)

if relay_included == "false":
    for rk in (
        "relay_binary",
        "relay_binary_sha256",
        "relay_linux_amd64_binary",
        "relay_linux_amd64_sha256",
        "relay_linux_amd64_smoke",
        "relay_linux_arm64_binary",
        "relay_linux_arm64_sha256",
        "relay_linux_arm64_smoke",
        "relay_reproducible",
    ):
        if kv[rk] != "SKIPPED":
            fail(f"relay_included=false requires {rk}=SKIPPED, got {kv[rk]!r}")
elif relay_included == "true":
    relay_name_rx = re.compile(
        r"^octoii-relay-" + re.escape(kv["version"]) + r"-" + re.escape(kv["short_sha"]) + r"-([a-z0-9]+)-([a-z0-9]+)$"
    )
    m_native = relay_name_rx.match(kv["relay_binary"])
    if not m_native or not base_rx.match(kv["relay_binary"]):
        fail(f"relay_binary filename mismatch: {kv['relay_binary']}")
    if not hex64.match(kv["relay_binary_sha256"]):
        fail(f"invalid relay_binary_sha256: {kv['relay_binary_sha256']}")

    exp_amd64 = f"octoii-relay-{kv['version']}-{kv['short_sha']}-linux-amd64"
    exp_arm64 = f"octoii-relay-{kv['version']}-{kv['short_sha']}-linux-arm64"
    if kv["relay_linux_amd64_binary"] != exp_amd64 or not base_rx.match(kv["relay_linux_amd64_binary"]):
        fail(f"relay_linux_amd64_binary mismatch: {kv['relay_linux_amd64_binary']} != {exp_amd64}")
    if kv["relay_linux_arm64_binary"] != exp_arm64 or not base_rx.match(kv["relay_linux_arm64_binary"]):
        fail(f"relay_linux_arm64_binary mismatch: {kv['relay_linux_arm64_binary']} != {exp_arm64}")
    if not hex64.match(kv["relay_linux_amd64_sha256"]):
        fail(f"invalid relay_linux_amd64_sha256: {kv['relay_linux_amd64_sha256']}")
    if not hex64.match(kv["relay_linux_arm64_sha256"]):
        fail(f"invalid relay_linux_arm64_sha256: {kv['relay_linux_arm64_sha256']}")
    if kv["relay_linux_amd64_sha256"] == kv["relay_linux_arm64_sha256"]:
        fail("relay_linux_amd64_sha256 and relay_linux_arm64_sha256 must be distinct")

    valid_smoke = {"NATIVE_VERIFIED", "CROSS_COMPILED_ONLY"}
    if kv["relay_linux_amd64_smoke"] not in valid_smoke:
        fail(f"invalid relay_linux_amd64_smoke: {kv['relay_linux_amd64_smoke']!r}")
    if kv["relay_linux_arm64_smoke"] not in valid_smoke:
        fail(f"invalid relay_linux_arm64_smoke: {kv['relay_linux_arm64_smoke']!r}")

    native_os, native_arch = m_native.group(1), m_native.group(2)
    if (native_os, native_arch) == ("linux", "amd64"):
        if kv["relay_binary_sha256"] != kv["relay_linux_amd64_sha256"]:
            fail("native linux-amd64 relay_binary_sha256 differs from relay_linux_amd64_sha256")
        if kv["relay_linux_amd64_smoke"] != "NATIVE_VERIFIED":
            fail("native linux-amd64 build must record relay_linux_amd64_smoke=NATIVE_VERIFIED")
    elif (native_os, native_arch) == ("linux", "arm64"):
        if kv["relay_binary_sha256"] != kv["relay_linux_arm64_sha256"]:
            fail("native linux-arm64 relay_binary_sha256 differs from relay_linux_arm64_sha256")
        if kv["relay_linux_arm64_smoke"] != "NATIVE_VERIFIED":
            fail("native linux-arm64 build must record relay_linux_arm64_smoke=NATIVE_VERIFIED")

    if kv["relay_reproducible"] != "EXACT_MATCH":
        fail(f"relay_reproducible must be EXACT_MATCH, got: {kv['relay_reproducible']}")

    expected_sum_targets.add(kv["relay_binary"])
    expected_sum_targets.add(kv["relay_linux_amd64_binary"])
    expected_sum_targets.add(kv["relay_linux_arm64_binary"])

    seen_rb = set()
    for fname, eos, earch, esha in (
        (kv["relay_binary"], native_os, native_arch, kv["relay_binary_sha256"]),
        (kv["relay_linux_amd64_binary"], "linux", "amd64", kv["relay_linux_amd64_sha256"]),
        (kv["relay_linux_arm64_binary"], "linux", "arm64", kv["relay_linux_arm64_sha256"]),
    ):
        if fname not in seen_rb:
            seen_rb.add(fname)
            relay_binaries_to_check.append((fname, eos, earch, esha))
else:
    fail(f"invalid relay_included value: {relay_included}")

manifest_files = raw_lines[sep_idx + 1:]
if not manifest_files:
    fail("manifest sdk_files list is empty")
if manifest_files != sorted(set(manifest_files)):
    fail("manifest sdk_files list must be strictly sorted and unique")
for rel in manifest_files:
    if not rel or rel.startswith("/") or "\\" in rel or ".." in rel.split("/") or "." in rel.split("/"):
        fail(f"illegal relative path in manifest sdk_files: {rel!r}")

# 2. Strict SHA256SUMS verification: exact coverage of all artifacts + manifest.txt, no extras/dups/traversals.

sum_line_rx = re.compile(r"^([0-9a-f]{64})  ([^/\0]+)$")
sums = {}
with open(sums_path, "r", encoding="utf-8") as f:
    for lineno, raw in enumerate(f, 1):
        line = raw.rstrip("\n")
        m = sum_line_rx.match(line)
        if not m:
            fail(f"malformed or unsafe SHA256SUMS line {lineno}: {line!r}")
        digest, fname = m.group(1), m.group(2)
        if fname in (".", "..") or not base_rx.match(fname):
            fail(f"illegal filename in SHA256SUMS line {lineno}: {fname!r}")
        if fname in sums:
            fail(f"duplicate entry in SHA256SUMS: {fname}")
        sums[fname] = digest

if set(sums.keys()) != expected_sum_targets:
    fail(f"SHA256SUMS coverage mismatch: got={sorted(sums.keys())} expected={sorted(expected_sum_targets)}")

# Reject any unexpected extra files or symlinks inside the bundle directory.
expected_dir_entries = expected_sum_targets | {"SHA256SUMS"}
actual_dir_entries = set(os.listdir(bdir))
if actual_dir_entries != expected_dir_entries:
    fail(f"bundle directory entries mismatch: got={sorted(actual_dir_entries)} expected={sorted(expected_dir_entries)}")

for fname in sorted(expected_dir_entries):
    fpath = os.path.join(bdir, fname)
    if os.path.islink(fpath) or not os.path.isfile(fpath):
        fail(f"bundle entry is symlink or non-regular file: {fname}")

for fname, expected_digest in sorted(sums.items()):
    actual_digest = sha256_path(os.path.join(bdir, fname))
    if actual_digest != expected_digest:
        fail(f"SHA256SUMS mismatch for {fname}: actual={actual_digest} expected={expected_digest}")

if with_worker:
    name = kv["worker_archive"]
    if sums[name] != kv["worker_sha256"]:
        fail("Worker archive checksum differs from manifest")
    prefix = name[:-7] + "/"
    must_have = {"LICENSE", "README.md", "package.json", "package-lock.json", "wrangler.jsonc", "src/worker.js", "src/protocol.mjs"}
    seen = set()
    with tarfile.open(os.path.join(bdir, name), "r:gz") as tf:
        for member in tf:
            path = member.name[len(prefix):]
            if (not member.name.startswith(prefix) or not member.isfile() or member.size > 2_000_000
                or path in seen or len(seen) >= 64 or member.mode != 0o644
                or not (path in must_have or re.fullmatch(r"(?:src|test)/[a-zA-Z0-9_-]+(?:\.test)?\.m?js", path))):
                fail(f"unsafe Worker archive member: {member.name}")
            seen.add(path)
        if not must_have.issubset(seen):
            fail("incomplete Worker archive")
if sums[kv["sdk_tarball"]] != kv["sdk_tarball_sha256"]:
    fail("sdk_tarball digest differs between SHA256SUMS and manifest.txt")
for fname, eos, earch, esha in relay_binaries_to_check:
    if sums[fname] != esha:
        fail(f"{fname} digest differs between SHA256SUMS and manifest.txt")
    # Strict ELF64 static (CGO_ENABLED=0) / Mach-O architecture verification
    import stat as _stat, struct as _struct
    fpath = os.path.join(bdir, fname)
    st = os.stat(fpath)
    if (st.st_mode & 0o111) == 0:
        fail(f"{fname} missing executable permission bits (mode={oct(st.st_mode)})")
    if st.st_size < 64:
        fail(f"{fname} too small ({st.st_size} bytes)")
    with open(fpath, "rb") as bf:
        head = bf.read(64)
        if eos == "linux":
            if head[:4] != b"\x7fELF":
                fail(f"{fname}: expected ELF magic, got {head[:4]!r}")
            if head[4] != 2 or head[5] != 1:
                fail(f"{fname}: expected 64-bit little-endian ELF (class={head[4]}, data={head[5]})")
            e_type, e_machine = _struct.unpack_from("<HH", head, 16)
            if e_type not in (2, 3):
                fail(f"{fname}: expected ET_EXEC(2) or ET_DYN(3), got e_type={e_type}")
            exp_machine = {"amd64": 62, "arm64": 183}.get(earch)
            if exp_machine is None or e_machine != exp_machine:
                fail(f"{fname}: ELF e_machine={e_machine} does not match expected {earch} ({exp_machine})")
            e_phoff = _struct.unpack_from("<Q", head, 32)[0]
            e_phentsize, e_phnum = _struct.unpack_from("<HH", head, 54)
            if e_phnum == 0 or e_phentsize < 56 or e_phoff + e_phnum * e_phentsize > st.st_size:
                fail(f"{fname}: malformed ELF program headers")
            bf.seek(e_phoff)
            ph_bytes = bf.read(e_phnum * e_phentsize)
            for idx in range(e_phnum):
                p_type = _struct.unpack_from("<I", ph_bytes, idx * e_phentsize)[0]
                if p_type == 3:
                    fail(f"{fname}: found PT_INTERP (dynamically linked; expected static CGO_ENABLED=0 ELF)")
                if p_type == 2:
                    fail(f"{fname}: found PT_DYNAMIC (dynamically linked; expected static CGO_ENABLED=0 ELF)")
        elif eos == "darwin":
            magic, cputype = _struct.unpack_from("<II", head, 0)
            if magic != 0xfeedfacf:
                fail(f"{fname}: expected 64-bit Mach-O magic, got 0x{magic:08x}")
            exp_cpu = {"arm64": 0x0100000c, "amd64": 0x01000007}.get(earch)
            if exp_cpu is None or cputype != exp_cpu:
                fail(f"{fname}: Mach-O cputype=0x{cputype:08x} does not match expected {earch}")
        else:
            fail(f"{fname}: unsupported OS {eos!r}")

# 3. Pre-extraction safe tarball inspection + safe regular-file-only extraction.
tgz_path = os.path.join(bdir, kv["sdk_tarball"])
expected_prefix = f"octoii-net-{kv['version']}/"
seen_members = set()
extracted_rel = []

try:
    with tarfile.open(tgz_path, "r:gz") as tf:
        members = tf.getmembers()
        if not members:
            fail("SDK tarball is empty")
        # First pass: validate EVERY member BEFORE writing anything to disk.
        for m in members:
            name = m.name
            if not m.isreg():
                fail(f"disallowed non-regular tar member (type={m.type!r}): {name!r}")
            if name.startswith("/") or "\\" in name:
                fail(f"absolute or backslash tar path: {name!r}")
            parts = name.split("/")
            if any(p in ("", ".", "..") for p in parts):
                fail(f"illegal tar path component: {name!r}")
            if not name.startswith(expected_prefix):
                fail(f"tar member outside expected single root {expected_prefix!r}: {name!r}")
            rel = name[len(expected_prefix):]
            if rel in seen_members:
                fail(f"duplicate tar member: {rel!r}")
            seen_members.add(rel)

        # Second pass: safely write validated regular files to extract_root.
        os.makedirs(extract_root, exist_ok=True)
        for m in members:
            rel = m.name[len(expected_prefix):]
            dst = os.path.join(extract_root, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            src_f = tf.extractfile(m)
            if src_f is None:
                fail(f"unable to read regular tar member: {rel}")
            with src_f, open(dst, "wb") as out_f:
                out_f.write(src_f.read())
            extracted_rel.append(rel)
except tarfile.TarError as e:
    fail(f"corrupted or invalid tar.gz archive: {e}")
except EOFError as e:
    fail(f"truncated gzip archive: {e}")

extracted_rel.sort()
if extracted_rel != manifest_files:
    fail(f"extracted tarball file list differs from manifest sdk_files")

with open(actual_files_txt, "w", encoding="utf-8") as f:
    for rel in extracted_rel:
        f.write(rel + "\n")

# 4. Cross-check version & minimum_zig_version inside the extracted build.zig.zon!
zon_path = os.path.join(extract_root, "build.zig.zon")
with open(zon_path, "r", encoding="utf-8") as f:
    zon_text = f.read()
m_ver = re.search(r'^\s*\.version\s*=\s*"([^"]+)"', zon_text, re.M)
m_zig = re.search(r'^\s*\.minimum_zig_version\s*=\s*"([^"]+)"', zon_text, re.M)
if not m_ver or not m_zig:
    fail("extracted build.zig.zon missing .version or .minimum_zig_version")
if m_ver.group(1) != kv["version"]:
    fail(f"version mismatch: manifest={kv['version']} vs build.zig.zon={m_ver.group(1)}")
if m_zig.group(1) != kv["zig_min_version"]:
    fail(f"zig_min_version mismatch: manifest={kv['zig_min_version']} vs build.zig.zon={m_zig.group(1)}")
PY

    local m_sdk m_zig_hash actual_zig_hash
    m_sdk="$(awk -F= '$1=="sdk_tarball"{print $2; exit}' "$bdir/manifest.txt")"
    m_zig_hash="$(awk -F= '$1=="sdk_zig_hash"{print $2; exit}' "$bdir/manifest.txt")"
    actual_zig_hash="$(zig fetch "$bdir/$m_sdk")" || return 1
    if [[ "$actual_zig_hash" != "$m_zig_hash" ]]; then
        echo "VERIFY FAIL: zig fetch hash mismatch ($actual_zig_hash != $m_zig_hash)" >&2
        return 1
    fi

    verify_sdk_tree_hygiene "$actual_files_txt" "$extract_root"
)

if [[ -n "$VERIFY_BUNDLE" ]]; then
    BUNDLE_PHYS="$(cd -P "$VERIFY_BUNDLE" && pwd -P)"
    EXPECTED_COMMIT=""
    if [[ "$REF_EXPLICIT" == "true" ]]; then
        EXPECTED_COMMIT="$(git -C "$REPO_ROOT" rev-parse --verify "${REF}^{commit}")"
    fi
    verify_release_bundle "$BUNDLE_PHYS" "$EXPECTED_COMMIT"
    if [[ "$SMOKE_MATCHING_RELAY" == "true" ]]; then
        M_RELAY_INC="$(awk -F= '$1=="relay_included"{print $2; exit}' "$BUNDLE_PHYS/manifest.txt")"
        if [[ "$M_RELAY_INC" != "true" ]]; then
            echo "VERIFY FAIL: --smoke-matching-relay requested but bundle has relay_included=$M_RELAY_INC" >&2
            exit 1
        fi
        HOST_PAIR="$(detect_host_goos_goarch)"
        HOST_OS="${HOST_PAIR%-*}"
        HOST_ARCH="${HOST_PAIR#*-}"
        MATCHING_BIN=""
        case "$HOST_PAIR" in
            linux-amd64) MATCHING_BIN="$(awk -F= '$1=="relay_linux_amd64_binary"{print $2; exit}' "$BUNDLE_PHYS/manifest.txt")" ;;
            linux-arm64) MATCHING_BIN="$(awk -F= '$1=="relay_linux_arm64_binary"{print $2; exit}' "$BUNDLE_PHYS/manifest.txt")" ;;
            darwin-arm64|darwin-amd64)
                CAND="$(awk -F= '$1=="relay_binary"{print $2; exit}' "$BUNDLE_PHYS/manifest.txt")"
                if [[ "$CAND" == *"-${HOST_PAIR}" ]]; then
                    MATCHING_BIN="$CAND"
                fi
                ;;
        esac
        if [[ -z "$MATCHING_BIN" || ! -x "$BUNDLE_PHYS/$MATCHING_BIN" ]]; then
            echo "VERIFY FAIL: no matching packaged octoii-relay binary for host ${HOST_PAIR} in $VERIFY_BUNDLE" >&2
            exit 1
        fi
        verify_relay_binary_format "$BUNDLE_PHYS/$MATCHING_BIN" "$HOST_OS" "$HOST_ARCH"
        SMOKE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5d-smoke.XXXXXX")"
        trap 'rm -rf "$SMOKE_TMP"' EXIT
        smoke_test_relay_binary "$BUNDLE_PHYS/$MATCHING_BIN" "$SMOKE_TMP"
        echo "PASS: verified existing release bundle and executed native ${HOST_PAIR} Relay smoke ($MATCHING_BIN: TLS1.3+mTLS+allow+managed-host+SIGINT/SIGTERM) at $VERIFY_BUNDLE${EXPECTED_COMMIT:+ (commit=$EXPECTED_COMMIT)}"
    else
        echo "PASS: verified existing release bundle at $VERIFY_BUNDLE${EXPECTED_COMMIT:+ (commit=$EXPECTED_COMMIT)}"
    fi
    exit 0
fi

# ---------------------------------------------------------------------------
# Resolve explicit commit & safely prepare output directory
# ---------------------------------------------------------------------------
COMMIT_SHA="$(git -C "$REPO_ROOT" rev-parse --verify "${REF}^{commit}")"
SHORT_SHA="$(git -C "$REPO_ROOT" rev-parse --short=7 "$COMMIT_SHA")"
COMMIT_EPOCH="$(git -C "$REPO_ROOT" show -s --format=%ct "$COMMIT_SHA")"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5d-work.XXXXXX")"
WORK_DIR_PHYS="$(cd -P "$WORK_DIR" && pwd -P)"

if [[ -z "$OUT_DIR" ]]; then
    OUT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5d-dist.XXXXXX")"
else
    if [[ -e "$OUT_DIR" ]]; then
        if [[ ! -d "$OUT_DIR" ]]; then
            echo "ERROR: --out path exists and is not a directory: $OUT_DIR" >&2
            rm -rf "$WORK_DIR_PHYS"
            exit 2
        fi
        if [[ -n "$(ls -A "$OUT_DIR")" ]]; then
            echo "ERROR: --out directory must be empty to prevent overwriting unrelated files or mixing stale artifacts: $OUT_DIR" >&2
            rm -rf "$WORK_DIR_PHYS"
            exit 2
        fi
    else
        mkdir -p "$OUT_DIR"
    fi
fi
OUT_DIR_PHYS="$(cd -P "$OUT_DIR" && pwd -P)"

case "$OUT_DIR_PHYS" in
    "$REPO_ROOT_PHYS"|"$REPO_ROOT_PHYS"/*)
        echo "ERROR: --out directory must be outside the repository checkout ($REPO_ROOT_PHYS)" >&2
        rm -rf "$WORK_DIR_PHYS"
        exit 2
        ;;
esac

if [[ -n "$OPENSSL_PREFIX" ]]; then
    OPENSSL_PREFIX="$(cd -P "$OPENSSL_PREFIX" && pwd -P)"
fi
if [[ -n "$LIBJUICE_PREFIX" ]]; then
    LIBJUICE_PREFIX="$(cd -P "$LIBJUICE_PREFIX" && pwd -P)"
fi

cleanup() {
    rm -rf "$WORK_DIR_PHYS"
    if [[ "$KEEP_OUT" != "true" ]]; then
        rm -rf "$OUT_DIR_PHYS"
    fi
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# 1. Verify single-source version & dependency pins against committed metadata
# ---------------------------------------------------------------------------
ZON_CONTENT="$(git -C "$REPO_ROOT" show "${COMMIT_SHA}:build.zig.zon")"
VERSION="$(printf '%s\n' "$ZON_CONTENT" | sed -n 's/^[[:space:]]*\.version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
ZON_MIN_ZIG="$(printf '%s\n' "$ZON_CONTENT" | sed -n 's/^[[:space:]]*\.minimum_zig_version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
RELAY_GOMOD="$(git -C "$REPO_ROOT" show "${COMMIT_SHA}:relay/go.mod")"
RELAY_GO_VER="$(printf '%s\n' "$RELAY_GOMOD" | awk '$1=="go"{print $2; exit}')"

if [[ -z "$VERSION" || -z "$ZON_MIN_ZIG" || -z "$RELAY_GO_VER" ]]; then
    echo "ERROR: failed to parse version metadata from $COMMIT_SHA" >&2
    exit 1
fi
if [[ "$ZON_MIN_ZIG" != "$ZIG_MIN_VERSION" ]]; then
    echo "ERROR: pin drift: build.zig.zon minimum_zig_version=$ZON_MIN_ZIG != deps.env ZIG_MIN_VERSION=$ZIG_MIN_VERSION" >&2
    exit 1
fi
if [[ "$RELAY_GO_VER" != "$GO_MIN_VERSION" ]]; then
    echo "ERROR: pin drift: relay/go.mod go=$RELAY_GO_VER != deps.env GO_MIN_VERSION=$GO_MIN_VERSION" >&2
    exit 1
fi

HOST_OPENSSL_INFO="host-auto"
if [[ -n "$OPENSSL_PREFIX" ]]; then
    if [[ -x "$OPENSSL_PREFIX/bin/openssl" ]]; then
        HOST_OPENSSL_INFO="explicit-prefix($("$OPENSSL_PREFIX/bin/openssl" version 2>/dev/null | head -n 1))"
    else
        HOST_OPENSSL_INFO="explicit-prefix"
    fi
elif [[ -x "/opt/homebrew/opt/openssl@3/bin/openssl" ]]; then
    HOST_OPENSSL_INFO="homebrew-auto($(/opt/homebrew/opt/openssl@3/bin/openssl version 2>/dev/null | head -n 1))"
elif command -v openssl >/dev/null 2>&1; then
    HOST_OPENSSL_INFO="system-auto($(openssl version 2>/dev/null | head -n 1))"
fi
CONSUMER_LIBJUICE_MODE="disabled"
if [[ -n "$LIBJUICE_PREFIX" ]]; then
    CONSUMER_LIBJUICE_MODE="explicit-prefix"
fi

echo "=== Stage 5D Local Release Rehearsal ==="
echo "commit=$COMMIT_SHA ($SHORT_SHA) epoch=$COMMIT_EPOCH version=$VERSION"
echo "toolchains: zig=$(zig version) (min=$ZIG_MIN_VERSION, tested=$ZIG_TESTED_VERSION), go=$(go version | awk '{print $3}') (min=$GO_MIN_VERSION)"
echo "pinned source deps (deps.env): openssl=${OPENSSL_VERSION} (sha256=${OPENSSL_SHA256:0:16}...), libjuice=${LIBJUICE_VERSION} (sha256=${LIBJUICE_SHA256:0:16}...)"
echo "actual host consumer deps: openssl=${HOST_OPENSSL_INFO}, libjuice=${CONSUMER_LIBJUICE_MODE}"

# ---------------------------------------------------------------------------
# Deterministic SDK source package builder from committed git archive
# ---------------------------------------------------------------------------
build_sdk_package() {
    local build_dir="$1"
    local out_tgz="$2"
    local out_hash_file="$3"
    local out_list_file="$4"
    local pkg_prefix="octoii-net-${VERSION}"

    mkdir -p "$build_dir/stage" "$build_dir/pkg"

    git -C "$REPO_ROOT" archive --format=tar --prefix=octoii-net/ "$COMMIT_SHA" | gzip -n > "$build_dir/commit-raw.tar.gz"

    local fetch_out
    fetch_out="$(zig fetch --debug-hash "$build_dir/commit-raw.tar.gz" 2>&1)"
    local zig_hash
    zig_hash="$(printf '%s\n' "$fetch_out" | tail -n 1)"
    printf '%s\n' "$fetch_out" | awk '/^file: [0-9a-f]+: / {sub(/^file: [0-9a-f]+: /, ""); print}' | LC_ALL=C sort > "$out_list_file"

    if [[ -z "$zig_hash" || ! -s "$out_list_file" ]]; then
        echo "ERROR: zig fetch --debug-hash returned empty hash or file list" >&2
        printf '%s\n' "$fetch_out" >&2
        return 1
    fi

    tar -xzf "$build_dir/commit-raw.tar.gz" -C "$build_dir/stage"
    while IFS= read -r rel; do
        [[ -n "$rel" ]] || continue
        mkdir -p "$build_dir/pkg/$(dirname "$rel")"
        cp "$build_dir/stage/octoii-net/$rel" "$build_dir/pkg/$rel"
    done < "$out_list_file"

    verify_sdk_tree_hygiene "$out_list_file" "$build_dir/pkg"

    python3 - "$build_dir/pkg" "$out_list_file" "$pkg_prefix" "$COMMIT_EPOCH" "$out_tgz" <<'PY'
import gzip, os, stat, sys, tarfile

pkg_dir, list_path, prefix, epoch_str, out_tgz = sys.argv[1:6]
epoch = int(epoch_str)

with open(list_path, "r", encoding="utf-8") as f:
    rel_files = sorted(line.strip() for line in f if line.strip())

with open(out_tgz, "wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for rel in rel_files:
                full = os.path.join(pkg_dir, rel)
                st = os.lstat(full)
                if not stat.S_ISREG(st.st_mode):
                    sys.stderr.write(f"ERROR: non-regular file in SDK package: {rel}\n")
                    sys.exit(1)
                ti = tarfile.TarInfo(name=f"{prefix}/{rel}")
                ti.size = st.st_size
                ti.mtime = epoch
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                ti.mode = 0o755 if (st.st_mode & 0o111) else 0o644
                with open(full, "rb") as rf:
                    tf.addfile(ti, rf)
PY

    local final_hash
    final_hash="$(zig fetch "$out_tgz")"
    if [[ "$final_hash" != "$zig_hash" ]]; then
        echo "ERROR: final SDK tarball Zig hash mismatch ($final_hash != $zig_hash)" >&2
        return 1
    fi
    printf '%s\n' "$final_hash" > "$out_hash_file"
}

# ---------------------------------------------------------------------------
# 2. Run TWO independent SDK package builds and assert bit-for-bit reproducibility
# ---------------------------------------------------------------------------
SDK_NAME="octoii-net-${VERSION}-${SHORT_SHA}-sdk.tar.gz"
echo "==> Building Zig SDK source package independently twice (reproducibility check)..."
build_sdk_package "$WORK_DIR_PHYS/sdk_b1" "$WORK_DIR_PHYS/sdk_b1/$SDK_NAME" "$WORK_DIR_PHYS/sdk_b1/zig.hash" "$WORK_DIR_PHYS/sdk_b1/files.txt"
build_sdk_package "$WORK_DIR_PHYS/sdk_b2" "$WORK_DIR_PHYS/sdk_b2/$SDK_NAME" "$WORK_DIR_PHYS/sdk_b2/zig.hash" "$WORK_DIR_PHYS/sdk_b2/files.txt"

SDK_HASH_1="$(cat "$WORK_DIR_PHYS/sdk_b1/zig.hash")"
SDK_HASH_2="$(cat "$WORK_DIR_PHYS/sdk_b2/zig.hash")"
SDK_SHA_1="$(sha256_file "$WORK_DIR_PHYS/sdk_b1/$SDK_NAME")"
SDK_SHA_2="$(sha256_file "$WORK_DIR_PHYS/sdk_b2/$SDK_NAME")"

if ! diff -u "$WORK_DIR_PHYS/sdk_b1/files.txt" "$WORK_DIR_PHYS/sdk_b2/files.txt"; then
    echo "ERROR: SDK package file list differed between independent builds" >&2
    exit 1
fi
if [[ "$SDK_HASH_1" != "$SDK_HASH_2" ]]; then
    echo "ERROR: SDK Zig package hash differed ($SDK_HASH_1 != $SDK_HASH_2)" >&2
    exit 1
fi
if [[ "$SDK_SHA_1" != "$SDK_SHA_2" ]]; then
    echo "ERROR: SDK tarball SHA-256 differed between independent builds ($SDK_SHA_1 != $SDK_SHA_2)" >&2
    exit 1
fi

SDK_FILE_COUNT="$(wc -l < "$WORK_DIR_PHYS/sdk_b1/files.txt" | tr -d ' ')"
cp "$WORK_DIR_PHYS/sdk_b1/$SDK_NAME" "$OUT_DIR_PHYS/$SDK_NAME"
echo "[ok] Zig SDK source package reproducible (2x exact SHA-256 match): $SDK_NAME"
echo "     files=$SDK_FILE_COUNT zig_hash=$SDK_HASH_1 sha256=$SDK_SHA_1"

# ---------------------------------------------------------------------------
# 3. Standalone Go Relay: verify, test, 2x strict reproducibility (Linux amd64/arm64 + native)
#    & native-architecture TLS 1.3 + auth + managed-host + SIGINT/SIGTERM smoke test
# ---------------------------------------------------------------------------
RELAY_INCLUDED="false"
RELAY_NAME="SKIPPED"
RELAY_SHA_1="SKIPPED"
RELAY_LINUX_AMD64_NAME="SKIPPED"
RELAY_LINUX_AMD64_SHA="SKIPPED"
RELAY_LINUX_AMD64_SMOKE="SKIPPED"
RELAY_LINUX_ARM64_NAME="SKIPPED"
RELAY_LINUX_ARM64_SHA="SKIPPED"
RELAY_LINUX_ARM64_SMOKE="SKIPPED"
RELAY_REPRO="SKIPPED"

build_relay_target_2x() {
    local target_os="$1"
    local target_arch="$2"
    local out_name="$3"
    (
        cd "$WORK_DIR_PHYS/relay_b1/relay"
        CGO_ENABLED=0 GOOS="$target_os" GOARCH="$target_arch" go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$WORK_DIR_PHYS/relay_b1/$out_name" ./cmd/octoii-relay
    )
    (
        cd "$WORK_DIR_PHYS/relay_b2/relay"
        CGO_ENABLED=0 GOOS="$target_os" GOARCH="$target_arch" go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$WORK_DIR_PHYS/relay_b2/$out_name" ./cmd/octoii-relay
    )
    compare_relay_builds "$WORK_DIR_PHYS/relay_b1/$out_name" "$WORK_DIR_PHYS/relay_b2/$out_name" "${target_os}/${target_arch}"
    verify_relay_binary_format "$WORK_DIR_PHYS/relay_b1/$out_name" "$target_os" "$target_arch"
    cp "$WORK_DIR_PHYS/relay_b1/$out_name" "$OUT_DIR_PHYS/$out_name"
}

if [[ "$SKIP_RELAY" != "true" ]]; then
    RELAY_INCLUDED="true"
    HOST_GOOS="$(go env GOOS)"
    HOST_GOARCH="$(go env GOARCH)"
    RELAY_NAME="octoii-relay-${VERSION}-${SHORT_SHA}-${HOST_GOOS}-${HOST_GOARCH}"
    RELAY_LINUX_AMD64_NAME="octoii-relay-${VERSION}-${SHORT_SHA}-linux-amd64"
    RELAY_LINUX_ARM64_NAME="octoii-relay-${VERSION}-${SHORT_SHA}-linux-arm64"

    echo "==> Building & testing standalone Go Relay independently twice (linux/amd64, linux/arm64, and native ${HOST_GOOS}/${HOST_GOARCH})..."
    mkdir -p "$WORK_DIR_PHYS/relay_b1" "$WORK_DIR_PHYS/relay_b2"
    git -C "$REPO_ROOT" archive "$COMMIT_SHA" relay | tar -x -C "$WORK_DIR_PHYS/relay_b1"
    git -C "$REPO_ROOT" archive "$COMMIT_SHA" relay | tar -x -C "$WORK_DIR_PHYS/relay_b2"

    (
        cd "$WORK_DIR_PHYS/relay_b1/relay"
        go mod verify
        go vet ./...
        go test -race -count=1 ./...
    )

    build_relay_target_2x "linux" "amd64" "$RELAY_LINUX_AMD64_NAME"
    RELAY_LINUX_AMD64_SHA="$(sha256_file "$OUT_DIR_PHYS/$RELAY_LINUX_AMD64_NAME")"

    build_relay_target_2x "linux" "arm64" "$RELAY_LINUX_ARM64_NAME"
    RELAY_LINUX_ARM64_SHA="$(sha256_file "$OUT_DIR_PHYS/$RELAY_LINUX_ARM64_NAME")"

    if [[ "$RELAY_LINUX_AMD64_SHA" == "$RELAY_LINUX_ARM64_SHA" ]]; then
        echo "ERROR: linux-amd64 and linux-arm64 Relay binaries unexpectedly produced identical SHA-256" >&2
        exit 1
    fi

    if [[ "$HOST_GOOS" == "linux" && "$HOST_GOARCH" == "amd64" ]]; then
        RELAY_SHA_1="$RELAY_LINUX_AMD64_SHA"
        RELAY_LINUX_AMD64_SMOKE="NATIVE_VERIFIED"
        RELAY_LINUX_ARM64_SMOKE="CROSS_COMPILED_ONLY"
    elif [[ "$HOST_GOOS" == "linux" && "$HOST_GOARCH" == "arm64" ]]; then
        RELAY_SHA_1="$RELAY_LINUX_ARM64_SHA"
        RELAY_LINUX_AMD64_SMOKE="CROSS_COMPILED_ONLY"
        RELAY_LINUX_ARM64_SMOKE="NATIVE_VERIFIED"
    else
        build_relay_target_2x "$HOST_GOOS" "$HOST_GOARCH" "$RELAY_NAME"
        RELAY_SHA_1="$(sha256_file "$OUT_DIR_PHYS/$RELAY_NAME")"
        RELAY_LINUX_AMD64_SMOKE="CROSS_COMPILED_ONLY"
        RELAY_LINUX_ARM64_SMOKE="CROSS_COMPILED_ONLY"
    fi

    RELAY_REPRO="EXACT_MATCH"
    smoke_test_relay_binary "$OUT_DIR_PHYS/$RELAY_NAME" "$WORK_DIR_PHYS/relay_smoke"

    echo "[ok] Standalone Go Relay verified (go mod verify, go vet, go test -race, 2x repro=${RELAY_REPRO}, native ${HOST_GOOS}/${HOST_GOARCH} TLS1.3+mTLS+allow+managed-host+SIGINT/SIGTERM smoke):"
    echo "     native=${RELAY_NAME} sha256=${RELAY_SHA_1}"
    echo "     linux/amd64=${RELAY_LINUX_AMD64_NAME} sha256=${RELAY_LINUX_AMD64_SHA} smoke=${RELAY_LINUX_AMD64_SMOKE}"
    echo "     linux/arm64=${RELAY_LINUX_ARM64_NAME} sha256=${RELAY_LINUX_ARM64_SHA} smoke=${RELAY_LINUX_ARM64_SMOKE}"
fi

# ---------------------------------------------------------------------------
# The Worker is an independent source release. No Node installation, account
# access, dependencies or local configuration participate in packaging.
if [[ "$WITH_CLOUDFLARE" == true ]]; then
    WORKER_NAME="octoii-relay-${VERSION}-${SHORT_SHA}-cloudflare.tar.gz"
    for build in first second; do
        python3 - "$REPO_ROOT" "$COMMIT_SHA" "$COMMIT_EPOCH" "$WORK_DIR_PHYS/$build.tgz" "${WORKER_NAME%.tar.gz}" <<'PY'
import gzip, io, re, subprocess, sys, tarfile
repo, sha, epoch, output, prefix = sys.argv[1:]
def git(*args):
    return subprocess.check_output(["git", "-C", repo, *args])
base = "experiments/cloudflare/"
paths = ["LICENSE"]
for entry in git("ls-tree", "-r", sha, "--", base).decode().splitlines():
    info, path = entry.split("\t", 1)
    rel = path[len(base):]
    if rel == ".gitignore":
        continue
    if not info.startswith("100644 blob ") or not (rel in {"README.md", "package.json", "package-lock.json", "wrangler.jsonc"} or
            re.fullmatch(r"(?:src|test)/[a-zA-Z0-9_-]+(?:\.test)?\.m?js", rel)):
        sys.exit(f"Unexpected Worker release input: {path}")
    paths.append(path)
with open(output, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
    with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for path in sorted(paths):
            data = git("show", sha + ":" + path)
            name = path[len(base):] if path.startswith(base) else path
            member = tarfile.TarInfo(prefix + "/" + name)
            member.size, member.mode, member.mtime = len(data), 0o644, int(epoch)
            tf.addfile(member, io.BytesIO(data))
PY
    done
    cmp "$WORK_DIR_PHYS/first.tgz" "$WORK_DIR_PHYS/second.tgz"
    cp "$WORK_DIR_PHYS/first.tgz" "$OUT_DIR_PHYS/$WORKER_NAME"
    WORKER_SHA="$(sha256_file "$OUT_DIR_PHYS/$WORKER_NAME")"
    echo "[ok] Reproducible standalone Worker archive: $WORKER_NAME"
fi

# 4. Write manifest.txt and SHA256SUMS (covering ALL artifacts + manifest.txt)
# ---------------------------------------------------------------------------
{
    echo "commit=$COMMIT_SHA"
    echo "short_sha=$SHORT_SHA"
    echo "commit_epoch=$COMMIT_EPOCH"
    echo "version=$VERSION"
    echo "zig_min_version=$ZIG_MIN_VERSION"
    echo "zig_build_version=$(zig version)"
    echo "go_min_version=$GO_MIN_VERSION"
    echo "go_build_version=$(go version | awk '{print $3}')"
    echo "pinned_openssl_version=$OPENSSL_VERSION"
    echo "pinned_openssl_sha256=$OPENSSL_SHA256"
    echo "pinned_libjuice_version=$LIBJUICE_VERSION"
    echo "pinned_libjuice_sha256=$LIBJUICE_SHA256"
    echo "host_openssl_info=$HOST_OPENSSL_INFO"
    echo "consumer_libjuice_mode=$CONSUMER_LIBJUICE_MODE"
    if [[ "$WITH_CLOUDFLARE" == true ]]; then
        echo "worker_archive=$WORKER_NAME"
        echo "worker_sha256=$WORKER_SHA"
    fi
    echo "sdk_tarball=$SDK_NAME"
    echo "sdk_tarball_sha256=$SDK_SHA_1"
    echo "sdk_zig_hash=$SDK_HASH_1"
    echo "sdk_reproducible=EXACT_MATCH"
    echo "relay_included=$RELAY_INCLUDED"
    echo "relay_binary=$RELAY_NAME"
    echo "relay_binary_sha256=$RELAY_SHA_1"
    echo "relay_linux_amd64_binary=$RELAY_LINUX_AMD64_NAME"
    echo "relay_linux_amd64_sha256=$RELAY_LINUX_AMD64_SHA"
    echo "relay_linux_amd64_smoke=$RELAY_LINUX_AMD64_SMOKE"
    echo "relay_linux_arm64_binary=$RELAY_LINUX_ARM64_NAME"
    echo "relay_linux_arm64_sha256=$RELAY_LINUX_ARM64_SHA"
    echo "relay_linux_arm64_smoke=$RELAY_LINUX_ARM64_SMOKE"
    echo "relay_reproducible=$RELAY_REPRO"
    echo "--- sdk_files ---"
    cat "$WORK_DIR_PHYS/sdk_b1/files.txt"
} > "$OUT_DIR_PHYS/manifest.txt"

MANIFEST_SHA="$(sha256_file "$OUT_DIR_PHYS/manifest.txt")"
{
    if [[ "$WITH_CLOUDFLARE" == true ]]; then
        printf '%s  %s\n' "$WORKER_SHA" "$WORKER_NAME"
    fi
    printf '%s  %s\n' "$SDK_SHA_1" "$SDK_NAME"
    if [[ "$RELAY_INCLUDED" == "true" ]]; then
        if [[ "$RELAY_NAME" != "$RELAY_LINUX_AMD64_NAME" && "$RELAY_NAME" != "$RELAY_LINUX_ARM64_NAME" ]]; then
            printf '%s  %s\n' "$RELAY_SHA_1" "$RELAY_NAME"
        fi
        printf '%s  %s\n' "$RELAY_LINUX_AMD64_SHA" "$RELAY_LINUX_AMD64_NAME"
        printf '%s  %s\n' "$RELAY_LINUX_ARM64_SHA" "$RELAY_LINUX_ARM64_NAME"
    fi
    printf '%s  manifest.txt\n' "$MANIFEST_SHA"
} > "$OUT_DIR_PHYS/SHA256SUMS"

verify_release_bundle "$OUT_DIR_PHYS" "$COMMIT_SHA"
echo "[ok] Release bundle integrity verified (SHA256SUMS exact coverage + manifest.txt + ELF64 static/arch + zig fetch hash + safe tar + hygiene)"

# ---------------------------------------------------------------------------
# 5. Outside-repo consumer verification using ONLY the extracted SDK tarball
# ---------------------------------------------------------------------------
run_packaged_consumer() {
    local label="$1"
    local source_zig="$2"
    local opt_mode="$3"
    local expect_ice="$4"
    local cdir="$WORK_DIR_PHYS/consumer_${label}"

    mkdir -p "$cdir/pkg" "$cdir/app/src"
    tar -xzf "$OUT_DIR_PHYS/$SDK_NAME" --strip-components=1 -C "$cdir/pkg"
    cp "$source_zig" "$cdir/app/src/main.zig"

    cat > "$cdir/app/build.zig.zon" <<'EOF'
.{
    .name = .octoii_release_consumer,
    .version = "0.1.0",
    .fingerprint = 0xf0fbb771489a2f1b,
    .minimum_zig_version = "0.17.0",
    .dependencies = .{
        .octoii_net = .{ .path = "../pkg" },
    },
    .paths = .{ "build.zig", "build.zig.zon", "src" },
}
EOF

    local dep_args=".target = target, .optimize = optimize"
    if [[ -n "$OPENSSL_PREFIX" ]]; then
        dep_args="$dep_args, .@\"openssl-prefix\" = \"$OPENSSL_PREFIX\""
    fi
    if [[ "$STATIC_OPENSSL" == "true" ]]; then
        dep_args="$dep_args, .@\"static-openssl\" = true"
    fi
    if [[ "$expect_ice" == "true" ]]; then
        dep_args="$dep_args, .@\"libjuice-prefix\" = \"$LIBJUICE_PREFIX\""
    fi

    cat > "$cdir/app/build.zig" <<EOF
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const dep = b.dependency("octoii_net", .{ $dep_args });
    const opts = b.addOptions();
    opts.addOption(bool, "expect_ice", $expect_ice);

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "octoii_net", .module = dep.module("octoii_net") }},
    });
    mod.addOptions("build_options", opts);

    const exe = b.addExecutable(.{
        .name = "release-consumer",
        .root_module = mod,
    });
    b.installArtifact(exe);
}
EOF

    (
        cd "$cdir/app"
        zig build "-Doptimize=$opt_mode"
        ./zig-out/bin/release-consumer
    )
    echo "[ok] Outside-repo packaged SDK consumer verified: $label (optimize=$opt_mode, expect_ice=$expect_ice)"
}

echo "==> Verifying packaged SDK tarball outside repo (minimal + contract + single-loop host_loop)..."
run_packaged_consumer "minimal_default" "$REPO_ROOT_PHYS/experiments/consumer/minimal.zig" "ReleaseSafe" "false"
run_packaged_consumer "contract_default" "$REPO_ROOT_PHYS/experiments/consumer/contract.zig" "Debug" "false"
run_packaged_consumer "host_loop_default" "$REPO_ROOT_PHYS/experiments/consumer/host_loop.zig" "ReleaseSafe" "false"
if [[ -n "$LIBJUICE_PREFIX" ]]; then
    run_packaged_consumer "contract_ice" "$REPO_ROOT_PHYS/experiments/consumer/contract.zig" "ReleaseSafe" "true"
fi

# ---------------------------------------------------------------------------
# 6. Deterministic negative tests (corrupt tarball, manifest/SHA256SUMS tampering,
#    unsafe tar entries, ref mismatch, relay repro mismatch, non-empty --out, hygiene)
# ---------------------------------------------------------------------------
if [[ "$SKIP_NEGATIVES" != "true" ]]; then
    echo "==> Running negative release-integrity tests..."

    # Negative 1: Corrupt 1 byte in SDK tarball -> verifier MUST fail.
    NEG1="$WORK_DIR_PHYS/neg_corrupt"
    cp -R "$OUT_DIR_PHYS" "$NEG1"
    python3 - "$NEG1/$SDK_NAME" <<'PY'
import sys
p = sys.argv[1]
with open(p, "r+b") as f:
    f.seek(0, 2)
    sz = f.tell()
    f.seek(max(0, sz // 2))
    b = f.read(1)
    f.seek(max(0, sz // 2))
    f.write(bytes([b[0] ^ 0xff]))
PY
    if verify_release_bundle "$NEG1" 2>/dev/null; then
        echo "ERROR: Negative 1 (corrupt tarball) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 2a: Mutate ONLY manifest version=9.9.9 (WITHOUT updating SHA256SUMS) -> MUST fail.
    NEG2A="$WORK_DIR_PHYS/neg_ver_only"
    cp -R "$OUT_DIR_PHYS" "$NEG2A"
    sed 's/^version=.*/version=9.9.9/' "$NEG2A/manifest.txt" > "$NEG2A/manifest.tmp"
    mv "$NEG2A/manifest.tmp" "$NEG2A/manifest.txt"
    if verify_release_bundle "$NEG2A" 2>/dev/null; then
        echo "ERROR: Negative 2a (manifest version=9.9.9) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 2b: Mutate manifest version=9.9.9 AND recompute manifest SHA256SUMS -> MUST still fail on zon/filename/zig_hash!
    NEW_M_SHA="$(sha256_file "$NEG2A/manifest.txt")"
    sed "s/^[0-9a-f]*  manifest\.txt$/${NEW_M_SHA}  manifest.txt/" "$NEG2A/SHA256SUMS" > "$NEG2A/SHA256SUMS.tmp"
    mv "$NEG2A/SHA256SUMS.tmp" "$NEG2A/SHA256SUMS"
    if verify_release_bundle "$NEG2A" 2>/dev/null; then
        echo "ERROR: Negative 2b (manifest version=9.9.9 with recomputed SHA256SUMS) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 3: Delete Relay line from SHA256SUMS -> MUST fail on exact coverage check.
    if [[ "$RELAY_INCLUDED" == "true" ]]; then
        NEG3="$WORK_DIR_PHYS/neg_drop_relay_sum"
        cp -R "$OUT_DIR_PHYS" "$NEG3"
        grep -v "  ${RELAY_NAME}$" "$NEG3/SHA256SUMS" > "$NEG3/SHA256SUMS.tmp"
        mv "$NEG3/SHA256SUMS.tmp" "$NEG3/SHA256SUMS"
        if verify_release_bundle "$NEG3" 2>/dev/null; then
            echo "ERROR: Negative 3 (deleted Relay line in SHA256SUMS) unexpectedly passed!" >&2
            exit 1
        fi
    fi

    # Negative 4: Tampered Zig package hash in manifest.txt (even with recomputed SHA256SUMS) -> MUST fail.
    NEG4="$WORK_DIR_PHYS/neg_zig_hash"
    cp -R "$OUT_DIR_PHYS" "$NEG4"
    sed "s/^sdk_zig_hash=.*/sdk_zig_hash=octoii_net-${VERSION}-INVALIDHASH0000000000000000000000000000000000/" "$NEG4/manifest.txt" > "$NEG4/manifest.tmp"
    mv "$NEG4/manifest.tmp" "$NEG4/manifest.txt"
    NEW_M4_SHA="$(sha256_file "$NEG4/manifest.txt")"
    sed "s/^[0-9a-f]*  manifest\.txt$/${NEW_M4_SHA}  manifest.txt/" "$NEG4/SHA256SUMS" > "$NEG4/SHA256SUMS.tmp"
    mv "$NEG4/SHA256SUMS.tmp" "$NEG4/SHA256SUMS"
    if verify_release_bundle "$NEG4" 2>/dev/null; then
        echo "ERROR: Negative 4 (tampered manifest zig hash) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 5: Explicit --ref commit mismatch -> MUST fail.
    if verify_release_bundle "$OUT_DIR_PHYS" "0000000000000000000000000000000000000000" 2>/dev/null; then
        echo "ERROR: Negative 5 (expected commit mismatch) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 6: Unsafe tarballs (symlink member, extra root dir, ../ path traversal) with valid SHA256SUMS -> MUST fail before extraction.
    for kind in symlink extra_root traversal; do
        NEG6="$WORK_DIR_PHYS/neg_tar_${kind}"
        cp -R "$OUT_DIR_PHYS" "$NEG6"
        python3 - "$NEG6/$SDK_NAME" "$VERSION" "$kind" <<'PY'
import io, sys, tarfile
tgz, ver, kind = sys.argv[1:4]
with tarfile.open(tgz, "w:gz") as tf:
    if kind == "symlink":
        ti = tarfile.TarInfo(name=f"octoii-net-{ver}/src/evil")
        ti.type = tarfile.SYMTYPE
        ti.linkname = "/etc/passwd"
        tf.addfile(ti)
    elif kind == "extra_root":
        ti = tarfile.TarInfo(name="other-root/README.md")
        data = b"hi"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
    elif kind == "traversal":
        ti = tarfile.TarInfo(name=f"octoii-net-{ver}/../../escape.txt")
        data = b"bad"
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
PY
        BAD_SHA="$(sha256_file "$NEG6/$SDK_NAME")"
        sed "s/^sdk_tarball_sha256=.*/sdk_tarball_sha256=${BAD_SHA}/" "$NEG6/manifest.txt" > "$NEG6/manifest.tmp"
        mv "$NEG6/manifest.tmp" "$NEG6/manifest.txt"
        BAD_MSHA="$(sha256_file "$NEG6/manifest.txt")"
        sed -e "s/^[0-9a-f]*  ${SDK_NAME}$/${BAD_SHA}  ${SDK_NAME}/" -e "s/^[0-9a-f]*  manifest\.txt$/${BAD_MSHA}  manifest.txt/" "$NEG6/SHA256SUMS" > "$NEG6/SHA256SUMS.tmp"
        mv "$NEG6/SHA256SUMS.tmp" "$NEG6/SHA256SUMS"
        if verify_release_bundle "$NEG6" 2>/dev/null; then
            echo "ERROR: Negative 6 ($kind tarball) unexpectedly passed!" >&2
            exit 1
        fi
    done

    # Negative 7: Relay 2x reproducibility mismatch -> compare_relay_builds MUST fail non-zero.
    if [[ "$RELAY_INCLUDED" == "true" ]]; then
        NEG7_BIN="$WORK_DIR_PHYS/relay_mutated"
        cp "$WORK_DIR_PHYS/relay_b2/$RELAY_NAME" "$NEG7_BIN"
        python3 - "$NEG7_BIN" <<'PY'
import sys
with open(sys.argv[1], "r+b") as f:
    f.seek(0, 2)
    sz = f.tell()
    f.seek(sz - 1)
    b = f.read(1)
    f.seek(sz - 1)
    f.write(bytes([b[0] ^ 0x01]))
PY
        if compare_relay_builds "$WORK_DIR_PHYS/relay_b1/$RELAY_NAME" "$NEG7_BIN" 2>/dev/null; then
            echo "ERROR: Negative 7 (Relay reproducibility mismatch) unexpectedly passed!" >&2
            exit 1
        fi
    fi

    # Negative 8: Non-empty --out directory rejected non-zero without touching existing file.
    NEG8_DIR="$WORK_DIR_PHYS/neg_nonempty_out"
    mkdir -p "$NEG8_DIR"
    echo "sentinel" > "$NEG8_DIR/existing.txt"
    if bash "$SCRIPT_DIR/rehearsal.sh" --out "$NEG8_DIR" >/dev/null 2>&1; then
        echo "ERROR: Negative 8 (non-empty --out dir) unexpectedly passed!" >&2
        exit 1
    fi
    if [[ "$(cat "$NEG8_DIR/existing.txt")" != "sentinel" ]]; then
        echo "ERROR: Negative 8 modified existing file in --out dir!" >&2
        exit 1
    fi

    # Negative 9a-9d: Hygiene checks (experiments/, private key, host path leak, missing required RFC doc).
    NEG9="$WORK_DIR_PHYS/neg_hygiene"
    mkdir -p "$NEG9/pkg"
    tar -xzf "$OUT_DIR_PHYS/$SDK_NAME" --strip-components=1 -C "$NEG9/pkg"
    cp "$WORK_DIR_PHYS/sdk_b1/files.txt" "$NEG9/files_exp.txt"
    mkdir -p "$NEG9/pkg/experiments"
    echo "leak" > "$NEG9/pkg/experiments/leak.zig"
    echo "experiments/leak.zig" >> "$NEG9/files_exp.txt"
    if verify_sdk_tree_hygiene "$NEG9/files_exp.txt" "$NEG9/pkg" 2>/dev/null; then
        echo "ERROR: Negative 9a (experiments/ inclusion) unexpectedly passed!" >&2
        exit 1
    fi

    rm -rf "$NEG9/pkg/experiments"
    cp "$WORK_DIR_PHYS/sdk_b1/files.txt" "$NEG9/files_key.txt"
    printf -- '-----BEGIN PRIVATE KEY-----\nfake\n' > "$NEG9/pkg/src/leaked.key"
    echo "src/leaked.key" >> "$NEG9/files_key.txt"
    if verify_sdk_tree_hygiene "$NEG9/files_key.txt" "$NEG9/pkg" 2>/dev/null; then
        echo "ERROR: Negative 9b (private key file) unexpectedly passed!" >&2
        exit 1
    fi
    rm -f "$NEG9/pkg/src/leaked.key"

    cp "$WORK_DIR_PHYS/sdk_b1/files.txt" "$NEG9/files_path.txt"
    echo "// /Users/buildhost/secret/openssl" >> "$NEG9/pkg/src/root.zig"
    if verify_sdk_tree_hygiene "$NEG9/files_path.txt" "$NEG9/pkg" 2>/dev/null; then
        echo "ERROR: Negative 9c (host path leak) unexpectedly passed!" >&2
        exit 1
    fi

    grep -vx 'rfcs/0003-zig-sdk-contract.md' "$WORK_DIR_PHYS/sdk_b1/files.txt" > "$NEG9/files_nodoc.txt"
    if verify_sdk_tree_hygiene "$NEG9/files_nodoc.txt" "$NEG9/pkg" 2>/dev/null; then
        echo "ERROR: Negative 9d (missing rfcs/0003-zig-sdk-contract.md) unexpectedly passed!" >&2
        exit 1
    fi

    # Negative 10a-10e: Dual-arch Linux Relay ELF/static/checksum/manifest integrity negatives.
    if [[ "$RELAY_INCLUDED" == "true" ]]; then
        # 10a: Corrupt 1 byte in linux-amd64 Relay binary -> MUST fail SHA256SUMS check.
        NEG10A="$WORK_DIR_PHYS/neg10a_corrupt_amd64"
        cp -R "$OUT_DIR_PHYS" "$NEG10A"
        python3 - "$NEG10A/$RELAY_LINUX_AMD64_NAME" <<'PY'
import sys
with open(sys.argv[1], "r+b") as f:
    f.seek(0, 2)
    sz = f.tell()
    f.seek(max(0, sz // 2))
    b = f.read(1)
    f.seek(max(0, sz // 2))
    f.write(bytes([b[0] ^ 0xff]))
PY
        if verify_release_bundle "$NEG10A" 2>/dev/null; then
            echo "ERROR: Negative 10a (corrupt linux-amd64 Relay binary) unexpectedly passed!" >&2
            exit 1
        fi

        # 10b: Wrong-architecture ELF (copy linux-amd64 into linux-arm64 slot with recomputed manifest + SHA256SUMS) -> MUST fail ELF e_machine check!
        NEG10B="$WORK_DIR_PHYS/neg10b_wrong_arch"
        cp -R "$OUT_DIR_PHYS" "$NEG10B"
        cp "$NEG10B/$RELAY_LINUX_AMD64_NAME" "$NEG10B/$RELAY_LINUX_ARM64_NAME"
        # Mutate last byte slightly so SHA differs from amd64 (exercising e_machine check directly, not only duplicate-SHA check!)
        python3 - "$NEG10B/$RELAY_LINUX_ARM64_NAME" <<'PY'
import sys
with open(sys.argv[1], "ab") as f:
    f.write(b"\x00")
PY
        SWAP_SHA="$(sha256_file "$NEG10B/$RELAY_LINUX_ARM64_NAME")"
        python3 - "$NEG10B" "$RELAY_LINUX_ARM64_NAME" "$SWAP_SHA" <<'PY'
import hashlib, os, sys
bdir, target_name, new_sha = sys.argv[1:4]
mpath = os.path.join(bdir, "manifest.txt")
lines = open(mpath, "r", encoding="utf-8").read().splitlines()
out = []
for l in lines:
    if l.startswith("relay_linux_arm64_sha256="):
        out.append(f"relay_linux_arm64_sha256={new_sha}")
    elif l.startswith("relay_binary_sha256=") and any(x == f"relay_binary={target_name}" for x in lines):
        out.append(f"relay_binary_sha256={new_sha}")
    else:
        out.append(l)
open(mpath, "w", encoding="utf-8").write("\n".join(out) + "\n")
msha = hashlib.sha256(open(mpath, "rb").read()).hexdigest()
spath = os.path.join(bdir, "SHA256SUMS")
slines = open(spath, "r", encoding="utf-8").read().splitlines()
sout = []
for l in slines:
    _, fn = l.split("  ", 1)
    if fn == target_name:
        sout.append(f"{new_sha}  {fn}")
    elif fn == "manifest.txt":
        sout.append(f"{msha}  {fn}")
    else:
        sout.append(l)
open(spath, "w", encoding="utf-8").write("\n".join(sout) + "\n")
PY
        if verify_release_bundle "$NEG10B" 2>/dev/null; then
            echo "ERROR: Negative 10b (x86_64 ELF in linux-arm64 slot) unexpectedly passed!" >&2
            exit 1
        fi

        # 10c: Dynamically linked ELF (synthetic ELF64 EM_X86_64 with PT_INTERP, recomputed manifest + SHA256SUMS) -> MUST fail static CGO=0 check!
        NEG10C="$WORK_DIR_PHYS/neg10c_dynamic_elf"
        cp -R "$OUT_DIR_PHYS" "$NEG10C"
        python3 - "$NEG10C/$RELAY_LINUX_AMD64_NAME" <<'PY'
import os, struct, sys
p = sys.argv[1]
ehdr = bytearray(64)
ehdr[0:4] = b"\x7fELF"
ehdr[4] = 2  # ELFCLASS64
ehdr[5] = 1  # ELFDATA2LSB
ehdr[6] = 1  # EV_CURRENT
struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
phdr = bytearray(56)
struct.pack_into("<I", phdr, 0, 3)  # PT_INTERP
with open(p, "wb") as f:
    f.write(ehdr + phdr)
os.chmod(p, 0o755)
PY
        DYN_SHA="$(sha256_file "$NEG10C/$RELAY_LINUX_AMD64_NAME")"
        python3 - "$NEG10C" "$RELAY_LINUX_AMD64_NAME" "$DYN_SHA" <<'PY'
import hashlib, os, sys
bdir, target_name, new_sha = sys.argv[1:4]
mpath = os.path.join(bdir, "manifest.txt")
lines = open(mpath, "r", encoding="utf-8").read().splitlines()
out = []
for l in lines:
    if l.startswith("relay_linux_amd64_sha256="):
        out.append(f"relay_linux_amd64_sha256={new_sha}")
    elif l.startswith("relay_binary_sha256=") and any(x == f"relay_binary={target_name}" for x in lines):
        out.append(f"relay_binary_sha256={new_sha}")
    else:
        out.append(l)
open(mpath, "w", encoding="utf-8").write("\n".join(out) + "\n")
msha = hashlib.sha256(open(mpath, "rb").read()).hexdigest()
spath = os.path.join(bdir, "SHA256SUMS")
slines = open(spath, "r", encoding="utf-8").read().splitlines()
sout = []
for l in slines:
    _, fn = l.split("  ", 1)
    if fn == target_name:
        sout.append(f"{new_sha}  {fn}")
    elif fn == "manifest.txt":
        sout.append(f"{msha}  {fn}")
    else:
        sout.append(l)
open(spath, "w", encoding="utf-8").write("\n".join(sout) + "\n")
PY
        if verify_release_bundle "$NEG10C" 2>/dev/null; then
            echo "ERROR: Negative 10c (dynamic ELF with PT_INTERP) unexpectedly passed!" >&2
            exit 1
        fi

        # 10d: Delete linux-arm64 line from SHA256SUMS -> MUST fail exact coverage check.
        NEG10D="$WORK_DIR_PHYS/neg10d_drop_arm64"
        cp -R "$OUT_DIR_PHYS" "$NEG10D"
        grep -v "  ${RELAY_LINUX_ARM64_NAME}$" "$NEG10D/SHA256SUMS" > "$NEG10D/SHA256SUMS.tmp"
        mv "$NEG10D/SHA256SUMS.tmp" "$NEG10D/SHA256SUMS"
        if verify_release_bundle "$NEG10D" 2>/dev/null; then
            echo "ERROR: Negative 10d (dropped linux-arm64 SHA256SUMS line) unexpectedly passed!" >&2
            exit 1
        fi

        # 10e: Invalid smoke status in manifest.txt (even with recomputed SHA256SUMS) -> MUST fail schema check.
        NEG10E="$WORK_DIR_PHYS/neg10e_bad_smoke"
        cp -R "$OUT_DIR_PHYS" "$NEG10E"
        sed 's/^relay_linux_amd64_smoke=.*/relay_linux_amd64_smoke=BOGUS/' "$NEG10E/manifest.txt" > "$NEG10E/manifest.tmp"
        mv "$NEG10E/manifest.tmp" "$NEG10E/manifest.txt"
        M10E_SHA="$(sha256_file "$NEG10E/manifest.txt")"
        sed "s/^[0-9a-f]*  manifest\.txt$/${M10E_SHA}  manifest.txt/" "$NEG10E/SHA256SUMS" > "$NEG10E/SHA256SUMS.tmp"
        mv "$NEG10E/SHA256SUMS.tmp" "$NEG10E/SHA256SUMS"
        if verify_release_bundle "$NEG10E" 2>/dev/null; then
            echo "ERROR: Negative 10e (invalid relay_linux_amd64_smoke) unexpectedly passed!" >&2
            exit 1
        fi
    fi

    if [[ "$WITH_CLOUDFLARE" == true ]]; then
        NEG_WORKER="$WORK_DIR_PHYS/neg_worker"
        cp -R "$OUT_DIR_PHYS" "$NEG_WORKER"
        printf X >>"$NEG_WORKER/$WORKER_NAME"
        if verify_release_bundle "$NEG_WORKER" 2>/dev/null; then
            echo "ERROR: tampered Worker archive accepted" >&2
            exit 1
        fi
        echo "[ok] Tampered Worker archive rejected"
    fi
    echo "[ok] Negatives 1-10: corrupt tarball/Relay, manifest version=9.9.9, dropped SHA256SUMS, zig hash mismatch, --ref mismatch, symlink/extra-root/traversal tar, Relay repro mismatch, wrong-arch ELF, dynamic PT_INTERP ELF, invalid smoke status, non-empty --out, and hygiene leaks all rejected"
fi

echo "=== PASS: Stage 5D local release rehearsal complete ==="
echo "RELEASE_SUMMARY commit=$COMMIT_SHA version=$VERSION sdk_tarball=$SDK_NAME sdk_sha256=$SDK_SHA_1 sdk_zig_hash=$SDK_HASH_1 sdk_repro=EXACT_MATCH relay_binary=$RELAY_NAME relay_sha256=$RELAY_SHA_1 relay_linux_amd64=$RELAY_LINUX_AMD64_NAME relay_linux_amd64_sha256=$RELAY_LINUX_AMD64_SHA relay_linux_amd64_smoke=$RELAY_LINUX_AMD64_SMOKE relay_linux_arm64=$RELAY_LINUX_ARM64_NAME relay_linux_arm64_sha256=$RELAY_LINUX_ARM64_SHA relay_linux_arm64_smoke=$RELAY_LINUX_ARM64_SMOKE relay_repro=$RELAY_REPRO out_dir=$OUT_DIR_PHYS"
