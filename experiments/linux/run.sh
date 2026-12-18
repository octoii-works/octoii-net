#!/usr/bin/env bash
set -euo pipefail

# Stage 5E Batch 1: Reproducible Native Linux (x86_64 / arm64) Verification Runner.
#
# Executes natively ONLY on Linux (`uname -s == Linux`) unless `--self-test` is
# requested to run deterministic local detector/negative/cross-compile checks.
# Never counts cross-linking, emulation, CI YAML, or macOS runs as native Linux.
#
# Reuses `experiments/release/deps.env` for pinned Zig, Go, OpenSSL 3.6.3, and
# optional libjuice 1.7.6 versions/digests. Supports both `lib/` and `lib64/`
# OpenSSL 3.5+ prefix layouts (dynamic, dual, and static-only), validates actual
# OpenSSL headers/version (>= 3.5.0), protects persistent `--openssl-out` caches
# with a verified build marker, and checks only this run's scoped processes.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
REPO_ROOT_PHYS="$(cd -P "$REPO_ROOT" && pwd -P)"

# shellcheck source=../release/deps.env
source "$REPO_ROOT/experiments/release/deps.env"

MODE="full" # fast | full
OPENSSL_PREFIX=""
BUILD_OPENSSL="false"
OPENSSL_LIBDIR="lib64"
OPENSSL_OUT=""
LIBJUICE_PREFIX=""
WITH_ICE="false"
WITH_SOAK=""
WITH_MULTI_PROCESS="false"
WITH_MANAGED_RELAY="false"
SKIP_RELAY="false"
SELF_TEST="false"
SOURCE_CACHE="${OCTOII_SOURCE_CACHE_DIR:-}"
JOBS=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode) MODE="$2"; shift 2 ;;
        --openssl-prefix) OPENSSL_PREFIX="$2"; shift 2 ;;
        --build-openssl) BUILD_OPENSSL="true"; shift ;;
        --openssl-libdir) OPENSSL_LIBDIR="$2"; shift 2 ;;
        --openssl-out) OPENSSL_OUT="$2"; shift 2 ;;
        --libjuice-prefix) LIBJUICE_PREFIX="$2"; WITH_ICE="true"; shift 2 ;;
        --with-ice) WITH_ICE="true"; shift ;;
        --with-soak) WITH_SOAK="true"; shift ;;
        --skip-soak) WITH_SOAK="false"; shift ;;
        --with-multi-process) WITH_MULTI_PROCESS="true"; shift ;;
        --with-managed-relay) WITH_MANAGED_RELAY="true"; shift ;;
        --skip-relay) SKIP_RELAY="true"; shift ;;
        --source-cache) SOURCE_CACHE="$2"; shift 2 ;;
        --jobs) JOBS="$2"; shift 2 ;;
        --self-test) SELF_TEST="true"; shift ;;
        -h|--help)
            cat <<'USAGE'
Usage: experiments/linux/run.sh [options]
  --mode fast|full           Verification scope (default: full; fast skips Stage 5B short soak)
  --openssl-prefix PATH      Target-native OpenSSL 3.5+ prefix (supports lib/ and lib64/, dyn/static-only)
  --build-openssl            Build pinned OpenSSL from deps.env into an isolated dir outside checkout
  --openssl-libdir lib|lib64 Library subdir when using --build-openssl (default: lib64)
  --openssl-out DIR          Optional persistent output prefix outside checkout for --build-openssl
                             (protected by .octoii-openssl-build-marker; refuses to overwrite
                             unmarked or mismatched non-empty directories)
  --with-ice                 Build pinned libjuice from deps.env outside checkout and run ICE checks
  --libjuice-prefix PATH     Prebuilt native libjuice prefix (implies --with-ice)
  --with-soak / --skip-soak  Explicitly enable or skip Stage 5B short lifecycle soak
  --with-multi-process       Run Stage 5F true multi-process E2E suites (zero-ICE + ICE, plus weak-net/stress if present)
  --with-managed-relay       Run 0.5.0/0.6.0 standalone Relay E2E suites (exp-relay-managed + exp-relay-invite + exp-origin-repair)
  --skip-relay               Skip Go Relay / Stage 5D rehearsal check
  --source-cache DIR         Offline cache directory containing verified upstream tarballs
                             (openssl-<ver>.tar.gz, libjuice-<ver>.tar.gz); SHA-256 still enforced
  --jobs N                   Parallel make jobs when building OpenSSL/libjuice
  --self-test                Run deterministic detector negatives and Linux metrics.c checks locally
USAGE
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$MODE" != "fast" && "$MODE" != "full" ]]; then
    echo "ERROR: --mode must be 'fast' or 'full', got '$MODE'" >&2
    exit 2
fi
if [[ "$OPENSSL_LIBDIR" != "lib" && "$OPENSSL_LIBDIR" != "lib64" ]]; then
    echo "ERROR: --openssl-libdir must be 'lib' or 'lib64', got '$OPENSSL_LIBDIR'" >&2
    exit 2
fi
if [[ -z "$WITH_SOAK" ]]; then
    if [[ "$MODE" == "full" ]]; then
        WITH_SOAK="true"
    else
        WITH_SOAK="false"
    fi
fi

# ---------------------------------------------------------------------------
# OpenSSL >= 3.5.0 Version, Prefix Layout & Managed Cache Validators
# ---------------------------------------------------------------------------
parse_openssl_header_version() {
    local inc_dir="$1"
    local hdr="$inc_dir/openssl/opensslv.h"
    if [[ ! -f "$hdr" ]]; then
        echo "ERROR: OpenSSL include dir lacks openssl/opensslv.h: $inc_dir" >&2
        return 1
    fi
    local major minor patch
    major="$(sed -nE 's/^[[:space:]]*#[[:space:]]*define[[:space:]]+OPENSSL_VERSION_MAJOR[[:space:]]+([0-9]+).*/\1/p' "$hdr" | head -n 1)"
    minor="$(sed -nE 's/^[[:space:]]*#[[:space:]]*define[[:space:]]+OPENSSL_VERSION_MINOR[[:space:]]+([0-9]+).*/\1/p' "$hdr" | head -n 1)"
    patch="$(sed -nE 's/^[[:space:]]*#[[:space:]]*define[[:space:]]+OPENSSL_VERSION_PATCH[[:space:]]+([0-9]+).*/\1/p' "$hdr" | head -n 1)"
    if [[ ! "$major" =~ ^[0-9]+$ || ! "$minor" =~ ^[0-9]+$ || ! "$patch" =~ ^[0-9]+$ ]]; then
        echo "ERROR: unable to parse OPENSSL_VERSION_{MAJOR,MINOR,PATCH} from $hdr" >&2
        return 1
    fi
    if (( major < 3 || (major == 3 && minor < 5) )); then
        echo "ERROR: OpenSSL version ${major}.${minor}.${patch} at ${inc_dir} is < 3.5.0 (QUIC server APIs require OpenSSL 3.5+)" >&2
        return 1
    fi
    printf '%s.%s.%s\n' "$major" "$minor" "$patch"
}

check_semver_at_least_3_5() {
    local ver_str="$1"
    local label="$2"
    local major minor
    if [[ "$ver_str" =~ ^([0-9]+)\.([0-9]+) ]]; then
        major="${BASH_REMATCH[1]}"
        minor="${BASH_REMATCH[2]}"
        if (( major < 3 || (major == 3 && minor < 5) )); then
            echo "ERROR: ${label} reports OpenSSL ${ver_str}, which is < 3.5.0" >&2
            return 1
        fi
        return 0
    fi
    echo "ERROR: unable to parse OpenSSL version from ${label}: '${ver_str}'" >&2
    return 1
}

validate_linux_openssl_prefix() {
    local prefix="$1"
    local required_libdir="${2:-}"
    if [[ ! -d "$prefix" ]]; then
        echo "ERROR: OpenSSL prefix does not exist: $prefix" >&2
        return 1
    fi
    if [[ ! -f "$prefix/include/openssl/quic.h" ]]; then
        echo "ERROR: OpenSSL prefix lacks include/openssl/quic.h (OpenSSL 3.5+ QUIC headers required): $prefix" >&2
        return 1
    fi
    local hdr_ver
    hdr_ver="$(parse_openssl_header_version "$prefix/include")" || return 1

    if [[ -x "$prefix/bin/openssl" ]]; then
        local cli_ver_line cli_ver
        cli_ver_line="$(LD_LIBRARY_PATH="$prefix/lib:$prefix/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$prefix/bin/openssl" version 2>/dev/null || true)"
        cli_ver="$(awk '{print $2}' <<< "$cli_ver_line")"
        if [[ -n "$cli_ver" ]]; then
            check_semver_at_least_3_5 "$cli_ver" "$prefix/bin/openssl" || return 1
        fi
    fi

    local subdirs=("lib" "lib64")
    if [[ -n "$required_libdir" ]]; then
        subdirs=("$required_libdir")
    fi

    local found_dir=""
    local has_dyn="false"
    local has_static="false"
    for sub in "${subdirs[@]}"; do
        local cand="$prefix/$sub"
        [[ -d "$cand" ]] || continue
        local d_ok="false"
        local s_ok="false"
        if [[ -f "$cand/libssl.so" && -f "$cand/libcrypto.so" ]]; then
            d_ok="true"
        fi
        if [[ -f "$cand/libssl.a" && -f "$cand/libcrypto.a" ]]; then
            s_ok="true"
        fi
        if [[ "$d_ok" == "true" || "$s_ok" == "true" ]]; then
            found_dir="$sub"
            has_dyn="$d_ok"
            has_static="$s_ok"
            break
        fi
    done
    if [[ -z "$found_dir" ]]; then
        if [[ -n "$required_libdir" ]]; then
            echo "ERROR: OpenSSL prefix lacks paired libssl/libcrypto (.so or .a) in required ${required_libdir}/: $prefix" >&2
        else
            echo "ERROR: OpenSSL prefix lacks paired libssl/libcrypto (.so or .a) in lib/ or lib64/: $prefix" >&2
        fi
        return 1
    fi
    printf 'version=%s libdir=%s has_dyn=%s has_static=%s\n' "$hdr_ver" "$found_dir" "$has_dyn" "$has_static"
}

validate_system_openssl_linux() {
    local sys_inc="$1"
    local pkg_ver="${2:-}"
    if [[ ! -f "$sys_inc/openssl/quic.h" ]]; then
        echo "ERROR: system OpenSSL at $sys_inc lacks openssl/quic.h (OpenSSL 3.5+ required)." >&2
        return 1
    fi
    local hdr_ver
    hdr_ver="$(parse_openssl_header_version "$sys_inc")" || return 1
    if [[ -n "$pkg_ver" ]]; then
        check_semver_at_least_3_5 "$pkg_ver" "pkg-config openssl" || return 1
    fi
    printf 'version=%s\n' "$hdr_ver"
}

OPENSSL_MARKER_NAME=".octoii-openssl-build-marker"

write_openssl_build_marker() {
    local prefix="$1"
    local ver="$2"
    local sha="$3"
    local arch="$4"
    local libdir="$5"
    local tmp_marker="$prefix/${OPENSSL_MARKER_NAME}.tmp.$$"
    cat > "$tmp_marker" <<EOF
schema=1
status=complete
version=${ver}
sha256=${sha}
arch=${arch}
libdir=${libdir}
EOF
    mv -f "$tmp_marker" "$prefix/${OPENSSL_MARKER_NAME}"
}

resolve_managed_out() {
    # Resolve existing ancestors before creating anything. A missing component
    # followed by ".." or a dangling link has no reliable physical parent.
    local path="$1" suffix="" physical
    [[ "$path" == /* ]] || path="$(pwd -P)/$path"
    while [[ ! -d "$path" ]]; do
        if [[ -e "$path" || -L "$path" || "${path##*/}" == .. ]]; then
            echo "ERROR: invalid --openssl-out ancestor: $path" >&2
            return 2
        fi
        suffix="/${path##*/}$suffix"
        path="${path%/*}"
        path="${path:-/}"
    done
    physical="$(cd -P "$path" && pwd -P)" || return 2
    case "$physical$suffix" in
        "$REPO_ROOT_PHYS"|"$REPO_ROOT_PHYS"/*)
            echo "ERROR: --openssl-out must be outside the repository checkout" >&2
            return 2 ;;
    esac
    printf '%s\n' "$physical$suffix"
}

check_managed_openssl_out() {
    # Returns stdout "reuse" or "need_build", or exits non-zero if a non-empty
    # directory lacks a valid matching build marker (refuses to overwrite).
    local out_dir="$1"
    local expected_ver="$2"
    local expected_sha="$3"
    local expected_arch="$4"
    local expected_libdir="$5"

    if [[ ! -e "$out_dir" ]]; then
        printf 'need_build\n'
        return 0
    fi
    if [[ ! -d "$out_dir" ]]; then
        echo "ERROR: --openssl-out exists and is not a directory: $out_dir" >&2
        return 1
    fi

    # Empty directory is safe to populate.
    local entries
    entries="$(ls -A "$out_dir")" || return 1
    if [[ -z "$entries" ]]; then
        printf 'need_build\n'
        return 0
    fi

    local marker="$out_dir/$OPENSSL_MARKER_NAME"
    if [[ ! -f "$marker" ]]; then
        echo "ERROR: --openssl-out is non-empty and lacks ${OPENSSL_MARKER_NAME}; refusing to overwrite or trust unmanaged prefix: $out_dir" >&2
        return 1
    fi

    local m_schema="" m_status="" m_ver="" m_sha="" m_arch="" m_libdir=""
    while IFS='=' read -r k v; do
        case "$k" in
            schema) m_schema="$v" ;;
            status) m_status="$v" ;;
            version) m_ver="$v" ;;
            sha256) m_sha="$v" ;;
            arch) m_arch="$v" ;;
            libdir) m_libdir="$v" ;;
        esac
    done < "$marker"

    if [[ "$m_schema" != "1" || "$m_status" != "complete" || "$m_ver" != "$expected_ver" || "$m_sha" != "$expected_sha" || "$m_arch" != "$expected_arch" || "$m_libdir" != "$expected_libdir" ]]; then
        echo "ERROR: --openssl-out build marker mismatch at $out_dir; refusing to overwrite." >&2
        echo "       expected: version=${expected_ver} sha256=${expected_sha} arch=${expected_arch} libdir=${expected_libdir}" >&2
        echo "       found:    status=${m_status} version=${m_ver} sha256=${m_sha} arch=${m_arch} libdir=${m_libdir}" >&2
        return 1
    fi

    local info actual_ver
    info="$(validate_linux_openssl_prefix "$out_dir" "$expected_libdir")" || return 1
    actual_ver="$(awk '{for(i=1;i<=NF;i++) if($i~/^version=/){sub(/^version=/,"",$i); print $i}}' <<< "$info")"
    if [[ "$actual_ver" != "$expected_ver" ]]; then
        echo "ERROR: --openssl-out actual header version (${actual_ver}) does not match marker version (${expected_ver}): $out_dir" >&2
        return 1
    fi
    printf 'reuse\n'
}

validate_linux_libjuice_prefix() {
    local prefix="$1"
    if [[ ! -f "$prefix/include/juice/juice.h" ]]; then
        echo "ERROR: libjuice prefix lacks include/juice/juice.h: $prefix" >&2
        return 1
    fi
    for sub in lib lib64; do
        if [[ -f "$prefix/$sub/libjuice.a" ]]; then
            printf 'libdir=%s\n' "$sub"
            return 0
        fi
    done
    echo "ERROR: libjuice prefix lacks lib/libjuice.a or lib64/libjuice.a: $prefix" >&2
    return 1
}

# ---------------------------------------------------------------------------
# Scoped Orphan Process Check (strictly scoped to this run's unique token/path)
# ---------------------------------------------------------------------------
check_scoped_orphans() {
    local scope_token="$1"
    local scope_dir="${2:-}"
    local self_pid="$$"
    local found=""

    if [[ "${OCTOII_TEST_NO_PROC_TOOLS:-0}" == "1" ]]; then
        echo "ERROR: scoped orphan check unavailable (neither /proc nor ps accessible)" >&2
        return 2
    fi

    if [[ -d /proc && -r /proc/self/cmdline ]]; then
        local p pid cmd env_data
        for p in /proc/[0-9]*; do
            pid="${p#/proc/}"
            [[ "$pid" == "$self_pid" ]] && continue
            [[ -r "$p/cmdline" ]] || continue
            cmd="$({ tr '\0' ' ' < "$p/cmdline"; } 2>/dev/null || true)"
            env_data=""
            if [[ -n "$cmd" && -r "$p/environ" ]]; then
                env_data="$({ tr '\0' '\n' < "$p/environ"; } 2>/dev/null || true)"
            fi
            if [[ "$cmd" == *"$scope_token"* ]] || [[ -n "$scope_dir" && "$cmd" == *"$scope_dir"* ]] || [[ "$env_data" == *"OCTOII_LINUX_RUN_TOKEN=${scope_token}"* ]]; then
                # Ignore any subshell of our own shell currently executing this check
                local ppid
                ppid="$(awk '/^PPid:/{print $2; exit}' "$p/status" 2>/dev/null || true)"
                if [[ "$ppid" == "$self_pid" && "$cmd" == *"/bin/bash"* ]]; then
                    continue
                fi
                found+="${pid} ${cmd}"$'\n'
            fi
        done
    elif command -v ps >/dev/null 2>&1; then
        local line pid ppid args
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            read -r pid ppid args <<< "$line"
            [[ "$pid" == "$self_pid" || "$ppid" == "$self_pid" ]] && continue
            if [[ "$args" == *"$scope_token"* ]] || [[ -n "$scope_dir" && "$args" == *"$scope_dir"* ]]; then
                found+="${pid} ${args}"$'\n'
            fi
        done < <(ps -eo pid=,ppid=,args=)
    else
        echo "ERROR: scoped orphan check unavailable (neither /proc nor ps accessible)" >&2
        return 2
    fi

    if [[ -n "$found" ]]; then
        echo "ERROR: residual processes scoped to this run (${scope_token}) detected:" >&2
        printf '%s' "$found" >&2
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Deterministic local self-tests (safe to run on macOS or Linux)
# ---------------------------------------------------------------------------
write_mock_opensslv() {
    local dst="$1"
    local maj="$2"
    local min="$3"
    local pat="$4"
    # Match real OpenSSL 3.x header formatting (`# define ...`) as well as `#define`.
    cat > "$dst" <<EOF
# define OPENSSL_VERSION_MAJOR  ${maj}
# define OPENSSL_VERSION_MINOR  ${min}
#define OPENSSL_VERSION_PATCH ${pat}
EOF
}

run_self_tests() {
    echo "=== Stage 5E Linux Runner Deterministic Self-Tests (host=$(uname -sm)) ==="
    local stmp
    stmp="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5e-selftest.XXXXXX")"
    trap 'rm -rf "$stmp"' RETURN

    ln -s "$REPO_ROOT_PHYS/experiments" "$stmp/alias"
    if resolve_managed_out "$stmp/alias/../openssl-test" 2>/dev/null ||
       resolve_managed_out "$stmp/alias/new/prefix" 2>/dev/null; then
        echo "FAIL: managed prefix resolves inside checkout" >&2
        return 1
    fi
    resolve_managed_out "$stmp/new/prefix" >/dev/null || return 1
    echo "[ok] Managed output rejects checkout aliases before creating directories"

    # 1. Non-Linux guard negative (on non-Linux hosts, invoking without --self-test MUST fail rc=2)
    if [[ "$(uname -s)" != "Linux" ]]; then
        local guard_rc=0
        set +e
        bash "$SCRIPT_DIR/run.sh" --mode fast >"$stmp/guard.log" 2>&1
        guard_rc=$?
        set -e
        if [[ "$guard_rc" -ne 2 ]]; then
            echo "FAIL: non-Linux guard expected exit 2 on $(uname -s), got $guard_rc" >&2
            cat "$stmp/guard.log" >&2
            return 1
        fi
        grep -q "requires a native Linux host" "$stmp/guard.log" || {
            echo "FAIL: non-Linux guard missing diagnostic message" >&2
            cat "$stmp/guard.log" >&2
            return 1
        }
        echo "[ok] Negative 1: non-Linux host guard rejected $(uname -sm) with rc=2 (never fakes native Linux)"
    else
        echo "[info] Host is Linux; skipping non-Linux guard negative"
    fi

    # 2. OpenSSL >= 3.5.0 version + lib/ and lib64/ + static-only positive & negative checks
    mkdir -p "$stmp/ssl_lib/include/openssl" "$stmp/ssl_lib/lib"
    touch "$stmp/ssl_lib/include/openssl/quic.h" "$stmp/ssl_lib/lib/libssl.so" "$stmp/ssl_lib/lib/libcrypto.so" "$stmp/ssl_lib/lib/libssl.a" "$stmp/ssl_lib/lib/libcrypto.a"
    write_mock_opensslv "$stmp/ssl_lib/include/openssl/opensslv.h" 3 6 3
    local r_lib
    r_lib="$(validate_linux_openssl_prefix "$stmp/ssl_lib")"
    [[ "$r_lib" == "version=3.6.3 libdir=lib has_dyn=true has_static=true" ]] || { echo "FAIL: unexpected lib/ probe: $r_lib" >&2; return 1; }

    mkdir -p "$stmp/ssl_lib64/include/openssl" "$stmp/ssl_lib64/lib64"
    touch "$stmp/ssl_lib64/include/openssl/quic.h" "$stmp/ssl_lib64/lib64/libssl.so" "$stmp/ssl_lib64/lib64/libcrypto.so"
    write_mock_opensslv "$stmp/ssl_lib64/include/openssl/opensslv.h" 3 6 3
    local r_lib64
    r_lib64="$(validate_linux_openssl_prefix "$stmp/ssl_lib64")"
    [[ "$r_lib64" == "version=3.6.3 libdir=lib64 has_dyn=true has_static=false" ]] || { echo "FAIL: unexpected lib64/ probe: $r_lib64" >&2; return 1; }

    mkdir -p "$stmp/ssl_static/include/openssl" "$stmp/ssl_static/lib64"
    touch "$stmp/ssl_static/include/openssl/quic.h" "$stmp/ssl_static/lib64/libssl.a" "$stmp/ssl_static/lib64/libcrypto.a"
    write_mock_opensslv "$stmp/ssl_static/include/openssl/opensslv.h" 3 5 0
    local r_static
    r_static="$(validate_linux_openssl_prefix "$stmp/ssl_static")"
    [[ "$r_static" == "version=3.5.0 libdir=lib64 has_dyn=false has_static=true" ]] || { echo "FAIL: unexpected static-only probe: $r_static" >&2; return 1; }

    # Negative 2a: OpenSSL 3.0-style prefix lacking include/openssl/quic.h
    mkdir -p "$stmp/ssl_old/include/openssl" "$stmp/ssl_old/lib64"
    touch "$stmp/ssl_old/include/openssl/ssl.h" "$stmp/ssl_old/lib64/libssl.so" "$stmp/ssl_old/lib64/libcrypto.so"
    write_mock_opensslv "$stmp/ssl_old/include/openssl/opensslv.h" 3 0 13
    if validate_linux_openssl_prefix "$stmp/ssl_old" 2>/dev/null; then
        echo "FAIL: OpenSSL prefix missing quic.h unexpectedly passed" >&2
        return 1
    fi

    # Negative 2b: OpenSSL 3.4-style prefix that HAS quic.h (client-only QUIC) but version < 3.5.0
    mkdir -p "$stmp/ssl_34/include/openssl" "$stmp/ssl_34/lib64"
    touch "$stmp/ssl_34/include/openssl/quic.h" "$stmp/ssl_34/lib64/libssl.so" "$stmp/ssl_34/lib64/libcrypto.so"
    write_mock_opensslv "$stmp/ssl_34/include/openssl/opensslv.h" 3 4 1
    if validate_linux_openssl_prefix "$stmp/ssl_34" 2>/dev/null; then
        echo "FAIL: OpenSSL 3.4.1 prefix with quic.h unexpectedly passed (<3.5.0 must fail)" >&2
        return 1
    fi
    if validate_system_openssl_linux "$stmp/ssl_34/include" "3.4.1" 2>/dev/null; then
        echo "FAIL: system OpenSSL 3.4.1 with quic.h unexpectedly passed" >&2
        return 1
    fi
    if validate_system_openssl_linux "$stmp/ssl_lib/include" "3.4.0" 2>/dev/null; then
        echo "FAIL: system OpenSSL with pkg-config 3.4.0 unexpectedly passed" >&2
        return 1
    fi

    # Negative 2c: Missing libcrypto pair
    mkdir -p "$stmp/ssl_partial/include/openssl" "$stmp/ssl_partial/lib"
    touch "$stmp/ssl_partial/include/openssl/quic.h" "$stmp/ssl_partial/lib/libssl.so"
    write_mock_opensslv "$stmp/ssl_partial/include/openssl/opensslv.h" 3 6 3
    if validate_linux_openssl_prefix "$stmp/ssl_partial" 2>/dev/null; then
        echo "FAIL: OpenSSL prefix missing libcrypto.so unexpectedly passed" >&2
        return 1
    fi

    # Negative 2d: libjuice positive (lib64) + missing archive negative
    mkdir -p "$stmp/juice_ok/include/juice" "$stmp/juice_ok/lib64"
    touch "$stmp/juice_ok/include/juice/juice.h" "$stmp/juice_ok/lib64/libjuice.a"
    local r_j
    r_j="$(validate_linux_libjuice_prefix "$stmp/juice_ok")"
    [[ "$r_j" == "libdir=lib64" ]] || { echo "FAIL: unexpected libjuice lib64 probe: $r_j" >&2; return 1; }
    mkdir -p "$stmp/juice_bad/include/juice"
    touch "$stmp/juice_bad/include/juice/juice.h"
    if validate_linux_libjuice_prefix "$stmp/juice_bad" 2>/dev/null; then
        echo "FAIL: libjuice prefix missing libjuice.a unexpectedly passed" >&2
        return 1
    fi
    echo "[ok] Detector positives & negatives: OpenSSL >=3.5.0 version, 3.4+quic.h rejection, lib/lib64/static-only, libjuice"

    # 3. Managed --openssl-out marker & non-empty dir overwrite protection tests
    local c_act
    c_act="$(check_managed_openssl_out "$stmp/cache_new" "$OPENSSL_VERSION" "$OPENSSL_SHA256" "aarch64" "lib64")"
    [[ "$c_act" == "need_build" ]] || { echo "FAIL: non-existent cache expected need_build, got $c_act" >&2; return 1; }

    # 3a: Non-empty unmanaged directory (must refuse without modifying existing file)
    mkdir -p "$stmp/cache_unmanaged"
    echo "sentinel" > "$stmp/cache_unmanaged/user_file.txt"
    if check_managed_openssl_out "$stmp/cache_unmanaged" "$OPENSSL_VERSION" "$OPENSSL_SHA256" "aarch64" "lib64" 2>/dev/null; then
        echo "FAIL: non-empty unmanaged --openssl-out unexpectedly accepted" >&2
        return 1
    fi
    [[ "$(cat "$stmp/cache_unmanaged/user_file.txt")" == "sentinel" ]] || { echo "FAIL: unmanaged dir was modified" >&2; return 1; }

    # 3b: Valid managed cache with matching marker + actual 3.6.3 lib64 -> reuse
    write_openssl_build_marker "$stmp/ssl_lib64" "$OPENSSL_VERSION" "$OPENSSL_SHA256" "aarch64" "lib64"
    c_act="$(check_managed_openssl_out "$stmp/ssl_lib64" "$OPENSSL_VERSION" "$OPENSSL_SHA256" "aarch64" "lib64")"
    [[ "$c_act" == "reuse" ]] || { echo "FAIL: valid managed cache expected reuse, got $c_act" >&2; return 1; }

    # 3c: Marker mismatches (wrong arch, wrong libdir, wrong sha256, wrong version) -> all must reject
    if check_managed_openssl_out "$stmp/ssl_lib64" "$OPENSSL_VERSION" "$OPENSSL_SHA256" "x86_64" "lib64" 2>/dev/null; then
        echo "FAIL: cache with mismatched arch unexpectedly reused" >&2
        return 1
    fi
    if check_managed_openssl_out "$stmp/ssl_lib64" "$OPENSSL_VERSION" "$OPENSSL_SHA256" "aarch64" "lib" 2>/dev/null; then
        echo "FAIL: cache with mismatched libdir unexpectedly reused" >&2
        return 1
    fi
    if check_managed_openssl_out "$stmp/ssl_lib64" "$OPENSSL_VERSION" "0000000000000000" "aarch64" "lib64" 2>/dev/null; then
        echo "FAIL: cache with mismatched sha256 unexpectedly reused" >&2
        return 1
    fi
    if check_managed_openssl_out "$stmp/ssl_lib64" "3.5.0" "$OPENSSL_SHA256" "aarch64" "lib64" 2>/dev/null; then
        echo "FAIL: cache with mismatched version unexpectedly reused" >&2
        return 1
    fi

    # 3d: Marker lies about version while actual header is 3.5.0 -> must reject
    write_openssl_build_marker "$stmp/ssl_static" "$OPENSSL_VERSION" "$OPENSSL_SHA256" "aarch64" "lib64"
    if check_managed_openssl_out "$stmp/ssl_static" "$OPENSSL_VERSION" "$OPENSSL_SHA256" "aarch64" "lib64" 2>/dev/null; then
        echo "FAIL: cache whose header version (3.5.0) disagrees with marker ($OPENSSL_VERSION) unexpectedly reused" >&2
        return 1
    fi
    echo "[ok] Managed --openssl-out cache checks: valid reuse + 6 mismatch/unmanaged overwrite rejections"

    # 4. Scoped orphan detector checks (unrelated process negative + scoped match positive + tool unavailable)
    local tok="octoii-selftest-token-$$"
    # Spawn an unrelated process whose command line contains "octoii-relay" (must NOT false-positive)
    sh -c 'exec sleep 15' "unrelated-octoii-relay-not-ours" &
    local unrel_pid=$!
    sleep 0.1
    if ! check_scoped_orphans "$tok" "$stmp/scoped_dir"; then
        kill "$unrel_pid" 2>/dev/null || true
        wait "$unrel_pid" 2>/dev/null || true
        echo "FAIL: unrelated process with octoii-relay in argv caused false-positive orphan failure" >&2
        return 1
    fi
    kill "$unrel_pid" 2>/dev/null || true
    wait "$unrel_pid" 2>/dev/null || true

    # Spawn a detached process scoped to our unique token (MUST be caught!)
    local orphan_pid_file="$stmp/orphan.pid"
    ( sh -c 'sleep 15; :' _ "${tok}" >/dev/null 2>&1 & echo $! > "$orphan_pid_file" )
    local orph_pid
    orph_pid="$(cat "$orphan_pid_file")"
    sleep 0.1
    local orph_rc=0
    set +e
    check_scoped_orphans "$tok" "$stmp/scoped_dir" >/dev/null 2>&1
    orph_rc=$?
    set -e
    pkill -P "$orph_pid" 2>/dev/null || true
    kill "$orph_pid" 2>/dev/null || true
    wait "$orph_pid" 2>/dev/null || true
    if [[ "$orph_rc" -ne 1 ]]; then
        echo "FAIL: scoped orphan detector missed process carrying run token (rc=$orph_rc)" >&2
        return 1
    fi

    # Tool-unavailable check MUST fail explicitly (rc=2), never silently pass
    local unavail_rc=0
    set +e
    OCTOII_TEST_NO_PROC_TOOLS=1 check_scoped_orphans "$tok" "$stmp/scoped_dir" >/dev/null 2>&1
    unavail_rc=$?
    set -e
    if [[ "$unavail_rc" -ne 2 ]]; then
        echo "FAIL: unavailable process-inspection tool expected rc=2, got $unavail_rc" >&2
        return 1
    fi
    echo "[ok] Scoped orphan checks: unrelated octoii-relay ignored, scoped orphan caught, unavailable tool fails closed"

    # 5. Cross-compile experiments/soak/metrics.c cleanly for BOTH x86_64-linux-gnu and aarch64-linux-gnu
    zig cc -target x86_64-linux-gnu -O2 -Wall -Wextra -Werror -c "$REPO_ROOT/experiments/soak/metrics.c" -o "$stmp/metrics_x86_64.o"
    zig cc -target aarch64-linux-gnu -O2 -Wall -Wextra -Werror -c "$REPO_ROOT/experiments/soak/metrics.c" -o "$stmp/metrics_arm64.o"
    if command -v file >/dev/null 2>&1; then
        file "$stmp/metrics_x86_64.o" | grep -q 'ELF 64-bit.*x86-64' || { echo "FAIL: unexpected x86_64 ELF" >&2; return 1; }
        file "$stmp/metrics_arm64.o" | grep -q 'ELF 64-bit.*aarch64' || { echo "FAIL: unexpected aarch64 ELF" >&2; return 1; }
    fi
    echo "[ok] Cross-compile check (NOT native Linux execution): metrics.c compiled -Wall -Wextra -Werror for x86_64-linux-gnu and aarch64-linux-gnu"

    # 6. Verify deps.env parity
    local zon_min_zig relay_go_ver
    zon_min_zig="$(sed -n 's/^[[:space:]]*\.minimum_zig_version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$REPO_ROOT/build.zig.zon" | head -n 1)"
    relay_go_ver="$(awk '$1=="go"{print $2; exit}' "$REPO_ROOT/relay/go.mod")"
    [[ "$zon_min_zig" == "$ZIG_MIN_VERSION" ]] || { echo "FAIL: Zig min version drift ($zon_min_zig != $ZIG_MIN_VERSION)" >&2; return 1; }
    [[ "$relay_go_ver" == "$GO_MIN_VERSION" ]] || { echo "FAIL: Go min version drift ($relay_go_ver != $GO_MIN_VERSION)" >&2; return 1; }
    echo "[ok] deps.env pin parity verified (zig>=$ZIG_MIN_VERSION tested=$ZIG_TESTED_VERSION, go>=$GO_MIN_VERSION, openssl=$OPENSSL_VERSION, libjuice=$LIBJUICE_VERSION)"
    echo "PASS: Stage 5E Linux runner deterministic self-tests complete (note: native Linux execution requires a Linux host)"
}

if [[ "$SELF_TEST" == "true" ]]; then
    run_self_tests
    exit 0
fi

# ---------------------------------------------------------------------------
# Strict Native Linux Host Guard
# ---------------------------------------------------------------------------
HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
if [[ "$HOST_OS" != "Linux" ]]; then
    echo "ERROR: experiments/linux/run.sh requires a native Linux host (detected: ${HOST_OS} ${HOST_ARCH})." >&2
    echo "       Cross-linking or macOS runs are NOT counted as native Linux verification." >&2
    echo "       Run with --self-test on non-Linux hosts for local detector/negative checks." >&2
    exit 2
fi
case "$HOST_ARCH" in
    x86_64|amd64|aarch64|arm64) ;;
    *)
        echo "ERROR: unsupported Linux architecture: ${HOST_ARCH} (expected x86_64 or aarch64)" >&2
        exit 2
        ;;
esac

if [[ -z "$JOBS" ]]; then
    if command -v nproc >/dev/null 2>&1; then
        JOBS="$(nproc)"
    else
        JOBS=4
    fi
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/octoii-5e-linux.XXXXXX")"
WORK_DIR_PHYS="$(cd -P "$WORK_DIR" && pwd -P)"
mkdir -p "$WORK_DIR_PHYS/tmp"
RUN_TOKEN="octoii-5e-run-$$-$(date +%s)"
export OCTOII_LINUX_RUN_TOKEN="$RUN_TOKEN"
export TMPDIR="$WORK_DIR_PHYS/tmp"
trap 'rm -rf "$WORK_DIR_PHYS"' EXIT

# ---------------------------------------------------------------------------
# Build or resolve target-native OpenSSL 3.5+ (lib/ or lib64/, dyn or static-only)
# ---------------------------------------------------------------------------
if [[ "$BUILD_OPENSSL" == "true" ]]; then
    if [[ -n "$OPENSSL_OUT" ]]; then
        OPENSSL_PREFIX="$(resolve_managed_out "$OPENSSL_OUT")" || exit 2
    else
        OPENSSL_PREFIX="$WORK_DIR_PHYS/openssl-install"
    fi

    CACHE_STATE="$(check_managed_openssl_out "$OPENSSL_PREFIX" "$OPENSSL_VERSION" "$OPENSSL_SHA256" "$HOST_ARCH" "$OPENSSL_LIBDIR")"
    if [[ "$CACHE_STATE" == "need_build" ]]; then
        mkdir -p "$OPENSSL_PREFIX"
        OPENSSL_PREFIX="$(cd -P "$OPENSSL_PREFIX" && pwd -P)"
        echo "==> Building pinned OpenSSL ${OPENSSL_VERSION} (arch=${HOST_ARCH}, libdir=${OPENSSL_LIBDIR}) into ${OPENSSL_PREFIX}..."
        OPENSSL_TGZ="$WORK_DIR_PHYS/openssl-${OPENSSL_VERSION}.tar.gz"
        if [[ -n "$SOURCE_CACHE" ]]; then
            CACHED_OPENSSL_TGZ="$SOURCE_CACHE/openssl-${OPENSSL_VERSION}.tar.gz"
            if [[ ! -f "$CACHED_OPENSSL_TGZ" ]]; then
                echo "ERROR: --source-cache missing expected OpenSSL archive: $CACHED_OPENSSL_TGZ" >&2
                exit 1
            fi
            cp "$CACHED_OPENSSL_TGZ" "$OPENSSL_TGZ"
        else
            curl -fsSL --max-time 180 "$OPENSSL_URL" -o "$OPENSSL_TGZ"
        fi
        echo "${OPENSSL_SHA256}  ${OPENSSL_TGZ}" | sha256sum -c -
        tar -xzf "$OPENSSL_TGZ" -C "$WORK_DIR_PHYS"
        (
            cd "$WORK_DIR_PHYS/openssl-${OPENSSL_VERSION}"
            ./Configure \
                --prefix="$OPENSSL_PREFIX" \
                --libdir="$OPENSSL_LIBDIR" \
                no-tests no-module \
                "-Wl,-rpath,$OPENSSL_PREFIX/$OPENSSL_LIBDIR"
            make -s -j"$JOBS" build_sw
            make -s install_sw
        )
        validate_linux_openssl_prefix "$OPENSSL_PREFIX" "$OPENSSL_LIBDIR" >/dev/null
        write_openssl_build_marker "$OPENSSL_PREFIX" "$OPENSSL_VERSION" "$OPENSSL_SHA256" "$HOST_ARCH" "$OPENSSL_LIBDIR"
    else
        OPENSSL_PREFIX="$(cd -P "$OPENSSL_PREFIX" && pwd -P)"
        echo "==> Reusing verified OpenSSL cache at ${OPENSSL_PREFIX} (version=${OPENSSL_VERSION}, arch=${HOST_ARCH}, libdir=${OPENSSL_LIBDIR})"
    fi
fi

HAS_DYN_SSL="true"
HAS_STATIC_SSL="false"
SSL_LAYOUT="system-pkg-config"
SSL_VERSION="unknown"
if [[ -n "$OPENSSL_PREFIX" ]]; then
    OPENSSL_PREFIX="$(cd -P "$OPENSSL_PREFIX" && pwd -P)"
    SSL_INFO="$(validate_linux_openssl_prefix "$OPENSSL_PREFIX")"
    SSL_VERSION="$(awk '{for(i=1;i<=NF;i++) if($i~/^version=/){sub(/^version=/,"",$i); print $i}}' <<< "$SSL_INFO")"
    SSL_LAYOUT="$(awk '{for(i=1;i<=NF;i++) if($i~/^libdir=/){sub(/^libdir=/,"",$i); print $i}}' <<< "$SSL_INFO")"
    HAS_DYN_SSL="$(awk '{for(i=1;i<=NF;i++) if($i~/^has_dyn=/){sub(/^has_dyn=/,"",$i); print $i}}' <<< "$SSL_INFO")"
    HAS_STATIC_SSL="$(awk '{for(i=1;i<=NF;i++) if($i~/^has_static=/){sub(/^has_static=/,"",$i); print $i}}' <<< "$SSL_INFO")"
else
    SYS_INC=""
    SYS_PKG_VER=""
    if command -v pkg-config >/dev/null 2>&1 && pkg-config --exists openssl 2>/dev/null; then
        SYS_INC="$(pkg-config --variable=includedir openssl 2>/dev/null || true)"
        SYS_PKG_VER="$(pkg-config --modversion openssl 2>/dev/null || true)"
    fi
    if [[ -z "$SYS_INC" ]]; then
        SYS_INC="/usr/include"
    fi
    SYS_INFO="$(validate_system_openssl_linux "$SYS_INC" "$SYS_PKG_VER")"
    SSL_VERSION="$(awk '{for(i=1;i<=NF;i++) if($i~/^version=/){sub(/^version=/,"",$i); print $i}}' <<< "$SYS_INFO")"
fi

# ---------------------------------------------------------------------------
# Resolve optional pinned libjuice
# ---------------------------------------------------------------------------
if [[ "$WITH_ICE" == "true" ]]; then
    if [[ -n "$LIBJUICE_PREFIX" ]]; then
        LIBJUICE_PREFIX="$(cd -P "$LIBJUICE_PREFIX" && pwd -P)"
    else
        echo "==> Building pinned libjuice ${LIBJUICE_VERSION} outside checkout..."
        if [[ -n "$SOURCE_CACHE" ]]; then
            OCTOII_SOURCE_CACHE_DIR="$SOURCE_CACHE" sh "$REPO_ROOT/experiments/ice/upstream.sh" "$WORK_DIR_PHYS"
        else
            sh "$REPO_ROOT/experiments/ice/upstream.sh" "$WORK_DIR_PHYS"
        fi
        LIBJUICE_PREFIX="$WORK_DIR_PHYS/libjuice-${LIBJUICE_VERSION}"
        mkdir -p "$LIBJUICE_PREFIX/lib"
        ln -sf ../libjuice.a "$LIBJUICE_PREFIX/lib/libjuice.a"
    fi
    validate_linux_libjuice_prefix "$LIBJUICE_PREFIX" >/dev/null
fi

# ---------------------------------------------------------------------------
# Print Native Linux Environment Evidence Banner
# ---------------------------------------------------------------------------
OS_PRETTY="unknown"
if [[ -f /etc/os-release ]]; then
    OS_PRETTY="$(awk -F= '$1=="PRETTY_NAME"{gsub(/"/,"",$2); print $2; exit}' /etc/os-release)"
fi
GIT_HEAD="none"
GIT_WORKTREE_CHANGES="unknown"
if command -v git >/dev/null 2>&1 && git -C "$REPO_ROOT_PHYS" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    GIT_HEAD="$(git -C "$REPO_ROOT_PHYS" rev-parse HEAD)"
    GIT_WORKTREE_CHANGES="$(git -C "$REPO_ROOT_PHYS" status --porcelain | wc -l | awk '{print $1}')"
fi
echo "=== Stage 5E Native Linux Verification ==="
echo "host=$(uname -a)"
echo "distro=${OS_PRETTY}"
echo "git: head=${GIT_HEAD} uncommitted_entries=${GIT_WORKTREE_CHANGES} (rehearsal packages --ref HEAD; working tree executes current scripts)"
echo "zig=$(zig version) (min=${ZIG_MIN_VERSION}) go=$(go version | awk '{print $3}') (min=${GO_MIN_VERSION})"
echo "openssl: prefix=${OPENSSL_PREFIX:-system} version=${SSL_VERSION} layout=${SSL_LAYOUT} dyn=${HAS_DYN_SSL} static=${HAS_STATIC_SSL}"
echo "libjuice: enabled=${WITH_ICE} prefix=${LIBJUICE_PREFIX:-none}"
echo "mode=${MODE} soak=${WITH_SOAK} multi_process=${WITH_MULTI_PROCESS} managed_relay=${WITH_MANAGED_RELAY} relay=$([[ "$SKIP_RELAY" == "true" ]] && echo false || echo true)"

cd "$REPO_ROOT_PHYS"

ZIG_SSL_ARGS=()
CONSUMER_SSL_ARGS=()
SOAK_SSL_ARGS=()
REHEARSAL_SSL_ARGS=()
if [[ -n "$OPENSSL_PREFIX" ]]; then
    ZIG_SSL_ARGS+=("-Dopenssl-prefix=$OPENSSL_PREFIX")
    CONSUMER_SSL_ARGS+=(--openssl-prefix "$OPENSSL_PREFIX")
    SOAK_SSL_ARGS+=(--openssl-prefix "$OPENSSL_PREFIX")
    REHEARSAL_SSL_ARGS+=(--openssl-prefix "$OPENSSL_PREFIX")
fi
STATIC_ONLY="false"
if [[ "$HAS_DYN_SSL" != "true" && "$HAS_STATIC_SSL" == "true" ]]; then
    STATIC_ONLY="true"
    SOAK_SSL_ARGS+=(--static-openssl)
    REHEARSAL_SSL_ARGS+=(--static-openssl)
fi

# ---------------------------------------------------------------------------
# 1. SDK Unit, Acceptance & Impairment Tests
# ---------------------------------------------------------------------------
if [[ "$HAS_DYN_SSL" == "true" ]]; then
    echo ">>> [1/5] zig build test (Debug & ReleaseSafe, dynamic OpenSSL, default zero-ICE)"
    zig build test "${ZIG_SSL_ARGS[@]}" --summary all
    zig build test -Doptimize=ReleaseSafe "${ZIG_SSL_ARGS[@]}" --summary all
fi
if [[ "$HAS_STATIC_SSL" == "true" ]]; then
    if [[ "$STATIC_ONLY" == "true" ]]; then
        echo ">>> [1/5] zig build test (Debug & ReleaseSafe, static-only OpenSSL, default zero-ICE)"
        zig build test -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}" --summary all
        zig build test -Doptimize=ReleaseSafe -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}" --summary all
    else
        echo ">>> [1b/5] zig build test (ReleaseSafe, static OpenSSL, default zero-ICE)"
        zig build test -Doptimize=ReleaseSafe -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}" --summary all
    fi
fi
if [[ "$WITH_ICE" == "true" ]]; then
    echo ">>> [1c/5] zig build test (ReleaseSafe, ICE enabled)"
    if [[ "$HAS_STATIC_SSL" == "true" ]]; then
        zig build test -Doptimize=ReleaseSafe -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}" "-Dlibjuice-prefix=$LIBJUICE_PREFIX" --summary all
    else
        zig build test -Doptimize=ReleaseSafe "${ZIG_SSL_ARGS[@]}" "-Dlibjuice-prefix=$LIBJUICE_PREFIX" --summary all
    fi
fi

# ---------------------------------------------------------------------------
# Run the same replay as the macOS release check and log both digests.
zig build exp-sim -j2 -Doptimize=ReleaseSafe "${ZIG_SSL_ARGS[@]}"

# 2. External Consumers (minimal + public API contract, default & optional ICE)
# ---------------------------------------------------------------------------
echo ">>> [2/5] External consumers (minimal + Stage 5C public API contract)"
if [[ "$HAS_DYN_SSL" == "true" ]]; then
    bash experiments/consumer/run.sh --minimal --optimize ReleaseSafe "${CONSUMER_SSL_ARGS[@]}"
    bash experiments/consumer/run.sh --contract --optimize Debug "${CONSUMER_SSL_ARGS[@]}"
fi
if [[ "$HAS_STATIC_SSL" == "true" ]]; then
    bash experiments/consumer/run.sh --minimal --optimize ReleaseSafe --static-openssl "${CONSUMER_SSL_ARGS[@]}"
    if [[ "$STATIC_ONLY" == "true" ]]; then
        bash experiments/consumer/run.sh --contract --optimize Debug --static-openssl "${CONSUMER_SSL_ARGS[@]}"
    fi
fi
if [[ "$WITH_ICE" == "true" ]]; then
    if [[ "$HAS_STATIC_SSL" == "true" ]]; then
        bash experiments/consumer/run.sh --contract --optimize ReleaseSafe --static-openssl --ice --libjuice-prefix "$LIBJUICE_PREFIX" "${CONSUMER_SSL_ARGS[@]}"
    else
        bash experiments/consumer/run.sh --contract --optimize ReleaseSafe --ice --libjuice-prefix "$LIBJUICE_PREFIX" "${CONSUMER_SSL_ARGS[@]}"
    fi
fi

# ---------------------------------------------------------------------------
# 2b. Single-loop Linux epoll Host Consumer (Debug & ReleaseSafe)
# ---------------------------------------------------------------------------
if grep -q '"exp-host-loop"' build.zig; then
    echo ">>> [2b/5] Single-loop Linux epoll host consumer (Debug & ReleaseSafe)"
    if [[ "$STATIC_ONLY" == "true" ]]; then
        zig build exp-host-loop -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}"
        zig build exp-host-loop -Doptimize=ReleaseSafe -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}"
    else
        zig build exp-host-loop "${ZIG_SSL_ARGS[@]}"
        zig build exp-host-loop -Doptimize=ReleaseSafe "${ZIG_SSL_ARGS[@]}"
    fi
fi

# ---------------------------------------------------------------------------
# 3. Stage 5B Short Lifecycle Soak (exercises Linux /proc/self in metrics.c)
# ---------------------------------------------------------------------------
if [[ "$WITH_SOAK" == "true" ]]; then
    echo ">>> [3/5] Stage 5B short lifecycle soak (Linux /proc/self metrics.c, static_only=${STATIC_ONLY})"
    if [[ "$WITH_ICE" == "true" ]]; then
        bash experiments/soak/run.sh --mode short --optimize ReleaseSafe --ice --libjuice-prefix "$LIBJUICE_PREFIX" "${SOAK_SSL_ARGS[@]}"
    else
        bash experiments/soak/run.sh --mode short --optimize Debug "${SOAK_SSL_ARGS[@]}"
    fi
else
    echo ">>> [3/5] Stage 5B short lifecycle soak: SKIPPED (--mode fast / --skip-soak)"
fi

# ---------------------------------------------------------------------------
# 4. Standalone Go Relay + Stage 5D Local Release Rehearsal
# ---------------------------------------------------------------------------
if [[ "$SKIP_RELAY" != "true" ]]; then
    echo ">>> [4/5] Standalone Go Relay (Linux amd64/arm64) + Stage 5D local release rehearsal (static_only=${STATIC_ONLY})"
    REHEARSAL_EXTRA=()
    if [[ "$WITH_ICE" == "true" ]]; then
        REHEARSAL_EXTRA+=(--libjuice-prefix "$LIBJUICE_PREFIX")
    fi
    REHEARSAL_BUNDLE_DIR="$WORK_DIR_PHYS/release_bundle"
    bash experiments/release/rehearsal.sh --ref HEAD --out "$REHEARSAL_BUNDLE_DIR" "${REHEARSAL_SSL_ARGS[@]}" "${REHEARSAL_EXTRA[@]}"
    bash experiments/release/rehearsal.sh --verify-bundle "$REHEARSAL_BUNDLE_DIR" --ref HEAD --smoke-matching-relay "${REHEARSAL_SSL_ARGS[@]}"
else
    echo ">>> [4/5] Go Relay & release rehearsal: SKIPPED (--skip-relay)"
fi

# ---------------------------------------------------------------------------
# 4b. Stage 5F True Multi-Process Shared-Identity E2E (zero-ICE + ICE)
# ---------------------------------------------------------------------------
if [[ "$WITH_MULTI_PROCESS" == "true" ]]; then
    echo ">>> [4b/5] Stage 5F true multi-process shared-identity E2E (zero-ICE Debug)"
    if [[ "$STATIC_ONLY" == "true" ]]; then
        zig build exp-multi-process -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}"
    else
        zig build exp-multi-process "${ZIG_SSL_ARGS[@]}"
    fi
    if [[ "$WITH_ICE" == "true" ]]; then
        echo ">>> [4c/5] Stage 5F true multi-process shared-identity E2E (ReleaseSafe + ICE)"
        if [[ "$HAS_STATIC_SSL" == "true" ]]; then
            zig build exp-multi-process -Doptimize=ReleaseSafe -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}" "-Dlibjuice-prefix=$LIBJUICE_PREFIX"
        else
            zig build exp-multi-process -Doptimize=ReleaseSafe "${ZIG_SSL_ARGS[@]}" "-Dlibjuice-prefix=$LIBJUICE_PREFIX"
        fi
        if grep -q '"exp-multi-process-impair"' build.zig; then
            echo ">>> [4d/5] Stage 5F Batch 3 multi-process controlled weak-network & concurrent stress (ReleaseSafe + ICE)"
            if [[ "$HAS_STATIC_SSL" == "true" ]]; then
                zig build exp-multi-process-impair -Doptimize=ReleaseSafe -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}" "-Dlibjuice-prefix=$LIBJUICE_PREFIX"
            else
                zig build exp-multi-process-impair -Doptimize=ReleaseSafe "${ZIG_SSL_ARGS[@]}" "-Dlibjuice-prefix=$LIBJUICE_PREFIX"
            fi
        fi
    fi
fi

# ---------------------------------------------------------------------------
# 4e. 0.5.0 F1/F2 Managed Relay Contacts & Single-Use Invites (ReleaseSafe)
# ---------------------------------------------------------------------------
if [[ "$WITH_MANAGED_RELAY" == "true" ]]; then
    echo ">>> [4e/5] 0.5.0/0.6.0 managed Relay, single-use invite, origin & Direct repair E2E (ReleaseSafe)"
    if [[ "$STATIC_ONLY" == "true" ]]; then
        zig build exp-relay-managed -j2 -Doptimize=ReleaseSafe -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}"
        zig build exp-relay-invite -j2 -Doptimize=ReleaseSafe -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}"
        zig build exp-origin-repair -j2 -Doptimize=ReleaseSafe -Dstatic-openssl=true "${ZIG_SSL_ARGS[@]}"
    else
        zig build exp-relay-managed -j2 -Doptimize=ReleaseSafe "${ZIG_SSL_ARGS[@]}"
        zig build exp-relay-invite -j2 -Doptimize=ReleaseSafe "${ZIG_SSL_ARGS[@]}"
        zig build exp-origin-repair -j2 -Doptimize=ReleaseSafe "${ZIG_SSL_ARGS[@]}"
    fi
fi

# ---------------------------------------------------------------------------
# 5. Scoped Orphan Process Check
# ---------------------------------------------------------------------------
echo ">>> [5/5] Scoped orphan process check (token=${RUN_TOKEN})"
check_scoped_orphans "$RUN_TOKEN" "$WORK_DIR_PHYS"
echo "PASS: Stage 5E native Linux verification complete (arch=${HOST_ARCH}, openssl=${SSL_VERSION}, layout=${SSL_LAYOUT}, static_only=${STATIC_ONLY}, ice=${WITH_ICE}, soak=${WITH_SOAK})"
