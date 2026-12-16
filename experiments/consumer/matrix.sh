#!/usr/bin/env bash
set -euo pipefail

# Reproducible Stage 5A SDK compatibility & cross-platform build matrix.
# Strictly separates:
#   - native-run          : built and executed natively on the host
#   - cross-link          : cross-compiled and cross-linked against target-native libs (not executed)
#   - compile-only        : translated/compiled successfully without target link
#   - negative-guard      : expected-fail negative test proving no host-library leakage
#   - missing-target-deps : skipped because target sysroot/OpenSSL/NDK/static archives were not supplied
#
# Never installs global packages, never modifies OS settings, and never mixes
# host libraries into cross-compilation targets.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

NATIVE_OPENSSL_PREFIX=""
NATIVE_LIBJUICE_PREFIX=""
SKIP_NATIVE="false"
RUN_ICE="false"

LINUX_X86_64_OPENSSL=""
LINUX_X86_64_LIBJUICE=""
LINUX_ARM64_OPENSSL=""
LINUX_ARM64_LIBJUICE=""
WINDOWS_X86_64_OPENSSL=""
WINDOWS_X86_64_LIBJUICE=""
IOS_ARM64_OPENSSL=""
IOS_ARM64_LIBJUICE=""
IOS_SYSROOT=""
ANDROID_ARM64_OPENSSL=""
ANDROID_SYSROOT=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --native-openssl-prefix) NATIVE_OPENSSL_PREFIX="$2"; shift 2 ;;
        --native-libjuice-prefix) NATIVE_LIBJUICE_PREFIX="$2"; RUN_ICE="true"; shift 2 ;;
        --with-ice) RUN_ICE="true"; shift ;;
        --skip-native) SKIP_NATIVE="true"; shift ;;
        --linux-x86_64-openssl) LINUX_X86_64_OPENSSL="$2"; shift 2 ;;
        --linux-x86_64-libjuice) LINUX_X86_64_LIBJUICE="$2"; shift 2 ;;
        --linux-arm64-openssl) LINUX_ARM64_OPENSSL="$2"; shift 2 ;;
        --linux-arm64-libjuice) LINUX_ARM64_LIBJUICE="$2"; shift 2 ;;
        --windows-x86_64-openssl) WINDOWS_X86_64_OPENSSL="$2"; shift 2 ;;
        --windows-x86_64-libjuice) WINDOWS_X86_64_LIBJUICE="$2"; shift 2 ;;
        --ios-arm64-openssl) IOS_ARM64_OPENSSL="$2"; shift 2 ;;
        --ios-arm64-libjuice) IOS_ARM64_LIBJUICE="$2"; shift 2 ;;
        --ios-sysroot) IOS_SYSROOT="$2"; shift 2 ;;
        --android-arm64-openssl) ANDROID_ARM64_OPENSSL="$2"; shift 2 ;;
        --android-sysroot) ANDROID_SYSROOT="$2"; shift 2 ;;
        -h|--help)
            cat <<'USAGE'
Usage: matrix.sh [options]
  --native-openssl-prefix PATH    Explicit OpenSSL prefix for native host runs (required for native static OpenSSL on Linux)
  --native-libjuice-prefix PATH   Prebuilt native libjuice prefix (enables ICE matrix)
  --with-ice                      Run native ICE matrix (builds libjuice in tmp if no prefix)
  --skip-native                   Skip native host matrix
  --linux-x86_64-openssl PATH     Target OpenSSL prefix for x86_64-linux-gnu
  --linux-x86_64-libjuice PATH    Target libjuice prefix for x86_64-linux-gnu
  --linux-arm64-openssl PATH      Target OpenSSL prefix for aarch64-linux-gnu
  --linux-arm64-libjuice PATH     Target libjuice prefix for aarch64-linux-gnu
  --windows-x86_64-openssl PATH   Target OpenSSL prefix for x86_64-windows-gnu
  --windows-x86_64-libjuice PATH  Target libjuice prefix for x86_64-windows-gnu
  --ios-arm64-openssl PATH        Target OpenSSL prefix for aarch64-ios.17.0
  --ios-arm64-libjuice PATH       Target libjuice prefix for aarch64-ios.17.0
  --ios-sysroot PATH              iPhoneOS SDK sysroot (auto-queried via xcrun on macOS if omitted)
  --android-arm64-openssl PATH    Target OpenSSL prefix for aarch64-linux-android
  --android-sysroot PATH          Android NDK sysroot

To build target-native OpenSSL 3.6.3 and libjuice 1.7.6 outside this repo without global installs:
  bash experiments/consumer/build_cross_deps.sh --out /tmp/octoii-cross-deps
USAGE
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -n "$NATIVE_OPENSSL_PREFIX" ]]; then
    NATIVE_OPENSSL_PREFIX="$(cd -P "$NATIVE_OPENSSL_PREFIX" && pwd -P)"
fi

RESULTS=()
record() {
    local label="$1"
    local kind="$2"
    local status="$3"
    local detail="$4"
    RESULTS+=("${label}|${kind}|${status}|${detail}")
    printf '[MATRIX] %-44s | %-19s | %-6s | %s\n' "$label" "$kind" "$status" "$detail"
}

has_static_openssl_archives() {
    local prefix="$1"
    if [[ -z "$prefix" ]]; then
        return 1
    fi
    if [[ -f "$prefix/lib/libssl.a" && -f "$prefix/lib/libcrypto.a" ]]; then
        return 0
    fi
    if [[ -f "$prefix/lib64/libssl.a" && -f "$prefix/lib64/libcrypto.a" ]]; then
        return 0
    fi
    return 1
}

detect_native_static_prefix() {
    if [[ -n "$NATIVE_OPENSSL_PREFIX" ]]; then
        if has_static_openssl_archives "$NATIVE_OPENSSL_PREFIX"; then
            printf '%s\n' "$NATIVE_OPENSSL_PREFIX"
            return 0
        fi
        return 1
    fi
    if [[ "$(uname -s)" == "Darwin" ]]; then
        local cand=""
        for cand in /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3 /opt/homebrew/opt/openssl /usr/local/opt/openssl; do
            if has_static_openssl_archives "$cand"; then
                printf '%s\n' "$cand"
                return 0
            fi
        done
    fi
    return 1
}

select_foreign_guard_target() {
    local os_s arch_m
    os_s="$(uname -s)"
    arch_m="$(uname -m)"
    case "${os_s}:${arch_m}" in
        Darwin:*)               printf '%s\n' "x86_64-linux-gnu" ;;
        Linux:x86_64|Linux:amd64) printf '%s\n' "aarch64-linux-gnu" ;;
        Linux:aarch64|Linux:arm64) printf '%s\n' "x86_64-linux-gnu" ;;
        *)                      printf '%s\n' "x86_64-windows-gnu" ;;
    esac
}

run_host_leak_negative_guard() {
    local guard_target
    guard_target="$(select_foreign_guard_target)"
    echo ">>> guard:no-host-openssl-leak (foreign target=${guard_target}, no -Dopenssl-prefix)"

    local guard_rc=0
    local guard_out=""
    set +e
    guard_out="$(zig build check -Dtarget="$guard_target" --verbose 2>&1)"
    guard_rc=$?
    set -e

    # 1. Must fail (non-zero): cross-compiling without target OpenSSL must NOT succeed via host libs.
    if [[ "$guard_rc" -eq 0 ]]; then
        echo "FAIL: cross-compile for ${guard_target} unexpectedly succeeded without -Dopenssl-prefix!" >&2
        printf '%s\n' "$guard_out" >&2
        exit 1
    fi

    # 2. Must NOT pass or reference host OpenSSL paths (Homebrew or host pkg-config) or host Darwin SDK.
    local forbidden_patterns=(
        '/opt/homebrew/(opt|Cellar)/openssl'
        '/usr/local/(opt|Cellar)/openssl'
        'MacOSX[0-9.]*\.sdk'
        'not an ELF file'
        'invalid platform'
        'incompatible target'
        'file in wrong format'
    )
    if command -v pkg-config >/dev/null 2>&1; then
        local pc_inc pc_lib
        pc_inc="$(pkg-config --variable=includedir libssl 2>/dev/null || true)"
        pc_lib="$(pkg-config --variable=libdir libssl 2>/dev/null || true)"
        if [[ -n "$pc_inc" ]]; then
            forbidden_patterns+=("-I[[:space:]]*${pc_inc}")
        fi
        if [[ -n "$pc_lib" ]]; then
            forbidden_patterns+=("-L[[:space:]]*${pc_lib}")
        fi
    fi

    local pat=""
    for pat in "${forbidden_patterns[@]}"; do
        if grep -Eq -- "$pat" <<< "$guard_out"; then
            echo "FAIL: host OpenSSL/SDK path or host-binary format error leaked into ${guard_target} (matched: $pat)!" >&2
            printf '%s\n' "$guard_out" >&2
            exit 1
        fi
    done

    # A broken build script or unavailable compiler must not pass the negative test.
    if ! grep -Fq -- "-target $guard_target" <<< "$guard_out" ||
       ! grep -Ei 'error:.*openssl/[^ ]+\.h.*(not found|no such file|cannot open)' <<< "$guard_out" >/dev/null; then
        echo "FAIL: expected a missing target OpenSSL header for $guard_target" >&2
        printf '%s\n' "$guard_out" >&2
        exit 1
    fi
    record "guard:no-host-openssl-leak" "negative-guard" "PASS" "foreign ${guard_target} missing target OpenSSL headers (rc=${guard_rc}), no host paths detected"
}

run_native_sdk_test() {
    local label="$1"
    shift
    echo ">>> $label"
    local args=(zig build test "$@")
    if [[ -n "$NATIVE_OPENSSL_PREFIX" ]]; then
        args+=("-Dopenssl-prefix=$NATIVE_OPENSSL_PREFIX")
    fi
    "${args[@]}" --summary all
    record "$label" "native-run" "PASS" "zig build test $*"
}

run_native_consumer() {
    local label="$1"
    shift
    echo ">>> $label"
    local args=(bash experiments/consumer/run.sh "$@")
    if [[ -n "$NATIVE_OPENSSL_PREFIX" ]]; then
        args+=(--openssl-prefix "$NATIVE_OPENSSL_PREFIX")
    fi
    "${args[@]}"
    record "$label" "native-run" "PASS" "run.sh $*"
}

run_zon_paths_package_test() {
    echo ">>> native:zon-paths-package (real build.zig.zon .paths via zig fetch --debug-hash)"
    local tmp_root
    tmp_root="$(mktemp -d "${TMPDIR:-/tmp}/octoii-zon-pkg.XXXXXX")"
    local cleanup_needed="true"
    local stage_dir="$tmp_root/stage/octoii-net"
    local pkg_dir="$tmp_root/pkg"
    local app_dir="$tmp_root/app"
    mkdir -p "$stage_dir" "$pkg_dir" "$app_dir/src"

    # Stage the entire working tree (INCLUDING tests/, experiments/, docs/, relay/; excluding only VCS/build caches)
    # so Zig's own `zig fetch --debug-hash` parses build.zig.zon `.paths` and selects the exact packaged files.
    local item=""
    for item in * .gitignore; do
        [[ -e "$item" ]] || continue
        case "$item" in .git|.zig-cache|zig-out) continue ;; esac
        cp -R "$item" "$stage_dir/"
    done
    COPYFILE_DISABLE=1 tar -C "$tmp_root/stage" -czf "$tmp_root/repo.tar.gz" octoii-net

    local fetch_out
    fetch_out="$(zig fetch --debug-hash "$tmp_root/repo.tar.gz" 2>&1)"
    local orig_hash
    orig_hash="$(printf '%s\n' "$fetch_out" | tail -n 1)"
    local pkg_files
    pkg_files="$(printf '%s\n' "$fetch_out" | awk '/^file: [0-9a-f]+: / {sub(/^file: [0-9a-f]+: /, ""); print}')"

    if [[ -z "$pkg_files" || -z "$orig_hash" ]]; then
        echo "FAIL: zig fetch --debug-hash returned empty file list or hash" >&2
        printf '%s\n' "$fetch_out" >&2
        rm -rf "$tmp_root"
        exit 1
    fi

    # Verify distributable consumer docs (`README.md` + `rfcs/*.md`) ARE packaged while
    # development/experiment/relay trees remain excluded by build.zig.zon `.paths`.
    local req_doc=""
    for req_doc in \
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
        if ! grep -qx "$req_doc" <<< "$pkg_files"; then
            echo "FAIL: build.zig.zon .paths did not include distributable doc: $req_doc" >&2
            printf '%s\n' "$pkg_files" >&2
            rm -rf "$tmp_root"
            exit 1
        fi
    done
    if grep -Eq '^(tests|experiments|relay|docs)/' <<< "$pkg_files"; then
        echo "FAIL: build.zig.zon .paths unexpectedly included dev/experiment/internal-doc files" >&2
        printf '%s\n' "$pkg_files" >&2
        rm -rf "$tmp_root"
        exit 1
    fi

    # Materialize the exact Zig-selected file list and confirm `zig fetch` yields the identical hash.
    local rel=""
    while IFS= read -r rel; do
        [[ -n "$rel" ]] || continue
        mkdir -p "$pkg_dir/$(dirname "$rel")"
        cp "$stage_dir/$rel" "$pkg_dir/$rel"
    done <<< "$pkg_files"

    COPYFILE_DISABLE=1 tar -C "$tmp_root" -czf "$tmp_root/pkg-only.tar.gz" pkg
    local repack_hash
    repack_hash="$(zig fetch "$tmp_root/pkg-only.tar.gz")"
    if [[ "$repack_hash" != "$orig_hash" ]]; then
        echo "FAIL: repackaged .paths hash mismatch ($repack_hash != $orig_hash)" >&2
        rm -rf "$tmp_root"
        exit 1
    fi

    cp experiments/consumer/minimal.zig "$app_dir/src/main.zig"
    cat > "$app_dir/build.zig.zon" <<'EOF'
.{
    .name = .octoii_pkg_consumer,
    .version = "0.1.0",
    .fingerprint = 0xbb6afa67df646d0f,
    .minimum_zig_version = "0.17.0",
    .dependencies = .{
        .octoii_net = .{ .path = "../pkg" },
    },
    .paths = .{ "build.zig", "build.zig.zon", "src" },
}
EOF

    local dep_args=".target = target, .optimize = optimize"
    if [[ -n "$NATIVE_OPENSSL_PREFIX" ]]; then
        dep_args="${dep_args}, .@\"openssl-prefix\" = \"${NATIVE_OPENSSL_PREFIX}\""
    fi

    cat > "$app_dir/build.zig" <<EOF
const std = @import("std");
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const dep = b.dependency("octoii_net", .{ $dep_args });
    const opts = b.addOptions();
    opts.addOption(bool, "expect_ice", false);
    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "octoii_net", .module = dep.module("octoii_net") }},
    });
    exe_mod.addOptions("build_options", opts);
    const exe = b.addExecutable(.{
        .name = "pkg-consumer",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);
    b.step("run", "run").dependOn(&b.addRunArtifact(exe).step);
}
EOF

    (
        cd "$app_dir"
        zig build
        if [[ -n "$NATIVE_OPENSSL_PREFIX" ]]; then
            # Verify explicit --native-openssl-prefix was actually propagated (RPATH/RUNPATH or dylib path).
            if [[ "$(uname -s)" == "Darwin" ]]; then
                otool -l zig-out/bin/pkg-consumer | awk '/cmd LC_RPATH/{r=1;next} r && /path /{print; r=0}' | grep -F "$NATIVE_OPENSSL_PREFIX/" >/dev/null || {
                    echo "FAIL: --native-openssl-prefix ($NATIVE_OPENSSL_PREFIX) not present in pkg-consumer LC_RPATH" >&2
                    exit 1
                }
            elif command -v readelf >/dev/null 2>&1; then
                readelf -d zig-out/bin/pkg-consumer | grep -E 'RPATH|RUNPATH' | grep -F "$NATIVE_OPENSSL_PREFIX/" >/dev/null || {
                    echo "FAIL: --native-openssl-prefix ($NATIVE_OPENSSL_PREFIX) not present in pkg-consumer RPATH/RUNPATH" >&2
                    exit 1
                }
            elif command -v objdump >/dev/null 2>&1; then
                objdump -p zig-out/bin/pkg-consumer | grep -E 'RPATH|RUNPATH' | grep -F "$NATIVE_OPENSSL_PREFIX/" >/dev/null || {
                    echo "FAIL: --native-openssl-prefix ($NATIVE_OPENSSL_PREFIX) not present in pkg-consumer RPATH/RUNPATH" >&2
                    exit 1
                }
            else
                echo "FAIL: cannot verify explicit OpenSSL prefix without readelf or objdump" >&2
                exit 1
            fi
        fi
        ./zig-out/bin/pkg-consumer
    )

    local prefix_note="auto"
    if [[ -n "$NATIVE_OPENSSL_PREFIX" ]]; then
        prefix_note="explicit-prefix-verified"
    fi
    rm -rf "$tmp_root"
    record "native:zon-paths-package" "native-run" "PASS" "zig fetch .paths hash=${orig_hash} (${prefix_note})"
}

echo "=== Stage 5A Matrix: Host $(uname -sm), Zig $(zig version) ==="

run_host_leak_negative_guard

if [[ "$SKIP_NATIVE" != "true" ]]; then
    NATIVE_STATIC_PREFIX="$(detect_native_static_prefix || true)"

    run_native_sdk_test "native:sdk-test:Debug:dynamic" -Doptimize=Debug -Dstatic-openssl=false
    run_native_sdk_test "native:sdk-test:ReleaseSafe:dynamic" -Doptimize=ReleaseSafe -Dstatic-openssl=false

    run_native_consumer "native:minimal:Debug:dynamic" --minimal --optimize Debug --dynamic-openssl
    run_native_consumer "native:minimal:ReleaseSafe:dynamic" --minimal --optimize ReleaseSafe --dynamic-openssl
    run_native_consumer "native:framing:Debug:dynamic" --optimize Debug --dynamic-openssl
    run_zon_paths_package_test

    if [[ -n "$NATIVE_STATIC_PREFIX" ]]; then
        run_native_sdk_test "native:sdk-test:Debug:static" -Doptimize=Debug -Dstatic-openssl=true
        run_native_sdk_test "native:sdk-test:ReleaseSafe:static" -Doptimize=ReleaseSafe -Dstatic-openssl=true
        run_native_consumer "native:minimal:Debug:static" --minimal --optimize Debug --static-openssl
        run_native_consumer "native:minimal:ReleaseSafe:static" --minimal --optimize ReleaseSafe --static-openssl
        run_native_consumer "native:framing:ReleaseSafe:static" --optimize ReleaseSafe --static-openssl
    else
        record "native:static-openssl-cases" "missing-target-deps" "SKIP" "no native libssl.a/libcrypto.a found; pass --native-openssl-prefix PATH or run bash experiments/consumer/static.sh"
    fi

    if [[ "$RUN_ICE" == "true" ]]; then
        JUICE_TMP=""
        JUICE_PREF="$NATIVE_LIBJUICE_PREFIX"
        if [[ -z "$JUICE_PREF" ]]; then
            JUICE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/octoii-matrix-juice.XXXXXX")"
            trap 'rm -rf "$JUICE_TMP"' EXIT
            # shellcheck source=../release/deps.env
            source "$REPO_ROOT/experiments/release/deps.env"
            sh experiments/ice/upstream.sh "$JUICE_TMP"
            JUICE_PREF="$(cd -P "$JUICE_TMP/libjuice-${LIBJUICE_VERSION}" && pwd -P)"
            mkdir -p "$JUICE_PREF/lib"
            ln -sf ../libjuice.a "$JUICE_PREF/lib/libjuice.a"
        fi
        run_native_sdk_test "native:sdk-test:Debug:dynamic+ice" -Doptimize=Debug -Dstatic-openssl=false "-Dlibjuice-prefix=$JUICE_PREF"
        run_native_consumer "native:minimal:Debug:dynamic+ice" --minimal --optimize Debug --dynamic-openssl --libjuice-prefix "$JUICE_PREF"
        run_native_consumer "native:ice-suite:Debug:dynamic+ice" --optimize Debug --dynamic-openssl --libjuice-prefix "$JUICE_PREF"
        if [[ -n "$NATIVE_STATIC_PREFIX" ]]; then
            run_native_sdk_test "native:sdk-test:ReleaseSafe:static+ice" -Doptimize=ReleaseSafe -Dstatic-openssl=true "-Dlibjuice-prefix=$JUICE_PREF"
            run_native_consumer "native:minimal:ReleaseSafe:static+ice" --minimal --optimize ReleaseSafe --static-openssl --libjuice-prefix "$JUICE_PREF"
            run_native_consumer "native:ice-suite:ReleaseSafe:static+ice" --optimize ReleaseSafe --static-openssl --libjuice-prefix "$JUICE_PREF"
        else
            record "native:static+ice-cases" "missing-target-deps" "SKIP" "pass --native-openssl-prefix PATH with libssl.a/libcrypto.a for static+ICE"
        fi
    fi
fi

run_cross_target() {
    local tag="$1"
    local triple="$2"
    local ssl_prefix="$3"
    local juice_prefix="$4"
    local try_dynamic="$5"
    local sysroot="$6"

    if [[ -z "$ssl_prefix" ]]; then
        record "${tag}:all" "missing-target-deps" "SKIP" "no target OpenSSL prefix provided for ${triple} (build via experiments/consumer/build_cross_deps.sh)"
        return 0
    fi

    local extra_zig=()
    local extra_run=()
    if [[ -n "$sysroot" ]]; then
        extra_zig+=(--sysroot "$sysroot")
        extra_run+=(--sysroot "$sysroot")
    fi

    echo ">>> ${tag}:sdk-check:Debug:static"
    zig build check -Dtarget="$triple" -Doptimize=Debug -Dstatic-openssl=true -Dopenssl-prefix="$ssl_prefix" ${extra_zig[@]+"${extra_zig[@]}"}
    record "${tag}:sdk-check:Debug:static" "cross-link" "PASS" "zig build check ${triple} static"

    echo ">>> ${tag}:minimal:ReleaseSafe:static"
    bash experiments/consumer/run.sh --minimal --target "$triple" --optimize ReleaseSafe --static-openssl --openssl-prefix "$ssl_prefix" --build-only ${extra_run[@]+"${extra_run[@]}"}
    record "${tag}:minimal:ReleaseSafe:static" "cross-link" "PASS" "consumer ${triple} ReleaseSafe static"

    if [[ "$try_dynamic" == "true" ]]; then
        echo ">>> ${tag}:sdk-check:Debug:dynamic"
        zig build check -Dtarget="$triple" -Doptimize=Debug -Dstatic-openssl=false -Dopenssl-prefix="$ssl_prefix" ${extra_zig[@]+"${extra_zig[@]}"}
        record "${tag}:sdk-check:Debug:dynamic" "cross-link" "PASS" "zig build check ${triple} dynamic"

        echo ">>> ${tag}:minimal:ReleaseSafe:dynamic"
        bash experiments/consumer/run.sh --minimal --target "$triple" --optimize ReleaseSafe --dynamic-openssl --openssl-prefix "$ssl_prefix" --build-only ${extra_run[@]+"${extra_run[@]}"}
        record "${tag}:minimal:ReleaseSafe:dynamic" "cross-link" "PASS" "consumer ${triple} ReleaseSafe dynamic"
    fi

    if [[ -n "$juice_prefix" ]]; then
        echo ">>> ${tag}:sdk-check:ReleaseSafe:static+ice"
        zig build check -Dtarget="$triple" -Doptimize=ReleaseSafe -Dstatic-openssl=true -Dopenssl-prefix="$ssl_prefix" -Dlibjuice-prefix="$juice_prefix" ${extra_zig[@]+"${extra_zig[@]}"}
        record "${tag}:sdk-check:ReleaseSafe:static+ice" "cross-link" "PASS" "zig build check ${triple} static+ice"

        echo ">>> ${tag}:minimal:ReleaseSafe:static+ice"
        bash experiments/consumer/run.sh --minimal --target "$triple" --optimize ReleaseSafe --static-openssl --openssl-prefix "$ssl_prefix" --libjuice-prefix "$juice_prefix" --build-only ${extra_run[@]+"${extra_run[@]}"}
        record "${tag}:minimal:ReleaseSafe:static+ice" "cross-link" "PASS" "consumer ${triple} ReleaseSafe static+ice"
    fi
}

run_cross_target "linux-x86_64" "x86_64-linux-gnu" "$LINUX_X86_64_OPENSSL" "$LINUX_X86_64_LIBJUICE" "true" ""
run_cross_target "linux-arm64" "aarch64-linux-gnu" "$LINUX_ARM64_OPENSSL" "$LINUX_ARM64_LIBJUICE" "true" ""
run_cross_target "windows-x86_64" "x86_64-windows-gnu" "$WINDOWS_X86_64_OPENSSL" "$WINDOWS_X86_64_LIBJUICE" "false" ""

if [[ -n "$IOS_ARM64_OPENSSL" ]]; then
    if [[ -z "$IOS_SYSROOT" ]] && command -v xcrun >/dev/null 2>&1; then
        IOS_SYSROOT="$(xcrun --sdk iphoneos --show-sdk-path)"
    fi
    if [[ -z "$IOS_SYSROOT" ]]; then
        record "ios-arm64:all" "missing-target-deps" "SKIP" "Xcode iPhoneOS SDK sysroot not available"
    else
        echo ">>> ios-arm64:minimal:ReleaseSafe:static (build.zig.zon obj + Xcode iphoneos ld64)"
        bash experiments/consumer/run.sh --minimal --target aarch64-ios.17.0 --optimize ReleaseSafe \
            --static-openssl --openssl-prefix "$IOS_ARM64_OPENSSL" --sysroot "$IOS_SYSROOT" --build-only
        record "ios-arm64:minimal:ReleaseSafe:static" "cross-link" "PASS" "aarch64-ios.17.0 static (Xcode ld64; Zig 0.17.1 Mach-O linker misses iPhoneOS27.2 libSystem.B.tbd)"

        if [[ -n "$IOS_ARM64_LIBJUICE" ]]; then
            echo ">>> ios-arm64:minimal:ReleaseSafe:static+ice (build.zig.zon obj + Xcode iphoneos ld64)"
            bash experiments/consumer/run.sh --minimal --target aarch64-ios.17.0 --optimize ReleaseSafe \
                --static-openssl --openssl-prefix "$IOS_ARM64_OPENSSL" --libjuice-prefix "$IOS_ARM64_LIBJUICE" \
                --sysroot "$IOS_SYSROOT" --build-only
            record "ios-arm64:minimal:ReleaseSafe:static+ice" "cross-link" "PASS" "aarch64-ios.17.0 static+ice (Xcode ld64)"
        fi
    fi
else
    record "ios-arm64:all" "missing-target-deps" "SKIP" "no target OpenSSL prefix provided for aarch64-ios.17.0 (build via experiments/consumer/build_cross_deps.sh)"
fi

if [[ -n "$ANDROID_ARM64_OPENSSL" && -n "$ANDROID_SYSROOT" ]]; then
    run_cross_target "android-arm64" "aarch64-linux-android" "$ANDROID_ARM64_OPENSSL" "" "false" "$ANDROID_SYSROOT"
else
    record "android-arm64:all" "missing-target-deps" "SKIP" "Android NDK sysroot and target OpenSSL 3.5+ not provided"
fi

echo ""
echo "=== Stage 5A Matrix Summary ==="
printf '%-44s | %-19s | %-6s | %s\n' "Case" "Verification Level" "Result" "Detail"
printf '%-44s-+-%-19s-+-%-6s-+-%s\n' "--------------------------------------------" "-------------------" "------" "----------------------------------------"
for row in "${RESULTS[@]}"; do
    IFS='|' read -r col1 col2 col3 col4 <<< "$row"
    printf '%-44s | %-19s | %-6s | %s\n' "$col1" "$col2" "$col3" "$col4"
done
