#!/usr/bin/env bash
set -euo pipefail

# Standalone external consumer verification for `octoii_net`.
# Creates a temporary Zig package OUTSIDE this repository, imports `octoii_net`
# via standard `build.zig.zon` path dependency + `b.dependency("octoii_net", ...)`,
# builds it, inspects target format, dynamic/static OpenSSL linkage (both libssl
# and libcrypto), and ICE symbol presence/absence, and (for native runs) executes
# the consumer verification.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

STATIC_OPENSSL="false"
OPTIMIZE="Debug"
OPENSSL_PREFIX=""
LIBJUICE_PREFIX=""
TARGET=""
SYSROOT=""
BUILD_ONLY="false"
MINIMAL="false"
CONTRACT="false"
HOST_LOOP="false"
KEEP_TMP="false"
ICE="false"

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
        --libjuice-prefix)
            LIBJUICE_PREFIX="$2"
            ICE="true"
            shift 2
            ;;
        --target)
            TARGET="$2"
            shift 2
            ;;
        --sysroot)
            SYSROOT="$2"
            shift 2
            ;;
        --build-only)
            BUILD_ONLY="true"
            shift
            ;;
        --minimal)
            MINIMAL="true"
            shift
            ;;
        --contract)
            CONTRACT="true"
            shift
            ;;
        --host-loop)
            HOST_LOOP="true"
            shift
            ;;
        --ice)
            ICE="true"
            shift
            ;;
        --keep-tmp)
            KEEP_TMP="true"
            shift
            ;;
        -h|--help)
            cat <<'USAGE'
Usage: run.sh [options]
  --minimal                 Use the minimal public-API consumer (minimal.zig)
  --contract                Use the Stage 5C public API & error contract suite (contract.zig)
  --host-loop               Use the standalone single-loop kqueue/epoll consumer (host_loop.zig)
  --ice                     Enable optional libjuice ICE support
  --libjuice-prefix PATH    Use prebuilt target libjuice prefix (implies --ice)
  --static-openssl          Link static OpenSSL archives (libssl/libcrypto)
  --dynamic-openssl         Link dynamic OpenSSL libraries (default)
  --openssl-prefix PATH     Explicit target OpenSSL prefix (include/ + lib/ or lib64/)
  --target TRIPLE           Zig target triple (e.g. x86_64-linux-gnu, aarch64-ios.17.0)
  --sysroot PATH            Target sysroot passed to `zig build --sysroot`
  --build-only              Build and inspect linkage without executing the binary
  --optimize MODE           Debug | ReleaseSafe | ReleaseFast | ReleaseSmall
  --keep-tmp                Keep temporary consumer workspace on exit
USAGE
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
JUICE_PREFIX=""
if [[ "$ICE" == "true" ]]; then
    if [[ -n "$LIBJUICE_PREFIX" ]]; then
        JUICE_PREFIX="$(cd -P "$LIBJUICE_PREFIX" && pwd -P)"
    else
        if [[ -n "$TARGET" ]]; then
            echo "Cross-compiling with --ice requires --libjuice-prefix PATH for the target" >&2
            exit 2
        fi
        # shellcheck source=../release/deps.env
        source "$REPO_ROOT/experiments/release/deps.env"
        sh "$SCRIPT_DIR/../ice/upstream.sh" "$WORK_DIR"
        JUICE_PREFIX="$WORK_DIR_PHYS/libjuice-${LIBJUICE_VERSION}"
        mkdir -p "$JUICE_PREFIX/lib"
        ln -sf ../libjuice.a "$JUICE_PREFIX/lib/libjuice.a"
    fi
fi

if [[ "$HOST_LOOP" == "true" ]]; then
    cp "$SCRIPT_DIR/host_loop.zig" "$WORK_DIR/src/main.zig"
    CONSUMER_KIND="host_loop"
elif [[ "$CONTRACT" == "true" ]]; then
    cp "$SCRIPT_DIR/contract.zig" "$WORK_DIR/src/main.zig"
    CONSUMER_KIND="contract"
elif [[ "$MINIMAL" == "true" ]]; then
    cp "$SCRIPT_DIR/minimal.zig" "$WORK_DIR/src/main.zig"
    CONSUMER_KIND="minimal"
elif [[ "$ICE" == "true" ]]; then
    cp "$SCRIPT_DIR/ice.zig" "$WORK_DIR/src/main.zig"
    CONSUMER_KIND="ice"
else
    cp "$SCRIPT_DIR/main.zig" "$WORK_DIR/src/main.zig"
    CONSUMER_KIND="framing"
fi

if [[ -n "$OPENSSL_PREFIX" ]]; then
    OPENSSL_PREFIX="$(cd -P "$OPENSSL_PREFIX" && pwd -P)"
fi

IS_IOS_TARGET="false"
case "$TARGET" in
    aarch64-ios*) IS_IOS_TARGET="true" ;;
esac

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
if [[ "$ICE" == "true" ]]; then
    DEP_ARGS="$DEP_ARGS, .@\"libjuice-prefix\" = \"$JUICE_PREFIX\""
fi
if [[ -n "$OPENSSL_PREFIX" ]]; then
    DEP_ARGS="$DEP_ARGS, .@\"openssl-prefix\" = \"$OPENSSL_PREFIX\""
fi

EXPECT_ICE_ZIG="false"
if [[ "$ICE" == "true" ]]; then
    EXPECT_ICE_ZIG="true"
fi

if [[ "$IS_IOS_TARGET" == "true" ]]; then
    # Zig 0.17.1's built-in Mach-O linker does not resolve Xcode iPhoneOS27.2.sdk
    # libSystem.B.tbd symbols directly; emit the consumer object through the standard
    # `b.dependency("octoii_net", ...)` graph and perform the final link with Xcode ld64.
    cat > "$WORK_DIR/build.zig" <<EOF
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const octoii_dep = b.dependency("octoii_net", .{
        $DEP_ARGS,
    });
    const opts = b.addOptions();
    opts.addOption(bool, "expect_ice", $EXPECT_ICE_ZIG);

    const obj_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = octoii_dep.module("octoii_net") },
        },
    });
    obj_mod.addOptions("build_options", opts);

    const obj = b.addObject(.{
        .name = "octoii-consumer",
        .root_module = obj_mod,
    });
    const install_obj = b.addInstallFile(obj.getEmittedBin(), "obj/octoii-consumer.o");
    b.getInstallStep().dependOn(&install_obj.step);
}
EOF
else
    cat > "$WORK_DIR/build.zig" <<EOF
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const octoii_dep = b.dependency("octoii_net", .{
        $DEP_ARGS,
    });
    const opts = b.addOptions();
    opts.addOption(bool, "expect_ice", $EXPECT_ICE_ZIG);

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = octoii_dep.module("octoii_net") },
        },
    });
    exe_mod.addOptions("build_options", opts);

    const exe = b.addExecutable(.{
        .name = "octoii-consumer",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    b.step("run", "Run the standalone octoii_net consumer").dependOn(&run_cmd.step);
}
EOF
fi

find_llvm_tool() {
    local tool="$1"
    if command -v "$tool" >/dev/null 2>&1; then
        command -v "$tool"
    elif [[ -x "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/$tool" ]]; then
        printf '%s\n' "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/$tool"
    else
        return 1
    fi
}

inspect_ice_symbols() {
    local bin="$1"
    local bin_fmt="$2"
    local expect_ice="$3"
    local sym_file="$WORK_DIR_PHYS/syms.txt"
    local err_file="$WORK_DIR_PHYS/syms.err"
    local tool=""
    local tool_args=()

    # Prefer llvm-nm (handles Mach-O, ELF, and PE32+/COFF); fall back to llvm-objdump -t,
    # or native nm only when inspecting a native format.
    if tool="$(find_llvm_tool llvm-nm)"; then
        tool_args=("$tool" "$bin")
    elif tool="$(find_llvm_tool llvm-objdump)"; then
        tool_args=("$tool" -t "$bin")
    elif command -v nm >/dev/null 2>&1; then
        tool="$(command -v nm)"
        tool_args=("$tool" "$bin")
    elif command -v objdump >/dev/null 2>&1; then
        tool="$(command -v objdump)"
        tool_args=("$tool" -t "$bin")
    else
        echo "ERROR: symbol-check unverifiable (no llvm-nm, llvm-objdump, nm, or objdump available)" >&2
        return 1
    fi

    # Capture output to a regular file FIRST (no pipe under pipefail -> zero SIGPIPE risk)
    # and check tool exit code separately from symbol matching.
    local rc=0
    set +e
    "${tool_args[@]}" >"$sym_file" 2>"$err_file"
    rc=$?
    set -e

    if [[ "$rc" -ne 0 ]]; then
        echo "ERROR: symbol-check unverifiable ($tool exited $rc on $bin_fmt): $(head -n 3 "$err_file" | tr '\n' ' ')" >&2
        return 1
    fi

    local sym_count
    sym_count="$(wc -l < "$sym_file" | tr -d ' ')"
    if [[ "$sym_count" -eq 0 ]]; then
        echo "ERROR: symbol-check unverifiable (0 symbols returned by $tool; binary may be stripped)" >&2
        return 1
    fi

    # Verify an anchor symbol from OpenSSL/consumer exists so a stripped or unreadable
    # symbol table can never silently pass as "zero juice_create".
    if ! grep -Eq '(^|[[:space:]_])(SSL_new|SSL_new_listener|SSL_CTX_new|EVP_PKEY_new)($|[[:space:]@])' "$sym_file"; then
        echo "ERROR: symbol-check unverifiable (expected OpenSSL anchor symbol missing from $sym_count lines of $tool output; binary may be stripped)" >&2
        return 1
    fi

    local has_juice="false"
    if grep -Eq '(^|[[:space:]_])juice_create($|[[:space:]@])' "$sym_file"; then
        has_juice="true"
    fi

    if [[ "$expect_ice" == "true" ]]; then
        if [[ "$has_juice" != "true" ]]; then
            echo "ERROR: ICE positive control failed: expected juice_create symbol in --ice build, but none found ($tool, $sym_count symbols)" >&2
            return 1
        fi
        echo "==> Symbol check ($tool, $sym_count syms): PASS positive control (anchor=present, juice_create=present)"
    else
        if [[ "$has_juice" == "true" ]]; then
            echo "ERROR: ICE negative control failed: unexpected static juice_create symbol in default (no-ICE) build" >&2
            return 1
        fi
        echo "==> Symbol check ($tool, $sym_count syms): PASS negative control (anchor=present, juice_create=absent)"
    fi
}

echo "==> Consumer workspace: $WORK_DIR"
echo "==> Mode: kind=$CONSUMER_KIND target=${TARGET:-native} static-openssl=$STATIC_OPENSSL ice=$ICE optimize=$OPTIMIZE build-only=$BUILD_ONLY"

(
    cd "$WORK_DIR"
    BUILD_CMD=(zig build "-Doptimize=$OPTIMIZE")
    if [[ -n "$TARGET" ]]; then
        BUILD_CMD+=("-Dtarget=$TARGET")
    fi
    if [[ -n "$SYSROOT" ]]; then
        BUILD_CMD+=(--sysroot "$SYSROOT")
    fi
    "${BUILD_CMD[@]}"

    if [[ "$IS_IOS_TARGET" == "true" ]]; then
        if [[ "$STATIC_OPENSSL" != "true" || -z "$OPENSSL_PREFIX" ]]; then
            echo "iOS cross-link requires --static-openssl and --openssl-prefix PATH" >&2
            exit 2
        fi
        mkdir -p zig-out/bin
        SSL_LIB="$OPENSSL_PREFIX/lib"
        if [[ ! -f "$SSL_LIB/libssl.a" && -f "$OPENSSL_PREFIX/lib64/libssl.a" ]]; then
            SSL_LIB="$OPENSSL_PREFIX/lib64"
        fi
        IOS_LINK=(xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=17.0 -Os -Wl,-dead_strip
            zig-out/obj/octoii-consumer.o "$SSL_LIB/libssl.a" "$SSL_LIB/libcrypto.a")
        if [[ "$ICE" == "true" ]]; then
            JLIB="$JUICE_PREFIX/lib/libjuice.a"
            if [[ ! -f "$JLIB" && -f "$JUICE_PREFIX/lib64/libjuice.a" ]]; then
                JLIB="$JUICE_PREFIX/lib64/libjuice.a"
            fi
            IOS_LINK+=("$JLIB")
        fi
        IOS_LINK+=(-o zig-out/bin/octoii-consumer)
        "${IOS_LINK[@]}"
        binary=zig-out/bin/octoii-consumer
        echo "==> iOS final link: Xcode iphoneos ld64 (Zig 0.17.1 built-in Mach-O linker cannot resolve iPhoneOS27.2.sdk libSystem.B.tbd)"
    elif [[ -f zig-out/bin/octoii-consumer.exe ]]; then
        binary=zig-out/bin/octoii-consumer.exe
    else
        binary=zig-out/bin/octoii-consumer
    fi

    file_desc="$(file "$binary")"
    echo "==> Host $(uname -sm), Zig $(zig version), executable bytes: $(wc -c < "$binary" | tr -d ' ')"
    echo "==> Binary format: $file_desc"

    deps=""
    if grep -q 'Mach-O' <<< "$file_desc"; then
        deps="$(otool -L "$binary")"
        if command -v xcrun >/dev/null 2>&1; then
            xcrun vtool -show-build "$binary" 2>/dev/null | grep -E 'platform|minos' || true
        fi
    elif grep -q 'ELF' <<< "$file_desc"; then
        if command -v readelf >/dev/null 2>&1; then
            deps="$(readelf -d "$binary" | awk '/NEEDED/ {print $NF}')"
        elif objdump_bin="$(find_llvm_tool llvm-objdump || true)" && [[ -n "$objdump_bin" ]]; then
            deps="$("$objdump_bin" -p "$binary" | awk '/NEEDED/ {print $2}')"
        elif command -v objdump >/dev/null 2>&1; then
            deps="$(objdump -p "$binary" | awk '/NEEDED/ {print $2}')"
        elif [[ -z "$TARGET" ]] && command -v ldd >/dev/null 2>&1; then
            deps="$(ldd "$binary")"
        else
            echo "No ELF dependency inspector (readelf, llvm-objdump, objdump, or native ldd) available" >&2
            exit 1
        fi
    elif grep -q 'PE32' <<< "$file_desc"; then
        objdump_bin="$(find_llvm_tool llvm-objdump || true)"
        if [[ -n "$objdump_bin" ]]; then
            deps="$("$objdump_bin" -p "$binary" | awk '/DLL Name:/ {print $3}')"
        else
            echo "No PE dependency inspector (llvm-objdump) available" >&2
            exit 1
        fi
    else
        echo "Unrecognized executable format: $file_desc" >&2
        exit 1
    fi

    printf '%s\n' "$deps"

    has_dyn_ssl="false"
    has_dyn_crypto="false"
    if grep -Eqi '(^|[^[:alnum:]_])libssl([.-][0-9]+)*[.](dylib|so|dll)([^[:alnum:]]|$)' <<< "$deps"; then
        has_dyn_ssl="true"
    fi
    if grep -Eqi '(^|[^[:alnum:]_])libcrypto([.-][0-9]+)*[.](dylib|so|dll)([^[:alnum:]]|$)' <<< "$deps"; then
        has_dyn_crypto="true"
    fi

    if [[ "$STATIC_OPENSSL" == "true" ]]; then
        if [[ "$has_dyn_ssl" == "true" || "$has_dyn_crypto" == "true" ]]; then
            echo "Unexpected dynamic OpenSSL dependency in static build (libssl=$has_dyn_ssl, libcrypto=$has_dyn_crypto)" >&2
            exit 1
        fi
        echo "==> OpenSSL linkage check: PASS static (dynamic libssl=absent, libcrypto=absent)"
    else
        if [[ "$has_dyn_ssl" != "true" || "$has_dyn_crypto" != "true" ]]; then
            echo "Expected BOTH dynamic libssl and libcrypto dependencies in dynamic build (libssl=$has_dyn_ssl, libcrypto=$has_dyn_crypto)" >&2
            exit 1
        fi
        echo "==> OpenSSL linkage check: PASS dynamic (dynamic libssl=present, libcrypto=present)"
    fi

    if grep -Eqi '(^|[^[:alnum:]_])libjuice([.-][0-9]+)*[.](dylib|so|dll)([^[:alnum:]]|$)' <<< "$deps"; then
        echo "Unexpected dynamic libjuice dependency" >&2
        exit 1
    fi

    if grep -q 'PE32' <<< "$file_desc"; then
        win_obj="$(find .zig-cache/o -maxdepth 2 -name 'octoii-consumer_zcu.obj' 2>/dev/null | head -n 1 || true)"
        if [[ -n "$win_obj" && -f "$win_obj" ]]; then
            echo "==> PE32+ executable has no embedded COFF symtab (symbols in .pdb); inspecting linked COFF object $win_obj"
            inspect_ice_symbols "$win_obj" "COFF object for $file_desc" "$ICE"
        else
            echo "ERROR: symbol-check unverifiable for PE32+ (linked COFF object octoii-consumer_zcu.obj not found)" >&2
            exit 1
        fi
    else
        inspect_ice_symbols "$binary" "$file_desc" "$ICE"
    fi

    if [[ -n "$TARGET" ]]; then
        case "$TARGET" in
            x86_64-linux-*)
                grep -q 'ELF 64-bit.*x86-64' <<< "$file_desc" || { echo "Target mismatch: $file_desc" >&2; exit 1; }
                ;;
            aarch64-linux-*)
                grep -q 'ELF 64-bit.*aarch64' <<< "$file_desc" || { echo "Target mismatch: $file_desc" >&2; exit 1; }
                ;;
            x86_64-windows-*)
                grep -q 'PE32+.*x86-64' <<< "$file_desc" || { echo "Target mismatch: $file_desc" >&2; exit 1; }
                ;;
            aarch64-ios*)
                grep -q 'Mach-O 64-bit.*arm64' <<< "$file_desc" || { echo "Target mismatch: $file_desc" >&2; exit 1; }
                if command -v xcrun >/dev/null 2>&1; then
                    xcrun vtool -show-build "$binary" | grep -q 'platform IOS' || { echo "Expected platform IOS" >&2; exit 1; }
                fi
                ;;
            aarch64-macos*)
                grep -q 'Mach-O 64-bit.*arm64' <<< "$file_desc" || { echo "Target mismatch: $file_desc" >&2; exit 1; }
                ;;
            x86_64-macos*)
                grep -q 'Mach-O 64-bit.*x86_64' <<< "$file_desc" || { echo "Target mismatch: $file_desc" >&2; exit 1; }
                ;;
        esac
    fi

    if [[ "$BUILD_ONLY" == "true" ]]; then
        if [[ -n "$TARGET" ]]; then
            echo "==> Classification: cross-link (not executed on host)"
        else
            echo "==> Classification: native-build-only"
        fi
        exit 0
    fi

    if [[ -n "$TARGET" ]]; then
        echo "Refusing to execute non-native --target=$TARGET without --build-only" >&2
        exit 2
    fi

    echo "==> Classification: native-run"
    if [[ "$ICE" == "true" && "$MINIMAL" != "true" && "$CONTRACT" != "true" ]]; then
        cd "$REPO_ROOT/experiments/relay"
        for scenario in normal revoke shutdown budget ipv6 multi_candidate multi_conn_v4 multi_conn_v6; do
            OCTOII_ICE_CASE="$scenario" go test -v -count=1 -run '^TestStandalone$' -args -endpoints "$WORK_DIR_PHYS/$binary"
        done
    else
        "$binary"
    fi
)
