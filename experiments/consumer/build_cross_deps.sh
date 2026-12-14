#!/usr/bin/env bash
set -euo pipefail

# Reproducible, zero-global-install builder for target-native OpenSSL 3.6.3 and
# optional libjuice 1.7.6 cross-compilation dependencies (Stage 5A).
#
# All downloads and build outputs stay strictly inside `--out` (and optional
# `--cache-dir`), never modifying system directories or this git checkout.
#
# Usage:
#   bash experiments/consumer/build_cross_deps.sh --out /tmp/octoii-cross-deps \
#     [--targets linux-x86_64,linux-arm64,windows-x86_64,ios-arm64] \
#     [--cache-dir /tmp/octoii-src-cache] [--no-ice] [--jobs 6]

OPENSSL_VERSION="3.6.3"
OPENSSL_SHA256="243a86649cf6f23eeb6a2ff2456e09e5d77dd9018a54d3d96b0c6bdd6ba6c7f1"
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"

LIBJUICE_VERSION="1.7.6"
LIBJUICE_SHA256="eeff67ebd5c163e219d93dc1957ec0c60bf9d9e3df5fcf4e7560fdd71d4db062"
LIBJUICE_URL="https://codeload.github.com/paullouisageneau/libjuice/tar.gz/refs/tags/v${LIBJUICE_VERSION}"

OUT_DIR=""
CACHE_DIR=""
TARGETS=""
WITH_ICE="true"
JOBS=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out) OUT_DIR="$2"; shift 2 ;;
        --cache-dir) CACHE_DIR="$2"; shift 2 ;;
        --targets) TARGETS="$2"; shift 2 ;;
        --no-ice) WITH_ICE="false"; shift ;;
        --with-ice) WITH_ICE="true"; shift ;;
        --jobs) JOBS="$2"; shift 2 ;;
        -h|--help)
            sed -n '4,14p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -z "$OUT_DIR" ]]; then
    echo "Error: --out DIR is required (keep build artifacts outside the repository)" >&2
    exit 2
fi

if [[ -z "$JOBS" ]]; then
    if command -v nproc >/dev/null 2>&1; then
        JOBS="$(nproc)"
    elif command -v sysctl >/dev/null 2>&1; then
        JOBS="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
    else
        JOBS=4
    fi
fi

if [[ -z "$TARGETS" ]]; then
    TARGETS="linux-x86_64,linux-arm64,windows-x86_64"
    if [[ "$(uname -s)" == "Darwin" ]] && xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
        TARGETS="${TARGETS},ios-arm64"
    fi
fi

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd -P "$OUT_DIR" && pwd -P)"
if [[ -z "$CACHE_DIR" ]]; then
    CACHE_DIR="$OUT_DIR/src-cache"
fi
mkdir -p "$CACHE_DIR" "$OUT_DIR/bin"
CACHE_DIR="$(cd -P "$CACHE_DIR" && pwd -P)"

verify_sha256() {
    local expected="$1"
    local file="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        echo "${expected}  ${file}" | sha256sum -c -
    else
        echo "${expected}  ${file}" | shasum -a 256 -c -
    fi
}

OPENSSL_TGZ="$CACHE_DIR/openssl-${OPENSSL_VERSION}.tar.gz"
if [[ ! -f "$OPENSSL_TGZ" ]]; then
    echo "==> Downloading OpenSSL ${OPENSSL_VERSION}..."
    curl -fsSL --max-time 180 "$OPENSSL_URL" -o "$OPENSSL_TGZ"
fi
verify_sha256 "$OPENSSL_SHA256" "$OPENSSL_TGZ"

LIBJUICE_TGZ="$CACHE_DIR/libjuice-${LIBJUICE_VERSION}.tar.gz"
if [[ "$WITH_ICE" == "true" ]]; then
    if [[ ! -f "$LIBJUICE_TGZ" ]]; then
        echo "==> Downloading libjuice ${LIBJUICE_VERSION}..."
        curl -fsSL --max-time 60 "$LIBJUICE_URL" -o "$LIBJUICE_TGZ"
    fi
    verify_sha256 "$LIBJUICE_SHA256" "$LIBJUICE_TGZ"
fi

make_zig_wrappers() {
    local tag="$1"
    local zig_target="$2"
    cat > "$OUT_DIR/bin/${tag}-cc" <<EOF
#!/bin/sh
exec zig cc -target ${zig_target} "\$@"
EOF
    cat > "$OUT_DIR/bin/${tag}-ar" <<EOF
#!/bin/sh
exec zig ar "\$@"
EOF
    cat > "$OUT_DIR/bin/${tag}-ranlib" <<EOF
#!/bin/sh
exec zig ranlib "\$@"
EOF
    chmod +x "$OUT_DIR/bin/${tag}-cc" "$OUT_DIR/bin/${tag}-ar" "$OUT_DIR/bin/${tag}-ranlib"
}

build_openssl_target() {
    local tag="$1"
    local ossl_target="$2"
    shift 2
    local out="$OUT_DIR/openssl-${tag}"
    if [[ -f "$out/lib/libssl.a" && -f "$out/lib/libcrypto.a" ]]; then
        echo "==> Reusing existing OpenSSL at $out"
        return 0
    fi
    echo "==> Building OpenSSL ${OPENSSL_VERSION} for ${tag} (${ossl_target})..."
    local work="$OUT_DIR/.work-openssl-${tag}"
    rm -rf "$work" "$out"
    mkdir -p "$work" "$out"
    tar -xzf "$OPENSSL_TGZ" -C "$work"
    (
        cd "$work/openssl-${OPENSSL_VERSION}"
        if [[ "$tag" == "ios-arm64" ]]; then
            ./Configure "$ossl_target" "$@" --prefix="$out" --libdir=lib -Os
        else
            CC="$OUT_DIR/bin/${tag}-cc" AR="$OUT_DIR/bin/${tag}-ar" RANLIB="$OUT_DIR/bin/${tag}-ranlib" \
                ./Configure "$ossl_target" "$@" --prefix="$out" --libdir=lib -Os
        fi
        make -s -j"$JOBS" build_libs
        mkdir -p "$out/lib" "$out/include"
        cp -R include/openssl "$out/include/"
        cp libssl.a libcrypto.a "$out/lib/"
        for f in libssl.so* libcrypto.so*; do
            if [[ -e "$f" ]]; then cp -P "$f" "$out/lib/"; fi
        done
    )
    rm -rf "$work"
}

build_libjuice_target() {
    local tag="$1"
    local cc_cmd="$2"
    local ar_cmd="$3"
    local out="$OUT_DIR/libjuice-${tag}"
    if [[ -f "$out/lib/libjuice.a" ]]; then
        echo "==> Reusing existing libjuice at $out"
        return 0
    fi
    echo "==> Building libjuice ${LIBJUICE_VERSION} for ${tag}..."
    local work="$OUT_DIR/.work-libjuice-${tag}"
    rm -rf "$work" "$out"
    mkdir -p "$work" "$out/include" "$out/lib"
    tar -xzf "$LIBJUICE_TGZ" -C "$work"
    (
        cd "$work/libjuice-${LIBJUICE_VERSION}"
        if [[ "$tag" == "windows-x86_64" ]]; then
            for f in src/*.c; do
                "$cc_cmd" -O2 -DNO_SERVER -DUSE_NETTLE=0 -DJUICE_STATIC -Iinclude/juice -c "$f" -o "${f%.c}.o"
            done
            "$ar_cmd" cr "$out/lib/libjuice.a" src/*.o
        else
            make -s -j"$JOBS" CC="$cc_cmd" AR="$ar_cmd" NO_SERVER=1 libjuice.a
            cp libjuice.a "$out/lib/"
        fi
        cp -R include/juice "$out/include/"
    )
    rm -rf "$work"
}

MATRIX_ARGS=()
IFS=',' read -r -a TARGET_LIST <<< "$TARGETS"
for tgt in "${TARGET_LIST[@]}"; do
    case "$tgt" in
        linux-x86_64)
            make_zig_wrappers linux-x86_64 x86_64-linux-gnu
            build_openssl_target linux-x86_64 linux-x86_64 no-tests no-module
            MATRIX_ARGS+=(--linux-x86_64-openssl "$OUT_DIR/openssl-linux-x86_64")
            if [[ "$WITH_ICE" == "true" ]]; then
                build_libjuice_target linux-x86_64 "$OUT_DIR/bin/linux-x86_64-cc" "$OUT_DIR/bin/linux-x86_64-ar"
                MATRIX_ARGS+=(--linux-x86_64-libjuice "$OUT_DIR/libjuice-linux-x86_64")
            fi
            ;;
        linux-arm64)
            make_zig_wrappers linux-arm64 aarch64-linux-gnu
            build_openssl_target linux-arm64 linux-aarch64 no-tests no-module
            MATRIX_ARGS+=(--linux-arm64-openssl "$OUT_DIR/openssl-linux-arm64")
            if [[ "$WITH_ICE" == "true" ]]; then
                build_libjuice_target linux-arm64 "$OUT_DIR/bin/linux-arm64-cc" "$OUT_DIR/bin/linux-arm64-ar"
                MATRIX_ARGS+=(--linux-arm64-libjuice "$OUT_DIR/libjuice-linux-arm64")
            fi
            ;;
        windows-x86_64)
            make_zig_wrappers windows-x86_64 x86_64-windows-gnu
            build_openssl_target windows-x86_64 mingw64 no-shared no-tests no-module
            MATRIX_ARGS+=(--windows-x86_64-openssl "$OUT_DIR/openssl-windows-x86_64")
            if [[ "$WITH_ICE" == "true" ]]; then
                build_libjuice_target windows-x86_64 "$OUT_DIR/bin/windows-x86_64-cc" "$OUT_DIR/bin/windows-x86_64-ar"
                MATRIX_ARGS+=(--windows-x86_64-libjuice "$OUT_DIR/libjuice-windows-x86_64")
            fi
            ;;
        ios-arm64)
            if [[ "$(uname -s)" != "Darwin" ]] || ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
                echo "Error: ios-arm64 requires macOS with Xcode iPhoneOS SDK" >&2
                exit 2
            fi
            build_openssl_target ios-arm64 ios64-xcrun no-shared no-tests no-module -miphoneos-version-min=17.0
            MATRIX_ARGS+=(--ios-arm64-openssl "$OUT_DIR/openssl-ios-arm64")
            if [[ "$WITH_ICE" == "true" ]]; then
                cat > "$OUT_DIR/bin/ios-arm64-cc" <<'EOF'
#!/bin/sh
exec xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=17.0 "$@"
EOF
                cat > "$OUT_DIR/bin/ios-arm64-ar" <<'EOF'
#!/bin/sh
exec xcrun --sdk iphoneos ar "$@"
EOF
                chmod +x "$OUT_DIR/bin/ios-arm64-cc" "$OUT_DIR/bin/ios-arm64-ar"
                build_libjuice_target ios-arm64 "$OUT_DIR/bin/ios-arm64-cc" "$OUT_DIR/bin/ios-arm64-ar"
                MATRIX_ARGS+=(--ios-arm64-libjuice "$OUT_DIR/libjuice-ios-arm64")
            fi
            ;;
        *)
            echo "Unknown target '$tgt' (supported: linux-x86_64, linux-arm64, windows-x86_64, ios-arm64)" >&2
            exit 2
            ;;
    esac
done

echo ""
echo "==> Target-native cross-dependencies ready under: $OUT_DIR"
echo "==> Run the Stage 5A cross-link matrix with:"
printf 'bash experiments/consumer/matrix.sh --skip-native'
for arg in "${MATRIX_ARGS[@]}"; do
    printf ' %q' "$arg"
done
printf '\n'
