#!/usr/bin/env bash
# Builds the shared Rust core for iOS, generates the Swift UniFFI bindings under
# ios/Shared/Generated, and assembles ios/Frameworks/LanVpnCore.xcframework with an iOS
# device slice (aarch64-apple-ios) and an Apple Silicon simulator slice (aarch64-apple-ios-sim).
#
# Runs on macOS (Xcode toolchain) or on Linux. On Linux the core is cross-compiled without an
# iOS SDK using clang and llvm-ar (from IOS_CROSS_CC / IOS_CROSS_AR, PATH, or the Android NDK);
# copy the resulting ios/ directory to a Mac and build the app there with Xcode. The Mac does
# not need a Rust toolchain.
#
# Pass --device-only to skip the simulator slice (e.g. for device-only IPA builds in CI), or
# --bindings-only to generate only the Swift/C bindings from a host build.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="${ROOT_DIR}/core"
GEN_DIR="${ROOT_DIR}/ios/Shared/Generated"
XCFRAMEWORK_DIR="${ROOT_DIR}/ios/Frameworks/LanVpnCore.xcframework"
DEVICE_TARGET="aarch64-apple-ios"
SIM_TARGET="aarch64-apple-ios-sim"

if [[ -z "${RUSTUP_HOME:-}" && -d "${HOME}/Android/rustup" ]]; then
  export RUSTUP_HOME="${HOME}/Android/rustup"
fi
if [[ -z "${CARGO_HOME:-}" && -d "${HOME}/Android/cargo" ]]; then
  export CARGO_HOME="${HOME}/Android/cargo"
  export PATH="${CARGO_HOME}/bin:${PATH}"
fi

generate_swift_bindings() {
  cargo run --quiet --locked -p uniffi-bindgen -- generate \
    --library "$1" \
    --language swift \
    --out-dir "${GEN_DIR}" \
    --no-format
}

copy_license_notices() {
  cp "${ROOT_DIR}/LICENSE" "${GEN_DIR}/LICENSE.txt"
  cp "${ROOT_DIR}/THIRD_PARTY_NOTICES.md" "${GEN_DIR}/THIRD_PARTY_NOTICES.txt"
}

# Points cargo and the cc crate at clang/llvm-ar for the iOS targets on a non-macOS host.
setup_cross_compile() {
  local cc="${IOS_CROSS_CC:-}"
  local ar="${IOS_CROSS_AR:-}"
  if [[ -z "${cc}" || -z "${ar}" ]]; then
    if command -v clang >/dev/null 2>&1 && command -v llvm-ar >/dev/null 2>&1; then
      cc="${cc:-$(command -v clang)}"
      ar="${ar:-$(command -v llvm-ar)}"
    else
      local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-${HOME}/Android/Sdk}}"
      local ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:-${ANDROID_NDK_ROOT:-}}}"
      if [[ -z "${ndk}" && -d "${sdk}/ndk" ]]; then
        ndk="${sdk}/ndk/$(ls -1 "${sdk}/ndk" | sort -V | tail -n 1)"
      fi
      if [[ -n "${ndk}" && -x "${ndk}/toolchains/llvm/prebuilt/linux-x86_64/bin/clang" ]]; then
        cc="${cc:-${ndk}/toolchains/llvm/prebuilt/linux-x86_64/bin/clang}"
        ar="${ar:-${ndk}/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar}"
      elif command -v clang >/dev/null 2>&1; then
        local ver_ar
        ver_ar="$(compgen -c llvm-ar- 2>/dev/null | sort -V | tail -n 1 || true)"
        if [[ -n "${ver_ar}" ]]; then
          cc="${cc:-$(command -v clang)}"
          ar="${ar:-$(command -v "${ver_ar}")}"
        fi
      fi
    fi
  fi
  if [[ ! -x "${cc}" || ! -x "${ar}" ]]; then
    echo "error: cross-compiling for iOS needs clang and llvm-ar; install them or set" >&2
    echo "       IOS_CROSS_CC / IOS_CROSS_AR (the Android NDK's clang works)." >&2
    exit 1
  fi
  echo "==> Cross-compiling for iOS with ${cc}"

  local cross_dir="${CORE_DIR}/target/ios-cross"
  mkdir -p "${cross_dir}/include"

  # ring (via boringtun) is the only C code in the dependency tree. Built with
  # RING_CORE_NOSTDLIBINC it needs no libc headers; the one iOS SDK header it includes,
  # <TargetConditionals.h>, only defines macros that ring never reads.
  cat > "${cross_dir}/include/TargetConditionals.h" <<'EOF'
#pragma once
#define TARGET_OS_MAC 1
#define TARGET_OS_OSX 0
#define TARGET_OS_IPHONE 1
#define TARGET_OS_IOS 1
EOF

  # The app links only the static library, but cargo also links the cdylib that boringtun
  # declares, which would need the iOS SDK. Write an empty placeholder instead.
  cat > "${cross_dir}/noop-linker" <<'EOF'
#!/bin/sh
out=""
want=0
scan() {
  for a in "$@"; do
    if [ "${want}" = 1 ]; then out="${a}"; want=0; continue; fi
    case "${a}" in
      -o) want=1 ;;
      @*) while IFS= read -r line; do scan "${line}"; done < "${a#@}" ;;
    esac
  done
}
scan "$@"
if [ -n "${out}" ]; then : > "${out}"; fi
EOF
  chmod +x "${cross_dir}/noop-linker"

  # The cc crate runs xcrun unless SDKROOT names an existing directory.
  export SDKROOT="${cross_dir}"
  # The placeholder libraries have nothing to strip.
  export CARGO_PROFILE_RELEASE_STRIP=false
  local cflags="-nostdlibinc -DRING_CORE_NOSTDLIBINC=1 -I${cross_dir}/include"
  local target var
  for target in "${TARGETS[@]}"; do
    var="${target//-/_}"
    export "CC_${var}=${cc}" "AR_${var}=${ar}" "CFLAGS_${var}=${cflags}"
    export "CARGO_TARGET_$(echo "${var}" | tr '[:lower:]' '[:upper:]')_LINKER=${cross_dir}/noop-linker"
  done
}

mkdir -p "${GEN_DIR}"
cd "${CORE_DIR}"

DEVICE_ONLY=0
case "${1:-}" in
  --bindings-only)
    echo "==> Building host library to extract UniFFI metadata"
    cargo build --locked -p lanvpn
    HOST_LIB="target/debug/liblanvpn.so"
    if [[ -f "target/debug/liblanvpn.dylib" ]]; then
      HOST_LIB="target/debug/liblanvpn.dylib"
    fi
    generate_swift_bindings "${HOST_LIB}"
    copy_license_notices
    echo "==> Swift bindings generated in ${GEN_DIR}"
    exit 0
    ;;
  --device-only)
    DEVICE_ONLY=1
    ;;
  "")
    ;;
  *)
    echo "usage: $0 [--bindings-only | --device-only]" >&2
    exit 2
    ;;
esac

TARGETS=("${DEVICE_TARGET}")
if [[ "${DEVICE_ONLY}" -eq 0 ]]; then
  TARGETS+=("${SIM_TARGET}")
fi

export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"

echo "==> Ensuring Rust iOS targets are installed"
rustup target add "${TARGETS[@]}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  setup_cross_compile
fi

for target in "${TARGETS[@]}"; do
  echo "==> Building liblanvpn.a for ${target}"
  cargo rustc --locked -p lanvpn --lib --release --target "${target}" --crate-type staticlib
done
DEVICE_LIB="target/${DEVICE_TARGET}/release/liblanvpn.a"
SIM_LIB="target/${SIM_TARGET}/release/liblanvpn.a"

echo "==> Generating Swift UniFFI bindings into ${GEN_DIR}"
generate_swift_bindings "${DEVICE_LIB}"
copy_license_notices

HEADERS_DIR="target/ios-headers"
rm -rf "${HEADERS_DIR}" "${XCFRAMEWORK_DIR}"
mkdir -p "${HEADERS_DIR}" "$(dirname "${XCFRAMEWORK_DIR}")"
mv "${GEN_DIR}/lanvpnFFI.h" "${HEADERS_DIR}/lanvpnFFI.h"
mv "${GEN_DIR}/lanvpnFFI.modulemap" "${HEADERS_DIR}/module.modulemap"

echo "==> Creating ${XCFRAMEWORK_DIR}"
if command -v xcodebuild >/dev/null 2>&1; then
  XC_ARGS=(-library "${DEVICE_LIB}" -headers "${HEADERS_DIR}")
  if [[ "${DEVICE_ONLY}" -eq 0 ]]; then
    XC_ARGS+=(-library "${SIM_LIB}" -headers "${HEADERS_DIR}")
  fi
  xcodebuild -create-xcframework "${XC_ARGS[@]}" -output "${XCFRAMEWORK_DIR}"
else
  # The same layout and Info.plist that `xcodebuild -create-xcframework` writes.
  SLICES=("ios-arm64:${DEVICE_LIB}")
  if [[ "${DEVICE_ONLY}" -eq 0 ]]; then
    SLICES+=("ios-arm64-simulator:${SIM_LIB}")
  fi
  for slice in "${SLICES[@]}"; do
    mkdir -p "${XCFRAMEWORK_DIR}/${slice%%:*}"
    cp "${slice#*:}" "${XCFRAMEWORK_DIR}/${slice%%:*}/"
    cp -R "${HEADERS_DIR}" "${XCFRAMEWORK_DIR}/${slice%%:*}/Headers"
  done
  {
    cat <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>AvailableLibraries</key>
    <array>
        <dict>
            <key>BinaryPath</key>
            <string>liblanvpn.a</string>
            <key>HeadersPath</key>
            <string>Headers</string>
            <key>LibraryIdentifier</key>
            <string>ios-arm64</string>
            <key>LibraryPath</key>
            <string>liblanvpn.a</string>
            <key>SupportedArchitectures</key>
            <array>
                <string>arm64</string>
            </array>
            <key>SupportedPlatform</key>
            <string>ios</string>
        </dict>
EOF
    if [[ "${DEVICE_ONLY}" -eq 0 ]]; then
      cat <<'EOF'
        <dict>
            <key>BinaryPath</key>
            <string>liblanvpn.a</string>
            <key>HeadersPath</key>
            <string>Headers</string>
            <key>LibraryIdentifier</key>
            <string>ios-arm64-simulator</string>
            <key>LibraryPath</key>
            <string>liblanvpn.a</string>
            <key>SupportedArchitectures</key>
            <array>
                <string>arm64</string>
            </array>
            <key>SupportedPlatform</key>
            <string>ios</string>
            <key>SupportedPlatformVariant</key>
            <string>simulator</string>
        </dict>
EOF
    fi
    cat <<'EOF'
    </array>
    <key>CFBundlePackageType</key>
    <string>XFWK</string>
    <key>XCFrameworkFormatVersion</key>
    <string>1.0</string>
</dict>
</plist>
EOF
  } > "${XCFRAMEWORK_DIR}/Info.plist"
fi

echo "==> iOS XCFramework and Swift bindings ready."
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "==> Next: copy ios/ to a Mac, then run 'xcodegen generate' in ios/ and build in Xcode."
fi
