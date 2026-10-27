#!/usr/bin/env bash
# Builds the shared Rust core (liblanvpn.so) for Android ABIs and generates
# the Kotlin UniFFI bindings under android/app/src/main/java.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="${ROOT_DIR}/core"
JNI_OUT="${ROOT_DIR}/android/app/src/main/jniLibs"
KT_OUT="${ROOT_DIR}/android/app/src/main/java"

# Automatically pick up ~/Android toolchains if present and not already configured.
if [[ -z "${RUSTUP_HOME:-}" && -d "${HOME}/Android/rustup" ]]; then
  export RUSTUP_HOME="${HOME}/Android/rustup"
fi
if [[ -z "${CARGO_HOME:-}" && -d "${HOME}/Android/cargo" ]]; then
  export CARGO_HOME="${HOME}/Android/cargo"
  export PATH="${CARGO_HOME}/bin:${PATH}"
fi
if [[ -z "${ANDROID_HOME:-}" && -d "${HOME}/Android/Sdk" ]]; then
  export ANDROID_HOME="${HOME}/Android/Sdk"
  export ANDROID_SDK_ROOT="${ANDROID_HOME}"
fi
if [[ -z "${ANDROID_NDK_HOME:-}" && -n "${ANDROID_HOME:-}" && -d "${ANDROID_HOME}/ndk" ]]; then
  LATEST_NDK="$(ls -1 "${ANDROID_HOME}/ndk" | sort -V | tail -n 1)"
  if [[ -n "${LATEST_NDK}" ]]; then
    export ANDROID_NDK_HOME="${ANDROID_HOME}/ndk/${LATEST_NDK}"
  fi
fi

# NDK r28+ links 64-bit libraries with 16 KB page alignment by default, which Google Play
# requires for apps targeting Android 15 and newer.
if [[ -f "${ANDROID_NDK_HOME:-}/source.properties" ]]; then
  NDK_MAJOR="$(sed -n 's/^Pkg.Revision *= *\([0-9]*\).*/\1/p' "${ANDROID_NDK_HOME}/source.properties")"
  if [[ -n "${NDK_MAJOR}" && "${NDK_MAJOR}" -lt 28 ]]; then
    echo "error: Android NDK r${NDK_MAJOR} at ${ANDROID_NDK_HOME} is too old; r28 or newer is required" >&2
    echo "       (16 KB page-size alignment). Set ANDROID_NDK_HOME to a newer NDK." >&2
    exit 1
  fi
fi

ABIS=("arm64-v8a" "armeabi-v7a" "x86_64")
if [[ $# -gt 0 ]]; then
  ABIS=("$@")
fi

NDK_ARGS=()
for abi in "${ABIS[@]}"; do
  NDK_ARGS+=("-t" "${abi}")
done

mkdir -p "${JNI_OUT}" "${KT_OUT}"

echo "==> Building liblanvpn.so for Android ABIs: ${ABIS[*]}"
pushd "${CORE_DIR}" >/dev/null
cargo ndk "${NDK_ARGS[@]}" -P 26 -o "${JNI_OUT}" build --release --locked -p lanvpn
find "${JNI_OUT}" -name 'libboringtun*.so' -delete

SAMPLE_SO="${JNI_OUT}/${ABIS[0]}/liblanvpn.so"
echo "==> Generating Kotlin UniFFI bindings from ${SAMPLE_SO}"
cargo run --quiet --locked -p uniffi-bindgen -- generate \
  --library "${SAMPLE_SO}" \
  --language kotlin \
  --out-dir "${KT_OUT}" \
  --no-format
popd >/dev/null

echo "==> Android core build complete."
