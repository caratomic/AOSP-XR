#!/usr/bin/env bash
# Reproducible VNDK-30 build (Linux x86_64 host) for AOSP Apache-2.0
# pure-software Gatekeeper 1.0 HAL (development/porting fallback: zero-key
# HMAC, in-memory throttle, non-TEE; incompatible with TEE-enrolled PINs).
# Links external/scrypt/lib/crypto/crypto_scrypt-neon.c (BSD-2-Clause, Tarsnap).
# Enforces -fno-rtti -fno-exceptions so runtime linking against VNDK-30 never fails.
set -euo pipefail

: "${AOSP:?set AOSP to the AOSP source tree root}"
OUT="${1:?usage: build_aosp_soft_gatekeeper.sh <output-path>}"

TC="${TC:-$AOSP/prebuilts/clang/host/linux-x86/clang-r536225/bin}"
VNDK="$AOSP/prebuilts/vndk/v30/arm64"
VNDK_CORE="$VNDK/arch-arm64-armv8-a/shared/vndk-core"
VNDK_SP="$VNDK/arch-arm64-armv8-a/shared/vndk-sp"
VNDK_INC="$VNDK/include"
SYSROOT="${SYSROOT:-$AOSP/out/soong/ndk/sysroot}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [ -z "${CRT_DIR:-}" ]; then
  CRT_BEG="$AOSP/out/soong/.intermediates/bionic/libc/crtbegin_dynamic/android_vendor_arm64_armv8-a/crtbegin_dynamic.o"
  CRT_END="$AOSP/out/soong/.intermediates/bionic/libc/crtend_android/android_vendor_arm64_armv8-a/crtend_android.o"
  if [ -f "$CRT_BEG" ] && [ -f "$CRT_END" ]; then
    mkdir -p "$TMP_DIR/crt"
    ln -s "$CRT_BEG" "$TMP_DIR/crt/crtbegin_dynamic.o"
    ln -s "$CRT_END" "$TMP_DIR/crt/crtend_android.o"
    CRT_DIR="$TMP_DIR/crt"
  else
    echo "ERROR: could not find android_vendor_arm64_armv8-a CRT objects; set CRT_DIR explicitly" >&2
    exit 1
  fi
fi

GK_SRC="$AOSP/hardware/interfaces/gatekeeper/1.0/software"
SCRYPT_DIR="$AOSP/external/scrypt"

INC_FLAGS=()
while IFS= read -r d; do
  [ -n "$d" ] && INC_FLAGS+=("-I$d")
done < <(find "$VNDK_INC/generated-headers" -type d -name "gen" | grep -E "android\.hidl\.|android\.hardware\.gatekeeper@1\.0" | sort)
if [ "${#INC_FLAGS[@]}" -eq 0 ]; then
  echo "ERROR: no VNDK-30 generated HIDL headers found under $VNDK_INC/generated-headers" >&2
  exit 1
fi

# Compile arm64 NEON scrypt (BSD-2-Clause, Tarsnap) as C object.
"$TC/clang" \
  --target=aarch64-linux-android30 \
  --sysroot="$SYSROOT" \
  -Os -g0 -fPIE -D_FORTIFY_SOURCE=2 -c \
  -DHAVE_CONFIG_H -DUSE_OPENSSL_PBKDF2 \
  -Wall -Werror -Wno-unused-variable \
  -ffile-prefix-map="$AOSP"=aosp \
  -I"$SCRYPT_DIR" \
  -I"$SCRYPT_DIR/lib/crypto" \
  -I"$SCRYPT_DIR/lib/util" \
  -I"$AOSP/external/boringssl/src/include" \
  "$SCRYPT_DIR/lib/crypto/crypto_scrypt-neon.c" \
  -o "$TMP_DIR/crypto_scrypt.o"

# Compile & link pure-software HIDL gatekeeper@1.0 service against VNDK-30 libs.
"$TC/clang++" \
  --target=aarch64-linux-android30 \
  --sysroot="$SYSROOT" \
  -B"$CRT_DIR" -L"$CRT_DIR" \
  -fuse-ld=lld \
  -std=c++17 -Os -g0 -s -fPIE -pie \
  -D_FORTIFY_SOURCE=2 \
  -fno-rtti -fno-exceptions \
  -nostdlib++ \
  -isystem "$AOSP/external/libcxx/include" \
  -Wall -Wextra -Werror -Wno-unused-parameter -Wno-inconsistent-missing-override \
  -ffile-prefix-map="$AOSP"=aosp \
  -I"$GK_SRC" \
  -I"$SCRYPT_DIR/lib/crypto" \
  -I"$VNDK_INC/system/gatekeeper/include" \
  -I"$AOSP/system/gatekeeper/include" \
  -I"$AOSP/external/boringssl/src/include" \
  "${INC_FLAGS[@]}" \
  -I"$VNDK_INC/system/libhidl/base/include" \
  -I"$VNDK_INC/system/libhidl/transport/include" \
  -I"$VNDK_INC/system/libhwbinder/include" \
  -I"$VNDK_INC/system/logging/liblog/include" \
  -I"$VNDK_INC/system/core/libutils/include" \
  -I"$VNDK_INC/system/core/libcutils/include" \
  -I"$VNDK_INC/system/libbase/include" \
  -I"$VNDK_INC/hardware/libhardware/include" \
  -I"$AOSP/system/libhidl/base/include" \
  -I"$AOSP/system/libhidl/transport/include" \
  -I"$AOSP/system/libhwbinder/include" \
  -I"$AOSP/system/logging/liblog/include" \
  -I"$AOSP/system/core/libutils/include" \
  -I"$AOSP/system/core/libcutils/include" \
  -I"$AOSP/system/libbase/include" \
  -I"$AOSP/hardware/libhardware/include" \
  -Wl,--build-id=none -Wl,-z,max-page-size=4096 -Wl,-z,relro,-z,now \
  -Wl,--no-undefined -Wl,--allow-shlib-undefined \
  "$GK_SRC/service.cpp" \
  "$GK_SRC/SoftGateKeeperDevice.cpp" \
  "$TMP_DIR/crypto_scrypt.o" \
  "$VNDK_CORE/android.hardware.gatekeeper@1.0.so" \
  "$VNDK_CORE/libgatekeeper.so" \
  "$VNDK_CORE/libcrypto.so" \
  "$VNDK_SP/libhidlbase.so" \
  "$VNDK_SP/libutils.so" \
  "$VNDK_SP/libbase.so" \
  "$VNDK_SP/libhardware.so" \
  "$VNDK_SP/libc++.so" \
  -llog -ldl -lm \
  -o "$OUT"

"$TC/llvm-strip" --strip-all "$OUT"

DYN_SYMS="$("$TC/llvm-readelf" --dyn-syms "$OUT")"
if printf '%s\n' "$DYN_SYMS" | grep " UND " | grep -qE "_ZTI|_ZTS|_ZTVN10__cxxabiv1|__cxa_throw|__cxa_allocate_exception|__cxa_begin_catch|__cxa_end_catch|__cxa_rethrow|_Unwind_|__gxx_personality"; then
  echo "ERROR: forbidden RTTI/exception undefined symbol in $OUT" >&2
  exit 1
fi
if ! "$TC/llvm-readelf" -lW "$OUT" | grep -q "GNU_RELRO"; then
  echo "ERROR: missing GNU_RELRO segment in $OUT" >&2
  exit 1
fi
if ! "$TC/llvm-readelf" -dW "$OUT" | grep -q "BIND_NOW"; then
  echo "ERROR: missing BIND_NOW flag in $OUT" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$OUT"
else
  shasum -a 256 "$OUT"
fi
