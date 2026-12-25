#!/usr/bin/env bash
# Reproducible VNDK-30 build (Linux x86_64 host) for a self-contained AOSP
# Apache-2.0 pure-software Keymaster 4.1 HAL (development/porting fallback:
# SecurityLevel::SOFTWARE, non-TEE, zero QSEECOM dependency).
# Fixes AuthorizeUpdateOrFinish KM_TAG_AUTH_TIMEOUT handling so lockscreen
# patterns/PINs decrypt SyntheticPassword blobs cleanly with SoftGateKeeper.
# Enforces -fno-rtti -fno-exceptions -D_FORTIFY_SOURCE=2 -Wl,-z,relro,-z,now.
set -euo pipefail

: "${AOSP:?set AOSP to the AOSP source tree root}"
OUT="${1:?usage: build_aosp_soft_km41.sh <output-path>}"

TC="${TC:-$AOSP/prebuilts/clang/host/linux-x86/clang-r536225/bin}"
VNDK="$AOSP/prebuilts/vndk/v30/arm64"
VNDK_CORE="$VNDK/arch-arm64-armv8-a/shared/vndk-core"
VNDK_SP="$VNDK/arch-arm64-armv8-a/shared/vndk-sp"
VNDK_INC="$VNDK/include"
SYSROOT="${SYSROOT:-$AOSP/out/soong/ndk/sysroot}"

TMP_DIR="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do
    kill "$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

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

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KM_ROOT="$AOSP/system/keymaster"
KM_IFACE="$AOSP/hardware/interfaces/keymaster"
CPPBOR_DIR="$AOSP/system/libcppbor"

INC_FLAGS=()
while IFS= read -r d; do
  [ -n "$d" ] && INC_FLAGS+=("-I$d")
done < <(find "$VNDK_INC/generated-headers" -type d -name "gen" | grep -E "android\.hidl\.|android\.hardware\.keymaster@(3\.0|4\.0|4\.1)" | LC_ALL=C sort)
if [ "${#INC_FLAGS[@]}" -eq 0 ]; then
  echo "ERROR: no VNDK-30 generated HIDL headers found under $VNDK_INC/generated-headers" >&2
  exit 1
fi

COMMON_INC=(
  -I"$KM_ROOT/include"
  -I"$KM_ROOT/ng/include"
  -I"$KM_ROOT/cppcose/include"
  -I"$KM_ROOT"
  -I"$KM_IFACE/4.0/support/include"
  -I"$KM_IFACE/4.1/support/include"
  -I"$CPPBOR_DIR/include/cppbor"
  -I"$CPPBOR_DIR/include"
  -I"$VNDK_INC/external/boringssl/src/include"
  -include "$SCRIPT_DIR/src/aosp_soft_km41_bssl30_compat.h"
  "${INC_FLAGS[@]}"
  -I"$AOSP/hardware/libhardware/include"
  -I"$AOSP/system/core/libsystem/include"
  -I"$VNDK_INC/system/core/include"
  -I"$AOSP/system/core/include"
  -I"$VNDK_INC/system/libhidl/base/include"
  -I"$VNDK_INC/system/libhidl/transport/include"
  -I"$VNDK_INC/system/libhwbinder/include"
  -I"$VNDK_INC/system/logging/liblog/include"
  -I"$VNDK_INC/system/core/libutils/include"
  -I"$VNDK_INC/system/core/libcutils/include"
  -I"$VNDK_INC/system/libbase/include"
  -I"$VNDK_INC/hardware/libhardware/include"
  -I"$AOSP/system/libhidl/base/include"
  -I"$AOSP/system/libhidl/transport/include"
  -I"$AOSP/system/libhwbinder/include"
  -I"$AOSP/system/logging/liblog/include"
  -I"$AOSP/system/core/libutils/include"
  -I"$AOSP/system/core/libcutils/include"
  -I"$AOSP/system/libbase/include"
)

OBJ_DIR="$TMP_DIR/objs"
mkdir -p "$OBJ_DIR"
OBJS=()

# Compile C object (OCB software keyblob cipher, Apache-2.0/ISC per system/keymaster/NOTICE).
"$TC/clang" \
  --target=aarch64-linux-android30 \
  --sysroot="$SYSROOT" \
  -Os -g0 -fPIE -D_FORTIFY_SOURCE=2 -ffunction-sections -fdata-sections -c \
  -Wall -Werror -Wno-unused-const-variable \
  -ffile-prefix-map="$AOSP"=aosp \
  "${COMMON_INC[@]}" \
  "$KM_ROOT/key_blob_utils/ocb.c" \
  -o "$OBJ_DIR/ocb.o"
OBJS+=("$OBJ_DIR/ocb.o")

# Compile VNDK-30 BoringSSL compat shims strictly against VNDK-30 headers.
"$TC/clang" \
  --target=aarch64-linux-android30 \
  --sysroot="$SYSROOT" \
  -Os -g0 -fPIE -D_FORTIFY_SOURCE=2 -ffunction-sections -fdata-sections -c \
  -Wall -Wextra -Werror \
  -ffile-prefix-map="$SCRIPT_DIR"=aosp-stage-c-init \
  -I"$VNDK_INC/external/boringssl/src/include" \
  "$SCRIPT_DIR/src/aosp_soft_km41_bssl30_compat.c" \
  -o "$OBJ_DIR/bssl30_compat.o"
OBJS+=("$OBJ_DIR/bssl30_compat.o")

CPP_SRCS=(
  # libkeymaster_portable + libkeymaster_messages
  "$KM_ROOT/android_keymaster/android_keymaster.cpp"
  "$KM_ROOT/android_keymaster/android_keymaster_messages.cpp"
  "$KM_ROOT/android_keymaster/android_keymaster_utils.cpp"
  "$KM_ROOT/android_keymaster/authorization_set.cpp"
  "$KM_ROOT/android_keymaster/keymaster_configuration.cpp"
  "$KM_ROOT/android_keymaster/keymaster_enforcement.cpp"
  "$KM_ROOT/android_keymaster/keymaster_tags.cpp"
  "$KM_ROOT/android_keymaster/logger.cpp"
  "$KM_ROOT/android_keymaster/operation.cpp"
  "$KM_ROOT/android_keymaster/operation_table.cpp"
  "$KM_ROOT/android_keymaster/pure_soft_secure_key_storage.cpp"
  "$KM_ROOT/android_keymaster/remote_provisioning_utils.cpp"
  "$KM_ROOT/android_keymaster/serializable.cpp"
  "$KM_ROOT/key_blob_utils/auth_encrypted_key_blob.cpp"
  "$KM_ROOT/key_blob_utils/integrity_assured_key_blob.cpp"
  "$KM_ROOT/key_blob_utils/ocb_utils.cpp"
  "$KM_ROOT/key_blob_utils/software_keyblobs.cpp"
  "$KM_ROOT/km_openssl/aes_key.cpp"
  "$KM_ROOT/km_openssl/aes_operation.cpp"
  "$KM_ROOT/km_openssl/asymmetric_key.cpp"
  "$KM_ROOT/km_openssl/asymmetric_key_factory.cpp"
  "$KM_ROOT/km_openssl/attestation_record.cpp"
  "$KM_ROOT/km_openssl/attestation_utils.cpp"
  "$KM_ROOT/km_openssl/block_cipher_operation.cpp"
  "$KM_ROOT/km_openssl/certificate_utils.cpp"
  "$KM_ROOT/km_openssl/ckdf.cpp"
  "$KM_ROOT/km_openssl/curve25519_key.cpp"
  "$KM_ROOT/km_openssl/ec_key.cpp"
  "$KM_ROOT/km_openssl/ec_key_factory.cpp"
  "$KM_ROOT/km_openssl/ecdh_operation.cpp"
  "$KM_ROOT/km_openssl/ecdsa_operation.cpp"
  "$KM_ROOT/km_openssl/ecies_kem.cpp"
  "$KM_ROOT/km_openssl/hkdf.cpp"
  "$KM_ROOT/km_openssl/hmac.cpp"
  "$KM_ROOT/km_openssl/hmac_key.cpp"
  "$KM_ROOT/km_openssl/hmac_operation.cpp"
  "$KM_ROOT/km_openssl/iso18033kdf.cpp"
  "$KM_ROOT/km_openssl/kdf.cpp"
  "$KM_ROOT/km_openssl/nist_curve_key_exchange.cpp"
  "$KM_ROOT/km_openssl/openssl_err.cpp"
  "$KM_ROOT/km_openssl/openssl_utils.cpp"
  "$KM_ROOT/km_openssl/rsa_key.cpp"
  "$KM_ROOT/km_openssl/rsa_key_factory.cpp"
  "$KM_ROOT/km_openssl/rsa_operation.cpp"
  "$KM_ROOT/km_openssl/soft_keymaster_enforcement.cpp"
  "$KM_ROOT/km_openssl/software_random_source.cpp"
  "$KM_ROOT/km_openssl/symmetric_key.cpp"
  "$KM_ROOT/km_openssl/triple_des_key.cpp"
  "$KM_ROOT/km_openssl/triple_des_operation.cpp"
  "$KM_ROOT/km_openssl/wrapped_key.cpp"
  # libpuresoftkeymasterdevice + libsoft_attestation_cert
  "$KM_ROOT/contexts/pure_soft_keymaster_context.cpp"
  "$KM_ROOT/contexts/pure_soft_remote_provisioning_context.cpp"
  "$KM_ROOT/contexts/soft_attestation_cert.cpp"
  "$KM_ROOT/contexts/soft_attestation_context.cpp"
  "$KM_ROOT/contexts/soft_keymaster_logger.cpp"
  # libcppbor + libcppcose_rkp (statically linked for PureSoftKeymasterContext)
  "$CPPBOR_DIR/src/cppbor.cpp"
  "$CPPBOR_DIR/src/cppbor_parse.cpp"
  "$KM_ROOT/cppcose/cppcose.cpp"
  # libkeymaster4 + libkeymaster41 + libkeymaster4support + default 4.1 service
  "$KM_IFACE/4.0/support/authorization_set.cpp"
  "$KM_IFACE/4.0/support/keymaster_utils.cpp"
  "$KM_ROOT/ng/AndroidKeymaster4Device.cpp"
  "$KM_ROOT/ng/AndroidKeymaster41Device.cpp"
  "$KM_IFACE/4.1/default/service.cpp"
)

CXXFLAGS=(
  --target=aarch64-linux-android30
  --sysroot="$SYSROOT"
  -std=c++20 -Os -g0 -fPIE -D_FORTIFY_SOURCE=2 -DKEYMASTER_NAME_TAGS
  -ffunction-sections -fdata-sections
  -fno-rtti -fno-exceptions
  -nostdlib++
  -isystem "$AOSP/external/libcxx/include"
  -Wall -Wno-unused-parameter -Wno-unused-const-variable -Wno-unused-private-field
  -Wno-inconsistent-missing-override -Wno-deprecated-declarations
  -ffile-prefix-map="$AOSP"=aosp
  "${COMMON_INC[@]}"
)

# Compile all C++ translation units in parallel (up to nproc jobs).
JOBS="$(nproc 2>/dev/null || echo 4)"
PIDS=()
IDX=0
for src in "${CPP_SRCS[@]}"; do
  obj="$OBJ_DIR/u_${IDX}.o"
  OBJS+=("$obj")
  "$TC/clang++" "${CXXFLAGS[@]}" -c "$src" -o "$obj" &
  PIDS+=("$!")
  IDX=$((IDX + 1))
  if [ "${#PIDS[@]}" -ge "$JOBS" ]; then
    wait "${PIDS[0]}"
    PIDS=("${PIDS[@]:1}")
  fi
done
for pid in "${PIDS[@]}"; do
  wait "$pid"
done
PIDS=()

"$TC/clang++" \
  --target=aarch64-linux-android30 \
  --sysroot="$SYSROOT" \
  -B"$CRT_DIR" -L"$CRT_DIR" \
  -fuse-ld=lld \
  -fPIE -pie -s -nostdlib++ \
  -Wl,--build-id=none -Wl,-z,max-page-size=4096 -Wl,-z,relro,-z,now \
  -Wl,--as-needed -Wl,--gc-sections -Wl,--no-undefined -Wl,--allow-shlib-undefined \
  "${OBJS[@]}" \
  "$VNDK_CORE/android.hardware.keymaster@4.1.so" \
  "$VNDK_CORE/android.hardware.keymaster@4.0.so" \
  "$VNDK_CORE/libcrypto.so" \
  "$VNDK_SP/libhidlbase.so" \
  "$VNDK_SP/libutils.so" \
  "$VNDK_SP/libcutils.so" \
  "$VNDK_SP/libbase.so" \
  "$VNDK_SP/libc++.so" \
  -llog -ldl -lm \
  -o "$OUT"

"$TC/llvm-strip" --strip-all "$OUT"

# Avoid quiet-mode grep in pipefail pipelines (SIGPIPE rc=141 can mask matches on large inputs).
DYN_SYMS="$("$TC/llvm-readelf" --dyn-syms "$OUT")"
UND_SYMS="$(printf '%s\n' "$DYN_SYMS" | grep ' UND ' || true)"
if printf '%s\n' "$UND_SYMS" | grep -E "_ZTI|_ZTS|_ZTVN10__cxxabiv1|__cxa_throw|__cxa_allocate_exception|__cxa_begin_catch|__cxa_end_catch|__cxa_rethrow|_Unwind_|__gxx_personality" >/dev/null; then
  echo "ERROR: forbidden RTTI/exception undefined symbol in $OUT" >&2
  exit 1
fi
PROG_HDRS="$("$TC/llvm-readelf" -lW "$OUT")"
if ! printf '%s\n' "$PROG_HDRS" | grep "GNU_RELRO" >/dev/null; then
  echo "ERROR: missing GNU_RELRO segment in $OUT" >&2
  exit 1
fi
DYN_SEC="$("$TC/llvm-readelf" -dW "$OUT")"
if ! printf '%s\n' "$DYN_SEC" | grep "BIND_NOW" >/dev/null; then
  echo "ERROR: missing BIND_NOW flag in $OUT" >&2
  exit 1
fi
if printf '%s\n' "$DYN_SEC" | grep -E "\(RPATH\)|\(RUNPATH\)" >/dev/null; then
  echo "ERROR: unexpected RPATH/RUNPATH in $OUT" >&2
  exit 1
fi
NEEDED_LIBS="$(printf '%s\n' "$DYN_SEC" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p')"
for lib in $NEEDED_LIBS; do
  case "$lib" in
    android.hardware.keymaster@4.1.so|android.hardware.keymaster@4.0.so|libcrypto.so|libhidlbase.so|libutils.so|libcutils.so|libbase.so|libc++.so|liblog.so|libdl.so|libm.so|libc.so)
      ;;
    *)
      echo "ERROR: unexpected DT_NEEDED library in $OUT: $lib" >&2
      exit 1
      ;;
  esac
done

# Verify every undefined C++ symbol resolves in VNDK-30 libc++/hidl/crypto/core libs.
if printf '%s\n' "$UND_SYMS" | grep '_ZNSt3__1' >/dev/null; then
  LIBCXX_EXPORTS="$("$TC/llvm-readelf" --dyn-syms "$VNDK_SP/libc++.so" | grep -v ' UND ' || true)"
  while IFS= read -r sym; do
    [ -z "$sym" ] && continue
    if ! printf '%s\n' "$LIBCXX_EXPORTS" | grep -F " $sym" >/dev/null; then
      echo "ERROR: undefined libc++ symbol not exported by VNDK-30 libc++.so: $sym" >&2
      exit 1
    fi
  done < <(printf '%s\n' "$UND_SYMS" | awk '{print $NF}' | sed 's/@.*//' | grep '^_ZNSt3__1' | LC_ALL=C sort -u)
fi

echo "PROVENANCE: clang=$("$TC/clang++" --version | head -n 1) keymaster=$(git -C "$KM_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown) libcppbor=$(git -C "$CPPBOR_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)"
if command -v sha256sum >/dev/null 2>&1; then
  sha256sum "$OUT"
else
  shasum -a 256 "$OUT"
fi
