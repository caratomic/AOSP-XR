#!/usr/bin/env bash
# Reproducible VNDK-30 build for sensors.vive_wear.so (MultiHAL 2.0 wear subHAL).
# Enforces -fno-rtti -fno-exceptions so dlopen() inside vendor VNDK-30 multihal never fails.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${AOSP:?set AOSP to the AOSP source tree root}"
: "${SCOPED_WAKELOCK:?set SCOPED_WAKELOCK to android.hardware.sensors@2.0-ScopedWakelock.so}"
OUT="${1:?usage: build_sensors_vive_wear.sh <output-path>}"

TC="${TC:-$AOSP/prebuilts/clang/host/linux-x86/clang-r536225/bin}"
VNDK="$AOSP/prebuilts/vndk/v30/arm64"
VNDK_CORE="$VNDK/arch-arm64-armv8-a/shared/vndk-core"
VNDK_SP="$VNDK/arch-arm64-armv8-a/shared/vndk-sp"
VNDK_INC="$VNDK/include"
SYSROOT="$AOSP/out/soong/ndk/sysroot"

if [ ! -f "$SCOPED_WAKELOCK" ]; then
  echo "ERROR: missing ScopedWakelock lib: $SCOPED_WAKELOCK" >&2
  exit 1
fi

INC_FLAGS=()
while IFS= read -r d; do
  INC_FLAGS+=("-I$d")
done < <(find "$VNDK_INC/generated-headers" -type d -name "gen" | grep -E "android\.hidl\.|android\.hardware\.sensors@" | sort)

"$TC/clang++" \
  --target=aarch64-linux-android30 \
  --sysroot="$SYSROOT" \
  -fuse-ld=lld \
  -std=c++17 -Os -s -fPIC -shared \
  -fno-rtti -fno-exceptions \
  -nostdlib++ \
  -isystem "$AOSP/external/libcxx/include" \
  -Wall -Wextra -Werror \
  -fvisibility=hidden \
  -ffile-prefix-map="$SCRIPT_DIR"=vive_wear \
  -ffile-prefix-map="$AOSP"=aosp \
  -I"$SCRIPT_DIR" \
  -I"$AOSP/hardware/interfaces/sensors/common/default/2.X/multihal/include" \
  "${INC_FLAGS[@]}" \
  -I"$VNDK_INC/system/libhidl/base/include" \
  -I"$VNDK_INC/system/libhidl/transport/include" \
  -I"$VNDK_INC/system/core/libutils/include" \
  -I"$VNDK_INC/system/core/libcutils/include" \
  -I"$VNDK_INC/system/libbase/include" \
  -I"$VNDK_INC/system/libfmq/include" \
  -I"$VNDK_INC/system/libfmq/base" \
  -I"$AOSP/system/libhidl/base/include" \
  -I"$AOSP/system/libhidl/transport/include" \
  -I"$AOSP/system/core/libutils/include" \
  -I"$AOSP/system/core/libcutils/include" \
  -I"$AOSP/system/libbase/include" \
  -I"$AOSP/system/libfmq/include" \
  -I"$AOSP/system/libfmq/base" \
  -Wl,--build-id=none -Wl,-z,max-page-size=4096 \
  -Wl,--no-undefined \
  "$SCRIPT_DIR/sensors_vive_wear.cpp" \
  "$VNDK_CORE/android.hardware.sensors@2.0.so" \
  "$SCOPED_WAKELOCK" \
  "$VNDK_SP/libhidlbase.so" \
  "$VNDK_SP/libutils.so" \
  "$VNDK_SP/libc++.so" \
  -llog -ldl \
  -o "$OUT"

DYN_SYMS="$("$TC/llvm-readelf" --dyn-syms "$OUT")"
if printf '%s\n' "$DYN_SYMS" | grep " UND " | grep -qE "_ZTI|_ZTS|_ZTVN10__cxxabiv1|__cxa_throw|__cxa_allocate_exception|__cxa_begin_catch|__cxa_end_catch|__cxa_rethrow|_Unwind_|__gxx_personality"; then
  echo "ERROR: forbidden RTTI/exception undefined symbol in $OUT" >&2
  exit 1
fi
if ! printf '%s\n' "$DYN_SYMS" | grep -q "sensorsHalGetSubHal"; then
  echo "ERROR: missing sensorsHalGetSubHal export in $OUT" >&2
  exit 1
fi
sha256sum "$OUT"
