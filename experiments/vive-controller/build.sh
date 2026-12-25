#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$DIR/out}"
mkdir -p "$OUT"

NDK_ROOT="${ANDROID_NDK_HOME:-${HOME}/Library/Android/sdk/ndk/28.2.13676358}"
NDK_HOST="$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64"
NDK_CXX="${NDK_CXX:-$NDK_ROOT/toolchains/llvm/prebuilt/$NDK_HOST/bin/aarch64-linux-android30-clang++}"
NDK_STRIP="${NDK_STRIP:-$(dirname "$NDK_CXX")/llvm-strip}"

echo "=== 1. Running host ASan/UBSan controller grip & hand-presence tests ==="
ln -sf "$DIR/libvivexr_controller_tracking_client.cpp" "$OUT/client.cpp"
clang++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -DVIVE_HOST_TEST \
  -I"$OUT" -I"$DIR" -I"$DIR/../foundation-965-controller-resume" -I"$DIR/../foundation-965-6dof" \
  "$DIR/../foundation-965-controller-resume/test_grip.cpp" -o "$OUT/test_grip"
"$OUT/test_grip"

echo "=== 2. Building Android arm64-v8a vive_ctrl_bridge & libvivexr_controller_tracking_client.so ==="
"$NDK_CXX" -std=c++17 -O2 -Wall -Wextra -Werror -static-libstdc++ -Wl,--strip-all \
  -I"$DIR" -I"$DIR/../foundation-965-6dof" \
  "$DIR/vive_ctrl_bridge.cpp" \
  -llog -lm -pthread -lz -o "$OUT/vive_ctrl_bridge"

"$NDK_CXX" -std=c++17 -O2 -Wall -Wextra -Werror -fPIC -shared -static-libstdc++ -Wl,-z,max-page-size=4096,--strip-all \
  -I"$DIR" -I"$DIR/../foundation-965-controller-resume" -I"$DIR/../foundation-965-6dof" \
  "$DIR/libvivexr_controller_tracking_client.cpp" \
  -llog -lm -ldl -o "$OUT/libvivexr_controller_tracking_client.so"

if [[ -x "$NDK_STRIP" ]]; then
  "$NDK_STRIP" --strip-all "$OUT/vive_ctrl_bridge"
  "$NDK_STRIP" --strip-unneeded "$OUT/libvivexr_controller_tracking_client.so"
fi

ls -lh "$OUT/vive_ctrl_bridge" "$OUT/libvivexr_controller_tracking_client.so"
