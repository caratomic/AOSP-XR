#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$DIR/out}"
mkdir -p "$OUT"

NDK_ROOT="${ANDROID_NDK_HOME:-${HOME}/Library/Android/sdk/ndk/28.2.13676358}"
NDK_HOST="$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64"
NDK_CXX="${NDK_CXX:-$NDK_ROOT/toolchains/llvm/prebuilt/$NDK_HOST/bin/aarch64-linux-android30-clang++}"
NDK_STRIP="${NDK_STRIP:-$(dirname "$NDK_CXX")/llvm-strip}"

echo "=== 1. Running host ASan/UBSan unit tests ==="
clang++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fPIC -shared -fsanitize=address,undefined -DHTC_HOST_TEST \
  "$DIR/libhtc_scene_planes_client.cpp" -o "$OUT/libtest_htc_scene_planes.so"
clang++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fPIC -shared -fsanitize=address,undefined -DHTC_HOST_TEST \
  "$DIR/libhtc_map_annotations_client.cpp" -o "$OUT/libtest_htc_map_annotations.so"
clang++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fPIC -shared -fsanitize=address,undefined -DHTC_HOST_TEST \
  "$DIR/libhtc_spaces_client.cpp" -o "$OUT/libtest_htc_spaces.so"
clang++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -DHTC_HOST_TEST \
  "$DIR/test_vive_boundary_perception.cpp" -ldl -o "$OUT/test_vive_boundary_perception"

HTC_TEST_SCENE_PLANES_SO="$OUT/libtest_htc_scene_planes.so" \
HTC_TEST_MAP_ANNOT_SO="$OUT/libtest_htc_map_annotations.so" \
HTC_TEST_SPACES_SO="$OUT/libtest_htc_spaces.so" \
  "$OUT/test_vive_boundary_perception"

echo "=== 2. Building Android arm64-v8a OpenPX client plugins ==="
ANDROID_FLAGS=(-std=c++17 -O2 -fno-exceptions -fno-rtti -fvisibility=hidden
  -ffunction-sections -fdata-sections -Wall -Wextra -Werror -fPIC -shared
  -static-libstdc++ -Wl,--gc-sections -Wl,--exclude-libs,ALL)

"$NDK_CXX" "${ANDROID_FLAGS[@]}" \
  "$DIR/libhtc_scene_planes_client.cpp" -llog -lm \
  -o "$OUT/libhtc_scene_planes_client.so"

"$NDK_CXX" "${ANDROID_FLAGS[@]}" \
  "$DIR/libhtc_map_annotations_client.cpp" -llog -lm \
  -o "$OUT/libhtc_map_annotations_client.so"

"$NDK_CXX" "${ANDROID_FLAGS[@]}" \
  "$DIR/libhtc_spaces_client.cpp" -llog -lm \
  -o "$OUT/libhtc_spaces_client.so"

"$NDK_STRIP" --strip-unneeded \
  "$OUT/libhtc_scene_planes_client.so" \
  "$OUT/libhtc_map_annotations_client.so" \
  "$OUT/libhtc_spaces_client.so"

ls -lh "$OUT/libhtc_scene_planes_client.so" "$OUT/libhtc_map_annotations_client.so" "$OUT/libhtc_spaces_client.so"
