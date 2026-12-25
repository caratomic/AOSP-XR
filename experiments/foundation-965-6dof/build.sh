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
clang++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fPIC -shared -fsanitize=address,undefined -DVIVE_HOST_TEST \
  "$DIR/libvivexr_hand_joints_client.cpp" -o "$OUT/libtest_hand_joints.so"
clang++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fPIC -shared -fsanitize=address,undefined -DVIVE_HOST_TEST \
  "$DIR/libvivexr_hand_gestures_client.cpp" -o "$OUT/libtest_hand_gestures.so"
clang++ -std=c++17 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -DVIVE_HOST_TEST \
  "$DIR/test_horus_6dof.cpp" "$DIR/libvivexr_imu_head_tracking_client.cpp" \
  -ldl -lsqlite3 -o "$OUT/test_horus_6dof"
VIVE_TEST_HAND_JOINTS_SO="$OUT/libtest_hand_joints.so" \
VIVE_TEST_HAND_GESTURES_SO="$OUT/libtest_hand_gestures.so" \
  "$OUT/test_horus_6dof"

echo "=== 2. Building Android arm64-v8a binaries ==="
"$NDK_CXX" -std=c++17 -O2 -Wall -Wextra -Werror -fPIC -shared -static-libstdc++ \
  "$DIR/libvivexr_imu_head_tracking_client.cpp" \
  -llog -lm -o "$OUT/libvivexr_imu_head_tracking_client.so"

"$NDK_CXX" -std=c++17 -O2 -Wall -Wextra -Werror -fPIC -shared -static-libstdc++ \
  "$DIR/libvivexr_hand_joints_client.cpp" \
  -llog -lm -o "$OUT/libvivexr_hand_joints_client.so"

"$NDK_CXX" -std=c++17 -O2 -Wall -Wextra -Werror -fPIC -shared -static-libstdc++ \
  "$DIR/libvivexr_hand_gestures_client.cpp" \
  -llog -lm -o "$OUT/libvivexr_hand_gestures_client.so"

"$NDK_CXX" -std=c++17 -O2 -Wall -Wextra -Werror -static-libstdc++ \
  "$DIR/vive_horus_daemon.cpp" \
  -llog -ldl -lm -pthread -o "$OUT/vive_horus_daemon"

"$NDK_CXX" -std=c++17 -O2 -Wall -Wextra -Werror -static-libstdc++ -Wl,--export-dynamic \
  "$DIR/aosp_camera_provider.cpp" \
  -llog -ldl -lm -pthread -o "$OUT/aosp_camera_provider"

if [[ -x "$NDK_STRIP" ]]; then
  "$NDK_STRIP" --strip-all "$OUT/vive_horus_daemon"
  "$NDK_STRIP" --strip-unneeded \
    "$OUT/aosp_camera_provider" \
    "$OUT/libvivexr_imu_head_tracking_client.so" \
    "$OUT/libvivexr_hand_joints_client.so" \
    "$OUT/libvivexr_hand_gestures_client.so"
fi

ls -lh "$OUT/libvivexr_imu_head_tracking_client.so" "$OUT/libvivexr_hand_joints_client.so" "$OUT/libvivexr_hand_gestures_client.so" "$OUT/vive_horus_daemon" "$OUT/aosp_camera_provider"
