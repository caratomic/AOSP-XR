#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace vive_hand {

static constexpr const char* kHandPoseShmPath = "/dev/vive_hand_pose";
static constexpr uint64_t kHandPoseMagic      = 0x5649564548414E44ULL; // "VIVEHAND"
static constexpr uint32_t kHandPoseVersion    = 1U;
static constexpr int      kNumHands           = 2;  // 0 = Left, 1 = Right
static constexpr int      kNumJoints          = 26; // OpenXR XR_HAND_JOINT_*_EXT [0..25]

static constexpr uint32_t kHandFlagActive     = 1U << 0; // Horus hand engine enabled & streaming
static constexpr uint32_t kHandFlagWorldSpace = 1U << 1; // Poses are in 6DoF recentered world space

// OpenPX / OpenXR joint state bitmask observed in libgg_emu_hand_joints_client.so (0x1c = 28).
static constexpr int32_t kOpxJointStateValid  = 0x1C;

struct HandJointData {
    int32_t state;      // 0 = invalid, 0x1C = tracked
    float   rot[3];     // Rodrigues axis-angle vector (radians)
    float   pos[3];     // meters in OpenPX world space
    float   lin_vel[3]; // m/s
    float   ang_vel[3]; // rad/s
    float   confidence; // [0.0, 1.0]
    float   radius;     // joint radius in meters
};

struct HandSkeletonData {
    int32_t  tracked;            // 0 = NOT_TRACKED, 1 = TRACKED
    int32_t  handedness;         // 1 = LEFT, 2 = RIGHT
    float    confidence;         // [0.0, 1.0]
    float    scale;              // ~1.0f
    int32_t  htc_gesture_type;   // raw HTC neural classifier gesture enum
    float    pinch_completeness; // smooth [0.0, 1.0] pinch progress
    float    open_palm_score;    // [0.0, 1.0]
    float    pointing_score;     // [0.0, 1.0]
    float    aim_rot[3];         // Rodrigues axis-angle of aim/pinch ray pose
    float    aim_pos[3];         // world position of aim/pinch origin (meters)
    HandJointData joints[kNumJoints];
};

struct alignas(64) ViveHandPoseShm {
    uint64_t              magic;
    uint32_t              version;
    uint32_t              flags;
    std::atomic<uint64_t> seq; // odd while writing, even when complete
    uint64_t              generation;
    int64_t               boot_ns;
    int64_t               mono_ns;
    uint64_t              hw_ts_ns;
    uint64_t              sample_count;
    HandSkeletonData      hands[kNumHands];
};

static_assert(sizeof(HandJointData) == 60, "HandJointData size check");
static_assert(sizeof(ViveHandPoseShm) <= 8192, "ViveHandPoseShm fits in 8 KiB");

static inline void init_hand_pose_shm(ViveHandPoseShm* shm) {
    if (!shm) return;
    std::memset(shm, 0, sizeof(ViveHandPoseShm));
    shm->magic = kHandPoseMagic;
    shm->version = kHandPoseVersion;
    shm->flags = 0U;
    shm->seq.store(0ULL, std::memory_order_release);
    shm->generation = 1ULL;
    shm->hands[0].handedness = 1; // LEFT
    shm->hands[1].handedness = 2; // RIGHT
}

} // namespace vive_hand
