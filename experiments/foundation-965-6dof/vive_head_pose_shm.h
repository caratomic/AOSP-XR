#pragma once
#include <atomic>
#include <cstdint>

static constexpr uint32_t VIVE_POSE_MAGIC = 0x56495645U; // "VIVE"
static constexpr uint32_t VIVE_POSE_VERSION = 2U;
static constexpr const char* VIVE_POSE_SHM_PATH = "/dev/vive_head_pose";

static constexpr uint32_t VIVE_POSE_FLAG_CALIBRATED   = 1U << 0;
static constexpr uint32_t VIVE_POSE_FLAG_STREAMING    = 1U << 1;
static constexpr uint32_t VIVE_POSE_FLAG_GRAVITY_INIT = 1U << 2;
static constexpr uint32_t VIVE_POSE_FLAG_6DOF_VALID   = 1U << 3;

static constexpr uint32_t VIVE_CLOCK_BOOTTIME  = 1U;
static constexpr uint32_t VIVE_CLOCK_MONOTONIC = 2U;

static constexpr uint32_t HTC_ROOM_TELEM_MAGIC = 0x48544352U; // "HTCR"

struct ViveHeadPoseShm {
    uint32_t magic;
    uint32_t version;
    std::atomic<uint64_t> seq; // 0 = uninitialized, odd = writer active, even > 0 = stable
    uint64_t generation;       // unique per producer instance
    int64_t  boot_ns;          // hardware-derived sample time in CLOCK_BOOTTIME
    int64_t  mono_ns;          // hardware-derived sample time in CLOCK_MONOTONIC
    uint64_t hw_ts_ns;         // monotonic hardware sensor timestamp (ns)
    float    qx, qy, qz, qw;   // unit quaternion (world_T_head)
    float    gx, gy, gz;       // calibrated angular velocity rad/s in head frame
    float    ax, ay, az;       // calibrated accel m/s^2 in head frame
    float    px, py, pz;       // position in meters (world frame when 6DoF valid, else 0)
    uint32_t sample_count;
    uint32_t flags;            // VIVE_POSE_FLAG_*
    uint32_t clock_domain;     // VIVE_CLOCK_BOOTTIME
    uint32_t reserved;
    // Append-only VIVE Horus room/floor telemetry extension (v2-compatible, <= 4096 B).
    uint32_t htc_room_magic;       // HTC_ROOM_TELEM_MAGIC when populated by Horus daemon
    int32_t  horus_map_id;         // -1 = unlocalized/VO, >= 0 = active Horus persistent map ID
    int32_t  horus_map_status;     // latest STATUS_CB_MAP_STATUS (kind 101) status value
    uint32_t horus_map_localized;  // 1 when Horus map is stably localized, 0 otherwise
    float    horus_floor_height_m; // STATUS_CB_Lambda_AUTO_FLOOR_HEIGHT (kind 105), meters
    uint32_t horus_floor_valid;    // 1 when real Horus auto-floor height is valid, 0 otherwise
    int64_t  horus_floor_boot_ns;  // CLOCK_BOOTTIME ns of last valid floor height update
    uint32_t horus_room_epoch;     // monotonic counter bumped when Horus switches localized map_id
};

static_assert(sizeof(ViveHeadPoseShm) <= 4096, "ViveHeadPoseShm exceeds 1 page");
