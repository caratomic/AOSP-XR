#include "vive_hand_pose_shm.h"

#ifdef VIVE_HOST_TEST
#define HLOGI(...) do {} while (0)
#define HLOGW(...) do {} while (0)
#else
#include <android/log.h>
#define HLOGI(...) __android_log_print(ANDROID_LOG_INFO, "ViveOpxHandJoints", __VA_ARGS__)
#define HLOGW(...) __android_log_print(ANDROID_LOG_WARN, "ViveOpxHandJoints", __VA_ARGS__)
#endif

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(VIVE_HOST_TEST) && !defined(CLOCK_BOOTTIME)
#define CLOCK_BOOTTIME CLOCK_MONOTONIC
#endif

namespace {

using namespace vive_hand;

// Exact DWARF-verified OpenPX Hand Joints C ABI (from Android XR 14 libgg_emu_hand_joints_client.so).
struct Opx_InterfaceIdentifier_t {
    uint16_t namespace_id;
    uint16_t interface_id;
};

struct Opx_Client_t {
    Opx_InterfaceIdentifier_t interface_id;
    uint32_t major_interface_version;
    uint32_t minor_interface_version;
};

struct Opx_Uuid_t {
    uint8_t data[16];
};

struct Opx_Pose_t {
    float rotation[3];
    float translation[3];
};

struct Opx_HandJoint_t {
    int32_t    joint_state;              // +0
    Opx_Pose_t joint_pose;               // +4
    float      joint_linear_velocity[3]; // +28
    float      joint_angular_velocity[3];// +40
    float      joint_confidence;         // +52
    float      joint_radius;             // +56
};

struct Opx_HandSkeleton_t {
    int32_t         hand_state;                   // +0  (0=NOT_TRACKED, 1=TRACKED)
    int32_t         handedness;                   // +4  (1=LEFT, 2=RIGHT)
    int64_t         timestamp;                    // +8
    Opx_Uuid_t      space;                        // +16 (OPX_SPACE_EMU_HAND_TRACKER)
    Opx_HandJoint_t hand_joints[26];              // +32..+1591 (26 * 60 = 1560)
    float           hand_scale;                   // +1592
    float           hand_confidence;              // +1596
    float           hand_identity_parameters[6];  // +1600
    float           hand_pose_parameters[26];     // +1624
    Opx_Uuid_t      id;                           // +1728
    int32_t         image_quality;                // +1744
    int32_t         pad_tail;                     // +1748
};

struct Opx_HandJointsInterface_t {
    Opx_Client_t client; // +0..+11 (+4 pad)
    int32_t (*setTrackingMode)(Opx_HandJointsInterface_t*, int32_t);
    int32_t (*getHandSkeleton)(Opx_HandJointsInterface_t*, int64_t, Opx_HandSkeleton_t*);
    int32_t (*getHandSkeletonWithTimestamp)(Opx_HandJointsInterface_t*, int64_t, Opx_HandSkeleton_t*, int64_t*);
    int32_t (*getHandJoint)(Opx_HandJointsInterface_t*, int64_t, int32_t, int64_t*, int32_t*, Opx_Uuid_t*, Opx_HandJoint_t*);
    int32_t (*getTrackingMode)(Opx_HandJointsInterface_t*, int32_t*);
    int32_t (*requestTrackingMode)(Opx_HandJointsInterface_t*, int32_t);
    int32_t (*logTelemetryData)(Opx_HandJointsInterface_t*, void*);
};

static_assert(sizeof(Opx_Client_t) == 12, "Opx_Client_t size mismatch");
static_assert(sizeof(Opx_HandJoint_t) == 60, "Opx_HandJoint_t size mismatch");
static_assert(offsetof(Opx_HandSkeleton_t, hand_joints) == 32, "hand_joints offset");
static_assert(offsetof(Opx_HandSkeleton_t, hand_confidence) == 1596, "hand_confidence offset");
static_assert(sizeof(Opx_HandSkeleton_t) == 1752, "Opx_HandSkeleton_t size mismatch");
static_assert(sizeof(Opx_HandJointsInterface_t) == 72, "Opx_HandJointsInterface_t size mismatch");

// Verified OPX_SPACE_EMU_HAND_TRACKER UUID (0x77d3 in libgg_emu_hand_joints_client.so).
static constexpr uint8_t kSpaceHandTrackerUuid[16] = {
    0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
    0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x1a,
};

static constexpr int64_t kMaxHandSampleAgeNs = 300000000LL; // 300 ms staleness guard

static int64_t read_boot_ns() {
    struct timespec ts{};
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + static_cast<int64_t>(ts.tv_nsec);
}

static const char* hand_shm_path() {
#ifdef VIVE_HOST_TEST
    const char* env = getenv("VIVE_HAND_SHM_PATH");
    if (env && env[0]) return env;
#endif
    return kHandPoseShmPath;
}

struct HandJointsClientImpl {
    Opx_HandJointsInterface_t iface{};
    int                       tracking_mode = 1;
    int                       shm_fd = -1;
    const ViveHandPoseShm*    shm = nullptr;
    uint64_t                  calls = 0;

    void try_open_shm() {
        if (shm) return;
        int fd = open(hand_shm_path(), O_RDONLY | O_CLOEXEC);
        if (fd < 0) return;
        struct stat st{};
        if (fstat(fd, &st) != 0 || static_cast<size_t>(st.st_size) < sizeof(ViveHandPoseShm)) {
            close(fd);
            return;
        }
        void* p = mmap(nullptr, sizeof(ViveHandPoseShm), PROT_READ, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) {
            close(fd);
            return;
        }
        shm_fd = fd;
        shm = static_cast<const ViveHandPoseShm*>(p);
        HLOGI("Mapped %s (%zu bytes)", hand_shm_path(), sizeof(ViveHandPoseShm));
    }

    bool read_snapshot(ViveHandPoseShm& out) {
        if (!shm) try_open_shm();
        if (!shm || shm->magic != kHandPoseMagic || shm->version != kHandPoseVersion) return false;
        for (int tries = 0; tries < 16; ++tries) {
            uint64_t s1 = shm->seq.load(std::memory_order_acquire);
            if ((s1 & 1ULL) != 0ULL) {
                sched_yield();
                continue;
            }
            out.flags = shm->flags;
            out.generation = shm->generation;
            out.boot_ns = shm->boot_ns;
            out.mono_ns = shm->mono_ns;
            out.hw_ts_ns = shm->hw_ts_ns;
            out.sample_count = shm->sample_count;
            std::memcpy(out.hands, shm->hands, sizeof(out.hands));
            std::atomic_thread_fence(std::memory_order_acquire);
            uint64_t s2 = shm->seq.load(std::memory_order_acquire);
            if (s1 == s2) return true;
        }
        return false;
    }

    ~HandJointsClientImpl() {
        if (shm) {
            munmap(const_cast<ViveHandPoseShm*>(shm), sizeof(ViveHandPoseShm));
            shm = nullptr;
        }
        if (shm_fd >= 0) {
            close(shm_fd);
            shm_fd = -1;
        }
    }
};

static int32_t hj_set_tracking_mode(Opx_HandJointsInterface_t* self, int32_t mode) {
    if (!self) return 3;
    auto* impl = reinterpret_cast<HandJointsClientImpl*>(self);
    impl->tracking_mode = mode;
    HLOGI("setTrackingMode(%d)", mode);
    return 0;
}

static int32_t hj_request_tracking_mode(Opx_HandJointsInterface_t* self, int32_t mode) {
    if (!self) return 3;
    auto* impl = reinterpret_cast<HandJointsClientImpl*>(self);
    impl->tracking_mode = mode;
    return 0;
}

static int32_t hj_get_tracking_mode(Opx_HandJointsInterface_t* self, int32_t* out_mode) {
    if (!self || !out_mode) return 3;
    auto* impl = reinterpret_cast<HandJointsClientImpl*>(self);
    *out_mode = impl->tracking_mode;
    return 0;
}

static int32_t hj_get_hand_skeleton(Opx_HandJointsInterface_t* self, int64_t ts, Opx_HandSkeleton_t* out_two) {
    if (!self || !out_two) return 3;
    auto* impl = reinterpret_cast<HandJointsClientImpl*>(self);
    impl->calls++;

    // Fail-closed baseline: both hands NOT_TRACKED with valid handedness & space UUID.
    std::memset(out_two, 0, sizeof(Opx_HandSkeleton_t) * 2U);
    for (int h = 0; h < 2; ++h) {
        out_two[h].hand_state = 0; // NOT_TRACKED
        out_two[h].handedness = (h == 0) ? 1 : 2;
        out_two[h].timestamp = ts;
        std::memcpy(out_two[h].space.data, kSpaceHandTrackerUuid, 16);
        out_two[h].hand_scale = 1.0f;
    }

    ViveHandPoseShm snap{};
    if (!impl->read_snapshot(snap)) return 0;
    if ((snap.flags & kHandFlagActive) == 0U || snap.sample_count == 0ULL) return 0;

    const int64_t now_b = read_boot_ns();
    if (snap.boot_ns <= 0 || (now_b - snap.boot_ns) > kMaxHandSampleAgeNs ||
        (snap.boot_ns - now_b) > 50000000LL) {
        return 0;
    }

    for (int h = 0; h < 2; ++h) {
        const HandSkeletonData& src = snap.hands[h];
        Opx_HandSkeleton_t& dst = out_two[h];
        dst.timestamp = snap.boot_ns;
        if (!src.tracked) {
            dst.hand_state = 0;
            continue;
        }
        dst.hand_state = 1; // TRACKED
        dst.hand_scale = (src.scale > 0.2f && src.scale < 3.0f) ? src.scale : 1.0f;
        dst.hand_confidence = (src.confidence > 0.0f) ? src.confidence : 1.0f;
        for (int j = 0; j < kNumJoints; ++j) {
            const HandJointData& sj = src.joints[j];
            Opx_HandJoint_t& dj = dst.hand_joints[j];
            dj.joint_state = sj.state;
            std::memcpy(dj.joint_pose.rotation, sj.rot, sizeof(dj.joint_pose.rotation));
            std::memcpy(dj.joint_pose.translation, sj.pos, sizeof(dj.joint_pose.translation));
            std::memcpy(dj.joint_linear_velocity, sj.lin_vel, sizeof(dj.joint_linear_velocity));
            std::memcpy(dj.joint_angular_velocity, sj.ang_vel, sizeof(dj.joint_angular_velocity));
            dj.joint_confidence = sj.confidence;
            dj.joint_radius = sj.radius;
        }
    }

    if (impl->calls == 1 || (impl->calls % 600) == 0) {
        HLOGI("getHandSkeleton #%llu: L=%d R=%d age_ms=%.1f",
              static_cast<unsigned long long>(impl->calls),
              out_two[0].hand_state, out_two[1].hand_state,
              static_cast<double>(now_b - snap.boot_ns) / 1e6);
    }
    return 0;
}

static int32_t hj_get_hand_skeleton_with_ts(
    Opx_HandJointsInterface_t* self, int64_t ts, Opx_HandSkeleton_t* out_two, int64_t* out_ts) {
    int32_t rc = hj_get_hand_skeleton(self, ts, out_two);
    if (rc == 0 && out_ts && out_two) {
        *out_ts = out_two[0].timestamp;
    }
    return rc;
}

static int32_t hj_get_hand_joint(
    Opx_HandJointsInterface_t* self, int64_t ts, int32_t joint_type,
    int64_t* out_ts, int32_t* out_state, Opx_Uuid_t* out_space, Opx_HandJoint_t* out_joint) {
    if (!self || !out_joint || joint_type < 0 || joint_type >= kNumJoints) return 3;
    Opx_HandSkeleton_t two[2]{};
    int32_t rc = hj_get_hand_skeleton(self, ts, two);
    if (rc != 0) return rc;
    const int pick = two[1].hand_state ? 1 : 0;
    if (out_ts) *out_ts = two[pick].timestamp;
    if (out_state) *out_state = two[pick].hand_state;
    if (out_space) *out_space = two[pick].space;
    *out_joint = two[pick].hand_joints[joint_type];
    return 0;
}

static int32_t hj_log_telemetry(Opx_HandJointsInterface_t*, void*) {
    return 0;
}

} // namespace

extern "C" int32_t GoogleClient_CreateInstance(
    Opx_InterfaceIdentifier_t iface_id, void* /*config*/, Opx_Client_t** out_client) {
    if (!out_client) return 3;
    if (iface_id.namespace_id != 1U || iface_id.interface_id != 6U) {
        HLOGW("Unsupported interface (%u, %u)", iface_id.namespace_id, iface_id.interface_id);
        return 1;
    }
    auto* impl = new HandJointsClientImpl();
    impl->iface.client.interface_id = iface_id;
    impl->iface.client.major_interface_version = 0U;
    impl->iface.client.minor_interface_version = 0U;
    impl->iface.setTrackingMode = hj_set_tracking_mode;
    impl->iface.getHandSkeleton = hj_get_hand_skeleton;
    impl->iface.getHandSkeletonWithTimestamp = hj_get_hand_skeleton_with_ts;
    impl->iface.getHandJoint = hj_get_hand_joint;
    impl->iface.getTrackingMode = hj_get_tracking_mode;
    impl->iface.requestTrackingMode = hj_request_tracking_mode;
    impl->iface.logTelemetryData = hj_log_telemetry;
    impl->try_open_shm();
    *out_client = &impl->iface.client;
    HLOGI("Created ViveOpxHandJoints client (ns=1, id=6)");
    return 0;
}

extern "C" void GoogleClient_DestroyInstance(Opx_Client_t* client) {
    if (!client) return;
    if (client->interface_id.namespace_id != 1U || client->interface_id.interface_id != 6U) return;
    auto* impl = reinterpret_cast<HandJointsClientImpl*>(client);
    delete impl;
}
