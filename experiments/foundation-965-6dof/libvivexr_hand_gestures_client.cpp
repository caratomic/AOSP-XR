#include "vive_hand_pose_shm.h"

#ifdef VIVE_HOST_TEST
#define GLOGI(...) do {} while (0)
#define GLOGW(...) do {} while (0)
#else
#include <android/log.h>
#define GLOGI(...) __android_log_print(ANDROID_LOG_INFO, "ViveOpxHandGestures", __VA_ARGS__)
#define GLOGW(...) __android_log_print(ANDROID_LOG_WARN, "ViveOpxHandGestures", __VA_ARGS__)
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

// Exact DWARF-verified OpenPX Hand Gestures C ABI (from Android XR 14 libgg_emu_hand_gestures_client.so).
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

struct Opx_HandGesture_t {
    int32_t    hand_state;           // +0  (0=NOT_TRACKED, 1=TRACKED)
    int32_t    handedness;           // +4  (1=LEFT, 2=RIGHT)
    int64_t    timestamp;            // +8
    uint32_t   gesture_state;        // +16 (3=TRACKED in libgg_emu_hand_gestures_client.so)
    uint32_t   gesture_type;         // +20 (1=PINCH, 2=PINCH_INDEX, 6=OPEN_PALM, 7=POINTING)
    float      gesture_completeness; // +24 [0.0, 1.0]
    Opx_Pose_t pose;                 // +28..+51
    Opx_Uuid_t id;                   // +52..+67
    int32_t    pad_tail;             // +68..+71
};

struct Opx_HandGesturesInterface_t {
    Opx_Client_t client; // +0..+11 (+4 pad)
    int32_t (*setTrackingMode)(Opx_HandGesturesInterface_t*, int32_t);
    int32_t (*getHandGesture)(Opx_HandGesturesInterface_t*, int64_t, Opx_HandGesture_t*);
    int32_t (*queryHandGesture)(Opx_HandGesturesInterface_t*, int64_t, uint32_t, Opx_HandGesture_t*);
};

static_assert(sizeof(Opx_Client_t) == 12, "Opx_Client_t size mismatch");
static_assert(offsetof(Opx_HandGesture_t, gesture_state) == 16, "gesture_state offset");
static_assert(offsetof(Opx_HandGesture_t, gesture_completeness) == 24, "gesture_completeness offset");
static_assert(offsetof(Opx_HandGesture_t, pose) == 28, "pose offset");
static_assert(sizeof(Opx_HandGesture_t) == 72, "Opx_HandGesture_t size mismatch");
static_assert(sizeof(Opx_HandGesturesInterface_t) == 40, "Opx_HandGesturesInterface_t size mismatch");

static constexpr uint32_t kOpxGestureStateTracked = 3U;
static constexpr uint32_t kOpxGesturePinch        = 1U;
static constexpr uint32_t kOpxGesturePinchIndex   = 2U;
static constexpr uint32_t kOpxGestureOpenPalm     = 6U;
static constexpr uint32_t kOpxGesturePointing     = 7U;
static constexpr int64_t  kMaxHandSampleAgeNs     = 300000000LL; // 300 ms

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

struct HandGesturesClientImpl {
    Opx_HandGesturesInterface_t iface{};
    int                         tracking_mode = 1;
    int                         shm_fd = -1;
    const ViveHandPoseShm*      shm = nullptr;
    uint64_t                    calls = 0;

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
        GLOGI("Mapped %s (%zu bytes)", hand_shm_path(), sizeof(ViveHandPoseShm));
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

    ~HandGesturesClientImpl() {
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

static int32_t hg_set_tracking_mode(Opx_HandGesturesInterface_t* self, int32_t mode) {
    if (!self) return 3;
    auto* impl = reinterpret_cast<HandGesturesClientImpl*>(self);
    impl->tracking_mode = mode;
    GLOGI("setTrackingMode(%d)", mode);
    return 0;
}

static int32_t hg_fill(HandGesturesClientImpl* impl, int64_t ts, uint32_t query_type, Opx_HandGesture_t* out_two) {
    if (!impl || !out_two) return 3;
    impl->calls++;

    std::memset(out_two, 0, sizeof(Opx_HandGesture_t) * 2U);
    for (int h = 0; h < 2; ++h) {
        out_two[h].hand_state = 0; // NOT_TRACKED
        out_two[h].handedness = (h == 0) ? 1 : 2;
        out_two[h].timestamp = ts;
        out_two[h].gesture_state = 0U;
        out_two[h].gesture_type = query_type;
        out_two[h].gesture_completeness = 0.0f;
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
        Opx_HandGesture_t& dst = out_two[h];
        dst.timestamp = snap.boot_ns;
        if (!src.tracked) continue;

        dst.hand_state = 1; // TRACKED
        dst.gesture_state = kOpxGestureStateTracked;
        dst.gesture_type = query_type;
        if (query_type == kOpxGesturePinch || query_type == kOpxGesturePinchIndex) {
            dst.gesture_completeness = src.pinch_completeness;
        } else if (query_type == kOpxGestureOpenPalm) {
            dst.gesture_completeness = src.open_palm_score;
        } else if (query_type == kOpxGesturePointing) {
            dst.gesture_completeness = src.pointing_score;
        } else {
            dst.gesture_completeness = 0.0f;
        }
        std::memcpy(dst.pose.rotation, src.aim_rot, sizeof(dst.pose.rotation));
        std::memcpy(dst.pose.translation, src.aim_pos, sizeof(dst.pose.translation));
    }

    if (impl->calls == 1 || (impl->calls % 600) == 0) {
        GLOGI("getHandGesture #%llu (type=%u): L=%d(%.2f) R=%d(%.2f)",
              static_cast<unsigned long long>(impl->calls), query_type,
              out_two[0].hand_state, out_two[0].gesture_completeness,
              out_two[1].hand_state, out_two[1].gesture_completeness);
    }
    return 0;
}

static int32_t hg_get_hand_gesture(Opx_HandGesturesInterface_t* self, int64_t ts, Opx_HandGesture_t* out_two) {
    return hg_fill(reinterpret_cast<HandGesturesClientImpl*>(self), ts, kOpxGesturePinch, out_two);
}

static int32_t hg_query_hand_gesture(
    Opx_HandGesturesInterface_t* self, int64_t ts, uint32_t gesture_type, Opx_HandGesture_t* out_two) {
    return hg_fill(reinterpret_cast<HandGesturesClientImpl*>(self), ts, gesture_type, out_two);
}

} // namespace

extern "C" int32_t GoogleClient_CreateInstance(
    Opx_InterfaceIdentifier_t iface_id, void* /*config*/, Opx_Client_t** out_client) {
    if (!out_client) return 3;
    if (iface_id.namespace_id != 1U || iface_id.interface_id != 7U) {
        GLOGW("Unsupported interface (%u, %u)", iface_id.namespace_id, iface_id.interface_id);
        return 1;
    }
    auto* impl = new HandGesturesClientImpl();
    impl->iface.client.interface_id = iface_id;
    impl->iface.client.major_interface_version = 0U;
    impl->iface.client.minor_interface_version = 0U;
    impl->iface.setTrackingMode = hg_set_tracking_mode;
    impl->iface.getHandGesture = hg_get_hand_gesture;
    impl->iface.queryHandGesture = hg_query_hand_gesture;
    impl->try_open_shm();
    *out_client = &impl->iface.client;
    GLOGI("Created ViveOpxHandGestures client (ns=1, id=7)");
    return 0;
}

extern "C" void GoogleClient_DestroyInstance(Opx_Client_t* client) {
    if (!client) return;
    if (client->interface_id.namespace_id != 1U || client->interface_id.interface_id != 7U) return;
    auto* impl = reinterpret_cast<HandGesturesClientImpl*>(client);
    delete impl;
}
