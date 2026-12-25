#include "vive_hand_core.h"
#include "vive_hand_pose_shm.h"
#include "vive_head_pose_shm.h"
#include "vive_horus_6dof_core.h"
#include "vive_horus_map_guard.h"
#include "aosp_passthrough_pool.h"
#include "aosp_vcam_shm.h"
#include "vive_camera_supervisor.h"

#include <android/hardware_buffer.h>
#include <android/log.h>
#include <poll.h>
#include <atomic>
#include <cmath>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <mutex>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/time.h>
#include <sys/xattr.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  "ViveHorus6Dof", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN,  "ViveHorus6Dof", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "ViveHorus6Dof", __VA_ARGS__)

using namespace vive_hand;
using namespace vive_horus;
using namespace aosp_pt;
using namespace aosp_vcam;

struct native_handle_t {
    int version;
    int numFds;
    int numInts;
    int data[0];
};
#define AOSP_ASHMEM_SET_NAME _IOW(0x77, 1, char[256])
#define AOSP_ASHMEM_SET_SIZE _IOW(0x77, 3, size_t)

struct AIBinder;
struct AIBinder_Class;
struct AParcel;
struct AStatus;
typedef int32_t binder_status_t;
typedef uint32_t transaction_code_t;
typedef uint32_t binder_flags_t;
typedef void* (*AIBinder_Class_onCreate)(void* args);
typedef void (*AIBinder_Class_onDestroy)(void* userData);
typedef binder_status_t (*AIBinder_Class_onTransact)(AIBinder*, transaction_code_t, const AParcel*, AParcel*);

struct BinderNdk {
    bool (*setThreadPoolMaxThreadCount)(uint32_t) = nullptr;
    void (*startThreadPool)() = nullptr;
    AIBinder_Class* (*Class_define)(const char*, AIBinder_Class_onCreate, AIBinder_Class_onDestroy, AIBinder_Class_onTransact) = nullptr;
    bool (*associateClass)(AIBinder*, const AIBinder_Class*) = nullptr;
    AIBinder* (*newBinder)(const AIBinder_Class*, void*) = nullptr;
    void (*incStrong)(AIBinder*) = nullptr;
    void (*decStrong)(AIBinder*) = nullptr;
    binder_status_t (*prepareTransaction)(AIBinder*, AParcel**) = nullptr;
    binder_status_t (*transact)(AIBinder*, transaction_code_t, AParcel**, AParcel**, binder_flags_t) = nullptr;
    void (*Parcel_delete)(AParcel*) = nullptr;
    binder_status_t (*addService)(AIBinder*, const char*) = nullptr;
    AStatus* (*Status_newOk)() = nullptr;
    void (*Status_delete)(AStatus*) = nullptr;
    binder_status_t (*writeStatusHeader)(AParcel*, const AStatus*) = nullptr;
    binder_status_t (*writeInt32)(AParcel*, int32_t) = nullptr;
    binder_status_t (*readInt32)(const AParcel*, int32_t*) = nullptr;
    binder_status_t (*readInt64)(const AParcel*, int64_t*) = nullptr;
    binder_status_t (*writeByte)(AParcel*, int8_t) = nullptr;
    binder_status_t (*writeStrongBinder)(AParcel*, AIBinder*) = nullptr;
    binder_status_t (*readStrongBinder)(const AParcel*, AIBinder**) = nullptr;
    binder_status_t (*writeParcelFileDescriptor)(AParcel*, int) = nullptr;
    binder_status_t (*readParcelFileDescriptor)(const AParcel*, int*) = nullptr;
    int (*AHB_allocate)(const AHardwareBuffer_Desc*, AHardwareBuffer**) = nullptr;
    void (*AHB_describe)(const AHardwareBuffer*, AHardwareBuffer_Desc*) = nullptr;
    int (*AHB_lock)(AHardwareBuffer*, uint64_t, int32_t, const ARect*, void**) = nullptr;
    int (*AHB_unlock)(AHardwareBuffer*, int32_t*) = nullptr;
    const native_handle_t* (*AHB_getNativeHandle)(const AHardwareBuffer*) = nullptr;
    int32_t (*Parcel_writeDupFileDescriptor)(void*, int) = nullptr;

    bool init() {
        void* h = dlopen("libbinder_ndk.so", RTLD_NOW);
        if (!h) { LOGE("dlopen libbinder_ndk failed: %s", dlerror()); return false; }
#define LOAD(f, s) f = reinterpret_cast<decltype(f)>(dlsym(h, s)); if (!f) { LOGE("missing %s", s); return false; }
        LOAD(setThreadPoolMaxThreadCount, "ABinderProcess_setThreadPoolMaxThreadCount");
        LOAD(startThreadPool, "ABinderProcess_startThreadPool");
        LOAD(Class_define, "AIBinder_Class_define");
        LOAD(associateClass, "AIBinder_associateClass");
        LOAD(newBinder, "AIBinder_new");
        LOAD(incStrong, "AIBinder_incStrong");
        LOAD(decStrong, "AIBinder_decStrong");
        LOAD(prepareTransaction, "AIBinder_prepareTransaction");
        LOAD(transact, "AIBinder_transact");
        LOAD(Parcel_delete, "AParcel_delete");
        LOAD(addService, "AServiceManager_addService");
        LOAD(Status_newOk, "AStatus_newOk");
        LOAD(Status_delete, "AStatus_delete");
        LOAD(writeStatusHeader, "AParcel_writeStatusHeader");
        LOAD(writeInt32, "AParcel_writeInt32");
        LOAD(readInt32, "AParcel_readInt32");
        LOAD(readInt64, "AParcel_readInt64");
        LOAD(writeByte, "AParcel_writeByte");
        LOAD(writeStrongBinder, "AParcel_writeStrongBinder");
        LOAD(readStrongBinder, "AParcel_readStrongBinder");
        LOAD(writeParcelFileDescriptor, "AParcel_writeParcelFileDescriptor");
        LOAD(readParcelFileDescriptor, "AParcel_readParcelFileDescriptor");
#undef LOAD
        void* nw = dlopen("libnativewindow.so", RTLD_NOW);
        if (!nw) { LOGE("dlopen libnativewindow failed"); return false; }
        AHB_allocate = reinterpret_cast<decltype(AHB_allocate)>(dlsym(nw, "AHardwareBuffer_allocate"));
        AHB_describe = reinterpret_cast<decltype(AHB_describe)>(dlsym(nw, "AHardwareBuffer_describe"));
        AHB_lock = reinterpret_cast<decltype(AHB_lock)>(dlsym(nw, "AHardwareBuffer_lock"));
        AHB_unlock = reinterpret_cast<decltype(AHB_unlock)>(dlsym(nw, "AHardwareBuffer_unlock"));
        AHB_getNativeHandle = reinterpret_cast<decltype(AHB_getNativeHandle)>(
            dlsym(nw, "AHardwareBuffer_getNativeHandle"));
        if (!AHB_allocate || !AHB_describe || !AHB_lock || !AHB_unlock || !AHB_getNativeHandle) {
            LOGE("missing AHardwareBuffer_* symbols in libnativewindow.so");
            return false;
        }

        void* lb = dlopen("libbinder.so", RTLD_NOW);
        if (!lb) { LOGE("dlopen libbinder failed"); return false; }
        Parcel_writeDupFileDescriptor = reinterpret_cast<decltype(Parcel_writeDupFileDescriptor)>(
            dlsym(lb, "_ZN7android6Parcel22writeDupFileDescriptorEi"));
        if (!Parcel_writeDupFileDescriptor) { LOGE("missing Parcel::writeDupFileDescriptor"); return false; }
        return true;
    }
};

struct WvrImageCbDataRaw {
    uint8_t bytes[kWvrImageCbDataSize];
};

struct BufferSlot {
    uint64_t id = 0;
    AHardwareBuffer* ahb = nullptr;
    AHardwareBuffer_Desc desc{};
    const native_handle_t* nh = nullptr;
};

struct ListenerEntry {
    uint64_t token_id = 0;
    AIBinder* listener = nullptr;
};

struct TokenContext {
    uint64_t token_id = 0;
};

// Per-boot NaN power-cycle budget survives clean exit+init respawn on tmpfs (/dev is cleared
// every boot), so respawn-for-sanitize is bounded to HorusNanRecoveryLadder::kMaxCyclesPerBoot.
static constexpr const char* kNanCycleCounterPath = "/dev/.vive_horus_nan_cycles";
static constexpr int kPtWidth  = 1280;
static constexpr int kPtHeight = 960;

static BinderNdk g_b;

struct DaemonState {
    // Shared memory pose writer state
    std::mutex shm_mu;
    ViveHeadPoseShm* shm = nullptr;
    uint64_t shm_gen = 1;
    uint32_t shm_samples = 0;
    std::atomic<int64_t> last_horus_boot_ns{0};
    std::atomic<uint64_t> horus_pose_count{0};
    std::atomic<uint64_t> horus_6dof_count{0};
    std::atomic<bool> horus_ready{false};

    // Latest recenter + head pose snapshot protected by shm_mu (consumed by on_horus_hand)
    float latest_origin_world[3] = {0.0f, 0.0f, 0.0f};
    Quat latest_q_unyaw{0.0f, 0.0f, 0.0f, 1.0f};
    float latest_head_pos[3] = {0.0f, 0.0f, 0.0f};
    Quat latest_head_rot{0.0f, 0.0f, 0.0f, 1.0f};
    float latest_raw_head_pos[3] = {0.0f, 0.0f, 0.0f};
    bool latest_has_raw_head_pos = false;

    // Shared memory hand tracking writer state (/dev/vive_hand_pose)
    std::mutex hand_mu;
    int hand_shm_fd = -1;
    ViveHandPoseShm* hand_shm = nullptr;
    uint64_t hand_shm_gen = 1;
    uint64_t hand_samples = 0;
    HandPinchHysteresis hand_pinch_hyst;
    std::atomic<uint64_t> horus_hand_count{0};

    // Pose processor (owned by horusd pose callback thread)
    std::mutex pose_processing_mu;
    HorusPoseProcessor processor;
    PoseDriftDiagnostics drift_diagnostics;
    int32_t logged_pose_status = -1, logged_pose_result = -1;
    int64_t next_status_log_ns = 0;
    int64_t next_clock_step_log_ns = 0;
    int64_t next_nan_hold_log_ns = 0;
    bool last_recenter_prop = false;
    bool last_logged_6dof = false;
    bool session_lock_logged = false;
    uint64_t valid_pose_count = 0;
    uint64_t dof_transition_logs = 0;

    // Layer 1 (real wear sensor -> WVR_SET_INFO_PSENSOR_STATUS 122) & Layer 4 (NaN fault telemetry)
    std::atomic<int> wear_sensor_state{-1};       // -1=unknown, 0=off-body, 1=on-body
    std::atomic<bool> wear_sensor_ready{false};
    std::atomic<bool> nan_fault_active{false};
    std::atomic<int32_t> nan_suspect_map_id{-1};
    std::atomic<uint64_t> nan_hold_count{0};

    // Passthrough Binder + buffer state
    std::mutex pt_mu;
    std::mutex pt_pub_mu;
    std::mutex pt_stage_mu;
    std::condition_variable pt_stage_cv;
    std::vector<uint8_t> pt_stage_buf;
    int64_t pt_stage_mono_ns = 0;
    uint64_t pt_stage_gen = 0;
    uint64_t pt_stage_camera_epoch = 0;
    bool pt_stage_is_yuv = false;
    bool pt_stage_for_pt = false;
    bool pt_stage_for_vcam = false;
    bool pt_stage_ready = false;
    std::mutex vcam_mu;
    int vcam_shm_fd = -1;
    VcamShm* vcam_shm = nullptr;
    int ashmem_fd = -1;
    uint8_t* ashmem_ptr = nullptr;
    BufferSlot slots[kNumBuffers];
    PassthroughPool pool;
    PassthroughSessionGate pt_gate;
    std::atomic<bool> pt_ar_powered{false};
    std::atomic<bool> pt_first_frame{false};
    std::atomic<int8_t> pt_state{PT_READY};
    std::atomic<uint64_t> next_token_id{1};
    std::atomic<int64_t> last_pt_pub_mono_ns{0};
    std::vector<ListenerEntry> listeners;
    std::mutex notify_mu;
    std::condition_variable notify_cv;
    std::deque<int8_t> notify_queue;
    AIBinder_Class* token_cls = nullptr;
    AIBinder_Class* listener_cls = nullptr;

    std::atomic<bool> quit{false};
};

static DaemonState g_st;
static vive_camera::Supervisor g_camera_supervisor;
static vive_camera::StatusTracker g_camera_status;
static vive_camera::InitTracker g_camera_init;

// VIVE Horus room-map & auto-floor state published atomically inside /dev/vive_head_pose seqlock.
static std::atomic<int32_t>  g_horus_map_id{-1};
static std::atomic<int32_t>  g_horus_last_localized_map_id{-1};
static std::atomic<int32_t>  g_horus_map_status{0};
static std::atomic<uint32_t> g_horus_map_localized{0};
static std::atomic<float>    g_horus_floor_height_m{0.0f};
static std::atomic<uint32_t> g_horus_floor_valid{0};
static std::atomic<int64_t>  g_horus_floor_boot_ns{0};
static std::atomic<uint32_t> g_horus_room_epoch{0};

static int64_t now_ns(clockid_t clk);

static void on_horus_status(int kind, const std::vector<int>& values, const std::vector<float>& floats) {
    if (values.size() == 2) g_camera_init.event(kind, values[0], values[1]);
    if ((kind == 51 || kind == 52) && values.size() == 2)
        LOGI("VIVE_HORUS_LIFECYCLE_STATUS: kind=%d request=%d result=%d", kind, values[0], values[1]);
    if (kind == 14 && values.size() == 2) {
        g_camera_status.event(kind, values[0], values[1]);
        LOGI("VIVE_CAMERA_STATUS: type=%d transition=%d", values[0], values[1]);
    }
    // STATUS_CB_MAP_STATUS (101): values = {map_status, map_id}
    // Observed live on VIVE XR Elite: 0,-1 (init) -> 1,-1 (searching) -> 6,1 (localized map_id=1).
    if (kind == 101 && values.size() >= 2) {
        int32_t ms = values[0];
        int32_t mid = values[1];
        g_horus_map_status.store(ms, std::memory_order_relaxed);
        bool localized = (mid >= 0) && (ms == 3 || ms == 5 || ms == 6 || ms == 7);
        if (localized) {
            int32_t prev_mid = g_horus_map_id.load(std::memory_order_relaxed);
            bool prev_loc = g_horus_map_localized.load(std::memory_order_relaxed) != 0;
            g_horus_map_id.store(mid, std::memory_order_relaxed);
            g_horus_last_localized_map_id.store(mid, std::memory_order_relaxed);
            if (!prev_loc || prev_mid != mid) {
                g_horus_room_epoch.fetch_add(1U, std::memory_order_relaxed);
                if (prev_loc && prev_mid >= 0 && prev_mid != mid) {
                    std::lock_guard<std::mutex> pose_lock(g_st.pose_processing_mu);
                    g_st.processor.notify_room_map_change();
                    LOGI("HTC_HORUS_ROOM_SWITCH: %d -> %d (cleared jump guard + queued re-anchor)", prev_mid, mid);
                }
            }
            g_horus_map_localized.store(1U, std::memory_order_release);
        } else if (mid < 0 || ms == 0 || ms == 1 || ms == 2 || ms == 4) {
            g_horus_map_id.store(-1, std::memory_order_relaxed);
            g_horus_map_localized.store(0U, std::memory_order_release);
        }
        LOGI("HTC_HORUS_MAP_STATUS: status=%d map_id=%d localized=%d", ms, mid, localized ? 1 : 0);
    }
    // STATUS_CB_Lambda_AUTO_FLOOR_HEIGHT (105): floats[0] = floor height in meters (error sentinel -100.0).
    // Accept only |h| in [0.25, 3.0] m to match compute_floor_y_meters() in htc_boundary_perception_core.h.
    if (kind == 105 && !floats.empty()) {
        float h = floats[0];
        const float abs_h = std::fabs(h);
        if (std::isfinite(h) && abs_h >= 0.25f && abs_h <= 3.0f) {
            g_horus_floor_height_m.store(h, std::memory_order_relaxed);
            g_horus_floor_boot_ns.store(now_ns(CLOCK_BOOTTIME), std::memory_order_relaxed);
            g_horus_floor_valid.store(1U, std::memory_order_release);
            LOGI("HTC_HORUS_AUTO_FLOOR: height=%.4f head_y=%.4f", h, g_st.latest_head_pos[1]);
        } else {
            LOGW("HTC_HORUS_AUTO_FLOOR: ignored out-of-range height=%.4f", h);
        }
    }
}

static int64_t now_ns(clockid_t clk) {
    struct timespec ts{};
    clock_gettime(clk, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

static void log_kmsg(const char* msg) {
    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        (void)write(fd, msg, strlen(msg));
        close(fd);
    }
}

static int prop_get_int(const char* key, int def_val) {
    char v[PROP_VALUE_MAX] = {};
    if (__system_property_get(key, v) > 0 && v[0] != '\0') {
        return atoi(v);
    }
    return def_val;
}

static void publish_shm_pose(int64_t boot_ns, int64_t mono_ns, uint64_t hw_ts_ns,
                             const Quat& q, float gx, float gy, float gz,
                             float ax, float ay, float az,
                             float px, float py, float pz, uint32_t flags,
                             const float* origin_world = nullptr,
                             const Quat* q_unyaw = nullptr,
                             const float* raw_head_pos = nullptr,
                             bool has_raw_head_pos = false) {
    std::lock_guard<std::mutex> lk(g_st.shm_mu);
    g_st.latest_head_pos[0] = px;
    g_st.latest_head_pos[1] = py;
    g_st.latest_head_pos[2] = pz;
    g_st.latest_head_rot = q;
    if (origin_world) {
        g_st.latest_origin_world[0] = origin_world[0];
        g_st.latest_origin_world[1] = origin_world[1];
        g_st.latest_origin_world[2] = origin_world[2];
    }
    if (q_unyaw) {
        g_st.latest_q_unyaw = *q_unyaw;
    }
    if (raw_head_pos && has_raw_head_pos) {
        g_st.latest_raw_head_pos[0] = raw_head_pos[0];
        g_st.latest_raw_head_pos[1] = raw_head_pos[1];
        g_st.latest_raw_head_pos[2] = raw_head_pos[2];
        g_st.latest_has_raw_head_pos = true;
    } else if (!has_raw_head_pos) {
        g_st.latest_has_raw_head_pos = false;
    }
    if (!g_st.shm) return;
    g_st.shm_samples++;
    uint64_t s0 = g_st.shm->seq.load(std::memory_order_relaxed);
    g_st.shm->seq.store(s0 + 1, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_seq_cst);
    g_st.shm->generation = g_st.shm_gen;
    g_st.shm->boot_ns = boot_ns;
    g_st.shm->mono_ns = mono_ns;
    g_st.shm->hw_ts_ns = hw_ts_ns;
    g_st.shm->qx = q.x;
    g_st.shm->qy = q.y;
    g_st.shm->qz = q.z;
    g_st.shm->qw = q.w;
    g_st.shm->gx = gx;
    g_st.shm->gy = gy;
    g_st.shm->gz = gz;
    g_st.shm->ax = ax;
    g_st.shm->ay = ay;
    g_st.shm->az = az;
    g_st.shm->px = px;
    g_st.shm->py = py;
    g_st.shm->pz = pz;
    g_st.shm->sample_count = g_st.shm_samples;
    g_st.shm->flags = flags;
    g_st.shm->clock_domain = VIVE_CLOCK_BOOTTIME;
    // Acquire validity flags BEFORE loading their associated payloads (pairs with release stores in on_horus_status).
    const uint32_t map_loc = g_horus_map_localized.load(std::memory_order_acquire);
    const int32_t map_id = g_horus_map_id.load(std::memory_order_relaxed);
    const int32_t map_status = g_horus_map_status.load(std::memory_order_relaxed);
    const uint32_t room_epoch = g_horus_room_epoch.load(std::memory_order_relaxed);
    const uint32_t floor_valid = g_horus_floor_valid.load(std::memory_order_acquire);
    const float floor_h = g_horus_floor_height_m.load(std::memory_order_relaxed);
    const int64_t floor_ns = g_horus_floor_boot_ns.load(std::memory_order_relaxed);

    g_st.shm->htc_room_magic = HTC_ROOM_TELEM_MAGIC;
    g_st.shm->horus_map_id = map_id;
    g_st.shm->horus_map_status = map_status;
    g_st.shm->horus_map_localized = map_loc;
    g_st.shm->horus_floor_height_m = floor_h;
    g_st.shm->horus_floor_valid = floor_valid;
    g_st.shm->horus_floor_boot_ns = floor_ns;
    g_st.shm->horus_room_epoch = room_epoch;
    g_st.shm->seq.store(s0 + 2, std::memory_order_release);
}

// ---------- Passthrough Binder Plumbing (identical wire protocol to aosp_passthrough_provider) ----------

static void remove_listener_by_token(uint64_t token_id) {
    AIBinder* to_dec = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_st.pt_mu);
        for (auto it = g_st.listeners.begin(); it != g_st.listeners.end(); ++it) {
            if (it->token_id == token_id) {
                to_dec = it->listener;
                g_st.listeners.erase(it);
                break;
            }
        }
    }
    if (to_dec) g_b.decStrong(to_dec);
}

static void prune_dead_listener(AIBinder* dead_binder) {
    AIBinder* to_dec = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_st.pt_mu);
        for (auto it = g_st.listeners.begin(); it != g_st.listeners.end(); ++it) {
            if (it->listener == dead_binder) {
                to_dec = it->listener;
                g_st.listeners.erase(it);
                break;
            }
        }
    }
    if (to_dec) g_b.decStrong(to_dec);
}

static void send_state_async(int8_t new_state, bool replay = false) {
    {
        std::lock_guard<std::mutex> lk(g_st.notify_mu);
        queue_camera_state(g_st.pt_state, g_st.notify_queue, new_state, replay);
    }
    g_st.notify_cv.notify_one();
}

static void state_notify_worker_loop() {
    while (true) {
        int8_t st_to_send = PT_UNKNOWN;
        {
            std::unique_lock<std::mutex> lk(g_st.notify_mu);
            g_st.notify_cv.wait(lk, []() {
                return g_st.quit.load(std::memory_order_acquire) || !g_st.notify_queue.empty();
            });
            if (g_st.notify_queue.empty()) {
                if (g_st.quit.load(std::memory_order_acquire)) break;
                continue;
            }
            st_to_send = g_st.notify_queue.front();
            g_st.notify_queue.pop_front();
        }
        std::vector<AIBinder*> copy;
        {
            std::lock_guard<std::mutex> lk(g_st.pt_mu);
            for (const auto& entry : g_st.listeners) {
                if (entry.listener) {
                    g_b.incStrong(entry.listener);
                    copy.push_back(entry.listener);
                }
            }
        }
        for (AIBinder* lst : copy) {
            AParcel* in = nullptr;
            AParcel* out = nullptr;
            if (g_b.prepareTransaction(lst, &in) == 0 && in) {
                if (g_b.writeByte(in, st_to_send) == 0) {
                    binder_status_t r2 = g_b.transact(lst, 1, &in, &out, 0);
                    if (out) g_b.Parcel_delete(out);
                    if (r2 != 0) prune_dead_listener(lst);
                } else {
                    g_b.Parcel_delete(in);
                }
            } else {
                prune_dead_listener(lst);
            }
            g_b.decStrong(lst);
        }
    }
}

static binder_status_t write_ok(AParcel* out) {
    AStatus* ok = g_b.Status_newOk();
    if (!ok) return -1;
    binder_status_t r = g_b.writeStatusHeader(out, ok);
    g_b.Status_delete(ok);
    return r;
}

static binder_status_t write_flattened_graphic_buffer(AParcel* out, const BufferSlot* bs) {
    if (!bs || !bs->nh) return g_b.writeInt32(out, 0);
    if (g_b.writeInt32(out, 1) != 0) return -1;
    int32_t numFds = bs->nh->numFds;
    int32_t numInts = bs->nh->numInts;
    int32_t flat_size = (13 + numInts) * 4;
    if (g_b.writeInt32(out, flat_size) != 0) return -1;
    if (g_b.writeInt32(out, numFds) != 0) return -1;
    if (g_b.writeInt32(out, 0x47423031) != 0) return -1;
    if (g_b.writeInt32(out, (int32_t)bs->desc.width) != 0) return -1;
    if (g_b.writeInt32(out, (int32_t)bs->desc.height) != 0) return -1;
    if (g_b.writeInt32(out, (int32_t)bs->desc.stride) != 0) return -1;
    if (g_b.writeInt32(out, (int32_t)bs->desc.format) != 0) return -1;
    if (g_b.writeInt32(out, (int32_t)bs->desc.layers) != 0) return -1;
    if (g_b.writeInt32(out, (int32_t)(bs->desc.usage & 0xffffffffu)) != 0) return -1;
    if (g_b.writeInt32(out, (int32_t)(bs->id >> 32)) != 0) return -1;
    if (g_b.writeInt32(out, (int32_t)(bs->id & 0xffffffffu)) != 0) return -1;
    if (g_b.writeInt32(out, 0) != 0) return -1;
    if (g_b.writeInt32(out, numFds) != 0) return -1;
    if (g_b.writeInt32(out, numInts) != 0) return -1;
    if (g_b.writeInt32(out, (int32_t)(bs->desc.usage >> 32)) != 0) return -1;
    for (int i = 0; i < numInts; i++) {
        if (g_b.writeInt32(out, bs->nh->data[numFds + i]) != 0) return -1;
    }
    void* raw_parcel = reinterpret_cast<void* const*>(out)[1];
    for (int i = 0; i < numFds; i++) {
        if (g_b.Parcel_writeDupFileDescriptor(raw_parcel, bs->nh->data[i]) != 0) return -1;
    }
    return 0;
}

static const BufferSlot* find_slot_strict(uint64_t id) {
    int idx = find_slot_index_strict(id, g_st.pool.slot_ids);
    return (idx >= 0) ? &g_st.slots[idx] : nullptr;
}

static void* noop_create(void* args) { return args; }
static void noop_destroy(void*) {}
static void token_destroy(void* userData) {
    auto* ctx = reinterpret_cast<TokenContext*>(userData);
    if (ctx) {
        remove_listener_by_token(ctx->token_id);
        delete ctx;
    }
}
static binder_status_t token_transact(AIBinder*, transaction_code_t, const AParcel*, AParcel*) { return 0; }

static binder_status_t provider_transact(AIBinder*, transaction_code_t code,
                                         const AParcel* in, AParcel* out) {
    switch (code) {
        case 1: { // stop()
            LOGI("PT RPC stop()");
            {
                // Synchronize with pt_worker_loop publication and bump session generation
                // so no frame or PT_STARTED state can publish after stop() returns or leak across stop/start.
                std::lock_guard<std::mutex> plk(g_st.pt_pub_mu);
                bool was = g_st.pt_gate.stop_locked();
                g_st.pt_first_frame.store(false, std::memory_order_release);
                send_state_async(was ? PT_STOPPING : PT_READY);
            }
            {
                std::lock_guard<std::mutex> slk(g_st.pt_stage_mu);
                g_st.pt_stage_ready = false;
            }
            return write_ok(out);
        }
        case 2: { // start()
            LOGI("PT RPC start()");
            {
                std::lock_guard<std::mutex> plk(g_st.pt_pub_mu);
                if (g_st.pt_state.load(std::memory_order_acquire) == PT_ERROR) {
                    send_state_async(PT_UNKNOWN, true);
                    return write_ok(out);
                }
                bool started_new = g_st.pt_gate.start_locked();
                if (started_new) {
                    g_st.pt_first_frame.store(false, std::memory_order_release);
                }
                bool has_first = g_st.pt_first_frame.load(std::memory_order_acquire);
                send_state_async((started_new || !has_first) ? PT_STARTING : PT_STARTED);
            }
            return write_ok(out);
        }
        case 3: { // setPassthroughCameraThrottleFactor
            int32_t f = 1;
            if (g_b.readInt32(in, &f) != 0) return -1;
            return write_ok(out);
        }
        case 4: { // getPassthroughCameraState
            int8_t s = g_st.pt_state.load(std::memory_order_acquire);
            if (write_ok(out) != 0) return -1;
            return g_b.writeByte(out, s);
        }
        case 5: { // registerPassthroughCameraStateListener
            AIBinder* listener = nullptr;
            if (g_b.readStrongBinder(in, &listener) != 0) return -1;
            uint64_t tid = g_st.next_token_id.fetch_add(1, std::memory_order_relaxed);
            if (listener) {
                g_b.associateClass(listener, g_st.listener_cls);
                {
                    std::lock_guard<std::mutex> lk(g_st.pt_mu);
                    g_st.listeners.push_back(ListenerEntry{tid, listener});
                }
                send_state_async(PT_UNKNOWN, true);
            }
            auto* ctx = new TokenContext{tid};
            AIBinder* token = g_b.newBinder(g_st.token_cls, ctx);
            if (write_ok(out) != 0) {
                if (token) g_b.decStrong(token);
                else delete ctx;
                return -1;
            }
            binder_status_t wr = g_b.writeStrongBinder(out, token);
            if (token) g_b.decStrong(token);
            return wr;
        }
        case 6: { // setPassthroughCropFd
            int fd = -1;
            if (g_b.readParcelFileDescriptor(in, &fd) == 0 && fd >= 0) close(fd);
            return write_ok(out);
        }
        case 7:
            return write_ok(out);
        case 8: { // getPassthroughFrameChannel
            if (write_ok(out) != 0) return -1;
            return g_b.writeParcelFileDescriptor(out, g_st.ashmem_fd);
        }
        case 9: { // getBuffers
            int32_t nonnull = 0;
            if (g_b.readInt32(in, &nonnull) != 0) return -1;
            uint64_t ids[6] = {};
            if (nonnull) {
                for (int i = 0; i < 6; i++) {
                    int64_t v = 0;
                    if (g_b.readInt64(in, &v) != 0) return -1;
                    ids[i] = static_cast<uint64_t>(v);
                }
            }
            if (write_ok(out) != 0) return -1;
            if (g_b.writeInt32(out, 1) != 0) return -1;
            for (int i = 0; i < 6; i++) {
                if (write_flattened_graphic_buffer(out, find_slot_strict(ids[i])) != 0) return -1;
            }
            return 0;
        }
        default:
            return -1;
    }
}

// ---------- Lightweight SLPI 3DoF Bootstrap & Failover Thread ----------

struct sockaddr_qrtr { uint16_t sq_family; uint32_t sq_node; uint32_t sq_port; };

static void pb_varint(std::vector<uint8_t>& b, uint64_t v) { while (v >= 0x80) { b.push_back((v & 0x7f)|0x80); v >>= 7; } b.push_back(v); }
static void pb_tag(std::vector<uint8_t>& b, uint32_t f, uint32_t wt) { pb_varint(b, (f<<3)|wt); }
static void pb_fixed32(std::vector<uint8_t>& b, uint32_t f, uint32_t v) { pb_tag(b, f, 5); for(int i=0;i<4;i++) b.push_back((v>>(8*i))&0xff); }
static void pb_fixed64(std::vector<uint8_t>& b, uint32_t f, uint64_t v) { pb_tag(b, f, 1); for(int i=0;i<8;i++) b.push_back((v>>(8*i))&0xff); }
static void pb_float(std::vector<uint8_t>& b, uint32_t f, float v) { uint32_t u; memcpy(&u,&v,4); pb_fixed32(b, f, u); }
static void pb_bytes(std::vector<uint8_t>& b, uint32_t f, const void* d, size_t n) { pb_tag(b, f, 2); pb_varint(b, n); auto p=(const uint8_t*)d; b.insert(b.end(), p, p+n); }
static uint64_t rv(const uint8_t* p, size_t n, size_t& o) {
    uint64_t v = 0; int sh = 0;
    while (o < n) { uint8_t c = p[o++]; v |= (uint64_t)(c & 0x7f) << sh; if (!(c & 0x80)) break; sh += 7; }
    return v;
}
static std::vector<uint8_t> mkreq(uint64_t lo, uint64_t hi, uint32_t mid, const std::vector<uint8_t>& pay) {
    std::vector<uint8_t> suid, susp, sreq, req;
    pb_fixed64(suid, 1, lo); pb_fixed64(suid, 2, hi);
    pb_tag(susp, 1, 0); pb_varint(susp, 1);
    pb_tag(susp, 2, 0); pb_varint(susp, 0);
    if (!pay.empty()) pb_bytes(sreq, 2, pay.data(), pay.size());
    pb_bytes(req, 1, suid.data(), suid.size());
    pb_fixed32(req, 2, mid);
    pb_bytes(req, 3, susp.data(), susp.size());
    pb_bytes(req, 4, sreq.data(), sreq.size());
    return req;
}
static bool send_qmi(int fd, sockaddr_qrtr dst, uint16_t txn, const std::vector<uint8_t>& pb) {
    uint16_t pl = pb.size(), tl1 = pl + 2, tot = 3 + tl1;
    std::vector<uint8_t> pkt = {0x00, (uint8_t)(txn&0xff), (uint8_t)(txn>>8), 0x20, 0x00, (uint8_t)(tot&0xff), (uint8_t)(tot>>8),
                                0x01, (uint8_t)(tl1&0xff), (uint8_t)(tl1>>8), (uint8_t)(pl&0xff), (uint8_t)(pl>>8)};
    pkt.insert(pkt.end(), pb.begin(), pb.end());
    return sendto(fd, pkt.data(), pkt.size(), 0, (sockaddr*)&dst, sizeof(dst)) == (ssize_t)pkt.size();
}
static bool lookup_sns_service(sockaddr_qrtr& out_dst) {
    FILE* fp = popen("/vendor/bin/qrtr-lookup 2>/dev/null", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp)) {
            unsigned svc=0, ver=0, inst=0, node=0, port=0;
            if (sscanf(line, " %u %u %u %u %u", &svc, &ver, &inst, &node, &port) == 5 && svc == 400 && port != 0) {
                out_dst.sq_family = AF_QIPCRTR; out_dst.sq_node = node; out_dst.sq_port = port;
                pclose(fp); return true;
            }
        }
        pclose(fp);
    }
    out_dst.sq_family = AF_QIPCRTR; out_dst.sq_node = 9; out_dst.sq_port = 12;
    return true;
}
static bool lookup_imuraw_suid(sockaddr_qrtr dst, uint64_t& lo, uint64_t& hi) {
    int fd = socket(AF_QIPCRTR, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    timeval tv{2, 0}; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    std::vector<uint8_t> p; pb_bytes(p, 1, "imuraw", 6);
    if (!send_qmi(fd, dst, 1, mkreq(0xababababababababULL, 0xababababababababULL, 512, p))) { close(fd); return false; }
    std::vector<uint8_t> buf(8192);
    bool ok = false;
    for (int i = 0; i < 8 && !ok; i++) {
        ssize_t n = recv(fd, buf.data(), buf.size(), 0);
        if (n < 7) break;
        if (buf[0] != 0x04) continue;
        size_t o = 7; uint16_t tl = buf[5]|(buf[6]<<8);
        while (o + 3 <= (size_t)n && o < (size_t)(7+tl)) {
            uint8_t t = buf[o]; uint16_t l = buf[o+1]|(buf[o+2]<<8); o += 3;
            if (t == 0x02 && l >= 2) {
                uint16_t pl = buf[o]|(buf[o+1]<<8);
                const uint8_t* pp = buf.data()+o+2; size_t pn = pl<=l-2?pl:l-2; size_t po = 0;
                while (po < pn) {
                    uint64_t tag = rv(pp, pn, po); uint32_t f=tag>>3, wt=tag&7;
                    if (wt == 2) {
                        uint64_t fl = rv(pp, pn, po);
                        if (f == 2) {
                            const uint8_t* ep = pp+po; size_t eo = 0; uint32_t emid = 0; const uint8_t* pay=nullptr; size_t payl=0;
                            while (eo < fl) {
                                uint64_t et = rv(ep, fl, eo); uint32_t ef=et>>3, ewt=et&7;
                                if (ewt==5 && eo+4<=fl) { memcpy(&emid, ep+eo, 4); eo+=4; }
                                else if (ewt==1) eo+=8;
                                else if (ewt==2) { uint64_t el=rv(ep,fl,eo); if(ef==3){pay=ep+eo;payl=el;} eo+=el; }
                                else if (ewt==0) rv(ep,fl,eo); else break;
                            }
                            if (emid == 768 && pay) {
                                size_t so = 0;
                                while (so < payl) {
                                    uint64_t st = rv(pay, payl, so); uint32_t sf=st>>3, swt=st&7;
                                    if (swt == 2) {
                                        uint64_t sl = rv(pay, payl, so);
                                        if (sf == 2) {
                                            size_t uo = 0;
                                            while (uo < sl) {
                                                uint64_t ut = rv(pay+so, sl, uo); uint32_t uf=ut>>3, uwt=ut&7;
                                                if (uwt==1 && uo+8<=sl) { uint64_t v; memcpy(&v, pay+so+uo, 8); uo+=8; if(uf==1) lo=v; else if(uf==2) hi=v; }
                                                else break;
                                            }
                                            if (lo || hi) ok = true;
                                        }
                                        so += sl;
                                    } else if (swt==0) rv(pay,payl,so); else break;
                                }
                            }
                        }
                        po += fl;
                    } else if (wt==0) rv(pp,pn,po); else if (wt==1) po+=8; else if (wt==5) po+=4; else break;
                }
            }
            o += l;
        }
    }
    close(fd);
    return ok;
}

static Quat init_from_gravity(float ax, float ay, float az) {
    float n = sqrtf(ax*ax + ay*ay + az*az);
    if (!std::isfinite(n) || n < 1e-3f) return {0, 0, 0, 1};
    float gx = ax / n, gy = ay / n, gz = az / n;
    if (gy < -0.9999f) return {1, 0, 0, 0};
    Quat q{-gz, 0.0f, gx, 1.0f + gy};
    q.normalize();
    return q;
}

static void slpi_3dof_fallback_loop() {
    int cfd = open("/dev/chrono_fops_set_imu_control_mode", O_RDWR);
    if (cfd >= 0) {
        uint64_t v1 = 2, v2 = 0;
        (void)ioctl(cfd, 0xc0084309UL, &v1);
        (void)ioctl(cfd, 0xc0084309UL, &v2);
    }
    sockaddr_qrtr dst{};
    uint64_t lo = 0, hi = 0;
    while (!g_st.quit.load(std::memory_order_acquire)) {
        (void)lookup_sns_service(dst);
        if (lookup_imuraw_suid(dst, lo, hi)) break;
        usleep(500000);
    }
    if (g_st.quit.load(std::memory_order_acquire)) { if (cfd >= 0) close(cfd); return; }

    int fd = socket(AF_QIPCRTR, SOCK_DGRAM, 0);
    if (fd < 0) { if (cfd >= 0) close(cfd); return; }
    timeval tv{1, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    std::vector<uint8_t> cfg;
    pb_float(cfg, 1, 500.0f);
    send_qmi(fd, dst, 1, mkreq(lo, hi, 513, cfg));

    float gbias[3] = {0.0f, 0.0f, 0.0f};
    double bias_sum[3] = {0, 0, 0};
    int bias_cnt = 0;
    bool bias_done = false;
    bool q_inited = false;
    Quat q{0, 0, 0, 1};
    uint64_t last_ets = 0;
    bool has_clock_anchor = false;
    int64_t hw_to_boot_off_ns = 0;
    int64_t hw_to_mono_off_ns = 0;
    bool was_horus_yielding = false;
    std::vector<uint8_t> buf(65536);

    struct SlpiImuEv {
        uint64_t ets_us;
        float vals[6];
    };
    std::vector<SlpiImuEv> batch;
    batch.reserve(64);

    while (!g_st.quit.load(std::memory_order_acquire)) {
        // While Horus 6DoF poses are active (<250ms old), actively drain the QRTR socket
        // non-blockingly so stale queued datagrams can never survive into a later failover.
        int64_t last_h = g_st.last_horus_boot_ns.load(std::memory_order_acquire);
        if (last_h > 0 && (now_ns(CLOCK_BOOTTIME) - last_h) < 250000000LL) {
            while (recv(fd, buf.data(), buf.size(), MSG_DONTWAIT) > 0) {}
            was_horus_yielding = true;
            has_clock_anchor = false;
            last_ets = 0;
            q_inited = false;
            usleep(100000);
            continue;
        }
        // On transition from Horus back to SLPI fallback, flush any residual buffered packets first.
        if (was_horus_yielding) {
            while (recv(fd, buf.data(), buf.size(), MSG_DONTWAIT) > 0) {}
            was_horus_yielding = false;
            has_clock_anchor = false;
            last_ets = 0;
            q_inited = false;
        }

        ssize_t n = recv(fd, buf.data(), buf.size(), 0);
        if (n < 7 || buf[0] != 0x04) continue;
        // Re-check after blocking recv so we never overwrite an active Horus sample.
        last_h = g_st.last_horus_boot_ns.load(std::memory_order_acquire);
        if (last_h > 0 && (now_ns(CLOCK_BOOTTIME) - last_h) < 250000000LL) continue;

        int64_t rx_b = now_ns(CLOCK_BOOTTIME);
        int64_t rx_m = now_ns(CLOCK_MONOTONIC);
        batch.clear();
        size_t o = 7; uint16_t tl = buf[5] | (buf[6] << 8);
        while (o + 3 <= (size_t)n && o < (size_t)(7 + tl)) {
            uint8_t t = buf[o]; uint16_t l = buf[o+1] | (buf[o+2] << 8); o += 3;
            if (t == 0x02 && l >= 2) {
                uint16_t pl = buf[o] | (buf[o+1] << 8);
                const uint8_t* pp = buf.data() + o + 2; size_t pn = pl <= l - 2 ? pl : l - 2; size_t po = 0;
                while (po < pn) {
                    uint64_t tag = rv(pp, pn, po); uint32_t f = tag >> 3, wt = tag & 7;
                    if (wt == 2) {
                        uint64_t fl = rv(pp, pn, po);
                        if (f == 2) {
                            const uint8_t* ep = pp + po; size_t eo = 0; uint32_t emid = 0; uint64_t ets = 0;
                            const uint8_t* pay = nullptr; size_t payl = 0;
                            while (eo < fl) {
                                uint64_t et = rv(ep, fl, eo); uint32_t ef = et >> 3, ewt = et & 7;
                                if (ewt == 5 && eo + 4 <= fl) { memcpy(&emid, ep + eo, 4); eo += 4; }
                                else if (ewt == 1 && eo + 8 <= fl) { memcpy(&ets, ep + eo, 8); eo += 8; }
                                else if (ewt == 2) { uint64_t el = rv(ep, fl, eo); if (ef == 3) { pay = ep + eo; payl = el; } eo += el; }
                                else if (ewt == 0) rv(ep, fl, eo); else break;
                            }
                            if ((emid == 1024 || emid == 1025) && pay && ets > 0) {
                                size_t vo = 0; float vals[8] = {}; int vc = 0;
                                while (vo < payl) {
                                    uint64_t vt = rv(pay, payl, vo); uint32_t vf = vt >> 3, vwt = vt & 7;
                                    if (vf == 1 && vwt == 5 && vo + 4 <= payl) { if (vc < 8) memcpy(&vals[vc++], pay + vo, 4); vo += 4; }
                                    else if (vf == 1 && vwt == 2) { uint64_t vl = rv(pay, payl, vo); for (size_t k = 0; k + 4 <= vl && vc < 8; k += 4) memcpy(&vals[vc++], pay + vo + k, 4); vo += vl; }
                                    else if (vwt == 0) rv(pay, payl, vo); else break;
                                }
                                if (vc >= 6 && is_finite_vec3(vals[0], vals[1], vals[2]) && is_finite_vec3(vals[3], vals[4], vals[5])) {
                                    SlpiImuEv ev{};
                                    ev.ets_us = ets;
                                    memcpy(ev.vals, vals, sizeof(ev.vals));
                                    batch.push_back(ev);
                                }
                            }
                        }
                        po += fl;
                    } else if (wt == 0) rv(pp, pn, po); else if (wt == 1) po += 8; else if (wt == 5) po += 4; else break;
                }
            }
            o += l;
        }
        if (batch.empty()) continue;

        // Hardware-derived clock anchor from latest event timestamp in this datagram.
        uint64_t latest_hw_ns = batch.back().ets_us * 1000ULL;
        int64_t obs_b = rx_b - static_cast<int64_t>(latest_hw_ns);
        int64_t obs_m = rx_m - static_cast<int64_t>(latest_hw_ns);
        if (!has_clock_anchor) {
            hw_to_boot_off_ns = obs_b;
            hw_to_mono_off_ns = obs_m;
            has_clock_anchor = true;
        } else {
            int64_t err_b = obs_b - hw_to_boot_off_ns;
            int64_t err_m = obs_m - hw_to_mono_off_ns;
            if (std::llabs(err_b) > 50000000LL || std::llabs(err_m) > 50000000LL) {
                hw_to_boot_off_ns = obs_b;
                hw_to_mono_off_ns = obs_m;
            } else {
                hw_to_boot_off_ns += (err_b < 0) ? (err_b / 8) : (err_b / 64);
                hw_to_mono_off_ns += (err_m < 0) ? (err_m / 8) : (err_m / 64);
            }
        }

        for (const SlpiImuEv& ev : batch) {
            float dt = 0.0f;
            bool ok_dt = false;
            if (last_ets != 0) {
                if (ev.ets_us <= last_ets) continue;
                uint64_t de = ev.ets_us - last_ets;
                if (de >= 200ULL && de <= 50000ULL) {
                    dt = static_cast<float>(de) * 1e-6f;
                    ok_dt = true;
                } else {
                    last_ets = ev.ets_us;
                    continue;
                }
            }
            last_ets = ev.ets_us;

            uint64_t hw_ns = ev.ets_us * 1000ULL;
            int64_t sample_b = static_cast<int64_t>(hw_ns) + hw_to_boot_off_ns;
            int64_t sample_m = static_cast<int64_t>(hw_ns) + hw_to_mono_off_ns;
            if (sample_b > rx_b) sample_b = rx_b;
            if (sample_m > rx_m) sample_m = rx_m;

            float ax = -ev.vals[1], ay = -ev.vals[0], az = -ev.vals[2];
            float anorm = sqrtf(ax * ax + ay * ay + az * az);
            if (!q_inited && anorm > 5.0f && anorm < 15.0f) {
                q = init_from_gravity(ax, ay, az);
                q_inited = true;
            }
            if (!q_inited) continue;
            if (!bias_done && fabsf(ev.vals[3]) < 0.08f && fabsf(ev.vals[4]) < 0.08f && fabsf(ev.vals[5]) < 0.08f) {
                bias_sum[0] += ev.vals[3]; bias_sum[1] += ev.vals[4]; bias_sum[2] += ev.vals[5];
                if (++bias_cnt >= 150) {
                    gbias[0] = static_cast<float>(bias_sum[0] / bias_cnt);
                    gbias[1] = static_cast<float>(bias_sum[1] / bias_cnt);
                    gbias[2] = static_cast<float>(bias_sum[2] / bias_cnt);
                    bias_done = true;
                }
            }
            float gx = -(ev.vals[4] - gbias[1]);
            float gy = -(ev.vals[3] - gbias[0]);
            float gz = -(ev.vals[5] - gbias[2]);
            if (ok_dt) {
                Quat dq{0.5f * gx * dt, 0.5f * gy * dt, 0.5f * gz * dt, 1.0f};
                q = qmul(q, dq);
                q.normalize();
            }
            publish_shm_pose(sample_b, sample_m, hw_ns, q, gx, gy, gz, ax, ay, az,
                             0.0f, 0.0f, 0.0f,
                             VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT |
                             (bias_done ? VIVE_POSE_FLAG_CALIBRATED : 0U));
        }
    }
    close(fd);
    if (cfd >= 0) close(cfd);
}

// ---------- libhorusd.so Callbacks (512 Hz 6DoF Pose + 60 FPS IMX471 AR Passthrough) ----------

static void on_horus_pose(int dev_id, const HorusPoseRaw* raw) {
    if (!raw || dev_id != 0 || g_st.quit.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> pose_lock(g_st.pose_processing_mu);
    if (g_camera_supervisor.shared && (!g_camera_supervisor.shared->awake.load() ||
        !g_camera_supervisor.shared->tracking_running.load() || g_camera_supervisor.shared->failed.load())) return;
    int64_t rx_b = now_ns(CLOCK_BOOTTIME);
    int64_t rx_m = now_ns(CLOCK_MONOTONIC);

    uint64_t cnt = g_st.horus_pose_count.fetch_add(1, std::memory_order_relaxed) + 1;
    if ((cnt % 120) == 1) {
        int fm = prop_get_int("debug.vive.horus_frame", 1);
        if (fm == 1) g_st.processor.set_frame_mode(kFrameIdentity);
        else if (fm == 2) g_st.processor.set_frame_mode(kFrameRzPos90);
        else g_st.processor.set_frame_mode(kFrameImuToAndroid);

        bool rec = (prop_get_int("debug.vive.imu_recenter", 0) == 1);
        if (rec && !g_st.last_recenter_prop) {
            g_st.processor.request_recenter();
            LOGI("Requested 6DoF origin + yaw recenter");
        }
        g_st.last_recenter_prop = rec;
    }

    HorusPoseSample sample = decode_horus_pose(raw->bytes);
    if ((sample.status != g_st.logged_pose_status || sample.result != g_st.logged_pose_result) &&
        rx_b >= g_st.next_status_log_ns) {
        LOGI("VIVE_HORUS_POSE_STATUS: sampled 0x%x/%d -> 0x%x/%d static_state=%d hw=%llu",
             g_st.logged_pose_status, g_st.logged_pose_result, sample.status, sample.result,
             (sample.status & kHorusStatusStatic) != 0, (unsigned long long)sample.ts_ns);
        g_st.logged_pose_status = sample.status;
        g_st.logged_pose_result = sample.result;
        g_st.next_status_log_ns = rx_b + 1000000000LL;
    }
    ProcessedHeadPose out = g_st.processor.process(sample, rx_b, rx_m);
    if (out.clock_step_detected && rx_b >= g_st.next_clock_step_log_ns) {
        LOGW("VIVE_HORUS_CLOCK_STEP: delta_ms=%.2f hw=%llu st=0x%x res=%d",
             static_cast<double>(out.clock_step_delta_ns) * 1e-6,
             (unsigned long long)sample.ts_ns, sample.status, sample.result);
        g_st.next_clock_step_log_ns = rx_b + 1000000000LL;
    }
    if (!out.valid) {
        if (out.nan_fault) {
            g_st.nan_fault_active.store(true, std::memory_order_release);
            int32_t cur_mid = g_horus_map_id.load(std::memory_order_relaxed);
            if (cur_mid < 0) cur_mid = g_horus_last_localized_map_id.load(std::memory_order_relaxed);
            if (cur_mid >= 0) {
                g_st.nan_suspect_map_id.store(cur_mid, std::memory_order_relaxed);
            }
            out = g_st.processor.synthesize_3dof_nan_hold(sample, rx_b, rx_m);
            if (!out.valid) return;
            uint64_t hcnt = g_st.nan_hold_count.fetch_add(1, std::memory_order_relaxed) + 1;
            if (hcnt == 1 || rx_b >= g_st.next_nan_hold_log_ns) {
                LOGW("VIVE_HORUS_NAN_3DOF_HOLD: count=%llu map_id=%d st=0x%x res=%d ang=(%.4f,%.4f,%.4f)",
                     (unsigned long long)hcnt, cur_mid, sample.status, sample.result,
                     sample.ang[0], sample.ang[1], sample.ang[2]);
                if (hcnt == 1) {
                    log_kmsg("<4>VIVE_HORUS_NAN_3DOF_HOLD: SDSP NaN pose detected, active 3DoF gyro hold\n");
                }
                g_st.next_nan_hold_log_ns = rx_b + 2000000000LL;
            }
        } else {
            return;
        }
    } else {
        g_st.nan_fault_active.store(false, std::memory_order_release);
    }

    uint64_t vcnt = ++g_st.valid_pose_count;
    if (out.is_6dof && !g_st.session_lock_logged) {
        g_st.session_lock_logged = true;
        log_kmsg("<6>VIVE_POSE_SESSION_LOCK\n");
    }
    if (out.is_6dof != g_st.last_logged_6dof) {
        g_st.last_logged_6dof = out.is_6dof;
        if (g_st.dof_transition_logs < 20) {
            g_st.dof_transition_logs++;
            LOGI("Horus 6DoF transition -> %d (vcnt=%llu st=0x%x res=%d pos=(%.3f,%.3f,%.3f) jmp=%llu)",
                 out.is_6dof ? 1 : 0, (unsigned long long)vcnt, sample.status, sample.result,
                 sample.pos[0], sample.pos[1], sample.pos[2],
                 (unsigned long long)g_st.processor.jump_rejects());
        }
    }

    uint32_t flags = VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT | VIVE_POSE_FLAG_CALIBRATED;
    if (out.is_6dof) {
        flags |= VIVE_POSE_FLAG_6DOF_VALID;
        uint64_t c6 = g_st.horus_6dof_count.fetch_add(1, std::memory_order_relaxed) + 1;
        if (c6 == 1) {
            LOGI("FIRST 6DOF LOCK: pos=(%.3f,%.3f,%.3f) q=(%.4f,%.4f,%.4f,%.4f)",
                 out.px, out.py, out.pz, out.q.x, out.q.y, out.q.z, out.q.w);
            log_kmsg("<6>VIVE_HORUS_6DOF_LOCK: live 6DoF tracking active\n");
        }
    }

    float origin_world[3] = {0.0f, 0.0f, 0.0f};
    float raw_head_pos[3] = {0.0f, 0.0f, 0.0f};
    bool has_raw_head_pos = false;
    Quat q_unyaw{};
    g_st.processor.get_recenter_state(origin_world, q_unyaw, raw_head_pos, &has_raw_head_pos);
    publish_shm_pose(out.boot_ns, out.mono_ns, out.hw_ts_ns,
                     out.q, out.gx, out.gy, out.gz,
                     0.0f, 9.81f, 0.0f,
                     out.px, out.py, out.pz, flags,
                     origin_world, &q_unyaw,
                     raw_head_pos, has_raw_head_pos);
    g_st.last_horus_boot_ns.store(rx_b, std::memory_order_release);
    if (g_camera_supervisor.shared && g_camera_supervisor.shared->awake.load() &&
        !g_camera_supervisor.shared->failed.load())
        g_st.horus_ready.store(true, std::memory_order_release);

    PoseDriftWindow drift{};
    bool have_drift = false;
    {
        // Read the actual published payload under the same lock used for shutdown/unmap.
        std::lock_guard<std::mutex> lk(g_st.shm_mu);
        if (g_st.shm && g_st.shm->hw_ts_ns == sample.ts_ns) {
            have_drift = g_st.drift_diagnostics.update(sample,
                {g_st.shm->qx, g_st.shm->qy, g_st.shm->qz, g_st.shm->qw}, g_st.shm->px, drift);
        }
    }
    if (have_drift) {
        LOGI("VIVE_HORUS_DRIFT: dt=%.2fs accepted_static_all=%d rawY=%.4f shmY=%.4f deg/s rawDx=%.5f shmDx=%.5f m gyroMax=%.5f rawG=(%.5f,%.5f,%.5f) rawQ=(%.6f,%.6f,%.6f,%.6f) shmQ=(%.6f,%.6f,%.6f,%.6f) age=%.2fms st=0x%x res=%d",
             drift.seconds, drift.all_static, drift.raw_y_deg_s, drift.shm_y_deg_s,
             drift.raw_dx, drift.shm_dx, drift.max_gyro, sample.ang[0], sample.ang[1], sample.ang[2],
             sample.rot.x, sample.rot.y, sample.rot.z, sample.rot.w,
             out.q.x, out.q.y, out.q.z, out.q.w, (rx_b - out.boot_ns) * 1e-6, sample.status, sample.result);
    }

    if (vcnt == 1 || (vcnt % 2500) == 0) {
        LOGI("Horus pose #%llu (6dof=%llu, rej=%llu, jmp=%llu): is6dof=%d st=0x%x res=%d pos=(%.3f,%.3f,%.3f) q=(%.3f,%.3f,%.3f,%.3f)",
             (unsigned long long)vcnt,
             (unsigned long long)g_st.horus_6dof_count.load(std::memory_order_relaxed),
             (unsigned long long)g_st.processor.rejected_samples(),
             (unsigned long long)g_st.processor.jump_rejects(),
             out.is_6dof ? 1 : 0, sample.status, sample.result,
             out.px, out.py, out.pz, out.q.x, out.q.y, out.q.z, out.q.w);
    }
}

static void on_horus_hand(const HorusPoseRaw* raw) {
    if (!raw || g_st.quit.load(std::memory_order_acquire)) return;
    int64_t rx_b = now_ns(CLOCK_BOOTTIME);
    int64_t rx_m = now_ns(CLOCK_MONOTONIC);

    HandTransformContext xform{};
    {
        std::lock_guard<std::mutex> lk(g_st.shm_mu);
        xform.origin_world[0] = g_st.latest_origin_world[0];
        xform.origin_world[1] = g_st.latest_origin_world[1];
        xform.origin_world[2] = g_st.latest_origin_world[2];
        xform.q_unyaw = g_st.latest_q_unyaw;
        xform.head_pos[0] = g_st.latest_head_pos[0];
        xform.head_pos[1] = g_st.latest_head_pos[1];
        xform.head_pos[2] = g_st.latest_head_pos[2];
        xform.head_rot = g_st.latest_head_rot;
        xform.raw_head_pos[0] = g_st.latest_raw_head_pos[0];
        xform.raw_head_pos[1] = g_st.latest_raw_head_pos[1];
        xform.raw_head_pos[2] = g_st.latest_raw_head_pos[2];
        xform.has_raw_head_pos = g_st.latest_has_raw_head_pos;
    }
    xform.coord_mode = prop_get_int("debug.vive.hand_coord", 2);

    DecodedHandsFrame decoded{};
    uint64_t hcnt = 0;
    {
        std::lock_guard<std::mutex> hlk(g_st.hand_mu);
        if (!g_st.hand_shm) return;
        if (!decode_horus_hand_pose(raw->bytes, sizeof(raw->bytes), xform, g_st.hand_pinch_hyst, decoded)) {
            return;
        }
        g_st.hand_samples++;
        uint64_t s0 = g_st.hand_shm->seq.load(std::memory_order_relaxed);
        g_st.hand_shm->seq.store(s0 + 1, std::memory_order_relaxed);
        std::atomic_thread_fence(std::memory_order_seq_cst);
        g_st.hand_shm->generation = g_st.hand_shm_gen;
        g_st.hand_shm->boot_ns = rx_b;
        g_st.hand_shm->mono_ns = rx_m;
        g_st.hand_shm->hw_ts_ns = decoded.hw_ts_ns;
        g_st.hand_shm->sample_count = g_st.hand_samples;
        g_st.hand_shm->flags = kHandFlagActive | kHandFlagWorldSpace;
        memcpy(g_st.hand_shm->hands, decoded.hands, sizeof(decoded.hands));
        g_st.hand_shm->seq.store(s0 + 2, std::memory_order_release);
        hcnt = g_st.horus_hand_count.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    if (hcnt == 1) {
        LOGI("FIRST HORUS HAND CALLBACK: L=%d R=%d fcnt=%u",
             decoded.hands[0].tracked, decoded.hands[1].tracked, decoded.frame_cnt);
        log_kmsg("<6>VIVE_HORUS_HAND_CB: live Horus hand tracking callbacks active\n");
    } else if ((hcnt % 300) == 0) {
        LOGI("Horus hand #%llu: L(trk=%d pinch=%.2f palm=%.1f) R(trk=%d pinch=%.2f palm=%.1f)",
             (unsigned long long)hcnt,
             decoded.hands[0].tracked, decoded.hands[0].pinch_completeness, decoded.hands[0].open_palm_score,
             decoded.hands[1].tracked, decoded.hands[1].pinch_completeness, decoded.hands[1].open_palm_score);
    }
}

static void on_horus_image(int image_type, const std::vector<WvrImageCbDataRaw>& vec) {
    if (image_type != 3 || vec.empty() || g_st.quit.load(std::memory_order_acquire)) return;
    // Capture session generation at callback entry BEFORE reading frame metadata/pointers,
    // so an interleaving stop()+start() cannot re-tag an old-session frame with a new generation.
    uint64_t entry_gen = 0;
    bool want_pt = g_st.pt_gate.snapshot_at_entry(entry_gen);
    const uint64_t camera_epoch = g_camera_supervisor.shared
        ? g_camera_supervisor.shared->camera_epoch.load(std::memory_order_acquire) : 0;
    if (g_camera_supervisor.shared && (!g_camera_supervisor.shared->awake.load() ||
        !g_camera_supervisor.shared->ar_running.load() || g_camera_supervisor.shared->failed.load())) return;
    int64_t now_m = now_ns(CLOCK_MONOTONIC);
    bool want_vcam = false;
    {
        std::lock_guard<std::mutex> vlk(g_st.vcam_mu);
        want_vcam = vcam_has_active_reader(g_st.vcam_shm, now_m);
    }
    if (!want_pt && !want_vcam) return;

    int target_fps = prop_get_int("debug.vive.pt_fps", 30);
    if (target_fps < 10) target_fps = 10;
    if (target_fps > 60) target_fps = 60;
    int64_t min_interval_ns = 1000000000LL / target_fps;
    int64_t prev_m = g_st.last_pt_pub_mono_ns.load(std::memory_order_relaxed);
    if (prev_m != 0 && (now_m - prev_m) < min_interval_ns) return;

    const uint8_t* b = vec[0].bytes;
    uint64_t cpu_ptr_val = 0;
    uint32_t buf_sz = 0;
    memcpy(&cpu_ptr_val, b + kWvrImgOffCpuPtr, sizeof(cpu_ptr_val));
    memcpy(&buf_sz, b + kWvrImgOffSize, sizeof(buf_sz));

    const int isp_mode = prop_get_int("persist.camera.isp.mode", 1);
    const bool is_isp_yuv = (buf_sz == kArYuvMinBytes) || (isp_mode != 0 && buf_sz >= kArYuvMinBytes);
    const size_t min_needed = is_isp_yuv
        ? kArYuvMinBytes
        : (static_cast<size_t>(kArRaw10RowBytes) * static_cast<size_t>(kArRaw10Height));
    if (cpu_ptr_val == 0 || buf_sz < min_needed) return;
    if (g_camera_supervisor.shared) g_camera_supervisor.shared->rgb_ms.store(now_m / 1000000);

    // Non-blocking handoff to pt_worker_loop so libhorusd's camera callback thread
    // NEVER stalls waiting on CPU conversion (which would otherwise trip horusd's camera reset watchdog).
    std::unique_lock<std::mutex> slk(g_st.pt_stage_mu, std::try_to_lock);
    if (!slk.owns_lock() || g_st.pt_stage_ready) return;
    if (g_st.quit.load(std::memory_order_acquire)) return;
    if (want_pt && !g_st.pt_gate.can_stage(entry_gen)) want_pt = false;
    if (!want_pt && !want_vcam) return;

    if (g_st.pt_stage_buf.size() < min_needed) g_st.pt_stage_buf.resize(min_needed);
    memcpy(g_st.pt_stage_buf.data(), reinterpret_cast<const uint8_t*>(cpu_ptr_val), min_needed);
    g_st.pt_stage_mono_ns = now_m;
    g_st.pt_stage_gen = entry_gen;
    g_st.pt_stage_camera_epoch = camera_epoch;
    g_st.pt_stage_is_yuv = is_isp_yuv;
    g_st.pt_stage_for_pt = want_pt;
    g_st.pt_stage_for_vcam = want_vcam;
    g_st.pt_stage_ready = true;
    g_st.last_pt_pub_mono_ns.store(now_m, std::memory_order_release);
    slk.unlock();
    g_st.pt_stage_cv.notify_one();
}

static void pt_worker_loop() {
    std::vector<uint8_t> local_raw;
    while (!g_st.quit.load(std::memory_order_acquire)) {
        int64_t frame_mono_ns = 0;
        uint64_t frame_gen = 0;
        uint64_t frame_camera_epoch = 0;
        bool is_yuv = false;
        bool for_pt = false;
        bool for_vcam = false;
        {
            std::unique_lock<std::mutex> slk(g_st.pt_stage_mu);
            g_st.pt_stage_cv.wait(slk, []() {
                return g_st.quit.load(std::memory_order_acquire) || g_st.pt_stage_ready;
            });
            if (g_st.quit.load(std::memory_order_acquire)) break;
            if (!g_st.pt_stage_ready) continue;
            local_raw.swap(g_st.pt_stage_buf);
            frame_mono_ns = g_st.pt_stage_mono_ns;
            frame_gen = g_st.pt_stage_gen;
            frame_camera_epoch = g_st.pt_stage_camera_epoch;
            is_yuv = g_st.pt_stage_is_yuv;
            for_pt = g_st.pt_stage_for_pt;
            for_vcam = g_st.pt_stage_for_vcam;
            g_st.pt_stage_ready = false;
        }
        const size_t min_needed = is_yuv
            ? kArYuvMinBytes
            : (static_cast<size_t>(kArRaw10RowBytes) * static_cast<size_t>(kArRaw10Height));
        if (local_raw.size() < min_needed) {
            continue;
        }

        if (!vive_camera::frame_is_current(g_camera_supervisor.shared, frame_camera_epoch)) continue;
        const bool flip_180 = (prop_get_int("debug.vive.pt_flip", 0) == 1);
        // Verified live on .965 Spectra 480 ISP (is_rdi=0): 2328x1748 YUV outputs NV12 (UV order).
        const bool uv_is_nv12 = (prop_get_int("debug.vive.pt_uv_swap", 1) != 0);

        // 1. Feed concurrent virtual Camera2 HAL shared memory when a camera app is active.
        if (for_vcam && is_yuv) {
            std::lock_guard<std::mutex> vlk(g_st.vcam_mu);
            if (g_st.vcam_shm && vive_camera::frame_is_current(g_camera_supervisor.shared, frame_camera_epoch)) {
                uint32_t vslot = vcam_begin_write_slot(g_st.vcam_shm);
                downsample_nv21_bilinear(
                    local_raw.data(),
                    kArYuvWidth, kArYuvHeight, kArYuvStride, kArYuvScanlines,
                    g_st.vcam_shm->slots[vslot].data,
                    kVcamWidth, kVcamHeight,
                    flip_180);
                vcam_commit_write_slot(g_st.vcam_shm, vslot, frame_mono_ns, kVcamWidth, kVcamHeight, uv_is_nv12);
            }
        }

        // 2. Feed XR Passthrough AHardwareBuffer pool (strictly gated by PassthroughSessionGate).
        if (!for_pt || !g_st.pt_gate.can_stage(frame_gen)) {
            continue;
        }

        int idx = -1;
        {
            std::lock_guard<std::mutex> plk(g_st.pt_pub_mu);
            if (!g_st.pt_gate.can_publish_locked(frame_gen) ||
                !vive_camera::frame_is_current(g_camera_supervisor.shared, frame_camera_epoch)) {
                continue;
            }
            idx = g_st.pool.acquire_free_buffer(g_st.ashmem_ptr);
        }
        if (idx < 0 || idx >= kNumBuffers) continue;

        BufferSlot& bs = g_st.slots[idx];
        void* dst_raw = nullptr;
        if (g_b.AHB_lock(bs.ahb, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN, -1, nullptr, &dst_raw) != 0 || !dst_raw) {
            continue;
        }
        float log_luma = 0.0f;
        int log_max = 0;
        float log_gr = 1.0f, log_gg = 1.0f, log_gb = 1.0f;
        if (is_yuv) {
            IspYuvConvertStats yst = convert_nv21_bilinear_to_rgba(
                local_raw.data(),
                kArYuvWidth, kArYuvHeight, kArYuvStride, kArYuvScanlines,
                reinterpret_cast<uint32_t*>(dst_raw),
                static_cast<int>(bs.desc.width), static_cast<int>(bs.desc.height), static_cast<int>(bs.desc.stride),
                flip_180, uv_is_nv12);
            log_luma = yst.luma_mean;
            log_max  = yst.luma_max;
        } else {
            Raw10ConvertStats rst = convert_raw10_rggb_to_rgba(
                local_raw.data(),
                kArRaw10Width, kArRaw10Height, kArRaw10RowBytes,
                reinterpret_cast<uint32_t*>(dst_raw),
                static_cast<int>(bs.desc.width), static_cast<int>(bs.desc.height), static_cast<int>(bs.desc.stride),
                flip_180);
            log_luma = rst.raw_luma_mean;
            log_max  = rst.raw_luma_max;
            log_gr   = rst.gain_r;
            log_gg   = rst.gain_g;
            log_gb   = rst.gain_b;
        }
        (void)g_b.AHB_unlock(bs.ahb, nullptr);

        uint32_t wire_slot = 0;
        uint64_t n_pub = 0;
        bool emit_first = false;
        {
            // Hold pt_pub_mu across state/generation re-check, wire publish, and PT_STARTED enqueue
            // so stop() cannot return before an in-flight publish completes and state order is strict.
            std::lock_guard<std::mutex> plk(g_st.pt_pub_mu);
            if (!g_st.pt_gate.can_publish_locked(frame_gen) ||
                !vive_camera::frame_is_current(g_camera_supervisor.shared, frame_camera_epoch)) {
                continue;
            }
            wire_slot = g_st.pool.publish_wire(g_st.ashmem_ptr, bs.id, frame_mono_ns);
            n_pub = g_st.pool.frames_published;
            if (!g_st.pt_first_frame.exchange(true, std::memory_order_acq_rel)) {
                emit_first = true;
                send_state_async(PT_STARTED);
            }
        }

        if (emit_first) {
            char kmsg[224];
            snprintf(kmsg, sizeof(kmsg),
                     "<6>AOSP_PT_FIRST_FRAME: %s %ux%u luma=%.1f max=%d gain=(%.2f,%.2f,%.2f) id=0x%llx\n",
                     is_yuv ? "horus_isp_yuv" : "horus_raw10",
                     bs.desc.width, bs.desc.height,
                     log_luma, log_max, log_gr, log_gg, log_gb,
                     (unsigned long long)bs.id);
            log_kmsg(kmsg);
        }
        if (n_pub <= 5 || (n_pub % 180) == 0) {
            LOGI("PT AR frame #%llu (%s %ux%u) wire=%u luma=%.1f max=%d gain=(%.2f,%.2f,%.2f)",
                 (unsigned long long)n_pub, is_yuv ? "isp_yuv" : "raw10",
                 bs.desc.width, bs.desc.height, wire_slot, log_luma, log_max,
                 log_gr, log_gg, log_gb);
        }
    }
}

static void prepare_chrono_permissions() {
    static const char* const kChronoDevs[] = {
        "/dev/chrono_fops_0", "/dev/chrono_fops_1", "/dev/chrono_fops_2", "/dev/chrono_fops_3",
        "/dev/chrono_fops_0_eye", "/dev/chrono_fops_1_eye",
        "/dev/chrono_fops_set_exp", "/dev/chrono_fops_set_exp_eye",
        "/dev/chrono_fops_wait_vsync", "/dev/chrono_fops_wait_eye_vsync", "/dev/chrono_fops_wait_slg_reset",
        "/dev/chrono_fops_set_control_mode", "/dev/chrono_fops_set_control_mode_eye",
        "/dev/chrono_fops_set_control_mode_mr", "/dev/chrono_fops_set_control_mode_ar",
        "/dev/chrono_fops_set_imu_control_mode", "/dev/chrono_fops_set_slpi_time",
        "/dev/chrono_fops_get_imu_time", "/dev/chrono_fops_disable_irq",
        "/dev/chrono_fops_frame_update_ar", "/dev/chrono_fops_set_strobe_width",
        "/dev/chrono_fops_gpio_control", "/dev/chrono_fops_cam_reg_control",
    };
    for (const char* p : kChronoDevs) {
        (void)chmod(p, 0666);
    }
}

static void wait_for_runtime_ready() {
    // Wait until /data is writable and apexd + cdsprpcd are active so libhorusd.so
    // can safely create /data/tracking_log and open CDSP/SDSP FastRPC sessions.
    for (int i = 0; i < 160 && !g_st.quit.load(std::memory_order_acquire); ++i) {
        char apex[PROP_VALUE_MAX] = {};
        char cdsp[PROP_VALUE_MAX] = {};
        (void)__system_property_get("apexd.status", apex);
        (void)__system_property_get("init.svc.vendor.cdsprpcd", cdsp);
        if (strcmp(apex, "activated") == 0 && strcmp(cdsp, "running") == 0 &&
            access("/data/local", W_OK) == 0) {
            LOGI("Runtime ready for Horus 6DoF init (apexd=activated, cdsprpcd=running, /data writable)");
            return;
        }
        usleep(250000);
    }
    LOGW("Proceeding with Horus 6DoF init after wait timeout");
}

// Fixed-offset reads are admitted only for the supplied .965 ELF build IDs.
static bool has_build_id(void* symbol, const uint8_t (&expected)[16]) {
    Dl_info d{};
    if (!symbol || !dladdr(symbol, &d) || !d.dli_fbase) return false;
    struct Match { uintptr_t base; const uint8_t* id; bool found; } m{
        reinterpret_cast<uintptr_t>(d.dli_fbase), expected, false};
    dl_iterate_phdr([](dl_phdr_info* info, size_t, void* arg) -> int {
        auto& match = *static_cast<Match*>(arg);
        if (info->dlpi_addr != match.base) return 0;
        for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
            const auto& ph = info->dlpi_phdr[i];
            if (ph.p_type != PT_NOTE || ph.p_memsz > 65536) continue;
            bool mapped = false;
            for (ElfW(Half) j = 0; j < info->dlpi_phnum; ++j) {
                const auto& load = info->dlpi_phdr[j];
                if (load.p_type == PT_LOAD && (load.p_flags & PF_R) && ph.p_vaddr >= load.p_vaddr &&
                    ph.p_vaddr - load.p_vaddr <= load.p_memsz &&
                    ph.p_memsz <= load.p_memsz - (ph.p_vaddr - load.p_vaddr)) mapped = true;
            }
            if (!mapped) continue;
            const auto* b = reinterpret_cast<const uint8_t*>(info->dlpi_addr + ph.p_vaddr);
            size_t off = 0;
            while (off + sizeof(ElfW(Nhdr)) <= ph.p_memsz) {
                ElfW(Nhdr) n{};
                memcpy(&n, b + off, sizeof(n));
                off += sizeof(n);
                const size_t names = (static_cast<size_t>(n.n_namesz) + 3) & ~size_t(3);
                const size_t descs = (static_cast<size_t>(n.n_descsz) + 3) & ~size_t(3);
                if (names > ph.p_memsz - off || descs > ph.p_memsz - off - names) break;
                if (n.n_type == NT_GNU_BUILD_ID && n.n_namesz == 4 && n.n_descsz == 16 &&
                    memcmp(b + off, "GNU", 4) == 0 && memcmp(b + off + names, match.id, 16) == 0)
                    match.found = true;
                off += names + descs;
            }
        }
        return 1;
    }, &m);
    return m.found;
}

static bool property_is_one(const char* key) {
    char value[PROP_VALUE_MAX] = {};
    return __system_property_get(key, value) > 0 && strcmp(value, "1") == 0;
}

// Layer 3 map guard. MUST only be called before libhorusd.so is dlopen'ed (pre_onload): it
// mutates general.db and moves map files, which is unsafe while Horus holds DB handles or
// in-memory MultiMap state. Runtime NaN recovery instead exits the process for an init respawn.
static void run_map_guard(const char* phase) {
    const vive_map_guard::SanitizeReport rep = vive_map_guard::sanitize_mapdata_dir(
        "/data/mapdata", "/data/mapdata_quarantine", "/data/mapdata_lkg");
    LOGI("VIVE_HORUS_MAP_GUARD: phase=%s status=%d healthy=%d quarantined=%d detail=%s",
         phase, static_cast<int>(rep.status), rep.healthy_count, rep.quarantined_count,
         rep.detail.c_str());
    char kmsg[256];
    snprintf(kmsg, sizeof(kmsg),
             "<6>VIVE_HORUS_MAP_GUARD: phase=%s status=%d healthy=%d quarantined=%d detail=%.120s\n",
             phase, static_cast<int>(rep.status), rep.healthy_count, rep.quarantined_count,
             rep.detail.c_str());
    log_kmsg(kmsg);
    if (rep.status == vive_map_guard::SanitizeStatus::kSurgicallyHealed ||
        rep.status == vive_map_guard::SanitizeStatus::kResetAllCorrupt) {
        g_horus_last_localized_map_id.store(-1, std::memory_order_relaxed);
    }
}

static bool wear_read_varint(const uint8_t* p, size_t n, size_t& o, uint64_t& out) {
    uint64_t v = 0;
    int sh = 0;
    while (o < n && sh < 64) {
        uint8_t c = p[o++];
        v |= static_cast<uint64_t>(c & 0x7fu) << sh;
        if ((c & 0x80u) == 0) {
            out = v;
            return true;
        }
        sh += 7;
    }
    return false;
}

static bool wear_skip_pb(const uint8_t* p, size_t n, size_t& o, uint32_t wt) {
    uint64_t tmp = 0;
    if (wt == 0) return wear_read_varint(p, n, o, tmp);
    if (wt == 1) { if (o + 8 > n) return false; o += 8; return true; }
    if (wt == 5) { if (o + 4 > n) return false; o += 4; return true; }
    if (wt == 2) {
        if (!wear_read_varint(p, n, o, tmp) || tmp > n - o) return false;
        o += static_cast<size_t>(tmp);
        return true;
    }
    return false;
}

template <typename Callback>
static void for_each_qmi_sns_event(const uint8_t* buf, size_t n, Callback&& cb) {
    if (n < 7 || buf[0] != 0x04) return;
    uint16_t tl = static_cast<uint16_t>(buf[5] | (buf[6] << 8));
    size_t o = 7;
    while (o + 3 <= n && o < static_cast<size_t>(7 + tl)) {
        uint8_t t = buf[o];
        uint16_t l = static_cast<uint16_t>(buf[o + 1] | (buf[o + 2] << 8));
        o += 3;
        if (o + l > n) break;
        if (t == 0x02 && l >= 2) {
            uint16_t pl = static_cast<uint16_t>(buf[o] | (buf[o + 1] << 8));
            const uint8_t* pp = buf + o + 2;
            size_t pn = (pl <= l - 2) ? pl : (l - 2);
            size_t po = 0;
            while (po < pn) {
                uint64_t tg = 0;
                if (!wear_read_varint(pp, pn, po, tg)) break;
                uint32_t fn = static_cast<uint32_t>(tg >> 3), wt = static_cast<uint32_t>(tg & 7u);
                if (fn == 2 && wt == 2) {
                    uint64_t el = 0;
                    if (!wear_read_varint(pp, pn, po, el) || el > pn - po) break;
                    size_t eo = po, ee = po + static_cast<size_t>(el);
                    po = ee;
                    uint32_t mid = 0;
                    const uint8_t* ep = nullptr;
                    size_t epn = 0;
                    while (eo < ee) {
                        uint64_t t2 = 0;
                        if (!wear_read_varint(pp, ee, eo, t2)) break;
                        uint32_t f2 = static_cast<uint32_t>(t2 >> 3), w2 = static_cast<uint32_t>(t2 & 7u);
                        if (f2 == 1 && w2 == 5 && eo + 4 <= ee) {
                            memcpy(&mid, pp + eo, 4);
                            eo += 4;
                        } else if (f2 == 3 && w2 == 2) {
                            uint64_t sl = 0;
                            if (!wear_read_varint(pp, ee, eo, sl) || sl > ee - eo) break;
                            ep = pp + eo;
                            epn = static_cast<size_t>(sl);
                            eo += epn;
                        } else if (!wear_skip_pb(pp, ee, eo, w2)) {
                            break;
                        }
                    }
                    if (ep) cb(mid, ep, epn);
                } else if (!wear_skip_pb(pp, pn, po, wt)) {
                    break;
                }
            }
        }
        o += l;
    }
}

static bool parse_sns_prox_event(const uint8_t* buf, size_t len, bool& near_out, uint32_t& adc_out) {
    if (!buf || len == 0) return false;
    bool has_type = false, has_status = false;
    uint64_t ev_type = 0, adc = 0, st = 0;
    size_t o = 0;
    while (o < len) {
        uint64_t tag = 0;
        if (!wear_read_varint(buf, len, o, tag)) return false;
        uint32_t fn = static_cast<uint32_t>(tag >> 3), wt = static_cast<uint32_t>(tag & 7u);
        if (fn == 1 && wt == 0) { if (!wear_read_varint(buf, len, o, ev_type)) return false; has_type = true; }
        else if (fn == 2 && wt == 0) { if (!wear_read_varint(buf, len, o, adc)) return false; }
        else if (fn == 3 && wt == 0) { if (!wear_read_varint(buf, len, o, st)) return false; has_status = true; }
        else if (!wear_skip_pb(buf, len, o, wt)) return false;
    }
    if (!has_status || st == 0 || st > 3) return false;
    if (has_type && ev_type > 1) return false;
    near_out = (ev_type == 1);
    adc_out = static_cast<uint32_t>(adc);
    return true;
}

static bool parse_sns_prox_reg_read(const uint8_t* buf, size_t len, uint32_t& addr_out, uint32_t& val_out) {
    if (!buf || len == 0) return false;
    bool has_addr = false, has_val = false, has_status = false;
    uint32_t addr = 0, val = 0;
    uint64_t st = 1;
    size_t o = 0;
    while (o < len) {
        uint64_t tag = 0;
        if (!wear_read_varint(buf, len, o, tag)) return false;
        uint32_t fn = static_cast<uint32_t>(tag >> 3), wt = static_cast<uint32_t>(tag & 7u);
        if (fn == 1 && wt == 5 && o + 4 <= len) { memcpy(&addr, buf + o, 4); o += 4; has_addr = true; }
        else if (fn == 2 && wt == 5 && o + 4 <= len) { memcpy(&val, buf + o, 4); o += 4; has_val = true; }
        else if (fn == 3 && wt == 0) { if (!wear_read_varint(buf, len, o, st)) return false; has_status = true; }
        else if (!wear_skip_pb(buf, len, o, wt)) return false;
    }
    if (!has_addr || !has_val || !has_status || st != 0) return false;
    addr_out = addr;
    val_out = val;
    return true;
}

static bool lookup_proximity_suid_qrtr(int fd, sockaddr_qrtr dst, uint16_t& txn, uint64_t& lo, uint64_t& hi) {
    std::vector<uint8_t> p;
    pb_bytes(p, 1, "proximity", 9);
    if (!send_qmi(fd, dst, ++txn, mkreq(0xababababababababULL, 0xababababababababULL, 512, p))) return false;
    std::vector<uint8_t> buf(8192);
    for (int iter = 0; iter < 12; ++iter) {
        // 1 s per iteration in 200 ms slices so shutdown (g_st.quit) never blocks for 12 s.
        if (poll_readable_interruptible(fd, 1000, 200, g_st.quit) <= 0) break;
        ssize_t n = recv(fd, buf.data(), buf.size(), 0);
        if (n < 7) continue;
        bool found = false;
        for_each_qmi_sns_event(buf.data(), static_cast<size_t>(n), [&](uint32_t mid, const uint8_t* ep, size_t epn) {
            if (found || mid != 768) return;
            size_t so = 0;
            while (so < epn) {
                uint64_t t3 = 0;
                if (!wear_read_varint(ep, epn, so, t3)) break;
                uint32_t f3 = static_cast<uint32_t>(t3 >> 3), w3 = static_cast<uint32_t>(t3 & 7u);
                if (f3 == 2 && w3 == 2) {
                    uint64_t sl = 0;
                    if (!wear_read_varint(ep, epn, so, sl) || sl > epn - so) break;
                    size_t uo = so, ue = so + static_cast<size_t>(sl);
                    so = ue;
                    uint64_t clo = 0, chi = 0;
                    while (uo < ue) {
                        uint64_t t4 = 0;
                        if (!wear_read_varint(ep, ue, uo, t4)) break;
                        uint32_t f4 = static_cast<uint32_t>(t4 >> 3), w4 = static_cast<uint32_t>(t4 & 7u);
                        if (f4 == 1 && w4 == 1 && uo + 8 <= ue) { memcpy(&clo, ep + uo, 8); uo += 8; }
                        else if (f4 == 2 && w4 == 1 && uo + 8 <= ue) { memcpy(&chi, ep + uo, 8); uo += 8; }
                        else if (!wear_skip_pb(ep, ue, uo, w4)) break;
                    }
                    if (clo != 0 || chi != 0) { lo = clo; hi = chi; found = true; return; }
                } else if (!wear_skip_pb(ep, epn, so, w3)) break;
            }
        });
        if (found) return true;
    }
    return false;
}

static bool probe_initial_ucs148c1_worn(sockaddr_qrtr dst, uint64_t prox_lo, uint64_t prox_hi,
                                        bool& near_out, uint32_t& adc_out) {
    int pfd = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (pfd < 0) return false;
    static constexpr uint32_t kRegs[9] = {0xBD, 0x00, 0x10, 0x11, 0x12, 0x13, 0x19, 0x18, 0x19};
    uint32_t vals[9] = {};
    uint16_t txn = 0;
    std::vector<uint8_t> buf(8192);
    const int64_t deadline = now_ns(CLOCK_BOOTTIME) + 1200000000LL;
    for (size_t i = 0; i < 9; ++i) {
        std::vector<uint8_t> pay;
        pb_fixed32(pay, 1, kRegs[i]);
        pb_fixed32(pay, 2, 1u);
        if (!send_qmi(pfd, dst, ++txn, mkreq(prox_lo, prox_hi, 780, pay))) { close(pfd); return false; }
        bool got = false;
        while (!got && !g_st.quit.load(std::memory_order_acquire)) {
            int64_t rem_ms = (deadline - now_ns(CLOCK_BOOTTIME)) / 1000000LL;
            if (rem_ms <= 0) { close(pfd); return false; }
            pollfd pf{pfd, POLLIN, 0};
            if (poll(&pf, 1, static_cast<int>(rem_ms)) <= 0) { close(pfd); return false; }
            ssize_t n = recv(pfd, buf.data(), buf.size(), 0);
            if (n < 7) continue;
            for_each_qmi_sns_event(buf.data(), static_cast<size_t>(n), [&](uint32_t mid, const uint8_t* ep, size_t epn) {
                uint32_t raddr = 0, rval = 0;
                if (mid == 1034 && parse_sns_prox_reg_read(ep, epn, raddr, rval) &&
                    raddr == kRegs[i] && rval <= 0xFFu) {
                    vals[i] = rval;
                    got = true;
                }
            });
        }
        if (!got) { close(pfd); return false; }
    }
    close(pfd);
    const uint32_t who = vals[0], ctrl = vals[1];
    const uint32_t thdl = (vals[3] << 8) | vals[2];
    const uint32_t thdh = (vals[5] << 8) | vals[4];
    const uint32_t ps_hi1 = vals[6], ps_lo = vals[7], ps_hi2 = vals[8];
    if (who != 0x16u || (ctrl & 0x02u) == 0u) return false;
    if (ps_hi1 != ps_hi2 || ps_hi1 > 0x0Fu || ps_lo > 0xFFu) return false;
    if (thdl == 0u || thdh == 0u || thdl > 0x0FFFu || thdh > 0x0FFFu || thdl > thdh) return false;
    const uint32_t ps_data = (ps_hi1 << 8) | ps_lo;
    if (ps_data >= thdh) { near_out = true; adc_out = ps_data; return true; }
    if (ps_data < thdl) { near_out = false; adc_out = ps_data; return true; }
    return false;
}

static void wear_sensor_loop() {
    // Subscribe directly to HTC VIVE UCS148C1 SLPI/SSC "proximity" over pure AF_QIPCRTR
    // (same hardware sensor & QMI/Protobuf protocol as sensors.vive_wear.so, zero ART/UI deps).
    int prev_worn = -1;
    std::vector<uint8_t> buf(8192);
    while (!g_st.quit.load(std::memory_order_acquire)) {
        sockaddr_qrtr dst{};
        if (!lookup_sns_service(dst)) {
            usleep(500000);
            continue;
        }
        int fd = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            usleep(500000);
            continue;
        }
        uint16_t txn = 0;
        uint64_t prox_lo = 0, prox_hi = 0;
        if (!lookup_proximity_suid_qrtr(fd, dst, txn, prox_lo, prox_hi)) {
            close(fd);
            usleep(500000);
            continue;
        }
        // Enable ON_CHANGE proximity events (SNS_STD_SENSOR_MSGID_SNS_STD_ON_CHANGE_CONFIG = 514).
        if (!send_qmi(fd, dst, ++txn, mkreq(prox_lo, prox_hi, 514, {}))) {
            close(fd);
            usleep(500000);
            continue;
        }
        g_st.wear_sensor_ready.store(true, std::memory_order_release);
        LOGI("VIVE_HORUS_WEAR_SENSOR_READY: subscribed to SLPI UCS148C1 proximity (node=%u port=%u)",
             dst.sq_node, dst.sq_port);
        log_kmsg("<6>VIVE_HORUS_WEAR_SENSOR_READY: SLPI UCS148C1 proximity subscribed\n");

        // One-shot initial register snapshot on a separate probe_fd so stationary boot gets immediate state.
        bool init_near = false;
        uint32_t init_adc = 0;
        if (probe_initial_ucs148c1_worn(dst, prox_lo, prox_hi, init_near, init_adc)) {
            const int worn = init_near ? 1 : 0;
            g_st.wear_sensor_state.store(worn, std::memory_order_release);
            if (worn != prev_worn) {
                prev_worn = worn;
                LOGI("VIVE_HORUS_WEAR_EVENT: worn=%d adc=%u source=initial_probe", worn, init_adc);
                char kmsg[128];
                snprintf(kmsg, sizeof(kmsg), "<6>VIVE_HORUS_WEAR_EVENT: worn=%d adc=%u (initial_probe)\n", worn, init_adc);
                log_kmsg(kmsg);
            }
        }

        while (!g_st.quit.load(std::memory_order_acquire)) {
            pollfd pfd{fd, POLLIN, 0};
            int pr = poll(&pfd, 1, 500);
            if (pr < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (pr == 0) continue;
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) break;
            ssize_t n = recv(fd, buf.data(), buf.size(), 0);
            if (n <= 0) break;
            for_each_qmi_sns_event(buf.data(), static_cast<size_t>(n), [&](uint32_t mid, const uint8_t* ep, size_t epn) {
                if (mid != 769) return;
                bool near = false;
                uint32_t adc = 0;
                if (parse_sns_prox_event(ep, epn, near, adc)) {
                    const int worn = near ? 1 : 0;
                    g_st.wear_sensor_state.store(worn, std::memory_order_release);
                    if (worn != prev_worn) {
                        prev_worn = worn;
                        LOGI("VIVE_HORUS_WEAR_EVENT: worn=%d adc=%u source=slpi_event", worn, adc);
                        char kmsg[128];
                        snprintf(kmsg, sizeof(kmsg), "<6>VIVE_HORUS_WEAR_EVENT: worn=%d adc=%u (slpi_event)\n", worn, adc);
                        log_kmsg(kmsg);
                    }
                }
            });
        }
        close(fd);
        // Proximity subscription lost: never hold a stale worn/off-body state indefinitely.
        g_st.wear_sensor_state.store(-1, std::memory_order_release);
        g_st.wear_sensor_ready.store(false, std::memory_order_release);
        if (prev_worn != -1) {
            LOGW("VIVE_HORUS_WEAR_SENSOR_LOST: QRTR proximity disconnected; wear state reset to unknown");
            log_kmsg("<4>VIVE_HORUS_WEAR_SENSOR_LOST: wear state reset to unknown\n");
        }
        prev_worn = -1;
        if (!g_st.quit.load(std::memory_order_acquire)) {
            usleep(500000);
        }
    }
}

static void horus_engine_loop() {
    wait_for_runtime_ready();
    if (g_st.quit.load(std::memory_order_acquire)) return;
    prepare_chrono_permissions();
    // Layer 3: Validate and surgically heal /data/mapdata BEFORE HORUSD_OnLoad opens any SQLite DB.
    run_map_guard("pre_onload");
    LOGI("Loading /vendor/lib64/libhorusd.so asynchronously...");
    // Pre-load libhandtracking.so (and libfingertracking.so) with RTLD_NOW | RTLD_GLOBAL BEFORE
    // libhorusd.so. Do NOT preload libViveCalibration.so first: libViveCalibration.so exports a
    // statically-linked __dynamic_cast that breaks PlayerInterface_v2 dynamic_cast, whereas
    // libhandtracking.so lists libc++_shared.so before libViveCalibration.so, establishing
    // OpenCV-4 precedence over libhorusd.so's OpenCV-3 while unifying PlayerInterface_v2 RTTI
    // cleanly so HandGestureTracking::setPoseConcierge() runs.
    static const char* const kPreloadOpenCv4Libs[] = {
        "/vendor/lib64/libhandtracking.so",
        "/vendor/lib64/libfingertracking.so",
    };
    for (const char* lib : kPreloadOpenCv4Libs) {
        if (!dlopen(lib, RTLD_NOW | RTLD_GLOBAL)) {
            LOGW("Preload %s failed: %s", lib, dlerror());
        }
    }
    void* h = dlopen("/vendor/lib64/libhorusd.so", RTLD_NOW | RTLD_GLOBAL);
    if (!h) {
        LOGE("dlopen(/vendor/lib64/libhorusd.so) failed: %s (staying in 3DoF SLPI fallback)", dlerror());
        log_kmsg("<3>VIVE_HORUS_ERR: dlopen libhorusd failed\n");
        return;
    }

    using fn_onload = int (*)(int, char**);
    using fn_set_status_cb = void (*)(void (*)(int, const std::vector<int>&, const std::vector<float>&));
    using fn_set_pose_cb = void (*)(void (*)(int, const HorusPoseRaw*));
    using fn_set_hand_cb = void (*)(void (*)(const HorusPoseRaw*));
    using fn_set_image_cb = void (*)(void (*)(int, const std::vector<WvrImageCbDataRaw>&));
    using fn_set_int = void (*)(int);
    using fn_set_info = void (*)(int, std::vector<int>&, std::vector<long>&, std::vector<float>&);
    using fn_put_cmd2 = void (*)(uint16_t, uint16_t);
    using fn_libprop_set = void (*)(void*, uint64_t, uint64_t);
    using fn_ir_safety = int (*)(char*, uint32_t, int, int);
    using fn_ir_pattern = int (*)(char*, uint32_t);
    using fn_ir_duty = int (*)(int);
    using fn_get_object = void* (*)();
    using fn_get_int = int (*)(void*);

    auto p_onload = reinterpret_cast<fn_onload>(dlsym(h, "_Z13HORUSD_OnLoadiPPc"));
    auto p_set_status_cb = reinterpret_cast<fn_set_status_cb>(dlsym(h,
        "_Z17wvr_set_status_cbPFviRKNSt3__16vectorIiNS_9allocatorIiEEEERKNS0_IfNS1_IfEEEEE"));
    auto p_set_pose_cb = reinterpret_cast<fn_set_pose_cb>(dlsym(h, "_Z15wvr_set_pose_cbPFviPK11HorusPose_tE"));
    auto p_set_hand_cb = reinterpret_cast<fn_set_hand_cb>(dlsym(h, "_Z15wvr_set_hand_cbPFvPK11HorusPose_tE"));
    auto p_set_image_cb = reinterpret_cast<fn_set_image_cb>(
        dlsym(h, "_Z16wvr_set_image_cbPFv12image_type_tRKNSt3__16vectorI22wvr_image_cb_data_typeNS0_9allocatorIS2_EEEEE"));
    auto p_set_init = reinterpret_cast<fn_set_int>(dlsym(h, "_Z12wvr_set_initi"));
    auto p_set_power = reinterpret_cast<fn_set_int>(dlsym(h, "_Z13wvr_set_poweri"));
    auto p_set_info = reinterpret_cast<fn_set_info>(
        dlsym(h, "_Z12wvr_set_infoiRNSt3__16vectorIiNS_9allocatorIiEEEERNS0_IlNS1_IlEEEERNS0_IfNS1_IfEEEE"));
    auto p_put_cmd2 = reinterpret_cast<fn_put_cmd2>(dlsym(h, "_Z21horusd_put_simple_cmdtt"));
    auto p_libprop_set = reinterpret_cast<fn_libprop_set>(
        dlsym(h, "_ZN6htrack12LibPropProxy7setPropE9PROP_DATA"));
    auto p_ir_safety = reinterpret_cast<fn_ir_safety>(dlsym(h, "_Z15check_ir_safetyPcjii"));
    auto p_ir_pattern = reinterpret_cast<fn_ir_pattern>(dlsym(h, "cvm_set_struct_light_pattern_update"));
    auto p_ir_duty = reinterpret_cast<fn_ir_duty>(dlsym(h, "cvm_set_struct_light_strobe_duty_update"));
    auto p_concierge = reinterpret_cast<fn_get_object>(dlsym(h, "_ZN14HorusConcierge11GetInstanceEv"));
    auto p_camera_fps = reinterpret_cast<fn_get_int>(dlsym(h, "_ZN14HorusConcierge14get_camera_fpsEv"));
    auto p_ir_status = reinterpret_cast<fn_get_int>(dlsym(h, "_ZN9ControlIR13get_ir_statusEv"));
    auto p_scene_power = reinterpret_cast<fn_get_int>(dlsym(h, "_ZN9ControlIR18get_scene_ir_powerEv"));
    auto p_hand_power = reinterpret_cast<fn_get_int>(dlsym(h, "_ZN9ControlIR17get_hand_ir_powerEv"));
    auto p_linecount = reinterpret_cast<fn_get_int>(dlsym(h, "_ZN9ControlIR20get_linecount_strobeEv"));
    static constexpr uint8_t kHorusId[] = {0xce,0x3b,0x66,0xe3,0xb5,0x64,0xf7,0xa5,0x98,0x59,0xb7,0xbf,0x4e,0x55,0x26,0xeb};
    static constexpr uint8_t kCvmId[] = {0x9b,0x27,0x0c,0x91,0xf8,0xbc,0xf3,0x76,0x11,0x37,0x04,0xdf,0x49,0xf0,0xe8,0xab};
    static constexpr uint8_t kIrId[] = {0x1e,0x25,0xd8,0x57,0xe5,0x07,0x2a,0xe0,0x81,0x22,0x88,0xe8,0xfb,0x67,0x92,0xc6};
    const bool verified_horus = has_build_id(reinterpret_cast<void*>(p_onload), kHorusId);
    const bool verified_ir = verified_horus && has_build_id(reinterpret_cast<void*>(p_ir_pattern), kCvmId) &&
        has_build_id(dlsym(h, "_ZN6lib_ir21is_ir_eye_safe_enableEv"), kIrId);
    Dl_info horus_dl{};
    const uint8_t* horus_base =
        (verified_horus && dladdr(reinterpret_cast<const void*>(p_onload), &horus_dl) != 0)
            ? reinterpret_cast<const uint8_t*>(horus_dl.dli_fbase)
            : nullptr;
    LOGI("VIVE_HORUS_IR_ID: horus965=%d ir965=%d (unknown builds disable fixed-offset hand sync)",
         verified_horus, verified_ir);

    if (!verified_horus || !p_onload || !p_set_status_cb || !p_set_pose_cb || !p_set_init || !p_set_power || !p_put_cmd2) {
        LOGE("Missing required symbols in libhorusd.so");
        return;
    }

    char arg0[] = "horusd";
    char arg1[] = "--initrc";
    // Stock -w enables the wrapper's status-delivery branch; callback registration
    // alone does not enable command completion notifications in --initrc mode.
    char arg2[] = "-w";
    char* argv_horus[] = {arg0, arg1, arg2, nullptr};
    int rc = p_onload(3, argv_horus);
    LOGI("HORUSD_OnLoad rc=%d", rc);
    if (rc != 0) return;

    p_set_status_cb(on_horus_status);
    p_set_pose_cb(on_horus_pose);
    if (p_set_hand_cb) p_set_hand_cb(on_horus_hand);
    if (p_set_image_cb) p_set_image_cb(on_horus_image);

    int64_t init_requested_ms = 0;
    if (!vive_camera::monotonic_ms(init_requested_ms)) return;
    p_set_init(1);
    usleep(500000);
    g_st.horus_ready.store(false, std::memory_order_release);
    LOGI("Horus 6DoF engine initialized; camera power awaits verified awake state");
    log_kmsg("<6>VIVE_HORUS_STARTED: 6DoF engine initialized\n");

    if (p_set_hand_cb && p_set_info && prop_get_int("persist.tracking.feature.hand", 1) != 0) {
        std::vector<int> iv_en = {1};
        std::vector<int> iv_dis = {0};
        std::vector<long> lv;
        std::vector<float> fv;
        p_set_info(116, iv_en, lv, fv);  // WVR_SET_INFO_HAND_CR_SWITCH -> enable
        p_set_info(117, iv_dis, lv, fv); // WVR_SET_INFO_HAND_DISABLE -> 0 (active)
        LOGI("Enabled Horus stereo hand tracking engine (wvr_set_info 116=1, 117=0)");
        log_kmsg("<6>VIVE_HORUS_HAND_INIT: enabled Horus hand tracking\n");
    }

    // Stock power(0) stops SLAM only; AR has its own command and completion status.
    // Keep AR latched while awake, and release it before SLAM standby on removal.
    int64_t next_power_poll_ms = 0;
    vive_camera::Power panel_power = vive_camera::Power::Unknown;
    vive_camera::Sequencer camera_sequence;
    const auto read_panel_power = []() -> vive_camera::Power {
        // Prefer direct backlight sysfs read to avoid 1 Hz POSIX_SPAWN_USEVFORK dumpsys spawns
        // inside a multi-threaded camera/DSP daemon; fall back to dumpsys only if sysfs is absent.
        const vive_camera::Power sysfs_power = vive_camera::read_sysfs_panel_power();
        if (sysfs_power != vive_camera::Power::Unknown) return sysfs_power;
        int64_t now = 0;
        if (!vive_camera::monotonic_ms(now)) return vive_camera::Power::Unknown;
        char reply[131072];
        const char* command[] = {"/system/bin/dumpsys", "power", nullptr};
        if (!vive_camera::run_bounded(command, now + 750, reply, sizeof(reply),
                                      vive_camera::SpawnPurpose::PowerPoll))
            return vive_camera::Power::Unknown;
        return vive_camera::parse_power(reply);
    };
    vive_horus::HandPostInitSync hand_post_init_sync;
    HandIrDispatch hand_ir_dispatch;
    int64_t next_ir_poll_ns = 0;
    unsigned ir_poll_count = 0;
    uint32_t ir_vendor_epoch = 0;
    int previous_ir_result = -1, previous_ir_cache = -1;
    bool previous_ir_eligible = false, manual_ir_submitted = false;
    int last_ir_fps_arg = 0, last_ir_linecount = 0;
    unsigned ir_off_attempts = 0;
    const auto submit_ir_off = [&]() {
        // Nonempty all-zero bank fields pass both .965 safety calculations and request no emission.
        // Retain the last validated duty/FPS; do not weaken a safety gate or replace SSC callbacks.
        char zeros[2] = {};
        const bool safe = verified_ir && p_ir_safety && p_ir_pattern &&
            p_ir_safety(zeros, 2, last_ir_linecount, last_ir_fps_arg) == 1;
        const int off_rc = safe ? p_ir_pattern(zeros, 2) : -1;
        LOGI("VIVE_HORUS_IR_OFF: safety=%d dispatch_rc=%d hardware=UNCONFIRMED (require IR-EVENT)", safe, off_rc);
        return off_rc == 0;
    };
    int last_sent_psensor = -1;
    int last_logged_force_psensor = -1;
    bool psensor_resync_needed = true;
    bool wear_fallback_warned = false;
    int64_t wear_wait_start_ms = 0;
    (void)vive_camera::monotonic_ms(wear_wait_start_ms);
    HorusNanRecoveryLadder nan_ladder;
    nan_ladder.reset_for_boot();
    {
        const int persisted_cycles = read_nan_cycle_counter(kNanCycleCounterPath);
        nan_ladder.restore_cycles(persisted_cycles, now_ns(CLOCK_BOOTTIME));
        if (persisted_cycles > 0) {
            LOGW("VIVE_HORUS_NAN_RECOVERY: restored cycles=%d/%d from %s after respawn",
                 nan_ladder.cycles(), HorusNanRecoveryLadder::kMaxCyclesPerBoot, kNanCycleCounterPath);
        }
    }
    bool nan_power_cycle_active = false;
    uint64_t last_tracking_off_done = g_camera_status.snapshot().tracking_off;
    bool camera_fault_reported = false;
    while (!g_st.quit.load(std::memory_order_acquire)) {
        int64_t control_now = 0;
        if (!vive_camera::monotonic_ms(control_now)) {
            panel_power = vive_camera::Power::Unknown;
            usleep(100000);
            continue;
        }
        auto* watch = g_camera_supervisor.shared;
        if (watch) {
            watch->control_ms.store(control_now);
            if (watch->failed.load(std::memory_order_acquire)) {
                g_st.horus_ready.store(false, std::memory_order_release);
                if (!camera_fault_reported) {
                    camera_fault_reported = true;
                    send_state_async(PT_ERROR);
                    LOGE("VIVE_CAMERA_FAILED: publication unavailable; supervisor owns reboot policy");
                }
                usleep(100000);
                continue;
            }
        }
        if (control_now >= next_power_poll_ms) {
            panel_power = read_panel_power();
            next_power_poll_ms = control_now + 1000;
            if (watch) {
                const bool awake = panel_power == vive_camera::Power::Awake;
                std::lock_guard<std::mutex> plk(g_st.pt_pub_mu);
                if (awake != static_cast<bool>(watch->awake.load())) {
                    watch->camera_epoch.fetch_add(1, std::memory_order_acq_rel);
                    if (awake) watch->awake_since_ms.store(control_now);
                }
                watch->awake.store(awake, std::memory_order_release);
                watch->power_known.store(panel_power != vive_camera::Power::Unknown, std::memory_order_release);
            }
        }
        if (!vive_camera::monotonic_ms(control_now)) {
            panel_power = vive_camera::Power::Unknown;
            if (watch) watch->awake.store(0, std::memory_order_release);
            usleep(100000);
            continue;
        }
        // Native init and camera commands share one vendor queue: do not start a
        // camera deadline while its command would still sit behind native init.
        if (g_camera_init.result() != 1) {
            if (g_camera_init.result() < 0 || control_now - init_requested_ms >= 60000) {
                if (watch) watch->transition_failed.store(1, std::memory_order_release);
            }
            usleep(50000);
            continue;
        }
        bool pt_running = g_st.pt_gate.running.load(std::memory_order_acquire);
        bool vcam_active = false;
        {
            std::lock_guard<std::mutex> vlk(g_st.vcam_mu);
            vcam_active = vcam_has_active_reader(g_st.vcam_shm, now_ns(CLOCK_MONOTONIC));
        }
        const bool want_ar = pt_running || vcam_active;
        const vive_camera::Power effective_power =
            nan_power_cycle_active ? vive_camera::Power::Asleep : panel_power;
        const auto cam_snap = g_camera_status.snapshot();
        const auto action = camera_sequence.step(effective_power, want_ar, cam_snap, control_now);
        // Layer 4 step 3: once Horus confirms AR+Tracking are cleanly stopped, exit the process
        // so init respawns vive_imu_bridge and pre_onload sanitizes /data/mapdata while
        // libhorusd.so is NOT resident. No SQLite/file access happens here (libhorusd is loaded).
        if (cam_snap.tracking_off > last_tracking_off_done &&
            !camera_sequence.tracking() &&
            !camera_sequence.ar() &&
            camera_sequence.pending() == vive_camera::Action::None) {
            last_tracking_off_done = cam_snap.tracking_off;
            if (nan_power_cycle_active) {
                nan_power_cycle_active = false;
                LOGW("VIVE_HORUS_NAN_RECOVERY: tracking stopped; exiting for init respawn + pre_onload sanitize (cycle=%d/%d)",
                     nan_ladder.cycles(), HorusNanRecoveryLadder::kMaxCyclesPerBoot);
                log_kmsg("<4>VIVE_HORUS_NAN_RECOVERY: exiting for respawn + pre_onload sanitize\n");
                g_st.pt_gate.running.store(false, std::memory_order_release);
                g_st.quit.store(true, std::memory_order_release);
                break;
            }
        }
        if (watch) {
            if (want_ar && !watch->rgb_wanted.load()) watch->demand_since_ms.store(control_now);
            watch->rgb_wanted.store(want_ar, std::memory_order_release);
            const bool running = camera_sequence.tracking();
            if (running != static_cast<bool>(watch->tracking_running.load())) {
                std::lock_guard<std::mutex> pose_lock(g_st.pose_processing_mu);
                if (running) {
                    g_st.processor.begin_tracking_session();
                    g_st.last_logged_6dof = g_st.session_lock_logged = false;
                    psensor_resync_needed = true;
                    log_kmsg("<6>VIVE_POSE_SESSION_BEGIN\n");
                    LOGI("VIVE_POSE_SESSION_BEGIN: previous_rejects=%llu",
                         (unsigned long long)g_st.processor.rejected_samples());
                }
                watch->tracking_running.store(running, std::memory_order_release);
            }
            std::lock_guard<std::mutex> plk(g_st.pt_pub_mu);
            if (camera_sequence.ar() != static_cast<bool>(watch->ar_running.load()))
                watch->camera_epoch.fetch_add(1, std::memory_order_acq_rel);
            watch->ar_running.store(camera_sequence.ar(), std::memory_order_release);
        }
        if (action != vive_camera::Action::None) {
            LOGI("VIVE_CAMERA_COMMAND: action=%d requested_only=1 track_done=%d ar_done=%d",
                 static_cast<int>(action), camera_sequence.tracking(), camera_sequence.ar());
            switch (action) {
                case vive_camera::Action::TrackingOn:
                    g_st.horus_ready.store(false, std::memory_order_release);
                    psensor_resync_needed = true;
                    p_set_power(1);
                    break;
                case vive_camera::Action::TrackingOff:
                    // Normal sleep/TrackingOff never clears maps (no WVR_SET_INFO_CLEAR_MAP).
                    g_st.horus_ready.store(false, std::memory_order_release);
                    if (manual_ir_submitted) { (void)submit_ir_off(); manual_ir_submitted = false; }
                    p_set_power(0);
                    break;
                case vive_camera::Action::ArOn:
                    if (p_set_info) {
                        std::vector<int> iv = {3, 1}; std::vector<long> lv; std::vector<float> fv;
                        p_set_info(107, iv, lv, fv);
                    }
                    p_put_cmd2(27, 1);
                    break;
                case vive_camera::Action::ArOff:
                    g_st.pt_ar_powered.store(false, std::memory_order_release);
                    p_put_cmd2(27, 0);
                    break;
                case vive_camera::Action::Failed:
                    if (watch) watch->transition_failed.store(1, std::memory_order_release);
                    send_state_async(PT_ERROR);
                    break;
                default: break;
            }
        }
        g_st.pt_ar_powered.store(camera_sequence.ar(), std::memory_order_release);
        if (effective_power != vive_camera::Power::Awake || !camera_sequence.tracking() ||
            action == vive_camera::Action::Failed) {
            usleep(50000);
            continue;
        }
        // Layer 1: Continuously mirror real HTC VIVE UCS148C1 wear sensor (type=34) into
        // WVR_SET_INFO_PSENSOR_STATUS (122 / PROPKEY 33), re-syncing on every TrackingOn.
        const int force_ps = prop_get_int("debug.vive.psensor_force", -1);
        if (force_ps != last_logged_force_psensor) {
            last_logged_force_psensor = force_ps;
            if (force_ps == 0 || force_ps == 1) {
                LOGW("VIVE_HORUS_PSENSOR_OVERRIDE: debug.vive.psensor_force=%d (diagnostic only)", force_ps);
            } else {
                LOGI("VIVE_HORUS_PSENSOR_OVERRIDE: cleared (live wear sensor active)");
            }
        }
        int target_ps = -1;
        const char* ps_source = "wear_sensor";
        if (force_ps == 0 || force_ps == 1) {
            target_ps = force_ps;
            ps_source = "debug_override";
        } else {
            const int ws = g_st.wear_sensor_state.load(std::memory_order_acquire);
            if (ws == 0 || ws == 1) {
                target_ps = ws;
            } else if (control_now - wear_wait_start_ms >= 15000) {
                target_ps = 1;
                ps_source = "timeout_fallback";
                if (!wear_fallback_warned) {
                    wear_fallback_warned = true;
                    LOGW("VIVE_HORUS_PSENSOR_FALLBACK: wear sensor unavailable after 15s, defaulting psensor=1");
                }
            }
        }
        if (target_ps != -1 && (target_ps != last_sent_psensor || psensor_resync_needed) &&
            p_set_info != nullptr &&
            g_st.horus_pose_count.load(std::memory_order_acquire) > 0) {
            std::vector<int> iv_ps = {target_ps};
            std::vector<long> lv;
            std::vector<float> fv;
            p_set_info(122, iv_ps, lv, fv);
            const bool first_sync = (last_sent_psensor == -1);
            last_sent_psensor = target_ps;
            psensor_resync_needed = false;
            LOGI("VIVE_HORUS_PSENSOR_SYNC: psensor=%d source=%s (122 -> PROPKEY 33)", target_ps, ps_source);
            if (first_sync) {
                char kmsg[160];
                snprintf(kmsg, sizeof(kmsg),
                         "<6>VIVE_HORUS_PSENSOR_SYNC: psensor=%d source=%s\n", target_ps, ps_source);
                log_kmsg(kmsg);
            }
        }
        // Layer 4: Bounded NaN recovery ladder on control thread (never inside 500 Hz pose callback).
        const bool nan_now = g_st.nan_fault_active.load(std::memory_order_acquire);
        const bool worn_effective = (target_ps != 0);
        const NanRecoveryAction rec_action =
            nan_ladder.evaluate(nan_now, camera_sequence.tracking(), worn_effective, now_ns(CLOCK_BOOTTIME));
        if (rec_action != NanRecoveryAction::kNone) {
            std::vector<int> iv_one = {1};
            std::vector<long> lv;
            std::vector<float> fv;
            if (rec_action == NanRecoveryAction::kRebuildMap && p_set_info) {
                p_set_info(175, iv_one, lv, fv); // WVR_SET_INFO_REBUILD_MAP
                LOGW("VIVE_HORUS_NAN_RECOVERY: action=REBUILD_MAP (175) cycle=%d", nan_ladder.cycles());
                log_kmsg("<4>VIVE_HORUS_NAN_RECOVERY: action=REBUILD_MAP (175)\n");
            } else if (rec_action == NanRecoveryAction::kResetTracker && p_set_info) {
                p_set_info(105, iv_one, lv, fv); // WVR_SET_INFO_RESET
                LOGW("VIVE_HORUS_NAN_RECOVERY: action=RESET_TRACKER (105) cycle=%d", nan_ladder.cycles());
                log_kmsg("<4>VIVE_HORUS_NAN_RECOVERY: action=RESET_TRACKER (105)\n");
            } else if (rec_action == NanRecoveryAction::kPowerCycleSanitize) {
                // Persist the per-boot cycle budget on tmpfs BEFORE the respawn so the new
                // process resumes the count (bounded at kMaxCyclesPerBoot respawns per boot).
                // If the counter cannot be persisted, skip the respawn (fail closed); the cycle is
                // already charged in-process, so the ladder still latches 3DoF after the cap.
                const bool persisted = write_nan_cycle_counter(kNanCycleCounterPath, nan_ladder.cycles());
                nan_power_cycle_active = persisted;
                LOGW("VIVE_HORUS_NAN_RECOVERY: action=POWER_CYCLE_SANITIZE suspect_map_id=%d cycle=%d persisted=%d",
                     g_st.nan_suspect_map_id.load(std::memory_order_relaxed), nan_ladder.cycles(),
                     persisted ? 1 : 0);
                log_kmsg("<4>VIVE_HORUS_NAN_RECOVERY: action=POWER_CYCLE_SANITIZE\n");
            } else if (rec_action == NanRecoveryAction::kLatched3DofOnly) {
                LOGE("VIVE_HORUS_NAN_RECOVERY: action=LATCHED_3DOF_ONLY (max %d cycles reached)",
                     HorusNanRecoveryLadder::kMaxCyclesPerBoot);
                log_kmsg("<3>VIVE_HORUS_NAN_RECOVERY: action=LATCHED_3DOF_ONLY\n");
            }
        }
        if (hand_post_init_sync.should_apply(
                p_set_info != nullptr,
                g_st.horus_hand_count.load(std::memory_order_acquire))) {
            std::vector<int> iv_one = {1};
            std::vector<int> iv_zero = {0};
            std::vector<long> lv;
            std::vector<float> fv;
            const bool hand_enabled =
                (p_set_hand_cb != nullptr) && (prop_get_int("persist.tracking.feature.hand", 0) != 0);
            bool trig_cal_sent = false;
            if (hand_enabled && horus_base && p_libprop_set) {
                void* hand_proxy = nullptr;
                memcpy(&hand_proxy, horus_base + 0x985948, sizeof(hand_proxy));
                if (hand_proxy) {
                    p_set_info(116, iv_one, lv, fv);  // HandTracking_PROPKEY_ENABLE_GESTURE=1
                    p_set_info(117, iv_zero, lv, fv); // HandTracking_PROPKEY_DISABLE_HAND=0
                    // Call LibPropProxy::setProp directly as well because wvr_set_info(116, 1)
                    // deduplicates against the pre-load boot call when hand_proxy was still NULL.
                    p_libprop_set(hand_proxy, 18ULL, 1ULL);
                    p_libprop_set(hand_proxy, 19ULL, 0ULL);
                    p_libprop_set(hand_proxy, 4ULL, 1ULL);
                    trig_cal_sent = true;
                }
            }
            const bool dispatched = !hand_enabled || trig_cal_sent;
            hand_post_init_sync.record_attempt(dispatched);
            if (dispatched) {
                LOGI("Applied post-init Horus hand sync (116=1, 117=0, hand_prop4=%d, attempts=%d)",
                     trig_cal_sent ? 1 : 0, hand_post_init_sync.attempts());
                log_kmsg("<6>VIVE_HORUS_HAND_POSTINIT: synced hand gesture enable\n");
            } else if (hand_post_init_sync.exhausted()) {
                LOGW("Post-init Horus hand PROPKEY 4 dispatch failed after %d attempts (base=%p sym=%p)",
                     hand_post_init_sync.attempts(), horus_base, reinterpret_cast<void*>(p_libprop_set));
                log_kmsg("<4>VIVE_HORUS_HAND_POSTINIT_WARN: hand_proxy unavailable\n");
            }
        }
        const int64_t ir_now = now_ns(CLOCK_BOOTTIME);
        if (ir_now >= next_ir_poll_ns) {
            next_ir_poll_ns = ir_now + 1000000000LL;
            chmod("/data/tracking_log", 0755);
            chmod("/data/tracking_log/debug.csv", 0644);
            if ((ir_poll_count % 5) == 0) {
                FILE* dfp = fopen("/data/tracking_log/debug.csv", "re");
                if (dfp) {
                    if (fseek(dfp, 0, SEEK_END) == 0) {
                        long sz = ftell(dfp);
                        if (sz > 0) {
                            long off = (sz > 2048) ? (sz - 2048) : 0;
                            if (fseek(dfp, off, SEEK_SET) == 0) {
                                char line[2048] = {};
                                char last[2048] = {};
                                while (fgets(line, sizeof(line), dfp)) {
                                    if (line[0] && strchr(line, '\n')) memcpy(last, line, sizeof(last));
                                }
                                if (last[0]) {
                                    const char* cols[120] = {};
                                    int nc = 0;
                                    char* p = last;
                                    cols[nc++] = p;
                                    while (*p && nc < 120) {
                                        if (*p == ',') { *p = '\0'; cols[nc++] = p + 1; }
                                        else if (*p == '\n' || *p == '\r') { *p = '\0'; break; }
                                        ++p;
                                    }
                                    if (nc >= 116) {
                                        LOGI("VIVE_LAMBDA_CSV: id=%s cv=(%s,%s,%s) imu=(%s,%s,%s) st=%s map=%s g=(%s,%s,%s) gb=(%s,%s,%s) ab=(%s,%s,%s)",
                                             cols[0], cols[17], cols[18], cols[19], cols[27], cols[28], cols[29],
                                             cols[89], cols[91], cols[106], cols[107], cols[108],
                                             cols[109], cols[110], cols[111], cols[112], cols[113], cols[114]);
                                    }
                                }
                            }
                        }
                    }
                    fclose(dfp);
                }
            }
            HandIrContext c{};
            int result = -1, cached_mode = -1, psensor = -1, camera_enabled = 0;
            void* ctrl = nullptr;
            if (horus_base) {
                ctrl = __atomic_load_n(reinterpret_cast<void* const*>(horus_base + 0x9858b8), __ATOMIC_ACQUIRE);
                result = __atomic_load_n(reinterpret_cast<const int*>(horus_base + 0x986ec8), __ATOMIC_ACQUIRE);
                cached_mode = __atomic_load_n(reinterpret_cast<const int*>(horus_base + 0x9858c4), __ATOMIC_ACQUIRE);
                c.pl = __atomic_load_n(reinterpret_cast<const int*>(horus_base + 0x986ed0), __ATOMIC_ACQUIRE);
                c.rs = __atomic_load_n(reinterpret_cast<const int*>(horus_base + 0x986ea0), __ATOMIC_ACQUIRE);
                c.same = __atomic_load_n(horus_base + 0x986ea8, __ATOMIC_ACQUIRE);
                c.ht = __atomic_load_n(horus_base + 0x986ed4, __ATOMIC_ACQUIRE);
                c.ll = __atomic_load_n(horus_base + 0x9858c0, __ATOMIC_ACQUIRE);
                psensor = __atomic_load_n(horus_base + 0x986f28, __ATOMIC_ACQUIRE);
                camera_enabled = __atomic_load_n(horus_base + 0x7e2580, __ATOMIC_ACQUIRE) & 1;
            }
            if (ctrl && p_ir_status && p_scene_power && p_hand_power && p_linecount) {
                c.eye_status = p_ir_status(ctrl);
                c.scene_power = p_scene_power(ctrl);
                c.hand_power = p_hand_power(ctrl);
                c.linecount = p_linecount(ctrl);
            }
            if (p_concierge && p_camera_fps) {
                if (void* concierge = p_concierge()) c.fps = p_camera_fps(concierge);
            }
            char sku[PROP_VALUE_MAX] = {};
            (void)__system_property_get("debug.thermal.skuid", sku);
            const int eye_fd = open("/mnt/vendor/mfg/eye_protect.txt", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            char eye_char = 0;
            const bool eye_file_ok = eye_fd >= 0 && read(eye_fd, &eye_char, 1) == 1 && eye_char == '1';
            if (eye_fd >= 0) close(eye_fd);
            const bool hand_ir_enabled = property_is_one("persist.horusd.enableHandIR");
            const bool eye_safe_enabled = property_is_one("persist.ir.eye_safe.enable");
            const bool ir_debug_enabled = property_is_one("persist.ir.debug_enable");
            const bool policy_ok = verified_ir && hand_ir_enabled &&
                eye_safe_enabled && ir_debug_enabled &&
                strcmp(sku, "00059802") == 0 && eye_file_ok;
            const HandIrPlan plan = make_hand_ir_plan(c);
            if (result != previous_ir_result || cached_mode != previous_ir_cache) {
                ++ir_vendor_epoch;
                previous_ir_result = result;
                previous_ir_cache = cached_mode;
            }
            const bool eligible = policy_ok && p_ir_safety && p_ir_pattern && p_ir_duty &&
                p_set_hand_cb && property_is_one("persist.tracking.feature.hand") &&
                hand_post_init_sync.applied() && camera_enabled && result == 300 && cached_mode == 0 && plan.valid();
            if (eligible != previous_ir_eligible) {
                ++ir_vendor_epoch;
                previous_ir_eligible = eligible;
            }
            if (manual_ir_submitted && !eligible) {
                if (result == 200) {
                    // The native callback now owns ControlIR; do not race its valid pattern with OFF.
                    manual_ir_submitted = false;
                    LOGI("VIVE_HORUS_IR_HANDOFF: result=200 vendor-managed");
                } else if (ir_off_attempts < 3) {
                    ++ir_off_attempts;
                    if (submit_ir_off()) manual_ir_submitted = false; // OFF dispatched, not confirmed applied.
                }
            }
            if ((ir_poll_count++ % 5) == 0) {
                LOGI("VIVE_HORUS_IR_GATES: identity=%d hand_ir=%d eye_safe=%d ir_debug=%d sku_ok=%d file=%d low_light=%d hand_mode=%d result=%d manual_result_ok=%d owner=%s",
                     verified_ir, hand_ir_enabled, eye_safe_enabled, ir_debug_enabled,
                     strcmp(sku, "00059802") == 0, eye_file_ok, c.ll, c.ht, result,
                     result == 300, result == 200 ? "vendor" : "manual-gated");
                LOGI("VIVE_HORUS_IR_STATE: policy=%d eye=%d file=%d sku=%s PL=%d RS=%d SAME=%d HT=%d LL=%d fps=%d power=%d/%d line=%d res=%d cache=%d psensor=%d camera=%d plan=%d attempts=%d ack=IR-EVENT+IR-DEBUG",
                     policy_ok, c.eye_status, eye_file_ok, sku, c.pl, c.rs, c.same, c.ht, c.ll, c.fps,
                     c.scene_power, c.hand_power, c.linecount, result, cached_mode, psensor, camera_enabled,
                     plan.mode, hand_ir_dispatch.attempts());
            }
            // Result 200 remains vendor-managed; never spoof SLAM result, psensor or its pattern cache.
            // At 300 wait for a pending vendor default-pattern reset before submitting our hand plan.
            if (eligible &&
                hand_ir_dispatch.should_submit(plan, ir_vendor_epoch, ir_now)) {
                char bytes[10] = {};
                memcpy(bytes, plan.bytes, plan.size);
                const bool safe = p_ir_safety(bytes, plan.size, plan.linecount, plan.fps_arg) == 1;
                // Both CVM returns are dispatch-only: libir may still reject, or SSC may not apply.
                const int duty_rc = safe ? p_ir_duty(plan.linecount) : -1;
                const int pattern_rc = safe && duty_rc == 0 ? p_ir_pattern(bytes, plan.size) : -1;
                if (pattern_rc == 0) {
                    manual_ir_submitted = true;
                    last_ir_linecount = plan.linecount;
                    last_ir_fps_arg = plan.fps_arg;
                    ir_off_attempts = 0;
                }
                hand_ir_dispatch.record(plan, ir_vendor_epoch, ir_now,
                                        safe && duty_rc == 0 && pattern_rc == 0);
                LOGI("VIVE_HORUS_IR_DISPATCH: mode=%d len=%u bytes=%02x,%02x,%02x,%02x,%02x,%02x,%02x,%02x,%02x,%02x line=%d fps_arg=%d safety=%d duty_rc=%d pattern_rc=%d attempts=%d hardware=UNCONFIRMED (require IR-EVENT 0x401 and IR-DEBUG)",
                     plan.mode, plan.size, plan.bytes[0], plan.bytes[1], plan.bytes[2], plan.bytes[3],
                     plan.bytes[4], plan.bytes[5], plan.bytes[6], plan.bytes[7], plan.bytes[8], plan.bytes[9],
                     plan.linecount, plan.fps_arg, safe, duty_rc, pattern_rc, hand_ir_dispatch.attempts());
            }
        }
        if (!pt_running) {
            std::lock_guard<std::mutex> plk(g_st.pt_pub_mu);
            if (!g_st.pt_gate.running.load(std::memory_order_acquire) &&
                g_st.pt_state.load(std::memory_order_acquire) == PT_STOPPING) {
                g_st.pt_first_frame.store(false, std::memory_order_release);
                send_state_async(PT_READY);
                LOGI("Muted Horus AR passthrough publication (PT_READY)");
            }
        }
        usleep(50000);
    }
    if (manual_ir_submitted) (void)submit_ir_off();
    if (camera_sequence.tracking()) {
        // No CLEAR_MAP and no general.db/map mutation while libhorusd.so is resident; the next
        // start's pre_onload guard validates /data/mapdata with Horus unloaded.
        if (camera_sequence.ar()) {
            p_put_cmd2(27, 0);
            usleep(200000);
        }
        p_set_power(0);
        usleep(500000);
    }
    p_set_status_cb(nullptr);
    p_set_pose_cb(nullptr);
    if (p_set_hand_cb) p_set_hand_cb(nullptr);
    if (p_set_image_cb) p_set_image_cb(nullptr);
}

static void on_sig(int) {
    g_st.pt_gate.running.store(false, std::memory_order_release);
    g_st.quit.store(true, std::memory_order_release);
}

int main(int argc, char** argv) {
    const int supervisor_mode = vive_camera::supervisor_entry(argc, argv);
    if (supervisor_mode >= 0) return supervisor_mode;
    // When launched by init with an SELinux domain transition (init -> su), the kernel sets
    // AT_SECURE=1 and Bionic linker64 strips LD_LIBRARY_PATH, preventing libhorusd.so from
    // resolving transitive VNDK-30 libraries (/apex/com.android.vndk.v30/lib64). Re-execing
    // self once within the same su domain clears AT_SECURE while preserving PID for init.
    if (argc > 0 && argv && getauxval(AT_SECURE) != 0 && !getenv("VIVE_HORUS_REEXEC")) {
        char self_path[512] = {};
        ssize_t n = readlink("/proc/self/exe", self_path, sizeof(self_path) - 1);
        if (n > 0) {
            self_path[n] = '\0';
            setenv("LD_LIBRARY_PATH", "/vendor/lib64:/system/lib64:/apex/com.android.vndk.v30/lib64", 1);
            if (access("/vendor/lib64/libhandtracking.so", R_OK) == 0) {
                setenv("LD_PRELOAD", "/vendor/lib64/libhandtracking.so", 1);
            }
            setenv("VIVE_HORUS_REEXEC", "1", 1);
            execv(self_path, argv);
        }
    }

    // Scrub LD_PRELOAD after the dynamic linker has mapped libhandtracking.so into this
    // process so short-lived helper children (1 Hz dumpsys power, qrtr-lookup) do not inherit
    // it and trigger Qualcomm FastRPC/ION teardown hard-locks on exit.
    unsetenv("LD_PRELOAD");

    setvbuf(stderr, nullptr, _IONBF, 0);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    // Default to observation until the stock lifecycle and RAM admission gates pass.
    const bool recovery_armed = property_is_one("debug.vive.camera_recovery_reboot");
    if (!g_camera_supervisor.start("/data/vendor/vive_camera_stability", recovery_armed)) {
        LOGE("Camera stability supervisor could not start");
        return 7;
    }
    LOGI("VIVE_CAMERA_SUPERVISOR: armed=%d durable_allowance=required", recovery_armed);

    // 1. Initialize /dev/vive_head_pose shared memory immediately.
    int shm_fd = open(VIVE_POSE_SHM_PATH, O_RDWR | O_CREAT, 0644);
    if (shm_fd < 0) { LOGE("open %s failed: %s", VIVE_POSE_SHM_PATH, strerror(errno)); return 1; }
    fchmod(shm_fd, 0644);
    static const char kShmCtx[] = "u:object_r:simulated_dev_xr_config_file:s0";
    (void)fsetxattr(shm_fd, "security.selinux", kShmCtx, sizeof(kShmCtx), 0);
    if (ftruncate(shm_fd, 4096) != 0) { LOGE("ftruncate failed: %s", strerror(errno)); return 1; }
    auto* shm = static_cast<ViveHeadPoseShm*>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0));
    if (shm == MAP_FAILED) { LOGE("mmap failed: %s", strerror(errno)); return 1; }

    uint64_t gen = static_cast<uint64_t>(now_ns(CLOCK_BOOTTIME));
    if (gen == 0) gen = 1;
    memset(shm, 0, sizeof(*shm));
    shm->magic = VIVE_POSE_MAGIC;
    shm->version = VIVE_POSE_VERSION;
    shm->generation = gen;
    shm->clock_domain = VIVE_CLOCK_BOOTTIME;
    shm->qw = 1.0f;
    shm->seq.store(0, std::memory_order_release);
    g_st.shm = shm;
    g_st.shm_gen = gen;

    // 1a. Initialize /dev/vive_hand_pose shared memory for OpenPX hand joints & gestures clients.
    int hfd = open(kHandPoseShmPath, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (hfd >= 0) {
        (void)fchmod(hfd, 0644);
        (void)fsetxattr(hfd, "security.selinux", kShmCtx, sizeof(kShmCtx), 0);
        if (ftruncate(hfd, 8192) == 0) {
            void* hm = mmap(nullptr, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, hfd, 0);
            if (hm != MAP_FAILED) {
                auto* hshm = static_cast<ViveHandPoseShm*>(hm);
                init_hand_pose_shm(hshm);
                hshm->generation = gen;
                g_st.hand_shm_fd = hfd;
                g_st.hand_shm = hshm;
                g_st.hand_shm_gen = gen;
                LOGI("Initialized hand tracking SHM %s (%zu bytes)", kHandPoseShmPath, sizeof(ViveHandPoseShm));
            } else {
                close(hfd);
            }
        } else {
            close(hfd);
        }
    } else {
        LOGW("Could not create %s: %s (hand tracking SHM disabled)", kHandPoseShmPath, strerror(errno));
    }

    // 1b. Initialize /data/vendor/camera/aosp_vcam.shm for zero-conflict Camera2 HAL3 reader.
    (void)mkdir("/data/vendor/camera", 0770);
    (void)chown("/data/vendor/camera", 1047, 1006); // cameraserver:camera
    static const char kVcamCtx[] = "u:object_r:vendor_camera_data_file:s0";
    (void)setxattr("/data/vendor/camera", "security.selinux", kVcamCtx, sizeof(kVcamCtx), 0);
    int vfd = open(kVcamShmPath, O_RDWR | O_CREAT | O_CLOEXEC, 0660);
    if (vfd >= 0) {
        (void)fchown(vfd, 1047, 1006);
        (void)fchmod(vfd, 0660);
        (void)fsetxattr(vfd, "security.selinux", kVcamCtx, sizeof(kVcamCtx), 0);
        if (ftruncate(vfd, static_cast<off_t>(sizeof(VcamShm))) == 0) {
            void* vm = mmap(nullptr, sizeof(VcamShm), PROT_READ | PROT_WRITE, MAP_SHARED, vfd, 0);
            if (vm != MAP_FAILED) {
                g_st.vcam_shm_fd = vfd;
                g_st.vcam_shm = static_cast<VcamShm*>(vm);
                init_vcam_shm(g_st.vcam_shm);
                LOGI("Initialized virtual camera SHM %s (%zu bytes)", kVcamShmPath, sizeof(VcamShm));
            } else {
                close(vfd);
            }
        } else {
            close(vfd);
        }
    } else {
        LOGW("Could not create %s: %s (virtual camera disabled)", kVcamShmPath, strerror(errno));
    }

    // 2. Initialize Binder + Passthrough AHardwareBuffer pool immediately so CPM never blocks.
    if (!g_b.init()) return 2;
    g_b.setThreadPoolMaxThreadCount(4);
    g_b.startThreadPool();

    g_st.ashmem_fd = open("/dev/ashmem", O_RDWR | O_CLOEXEC);
    if (g_st.ashmem_fd < 0) { LOGE("open /dev/ashmem failed"); return 3; }
    if (ioctl(g_st.ashmem_fd, AOSP_ASHMEM_SET_NAME, "aosp_pt_frames") != 0 ||
        ioctl(g_st.ashmem_fd, AOSP_ASHMEM_SET_SIZE, (size_t)4096) != 0) {
        LOGE("ashmem ioctl failed");
        return 3;
    }
    g_st.ashmem_ptr = static_cast<uint8_t*>(
        mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, g_st.ashmem_fd, 0));
    if (g_st.ashmem_ptr == MAP_FAILED) { LOGE("mmap ashmem failed"); return 4; }
    g_st.pool.init_ids();
    PassthroughPool::init_ashmem_channel(g_st.ashmem_ptr);

    for (int i = 0; i < kNumBuffers; i++) {
        AHardwareBuffer_Desc d{};
        d.width = kPtWidth;
        d.height = kPtHeight;
        d.layers = 1;
        d.format = AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM;
        d.usage = AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE | AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN;
        if (g_b.AHB_allocate(&d, &g_st.slots[i].ahb) != 0 || !g_st.slots[i].ahb) {
            LOGE("AHardwareBuffer_allocate(%d) failed", i);
            return 5;
        }
        g_b.AHB_describe(g_st.slots[i].ahb, &g_st.slots[i].desc);
        g_st.slots[i].nh = g_b.AHB_getNativeHandle(g_st.slots[i].ahb);
        g_st.slots[i].id = g_st.pool.slot_ids[i];
        void* p = nullptr;
        if (g_b.AHB_lock(g_st.slots[i].ahb, AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN, -1, nullptr, &p) == 0 && p) {
            memset(p, 0x00, static_cast<size_t>(g_st.slots[i].desc.stride) * g_st.slots[i].desc.height * 4);
            (void)g_b.AHB_unlock(g_st.slots[i].ahb, nullptr);
        }
    }

    std::thread notify_thr(state_notify_worker_loop);
    std::thread pt_thr(pt_worker_loop);
    std::thread wear_thr(wear_sensor_loop);
    std::thread slpi_thr(slpi_3dof_fallback_loop);
    std::thread horus_thr(horus_engine_loop);

    g_st.token_cls = g_b.Class_define("aosp.passthrough.Token", noop_create, token_destroy, token_transact);
    g_st.listener_cls = g_b.Class_define("android.gui.IPassthroughCameraStateListener", noop_create, noop_destroy, token_transact);
    AIBinder_Class* cls = g_b.Class_define("android.gui.ICPMPassthroughProvider", noop_create, noop_destroy, provider_transact);
    AIBinder* svc = g_b.newBinder(cls, &g_st);
    binder_status_t st = g_b.addService(svc, "android.gui.ICPMPassthroughProvider");
    LOGI("AServiceManager_addService(android.gui.ICPMPassthroughProvider) -> %d", st);
    if (st != 0) return 6;
    log_kmsg("<6>AOSP_PT_READY: registered android.gui.ICPMPassthroughProvider (Horus 6DoF unified daemon)\n");

    bool supervisor_lost = false;
    while (!g_st.quit.load(std::memory_order_acquire)) {
        if (!supervisor_lost && !g_camera_supervisor.alive()) {
            supervisor_lost = true;
            g_camera_supervisor.shared->failed.store(1, std::memory_order_release);
            LOGE("VIVE_CAMERA_SUPERVISOR_EXITED: no new camera work permitted");
        }
        usleep(100000);
    }

    g_camera_supervisor.stop();
    g_st.notify_cv.notify_all();
    g_st.pt_stage_cv.notify_all();
    horus_thr.join();
    slpi_thr.join();
    wear_thr.join();
    pt_thr.join();
    notify_thr.join();

    {
        // Nullify g_st.shm under shm_mu before munmap so no already-entered vendor callback
        // can dereference unmapped shared memory, then terminate via _exit(0) so detached
        // libhorusd.so threads never race with static C++ destructors during teardown.
        std::lock_guard<std::mutex> lk(g_st.shm_mu);
        if (g_st.shm) {
            uint64_t s0 = g_st.shm->seq.load(std::memory_order_relaxed);
            g_st.shm->seq.store(s0 + 1, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            g_st.shm->flags &= ~(VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_6DOF_VALID);
            g_st.shm->seq.store(s0 + 2, std::memory_order_release);
            g_st.shm = nullptr;
        }
    }
    ViveHandPoseShm* hand_to_unmap = nullptr;
    {
        std::lock_guard<std::mutex> hlk(g_st.hand_mu);
        if (g_st.hand_shm) {
            uint64_t s0 = g_st.hand_shm->seq.load(std::memory_order_relaxed);
            g_st.hand_shm->seq.store(s0 + 1, std::memory_order_relaxed);
            std::atomic_thread_fence(std::memory_order_seq_cst);
            g_st.hand_shm->flags &= ~kHandFlagActive;
            g_st.hand_shm->seq.store(s0 + 2, std::memory_order_release);
            hand_to_unmap = g_st.hand_shm;
            g_st.hand_shm = nullptr;
        }
    }
    if (hand_to_unmap) {
        munmap(hand_to_unmap, 8192);
    }
    if (g_st.hand_shm_fd >= 0) {
        close(g_st.hand_shm_fd);
        g_st.hand_shm_fd = -1;
    }
    VcamShm* vcam_to_unmap = nullptr;
    {
        std::lock_guard<std::mutex> vlk(g_st.vcam_mu);
        vcam_to_unmap = g_st.vcam_shm;
        g_st.vcam_shm = nullptr;
    }
    if (vcam_to_unmap) {
        munmap(vcam_to_unmap, sizeof(VcamShm));
    }
    if (g_st.vcam_shm_fd >= 0) {
        close(g_st.vcam_shm_fd);
        g_st.vcam_shm_fd = -1;
    }
    munmap(shm, 4096);
    close(shm_fd);
    _exit(0);
}
