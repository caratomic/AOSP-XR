#include "vive_head_pose_shm.h"

#ifdef VIVE_HOST_TEST
#define LOGI(...) do {} while (0)
#define LOGW(...) do {} while (0)
#define PROP_VALUE_MAX 92
static inline int __system_property_get(const char* name, char* value) {
    const char* env = getenv(name);
    if (!env) { value[0] = '\0'; return 0; }
    size_t n = strlen(env);
    if (n >= PROP_VALUE_MAX) n = PROP_VALUE_MAX - 1;
    memcpy(value, env, n);
    value[n] = '\0';
    return (int)n;
}
#else
#include <android/log.h>
#include <sys/system_properties.h>
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "ViveOpxHeadTrack", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "ViveOpxHeadTrack", __VA_ARGS__)
#endif

#include <cmath>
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

struct Opx_InterfaceIdentifier_t {
    uint16_t namespace_id;
    uint16_t interface_id;
};

struct Opx_Client {
    Opx_InterfaceIdentifier_t interface_id;
    uint32_t major_interface_version;
    uint32_t minor_interface_version;
};

struct Opx_Uuid {
    uint8_t data[16];
};

struct Opx_Pose {
    float rotation[3];    // Rodrigues axis-angle vector (radians)
    float translation[3]; // meters
};

struct Opx_TrackedPose {
    Opx_Uuid frame;                  // +0..+15
    Opx_Pose pose;                   // +16..+39
    uint8_t  tracking_mode;          // +40 (0 = NOT_TRACKING, 1 = ROTATION, 2 = RIGID)
    uint8_t  failure_reason;         // +41 (0 = NONE, 1 = UNAVAILABLE/INCOHERENT, 2 = STALE/OUT_OF_HORIZON)
    uint8_t  moving_platform_status; // +42 (0)
    uint8_t  pad[5];                 // +43..+47
    int64_t  timestamp;              // +48..+55 (measured or bounded-predicted sample time; never arbitrary ts)
};

static_assert(sizeof(Opx_Client) == 12, "Opx_Client size mismatch");
static_assert(sizeof(Opx_Pose) == 24, "Opx_Pose size mismatch");
static_assert(sizeof(Opx_TrackedPose) == 56, "Opx_TrackedPose size mismatch");

struct Opx_HeadTracking {
    Opx_Client client; // +0..+11 (+4 pad = 16)
    int32_t (*getPoseAtTimestamp)(Opx_HeadTracking*, int64_t, Opx_TrackedPose*, float*);
    int32_t (*getPoseAtTimestampWithLatencyInfo)(Opx_HeadTracking*, int64_t, Opx_TrackedPose*, float*, void*);
};

static_assert(sizeof(Opx_HeadTracking) == 32, "Opx_HeadTracking size mismatch");

static constexpr int64_t kMaxSampleAgeNs       = 250000000LL; // 250 ms staleness limit
static constexpr int64_t kMaxFutureSlackNs     =  50000000LL; //  50 ms clock jitter slack
static constexpr int64_t kMaxPredictionHorizNs =  45000000LL; //  45 ms documented single-owner prediction horizon
static constexpr int64_t kMaxRequestSkewNs     = 250000000LL; // 250 ms max |ts - sample_ts|
static constexpr float   kMaxValidPosMeters    =       50.0f; // 50 m sanity bound per axis

static int64_t read_clock_ns(clockid_t clk) {
    struct timespec ts{};
    if (clock_gettime(clk, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static const char* head_shm_path() {
#ifdef VIVE_HOST_TEST
    const char* env = getenv("VIVE_HEAD_SHM_PATH");
    if (env && env[0]) return env;
#endif
    return VIVE_POSE_SHM_PATH;
}

static inline bool is_valid_quat(float x, float y, float z, float w) {
    if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z) || !std::isfinite(w)) return false;
    float n2 = x * x + y * y + z * z + w * w;
    return std::isfinite(n2) && n2 >= 0.9025f && n2 <= 1.1025f; // norm in [0.95, 1.05]
}

static inline bool is_finite_vec3(float x, float y, float z) {
    return std::isfinite(x) && std::isfinite(y) && std::isfinite(z);
}

static inline bool is_bounded_pos(float x, float y, float z) {
    return is_finite_vec3(x, y, z) &&
           fabsf(x) <= kMaxValidPosMeters &&
           fabsf(y) <= kMaxValidPosMeters &&
           fabsf(z) <= kMaxValidPosMeters;
}

struct HeadSnapshot {
    uint64_t generation = 0;
    int64_t  boot_ns = 0;
    int64_t  mono_ns = 0;
    uint64_t hw_ts_ns = 0;
    float    qx = 0, qy = 0, qz = 0, qw = 1;
    float    gx = 0, gy = 0, gz = 0;
    float    px = 0, py = 0, pz = 0;
    uint32_t sample_count = 0;
    uint32_t flags = 0;
    uint32_t clock_domain = 0;
};

struct ViveHeadTrackingClient {
    Opx_HeadTracking base;
    int shm_fd = -1;
    const ViveHeadPoseShm* shm = nullptr;
    uint64_t last_generation = 0;
    uint32_t call_count = 0;
    int cached_mode_override = -1; // -1 = auto (RIGID if 6DoF valid else ROTATION), 0/1/2 = explicit override
    int cached_invert = 0;

    void close_shm() {
        if (shm) {
            munmap((void*)shm, 4096);
            shm = nullptr;
        }
        if (shm_fd >= 0) {
            close(shm_fd);
            shm_fd = -1;
        }
    }

    void try_open_shm() {
        if (shm) return;
        const char* path = head_shm_path();
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return;
        struct stat st{};
        if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(ViveHeadPoseShm)) {
            close(fd);
            return;
        }
        void* p = mmap(nullptr, 4096, PROT_READ, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) {
            close(fd);
            return;
        }
        shm_fd = fd;
        shm = (const ViveHeadPoseShm*)p;
        LOGI("Mapped %s successfully (size=%lld)", path, (long long)st.st_size);
    }

    bool read_coherent_snapshot(HeadSnapshot& out) {
        if (!shm) return false;
        if (shm->magic != VIVE_POSE_MAGIC || shm->version != VIVE_POSE_VERSION) return false;

        for (int tries = 0; tries < 64; tries++) {
            uint64_t s1 = shm->seq.load(std::memory_order_acquire);
            if (s1 == 0 || (s1 & 1ULL)) {
                if (tries >= 8 && tries < 48) sched_yield();
                else if (tries >= 48) usleep(50);
                continue;
            }
            HeadSnapshot snap{};
            snap.generation   = shm->generation;
            snap.boot_ns      = shm->boot_ns;
            snap.mono_ns      = shm->mono_ns;
            snap.hw_ts_ns     = shm->hw_ts_ns;
            snap.qx           = shm->qx;
            snap.qy           = shm->qy;
            snap.qz           = shm->qz;
            snap.qw           = shm->qw;
            snap.gx           = shm->gx;
            snap.gy           = shm->gy;
            snap.gz           = shm->gz;
            snap.px           = shm->px;
            snap.py           = shm->py;
            snap.pz           = shm->pz;
            snap.sample_count = shm->sample_count;
            snap.flags        = shm->flags;
            snap.clock_domain = shm->clock_domain;
            std::atomic_thread_fence(std::memory_order_acquire);
            uint64_t s2 = shm->seq.load(std::memory_order_acquire);
            if (s1 == s2) {
                out = snap;
                return true;
            }
            if (tries >= 8 && tries < 48) sched_yield();
            else if (tries >= 48) usleep(50);
        }
        return false;
    }

    bool is_healthy() {
        if (!shm) try_open_shm();
        HeadSnapshot snap{};
        if (!read_coherent_snapshot(snap)) return false;
        const uint32_t req_flags = VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT;
        if ((snap.flags & req_flags) != req_flags || snap.sample_count == 0 || snap.generation == 0) {
            return false;
        }
        if (!is_valid_quat(snap.qx, snap.qy, snap.qz, snap.qw) ||
            !is_finite_vec3(snap.gx, snap.gy, snap.gz) ||
            !is_finite_vec3(snap.px, snap.py, snap.pz)) {
            return false;
        }
        int64_t now_b = read_clock_ns(CLOCK_BOOTTIME);
        if (snap.boot_ns <= 0) return false;
        int64_t age_b = now_b - snap.boot_ns;
        return age_b >= -kMaxFutureSlackNs && age_b <= kMaxSampleAgeNs;
    }

    int32_t getPose(int64_t ts, Opx_TrackedPose* out_pose) {
        if (!out_pose) return 1;
        static const uint8_t kFrameUuid[16] = {
            0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,
            0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16
        };

        // Fail-closed default: NOT_TRACKING until every admission check passes.
        memset(out_pose, 0, sizeof(*out_pose));
        memcpy(out_pose->frame.data, kFrameUuid, 16);
        out_pose->tracking_mode = 0;          // NOT_TRACKING
        out_pose->failure_reason = 1;         // UNAVAILABLE / INCOHERENT
        out_pose->moving_platform_status = 0;
        out_pose->timestamp = 0;              // never echo arbitrary ts on failure

        // Runtime mode switch: default -1 (auto: RIGID when 6DoF valid, ROTATION when 3DoF-only).
        if ((call_count % 60) == 0) {
            char v[PROP_VALUE_MAX] = {};
            if (__system_property_get("debug.vive.imu_mode", v) > 0 && v[0] != '\0') {
                if (v[0] == '2') cached_mode_override = 2;
                else if (v[0] == '1') cached_mode_override = 1;
                else if (v[0] == '0') cached_mode_override = 0;
                else cached_mode_override = -1;
            } else {
                cached_mode_override = -1;
            }

            char inv[PROP_VALUE_MAX] = {};
            if (__system_property_get("debug.vive.imu_invert", inv) > 0 && inv[0] == '1') cached_invert = 1;
            else cached_invert = 0;
        }

        if (!shm && (call_count % 30) == 0) try_open_shm();
        call_count++;

        HeadSnapshot snap{};
        if (!read_coherent_snapshot(snap)) {
            return 0; // NOT_TRACKING, failure_reason=1, timestamp=0
        }

        // Admission: producer must have initialized gravity attitude and be actively streaming.
        const uint32_t req_flags = VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT;
        if ((snap.flags & req_flags) != req_flags || snap.sample_count == 0 || snap.generation == 0) {
            out_pose->timestamp = (snap.boot_ns > 0) ? snap.boot_ns : 0;
            return 0; // NOT_TRACKING, failure_reason=1
        }

        // Admission: finite, normalized quaternion and finite kinematics.
        if (!is_valid_quat(snap.qx, snap.qy, snap.qz, snap.qw) ||
            !is_finite_vec3(snap.gx, snap.gy, snap.gz) ||
            !is_finite_vec3(snap.px, snap.py, snap.pz)) {
            out_pose->timestamp = (snap.boot_ns > 0) ? snap.boot_ns : 0;
            return 0; // NOT_TRACKING, failure_reason=1
        }

        // Track producer restarts via generation.
        if (last_generation != 0 && snap.generation != last_generation) {
            LOGW("Pose producer generation changed %llu -> %llu",
                 (unsigned long long)last_generation, (unsigned long long)snap.generation);
        }
        last_generation = snap.generation;

        // Admission: explicit wall-clock sample freshness check (CLOCK_BOOTTIME primary).
        int64_t now_boot = read_clock_ns(CLOCK_BOOTTIME);
        int64_t now_mono = read_clock_ns(CLOCK_MONOTONIC);
        if (snap.boot_ns <= 0 || snap.mono_ns <= 0) {
            return 0; // NOT_TRACKING, failure_reason=1
        }
        int64_t age_boot = now_boot - snap.boot_ns;
        int64_t age_mono = now_mono - snap.mono_ns;
        if (age_boot < -kMaxFutureSlackNs || age_boot > kMaxSampleAgeNs ||
            age_mono < -kMaxFutureSlackNs || age_mono > kMaxSampleAgeNs) {
            out_pose->failure_reason = 2; // STALE
            out_pose->timestamp = snap.boot_ns; // report measured sample time, NOT requested ts
            return 0;
        }

        // Explicit clock domain matching for evaluation timestamp ts.
        int64_t sample_ts = snap.boot_ns;
        int64_t clock_sep = llabs(now_boot - now_mono);
        if (clock_sep > kMaxRequestSkewNs &&
            llabs(ts - now_mono) <= kMaxRequestSkewNs &&
            llabs(ts - now_boot) > kMaxRequestSkewNs) {
            sample_ts = snap.mono_ns;
        }

        int64_t dt_ns = ts - sample_ts;
        if (llabs(dt_ns) > kMaxRequestSkewNs) {
            out_pose->failure_reason = 2; // OUT_OF_HORIZON / STALE
            out_pose->timestamp = sample_ts;
            return 0;
        }

        // Normalize quaternion before prediction.
        float qx = snap.qx, qy = snap.qy, qz = snap.qz, qw = snap.qw;
        float qn = sqrtf(qx * qx + qy * qy + qz * qz + qw * qw);
        qx /= qn; qy /= qn; qz /= qn; qw /= qn;

        // Single-owner bounded forward gyro prediction: [0, kMaxPredictionHorizNs (45ms)].
        int64_t applied_pred_ns = 0;
        if (dt_ns > 0 &&
            std::isfinite(snap.gx) && std::isfinite(snap.gy) && std::isfinite(snap.gz) &&
            fabsf(snap.gx) <= 50.0f && fabsf(snap.gy) <= 50.0f && fabsf(snap.gz) <= 50.0f) {
            applied_pred_ns = (dt_ns > kMaxPredictionHorizNs) ? kMaxPredictionHorizNs : dt_ns;
            float dt = (float)applied_pred_ns * 1e-9f;
            float dx = 0.5f * snap.gx * dt;
            float dy = 0.5f * snap.gy * dt;
            float dz = 0.5f * snap.gz * dt;
            float nx = qx + qw * dx + qy * dz - qz * dy;
            float ny = qy + qw * dy - qx * dz + qz * dx;
            float nz = qz + qw * dz + qx * dy - qy * dx;
            float nw = qw - qx * dx - qy * dy - qz * dz;
            float n = sqrtf(nx * nx + ny * ny + nz * nz + nw * nw);
            if (n > 1e-9f && std::isfinite(n)) {
                qx = nx / n; qy = ny / n; qz = nz / n; qw = nw / n;
            }
        }

        if (cached_invert) { qx = -qx; qy = -qy; qz = -qz; }
        if (qw < 0.0f) { qx = -qx; qy = -qy; qz = -qz; qw = -qw; }

        float s = sqrtf(qx * qx + qy * qy + qz * qz);
        if (s < 1e-6f) {
            out_pose->pose.rotation[0] = 2.0f * qx;
            out_pose->pose.rotation[1] = 2.0f * qy;
            out_pose->pose.rotation[2] = 2.0f * qz;
        } else {
            float scale = 2.0f * atan2f(s, qw) / s;
            out_pose->pose.rotation[0] = qx * scale;
            out_pose->pose.rotation[1] = qy * scale;
            out_pose->pose.rotation[2] = qz * scale;
        }

        // Honest 6DoF vs 3DoF mode emission: never claim RIGID unless 6DoF flag + bounded pos are valid.
        const bool has_valid_6dof =
            ((snap.flags & VIVE_POSE_FLAG_6DOF_VALID) != 0U) &&
            is_bounded_pos(snap.px, snap.py, snap.pz);

        uint8_t out_mode = has_valid_6dof ? 2U : 1U;
        if (cached_mode_override == 0) {
            out_mode = 0U;
        } else if (cached_mode_override == 1) {
            out_mode = 1U;
        } else if (cached_mode_override == 2) {
            // Fail closed: never report RIGID (6DoF) without valid 6DoF lock + bounded position.
            out_mode = has_valid_6dof ? 2U : 0U;
        }

        if (out_mode == 2U) {
            out_pose->pose.translation[0] = snap.px;
            out_pose->pose.translation[1] = snap.py;
            out_pose->pose.translation[2] = snap.pz;
        } else {
            out_pose->pose.translation[0] = 0.0f;
            out_pose->pose.translation[1] = 0.0f;
            out_pose->pose.translation[2] = 0.0f;
        }

        out_pose->tracking_mode = out_mode;
        out_pose->failure_reason = (out_mode == 0U) ? 1U : 0U;
        out_pose->timestamp = (out_mode == 0U) ? sample_ts : (sample_ts + applied_pred_ns);

        if (call_count == 1 || (call_count % 300) == 0) {
            LOGI("getPose #%u: ts=%lld sample=%lld pred=%lld rot=(%.4f,%.4f,%.4f) pos=(%.3f,%.3f,%.3f) mode=%u flags=0x%x",
                 call_count, (long long)ts, (long long)sample_ts, (long long)applied_pred_ns,
                 out_pose->pose.rotation[0], out_pose->pose.rotation[1], out_pose->pose.rotation[2],
                 out_pose->pose.translation[0], out_pose->pose.translation[1], out_pose->pose.translation[2],
                 (unsigned)out_mode, snap.flags);
        }
        return 0;
    }
};

static int32_t getPose_impl(Opx_HeadTracking* self, int64_t ts, Opx_TrackedPose* out_pose, float*) {
    return reinterpret_cast<ViveHeadTrackingClient*>(self)->getPose(ts, out_pose);
}

static int32_t getPoseLat_impl(Opx_HeadTracking* self, int64_t ts, Opx_TrackedPose* out_pose, float*, void*) {
    return reinterpret_cast<ViveHeadTrackingClient*>(self)->getPose(ts, out_pose);
}

extern "C" int32_t GoogleClient_CreateInstance(uint32_t iface_raw, void*, Opx_Client** out_client) {
    if (iface_raw != 0x00010001U || !out_client) return 1;
    auto* c = new ViveHeadTrackingClient();
    c->base.client.interface_id.namespace_id = 1;
    c->base.client.interface_id.interface_id = 1;
    c->base.client.major_interface_version = 1;
    c->base.client.minor_interface_version = 0;
    c->base.getPoseAtTimestamp = &getPose_impl;
    c->base.getPoseAtTimestampWithLatencyInfo = &getPoseLat_impl;
    c->try_open_shm();
    *out_client = &c->base.client;
    LOGI("Created ViveHeadTrackingClient v3 (6DoF SLAM + automatic 3DoF fallback, strict admission)");
    return 0;
}

extern "C" int32_t GoogleClient_DestroyInstance(Opx_Client* client) {
    if (!client) return 1;
    auto* c = reinterpret_cast<ViveHeadTrackingClient*>(client);
    c->close_shm();
    delete c;
    return 0;
}

extern "C" int32_t PerceptionClient_CreateInstance(uint32_t iface_raw, void* arg, Opx_Client** out_client) {
    return GoogleClient_CreateInstance(iface_raw, arg, out_client);
}
extern "C" int32_t PerceptionClient_DestroyInstance(Opx_Client* client) {
    return GoogleClient_DestroyInstance(client);
}
extern "C" int32_t PerceptionClient_Activated(Opx_Client*, void*) { return 0; }
extern "C" int32_t PerceptionClient_Deactivated(Opx_Client*) { return 0; }
extern "C" int32_t PerceptionClient_IsDataHealthy(Opx_Client* client, void* out) {
    if (out) memset(out, 0, 16);
    if (!client) return 1;
    auto* c = reinterpret_cast<ViveHeadTrackingClient*>(client);
    bool healthy = c->is_healthy();
    if (out) {
        uint8_t* bytes = reinterpret_cast<uint8_t*>(out);
        bytes[0] = healthy ? 1 : 0;
    }
    return healthy ? 0 : 1;
}
