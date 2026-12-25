#include "vive_ctrl_shm.h"
#include "vive_head_pose_shm.h"

#include "grip.h"
#include "hand_presence.h"
#ifndef VIVE_HOST_TEST
#include <android/log.h>
#endif
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/stat.h>
#ifdef VIVE_HOST_TEST
#define PROP_VALUE_MAX 92
static int __system_property_get(const char*,char* out) { out[0]='1'; return 1; }
#define __android_log_print(...) ((void)0)
#else
#include <sys/system_properties.h>
#endif
#include <time.h>
#include <unistd.h>
#ifdef VIVE_HOST_TEST
#ifndef CLOCK_BOOTTIME
#define CLOCK_BOOTTIME CLOCK_MONOTONIC
#endif
#endif

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "ViveOpxCtrl", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "ViveOpxCtrl", __VA_ARGS__)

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
    float rotation[3];    // Rodrigues axis-angle (radians)
    float translation[3]; // meters
};

struct Opx_TrackedPoseWithVelocity_t {
    Opx_Uuid frame;                  // +0x00..+0x0f
    Opx_Pose pose;                   // +0x10..+0x27
    uint8_t  tracking_mode;          // +0x28 (2 = RIGID, 1 = ROTATION, 0 = NOT_TRACKING)
    uint8_t  failure_reason;         // +0x29 (0 = NONE, 1 = UNAVAILABLE, 2 = STALE)
    uint8_t  pad0[6];                // +0x2a..+0x2f
    int64_t  timestamp;              // +0x30..+0x37 (measured/bounded-predicted sample time)
    uint8_t  velocity_flags;         // +0x38 (bit0=linear, bit1=angular -> 2 = angular ONLY)
    uint8_t  pad1[3];                // +0x39..+0x3b
    float    linear_velocity[3];     // +0x3c..+0x47
    float    angular_velocity[3];    // +0x48..+0x53
    uint32_t pad2;                   // +0x54..+0x57
};

struct Opx_ControllerInputStateBoolean {
    uint8_t value;
    uint8_t is_valid;
};

struct Opx_ControllerInputStateFloat {
    float   value;
    uint8_t is_valid;
    uint8_t pad[3];
};

struct Opx_ControllerInputStateVector2 {
    float   x;
    float   y;
    uint8_t is_valid;
    uint8_t pad[3];
};

struct Opx_ControllerHapticValue {
    int64_t duration_us;
    float   frequency_hz;
    float   amplitude;
};

struct Opx_ControllerMetadata {
    char    name[64];
    char    manufacturer[64];
    int32_t hardware_version;
    int32_t firmware_version;
};

struct Opx_ControllerState {
    int32_t connection_state; // +0x00: 2 = CONNECTED, 1 = DISCONNECTED
    int32_t pairing_state;    // +0x04: 1 = BOUND/PAIRED, 2 = NOT_BOUND/UNPAIRED
    int32_t battery_percent;  // +0x08: 0..100, or -1 unknown
    uint8_t is_gripped;       // +0x0c: 1 = gripped/active, 0 = ungripped (verified surfaceflinger 0x2e5104)
    uint8_t pad[3];
};

struct Opx_ControllerTracking {
    Opx_Client client;        // +0x00..+0x0b
    uint32_t   pad0;          // +0x0c..+0x0f
    uint64_t   reserved0;     // +0x10..+0x17
    int32_t (*getSupportedControllerIds)(Opx_ControllerTracking*, int32_t*, uint32_t*);
    int32_t (*getPoseAtTimestamp)(Opx_ControllerTracking*, int32_t, int64_t, Opx_TrackedPoseWithVelocity_t*);
    int32_t (*getPoseTransformFromGrip)(Opx_ControllerTracking*, int32_t, int32_t, Opx_Pose*);
    int32_t (*getAvailableInputNames)(Opx_ControllerTracking*, int32_t, int32_t*, uint32_t*);
    int32_t (*getInputStateBoolean)(Opx_ControllerTracking*, int32_t, int32_t, Opx_ControllerInputStateBoolean*);
    int32_t (*getInputStateFloat)(Opx_ControllerTracking*, int32_t, int32_t, Opx_ControllerInputStateFloat*);
    int32_t (*getInputStateVector2)(Opx_ControllerTracking*, int32_t, int32_t, Opx_ControllerInputStateVector2*);
    int32_t (*applyHaptic)(Opx_ControllerTracking*, int32_t, const Opx_ControllerHapticValue*);
    int32_t (*getControllerMetadata)(Opx_ControllerTracking*, int32_t, Opx_ControllerMetadata*);
    int32_t (*getControllerState)(Opx_ControllerTracking*, int32_t, Opx_ControllerState*);
    int32_t (*getHostFirmwareVersion)(Opx_ControllerTracking*, int32_t*);
    int32_t (*pair)(Opx_ControllerTracking*, int32_t);
    int32_t (*unpair)(Opx_ControllerTracking*, int32_t);
};

static_assert(offsetof(Opx_ControllerTracking, getSupportedControllerIds) == 0x18, "vtable start mismatch");
static_assert(offsetof(Opx_ControllerTracking, unpair) == 0x78, "vtable end mismatch");
static_assert(sizeof(Opx_ControllerTracking) == 0x80, "Opx_ControllerTracking size mismatch");
static_assert(offsetof(Opx_TrackedPoseWithVelocity_t, tracking_mode) == 0x28, "tracking_mode offset");
static_assert(offsetof(Opx_TrackedPoseWithVelocity_t, timestamp) == 0x30, "timestamp offset");
static_assert(offsetof(Opx_TrackedPoseWithVelocity_t, velocity_flags) == 0x38, "velocity_flags offset");
static_assert(offsetof(Opx_TrackedPoseWithVelocity_t, linear_velocity) == 0x3c, "linear_velocity offset");
static_assert(offsetof(Opx_TrackedPoseWithVelocity_t, angular_velocity) == 0x48, "angular_velocity offset");

enum : int32_t {
    ENT_MENU       = 0x0000,
    ENT_SYSTEM     = 0x0001,
    ENT_A          = 0x0002,
    ENT_B          = 0x0003,
    ENT_X          = 0x0004,
    ENT_Y          = 0x0005,
    ENT_THUMBSTICK = 0x0006,
    ENT_SQUEEZE    = 0x0007,
    ENT_TRIGGER    = 0x0008,
    ENT_THUMBREST  = 0x0009,

    TYPE_CLICK     = 0x00000000,
    TYPE_TOUCH     = 0x00010000,
    TYPE_PRESS     = 0x00020000,
    TYPE_VALUE     = 0x00030000,
    TYPE_POSITION  = 0x00040000,
};

static constexpr int64_t kCtrlMaxSampleAgeNs    = 1500000000LL; // 1.5s consumer freshness limit
static constexpr int64_t kCtrlContentionGraceNs =   50000000LL; // 50ms grace for transient writer preemption mid-seqlock
static constexpr int64_t kCtrlMaxFutureSlackNs  =   50000000LL; // 50ms clock slack
static constexpr int64_t kCtrlMaxPredHorizNs    =   40000000LL; // 40ms bounded gyro prediction
static constexpr int64_t kCtrlMaxRequestSkewNs  =  250000000LL; // 250ms request horizon

static int64_t read_clock_ns(clockid_t clk) {
    struct timespec ts{};
    if (clock_gettime(clk, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static const char* ctrl_shm_path() {
#ifdef VIVE_HOST_TEST
    const char* env = getenv("VIVE_CTRL_SHM_PATH");
    if (env && env[0]) return env;
#endif
    return VIVE_CTRL_SHM_PATH;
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
    return std::isfinite(n2) && n2 >= 0.9025f && n2 <= 1.1025f;
}

static inline bool is_finite_vec3(float x, float y, float z) {
    return std::isfinite(x) && std::isfinite(y) && std::isfinite(z);
}

struct ViveCtrlClient {
    Opx_ControllerTracking base;
    int ctrl_fd = -1;
    const ViveCtrlShm* ctrl_shm = nullptr;
    int head_fd = -1;
    const ViveHeadPoseShm* head_shm = nullptr;
    uint32_t calls = 0;
    uint32_t pose_calls = 0;
    uint32_t trig_calls = 0;
    ViveCtrlSlot last_coherent[2]{};
    bool has_last_coherent[2] = {false, false};
    int64_t last_coherent_boot_ns[2] = {0, 0};

    Grip use[2]{}; input::Presence hands{}; int64_t last_note[2]{}; unsigned last_bits[2]{};
    void try_open_shms() {
        if (!ctrl_shm) {
            const char* cp = ctrl_shm_path();
            int fd = open(cp, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                struct stat st{};
                if (fstat(fd, &st) == 0 && st.st_size >= (off_t)sizeof(ViveCtrlShm)) {
                    void* p = mmap(nullptr, 4096, PROT_READ, MAP_SHARED, fd, 0);
                    if (p != MAP_FAILED) {
                        ctrl_fd = fd;
                        ctrl_shm = (const ViveCtrlShm*)p;
                        LOGI("Mapped %s successfully!", cp);
                    } else {
                        close(fd);
                    }
                } else {
                    close(fd);
                }
            }
        }
        if (!head_shm) {
            const char* hp = head_shm_path();
            int fd = open(hp, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                struct stat st{};
                if (fstat(fd, &st) == 0 && st.st_size >= (off_t)sizeof(ViveHeadPoseShm)) {
                    void* p = mmap(nullptr, 4096, PROT_READ, MAP_SHARED, fd, 0);
                    if (p != MAP_FAILED) {
                        head_fd = fd;
                        head_shm = (const ViveHeadPoseShm*)p;
                    } else {
                        close(fd);
                    }
                } else {
                    close(fd);
                }
            }
        }
    }

    // Reads coherent slot and verifies consumer-side freshness (protects against dead bridge!)
    bool read_slot(int id, ViveCtrlSlot& out, bool* out_stale = nullptr) {
        if (out_stale) *out_stale = false;
        if (id < 0 || id > 1) return false;
        if ((!ctrl_shm || !head_shm) && (calls % 60) == 0) try_open_shms();
        calls++;
        if (!ctrl_shm || ctrl_shm->magic != VIVE_CTRL_MAGIC || ctrl_shm->version != VIVE_CTRL_VERSION) {
            has_last_coherent[id] = false;
            return false;
        }
        ViveCtrlSlot snap{};
        bool coherent = false;
        for (int i = 0; i < 64; i++) {
            uint64_t s1 = ctrl_shm->seq.load(std::memory_order_acquire);
            if (s1 == 0 || (s1 & 1ULL)) {
                if (i >= 8 && i < 48) sched_yield();
                else if (i >= 48) usleep(50);
                continue;
            }
            snap = ctrl_shm->slot[id];
            std::atomic_thread_fence(std::memory_order_acquire);
            if (s1 == ctrl_shm->seq.load(std::memory_order_acquire)) {
                coherent = true;
                break;
            }
            if (i >= 8 && i < 48) sched_yield();
            else if (i >= 48) usleep(50);
        }
        int64_t now_boot = read_clock_ns(CLOCK_BOOTTIME);
        if (!coherent) {
            // Bounded grace ONLY if we already had a coherent snapshot <50ms ago (writer preempted mid-seqlock).
            // Permanently stuck odd seqlock (>50ms or never initialized) STILL fails closed!
            if (has_last_coherent[id] && last_coherent_boot_ns[id] > 0 &&
                (now_boot - last_coherent_boot_ns[id]) >= 0 &&
                (now_boot - last_coherent_boot_ns[id]) <= kCtrlContentionGraceNs) {
                snap = last_coherent[id];
            } else {
                has_last_coherent[id] = false;
                return false;
            }
        } else {
            last_coherent[id] = snap;
            has_last_coherent[id] = true;
            last_coherent_boot_ns[id] = now_boot;
        }
        out = snap;

        if (!snap.connected) return true; // coherent disconnected state

        int64_t now_mono = read_clock_ns(CLOCK_MONOTONIC);
        if (snap.last_rx_boot_ns <= 0 || snap.last_rx_mono_ns <= 0) {
            out.connected = 0;
            if (out_stale) *out_stale = true;
            return true;
        }
        int64_t age_b = now_boot - snap.last_rx_boot_ns;
        int64_t age_m = now_mono - snap.last_rx_mono_ns;
        if (age_b < -kCtrlMaxFutureSlackNs || age_b > kCtrlMaxSampleAgeNs ||
            age_m < -kCtrlMaxFutureSlackNs || age_m > kCtrlMaxSampleAgeNs) {
            out.connected = 0; // consumer-side freshness override if bridge stalled/died
            if (out_stale) *out_stale = true;
        }
        return true;
    }

    struct Anchor { float yaw, x, y, z; };
        bool read_anchor(Anchor& out) {
        if (!head_shm || head_shm->magic != VIVE_POSE_MAGIC || head_shm->version != VIVE_POSE_VERSION) return false;
        float qx = 0, qy = 0, qz = 0, qw = 1;
        uint32_t flags = 0, count = 0;
            uint64_t generation = 0;
            int64_t stamp = 0;
            float x = 0, y = 0, z = 0;
        bool ok = false;
        for (int i = 0; i < 4; i++) {
            uint64_t s1 = head_shm->seq.load(std::memory_order_acquire);
            if (s1 == 0 || (s1 & 1ULL)) continue;
            qx = head_shm->qx; qy = head_shm->qy; qz = head_shm->qz; qw = head_shm->qw;
            flags = head_shm->flags;
                count = head_shm->sample_count;
                generation = head_shm->generation;
                stamp = head_shm->boot_ns;
                x = head_shm->px; y = head_shm->py; z = head_shm->pz;
            std::atomic_thread_fence(std::memory_order_acquire);
            if (s1 == head_shm->seq.load(std::memory_order_acquire)) { ok = true; break; }
        }
        if (!ok || !is_valid_quat(qx, qy, qz, qw) ||
            (flags & (VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT)) != (VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT)) {
            return false;
        }
        const int64_t now = read_clock_ns(CLOCK_BOOTTIME);
            if (!count || !generation || stamp <= 0 || now <= 0 ||
                now - stamp > 250000000 || now - stamp < -50000000) return false;
            out = {atan2f(2.0f * (qw * qy + qx * qz), 1.0f - 2.0f * (qx * qx + qy * qy)), 0, 0, 0};
            if (flags & VIVE_POSE_FLAG_6DOF_VALID) {
                if (!is_finite_vec3(x,y,z) || fabsf(x)>50 || fabsf(y)>50 || fabsf(z)>50) return false;
                out.x=x; out.y=y; out.z=z;
            }
            return true;
    }

    static void rotate_vec_by_quat(float qx, float qy, float qz, float qw,
                                   float vx, float vy, float vz,
                                   float& ox, float& oy, float& oz) {
        float tx = 2.0f * (qy * vz - qz * vy);
        float ty = 2.0f * (qz * vx - qx * vz);
        float tz = 2.0f * (qx * vy - qy * vx);
        ox = vx + qw * tx + (qy * tz - qz * ty);
        oy = vy + qw * ty + (qz * tx - qx * tz);
        oz = vz + qw * tz + (qx * ty - qy * tx);
    }
};

static int32_t c_getSupportedControllerIds(Opx_ControllerTracking* self, int32_t* ids, uint32_t* count) {
    if (!self || !ids || !count) return 3;
    ids[0] = 0;
    ids[1] = 1;
    *count = 2;
    return 0;
}

static int32_t c_getPoseAtTimestamp(Opx_ControllerTracking* self, int32_t id, int64_t ts, Opx_TrackedPoseWithVelocity_t* out) {
    if (!self || !out || id < 0 || id > 1) return 3;
    auto* c = reinterpret_cast<ViveCtrlClient*>(self);

    memset(out, 0, sizeof(*out));
    static const uint8_t kHeadFrameUuid[16] = {
        0x07,0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,
        0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0x16
    };
    memcpy(out->frame.data, kHeadFrameUuid, 16);
    out->tracking_mode = 0;   // NOT_TRACKING fail-closed default
    out->failure_reason = 1;  // UNAVAILABLE
    out->timestamp = 0;       // never echo arbitrary ts on failure
    out->velocity_flags = 0;

    ViveCtrlSlot sl{};
    bool stale = false;
    if (!c->read_slot(id, sl, &stale)) {
        return 0;
    }
    if (!sl.connected) {
        out->failure_reason = stale ? 2 : 1;
        out->timestamp = (sl.last_rx_boot_ns > 0) ? sl.last_rx_boot_ns : 0;
        return 0;
    }
    if (!is_valid_quat(sl.qx, sl.qy, sl.qz, sl.qw) || !is_finite_vec3(sl.gx, sl.gy, sl.gz)) {
        out->failure_reason = 1;
        out->timestamp = sl.last_rx_boot_ns;
        return 0;
    }

    // Explicit clock domain matching against CLOCK_BOOTTIME (monotonic fallback if separated beyond skew horizon)
    int64_t now_boot = read_clock_ns(CLOCK_BOOTTIME);
    int64_t now_mono = read_clock_ns(CLOCK_MONOTONIC);
    int64_t sample_ts = sl.last_rx_boot_ns;
    int64_t clock_sep = llabs(now_boot - now_mono);
    if (clock_sep > kCtrlMaxRequestSkewNs &&
        llabs(ts - now_mono) <= kCtrlMaxRequestSkewNs &&
        llabs(ts - now_boot) > kCtrlMaxRequestSkewNs) {
        sample_ts = sl.last_rx_mono_ns;
    }
    int64_t dt_ns = ts - sample_ts;
    if (llabs(dt_ns) > kCtrlMaxRequestSkewNs) {
        out->failure_reason = 2; // STALE / OUT_OF_HORIZON
        out->timestamp = sample_ts;
        return 0;
    }

    float qx = sl.qx, qy = sl.qy, qz = sl.qz, qw = sl.qw;
    float qn = sqrtf(qx * qx + qy * qy + qz * qz + qw * qw);
    qx /= qn; qy /= qn; qz /= qn; qw /= qn;

    int64_t applied_pred_ns = 0;
    if (dt_ns > 0) {
        applied_pred_ns = (dt_ns > kCtrlMaxPredHorizNs) ? kCtrlMaxPredHorizNs : dt_ns;
        float dt = (float)applied_pred_ns * 1e-9f;
        float dx = 0.5f * sl.gx * dt, dy = 0.5f * sl.gy * dt, dz = 0.5f * sl.gz * dt;
        float nx = qx + qw*dx + qy*dz - qz*dy;
        float ny = qy + qw*dy - qx*dz + qz*dx;
        float nz = qz + qw*dz + qx*dy - qy*dx;
        float nw = qw - qx*dx - qy*dy - qz*dz;
        float n = sqrtf(nx*nx + ny*ny + nz*nz + nw*nw);
        if (n > 1e-6f && std::isfinite(n)) { qx = nx/n; qy = ny/n; qz = nz/n; qw = nw/n; }
    }

    if (qw < 0.0f) { qx = -qx; qy = -qy; qz = -qz; qw = -qw; }
    float s = sqrtf(qx*qx + qy*qy + qz*qz);
    if (s < 1e-6f) {
        out->pose.rotation[0] = 2.0f * qx;
        out->pose.rotation[1] = 2.0f * qy;
        out->pose.rotation[2] = 2.0f * qz;
    } else {
        float sc = 2.0f * atan2f(s, qw) / s;
        out->pose.rotation[0] = qx * sc;
        out->pose.rotation[1] = qy * sc;
        out->pose.rotation[2] = qz * sc;
    }

    // Ergonomic 3DoF elbow model anchored to head yaw (inferred position, NOT measured 6DoF)
    ViveCtrlClient::Anchor anchor{};
        const bool anchored = c->read_anchor(anchor);
        float hyaw = anchor.yaw;
    float cy = cosf(hyaw), sy = sinf(hyaw);
    float side = (id == 0) ? -0.20f : 0.20f;
    float elb_fwd = -0.18f;
    float elb_x = side * cy + elb_fwd * sy;
    float elb_y = -0.24f;
    float elb_z = -side * sy + elb_fwd * cy;

    float fx, fy, fz;
    ViveCtrlClient::rotate_vec_by_quat(qx, qy, qz, qw, 0.0f, 0.0f, -0.26f, fx, fy, fz);
    out->pose.translation[0] = elb_x + fx;
    out->pose.translation[1] = elb_y + fy;
    out->pose.translation[2] = elb_z + fz;

    // Honest default: ROTATION (1 = 3DoF orientation; position is inferred elbow model, not measured 6DoF).
    // Dev-profile opt-in property debug.vive.ctrl_elbow_rigid=1 can request RIGID (2) only if needed for ray compatibility.
    static int cached_rigid_optin = 0;
    if ((c->pose_calls % 60) == 0) {
        char rv[PROP_VALUE_MAX] = {};
        cached_rigid_optin = (__system_property_get("debug.vive.ctrl_elbow_rigid", rv) > 0 && rv[0] == '1') ? 1 : 0;
    }
    // Same reference frame as the head. Never emit a rigid ray at a stale origin.
        if (cached_rigid_optin && anchored) {
            out->pose.translation[0] += anchor.x;
            out->pose.translation[1] += anchor.y;
            out->pose.translation[2] += anchor.z;
            out->tracking_mode = 2;
        } else {
            out->tracking_mode = 1;
        }
    out->failure_reason = 0;
    out->timestamp = sample_ts + applied_pred_ns;
    // Bit 1 = angular velocity valid ONLY; bit 0 (linear velocity) explicitly cleared (0) because linear velocity is unmeasured.
    out->velocity_flags = 2;
    out->angular_velocity[0] = sl.gx;
    out->angular_velocity[1] = sl.gy;
    out->angular_velocity[2] = sl.gz;

    c->pose_calls++;
    if (c->pose_calls <= 4 || (c->pose_calls % 240) == 0) {
        LOGI("getPose(id=%d) #%u mode=%u vflags=%u rot=(%.3f,%.3f,%.3f) pos=(%.3f,%.3f,%.3f) trig=%.2f",
             id, c->pose_calls, out->tracking_mode, out->velocity_flags,
             out->pose.rotation[0], out->pose.rotation[1], out->pose.rotation[2],
             out->pose.translation[0], out->pose.translation[1], out->pose.translation[2],
             sl.trigger);
    }
    return 0;
}

static int32_t c_getPoseTransformFromGrip(Opx_ControllerTracking* self, int32_t id, int32_t pose_type, Opx_Pose* out) {
    (void)id;
    if (!self || !out) return 3;
    memset(out, 0, sizeof(*out));
    if (pose_type == 1) {
        /* Default aim pitch -27.3 deg (-0.4765 rad, matching libhorusd.so CR_LEFT/CR_RIGHT
         * default trackrefFromHead 0x9d6f0/0x9da10); runtime override via debug.vive.ctrl_aim_pitch_deg. */
        float pitch_rad = -0.4765f;
#ifndef VIVE_HOST_TEST
        char pv[PROP_VALUE_MAX] = {};
        if (__system_property_get("debug.vive.ctrl_aim_pitch_deg", pv) > 0) {
            float deg = strtof(pv, nullptr);
            if (std::isfinite(deg) && deg >= -90.0f && deg <= 90.0f) {
                pitch_rad = deg * (3.14159265359f / 180.0f);
            }
        }
#endif
        out->rotation[0] = pitch_rad;
    }
    return 0;
}

static int32_t c_getAvailableInputNames(Opx_ControllerTracking* self, int32_t id, int32_t* names, uint32_t* count) {
    if (!self || !names || !count || (id != 0 && id != 1)) return 3;
    static const int32_t kCommon[10] = {
        ENT_THUMBSTICK | TYPE_TOUCH,
        ENT_THUMBSTICK | TYPE_CLICK,
        ENT_THUMBSTICK | TYPE_POSITION,
        ENT_TRIGGER    | TYPE_PRESS,
        ENT_TRIGGER    | TYPE_TOUCH,
        ENT_TRIGGER    | TYPE_VALUE,
        ENT_SQUEEZE    | TYPE_PRESS,
        ENT_SQUEEZE    | TYPE_VALUE,
        ENT_THUMBREST  | TYPE_POSITION,
        ENT_THUMBREST  | TYPE_TOUCH,
    };
    static const int32_t kLeft[5] = {
        ENT_X      | TYPE_CLICK,
        ENT_X      | TYPE_TOUCH,
        ENT_Y      | TYPE_CLICK,
        ENT_Y      | TYPE_TOUCH,
        ENT_SYSTEM | TYPE_CLICK,
    };
    static const int32_t kRight[5] = {
        ENT_A    | TYPE_CLICK,
        ENT_A    | TYPE_TOUCH,
        ENT_B    | TYPE_CLICK,
        ENT_B    | TYPE_TOUCH,
        ENT_MENU | TYPE_CLICK,
    };
    memcpy(names, kCommon, sizeof(kCommon));
    memcpy(names + 10, (id == 0) ? kLeft : kRight, sizeof(kLeft));
    *count = 15;
    return 0;
}

static int32_t c_getInputStateBoolean(Opx_ControllerTracking* self, int32_t id, int32_t input_name, Opx_ControllerInputStateBoolean* out) {
    if (!self || !out || (id != 0 && id != 1)) return 3;
    auto* c = reinterpret_cast<ViveCtrlClient*>(self);
    ViveCtrlSlot sl{};
    bool ok = c->read_slot(id, sl) && sl.connected;
    out->is_valid = ok ? 1 : 0;
    out->value = 0;
    if (!ok) return 0;

    switch (input_name) {
        case ENT_THUMBSTICK | TYPE_CLICK: out->value = sl.btn_joy; break;
        case ENT_THUMBSTICK | TYPE_TOUCH: out->value = sl.touch_joy; break;
        case ENT_TRIGGER    | TYPE_PRESS: out->value = (sl.btn_trig || sl.trigger > 0.65f) ? 1 : 0; break;
        case ENT_TRIGGER    | TYPE_TOUCH: out->value = (sl.touch_trig || sl.trigger > 0.05f) ? 1 : 0; break;
        case ENT_SQUEEZE    | TYPE_PRESS: out->value = (sl.btn_bump || sl.btn_pad || sl.grip > 0.65f) ? 1 : 0; break;
        case ENT_THUMBREST  | TYPE_TOUCH: out->value = sl.touch_park; break;
        case ENT_A          | TYPE_CLICK:
        case ENT_X          | TYPE_CLICK: out->value = sl.btn_a_or_x; break;
        case ENT_A          | TYPE_TOUCH:
        case ENT_X          | TYPE_TOUCH: out->value = sl.btn_a_or_x; break;
        case ENT_B          | TYPE_CLICK:
        case ENT_Y          | TYPE_CLICK: out->value = sl.btn_b_or_y; break;
        case ENT_B          | TYPE_TOUCH:
        case ENT_Y          | TYPE_TOUCH: out->value = sl.btn_b_or_y; break;
        case ENT_SYSTEM     | TYPE_CLICK:
        case ENT_MENU       | TYPE_CLICK: out->value = sl.btn_sys; break;
        default: return 3;
    }
    return 0;
}

static int32_t c_getInputStateFloat(Opx_ControllerTracking* self, int32_t id, int32_t input_name, Opx_ControllerInputStateFloat* out) {
    if (!self || !out || (id != 0 && id != 1)) return 3;
    auto* c = reinterpret_cast<ViveCtrlClient*>(self);
    ViveCtrlSlot sl{};
    bool ok = c->read_slot(id, sl) && sl.connected;
    out->is_valid = ok ? 1 : 0;
    out->value = 0.0f;
    if (!ok) return 0;

    switch (input_name) {
        case ENT_TRIGGER | TYPE_VALUE:
            out->value = sl.btn_trig ? 1.0f : sl.trigger;
            c->trig_calls++;
            if (c->trig_calls <= 4 || (c->trig_calls % 300) == 0 || out->value > 0.3f) {
                if (c->trig_calls <= 4 || (c->trig_calls % 60) == 0) {
                    LOGI("getFloat(id=%d, TRIG_VAL) #%u val=%.2f btn=%u", id, c->trig_calls, out->value, sl.btn_trig);
                }
            }
            break;
        case ENT_SQUEEZE | TYPE_VALUE: out->value = (sl.btn_bump || sl.btn_pad) ? 1.0f : sl.grip; break;
        default: return 3;
    }
    return 0;
}

static int32_t c_getInputStateVector2(Opx_ControllerTracking* self, int32_t id, int32_t input_name, Opx_ControllerInputStateVector2* out) {
    if (!self || !out || (id != 0 && id != 1)) return 3;
    auto* c = reinterpret_cast<ViveCtrlClient*>(self);
    ViveCtrlSlot sl{};
    bool ok = c->read_slot(id, sl) && sl.connected;
    out->is_valid = ok ? 1 : 0;
    out->x = 0.0f;
    out->y = 0.0f;
    if (!ok) return 0;

    switch (input_name) {
        case ENT_THUMBSTICK | TYPE_POSITION:
            out->x = sl.joy_x;
            out->y = sl.joy_y;
            break;
        case ENT_THUMBREST | TYPE_POSITION:
            out->x = 0.0f;
            out->y = 0.0f;
            break;
        default: return 3;
    }
    return 0;
}

static int32_t c_applyHaptic(Opx_ControllerTracking* self, int32_t id, const Opx_ControllerHapticValue* val) {
    if (!self || !val || (id != 0 && id != 1)) return 3;
    if (val->duration_us < 0 || val->duration_us > 10000000LL) return 3;
    return 0;
}

static int32_t c_getControllerMetadata(Opx_ControllerTracking* self, int32_t id, Opx_ControllerMetadata* out) {
    if (!self || !out || (id != 0 && id != 1)) return 3;
    memset(out, 0, sizeof(*out));
    strncpy(out->name, (id == 0) ? "VIVE XR Left Controller" : "VIVE XR Right Controller", sizeof(out->name) - 1);
    strncpy(out->manufacturer, "HTC VIVE", sizeof(out->manufacturer) - 1);
    out->hardware_version = 1;
    out->firmware_version = 1;
    return 0;
}

static int32_t c_getControllerState(Opx_ControllerTracking* self, int32_t id, Opx_ControllerState* out) {
    if (!self || !out || (id != 0 && id != 1)) return 3;
    auto* c = reinterpret_cast<ViveCtrlClient*>(self);
    ViveCtrlSlot sl{};
    bool ok = c->read_slot(id, sl);
    out->connection_state = (ok && sl.connected) ? 2 : 1;
    out->pairing_state    = (ok && sl.paired) ? 1 : 2;
    out->battery_percent  = (ok && sl.connected && sl.battery_pct <= 100) ? (int32_t)sl.battery_pct : -1;
    const auto now = read_clock_ns(CLOCK_BOOTTIME);
    const bool hand = c->hands.observed(now);
    auto& use = c->use[id];
    out->is_gripped = use.update(ok ? sl : ViveCtrlSlot{}, now, hand);
#ifndef VIVE_HOST_TEST
    const unsigned bits = out->is_gripped | (hand << 1) | (sl.connected << 2) |
                          (sl.btn_trig << 3) | (sl.btn_sys << 4);
    if (bits != c->last_bits[id] || (sl.connected && now - c->last_note[id] >= 500000000)) {
        LOGI("Use id=%d boot=%lld pkt=%u age_ms=%lld connected=%d paired=%d rate=%.3f keys=%x trig=%.2f squeeze=%.2f touch=%d hand=%d grip=%d why=%s",
             id, (long long)now, sl.pkt_count,
             sl.last_rx_boot_ns > 0 ? (long long)((now-sl.last_rx_boot_ns)/1000000) : -1LL,
             sl.connected, sl.paired, sqrtf(sl.gx*sl.gx+sl.gy*sl.gy+sl.gz*sl.gz),
             (unsigned)sl.raw_keymap, sl.trigger, sl.grip, use.touched, hand, out->is_gripped, use.reason);
        c->last_bits[id] = bits;
        c->last_note[id] = now;
    }
#endif
    return 0;
}

static int32_t c_getHostFirmwareVersion(Opx_ControllerTracking* self, int32_t* ver) {
    if (!self || !ver) return 3;
    *ver = 1;
    return 0;
}

static int32_t c_pair(Opx_ControllerTracking* self, int32_t id) {
    (void)id;
    return self ? 0 : 3;
}

static int32_t c_unpair(Opx_ControllerTracking* self, int32_t id) {
    (void)id;
    return self ? 0 : 3;
}

extern "C" int32_t GoogleClient_CreateInstance(uint32_t iface_raw, void*, Opx_Client** out_client) {
    if (iface_raw != 0x00180001U || !out_client) return 1;
    auto* c = new ViveCtrlClient();
    memset(&c->base, 0, sizeof(c->base));
    c->base.client.interface_id.namespace_id = 1;
    c->base.client.interface_id.interface_id = 24;
    c->base.client.major_interface_version = 1;
    c->base.client.minor_interface_version = 0;
    c->base.getSupportedControllerIds = &c_getSupportedControllerIds;
    c->base.getPoseAtTimestamp        = &c_getPoseAtTimestamp;
    c->base.getPoseTransformFromGrip  = &c_getPoseTransformFromGrip;
    c->base.getAvailableInputNames    = &c_getAvailableInputNames;
    c->base.getInputStateBoolean      = &c_getInputStateBoolean;
    c->base.getInputStateFloat        = &c_getInputStateFloat;
    c->base.getInputStateVector2      = &c_getInputStateVector2;
    c->base.applyHaptic               = &c_applyHaptic;
    c->base.getControllerMetadata     = &c_getControllerMetadata;
    c->base.getControllerState        = &c_getControllerState;
    c->base.getHostFirmwareVersion    = &c_getHostFirmwareVersion;
    c->base.pair                      = &c_pair;
    c->base.unpair                    = &c_unpair;
    c->try_open_shms();
    *out_client = &c->base.client;
    LOGI("Created ViveCtrlClient v2 (500Hz Nordic RF, strict freshness, honest 3DoF/angular velocity)");
    return 0;
}

extern "C" int32_t GoogleClient_DestroyInstance(Opx_Client* client) {
    if (!client) return 1;
    auto* c = reinterpret_cast<ViveCtrlClient*>(client);
    if (c->ctrl_shm) munmap((void*)c->ctrl_shm, 4096);
    if (c->ctrl_fd >= 0) close(c->ctrl_fd);
    if (c->head_shm) munmap((void*)c->head_shm, 4096);
    if (c->head_fd >= 0) close(c->head_fd);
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
    auto* c = reinterpret_cast<ViveCtrlClient*>(client);
    ViveCtrlSlot s0{}, s1{};
    bool ok = c->read_slot(0, s0) || c->read_slot(1, s1);
    if (out) reinterpret_cast<uint8_t*>(out)[0] = ok ? 1 : 0;
    return ok ? 0 : 1;
}

static_assert(sizeof(ViveCtrlSlot) == 104);
static_assert(offsetof(ViveCtrlShm,slot) == 40);
static_assert(offsetof(Opx_ControllerState,is_gripped) == 12);
static_assert(offsetof(Opx_ControllerTracking,getControllerState) == 0x60);
