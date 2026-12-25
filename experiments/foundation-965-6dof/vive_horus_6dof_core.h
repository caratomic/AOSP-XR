#pragma once
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <poll.h>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace vive_horus {

// Verified byte layout of HTC .965 libhorusd.so HorusPose_t (sizeof == 0xE60 == 3680 bytes).
static constexpr size_t kHorusPoseSizeBytes = 0xE60U;
static constexpr size_t kHorusOffPos        = 0x004U; // float[3] (x, y, z) meters
static constexpr size_t kHorusOffVel        = 0x010U; // float[3] (vx, vy, vz) m/s
static constexpr size_t kHorusOffRot        = 0x01CU; // float[4] (qx, qy, qz, qw)
static constexpr size_t kHorusOffAngVel     = 0x02CU; // float[3] (wx, wy, wz) rad/s
static constexpr size_t kHorusOffStatus     = 0x038U; // int32_t bitmask (0x1=valid, 0x8=6DoF pos)
static constexpr size_t kHorusOffResult     = 0x03CU; // int32_t (200=MAP_REBUILT 6DoF, 300=pre-map, 301=lost, 1=3DoF)
static constexpr size_t kHorusOffSeq        = 0xE54U; // uint32_t sequence counter
static constexpr size_t kHorusOffTsNs       = 0xE58U; // uint64_t timestamp (ns)

static constexpr int32_t kHorusStatusPoseValid = 0x00000001;
static constexpr int32_t kHorusStatus6DofPos   = 0x00000008;
// .965 player_pose_callback 0x120bf8..0x120c08 copies pose_data.static_state to bit 21.
static constexpr int32_t kHorusStatusStatic    = 0x00200000;
static constexpr int32_t kHorusResult6DofLock  = 200;
static constexpr int32_t kHorusResult3DofOnly  = 1;

// Verified byte layout of wvr_image_cb_data_type (sizeof == 0x48 == 72 bytes).
static constexpr size_t kWvrImageCbDataSize = 0x48U;
static constexpr size_t kWvrImgOffFrameId   = 0x00U; // uint32_t
static constexpr size_t kWvrImgOffTsUs      = 0x08U; // uint64_t
static constexpr size_t kWvrImgOffCpuPtr    = 0x10U; // uint64_t mapped CPU buffer pointer
static constexpr size_t kWvrImgOffFd        = 0x18U; // uint32_t ION/dmabuf fd
static constexpr size_t kWvrImgOffSize      = 0x1CU; // uint32_t buffer byte size
static constexpr size_t kWvrImgOffNativeBuf = 0x38U; // uint64_t ANativeWindowBuffer*
static constexpr size_t kWvrImgOffNbType    = 0x40U; // uint32_t

// Verified IMX471 AR MIPI RAW10 layout delivered by cvm_camera_enable_ar when persist.camera.isp.mode=0 (is_rdi=1).
static constexpr int kArRaw10Width    = 2328;
static constexpr int kArRaw10Height   = 1748;
static constexpr int kArRaw10RowBytes = 2912; // align16(2328 * 5 / 4)

// Verified IMX471 Spectra 480 Hardware-ISP NV21 layout delivered when persist.camera.isp.mode=1 (is_rdi=0).
// Confirmed via libhtc_cv_manager.so (0x112a4..0x11320): stride=0x940 (2368), scanlines=0x700 (1792),
// total buffer size = 0x612000 (6,365,184 bytes = 2368 * 1792 * 3 / 2).
static constexpr int    kArYuvWidth     = 2328;
static constexpr int    kArYuvHeight    = 1748;
static constexpr int    kArYuvStride    = 2368;
static constexpr int    kArYuvScanlines = 1792;
static constexpr size_t kArYuvMinBytes  = static_cast<size_t>(kArYuvStride) * static_cast<size_t>(kArYuvScanlines) * 3U / 2U;

struct Quat {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float w = 1.0f;

    bool is_finite_unit() const {
        if (!std::isfinite(x) || !std::isfinite(y) || !std::isfinite(z) || !std::isfinite(w)) return false;
        float n2 = x * x + y * y + z * z + w * w;
        return std::isfinite(n2) && n2 >= 0.81f && n2 <= 1.21f;
    }

    bool normalize() {
        float n2 = x * x + y * y + z * z + w * w;
        if (!std::isfinite(n2) || n2 < 1e-12f) {
            x = y = z = 0.0f;
            w = 1.0f;
            return false;
        }
        float inv = 1.0f / std::sqrt(n2);
        x *= inv;
        y *= inv;
        z *= inv;
        w *= inv;
        return true;
    }
};

static inline Quat qmul(const Quat& a, const Quat& b) {
    return {
        a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y,
        a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x,
        a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w,
        a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z,
    };
}

static inline void qrot(const Quat& q, float vx, float vy, float vz,
                        float& ox, float& oy, float& oz) {
    float tx = 2.0f * (q.y * vz - q.z * vy);
    float ty = 2.0f * (q.z * vx - q.x * vz);
    float tz = 2.0f * (q.x * vy - q.y * vx);
    ox = vx + q.w * tx + (q.y * tz - q.z * ty);
    oy = vy + q.w * ty + (q.z * tx - q.x * tz);
    oz = vz + q.w * tz + (q.x * ty - q.y * tx);
}

static inline bool is_finite_vec3(float x, float y, float z) {
    return std::isfinite(x) && std::isfinite(y) && std::isfinite(z);
}

struct HorusPoseRaw {
    uint8_t bytes[kHorusPoseSizeBytes];
};

struct HorusPoseSample {
    float pos[3] = {0.0f, 0.0f, 0.0f};
    float vel[3] = {0.0f, 0.0f, 0.0f};
    Quat  rot{};
    float ang[3] = {0.0f, 0.0f, 0.0f};
    int32_t  status = 0;
    int32_t  result = 0;
    uint32_t seq    = 0;
    uint64_t ts_ns  = 0;
};

static inline HorusPoseSample decode_horus_pose(const uint8_t* raw) {
    HorusPoseSample s{};
    if (!raw) return s;
    std::memcpy(s.pos, raw + kHorusOffPos, sizeof(s.pos));
    std::memcpy(s.vel, raw + kHorusOffVel, sizeof(s.vel));
    float rq[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    std::memcpy(rq, raw + kHorusOffRot, sizeof(rq));
    s.rot = {rq[0], rq[1], rq[2], rq[3]};
    std::memcpy(s.ang, raw + kHorusOffAngVel, sizeof(s.ang));
    std::memcpy(&s.status, raw + kHorusOffStatus, sizeof(s.status));
    std::memcpy(&s.result, raw + kHorusOffResult, sizeof(s.result));
    std::memcpy(&s.seq, raw + kHorusOffSeq, sizeof(s.seq));
    std::memcpy(&s.ts_ns, raw + kHorusOffTsNs, sizeof(s.ts_ns));
    return s;
}

enum HorusFrameMode : int {
    // Default: right-multiply by factory IMU->OpenXR head rotation R=[[0,-1,0],[-1,0,0],[0,0,-1]]
    // Verified live against VIVE XR Elite gravity vector (<0.3 deg residual).
    kFrameImuToAndroid = 0,
    // Passthrough: no head-frame rotation applied.
    kFrameIdentity     = 1,
    // Alternative +90 deg Z rotation around head forward axis.
    kFrameRzPos90      = 2,
};

struct ProcessedHeadPose {
    bool     valid = false;
    bool     is_6dof = false;
    bool     nan_fault = false;
    bool     is_nan_hold = false;
    bool     clock_step_detected = false;
    int64_t  clock_step_delta_ns = 0;
    int64_t  boot_ns = 0;
    int64_t  mono_ns = 0;
    uint64_t hw_ts_ns = 0;
    Quat     q{};
    float    gx = 0.0f, gy = 0.0f, gz = 0.0f;
    float    px = 0.0f, py = 0.0f, pz = 0.0f;
};

class HorusPoseProcessor {
public:
    static constexpr int   kPromote6DofSamples = 10;     // ~20 ms consecutive 6DoF lock before promoting
    static constexpr int   kDrop6DofSamples    = 150;    // ~300 ms consecutive transient loss hold before dropping to 3DoF
    static constexpr float kMaxPositionMeters  = 50.0f;  // sanity bound per axis
    static constexpr float kMaxAngVelRadS    = 50.0f;  // sanity bound per axis (~2865 deg/s)
    static constexpr float kMaxJumpMeters      = 0.50f;  // single-sample jump guard within 50 ms
    static constexpr int64_t kJumpWindowNs     = 50000000LL;

    void reset() {
        has_anchor_ = false;
        domain_reanchored_ = false;
        hw_to_boot_off_ns_ = 0;
        hw_to_mono_off_ns_ = 0;
        last_hw_ts_ns_ = 0;
        has_recenter_ = false;
        origin_world_[0] = origin_world_[1] = origin_world_[2] = 0.0f;
        q_unyaw_ = {0.0f, 0.0f, 0.0f, 1.0f};
        consec_6dof_ = 0;
        consec_non_6dof_ = 0;
        active_6dof_ = false;
        has_last_pos_ = false;
        last_pos_[0] = last_pos_[1] = last_pos_[2] = 0.0f;
        last_pos_ts_ns_ = 0;
        has_raw_pos_ = false;
        last_raw_pos_[0] = last_raw_pos_[1] = last_raw_pos_[2] = 0.0f;
        has_last_valid_q_ = false;
        last_valid_q_ = {0.0f, 0.0f, 0.0f, 1.0f};
        last_hold_boot_ns_ = 0;
        prev_finite_hw_ns_ = 0;
        rejected_samples_ = 0;
        jump_rejects_ = 0;
    }

    // Each confirmed tracking start can switch SSC -> system time once.
    // Keep the room transform, explicit recenter request and diagnostic counts.
    void begin_tracking_session() {
        has_anchor_ = domain_reanchored_ = false;
        last_hw_ts_ns_ = last_pos_ts_ns_ = 0;
        last_hold_boot_ns_ = 0;
        prev_finite_hw_ns_ = 0;
        active_6dof_ = has_last_pos_ = false;
        consec_6dof_ = consec_non_6dof_ = 0;
    }

    // Called when Horus switches to a different localized persistent room map_id:
    // clear stale jump-guard history and re-anchor cleanly in the new room basis
    // so walking between rooms never triggers a 3DoF jump-reject lockout.
    void notify_room_map_change() {
        has_last_pos_ = false;
        consec_non_6dof_ = 0;
        has_recenter_ = false;
        if (active_6dof_) {
            recenter_pending_ = true;
        }
    }

    void request_recenter() {
        recenter_pending_ = true;
    }

    void set_frame_mode(HorusFrameMode mode) {
        frame_mode_ = mode;
    }

    uint64_t rejected_samples() const { return rejected_samples_; }
    uint64_t jump_rejects() const { return jump_rejects_; }
    void get_recenter_state(float origin_out[3], Quat& q_unyaw_out,
                            float raw_head_out[3] = nullptr,
                            bool* has_raw_head_out = nullptr) const {
        if (origin_out) {
            origin_out[0] = origin_world_[0];
            origin_out[1] = origin_world_[1];
            origin_out[2] = origin_world_[2];
        }
        q_unyaw_out = q_unyaw_;
        if (raw_head_out) {
            raw_head_out[0] = last_raw_pos_[0];
            raw_head_out[1] = last_raw_pos_[1];
            raw_head_out[2] = last_raw_pos_[2];
        }
        if (has_raw_head_out) {
            *has_raw_head_out = has_raw_pos_;
        }
    }

    ProcessedHeadPose process(const HorusPoseSample& raw, int64_t rx_boot_ns, int64_t rx_mono_ns) {
        ProcessedHeadPose out{};

        // Require pose-valid flag and valid unit quaternion + finite angular velocity.
        // Drop single malformed/heartbeat packets without wiping active_6dof_ immediately;
        // only demote after kDrop6DofSamples consecutive rejected packets.
        if ((raw.status & kHorusStatusPoseValid) == 0 || !raw.rot.is_finite_unit() ||
            !is_finite_vec3(raw.ang[0], raw.ang[1], raw.ang[2]) ||
            std::fabs(raw.ang[0]) > kMaxAngVelRadS ||
            std::fabs(raw.ang[1]) > kMaxAngVelRadS ||
            std::fabs(raw.ang[2]) > kMaxAngVelRadS) {
            out.nan_fault = ((raw.status & kHorusStatusPoseValid) != 0) &&
                            (!raw.rot.is_finite_unit() || !is_finite_vec3(raw.pos[0], raw.pos[1], raw.pos[2]));
            rejected_samples_++;
            if (active_6dof_) {
                consec_non_6dof_++;
                if (consec_non_6dof_ >= kDrop6DofSamples) {
                    consec_6dof_ = 0;
                    consec_non_6dof_ = 0;
                    active_6dof_ = false;
                    has_last_pos_ = false;
                }
            } else {
                consec_6dof_ = 0;
            }
            return out;
        }

        // Determine hardware timestamp (ns); reject zero or backwards timestamps,
        // allowing a single >5s backward domain switch (sscTs -> sysTs at startup).
        uint64_t hw_ns = raw.ts_ns;
        // A separate callback delivers result 101 in microseconds.
        // Never let it consume the domain switch or advance the pose clock.
        // HTC also sends -1 on loss and startup. Do not seed the clock with it.
        if (hw_ns == 0 || hw_ns == UINT64_MAX || raw.result == 101) {
            rejected_samples_++;
            return out;
        }
        bool was_domain_reanchor = false;
        if (last_hw_ts_ns_ != 0 && hw_ns <= last_hw_ts_ns_) {
            if (!domain_reanchored_ && (last_hw_ts_ns_ - hw_ns) > 5000000000ULL) {
                domain_reanchored_ = true;
                was_domain_reanchor = true;
                has_anchor_ = false;
                last_pos_ts_ns_ = 0;
            } else {
                rejected_samples_++;
                return out;
            }
        }
        if (prev_finite_hw_ns_ != 0 && !was_domain_reanchor) {
            const int64_t dt_hw = static_cast<int64_t>(hw_ns) - static_cast<int64_t>(prev_finite_hw_ns_);
            if (std::llabs(dt_hw) > 50000000LL) {
                out.clock_step_detected = true;
                out.clock_step_delta_ns = dt_hw;
            }
        }
        prev_finite_hw_ns_ = hw_ns;
        last_hw_ts_ns_ = hw_ns;

        // Track minimum transport latency to anchor hw_ts_ns to CLOCK_BOOTTIME / CLOCK_MONOTONIC.
        int64_t obs_boot_off = rx_boot_ns - static_cast<int64_t>(hw_ns);
        int64_t obs_mono_off = rx_mono_ns - static_cast<int64_t>(hw_ns);
        if (!has_anchor_) {
            hw_to_boot_off_ns_ = obs_boot_off;
            hw_to_mono_off_ns_ = obs_mono_off;
            has_anchor_ = true;
        } else {
            int64_t err_b = obs_boot_off - hw_to_boot_off_ns_;
            int64_t err_m = obs_mono_off - hw_to_mono_off_ns_;
            if (std::llabs(err_b) > 50000000LL || std::llabs(err_m) > 50000000LL) {
                hw_to_boot_off_ns_ = obs_boot_off;
                hw_to_mono_off_ns_ = obs_mono_off;
            } else {
                hw_to_boot_off_ns_ += (err_b < 0) ? (err_b / 8) : (err_b / 64);
                hw_to_mono_off_ns_ += (err_m < 0) ? (err_m / 8) : (err_m / 64);
            }
        }
        int64_t sample_boot_ns = static_cast<int64_t>(hw_ns) + hw_to_boot_off_ns_;
        int64_t sample_mono_ns = static_cast<int64_t>(hw_ns) + hw_to_mono_off_ns_;
        if (sample_boot_ns > rx_boot_ns) sample_boot_ns = rx_boot_ns;
        if (sample_mono_ns > rx_mono_ns) sample_mono_ns = rx_mono_ns;

        // Normalize raw quaternion and transform head axes to OpenXR (+X right, +Y up, -Z forward).
        Quat q_raw = raw.rot;
        if (!q_raw.normalize()) {
            rejected_samples_++;
            return out;
        }

        Quat q_head = q_raw;
        float gx = raw.ang[0], gy = raw.ang[1], gz = raw.ang[2];
        static constexpr float kSqrtHalf = 0.7071067811865475f;
        if (frame_mode_ == kFrameImuToAndroid) {
            // R_imu2android = [[0,-1,0],[-1,0,0],[0,0,-1]] => q = (+sqrt(0.5), -sqrt(0.5), 0, 0)
            Quat q_c{kSqrtHalf, -kSqrtHalf, 0.0f, 0.0f};
            q_head = qmul(q_raw, q_c);
            q_head.normalize();
            gx = -raw.ang[1];
            gy = -raw.ang[0];
            gz = -raw.ang[2];
        } else if (frame_mode_ == kFrameRzPos90) {
            Quat q_c{0.0f, 0.0f, kSqrtHalf, kSqrtHalf};
            q_head = qmul(q_raw, q_c);
            q_head.normalize();
            gx = raw.ang[1];
            gy = -raw.ang[0];
            gz = raw.ang[2];
        }

        // Evaluate 6DoF lock condition with bounded position & jump rejection.
        const bool raw_6dof_bits =
            ((raw.status & kHorusStatus6DofPos) != 0) &&
            (raw.result == kHorusResult6DofLock) &&
            is_finite_vec3(raw.pos[0], raw.pos[1], raw.pos[2]) &&
            std::fabs(raw.pos[0]) <= kMaxPositionMeters &&
            std::fabs(raw.pos[1]) <= kMaxPositionMeters &&
            std::fabs(raw.pos[2]) <= kMaxPositionMeters;

        float pos_src[3] = {raw.pos[0], raw.pos[1], raw.pos[2]};
        if (is_finite_vec3(raw.pos[0], raw.pos[1], raw.pos[2]) &&
            std::fabs(raw.pos[0]) <= kMaxPositionMeters &&
            std::fabs(raw.pos[1]) <= kMaxPositionMeters &&
            std::fabs(raw.pos[2]) <= kMaxPositionMeters) {
            last_raw_pos_[0] = raw.pos[0];
            last_raw_pos_[1] = raw.pos[1];
            last_raw_pos_[2] = raw.pos[2];
            has_raw_pos_ = true;
        }
        if (raw_6dof_bits) {
            bool jump_ok = true;
            if (has_last_pos_ && active_6dof_) {
                int64_t dt_ns = static_cast<int64_t>(hw_ns) - static_cast<int64_t>(last_pos_ts_ns_);
                if (dt_ns > 0 && dt_ns <= kJumpWindowNs) {
                    float dx = raw.pos[0] - last_pos_[0];
                    float dy = raw.pos[1] - last_pos_[1];
                    float dz = raw.pos[2] - last_pos_[2];
                    if ((dx * dx + dy * dy + dz * dz) > (kMaxJumpMeters * kMaxJumpMeters)) {
                        jump_ok = false;
                        jump_rejects_++;
                    }
                }
            }
            if (jump_ok) {
                last_pos_[0] = raw.pos[0];
                last_pos_[1] = raw.pos[1];
                last_pos_[2] = raw.pos[2];
                last_pos_ts_ns_ = hw_ns;
                has_last_pos_ = true;
                consec_non_6dof_ = 0;
                if (consec_6dof_ < kPromote6DofSamples) consec_6dof_++;
                if (consec_6dof_ >= kPromote6DofSamples) {
                    if (!active_6dof_ && !has_recenter_) {
                        // First 6DoF lock: auto-recenter origin + yaw cleanly to (0,0,0) facing -Z.
                        apply_recenter_from(q_head, raw.pos);
                    }
                    active_6dof_ = true;
                }
            } else {
                // Single-frame teleportation spike: immediately drop back to 3DoF until re-stabilized.
                consec_6dof_ = 0;
                consec_non_6dof_ = 0;
                active_6dof_ = false;
                has_last_pos_ = false;
            }
        } else {
            if (active_6dof_ && has_last_pos_) {
                consec_non_6dof_++;
                if (consec_non_6dof_ < kDrop6DofSamples) {
                    // Hold last valid world position across brief transient (<10 ms) non-6DoF ticks.
                    pos_src[0] = last_pos_[0];
                    pos_src[1] = last_pos_[1];
                    pos_src[2] = last_pos_[2];
                } else {
                    consec_6dof_ = 0;
                    consec_non_6dof_ = 0;
                    active_6dof_ = false;
                    has_last_pos_ = false;
                }
            } else {
                consec_6dof_ = 0;
                consec_non_6dof_ = 0;
                active_6dof_ = false;
                has_last_pos_ = false;
            }
        }

        if (recenter_pending_) {
            if (active_6dof_) {
                apply_recenter_from(q_head, pos_src);
            } else {
                const bool preserve_unanchored = !has_recenter_;
                const float p_zero[3] = {0.0f, 0.0f, 0.0f};
                apply_recenter_from(q_head, p_zero);
                if (preserve_unanchored) {
                    has_recenter_ = false;
                }
            }
            recenter_pending_ = false;
        }

        // Apply world-yaw & origin recentering.
        last_valid_q_ = q_head;
        has_last_valid_q_ = true;
        last_hold_boot_ns_ = sample_boot_ns;
        Quat q_out = qmul(q_unyaw_, q_head);
        q_out.normalize();

        float px = 0.0f, py = 0.0f, pz = 0.0f;
        if (active_6dof_) {
            float dx = pos_src[0] - origin_world_[0];
            float dy = pos_src[1] - origin_world_[1];
            float dz = pos_src[2] - origin_world_[2];
            qrot(q_unyaw_, dx, dy, dz, px, py, pz);
            if (!is_finite_vec3(px, py, pz)) {
                px = py = pz = 0.0f;
                active_6dof_ = false;
            }
        }

        out.valid = true;
        out.is_6dof = active_6dof_;
        out.boot_ns = sample_boot_ns;
        out.mono_ns = sample_mono_ns;
        out.hw_ts_ns = hw_ns;
        out.q = q_out;
        out.gx = gx;
        out.gy = gy;
        out.gz = gz;
        out.px = px;
        out.py = py;
        out.pz = pz;
        return out;
    }

    // Instant 3DoF gyro hold used when SDSP LAMBDA_DR diverges to NaN (e.g. result=201)
    // while still delivering live 500 Hz angular velocity in raw.ang. Keeps /dev/vive_head_pose
    // smoothly rotating with VIVE_POSE_FLAG_6DOF_VALID cleared instead of freezing.
    ProcessedHeadPose synthesize_3dof_nan_hold(const HorusPoseSample& raw,
                                               int64_t rx_boot_ns,
                                               int64_t rx_mono_ns) {
        ProcessedHeadPose out{};
        if (!is_finite_vec3(raw.ang[0], raw.ang[1], raw.ang[2]) ||
            std::fabs(raw.ang[0]) > kMaxAngVelRadS ||
            std::fabs(raw.ang[1]) > kMaxAngVelRadS ||
            std::fabs(raw.ang[2]) > kMaxAngVelRadS) {
            return out;
        }
        active_6dof_ = false;
        consec_6dof_ = 0;
        consec_non_6dof_ = 0;
        has_last_pos_ = false;

        float gx = raw.ang[0], gy = raw.ang[1], gz = raw.ang[2];
        if (frame_mode_ == kFrameImuToAndroid) {
            gx = -raw.ang[1];
            gy = -raw.ang[0];
            gz = -raw.ang[2];
        } else if (frame_mode_ == kFrameRzPos90) {
            gx = raw.ang[1];
            gy = -raw.ang[0];
            gz = raw.ang[2];
        }

        if (!has_last_valid_q_) {
            last_valid_q_ = {0.0f, 0.0f, 0.0f, 1.0f};
            has_last_valid_q_ = true;
        }
        float dt = 0.0f;
        if (last_hold_boot_ns_ > 0 && rx_boot_ns > last_hold_boot_ns_) {
            const double raw_dt = static_cast<double>(rx_boot_ns - last_hold_boot_ns_) * 1e-9;
            if (raw_dt >= 0.0005 && raw_dt <= 0.05) {
                dt = static_cast<float>(raw_dt);
            } else if (raw_dt > 0.05) {
                dt = 0.05f;
            }
        }
        last_hold_boot_ns_ = rx_boot_ns;
        if (dt > 0.0f) {
            Quat dq{0.5f * gx * dt, 0.5f * gy * dt, 0.5f * gz * dt, 1.0f};
            last_valid_q_ = qmul(last_valid_q_, dq);
            last_valid_q_.normalize();
        }
        Quat q_out = qmul(q_unyaw_, last_valid_q_);
        q_out.normalize();

        out.valid = true;
        out.is_6dof = false;
        out.nan_fault = true;
        out.is_nan_hold = true;
        out.boot_ns = rx_boot_ns;
        out.mono_ns = rx_mono_ns;
        out.hw_ts_ns = (raw.ts_ns != 0 && raw.ts_ns != UINT64_MAX) ? raw.ts_ns : static_cast<uint64_t>(rx_boot_ns);
        out.q = q_out;
        out.gx = gx;
        out.gy = gy;
        out.gz = gz;
        out.px = 0.0f;
        out.py = 0.0f;
        out.pz = 0.0f;
        return out;
    }

private:
    void apply_recenter_from(const Quat& q_head, const float pos[3]) {
        float fx = 0.0f, fy = 0.0f, fz = 0.0f;
        qrot(q_head, 0.0f, 0.0f, -1.0f, fx, fy, fz);
        float horiz = std::sqrt(fx * fx + fz * fz);
        if (horiz > 1e-3f) {
            float yaw = std::atan2(-fx, -fz);
            q_unyaw_ = {0.0f, std::sin(-0.5f * yaw), 0.0f, std::cos(-0.5f * yaw)};
            q_unyaw_.normalize();
        } else {
            q_unyaw_ = {0.0f, 0.0f, 0.0f, 1.0f};
        }
        origin_world_[0] = pos[0];
        origin_world_[1] = pos[1];
        origin_world_[2] = pos[2];
        has_recenter_ = true;
    }

    HorusFrameMode frame_mode_ = kFrameImuToAndroid;
    bool     has_anchor_ = false;
    bool     domain_reanchored_ = false;
    int64_t  hw_to_boot_off_ns_ = 0;
    int64_t  hw_to_mono_off_ns_ = 0;
    uint64_t last_hw_ts_ns_ = 0;
    bool     has_recenter_ = false;
    bool     recenter_pending_ = false;
    float    origin_world_[3] = {0.0f, 0.0f, 0.0f};
    Quat     q_unyaw_{0.0f, 0.0f, 0.0f, 1.0f};
    int      consec_6dof_ = 0;
    int      consec_non_6dof_ = 0;
    bool     active_6dof_ = false;
    bool     has_last_pos_ = false;
    float    last_pos_[3] = {0.0f, 0.0f, 0.0f};
    uint64_t last_pos_ts_ns_ = 0;
    bool     has_raw_pos_ = false;
    float    last_raw_pos_[3] = {0.0f, 0.0f, 0.0f};
    bool     has_last_valid_q_ = false;
    Quat     last_valid_q_{0.0f, 0.0f, 0.0f, 1.0f};
    int64_t  last_hold_boot_ns_ = 0;
    uint64_t prev_finite_hw_ns_ = 0;
    uint64_t rejected_samples_ = 0;
    uint64_t jump_rejects_ = 0;
};

enum class NanRecoveryAction : int {
    kNone = 0,
    kRebuildMap = 1,          // WVR_SET_INFO_REBUILD_MAP (175) -> player_trigger_rebuild_map()
    kResetTracker = 2,        // WVR_SET_INFO_RESET (105) -> player_set_reset()
    kPowerCycleSanitize = 3,  // power(0) -> sanitize_mapdata_dir() -> power(1) + psensor resync
    kLatched3DofOnly = 4,     // Exhausted recovery budget for this boot; stay in 3DoF cleanly
};

// Bounded escalation ladder for persistent SDSP LAMBDA_DR NaN faults (e.g. result=201).
// Never called from the 500 Hz pose callback; evaluated on horus_engine_loop's control thread.
//
// Cycle accounting is charged when kPowerCycleSanitize is DISPATCHED (not when a later NaN
// sample observes the cycle ended), because the daemon's power cycle stops tracking and clears
// nan_fault_active, so the post-cycle "still NaN" sample that used to close a cycle may never
// arrive. A NaN episode (and step_) is only reset after kStableFiniteNs of sustained finite
// poses, so isolated startup/transient finite frames between NaN bursts cannot rewind the ladder.
// cycles_ is never reset except by reset_for_boot()/restore_cycles(), and once
// kMaxCyclesPerBoot power cycles have been spent the next qualifying NaN episode latches 3DoF.
class HorusNanRecoveryLadder {
public:
    static constexpr int64_t kTriggerNanNs      = 3000000000LL;  // 3 s NaN before first action
    static constexpr int64_t kStepObserveNs     = 5000000000LL;  // 5 s to verify finite pose recovery
    static constexpr int64_t kStableFiniteNs    = 5000000000LL;  // 5 s sustained finite ends an episode
    static constexpr int64_t kCycleCooldownNs   = 30000000000LL; // 30 s cooldown after each power cycle
    static constexpr int     kMaxCyclesPerBoot  = 3;

    void reset_for_boot() {
        nan_active_ = false;
        nan_since_ns_ = 0;
        finite_since_ns_ = -1;
        last_action_ns_ = 0;
        cooldown_until_ns_ = 0;
        step_ = 0;
        cycles_ = 0;
        latched_3dof_ = false;
    }

    // Seed the per-boot cycle count persisted across a daemon respawn (tmpfs counter).
    void restore_cycles(int cycles, int64_t now_ns) {
        if (cycles < 0) cycles = 0;
        if (cycles > kMaxCyclesPerBoot) cycles = kMaxCyclesPerBoot;
        cycles_ = cycles;
        if (cycles_ > 0) cooldown_until_ns_ = now_ns + kCycleCooldownNs;
    }

    bool latched_3dof() const { return latched_3dof_; }
    int cycles() const { return cycles_; }
    int step() const { return step_; }
    bool in_cooldown(int64_t now_ns) const { return now_ns < cooldown_until_ns_; }

    NanRecoveryAction evaluate(bool nan_present, bool tracking_running, bool worn, int64_t now_ns) {
        if (latched_3dof_) return NanRecoveryAction::kNone;
        if (!nan_present) {
            note_finite(now_ns);
            return NanRecoveryAction::kNone;
        }
        finite_since_ns_ = -1;
        if (!tracking_running || !worn) return NanRecoveryAction::kNone;
        if (now_ns < cooldown_until_ns_) return NanRecoveryAction::kNone;
        if (!nan_active_) {
            nan_active_ = true;
            nan_since_ns_ = now_ns;
            return NanRecoveryAction::kNone;
        }
        if (step_ == 0) {
            if (now_ns - nan_since_ns_ < kTriggerNanNs) return NanRecoveryAction::kNone;
            if (cycles_ >= kMaxCyclesPerBoot) {
                latched_3dof_ = true;
                return NanRecoveryAction::kLatched3DofOnly;
            }
            step_ = 1;
            last_action_ns_ = now_ns;
            return NanRecoveryAction::kRebuildMap;
        }
        if (now_ns - last_action_ns_ < kStepObserveNs) return NanRecoveryAction::kNone;
        if (step_ == 1) {
            step_ = 2;
            last_action_ns_ = now_ns;
            return NanRecoveryAction::kResetTracker;
        }
        // step_ == 2: final rung. Charge the cycle and arm the cooldown at dispatch time.
        cycles_++;
        step_ = 0;
        nan_active_ = false;
        nan_since_ns_ = 0;
        last_action_ns_ = now_ns;
        cooldown_until_ns_ = now_ns + kCycleCooldownNs;
        return NanRecoveryAction::kPowerCycleSanitize;
    }

private:
    void note_finite(int64_t now_ns) {
        if (finite_since_ns_ < 0) finite_since_ns_ = now_ns;
        if (now_ns - finite_since_ns_ >= kStableFiniteNs) {
            nan_active_ = false;
            nan_since_ns_ = 0;
            step_ = 0;
        }
    }

    bool    nan_active_ = false;
    int64_t nan_since_ns_ = 0;
    int64_t finite_since_ns_ = -1;
    int64_t last_action_ns_ = 0;
    int64_t cooldown_until_ns_ = 0;
    int     step_ = 0;
    int     cycles_ = 0;
    bool    latched_3dof_ = false;
};

// Per-boot NaN power-cycle counter persisted on tmpfs (/dev is cleared on every boot) so a
// clean daemon exit+init respawn cannot reset the ladder budget and loop forever.
// Missing file -> 0 (first start this boot). Unreadable/garbled -> kMaxCyclesPerBoot (fail closed).
static inline int read_nan_cycle_counter(const char* path) {
    FILE* f = std::fopen(path, "re");
    if (!f) return (errno == ENOENT) ? 0 : HorusNanRecoveryLadder::kMaxCyclesPerBoot;
    char buf[32] = {};
    const size_t n = std::fread(buf, 1, sizeof(buf) - 1, f);
    std::fclose(f);
    if (n == 0) return HorusNanRecoveryLadder::kMaxCyclesPerBoot;
    char* end = nullptr;
    errno = 0;
    const long v = std::strtol(buf, &end, 10);
    if (errno != 0 || end == buf || (*end != '\0' && *end != '\n') ||
        v < 0 || v > HorusNanRecoveryLadder::kMaxCyclesPerBoot) {
        return HorusNanRecoveryLadder::kMaxCyclesPerBoot;
    }
    return static_cast<int>(v);
}

static inline bool write_nan_cycle_counter(const char* path, int cycles) {
    if (cycles < 0) cycles = 0;
    if (cycles > HorusNanRecoveryLadder::kMaxCyclesPerBoot) cycles = HorusNanRecoveryLadder::kMaxCyclesPerBoot;
    char tmp[512];
    if (std::snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= static_cast<int>(sizeof(tmp))) return false;
    FILE* f = std::fopen(tmp, "we");
    if (!f) return false;
    const bool wrote = std::fprintf(f, "%d\n", cycles) > 0;
    const bool closed = std::fclose(f) == 0;
    if (!wrote || !closed || std::rename(tmp, path) != 0) {
        (void)std::remove(tmp);
        return false;
    }
    return true;
}

// Poll fd for readability in short slices so a shutdown request (quit) is honoured within
// slice_ms instead of blocking for the full timeout. Returns 1 readable, 0 timeout, -1 error/quit.
static inline int poll_readable_interruptible(int fd, int total_ms, int slice_ms,
                                              const std::atomic<bool>& quit) {
    if (slice_ms <= 0) slice_ms = 200;
    int remaining = total_ms;
    while (remaining > 0) {
        if (quit.load(std::memory_order_acquire)) return -1;
        const int wait_ms = remaining < slice_ms ? remaining : slice_ms;
        pollfd pfd{fd, POLLIN, 0};
        const int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr > 0) {
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
            return 1;
        }
        remaining -= wait_ms;
    }
    return quit.load(std::memory_order_acquire) ? -1 : 0;
}

// Unpack one 10-bit pixel at column x (0..src_w-1) from a MIPI RAW10 row.
static inline int read_raw10_px(const uint8_t* row, int x) {
    const int grp = (x >> 2) * 5;
    const int rem = x & 3;
    return (static_cast<int>(row[grp + rem]) << 2) | ((row[grp + 4] >> (rem * 2)) & 3);
}

struct Raw10ConvertStats {
    float raw_luma_mean = 0.0f;
    int   raw_luma_max  = 0;
    float gain_r        = 1.0f;
    float gain_g        = 1.0f;
    float gain_b        = 1.0f;
};

// Fast 10-bit MIPI RAW10 RGGB Bayer -> RGBA8888 full-color demosaic + gray-world AWB + sRGB gamma.
// Supports 2328x1748 (row_bytes=2912) -> 960x720 with optional 180-degree rotation.
static inline Raw10ConvertStats convert_raw10_rggb_to_rgba(
    const uint8_t* src, int src_w, int src_h, int row_bytes,
    uint32_t* dst, int dst_w, int dst_h, int dst_stride,
    bool flip_180 = false, int black_level = 64)
{
    Raw10ConvertStats st{};
    if (!src || !dst || src_w < 4 || src_h < 4 || row_bytes < (src_w * 5) / 4 ||
        dst_w <= 0 || dst_h <= 0 || dst_stride < dst_w) {
        return st;
    }

    // 1. Subsampled pass (every 16x16 Bayer quad) for black-subtracted R/G/B means (AWB + auto-gain).
    double sum_r = 0.0, sum_g = 0.0, sum_b = 0.0;
    int cnt = 0;
    int max_v = 0;
    for (int y = 0; y + 1 < src_h; y += 16) {
        const uint8_t* r0 = src + static_cast<size_t>(y) * static_cast<size_t>(row_bytes);
        const uint8_t* r1 = r0 + row_bytes;
        for (int x = 0; x + 1 < src_w; x += 16) {
            int p00 = std::max(0, read_raw10_px(r0, x) - black_level);
            int p01 = std::max(0, read_raw10_px(r0, x + 1) - black_level);
            int p10 = std::max(0, read_raw10_px(r1, x) - black_level);
            int p11 = std::max(0, read_raw10_px(r1, x + 1) - black_level);
            int g = (p01 + p10) >> 1;
            sum_r += p00;
            sum_g += g;
            sum_b += p11;
            if (p00 > max_v) max_v = p00;
            if (g > max_v) max_v = g;
            if (p11 > max_v) max_v = p11;
            cnt++;
        }
    }
    const float mean_r = (cnt > 0) ? static_cast<float>(sum_r / cnt) : 0.0f;
    const float mean_g = (cnt > 0) ? static_cast<float>(sum_g / cnt) : 0.0f;
    const float mean_b = (cnt > 0) ? static_cast<float>(sum_b / cnt) : 0.0f;
    st.raw_luma_mean = mean_g;
    st.raw_luma_max  = max_v;

    // 2. Compute smooth auto-exposure gain targeting ~220/960 linear green (~55% sRGB midtone),
    //    plus bounded gray-world AWB gains.
    float base_gain = 1.0f;
    if (mean_g > 1.5f) {
        base_gain = 220.0f / mean_g;
        if (base_gain < 0.25f) base_gain = 0.25f;
        if (base_gain > 12.0f) base_gain = 12.0f;
    }
    float wb_r = 1.0f, wb_b = 1.0f;
    if (mean_g > 4.0f && mean_r > 2.0f && mean_b > 2.0f) {
        wb_r = std::clamp(mean_g / mean_r, 0.70f, 2.20f);
        wb_b = std::clamp(mean_g / mean_b, 0.70f, 2.20f);
    }
    st.gain_r = base_gain * wb_r;
    st.gain_g = base_gain;
    st.gain_b = base_gain * wb_b;

    // Precompute 10-bit -> 8-bit sRGB gamma LUTs for R, G, B (fast 1024-entry table lookups!).
    uint8_t lut_r[1024], lut_g[1024], lut_b[1024];
    const float inv_range = 1.0f / static_cast<float>(1023 - black_level);
    for (int i = 0; i < 1024; ++i) {
        float lin = (i > black_level) ? (static_cast<float>(i - black_level) * inv_range) : 0.0f;
        auto to_srgb = [](float v) -> uint8_t {
            if (v <= 0.0f) return 0U;
            if (v >= 1.0f) return 255U;
            float s = std::pow(v, 1.0f / 2.2f);
            int q = static_cast<int>(s * 255.0f + 0.5f);
            return static_cast<uint8_t>(std::clamp(q, 0, 255));
        };
        lut_r[i] = to_srgb(lin * st.gain_r);
        lut_g[i] = to_srgb(lin * st.gain_g);
        lut_b[i] = to_srgb(lin * st.gain_b);
    }

    // 3. Nearest-quad RGGB Bayer demosaic + resize into dst_w x dst_h RGBA8888.
    //    Precompute horizontal group/offset indices (sx is always even, so rem in {0, 2}).
    const int max_qx = (src_w / 2) - 1;
    const int max_qy = (src_h / 2) - 1;
    const int safe_dst_w = std::min(dst_w, 2048);
    int x_grp[2048];
    uint8_t x_rem[2048];
    for (int dx = 0; dx < safe_dst_w; ++dx) {
        int qx = (dx * (max_qx + 1)) / dst_w;
        if (flip_180) qx = max_qx - qx;
        const int sx = std::clamp(qx * 2, 0, src_w - 2);
        x_grp[dx] = (sx >> 2) * 5;
        x_rem[dx] = static_cast<uint8_t>(sx & 3);
    }
    for (int dy = 0; dy < dst_h; ++dy) {
        int qy = (dy * (max_qy + 1)) / dst_h;
        if (flip_180) qy = max_qy - qy;
        const int sy = std::clamp(qy * 2, 0, src_h - 2);
        const uint8_t* r0 = src + static_cast<size_t>(sy) * static_cast<size_t>(row_bytes);
        const uint8_t* r1 = r0 + row_bytes;
        uint32_t* out_row = dst + static_cast<size_t>(dy) * static_cast<size_t>(dst_stride);

        for (int dx = 0; dx < safe_dst_w; ++dx) {
            const int g = x_grp[dx];
            const int rem = x_rem[dx];
            const int s0 = rem * 2;
            const int s1 = (rem + 1) * 2;
            const uint8_t lsb0 = r0[g + 4];
            const uint8_t lsb1 = r1[g + 4];
            const int r10  = (static_cast<int>(r0[g + rem]) << 2) | ((lsb0 >> s0) & 3);
            const int gr10 = (static_cast<int>(r0[g + rem + 1]) << 2) | ((lsb0 >> s1) & 3);
            const int gb10 = (static_cast<int>(r1[g + rem]) << 2) | ((lsb1 >> s0) & 3);
            const int b10  = (static_cast<int>(r1[g + rem + 1]) << 2) | ((lsb1 >> s1) & 3);
            const int g10  = (gr10 + gb10) >> 1;

            const uint32_t R = lut_r[r10];
            const uint32_t G = lut_g[g10];
            const uint32_t B = lut_b[b10];
            out_row[dx] = 0xFF000000U | (B << 16) | (G << 8) | R;
        }
    }
    return st;
}

struct IspYuvConvertStats {
    float luma_mean = 0.0f;
    int   luma_max  = 0;
};

// High-sharpness fixed-point bilinear resampling of Spectra 480 Hardware-ISP NV21/NV12
// (2328x1748, stride=2368, scanlines=1792) -> RGBA8888 (e.g., 1280x960) with BT.601 full-range matrix.
static inline IspYuvConvertStats convert_nv21_bilinear_to_rgba(
    const uint8_t* src, int src_w, int src_h, int src_stride, int src_scanlines,
    uint32_t* dst, int dst_w, int dst_h, int dst_stride,
    bool flip_180 = false, bool uv_is_nv12 = false)
{
    IspYuvConvertStats st{};
    if (!src || !dst || src_w < 4 || src_h < 4 || src_stride < src_w || src_scanlines < src_h ||
        dst_w <= 0 || dst_h <= 0 || dst_stride < dst_w) {
        return st;
    }

    const uint8_t* uv_base = src + static_cast<size_t>(src_stride) * static_cast<size_t>(src_scanlines);

    // Quick 32x32 subsampled luminance stats for telemetry.
    int64_t y_sum = 0;
    int y_cnt = 0;
    int y_max = 0;
    for (int y = 0; y < src_h; y += 32) {
        const uint8_t* yr = src + static_cast<size_t>(y) * static_cast<size_t>(src_stride);
        for (int x = 0; x < src_w; x += 32) {
            int v = yr[x];
            y_sum += v;
            if (v > y_max) y_max = v;
            y_cnt++;
        }
    }
    st.luma_mean = (y_cnt > 0) ? (static_cast<float>(y_sum) / static_cast<float>(y_cnt)) : 0.0f;
    st.luma_max  = y_max;

    const int safe_dst_w = std::min(dst_w, 2048);
    int x0_lut[2048];
    int wx_lut[2048];
    int uvx_lut[2048];

    const uint32_t step_x = (dst_w > 1)
        ? static_cast<uint32_t>((static_cast<uint64_t>(src_w - 1) << 16) / static_cast<uint64_t>(dst_w - 1))
        : 0U;
    const uint32_t step_y = (dst_h > 1)
        ? static_cast<uint32_t>((static_cast<uint64_t>(src_h - 1) << 16) / static_cast<uint64_t>(dst_h - 1))
        : 0U;

    const int max_x = src_w - 2;
    const int max_y = src_h - 2;
    const int max_uvx = (src_w - 2) & ~1;
    const int max_uvy = (src_h / 2) - 1;

    for (int dx = 0; dx < safe_dst_w; ++dx) {
        int sdx = flip_180 ? (dst_w - 1 - dx) : dx;
        uint32_t fx = static_cast<uint32_t>(sdx) * step_x;
        int ix = static_cast<int>(fx >> 16);
        int wx = static_cast<int>((fx >> 8) & 0xFFU);
        if (ix > max_x) { ix = max_x; wx = 255; }
        x0_lut[dx] = ix;
        wx_lut[dx] = wx;
        int uvx = ((ix + ((wx >= 128) ? 1 : 0)) & ~1);
        if (uvx > max_uvx) uvx = max_uvx;
        uvx_lut[dx] = uvx;
    }

    for (int dy = 0; dy < dst_h; ++dy) {
        int sdy = flip_180 ? (dst_h - 1 - dy) : dy;
        uint32_t fy = static_cast<uint32_t>(sdy) * step_y;
        int iy = static_cast<int>(fy >> 16);
        int wy = static_cast<int>((fy >> 8) & 0xFFU);
        if (iy > max_y) { iy = max_y; wy = 255; }
        const int iwy = 256 - wy;

        const uint8_t* y0 = src + static_cast<size_t>(iy) * static_cast<size_t>(src_stride);
        const uint8_t* y1 = y0 + src_stride;
        int uvy = (iy + ((wy >= 128) ? 1 : 0)) >> 1;
        if (uvy > max_uvy) uvy = max_uvy;
        const uint8_t* uvr = uv_base + static_cast<size_t>(uvy) * static_cast<size_t>(src_stride);
        uint32_t* out_row = dst + static_cast<size_t>(dy) * static_cast<size_t>(dst_stride);

        for (int dx = 0; dx < safe_dst_w; ++dx) {
            const int ix = x0_lut[dx];
            const int wx = wx_lut[dx];
            const int iwx = 256 - wx;
            const int top = y0[ix] * iwx + y0[ix + 1] * wx;
            const int bot = y1[ix] * iwx + y1[ix + 1] * wx;
            const int yv  = (top * iwy + bot * wy + 32768) >> 16;

            const int uvx = uvx_lut[dx];
            const int b0 = static_cast<int>(uvr[uvx]);
            const int b1 = static_cast<int>(uvr[uvx + 1]);
            const int u = (uv_is_nv12 ? b0 : b1) - 128;
            const int v = (uv_is_nv12 ? b1 : b0) - 128;

            int r = yv + ((359 * v) >> 8);
            int g = yv - ((88 * u + 183 * v) >> 8);
            int b = yv + ((454 * u) >> 8);
            const uint32_t R = static_cast<uint32_t>(std::clamp(r, 0, 255));
            const uint32_t G = static_cast<uint32_t>(std::clamp(g, 0, 255));
            const uint32_t B = static_cast<uint32_t>(std::clamp(b, 0, 255));
            out_row[dx] = 0xFF000000U | (B << 16) | (G << 8) | R;
        }
    }
    return st;
}

// Fast bilinear downsample of Spectra 480 Hardware-ISP NV21/NV12 -> tight dst_w x dst_h NV21/NV12
// (used to feed virtual Camera2 HAL shared memory concurrently with passthrough).
static inline void downsample_nv21_bilinear(
    const uint8_t* src, int src_w, int src_h, int src_stride, int src_scanlines,
    uint8_t* dst, int dst_w, int dst_h,
    bool flip_180 = false)
{
    if (!src || !dst || src_w < 4 || src_h < 4 || src_stride < src_w || src_scanlines < src_h ||
        dst_w < 2 || dst_h < 2 || (dst_w & 1) != 0 || (dst_h & 1) != 0) {
        return;
    }
    const uint8_t* src_uv = src + static_cast<size_t>(src_stride) * static_cast<size_t>(src_scanlines);
    uint8_t* dst_uv = dst + static_cast<size_t>(dst_w) * static_cast<size_t>(dst_h);

    const int safe_dst_w = std::min(dst_w, 2048);
    int x0_lut[2048];
    int wx_lut[2048];
    const uint32_t step_x = static_cast<uint32_t>((static_cast<uint64_t>(src_w - 1) << 16) / static_cast<uint64_t>(dst_w - 1));
    const uint32_t step_y = static_cast<uint32_t>((static_cast<uint64_t>(src_h - 1) << 16) / static_cast<uint64_t>(dst_h - 1));
    const int max_x = src_w - 2;
    const int max_y = src_h - 2;

    for (int dx = 0; dx < safe_dst_w; ++dx) {
        int sdx = flip_180 ? (dst_w - 1 - dx) : dx;
        uint32_t fx = static_cast<uint32_t>(sdx) * step_x;
        int ix = static_cast<int>(fx >> 16);
        int wx = static_cast<int>((fx >> 8) & 0xFFU);
        if (ix > max_x) { ix = max_x; wx = 255; }
        x0_lut[dx] = ix;
        wx_lut[dx] = wx;
    }
    for (int dy = 0; dy < dst_h; ++dy) {
        int sdy = flip_180 ? (dst_h - 1 - dy) : dy;
        uint32_t fy = static_cast<uint32_t>(sdy) * step_y;
        int iy = static_cast<int>(fy >> 16);
        int wy = static_cast<int>((fy >> 8) & 0xFFU);
        if (iy > max_y) { iy = max_y; wy = 255; }
        const int iwy = 256 - wy;
        const uint8_t* y0 = src + static_cast<size_t>(iy) * static_cast<size_t>(src_stride);
        const uint8_t* y1 = y0 + src_stride;
        uint8_t* dr = dst + static_cast<size_t>(dy) * static_cast<size_t>(dst_w);
        for (int dx = 0; dx < safe_dst_w; ++dx) {
            const int ix = x0_lut[dx];
            const int wx = wx_lut[dx];
            const int iwx = 256 - wx;
            const int top = y0[ix] * iwx + y0[ix + 1] * wx;
            const int bot = y1[ix] * iwx + y1[ix + 1] * wx;
            dr[dx] = static_cast<uint8_t>((top * iwy + bot * wy + 32768) >> 16);
        }
    }

    const int src_cw = src_w / 2;
    const int src_ch = src_h / 2;
    const int dst_cw = dst_w / 2;
    const int dst_ch = dst_h / 2;
    for (int cy = 0; cy < dst_ch; ++cy) {
        int scy = (cy * src_ch) / dst_ch;
        if (flip_180) scy = src_ch - 1 - scy;
        const uint8_t* suv = src_uv + static_cast<size_t>(scy) * static_cast<size_t>(src_stride);
        uint8_t* duv = dst_uv + static_cast<size_t>(cy) * static_cast<size_t>(dst_w);
        for (int cx = 0; cx < dst_cw; ++cx) {
            int scx = (cx * src_cw) / dst_cw;
            if (flip_180) scx = src_cw - 1 - scx;
            duv[cx * 2 + 0] = suv[scx * 2 + 0];
            duv[cx * 2 + 1] = suv[scx * 2 + 1];
        }
    }
}

// Gates post-init Horus hand wvr_set_info / LibPropProxy sync on actual hand-engine callback
// readiness (horus_hand_count > 0) with bounded retries if the proxy pointer is not yet ready.
class HandPostInitSync {
public:
    static constexpr int kMaxAttempts = 20;

    bool should_apply(bool has_set_info, uint64_t hand_cb_count) const {
        return !applied_ && !exhausted() && has_set_info && hand_cb_count > 0;
    }
    void record_attempt(bool dispatched) {
        if (dispatched) {
            applied_ = true;
        } else if (attempts_ < kMaxAttempts) {
            attempts_++;
        }
    }
    void mark_applied() { applied_ = true; }
    bool applied() const { return applied_; }
    bool exhausted() const { return !applied_ && attempts_ >= kMaxAttempts; }
    int attempts() const { return attempts_; }

private:
    bool applied_ = false;
    int attempts_ = 0;
};

// .965 ControlIR::set_status/check_ir_pattern/_genetare_pattern, 0x14e6a8..0x14eed0.
// Copy the supported hand-containing modes without mutating the vendor ControlIR object/cache
// from another thread; the vendor image callback owns that object and may reset its pattern.
struct HandIrContext {
    int pl = -1, rs = -1, same = -1, ht = -1, ll = -1, fps = 0;
    int eye_status = -1, scene_power = -1, hand_power = -1, linecount = 0;
};
struct HandIrPlan {
    uint8_t bytes[10] = {};
    uint32_t size = 0;
    int mode = 0, linecount = 0, fps_arg = 0;
    bool valid() const { return size != 0; }
};
static inline HandIrPlan make_hand_ir_plan(const HandIrContext& c) {
    HandIrPlan p{};
    // Only the verified default power levels and 50/60 FPS paths are admitted.
    if (c.eye_status != 0 || c.scene_power != 3 || c.hand_power != 1 ||
        c.linecount < 1 || c.linecount > 187 || (c.fps != 50 && c.fps != 60) ||
        c.pl < 0 || c.pl > 1 || c.rs < 0 || c.rs > 2 ||
        c.same < 0 || c.same > 1 || c.ht != 1 || c.ll != 1) return p;
    const bool alternate = c.rs == 1 || c.rs == 2;
    if (!alternate && c.same) return p; // Vendor selector returns mode 0 here.
    const bool bank2 = alternate && !c.same;
    p.mode = c.pl ? (bank2 ? (c.fps == 50 ? 8 : 5) : (c.fps == 50 ? 7 : 4))
                  : (bank2 ? 2 : 1);
    static constexpr uint8_t patterns[][10] = {
        {}, {0,4}, {0,16}, {}, {12,4,0,4,0,4}, {12,16,0,16,0,16},
        {}, {12,4,0,4}, {12,16,0,16,0,28,0,16,0,16}
    };
    static constexpr uint32_t sizes[] = {0,2,2,0,6,6,0,4,10};
    p.size = sizes[p.mode];
    std::memcpy(p.bytes, patterns[p.mode], p.size);
    p.linecount = c.linecount;
    p.fps_arg = c.fps / 2;
    return p;
}

// A dispatch return is NOT hardware acceptance: libir reports that via SSC event 0x401.
// Bound retries/state-change resubmissions and never expose an "applied" latch.
class HandIrDispatch {
public:
    static constexpr int kMaxAttempts = 20;
    bool should_submit(const HandIrPlan& p, uint32_t vendor_epoch, int64_t now_ns) const {
        return p.valid() && attempts_ < kMaxAttempts && now_ns >= next_ns_ &&
            (!submitted_ || vendor_epoch != epoch_ || p.mode != last_.mode ||
             p.linecount != last_.linecount || p.fps_arg != last_.fps_arg);
    }
    void record(const HandIrPlan& p, uint32_t vendor_epoch, int64_t now_ns, bool dispatched) {
        if (attempts_ >= kMaxAttempts) return;
        ++attempts_;
        last_ = p;
        epoch_ = vendor_epoch;
        next_ns_ = now_ns + 1000000000LL;
        submitted_ = dispatched;
    }
    int attempts() const { return attempts_; }
private:
    HandIrPlan last_{};
    uint32_t epoch_ = 0;
    int attempts_ = 0;
    int64_t next_ns_ = 0;
    bool submitted_ = false;
};

struct PoseDriftWindow {
    float seconds = 0, raw_y_deg_s = 0, shm_y_deg_s = 0;
    float raw_dx = 0, shm_dx = 0, max_gyro = 0;
    bool all_static = false;
};
// Five-second relative world-Y rotations avoid quaternion-sign and heading-wrap artifacts.
// These are diagnostics only: a vendor static_state bit does not certify accurate poses.
class PoseDriftDiagnostics {
public:
    bool update(const HorusPoseSample& raw, const Quat& shm_q, float shm_x, PoseDriftWindow& w) {
        if (!raw.rot.is_finite_unit() || !shm_q.is_finite_unit() ||
            !is_finite_vec3(raw.ang[0], raw.ang[1], raw.ang[2]) ||
            !std::isfinite(raw.pos[0]) || !std::isfinite(shm_x) || raw.ts_ns == 0) {
            start_ = 0;
            return false;
        }
        const float gyro = std::sqrt(raw.ang[0]*raw.ang[0] + raw.ang[1]*raw.ang[1] + raw.ang[2]*raw.ang[2]);
        if (start_ == 0 || raw.ts_ns <= last_ || raw.ts_ns - last_ > 1000000000ULL) {
            begin(raw, shm_q, shm_x, gyro);
            return false;
        }
        last_ = raw.ts_ns;
        max_gyro_ = std::max(max_gyro_, gyro);
        all_static_ = all_static_ && (raw.status & kHorusStatusStatic) != 0;
        if (raw.ts_ns - start_ < 5000000000ULL) return false;
        w.seconds = static_cast<float>(raw.ts_ns - start_) * 1e-9f;
        w.raw_y_deg_s = relative_y(raw.rot, raw_q_) / w.seconds;
        w.shm_y_deg_s = relative_y(shm_q, shm_q_) / w.seconds;
        w.raw_dx = raw.pos[0] - raw_x_;
        w.shm_dx = shm_x - shm_x_;
        w.max_gyro = max_gyro_;
        w.all_static = all_static_;
        begin(raw, shm_q, shm_x, gyro);
        return true;
    }
private:
    static float relative_y(Quat q, Quat prev) {
        q.normalize(); prev.normalize();
        Quat d = qmul(q, {-prev.x, -prev.y, -prev.z, prev.w});
        if (d.w < 0) { d.y = -d.y; d.w = -d.w; }
        return 2.0f * std::atan2(d.y, d.w) * 57.2957795131f;
    }
    void begin(const HorusPoseSample& r, const Quat& q, float x, float gyro) {
        start_ = last_ = r.ts_ns; raw_q_ = r.rot; shm_q_ = q;
        raw_x_ = r.pos[0]; shm_x_ = x; max_gyro_ = gyro;
        all_static_ = (r.status & kHorusStatusStatic) != 0;
    }
    uint64_t start_ = 0, last_ = 0;
    Quat raw_q_{}, shm_q_{};
    float raw_x_ = 0, shm_x_ = 0, max_gyro_ = 0;
    bool all_static_ = false;
};

} // namespace vive_horus
