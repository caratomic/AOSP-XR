#pragma once
#include "vive_hand_pose_shm.h"
#include "vive_horus_6dof_core.h"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace vive_hand {

// Verified byte offsets of HTC .965 libhorusd.so HorusPose_t (sizeof == 0xE60 == 3680 bytes)
// as populated by player_gesture_callback() and transformed by apply_coordinate_transform_hand().
static constexpr size_t kHorusHandPoseSize       = 0xE60U;
static constexpr size_t kHorusHandOffTs          = 0x000U; // int64_t
static constexpr size_t kHorusHandOffResult      = 0x008U; // int32_t
static constexpr size_t kHorusHandOffLeftState   = 0x00CU; // int32_t (0=VALID, !=0 INVALID per LogcatHandInfo)
static constexpr size_t kHorusHandOffRightState  = 0x010U; // int32_t (0=VALID, !=0 INVALID per LogcatHandInfo)
static constexpr int32_t kHorusHandStateValid    = 0;
static constexpr int32_t kHorusHandStateInvalid  = 1;
static constexpr size_t kHorusHandOffLeftRoot    = 0x014U; // 32B root pose
static constexpr size_t kHorusHandOffLeftJoints  = 0x034U; // 31 x 32B joint poses ([0..25] = OpenXR 26 joints)
static constexpr size_t kHorusHandOffRightRoot   = 0x414U; // 32B root pose
static constexpr size_t kHorusHandOffRightJoints = 0x434U; // 31 x 32B joint poses ([0..25] = OpenXR 26 joints)
static constexpr size_t kHorusHandJointStride    = 0x020U; // 32 bytes: float pos[3], float aux, float qw, qx, qy, qz
static constexpr size_t kHorusHandOffLeftGest    = 0xE14U; // float (cast to int gesture type)
static constexpr size_t kHorusHandOffRightGest   = 0xE34U; // float (cast to int gesture type)
static constexpr size_t kHorusHandOffHwTs        = 0xE48U; // int64_t
static constexpr size_t kHorusHandOffFrameCnt    = 0xE54U; // uint32_t

// OpenXR XR_HAND_JOINT_*_EXT [0..25] indices (confirmed matching HTC Horus fingertip mask 0x02108420 = bits 5,10,15,20,25).
enum HandJointIdx : int {
    kJointPalm               = 0,
    kJointWrist              = 1,
    kJointThumbMetacarpal    = 2,
    kJointThumbProximal      = 3,
    kJointThumbDistal        = 4,
    kJointThumbTip           = 5,
    kJointIndexMetacarpal    = 6,
    kJointIndexProximal      = 7,
    kJointIndexIntermediate  = 8,
    kJointIndexDistal        = 9,
    kJointIndexTip           = 10,
    kJointMiddleMetacarpal   = 11,
    kJointMiddleProximal     = 12,
    kJointMiddleIntermediate = 13,
    kJointMiddleDistal       = 14,
    kJointMiddleTip          = 15,
    kJointRingMetacarpal     = 16,
    kJointRingProximal       = 17,
    kJointRingIntermediate   = 18,
    kJointRingDistal         = 19,
    kJointRingTip            = 20,
    kJointLittleMetacarpal   = 21,
    kJointLittleProximal     = 22,
    kJointLittleIntermediate = 23,
    kJointLittleDistal       = 24,
    kJointLittleTip          = 25,
};

// Anatomical joint radii in meters (aligned with OpenXR hand-tracking defaults).
static constexpr float kAnatomicalJointRadii[kNumJoints] = {
    0.025f, // 0  PALM
    0.024f, // 1  WRIST
    0.014f, 0.012f, 0.010f, 0.008f, // 2..5   THUMB
    0.013f, 0.011f, 0.009f, 0.008f, 0.007f, // 6..10  INDEX
    0.013f, 0.011f, 0.009f, 0.008f, 0.007f, // 11..15 MIDDLE
    0.012f, 0.010f, 0.009f, 0.008f, 0.007f, // 16..20 RING
    0.011f, 0.009f, 0.008f, 0.007f, 0.006f, // 21..25 LITTLE
};

// Convert unit quaternion (x,y,z,w) to Rodrigues axis-angle vector (radians) for OpenPX Opx_Pose_t.
static inline void quat_to_rodrigues(const vive_horus::Quat& q_in, float out_rot[3]) {
    vive_horus::Quat q = q_in;
    if (!q.normalize()) {
        out_rot[0] = out_rot[1] = out_rot[2] = 0.0f;
        return;
    }
    if (q.w < 0.0f) {
        q.x = -q.x; q.y = -q.y; q.z = -q.z; q.w = -q.w;
    }
    const float sin_half = std::sqrt(q.x * q.x + q.y * q.y + q.z * q.z);
    if (sin_half < 1e-6f) {
        out_rot[0] = 2.0f * q.x;
        out_rot[1] = 2.0f * q.y;
        out_rot[2] = 2.0f * q.z;
        return;
    }
    const float angle = 2.0f * std::atan2(sin_half, q.w);
    const float scale = angle / sin_half;
    out_rot[0] = q.x * scale;
    out_rot[1] = q.y * scale;
    out_rot[2] = q.z * scale;
}

// Build a unit quaternion whose -Z axis points along unit vector `fwd` and +Y aligns with world up.
static inline vive_horus::Quat look_rotation_neg_z(float fx, float fy, float fz) {
    const float fn = std::sqrt(fx * fx + fy * fy + fz * fz);
    if (!std::isfinite(fn) || fn < 1e-5f) return {0.0f, 0.0f, 0.0f, 1.0f};
    const float zx = -fx / fn;
    const float zy = -fy / fn;
    const float zz = -fz / fn;
    float ux = 0.0f, uy = 1.0f, uz = 0.0f;
    if (std::fabs(zy) > 0.98f) {
        ux = 1.0f; uy = 0.0f; uz = 0.0f;
    }
    // x = normalize(cross(u, z))
    float xx = uy * zz - uz * zy;
    float xy = uz * zx - ux * zz;
    float xz = ux * zy - uy * zx;
    const float xn = std::sqrt(xx * xx + xy * xy + xz * xz);
    if (xn < 1e-5f) return {0.0f, 0.0f, 0.0f, 1.0f};
    xx /= xn; xy /= xn; xz /= xn;
    // y = cross(z, x)
    const float yx = zy * xz - zz * xy;
    const float yy = zz * xx - zx * xz;
    const float yz = zx * xy - zy * xx;
    // Rotation matrix R = [x | y | z] -> quaternion
    const float m00 = xx, m01 = yx, m02 = zx;
    const float m10 = xy, m11 = yy, m12 = zy;
    const float m20 = xz, m21 = yz, m22 = zz;
    const float tr = m00 + m11 + m22;
    vive_horus::Quat q{};
    if (tr > 0.0f) {
        float s = std::sqrt(tr + 1.0f) * 2.0f;
        q.w = 0.25f * s;
        q.x = (m21 - m12) / s;
        q.y = (m02 - m20) / s;
        q.z = (m10 - m01) / s;
    } else if (m00 > m11 && m00 > m22) {
        float s = std::sqrt(1.0f + m00 - m11 - m22) * 2.0f;
        q.w = (m21 - m12) / s;
        q.x = 0.25f * s;
        q.y = (m01 + m10) / s;
        q.z = (m02 + m20) / s;
    } else if (m11 > m22) {
        float s = std::sqrt(1.0f + m11 - m00 - m22) * 2.0f;
        q.w = (m02 - m20) / s;
        q.x = (m01 + m10) / s;
        q.y = 0.25f * s;
        q.z = (m12 + m21) / s;
    } else {
        float s = std::sqrt(1.0f + m22 - m00 - m11) * 2.0f;
        q.w = (m10 - m01) / s;
        q.x = (m02 + m20) / s;
        q.y = (m12 + m21) / s;
        q.z = 0.25f * s;
    }
    q.normalize();
    return q;
}

static inline float dist3(const float a[3], const float b[3]) {
    const float dx = a[0] - b[0];
    const float dy = a[1] - b[1];
    const float dz = a[2] - b[2];
    return std::sqrt(dx * dx + dy * dy + dz * dz);
}

struct HandTransformContext {
    // Recentering transform matching Horus6DofProcessor (world-space mode = 0)
    float            origin_world[3] = {0.0f, 0.0f, 0.0f};
    vive_horus::Quat q_unyaw{};
    // Current processed head pose in OpenPX world space (for head-relative mode = 1 & aim ray)
    float            head_pos[3] = {0.0f, 0.0f, 0.0f};
    vive_horus::Quat head_rot{};
    // Live raw Horus head position in the same Horus world basis as raw hand joints.
    // When has_raw_head_pos is true, hands are anchored via head_pos + q_unyaw * (p_raw - raw_head_pos),
    // which is algebraically identical to (p_raw - origin_world) in steady 6DoF and stays 100%
    // head-coherent during 3DoF fallback or cross-room Horus map transitions.
    float            raw_head_pos[3] = {0.0f, 0.0f, 0.0f};
    bool             has_raw_head_pos = false;
    // 0 = Horus world space transformed by (origin_world, q_unyaw);
    // 1 = Head-relative space composed with (head_pos, head_rot).
    // 2 = Joint positions and rotations relative to each hand root, then recentered.
    int              coord_mode = 0;
};

struct HandPinchHysteresis {
    bool pinching[kNumHands] = {false, false};

    // Compute smooth pinch completeness [0.0, 1.0] from thumb-tip to index-tip distance
    // with hysteresis (engage <= 2.4 cm, release >= 3.6 cm) so UI clicks do not chatter.
    float update(int hand_idx, float tip_dist_m, bool tracked) {
        if (hand_idx < 0 || hand_idx >= kNumHands) return 0.0f;
        if (!tracked || !std::isfinite(tip_dist_m)) {
            pinching[hand_idx] = false;
            return 0.0f;
        }
        static constexpr float kPinchEngageM  = 0.024f;
        static constexpr float kPinchReleaseM = 0.036f;
        static constexpr float kPinchOpenM    = 0.070f;
        if (!pinching[hand_idx]) {
            if (tip_dist_m <= kPinchEngageM) pinching[hand_idx] = true;
        } else {
            if (tip_dist_m >= kPinchReleaseM) pinching[hand_idx] = false;
        }
        if (pinching[hand_idx]) return 1.0f;
        const float t = (kPinchOpenM - tip_dist_m) / (kPinchOpenM - kPinchEngageM);
        return std::clamp(t, 0.0f, 0.92f);
    }
};

struct DecodedHandsFrame {
    uint64_t         hw_ts_ns = 0;
    uint32_t         frame_cnt = 0;
    HandSkeletonData hands[kNumHands]{};
};

// Decode HTC .965 HorusPose_t (3,680 bytes) into OpenPX-ready bilateral 26-joint skeletons & gestures.
static inline bool decode_horus_hand_pose(
    const uint8_t* raw,
    size_t raw_size,
    const HandTransformContext& xform,
    HandPinchHysteresis& pinch_hyst,
    DecodedHandsFrame& out)
{
    if (!raw || raw_size < kHorusHandPoseSize) return false;
    std::memset(&out, 0, sizeof(out));

    int32_t states[2] = {0, 0};
    std::memcpy(&states[0], raw + kHorusHandOffLeftState, sizeof(int32_t));
    std::memcpy(&states[1], raw + kHorusHandOffRightState, sizeof(int32_t));

    float gest_f[2] = {0.0f, 0.0f};
    std::memcpy(&gest_f[0], raw + kHorusHandOffLeftGest, sizeof(float));
    std::memcpy(&gest_f[1], raw + kHorusHandOffRightGest, sizeof(float));

    int64_t hw_ts = 0;
    std::memcpy(&hw_ts, raw + kHorusHandOffHwTs, sizeof(hw_ts));
    if (hw_ts <= 0) {
        std::memcpy(&hw_ts, raw + kHorusHandOffTs, sizeof(hw_ts));
    }
    uint32_t fcnt = 0;
    std::memcpy(&fcnt, raw + kHorusHandOffFrameCnt, sizeof(fcnt));
    out.hw_ts_ns = (hw_ts > 0) ? static_cast<uint64_t>(hw_ts) : 0ULL;
    out.frame_cnt = fcnt;

    static constexpr size_t kJointBases[2] = {kHorusHandOffLeftJoints, kHorusHandOffRightJoints};
    static constexpr float kMaxHandDistFromHeadM = 3.5f;

    for (int h = 0; h < kNumHands; ++h) {
        HandSkeletonData& dst = out.hands[h];
        dst.handedness = (h == 0) ? 1 : 2; // 1 = LEFT, 2 = RIGHT
        dst.scale = 1.0f;
        dst.htc_gesture_type = (std::isfinite(gest_f[h]) && gest_f[h] >= 0.0f && gest_f[h] <= 1024.0f)
            ? static_cast<int32_t>(gest_f[h]) : 0;

        if (states[h] != kHorusHandStateValid) {
            dst.tracked = 0;
            dst.confidence = 0.0f;
            dst.pinch_completeness = pinch_hyst.update(h, 1.0f, false);
            continue;
        }

        // Experimental mode 2: hand-local joints, distinct per-hand world root.
        float root[3]{};
        vive_horus::Quat root_q{};
        if (xform.coord_mode == 2) {
            const auto* rp = raw + (h ? kHorusHandOffRightRoot : kHorusHandOffLeftRoot);
            float q[4];
            std::memcpy(root, rp, sizeof(root));
            std::memcpy(q, rp+16, sizeof(q));
            root_q = {q[1],q[2],q[3],q[0]};
            if (!vive_horus::is_finite_vec3(root[0],root[1],root[2]) ||
                !root_q.is_finite_unit() || !root_q.normalize()) {
                dst.tracked = 0;
                dst.pinch_completeness = pinch_hyst.update(h, 1.0f, false);
                continue;
            }
        }
        int valid_joints = 0;
        for (int j = 0; j < kNumJoints; ++j) {
            const uint8_t* jp = raw + kJointBases[h] + static_cast<size_t>(j) * kHorusHandJointStride;
            float p_raw[3] = {0.0f, 0.0f, 0.0f};
            float q_raw_wxyz[4] = {1.0f, 0.0f, 0.0f, 0.0f};
            std::memcpy(p_raw, jp + 0, sizeof(p_raw));
            std::memcpy(q_raw_wxyz, jp + 16, sizeof(q_raw_wxyz));

            if (!vive_horus::is_finite_vec3(p_raw[0], p_raw[1], p_raw[2])) continue;
            vive_horus::Quat q_raw{q_raw_wxyz[1], q_raw_wxyz[2], q_raw_wxyz[3], q_raw_wxyz[0]};
            if (!q_raw.is_finite_unit() || !q_raw.normalize()) continue;

            float px = 0.0f, py = 0.0f, pz = 0.0f;
            vive_horus::Quat q_out{};
            if (xform.coord_mode == 1) {
                // Head-relative pose -> compose into OpenPX world space via current head pose.
                float rx = 0.0f, ry = 0.0f, rz = 0.0f;
                vive_horus::qrot(xform.head_rot, p_raw[0], p_raw[1], p_raw[2], rx, ry, rz);
                px = xform.head_pos[0] + rx;
                py = xform.head_pos[1] + ry;
                pz = xform.head_pos[2] + rz;
                q_out = vive_horus::qmul(xform.head_rot, q_raw);
            } else {
                if (xform.coord_mode == 2) {
                    float rx,ry,rz;
                    vive_horus::qrot(root_q,p_raw[0],p_raw[1],p_raw[2],rx,ry,rz);
                    p_raw[0]=root[0]+rx;
                    p_raw[1]=root[1]+ry;
                    p_raw[2]=root[2]+rz;
                    q_raw=vive_horus::qmul(root_q,q_raw);
                }
                // Horus world space -> compose relative to live raw head pose onto published head_pos
                // when available so hands never detach during 3DoF fallback or cross-room jumps.
                if (xform.has_raw_head_pos) {
                    const float dx = p_raw[0] - xform.raw_head_pos[0];
                    const float dy = p_raw[1] - xform.raw_head_pos[1];
                    const float dz = p_raw[2] - xform.raw_head_pos[2];
                    float rx = 0.0f, ry = 0.0f, rz = 0.0f;
                    vive_horus::qrot(xform.q_unyaw, dx, dy, dz, rx, ry, rz);
                    px = xform.head_pos[0] + rx;
                    py = xform.head_pos[1] + ry;
                    pz = xform.head_pos[2] + rz;
                } else {
                    const float dx = p_raw[0] - xform.origin_world[0];
                    const float dy = p_raw[1] - xform.origin_world[1];
                    const float dz = p_raw[2] - xform.origin_world[2];
                    vive_horus::qrot(xform.q_unyaw, dx, dy, dz, px, py, pz);
                }
                q_out = vive_horus::qmul(xform.q_unyaw, q_raw);
            }
            q_out.normalize();

            if (!vive_horus::is_finite_vec3(px, py, pz)) continue;
            const float rel_p[3] = {px, py, pz};
            if (dist3(rel_p, xform.head_pos) > kMaxHandDistFromHeadM) continue;

            HandJointData& jd = dst.joints[j];
            jd.state = kOpxJointStateValid;
            jd.pos[0] = px;
            jd.pos[1] = py;
            jd.pos[2] = pz;
            quat_to_rodrigues(q_out, jd.rot);
            jd.confidence = 1.0f;
            jd.radius = kAnatomicalJointRadii[j];
            valid_joints++;
        }

        // Require wrist, palm, thumb tip, and index tip to be valid AND anatomically non-degenerate
        // (rejects zeroed/collapsed poses even if state == 0) before advertising TRACKED.
        const bool core_ok =
            valid_joints >= 16 &&
            dst.joints[kJointPalm].state == kOpxJointStateValid &&
            dst.joints[kJointWrist].state == kOpxJointStateValid &&
            dst.joints[kJointThumbTip].state == kOpxJointStateValid &&
            dst.joints[kJointIndexTip].state == kOpxJointStateValid &&
            dist3(dst.joints[kJointWrist].pos, dst.joints[kJointPalm].pos) >= 0.015f &&
            dist3(dst.joints[kJointWrist].pos, dst.joints[kJointIndexTip].pos) >= 0.035f;

        if (!core_ok) {
            dst.tracked = 0;
            dst.confidence = 0.0f;
            dst.pinch_completeness = pinch_hyst.update(h, 1.0f, false);
            continue;
        }

        dst.tracked = 1;
        dst.confidence = 1.0f;

        // Compute smooth pinch completeness from thumb tip (#5) <-> index tip (#10).
        const float tip_d = dist3(dst.joints[kJointThumbTip].pos, dst.joints[kJointIndexTip].pos);
        dst.pinch_completeness = pinch_hyst.update(h, tip_d, true);

        // Compute open-palm & pointing heuristics only when every required fingertip is valid.
        const bool has_mid = (dst.joints[kJointMiddleTip].state == kOpxJointStateValid);
        const bool has_rng = (dst.joints[kJointRingTip].state == kOpxJointStateValid);
        const bool has_pnk = (dst.joints[kJointLittleTip].state == kOpxJointStateValid);
        const float idx_ext = dist3(dst.joints[kJointIndexTip].pos, dst.joints[kJointWrist].pos);
        if (has_mid && has_rng && has_pnk) {
            const float mid_ext = dist3(dst.joints[kJointMiddleTip].pos, dst.joints[kJointWrist].pos);
            const float rng_ext = dist3(dst.joints[kJointRingTip].pos, dst.joints[kJointWrist].pos);
            const float pnk_ext = dist3(dst.joints[kJointLittleTip].pos, dst.joints[kJointWrist].pos);
            dst.open_palm_score = (idx_ext > 0.12f && mid_ext > 0.13f && rng_ext > 0.11f && pnk_ext > 0.09f && tip_d > 0.045f)
                ? 1.0f : 0.0f;
        } else {
            dst.open_palm_score = 0.0f;
        }
        if (has_mid && has_rng) {
            const float mid_ext = dist3(dst.joints[kJointMiddleTip].pos, dst.joints[kJointWrist].pos);
            const float rng_ext = dist3(dst.joints[kJointRingTip].pos, dst.joints[kJointWrist].pos);
            dst.pointing_score = (idx_ext > 0.12f && mid_ext < 0.095f && rng_ext < 0.09f) ? 1.0f : 0.0f;
        } else {
            dst.pointing_score = 0.0f;
        }

        // Aim/pinch ray origin at midpoint between thumb tip and index tip; ray shoots forward
        // from an estimated shoulder anchor through the pinch point (standard XR hand-ray stability).
        dst.aim_pos[0] = 0.5f * (dst.joints[kJointThumbTip].pos[0] + dst.joints[kJointIndexTip].pos[0]);
        dst.aim_pos[1] = 0.5f * (dst.joints[kJointThumbTip].pos[1] + dst.joints[kJointIndexTip].pos[1]);
        dst.aim_pos[2] = 0.5f * (dst.joints[kJointThumbTip].pos[2] + dst.joints[kJointIndexTip].pos[2]);

        // Shoulder anchor in head-local frame: (+/-0.18 m X, -0.22 m Y, +0.05 m Z) rotated to world.
        const float sh_local_x = (h == 0) ? -0.18f : 0.18f;
        float sh_wx = 0.0f, sh_wy = 0.0f, sh_wz = 0.0f;
        vive_horus::qrot(xform.head_rot, sh_local_x, -0.22f, 0.05f, sh_wx, sh_wy, sh_wz);
        const float aim_fx = dst.aim_pos[0] - (xform.head_pos[0] + sh_wx);
        const float aim_fy = dst.aim_pos[1] - (xform.head_pos[1] + sh_wy);
        const float aim_fz = dst.aim_pos[2] - (xform.head_pos[2] + sh_wz);
        const vive_horus::Quat q_aim = look_rotation_neg_z(aim_fx, aim_fy, aim_fz);
        quat_to_rodrigues(q_aim, dst.aim_rot);
    }

    return true;
}

} // namespace vive_hand
