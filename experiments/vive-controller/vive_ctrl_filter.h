#pragma once

#include <cmath>
#include <cstdint>

/*
 * Bounded stationary-dwell gyro-bias guard for 3DoF controller orientation.
 *
 * NOTE: This is NOT full per-controller factory calibration (retrieving HTC
 * cr0_json.txt/cr1_json.txt intrinsics/extrinsics, joystick calib, and grip-to-aim
 * transform is tracked as a separate controller-calibration increment).
 *
 * Stationary admission requires ALL of:
 *   1. Strictly advancing hardware timestamp (200 us <= diff <= 100 ms; duplicate
 *      or non-advancing timestamps reset the dwell window so frozen frames can
 *      never be counted as stillness).
 *   2. Angular rate below 0.025 rad/s (~1.43 deg/s), rejecting slow turns
 *      (e.g., 0.035 rad/s, 0.08 rad/s, 0.20 rad/s).
 *   3. Gravity-aligned accelerometer magnitude within 0.30 m/s^2 of 9.81 m/s^2.
 *   4. At least 500 consecutive valid advancing samples AND >= 1.0 s of hardware
 *      clock dwell with gyro spread <= 0.015 rad/s and accel spread <= 0.25 m/s^2.
 */
struct CtrlFilter {
    static constexpr int   kStillWindowSamples = 500;     // >= 500 advancing samples
    static constexpr float kStillMinDwellSec   = 1.0f;    // >= 1.0 s real hardware-clock dwell
    static constexpr float kMaxStillGyroRad    = 0.025f;  // 1.43 deg/s: rejects slow turns (>= 0.03 rad/s)
    static constexpr float kMaxStillAccErr     = 0.30f;   // m/s^2 from 1g
    static constexpr float kMaxStillGyroSpread = 0.015f;  // rad/s peak-to-peak across dwell
    static constexpr float kMaxStillAccSpread  = 0.25f;   // m/s^2 peak-to-peak across dwell

    bool initialized = false;
    float qx = 0.0f, qy = 0.0f, qz = 0.0f, qw = 1.0f;
    float bias_gx = 0.0f, bias_gy = 0.0f, bias_gz = 0.0f;
    bool bias_locked = false;

    int still_count = 0;
    float still_dt_accum = 0.0f;
    double still_gsum[3] = {0.0, 0.0, 0.0};
    float still_gmin[3] = {0.0f, 0.0f, 0.0f};
    float still_gmax[3] = {0.0f, 0.0f, 0.0f};
    float still_amin[3] = {0.0f, 0.0f, 0.0f};
    float still_amax[3] = {0.0f, 0.0f, 0.0f};

    uint32_t last_cr_ts = 0;
    bool has_cr_ts = false;
    bool yaw_aligned = false;
    uint8_t prev_sys_btn = 0;

    void reset_still_window() {
        still_count = 0;
        still_dt_accum = 0.0f;
        still_gsum[0] = still_gsum[1] = still_gsum[2] = 0.0;
    }

    static void quat_mul(float ax, float ay, float az, float aw,
                         float bx, float by, float bz, float bw,
                         float& ox, float& oy, float& oz, float& ow) {
        ox = aw*bx + ax*bw + ay*bz - az*by;
        oy = aw*by - ax*bz + ay*bw + az*bx;
        oz = aw*bz + ax*by - ay*bx + az*bw;
        ow = aw*bw - ax*bx - ay*by - az*bz;
    }

    static float quat_yaw(float x, float y, float z, float w) {
        float siny = 2.0f * (w * y + x * z);
        float cosy = 1.0f - 2.0f * (x * x + y * y);
        return atan2f(siny, cosy);
    }

    void align_yaw_to(float target_yaw) {
        float cur_yaw = quat_yaw(qx, qy, qz, qw);
        float dy = target_yaw - cur_yaw;
        float hy = 0.5f * dy;
        float sy = sinf(hy), cy = cosf(hy);
        float nx, ny, nz, nw;
        quat_mul(0.0f, sy, 0.0f, cy, qx, qy, qz, qw, nx, ny, nz, nw);
        float n = sqrtf(nx*nx + ny*ny + nz*nz + nw*nw);
        if (n > 1e-6f && std::isfinite(n)) { qx = nx/n; qy = ny/n; qz = nz/n; qw = nw/n; }
        yaw_aligned = true;
    }

    bool update(float ax, float ay, float az, float gx, float gy, float gz, uint32_t cr_ts, float head_yaw, bool recenter) {
        if (!std::isfinite(ax) || !std::isfinite(ay) || !std::isfinite(az) ||
            !std::isfinite(gx) || !std::isfinite(gy) || !std::isfinite(gz)) {
            reset_still_window();
            return false;
        }
        float dt = 0.0f;
        bool integrate_dt = false;
        if (has_cr_ts) {
            uint32_t diff = (cr_ts - last_cr_ts) & 0x00FFFFFFU;
            if (diff >= 200U && diff <= 100000U) {
                dt = (float)diff * 1e-6f;
                integrate_dt = true;
            }
        }
        last_cr_ts = cr_ts;
        has_cr_ts = true;

        float anorm = sqrtf(ax*ax + ay*ay + az*az);
        float gmag = sqrtf(gx*gx + gy*gy + gz*gz);

        // Require strictly advancing hardware timestamp (integrate_dt), low angular rate,
        // 1g accel, AND >= 500 samples / >= 1.0s low-variance dwell before committing bias.
        bool sample_still = integrate_dt &&
                            (gmag < kMaxStillGyroRad) &&
                            (fabsf(anorm - 9.81f) < kMaxStillAccErr);
        if (sample_still) {
            const float g[3] = {gx, gy, gz};
            const float a[3] = {ax, ay, az};
            if (still_count == 0) {
                for (int k = 0; k < 3; k++) {
                    still_gmin[k] = still_gmax[k] = g[k];
                    still_amin[k] = still_amax[k] = a[k];
                    still_gsum[k] = g[k];
                }
                still_count = 1;
                still_dt_accum = dt;
            } else {
                bool spread_ok = true;
                for (int k = 0; k < 3; k++) {
                    if (g[k] < still_gmin[k]) still_gmin[k] = g[k];
                    if (g[k] > still_gmax[k]) still_gmax[k] = g[k];
                    if (a[k] < still_amin[k]) still_amin[k] = a[k];
                    if (a[k] > still_amax[k]) still_amax[k] = a[k];
                    if ((still_gmax[k] - still_gmin[k]) > kMaxStillGyroSpread ||
                        (still_amax[k] - still_amin[k]) > kMaxStillAccSpread) {
                        spread_ok = false;
                    }
                    still_gsum[k] += g[k];
                }
                if (!spread_ok) {
                    reset_still_window();
                } else {
                    still_count++;
                    still_dt_accum += dt;
                    if (still_count >= kStillWindowSamples && still_dt_accum >= kStillMinDwellSec) {
                        float mx = (float)(still_gsum[0] / still_count);
                        float my = (float)(still_gsum[1] / still_count);
                        float mz = (float)(still_gsum[2] / still_count);
                        if (!bias_locked) {
                            bias_gx = mx; bias_gy = my; bias_gz = mz;
                            bias_locked = true;
                        } else {
                            const float alpha = 0.05f;
                            bias_gx = (1.0f - alpha) * bias_gx + alpha * mx;
                            bias_gy = (1.0f - alpha) * bias_gy + alpha * my;
                            bias_gz = (1.0f - alpha) * bias_gz + alpha * mz;
                        }
                        reset_still_window();
                    }
                }
            }
        } else {
            reset_still_window();
        }

        gx -= bias_gx;
        gy -= bias_gy;
        gz -= bias_gz;

        if (!initialized) {
            if (anorm > 2.0f) {
                float ux = ax / anorm, uy = ay / anorm, uz = az / anorm;
                float dot = uy;
                if (dot < -0.9999f) {
                    qx = 1.0f; qy = 0.0f; qz = 0.0f; qw = 0.0f;
                } else {
                    qx = -uz; qy = 0.0f; qz = ux; qw = 1.0f + dot;
                    float n = sqrtf(qx*qx + qy*qy + qz*qz + qw*qw);
                    if (n > 1e-6f) { qx /= n; qy /= n; qz /= n; qw /= n; }
                }
                align_yaw_to(head_yaw);
                initialized = true;
            }
            return initialized;
        }

        if (integrate_dt) {
            float dx = 0.5f * gx * dt, dy = 0.5f * gy * dt, dz = 0.5f * gz * dt;
            float nx = qx + qw*dx + qy*dz - qz*dy;
            float ny = qy + qw*dy - qx*dz + qz*dx;
            float nz = qz + qw*dz + qx*dy - qy*dx;
            float nw = qw - qx*dx - qy*dy - qz*dz;
            float n = sqrtf(nx*nx + ny*ny + nz*nz + nw*nw);
            if (n > 1e-6f && std::isfinite(n)) { qx = nx/n; qy = ny/n; qz = nz/n; qw = nw/n; }

            if (anorm > 6.5f && anorm < 13.5f) {
                float ux = ax / anorm, uy = ay / anorm, uz = az / anorm;
                float vx = 2.0f * (qx*qy + qw*qz);
                float vy = 1.0f - 2.0f * (qx*qx + qz*qz);
                float vz = 2.0f * (qy*qz - qw*qx);
                float ex = uy*vz - uz*vy;
                float ey = uz*vx - ux*vz;
                float ez = ux*vy - uy*vx;
                const float kp = 1.2f;
                float cx = 0.5f * kp * ex * dt;
                float cy = 0.5f * kp * ey * dt;
                float cz = 0.5f * kp * ez * dt;
                nx = qx + qw*cx + qy*cz - qz*cy;
                ny = qy + qw*cy - qx*cz + qz*cx;
                nz = qz + qw*cz + qx*cy - qy*cx;
                nw = qw - qx*cx - qy*cy - qz*cz;
                n = sqrtf(nx*nx + ny*ny + nz*nz + nw*nw);
                if (n > 1e-6f && std::isfinite(n)) { qx = nx/n; qy = ny/n; qz = nz/n; qw = nw/n; }
            }
        }

        if (recenter) {
            align_yaw_to(head_yaw);
        }
        return true;
    }
};
