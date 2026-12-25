#pragma once
#include "vive_ctrl_shm.h"
#include <cmath>

// Local heuristics, not vendor thresholds. Use report time, never poll count.
struct Grip {
    static constexpr int64_t hold_ns = 3000000000LL;
    static constexpr int64_t pickup_ns = 80000000;
    int64_t last_use = 0, previous = 0, motion_start = 0;
    bool touched = false;
    const char* reason = "invalid";

    bool update(const ViveCtrlSlot& sl, int64_t now, bool hand = false) {
        const auto stamp = sl.last_rx_boot_ns;
        const float rate2 = sl.gx*sl.gx + sl.gy*sl.gy + sl.gz*sl.gz;
        if (!sl.connected || !sl.paired || stamp <= 0 || now <= 0 ||
            now - stamp > 250000000 || now - stamp < -50000000 ||
            !std::isfinite(rate2) || rate2 > 2500.f) {
            *this = Grip{};
            return false;
        }
        if (stamp < previous || stamp - previous > 250000000) *this = Grip{};
        if (stamp != previous) {
            const bool press = sl.btn_pad || sl.btn_bump || sl.btn_b_or_y || sl.btn_a_or_x ||
                sl.btn_trig || sl.btn_joy || sl.btn_sys ||
                (sl.trigger > .1f && sl.trigger <= 1.f) || (sl.grip > .1f && sl.grip <= 1.f);
            // Capacitive bits can be retained between type B packets.
            const bool contact = sl.touch_joy || sl.touch_park || sl.touch_trig;
            const bool active = last_use && stamp - last_use < hold_ns;
            if (rate2 <= .16f) motion_start = 0;
            else if (!motion_start || stamp - previous > 100000000) motion_start = stamp;
            bool renew = true;
            if (press) reason = "press";
            else if (contact && !touched && previous) reason = "touch_edge";
            else if (active && rate2 > .0225f) reason = "aim";
            else if (motion_start && stamp - motion_start >= pickup_ns) reason = "pickup";
            else { renew = false; reason = active ? "hold" : (hand ? "hand" : "idle"); }
            if (renew) last_use = stamp;
            touched = contact;
            previous = stamp;
        }
        return last_use && now - last_use < hold_ns;
    }
};
