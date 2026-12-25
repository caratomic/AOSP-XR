#pragma once
#include <atomic>
#include <cstdint>

static constexpr uint32_t VIVE_CTRL_MAGIC = 0x56435452U; // "VCTR"
static constexpr uint32_t VIVE_CTRL_VERSION = 2U;
static constexpr const char* VIVE_CTRL_SHM_PATH = "/dev/vive_ctrl_state";

struct ViveCtrlSlot {
    uint8_t  connected;       // 1 if packets seen within timeout
    uint8_t  paired;          // 1 if paired in Nordic RX
    uint8_t  battery_pct;     // 0..100, or 255 if unknown
    uint8_t  charging;        // 1 if charging
    int64_t  last_rx_mono_ns; // CLOCK_MONOTONIC ns of last valid packet
    int64_t  last_rx_boot_ns; // CLOCK_BOOTTIME ns of last valid packet

    // World-frame 3DoF orientation quaternion (x,y,z,w) & angular velocity (rad/s)
    float qx, qy, qz, qw;
    float gx, gy, gz;
    float ax, ay, az;

    // Digital buttons (1 = pressed, 0 = released)
    uint8_t btn_pad;       // keymap bit 0 (grip/pad click)
    uint8_t btn_bump;      // keymap bit 1 (squeeze/bumper)
    uint8_t btn_b_or_y;    // keymap bit 2 (B on Right, Y on Left)
    uint8_t btn_a_or_x;    // keymap bit 3 (A on Right, X on Left)
    uint8_t btn_trig;      // keymap bit 4 (trigger digital click)
    uint8_t btn_joy;       // keymap bit 5 (thumbstick click)
    uint8_t btn_sys;       // keymap bit 6 (VIVE System / Menu button)
    uint8_t pad0;

    // Capacitive touches (1 = touched, 0 = not touched)
    uint8_t touch_joy;
    uint8_t touch_trig;
    uint8_t touch_park;
    uint8_t pad1;

    // Analog inputs
    float trigger;         // 0.0 .. 1.0
    float grip;            // 0.0 .. 1.0 (hall sensor)
    float joy_x;           // -1.0 .. +1.0
    float joy_y;           // -1.0 .. +1.0

    uint32_t pkt_count;
    uint32_t type_b_count;
    uint16_t raw_batt_v;
    uint8_t  raw_keymap;
    uint8_t  rf_id;        // raw Nordic RF slot (0=CR0, 1=CR1)
};

struct ViveCtrlShm {
    uint32_t magic;
    uint32_t version;
    std::atomic<uint64_t> seq; // 0 = uninitialized, odd = writer active, even > 0 = stable
    uint64_t generation;       // unique per producer instance
    int64_t  heartbeat_boot_ns;// updated only by single writer
    int64_t  heartbeat_mono_ns;// updated only by single writer
    ViveCtrlSlot slot[2];      // [0] = Left controller, [1] = Right controller
};

static_assert(sizeof(ViveCtrlShm) <= 4096, "ViveCtrlShm exceeds 1 page");
