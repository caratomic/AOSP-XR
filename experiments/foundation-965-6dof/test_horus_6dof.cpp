#include "aosp_android_cam3_abi.h"
#include "vive_hand_core.h"
#include "vive_hand_pose_shm.h"
#include "vive_head_pose_shm.h"
#include "vive_horus_6dof_core.h"
#include "vive_horus_map_guard.h"
#include "vive_camera_lifecycle.h"
#include "aosp_mini_jpeg.h"
#include "aosp_passthrough_pool.h"
#include "aosp_vcam_shm.h"
#include <sqlite3.h>

#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#ifndef CLOCK_BOOTTIME
#define CLOCK_BOOTTIME CLOCK_MONOTONIC
#endif
#include <atomic>
#include <string>
#include <sys/time.h>
#include <thread>
#include <vector>

using namespace vive_horus;

static int64_t now_test_ns() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

// Forward-declare OpenPX client ABI compiled into this test binary (-DVIVE_HOST_TEST).
struct Opx_InterfaceIdentifier_t { uint16_t namespace_id; uint16_t interface_id; };
struct Opx_Client { Opx_InterfaceIdentifier_t interface_id; uint32_t major_interface_version; uint32_t minor_interface_version; };
struct Opx_Uuid { uint8_t data[16]; };
struct Opx_Pose { float rotation[3]; float translation[3]; };
struct Opx_TrackedPose {
    Opx_Uuid frame;
    Opx_Pose pose;
    uint8_t  tracking_mode;
    uint8_t  failure_reason;
    uint8_t  moving_platform_status;
    uint8_t  pad[5];
    int64_t  timestamp;
};
struct Opx_HeadTracking {
    Opx_Client client;
    int32_t (*getPoseAtTimestamp)(Opx_HeadTracking*, int64_t, Opx_TrackedPose*, float*);
    int32_t (*getPoseAtTimestampWithLatencyInfo)(Opx_HeadTracking*, int64_t, Opx_TrackedPose*, float*, void*);
};
extern "C" int32_t GoogleClient_CreateInstance(uint32_t iface_raw, void*, Opx_Client** out_client);
extern "C" int32_t GoogleClient_DestroyInstance(Opx_Client* client);
extern "C" int32_t PerceptionClient_IsDataHealthy(Opx_Client* client, void* out);

static int64_t read_clk(clockid_t clk) {
    struct timespec ts{};
    clock_gettime(clk, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void pack_raw10_row(uint8_t* dst_row, const std::vector<int>& px) {
    size_t n = px.size();
    for (size_t i = 0; i + 3 < n; i += 4) {
        size_t g = (i >> 2) * 5;
        dst_row[g + 0] = static_cast<uint8_t>((px[i + 0] >> 2) & 0xFF);
        dst_row[g + 1] = static_cast<uint8_t>((px[i + 1] >> 2) & 0xFF);
        dst_row[g + 2] = static_cast<uint8_t>((px[i + 2] >> 2) & 0xFF);
        dst_row[g + 3] = static_cast<uint8_t>((px[i + 3] >> 2) & 0xFF);
        dst_row[g + 4] = static_cast<uint8_t>(
            ((px[i + 0] & 3) << 0) | ((px[i + 1] & 3) << 2) |
            ((px[i + 2] & 3) << 4) | ((px[i + 3] & 3) << 6));
    }
}

static void test_horus_pose_decode() {
    HorusPoseRaw raw{};
    memset(&raw, 0, sizeof(raw));
    float pos[3] = {0.125f, -0.25f, 0.5f};
    float vel[3] = {0.01f, 0.02f, -0.03f};
    float rot[4] = {0.0216f, 0.0119f, 0.6987f, 0.7149f};
    float ang[3] = {0.1f, -0.2f, 0.3f};
    int32_t status = 0x200009;
    int32_t result = 300;
    uint32_t seq = 1234;
    uint64_t ts_ns = 2357066181000ULL;

    memcpy(raw.bytes + kHorusOffPos, pos, sizeof(pos));
    memcpy(raw.bytes + kHorusOffVel, vel, sizeof(vel));
    memcpy(raw.bytes + kHorusOffRot, rot, sizeof(rot));
    memcpy(raw.bytes + kHorusOffAngVel, ang, sizeof(ang));
    memcpy(raw.bytes + kHorusOffStatus, &status, 4);
    memcpy(raw.bytes + kHorusOffResult, &result, 4);
    memcpy(raw.bytes + kHorusOffSeq, &seq, 4);
    memcpy(raw.bytes + kHorusOffTsNs, &ts_ns, 8);

    HorusPoseSample s = decode_horus_pose(raw.bytes);
    assert(fabsf(s.pos[0] - 0.125f) < 1e-6f);
    assert(fabsf(s.pos[1] + 0.25f) < 1e-6f);
    assert(fabsf(s.pos[2] - 0.5f) < 1e-6f);
    assert(fabsf(s.rot.z - 0.6987f) < 1e-6f);
    assert(fabsf(s.rot.w - 0.7149f) < 1e-6f);
    assert(s.status == 0x200009);
    assert(s.result == 300);
    assert(s.seq == 1234);
    assert(s.ts_ns == 2357066181000ULL);
    printf("PASS: test_horus_pose_decode\n");
}

static void test_frame_alignment_and_6dof_hysteresis() {
    HorusPoseProcessor proc;
    HorusPoseSample s{};
    // Live stationary measurement from VIVE XR Elite upside-down on desk:
    // raw horus rot = (0.0216, 0.0119, 0.6987, 0.7149), a_head = (-0.27, -9.68, +0.23)
    s.rot = {0.0216f, 0.0119f, 0.6987f, 0.7149f};
    s.pos[0] = 1.0f; s.pos[1] = 2.0f; s.pos[2] = 3.0f;
    s.status = 0x200009;
    s.result = 300; // Pre-map WAIT_FOR_STATIC must stay 3DoF (never promote to 6DoF).
    for (int i = 1; i <= HorusPoseProcessor::kPromote6DofSamples; ++i) {
        s.ts_ns = 56948000000ULL + (uint64_t)i * 2000000ULL;
        ProcessedHeadPose premap = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
        assert(premap.valid && !premap.is_6dof);
    }

    // One-time >5s backward domain switch (sscTs 56.95s -> sysTs 40.01s) must re-anchor cleanly,
    // while a small (-100ms) or repeated backward timestamp must still be rejected.
    s.ts_ns = 40011000000ULL;
    ProcessedHeadPose switched = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
    assert(switched.valid && !switched.is_6dof);
    const uint64_t rej_before = proc.rejected_samples();
    s.ts_ns -= 100000000ULL;
    assert(!proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns).valid);
    assert(proc.rejected_samples() == rej_before + 1);
    s.ts_ns = 30000000000ULL; // Second >5s backward jump must be rejected.
    assert(!proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns).valid);
    assert(proc.rejected_samples() == rej_before + 2);

    // MAP_REBUILT (result=200): first 9 consecutive samples must still report 3DoF (hysteresis = 10).
    s.result = 200;
    for (int i = 1; i < HorusPoseProcessor::kPromote6DofSamples; ++i) {
        s.ts_ns = 40011000000ULL + (uint64_t)i * 2000000ULL;
        ProcessedHeadPose out = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
        assert(out.valid);
        assert(!out.is_6dof);
        assert(out.px == 0.0f && out.py == 0.0f && out.pz == 0.0f);
    }

    // 10th sample promotes to 6DoF and auto-recenters origin to (0, 0, 0).
    s.ts_ns = 40011000000ULL + 10ULL * 2000000ULL;
    ProcessedHeadPose lock = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
    assert(lock.valid && lock.is_6dof);
    assert(fabsf(lock.px) < 1e-5f && fabsf(lock.py) < 1e-5f && fabsf(lock.pz) < 1e-5f);

    // Check gravity vector alignment: R(lock.q) * a_head must point to world +Y (+9.68) within <0.15 m/s^2.
    float gx = 0, gy = 0, gz = 0;
    qrot(lock.q, -0.27f, -9.68f, 0.23f, gx, gy, gz);
    assert(fabsf(gy - 9.685f) < 0.10f);
    assert(fabsf(gx) < 0.15f && fabsf(gz) < 0.15f);

    // Real 20 cm movement in world +Y must appear directly in py.
    s.pos[1] = 2.20f;
    s.ts_ns += 2000000ULL;
    ProcessedHeadPose moved = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
    assert(moved.valid && moved.is_6dof);
    assert(fabsf(moved.py - 0.20f) < 1e-4f);

    // Single rejected packet (e.g., 20 Hz invalid-status heartbeat) must return valid=false
    // WITHOUT wiping active_6dof_ on the very next valid 6DoF sample.
    s.status = 0;
    s.ts_ns += 2000000ULL;
    ProcessedHeadPose hb = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
    assert(!hb.valid);
    s.status = 0x200009;
    s.ts_ns += 2000000ULL;
    ProcessedHeadPose after_hb = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
    assert(after_hb.valid && after_hb.is_6dof);
    assert(fabsf(after_hb.py - 0.20f) < 1e-4f);

    // Brief transient non-6DoF ticks (result=301 lost tracking < kDrop6DofSamples) must hold 6DoF lock + last valid position.
    s.result = 301;
    for (int i = 1; i < HorusPoseProcessor::kDrop6DofSamples; ++i) {
        s.ts_ns += 2000000ULL;
        ProcessedHeadPose held = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
        assert(held.valid && held.is_6dof);
        assert(fabsf(held.py - 0.20f) < 1e-4f);
    }
    // 5th consecutive non-6DoF tick must drop cleanly to 3DoF (zero translation).
    s.ts_ns += 2000000ULL;
    ProcessedHeadPose dropped = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
    assert(dropped.valid && !dropped.is_6dof);
    assert(dropped.px == 0.0f && dropped.py == 0.0f && dropped.pz == 0.0f);

    // Re-lock 6DoF (301 -> 200) over kPromote6DofSamples before testing immediate jump rejection.
    s.result = 200;
    for (int i = 0; i < HorusPoseProcessor::kPromote6DofSamples; ++i) {
        s.ts_ns += 2000000ULL;
        ProcessedHeadPose relock = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
        assert(relock.valid);
        if (i + 1 == HorusPoseProcessor::kPromote6DofSamples) assert(relock.is_6dof);
    }

    // Teleportation spike (+2.0 m in 2 ms) must be rejected immediately on tick 1 back to 3DoF.
    s.pos[0] = 3.0f;
    s.ts_ns += 2000000ULL;
    ProcessedHeadPose spike = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
    assert(spike.valid && !spike.is_6dof);
    assert(proc.jump_rejects() == 1);

    // Unphysical angular velocity (>50 rad/s, e.g. SDSP numeric divergence) must be rejected cleanly.
    s.status = 0x200009;
    s.result = 200;
    s.ang[0] = -5230492.0f; s.ang[1] = 0.0f; s.ang[2] = 0.0f;
    s.ts_ns += 2000000ULL;
    ProcessedHeadPose bad_ang = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
    assert(!bad_ang.valid);
    assert(proc.rejected_samples() >= 2);
    s.ang[0] = 0.0f;

    // NaN quaternion must be rejected completely.
    s.rot.x = NAN;
    s.ts_ns += 2000000ULL;
    ProcessedHeadPose bad = proc.process(s, (int64_t)s.ts_ns, (int64_t)s.ts_ns);
    assert(!bad.valid);
    assert(proc.rejected_samples() >= 1);
    printf("PASS: test_frame_alignment_and_6dof_hysteresis\n");
}

static void test_raw10_demosaic() {
    const int W = 32, H = 24;
    const int row_bytes = ((W * 5) / 4 + 15) & ~15; // 48 bytes
    std::vector<uint8_t> raw(static_cast<size_t>(row_bytes * H), 0);

    // Fill synthetic bright red-tinted RGGB Bayer pattern (R=700, G=164, B=164 -> black=64 => R=636, G=100, B=100).
    for (int y = 0; y < H; ++y) {
        std::vector<int> row_px(W, 164);
        if ((y & 1) == 0) {
            for (int x = 0; x < W; x += 2) row_px[x] = 700; // R
        }
        pack_raw10_row(raw.data() + y * row_bytes, row_px);
    }

    // Verify exact 10-bit unpacking first.
    assert(read_raw10_px(raw.data(), 0) == 700);
    assert(read_raw10_px(raw.data(), 1) == 164);
    assert(read_raw10_px(raw.data() + row_bytes, 0) == 164);

    std::vector<uint32_t> rgba(16 * 12, 0);
    Raw10ConvertStats st = convert_raw10_rggb_to_rgba(raw.data(), W, H, row_bytes, rgba.data(), 16, 12, 16, false, 64);
    assert(st.raw_luma_mean > 90.0f && st.raw_luma_mean < 110.0f);
    assert(st.raw_luma_max == 636);
    // Check alpha=255 and R > G on red-dominant synthetic input (even after bounded AWB clamp 0.70).
    uint32_t px = rgba[6 * 16 + 8];
    uint8_t r = px & 0xFF, g = (px >> 8) & 0xFF, b = (px >> 16) & 0xFF, a = (px >> 24) & 0xFF;
    assert(a == 255);
    assert(r > g && r > b && g > 50);
    printf("PASS: test_raw10_demosaic (rgba=%u,%u,%u,%u)\n", r, g, b, a);
}

static void test_openpx_client_6dof_and_3dof_fallback() {
    char path[] = "/tmp/vive_test_6dof_shm_XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(ftruncate(fd, 4096) == 0);
    auto* shm = static_cast<ViveHeadPoseShm*>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
    assert(shm != MAP_FAILED);

    memset(shm, 0, sizeof(*shm));
    shm->magic = VIVE_POSE_MAGIC;
    shm->version = VIVE_POSE_VERSION;
    shm->generation = 42;
    shm->clock_domain = VIVE_CLOCK_BOOTTIME;
    int64_t b_now = read_clk(CLOCK_BOOTTIME);
    int64_t m_now = read_clk(CLOCK_MONOTONIC);
    shm->boot_ns = b_now;
    shm->mono_ns = m_now;
    shm->hw_ts_ns = (uint64_t)b_now;
    shm->qx = 0.0f; shm->qy = 0.0f; shm->qz = 0.0f; shm->qw = 1.0f;
    shm->px = 0.35f; shm->py = -0.15f; shm->pz = 0.75f;
    shm->sample_count = 10;
    shm->flags = VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT | VIVE_POSE_FLAG_6DOF_VALID;
    shm->seq.store(2, std::memory_order_release);

    setenv("VIVE_HEAD_SHM_PATH", path, 1);
    unsetenv("debug.vive.imu_mode");
    unsetenv("debug.vive.imu_invert");

    Opx_Client* cli = nullptr;
    assert(GoogleClient_CreateInstance(0x00010001U, nullptr, &cli) == 0 && cli != nullptr);
    auto* ht = reinterpret_cast<Opx_HeadTracking*>(cli);

    uint8_t healthy_buf[16] = {};
    assert(PerceptionClient_IsDataHealthy(cli, healthy_buf) == 0 && healthy_buf[0] == 1);

    // 1. With VIVE_POSE_FLAG_6DOF_VALID set -> must emit tracking_mode=2 (RIGID) + exact translation!
    Opx_TrackedPose pose{};
    assert(ht->getPoseAtTimestamp(ht, b_now + 5000000LL, &pose, nullptr) == 0);
    assert(pose.tracking_mode == 2);
    assert(pose.failure_reason == 0);
    assert(fabsf(pose.pose.translation[0] - 0.35f) < 1e-5f);
    assert(fabsf(pose.pose.translation[1] + 0.15f) < 1e-5f);
    assert(fabsf(pose.pose.translation[2] - 0.75f) < 1e-5f);

    // 2. Clear VIVE_POSE_FLAG_6DOF_VALID -> must drop cleanly to tracking_mode=1 (ROTATION) + zero translation!
    shm->seq.store(3, std::memory_order_release);
    shm->flags = VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT;
    shm->seq.store(4, std::memory_order_release);
    assert(ht->getPoseAtTimestamp(ht, b_now + 5000000LL, &pose, nullptr) == 0);
    assert(pose.tracking_mode == 1);
    assert(pose.failure_reason == 0);
    assert(pose.pose.translation[0] == 0.0f && pose.pose.translation[1] == 0.0f && pose.pose.translation[2] == 0.0f);

    // 3. Out-of-bounds position (>50 m) even with 6DoF bit set -> must stay honest 3DoF (ROTATION)!
    shm->seq.store(5, std::memory_order_release);
    shm->px = 99.0f;
    shm->flags = VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT | VIVE_POSE_FLAG_6DOF_VALID;
    shm->seq.store(6, std::memory_order_release);
    assert(ht->getPoseAtTimestamp(ht, b_now + 5000000LL, &pose, nullptr) == 0);
    assert(pose.tracking_mode == 1);
    assert(pose.pose.translation[0] == 0.0f);

    // 4. Explicit debug.vive.imu_mode=2 WITHOUT valid 6DoF must fail closed to NOT_TRACKING (never fake RIGID)!
    setenv("debug.vive.imu_mode", "2", 1);
    Opx_Client* cli2 = nullptr;
    assert(GoogleClient_CreateInstance(0x00010001U, nullptr, &cli2) == 0 && cli2 != nullptr);
    auto* ht2 = reinterpret_cast<Opx_HeadTracking*>(cli2);
    shm->seq.store(7, std::memory_order_release);
    shm->px = 0.0f;
    shm->flags = VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT;
    shm->seq.store(8, std::memory_order_release);
    assert(ht2->getPoseAtTimestamp(ht2, b_now + 5000000LL, &pose, nullptr) == 0);
    assert(pose.tracking_mode == 0);
    assert(pose.failure_reason == 1);
    assert(pose.timestamp == b_now);
    assert(GoogleClient_DestroyInstance(cli2) == 0);
    unsetenv("debug.vive.imu_mode");

    assert(GoogleClient_DestroyInstance(cli) == 0);
    munmap(shm, 4096);
    close(fd);
    unlink(path);
    printf("PASS: test_openpx_client_6dof_and_3dof_fallback\n");
}

static void test_pt_session_gate_stop_start_interleaving() {
    aosp_pt::PassthroughSessionGate gate;
    uint64_t g_entry = 0;

    // Stopped initially -> entry snapshot must reject.
    assert(!gate.snapshot_at_entry(g_entry));

    // Session 1 starts; callback 1 captures entry generation before reading frame data.
    assert(gate.start_locked());
    assert(gate.snapshot_at_entry(g_entry));
    assert(g_entry == 1);
    assert(gate.can_stage(g_entry));
    assert(gate.can_publish_locked(g_entry));

    // Interleaving: stop() completes, followed by start() for Session 2 while callback 1 is in-flight.
    assert(gate.stop_locked());
    assert(!gate.can_stage(g_entry));
    assert(!gate.can_publish_locked(g_entry));

    assert(gate.start_locked());
    // Old-session callback 1 resumes with g_entry==1 -> MUST be rejected at both stage and publish!
    assert(!gate.can_stage(g_entry));
    assert(!gate.can_publish_locked(g_entry));

    // New-session callback 2 enters cleanly with new generation and is accepted.
    uint64_t g_new = 0;
    assert(gate.snapshot_at_entry(g_new));
    assert(g_new > g_entry);
    assert(gate.can_stage(g_new));
    assert(gate.can_publish_locked(g_new));
    printf("PASS: test_pt_session_gate_stop_start_interleaving\n");
}

static void test_spectra_isp_nv21_bilinear_and_downsample() {
    const int sw = 32, sh = 24, stride = 64, scanlines = 32;
    std::vector<uint8_t> nv21(static_cast<size_t>(stride) * static_cast<size_t>(scanlines) * 3U / 2U, 0);
    // Pure red in BT.601 full-range: Y=76, U=85, V=255
    for (int y = 0; y < sh; ++y) {
        std::memset(nv21.data() + y * stride, 76, sw);
    }
    uint8_t* uv = nv21.data() + stride * scanlines;
    for (int cy = 0; cy < sh / 2; ++cy) {
        for (int cx = 0; cx < sw / 2; ++cx) {
            uv[cy * stride + cx * 2 + 0] = 255; // V (NV21)
            uv[cy * stride + cx * 2 + 1] = 85;  // U (NV21)
        }
    }

    std::vector<uint32_t> rgba(16 * 12, 0);
    IspYuvConvertStats st = convert_nv21_bilinear_to_rgba(
        nv21.data(), sw, sh, stride, scanlines,
        rgba.data(), 16, 12, 16, false, false);
    assert(std::fabs(st.luma_mean - 76.0f) < 1.0f);
    assert(st.luma_max == 76);
    uint32_t px = rgba[6 * 16 + 8];
    int r = px & 0xFF;
    int g = (px >> 8) & 0xFF;
    int b = (px >> 16) & 0xFF;
    assert(r > 230 && g < 30 && b < 30);

    // With uv_is_nv12=true, same bytes decode as U=255, V=85 => blue dominant.
    convert_nv21_bilinear_to_rgba(
        nv21.data(), sw, sh, stride, scanlines,
        rgba.data(), 16, 12, 16, true, true);
    uint32_t px_swapped = rgba[6 * 16 + 8];
    int rs = px_swapped & 0xFF;
    int bs = (px_swapped >> 16) & 0xFF;
    assert(bs > 230 && rs < 40);

    // Downsample NV21 preserves luma & chroma layout tightly.
    std::vector<uint8_t> small_nv21(16 * 12 * 3 / 2, 0);
    downsample_nv21_bilinear(nv21.data(), sw, sh, stride, scanlines, small_nv21.data(), 16, 12, false);
    assert(small_nv21[6 * 16 + 8] == 76);
    assert(small_nv21[16 * 12 + 3 * 16 + 4] == 255);
    assert(small_nv21[16 * 12 + 3 * 16 + 5] == 85);
    printf("PASS: test_spectra_isp_nv21_bilinear_and_downsample\n");
}

static void test_vcam_shm_jpeg_and_hidl_abi() {
    // 1. VcamShm double-buffered publish/read & active reader gate
    auto* shm = new aosp_vcam::VcamShm();
    aosp_vcam::init_vcam_shm(shm);
    assert(!aosp_vcam::vcam_has_active_reader(shm, 1000000000LL));
    shm->active_clients.store(1, std::memory_order_release);
    assert(aosp_vcam::vcam_has_active_reader(shm, 1000000000LL));
    shm->active_clients.store(0, std::memory_order_release);
    shm->last_client_mono_ns.store(5000000000LL, std::memory_order_release);
    assert(aosp_vcam::vcam_has_active_reader(shm, 6000000000LL));
    assert(!aosp_vcam::vcam_has_active_reader(shm, 9500000000LL));

    uint32_t widx = aosp_vcam::vcam_begin_write_slot(shm);
    std::memset(shm->slots[widx].data, 120, aosp_vcam::kVcamYBytes);
    std::memset(shm->slots[widx].data + aosp_vcam::kVcamYBytes, 128, aosp_vcam::kVcamUVBytes);
    aosp_vcam::vcam_commit_write_slot(shm, widx, 424242LL, aosp_vcam::kVcamWidth, aosp_vcam::kVcamHeight, false);

    std::vector<uint8_t> rd(aosp_vcam::kVcamNv21Bytes, 0);
    int64_t ts = 0;
    uint32_t rw = 0, rh = 0;
    bool is_nv12 = true;
    assert(aosp_vcam::vcam_read_latest_frame(shm, rd.data(), &ts, &rw, &rh, &is_nv12));
    assert(ts == 424242LL && rw == 1280 && rh == 960 && !is_nv12);
    assert(rd[0] == 120 && rd[aosp_vcam::kVcamYBytes] == 128);

    // 1b. Torn/odd-seq slot fails read cleanly so caller keeps last_good_buf intact
    shm->slots[shm->latest_slot.load()].seq.fetch_add(1ULL, std::memory_order_release);
    std::vector<uint8_t> staging(aosp_vcam::kVcamNv21Bytes, 0x55);
    assert(!aosp_vcam::vcam_read_latest_frame(shm, staging.data(), nullptr, nullptr, nullptr, nullptr));
    delete shm;

    // 2. Plane scaling + JPEG encoding + HAL3 JPEG blob trailer
    std::vector<uint8_t> src(64 * 48 * 3 / 2, 0);
    for (int y = 0; y < 48; ++y) {
        for (int x = 0; x < 64; ++x) src[y * 64 + x] = static_cast<uint8_t>((x * 4 + y * 2) & 0xFF);
    }
    std::memset(src.data() + 64 * 48, 128, 64 * 24);
    std::vector<uint8_t> dst_y(32 * 24, 0), dst_u(16 * 12, 0), dst_v(16 * 12, 0);
    aosp_vcam::scale_yuv420_sp_to_planes(src.data(), 64, 48, false,
                                         dst_y.data(), 32, dst_u.data(), 16, 1, dst_v.data(), 16, 1, 32, 24);
    assert(dst_u[0] == 128 && dst_v[0] == 128);

    std::vector<uint8_t> jpg;
    assert(aosp_jpeg::encode_nv21_to_jpeg(src.data(), 64, 48, false, 64, 48, 88, jpg));
    assert(jpg.size() > 200);
    assert(jpg[0] == 0xFF && jpg[1] == 0xD8); // SOI
    assert(jpg[jpg.size() - 2] == 0xFF && jpg[jpg.size() - 1] == 0xD9); // EOI

    std::vector<uint8_t> blob(4096, 0);
    assert(aosp_vcam::write_jpeg_blob_trailer(blob.data(), blob.size(), jpg.data(), jpg.size()));
    uint16_t tid = 0;
    uint32_t tsz = 0;
    std::memcpy(&tid, blob.data() + blob.size() - 8, sizeof(tid));
    std::memcpy(&tsz, blob.data() + blob.size() - 4, sizeof(tsz));
    assert(tid == 0x00FFU && tsz == jpg.size());

    // 2b. AOSP JPEG BLOB buffer sizing scales accurately with resolution (never over-estimates smaller sizes)
    const size_t sz_1280 = aosp_vcam::compute_aosp_jpeg_blob_size(1280, 960, 1280, 960, 2U * 1024U * 1024U);
    const size_t sz_960  = aosp_vcam::compute_aosp_jpeg_blob_size(960, 720, 1280, 960, 2U * 1024U * 1024U);
    const size_t sz_640  = aosp_vcam::compute_aosp_jpeg_blob_size(640, 480, 1280, 960, 2U * 1024U * 1024U);
    assert(sz_1280 == 2U * 1024U * 1024U);
    assert(sz_960 > 1200000U && sz_960 < 1400000U);
    assert(sz_640 > 700000U && sz_640 < 750000U);
    assert(sz_640 < sz_960 && sz_960 < sz_1280);

    // 3. HidlAbiString short & long libc++ SSO ABI layout
    HidlAbiString hs{};
    hs.init_from_cstr("legacy/0");
    assert(hs.s.size_x2 == 0x10U);
    assert(std::strcmp(hs.s.data, "legacy/0") == 0);
    static const char kLong[] = "android.hardware.camera.provider@2.4::ICameraProvider";
    HidlAbiString hl{};
    hl.init_from_cstr(kLong);
    assert((hl.l.cap_or_1 & 1ULL) == 1ULL);
    assert(hl.l.size == std::strlen(kLong));
    assert(hl.l.ptr == kLong);
    printf("PASS: test_vcam_shm_jpeg_and_hidl_abi\n");
}

// DWARF-verified OpenPX Hand Joints & Gestures C ABIs for dlopen round-trip tests.
struct TestOpxHandJoint {
    int32_t  joint_state;
    Opx_Pose joint_pose;
    float    joint_linear_velocity[3];
    float    joint_angular_velocity[3];
    float    joint_confidence;
    float    joint_radius;
};
struct TestOpxHandSkeleton {
    int32_t          hand_state;
    int32_t          handedness;
    int64_t          timestamp;
    Opx_Uuid         space;
    TestOpxHandJoint hand_joints[26];
    float            hand_scale;
    float            hand_confidence;
    float            hand_identity_parameters[6];
    float            hand_pose_parameters[26];
    Opx_Uuid         id;
    int32_t          image_quality;
    int32_t          pad_tail;
};
struct TestOpxHandJointsIface {
    Opx_Client client;
    int32_t (*setTrackingMode)(TestOpxHandJointsIface*, int32_t);
    int32_t (*getHandSkeleton)(TestOpxHandJointsIface*, int64_t, TestOpxHandSkeleton*);
    int32_t (*getHandSkeletonWithTimestamp)(TestOpxHandJointsIface*, int64_t, TestOpxHandSkeleton*, int64_t*);
    int32_t (*getHandJoint)(TestOpxHandJointsIface*, int64_t, int32_t, int64_t*, int32_t*, Opx_Uuid*, TestOpxHandJoint*);
    int32_t (*getTrackingMode)(TestOpxHandJointsIface*, int32_t*);
    int32_t (*requestTrackingMode)(TestOpxHandJointsIface*, int32_t);
    int32_t (*logTelemetryData)(TestOpxHandJointsIface*, void*);
};
struct TestOpxHandGesture {
    int32_t  hand_state;
    int32_t  handedness;
    int64_t  timestamp;
    uint32_t gesture_state;
    uint32_t gesture_type;
    float    gesture_completeness;
    Opx_Pose pose;
    Opx_Uuid id;
    int32_t  pad_tail;
};
struct TestOpxHandGesturesIface {
    Opx_Client client;
    int32_t (*setTrackingMode)(TestOpxHandGesturesIface*, int32_t);
    int32_t (*getHandGesture)(TestOpxHandGesturesIface*, int64_t, TestOpxHandGesture*);
    int32_t (*queryHandGesture)(TestOpxHandGesturesIface*, int64_t, uint32_t, TestOpxHandGesture*);
};

static void write_horus_joint(uint8_t* raw, size_t base_off, int j,
                              float x, float y, float z,
                              float qw = 1.0f, float qx = 0.0f, float qy = 0.0f, float qz = 0.0f) {
    uint8_t* jp = raw + base_off + static_cast<size_t>(j) * vive_hand::kHorusHandJointStride;
    float p[3] = {x, y, z};
    float q[4] = {qw, qx, qy, qz};
    std::memcpy(jp + 0, p, sizeof(p));
    std::memcpy(jp + 16, q, sizeof(q));
}

static void test_hand_tracking_decode_pinch_and_openpx_clients() {
    using namespace vive_hand;

    // 1. Construct a valid 3,680-byte HorusPoseRaw with left hand pinching (1.5 cm) and right hand open palm
    //    HTC HorusPose_t uses state == 0 for VALID and state != 0 (1) for INVALID.
    HorusPoseRaw raw{};
    std::memset(&raw, 0, sizeof(raw));
    int32_t valid_st = kHorusHandStateValid;
    int32_t invalid_st = kHorusHandStateInvalid;
    int64_t hw_ts = 123456789000LL;
    uint32_t fcnt = 42;
    std::memcpy(raw.bytes + kHorusHandOffLeftState, &valid_st, sizeof(valid_st));
    std::memcpy(raw.bytes + kHorusHandOffRightState, &valid_st, sizeof(valid_st));
    std::memcpy(raw.bytes + kHorusHandOffHwTs, &hw_ts, sizeof(hw_ts));
    std::memcpy(raw.bytes + kHorusHandOffFrameCnt, &fcnt, sizeof(fcnt));

    // Left hand centered near (-0.20, -0.05, -0.45): thumb tip and index tip 1.5 cm apart
    for (int j = 0; j < kNumJoints; ++j) {
        write_horus_joint(raw.bytes, kHorusHandOffLeftJoints, j, -0.20f, -0.05f, -0.45f);
    }
    write_horus_joint(raw.bytes, kHorusHandOffLeftJoints, kJointWrist,    -0.20f, -0.10f, -0.35f);
    write_horus_joint(raw.bytes, kHorusHandOffLeftJoints, kJointPalm,     -0.20f, -0.07f, -0.42f);
    write_horus_joint(raw.bytes, kHorusHandOffLeftJoints, kJointThumbTip, -0.20f, -0.05f, -0.48f);
    write_horus_joint(raw.bytes, kHorusHandOffLeftJoints, kJointIndexTip, -0.185f, -0.05f, -0.48f);

    // Right hand open palm near (+0.20, -0.05, -0.45): fingertips >= 14 cm from wrist, thumb-index 8 cm apart
    for (int j = 0; j < kNumJoints; ++j) {
        write_horus_joint(raw.bytes, kHorusHandOffRightJoints, j, 0.20f, -0.05f, -0.45f);
    }
    write_horus_joint(raw.bytes, kHorusHandOffRightJoints, kJointWrist,     0.20f, -0.20f, -0.45f);
    write_horus_joint(raw.bytes, kHorusHandOffRightJoints, kJointPalm,      0.20f, -0.12f, -0.45f);
    write_horus_joint(raw.bytes, kHorusHandOffRightJoints, kJointThumbTip,  0.12f, -0.06f, -0.45f);
    write_horus_joint(raw.bytes, kHorusHandOffRightJoints, kJointIndexTip,  0.20f, -0.05f, -0.45f);
    write_horus_joint(raw.bytes, kHorusHandOffRightJoints, kJointMiddleTip, 0.22f, -0.04f, -0.45f);
    write_horus_joint(raw.bytes, kHorusHandOffRightJoints, kJointRingTip,   0.24f, -0.06f, -0.45f);
    write_horus_joint(raw.bytes, kHorusHandOffRightJoints, kJointLittleTip, 0.26f, -0.08f, -0.45f);

    HandTransformContext xform{};
    xform.coord_mode = 0;
    HandPinchHysteresis hyst{};
    DecodedHandsFrame dec{};
    assert(decode_horus_hand_pose(raw.bytes, sizeof(raw.bytes), xform, hyst, dec));
    assert(dec.hw_ts_ns == static_cast<uint64_t>(hw_ts));
    assert(dec.frame_cnt == fcnt);
    assert(dec.hands[0].tracked == 1 && dec.hands[0].handedness == 1);
    assert(dec.hands[1].tracked == 1 && dec.hands[1].handedness == 2);
    assert(dec.hands[0].pinch_completeness == 1.0f);
    assert(dec.hands[1].open_palm_score == 1.0f);
    assert(dec.hands[1].pinch_completeness < 0.1f);
    assert(dec.hands[0].joints[kJointIndexTip].state == kOpxJointStateValid);
    assert(std::fabs(dec.hands[0].joints[kJointIndexTip].pos[0] - (-0.185f)) < 1e-4f);

    {
        // Give both hands identical joint arrays but distinct root transforms.
        auto local = raw;
        std::memcpy(local.bytes+kHorusHandOffRightJoints,local.bytes+kHorusHandOffLeftJoints,
                    kNumJoints*kHorusHandJointStride);
        write_horus_joint(local.bytes,kHorusHandOffLeftRoot,0,-.4f,0,0,0,0,1,0);
        write_horus_joint(local.bytes,kHorusHandOffRightRoot,0,.6f,0,0);
        HandTransformContext ctx{};
        ctx.coord_mode=2;
        ctx.origin_world[0]=.1f;
        HandPinchHysteresis ph{};
        DecodedHandsFrame hands{};
        auto run=[&]() {
            assert(decode_horus_hand_pose(local.bytes,sizeof(local.bytes),ctx,ph,hands));
        };
        run();
        auto& l=hands.hands[0];
        auto& r=hands.hands[1];
        assert(l.tracked && r.tracked);
        assert(std::fabs(l.joints[kJointWrist].pos[0]+.3f)<1e-5f);
        assert(std::fabs(l.joints[kJointWrist].pos[2]-.35f)<1e-5f);
        assert(std::fabs(r.joints[kJointWrist].pos[0]-.3f)<1e-5f);
        assert(std::fabs(std::fabs(l.joints[kJointWrist].rot[1])-3.14159265f)<1e-5f);
        assert(l.pinch_completeness==r.pinch_completeness);
        write_horus_joint(local.bytes,kHorusHandOffLeftRoot,0,0,0,0,0);
        run();
        assert(!l.tracked && r.tracked);
        write_horus_joint(local.bytes,kHorusHandOffLeftRoot,0,NAN,0,0);
        run();
        assert(!l.tracked && r.tracked);
    }

    // 2. Verify pinch hysteresis holds between 2.4 cm and 3.6 cm and releases >= 3.6 cm
    HandPinchHysteresis h2{};
    assert(h2.update(0, 0.020f, true) == 1.0f);
    assert(h2.update(0, 0.030f, true) == 1.0f); // still engaged inside hysteresis band
    assert(h2.update(0, 0.040f, true) < 0.92f); // released above 3.6 cm
    assert(h2.update(0, 0.030f, true) < 0.92f); // does not re-engage until <= 2.4 cm

    // 3. Verify coord_mode=1 composes head-relative joint poses with head_pos/head_rot
    xform.coord_mode = 1;
    xform.head_pos[0] = 1.0f; xform.head_pos[1] = 1.5f; xform.head_pos[2] = -0.5f;
    DecodedHandsFrame dec_rel{};
    assert(decode_horus_hand_pose(raw.bytes, sizeof(raw.bytes), xform, hyst, dec_rel));
    assert(std::fabs(dec_rel.hands[0].joints[kJointThumbTip].pos[0] - 0.80f) < 1e-4f);
    assert(std::fabs(dec_rel.hands[0].joints[kJointThumbTip].pos[1] - 1.45f) < 1e-4f);
    assert(std::fabs(dec_rel.hands[0].joints[kJointThumbTip].pos[2] - (-0.98f)) < 1e-4f);

    // 3b. Verify invalid quaternions (zero/NaN) are rejected, missing fingertips fail-close gesture scores,
    //     INVALID state (1) and collapsed zero-extent hands are rejected, and out-of-range gesture floats clamp to 0.
    HorusPoseRaw bad_raw{};
    std::memset(&bad_raw, 0, sizeof(bad_raw));
    std::memcpy(bad_raw.bytes + kHorusHandOffLeftState, &valid_st, sizeof(valid_st));
    std::memcpy(bad_raw.bytes + kHorusHandOffRightState, &valid_st, sizeof(valid_st));
    float huge_gest = 1e20f;
    float neg_gest = -5.0f;
    std::memcpy(bad_raw.bytes + kHorusHandOffLeftGest, &huge_gest, sizeof(huge_gest));
    std::memcpy(bad_raw.bytes + kHorusHandOffRightGest, &neg_gest, sizeof(neg_gest));
    // Left hand has all-zero quaternions -> must NOT be tracked and must NOT trigger false pinch
    // Right hand has valid core joints + extended index, but zeroed/invalid middle & ring tips -> scores must be 0
    for (int j = 0; j < kNumJoints; ++j) {
        if (j == kJointMiddleTip || j == kJointRingTip || j == kJointLittleTip) {
            write_horus_joint(bad_raw.bytes, kHorusHandOffRightJoints, j, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f);
        } else {
            write_horus_joint(bad_raw.bytes, kHorusHandOffRightJoints, j, 0.20f, -0.10f, -0.45f);
        }
    }
    write_horus_joint(bad_raw.bytes, kHorusHandOffRightJoints, kJointWrist,    0.20f, -0.25f, -0.45f);
    write_horus_joint(bad_raw.bytes, kHorusHandOffRightJoints, kJointIndexTip, 0.20f, -0.05f, -0.45f);
    HandTransformContext xform_zero{};
    HandPinchHysteresis hyst_bad{};
    DecodedHandsFrame dec_bad{};
    assert(decode_horus_hand_pose(bad_raw.bytes, sizeof(bad_raw.bytes), xform_zero, hyst_bad, dec_bad));
    assert(dec_bad.hands[0].tracked == 0 && dec_bad.hands[0].pinch_completeness == 0.0f);
    assert(dec_bad.hands[0].htc_gesture_type == 0 && dec_bad.hands[1].htc_gesture_type == 0);
    assert(dec_bad.hands[1].tracked == 1);
    assert(dec_bad.hands[1].open_palm_score == 0.0f && dec_bad.hands[1].pointing_score == 0.0f);

    // 3c. Verify HTC state=1 (INVALID) with identity-quat zeroed joints is rejected AND state=0 collapsed joints is rejected
    HorusPoseRaw inv_raw{};
    std::memset(&inv_raw, 0, sizeof(inv_raw));
    std::memcpy(inv_raw.bytes + kHorusHandOffLeftState, &invalid_st, sizeof(invalid_st));
    std::memcpy(inv_raw.bytes + kHorusHandOffRightState, &valid_st, sizeof(valid_st));
    for (int j = 0; j < kNumJoints; ++j) {
        write_horus_joint(inv_raw.bytes, kHorusHandOffLeftJoints, j, 0.0f, 0.0f, 0.0f);
        write_horus_joint(inv_raw.bytes, kHorusHandOffRightJoints, j, 0.0f, 0.0f, 0.0f);
    }
    DecodedHandsFrame dec_inv{};
    assert(decode_horus_hand_pose(inv_raw.bytes, sizeof(inv_raw.bytes), xform_zero, hyst_bad, dec_inv));
    assert(dec_inv.hands[0].tracked == 0 && dec_inv.hands[0].pinch_completeness == 0.0f);
    assert(dec_inv.hands[1].tracked == 0 && dec_inv.hands[1].pinch_completeness == 0.0f);

    // 4. Write temp SHM and dlopen both OpenPX hand plugins for full ABI + staleness verification
    char tmp_path[] = "/tmp/vive_test_hand_shm_XXXXXX";
    int fd = mkstemp(tmp_path);
    assert(fd >= 0);
    assert(ftruncate(fd, 8192) == 0);
    auto* shm = static_cast<ViveHandPoseShm*>(mmap(nullptr, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
    assert(shm != MAP_FAILED);
    init_hand_pose_shm(shm);
    int64_t now_b = read_clk(CLOCK_BOOTTIME);
    shm->seq.store(1, std::memory_order_release);
    shm->boot_ns = now_b;
    shm->mono_ns = read_clk(CLOCK_MONOTONIC);
    shm->hw_ts_ns = dec.hw_ts_ns;
    shm->sample_count = 1;
    shm->flags = kHandFlagActive | kHandFlagWorldSpace;
    std::memcpy(shm->hands, dec.hands, sizeof(dec.hands));
    shm->seq.store(2, std::memory_order_release);
    setenv("VIVE_HAND_SHM_PATH", tmp_path, 1);

    const char* joints_so = getenv("VIVE_TEST_HAND_JOINTS_SO");
    const char* gestures_so = getenv("VIVE_TEST_HAND_GESTURES_SO");
    assert(joints_so && gestures_so);

    using fn_create = int32_t (*)(uint32_t, void*, Opx_Client**);
    using fn_destroy = void (*)(Opx_Client*);

    void* hj = dlopen(joints_so, RTLD_NOW | RTLD_LOCAL);
    assert(hj != nullptr);
    auto j_create = reinterpret_cast<fn_create>(dlsym(hj, "GoogleClient_CreateInstance"));
    auto j_destroy = reinterpret_cast<fn_destroy>(dlsym(hj, "GoogleClient_DestroyInstance"));
    assert(j_create && j_destroy);

    Opx_Client* jc_raw = nullptr;
    uint32_t iface_joints = (6U << 16) | 1U;
    assert(j_create(iface_joints, nullptr, &jc_raw) == 0 && jc_raw != nullptr);
    auto* jc = reinterpret_cast<TestOpxHandJointsIface*>(jc_raw);
    TestOpxHandSkeleton skels[2]{};
    int64_t out_ts = 0;
    // Cold loading the first ASan plugin can also exceed the 300 ms freshness window.
    shm->seq.store(3, std::memory_order_release);
    now_b = read_clk(CLOCK_BOOTTIME);
    shm->boot_ns = now_b;
    shm->mono_ns = read_clk(CLOCK_MONOTONIC);
    shm->seq.store(4, std::memory_order_release);
    assert(jc->getHandSkeletonWithTimestamp(jc, now_b, skels, &out_ts) == 0);
    assert(out_ts == now_b);
    assert(skels[0].hand_state == 1 && skels[0].handedness == 1 && skels[0].space.data[15] == 0x1a);
    assert(skels[1].hand_state == 1 && skels[1].handedness == 2 && skels[1].space.data[15] == 0x1a);
    assert(skels[0].hand_joints[kJointThumbTip].joint_state == kOpxJointStateValid);
    assert(std::fabs(skels[0].hand_joints[kJointIndexTip].joint_pose.translation[0] - (-0.185f)) < 1e-4f);

    void* hg = dlopen(gestures_so, RTLD_NOW | RTLD_LOCAL);
    assert(hg != nullptr);
    auto g_create = reinterpret_cast<fn_create>(dlsym(hg, "GoogleClient_CreateInstance"));
    auto g_destroy = reinterpret_cast<fn_destroy>(dlsym(hg, "GoogleClient_DestroyInstance"));
    assert(g_create && g_destroy);

    Opx_Client* gc_raw = nullptr;
    uint32_t iface_gest = (7U << 16) | 1U;
    assert(g_create(iface_gest, nullptr, &gc_raw) == 0 && gc_raw != nullptr);
    auto* gc = reinterpret_cast<TestOpxHandGesturesIface*>(gc_raw);
    TestOpxHandGesture gests[2]{};
    // Loading the ASan-instrumented second plugin can exceed the 300 ms freshness
    // window, so publish a new producer sample before testing valid gestures.
    shm->seq.store(5, std::memory_order_release);
    now_b = read_clk(CLOCK_BOOTTIME);
    shm->boot_ns = now_b;
    shm->mono_ns = read_clk(CLOCK_MONOTONIC);
    shm->seq.store(6, std::memory_order_release);
    assert(gc->getHandGesture(gc, now_b, gests) == 0);
    assert(gests[0].hand_state == 1 && gests[0].gesture_state == 3U && gests[0].gesture_type == 1U);
    assert(gests[0].gesture_completeness == 1.0f);
    assert(gests[1].hand_state == 1 && gests[1].gesture_state == 3U && gests[1].gesture_completeness < 0.1f);
    assert(gc->queryHandGesture(gc, now_b, 6U, gests) == 0);
    assert(gests[1].hand_state == 1 && gests[1].gesture_type == 6U && gests[1].gesture_completeness == 1.0f);

    // 5. Verify 300 ms staleness fail-closed returns hand_state = 0 on both plugins
    shm->seq.store(7, std::memory_order_release);
    shm->boot_ns = now_b - 500000000LL;
    shm->seq.store(8, std::memory_order_release);
    assert(jc->getHandSkeleton(jc, now_b, skels) == 0);
    assert(skels[0].hand_state == 0 && skels[1].hand_state == 0);
    assert(gc->getHandGesture(gc, now_b, gests) == 0);
    assert(gests[0].hand_state == 0 && gests[1].hand_state == 0);

    j_destroy(jc_raw);
    g_destroy(gc_raw);
    dlclose(hj);
    dlclose(hg);
    unsetenv("VIVE_HAND_SHM_PATH");
    munmap(shm, 8192);
    close(fd);
    unlink(tmp_path);
    printf("PASS: test_hand_tracking_decode_pinch_and_openpx_clients\n");
}

static void test_hand_post_init_sync_readiness() {
    vive_horus::HandPostInitSync sync;
    // Early pose callbacks before hand engine emits callbacks must NOT latch sync.
    assert(!sync.should_apply(true, 0));
    assert(!sync.applied());
    // Missing wvr_set_info symbol must not latch sync even when hand callbacks start.
    assert(!sync.should_apply(false, 1));
    assert(!sync.applied());
    // Failed dispatch (e.g., hand_proxy NULL) keeps sync pending for bounded retries.
    assert(sync.should_apply(true, 1));
    sync.record_attempt(false);
    assert(!sync.applied() && !sync.exhausted() && sync.attempts() == 1);
    assert(sync.should_apply(true, 2));
    // Once dispatched, sync latches one-shot.
    sync.record_attempt(true);
    assert(sync.applied() && !sync.exhausted());
    assert(!sync.should_apply(true, 3));

    // Bounded retry exhaustion stops retrying cleanly.
    vive_horus::HandPostInitSync fail_sync;
    for (int i = 0; i < vive_horus::HandPostInitSync::kMaxAttempts; ++i) {
        assert(fail_sync.should_apply(true, 1));
        fail_sync.record_attempt(false);
    }
    assert(!fail_sync.applied() && fail_sync.exhausted());
    assert(!fail_sync.should_apply(true, 1));
    printf("PASS: test_hand_post_init_sync_readiness\n");
}

static void test_hand_ir_control_policy() {
    using namespace vive_horus;
    HandIrContext c{};
    assert(!make_hand_ir_plan(c).valid());
    c = {0, 0, 0, 1, 1, 60, 0, 3, 1, 187};
    auto p = make_hand_ir_plan(c);
    assert(p.mode == 1 && p.size == 2 && p.bytes[0] == 0 && p.bytes[1] == 4);
    assert(p.linecount == 187 && p.fps_arg == 30);
    c.rs = 1;
    p = make_hand_ir_plan(c);
    assert(p.mode == 2 && p.bytes[1] == 16);
    c.same = 1;
    assert(make_hand_ir_plan(c).mode == 1);
    // Compare all mixed patterns byte-for-byte, including the distinct 50 FPS schedules.
    const uint8_t expected[4][10] = {{12,4,0,4,0,4}, {12,16,0,16,0,16},
                                    {12,4,0,4}, {12,16,0,16,0,28,0,16,0,16}};
    const int modes[] = {4,5,7,8};
    const uint32_t lengths[] = {6,6,4,10};
    for (int i = 0; i < 4; ++i) {
        c.pl = 1; c.rs = 1; c.same = (i % 2 == 0); c.fps = i < 2 ? 60 : 50;
        p = make_hand_ir_plan(c);
        assert(p.mode == modes[i] && p.size == lengths[i]);
        assert(memcmp(p.bytes, expected[i], p.size) == 0);
        // Independent safety limits recovered from Horus and libir, not a second generator.
        double power = 0;
        unsigned levels[4] = {};
        const double mw[] = {0, 0.0083, 0.0183, 0.0353};
        for (uint32_t j = 0; j < p.size; ++j) {
            for (unsigned shift = 0; shift <= 4; shift += 2) {
                unsigned level = (p.bytes[j] >> shift) & 3U;
                ++levels[level]; power += mw[level];
            }
        }
        const double rate = double(p.fps_arg) / p.size;
        assert(levels[1] * rate <= 15.0001 && levels[2] == 0 && levels[3] * rate <= 6.2501);
        assert(power * rate <= 0.7761);
    }
    const HandIrContext good = {0, 0, 0, 1, 1, 60, 0, 3, 1, 187};
    // Each unsupported/missing state fails closed instead of guessing an emitter/power.
    for (int i = 0; i < 11; ++i) {
        c = good;
        switch (i) {
            case 0: c.eye_status = 1; break; case 1: c.scene_power = 2; break;
            case 2: c.hand_power = 3; break; case 3: c.linecount = 0; break;
            case 4: c.linecount = 188; break; case 5: c.fps = 90; break;
            case 6: c.pl = 2; break; case 7: c.rs = -1; break;
            case 8: c.same = 1; break; case 9: c.ht = 0; break;
            case 10: c.ll = 0; break;
        }
        assert(!make_hand_ir_plan(c).valid());
    }
    p = make_hand_ir_plan(good);
    HandIrDispatch dispatch;
    assert(!dispatch.should_submit({}, 0, 1));
    assert(dispatch.should_submit(p, 0, 1));
    dispatch.record(p, 0, 1, false);
    assert(!dispatch.should_submit(p, 0, 2));
    assert(dispatch.should_submit(p, 0, 1000000001LL));
    dispatch.record(p, 0, 1000000001LL, true);
    assert(!dispatch.should_submit(p, 0, 3000000001LL)); // Submission, never hardware acceptance.
    assert(dispatch.should_submit(p, 1, 3000000001LL)); // Observed vendor reset invalidates submission.
    for (int i = dispatch.attempts(); i < HandIrDispatch::kMaxAttempts; ++i)
        dispatch.record(p, i, (i + 1LL) * 1000000000LL, false);
    assert(!dispatch.should_submit(p, 100, 100000000000LL));
    printf("PASS: test_hand_ir_control_policy\n");
}

static void test_pose_static_state_and_drift_diagnostics() {
    using namespace vive_horus;
    HorusPoseSample raw{};
    raw.status = 0x200009; raw.result = 300;
    assert((raw.status & kHorusStatusStatic) != 0);
    PoseDriftDiagnostics diagnostics;
    PoseDriftWindow w{};
    // Stationary vendor drift remains visible through a fixed head-frame + yaw recenter.
    const Quat head_c{0.70710678f, -0.70710678f, 0, 0};
    const Quat recenter{0, std::sin(0.3f), 0, std::cos(0.3f)};
    for (int i = 0; i <= 50; ++i) {
        float angle = -0.33f * (i * 0.1f) / 57.2957795131f;
        raw.rot = {0, std::sin(angle/2), 0, std::cos(angle/2)};
        if (i % 2) { raw.rot.y = -raw.rot.y; raw.rot.w = -raw.rot.w; }
        raw.ts_ns = 1000000000ULL + i * 100000000ULL;
        raw.pos[0] = -0.003f * i / 50;
        Quat q = qmul(recenter, qmul(raw.rot, head_c));
        bool ready = diagnostics.update(raw, q, raw.pos[0], w);
        assert(ready == (i == 50));
    }
    assert(w.all_static && std::fabs(w.raw_y_deg_s + 0.33f) < 0.0001f);
    assert(std::fabs(w.raw_y_deg_s - w.shm_y_deg_s) < 0.0001f);
    assert(std::fabs(w.raw_dx + 0.003f) < 0.00001f && w.raw_dx == w.shm_dx);
    raw.rot.x = NAN;
    assert(!diagnostics.update(raw, {}, 0, w));
    raw.rot = {}; raw.ts_ns += 10000000000ULL;
    assert(!diagnostics.update(raw, {}, 0, w));
    printf("PASS: test_pose_static_state_and_drift_diagnostics\n");
}

static void test_pose_clock_resume() {
    // Room trial 2: HTC emits -1 before valid time, then again after lock.
    {
        HorusPoseProcessor clock;
        HorusPoseSample pose{};
        pose.rot = {0,0,0,1};
        pose.status = 0x200009;
        pose.result = 300;
        pose.ts_ns = UINT64_MAX;
        assert(!clock.process(pose, 32000000000LL, 32000000000LL).valid);
        pose.result = 200;
        pose.ts_ns = 35499313000ULL;
        assert(clock.process(pose, pose.ts_ns, pose.ts_ns).valid);
        pose.result = 301;
        pose.ts_ns = UINT64_MAX;
        assert(!clock.process(pose, 37500000000LL, 37500000000LL).valid);
        pose.result = 200;
        pose.ts_ns = 39403921000ULL;
        assert(clock.process(pose, pose.ts_ns, pose.ts_ns).valid);
        assert(clock.rejected_samples() == 2);
    }

    HorusPoseProcessor proc;
    proc.set_frame_mode(kFrameIdentity);
    HorusPoseSample s{};
    s.rot = {0, 0, 0, 1};
    s.pos[0] = 1;
    for (int wake = 0; wake < 10; ++wake) {
        proc.begin_tracking_session();
        const int64_t t = 428171768000LL + wake * 25000000000LL;
        s.status = 0x200009;
        s.result = 300;
        s.ts_ns = t + 23924085000LL;
        auto pre = proc.process(s, t, t);
        assert(pre.valid && !pre.is_6dof);
        s.status = 1; s.result = 101; s.ts_ns /= 1000;
        assert(!proc.process(s, t, t).valid);
        s.status = 0x200009; s.result = 200;
        s.pos[0] = wake ? 1.25f : 1.0f;
        for (int i=0; i<10; ++i) {
            s.ts_ns = t + 2000000LL * i;
            auto out = proc.process(s, s.ts_ns, s.ts_ns);
            assert(out.valid && out.is_6dof == (i == 9));
            if (i == 9 && wake) assert(std::fabs(out.px - 0.25f) < 0.001f);
        }
        s.ts_ns -= 10000000000LL;
        assert(!proc.process(s, t, t).valid);
    }
    assert(proc.rejected_samples() == 20);
}

static void test_camera_error_is_terminal() {
    using namespace aosp_pt;
    std::atomic<int8_t> current{PT_READY};
    std::deque<int8_t> queue;
    queue_camera_state(current, queue, PT_STARTING);
    queue_camera_state(current, queue, PT_STARTED);
    assert(current == PT_STARTED && queue.size() == 2);
    queue_camera_state(current, queue, PT_ERROR);
    assert(current == PT_ERROR && queue.size() == 1 && queue.front() == PT_ERROR);
    queue.clear();
    for (auto next : {PT_STOPPING, PT_READY, PT_STARTING, PT_STARTED, PT_ERROR})
        queue_camera_state(current, queue, next);
    assert(current == PT_ERROR && queue.empty());
    queue_camera_state(current, queue, PT_UNKNOWN, true);
    assert(queue.size() == 1 && queue.front() == PT_ERROR);
}


static void test_sysfs_panel_power_parse() {
    assert(vive_camera::parse_backlight_brightness("3185\n") == vive_camera::Power::Awake);
    assert(vive_camera::parse_backlight_brightness("1") == vive_camera::Power::Awake);
    assert(vive_camera::parse_backlight_brightness("0\n") == vive_camera::Power::Asleep);
    assert(vive_camera::parse_backlight_brightness("") == vive_camera::Power::Unknown);
    assert(vive_camera::parse_backlight_brightness("-1\n") == vive_camera::Power::Unknown);
    assert(vive_camera::parse_backlight_brightness("abc\n") == vive_camera::Power::Unknown);

    char tmp_on[] = "/tmp/vive_bl_on_XXXXXX";
    int fd_on = mkstemp(tmp_on);
    assert(fd_on >= 0);
    assert(write(fd_on, "3185\n", 5) == 5);
    close(fd_on);

    char tmp_off[] = "/tmp/vive_bl_off_XXXXXX";
    int fd_off = mkstemp(tmp_off);
    assert(fd_off >= 0);
    assert(write(fd_off, "0\n", 2) == 2);
    close(fd_off);

    const char* paths_on[] = {"/tmp/vive_nonexistent_bl_path", tmp_on};
    assert(vive_camera::read_sysfs_panel_power(paths_on, 2) == vive_camera::Power::Awake);
    const char* paths_off[] = {tmp_off};
    assert(vive_camera::read_sysfs_panel_power(paths_off, 1) == vive_camera::Power::Asleep);
    const char* paths_miss[] = {"/tmp/vive_nonexistent_bl_path"};
    assert(vive_camera::read_sysfs_panel_power(paths_miss, 1) == vive_camera::Power::Unknown);

    unlink(tmp_on);
    unlink(tmp_off);
    printf("PASS: test_sysfs_panel_power_parse\n");
}

static void test_hands_stay_head_coherent_across_3dof_and_room_change() {
    using namespace vive_horus;
    using namespace vive_hand;

    // 1. Lock 6DoF upstairs at raw.pos = (5.0, 2.5, -4.0), then walk downstairs to (-3.0, 0.0, 2.0)
    //    and drop into 3DoF fallback (head_pos = 0,0,0). Hands in raw downstairs coords must stay
    //    right in front of the head (not stranded 10m away upstairs or rejected by kMaxHandDistFromHeadM).
    HorusPoseProcessor proc;
    proc.set_frame_mode(kFrameIdentity);
    HorusPoseSample s{};
    s.status = kHorusStatusPoseValid | kHorusStatus6DofPos;
    s.result = kHorusResult6DofLock;
    s.rot = {0.0f, 0.0f, 0.0f, 1.0f};
    s.pos[0] = 5.0f; s.pos[1] = 2.5f; s.pos[2] = -4.0f;
    ProcessedHeadPose out{};
    for (int i = 0; i < 12; ++i) {
        s.ts_ns = 1000000000ULL + static_cast<uint64_t>(i) * 5000000ULL;
        out = proc.process(s, static_cast<int64_t>(s.ts_ns), static_cast<int64_t>(s.ts_ns));
    }
    assert(out.valid && out.is_6dof);

    // Simulate sudden cross-room jump / 3DoF drop downstairs at (-3.0, 0.0, 2.0)
    s.result = 300; // non-6DoF lock
    s.pos[0] = -3.0f; s.pos[1] = 0.0f; s.pos[2] = 2.0f;
    for (int i = 0; i < HorusPoseProcessor::kDrop6DofSamples + 5; ++i) {
        s.ts_ns += 5000000ULL;
        out = proc.process(s, static_cast<int64_t>(s.ts_ns), static_cast<int64_t>(s.ts_ns));
    }
    assert(out.valid && !out.is_6dof);
    assert(std::fabs(out.px) < 1e-4f && std::fabs(out.py) < 1e-4f && std::fabs(out.pz) < 1e-4f);

    float origin[3]{}, raw_head[3]{};
    bool has_raw = false;
    Quat q_unyaw{};
    proc.get_recenter_state(origin, q_unyaw, raw_head, &has_raw);
    assert(has_raw);
    assert(std::fabs(raw_head[0] - (-3.0f)) < 1e-4f);

    // Build a synthetic Horus hand buffer placed 0.40 m in front of downstairs raw_head
    uint8_t hbuf[kHorusHandPoseSize]{};
    int32_t left_state = kHorusHandStateValid;
    int32_t right_state = kHorusHandStateInvalid;
    std::memcpy(hbuf + kHorusHandOffLeftState, &left_state, 4);
    std::memcpy(hbuf + kHorusHandOffRightState, &right_state, 4);
    float root_pos[3] = {-3.0f, -0.10f, 1.60f};
    float root_q[4] = {1.0f, 0.0f, 0.0f, 0.0f}; // wxyz
    std::memcpy(hbuf + kHorusHandOffLeftRoot, root_pos, sizeof(root_pos));
    std::memcpy(hbuf + kHorusHandOffLeftRoot + 16, root_q, sizeof(root_q));
    for (int j = 0; j < kNumJoints; ++j) {
        uint8_t* jp = hbuf + kHorusHandOffLeftJoints + static_cast<size_t>(j) * kHorusHandJointStride;
        float lp[3] = {0.0f, 0.0f, -0.01f * static_cast<float>(j)};
        if (j == kJointPalm) { lp[0] = 0.0f; lp[1] = 0.02f; lp[2] = -0.03f; }
        if (j == kJointIndexTip) { lp[0] = 0.02f; lp[1] = 0.04f; lp[2] = -0.08f; }
        if (j == kJointThumbTip) { lp[0] = -0.02f; lp[1] = 0.03f; lp[2] = -0.06f; }
        std::memcpy(jp, lp, sizeof(lp));
        std::memcpy(jp + 16, root_q, sizeof(root_q));
    }

    HandTransformContext xform{};
    std::memcpy(xform.origin_world, origin, sizeof(origin));
    xform.q_unyaw = q_unyaw;
    xform.head_pos[0] = out.px; xform.head_pos[1] = out.py; xform.head_pos[2] = out.pz;
    xform.head_rot = out.q;
    std::memcpy(xform.raw_head_pos, raw_head, sizeof(raw_head));
    xform.has_raw_head_pos = has_raw;
    xform.coord_mode = 2;

    HandPinchHysteresis hyst{};
    DecodedHandsFrame decoded{};
    assert(decode_horus_hand_pose(hbuf, sizeof(hbuf), xform, hyst, decoded));
    assert(decoded.hands[0].tracked == 1);
    assert(std::fabs(decoded.hands[0].joints[kJointWrist].pos[0] - 0.0f) < 0.01f);
    assert(std::fabs(decoded.hands[0].joints[kJointWrist].pos[1] - (-0.10f)) < 0.01f);
    assert(std::fabs(decoded.hands[0].joints[kJointWrist].pos[2] - (-0.40f)) < 0.01f);

    // 2. Room switch notification re-anchors cleanly without jump-rejecting the new room origin
    proc.notify_room_map_change();
    s.result = kHorusResult6DofLock;
    s.pos[0] = -3.0f; s.pos[1] = 0.0f; s.pos[2] = 2.0f;
    uint64_t jmp_before = proc.jump_rejects();
    for (int i = 0; i < 12; ++i) {
        s.ts_ns += 5000000ULL;
        out = proc.process(s, static_cast<int64_t>(s.ts_ns), static_cast<int64_t>(s.ts_ns));
    }
    assert(out.valid && out.is_6dof);
    assert(proc.jump_rejects() == jmp_before);
    assert(std::fabs(out.px) < 1e-4f && std::fabs(out.py) < 1e-4f && std::fabs(out.pz) < 1e-4f);
    printf("PASS: test_hands_stay_head_coherent_across_3dof_and_room_change\n");
}

static void create_test_map_db(const std::string& map_path,
                               const std::string& kf_path,
                               int imu_status,
                               bool corrupt_tci_zero,
                               bool corrupt_tgc0_nan) {
    sqlite3* db = nullptr;
    assert(sqlite3_open(map_path.c_str(), &db) == SQLITE_OK && db != nullptr);
    const char* ddl =
        "CREATE TABLE Map_main (IMU_INFO_status INT, mnId INT PRIMARY KEY);"
        "CREATE TABLE Map_mat (cols INT, data BLOB, deviceId INT, mnId INT, name TEXT, rows INT, type INT);"
        "CREATE TABLE KeyFrame_main (mnId INT PRIMARY KEY);";
    assert(sqlite3_exec(db, ddl, nullptr, nullptr, nullptr) == SQLITE_OK);

    std::string st_sql = "INSERT INTO Map_main VALUES (" + std::to_string(imu_status) + ", 1);";
    assert(sqlite3_exec(db, st_sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
    assert(sqlite3_exec(db, "INSERT INTO KeyFrame_main VALUES (1),(2),(3);", nullptr, nullptr, nullptr) == SQLITE_OK);

    double mat_id[16] = {
        1, 0, 0, 0.05,
        0, 1, 0, -0.02,
        0, 0, 1, 0.01,
        0, 0, 0, 1,
    };
    double mat_tci[16];
    double mat_tgc0[16];
    std::memcpy(mat_tci, mat_id, sizeof(mat_id));
    std::memcpy(mat_tgc0, mat_id, sizeof(mat_id));
    if (corrupt_tci_zero) {
        std::memset(mat_tci, 0, sizeof(mat_tci));
    }
    if (corrupt_tgc0_nan) {
        const uint64_t neg_nan = 0xFFFFFFFFFFFFFFFFULL;
        for (int r = 0; r < 3; ++r) {
            for (int c = 0; c < 3; ++c) {
                std::memcpy(&mat_tgc0[r * 4 + c], &neg_nan, sizeof(double));
            }
        }
    }

    auto insert_mat = [&](const char* name, const void* ptr, int bytes, int rows, int cols) {
        sqlite3_stmt* st = nullptr;
        assert(sqlite3_prepare_v2(db, "INSERT INTO Map_mat VALUES (?,?,0,1,?,?,6);", -1, &st, nullptr) == SQLITE_OK);
        sqlite3_bind_int(st, 1, cols);
        sqlite3_bind_blob(st, 2, ptr, bytes, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 3, name, -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 4, rows);
        assert(sqlite3_step(st) == SQLITE_DONE);
        sqlite3_finalize(st);
    };
    insert_mat("IMU_INFO_Tci_raw", mat_tci, sizeof(mat_tci), 4, 4);
    insert_mat("IMU_INFO_T_G_C0", mat_tgc0, sizeof(mat_tgc0), 4, 4);
    double grav[3] = {0.0, -9.81, 0.0};
    double acc_b[3] = {0.01, -0.02, 0.005};
    double gyro_b[3] = {0.001, -0.001, 0.002};
    insert_mat("IMU_INFO_gravity_C0", grav, sizeof(grav), 3, 1);
    insert_mat("IMU_INFO_acc_bias", acc_b, sizeof(acc_b), 3, 1);
    insert_mat("IMU_INFO_gyro_bias", gyro_b, sizeof(gyro_b), 3, 1);
    sqlite3_close(db);

    sqlite3* kdb = nullptr;
    assert(sqlite3_open(kf_path.c_str(), &kdb) == SQLITE_OK && kdb != nullptr);
    assert(sqlite3_exec(kdb, "CREATE TABLE kf (id INT); INSERT INTO kf VALUES (1);", nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_close(kdb);
}

static void create_test_general_db(const std::string& gen_path,
                                   const std::string& map_dir,
                                   const std::vector<int32_t>& ids,
                                   int integrity = 1,
                                   const std::vector<int32_t>* boundary_ids = nullptr) {
    sqlite3* db = nullptr;
    assert(sqlite3_open(gen_path.c_str(), &db) == SQLITE_OK && db != nullptr);
    const char* ddl =
        "CREATE TABLE multimap_main (integrity INT, map_size INT, next_id_ INT);"
        "CREATE TABLE multimap_file (keyframe_image_file TEXT, map_file TEXT, map_id INT PRIMARY KEY);"
        "CREATE TABLE multimap_container (data BLOB, data_size INT, deviceId INT, mnId INT, name TEXT, type_size INT);"
        "CREATE TABLE database (cam_i INT, keyframe_device_id INT, keyframe_id INT, map_id INT, word_id INT);";
    assert(sqlite3_exec(db, ddl, nullptr, nullptr, nullptr) == SQLITE_OK);
    std::string sql =
        "INSERT INTO multimap_main VALUES (" + std::to_string(integrity) + ", " +
        std::to_string(ids.size()) + ", 5);";
    assert(sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
    for (int32_t id : ids) {
        std::string mf = map_dir + "/map_" + std::to_string(id) + ".db";
        std::string kf = map_dir + "/kf_" + std::to_string(id) + ".db";
        std::string ins = "INSERT INTO multimap_file VALUES ('" + kf + "','" + mf + "'," + std::to_string(id) + ");";
        assert(sqlite3_exec(db, ins.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
        std::string dbins = "INSERT INTO database VALUES (0, 0, 1, " + std::to_string(id) + ", 42);";
        assert(sqlite3_exec(db, dbins.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
    }
    std::vector<uint32_t> bids;
    for (int32_t id : (boundary_ids ? *boundary_ids : ids)) bids.push_back(static_cast<uint32_t>(id));
    sqlite3_stmt* st = nullptr;
    assert(sqlite3_prepare_v2(db, "INSERT INTO multimap_container VALUES (?,?,0,0,'boundary_id_table_',4);", -1, &st, nullptr) == SQLITE_OK);
    sqlite3_bind_blob(st, 1, bids.data(), static_cast<int>(bids.size() * sizeof(uint32_t)), SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 2, static_cast<int>(bids.size()));
    assert(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    assert(sqlite3_exec(db, "INSERT INTO multimap_container VALUES (X'AABBCCDD', 1, 0, 0, 'mnMapVersionSet', 4);", nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_close(db);
}

static void rm_rf_temp_dir(const std::string& path) {
    DIR* d = opendir(path.c_str());
    if (!d) {
        unlink(path.c_str());
        return;
    }
    struct dirent* ent = nullptr;
    while ((ent = readdir(d)) != nullptr) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
        std::string child = path + "/" + ent->d_name;
        struct stat st{};
        if (lstat(child.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
            rm_rf_temp_dir(child);
        } else {
            unlink(child.c_str());
        }
    }
    closedir(d);
    rmdir(path.c_str());
}

static void test_map_guard_surgical_quarantine() {
    char tmpl[] = "/tmp/vive_mg_surg_XXXXXX";
    assert(mkdtemp(tmpl) != nullptr);
    const std::string root(tmpl);
    const std::string mapdir = root + "/mapdata";
    const std::string qdir = root + "/mapdata_quarantine";
    const std::string lkgdir = root + "/mapdata_lkg";
    assert(mkdir(mapdir.c_str(), 0700) == 0);

    // Reproduce exact live VIVE XR Elite device state: map_1 & map_3 healthy, map_4 corrupt (status=1, zero Tci, NaN T_G_C0).
    create_test_map_db(mapdir + "/map_1.db", mapdir + "/kf_1.db", 2, false, false);
    create_test_map_db(mapdir + "/map_4.db", mapdir + "/kf_4.db", 1, true, true);
    create_test_map_db(mapdir + "/map_3.db", mapdir + "/kf_3.db", 2, false, false);
    create_test_general_db(mapdir + "/general.db", "/data/mapdata", {1, 4, 3}, 1);
    FILE* cf = fopen((mapdir + "/LastCalibTimestamp").c_str(), "wb");
    assert(cf != nullptr);
    fputs("1766340000\n", cf);
    fclose(cf);

    auto rep = vive_map_guard::sanitize_mapdata_dir(mapdir, qdir, lkgdir);
    assert(rep.status == vive_map_guard::SanitizeStatus::kSurgicallyHealed);
    assert(rep.healthy_count == 2 && rep.quarantined_count == 1);
    assert(rep.quarantined_ids.size() == 1 && rep.quarantined_ids[0] == 4);

    // Verify map_1, map_3, and LastCalibTimestamp survived while map_4/kf_4 were moved out.
    assert(access((mapdir + "/map_1.db").c_str(), F_OK) == 0);
    assert(access((mapdir + "/map_3.db").c_str(), F_OK) == 0);
    assert(access((mapdir + "/LastCalibTimestamp").c_str(), F_OK) == 0);
    assert(access((mapdir + "/map_4.db").c_str(), F_OK) != 0);
    assert(access((mapdir + "/kf_4.db").c_str(), F_OK) != 0);

    // Verify general.db map_size=2, multimap_file={1,3}, boundary_id_table_={1,3}, mnMapVersionSet preserved.
    sqlite3* db = nullptr;
    assert(sqlite3_open((mapdir + "/general.db").c_str(), &db) == SQLITE_OK && db != nullptr);
    sqlite3_stmt* st = nullptr;
    assert(sqlite3_prepare_v2(db, "SELECT map_size FROM multimap_main LIMIT 1;", -1, &st, nullptr) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 2);
    sqlite3_finalize(st);

    assert(sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM multimap_file;", -1, &st, nullptr) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 2);
    sqlite3_finalize(st);

    assert(sqlite3_prepare_v2(db, "SELECT data, data_size FROM multimap_container WHERE name='boundary_id_table_';", -1, &st, nullptr) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(sqlite3_column_int(st, 1) == 2);
    assert(sqlite3_column_bytes(st, 0) == 8);
    uint32_t out_ids[2] = {};
    std::memcpy(out_ids, sqlite3_column_blob(st, 0), 8);
    assert(out_ids[0] == 1 && out_ids[1] == 3);
    sqlite3_finalize(st);

    assert(sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM multimap_container WHERE name='mnMapVersionSet';", -1, &st, nullptr) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 1);
    sqlite3_finalize(st);
    sqlite3_close(db);

    // Second pass must see all healthy and populate LKG snapshot.
    auto rep2 = vive_map_guard::sanitize_mapdata_dir(mapdir, qdir, lkgdir);
    assert(rep2.status == vive_map_guard::SanitizeStatus::kAllHealthy);
    assert(rep2.healthy_count == 2 && rep2.quarantined_count == 0);
    assert(access((lkgdir + "/general.db").c_str(), F_OK) == 0);

    rm_rf_temp_dir(root);
    printf("PASS: test_map_guard_surgical_quarantine\n");
}

static void test_map_guard_all_corrupt_resets_general_db() {
    char tmpl[] = "/tmp/vive_mg_allbad_XXXXXX";
    assert(mkdtemp(tmpl) != nullptr);
    const std::string root(tmpl);
    const std::string mapdir = root + "/mapdata";
    const std::string qdir = root + "/mapdata_quarantine";
    const std::string lkgdir = root + "/mapdata_lkg";
    assert(mkdir(mapdir.c_str(), 0700) == 0);

    create_test_map_db(mapdir + "/map_4.db", mapdir + "/kf_4.db", 1, true, true);
    create_test_general_db(mapdir + "/general.db", "/data/mapdata", {4}, 1);
    FILE* cf = fopen((mapdir + "/LastCalibTimestamp").c_str(), "wb");
    assert(cf != nullptr);
    fputs("1766340000\n", cf);
    fclose(cf);

    auto rep = vive_map_guard::sanitize_mapdata_dir(mapdir, qdir, lkgdir);
    assert(rep.status == vive_map_guard::SanitizeStatus::kResetAllCorrupt);
    assert(access((mapdir + "/general.db").c_str(), F_OK) != 0);
    assert(access((mapdir + "/map_4.db").c_str(), F_OK) != 0);
    assert(access((mapdir + "/LastCalibTimestamp").c_str(), F_OK) == 0);

    // Also verify integrity=0 general.db resets cleanly while keeping LastCalibTimestamp.
    create_test_map_db(mapdir + "/map_1.db", mapdir + "/kf_1.db", 2, false, false);
    create_test_general_db(mapdir + "/general.db", "/data/mapdata", {1}, 0);
    auto rep2 = vive_map_guard::sanitize_mapdata_dir(mapdir, qdir, lkgdir);
    assert(rep2.status == vive_map_guard::SanitizeStatus::kResetAllCorrupt);
    assert(access((mapdir + "/general.db").c_str(), F_OK) != 0);
    assert(access((mapdir + "/LastCalibTimestamp").c_str(), F_OK) == 0);

    rm_rf_temp_dir(root);
    printf("PASS: test_map_guard_all_corrupt_resets_general_db\n");
}

static void test_nan_pose_instant_3dof_gyro_hold_and_clock_step() {
    HorusPoseProcessor proc;
    proc.set_frame_mode(kFrameIdentity);
    HorusPoseSample s{};
    s.status = kHorusStatusPoseValid | kHorusStatus6DofPos;
    s.result = kHorusResult6DofLock;
    s.rot = {0.0f, 0.0f, 0.0f, 1.0f};
    s.pos[0] = 0.1f; s.pos[1] = 0.2f; s.pos[2] = 0.3f;
    s.ts_ns = 10000000000ULL;

    ProcessedHeadPose out{};
    for (int i = 0; i < 12; ++i) {
        s.ts_ns += 2000000ULL;
        out = proc.process(s, static_cast<int64_t>(s.ts_ns), static_cast<int64_t>(s.ts_ns));
        assert(out.valid && !out.clock_step_detected);
    }
    assert(out.is_6dof);

    // 120 ms forward hardware timestamp step must be flagged cleanly.
    s.ts_ns += 120000000ULL;
    out = proc.process(s, static_cast<int64_t>(s.ts_ns), static_cast<int64_t>(s.ts_ns));
    assert(out.valid && out.clock_step_detected && out.clock_step_delta_ns == 120000000LL);

    // SDSP LAMBDA_DR NaN fault (result=201, pos/rot=-NaN, finite gyro 1.0 rad/s around +Y).
    s.result = 201;
    s.pos[0] = -NAN; s.pos[1] = -NAN; s.pos[2] = -NAN;
    s.rot = {-NAN, -NAN, -NAN, -NAN};
    s.ang[0] = 0.0f; s.ang[1] = 1.0f; s.ang[2] = 0.0f;

    int64_t t_ns = static_cast<int64_t>(s.ts_ns);
    Quat q_start{};
    for (int i = 0; i < 50; ++i) {
        t_ns += 2000000LL;
        s.ts_ns = static_cast<uint64_t>(t_ns);
        ProcessedHeadPose p = proc.process(s, t_ns, t_ns);
        assert(!p.valid && p.nan_fault);
        ProcessedHeadPose hold = proc.synthesize_3dof_nan_hold(s, t_ns, t_ns);
        assert(hold.valid && !hold.is_6dof && hold.is_nan_hold && hold.nan_fault);
        assert(hold.q.is_finite_unit());
        assert(hold.px == 0.0f && hold.py == 0.0f && hold.pz == 0.0f);
        if (i == 0) q_start = hold.q;
        out = hold;
    }
    // Integrated ~0.10 rad around Y: 2 * atan2(dq.y, dq.w) ~ 0.10 rad.
    Quat dq = qmul(out.q, {-q_start.x, -q_start.y, -q_start.z, q_start.w});
    float angle = 2.0f * std::atan2(std::fabs(dq.y), std::fabs(dq.w));
    assert(angle > 0.085f && angle < 0.115f);
    printf("PASS: test_nan_pose_instant_3dof_gyro_hold_and_clock_step (angle=%.4f rad)\n", angle);
}

static void test_nan_recovery_ladder_escalation_and_cap() {
    using L = HorusNanRecoveryLadder;
    HorusNanRecoveryLadder ladder;
    ladder.reset_for_boot();
    int64_t t = 1000000000LL;

    // Off-body (worn=false): must never trigger recovery even during NaN.
    assert(ladder.evaluate(true, true, false, t) == NanRecoveryAction::kNone);
    assert(ladder.evaluate(true, true, false, t + 10000000000LL) == NanRecoveryAction::kNone);

    // On-body: 3s trigger -> REBUILD_MAP, +5s -> RESET_TRACKER.
    assert(ladder.evaluate(true, true, true, t) == NanRecoveryAction::kNone);
    assert(ladder.evaluate(true, true, true, t + 2900000000LL) == NanRecoveryAction::kNone);
    assert(ladder.evaluate(true, true, true, t + 3000000000LL) == NanRecoveryAction::kRebuildMap);
    assert(ladder.evaluate(true, true, true, t + 7900000000LL) == NanRecoveryAction::kNone);
    assert(ladder.evaluate(true, true, true, t + 8000000000LL) == NanRecoveryAction::kResetTracker);
    // A single transient finite frame between NaN bursts must NOT rewind the ladder.
    assert(ladder.evaluate(false, true, true, t + 8100000000LL) == NanRecoveryAction::kNone);
    assert(ladder.step() == 2 && ladder.cycles() == 0);
    assert(ladder.evaluate(true, true, true, t + 8200000000LL) == NanRecoveryAction::kNone);
    // Final rung charges the cycle and arms the 30s cooldown at DISPATCH time.
    assert(ladder.evaluate(true, true, true, t + 13000000000LL) == NanRecoveryAction::kPowerCycleSanitize);
    assert(ladder.cycles() == 1 && ladder.step() == 0);
    assert(ladder.in_cooldown(t + 13000000000LL + L::kCycleCooldownNs - 1));
    assert(!ladder.in_cooldown(t + 13000000000LL + L::kCycleCooldownNs));

    // Power cycle: tracking stops and the daemon clears nan_fault_active; the restart's first
    // startup frame is finite, then NaN resumes. None of that may reset cycles_ or the cooldown.
    t += 13000000000LL;
    assert(ladder.evaluate(false, false, true, t + 1000000000LL) == NanRecoveryAction::kNone);
    assert(ladder.evaluate(false, true, true, t + 4000000000LL) == NanRecoveryAction::kNone);
    for (int64_t dt = 4100000000LL; dt < L::kCycleCooldownNs; dt += 1000000000LL) {
        assert(ladder.evaluate(true, true, true, t + dt) == NanRecoveryAction::kNone);
    }
    assert(ladder.cycles() == 1);

    // Sustained finite (>= 5s) cleanly ends an episode mid-ladder; cycles_ is per-boot and kept.
    {
        HorusNanRecoveryLadder l2;
        l2.reset_for_boot();
        int64_t u = 0;
        assert(l2.evaluate(true, true, true, u) == NanRecoveryAction::kNone);
        assert(l2.evaluate(true, true, true, u + L::kTriggerNanNs) == NanRecoveryAction::kRebuildMap);
        assert(l2.step() == 1);
        u += L::kTriggerNanNs + 100000000LL;
        assert(l2.evaluate(false, true, true, u) == NanRecoveryAction::kNone);
        assert(l2.step() == 1);
        assert(l2.evaluate(false, true, true, u + L::kStableFiniteNs - 1) == NanRecoveryAction::kNone);
        assert(l2.step() == 1);
        assert(l2.evaluate(false, true, true, u + L::kStableFiniteNs) == NanRecoveryAction::kNone);
        assert(l2.step() == 0 && l2.cycles() == 0);
    }

    // Exhaust the per-boot budget with realistic interleaving: each cycle has NaN bursts split
    // by one finite frame, nan_fault clearing during the power cycle, and a finite startup frame.
    ladder.reset_for_boot();
    t = 100000000000LL;
    int power_cycles = 0;
    for (int c = 0; c < L::kMaxCyclesPerBoot; ++c) {
        assert(ladder.evaluate(true, true, true, t) == NanRecoveryAction::kNone);
        assert(ladder.evaluate(false, true, true, t + 1000000000LL) == NanRecoveryAction::kNone);
        t += L::kTriggerNanNs;
        assert(ladder.evaluate(true, true, true, t) == NanRecoveryAction::kRebuildMap);
        assert(ladder.evaluate(false, true, true, t + 1000000000LL) == NanRecoveryAction::kNone);
        t += L::kStepObserveNs;
        assert(ladder.evaluate(true, true, true, t) == NanRecoveryAction::kResetTracker);
        t += L::kStepObserveNs;
        assert(ladder.evaluate(true, true, true, t) == NanRecoveryAction::kPowerCycleSanitize);
        ++power_cycles;
        assert(ladder.cycles() == power_cycles);
        // Tracking off (nan cleared), then a finite startup frame after TrackingOn.
        assert(ladder.evaluate(false, false, true, t + 500000000LL) == NanRecoveryAction::kNone);
        assert(ladder.evaluate(false, true, true, t + 2000000000LL) == NanRecoveryAction::kNone);
        // Inside 30s cooldown: NaN must never re-fire.
        assert(ladder.evaluate(true, true, true, t + 10000000000LL) == NanRecoveryAction::kNone);
        assert(ladder.evaluate(true, true, true, t + L::kCycleCooldownNs - 1) == NanRecoveryAction::kNone);
        t += L::kCycleCooldownNs;
    }
    assert(power_cycles == L::kMaxCyclesPerBoot && !ladder.latched_3dof());
    // Next qualifying NaN episode after the 3rd cycle latches 3DoF-only (no 4th power cycle).
    assert(ladder.evaluate(true, true, true, t) == NanRecoveryAction::kNone);
    assert(ladder.evaluate(true, true, true, t + L::kTriggerNanNs) == NanRecoveryAction::kLatched3DofOnly);
    assert(ladder.latched_3dof());
    for (int64_t dt = 0; dt < 120000000000LL; dt += 5000000000LL) {
        assert(ladder.evaluate(dt % 10000000000LL == 0, true, true, t + L::kTriggerNanNs + dt) ==
               NanRecoveryAction::kNone);
    }

    // Respawn: restoring the persisted per-boot count keeps the cap and re-arms the cooldown.
    {
        HorusNanRecoveryLadder r;
        r.reset_for_boot();
        r.restore_cycles(L::kMaxCyclesPerBoot, 0);
        assert(r.cycles() == L::kMaxCyclesPerBoot && r.in_cooldown(L::kCycleCooldownNs - 1));
        assert(r.evaluate(true, true, true, L::kCycleCooldownNs) == NanRecoveryAction::kNone);
        assert(r.evaluate(true, true, true, L::kCycleCooldownNs + L::kTriggerNanNs) ==
               NanRecoveryAction::kLatched3DofOnly);
        HorusNanRecoveryLadder r2;
        r2.reset_for_boot();
        r2.restore_cycles(99, 0);
        assert(r2.cycles() == L::kMaxCyclesPerBoot);
        r2.restore_cycles(-4, 0);
        assert(r2.cycles() == 0);
    }
    printf("PASS: test_nan_recovery_ladder_escalation_and_cap\n");
}

static void test_nan_cycle_counter_persistence() {
    char tmpl[] = "/tmp/vive_nan_ctr_XXXXXX";
    assert(mkdtemp(tmpl) != nullptr);
    const std::string root(tmpl);
    const std::string path = root + "/.vive_horus_nan_cycles";
    // Missing file: first start this boot.
    assert(read_nan_cycle_counter(path.c_str()) == 0);
    for (int i = 0; i <= HorusNanRecoveryLadder::kMaxCyclesPerBoot; ++i) {
        assert(write_nan_cycle_counter(path.c_str(), i));
        assert(read_nan_cycle_counter(path.c_str()) == i);
    }
    assert(write_nan_cycle_counter(path.c_str(), 42));
    assert(read_nan_cycle_counter(path.c_str()) == HorusNanRecoveryLadder::kMaxCyclesPerBoot);
    assert(access((path + ".tmp").c_str(), F_OK) != 0);
    // Garbled / empty / negative content fails closed at the cap (no respawn loop).
    const char* bad[] = {"", "abc\n", "-1\n", "7\n", "2x\n"};
    for (const char* b : bad) {
        FILE* f = fopen(path.c_str(), "wb");
        assert(f != nullptr);
        fputs(b, f);
        fclose(f);
        assert(read_nan_cycle_counter(path.c_str()) == HorusNanRecoveryLadder::kMaxCyclesPerBoot);
    }
    // Unwritable location reports failure rather than pretending to persist.
    assert(!write_nan_cycle_counter((root + "/missing_dir/ctr").c_str(), 1));
    unlink(path.c_str());
    rmdir(root.c_str());
    printf("PASS: test_nan_cycle_counter_persistence\n");
}

static void test_poll_readable_interruptible_honours_quit() {
    int fds[2];
    assert(pipe(fds) == 0);
    std::atomic<bool> quit{false};
    // Timeout path: total budget elapses in slices.
    const int64_t t0 = now_test_ns();
    assert(poll_readable_interruptible(fds[0], 300, 100, quit) == 0);
    assert(now_test_ns() - t0 >= 250000000LL);
    // Readable path.
    assert(write(fds[1], "x", 1) == 1);
    assert(poll_readable_interruptible(fds[0], 1000, 200, quit) == 1);
    char c = 0;
    assert(read(fds[0], &c, 1) == 1);
    // Quit raised mid-wait: must return within ~one 200ms slice, not the 12s budget.
    std::thread raiser([&quit] {
        usleep(250000);
        quit.store(true, std::memory_order_release);
    });
    const int64_t t1 = now_test_ns();
    assert(poll_readable_interruptible(fds[0], 12000, 200, quit) == -1);
    const int64_t waited = now_test_ns() - t1;
    raiser.join();
    assert(waited < 1000000000LL);
    // Already-quit returns immediately.
    assert(poll_readable_interruptible(fds[0], 12000, 200, quit) == -1);
    close(fds[0]);
    close(fds[1]);
    printf("PASS: test_poll_readable_interruptible_honours_quit (waited=%lldms)\n",
           static_cast<long long>(waited / 1000000LL));
}

static void make_quarantine_fixture(const std::string& dir, time_t mtime) {
    assert(mkdir(dir.c_str(), 0700) == 0);
    FILE* f = fopen((dir + "/map_9.db").c_str(), "wb");
    assert(f != nullptr);
    fputs("x", f);
    fclose(f);
    struct timeval tv[2] = {{mtime, 0}, {mtime, 0}};
    assert(utimes(dir.c_str(), tv) == 0);
}

static void test_map_guard_quarantine_prune_order() {
    char tmpl[] = "/tmp/vive_mg_prune_XXXXXX";
    assert(mkdtemp(tmpl) != nullptr);
    const std::string root(tmpl);
    // New names are zero-padded so lexical order matches chronological order.
    const std::string sub = vive_map_guard::make_quarantine_subdir(root, "surgical");
    const std::string base = sub.substr(sub.find_last_of('/') + 1);
    assert(base.size() > 20 && base[12] == '_' && base[19] == '_');
    for (int i = 0; i < 12; ++i) assert(base[i] >= '0' && base[i] <= '9');
    rm_rf_temp_dir(sub);

    // Pre-NTP folder (legacy unpadded name, 1970 mtime) sorts AFTER "1766..." lexically, but
    // must be pruned first because its mtime is oldest.
    make_quarantine_fixture(root + "/976469_849027_surgical", 976469);
    make_quarantine_fixture(root + "/1766340000_000001_surgical", 1766340000);
    make_quarantine_fixture(root + "/1766340100_000002_general_corrupt", 1766340100);
    vive_map_guard::prune_quarantine_root(root, 2);
    assert(access((root + "/976469_849027_surgical").c_str(), F_OK) != 0);
    assert(access((root + "/1766340000_000001_surgical").c_str(), F_OK) == 0);
    assert(access((root + "/1766340100_000002_general_corrupt").c_str(), F_OK) == 0);

    // Equal mtimes fall back to zero-padded name order (oldest name pruned first).
    make_quarantine_fixture(root + "/001766340200_000000_surgical", 1766340100);
    vive_map_guard::prune_quarantine_root(root, 2);
    assert(access((root + "/1766340000_000001_surgical").c_str(), F_OK) != 0);
    assert(access((root + "/001766340200_000000_surgical").c_str(), F_OK) == 0);
    assert(access((root + "/1766340100_000002_general_corrupt").c_str(), F_OK) == 0);
    rm_rf_temp_dir(root);
    printf("PASS: test_map_guard_quarantine_prune_order\n");
}

static void test_map_guard_remap_rejects_traversal() {
    using vive_map_guard::remap_map_path;
    const std::string md = "/data/mapdata";
    assert(remap_map_path(md, "/data/mapdata/map_1.db") == "/data/mapdata/map_1.db");
    assert(remap_map_path(md, "/elsewhere/map_1.db") == "/data/mapdata/map_1.db");
    assert(remap_map_path(md, "map_1.db") == "/data/mapdata/map_1.db");
    assert(remap_map_path(md, "/data/mapdata/../system/x.db").empty());
    assert(remap_map_path(md, "../x.db").empty());
    assert(remap_map_path(md, "..").empty());
    assert(remap_map_path(md, "/data/mapdata/..").empty());
    assert(remap_map_path(md, "/data/mapdata/").empty());
    assert(remap_map_path(md, "/data/mapdata/.").empty());
    assert(remap_map_path(md, "").empty());
    assert(remap_map_path(md, "/data/mapdata/..map_1.db") == "/data/mapdata/..map_1.db");

    // End-to-end: a traversal entry is quarantined from general.db without touching outside files.
    char tmpl[] = "/tmp/vive_mg_trav_XXXXXX";
    assert(mkdtemp(tmpl) != nullptr);
    const std::string root(tmpl);
    const std::string mapdir = root + "/mapdata";
    assert(mkdir(mapdir.c_str(), 0700) == 0);
    create_test_map_db(mapdir + "/map_1.db", mapdir + "/kf_1.db", 2, false, false);
    create_test_map_db(root + "/outside.db", root + "/outside_kf.db", 2, false, false);
    create_test_general_db(mapdir + "/general.db", "/data/mapdata", {1, 7}, 1);
    sqlite3* db = nullptr;
    assert(sqlite3_open((mapdir + "/general.db").c_str(), &db) == SQLITE_OK);
    const std::string upd = "UPDATE multimap_file SET map_file='" + mapdir +
                            "/../outside.db', keyframe_image_file='" + mapdir +
                            "/../outside_kf.db' WHERE map_id=7;";
    assert(sqlite3_exec(db, upd.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
    sqlite3_close(db);
    auto rep = vive_map_guard::sanitize_mapdata_dir(mapdir, root + "/q", root + "/lkg");
    assert(rep.status == vive_map_guard::SanitizeStatus::kSurgicallyHealed);
    assert(rep.quarantined_ids.size() == 1 && rep.quarantined_ids[0] == 7);
    assert(rep.detail.find("unsafe_map_path") != std::string::npos);
    assert(access((root + "/outside.db").c_str(), F_OK) == 0);
    assert(access((root + "/outside_kf.db").c_str(), F_OK) == 0);
    assert(access((mapdir + "/map_1.db").c_str(), F_OK) == 0);
    rm_rf_temp_dir(root);
    printf("PASS: test_map_guard_remap_rejects_traversal\n");
}

static void test_map_guard_empty_boundary_blob_not_null() {
    char tmpl[] = "/tmp/vive_mg_blob_XXXXXX";
    assert(mkdtemp(tmpl) != nullptr);
    const std::string root(tmpl);
    const std::string mapdir = root + "/mapdata";
    assert(mkdir(mapdir.c_str(), 0700) == 0);
    create_test_map_db(mapdir + "/map_1.db", mapdir + "/kf_1.db", 2, false, false);
    create_test_map_db(mapdir + "/map_4.db", mapdir + "/kf_4.db", 1, true, true);
    // Boundary table only references the corrupt map, so the surviving table is empty.
    const std::vector<int32_t> boundary = {4};
    create_test_general_db(mapdir + "/general.db", "/data/mapdata", {1, 4}, 1, &boundary);
    auto rep = vive_map_guard::sanitize_mapdata_dir(mapdir, root + "/q", root + "/lkg");
    assert(rep.status == vive_map_guard::SanitizeStatus::kSurgicallyHealed);
    sqlite3* db = nullptr;
    assert(sqlite3_open((mapdir + "/general.db").c_str(), &db) == SQLITE_OK);
    sqlite3_stmt* st = nullptr;
    assert(sqlite3_prepare_v2(db, "SELECT data IS NULL, length(data), typeof(data), data_size FROM multimap_container WHERE name='boundary_id_table_';", -1, &st, nullptr) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(sqlite3_column_int(st, 0) == 0);
    assert(sqlite3_column_int(st, 1) == 0);
    assert(std::strcmp(reinterpret_cast<const char*>(sqlite3_column_text(st, 2)), "blob") == 0);
    assert(sqlite3_column_int(st, 3) == 0);
    sqlite3_finalize(st);
    sqlite3_close(db);
    rm_rf_temp_dir(root);
    printf("PASS: test_map_guard_empty_boundary_blob_not_null\n");
}

static void test_map_guard_always_validates_healthy_maps() {
    // Healthy maps are never quarantined: there is no runtime "suspect" bypass of validation.
    char tmpl[] = "/tmp/vive_mg_valid_XXXXXX";
    assert(mkdtemp(tmpl) != nullptr);
    const std::string root(tmpl);
    const std::string mapdir = root + "/mapdata";
    assert(mkdir(mapdir.c_str(), 0700) == 0);
    create_test_map_db(mapdir + "/map_1.db", mapdir + "/kf_1.db", 2, false, false);
    create_test_map_db(mapdir + "/map_3.db", mapdir + "/kf_3.db", 2, false, false);
    create_test_general_db(mapdir + "/general.db", "/data/mapdata", {1, 3}, 1);
    for (int pass = 0; pass < 3; ++pass) {
        auto rep = vive_map_guard::sanitize_mapdata_dir(mapdir, root + "/q", root + "/lkg");
        assert(rep.status == vive_map_guard::SanitizeStatus::kAllHealthy);
        assert(rep.healthy_count == 2 && rep.quarantined_count == 0);
    }
    assert(access((mapdir + "/map_1.db").c_str(), F_OK) == 0);
    assert(access((mapdir + "/map_3.db").c_str(), F_OK) == 0);
    assert(access((root + "/q").c_str(), F_OK) != 0);
    rm_rf_temp_dir(root);
    printf("PASS: test_map_guard_always_validates_healthy_maps\n");
}

static std::string read_text_file(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");
    assert(f != nullptr);
    std::string out;
    char buf[8192];
    size_t n = 0;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) out.append(buf, n);
    fclose(f);
    return out;
}

static size_t count_occurrences(const std::string& hay, const std::string& needle) {
    size_t n = 0;
    for (size_t p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1)) ++n;
    return n;
}

static void test_daemon_never_mutates_mapdata_while_horus_loaded() {
    // Static policy guard over the device-only daemon source (not host-compilable).
    std::string self = __FILE__;
    const std::string dir = self.substr(0, self.find_last_of('/'));
    const std::string src = read_text_file(dir + "/vive_horus_daemon.cpp");
    // Exactly one map-guard call site, and it is pre_onload before libhorusd.so is dlopen'ed.
    assert(count_occurrences(src, "run_map_guard(\"") == 1);
    const size_t guard = src.find("run_map_guard(\"pre_onload\")");
    const size_t horus_dlopen = src.find("dlopen(\"/vendor/lib64/libhorusd.so\"");
    assert(guard != std::string::npos && horus_dlopen != std::string::npos && guard < horus_dlopen);
    assert(count_occurrences(src, "sanitize_mapdata_dir(") == 1);
    // No WVR_SET_INFO_CLEAR_MAP (102) anywhere (normal TrackingOff / shutdown included).
    assert(count_occurrences(src, "p_set_info(102") == 0);
    // Wear state is reset on QRTR disconnect, and the proximity lookup polls in quit-aware slices.
    assert(src.find("wear_sensor_state.store(-1") != std::string::npos);
    assert(src.find("poll_readable_interruptible(fd, 1000, 200, g_st.quit)") != std::string::npos);
    // NaN power-cycle recovery persists the bounded per-boot counter before respawning.
    assert(src.find("write_nan_cycle_counter(kNanCycleCounterPath") != std::string::npos);
    assert(src.find("read_nan_cycle_counter(kNanCycleCounterPath") != std::string::npos);
    printf("PASS: test_daemon_never_mutates_mapdata_while_horus_loaded\n");
}

int main() {
    test_map_guard_surgical_quarantine();
    test_map_guard_all_corrupt_resets_general_db();
    test_nan_pose_instant_3dof_gyro_hold_and_clock_step();
    test_nan_recovery_ladder_escalation_and_cap();
    test_nan_cycle_counter_persistence();
    test_poll_readable_interruptible_honours_quit();
    test_map_guard_quarantine_prune_order();
    test_map_guard_remap_rejects_traversal();
    test_map_guard_empty_boundary_blob_not_null();
    test_map_guard_always_validates_healthy_maps();
    test_daemon_never_mutates_mapdata_while_horus_loaded();
    test_camera_error_is_terminal();
    static_assert(aosp_pt::PT_UNKNOWN == -1 && aosp_pt::PT_DISCONNECTED == 0 &&
                  aosp_pt::PT_INITIALISING == 1 && aosp_pt::PT_READY == 2 &&
                  aosp_pt::PT_STARTING == 3 && aosp_pt::PT_STARTED == 4 &&
                  aosp_pt::PT_STOPPING == 5 && aosp_pt::PT_ERROR == 6,
                  "SpaceFlinger camera enum must match both Binder paths");
    test_pose_clock_resume();
    test_horus_pose_decode();
    test_frame_alignment_and_6dof_hysteresis();
    test_raw10_demosaic();
    test_openpx_client_6dof_and_3dof_fallback();
    test_pt_session_gate_stop_start_interleaving();
    test_spectra_isp_nv21_bilinear_and_downsample();
    test_vcam_shm_jpeg_and_hidl_abi();
    test_hand_tracking_decode_pinch_and_openpx_clients();
    test_hand_post_init_sync_readiness();
    test_hand_ir_control_policy();
    test_pose_static_state_and_drift_diagnostics();
    test_sysfs_panel_power_parse();
    test_hands_stay_head_coherent_across_3dof_and_room_change();
    printf("ALL 6DOF TESTS PASSED\n");
    return 0;
}
