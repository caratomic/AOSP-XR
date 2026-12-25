#include "vive_ctrl_shm.h"
#include "vive_ctrl_filter.h"
#include "vive_head_pose_shm.h"
#include "vive_newcr_calib.h"

#include <android/log.h>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "ViveCtrlBridge", __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, "ViveCtrlBridge", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "ViveCtrlBridge", __VA_ARGS__)

static std::atomic<bool> g_running{true};
static std::atomic<bool> g_recenter_req{false};
static void on_sig(int) { g_running.store(false); }
static void on_usr1(int) { g_recenter_req.store(true); }

static int64_t now_ns(clockid_t clk) {
    struct timespec ts{};
    clock_gettime(clk, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static bool write_sysfs(const char* path, const char* val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = write(fd, val, strlen(val));
    close(fd);
    return n == (ssize_t)strlen(val);
}

static int run_rfcmd(const char* arg1, const char* arg2, char* out, size_t out_cap) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        char* const argv[] = {
            (char*)"/vendor/bin/rfcmd_car",
            (char*)arg1,
            (char*)arg2,
            nullptr
        };
        execv("/vendor/bin/rfcmd_car", argv);
        _exit(127);
    }
    close(pipefd[1]);
    size_t pos = 0;
    if (out && out_cap > 1) {
        while (pos + 1 < out_cap) {
            ssize_t r = read(pipefd[0], out + pos, out_cap - 1 - pos);
            if (r <= 0) break;
            pos += (size_t)r;
        }
        out[pos] = '\0';
    } else {
        char tmp[256];
        while (read(pipefd[0], tmp, sizeof(tmp)) > 0) {}
    }
    close(pipefd[0]);
    int st = -1;
    if (pid > 0) waitpid(pid, &st, 0);
    return st;
}

struct RfStatus {
    int paired[2] = {-1, -1};
    int pws[2] = {-1, -1};
    int datasync[2] = {-1, -1};
    int startimu[2] = {-1, -1};
    int rfst[2] = {-1, -1};
};

static bool query_rf_status(RfStatus& s) {
    char buf[2048];
    if (run_rfcmd("--get_pair_status", nullptr, buf, sizeof(buf)) < 0) return false;
    const char* p;
    if ((p = strstr(buf, "Pairing Status:")))    sscanf(p, "Pairing Status: %d / %d", &s.paired[0], &s.paired[1]);
    if ((p = strstr(buf, "PWR Saving Status:"))) sscanf(p, "PWR Saving Status: %d / %d", &s.pws[0], &s.pws[1]);
    if ((p = strstr(buf, "DataSync:")))          sscanf(p, "DataSync: %d / %d", &s.datasync[0], &s.datasync[1]);
    if ((p = strstr(buf, "StartIMU:")))          sscanf(p, "StartIMU: %d / %d", &s.startimu[0], &s.startimu[1]);
    if ((p = strstr(buf, "CR0 RF Status:")))     sscanf(p, "CR0 RF Status: %d", &s.rfst[0]);
    if ((p = strstr(buf, "CR1 RF Status:")))     sscanf(p, "CR1 RF Status: %d", &s.rfst[1]);
    return (s.rfst[0] >= 0 || s.rfst[1] >= 0);
}

/* CtrlFilter is defined in vive_ctrl_filter.h (strict stationary-window bias admission). */

static const ViveHeadPoseShm* g_head_shm = nullptr;

static float read_head_yaw() {
    if (!g_head_shm) {
        int fd = open(VIVE_POSE_SHM_PATH, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st{};
            if (fstat(fd, &st) == 0 && st.st_size >= (off_t)sizeof(ViveHeadPoseShm)) {
                void* p = mmap(nullptr, 4096, PROT_READ, MAP_SHARED, fd, 0);
                if (p != MAP_FAILED) g_head_shm = (const ViveHeadPoseShm*)p;
            }
            close(fd);
        }
    }
    if (!g_head_shm || g_head_shm->magic != VIVE_POSE_MAGIC || g_head_shm->version != VIVE_POSE_VERSION) return 0.0f;
    float qx = 0, qy = 0, qz = 0, qw = 1;
    uint32_t flags = 0;
    bool ok = false;
    for (int i = 0; i < 4; i++) {
        uint64_t s1 = g_head_shm->seq.load(std::memory_order_acquire);
        if (s1 == 0 || (s1 & 1ULL)) continue;
        qx = g_head_shm->qx; qy = g_head_shm->qy; qz = g_head_shm->qz; qw = g_head_shm->qw;
        flags = g_head_shm->flags;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (s1 == g_head_shm->seq.load(std::memory_order_acquire)) { ok = true; break; }
    }
    if (!ok || (flags & (VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT)) != (VIVE_POSE_FLAG_STREAMING | VIVE_POSE_FLAG_GRAVITY_INIT)) {
        return 0.0f;
    }
    return CtrlFilter::quat_yaw(qx, qy, qz, qw);
}

// Monitor thread ONLY handles Nordic RF pairing/wakeup; it NEVER writes to g_shm or scans /proc affinity.
static std::atomic<int64_t> g_last_pkt_rf[2] = {0, 0};
static std::atomic<bool> g_has_calib_file[2] = {false, false};

static bool load_calib_file(int dev, vive_calib::CtrlFactoryCalib& out) {
    char path[64];
    snprintf(path, sizeof(path), "/data/system/cr%d_json.txt", dev);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    std::string content;
    char tmp[1024];
    for (;;) {
        ssize_t r = read(fd, tmp, sizeof(tmp));
        if (r <= 0) break;
        if (content.size() + (size_t)r > vive_calib::kMaxDecompressedJsonBytes) {
            close(fd);
            return false;
        }
        content.append(tmp, (size_t)r);
    }
    close(fd);
    if (content.empty()) return false;
    if (!out.parse_json(content.c_str())) {
        LOGW("CR%d: %s exists (%zu B) but failed factory calibration parse", dev, path, content.size());
        return false;
    }
    g_has_calib_file[dev].store(true, std::memory_order_relaxed);
    LOGI("CR%d: loaded factory calib from %s (%zu B) ext=%d acc=%d gyro=%d r0=(%.3f,%.3f,%.3f) bg=(%.4f,%.4f,%.4f)",
         dev, path, content.size(),
         out.has_extrinsics ? 1 : 0, out.has_acc_intrinsics ? 1 : 0, out.has_gyro_intrinsics ? 1 : 0,
         out.r_ext[0], out.r_ext[1], out.r_ext[2],
         out.b_gyro_rad[0], out.b_gyro_rad[1], out.b_gyro_rad[2]);
    return true;
}

static bool save_calib_file_atomic(int dev, const std::string& json) {
    char tmp_path[80], final_path[64];
    snprintf(tmp_path, sizeof(tmp_path), "/data/system/.cr%d_json.txt.tmp", dev);
    snprintf(final_path, sizeof(final_path), "/data/system/cr%d_json.txt", dev);
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return false;
    size_t off = 0;
    while (off < json.size()) {
        ssize_t w = write(fd, json.data() + off, json.size() - off);
        if (w <= 0) { close(fd); unlink(tmp_path); return false; }
        off += (size_t)w;
    }
    (void)fsync(fd);
    (void)fchmod(fd, 0644);
    close(fd);
    if (rename(tmp_path, final_path) != 0) {
        unlink(tmp_path);
        return false;
    }
    g_has_calib_file[dev].store(true, std::memory_order_relaxed);
    return true;
}

static void* rf_monitor_thread(void*) {
    usleep(400000);
    // Notify host Nordic Rx chip of empty local cache (read-only on controller flash) for any missing JSON,
    // ONLY when NO controller is already live-streaming (avoids SPI irq_enable race on restart).
    int64_t t_init = now_ns(CLOCK_MONOTONIC);
    bool init_live = ((t_init - g_last_pkt_rf[0].load(std::memory_order_relaxed)) < 1500000000LL) ||
                     ((t_init - g_last_pkt_rf[1].load(std::memory_order_relaxed)) < 1500000000LL);
    if (!init_live) {
        for (int i = 0; i < 2; i++) {
            if (!g_has_calib_file[i].load(std::memory_order_relaxed)) {
                char arg[32];
                snprintf(arg, sizeof(arg), "CR%d,0,0000", i);
                LOGI("CR%d: no cached factory calib JSON yet; notifying host Rx (%s)", i, arg);
                run_rfcmd("--set_calib", arg, nullptr, 0);
            }
        }
    }
    write_sysfs("/sys/class/nordic_rf/nordic_rf/irq_enable", "1");

    bool pws_sent[2] = {false, false};
    int last_rfst[2] = {-1, -1}; // 3 = unbonded/searching, 5 = bonded/sleeping, 8 = active/streaming
    int loop_cnt = 0;

    while (g_running.load()) {
        int64_t tnow = now_ns(CLOCK_MONOTONIC);
        bool s0_live = (tnow - g_last_pkt_rf[0].load(std::memory_order_relaxed) < 1500000000LL);
        bool s1_live = (tnow - g_last_pkt_rf[1].load(std::memory_order_relaxed) < 1500000000LL);
        // CRITICAL: Never invoke /vendor/bin/rfcmd_car while ANY controller is actively streaming!
        // rfcmd_car disables/re-enables /sys/class/nordic_rf/nordic_rf/irq_enable over SPI, which
        // races with concurrent 500Hz nrf_sysfs_data_read and can wedge the host IMU_IRQ line.
        bool any_live = s0_live || s1_live;
        bool need_probe = !any_live && (
            (last_rfst[0] != 3) || (last_rfst[1] != 3) || ((loop_cnt % 5) == 0)
        );
        if (need_probe) {
            RfStatus st{};
            if (query_rf_status(st)) {
                const char* names[2] = {"cr0", "cr1"};
                for (int i = 0; i < 2; i++) {
                    if (st.rfst[i] >= 0) last_rfst[i] = st.rfst[i];
                    // Skip unbonded/searching slots (rfst == 3 && paired == 0 && datasync == 0)
                    if (st.rfst[i] == 3 && st.paired[i] == 0 && st.datasync[i] == 0) continue;
                    bool streaming = (tnow - g_last_pkt_rf[i].load(std::memory_order_relaxed) < 1500000000LL);
                    if (streaming) continue;
                    // Wake bonded/sleeping slots (rfst == 5 or pws == 1 on non-unbonded slot)
                    if ((st.pws[i] == 1 || st.rfst[i] == 5) && st.datasync[i] == 0 && st.startimu[i] == 0) {
                        if (!pws_sent[i] || (loop_cnt % 10) == 0) {
                            LOGI("Bonded CR%d in sleep/power-saving (rfst=%d pws=%d), waking...", i, st.rfst[i], st.pws[i]);
                            run_rfcmd("--disable_power_saving", names[i], nullptr, 0);
                            write_sysfs("/sys/class/nordic_rf/nordic_rf/irq_enable", "1");
                            pws_sent[i] = true;
                        }
                    } else if (st.datasync[i] == 1 && st.startimu[i] == 0) {
                        if (!g_has_calib_file[i].load(std::memory_order_relaxed)) {
                            // Allow NEW_CR_RAW factory JSON chunks (~32 packets) to complete before starting IMU
                            usleep(1500000);
                        }
                        LOGI("Bonded CR%d DataSync=1 (rfst=%d), starting IMU+peripherals...", i, st.rfst[i]);
                        run_rfcmd("--start_perip", names[i], nullptr, 0);
                        write_sysfs("/sys/class/nordic_rf/nordic_rf/irq_enable", "1");
                    } else if (st.rfst[i] == 8 && st.startimu[i] == 1 && (loop_cnt % 5) == 0) {
                        write_sysfs("/sys/class/nordic_rf/nordic_rf/irq_enable", "1");
                    }
                }
            }
            write_sysfs("/sys/class/nordic_rf/nordic_rf/irq_enable", "1");
        }
        loop_cnt++;
        for (int k = 0; k < 20 && g_running.load(); k++) usleep(100000); // 2s
    }
    return nullptr;
}

static uint16_t rd_u16(const uint8_t* p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static int16_t rd_s16(const uint8_t* p) {
    return (int16_t)rd_u16(p);
}

// Single-writer helper: clear slot connection + release all buttons/touches/analog inputs
static void clear_slot_inputs_disconnected(ViveCtrlSlot& sl) {
    sl.connected = 0;
    sl.btn_pad = 0;
    sl.btn_bump = 0;
    sl.btn_b_or_y = 0;
    sl.btn_a_or_x = 0;
    sl.btn_trig = 0;
    sl.btn_joy = 0;
    sl.btn_sys = 0;
    sl.touch_joy = 0;
    sl.touch_trig = 0;
    sl.touch_park = 0;
    sl.trigger = 0.0f;
    sl.grip = 0.0f;
    sl.joy_x = 0.0f;
    sl.joy_y = 0.0f;
    sl.gx = sl.gy = sl.gz = 0.0f;
    sl.raw_keymap = 0xFF;
}

int main(int argc, char** argv) {
    (void)argc; (void)argv;
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGUSR1, on_usr1);

    int shm_fd = open(VIVE_CTRL_SHM_PATH, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (shm_fd < 0) {
        LOGE("Failed to create %s: %s", VIVE_CTRL_SHM_PATH, strerror(errno));
        return 1;
    }
    (void)fchmod(shm_fd, 0644);
    static const char kCtrlCtx[] = "u:object_r:simulated_dev_xr_config_file:s0";
    (void)fsetxattr(shm_fd, "security.selinux", kCtrlCtx, sizeof(kCtrlCtx), 0);
    if (ftruncate(shm_fd, 4096) != 0) {
        LOGE("ftruncate failed: %s", strerror(errno));
        close(shm_fd);
        return 1;
    }
    void* mem = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (mem == MAP_FAILED) {
        LOGE("mmap failed: %s", strerror(errno));
        close(shm_fd);
        return 1;
    }
    memset(mem, 0, 4096);
    ViveCtrlShm* shm = (ViveCtrlShm*)mem;
    uint64_t gen = (uint64_t)now_ns(CLOCK_BOOTTIME);
    if (gen == 0) gen = 1;
    shm->magic = VIVE_CTRL_MAGIC;
    shm->version = VIVE_CTRL_VERSION;
    shm->generation = gen;
    shm->heartbeat_boot_ns = now_ns(CLOCK_BOOTTIME);
    shm->heartbeat_mono_ns = now_ns(CLOCK_MONOTONIC);
    for (int i = 0; i < 2; i++) {
        shm->slot[i].qw = 1.0f;
        shm->slot[i].battery_pct = 255;
        shm->slot[i].rf_id = (uint8_t)i;
        shm->slot[i].raw_keymap = 0xFF;
    }
    shm->seq.store(2, std::memory_order_release);
    LOGI("Initialized %s v2 (single-writer SHM, Nordic nRF52840 Controller Bridge)", VIVE_CTRL_SHM_PATH);

    vive_calib::CtrlFactoryCalib factory_calib[2];
    vive_calib::NewCrAssembler newcr[2];
    for (int i = 0; i < 2; i++) {
        (void)load_calib_file(i, factory_calib[i]);
    }

    pthread_t mon_tid;
    pthread_create(&mon_tid, nullptr, rf_monitor_thread, nullptr);

    CtrlFilter filt[2];
    int swap_lr = 0;
    int gyro_dps = 4000; // Verified from libhorusd.so (0x9df90 / 0x14e470): HTC CR IMU full-scale is 4000 dps
    int axis_mode[2] = {2, 2};
    int use_factory = 1;
    int ext_inv = 0;
    int post_axis = 2; // 2 = (-x, -y, +z) 180deg around Y: gravity +Y, X yaw right, Y pitch fixed (verified live)
    uint32_t total_pkts = 0;
    int64_t last_hb_mono = 0;
    static constexpr int64_t kDisconnectTimeoutNs = 1500000000LL; // 1.5s

    uint8_t buf[72 * 16];
    while (g_running.load()) {
        int fd = open("/sys/class/nordic_rf/nordic_rf/data", O_RDONLY | O_CLOEXEC);
        ssize_t n = -1;
        if (fd >= 0) {
            n = read(fd, buf, sizeof(buf));
            close(fd);
        }

        int64_t t_mono = now_ns(CLOCK_MONOTONIC);
        int64_t t_boot = now_ns(CLOCK_BOOTTIME);

        // Single-writer timeout + heartbeat check (even when no packets arrive)
        bool need_timeout = false;
        for (int s = 0; s < 2; s++) {
            if (shm->slot[s].connected && (t_mono - shm->slot[s].last_rx_mono_ns > kDisconnectTimeoutNs)) {
                need_timeout = true;
            }
        }
        bool need_hb = (t_mono - last_hb_mono >= 250000000LL);
        if (need_timeout || (need_hb && n < 72)) {
            uint64_t seq = shm->seq.load(std::memory_order_relaxed);
            shm->seq.store(seq + 1, std::memory_order_release);
            shm->heartbeat_boot_ns = t_boot;
            shm->heartbeat_mono_ns = t_mono;
            for (int s = 0; s < 2; s++) {
                if (shm->slot[s].connected && (t_mono - shm->slot[s].last_rx_mono_ns > kDisconnectTimeoutNs)) {
                    clear_slot_inputs_disconnected(shm->slot[s]);
                    LOGI("Controller slot %d disconnected (timeout; inputs released)", s);
                }
            }
            shm->seq.store(seq + 2, std::memory_order_release);
            last_hb_mono = t_mono;
        }

        if (fd < 0) {
            usleep(200000);
            continue;
        }
        if (n < 72) {
            usleep(2000);
            continue;
        }

        if ((total_pkts % 500) == 0) {
            char v[PROP_VALUE_MAX] = {};
            if (__system_property_get("debug.vive.ctrl_swap", v) > 0 && v[0] == '1') swap_lr = 1;
            else swap_lr = 0;
            if (__system_property_get("debug.vive.ctrl_gyro_dps", v) > 0 && v[0] == '2') gyro_dps = 2000;
            else gyro_dps = 4000;
            use_factory = (__system_property_get("debug.vive.ctrl_use_factory", v) > 0 && v[0] == '0') ? 0 : 1;
            ext_inv = (__system_property_get("debug.vive.ctrl_ext_inv", v) > 0 && v[0] == '1') ? 1 : 0;
            post_axis = (__system_property_get("debug.vive.ctrl_post_axis", v) > 0) ? atoi(v) : 2;
            int def_axis = 2;
            if (__system_property_get("debug.vive.ctrl_axis", v) > 0) def_axis = atoi(v);
            axis_mode[0] = (__system_property_get("debug.vive.ctrl_axis0", v) > 0) ? atoi(v) : def_axis;
            axis_mode[1] = (__system_property_get("debug.vive.ctrl_axis1", v) > 0) ? atoi(v) : def_axis;
        }

        bool ext_recenter = g_recenter_req.exchange(false);
        float head_yaw = read_head_yaw();
        if (ext_recenter) {
            filt[0].align_yaw_to(head_yaw);
            filt[1].align_yaw_to(head_yaw);
            LOGI("Recentered both controllers to head_yaw=%.3f", head_yaw);
        }

        size_t count = (size_t)n / 72;
        for (size_t k = 0; k < count; k++) {
            const uint8_t* p = buf + k * 72;
            uint8_t hid_id = p[0];
            // Handle NEW_CR_RAW factory calibration/identity stream (0x10 = CR0, 0x11 = CR1)
            if (hid_id == 0x10 || hid_id == 0x11) {
                int dev = (int)(hid_id & 1U);
                if (newcr[dev].feed_packet(p, 72)) {
                    std::string json_txt, serial_txt;
                    uint16_t hcrc = 0, hlen = 0;
                    uint32_t scrc = 0;
                    if (newcr[dev].finalize_json(json_txt, serial_txt, &hcrc, &hlen, &scrc)) {
                        vive_calib::CtrlFactoryCalib parsed;
                        if (parsed.parse_json(json_txt.c_str())) {
                            if (!serial_txt.empty()) {
                                strncpy(parsed.serial, serial_txt.c_str(), sizeof(parsed.serial) - 1);
                            }
                            bool saved = save_calib_file_atomic(dev, json_txt);
                            factory_calib[dev] = parsed;
                            filt[dev].initialized = false;
                            filt[dev].reset_still_window();
                            LOGI("CR%d NEW_CR_RAW calib READY: sn=%s json=%zuB hdr=(len=%u,crc=%04X) stm32_crc=%08X saved=%d ext=%d acc=%d gyro=%d",
                                 dev, serial_txt.c_str(), json_txt.size(), hlen, hcrc, scrc,
                                 saved ? 1 : 0, parsed.has_extrinsics ? 1 : 0,
                                 parsed.has_acc_intrinsics ? 1 : 0, parsed.has_gyro_intrinsics ? 1 : 0);
                        } else {
                            LOGW("CR%d NEW_CR_RAW JSON (%zuB) failed calib schema validation", dev, json_txt.size());
                        }
                    } else {
                        LOGW("CR%d NEW_CR_RAW reassembly/Snappy finalize failed (%zu/%u chunks)",
                             dev, newcr[dev].received, newcr[dev].total);
                    }
                    newcr[dev].reset();
                }
                continue;
            }
            uint8_t rf_id = hid_id;
            if (rf_id > 1) continue;
            uint8_t ptype = p[0x0f];
            if (ptype != 0xa0 && ptype != 0xb0) continue;

            g_last_pkt_rf[rf_id].store(t_mono, std::memory_order_relaxed);
            int slot_idx = swap_lr ? (1 - (int)rf_id) : (int)rf_id;

            uint32_t cr_ts = (uint32_t)p[0x11] | ((uint32_t)p[0x12] << 8) | ((uint32_t)p[0x13] << 16);
            int16_t rax = rd_s16(p + 0x14);
            int16_t ray = rd_s16(p + 0x16);
            int16_t raz = rd_s16(p + 0x18);
            int16_t rgx = rd_s16(p + 0x1a);
            int16_t rgy = rd_s16(p + 0x1c);
            int16_t rgz = rd_s16(p + 0x1e);

            const float acc_s = (32.0f / 32768.0f) * 9.80665f;
            const float gyr_s = ((float)gyro_dps / 32768.0f) * (3.14159265359f / 180.0f);

            float ax_raw = (float)rax * acc_s;
            float ay_raw = (float)ray * acc_s;
            float az_raw = (float)raz * acc_s;
            float gx_raw = (float)rgx * gyr_s;
            float gy_raw = (float)rgy * gyr_s;
            float gz_raw = (float)rgz * gyr_s;

            float ax, ay, az, gx, gy, gz;
            if (use_factory && factory_calib[rf_id].valid && factory_calib[rf_id].has_extrinsics) {
                float fax, fay, faz, fgx, fgy, fgz;
                factory_calib[rf_id].apply(ax_raw, ay_raw, az_raw, gx_raw, gy_raw, gz_raw,
                                           ext_inv != 0, fax, fay, faz, fgx, fgy, fgz);
                if (post_axis == 1) {
                    ax = fax; ay = -fay; az = -faz; gx = fgx; gy = -fgy; gz = -fgz;
                } else if (post_axis == 2) {
                    ax = -fax; ay = -fay; az = faz; gx = -fgx; gy = -fgy; gz = fgz;
                } else if (post_axis == 3) {
                    ax = -fax; ay = fay; az = -faz; gx = -fgx; gy = fgy; gz = -fgz;
                } else {
                    ax = fax; ay = fay; az = faz; gx = fgx; gy = fgy; gz = fgz;
                }
            } else {
                // Fallback before factory cr*_json.txt is cached (apply intrinsics if available)
                float cax = ax_raw, cay = ay_raw, caz = az_raw;
                float cgx = gx_raw, cgy = gy_raw, cgz = gz_raw;
                if (use_factory && factory_calib[rf_id].valid) {
                    factory_calib[rf_id].apply(ax_raw, ay_raw, az_raw, gx_raw, gy_raw, gz_raw,
                                               false, cax, cay, caz, cgx, cgy, cgz);
                }
                int am = axis_mode[rf_id];
                if (am == 1) {
                    ax = -cay; ay = -cax; az = -caz;
                    gx = -cgy; gy = -cgx; gz = -cgz;
                } else if (am == 2) {
                    ax = cax; ay = -cay; az = -caz;
                    gx = cgx; gy = -cgy; gz = -cgz;
                } else if (am == 3) {
                    ax = cax; ay = cay; az = caz;
                    gx = cgx; gy = cgy; gz = cgz;
                } else if (am == 4) {
                    ax = -cay; ay = cax; az = caz;
                    gx = -cgy; gy = cgx; gz = cgz;
                } else if (am == 5) {
                    ax = cay; ay = -cax; az = caz;
                    gx = cgy; gy = -cgx; gz = cgz;
                } else {
                    ax = -cax; ay = -cay; az = caz;
                    gx = -cgx; gy = -cgy; gz = cgz;
                }
            }

            uint8_t keymap = p[0x23];
            uint8_t b_pad  = (~keymap >> 0) & 1;
            uint8_t b_bump = (~keymap >> 1) & 1;
            uint8_t b_by   = (~keymap >> 2) & 1;
            uint8_t b_ax   = (~keymap >> 3) & 1;
            uint8_t b_trig = (~keymap >> 4) & 1;
            uint8_t b_joy  = (~keymap >> 5) & 1;
            uint8_t b_sys  = (~keymap >> 6) & 1;

            bool recenter = (b_sys && !filt[rf_id].prev_sys_btn);
            filt[rf_id].prev_sys_btn = b_sys;

            if (!filt[rf_id].update(ax, ay, az, gx, gy, gz, cr_ts, head_yaw, recenter)) {
                continue;
            }

            // Prepare complete slot snapshot off-lock so seqlock odd window is a ~20ns struct copy
            ViveCtrlSlot next = shm->slot[slot_idx];
            next.connected = 1;
            next.paired = 1;
            next.rf_id = rf_id;
            next.last_rx_mono_ns = t_mono;
            next.last_rx_boot_ns = t_boot;
            next.qx = filt[rf_id].qx;
            next.qy = filt[rf_id].qy;
            next.qz = filt[rf_id].qz;
            next.qw = filt[rf_id].qw;
            next.gx = gx; next.gy = gy; next.gz = gz;
            next.ax = ax; next.ay = ay; next.az = az;

            next.raw_keymap = keymap;
            next.btn_pad    = b_pad;
            next.btn_bump   = b_bump;
            next.btn_b_or_y = b_by;
            next.btn_a_or_x = b_ax;
            next.btn_trig   = b_trig;
            next.btn_joy    = b_joy;
            next.btn_sys    = b_sys;
            next.pkt_count++;

            if (ptype == 0xb0) {
                uint16_t raw_hall = rd_u16(p + 0x29);
                uint16_t raw_trig = rd_u16(p + 0x2b);
                uint16_t raw_jx   = rd_u16(p + 0x2d);
                uint16_t raw_jy   = rd_u16(p + 0x2f);
                uint16_t raw_bv   = rd_u16(p + 0x31);
                uint8_t  raw_chg  = p[0x35];
                uint8_t  cap0     = p[0x36];
                uint8_t  cap1     = p[0x37];
                uint8_t  cap2     = p[0x38];
                uint8_t  cap3     = p[0x39];

                float g_val = (float)raw_hall * (1.0f / 1024.0f);
                float t_val = (float)raw_trig * (1.0f / 1024.0f);
                float jx    = ((float)raw_jx - 512.0f) * (1.0f / 512.0f);
                float jy    = ((float)raw_jy - 512.0f) * (1.0f / 512.0f);
                if (g_val > 1.0f) g_val = 1.0f;
                if (t_val > 1.0f) t_val = 1.0f;
                if (jx < -1.0f) jx = -1.0f; else if (jx > 1.0f) jx = 1.0f;
                if (jy < -1.0f) jy = -1.0f; else if (jy > 1.0f) jy = 1.0f;
                if (fabsf(jx) < 0.06f) jx = 0.0f;
                if (fabsf(jy) < 0.06f) jy = 0.0f;

                next.grip = g_val;
                next.trigger = t_val;
                next.joy_x = jx;
                next.joy_y = jy;
                next.touch_joy  = (cap0 > 0x82) ? 1 : 0;
                next.touch_trig = (((int)cap1 + (int)cap2) > 0x104) ? 1 : 0;
                next.touch_park = (cap3 > 0x82) ? 1 : 0;
                next.charging   = (raw_chg != 0 && raw_chg != 2) ? 1 : 0;
                next.raw_batt_v = raw_bv;
                int pct = ((int)raw_bv - 450) * 100 / 170;
                if (pct < 0) pct = 0; else if (pct > 100) pct = 100;
                next.battery_pct = (uint8_t)pct;
                next.type_b_count++;
            }

            // SOLE SHM writer: publish updated slot + heartbeat in one minimal seqlock revision
            uint64_t seq = shm->seq.load(std::memory_order_relaxed);
            shm->seq.store(seq + 1, std::memory_order_release);
            shm->heartbeat_boot_ns = t_boot;
            shm->heartbeat_mono_ns = t_mono;
            shm->slot[slot_idx] = next;
            shm->seq.store(seq + 2, std::memory_order_release);
            last_hb_mono = t_mono;

            total_pkts++;
            if (next.pkt_count == 1 || (next.pkt_count % 500) == 0) {
                LOGI("Slot%d(CR%u) #%u q=(%.3f,%.3f,%.3f,%.3f) key=%02X trig=%.2f grip=%.2f joy=(%.2f,%.2f) batt=%u%%(%u)",
                     slot_idx, rf_id, next.pkt_count,
                     next.qx, next.qy, next.qz, next.qw,
                     next.raw_keymap, next.trigger, next.grip, next.joy_x, next.joy_y,
                     next.battery_pct, next.raw_batt_v);
            }
        }
    }

    // Clean shutdown: release all inputs and mark disconnected in single writer
    {
        uint64_t seq = shm->seq.load(std::memory_order_relaxed);
        shm->seq.store(seq + 1, std::memory_order_release);
        clear_slot_inputs_disconnected(shm->slot[0]);
        clear_slot_inputs_disconnected(shm->slot[1]);
        shm->seq.store(seq + 2, std::memory_order_release);
    }

    pthread_join(mon_tid, nullptr);
    munmap(mem, 4096);
    close(shm_fd);
    return 0;
}
