#pragma once

#include "vive_camera_lifecycle.h"
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <sys/mman.h>
#ifdef __ANDROID__
#include <linux/memfd.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#endif

namespace vive_camera {

// Only lock-free shared primitives cross the process boundary; vendor code is
// never called by the exec-isolated Android supervisor.
struct SharedWatch {
    std::atomic<int> stop{0}, awake{0}, rgb_wanted{0}, failed{0}, transition_failed{0};
    std::atomic<int> power_known{0};
    std::atomic<int> tracking_running{0}, ar_running{0};
    std::atomic<uint64_t> camera_epoch{1};
    std::atomic<int64_t> control_ms{0}, awake_since_ms{0}, demand_since_ms{0}, rgb_ms{0};
};
static_assert(std::atomic<int64_t>::is_always_lock_free, "shared watchdog requires lock-free atomics");
static_assert(std::atomic<int>::is_always_lock_free, "shared watchdog requires lock-free atomics");

inline bool frame_is_current(const SharedWatch* state, uint64_t epoch) {
    return state && state->awake.load(std::memory_order_acquire) &&
           state->ar_running.load(std::memory_order_acquire) &&
           !state->failed.load(std::memory_order_acquire) &&
           state->camera_epoch.load(std::memory_order_acquire) == epoch;
}

enum class Fault { None, ControlStalled, RgbStalled, TransitionStalled };
inline Fault detect_fault(int64_t now, bool awake, int64_t awake_since,
                          int64_t control, bool demand, int64_t demand_since, int64_t rgb) {
    if (!awake || now < 0 || awake_since <= 0 || now < awake_since || now - awake_since < 15000)
        return Fault::None;
    if (control > 0 && now >= control && now - control > 15000) return Fault::ControlStalled;
    // Startup without any RGB callback is evidence to investigate, not proof of a
    // dead camera: only loss of an established, requested stream can trip this rule.
    if (demand && demand_since > 0 && now >= demand_since && now - demand_since > 15000 &&
        rgb >= awake_since && rgb >= demand_since && now >= rgb && now - rgb > 8000)
        return Fault::RgbStalled;
    return Fault::None;
}

inline bool write_all(int fd, const char* data, size_t size) {
    while (size) {
        ssize_t n = write(fd, data, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        data += n; size -= static_cast<size_t>(n);
    }
    return true;
}

inline bool reboot_is_armed(bool fixture_default) {
#ifdef __ANDROID__
    (void)fixture_default;
    char value[PROP_VALUE_MAX] = {};
    return __system_property_get("debug.vive.camera_recovery_reboot", value) > 0 &&
           std::strcmp(value, "1") == 0;
#else
    return fixture_default;
#endif
}

inline bool read_small(const char* path, char* out, size_t size) {
    if (size < 2) return false;
    out[0] = '\0';
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    ssize_t n = read(fd, out, size - 1); close(fd);
    if (n <= 0 || n == static_cast<ssize_t>(size - 1)) { out[0] = '\0'; return false; }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = '\0';
    return true;
}

// A failed state write denies reboot; no fallback directory or automatic rearm.
inline int open_state_dir(const char* path) {
    char parent[4096];
    if (!path || std::strlen(path) >= sizeof(parent)) return -1;
    std::strcpy(parent, path);
    char* slash = std::strrchr(parent, '/');
    if (!slash || slash == parent) return -1;
    *slash = '\0';
    if (mkdir(path, 0700) != 0 && errno != EEXIST) return -1;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st{};
    if (fd < 0) return -1;
    if (fstat(fd, &st) != 0 || st.st_uid != geteuid() || (st.st_mode & 0077) != 0) {
        close(fd); return -1;
    }
    // Persist the directory entry too, so power loss cannot erase a freshly
    // created allowance directory and accidentally rearm the next boot.
    int parent_fd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (parent_fd < 0) { close(fd); return -1; }
    const bool persisted = fsync(parent_fd) == 0;
    close(parent_fd);
    if (!persisted) { close(fd); return -1; }
    return fd;
}

// Temperature reads are diagnostic only; stock thermal policy owns mitigation.
inline void thermal_snapshot(char* out, size_t cap) {
    size_t used = 0; out[0] = '\0';
    char battery[32];
    if (read_small("/sys/class/power_supply/battery/temp", battery, sizeof(battery))) {
        const int n = std::snprintf(out, cap, "battery_supply_raw=%s ", battery);
        if (n > 0 && static_cast<size_t>(n) < cap) used = static_cast<size_t>(n);
    }
    char fan[32];
    if (read_small("/sys/class/htc_fan/max31760/fan_rpm", fan, sizeof(fan)) && used + 64 < cap) {
        const int n = std::snprintf(out + used, cap - used, "fan_rpm=%s ", fan);
        if (n > 0 && static_cast<size_t>(n) < cap - used) used += static_cast<size_t>(n);
    }
    for (unsigned i = 0; i < 256 && used + 128 < cap; ++i) {
        char path[128], type[96], temp[32];
        std::snprintf(path, sizeof(path), "/sys/class/thermal/thermal_zone%u/type", i);
        if (!read_small(path, type, sizeof(type))) continue;
        if (!std::strstr(type, "cpu") && !std::strstr(type, "q6") &&
            !std::strstr(type, "camera") && !std::strstr(type, "battery") &&
            !std::strstr(type, "pm8150")) continue;
        std::snprintf(path, sizeof(path), "/sys/class/thermal/thermal_zone%u/temp", i);
        if (!read_small(path, temp, sizeof(temp))) continue;
        int n = std::snprintf(out + used, cap - used, "%s=%s ", type, temp);
        if (n < 0 || static_cast<size_t>(n) >= cap - used) break;
        used += static_cast<size_t>(n);
    }
}

// Called in the isolated child; no hardware-close, direct reboot syscall, or
// force-reset fallback is allowed on a stalled camera worker.
inline int supervise(SharedWatch* shared, pid_t parent, const char* state_path, bool armed,
                     const char* const* test_reboot_command = nullptr) {
    char samples[16][2048] = {};
    unsigned sample = 0;
    int64_t last_sample = 0;
    for (;;) {
        if (shared->stop.load(std::memory_order_acquire) || getppid() != parent) return 0;
        int64_t now = 0;
        if (!monotonic_ms(now)) return 1;
        if (now - last_sample >= 5000) {
            char temps[1700]; thermal_snapshot(temps, sizeof(temps));
            std::snprintf(samples[sample++ % 16], sizeof(samples[0]),
                          "mono_ms=%lld awake=%d rgb_wanted=%d %s\n",
                          static_cast<long long>(now), shared->awake.load(), shared->rgb_wanted.load(), temps);
            last_sample = now;
        }
        const Fault fault = shared->transition_failed.load() ? Fault::TransitionStalled :
                            detect_fault(now, shared->awake.load(), shared->awake_since_ms.load(),
                                         shared->control_ms.load(), shared->rgb_wanted.load(),
                                         shared->demand_since_ms.load(), shared->rgb_ms.load());
        if (fault != Fault::None) {
            // The volatile flag can be armed after admission without restarting cameras.
            armed = reboot_is_armed(armed);
            // Disarm new work before any disk or service request can block.
            shared->failed.store(1, std::memory_order_release);
            int dir = open_state_dir(state_path);
            if (dir < 0) return 2;
            int fd = openat(dir, "camera-failure.txt", O_WRONLY | O_CREAT | O_EXCL |
                            O_NOFOLLOW | O_CLOEXEC, 0600);
            if (fd < 0) { close(dir); return 2; }
            char record[512];
            int n = std::snprintf(record, sizeof(record),
                                 "v=1 reason=%d mono_ms=%lld control_ms=%lld rgb_ms=%lld armed=%d\n",
                                 static_cast<int>(fault), static_cast<long long>(now),
                                 static_cast<long long>(shared->control_ms.load()),
                                 static_cast<long long>(shared->rgb_ms.load()), armed);
            bool saved = n > 0 && static_cast<size_t>(n) < sizeof(record) && write_all(fd, record, n);
            const unsigned count = sample < 16 ? sample : 16;
            for (unsigned j = 0; j < count; ++j) {
                const char* line = samples[(sample - count + j) % 16];
                saved = write_all(fd, line, std::strlen(line)) && saved;
            }
            saved = fsync(fd) == 0 && saved;
            if (close(fd) != 0) saved = false;
            saved = fsync(dir) == 0 && saved;
            // Observational candidates cannot consume a future live allowance.
            if (!saved || !armed || !consume_reboot_allowance(dir, record, static_cast<size_t>(n))) {
                close(dir); return 3;
            }
            close(dir);
            char reply[256];
            const char* command[] = {"/system/bin/setprop", "sys.powerctl", "reboot,vive-camera", nullptr};
            // The shutdown request gets exactly one attempt; an error stays spent.
            if (!monotonic_ms(now)) return 4;
            return run_bounded(test_reboot_command ? test_reboot_command : command,
                               now + 2000, reply, sizeof(reply)) ? 0 : 4;
        }
        timespec pause{1, 0}; nanosleep(&pause, nullptr);
    }
}

class Supervisor {
public:
    bool start(const char* state_path, bool armed) {
#ifdef __ANDROID__
        // Exec a clean helper rather than running C++ after fork in a process
        // whose preload libraries may already have constructed worker threads.
        const int fd = static_cast<int>(syscall(__NR_memfd_create, "vive_camera_watch", MFD_CLOEXEC));
        if (fd < 0) return false;
        if (ftruncate(fd, sizeof(SharedWatch)) != 0) { close(fd); return false; }
        void* mem = mmap(nullptr, sizeof(SharedWatch), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
#else
        void* mem = mmap(nullptr, sizeof(SharedWatch), PROT_READ | PROT_WRITE,
                         MAP_SHARED | MAP_ANONYMOUS, -1, 0);
#endif
        if (mem == MAP_FAILED) {
#ifdef __ANDROID__
            close(fd);
#endif
            return false;
        }
        shared = new (mem) SharedWatch;
        pid_t parent = getpid();
#ifdef __ANDROID__
        (void)state_path; // The exec entry uses the fixed private state directory.
        char parent_text[32]; std::snprintf(parent_text, sizeof(parent_text), "%ld", static_cast<long>(parent));
        char mode[] = "--camera-stability-supervisor", on[] = "1", off[] = "0";
        char self[] = "/proc/self/exe";
        char* args[] = {self, mode, armed ? on : off, parent_text, nullptr};
        char path_env[] = "PATH=/system/bin";
        char* clean_env[] = {path_env, nullptr}; // No vendor LD_PRELOAD constructors in the helper.
        posix_spawn_file_actions_t fa;
        int error = posix_spawn_file_actions_init(&fa);
        if (!error) {
            error = posix_spawn_file_actions_adddup2(&fa, fd, 198);
            if (!error && fd != 198) error = posix_spawn_file_actions_addclose(&fa, fd);
            if (!error) error = posix_spawn(&child_, self, &fa, nullptr, args, clean_env);
            posix_spawn_file_actions_destroy(&fa);
        }
        close(fd);
        if (error) child_ = -1;
#else
        child_ = fork();
        if (child_ == 0) {
            signal(SIGTERM, SIG_DFL); signal(SIGINT, SIG_DFL);
            _exit(supervise(shared, parent, state_path, armed));
        }
#endif
        if (child_ < 0) { munmap(shared, sizeof(*shared)); shared = nullptr; return false; }
        return true;
    }
    void stop() {
        if (!shared) return;
        shared->stop.store(1, std::memory_order_release);
        // Main process shutdown never blocks waiting for a supervisor child.
        (void)waitpid(child_, nullptr, WNOHANG);
    }
    bool alive() {
        if (child_ <= 0) return false;
        const pid_t got = waitpid(child_, nullptr, WNOHANG);
        return got == 0 || (got < 0 && errno == EINTR);
    }
    SharedWatch* shared = nullptr;
private:
    pid_t child_ = -1;
};

inline int supervisor_entry(int argc, char** argv) {
    if (argc < 2 || std::strcmp(argv[1], "--camera-stability-supervisor") != 0) return -1;
    if (argc != 4 || (std::strcmp(argv[2], "0") != 0 && std::strcmp(argv[2], "1") != 0)) return 8;
    char* end = nullptr;
    errno = 0;
    const long expected_parent = strtol(argv[3], &end, 10);
    if (errno || !end || *end || expected_parent <= 1 || expected_parent != getppid()) return 8;
    struct stat st{};
    if (fstat(198, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size != sizeof(SharedWatch)) return 8;
    void* memory = mmap(nullptr, sizeof(SharedWatch), PROT_READ | PROT_WRITE, MAP_SHARED, 198, 0);
    close(198);
    if (memory == MAP_FAILED) return 8;
    return supervise(static_cast<SharedWatch*>(memory), static_cast<pid_t>(expected_parent),
                     "/data/vendor/vive_camera_stability", argv[2][0] == '1');
}

}  // namespace vive_camera
