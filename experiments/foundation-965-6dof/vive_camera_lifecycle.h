#pragma once

#include <cerrno>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char** environ;

namespace vive_camera {

inline bool monotonic_ms(int64_t& out) {
    timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return false;
    out = ts.tv_sec * INT64_C(1000) + ts.tv_nsec / 1000000;
    return true;
}

enum class Power { Unknown, Asleep, Awake };

// Parse a complete command result, never a truncated prefix or ambiguous reply.
inline Power parse_power(const char* text) {
    constexpr const char* key = "mWakefulness=";
    const char* value = std::strstr(text, key);
    if (!value || std::strstr(value + std::strlen(key), key)) return Power::Unknown;
    value += std::strlen(key);
    const auto exact = [value](const char* state) {
        const size_t n = std::strlen(state);
        return std::strncmp(value, state, n) == 0 &&
               (value[n] == '\n' || value[n] == '\r' || value[n] == '\0');
    };
    if (exact("Awake") || exact("Dreaming")) return Power::Awake;
    if (exact("Asleep") || exact("Dozing")) return Power::Asleep;
    return Power::Unknown;
}

inline Power parse_backlight_brightness(const char* text) {
    if (!text) return Power::Unknown;
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n') ++text;
    if (*text < '0' || *text > '9') return Power::Unknown;
    long val = 0;
    while (*text >= '0' && *text <= '9') {
        if (val > 10000000L) return Power::Unknown;
        val = val * 10 + (*text - '0');
        ++text;
    }
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n') ++text;
    if (*text != '\0') return Power::Unknown;
    return val > 0 ? Power::Awake : Power::Asleep;
}

inline Power read_sysfs_panel_power(const char* const* paths = nullptr, size_t count = 0) {
    static constexpr const char* kDefaultPaths[] = {
        "/sys/class/backlight/panel0-backlight/brightness",
        "/sys/class/backlight/left-panel-bl/brightness",
        "/sys/class/backlight/right-panel-bl/brightness",
    };
    const char* const* list = (paths && count > 0) ? paths : kDefaultPaths;
    const size_t n = (paths && count > 0) ? count : (sizeof(kDefaultPaths) / sizeof(kDefaultPaths[0]));
    for (size_t i = 0; i < n; ++i) {
        if (!list[i]) continue;
        const int fd = open(list[i], O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        char buf[64] = {};
        const ssize_t rd = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (rd <= 0) continue;
        buf[rd] = '\0';
        const Power p = parse_backlight_brightness(buf);
        if (p != Power::Unknown) return p;
    }
    return Power::Unknown;
}

// No shell, no blocking waitpid, bounded drain even for a continuously writing child.
// A dedicated process group lets timeout cleanup also stop inherited stdout writers.
enum class SpawnPurpose { General, PowerPoll };

constexpr short spawn_flags(SpawnPurpose purpose) {
    // Bionic otherwise forks the entire camera process on every poll because
    // we need file actions and a process group. Only libc runs before exec.
#ifdef POSIX_SPAWN_USEVFORK
    return POSIX_SPAWN_SETPGROUP | (purpose == SpawnPurpose::PowerPoll ? POSIX_SPAWN_USEVFORK : 0);
#else
    (void)purpose;
    return POSIX_SPAWN_SETPGROUP;
#endif
}

inline bool run_bounded(const char* const argv[], int64_t deadline, char* out, size_t cap,
                        SpawnPurpose purpose = SpawnPurpose::General) {
    if (!argv || !argv[0] || !out || cap < 2) return false;
    out[0] = '\0';
    int64_t now = 0;
    if (!monotonic_ms(now) || now >= deadline) return false;
    int pfd[2];
    if (pipe(pfd) != 0) return false;
    const auto setup_fd = [](int fd, bool nonblock) {
        int flags = fcntl(fd, F_GETFD);
        if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0) return false;
        flags = fcntl(fd, F_GETFL);
        return flags >= 0 && (!nonblock || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0);
    };
    if (!setup_fd(pfd[0], true) || !setup_fd(pfd[1], false)) {
        close(pfd[0]); close(pfd[1]); return false;
    }
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    if (posix_spawn_file_actions_init(&fa) != 0) {
        close(pfd[0]); close(pfd[1]); return false;
    }
    if (posix_spawnattr_init(&attr) != 0) {
        posix_spawn_file_actions_destroy(&fa); close(pfd[0]); close(pfd[1]); return false;
    }
    int error = posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
    if (!error) error = posix_spawn_file_actions_addopen(&fa, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    if (!error) error = posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    if (!error) error = posix_spawn_file_actions_addclose(&fa, pfd[0]);
    if (!error) error = posix_spawn_file_actions_addclose(&fa, pfd[1]);
    if (!error) error = posix_spawnattr_setpgroup(&attr, 0);
    if (!error) error = posix_spawnattr_setflags(&attr, spawn_flags(purpose));
    pid_t child = -1;
    if (!error) error = posix_spawn(&child, argv[0], &fa, &attr,
                                   const_cast<char* const*>(argv), environ);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&fa);
    close(pfd[1]);
    if (error) { close(pfd[0]); return false; }
    size_t used = 0;
    bool eof = false, reaped = false, failed = false;
    int status = 0;
    for (;;) {
        if (!monotonic_ms(now) || now >= deadline) { failed = true; break; }
        // Bound each drain pass independently of pipe readiness.
        for (unsigned i = 0; !eof && i < 8; ++i) {
            if (!monotonic_ms(now) || now >= deadline) { failed = true; break; }
            char buf[1024];
            const ssize_t n = read(pfd[0], buf, sizeof(buf));
            if (n == 0) { eof = true; break; }
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                failed = true; break;
            }
            if (static_cast<size_t>(n) > cap - 1 - used) { failed = true; break; }
            std::memcpy(out + used, buf, static_cast<size_t>(n));
            used += static_cast<size_t>(n); out[used] = '\0';
        }
        if (failed) break;
        if (!reaped) {
            pid_t got = waitpid(child, &status, WNOHANG);
            if (got == child) reaped = true;
            else if (got < 0 && errno != EINTR) { failed = true; break; }
        }
        if (reaped && eof) break;
        if (!monotonic_ms(now) || now >= deadline) { failed = true; break; }
        pollfd waitfd{pfd[0], POLLIN, 0};
        int remaining = static_cast<int>(deadline - now);
        const int rc = poll(&waitfd, 1, remaining < 20 ? remaining : 20);
        if (rc < 0 && errno != EINTR) { failed = true; break; }
    }
    close(pfd[0]);
    if (failed || !reaped) {
        (void)kill(-child, SIGKILL);
        // A dead clock or unreapable kernel task must not hang the control thread.
        for (unsigned i = 0; !reaped && i < 20; ++i) {
            pid_t got = waitpid(child, &status, WNOHANG);
            if (got == child || (got < 0 && errno == ECHILD)) break;
            timespec delay{0, 5000000}; nanosleep(&delay, nullptr);
        }
        out[0] = '\0';
        return false;
    }
    if (!monotonic_ms(now) || now >= deadline || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        out[0] = '\0'; return false;
    }
    return true;
}

// A missing/late power reply never grants permission to start cameras.
// Vendor command return and camera callback confirmation are separate facts.
class Lifecycle {
public:
    void observe(Power value) { observed_ = value; }
    bool may_start_ar() const { return observed_ == Power::Awake && !failed_; }
    bool should_request_power(bool currently_requested) const {
        return observed_ != Power::Unknown && !failed_ &&
               (observed_ == Power::Awake) != currently_requested;
    }
    void fail() { failed_ = true; }
private:
    Power observed_ = Power::Unknown;
    bool failed_ = false;
};

enum class Action { None, TrackingOn, TrackingOff, ArOn, ArOff, Failed };

struct Completions {
    uint64_t tracking_on = 0, tracking_off = 0, ar_on = 0, ar_off = 0;
    uint64_t for_action(Action action) const {
        switch (action) {
            case Action::TrackingOn: return tracking_on;
            case Action::TrackingOff: return tracking_off;
            case Action::ArOn: return ar_on;
            case Action::ArOff: return ar_off;
            default: return 0;
        }
    }
};

class StatusTracker {
public:
    void event(int kind, int camera_type, int transition) {
        if (kind != 14 || (camera_type != 0 && camera_type != 2)) return;
        const unsigned camera = camera_type == 0 ? 0 : 1;
        if (transition == 1 || transition == 3) {
            begin_[camera].store(transition, std::memory_order_release);
        } else if (transition == 2 || transition == 4) {
            const int begin = begin_[camera].exchange(0, std::memory_order_acq_rel);
            if ((transition == 2 && begin == 1) || (transition == 4 && begin == 3))
                done_[camera * 2 + (transition == 4 ? 1 : 0)].fetch_add(1, std::memory_order_release);
        }
    }
    Completions snapshot() const {
        return {done_[0].load(std::memory_order_acquire), done_[1].load(std::memory_order_acquire),
                done_[2].load(std::memory_order_acquire), done_[3].load(std::memory_order_acquire)};
    }
private:
    std::atomic<int> begin_[2]{};
    std::atomic<uint64_t> done_[4]{};
};

class InitTracker {
public:
    void event(int kind, int requested, int result) {
        if (kind == 51 && requested == 1)
            result_.store(result == 0 ? 1 : -1, std::memory_order_release);
    }
    int result() const { return result_.load(std::memory_order_acquire); }
private:
    std::atomic<int> result_{0};
};

// Stock .965 status 14 carries [camera_type, transition]: type 0 is SLAM,
// type 2 is AR; transitions 1/2 are start/done and 3/4 are stop/done.
// A single submitted command is in flight; fresh completion counters acknowledge it.
class Sequencer {
public:
    Action step(Power power, bool want_ar, const Completions& completed, int64_t now) {
        if (failed_ || now < 0) return Action::Failed;
        if (pending_ != Action::None) {
            if (now >= deadline_) { failed_ = true; return Action::Failed; }
            if (completed.for_action(pending_) <= completion_base_) return Action::None;
            switch (pending_) {
                case Action::TrackingOn: tracking_ = true; break;
                case Action::TrackingOff: tracking_ = false; break;
                case Action::ArOn: ar_ = true; break;
                case Action::ArOff: ar_ = false; break;
                default: break;
            }
            pending_ = Action::None;
        }
        if (power == Power::Unknown) return Action::None;
        Action next = Action::None;
        if (power == Power::Asleep) {
            if (ar_) next = Action::ArOff;
            else if (tracking_) next = Action::TrackingOff;
        } else {
            if (!tracking_) next = Action::TrackingOn;
            else if (want_ar && !ar_) next = Action::ArOn;
        }
        if (next != Action::None) {
            pending_ = next;
            completion_base_ = completed.for_action(next);
            // .965 cold SLAM DSP reset can precede status 14 by over 16s.
            // Do not renew on partial events or extend later starts, stops or AR.
            const bool cold = next == Action::TrackingOn && first_tracking_;
            if (cold) first_tracking_ = false;
            deadline_ = now + (cold ? 20000 : 15000);
        }
        return next;
    }
    bool tracking() const { return tracking_ && pending_ != Action::TrackingOff && !failed_; }
    bool ar() const { return ar_ && pending_ != Action::ArOff && !failed_; }
    Action pending() const { return pending_; }
private:
    bool first_tracking_ = true;
    bool tracking_ = false, ar_ = false, failed_ = false;
    Action pending_ = Action::None;
    uint64_t completion_base_ = 0;
    int64_t deadline_ = 0;
};

// O_EXCL consumes the allowance even if interrupted during writing; it is never
// automatically removed on restart, failure, or successful boot.
inline bool consume_reboot_allowance(int dirfd, const char* record, size_t size) {
    if (dirfd < 0 || !record || size == 0 || size > 4096) return false;
    struct stat st{};
    if (fstat(dirfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077) != 0) return false;
    int fd = openat(dirfd, "reboot-consumed", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    bool ok = write(fd, record, size) == static_cast<ssize_t>(size) && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    if (fsync(dirfd) != 0) ok = false;
    if (!ok) return false;
    fd = openat(dirfd, "reboot-consumed", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    char check[4096];
    ssize_t n = read(fd, check, sizeof(check));
    struct stat saved{};
    ok = n == static_cast<ssize_t>(size) && std::memcmp(check, record, size) == 0 &&
         fstat(fd, &saved) == 0 && S_ISREG(saved.st_mode) && saved.st_nlink == 1 &&
         saved.st_uid == geteuid() && (saved.st_mode & 0077) == 0;
    close(fd);
    return ok;
}

}  // namespace vive_camera
