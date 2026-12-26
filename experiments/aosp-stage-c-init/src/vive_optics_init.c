#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <poll.h>
#include <stdint.h>
#if defined(__linux__)
#include <sys/mount.h>
#include <sys/swap.h>
#include <sys/sysmacros.h>
#endif
#include <time.h>
#include <unistd.h>

#include "aosp_boot_success_gate.h"
#include "aosp_avb_pubkey.h"

static void log_kmsg(const char* msg) {
    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd >= 0) {
        (void)write(fd, msg, strlen(msg));
        close(fd);
    }
}

static int read_file_buf(const char* path, char* buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = '\0';
    return (int)n;
}

static int parse_json_double(const char* json, const char* key, double* out) {
    const char* p = strstr(json, key);
    if (!p) return 0;
    p = strchr(p + strlen(key), ':');
    if (!p) return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    char* end = NULL;
    double v = strtod(p, &end);
    if (end == p) return 0;
    *out = v;
    return 1;
}

static int write_sysfs_str(const char* path, const char* val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t want = strlen(val);
    ssize_t n = write(fd, val, want);
    int saved = (n < 0) ? errno : ((size_t)n != want ? EIO : 0);
    close(fd);
    if (saved != 0) {
        errno = saved;
        return -1;
    }
    return 0;
}

enum aosp_vflip_decision {
    VIVE_VFLIP_SKIP_ERROR = -2,
    VIVE_VFLIP_WRITE_LEGACY = 1,
    VIVE_VFLIP_SKIP_NATIVE_DT = 2,
};

static enum aosp_vflip_decision aosp_stage_c_decide_vflip(
    const char* panel_dir, const char* orient_path, int* out_err) {
    if (out_err) *out_err = 0;
    errno = 0;
    int fd = open(orient_path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char buf[32];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        int rerr = errno;
        close(fd);
        if (n <= 0) {
            if (out_err) *out_err = (n < 0) ? rerr : EINVAL;
            return VIVE_VFLIP_SKIP_ERROR;
        }
        buf[n] = '\0';
        if (strncmp(buf, "vflip", 5) == 0 && (buf[5] == '\0' || buf[5] == '\n')) {
            return VIVE_VFLIP_SKIP_NATIVE_DT;
        }
        if ((strncmp(buf, "normal", 6) == 0 && (buf[6] == '\0' || buf[6] == '\n')) ||
            (strncmp(buf, "none", 4) == 0 && (buf[4] == '\0' || buf[4] == '\n'))) {
            return VIVE_VFLIP_WRITE_LEGACY;
        }
        if (out_err) *out_err = EINVAL;
        return VIVE_VFLIP_SKIP_ERROR;
    }
    int oerr = errno;
    if (oerr == ENOENT) {
        struct stat pst;
        if (stat(panel_dir, &pst) == 0 && S_ISDIR(pst.st_mode)) {
            return VIVE_VFLIP_WRITE_LEGACY;
        }
        oerr = errno ? errno : ENOENT;
    }
    if (out_err) *out_err = oerr;
    return VIVE_VFLIP_SKIP_ERROR;
}

static int aosp_stage_c_audio_stage2(
    const char* core_vote_path,
    const char* audio_vote_path,
    int max_polls,
    useconds_t poll_us,
    int (*runner)(char* const[]),
    int* out_wait_ms,
    int* out_lpi_rc,
    int* out_aud2_rc) {
    int wait_ms = -1;
    int lpi_rc = -1;
    int aud2_rc = -1;
    for (int i = 0; i < max_polls; i++) {
        struct stat st1, st2;
        if (stat(core_vote_path, &st1) == 0 && stat(audio_vote_path, &st2) == 0) {
            wait_ms = (int)((i * (long)poll_us) / 1000L);
            break;
        }
        if (poll_us > 0) usleep(poll_us);
    }
    int rc = 0;
    if (wait_ms < 0) {
        rc = 1;
    } else {
        char* const lpi_args[] = {
            (char*)"/vendor/bin/modprobe", (char*)"-a", (char*)"-d", (char*)"/vendor/lib/modules",
            (char*)"audio_pinctrl_lpi", (char*)"audio_pinctrl_wcd",
            NULL
        };
        lpi_rc = runner(lpi_args);
        if (lpi_rc != 0) {
            rc = 2;
        } else {
            char* const codec_args[] = {
                (char*)"/vendor/bin/modprobe", (char*)"-a", (char*)"-d", (char*)"/vendor/lib/modules",
                (char*)"audio_bolero_cdc", (char*)"audio_swr_ctrl", (char*)"audio_wsa_macro",
                (char*)"audio_va_macro", (char*)"audio_rx_macro", (char*)"audio_tx_macro",
                (char*)"audio_wsa881x", (char*)"audio_wcd938x", (char*)"audio_wcd938x_slave",
                (char*)"audio_machine_kona",
                NULL
            };
            aud2_rc = runner(codec_args);
            if (aud2_rc != 0) {
                rc = 3;
            }
        }
    }
    if (out_wait_ms) *out_wait_ms = wait_ms;
    if (out_lpi_rc) *out_lpi_rc = lpi_rc;
    if (out_aud2_rc) *out_aud2_rc = aud2_rc;
    return rc;
}

static int aosp_stage_c_monotonic_ms(int64_t* out_ms) {
    struct timespec ts;
    if (!out_ms || clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    *out_ms = ((int64_t)ts.tv_sec * 1000) + ((int64_t)ts.tv_nsec / 1000000);
    return 0;
}

static void aosp_stage_c_drain_fd(
    int fd, int64_t deadline_ms, char* out_buf, size_t out_cap, size_t* out_len, int* eof_flag) {
    char scratch[256];
    for (int iter = 0; iter < 256; iter++) {
        int64_t now = 0;
        if (aosp_stage_c_monotonic_ms(&now) != 0 || now >= deadline_ms) break;
        ssize_t n = read(fd, scratch, sizeof(scratch));
        if (n > 0) {
            if (out_buf && out_cap > 1 && out_len && *out_len < out_cap - 1) {
                size_t avail = (out_cap - 1) - *out_len;
                size_t take = ((size_t)n < avail) ? (size_t)n : avail;
                memcpy(out_buf + *out_len, scratch, take);
                *out_len += take;
                out_buf[*out_len] = '\0';
            }
            continue;
        }
        if (n == 0) {
            if (eof_flag) *eof_flag = 1;
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        if (eof_flag) *eof_flag = 1;
        break;
    }
}

static int aosp_stage_c_run_cmd_bounded(
    char* const args[],
    int timeout_ms,
    char* out_buf,
    size_t out_cap,
    int* out_timed_out) {
    if (out_timed_out) *out_timed_out = 0;
    if (out_buf && out_cap > 0) out_buf[0] = '\0';
    int64_t start_ms = 0;
    if (timeout_ms <= 0 || aosp_stage_c_monotonic_ms(&start_ms) != 0) {
        if (out_timed_out) *out_timed_out = 1;
        return -1;
    }
    int64_t deadline_ms = start_ms + (int64_t)timeout_ms;
    int pfd[2] = { -1, -1 };
    int capture = (out_buf && out_cap > 0);
    if (capture) {
        if (pipe(pfd) != 0) return -1;
        int fl = fcntl(pfd[0], F_GETFL, 0);
        if (fcntl(pfd[0], F_SETFD, FD_CLOEXEC) != 0 ||
            fcntl(pfd[1], F_SETFD, FD_CLOEXEC) != 0 ||
            fl < 0 || fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK) != 0) {
            close(pfd[0]);
            close(pfd[1]);
            return -1;
        }
    }
    pid_t pid = fork();
    if (pid < 0) {
        if (pfd[0] >= 0) close(pfd[0]);
        if (pfd[1] >= 0) close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        if (capture) {
            (void)dup2(pfd[1], STDOUT_FILENO);
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                (void)dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
            close(pfd[0]);
            close(pfd[1]);
        }
        execv(args[0], args);
        _exit(127);
    }
    if (pfd[1] >= 0) close(pfd[1]);
    size_t out_len = 0;
    int pipe_eof = (pfd[0] < 0);
    int exited = 0;
    int st = -1;
    for (;;) {
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) {
            exited = 1;
            break;
        }
        if (w < 0 && errno != EINTR) break;
        int64_t now = 0;
        if (aosp_stage_c_monotonic_ms(&now) != 0) break;
        int64_t rem = deadline_ms - now;
        if (rem <= 0) break;
        int slice_ms = (rem > 20) ? 20 : (int)rem;
        if (!pipe_eof) {
            struct pollfd pf;
            pf.fd = pfd[0];
            pf.events = POLLIN;
            pf.revents = 0;
            int pr = poll(&pf, 1, slice_ms);
            if (pr > 0 && (pf.revents & (POLLIN | POLLHUP | POLLERR))) {
                aosp_stage_c_drain_fd(pfd[0], deadline_ms, out_buf, out_cap, &out_len, &pipe_eof);
            }
        } else {
            usleep((useconds_t)(slice_ms * 1000));
        }
    }
    if (!exited) {
        if (out_timed_out) *out_timed_out = 1;
        if (pfd[0] >= 0) close(pfd[0]);
        (void)kill(pid, SIGKILL);
        int64_t reap_start = 0;
        if (aosp_stage_c_monotonic_ms(&reap_start) == 0) {
            int64_t reap_deadline = reap_start + 100;
            for (;;) {
                pid_t rw = waitpid(pid, &st, WNOHANG);
                if (rw == pid || (rw < 0 && errno != EINTR)) break;
                int64_t rnow = 0;
                if (aosp_stage_c_monotonic_ms(&rnow) != 0 || rnow >= reap_deadline) break;
                usleep(5000);
            }
        } else {
            (void)waitpid(pid, &st, WNOHANG);
        }
        return -1;
    }
    if (pfd[0] >= 0) {
        aosp_stage_c_drain_fd(pfd[0], deadline_ms, out_buf, out_cap, &out_len, &pipe_eof);
        close(pfd[0]);
    }
    return st;
}

static int aosp_stage_c_check_vsync_resync(
    int total_budget_ms,
    int retry_ms,
    int (*runner)(char* const[], int, char*, size_t, int*),
    int* out_attempts,
    int* out_mode90,
    int* out_period_8333,
    int* out_timed_out) {
    char* const disp_args[] = {
        (char*)"/system/bin/dumpsys", (char*)"SurfaceFlinger",
        (char*)"--displays", NULL
    };
    char* const vsync_args[] = {
        (char*)"/system/bin/dumpsys", (char*)"SurfaceFlinger",
        (char*)"--vsync", NULL
    };
    int attempts = 0;
    int mode90 = 0;
    int period_8333 = 0;
    int timed_out = 0;
    int resync = 0;
    int64_t start_ms = 0;
    if (total_budget_ms <= 0 || aosp_stage_c_monotonic_ms(&start_ms) != 0) {
        timed_out = 1;
    } else {
        int64_t deadline_ms = start_ms + (int64_t)total_budget_ms;
        char disp_buf[4096];
        char vsync_buf[4096];
        while (attempts < 200) {
            int64_t now = 0;
            if (aosp_stage_c_monotonic_ms(&now) != 0 || now >= deadline_ms) {
                timed_out = 1;
                break;
            }
            attempts++;
            int64_t rem = deadline_ms - now;
            disp_buf[0] = '\0';
            int disp_to = 0;
            int disp_st = runner(disp_args, (int)rem, disp_buf, sizeof(disp_buf), &disp_to);
            if (disp_to || aosp_stage_c_monotonic_ms(&now) != 0 || now > deadline_ms) {
                timed_out = 1;
                break;
            }
            if (disp_st == 0 && strstr(disp_buf, "activeMode=90.00 Hz") != NULL) {
                mode90 = 1;
                if (now >= deadline_ms) {
                    timed_out = 1;
                    break;
                }
                rem = deadline_ms - now;
                vsync_buf[0] = '\0';
                int vs_to = 0;
                int vs_st = runner(vsync_args, (int)rem, vsync_buf, sizeof(vsync_buf), &vs_to);
                if (vs_to || aosp_stage_c_monotonic_ms(&now) != 0 || now > deadline_ms) {
                    timed_out = 1;
                    break;
                }
                if (vs_st == 0 && strstr(vsync_buf, "displayPeriodNs: 11111111") != NULL) {
                    period_8333 = 0;
                    resync = 0;
                    break;
                }
                if (vs_st == 0 && strstr(vsync_buf, "displayPeriodNs: 8333333") != NULL) {
                    period_8333 = 1;
                    resync = 1;
                    break;
                }
            }
            if (aosp_stage_c_monotonic_ms(&now) != 0 || now >= deadline_ms) {
                timed_out = 1;
                break;
            }
            rem = deadline_ms - now;
            if (retry_ms > 0) {
                int sl = (retry_ms < rem) ? retry_ms : (int)rem;
                usleep((useconds_t)(sl * 1000));
            }
        }
    }
    if (out_attempts) *out_attempts = attempts;
    if (out_mode90) *out_mode90 = mode90;
    if (out_period_8333) *out_period_8333 = period_8333;
    if (out_timed_out) *out_timed_out = timed_out;
    return resync;
}

static int vive_stage_c_fix_bt_uart(
    const char* sys_tty0,
    const char* sys_tty1,
    const char* dev_tty0,
    const char* dev_tty1,
    const char* tmp_path) {
    char l0[256] = {0};
    char l1[256] = {0};
    ssize_t n0 = readlink(sys_tty0, l0, sizeof(l0) - 1);
    if (n0 <= 0) return -8;
    l0[n0] = '\0';
    if (strstr(l0, "998000.qcom,qup_uart") != NULL) {
        struct stat st0;
        if (stat(dev_tty0, &st0) != 0) return -1;
        if (!S_ISCHR(st0.st_mode)) return -2;
        if (minor(st0.st_rdev) != 0) return -9;
        return 0;
    }
    ssize_t n1 = readlink(sys_tty1, l1, sizeof(l1) - 1);
    if (n1 <= 0) return -8;
    l1[n1] = '\0';
    if (strstr(l1, "998000.qcom,qup_uart") == NULL) {
        return -8;
    }
    struct stat st0, st1;
    if (stat(dev_tty0, &st0) != 0 || stat(dev_tty1, &st1) != 0) return -1;
    if (!S_ISCHR(st0.st_mode) || !S_ISCHR(st1.st_mode)) return -2;
    if (major(st0.st_rdev) != major(st1.st_rdev)) return -3;
    if (minor(st0.st_rdev) == 1 && minor(st1.st_rdev) == 0) return 2;
    if (minor(st0.st_rdev) != 0 || minor(st1.st_rdev) != 1) return -9;
    if (rename(dev_tty0, tmp_path) != 0) return -4;
    if (rename(dev_tty1, dev_tty0) != 0) {
        int rb = rename(tmp_path, dev_tty0);
        return (rb == 0) ? -5 : -7;
    }
    if (rename(tmp_path, dev_tty1) != 0) {
        int rb1 = rename(dev_tty0, dev_tty1);
        int rb2 = (rb1 == 0) ? rename(tmp_path, dev_tty0) : -1;
        return (rb1 == 0 && rb2 == 0) ? -6 : -7;
    }
    return 1;
}

static int run_cmd(char* const args[]) {
    pid_t pid = fork();
    if (pid == 0) {
        execv(args[0], args);
        _exit(127);
    }
    int st = -1;
    if (pid > 0) (void)waitpid(pid, &st, 0);
    return st;
}

static void setup_cpuset_group(const char* name, const char* cpus) {
    char dir[128], p_cpus[160], p_mems[160], p_tasks[160], p_procs[160];
    snprintf(dir, sizeof(dir), "/dev/cpuset/%s", name);
    (void)mkdir(dir, 0755);
    (void)chown(dir, 1000, 1000);
    snprintf(p_cpus, sizeof(p_cpus), "%s/cpus", dir);
    snprintf(p_mems, sizeof(p_mems), "%s/mems", dir);
    snprintf(p_tasks, sizeof(p_tasks), "%s/tasks", dir);
    snprintf(p_procs, sizeof(p_procs), "%s/cgroup.procs", dir);
    (void)write_sysfs_str(p_cpus, cpus);
    (void)write_sysfs_str(p_mems, "0");
    (void)chown(p_tasks, 1000, 1000);
    (void)chmod(p_tasks, 0664);
    (void)chown(p_procs, 1000, 1000);
    (void)chmod(p_procs, 0664);
}

static void setup_stune_group(const char* name, const char* prefer_idle, const char* boost,
                              int* fails_out) {
    char dir[128], p_pi[160], p_boost[160], p_tasks[160], p_procs[160], kmsg[192];
    int fails = 0;
    snprintf(dir, sizeof(dir), "/dev/stune/%s", name);
    if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
        snprintf(kmsg, sizeof(kmsg), "<4>AOSP_STUNE_INIT: group=%s step=mkdir errno=%d\n", name, errno);
        log_kmsg(kmsg);
        fails++;
    }
    if (chown(dir, 1000, 1000) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<4>AOSP_STUNE_INIT: group=%s step=chown_dir errno=%d\n", name, errno);
        log_kmsg(kmsg);
        fails++;
    }
    if (chmod(dir, 0755) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<4>AOSP_STUNE_INIT: group=%s step=chmod_dir errno=%d\n", name, errno);
        log_kmsg(kmsg);
        fails++;
    }
    snprintf(p_pi, sizeof(p_pi), "%s/schedtune.prefer_idle", dir);
    snprintf(p_boost, sizeof(p_boost), "%s/schedtune.boost", dir);
    snprintf(p_tasks, sizeof(p_tasks), "%s/tasks", dir);
    snprintf(p_procs, sizeof(p_procs), "%s/cgroup.procs", dir);
    if (write_sysfs_str(p_pi, prefer_idle) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<4>AOSP_STUNE_INIT: group=%s step=prefer_idle errno=%d\n", name, errno);
        log_kmsg(kmsg);
        fails++;
    }
    if (write_sysfs_str(p_boost, boost) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<4>AOSP_STUNE_INIT: group=%s step=boost errno=%d\n", name, errno);
        log_kmsg(kmsg);
        fails++;
    }
    if (chown(p_tasks, 1000, 1000) != 0 || chmod(p_tasks, 0664) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<4>AOSP_STUNE_INIT: group=%s step=tasks_perm errno=%d\n", name, errno);
        log_kmsg(kmsg);
        fails++;
    }
    if (chown(p_procs, 1000, 1000) != 0 || chmod(p_procs, 0664) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<4>AOSP_STUNE_INIT: group=%s step=procs_perm errno=%d\n", name, errno);
        log_kmsg(kmsg);
        fails++;
    }
    if (fails_out) *fails_out += fails;
}

static int run_setup_stune(void) {
    int root_fails = 0;
    int group_fails = 0;
    char kmsg[192];

    if (chown("/dev/stune/tasks", 1000, 1000) != 0 || chmod("/dev/stune/tasks", 0664) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<4>AOSP_STUNE_INIT: group=root step=tasks_perm errno=%d\n", errno);
        log_kmsg(kmsg);
        root_fails++;
    }
    if (chown("/dev/stune/cgroup.procs", 1000, 1000) != 0 || chmod("/dev/stune/cgroup.procs", 0664) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<4>AOSP_STUNE_INIT: group=root step=procs_perm errno=%d\n", errno);
        log_kmsg(kmsg);
        root_fails++;
    }
    /* Kernel 4.19 caps BOOSTGROUPS_COUNT (~5-6 including root); stay strictly at root + 4 groups.
     * Keep prefer_idle=1 on top-app/foreground/rt with boost=0 to avoid Gold/Prime thermal spikes. */
    setup_stune_group("top-app", "1", "0", &group_fails);
    setup_stune_group("foreground", "1", "0", &group_fails);
    setup_stune_group("background", "0", "0", &group_fails);
    setup_stune_group("rt", "1", "0", &group_fails);

    snprintf(kmsg, sizeof(kmsg), "%sAOSP_STUNE_INIT: %s groups=4 root_fails=%d group_fails=%d\n",
             (root_fails == 0 && group_fails == 0) ? "<6>" : "<3>",
             (root_fails == 0 && group_fails == 0) ? "OK" : "PARTIAL",
             root_fails, group_fails);
    log_kmsg(kmsg);
    return 0;
}

static int has_exact_zram_algo(const char* list, const char* algo) {
    size_t alen = strlen(algo);
    const char* p = list;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '[' || *p == ']') p++;
        if (!*p) break;
        const char* start = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '[' && *p != ']') p++;
        if ((size_t)(p - start) == alen && strncmp(start, algo, alen) == 0) return 1;
    }
    return 0;
}

static void cleanup_failed_zram(long zram_id, int hot_added) {
    char sys_reset[96], id_str[24];
    snprintf(sys_reset, sizeof(sys_reset), "/sys/block/zram%ld/reset", zram_id);
    (void)write_sysfs_str(sys_reset, "1");
    if (hot_added && zram_id >= 1) {
        snprintf(id_str, sizeof(id_str), "%ld", zram_id);
        (void)write_sysfs_str("/sys/class/zram-control/hot_remove", id_str);
    }
}

static int run_setup_zram1(void) {
    char buf[1024];
    char kmsg[256];

    /* Hard guard: verify zram0 hosts the RO Stage-C image and never write to /sys/block/zram0. */
    if (read_file_buf("/sys/block/zram0/disksize", buf, sizeof(buf)) <= 0 || strtoll(buf, NULL, 10) <= 0) {
        log_kmsg("<3>AOSP_ZRAM1_INIT: FAIL step=verify_zram0_guard\n");
        return 0;
    }
    if (read_file_buf("/proc/swaps", buf, sizeof(buf)) > 0 && strstr(buf, "/dev/block/zram") != NULL) {
        log_kmsg("<6>AOSP_ZRAM1_INIT: SKIP already_active\n");
        return 0;
    }

    long zram_id = -1;
    int hot_added = 0;
    struct stat zst;
    if (stat("/sys/block/zram1", &zst) == 0) {
        zram_id = 1;
    } else {
        errno = 0;
        int rn = read_file_buf("/sys/class/zram-control/hot_add", buf, sizeof(buf));
        if (rn <= 0) {
            int err = (rn < 0 && errno != 0) ? errno : EIO;
            snprintf(kmsg, sizeof(kmsg), "<3>AOSP_ZRAM1_INIT: FAIL step=hot_add errno=%d\n", err);
            log_kmsg(kmsg);
            return 0;
        }
        char* end = NULL;
        errno = 0;
        long parsed = strtol(buf, &end, 10);
        if (errno != 0 || end == buf || (*end != '\0' && *end != '\n' && *end != ' ') ||
            parsed < 1 || parsed > 15) {
            snprintf(kmsg, sizeof(kmsg), "<3>AOSP_ZRAM1_INIT: FAIL step=bad_id raw=%.16s\n", buf);
            log_kmsg(kmsg);
            return 0;
        }
        zram_id = parsed;
        hot_added = 1;
    }

    char sys_disksize[96], sys_algo[96], sys_dev[96], dev_path[64];
    snprintf(sys_disksize, sizeof(sys_disksize), "/sys/block/zram%ld/disksize", zram_id);
    snprintf(sys_algo, sizeof(sys_algo), "/sys/block/zram%ld/comp_algorithm", zram_id);
    snprintf(sys_dev, sizeof(sys_dev), "/sys/class/block/zram%ld/dev", zram_id);
    snprintf(dev_path, sizeof(dev_path), "/dev/block/zram%ld", zram_id);

    if (read_file_buf(sys_disksize, buf, sizeof(buf)) <= 0 || strtoll(buf, NULL, 10) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<3>AOSP_ZRAM1_INIT: FAIL step=disksize_not_zero id=%ld\n", zram_id);
        log_kmsg(kmsg);
        return 0;
    }

    const char* algo_used = "default";
    if (read_file_buf(sys_algo, buf, sizeof(buf)) > 0 && has_exact_zram_algo(buf, "lz4")) {
        if (write_sysfs_str(sys_algo, "lz4") == 0) {
            algo_used = "lz4";
        } else {
            snprintf(kmsg, sizeof(kmsg), "<4>AOSP_ZRAM1_INIT: WARN step=comp_algorithm errno=%d\n", errno);
            log_kmsg(kmsg);
        }
    }

    /* 3072 MiB (3 * 1024 * 1024 * 1024 bytes) swap cap on 12 GiB SM8250. */
    if (write_sysfs_str(sys_disksize, "3221225472") != 0) {
        snprintf(kmsg, sizeof(kmsg), "<3>AOSP_ZRAM1_INIT: FAIL step=disksize id=%ld errno=%d\n", zram_id, errno);
        log_kmsg(kmsg);
        cleanup_failed_zram(zram_id, hot_added);
        return 0;
    }

    int created_node = 0;
    for (int i = 0; i < 20; i++) {
        if (stat(dev_path, &zst) == 0 && S_ISBLK(zst.st_mode)) break;
        usleep(100000);
    }
    if (stat(dev_path, &zst) != 0 || !S_ISBLK(zst.st_mode)) {
        unsigned int maj = 0, min = 0;
        if (read_file_buf(sys_dev, buf, sizeof(buf)) <= 0 || sscanf(buf, "%u:%u", &maj, &min) != 2) {
            snprintf(kmsg, sizeof(kmsg), "<3>AOSP_ZRAM1_INIT: FAIL step=read_dev id=%ld\n", zram_id);
            log_kmsg(kmsg);
            cleanup_failed_zram(zram_id, hot_added);
            return 0;
        }
        dev_t want_dev = makedev(maj, min);
        int mk_rc = mknod(dev_path, S_IFBLK | 0600, want_dev);
        if (mk_rc == 0) {
            created_node = 1;
        } else if (errno != EEXIST) {
            snprintf(kmsg, sizeof(kmsg), "<3>AOSP_ZRAM1_INIT: FAIL step=mknod id=%ld errno=%d\n", zram_id, errno);
            log_kmsg(kmsg);
            cleanup_failed_zram(zram_id, hot_added);
            return 0;
        }
        if (stat(dev_path, &zst) != 0 || !S_ISBLK(zst.st_mode) || zst.st_rdev != want_dev) {
            snprintf(kmsg, sizeof(kmsg), "<3>AOSP_ZRAM1_INIT: FAIL step=verify_blkdev id=%ld\n", zram_id);
            log_kmsg(kmsg);
            cleanup_failed_zram(zram_id, hot_added);
            return 0;
        }
        (void)chown(dev_path, 0, 0);
        (void)chmod(dev_path, 0600);
    }

    static const char kSwapCtx[] = "u:object_r:swap_block_device:s0";
    int xattr_rc = setxattr(dev_path, "security.selinux", kSwapCtx, sizeof(kSwapCtx), 0);

    char* const mkswap_args[] = { (char*)"/system/bin/mkswap", dev_path, NULL };
    int mk_st = run_cmd(mkswap_args);
    if (!WIFEXITED(mk_st) || WEXITSTATUS(mk_st) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<3>AOSP_ZRAM1_INIT: FAIL step=mkswap dev=%s status=%d\n", dev_path, mk_st);
        log_kmsg(kmsg);
        cleanup_failed_zram(zram_id, hot_added);
        return 0;
    }

#if defined(__linux__)
    if (swapon(dev_path, 0) != 0) {
        snprintf(kmsg, sizeof(kmsg), "<3>AOSP_ZRAM1_INIT: FAIL step=swapon dev=%s errno=%d\n", dev_path, errno);
        log_kmsg(kmsg);
        cleanup_failed_zram(zram_id, hot_added);
        return 0;
    }
#endif

    /* Match Qualcomm Kona ZRAM steady-state swappiness=100 (init.qcom.post_boot.sh) + page-cluster=0. */
    int sw_rc = write_sysfs_str("/proc/sys/vm/swappiness", "100");
    int pc_rc = write_sysfs_str("/proc/sys/vm/page-cluster", "0");
    char sw_actual[16] = "?";
    if (read_file_buf("/proc/sys/vm/swappiness", buf, sizeof(buf)) > 0) {
        size_t i = 0;
        while (buf[i] >= '0' && buf[i] <= '9' && i < sizeof(sw_actual) - 1) {
            sw_actual[i] = buf[i];
            i++;
        }
        if (i > 0) sw_actual[i] = '\0';
    }
    snprintf(kmsg, sizeof(kmsg),
             "<6>AOSP_ZRAM1_INIT: OK dev=%s size_mb=3072 algo=%s mknod=%d xattr=%d swappiness=%s(rc=%d) page_cluster_rc=%d\n",
             dev_path, algo_used, created_node, xattr_rc, sw_actual, sw_rc, pc_rc);
    log_kmsg(kmsg);
    return 0;
}

static void pin_proc_threads_big(const char* comm_match) {
    DIR* pd = opendir("/proc");
    if (!pd) return;
    cpu_set_t mask;
    CPU_ZERO(&mask);
    for (int c = 4; c <= 7; c++) CPU_SET(c, &mask);
    struct dirent* de;
    while ((de = readdir(pd)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char path[128], buf[64];
        snprintf(path, sizeof(path), "/proc/%s/comm", de->d_name);
        if (read_file_buf(path, buf, sizeof(buf)) <= 0) continue;
        if (strncmp(buf, comm_match, strlen(comm_match)) != 0) continue;
        char tdir[128];
        snprintf(tdir, sizeof(tdir), "/proc/%s/task", de->d_name);
        DIR* td = opendir(tdir);
        if (!td) continue;
        struct dirent* te;
        while ((te = readdir(td)) != NULL) {
            if (te->d_name[0] < '0' || te->d_name[0] > '9') continue;
            pid_t tid = (pid_t)atoi(te->d_name);
            (void)sched_setaffinity(tid, sizeof(mask), &mask);
        }
        closedir(td);
    }
    closedir(pd);
}

static void fill_default_gate_config(struct aosp_gate_config* cfg) {
    memset(cfg, 0, sizeof(*cfg));
    /* Leave boot_path, vbmeta_path, and expected_delivery NULL so active slot (_a/_b)
     * and universal delivery ("slot_installed", accepting legacy "slotb_installed" on _b)
     * resolve dynamically from ro.boot.slot_suffix. */
    cfg->boot_path = NULL;
    cfg->vbmeta_path = NULL;
    cfg->running_startup_rc_path = "/system/etc/init/hw/init.rc";
    cfg->expected_delivery = NULL;
    cfg->bootdevice_link_path = AOSP_BOOTDEVICE_LINK_PATH;
    cfg->bootdevice_target_path = AOSP_BOOTDEVICE_TARGET_PATH;
    cfg->trusted_pubkey = aosp_avb_trusted_pubkey;
    cfg->trusted_pubkey_len = sizeof(aosp_avb_trusted_pubkey);
    cfg->storage_polls = 6U;
    cfg->poll_interval_ms = 250U;
    cfg->worker_query_timeout_ms = 3000U;
    cfg->worker_mark_timeout_ms = 15000U;
}

int main(int argc, char** argv) {
    if (argc > 2 && strcmp(argv[1], "--bootctrl-worker") == 0) {
        return aosp_bootctrl_worker_main(AOSP_BOOTCTRL_SO_PATH, argv[2]);
    }

    if (argc > 1 && strcmp(argv[1], "--bootctl-query") == 0) {
        struct aosp_gate_ops ops;
        aosp_init_linux_gate_ops(&ops, argv[0]);
        struct aosp_cmd_result res;
        if (ops.run_worker(ops.ctx, "query", 3000U, 1, &res) != 0) {
            fprintf(stderr, "bootctrl_worker_exec_failed\n");
            return 20;
        }
        if (res.stdout_buf[0] != '\0') fputs(res.stdout_buf, stdout);
        if (res.stderr_buf[0] != '\0') fputs(res.stderr_buf, stderr);
        if (res.timed_out) return 22;
        return res.exit_code;
    }

    if (argc > 1 && strcmp(argv[1], "--mark-boot-successful") == 0) {
        if (argc < 3 || strcmp(argv[2], "--confirm-installed-boot") != 0) {
            const char* err =
                "AOSP_BOOT_SUCCESS_GATE: REFUSED missing --confirm-installed-boot\n";
            fprintf(stderr, "%s", err);
            log_kmsg("<4>AOSP_BOOT_SUCCESS_GATE: REFUSED missing --confirm-installed-boot\n");
            return 2;
        }
        struct aosp_cmd_result sres;
        if (aosp_exec_mark_supervisor(argv[0], 30000U, &sres) != 0) {
            const char* detail = "mark_supervisor_exec_failed";
            log_kmsg("<6>AOSP_BOOT_SUCCESS_GATE: mode=mark status=20 detail=mark_supervisor_exec_failed\n");
            printf("status=20 detail=%s\n", detail);
            return AOSP_GATE_WORKER_ERROR;
        }
        if (sres.timed_out) {
            const char* detail = "indeterminate_mark_timeout_worker_left_running";
            log_kmsg("<6>AOSP_BOOT_SUCCESS_GATE: mode=mark status=22 detail=indeterminate_mark_timeout_worker_left_running\n");
            printf("status=22 detail=%s\n", detail);
            return AOSP_GATE_INDETERMINATE_TIMEOUT;
        }
        if (sres.stdout_buf[0] != '\0') fputs(sres.stdout_buf, stdout);
        if (sres.stderr_buf[0] != '\0') fputs(sres.stderr_buf, stderr);
        return sres.exit_code;
    }

    if (argc > 1 &&
        (strcmp(argv[1], "--check-boot-health") == 0 ||
         strcmp(argv[1], "--mark-boot-successful-worker") == 0)) {
        int dry_run = (strcmp(argv[1], "--check-boot-health") == 0);
        if (!dry_run) {
            if (argc < 3 || strcmp(argv[2], "--confirm-installed-boot") != 0) {
                const char* err =
                    "AOSP_BOOT_SUCCESS_GATE: REFUSED missing --confirm-installed-boot\n";
                fprintf(stderr, "%s", err);
                log_kmsg("<4>AOSP_BOOT_SUCCESS_GATE: REFUSED missing --confirm-installed-boot\n");
                return 2;
            }
            const char* ld = getenv("LD_LIBRARY_PATH");
            if (!ld || strcmp(ld, AOSP_BOOTCTRL_LD_PATH_VALUE) != 0) {
                fprintf(stderr, "worker_missing_clean_ld_library_path\n");
                log_kmsg("<4>AOSP_BOOT_SUCCESS_GATE: REFUSED worker_missing_clean_ld_library_path\n");
                return 64;
            }
        }
        struct aosp_gate_ops ops;
        aosp_init_linux_gate_ops(&ops, argv[0]);
        struct aosp_gate_config cfg;
        fill_default_gate_config(&cfg);

        char detail[256] = {0};
        enum aosp_gate_status st =
            aosp_run_mark_boot_successful(&ops, &cfg, dry_run, detail, sizeof(detail));
        char kmsg[384];
        snprintf(kmsg, sizeof(kmsg),
                 "<6>AOSP_BOOT_SUCCESS_GATE: mode=%s status=%d detail=%s\n",
                 dry_run ? "check" : "mark", (int)st, detail);
        log_kmsg(kmsg);
        printf("status=%d detail=%s\n", (int)st, detail);
        if (st == AOSP_GATE_MARKED_SUCCESSFUL || st == AOSP_GATE_ALREADY_MARKED ||
            st == AOSP_GATE_DRYRUN_READY) {
            return 0;
        }
        return (int)st;
    }

    if (argc > 1 && strcmp(argv[1], "--setup-stune") == 0) {
        return run_setup_stune();
    }

    if (argc > 1 && strcmp(argv[1], "--setup-zram1") == 0) {
        return run_setup_zram1();
    }

    if (argc > 1 && strcmp(argv[1], "--mode90") == 0) {
        /* Stage C (.965): omit legacy SurfaceFlinger 1035 backdoor (avoids 80 Hz HW-vsync cap);
         * DisplayManager owns 90 Hz mode selection and --postboot verifies 11111111 ns cadence. */
        pin_proc_threads_big("surfaceflinger");
        pin_proc_threads_big("compositor");
        log_kmsg("<6>AOSP_MODE90_SYNC: skipped_1035 (pinned big cores)\n");
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "--fix-bt-uart") == 0) {
        usleep(200000);
        int bt_fix = vive_stage_c_fix_bt_uart(
            "/sys/class/tty/ttyHS0", "/sys/class/tty/ttyHS1",
            "/dev/ttyHS0", "/dev/ttyHS1", "/dev/.vive_ttyHS_swap");
        static const char kHciCtx[] = "u:object_r:hci_attach_dev:s0";
        int ch_rc = -1, cm_rc = -1, xa_rc = -1;
        if (bt_fix >= 0) {
            ch_rc = chown("/dev/ttyHS0", 1002, 3002);
            cm_rc = chmod("/dev/ttyHS0", 0660);
            xa_rc = setxattr("/dev/ttyHS0", "security.selinux", kHciCtx, sizeof(kHciCtx), 0);
        }
        char rmsg[128];
        snprintf(rmsg, sizeof(rmsg), "<6>AOSP_BT_UART_RECHECK: rc=%d chown=%d chmod=%d xattr=%d\n",
                 bt_fix, ch_rc, cm_rc, xa_rc);
        log_kmsg(rmsg);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "--boot-dsps") == 0) {
        /* Allow qrtr-ns and pd-mapper to register servloc before booting SLPI/ADSP/CDSP */
        usleep(300000);
        int slpi_rc = write_sysfs_str("/sys/kernel/boot_slpi/boot", "1");
        int adsp_rc = write_sysfs_str("/sys/kernel/boot_adsp/boot", "1");
        int cdsp_rc = write_sysfs_str("/sys/kernel/boot_cdsp/boot", "1");
        int lpass_wait_ms = -1;
        int lpi_rc = -1;
        int aud2_rc = -1;
        int stage2_rc = aosp_stage_c_audio_stage2(
            "/sys/bus/platform/drivers/audio-ref-clk/soc:qcom,msm-audio-apr:qcom,q6core-audio:vote_lpass_core_hw",
            "/sys/bus/platform/drivers/audio-ref-clk/soc:qcom,msm-audio-apr:qcom,q6core-audio:vote_lpass_audio_hw",
            250,
            20000,
            run_cmd,
            &lpass_wait_ms,
            &lpi_rc,
            &aud2_rc);
        char msg[224];
        snprintf(msg, sizeof(msg),
                 "%sVIVE_BOOT_DSPS: slpi=%d adsp=%d cdsp=%d lpass_wait_ms=%d lpi=%d aud2=%d rc=%d\n",
                 (stage2_rc == 0) ? "<6>" : "<3>",
                 slpi_rc, adsp_rc, cdsp_rc, lpass_wait_ms, lpi_rc, aud2_rc, stage2_rc);
        log_kmsg(msg);
        return stage2_rc;
    }

    if (argc > 1 && strcmp(argv[1], "--postboot") == 0) {
        /* Auto-disarm the 120s boot-only watchdog immediately on sys.boot_completed=1 */
        int wd_disarmed_pid = -1;
        char wdbuf[32];
        if (read_file_buf("/dev/.aosp_wd_pid", wdbuf, sizeof(wdbuf)) > 0) {
            long wpid = strtol(wdbuf, NULL, 10);
            if (wpid > 1 && wpid < 4194304) {
                if (kill((pid_t)wpid, SIGKILL) == 0 || errno == ESRCH) {
                    (void)unlink("/dev/.aosp_wd_pid");
                    wd_disarmed_pid = (int)wpid;
                    char wmsg[96];
                    snprintf(wmsg, sizeof(wmsg), "<6>AOSP_BOOT_WD_DISARMED: pid=%d\n", wd_disarmed_pid);
                    log_kmsg(wmsg);
                }
            }
        }

        /* Stage C (.965): only write MIPI vflip=1 on confirmed legacy DT; skip on native DT vflip
         * AND fail safe (skip) on unreadable/unknown DT errors so we never double-flip. */
        int vf_err = 0;
        enum aosp_vflip_decision vf_dec = aosp_stage_c_decide_vflip(
            "/sys/firmware/devicetree/base/soc/qcom,mdss_mdp@ae00000/qcom,mdss_dsi_jdi_4k_13dsc",
            "/sys/firmware/devicetree/base/soc/qcom,mdss_mdp@ae00000/qcom,mdss_dsi_jdi_4k_13dsc/qcom,mdss-dsi-panel-orientation",
            &vf_err);
        int vf_rc = (int)vf_dec;
        if (vf_dec == VIVE_VFLIP_WRITE_LEGACY) {
            vf_rc = write_sysfs_str("/sys/devices/virtual/drm/dsi-display-primary/vflip", "1");
        } else if (vf_dec == VIVE_VFLIP_SKIP_ERROR) {
            char vmsg[128];
            snprintf(vmsg, sizeof(vmsg), "<4>AOSP_POSTBOOT: vflip skipped due to DT read error errno=%d\n", vf_err);
            log_kmsg(vmsg);
        }
        int lpm_rc = write_sysfs_str("/sys/module/lpm_levels/parameters/sleep_disabled", "0");

        /* Lock 90 Hz via DisplayManager + SurfaceFlinger, pin XR threads to Gold/Prime cores,
         * pre-grant Camera2 perms + skip first-run location prompt, and auto-enable Wi-Fi 6E */
        char* const disp_args[] = { (char*)"/system/bin/cmd", (char*)"display",
                                    (char*)"set-user-preferred-display-mode",
                                    (char*)"3840", (char*)"1920", (char*)"90", NULL };
        int d_rc = run_cmd(disp_args);
        /* Stage C (.965): omit SurfaceFlinger 1035 backdoor so DisplayManager manages 90 Hz HW VSync cleanly. */
        int sf_rc = 2;
        char* const peak_args[] = { (char*)"/system/bin/settings", (char*)"put",
                                    (char*)"system", (char*)"peak_refresh_rate", (char*)"90.0", NULL };
        char* const min_args[] = { (char*)"/system/bin/settings", (char*)"put",
                                   (char*)"system", (char*)"min_refresh_rate", (char*)"90.0", NULL };
        (void)run_cmd(peak_args);
        (void)run_cmd(min_args);
        pin_proc_threads_big("surfaceflinger");
        pin_proc_threads_big("compositor");
        pin_proc_threads_big("ndroid.systemui");
        char* const cam_perm[] = { (char*)"/system/bin/pm", (char*)"grant",
                                   (char*)"com.android.camera2",
                                   (char*)"android.permission.CAMERA", NULL };
        char* const mic_perm[] = { (char*)"/system/bin/pm", (char*)"grant",
                                   (char*)"com.android.camera2",
                                   (char*)"android.permission.RECORD_AUDIO", NULL };
        char* const loc1_perm[] = { (char*)"/system/bin/pm", (char*)"grant",
                                    (char*)"com.android.camera2",
                                    (char*)"android.permission.ACCESS_FINE_LOCATION", NULL };
        char* const loc2_perm[] = { (char*)"/system/bin/pm", (char*)"grant",
                                    (char*)"com.android.camera2",
                                    (char*)"android.permission.ACCESS_COARSE_LOCATION", NULL };
        int c_rc = run_cmd(cam_perm);
        int m_rc = run_cmd(mic_perm);
        (void)run_cmd(loc1_perm);
        (void)run_cmd(loc2_perm);

        /* Pre-seed Camera2 shared_prefs to skip "Remember photo locations?" first-run prompt */
        struct stat cst;
        if (stat("/data/data/com.android.camera2", &cst) == 0) {
            char sctx[128] = {0};
            ssize_t clen = getxattr("/data/data/com.android.camera2", "security.selinux", sctx, sizeof(sctx) - 1);
            (void)mkdir("/data/data/com.android.camera2/shared_prefs", 0771);
            (void)chown("/data/data/com.android.camera2/shared_prefs", cst.st_uid, cst.st_gid);
            if (clen > 0) (void)setxattr("/data/data/com.android.camera2/shared_prefs", "security.selinux", sctx, (size_t)clen, 0);
            const char* pref_path = "/data/data/com.android.camera2/shared_prefs/com.android.camera2_preferences.xml";
            struct stat pst;
            if (stat(pref_path, &pst) != 0) {
                int pfd = open(pref_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0660);
                if (pfd >= 0) {
                    static const char kCamPref[] =
                        "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
                        "<map>\n"
                        "    <string name=\"pref_upgrade_version\">7</string>\n"
                        "    <string name=\"pref_camera_recordlocation_key\">0</string>\n"
                        "    <string name=\"pref_camera_picturesize_back_key\">2048x1536</string>\n"
                        "</map>\n";
                    (void)write(pfd, kCamPref, sizeof(kCamPref) - 1);
                    (void)fchown(pfd, cst.st_uid, cst.st_gid);
                    (void)fchmod(pfd, 0660);
                    if (clen > 0) (void)fsetxattr(pfd, "security.selinux", sctx, (size_t)clen, 0);
                    close(pfd);
                }
            }
        }

        /* Ensure SystemUI sound effects are enabled and STREAM_SYSTEM/RING are at audible level (7/7) */
        char* const sfx_on[] = { (char*)"/system/bin/settings", (char*)"put",
                                 (char*)"system", (char*)"sound_effects_enabled", (char*)"1", NULL };
        char* const vol_sys[] = { (char*)"/system/bin/cmd", (char*)"media_session", (char*)"volume",
                                  (char*)"--stream", (char*)"1", (char*)"--set", (char*)"7", NULL };
        char* const vol_ring[] = { (char*)"/system/bin/cmd", (char*)"media_session", (char*)"volume",
                                   (char*)"--stream", (char*)"2", (char*)"--set", (char*)"7", NULL };
        (void)run_cmd(sfx_on);
        (void)run_cmd(vol_sys);
        (void)run_cmd(vol_ring);

        /* One-time idempotent fresh-userdata first-boot seed: direct hand rays (input_pointer=2),
         * provisioned setup state, and adb_enabled=1 (so AdbDebuggingManager binds /dev/socket/adbd
         * and pops up the native "Allow USB debugging?" dialog for any new host) without overriding
         * any later user settings on subsequent reboots. */
        int fb_seed = 0;
        static const char kFirstBootSeedMarker[] = "/data/.aosp_xr_firstboot_seeded_v1";
        if (access(kFirstBootSeedMarker, F_OK) != 0) {
            char* const ptr_args[] = { (char*)"/system/bin/settings", (char*)"put",
                                       (char*)"system", (char*)"input_pointer", (char*)"2", NULL };
            char* const prov_args[] = { (char*)"/system/bin/settings", (char*)"put",
                                        (char*)"global", (char*)"device_provisioned", (char*)"1", NULL };
            char* const setup_args[] = { (char*)"/system/bin/settings", (char*)"put",
                                         (char*)"secure", (char*)"user_setup_complete", (char*)"1", NULL };
            char* const dev_args[] = { (char*)"/system/bin/settings", (char*)"put",
                                       (char*)"global", (char*)"development_settings_enabled", (char*)"1", NULL };
            char* const adb_args[] = { (char*)"/system/bin/settings", (char*)"put",
                                       (char*)"global", (char*)"adb_enabled", (char*)"1", NULL };
            int p_rc = run_cmd(ptr_args);
            int g_rc = run_cmd(prov_args);
            int u_rc = run_cmd(setup_args);
            int dev_rc = run_cmd(dev_args);
            int adb_rc = run_cmd(adb_args);
            if (p_rc == 0 && g_rc == 0 && u_rc == 0 && dev_rc == 0 && adb_rc == 0) {
                int mfd = open(kFirstBootSeedMarker, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
                if (mfd >= 0) {
                    (void)write(mfd, "1\n", 2);
                    close(mfd);
                }
                fb_seed = 1;
            } else {
                fb_seed = -1;
            }
        }

        /* Auto-enable Wi-Fi 6E so networks scan automatically on cold boot */
        char* const wifi_on[] = { (char*)"/system/bin/cmd", (char*)"wifi",
                                  (char*)"set-wifi-enabled", (char*)"enabled", NULL };
        int w_rc = run_cmd(wifi_on);
        int vs_att = 0, vs_m90 = 0, vs_8333 = 0, vs_to = 0;
        int vs_resync = aosp_stage_c_check_vsync_resync(
            4000, 100, aosp_stage_c_run_cmd_bounded,
            &vs_att, &vs_m90, &vs_8333, &vs_to);
        char msg[280];
        snprintf(msg, sizeof(msg),
                 "<6>AOSP_POSTBOOT: disp=%d sf=%d cam_perm=%d mic_perm=%d wifi=%d vflip=%d lpm=%d fb_seed=%d wd_disarm=%d vsync_resync=%d att=%d m90=%d p8333=%d to=%d\n",
                 d_rc, sf_rc, c_rc, m_rc, w_rc, vf_rc, lpm_rc, fb_seed, wd_disarmed_pid,
                 vs_resync, vs_att, vs_m90, vs_8333, vs_to);
        log_kmsg(msg);
        if (vs_resync == 1) {
            char* const req_args[] = {
                (char*)"/system/bin/setprop",
                (char*)"debug.aosp.vsync_resync_req",
                (char*)"1", NULL
            };
            int req_to = 0;
            (void)aosp_stage_c_run_cmd_bounded(req_args, 1000, NULL, 0, &req_to);
        }
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "--gpu-bench") == 0) {
        /* Opt-in benchmark profile ONLY: lock Adreno 650 to 587 MHz for A/B thermal measurements */
        int g1 = write_sysfs_str("/sys/class/kgsl/kgsl-3d0/min_pwrlevel", "0");
        int g2 = write_sysfs_str("/sys/class/kgsl/kgsl-3d0/max_pwrlevel", "0");
        int g3 = write_sysfs_str("/sys/class/kgsl/kgsl-3d0/devfreq/min_freq", "587000000");
        int g4 = write_sysfs_str("/sys/class/kgsl/kgsl-3d0/devfreq/max_freq", "587000000");
        (void)write_sysfs_str("/sys/class/devfreq/soc:qcom,gpubw/governor", "performance");
        (void)write_sysfs_str("/sys/class/devfreq/soc:qcom,gpubw/min_freq", "7980");
        char msg[128];
        snprintf(msg, sizeof(msg), "<6>VIVE_GPU_BENCH: locked587=%d/%d/%d/%d\n", g1, g2, g3, g4);
        log_kmsg(msg);
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "--wifi-init") == 0) {
        int r1 = write_sysfs_str("/sys/devices/platform/soc/b0000000.qcom,cnss-qca6390/fs_ready", "1");
        usleep(1200000);
        char* const mod_args[] = { (char*)"/vendor/bin/modprobe", (char*)"-d",
                                   (char*)"/vendor/lib/modules", (char*)"qca_cld3_qca6490", NULL };
        int r2 = run_cmd(mod_args);
        if (r2 != 0) {
            char* const ins_args[] = { (char*)"/system/bin/insmod",
                                       (char*)"/vendor/lib/modules/qca_cld3_qca6490.ko", NULL };
            r2 = run_cmd(ins_args);
        }
        char msg[128];
        snprintf(msg, sizeof(msg), "<6>VIVE_WIFI_INIT: fs_ready=%d qca6490_rc=%d\n", r1, r2);
        log_kmsg(msg);
        return 0;
    }

    /* Safely create /dev/block/bootdevice symlink only when absent; never replace unexpected paths. */
    {
        enum aosp_symlink_result sym_rc = aosp_ensure_bootdevice_symlink(
            AOSP_BOOTDEVICE_LINK_PATH, AOSP_BOOTDEVICE_TARGET_PATH);
        char smsg[160];
        snprintf(smsg, sizeof(smsg),
                 "%sAOSP_BOOTDEV_SYMLINK: rc=%d link=%s target=%s\n",
                 (sym_rc < 0) ? "<3>" : "<6>", (int)sym_rc, AOSP_BOOTDEVICE_LINK_PATH,
                 AOSP_BOOTDEVICE_TARGET_PATH);
        log_kmsg(smsg);
    }

    /* Configure SM8250 cpusets (0-3 LITTLE, 4-6 Gold, 7 Prime) so XR UI never lands on LITTLE cores */
    setup_cpuset_group("top-app", "0-7");
    setup_cpuset_group("foreground", "0-6");
    setup_cpuset_group("background", "0-2");
    setup_cpuset_group("system-background", "0-3");
    setup_cpuset_group("restricted", "0-3");
    setup_cpuset_group("camera-daemon", "0-6");

    /* Allow system:wakelock (sscrpcd) to acquire FastRPC wake locks */
    (void)chown("/sys/power/wake_lock", 1000, 3010);
    (void)chmod("/sys/power/wake_lock", 0660);
    (void)chown("/sys/power/wake_unlock", 1000, 3010);
    (void)chmod("/sys/power/wake_unlock", 0660);

    /* Stage C (.965): without a DT hsuart0 alias, a8c000 probes as ttyHS0 and QCA6490 BT UART
     * (998000.qcom,qup_uart) probes as ttyHS1 while android.hardware.bluetooth@1.0-impl-qti.so
     * opens /dev/ttyHS0. Deterministically swap nodes once before vendor.bluetooth-1-0-qti starts. */
    {
        int bt_fix = vive_stage_c_fix_bt_uart(
            "/sys/class/tty/ttyHS0", "/sys/class/tty/ttyHS1",
            "/dev/ttyHS0", "/dev/ttyHS1", "/dev/.vive_ttyHS_swap");
        static const char kHciCtx[] = "u:object_r:hci_attach_dev:s0";
        int ch_rc = -1, cm_rc = -1, xa_rc = -1, ver_ok = 0, prop_rc = -1;
        if (bt_fix >= 0) {
            ch_rc = chown("/dev/ttyHS0", 1002, 3002);
            cm_rc = chmod("/dev/ttyHS0", 0660);
            xa_rc = setxattr("/dev/ttyHS0", "security.selinux", kHciCtx, sizeof(kHciCtx), 0);
            struct stat vst;
            char xbuf[96] = {0};
            ssize_t gx = getxattr("/dev/ttyHS0", "security.selinux", xbuf, sizeof(xbuf) - 1);
            if (ch_rc == 0 && cm_rc == 0 && xa_rc == 0 &&
                stat("/dev/ttyHS0", &vst) == 0 && S_ISCHR(vst.st_mode) &&
                vst.st_uid == 1002 && vst.st_gid == 3002 && (vst.st_mode & 0777) == 0660 &&
                gx > 0 && strncmp(xbuf, kHciCtx, sizeof(kHciCtx) - 1) == 0 &&
                xbuf[sizeof(kHciCtx) - 1] == '\0') {
                ver_ok = 1;
                char* const bt_args[] = {
                    (char*)"/system/bin/setprop",
                    (char*)"debug.vive.bt_uart_ready",
                    (char*)"1", NULL
                };
                int bt_to = 0;
                prop_rc = aosp_stage_c_run_cmd_bounded(bt_args, 1000, NULL, 0, &bt_to);
            }
        }
        char bmsg[160];
        snprintf(bmsg, sizeof(bmsg),
                 "%sVIVE_BT_UART_FIX: rc=%d chown=%d chmod=%d xattr=%d ver=%d prop=%d\n",
                 (ver_ok && prop_rc == 0) ? "<6>" : "<3>",
                 bt_fix, ch_rc, cm_rc, xa_rc, ver_ok, prop_rc);
        log_kmsg(bmsg);
    }
    /* Stage C: bind-mount unit-specific factory UCS148C1 proximity calibration JSON read-only
     * over /vendor/etc/sensors/config/sxr2130_ucs148c1_0.json before SLPI/sscrpcd start. */
    {
        static const char kProxSrc[] = "/mnt/vendor/mfg/sxr2130_ucs148c1_0.json";
        static const char kProxDst[] = "/vendor/etc/sensors/config/sxr2130_ucs148c1_0.json";
        char pbuf[8192];
        int p_ok = 0, p_err = 0;
        const char* p_step = "open";
        int pfd = open(kProxSrc, O_RDONLY | O_CLOEXEC);
        if (pfd < 0) {
            p_err = errno;
        } else {
            ssize_t pn = read(pfd, pbuf, sizeof(pbuf) - 1);
            p_err = errno;
            close(pfd);
            if (pn > 0) {
                pbuf[pn] = '\0';
                if (strstr(pbuf, "\"ucs148c1_0\"") == NULL) {
                    p_step = "validate";
                    p_err = EINVAL;
                } else if (mount(kProxSrc, kProxDst, NULL, MS_BIND, NULL) != 0) {
                    p_step = "bind";
                    p_err = errno;
                } else if (mount(NULL, kProxDst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL) != 0) {
                    p_step = "remount_ro";
                    p_err = errno;
                } else {
                    p_ok = 1;
                    p_step = "ok";
                    p_err = 0;
                }
            } else {
                p_step = "read";
            }
        }
        char pmsg[160];
        snprintf(pmsg, sizeof(pmsg), "%sVIVE_OPTICS_PROX_%s: step=%s errno=%d\n",
                 p_ok ? "<6>" : "<4>", p_ok ? "OK" : "FAIL", p_step, p_err);
        log_kmsg(pmsg);
    }
    (void)chown("/sys/class/rfkill/rfkill0/state", 1002, 3002);
    (void)chmod("/sys/class/rfkill/rfkill0/state", 0660);
    (void)chown("/sys/class/rfkill/rfkill0/type", 1002, 3002);
    (void)chmod("/sys/class/rfkill/rfkill0/type", 0440);

    /* Dynamic power-managed Adreno 650 GPU scaling (305..587 MHz on demand; rails NOT forced on).
     * On HTC's SM8250 KGSL driver, pwrlevel 0 = 587 MHz (highest) and 5 = 305 MHz (lowest),
     * AND max_pwrlevel controls the CEILING clock index (0 = 587 MHz) while min_pwrlevel controls
     * the FLOOR clock index (5 = 305 MHz). Writing max_pwrlevel=5 clamped GPU to 305 MHz! */
    int g1 = write_sysfs_str("/sys/class/kgsl/kgsl-3d0/devfreq/governor", "msm-adreno-tz");
    int g2 = write_sysfs_str("/sys/class/kgsl/kgsl-3d0/max_pwrlevel", "0");
    int g3 = write_sysfs_str("/sys/class/kgsl/kgsl-3d0/min_pwrlevel", "5");
    int g4 = write_sysfs_str("/sys/class/kgsl/kgsl-3d0/devfreq/max_freq", "587000000");
    (void)write_sysfs_str("/sys/class/kgsl/kgsl-3d0/devfreq/min_freq", "305000000");
    (void)write_sysfs_str("/sys/class/devfreq/soc:qcom,gpubw/governor", "bw_hwmon");
    (void)write_sysfs_str("/sys/class/kgsl/kgsl-3d0/force_bus_on", "0");
    (void)write_sysfs_str("/sys/class/kgsl/kgsl-3d0/force_clk_on", "0");
    (void)write_sysfs_str("/sys/class/kgsl/kgsl-3d0/force_rail_on", "0");

    /* Seed device-specific keylayout for VIVE XR Elite qpnp_pon physical power button (KEY_MENU 139 -> POWER)
     * Installed atomically (write temp + fsync + fchown/fchmod/fsetxattr + checked close + rename + dir fsync)
     * before zygote/InputReader starts; every error is explicitly logged (never silently ignored). */
    {
        static const char kSysDataCtx[] = "u:object_r:system_data_file:s0";
        static const char kQpnpKl[] =
            "# HTC VIVE XR Elite qpnp_pon (verified via live getevent capture)\n"
            "key 114   VOLUME_DOWN\n"
            "key 139   POWER\n";
        static const char kKlDir1[] = "/data/system";
        static const char kKlDir2[] = "/data/system/devices";
        static const char kKlDir3[] = "/data/system/devices/keylayout";
        static const char kKlTmp[]  = "/data/system/devices/keylayout/qpnp_pon.kl.tmp";
        static const char kKlDst[]  = "/data/system/devices/keylayout/qpnp_pon.kl";
        int kl_ok = 1;
        const char *kl_step = "ok";
        int kl_err = 0;

        if (mkdir(kKlDir1, 0775) != 0 && errno != EEXIST) { kl_ok = 0; kl_step = "mkdir_system"; kl_err = errno; }
        if (kl_ok && mkdir(kKlDir2, 0755) != 0 && errno != EEXIST) { kl_ok = 0; kl_step = "mkdir_devices"; kl_err = errno; }
        if (kl_ok && chown(kKlDir2, 1000, 1000) != 0) { kl_ok = 0; kl_step = "chown_devices"; kl_err = errno; }
        if (kl_ok && chmod(kKlDir2, 0755) != 0) { kl_ok = 0; kl_step = "chmod_devices"; kl_err = errno; }
        if (kl_ok && setxattr(kKlDir2, "security.selinux", kSysDataCtx, sizeof(kSysDataCtx), 0) != 0) { kl_ok = 0; kl_step = "xattr_devices"; kl_err = errno; }
        if (kl_ok && mkdir(kKlDir3, 0755) != 0 && errno != EEXIST) { kl_ok = 0; kl_step = "mkdir_keylayout"; kl_err = errno; }
        if (kl_ok && chown(kKlDir3, 1000, 1000) != 0) { kl_ok = 0; kl_step = "chown_keylayout"; kl_err = errno; }
        if (kl_ok && chmod(kKlDir3, 0755) != 0) { kl_ok = 0; kl_step = "chmod_keylayout"; kl_err = errno; }
        if (kl_ok && setxattr(kKlDir3, "security.selinux", kSysDataCtx, sizeof(kSysDataCtx), 0) != 0) { kl_ok = 0; kl_step = "xattr_keylayout"; kl_err = errno; }

        if (kl_ok) {
            int kfd = open(kKlTmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
            if (kfd < 0) {
                kl_ok = 0; kl_step = "open_tmp"; kl_err = errno;
            } else {
                const size_t want = sizeof(kQpnpKl) - 1;
                size_t off = 0;
                while (off < want) {
                    ssize_t w = write(kfd, kQpnpKl + off, want - off);
                    if (w <= 0) {
                        if (w < 0 && errno == EINTR) continue;
                        kl_ok = 0; kl_step = "write_tmp"; kl_err = (w < 0) ? errno : EIO;
                        break;
                    }
                    off += (size_t)w;
                }
                if (kl_ok && fchown(kfd, 1000, 1000) != 0) { kl_ok = 0; kl_step = "fchown_tmp"; kl_err = errno; }
                if (kl_ok && fchmod(kfd, 0644) != 0) { kl_ok = 0; kl_step = "fchmod_tmp"; kl_err = errno; }
                if (kl_ok && fsetxattr(kfd, "security.selinux", kSysDataCtx, sizeof(kSysDataCtx), 0) != 0) { kl_ok = 0; kl_step = "fxattr_tmp"; kl_err = errno; }
                if (kl_ok && fsync(kfd) != 0) { kl_ok = 0; kl_step = "fsync_tmp"; kl_err = errno; }
                if (close(kfd) != 0 && kl_ok) { kl_ok = 0; kl_step = "close_tmp"; kl_err = errno; }
                if (kl_ok) {
                    if (rename(kKlTmp, kKlDst) != 0) {
                        kl_ok = 0; kl_step = "rename_kl"; kl_err = errno;
                        (void)unlink(kKlTmp);
                    } else {
                        int dfd = open(kKlDir3, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                        if (dfd >= 0) {
                            (void)fsync(dfd);
                            close(dfd);
                        }
                    }
                } else {
                    (void)unlink(kKlTmp);
                }
            }
        }
        {
            char kl_msg[192];
            if (kl_ok) {
                snprintf(kl_msg, sizeof(kl_msg), "vive_optics_init: VIVE_OPTICS_KEYLAYOUT_OK path=%s\n", kKlDst);
            } else {
                snprintf(kl_msg, sizeof(kl_msg), "vive_optics_init: VIVE_OPTICS_KEYLAYOUT_FAIL step=%s errno=%d\n", kl_step, kl_err);
            }
            log_kmsg(kl_msg);
        }
    }

    /* Seed factory WSA speaker calibration /mnt/vendor/mfg/audio.cal -> /data/vendor/audio/audio.cal (idempotent) */
    {
        struct stat ast;
        if (stat("/data/vendor/audio/audio.cal", &ast) != 0) {
            char cal_buf[256];
            int cn = read_file_buf("/mnt/vendor/mfg/audio.cal", cal_buf, sizeof(cal_buf));
            if (cn > 0) {
                (void)mkdir("/data/vendor/audio", 0770);
                (void)chown("/data/vendor/audio", 1041, 1005);
                int afd = open("/data/vendor/audio/audio.cal", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
                if (afd >= 0) {
                    (void)write(afd, cal_buf, (size_t)cn);
                    (void)fchown(afd, 1041, 1005);
                    (void)fchmod(afd, 0640);
                    static const char kAudCtx[] = "u:object_r:vendor_audio_data_file:s0";
                    (void)fsetxattr(afd, "security.selinux", kAudCtx, sizeof(kAudCtx), 0);
                    close(afd);
                }
            }
        }
    }

    /* Stage C Phase 1: load Q6/APR/audio-ref-clk (wcd9xxx) modules before ADSP boot;
     * defer audio_pinctrl_lpi/wcd + Bolero/SoundWire/machine modules until vote_lpass_*_hw bind. */
    char* const aud_args[] = {
        (char*)"/vendor/bin/modprobe", (char*)"-a", (char*)"-d", (char*)"/vendor/lib/modules",
        (char*)"audio_q6_pdr", (char*)"audio_q6_notifier", (char*)"audio_snd_event",
        (char*)"audio_apr", (char*)"audio_adsp_loader", (char*)"audio_q6",
        (char*)"audio_native", (char*)"audio_usf", (char*)"audio_swr",
        (char*)"audio_platform", (char*)"audio_hdmi", (char*)"audio_stub",
        (char*)"audio_wcd_core", (char*)"audio_mbhc", (char*)"audio_wcd9xxx",
        NULL
    };
    int aud_rc = run_cmd(aud_args);
    /* DSP boot writes moved to --boot-dsps (after vendor.qrtr-ns & vendor.pd_mapper start) so audio_q6_pdr registers cleanly */

    double adc_min = 55.0, adc_max = 216.0, ipd_min = 55.0, ipd_max = 68.0;
    char mfg_buf[8192];
    if (read_file_buf("/mnt/vendor/mfg/Final_calib_data.json", mfg_buf, sizeof(mfg_buf)) > 0) {
        const char* sec = strstr(mfg_buf, "\"IPD_calib_data\"");
        if (sec) {
            (void)parse_json_double(sec, "\"ADC.min\"", &adc_min);
            (void)parse_json_double(sec, "\"ADC.max\"", &adc_max);
            (void)parse_json_double(sec, "\"IPD.min\"", &ipd_min);
            (void)parse_json_double(sec, "\"IPD.max\"", &ipd_max);
        }
    }

    int adc = -1;
    double ipd_mm = 63.5;
    char adc_buf[64];
    if (read_file_buf("/sys/devices/platform/vendor/vendor:htc,ipd_driver/value", adc_buf, sizeof(adc_buf)) > 0) {
        char* end = NULL;
        long v = strtol(adc_buf, &end, 10);
        if (end != adc_buf && v >= 20 && v <= 250 && adc_max > adc_min) {
            adc = (int)v;
            ipd_mm = ipd_min + ((double)adc - adc_min) * (ipd_max - ipd_min) / (adc_max - adc_min);
            if (ipd_mm < ipd_min) ipd_mm = ipd_min;
            if (ipd_mm > ipd_max) ipd_mm = ipd_max;
        }
    }

    char src_buf[8192];
    int sn = read_file_buf("/product/etc/xr/device_config.json", src_buf, sizeof(src_buf));
    if (sn <= 0) {
        log_kmsg("<3>VIVE_OPTICS_INIT: FAIL read /product/etc/xr/device_config.json\n");
        return 1;
    }

    char out_buf[8192];
    const char* needle = "\"nominal_ipd_mm\":";
    const char* pos = strstr(src_buf, needle);
    if (pos) {
        const char* val_start = pos + strlen(needle);
        const char* val_end = val_start;
        while (*val_end && *val_end != ',' && *val_end != '\n' && *val_end != '}') val_end++;
        size_t prefix_len = (size_t)(val_start - src_buf);
        int wn = snprintf(out_buf, sizeof(out_buf), "%.*s %.2f%s",
                          (int)prefix_len, src_buf, ipd_mm, val_end);
        if (wn <= 0 || (size_t)wn >= sizeof(out_buf)) {
            log_kmsg("<3>VIVE_OPTICS_INIT: FAIL format config\n");
            return 1;
        }
    } else {
        snprintf(out_buf, sizeof(out_buf), "%s", src_buf);
    }

    (void)mkdir("/data/simulated_dev_xr", 0777);
    int fd = open("/data/simulated_dev_xr/config.json", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        log_kmsg("<3>VIVE_OPTICS_INIT: FAIL open /data/simulated_dev_xr/config.json\n");
        return 1;
    }
    size_t out_len = strlen(out_buf);
    ssize_t written = write(fd, out_buf, out_len);
    (void)fchown(fd, 1000, 1000);
    (void)fchmod(fd, 0644);
    static const char kCtx[] = "u:object_r:simulated_dev_xr_config_file:s0";
    (void)fsetxattr(fd, "security.selinux", kCtx, sizeof(kCtx), 0);
    close(fd);
    if (written != (ssize_t)out_len) {
        log_kmsg("<3>VIVE_OPTICS_INIT: FAIL write /data/simulated_dev_xr/config.json\n");
        return 1;
    }

    char kmsg[224];
    snprintf(kmsg, sizeof(kmsg),
             "<6>VIVE_OPTICS_INIT: OK adc=%d ipd=%.2fmm gpu_dyn=%d/%d/%d/%d aud=%d (calib adc=%.0f..%.0f ipd=%.1f..%.1f)\n",
             adc, ipd_mm, g1, g2, g3, g4, aud_rc, adc_min, adc_max, ipd_min, ipd_max);
    log_kmsg(kmsg);
    return 0;
}
