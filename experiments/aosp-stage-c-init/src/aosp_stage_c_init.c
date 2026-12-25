/* V2 unified target: exact v1.1 BLKROSET implementation retained; closed stage-two script. */
/*
 * AOSP XR v1.0.2 RAM-Only /metadata + /data Bring-Up PID-1 Bootstrap (v1.1)
 * (outputs/aosp-xr-v1.0.2/ramdata-bringup-boot-v1.1)
 *
 * Adds kernel block-layer read-only enforcement (ioctl BLKROSET=1 + BLKROGET==1 +
 * sysfs /ro=="1" verification) on ALL 6 protected physical UFS partitions
 * (userdata, metadata, misc, cota, spunvm, persist) BEFORE handing off to
 * selinux_setup / second_stage, while leaving super (sda6) and the 4 RO dm-verity
 * logical mounts (/system, /product, /vendor, /odm) untouched and post-verified.
 *
 * Fail-closed: ANY error in first-stage, BLKROSET=1 locking, RO logical mount
 * check, RAM ext4 loop setup, or fstab isolation self-check logs to /dev/kmsg
 * and reboots cleanly to bootloader without ever launching selinux_setup.
 */

#include <asm/stat.h>
#include <asm/unistd.h>
#include <linux/elf.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/loop.h>
#include <linux/mount.h>
#include <linux/ptrace.h>
#include <linux/reboot.h>
#include <linux/signal.h>
#include <linux/stat.h>
#include <linux/time.h>
#include <linux/wait.h>
#include <stddef.h>
#include <stdint.h>

#include "first_stage_observer.h"
#include "aosp_persistent_blkro.h"
#include "aosp_ext4_guard.h"
#include "aosp_deadline.h"
#include "aosp_watchdog.h"
#include "aosp_prop_probe.h"
#include "aosp_sp4.h"
#include "aosp_adb_seed.h"

#ifndef AOSP_VNDK30_APEX_OFFSET
#define AOSP_VNDK30_APEX_OFFSET 4096ULL
#endif
#ifndef AOSP_VNDK30_APEX_SIZE
#define AOSP_VNDK30_APEX_SIZE 105902080ULL
#endif

struct aosp_linux_dirent64 {
    uint64_t d_ino;
    int64_t  d_off;
    uint16_t d_reclen;
    uint8_t  d_type;
    char     d_name[];
};

static int aosp_is_legacy_wave_public_libs(const char *name) {
    static const char kPref[] = "public.libraries-";
    static const char kSuff[] = "-wave.txt";
    size_t plen = sizeof(kPref) - 1;
    size_t slen = sizeof(kSuff) - 1;
    size_t nlen = 0;
    while (name[nlen] != '\0') nlen++;
    if (nlen <= plen + slen) return 0;
    for (size_t i = 0; i < plen; i++) {
        if (name[i] != kPref[i]) return 0;
    }
    for (size_t i = 0; i < slen; i++) {
        if (name[nlen - slen + i] != kSuff[i]) return 0;
    }
    return 1;
}

_Static_assert(sizeof(struct stat) == 128, "AArch64 struct stat ABI size must be 128");
_Static_assert(offsetof(struct stat, st_mode) == 16, "AArch64 st_mode offset must be 16");
_Static_assert(offsetof(struct stat, st_rdev) == 32, "AArch64 st_rdev offset must be 32");
_Static_assert(sizeof(struct loop_info64) == 232, "AArch64 struct loop_info64 size must be 232");
_Static_assert(BLKROSET == 0x125dU, "BLKROSET ioctl number must be 0x125d");
_Static_assert(BLKROGET == 0x125eU, "BLKROGET ioctl number must be 0x125e");

#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#ifndef WNOHANG
#define WNOHANG 1
#endif
#ifndef MNT_DETACH
#define MNT_DETACH 2
#endif

struct k_iovec {
    void *iov_base;
    size_t iov_len;
};

struct k_linux_dirent64 {
    uint64_t d_ino;
    int64_t d_off;
    uint16_t d_reclen;
    uint8_t d_type;
    char d_name[];
};

static inline long sys5(long nr, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                     : "memory", "cc");
    return x0;
}

static inline long sys4(long nr, long a0, long a1, long a2, long a3) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3)
                     : "memory", "cc");
    return x0;
}

static inline long sys3(long nr, long a0, long a1, long a2) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2)
                     : "memory", "cc");
    return x0;
}

static inline long sys2(long nr, long a0, long a1) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1)
                     : "memory", "cc");
    return x0;
}

static inline long sys1(long nr, long a0) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8)
                     : "memory", "cc");
    return x0;
}

static inline long sys0(long nr) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0");
    __asm__ volatile("svc #0"
                     : "=r"(x0)
                     : "r"(x8)
                     : "memory", "cc");
    return x0;
}

static inline uint64_t linux_makedev(uint32_t maj, uint32_t min) {
    return ((((uint64_t)(maj & 0xfffU)) << 8) |
            (((uint64_t)(maj & ~0xfffU)) << 32) |
            ((uint64_t)(min & 0xffU)) |
            (((uint64_t)(min & ~0xffU)) << 12));
}

static void mem_zero(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0; i < n; i++) {
        p[i] = 0;
    }
}

static size_t cstr_len(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

static size_t append_str(char *dst, size_t cap, size_t pos, const char *s) {
    while (*s != '\0' && pos + 1 < cap) {
        dst[pos++] = *s++;
    }
    dst[pos] = '\0';
    return pos;
}

static size_t append_u32(char *dst, size_t cap, size_t pos, uint32_t v) {
    char tmp[16];
    size_t n = 0;
    if (v == 0) {
        tmp[n++] = '0';
    } else {
        while (v > 0 && n < sizeof(tmp)) {
            tmp[n++] = (char)('0' + (v % 10U));
            v /= 10U;
        }
    }
    while (n > 0 && pos + 1 < cap) {
        dst[pos++] = tmp[--n];
    }
    dst[pos] = '\0';
    return pos;
}

static void kmsg_log(const char *msg) {
    long fd = sys4(__NR_openat, AT_FDCWD, (long)"/dev/kmsg", O_WRONLY | O_CLOEXEC, 0);
    if (fd >= 0) {
        (void)sys3(__NR_write, fd, (long)msg, (long)cstr_len(msg));
        (void)sys1(__NR_close, fd);
    }
}

static struct obs_timespec g_pid1_t0 = { 0, 0 };
static int g_have_pid1_t0 = 0;

static int linux_timer_clock_monotonic(void *vctx, int64_t *sec_out, int64_t *nsec_out) {
    (void)vctx;
    struct obs_timespec now = { 0, 0 };
    if (sys2(__NR_clock_gettime, CLOCK_MONOTONIC, (long)&now) != 0) {
        return -1;
    }
    *sec_out = now.tv_sec;
    *nsec_out = now.tv_nsec;
    return 0;
}

static long linux_wd_sleep_rel(void *vctx, int64_t sec, int64_t nsec) {
    (void)vctx;
    struct obs_timespec req = { sec, nsec };
    struct obs_timespec rem = { 0, 0 };
    return sys4(__NR_clock_nanosleep, CLOCK_MONOTONIC, 0, (long)&req, (long)&rem);
}

static int linux_timer_sleep_rel(void *vctx, int64_t sec, int64_t nsec,
                                 int64_t *rem_sec_out, int64_t *rem_nsec_out) {
    (void)vctx;
    if (sec <= 0 && nsec <= 0) {
        if (rem_sec_out) *rem_sec_out = 0;
        if (rem_nsec_out) *rem_nsec_out = 0;
        return AOSP_TIMER_OK;
    }
    struct obs_timespec req = { sec, nsec };
    struct obs_timespec rem = { sec, nsec };
    long rc = sys4(__NR_clock_nanosleep, CLOCK_MONOTONIC, 0, (long)&req, (long)&rem);
    if (rc == 0) {
        if (rem_sec_out) *rem_sec_out = 0;
        if (rem_nsec_out) *rem_nsec_out = 0;
        return AOSP_TIMER_OK;
    }
    if (rc == -EINTR) {
        if (rem_sec_out) *rem_sec_out = rem.tv_sec;
        if (rem_nsec_out) *rem_nsec_out = rem.tv_nsec;
        return AOSP_TIMER_EINTR;
    }
    return -1;
}

static void fail_closed_at_deadline(const char *reason, uint32_t target_sec) __attribute__((noreturn));
static void fail_closed_at_deadline(const char *reason, uint32_t target_sec) {
    kmsg_log(reason);
    struct aosp_timer_ops tops = { NULL, linux_timer_clock_monotonic, linux_timer_sleep_rel };
    enum aosp_deadline_mode mode = aosp_wait_for_failure_exit_deadline(
        &tops, g_have_pid1_t0, g_pid1_t0.tv_sec, g_pid1_t0.tv_nsec, target_sec);
    if (aosp_mode_allows_reboot(mode)) {
        static const char kBootloaderArg[] = "bootloader";
        (void)sys4(__NR_reboot,
                   (long)(uint32_t)LINUX_REBOOT_MAGIC1,
                   (long)(uint32_t)LINUX_REBOOT_MAGIC2,
                   (long)(uint32_t)LINUX_REBOOT_CMD_RESTART2,
                   (long)kBootloaderArg);
    } else {
        kmsg_log("<3>aosp_ramdata_v25: HOLD unverified timer/sleep error; refusing reboot\n");
    }
    struct obs_timespec ts;
    ts.tv_sec = 1;
    ts.tv_nsec = 0;
    for (;;) {
        (void)sys2(__NR_nanosleep, (long)&ts, 0);
    }
}

static void child_die(int code) __attribute__((noreturn));
static void child_die(int code) {
    (void)sys1(__NR_exit_group, code);
    for (;;) {
        (void)sys1(__NR_exit, code);
    }
}

static char g_stage2_env_buf[4096];
static char *g_stage2_envp[33];
static int g_have_stage2_envp = 0;

struct linux_ctx {
    char *const *orig_argv;
    char *const *orig_envp;
    long fsr_dirfd;
    long sysroot_dirfd;
    char active_slot_char;
};

static const char kFallbackArgv0[] = "/init";
static const char kStockInitPath[] = "/init.stock";
static const char kDevNullPath[] = "/dev/null";

static long linux_spawn_traced_child(void *vctx) {
    struct linux_ctx *ctx = (struct linux_ctx *)vctx;
    long pid = sys5(__NR_clone, SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) {
        if (sys2(__NR_setpgid, 0, 0) != 0) child_die(125);
        if (sys4(__NR_ptrace, PTRACE_TRACEME, 0, 0, 0) != 0) child_die(126);
        long self_pid = sys0(__NR_getpid);
        if (self_pid <= 0 || sys2(__NR_kill, self_pid, SIGSTOP) != 0) child_die(124);
        (void)sys3(__NR_execve, (long)kStockInitPath, (long)ctx->orig_argv, (long)ctx->orig_envp);
        child_die(127);
    }
    return pid;
}

static long linux_wait_child_nohang(void *vctx, long pid, int *status_out) {
    (void)vctx;
    return sys4(__NR_wait4, pid, (long)status_out, WNOHANG, 0);
}

static long linux_ptrace_setoptions(void *vctx, long pid, uint64_t opts) {
    (void)vctx;
    return sys4(__NR_ptrace, PTRACE_SETOPTIONS, pid, 0, (long)opts);
}

static long linux_ptrace_syscall(void *vctx, long pid, long sig) {
    (void)vctx;
    return sys4(__NR_ptrace, PTRACE_SYSCALL, pid, 0, sig);
}

static long linux_ptrace_getregs(void *vctx, long pid, struct obs_pt_regs *regs_out) {
    (void)vctx;
    struct k_iovec iov;
    iov.iov_base = regs_out;
    iov.iov_len = sizeof(*regs_out);
    return sys4(__NR_ptrace, PTRACE_GETREGSET, pid, NT_PRSTATUS, (long)&iov);
}

static int linux_ptrace_peek_u64(void *vctx, long pid, uint64_t aligned_addr, uint64_t *out) {
    (void)vctx;
    uint64_t word = 0;
    if (sys4(__NR_ptrace, PTRACE_PEEKDATA, pid, (long)aligned_addr, (long)&word) != 0) {
        return -1;
    }
    *out = word;
    return 0;
}

static long linux_kill_sigkill(void *vctx, long pid) {
    (void)vctx;
    return sys2(__NR_kill, pid, SIGKILL);
}

static int linux_clock_monotonic(void *vctx, struct obs_timespec *out) {
    (void)vctx;
    return (sys2(__NR_clock_gettime, CLOCK_MONOTONIC, (long)out) == 0) ? 0 : -1;
}

static void linux_sleep_ms(void *vctx, int64_t ms) {
    (void)vctx;
    struct obs_timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    (void)sys4(__NR_clock_nanosleep, CLOCK_MONOTONIC, 0, (long)&ts, 0);
}

static void linux_sleep_us(void *vctx, int64_t us) {
    (void)vctx;
    struct obs_timespec ts = { us / 1000000L, (us % 1000000L) * 1000L };
    (void)sys4(__NR_clock_nanosleep, CLOCK_MONOTONIC, 0, (long)&ts, 0);
}

static long read_sysfs_small_at(long dirfd, const char *path, char *out, size_t cap) {
    if (!out || cap < 2) return -1;
    long fd = sys4(__NR_openat, dirfd, (long)path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    long n = sys3(__NR_read, fd, (long)out, (long)(cap - 1));
    (void)sys1(__NR_close, fd);
    if (n <= 0) {
        out[0] = '\0';
        return -1;
    }
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) n--;
    out[n] = '\0';
    return n;
}

static void linux_on_fsr_bind_done(void *vctx) {
    struct linux_ctx *ctx = (struct linux_ctx *)vctx;
    if (!ctx || ctx->fsr_dirfd >= 0) return;
    long fd = sys4(__NR_openat, AT_FDCWD, (long)"/first_stage_ramdisk",
                   O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd >= 0) ctx->fsr_dirfd = fd;
}

static void linux_on_system_mount_done(void *vctx) {
    struct linux_ctx *ctx = (struct linux_ctx *)vctx;
    if (!ctx || ctx->sysroot_dirfd >= 0) return;
    long base_fd = (ctx->fsr_dirfd >= 0) ? ctx->fsr_dirfd : AT_FDCWD;
    const char *path = (ctx->fsr_dirfd >= 0) ? "system" : "/system";
    long fd = sys4(__NR_openat, base_fd, (long)path,
                   O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0 && base_fd != AT_FDCWD) {
        fd = sys4(__NR_openat, AT_FDCWD, (long)"/system",
                  O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    }
    if (fd >= 0) ctx->sysroot_dirfd = fd;
}

static void linux_on_stage2_exec(void *vctx, long child_pid, uint64_t envp_addr) {
    (void)vctx;
    if (envp_addr == 0) return;
    struct obs_ops tmp_ops;
    mem_zero(&tmp_ops, sizeof(tmp_ops));
    tmp_ops.ptrace_peek_u64 = linux_ptrace_peek_u64;

    size_t buf_pos = 0;
    size_t count = 0;
    for (size_t i = 0; i < 32; i++) {
        uint64_t str_ptr = 0;
        if (linux_ptrace_peek_u64(NULL, child_pid, envp_addr + (uint64_t)(i * 8U), &str_ptr) != 0) break;
        if (str_ptr == 0) {
            g_stage2_envp[count] = NULL;
            g_have_stage2_envp = 1;
            return;
        }
        size_t avail = sizeof(g_stage2_env_buf) - buf_pos;
        if (avail < 8) break;
        if (obs_read_tracee_cstr(&tmp_ops, child_pid, str_ptr,
                                 g_stage2_env_buf + buf_pos, avail) != 0) break;
        size_t slen = cstr_len(g_stage2_env_buf + buf_pos);
        g_stage2_envp[count++] = g_stage2_env_buf + buf_pos;
        buf_pos += slen + 1;
    }
    g_stage2_envp[count] = NULL;
    if (count > 0) g_have_stage2_envp = 1;
}

static int linux_resolve_dm_backing(void *vctx,
                                    const char *source_path,
                                    char *dm_name_out,
                                    size_t dm_name_cap,
                                    int *is_ro_out) {
    struct linux_ctx *ctx = (struct linux_ctx *)vctx;
    if (!source_path || !dm_name_out || dm_name_cap < 2 || !is_ro_out) return -1;
    dm_name_out[0] = '\0';
    *is_ro_out = 0;

    struct stat st;
    long use_dirfd = AT_FDCWD;
    const char *rel_source = source_path;
    while (*rel_source == '/') rel_source++;
    int stat_ok = 0;
    if (ctx && ctx->sysroot_dirfd >= 0 && *rel_source != '\0' &&
        sys4(__NR_newfstatat, ctx->sysroot_dirfd, (long)rel_source, (long)&st, 0) == 0) {
        use_dirfd = ctx->sysroot_dirfd;
        stat_ok = 1;
    } else if (ctx && ctx->fsr_dirfd >= 0 && *rel_source != '\0' &&
               sys4(__NR_newfstatat, ctx->fsr_dirfd, (long)rel_source, (long)&st, 0) == 0) {
        use_dirfd = ctx->fsr_dirfd;
        stat_ok = 1;
    } else if (sys4(__NR_newfstatat, AT_FDCWD, (long)source_path, (long)&st, 0) == 0) {
        use_dirfd = AT_FDCWD;
        stat_ok = 1;
    }
    if (!stat_ok || (st.st_mode & S_IFMT) != S_IFBLK) return -1;

    uint64_t rdev = (uint64_t)st.st_rdev;
    uint32_t maj = (uint32_t)(((rdev >> 8) & 0xfffULL) | ((rdev >> 32) & ~0xfffULL));
    uint32_t min = (uint32_t)((rdev & 0xffULL) | ((rdev >> 12) & ~0xffULL));

    char sysfs_path[96];
    size_t pos = 0;
    pos = append_str(sysfs_path, sizeof(sysfs_path), pos,
                     (use_dirfd == AT_FDCWD) ? "/sys/dev/block/" : "sys/dev/block/");
    pos = append_u32(sysfs_path, sizeof(sysfs_path), pos, maj);
    pos = append_str(sysfs_path, sizeof(sysfs_path), pos, ":");
    pos = append_u32(sysfs_path, sizeof(sysfs_path), pos, min);

    char ro_path[112];
    size_t rpos = append_str(ro_path, sizeof(ro_path), 0, sysfs_path);
    (void)append_str(ro_path, sizeof(ro_path), rpos, "/ro");
    char ro_val[8];
    if (read_sysfs_small_at(use_dirfd, ro_path, ro_val, sizeof(ro_val)) <= 0) return -1;
    if (ro_val[0] == '1' && ro_val[1] == '\0') *is_ro_out = 1;
    else if (ro_val[0] == '0' && ro_val[1] == '\0') *is_ro_out = 0;
    else return -1;

    char dm_path[112];
    size_t dpos = append_str(dm_path, sizeof(dm_path), 0, sysfs_path);
    (void)append_str(dm_path, sizeof(dm_path), dpos, "/dm/name");
    if (read_sysfs_small_at(use_dirfd, dm_path, dm_name_out, dm_name_cap) <= 0) return -1;
    return 0;
}

static char g_cmdline_probe_buf[4096];

static char linux_get_active_slot_char(void *vctx) {
    struct linux_ctx *ctx = (struct linux_ctx *)vctx;
    if (ctx && (ctx->active_slot_char == 'a' || ctx->active_slot_char == 'b')) {
        return ctx->active_slot_char;
    }
    long fd = -1;
    if (ctx && ctx->sysroot_dirfd >= 0) {
        fd = sys4(__NR_openat, ctx->sysroot_dirfd, (long)"proc/cmdline", O_RDONLY | O_CLOEXEC, 0);
    }
    if (fd < 0 && ctx && ctx->fsr_dirfd >= 0) {
        fd = sys4(__NR_openat, ctx->fsr_dirfd, (long)"proc/cmdline", O_RDONLY | O_CLOEXEC, 0);
    }
    if (fd < 0) {
        fd = sys4(__NR_openat, AT_FDCWD, (long)"/proc/cmdline", O_RDONLY | O_CLOEXEC, 0);
    }
    if (fd < 0) return 0;

    size_t got = 0;
    while (got + 1U < sizeof(g_cmdline_probe_buf)) {
        long r = sys3(__NR_read, fd, (long)(g_cmdline_probe_buf + got),
                      (long)(sizeof(g_cmdline_probe_buf) - 1U - got));
        if (r <= 0) break;
        got += (size_t)r;
    }
    (void)sys1(__NR_close, fd);
    if (got == 0) return 0;
    g_cmdline_probe_buf[got] = '\0';

    char slot = obs_parse_cmdline_slot_char(g_cmdline_probe_buf, got);
    if (ctx && (slot == 'a' || slot == 'b')) {
        ctx->active_slot_char = slot;
    }
    return slot;
}

/* ---- Phase 2A (v1.1): Kernel block-layer BLKROSET=1 on 6 protected UFS partitions ---- */

static long linux_blkro_read_file(const char *dev_name, const char *leaf, char *buf, size_t cap) {
    char path[128];
    size_t pos = 0;
    pos = append_str(path, sizeof(path), pos, "/sys/class/block/");
    pos = append_str(path, sizeof(path), pos, dev_name);
    pos = append_str(path, sizeof(path), pos, "/");
    (void)append_str(path, sizeof(path), pos, leaf);
    long fd = sys4(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return -1;
    long n = sys3(__NR_read, fd, (long)buf, (long)cap);
    (void)sys1(__NR_close, fd);
    return n;
}

static long linux_blkro_read_uevent(void *vctx, const char *dev_name, char *buf, size_t cap) {
    (void)vctx;
    return linux_blkro_read_file(dev_name, "uevent", buf, cap);
}

static long linux_blkro_read_sysfs_ro(void *vctx, const char *dev_name, char *buf, size_t cap) {
    (void)vctx;
    return linux_blkro_read_file(dev_name, "ro", buf, cap);
}

static int linux_blkro_lock_and_verify(void *vctx, uint32_t major, uint32_t minor) {
    (void)vctx;
    static const char kTmpNode[] = "/dev/.aosp_blkro_node";
    (void)sys3(__NR_unlinkat, AT_FDCWD, (long)kTmpNode, 0);
    if (sys4(__NR_mknodat, AT_FDCWD, (long)kTmpNode,
             (long)(S_IFBLK | 0600), (long)linux_makedev(major, minor)) != 0) {
        return -1;
    }
    long fd = sys4(__NR_openat, AT_FDCWD, (long)kTmpNode, O_RDONLY | O_CLOEXEC, 0);
    (void)sys3(__NR_unlinkat, AT_FDCWD, (long)kTmpNode, 0);
    if (fd < 0) {
        return -2;
    }
    int one = 1;
    long rc_set = sys3(__NR_ioctl, fd, (long)BLKROSET, (long)&one);
    int ro_get = 0;
    long rc_get = sys3(__NR_ioctl, fd, (long)BLKROGET, (long)&ro_get);
    (void)sys1(__NR_close, fd);
    if (rc_set != 0 || rc_get != 0 || ro_get != 1) {
        return -3;
    }
    return 0;
}

static uint8_t g_dent_buf[8192];

static struct aosp_persist_blkro_state g_persist_blkro;

static int lock_protected_and_resolve_ufs_storage(void) {
    long dfd = sys4(__NR_openat, AT_FDCWD, (long)"/sys/class/block",
                    O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) {
        return -1;
    }

    struct aosp_blkro_ops bops;
    bops.ctx = NULL;
    bops.read_uevent = linux_blkro_read_uevent;
    bops.lock_and_verify_bdev = linux_blkro_lock_and_verify;
    bops.read_sysfs_ro = linux_blkro_read_sysfs_ro;

    aosp_persist_blkro_state_init(&g_persist_blkro);

    for (;;) {
        long nread = sys3(__NR_getdents64, dfd, (long)g_dent_buf, (long)sizeof(g_dent_buf));
        if (nread < 0) {
            (void)sys1(__NR_close, dfd);
            return -2;
        }
        if (nread == 0) {
            break;
        }
        size_t pos = 0;
        while (pos < (size_t)nread) {
            struct k_linux_dirent64 *d = (struct k_linux_dirent64 *)(g_dent_buf + pos);
            if (d->d_reclen == 0) {
                (void)sys1(__NR_close, dfd);
                return -3;
            }
            int prc = aosp_persist_blkro_process_dev(&bops, &g_persist_blkro, d->d_name);
            if (prc != 0) {
                (void)sys1(__NR_close, dfd);
                return prc;
            }
            pos += d->d_reclen;
        }
    }
    (void)sys1(__NR_close, dfd);

    if (!aosp_persist_blkro_ready(&g_persist_blkro)) {
        return -4;
    }
    return 0;
}

static uint8_t g_sb_probe_buf[2048];

static int verify_and_mount_ufs_ext4(const char *tmp_node, uint32_t major, uint32_t minor,
                                     const char *mount_point, const char *expected_label) {
    (void)sys3(__NR_mkdirat, AT_FDCWD, (long)"/dev/block", 0755);
    (void)sys3(__NR_unlinkat, AT_FDCWD, (long)tmp_node, 0);
    uint64_t dev = linux_makedev(major, minor);
    if (sys4(__NR_mknodat, AT_FDCWD, (long)tmp_node, (long)(S_IFBLK | 0600), (long)dev) != 0) {
        return -1;
    }
    long fd = sys4(__NR_openat, AT_FDCWD, (long)tmp_node, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        (void)sys3(__NR_unlinkat, AT_FDCWD, (long)tmp_node, 0);
        return -2;
    }
    struct stat st;
    if (sys2(__NR_fstat, fd, (long)&st) != 0 || (st.st_mode & S_IFMT) != S_IFBLK || (uint64_t)st.st_rdev != dev) {
        (void)sys1(__NR_close, fd);
        (void)sys3(__NR_unlinkat, AT_FDCWD, (long)tmp_node, 0);
        return -3;
    }
    size_t got = 0;
    while (got < sizeof(g_sb_probe_buf)) {
        long r = sys3(__NR_read, fd, (long)(g_sb_probe_buf + got), (long)(sizeof(g_sb_probe_buf) - got));
        if (r == -EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    (void)sys1(__NR_close, fd);

    /* Fail-closed: refuse stock HTC F2FS, FBE-encrypted ext4, unformatted, or foreign-labeled partitions! */
    int grc = aosp_verify_ext4_superblock_header_unencrypted(g_sb_probe_buf, got, expected_label);
    if (grc != 0) {
        (void)sys3(__NR_unlinkat, AT_FDCWD, (long)tmp_node, 0);
        return grc - 10;
    }

    long mrc = sys5(__NR_mount, (long)tmp_node, (long)mount_point, (long)"ext4",
                    (long)(MS_NOATIME | MS_NOSUID | MS_NODEV), 0);
    (void)sys3(__NR_unlinkat, AT_FDCWD, (long)tmp_node, 0);
    return (mrc == 0) ? 0 : -20;
}

static void set_selinux_label_path(const char *path, const char *ctx) {
    (void)sys5(__NR_lsetxattr, (long)path, (long)"security.selinux", (long)ctx, (long)(cstr_len(ctx) + 1), 0);
}

static void ensure_dir_labeled(const char *path, uint32_t mode, uint32_t uid, uint32_t gid, const char *ctx) {
    long mk = sys3(__NR_mkdirat, AT_FDCWD, (long)path, (long)mode);
    if (mk == 0) {
        (void)sys5(__NR_fchownat, AT_FDCWD, (long)path, (long)uid, (long)gid, 0);
        (void)sys4(__NR_fchmodat, AT_FDCWD, (long)path, (long)mode, 0);
        set_selinux_label_path(path, ctx);
    }
}

static int seed_file_if_absent(const char *path, const char *data, size_t len,
                               uint32_t mode, uint32_t uid, uint32_t gid, const char *ctx) {
    long fd = sys4(__NR_openat, AT_FDCWD, (long)path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, (long)mode);
    if (fd == -EEXIST) {
        return 0; /* Preserve existing persistent user/system file untouched! */
    }
    if (fd < 0) {
        return -1;
    }
    size_t done = 0;
    while (done < len) {
        long w = sys3(__NR_write, fd, (long)(data + done), (long)(len - done));
        if (w == -EINTR) continue;
        if (w <= 0) { (void)sys1(__NR_close, fd); return -2; }
        done += (size_t)w;
    }
    (void)sys3(__NR_fchown, fd, (long)uid, (long)gid);
    (void)sys2(__NR_fchmod, fd, (long)mode);
    (void)sys5(__NR_fsetxattr, fd, (long)"security.selinux", (long)ctx, (long)(cstr_len(ctx) + 1), 0);
    (void)sys1(__NR_close, fd);
    return 0;
}

static int seed_persistent_data_first_boot(void) {
    /* Ensure mount roots have expected SELinux contexts (idempotent; preserves user files) */
    set_selinux_label_path("/data", "u:object_r:system_data_root_file:s0");
    set_selinux_label_path("/metadata", "u:object_r:metadata_file:s0");

    ensure_dir_labeled("/data/misc", 01771, 1000, 9998, "u:object_r:system_data_file:s0");
    ensure_dir_labeled("/data/misc/adb", 02750, 1000, 2000, "u:object_r:adb_keys_file:s0");
    if (seed_file_if_absent("/data/misc/adb/adb_keys",
                            aosp_seed_adb_keys, sizeof(aosp_seed_adb_keys) - 1,
                            0640, 1000, 2000, "u:object_r:adb_keys_file:s0") != 0) {
        return -1;
    }
    /* Guard against empty/truncated adb_keys (e.g., if AdbDebuggingManager cleared it) */
    {
        int afd = (int)sys4(__NR_openat, AT_FDCWD, (long)"/data/misc/adb/adb_keys", O_RDONLY | O_CLOEXEC, 0);
        if (afd >= 0) {
            char probe_b[16];
            long rn = sys3(__NR_read, afd, (long)probe_b, (long)sizeof(probe_b));
            (void)sys1(__NR_close, afd);
            if (rn <= 0) {
                int wfd = (int)sys4(__NR_openat, AT_FDCWD, (long)"/data/misc/adb/adb_keys",
                                    O_WRONLY | O_TRUNC | O_CLOEXEC, 0640);
                if (wfd >= 0) {
                    (void)sys3(__NR_write, wfd, (long)aosp_seed_adb_keys, (long)(sizeof(aosp_seed_adb_keys) - 1));
                    (void)sys3(__NR_fchown, wfd, 1000, 2000);
                    (void)sys2(__NR_fchmod, wfd, 0640);
                    (void)sys5(__NR_fsetxattr, wfd, (long)"security.selinux",
                               (long)"u:object_r:adb_keys_file:s0",
                               (long)sizeof("u:object_r:adb_keys_file:s0"), 0);
                    (void)sys1(__NR_close, wfd);
                }
            }
        }
    }

    ensure_dir_labeled("/data/local", 0751, 0, 0, "u:object_r:system_data_file:s0");
    ensure_dir_labeled("/data/local/tmp", 0771, 2000, 2000, "u:object_r:shell_data_file:s0");
    if (seed_file_if_absent("/data/local/tmp/adbd_diag", "0", 1,
                            0666, 2000, 2000, "u:object_r:shell_data_file:s0") != 0) {
        return -2;
    }

    ensure_dir_labeled("/data/system", 0775, 1000, 1000, "u:object_r:system_data_file:s0");
    ensure_dir_labeled("/data/system/users", 0775, 1000, 1000, "u:object_r:system_data_file:s0");
    ensure_dir_labeled("/data/system/users/0", 0775, 1000, 1000, "u:object_r:system_data_file:s0");
    static const char kSeedSettingsXml[] =
        "<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>\n"
        "<settings version=\"-1\">\n"
        "  <setting id=\"1\" name=\"peak_refresh_rate\" value=\"90.0\" package=\"root\" />\n"
        "  <setting id=\"2\" name=\"min_refresh_rate\" value=\"90.0\" package=\"root\" />\n"
        "  <setting id=\"3\" name=\"input_pointer\" value=\"2\" package=\"root\" />\n"
        "</settings>\n";
    if (seed_file_if_absent("/data/system/users/0/settings_system.xml",
                            kSeedSettingsXml, sizeof(kSeedSettingsXml) - 1,
                            0600, 1000, 1000, "u:object_r:system_data_file:s0") != 0) {
        return -3;
    }
    static const char kOwnerMarker[] = "AOSP_XR_PERSISTENT_SLOTB_V2\n";
    if (seed_file_if_absent("/data/.aosp_xr_slotb_owner",
                            kOwnerMarker, sizeof(kOwnerMarker) - 1,
                            0644, 0, 0, "u:object_r:system_data_file:s0") != 0) {
        return -4;
    }
    if (seed_file_if_absent("/metadata/.aosp_xr_slotb_owner",
                            kOwnerMarker, sizeof(kOwnerMarker) - 1,
                            0644, 0, 0, "u:object_r:metadata_file:s0") != 0) {
        return -5;
    }
    return 0;
}

static int verify_ro_logical_mounts_intact(void) {
    static const char *const kCheckPaths[4] = {
        "/system/bin/init",
        "/product/etc/build.prop",
        "/vendor/etc/fstab.qcom",
        "/odm/etc/build.prop",
    };
    for (size_t i = 0; i < 4; i++) {
        long fd = sys4(__NR_openat, AT_FDCWD, (long)kCheckPaths[i], O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0) {
            return -(int)(i + 1);
        }
        uint8_t b = 0;
        long n = sys3(__NR_read, fd, (long)&b, 1);
        (void)sys1(__NR_close, fd);
        if (n != 1) {
            return -(int)(i + 10);
        }
    }
    return 0;
}

/* ---- Phase 2B: RAM-only ext4 sparse unpack + loop attach + fstab bind-mount ---- */

struct fd_sp4_ctx {
    long in_fd;
    long out_fd;
};

static int fd_read_exact(void *vctx, void *buf, size_t len) {
    struct fd_sp4_ctx *c = (struct fd_sp4_ctx *)vctx;
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        long n = sys3(__NR_read, c->in_fd, (long)(p + done), (long)(len - done));
        if (n == -EINTR) continue;
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int fd_set_size(void *vctx, uint64_t total_size) {
    struct fd_sp4_ctx *c = (struct fd_sp4_ctx *)vctx;
    return (sys2(__NR_ftruncate, c->out_fd, (long)total_size) == 0) ? 0 : -1;
}

static int fd_pwrite_exact(void *vctx, const void *buf, size_t len, uint64_t offset) {
    struct fd_sp4_ctx *c = (struct fd_sp4_ctx *)vctx;
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        long n = sys4(__NR_pwrite64, c->out_fd, (long)(p + done),
                      (long)(len - done), (long)(offset + done));
        if (n == -EINTR) continue;
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static uint8_t g_sp4_scratch[65536];

static int fd_set_size_bdev(void *vctx, uint64_t total_size) {
    (void)vctx;
    return (total_size <= 50331648ULL) ? 0 : -1;
}

static int unpack_sp4_to_existing_path(long in_fd, const char *out_path, long *out_fd_ret) {
    /* Open existing pre-labeled (u:object_r:shell_data_file:s0) inode in-place; no O_CREAT. */
    long out_fd = sys4(__NR_openat, AT_FDCWD, (long)out_path, O_RDWR | O_CLOEXEC, 0);
    if (out_fd < 0) return -1;
    struct fd_sp4_ctx c = { in_fd, out_fd };
    struct aosp_sp4_io io = { &c, fd_read_exact, fd_set_size, fd_pwrite_exact };
    int rc = aosp_sp4_unpack(&io, g_sp4_scratch, sizeof(g_sp4_scratch));
    if (rc != 0) {
        (void)sys1(__NR_close, out_fd);
        return rc;
    }
    *out_fd_ret = out_fd;
    return 0;
}

static int setup_zram0_ext4_host(long fd_host_sp) {
    long ds_fd = sys4(__NR_openat, AT_FDCWD, (long)"/sys/block/zram0/disksize", O_WRONLY | O_CLOEXEC, 0);
    if (ds_fd < 0) return -20;
    static const char kSize[] = "50331648\n"; /* 48 MiB RO config host only (frees ~1.75 GiB RAM!) */
    long wn = sys3(__NR_write, ds_fd, (long)kSize, (long)(sizeof(kSize) - 1));
    (void)sys1(__NR_close, ds_fd);
    if (wn != (long)(sizeof(kSize) - 1)) return -21;

    char devtext[32];
    long dn = read_sysfs_small_at(AT_FDCWD, "/sys/class/block/zram0/dev", devtext, sizeof(devtext));
    uint32_t major = 0, minor = 0;
    if (dn <= 0 || !aosp_parse_dev(devtext, (size_t)dn, &major, &minor) || major == 0) return -22;
    (void)sys3(__NR_mkdirat, AT_FDCWD, (long)"/dev/block", 0755);
    uint64_t device = aosp_makedev(major, minor);
    long mk = sys4(__NR_mknodat, AT_FDCWD, (long)"/dev/block/zram0", (long)(S_IFBLK | 0600), (long)device);
    if (mk != 0 && mk != -EEXIST) return -23;

    long zfd = sys4(__NR_openat, AT_FDCWD, (long)"/dev/block/zram0", O_RDWR | O_CLOEXEC, 0);
    if (zfd < 0) return -24;
    struct fd_sp4_ctx c = { fd_host_sp, zfd };
    struct aosp_sp4_io io = { &c, fd_read_exact, fd_set_size_bdev, fd_pwrite_exact };
    int rc = aosp_sp4_unpack(&io, g_sp4_scratch, sizeof(g_sp4_scratch));
    (void)sys1(__NR_close, zfd);
    if (rc != 0) return -25;

    (void)sys3(__NR_mkdirat, AT_FDCWD, (long)"/dev/.aosp_ram", 0700);
    if (sys5(__NR_mount, (long)"/dev/block/zram0", (long)"/dev/.aosp_ram", (long)"ext4",
             (long)(MS_NOATIME | MS_NOSUID | MS_NODEV), 0) != 0) {
        return -26;
    }
    return 0;
}

static int attach_loop_device(long ctl_fd,
                              long backing_fd,
                              int expected_idx,
                              int readonly_loop,
                              long *held_fd,
                              const char *label,
                              char *dev_path_out,
                              size_t dev_path_cap) {
    long idx = sys3(__NR_ioctl, ctl_fd, (long)LOOP_CTL_GET_FREE, 0);
    if (idx < 0 || (expected_idx >= 0 && idx != (long)expected_idx)) {
        return -1;
    }
    size_t pos = append_str(dev_path_out, dev_path_cap, 0, "/dev/block/loop");
    (void)append_u32(dev_path_out, dev_path_cap, pos, (uint32_t)idx);

    char syspath[96], devtext[32];
    size_t n=append_str(syspath,sizeof(syspath),0,"/sys/class/block/loop");
    n=append_u32(syspath,sizeof(syspath),n,(uint32_t)idx);
    append_str(syspath,sizeof(syspath),n,"/dev");
    long dn=read_sysfs_small_at(AT_FDCWD,syspath,devtext,sizeof(devtext));
    uint32_t major=0,minor=0;
    if(dn<=0 || !aosp_parse_dev(devtext,(size_t)dn,&major,&minor) || major!=7) return -6;
    uint64_t device=aosp_makedev(major,minor);
    long mk=sys4(__NR_mknodat, AT_FDCWD, (long)dev_path_out,
               (long)(S_IFBLK | 0600), (long)device);
    if(mk!=0 && mk!=-EEXIST) return -7;

    long open_flags = (readonly_loop ? O_RDONLY : O_RDWR) | O_CLOEXEC;
    long lfd = sys4(__NR_openat, AT_FDCWD, (long)dev_path_out, open_flags, 0);
    if (lfd < 0) {
        return -2;
    }
    struct stat node;
    if(sys2(__NR_fstat,lfd,(long)&node)!=0 || (node.st_mode&S_IFMT)!=S_IFBLK ||
       (uint64_t)node.st_rdev!=device) { sys1(__NR_close,lfd); return -8; }
    if (sys3(__NR_ioctl, lfd, (long)LOOP_SET_FD, backing_fd) != 0) {
        (void)sys1(__NR_close, lfd);
        return -3;
    }
    struct loop_info64 li;
    mem_zero(&li, sizeof(li));
    li.lo_flags = LO_FLAGS_AUTOCLEAR | (readonly_loop ? LO_FLAGS_READ_ONLY : 0U);
    size_t llen = cstr_len(label);
    if (llen >= sizeof(li.lo_file_name)) {
        llen = sizeof(li.lo_file_name) - 1;
    }
    for (size_t i = 0; i < llen; i++) {
        li.lo_file_name[i] = (uint8_t)label[i];
    }
    if (sys3(__NR_ioctl, lfd, (long)LOOP_SET_STATUS64, (long)&li) != 0) {
        (void)sys3(__NR_ioctl, lfd, (long)LOOP_CLR_FD, 0);
        (void)sys1(__NR_close, lfd);
        return -4;
    }
    /* Caller holds this device open until its mount exists. */
    *held_fd=lfd;
    return 0;
}

static int attach_runtime_apex_loop1(long ctl_fd) {
    long afd = sys4(__NR_openat, AT_FDCWD, (long)"/system/apex/com.android.runtime.apex",
                    O_RDONLY | O_CLOEXEC, 0);
    if (afd < 0) return -10;
    long idx = sys3(__NR_ioctl, ctl_fd, (long)LOOP_CTL_GET_FREE, 0);
    if (idx != 1) {
        (void)sys1(__NR_close, afd);
        return -11;
    }
    char devtext[32];
    long dn = read_sysfs_small_at(AT_FDCWD, "/sys/class/block/loop1/dev", devtext, sizeof(devtext));
    uint32_t major = 0, minor = 0;
    if (dn <= 0 || !aosp_parse_dev(devtext, (size_t)dn, &major, &minor) || major != 7) {
        (void)sys1(__NR_close, afd);
        return -12;
    }
    uint64_t device = aosp_makedev(major, minor);
    long mk = sys4(__NR_mknodat, AT_FDCWD, (long)"/dev/block/loop1",
                   (long)(S_IFBLK | 0600), (long)device);
    if (mk != 0 && mk != -EEXIST) {
        (void)sys1(__NR_close, afd);
        return -13;
    }
    long lfd = sys4(__NR_openat, AT_FDCWD, (long)"/dev/block/loop1", O_RDONLY | O_CLOEXEC, 0);
    if (lfd < 0) {
        (void)sys1(__NR_close, afd);
        return -14;
    }
    struct stat node;
    if (sys2(__NR_fstat, lfd, (long)&node) != 0 || (node.st_mode & S_IFMT) != S_IFBLK ||
        (uint64_t)node.st_rdev != device) {
        (void)sys1(__NR_close, lfd);
        (void)sys1(__NR_close, afd);
        return -15;
    }
    if (sys3(__NR_ioctl, lfd, (long)LOOP_SET_FD, afd) != 0) {
        (void)sys1(__NR_close, lfd);
        (void)sys1(__NR_close, afd);
        return -16;
    }
    struct loop_info64 li;
    mem_zero(&li, sizeof(li));
    li.lo_offset = 4096ULL;
    li.lo_sizelimit = 7217152ULL;
    li.lo_flags = LO_FLAGS_AUTOCLEAR | LO_FLAGS_READ_ONLY;
    const char *label = "aosp_runtime_apex";
    for (size_t i = 0; label[i] != '\0'; i++) {
        li.lo_file_name[i] = (uint8_t)label[i];
    }
    if (sys3(__NR_ioctl, lfd, (long)LOOP_SET_STATUS64, (long)&li) != 0) {
        (void)sys3(__NR_ioctl, lfd, (long)LOOP_CLR_FD, 0);
        (void)sys1(__NR_close, lfd);
        (void)sys1(__NR_close, afd);
        return -17;
    }
    (void)sys3(__NR_mkdirat, AT_FDCWD, (long)"/dev/.aosp_runtime", 0755);
    if (sys5(__NR_mount, (long)"/dev/block/loop1", (long)"/dev/.aosp_runtime", (long)"ext4",
             (long)(MS_RDONLY | MS_NOATIME), 0) != 0) {
        (void)sys3(__NR_ioctl, lfd, (long)LOOP_CLR_FD, 0);
        (void)sys1(__NR_close, lfd);
        (void)sys1(__NR_close, afd);
        return -18;
    }
    long f_lnk = sys4(__NR_openat, AT_FDCWD, (long)"/dev/.aosp_runtime/bin/linker64", O_RDONLY | O_CLOEXEC, 0);
    long f_lib = sys4(__NR_openat, AT_FDCWD, (long)"/dev/.aosp_runtime/lib64/bionic/libc.so", O_RDONLY | O_CLOEXEC, 0);
    if (f_lnk >= 0) (void)sys1(__NR_close, f_lnk);
    if (f_lib >= 0) (void)sys1(__NR_close, f_lib);
    (void)sys1(__NR_close, lfd);
    (void)sys1(__NR_close, afd);
    if (f_lnk < 0 || f_lib < 0) {
        return -19;
    }
    return 0;
}

static int attach_vndk30_apex_loop2(long ctl_fd) {
    long afd = sys4(__NR_openat, AT_FDCWD, (long)"/system/system_ext/apex/com.android.vndk.v30.apex",
                    O_RDONLY | O_CLOEXEC, 0);
    if (afd < 0) return -30;
    long idx = sys3(__NR_ioctl, ctl_fd, (long)LOOP_CTL_GET_FREE, 0);
    if (idx != 2) {
        (void)sys1(__NR_close, afd);
        return -31;
    }
    char devtext[32];
    long dn = read_sysfs_small_at(AT_FDCWD, "/sys/class/block/loop2/dev", devtext, sizeof(devtext));
    uint32_t major = 0, minor = 0;
    if (dn <= 0 || !aosp_parse_dev(devtext, (size_t)dn, &major, &minor) || major != 7) {
        (void)sys1(__NR_close, afd);
        return -32;
    }
    uint64_t device = aosp_makedev(major, minor);
    long mk = sys4(__NR_mknodat, AT_FDCWD, (long)"/dev/block/loop2",
                   (long)(S_IFBLK | 0600), (long)device);
    if (mk != 0 && mk != -EEXIST) {
        (void)sys1(__NR_close, afd);
        return -33;
    }
    long lfd = sys4(__NR_openat, AT_FDCWD, (long)"/dev/block/loop2", O_RDONLY | O_CLOEXEC, 0);
    if (lfd < 0) {
        (void)sys1(__NR_close, afd);
        return -34;
    }
    struct stat node;
    if (sys2(__NR_fstat, lfd, (long)&node) != 0 || (node.st_mode & S_IFMT) != S_IFBLK ||
        (uint64_t)node.st_rdev != device) {
        (void)sys1(__NR_close, lfd);
        (void)sys1(__NR_close, afd);
        return -35;
    }
    if (sys3(__NR_ioctl, lfd, (long)LOOP_SET_FD, afd) != 0) {
        (void)sys1(__NR_close, lfd);
        (void)sys1(__NR_close, afd);
        return -36;
    }
    struct loop_info64 li;
    mem_zero(&li, sizeof(li));
    li.lo_offset = AOSP_VNDK30_APEX_OFFSET;
    li.lo_sizelimit = AOSP_VNDK30_APEX_SIZE;
    li.lo_flags = LO_FLAGS_AUTOCLEAR | LO_FLAGS_READ_ONLY;
    const char *label = "aosp_vndk30_apex";
    for (size_t i = 0; label[i] != '\0'; i++) {
        li.lo_file_name[i] = (uint8_t)label[i];
    }
    if (sys3(__NR_ioctl, lfd, (long)LOOP_SET_STATUS64, (long)&li) != 0) {
        (void)sys3(__NR_ioctl, lfd, (long)LOOP_CLR_FD, 0);
        (void)sys1(__NR_close, lfd);
        (void)sys1(__NR_close, afd);
        return -37;
    }
    (void)sys3(__NR_mkdirat, AT_FDCWD, (long)"/dev/.aosp_vndk30", 0755);
    if (sys5(__NR_mount, (long)"/dev/block/loop2", (long)"/dev/.aosp_vndk30", (long)"ext4",
             (long)(MS_RDONLY | MS_NOATIME), 0) != 0) {
        (void)sys3(__NR_ioctl, lfd, (long)LOOP_CLR_FD, 0);
        (void)sys1(__NR_close, lfd);
        (void)sys1(__NR_close, afd);
        return -38;
    }
    long f_chk = sys4(__NR_openat, AT_FDCWD, (long)"/dev/.aosp_vndk30/lib64/libhidlbase.so", O_RDONLY | O_CLOEXEC, 0);
    if (f_chk >= 0) (void)sys1(__NR_close, f_chk);
    (void)sys1(__NR_close, lfd);
    (void)sys1(__NR_close, afd);
    if (f_chk < 0) return -39;
    return 0;
}

static uint8_t g_prop_usb_buf[131072];

static size_t read_prop_area_snapshot(const char *path, uint8_t *dst, size_t cap) {
    long fd = sys4(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return 0;
    size_t got = 0;
    while (got < cap) {
        long r = sys3(__NR_read, fd, (long)(dst + got), (long)(cap - got));
        if (r <= 0) break;
        got += (size_t)r;
    }
    (void)sys1(__NR_close, fd);
    return got;
}
static char g_exact_file_buf[65536];
static int verify_exact_file(const char *path,const char *expected,size_t size) {
    long fd=sys4(__NR_openat,AT_FDCWD,(long)path,O_RDONLY|O_CLOEXEC,0);
    if(fd<0) return 0;
    struct stat st;
    if(size>sizeof(g_exact_file_buf) || sys2(__NR_fstat,fd,(long)&st)!=0 ||
       (st.st_mode&S_IFMT)!=S_IFREG || st.st_size!=(long)size) {sys1(__NR_close,fd);return 0;}
    size_t at=0;
    while(at<size) {
        long n=sys3(__NR_read,fd,(long)(g_exact_file_buf+at),size-at);
        if(n==-EINTR) continue;
        if(n<=0) {sys1(__NR_close,fd);return 0;}
        at+=(size_t)n;
    }
    sys1(__NR_close,fd);
    for(size_t i=0;i<size;i++)if(g_exact_file_buf[i]!=expected[i])return 0;
    return 1;
}
static int verify_closed_boot_argument(void) {
    char text[4096]; long n=read_sysfs_small_at(AT_FDCWD,"/proc/cmdline",text,sizeof(text));
    if(n<=0 || n==(long)sizeof(text)-1) return 0;
    const char *key="androidboot.init_rc=";
    const char *want="androidboot.init_rc=/system/etc/init/hw/init.rc";
    unsigned count=0;
    for(long i=0;i<n;) {
        while(i<n && (text[i]==' ' || text[i]=='\t'))i++;
        long start=i;while(i<n && text[i]!=' ' && text[i]!='\t')i++;
        size_t len=(size_t)(i-start);
        if(len>=cstr_len(key)) {
            size_t j=0;while(j<cstr_len(key) && text[start+j]==key[j])j++;
            if(j==cstr_len(key)) {
                if(len!=cstr_len(want))return 0;
                for(j=0;j<len;j++)if(text[start+j]!=want[j])return 0;
                count++;
            }
        }
    }
    return count==1;
}

static char g_init_kmsg_buf[65536];
static char g_fstab_check_buf[16384];

static void ramdata_bringup_v2_main(const long *init_sp) __attribute__((noreturn, used));

static void ramdata_bringup_v2_main(const long *init_sp) {
    struct obs_timespec t0;
    int have_t0 = (sys2(__NR_clock_gettime, CLOCK_MONOTONIC, (long)&t0) == 0);
    if (!have_t0) {
        t0.tv_sec = 0;
        t0.tv_nsec = 0;
    }
    g_pid1_t0 = t0;
    g_have_pid1_t0 = have_t0;

    (void)sys1(__NR_umask, 0);
    (void)sys4(__NR_mknodat, AT_FDCWD, (long)kDevNullPath,
               (long)(S_IFCHR | 0666), (long)linux_makedev(1U, 3U));

    long argc = init_sp[0];
    if (argc < 0 || argc > 64) argc = 0;
    char *const *orig_argv = (char *const *)(&init_sp[1]);
    char *const *orig_envp = (char *const *)(&init_sp[1 + argc + 1]);

    char *fallback_argv[2] = { (char *)kFallbackArgv0, NULL };
    char *fallback_envp[1] = { NULL };
    if (argc == 0 || orig_argv[0] == NULL) {
        orig_argv = fallback_argv;
        orig_envp = fallback_envp;
    }

    struct linux_ctx lctx;
    lctx.orig_argv = orig_argv;
    lctx.orig_envp = orig_envp;
    lctx.fsr_dirfd = -1;
    lctx.sysroot_dirfd = -1;
    lctx.active_slot_char = 0;

    struct obs_ops ops;
    ops.ctx = &lctx;
    ops.spawn_traced_child = linux_spawn_traced_child;
    ops.wait_child_nohang = linux_wait_child_nohang;
    ops.ptrace_setoptions = linux_ptrace_setoptions;
    ops.ptrace_syscall = linux_ptrace_syscall;
    ops.ptrace_getregs = linux_ptrace_getregs;
    ops.ptrace_peek_u64 = linux_ptrace_peek_u64;
    ops.kill_sigkill = linux_kill_sigkill;
    ops.clock_monotonic = linux_clock_monotonic;
    ops.sleep_ms = linux_sleep_ms;
    ops.sleep_us = linux_sleep_us;
    ops.resolve_dm_backing = linux_resolve_dm_backing;
    ops.get_active_slot_char = linux_get_active_slot_char;
    ops.on_fsr_bind_done = linux_on_fsr_bind_done;
    ops.on_system_mount_done = linux_on_system_mount_done;
    ops.on_stage2_exec = linux_on_stage2_exec;

    /*
     * Pre-open the three ramdisk .sp4 payloads BEFORE obs_run_first_stage() spawns
     * /init.stock: SwitchRoot runs FreeRamdisk("/") (init.stock 0x264210->0x264694),
     * unlinking initial-rootfs entries before execve("selinux_setup"). Holding open
     * O_RDONLY|O_CLOEXEC FDs in PID 1 retains the VFS inodes across unlink while
     * closing the child's inherited copies on successful execve("/init.stock").
     */
    long fd_host_sp = sys4(__NR_openat, AT_FDCWD, (long)"/aosp_ram_host.sp4", O_RDONLY | O_CLOEXEC, 0);
    long fd_fstab_sp = sys4(__NR_openat, AT_FDCWD, (long)"/aosp_ram_fstab.sp4", O_RDONLY | O_CLOEXEC, 0);
    if (fd_host_sp < 0 || fd_fstab_sp < 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL pre-open ramdisk config .sp4 images\n", AOSP_OVERRUN_SENTINEL_SEC);
    }

    struct obs_result res = obs_run_first_stage(
        &ops, &t0, have_t0, g_init_kmsg_buf, sizeof(g_init_kmsg_buf));

    if (!aosp_handoff_allowed(res.reached_stage2_exec_attempt,res.observer_error,res.reap_verified,lctx.sysroot_dirfd)) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL phase1 first-stage did not reach F6\n", AOSP_OVERRUN_SENTINEL_SEC);
    }

    if (sys1(__NR_fchdir, lctx.sysroot_dirfd) != 0 ||
        sys1(__NR_chroot, (long)".") != 0 ||
        sys1(__NR_chdir, (long)"/") != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL PID1 chroot into system_b\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    (void)sys1(__NR_close, lctx.sysroot_dirfd);
    lctx.sysroot_dirfd = -1;
    if (lctx.fsr_dirfd >= 0) {
        (void)sys1(__NR_close, lctx.fsr_dirfd);
        lctx.fsr_dirfd = -1;
    }

    kmsg_log("<6>aosp_persist_v1: F6 OK, locking 4 protected UFS partitions (misc/cota/spunvm/persist) & resolving userdata/metadata\n");

    if (lock_protected_and_resolve_ufs_storage() != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL 4x BLKROSET=1 lock or userdata/metadata resolve\n", AOSP_OVERRUN_SENTINEL_SEC);
    }

    if (verify_ro_logical_mounts_intact() != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL post-BLKROSET RO logical mount integrity check\n", AOSP_OVERRUN_SENTINEL_SEC);
    }

    /* Fail-closed unencrypted ext4 header/label check + direct native UFS mount of /metadata (sda11) and /data (sda25, 104 GiB) */
    if (verify_and_mount_ufs_ext4("/dev/block/.aosp_metadata", g_persist_blkro.md_major, g_persist_blkro.md_minor, "/metadata", "aosp_xr_meta") != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v2: FAIL ext4 header/label guard or mount physical /metadata\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    if (verify_and_mount_ufs_ext4("/dev/block/.aosp_userdata", g_persist_blkro.ud_major, g_persist_blkro.ud_minor, "/data", "aosp_xr_data") != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v2: FAIL ext4 header/label guard or mount physical /data (unformatted, F2FS, or encrypted?)\n", AOSP_OVERRUN_SENTINEL_SEC);
    }

    if (seed_persistent_data_first_boot() != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL idempotent first-boot seed on /data\n", AOSP_OVERRUN_SENTINEL_SEC);
    }

    kmsg_log("<6>aosp_persist_v1: 4x BLKROSET=1 verified + native UFS ext4 /data & /metadata mounted + first-boot seed OK\n");

    /* Phase 2B: Mount compact 48 MiB pure-RAM zram0 host for RO config.ext4 (frees ~1.75 GiB RAM!) */
    if (setup_zram0_ext4_host(fd_host_sp) != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL setup 48MiB zram0 ext4 host\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    (void)sys1(__NR_close, fd_host_sp);

    long bfd_fstab = -1;
    if (unpack_sp4_to_existing_path(fd_fstab_sp, "/dev/.aosp_ram/fstab.ext4", &bfd_fstab) != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL unpack RO config.ext4\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    (void)sys1(__NR_close, fd_fstab_sp);

    (void)sys4(__NR_mknodat, AT_FDCWD, (long)"/dev/loop-control",
               (long)(S_IFCHR | 0600), (long)linux_makedev(10U, 237U));
    (void)sys3(__NR_mkdirat, AT_FDCWD, (long)"/dev/block", 0755);

    long ctl_fd = sys4(__NR_openat, AT_FDCWD, (long)"/dev/loop-control", O_RDWR | O_CLOEXEC, 0);
    if (ctl_fd < 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL open /dev/loop-control\n", AOSP_OVERRUN_SENTINEL_SEC);
    }

    char loop_fstab[32];
    long held_fstab = -1;
    if (attach_loop_device(ctl_fd, bfd_fstab, 0, 1, &held_fstab, "aosp_ram_fstab", loop_fstab, sizeof(loop_fstab)) != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL attach RO loop0 config\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    if (attach_runtime_apex_loop1(ctl_fd) != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL attach RO loop1 com.android.runtime.apex\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    if (attach_vndk30_apex_loop2(ctl_fd) != 0) {
        fail_closed_at_deadline("<3>aosp_stage_c: FAIL attach RO loop2 com.android.vndk.v30.apex\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    (void)sys1(__NR_close, ctl_fd);
    (void)sys3(__NR_unlinkat, AT_FDCWD, (long)"/dev/loop-control", 0);
    (void)sys1(__NR_close, bfd_fstab);

    (void)sys3(__NR_mkdirat, AT_FDCWD, (long)"/dev/.aosp_fstab_mnt", 0755);
    if (sys5(__NR_mount, (long)loop_fstab, (long)"/dev/.aosp_fstab_mnt", (long)"ext4",
             (long)(MS_RDONLY | MS_NODEV), 0) != 0) {
        fail_closed_at_deadline("<3>aosp_persist_v1: FAIL mount RO config.ext4\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    if (sys5(__NR_mount, (long)"/dev/.aosp_fstab_mnt/fstab.qcom",
             (long)"/vendor/etc/fstab.qcom", 0, (long)MS_BIND, 0) != 0 ||
        sys5(__NR_mount, 0, (long)"/vendor/etc/fstab.qcom", 0,
             (long)(MS_BIND | MS_REMOUNT | MS_RDONLY), 0) != 0) {
        fail_closed_at_deadline("<3>aosp_ramdata_v27: FAIL bind-mount isolated /vendor/etc/fstab.qcom\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/startup.rc",
             (long)"/system/etc/init/hw/init.rc",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/etc/init/hw/init.rc",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_adbd_v1: FAIL bind closed startup\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/vendor_property_contexts",
             (long)"/vendor/etc/selinux/vendor_property_contexts",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/vendor/etc/selinux/vendor_property_contexts",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_adbd_v1: FAIL bind deduplicated vendor_property_contexts\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/system_build.prop",
             (long)"/system/build.prop",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/build.prop",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_adbd_v1: FAIL bind system_build.prop\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/system_ext_build.prop",
             (long)"/system/system_ext/etc/build.prop",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/system_ext/etc/build.prop",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_adbd_v35: FAIL bind system_ext_build.prop\n", AOSP_OVERRUN_SENTINEL_SEC);
    /* Stage C (.965): /vendor/default.prop baked directly in .965 vendor_b. */
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/empty_apex",
             (long)"/system/system_ext/apex",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/system_ext/apex",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_adbd_v2: FAIL bind empty system_ext/apex\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/adbd-unmodified",
             (long)"/system/bin/blank_screen",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/bin/blank_screen",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_adbd_v32: FAIL bind unmodified adbd onto /system/bin/blank_screen\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/llndk.libraries.30.txt",
             (long)"/dev/.aosp_vndk30/etc/llndk.libraries.30.txt",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/dev/.aosp_vndk30/etc/llndk.libraries.30.txt",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_stage_c: FAIL bind llndk.libraries.30.txt\n", AOSP_OVERRUN_SENTINEL_SEC);
    /* Stage C (.965): /vendor/etc/vintf/manifest.xml baked directly in .965 vendor_b. */
    /* Stock XR /system/bin/bootanimation preserved (2D bind-mount removed in v28). */
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/cgroups.json",
             (long)"/system/etc/cgroups.json",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/etc/cgroups.json",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v1: FAIL bind cgroups.json\n", AOSP_OVERRUN_SENTINEL_SEC);
    {
        /* Neutralize any legacy /system/system_ext/etc/public.libraries-*-wave.txt if present. */
        long dfd = sys4(__NR_openat, AT_FDCWD, (long)"/system/system_ext/etc",
                        O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (dfd >= 0) {
            static uint8_t dbuf[4096];
            for (;;) {
                long nread = sys3(__NR_getdents64, dfd, (long)dbuf, (long)sizeof(dbuf));
                if (nread <= 0) break;
                long bpos = 0;
                while (bpos + (long)sizeof(struct aosp_linux_dirent64) < nread) {
                    struct aosp_linux_dirent64 *d = (struct aosp_linux_dirent64 *)(dbuf + bpos);
                    if (d->d_reclen < (uint16_t)sizeof(struct aosp_linux_dirent64) + 2U ||
                        bpos + (long)d->d_reclen > nread) {
                        break;
                    }
                    if (aosp_is_legacy_wave_public_libs(d->d_name)) {
                        char dst[160];
                        size_t p = append_str(dst, sizeof(dst), 0, "/system/system_ext/etc/");
                        p = append_str(dst, sizeof(dst), p, d->d_name);
                        if (p + 1 >= sizeof(dst)) {
                            (void)sys1(__NR_close, dfd);
                            fail_closed_at_deadline("<3>aosp_sys_v4: FAIL wave public libs name too long\n", AOSP_OVERRUN_SENTINEL_SEC);
                        }
                        if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/empty_public_libraries.txt",
                                 (long)dst,0,MS_BIND,0)!=0 ||
                            sys5(__NR_mount,0,(long)dst,0,
                                 MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0) {
                            (void)sys1(__NR_close, dfd);
                            fail_closed_at_deadline("<3>aosp_sys_v4: FAIL bind empty_public_libraries.txt\n", AOSP_OVERRUN_SENTINEL_SEC);
                        }
                    }
                    bpos += d->d_reclen;
                }
            }
            (void)sys1(__NR_close, dfd);
        }
    }
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/aosp_sysext_init",
             (long)"/system/system_ext/etc/init",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/system_ext/etc/init",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v13: FAIL bind aosp_sysext_init\n", AOSP_OVERRUN_SENTINEL_SEC);
    /* Stage C (.965): /vendor/build.prop and /odm/etc/build.prop baked directly in .965 images. */
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/audio_hal_64",
             (long)"/vendor/bin/hw/android.hardware.audio.service",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/vendor/bin/hw/android.hardware.audio.service",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_stage_c: FAIL bind audio_hal_64_v6\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/soft_km3",
             (long)"/vendor/bin/hw/android.hardware.keymaster@4.0-service-qti",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/vendor/bin/hw/android.hardware.keymaster@4.0-service-qti",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v18: FAIL bind soft_km3\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/libkeymaster3device.so",
             (long)"/vendor/lib64/libqtikeymaster4.so",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/vendor/lib64/libqtikeymaster4.so",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v18: FAIL bind libkeymaster3device.so\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/libandroid_runtime_2d.so",
             (long)"/system/lib64/libandroid_runtime.so",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/lib64/libandroid_runtime.so",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v22: FAIL bind libandroid_runtime_2d.so\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/libcodec2_vndk_ion_sys.so",
             (long)"/system/lib64/libcodec2_vndk.so",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/lib64/libcodec2_vndk.so",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v4: FAIL bind libcodec2_vndk_ion_sys.so\n", AOSP_OVERRUN_SENTINEL_SEC);
    /* Stage C (.965): stereo-patched .965 mixer_paths_vive.xml, native MultiHAL sensors.ssc.so, and stripped VINTF fragments baked in vendor_b. */
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/enable_freeform_xr.xml",
             (long)"/product/etc/permissions/enable_freeform.xml",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/product/etc/permissions/enable_freeform.xml",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v26: FAIL bind enable_freeform_xr.xml\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/vive_displayconfig",
             (long)"/system/etc/displayconfig",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/etc/displayconfig",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v27: FAIL bind vive_displayconfig\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/vive_xr_cfg",
             (long)"/product/etc/xr",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/product/etc/xr",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v33: FAIL bind vive_xr_cfg\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/vive_opx_etc",
             (long)"/vendor/etc/opx",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/vendor/etc/opx",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v30: FAIL bind vive_opx_etc\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/libvivexr_imu_head_tracking_client.so",
             (long)"/system/lib64/libgg_emu_head_tracking_client.so",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/lib64/libgg_emu_head_tracking_client.so",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v30: FAIL bind libvivexr_imu_head_tracking_client.so\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/libvivexr_controller_tracking_client.so",
             (long)"/system/lib64/libgg_emu_controller_tracking_client.so",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/lib64/libgg_emu_controller_tracking_client.so",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v33: FAIL bind libvivexr_controller_tracking_client.so\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/com.qti.chi.override.so",
             (long)"/vendor/lib64/hw/com.qti.chi.override.so",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/vendor/lib64/hw/com.qti.chi.override.so",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_sys_v34: FAIL bind com.qti.chi.override.so\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/aosp_camera_provider",
             (long)"/vendor/bin/hw/android.hardware.camera.provider@2.4-service_64",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/vendor/bin/hw/android.hardware.camera.provider@2.4-service_64",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_stage_c: FAIL bind aosp_camera_provider\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/libvivexr_hand_joints_client.so",
             (long)"/system/lib64/libgg_emu_hand_joints_client.so",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/lib64/libgg_emu_hand_joints_client.so",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_stage_c: FAIL bind libvivexr_hand_joints_client.so\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/libvivexr_hand_gestures_client.so",
             (long)"/system/lib64/libgg_emu_hand_gestures_client.so",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/lib64/libgg_emu_hand_gestures_client.so",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_stage_c: FAIL bind libvivexr_hand_gestures_client.so\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/sensors.vive_wear.so",
             (long)"/vendor/lib64/hw/com.dsi.ant@1.0-impl.so",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/vendor/lib64/hw/com.dsi.ant@1.0-impl.so",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_stage_c: FAIL bind sensors.vive_wear.so\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/hals.conf",
             (long)"/vendor/etc/sensors/hals.conf",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/vendor/etc/sensors/hals.conf",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_stage_c: FAIL bind hals.conf\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/aosp_sysext_overlay",
             (long)"/system/system_ext/overlay",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/system_ext/overlay",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_stage_c: FAIL bind aosp_sysext_overlay\n", AOSP_OVERRUN_SENTINEL_SEC);
    if (sys5(__NR_mount,(long)"/dev/.aosp_fstab_mnt/surfaceflinger",
             (long)"/system/bin/surfaceflinger",0,MS_BIND,0)!=0 ||
        sys5(__NR_mount,0,(long)"/system/bin/surfaceflinger",0,
             MS_BIND|MS_REMOUNT|MS_RDONLY,0)!=0)
        fail_closed_at_deadline("<3>aosp_stage_c: FAIL bind surfaceflinger\n", AOSP_OVERRUN_SENTINEL_SEC);
    /* Passthrough unified into vive_horus_daemon; logwrapper untouched. */
    /* Mounted superblock holds loop0 open. */
    sys1(__NR_close, held_fstab);
    /* Keep /dev/.aosp_fstab_mnt mounted (RO, 0755) like /dev/.aosp_runtime so SELinux xattr lookups have connected dentries. */

    long ffd = sys4(__NR_openat, AT_FDCWD, (long)"/vendor/etc/fstab.qcom", O_RDONLY | O_CLOEXEC, 0);
    if (ffd < 0) {
        fail_closed_at_deadline("<3>aosp_ramdata_v27: FAIL open overlaid /vendor/etc/fstab.qcom\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    long flen = sys3(__NR_read, ffd, (long)g_fstab_check_buf, (long)(sizeof(g_fstab_check_buf) - 1));
    (void)sys1(__NR_close, ffd);
    if (flen <= 0 || !aosp_fstab_is_isolated(g_fstab_check_buf, (size_t)flen)) {
        fail_closed_at_deadline("<3>aosp_ramdata_v27: FAIL fstab isolation guard rejected /vendor/etc/fstab.qcom\n", AOSP_OVERRUN_SENTINEL_SEC);
    }

    kmsg_log("<6>aosp_persist_v1: ALL GUARDS VERIFIED (4x BLKROSET=1 + RO logical OK + native UFS ext4 /data & /metadata + RO config loop0); execve selinux_setup as PID 1\n");

    if(!verify_exact_file("/vendor/etc/fstab.qcom",aosp_isolated_fstab,sizeof(aosp_isolated_fstab)-1) ||
       !verify_exact_file("/system/etc/init/hw/init.rc",aosp_closed_startup,sizeof(aosp_closed_startup)-1) ||
       !verify_closed_boot_argument())
        fail_closed_at_deadline("<3>aosp_ramdata_v27: FAIL exact closed startup admission\n", AOSP_OVERRUN_SENTINEL_SEC);

    /* Enforce bounded pre-execve budget (<= 8.0s), then spawn 75s pre-execve kernel-domain watchdog
     * (allowed CAP_SYS_BOOT under enforcing SELinux) before handing off to stock A14 selinux_setup. */
    struct obs_timespec t_pre = { 0, 0 };
    int have_pre = (sys2(__NR_clock_gettime, CLOCK_MONOTONIC, (long)&t_pre) == 0);
    if (!aosp_pre_execve_within_budget(g_have_pid1_t0, g_pid1_t0.tv_sec, g_pid1_t0.tv_nsec,
                                       have_pre, t_pre.tv_sec, t_pre.tv_nsec)) {
        fail_closed_at_deadline("<3>aosp_adbd_v2: FAIL pre-execve timing budget exceeded or clock unavailable\n", AOSP_OVERRUN_SENTINEL_SEC);
    }

    /* Pre-open RAM /data/local/tmp/adbd_diag (u:object_r:shell_data_file:s0) for watchdog child (no O_CLOEXEC, closed in parent). */
    long diag_fd = sys4(__NR_openat, AT_FDCWD, (long)"/data/local/tmp/adbd_diag", O_RDONLY, 0);
    long wd_pid = sys5(__NR_clone, SIGCHLD, 0, 0, 0, 0);
    if (wd_pid < 0) {
        if (diag_fd >= 0) (void)sys1(__NR_close, diag_fd);
        fail_closed_at_deadline("<3>aosp_adbd_v2: FAIL spawn pre-execve watchdog\n", AOSP_OVERRUN_SENTINEL_SEC);
    }
    if (wd_pid == 0) {
        /* Bounded 120s boot-only watchdog child in u:r:kernel:s0; auto-disarmed by aosp_postboot on sys.boot_completed=1. */
        struct aosp_wd_ops w_ops = { NULL, linux_timer_clock_monotonic, linux_wd_sleep_rel };
        enum aosp_wd_reason reason = aosp_watchdog_wait_before_reboot(&w_ops, 120U);
        if (reason == AOSP_WD_EXPIRED) {
            unsigned slot = 0U;
            char code = '0';
            (void)code;
            {
                size_t n_usb = read_prop_area_snapshot(
                    "/dev/__properties__/u:object_r:usb_control_prop:s0",
                    g_prop_usb_buf, sizeof(g_prop_usb_buf));
                if (aosp_prop_equals(g_prop_usb_buf, n_usb, "sys.usb.state", "adb")) {
                    slot = 4U; /* +12s: ffs.ready=1 fired & UDC written */
                } else if (aosp_prop_equals(g_prop_usb_buf, n_usb, "sys.usb.state", "adbd_running")) {
                    slot = 3U; /* +9s: adbd running, ffs not ready */
                } else if (aosp_prop_equals(g_prop_usb_buf, n_usb, "sys.usb.state", "adbd_restarting")) {
                    slot = 2U; /* +6s: adbd restarting */
                } else if (aosp_prop_equals(g_prop_usb_buf, n_usb, "persist.sys.usb.usbradio.config", "logd_running")) {
                    slot = 1U; /* +3s: logd running, adbd never started */
                } else {
                    slot = 0U; /* +0s: pre-logd */
                }
            }
            uint32_t extra = slot * 3U;
            if (extra) (void)aosp_watchdog_wait_before_reboot(&w_ops, extra);
        }
        static const char kWdBootArg[] = "bootloader";
        (void)sys4(__NR_reboot,
                   (long)(uint32_t)LINUX_REBOOT_MAGIC1,
                   (long)(uint32_t)LINUX_REBOOT_MAGIC2,
                   (long)(uint32_t)LINUX_REBOOT_CMD_RESTART2,
                   (long)kWdBootArg);
        struct obs_timespec hts = { 1, 0 };
        for (;;) (void)sys2(__NR_nanosleep, (long)&hts, 0);
    }
    if (diag_fd >= 0) (void)sys1(__NR_close, diag_fd);
    /* Parent checks openat/write/close of /dev/.aosp_wd_pid; on any error, kills child and fails closed. */
    {
        char pbuf[24];
        size_t plen = append_u32(pbuf, sizeof(pbuf), 0, (uint32_t)wd_pid);
        plen = append_str(pbuf, sizeof(pbuf), plen, "\n");
        long pfd = sys4(__NR_openat, AT_FDCWD, (long)"/dev/.aosp_wd_pid",
                        O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        long wn = (pfd >= 0) ? sys3(__NR_write, pfd, (long)pbuf, (long)plen) : -1;
        long cl = (pfd >= 0) ? sys1(__NR_close, pfd) : -1;
        if (pfd < 0 || wn != (long)plen || cl != 0) {
            (void)sys2(__NR_kill, wd_pid, SIGKILL);
            (void)sys4(__NR_wait4, wd_pid, 0, 0, 0);
            (void)sys3(__NR_unlinkat, AT_FDCWD, (long)"/dev/.aosp_wd_pid", 0);
            fail_closed_at_deadline("<3>aosp_adbd_v3: FAIL persist /dev/.aosp_wd_pid\n", AOSP_OVERRUN_SENTINEL_SEC);
        }
    }

    static char s_init_path[] = "/system/bin/init";
    static char s_selinux_arg[] = "selinux_setup";
    char *s2_argv[3] = { s_init_path, s_selinux_arg, NULL };
    char *const *s2_envp = g_have_stage2_envp ? (char *const *)g_stage2_envp : orig_envp;

    (void)sys3(__NR_execve, (long)s_init_path, (long)s2_argv, (long)s2_envp);
    fail_closed_at_deadline("<3>aosp_ramdata_v27: FAIL execve(/system/bin/init, selinux_setup)\n", AOSP_OVERRUN_SENTINEL_SEC);
}

__asm__(
    ".text\n"
    ".global _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "    mov x0, sp\n"
    "    and sp, x0, #-16\n"
    "    mov x29, #0\n"
    "    mov x30, #0\n"
    "    b ramdata_bringup_v2_main\n"
);
