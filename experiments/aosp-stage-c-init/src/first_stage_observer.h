/*
 * AOSP XR First-Stage-Only Direct-kmsg Observer & Classifier (first-stage-diag-v2.6)
 *
 * Key upgrades over v2.5 (from stock .738 SwitchRoot disassembly at 0x263fc0/0x26d718):
 *   1. Allows SwitchRoot("/first_stage_ramdisk") MS_MOVE targets
 *      (/first_stage_ramdisk/{dev,dev/pts,proc,sys,sys/fs/selinux,mnt,apex,debug_ramdisk})
 *      and SwitchRoot("/system") nested virtual targets (/system/{dev/pts,sys/fs/selinux,...}).
 *   2. Captures a live dirfd to /first_stage_ramdisk on its MS_BIND exit so PID-1's
 *      sysfs DM backing resolver still resolves /dev/block/dm-N and /sys/dev/block entries
 *      after PID-2 moves /dev and /sys into /first_stage_ramdisk and chroots.
 *   3. Tracks delivered fatal signals + expanded InitFatalReboot kmsg markers.
 *   4. Splits OBS into OBS_MOUNT (16s) vs OBS_OTHER (20s) for instant attribution
 *      if any observer barrier ever trips.
 */

#ifndef AOSP_FIRST_STAGE_OBSERVER_V2_7_H
#define AOSP_FIRST_STAGE_OBSERVER_V2_7_H

#include <stddef.h>
#include <stdint.h>

#define DIAG_V23_TRACE_BUDGET_SEC 15
#define DIAG_V23_OVERFLOW_SENTINEL_SEC 52
#define DIAG_V23_MAX_CLOCK_FAIL_ITERS 40000
#define DIAG_V23_MAX_ACTIVE_SYSCALLS 1000000
#define DIAG_V23_IDLE_SPIN_BEFORE_SLEEP 32
#define DIAG_V23_IDLE_SLEEP_US 200
#define DIAG_V23_REAP_MAX_POLLS 60
#define DIAG_V23_MAX_IOVECS 16
#define DIAG_V23_MAX_SINGLE_WRITE_CAPTURE 4096

/* AArch64 Linux syscall numbers & constants (portable for host testing). */
#define OBS_NR_DUP 23
#define OBS_NR_DUP3 24
#define OBS_NR_FCNTL 25
#define OBS_NR_MOUNT 40
#define OBS_NR_OPENAT 56
#define OBS_NR_CLOSE 57
#define OBS_NR_WRITE 64
#define OBS_NR_WRITEV 66
#define OBS_NR_REBOOT 142
#define OBS_NR_CLONE 220
#define OBS_NR_EXECVE 221
#define OBS_NR_EXECVEAT 281
#define OBS_NR_CLONE3 435

#define OBS_F_DUPFD 0UL
#define OBS_F_DUPFD_CLOEXEC 1030UL

#define OBS_MS_RDONLY 1UL
#define OBS_MS_REMOUNT 32UL
#define OBS_MS_BIND 4096UL
#define OBS_MS_MOVE 8192UL
#define OBS_MS_UNBINDABLE (1UL << 17)
#define OBS_MS_PRIVATE (1UL << 18)
#define OBS_MS_SLAVE (1UL << 19)
#define OBS_MS_SHARED (1UL << 20)

#define OBS_LINUX_REBOOT_MAGIC1 0xfee1deadU

#define OBS_SIGTRAP 5
#define OBS_SIGKILL 9
#define OBS_SIGSTOP 19

#define OBS_PTRACE_O_TRACESYSGOOD 0x00000001UL
#define OBS_PTRACE_O_TRACEFORK 0x00000002UL
#define OBS_PTRACE_O_TRACEVFORK 0x00000004UL
#define OBS_PTRACE_O_TRACECLONE 0x00000008UL
#define OBS_PTRACE_O_TRACEEXEC 0x00000010UL
#define OBS_PTRACE_O_EXITKILL 0x00100000UL

#define OBS_PTRACE_EVENT_FORK 1U
#define OBS_PTRACE_EVENT_VFORK 2U
#define OBS_PTRACE_EVENT_CLONE 3U
#define OBS_PTRACE_EVENT_EXEC 4U

#define OBS_ECHILD 10
#define OBS_EINTR 4

#define OBS_WIFEXITED(s) (((s) & 0x7f) == 0)
#define OBS_WEXITSTATUS(s) (((s) >> 8) & 0xff)
#define OBS_WIFSIGNALED(s) (((signed char)(((s) & 0x7f) + 1) >> 1) > 0)
#define OBS_WTERMSIG(s) ((s) & 0x7f)
#define OBS_WIFSTOPPED(s) (((s) & 0xff) == 0x7f)
#define OBS_WSTOPSIG(s) (((s) >> 8) & 0xff)
#define OBS_PTRACE_EVENT(s) (((s) >> 16) & 0xffff)

enum diag_v23_bucket {
    DIAG_V23_OBS_MOUNT_BLOCKED = 1,
    DIAG_V23_OBS_ERROR = 2,
    DIAG_V23_F1_EXITED_OR_SIGNALED_NO_REBOOT = 3,
    DIAG_V23_F2_REBOOT_EARLY_OR_UNCATALOGUED = 4,
    DIAG_V23_F3_AVB_OR_VBMETA_FAIL = 5,
    DIAG_V23_F4_LOGICAL_SUPER_MAP_FAIL = 6,
    DIAG_V23_F5_VERITY_OR_RO_MOUNT_FAIL = 7,
    DIAG_V23_F6_SWITCHROOT_OR_STAGE2_EXEC = 8,
    DIAG_V23_F7_TRACE_TIMEOUT_8S = 9,
};

enum obs_reason_code {
    OBS_REASON_NONE = 0,
    OBS_REASON_CLONE_FAILED = 1,
    OBS_REASON_ATTACH_STOP_WAIT_ERROR = 2,
    OBS_REASON_ATTACH_TIMEOUT = 3,
    OBS_REASON_CHILD_SETUP_FAILED = 4,
    OBS_REASON_SETOPTIONS_FAILED = 5,
    OBS_REASON_INITIAL_RESUME_FAILED = 6,
    OBS_REASON_EXEC_STOCK_INIT_FAILED = 7,
    OBS_REASON_UNEXPECTED_INITIAL_EXEC = 8,
    OBS_REASON_WAIT_ERROR = 9,
    OBS_REASON_GETREGSET_FAILED = 10,
    OBS_REASON_PEEK_FAILED = 11,
    OBS_REASON_RESUME_FAILED = 12,
    OBS_REASON_BLOCKED_DESCENDANT = 13,
    OBS_REASON_BLOCKED_MOUNT = 14,
    OBS_REASON_BLOCKED_UNEXPECTED_EXEC = 15,
    OBS_REASON_REAP_FAILED = 16,
    OBS_REASON_TARGET_REBOOT_SYSCALL = 17,
    OBS_REASON_TARGET_EXITED = 18,
    OBS_REASON_TARGET_SIGNALED = 19,
    OBS_REASON_MILESTONE_STAGE2_EXEC = 20,
    OBS_REASON_TRACE_TIMEOUT = 21,
};

struct obs_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

struct obs_pt_regs {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
};

struct obs_result {
    enum diag_v23_bucket bucket;
    enum obs_reason_code reason;
    int stock_init_exec_confirmed;
    int target_failed;
    int saw_reboot_syscall;
    int child_exited;
    int child_exit_status;
    int child_signaled;
    int child_term_sig;
    int reached_stage2_exec_attempt;
    int observer_error;
    int reap_verified;
    int kmsg_open_count;
    size_t captured_kmsg_len;
};

struct obs_ops {
    void *ctx;
    long (*spawn_traced_child)(void *ctx);
    long (*wait_child_nohang)(void *ctx, long pid, int *status_out);
    long (*ptrace_setoptions)(void *ctx, long pid, uint64_t opts);
    long (*ptrace_syscall)(void *ctx, long pid, long sig);
    long (*ptrace_getregs)(void *ctx, long pid, struct obs_pt_regs *regs_out);
    int (*ptrace_peek_u64)(void *ctx, long pid, uint64_t aligned_addr, uint64_t *out);
    long (*kill_sigkill)(void *ctx, long pid);
    int (*clock_monotonic)(void *ctx, struct obs_timespec *out);
    void (*sleep_ms)(void *ctx, int64_t ms);
    void (*sleep_us)(void *ctx, int64_t us);
    int (*resolve_dm_backing)(void *ctx,
                              const char *source_path,
                              char *dm_name_out,
                              size_t dm_name_cap,
                              int *is_ro_out);
    char (*get_active_slot_char)(void *ctx);
    void (*on_fsr_bind_done)(void *ctx);
    void (*on_system_mount_done)(void *ctx);
    void (*on_stage2_exec)(void *ctx, long child_pid, uint64_t envp_addr);
};

static inline int64_t diag_v23_bucket_delay_sec(enum diag_v23_bucket b) {
    switch (b) {
        case DIAG_V23_OBS_MOUNT_BLOCKED:
            return 16;
        case DIAG_V23_OBS_ERROR:
            return 20;
        case DIAG_V23_F1_EXITED_OR_SIGNALED_NO_REBOOT:
            return 24;
        case DIAG_V23_F2_REBOOT_EARLY_OR_UNCATALOGUED:
            return 28;
        case DIAG_V23_F3_AVB_OR_VBMETA_FAIL:
            return 32;
        case DIAG_V23_F4_LOGICAL_SUPER_MAP_FAIL:
            return 36;
        case DIAG_V23_F5_VERITY_OR_RO_MOUNT_FAIL:
            return 40;
        case DIAG_V23_F6_SWITCHROOT_OR_STAGE2_EXEC:
            return 44;
        case DIAG_V23_F7_TRACE_TIMEOUT_8S:
            return 48;
        default:
            return DIAG_V23_OVERFLOW_SENTINEL_SEC;
    }
}

static inline int obs_streq(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) {
            return 0;
        }
        i++;
    }
    return a[i] == b[i];
}

static inline int obs_starts_with(const char *s, const char *prefix) {
    size_t i = 0;
    while (prefix[i] != '\0') {
        if (s[i] != prefix[i]) {
            return 0;
        }
        i++;
    }
    return 1;
}

static inline int obs_contains_bytes(const char *hay, size_t hay_len, const char *needle) {
    if (!hay || !needle || hay_len == 0) {
        return 0;
    }
    size_t nlen = 0;
    while (needle[nlen] != '\0') {
        nlen++;
    }
    if (nlen == 0 || nlen > hay_len) {
        return 0;
    }
    size_t limit = hay_len - nlen;
    for (size_t i = 0; i <= limit; i++) {
        size_t j = 0;
        while (j < nlen && hay[i + j] == needle[j]) {
            j++;
        }
        if (j == nlen) {
            return 1;
        }
    }
    return 0;
}

static inline int obs_contains_any(const char *hay, size_t hay_len,
                                   const char *const *needles, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (obs_contains_bytes(hay, hay_len, needles[i])) {
            return 1;
        }
    }
    return 0;
}

static inline int obs_ts_reached(const struct obs_timespec *now,
                                 const struct obs_timespec *deadline) {
    if (now->tv_sec > deadline->tv_sec) {
        return 1;
    }
    if (now->tv_sec == deadline->tv_sec && now->tv_nsec >= deadline->tv_nsec) {
        return 1;
    }
    return 0;
}

static inline int obs_read_tracee_cstr(const struct obs_ops *ops,
                                       long pid,
                                       uint64_t addr,
                                       char *dst,
                                       size_t max_len) {
    if (!ops || !ops->ptrace_peek_u64 || !dst || max_len == 0) {
        return -1;
    }
    dst[0] = '\0';
    if (addr == 0) {
        return -1;
    }

    size_t pos = 0;
    uint64_t cur = addr;
    while (pos + 1 < max_len) {
        uint64_t aligned = cur & ~7ULL;
        size_t skip = (size_t)(cur - aligned);
        uint64_t word = 0;
        if (ops->ptrace_peek_u64(ops->ctx, pid, aligned, &word) != 0) {
            dst[0] = '\0';
            return -1;
        }
        for (size_t b = skip; b < 8 && pos + 1 < max_len; b++) {
            char c = (char)((word >> (b * 8)) & 0xffU);
            dst[pos] = c;
            if (c == '\0') {
                return 0;
            }
            pos++;
        }
        cur = aligned + 8ULL;
    }
    dst[pos] = '\0';
    return -1;
}

/*
 * Copies up to `count` raw bytes from tracee memory into `dst[dst_len .. dst_cap-1]`.
 * Best-effort cap for log capture: returns bytes appended (0 if addr==0 or full or peek error).
 */
static inline size_t obs_capture_tracee_bytes(const struct obs_ops *ops,
                                              long pid,
                                              uint64_t addr,
                                              size_t count,
                                              char *dst,
                                              size_t dst_len,
                                              size_t dst_cap) {
    if (!ops || !ops->ptrace_peek_u64 || !dst || addr == 0 || count == 0 || dst_len + 1 >= dst_cap) {
        return 0;
    }
    size_t avail = (dst_cap - 1) - dst_len;
    if (count > DIAG_V23_MAX_SINGLE_WRITE_CAPTURE) {
        count = DIAG_V23_MAX_SINGLE_WRITE_CAPTURE;
    }
    if (count > avail) {
        count = avail;
    }

    size_t copied = 0;
    uint64_t cur = addr;
    while (copied < count) {
        uint64_t aligned = cur & ~7ULL;
        size_t skip = (size_t)(cur - aligned);
        uint64_t word = 0;
        if (ops->ptrace_peek_u64(ops->ctx, pid, aligned, &word) != 0) {
            break;
        }
        for (size_t b = skip; b < 8 && copied < count; b++) {
            dst[dst_len + copied] = (char)((word >> (b * 8)) & 0xffU);
            copied++;
        }
        cur = aligned + 8ULL;
    }
    dst[dst_len + copied] = '\0';
    return copied;
}

static inline int obs_is_allowed_virtual_target(const char *t) {
    return obs_streq(t, "/dev") ||
           obs_streq(t, "/dev/pts") ||
           obs_streq(t, "/proc") ||
           obs_streq(t, "/sys") ||
           obs_streq(t, "/mnt") ||
           obs_streq(t, "/mnt/vendor") ||
           obs_streq(t, "/mnt/product") ||
           obs_streq(t, "/debug_ramdisk") ||
           obs_streq(t, "/apex") ||
           obs_streq(t, "/first_stage_ramdisk");
}

static inline int obs_is_allowed_candidate_ro_target(const char *t) {
    return obs_streq(t, "/system") ||
           obs_streq(t, "/product") ||
           obs_streq(t, "/vendor") ||
           obs_streq(t, "/odm");
}

/* Strictly parses whitespace-delimited androidboot.slot_suffix=_a|_b from /proc/cmdline.
 * Returns 'a' or 'b' if seen exactly once with valid value; returns 0 (fail closed) otherwise. */
static inline char obs_parse_cmdline_slot_char(const char *cmdline, size_t len) {
    if (!cmdline || len == 0) {
        return 0;
    }
    static const char kKey[] = "androidboot.slot_suffix=";
    const size_t kKeyLen = sizeof(kKey) - 1U;
    char found = 0;
    size_t i = 0;
    while (i < len) {
        while (i < len && (cmdline[i] == ' ' || cmdline[i] == '\t' ||
                           cmdline[i] == '\n' || cmdline[i] == '\r')) {
            i++;
        }
        if (i >= len) break;
        size_t start = i;
        while (i < len && cmdline[i] != ' ' && cmdline[i] != '\t' &&
               cmdline[i] != '\n' && cmdline[i] != '\r') {
            i++;
        }
        size_t tok_len = i - start;
        if (tok_len >= kKeyLen) {
            int prefix_ok = 1;
            for (size_t j = 0; j < kKeyLen; j++) {
                if (cmdline[start + j] != kKey[j]) {
                    prefix_ok = 0;
                    break;
                }
            }
            if (prefix_ok) {
                if (found != 0 || tok_len != kKeyLen + 2U || cmdline[start + kKeyLen] != '_') {
                    return 0;
                }
                char c = cmdline[start + kKeyLen + 1U];
                if (c != 'a' && c != 'b') {
                    return 0;
                }
                found = c;
            }
        }
    }
    return found;
}

static inline int obs_dm_name_matches_target_for_slot(const char *target,
                                                    const char *dm_name,
                                                    char slot_char) {
    if (!target || !dm_name || dm_name[0] == '\0' || (slot_char != 'a' && slot_char != 'b')) {
        return 0;
    }
    if (obs_streq(target, "/system")) {
        return obs_streq(dm_name, "vroot") ||
               obs_streq(dm_name, "system") ||
               obs_streq(dm_name, "system-verity") ||
               (slot_char == 'a'
                    ? (obs_streq(dm_name, "system_a") || obs_streq(dm_name, "system_a-verity"))
                    : (obs_streq(dm_name, "system_b") || obs_streq(dm_name, "system_b-verity")));
    }
    if (obs_streq(target, "/product")) {
        return obs_streq(dm_name, "product") ||
               obs_streq(dm_name, "product-verity") ||
               (slot_char == 'a'
                    ? (obs_streq(dm_name, "product_a") || obs_streq(dm_name, "product_a-verity"))
                    : (obs_streq(dm_name, "product_b") || obs_streq(dm_name, "product_b-verity")));
    }
    if (obs_streq(target, "/vendor")) {
        return obs_streq(dm_name, "vendor") ||
               obs_streq(dm_name, "vendor-verity") ||
               (slot_char == 'a'
                    ? (obs_streq(dm_name, "vendor_a") || obs_streq(dm_name, "vendor_a-verity"))
                    : (obs_streq(dm_name, "vendor_b") || obs_streq(dm_name, "vendor_b-verity")));
    }
    if (obs_streq(target, "/odm")) {
        return obs_streq(dm_name, "odm") ||
               obs_streq(dm_name, "odm-verity") ||
               (slot_char == 'a'
                    ? (obs_streq(dm_name, "odm_a") || obs_streq(dm_name, "odm_a-verity"))
                    : (obs_streq(dm_name, "odm_b") || obs_streq(dm_name, "odm_b-verity")));
    }
    return 0;
}

static inline int obs_dm_name_matches_target(const char *target, const char *dm_name) {
    return obs_dm_name_matches_target_for_slot(target, dm_name, 'a') ||
           obs_dm_name_matches_target_for_slot(target, dm_name, 'b');
}

static inline int obs_verify_dm_backing_for_target(const struct obs_ops *ops,
                                                   const char *source_or_null,
                                                   const char *target) {
    if (!ops || !ops->resolve_dm_backing || !source_or_null || source_or_null[0] == '\0') {
        return 0;
    }
    size_t slen = 0;
    while (source_or_null[slen] != '\0') {
        slen++;
    }
    if (obs_contains_bytes(source_or_null, slen, "..")) {
        return 0;
    }
    char dm_name[64];
    int is_ro = 0;
    dm_name[0] = '\0';
    if (ops->resolve_dm_backing(ops->ctx, source_or_null, dm_name, sizeof(dm_name), &is_ro) != 0) {
        return 0;
    }
    if (is_ro != 1) {
        return 0;
    }
    if (ops->get_active_slot_char) {
        char slot_char = ops->get_active_slot_char(ops->ctx);
        return obs_dm_name_matches_target_for_slot(target, dm_name, slot_char);
    }
    return obs_dm_name_matches_target(target, dm_name);
}

static inline int obs_is_allowed_switchroot_target(const char *t) {
    return obs_streq(t, "/") ||
           obs_streq(t, ".") ||
           obs_streq(t, "/system") ||
           obs_streq(t, "/first_stage_ramdisk") ||
           obs_streq(t, "/first_stage_ramdisk/dev") ||
           obs_streq(t, "/first_stage_ramdisk/dev/pts") ||
           obs_streq(t, "/first_stage_ramdisk/proc") ||
           obs_streq(t, "/first_stage_ramdisk/sys") ||
           obs_streq(t, "/first_stage_ramdisk/sys/fs/selinux") ||
           obs_streq(t, "/first_stage_ramdisk/mnt") ||
           obs_streq(t, "/first_stage_ramdisk/mnt/vendor") ||
           obs_streq(t, "/first_stage_ramdisk/mnt/product") ||
           obs_streq(t, "/first_stage_ramdisk/apex") ||
           obs_streq(t, "/first_stage_ramdisk/debug_ramdisk") ||
           obs_streq(t, "/system/first_stage_ramdisk") ||
           obs_streq(t, "/system/dev") ||
           obs_streq(t, "/system/dev/pts") ||
           obs_streq(t, "/system/proc") ||
           obs_streq(t, "/system/sys") ||
           obs_streq(t, "/system/sys/fs/selinux") ||
           obs_streq(t, "/system/mnt") ||
           obs_streq(t, "/system/mnt/vendor") ||
           obs_streq(t, "/system/mnt/product") ||
           obs_streq(t, "/system/product") ||
           obs_streq(t, "/system/vendor") ||
           obs_streq(t, "/system/odm") ||
           obs_streq(t, "/system/apex") ||
           obs_streq(t, "/system/debug_ramdisk");
}

static inline int obs_mount_is_allowed(const struct obs_ops *ops,
                                       const char *source_or_null,
                                       const char *target,
                                       const char *fstype_or_null,
                                       uint64_t flags) {
    if (!target || target[0] == '\0') {
        return 0;
    }
    size_t tlen = 0;
    while (target[tlen] != '\0') {
        tlen++;
    }
    if (obs_contains_bytes(target, tlen, "..")) {
        return 0;
    }
    if (obs_streq(target, "/metadata") || obs_starts_with(target, "/metadata/") ||
        obs_streq(target, "/data") || obs_starts_with(target, "/data/")) {
        return 0;
    }

    if (flags & OBS_MS_REMOUNT) {
        if ((flags & OBS_MS_RDONLY) == 0) {
            return 0;
        }
        return obs_is_allowed_candidate_ro_target(target) || obs_streq(target, "/");
    }

    uint64_t tree_ops = OBS_MS_MOVE | OBS_MS_BIND | OBS_MS_SLAVE |
                        OBS_MS_PRIVATE | OBS_MS_SHARED | OBS_MS_UNBINDABLE;
    if (flags & tree_ops) {
        if (source_or_null && source_or_null[0] != '\0') {
            if (obs_streq(source_or_null, "/metadata") ||
                obs_starts_with(source_or_null, "/metadata/") ||
                obs_streq(source_or_null, "/data") ||
                obs_starts_with(source_or_null, "/data/")) {
                return 0;
            }
        }
        return obs_is_allowed_switchroot_target(target);
    }

    if (!fstype_or_null || fstype_or_null[0] == '\0') {
        return 0;
    }

    if (obs_streq(fstype_or_null, "selinuxfs")) {
        return obs_streq(target, "/sys/fs/selinux");
    }

    if (obs_streq(fstype_or_null, "tmpfs") ||
        obs_streq(fstype_or_null, "proc") ||
        obs_streq(fstype_or_null, "sysfs") ||
        obs_streq(fstype_or_null, "devpts")) {
        return obs_is_allowed_virtual_target(target);
    }

    if (obs_streq(fstype_or_null, "ext4")) {
        if ((flags & OBS_MS_RDONLY) == 0) {
            return 0;
        }
        if (!obs_is_allowed_candidate_ro_target(target)) {
            return 0;
        }
        return obs_verify_dm_backing_for_target(ops, source_or_null, target);
    }

    return 0;
}

static inline int obs_kill_and_verify_reap(const struct obs_ops *ops,
                                           long child_pid,
                                           int already_reaped) {
    if (child_pid <= 0 || already_reaped) {
        return 1;
    }
    (void)ops->kill_sigkill(ops->ctx, -child_pid);
    (void)ops->kill_sigkill(ops->ctx, child_pid);

    for (int i = 0; i < DIAG_V23_REAP_MAX_POLLS; i++) {
        int st = 0;
        long w = ops->wait_child_nohang(ops->ctx, child_pid, &st);
        if (w == child_pid) {
            if (OBS_WIFEXITED(st) || OBS_WIFSIGNALED(st)) {
                return 1;
            }
            (void)ops->kill_sigkill(ops->ctx, child_pid);
        } else if (w == -OBS_ECHILD) {
            return 1;
        } else if (w == -OBS_EINTR) {
            continue;
        } else if (w < 0) {
            return 0;
        }
        ops->sleep_ms(ops->ctx, 5);
    }
    return 0;
}

/*
 * Classifies bytes captured directly from /init.stock's own /dev/kmsg write/writev calls.
 * Precedence:
 *   1. SwitchRoot failure -> F6
 *   2. AVB / vbmeta failure -> F3 (checked BEFORE generic outer mount error!)
 *   3. Logical / super / device-mapper failure -> F4 (checked BEFORE generic outer mount error!)
 *   4. dm-verity or ext4 mount failure -> F5
 *   5. Otherwise: if child exited/signaled without SYS_reboot -> F1; else SYS_reboot -> F2.
 */
static inline enum diag_v23_bucket obs_classify_captured_init_kmsg(const char *buf,
                                                                   size_t len,
                                                                   int saw_reboot_syscall) {
    if (buf && len > 0) {
        static const char *const kSwitchRootPatterns[] = {
            "Unable to move root mount to new_root",
            "Could not chdir to new_root",
            "Unable to chroot to new root",
            "Unable to move mount at '",
            "execv(\"/system/bin/init\")",
        };
        if (obs_contains_any(buf, len, kSwitchRootPatterns,
                             sizeof(kSwitchRootPatterns) / sizeof(kSwitchRootPatterns[0]))) {
            return DIAG_V23_F6_SWITCHROOT_OR_STAGE2_EXEC;
        }

        static const char *const kAvbPatterns[] = {
            "Failed to open AvbHandle",
            "VerifyVbmetaImages failed",
            "LoadAndVerifyVbmetaByPath failed",
            "Error verifying vbmeta image",
            "Failed to load vbmeta",
            "Missing vbmeta partitions",
            "vbmeta digest mismatch",
            "total vbmeta size mismatch",
            "Failed to read vbmeta",
            "Error loading vbmeta data",
            "Invalid vbmeta size in footer",
            "Failed to get vbmeta header",
            "Failed to read vbmeta partitions",
            "No vbmeta images",
            "chained vbmeta image has non-zero flags",
            "Failed to create AvbVerifier",
            "Failed to load offline vbmeta",
            "Partitions can't be verified at boot",
            "Failed to verify",
            "avb_keys=",
            "Skipped setting INIT_AVB_VERSION",
        };
        if (obs_contains_any(buf, len, kAvbPatterns,
                             sizeof(kAvbPatterns) / sizeof(kAvbPatterns[0]))) {
            return DIAG_V23_F3_AVB_OR_VBMETA_FAIL;
        }

        static const char *const kLogicalPatterns[] = {
            "Could not locate logical partition tables",
            "Could not read logical partition metadata",
            "Could not create logical partition",
            "Logical partition metadata has",
            "Logical partition metadata overlaps",
            "Metadata does not specify a super device",
            "Failed to open device-mapper",
            "Failed to resolve logical device path",
            "Could not find partition group",
            "Out of memory reading logical partition tables",
            "Unable to complete device-mapper table",
            "Device logical block size is misaligned",
            "Device-mapper table must start at logical sector 0",
        };
        if (obs_contains_any(buf, len, kLogicalPatterns,
                             sizeof(kLogicalPatterns) / sizeof(kLogicalPatterns[0]))) {
            return DIAG_V23_F4_LOGICAL_SUPER_MAP_FAIL;
        }

        static const char *const kVerityMountPatterns[] = {
            "Failed to create verity device",
            "Couldn't create verity device",
            "Couldn't get verity device",
            "Failed to setup verity for",
            "Failed to load verity table",
            "Failed to construct verity table",
            "Failed to add verity target",
            "Failed to get verity metadata",
            "Failed to format verity parameters",
            "Failed to mount /system",
            "Failed to mount ",
            "Failed to mount required partitions early",
            "Invalid ext4 superblock on",
            "Invalid f2fs superblock on",
            "dm-verity device corrupted",
            "Unknown verity mode",
            "Unknown androidboot.veritymode",
        };
        if (obs_contains_any(buf, len, kVerityMountPatterns,
                             sizeof(kVerityMountPatterns) / sizeof(kVerityMountPatterns[0]))) {
            return DIAG_V23_F5_VERITY_OR_RO_MOUNT_FAIL;
        }
    }

    return saw_reboot_syscall
               ? DIAG_V23_F2_REBOOT_EARLY_OR_UNCATALOGUED
               : DIAG_V23_F1_EXITED_OR_SIGNALED_NO_REBOOT;
}

static inline int obs_kmsg_shows_fatal_error(const char *buf, size_t len) {
    if (!buf || len == 0) {
        return 0;
    }
    enum diag_v23_bucket b = obs_classify_captured_init_kmsg(buf, len, 0);
    if (b == DIAG_V23_F3_AVB_OR_VBMETA_FAIL ||
        b == DIAG_V23_F4_LOGICAL_SUPER_MAP_FAIL ||
        b == DIAG_V23_F5_VERITY_OR_RO_MOUNT_FAIL ||
        b == DIAG_V23_F6_SWITCHROOT_OR_STAGE2_EXEC) {
        return 1;
    }
    static const char *const kFatalMarkers[] = {
        "Failed",
        "failed",
        "Could not",
        "Couldn't",
        "couldn't",
        "Unable to",
        "Cannot",
        "cannot",
        "Can't",
        "can't",
        "Check failed",
        "Fatal",
        "fatal",
        "aborting",
        "Aborting",
        "InitFatalReboot",
        "Error",
        "error",
        "mismatch",
        "Corrupt",
        "corrupt",
        "Invalid",
        "Missing",
    };
    return obs_contains_any(buf, len, kFatalMarkers,
                            sizeof(kFatalMarkers) / sizeof(kFatalMarkers[0]));
}

static inline int obs_deadline_expired(const struct obs_ops *ops,
                                       int have_clock,
                                       const struct obs_timespec *deadline,
                                       int *fallback_iters) {
    if (have_clock) {
        struct obs_timespec now;
        if (ops->clock_monotonic(ops->ctx, &now) == 0) {
            return obs_ts_reached(&now, deadline);
        }
    }
    (*fallback_iters)++;
    return (*fallback_iters >= DIAG_V23_MAX_CLOCK_FAIL_ITERS) ? 1 : 0;
}

static inline struct obs_result obs_run_first_stage(const struct obs_ops *ops,
                                                    const struct obs_timespec *t0,
                                                    int have_t0,
                                                    char *kmsg_buf,
                                                    size_t kmsg_cap) {
    struct obs_result res;
    res.bucket = DIAG_V23_OBS_ERROR;
    res.reason = OBS_REASON_NONE;
    res.stock_init_exec_confirmed = 0;
    res.target_failed = 0;
    res.saw_reboot_syscall = 0;
    res.child_exited = 0;
    res.child_exit_status = 0;
    res.child_signaled = 0;
    res.child_term_sig = 0;
    res.reached_stage2_exec_attempt = 0;
    res.observer_error = 0;
    res.reap_verified = 1;
    res.kmsg_open_count = 0;
    res.captured_kmsg_len = 0;

    if (!ops || !kmsg_buf || kmsg_cap < 2) {
        res.observer_error = 1;
        res.reason = OBS_REASON_CLONE_FAILED;
        return res;
    }
    kmsg_buf[0] = '\0';

    struct obs_timespec trace_deadline;
    trace_deadline.tv_sec = have_t0 ? (t0->tv_sec + DIAG_V23_TRACE_BUDGET_SEC) : DIAG_V23_TRACE_BUDGET_SEC;
    trace_deadline.tv_nsec = have_t0 ? t0->tv_nsec : 0;
    int clock_fail_iters = 0;

    long child_pid = ops->spawn_traced_child(ops->ctx);
    if (child_pid <= 0) {
        res.observer_error = 1;
        res.reason = OBS_REASON_CLONE_FAILED;
        return res;
    }

    int child_reaped = 0;
    int attached = 0;

    for (;;) {
        if (obs_deadline_expired(ops, have_t0, &trace_deadline, &clock_fail_iters)) {
            res.observer_error = 1;
            res.reason = OBS_REASON_ATTACH_TIMEOUT;
            break;
        }
        int wstatus = 0;
        long w = ops->wait_child_nohang(ops->ctx, child_pid, &wstatus);
        if (w == child_pid) {
            if (OBS_WIFSTOPPED(wstatus) && OBS_WSTOPSIG(wstatus) == OBS_SIGSTOP) {
                uint64_t ptrace_opts = OBS_PTRACE_O_TRACESYSGOOD |
                                       OBS_PTRACE_O_TRACEEXEC |
                                       OBS_PTRACE_O_TRACEFORK |
                                       OBS_PTRACE_O_TRACEVFORK |
                                       OBS_PTRACE_O_TRACECLONE |
                                       OBS_PTRACE_O_EXITKILL;
                if (ops->ptrace_setoptions(ops->ctx, child_pid, ptrace_opts) != 0) {
                    res.observer_error = 1;
                    res.reason = OBS_REASON_SETOPTIONS_FAILED;
                    break;
                }
                if (ops->ptrace_syscall(ops->ctx, child_pid, 0) != 0) {
                    res.observer_error = 1;
                    res.reason = OBS_REASON_INITIAL_RESUME_FAILED;
                    break;
                }
                attached = 1;
                break;
            }
            if (OBS_WIFEXITED(wstatus)) {
                child_reaped = 1;
                res.child_exited = 1;
                res.child_exit_status = OBS_WEXITSTATUS(wstatus);
                res.observer_error = 1;
                res.reason = (res.child_exit_status >= 124 && res.child_exit_status <= 126)
                                 ? OBS_REASON_CHILD_SETUP_FAILED
                                 : OBS_REASON_EXEC_STOCK_INIT_FAILED;
                break;
            }
            if (OBS_WIFSIGNALED(wstatus)) {
                child_reaped = 1;
                res.child_signaled = 1;
                res.child_term_sig = OBS_WTERMSIG(wstatus);
                res.observer_error = 1;
                res.reason = OBS_REASON_ATTACH_STOP_WAIT_ERROR;
                break;
            }
            res.observer_error = 1;
            res.reason = OBS_REASON_ATTACH_STOP_WAIT_ERROR;
            break;
        }
        if (w < 0 && w != -OBS_EINTR) {
            res.observer_error = 1;
            res.reason = OBS_REASON_ATTACH_STOP_WAIT_ERROR;
            break;
        }
        ops->sleep_ms(ops->ctx, 2);
    }

    int in_syscall = 0;
    int pending_initial_stock_exec = 0;
    int pending_kmsg_open = 0;
    int pending_kmsg_dup = 0;
    int pending_fsr_bind = 0;
    int pending_system_mount = 0;
    int delivered_fatal_signal = 0;
    int active_events = 0;
    int idle_spins = 0;
    uint64_t kmsg_fd_mask = 0;

    while (attached) {
        if (obs_deadline_expired(ops, have_t0, &trace_deadline, &clock_fail_iters) ||
            active_events >= DIAG_V23_MAX_ACTIVE_SYSCALLS) {
            res.reason = OBS_REASON_TRACE_TIMEOUT;
            if (res.stock_init_exec_confirmed) {
                enum diag_v23_bucket kmsg_b =
                    obs_classify_captured_init_kmsg(kmsg_buf, res.captured_kmsg_len, 0);
                if (kmsg_b == DIAG_V23_F3_AVB_OR_VBMETA_FAIL ||
                    kmsg_b == DIAG_V23_F4_LOGICAL_SUPER_MAP_FAIL ||
                    kmsg_b == DIAG_V23_F5_VERITY_OR_RO_MOUNT_FAIL ||
                    kmsg_b == DIAG_V23_F6_SWITCHROOT_OR_STAGE2_EXEC) {
                    res.bucket = kmsg_b;
                } else {
                    res.bucket = DIAG_V23_F7_TRACE_TIMEOUT_8S;
                }
            } else {
                res.observer_error = 1;
                res.bucket = DIAG_V23_OBS_ERROR;
            }
            break;
        }

        int wstatus = 0;
        long w = ops->wait_child_nohang(ops->ctx, child_pid, &wstatus);
        if (w == 0) {
            idle_spins++;
            if (idle_spins >= DIAG_V23_IDLE_SPIN_BEFORE_SLEEP) {
                idle_spins = 0;
                if (ops->sleep_us) {
                    ops->sleep_us(ops->ctx, DIAG_V23_IDLE_SLEEP_US);
                } else {
                    ops->sleep_ms(ops->ctx, 1);
                }
            }
            continue;
        }
        idle_spins = 0;
        if (w < 0) {
            if (w == -OBS_EINTR) {
                continue;
            }
            res.observer_error = 1;
            res.reason = OBS_REASON_WAIT_ERROR;
            break;
        }

        active_events++;

        if (OBS_WIFEXITED(wstatus)) {
            child_reaped = 1;
            res.child_exited = 1;
            res.child_exit_status = OBS_WEXITSTATUS(wstatus);
            if (!res.stock_init_exec_confirmed) {
                res.observer_error = 1;
                res.reason = OBS_REASON_EXEC_STOCK_INIT_FAILED;
            } else {
                res.target_failed = 1;
                res.reason = OBS_REASON_TARGET_EXITED;
            }
            break;
        }
        if (OBS_WIFSIGNALED(wstatus)) {
            child_reaped = 1;
            res.child_signaled = 1;
            res.child_term_sig = OBS_WTERMSIG(wstatus);
            if (!res.stock_init_exec_confirmed) {
                res.observer_error = 1;
                res.reason = OBS_REASON_EXEC_STOCK_INIT_FAILED;
            } else {
                res.target_failed = 1;
                res.reason = OBS_REASON_TARGET_SIGNALED;
            }
            break;
        }
        if (!OBS_WIFSTOPPED(wstatus)) {
            res.observer_error = 1;
            res.reason = OBS_REASON_WAIT_ERROR;
            break;
        }

        unsigned int sig = (unsigned int)OBS_WSTOPSIG(wstatus);
        unsigned int ev = (unsigned int)OBS_PTRACE_EVENT(wstatus);

        if (sig == OBS_SIGTRAP && ev == OBS_PTRACE_EVENT_EXEC) {
            if (!res.stock_init_exec_confirmed && pending_initial_stock_exec) {
                res.stock_init_exec_confirmed = 1;
                pending_initial_stock_exec = 0;
                in_syscall = 1;
                if (ops->ptrace_syscall(ops->ctx, child_pid, 0) != 0) {
                    res.observer_error = 1;
                    res.reason = OBS_REASON_RESUME_FAILED;
                    break;
                }
                continue;
            }
            res.observer_error = 1;
            res.reason = OBS_REASON_BLOCKED_UNEXPECTED_EXEC;
            break;
        }

        if (sig == OBS_SIGTRAP &&
            (ev == OBS_PTRACE_EVENT_FORK ||
             ev == OBS_PTRACE_EVENT_VFORK ||
             ev == OBS_PTRACE_EVENT_CLONE)) {
            if (res.stock_init_exec_confirmed &&
                (delivered_fatal_signal ||
                 obs_kmsg_shows_fatal_error(kmsg_buf, res.captured_kmsg_len))) {
                res.saw_reboot_syscall = 1;
                res.target_failed = 1;
                res.reason = OBS_REASON_TARGET_REBOOT_SYSCALL;
            } else {
                res.observer_error = 1;
                res.reason = OBS_REASON_BLOCKED_DESCENDANT;
            }
            break;
        }

        if (sig == (OBS_SIGTRAP | 0x80U)) {
            struct obs_pt_regs regs;
            if (ops->ptrace_getregs(ops->ctx, child_pid, &regs) != 0) {
                res.observer_error = 1;
                res.reason = OBS_REASON_GETREGSET_FAILED;
                break;
            }

            if (regs.regs[8] == (uint64_t)OBS_NR_REBOOT &&
                (uint32_t)regs.regs[0] == OBS_LINUX_REBOOT_MAGIC1) {
                res.saw_reboot_syscall = 1;
                res.target_failed = 1;
                res.reason = OBS_REASON_TARGET_REBOOT_SYSCALL;
                break;
            }

            if (!in_syscall) {
                in_syscall = 1;
                pending_kmsg_open = 0;
                pending_kmsg_dup = 0;
                pending_fsr_bind = 0;
                pending_system_mount = 0;
                uint64_t nr = regs.regs[8];

                if (nr == (uint64_t)OBS_NR_CLONE || nr == (uint64_t)OBS_NR_CLONE3) {
                    /* Stock InitFatalReboot() calls fork() (SYS_clone) first to spawn a
                     * 5s watchdog AFTER logging the fatal error to /dev/kmsg (or from a
                     * fatal signal handler). We ALWAYS block the fork (zero descendants
                     * ever run), and classify captured /dev/kmsg or signal into F2..F6. */
                    if (res.stock_init_exec_confirmed &&
                        (delivered_fatal_signal ||
                         obs_kmsg_shows_fatal_error(kmsg_buf, res.captured_kmsg_len))) {
                        res.saw_reboot_syscall = 1;
                        res.target_failed = 1;
                        res.reason = OBS_REASON_TARGET_REBOOT_SYSCALL;
                    } else {
                        res.observer_error = 1;
                        res.reason = OBS_REASON_BLOCKED_DESCENDANT;
                    }
                    break;
                }

                if (nr == (uint64_t)OBS_NR_MOUNT) {
                    char source_buf[128];
                    const char *source_ptr = NULL;
                    if (regs.regs[0] != 0) {
                        if (obs_read_tracee_cstr(ops, child_pid, regs.regs[0],
                                                 source_buf, sizeof(source_buf)) != 0) {
                            res.observer_error = 1;
                            res.reason = OBS_REASON_PEEK_FAILED;
                            break;
                        }
                        source_ptr = source_buf;
                    }
                    char target_buf[96];
                    if (obs_read_tracee_cstr(ops, child_pid, regs.regs[1],
                                             target_buf, sizeof(target_buf)) != 0) {
                        res.observer_error = 1;
                        res.reason = OBS_REASON_PEEK_FAILED;
                        break;
                    }
                    char fstype_buf[32];
                    const char *fstype_ptr = NULL;
                    if (regs.regs[2] != 0) {
                        if (obs_read_tracee_cstr(ops, child_pid, regs.regs[2],
                                                 fstype_buf, sizeof(fstype_buf)) != 0) {
                            res.observer_error = 1;
                            res.reason = OBS_REASON_PEEK_FAILED;
                            break;
                        }
                        fstype_ptr = fstype_buf;
                    }
                    if (!obs_mount_is_allowed(ops, source_ptr, target_buf, fstype_ptr, regs.regs[3])) {
                        res.observer_error = 1;
                        res.reason = OBS_REASON_BLOCKED_MOUNT;
                        break;
                    }
                    if ((regs.regs[3] & OBS_MS_BIND) && obs_streq(target_buf, "/first_stage_ramdisk")) {
                        pending_fsr_bind = 1;
                    }
                    if (fstype_ptr && obs_streq(fstype_ptr, "ext4") && obs_streq(target_buf, "/system")) {
                        pending_system_mount = 1;
                    }
                } else if (nr == (uint64_t)OBS_NR_EXECVE || nr == (uint64_t)OBS_NR_EXECVEAT) {
                    uint64_t path_addr = (nr == (uint64_t)OBS_NR_EXECVE) ? regs.regs[0] : regs.regs[1];
                    uint64_t argv_addr = (nr == (uint64_t)OBS_NR_EXECVE) ? regs.regs[1] : regs.regs[2];
                    char path_buf[96];
                    if (obs_read_tracee_cstr(ops, child_pid, path_addr,
                                             path_buf, sizeof(path_buf)) != 0) {
                        res.observer_error = 1;
                        res.reason = OBS_REASON_PEEK_FAILED;
                        break;
                    }
                    if (!res.stock_init_exec_confirmed) {
                        if (nr == (uint64_t)OBS_NR_EXECVE && obs_streq(path_buf, "/init.stock")) {
                            pending_initial_stock_exec = 1;
                        } else {
                            res.observer_error = 1;
                            res.reason = OBS_REASON_UNEXPECTED_INITIAL_EXEC;
                            break;
                        }
                    } else {
                        if (obs_streq(path_buf, "/system/bin/init")) {
                            if (argv_addr == 0) {
                                res.observer_error = 1;
                                res.reason = OBS_REASON_PEEK_FAILED;
                                break;
                            }
                            uint64_t arg1_ptr = 0;
                            if (ops->ptrace_peek_u64(ops->ctx, child_pid, argv_addr + 8ULL, &arg1_ptr) != 0) {
                                res.observer_error = 1;
                                res.reason = OBS_REASON_PEEK_FAILED;
                                break;
                            }
                            if (arg1_ptr != 0) {
                                char arg1_buf[32];
                                if (obs_read_tracee_cstr(ops, child_pid, arg1_ptr,
                                                         arg1_buf, sizeof(arg1_buf)) != 0) {
                                    res.observer_error = 1;
                                    res.reason = OBS_REASON_PEEK_FAILED;
                                    break;
                                }
                                if (obs_streq(arg1_buf, "selinux_setup")) {
                                    uint64_t envp_addr = (nr == (uint64_t)OBS_NR_EXECVE) ? regs.regs[2] : regs.regs[3];
                                    if (ops->on_stage2_exec) {
                                        ops->on_stage2_exec(ops->ctx, child_pid, envp_addr);
                                    }
                                    res.reached_stage2_exec_attempt = 1;
                                    res.reason = OBS_REASON_MILESTONE_STAGE2_EXEC;
                                    res.bucket = DIAG_V23_F6_SWITCHROOT_OR_STAGE2_EXEC;
                                    break;
                                }
                            }
                        }
                        res.observer_error = 1;
                        res.reason = OBS_REASON_BLOCKED_UNEXPECTED_EXEC;
                        break;
                    }
                } else if (res.stock_init_exec_confirmed) {
                    /* Direct /init.stock /dev/kmsg FD tracking + write/writev capture. */
                    if (nr == (uint64_t)OBS_NR_OPENAT && regs.regs[1] != 0) {
                        char open_path[64];
                        if (obs_read_tracee_cstr(ops, child_pid, regs.regs[1],
                                                 open_path, sizeof(open_path)) == 0 &&
                            obs_streq(open_path, "/dev/kmsg")) {
                            pending_kmsg_open = 1;
                        }
                    } else if (nr == (uint64_t)OBS_NR_CLOSE) {
                        uint64_t fd = regs.regs[0];
                        if (fd < 64ULL) {
                            kmsg_fd_mask &= ~(1ULL << fd);
                        }
                    } else if (nr == (uint64_t)OBS_NR_DUP || nr == (uint64_t)OBS_NR_DUP3) {
                        uint64_t oldfd = regs.regs[0];
                        if (oldfd < 64ULL && (kmsg_fd_mask & (1ULL << oldfd))) {
                            pending_kmsg_dup = 1;
                        }
                    } else if (nr == (uint64_t)OBS_NR_FCNTL) {
                        uint64_t oldfd = regs.regs[0];
                        uint64_t cmd = regs.regs[1];
                        if (oldfd < 64ULL &&
                            (kmsg_fd_mask & (1ULL << oldfd)) &&
                            (cmd == OBS_F_DUPFD || cmd == OBS_F_DUPFD_CLOEXEC)) {
                            pending_kmsg_dup = 1;
                        }
                    } else if (nr == (uint64_t)OBS_NR_WRITE) {
                        uint64_t fd = regs.regs[0];
                        if (fd < 64ULL && (kmsg_fd_mask & (1ULL << fd))) {
                            res.captured_kmsg_len += obs_capture_tracee_bytes(
                                ops, child_pid, regs.regs[1], (size_t)regs.regs[2],
                                kmsg_buf, res.captured_kmsg_len, kmsg_cap);
                        }
                    } else if (nr == (uint64_t)OBS_NR_WRITEV) {
                        uint64_t fd = regs.regs[0];
                        if (fd < 64ULL && (kmsg_fd_mask & (1ULL << fd))) {
                            uint64_t iov_arr = regs.regs[1];
                            uint64_t iovcnt = regs.regs[2];
                            if (iovcnt > DIAG_V23_MAX_IOVECS) {
                                iovcnt = DIAG_V23_MAX_IOVECS;
                            }
                            for (uint64_t i = 0; i < iovcnt && iov_arr != 0; i++) {
                                uint64_t base_ptr = 0;
                                uint64_t iov_len = 0;
                                if (ops->ptrace_peek_u64(ops->ctx, child_pid, iov_arr + i * 16ULL, &base_ptr) != 0 ||
                                    ops->ptrace_peek_u64(ops->ctx, child_pid, iov_arr + i * 16ULL + 8ULL, &iov_len) != 0) {
                                    break;
                                }
                                if (base_ptr != 0 && iov_len > 0) {
                                    res.captured_kmsg_len += obs_capture_tracee_bytes(
                                        ops, child_pid, base_ptr, (size_t)iov_len,
                                        kmsg_buf, res.captured_kmsg_len, kmsg_cap);
                                }
                            }
                        }
                    }
                }
            } else {
                in_syscall = 0;
                pending_initial_stock_exec = 0;
                if (pending_kmsg_open) {
                    int64_t ret_fd = (int64_t)regs.regs[0];
                    if (ret_fd >= 0 && ret_fd < 64) {
                        kmsg_fd_mask |= (1ULL << (uint64_t)ret_fd);
                        res.kmsg_open_count++;
                    }
                    pending_kmsg_open = 0;
                }
                if (pending_kmsg_dup) {
                    int64_t new_fd = (int64_t)regs.regs[0];
                    if (new_fd >= 0 && new_fd < 64) {
                        kmsg_fd_mask |= (1ULL << (uint64_t)new_fd);
                    }
                    pending_kmsg_dup = 0;
                }
                if (pending_fsr_bind) {
                    if ((int64_t)regs.regs[0] == 0 && ops->on_fsr_bind_done) {
                        ops->on_fsr_bind_done(ops->ctx);
                    }
                    pending_fsr_bind = 0;
                }
                if (pending_system_mount) {
                    if ((int64_t)regs.regs[0] == 0 && ops->on_system_mount_done) {
                        ops->on_system_mount_done(ops->ctx);
                    }
                    pending_system_mount = 0;
                }
            }

            if (ops->ptrace_syscall(ops->ctx, child_pid, 0) != 0) {
                res.observer_error = 1;
                res.reason = OBS_REASON_RESUME_FAILED;
                break;
            }
            continue;
        }

        long deliver_sig = (sig == OBS_SIGTRAP && ev != 0) ? 0 : (long)sig;
        if (deliver_sig == 4 || deliver_sig == 6 || deliver_sig == 7 ||
            deliver_sig == 8 || deliver_sig == 11 || deliver_sig == 31) {
            delivered_fatal_signal = 1;
        }
        if (ops->ptrace_syscall(ops->ctx, child_pid, deliver_sig) != 0) {
            res.observer_error = 1;
            res.reason = OBS_REASON_RESUME_FAILED;
            break;
        }
    }

    res.reap_verified = obs_kill_and_verify_reap(ops, child_pid, child_reaped);
    if (!res.reap_verified && !res.observer_error) {
        res.observer_error = 1;
        res.reason = OBS_REASON_REAP_FAILED;
        res.bucket = DIAG_V23_OBS_ERROR;
        return res;
    }

    if (res.observer_error) {
        res.bucket = (res.reason == OBS_REASON_BLOCKED_MOUNT)
                         ? DIAG_V23_OBS_MOUNT_BLOCKED
                         : DIAG_V23_OBS_ERROR;
        return res;
    }
    if (res.reached_stage2_exec_attempt || res.reason == OBS_REASON_TRACE_TIMEOUT) {
        return res;
    }
    if (!res.stock_init_exec_confirmed || !res.target_failed) {
        res.observer_error = 1;
        res.bucket = DIAG_V23_OBS_ERROR;
        return res;
    }

    res.bucket = obs_classify_captured_init_kmsg(
        kmsg_buf, res.captured_kmsg_len, res.saw_reboot_syscall);
    return res;
}

#endif /* AOSP_FIRST_STAGE_OBSERVER_V2_7_H */
