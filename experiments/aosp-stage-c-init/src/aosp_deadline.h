/*
 * AOSP XR v1.0.2 RAM-Only Bring-Up (v2.5) — Checked Absolute-Deadline Enforcement
 *
 * Freestanding header shared by AArch64 PID-1 wrapper and host ASan/UBSan tests.
 *
 * Software admission contract from a single PID-1 monotonic epoch t0:
 *   - Phase 1  (F6 / .sp4 / chroot)       : t0 + 16s (admitted in [16.0s, 17.0s])
 *   - Phase 2A (BLKROSET / RO logical)    : t0 + 22s (admitted in [22.0s, 23.0s])
 *   - Phase 2B (RAM ext4 / loop / mounts) : t0 + 28s (admitted in [28.0s, 29.0s])
 *   - Phase 2C (exact guards / execve)    : t0 + 34s (admitted in [34.0s, 35.0s])
 *   - Pre-execve handoff budget           : elapsed <= 8.0s (else overrun sentinel)
 *   - Overrun / late wake / clock error   : t0 + 58s (checked fallback or sentinel)
 *   - Unrecoverable sleep error           : AOSP_DL_SLEEP_UNVERIFIED_HOLD (no reboot)
 *
 * Checked fallback guarantee:
 *   - sleep_rel returns 0 on full completion, AOSP_TIMER_EINTR (-4) with validated
 *     remaining duration on interruption, or <0 on non-EINTR failure.
 *   - Fallback sleep retries EINTR with the exact remaining duration until a full
 *     58.000000000s completes cleanly; non-EINTR sleep failure or invalid remaining
 *     time returns AOSP_DL_SLEEP_UNVERIFIED_HOLD, causing the caller to refuse
 *     SYS_reboot rather than exiting with an unverified timing duration.
 */
#ifndef AOSP_DEADLINE_H
#define AOSP_DEADLINE_H

#include <stdint.h>

#define AOSP_HANDOFF_STAMP_SEC          10U
#define AOSP_DEADLINE_PHASE1_SEC        16U
#define AOSP_DEADLINE_PHASE2A_SEC       22U
#define AOSP_DEADLINE_PHASE2B_SEC       28U
#define AOSP_DEADLINE_PHASE2C_SEC       34U
#define AOSP_MAX_PRE_EXECVE_SEC         8U
#define AOSP_OVERRUN_SENTINEL_SEC       58U
#define AOSP_LATE_WAKE_TOLERANCE_SEC    1LL
#define AOSP_NSEC_PER_SEC               1000000000LL
#define AOSP_TIMER_OK                   0
#define AOSP_TIMER_EINTR                (-4)

enum aosp_deadline_mode {
    AOSP_DL_TARGET_HIT = 0,
    AOSP_DL_OVERRUN_SENTINEL = 1,
    AOSP_DL_ALREADY_PAST_SENTINEL = 2,
    AOSP_DL_CLOCK_FALLBACK_OVERRUN = 3,
    AOSP_DL_SLEEP_UNVERIFIED_HOLD = 4,
};

struct aosp_deadline_plan {
    enum aosp_deadline_mode mode;
    uint32_t effective_target_sec;
    int64_t sleep_sec;
    int64_t sleep_nsec;
};

struct aosp_timer_ops {
    void *ctx;
    int (*clock_monotonic)(void *ctx, int64_t *sec_out, int64_t *nsec_out);
    /*
     * Relative monotonic sleep returning completion status:
     *   AOSP_TIMER_OK    (0)  : full requested (sec, nsec) elapsed.
     *   AOSP_TIMER_EINTR (-4) : interrupted; *rem_sec_out / *rem_nsec_out hold remaining time.
     *   other <0              : unrecoverable sleep error (never counted as elapsed time).
     */
    int (*sleep_rel)(void *ctx, int64_t sec, int64_t nsec,
                     int64_t *rem_sec_out, int64_t *rem_nsec_out);
};

static inline int aosp_mode_allows_reboot(enum aosp_deadline_mode mode) {
    return mode == AOSP_DL_TARGET_HIT ||
           mode == AOSP_DL_OVERRUN_SENTINEL ||
           mode == AOSP_DL_ALREADY_PAST_SENTINEL ||
           mode == AOSP_DL_CLOCK_FALLBACK_OVERRUN;
}

static inline int aosp_compute_elapsed(int64_t t0_sec, int64_t t0_nsec,
                                       int64_t now_sec, int64_t now_nsec,
                                       int64_t *el_sec_out, int64_t *el_nsec_out) {
    if (!el_sec_out || !el_nsec_out) return 0;
    if (t0_nsec < 0 || t0_nsec >= AOSP_NSEC_PER_SEC ||
        now_nsec < 0 || now_nsec >= AOSP_NSEC_PER_SEC) {
        return 0;
    }
    int64_t ds = now_sec - t0_sec;
    int64_t dn = now_nsec - t0_nsec;
    if (dn < 0) {
        ds -= 1;
        dn += AOSP_NSEC_PER_SEC;
    }
    if (ds < 0) {
        return 0;
    }
    *el_sec_out = ds;
    *el_nsec_out = dn;
    return 1;
}

static inline int aosp_pre_execve_within_budget(int have_t0,
                                                int64_t t0_sec, int64_t t0_nsec,
                                                int have_now,
                                                int64_t now_sec, int64_t now_nsec) {
    if (!have_t0 || !have_now) return 0;
    int64_t ds = 0, dn = 0;
    if (!aosp_compute_elapsed(t0_sec, t0_nsec, now_sec, now_nsec, &ds, &dn)) {
        return 0;
    }
    if (ds < (int64_t)AOSP_MAX_PRE_EXECVE_SEC) return 1;
    if (ds == (int64_t)AOSP_MAX_PRE_EXECVE_SEC && dn == 0) return 1;
    return 0;
}

static inline struct aosp_deadline_plan aosp_plan_absolute_deadline(
    int have_t0, int64_t t0_sec, int64_t t0_nsec,
    int have_now, int64_t now_sec, int64_t now_nsec,
    uint32_t target_sec) {
    struct aosp_deadline_plan plan;
    plan.mode = AOSP_DL_CLOCK_FALLBACK_OVERRUN;
    plan.effective_target_sec = AOSP_OVERRUN_SENTINEL_SEC;
    plan.sleep_sec = (int64_t)AOSP_OVERRUN_SENTINEL_SEC;
    plan.sleep_nsec = 0;

    if (!have_t0 || !have_now) {
        return plan;
    }
    int64_t ds = 0, dn = 0;
    if (!aosp_compute_elapsed(t0_sec, t0_nsec, now_sec, now_nsec, &ds, &dn)) {
        return plan;
    }

    uint32_t eff = target_sec;
    int overrun = 0;
    if (eff > AOSP_OVERRUN_SENTINEL_SEC || ds >= (int64_t)eff) {
        eff = AOSP_OVERRUN_SENTINEL_SEC;
        overrun = 1;
    }

    if (ds >= (int64_t)eff) {
        plan.mode = AOSP_DL_ALREADY_PAST_SENTINEL;
        plan.effective_target_sec = AOSP_OVERRUN_SENTINEL_SEC;
        plan.sleep_sec = 0;
        plan.sleep_nsec = 0;
        return plan;
    }

    int64_t rem_s = (int64_t)eff - ds;
    int64_t rem_n = -dn;
    if (rem_n < 0) {
        rem_s -= 1;
        rem_n += AOSP_NSEC_PER_SEC;
    }
    plan.mode = overrun ? AOSP_DL_OVERRUN_SENTINEL : AOSP_DL_TARGET_HIT;
    plan.effective_target_sec = eff;
    plan.sleep_sec = rem_s;
    plan.sleep_nsec = rem_n;
    return plan;
}

/*
 * Checked fallback sleep: guarantees the entire requested sec duration elapses
 * by retrying EINTR with the validated remaining duration. Returns 1 only when
 * sleep_rel reports AOSP_TIMER_OK (0); returns 0 on any non-EINTR error or invalid
 * remaining-time output so the caller refuses to issue SYS_reboot.
 */
static inline int aosp_checked_fallback_sleep_seconds(const struct aosp_timer_ops *ops, uint32_t sec) {
    if (!ops || !ops->sleep_rel) return 0;
    int64_t rem_s = (int64_t)sec;
    int64_t rem_n = 0;
    while (rem_s > 0 || rem_n > 0) {
        int64_t next_s = -1;
        int64_t next_n = -1;
        int rc = ops->sleep_rel(ops->ctx, rem_s, rem_n, &next_s, &next_n);
        if (rc == AOSP_TIMER_OK) {
            return 1;
        }
        if (rc != AOSP_TIMER_EINTR) {
            return 0;
        }
        if (next_s < 0 || next_n < 0 || next_n >= AOSP_NSEC_PER_SEC) {
            return 0;
        }
        if (next_s > rem_s || (next_s == rem_s && next_n > rem_n)) {
            return 0;
        }
        rem_s = next_s;
        rem_n = next_n;
        if (rem_s == 0 && rem_n == 0) {
            /* EINTR with 0 remaining: treat as completed full duration */
            return 1;
        }
    }
    return 1;
}

/*
 * Production failure-exit wait and final admission check.
 * Re-reads CLOCK_MONOTONIC on entry, after every sleep wake, and immediately before
 * returning to issue reboot. Any late wake (> active_target + 1.0s) diverts to the
 * 58s overrun sentinel; clock errors enter aosp_checked_fallback_sleep_seconds(58);
 * non-EINTR sleep failures return AOSP_DL_SLEEP_UNVERIFIED_HOLD (caller must not reboot).
 */
static inline enum aosp_deadline_mode aosp_wait_for_failure_exit_deadline(
    const struct aosp_timer_ops *ops,
    int have_t0, int64_t t0_sec, int64_t t0_nsec,
    uint32_t target_sec) {
    if (!ops || !ops->clock_monotonic || !ops->sleep_rel || !have_t0) {
        return aosp_checked_fallback_sleep_seconds(ops, AOSP_OVERRUN_SENTINEL_SEC)
                   ? AOSP_DL_CLOCK_FALLBACK_OVERRUN
                   : AOSP_DL_SLEEP_UNVERIFIED_HOLD;
    }

    uint32_t active_target = (target_sec < AOSP_OVERRUN_SENTINEL_SEC)
                                 ? target_sec
                                 : AOSP_OVERRUN_SENTINEL_SEC;
    int diverted_to_sentinel = (active_target == AOSP_OVERRUN_SENTINEL_SEC);

    for (;;) {
        int64_t now_s = 0, now_n = 0;
        if (ops->clock_monotonic(ops->ctx, &now_s, &now_n) != 0) {
            return aosp_checked_fallback_sleep_seconds(ops, AOSP_OVERRUN_SENTINEL_SEC)
                       ? AOSP_DL_CLOCK_FALLBACK_OVERRUN
                       : AOSP_DL_SLEEP_UNVERIFIED_HOLD;
        }
        int64_t ds = 0, dn = 0;
        if (!aosp_compute_elapsed(t0_sec, t0_nsec, now_s, now_n, &ds, &dn)) {
            return aosp_checked_fallback_sleep_seconds(ops, AOSP_OVERRUN_SENTINEL_SEC)
                       ? AOSP_DL_CLOCK_FALLBACK_OVERRUN
                       : AOSP_DL_SLEEP_UNVERIFIED_HOLD;
        }

        if (active_target < AOSP_OVERRUN_SENTINEL_SEC) {
            if (ds >= (int64_t)active_target) {
                int64_t over_s = ds - (int64_t)active_target;
                if (over_s > AOSP_LATE_WAKE_TOLERANCE_SEC ||
                    (over_s == AOSP_LATE_WAKE_TOLERANCE_SEC && dn > 0)) {
                    active_target = AOSP_OVERRUN_SENTINEL_SEC;
                    diverted_to_sentinel = 1;
                    continue;
                }
                return AOSP_DL_TARGET_HIT;
            }
        } else {
            if (ds >= (int64_t)AOSP_OVERRUN_SENTINEL_SEC) {
                return diverted_to_sentinel ? AOSP_DL_OVERRUN_SENTINEL : AOSP_DL_ALREADY_PAST_SENTINEL;
            }
        }

        int64_t rem_s = (int64_t)active_target - ds;
        int64_t rem_n = -dn;
        if (rem_n < 0) {
            rem_s -= 1;
            rem_n += AOSP_NSEC_PER_SEC;
        }
        int64_t unused_s = 0, unused_n = 0;
        int rc = ops->sleep_rel(ops->ctx, rem_s, rem_n, &unused_s, &unused_n);
        if (rc != AOSP_TIMER_OK && rc != AOSP_TIMER_EINTR) {
            return AOSP_DL_SLEEP_UNVERIFIED_HOLD;
        }
    }
}

#endif
