#ifndef AOSP_WATCHDOG_H
#define AOSP_WATCHDOG_H

#include <stdint.h>

enum aosp_wd_reason {
    AOSP_WD_EXPIRED = 0,
    AOSP_WD_CLOCK_FAIL = 1,
    AOSP_WD_SLEEP_FAIL = 2,
};

struct aosp_wd_ops {
    void *ctx;
    int (*clock_monotonic)(void *ctx, int64_t *sec_out, int64_t *nsec_out);
    long (*sleep_rel)(void *ctx, int64_t sec, int64_t nsec);
};

/* Waits until monotonic start + timeout_sec using bounded <=1s relative sleeps
 * (matching silicon-proven clock_nanosleep(CLOCK_MONOTONIC, 0, ...) and retrying -EINTR = -4).
 * On any clock or sleep error, returns immediately so caller performs fail-safe reboot. */
static inline enum aosp_wd_reason aosp_watchdog_wait_before_reboot(
    const struct aosp_wd_ops *ops, uint32_t timeout_sec) {
    if (!ops || !ops->clock_monotonic || !ops->sleep_rel) {
        return AOSP_WD_CLOCK_FAIL;
    }
    int64_t s_sec = 0, s_nsec = 0;
    if (ops->clock_monotonic(ops->ctx, &s_sec, &s_nsec) != 0 ||
        s_nsec < 0 || s_nsec >= 1000000000LL) {
        return AOSP_WD_CLOCK_FAIL;
    }
    int64_t end_sec = s_sec + (int64_t)timeout_sec;
    int64_t end_nsec = s_nsec;
    for (;;) {
        int64_t n_sec = 0, n_nsec = 0;
        if (ops->clock_monotonic(ops->ctx, &n_sec, &n_nsec) != 0 ||
            n_nsec < 0 || n_nsec >= 1000000000LL ||
            n_sec < s_sec || (n_sec == s_sec && n_nsec < s_nsec)) {
            return AOSP_WD_CLOCK_FAIL;
        }
        if (n_sec > end_sec || (n_sec == end_sec && n_nsec >= end_nsec)) {
            return AOSP_WD_EXPIRED;
        }
        int64_t rem_sec = end_sec - n_sec;
        int64_t rem_nsec = end_nsec - n_nsec;
        if (rem_nsec < 0) {
            rem_sec -= 1;
            rem_nsec += 1000000000LL;
        }
        if (rem_sec > 1 || (rem_sec == 1 && rem_nsec > 0)) {
            rem_sec = 1;
            rem_nsec = 0;
        }
        long rc = ops->sleep_rel(ops->ctx, rem_sec, rem_nsec);
        if (rc != 0 && rc != -4L) {
            return AOSP_WD_SLEEP_FAIL;
        }
    }
}

#endif
