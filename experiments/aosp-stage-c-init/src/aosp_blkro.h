/*
 * AOSP XR v1.0.2 Bring-Up v1.1 — Kernel Block-Layer Read-Only Lock (BLKROSET=1)
 *
 * Freestanding header (usable in static AArch64 PID-1 init and host ASan/UBSan tests).
 *
 * Scans /sys/class/block/sd* uevent entries, matches ONLY DEVTYPE=partition (never
 * whole disks sda/sde, never super), locks all 6 protected physical UFS partitions
 * (userdata, metadata, misc, cota, spunvm, persist) via ioctl(BLKROSET, &one), and
 * verifies BOTH ioctl(BLKROGET) == 1 AND /sys/class/block/<dev>/ro == "1".
 *
 * Fails closed if ANY of the 6 partitions is missing, rejects BLKROSET, fails BLKROGET,
 * or fails sysfs ro verification.
 */
#ifndef AOSP_BLKRO_H
#define AOSP_BLKRO_H

#include <stddef.h>
#include <stdint.h>

#define AOSP_BLKRO_TARGET_COUNT 6U
#define AOSP_BLKRO_ALL_MASK     ((1U << AOSP_BLKRO_TARGET_COUNT) - 1U)

static const char *const kAospProtectedPartNames[AOSP_BLKRO_TARGET_COUNT] = {
    "userdata",
    "metadata",
    "misc",
    "cota",
    "spunvm",
    "persist",
};

struct aosp_uevent_part {
    int is_partition;
    int have_major;
    int have_minor;
    int have_partname;
    uint32_t major;
    uint32_t minor;
    char partname[64];
};

static inline int aosp_blkro_streq(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) {
            return 0;
        }
        i++;
    }
    return a[i] == b[i];
}

static inline int aosp_blkro_parse_u32(const char *s, size_t len, uint32_t *out) {
    if (!s || len == 0 || len > 10 || !out) {
        return -1;
    }
    uint64_t val = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        val = val * 10ULL + (uint64_t)(s[i] - '0');
        if (val > 0xffffffffULL) {
            return -1;
        }
    }
    *out = (uint32_t)val;
    return 0;
}

static inline int aosp_blkro_match_prefix(const char *line, size_t len,
                                          const char *prefix, size_t plen) {
    if (len < plen) {
        return 0;
    }
    for (size_t i = 0; i < plen; i++) {
        if (line[i] != prefix[i]) {
            return 0;
        }
    }
    return 1;
}

/*
 * Parse Linux /sys/class/block/<dev>/uevent text into aosp_uevent_part.
 * Explicitly requires DEVTYPE=partition (rejects whole disks like DEVTYPE=disk).
 */
static inline void aosp_parse_block_uevent(const char *buf,
                                           size_t len,
                                           struct aosp_uevent_part *out) {
    out->is_partition = 0;
    out->have_major = 0;
    out->have_minor = 0;
    out->have_partname = 0;
    out->major = 0;
    out->minor = 0;
    out->partname[0] = '\0';

    if (!buf || len == 0) {
        return;
    }

    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && buf[pos] != '\n' && buf[pos] != '\r') {
            pos++;
        }
        size_t llen = pos - start;
        const char *line = buf + start;

        if (aosp_blkro_match_prefix(line, llen, "DEVTYPE=", 8)) {
            if (llen == 17 && aosp_blkro_match_prefix(line + 8, llen - 8, "partition", 9)) {
                out->is_partition = 1;
            }
        } else if (aosp_blkro_match_prefix(line, llen, "MAJOR=", 6)) {
            if (aosp_blkro_parse_u32(line + 6, llen - 6, &out->major) == 0) {
                out->have_major = 1;
            }
        } else if (aosp_blkro_match_prefix(line, llen, "MINOR=", 6)) {
            if (aosp_blkro_parse_u32(line + 6, llen - 6, &out->minor) == 0) {
                out->have_minor = 1;
            }
        } else if (aosp_blkro_match_prefix(line, llen, "PARTNAME=", 9)) {
            size_t nlen = llen - 9;
            if (nlen > 0 && nlen < sizeof(out->partname)) {
                for (size_t i = 0; i < nlen; i++) {
                    out->partname[i] = line[9 + i];
                }
                out->partname[nlen] = '\0';
                out->have_partname = 1;
            }
        }

        while (pos < len && (buf[pos] == '\n' || buf[pos] == '\r')) {
            pos++;
        }
    }
}

/*
 * Returns index [0..AOSP_BLKRO_TARGET_COUNT-1] if uevent describes one of the
 * 6 protected physical UFS partitions (and strictly DEVTYPE=partition, never
 * whole-disk or super), otherwise -1.
 */
static inline int aosp_blkro_target_index(const struct aosp_uevent_part *u) {
    if (!u || !u->is_partition || !u->have_major || !u->have_minor || !u->have_partname) {
        return -1;
    }
    /* Explicit defense-in-depth exclusion of super / factory RO partitions */
    if (aosp_blkro_streq(u->partname, "super")) {
        return -1;
    }
    for (uint32_t i = 0; i < AOSP_BLKRO_TARGET_COUNT; i++) {
        if (aosp_blkro_streq(u->partname, kAospProtectedPartNames[i])) {
            return (int)i;
        }
    }
    return -1;
}

struct aosp_blkro_ops {
    void *ctx;
    /* Read /sys/class/block/<dev>/uevent into buf; returns bytes read or -1. */
    long (*read_uevent)(void *ctx, const char *dev_name, char *buf, size_t cap);
    /* Lock major:minor via BLKROSET=1 and verify BLKROGET==1; returns 0 on success. */
    int (*lock_and_verify_bdev)(void *ctx, uint32_t major, uint32_t minor);
    /* Read /sys/class/block/<dev>/ro into buf; returns bytes read or -1. */
    long (*read_sysfs_ro)(void *ctx, const char *dev_name, char *buf, size_t cap);
};

struct aosp_blkro_state {
    uint32_t locked_mask;
    uint32_t duplicate_hits;
    int super_seen;
    int super_was_locked_by_us;
};

static inline void aosp_blkro_state_init(struct aosp_blkro_state *st) {
    st->locked_mask = 0;
    st->duplicate_hits = 0;
    st->super_seen = 0;
    st->super_was_locked_by_us = 0;
}

/*
 * Inspect one /sys/class/block/<dev_name> entry.
 * Returns:
 *   0  -> ignored (not a protected target) OR locked & verified cleanly
 *  <0  -> fatal fail-closed error (BLKROSET/BLKROGET/sysfs ro verification failed)
 */
static inline int aosp_blkro_process_dev(const struct aosp_blkro_ops *ops,
                                         struct aosp_blkro_state *st,
                                         const char *dev_name) {
    if (!ops || !st || !dev_name || dev_name[0] != 's' || dev_name[1] != 'd') {
        return 0;
    }
    char ubuf[512];
    long ulen = ops->read_uevent(ops->ctx, dev_name, ubuf, sizeof(ubuf) - 1);
    if (ulen <= 0) {
        return 0;
    }
    ubuf[ulen] = '\0';

    struct aosp_uevent_part u;
    aosp_parse_block_uevent(ubuf, (size_t)ulen, &u);
    if (u.is_partition && u.have_partname && aosp_blkro_streq(u.partname, "super")) {
        st->super_seen = 1;
        return 0;
    }

    int tidx = aosp_blkro_target_index(&u);
    if (tidx < 0) {
        return 0;
    }

    if (ops->lock_and_verify_bdev(ops->ctx, u.major, u.minor) != 0) {
        return -(10 + tidx);
    }

    char robuf[16];
    long rlen = ops->read_sysfs_ro(ops->ctx, dev_name, robuf, sizeof(robuf) - 1);
    if (rlen <= 0) {
        return -(20 + tidx);
    }
    while (rlen > 0 && (robuf[rlen - 1] == '\n' || robuf[rlen - 1] == '\r')) {
        rlen--;
    }
    robuf[rlen] = '\0';
    if (!(robuf[0] == '1' && robuf[1] == '\0')) {
        return -(30 + tidx);
    }

    uint32_t bit = (1U << (uint32_t)tidx);
    if (st->locked_mask & bit) {
        st->duplicate_hits++;
    }
    st->locked_mask |= bit;
    return 0;
}

static inline int aosp_blkro_all_locked(const struct aosp_blkro_state *st) {
    return (st && st->locked_mask == AOSP_BLKRO_ALL_MASK && !st->super_was_locked_by_us) ? 1 : 0;
}

#endif /* AOSP_BLKRO_H */
