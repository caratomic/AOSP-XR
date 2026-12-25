/*
 * AOSP XR Persistent Slot-B v1 — 4x Protected UFS BLKROSET=1 Lock + userdata/metadata Resolver
 *
 * Freestanding header (usable in static AArch64 PID-1 init and host ASan/UBSan tests).
 *
 * Locks the 4 protected non-A/B physical UFS partitions (misc, cota, spunvm, persist)
 * read-only via ioctl(BLKROSET, &one) + BLKROGET==1 + sysfs /ro=="1", while resolving
 * the exact DEVTYPE=partition major:minor of userdata (sda25) and metadata (sda11)
 * for direct ext4 mounting. Strictly refuses to lock whole disks or super.
 */
#ifndef AOSP_PERSISTENT_BLKRO_H
#define AOSP_PERSISTENT_BLKRO_H

#include <stddef.h>
#include <stdint.h>
#include "aosp_blkro.h"

#define AOSP_PERSIST_BLKRO_COUNT 4U
#define AOSP_PERSIST_BLKRO_MASK  ((1U << AOSP_PERSIST_BLKRO_COUNT) - 1U)

static const char *const kAospPersistProtectedNames[AOSP_PERSIST_BLKRO_COUNT] = {
    "misc",
    "cota",
    "spunvm",
    "persist",
};

struct aosp_persist_blkro_state {
    uint32_t locked_mask;
    uint32_t duplicate_hits;
    int super_seen;
    int super_was_locked_by_us;
    int have_userdata;
    uint32_t ud_major;
    uint32_t ud_minor;
    int ud_duplicates;
    int have_metadata;
    uint32_t md_major;
    uint32_t md_minor;
    int md_duplicates;
};

static inline void aosp_persist_blkro_state_init(struct aosp_persist_blkro_state *st) {
    st->locked_mask = 0;
    st->duplicate_hits = 0;
    st->super_seen = 0;
    st->super_was_locked_by_us = 0;
    st->have_userdata = 0;
    st->ud_major = 0;
    st->ud_minor = 0;
    st->ud_duplicates = 0;
    st->have_metadata = 0;
    st->md_major = 0;
    st->md_minor = 0;
    st->md_duplicates = 0;
}

static inline int aosp_persist_blkro_target_index(const struct aosp_uevent_part *u) {
    if (!u || !u->is_partition || !u->have_major || !u->have_minor || !u->have_partname) {
        return -1;
    }
    if (aosp_blkro_streq(u->partname, "super")) {
        return -1;
    }
    for (uint32_t i = 0; i < AOSP_PERSIST_BLKRO_COUNT; i++) {
        if (aosp_blkro_streq(u->partname, kAospPersistProtectedNames[i])) {
            return (int)i;
        }
    }
    return -1;
}

static inline int aosp_persist_blkro_process_dev(const struct aosp_blkro_ops *ops,
                                                 struct aosp_persist_blkro_state *st,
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
    if (!u.is_partition || !u.have_major || !u.have_minor || !u.have_partname) {
        return 0;
    }
    if (aosp_blkro_streq(u.partname, "super")) {
        st->super_seen = 1;
        return 0;
    }
    if (aosp_blkro_streq(u.partname, "userdata")) {
        if (st->have_userdata) {
            st->ud_duplicates++;
            return -40;
        }
        st->have_userdata = 1;
        st->ud_major = u.major;
        st->ud_minor = u.minor;
        return 0;
    }
    if (aosp_blkro_streq(u.partname, "metadata")) {
        if (st->have_metadata) {
            st->md_duplicates++;
            return -41;
        }
        st->have_metadata = 1;
        st->md_major = u.major;
        st->md_minor = u.minor;
        return 0;
    }

    int tidx = aosp_persist_blkro_target_index(&u);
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

static inline int aosp_persist_blkro_ready(const struct aosp_persist_blkro_state *st) {
    return (st &&
            st->locked_mask == AOSP_PERSIST_BLKRO_MASK &&
            st->duplicate_hits == 0 &&
            !st->super_was_locked_by_us &&
            st->have_userdata && st->ud_duplicates == 0 &&
            st->have_metadata && st->md_duplicates == 0) ? 1 : 0;
}

#endif /* AOSP_PERSISTENT_BLKRO_H */
