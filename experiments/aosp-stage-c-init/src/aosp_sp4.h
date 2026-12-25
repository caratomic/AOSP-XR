/*
 * AOSP XR v1.0.2 RAM-Only Bring-Up — Sparse Ext4 Unpacker (P4SP) & Fstab Isolation Guard
 *
 * Freestanding header (usable both in freestanding AArch64 PID-1 init and host ASan/UBSan tests).
 *
 * Binary format (little-endian, packed):
 *   Header (20 bytes):
 *     [0..3]   magic       = "P4SP"
 *     [4..11]  total_size  = uint64_t logical output size (<= 1 GiB)
 *     [12..15] chunk_count = uint32_t number of non-zero chunks (<= 65536)
 *     [16..19] flags       = uint32_t (must be 0)
 *   Repeated chunk_count times:
 *     [0..7]   offset      = uint64_t byte offset in output file
 *     [8..11]  length      = uint32_t byte length (1..1048576, offset+length <= total_size)
 *     [12..]   payload     = length raw bytes
 */
#ifndef AOSP_SP4_H
#define AOSP_SP4_H

#include <stddef.h>
#include <stdint.h>

#define AOSP_SP4_MAX_TOTAL_SIZE (2048ULL * 1024ULL * 1024ULL) /* 1 GiB */
#define AOSP_SP4_MAX_CHUNKS     65536U
#define AOSP_SP4_MAX_CHUNK_LEN  (1024U * 1024U)               /* 1 MiB */

struct aosp_sp4_io {
    void *ctx;
    /* Read exactly len bytes; returns 0 on success, -1 on EOF/error. */
    int (*read_exact)(void *ctx, void *buf, size_t len);
    /* Set output logical size (sparse hole); returns 0 on success. */
    int (*set_size)(void *ctx, uint64_t total_size);
    /* Write len bytes at exact byte offset; returns 0 on success. */
    int (*pwrite_exact)(void *ctx, const void *buf, size_t len, uint64_t offset);
};

static inline uint32_t aosp_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t aosp_le64(const uint8_t *p) {
    return ((uint64_t)aosp_le32(p)) |
           (((uint64_t)aosp_le32(p + 4)) << 32);
}

static inline int aosp_sp4_unpack(const struct aosp_sp4_io *io,
                                  uint8_t *scratch,
                                  size_t scratch_cap) {
    if (!io || !io->read_exact || !io->set_size || !io->pwrite_exact ||
        !scratch || scratch_cap == 0) {
        return -1;
    }

    uint8_t hdr[20];
    if (io->read_exact(io->ctx, hdr, sizeof(hdr)) != 0) {
        return -2;
    }
    if (hdr[0] != 'P' || hdr[1] != '4' || hdr[2] != 'S' || hdr[3] != 'P') {
        return -3;
    }

    uint64_t total_size = aosp_le64(hdr + 4);
    uint32_t chunk_count = aosp_le32(hdr + 12);
    uint32_t flags = aosp_le32(hdr + 16);

    if (flags != 0 || total_size == 0 || total_size > AOSP_SP4_MAX_TOTAL_SIZE ||
        chunk_count > AOSP_SP4_MAX_CHUNKS) {
        return -4;
    }

    if (io->set_size(io->ctx, total_size) != 0) {
        return -5;
    }

    for (uint32_t i = 0; i < chunk_count; i++) {
        uint8_t ch[12];
        if (io->read_exact(io->ctx, ch, sizeof(ch)) != 0) {
            return -6;
        }
        uint64_t offset = aosp_le64(ch);
        uint32_t length = aosp_le32(ch + 8);
        if (length == 0 || length > AOSP_SP4_MAX_CHUNK_LEN) {
            return -7;
        }
        if (offset > total_size || (uint64_t)length > (total_size - offset)) {
            return -8;
        }

        uint64_t cur_off = offset;
        uint32_t rem = length;
        while (rem > 0) {
            size_t step = (rem < scratch_cap) ? (size_t)rem : scratch_cap;
            if (io->read_exact(io->ctx, scratch, step) != 0) {
                return -9;
            }
            if (io->pwrite_exact(io->ctx, scratch, step, cur_off) != 0) {
                return -10;
            }
            cur_off += (uint64_t)step;
            rem -= (uint32_t)step;
        }
    }

    return 0;
}

static inline int aosp_contains_substr(const char *haystack, size_t hlen, const char *needle) {
    if (!haystack || !needle) {
        return 0;
    }
    size_t nlen = 0;
    while (needle[nlen] != '\0') {
        nlen++;
    }
    if (nlen == 0 || nlen > hlen) {
        return 0;
    }
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && haystack[i + j] == needle[j]) {
            j++;
        }
        if (j == nlen) {
            return 1;
        }
    }
    return 0;
}

/* Exact finite configuration: no physical partition source is accepted. */
static const char aosp_isolated_fstab[] =
"system /system ext4 ro,barrier=1,discard wait,slotselect,avb=vbmeta_system,logical,first_stage_mount,avb_keys=/avb/q-gsi.avbpubkey:/avb/r-gsi.avbpubkey:/avb/s-gsi.avbpubkey\n"
"product /product ext4 ro,barrier=1,discard wait,slotselect,avb=vbmeta_system,logical,first_stage_mount\n"
"vendor /vendor ext4 ro,barrier=1,discard wait,slotselect,avb,logical,first_stage_mount\n"
"odm /odm ext4 ro,barrier=1,discard wait,slotselect,avb,logical,first_stage_mount\n"
"/dev/block/loop0 /data ext4 nosuid,nodev,noatime first_stage_mount\n"
"/dev/block/loop1 /metadata ext4 nosuid,nodev,noatime first_stage_mount\n";

static inline int aosp_fstab_is_isolated(const char *buf, size_t len) {
    if (!buf || len != sizeof(aosp_isolated_fstab)-1) return 0;
    for (size_t i=0; i<len; i++) if (buf[i]!=aosp_isolated_fstab[i]) return 0;
    return 1;
}
static inline int aosp_handoff_allowed(int milestone, int error, int reaped, long dirfd) {
    return milestone == 1 && error == 0 && reaped == 1 && dirfd >= 0;
}
/* Parse actual sysfs dev numbers instead of assuming loop index == minor. */
static inline int aosp_parse_dev(const char *s, size_t n, uint32_t *major, uint32_t *minor) {
    uint32_t a=0,b=0; size_t i=0,start=0;
    if (!s || !major || !minor || n==0) return 0;
    while(i<n && s[i]>='0' && s[i]<='9') { if(a>409 || (a==409 && s[i]>'5')) return 0; a=a*10+(unsigned)(s[i++]-'0'); }
    if(i==start || i>=n || s[i++]!=':') return 0;
    start=i;
    while(i<n && s[i]>='0' && s[i]<='9') { if(b>104857 || (b==104857 && s[i]>'5')) return 0; b=b*10+(unsigned)(s[i++]-'0'); }
    if(i==start) return 0;
    if(i<n && s[i]=='\n') i++;
    if(i!=n) return 0;
    *major=a; *minor=b; return 1;
}
static inline uint64_t aosp_makedev(uint32_t a, uint32_t b) {
    return ((uint64_t)(a&4095)<<8) | (b&255) | ((uint64_t)(b&~255U)<<12);
}
static const char aosp_closed_startup[] = "# AOSP-XR Stage-C placeholder\n";
#endif
