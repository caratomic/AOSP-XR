/*
 * AOSP XR Persistent Slot-B v2 — Fail-Closed Unencrypted Ext4 Superblock Header Check
 *
 * Scope (explicit & bounded — does NOT claim full e2fsck filesystem cleanliness):
 *   1. Explicitly rejects stock HTC F2FS (magic 0xF2F52010 at offset 0x400).
 *   2. Requires ext4 superblock magic 0xEF53 at offset 0x438.
 *   3. Checks basic geometry (non-zero inodes/blocks, block size in {1K, 2K, 4K}).
 *   4. Rejects FBE-encrypted ext4 (EXT4_FEATURE_INCOMPAT_ENCRYPT = 0x10000 at 0x460).
 *   5. Rejects foreign non-empty volume labels (s_volume_name at 0x478): accepts ONLY
 *      either an empty label (fresh `fastboot format:ext4`) or exact `expected_label`.
 *
 * Note: Does NOT verify full ext4 metadata/journal cleanliness (s_state); kernel ext4
 * mount + journal replay handle runtime consistency across unexpected power loss.
 */
#ifndef AOSP_EXT4_GUARD_H
#define AOSP_EXT4_GUARD_H

#include <stddef.h>
#include <stdint.h>

#define AOSP_EXT4_FEATURE_INCOMPAT_ENCRYPT 0x00010000U

static inline uint16_t aosp_rd_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t aosp_rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * buf must contain the first >= 2048 bytes of the block device (offset 0..2047).
 * expected_label (optional, <=15 chars): if non-NULL, s_volume_name[16] must be
 * either empty ("") or exact match to expected_label; any other label returns -6.
 * Returns:
 *   0  -> verified unencrypted ext4 superblock header + geometry + label policy
 *  -1  -> short buffer / null pointer
 *  -2  -> F2FS magic detected (e.g. unformatted stock HTC userdata!)
 *  -3  -> missing ext4 magic (0xEF53 at 0x438 — e.g. encrypted/zeroed/other fs)
 *  -4  -> invalid ext4 geometry (blocks_count == 0 or log_block_size > 2 or inodes == 0)
 *  -5  -> EXT4_FEATURE_INCOMPAT_ENCRYPT set (FBE-encrypted ext4 rejected)
 *  -6  -> foreign non-empty ext4 volume label (not empty and != expected_label)
 */
static inline int aosp_verify_ext4_superblock_header_unencrypted(const uint8_t *buf,
                                                                 size_t len,
                                                                 const char *expected_label) {
    if (!buf || len < 2048U) {
        return -1;
    }
    /* Reject stock HTC F2FS superblock magic at byte offset 1024 (0x400) */
    uint32_t f2fs_magic = aosp_rd_le32(buf + 0x400U);
    if (f2fs_magic == 0xF2F52010U) {
        return -2;
    }
    /* Require ext4 s_magic == 0xEF53 at superblock offset 0x38 (byte 0x438) */
    uint16_t ext_magic = aosp_rd_le16(buf + 0x438U);
    if (ext_magic != 0xEF53U) {
        return -3;
    }
    /* Basic geometry sanity: inodes_count > 0, blocks_count > 0, block size in {1K, 2K, 4K} */
    uint32_t s_inodes_count = aosp_rd_le32(buf + 0x400U);
    uint32_t s_blocks_count = aosp_rd_le32(buf + 0x404U);
    uint32_t s_log_block_size = aosp_rd_le32(buf + 0x418U);
    if (s_inodes_count == 0U || s_blocks_count == 0U || s_log_block_size > 2U) {
        return -4;
    }
    /* Reject FBE-encrypted ext4 (s_feature_incompat at superblock offset 0x60 -> byte 0x460) */
    uint32_t s_feature_incompat = aosp_rd_le32(buf + 0x460U);
    if ((s_feature_incompat & AOSP_EXT4_FEATURE_INCOMPAT_ENCRYPT) != 0U) {
        return -5;
    }
    /* Volume label policy (s_volume_name[16] at superblock offset 0x78 -> byte 0x478) */
    if (expected_label != NULL) {
        const uint8_t *vname = buf + 0x478U;
        if (vname[0] != 0U) {
            size_t i = 0;
            while (i < 16U && expected_label[i] != '\0') {
                if (vname[i] != (uint8_t)expected_label[i]) {
                    return -6;
                }
                i++;
            }
            if (expected_label[i] != '\0' || (i < 16U && vname[i] != 0U)) {
                return -6;
            }
        }
    }
    return 0;
}

#endif /* AOSP_EXT4_GUARD_H */
