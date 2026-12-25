/*
 * AOSP-XR Slot-Agnostic Stage-C — On-Demand Authenticated Boot-Success Gate Implementation
 */
#define _GNU_SOURCE
#include "aosp_boot_success_gate.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/fs.h>
#endif

#include "libavb.h"
#include "avb_sha.h"

static void set_detail(char* out, size_t cap, const char* msg) {
    if (!out || cap == 0) return;
    snprintf(out, cap, "%s", msg ? msg : "");
}

static void bytes_to_hex(const uint8_t* src, size_t len, char* hex_out) {
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        hex_out[i * 2] = kHex[(src[i] >> 4) & 0x0fU];
        hex_out[i * 2 + 1] = kHex[src[i] & 0x0fU];
    }
    hex_out[len * 2] = '\0';
}

static int read_exact_at(int fd, uint64_t offset, uint8_t* buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, buf + done, len - done, (off_t)(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int get_file_or_bdev_size(int fd, uint64_t* size_out) {
    struct stat st;
    if (fstat(fd, &st) != 0) return -1;
    if (S_ISREG(st.st_mode)) {
        if (st.st_size < 0) return -1;
        *size_out = (uint64_t)st.st_size;
        return 0;
    }
#ifdef __linux__
    if (S_ISBLK(st.st_mode)) {
        uint64_t bsize = 0;
        if (ioctl(fd, BLKGETSIZE64, &bsize) != 0) return -1;
        *size_out = bsize;
        return 0;
    }
#endif
    return -1;
}

int aosp_verify_bootdevice_symlink(const char* link_path, const char* expected_target) {
    if (!link_path || !expected_target || expected_target[0] == '\0') return 0;
    struct stat st;
    if (lstat(link_path, &st) != 0) return 0;
    if (!S_ISLNK(st.st_mode)) return 0;
    char buf[PATH_MAX];
    ssize_t n = readlink(link_path, buf, sizeof(buf) - 1);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return 0;
    buf[n] = '\0';
    return strcmp(buf, expected_target) == 0 ? 1 : 0;
}

enum aosp_symlink_result aosp_ensure_bootdevice_symlink(const char* link_path,
                                                        const char* expected_target) {
    if (!link_path || !expected_target || expected_target[0] == '\0') {
        return AOSP_SYMLINK_CONFLICT;
    }
    struct stat st;
    if (lstat(link_path, &st) == 0) {
        if (S_ISLNK(st.st_mode) && aosp_verify_bootdevice_symlink(link_path, expected_target)) {
            return AOSP_SYMLINK_EXISTING_OK;
        }
        return AOSP_SYMLINK_CONFLICT;
    }
    if (errno != ENOENT) {
        return AOSP_SYMLINK_IO_ERROR;
    }
    if (symlink(expected_target, link_path) != 0) {
        if (errno == EEXIST && aosp_verify_bootdevice_symlink(link_path, expected_target)) {
            return AOSP_SYMLINK_EXISTING_OK;
        }
        return (errno == EEXIST) ? AOSP_SYMLINK_CONFLICT : AOSP_SYMLINK_IO_ERROR;
    }
    if (!aosp_verify_bootdevice_symlink(link_path, expected_target)) {
        return AOSP_SYMLINK_CONFLICT;
    }
    return AOSP_SYMLINK_CREATED;
}

int aosp_validate_bootctrl_hmi(const struct aosp_boot_control_module_t* mod) {
    if (!mod) return 0;
    if (mod->common.tag != AOSP_HW_MODULE_TAG) return 0;
    if (mod->common.module_api_version != AOSP_BOOT_CONTROL_API_V0_1) return 0;
    if (mod->common.hal_api_version != 0U) return 0;
    if (!mod->common.id || strcmp(mod->common.id, "bootctrl") != 0) return 0;
    if (!mod->init || !mod->getNumberSlots || !mod->getCurrentSlot || !mod->markBootSuccessful ||
        !mod->isSlotBootable || !mod->getSuffix || !mod->isSlotMarkedSuccessful) {
        return 0;
    }
    return 1;
}

int aosp_parse_slot_suffix(const char* slot_suffix, unsigned int* slot_out) {
    if (!slot_suffix || !slot_out) return -1;
    if (strcmp(slot_suffix, "_a") == 0) {
        *slot_out = 0U;
        return 0;
    }
    if (strcmp(slot_suffix, "_b") == 0) {
        *slot_out = 1U;
        return 0;
    }
    return -1;
}

int aosp_delivery_matches_slot(const char* actual_delivery,
                               const char* expected_delivery,
                               const char* slot_suffix) {
    if (!actual_delivery || actual_delivery[0] == '\0' || !slot_suffix) return 0;
    unsigned int slot_idx = 0;
    if (aosp_parse_slot_suffix(slot_suffix, &slot_idx) != 0) return 0;

    /* Legacy slotb_installed is strictly forbidden on slot _a regardless of caller override. */
    if (slot_idx == 0U && strcmp(actual_delivery, "slotb_installed") == 0) return 0;

    if (!expected_delivery || expected_delivery[0] == '\0' ||
        strcmp(expected_delivery, "slot_installed") == 0) {
        if (strcmp(actual_delivery, "slot_installed") == 0) return 1;
        /* Backward compatibility: existing _b installs carry legacy slotb_installed. */
        if (slot_idx == 1U && strcmp(actual_delivery, "slotb_installed") == 0) return 1;
        return 0;
    }
    return strcmp(actual_delivery, expected_delivery) == 0 ? 1 : 0;
}

int aosp_parse_worker_query_output(const struct aosp_cmd_result* res,
                                   struct aosp_worker_query* out) {
    if (!res || !out) return -1;
    memset(out, 0, sizeof(*out));
    if (res->timed_out || res->exit_code != 0 || res->stderr_buf[0] != '\0') {
        return -1;
    }
    unsigned int slots = 0, cur = 0;
    int bootable = -1, marked = -1;
    int bootable0 = -1, marked0 = -1;
    int bootable1 = -1, marked1 = -1;
    char suf[16] = {0}, suf0[16] = {0}, suf1[16] = {0};
    int n = sscanf(res->stdout_buf,
                   "slots=%u\ncurrent=%u\nsuffix=%15s\nbootable=%d\nmarked=%d\n"
                   "suffix0=%15s\nbootable0=%d\nmarked0=%d\n"
                   "suffix1=%15s\nbootable1=%d\nmarked1=%d\n",
                   &slots, &cur, suf, &bootable, &marked,
                   suf0, &bootable0, &marked0,
                   suf1, &bootable1, &marked1);
    if (n != 11) return -1;
    if (slots < 2U || cur >= 2U) return -1;
    if ((bootable != 0 && bootable != 1) || (marked != 0 && marked != 1) ||
        (bootable0 != 0 && bootable0 != 1) || (marked0 != 0 && marked0 != 1) ||
        (bootable1 != 0 && bootable1 != 1) || (marked1 != 0 && marked1 != 1)) {
        return -1;
    }
    const char* exp_suf = (cur == 0U) ? suf0 : suf1;
    int exp_bootable = (cur == 0U) ? bootable0 : bootable1;
    int exp_marked = (cur == 0U) ? marked0 : marked1;
    if (strcmp(suf, exp_suf) != 0 || bootable != exp_bootable || marked != exp_marked) {
        return -1;
    }
    out->valid = 1;
    out->slots = slots;
    out->current_slot = cur;
    snprintf(out->suffix, sizeof(out->suffix), "%s", suf);
    out->bootable = bootable;
    out->marked = marked;
    snprintf(out->suffix0, sizeof(out->suffix0), "%s", suf0);
    out->bootable0 = bootable0;
    out->marked0 = marked0;
    snprintf(out->suffix1, sizeof(out->suffix1), "%s", suf1);
    out->bootable1 = bootable1;
    out->marked1 = marked1;
    return 0;
}

struct aosp_bootctrl_v11_ops {
    bool (*init)(void);
    unsigned int (*get_number_slots)(void);
    unsigned int (*get_current_slot)(void);
    const char* (*get_suffix)(unsigned int);
    int (*is_slot_bootable)(unsigned int);
    int (*is_slot_marked_successful)(unsigned int);
    int (*mark_boot_successful)(void);
};

static int aosp_load_bootctrl_v11(void* handle, struct aosp_bootctrl_v11_ops* out) {
    if (!handle || !out) return 0;
    memset(out, 0, sizeof(*out));
    void* s_init = dlsym(handle, "_Z16bootcontrol_initv");
    void* s_num = dlsym(handle, "_Z16get_number_slotsv");
    void* s_cur = dlsym(handle, "_Z16get_current_slotv");
    void* s_suf = dlsym(handle, "_Z10get_suffixj");
    void* s_boot = dlsym(handle, "_Z16is_slot_bootablej");
    void* s_mark_q = dlsym(handle, "_Z25is_slot_marked_successfulj");
    void* s_mark = dlsym(handle, "_Z20mark_boot_successfulv");
    if (!s_init || !s_num || !s_cur || !s_suf || !s_boot || !s_mark_q || !s_mark) {
        return 0;
    }
    memcpy(&out->init, &s_init, sizeof(s_init));
    memcpy(&out->get_number_slots, &s_num, sizeof(s_num));
    memcpy(&out->get_current_slot, &s_cur, sizeof(s_cur));
    memcpy(&out->get_suffix, &s_suf, sizeof(s_suf));
    memcpy(&out->is_slot_bootable, &s_boot, sizeof(s_boot));
    memcpy(&out->is_slot_marked_successful, &s_mark_q, sizeof(s_mark_q));
    memcpy(&out->mark_boot_successful, &s_mark, sizeof(s_mark));
    return 1;
}

int aosp_bootctrl_worker_main(const char* so_path, const char* op) {
    if (!so_path || !op) {
        fprintf(stderr, "worker_invalid_args\n");
        return 64;
    }
    /* Strictly read-only: mutating bootctrl calls ONLY execute inside the exclusively locked
     * --mark-boot-successful-worker transaction, never via --bootctrl-worker. */
    if (strcmp(op, "query") != 0) {
        fprintf(stderr, "worker_unknown_op=%s\n", op);
        return 64;
    }

    void* handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char* dlerr = dlerror();
        fprintf(stderr, "dlopen_failed: %s\n", dlerr ? dlerr : "unknown");
        return 71;
    }
    struct aosp_bootctrl_v11_ops ops;
    if (!aosp_load_bootctrl_v11(handle, &ops)) {
        fprintf(stderr, "bootctrl_v11_abi_validation_failed\n");
        dlclose(handle);
        return 72;
    }
    /* bootcontrol_init() initializes g_use_misc (0 on kona GPT UFS) and then returns
     * InitMiscVirtualAbMessageIfNeeded(), which returns false when /misc is absent from fstab
     * (Virtual A/B snapshots unused on GPT UFS). Call it for g_use_misc init, then strictly
     * validate real GPT state via get_number_slots/get_current_slot/get_suffix/is_slot_*. */
    (void)ops.init();
    unsigned int slots = ops.get_number_slots();
    unsigned int cur = ops.get_current_slot();
    if (slots < 2U || cur >= 2U) {
        fprintf(stderr, "invalid_slot_state slots=%u cur=%u\n", slots, cur);
        dlclose(handle);
        return 73;
    }
    const char* suf0 = ops.get_suffix(0U);
    const char* suf1 = ops.get_suffix(1U);
    if (!suf0 || suf0[0] == '\0' || !suf1 || suf1[0] == '\0') {
        fprintf(stderr, "get_suffix_failed\n");
        dlclose(handle);
        return 74;
    }
    int bootable0 = ops.is_slot_bootable(0U);
    int marked0 = ops.is_slot_marked_successful(0U);
    int bootable1 = ops.is_slot_bootable(1U);
    int marked1 = ops.is_slot_marked_successful(1U);
    if (bootable0 < 0 || marked0 < 0 || bootable1 < 0 || marked1 < 0) {
        fprintf(stderr,
                "slot_query_error bootable0=%d marked0=%d bootable1=%d marked1=%d\n",
                bootable0, marked0, bootable1, marked1);
        dlclose(handle);
        return 75;
    }
    const char* cur_suf = (cur == 0U) ? suf0 : suf1;
    int cur_bootable = (cur == 0U) ? (bootable0 ? 1 : 0) : (bootable1 ? 1 : 0);
    int cur_marked = (cur == 0U) ? (marked0 ? 1 : 0) : (marked1 ? 1 : 0);

    printf("slots=%u\ncurrent=%u\nsuffix=%s\nbootable=%d\nmarked=%d\n"
           "suffix0=%s\nbootable0=%d\nmarked0=%d\n"
           "suffix1=%s\nbootable1=%d\nmarked1=%d\n",
           slots, cur, cur_suf, cur_bootable, cur_marked,
           suf0, bootable0 ? 1 : 0, marked0 ? 1 : 0,
           suf1, bootable1 ? 1 : 0, marked1 ? 1 : 0);
    fflush(stdout);
    dlclose(handle);
    return 0;
}

static int direct_bootctrl_mark_locked(const char* so_path,
                                       unsigned int expected_slot,
                                       const char* expected_suffix,
                                       struct aosp_cmd_result* out) {
    memset(out, 0, sizeof(*out));
    if (!so_path || so_path[0] == '\0' || !expected_suffix || expected_suffix[0] == '\0' ||
        expected_slot >= 2U) {
        snprintf(out->stderr_buf, sizeof(out->stderr_buf), "mark_invalid_args\n");
        out->exit_code = 64;
        return 0;
    }
    void* handle = dlopen(so_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char* dlerr = dlerror();
        snprintf(out->stderr_buf, sizeof(out->stderr_buf), "dlopen_failed: %s\n",
                 dlerr ? dlerr : "unknown");
        out->exit_code = 71;
        return 0;
    }
    struct aosp_bootctrl_v11_ops ops;
    if (!aosp_load_bootctrl_v11(handle, &ops)) {
        snprintf(out->stderr_buf, sizeof(out->stderr_buf), "bootctrl_v11_abi_validation_failed\n");
        dlclose(handle);
        out->exit_code = 72;
        return 0;
    }
    /* See aosp_bootctrl_worker_main: call init() for g_use_misc setup without failing on
     * Virtual-A/B /misc absence; GPT slot identity and post-mark readback are strictly checked. */
    (void)ops.init();
    unsigned int slots = ops.get_number_slots();
    unsigned int cur = ops.get_current_slot();
    if (slots < 2U || cur >= 2U) {
        snprintf(out->stderr_buf, sizeof(out->stderr_buf),
                 "invalid_slot_state slots=%u cur=%u\n", slots, cur);
        dlclose(handle);
        out->exit_code = 73;
        return 0;
    }
    const char* suf = ops.get_suffix(cur);
    if (!suf || suf[0] == '\0') {
        snprintf(out->stderr_buf, sizeof(out->stderr_buf), "get_suffix_failed slot=%u\n", cur);
        dlclose(handle);
        out->exit_code = 74;
        return 0;
    }
    int bootable = ops.is_slot_bootable(cur);
    int marked = ops.is_slot_marked_successful(cur);
    if (bootable < 0 || marked < 0) {
        snprintf(out->stderr_buf, sizeof(out->stderr_buf),
                 "slot_query_error slot=%u bootable=%d marked=%d\n", cur, bootable, marked);
        dlclose(handle);
        out->exit_code = 75;
        return 0;
    }
    if (cur != expected_slot || strcmp(suf, expected_suffix) != 0 || bootable != 1) {
        snprintf(out->stderr_buf, sizeof(out->stderr_buf),
                 "slot_identity_recheck_failed cur=%u exp=%u suf=%s exp_suf=%s bootable=%d\n",
                 cur, expected_slot, suf, expected_suffix, bootable);
        dlclose(handle);
        out->exit_code = 76;
        return 0;
    }
    if (marked == 1) {
        snprintf(out->stdout_buf, sizeof(out->stdout_buf), "result=already_marked\n");
        dlclose(handle);
        out->exit_code = 0;
        return 0;
    }

    int mrc = ops.mark_boot_successful();
    if (mrc != 0) {
        snprintf(out->stderr_buf, sizeof(out->stderr_buf), "markBootSuccessful_failed rc=%d\n",
                 mrc);
        dlclose(handle);
        out->exit_code = 77;
        return 0;
    }
    int post_marked = ops.is_slot_marked_successful(cur);
    if (post_marked != 1) {
        snprintf(out->stderr_buf, sizeof(out->stderr_buf), "post_mark_verify_failed rc=%d\n",
                 post_marked);
        dlclose(handle);
        out->exit_code = 78;
        return 0;
    }
    snprintf(out->stdout_buf, sizeof(out->stdout_buf), "result=marked_successful\n");
    dlclose(handle);
    out->exit_code = 0;
    return 0;
}

int aosp_sha256_file_hex(const char* path, char hex_out[65]) {
    if (!path || !hex_out) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    AvbSHA256Ctx ctx;
    avb_sha256_init(&ctx);
    uint8_t buf[16384];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        avb_sha256_update(&ctx, buf, (size_t)n);
    }
    close(fd);
    uint8_t* digest = avb_sha256_final(&ctx);
    bytes_to_hex(digest, AVB_SHA256_DIGEST_SIZE, hex_out);
    return 0;
}

struct parsed_boot_hash_desc {
    int count;
    int error;
    uint64_t image_size;
    uint32_t flags;
    char hash_algorithm[33];
    uint32_t salt_len;
    uint8_t salt[64];
    uint32_t digest_len;
    uint8_t digest[64];
};

struct parsed_props_desc {
    int delivery_count;
    int startup_count;
    int error;
    char delivery[64];
    char startup_sha256[128];
};

struct avb_walk_ctx {
    int collect_props;
    struct parsed_boot_hash_desc hash;
    struct parsed_props_desc props;
};

static bool avb_desc_visitor(const AvbDescriptor* descriptor, void* user_data) {
    struct avb_walk_ctx* w = (struct avb_walk_ctx*)user_data;
    AvbDescriptor hdr;
    if (!avb_descriptor_validate_and_byteswap(descriptor, &hdr)) {
        w->hash.error = 1;
        return false;
    }

    if (hdr.tag == AVB_DESCRIPTOR_TAG_HASH) {
        AvbHashDescriptor hd;
        if (!avb_hash_descriptor_validate_and_byteswap((const AvbHashDescriptor*)descriptor, &hd)) {
            w->hash.error = 1;
            return false;
        }
        if (hd.parent_descriptor.num_bytes_following <
            (sizeof(AvbHashDescriptor) - sizeof(AvbDescriptor))) {
            w->hash.error = 1;
            return false;
        }
        uint64_t payload_total = hd.parent_descriptor.num_bytes_following -
                                 (sizeof(AvbHashDescriptor) - sizeof(AvbDescriptor));
        if ((uint64_t)hd.partition_name_len + (uint64_t)hd.salt_len + (uint64_t)hd.digest_len >
            payload_total) {
            w->hash.error = 1;
            return false;
        }
        const uint8_t* base = (const uint8_t*)descriptor + sizeof(AvbHashDescriptor);
        if (hd.partition_name_len == 4U && memcmp(base, "boot", 4U) == 0) {
            w->hash.count++;
            if (w->hash.count > 1) {
                w->hash.error = 1;
                return false;
            }
            if (hd.salt_len == 0 || hd.salt_len > sizeof(w->hash.salt) ||
                hd.digest_len != AVB_SHA256_DIGEST_SIZE) {
                w->hash.error = 1;
                return false;
            }
            w->hash.image_size = hd.image_size;
            w->hash.flags = hd.flags;
            memcpy(w->hash.hash_algorithm, hd.hash_algorithm, 32U);
            w->hash.hash_algorithm[32] = '\0';
            w->hash.salt_len = hd.salt_len;
            memcpy(w->hash.salt, base + hd.partition_name_len, hd.salt_len);
            w->hash.digest_len = hd.digest_len;
            memcpy(w->hash.digest, base + hd.partition_name_len + hd.salt_len, hd.digest_len);
        }
    } else if (w->collect_props && hdr.tag == AVB_DESCRIPTOR_TAG_PROPERTY) {
        AvbPropertyDescriptor pd;
        if (!avb_property_descriptor_validate_and_byteswap(
                (const AvbPropertyDescriptor*)descriptor, &pd)) {
            w->props.error = 1;
            return false;
        }
        if (pd.parent_descriptor.num_bytes_following <
            (sizeof(AvbPropertyDescriptor) - sizeof(AvbDescriptor))) {
            w->props.error = 1;
            return false;
        }
        uint64_t avail = pd.parent_descriptor.num_bytes_following -
                         (sizeof(AvbPropertyDescriptor) - sizeof(AvbDescriptor));
        if (pd.key_num_bytes > 256U || pd.value_num_bytes > 256U ||
            pd.key_num_bytes + 1U + pd.value_num_bytes + 1U > avail) {
            w->props.error = 1;
            return false;
        }
        const uint8_t* base = (const uint8_t*)descriptor + sizeof(AvbPropertyDescriptor);
        const char* key = (const char*)base;
        const char* val = (const char*)(base + pd.key_num_bytes + 1U);
        if (key[pd.key_num_bytes] != '\0' || val[pd.value_num_bytes] != '\0') {
            w->props.error = 1;
            return false;
        }
        if (pd.key_num_bytes == strlen("aosp.boot_delivery") &&
            memcmp(key, "aosp.boot_delivery", pd.key_num_bytes) == 0) {
            w->props.delivery_count++;
            if (w->props.delivery_count > 1 || pd.value_num_bytes >= sizeof(w->props.delivery)) {
                w->props.error = 1;
                return false;
            }
            memcpy(w->props.delivery, val, pd.value_num_bytes + 1U);
        } else if (pd.key_num_bytes == strlen("aosp.boot_startup_sha256") &&
                   memcmp(key, "aosp.boot_startup_sha256", pd.key_num_bytes) == 0) {
            w->props.startup_count++;
            if (w->props.startup_count > 1 ||
                pd.value_num_bytes >= sizeof(w->props.startup_sha256)) {
                w->props.error = 1;
                return false;
            }
            memcpy(w->props.startup_sha256, val, pd.value_num_bytes + 1U);
        }
    }
    return true;
}

static int verify_signed_vbmeta_blob(const uint8_t* blob,
                                     size_t blob_len,
                                     const uint8_t* trusted_pubkey,
                                     size_t trusted_pubkey_len,
                                     int collect_props,
                                     struct avb_walk_ctx* out_walk,
                                     char* detail_out,
                                     size_t detail_cap) {
    if (!blob || blob_len < sizeof(AvbVBMetaImageHeader) || blob_len > AOSP_MAX_VBMETA_BYTES) {
        set_detail(detail_out, detail_cap, "vbmeta_size_invalid");
        return -1;
    }
    const uint8_t* pubkey = NULL;
    size_t pubkey_len = 0;
    AvbVBMetaVerifyResult vres = avb_vbmeta_image_verify(blob, blob_len, &pubkey, &pubkey_len);
    if (vres != AVB_VBMETA_VERIFY_RESULT_OK) {
        snprintf(detail_out, detail_cap, "avb_verify_failed=%d", (int)vres);
        return -1;
    }
    if (!pubkey || pubkey_len != trusted_pubkey_len ||
        memcmp(pubkey, trusted_pubkey, trusted_pubkey_len) != 0) {
        set_detail(detail_out, detail_cap, "avb_untrusted_pubkey");
        return -1;
    }
    AvbVBMetaImageHeader h;
    avb_vbmeta_image_header_to_host_byte_order((const AvbVBMetaImageHeader*)blob, &h);
    if (h.algorithm_type != AVB_ALGORITHM_TYPE_SHA256_RSA4096) {
        set_detail(detail_out, detail_cap, "avb_unexpected_algorithm");
        return -1;
    }
    if (h.flags != 0U) {
        set_detail(detail_out, detail_cap, "avb_nonzero_vbmeta_flags");
        return -1;
    }

    memset(out_walk, 0, sizeof(*out_walk));
    out_walk->collect_props = collect_props;
    if (!avb_descriptor_foreach(blob, blob_len, avb_desc_visitor, out_walk)) {
        set_detail(detail_out, detail_cap, "avb_descriptor_walk_rejected");
        return -1;
    }
    if (out_walk->hash.error || out_walk->hash.count != 1) {
        set_detail(detail_out, detail_cap, "avb_boot_hash_desc_count_invalid");
        return -1;
    }
    if (strcmp(out_walk->hash.hash_algorithm, "sha256") != 0 || out_walk->hash.flags != 0U ||
        out_walk->hash.image_size == 0U) {
        set_detail(detail_out, detail_cap, "avb_boot_hash_desc_params_invalid");
        return -1;
    }
    if (collect_props) {
        if (out_walk->props.error || out_walk->props.delivery_count != 1 ||
            out_walk->props.startup_count != 1) {
            set_detail(detail_out, detail_cap, "avb_required_props_missing_or_duplicate");
            return -1;
        }
    }
    return 0;
}

int aosp_verify_authenticated_slot_avb(const char* boot_path,
                                       const char* vbmeta_path,
                                       const char* running_startup_rc_path,
                                       const char* expected_delivery,
                                       const char* slot_suffix,
                                       const uint8_t* trusted_pubkey,
                                       size_t trusted_pubkey_len,
                                       char* detail_out,
                                       size_t detail_cap) {
    unsigned int slot_idx = 0;
    if (!boot_path || !vbmeta_path || !running_startup_rc_path || !slot_suffix ||
        aosp_parse_slot_suffix(slot_suffix, &slot_idx) != 0 ||
        !trusted_pubkey || trusted_pubkey_len == 0) {
        set_detail(detail_out, detail_cap, "avb_invalid_args");
        return -1;
    }

    char running_rc_hex[65];
    if (aosp_sha256_file_hex(running_startup_rc_path, running_rc_hex) != 0) {
        set_detail(detail_out, detail_cap, "read_running_startup_rc_failed");
        return -1;
    }

    int vfd = open(vbmeta_path, O_RDONLY | O_CLOEXEC);
    if (vfd < 0) {
        set_detail(detail_out, detail_cap, "open_vbmeta_failed");
        return -1;
    }
    uint64_t vb_part_size = 0;
    if (get_file_or_bdev_size(vfd, &vb_part_size) != 0 ||
        vb_part_size < sizeof(AvbVBMetaImageHeader)) {
        close(vfd);
        set_detail(detail_out, detail_cap, "stat_vbmeta_failed");
        return -1;
    }
    size_t vb_read_len = (vb_part_size > AOSP_MAX_VBMETA_BYTES) ? AOSP_MAX_VBMETA_BYTES
                                                                : (size_t)vb_part_size;
    uint8_t* vb_buf = (uint8_t*)malloc(vb_read_len);
    if (!vb_buf) {
        close(vfd);
        set_detail(detail_out, detail_cap, "oom_vbmeta");
        return -1;
    }
    if (read_exact_at(vfd, 0, vb_buf, vb_read_len) != 0) {
        free(vb_buf);
        close(vfd);
        set_detail(detail_out, detail_cap, "read_vbmeta_failed");
        return -1;
    }
    close(vfd);

    struct avb_walk_ctx vbmeta_walk;
    if (verify_signed_vbmeta_blob(vb_buf, vb_read_len, trusted_pubkey, trusted_pubkey_len, 0,
                                  &vbmeta_walk, detail_out, detail_cap) != 0) {
        free(vb_buf);
        return -1;
    }
    free(vb_buf);

    int bfd = open(boot_path, O_RDONLY | O_CLOEXEC);
    if (bfd < 0) {
        set_detail(detail_out, detail_cap, "open_boot_failed");
        return -1;
    }
    uint64_t boot_size = 0;
    if (get_file_or_bdev_size(bfd, &boot_size) != 0 || boot_size <= AVB_FOOTER_SIZE) {
        close(bfd);
        set_detail(detail_out, detail_cap, "stat_boot_failed");
        return -1;
    }
    uint8_t footer_raw[AVB_FOOTER_SIZE];
    if (read_exact_at(bfd, boot_size - AVB_FOOTER_SIZE, footer_raw, AVB_FOOTER_SIZE) != 0) {
        close(bfd);
        set_detail(detail_out, detail_cap, "read_boot_footer_failed");
        return -1;
    }
    AvbFooter footer;
    if (!avb_footer_validate_and_byteswap((const AvbFooter*)footer_raw, &footer)) {
        close(bfd);
        set_detail(detail_out, detail_cap, "invalid_boot_avb_footer");
        return -1;
    }
    uint64_t usable_limit = boot_size - AVB_FOOTER_SIZE;
    if (footer.original_image_size == 0 || footer.original_image_size > usable_limit ||
        footer.vbmeta_size < sizeof(AvbVBMetaImageHeader) ||
        footer.vbmeta_size > AOSP_MAX_VBMETA_BYTES ||
        footer.vbmeta_offset < footer.original_image_size ||
        footer.vbmeta_offset > usable_limit ||
        footer.vbmeta_size > usable_limit - footer.vbmeta_offset) {
        close(bfd);
        set_detail(detail_out, detail_cap, "boot_footer_bounds_invalid");
        return -1;
    }

    uint8_t* boot_vb = (uint8_t*)malloc((size_t)footer.vbmeta_size);
    if (!boot_vb) {
        close(bfd);
        set_detail(detail_out, detail_cap, "oom_boot_vbmeta");
        return -1;
    }
    if (read_exact_at(bfd, footer.vbmeta_offset, boot_vb, (size_t)footer.vbmeta_size) != 0) {
        free(boot_vb);
        close(bfd);
        set_detail(detail_out, detail_cap, "read_boot_vbmeta_failed");
        return -1;
    }

    struct avb_walk_ctx boot_walk;
    if (verify_signed_vbmeta_blob(boot_vb, (size_t)footer.vbmeta_size, trusted_pubkey,
                                  trusted_pubkey_len, 1, &boot_walk, detail_out, detail_cap) != 0) {
        free(boot_vb);
        close(bfd);
        return -1;
    }
    free(boot_vb);

    if (boot_walk.hash.image_size != footer.original_image_size) {
        close(bfd);
        set_detail(detail_out, detail_cap, "boot_image_size_mismatch");
        return -1;
    }
    if (boot_walk.hash.image_size != vbmeta_walk.hash.image_size ||
        boot_walk.hash.flags != vbmeta_walk.hash.flags ||
        strcmp(boot_walk.hash.hash_algorithm, vbmeta_walk.hash.hash_algorithm) != 0 ||
        boot_walk.hash.salt_len != vbmeta_walk.hash.salt_len ||
        memcmp(boot_walk.hash.salt, vbmeta_walk.hash.salt, boot_walk.hash.salt_len) != 0 ||
        boot_walk.hash.digest_len != vbmeta_walk.hash.digest_len ||
        memcmp(boot_walk.hash.digest, vbmeta_walk.hash.digest, boot_walk.hash.digest_len) != 0) {
        close(bfd);
        set_detail(detail_out, detail_cap, "boot_vbmeta_descriptor_mismatch");
        return -1;
    }
    if (!aosp_delivery_matches_slot(boot_walk.props.delivery, expected_delivery, slot_suffix)) {
        close(bfd);
        snprintf(detail_out, detail_cap, "delivery_prop_mismatch=%s", boot_walk.props.delivery);
        return -1;
    }
    if (strcmp(boot_walk.props.startup_sha256, running_rc_hex) != 0) {
        close(bfd);
        set_detail(detail_out, detail_cap, "startup_sha256_mismatch");
        return -1;
    }

    AvbSHA256Ctx hctx;
    avb_sha256_init(&hctx);
    avb_sha256_update(&hctx, boot_walk.hash.salt, boot_walk.hash.salt_len);
    uint8_t* chunk = (uint8_t*)malloc(65536U);
    if (!chunk) {
        close(bfd);
        set_detail(detail_out, detail_cap, "oom_boot_stream");
        return -1;
    }
    uint64_t pos = 0;
    while (pos < footer.original_image_size) {
        uint64_t rem = footer.original_image_size - pos;
        size_t take = (rem > 65536U) ? 65536U : (size_t)rem;
        if (read_exact_at(bfd, pos, chunk, take) != 0) {
            free(chunk);
            close(bfd);
            set_detail(detail_out, detail_cap, "read_boot_payload_failed");
            return -1;
        }
        avb_sha256_update(&hctx, chunk, take);
        pos += take;
    }
    free(chunk);
    close(bfd);

    uint8_t* computed = avb_sha256_final(&hctx);
    if (memcmp(computed, boot_walk.hash.digest, AVB_SHA256_DIGEST_SIZE) != 0) {
        set_detail(detail_out, detail_cap, "boot_payload_hash_mismatch");
        return -1;
    }

    snprintf(detail_out, detail_cap, "avb_ok startup=%.16s", running_rc_hex);
    return 0;
}

int aosp_verify_authenticated_slotb_avb(const char* boot_b_path,
                                        const char* vbmeta_b_path,
                                        const char* running_startup_rc_path,
                                        const char* expected_delivery,
                                        const uint8_t* trusted_pubkey,
                                        size_t trusted_pubkey_len,
                                        char* detail_out,
                                        size_t detail_cap) {
    return aosp_verify_authenticated_slot_avb(boot_b_path, vbmeta_b_path, running_startup_rc_path,
                                              expected_delivery, "_b", trusted_pubkey,
                                              trusted_pubkey_len, detail_out, detail_cap);
}

int aosp_check_health_gates(const struct aosp_gate_ops* ops,
                            unsigned int storage_polls,
                            unsigned int poll_interval_ms,
                            char* detail_out,
                            size_t detail_cap) {
    if (!ops || !ops->get_prop || !ops->is_watchdog_disarmed || !ops->is_process_alive ||
        !ops->sample_storage || !ops->sleep_ms) {
        set_detail(detail_out, detail_cap, "missing_gate_ops");
        return -1;
    }

    char val[128];
    unsigned int active_slot = 0;
    if (ops->get_prop(ops->ctx, "ro.boot.slot_suffix", val, sizeof(val)) != 0 ||
        aosp_parse_slot_suffix(val, &active_slot) != 0) {
        set_detail(detail_out, detail_cap, "slot_suffix_invalid");
        return -1;
    }
    if (ops->get_prop(ops->ctx, "sys.boot_completed", val, sizeof(val)) != 0 ||
        strcmp(val, "1") != 0) {
        set_detail(detail_out, detail_cap, "boot_not_completed");
        return -1;
    }
    if (ops->get_prop(ops->ctx, "persist.aosp.disable_boot_mark_successful", val, sizeof(val)) ==
            0 &&
        strcmp(val, "1") == 0) {
        set_detail(detail_out, detail_cap, "kill_switch_enabled");
        return -1;
    }

    char wd_detail[64] = {0};
    if (!ops->is_watchdog_disarmed(ops->ctx, wd_detail, sizeof(wd_detail))) {
        snprintf(detail_out, detail_cap, "watchdog_not_disarmed=%s", wd_detail);
        return -1;
    }

    static const char* const kRequiredSvcs[] = {
        "init.svc.vendor.cdsprpcd",
        "init.svc.vendor.adsprpcd",
        "init.svc.vendor.camera-provider-2-4",
        "init.svc.surfaceflinger",
        "init.svc.adbd",
    };
    for (size_t i = 0; i < sizeof(kRequiredSvcs) / sizeof(kRequiredSvcs[0]); i++) {
        if (ops->get_prop(ops->ctx, kRequiredSvcs[i], val, sizeof(val)) != 0 ||
            strcmp(val, "running") != 0) {
            snprintf(detail_out, detail_cap, "service_not_running=%s", kRequiredSvcs[i]);
            return -1;
        }
    }
    if (!ops->is_process_alive(ops->ctx, "cdsprpcd")) {
        set_detail(detail_out, detail_cap, "cdsprpcd_process_not_alive");
        return -1;
    }

    unsigned int polls = (storage_polls == 0) ? 1U : storage_polls;
    int have_first = 0;
    uint64_t first_ios = 0;
    for (unsigned int i = 0; i < polls; i++) {
        struct aosp_storage_sample sample;
        memset(&sample, 0, sizeof(sample));
        if (ops->sample_storage(ops->ctx, &sample) == 0 && sample.ok) {
            if (sample.host_busy == 0 && sample.inflight_rd == 0 && sample.inflight_wr == 0) {
                set_detail(detail_out, detail_cap, "health_ok_storage_idle");
                return 0;
            }
            if (!have_first) {
                have_first = 1;
                first_ios = sample.completed_ios;
            } else if (sample.completed_ios > first_ios) {
                set_detail(detail_out, detail_cap, "health_ok_storage_progress");
                return 0;
            }
        }
        if (i + 1 < polls) {
            ops->sleep_ms(ops->ctx, poll_interval_ms);
        }
    }

    set_detail(detail_out, detail_cap, "storage_not_responsive");
    return -1;
}

enum aosp_gate_status aosp_run_mark_boot_successful(const struct aosp_gate_ops* ops,
                                                    const struct aosp_gate_config* cfg,
                                                    int dry_run,
                                                    char* detail_out,
                                                    size_t detail_cap) {
    if (!ops || !cfg || !ops->verify_symlink || !ops->run_worker || !ops->acquire_lock ||
        !ops->release_lock || !ops->has_indeterminate_sentinel ||
        !ops->record_indeterminate_sentinel || !ops->clear_indeterminate_sentinel) {
        set_detail(detail_out, detail_cap, "invalid_gate_config");
        return AOSP_GATE_WORKER_ERROR;
    }

    if (!dry_run) {
        /* Exclusive transaction ownership: acquire flock FIRST before any gate work, sentinel
         * mutation, or bootctrl call. Concurrent workers and unrelated lock holders fail closed. */
        int lock_rc = ops->acquire_lock(ops->ctx);
        if (lock_rc == 1) {
            set_detail(detail_out, detail_cap, "boot_gate_lock_busy");
            return AOSP_GATE_LOCKED_BUSY;
        }
        if (lock_rc != 0) {
            set_detail(detail_out, detail_cap, "boot_gate_lock_error");
            return AOSP_GATE_WORKER_ERROR;
        }
        if (ops->has_indeterminate_sentinel(ops->ctx) != 0) {
            ops->release_lock(ops->ctx);
            set_detail(detail_out, detail_cap, "indeterminate_mark_pending_manual_adjudication");
            return AOSP_GATE_INDETERMINATE_PENDING;
        }
    }

    char hdetail[128] = {0};
    if (aosp_check_health_gates(ops, cfg->storage_polls, cfg->poll_interval_ms, hdetail,
                                sizeof(hdetail)) != 0) {
        if (!dry_run) ops->release_lock(ops->ctx);
        set_detail(detail_out, detail_cap, hdetail);
        return AOSP_GATE_SKIP_HEALTH;
    }

    char active_suffix[16] = {0};
    unsigned int active_slot = 0;
    if (ops->get_prop(ops->ctx, "ro.boot.slot_suffix", active_suffix, sizeof(active_suffix)) != 0 ||
        aosp_parse_slot_suffix(active_suffix, &active_slot) != 0) {
        if (!dry_run) ops->release_lock(ops->ctx);
        set_detail(detail_out, detail_cap, "slot_suffix_invalid");
        return AOSP_GATE_SKIP_HEALTH;
    }

    if (!ops->verify_symlink(ops->ctx, cfg->bootdevice_link_path, cfg->bootdevice_target_path)) {
        if (!dry_run) ops->release_lock(ops->ctx);
        set_detail(detail_out, detail_cap, "bootdevice_symlink_invalid");
        return AOSP_GATE_SKIP_SYMLINK;
    }

    const char* boot_path = cfg->boot_path
        ? cfg->boot_path
        : (active_slot == 0U ? "/dev/block/by-name/boot_a" : "/dev/block/by-name/boot_b");
    const char* vbmeta_path = cfg->vbmeta_path
        ? cfg->vbmeta_path
        : (active_slot == 0U ? "/dev/block/by-name/vbmeta_a" : "/dev/block/by-name/vbmeta_b");
    const char* expected_delivery = cfg->expected_delivery
        ? cfg->expected_delivery
        : "slot_installed";

    char avb_detail[128] = {0};
    if (aosp_verify_authenticated_slot_avb(
            boot_path, vbmeta_path, cfg->running_startup_rc_path,
            expected_delivery, active_suffix, cfg->trusted_pubkey, cfg->trusted_pubkey_len,
            avb_detail, sizeof(avb_detail)) != 0) {
        if (!dry_run) ops->release_lock(ops->ctx);
        set_detail(detail_out, detail_cap, avb_detail);
        return AOSP_GATE_SKIP_AVB;
    }

    if (dry_run) {
        if (ops->has_indeterminate_sentinel(ops->ctx) != 0) {
            set_detail(detail_out, detail_cap, "indeterminate_mark_pending_manual_adjudication");
            return AOSP_GATE_INDETERMINATE_PENDING;
        }
        snprintf(detail_out, detail_cap, "dryrun_ready %s %s", hdetail, avb_detail);
        return AOSP_GATE_DRYRUN_READY;
    }

    unsigned int query_tmo =
        (cfg->worker_query_timeout_ms == 0) ? 3000U : cfg->worker_query_timeout_ms;
    unsigned int mark_tmo =
        (cfg->worker_mark_timeout_ms == 0) ? 15000U : cfg->worker_mark_timeout_ms;

    /* 1. Read-only worker query: verify active slot identity & current marked state. */
    struct aosp_cmd_result cres;
    struct aosp_worker_query q;
    memset(&cres, 0, sizeof(cres));
    if (ops->run_worker(ops->ctx, "query", query_tmo, 1, &cres) != 0 ||
        aosp_parse_worker_query_output(&cres, &q) != 0) {
        ops->release_lock(ops->ctx);
        set_detail(detail_out, detail_cap, "bootctrl_worker_query_failed");
        return AOSP_GATE_WORKER_ERROR;
    }
    if (q.slots < 2U || q.current_slot != active_slot || strcmp(q.suffix, active_suffix) != 0 ||
        q.bootable != 1) {
        ops->release_lock(ops->ctx);
        set_detail(detail_out, detail_cap, "bootctrl_active_slot_identity_mismatch");
        return AOSP_GATE_WORKER_ERROR;
    }
    if (q.marked == 1) {
        ops->release_lock(ops->ctx);
        snprintf(detail_out, detail_cap, "already_marked slot=%u %s", active_slot, avb_detail);
        return AOSP_GATE_ALREADY_MARKED;
    }

    /* 2. Write-ahead pending sentinel BEFORE dispatching direct mark worker. */
    if (ops->record_indeterminate_sentinel(ops->ctx, "pending_mark_boot_successful") != 0 ||
        ops->has_indeterminate_sentinel(ops->ctx) == 0) {
        ops->release_lock(ops->ctx);
        set_detail(detail_out, detail_cap, "pending_sentinel_create_failed_refused_mark");
        return AOSP_GATE_WORKER_ERROR;
    }

    /* 3. Dispatch isolated direct mark worker bound to active_slot (NEVER kill on timeout!). */
    const char* mark_op = (active_slot == 0U) ? "mark:_a" : "mark:_b";
    memset(&cres, 0, sizeof(cres));
    int mark_exec = ops->run_worker(ops->ctx, mark_op, mark_tmo, 0, &cres);
    if (cres.timed_out) {
        ops->release_lock(ops->ctx);
        set_detail(detail_out, detail_cap,
                   "indeterminate_mark_timeout_worker_left_running pending_sentinel_retained=1");
        return AOSP_GATE_INDETERMINATE_TIMEOUT;
    }
    if (mark_exec != 0 || cres.exit_code != 0 || cres.stderr_buf[0] != '\0' ||
        (strcmp(cres.stdout_buf, "result=marked_successful\n") != 0 &&
         strcmp(cres.stdout_buf, "result=already_marked\n") != 0)) {
        ops->release_lock(ops->ctx);
        snprintf(detail_out, detail_cap,
                 "bootctrl_worker_mark_failed rc=%d pending_sentinel_retained=1", cres.exit_code);
        return AOSP_GATE_MARK_FAILED;
    }

    /* 4. Independent read-only worker re-verification BEFORE clearing pending sentinel. */
    memset(&cres, 0, sizeof(cres));
    if (ops->run_worker(ops->ctx, "query", query_tmo, 1, &cres) != 0 ||
        aosp_parse_worker_query_output(&cres, &q) != 0 ||
        q.current_slot != active_slot || strcmp(q.suffix, active_suffix) != 0 || q.marked != 1) {
        ops->release_lock(ops->ctx);
        set_detail(detail_out, detail_cap, "post_mark_verify_failed pending_sentinel_retained=1");
        return AOSP_GATE_MARK_FAILED;
    }

    if (ops->clear_indeterminate_sentinel(ops->ctx) != 0) {
        ops->release_lock(ops->ctx);
        set_detail(detail_out, detail_cap, "marked_successful_but_sentinel_clear_failed");
        return AOSP_GATE_SENTINEL_CLEAR_FAILED;
    }

    ops->release_lock(ops->ctx);
    snprintf(detail_out, detail_cap, "marked_successful slot=%u %s", active_slot, avb_detail);
    return AOSP_GATE_MARKED_SUCCESSFUL;
}

/* ---- Default Linux/Android runtime ops ---- */

#define AOSP_GATE_LOCK_PATH "/dev/.aosp_boot_gate.lock"
#define AOSP_GATE_INDET_PATH "/dev/.aosp_boot_gate.indeterminate"

struct linux_gate_ctx {
    int lock_fd;
    char self_exe[PATH_MAX];
    char lock_path[PATH_MAX];
    char indet_path[PATH_MAX];
    char so_path[PATH_MAX];
};

static struct linux_gate_ctx g_linux_gate_ctx = {-1, {0}, {0}, {0}, {0}};

static int set_nonblock_checked(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void drain_pipe_fd(int fd, char* dst, size_t cap, size_t* pos) {
    char discard[256];
    for (;;) {
        ssize_t n;
        if (*pos + 1 < cap) {
            n = read(fd, dst + *pos, cap - 1 - *pos);
            if (n > 0) {
                *pos += (size_t)n;
                continue;
            }
        } else {
            n = read(fd, discard, sizeof(discard));
            if (n > 0) continue;
        }
        break;
    }
}

static int run_exec_capture(const char* const* full_argv,
                            const char* const* custom_envp,
                            unsigned int timeout_ms,
                            int kill_on_timeout,
                            struct aosp_cmd_result* out) {
    memset(out, 0, sizeof(*out));
    struct timespec t0;
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0) return -1;

    int p_out[2] = {-1, -1};
    int p_err[2] = {-1, -1};
    if (pipe(p_out) != 0) return -1;
    if (pipe(p_err) != 0) {
        close(p_out[0]);
        close(p_out[1]);
        return -1;
    }
    if (set_nonblock_checked(p_out[0]) != 0 || set_nonblock_checked(p_err[0]) != 0) {
        close(p_out[0]);
        close(p_out[1]);
        close(p_err[0]);
        close(p_err[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(p_out[0]);
        close(p_out[1]);
        close(p_err[0]);
        close(p_err[1]);
        return -1;
    }
    if (pid == 0) {
        (void)dup2(p_out[1], STDOUT_FILENO);
        (void)dup2(p_err[1], STDERR_FILENO);
        close(p_out[0]);
        close(p_out[1]);
        close(p_err[0]);
        close(p_err[1]);
        if (custom_envp) {
            execve(full_argv[0], (char* const*)full_argv, (char* const*)custom_envp);
        } else {
            execv(full_argv[0], (char* const*)full_argv);
        }
        _exit(127);
    }
    close(p_out[1]);
    close(p_err[1]);

    size_t out_pos = 0;
    size_t err_pos = 0;
    int status = 0;
    int exited = 0;

    for (;;) {
        drain_pipe_fd(p_out[0], out->stdout_buf, sizeof(out->stdout_buf), &out_pos);
        drain_pipe_fd(p_err[0], out->stderr_buf, sizeof(out->stderr_buf), &err_pos);
        if (!exited) {
            pid_t wr = waitpid(pid, &status, WNOHANG);
            if (wr == pid) {
                exited = 1;
                continue;
            }
            struct timespec now;
            if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
                out->timed_out = 1;
                break;
            }
            int64_t elapsed_ms = (now.tv_sec - t0.tv_sec) * 1000LL +
                                 (now.tv_nsec - t0.tv_nsec) / 1000000LL;
            if (elapsed_ms >= (int64_t)timeout_ms) {
                out->timed_out = 1;
                break;
            }
            usleep(20000);
        } else {
            break;
        }
    }

    if (out->timed_out && kill_on_timeout) {
        (void)kill(pid, SIGKILL);
        for (int i = 0; i < 25; i++) {
            pid_t wr = waitpid(pid, &status, WNOHANG);
            if (wr == pid || (wr < 0 && errno == ECHILD)) break;
            usleep(20000);
        }
    }

    close(p_out[0]);
    close(p_err[0]);
    out->stdout_buf[out_pos] = '\0';
    out->stderr_buf[err_pos] = '\0';

    if (out->timed_out) {
        out->exit_code = -1;
        return 0;
    }
    if (WIFEXITED(status)) {
        out->exit_code = WEXITSTATUS(status);
        return 0;
    }
    out->exit_code = -1;
    return -1;
}

static int linux_get_prop(void* ctx, const char* key, char* out, size_t cap) {
    (void)ctx;
    if (!key || !out || cap == 0) return -1;
    const char* const argv[] = {"/system/bin/getprop", key, NULL};
    /* Strip LD_LIBRARY_PATH so /system/bin/getprop links cleanly against /system/lib64
     * even when called inside --mark-boot-successful-worker (which runs with VNDK v29). */
    const char* const envp[] = {"PATH=/system/bin:/vendor/bin", NULL};
    struct aosp_cmd_result res;
    if (run_exec_capture(argv, envp, 3000U, 1, &res) != 0 || res.timed_out || res.exit_code != 0) {
        return -1;
    }
    size_t n = strlen(res.stdout_buf);
    while (n > 0 && (res.stdout_buf[n - 1] == '\n' || res.stdout_buf[n - 1] == '\r')) {
        res.stdout_buf[--n] = '\0';
    }
    snprintf(out, cap, "%s", res.stdout_buf);
    return 0;
}

static int linux_is_watchdog_disarmed(void* ctx, char* detail, size_t cap) {
    (void)ctx;
    int fd = open("/dev/.aosp_wd_pid", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            set_detail(detail, cap, "wd_file_absent");
            return 1;
        }
        set_detail(detail, cap, "wd_file_open_err");
        return 0;
    }
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) {
        set_detail(detail, cap, "wd_file_empty");
        return 0;
    }
    buf[n] = '\0';
    char* end = NULL;
    long pid = strtol(buf, &end, 10);
    if (end == buf || pid <= 1 || pid >= 4194304) {
        set_detail(detail, cap, "wd_pid_unparseable");
        return 0;
    }
    if (kill((pid_t)pid, 0) == -1 && errno == ESRCH) {
        set_detail(detail, cap, "wd_pid_dead");
        return 1;
    }
    set_detail(detail, cap, "wd_pid_alive");
    return 0;
}

static int linux_is_process_alive(void* ctx, const char* comm) {
    (void)ctx;
    if (!comm) return 0;
    DIR* pd = opendir("/proc");
    if (!pd) return 0;
    size_t want_len = strlen(comm);
    struct dirent* de;
    while ((de = readdir(pd)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char path[128], buf[64];
        snprintf(path, sizeof(path), "/proc/%s/comm", de->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
        if ((size_t)n == want_len && memcmp(buf, comm, want_len) == 0) {
            closedir(pd);
            return 1;
        }
    }
    closedir(pd);
    return 0;
}

static int read_small_text(const char* path, char* buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    return 0;
}

static int linux_sample_storage(void* ctx, struct aosp_storage_sample* out) {
    (void)ctx;
    char buf[256];
    memset(out, 0, sizeof(*out));
    if (read_small_text("/sys/class/scsi_host/host0/host_busy", buf, sizeof(buf)) != 0) return -1;
    out->host_busy = atoi(buf);

    if (read_small_text("/sys/block/sda/inflight", buf, sizeof(buf)) != 0) return -1;
    unsigned long long r_in = 0, w_in = 0;
    if (sscanf(buf, "%llu %llu", &r_in, &w_in) != 2) return -1;
    out->inflight_rd = (uint64_t)r_in;
    out->inflight_wr = (uint64_t)w_in;

    if (read_small_text("/sys/block/sda/stat", buf, sizeof(buf)) != 0) return -1;
    unsigned long long f1 = 0, f2 = 0, f3 = 0, f4 = 0, f5 = 0;
    if (sscanf(buf, "%llu %llu %llu %llu %llu", &f1, &f2, &f3, &f4, &f5) < 5) return -1;
    out->completed_ios = (uint64_t)(f1 + f5);
    out->ok = 1;
    return 0;
}

static void linux_sleep_ms(void* ctx, unsigned int ms) {
    (void)ctx;
    usleep((useconds_t)ms * 1000U);
}

static int linux_verify_symlink(void* ctx, const char* link_path, const char* expected_target) {
    (void)ctx;
    return aosp_verify_bootdevice_symlink(link_path, expected_target);
}

static int linux_acquire_lock(void* ctx) {
    struct linux_gate_ctx* lc = (struct linux_gate_ctx*)ctx;
    if (!lc || lc->lock_path[0] == '\0') return -1;
    int fd = open(lc->lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int err = errno;
        close(fd);
        return (err == EWOULDBLOCK || err == EAGAIN) ? 1 : -1;
    }
    lc->lock_fd = fd;
    return 0;
}

static void linux_release_lock(void* ctx) {
    struct linux_gate_ctx* lc = (struct linux_gate_ctx*)ctx;
    if (!lc || lc->lock_fd < 0) return;
    (void)flock(lc->lock_fd, LOCK_UN);
    close(lc->lock_fd);
    lc->lock_fd = -1;
}

static int linux_has_indeterminate_sentinel(void* ctx) {
    struct linux_gate_ctx* lc = (struct linux_gate_ctx*)ctx;
    if (!lc || lc->indet_path[0] == '\0') return 1;
    struct stat st;
    if (stat(lc->indet_path, &st) == 0) return 1;
    if (errno == ENOENT) return 0;
    return 1;
}

static int linux_record_indeterminate_sentinel(void* ctx, const char* reason) {
    struct linux_gate_ctx* lc = (struct linux_gate_ctx*)ctx;
    if (!lc || lc->indet_path[0] == '\0') return -1;
    int fd = open(lc->indet_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    char msg[160];
    int n = snprintf(msg, sizeof(msg), "pending=%s\n", reason ? reason : "pending");
    if (n <= 0 || write(fd, msg, (size_t)n) != (ssize_t)n) {
        close(fd);
        return -1;
    }
    if (fsync(fd) != 0) {
        close(fd);
        return -1;
    }
    return close(fd) == 0 ? 0 : -1;
}

static int linux_clear_indeterminate_sentinel(void* ctx) {
    struct linux_gate_ctx* lc = (struct linux_gate_ctx*)ctx;
    if (!lc || lc->indet_path[0] == '\0') return -1;
    if (unlink(lc->indet_path) == 0 || errno == ENOENT) {
        return 0;
    }
    return -1;
}

static int linux_run_worker(void* ctx,
                            const char* op,
                            unsigned int timeout_ms,
                            int kill_on_timeout,
                            struct aosp_cmd_result* out) {
    struct linux_gate_ctx* lc = (struct linux_gate_ctx*)ctx;
    if (!lc || lc->self_exe[0] == '\0' || !op || !out) return -1;
    if (strcmp(op, "query") == 0) {
        const char* const argv[] = {lc->self_exe, "--bootctrl-worker", "query", NULL};
        const char* const envp[] = {
            AOSP_BOOTCTRL_LD_PATH,
            "PATH=/system/bin:/vendor/bin",
            NULL,
        };
        return run_exec_capture(argv, envp, timeout_ms, kill_on_timeout, out);
    }
    if (strcmp(op, "mark:_a") == 0 || strcmp(op, "mark:_b") == 0) {
        /* Execute mark strictly in-process inside the exclusively locked, clean-LD worker. */
        memset(out, 0, sizeof(*out));
        if (lc->lock_fd < 0) {
            snprintf(out->stderr_buf, sizeof(out->stderr_buf), "mark_refused_lock_not_owned\n");
            out->exit_code = 66;
            return 0;
        }
        const char* ld = getenv("LD_LIBRARY_PATH");
        if (!ld || strcmp(ld, AOSP_BOOTCTRL_LD_PATH_VALUE) != 0) {
            snprintf(out->stderr_buf, sizeof(out->stderr_buf), "mark_refused_bad_ld_path\n");
            out->exit_code = 64;
            return 0;
        }
        unsigned int exp_slot = (op[6] == 'a') ? 0U : 1U;
        const char* exp_suf = (op[6] == 'a') ? "_a" : "_b";
        return direct_bootctrl_mark_locked(lc->so_path, exp_slot, exp_suf, out);
    }
    memset(out, 0, sizeof(*out));
    snprintf(out->stderr_buf, sizeof(out->stderr_buf), "worker_unknown_op=%s\n", op);
    out->exit_code = 64;
    return 0;
}

int aosp_exec_mark_supervisor(const char* self_exe,
                              unsigned int timeout_ms,
                              struct aosp_cmd_result* out) {
    if (!self_exe || self_exe[0] == '\0' || !out) return -1;
    const char* const argv[] = {
        self_exe,
        "--mark-boot-successful-worker",
        "--confirm-installed-boot",
        NULL,
    };
    const char* const envp[] = {
        AOSP_BOOTCTRL_LD_PATH,
        "PATH=/system/bin:/vendor/bin",
        NULL,
    };
    /* NEVER kill the exclusively locked mark worker on timeout. */
    return run_exec_capture(argv, envp, timeout_ms, 0, out);
}

void aosp_init_linux_gate_ops_for_test(struct aosp_gate_ops* ops,
                                       const char* self_exe,
                                       const char* lock_path,
                                       const char* indet_path,
                                       const char* so_path) {
    memset(ops, 0, sizeof(*ops));
    g_linux_gate_ctx.lock_fd = -1;
    snprintf(g_linux_gate_ctx.self_exe, sizeof(g_linux_gate_ctx.self_exe), "%s",
             (self_exe && self_exe[0] != '\0') ? self_exe
                                               : "/dev/.aosp_fstab_mnt/vive_optics_init");
    snprintf(g_linux_gate_ctx.lock_path, sizeof(g_linux_gate_ctx.lock_path), "%s",
             (lock_path && lock_path[0] != '\0') ? lock_path : AOSP_GATE_LOCK_PATH);
    snprintf(g_linux_gate_ctx.indet_path, sizeof(g_linux_gate_ctx.indet_path), "%s",
             (indet_path && indet_path[0] != '\0') ? indet_path : AOSP_GATE_INDET_PATH);
    snprintf(g_linux_gate_ctx.so_path, sizeof(g_linux_gate_ctx.so_path), "%s",
             (so_path && so_path[0] != '\0') ? so_path : AOSP_BOOTCTRL_SO_PATH);
    ops->ctx = &g_linux_gate_ctx;
    ops->get_prop = linux_get_prop;
    ops->is_watchdog_disarmed = linux_is_watchdog_disarmed;
    ops->is_process_alive = linux_is_process_alive;
    ops->sample_storage = linux_sample_storage;
    ops->sleep_ms = linux_sleep_ms;
    ops->verify_symlink = linux_verify_symlink;
    ops->acquire_lock = linux_acquire_lock;
    ops->release_lock = linux_release_lock;
    ops->has_indeterminate_sentinel = linux_has_indeterminate_sentinel;
    ops->record_indeterminate_sentinel = linux_record_indeterminate_sentinel;
    ops->clear_indeterminate_sentinel = linux_clear_indeterminate_sentinel;
    ops->run_worker = linux_run_worker;
}

void aosp_init_linux_gate_ops(struct aosp_gate_ops* ops, const char* self_exe) {
    aosp_init_linux_gate_ops_for_test(ops, self_exe, AOSP_GATE_LOCK_PATH, AOSP_GATE_INDET_PATH,
                                      AOSP_BOOTCTRL_SO_PATH);
}
