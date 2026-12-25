/*
 * AOSP-XR Slot-Agnostic Stage-C — On-Demand Authenticated Boot-Success Gate
 *
 * Uses AOSP libavb RSA-4096 verification against the pinned project public key,
 * nonfatal runtime health checks, safe /dev/block/bootdevice symlink handling,
 * write-ahead pending sentinel + flock serialization, and an isolated execve'd
 * direct worker for stock /vendor/lib64/libboot_control_qti.so (zero VINTF/HIDL
 * exposure to vold and zero automatic marking during boot).
 */
#ifndef AOSP_BOOT_SUCCESS_GATE_H
#define AOSP_BOOT_SUCCESS_GATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AOSP_MAX_VBMETA_BYTES 65536U
#define AOSP_BOOTDEVICE_LINK_PATH "/dev/block/bootdevice"
#define AOSP_BOOTDEVICE_TARGET_PATH "/dev/block/platform/soc/1d84000.ufshc"
#define AOSP_BOOTCTRL_SO_PATH "/vendor/lib64/libboot_control_qti.so"
#define AOSP_BOOTCTRL_LD_PATH_VALUE "/vendor/lib64:/apex/com.android.vndk.v30/lib64"
#define AOSP_BOOTCTRL_LD_PATH "LD_LIBRARY_PATH=" AOSP_BOOTCTRL_LD_PATH_VALUE
#define AOSP_HW_MODULE_TAG 0x48574d54U /* 'HWMT' */
#define AOSP_BOOT_CONTROL_API_V0_1 0x0001U

/* Exact 64-bit AOSP hardware/hardware.h + hardware/boot_control.h ABI verified against bootctrl.kona.so. */
struct aosp_hw_module_t {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char* id;
    const char* name;
    const char* author;
    void* methods;
    void* dso;
    uint64_t reserved[32 - 7];
};

struct aosp_boot_control_module_t {
    struct aosp_hw_module_t common;
    void (*init)(struct aosp_boot_control_module_t* module);
    unsigned (*getNumberSlots)(struct aosp_boot_control_module_t* module);
    unsigned (*getCurrentSlot)(struct aosp_boot_control_module_t* module);
    int (*markBootSuccessful)(struct aosp_boot_control_module_t* module);
    int (*setActiveBootSlot)(struct aosp_boot_control_module_t* module, unsigned slot);
    int (*setSlotAsUnbootable)(struct aosp_boot_control_module_t* module, unsigned slot);
    int (*isSlotBootable)(struct aosp_boot_control_module_t* module, unsigned slot);
    const char* (*getSuffix)(struct aosp_boot_control_module_t* module, unsigned slot);
    int (*isSlotMarkedSuccessful)(struct aosp_boot_control_module_t* module, unsigned slot);
    void* reserved[31];
};

_Static_assert(sizeof(struct aosp_hw_module_t) == 0xf8U, "hw_module_t size must be 0xf8");
_Static_assert(offsetof(struct aosp_boot_control_module_t, init) == 0x0f8U, "init offset");
_Static_assert(offsetof(struct aosp_boot_control_module_t, getNumberSlots) == 0x100U, "getNumberSlots offset");
_Static_assert(offsetof(struct aosp_boot_control_module_t, getCurrentSlot) == 0x108U, "getCurrentSlot offset");
_Static_assert(offsetof(struct aosp_boot_control_module_t, markBootSuccessful) == 0x110U, "markBootSuccessful offset");
_Static_assert(offsetof(struct aosp_boot_control_module_t, isSlotBootable) == 0x128U, "isSlotBootable offset");
_Static_assert(offsetof(struct aosp_boot_control_module_t, getSuffix) == 0x130U, "getSuffix offset");
_Static_assert(offsetof(struct aosp_boot_control_module_t, isSlotMarkedSuccessful) == 0x138U, "isSlotMarkedSuccessful offset");

enum aosp_symlink_result {
    AOSP_SYMLINK_CREATED = 0,
    AOSP_SYMLINK_EXISTING_OK = 1,
    AOSP_SYMLINK_CONFLICT = -1,
    AOSP_SYMLINK_IO_ERROR = -2,
};

enum aosp_gate_status {
    AOSP_GATE_MARKED_SUCCESSFUL = 0,
    AOSP_GATE_ALREADY_MARKED = 1,
    AOSP_GATE_DRYRUN_READY = 2,
    AOSP_GATE_SKIP_HEALTH = 10,
    AOSP_GATE_SKIP_SYMLINK = 11,
    AOSP_GATE_SKIP_AVB = 12,
    AOSP_GATE_WORKER_ERROR = 20,
    AOSP_GATE_MARK_FAILED = 21,
    AOSP_GATE_INDETERMINATE_TIMEOUT = 22,
    AOSP_GATE_SENTINEL_CLEAR_FAILED = 24,
    AOSP_GATE_LOCKED_BUSY = 25,
    AOSP_GATE_INDETERMINATE_PENDING = 26,
};

struct aosp_cmd_result {
    int exit_code;
    int timed_out;
    char stdout_buf[512];
    char stderr_buf[512];
};

struct aosp_worker_query {
    int valid;
    unsigned int slots;
    unsigned int current_slot;
    char suffix[16];
    int bootable;
    int marked;
    char suffix0[16];
    int bootable0;
    int marked0;
    char suffix1[16];
    int bootable1;
    int marked1;
};

struct aosp_storage_sample {
    int ok;
    int host_busy;
    uint64_t inflight_rd;
    uint64_t inflight_wr;
    uint64_t completed_ios;
};

struct aosp_gate_ops {
    void* ctx;
    int (*get_prop)(void* ctx, const char* key, char* out, size_t cap);
    int (*is_watchdog_disarmed)(void* ctx, char* detail, size_t cap);
    int (*is_process_alive)(void* ctx, const char* comm);
    int (*sample_storage)(void* ctx, struct aosp_storage_sample* out);
    void (*sleep_ms)(void* ctx, unsigned int ms);
    int (*verify_symlink)(void* ctx, const char* link_path, const char* expected_target);
    int (*acquire_lock)(void* ctx);
    void (*release_lock)(void* ctx);
    int (*has_indeterminate_sentinel)(void* ctx);
    int (*record_indeterminate_sentinel)(void* ctx, const char* reason);
    int (*clear_indeterminate_sentinel)(void* ctx);
    /* Runs isolated fresh-exec'd worker ("query" or "mark").
     * kill_on_timeout != 0 performs bounded WNOHANG reap on query timeout;
     * kill_on_timeout == 0 NEVER kills the worker during mark-boot-successful. */
    int (*run_worker)(void* ctx, const char* op, unsigned int timeout_ms,
                      int kill_on_timeout, struct aosp_cmd_result* out);
};

struct aosp_gate_config {
    const char* boot_path;
    const char* vbmeta_path;
    const char* running_startup_rc_path;
    const char* expected_delivery;
    const char* bootdevice_link_path;
    const char* bootdevice_target_path;
    const uint8_t* trusted_pubkey;
    size_t trusted_pubkey_len;
    unsigned int storage_polls;
    unsigned int poll_interval_ms;
    unsigned int worker_query_timeout_ms;
    unsigned int worker_mark_timeout_ms;
};

/* Safely ensures link_path -> expected_target only when absent; refuses conflicting paths. */
enum aosp_symlink_result aosp_ensure_bootdevice_symlink(const char* link_path,
                                                        const char* expected_target);

/* Checks link_path is already a symlink with exact target expected_target (read-only). */
int aosp_verify_bootdevice_symlink(const char* link_path, const char* expected_target);

/* Strictly parses structured stdout from --bootctrl-worker query. */
int aosp_parse_worker_query_output(const struct aosp_cmd_result* res,
                                   struct aosp_worker_query* out);

/* Computes lowercase 64-char hex SHA-256 of a file using libavb SHA-256. */
int aosp_sha256_file_hex(const char* path, char hex_out[65]);

/* Parses ro.boot.slot_suffix ("_a" -> 0, "_b" -> 1); fails closed on anything else. */
int aosp_parse_slot_suffix(const char* slot_suffix, unsigned int* slot_out);

/* Checks signed AVB delivery property against slot policy (universal "slot_installed",
 * plus legacy "slotb_installed" on "_b" only when expected_delivery is NULL/"slot_installed"). */
int aosp_delivery_matches_slot(const char* actual_delivery,
                               const char* expected_delivery,
                               const char* slot_suffix);

/* Authenticates active boot_<slot> and vbmeta_<slot> via libavb RSA-4096 against trusted_pubkey. */
int aosp_verify_authenticated_slot_avb(const char* boot_path,
                                       const char* vbmeta_path,
                                       const char* running_startup_rc_path,
                                       const char* expected_delivery,
                                       const char* slot_suffix,
                                       const uint8_t* trusted_pubkey,
                                       size_t trusted_pubkey_len,
                                       char* detail_out,
                                       size_t detail_cap);

/* Compatibility wrapper authenticating slot _b via aosp_verify_authenticated_slot_avb(). */
int aosp_verify_authenticated_slotb_avb(const char* boot_b_path,
                                        const char* vbmeta_b_path,
                                        const char* running_startup_rc_path,
                                        const char* expected_delivery,
                                        const uint8_t* trusted_pubkey,
                                        size_t trusted_pubkey_len,
                                        char* detail_out,
                                        size_t detail_cap);

/* Runs nonfatal runtime health checks. */
int aosp_check_health_gates(const struct aosp_gate_ops* ops,
                            unsigned int storage_polls,
                            unsigned int poll_interval_ms,
                            char* detail_out,
                            size_t detail_cap);

/* Validates boot_control_module_t HMI header and required function pointers. */
int aosp_validate_bootctrl_hmi(const struct aosp_boot_control_module_t* mod);

/* Strictly read-only query worker loaded in a fresh exec'd process with fixed LD_LIBRARY_PATH.
 * Only accepts op == "query"; any mutating op (including "mark") is refused before dlopen. */
int aosp_bootctrl_worker_main(const char* so_path, const char* op);

/* Spawns --mark-boot-successful-worker with clean LD_LIBRARY_PATH under a non-killing supervisor
 * timeout so the worker holds exclusive flock + write-ahead sentinel for the entire transaction. */
int aosp_exec_mark_supervisor(const char* self_exe,
                              unsigned int timeout_ms,
                              struct aosp_cmd_result* out);

/* Executes the full on-demand gate and (when dry_run == 0) in-process locked bootctrl mark. */
enum aosp_gate_status aosp_run_mark_boot_successful(const struct aosp_gate_ops* ops,
                                                    const struct aosp_gate_config* cfg,
                                                    int dry_run,
                                                    char* detail_out,
                                                    size_t detail_cap);

/* Default Linux/Android ops implementation (self_exe is argv[0] for fresh execve query workers). */
void aosp_init_linux_gate_ops(struct aosp_gate_ops* ops, const char* self_exe);

/* Linux/Android ops with caller-supplied lock/sentinel/so paths (for host concurrency tests). */
void aosp_init_linux_gate_ops_for_test(struct aosp_gate_ops* ops,
                                       const char* self_exe,
                                       const char* lock_path,
                                       const char* indet_path,
                                       const char* so_path);

#ifdef __cplusplus
}
#endif

#endif /* AOSP_BOOT_SUCCESS_GATE_H */
