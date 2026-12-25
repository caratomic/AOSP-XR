#ifndef AOSP_PROP_PROBE_H
#define AOSP_PROP_PROBE_H

#include <stddef.h>
#include <stdint.h>

/* Freestanding, bounds-checked read-only parser for Android Bionic prop_area
 * files under /dev/__properties__/u:object_r:{usb_control_prop,init_service_status_prop}:s0.
 * Both files are explicitly readable by u:r:kernel:s0 (via domain/coredomain)
 * in baked plat_sepolicy.cil under enforcing SELinux. */

#define AOSP_PROP_AREA_MAGIC   0x504f5250U
#define AOSP_PROP_AREA_VERSION 0xfc6ed0abU
#define AOSP_PROP_AREA_HDR_LEN 128U
#define AOSP_PROP_BT_HDR_LEN   20U
#define AOSP_PROP_INFO_VAL_OFF 4U
#define AOSP_PROP_INFO_VAL_MAX 92U
#define AOSP_PROP_INFO_NAM_OFF 96U
#define AOSP_PROP_LONG_FLAG    (1U << 16)

static inline uint32_t aosp_rd_u32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline int aosp_cmp_prop_seg(const char *a, uint32_t alen, const char *b, uint32_t blen) {
    if (alen < blen) return -1;
    if (alen > blen) return 1;
    for (uint32_t i = 0; i < alen; i++) {
        uint8_t ca = (uint8_t)a[i];
        uint8_t cb = (uint8_t)b[i];
        if (ca != cb) return (ca < cb) ? -1 : 1;
    }
    return 0;
}

static inline size_t aosp_str_len(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') n++;
    return n;
}

static inline int aosp_str_eq(const char *a, const char *b) {
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) return 0;
        i++;
    }
    return a[i] == '\0' && b[i] == '\0';
}

/* Looks up `full_name` in a read-only snapshot of a Bionic prop_area file.
 * Returns 1 and copies NUL-terminated value into val_out (size >= 92) on exact match,
 * or 0 if not found / corrupt / truncated / long-flag. */
static inline int aosp_prop_area_get(const uint8_t *buf, size_t buf_len,
                                     const char *full_name,
                                     char *val_out, size_t val_cap) {
    if (!buf || !full_name || !val_out || val_cap < AOSP_PROP_INFO_VAL_MAX) return 0;
    if (buf_len < AOSP_PROP_AREA_HDR_LEN + AOSP_PROP_BT_HDR_LEN) return 0;
    uint32_t bytes_used = aosp_rd_u32(buf + 0);
    uint32_t magic = aosp_rd_u32(buf + 8);
    uint32_t version = aosp_rd_u32(buf + 12);
    if (magic != AOSP_PROP_AREA_MAGIC || version != AOSP_PROP_AREA_VERSION) return 0;

    size_t max_data = buf_len - AOSP_PROP_AREA_HDR_LEN;
    size_t data_len = (bytes_used < max_data) ? (size_t)bytes_used : max_data;
    if (data_len < AOSP_PROP_BT_HDR_LEN) return 0;
    const uint8_t *data = buf + AOSP_PROP_AREA_HDR_LEN;

    /* Root prop_bt sits at data + 0; its children start the first segment tree. */
    uint32_t cur_off = aosp_rd_u32(data + 16);
    if (cur_off == 0) return 0;

    const char *seg = full_name;
    uint32_t found_prop_off = 0;
    unsigned total_steps = 0;

    for (;;) {
        const char *dot = seg;
        while (*dot != '\0' && *dot != '.') dot++;
        uint32_t seglen = (uint32_t)(dot - seg);
        if (seglen == 0) return 0;

        /* Binary search sibling tree at cur_off for segment [seg, seglen) */
        uint32_t node_off = cur_off;
        uint32_t matched_off = 0;
        int matched = 0;
        while (node_off != 0) {
            if (++total_steps > 512U) return 0;
            if ((size_t)node_off + AOSP_PROP_BT_HDR_LEN > data_len) return 0;
            uint32_t namelen = aosp_rd_u32(data + node_off + 0);
            if (namelen == 0 || (size_t)node_off + AOSP_PROP_BT_HDR_LEN + (size_t)namelen >= data_len) {
                return 0;
            }
            const char *nstr = (const char *)(data + node_off + AOSP_PROP_BT_HDR_LEN);
            if (nstr[namelen] != '\0') return 0;
            int cmp = aosp_cmp_prop_seg(seg, seglen, nstr, namelen);
            if (cmp == 0) {
                matched_off = node_off;
                matched = 1;
                break;
            } else if (cmp < 0) {
                node_off = aosp_rd_u32(data + node_off + 8);  /* left */
            } else {
                node_off = aosp_rd_u32(data + node_off + 12); /* right */
            }
        }
        if (!matched) return 0;

        if (*dot == '\0') {
            found_prop_off = aosp_rd_u32(data + matched_off + 4); /* prop */
            break;
        }
        cur_off = aosp_rd_u32(data + matched_off + 16); /* children */
        if (cur_off == 0) return 0;
        seg = dot + 1;
    }

    if (found_prop_off == 0) return 0;
    size_t fn_len = aosp_str_len(full_name);
    if ((size_t)found_prop_off + AOSP_PROP_INFO_NAM_OFF + fn_len >= data_len) return 0;

    const uint8_t *pi = data + found_prop_off;
    uint32_t serial = aosp_rd_u32(pi + 0);
    if (serial & AOSP_PROP_LONG_FLAG) return 0;

    const char *pi_name = (const char *)(pi + AOSP_PROP_INFO_NAM_OFF);
    for (size_t i = 0; i < fn_len; i++) {
        if (pi_name[i] != full_name[i]) return 0;
    }
    if (pi_name[fn_len] != '\0') return 0;

    const char *pi_val = (const char *)(pi + AOSP_PROP_INFO_VAL_OFF);
    size_t vlen = 0;
    while (vlen < AOSP_PROP_INFO_VAL_MAX - 1U && pi_val[vlen] != '\0') {
        val_out[vlen] = pi_val[vlen];
        vlen++;
    }
    val_out[vlen] = '\0';
    return 1;
}

static inline int aosp_prop_equals(const uint8_t *buf, size_t len,
                                   const char *name, const char *want) {
    char val[AOSP_PROP_INFO_VAL_MAX];
    if (!aosp_prop_area_get(buf, len, name, val, sizeof(val))) return 0;
    return aosp_str_eq(val, want);
}

/* Classifies startup progress from read-only snapshots of usb_control_prop
 * and init_service_status_prop (both SELinux-allowed for u:r:kernel:s0).
 *   0 (+0s,  75s): unreadable / pre-on-init (sys.usb.configfs != "1")
 *   1 (+8s,  83s): on init reached (configfs=1 & controller=a600000.dwc3), pre-late-init
 *   2 (+16s, 91s): late-init reached (sys.usb.config=adb), init.svc.adbd != "running"
 *   3 (+24s, 99s): adbd running (init.svc.adbd=running), sys.usb.state != "adb" (ffs not ready)
 *   4 (+32s,107s): adbd running AND sys.usb.state=adb (ffs.ready=1 fired & UDC written)
 */
static inline unsigned aosp_prop_startup_stage(const uint8_t *usb_buf, size_t usb_len,
                                               const uint8_t *svc_buf, size_t svc_len) {
    if (!aosp_prop_equals(usb_buf, usb_len, "sys.usb.configfs", "1") ||
        !aosp_prop_equals(usb_buf, usb_len, "sys.usb.controller", "a600000.dwc3")) {
        return 0U;
    }
    if (!aosp_prop_equals(usb_buf, usb_len, "sys.usb.config", "adb")) {
        return 1U;
    }
    if (!aosp_prop_equals(svc_buf, svc_len, "init.svc.adbd", "running")) {
        return 2U;
    }
    if (!aosp_prop_equals(usb_buf, usb_len, "sys.usb.state", "adb")) {
        return 3U;
    }
    return 4U;
}

/* Classifies adbd failure stage from SELinux-allowed read-only probes at 75s:
 *   0 (+0s,  75s): /apex/com.android.runtime/bin/linker64 not openable OR init_service_status_prop unreadable/invalid
 *   1 (+8s,  83s): linker64 & svc prop valid, but /linkerconfig/ld.config.txt <= 64B (update_linker_config failed)
 *   2 (+16s, 91s): ld.config.txt generated (>64B), init.svc.adbd absent/stopped (Service::Start rejected or stopped)
 *   3 (+24s, 99s): ld.config.txt generated (>64B), init.svc.adbd == "restarting" (adbd crash-looping)
 *   4 (+32s,107s): ld.config.txt generated (>64B), init.svc.adbd == "running"
 */
static inline unsigned aosp_adbd_diag_stage(int linker64_ok, size_t ldcfg_len,
                                            const uint8_t *svc_buf, size_t svc_len) {
    if (!linker64_ok || !svc_buf || svc_len < AOSP_PROP_AREA_HDR_LEN + AOSP_PROP_BT_HDR_LEN) {
        return 0U;
    }
    if (aosp_rd_u32(svc_buf + 8) != AOSP_PROP_AREA_MAGIC ||
        aosp_rd_u32(svc_buf + 12) != AOSP_PROP_AREA_VERSION) {
        return 0U;
    }
    if (ldcfg_len <= 64U) {
        return 1U;
    }
    if (aosp_prop_equals(svc_buf, svc_len, "init.svc.adbd", "running")) {
        return 4U;
    }
    if (aosp_prop_equals(svc_buf, svc_len, "init.svc.adbd", "restarting")) {
        return 3U;
    }
    return 2U;
}

/* Classifies ro.apex.updatable + exact init.svc.adbd state purely via shared
 * /dev/__properties__/ (immune to init's CLONE_NEWNS bootstrap mount namespace):
 *   0 (+0s,  75s): exported_default_prop/init_service_status_prop unreadable/invalid OR ro.apex.updatable != "true"
 *   1 (+8s,  83s): ro.apex.updatable == "true", init.svc.adbd ABSENT (Service::Start never set it)
 *   2 (+16s, 91s): ro.apex.updatable == "true", init.svc.adbd == "stopped" (or non-restarting/non-running)
 *   3 (+24s, 99s): ro.apex.updatable == "true", init.svc.adbd == "restarting" (adbd crash-looping)
 *   4 (+32s,107s): ro.apex.updatable == "true", init.svc.adbd == "running"
 */
static inline unsigned aosp_v8_svc_diag_stage(const uint8_t *exp_buf, size_t exp_len,
                                              const uint8_t *svc_buf, size_t svc_len) {
    if (!exp_buf || !svc_buf ||
        exp_len < AOSP_PROP_AREA_HDR_LEN + AOSP_PROP_BT_HDR_LEN ||
        svc_len < AOSP_PROP_AREA_HDR_LEN + AOSP_PROP_BT_HDR_LEN) {
        return 0U;
    }
    if (aosp_rd_u32(svc_buf + 8) != AOSP_PROP_AREA_MAGIC ||
        aosp_rd_u32(svc_buf + 12) != AOSP_PROP_AREA_VERSION) {
        return 0U;
    }
    if (!aosp_prop_equals(exp_buf, exp_len, "ro.apex.updatable", "true")) {
        return 0U;
    }
    char val[AOSP_PROP_INFO_VAL_MAX];
    if (!aosp_prop_area_get(svc_buf, svc_len, "init.svc.adbd", val, sizeof(val))) {
        return 1U;
    }
    if (aosp_str_eq(val, "running")) {
        return 4U;
    }
    if (aosp_str_eq(val, "restarting")) {
        return 3U;
    }
    return 2U;
}

/* Classifies ro.apex.updatable + init.svc.adbd transitions purely via the single
 * usb_control_prop file already proven readable on silicon in v6:
 *   0 (+0s,  75s): usb_control_prop unreadable OR ro.apex.updatable != "true" (sys.usb.state not apex_true, svc_*, or adb)
 *   1 (+8s,  83s): sys.usb.state == "apex_true" (ro.apex.updatable=true, init.svc.adbd never transitioned)
 *   2 (+16s, 91s): sys.usb.state == "svc_stopped" (init.svc.adbd == stopped)
 *   3 (+24s, 99s): sys.usb.state == "svc_restarting" (init.svc.adbd == restarting; adbd crash-looping)
 *   4 (+32s,107s): sys.usb.state == "svc_running" or "adb" (adbd running)
 */
static inline unsigned aosp_v9_usb_state_stage(const uint8_t *usb_buf, size_t usb_len) {
    if (!aosp_prop_equals(usb_buf, usb_len, "sys.usb.config", "adb")) {
        return 0U;
    }
    char st[AOSP_PROP_INFO_VAL_MAX];
    if (!aosp_prop_area_get(usb_buf, usb_len, "sys.usb.state", st, sizeof(st))) {
        return 0U;
    }
    if (aosp_str_eq(st, "svc_running") || aosp_str_eq(st, "adb")) {
        return 4U;
    }
    if (aosp_str_eq(st, "svc_restarting")) {
        return 3U;
    }
    if (aosp_str_eq(st, "svc_stopped")) {
        return 2U;
    }
    if (aosp_str_eq(st, "apex_true")) {
        return 1U;
    }
    return 0U;
}

/* Classifies ro.apex.updatable + init.svc.logd (same /system/bin/linker64 as adbd!)
 * purely via usb_control_prop:
 *   0 (+0s,  75s): usb_control_prop unreadable OR sys.usb.controller != "apex_true"
 *   1 (+8s,  83s): ro.apex.updatable=true, logd stopped/absent
 *   2 (+16s, 91s): ro.apex.updatable=true, logd ALSO restarting (linker64/ld.config.txt broken!)
 *   3 (+24s, 99s): ro.apex.updatable=true, logd RUNNING (linker64/ld.config.txt OK; crash is adbd-specific!)
 *   4 (+32s,107s): sys.usb.state == "adb" (ffs.ready=1 fired & UDC written)
 */
static inline unsigned aosp_v10_logd_apex_stage(const uint8_t *usb_buf, size_t usb_len) {
    if (!aosp_prop_equals(usb_buf, usb_len, "sys.usb.config", "adb") ||
        !aosp_prop_equals(usb_buf, usb_len, "sys.usb.controller", "apex_true")) {
        return 0U;
    }
    char st[AOSP_PROP_INFO_VAL_MAX];
    if (!aosp_prop_area_get(usb_buf, usb_len, "sys.usb.state", st, sizeof(st))) {
        return 1U;
    }
    if (aosp_str_eq(st, "adb")) {
        return 4U;
    }
    if (aosp_str_eq(st, "logd_running")) {
        return 3U;
    }
    if (aosp_str_eq(st, "logd_restarting")) {
        return 2U;
    }
    return 1U;
}

/* Unmasked 2-bit truth table from usb_control_prop (silicon-proven in v6/v9):
 *   bit1 = (sys.usb.controller == "apex_true"), bit0 = (sys.usb.state == "logd_running")
 *   0 (+0s,  75s): apex_ok=0, logd_ok=0 (ro.apex.updatable!=true AND logd not running)
 *   1 (+8s,  83s): apex_ok=0, logd_ok=1 (ro.apex.updatable!=true YET logd running)
 *   2 (+16s, 91s): apex_ok=1, logd_ok=0 (ro.apex.updatable=true AND logd not running)
 *   3 (+24s, 99s): apex_ok=1, logd_ok=1 (ro.apex.updatable=true AND logd running -> adbd-specific crash!)
 *   4 (+32s,107s): sys.usb.state == "adb" (ffs.ready=1 fired & UDC written)
 */
static inline unsigned aosp_v11_diag_stage(const uint8_t *usb_buf, size_t usb_len) {
    if (!aosp_prop_equals(usb_buf, usb_len, "sys.usb.config", "adb")) {
        return 0U;
    }
    if (aosp_prop_equals(usb_buf, usb_len, "sys.usb.state", "adb")) {
        return 4U;
    }
    unsigned apex_ok = aosp_prop_equals(usb_buf, usb_len, "sys.usb.controller", "apex_true") ? 2U : 0U;
    unsigned logd_ok = aosp_prop_equals(usb_buf, usb_len, "sys.usb.state", "logd_running") ? 1U : 0U;
    return apex_ok + logd_ok;
}

/* Classifies v12 boot progress via silicon-proven usb_control_prop:
 *   0 (+0s,  75s): sys.usb.config != "adb" or usb_control_prop unreadable
 *   1 (+8s,  83s): sys.usb.config == "adb", logd not running & adbd not running (e.g. logd_restarting)
 *   2 (+16s, 91s): logd_running or adbd_restarting (adbd still crash-looping)
 *   3 (+24s, 99s): adbd_running (adbd staying up, ffs.ready not yet 1)
 *   4 (+32s,107s): sys.usb.state == "adb" (ffs.ready=1 fired & UDC written)
 */
static inline unsigned aosp_v12_stage(const uint8_t *usb_buf, size_t usb_len) {
    if (!aosp_prop_equals(usb_buf, usb_len, "sys.usb.config", "adb")) {
        return 0U;
    }
    char st[AOSP_PROP_INFO_VAL_MAX];
    if (!aosp_prop_area_get(usb_buf, usb_len, "sys.usb.state", st, sizeof(st))) {
        return 1U;
    }
    if (aosp_str_eq(st, "adb")) {
        return 4U;
    }
    if (aosp_str_eq(st, "adbd_running")) {
        return 3U;
    }
    if (aosp_str_eq(st, "logd_running") || aosp_str_eq(st, "adbd_restarting")) {
        return 2U;
    }
    return 1U;
}

/* Unmasked v17 split: logd mirrored to persist.sys.usb.usbradio.config, adbd to sys.usb.state.
 *   0 (+0s,  75s): sys.usb.config != "adb" or unreadable
 *   1 (+8s,  83s): logd != "logd_running" AND adbd != "adbd_running" (runtime APEX NOT mounted)
 *   2 (+16s, 91s): logd == "logd_running" AND adbd != "adbd_running" (runtime APEX MOUNTED! Only adbd failed!)
 *   3 (+24s, 99s): adbd == "adbd_running" (adbd up, ffs.ready not yet 1)
 *   4 (+32s,107s): sys.usb.state == "adb" (ffs.ready=1 fired & UDC written)
 */
static inline unsigned aosp_v17_stage(const uint8_t *usb_buf, size_t usb_len) {
    if (!aosp_prop_equals(usb_buf, usb_len, "sys.usb.config", "adb")) {
        return 0U;
    }
    if (aosp_prop_equals(usb_buf, usb_len, "sys.usb.state", "adb")) {
        return 4U;
    }
    if (aosp_prop_equals(usb_buf, usb_len, "sys.usb.state", "adbd_running")) {
        return 3U;
    }
    if (aosp_prop_equals(usb_buf, usb_len, "persist.sys.usb.usbradio.config", "logd_running")) {
        return 2U;
    }
    return 1U;
}

/* Unmasked v19 split (logd + adbd_restarting vs adbd_never_started vs adbd_running vs adb):
 *   0 (+0s,  75s): logd != "logd_running" or sys.usb.config != "adb"
 *   1 (+8s,  83s): logd == "logd_running" AND sys.usb.state != "adbd_restarting"/"adbd_running"/"adb" (adbd never started!)
 *   2 (+16s, 91s): logd == "logd_running" AND sys.usb.state == "adbd_restarting" (adbd started & crash-looped!)
 *   3 (+24s, 99s): sys.usb.state == "adbd_running" (adbd staying up, ffs.ready not yet 1)
 *   4 (+32s,107s): sys.usb.state == "adb" (ffs.ready=1 fired & UDC written)
 */
static inline unsigned aosp_v19_stage(const uint8_t *usb_buf, size_t usb_len) {
    if (!aosp_prop_equals(usb_buf, usb_len, "sys.usb.config", "adb")) {
        return 0U;
    }
    if (aosp_prop_equals(usb_buf, usb_len, "sys.usb.state", "adb")) {
        return 4U;
    }
    if (aosp_prop_equals(usb_buf, usb_len, "sys.usb.state", "adbd_running")) {
        return 3U;
    }
    if (!aosp_prop_equals(usb_buf, usb_len, "persist.sys.usb.usbradio.config", "logd_running")) {
        return 0U;
    }
    if (aosp_prop_equals(usb_buf, usb_len, "sys.usb.state", "adbd_restarting")) {
        return 2U;
    }
    return 1U;
}

static inline uint32_t aosp_startup_extra_seconds(unsigned stage) {
    return (stage <= 4U) ? (stage * 8U) : 0U;
}

#endif
