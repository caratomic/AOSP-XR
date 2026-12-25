#ifndef AOSP_B1_RELAY_H
#define AOSP_B1_RELAY_H
#include <stddef.h>
#include <stdint.h>

/* Stage C relay configuration override: keeps Stage B1 relay/ ASM and payload/layout/handoff C
 * unmodified while widening RAMDISK_CAP (24 MiB), DEST_TOTAL_SPAN (70 MiB), and
 * MAX_BOOTARGS_BYTES (2048 B) for Android 14 slot-agnostic (_a/_b) bootargs preservation. */
#define MAX_RANGES 256u
#define MAX_DDR_PROPS 48u
#define MAX_DISABLED_NODES 64u
#define MAX_BOOTARGS_BYTES 2048u
#define FDT_CAP 2097152u
#define FDT_IN_CAP 2101248u
#define ENGINE_CAP 4194304u
#define KERNEL_SPAN 44089344u
#define KERNEL_OFFSET 524288u
#define DEST_PREF_BASE UINT64_C(0xa0000000)
#define DEST_KERNEL_REL UINT64_C(0x00080000)
#define DEST_FDT_REL UINT64_C(0x02c00000)
#define DEST_RAMDISK_REL UINT64_C(0x02e00000)
#define DEST_TOTAL_SPAN UINT64_C(0x04600000)
#define RAMDISK_CAP 25165824u
#define ALIGN_2M UINT64_C(0x200000)
#define LOW4G_LIMIT UINT64_C(0x100000000)
#define B1_BUNDLE_MAGIC UINT64_C(0x31424c455241434f)
#define B1_STATUS_MAGIC UINT64_C(0x3142545341434f50)
#define B1_AUTH_TOKEN   UINT64_C(0x965b104b41555448)

struct range { uint64_t start, size; };
struct ddr_prop { char name[32]; uint32_t value; };

struct topology {
 struct range ram[32], reserved[MAX_RANGES];
 size_t nram, nreserved;
 uint8_t memory_reg[512];
 size_t memory_bytes;
 struct ddr_prop ddr_props[MAX_DDR_PROPS];
 size_t nddr;
 uint32_t granule;
 unsigned has_granule;
 uint8_t kaslr_seed[8];
 unsigned has_kaslr_seed;
 char bootargs[MAX_BOOTARGS_BYTES];
 size_t bootargs_len;
 unsigned has_serialno;
 unsigned has_slot_suffix;
 unsigned has_init_rc;
 unsigned has_boot_devices;
 unsigned has_psci_smc;
 char disabled_paths[MAX_DISABLED_NODES][96];
 size_t ndisabled;
 unsigned dynamic_reserved;
 uint64_t dynamic_reserved_bytes;
};

struct layout {
 struct range kernel, fdt, ramdisk;
 uint64_t free_low4g_bytes;
};

struct payload {
 uint64_t offset, size;
 uint8_t sha256[32];
};

struct bundle {
 uint64_t magic, version, total;
 struct payload kernel, fdt, ramdisk;
};

struct b1_relay_status {
 uint64_t magic;
 uint64_t version;
 uint64_t phase;
 uint64_t error;
 uint64_t cpu_valid;
 uint64_t psci_smc_verified;
 uint64_t psci_attempted;
 uint64_t psci_returned;
 int64_t  psci_rc;
 uint64_t source_base;
 uint64_t input_fdt;
 uint64_t input_fdt_bytes;
 uint64_t current_el;
 uint64_t sctlr;
 uint64_t daif;
 uint64_t icache_enabled;
 uint64_t cntfrq;
 uint64_t dt_sha;
 uint64_t dt_infdt;
 uint64_t dt_fdt;
 uint8_t  input_fdt_sha256[32];
 uint8_t  kernel_sha256[32];
 uint8_t  native_fdt_sha256[32];
 uint8_t  ramdisk_sha256[32];
 struct layout plan;
};

uint32_t rbe32(const void *);
uint64_t rbe64(const void *);
void wbe32(void *, uint32_t);
void wbe64(void *, uint64_t);
int relay_cpu_state_valid(uint64_t el, uint64_t sctlr, uint64_t daif);
int fdt_has_psci_smc(const void *data, size_t n);
int fdt_identity_check_live738(const void *data, size_t n);
void *relay_memcpy(void *d, const void *s, size_t n);
void *relay_memset(void *d, int c, size_t n);
int fdt_identity_check_native965(const void *data, size_t n);
int topology_read(const void *data, size_t n, struct topology *t, int live_mode);
int layout_plan(const struct topology *live, const struct topology *native,
                struct range source, struct range incoming, struct layout *out);
int format_relay_status_prop(const struct b1_relay_status *st, size_t ram_bytes,
                             char *out, size_t cap, size_t *written);
int fdt_materialize(const void *data, size_t n, const struct topology *live,
                    const struct topology *native, const struct layout *p,
                    size_t ram_bytes, const char *relay_status_str,
                    void *out, size_t cap, size_t *used);
int payload_check(const uint8_t *b, size_t bytes, const struct bundle *m);
int relocate_bytes(void *dest, size_t span, const void *src, size_t bytes);
void relay_main(uint64_t fdt, uint64_t x1, uint64_t x2, uint64_t x3);
#endif
