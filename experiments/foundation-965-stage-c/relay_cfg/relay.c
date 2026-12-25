#include "relay.h"
#include "b1_sha256.h"
#include <string.h>

extern uint8_t _start[], __engine_end[];
extern int relay_cpu_state(uint64_t *, uint64_t *, uint64_t *);
extern uint64_t relay_enable_icache(void);
extern uint64_t relay_read_cntvct(void);
extern uint64_t relay_read_cntfrq(void);
extern int64_t relay_psci_reset(void);
extern void relay_handoff(uint64_t, uint64_t) __attribute__((noreturn));
extern const struct bundle bundle_info;

/* Closed by default in review builds. Flipping requires explicit Codex sign-off & owner authorization. */
#ifndef B1_COMPILE_KERNEL_ENTRY_AUTH
#define B1_COMPILE_KERNEL_ENTRY_AUTH UINT64_C(0)
#endif
#ifndef B1_COMPILE_PSCI_RESET_AUTH
#define B1_COMPILE_PSCI_RESET_AUTH UINT64_C(0)
#endif

volatile const uint64_t kernel_entry_authorized = B1_COMPILE_KERNEL_ENTRY_AUTH;
volatile const uint64_t psci_reset_on_error_authorized = B1_COMPILE_PSCI_RESET_AUTH;

__attribute__((section(".status"),used)) volatile struct b1_relay_status relay_status;
static struct topology live, native, checked;
static uint8_t scratch[FDT_CAP];

static void fail_and_maybe_reset(unsigned err) {
 relay_status.error = err;
 relay_status.phase = 0xffu;
 /* Only attempt PSCI SYSTEM_RESET after proven valid CPU state, FDT /psci method="smc", and explicit gate. */
 if (relay_status.cpu_valid && relay_status.psci_smc_verified &&
     psci_reset_on_error_authorized == B1_AUTH_TOKEN) {
  relay_status.psci_attempted = 1u;
  int64_t rc = relay_psci_reset();
  relay_status.psci_returned = 1u;
  relay_status.psci_rc = rc;
 }
}

void relay_main(uint64_t fdt, uint64_t x1, uint64_t x2, uint64_t x3) {
 const uint8_t *base = _start;
 relay_status.magic = B1_STATUS_MAGIC;
 relay_status.version = 1u;
 relay_status.phase = 1u;
 relay_status.source_base = (uint64_t)(uintptr_t)base;
 relay_status.input_fdt = fdt;

 uint64_t el = 0, sctlr = 0, daif = 0;
 if (relay_cpu_state(&el, &sctlr, &daif)) { fail_and_maybe_reset(1u); return; }
 relay_status.current_el = el;
 relay_status.sctlr = sctlr;
 relay_status.daif = daif;
 if (x1 || x2 || x3 || relay_cpu_state_valid(el, sctlr, daif) ||
     !fdt || (fdt & 7u) || fdt > UINT64_MAX - 40u) {
  fail_and_maybe_reset(2u);
  return;
 }
 relay_status.cpu_valid = 1u;

 /* Enable instruction cache ONLY (keeping M=0, C=0) and snapshot architectural counter frequency. */
 relay_status.icache_enabled = relay_enable_icache();
 relay_status.cntfrq = relay_read_cntfrq();

 uint64_t t0 = relay_read_cntvct();
 size_t total = (size_t)bundle_info.total;
 if (total < ENGINE_CAP || ((uintptr_t)base & 4095u) ||
     payload_check(base, total, &bundle_info)) {
  fail_and_maybe_reset(3u);
  return;
 }
 uint64_t t1 = relay_read_cntvct();
 relay_status.dt_sha = t1 - t0;

 for (size_t i = 0; i < 32u; i++) {
  relay_status.kernel_sha256[i] = bundle_info.kernel.sha256[i];
  relay_status.native_fdt_sha256[i] = bundle_info.fdt.sha256[i];
  relay_status.ramdisk_sha256[i] = bundle_info.ramdisk.sha256[i];
 }
 if ((uintptr_t)base > UINTPTR_MAX - total) { fail_and_maybe_reset(4u); return; }

 const uint8_t *input = (const uint8_t *)(uintptr_t)fdt;
 if (rbe32(input) != 0xd00dfeedU) { fail_and_maybe_reset(5u); return; }
 size_t bytes = rbe32(input + 4);
 if (bytes < 40u || bytes > FDT_IN_CAP || fdt > UINT64_MAX - bytes) {
  fail_and_maybe_reset(5u);
  return;
 }
 relay_status.input_fdt_bytes = bytes;
 uint64_t t2 = relay_read_cntvct();
 uint8_t in_sha[32];
 b1_sha256_oneshot(input, bytes, in_sha);
 uint64_t t3 = relay_read_cntvct();
 relay_status.dt_infdt = t3 - t2;
 for (size_t i = 0; i < 32u; i++) relay_status.input_fdt_sha256[i] = in_sha[i];

 if (fdt_has_psci_smc(input, bytes) == 0) relay_status.psci_smc_verified = 1u;

 if (fdt_identity_check_live738(input, bytes) ||
     topology_read(input, bytes, &live, 1)) {
  fail_and_maybe_reset(5u);
  return;
 }
 if (!live.has_psci_smc) relay_status.psci_smc_verified = 0u;

 if (fdt_identity_check_native965(base + bundle_info.fdt.offset, bundle_info.fdt.size) ||
     topology_read(base + bundle_info.fdt.offset, bundle_info.fdt.size, &native, 0)) {
  fail_and_maybe_reset(5u);
  return;
 }

 struct layout p;
 if (layout_plan(&live, &native,
                 (struct range){ (uintptr_t)base, total },
                 (struct range){ fdt, bytes }, &p)) {
  fail_and_maybe_reset(6u);
  return;
 }
 relay_status.plan = p;
 uint64_t t4 = relay_read_cntvct();
 relay_status.dt_fdt = t4 - t3;

 struct b1_relay_status snap;
 memcpy(&snap, (const void *)&relay_status, sizeof(snap));
 snap.phase = 2u;
 char status_str[384];
 size_t status_len = 0;
 if (format_relay_status_prop(&snap, (size_t)bundle_info.ramdisk.size,
                              status_str, sizeof(status_str), &status_len)) {
  fail_and_maybe_reset(7u);
  return;
 }

 size_t outbytes = 0;
 if (fdt_materialize(base + bundle_info.fdt.offset, bundle_info.fdt.size,
                     &live, &native, &p, (size_t)bundle_info.ramdisk.size,
                     status_str, scratch, sizeof(scratch), &outbytes) ||
     fdt_identity_check_native965(scratch, outbytes) ||
     topology_read(scratch, outbytes, &checked, 1)) {
  fail_and_maybe_reset(7u);
  return;
 }

 relay_status.phase = 2u;
 /* Review-only build cannot copy outside its image or transfer execution. */
 if (kernel_entry_authorized != B1_AUTH_TOKEN) {
  relay_status.error = 8u;
  return;
 }

 if (relocate_bytes((void *)(uintptr_t)p.kernel.start, p.kernel.size,
                    base + bundle_info.kernel.offset, (size_t)bundle_info.kernel.size) ||
     relocate_bytes((void *)(uintptr_t)p.ramdisk.start, p.ramdisk.size,
                    base + bundle_info.ramdisk.offset, (size_t)bundle_info.ramdisk.size) ||
     relocate_bytes((void *)(uintptr_t)p.fdt.start, p.fdt.size, scratch, outbytes)) {
  fail_and_maybe_reset(9u);
  return;
 }
 relay_status.phase = 3u;
 relay_handoff(p.kernel.start, p.fdt.start);
}
