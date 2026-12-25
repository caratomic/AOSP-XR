/* Host ASan/UBSan tests for Stage C relay: slot-agnostic (_a/_b) + init_rc bootargs enforcement,
 * FDT materialization, and real built-carrier payload_check() validation.
 */
#include "relay.h"
#include "b1_sha256.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *read_file(const char *path, size_t *out_len) {
 FILE *f = fopen(path, "rb");
 assert(f != NULL);
 assert(fseek(f, 0, SEEK_END) == 0);
 long sz = ftell(f);
 assert(sz > 0);
 assert(fseek(f, 0, SEEK_SET) == 0);
 uint8_t *buf = malloc((size_t)sz);
 assert(buf != NULL);
 assert(fread(buf, 1, (size_t)sz, f) == (size_t)sz);
 fclose(f);
 *out_len = (size_t)sz;
 return buf;
}

static void test_stage_c_fdt_and_bootargs(const char *dt965_path, const char *live738_slota_path,
                                          const char *live738_stagec_slotb_path) {
 size_t n965 = 0, na = 0, nb = 0;
 uint8_t *dt965 = read_file(dt965_path, &n965);
 uint8_t *fdt_slota = read_file(live738_slota_path, &na);
 uint8_t *fdt_slotb = read_file(live738_stagec_slotb_path, &nb);

 /* Unmodified stock slot-_a FDT (missing Stage C init_rc) MUST still fail closed! */
 struct topology bad_t;
 assert(fdt_identity_check_live738(fdt_slota, na) == 0);
 assert(topology_read(fdt_slota, na, &bad_t, 1) != 0);

 /* Stage C slot-_b FDT MUST pass identity, topology, layout, materialization, and re-parse! */
 assert(fdt_has_psci_smc(dt965, n965) == 0);
 assert(fdt_has_psci_smc(fdt_slotb, nb) == 0);
 assert(fdt_identity_check_live738(fdt_slotb, nb) == 0);
 assert(fdt_identity_check_native965(dt965, n965) == 0);

 struct topology live_t, native_t;
 assert(topology_read(fdt_slotb, nb, &live_t, 1) == 0);
 assert(live_t.has_serialno == 1u);
 assert(live_t.has_slot_suffix == 1u);
 assert(live_t.has_init_rc == 1u);
 assert(live_t.has_boot_devices == 1u);
 assert(live_t.has_psci_smc == 1u);

 assert(topology_read(dt965, n965, &native_t, 0) == 0);
 assert(native_t.has_psci_smc == 1u);

 struct layout plan;
 assert(layout_plan(&live_t, &native_t,
                    (struct range){ UINT64_C(0xa0080000), 50000000u },
                    (struct range){ UINT64_C(0xafdfe000), nb }, &plan) == 0);
 assert(plan.kernel.size == KERNEL_SPAN);
 assert(plan.ramdisk.size == RAMDISK_CAP);

 uint8_t *out = malloc(FDT_CAP);
 assert(out != NULL);
 size_t used = 0;
 assert(fdt_materialize(dt965, n965, &live_t, &native_t, &plan, 8000000u,
                        "v=1 phase=0x2", out, FDT_CAP, &used) == 0);
 assert(fdt_has_psci_smc(out, used) == 0);
 assert(fdt_identity_check_native965(out, used) == 0);

 struct topology chk_out;
 assert(topology_read(out, used, &chk_out, 1) == 0);
 /* Verify ABL runtime /firmware/android/fstab/vendor status="disabled" propagated for dynamic partitions */
 int fstab_vendor_disabled = 0;
 for (size_t i = 0; i < chk_out.ndisabled; i++) {
  if (!strcmp(chk_out.disabled_paths[i], "/firmware/android/fstab/vendor")) {
   fstab_vendor_disabled = 1;
  }
 }
 assert(fstab_vendor_disabled == 1);
 static const char *const required_tokens[] = {
  "androidboot.slot_suffix=_b",
  "androidboot.init_rc=/system/etc/init/hw/init.rc",
  "androidboot.boot_devices=soc/1d84000.ufshc",
  "androidboot.bootdevice=1d84000.ufshc",
  "androidboot.hardware=qcom",
  "androidboot.usbcontroller=a600000.dwc3",
  "androidboot.verifiedbootstate=orange",
  "androidboot.veritymode=enforcing",
  "androidboot.vbmeta.device=PARTUUID=",
  "androidboot.vbmeta.digest=",
  "msm_drm.dsi_display0=qcom,mdss_dsi_jdi_4k_13dsc:",
  "loop.max_part=0",
  "cgroup.memory=nokmem,nosocket",
  "reboot=panic_warm",
  "androidboot.serialno=",
 };
 for (size_t i = 0; i < sizeof(required_tokens) / sizeof(required_tokens[0]); i++) {
  if (strstr(chk_out.bootargs, required_tokens[i]) == NULL) {
   fprintf(stderr, "Missing required materialized bootarg: %s\nGot: %s\n",
           required_tokens[i], chk_out.bootargs);
   abort();
  }
 }
 /* Non-ASCII hardware.revision must NOT leak into materialized bootargs */
 assert(strstr(chk_out.bootargs, "hardware.revision=") == NULL);
 printf("MATERIALIZED_BOOTARGS_LEN=%zu\n", chk_out.bootargs_len);

 /* Synthesize Stage C slot-_a FDT (same byte length, preserving FDT framing) and verify _a admission */
 uint8_t *fdt_stagec_a = malloc(nb);
 assert(fdt_stagec_a != NULL);
 memcpy(fdt_stagec_a, fdt_slotb, nb);
 const char *kNeedle = "androidboot.slot_suffix=_b";
 size_t needle_len = strlen(kNeedle);
 size_t needle_hits = 0;
 size_t needle_off = 0;
 for (size_t off = 0; off + needle_len <= nb; off++) {
  if (memcmp(fdt_stagec_a + off, kNeedle, needle_len) == 0) {
   needle_hits++;
   needle_off = off;
  }
 }
 assert(needle_hits == 1u);
 fdt_stagec_a[needle_off + 25u] = 'a';
 struct topology live_a, chk_out_a;
 assert(topology_read(fdt_stagec_a, nb, &live_a, 1) == 0);
 assert(live_a.has_slot_suffix == 1u);
 assert(live_a.has_init_rc == 1u);
 size_t used_a = 0;
 assert(fdt_materialize(dt965, n965, &live_a, &native_t, &plan, 8000000u,
                        "v=1 phase=0x2", out, FDT_CAP, &used_a) == 0);
 assert(topology_read(out, used_a, &chk_out_a, 1) == 0);
 assert(strstr(chk_out_a.bootargs, "androidboot.slot_suffix=_a") != NULL);
 assert(strstr(chk_out_a.bootargs, "androidboot.slot_suffix=_b") == NULL);

 /* Invalid slot suffix (_c) MUST fail closed! */
 fdt_stagec_a[needle_off + 25u] = 'c';
 struct topology bad_c;
 assert(topology_read(fdt_stagec_a, nb, &bad_c, 1) != 0);
 free(fdt_stagec_a);

 free(out);
 free(dt965);
 free(fdt_slota);
 free(fdt_slotb);
}

static void test_actual_carrier_payload_check(const char *carrier_path, size_t bundle_off) {
 size_t clen = 0;
 uint8_t *carrier = read_file(carrier_path, &clen);
 assert(bundle_off + sizeof(struct bundle) <= ENGINE_CAP);
 assert(clen >= ENGINE_CAP && clen <= 67108864u);

 struct bundle b;
 memcpy(&b, carrier + bundle_off, sizeof(b));
 assert(sizeof(struct bundle) == 168u);
 assert(payload_check(carrier, clen, &b) == 0);

 /* Corrupt 1 bit in each verified region and prove fail-closed rejection */
 struct bundle bad_b = b;
 bad_b.magic ^= 1u;
 assert(payload_check(carrier, clen, &bad_b) != 0);

 carrier[b.kernel.offset + 128u] ^= 0x01u;
 assert(payload_check(carrier, clen, &b) != 0);
 carrier[b.kernel.offset + 128u] ^= 0x01u;

 carrier[b.fdt.offset + 64u] ^= 0x01u;
 assert(payload_check(carrier, clen, &b) != 0);
 carrier[b.fdt.offset + 64u] ^= 0x01u;

 carrier[b.ramdisk.offset + 32u] ^= 0x01u;
 assert(payload_check(carrier, clen, &b) != 0);
 carrier[b.ramdisk.offset + 32u] ^= 0x01u;

 assert(payload_check(carrier, clen, &b) == 0);
 free(carrier);
}

static void test_relay_memset_and_status_format(void) {
 /* Exhaustively test all 8 alignment offsets x lengths 0..64 plus realistic unaligned tail (7 mod 8). */
 uint8_t buf[256];
 for (size_t off = 0; off < 8u; off++) {
  for (size_t len = 0; len <= 64u; len++) {
   memset(buf, 0xA5, sizeof(buf));
   uint8_t *dst = buf + 16u + off;
   void *ret = relay_memset(dst, 0x3C, len);
   assert(ret == dst);
   for (size_t i = 0; i < 16u + off; i++) assert(buf[i] == 0xA5);
   for (size_t i = 0; i < len; i++) assert(dst[i] == 0x3C);
   for (size_t i = 16u + off + len; i < sizeof(buf); i++) assert(buf[i] == 0xA5);
  }
 }
 /* Verify realistic unaligned ramdisk-tail relocation clears every trailing byte cleanly. */
 uint8_t src[39];
 uint8_t dest[128];
 for (size_t i = 0; i < sizeof(src); i++) src[i] = (uint8_t)(i + 1u);
 memset(dest, 0xEE, sizeof(dest));
 assert(relocate_bytes(dest, sizeof(dest), src, sizeof(src)) == 0);
 assert(memcmp(dest, src, sizeof(src)) == 0);
 for (size_t i = sizeof(src); i < sizeof(dest); i++) assert(dest[i] == 0u);

 /* Verify format_relay_status_prop fits comfortably inside 384 bytes with timing telemetry. */
 struct b1_relay_status st;
 memset(&st, 0, sizeof(st));
 st.phase = 2u;
 st.current_el = 4u;
 st.sctlr = 0xc00808u;
 st.daif = 0x3c0u;
 st.psci_smc_verified = 1u;
 st.icache_enabled = 1u;
 st.cntfrq = 19200000u;
 st.dt_sha = 0x12345678u;
 st.dt_infdt = 0x1234u;
 st.dt_fdt = 0x5678u;
 st.plan.kernel.start = 0xa2e80000u;
 st.plan.fdt.start = 0xa5a00000u;
 st.plan.ramdisk.start = 0xa5c00000u;
 char out[384];
 size_t written = 0;
 assert(format_relay_status_prop(&st, 0x4f0eefu, out, sizeof(out), &written) == 0);
 assert(written < sizeof(out));
 assert(strstr(out, " ic=0x1 ") != NULL);
 assert(strstr(out, " frq=0x124f800 ") != NULL);
 assert(strstr(out, " tsha=0x12345678 ") != NULL);
 assert(strstr(out, " tinf=0x1234 ") != NULL);
 assert(strstr(out, " tfdt=0x5678 ") != NULL);
}

#ifdef B1_HOST_TEST
extern void b1_sha256_oneshot_ref(const uint8_t *data, size_t len, uint8_t out[32]);
#endif

static void test_sha256_asm_differential(void) {
 /* Known FIPS 180-4 test vectors. */
 static const uint8_t exp_empty[32] = {
  0xe3,0xb0,0xc4,0x42,0x98,0xfc,0x1c,0x14,0x9a,0xfb,0xf4,0xc8,0x99,0x6f,0xb9,0x24,
  0x27,0xae,0x41,0xe4,0x64,0x9b,0x93,0x4c,0xa4,0x95,0x99,0x1b,0x78,0x52,0xb8,0x55
 };
 static const uint8_t exp_abc[32] = {
  0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
  0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
 };
 static const uint8_t exp_56[32] = {
  0x24,0x8d,0x6a,0x61,0xd2,0x06,0x38,0xb8,0xe5,0xc0,0x26,0x93,0x0c,0x3e,0x60,0x39,
  0xa3,0x3c,0xe4,0x59,0x64,0xff,0x21,0x67,0xf6,0xec,0xed,0xd4,0x19,0xdb,0x06,0xc1
 };
 uint8_t d1[32], d2[32];
 b1_sha256_oneshot((const uint8_t *)"", 0u, d1);
 assert(memcmp(d1, exp_empty, 32u) == 0);
 b1_sha256_oneshot((const uint8_t *)"abc", 3u, d1);
 assert(memcmp(d1, exp_abc, 32u) == 0);
 const char *v56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
 b1_sha256_oneshot((const uint8_t *)v56, 56u, d1);
 assert(memcmp(d1, exp_56, 32u) == 0);

 /* Differential test across all 8 alignment offsets x boundary & multi-block lengths. */
 static const size_t lens[] = {
  0u, 1u, 7u, 55u, 56u, 57u, 63u, 64u, 65u, 119u, 120u, 127u, 128u, 129u, 191u, 192u, 193u, 512u, 4096u, 4159u
 };
 uint8_t *raw = malloc(4200u);
 assert(raw != NULL);
 for (size_t i = 0; i < 4200u; i++) raw[i] = (uint8_t)((i * 131u + 17u) ^ (i >> 3));
 for (size_t off = 0; off < 8u; off++) {
  for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
   size_t n = lens[li];
   b1_sha256_oneshot(raw + off, n, d1);
   b1_sha256_oneshot_ref(raw + off, n, d2);
   assert(memcmp(d1, d2, 32u) == 0);
  }
 }
 /* Streaming chunked update test spanning unaligned partial buffer + aligned multi-block tail. */
 struct b1_sha256_ctx ctx;
 b1_sha256_init(&ctx);
 b1_sha256_update(&ctx, raw, 13u);
 b1_sha256_update(&ctx, raw + 13u, 51u); /* completes block 0 -> leaves offset 64 (8-byte aligned!) */
 b1_sha256_update(&ctx, raw + 64u, 4095u);
 b1_sha256_final(&ctx, d1);
 b1_sha256_oneshot_ref(raw, 4159u, d2);
 assert(memcmp(d1, d2, 32u) == 0);
 free(raw);
}

int main(int argc, char **argv) {
 assert(argc == 6);
 test_sha256_asm_differential();
 test_relay_memset_and_status_format();
 test_stage_c_fdt_and_bootargs(argv[1], argv[2], argv[3]);
 test_actual_carrier_payload_check(argv[4], (size_t)strtoull(argv[5], NULL, 0));
 puts("STAGE_C_RELAY_HOST_TESTS_PASS");
 return 0;
}
