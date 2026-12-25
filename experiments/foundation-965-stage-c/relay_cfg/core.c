#include "relay.h"
#include <string.h>

uint32_t rbe32(const void *p) {
 const uint8_t *b = p;
 return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}
uint64_t rbe64(const void *p) {
 return (uint64_t)rbe32(p) << 32 | rbe32((const uint8_t *)p + 4);
}
void wbe32(void *p, uint32_t v) {
 uint8_t *b = p;
 for (unsigned i = 0; i < 4u; i++) b[i] = (uint8_t)(v >> (24u - i * 8u));
}
void wbe64(void *p, uint64_t v) {
 wbe32(p, (uint32_t)(v >> 32));
 wbe32((uint8_t *)p + 4, (uint32_t)v);
}

int relay_cpu_state_valid(uint64_t el, uint64_t sctlr, uint64_t daif) {
 /* Verified in both .508 abl_b (0x11e70 -> 0x41960/0x41918/0x41c20/0x41a88)
  * and .738 abl_a (0x11e70): masks I+F+A (0x1c0), clears SCTLR.M (bit 0) and C (bit 2).
  */
 if (el != 4u && el != 8u) return -1;
 if (sctlr & 5u) return -1;
 if ((daif & 0x1c0u) != 0x1c0u) return -1;
 return 0;
}

static int valid_range(struct range r) { return r.size && r.start <= UINT64_MAX - r.size; }
static int overlap(struct range a, struct range b) {
 return a.start < b.start + b.size && b.start < a.start + a.size;
}
static int add_res(struct topology *t, uint64_t a, uint64_t n) {
 if (!n) return 0;
 if (!valid_range((struct range){a, n}) || t->nreserved == MAX_RANGES) return -1;
 t->reserved[t->nreserved++] = (struct range){a, n};
 return 0;
}

struct walk {
 const uint8_t *b, *strings;
 size_t p, end, ns, depth, nodes, props;
 char path[1024];
 size_t levels[64], used;
 unsigned root_closed;
};
struct event {
 uint32_t tag;
 const char *path, *name;
 const uint8_t *data;
 size_t size, start, end;
};

static int begin_walk(struct walk *w, const void *data, size_t n, struct topology *t) {
 const uint8_t *b = data;
 if (!b || n < 40u || n > FDT_IN_CAP || rbe32(b) != 0xd00dfeedU ||
     rbe32(b + 4) != n || rbe32(b + 20) != 17u || rbe32(b + 24) > 17u) return -1;
 size_t s = rbe32(b + 8), st = rbe32(b + 12), r = rbe32(b + 16);
 size_t ns = rbe32(b + 32), sz = rbe32(b + 36);
 if (s < 40u || st < 40u || r < 40u || (s & 3u) || (r & 7u) ||
     s > n || sz > n - s || st > n || ns > n - st ||
     !((s + sz <= st) || (st + ns <= s))) return -1;
 size_t rb = r;
 unsigned term = 0;
 for (unsigned i = 0; i < MAX_RANGES; i++) {
  if (r > n || 16u > n - r) return -1;
  uint64_t a = rbe64(b + r), z = rbe64(b + r + 8);
  r += 16u;
  if (!a && !z) { term = 1u; break; }
  if (t && add_res(t, a, z)) return -1;
  if (!t && !valid_range((struct range){a, z})) return -1;
 }
 if (!term || !((r <= s) || (rb >= s + sz)) || !((r <= st) || (rb >= st + ns))) return -1;
 memset(w, 0, sizeof(*w));
 w->b = b; w->strings = b + st; w->p = s; w->end = s + sz; w->ns = ns;
 return 0;
}

static int next_event(struct walk *w, struct event *e) {
 if (w->p > w->end || 4u > w->end - w->p) return -1;
 memset(e, 0, sizeof(*e));
 e->start = w->p;
 e->tag = rbe32(w->b + w->p);
 w->p += 4u;
 if (e->tag == 1u) {
  if (w->depth == 64u || w->root_closed || ++w->nodes > 8192u) return -1;
  const uint8_t *z = memchr(w->b + w->p, 0, w->end - w->p);
  if (!z) return -1;
  size_t n = (size_t)(z - w->b - w->p);
  if (n > 255u || (!w->depth && n) || (w->depth && !n) || memchr(w->b + w->p, '/', n)) return -1;
  w->levels[w->depth] = w->used;
  if (w->depth) {
   if (w->used + n + 1u >= sizeof(w->path)) return -1;
   w->path[w->used++] = '/';
   memcpy(w->path + w->used, w->b + w->p, n);
   w->used += n;
   w->path[w->used] = 0;
  }
  w->depth++;
  size_t k = (n + 4u) & ~(size_t)3u;
  if (k > w->end - w->p) return -1;
  w->p += k;
 } else if (e->tag == 2u) {
  if (!w->depth) return -1;
  e->path = w->path;
 } else if (e->tag == 3u) {
  if (!w->depth || ++w->props > 65536u || 8u > w->end - w->p) return -1;
  size_t n = rbe32(w->b + w->p), o = rbe32(w->b + w->p + 4);
  w->p += 8u;
  if (o >= w->ns || n > w->end - w->p || !memchr(w->strings + o, 0, w->ns - o) || !w->strings[o]) return -1;
  e->name = (const char *)w->strings + o;
  e->data = w->b + w->p;
  e->size = n;
  size_t k = (n + 3u) & ~(size_t)3u;
  if (k > w->end - w->p) return -1;
  w->p += k;
 } else if (e->tag == 9u) {
  if (w->depth || !w->root_closed || w->p != w->end) return -1;
 } else if (e->tag != 4u) {
  return -1;
 }
 e->path = w->path;
 e->end = w->p;
 return 0;
}

static void finish_event(struct walk *w, const struct event *e) {
 if (e->tag == 2u) {
  w->depth--;
  w->used = w->levels[w->depth];
  w->path[w->used] = 0;
  if (!w->depth) w->root_closed = 1u;
 }
}

static int check_binding_bytes(unsigned *seen, unsigned idx, const uint8_t *got, size_t got_len,
                               const uint8_t *want, size_t want_len) {
 if (seen[idx]++ || got_len != want_len || memcmp(got, want, want_len)) return -1;
 return 0;
}

static int fdt_identity_check_impl(const void *data, size_t n, int live738) {
 static const uint8_t v0_965[] = "Qualcomm Technologies, Inc. kona v2.1 SoC";
 static const uint8_t v1_965[] = "qcom,kona";
 static const uint8_t v3_965[] = {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00};
 static const uint8_t v0_738[] = "HTC A01";
 static const uint8_t v1_738[] = "qcom,kona-qrd\0qcom,kona\0qcom,qrd";
 static const uint8_t v3_738[] = {0x00,0x00,0x00,0x50,0x00,0x00,0x00,0x01};
 static const uint8_t v2[] = {0x00,0x00,0x01,0x64,0x00,0x02,0x00,0x01};
 static const uint8_t v4[] = "qcom,dwc-usb3-msm";
 static const uint8_t v5[] = {0x0a,0x60,0x00,0x00,0x00,0x10,0x00,0x00};
 static const uint8_t v6[] = "snps,dwc3";
 static const uint8_t v7[] = {0x0a,0x60,0x00,0x00,0x00,0x00,0xd9,0x3c};
 static const uint8_t v8[] = "qcom,msm-watchdog";
 static const uint8_t v9[] = {0x17,0xc1,0x00,0x00,0x00,0x00,0x10,0x00};
 static const uint8_t v10[] = {0x00,0x00,0x2a,0xf8};
 static const uint8_t v11[] = {0x00,0x00,0x24,0x90};
 static const uint8_t v12[] = "qcom,pshold";
 static const uint8_t v13[] = {0x0c,0x26,0x40,0x00,0x00,0x00,0x00,0x04,0x01,0xfd,0x30,0x00,0x00,0x00,0x00,0x04};
 struct walk w; struct event e;
 unsigned seen[14];
 memset(seen, 0, sizeof(seen));
 if (begin_walk(&w, data, n, 0)) return -1;
 for (;;) {
  if (next_event(&w, &e)) return -1;
  if (e.tag == 3u) {
   int rc = 0;
   if (!*e.path) {
    if (!strcmp(e.name, "model"))
     rc = live738 ? check_binding_bytes(seen, 0, e.data, e.size, v0_738, sizeof(v0_738))
                  : check_binding_bytes(seen, 0, e.data, e.size, v0_965, sizeof(v0_965));
    else if (!strcmp(e.name, "compatible"))
     rc = live738 ? check_binding_bytes(seen, 1, e.data, e.size, v1_738, sizeof(v1_738))
                  : check_binding_bytes(seen, 1, e.data, e.size, v1_965, sizeof(v1_965));
    else if (!strcmp(e.name, "qcom,msm-id")) rc = check_binding_bytes(seen, 2, e.data, e.size, v2, sizeof(v2));
    else if (!strcmp(e.name, "qcom,board-id"))
     rc = live738 ? check_binding_bytes(seen, 3, e.data, e.size, v3_738, sizeof(v3_738))
                  : check_binding_bytes(seen, 3, e.data, e.size, v3_965, sizeof(v3_965));
   } else if (!strcmp(e.path, "/soc/ssusb@a600000")) {
    if (!strcmp(e.name, "compatible")) rc = check_binding_bytes(seen, 4, e.data, e.size, v4, sizeof(v4));
    else if (!strcmp(e.name, "reg")) rc = check_binding_bytes(seen, 5, e.data, e.size, v5, sizeof(v5));
   } else if (!strcmp(e.path, "/soc/ssusb@a600000/dwc3@a600000")) {
    if (!strcmp(e.name, "compatible")) rc = check_binding_bytes(seen, 6, e.data, e.size, v6, sizeof(v6));
    else if (!strcmp(e.name, "reg")) rc = check_binding_bytes(seen, 7, e.data, e.size, v7, sizeof(v7));
   } else if (!strcmp(e.path, "/soc/qcom,wdt@17c10000")) {
    if (!strcmp(e.name, "compatible")) rc = check_binding_bytes(seen, 8, e.data, e.size, v8, sizeof(v8));
    else if (!strcmp(e.name, "reg")) rc = check_binding_bytes(seen, 9, e.data, e.size, v9, sizeof(v9));
    else if (!strcmp(e.name, "qcom,bark-time")) rc = check_binding_bytes(seen, 10, e.data, e.size, v10, sizeof(v10));
    else if (!strcmp(e.name, "qcom,pet-time")) rc = check_binding_bytes(seen, 11, e.data, e.size, v11, sizeof(v11));
   } else if (!strcmp(e.path, "/soc/restart@c264000")) {
    if (!strcmp(e.name, "compatible")) rc = check_binding_bytes(seen, 12, e.data, e.size, v12, sizeof(v12));
    else if (!strcmp(e.name, "reg")) rc = check_binding_bytes(seen, 13, e.data, e.size, v13, sizeof(v13));
   }
   if (rc) return -1;
  }
  if (e.tag == 9u) break;
  finish_event(&w, &e);
 }
 for (size_t i = 0; i < 14u; i++) if (seen[i] != 1u) return -1;
 return 0;
}

int fdt_has_psci_smc(const void *data, size_t n) {
 struct walk w; struct event e;
 unsigned psci_nodes = 0, method_props = 0;
 if (begin_walk(&w, data, n, 0)) return -1;
 for (;;) {
  if (next_event(&w, &e)) return -1;
  if (e.tag == 1u && !strcmp(e.path, "/psci")) {
   if (++psci_nodes != 1u) return -1;
  } else if (e.tag == 3u && !strcmp(e.path, "/psci") && !strcmp(e.name, "method")) {
   if (++method_props != 1u) return -1;
   if (e.size != 4u || memcmp(e.data, "smc", 4u) != 0) return -1;
  }
  if (e.tag == 9u) break;
  finish_event(&w, &e);
 }
 return (psci_nodes == 1u && method_props == 1u) ? 0 : -1;
}

int fdt_identity_check_live738(const void *data, size_t n) { return fdt_identity_check_impl(data, n, 1); }
int fdt_identity_check_native965(const void *data, size_t n) { return fdt_identity_check_impl(data, n, 0); }

static int is_memory(const char *s) { return !strcmp(s, "/memory") || !strncmp(s, "/memory@", 8); }

static int is_ddr_prop(const char *s) {
 if (!strcmp(s, "ddr_device_type")) return 1;
 if (!strncmp(s, "ddr_device_rank_ch", 18) && s[18] >= '0' && s[18] <= '7' && !s[19]) return 1;
 if (!strncmp(s, "ddr_device_hbb_ch", 17) && s[17] >= '0' && s[17] <= '7' &&
     !strncmp(s + 18, "_rank", 5) && s[23] >= '0' && s[23] <= '3' && !s[24]) return 1;
 return 0;
}

static int pg_match(const char *sub, const char *pfx, size_t n) {
 return !strncmp(sub, pfx, n) && (!sub[n] || sub[n] == '@');
}

static int is_partial_goods_node(const char *path) {
 if (!strncmp(path, "/cpus/cpu@", 10)) {
  for (const char *p = path + 10; *p; p++) if (*p == '/') return 0;
  return path[10] != 0;
 }
 if (strncmp(path, "/soc/", 5)) return 0;
 const char *s = path + 5;
 if (!*s) return 0;
 for (const char *p = s; *p; p++) if (*p == '/') return 0;
 return
  pg_match(s, "qcom,kgsl-3d0", 13) || pg_match(s, "qcom,gmu", 8) ||
  pg_match(s, "kgsl-smmu", 9) || pg_match(s, "qcom,gpucc", 10) ||
  pg_match(s, "qcom,vidc", 9) || pg_match(s, "qcom,vidc0", 10) ||
  pg_match(s, "qcom,vidc1", 10) || pg_match(s, "qcom,videocc", 12) ||
  pg_match(s, "qcom,cam-req-mgr", 16) || pg_match(s, "qcom,msm-cam", 12) ||
  !strncmp(s, "qcom,csiphy", 11) || !strncmp(s, "qcom,csid", 9) ||
  pg_match(s, "qcom,cam_smmu", 13) || pg_match(s, "qcom,cam-cpas", 13) ||
  pg_match(s, "qcom,cam-cdm-intf", 17) || !strncmp(s, "qcom,cpas-cdm", 13) ||
  pg_match(s, "qcom,cam-fd", 11) || pg_match(s, "qcom,fd", 7) ||
  !strncmp(s, "qcom,ife", 8) || !strncmp(s, "qcom,cci", 8) ||
  pg_match(s, "qcom,jpegenc", 12) || pg_match(s, "qcom,jpegdma", 12) ||
  !strncmp(s, "qcom,camera-flash", 17) || pg_match(s, "qcom,cam-icp", 12) ||
  pg_match(s, "qcom,cam-isp", 12) || pg_match(s, "qcom,a5", 7) ||
  !strncmp(s, "qcom,ipe", 8) || pg_match(s, "qcom,bps", 8) ||
  pg_match(s, "qcom,cam-jpeg", 13) || pg_match(s, "qcom,lrme", 9) ||
  !strncmp(s, "qcom,vfe", 8) || pg_match(s, "qcom,camcc", 10) ||
  !strncmp(s, "qcom,mdss_", 10) || pg_match(s, "qcom,msm-ext-disp", 17) ||
  pg_match(s, "qcom,sde_rscc", 13) || pg_match(s, "qcom,dp_display", 15) ||
  pg_match(s, "qcom,dispcc", 11) || pg_match(s, "qcom,msm-adsp-loader", 20) ||
  pg_match(s, "qcom,lpass", 10) || pg_match(s, "qcom,msm-adsprpc-mem", 20) ||
  pg_match(s, "qcom,msm_fastrpc", 16) || pg_match(s, "qcom,mss", 8) ||
  pg_match(s, "qcom,turing", 11) || pg_match(s, "qcom,npucc", 10) ||
  pg_match(s, "qcom,npu", 8);
}

static int valid_tok_chars(const char *s, size_t n, int mode) {
 if (!n) return 0;
 for (size_t i = 0; i < n; i++) {
  unsigned char c = (unsigned char)s[i];
  int dig = (c >= '0' && c <= '9');
  int alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
  if (mode == 0) { if (!dig) return 0; }
  else if (mode == 1) { if (!dig && !alpha && c != '_' && c != '-') return 0; }
  else if (mode == 2) { if (!dig && !alpha && c != '.' && c != '_' && c != '-') return 0; }
  else if (mode == 3) { if (!dig && !alpha && c != ',' && c != '.' && c != '_' && c != '-') return 0; }
  else if (mode == 5) { if (!dig && !alpha && c != ',' && c != '.' && c != '_' && c != '-' && c != ':') return 0; }
  else if (mode == 6) { if (!dig && !alpha && c != ',' && c != '.' && c != '_' && c != '-' && c != ':' && c != '/' && c != '=') return 0; }
  else { if (!dig && !alpha) return 0; }
 }
 return 1;
}

static int append_bootarg_tok(struct topology *t, const char *tok, size_t n) {
 size_t need = (t->bootargs_len ? 1u : 0u) + n;
 if (need >= MAX_BOOTARGS_BYTES - t->bootargs_len) return -1;
 if (t->bootargs_len) t->bootargs[t->bootargs_len++] = ' ';
 memcpy(t->bootargs + t->bootargs_len, tok, n);
 t->bootargs_len += n;
 t->bootargs[t->bootargs_len] = 0;
 return 0;
}

static int parse_live_bootargs(const uint8_t *data, size_t size, struct topology *t) {
 if (!size || size > 4096u || data[size - 1u] != 0) return -1;
 const char *s = (const char *)data;
 size_t len = size - 1u;
 if (memchr(s, 0, len)) return -1;
 unsigned seen[48];
 memset(seen, 0, sizeof(seen));
 size_t i = 0;
 while (i < len) {
  while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n')) i++;
  if (i >= len) break;
  size_t start = i;
  while (i < len && s[i] != ' ' && s[i] != '\t' && s[i] != '\n') i++;
  size_t n = i - start;
  const char *tok = s + start;
  int idx = -1, mode = 0, exact_ok = 0;
  size_t plen = 0, vmax = 0;

  /* Strict exact-value tokens required for Stage C slot-agnostic (_a/_b) closed boot */
  if (n >= 24u && !strncmp(tok, "androidboot.slot_suffix=", 24)) {
   if (n != 26u || (memcmp(tok + 24, "_a", 2) != 0 && memcmp(tok + 24, "_b", 2) != 0)) return -1;
   idx = 8; exact_ok = 1; t->has_slot_suffix = 1u;
  } else if (n >= 20u && !strncmp(tok, "androidboot.init_rc=", 20)) {
   static const char kWantInitRc[] = "androidboot.init_rc=/system/etc/init/hw/init.rc";
   if (n != sizeof(kWantInitRc) - 1u || memcmp(tok, kWantInitRc, n) != 0) return -1;
   idx = 9; exact_ok = 1; t->has_init_rc = 1u;
  } else if (n == 8u && !memcmp(tok, "rootwait", 8)) { idx = 42; exact_ok = 1; }
  else if (n == 2u && !memcmp(tok, "ro", 2)) { idx = 43; exact_ok = 1; }
  else if (n == 10u && !memcmp(tok, "init=/init", 10)) { idx = 44; exact_ok = 1; }
  /* Validated key=value Stage C Android 14 / ABL / AVB tokens */
  else if (n >= 21u && !strncmp(tok, "androidboot.serialno=", 21)) { idx = 0; plen = 21u; mode = 1; vmax = 32u; }
  else if (n >= 26u && !strncmp(tok, "androidboot.usbcontroller=", 26)) { idx = 1; plen = 26u; mode = 2; vmax = 32u; }
  else if (n >= 8u && !strncmp(tok, "swiotlb=", 8)) { idx = 2; plen = 8u; mode = 0; vmax = 8u; }
  else if (n >= 14u && !strncmp(tok, "loop.max_part=", 14)) { idx = 3; plen = 14u; mode = 0; vmax = 4u; }
  else if (n >= 21u && !strncmp(tok, "androidboot.hardware=", 21)) { idx = 4; plen = 21u; mode = 2; vmax = 32u; }
  else if (n >= 20u && !strncmp(tok, "androidboot.ddrsize=", 20)) { idx = 5; plen = 20u; mode = 4; vmax = 16u; }
  else if (n >= 8u && !strncmp(tok, "console=", 8)) { idx = 6; plen = 8u; mode = 3; vmax = 32u; }
  else if (n >= 21u && !strncmp(tok, "msm_drm.dsi_display0=", 21)) { idx = 7; plen = 21u; mode = 5; vmax = 64u; }
  else if (n >= 25u && !strncmp(tok, "androidboot.boot_devices=", 25)) { idx = 10; plen = 25u; mode = 6; vmax = 64u; }
  else if (n >= 23u && !strncmp(tok, "androidboot.bootdevice=", 23)) { idx = 11; plen = 23u; mode = 2; vmax = 64u; }
  else if (n >= 30u && !strncmp(tok, "androidboot.verifiedbootstate=", 30)) { idx = 12; plen = 30u; mode = 4; vmax = 16u; }
  else if (n >= 23u && !strncmp(tok, "androidboot.veritymode=", 23)) { idx = 13; plen = 23u; mode = 1; vmax = 24u; }
  else if (n >= 26u && !strncmp(tok, "androidboot.vbmeta.device=", 26)) { idx = 14; plen = 26u; mode = 6; vmax = 64u; }
  else if (n >= 31u && !strncmp(tok, "androidboot.vbmeta.avb_version=", 31)) { idx = 15; plen = 31u; mode = 2; vmax = 16u; }
  else if (n >= 32u && !strncmp(tok, "androidboot.vbmeta.device_state=", 32)) { idx = 16; plen = 32u; mode = 4; vmax = 16u; }
  else if (n >= 28u && !strncmp(tok, "androidboot.vbmeta.hash_alg=", 28)) { idx = 17; plen = 28u; mode = 4; vmax = 16u; }
  else if (n >= 24u && !strncmp(tok, "androidboot.vbmeta.size=", 24)) { idx = 18; plen = 24u; mode = 0; vmax = 16u; }
  else if (n >= 26u && !strncmp(tok, "androidboot.vbmeta.digest=", 26)) { idx = 19; plen = 26u; mode = 4; vmax = 128u; }
  else if (n >= 39u && !strncmp(tok, "androidboot.vbmeta.invalidate_on_error=", 39)) { idx = 20; plen = 39u; mode = 4; vmax = 8u; }
  else if (n >= 24u && !strncmp(tok, "androidboot.avb_version=", 24)) { idx = 21; plen = 24u; mode = 2; vmax = 16u; }
  else if (n >= 31u && !strncmp(tok, "androidboot.dynamic_partitions=", 31)) { idx = 22; plen = 31u; mode = 4; vmax = 8u; }
  else if (n >= 22u && !strncmp(tok, "androidboot.keymaster=", 22)) { idx = 23; plen = 22u; mode = 0; vmax = 4u; }
  else if (n >= 18u && !strncmp(tok, "androidboot.memcg=", 18)) { idx = 24; plen = 18u; mode = 0; vmax = 4u; }
  else if (n >= 21u && !strncmp(tok, "androidboot.baseband=", 21)) { idx = 25; plen = 21u; mode = 1; vmax = 24u; }
  else if (n >= 17u && !strncmp(tok, "androidboot.mode=", 17)) { idx = 26; plen = 17u; mode = 1; vmax = 24u; }
  else if (n >= 22u && !strncmp(tok, "androidboot.devicerev=", 22)) { idx = 27; plen = 22u; mode = 4; vmax = 16u; }
  else if (n >= 16u && !strncmp(tok, "androidboot.cid=", 16)) { idx = 28; plen = 16u; mode = 4; vmax = 16u; }
  else if (n >= 16u && !strncmp(tok, "androidboot.mid=", 16)) { idx = 29; plen = 16u; mode = 4; vmax = 16u; }
  else if (n >= 23u && !strncmp(tok, "androidboot.bootloader=", 23)) { idx = 30; plen = 23u; mode = 2; vmax = 32u; }
  else if (n >= 25u && !strncmp(tok, "androidboot.flash.locked=", 25)) { idx = 31; plen = 25u; mode = 0; vmax = 4u; }
  else if (n >= 25u && !strncmp(tok, "androidboot.wigigsupport=", 25)) { idx = 32; plen = 25u; mode = 0; vmax = 4u; }
  else if (n >= 30u && !strncmp(tok, "androidboot.force_normal_boot=", 30)) { idx = 33; plen = 30u; mode = 0; vmax = 4u; }
  else if (n >= 26u && !strncmp(tok, "lpm_levels.sleep_disabled=", 26)) { idx = 34; plen = 26u; mode = 0; vmax = 4u; }
  else if (n >= 6u && !strncmp(tok, "video=", 6)) { idx = 35; plen = 6u; mode = 6; vmax = 64u; }
  else if (n >= 15u && !strncmp(tok, "msm_rtb.filter=", 15)) { idx = 36; plen = 15u; mode = 4; vmax = 16u; }
  else if (n >= 23u && !strncmp(tok, "service_locator.enable=", 23)) { idx = 37; plen = 23u; mode = 0; vmax = 4u; }
  else if (n >= 14u && !strncmp(tok, "cgroup.memory=", 14)) { idx = 38; plen = 14u; mode = 3; vmax = 32u; }
  else if (n >= 7u && !strncmp(tok, "reboot=", 7)) { idx = 39; plen = 7u; mode = 1; vmax = 24u; }
  else if (n >= 13u && !strncmp(tok, "buildvariant=", 13)) { idx = 40; plen = 13u; mode = 1; vmax = 16u; }
  else if (n >= 28u && !strncmp(tok, "androidboot.wificountrycode=", 28)) { idx = 41; plen = 28u; mode = 4; vmax = 8u; }

  if (idx >= 0) {
   if (seen[idx]++) return -1;
   if (!exact_ok) {
    size_t vlen = n - plen;
    if (!vlen || vlen > vmax || !valid_tok_chars(tok + plen, vlen, mode)) return -1;
   }
   if (append_bootarg_tok(t, tok, n)) return -1;
   if (idx == 0) t->has_serialno = 1u;
   if (idx == 10) t->has_boot_devices = 1u;
  }
 }
 return (t->has_serialno && t->has_slot_suffix && t->has_init_rc && t->has_boot_devices) ? 0 : -1;
}

static int parse_native_bootargs(const uint8_t *data, size_t size, struct topology *t) {
 if (!size || size > 512u || data[size - 1u] != 0) return -1;
 size_t len = size - 1u;
 for (size_t i = 0; i < len; i++) {
  if (data[i] < 0x20u || data[i] >= 0x7fu) return -1;
 }
 memcpy(t->bootargs, data, size);
 t->bootargs_len = len;
 return 0;
}

int topology_read(const void *data, size_t n, struct topology *t, int live_mode) {
 struct walk w; struct event e;
 unsigned ac = 0, sc = 0, memory = 0, chosen = 0, resroot = 0, bootargs_seen = 0;
 memset(t, 0, sizeof(*t));
 if (begin_walk(&w, data, n, t)) return -1;
 for (;;) {
  if (next_event(&w, &e)) return -1;
  if (e.tag == 1u) {
   if (is_memory(e.path) && ++memory != 1u) return -1;
   if (!strcmp(e.path, "/chosen") && ++chosen != 1u) return -1;
   if (!strcmp(e.path, "/reserved-memory") && ++resroot != 1u) return -1;
  }
  if (e.tag == 3u) {
   if (!*e.path && !strcmp(e.name, "#address-cells")) { if (ac++ || e.size != 4u || rbe32(e.data) != 2u) return -1; }
   if (!*e.path && !strcmp(e.name, "#size-cells")) { if (sc++ || e.size != 4u || rbe32(e.data) != 2u) return -1; }
   if (!strcmp(e.path, "/reserved-memory") &&
       (!strcmp(e.name, "#address-cells") || !strcmp(e.name, "#size-cells")) &&
       (e.size != 4u || rbe32(e.data) != 2u)) return -1;
   if (!strcmp(e.path, "/psci") && !strcmp(e.name, "method") &&
       e.size == 4u && !memcmp(e.data, "smc", 4u)) {
    t->has_psci_smc = 1u;
   }
   if (is_memory(e.path) && !strcmp(e.name, "reg")) {
    if (t->memory_bytes || !e.size || (e.size & 15u) || e.size > sizeof(t->memory_reg)) return -1;
    t->memory_bytes = e.size;
    memcpy(t->memory_reg, e.data, e.size);
    for (size_t i = 0; i < e.size; i += 16u) {
     struct range r = { rbe64(e.data + i), rbe64(e.data + i + 8) };
     if (!r.size) { if (live_mode) return -1; continue; }
     if (!valid_range(r) || t->nram == 32u) return -1;
     for (size_t j = 0; j < t->nram; j++) if (overlap(r, t->ram[j])) return -1;
     t->ram[t->nram++] = r;
    }
   }
   if (live_mode && is_memory(e.path) && is_ddr_prop(e.name)) {
    size_t nlen = strlen(e.name);
    if (e.size != 4u || nlen >= sizeof(t->ddr_props[0].name) || t->nddr == MAX_DDR_PROPS) return -1;
    for (size_t j = 0; j < t->nddr; j++) if (!strcmp(t->ddr_props[j].name, e.name)) return -1;
    memcpy(t->ddr_props[t->nddr].name, e.name, nlen + 1u);
    t->ddr_props[t->nddr].value = rbe32(e.data);
    t->nddr++;
   }
   if (live_mode && !strcmp(e.path, "/mem-offline") && !strcmp(e.name, "granule")) {
    if (t->has_granule || e.size != 4u) return -1;
    uint32_t g = rbe32(e.data);
    if (!g) return -1;
    t->granule = g;
    t->has_granule = 1u;
   }
   if (!strcmp(e.path, "/chosen") && !strcmp(e.name, "bootargs")) {
    if (bootargs_seen++) return -1;
    if (live_mode) { if (parse_live_bootargs(e.data, e.size, t)) return -1; }
    else { if (parse_native_bootargs(e.data, e.size, t)) return -1; }
   }
   if (live_mode && !strcmp(e.path, "/chosen") && !strcmp(e.name, "kaslr-seed")) {
    if (t->has_kaslr_seed || e.size != 8u) return -1;
    memcpy(t->kaslr_seed, e.data, 8u);
    t->has_kaslr_seed = 1u;
   }
   if (live_mode &&
       (is_partial_goods_node(e.path) || !strcmp(e.path, "/firmware/android/fstab/vendor")) &&
       !strcmp(e.name, "status") &&
       e.size == 9u && !memcmp(e.data, "disabled", 9u)) {
    size_t plen = strlen(e.path);
    if (plen >= sizeof(t->disabled_paths[0]) || t->ndisabled == MAX_DISABLED_NODES) return -1;
    int dup = 0;
    for (size_t j = 0; j < t->ndisabled; j++) if (!strcmp(t->disabled_paths[j], e.path)) dup = 1;
    if (!dup) { memcpy(t->disabled_paths[t->ndisabled], e.path, plen + 1u); t->ndisabled++; }
   }
   if (!strncmp(e.path, "/reserved-memory/", 17) && !strcmp(e.name, "reg")) {
    if (!e.size || (e.size & 15u)) return -1;
    for (size_t i = 0; i < e.size; i += 16u)
     if (add_res(t, rbe64(e.data + i), rbe64(e.data + i + 8))) return -1;
   }
   if (!strncmp(e.path, "/reserved-memory/", 17) && !strcmp(e.name, "size")) {
    uint64_t sz = 0;
    if (e.size == 8u) sz = rbe64(e.data);
    else if (e.size == 4u) sz = rbe32(e.data);
    else return -1;
    if (!sz || sz > UINT64_MAX - t->dynamic_reserved_bytes) return -1;
    t->dynamic_reserved++;
    t->dynamic_reserved_bytes += sz;
   }
  }
  if (e.tag == 9u) break;
  finish_event(&w, &e);
 }
 if (ac != 1u || sc != 1u || memory != 1u || chosen != 1u || !t->memory_bytes || bootargs_seen != 1u) return -1;
 if (live_mode && (!t->nram || !t->has_serialno)) return -1;
 return 0;
}

static int candidate_ok(uint64_t base, const struct topology *live, const struct topology *native,
                        struct range source, struct range incoming, struct layout *out) {
 if ((base & (ALIGN_2M - 1u)) || base > UINT64_MAX - DEST_TOTAL_SPAN) return 0;
 struct layout p = {
  { base + DEST_KERNEL_REL, KERNEL_SPAN },
  { base + DEST_FDT_REL, FDT_CAP },
  { base + DEST_RAMDISK_REL, RAMDISK_CAP },
  0
 };
 struct range dest[3] = { p.kernel, p.fdt, p.ramdisk };
 for (size_t i = 0; i < 3u; i++) {
  int inside = 0;
  for (size_t j = 0; j < live->nram; j++) {
   struct range r = live->ram[j];
   if (dest[i].start >= r.start && dest[i].start + dest[i].size <= r.start + r.size) inside = 1;
  }
  if (!inside || overlap(dest[i], source) || overlap(dest[i], incoming)) return 0;
  for (size_t j = 0; j < live->nreserved; j++) if (overlap(dest[i], live->reserved[j])) return 0;
  for (size_t j = 0; j < native->nreserved; j++) if (overlap(dest[i], native->reserved[j])) return 0;
 }
 *out = p;
 return 1;
}

static uint64_t compute_free_low4g(const struct topology *live, const struct topology *native,
                                   const struct layout *p) {
 struct range occ[MAX_RANGES * 2u + 3u];
 size_t nocc = 0;
 for (size_t i = 0; i < live->nreserved; i++) occ[nocc++] = live->reserved[i];
 for (size_t i = 0; i < native->nreserved; i++) occ[nocc++] = native->reserved[i];
 occ[nocc++] = p->kernel;
 occ[nocc++] = p->fdt;
 occ[nocc++] = p->ramdisk;
 for (size_t i = 1; i < nocc; i++) {
  struct range key = occ[i];
  size_t j = i;
  while (j > 0 && occ[j - 1u].start > key.start) { occ[j] = occ[j - 1u]; j--; }
  occ[j] = key;
 }
 struct range merged[MAX_RANGES * 2u + 3u];
 size_t nm = 0;
 for (size_t i = 0; i < nocc; i++) {
  uint64_t s = occ[i].start, e = s + occ[i].size;
  if (s >= LOW4G_LIMIT) continue;
  if (e > LOW4G_LIMIT) e = LOW4G_LIMIT;
  if (nm && s <= merged[nm - 1u].start + merged[nm - 1u].size) {
   uint64_t pe = merged[nm - 1u].start + merged[nm - 1u].size;
   if (e > pe) merged[nm - 1u].size = e - merged[nm - 1u].start;
  } else {
   merged[nm++] = (struct range){ s, e - s };
  }
 }
 uint64_t total = 0, used = 0;
 for (size_t i = 0; i < live->nram; i++) {
  uint64_t rs = live->ram[i].start, re = rs + live->ram[i].size;
  if (rs >= LOW4G_LIMIT) continue;
  if (re > LOW4G_LIMIT) re = LOW4G_LIMIT;
  total += re - rs;
  for (size_t j = 0; j < nm; j++) {
   uint64_t ms = merged[j].start, me = ms + merged[j].size;
   uint64_t os = rs > ms ? rs : ms;
   uint64_t oe = re < me ? re : me;
   if (oe > os) used += oe - os;
  }
 }
 return total >= used ? total - used : 0;
}

int layout_plan(const struct topology *live, const struct topology *native,
                struct range source, struct range incoming, struct layout *out) {
 if (!live || !native || !out || live->nram == 0 || live->nram > 32u ||
     live->nreserved > MAX_RANGES || native->nreserved > MAX_RANGES) return -1;
 if (!valid_range(source) || (source.start & 4095u) ||
     !valid_range(incoming) || overlap(source, incoming)) return -1;
 for (size_t i = 0; i < live->nram; i++) if (!valid_range(live->ram[i])) return -1;
 for (size_t i = 0; i < live->nreserved; i++) if (!valid_range(live->reserved[i])) return -1;
 for (size_t i = 0; i < native->nreserved; i++) if (!valid_range(native->reserved[i])) return -1;

 struct layout p;
 int found = candidate_ok(DEST_PREF_BASE, live, native, source, incoming, &p);
 unsigned steps = 0;
 for (unsigned pass = 0; !found && pass < 2u; pass++) {
  for (size_t i = 0; !found && i < live->nram; i++) {
   uint64_t rs = live->ram[i].start, re = rs + live->ram[i].size;
   uint64_t lo = (rs + ALIGN_2M - 1u) & ~(ALIGN_2M - 1u);
   if (lo < rs) continue;
   uint64_t hi = re;
   if (pass == 0) { if (lo < DEST_PREF_BASE) lo = DEST_PREF_BASE; }
   else { if (hi > DEST_PREF_BASE) hi = DEST_PREF_BASE; }
   if (hi <= lo || hi - lo < DEST_TOTAL_SPAN) continue;
   for (uint64_t b = lo; b <= hi - DEST_TOTAL_SPAN && steps < 4096u; b += ALIGN_2M, steps++) {
    if (candidate_ok(b, live, native, source, incoming, &p)) { found = 1; break; }
   }
  }
 }
 if (!found) return -1;
 p.free_low4g_bytes = compute_free_low4g(live, native, &p);
 if (p.free_low4g_bytes < native->dynamic_reserved_bytes) return -1;
 *out = p;
 return 0;
}

static int append_str(char *dst, size_t cap, size_t *pos, const char *s) {
 size_t n = strlen(s);
 if (*pos >= cap || n >= cap - *pos) return -1;
 memcpy(dst + *pos, s, n);
 *pos += n;
 dst[*pos] = 0;
 return 0;
}

static int append_hex64(char *dst, size_t cap, size_t *pos, uint64_t v) {
 static const char hx[] = "0123456789abcdef";
 char tmp[18];
 tmp[0] = '0'; tmp[1] = 'x';
 size_t n = 2u;
 int started = 0;
 for (int sh = 60; sh >= 0; sh -= 4) {
  unsigned d = (unsigned)((v >> sh) & 0xfu);
  if (d || started || sh == 0) { tmp[n++] = hx[d]; started = 1; }
 }
 tmp[n] = 0;
 return append_str(dst, cap, pos, tmp);
}

static int append_hex_bytes(char *dst, size_t cap, size_t *pos, const uint8_t *b, size_t len) {
 static const char hx[] = "0123456789abcdef";
 if (*pos >= cap || len * 2u >= cap - *pos) return -1;
 for (size_t i = 0; i < len; i++) {
  dst[(*pos)++] = hx[(b[i] >> 4) & 0xfu];
  dst[(*pos)++] = hx[b[i] & 0xfu];
 }
 dst[*pos] = 0;
 return 0;
}

int format_relay_status_prop(const struct b1_relay_status *st, size_t ram_bytes,
                             char *out, size_t cap, size_t *written) {
 if (!st || !out || !written || cap < 256u) return -1;
 size_t p = 0;
 out[0] = 0;
 if (append_str(out, cap, &p, "v=1 phase=") || append_hex64(out, cap, &p, st->phase) ||
     append_str(out, cap, &p, " el=") || append_hex64(out, cap, &p, st->current_el) ||
     append_str(out, cap, &p, " sctlr=") || append_hex64(out, cap, &p, st->sctlr) ||
     append_str(out, cap, &p, " daif=") || append_hex64(out, cap, &p, st->daif) ||
     append_str(out, cap, &p, " psci_smc=") || append_hex64(out, cap, &p, st->psci_smc_verified) ||
     append_str(out, cap, &p, " ic=") || append_hex64(out, cap, &p, st->icache_enabled) ||
     append_str(out, cap, &p, " frq=") || append_hex64(out, cap, &p, st->cntfrq) ||
     append_str(out, cap, &p, " tsha=") || append_hex64(out, cap, &p, st->dt_sha) ||
     append_str(out, cap, &p, " tinf=") || append_hex64(out, cap, &p, st->dt_infdt) ||
     append_str(out, cap, &p, " tfdt=") || append_hex64(out, cap, &p, st->dt_fdt) ||
     append_str(out, cap, &p, " k=") || append_hex64(out, cap, &p, st->plan.kernel.start) ||
     append_str(out, cap, &p, " fdt=") || append_hex64(out, cap, &p, st->plan.fdt.start) ||
     append_str(out, cap, &p, " rd=") || append_hex64(out, cap, &p, st->plan.ramdisk.start) ||
     append_str(out, cap, &p, " rdsz=") || append_hex64(out, cap, &p, (uint64_t)ram_bytes) ||
     append_str(out, cap, &p, " infdt=") || append_hex_bytes(out, cap, &p, st->input_fdt_sha256, 32u))
  return -1;
 *written = p + 1u;
 return 0;
}

struct writer { uint8_t *b; size_t p, cap; };
static int emit(struct writer *w, const void *b, size_t n) {
 if (w->p > w->cap || n > w->cap - w->p) return -1;
 memcpy(w->b + w->p, b, n);
 w->p += n;
 return 0;
}
static int emit_prop(struct writer *w, uint32_t name, const void *b, size_t n) {
 uint8_t h[12], z[3] = {0, 0, 0};
 if (n > UINT32_MAX) return -1;
 wbe32(h, 3u);
 wbe32(h + 4, (uint32_t)n);
 wbe32(h + 8, name);
 if (emit(w, h, 12u) || emit(w, b, n) || emit(w, z, (4u - (n & 3u)) & 3u)) return -1;
 return 0;
}

struct strtab { char buf[2048]; size_t used; uint32_t base; };
static int add_str(struct strtab *st, const char *s, uint32_t *off) {
 size_t n = strlen(s) + 1u;
 if (n > sizeof(st->buf) - st->used) return -1;
 *off = st->base + (uint32_t)st->used;
 memcpy(st->buf + st->used, s, n);
 st->used += n;
 return 0;
}

static int is_disabled_target(const struct topology *live, const char *path) {
 for (size_t i = 0; i < live->ndisabled; i++)
  if (!strcmp(live->disabled_paths[i], path)) return 1;
 return 0;
}

static int is_overridden_ddr(const struct topology *live, const char *name) {
 for (size_t i = 0; i < live->nddr; i++)
  if (!strcmp(live->ddr_props[i].name, name)) return 1;
 return 0;
}

int fdt_materialize(const void *data, size_t n, const struct topology *live,
                    const struct topology *native, const struct layout *p,
                    size_t ram_bytes, const char *relay_status_str,
                    void *out, size_t cap, size_t *used) {
 if (!out || !relay_status_str || cap > FDT_CAP || cap < 40u || !ram_bytes || ram_bytes > p->ramdisk.size) return -1;
 size_t rslen = strlen(relay_status_str);
 if (!rslen || rslen >= 384u) return -1;
 struct walk w; struct event e;
 if (begin_walk(&w, data, n, 0)) return -1;
 size_t ns = w.ns;
 const uint8_t *strings = w.strings;
 struct strtab st;
 memset(&st, 0, sizeof(st));
 st.base = (uint32_t)ns;
 uint32_t off_initrd_start = 0, off_initrd_end = 0, off_kaslr = 0;
 uint32_t off_bootargs = 0, off_status = 0, off_granule = 0, off_relay_status = 0;
 uint32_t ddr_offs[MAX_DDR_PROPS];
 if (add_str(&st, "linux,initrd-start", &off_initrd_start) ||
     add_str(&st, "linux,initrd-end", &off_initrd_end) ||
     add_str(&st, "kaslr-seed", &off_kaslr) ||
     add_str(&st, "bootargs", &off_bootargs) ||
     add_str(&st, "status", &off_status) ||
     add_str(&st, "granule", &off_granule) ||
     add_str(&st, "aosp,relay-phase2-snapshot", &off_relay_status)) return -1;
 for (size_t i = 0; i < live->nddr; i++)
  if (add_str(&st, live->ddr_props[i].name, &ddr_offs[i])) return -1;

 char merged_bootargs[MAX_BOOTARGS_BYTES + 512u];
 size_t mb = 0;
 if (native->bootargs_len) {
  if (native->bootargs_len >= sizeof(merged_bootargs)) return -1;
  memcpy(merged_bootargs, native->bootargs, native->bootargs_len);
  mb = native->bootargs_len;
 }
 if (live->bootargs_len) {
  size_t need = (mb ? 1u : 0u) + live->bootargs_len;
  if (need >= sizeof(merged_bootargs) - mb) return -1;
  if (mb) merged_bootargs[mb++] = ' ';
  memcpy(merged_bootargs + mb, live->bootargs, live->bootargs_len);
  mb += live->bootargs_len;
 }
 merged_bootargs[mb++] = 0;

 struct range rsv[MAX_RANGES * 2u];
 size_t nrsv = 0;
 for (unsigned set = 0; set < 2u; set++) {
  const struct topology *t = set ? native : live;
  for (size_t i = 0; i < t->nreserved; i++) {
   int dup = 0;
   for (size_t j = 0; j < nrsv; j++)
    if (rsv[j].start == t->reserved[i].start && rsv[j].size == t->reserved[i].size) { dup = 1; break; }
   if (!dup) rsv[nrsv++] = t->reserved[i];
  }
 }
 struct writer wr = { out, 40u, cap };
 uint8_t q[16];
 for (size_t i = 0; i < nrsv; i++) {
  wbe64(q, rsv[i].start);
  wbe64(q + 8, rsv[i].size);
  if (emit(&wr, q, 16u)) return -1;
 }
 memset(q, 0, 16u);
 if (emit(&wr, q, 16u)) return -1;

 size_t struct_start = wr.p;
 unsigned replaced_mem = 0, chosen_done = 0, mem_done = 0, granule_done = 0;
 for (;;) {
  if (next_event(&w, &e)) return -1;
  int skip = 0;
  if (e.tag == 3u) {
   if (is_memory(e.path)) {
    if (!strcmp(e.name, "reg")) {
     if (replaced_mem++ || emit_prop(&wr, (uint32_t)(e.name - (const char *)strings),
                                     live->memory_reg, live->memory_bytes)) return -1;
     skip = 1;
    } else if (is_overridden_ddr(live, e.name)) {
     skip = 1;
    }
   } else if (!strcmp(e.path, "/mem-offline") && !strcmp(e.name, "granule") && live->has_granule) {
    uint8_t gv[4];
    wbe32(gv, live->granule);
    if (granule_done++ || emit_prop(&wr, off_granule, gv, 4u)) return -1;
    skip = 1;
   } else if (!strcmp(e.path, "/chosen") &&
              (!strcmp(e.name, "bootargs") || !strcmp(e.name, "linux,initrd-start") ||
               !strcmp(e.name, "linux,initrd-end") || !strcmp(e.name, "kaslr-seed") ||
               !strcmp(e.name, "aosp,relay-phase2-snapshot"))) {
    skip = 1;
   } else if (is_disabled_target(live, e.path) && !strcmp(e.name, "status")) {
    skip = 1;
   }
  }
  if (!skip && emit(&wr, w.b + e.start, e.end - e.start)) return -1;
  if (e.tag == 1u) {
   if (is_memory(e.path)) {
    if (mem_done++) return -1;
    for (size_t i = 0; i < live->nddr; i++) {
     uint8_t dv[4];
     wbe32(dv, live->ddr_props[i].value);
     if (emit_prop(&wr, ddr_offs[i], dv, 4u)) return -1;
    }
   } else if (!strcmp(e.path, "/chosen")) {
    if (chosen_done++) return -1;
    if (emit_prop(&wr, off_bootargs, merged_bootargs, mb)) return -1;
    wbe64(q, p->ramdisk.start);
    if (emit_prop(&wr, off_initrd_start, q, 8u)) return -1;
    wbe64(q, p->ramdisk.start + ram_bytes);
    if (emit_prop(&wr, off_initrd_end, q, 8u)) return -1;
    if (live->has_kaslr_seed && emit_prop(&wr, off_kaslr, live->kaslr_seed, 8u)) return -1;
    if (emit_prop(&wr, off_relay_status, relay_status_str, rslen + 1u)) return -1;
   } else if (is_disabled_target(live, e.path)) {
    static const char dis[] = "disabled";
    if (emit_prop(&wr, off_status, dis, sizeof(dis))) return -1;
   }
  }
  if (e.tag == 9u) break;
  finish_event(&w, &e);
 }
 if (replaced_mem != 1u || mem_done != 1u || chosen_done != 1u) return -1;
 size_t struct_size = wr.p - struct_start, string_start = wr.p;
 if (emit(&wr, strings, ns) || emit(&wr, st.buf, st.used)) return -1;
 uint8_t *b = out;
 wbe32(b, 0xd00dfeedU);
 wbe32(b + 4, (uint32_t)wr.p);
 wbe32(b + 8, (uint32_t)struct_start);
 wbe32(b + 12, (uint32_t)string_start);
 wbe32(b + 16, 40u);
 wbe32(b + 20, 17u);
 wbe32(b + 24, 16u);
 wbe32(b + 28, rbe32((const uint8_t *)data + 28));
 wbe32(b + 32, (uint32_t)(ns + st.used));
 wbe32(b + 36, (uint32_t)struct_size);
 *used = wr.p;
 return 0;
}

int relocate_bytes(void *dest, size_t span, const void *src, size_t bytes) {
 if (!dest || !src || !bytes || bytes > span) return -1;
 uintptr_t a = (uintptr_t)dest, b = (uintptr_t)src;
 if (a > UINTPTR_MAX - span || b > UINTPTR_MAX - bytes ||
     (a < b + bytes && b < a + span)) return -1;
 memcpy(dest, src, bytes);
 memset((uint8_t *)dest + bytes, 0, span - bytes);
 return 0;
}
