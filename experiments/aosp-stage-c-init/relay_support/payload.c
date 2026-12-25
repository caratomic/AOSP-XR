#include "relay.h"
#include "b1_sha256.h"
#include "pins.h"
#include <string.h>

int payload_check(const uint8_t *b, size_t bytes, const struct bundle *m) {
 if (!b || !m || m->magic != B1_BUNDLE_MAGIC || m->version != 1u ||
     m->total != bytes || bytes > 67108864u) return -1;
 const struct payload *p[3] = { &m->kernel, &m->fdt, &m->ramdisk };
 const size_t sizes[3] = { B1_KERNEL_BYTES, B1_FDT_BYTES, B1_RAMDISK_BYTES };
 for (size_t i = 0; i < 3u; i++) {
  const uint8_t *pin = payload_pins[i];
  if (!sizes[i] || p[i]->offset < ENGINE_CAP || (p[i]->offset & 4095u) ||
      p[i]->size != sizes[i] || p[i]->offset > bytes ||
      p[i]->size > bytes - p[i]->offset || memcmp(p[i]->sha256, pin, 32u)) return -1;
  for (size_t j = 0; j < i; j++) {
   if (p[i]->offset < p[j]->offset + p[j]->size &&
       p[j]->offset < p[i]->offset + p[i]->size) return -1;
  }
  struct b1_sha256_ctx h;
  b1_sha256_init(&h);
  for (size_t o = 0; o < p[i]->size; ) {
   size_t n = p[i]->size - o;
   if (n > 1048576u) n = 1048576u;
   b1_sha256_update(&h, b + p[i]->offset + o, n);
   o += n;
  }
  uint8_t digest[32];
  b1_sha256_final(&h, digest);
  if (memcmp(digest, pin, 32u)) return -1;
 }
 const uint8_t *k = b + m->kernel.offset;
 uint64_t text_off = 0, img_size = 0;
 memcpy(&text_off, k + 8, 8);
 memcpy(&img_size, k + 16, 8);
 if (memcmp(k + 56, "ARM\x64", 4u) || text_off != KERNEL_OFFSET || img_size != KERNEL_SPAN) return -1;
 return 0;
}
