#include "relay.h"
#include <string.h>

typedef uint64_t __attribute__((may_alias)) b1_u64_alias;

void *relay_memcpy(void *d, const void *s, size_t n) {
 uint8_t *a = d;
 const uint8_t *b = s;
 size_t i = 0;
 /* Strict 8-byte aligned path only when BOTH src and dst are 8-byte aligned; byte fallback elsewhere. */
 if ((((uintptr_t)a | (uintptr_t)b) & 7u) == 0u) {
  size_t n8 = n & ~(size_t)7u;
  b1_u64_alias *da = (b1_u64_alias *)a;
  const b1_u64_alias *sb = (const b1_u64_alias *)b;
  for (size_t q = 0; q < (n8 >> 3); q++) da[q] = sb[q];
  i = n8;
 }
 for (; i < n; i++) a[i] = b[i];
 return d;
}

void *relay_memset(void *d, int c, size_t n) {
 uint8_t *a = d;
 uint8_t v = (uint8_t)c;
 /* Peel unaligned leading bytes to an 8-byte boundary so unaligned destination tails
  * (e.g., ramdisk tail starting at addr % 8 == 7) still use aligned 64-bit bulk stores. */
 while (n > 0u && (((uintptr_t)a & 7u) != 0u)) {
  *a++ = v;
  n--;
 }
 if (n >= 8u) {
  uint64_t v8 = (uint64_t)v * UINT64_C(0x0101010101010101);
  size_t qn = n >> 3;
  b1_u64_alias *da = (b1_u64_alias *)a;
  for (size_t q = 0; q < qn; q++) da[q] = v8;
  a += (qn << 3);
  n &= 7u;
 }
 while (n > 0u) {
  *a++ = v;
  n--;
 }
 return d;
}

#ifndef B1_HOST_TEST
void *memcpy(void *d, const void *s, size_t n) { return relay_memcpy(d, s, n); }
void *memset(void *d, int c, size_t n) { return relay_memset(d, c, n); }
int memcmp(const void *x, const void *y, size_t n) {
 const uint8_t *a = x, *b = y;
 for (size_t i = 0; i < n; i++) if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
 return 0;
}
void *memchr(const void *p, int c, size_t n) {
 const uint8_t *a = p;
 for (size_t i = 0; i < n; i++) if (a[i] == (uint8_t)c) return (void *)(a + i);
 return 0;
}
int strcmp(const char *a, const char *b) {
 while (*a && *a == *b) { a++; b++; }
 return (unsigned char)*a - (unsigned char)*b;
}
int strncmp(const char *a, const char *b, size_t n) {
 for (size_t i = 0; i < n; i++) {
  if (a[i] != b[i]) return (unsigned char)a[i] - (unsigned char)b[i];
  if (!a[i]) return 0;
 }
 return 0;
}
size_t strlen(const char *s) {
 size_t n = 0;
 while (s[n]) n++;
 return n;
}
#endif
