/* Pure general-purpose register ARM64 multi-block SHA-256 (FIPS 180-4).
 * Designed for bare-metal MMU-off / D-cache-off (M=0, C=0, Device-nGnRnE) with I-cache ON:
 * - Zero SIMD/FP instructions, zero exclusive/atomic instructions, x18 untouched (AAPCS64).
 * - Zero stack accesses and zero state[] or k[] memory accesses inside the block loop.
 * - Loads each 64-byte block with 4x 8-byte-aligned LDP + REV32; keeps W[0..15] packed in
 *   x19..x26, H[0..7] packed in x15..x17,x28, working a..h in w3..w10, and K[0..63] as
 *   movz/movk immediates in I-cached .text.
 */

#if defined(__APPLE__)
#define SYM(name) _##name
.section __TEXT,__text,regular,pure_instructions
#else
#define SYM(name) name
.section .text,"ax"
#endif

.macro GET_W dst_w, dst_x, slot
 .if (\slot) == 0
  mov \dst_w, w19
 .elseif (\slot) == 1
  lsr \dst_x, x19, #32
 .elseif (\slot) == 2
  mov \dst_w, w20
 .elseif (\slot) == 3
  lsr \dst_x, x20, #32
 .elseif (\slot) == 4
  mov \dst_w, w21
 .elseif (\slot) == 5
  lsr \dst_x, x21, #32
 .elseif (\slot) == 6
  mov \dst_w, w22
 .elseif (\slot) == 7
  lsr \dst_x, x22, #32
 .elseif (\slot) == 8
  mov \dst_w, w23
 .elseif (\slot) == 9
  lsr \dst_x, x23, #32
 .elseif (\slot) == 10
  mov \dst_w, w24
 .elseif (\slot) == 11
  lsr \dst_x, x24, #32
 .elseif (\slot) == 12
  mov \dst_w, w25
 .elseif (\slot) == 13
  lsr \dst_x, x25, #32
 .elseif (\slot) == 14
  mov \dst_w, w26
 .else
  lsr \dst_x, x26, #32
 .endif
.endm

.macro PUT_W src_x, slot
 .if (\slot) == 0
  bfi x19, \src_x, #0, #32
 .elseif (\slot) == 1
  bfi x19, \src_x, #32, #32
 .elseif (\slot) == 2
  bfi x20, \src_x, #0, #32
 .elseif (\slot) == 3
  bfi x20, \src_x, #32, #32
 .elseif (\slot) == 4
  bfi x21, \src_x, #0, #32
 .elseif (\slot) == 5
  bfi x21, \src_x, #32, #32
 .elseif (\slot) == 6
  bfi x22, \src_x, #0, #32
 .elseif (\slot) == 7
  bfi x22, \src_x, #32, #32
 .elseif (\slot) == 8
  bfi x23, \src_x, #0, #32
 .elseif (\slot) == 9
  bfi x23, \src_x, #32, #32
 .elseif (\slot) == 10
  bfi x24, \src_x, #0, #32
 .elseif (\slot) == 11
  bfi x24, \src_x, #32, #32
 .elseif (\slot) == 12
  bfi x25, \src_x, #0, #32
 .elseif (\slot) == 13
  bfi x25, \src_x, #32, #32
 .elseif (\slot) == 14
  bfi x26, \src_x, #0, #32
 .else
  bfi x26, \src_x, #32, #32
 .endif
.endm

/* Compute rolling W[idx & 15] for idx in 16..63, store back into W ring, leave result in w11. */
.macro MSG_SCHED idx
 GET_W w12, x12, ((\idx - 15) & 15)
 ror w13, w12, #7
 eor w13, w13, w12, ror #18
 eor w13, w13, w12, lsr #3
 GET_W w12, x12, ((\idx - 2) & 15)
 ror w14, w12, #17
 eor w14, w14, w12, ror #19
 eor w14, w14, w12, lsr #10
 GET_W w11, x11, ((\idx - 16) & 15)
 GET_W w12, x12, ((\idx - 7) & 15)
 add w11, w11, w13
 add w12, w12, w14
 add w11, w11, w12
 PUT_W x11, ((\idx) & 15)
.endm

/* Perform one SHA-256 round with W[i] already in w11. Updates d += T1 and h = T1 + T2. */
.macro SHA_ROUND a, b, c, d, e, f, g, h, kval
 movz w12, #((\kval) & 0xffff)
 movk w12, #(((\kval) >> 16) & 0xffff), lsl #16
 add w11, w11, w12
 add w11, w11, \h
 ror w12, \e, #6
 eor w12, w12, \e, ror #11
 eor w12, w12, \e, ror #25
 and w13, \e, \f
 bic w14, \g, \e
 eor w13, w13, w14
 add w11, w11, w12
 add w11, w11, w13
 add \d, \d, w11
 ror w12, \a, #2
 eor w12, w12, \a, ror #13
 eor w12, w12, \a, ror #22
 and w13, \a, \b
 eor w14, \a, \b
 and w14, w14, \c
 orr w13, w13, w14
 add w12, w12, w13
 add \h, w11, w12
.endm

.macro R_INIT idx, a, b, c, d, e, f, g, h, kval
 GET_W w11, x11, \idx
 SHA_ROUND \a, \b, \c, \d, \e, \f, \g, \h, \kval
.endm

.macro R_SCHED idx, a, b, c, d, e, f, g, h, kval
 MSG_SCHED \idx
 SHA_ROUND \a, \b, \c, \d, \e, \f, \g, \h, \kval
.endm

.align 4
.global SYM(b1_sha256_blocks_aligned_asm)
SYM(b1_sha256_blocks_aligned_asm):
 cbz x2, .Lsha_early_ret
 tst x1, #7
 b.ne .Lsha_early_ret

 /* Save callee-saved registers + frame pointer ONCE across all blocks (96 B = 16-byte aligned). */
 stp x29, x30, [sp, #-96]!
 mov x29, sp
 stp x19, x20, [sp, #16]
 stp x21, x22, [sp, #32]
 stp x23, x24, [sp, #48]
 stp x25, x26, [sp, #64]
 stp x27, x28, [sp, #80]

 /* Load state[0..7] ONCE into packed 64-bit registers x15, x16, x17, x28 (32-bit loads for 4B align). */
 ldr w11, [x0, #0]
 ldr w12, [x0, #4]
 orr x15, x11, x12, lsl #32
 ldr w11, [x0, #8]
 ldr w12, [x0, #12]
 orr x16, x11, x12, lsl #32
 ldr w11, [x0, #16]
 ldr w12, [x0, #20]
 orr x17, x11, x12, lsl #32
 ldr w11, [x0, #24]
 ldr w12, [x0, #28]
 orr x28, x11, x12, lsl #32

.Lsha_block_loop:
 /* Load 64-byte block via 4x aligned LDP + REV32 -> low32=W[2k], hi32=W[2k+1]. */
 ldp x19, x20, [x1], #16
 ldp x21, x22, [x1], #16
 ldp x23, x24, [x1], #16
 ldp x25, x26, [x1], #16
 rev32 x19, x19
 rev32 x20, x20
 rev32 x21, x21
 rev32 x22, x22
 rev32 x23, x23
 rev32 x24, x24
 rev32 x25, x25
 rev32 x26, x26

 /* Unpack H[0..7] into working a..h = w3..w10. */
 mov w3, w15
 lsr x4, x15, #32
 mov w5, w16
 lsr x6, x16, #32
 mov w7, w17
 lsr x8, x17, #32
 mov w9, w28
 lsr x10, x28, #32

 /* Rounds 0..15 */
 R_INIT  0, w3,  w4,  w5,  w6,  w7,  w8,  w9,  w10, 0x428a2f98
 R_INIT  1, w10, w3,  w4,  w5,  w6,  w7,  w8,  w9,  0x71374491
 R_INIT  2, w9,  w10, w3,  w4,  w5,  w6,  w7,  w8,  0xb5c0fbcf
 R_INIT  3, w8,  w9,  w10, w3,  w4,  w5,  w6,  w7,  0xe9b5dba5
 R_INIT  4, w7,  w8,  w9,  w10, w3,  w4,  w5,  w6,  0x3956c25b
 R_INIT  5, w6,  w7,  w8,  w9,  w10, w3,  w4,  w5,  0x59f111f1
 R_INIT  6, w5,  w6,  w7,  w8,  w9,  w10, w3,  w4,  0x923f82a4
 R_INIT  7, w4,  w5,  w6,  w7,  w8,  w9,  w10, w3,  0xab1c5ed5
 R_INIT  8, w3,  w4,  w5,  w6,  w7,  w8,  w9,  w10, 0xd807aa98
 R_INIT  9, w10, w3,  w4,  w5,  w6,  w7,  w8,  w9,  0x12835b01
 R_INIT 10, w9,  w10, w3,  w4,  w5,  w6,  w7,  w8,  0x243185be
 R_INIT 11, w8,  w9,  w10, w3,  w4,  w5,  w6,  w7,  0x550c7dc3
 R_INIT 12, w7,  w8,  w9,  w10, w3,  w4,  w5,  w6,  0x72be5d74
 R_INIT 13, w6,  w7,  w8,  w9,  w10, w3,  w4,  w5,  0x80deb1fe
 R_INIT 14, w5,  w6,  w7,  w8,  w9,  w10, w3,  w4,  0x9bdc06a7
 R_INIT 15, w4,  w5,  w6,  w7,  w8,  w9,  w10, w3,  0xc19bf174

 /* Rounds 16..63 */
 R_SCHED 16, w3,  w4,  w5,  w6,  w7,  w8,  w9,  w10, 0xe49b69c1
 R_SCHED 17, w10, w3,  w4,  w5,  w6,  w7,  w8,  w9,  0xefbe4786
 R_SCHED 18, w9,  w10, w3,  w4,  w5,  w6,  w7,  w8,  0x0fc19dc6
 R_SCHED 19, w8,  w9,  w10, w3,  w4,  w5,  w6,  w7,  0x240ca1cc
 R_SCHED 20, w7,  w8,  w9,  w10, w3,  w4,  w5,  w6,  0x2de92c6f
 R_SCHED 21, w6,  w7,  w8,  w9,  w10, w3,  w4,  w5,  0x4a7484aa
 R_SCHED 22, w5,  w6,  w7,  w8,  w9,  w10, w3,  w4,  0x5cb0a9dc
 R_SCHED 23, w4,  w5,  w6,  w7,  w8,  w9,  w10, w3,  0x76f988da
 R_SCHED 24, w3,  w4,  w5,  w6,  w7,  w8,  w9,  w10, 0x983e5152
 R_SCHED 25, w10, w3,  w4,  w5,  w6,  w7,  w8,  w9,  0xa831c66d
 R_SCHED 26, w9,  w10, w3,  w4,  w5,  w6,  w7,  w8,  0xb00327c8
 R_SCHED 27, w8,  w9,  w10, w3,  w4,  w5,  w6,  w7,  0xbf597fc7
 R_SCHED 28, w7,  w8,  w9,  w10, w3,  w4,  w5,  w6,  0xc6e00bf3
 R_SCHED 29, w6,  w7,  w8,  w9,  w10, w3,  w4,  w5,  0xd5a79147
 R_SCHED 30, w5,  w6,  w7,  w8,  w9,  w10, w3,  w4,  0x06ca6351
 R_SCHED 31, w4,  w5,  w6,  w7,  w8,  w9,  w10, w3,  0x14292967
 R_SCHED 32, w3,  w4,  w5,  w6,  w7,  w8,  w9,  w10, 0x27b70a85
 R_SCHED 33, w10, w3,  w4,  w5,  w6,  w7,  w8,  w9,  0x2e1b2138
 R_SCHED 34, w9,  w10, w3,  w4,  w5,  w6,  w7,  w8,  0x4d2c6dfc
 R_SCHED 35, w8,  w9,  w10, w3,  w4,  w5,  w6,  w7,  0x53380d13
 R_SCHED 36, w7,  w8,  w9,  w10, w3,  w4,  w5,  w6,  0x650a7354
 R_SCHED 37, w6,  w7,  w8,  w9,  w10, w3,  w4,  w5,  0x766a0abb
 R_SCHED 38, w5,  w6,  w7,  w8,  w9,  w10, w3,  w4,  0x81c2c92e
 R_SCHED 39, w4,  w5,  w6,  w7,  w8,  w9,  w10, w3,  0x92722c85
 R_SCHED 40, w3,  w4,  w5,  w6,  w7,  w8,  w9,  w10, 0xa2bfe8a1
 R_SCHED 41, w10, w3,  w4,  w5,  w6,  w7,  w8,  w9,  0xa81a664b
 R_SCHED 42, w9,  w10, w3,  w4,  w5,  w6,  w7,  w8,  0xc24b8b70
 R_SCHED 43, w8,  w9,  w10, w3,  w4,  w5,  w6,  w7,  0xc76c51a3
 R_SCHED 44, w7,  w8,  w9,  w10, w3,  w4,  w5,  w6,  0xd192e819
 R_SCHED 45, w6,  w7,  w8,  w9,  w10, w3,  w4,  w5,  0xd6990624
 R_SCHED 46, w5,  w6,  w7,  w8,  w9,  w10, w3,  w4,  0xf40e3585
 R_SCHED 47, w4,  w5,  w6,  w7,  w8,  w9,  w10, w3,  0x106aa070
 R_SCHED 48, w3,  w4,  w5,  w6,  w7,  w8,  w9,  w10, 0x19a4c116
 R_SCHED 49, w10, w3,  w4,  w5,  w6,  w7,  w8,  w9,  0x1e376c08
 R_SCHED 50, w9,  w10, w3,  w4,  w5,  w6,  w7,  w8,  0x2748774c
 R_SCHED 51, w8,  w9,  w10, w3,  w4,  w5,  w6,  w7,  0x34b0bcb5
 R_SCHED 52, w7,  w8,  w9,  w10, w3,  w4,  w5,  w6,  0x391c0cb3
 R_SCHED 53, w6,  w7,  w8,  w9,  w10, w3,  w4,  w5,  0x4ed8aa4a
 R_SCHED 54, w5,  w6,  w7,  w8,  w9,  w10, w3,  w4,  0x5b9cca4f
 R_SCHED 55, w4,  w5,  w6,  w7,  w8,  w9,  w10, w3,  0x682e6ff3
 R_SCHED 56, w3,  w4,  w5,  w6,  w7,  w8,  w9,  w10, 0x748f82ee
 R_SCHED 57, w10, w3,  w4,  w5,  w6,  w7,  w8,  w9,  0x78a5636f
 R_SCHED 58, w9,  w10, w3,  w4,  w5,  w6,  w7,  w8,  0x84c87814
 R_SCHED 59, w8,  w9,  w10, w3,  w4,  w5,  w6,  w7,  0x8cc70208
 R_SCHED 60, w7,  w8,  w9,  w10, w3,  w4,  w5,  w6,  0x90befffa
 R_SCHED 61, w6,  w7,  w8,  w9,  w10, w3,  w4,  w5,  0xa4506ceb
 R_SCHED 62, w5,  w6,  w7,  w8,  w9,  w10, w3,  w4,  0xbef9a3f7
 R_SCHED 63, w4,  w5,  w6,  w7,  w8,  w9,  w10, w3,  0xc67178f2

 /* Accumulate working a..h back into packed H[0..7] in registers (zero DRAM traffic). */
 add w11, w15, w3
 lsr x12, x15, #32
 add w12, w12, w4
 orr x15, x11, x12, lsl #32

 add w11, w16, w5
 lsr x12, x16, #32
 add w12, w12, w6
 orr x16, x11, x12, lsl #32

 add w11, w17, w7
 lsr x12, x17, #32
 add w12, w12, w8
 orr x17, x11, x12, lsl #32

 add w11, w28, w9
 lsr x12, x28, #32
 add w12, w12, w10
 orr x28, x11, x12, lsl #32

 subs x2, x2, #1
 b.ne .Lsha_block_loop

 /* Write updated H[0..7] back to state[] ONCE. */
 str w15, [x0, #0]
 lsr x11, x15, #32
 str w11, [x0, #4]
 str w16, [x0, #8]
 lsr x11, x16, #32
 str w11, [x0, #12]
 str w17, [x0, #16]
 lsr x11, x17, #32
 str w11, [x0, #20]
 str w28, [x0, #24]
 lsr x11, x28, #32
 str w11, [x0, #28]

 ldp x27, x28, [sp, #80]
 ldp x25, x26, [sp, #64]
 ldp x23, x24, [sp, #48]
 ldp x21, x22, [sp, #32]
 ldp x19, x20, [sp, #16]
 ldp x29, x30, [sp], #96
.Lsha_early_ret:
 ret
