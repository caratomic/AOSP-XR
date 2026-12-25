.section .head,"ax"
.global _start
_start:
 b entry
 .long 0
 .quad 0x80000
 .quad __engine_end
 .quad 0xa
 .quad 0,0,0
 .ascii "ARMd"
 .long 0

entry:
 mov x19,x0
 mov x20,x1
 mov x21,x2
 mov x22,x3
 adrp x4,__stack_top
 add x4,x4,:lo12:__stack_top
 mov sp,x4
 adrp x4,__status_start
 add x4,x4,:lo12:__status_start
 adrp x5,__status_end
 add x5,x5,:lo12:__status_end
0:
 cmp x4,x5
 b.hs 1f
 str xzr,[x4],#8
 b 0b
1:
 adrp x4,__bss_start
 add x4,x4,:lo12:__bss_start
 adrp x5,__bss_end
 add x5,x5,:lo12:__bss_end
2:
 cmp x4,x5
 b.hs 3f
 str xzr,[x4],#8
 b 2b
3:
 mov x0,x19
 mov x1,x20
 mov x2,x21
 mov x3,x22
 bl relay_main
4:
 wfe
 b 4b

.global relay_cpu_state
relay_cpu_state:
 mrs x3,CurrentEL
 str x3,[x0]
 cmp x3,#4
 b.eq 5f
 cmp x3,#8
 b.ne 7f
 mrs x4,SCTLR_EL2
 b 6f
5:
 mrs x4,SCTLR_EL1
6:
 str x4,[x1]
 mrs x4,DAIF
 str x4,[x2]
 mov x0,#0
 ret
7:
 mov x0,#-1
 ret

/* Enable instruction cache ONLY (SCTLR.I = bit 12) while keeping M=0 and C=0 intact.
 * Called ONLY after relay_cpu_state_valid() proves clean EL1/EL2 entry with M=0,C=0,DAIF=0x1c0.
 * Linux ARM64 boot protocol permits I-cache enabled; relay_handoff invalidates I-cache before br x4.
 */
.global relay_enable_icache
relay_enable_icache:
 mrs x3,CurrentEL
 cmp x3,#4
 b.eq 10f
 cmp x3,#8
 b.ne 12f
 ic iallu
 dsb sy
 isb
 mrs x4,SCTLR_EL2
 orr x4,x4,#0x1000
 msr SCTLR_EL2,x4
 isb
 mov x0,#1
 ret
10:
 ic iallu
 dsb sy
 isb
 mrs x4,SCTLR_EL1
 orr x4,x4,#0x1000
 msr SCTLR_EL1,x4
 isb
 mov x0,#1
 ret
12:
 mov x0,#0
 ret

.global relay_read_cntvct
relay_read_cntvct:
 isb
 mrs x0,CNTVCT_EL0
 ret

.global relay_read_cntfrq
relay_read_cntfrq:
 mrs x0,CNTFRQ_EL0
 ret

/* PSCI 0.2/1.0 SYSTEM_RESET (0x84000009) via SMC conduit.
 * Called ONLY after relay_cpu_state_valid() and incoming FDT /psci method="smc" check.
 * If SMC returns (unsupported/denied), returns x0 to caller to record explicit failure state.
 */
.global relay_psci_reset
relay_psci_reset:
 movz x0,#0x0009
 movk x0,#0x8400,lsl #16
 mov x1,xzr
 mov x2,xzr
 mov x3,xzr
 dsb sy
 isb
 smc #0
 ret

.global relay_handoff
relay_handoff:
 msr DAIFSet,#0xf
 isb
 mov x4,x0
 mov x0,x1
 mov x1,xzr
 mov x2,xzr
 mov x3,xzr
 dsb sy
 ic iallu
 dsb sy
 isb
 br x4
