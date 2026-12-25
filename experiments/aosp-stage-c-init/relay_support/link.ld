ENTRY(_start)
SECTIONS {
 . = 0;
 .head : { KEEP(*(.head)) }
 .text : { *(.text .text.*) }
 .rodata : { *(.rodata .rodata.*) }
 . = ALIGN(8);
 .bundle : { KEEP(*(.bundle)) }
 .data : { *(.data .data.*) }
 . = ALIGN(4096);
 __status_start = .;
 .status (NOLOAD) : { KEEP(*(.status)) . = ALIGN(4096); }
 __status_end = .;
 . = ALIGN(16);
 __bss_start = .;
 .bss (NOLOAD) : { *(.bss .bss.* COMMON) }
 . = ALIGN(16);
 __bss_end = .;
 .stack (NOLOAD) : { . += 65536; }
 __stack_top = .;
 __engine_end = 0x400000;
 ASSERT(. <= __engine_end, "Stage C relay exceeds 4 MiB engine reservation")
 /DISCARD/ : { *(.comment .note.* .eh_frame*) }
}
