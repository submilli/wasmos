OUTPUT_ARCH("riscv")
ENTRY(_start)

SECTIONS {
  /* Above MIN_IMAGE_START (64 KiB, docs/abi.md §3) so the ahead-of-time
   * translator accepts the same ELF binaries as the interpreter. */
  . = 0x10000;
  .text : { *(.text.init) *(.text*) }
  . = ALIGN(0x1000);
  .data : { *(.data*) *(.rodata*) *(.sdata*) }
  .bss : { *(.bss*) *(.sbss*) }
}
