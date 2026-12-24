/* A single position-independent image; the patched 480-byte descriptor is last. */
ENTRY(churro_start)
SECTIONS
{
  .text 0 : {
    KEEP(*(.text.churro_start))
    *(.text*)
    *(.rodata*)
    *(.got*)
    . = ((. + 480 + 4095) & -4096) - 480;
    KEEP(*(.churro_config))
    churro_payload = .;
  }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.llvm_addrsig) }
}
