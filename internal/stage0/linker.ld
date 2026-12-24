/* A single position-independent image; the patched 168-byte descriptor is last. */
ENTRY(churro_start)
SECTIONS
{
  .text 0 : {
    KEEP(*(.text.churro_start))
    *(.text*)
    *(.rodata*)
    *(.got*)
    KEEP(*(.churro_config))
    churro_payload = .;
  }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.llvm_addrsig) }
}
