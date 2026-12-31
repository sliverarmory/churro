/* A single position-independent image; the patched 480-byte descriptor is last. */
ENTRY(churro_start)
SECTIONS
{
  .text 0 : {
    KEEP(*(.text.churro_start))
    KEEP(*(.text.churro_resident*))
    KEEP(*(.data.churro_resident*))

    . = ALIGN(4096);
    churro_hash_start = .;
    KEEP(*(.text.churro_hash*))
    . = ALIGN(4096);
    churro_hash_end = .;

    churro_cipher_start = .;
    KEEP(*(.text.churro_cipher*))
    . = ALIGN(4096);
    churro_cipher_end = .;

    churro_depack_start = .;
    KEEP(*(.text.churro_depack*))
    . = ALIGN(4096);
    churro_depack_end = .;

    churro_main_start = .;
    KEEP(*(.text.churro_main*))
    . = ALIGN(4096);
    churro_main_end = .;

    /* Unclassified helpers and constant data are always resident. */
    *(.text*)
    *(.rodata*)
    *(.got*)
    *(.data*)
    *(.bss*)
    *(COMMON)
    . = ((. + 480 + 4095) & -4096) - 480;
    KEEP(*(.churro_config))
    churro_payload = .;
  }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.llvm_addrsig) }
}
