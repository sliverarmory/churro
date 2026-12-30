/* COFF does not use linker.ld. These zero-size contributions provide the
 * same named-section boundaries and keep the descriptor at the end of a page. */

.section .text.churro_hash,"x"
.p2align 12
.globl churro_hash_start
churro_hash_start:
.section .text.churro_cipher,"x"
.p2align 12
.globl churro_cipher_start
churro_cipher_start:
.section .text.churro_depack,"x"
.p2align 12
.globl churro_depack_start
churro_depack_start:
.section .text.churro_main,"x"
.p2align 12
.globl churro_main_start
churro_main_start:

.section .pdata,"dr"
.globl churro_pdata_start
churro_pdata_start:

.section .churro_config,"dw"
.p2align 12
.space 4096 - 480, 0
