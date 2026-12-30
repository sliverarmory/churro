/* Keep each encrypted contribution page-sized and all unwind records inside
 * the loader registration range. The final alignment follows the 480-byte
 * configuration contribution from stage0.c. */

.section .text.churro_hash,"x"
.p2align 12
.globl churro_hash_end
churro_hash_end:
.section .text.churro_cipher,"x"
.p2align 12
.globl churro_cipher_end
churro_cipher_end:
.section .text.churro_depack,"x"
.p2align 12
.globl churro_depack_end
churro_depack_end:
.section .text.churro_main,"x"
.p2align 12
.globl churro_main_end
churro_main_end:

.section .pdata$zz_churro_end,"dr"
.globl churro_pdata_end
churro_pdata_end:

.section .churro_config,"dw"
.p2align 12
.globl churro_payload
churro_payload:
