/* Resident direct-syscall entry points. churro_syscall_descs is defined by C
 * as nine consecutive structs of four u32 fields, in the macro-call order below. */

.section .text.churro_resident,"ax"

#if defined(_WIN32)
.macro CHURRO_FUNCTION name
.globl \name
.endm
.macro CHURRO_FUNCTION_END name
.endm
#else
.macro CHURRO_FUNCTION name
.globl \name
.hidden \name
.type \name, @function
.endm
.macro CHURRO_FUNCTION_END name
.size \name, . - \name
.endm
#endif

#if defined(__x86_64__)

.extern churro_syscall_descs
#if !defined(_WIN32)
.hidden churro_syscall_descs
#endif

.macro CHURRO_SYSCALL name, index, arg_bytes
CHURRO_FUNCTION \name
\name:
  movq %rcx, %r10
  movl churro_syscall_descs + (\index * 16)(%rip), %eax
  syscall
  ret
CHURRO_FUNCTION_END \name
.endm

#elif defined(__i386__)

.extern churro_syscall_descs
#if !defined(_WIN32)
.hidden churro_syscall_descs
#endif

.macro CHURRO_SYSCALL name, index, arg_bytes
CHURRO_FUNCTION \name
\name:
#if defined(_WIN32)
.globl _\name
_\name:
.globl _\name@\arg_bytes
_\name@\arg_bytes:
#endif
  call .Lload_eip_\@
.Lload_eip_\@:
  popl %eax
#if defined(_WIN32)
  movl churro_syscall_descs + (\index * 16), %eax
#else
  movl churro_syscall_descs + (\index * 16) - .Lload_eip_\@(%eax), %eax
#endif
  movl %fs:0xc0, %ecx
  testl %ecx, %ecx
  jz .Lnative_\@
  xorl %ecx, %ecx
  leal 4(%esp), %edx
  call *%fs:0xc0
  ret $\arg_bytes
.Lnative_\@:
  leal 4(%esp), %edx
  int $0x2e
  ret $\arg_bytes
CHURRO_FUNCTION_END \name
.endm

#elif defined(__aarch64__)

.macro CHURRO_SYSCALL name, index, arg_bytes
CHURRO_FUNCTION \name
\name:
  svc #0
  ret
CHURRO_FUNCTION_END \name
.endm

.balign 4

#else
#error Unsupported architecture
#endif

CHURRO_SYSCALL churro_sc_alloc, 0, 24
CHURRO_SYSCALL churro_sc_free, 1, 16
CHURRO_SYSCALL churro_sc_protect, 2, 20
CHURRO_SYSCALL churro_sc_flush, 3, 12
CHURRO_SYSCALL churro_sc_open, 4, 24
CHURRO_SYSCALL churro_sc_close, 5, 4
CHURRO_SYSCALL churro_sc_create_section, 6, 28
CHURRO_SYSCALL churro_sc_map_view, 7, 40
CHURRO_SYSCALL churro_sc_unmap_view, 8, 8
