# Embedded Windows loader

`stage0.c` is compiled once per target by `genstage0`. The checked-in images are
build inputs; a normal Go consumer does not need Zig or cgo. Regenerate them from
the repository root with `go generate ./...` using the exact `.zig-version` pin.
Commit the C/assembly sources, generated binaries, `layout.json`, `SHA256SUMS`,
and `provenance.json` together. The provenance records hashes of the C source,
linker script, generator, assembly boundaries, and each emitted architecture
without machine-specific paths or timestamps.

The 386 ELF compilation target provides position-independent code; amd64 and
ARM64 use Windows COFF to emit native unwind metadata. Explicit C attributes
preserve the Windows ABI for the entrypoint, exports, and OS calls. Compilation
and linking are separate because Zig's static linking mode can otherwise disable
PIC code generation. The generator rejects non-relative
object relocations, unresolved symbols, final dynamic relocations, and allocated
sections outside the extracted image. The amd64 compiler disables the SysV red
zone; 386 realigns the incoming stack; ARM64 reserves x18 for Windows using
Zig's explicit `-mcpu=generic+reserve_x18` feature as well as `-ffixed-x18`, and
uses the tiny code model for ELF and normalized ADR references for COFF to avoid
page-alignment-dependent ADRP references.
Zig 0.17.1's default CPU features override `-ffixed-x18` alone. The generator
audits the actual ARM64 compiler assembly and rejects every x18/w18 reference
except the explicit TEB-to-PEB load, so a compiler flag override cannot silently
produce a loader that corrupts Windows' platform register.

The image entry is at byte zero. Call it as `uint32_t(void)` using the Windows C
ABI (`cdecl` on 386). No page alignment relative to the first instruction is
required. The final 480 bytes are little-endian configuration:

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 8 | `CHURRO01` |
| 8 | 4 | Version `2` |
| 12 | 4 | Flags: bit 0 AP32; bit 1 encryption; bit 2 headers; bit 3 decoy; bit 4 native; bit 5 sections; bit 6 unload; bit 7 scrub; bit 8 keep image; bit 9 direct syscalls |
| 16 | 4 | Appended payload length |
| 20 | 4 | Uncompressed DLL length |
| 24 | 4 | Validated named-export RVA |
| 28 | 4 | Optional `churro_unload` RVA; zero otherwise |
| 32 | 8 | Bootstrap hash IV |
| 40 | 16 | Payload cipher key |
| 56 | 16 | Payload cipher counter |
| 72 | 8 | Loader length for all outputs |
| 80 | 136 | Seventeen bootstrap module/API hashes |
| 216 | 260 | Runtime decoy/native path, NUL terminated |
| 476 | 4 | Four encrypted-section XOR keys |

Raw, AP32, or encrypted bytes immediately follow the descriptor. Payload
encryption uses the legacy ARX-CTR construction with independent key/counter
material and precedes AP32 decoding. Bootstrap modules and exports use keyed
Maru hashes; forwarded bootstrap exports resolve by ordinal through Windows.
AP32 decoding checks
both CRCs, input bounds, gamma overflows, match-window bounds, and exact output
length. The decoder follows the token semantics of Malasada/Beignet's Go
`internal/aplib/depack.go`; no proprietary compressor is included.
The appended bytes are addressed through an incomplete external array whose
symbol is placed at the image end by the linker. Computing them by stepping
past the fixed-size C descriptor is invalid for compiler optimization purposes;
LLVM can otherwise remove the decoder based on an out-of-bounds read. The
generator verifies the payload symbol's location along with the descriptor.
Randomized conversion prepends a 4096-byte architecture-specific decoder and
encrypts the complete original loader with a separate repeating-XOR key. These
outputs decode in place and therefore require writable executable memory. ARM64
uses barriers before entry and Windows' instruction-cache flush after bootstrap.

The loader finds ntdll through the current process's PEB and resolves its loader
APIs. Direct profiles use nine resident stubs and immutable per-service
descriptors outside all encrypted groups. Runtime export decoding, sorted `Zw*`
recovery, and a clean-image fallback discover service words without per-build
tables. AMD64 uses `syscall`, 386 selects `int 0x2e` or the WOW64 gate, and ARM64
patches individual `svc` instructions before local data-cache/barrier operations
and a mandatory direct NT instruction-cache flush. Windows ARM64 can trap EL0
`IC IVAU`, so correctness does not depend on that optional user instruction.
Descriptor bit 9 requires initial RWX and selects direct
hash names; the descriptor layout and version remain unchanged.

Direct adapters replace allocation/free, protection, instruction-cache flush,
decoy open/close, and section create/map/unmap. Decoy paths are converted with
`RtlDosPathNameToNtPathName_U` and released through the process heap. Initialization
fails closed with `BOOTSTRAP` on ambiguity and never silently invokes the hooked
NT export. `Ldr*`, unwind registration, and the two Rtl path/heap helpers remain
ordinary hookable user-mode calls. Imports use Windows' own
`LdrLoadDll`/`LdrGetProcedureAddress`, including forwarded names and ordinals. Successful initialization wipes and releases the
dependency-tracking array and AP32 plaintext staging buffer before the export.
Image views are created with `NtCreateSection`/`NtMapViewOfSection`, initially
writable and executable. Page-file-backed views are `MEM_MAPPED`; decoy views
are `MEM_IMAGE`. Native mode uses `LdrLoadDll` for normal loader registration.
Relocations and imports are applied, and section access permissions replace the
initial mapping. Optional header overwrite and metadata scrubbing occur before
final protections. Four independently gated code groups can be encrypted between
loader phases; active counts control nested use and final re-encryption.
`FlushInstructionCache` precedes execution. Requested writable and executable
sections retain both permissions. Payload and loader unwind metadata is
registered on amd64/arm64 before TLS callbacks and `DllMain` run. The selected
`void(void)` export then runs on the calling thread.

With unload support, the loader retains a context containing section metadata,
imports, image views, and both unwind tables. `churro_unload` runs process-detach
TLS and `DllMain` notifications, deletes loader/payload unwind registrations,
unloads dependencies, and unmaps the image or native module. The caller must
ensure payload threads and callbacks have stopped before invoking it. With keep-image,
manual image views or native modules remain resident for runtime threads;
dependencies, loader unwind registrations, and scratch allocations are still
released. Other native modules use Windows' normal unload semantics.

Return codes are stable:

| Code | Meaning |
| --- | --- |
| 0 | DLL initialization succeeded and the export returned |
| 1 | Invalid descriptor |
| 2 | Required OS module/API could not be resolved |
| 3 | Unsupported or malformed PE |
| 4 | Allocation failed |
| 5 | Invalid or unsupported relocation |
| 6 | Dependency or import resolution failed |
| 7 | Memory protection or instruction-cache flush failed |
| 8 | Unwind-table registration failed |
| 9 | Invalid TLS callback table |
| 10 | `DllMain` returned false |
| 11 | Export or entrypoint is outside executable sections |
| 12 | AP32 decoding or checksum failed |

Successfully initialized images, dependencies, and unwind registrations remain
resident because language runtimes can keep threads/callbacks after their
export returns. Failed loads release acquired dependencies, allocation, and
unwind registration. Without unload support there is no automatic process-detach
call.

TLS support is limited to process-attach callbacks. This loader does not
allocate compiler static TLS slots, enroll the image in Windows' loader lists,
or send thread-attach/thread-detach callbacks. Root-package validation rejects
nontrivial TLS templates, but a zero template alone cannot prove that code has
no static TLS accesses. Language fixtures therefore explicitly exercise the
documented supported build configuration. Native COFF loader unwind metadata is
registered on 64-bit targets so exceptions may cross the loader into its caller.
The public converter rejects executables, managed DLLs, hybrid ARM64 images,
and delay-import DLLs. It accepts ordinary native DLLs only.

`stage0_test.go` verifies blob layout, source provenance, and copy isolation.
When pinned Zig is available, it also compiles the exact C decoder for the host
and tests Go-compressor compatibility plus malformed streams. Native Windows
execution remains the responsibility of the repository's E2E suite.
