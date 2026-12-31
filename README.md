# Churro

Churro converts a native Windows DLL into a position-independent buffer. It is
a Go library and CLI, following [Malasada](https://github.com/sliverarmory/malasada)
and [Beignet](https://github.com/sliverarmory/beignet). The converter runs on
Linux, macOS, and Windows; generated buffers execute only in a Windows process
of the DLL's architecture.

The implementation targets **386, amd64, and arm64**. The native loader maps the
DLL in the calling process, applies relocations, resolves imports through the
Windows loader, sets section protections, registers 64-bit unwind information,
runs process-attach TLS callbacks and `DllMain`, and calls an exported function.
The default export is `StartW`. Optional compression uses aPLib's AP32 format.

## Build and use

Normal builds require **Go 1.25.6 or newer**. The CLI and library have no cgo
dependency and embed the three checked-in native loaders.

```sh
make build
make test
./churro --out example.bin example.dll
./churro --compress --entry Hello --out example.aplib.bin example.dll
./churro --seed 42 --compress --out example.random.bin example.dll
```

`--call-export` aliases `--entry`; `--compression` aliases `--compress`.
Randomization, header overwriting, section encryption, metadata scrubbing,
unload support, image retention, and direct NT syscalls are enabled by default.
Disable them with `--disable-randomize`, `--disable-header-overwrite`,
`--disable-section-encrypt`, `--disable-scrub-metadata`,
`--disable-unload-support`, `--disable-keep-image`, and
`--disable-direct-syscalls`, respectively. Compression remains opt-in.
`Options{}` retains the legacy ntdll/kernel32 backend; Go callers opt into direct
mode with `DirectSyscalls: true`.
On Windows the CLI is `churro.exe`.
Without `--out`, the output is `<input>.bin`. Conversion errors leave an existing
output untouched, and the CLI refuses to overwrite the source DLL.

```go
import "github.com/sliverarmory/churro"

blob, err := churro.DLLToShellcode(dllBytes, churro.Options{
    Entry:    "StartW", // optional
    Compress:  true,    // false by default
    Randomize: true,    // encrypt and vary the loader/payload
    Seed:      42,      // optional reproducible randomness
})
```

The exported DLL function must be a C `void(void)` function, using **cdecl on
386**. It receives no arguments. The generated buffer's entry is a Windows C
`uint32_t(void)` function: zero means initialization succeeded and the export
returned. Other values are listed below. Copy the complete buffer into a
readable executable allocation, flush the instruction cache, and call its
beginning. ARM64 requires instruction alignment (4 bytes); the buffer need not
be page-aligned. The included runner allocates RW memory and changes it to RX
before calling it. By default, randomization encrypts the payload and original
loader, patches keyed bootstrap hashes, and prepends a polymorphic 4096-byte
decoder.
Randomized buffers decode in place and require RWX (`runner --rwx`). A nonzero
`--seed` is reproducible; without it, randomization uses `crypto/rand`. External
shellcode encoders can replace the static encryption layer when they encode the
complete output.

By default, successful DLL mappings, import references, and unwind tables remain
resident until process exit. This is necessary for runtimes and callbacks that
outlive the export. Without unload support, the original buffer can be released
after the entry returns. With unload support, retain it until `churro_unload`
returns. Successful initialization wipes and releases the AP32 staging copy
before calling the export; the module-tracking array is also released unless
explicit unload needs it.

By default the final image uses a page-file-backed section (`MEM_MAPPED`).
`--decoy-path` instead uses a native PE file for a `SEC_IMAGE` mapping
(`MEM_IMAGE`), with optional decoy-header substitution. The decoy's mapped image
must be at least the payload's `SizeOfImage`. `--native-path` loads the actual DLL
through Windows' native loader, providing normal PEB registration, TLS,
`DllMain`, and loader-managed unwind behavior; it requires the DLL file at that
runtime path. The two path options are mutually exclusive.

Direct mode discovers service numbers from the process-architecture ntdll at
runtime and uses per-service native stubs for allocation, free, protection,
cache flushing, file open/close, and section create/map/unmap. Hooked or
unrecognized stubs use bounded RVA-order recovery and, when necessary, a fresh
`SEC_IMAGE` ntdll view. Ambiguity fails with `BOOTSTRAP`; direct mode never
silently falls back to the hooked service export. It bypasses hooks on those NT
services, not the remaining `Ldr*`/`Rtl*` helpers, payload dependencies, ETW, or
kernel callbacks. Use `--disable-direct-syscalls` for explicit compatibility
mode.

Header overwriting zeroes mapped headers or replaces them with saved decoy
headers. Use `--disable-header-overwrite` for payloads that inspect their own
headers.
Plain executions finish with loader RX plus payload R pages; randomized
executions begin with RWX for in-place decoding and transition to the same RX/R
layout. Section-encrypted and direct-syscall loaders also begin with RWX because
bootstrap must decrypt code or publish resident descriptors and ARM64 stubs
before resolving the protection APIs.

Section encryption encrypts four loader code groups between bootstrap, payload
decode, AP32 decompression, and mapping phases. Metadata scrubbing erases the
processed relocation directory and obsolete import lookup arrays while retaining
the live IAT. Unload support retains an explicit unload context at the RVA in
descriptor offset 28, adding the 4096-byte decoder prefix for randomized
buffers. Call that `uint32_t(void)` entry only after payload threads and callbacks
have stopped; it runs detach notifications, removes unwind registrations,
unloads imports, and unmaps manual images or unloads the native module. Unload is
one-shot; a second call returns `BAD_CONFIG` (1). It is not an automatic
guarantee for Go/Rust background threads. Image retention requires unload support
and retains the manual image or native module for runtime threads while releasing
dependencies, loader unwind registrations, and scratch allocations. Use the
corresponding `--disable-*` flags to opt out of these defaults.

## Compatibility and limitations

The intended OS baseline is Windows 10/11 and Windows Server 2016 or newer.
This is not a claim that every version has been executed. See
[the verification record](docs/verification.md) for actual results.

- Input must be a native PE DLL with base relocations, a directly exported
  function, and section alignment of at least 4096 bytes. Input files are
  limited to 256 MiB and mapped images to 512 MiB.
- EXEs, .NET assemblies, scripts, ARM64EC/ARM64X images, forwarded entry exports,
  and delay-load imports are rejected. Imported functions may use names,
  ordinals, forwarders, and API sets; Windows resolves these normally.
- Dependencies must already be installed and loadable by Windows. The converter
  embeds only the input DLL, not its dependencies.
- TLS **process-attach callbacks** and dynamic TLS are supported. Native static
  TLS storage and automatic DLL thread attach/detach notifications are not.
  The converter rejects nonzero static TLS templates, templates larger than
  16 bytes, and zero-fill storage. Small all-zero CRT boundary markers are
  allowed; this check cannot prove that an arbitrary DLL never uses static TLS.
  Payloads requiring static TLS remain unsupported even if they pass validation.
- In particular, **stock Rust Windows GNULLVM `std` DLLs use unsupported static TLS**.
  The positive Rust fixture rebuilds the full standard library with Rust's
  dynamic TLS backend (`has-thread-local=false`), and tests thread-local
  isolation and destructors. This requires the pinned Rust compiler and
  `rust-src`, plus unstable Cargo build-std/custom-target support during fixture
  compilation. It does not replace `std` with a `no_std` sample. The ordinary
  stock GNULLVM `std` build is separately tested through `LoadLibrary`, then required to
  fail Churro conversion in both compression modes.
  This limitation is about the TLS model, not the source language; other Rust
  targets may already use dynamic TLS.
- Section-backed mappings are not registered as ordinary Windows loader modules.
  Self-discovery through module lists, resources located by module name,
  loader notifications, and unloading through `FreeLibrary` are unsupported
  unless `--native-path` is used.
- 64-bit payload and loader unwind tables are registered, so exceptions can
  unwind through the freestanding loader into the calling host. On 386, no
  custom exception/SafeSEH registration is provided.
- Section protections follow the DLL's flags. An input section marked writable
  and executable remains RWX; Churro does not rewrite code/data sections.

Windows distinguishes static PE TLS from the dynamic TLS API. The former
requires loader-managed per-thread storage. See Microsoft's
[PE format specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
and [dynamic TLS documentation](https://learn.microsoft.com/en-us/windows/win32/procthread/thread-local-storage).
Dynamic 64-bit unwind registration follows
[`RtlAddFunctionTable`](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtladdfunctiontable).

## Regenerate the loaders

Only regeneration and fixture compilation require **Zig 0.17.1**, pinned in
[.zig-version](.zig-version). The installer checks the official archive checksum.

```sh
bash scripts/install-zig.sh /tmp/churro-zig
export PATH="/tmp/churro-zig:$PATH"
make generate
```

The generator compiles freestanding C with explicit Windows calling conventions
into position-independent ELF objects, then extracts the linked code and data.
It checks object relocation types, undefined symbols, final section placement,
entry offset, and the trailing configuration header. No ELF loader executes on
Windows. The resulting buffers contain only native instructions and data.

All three architectures must compile and validate before checked-in outputs are
replaced. `internal/stage0/provenance.json` records compiler, source and blob
hashes; `SHA256SUMS` verifies the generated bytes. Commit these alongside source
changes. No assembler, native compiler, or executable sidecar is needed by Go
consumers.

## End-to-end tests

On Linux/macOS, install the pinned Zig, Go (CI uses 1.27.5), and Rust 1.100.1
with `rust-src` and the Windows GNULLVM targets:

```sh
rustup toolchain install 1.100.1 --profile minimal --component rust-src
rustup target add --toolchain 1.100.1 \
  i686-pc-windows-gnullvm x86_64-pc-windows-gnullvm aarch64-pc-windows-gnullvm
export RUSTUP_TOOLCHAIN=1.100.1
bash scripts/build-e2e.sh amd64 build/e2e/amd64
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -o build/e2e/amd64/churro.exe ./cli
```

Repeat with `386` or `arm64`. Copy that artifact directory to a compatible
Windows machine and run the PowerShell 5.1+ harness:

```powershell
./testdata/e2e/run.ps1 -BuildDirectory build/e2e/amd64 -Architecture amd64
```

Or use an existing Windows SSH host alias from the build machine:

```sh
python3 scripts/test-ssh.py --host YOUR_WINDOWS_ALIAS --arch amd64 \
  --build-dir build/e2e/amd64 --results build/results/windows-amd64
```

The SSH helper creates a unique directory under the guest's TEMP, uses existing
authentication, and installs no software. It retrieves reports and logs and
leaves its isolated remote directory available for diagnosis.

Each architecture executes C, Go `c-shared`, and Rust `cdylib` fixtures through
both ordinary `LoadLibrary` baselines and the actual Churro CLI/runner. Raw and
AP32 modes, each with and without randomization, run at offsets 0 and 16 to check
position independence and in-place decoding. C verifies
constructors, TLS callbacks, `DllMain`, relocations, dynamic TLS across threads,
page protections, and 64-bit unwind registration. Rust and Go create threads or
goroutines and fetch `https://example.com/`, requiring certificate validation,
no redirect, and HTTP 200. Network failures remain test failures.

Every positive execution requires zero exit status, an exact language marker,
and the runner's return marker. Stock GNULLVM Rust adds a successful baseline and two
explicit conversion rejections. Runtime failure cases check a rejected
`DllMain`, a corrupt AP32 stream, and an invalid configuration, requiring the
exact loader error and no success marker. The harness continues after failures, enforces
timeouts, and emits per-case logs, JSON/Markdown coverage, OS/toolchain metadata,
and binary hashes. It never treats a timeout or a missing tool as a pass.

The [CI workflow](.github/workflows/e2e.yml) generates one verified loader
artifact, uses it for every CLI build and language test, and requires the entire
matrix. It configures Server 2022/2025 amd64 and WoW64 386 jobs plus native
Windows 11 ARM64. Configuring this workflow is separate from observing a passing
GitHub Actions run.

### Sliver loopback tests

The [Sliver workflow](.github/workflows/sliver-e2e.yml) runs the same five
Windows/architecture combinations. Each job executes **68 cases**: mTLS and
HTTP, each in session and beacon mode, with raw/AP32, randomized, header-overwrite,
decoy, native-loader, section-encryption, metadata-scrubbing, and unload profiles.
Four additional ordinary `LoadLibrary` controls run each generated DLL before
conversion, using the same registration and Ping requirements. Controls and
converted cases are reported separately, and both must pass.
The ARM64 server, driver, and payload runner execute natively on Windows ARM64;
386 payloads execute in a 386 runner under WoW64.

The harness builds the Sliver revision in
[`testdata/sliver/revision`](testdata/sliver/revision) using its vendored
dependencies. Sliver generates native DLLs, which the **current Churro CLI**
converts. Sliver's bundled shellcode converter is not used.

WireGuard is outside this repository's E2E test scope. The server and generated
DLLs use the pinned upstream sources without transport overrides.

All callbacks and operator, mTLS, and HTTP listeners use loopback addresses.
Every case must register with the expected name, PID, OS, architecture,
transport, and endpoint, then return the exact Ping nonce. Beacon cases require
a completed task and decoded response; merely queuing a task does not pass.

On Windows with PowerShell 7 and a checkout containing that pinned Sliver
revision, use the matching `windows-ARCH` CI artifact as the fixture directory.
For the locally built fixtures above, first record the two executable hashes:

```powershell
'churro.exe', 'runner.exe' | ForEach-Object {
    '{0}  {1}' -f (Get-FileHash "build/e2e/amd64/$_" -Algorithm SHA256).Hash.ToLowerInvariant(), $_
} | Set-Content build/e2e/amd64/SHA256SUMS
./scripts/build-sliver-e2e.ps1 -SliverDirectory C:/src/sliver -BuildDirectory build/sliver
./scripts/test-sliver-e2e.ps1 -BuildDirectory build/sliver -FixtureDirectory build/e2e/amd64 -Architecture amd64 -ResultsDirectory build/sliver-results
```

Build the server and driver on the native host architecture with Go 1.27.5.
Compiler assets are pinned by Sliver, including Zig 0.17.1. Generated DLLs,
buffers, credentials, and the test database live in temporary test state;
published artifacts contain coverage, hashes, toolchain metadata, and diagnostic
logs. Timeouts, crashes, missing responses, and unexecuted cases fail the job.
The main CI gate requires every language and Sliver job to succeed.

## Loader status codes

| Code | Meaning |
|---|---|
| 0 | Export returned successfully |
| 1 | Invalid buffer configuration |
| 2 | Windows API bootstrap failed |
| 3 | Invalid PE image |
| 4 | Memory allocation failed |
| 5 | Invalid or unsupported relocation |
| 6 | Dependency/import resolution failed |
| 7 | Page protection or instruction-cache flush failed |
| 8 | Unwind registration failed |
| 9 | Invalid TLS callback metadata |
| 10 | `DllMain` rejected process attach |
| 11 | Invalid export/entry address |
| 12 | Invalid or corrupt AP32 stream |

The output is executable code, not a sandbox for untrusted DLLs. The calling
process must trust the library it executes.
