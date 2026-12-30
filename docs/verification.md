# Verification

Current scoped results are recorded in
[PE parser and native DLL lifecycle verification](parser-native-verification.md),
with a [machine-readable record](parser-native-verification.json). Those checks
cover parser validation and standard Windows DLL lifecycle using benign
fixtures; they do not establish completion of Phase 3 or custom-loader testing.

## Historical verification — 2026-12-24 UTC

The pre-existing records below are retained for context and were not rerun as
part of the scoped parser/native lifecycle validation. Any Phase 3 totals below
are historical claims, not results established by the current scoped run.

The baseline implementation passed **84/84 end-to-end cases** on two GOAD Windows
versions. Phase 1 subsequently passed **66/66 cases** on Server 2019: 33 amd64
and 33 WoW64/386, adding raw/AP32 randomized modes at both offsets. The same VM
also passed **16/16 Sliver loopback cases** and all four native DLL controls.
Phase 2 passed **51/51 cases** on both amd64 and WoW64/386, adding section-backed,
header-overwrite, decoy, and native-loader profiles. The same VM also passed
**28/28 Sliver loopback cases** and all four native DLL controls. Phase 3 passed
**113/113 cases** on both architectures with section encryption, native metadata
scrubbing, explicit unload, and COFF unwind checks. The expanded Sliver matrix
also passed **68/68 cases** on both architectures, including native scrub/unload
and combined encryption modes. Each row used the same final loader sources and
matching architecture artifacts; report hashes were compared with the local
binaries after execution.

| Windows host OS | Process architecture | Result |
|---|---|---|
| Server 2016 Standard Evaluation, 10.0.14393 | amd64 | 21/21 passed |
| Server 2016 Standard Evaluation, 10.0.14393 | 386 under WoW64 | 21/21 passed |
| Server 2019 Datacenter Evaluation, 10.0.17763 | amd64 | 21/21 baseline, 33/33 Phase 1, 51/51 Phase 2, 113/113 Phase 3 |
| Server 2019 Datacenter Evaluation, 10.0.17763 | 386 under WoW64 | 21/21 baseline, 33/33 Phase 1, 51/51 Phase 2, 113/113 Phase 3 |

The baseline-only [sanitized machine-readable record](verification.json) retains
every baseline case, exit status, timestamp, OS version, input/output hash, and
loader provenance. Phase 1 `coverage.json` reports are retained locally under
`build/results/windows-amd64-phase1-fixed/` and `windows-386-phase1/`; Phase 3
reports are under `build/results/windows-amd64-phase3-final5/` and
`windows-386-phase3-final5/`; Sliver reports are under
`build/results/windows-sliver-phase3-sync5-amd64/` and
`windows-sliver-phase3-sync5-386/`. Hostnames, addresses, account names, and
credentials are excluded. Original baseline
stdout/stderr and generated-file hashes are retained locally under
`build/results/final-server{2016,2019}-{386,amd64}/`.

Each of the four runs includes:

- Three language baselines through Windows `LoadLibrary`.
- Twelve successful Churro executions: C/Rust/Go × raw/AP32 × offsets 0/16.
- Three expected runtime errors: invalid configuration (1), corrupt AP32 (12),
  and rejected `DllMain` (10), each with runner exit 1 and no success marker.
- A stock Rust GNULLVM `std` baseline through `LoadLibrary`, followed by two
  required Churro rejections for unsupported static TLS.

C checks constructors, process-attach TLS callbacks, `DllMain`, relocations,
cross-thread dynamic TLS, RX/RW protections, and 64-bit unwind registration.
Go and Rust require a certificate-validated HTTPS request to `example.com`,
no redirect, and HTTP 200. Rust additionally checks thread-local isolation and
destructor execution. Its positive fixture uses the full standard library
rebuilt with dynamic TLS; it is not a stock GNULLVM `std` binary.

Fixture toolchains were Go 1.27.5, Rust 1.100.1, and Zig 0.17.1. The PowerShell
5.1 harness requires actual numeric exit statuses and exact markers; no timeout,
crash, network failure, or missing tool was converted into a pass.

Additional verification passed:

- Go unit tests on both the minimum Go 1.25.6 and Go 1.27.5, plus the race
  detector and `go vet ./...` on Go 1.27.5.
- CLI conversion, output preservation, source-overwrite protection, and failure
  cleanup tests.
- Malformed-PE tests, including all 9,216 truncations of the three synthetic
  architecture fixtures, TLS/unwind bounds, import/export tables, and overflow.
- Final parser fuzz run: 4,925,253 executions in approximately 11 seconds.
- Converter fuzzing, raw/AP32 roundtrips, ownership and concurrent conversion.
- Exact native C AP32 decoder tests, including CRC and output-bound failures.
- Independent regeneration with byte-identical loader blobs and provenance.
- C, Rust, Go, runner, and CLI cross-builds for all three Windows architectures.
- cgo-free CLI builds with Zig absent from PATH for Linux 386/amd64/arm64,
  macOS amd64/arm64, and Windows 386/amd64/arm64.

Final embedded loader SHA-256:

| Architecture | Bytes | SHA-256 |
|---|---:|---|
| 386 | 32,768 | `da730bfccb315269542c0912e7d46bb701e6064bf2e227ab5bdc012458d92325` |
| amd64 | 53,248 | `22b9467ae738be38c5a5ede68c3791f4203e6a5edab3f5191370ea3cedad7e56` |
| arm64 | 53,248 | `ddb8d0e50a22d12523d3c4a63bd190ae5ecc4e00d512a0dd09191b8c494ac292` |

The full custom-loader Phase 3 matrix has **not** been executed locally on ARM64:
no native ARM64 GOAD machine was available. Windows 10/11 and Server 2022/2025
were exercised by the separate scoped parser/native-lifecycle Actions run, not
by the full custom-loader matrix. The checked-in workflows configure those
additional targets. These coverage gaps remain distinct from successful
cross-compilation. See [README](../README.md#compatibility-and-limitations) for
the input/runtime limitations.
