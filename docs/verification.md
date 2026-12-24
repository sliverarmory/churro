# Verification — 2026-12-24 UTC

The baseline implementation passed **84/84 end-to-end cases** on two GOAD Windows
versions. Phase 1 subsequently passed **66/66 cases** on Server 2019: 33 amd64
and 33 WoW64/386, adding raw/AP32 randomized modes at both offsets. The same VM
also passed **16/16 Sliver loopback cases** and all four native DLL controls.
Each row used the same final loader sources and matching architecture artifacts;
report hashes were compared with the local binaries after execution.

| Windows host OS | Process architecture | Result |
|---|---|---|
| Server 2016 Standard Evaluation, 10.0.14393 | amd64 | 21/21 passed |
| Server 2016 Standard Evaluation, 10.0.14393 | 386 under WoW64 | 21/21 passed |
| Server 2019 Datacenter Evaluation, 10.0.17763 | amd64 | 21/21 baseline, 33/33 Phase 1 |
| Server 2019 Datacenter Evaluation, 10.0.17763 | 386 under WoW64 | 21/21 baseline, 33/33 Phase 1 |

The baseline-only [sanitized machine-readable record](verification.json) retains
every baseline case, exit status, timestamp, OS version, input/output hash, and
loader provenance. Phase 1 `coverage.json` reports are retained locally under
`build/results/windows-amd64-phase1-fixed/` and `windows-386-phase1/`. Hostnames,
addresses, account names, and credentials are excluded. Original baseline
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
| 386 | 10,860 | `81585e0407c04a97660cd0577baaff6a8b1700a492fccbbcfbab1fe3a258a262` |
| amd64 | 11,565 | `2c214ad8c5b90bd9be4184ed41c2b7a22a72271348bb5ffd51cbf53483a8118e` |
| arm64 | 10,097 | `d508c2559c86325f7e9ab4990bb864a2cbb72f585c3e6edd14851c1bf2e7a196` |

ARM64 has **not** been executed locally in this validation session: no native
ARM64 GOAD machine was available. Windows 10/11 and Server 2022/2025 have not
been exercised locally. The checked-in workflow configures Server 2022/2025
amd64/386 and Windows 11 ARM64 execution, but no remote Actions run was started
or claimed successful. These coverage gaps remain distinct from successful
cross-compilation. See [README](../README.md#compatibility-and-limitations) for
the input/runtime limitations.
