# Verification — 2026-12-24 UTC

The final implementation passed **84/84 end-to-end cases** on two GOAD Windows
versions. Each row used the same final loader sources and matching architecture
artifacts; report hashes were compared with the local binaries after execution.

| Windows host OS | Process architecture | Result |
|---|---|---|
| Server 2016 Standard Evaluation, 10.0.14393 | amd64 | 21/21 passed |
| Server 2016 Standard Evaluation, 10.0.14393 | 386 under WoW64 | 21/21 passed |
| Server 2019 Datacenter Evaluation, 10.0.17763 | amd64 | 21/21 passed |
| Server 2019 Datacenter Evaluation, 10.0.17763 | 386 under WoW64 | 21/21 passed |

The [sanitized machine-readable record](verification.json) retains every case,
exit status, timestamp, OS version, input/output hash, and loader provenance.
Hostnames, addresses, account names, and credentials are excluded. Original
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
| 386 | 6,496 | `d63d827be76d3d4c9ec39caaad55eb1b188295fc6a67b84e993e923c7dfec9fc` |
| amd64 | 7,433 | `aae7f561272c23f3608512152bbefd76609133b642cfe6151f6ef3cc5121ae0e` |
| arm64 | 7,099 | `92b52f31ab39c9f9eec734c45df567c4abd15b78887ef0e767b60485a3448222` |

ARM64 has **not** been executed on Windows in this validation session: no native
ARM64 GOAD machine was available. Windows 10/11 and Server 2022/2025 have not
been exercised locally. The checked-in workflow configures Server 2022/2025
amd64/386 and Windows 11 ARM64 execution, but no remote Actions run was started
or claimed successful. These coverage gaps remain distinct from successful
cross-compilation. See [README](../README.md#compatibility-and-limitations) for
the input/runtime limitations.
