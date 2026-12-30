# PE parser and native DLL lifecycle verification — 2026-12-26 UTC

The [scoped GitHub Actions run](https://github.com/sliverarmory/churro/actions/runs/51883603279) passed **11/11 jobs** at
commit [`cbceef19545a29a999db3818e4cd3bca8a4bb9ca`](https://github.com/sliverarmory/churro/commit/cbceef19545a29a999db3818e4cd3bca8a4bb9ca).
All **36/36 native lifecycle cases** passed, with zero failures, timeouts, or
unexecuted cases. This report validates the standalone parser and ordinary
Windows DLL lifecycle using benign fixtures. It does not validate Churro's
custom loader, Phase 3 features, or Sliver execution.

The [machine-readable record](parser-native-verification.json) preserves the
source hashes, toolchain and platform information, per-case numeric exit codes,
timestamps, artifact hashes, and relative log names. The subsequent verification
documentation commit does not change the tested implementation.

## Parser correction and results

Named imports now require both bytes of the hint field to be file-backed before
the following symbol name is read. The [PE format specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#hintname-table)
describes these as parts of the same hint/name entry. Previously, the parser
accepted a readable symbol whose hint lay entirely or partly in an non-file-backed RVA
gap. Six new regression cases cover both malformed layouts on 386, amd64, and
arm64. All six were accepted before the fix and rejected afterward.

Only `pe.go` and `pe_test.go` were compiled for these checks. No input PE image
was executed. Parser tests and vet passed on Linux with Go 1.25.6 and 1.27.5;
unit tests executed as both amd64 and 386 processes. The parser tests also
passed on each of the five Windows/architecture combinations below using
Go 1.25.6. Each CI invocation recorded 16 top-level test/fuzz-seed pass events;
subtest pass events are separately retained in the JSON record.

Local macOS ARM64 parser tests passed with Go 1.25.6 and 1.27.5. Local vet passed
with Go 1.25.6. A Go 1.27.5 local fuzz run passed 4,396,395 executions in
approximately 31 seconds. CI fuzzing results were:

| Go version | Observed duration | Executions | Result |
| --- | ---: | ---: | --- |
| 1.25.6 | 31 s | 2,269,805 | Passed |
| 1.27.5 | 31 s | 2,260,903 | Passed |

Fuzzing uses the existing 64 KiB input cap and checks that parsing does not mutate
its input. These finite runs are not an exhaustive proof of parser correctness.

## Native Windows runtime results

Fixtures were built with the pinned **Zig 0.17.1** for 386, amd64, and arm64.
The Windows harness verified the complete SHA-256 manifest and PE machine type
before executing each suite. Downloaded CI fixture hashes were compared with
all six runtime reports after the workflow completed.

| Windows runner | Observed OS version | Process architecture | PowerShell | Cases passed |
| --- | --- | --- | --- | ---: |
| Windows 11 ARM64 | 10.0.26200.0 | arm64 | 7.6.11 | 6/6 |
| Windows Server 2022 | 10.0.20348.0 | 386 | 7.6.11 | 6/6 |
| Windows Server 2022 | 10.0.20348.0 | amd64 | 7.6.11 | 6/6 |
| Windows Server 2022 | 10.0.20348.0 | amd64 | 5.1.20348.6016 | 6/6 |
| Windows Server 2025 | 10.0.26100.0 | 386 | 7.6.11 | 6/6 |
| Windows Server 2025 | 10.0.26100.0 | amd64 | 7.6.11 | 6/6 |

Each row ran six cases in separate native host processes:

- Dynamic process attach, exported function call, and final process detach.
- Two library references, with detach only after the last `FreeLibrary`.
- Thread attach/detach notifications for a newly created Win32 thread, joined
  before unloading.
- Sixteen successive load/export/unload cycles, each checking fresh state and
  the absence of the module after unloading.
- A benign DLL rejecting process attach: two failed loads with
  `ERROR_DLL_INIT_FAILED`, leaving no loaded module.
- Missing-export rejection with `ERROR_PROC_NOT_FOUND`, followed by a valid
  export call and normal unload.

Every case returned numeric exit code **0**, exactly one matching case and
architecture success marker, and empty stderr. The per-case timeout was
20 seconds. Timeout and preflight rejection paths are implemented but were not
separately fault-injected in this validation run. Windows 10, Server 2016/2019,
and other architecture/PowerShell combinations were not tested by this suite.
The thread-notification case does not claim to validate compiler static TLS or
arbitrary language-runtime background-thread lifetimes.

## Reproduction and retained evidence

```sh
make parser-test
make parser-fuzz PARSER_FUZZTIME=30s
make native-lifecycle-build NATIVE_ARCH=amd64
```

On a compatible Windows machine:

```powershell
./testdata/native-lifecycle/run.ps1 -BuildDirectory build/native-lifecycle/amd64 -Architecture amd64 -ResultsDirectory build/native-results/amd64
```

Repeat fixture builds with `NATIVE_ARCH=386` or `NATIVE_ARCH=arm64` when needed.
A successful cross-build alone is not a runtime result. See the
[fixture instructions](../testdata/native-lifecycle/README.md) and
[workflow](../.github/workflows/native-lifecycle.yml).

Full stdout/stderr and coverage JSON/Markdown are retained in the workflow's
`native-lifecycle-results-*` artifacts. Parser test JSON and fuzz logs are in
`parser-results-go-*`. Downloaded copies are retained locally under
`build/parser-native-validation/ci-51883603279/`; before-fix failures and local
parser logs are in `build/parser-native-validation/`. No lab connection details
or credentials are included in the committed record.
