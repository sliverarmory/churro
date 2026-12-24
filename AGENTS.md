# Churro

Churro converts native Windows DLLs to PIC buffers, following Malasada and
Beignet. This is a fresh DLL-only implementation; do not restore the older
Fritter-based generator or its unrelated options from history.

- `make build` / `make test`: Go only, with `CGO_ENABLED=0`.
- `make generate`: regenerate all three embedded loaders using exactly the Zig
  version in `.zig-version`. Commit generated blobs with loader source changes.
- `make e2e-build E2E_ARCH=amd64`: cross-build real language libraries and runner.
- Execute `testdata/e2e/run.ps1` on a compatible Windows machine. A cross-build
  is not runtime validation. Preserve failing cases, timeouts, exit codes, and
  logs; do not turn missing coverage into success.

`churro.go` is the public Go API; `pe.go` validates DLLs; `cli/` is the thin CLI.
`internal/stage0/` contains the freestanding native loader, generator, and
checked-in blobs. The CLI never needs Zig or cgo at runtime/build time.

Supported target machines: 386, amd64, arm64. Entry export defaults to `StartW`
and is a C `void(void)` function (cdecl on x86). Raw and AP32 are supported.
Keep supported and tested Windows versions distinct. TLS process-attach
callbacks are supported; native static TLS and automatic thread notifications
are not. Successful mappings remain resident for Go/Rust background threads.

Use up to 8 subagents as needed. Do not modify sibling projects or existing lab
artifacts. Lab credentials and identifying connection details must not enter
committed test reports, scripts, or documentation.
