# Sliver end-to-end driver

This standalone driver is adapted from Malasada's Sliver tests. Build it inside
a disposable snapshot of the commit in `revision`, keeping Sliver's vendored
dependencies outside Churro's module. The source Sliver checkout is read-only.

The default matrix is mTLS and HTTP × session/beacon × seventeen profiles:
68 cases per architecture. Each transport/mode builds one native Windows DLL,
first checks it with ordinary Windows `LoadLibrary`, then raw, AP32, randomized,
header-overwrite, decoy, native-loader, section-encryption, metadata-scrubbing,
section-plus-compression/randomization, native-scrub, and explicit-unload cases
use the current Churro CLI and C runner. Fifty-two cases use direct syscalls;
raw, decoy, native, and unload explicitly select the legacy backend for sixteen
compatibility cases without changing the total. Reports record the mode per case.
Sliver's shellcode conversion and encoders are not used. `RunAtLoad` is false and
the selected export is `StartW`.

The default `-library-baseline=true` adds four ordinary DLL controls per full
matrix, separate from the 68 converted cases. Each control requires the same
strict registration and completed Ping checks, then its process is stopped
before the converted executions start. All seventeen profiles use the same DLL bytes
and cached control result. A failed control fails all seventeen converted cases
without executing them, distinguishing native DLL or upstream transport failure
from Churro conversion failure. Reports include separate control totals, hashes,
PIDs, Ping evidence, and logs. `-library-baseline=false` is an explicit diagnostic
opt-out; CI requires all four controls and all 68 converted cases.

Every case requires registration with the generated name, actual runner PID,
Windows OS, requested architecture, transport, and exact configured endpoint,
then an exact Ping nonce reply. Beacon cases must retrieve the completed task,
verify its identity and completion timestamp, and decode its response. Queued
or sent tasks do not pass. Unload profiles wait for a session export return or
queue a beacon Kill, signal a named event, confirm Kill delivery, and require one
explicit unload, a second `BAD_CONFIG` result, and final cleanup markers. Runner/server exits,
timeouts, failed cleanup, and missing cases fail the run. Later cases still run
after a case failure.

All callback URLs use `127.0.0.1`; mTLS/HTTP and the operator listener bind to
loopback. WireGuard is outside this repository's E2E scope and the daemon starts
with `--enable-wg=false`. The server and generated DLLs use the pinned upstream
sources without transport backend overrides. Host firewall settings are preserved.

Native Windows amd64 runs the amd64 and WoW64/386 cases. ARM64 requires a native
Windows ARM64 server/driver/runner; emulated amd64 execution cannot satisfy that
case. Reports include the native architecture, driver architecture, target,
Windows version, DLL/blob hashes, PID, and Ping evidence.

The driver starts a fresh daemon, operator profile, and database under a private
temporary directory. Windows Job Objects terminate the runner, server, and
compiler children. Cleanup removes credentials and payloads; reports contain
only diagnostics and coverage. The server gets an isolated `GOENV` file selecting
its bundled Zig compiler for native builds, plus a quoted 386 cross-compiler
override. No installed compiler or existing Sliver profile is changed.

Copy `*.go` and `revision` to `test/churro-e2e` in the source snapshot, then build
the package with `-mod=vendor -tags client,go_sqlite`. Package builds preserve the
platform build tags; do not pass both platform helper files as an explicit list.
Pure protocol/report tests run on the build host; Windows additionally verifies
successful process cleanup, timeout cancellation, and orphan child cleanup.

Example driver invocation on Windows, using absolute paths:

```powershell
& C:\tests\sliver-e2e.exe -server C:\tests\sliver-server.exe `
  -churro C:\tests\churro.exe -runner C:\tests\runner.exe -arch amd64 `
  -log-dir C:\tests\results -transports mtls,http -implant-modes session,beacon
```

`-transports` and `-implant-modes` support focused local diagnosis; all
seventeen runtime profiles always run. The complete matrix is required in CI.
