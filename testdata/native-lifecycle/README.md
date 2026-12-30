# Standard Windows DLL lifecycle fixtures

This suite uses only Windows' normal `LoadLibraryW`, `GetProcAddress`, and
`FreeLibrary` APIs with a small native C DLL. It does not invoke the Churro
converter, embedded loader, or Sliver. The fixtures perform no network activity.

Each architecture runs six cases in separate host processes:

1. Dynamic process attach, exported function execution, and final process detach.
2. Two loads of the same module, no detach after the first `FreeLibrary`, and
   detach only when the final reference is released.
3. One newly created Win32 thread receives thread attach/detach notifications.
4. Sixteen independent load/export/unload cycles, with fresh attach state and
   no module remaining loaded after each cycle.
5. A DLL rejecting process attach fails with `ERROR_DLL_INIT_FAILED` and leaves
   no loaded module, including on a second attempt.
6. A missing export returns `ERROR_PROC_NOT_FOUND` while valid exports still work.

The DLL records lifecycle events in host-owned memory installed by an export.
`DllMain` only updates counters; it does not allocate, log, wait, or invoke loader
functions. The observer survives `FreeLibrary`, allowing detach to be checked
without executing a function from an unloaded module. The test joins its worker
thread before unloading. These checks follow Microsoft's documentation for
[DllMain](https://learn.microsoft.com/en-us/windows/win32/dlls/dllmain),
[LoadLibraryW](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryw),
and [FreeLibrary](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-freelibrary).

Cross-build with the exact Zig version in the repository's `.zig-version`:

```sh
bash testdata/native-lifecycle/build.sh amd64 build/native-lifecycle/amd64
```

Repeat with `386` or `arm64` as needed. The output includes the executable,
success/rejection DLLs, toolchain description, and `SHA256SUMS`. Cross-building
does not establish runtime success.

On compatible Windows, using PowerShell 5.1 or newer:

```powershell
./testdata/native-lifecycle/run.ps1 -BuildDirectory build/native-lifecycle/amd64 -Architecture amd64 -ResultsDirectory build/native-results/amd64
```

The harness verifies the complete checksum manifest and PE machine type before
execution. Every case
must return a numeric exit code of zero and exactly one matching architecture
and case success marker. Timeouts, crashes, unexpected stderr, missing files,
and unexecuted cases fail the suite. It retains per-case stdout/stderr, timestamps,
exit codes, timeout flags, and JSON/Markdown coverage. The default per-case timeout
is 20 seconds and can be set with `-TimeoutSeconds`. Use a fresh results directory
for each run so previous failures and logs are preserved.
