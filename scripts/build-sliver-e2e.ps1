#requires -Version 7.0
[CmdletBinding()]
param(
    [string]$SliverDirectory = '',
    [string]$BuildDirectory = 'build/sliver',
    [ValidateRange(1, 90)][int]$TimeoutMinutes = 45
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'Build the Sliver E2E tools on native Windows.' }
$Root = Split-Path -Parent $PSScriptRoot
$Revision = (Get-Content -LiteralPath (Join-Path $Root 'testdata/sliver/revision') -Raw).Trim()
if ($Revision -cnotmatch '^[0-9a-f]{40}$') { throw 'Sliver revision must be an exact lowercase Git commit.' }
$ExpectedGo = '1.27.5'
$ExpectedZig = (Get-Content -LiteralPath (Join-Path $Root '.zig-version') -Raw).Trim()
$NativeArchitecture = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
    'X64' { 'amd64' }
    'Arm64' { 'arm64' }
    default { throw 'Sliver requires a native amd64 or arm64 Windows host; 386 payloads use the amd64 host.' }
}
New-Item -ItemType Directory -Path $BuildDirectory -Force | Out-Null
$BuildDirectory = (Resolve-Path -LiteralPath $BuildDirectory).Path
$LogDirectory = Join-Path $BuildDirectory 'build-logs'
New-Item -ItemType Directory -Path $LogDirectory -Force | Out-Null
$Work = Join-Path $BuildDirectory ('.source-' + [Guid]::NewGuid().ToString('N'))
$Snapshot = Join-Path $Work 'sliver'
New-Item -ItemType Directory -Path $Snapshot -Force | Out-Null
$Deadline = [DateTime]::UtcNow.AddMinutes($TimeoutMinutes)
$Server = Join-Path $BuildDirectory 'sliver-server.exe'
$Driver = Join-Path $BuildDirectory 'sliver-e2e.exe'
$BuildInfoPath = Join-Path $BuildDirectory 'build-info.json'
foreach ($OldOutput in @($Server, $Driver, $BuildInfoPath)) {
    if (Test-Path -LiteralPath $OldOutput) { Remove-Item -LiteralPath $OldOutput -Force }
}
$EnvironmentNames = @('CGO_ENABLED', 'GOOS', 'GOARCH', 'GOTOOLCHAIN', 'GOENV', 'GOFLAGS', 'GOWORK', 'TEMP', 'TMP')
$SavedEnvironment = @{}
foreach ($Name in $EnvironmentNames) { $SavedEnvironment[$Name] = [Environment]::GetEnvironmentVariable($Name, 'Process') }

function Invoke-BuildCommand([string]$Name, [string]$Executable, [string[]]$Arguments, [string]$Directory) {
    if ([DateTime]::UtcNow -ge $Deadline) { throw "Build deadline exceeded before $Name" }
    Write-Host "Sliver build: $Name"
    $Start = [Diagnostics.ProcessStartInfo]::new()
    $Start.FileName = $Executable
    $Start.WorkingDirectory = $Directory
    $Start.UseShellExecute = $false
    $Start.CreateNoWindow = $true
    $Start.RedirectStandardOutput = $true
    $Start.RedirectStandardError = $true
    foreach ($Argument in $Arguments) { $Start.ArgumentList.Add($Argument) }
    $Process = [Diagnostics.Process]::new()
    $Process.StartInfo = $Start
    $Started = $false
    $Stdout = $null
    $Stderr = $null
    try {
        $Started = $Process.Start()
        if (-not $Started) { throw "Could not start $Name" }
        $Stdout = $Process.StandardOutput.ReadToEndAsync()
        $Stderr = $Process.StandardError.ReadToEndAsync()
        $NextProgress = [DateTime]::UtcNow.AddMinutes(1)
        while (-not $Process.WaitForExit(1000)) {
            if ([DateTime]::UtcNow -ge $Deadline) {
                $Process.Kill($true)
                if (-not $Process.WaitForExit(10000)) { throw "Could not stop timed-out $Name" }
                throw "Build exceeded $TimeoutMinutes minutes during $Name"
            }
            if ([DateTime]::UtcNow -ge $NextProgress) {
                Write-Host "Sliver build: $Name is still running"
                $NextProgress = [DateTime]::UtcNow.AddMinutes(1)
            }
        }
        if ($Process.ExitCode -ne 0) { throw "$Name exited with code $($Process.ExitCode)" }
    } finally {
        if ($Started -and -not $Process.HasExited) {
            $Process.Kill($true)
            $null = $Process.WaitForExit(10000)
        }
        if ($null -ne $Stdout -and $Process.HasExited) {
            $Output = $Stdout.GetAwaiter().GetResult()
            $Errors = $Stderr.GetAwaiter().GetResult()
            [IO.File]::WriteAllText((Join-Path $LogDirectory "$Name.stdout.log"), $Output)
            [IO.File]::WriteAllText((Join-Path $LogDirectory "$Name.stderr.log"), $Errors)
            if ($Output) { Write-Host $Output.TrimEnd() }
            if ($Errors) { Write-Host $Errors.TrimEnd() }
        }
        $Process.Dispose()
    }
}

function Set-ServerFixture([string]$SnapshotDirectory, [string]$ManifestPath, [string]$PinnedRevision) {
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    if ($Manifest.schema_version -ne 1 -or $Manifest.sliver_revision -cne $PinnedRevision -or
        $Manifest.scope -cne 'server-only' -or [string]::IsNullOrWhiteSpace($Manifest.reason) -or @($Manifest.patches).Count -ne 1) {
        throw 'Invalid server fixture manifest: expected one server-only override for the pinned Sliver revision.'
    }
    $Patch = $Manifest.patches[0]
    # This allowlist deliberately prevents fixture metadata from selecting
    # implant, client, or vendored sources, or broadening the replacement.
    if ($Patch.path -cne 'server/c2/wireguard_bind_default.go' -or
        $Patch.original_sha256 -cne '0391d1f1f989cfbd789326d062f480ea39141f47d8b77eaff5afcc77997650af' -or
        $Patch.patched_sha256 -cne '4757465f86661f64c8e6b9f2a41518bd35eb9c4e53a7e154c5e4b8ee5f500a97' -or
        $Patch.replace_from -cne 'return conn.NewDefaultBind()' -or $Patch.replace_to -cne 'return conn.NewStdNetBind()') {
        throw 'Server fixture manifest does not match the exact allowed StdNetBind override.'
    }
    $File = Join-Path $SnapshotDirectory $Patch.path
    $OriginalHash = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($OriginalHash -cne $Patch.original_sha256) { throw "Server fixture original source checksum mismatch: got $OriginalHash, expected $($Patch.original_sha256)." }
    $UTF8 = [Text.UTF8Encoding]::new($false, $true)
    $Content = [IO.File]::ReadAllText($File, $UTF8)
    $Position = $Content.IndexOf($Patch.replace_from, [StringComparison]::Ordinal)
    if ($Position -lt 0 -or $Content.IndexOf($Patch.replace_from, $Position + $Patch.replace_from.Length, [StringComparison]::Ordinal) -ge 0) {
        throw 'Server fixture replacement must occur exactly once.'
    }
    [IO.File]::WriteAllText($File, $Content.Replace($Patch.replace_from, $Patch.replace_to), $UTF8)
    $PatchedHash = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($PatchedHash -cne $Patch.patched_sha256) { throw 'Server fixture patched source checksum mismatch.' }
    Write-Host 'Applied the declared server-only StdNetBind fixture override in the disposable source snapshot.'
    return [ordered]@{
        manifest_path = 'testdata/sliver/server-fixture.json'
        manifest_sha256 = (Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
        manifest = $Manifest
        files = @([ordered]@{ path = $Patch.path; original_sha256 = $OriginalHash; patched_sha256 = $PatchedHash })
    }
}

try {
    $env:CGO_ENABLED = '0'
    $env:GOOS = 'windows'
    $env:GOARCH = $NativeArchitecture
    $env:GOTOOLCHAIN = 'local'
    $env:GOENV = 'off'
    $env:GOFLAGS = ''
    $env:GOWORK = 'off'
    $Temporary = Join-Path $Work 'tmp'
    New-Item -ItemType Directory -Path $Temporary | Out-Null
    $env:TEMP = $Temporary
    $env:TMP = $Temporary
    # Hosted runners can have several versions of a tool on PATH. Resolve the
    # first executable, as normal command invocation does, rather than passing
    # an array of paths to ProcessStartInfo or the call operator.
    $Go = (Get-Command go -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $Git = (Get-Command git -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $Tar = (Get-Command tar -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $GoInformation = @(& $Go env GOVERSION GOHOSTOS GOHOSTARCH)
    if ($LASTEXITCODE -ne 0 -or $GoInformation.Count -ne 3) { throw 'Could not read the Go toolchain identity.' }
    if ($GoInformation[0] -cne "go$ExpectedGo" -or $GoInformation[1] -cne 'windows' -or $GoInformation[2] -cne $NativeArchitecture) {
        throw "Native Windows/$NativeArchitecture Go $ExpectedGo is required (found $($GoInformation -join ' '))."
    }
    if ($SliverDirectory) {
        $Source = (Resolve-Path -LiteralPath $SliverDirectory).Path
    } else {
        $Source = Join-Path $Work 'checkout'
        New-Item -ItemType Directory -Path $Source | Out-Null
        Invoke-BuildCommand 'git-init' $Git @('init', '--quiet', $Source) $Work
        Invoke-BuildCommand 'git-fetch' $Git @('-C', $Source, 'fetch', '--quiet', '--depth=1', 'https://github.com/BishopFox/sliver.git', $Revision) $Work
    }
    $ResolvedRevision = & $Git -C $Source rev-parse --verify "$Revision`^{commit}"
    if ($LASTEXITCODE -ne 0 -or $ResolvedRevision -cne $Revision) { throw 'The Sliver source does not contain the pinned commit.' }
    # Archive the committed tree only: dirty files and generated local assets in
    # a supplied checkout are never read, copied, or changed. Git archive applies
    # core.autocrlf, so pin LF without changing the source checkout's Git config.
    $Archive = Join-Path $Work 'source.tar'
    Invoke-BuildCommand 'git-archive' $Git @('-C', $Source, '-c', 'core.autocrlf=false', '-c', 'core.eol=lf', 'archive', '--format=tar', '--output', $Archive, $Revision) $Work
    Invoke-BuildCommand 'extract-source' $Tar @('-xf', $Archive, '-C', $Snapshot) $Work
    Remove-Item -LiteralPath $Archive -Force
    $Constants = Get-Content -LiteralPath (Join-Path $Snapshot 'util/assets/constants.go') -Raw
    foreach ($Pin in @{ goVersion = $ExpectedGo; zigVersion = $ExpectedZig }.GetEnumerator()) {
        if ($Constants -notmatch ('(?m)^\s*' + $Pin.Key + '\s*=\s*"' + [regex]::Escape($Pin.Value) + '"\s*$')) {
            throw "Pinned Sliver $($Pin.Key) does not match $($Pin.Value)."
        }
    }
    $ServerFixture = Set-ServerFixture $Snapshot (Join-Path $Root 'testdata/sliver/server-fixture.json') $Revision
    $DriverSource = Join-Path $Snapshot 'test/churro-e2e'
    New-Item -ItemType Directory -Path $DriverSource | Out-Null
    $SourceHashes = [ordered]@{}
    foreach ($SourceFile in Get-ChildItem -LiteralPath (Join-Path $Root 'testdata/sliver') -File | Where-Object { $_.Extension -eq '.go' -or $_.Name -eq 'revision' } | Sort-Object Name) {
        Copy-Item -LiteralPath $SourceFile.FullName -Destination $DriverSource
        $SourceHashes[$SourceFile.Name] = (Get-FileHash -LiteralPath $SourceFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    # Upstream's generator creates all public host bundles, including the native
    # Windows Go/Zig/Garble assets embedded into this server. No runtime roots,
    # operator profiles, generated implants, or database are cached.
    Invoke-BuildCommand 'compiler-assets' $Go @('run', '-buildvcs=false', '-mod=vendor', './util/cmd/assets', '--no-colors') $Snapshot
    Invoke-BuildCommand 'driver-tests' $Go @('test', '-buildvcs=false', '-mod=vendor', '-count=1', '-timeout=5m', '-tags', 'client,go_sqlite', './test/churro-e2e') $Snapshot
    Invoke-BuildCommand 'server-build' $Go @('build', '-buildvcs=false', '-mod=vendor', '-trimpath', '-tags', 'go_sqlite,server', '-o', $Server, './server') $Snapshot
    Invoke-BuildCommand 'driver-build' $Go @('build', '-buildvcs=false', '-mod=vendor', '-trimpath', '-tags', 'client,go_sqlite', '-o', $Driver, './test/churro-e2e') $Snapshot
    $BinaryHashes = [ordered]@{}
    foreach ($File in @($Server, $Driver)) {
        if ((Get-Item -LiteralPath $File).Length -eq 0) { throw "Empty output: $File" }
        $BinaryHashes[[IO.Path]::GetFileName($File)] = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $Info = [ordered]@{
        schema_version = 1
        sliver_revision = $Revision
        host_arch = $NativeArchitecture
        go_version = $ExpectedGo
        zig_version = $ExpectedZig
        server_fixture = $ServerFixture
        driver_sources = $SourceHashes
        binaries = $BinaryHashes
    }
    $Info | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $BuildInfoPath -Encoding utf8
    Write-Host "Built pinned Sliver server and E2E driver for native Windows/$NativeArchitecture."
} finally {
    foreach ($Name in $EnvironmentNames) { [Environment]::SetEnvironmentVariable($Name, $SavedEnvironment[$Name], 'Process') }
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction Stop
}
