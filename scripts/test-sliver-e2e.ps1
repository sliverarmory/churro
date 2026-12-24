#requires -Version 7.0
[CmdletBinding()]
param(
    [string]$BuildDirectory = 'build/sliver',
    [string]$FixtureDirectory = 'build/e2e',
    [Parameter(Mandatory = $true)][ValidateSet('386', 'amd64', 'arm64')][string]$Architecture,
    [string]$ResultsDirectory = 'build/sliver-results',
    [ValidateRange(1, 90)][int]$TimeoutMinutes = 60
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'Execute Sliver E2E on native Windows.' }
$Root = Split-Path -Parent $PSScriptRoot
$Revision = (Get-Content -LiteralPath (Join-Path $Root 'testdata/sliver/revision') -Raw).Trim()
$BuildDirectory = (Resolve-Path -LiteralPath $BuildDirectory).Path
$FixtureDirectory = (Resolve-Path -LiteralPath $FixtureDirectory).Path
$NativeArchitecture = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
    'X64' { 'amd64' }
    'Arm64' { 'arm64' }
    default { throw 'Sliver E2E requires a native amd64 or arm64 Windows host.' }
}
if (($Architecture -eq 'arm64' -and $NativeArchitecture -ne 'arm64') -or
    ($Architecture -ne 'arm64' -and $NativeArchitecture -ne 'amd64')) {
    throw 'ARM64 cases require native ARM64 Windows; 386 and amd64 cases require native amd64 Windows.'
}
$Info = Get-Content -LiteralPath (Join-Path $BuildDirectory 'build-info.json') -Raw | ConvertFrom-Json
if ($Info.schema_version -ne 1 -or $Info.sliver_revision -cne $Revision -or $Info.host_arch -cne $NativeArchitecture) {
    throw 'Build provenance does not match the pinned Sliver revision and native Windows architecture.'
}
$ExpectedZig = (Get-Content -LiteralPath (Join-Path $Root '.zig-version') -Raw).Trim()
if ($Info.go_version -cne '1.27.5' -or $Info.zig_version -cne $ExpectedZig) { throw 'Build toolchain pins do not match this checkout.' }

function Assert-ServerFixtureProvenance($BuildInfo, [string]$ManifestPath, [string]$PinnedRevision) {
    $Manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    $Fixture = $BuildInfo.server_fixture
    $Hash = (Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Fixture.manifest_path -cne 'testdata/sliver/server-fixture.json' -or $Fixture.manifest_sha256 -cne $Hash) {
        throw 'Server fixture manifest changed since build.'
    }
    if ($Manifest.schema_version -ne 1 -or $Manifest.sliver_revision -cne $PinnedRevision -or
        $Manifest.scope -cne 'server-only' -or [string]::IsNullOrWhiteSpace($Manifest.reason) -or
        @($Manifest.patches).Count -ne 1 -or @($Fixture.files).Count -ne 1) {
        throw 'Server fixture inventory does not match the pinned server-only override.'
    }
    if (($Fixture.manifest | ConvertTo-Json -Depth 6 -Compress) -cne ($Manifest | ConvertTo-Json -Depth 6 -Compress)) {
        throw 'Recorded server fixture manifest does not match this checkout.'
    }
    $Patch = $Manifest.patches[0]
    $File = $Fixture.files[0]
    if ($Patch.path -cne 'server/c2/wireguard_bind_default.go' -or
        $Patch.original_sha256 -cne '0391d1f1f989cfbd789326d062f480ea39141f47d8b77eaff5afcc77997650af' -or
        $Patch.patched_sha256 -cne '4757465f86661f64c8e6b9f2a41518bd35eb9c4e53a7e154c5e4b8ee5f500a97' -or
        $Patch.replace_from -cne 'return conn.NewDefaultBind()' -or $Patch.replace_to -cne 'return conn.NewStdNetBind()' -or
        $File.path -cne $Patch.path -or $File.original_sha256 -cne $Patch.original_sha256 -or $File.patched_sha256 -cne $Patch.patched_sha256) {
        throw 'Server fixture file provenance does not match the exact allowed StdNetBind override.'
    }
}

Assert-ServerFixtureProvenance $Info (Join-Path $Root 'testdata/sliver/server-fixture.json') $Revision
foreach ($Name in @('sliver-server.exe', 'sliver-e2e.exe')) {
    $Hash = (Get-FileHash -LiteralPath (Join-Path $BuildDirectory $Name) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Hash -cne $Info.binaries.$Name) { throw "Build checksum mismatch: $Name" }
}
$CurrentSources = @(Get-ChildItem -LiteralPath (Join-Path $Root 'testdata/sliver') -File | Where-Object { $_.Extension -eq '.go' -or $_.Name -eq 'revision' })
if ($CurrentSources.Count -ne @($Info.driver_sources.PSObject.Properties).Count) { throw 'Driver source inventory changed since build.' }
foreach ($Source in $Info.driver_sources.PSObject.Properties) {
    $Hash = (Get-FileHash -LiteralPath (Join-Path $Root "testdata/sliver/$($Source.Name)") -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Hash -cne $Source.Value) { throw "Driver source changed since build: $($Source.Name)" }
}
$Server = Join-Path $BuildDirectory 'sliver-server.exe'
$Driver = Join-Path $BuildDirectory 'sliver-e2e.exe'
$Churro = Join-Path $FixtureDirectory 'churro.exe'
$Runner = Join-Path $FixtureDirectory 'runner.exe'
foreach ($File in @($Churro, $Runner)) {
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { throw "Missing fixture: $File" }
}
# Validate the executables used here even when this script is run outside CI.
$Checksums = @{}
foreach ($Line in Get-Content -LiteralPath (Join-Path $FixtureDirectory 'SHA256SUMS')) {
    if ($Line -notmatch '^([0-9a-f]{64})\s+\*?([^/\\]+)$') { throw 'Malformed fixture SHA256SUMS.' }
    if ($Checksums.ContainsKey($Matches[2])) { throw "Duplicate fixture checksum: $($Matches[2])" }
    $Checksums[$Matches[2]] = $Matches[1]
}
foreach ($File in @($Churro, $Runner)) {
    $Name = [IO.Path]::GetFileName($File)
    if (-not $Checksums.ContainsKey($Name) -or (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Checksums[$Name]) {
        throw "Fixture checksum mismatch: $Name"
    }
}
if (Test-Path -LiteralPath $ResultsDirectory) {
    if (@(Get-ChildItem -LiteralPath $ResultsDirectory -Force).Count -ne 0) {
        throw 'ResultsDirectory must be empty so a prior report cannot satisfy this run.'
    }
} else { New-Item -ItemType Directory -Path $ResultsDirectory -Force | Out-Null }
$ResultsDirectory = (Resolve-Path -LiteralPath $ResultsDirectory).Path
$Work = Join-Path $BuildDirectory ('.run-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $Work | Out-Null
$Start = [Diagnostics.ProcessStartInfo]::new()
$Start.FileName = $Driver
$Start.WorkingDirectory = $Work
$Start.UseShellExecute = $false
$Start.CreateNoWindow = $true
$Start.RedirectStandardOutput = $true
$Start.RedirectStandardError = $true
$Start.Environment['TEMP'] = $Work
$Start.Environment['TMP'] = $Work
foreach ($Argument in @('-server', $Server, '-churro', $Churro, '-runner', $Runner, '-arch', $Architecture,
    '-log-dir', $ResultsDirectory, '-transports', 'mtls,wg,http', '-implant-modes', 'session,beacon',
    '-library-baseline=true', '-timeout', "$($TimeoutMinutes)m", '-startup-timeout', '10m', '-session-timeout', '3m')) {
    $Start.ArgumentList.Add($Argument)
}

function Assert-LibraryBaselines($Baselines) {
    if ($Baselines.enabled -isnot [bool] -or -not $Baselines.enabled -or $Baselines.required -ne 6 -or
        $Baselines.passed -ne 6 -or $Baselines.failed -ne 0 -or $Baselines.not_run -ne 0 -or @($Baselines.cases).Count -ne 6) {
        throw 'Sliver E2E report does not prove all six LoadLibrary controls were enabled and passed.'
    }
    $ExpectedBaselines = @{}
    foreach ($Transport in @('mtls', 'wg', 'http')) {
        foreach ($Mode in @('session', 'beacon')) { $ExpectedBaselines["$Transport-$Mode"] = $true }
    }
    $LibraryHashes = @{}
    foreach ($Baseline in $Baselines.cases) {
        $Key = "$($Baseline.transport)-$($Baseline.implant_mode)"
        if ($Baseline.status -cne 'pass' -or -not $ExpectedBaselines.ContainsKey($Key)) {
            throw "Missing, duplicate, or failed LoadLibrary control: $Key"
        }
        if ($Baseline.pid -le 0 -or $Baseline.ping_nonce -ne 0x5a17c0de -or $Baseline.library_sha256 -cnotmatch '^[0-9a-f]{64}$') {
            throw "Missing process, Ping, or DLL evidence for LoadLibrary control: $Key"
        }
        $LibraryHashes[$Key] = $Baseline.library_sha256
        $ExpectedBaselines.Remove($Key)
    }
    if ($ExpectedBaselines.Count -ne 0) { throw 'Sliver E2E omitted required LoadLibrary controls.' }
    return $LibraryHashes
}

$Process = [Diagnostics.Process]::new()
$Process.StartInfo = $Start
$Started = $false
$Stdout = $null
$Stderr = $null
try {
    Write-Host "Running six LoadLibrary controls and 12 converted Sliver loopback cases for Windows/$Architecture on native $NativeArchitecture."
    $Started = $Process.Start()
    if (-not $Started) { throw 'Could not start the Sliver E2E driver.' }
    $Stdout = $Process.StandardOutput.ReadToEndAsync()
    $Stderr = $Process.StandardError.ReadToEndAsync()
    # Leave two minutes for the driver's bounded shutdown and credential removal.
    $Deadline = [DateTime]::UtcNow.AddMinutes($TimeoutMinutes).AddMinutes(2)
    $NextProgress = [DateTime]::UtcNow.AddMinutes(1)
    while (-not $Process.WaitForExit(1000)) {
        if ([DateTime]::UtcNow -ge $Deadline) {
            $Process.Kill($true)
            if (-not $Process.WaitForExit(10000)) { throw 'Could not stop the timed-out E2E driver.' }
            throw "Sliver E2E exceeded its $TimeoutMinutes minute timeout and cleanup allowance."
        }
        if ([DateTime]::UtcNow -ge $NextProgress) {
            Write-Host 'Sliver E2E is still running; detailed logs are in ResultsDirectory.'
            $NextProgress = [DateTime]::UtcNow.AddMinutes(1)
        }
    }
    if ($Process.ExitCode -ne 0) { throw "Sliver E2E driver exited with code $($Process.ExitCode)." }
    $Report = Get-Content -LiteralPath (Join-Path $ResultsDirectory 'coverage.json') -Raw | ConvertFrom-Json
    $BaselineHashes = Assert-LibraryBaselines $Report.library_baselines
    if ($Report.schema_version -ne 1 -or $Report.os -cne 'windows' -or $Report.sliver_revision -cne $Revision -or
        $Report.status -cne 'pass' -or $Report.arch -cne $Architecture -or $Report.required -ne 12 -or
        $Report.passed -ne 12 -or $Report.failed -ne 0 -or $Report.not_run -ne 0 -or @($Report.cases).Count -ne 12) {
        throw 'Sliver E2E report does not prove all 12 cases passed with successful cleanup.'
    }
    if ($Report.environment.native_arch -cne $NativeArchitecture -or $Report.environment.driver_arch -cne $NativeArchitecture) {
        throw 'Sliver E2E did not run a native driver on the required host architecture.'
    }
    $ExpectedCases = @{}
    foreach ($Transport in @('mtls', 'wg', 'http')) {
        foreach ($Mode in @('session', 'beacon')) {
            foreach ($Compression in @('raw', 'aplib')) { $ExpectedCases["$Transport/$Mode/$Compression"] = $true }
        }
    }
    foreach ($Case in $Report.cases) {
        $Key = "$($Case.transport)/$($Case.implant_mode)/$($Case.compression)"
        if ($Case.status -cne 'pass' -or -not $ExpectedCases.ContainsKey($Key)) { throw "Missing, duplicate, or failed case: $Key" }
        if ($Case.pid -le 0 -or $Case.ping_nonce -ne 0x5a17c0de -or $Case.payload_bytes -le 0 -or
            $Case.library_sha256 -cnotmatch '^[0-9a-f]{64}$' -or $Case.payload_sha256 -cnotmatch '^[0-9a-f]{64}$') {
            throw "Missing process, Ping, or payload evidence: $Key"
        }
        $BaselineKey = "$($Case.transport)-$($Case.implant_mode)"
        if ($Case.library_baseline -cne $BaselineKey -or $Case.library_sha256 -cne $BaselineHashes[$BaselineKey]) {
            throw "Converted case does not use the DLL verified by its LoadLibrary control: $Key"
        }
        $ExpectedCases.Remove($Key)
    }
    if ($ExpectedCases.Count -ne 0) { throw 'Sliver E2E omitted required cases.' }
    Write-Host "Passed all six LoadLibrary controls and 12 Windows/$Architecture converted Sliver loopback cases."
} finally {
    try {
        if ($Started -and -not $Process.HasExited) {
            $Process.Kill($true)
            if (-not $Process.WaitForExit(10000)) { throw 'Could not stop the E2E driver during cleanup.' }
        }
        if ($null -ne $Stdout -and $Process.HasExited) {
            $Output = $Stdout.GetAwaiter().GetResult()
            $Errors = $Stderr.GetAwaiter().GetResult()
            [IO.File]::WriteAllText((Join-Path $ResultsDirectory 'driver.stdout.log'), $Output)
            [IO.File]::WriteAllText((Join-Path $ResultsDirectory 'driver.stderr.log'), $Errors)
            if ($Output) { Write-Host $Output.TrimEnd() }
            if ($Errors) { Write-Host $Errors.TrimEnd() }
        }
    } finally {
        $Process.Dispose()
        # This also removes secrets if the driver crashes before its Go defers.
        Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction Stop
    }
}
