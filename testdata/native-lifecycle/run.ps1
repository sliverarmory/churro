param(
    [Parameter(Mandatory = $true)][string]$BuildDirectory,
    [Parameter(Mandatory = $true)][ValidateSet('386', 'amd64', 'arm64')][string]$Architecture,
    [Parameter(Mandatory = $true)][string]$ResultsDirectory,
    [ValidateRange(1, 300)][int]$TimeoutSeconds = 20
)

$ErrorActionPreference = 'Stop'
$Architecture = $Architecture.ToLowerInvariant()
$build = [IO.Path]::GetFullPath($BuildDirectory)
$results = [IO.Path]::GetFullPath($ResultsDirectory)
if ((Test-Path -LiteralPath $results) -and @([IO.Directory]::GetFileSystemEntries($results)).Count -ne 0) {
    throw 'ResultsDirectory must be absent or empty; preserve earlier results in a separate directory.'
}
[IO.Directory]::CreateDirectory($results) | Out-Null
$caseNames = @('attach-export-detach', 'reference-count', 'thread-notifications', 'repeated-load', 'rejected-attach', 'missing-export')
$requiredFiles = @('native-lifecycle.exe', 'native-lifecycle.dll', 'native-reject-attach.dll', 'toolchains.txt')
$hashes = [ordered]@{}
$preflightError = $null
try {
    foreach ($file in $requiredFiles) {
        $path = Join-Path $build $file
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing required fixture: $file" }
        $hashes[$file] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $seen = @{}
    foreach ($line in @(Get-Content -LiteralPath (Join-Path $build 'SHA256SUMS'))) {
        if ($line -cnotmatch '^([0-9a-fA-F]{64})  (native-lifecycle\.exe|native-lifecycle\.dll|native-reject-attach\.dll|toolchains\.txt)$') {
            throw 'Invalid fixture checksum manifest.'
        }
        $digest = $Matches[1].ToLowerInvariant()
        $name = $Matches[2]
        if ($seen.ContainsKey($name)) { throw "Duplicate checksum entry: $name" }
        $seen[$name] = $true
        if ($hashes[$name] -cne $digest) { throw "Fixture checksum mismatch: $name" }
    }
    if ($seen.Count -ne $requiredFiles.Count) { throw 'Incomplete fixture checksum manifest.' }
    $expectedMachine = switch ($Architecture) { '386' { 0x014c }; 'amd64' { 0x8664 }; 'arm64' { 0xaa64 } }
    foreach ($file in @($requiredFiles | Where-Object { $_ -ne 'toolchains.txt' })) {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $build $file))
        if ($bytes.Length -lt 64 -or [BitConverter]::ToUInt16($bytes, 0) -ne 0x5a4d) { throw "Invalid fixture DOS header: $file" }
        $pe = [BitConverter]::ToUInt32($bytes, 60)
        if ([uint64]$pe + 6 -gt $bytes.Length) { throw "Invalid fixture PE offset: $file" }
        if ([BitConverter]::ToUInt32($bytes, [int]$pe) -ne 0x00004550 -or [BitConverter]::ToUInt16($bytes, [int]$pe + 4) -ne $expectedMachine) {
            throw "Fixture architecture mismatch: $file"
        }
    }
} catch {
    $preflightError = $_.Exception.Message
}

$records = @()
foreach ($name in $caseNames) {
    $stdoutPath = Join-Path $results "$name.stdout.log"
    $stderrPath = Join-Path $results "$name.stderr.log"
    $record = [ordered]@{
        name = $name
        started_utc = [DateTime]::UtcNow.ToString('o')
        finished_utc = $null
        status = 'not_run'
        exit_code = $null
        timed_out = $false
        error = $null
        stdout = "$name.stdout.log"
        stderr = "$name.stderr.log"
    }
    $process = $null
    try {
        if ($null -ne $preflightError) { throw $preflightError }
        $fixture = Join-Path $build 'native-lifecycle.dll'
        $rejected = Join-Path $build 'native-reject-attach.dll'
        $startInfo = New-Object System.Diagnostics.ProcessStartInfo
        $startInfo.FileName = Join-Path $build 'native-lifecycle.exe'
        $startInfo.Arguments = $name + ' "' + $fixture + '" "' + $rejected + '"'
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $process = New-Object System.Diagnostics.Process
        $process.StartInfo = $startInfo
        if (-not $process.Start()) { throw 'Native lifecycle process did not start.' }
        $record.status = 'failed'
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $record.timed_out = $true
            $process.Kill()
            if (-not $process.WaitForExit(5000)) { throw 'Timed-out process did not exit after termination.' }
        }
        $process.WaitForExit()
        $process.Refresh()
        [IO.File]::WriteAllText($stdoutPath, $stdoutTask.GetAwaiter().GetResult())
        [IO.File]::WriteAllText($stderrPath, $stderrTask.GetAwaiter().GetResult())
        $code = $process.ExitCode
        if ($null -eq $code -or $code -isnot [int]) { throw 'Process did not provide a numeric exit code.' }
        $record.exit_code = $code
        if ($record.timed_out) { throw "Exceeded the ${TimeoutSeconds}s case timeout." }
        if ($code -ne 0) { throw "Native lifecycle host exited with code $code." }
        $expectedMarker = "NATIVE_LIFECYCLE_PASS case=$name arch=$Architecture"
        $markers = @(Get-Content -LiteralPath $stdoutPath | Where-Object { $_ -ceq $expectedMarker })
        if ($markers.Count -ne 1) { throw 'Missing or duplicate exact architecture/case success marker.' }
        if ((Get-Item -LiteralPath $stderrPath).Length -ne 0) { throw 'Native lifecycle host wrote unexpected stderr.' }
        $record.status = 'passed'
    } catch {
        $record.error = $_.Exception.Message
        if (-not (Test-Path -LiteralPath $stdoutPath)) { [IO.File]::WriteAllText($stdoutPath, '') }
        if (-not (Test-Path -LiteralPath $stderrPath)) { [IO.File]::WriteAllText($stderrPath, '') }
    } finally {
        if ($null -ne $process) { $process.Dispose() }
        $record.finished_utc = [DateTime]::UtcNow.ToString('o')
        $records += [pscustomobject]$record
    }
}

$passed = @($records | Where-Object { $_.status -eq 'passed' }).Count
$failed = @($records | Where-Object { $_.status -eq 'failed' }).Count
$notRun = @($records | Where-Object { $_.status -eq 'not_run' }).Count
$coverage = [ordered]@{
    schema_version = 1
    suite = 'standard-windows-dll-lifecycle'
    source_commit = $env:GITHUB_SHA
    architecture = $Architecture
    os_version = [Environment]::OSVersion.Version.ToString()
    powershell_version = $PSVersionTable.PSVersion.ToString()
    required = $caseNames.Count
    passed = $passed
    failed = $failed
    not_run = $notRun
    hashes = $hashes
    cases = $records
}
$coverage | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $results 'coverage.json') -Encoding UTF8
$summary = @(
    '# Standard Windows DLL lifecycle',
    '',
    "Architecture: $Architecture. Windows version: $($coverage.os_version).",
    '',
    "Required: $($caseNames.Count); passed: $passed; failed: $failed; not run: $notRun.",
    '',
    '| Case | Status | Exit code | Timed out |',
    '| --- | --- | --- | --- |'
)
foreach ($record in $records) {
    $summary += "| $($record.name) | $($record.status) | $($record.exit_code) | $($record.timed_out) |"
}
$summary | Set-Content -LiteralPath (Join-Path $results 'coverage.md') -Encoding UTF8
$summary | Write-Output
if ($records.Count -ne $caseNames.Count -or $passed -ne $caseNames.Count -or $failed -ne 0 -or $notRun -ne 0) { exit 1 }
exit 0
