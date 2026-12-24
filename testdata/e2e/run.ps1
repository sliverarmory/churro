param(
    [Parameter(Mandatory = $true)][string]$BuildDirectory,
    [ValidateSet('386', 'amd64', 'arm64')][string]$Architecture = 'amd64',
    [string]$ResultsDirectory = '',
    [ValidateSet('c', 'rust', 'go')][string[]]$Languages = @('c', 'rust', 'go'),
    [int]$TimeoutSeconds = 90
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 600) { throw 'TimeoutSeconds must be 1..600' }
$BuildDirectory = (Resolve-Path -LiteralPath $BuildDirectory).Path
if (-not $ResultsDirectory) {
    $ResultsDirectory = Join-Path $BuildDirectory ('results-' + [Guid]::NewGuid().ToString('N'))
}
New-Item -ItemType Directory -Path $ResultsDirectory -Force | Out-Null
$ResultsDirectory = (Resolve-Path -LiteralPath $ResultsDirectory).Path
$Cli = Join-Path $BuildDirectory 'churro.exe'
$Runner = Join-Path $BuildDirectory 'runner.exe'
foreach ($Required in @($Cli, $Runner)) {
    if (-not (Test-Path -LiteralPath $Required -PathType Leaf)) { throw "Missing $Required" }
}
$Markers = @{ c = 'CHURRO_E2E_C_OK'; rust = 'CHURRO_E2E_RUST_HTTP_200'; go = 'CHURRO_E2E_GO_HTTP_200' }
$Cases = New-Object 'System.Collections.Generic.List[object]'
$OS = Get-CimInstance Win32_OperatingSystem
$Environment = [ordered]@{
    computer = $env:COMPUTERNAME
    caption = $OS.Caption
    version = $OS.Version
    build = $OS.BuildNumber
    osArchitecture = $OS.OSArchitecture
    testArchitecture = $Architecture
    powershell = $PSVersionTable.PSVersion.ToString()
    startedUTC = [DateTime]::UtcNow.ToString('o')
}
$Hashes = [ordered]@{}
foreach ($File in @($Cli, $Runner) + @($Languages | ForEach-Object { Join-Path $BuildDirectory "$_.dll" })) {
    if (Test-Path -LiteralPath $File -PathType Leaf) {
        $Hashes[[IO.Path]::GetFileName($File)] = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

function Invoke-CLI([string[]]$CliArguments, [string]$Log) {
    $Stdout = "$Log.stdout"
    $Stderr = "$Log.stderr"
    $Quoted = @($CliArguments | ForEach-Object { '"' + $_.Replace('"', '\"') + '"' })
    $Process = Start-Process -FilePath $Cli -ArgumentList $Quoted -PassThru -NoNewWindow `
        -RedirectStandardOutput $Stdout -RedirectStandardError $Stderr
    # PowerShell 5.1's Start-Process may lose the exit status if the lazily
    # acquired process handle is not opened before the process exits.
    $null = $Process.Handle
    try {
        if (-not $Process.WaitForExit($TimeoutSeconds * 1000)) {
            $Process.Kill()
            $Process.WaitForExit()
            throw "CLI timed out after $TimeoutSeconds seconds"
        }
        $Process.WaitForExit()
        if ($null -eq $Process.ExitCode) { throw 'CLI exit status is unavailable' }
        return [int]$Process.ExitCode
    } finally {
        [IO.File]::WriteAllText($Log, [IO.File]::ReadAllText($Stdout) + [IO.File]::ReadAllText($Stderr))
        $Process.Dispose()
    }
}

function Invoke-Runner([string]$Name, [string]$Language, [string]$Mode, [string[]]$RunnerArguments, [int]$ExpectedStatus = 0) {
    $Stdout = Join-Path $ResultsDirectory "$Name.stdout.log"
    $Stderr = Join-Path $ResultsDirectory "$Name.stderr.log"
    $Watch = [Diagnostics.Stopwatch]::StartNew()
    $ExitCode = $null
    $ErrorText = $null
    $Process = $null
    try {
        # Arguments are fixed options or local paths; quote paths for Start-Process.
        $Quoted = @($RunnerArguments | ForEach-Object { '"' + $_.Replace('"', '\"') + '"' })
        $Process = Start-Process -FilePath $Runner -ArgumentList $Quoted -PassThru -NoNewWindow `
            -RedirectStandardOutput $Stdout -RedirectStandardError $Stderr
        $null = $Process.Handle
        if (-not $Process.WaitForExit($TimeoutSeconds * 1000)) {
            $Process.Kill()
            $Process.WaitForExit()
            throw "Timed out after $TimeoutSeconds seconds"
        }
        # WaitForExit() without a timeout also drains redirected stream handling.
        $Process.WaitForExit()
        $ExitCode = $Process.ExitCode
        if ($null -eq $ExitCode) { throw 'Runner exit status is unavailable' }
        $Output = [IO.File]::ReadAllText($Stdout)
        $ExpectedExitCode = if ($ExpectedStatus -eq 0) { 0 } else { 1 }
        if ($ExitCode -ne $ExpectedExitCode) { throw "Runner exited with code $ExitCode (expected $ExpectedExitCode)" }
        if ($ExpectedStatus -eq 0) {
            if ($Output -notmatch ('(?m)^' + [regex]::Escape($Markers[$Language]) + '\r?$')) {
                throw "Missing exact marker $($Markers[$Language])"
            }
        } elseif ($Output -match '(?m)^CHURRO_E2E_') {
            throw 'A rejected payload executed its success path'
        }
        if ($Output -notmatch ('(?m)^CHURRO_RUNNER_RETURNED=' + $ExpectedStatus + '\r?$')) {
            throw "Missing exact loader return status $ExpectedStatus"
        }
        if ($Output -notmatch ('(?m)^CHURRO_RUNNER_ARCH=' + $Architecture + '\r?$')) {
            throw "Runner architecture does not match requested $Architecture"
        }
    } catch {
        $ErrorText = $_.Exception.Message
    } finally {
        $Watch.Stop()
        if ($Process) { $Process.Dispose() }
    }
    $Passed = $null -eq $ErrorText
    $Cases.Add([pscustomobject][ordered]@{
        name = $Name; language = $Language; mode = $Mode; passed = $Passed
        expectedLoaderStatus = $ExpectedStatus
        exitCode = $ExitCode; durationMs = $Watch.ElapsedMilliseconds; error = $ErrorText
        stdout = [IO.Path]::GetFileName($Stdout); stderr = [IO.Path]::GetFileName($Stderr)
    })
    Write-Host "$Name : $(if ($Passed) { 'PASS' } else { 'FAIL: ' + $ErrorText })"
}

foreach ($Language in $Languages) {
    $Library = Join-Path $BuildDirectory "$Language.dll"
    $DecoyPath = $Library
    Invoke-Runner "$Language-baseline" $Language 'LoadLibrary' @('--library', $Library)
    $Variants = @(
        [pscustomobject]@{ Mode = 'raw'; CliOptions = @(); Randomized = $false }
        [pscustomobject]@{ Mode = 'aplib'; CliOptions = @('--compress'); Randomized = $false }
        [pscustomobject]@{ Mode = 'raw-random'; CliOptions = @('--randomize', '--seed', '12297829382473034410'); Randomized = $true }
        [pscustomobject]@{ Mode = 'aplib-random'; CliOptions = @('--compress', '--randomize', '--seed', '12297829382473034410'); Randomized = $true }
        [pscustomobject]@{ Mode = 'header'; CliOptions = @('--header-overwrite'); Randomized = $false }
        [pscustomobject]@{ Mode = 'decoy'; CliOptions = @('--header-overwrite', '--decoy-path', $DecoyPath); Randomized = $false }
        [pscustomobject]@{ Mode = 'native'; CliOptions = @('--native-path', $Library, '--header-overwrite'); Randomized = $false }
    )
    foreach ($Variant in $Variants) {
        $Mode = $Variant.Mode
        $Blob = Join-Path $ResultsDirectory "$Language-$Mode.bin"
        $GenerateLog = Join-Path $ResultsDirectory "$Language-$Mode.generate.log"
        $GenerationError = $null
        try {
            $CliArguments = @('--out', $Blob, '--entry', 'StartW') + @($Variant.CliOptions)
            $CliArguments += $Library
            $GenerateExit = Invoke-CLI $CliArguments $GenerateLog
            if ($GenerateExit -ne 0) { throw "CLI exited with code $GenerateExit" }
            if (-not (Test-Path -LiteralPath $Blob -PathType Leaf) -or (Get-Item -LiteralPath $Blob).Length -eq 0) {
                throw 'CLI did not generate a nonempty blob'
            }
            $Hashes[[IO.Path]::GetFileName($Blob)] = (Get-FileHash -LiteralPath $Blob -Algorithm SHA256).Hash.ToLowerInvariant()
        } catch { $GenerationError = $_.Exception.Message }
        foreach ($Offset in @(0, 16)) {
            $Name = "$Language-$Mode-offset$Offset"
            if ($GenerationError) {
                $Cases.Add([pscustomobject][ordered]@{
                    name = $Name; language = $Language; mode = $Mode; passed = $false
                    expectedLoaderStatus = 0; exitCode = $null; durationMs = 0; error = "Generation failed: $GenerationError"
                    stdout = [IO.Path]::GetFileName($GenerateLog); stderr = $null
                })
                Write-Host "$Name : FAIL: $GenerationError"
            } else {
                $RunnerArguments = @('--offset', "$Offset")
                if ($Variant.Randomized) { $RunnerArguments += '--rwx' }
                $RunnerArguments += $Blob
                Invoke-Runner $Name $Language $Mode $RunnerArguments
            }
        }
    }
}
if ($Languages -contains 'c') {
    # Exercise loader failures, not merely Go-side input validation. These
    # mutate only fresh test artifacts after the CLI has validated the DLL.
    $FailingLibrary = Join-Path $BuildDirectory 'c-fail-init.dll'
    if (Test-Path -LiteralPath $FailingLibrary -PathType Leaf) {
        $Hashes['c-fail-init.dll'] = (Get-FileHash -LiteralPath $FailingLibrary -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    foreach ($Failure in @('config', 'aplib-crc', 'dllmain')) {
        $Name = "reject-$Failure"
        $Blob = Join-Path $ResultsDirectory "$Name.bin"
        $Log = Join-Path $ResultsDirectory "$Name.prepare.log"
        $PreparationError = $null
        $ExpectedStatus = switch ($Failure) { 'config' { 1 } 'aplib-crc' { 12 } 'dllmain' { 10 } }
        try {
            if ($Failure -eq 'dllmain') {
                $Code = Invoke-CLI @('--out', $Blob, $FailingLibrary) $Log
                if ($Code -ne 0) { throw "CLI exited with code $Code" }
            } else {
                $SourceName = if ($Failure -eq 'config') { 'c-raw.bin' } else { 'c-aplib.bin' }
                $Bytes = [IO.File]::ReadAllBytes((Join-Path $ResultsDirectory $SourceName))
                if ($Failure -eq 'config') {
                    $ConfigOffset = $Bytes.Length - (Get-Item -LiteralPath (Join-Path $BuildDirectory 'c.dll')).Length - 480
                    if ($ConfigOffset -lt 0 -or [Text.Encoding]::ASCII.GetString($Bytes, $ConfigOffset, 8) -cne 'CHURRO01') {
                        throw 'Unexpected blob configuration layout'
                    }
                    $Bytes[$ConfigOffset + 8] = 3
                } else {
                    $Bytes[$Bytes.Length - 1] = $Bytes[$Bytes.Length - 1] -bxor 1
                }
                [IO.File]::WriteAllBytes($Blob, $Bytes)
                [IO.File]::WriteAllText($Log, "Prepared intentional $Failure failure from $SourceName")
            }
            $Hashes[[IO.Path]::GetFileName($Blob)] = (Get-FileHash -LiteralPath $Blob -Algorithm SHA256).Hash.ToLowerInvariant()
        } catch { $PreparationError = $_.Exception.Message }
        if ($PreparationError) {
            $Cases.Add([pscustomobject][ordered]@{
                name = $Name; language = 'c'; mode = 'reject-runtime'; passed = $false
                expectedLoaderStatus = $ExpectedStatus; exitCode = $null; durationMs = 0
                error = "Preparation failed: $PreparationError"; stdout = [IO.Path]::GetFileName($Log); stderr = $null
            })
            Write-Host "$Name : FAIL: $PreparationError"
        } else {
            Invoke-Runner $Name 'c' 'reject-runtime' @($Blob) $ExpectedStatus
        }
    }
}
if ($Languages -contains 'rust') {
    $Library = Join-Path $BuildDirectory 'rust-static-tls.dll'
    if (Test-Path -LiteralPath $Library -PathType Leaf) {
        $Hashes['rust-static-tls.dll'] = (Get-FileHash -LiteralPath $Library -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    # Verify the stock std DLL is valid under the real Windows loader, then
    # require Churro to reject unsupported native static TLS explicitly.
    Invoke-Runner 'rust-static-tls-baseline' 'rust' 'LoadLibrary' @('--library', $Library)
    foreach ($Compression in @('raw', 'aplib')) {
        $Name = "rust-static-tls-rejected-$Compression"
        $Blob = Join-Path $ResultsDirectory "$Name.bin"
        $Log = Join-Path $ResultsDirectory "$Name.generate.log"
        $ErrorText = $null
        $ExitCode = $null
        try {
            $CliArguments = @('--out', $Blob)
            if ($Compression -eq 'aplib') { $CliArguments += '--compress' }
            $CliArguments += $Library
            $ExitCode = Invoke-CLI $CliArguments $Log
            if ($null -eq $ExitCode) { throw 'CLI exit status is unavailable' }
            if ($ExitCode -eq 0 -or (Test-Path -LiteralPath $Blob)) { throw 'Static TLS DLL was accepted' }
            if ([IO.File]::ReadAllText($Log) -notmatch 'static TLS') { throw 'CLI did not diagnose unsupported static TLS' }
        } catch { $ErrorText = $_.Exception.Message }
        $Cases.Add([pscustomobject][ordered]@{
            name = $Name; language = 'rust'; mode = 'reject-static-tls'; passed = ($null -eq $ErrorText)
            exitCode = $ExitCode; durationMs = 0; error = $ErrorText
            stdout = [IO.Path]::GetFileName($Log); stderr = $null
        })
        Write-Host "$Name : $(if ($null -eq $ErrorText) { 'PASS' } else { 'FAIL: ' + $ErrorText })"
    }
}
$Failed = @($Cases | Where-Object { -not $_.passed }).Count
$Report = [ordered]@{
    environment = $Environment; hashes = $Hashes; total = $Cases.Count
    passed = $Cases.Count - $Failed; failed = $Failed; cases = @($Cases.ToArray())
}
$Report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $ResultsDirectory 'coverage.json') -Encoding UTF8
$Summary = @(
    '# Churro Windows language E2E', '',
    "$($OS.Caption), version $($OS.Version), $Architecture; $($Cases.Count - $Failed)/$($Cases.Count) passed.", '',
    '| Case | Result | Exit | Error |', '|---|---|---|---|'
)
foreach ($Case in $Cases) {
    $Details = "$($Case.error)".Replace('|', '\|').Replace("`r", '').Replace("`n", ' ')
    $Summary += "| $($Case.name) | $(if ($Case.passed) { 'PASS' } else { 'FAIL' }) | $($Case.exitCode) | $Details |"
}
$Summary | Set-Content -LiteralPath (Join-Path $ResultsDirectory 'coverage.md') -Encoding UTF8
Write-Host "Report: $ResultsDirectory"
if ($Failed) { exit 1 }
exit 0
