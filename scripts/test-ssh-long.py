#!/usr/bin/env python3
"""Run prebuilt Churro fixtures on a Windows OpenSSH host, using existing auth.

Works with PowerShell 5.1 and OpenSSH scp.exe, without SFTP or compilers on the
guest. Only a new, uniquely named directory under the remote TEMP is changed.
"""
import argparse
import base64
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid
import zipfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Existing SSH host alias")
    parser.add_argument("--arch", required=True, choices=("386", "amd64", "arm64"))
    parser.add_argument("--build-dir", required=True, type=Path)
    parser.add_argument("--results", required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    if args.host.startswith("-"):
        parser.error("host cannot be an SSH option")
    token = "churro-e2e-" + uuid.uuid4().hex
    # Token and all remote-relative names are generated or fixed, never shell input.
    remote = "$d = Join-Path $env:TEMP '" + token + "'; "
    ssh = ["ssh", "-o", "BatchMode=no", "-o", "ConnectTimeout=10",
           "-o", "UpdateHostKeys=no", args.host]

    def run(script, *, data=None, timeout=1200, capture=True):
        preamble = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
        encoded = base64.b64encode((preamble + remote + script).encode("utf-16le")).decode()
        command = "powershell -NoLogo -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand " + encoded
        return subprocess.run(ssh + [command], input=data, timeout=timeout,
                              stdout=subprocess.PIPE if capture else None,
                              stderr=subprocess.PIPE if capture else None)

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name in ("churro.exe", "runner.exe", "c.dll", "c-fail-init.dll", "go.dll", "rust.dll", "rust-static-tls.dll", "toolchains.txt"):
            path = args.build_dir / name
            if not path.is_file():
                parser.error(f"missing fixture {path}")
            z.write(path, name)
        z.write(root / "testdata/e2e/run.ps1", "run.ps1")
    args.results.mkdir(parents=True, exist_ok=True)
    created = run("New-Item -ItemType Directory -Path $d | Out-Null; Write-Output $d", timeout=120)
    if created.returncode:
        sys.stderr.buffer.write(created.stderr)
        raise SystemExit("could not create remote test directory")
    remote_path = created.stdout.decode().strip()
    print("Remote test directory:", remote_path, flush=True)
    # Legacy OpenSSH hosts often have scp.exe but no working SFTP subsystem.
    # Some older installations keep scp.exe beside sshd without adding it to
    # PATH. Use that existing executable explicitly; do not change guest PATH.
    with tempfile.TemporaryDirectory(prefix="churro-upload-") as tmp:
        zip_path = Path(tmp) / "fixtures.zip"
        zip_path.write_bytes(archive.getvalue())
        destination = args.host + ":" + remote_path.replace("\\", "/") + "/fixtures.zip"
        try:
            copied = subprocess.run(["scp", "-O"] + ssh[1:-1] + [str(zip_path), destination],
                                    capture_output=True, timeout=90)
            uploaded = copied.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            uploaded = False
        if not uploaded:
            found = run("$paths = @((Join-Path $env:ProgramFiles 'OpenSSH\\scp.exe'),"
                        "(Join-Path $env:WINDIR 'System32\\OpenSSH\\scp.exe')); "
                        "foreach ($p in $paths) { if (Test-Path -LiteralPath $p -PathType Leaf) { "
                        "[Console]::Out.Write($p); break } }", timeout=120)
            remote_scp = found.stdout.decode().strip()
            if found.returncode or not remote_scp or any(c in remote_scp for c in '\"\r\n'):
                raise SystemExit("existing remote scp.exe was not found; fixture transfer failed")
            wrapper = Path(tmp) / "ssh-wrapper"
            wrapper.write_text("#!" + sys.executable + "\nimport os,sys\n"
                               "args=sys.argv[1:]\n"
                               "prefix=" + repr('"' + remote_scp + '" ') + "\n"
                               "args=[prefix+a[4:] if a.startswith('scp ') else a for a in args]\n"
                               "os.execvp('ssh',['ssh']+args)\n")
            wrapper.chmod(0o700)
            copied = subprocess.run(["scp", "-O", "-S", str(wrapper)] + ssh[1:-1] +
                                    [str(zip_path), destination], capture_output=True, timeout=90)
            if copied.returncode:
                sys.stderr.buffer.write(copied.stderr)
                raise SystemExit("fixture transfer failed")
    upload = run(
        "$z = Join-Path $d 'fixtures.zip'; "
        "Add-Type -AssemblyName System.IO.Compression.FileSystem; "
        "[IO.Compression.ZipFile]::ExtractToDirectory($z,$d); Remove-Item -LiteralPath $z; "
        "Write-Output $d", timeout=90)
    if upload.returncode:
        sys.stderr.buffer.write(upload.stderr)
        raise SystemExit("fixture transfer failed")
    # The remote script continues through failed cases and writes evidence before
    # returning nonzero. Fetch that evidence even when a case fails.
    result = run("& (Join-Path $d 'run.ps1') -BuildDirectory $d -Architecture '" + args.arch +
                 "' -ResultsDirectory (Join-Path $d 'results'); exit $LASTEXITCODE")
    (args.results / "session.stdout.log").write_bytes(result.stdout)
    (args.results / "session.stderr.log").write_bytes(result.stderr)
    print(result.stdout.decode(errors="replace"), end="", flush=True)
    evidence = run(
        "$r = Join-Path $d 'results'; $e = Join-Path $d 'evidence'; "
        "New-Item -ItemType Directory -Path $e | Out-Null; "
        "Get-ChildItem -LiteralPath $r -File | Where-Object { $_.Extension -ne '.bin' } | "
        "Copy-Item -Destination $e; "
        "Copy-Item -LiteralPath (Join-Path $d 'toolchains.txt') -Destination $e; "
        "Add-Type -AssemblyName System.IO.Compression.FileSystem; "
        "$z = Join-Path $d 'evidence.zip'; [IO.Compression.ZipFile]::CreateFromDirectory($e,$z); "
        "[Console]::Out.Write([Convert]::ToBase64String([IO.File]::ReadAllBytes($z)))")
    if evidence.returncode:
        sys.stderr.buffer.write(evidence.stderr)
        raise SystemExit("could not retrieve test evidence; remote directory preserved")
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(evidence.stdout, validate=True))) as z:
        # No paths from the guest can escape the chosen local result directory.
        for name in z.namelist():
            if Path(name).name != name or name in (".", ".."):
                raise SystemExit("unexpected path in remote evidence")
            (args.results / name).write_bytes(z.read(name))
    report = json.loads((args.results / "coverage.json").read_text(encoding="utf-8-sig"))
    print(f"{report['passed']}/{report['total']} passed; evidence: {args.results}")
    # Preserve the remote directory for diagnosis/reproduction; its exact path
    # was printed above. No machine configuration or existing artifacts change.
    raise SystemExit(0 if result.returncode == 0 and report["failed"] == 0 else 1)


if __name__ == "__main__":
    main()
