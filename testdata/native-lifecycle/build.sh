#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "Usage: $0 {386|amd64|arm64} OUTPUT_DIRECTORY" >&2
    exit 2
fi

source_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_dir=$(cd "$source_dir/../.." && pwd)
arch=$1
case "$arch" in
    386) target=x86-windows-gnu ;;
    amd64) target=x86_64-windows-gnu ;;
    arm64) target=aarch64-windows-gnu ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 2 ;;
esac
zig=${ZIG:-zig}
expected=$(tr -d '\r\n' < "$repo_dir/.zig-version")
if [[ $("$zig" version) != "$expected" ]]; then
    echo "Zig $expected is required" >&2
    exit 1
fi

mkdir -p "$2"
out=$(cd "$2" && pwd)
export ZIG_GLOBAL_CACHE_DIR=${ZIG_GLOBAL_CACHE_DIR:-"$out/.zig-cache"}
export ZIG_LOCAL_CACHE_DIR=${ZIG_LOCAL_CACHE_DIR:-"$out/.zig-cache/local"}
common=(-target "$target" -O2 -Wall -Wextra -Werror)
"$zig" cc "${common[@]}" -shared "$source_dir/fixture.c" -o "$out/native-lifecycle.dll"
"$zig" cc "${common[@]}" -shared -DNATIVE_REJECT_ATTACH=1 "$source_dir/fixture.c" -o "$out/native-reject-attach.dll"
"$zig" cc "${common[@]}" -municode "$source_dir/host.c" -o "$out/native-lifecycle.exe"
printf 'zig=%s\ntarget=%s\n' "$expected" "$target" > "$out/toolchains.txt"
(
    cd "$out"
    files=(native-lifecycle.exe native-lifecycle.dll native-reject-attach.dll toolchains.txt)
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${files[@]}" > SHA256SUMS
    else
        shasum -a 256 "${files[@]}" > SHA256SUMS
    fi
)
printf 'Cross-built native Windows %s lifecycle fixtures in %s. Runtime tests have not run.\n' "$arch" "$out"
