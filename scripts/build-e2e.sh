#!/usr/bin/env bash
# Cross-build one Windows language fixture set using the repository's Zig pin.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
arch=${1:-amd64}
out=${2:-"$root/.e2e/$arch"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
zig=${ZIG:-zig}
expected=$(tr -d '\r\n' < "$root/.zig-version")
if [[ $("$zig" version) != "$expected" ]]; then
    echo "Zig $expected is required" >&2
    exit 1
fi
rust_expected=$(tr -d '\r\n' < "$root/testdata/e2e/rust-version")
if [[ $(rustc --version | awk '{print $2}') != "$rust_expected" ]]; then
    echo "Rust $rust_expected with rust-src is required for the fixture's custom std build" >&2
    exit 1
fi
case "$arch" in
    386) target=x86-windows-gnu; rust_target=i686-pc-windows-gnullvm ;;
    amd64) target=x86_64-windows-gnu; rust_target=x86_64-pc-windows-gnullvm ;;
    arm64) target=aarch64-windows-gnu; rust_target=aarch64-pc-windows-gnullvm ;;
    *) echo "unsupported architecture: $arch" >&2; exit 2 ;;
esac
export ZIG_GLOBAL_CACHE_DIR=${ZIG_GLOBAL_CACHE_DIR:-"$root/.zig-cache"}
export ZIG_LOCAL_CACHE_DIR=${ZIG_LOCAL_CACHE_DIR:-"$root/.zig-cache/local"}
export GOCACHE=${GOCACHE:-"$root/.go-cache"}
export GOMODCACHE=${GOMODCACHE:-"$root/.cache/go-mod"}
export CARGO_HOME=${CARGO_HOME:-"$root/.cargo-cache"}
export CARGO_TARGET_DIR="$out/rust-target"
zig=$(command -v "$zig")
# Rust and Go both need an executable compiler path, with no shell splitting.
printf '#!/usr/bin/env bash\nexec %q cc -target %q "$@"\n' "$zig" "$target" > "$out/cc"
chmod +x "$out/cc"
printf '#!/usr/bin/env bash\nzig=%q\ntarget=%q\n' "$zig" "$target" > "$out/rust-link"
cat >> "$out/rust-link" <<'EOF'
set -euo pipefail
args=()
for arg in "$@"; do
    case "$arg" in
        -Wl,*.def) args+=("${arg#-Wl,}") ;;
        -lsynchronization) args+=(-lapi-ms-win-core-synch-l1-2-0) ;;
        -lmsvcrt) args+=(-lc) ;;
        -nolibc) ;;
        -Wl,-O1) ;;
        *) args+=("$arg") ;;
    esac
done
exec "$zig" cc -target "$target" "${args[@]}" -lunwind
EOF
chmod +x "$out/rust-link"
(
    cd "$root"
    CGO_ENABLED=0 GOOS=windows GOARCH="$arch" go build -trimpath -o "$out/churro.exe" ./cli
)
"$out/cc" -O2 -fno-stack-protector -Wall -Wextra -Werror -shared -Wl,-e,ChurroDllEntry -o "$out/c.dll" "$root/testdata/e2e/c/library.c"
"$out/cc" -O2 -fno-stack-protector -Wall -Wextra -Werror -shared -Wl,-e,ChurroDllEntry -DCHURRO_REJECT_ATTACH=1 \
    -o "$out/c-fail-init.dll" "$root/testdata/e2e/c/library.c"
"$out/cc" -O2 -fms-extensions -Wall -Wextra -Werror -o "$out/runner.exe" "$root/testdata/runner/runner.c"
(
    cd "$root"
    CC="$out/cc" CGO_ENABLED=1 GOOS=windows GOARCH="$arch" go build -trimpath -buildmode=c-shared -o "$out/go.dll" ./testdata/e2e/go
)
rust_linker_key=$(printf '%s' "$rust_target" | tr '[:lower:]-' '[:upper:]_')
env "CARGO_TARGET_${rust_linker_key}_LINKER=$out/rust-link" \
    cargo build --locked --release --target "$rust_target" --manifest-path "$root/testdata/e2e/rust/Cargo.toml"
cp "$CARGO_TARGET_DIR/$rust_target/release/churro_e2e_rust.dll" "$out/rust.dll"
mv "$out/rust.dll" "$out/rust-static-tls.dll"
# Stock Rust std has native PE TLS. Build std's Windows API-backed TLS path
# instead. This is an explicit fixture limitation, not a loader workaround.
custom_target="churro-windows-$arch"
RUSTC_BOOTSTRAP=1 rustc -Zunstable-options --print target-spec-json --target "$rust_target" \
    > "$out/rust-builtin-target.json"
(cd "$root" && go run ./testdata/e2e/targetspec "$out/rust-link") \
    < "$out/rust-builtin-target.json" > "$out/$custom_target.json"
RUSTC_BOOTSTRAP=1 cargo build --locked --release -Zjson-target-spec -Zbuild-std=std,panic_abort \
    --target "$out/$custom_target.json" --manifest-path "$root/testdata/e2e/rust/Cargo.toml"
cp "$CARGO_TARGET_DIR/$custom_target/release/churro_e2e_rust.dll" "$out/rust.dll"
{
    printf 'architecture=%s\nzig=%s\n' "$arch" "$expected"
    go version
    rustc --version --verbose
    printf 'rust_target=%s\nrust_fixture_tls=dynamic\nrust_build_std=std,panic_abort\n' "$rust_target"
} > "$out/toolchains.txt"
echo "Built Windows $arch fixtures in $out"
