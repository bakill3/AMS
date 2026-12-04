#!/bin/sh
# Builds public/assets/core from core/ the same way every time. CI runs this in the
# container pinned below and requires the result to match the committed files byte for
# byte; run it in the same image to produce files CI will accept:
#
#   docker run --rm -v "$PWD":/src -w /src \
#     rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 \
#     sh core/build-wasm.sh
#
# Usage: sh core/build-wasm.sh [output directory, default public/assets/core]
set -eu

BINDGEN=0.2.130
BINDGEN_SHA256=9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f

root=$(cd "$(dirname "$0")/.." && pwd)
out=${1:-$root/public/assets/core}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cargo_home=${CARGO_HOME:-$HOME/.cargo}

# Debug paths end up in panic messages. Map the checkout and the cargo home to fixed
# names so the binary does not depend on where it was built (or who built it).
# Setting RUSTFLAGS replaces core/.cargo/config.toml's flags, so the cfg is repeated here.
export RUSTFLAGS="--cfg getrandom_backend=\"wasm_js\" --remap-path-prefix=$root=/ams --remap-path-prefix=$cargo_home=/cargo"

cd "$root/core"
cargo build --locked --release --target wasm32-unknown-unknown

tool=$(mktemp -d)
trap 'rm -rf "$tool"' EXIT
tarball="$tool/wasm-bindgen.tar.gz"
# The slim Rust image ships without curl.
command -v curl >/dev/null 2>&1 || { apt-get update -qq >/dev/null && apt-get install -y -qq curl ca-certificates >/dev/null; }
curl -fsSL -o "$tarball" "https://github.com/rustwasm/wasm-bindgen/releases/download/$BINDGEN/wasm-bindgen-$BINDGEN-x86_64-unknown-linux-musl.tar.gz"
echo "$BINDGEN_SHA256  $tarball" | sha256sum -c - >/dev/null
tar -xzf "$tarball" -C "$tool"

"$tool/wasm-bindgen-$BINDGEN-x86_64-unknown-linux-musl/wasm-bindgen" --target web \
  --out-dir "$out" --out-name ams_core target/wasm32-unknown-unknown/release/ams_core.wasm
rm -f "$out/.gitignore"
sha256sum "$out"/ams_core*
