#!/usr/bin/env bash
# Build the CLI twice, fail unless both match bit for bit; put it, its SHA-256 and licences in dist/.
set -euo pipefail
cd "$(dirname "$0")/.."

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export CARGO_INCREMENTAL=0
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

build() {
  local target="$work/$1"
  # Paths differ between machines and folders, so none may end up in the binary.
  RUSTFLAGS="--remap-path-prefix=$PWD=. --remap-path-prefix=$cargo_home=cargo --remap-path-prefix=$target=target" \
    cargo build --locked --release --bin vathidb --target-dir "$target" --quiet
  sha256sum "$target/release/vathidb" | cut -d' ' -f1
}

first="$(build a)"
second="$(build b)"
if [ "$first" != "$second" ]; then
  echo "builds differ: $first vs $second" >&2
  exit 1
fi
mkdir -p dist
cp "$work/a/release/vathidb" "dist/vathidb-$(uname -m)-linux"
(cd dist && sha256sum vathidb-* > SHA256SUMS)
# The licences ask for their notices to travel with the binary.
cp LICENSE-MIT LICENSE-APACHE dist/
python3 scripts/third_party_licenses.py dist/THIRD_PARTY_LICENSES
# The compiler that made it, so a rebuilder can use the same one (release.yml pins it).
rustc -vV > dist/RUSTC_VERSION
echo "reproducible: $first"
