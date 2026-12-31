#!/usr/bin/env bash
# Run every check CI runs, locally, before pushing. Fails on the first problem.
set -euo pipefail
cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$1"; }

step "Rust formatting (cargo fmt --check)"
cargo fmt --all -- --check

step "Lint (cargo clippy -D warnings)"
cargo clippy --locked --all-targets -- -D warnings

# The minimum Rust version in Cargo.toml, when that toolchain is installed, as CI checks it.
if rustup toolchain list 2>/dev/null | grep -q '^1\.89'; then
  step "Minimum Rust version (cargo +1.89 check)"
  cargo +1.89 check --locked --all-targets
fi

step "Release licence list (scripts/third_party_licenses.py)"
python3 scripts/third_party_licenses.py "$(mktemp)"

step "Tests (cargo test)"
cargo test --locked --all --quiet

step "Dependency audit (cargo audit)"
if command -v cargo-audit >/dev/null; then
  cargo audit --deny yanked
  cargo audit --deny yanked --file fuzz/Cargo.lock
else
  echo "cargo-audit is not installed; CI will still run it" >&2
  exit 1
fi

step "Licences, bans and sources (cargo deny)"
if command -v cargo-deny >/dev/null; then
  cargo deny --locked check licenses bans sources
else
  echo "cargo-deny is not installed (cargo install cargo-deny --locked); CI will still run it" >&2
  exit 1
fi

step "Markdown, YAML and JSON formatting (Prettier)"
[ -d node_modules ] || npm ci --silent
npm run --silent format:check

if [ -d fuzz ]; then
  step "Fuzz targets formatting and build"
  (cd fuzz && cargo fmt -- --check && cargo metadata --locked --format-version 1 >/dev/null)
  if rustup toolchain list 2>/dev/null | grep -q nightly && command -v cargo-fuzz >/dev/null; then
    (cd fuzz && cargo +nightly fuzz build --target x86_64-unknown-linux-gnu >/dev/null)
  else
    echo "skipped build: needs nightly Rust and cargo-fuzz"
  fi
fi

printf '\nAll checks passed.\n'
