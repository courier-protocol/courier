#!/bin/sh
# Compares Cargo.lock with the RustSec advisory database. Needs cargo-audit
# (https://crates.io/crates/cargo-audit); the script does not install it.
# Known open advisory: RUSTSEC-2026-0387 (crypto-bigint 0.5.5 through p256 0.13), see
# ARCHITECTURE.md, Section 4.2. The script reports it until the dependency tree has
# crypto-bigint 0.7.6 or later.
set -eu
cd "$(dirname "$0")/.."
if ! cargo audit --version >/dev/null 2>&1; then
    echo "cargo-audit is not installed. The advisory check did not run." >&2
    exit 2
fi
exec cargo audit "$@"
