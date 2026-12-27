#!/bin/sh
# The checks of this repository. The workflow ci.yml calls the same script, one step per job.
#
#   scripts/ci.sh [step...]        default: lint test embedded
#
#   lint       format and clippy
#   test       all tests of the workspace
#   embedded   device crates and example firmware for a Cortex-M4F. Needs an ARM C compiler and
#              the Rust target thumbv7em-none-eabihf
#   msrv       build with the oldest supported Rust, the value rust-version of Cargo.toml.
#              Needs rustup
set -eu
cd "$(dirname "$0")/.."
[ $# -gt 0 ] || set -- lint test embedded
for step in "$@"; do
    echo "--- $step"
    case $step in
    lint)
        cargo fmt --check
        cargo clippy --locked --workspace --all-targets -- -D warnings
        ;;
    test) cargo test --locked --workspace ;;
    embedded) scripts/check-embedded.sh --locked ;;
    msrv)
        rust=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' Cargo.toml)
        rustup toolchain install "$rust" --profile minimal
        cargo "+$rust" check --locked --workspace
        ;;
    *)
        echo "unknown step $step" >&2
        exit 2
        ;;
    esac
done
echo "PASS $*"
