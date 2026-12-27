#!/bin/sh
# Builds the command line programs of a release.
#
#   scripts/build-programs.sh <output directory> [rust target...]
#
# Default: the target of this computer. With more than one target (macOS) the result is one
# universal program.
set -eu
cd "$(dirname "$0")/.."
out=${1:?output directory}
shift
[ $# -gt 0 ] || set -- "$(rustc -vV | sed -n 's/^host: //p')"
programs="courier-gateway courier-server courier-setup courier-suit-tool courier-seal-tool"
mkdir -p "$out"
for t in "$@"; do
    cargo build --release --locked --target "$t" -p courier-demo
    cargo build --release --locked --target "$t" -p courier-suit --features author
    cargo build --release --locked --target "$t" -p courier-seal --features tool
done
dir=${CARGO_TARGET_DIR:-target}
for p in $programs; do
    if [ $# -eq 1 ]; then
        cp "$dir/$1/release/$p" "$out/$p"
    else
        files=
        for t in "$@"; do files="$files $dir/$t/release/$p"; done
        # shellcheck disable=SC2086
        lipo -create $files -output "$out/$p"
    fi
done
ls -l "$out"
