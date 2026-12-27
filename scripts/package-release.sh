#!/bin/sh
# Makes the files of a release from the programs of build-programs.sh:
#
#   scripts/package-release.sh <programs> <output directory>
#
#   courier-<version>-<system>.tar.gz    programs, licence, licences of the dependencies
#   courier-<version>-source.tar.gz      all files of this commit
#   courier-<version>-<crate>.cdx.json   SBOM (CycloneDX) of the programs of one crate, and of the
#                                        device library that courier-zephyr links
#   SHA256SUMS, NOTES.md
#
# <programs> has one directory programs-<system> for each system. Needs cargo-cyclonedx and
# cargo-about.
set -eu
cd "$(dirname "$0")/.."
programs=$(cd "${1:?directory with the programs}" && pwd)
mkdir -p "${2:?output directory}"
out=$(cd "$2" && pwd)
version=$(scripts/release.sh version)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cargo about generate --locked --workspace --all-features about.hbs >"$work/THIRD-PARTY.txt"

for crate in courier-demo courier-suit courier-seal courier-zephyr; do
    # The features of the build, and the target decides on the dependencies.
    case $crate in
    courier-demo) args="--target x86_64-unknown-linux-gnu" ;;
    courier-suit) args="--target x86_64-unknown-linux-gnu --features author" ;;
    courier-seal) args="--target x86_64-unknown-linux-gnu --features tool" ;;
    courier-zephyr) args="--target thumbv8m.main-none-eabihf --all-features" ;;
    esac
    # shellcheck disable=SC2086
    cargo cyclonedx --quiet --manifest-path "crates/$crate/Cargo.toml" --format json \
        --spec-version 1.5 --no-build-deps --override-filename release-sbom $args
    # Without the directory of the build.
    sed "s|file://$PWD|file:///courier|g" "crates/$crate/release-sbom.json" \
        >"$out/courier-$version-$crate.cdx.json"
    find crates -name release-sbom.json -delete
done

for dir in "$programs"/programs-*; do
    name=courier-$version-${dir##*/programs-}
    mkdir "$work/$name"
    cp "$dir"/* LICENSE "$work/THIRD-PARTY.txt" "$work/$name/"
    chmod 755 "$work/$name"/courier-*
    cat >"$work/$name/README.txt" <<T
Courier $version, command line programs. Alpha software, only for tests.

courier-setup, courier-server, courier-gateway   test server and gateway
courier-suit-tool                                 test releases of a firmware
courier-seal-tool                                 test of the content seal

Procedure: https://github.com/courier-protocol/courier/blob/v$version/docs/first-run.md
Linux: the programs need glibc 2.36 or later and libdbus-1.
T
    tar -C "$work" --owner=0 --group=0 --numeric-owner -czf "$out/$name.tar.gz" "$name"
done
git archive --prefix="courier-$version/" -o "$out/courier-$version-source.tar.gz" HEAD
(cd "$out" && sha256sum courier-* >SHA256SUMS)
scripts/release.sh notes "v$version" >"$out/NOTES.md"
cat "$out/SHA256SUMS"
