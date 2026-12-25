#!/bin/sh
# Puts the C library of Debian 11 for armhf (glibc 2.31) and compiler wrappers that use it into
# the cache volume. A native_sim binary that is built with them runs on 32-bit Raspberry Pi OS 11.
# Run it inside the container of container.sh, then:
#   CROSS_COMPILE=/cache/debian11/bin/arm-linux-gnueabihf- BUILD=/cache/build/native_sim_debian11 \
#       zephyr/scripts/build-native-sim-armv7.sh
set -eu
D=/cache/debian11
ROOT=$D/sysroot
[ ! -x $D/bin/arm-linux-gnueabihf-gcc ] || exit 0
MIRROR=${DEBIAN_MIRROR:-http://archive.debian.org/debian}
mkdir -p $ROOT $D/bin $D/deb
cd $D/deb
curl -sSf "$MIRROR/dists/bullseye/main/binary-armhf/Packages.xz" | xz -d >Packages
for p in libc6 libc6-dev linux-libc-dev libgcc-s1; do
    # The mirror has no TLS. The hash is from the index of the same mirror: it finds a damaged
    # file, not an attack. The result is for tests.
    set -- $(awk -v p=$p '$1 == "Package:" { on = ($2 == p) }
        on && $1 == "Filename:" { f = $2 } on && $1 == "SHA256:" { print f, $2; exit }' Packages)
    curl -sSf "$MIRROR/$1" -o $p.deb
    echo "$2  $p.deb" | sha256sum -c - >/dev/null
    dpkg-deb -x $p.deb $ROOT
done
# Absolute links would point to the libraries of the container.
find $ROOT -type l | while read -r l; do
    t=$(readlink "$l")
    case $t in /*) ln -sf "$ROOT$t" "$l" ;; esac
done
# The compiler of Ubuntu looks into its own C library first. These options change the order.
L=$ROOT/usr/lib/arm-linux-gnueabihf
I="-isystem $ROOT/usr/include/arm-linux-gnueabihf -isystem $ROOT/usr/include"
for t in ar as cpp gcc g++ ld nm objcopy objdump ranlib readelf size strip; do
    case $t in
        gcc | g++) flag="--sysroot=$ROOT -B$L/ -L$L -L$ROOT/lib/arm-linux-gnueabihf -static-libgcc $I" ;;
        cpp) flag="--sysroot=$ROOT $I" ;;
        ld) flag="--sysroot=$ROOT" ;;
        *) flag="" ;;
    esac
    printf '#!/bin/sh\nexec /usr/bin/arm-linux-gnueabihf-%s %s "$@"\n' $t "$flag" \
        >$D/bin/arm-linux-gnueabihf-$t
    chmod +x $D/bin/arm-linux-gnueabihf-$t
done
