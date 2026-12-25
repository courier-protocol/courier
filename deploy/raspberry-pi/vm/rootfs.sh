#!/bin/sh
# Builds the kernel and the root file system of the test machine, inside the image
# courier-pi-build. vm-test.sh calls it. Output: /out/zImage, /out/root.cpio.gz
#
# The userland is Debian 11 for armhf, like 32-bit Raspberry Pi OS 11: glibc 2.31,
# BlueZ 5.55, dbus, systemd 247. The packages are unpacked and not configured.
set -eu
R=/tmp/root
mkdir -p $R /tmp/state/lists/partial /tmp/archives/partial
apt() {
    apt-get -qq -o APT::Architecture=armhf -o APT::Architectures=armhf \
        -o Dir::State::status=/dev/null -o Dir::State::lists=/tmp/state/lists \
        -o Dir::Cache::archives=/tmp/archives "$@"
}
apt update
apt install -y -d --no-install-recommends \
    libc6 libgcc-s1 libdbus-1-3 dbus bluez busybox-static kmod systemd bash coreutils \
    linux-image-armmp >/dev/null
for p in /tmp/archives/*.deb; do
    case $p in
        */linux-image-5*) dpkg-deb -x "$p" /tmp/kernel ;;
        */initramfs* | */linux-base* | */perl* | */udev*) ;;
        *) dpkg-deb -x "$p" $R ;;
    esac
done
cp /tmp/kernel/boot/vmlinuz-* /out/zImage
V=$(ls /tmp/kernel/lib/modules)
for d in net/bluetooth net/rfkill net/core crypto lib arch/arm/crypto drivers/bluetooth \
    drivers/virtio drivers/net/virtio_net.ko drivers/net/net_failover.ko \
    drivers/char/hw_random; do
    [ -e "/tmp/kernel/lib/modules/$V/kernel/$d" ] || continue
    mkdir -p "$R/lib/modules/$V/kernel/$(dirname $d)"
    cp -r "/tmp/kernel/lib/modules/$V/kernel/$d" "$R/lib/modules/$V/kernel/$d"
done
cp /tmp/kernel/lib/modules/"$V"/modules.builtin* /tmp/kernel/lib/modules/"$V"/modules.order \
    "$R/lib/modules/$V/"
depmod -b $R "$V"
printf 'root:x:0:0::/:/bin/sh\nmessagebus:x:100:100::/:/bin/false\ncourier-gateway:x:101:101::/:/bin/false\n' \
    >$R/etc/passwd
printf 'root:x:0:\nmessagebus:x:100:\ncourier-gateway:x:101:\nbluetooth:x:102:\n' >$R/etc/group
echo 0123456789abcdef0123456789abcdef >$R/etc/machine-id
mkdir -p $R/proc $R/sys $R/dev $R/run $R/tmp $R/var/lib/bluetooth $R/etc/default
cp /src/vm/init $R/init
U=$R/etc/systemd/system
W=$U/multi-user.target.wants
mkdir -p $W
cp /src/courier-gateway.service $U/
cat >$U/btattach.service <<'EOF'
[Service]
ExecStart=/usr/bin/btattach -B /dev/ttyS0 -P h4 -N
EOF
cat >$U/btmon.service <<'EOF'
[Service]
ExecStart=/usr/bin/btmon
StandardOutput=tty
TTYPath=/dev/console
EOF
# Restarts bluetoothd when the test provides the file `restart`.
cat >$U/restart-test.service <<'EOF'
[Service]
EnvironmentFile=/etc/default/test
ExecStart=/bin/busybox sh -c 'until /bin/busybox wget -q -O /dev/null ${FILES}/restart; do /bin/busybox sleep 2; done; \
    systemctl stop bluetooth; /bin/busybox sleep 3; systemctl start bluetooth'
EOF
# As `systemctl enable` does.
mkdir -p $U/bluetooth.service.wants
ln -s /etc/systemd/system/courier-gateway.service $U/bluetooth.service.wants/
ln -s /etc/systemd/system/restart-test.service $W/
ln -s /etc/systemd/system/btattach.service /etc/systemd/system/courier-gateway.service \
    /lib/systemd/system/bluetooth.service $W/
ln -sf /lib/systemd/system/multi-user.target $U/default.target
for u in getty@tty1 serial-getty@ttyAMA0 systemd-timesyncd systemd-logind; do
    ln -s /dev/null "$U/$u.service"
done
chmod 755 $R/init
(cd $R && rm -rf usr/share/doc usr/share/man usr/share/locale &&
    find . | cpio -o -H newc --quiet | gzip -1) >/out/root.cpio.gz
ls -l /out/zImage /out/root.cpio.gz
