#!/usr/bin/env bash
# Builds the Mahan Router live/installer ISO (Debian 12).
#
#   sudo image/build-iso.sh            -> dist/iso/mahan-router-<version>-amd64.iso (BIOS + UEFI)
#   sudo ARCH=arm64 image/build-iso.sh -> dist/iso/mahan-router-<version>-arm64.iso (UEFI)
#
# arm64 is for machines with UEFI firmware: virtual machines and servers.
# Single-board computers that boot with U-Boot need their own image. On an
# x86 host the arm64 build needs qemu-user-static (binfmt), which runs the
# arm64 programs of the image while it is put together.
#
# The ISO boots a live system (runs from RAM, nothing written to disk) and
# offers "Install to disk", which runs mahan-install.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${OUT:-$ROOT/dist/iso}
MIRROR=${MIRROR:-http://deb.debian.org/debian}
VERSION=$(git -C "$ROOT" describe --tags --always --dirty 2>/dev/null || echo dev)
WORK=$(mktemp -d /var/tmp/mahan-iso.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
ARCH=${ARCH:-amd64}
case $ARCH in
  amd64) BIN=$ROOT/bin; BOOT_PKGS=(grub-pc-bin grub-efi-amd64-bin) ;;
  arm64) BIN=$ROOT/bin/arm64; BOOT_PKGS=(grub-efi-arm64-bin) ;;
  *) echo "ARCH must be amd64 or arm64"; exit 1 ;;
esac

PACKAGES=(
  # base system
  systemd-sysv udev dbus kmod procps iproute2 iputils-ping less vim-tiny bash-completion
  ca-certificates curl openssh-server sudo locales
  linux-image-$ARCH firmware-linux-free live-boot
  # router services
  nftables kea-dhcp4-server unbound dns-root-data chrony frr ppp wireguard-tools git
  # PPTP / L2TP(/IPsec) / SSTP / OpenVPN; accel-ppp (servers) is added below
  pptp-linux sstp-client xl2tpd openvpn strongswan-swanctl charon-systemd libstrongswan-standard-plugins libcharon-extauth-plugins libcharon-extra-plugins libpcre2-8-0 libssl3 netbase
  # tools
  tcpdump ethtool pciutils conntrack dnsutils mtr-tiny
  # hypervisor guest tools
  open-vm-tools qemu-guest-agent
  # installer
  parted dosfstools e2fsprogs eject "${BOOT_PKGS[@]}" grub2-common efibootmgr
)

echo ">> building binaries ($VERSION, $ARCH)"
make -C "$ROOT" build frpc rozaneh sing-box accel-ppp VERSION="$VERSION" ARCH="$ARCH" >/dev/null
ACCEL=$(ls "$ROOT"/dist/cache/accel-ppp-*-deb12-"$ARCH".tar.gz)

# Rozaneh is optional (its source is private); install it when it was built.
ROZANEH_HOOK=()
if [ -x "$BIN/rozaneh" ]; then
  ROZANEH_HOOK=(--customize-hook="install -m755 '$BIN/rozaneh' \"\$1/usr/sbin/\"")
fi

echo ">> bootstrapping Debian 12 (this takes a few minutes)"
mmdebstrap --architectures="$ARCH" --variant=minbase --components=main,contrib,non-free-firmware \
  --include="$(IFS=,; echo "${PACKAGES[*]}")" \
  --customize-hook="cp -a '$ROOT/image/overlay/.' \"\$1/\"" \
  --customize-hook="install -m755 '$BIN/mahan-agent' '$BIN/mrctl' '$BIN/mahan-eoip' '$BIN/mahan-tunnel' '$BIN/frpc' '$BIN/sing-box' \"\$1/usr/sbin/\"" \
  "${ROZANEH_HOOK[@]}" \
  --customize-hook="tar -xzf '$ACCEL' -C \"\$1/\" --exclude=./etc --exclude=./usr/lib/systemd --exclude=./var" \
  --customize-hook="install -m644 '$ROOT/packaging/systemd/'*.service \"\$1/etc/systemd/system/\"" \
  --customize-hook="install -D -m644 '$ROOT/packaging/sysusers.d/mahan-tunnel.conf' \"\$1/usr/lib/sysusers.d/mahan-tunnel.conf\"" \
  --customize-hook="install -D -m644 '$BIN/frp-LICENSE' \"\$1/usr/share/doc/frpc/LICENSE\"" \
  --customize-hook="mkdir -p \"\$1/etc/mahan-router\" && echo '$VERSION' > \"\$1/etc/mahan-router/version\"" \
  --customize-hook="cp '$ROOT/image/configure-rootfs.sh' \"\$1/tmp/configure.sh\" && chroot \"\$1\" /bin/bash -e /tmp/configure.sh" \
  bookworm "$WORK/rootfs" "$MIRROR" "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] $MIRROR-security bookworm-security main" "deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] $MIRROR bookworm-updates main"

echo ">> assembling ISO tree"
ISO="$WORK/iso"
mkdir -p "$ISO/live" "$ISO/boot/grub"
cp "$WORK"/rootfs/boot/vmlinuz-* "$ISO/live/vmlinuz"
cp "$WORK"/rootfs/boot/initrd.img-* "$ISO/live/initrd.img"
NAME="mahan-router-$VERSION-$ARCH.iso"
mkdir -p "$OUT"
if [ "$ARCH" = amd64 ]; then
  cat > "$ISO/boot/grub/grub.cfg" <<EOF
set timeout=5
set default=0
insmod all_video
set gfxpayload=keep
serial --speed=115200
terminal_input console serial
terminal_output console serial
menuentry "Install Mahan Router to disk" {
  linux /live/vmlinuz boot=live components nomodeset mahan.install console=ttyS0,115200 console=tty0
  initrd /live/initrd.img
}
EOF
  mksquashfs "$WORK/rootfs" "$ISO/live/filesystem.squashfs" -comp xz -noappend -quiet -e boot/efi
  echo ">> writing $OUT/$NAME"
  grub-mkrescue -o "$OUT/$NAME" "$ISO" -- -volid MAHAN_ROUTER >/dev/null 2>&1
else
  # UEFI only. The firmware's console is the screen and, where the board
  # has one, the serial port; the kernel picks its console the same way.
  cat > "$ISO/boot/grub/grub.cfg" <<EOF
set timeout=5
set default=0
menuentry "Install Mahan Router to disk" {
  linux /live/vmlinuz boot=live components mahan.install
  initrd /live/initrd.img
}
EOF
  # GRUB for arm64 comes from the image itself (the build host may not
  # have it): one EFI program that finds the ISO by its label.
  cat > "$WORK/rootfs/tmp/embed.cfg" <<EOF
search --no-floppy --set=root --label MAHAN_ROUTER
set prefix=(\$root)/boot/grub
configfile /boot/grub/grub.cfg
EOF
  chroot "$WORK/rootfs" grub-mkimage -O arm64-efi -o /tmp/BOOTAA64.EFI -p /boot/grub -c /tmp/embed.cfg \
    part_gpt part_msdos iso9660 fat normal linux configfile search search_label echo gzio minicmd test all_video
  EFIIMG="$ISO/boot/grub/efi.img"
  truncate -s 8M "$EFIIMG"
  mkfs.vfat -n MAHAN-EFI "$EFIIMG" >/dev/null
  mmd -i "$EFIIMG" ::/EFI ::/EFI/BOOT
  mcopy -i "$EFIIMG" "$WORK/rootfs/tmp/BOOTAA64.EFI" ::/EFI/BOOT/BOOTAA64.EFI
  rm -f "$WORK/rootfs/tmp/BOOTAA64.EFI" "$WORK/rootfs/tmp/embed.cfg"
  mksquashfs "$WORK/rootfs" "$ISO/live/filesystem.squashfs" -comp xz -noappend -quiet -e boot/efi
  echo ">> writing $OUT/$NAME"
  # El Torito entry for CD/virtual CD, appended EFI partition for USB sticks.
  xorriso -as mkisofs -r -J -joliet-long -V MAHAN_ROUTER -o "$OUT/$NAME" \
    -e boot/grub/efi.img -no-emul-boot \
    -append_partition 2 0xef "$EFIIMG" -partition_cyl_align all "$ISO" >/dev/null 2>&1
fi
# keep kernel+initrd next to the ISO for automated QEMU tests (-kernel/-append)
if [ "$ARCH" = amd64 ]; then
  cp "$ISO/live/vmlinuz" "$ISO/live/initrd.img" "$OUT/"
else
  cp "$ISO/live/vmlinuz" "$OUT/vmlinuz-$ARCH"; cp "$ISO/live/initrd.img" "$OUT/initrd-$ARCH.img"
fi
(cd "$OUT" && sha256sum "$NAME" > "$NAME.sha256")
ls -lh "$OUT/$NAME"
