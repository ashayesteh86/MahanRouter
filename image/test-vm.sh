#!/usr/bin/env bash
# Boots the ISO in QEMU and checks the real services (networkd, nftables,
# Kea, Unbound) from a LAN client. Works without KVM (slow TCG emulation).
#
#   sudo image/test-vm.sh [live|install|all]
#   sudo ARCH=arm64 image/test-vm.sh [live|install|all]
#
# NICs: ether1 = e1000 on QEMU user-net (WAN, DHCP 10.0.2.15, internet via host)
#       ether2 = vmxnet3 (the VMware NIC) on a tap inside netns "mrvm" (LAN)
# arm64 runs on QEMU's "virt" machine with UEFI (AAVMF) and virtio devices;
# without KVM on an arm64 host it is emulated, which takes much longer.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DIST=$ROOT/dist/iso
ARCH=${ARCH:-amd64}
ISO=$(ls -t "$DIST"/mahan-router-*-"$ARCH".iso | head -1)
if [ "$ARCH" = arm64 ]; then
  KERNEL=$DIST/vmlinuz-arm64 INITRD=$DIST/initrd-arm64.img CONSOLE="console=ttyAMA0" DISKDEV=/dev/vda
  AAVMF=/usr/share/AAVMF
else
  KERNEL=$DIST/vmlinuz INITRD=$DIST/initrd.img CONSOLE="console=tty0 console=ttyS0,115200" DISKDEV=/dev/sda
fi
MODE=${1:-all}
WORK=$(mktemp -d /var/tmp/mahan-vm.XXXXXX)
NS=mrvm-$ARCH TAP=mrtap-$ARCH # per architecture, so both tests can run at once
ACCEL=tcg; [ -e /dev/kvm ] && [ "$(uname -m)" = "$([ "$ARCH" = arm64 ] && echo aarch64 || echo x86_64)" ] && ACCEL=kvm
PASS=0 FAIL=0
QPID=""
SUF=""; [ "$ARCH" = amd64 ] || SUF="-$ARCH"

cleanup() {
  [ -n "$QPID" ] && kill "$QPID" 2>/dev/null
  ip netns pids $NS 2>/dev/null | xargs -r kill 2>/dev/null
  ip netns del $NS 2>/dev/null
  ip link del $TAP 2>/dev/null
}
trap 'cleanup; rm -rf "$WORK"' EXIT
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }
expect_log() { if grep -qE "$2" "$3"; then ok "$1"; else bad "$1"; fi; }

lan_up() {
  cleanup
  ip tuntap add $TAP mode tap
  ip link set $TAP up
}

# Move the tap into the client namespace once QEMU holds it open.
lan_client() {
  ip netns add $NS
  ip link set $TAP netns $NS
  ip netns exec $NS ip link set lo up
  ip netns exec $NS ip link set $TAP up
}

qemu() { # extra args...
  if [ "$ARCH" = arm64 ]; then
    local cpu=cortex-a72; [ $ACCEL = kvm ] && cpu=host
    qemu-system-aarch64 -machine virt,accel=$ACCEL -cpu $cpu -smp 4 -m 2048 \
      -display none -serial file:"$WORK/serial.log" \
      -netdev user,id=wan -device virtio-net-pci,netdev=wan,mac=52:54:00:aa:00:01 \
      -netdev tap,id=lan,ifname=$TAP,script=no,downscript=no -device virtio-net-pci,netdev=lan,mac=52:54:00:aa:00:02 \
      "$@" &
  else
    qemu-system-x86_64 -machine q35,accel=$ACCEL -cpu max -smp 4 -m 2048 \
      -display none -serial file:"$WORK/serial.log" \
      -netdev user,id=wan -device e1000,netdev=wan,mac=52:54:00:aa:00:01 \
      -netdev tap,id=lan,ifname=$TAP,script=no,downscript=no -device vmxnet3,netdev=lan,mac=52:54:00:aa:00:02 \
      "$@" &
  fi
  QPID=$!
}

# The ISO as a CD and the test disk, on what each machine type has.
cd_args() {
  if [ "$ARCH" = arm64 ]; then
    echo "-device virtio-scsi-pci,id=scsi -drive file=$ISO,if=none,id=cd,media=cdrom,readonly=on -device scsi-cd,drive=cd,bus=scsi.0"
  else
    echo "-cdrom $ISO"
  fi
}
disk_args() {
  if [ "$ARCH" = arm64 ]; then
    echo "-drive file=$WORK/disk.qcow2,if=none,id=d0 -device virtio-blk-pci,drive=d0"
  else
    echo "-drive file=$WORK/disk.qcow2,if=none,id=d0 -device ahci,id=ahci -device ide-hd,drive=d0,bus=ahci.0"
  fi
}
uefi_args() { # arm64 firmware with its own variable store
  [ -f "$WORK/aavmf-vars.fd" ] || cp $AAVMF/AAVMF_VARS.fd "$WORK/aavmf-vars.fd"
  echo "-drive if=pflash,format=raw,readonly=on,file=$AAVMF/AAVMF_CODE.fd -drive if=pflash,format=raw,file=$WORK/aavmf-vars.fd"
}

wait_for() { # pattern timeout_seconds
  local end=$((SECONDS + $2))
  while [ $SECONDS -lt $end ]; do
    grep -qE "$1" "$WORK/serial.log" 2>/dev/null && return 0
    kill -0 "$QPID" 2>/dev/null || return 1
    sleep 5
  done
  return 1
}

check_lan() {
  echo "  .. LAN client: DHCP from Kea"
  ip netns exec $NS timeout 400 dhcpcd -4 -1 -t 390 -w --noipv4ll --nohook resolv.conf $TAP >"$WORK/dhcp.log" 2>&1
  local ip; ip=$(ip netns exec $NS ip -4 -br addr show $TAP | awk '{print $3}')
  if [[ "$ip" == 192.168.88.* ]]; then
    ok "LAN client got DHCP lease $ip"
  else
    bad "LAN client got no DHCP lease"; tail -5 "$WORK/dhcp.log"
  fi
  if ip netns exec $NS ping -c2 -W3 192.168.88.1 >/dev/null; then ok "ping router 192.168.88.1"; else bad "ping router"; fi
  if ip netns exec $NS dig +time=5 +tries=3 @192.168.88.1 deb.debian.org A +short | grep -qE '^[0-9.]+$'; then
    ok "Unbound on router resolves for LAN"
  else bad "DNS via router"; fi
  # the panel makes its certificate on first start: slow when emulated
  for _ in $(seq 1 24); do ip netns exec $NS curl -sk -m 5 -o /dev/null https://192.168.88.1/ && break; sleep 5; done
  if ip netns exec $NS curl -sk -m 10 https://192.168.88.1/ | grep -q "Mahan Router"; then ok "web panel on https://192.168.88.1"; else bad "web panel"; fi
  if ip netns exec $NS curl -sk -m 10 -H 'Content-Type: application/json' -d '{"username":"admin","password":"mahan"}' https://192.168.88.1/panel/api/login | grep -q '"user":"admin"'; then
    ok "web panel login admin/mahan"
  else bad "web panel login"; fi
  if ip netns exec $NS curl -s -m 10 -o /dev/null -w '%{http_code}' http://192.168.88.1/ | grep -q 301; then ok "http redirects to https"; else bad "http redirect"; fi
  local web; web=$(getent ahostsv4 deb.debian.org | awk 'NR==1{print $1}')
  if ip netns exec $NS timeout 20 curl -s -o /dev/null -f --resolve deb.debian.org:80:$web http://deb.debian.org/debian/; then
    ok "LAN client reaches internet through NAT"
  else bad "LAN client internet via NAT"; fi
}

check_report() { # label
  local log="$WORK/serial.log"
  sed -n '/MAHAN SELFTEST BEGIN/,/MAHAN SELFTEST END/p' "$log" > "$WORK/report-$1.txt"
  expect_log "$1: agent active"            '^mahan-agent +active'      "$WORK/report-$1.txt"
  expect_log "$1: networkd active"         '^systemd-networkd +active' "$WORK/report-$1.txt"
  expect_log "$1: kea active"              '^kea-dhcp4-server +active' "$WORK/report-$1.txt"
  expect_log "$1: unbound active"          '^unbound +active'          "$WORK/report-$1.txt"
  expect_log "$1: ports renamed ether1/2"  '^ether2 '                  "$WORK/report-$1.txt"
  expect_log "$1: WAN DHCP address"        '^ether1 +UP +10\.0\.2\.15' "$WORK/report-$1.txt"
  expect_log "$1: LAN bridge 192.168.88.1" '^bridge-lan +UP +192\.168\.88\.1/24' "$WORK/report-$1.txt"
  local m2 mb
  m2=$(awk '$1=="ether2"{print $3; exit}' "$WORK/report-$1.txt")
  mb=$(awk '$1=="bridge-lan"{print $3; exit}' "$WORK/report-$1.txt")
  if [ -n "$m2" ] && [ "$m2" = "$mb" ]; then ok "$1: bridge-lan uses ether2 MAC"; else bad "$1: bridge-lan MAC '$mb' != ether2 '$m2'"; fi
  expect_log "$1: clock correct"           "^clock $(date -u +%Y-%m-%d)" "$WORK/report-$1.txt"
  expect_log "$1: ssh active"              '^ssh +active'             "$WORK/report-$1.txt"
  expect_log "$1: firewall table loaded"   'table inet mahan'          "$WORK/report-$1.txt"
  expect_log "$1: factory default commit"  'factory default'          "$WORK/report-$1.txt"
  for b in accel-pppd sstpc pptp xl2tpd swanctl mahan-eoip openvpn frpc; do
    expect_log "$1: $b present" "^$b +present" "$WORK/report-$1.txt"
  done
  expect_log "$1: accel-ppp runs"          '^accel-ppp [0-9]'          "$WORK/report-$1.txt"
  expect_log "$1: no NetworkManager"       '^network-manager absent'   "$WORK/report-$1.txt"
  expect_log "$1: tunnel agent active"     '^mahan-tunnel +active'     "$WORK/report-$1.txt"
  expect_log "$1: tunnel key private"      '^tunnel-key 600 mahan-tunnel' "$WORK/report-$1.txt"
  expect_log "$1: frpc runs"               '^tunnel-frpc 0\.72\.1'     "$WORK/report-$1.txt"
  expect_log "$1: tunnel API answers"      '^tunnel-api .*"installed":true.*"enrolled":false' "$WORK/report-$1.txt"
  expect_log "$1: xl2tpd off by default"   '^xl2tpd +inactive'         "$WORK/report-$1.txt"
  cp "$WORK/report-$1.txt" "$DIST/selftest-$1$SUF.txt"
}

echo "ISO: $ISO  (accel: $ACCEL)"

if [ "$MODE" = live ] || [ "$MODE" = all ]; then
  if [ "$ARCH" = arm64 ]; then
    # The firmware must find GRUB on the ISO and GRUB must start the
    # installer: the other runs load the kernel directly.
    echo "== ISO boot through UEFI (GRUB menu to the installer)"
    lan_up
    qemu $(uefi_args) $(cd_args)
    sleep 2; lan_client
    if wait_for 'Mahan Router installer|no installable disk found' 1500; then ok "UEFI boots the ISO to the installer"; else bad "UEFI boot of the ISO"; tail -5 "$WORK/serial.log"; fi
    kill $QPID; wait $QPID 2>/dev/null; QPID=""
    cp "$WORK/serial.log" "$DIST/serial-isoboot-$ARCH.log"; rm -f "$WORK/aavmf-vars.fd"
  fi
  echo "== live boot (from CD)"
  : > "$WORK/serial.log"; lan_up
  qemu $(cd_args) -kernel "$KERNEL" -initrd "$INITRD" \
    -append "boot=live components mahan.selftest $CONSOLE"
  sleep 2; lan_client
  if wait_for 'Started.*mahan-agent|mahan-agent.service' 900; then ok "booted to mahan-agent"; else bad "boot"; fi
  check_lan
  wait_for 'MAHAN SELFTEST END' 600 && check_report live || bad "no selftest report (live)"
  kill $QPID; wait $QPID 2>/dev/null; QPID=""
  cp "$WORK/serial.log" "$DIST/serial-live$SUF.log"
fi

if [ "$MODE" = install ] || [ "$MODE" = all ]; then
  echo "== install to disk"
  qemu-img create -f qcow2 "$WORK/disk.qcow2" 8G >/dev/null
  lan_up
  qemu $(cd_args) -kernel "$KERNEL" -initrd "$INITRD" -no-reboot $(disk_args) \
    -append "boot=live components mahan.autoinstall=$DISKDEV mahan.selftest $CONSOLE"
  # -no-reboot: QEMU exits when the installer reboots.
  ( sleep 3600; kill $QPID 2>/dev/null ) & guard=$!
  wait "$QPID"; kill $guard 2>/dev/null; QPID=""
  expect_log "installer finished" "is installed on $DISKDEV" "$WORK/serial.log"
  cp "$WORK/serial.log" "$DIST/serial-install$SUF.log"

  FWS="bios uefi"; [ "$ARCH" = arm64 ] && FWS=uefi
  for fw in $FWS; do
    echo "== boot installed disk ($fw)"
    : > "$WORK/serial.log"; lan_up
    extra=()
    # BIOS run starts with a clock months off, like VMware often does:
    # DNSSEC then fails until mahan-timesync-bootstrap fixes the time.
    [ $fw = bios ] && extra=(-rtc base=2026-04-27T20:00:00)
    if [ $fw = uefi ] && [ "$ARCH" = arm64 ]; then
      extra=($(uefi_args))
    elif [ $fw = uefi ]; then
      cp /usr/share/OVMF/OVMF_VARS_4M.fd "$WORK/vars.fd"
      extra=(-drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd -drive if=pflash,format=raw,file="$WORK/vars.fd")
    fi
    qemu "${extra[@]}" $(disk_args)
    sleep 2; lan_client
    if wait_for 'MAHAN SELFTEST END' 1200; then check_report "disk-$fw"; else bad "no selftest report (disk $fw)"; tail -20 "$WORK/serial.log"; fi
    { [ $fw = bios ] || [ "$ARCH" = arm64 ]; } && check_lan
    kill $QPID; wait $QPID 2>/dev/null; QPID=""
  done
fi

cp "$WORK/serial.log" "$DIST/serial-last$SUF.log" 2>/dev/null
echo
echo "vm test: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
