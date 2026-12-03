#!/bin/sh
# Installs Mahan Router in hosted mode on a Tozed / ZLT modem (X28 Pro and
# relatives: MediaTek, OpenWrt-based vendor firmware) so that it starts at
# every boot.
#
#   sh install.sh        run on the modem, in the directory that holds
#                        mahan-agent and mrctl (and, for tunnels, sing-box
#                        and/or rozaneh)
#   BRANDING_ONLY=1 sh install.sh
#                        no Mahan Router: only the start-up hook that puts
#                        the files of $D/web and $D/rootfs (a look for the
#                        firmware's own page, the SSH banner) back at each
#                        boot. The firmware's services all keep running.
#
# How it survives a reboot: the root file system of this firmware lives in
# memory, so nothing put under /etc stays. But at boot the firmware unpacks
# /data/sysupgrade.tgz over / and then deletes it (its own way of keeping
# settings across an upgrade). We put a tiny archive there that holds one
# hotplug script; the script starts /data/mahan-router/boot.sh, which puts
# the archive back for the next boot and starts the agent.
#
# Everything lives in /data/mahan-router. Nothing of the firmware is
# changed or replaced. uninstall.sh takes it all out again.
set -e
D=/data/mahan-router
PORT=${PANEL_PORT:-8443}
SRC=$(cd "$(dirname "$0")" && pwd)

[ -d /data ] && grep -q "sysupgrade.tgz" /etc/init.d/1restore 2>/dev/null || {
	echo "This firmware does not unpack /data/sysupgrade.tgz at boot; this installer is not for it." >&2
	exit 1
}
if [ -z "$BRANDING_ONLY" ]; then
	[ -x "$SRC/mahan-agent" ] || { echo "mahan-agent is not in $SRC" >&2; exit 1; }
	"$SRC/mahan-agent" -h 2>&1 | grep -q -- "-platform" || { echo "this mahan-agent has no hosted mode (or does not run on this CPU)" >&2; exit 1; }
fi
if [ -f /data/sysupgrade.tgz ] && ! cmp -s /data/sysupgrade.tgz "$D/boot-hook.tgz" 2>/dev/null; then
	echo "/data/sysupgrade.tgz exists and is not ours (a firmware upgrade in progress?). Reboot once and run this again." >&2
	exit 1
fi

# stop a running copy
[ -f /tmp/mahan-router.pid ] && kill "$(cat /tmp/mahan-router.pid)" 2>/dev/null || true
for p in $(pidof mahan-agent); do kill "$p" 2>/dev/null || true; done
sleep 2

mkdir -p "$D/bin" "$D/state"
chmod 700 "$D"
if [ -n "$BRANDING_ONLY" ]; then touch "$D/branding-only"; else rm -f "$D/branding-only"; fi
for f in mahan-agent mrctl sing-box rozaneh; do
	if [ -f "$SRC/$f" ] && [ "$SRC" != "$D/bin" ]; then
		cp "$SRC/$f" "$D/bin/$f.new" && mv "$D/bin/$f.new" "$D/bin/$f" && chmod 755 "$D/bin/$f"
		echo "installed $f"
	fi
done
echo "$PORT" > "$D/panel-port"
# keep the uninstaller on /data when it came along (a copy in /tmp is gone
# after a reboot; the modem tool puts its own there)
if [ -f "$SRC/uninstall.sh" ] && [ "$SRC/uninstall.sh" != "$D/uninstall.sh" ]; then
	cp "$SRC/uninstall.sh" "$D/uninstall.sh.new" && chmod 755 "$D/uninstall.sh.new" && mv "$D/uninstall.sh.new" "$D/uninstall.sh"
fi

cat > "$D/boot.sh" <<'BOOT'
#!/bin/sh
# Mahan Router (hosted): started once per boot by the hotplug hook.
D=/data/mahan-router
mkdir /tmp/mahan-router.lock 2>/dev/null || exit 0
echo "$(date) boot.sh started by ${1:-hand}" >> /tmp/mahan-router-boot.log

# Put the hook back for the next boot. The firmware deletes the archive
# when it has unpacked it, which may be a moment after the hook fired:
# wait first, then make sure the file stays.
(
	sleep 20
	n=0
	while [ $n -lt 6 ]; do
		if ! cmp -s "$D/boot-hook.tgz" /data/sysupgrade.tgz; then
			cp "$D/boot-hook.tgz" /data/sysupgrade.tgz.mr && mv /data/sysupgrade.tgz.mr /data/sysupgrade.tgz
			sync
			echo "$(date) hook archive put back" >> /tmp/mahan-router-boot.log
		fi
		sleep 10
		n=$((n + 1))
	done
) &

# Optional changes to the firmware's own web page (colours, logo, a link
# to this panel): every file under $D/web replaces the file of the same
# path under the web root, which lives in memory and is fresh at each
# boot. A file is only replaced while the firmware's original (in /rom)
# is still the one the change was made for ($D/web/.orig-md5: "md5 path"
# per line), so a firmware upgrade cannot end up with a broken page.
# The same goes for other files of the firmware's root file system (the
# SSH banner in /etc/banner, for example): files under $D/rootfs, with
# their own .orig-md5.
for W in "$D/web" "$D/rootfs"; do
	[ -d "$W" ] || continue
	if [ "$W" = "$D/rootfs" ]; then ROOT=""; else ROOT=$(cat "$W/.root" 2>/dev/null || echo /tzwww); fi
	(cd "$W" && find . -type f) | while read -r f; do
		f=${f#./}
		case "$f" in .*) continue ;; esac
		if [ -f "/rom$ROOT/$f" ]; then
			want=""
			while read -r sum path; do [ "$path" = "$f" ] && want=$sum; done < "$W/.orig-md5"
			have=$(md5sum < "/rom$ROOT/$f" | cut -d" " -f1)
			if [ -z "$want" ] || [ "$want" != "$have" ]; then
				echo "$(date) ${W##*/}: $f left alone (the firmware's file changed)" >> /tmp/mahan-router-boot.log
				continue
			fi
		fi
		mkdir -p "$(dirname "$ROOT/$f")"
		cp -p "$W/$f" "$ROOT/$f.mr" && { [ -n "$ROOT" ] && chmod 775 "$ROOT/$f.mr"; mv "$ROOT/$f.mr" "$ROOT/$f"; }
	done
	echo "$(date) ${W##*/}: changes applied" >> /tmp/mahan-router-boot.log
done
# Our own sign-in for SSH. /etc lives in memory and comes from the
# firmware image at every boot, where root and admin have the same password
# on every modem and every modem has the same SSH host key. $D/shadow holds
# "user:hash" lines (just root; admin stays on the firmware default) put into
# /etc/shadow; $D/ssh holds this modem's own host key. Both live on /data, so
# a factory reset keeps them.
if [ -s "$D/shadow" ]; then
	while IFS=: read -r u h || [ -n "$u" ]; do
		[ -n "$u" ] && [ -n "$h" ] || continue
		grep -q "^$u:" /etc/shadow || continue
		awk -F: -v OFS=: -v u="$u" -v h="$h" '$1 == u { $2 = h } { print }' /etc/shadow > /etc/shadow.mr && chmod 600 /etc/shadow.mr && mv /etc/shadow.mr /etc/shadow
	done < "$D/shadow"
	echo "$(date) own sign-in password set" >> /tmp/mahan-router-boot.log
fi
if [ -s "$D/ssh/dropbear_rsa_host_key" ] && ! cmp -s "$D/ssh/dropbear_rsa_host_key" /etc/dropbear/dropbear_rsa_host_key; then
	cp "$D/ssh/dropbear_rsa_host_key" /etc/dropbear/dropbear_rsa_host_key.mr && chmod 600 /etc/dropbear/dropbear_rsa_host_key.mr && mv /etc/dropbear/dropbear_rsa_host_key.mr /etc/dropbear/dropbear_rsa_host_key
	/etc/init.d/dropbear restart >/dev/null 2>&1
	echo "$(date) own SSH host key set" >> /tmp/mahan-router-boot.log
fi

# Settings that outlive a factory reset: $D/keep.conf has firmware settings
# (mdlcfg keys), one KEY=VALUE per line. A reset of the firmware's settings
# leaves /data alone but takes our mark MR_KEEP_MARK out of the firmware's
# settings: then every line is put back. Lines starting with "!" (the SIM
# operator lock and the page language) are also re-applied on every boot and
# every minute, so neither an ordinary reboot nor the firmware's own page can
# take them off. When the LAN address or DHCP had to be put back, the modem
# restarts once to use them.
keep_log() { # also on /data ($D/keep.log, last 100 lines): it outlives the restart
	echo "$(date) $*" >> /tmp/mahan-router-boot.log
	echo "$(date) $*" >> "$D/keep.log"
	[ "$(wc -l < "$D/keep.log")" -gt 100 ] && tail -n 100 "$D/keep.log" > "$D/keep.log.new" && mv "$D/keep.log.new" "$D/keep.log"
}
keep_apply() { # all | always: prints the keys it changed
	ch=""
	while IFS= read -r l || [ -n "$l" ]; do
		case "$l" in "" | \#*) continue ;; esac
		al=""
		case "$l" in !*) al=1; l=${l#!} ;; esac
		[ "$1" = always ] && [ -z "$al" ] && continue
		k=${l%%=*}
		v=${l#*=}
		if [ "$k" = SYS_LANGUAGE ] && [ "$v" = fa ] && ! grep -q 'fa:{' /tzwww/js/language_list.js 2>/dev/null; then continue; fi
		[ "$(mdlcfg -g "$k" 2>/dev/null)" = "$v" ] && continue
		mdlcfg -a "$k=$v" >/dev/null 2>&1 && ch="$ch $k"
	done < "$D/keep.conf"
	[ -n "$ch" ] && mdlcfg -c >/dev/null 2>&1
	echo "$ch"
}
# SSH (dropbear) is for LAN-side management only. The firmware already drops
# port 22 on the active cellular interface; this drops it on every cellular
# interface (ccmni+) and is put back here in case the firmware rebuilds its
# firewall. The LAN bridge (br0) is left open.
ssh_wan_lock() {
	for ipt in iptables ip6tables; do
		command -v "$ipt" >/dev/null 2>&1 || continue
		"$ipt" -D INPUT -p tcp --dport 22 -i ccmni+ -j DROP 2>/dev/null
		"$ipt" -I INPUT -p tcp --dport 22 -i ccmni+ -j DROP 2>/dev/null
	done
}
if [ -f "$D/keep.conf" ]; then
	n=0
	while [ $n -lt 60 ] && [ -z "$(mdlcfg -g USR_DHCP_LAN_IP 2>/dev/null)" ]; do sleep 2; n=$((n + 1)); done
	if [ "$(mdlcfg -g MR_KEEP_MARK 2>/dev/null)" != 1 ]; then
		ch=$(keep_apply all)
		mdlcfg -a MR_KEEP_MARK=1 >/dev/null 2>&1 && mdlcfg -c >/dev/null 2>&1
		keep_log "kept settings checked after a reset:${ch:- nothing to put back}"
	else
		ch=$(keep_apply always)
		[ -n "$ch" ] && keep_log "kept settings put back:$ch"
	fi
	case "$ch " in
	*" USR_DHCP_"* | *" USR_LAN_"*)
		r=$(cat "$D/keep-reboots" 2>/dev/null || echo 0)
		if [ "$r" -lt 2 ]; then
			echo $((r + 1)) > "$D/keep-reboots"
			# the hook archive first, or the next boot would not start us
			cp "$D/boot-hook.tgz" /data/sysupgrade.tgz.mr && mv /data/sysupgrade.tgz.mr /data/sysupgrade.tgz
			sync
			keep_log "LAN settings put back, restarting once to use them"
			reboot
			exit 0
		fi
		keep_log "LAN settings still differ after $r restarts; left as they are"
		;;
	*) rm -f "$D/keep-reboots" ;;
	esac
	case "$ch" in *SYS_LOCK_OPERATOR*) /etc/init.d/dialer restart >/dev/null 2>&1 ;; esac
	case "$ch" in *SYS_TELNET_SWITCH*) /etc/init.d/telnetd restart >/dev/null 2>&1 ;; esac
	mkdir /tmp/mahan-keep.lock 2>/dev/null && (
		while sleep 60; do
			[ -f "$D/keep.conf" ] || exit 0
			ssh_wan_lock
			ch=$(keep_apply always)
			[ -z "$ch" ] && continue
			keep_log "kept settings put back:$ch"
			case "$ch" in *SYS_LOCK_OPERATOR*) /etc/init.d/dialer restart >/dev/null 2>&1 ;; esac
			case "$ch" in *SYS_TELNET_SWITCH*) /etc/init.d/telnetd restart >/dev/null 2>&1 ;; esac
		done
	) >/dev/null 2>&1 &
fi
ssh_wan_lock # once at boot, before the first keep cycle

# The Persian page language needs our language list; if that file was left
# alone (a new firmware), the page would come up empty: use English.
if [ "$(mdlcfg -g SYS_LANGUAGE 2>/dev/null)" = "fa" ] && ! grep -q 'fa:{' /tzwww/js/language_list.js 2>/dev/null; then
	mdlcfg -a SYS_LANGUAGE=en >/dev/null && mdlcfg -c >/dev/null
	echo "$(date) page language fa not available, set to en" >> /tmp/mahan-router-boot.log
fi

# Branding only (no Mahan Router): the firmware keeps all its services.
[ -f "$D/branding-only" ] && exit 0

# Safety net. The replacement /etc/init.d/tzproc (dropped by the rootfs
# overlay above) keeps the vendor management stack off, but if the
# overlay has not yet landed when procd runs tzproc, the stock one will
# bring those services up anyway. Thirty and sixty seconds after boot
# we tear them down, so the modem ends in the same shape either way.
# Each service is one the replacement tzproc never starts, so losing
# them here is not losing anything the panel relies on.
(
	for d in 30 30; do
		sleep $d
		for s in lan_mgr wan_mgr vpn_mgr firewalltools flow_control net_monitor wifidog \
			sms_mgr lanrecord tz_phone tzphonebook slic_server wifidog \
			fota usp netcwmpd routemanger macwriter cron_controller \
			cron_master telnetd; do
			[ -x /etc/init.d/$s ] && /etc/init.d/$s stop
		done
		killall -9 mini_httpd siproxd snmpd wifidog 2>/dev/null
		# the firmware's dnsmasq only (ours runs with its own config file)
		for p in $(pidof dnsmasq); do
			grep -q /tmp/dnsmasq.conf /proc/$p/cmdline 2>/dev/null && kill -9 $p
		done
	done
	echo "$(date) safety-net teardown done" >> /tmp/mahan-router-boot.log
) >/dev/null 2>&1 &

# Wait for the firmware to finish bringing up the LAN.
n=0
while [ $n -lt 90 ] && ! [ -d /sys/class/net/br0 ]; do sleep 2; n=$((n + 1)); done
sleep 5

PORT=$(cat "$D/panel-port" 2>/dev/null || echo 8443)
# This shell stays as the agent's keeper; uninstall.sh stops it by this pid.
echo $$ > /tmp/mahan-router.pid
while :; do
	[ -f /tmp/mahan-agent.log ] && [ "$(wc -c < /tmp/mahan-agent.log)" -gt 1000000 ] && mv /tmp/mahan-agent.log /tmp/mahan-agent.log.1
	"$D/bin/mahan-agent" -platform hosted -state "$D/state" -socket /tmp/mahan-agent.sock \
		-panel-listen ":$PORT" -panel-cert "$D/panel.crt" -panel-key "$D/panel.key" \
		-panel-users "$D/panel-users.json" -token-file "$D/api-token" >> /tmp/mahan-agent.log 2>&1
	echo "$(date) agent exited ($?), starting again in 5 seconds" >> /tmp/mahan-router-boot.log
	sleep 5
done
BOOT
chmod 755 "$D/boot.sh"

# The hook: one small script per hotplug type that this firmware fires
# during boot. It only starts boot.sh, which runs once per boot.
T=/tmp/mahan-hook.$$
mkdir -p "$T/etc/hotplug.d/net" "$T/etc/hotplug.d/iface"
cat > "$T/etc/hotplug.d/net/99-mahan-router" <<'HOOK'
# Mahan Router (hosted): start at boot. Removed by uninstall.sh.
[ -x /data/mahan-router/boot.sh ] && [ ! -d /tmp/mahan-router.lock ] && /data/mahan-router/boot.sh "hotplug $HOTPLUG_TYPE $DEVICENAME" >/dev/null 2>&1 &
HOOK
cp "$T/etc/hotplug.d/net/99-mahan-router" "$T/etc/hotplug.d/iface/99-mahan-router"
(cd "$T" && tar -czf "$D/boot-hook.tgz.new" etc)
mv "$D/boot-hook.tgz.new" "$D/boot-hook.tgz"
rm -f "$T/etc/hotplug.d/net/99-mahan-router" "$T/etc/hotplug.d/iface/99-mahan-router"
rmdir "$T/etc/hotplug.d/net" "$T/etc/hotplug.d/iface" "$T/etc/hotplug.d" "$T/etc" "$T"

# for this boot: the hook files and the archive for the next one
tar -xzf "$D/boot-hook.tgz" -C /
cp "$D/boot-hook.tgz" /data/sysupgrade.tgz.mr && mv /data/sysupgrade.tgz.mr /data/sysupgrade.tgz
sync

# ZLT X28 Pro: our own start-up file (tzproc), when it lies next to this
# script. It starts only what the 5G radio, Wi-Fi and SSH need and leaves the
# vendor's LAN/WAN/firewall/web/telephony services off, since Mahan Router
# does the networking. Only for the firmware it was made for (the md5 of the
# original in /rom); boot.sh puts it in place at every boot, from the next
# boot on. Without it those services are stopped 30-60 s after each boot.
TZ_MD5=a9e1792107378d41209b722990c4ce9b
TZ=""
if [ -z "$BRANDING_ONLY" ] && [ -f "$SRC/tzproc" ] && [ "$SRC" != "$D/bin" ]; then
	if [ -f /rom/etc/init.d/tzproc ] && [ "$(md5sum < /rom/etc/init.d/tzproc | cut -d" " -f1)" = "$TZ_MD5" ]; then
		mkdir -p "$D/rootfs/etc/init.d"
		cp "$SRC/tzproc" "$D/rootfs/etc/init.d/tzproc.new" && chmod 755 "$D/rootfs/etc/init.d/tzproc.new"
		mv "$D/rootfs/etc/init.d/tzproc.new" "$D/rootfs/etc/init.d/tzproc"
		touch "$D/rootfs/.orig-md5"
		grep -v " etc/init.d/tzproc$" "$D/rootfs/.orig-md5" > "$D/rootfs/.orig-md5.new" || true
		echo "$TZ_MD5 etc/init.d/tzproc" >> "$D/rootfs/.orig-md5.new"
		mv "$D/rootfs/.orig-md5.new" "$D/rootfs/.orig-md5"
		sync
		TZ=installed
	else
		TZ=skipped
	fi
fi

rmdir /tmp/mahan-router.lock 2>/dev/null || true
"$D/boot.sh" install >/dev/null 2>&1 &
echo
if [ -n "$BRANDING_ONLY" ]; then
	echo "Start-up hook installed in $D (look of the firmware's page and SSH banner, no Mahan Router)."
	echo "Log: /tmp/mahan-router-boot.log"
	exit 0
fi
echo "Mahan Router (hosted) is installed in $D and starts at boot."
case "$TZ" in
installed) echo "Start-up file (tzproc) installed: restart the modem once (reboot) so it takes effect." ;;
skipped) echo "Start-up file (tzproc) left out: this firmware's original is not the one it was made for." ;;
esac
echo "Panel: https://<LAN address of this modem>:$PORT  (admin / mahan, change it at first sign-in)"
echo "Command line: $D/bin/mrctl --socket /tmp/mahan-agent.sock status"
echo "Logs: /tmp/mahan-agent.log and /tmp/mahan-router-boot.log"
