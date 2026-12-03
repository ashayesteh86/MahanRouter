#!/bin/sh
# Removes a hosted Mahan Router install made by install.sh.
#
#   sh uninstall.sh           keeps the configuration (state) for a later install
#   sh uninstall.sh --purge   removes the configuration too
D=/data/mahan-router

[ -f /tmp/mahan-router.pid ] && kill "$(cat /tmp/mahan-router.pid)" 2>/dev/null
for p in $(pidof mahan-agent); do kill "$p" 2>/dev/null; done
sleep 6
# firewall chains, sets and routing rules
[ -x "$D/bin/mahan-agent" ] && "$D/bin/mahan-agent" -platform hosted -remove

# changes to the firmware's web page: put the originals back
for W in "$D/web" "$D/rootfs"; do
	[ -d "$W" ] || continue
	if [ "$W" = "$D/rootfs" ]; then ROOT=""; else ROOT=$(cat "$W/.root" 2>/dev/null || echo /tzwww); fi
	(cd "$W" && find . -type f) | while read -r f; do
		f=${f#./}
		case "$f" in .*) continue ;; esac
		if [ -f "/rom$ROOT/$f" ]; then cp -p "/rom$ROOT/$f" "$ROOT/$f"; else rm -f "$ROOT/$f"; fi
		rm -f "$W/$f"
	done
	rm -f "$W/.orig-md5" "$W/.root"
	find "$W" -depth -type d -exec rmdir {} \; 2>/dev/null
done
# the Persian page language came with those files: back to English
if [ "$(mdlcfg -g SYS_LANGUAGE 2>/dev/null)" = "fa" ]; then
	mdlcfg -a SYS_LANGUAGE=en >/dev/null
	mdlcfg -a SYS_LANGUAGE_SUPPORT=3 >/dev/null
	mdlcfg -c >/dev/null
fi

# our own sign-in: the firmware's password and host key again
if [ -s "$D/shadow" ]; then
	for u in $(cut -d: -f1 "$D/shadow"); do
		h=$(grep "^$u:" /rom/etc/shadow | cut -d: -f2)
		[ -n "$h" ] && awk -F: -v OFS=: -v u="$u" -v h="$h" '$1 == u { $2 = h } { print }' /etc/shadow > /etc/shadow.mr && chmod 600 /etc/shadow.mr && mv /etc/shadow.mr /etc/shadow
	done
fi
rm -f "$D/shadow"
if [ -d "$D/ssh" ]; then
	rm -rf "$D/ssh"
	cp /rom/etc/dropbear/dropbear_rsa_host_key /etc/dropbear/dropbear_rsa_host_key 2>/dev/null
	(sleep 3; /etc/init.d/dropbear restart) </dev/null >/dev/null 2>&1 &
fi

# settings kept across a factory reset: no longer kept
rm -f "$D/keep.conf" "$D/keep-reboots" "$D/keep.log"
mdlcfg -d MR_KEEP_MARK >/dev/null 2>&1 && mdlcfg -c >/dev/null 2>&1

rm -f /etc/hotplug.d/net/99-mahan-router /etc/hotplug.d/iface/99-mahan-router
# the boot archive, only if it is ours
if [ -f /data/sysupgrade.tgz ] && cmp -s /data/sysupgrade.tgz "$D/boot-hook.tgz"; then
	rm -f /data/sysupgrade.tgz
fi
rm -f /data/sysupgrade.tgz.mr /tmp/mahan-router.pid /tmp/mahan-agent.sock /tmp/mahan-agent.log /tmp/mahan-agent.log.1 /tmp/mahan-router-boot.log
rmdir /tmp/mahan-router.lock 2>/dev/null
rm -f "$D/bin/mahan-agent" "$D/bin/mrctl" "$D/bin/sing-box" "$D/bin/rozaneh" "$D/boot.sh" "$D/boot-hook.tgz" "$D/panel-port" "$D/branding-only" "$D/bin/install.sh"
rmdir "$D/bin" 2>/dev/null
if [ "$1" = "--purge" ]; then
	rm -rf "$D/state"
	rm -f "$D/panel.crt" "$D/panel.key" "$D/panel-users.json" "$D/api-token"
	rmdir "$D" 2>/dev/null
	echo "Mahan Router (hosted) and its configuration are removed."
else
	echo "Mahan Router (hosted) is removed. Its configuration stays in $D; --purge removes that too."
fi
sync
