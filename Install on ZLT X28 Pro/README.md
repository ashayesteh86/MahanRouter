# Install Mahan Router on the ZLT X28 Pro

[فارسی](README.fa.md)

The ZLT X28 Pro is a 5G modem whose cellular and Wi-Fi drivers exist only
in its vendor firmware, so the Mahan Router image cannot replace that
firmware. Instead, Mahan Router runs **on top of it** (hosted mode): it
lives on the modem's flash storage, starts at every boot and takes over the
networking, while the vendor firmware keeps driving the 5G radio and the
Wi-Fi chip.

No file of the firmware is overwritten. Everything goes to
`/data/mahan-router`, and `uninstall.sh` puts the modem back as it was.

## What you get

- The Mahan Router web panel at `https://<modem>:8443` and the `mrctl`
  command line, with candidate / commit / confirm / rollback and config
  history.
- **Cellular:** data settings (APN and the rest), signal and cell details,
  USSD.
- **SMS** on the SIM: read, send, delete (long messages joined).
- **Wi-Fi:** the first network on 2.4 GHz and on 5 GHz (name, password,
  security, channel, hidden).
- **LAN:** the modem's LAN address, DHCP server, DNS forwarder.
- **Firewall:** filter, NAT (port forwarding, redirect, masquerade), mangle,
  address lists, rule counters, with iptables and ipset.
- **Tunnels:** V2Ray (sing-box) and SSH tunnel clients, and policy routes
  that send the whole LAN or chosen devices through a tunnel, with DNS
  through the tunnel and a kill switch.
- **SSH from the internet is blocked:** port 22 is closed on every cellular
  interface; SSH works from the LAN only. The panel port is closed from the
  WAN side too.

## What stops working

Mahan Router replaces the vendor's own network stack. After the install
these vendor services are **not started any more**:

- the vendor's web page (use the Mahan Router panel instead),
- its LAN/WAN managers, firewall, VPN and DHCP/DNS server,
- the telephone port (VoLTE phone), the vendor's SMS service (SMS are in the
  panel instead), firmware updates over the air (FOTA), TR-069 remote
  management, telnet, SNMP and ADB.

The 5G data connection, the Wi-Fi radios, the clock and SSH keep working.
`uninstall.sh` and one restart bring every vendor service back.

## Tested on

- ZLT X28 Pro (MediaTek MT6890), vendor firmware **8.5.4.3** (OpenWrt
  19.07, kernel 4.19).
- On another firmware version the installer still works, but the start-up
  file (`tzproc`) is left out when the firmware's original differs from the
  one it was made for. The vendor services above are then stopped 30-60
  seconds after each boot instead of not being started.

## Before you start

- A PC on the modem's LAN (Ethernet or Wi-Fi). A modem with factory
  settings is at `192.168.0.1`.
- SSH access to the modem as `root` (Windows 10/11, Linux and macOS have
  `ssh` and `scp` built in).
- The files from the **Releases** page of this repository:
  `mahan-router-zlt-x28-pro-*.tar.gz`. It holds `mahan-agent` and `mrctl`
  (arm64) and the three files of this folder: `install.sh`, `uninstall.sh`,
  `tzproc`.
- About **30 MB free on `/data`** (about 120 MB with sing-box). Check with
  `df -m /data` on the modem.

The modem's SSH server only offers an `ssh-rsa` host key, which new SSH
clients turn off by default, hence the `-o HostKeyAlgorithms=+ssh-rsa`
below.

## Easiest: the Windows tool

`mahan-modem-tool.exe` on the same **Releases** page does the whole install
for you, on one modem or several at once (four at a time). It carries
everything: `mahan-agent`, `mrctl`, sing-box (musl) and Rozaneh for tunnels,
`install.sh`, `uninstall.sh` and `tzproc`. Its page is in Persian.

1. Run it on a Windows PC on the modem's LAN. It opens a page in your
   browser that only this PC can reach. Windows may warn about an unknown
   publisher: **More info → Run anyway**.
2. **Modems:** type the modems' addresses (one per line) or search the
   network, then the SSH user (`root`) and the modem's root password.
3. **What to do:** install or update Mahan Router (the first install
   restarts the modem by itself), or remove it. Optional:
   - **SIM lock** to the operator codes you give (MCC+MNC): a SIM of another
     operator does not get on the network. It uses the firmware's own lock.
   - **Own password for each modem** (recommended): root gets a random
     password, the modem its own SSH key, and the factory telnet goes off.
     admin keeps the factory password. A factory reset does not undo these.
     The passwords are written to `mahan-modem-passwords.csv` next to the
     tool, and the tool uses it to sign in next time. **Keep a backup of
     that file:** it is the only copy. A modem that already has a password
     in it keeps that password.
4. **First settings** (optional): the panel password, the LAN address
   (one more for each modem: .1, .2, .3 …), DHCP, Wi-Fi on 2.4 and 5 GHz,
   and the APN.
5. **Run** and follow each modem's status and log.

Then open the panel as in step 5 below.

## Install by hand

**1. Unpack** the release file on your PC:

```sh
tar -xzf mahan-router-zlt-x28-pro-*.tar.gz
cd mahan-router-zlt-x28-pro
```

**2. Copy the files to the modem:**

```sh
ssh -o HostKeyAlgorithms=+ssh-rsa root@192.168.0.1 "mkdir -p /tmp/mr"
scp -O -o HostKeyAlgorithms=+ssh-rsa mahan-agent mrctl install.sh uninstall.sh tzproc root@192.168.0.1:/tmp/mr/
```

If your `scp` says `unknown option -- O` (OpenSSH older than 9.0), leave
`-O` out.

**3. Run the installer** on the modem:

```sh
ssh -o HostKeyAlgorithms=+ssh-rsa root@192.168.0.1
cd /tmp/mr && sh install.sh
```

It prints `Mahan Router (hosted) is installed in /data/mahan-router and
starts at boot.` To use another panel port, run
`PANEL_PORT=9443 sh install.sh`.

**4. Restart the modem once** so the start-up file takes effect:

```sh
reboot
```

**5. Open the panel** at `https://192.168.0.1:8443` (your browser warns
about the self-signed certificate; that is expected). Sign in as `admin`
with the password `mahan` and set a new password when asked.

Use **Commit with confirm** when a change could cut you off (a firewall rule,
the LAN address): it rolls back by itself unless you confirm it.

## Make the modem safe (recommended)

Every unit of this modem comes with **the same root password and the same
SSH host key**. Give yours its own. The firmware's root file system lives
in memory and comes back from the image at every boot, so the ordinary
`passwd` command does not last; Mahan Router puts these back at every boot
from `/data/mahan-router`.

**Root password.** On the modem:

```sh
H=$(openssl passwd -1)    # type the new password twice
echo "root:$H" > /data/mahan-router/shadow && chmod 600 /data/mahan-router/shadow
awk -F: -v OFS=: -v h="$H" '$1 == "root" { $2 = h } { print }' /etc/shadow > /etc/shadow.mr && chmod 600 /etc/shadow.mr && mv /etc/shadow.mr /etc/shadow
```

- Use `-1` (MD5) exactly as above: this firmware cannot check SHA-512
  (`$6$`) hashes, and such a hash locks root out.
- Keep this SSH session open and sign in from a second window with the new
  password before you close it.

**Own SSH host key.** On the modem:

```sh
mkdir -p /data/mahan-router/ssh && chmod 700 /data/mahan-router/ssh
dropbearkey -t rsa -s 2048 -f /data/mahan-router/ssh/dropbear_rsa_host_key
reboot
```

After the restart your SSH client warns once that the host key changed;
that is expected (on Linux and macOS: `ssh-keygen -R 192.168.0.1`).

## V2Ray and SSH tunnels (optional)

The tunnel clients run on [sing-box](https://github.com/SagerNet/sing-box).
Its usual build needs glibc, which this firmware does not have: take the
**musl** build for arm64 (`sing-box-*-linux-arm64-musl.tar.gz`; tested with
1.14.4) from the
[sing-box releases](https://github.com/SagerNet/sing-box/releases). Put the
`sing-box` program next to the other files before step 2 (the installer
copies it), or later into `/data/mahan-router/bin/` and run
`sh install.sh` again. It is a large program (about 86 MB): keep it on
`/data`, not in memory.

## Update

Copy the newer files to the modem as in steps 2-3 and run `sh install.sh`
again. The configuration, panel users and history stay.

## Remove

```sh
sh /data/mahan-router/uninstall.sh            # keeps the configuration
sh /data/mahan-router/uninstall.sh --purge    # removes it too
reboot
```

This takes out the firewall rules, the start-up hook, the start-up file and
the root password and host key set above. The restart brings back every
vendor service.

## How it starts at boot

The firmware keeps its root file system in memory, so nothing put under
`/etc` stays. But at every boot it unpacks `/data/sysupgrade.tgz` over `/`
and then deletes it (its own way of keeping settings across an upgrade).
The installer puts a small archive there that holds one hotplug script; the
script starts `/data/mahan-router/boot.sh`, which puts the archive back for
the next boot, puts `tzproc` in place (only while the firmware's original
is the one it was made for), and keeps the agent running.

## Troubleshooting

- **Logs** on the modem: `/tmp/mahan-agent.log` and
  `/tmp/mahan-router-boot.log`.
- **Status:** `/data/mahan-router/bin/mrctl --socket /tmp/mahan-agent.sock status`
- **Mahan Router did not come up after a restart:** if the modem lost power
  in the first half minute of a boot, the archive may not have been put
  back yet. Run `/data/mahan-router/boot.sh` once.
- A firmware upgrade or a factory reset may remove the install: install
  again.
- No panel but SSH works: check that nothing else uses the panel port, and
  read `/tmp/mahan-agent.log`.

## Limits

- Not in hosted mode: WireGuard, OpenVPN, PPTP/L2TP/SSTP, GRE and the other
  tunnel types, VPN servers, IPsec, OSPF/BGP, NTP settings (the firmware
  keeps the clock), traffic shaping.
  The panel still shows those pages; saving there is refused with a clear
  message.
- Static routes only inside routing tables; the main table belongs to the
  firmware.
- Policy routes are IPv4 only. NAT rules without an address family are for
  IPv4 only.
- One rule can list at most 15 ports; address-list names are at most 24
  characters; IPv6 ranges (`a-b`) in address lists are not supported.
- PCC in mangle deals new connections out to the classes in turn (these
  kernels have no hash for it), so one client can use different classes for
  different connections.
- Not tried yet: cellular IPv6 traffic, rules on traffic coming in from the
  cellular side, a power cut during boot, a firmware upgrade with Mahan
  Router installed.

## License

GPL-3.0, like the rest of this repository.
