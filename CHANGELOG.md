# Changelog

Versions before 0.9.0 are described on the
[releases page](https://github.com/ashayesteh86/MahanRouter/releases).

## 0.9.0

### Added

- **Mahan Tunnel:** publish services of the LAN through the tunnel server when
  the line has no public IP (CGNAT, 5G). The router dials out; no WAN port is
  opened.
  - New page with one field for the device token, the connection's state, the
    subscription's end, the server's latency and a table of services (HTTP,
    HTTPS, TCP) with a reachability test.
  - A separate agent, `mahan-tunnel`, runs as its own unprivileged user with a
    pinned frpc (0.72.1). Its key is not part of backups.
  - Services that point at the router itself or out of the WAN port need an
    explicit confirmation.
  - CGNAT detection, and DDNS for lines with a public IP.
- `docs/tunnel-contract.md`: the contract with the server, version 2.
- `tests/lab/tunnel.sh` and `tests/lab/upgrade.sh`.

### Changed

- The firewall has one more built-in rule: outgoing TCP 443 of the tunnel
  agent's user. It only matters when the output policy is `drop`.

### Upgrading

- Configurations of 0.8.0 load unchanged.
- Upgrading by ISO erases the disk, as before. A router that uses Mahan Tunnel
  then needs a new device token. See *Upgrading* in `docs/INSTALL.md` for the
  way over SSH, which keeps it.
