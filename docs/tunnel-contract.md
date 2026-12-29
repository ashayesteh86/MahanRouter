# Mahan Tunnel: shared contract (v3)

Copy this file unchanged into both repositories (`docs/tunnel-contract.md`). The router and the server must both follow it. Any change here is made in both repos and bumps the version.

Changes from v2: the secret of a `tcp` service never leaves the server, and the client app reaches such services through the server's port 443; the meaning of `region_not_allowed` is written down. No API call, field or frp setting of the router changes, so a router built for v2 keeps working.

Changes from v1 to v2: host names, JSON formats, idempotent enrollment, subscription dates, the frp login and proxy mapping, and DDNS.

`TUNNEL_DOMAIN` is a placeholder for the service domain. Keep it configurable. Two names below it are fixed:

- `api.TUNNEL_DOMAIN:443`: the Router API.
- `connect.TUNNEL_DOMAIN:443`: the frp transport.

## Purpose

Let a Mahan Router with no public IP (CGNAT, 5G) publish internal services through a server in Iran. The router always dials out; no inbound port is opened on the customer side.

## Identity and authentication

1. The customer subscribes in the panel, registers a device there by name, and gets a **device token** for it: at least 256 random bits, prefixed `mht_`, shown once. The server stores only its hash. The panel password is never entered in the router.
2. On first start the router generates an Ed25519 key pair. The private key never leaves the router and is never included in config backups.
3. Enrollment: the customer pastes the device token into the router. The router sends the token, its public key, router version and hostname. The server binds the token to that public key and returns a `device_id`. An unused token expires after 7 days. Sending the same token with the same public key again returns the same `device_id`, so a lost reply does not lock the customer out.
4. After that, the router proves itself by signing a server challenge with its key and receives a session token valid for 15 minutes, refreshed before expiry. The router does not need to keep the device token.
5. A token already bound to one router is refused on any other. To move to new hardware, the customer issues a new token for that device in the panel, which revokes the old router and keeps the device's services.
6. Each subscription has a device limit (default 1), enforced when a device is registered in the panel.

## Router API (HTTPS, JSON, prefix `/api/router/v1`)

| Method and path | Auth | Purpose |
|---|---|---|
| POST `/enroll` | device token | Bind the router's key to the device, return `device_id` |
| POST `/challenge` | `device_id` | Return a single-use nonce, valid 60 s |
| POST `/session` | signed nonce | Return session token, expiry, tunnel endpoint |
| GET `/services` | session token | Return desired services and `revision` |
| PUT `/services/{id}` | session token | Create or update a service from the router UI |
| DELETE `/services/{id}` | session token | Remove a service |
| POST `/status` | session token | Report version, uptime, per-service health |
| GET `/ddns` | session token | Return the DDNS state and the IP the server sees |
| PUT `/ddns` | session token | Point the DDNS hostname at the caller's IP |
| DELETE `/ddns` | session token | Remove the DDNS record |

The signature covers the string `mahan-tunnel-v1:{device_id}:{nonce}`. This prefix names the signature format and stays `v1` in contract v3.

The device token and the session token are sent as `Authorization: Bearer <token>`. Redirects are not followed. Both sides ignore JSON fields they do not know.

### Formats

- Times are RFC 3339 in UTC. Public key and signature are standard base64 with padding: the raw 32-byte Ed25519 key and the raw 64-byte signature.
- `nonce` is an opaque ASCII string of at most 256 characters, signed exactly as received.

```
POST /enroll      {"public_key": "...", "router_version": "0.9.0", "hostname": "office"}
             200  {"device_id": "uuid", "device_name": "Office"}

POST /challenge   {"device_id": "uuid"}
             200  {"nonce": "...", "expires_at": "..."}

POST /session     {"device_id": "uuid", "nonce": "...", "signature": "..."}
             200  {"session_token": "...", "expires_at": "...",
                   "tunnel": {"host": "connect.TUNNEL_DOMAIN", "port": 443},
                   "device_name": "Office",
                   "subscription_expires_at": "...", "grace_until": "..."}

GET /services
             200  {"revision": 12, "services": [<service object>]}

PUT /services/{id}     <service object>; the router makes the UUID of a new service
             200  {"revision": 13, "services": [<service object>]}

DELETE /services/{id}
             200  {"revision": 14, "services": [<service object>]}

POST /status      {"router_version": "0.9.0", "uptime_seconds": 86400, "revision": 14, "connected": true,
                   "services": [{"id": "uuid", "health": "ok | unreachable | disabled | held | invalid"}]}
             200  {"revision": 14}
```

- `subscription_expires_at` is the end of the paid period, `grace_until` the end of the grace period.
- `tunnel.host` must be `TUNNEL_DOMAIN` or a name below it; the router refuses any other.
- The router reports status every 60 seconds. When the returned `revision` differs from its own, it fetches `/services` again.
- `held` means the service points at the router itself or out of its WAN port, and waits for the owner to confirm it on the router. A service that was not checked yet is left out.
- `invalid` means the router refuses the service, for example because `target_host` is not an internal IP address. `target_host` is always an IP address, never a name.

Errors: `{"code": "...", "message": "..."}` with codes `invalid_token`, `token_expired`, `token_already_used`, `device_revoked`, `subscription_expired`, `hostname_taken`, `hostname_not_verified`, `plan_limit`, `region_not_allowed`, `account_suspended`, `rate_limited`, `ddns_not_public`, `invalid_request`, `session_expired`, `not_found`.

`region_not_allowed` means that the router's address belongs to a country from which this router may not connect. The administrator of the server sets the countries; visitors are not concerned. The API and the frp `Login` plugin both return it, and a running tunnel is closed when it applies. The router keeps its enrollment and tries again with its usual backoff.

## Service object

```json
{
  "id": "uuid",
  "name": "Office camera",
  "type": "http | https | tcp",
  "hostname": "camera.customer1.TUNNEL_DOMAIN",
  "target_host": "192.168.1.50",
  "target_port": 554,
  "access": "public | login_required",
  "enabled": true
}
```

- The server database is the source of truth. Edits from the router UI go through the API; the router then applies the returned state.
- `http` and `https` describe the internal target. Visitors always reach the public hostname over HTTPS.
- `tcp` is always `login_required`. Raw TCP carries no hostname, so it is reachable only through the Mahan client app, never through a public port of its own. The app connects to the server on port 443; the server checks the person and the service for each connection. The service's `hostname` only names it; it does not answer to browsers.
- A `tcp` service is one TCP port. UDP, and protocols that open further ports (classic FTP), are not supported.

## Transport

- One outbound TLS connection from the router to `connect.TUNNEL_DOMAIN:443`, multiplexed for all services.
- Base: frp (frpc on the router, frps on the server), pinned to the same version on both sides. Before coding, check frp's current documentation for option names, server plugin hooks and licence terms.
- The router verifies the server certificate. Never offer an option to skip verification.
- The router sends a heartbeat through the tunnel every 20 seconds.
- Reconnect with exponential backoff and jitter, from 1 s to 60 s.

### frp login and proxies

- frpc logs in with the session token in `metadatas.session_token` and the device in `metadatas.device_id`. The server checks both in the frps `Login` plugin. frp's own `auth.token` is not used.
- The session token is checked at login only; frp repeats the login's metadata later, when that token may be old. After login the server recognises the connection by its `run_id` and refuses or closes it when the device is revoked or the subscription expires.
- The `Login` plugin sets `run_id` to the `device_id`. A new login then replaces the device's older connection at once, instead of finding its proxy names still in use until that connection times out.
- A plugin refuses with an error code from this contract as its `reject_reason`, and nothing else in the text.
- The proxy name is the service `id`, with no `user` prefix. The server's `NewProxy` plugin accepts only enabled services of that device and sets the host names and secrets from its own database, whatever the router sent.
- `http` and `https` services are both frp type `http`, so the server ends the visitor's TLS and can enforce `login_required`. For `https` the router speaks HTTPS to the internal target. It does not verify that target's certificate, which is usually self-signed; this never applies to the connection to the server.
- `tcp` services are frp type `stcp`. The router sends a random secret; the server replaces it with its own. That one stays on the server: it is given to no router, app or person. Only the server itself opens visitor connections to these proxies, after it has checked the person's login.
- frps settings the router relies on: `transport.tcpMux = true` and a heartbeat timeout of at least 60 seconds.

## DDNS

For a router that has a public IP. The hostname belongs to the device and is chosen by the server.

```
GET /ddns
PUT /ddns         {"enabled": true}
DELETE /ddns
             200  {"enabled": true, "hostname": "office-7k2p.ddns.TUNNEL_DOMAIN",
                   "ip": "203.0.113.7", "updated_at": "...", "observed_ip": "203.0.113.7"}
```

- The server uses the source address of the request, never an address in the body, so a router cannot claim an address it does not have. A private or CGNAT source gives `ddns_not_public`.
- `observed_ip` is the source address of this request. The router compares it with its WAN address to find CGNAT.
- `ip` and `updated_at` are `null` when no record exists. The record's TTL is 60 seconds.
- The router calls PUT when its WAN address changes, and every hour.
- IPv4 only: the API's DDNS calls are made over IPv4.
- The record is removed when the device is revoked or the subscription expires.

## Expiry and revocation

A subscription counts as expired only after its grace period (default 7 days) ends; until then the router works normally. When a subscription expires or a device is revoked, new sessions are refused at once and live tunnels, with all connections of the client app through them, are closed within 5 minutes. Service definitions are kept so renewal restores everything.
