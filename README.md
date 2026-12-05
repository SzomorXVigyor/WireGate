# WireGate

`WireGate` is a lightweight, single-binary kernel WireGuard server agent and firewall controller designed for containerized multi-tenant VPN instances.

It enables orchestrators to dynamically provision isolated WireGuard servers, manage peers live without dropping active handshakes, and collect kernel-level peer telemetry over an authenticated HTTP control API.

---

## Features

- **Zero-File Kernel Provisioning**: Configures the Linux kernel WireGuard interface (`wg0`) and pipes private keys and preshared keys strictly via `stdin` to `wg set` - zero secrets ever touch disk (`read_only: true` compatible).
- **Fail-Closed L3 Firewall Isolation**: Loads default-`DROP` IPv4 and IPv6 `iptables` policies at startup before opening the control API or raising `wg0`, enforcing strict `wg0 <-> eth0` containment, `.0.0/24 <-> .0.0/24` peer isolation, and TCP MSS clamping.
- **Live Peer Management**: Add, update, atomically rotate keys (`replacePublicKey`), or revoke peers in place via `POST /v1/peers` and `DELETE /v1/peers` without restarting the container or interrupting other tunnels.
- **Control-Plane Hardening**: Binds the control API strictly to `WG_CONTROL_IFACE` (`eth0`) IPv4 (unreachable from VPN peers on `wg0`), optionally restricts `INPUT` rules to a single orchestrator IP, and enforces a minimum 16-character Bearer token on all `/v1/*` API calls.
- **Kernel Telemetry**: Queries `wg show <iface>` subcommands to expose per-peer connection status, handshake age, endpoint, and Rx/Tx byte counters.

---

## Deployment & Configuration

### Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `WIREGATE_AUTH_TOKEN` | `""` | Bearer token enforced on all `/v1/*` API calls (`Authorization: Bearer <token>`). **Required**, minimum 16 characters (also accepts `VPN_AGENT_AUTH_TOKEN`). |
| `WIREGATE_PORT` | `9100` | TCP port (`1`-`65535`) for the authenticated HTTP Control API, bound strictly to `WG_CONTROL_IFACE` IPv4 (also accepts `WG_AGENT_PORT`). |
| `WG_INTERFACE` | `wg0` | Kernel WireGuard interface name created and managed by WireGate. |
| `WG_CONTROL_IFACE` | `eth0` | Container network interface used for control API binding, WireGuard UDP ingress, and `iptables` rules. |
| `WG_ORCHESTRATOR_IP` | `""` | Optional IPv4 address (no CIDR suffix) of the orchestrator on `WG_CONTROL_IFACE`. When set, restricts `INPUT` on `WIREGATE_PORT` strictly to `<ip>/32`; refuses to start if malformed. |
| `LOG_LEVEL` | `INFO` | Structured JSON log verbosity (`DEBUG`, `INFO`, `WARN`, `ERROR`). |

---

### Container Runtime Example

Start the container with minimal Linux capabilities (`NET_ADMIN` only), a read-only root filesystem, and **no host config mounts**:

```bash
docker run -d \
  --name site-vpn \
  --read-only \
  --cap-drop=ALL \
  --cap-add=NET_ADMIN \
  --security-opt no-new-privileges:true \
  --sysctl net.ipv4.ip_forward=1 \
  --sysctl net.ipv6.conf.all.disable_ipv6=1 \
  -e WIREGATE_AUTH_TOKEN="your-32-byte-random-token" \
  -e WG_ORCHESTRATOR_IP="172.30.252.2" \
  -p 51820:51820/udp \
  ghcr.io/szomorxvigyor/wiregate:latest
```

**Startup & restart behavior:**
- WireGate applies the fail-closed bootstrap firewall (`INPUT DROP`, `FORWARD DROP`, IPv6 `DROP`) **before** starting the HTTP listener or creating `wg0`.
- On a fresh start or container restart, `GET /v1/status` reports `"configured": false`, signaling the orchestrator's reconciliation loop to push `POST /v1/configure` automatically.
- On `SIGTERM` / `SIGINT`, WireGate drains HTTP requests and tears down `wg0` cleanly.
- Built-in container healthcheck runs `/usr/local/bin/wiregate -healthcheck` against the loopback-only probe server on `127.0.0.1:9101/healthz`.

---

## Firewall & Network Isolation Model

`POST /v1/configure` atomically loads `*filter` (before `*mangle`) via `iptables-restore` **before** bringing `wg0` up:

| Chain / Table | Rule | Purpose |
| :--- | :--- | :--- |
| `filter / INPUT` | Default `DROP`; allow `lo`, `ESTABLISHED,RELATED`, `eth0` UDP `<listenPort>`, `eth0` TCP `<agentPort>` (optionally `-s <WG_ORCHESTRATOR_IP>/32`), and `wg0` ICMP echo from `.0.0/24` | Blocks all VPN peers from reaching the HTTP control API or container ports. |
| `filter / FORWARD` | Default `DROP`; allow `wg0 -> wg0` `ESTABLISHED,RELATED`; `DROP` `.0.0/24 -> .0.0/24`; `ACCEPT` `.0.0/24 -> <subnet/16>` | Prevents `wg0 <-> eth0` container breakout, blocks lateral user-to-user / user-to-relay traffic inside `.0.0/24`, blocks site-to-site initiation, and allows `.0.0/24` clients/relays to reach management (`.1.x`) and site (`.2.x+`) routers. |
| `mangle / FORWARD` | `-o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu` | Prevents TCP fragmentation issues over 4G/LTE and PPPoE links. |
| `ip6tables / filter` | `INPUT DROP`, `FORWARD DROP` | Keeps the container strictly IPv4-only. |

---

## HTTP Control API

All `/v1/*` endpoints require `Authorization: Bearer <token>`, enforce a `1 MiB` request body limit, and validate 32-byte base64 WireGuard keys and non-overlapping IPv4 `/24`–`/32` `AllowedIPs` within the configured `/16` subnet (excluding `serverIp`). `POST /v1/peers` and `DELETE /v1/peers` return `409 Conflict` if called before the first successful `POST /v1/configure`.

### 1. Configure Server & Reconcile Peers

`POST http://<container>:9100/v1/configure`

Atomically applies firewall rules, creates/updates `wg0`, sets the private key via `stdin`, removes stale peers, applies desired peers in place (preserving active handshakes), and raises `wg0`:

```bash
curl -fsS -X POST http://<container>:9100/v1/configure \
  -H "Authorization: Bearer your-32-byte-random-token" \
  -H "Content-Type: application/json" \
  -d '{
    "privateKey": "<32-byte-base64-private-key>",
    "listenPort": 51820,
    "subnetCidr": "172.22.0.0/16",
    "serverIp": "172.22.0.1",
    "systemRelayIp": "172.22.0.2",
    "mtu": 1420,
    "peers": [
      {
        "publicKey": "<32-byte-base64-peer-public-key>",
        "presharedKey": "<optional-32-byte-base64-psk>",
        "allowedIps": ["172.22.0.2/32"]
      }
    ]
  }'
```

**Response (`200 OK`):**

```json
{
  "applied": true,
  "interface": "wg0",
  "publicKey": "<derived-server-public-key>",
  "peerCount": 1
}
```

### 2. Upsert or Rotate a Single Peer

`POST http://<container>:9100/v1/peers`

Live-adds, updates, or atomically replaces an existing peer key (`replacePublicKey`) without affecting other peers. Returns `204 No Content`.

```bash
curl -fsS -X POST http://<container>:9100/v1/peers \
  -H "Authorization: Bearer your-32-byte-random-token" \
  -H "Content-Type: application/json" \
  -d '{
    "replacePublicKey": "<optional-old-public-key>",
    "peer": {
      "publicKey": "<new-public-key>",
      "presharedKey": "<optional-psk>",
      "allowedIps": ["172.22.0.10/32"]
    }
  }'
```

### 3. Remove a Peer

`DELETE http://<container>:9100/v1/peers`

Immediately revokes a peer from kernel `wg0`. Returns `204 No Content`.

```bash
curl -fsS -X DELETE http://<container>:9100/v1/peers \
  -H "Authorization: Bearer your-32-byte-random-token" \
  -H "Content-Type: application/json" \
  -d '{"publicKey": "<peer-public-key>"}'
```

---

## Health & Telemetry API

### Live WireGuard Status

`GET http://<container>:9100/v1/status` (requires Bearer token)

**Response (`200 OK`):**

```json
{
  "configured": true,
  "interface": "wg0",
  "publicKey": "<server-public-key>",
  "listenPort": 51820,
  "uptimeSeconds": 3600,
  "rxBytes": 1048576,
  "txBytes": 524288,
  "peers": [
    {
      "publicKey": "<peer-public-key>",
      "endpoint": "203.0.113.10:51820",
      "allowedIps": ["172.22.2.1/32"],
      "lastHandshakeAt": "2026-11-29T14:55:00Z",
      "handshakeAgeSeconds": 18,
      "connected": true,
      "rxBytes": 1048576,
      "txBytes": 524288
    }
  ]
}
```

- `connected: true` when the peer's latest WireGuard handshake is `<= 180` seconds old.
- `configured: false` before the first successful `POST /v1/configure`.

### Liveness Probe

`GET http://<container>:9100/healthz` (and `http://127.0.0.1:9101/healthz`, unauthenticated)

**Response (`200 OK`):**

```json
{
  "status": "ok"
}
```

---

## Release

Releases are tagged from the `main` branch and auto published on GitHub Container Registry as Docker images. To create a new release:

1. Commit the change and push to `main`.
2. Create a new tag matching the version (e.g. `git tag v1.0.0`).
3. Push the tag to trigger the release workflow (e.g. `git push origin v1.0.0`).
