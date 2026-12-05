# Deployment

OneGate runs anywhere Node >= 22.13 or Docker runs. The two common shapes:

- **Local gateway**: on the same machine or LAN as your agents (Docker or bare Node).
- **Cloud gateway**: a small VM that all your agents point at.

## Local with Docker

```sh
docker compose up -d
docker logs onegate            # first boot prints the one-time admin token
```

Or without compose:

```sh
docker build -t onegate .
docker run -d --name onegate \
  -p 8443:8443 -p 8080:8080 \
  -v onegate-data:/data \
  onegate
docker logs onegate
```

The entrypoint runs `onegate init` automatically on first boot (empty volume) and then `onegate start`. All state lives in the `/data` volume.

## Local from source

```sh
pnpm install && pnpm build
node bin/onegate.js init
node bin/onegate.js start
```

State lives in `~/.onegate` (override with `ONEGATE_DATA`).

## Cloud VM (any provider)

Tested shape: a small Ubuntu VM (2 vCPU is plenty), Docker installed.

```sh
# on the VM
git clone https://github.com/onegate-bot/onegate && cd onegate
docker compose up -d
docker logs onegate            # grab the admin token
```

Then:

1. **Firewall.** Open 8443 (proxy) to your agents only. Keep 8080 (admin) closed to the public internet. Reach it over an SSH tunnel (`ssh -L 8080:localhost:8080 vm`) or put it behind a reverse proxy with TLS and auth. The admin API is token-protected but it should still not be world-reachable.
2. **Distribute trust.** Download the root CA from `http://<vm>:8080/ca.pem` (or `docker exec onegate node bin/onegate.js print-ca`) and trust it on each agent machine, e.g. `export NODE_EXTRA_CA_CERTS=/path/rootCA.pem` for Node agents or the OS trust store.
3. **Register agents.** In the web UI or `docker exec onegate node bin/onegate.js agent add <name>`. Hand each agent its one-time token.
4. **Point agents at the gateway.** `export HTTPS_PROXY=http://agent:<token>@<vm>:8443`.

### systemd instead of Docker

```ini
# /etc/systemd/system/onegate.service
[Unit]
Description=OneGate gateway
After=network.target

[Service]
User=onegate
Environment=ONEGATE_DATA=/var/lib/onegate
ExecStart=/usr/bin/node /opt/onegate/bin/onegate.js start
Restart=always

[Install]
WantedBy=multi-user.target
```

## Owner links (`ONEGATE_PUBLIC_URL`)

When an agent hits a call that needs its owner (a `require_approval` rule, an integration that is not connected yet, an expired time-boxed lease), OneGate mints a one-time link to the admin listener's public pages (`/approve/...`, `/connect/...`, `/renew/...`) and sends it to the owner's notify webhook. Approve and renew links are **never** returned to the agent (holding one would let the agent approve its own call or renew its own lease): the agent gets an `approval_id` / `rule_id` and a hint that its owner was notified, and the owner can also decide with `onegate approvals approve <id>` or `onegate rules renew <id>`. Connect links still go to the agent, since connecting needs the owner's own credential or consent.

If your bot is the owner's notification channel (it relays links to the owner in chat), set `ONEGATE_AGENT_RELAYS_OWNER_LINKS=1` to put approve and renew links back into the agent's 403, and set an owner PIN (`printf %s "$PIN" | onegate approvals pin set`). Every decision on those links then asks for the PIN (or the admin token) and a link locks after 5 wrong answers. See [SECURITY.md](SECURITY.md#legacy-relay-mode-onegate_agent_relays_owner_links). Set `ONEGATE_PUBLIC_URL` to the URL the owner's browser reaches the admin listener on, for example the TLS reverse proxy in front of port 8080. Without it the links point at `http://<bind address or localhost>:<admin port>`, which only works from the gateway's own network.

## OAuth redirect for Google connect

The Google connect flow needs the browser to reach the admin server's `/oauth/google/callback`. Use the URL you actually browse the UI on (for a tunneled admin port that is `http://localhost:8080`) as the redirect base, and register `<redirectBase>/oauth/google/callback` in the Google Cloud Console OAuth client. The UI prefills this for you.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `ONEGATE_DATA` | `~/.onegate` (`/data` in Docker) | data directory (CA, db, certs) |
| `ONEGATE_PROXY_PORT` | 8443 | proxy listener |
| `ONEGATE_ADMIN_PORT` | 8080 | admin UI/API listener |
| `ONEGATE_BIND` | 0.0.0.0 | bind address for both listeners |
| `ONEGATE_PUBLIC_URL` | `http://<ONEGATE_BIND or localhost>:<admin port>` | base URL of the admin listener as owners reach it, e.g. `https://gate.example.com`. Approve, connect and renew links (which carry one-time tokens) and OAuth redirect URIs are built on it. Must be an absolute http(s) URL; a trailing slash is stripped and a malformed value stops `onegate start`. Unset, the gateway warns at startup that links will only work locally |
| `ONEGATE_AGENT_RELAYS_OWNER_LINKS` | (off) | `1` returns approve/renew links to the agent so a bot can relay them to its owner. Decisions on those links then require the owner PIN or the admin token, with a 5-attempt lockout per link. Logs a warning at startup. Off, the links go only to the owner's notify webhook |
| `ONEGATE_MCP_DIRECT` | (off) | `1` or `true` serves the agent MCP endpoint as plain HTTP at `http://<host>:<proxy port>/mcp` (Bearer `og_` token), for MCP clients that cannot use a proxy. The token then crosses the proxy port in clear, so enable it only on a trusted network. Logs an `mcp:` line at startup. Off, that request gets `501`; `https://onegate.internal/mcp` through the proxy is always on. See [MCP.md](MCP.md) |
| `ONEGATE_COMMUNITY_DIR` | `<data>/integrations` | extra integrations directory |
| `ONEGATE_DISABLED_INTEGRATIONS` | (none) | comma/space separated integration ids to drop (their hosts pass through instead of being managed) |
| `ONEGATE_CLUSTER_LISTEN` | (off) | OneGate cluster listener, `port` or `host:port` (see [CLUSTER.md](CLUSTER.md)) |
| `ONEGATE_CLUSTER_ADVERTISE` | (none) | default `--advertise` URL for `cluster init` / `cluster join` |
| `ONEGATE_CLUSTER_RETENTION_DAYS` | 7 | cluster changelog history kept after every peer pulled it |

### Disabling integrations

Set `ONEGATE_DISABLED_INTEGRATIONS` (e.g. `anthropic,telegram-bot`) when a host owned by a catalog integration is actually the agent's own backend and must pass straight through. A registered integration host is always MITM-terminated and demands a connected credential, so without this an agent that talks to, say, `api.anthropic.com` for its own LLM (with its own token, not an injectable key) would be denied. Disabling the integration returns its hosts to plain opaque passthrough. This is the right setting when a single OneGate instance doubles as an agent's egress proxy.

## Backup and restore

Everything is in the data directory: `rootCA.pem`, `rootCA.key`, `certs/`, `onegate.db`. Back it up cold (or use SQLite's `.backup`). Restoring it on a new host restores the whole gateway, and agents keep working because they already trust that root CA. Treat the backup as secret material (it contains credentials and the CA key).

## High availability (OneGate cluster)

Two or more gateways can share one configuration and serve traffic at the same
time, so an agent fails over by changing only its proxy URL. Start the first
node's cluster listener on a tailnet address, run `onegate cluster init`, mint a
join token, and run `onegate cluster join` on the new (stopped) node. Step by
step, with the consistency model and failure modes: [CLUSTER.md](CLUSTER.md).

In Docker, publish the cluster port only on the tailnet interface
(`-p 100.64.0.10:9443:9443 -e ONEGATE_CLUSTER_LISTEN=9443`). Join a new node
before its first `start`, on its (new) data volume:

```sh
printf %s "$JOIN_TOKEN" | docker run --rm -i -v onegate-data:/data onegate \
  cluster join http://100.64.0.10:9443 --token-stdin --advertise http://100.64.0.11:9443
```

The entrypoint runs `init` first on an empty volume; the join then replaces that
throwaway CA and admin token with the cluster's.

## Upgrading

```sh
git pull && docker compose up -d --build
```

The schema is created with `IF NOT EXISTS` and the data volume carries state across image rebuilds. In a cluster, upgrade every node promptly; the upgrade that introduced clustering is additive and an older build can still open the database (see [CLUSTER.md](CLUSTER.md#upgrade-and-rollback)).
