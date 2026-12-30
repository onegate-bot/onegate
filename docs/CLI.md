# OneGate CLI

The `onegate` command operates a gateway in two ways:

- **Local commands** read and write the data directory directly (no running server needed).
- **Admin API commands** talk to a running gateway over its admin API, using the admin token.

Local commands are unchanged from earlier releases (the one new local command, `cluster join`, is under [Cluster](#cluster)). This page covers the admin API commands.

## Connecting to a running gateway

Admin API commands need a base URL and an admin token. Resolution order:

| Setting | Flag | Environment | Default |
| --- | --- | --- | --- |
| Base URL | `--host <url>` | `ONEGATE_ADMIN_URL` | `http://localhost:8080` |
| Admin token | `--token <oga_...>` | `ONEGATE_ADMIN_TOKEN` | (required) |

Add `--json` to any admin command for machine-readable output. Without it you get a compact human table or a short confirmation line.

```bash
export ONEGATE_ADMIN_URL=http://localhost:8080
export ONEGATE_ADMIN_TOKEN=oga_...
onegate agents list
onegate --json connections list
```

The client uses Node's `http`/`https` with a dedicated agent and ignores any proxy environment, so it always reaches the local admin API directly.

`ONEGATE_ADMIN_URL` is where the CLI reaches the admin API. It is separate from the gateway's own `ONEGATE_PUBLIC_URL`, which `onegate start` reads to build the approve, connect and renew links it sends to owners (default `http://<ONEGATE_BIND or localhost>:<ONEGATE_ADMIN_PORT>`, with a startup warning; a malformed value stops startup). See [DEPLOY.md](DEPLOY.md#environment-variables) for the gateway's environment variables.

## LLM connections and per-agent routing

A connection holds one vendor credential. Each vendor (anthropic, openai, gemini, openrouter, deepseek, typesafe) can have several connections and exactly one default. A per-agent route picks which connections an agent uses and in what order.

```bash
# Add an Anthropic API-key connection and make it the default.
onegate connections add --vendor anthropic --name anth-1 --api-key sk-ant-... --default

# Add an Anthropic subscription auth-token connection (Bearer mode).
onegate connections add --vendor anthropic --name anth-2 --auth-token sk-ant-oat-...

# Add a TypeSafe (Jev) connection. Every LLM vendor takes --api-key / --secret-stdin.
printf '%s' "$TYPESAFE_API_KEY" | onegate connections add --vendor typesafe --name jev-1 --secret-stdin

# Read a secret from stdin instead of a flag (keeps it out of shell history).
printf '%s' "$TOKEN" | onegate connections add --vendor anthropic --name anth-3 --secret-stdin --auth-token-stdin

onegate connections list
onegate connections set-default <connId>
onegate connections rm <connId>
```

Secret material is never printed. Output reports `hasSecret` only.

Wire an agent to one or more connections:

```bash
onegate agents llm set <agentId> --strategy fallback --connections conn_a,conn_b
onegate agents llm get <agentId>
onegate agents llm clear <agentId>
```

`--strategy` is `fallback` or `round-robin`. `set` enables routing by default. Pass `--disabled` to write a route without turning it on.

### Disabled vendors (self-egress instances)

When a vendor is listed in `ONEGATE_DISABLED_INTEGRATIONS`, the admin API refuses to create a connection for it. That gate is intentional on instances that also proxy their own LLM traffic (for example a gateway that fronts a bot whose own backend is that vendor).

For those instances, `connections add` supports a sanctioned direct-store path:

```bash
onegate connections add --vendor anthropic --name seed-1 --auth-token sk-ant-oat-... --allow-disabled-vendor
```

This writes the connection row straight to the local store, exactly as the server would, and prints a warning that it bypassed the API vendor gate. It replaces the hand-written SQLite seeding that was needed before. The command must run on the gateway host so it can open the data directory. The secret is stored in the local database and never logged.

## App connections and per-agent app accounts

App (service) integrations such as GitHub, Slack and SendGrid can have several named connections, each holding a different account credential. A connection is either **tenant-wide** (shared by every agent) or **agent-bound** (only the named agent may use it). Each scope tracks its own default connection.

```bash
# A tenant-wide GitHub connection, made the default for its scope.
onegate connections add --kind app --integration github --name gh-shared --data pat=ghp_... --default

# An agent-bound GitHub connection (only this agent may use it).
onegate connections add --kind app --integration github --name gh-mine --data pat=ghp_... --agent <agentId>

# Secret material is one or more --data key=value pairs (the integration's credential fields).
onegate connections add --kind app --integration slack --name slack-ops --data token=xoxb-...

onegate connections list           # LLM and app connections, with scope and default columns
onegate connections set-default <connId>
onegate connections rm <connId>
```

`--integration` is the integration id (for example `github`). `--name` is required. Secrets come from `--data` and are never echoed.

### Granting connections (default-deny)

A named app connection is **denied to every agent by default**. It becomes usable only when it is explicitly granted, either to an individual agent or to a project (the grant then applies to every agent whose `project_id` matches). Grants are visible and revocable from both sides.

```bash
onegate connections grants --id <connId>                       # who this connection is granted to
onegate connections grant  --id <connId> --agent <agentId>     # grant to one agent
onegate connections grant  --id <connId> --project <projectId> # grant to every agent in a project
onegate connections revoke --id <connId> --agent <agentId>     # revoke a grant
onegate connections activate <connId>                          # put an inactive connection back into rotation (retries it)
onegate connections deactivate <connId> [--reason <text>]      # take a connection out of rotation by hand
onegate connections revoke --id <connId> --project <projectId>
```

`grant`/`revoke` take exactly one of `--agent` or `--project`. With no grants, the connection is listed but cannot be selected by any agent (the Connections page shows a default-deny warning). Granting never exposes the secret.

When an agent holds more than one account for the same integration, pick which one it uses by default for that integration:

```bash
onegate agents apps get <agentId>                              # saved choices plus available connections
onegate agents apps set <agentId> <integrationId> --connection <connId>
onegate agents apps clear <agentId> <integrationId>            # fall back to the default connection
```

`agents apps get` lists every connection the agent may use (tenant-wide plus its own) and any saved per-integration choice.

### How a connection is selected at request time

For an app request from an agent, OneGate considers only the connections that are **granted** to the agent (directly or via its project). It resolves among those in this order:

1. The request header `x-onegate-connection: <name-or-id>`, when present. It must name a connection for that integration that is granted to the agent. If the header is set but names nothing granted, the request is rejected (HTTP 400 `onegate_unknown_connection`). The header is stripped before the request is forwarded upstream.
2. Otherwise the agent's saved choice for that integration (`agents apps set`), if it still points at a granted connection.
3. Otherwise the tenant-wide default connection for that integration, if it is granted to the agent.
4. Otherwise, **only when the integration has no named app connections at all**, the legacy single credential set with `onegate credentials set` (unchanged behavior).
5. Otherwise the request fails: HTTP 403 `onegate_connection_not_granted` when named connections exist but none is granted to the agent, or no credential available.

When an integration has no named app connections, behavior is identical to before this feature (the legacy single-credential path). Once any named app connection exists for an integration, that integration is default-deny: an agent reaches it only through a granted connection.

## Agents

```bash
onegate agents list
onegate agents add <name> [--policy allow-all|deny-unmatched] [--project <id>]
onegate agents rename <agentId> <newName>
onegate agents rotate-token <agentId>
onegate agents rm <agentId>
```

`add` and `rotate-token` print the agent token once. `--policy` must be `allow-all` or `deny-unmatched` (the default); the admin API rejects any other value with `400 invalid_default_policy`.

## Rules

```bash
onegate rules list
onegate rules add --scope agent --subject <agentId> --integration github --effect allow --methods GET,POST --path "/**"
onegate rules rm <ruleId>
```

`--effect` is `allow` or `deny`. `--methods` is a comma list (omit for all). `--path` is a glob (defaults to `/**`): either a path starting with `/` (`*` = one segment, `**` = anything), or a host-qualified glob `<host>[/<path>]` such as `api.example.com/**`, `*.example.com` (one label) or `**.example.com/v1/**` (any number of labels). A bare `**` (or `**` followed by a slash) is also accepted as a path glob. Anything else is rejected. A host-qualified deny also blocks opaque passthrough tunnels to that host, for the whole host regardless of the path part, e.g.:

```bash
onegate rules add --scope agent --subject <agentId> --integration '*' --effect deny --path 'http-intake.logs.us5.datadoghq.com/**'
```

`--models` limits a rule on an LLM integration to requests for matching models. It takes a comma list of globs where `*` matches any run of characters, case-insensitively, against the model name the client sends (no alias resolution):

```bash
# One agent may only use the Gemini flash models:
onegate rules add --scope agent --subject <agentId> --integration gemini --effect allow --models 'gemini-*-flash*'

# One agent may use Anthropic except the fable models, while another agent
# with a plain allow keeps using the same connection freely:
onegate rules add --scope agent --subject <agentId> --integration anthropic --effect allow
onegate rules add --scope agent --subject <agentId> --integration anthropic --effect deny --models 'claude-fable-*'
```

When the model of a request cannot be determined (no body, not JSON, no `model` field, a body over the buffering cap) the rule fails closed: an allow with `--models` does not match, a deny or `--action require_approval` with `--models` does. So a model-limited allow also refuses calls that name no model, such as listing models; add a separate rule for those paths if the agent needs them (`--methods GET --path /v1/models`). Prefer an allow-list to a deny-list: a deny glob only covers the names it spells out, so an alias or a newly released model name gets past it, while an allow-list keeps refusing everything it does not name. `rules list` shows the globs in the `MODELS` column (`-` = any model). See [ARCHITECTURE.md](ARCHITECTURE.md#model-conditions) and [SECURITY.md](SECURITY.md#model-restrictions).

See [ARCHITECTURE.md](ARCHITECTURE.md#policy-engine) for the full matching rules.

The admin API validates every field before storing a rule, so a typo fails with a 400 instead of saving a rule that never matches:

- `scope` must be `agent` or `project` (`invalid_scope`), and `effect` must be `allow` or `deny` (`invalid_effect`).
- `pathGlob` must be a string that starts with `/` or `*` (`invalid_path_glob`).
- `models` (`--models`) must be a non-empty array of at most 32 model globs, each at most 128 characters of letters, digits, `. _ - : / @ +` and `*`, and the rule's integration must be a specific LLM integration, not `*` and not an app integration (`invalid_models`). Omit it or send `null` for a rule with no model condition.
- `ttlSeconds` (`--ttl`) must be a number from 0 to 315360000, which is 10 years (`invalid_ttl_seconds`). 0 means no lease.

Related limits on other admin routes:

- An integration's default lease (`PUT /api/integration-leases/:id`) must be a JSON integer from 1 to 315360000. 0 or `null` clears it.

## Approvals

```bash
onegate approvals list [--agent <agentId>]
onegate approvals approve <approvalId>
onegate approvals reject <approvalId>
printf %s "$PIN" | onegate approvals pin set   # owner PIN for relay mode (stdin only)
onegate approvals pin status
onegate approvals pin clear
```

A call held by a `require_approval` rule shows up here. The agent's `403 onegate_approval_pending` carries the `approval_id` (never the decision link), and the owner's notify webhook gets the one-time `/approve/` link. `approve` lets the agent's identical retry (same host, method, path and body) through once.

The owner PIN only matters when the gateway runs with `ONEGATE_AGENT_RELAYS_OWNER_LINKS=1`, where approve and renew links are handed to the agent so a bot can relay them: every decision on those links then asks for the PIN (or the admin token) and a link locks after 5 wrong answers. See [SECURITY.md](SECURITY.md#legacy-relay-mode-onegate_agent_relays_owner_links).

## Credentials and integrations

```bash
onegate integrations list
onegate credentials set <integrationId> --name <n> --data key=value [--data key=value ...]
onegate credentials rm <integrationId>
```

OAuth integrations connect through the browser. The CLI only prints the URL to open:

```bash
onegate integrations connect google --client-id <id> --client-secret <secret> --redirect-base https://gateway.example.com
```

## Audit and usage (read-only)

```bash
onegate audit [--agent <agentId>] [--limit <n>]
onegate usage [--since <ISO>] [--until <ISO>] [--limit <n>]
```

`usage` reports per-connection and per-vendor rollups.

## Projects

```bash
onegate projects list
onegate projects add <name>
onegate projects rm <id>
```

## Cluster

Manage a OneGate cluster (several gateways sharing one configuration,
active/active). Design, security and the full runbook: [CLUSTER.md](CLUSTER.md).

```bash
onegate cluster status                          # node, peers, lag, last pull, clock skew, errors, conflicts
onegate cluster init --advertise http://100.64.0.10:9443
onegate cluster join-token --ttl 15m            # single-use; move it out of band
onegate cluster peers                           # list
onegate cluster peers add http://100.64.0.12:9443
onegate cluster peers remove <node-id>
onegate cluster leave                           # stop replicating; keep the config standalone
```

These are admin API commands (`--host`, `--token`, `--json` apply). The join is a
**local** command run on the new node while OneGate is stopped, because it has no
admin token yet and writes the cluster's DB key and root CA into the data dir.
Here `--token` is the join token (prefer `--token-stdin`, or
`ONEGATE_CLUSTER_JOIN_TOKEN`):

```bash
printf %s "$JOIN_TOKEN" | onegate cluster join http://100.64.0.10:9443 \
  --token-stdin --advertise http://100.64.0.11:9443 [--replace-local-config] [--json]
```

`--advertise` (or `ONEGATE_CLUSTER_ADVERTISE`) is the URL peers use to reach the
node's cluster listener (`ONEGATE_CLUSTER_LISTEN`).

## Exit codes

Admin commands exit non-zero on failure and print a one-line reason to stderr. A rejected admin token reports a 401, an unreachable host reports that the admin API could not be reached, and other API errors surface the server's error and message.
