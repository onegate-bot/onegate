# OneGate as an MCP server

OneGate serves a small [Model Context Protocol](https://modelcontextprotocol.io) server for the agents that already send their traffic through it. An agent's MCP client can ask OneGate what it can reach, whether a call would be allowed, and how to get a missing account connected, without making the call first.

It uses the agent's existing `og_` token. No new credential and no new privilege: every tool wraps something the agent could already do through the proxy.

## Tools

| Tool | What it does |
|---|---|
| `discover_integrations` | Integrations this agent can reach: hosts to call, a coarse access hint (with `modelRestricted: true` when it depends on the requested LLM model), the accounts available (pass an account id as the `x-onegate-connection` header) and non-secret account facts such as a Jira site URL. Same payload as `GET https://onegate.internal/`. |
| `check_access` | `{ host, method?, path?, connection?, model? }` returns `decision`: `allowed`, `denied` or `needs_approval`, plus a `reason` code (`rule_allow`, `default_allow`, `rule_deny`, `default_deny`, `requires_approval`, `lease_expired`, `no_credential`, `connection_not_granted`, `unknown_connection`, `connection_inactive`, `passthrough`, `passthrough_denied`, `invalid_path`, `onegate_self_service`). Read-only: it runs the same policy evaluation as the proxy but sends nothing, holds nothing, mints nothing and notifies no one. `model` is the LLM model the call would ask for; it only matters when a rule limited to specific models applies, in which case the answer also carries `modelConditioned: true` and the `model` it was decided for. Without it (and with no model in the path) such rules are answered as for an unknown model: a model-limited allow is not reported as access. |
| `request_connect_link` | `{ integrationId, connectionName?, scopes?, ttlDays? }` mints a single-use connect link scoped to this agent, for the owner to open. The same path as `POST https://onegate.internal/connect-links`, sharing its limits (10 per hour, 5 outstanding per agent). |
| `check_approval_status` | `{ approvalId }` returns the status of one of this agent's own held calls (the `approval_id` of a `403 onegate_approval_pending`): `pending`, `approved`, `rejected` or `expired`, plus `used`. Never the decision link; another agent's approval reads as unknown. |

No tool approves, grants, or changes rules, connections or credentials. Approval links are never issued to the agent: a held call notifies the owner directly (see [SECURITY.md](SECURITY.md#owner-approvals-require_approval)).

## Pointing an MCP client at OneGate

There are two endpoints with the same tools. The one inside the proxy tunnel is always on. The direct one is opt-in and **off by default**.

### Through the proxy: `https://onegate.internal/mcp` (always on)

A client that honors `HTTPS_PROXY` and trusts the OneGate root CA can use the same sentinel host as the discovery endpoint. The proxy authenticates the tunnel, so no extra header is needed:

```sh
export HTTPS_PROXY=http://agent:$ONEGATE_AGENT_TOKEN@gateway-host:8443
export NODE_EXTRA_CA_CERTS=/path/to/rootCA.pem
export NODE_USE_ENV_PROXY=1      # Node 24+: make fetch honor HTTPS_PROXY
# MCP server URL: https://onegate.internal/mcp
```

Quick check with curl:

```sh
curl -x "http://agent:$ONEGATE_AGENT_TOKEN@gateway-host:8443" --cacert rootCA.pem \
  https://onegate.internal/mcp \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### Direct: `http://<gateway>:8443/mcp` (opt-in, `ONEGATE_MCP_DIRECT=1`)

Many MCP clients take a URL and headers but do not send their own traffic through an HTTPS proxy. For them, OneGate can answer `/mcp` as a plain HTTP request on the proxy port, authenticated with the agent token as a Bearer token. Enable it on the gateway:

```sh
ONEGATE_MCP_DIRECT=1 onegate start    # only "1" or "true" enable it
```

`onegate start` then prints an `mcp:` line with the URL. While it is off (the default), a plain `POST /mcp` on the proxy port gets the same `501` as any other plain request, with no JSON-RPC and no audit row.

```sh
# Claude Code
claude mcp add --transport http onegate http://gateway-host:8443/mcp \
  --header "Authorization: Bearer $ONEGATE_AGENT_TOKEN"
```

```json
{
  "mcpServers": {
    "onegate": {
      "type": "http",
      "url": "http://gateway-host:8443/mcp",
      "headers": { "Authorization": "Bearer ${ONEGATE_AGENT_TOKEN}" }
    }
  }
}
```

`Basic` with the token as the password (the same form as `HTTPS_PROXY=http://agent:<token>@...`) is accepted too. A missing or unknown token gets `401` with a JSON-RPC error body and an `auth_failed` audit row.

**Trade-off.** This is plain HTTP: the agent's `og_` token travels as a Bearer header in clear on the proxy port. That is the same exposure `Proxy-Authorization` already has for proxied calls, but it adds a second listener-level route that accepts the token. Enable it only when the proxy port is on a trusted network (see [SECURITY.md](SECURITY.md#network-posture)), or put TLS in front of it. Otherwise use the tunnel endpoint above.

## Protocol notes

- Streamable HTTP transport, JSON-RPC 2.0. Protocol versions `2025-11-25`, `2025-06-18` and `2025-03-26`: `initialize` echoes a supported requested version, otherwise offers the newest. A request carrying an unsupported `MCP-Protocol-Version` header gets `400`.
- Stateless: no `Mcp-Session-Id`, no server-to-client stream. `POST` is answered with `application/json`; `GET` and `DELETE` get `405`. Messages that are only notifications or responses get `202` with no body.
- Batches (a JSON array) are accepted up to 16 messages. Each request in the batch is answered in order; notifications are not.
- Bodies are capped at 64 KiB, like the other agent self-service endpoint (`413` beyond). The request must be `Content-Type: application/json`, and a request carrying an `Origin` header (a browser) is refused with `403`.
- Errors: `-32700` parse error, `-32600` invalid request, `-32601` unknown method, `-32602` bad params or unknown tool, `-32603` internal error (the detail is logged on the gateway, never returned), `-32001` missing or invalid token. Problems a tool can explain (bad arguments, rate limit, unknown approval) come back as a tool result with `isError: true`.
- Each `tools/call` writes one audit row: decision `mcp_tool`, path `/mcp/tools/<name>` (`unknown` for a name that is not a tool), status `200` or `400` for a tool error. Arguments are never recorded, since a host or path can carry sensitive data.

## MCP gateway

The sections above are about OneGate's **own** MCP server. OneGate also sits in front of **remote** MCP servers of integrations marked as MCP, and applies policy per tool. The first one is GitHub's remote MCP server, `https://api.githubcopilot.com/mcp/` (including its toolset URLs such as `/mcp/x/issues`, `/mcp/readonly` and `/mcp/x/repos/readonly`).

The agent points its MCP client at GitHub's URL as usual, with its traffic going through the proxy (`HTTPS_PROXY` plus the OneGate root CA, as for every other integration). It sends **no GitHub token**: OneGate injects the `github` integration's credential (the stored PAT, or the agent's selected `github` app connection) as `Authorization: Bearer`, the form GitHub documents for the remote server. Any `Authorization` header the agent sends is dropped.

```json
{
  "mcpServers": {
    "github": { "type": "http", "url": "https://api.githubcopilot.com/mcp/" }
  }
}
```

### Per-tool rules (opt-in)

**MCP tools are opt-in.** No tool is callable, and `tools/list` shows none, until a rule explicitly grants it. A broad GitHub rule (`/**`) or an `allow-all` agent grants REST access as before, but **no MCP tools**.

There is no new rule type. Each JSON-RPC message is evaluated as a virtual request on the MCP host, method `POST`, under integration `github`:

| JSON-RPC message | Virtual request | Treatment |
|---|---|---|
| `tools/call` with `name: N` | `POST /tools/N` | Evaluated (opt-in). Allowed: forwarded. Denied: answered by OneGate, never sent. |
| `tools/list` | (none) | Forwarded; tools whose `/tools/<name>` the agent may not call are removed from the result. |
| `initialize`, `ping`, `logging/setLevel`, every `notifications/*`, client responses to server requests | (none) | Protocol plumbing: forwarded without a decision. |
| any other method `M` (`resources/read`, `resources/list`, `prompts/get`, `completion/complete`, ...) | `POST /M` | Evaluated (opt-in). Denied: JSON-RPC error `-32003`. |

How virtual paths are decided (REST policy is unchanged):

- **Only explicit rules grant.** An allow (or `require_approval`) rule counts for a tool only if its path glob, after any host qualifier, starts with `/tools/`: `/tools/get_*`, `/tools/**`, `api.githubcopilot.com/tools/**`. For another method the prefix is its namespace (`/resources/`, `/prompts/`, `/completion/`). Generic globs (`/**`, `/*`, `**`, a bare host such as `api.githubcopilot.com`) never grant.
- **The default is deny**, whatever the agent's default policy, so a tool with no explicit rule is refused and hidden.
- **Every deny rule still applies**, generic or explicit (fail closed). A `/**` deny refuses every tool; `.../tools/merge_pull_request` refuses one.
- **A generic `require_approval`** (`/**`) gates tools that an explicit rule grants, but it cannot grant on its own. Leases and connection scoping work as usual.
- **Repo-level restrictions are not applied to tool arguments yet.** A REST deny such as `/repos/acme/secret/**` does not match `/tools/get_file_contents`, even when the tool's arguments name that repository. Restrict an agent's MCP tools with tool rules (or keep it off MCP entirely) when REST repo restrictions matter. Matching tool arguments against repo rules is future work.

Example rules:

```sh
# Read-only GitHub tools
onegate rules add --scope agent --subject <agentId> --integration github --effect allow --methods POST \
  --path 'api.githubcopilot.com/tools/get_*'
onegate rules add --scope agent --subject <agentId> --integration github --effect allow --methods POST \
  --path 'api.githubcopilot.com/tools/list_*'
onegate rules add --scope agent --subject <agentId> --integration github --effect allow --methods POST \
  --path 'api.githubcopilot.com/tools/search_*'
# Pull-request work, but never merging
onegate rules add --scope agent --subject <agentId> --integration github --effect allow --methods POST \
  --path 'api.githubcopilot.com/tools/*_pull_request*'
onegate rules add --scope agent --subject <agentId> --integration github --effect deny --methods POST \
  --path 'api.githubcopilot.com/tools/merge_pull_request'
# Opening issues needs the owner's approval, per call and per arguments
onegate rules add --scope agent --subject <agentId> --integration github --effect allow --methods POST \
  --path 'api.githubcopilot.com/tools/create_issue' --action require_approval
# Repository content through MCP resources
onegate rules add --scope agent --subject <agentId> --integration github --effect allow --methods POST \
  --path 'api.githubcopilot.com/resources/**'
# Every GitHub MCP tool (explicit opt-in to all of them)
onegate rules add --scope agent --subject <agentId> --integration github --effect allow --methods POST \
  --path 'api.githubcopilot.com/tools/**'
```

Also note:

- **Tool names are literal path segments.** Only names of 1 to 128 characters from `A-Z a-z 0-9 _ - .` (not starting with `.` or `-`) are evaluated and forwarded. A call with any other name is refused with `-32602`, and such tools are hidden from `tools/list`. Allow globs are case-sensitive and deny globs case-insensitive, as for paths.
- `check_access` on OneGate's own MCP server answers per-tool questions with the same opt-in semantics: `{ "host": "api.githubcopilot.com", "method": "POST", "path": "/tools/merge_pull_request" }`.

### What the agent sees when a call is refused

A denied `tools/call` gets a normal tool result with `isError: true`, so the model reads why. The text is JSON with the same fields as the HTTP 403 body:

```json
{ "jsonrpc": "2.0", "id": 7, "result": { "isError": true, "content": [{ "type": "text", "text": "<payload as JSON>" }] } }
```

where the payload is, for example:

```json
{
  "error": "onegate_policy_denied",
  "message": "OneGate policy does not allow agent \"bot\" to call the GitHub MCP tool \"merge_pull_request\". The call was not sent. An explicit deny rule matched.",
  "rule_id": "rul_..."
}
```

- `onegate_policy_denied`: an explicit deny (`rule_id`), or no explicit tools rule allows it. In the default-deny case the owner is notified (deduped) and the agent gets the `connect_url` the HTTP path offers.
- `onegate_approval_pending`: a `require_approval` rule held it. The approval is bound to the agent, host, the virtual path and the SHA-256 of the canonical arguments, so the owner approves this tool **with these arguments**. After approval, calling the same tool with the same arguments (any JSON-RPC id, any key order) goes through once. `approval_status_url` is returned; the decision link only in legacy relay mode.
- `onegate_lease_expired`: the agent's time-boxed GitHub access lapsed.

A denied notification (`tools/call` without an id) is dropped. In a batch every message is decided on its own: the allowed ones are forwarded as a new batch, the denied ones never leave OneGate, and OneGate's replies are merged into the upstream answer (JSON array, or extra SSE events ahead of the upstream stream).

### Transport handling

- **POST** bodies must be `application/json`, uncompressed, at most `ONEGATE_MAX_BUFFERED_BODY` (32 MiB by default, `413` beyond). Batches are capped at 16 messages. OneGate forwards its own re-serialization of the messages it evaluated, never the agent's raw bytes, so duplicate JSON keys cannot make GitHub see a different call than policy did.
- **Responses** are relayed as is when nothing needs changing. When the request had a `tools/list` (or OneGate has replies to merge), the response is inspected: `application/json` is buffered (16 MiB cap) and rewritten; `text/event-stream` is parsed event by event by a hand-written SSE parser (16 MiB per event), and only `data` that is a `tools/list` result is rewritten; other events, ids and comments pass through. OneGate asks for `accept-encoding: identity`. A compressed, oversized, non-JSON or invalid answer that must be inspected fails closed (`502 onegate_mcp_bad_upstream_response`, or the stream is cut).
- **GET** (the optional server-to-client SSE stream) gets `405`, which the spec defines as "no stream here". Server notifications such as `tools/list_changed` therefore do not arrive outside a POST, and a `Last-Event-ID` resumption cannot replay an unfiltered `tools/list` result. **DELETE** (session end) is forwarded.
- `Mcp-Session-Id` and `MCP-Protocol-Version` pass through both ways. GitHub's own `X-MCP-Toolsets`, `X-MCP-Tools`, `X-MCP-Readonly` and `X-MCP-Lockdown` request headers pass through too; they can only narrow what GitHub offers, and policy applies regardless.

### No login prompts, no tokens to the agent

- `WWW-Authenticate` (GitHub's Bearer challenge with `resource_metadata` pointing at its OAuth protected-resource metadata) and `Set-Cookie` are stripped from every MCP response.
- An upstream `401` becomes `502 onegate_upstream_auth_failed` ("ask your owner to reconnect"), so the agent's MCP client never starts an OAuth flow. The `401` still counts toward benching a failing app connection.
- A redirect is relayed only within the MCP endpoint on the same host; anything else (a login page, an authorization server) becomes `502 onegate_upstream_redirect_blocked`.
- Only the `/mcp` prefix of `api.githubcopilot.com` is gatewayed. Every other path on that host, including `/.well-known/oauth-protected-resource/...` and the Copilot API, gets `404 onegate_not_mcp_endpoint` and is never sent the PAT.

### Audit

One row per JSON-RPC request, never argument values:

| Row | `decision` | `path` | `status` |
|---|---|---|---|
| allowed `tools/call` | `allow` (with `rule_id`, `approval_id` when an approval let it through) | `/tools/<name>?args_sha256=<hex>` | upstream status |
| denied `tools/call` | `deny` | `/tools/<name>?args_sha256=<hex>` | `403` |
| other evaluated method | `allow` / `deny` | `/<method>` | upstream / `403` |
| plumbing request, `tools/list` | `allow` | `/initialize`, `/ping`, `/tools/list`, ... | upstream status |
| POST with only notifications/responses, DELETE | `allow` | the HTTP path (`/mcp/`) | upstream status |

`args_sha256` is the SHA-256 of the arguments as canonical JSON (keys sorted recursively, no whitespace), so identical calls can be correlated without recording what they contained. Unlike OneGate's own tools (`mcp_tool`), these rows use the ordinary `allow` and `deny` decisions, with host `api.githubcopilot.com` and integration `github`.

### Scopes

GitHub does not list scopes for the remote server; each tool needs whatever its REST or GraphQL calls need. The `github` integration's connect guidance (classic `repo`, plus `read:org`; or fine-grained Contents, Issues, Pull requests, Metadata) covers the repository, issue and pull-request tools. Tools for other areas need more on the stored token, for example `security_events` (code scanning, Dependabot, secret scanning), `gist`, `project`, `notifications`, `read:packages`, or `workflow` / Actions permissions. OneGate does not request or add scopes: a tool the token cannot use returns GitHub's own error. Widen the token deliberately, and keep the rules narrower than the token.

### Not supported (yet)

- The direct `http://<gateway>:8443/mcp` endpoint is OneGate's own server only; it does not proxy remote MCP servers. Use the proxy path.
- The server-to-client GET stream (see above).
- Remote MCP servers other than GitHub's. Another integration opts in by declaring `mcp: { endpoints: [{ host, path }] }` and the same path-scoped claim in `hosts`.
