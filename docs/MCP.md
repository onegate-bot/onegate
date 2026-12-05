# OneGate as an MCP server

OneGate serves a small [Model Context Protocol](https://modelcontextprotocol.io) server for the agents that already send their traffic through it. An agent's MCP client can ask OneGate what it can reach, whether a call would be allowed, and how to get a missing account connected, without making the call first.

It uses the agent's existing `og_` token. No new credential and no new privilege: every tool wraps something the agent could already do through the proxy.

## Tools

| Tool | What it does |
|---|---|
| `discover_integrations` | Integrations this agent can reach: hosts to call, a coarse access hint, the accounts available (pass an account id as the `x-onegate-connection` header) and non-secret account facts such as a Jira site URL. Same payload as `GET https://onegate.internal/`. |
| `check_access` | `{ host, method?, path?, connection? }` returns `decision`: `allowed`, `denied` or `needs_approval`, plus a `reason` code (`rule_allow`, `default_allow`, `rule_deny`, `default_deny`, `requires_approval`, `lease_expired`, `no_credential`, `connection_not_granted`, `unknown_connection`, `connection_inactive`, `passthrough`, `passthrough_denied`, `invalid_path`, `onegate_self_service`). Read-only: it runs the same policy evaluation as the proxy but sends nothing, holds nothing, mints nothing and notifies no one. |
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
