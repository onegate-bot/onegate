# Architecture

OneGate is a single Node.js process with two listeners and one SQLite database
(three listeners when the optional cluster listener is on, see
[CLUSTER.md](CLUSTER.md)).

```
                        ┌────────────────────────────────────────────────┐
                        │                 OneGate process                │
  agent traffic ──────▶ │  proxy listener (:8443)                        │
  (HTTP CONNECT)        │    ├─ proxy auth (agent token)                 │
                        │    ├─ host → integration lookup                │
                        │    ├─ unmatched host → opaque TCP passthrough  │
                        │    └─ matched host → TLS terminate (leaf cert) │
                        │         ├─ policy engine (rules)               │
                        │         ├─ credential injection (integration)  │
                        │         ├─ direct TLS to vendor + bridge       │
                        │         └─ audit log                           │
  admin traffic ──────▶ │  admin listener (:8080)                        │
  (browser / API)       │    ├─ REST API (Bearer admin token)            │
                        │    ├─ static web UI                            │
                        │    ├─ /ca.pem (public)                         │
                        │    └─ /oauth/google/callback (state-protected) │
                        │                                                │
                        │  store: node:sqlite (WAL)  ·  CA: node-forge   │
                        └────────────────────────────────────────────────┘
```

## Components

| Module | Responsibility |
|---|---|
| `src/ca.ts` | Root CA generation at init, leaf certificate minting per host (cached memory + disk, re-minted near expiry) |
| `src/proxy/server.ts` | CONNECT handling, proxy auth, TLS termination, request bridging |
| `src/proxy/forward.ts` | Forwarding an already-allowed request: header filtering, bounded body buffering, credential injection, direct TLS to the vendor, `allow` audit row, response streaming |
| `src/policy.ts` | Rule evaluation (glob matching, deny-over-allow) |
| `src/discovery.ts`, `src/mcp.ts`, `src/mcp-tools.ts` | Agent self-service: discovery payload, approval status, and the MCP server (transport and tools) |
| `src/mcp-gateway.ts`, `src/proxy/mcp-gateway.ts` | MCP gateway for remote MCP servers of integrations marked `mcp`: JSON-RPC classification, virtual policy paths, `tools/list` filtering (JSON and a hand-written SSE parser), header sanitizing (pure half); per-message policy, forwarding via `forwardUpstream`, audit (proxy half) |
| `src/store/db.ts` | SQLite store: agents, projects, credentials, rules, audit, settings |
| `src/integrations/` | Integration registry, GitHub and Google built-ins, community loader |
| `src/admin/api.ts` | REST API, OAuth connect flow, static UI hosting |
| `src/cli.ts` | `init`, `start`, `print-ca`, `agent add/list`, `admin reset-token` |
| `src/store/cluster-schema.ts` | Which tables/columns replicate in a OneGate cluster, and the TEMP capture triggers |
| `src/cluster/` | OneGate cluster: replication state and LWW apply (`state.ts`), transport crypto (`crypto.ts`), the cluster listener (`server.ts`), peer client (`client.ts`), the replication loop (`runtime.ts`), and the local join (`join.ts`) |

## Request flow (matched host)

1. Agent's HTTP client sends `CONNECT api.github.com:443` to the proxy with `Proxy-Authorization` carrying its `og_` token (Basic password or Bearer).
2. The token's sha256 is looked up. Unknown token: `407` and an `auth_failed` audit row.
3. The target host is resolved against integration host lists (exact match, or dot-prefix suffix match like `.googleapis.com`). No match, or port other than 443: raw TCP passthrough, audited as `passthrough`, never decrypted.
4. On a match the gateway replies `200 Connection Established` and wraps the socket in server-side TLS using a leaf certificate for that host minted from the install-time root CA (this is why agents must trust the root).
5. Each HTTP request inside the tunnel is canonicalized (see "Request path canonicalization" below) and evaluated by the policy engine. A target that is not an absolute path (absolute-form `http://...`, `*`): `400 onegate_invalid_path`, audited as `invalid_path`. Deny: `403 onegate_policy_denied`, audited.
6. The integration's `inject()` rewrites headers (replacing the agent's placeholder credential with the real one). No stored credential: `502 onegate_no_credential`.
7. The gateway opens a **direct** TLS connection to the real vendor (dedicated keep-alive agent, never an ambient proxy), forwards the request, streams the response back, and writes an `allow` audit row with the upstream status.

## Agent discovery endpoint

An agent often needs an account-specific URL or id that lives only in OneGate (for example its Jira `siteUrl`). The gateway exposes a self-describing, secret-free discovery endpoint so the agent can learn this without asking a human.

The agent makes a normal `CONNECT onegate.internal:443` through the proxy with its `og_` token, then `GET /`. The host `onegate.internal` is a sentinel intercepted in the proxy after token auth: TLS is terminated locally with a leaf from the same root CA the agent already trusts, and the request is served in-process (never forwarded upstream, no audit row). GET only, otherwise `405`.

`GET /approvals/<id>` on the same host returns the status of one of the calling agent's own held calls (`pending`, `approved`, `rejected`, `expired`, plus `used`), so a bot can wait for its owner's decision. It never carries the decision token, and another agent's approval reads as `404`. The `onegate_approval_pending` 403 points at it as `approval_status_url`.

The JSON response lists every integration the agent has at least one account for, and for each: a coarse `access` hint (`allowed` or `denied`, from the policy engine at path `/`), the account(s) (named app connections granted to the agent, or the legacy shared credential), each account's non-secret `summary` (built by the integration's optional `accountSummary(cred)`, e.g. Jira's `siteUrl` and `apiBaseUrl`), and `defaultAccountId`. A sole account auto-defaults. LLM-vendor integrations fall away naturally (they expose no app accounts). The payload is strictly non-secret: only ids, names, and summary facts, never credential values.

## Agent MCP endpoint

The same self-service is offered as an MCP server (`src/mcp.ts` transport, `src/mcp-tools.ts` tools; setup in [MCP.md](MCP.md)). It is a hand-written Streamable HTTP + JSON-RPC 2.0 server, stateless, answering every `POST` with JSON. Two entry points share one handler:

- `POST https://onegate.internal/mcp` inside the discovery tunnel. The proxy already authenticated the CONNECT, exactly as for `GET /`.
- `POST http://<gateway>:<proxy port>/mcp` as a plain origin-form request to the proxy listener, with the `og_` token in `Authorization` (Bearer, or Basic with the token as password). This one is **opt-in** (`ONEGATE_MCP_DIRECT=1` or `true`, threaded into the proxy as `mcpDirect`) and off by default, because it puts a plain-HTTP Bearer token on the proxy port. Enabled, it is the one plain-HTTP route the proxy listener serves. Every other non-CONNECT request still gets `501`, including absolute-form `GET http://.../mcp`. Disabled, `/mcp` gets that `501` too.

The four tools reuse existing paths rather than adding logic of their own: `discover_integrations` is `buildDiscovery`; `check_access` replays the proxy's decision sequence (host to integration resolution, phase-1 `evaluate`, read-only connection resolution, phase-2 re-evaluation, credential presence, passthrough host-deny) with no side effects; `request_connect_link` calls the proxy's single self-mint function that also backs `POST /connect-links`, so the two share the per-agent rate limit and outstanding cap; `check_approval_status` is the same `approvalStatusFor` read as `GET /approvals/<id>`. Every tool is scoped to the authenticated agent. Unlike the discovery reads, each `tools/call` writes one `mcp_tool` audit row (tool name only, never arguments).

## MCP gateway (remote MCP servers)

An integration can declare `mcp: { endpoints: [{ host, path }] }` (with the same path-scoped claim in `hosts`). The `github` integration does, for `api.githubcopilot.com` `/mcp`, so GitHub's remote MCP server reuses the `github` credential, connections, connect links and rules. Setup and rule examples: [MCP.md](MCP.md#mcp-gateway).

In `onInnerRequest`, after canonicalization and path-aware integration resolution, and only when the resolved integration has `mcp`:

1. `mcpEndpointFor` classifies the path. Under an endpoint: the MCP gateway takes the request. On an endpoint host the integration claims only for MCP but outside every endpoint: `404 onegate_not_mcp_endpoint`, audited `deny`. Anything else (for GitHub: `api.github.com` and the other REST and git hosts) continues down the unchanged HTTP path.
2. `serveMcpGateway` (POST): read the body with the usual buffering cap, parse and classify every JSON-RPC message (`planMcpBody`), resolve the app connection once (`resolveConnectionForRequest`, same errors as HTTP), then evaluate each non-plumbing message with `evaluateMcpVirtual()` (opt-in: only rules whose glob explicitly targets the namespace, such as `/tools/...`, grant; every deny applies; default deny regardless of the agent's default policy) at its virtual path (`/tools/<name>` for `tools/call`, `/<method>` otherwise), method `POST`, on the endpoint host, with the resolved connection id (phase 2 directly). Allow: queued for forwarding. `require_approval`: redeemed (bound to the virtual path and canonical-argument hash) or held via `pendingApprovalFor`. Deny / lapsed lease: owner notification and links as on the HTTP path, a local reply (tool result with `isError: true`, or JSON-RPC error `-32003`), and a `deny` audit row.
3. Nothing left to forward: answer locally (`200` with the replies, or `202`). Otherwise check the credential (`respondNoCredential` on none), re-serialize the allowed messages, force `accept-encoding: identity`, and call `forwardUpstream` with three optional hooks it gained for this: `body` (send this buffer instead of reading `req`), `audit` (write the per-message `allow` rows with the upstream status instead of the default single row) and `respond` (take over the response).
4. The `respond` hook strips `WWW-Authenticate`, `Set-Cookie` and hop-by-hop headers, turns `401` into `502`, refuses redirects off the endpoint, and, when the request had a `tools/list` or there are local replies to merge, rewrites the body: buffered JSON (16 MiB cap) or a streaming `SseRewriter` (16 MiB per event) that filters `tools/list` results by the same policy and prepends OneGate's replies as SSE events. Otherwise the response streams through untouched.

GET answers `405` (no server-to-client stream through the gateway); DELETE is forwarded. The direct `/mcp` listener route stays OneGate's own server.

## Policy engine

Rules have: scope (`agent` or `project`), subject id, integration id (or `*`), HTTP methods (or `*`), path glob, effect (`allow` or `deny`).

Evaluation for a request: collect the agent's own rules plus its project's rules, check deny rules first (any match wins), then allow rules, otherwise fall back to the agent's default policy (`allow-all` or `deny-unmatched`).

Connection-scoped rules (`connectionId` + `connectionScope` `only`/`except`) participate only when the request resolved to (or away from) that connection; the proxy re-evaluates after resolving the connection (phase 2). They are inert unless `ONEGATE_CONNECTION_SCOPED_RULES` is on, except for rules with `connectionScopeEnforced`, which the connect wizard creates for the connection it just made: those are always bound to their connection, so a wizard redeem authorizes exactly that connection and nothing else. The wizard never edits existing rules or their leases. Agent self-minted connect links (`minted_by = 'agent'`) are rate-limited (10/hour/agent) and capped (5 outstanding/agent).

Path globs: `*` matches one path segment, `**` matches anything (including a decoded newline). Query strings are excluded from matching. Globs are compiled to anchored regexes and cached.

### Request path canonicalization

`canonicalizeRequestTarget` (`src/policy.ts`) turns the request target into two views of ONE path, so the request policy matched is the request the vendor serves:

- **Policy view** (`normalizeRequestPath`): the path part (before the first raw `?`) is percent-decoded exactly once, then `.`/`..` segments and duplicate slashes are collapsed. The query string is kept verbatim and never decoded. Policy, path-scoped host claims, approvals and audit all use this view. One escape: a decoded `?` (only reachable as `%3F`) is written back as `%3F`, so the matcher's query split always lands on the real query separator. A literal `%3F` text (sent as `%253F`) therefore reads the same to policy; only a glob containing `%3F` could tell them apart.
- **Wire view**: the same canonical path re-encoded by `encodePathForUpstream`. Every byte outside RFC 3986 `pchar` is percent-encoded, including `%`, `?`, `#`, `\`, space and control characters, and so is `;`. `/` stays the separator, and the other sub-delims plus `:` and `@` stay raw (Google `name:method`, Telegram `/bot<id>:<token>/`). The vendor's single decode therefore yields exactly the policy view, and a decoded space can never reach `https.request` raw (it used to throw there and crash the process). Encoding the delimiters is what closes path confusion: `/v1/admin;x/users` goes out as `/v1/admin%3Bx/users`, which Tomcat-style servers do not split into a path parameter (they parse `;` on the undecoded path), and `%5C` and `%23` are plain data too. S3 keys and other ids that contain `;` or `?` work unchanged. The query gets only wire-safety encoding (space, controls, non-ASCII). `inject()` sees the wire view in `ctx.path`. The AWS signer derives the SigV4 canonical URI from it the way AWS does (S3: decoded key UriEncoded once; other services: wire path UriEncoded again), so the signature matches what is sent.
- **Deny also matches the lenient reading.** A deny rule additionally matches the path with `\` read as `/` and `;params` stripped from each segment, which is how an IIS- or Tomcat-style server could route it after decoding. This only refuses more, in the same way deny already matches case-insensitively. Allow rules never use it.
- **`%2F` is a separator.** It decodes to `/` and is forwarded as `/` (this is what makes `/repos%2Fowner%2Frepo` hit a `/repos/owner/repo/**` deny). A vendor that needs a literal `%2F` inside one segment (GitLab `projects/group%2Fproject`) must be addressed by an alternative form (GitLab's numeric project id) or double-encoded (`%252F`, which policy sees as the literal text `%2F` and the vendor receives as `%252F`).
- **Refused (400, audited `invalid_path`)**: any target that does not canonicalize to an absolute path (absolute-form `http://...`, asterisk-form `*`).

Host-qualified globs: a glob that does not start with `/` is `<hostGlob>[/<pathGlob>]`, for example `http-intake.logs.us5.datadoghq.com/**`, `*.datadoghq.com` or `**.datadoghq.com/v1/**`. The host part is matched label by label and always case-insensitively (a trailing dot on the host is ignored): `*` matches exactly one DNS label (inside a label, as in `api-*.example.com`, it matches any characters within that label), `**` matches zero or more labels (so `**.example.com` also covers `example.com`), and at least one label must be literal. A missing path part means `/**`; a present one is an ordinary path glob. On a TLS-terminated request the rule matches when both the host and the path match, with the usual case rules for the path (deny case-insensitive, allow case-sensitive). Rule creation (admin API, CLI, UI) rejects any glob that is neither a path (`/...`, or a bare `**` / `**` followed by a slash) nor a valid host-qualified glob with a 400 `invalid_path_glob`. Legacy rows stored before this check keep their old meaning.

Passthrough enforcement: a host no integration claims goes through an opaque tunnel, so neither the method nor the path is visible. Before the tunnel is opened (and before DNS resolution), the agent's rules are checked for a live DENY rule whose host-qualified glob's host part matches the CONNECT host. The rule's integration id, methods and path part are ignored, so a deny on `api.example.com/v1/admin/**` refuses every tunnel to `api.example.com` (fail-closed). A `require_approval` rule cannot be held on a tunnel and blocks too. Connection-scoped rules never apply (a tunnel has no app connection) and lapsed rules are skipped. A match is answered `403 Forbidden` and audited as decision `deny` with the rule id. Allow rules are not consulted: passthrough stays default-open for every host no deny names. Host rules match the name in the CONNECT request, not the resolved address, so an agent that tunnels to the IP literal or another alias of the same service is not caught by a host rule.

Google's products share hosts (Calendar and Drive both live on `www.googleapis.com`), so per-product permission is expressed with path globs, e.g. allow `/calendar/**` but not `/drive/**`.

### Model conditions

A rule may carry `models`: a non-empty list of globs over the LLM model name a request asks for (`gemini-*-flash*`, `claude-fable-*`). `*` matches any run of characters (a model name is not a path, so there is no `**` and `/` is an ordinary character), everything else is literal, and matching is anchored and case-insensitive. A rule without `models` (every rule that existed before the field) is unaffected. Rule creation validates the list (at most 32 globs of at most 128 characters, letters, digits and `. _ - : / @ +` plus `*`; `400 invalid_models` otherwise) and stores it lowercased in the nullable `rules.models` column, which older databases gain in place through the same idempotent `ALTER` step as the other later-added rule columns.

The model condition is one more thing a rule has to match, after integration, method, path and connection scope. Everything else is unchanged: deny still beats `require_approval` beats allow beats the default policy, leases lapse as before (a lapsed model-limited allow only offers a renewal for a model it covered), and several model-limited rules combine like any other rules.

**Where the model is read.** `resolvePolicyModel` (`src/llm/usage.ts`) returns the bare model name or "unknown":

- from the URL path, for the Gemini form `/v1beta/models/<name>:generateContent` (the `:method` suffix and the query string are not part of the name);
- from the top-level `model` string of the JSON request body, for Anthropic, OpenAI, OpenRouter, DeepSeek, TypeSafe and Gemini's OpenAI-compatible endpoint (a leading `models/` is dropped);
- when both name a model they must agree.

There is no alias resolution: the rule sees the string the client sent. It is stricter than the best-effort `extractRequestModel` that labels usage rows: the whole buffered body is parsed (not only its first 256 KiB), the query string and a second percent-decode are never consulted, and the model is unknown when the body repeats the top-level `model` key, spells it in another letter case (`Model`, even alone), carries a top-level `models` key in any letter case, or uses a repeated `models/models/` prefix. `/models/` in the path is matched case-insensitively. `check_access` resolves its `model` argument through the same function, so it agrees with the proxy.

**When it is read.** Policy is evaluated before the request body is read. `rulesConsultModel` first asks whether any rule with a model condition applies to this request apart from that condition (same integration, method, path, host and connection scope). Only then, and only for an LLM integration, the proxy buffers the body before the policy check, bounded by the same `ONEGATE_MAX_BUFFERED_BODY` cap as the buffering every LLM integration already does after it (they all declare `needsBody`), and hands that buffer on to whichever path forwards the request, so the body is read exactly once. A request no model-conditioned rule applies to takes the old code path untouched: nothing is buffered earlier, and its verdict, audit row and response are what they were.

**Unknown model fails closed.** The model is unknown when there is no body, the body is not a JSON object, it has no usable `model` string, it is over the buffering cap, the path and body disagree, or the integration is not an LLM vendor. Then:

- a model-limited **allow** does not match, so it never grants;
- a model-limited **deny**, and a model-limited **`require_approval`** gate (which is stored as a deny), does match, so neither can be dodged by making the model unreadable.

The same asymmetry applies when the rule's own stored globs cannot be read back (the empty list, which is never stored on purpose): the allow matches nothing, the deny or gate matches every model.

The same holds for every caller that has no model to offer: the MCP gateway's tool calls, the opaque passthrough check (a host-qualified deny with `models` blocks the host) and the agent-facing access check when it is not told one. Because of this the admin API only accepts `models` on a specific LLM integration (not `*`, not an app integration), where the rule would otherwise fail closed on every request.

A verdict that a model-conditioned rule took part in carries `modelConditioned`. The proxy uses it to name the model in the `403 onegate_policy_denied` message (plus a `model` field, `null` when unknown), to skip the connect link and the "not connected" owner notification on such a default-deny (the integration is wired, just not for that model), and to record the model on the deny's audit row.

## Data model

SQLite via the built-in `node:sqlite` (Node >= 22.13, zero native dependencies), WAL mode, foreign keys on.

- `projects` (id, name)
- `agents` (id, name, project_id, token_hash unique, default_policy)
- `credentials` (id, integration_id unique, name, data JSON)
- `rules` (id, scope, subject_id, integration_id, methods JSON, path_glob, effect, connection_id, connection_scope, connection_scope_enforced, lease columns, created_by, action)
- `audit` (ts, agent_id, integration_id, method, host, path, decision, status, rule_id)
- `settings` (key, value) for the admin token hash and cached Google access tokens
- `connections` (id, kind, vendor, name, data JSON, is_default) for multi-credential LLM vendors
- `agent_llm_config` (agent_id, enabled, strategy, connection_ids JSON)
- `llm_strategy_state` (agent_id, vendor, active_index, rr_cursor, calls_since_fallback, cooldowns JSON)
- `llm_usage` (ts, connection_id, agent_id, vendor, strategy, requests, errors, token columns, selected, failover, status)

Secrets at rest: agent and admin tokens are stored only as sha256 hashes. Integration credentials are stored as-is in the database (the gateway must read them to inject), so protect the data directory. See [SECURITY.md](SECURITY.md).

## LLM connection routing

LLM vendors (anthropic, openai, gemini, openrouter, deepseek, typesafe) can hold multiple credentials at once. These live in the `connections` table (kind `llm`, named, exactly one default per vendor), separate from the single-credential `credentials` table that apps keep using.

Per agent, an `agent_llm_config` row holds an enabled flag, a strategy and an ordered list of connection ids. When a request hits an LLM integration host and the agent has an enabled config with at least one connection of that vendor, the proxy routes through the strategy engine (`src/llm/strategy.ts`) instead of the app credential path. When there is no enabled config, behavior is exactly as before: the stored app credential is injected, or `502 onegate_no_credential` when none exists. Hosts of integrations disabled via `ONEGATE_DISABLED_INTEGRATIONS` are not registered at all and fall through to opaque passthrough, which is how a bot whose own LLM backend sits behind the gateway keeps working.

Strategies (state persisted per agent and vendor in `llm_strategy_state`):

- **fallback**: requests go to the connection at `active_index` (initially the first). On an error the index advances to the next connection. While a non-primary connection is active, a call counter runs and after 10 calls the index returns to the primary, retrying it.
- **round-robin**: a cursor rotates through the list, skipping connections that are cooling down. An error puts that connection on a 10-call cooldown (decremented once per selection). If everything is cooling, selection proceeds anyway in cursor order so the agent is never hard-stopped.

In-request failover: LLM hosts are marked `needsBody`, so the request body is buffered and the response head is only written once the upstream answers. On a connection error, an injection error, a 401, a 429 or a 5xx (including non-standard codes such as TypeSafe's `529 Overloaded`) before any bytes were streamed, the proxy marks the error in the strategy state and retries exactly once with the next selected connection, replaying the buffered body. A second failure is streamed back to the client as is.

Inactive connections: a connection whose credential upstream keeps rejecting is taken out of rotation instead of being retried every ten calls forever. Each upstream 401 increments the connection's `auth_failures`; any response below 400 resets it; the 3rd consecutive 401 (`AUTH_FAILURE_DEACTIVATE_AFTER`) sets `inactive_at` and `inactive_reason` and writes one `connection_deactivated` audit row. Only 401 counts: 429 and 5xx are transient and keep the ordinary cooldown/failover, and 403 is excluded because vendors use it for permission refusals another key would not fix. An inactive connection is never selected: LLM routing drops it from the candidate list, and app resolution skips it (a saved choice or default that went inactive falls through to the next granted connection). When every candidate is inactive the proxy answers `503 onegate_connection_inactive` listing the connections, and never falls through to the legacy credential. Only an admin clears the state (`POST /api/connections/:id/activate`, `onegate connections activate <id>`), which also resets the failure count so the connection is retried with a full budget; `POST /api/connections/:id/deactivate` (optional `{ reason }`) benches one by hand. App requests are not retried in-request (their body may be streamed), so the agent sees the 401s that bench an app credential; LLM requests fail over on the 401 itself. The columns are added to existing databases by the same idempotent `ALTER TABLE` migration; every existing connection starts active.

Observability: the final audit row of a routed request carries `connection_id`, `connection_name`, `llm_vendor`, `llm_strategy` and `llm_failover` (these columns are added to existing databases by an idempotent `ALTER TABLE` migration at startup). `GET /api/audit` additionally returns `llmConnectionName`, the connection's CURRENT name resolved from its id (falling back to the name captured at request time, then to the bare id, when the connection has since been deleted), which the UI shows as a Connection column. Each attempt, including errored ones, also writes a row to `llm_usage` with request and error counters, the upstream status and a failover flag.

Token accounting is best effort (`src/llm/usage.ts`): on the success path the proxy taps the upstream response stream and fills `input_tokens` and `output_tokens` on the usage row when the body ends. The forwarded bytes are never altered, delayed or buffered. Detection is shape based: anthropic JSON `usage.input_tokens`/`output_tokens` (TypeSafe Jev evaluations use the same shape), anthropic SSE (`message_start` carries the input count, the last `message_delta` carries the cumulative output count, parsed line by line as the stream passes), openai `prompt_tokens`/`completion_tokens` (streams only when the final chunk carries usage via `stream_options.include_usage`), gemini `usageMetadata`. Inspection memory is capped at 256 KiB (JSON bodies past the cap, or a single oversized SSE line, are skipped silently) and non-JSON, non-SSE bodies are not inspected at all, so their token columns stay null. gzip, deflate and br bodies are decompressed for inspection only (raw buffer capped at 4 MiB, decompressed output at 256 KiB); any other or multi-value `content-encoding` is skipped and records null tokens.

## Audit source and reason

Every audit row records a raw `decision` and upstream `status`, but those alone do not tell an operator (or the agent's owner) who actually blocked a request. A `403` could be OneGate refusing on policy, or the vendor itself rejecting the call. To make that legible, `GET /api/audit` derives two extra fields at read time from the existing columns (`src/audit-meta.ts`), so no migration is needed and historical rows are labelled retroactively:

- **`source`** is `onegate` when the row is one of OneGate's own blocks (`deny`, `auth_failed`, `no_credential`, `unknown_connection`, `connection_not_granted`, `body_too_large`, `invalid_path`), and `upstream` for `allow` and `passthrough` rows where the request reached the vendor.
- **`reason`** is a short plain-words explanation for any non-clean outcome (for example "Blocked by OneGate: no allow rule matches this agent and integration. Add an allow rule to permit it."), and `null` for a clean success.

An `allow` row for a call that a `require_approval` rule held also carries the `approvalId` that let it through (stored, in a column added by the idempotent audit migration), and its `reason` reads "Allowed by OneGate after owner approval <id>". See [SECURITY.md](SECURITY.md) for how approvals are bound to the request (including its upstream host, stored in `approvals.host`) and redeemed once, and why the decision link is never returned to the agent unless `ONEGATE_AGENT_RELAYS_OWNER_LINKS` is set.

A `deny` row that a model-conditioned rule took part in also stores the model it was decided on in `policy_model` (`policyModel` in the API; an empty string when the model could not be determined, `null` on every other row), and its `reason` names it: "rule <id> refuses the requested model ..." or "no allow rule covers the requested model ...". See [Model conditions](#model-conditions).

The admin UI surfaces `source` as a Source column with the `reason` shown as a sub-row, so a denied call reads as "blocked by OneGate, here is why" versus "the vendor returned this status".

## Admin API

All `/api` routes require `Authorization: Bearer <admin token>`. Public exceptions: `/api/health` (returns `{ ok, version }` plus `commit`, the short commit the build was made from, when known), `/ca.pem` and the OAuth callback. The long-standing route families are agents (`/api/agents` CRUD plus `rotate-token`), projects (`/api/projects`), integrations and their single app credential (`/api/integrations`, `PUT/DELETE /api/credentials/:integrationId`), the OAuth connect flow (`POST /api/integrations/:id/oauth/start`, `GET /oauth/:id/callback`), rules (`/api/rules`) and the audit log (`GET /api/audit`).

The LLM routing feature adds:

| Route | Behavior |
|---|---|
| `GET /api/connections` | All connections, grouped: `llm` (multi per vendor, default flag) and `apps` (the single-credential integrations, annotated with integration metadata and an `orphaned` flag when the integration is not registered). Each entry carries `hasSecret` (true when a secret is stored) and, for vendors that have one, a non-secret `authMode` discriminator (anthropic: `api_key` or `auth_token`, openai: `api_key` or `auth_json`) so the edit dialog can show that a secret is set and pre-select the stored mode. Secret material itself is never returned. |
| `POST /api/connections` | Create an LLM connection: `{ kind: "llm", vendor, name, data, isDefault? }`. Vendors come from the registry's LLM integrations (anthropic, openai, gemini, openrouter, deepseek, typesafe). gemini and typesafe need `data.apiKey`; anthropic accepts `data.apiKey` or `data.authToken` (optionally tagged with `authMode`); openai accepts `{ apiKey }` or an imported auth.json shape `{ accessToken, accountId? }`. The first connection of a vendor becomes its default. |
| `PUT /api/connections/:id` | Edit `name`, `data` (validated against the connection's vendor) or `isDefault` (`true` moves the per-vendor default atomically). An omitted or empty `data` keeps the stored secret, so the edit dialog can save with the secret field left blank. |
| `DELETE /api/connections/:id` | Disconnect. The id is removed from every `agent_llm_config` that references it, those agents' strategy state is reset, and a deleted default is handed to the oldest remaining connection of the vendor. |
| `GET /api/agents/:id/llm` | The agent's LLM routing config, or a disabled default when none was set. |
| `PUT /api/agents/:id/llm` | Set `{ enabled, strategy: "fallback" or "round-robin", connectionIds }` (ordered, each id must be an existing LLM connection). Always resets the agent's persisted strategy state so the new order starts fresh. |
| `GET /api/usage` | LLM usage rollups per connection and per vendor (requests, errors, failovers, input/output tokens) over `?since`/`?until` ISO timestamps (default: the last 7 days), plus the most recent selection events (`?limit`, default 100) with the routed connection, strategy, failover flag and outcome. |

Orphaned credentials (issue #3886): `GET /api/integrations` also lists credentials whose integration id is not in the registry (disabled via `ONEGATE_DISABLED_INTEGRATIONS` or a removed community integration), flagged `orphaned: true` with the credential name, so the UI can offer disconnect. `DELETE /api/credentials/:integrationId` works for them, it never registry-checks.

## OneGate cluster

Optional active/active replication between OneGate instances, off by default.
Each member captures local writes to shared tables with TEMP triggers into a
changelog; every node pulls every peer's changelog over a dedicated, HMAC-signed
and AES-GCM-sealed cluster listener and applies it last-writer-wins per row.
Members share the DB key and the root CA, so tokens, sealed credentials and
leaves are valid on every node. Audit, usage and router state stay per node.
Full design, consistency model and runbook: [CLUSTER.md](CLUSTER.md).

## Certificate authority

- Root: 2048-bit RSA, 10-year validity, created once at `onegate init`. Key on disk with mode 0600.
- Leaves: minted on demand per host, SHA-256 signed, SANs for the host and `*.host`, 1-year validity, cached in memory and under `certs/`, re-minted when within 7 days of expiry or when the root changed.

## Design choices

- **Plain HTTP CONNECT proxy as the agent interface.** Every language and tool already supports `HTTPS_PROXY`. No SDK to install, nothing agent-side except trusting the root CA.
- **Passthrough by default.** Only hosts claimed by an integration are terminated. Everything else is an opaque tunnel, so the gateway cannot read traffic it has no business reading.
- **Direct upstream dialing.** The gateway uses a dedicated `https.Agent` and never inherits ambient proxy env vars, so credentials always travel directly from gateway to vendor.
- **No build step for the UI.** Vanilla ES modules served statically, so a contributor can edit the admin UI with zero tooling.
