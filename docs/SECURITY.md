# Security model

## What OneGate protects

**The credentials.** Agents never hold real API keys. A leaked agent environment leaks an `og_` proxy token, which you revoke with one click (rotate or delete the agent), instead of a vendor credential with the blast radius of your whole Google account.

**The blast radius.** Per-agent and per-project rules bound what each agent can do, by integration, HTTP method and path. A compromised research agent allowed `GET /gmail/**` cannot send mail or touch Drive even though the underlying Google credential could.

**The record.** Every decision (allow, deny, passthrough, auth failure, missing credential) is one audit row with agent, method, host, path and upstream status. Calls to a remote MCP server through the gateway are one row per tool call, with the tool name and a hash of the arguments, never the arguments.

## What OneGate does NOT protect against

- **A compromised gateway host.** The gateway must read credentials to inject them, so the data directory contains them (and the CA key). Whoever roots the gateway box has everything. Harden that host like a secrets store.
- **Malicious allowed requests.** Policy bounds *which* calls an agent may make, not whether an allowed call is wise. An agent allowed `POST /repos/**` can still open a bad PR.
- **Traffic to non-integrated hosts.** Passthrough tunnels are opaque by design. OneGate neither inspects nor restricts them (it audits the CONNECT). If you need egress control, do it at the firewall.

## Request paths and gateway robustness

- **One path for policy and upstream.** The request path is decoded once and collapsed for matching, then re-encoded for the vendor so the vendor's single decode equals what policy matched. Encoded slashes (`%2F`), `//` and `..` cannot slip past a deny glob, and double-encoded text (`%252F`, `%23`) stays literal end to end. See [ARCHITECTURE.md](ARCHITECTURE.md#request-path-canonicalization).
- **Ambiguous characters travel as data.** After decoding, `;`, `?`, `#` and `\` in a path are forwarded percent-encoded (`%3B`, `%3F`, `%23`, `%5C`), so no upstream server treats them as a path parameter, query, fragment or separator, and the vendor addresses the same resource policy matched. S3 keys and other ids containing them keep working and are signed correctly. A deny rule additionally matches the lenient reading (`;params` stripped, `\` as `/`), so `/v1/admin;x/users` is still refused by a `/v1/admin/**` deny. A non-absolute request target (`http://...`, `*`) gets `400 onegate_invalid_path` and an `invalid_path` audit row.
- **One bad request fails alone.** An internal error while handling a request answers `500 onegate_internal_error` (or drops that connection when the response has started); it never takes the gateway down for other agents. The same holds for agent-supplied input on the self-service endpoint: `ttlDays` on `POST /connect-links` (and on the admin `POST /api/onboarding-links`) must be an integer from 1 to 90, otherwise `400 invalid_ttl_days`. CONNECT sockets have their error handler attached before any byte is written, so a client that resets mid-response cannot crash the process.

## Model restrictions

A rule on an LLM integration can be limited to model names with `models`, a list of globs such as `gemini-*-flash*` or `claude-fable-*` (`*` = any run of characters, case-insensitive). Typical uses: one agent may only call the cheap models of a vendor, or one agent is denied a model family while another agent uses the same connection without limits. Rules without `models` behave exactly as before. See [ARCHITECTURE.md](ARCHITECTURE.md#model-conditions) for where and when the model is read.

- **Fail closed.** When the model cannot be determined (no body, a body that is not a JSON object, no usable `model` string, a body over the buffering cap, a path and body that disagree, a non-LLM integration), a model-limited **allow does not match** and a model-limited **deny or `require_approval` does match**. A model-limited allow therefore never covers a call that names no model, and a model-limited deny or approval gate cannot be dodged by sending something the gateway cannot read.
- **Decided before anything is sent.** The model is resolved and the rule applied before the request is forwarded; a refused call never reaches the vendor. The refusal is a `403 onegate_policy_denied` naming the model, audited as a `deny` with that model.
- **Prefer allow-lists to deny-lists.** The rule matches the model string the client sent, and nothing else: there is no alias resolution. A deny on `claude-fable-*` does not cover an alias, a renamed or newly released model, or the same model under another name on an aggregator (`vendor/model` on OpenRouter). An allow-list (`--effect allow --models ...` on a deny-unmatched agent) refuses everything it does not name, so new names stay blocked until someone adds them. Use a deny-list only as an extra fence on top.
- **An allow-all agent is not restricted by an allow-list.** Rules only ever add verdicts; a model-limited allow on an agent whose default policy is `allow-all` leaves every other model reachable through the default. Use a deny-unmatched agent, or a model-limited deny.
- **Ambiguous requests are unknown, not guessed.** The model is treated as unknown when the body repeats the top-level `model` key, spells it in any other letter case (`Model`, even on its own: a case-sensitive vendor parser ignores it and picks the model some other way), carries a top-level `models` key in any letter case (OpenRouter's fallback list, which provider filters can make win over `model`), or uses a repeated `models/models/` prefix. JSON parsers disagree on these, so OneGate does not guess. A model named only in the query string is ignored, and `/models/` in the path is read whatever its letter case.
- **Unreadable stored globs fail closed too.** If a rule's stored model list cannot be read back (corruption, or a value written by a newer build), an allow grants nothing and a deny or approval gate applies to every model.
- **What it does not cover.** The check is on the request's `model` field (or path), so it bounds which model a normal API call selects. It does not inspect anything else in the body: a vendor feature that picks a model some other way (a server-side stored prompt or assistant, a batch file uploaded separately) is outside it. A request carrying OpenRouter's top-level `models` fallback list is treated as unknown-model, so a model-limited allow refuses it. Limit those with path rules. Non-LLM integrations and opaque passthrough tunnels never have a model, which is why the admin API accepts `models` only on a specific LLM integration.
- **Clusters and rollbacks.** A build from before this feature does not know the `models` column and would read a model-limited allow as a plain allow (and a model-limited deny as a plain deny). Upgrade every node of a cluster before creating model-limited rules, and remove them before rolling back to an older build.

## Owner approvals (`require_approval`)

A rule with the `require_approval` action holds a matching call instead of forwarding it. The agent gets `403 onegate_approval_pending` with an `approval_id`, and the owner gets a one-time `/approve/<token>` link on their notify webhook (only the token's SHA-256 is stored). Once the owner approves, the agent's retry of the **identical** request goes through **exactly once**:

- **The agent never holds the decision link.** The approve link is a bearer capability: whoever holds the token can approve the call. So by default it is sent only to the owner (the agent's notify webhook) and never appears in a response to the agent. The agent's 403 carries `approval_id`, `approval_expires_at` and an `approval_status_url` (`https://onegate.internal/approvals/<id>`, a token-free status read scoped to the calling agent). The owner can also decide with `onegate approvals approve <id>` or `POST /api/approvals/<id>/approve`. Lapsed access leases work the same way: the `onegate_lease_expired` 403 carries the `rule_id` but no `/renew/` link. Before this, an agent could POST its own `approval_url` and approve itself, which defeated `require_approval` and lease time-boxing entirely.
- **Bound to the request.** Redemption matches the agent, integration, the gating rule, the upstream host, the HTTP method, the canonical path including its query string, and the SHA-256 of the request body. An approval held for one host of a multi-host integration is not spendable on another host of the same integration; approvals recorded before host binding existed carry no host and can never be redeemed (they are short-lived, so this fails closed at the cost of one re-approval). The body is buffered (up to `ONEGATE_MAX_BUFFERED_BODY`, 32 MiB by default) when the call is held, and its hash is stored with the approval; the retry's body must hash the same. An owner who approved `POST /repos/x/issues` with one payload has not approved a different payload on the same path. A held body over the cap is refused with `413`.
- **Atomic, single use.** The redeeming `UPDATE` re-checks `status = 'approved' AND used_at IS NULL`, so of two concurrent retries (or two gateway processes on one database) only one passes. After that the next identical call needs a fresh approval.
- **Never from a refusal.** A pending, rejected or expired approval (the owner's 24-hour window, which also bounds the retry) never lets a call through. An explicit deny rule still beats `require_approval` outright. Approvals recorded before body binding existed carry no body hash and can never be redeemed.
- **Audited.** The redeemed call is an `allow` row carrying the gating rule id and the `approvalId`.

### Legacy relay mode (`ONEGATE_AGENT_RELAYS_OWNER_LINKS`)

Some deployments use the bot itself as the owner's notification channel: the bot forwards the link to its owner in chat. `ONEGATE_AGENT_RELAYS_OWNER_LINKS=1` puts `approval_url` and the renewal `connect_url` back into the agent's 403 for them. Because the agent now holds the token, every decision on an `/approve/` or `/renew/` page then requires a **second factor the agent never sees**:

- the **owner PIN** (4 to 64 characters, set with `printf %s "$PIN" | onegate approvals pin set` or `PUT /api/settings/owner-pin`; stored as a salted scrypt hash, compared timing-safe, replicated across a cluster), or the **admin token** (always accepted, and the only option when no PIN is set);
- **per-link lockout**: each wrong answer is counted on the link (replicated) and the link locks after **5** wrong answers, even against the right PIN. An attempt is reserved with one conditional `UPDATE` before the PIN is checked, so concurrent guesses cannot exceed the limit. A locked approval stays pending and can still be decided from the admin API or CLI.

The gateway prints a warning at startup when this is set. Residual risk: the agent never sees the PIN, but a compromised bot sits between OneGate and the owner and could try to talk the owner into sending it the PIN ("reply with your PIN to approve"). Owners should only ever type the PIN into the OneGate page. Prefer the default mode with a notify webhook that reaches the owner directly.

Limitations: the owner's page shows the method and path, not the body (the body itself is never stored, only its hash), so the owner is approving "this exact call the agent made", not a payload they reviewed. An approval is spent when the gateway admits the retry, so a retry that then fails for another reason (no credential connected, upstream error) needs a new approval.

## Self-service connect links

A connect link (`/connect/<integration>/<token>`) is a single-use bearer capability: whoever opens it can submit a credential that is then granted to the link's agent. An agent can mint one for itself (`POST https://onegate.internal/connect-links`), so OneGate treats a credential arriving through the wizard as untrusted:

- **The wizard grants only what it creates.** The allow rule it wires is pinned to the connection the wizard just created (`connectionScope: "only"`, enforced even with `ONEGATE_CONNECTION_SCOPED_RULES` off). Redeeming a link, self-minted or owner-minted, never widens what the agent can do with any other connection, and never modifies an existing rule or its lease. Explicit deny rules still win on the new connection too.
- **Self-mint is bounded.** At most 10 self-mints per agent per rolling hour (in memory, per node) and at most 5 unused, unexpired self-minted links outstanding per agent (persisted). Either limit answers `429` with `Retry-After`. Owner-minted links are recorded as `minted_by = 'owner'` and do not count toward the cap.
- **Vendor error bodies stay server-side.** When a vendor token endpoint fails (OAuth refresh/exchange, GCP, Docker Hub, GitHub App), the agent's `502 onegate_inject_failed` carries only what failed, the HTTP status and a standard OAuth error code. The vendor's response text (first 300 chars) goes to the server log only; the owner sees it on the connect wizard's result page for their own consent exchange.

## Agent MCP endpoint

OneGate's MCP server ([MCP.md](MCP.md)) is a second way into the agent self-service described above, not a new capability:

- **Same identity, same scope.** It authenticates with the agent's `og_` token (the tunnel's proxy auth, or `Authorization` on the opt-in direct endpoint) and every tool acts for that agent only. No argument names an agent.
- **Nothing that decides or grants.** The tools discover, check, mint a connect link through the existing self-mint path (same 10/hour and 5-outstanding limits, same wizard-scoped grant) and read the agent's own approvals. None approves a held call, renews a lease, or creates or edits rules, connections or credentials. Approval links are never returned.
- **`check_access` is read-only.** It evaluates policy as the proxy would, but writes no decision audit row, holds no approval, mints no link and notifies no owner, so an agent cannot use it to spam its owner.
- **Bounded and opaque on failure.** Bodies are capped at 64 KiB and batches at 16 messages. Internal errors answer a generic JSON-RPC `-32603`; the detail stays in the gateway log. A request with an `Origin` header (a browser) is refused.
- **Audited without arguments.** Each tool call is an `mcp_tool` audit row with the tool name; hosts, paths and other arguments are not stored. A bad token on the direct endpoint is an `auth_failed` row.
- **Direct endpoint is opt-in.** `https://onegate.internal/mcp` inside the proxy tunnel is always on. The direct `http://<gateway>:<proxy port>/mcp` endpoint is **off by default** and served only with `ONEGATE_MCP_DIRECT=1` (or `true`). While it is off, the proxy port answers `/mcp` with the same `501` as any other plain request. Enabled, it takes the agent's token as a plain-HTTP Bearer header, in clear on the proxy port. `Proxy-Authorization` already crosses that port the same way, but the endpoint is one more route that accepts the token. Enable it only when the proxy port is on a trusted network (or behind TLS). The gateway prints an `mcp:` line at startup when it is on.

## MCP gateway (remote MCP servers)

For an integration marked as MCP (today: GitHub's remote MCP server at `api.githubcopilot.com/mcp`), OneGate is MCP-aware rather than a plain HTTP forwarder ([MCP.md](MCP.md#mcp-gateway)):

- **The agent holds no vendor token.** The `github` integration's credential is injected upstream; the agent's own `Authorization` header is dropped. `WWW-Authenticate` challenges and `Set-Cookie` are stripped, an upstream `401` becomes a `502` that tells the agent to ask its owner, and redirects off the MCP endpoint are refused, so the agent's MCP client is never prompted to log in or handed a token.
- **Credential confined to the endpoint.** Only the `/mcp` prefix of `api.githubcopilot.com` is gatewayed; any other path on that host (OAuth metadata, the Copilot API) gets `404` and never sees the PAT.
- **MCP tools are opt-in.** A tool is granted only by a rule whose path explicitly targets `/tools/` (`/tools/get_*`, `api.githubcopilot.com/tools/**`). Broad rules such as `/**` and `allow-all` agents keep their REST meaning but grant no MCP tool. Every deny rule, generic ones included, still applies (fail closed), and a generic `require_approval` can gate an explicit grant but never grants. The default is deny and hides the tool from `tools/list`. The same holds for other evaluated methods (`/resources/...`, `/prompts/...`).
- **Per-tool policy, decided before anything is sent.** Each `tools/call` is evaluated as `POST /tools/<name>` under the opt-in semantics above (deny, require_approval, leases, connection scoping). A denied call is answered by OneGate and never forwarded; in a batch, only the allowed messages are forwarded. Methods other than protocol plumbing (`initialize`, `ping`, `logging/setLevel`, `notifications/*`, `tools/list`) are evaluated as `POST /<method>`, so `resources/read` cannot bypass tool rules unless a rule allows it.
- **What is forwarded is what was evaluated.** OneGate forwards its own re-serialization of the parsed messages, so a parser differential (duplicate keys, odd whitespace) cannot make the vendor execute a different call than policy saw. Tool and method names are restricted to a safe character set, so a name always maps to one literal path segment.
- **Discovery is filtered too.** `tools/list` results (JSON or Server-Sent Events, every page) only list tools the agent may call. If a response that needs filtering cannot be inspected (compressed, oversized, not JSON), OneGate fails closed. The server-to-client GET stream is refused (`405`), so a stream resumption cannot replay an unfiltered list.
- **Approvals bind the arguments.** A held tool call is bound to the tool and the SHA-256 of its canonical arguments; approving one call does not approve the same tool with different arguments.
- **Audit without arguments.** One row per request, path `/tools/<name>?args_sha256=<hex>`; argument values are never stored or logged.
- **Residual risks.** Tool results are content and are relayed unfiltered: an allowed tool can return whatever the token can read. Repo-level restrictions are not applied to tool arguments yet: a REST deny such as `/repos/acme/secret/**` does not stop an explicitly allowed tool from reading that repository through its arguments. Grant MCP tools only to agents whose REST repo restrictions do not need to carry over, or keep tool grants narrow; matching tool arguments against repo rules is future work. Adding `api.githubcopilot.com` to the GitHub integration means CONNECTs to that host are now TLS-terminated (they used to be opaque passthrough).

## Trust and the root CA

At install time you mint a root CA and explicitly trust it on each agent machine. That trust is exactly what lets the gateway terminate TLS for integration hosts. Understand the consequences:

- Anyone holding `rootCA.key` can impersonate **any** website to machines that trust that root. The key never leaves the gateway's data directory, is written mode 0600, and should stay that way.
- Prefer scoping the trust to the agent process (`NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `curl --cacert`) over installing the root into the OS store of a workstation you also browse on.
- The gateway only terminates hosts claimed by an installed integration. Everything else is passed through untouched, so the root CA is never used for hosts you did not configure.

## Secrets at rest

| Secret | Storage |
|---|---|
| Agent tokens (`og_`) | sha256 hash only, shown once at creation |
| Admin token (`oga_`) | sha256 hash only, shown once at init, constant-time compared |
| Integration credentials | plaintext in SQLite (must be readable to inject) |
| OAuth client (BYOC) and tokens | part of the integration credential, plaintext in SQLite |
| Minted short-lived tokens | cached in the SQLite settings table, refreshed on expiry |
| Root CA key | PEM on disk, mode 0600 |
| Cluster secret (cluster members only) | sealed with the DB key in the node-local `settings` row `cluster.secret`; never sent after the join |
| Cluster join token (`ogj_`) | shown once; stored as a SHA-256 lookup id plus the token-derived payload key sealed with the DB key, erased on use or expiry; single use, 15 min default TTL |

For OAuth integrations you bring your own OAuth client. The client ID and secret you enter in the connect dialog are stored inside the integration credential, alongside the access and refresh tokens OneGate obtains with them. They get the same protection (and the same exposure) as any other credential. Integrations that mint short-lived tokens at request time (Google, GCP, MongoDB Atlas, Docker Hub, GitHub App) cache those tokens in the settings table, which lives in the same database.

Protect `ONEGATE_DATA` (and its backups) accordingly: it is equivalent to the credentials it holds.

## Network posture

- **Proxy port (8443):** reachable by agents only. Proxy auth is required before any tunneling happens, and failures are audited.
- **Admin port (8080):** token-protected, but do not expose it publicly. Use an SSH tunnel or a TLS-terminating reverse proxy with its own auth. The OAuth callback is protected by a single-use, 10-minute random state.
- The gateway dials vendors directly with a dedicated agent and ignores ambient proxy environment variables, so credentials cannot be siphoned through an injected upstream proxy.

## OneGate cluster

A cluster ([CLUSTER.md](CLUSTER.md)) widens the blast radius on purpose: every
member holds the same DB key and root CA key, so compromising any member is
compromising all of them. Harden every node like the first.

- **Cluster listener** (`ONEGATE_CLUSTER_LISTEN`, off by default): bind it to a
  tailnet address and firewall it to the other members. Requests are
  HMAC-authenticated with the cluster secret (60 s replay window plus a nonce
  cache) and responses are AES-256-GCM sealed and bound to the request, so the
  link does not need to be private, but there is no reason to expose it.
- **Join token**: grants the DB key, the CA key and the cluster secret to whoever
  redeems it first. It is single use and short-lived, and the join exchange is
  sealed under it, but move it out of band and pipe it with `--token-stdin`.
- **Admin token**: shared by the cluster (`admin_token_hash` replicates).
  `onegate admin reset-token` on any node rotates it everywhere.
- **Removing a node** (`cluster peers remove`) stops replication to it but does
  not revoke what it holds. If a node is compromised, treat the DB key, the CA
  and every credential as exposed.

## Operational guidance

- Default agents to `deny-unmatched` (the built-in default) and add narrow allows.
- One agent identity per workload. Shared tokens destroy both audit attribution and revocation granularity.
- Rotate the admin token (`onegate admin reset-token`) if it may have leaked, and rotate agent tokens on any suspicion (one click in the UI).
- Review the audit log for `deny` and `auth_failed` spikes. They are the earliest sign of a confused or compromised agent.
- Keep community integrations under review before dropping them in: an integration runs in-process and receives the credential for its hosts.

## Reporting

Found a vulnerability? Open a private security advisory on the GitHub repo (or contact the maintainer directly) rather than a public issue.
