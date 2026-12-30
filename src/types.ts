/** Shared domain types. */

export type Effect = "allow" | "deny";
export type DefaultPolicy = "allow-all" | "deny-unmatched";
export type RuleScope = "agent" | "project";
/**
 * A rule's action, layered ON TOP of `effect`.
 *
 * Absent/null = the rule behaves exactly as its `effect` says (every rule that
 * existed before this feature).
 *
 * "require_approval" = a held capability: the request is neither allowed
 * outright nor refused outright. It is parked as a pending approval that the
 * owner approves or rejects.
 *
 * DELIBERATE STORAGE INVARIANT: a require_approval rule is persisted with
 * `effect = "deny"`. Two reasons, both load-bearing:
 *   1. `rules.effect` carries a legacy `CHECK (effect IN ('allow','deny'))`
 *      constraint. SQLite cannot alter a CHECK, so a third effect value would
 *      force a full table rebuild. A separate nullable `action` column needs
 *      only an idempotent ALTER, matching the established migration style.
 *   2. FAIL-CLOSED BY CONSTRUCTION. Several call sites read `effect` without
 *      knowing about actions (llm/mode.ts vendorAllowed, discovery.ts access
 *      badge, admin/api.ts). Storing "deny" means every such reader treats a
 *      require_approval rule as a denial, which is the safe direction. Had it
 *      been stored as "allow", an unaware reader would grant access with no
 *      approval ever taking place.
 */
export type RuleAction = "require_approval";
/**
 * How a connection-scoped rule relates to its `connectionId`:
 *   - "only":   the rule participates only when the resolved connection IS connectionId.
 *   - "except": the rule participates only when the resolved connection is NOT connectionId.
 */
export type ConnectionScope = "only" | "except";

export interface Agent {
  id: string;
  name: string;
  tokenHash: string;
  projectId: string | null;
  defaultPolicy: DefaultPolicy;
  createdAt: string;
}

export interface Project {
  id: string;
  name: string;
  createdAt: string;
}

export interface Credential {
  id: string;
  integrationId: string;
  name: string;
  /** Integration-specific secret material, e.g. { pat } or { refreshToken }. */
  data: Record<string, string>;
  createdAt: string;
}

export interface Rule {
  id: string;
  scope: RuleScope;
  /** Agent id or project id, depending on scope. */
  subjectId: string;
  /** Integration id this rule applies to, or "*" for all. */
  integrationId: string;
  /** Uppercase HTTP methods, or ["*"]. */
  methods: string[];
  /**
   * Glob over the URL path: `*` = one segment, `**` = anything. A glob not
   * starting with `/` is host-qualified, `<hostGlob>[/<pathGlob>]` (see
   * parseHostQualifiedGlob in policy.ts).
   */
  pathGlob: string;
  effect: Effect;
  /**
   * Optional action layered on `effect`. Absent = plain allow/deny (legacy).
   * "require_approval" rules are stored with `effect = "deny"` so any reader
   * unaware of actions fails closed. See RuleAction.
   */
  action?: RuleAction | null;
  createdAt: string;
  /**
   * Access lease (time-boxed allow). When set, this allow rule stops granting
   * access once `expiresAt` passes: the policy engine treats it as LAPSED, which
   * falls to a default-deny that the proxy turns into an owner renewal prompt.
   * Null = no lease (never expires). Only meaningful on allow rules.
   */
  expiresAt?: string | null;
  /**
   * The lease duration (seconds) resolved when this rule was last stamped.
   * Used to re-stamp `expiresAt` on a one-tap renewal without re-entering the
   * credential. Null = no lease.
   */
  leaseTtlSeconds?: number | null;
  /**
   * Connection scoping (optional). When set, this rule only participates in the
   * policy decision depending on WHICH app connection the request resolved to,
   * per `connectionScope`. Unset (the default) = the rule applies regardless of
   * connection, exactly as before this feature.
   *
   * Enforced for app-connection integrations (e.g. a GitHub integration with
   * several named connections), NOT for LLM routing. The canonical use is a
   * DENY-`except` rule layered on top of an existing allow: "deny this path
   * unless the request used connection X", pinning a repo/path to one
   * connection. Connection-scoped rules RESTRICT; they do not grant on their own
   * (a connection-scoped allow still needs the base policy to permit the call).
   */
  connectionId?: string | null;
  connectionScope?: ConnectionScope;
  /**
   * When true, this rule's connection scope is enforced even while the
   * ONEGATE_CONNECTION_SCOPED_RULES flag is off (where connection-scoped rules
   * are otherwise inert). Set only on the allow rule the connect wizard creates
   * for the connection it just made, so a wizard redeem authorizes exactly that
   * connection and never widens access to the agent's other connections.
   * Absent/false on every operator-written rule (legacy behaviour unchanged).
   */
  connectionScopeEnforced?: boolean;
  /**
   * Provenance: how this rule came to exist. Null/absent = written explicitly by
   * an operator (the default, and what every pre-existing rule reads as).
   * "grant" = auto-created alongside a connection grant, so that granting a
   * connection is on its own sufficient to reach the integration.
   *
   * Recorded purely for attribution: it is NEVER consulted by the policy engine,
   * so an auto-created rule carries exactly the same weight as a hand-written
   * one. It exists so an operator can see in `onegate rules list` where a rule
   * came from and delete or narrow it deliberately.
   */
  createdBy?: RuleOrigin | null;
  /**
   * Model condition (optional). A non-empty list of globs over the LLM model
   * name the request asks for (`*` = any run of characters, case-insensitive,
   * see src/util/model-globs.ts). Null/absent = no model condition: the rule
   * behaves exactly as it did before this field existed.
   *
   * When set, the rule only participates for a request whose model matches one
   * of the globs. When the model cannot be determined the rule FAILS CLOSED:
   * an allow does not match, a deny (and a require_approval gate) does. See
   * ruleModelMatch in policy.ts.
   */
  models?: string[] | null;
}

/** Provenance of a rule. See Rule.createdBy. */
export type RuleOrigin = "operator" | "grant";

export type ConnectionKind = "app" | "llm";
export type LlmStrategy = "fallback" | "round-robin";

/**
 * A named credential. Connections let a vendor hold MANY credentials at once.
 *
 * - kind "llm" (vendor anthropic|openai|gemini|openrouter|deepseek|typesafe): the per-agent LLM routing
 *   engine picks one per request. Always tenant-wide (ownerAgentId null).
 * - kind "app" (vendor = the integration id, e.g. github|slack): multiple
 *   named accounts for one app integration. A connection is either tenant-wide
 *   (ownerAgentId null, available to every agent) or agent-bound (ownerAgentId
 *   set, available only to that agent). Per-request account selection is done
 *   with the `x-onegate-connection` request header, else the agent's saved
 *   default (agent_app_config), else the tenant-wide default, else the legacy
 *   single `credentials` row.
 *
 * Exactly one default per (kind, vendor, owner-bucket): the tenant-wide bucket
 * (ownerAgentId null) has its own default and each agent-owned bucket has its
 * own default, enforced by the store.
 */
export interface Connection {
  id: string;
  kind: ConnectionKind;
  /** For llm: the vendor id (anthropic|openai|gemini|openrouter|deepseek|typesafe). For app: the integration id. */
  vendor: string;
  /** User label, e.g. "Anthropic - prod". */
  name: string;
  /**
   * Vendor-specific secret material. gemini/openrouter/deepseek/typesafe: { apiKey }.
   * anthropic: { apiKey } or { authToken } (optionally tagged with authMode).
   * openai: { apiKey } or an imported auth.json shape
   * { accessToken, accountId? } (Codex-CLI style). App connections carry the
   * same fields the integration's credentialFields declare.
   */
  data: Record<string, string>;
  /**
   * App connections only: the agent this account is bound to, or null for a
   * tenant-wide (shared) account. Always null for llm connections.
   */
  ownerAgentId: string | null;
  /** Exactly one default per (kind, vendor, owner-bucket), enforced by the store. */
  isDefault: boolean;
  /**
   * When this connection was taken out of rotation, or absent while it is
   * active. An inactive connection is never selected: LLM strategies skip it
   * and app resolution moves on to the next granted connection. It is set
   * automatically after AUTH_FAILURE_DEACTIVATE_AFTER consecutive upstream 401s
   * (a revoked or invalid credential) or by an admin, and cleared only by an
   * admin (`onegate connections activate`), which retries the connection.
   */
  inactiveAt?: string | null;
  /** Why the connection is inactive; absent while it is active. */
  inactiveReason?: string | null;
  /**
   * The owner's access-lease override chosen at connect time, for time-boxed
   * integrations. NULL = inherit the integration default. 0 = always-on
   * (infinite time box, i.e. not time-boxed at all). >0 = custom lease seconds.
   * Non-time-boxed integrations leave this null and get no lease.
   */
  leaseTtlSeconds?: number | null;
  /**
   * App connections only, and only for integrations declaring
   * `supportsInstanceOrigin`: the canonical https origin of the owner's
   * self-managed deployment, e.g. "https://gitlab.acme.example" (no port, no
   * trailing slash, lowercased). NULL = the connection targets the
   * integration's builtin SaaS hosts, which is every pre-existing connection.
   *
   * A non-null value makes that origin's host resolve to this integration and
   * pins injection to THIS connection, so a SaaS token is never sent to a
   * self-hosted instance or vice versa. Validated on write, unique across
   * connections, and never allowed to name a builtin integration's host.
   */
  instanceOrigin?: string | null;
  createdAt: string;
  updatedAt: string;
}

/**
 * Marks an integration as time-boxed by default: any allow rule that connects
 * it gets an access lease of `ttlSeconds`. Presence of the row = time-boxed;
 * absence = a regular (non-time-boxed) integration. The owner can override the
 * duration per connection at connect time (Connection.leaseTtlSeconds).
 */
export interface IntegrationLease {
  integrationId: string;
  ttlSeconds: number;
  updatedAt: string;
}

/**
 * Per-agent saved choice of which app connection to use for an integration
 * when no `x-onegate-connection` header is sent. Absent = fall through to the
 * tenant-wide default app connection, then the legacy credentials row.
 */
export interface AgentAppConfig {
  agentId: string;
  integrationId: string;
  connectionId: string;
  updatedAt: string;
}

/** Per-agent LLM routing configuration. Absent or disabled = passthrough-as-today. */
export interface AgentLlmConfig {
  agentId: string;
  enabled: boolean;
  strategy: LlmStrategy;
  /**
   * Optional per-vendor strategy override map. Keyed by LLM vendor name.
   * Effective strategy for a vendor = vendorStrategies[vendor] ?? strategy.
   * Absent = every vendor uses the global strategy (backward-compatible).
   */
  vendorStrategies?: Record<string, LlmStrategy>;
  /** Ordered connection ids. Order is the fallback order. */
  connectionIds: string[];
  updatedAt: string;
}

/** Persisted strategy counters, one row per (agent, vendor). */
export interface LlmStrategyState {
  agentId: string;
  vendor: string;
  /** Fallback: index of the connection currently in use. */
  activeIndex: number;
  /** Round-robin: index of the most recently selected connection (-1 = none yet). */
  rrCursor: number;
  /** Fallback: calls served on a non-primary connection since the last switch. */
  callsSinceFallback: number;
  /** Round-robin: connectionId -> remaining skip count. */
  cooldowns: Record<string, number>;
  updatedAt: string;
}

/** One selection event in the llm_usage log (also rolled up for counters). */
export interface LlmUsageEvent {
  id: number;
  ts: string;
  connectionId: string;
  connectionName: string | null;
  agentId: string | null;
  vendor: string | null;
  strategy: LlmStrategy | null;
  requests: number;
  errors: number;
  inputTokens: number | null;
  outputTokens: number | null;
  /** 1 when this row records a routing selection (vs a pure rollup row). */
  selected: boolean;
  /** 1 when this attempt was the in-request failover retry. */
  failover: boolean;
  status: number | null;
}

/** Who minted an onboarding link. See OnboardingLink.mintedBy. */
export type OnboardingLinkMinter = "owner" | "agent";

/**
 * A self-service connect-wizard link. An operator (or a bot) mints one of these
 * scoped to a single agent and a single integration. The bot owner opens the
 * link, brings their own OAuth app, runs consent, and OneGate auto-wires the
 * connection, grant and allow rule. Single-use, expiring, unguessable.
 */
export interface OnboardingLink {
  /**
   * Unguessable token, randomBytes(24) hex. This is a bearer capability. Only
   * its hash is persisted (see tokenHash); the plaintext is present here only
   * at mint time and on redemption (when the caller presents it), never read
   * back from storage. On list/admin reads this field holds the hash.
   */
  token: string;
  /** SHA-256 of the token, the value actually stored in the DB. */
  tokenHash: string;
  /** The single agent the connection will be granted to. */
  agentId: string;
  /** The single integration (google | slack | jira | ...). */
  integrationId: string;
  /** Optional preset requested scope ids. */
  scopes: string[] | null;
  /** Optional preset display name for the connection. */
  connectionName: string | null;
  createdAt: string;
  expiresAt: string;
  /** Set when consent completes. A used link is no longer valid. */
  usedAt: string | null;
  /**
   * Set for a RENEWAL link: the allow rule whose lease this link re-stamps.
   * A renewal link opens a one-tap renew page (no credential re-entry) instead
   * of the connect wizard. Null = a normal connect link.
   */
  ruleId?: string | null;
  /**
   * Who minted the link: "owner" = the admin API / operator, "agent" = the bot
   * itself via POST https://onegate.internal/connect-links. Null for links the
   * proxy mints on its own (not-connected bodies, owner notifications, renewal
   * links) and for rows that predate the column. Used to rate-limit and cap
   * agent self-minted links.
   */
  mintedBy?: OnboardingLinkMinter | null;
}

export type Decision =
  | "allow"
  | "deny"
  | "passthrough"
  | "auth_failed"
  | "no_credential"
  | "unknown_connection"
  | "connection_not_granted"
  | "body_too_large"
  /** The request target was not origin-form (absolute-form `http://...` or `*`). */
  | "invalid_path"
  /** Every usable connection for the request is inactive (see Connection.inactiveAt). */
  | "connection_inactive"
  /** Not a request outcome: a connection was just taken out of rotation. */
  | "connection_deactivated"
  /** An agent called an OneGate MCP tool (path `/mcp/tools/<name>`; arguments are never stored). */
  | "mcp_tool";

export interface AuditEntry {
  id: number;
  ts: string;
  agentId: string | null;
  agentName: string | null;
  integrationId: string | null;
  host: string;
  method: string | null;
  path: string | null;
  decision: Decision;
  ruleId: string | null;
  status: number | null;
  /**
   * Derived on read (see audit-meta.ts), not stored. "onegate" means OneGate
   * itself blocked the request; "upstream" means it was allowed/passed through
   * and the status came from the API.
   */
  source: "onegate" | "upstream";
  /** Derived plain-words explanation, or null when none adds value. */
  reason: string | null;
  /** LLM routing fields, set on strategy-routed requests, null otherwise. */
  connectionId: string | null;
  connectionName: string | null;
  llmVendor: string | null;
  llmStrategy: LlmStrategy | null;
  llmFailover: boolean | null;
  /** The approval that let a require_approval hold through, null otherwise. */
  approvalId: string | null;
  /**
   * Set only on a deny that a model-conditioned rule took part in: the model
   * the request asked for, or "" when it could not be determined. Null on every
   * other row.
   */
  policyModel: string | null;
}

/** Status values for an owner_notifications row. */
export type OwnerNotificationStatus = "pending" | "delivered" | "failed" | "suppressed";

/**
 * A record of an attempted (or in-flight) proactive owner notification.
 * Created when a proxy deny triggers and the agent has a notify webhook set.
 * Deduped per (agentId, integrationId) within a configurable window so the
 * same deny event does not spam.
 */
export interface OwnerNotification {
  id: number;
  agentId: string;
  integrationId: string;
  /**
   * SHA-256 hash of the onboarding link token minted for this notification, if
   * any. Stored hashed (the token is a bearer capability); kept only for
   * tracking/audit and never redeemed by lookup. Null when no link was minted.
   */
  connectToken: string | null;
  status: OwnerNotificationStatus;
  createdAt: string;
  deliveredAt: string | null;
  lastAttemptAt: string | null;
  attempts: number;
  error: string | null;
  /**
   * Custom dedup key. When set (e.g. a lease lapse `lease:<ruleId>:<expiresAt>`)
   * dedup is keyed on this exact string instead of the (agent, integration) time
   * window, so each distinct lapse always reaches the owner but repeated
   * requests within one lapse do not spam.
   */
  dedupKey?: string | null;
}

/** Lifecycle of a pending approval. Only "pending" is actionable. */
export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired";

/**
 * A request held for an owner decision, created when a `require_approval` rule
 * matches. The owner opens a one-tap approve/reject link; the agent is told the
 * call is PENDING (not denied) and retries later.
 *
 * The gateway does not replay the held request: approval lets the agent's own
 * retry of the SAME request (method, path, body) through exactly once, before
 * `expiresAt`. The body itself is never stored, only its SHA-256.
 */
export interface Approval {
  id: string;
  agentId: string;
  integrationId: string;
  /** The require_approval rule that held this request. */
  ruleId: string;
  /** Uppercase HTTP method of the held request, for owner-facing context. */
  method: string;
  /** Canonical path of the held request, for owner-facing context. */
  path: string;
  /**
   * SHA-256 of the approve/reject capability token. Like onboarding links, only
   * the HASH is persisted; the plaintext exists solely in the URL handed to the
   * owner at creation time. Minted as hex (never base64url) because chat
   * clients mangle underscores in auto-linkified URLs.
   */
  tokenHash: string;
  /**
   * Plaintext token. Present ONLY on the object returned at creation time and
   * when a caller presents it for redemption. Reads from storage carry the hash
   * here, never a usable token.
   */
  token: string;
  status: ApprovalStatus;
  createdAt: string;
  /** Absolute expiry. A pending approval past this is treated as expired. */
  expiresAt: string;
  /** When the owner decided, null while pending. */
  decidedAt: string | null;
  /** SHA-256 (hex) of the held request body; null on rows minted before body binding. */
  bodyHash: string | null;
  /** When an approved row was redeemed by the agent's retry, null until then. */
  usedAt: string | null;
  /**
   * Upstream host of the held call (lowercase). Redemption requires the same
   * host; null on rows minted before host binding, which never redeem.
   */
  host: string | null;
}
