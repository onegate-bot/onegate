/**
 * The tools OneGate offers to agents over MCP (see src/mcp.ts for the
 * transport). Every tool is a thin, READ-ONLY (or already agent-reachable)
 * wrapper around logic the proxy uses itself, so the MCP surface grants an
 * agent nothing it could not already do through the proxy:
 *
 *  - discover_integrations: buildDiscovery, the same payload as
 *    GET https://onegate.internal/.
 *  - check_access: the proxy's policy evaluation (two phases, connection
 *    resolution, credential presence) WITHOUT side effects: no audit row per
 *    decision, no owner notification, no approval or connect link minted.
 *  - request_connect_link: the existing agent self-mint path
 *    (POST https://onegate.internal/connect-links), same rate limit and cap.
 *  - check_approval_status: the status of one of the agent's OWN held calls,
 *    as GET https://onegate.internal/approvals/<id>.
 *
 * No tool can approve, grant, or modify rules, connections or credentials, and
 * every tool is scoped to the authenticated agent (never an id from arguments).
 */

import type { Store } from "./store/db.js";
import type { Integration, Registry } from "./integrations/types.js";
import type { Agent, Connection } from "./types.js";
import { canonicalizeRequestTarget, evaluate, passthroughDenyRule, type PolicyResult } from "./policy.js";
import { evaluateMcpVirtual } from "./mcp-gateway.js";
import { resolvePolicyModel } from "./llm/usage.js";
import { mcpEndpointFor } from "./proxy/mcp-gateway.js";
import { DISCOVERY_HOST, approvalStatusFor, buildDiscovery, pickIntegrationCandidate } from "./discovery.js";

/** Result of the proxy's self-mint path, as handed to request_connect_link. */
export interface SelfMintOutcome {
  /** HTTP status the self-mint endpoint would answer (201 on success). */
  status: number;
  payload: Record<string, unknown>;
  retryAfterSeconds?: number;
}

export interface ToolContext {
  store: Store;
  registry: Registry;
  agent: Agent;
  /** Mints a connect link for ctx.agent through the existing self-mint path. */
  mintConnectLink(input: Record<string, unknown>): SelfMintOutcome;
}

/** What a tool returns: structured JSON, flagged as an error or not. */
export interface ToolResult {
  structured: Record<string, unknown>;
  isError: boolean;
}

export interface ToolDefinition {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: Record<string, unknown>;
  run(ctx: ToolContext, args: Record<string, unknown>): ToolResult;
}

/** A tool-level failure the agent can act on (bad arguments, limits). */
function toolError(error: string, message: string, extra: Record<string, unknown> = {}): ToolResult {
  return { structured: { error, message, ...extra }, isError: true };
}

function ok(structured: Record<string, unknown>): ToolResult {
  return { structured, isError: false };
}

/** Bounded string argument: undefined when absent, null when the wrong type or too long. */
function stringArg(args: Record<string, unknown>, key: string, maxLen: number): string | undefined | null {
  const v = args[key];
  if (v === undefined) return undefined;
  if (typeof v !== "string" || v.length > maxLen) return null;
  return v;
}

const MAX_PATH_LEN = 8192;

/** Parses "host" or "host:port" the way the proxy parses a CONNECT authority. */
export function parseHostArg(raw: string): { host: string; port: number } | null {
  let value = raw.trim().toLowerCase();
  let port = 443;
  const colon = value.lastIndexOf(":");
  if (colon !== -1) {
    const p = value.slice(colon + 1);
    if (!/^\d{1,5}$/.test(p) || Number(p) < 1 || Number(p) > 65535) return null;
    port = Number(p);
    value = value.slice(0, colon);
  }
  if (value.endsWith(".")) value = value.slice(0, -1);
  // Same charset guard as the proxy's isValidConnectHost.
  if (!value || value.length > 253 || !/^[a-z0-9.-]+$/.test(value) || value.includes("..")) return null;
  return { host: value, port };
}

export type AccessDecision = "allowed" | "denied" | "needs_approval";

/** Read-only connection resolution, mirroring the proxy's (instance origin first). */
function resolveConnectionReadOnly(
  store: Store,
  agent: Agent,
  integration: Integration,
  host: string,
  hint: string | undefined,
): { connection: Connection | null } | { error: string; message: string } {
  const claim = store.instanceOriginClaimFor(host);
  if (claim && claim.integrationId === integration.id) {
    const granted = store
      .listAppConnectionsForAgent(agent.id, integration.id)
      .some((c) => c.id === claim.connectionId);
    if (!granted) {
      return {
        error: "connection_not_granted",
        message: `Host "${host}" belongs to a connection that is not granted to this agent.`,
      };
    }
    const connection = store.getConnection(claim.connectionId);
    if (connection) return { connection };
  }
  const resolved = store.resolveAppConnection(agent.id, integration.id, hint);
  if (resolved === null) return { connection: null };
  if ("connection" in resolved) return { connection: resolved.connection };
  if (resolved.error === "unknown_connection") {
    return { error: "unknown_connection", message: `No app connection named "${hint}" exists for "${integration.id}".` };
  }
  if (resolved.error === "connection_inactive") {
    return {
      error: "connection_inactive",
      message: `Every usable connection for "${integration.id}" is inactive. Your owner has to reactivate one.`,
    };
  }
  return {
    error: "connection_not_granted",
    message: `No app connection for "${integration.id}" is granted to this agent. Use request_connect_link to ask your owner to connect one.`,
  };
}

function deniedFromVerdict(verdict: PolicyResult): { decision: AccessDecision; reason: string; message: string } {
  if (verdict.requiresApproval) {
    return {
      decision: "needs_approval",
      reason: "requires_approval",
      message:
        "This call is held for your owner's approval. Making it returns 403 onegate_approval_pending with an approval_id; poll check_approval_status, then retry the identical request once after approval.",
    };
  }
  if (verdict.lapsed) {
    return {
      decision: "denied",
      reason: "lease_expired",
      message: "A time-boxed allow rule for this call has expired. Your owner has to renew it.",
    };
  }
  if (verdict.ruleId) {
    return { decision: "denied", reason: "rule_deny", message: "An explicit deny rule matches this call." };
  }
  return {
    decision: "denied",
    reason: "default_deny",
    message: "No allow rule matches this call and the agent's default policy denies it.",
  };
}

/**
 * What a verdict that a model-conditioned rule took part in adds to the
 * answer: the model it was decided for (null = not known) and, when the agent
 * named none, how to get a model-specific answer. Empty for every other
 * verdict.
 */
function modelFields(verdict: PolicyResult, model: string | null): Record<string, unknown> {
  if (!verdict.modelConditioned) return {};
  return {
    modelConditioned: true,
    model,
    ...(model === null
      ? {
          modelHint:
            'Access to this integration depends on the requested model, and none was given (or it conflicts with the path), so this is the answer for a request whose model cannot be determined: model-limited allow rules do not apply and model-limited deny rules do. Pass "model" to check a specific model.',
        }
      : {}),
  };
}

/**
 * Read-only access check for one prospective request. Mirrors the proxy's
 * decision sequence (onConnect + onInnerRequest) without its side effects.
 *
 * `model` is the LLM model the request would ask for. It is only consulted by
 * rules that carry a model condition, and only for an LLM integration (the
 * proxy never knows a model anywhere else). Without it such rules are
 * evaluated as the proxy evaluates a request whose model it cannot read: an
 * allow limited to some models is NOT reported as access.
 */
export function checkAccess(
  store: Store,
  registry: Registry,
  agent: Agent,
  input: { host: string; port: number; method: string; path: string; connection?: string; model?: string },
): Record<string, unknown> {
  const { host, port, method, connection } = input;
  const base = { host, method };

  if (host === DISCOVERY_HOST && port === 443) {
    return {
      ...base,
      path: input.path,
      decision: "allowed",
      reason: "onegate_self_service",
      interception: "local",
      integrationId: null,
      ruleId: null,
      message: "This is OneGate's own agent endpoint, served locally.",
    };
  }

  const canon = canonicalizeRequestTarget(input.path);
  if (canon.rejectReason) {
    return {
      ...base,
      path: input.path,
      decision: "denied",
      reason: "invalid_path",
      interception: "terminated",
      integrationId: null,
      ruleId: null,
      message: canon.rejectReason,
    };
  }
  const path = canon.path;
  const rules = store.rulesForAgent(agent);

  const hostCandidates = port === 443 ? registry.resolveHostCandidates(host) : [];
  const integration =
    pickIntegrationCandidate(store, port === 443 ? registry.resolveHostPathCandidates(host, path) : []) ??
    pickIntegrationCandidate(store, hostCandidates);
  if (!integration) {
    const deny = passthroughDenyRule(rules, host);
    return {
      ...base,
      path,
      decision: deny ? "denied" : "allowed",
      reason: deny ? "passthrough_denied" : "passthrough",
      interception: "passthrough",
      integrationId: null,
      ruleId: deny ? deny.id : null,
      message: deny
        ? "A host deny rule refuses every tunnel to this host."
        : "No integration claims this host: OneGate tunnels it opaquely (no credential injection, no path policy). Internal and private destinations are still refused.",
    };
  }

  const withIntegration = { ...base, path, interception: "terminated", integrationId: integration.id };
  // The model policy would match on, resolved the way the proxy does: from the
  // path (Gemini) and from what the caller says the body will carry, which
  // must agree. Null = not known (always, for a non-LLM integration).
  let model: string | null = null;
  if (integration.llm) {
    // The given model goes through the same resolver as a request body, so
    // `models/<name>` and the path/body agreement check behave as in the proxy.
    model = resolvePolicyModel(
      path,
      input.model != null ? Buffer.from(JSON.stringify({ model: input.model })) : undefined,
    );
  }
  // A path outside the MCP endpoint on an MCP-only host (e.g.
  // api.githubcopilot.com /tools/<name>) is answered as the MCP gateway's
  // virtual path: opt-in, explicit rules only (see evaluateMcpVirtual).
  const evaluator = integration.mcp && mcpEndpointFor(integration, host, path)?.kind === "outside" ? evaluateMcpVirtual : evaluate;
  let verdict = evaluator(agent, rules, { integrationId: integration.id, method, path, host, model });
  let resolved: { connection: Connection | null } | null = null;
  const refusal = (r: { error: string; message: string }): Record<string, unknown> => ({
    ...withIntegration,
    decision: "denied",
    reason: r.error,
    ruleId: null,
    message: r.message,
  });

  // Phase 2 (deny held pending a connection-scoped rule): resolve, re-evaluate.
  if (verdict.effect === "deny" && verdict.needsConnection) {
    const r = resolveConnectionReadOnly(store, agent, integration, host, connection);
    if ("error" in r) return refusal(r);
    resolved = r;
    verdict = evaluator(agent, rules, {
      integrationId: integration.id,
      method,
      path,
      host,
      connectionId: r.connection?.id ?? null,
      model,
    });
  }

  if (verdict.effect === "deny") {
    return { ...withIntegration, ruleId: verdict.ruleId, ...deniedFromVerdict(verdict), ...modelFields(verdict, model) };
  }

  // LLM vendors route through the agent's LLM config or the stored credential;
  // the policy verdict is the answer there.
  if (!integration.llm) {
    if (!resolved) {
      const r = resolveConnectionReadOnly(store, agent, integration, host, connection);
      if ("error" in r) return refusal(r);
      resolved = r;
      if (verdict.needsConnection) {
        const final = evaluator(agent, rules, {
          integrationId: integration.id,
          method,
          path,
          host,
          connectionId: r.connection?.id ?? null,
          model,
        });
        if (final.effect === "deny") {
          return { ...withIntegration, ruleId: final.ruleId, ...deniedFromVerdict(final), ...modelFields(final, model) };
        }
      }
    }
    const conn = resolved.connection;
    if (!conn && !store.getCredential(integration.id)) {
      return {
        ...withIntegration,
        decision: "denied",
        reason: "no_credential",
        ruleId: verdict.ruleId,
        message: `Policy allows this call, but no credential is connected for "${integration.id}". Use request_connect_link to ask your owner to connect one.`,
      };
    }
    if (conn) {
      return {
        ...withIntegration,
        decision: "allowed",
        reason: verdict.ruleId ? "rule_allow" : "default_allow",
        ruleId: verdict.ruleId,
        connection: { id: conn.id, name: conn.name },
        message: "OneGate would forward this call with the connection shown.",
      };
    }
  }

  return {
    ...withIntegration,
    decision: "allowed",
    reason: verdict.ruleId ? "rule_allow" : "default_allow",
    ruleId: verdict.ruleId,
    message: "OneGate would forward this call.",
    ...modelFields(verdict, model),
  };
}

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };

export const TOOLS: ToolDefinition[] = [
  {
    name: "discover_integrations",
    title: "Discover integrations",
    description:
      "List the integrations this agent can reach through OneGate: hosts to call, a coarse access hint, the accounts available (pass an account id as the x-onegate-connection header to pick one) and non-secret account facts such as a Jira site URL. Never returns credentials.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: READ_ONLY,
    run(ctx) {
      return ok(buildDiscovery(ctx.store, ctx.registry, ctx.agent) as unknown as Record<string, unknown>);
    },
  },
  {
    name: "check_access",
    title: "Check access",
    description:
      'Ask whether OneGate would allow a request before making it. Returns decision "allowed", "denied" or "needs_approval" with a reason code. For an LLM call, pass the model you intend to use: rules can be limited to specific models. Read-only: nothing is sent, audited as a request, or held.',
    inputSchema: {
      type: "object",
      properties: {
        host: { type: "string", description: 'Target host, e.g. "api.github.com" (optionally "host:port").' },
        method: { type: "string", description: "HTTP method. Defaults to GET." },
        path: { type: "string", description: 'Request path, optionally with a query. Defaults to "/".' },
        connection: {
          type: "string",
          description: "Optional account id or name, as you would send in x-onegate-connection.",
        },
        model: {
          type: "string",
          description:
            'Optional LLM model the request would ask for, e.g. "gemini-2.5-flash". Only matters when this agent has model-limited rules; without it such rules are answered as for an unknown model.',
        },
      },
      required: ["host"],
      additionalProperties: false,
    },
    annotations: READ_ONLY,
    run(ctx, args) {
      const hostRaw = stringArg(args, "host", 300);
      const methodRaw = stringArg(args, "method", 32);
      const pathRaw = stringArg(args, "path", MAX_PATH_LEN);
      const connection = stringArg(args, "connection", 200);
      if (!hostRaw) return toolError("invalid_arguments", '"host" is required and must be a hostname.');
      const target = parseHostArg(hostRaw);
      if (!target) return toolError("invalid_arguments", '"host" must be a hostname, optionally with ":port".');
      const method = (methodRaw ?? "GET").toUpperCase();
      if (methodRaw === null || !/^[A-Z]{1,32}$/.test(method)) {
        return toolError("invalid_arguments", '"method" must be an HTTP method such as GET or POST.');
      }
      const path = pathRaw ?? "/";
      if (pathRaw === null || !path.startsWith("/")) {
        return toolError("invalid_arguments", '"path" must start with "/".');
      }
      if (connection === null) return toolError("invalid_arguments", '"connection" must be a string.');
      const model = stringArg(args, "model", 256);
      if (model === null || (model !== undefined && !/^[\x21-\x7e]+$/.test(model))) {
        return toolError("invalid_arguments", '"model" must be a model name without spaces.');
      }
      return ok(
        checkAccess(ctx.store, ctx.registry, ctx.agent, {
          ...target,
          method,
          path,
          connection: connection || undefined,
          model,
        }),
      );
    },
  },
  {
    name: "request_connect_link",
    title: "Request a connect link",
    description:
      "Mint a single-use connect link for one integration, scoped to this agent, to hand to your owner. Opening it lets them connect an account that is then usable by this agent only. Limited to 10 per hour and 5 outstanding. Approval decisions are never issued here: held calls notify your owner directly.",
    inputSchema: {
      type: "object",
      properties: {
        integrationId: { type: "string", description: 'Integration id from discover_integrations, e.g. "jira".' },
        connectionName: { type: "string", description: "Optional name for the new connection." },
        scopes: { type: "array", items: { type: "string" }, description: "Optional OAuth scopes to request." },
        ttlDays: { type: "integer", minimum: 1, maximum: 90, description: "Link lifetime in days (default 7)." },
      },
      required: ["integrationId"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    run(ctx, args) {
      const integrationId = stringArg(args, "integrationId", 200);
      if (!integrationId) return toolError("invalid_arguments", '"integrationId" is required.');
      const connectionName = stringArg(args, "connectionName", 200);
      if (connectionName === null) return toolError("invalid_arguments", '"connectionName" must be a string.');
      const scopes = args.scopes;
      if (
        scopes !== undefined &&
        (!Array.isArray(scopes) || scopes.length > 50 || !scopes.every((s) => typeof s === "string" && s.length <= 500))
      ) {
        return toolError("invalid_arguments", '"scopes" must be a list of strings.');
      }
      const outcome = ctx.mintConnectLink({ integrationId, connectionName, scopes, ttlDays: args.ttlDays });
      if (outcome.status !== 201) {
        const error = typeof outcome.payload.error === "string" ? outcome.payload.error : "request_failed";
        const message =
          typeof outcome.payload.message === "string" ? outcome.payload.message : "The connect link was not minted.";
        return toolError(
          error,
          message,
          outcome.retryAfterSeconds ? { retryAfterSeconds: outcome.retryAfterSeconds } : {},
        );
      }
      return ok({
        integrationId,
        url: outcome.payload.url,
        expiresAt: outcome.payload.expiresAt,
        hint: "Show the url to your owner as a bare link. It is single use; after they connect, retry your request.",
      });
    },
  },
  {
    name: "check_approval_status",
    title: "Check approval status",
    description:
      "Status of one of this agent's own held calls (the approval_id from a 403 onegate_approval_pending): pending, approved, rejected or expired, plus whether an approval was already used. Never returns the decision link.",
    inputSchema: {
      type: "object",
      properties: { approvalId: { type: "string", description: "The approval_id from the 403 response." } },
      required: ["approvalId"],
      additionalProperties: false,
    },
    annotations: READ_ONLY,
    run(ctx, args) {
      const id = stringArg(args, "approvalId", 100);
      if (!id || !/^[A-Za-z0-9_-]+$/.test(id)) {
        return toolError("invalid_arguments", '"approvalId" is required.');
      }
      const view = approvalStatusFor(ctx.store, ctx.agent.id, id);
      if (!view) return toolError("unknown_approval", "No approval with this id exists for this agent.");
      return ok(view as unknown as Record<string, unknown>);
    },
  },
];

export const TOOLS_BY_NAME: ReadonlyMap<string, ToolDefinition> = new Map(TOOLS.map((t) => [t.name, t]));
