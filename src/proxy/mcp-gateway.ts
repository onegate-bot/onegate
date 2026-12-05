/**
 * The proxy half of the MCP gateway: serves one TLS-terminated request to a
 * remote MCP endpoint of an integration marked with `mcp` (see
 * McpGatewayMeta). Only ever called for such integrations; every other
 * request keeps the plain HTTP path in server.ts.
 *
 * Per POST: read the body (bounded), classify each JSON-RPC message
 * (src/mcp-gateway.ts), resolve the app connection once, then decide each
 * message with the ordinary policy engine (tools/call as virtual
 * `POST /tools/<name>` on the endpoint host, opt-in: see evaluateMcpVirtual).
 * Denied calls are answered by
 * OneGate (a tool result with isError: true, or a JSON-RPC error) and never
 * forwarded; the allowed remainder is re-serialized and forwarded with the
 * integration's credential via forwardUpstream. The upstream answer has its
 * auth challenges stripped, its tools/list results filtered, and OneGate's own
 * replies merged in.
 *
 * Audit: one row per JSON-RPC request (decision allow or deny, path the
 * virtual path, tools/call rows carrying `?args_sha256=<hex>` of the
 * canonical arguments), never argument values. A POST carrying only
 * notifications or responses gets one allow row for the HTTP path.
 */

import type http from "node:http";
import type { Store } from "../store/db.js";
import type { Agent, Connection, Credential } from "../types.js";
import type { Integration, PathScopedHost } from "../integrations/types.js";
import { pathScopeMatches } from "../integrations/types.js";
import type { PolicyResult } from "../policy.js";
import { DISCOVERY_HOST } from "../discovery.js";
import {
  MCP_GATEWAY_ERRORS,
  MCP_GATEWAY_MAX_RESPONSE_BYTES,
  SseRewriter,
  evaluateMcpVirtual,
  filterToolsList,
  idKey,
  isSafeMcpRedirect,
  planMcpBody,
  rpcError,
  sanitizeMcpResponseHeaders,
  sseEvent,
  toolErrorResult,
  toolsListSseRewrite,
  type JsonRpcReply,
  type McpItem,
} from "../mcp-gateway.js";
import {
  forwardUpstream,
  maxBufferedBody,
  pipeUpstreamResponse,
  readBody,
  respondBodyTooLarge,
  type UpstreamForwardDeps,
} from "./forward.js";

/** Where a request lands relative to an MCP integration's endpoints. */
export type McpEndpointMatch = { kind: "endpoint"; endpoint: PathScopedHost } | { kind: "outside" } | null;

/**
 * Classifies a (canonical) request path on `host` for an MCP integration:
 *  - `endpoint`: under one of its MCP endpoints (handled by the gateway);
 *  - `outside`: on an endpoint host the integration claims ONLY for MCP, but
 *    not under an endpoint (refused: the credential must not reach the rest of
 *    the host, nor the OAuth metadata documents next to the endpoint);
 *  - null: not an MCP request at all (the ordinary HTTP path applies).
 */
export function mcpEndpointFor(integration: Integration, host: string, path: string): McpEndpointMatch {
  const endpoints = integration.mcp?.endpoints ?? [];
  const h = host.toLowerCase();
  const onHost = endpoints.filter((e) => e.host.toLowerCase() === h);
  if (onHost.length === 0) return null;
  const hit = onHost.find((e) => pathScopeMatches(e.path, path));
  if (hit) return { kind: "endpoint", endpoint: hit };
  const claimsBare = integration.hosts.some((c) => typeof c === "string" && c.toLowerCase() === h);
  return claimsBare ? null : { kind: "outside" };
}

/** Gateway collaborators, bound to the proxy instance. */
export interface McpGatewayDeps {
  store: Store;
  log: (line: string) => void;
  forward: UpstreamForwardDeps;
  /** The proxy's connection resolution; writes its own error response when `sent`. */
  resolveConnection(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    agent: Agent,
    integration: Integration,
    host: string,
    method: string,
    path: string,
  ): { sent: true } | { sent: false; connection: Connection | null };
  /** Writes the proxy's `502 onegate_no_credential` response (audited, owner notified). */
  respondNoCredential(res: http.ServerResponse, agent: Agent, integration: Integration, host: string, method: string, path: string): void;
  connectUrlFor(agent: Agent, integration: Integration): { url: string; expiresAt: string } | null;
  renewalUrlFor(agent: Agent, integration: Integration, ruleId: string): { url: string; expiresAt: string } | null;
  pendingApprovalFor(
    agent: Agent,
    integration: Integration,
    ruleId: string,
    host: string,
    method: string,
    path: string,
    bodyHash: string,
  ): { id: string; expiresAt: string; url: string | null } | null;
  maybeNotifyOwner(
    agent: Agent,
    integration: Integration,
    reason: string,
    opts?: { lease?: { ruleId: string; dedupKey: string } },
  ): void;
  agentRelaysOwnerLinks(): boolean;
}

export interface McpGatewayRequest {
  req: http.IncomingMessage;
  res: http.ServerResponse;
  agent: Agent;
  integration: Integration;
  host: string;
  port: number;
  /** Canonical decoded path (policy view). */
  path: string;
  /** Wire form of the same path. */
  forwardPath: string;
  endpoint: PathScopedHost;
}

const JSON_HEADERS = { "content-type": "application/json", "cache-control": "no-store" };

function header(headers: http.IncomingHttpHeaders, name: string): string | undefined {
  const v = headers[name];
  return Array.isArray(v) ? v[0] : v;
}

function writeJson(res: http.ServerResponse, status: number, body: unknown, extra: Record<string, string> = {}): void {
  res.writeHead(status, { ...JSON_HEADERS, ...extra });
  res.end(JSON.stringify(body));
}

/** Answers a request outside every MCP endpoint on an MCP-only host: 404, audited deny. */
export function refuseOutsideEndpoint(
  store: Store,
  res: http.ServerResponse,
  agent: Agent,
  integration: Integration,
  host: string,
  method: string,
  path: string,
): void {
  store.audit({
    agentId: agent.id,
    agentName: agent.name,
    integrationId: integration.id,
    host,
    method,
    path,
    decision: "deny",
    status: 404,
  });
  writeJson(res, 404, {
    error: "onegate_not_mcp_endpoint",
    message: `OneGate only gateways the ${integration.title} MCP endpoint on ${host} (${(integration.mcp?.endpoints ?? [])
      .filter((e) => e.host.toLowerCase() === host.toLowerCase())
      .map((e) => e.path)
      .join(", ")}). Other paths on this host are not forwarded, and no login is needed: OneGate supplies the credential.`,
  });
}

/** A forwarded JSON-RPC request still owed an audit row (written with the upstream status). */
interface PendingAudit {
  path: string;
  ruleId: string | null;
  approvalId: string | null;
}

/** Audit path for a message: tools/call rows carry the argument fingerprint. */
function auditPath(item: Extract<McpItem, { kind: "evaluated" }>): string {
  return item.tool ? `${item.vpath}?args_sha256=${item.paramsHash}` : item.vpath;
}

/** Serves one request to an MCP endpoint. Answers every outcome on `res`. */
export async function serveMcpGateway(deps: McpGatewayDeps, r: McpGatewayRequest): Promise<void> {
  const { req, res, agent, integration, host, path } = r;
  const method = (req.method ?? "GET").toUpperCase();

  if (method === "DELETE") {
    // Session termination (Mcp-Session-Id): protocol plumbing, forwarded as is.
    await forwardPlumbing(deps, r, method);
    return;
  }
  if (method !== "POST") {
    // No server-to-client GET stream through the gateway: messages on it could
    // not be tied to a request, and a Last-Event-ID resumption could replay an
    // unfiltered tools/list result. 405 is the spec's "no SSE stream here".
    writeJson(res, 405, rpcError(null, MCP_GATEWAY_ERRORS.INVALID_REQUEST, "Method not allowed: use POST"), {
      allow: "POST, DELETE",
    });
    return;
  }
  const contentType = (header(req.headers, "content-type") ?? "").toLowerCase();
  const encoding = (header(req.headers, "content-encoding") ?? "identity").toLowerCase().trim();
  if (!/^application\/json\s*(;|$)/.test(contentType) || encoding !== "identity") {
    writeJson(res, 415, rpcError(null, MCP_GATEWAY_ERRORS.INVALID_REQUEST, "Content-Type must be application/json (uncompressed)"));
    return;
  }

  let body: Buffer;
  try {
    body = await readBody(req, maxBufferedBody());
  } catch (err) {
    respondBodyTooLarge(deps.store, res, agent, integration, host, method, path, err as Error);
    return;
  }
  const planned = planMcpBody(body);
  if ("error" in planned) {
    writeJson(res, planned.error.status, rpcError(null, planned.error.code, planned.error.message));
    return;
  }
  const { plan } = planned;

  const resolved = deps.resolveConnection(req, res, agent, integration, host, method, path);
  if (resolved.sent) return;
  const connection = resolved.connection;

  const rules = deps.store.rulesForAgent(agent);
  const decide = (vpath: string): PolicyResult =>
    evaluateMcpVirtual(agent, rules, { integrationId: integration.id, method: "POST", path: vpath, host, connectionId: connection?.id ?? null });
  const visibleTool = (name: string): boolean => {
    const v = decide(`/tools/${name}`);
    return v.effect === "allow" || v.requiresApproval === true;
  };

  const forwardMsgs: unknown[] = [];
  const pendingAudits: PendingAudit[] = [];
  const localReplies: JsonRpcReply[] = [];
  const listIds = new Set<string>();

  for (const item of plan.items) {
    switch (item.kind) {
      case "invalid":
        if (item.reply) localReplies.push(item.reply);
        break;
      case "response":
        forwardMsgs.push(item.msg);
        break;
      case "plumbing":
        forwardMsgs.push(item.msg);
        if (item.id !== undefined) pendingAudits.push({ path: `/${item.method}`, ruleId: null, approvalId: null });
        break;
      case "list_tools":
        forwardMsgs.push(item.msg);
        listIds.add(idKey(item.id));
        pendingAudits.push({ path: "/tools/list", ruleId: null, approvalId: null });
        break;
      case "evaluated": {
        const outcome = decideItem(deps, r, item, decide(item.vpath));
        if (outcome.forward) {
          forwardMsgs.push(item.msg);
          pendingAudits.push({ path: auditPath(item), ruleId: outcome.ruleId, approvalId: outcome.approvalId });
        } else if (outcome.reply) {
          localReplies.push(outcome.reply);
        }
        break;
      }
    }
  }

  if (forwardMsgs.length === 0) {
    respondLocal(res, plan.batch, localReplies);
    return;
  }

  const credential = credentialFor(deps, integration, connection);
  if (!credential) {
    deps.respondNoCredential(res, agent, integration, host, method, path);
    return;
  }

  // The gateway may have to read the response: ask for it uncompressed.
  req.headers["accept-encoding"] = "identity";
  const outBody = Buffer.from(JSON.stringify(plan.batch ? forwardMsgs : forwardMsgs[0]));
  await forwardUpstream(deps.forward, {
    req,
    res,
    agent,
    integration,
    host,
    port: r.port,
    method,
    path,
    forwardPath: r.forwardPath,
    credential,
    ruleId: null,
    selectedConnection: connection,
    approvedBy: null,
    body: outBody,
    audit: (status) => {
      const rows = pendingAudits.length > 0 ? pendingAudits : [{ path, ruleId: null, approvalId: null }];
      for (const row of rows) {
        deps.store.audit({
          agentId: agent.id,
          agentName: agent.name,
          integrationId: integration.id,
          host,
          method: "POST",
          path: row.path,
          decision: "allow",
          ruleId: row.ruleId,
          status,
          connectionId: connection?.id ?? null,
          connectionName: connection?.name ?? null,
          approvalId: row.approvalId,
        });
      }
    },
    respond: (upRes, out, upstream) =>
      respondUpstream(deps, r, upRes, out, upstream, { batch: plan.batch, listIds, localReplies, visibleTool }),
  });
}

function credentialFor(deps: McpGatewayDeps, integration: Integration, connection: Connection | null): Credential | null {
  return connection
    ? { id: connection.id, integrationId: integration.id, name: connection.name, data: connection.data, createdAt: connection.createdAt }
    : deps.store.getCredential(integration.id);
}

/** DELETE (session end): resolve the credential and forward with the plumbing response treatment. */
async function forwardPlumbing(deps: McpGatewayDeps, r: McpGatewayRequest, method: string): Promise<void> {
  const { req, res, agent, integration, host, path } = r;
  const resolved = deps.resolveConnection(req, res, agent, integration, host, method, path);
  if (resolved.sent) return;
  const credential = credentialFor(deps, integration, resolved.connection);
  if (!credential) {
    deps.respondNoCredential(res, agent, integration, host, method, path);
    return;
  }
  await forwardUpstream(deps.forward, {
    req,
    res,
    agent,
    integration,
    host,
    port: r.port,
    method,
    path,
    forwardPath: r.forwardPath,
    credential,
    ruleId: null,
    selectedConnection: resolved.connection,
    approvedBy: null,
    body: Buffer.alloc(0),
    respond: (upRes, out, upstream) =>
      respondUpstream(deps, r, upRes, out, upstream, { batch: false, listIds: new Set(), localReplies: [], visibleTool: () => false }),
  });
}

type ItemOutcome =
  | { forward: true; ruleId: string | null; approvalId: string | null }
  | { forward: false; reply: JsonRpcReply | null };

/** Turns one evaluated message's verdict into forward-or-answer, with the deny-side effects of the HTTP path. */
function decideItem(
  deps: McpGatewayDeps,
  r: McpGatewayRequest,
  item: Extract<McpItem, { kind: "evaluated" }>,
  verdict: PolicyResult,
): ItemOutcome {
  const { agent, integration, host } = r;
  if (verdict.effect === "allow") return { forward: true, ruleId: verdict.ruleId, approvalId: null };

  // require_approval: bound to the virtual path and the canonical-argument hash,
  // so the owner approves this tool with these arguments, and a retry with a
  // new JSON-RPC id still redeems it (exactly once).
  if (verdict.requiresApproval && verdict.ruleId) {
    let redeemed = null;
    try {
      redeemed = deps.store.redeemApproval({
        agentId: agent.id,
        integrationId: integration.id,
        ruleId: verdict.ruleId,
        host,
        method: "POST",
        path: item.vpath,
        bodyHash: item.paramsHash,
      });
    } catch (err) {
      deps.log(`approval redemption failed for ${agent.name}: ${(err as Error).message}`);
    }
    if (redeemed) {
      deps.log(`approval ${redeemed.id} redeemed by ${agent.name}: MCP ${host}${item.vpath}`);
      return { forward: true, ruleId: verdict.ruleId, approvalId: redeemed.id };
    }
  }

  deps.store.audit({
    agentId: agent.id,
    agentName: agent.name,
    integrationId: integration.id,
    host,
    method: "POST",
    path: auditPath(item),
    decision: "deny",
    ruleId: verdict.ruleId,
    status: 403,
  });
  const subject = item.tool ? `the ${integration.title} MCP tool "${item.tool}"` : `the ${integration.title} MCP method "${item.method}"`;
  const relay = deps.agentRelaysOwnerLinks();
  let payload: Record<string, unknown>;

  if (verdict.requiresApproval && verdict.ruleId) {
    const pending = deps.pendingApprovalFor(agent, integration, verdict.ruleId, host, "POST", item.vpath, item.paramsHash);
    const relayUrl = pending?.url && relay ? pending.url : null;
    payload = {
      error: "onegate_approval_pending",
      message: `Calling ${subject} requires owner approval. The call was NOT sent. It is pending a decision${pending ? "" : " (approval could not be recorded, treat as denied)"}; once your owner approves, call the tool again with the same arguments. An approval lets that call through once.`,
      ...(pending
        ? {
            approval_id: pending.id,
            approval_expires_at: pending.expiresAt,
            approval_status_url: `https://${DISCOVERY_HOST}/approvals/${pending.id}`,
            ...(relayUrl
              ? { approval_url: relayUrl, hint: "Show approval_url to your owner as a bare link, then repeat the identical call once after they approve." }
              : { hint: "Your owner has been notified if a notify webhook is configured. Do not ask them for a link. Repeat the identical call once after they approve." }),
          }
        : {}),
    };
  } else if (verdict.lapsed && verdict.lapsedRuleId) {
    deps.maybeNotifyOwner(agent, integration, "lease_expired", {
      lease: { ruleId: verdict.lapsedRuleId, dedupKey: `lease:${verdict.lapsedRuleId}:${verdict.lapsedExpiresAt ?? ""}` },
    });
    const renew = relay ? deps.renewalUrlFor(agent, integration, verdict.lapsedRuleId) : null;
    payload = {
      error: "onegate_lease_expired",
      message: `Access to "${integration.id}" for agent "${agent.name}" has expired (time-boxed connection), so ${subject} was not called. Your owner has to re-allow it; call again after they do.`,
      ...(renew ? { connect_url: renew.url, connect_expires_at: renew.expiresAt } : { rule_id: verdict.lapsedRuleId }),
    };
  } else {
    const connect = verdict.ruleId === null ? deps.connectUrlFor(agent, integration) : null;
    if (verdict.ruleId === null) deps.maybeNotifyOwner(agent, integration, "policy_default_deny");
    payload = {
      error: "onegate_policy_denied",
      message: `OneGate policy does not allow agent "${agent.name}" to call ${subject}. The call was not sent. ${
        verdict.ruleId ? "An explicit deny rule matched." : `MCP access is opt-in and no rule targeting ${item.tool ? `/tools/${item.tool}` : `/${item.method}`} allows it; your owner can add one (broad rules such as /** do not cover MCP).`
      }`,
      ...(verdict.ruleId ? { rule_id: verdict.ruleId } : {}),
      ...(connect
        ? {
            connect_url: connect.url,
            connect_expires_at: connect.expiresAt,
            hint: "Show connect_url to your owner as a bare link if they want to grant this; do not retry until they do.",
          }
        : {}),
    };
  }

  if (item.id === undefined) return { forward: false, reply: null };
  const reply = item.tool
    ? toolErrorResult(item.id, payload)
    : rpcError(item.id, MCP_GATEWAY_ERRORS.POLICY_DENIED, String(payload.message), payload);
  return { forward: false, reply };
}

/** Answers a POST entirely from OneGate (nothing forwarded). */
function respondLocal(res: http.ServerResponse, batch: boolean, replies: JsonRpcReply[]): void {
  if (replies.length === 0) {
    res.writeHead(202, { "cache-control": "no-store" });
    res.end();
    return;
  }
  writeJson(res, 200, batch ? replies : replies[0]);
}

interface RespondCtx {
  batch: boolean;
  listIds: ReadonlySet<string>;
  localReplies: JsonRpcReply[];
  visibleTool: (name: string) => boolean;
}

function failClosed(res: http.ServerResponse, error: string, message: string): void {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  writeJson(res, 502, { error, message });
}

/** Rewrites (or relays) the upstream answer for the agent. */
function respondUpstream(
  deps: McpGatewayDeps,
  r: McpGatewayRequest,
  upRes: http.IncomingMessage,
  res: http.ServerResponse,
  upstream: http.ClientRequest,
  ctx: RespondCtx,
): void {
  const { integration, host } = r;
  const status = upRes.statusCode ?? 502;

  // A 401 would make the agent's MCP client start an OAuth login (with or
  // without the WWW-Authenticate challenge). The agent cannot fix it: the
  // credential OneGate holds was rejected.
  if (status === 401) {
    upRes.resume();
    failClosed(
      res,
      "onegate_upstream_auth_failed",
      `${integration.title} rejected the credential OneGate holds for "${integration.id}". Do not log in yourself: ask your owner to reconnect it in OneGate.`,
    );
    return;
  }
  if (status >= 300 && status < 400) {
    const location = header(upRes.headers, "location");
    if (!location || !isSafeMcpRedirect(location, host, r.endpoint.path)) {
      upRes.resume();
      failClosed(res, "onegate_upstream_redirect_blocked", `OneGate refused an upstream redirect away from the ${integration.title} MCP endpoint.`);
      return;
    }
  }

  const transform = ctx.listIds.size > 0 || ctx.localReplies.length > 0;
  if (!transform) {
    res.writeHead(status, sanitizeMcpResponseHeaders(upRes.headers, false));
    pipeUpstreamResponse(upRes, res, upstream, (err) => deps.log(`upstream response stream error for ${host}: ${err.message}`));
    return;
  }

  const encoding = (header(upRes.headers, "content-encoding") ?? "identity").toLowerCase().trim();
  if (encoding !== "identity") {
    upRes.resume();
    failClosed(res, "onegate_mcp_bad_upstream_response", "OneGate could not inspect a compressed MCP response.");
    return;
  }
  const contentType = (header(upRes.headers, "content-type") ?? "").toLowerCase();

  if (contentType.startsWith("text/event-stream")) {
    const rewriter = new SseRewriter(toolsListSseRewrite(ctx.listIds, ctx.visibleTool));
    res.writeHead(status, sanitizeMcpResponseHeaders(upRes.headers, true));
    for (const reply of ctx.localReplies) res.write(sseEvent(reply));
    rewriter.on("error", (err) => {
      deps.log(`mcp event stream from ${host} failed inspection: ${err.message}`);
      upstream.destroy();
      res.destroy();
    });
    upRes.on("error", (err) => {
      deps.log(`upstream response stream error for ${host}: ${err.message}`);
      res.destroy();
    });
    res.on("error", () => upstream.destroy());
    upRes.pipe(rewriter).pipe(res);
    return;
  }

  const chunks: Buffer[] = [];
  let size = 0;
  let aborted = false;
  upRes.on("data", (c: Buffer) => {
    if (aborted) return;
    size += c.length;
    if (size > MCP_GATEWAY_MAX_RESPONSE_BYTES) {
      aborted = true;
      chunks.length = 0;
      failClosed(res, "onegate_mcp_bad_upstream_response", "The MCP response was larger than OneGate will inspect.");
      upstream.destroy();
      return;
    }
    chunks.push(c);
  });
  upRes.on("error", (err) => {
    if (aborted) return;
    aborted = true;
    deps.log(`upstream response stream error for ${host}: ${err.message}`);
    failClosed(res, "onegate_upstream_error", "The upstream MCP response failed.");
  });
  upRes.on("end", () => {
    if (aborted) return;
    const raw = Buffer.concat(chunks);
    const ok = status >= 200 && status < 300;
    if (ok && raw.length === 0) {
      // e.g. 202 for forwarded notifications next to locally answered calls.
      if (ctx.localReplies.length > 0) respondLocal(res, ctx.batch, ctx.localReplies);
      else {
        res.writeHead(status, sanitizeMcpResponseHeaders(upRes.headers, true));
        res.end();
      }
      return;
    }
    if (!contentType.startsWith("application/json")) {
      if (ok) {
        failClosed(res, "onegate_mcp_bad_upstream_response", "The MCP server answered with an unexpected content type.");
        return;
      }
      // An error page: nothing in it can be a tools/list result an MCP client reads.
      res.writeHead(status, sanitizeMcpResponseHeaders(upRes.headers, true));
      res.end(raw);
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw.toString("utf8"));
    } catch {
      failClosed(res, "onegate_mcp_bad_upstream_response", "The MCP server answered with invalid JSON.");
      return;
    }
    let value = filterToolsList(parsed, ctx.listIds, ctx.visibleTool).value;
    if (ok && ctx.localReplies.length > 0) {
      value = [...(Array.isArray(value) ? value : [value]), ...ctx.localReplies];
    }
    const out = Buffer.from(JSON.stringify(value));
    res.writeHead(status, {
      ...sanitizeMcpResponseHeaders(upRes.headers, true),
      "content-type": "application/json",
      "content-length": String(out.length),
    });
    res.end(out);
  });
}
