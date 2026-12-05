/**
 * Upstream forwarding for an already-authorized request.
 *
 * Everything after the policy decision and credential selection lives here:
 * build the upstream headers, buffer the body when the integration signs it,
 * let the integration inject the credential, dial the vendor directly over
 * TLS, write the `allow` audit row, stream the response back and handle
 * upstream errors. `GatewayProxy` (server.ts) calls `forwardUpstream` for the
 * non-LLM integration path. The low-level helpers (header filtering, bounded
 * body reads, response piping) are shared with the LLM-routed path.
 *
 * Nothing in this module evaluates policy: callers must only hand it a request
 * that is already allowed.
 */

import http from "node:http";
import https from "node:https";
import type tls from "node:tls";
import type { Store } from "../store/db.js";
import type { Agent, Connection, Credential } from "../types.js";
import type { Integration } from "../integrations/types.js";

export const HOP_BY_HOP = new Set([
  "connection",
  "proxy-connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

/**
 * Request headers that must never reach an upstream vendor, on top of the
 * hop-by-hop set.
 *
 * - `authorization`: the caller's client-side auth is replaced by the injected
 *   credential; forwarding it would leak the agent's own token upstream.
 * - `x-onegate-connection`: a OneGate-internal routing control that selects
 *   which stored connection to use. It is consumed entirely by
 *   `resolveConnectionForRequest` / the LLM route resolver and is meaningless
 *   to the vendor, but it carries operator-meaningful connection ids and names
 *   that would otherwise land in third-party request logs.
 */
const STRIPPED_REQUEST_HEADERS = new Set(["authorization", "x-onegate-connection"]);

/**
 * Headers a client may never remove by naming them in `Connection`.
 *
 * RFC 7230 lets a sender scope arbitrary headers to the current hop, but a
 * caller must not be able to use that to strip fields the gateway's own
 * correctness depends on. `host` and `content-length` are both reassigned by
 * the forward paths after this function returns, so dropping them here would
 * be harmless today; keeping them explicitly protected means a future caller
 * that stops reassigning them does not silently inherit a client-controlled
 * hole. `authorization` / `x-onegate-connection` are unconditionally removed
 * by STRIPPED_REQUEST_HEADERS either way, so naming them changes nothing.
 */
const CONNECTION_STRIP_EXEMPT = new Set(["host", "content-length"]);

/**
 * Parses the hop-scoped header names a client declared in its `Connection`
 * header (RFC 7230 §6.1). The value is a comma-separated token list; node
 * joins repeated `Connection` headers into one string, but the type also
 * admits string[], so both shapes are handled.
 *
 * Tokens naming a header in CONNECTION_STRIP_EXEMPT are ignored, so a hostile
 * `Connection: host` cannot break the forwarded request.
 */
function connectionScopedHeaders(value: string | string[] | undefined): Set<string> {
  const names = new Set<string>();
  if (value === undefined) return names;
  for (const part of (Array.isArray(value) ? value : [value]).join(",").split(",")) {
    const name = part.trim().toLowerCase();
    if (name && !CONNECTION_STRIP_EXEMPT.has(name)) names.add(name);
  }
  return names;
}

/**
 * Builds the upstream request headers for a forwarded request: everything the
 * client sent, minus hop-by-hop headers and the OneGate-internal headers above.
 *
 * The hop-by-hop set is both the fixed HOP_BY_HOP list and, per RFC 7230 §6.1,
 * every field name the client itself listed in its `Connection` header. Those
 * were declared meaningful only to the previous hop, so relaying them to the
 * vendor is a conformance defect in an intermediary.
 *
 * Shared by both forward paths (the normal integration path and the LLM-routed
 * path) so the two can never drift apart on what they leak upstream.
 */
export function forwardHeaders(reqHeaders: http.IncomingHttpHeaders): http.IncomingHttpHeaders {
  const clientScoped = connectionScopedHeaders(reqHeaders.connection);
  const headers: http.IncomingHttpHeaders = {};
  for (const [k, v] of Object.entries(reqHeaders)) {
    if (HOP_BY_HOP.has(k) || STRIPPED_REQUEST_HEADERS.has(k) || clientScoped.has(k)) continue;
    headers[k] = v;
  }
  return headers;
}

/** Cap for buffered bodies (integrations with `needsBody`). */
export function maxBufferedBody(): number {
  const fromEnv = Number(process.env.ONEGATE_MAX_BUFFERED_BODY);
  return Number.isFinite(fromEnv) && fromEnv > 0 ? fromEnv : 32 * 1024 * 1024;
}

export class BodyTooLargeError extends Error {
  constructor(limit: number) {
    super(`Request body exceeds the gateway's ${limit} byte signing buffer`);
  }
}

export function readBody(req: http.IncomingMessage, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        // Reject but keep draining so the 413 response can still be
        // written back over the (kept-alive) TLS socket.
        chunks.length = 0;
        reject(new BodyTooLargeError(limit));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

export function pipeUpstreamResponse(
  upRes: http.IncomingMessage,
  res: http.ServerResponse,
  upstream: { destroy: (err?: Error) => void },
  onError?: (err: Error) => void,
): void {
  upRes.on("error", (err: Error) => {
    onError?.(err);
    res.destroy();
  });
  res.on("error", () => upstream.destroy());
  upRes.pipe(res);

}

/** Audits and answers a request whose body exceeded the buffering cap. */
export function respondBodyTooLarge(
  store: Store,
  res: http.ServerResponse,
  agent: Agent,
  integration: Integration,
  host: string,
  method: string,
  path: string,
  err: Error,
): void {
  store.audit({
    agentId: agent.id,
    agentName: agent.name,
    integrationId: integration.id,
    host,
    method,
    path,
    decision: "body_too_large",
    status: 413,
  });
  res.writeHead(413, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "onegate_body_too_large", message: err.message }));
}

/** Gateway-wide collaborators `forwardUpstream` needs. */
export interface UpstreamForwardDeps {
  store: Store;
  log: (line: string) => void;
  /** Dedicated keep-alive agent: vendors are always dialed directly. */
  upstreamAgent: https.Agent;
  /** Extra TLS options for the upstream connection (test hook: custom ca). */
  upstreamTls?: tls.ConnectionOptions;
  /** Override the upstream dial target (tests route to a stub). */
  upstreamLookup?: (host: string, port: number) => { host: string; port: number };
  /**
   * Feeds the upstream status of a request made with a named app connection
   * into its auth-failure count. Only called when `selectedConnection` is set.
   */
  noteCredentialOutcome: (
    conn: Connection,
    status: number | undefined,
    agent: Agent,
    integration: Integration,
    host: string,
    method: string,
    path: string,
  ) => void;
}

/** One allowed request, with everything resolved that forwarding needs. */
export interface UpstreamForwardRequest {
  /** The agent's request: source of headers and, unless buffered, the streamed body. */
  req: http.IncomingMessage;
  res: http.ServerResponse;
  agent: Agent;
  integration: Integration;
  host: string;
  port: number;
  /** Upper-cased method. */
  method: string;
  /** Canonical decoded path (policy view): used for audit. */
  path: string;
  /** The same path encoded for the wire: what inject sees and what is sent. */
  forwardPath: string;
  /** The credential to inject (a named connection's or the legacy shared one). */
  credential: Credential;
  /** The rule that allowed the request, recorded on the audit row. */
  ruleId: string | null;
  /** The named app connection the credential came from, if any. */
  selectedConnection: Connection | null;
  /** A redeemed approval: its already-buffered body is replayed, never re-read. */
  approvedBy: { id: string; body: Buffer } | null;
  /**
   * A body the caller already read (and possibly rewrote) from `req`: sent
   * instead of reading `req`, with an exact content-length, and handed to
   * inject as `ctx.body`. A redeemed approval's body takes precedence. Omitted:
   * the body is streamed (or buffered for `needsBody`) exactly as before.
   */
  body?: Buffer;
  /**
   * Replaces the default `allow` audit row. Called once, when the upstream
   * answers, with its status. Omitted: one `allow` row as before.
   */
  audit?: (status: number | null) => void;
  /**
   * Takes over writing the agent response once the upstream answers (after the
   * audit and credential-outcome bookkeeping). Omitted: the vendor's status and
   * non-hop-by-hop headers are copied and the body is streamed through.
   */
  respond?: (upRes: http.IncomingMessage, res: http.ServerResponse, upstream: http.ClientRequest) => void;
}

/**
 * Forwards an allowed request upstream with the integration's credential
 * injected, streams the response back and audits it. Every outcome is
 * answered on `res` (413 body too large, 502 inject failure, 502 upstream
 * error, or the vendor's own response); the promise never rejects for those.
 */
export async function forwardUpstream(deps: UpstreamForwardDeps, request: UpstreamForwardRequest): Promise<void> {
  const {
    req,
    res,
    agent,
    integration,
    host,
    port,
    method,
    path,
    forwardPath,
    credential,
    ruleId,
    selectedConnection,
    approvedBy,
  } = request;
  const headers = forwardHeaders(req.headers);
  headers.host = host;

  // Integrations that sign the payload (e.g. AWS SigV4) need the body
  // before headers can be finalized, so it is buffered up front (bounded).
  // A redeemed approval already buffered (and hash-checked) it, and a caller
  // that inspected the body (the MCP gateway) passes it in. Everyone else
  // keeps the pure streaming path.
  let body: Buffer | undefined = approvedBy?.body ?? request.body;
  if (body === undefined && integration.needsBody) {
    try {
      body = await readBody(req, maxBufferedBody());
    } catch (err) {
      respondBodyTooLarge(deps.store, res, agent, integration, host, method, path, err as Error);
      return;
    }
  }

  // Integrations may reassign injectCtx.path to carry URL-path credentials
  // upstream (e.g. Telegram bot tokens). Policy and audit above and below
  // intentionally keep using the original path the agent sent.
  const injectCtx = {
    headers,
    method,
    // The WIRE form: what integrations sign (SigV4) or rewrite is exactly
    // what is sent.
    path: forwardPath,
    host,
    credential,
    store: deps.store,
    body,
  };
  try {
    await integration.inject(injectCtx);
  } catch (err) {
    deps.log(`inject failed for ${integration.id}: ${(err as Error).message}`);
    res.writeHead(502, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "onegate_inject_failed", message: (err as Error).message }));
    return;
  }

  // A buffered body is replayed with an exact content-length (the agent
  // may have sent chunked encoding, which was stripped as hop-by-hop).
  if (body !== undefined) headers["content-length"] = String(body.length);

  const target = deps.upstreamLookup?.(host, port) ?? { host, port };
  const upstream = https.request(
    {
      host: target.host,
      port: target.port,
      servername: host,
      method,
      path: injectCtx.path,
      headers,
      agent: deps.upstreamAgent,
      ...deps.upstreamTls,
    },
    (upRes) => {
      if (request.audit) {
        request.audit(upRes.statusCode ?? null);
      } else {
        deps.store.audit({
          agentId: agent.id,
          agentName: agent.name,
          integrationId: integration.id,
          host,
          method,
          path,
          decision: "allow",
          ruleId,
          status: upRes.statusCode ?? null,
          connectionId: selectedConnection?.id ?? null,
          connectionName: selectedConnection?.name ?? null,
          approvalId: approvedBy?.id ?? null,
        });
      }
      // App requests are not retried (their body may be streamed), but the
      // outcome still counts, so a revoked app credential is benched and the
      // next request resolves to the next granted connection.
      if (selectedConnection) {
        deps.noteCredentialOutcome(selectedConnection, upRes.statusCode, agent, integration, host, method, path);
      }
      if (request.respond) {
        request.respond(upRes, res, upstream);
        return;
      }
      const outHeaders: http.OutgoingHttpHeaders = {};
      for (const [k, v] of Object.entries(upRes.headers)) {
        if (!HOP_BY_HOP.has(k)) outHeaders[k] = v;
      }
      res.writeHead(upRes.statusCode ?? 502, outHeaders);
      pipeUpstreamResponse(upRes, res, upstream, (err) => {
        deps.log(`upstream response stream error for ${host}: ${err.message}`);
      });
    },
  );
  upstream.on("error", (err) => {
    deps.log(`upstream error for ${host}: ${err.message}`);
    if (!res.headersSent) {
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "onegate_upstream_error", message: err.message }));
    } else {
      res.destroy();
    }
  });
  if (body !== undefined) {
    upstream.end(body);
  } else {
    req.pipe(upstream);
  }
}
