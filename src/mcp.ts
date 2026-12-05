/**
 * OneGate as an MCP server for agents: the Streamable HTTP transport, JSON-RPC
 * 2.0, hand-written (no SDK, so runtime dependencies stay express + node-forge).
 *
 * Served at two places, both authenticated with the agent's existing og_ token:
 *   - https://onegate.internal/mcp inside a proxy CONNECT tunnel, next to the
 *     discovery endpoint (the proxy authenticated the tunnel), and
 *   - http://<gateway>:<proxy port>/mcp as a plain request to the proxy
 *     listener with `Authorization: Bearer og_...`, for MCP clients that take a
 *     URL and headers but cannot be pointed through an HTTPS proxy. Opt-in
 *     (ONEGATE_MCP_DIRECT, see mcpDirectFromEnv), off by default.
 *
 * The server is stateless: no Mcp-Session-Id, no server-to-client stream (GET
 * answers 405), every POST is answered with application/json. Tools live in
 * src/mcp-tools.ts.
 *
 * Error policy: transport and protocol failures are JSON-RPC errors with fixed
 * messages. Internal exceptions are logged server-side and reported to the
 * agent only as a generic -32603.
 */

import type http from "node:http";
import type { Store } from "./store/db.js";
import type { Registry } from "./integrations/types.js";
import type { Agent } from "./types.js";
import { TOOLS, TOOLS_BY_NAME, type SelfMintOutcome } from "./mcp-tools.js";

export const MCP_PATH = "/mcp";

/** Opt-in env var for the direct (non-tunnel) endpoint on the proxy port. */
export const MCP_DIRECT_ENV = "ONEGATE_MCP_DIRECT";

/**
 * True only when ONEGATE_MCP_DIRECT is exactly "1" or "true". Off by default:
 * the direct endpoint carries the og_ token as a plain-HTTP Bearer header on
 * the proxy port, so it is for deployments where that port is on a trusted
 * network.
 */
export function mcpDirectFromEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  const v = env[MCP_DIRECT_ENV];
  return v === "1" || v === "true";
}

/**
 * Body cap. Same as the other agent self-service endpoint (POST /connect-links):
 * every legitimate MCP message here is a few hundred bytes.
 */
export const MCP_MAX_BODY_BYTES = 64 * 1024;

/** Most messages accepted in one JSON-RPC batch. */
export const MCP_MAX_BATCH = 16;

/** Protocol revisions this server speaks, newest first. */
export const MCP_PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"] as const;

/** Assumed when a client sends no MCP-Protocol-Version header (per spec). */
const DEFAULT_NEGOTIATED_VERSION = "2025-03-26";

export const JSONRPC = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  /** Implementation-defined (server error range): missing or invalid og_ token. */
  UNAUTHORIZED: -32001,
} as const;

export interface McpDeps {
  store: Store;
  registry: Registry;
  /** Mints a connect link for the given agent via the proxy's self-mint path. */
  mintConnectLink(agent: Agent, input: Record<string, unknown>): SelfMintOutcome;
  log(line: string): void;
  serverVersion: string;
}

export interface McpHttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string | null;
}

type JsonRpcId = string | number;

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: JsonRpcId | null;
  result?: unknown;
  error?: { code: number; message: string };
}

const JSON_HEADERS = { "content-type": "application/json", "cache-control": "no-store" };

function errorResponse(id: JsonRpcId | null, code: number, message: string): JsonRpcResponse {
  return { jsonrpc: "2.0", id, error: { code, message } };
}

/** An HTTP-level failure carrying a JSON-RPC error body (id null). */
export function httpError(status: number, code: number, message: string, headers: Record<string, string> = {}): McpHttpResponse {
  return { status, headers: { ...JSON_HEADERS, ...headers }, body: JSON.stringify(errorResponse(null, code, message)) };
}

function header(headers: http.IncomingHttpHeaders, name: string): string | undefined {
  const v = headers[name];
  return Array.isArray(v) ? v[0] : v;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const INSTRUCTIONS =
  "OneGate is the credential gateway this agent's HTTPS traffic goes through. Use discover_integrations to see what you can reach, check_access before a call you are unsure about, request_connect_link to ask your owner to connect a missing account, and check_approval_status to follow a held call.";

/** Audit one tool call. Records the tool name only, never the arguments. */
function auditToolCall(deps: McpDeps, agent: Agent, auditHost: string, toolName: string, isError: boolean): void {
  try {
    deps.store.audit({
      agentId: agent.id,
      agentName: agent.name,
      host: auditHost,
      method: "POST",
      path: `${MCP_PATH}/tools/${toolName}`,
      decision: "mcp_tool",
      status: isError ? 400 : 200,
    });
  } catch (err) {
    // A failed audit write must not fail the call (the proxy treats its own
    // audit the same way: the decision already happened).
    deps.log(`mcp audit write failed: ${(err as Error)?.message ?? String(err)}`);
  }
}

function callTool(
  deps: McpDeps,
  agent: Agent,
  auditHost: string,
  id: JsonRpcId,
  params: Record<string, unknown>,
): JsonRpcResponse {
  const name = params.name;
  if (typeof name !== "string") return errorResponse(id, JSONRPC.INVALID_PARAMS, "params.name must be a string");
  const tool = TOOLS_BY_NAME.get(name);
  if (!tool) {
    // An unknown name is agent input of any shape: audited as "unknown", not verbatim.
    auditToolCall(deps, agent, auditHost, "unknown", true);
    return errorResponse(id, JSONRPC.INVALID_PARAMS, "Unknown tool");
  }
  const args = params.arguments ?? {};
  if (!isObject(args)) return errorResponse(id, JSONRPC.INVALID_PARAMS, "params.arguments must be an object");
  let result;
  try {
    result = tool.run(
      {
        store: deps.store,
        registry: deps.registry,
        agent,
        mintConnectLink: (input) => deps.mintConnectLink(agent, input),
      },
      args,
    );
  } catch (err) {
    deps.log(`mcp tool ${name} failed for ${agent.name}: ${(err as Error)?.message ?? String(err)}`);
    auditToolCall(deps, agent, auditHost, name, true);
    return errorResponse(id, JSONRPC.INTERNAL_ERROR, "Internal error");
  }
  auditToolCall(deps, agent, auditHost, name, result.isError);
  deps.log(`mcp ${agent.name} -> ${name}${result.isError ? " (error)" : ""}`);
  return {
    jsonrpc: "2.0",
    id,
    result: {
      content: [{ type: "text", text: JSON.stringify(result.structured) }],
      structuredContent: result.structured,
      isError: result.isError,
    },
  };
}

/**
 * Handles one JSON-RPC message. Returns null when no response is due (a
 * notification, or a response object sent to us).
 */
export function handleMessage(deps: McpDeps, agent: Agent, auditHost: string, msg: unknown): JsonRpcResponse | null {
  if (!isObject(msg)) return errorResponse(null, JSONRPC.INVALID_REQUEST, "Invalid Request");
  const hasId = "id" in msg;
  const idValid = typeof msg.id === "string" || (typeof msg.id === "number" && Number.isFinite(msg.id));
  const replyId: JsonRpcId | null = idValid ? (msg.id as JsonRpcId) : null;
  if (msg.jsonrpc !== "2.0") return errorResponse(replyId, JSONRPC.INVALID_REQUEST, "Invalid Request");
  // A response to a server-initiated request. This server never sends any.
  if (!("method" in msg) && ("result" in msg || "error" in msg)) return null;
  if (typeof msg.method !== "string") return errorResponse(replyId, JSONRPC.INVALID_REQUEST, "Invalid Request");
  // MCP request ids are strings or numbers, never null.
  if (hasId && !idValid) return errorResponse(null, JSONRPC.INVALID_REQUEST, "Invalid Request");
  // Notifications (initialized, cancelled, ...) never get a response.
  if (!hasId) return null;

  const id = msg.id as JsonRpcId;
  if (msg.params !== undefined && !isObject(msg.params)) {
    return errorResponse(id, JSONRPC.INVALID_PARAMS, "params must be an object");
  }
  const params = (msg.params ?? {}) as Record<string, unknown>;

  switch (msg.method) {
    case "initialize": {
      const requested = params.protocolVersion;
      const protocolVersion =
        typeof requested === "string" && (MCP_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
          ? requested
          : MCP_PROTOCOL_VERSIONS[0];
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "onegate", title: "OneGate", version: deps.serverVersion },
          instructions: INSTRUCTIONS,
        },
      };
    }
    case "ping":
      return { jsonrpc: "2.0", id, result: {} };
    case "tools/list":
      return {
        jsonrpc: "2.0",
        id,
        result: {
          tools: TOOLS.map((t) => ({
            name: t.name,
            title: t.title,
            description: t.description,
            inputSchema: t.inputSchema,
            annotations: t.annotations,
          })),
        },
      };
    case "tools/call":
      return callTool(deps, agent, auditHost, id, params);
    default:
      return errorResponse(id, JSONRPC.METHOD_NOT_FOUND, "Method not found");
  }
}

/**
 * Handles one HTTP request to the MCP endpoint for an authenticated agent,
 * given its already-read body. Pure apart from the store (audit, link mint).
 */
export function handleMcpHttp(
  deps: McpDeps,
  agent: Agent,
  auditHost: string,
  req: { method: string; headers: http.IncomingHttpHeaders; body: Buffer },
): McpHttpResponse {
  if (req.method !== "POST") {
    // Stateless server: no SSE stream to GET, no session to DELETE.
    return httpError(405, JSONRPC.INVALID_REQUEST, "Method not allowed: use POST", { allow: "POST" });
  }
  // Browsers are not MCP clients of this endpoint. A request carrying an
  // Origin is refused (DNS-rebinding guard the transport spec asks for).
  if (header(req.headers, "origin") !== undefined) {
    return httpError(403, JSONRPC.INVALID_REQUEST, "Origin not allowed");
  }
  const contentType = (header(req.headers, "content-type") ?? "").toLowerCase();
  if (!/^application\/json\s*(;|$)/.test(contentType)) {
    return httpError(415, JSONRPC.INVALID_REQUEST, "Content-Type must be application/json");
  }
  const accept = (header(req.headers, "accept") ?? "").toLowerCase();
  if (accept && !/(application\/json|application\/\*|\*\/\*)/.test(accept)) {
    return httpError(406, JSONRPC.INVALID_REQUEST, "Accept must allow application/json");
  }
  const version = header(req.headers, "mcp-protocol-version");
  if (version !== undefined && !(MCP_PROTOCOL_VERSIONS as readonly string[]).includes(version)) {
    return httpError(400, JSONRPC.INVALID_REQUEST, "Unsupported MCP-Protocol-Version");
  }
  if (req.body.length > MCP_MAX_BODY_BYTES) {
    return httpError(413, JSONRPC.INVALID_REQUEST, "Request body too large");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(req.body.toString("utf8"));
  } catch {
    return httpError(400, JSONRPC.PARSE_ERROR, "Parse error");
  }

  const responseHeaders = { ...JSON_HEADERS, "mcp-protocol-version": version ?? DEFAULT_NEGOTIATED_VERSION };
  let out: JsonRpcResponse | JsonRpcResponse[] | null;
  if (Array.isArray(parsed)) {
    if (parsed.length === 0) return httpError(400, JSONRPC.INVALID_REQUEST, "Invalid Request");
    if (parsed.length > MCP_MAX_BATCH) {
      return httpError(400, JSONRPC.INVALID_REQUEST, `Batch too large (max ${MCP_MAX_BATCH})`);
    }
    const replies = parsed
      .map((m) => handleMessage(deps, agent, auditHost, m))
      .filter((r): r is JsonRpcResponse => r !== null);
    out = replies.length ? replies : null;
  } else {
    out = handleMessage(deps, agent, auditHost, parsed);
  }
  // Only notifications/responses: 202 with no body, per the transport spec.
  if (out === null) return { status: 202, headers: { "cache-control": "no-store" }, body: null };
  return { status: 200, headers: responseHeaders, body: JSON.stringify(out) };
}

/** The 401 for a direct (non-tunnel) request without a valid og_ token. */
export function unauthorizedResponse(): McpHttpResponse {
  return httpError(401, JSONRPC.UNAUTHORIZED, "Unauthorized: send your OneGate agent token as a Bearer token", {
    "www-authenticate": 'Bearer realm="onegate"',
  });
}

/**
 * Reads a request body up to MCP_MAX_BODY_BYTES. Resolves null when the body
 * is larger (the caller answers 413 and drops the connection) or the stream
 * errors out.
 */
export function readMcpBody(req: http.IncomingMessage): Promise<Buffer | null> {
  return new Promise((resolve) => {
    const declared = Number(header(req.headers, "content-length"));
    if (Number.isFinite(declared) && declared > MCP_MAX_BODY_BYTES) {
      resolve(null);
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    const finish = (v: Buffer | null) => {
      if (done) return;
      done = true;
      resolve(v);
    };
    req.on("data", (c: Buffer) => {
      if (done) return;
      size += c.length;
      if (size > MCP_MAX_BODY_BYTES) {
        chunks.length = 0;
        finish(null);
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => finish(Buffer.concat(chunks)));
    req.on("error", () => finish(null));
  });
}

/** Writes an McpHttpResponse to a node response. */
export function writeMcpResponse(res: http.ServerResponse, out: McpHttpResponse): void {
  res.writeHead(out.status, out.headers);
  res.end(out.body ?? undefined);
}

/**
 * Serves one MCP HTTP request end to end for an authenticated agent: bounded
 * body read, dispatch, response. Never throws; an internal failure answers a
 * generic -32603 (or drops the connection when the response has started).
 */
export async function serveMcp(
  deps: McpDeps,
  agent: Agent,
  auditHost: string,
  req: http.IncomingMessage,
  res: http.ServerResponse,
): Promise<void> {
  try {
    const method = (req.method ?? "GET").toUpperCase();
    const body = method === "POST" ? await readMcpBody(req) : Buffer.alloc(0);
    if (body === null) {
      // Drop the connection once the 413 is flushed: the rest of the oversized
      // body is never read.
      res.on("finish", () => req.destroy());
      writeMcpResponse(res, httpError(413, JSONRPC.INVALID_REQUEST, "Request body too large", { connection: "close" }));
      return;
    }
    writeMcpResponse(res, handleMcpHttp(deps, agent, auditHost, { method, headers: req.headers, body }));
  } catch (err) {
    deps.log(`mcp request failed for ${agent.name}: ${(err as Error)?.message ?? String(err)}`);
    if (!res.headersSent) writeMcpResponse(res, httpError(500, JSONRPC.INTERNAL_ERROR, "Internal error"));
    else res.destroy();
  }
}
