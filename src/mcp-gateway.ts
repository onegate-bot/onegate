/**
 * MCP gateway: the protocol half of fronting a REMOTE MCP server (an
 * integration marked with `mcp`, e.g. GitHub's https://api.githubcopilot.com/mcp/).
 *
 * Pure helpers, no I/O beyond the stream transform: classify the JSON-RPC
 * messages of one Streamable-HTTP POST, map each one to the virtual policy path
 * it is evaluated under, hash tool arguments for the audit row, build the
 * replies OneGate answers itself, filter `tools/list` results (JSON bodies and
 * Server-Sent Events) and sanitize upstream response headers. The proxy side
 * (policy, credential, forwarding, audit) is src/proxy/mcp-gateway.ts.
 *
 * Policy mapping (no new rule schema):
 *   - `tools/call` with name N            -> POST /tools/N
 *   - protocol plumbing (PLUMBING_METHODS, every `notifications/*`, client
 *     responses to server requests)         -> forwarded, not evaluated
 *   - `tools/list`                          -> forwarded, result filtered
 *   - any other method M (resources/read, prompts/get, completion/complete,
 *     ...)                                  -> POST /M
 * evaluated on the endpoint's host, so host-qualified rules such as
 * `api.githubcopilot.com/tools/get_*` apply. Virtual paths are OPT-IN (see
 * evaluateMcpVirtual): only rules that explicitly target the namespace grant
 * them; generic rules and allow-all agents never do, generic denies still bite.
 *
 * Every forwarded message is the gateway's own re-serialization of what it
 * parsed and evaluated, never the agent's raw bytes, so duplicate keys or
 * other parser differentials cannot smuggle a different call upstream.
 */

import { createHash } from "node:crypto";
import type http from "node:http";
import { StringDecoder } from "node:string_decoder";
import { Transform, type TransformCallback } from "node:stream";
import { HOP_BY_HOP } from "./proxy/forward.js";
import { evaluate, parseHostQualifiedGlob, type PolicyRequest, type PolicyResult } from "./policy.js";
import type { Agent, Rule } from "./types.js";

export type JsonRpcId = string | number;

export interface JsonRpcReply {
  jsonrpc: "2.0";
  id: JsonRpcId | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

/** Most messages accepted in one JSON-RPC batch (same cap as OneGate's own MCP server). */
export const MCP_GATEWAY_MAX_BATCH = 16;

/** Cap for an upstream JSON body (or one SSE event) the gateway has to inspect. */
export const MCP_GATEWAY_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

export const MCP_GATEWAY_ERRORS = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  INVALID_PARAMS: -32602,
  /** Implementation-defined (server error range): refused by OneGate policy. */
  POLICY_DENIED: -32003,
} as const;

/**
 * Methods forwarded without a policy decision: session setup and liveness.
 * `notifications/*` (client notifications such as initialized, cancelled,
 * progress, roots/list_changed) are plumbing too. `tools/list` is forwarded
 * but its result is filtered.
 */
export const PLUMBING_METHODS: ReadonlySet<string> = new Set(["initialize", "ping", "logging/setLevel"]);

/**
 * Tool names the gateway will evaluate and forward. The MCP spec (2025-11-25)
 * restricts names to 1-128 characters of A-Z a-z 0-9 _ - . ; a leading
 * letter, digit or underscore also rules out `.` / `..`, so `/tools/<name>`
 * is always one literal path segment that canonicalization cannot rewrite.
 */
export const TOOL_NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;

/** JSON-RPC method names the gateway will evaluate: `/`-separated identifiers. */
const METHOD_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}(\/[A-Za-z][A-Za-z0-9_-]{0,63}){0,7}$/;

type Obj = Record<string, unknown>;

function isObject(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isId(v: unknown): v is JsonRpcId {
  return typeof v === "string" || (typeof v === "number" && Number.isFinite(v));
}

/** Map key for a JSON-RPC id: 1 and "1" are different ids. */
export function idKey(id: JsonRpcId): string {
  return `${typeof id}:${String(id)}`;
}

/**
 * Canonical JSON: object keys sorted (by UTF-16 code unit), no whitespace,
 * arrays in order. Two argument objects that differ only in key order or
 * formatting hash the same.
 */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (isObject(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  }
  // JSON.parse output only: string, finite number, boolean, null.
  return JSON.stringify(value);
}

/** SHA-256 (hex) of the canonical JSON of `value`. */
export function sha256Canonical(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

/** One classified message of a POST body. */
export type McpItem =
  /** Forwarded without evaluation. `id` set when a response is due. */
  | { kind: "plumbing"; msg: Obj; method: string; id?: JsonRpcId }
  /** A client response to a server-initiated request (elicitation, sampling, roots). Forwarded. */
  | { kind: "response"; msg: Obj }
  /** `tools/list`: forwarded, the result filtered by policy. */
  | { kind: "list_tools"; msg: Obj; id: JsonRpcId }
  /**
   * Evaluated against policy at `vpath`. `tool` is set for tools/call.
   * `id` is undefined for a notification (never answered, dropped on deny).
   * `paramsHash` is the SHA-256 of the canonical arguments (tools/call) or
   * params (other methods): the audit fingerprint and the approval body hash.
   */
  | { kind: "evaluated"; msg: Obj; method: string; id?: JsonRpcId; vpath: string; tool: string | null; paramsHash: string }
  /** Answered locally with this reply (or ignored when `reply` is null). */
  | { kind: "invalid"; reply: JsonRpcReply | null };

export interface McpPlan {
  batch: boolean;
  items: McpItem[];
}

export interface McpPlanError {
  status: number;
  code: number;
  message: string;
}

export function rpcError(id: JsonRpcId | null, code: number, message: string, data?: unknown): JsonRpcReply {
  return { jsonrpc: "2.0", id, error: { code, message, ...(data === undefined ? {} : { data }) } };
}

/**
 * An MCP tool result with isError: true, the shape a model reads as "the tool
 * failed, here is why". The payload is JSON in a text block.
 */
export function toolErrorResult(id: JsonRpcId, payload: Obj): JsonRpcReply {
  return {
    jsonrpc: "2.0",
    id,
    result: { content: [{ type: "text", text: JSON.stringify(payload) }], isError: true },
  };
}

/** Classifies one parsed JSON-RPC message. */
export function classifyMessage(raw: unknown): McpItem {
  if (!isObject(raw)) return { kind: "invalid", reply: rpcError(null, MCP_GATEWAY_ERRORS.INVALID_REQUEST, "Invalid Request") };
  const hasId = "id" in raw;
  const id = isId(raw.id) ? raw.id : null;
  if (raw.jsonrpc !== "2.0" || (hasId && id === null)) {
    return { kind: "invalid", reply: rpcError(id, MCP_GATEWAY_ERRORS.INVALID_REQUEST, "Invalid Request") };
  }
  if (!("method" in raw)) {
    // A response to a server-initiated request.
    if (id !== null && ("result" in raw || "error" in raw)) return { kind: "response", msg: raw };
    return { kind: "invalid", reply: rpcError(id, MCP_GATEWAY_ERRORS.INVALID_REQUEST, "Invalid Request") };
  }
  const method = raw.method;
  if (typeof method !== "string" || !METHOD_RE.test(method)) {
    return { kind: "invalid", reply: hasId ? rpcError(id, MCP_GATEWAY_ERRORS.INVALID_REQUEST, "Invalid Request") : null };
  }
  const replyId = id ?? undefined;
  if (raw.params !== undefined && !isObject(raw.params)) {
    return { kind: "invalid", reply: hasId ? rpcError(id, MCP_GATEWAY_ERRORS.INVALID_PARAMS, "params must be an object") : null };
  }
  const params = (raw.params ?? {}) as Obj;

  if (PLUMBING_METHODS.has(method) || method.startsWith("notifications/")) {
    return { kind: "plumbing", msg: raw, method, ...(replyId === undefined ? {} : { id: replyId }) };
  }
  if (method === "tools/list") {
    if (replyId === undefined) return { kind: "plumbing", msg: raw, method };
    return { kind: "list_tools", msg: raw, id: replyId };
  }
  if (method === "tools/call") {
    const name = params.name;
    if (typeof name !== "string" || !TOOL_NAME_RE.test(name)) {
      return { kind: "invalid", reply: hasId ? rpcError(id, MCP_GATEWAY_ERRORS.INVALID_PARAMS, "params.name must be a valid tool name") : null };
    }
    const args = params.arguments ?? {};
    if (!isObject(args)) {
      return { kind: "invalid", reply: hasId ? rpcError(id, MCP_GATEWAY_ERRORS.INVALID_PARAMS, "params.arguments must be an object") : null };
    }
    return {
      kind: "evaluated",
      msg: raw,
      method,
      ...(replyId === undefined ? {} : { id: replyId }),
      vpath: `/tools/${name}`,
      tool: name,
      paramsHash: sha256Canonical(args),
    };
  }
  return {
    kind: "evaluated",
    msg: raw,
    method,
    ...(replyId === undefined ? {} : { id: replyId }),
    vpath: `/${method}`,
    tool: null,
    paramsHash: sha256Canonical(params),
  };
}

/**
 * The namespace prefix of a virtual path: `/tools/` for `/tools/get_me`,
 * `/resources/` for `/resources/read`.
 */
export function mcpNamespace(vpath: string): string {
  return `/${vpath.split("/")[1] ?? ""}/`;
}

/**
 * True when a rule's path glob (after any host qualifier) explicitly targets
 * `namespace`, e.g. `/tools/get_*`, `/tools/**` or
 * `api.githubcopilot.com/tools/**` for `/tools/`. Generic globs (`/**`, `/*`,
 * `**`, a bare host) never do.
 */
export function isExplicitMcpRule(rule: Pick<Rule, "pathGlob">, namespace: string): boolean {
  const hq = parseHostQualifiedGlob(rule.pathGlob);
  return (hq ? hq.pathGlob : rule.pathGlob).startsWith(namespace);
}

/**
 * Policy for an MCP virtual path (`/tools/<name>`, `/<method>`). MCP access is
 * opt-in, without changing REST semantics:
 *
 *  - Only rules whose glob explicitly targets the path's namespace can GRANT
 *    (allow, or a require_approval hold that leads to a one-time allow). A
 *    generic allow (`/**`) or an `allow-all` default policy never grants a tool.
 *  - Every plain DENY rule applies, generic or explicit (fail closed): a
 *    `/**` deny still refuses every tool.
 *  - A generic require_approval rule applies only on top of an explicit grant
 *    (it gates what is granted; it cannot grant on its own).
 *  - The default is deny, whatever the agent's default policy.
 */
export function evaluateMcpVirtual(agent: Agent, rules: Rule[], req: PolicyRequest, nowMs: number = Date.now()): PolicyResult {
  const ns = mcpNamespace(req.path);
  const strict: Agent = { ...agent, defaultPolicy: "deny-unmatched" };
  const isGate = (r: Rule) => r.action === "require_approval";
  const isPlainDeny = (r: Rule) => r.effect === "deny" && !isGate(r);
  const explicitGrants = rules.filter((r) => !isPlainDeny(r) && isExplicitMcpRule(r, ns));
  const granted = evaluate(strict, explicitGrants, req, nowMs);
  const genericGates =
    granted.effect === "allow" || granted.requiresApproval ? rules.filter((r) => isGate(r) && !isExplicitMcpRule(r, ns)) : [];
  return evaluate(strict, [...rules.filter(isPlainDeny), ...explicitGrants, ...genericGates], req, nowMs);
}

/** Parses and classifies a POST body. */
export function planMcpBody(body: Buffer): { plan: McpPlan } | { error: McpPlanError } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body.toString("utf8"));
  } catch {
    return { error: { status: 400, code: MCP_GATEWAY_ERRORS.PARSE_ERROR, message: "Parse error" } };
  }
  try {
    if (Array.isArray(parsed)) {
      if (parsed.length === 0) return { error: { status: 400, code: MCP_GATEWAY_ERRORS.INVALID_REQUEST, message: "Invalid Request" } };
      if (parsed.length > MCP_GATEWAY_MAX_BATCH) {
        return {
          error: { status: 400, code: MCP_GATEWAY_ERRORS.INVALID_REQUEST, message: `Batch too large (max ${MCP_GATEWAY_MAX_BATCH})` },
        };
      }
      return { plan: { batch: true, items: parsed.map(classifyMessage) } };
    }
    return { plan: { batch: false, items: [classifyMessage(parsed)] } };
  } catch {
    // canonicalJson recursion on pathologically deep arguments.
    return { error: { status: 400, code: MCP_GATEWAY_ERRORS.INVALID_REQUEST, message: "Invalid Request" } };
  }
}

/**
 * Filters the `result.tools` array of every response in `msg` (an object or a
 * batch array) whose id is one of the `tools/list` ids. A tool is kept only
 * when it has a valid name and `visible(name)` is true. `nextCursor` and every
 * other field are preserved, so pagination keeps working page by page.
 */
export function filterToolsList(
  msg: unknown,
  listIds: ReadonlySet<string>,
  visible: (name: string) => boolean,
): { value: unknown; changed: boolean } {
  let changed = false;
  const one = (m: unknown): unknown => {
    if (!isObject(m) || !isId(m.id) || !listIds.has(idKey(m.id))) return m;
    const result = m.result;
    if (!isObject(result) || !Array.isArray(result.tools)) return m;
    changed = true;
    const tools = result.tools.filter(
      (t) => isObject(t) && typeof t.name === "string" && TOOL_NAME_RE.test(t.name) && visible(t.name),
    );
    return { ...m, result: { ...result, tools } };
  };
  const value = Array.isArray(msg) ? msg.map(one) : one(msg);
  return { value, changed };
}

/** One SSE event carrying a JSON-RPC message. */
export function sseEvent(msg: unknown): string {
  return `event: message\ndata: ${JSON.stringify(msg)}\n\n`;
}

export class SseEventTooLargeError extends Error {
  constructor(limit: number) {
    super(`SSE event exceeds the gateway's ${limit} byte inspection buffer`);
  }
}

/**
 * Hand-written Server-Sent Events rewriter (no dependency). Parses the stream
 * into events (lines end in CRLF, LF or CR; a blank line ends an event) and
 * hands each event's joined `data` to `rewrite`. A non-null return replaces
 * the event's data (its `event:`, `id:`, `retry:` and comment lines are kept);
 * null leaves the event byte-for-byte as received, apart from line endings,
 * which are normalized to LF.
 *
 * Bounded: an event (or an unterminated line) larger than `maxEventBytes`
 * fails the stream with SseEventTooLargeError, so the caller fails closed
 * instead of relaying something it could not inspect. An incomplete event at
 * end of stream is discarded, as an SSE client would.
 */
export class SseRewriter extends Transform {
  private decoder = new StringDecoder("utf8");
  private buf = "";
  private lines: string[] = [];
  private eventSize = 0;
  private sawCr = false;

  constructor(
    private rewrite: (data: string) => string | null,
    private maxEventBytes: number = MCP_GATEWAY_MAX_RESPONSE_BYTES,
  ) {
    super();
  }

  override _transform(chunk: Buffer, _enc: BufferEncoding, cb: TransformCallback): void {
    try {
      this.feed(this.decoder.write(chunk));
      cb();
    } catch (err) {
      cb(err as Error);
    }
  }

  override _flush(cb: TransformCallback): void {
    try {
      this.feed(this.decoder.end());
      // Unterminated last line / incomplete last event: dropped (SSE semantics).
      cb();
    } catch (err) {
      cb(err as Error);
    }
  }

  private feed(text: string): void {
    let s = text;
    // A CR that ended the previous chunk may be the first half of a CRLF.
    if (this.sawCr && s.startsWith("\n")) s = s.slice(1);
    this.sawCr = false;
    // Everything already in `buf` is an unterminated line: scan only the new text.
    const scanFrom = this.buf.length;
    this.buf += s;
    let start = 0;
    for (let i = scanFrom; i < this.buf.length; i++) {
      const ch = this.buf[i];
      if (ch !== "\n" && ch !== "\r") continue;
      this.line(this.buf.slice(start, i));
      if (ch === "\r") {
        if (i + 1 < this.buf.length) {
          if (this.buf[i + 1] === "\n") i++;
        } else {
          this.sawCr = true;
        }
      }
      start = i + 1;
    }
    this.buf = this.buf.slice(start);
    if (this.buf.length + this.eventSize > this.maxEventBytes) throw new SseEventTooLargeError(this.maxEventBytes);
  }

  private line(line: string): void {
    if (line === "") {
      this.dispatch();
      return;
    }
    this.eventSize += line.length + 1;
    if (this.eventSize > this.maxEventBytes) throw new SseEventTooLargeError(this.maxEventBytes);
    this.lines.push(line);
  }

  private dispatch(): void {
    const lines = this.lines;
    this.lines = [];
    this.eventSize = 0;
    if (lines.length === 0) return;
    const data: string[] = [];
    const other: string[] = [];
    for (const l of lines) {
      const colon = l.indexOf(":");
      const field = colon === -1 ? l : l.slice(0, colon);
      if (field === "data") {
        let v = colon === -1 ? "" : l.slice(colon + 1);
        if (v.startsWith(" ")) v = v.slice(1);
        data.push(v);
      } else {
        other.push(l);
      }
    }
    const replaced = data.length > 0 ? this.rewrite(data.join("\n")) : null;
    if (replaced === null) {
      this.push(`${lines.join("\n")}\n\n`);
      return;
    }
    this.push(`${[...other, `data: ${replaced}`].join("\n")}\n\n`);
  }
}

/**
 * A `rewrite` function for SseRewriter that filters tools/list results. Data
 * that is not JSON (or holds no tools/list result) is left untouched.
 */
export function toolsListSseRewrite(
  listIds: ReadonlySet<string>,
  visible: (name: string) => boolean,
): (data: string) => string | null {
  return (data) => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(data);
    } catch {
      return null;
    }
    const { value, changed } = filterToolsList(parsed, listIds, visible);
    return changed ? JSON.stringify(value) : null;
  };
}

/**
 * Upstream response headers the agent never sees from an MCP endpoint, on top
 * of hop-by-hop headers:
 *  - `www-authenticate`: a Bearer challenge (with `resource_metadata` pointing
 *    at OAuth protected-resource metadata) makes MCP clients start an OAuth
 *    login. The agent must not log in: OneGate holds the credential.
 *  - `set-cookie`: upstream session cookies are a credential of their own.
 */
const STRIPPED_MCP_RESPONSE_HEADERS = new Set(["www-authenticate", "set-cookie"]);

/**
 * The response headers relayed to the agent. `bodyRewritten` also drops the
 * upstream content-length (the body is re-serialized).
 */
export function sanitizeMcpResponseHeaders(
  headers: http.IncomingHttpHeaders,
  bodyRewritten: boolean,
): http.OutgoingHttpHeaders {
  const out: http.OutgoingHttpHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    if (HOP_BY_HOP.has(k) || STRIPPED_MCP_RESPONSE_HEADERS.has(k)) continue;
    if (bodyRewritten && k === "content-length") continue;
    out[k] = v;
  }
  return out;
}

/**
 * Whether an upstream redirect may be relayed: only to the same host over
 * https (or a relative reference), and only to a path under the endpoint
 * prefix. Anything else (a login page, an OAuth authorization server, the
 * protected-resource metadata document) is refused by the caller.
 */
export function isSafeMcpRedirect(location: string, host: string, endpointPath: string): boolean {
  let url: URL;
  try {
    url = new URL(location, `https://${host}${endpointPath}/`);
  } catch {
    return false;
  }
  if (url.protocol !== "https:" || url.host.toLowerCase() !== host.toLowerCase() || url.username || url.password) {
    return false;
  }
  const prefix = endpointPath.endsWith("/") ? endpointPath.slice(0, -1) : endpointPath;
  return url.pathname === prefix || url.pathname.startsWith(`${prefix}/`);
}
