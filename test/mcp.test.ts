/**
 * Unit tests for the hand-written MCP transport (src/mcp.ts): HTTP checks,
 * JSON-RPC 2.0 framing, batches, notifications, version negotiation, error
 * hygiene and audit of tool calls.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { PassThrough } from "node:stream";
import type http from "node:http";
import { Store } from "../src/store/db.js";
import { Registry } from "../src/integrations/types.js";
import {
  JSONRPC,
  MCP_MAX_BATCH,
  MCP_MAX_BODY_BYTES,
  MCP_PROTOCOL_VERSIONS,
  handleMcpHttp,
  handleMessage,
  mcpDirectFromEnv,
  readMcpBody,
  serveMcp,
  type McpDeps,
} from "../src/mcp.js";
import { TOOLS_BY_NAME } from "../src/mcp-tools.js";
import type { Agent } from "../src/types.js";

let store: Store;
let deps: McpDeps;
let agent: Agent;
let logs: string[];

const HEADERS = { "content-type": "application/json", accept: "application/json, text/event-stream" };

function post(body: unknown, headers: Record<string, string> = HEADERS) {
  const raw = typeof body === "string" ? body : JSON.stringify(body);
  const out = handleMcpHttp(deps, agent, "onegate.internal", { method: "POST", headers, body: Buffer.from(raw) });
  return { ...out, json: out.body ? JSON.parse(out.body) : null };
}

function rpc(method: string, params?: unknown, id: unknown = 1) {
  return { jsonrpc: "2.0", id, method, ...(params === undefined ? {} : { params }) };
}

beforeEach(() => {
  store = new Store(":memory:");
  const registry = new Registry();
  logs = [];
  agent = store.createAgent("bot").agent;
  deps = {
    store,
    registry,
    mintConnectLink: () => ({ status: 400, payload: { error: "integration_not_connectable" } }),
    log: (l) => logs.push(l),
    serverVersion: "9.9.9",
  };
});

afterEach(() => store.close());

describe("HTTP layer", () => {
  it("rejects non-POST methods with 405 and Allow: POST", () => {
    for (const method of ["GET", "DELETE", "PUT"]) {
      const out = handleMcpHttp(deps, agent, "h", { method, headers: HEADERS, body: Buffer.alloc(0) });
      expect(out.status).toBe(405);
      expect(out.headers.allow).toBe("POST");
      expect(JSON.parse(out.body!).error.code).toBe(JSONRPC.INVALID_REQUEST);
    }
  });

  it("refuses browser requests carrying an Origin", () => {
    expect(post(rpc("ping"), { ...HEADERS, origin: "https://evil.example" }).status).toBe(403);
  });

  it("requires a JSON content type", () => {
    expect(post(rpc("ping"), { accept: "application/json" }).status).toBe(415);
    expect(post(rpc("ping"), { "content-type": "text/plain" }).status).toBe(415);
    expect(post(rpc("ping"), { "content-type": "application/json; charset=utf-8" }).status).toBe(200);
  });

  it("requires Accept to allow JSON when present", () => {
    expect(post(rpc("ping"), { "content-type": "application/json", accept: "text/event-stream" }).status).toBe(406);
    expect(post(rpc("ping"), { "content-type": "application/json", accept: "*/*" }).status).toBe(200);
    expect(post(rpc("ping"), { "content-type": "application/json" }).status).toBe(200);
  });

  it("rejects an unsupported MCP-Protocol-Version header and echoes a supported one", () => {
    expect(post(rpc("ping"), { ...HEADERS, "mcp-protocol-version": "1999-01-01" }).status).toBe(400);
    const okRes = post(rpc("ping"), { ...HEADERS, "mcp-protocol-version": "2025-06-18" });
    expect(okRes.headers["mcp-protocol-version"]).toBe("2025-06-18");
    expect(post(rpc("ping")).headers["mcp-protocol-version"]).toBe("2025-03-26");
  });

  it("rejects an oversized body", () => {
    const out = post("x".repeat(MCP_MAX_BODY_BYTES + 1));
    expect(out.status).toBe(413);
  });

  it("answers a parse error with id null", () => {
    const out = post("{not json");
    expect(out.status).toBe(400);
    expect(out.json).toEqual({ jsonrpc: "2.0", id: null, error: { code: JSONRPC.PARSE_ERROR, message: "Parse error" } });
  });

  it("answers 202 with no body for notifications and responses", () => {
    expect(post({ jsonrpc: "2.0", method: "notifications/initialized" })).toMatchObject({ status: 202, body: null });
    expect(post({ jsonrpc: "2.0", id: 5, result: {} })).toMatchObject({ status: 202, body: null });
    expect(post({ jsonrpc: "2.0", method: "no/such/notification" }).status).toBe(202);
  });
});

describe("batches", () => {
  it("answers each request in order and drops notifications", () => {
    const out = post([rpc("ping", undefined, 1), { jsonrpc: "2.0", method: "notifications/initialized" }, rpc("nope", undefined, "b")]);
    expect(out.status).toBe(200);
    expect(out.json).toEqual([
      { jsonrpc: "2.0", id: 1, result: {} },
      { jsonrpc: "2.0", id: "b", error: { code: JSONRPC.METHOD_NOT_FOUND, message: "Method not found" } },
    ]);
  });

  it("answers 202 for a batch of only notifications", () => {
    expect(post([{ jsonrpc: "2.0", method: "notifications/initialized" }]).status).toBe(202);
  });

  it("rejects an empty or oversized batch", () => {
    expect(post([]).json.error.code).toBe(JSONRPC.INVALID_REQUEST);
    const big = Array.from({ length: MCP_MAX_BATCH + 1 }, (_, i) => rpc("ping", undefined, i));
    const out = post(big);
    expect(out.status).toBe(400);
    expect(out.json.error.message).toContain("Batch too large");
  });

  it("reports invalid entries individually", () => {
    const out = post([1, rpc("ping", undefined, 2)]);
    expect(out.json).toEqual([
      { jsonrpc: "2.0", id: null, error: { code: JSONRPC.INVALID_REQUEST, message: "Invalid Request" } },
      { jsonrpc: "2.0", id: 2, result: {} },
    ]);
  });
});

describe("JSON-RPC framing", () => {
  const msg = (m: unknown) => handleMessage(deps, agent, "h", m);

  it("rejects malformed messages with Invalid Request", () => {
    expect(msg("x")?.error?.code).toBe(JSONRPC.INVALID_REQUEST);
    expect(msg({ id: 1, method: "ping" })).toMatchObject({ id: 1, error: { code: JSONRPC.INVALID_REQUEST } });
    expect(msg({ jsonrpc: "1.0", id: 1, method: "ping" })?.error?.code).toBe(JSONRPC.INVALID_REQUEST);
    expect(msg({ jsonrpc: "2.0", id: 1, method: 5 })).toMatchObject({ id: 1, error: { code: JSONRPC.INVALID_REQUEST } });
    expect(msg({ jsonrpc: "2.0", id: null, method: "ping" })).toMatchObject({ id: null, error: { code: JSONRPC.INVALID_REQUEST } });
    expect(msg({ jsonrpc: "2.0", id: { a: 1 }, method: "ping" })).toMatchObject({ id: null });
    expect(msg({ jsonrpc: "2.0", id: Infinity, method: "ping" })).toMatchObject({ id: null });
  });

  it("rejects non-object params", () => {
    expect(msg(rpc("ping", [1]))?.error?.code).toBe(JSONRPC.INVALID_PARAMS);
  });

  it("answers ping and unknown methods", () => {
    expect(msg(rpc("ping", undefined, "p"))).toEqual({ jsonrpc: "2.0", id: "p", result: {} });
    expect(msg(rpc("resources/list"))?.error).toEqual({ code: JSONRPC.METHOD_NOT_FOUND, message: "Method not found" });
  });
});

describe("initialize", () => {
  it("echoes a supported protocol version", () => {
    for (const v of MCP_PROTOCOL_VERSIONS) {
      const out = post(rpc("initialize", { protocolVersion: v, capabilities: {}, clientInfo: { name: "t", version: "1" } }));
      expect(out.json.result.protocolVersion).toBe(v);
    }
  });

  it("offers the newest version when the requested one is unknown or missing", () => {
    expect(post(rpc("initialize", { protocolVersion: "2099-01-01" })).json.result.protocolVersion).toBe(MCP_PROTOCOL_VERSIONS[0]);
    const out = post(rpc("initialize"));
    expect(out.json.result).toMatchObject({
      protocolVersion: MCP_PROTOCOL_VERSIONS[0],
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: "onegate", version: "9.9.9" },
    });
    expect(typeof out.json.result.instructions).toBe("string");
  });
});

describe("tools", () => {
  it("lists the four tools with schemas", () => {
    const tools = post(rpc("tools/list")).json.result.tools;
    expect(tools.map((t: { name: string }) => t.name)).toEqual([
      "discover_integrations",
      "check_access",
      "request_connect_link",
      "check_approval_status",
    ]);
    for (const t of tools) {
      expect(t.inputSchema.type).toBe("object");
      expect(t.annotations.destructiveHint).toBe(false);
    }
  });

  it("calls a tool and returns text plus structured content", () => {
    const out = post(rpc("tools/call", { name: "discover_integrations", arguments: {} }));
    const result = out.json.result;
    expect(result.isError).toBe(false);
    expect(result.structuredContent).toMatchObject({ agent: { id: agent.id } });
    expect(JSON.parse(result.content[0].text)).toEqual(result.structuredContent);
  });

  it("returns tool-level failures as isError results", () => {
    const out = post(rpc("tools/call", { name: "request_connect_link", arguments: { integrationId: "x" } }));
    expect(out.json.result).toMatchObject({ isError: true, structuredContent: { error: "integration_not_connectable" } });
  });

  it("rejects bad tools/call params with Invalid params", () => {
    expect(post(rpc("tools/call", {})).json.error.code).toBe(JSONRPC.INVALID_PARAMS);
    expect(post(rpc("tools/call", { name: "check_access", arguments: "x" })).json.error.code).toBe(JSONRPC.INVALID_PARAMS);
    const unknown = post(rpc("tools/call", { name: "approve_everything" }));
    expect(unknown.json.error).toEqual({ code: JSONRPC.INVALID_PARAMS, message: "Unknown tool" });
  });

  it("audits tool calls by name only, never the arguments", () => {
    post(rpc("tools/call", { name: "check_access", arguments: { host: "api.secret-host.example", path: "/bot123:SECRET/x" } }));
    post(rpc("tools/call", { name: "approve_everything", arguments: { token: "SECRET" } }));
    post(rpc("tools/call", { name: "check_access", arguments: {} }));
    const rows = store.listAudit({ agentId: agent.id });
    expect(rows.map((r) => [r.path, r.status, r.decision])).toEqual(
      expect.arrayContaining([
        ["/mcp/tools/check_access", 200, "mcp_tool"],
        ["/mcp/tools/unknown", 400, "mcp_tool"],
        ["/mcp/tools/check_access", 400, "mcp_tool"],
      ]),
    );
    expect(JSON.stringify(rows)).not.toContain("SECRET");
    expect(JSON.stringify(rows)).not.toContain("secret-host");
    expect(rows[0].source).toBe("onegate");
    expect(rows.every((r) => r.agentId === agent.id && r.host === "onegate.internal")).toBe(true);
  });

  it("hides internal errors behind a generic -32603", () => {
    const tool = TOOLS_BY_NAME.get("discover_integrations")!;
    const original = tool.run;
    tool.run = () => {
      throw new Error("db exploded at /var/lib/secret");
    };
    try {
      const out = post(rpc("tools/call", { name: "discover_integrations" }));
      expect(out.json.error).toEqual({ code: JSONRPC.INTERNAL_ERROR, message: "Internal error" });
      expect(out.body).not.toContain("exploded");
      expect(logs.some((l) => l.includes("exploded"))).toBe(true);
    } finally {
      tool.run = original;
    }
  });

  it("keeps answering when the audit write fails", () => {
    store.audit = () => {
      throw new Error("disk full");
    };
    const out = post(rpc("tools/call", { name: "discover_integrations" }));
    expect(out.json.result.isError).toBe(false);
    expect(logs.some((l) => l.includes("audit write failed"))).toBe(true);
  });
});

/** A minimal IncomingMessage stand-in: a stream with headers and a method. */
function fakeReq(method: string, headers: Record<string, string>, chunks: Buffer[], fail = false) {
  const s = new PassThrough() as unknown as http.IncomingMessage & PassThrough;
  Object.assign(s, { method, headers });
  queueMicrotask(() => {
    if (fail) {
      s.emit("error", new Error("boom"));
      return;
    }
    for (const c of chunks) s.write(c);
    s.end();
  });
  return s;
}

function fakeRes() {
  const res = {
    status: 0,
    headers: {} as Record<string, string>,
    body: "" as string | undefined,
    headersSent: false,
    destroyed: false,
    listeners: {} as Record<string, () => void>,
    writeHead(status: number, headers: Record<string, string>) {
      if (this.status === -1) throw new Error("write failed");
      this.status = status;
      this.headers = headers;
      this.headersSent = true;
      return this;
    },
    end(body?: string) {
      this.body = body;
      this.listeners.finish?.();
    },
    on(ev: string, fn: () => void) {
      this.listeners[ev] = fn;
      return this;
    },
    destroy() {
      this.destroyed = true;
    },
  };
  return res;
}

describe("readMcpBody / serveMcp", () => {
  it("reads a body in chunks", async () => {
    const body = await readMcpBody(fakeReq("POST", {}, [Buffer.from("ab"), Buffer.from("c")]));
    expect(body?.toString()).toBe("abc");
  });

  it("gives up on a declared or actual oversize body, and on stream errors", async () => {
    expect(await readMcpBody(fakeReq("POST", { "content-length": String(MCP_MAX_BODY_BYTES + 1) }, []))).toBeNull();
    const big = Buffer.alloc(MCP_MAX_BODY_BYTES / 2 + 1);
    expect(await readMcpBody(fakeReq("POST", {}, [big, big, big]))).toBeNull();
    expect(await readMcpBody(fakeReq("POST", {}, [], true))).toBeNull();
  });

  it("answers 413 and drops the connection for an oversized body", async () => {
    const req = fakeReq("POST", HEADERS, [Buffer.alloc(MCP_MAX_BODY_BYTES + 10)]);
    let destroyed = false;
    req.destroy = (() => {
      destroyed = true;
      return req;
    }) as typeof req.destroy;
    const res = fakeRes();
    await serveMcp(deps, agent, "h", req, res as unknown as http.ServerResponse);
    expect(res.status).toBe(413);
    expect(destroyed).toBe(true);
  });

  it("serves a GET without reading a body", async () => {
    const res = fakeRes();
    await serveMcp(deps, agent, "h", fakeReq("GET", {}, []), res as unknown as http.ServerResponse);
    expect(res.status).toBe(405);
  });

  it("turns an unexpected failure into a generic 500, or a dropped connection", async () => {
    const res = fakeRes();
    const req = fakeReq("POST", HEADERS, [Buffer.from(JSON.stringify(rpc("ping")))]);
    Object.defineProperty(req, "headers", {
      get() {
        throw new Error("headers exploded");
      },
    });
    await serveMcp(deps, agent, "h", req, res as unknown as http.ServerResponse);
    expect(res.status).toBe(500);
    expect(res.body).not.toContain("exploded");

    const sent = fakeRes();
    sent.headersSent = true;
    sent.status = -1;
    await serveMcp(deps, agent, "h", fakeReq("GET", {}, []), sent as unknown as http.ServerResponse);
    expect(sent.destroyed).toBe(true);
  });
});

describe("mcpDirectFromEnv", () => {
  it("is on only for exactly 1 or true", () => {
    expect(mcpDirectFromEnv({})).toBe(false);
    expect(mcpDirectFromEnv({ ONEGATE_MCP_DIRECT: "1" })).toBe(true);
    expect(mcpDirectFromEnv({ ONEGATE_MCP_DIRECT: "true" })).toBe(true);
    for (const v of ["0", "false", "yes", "TRUE", " 1", ""]) {
      expect(mcpDirectFromEnv({ ONEGATE_MCP_DIRECT: v })).toBe(false);
    }
  });
});
