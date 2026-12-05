/**
 * The MCP gateway end to end, over a real GatewayProxy and the real `github`
 * integration, with a local stub standing in for GitHub's remote MCP server:
 *
 *   client --CONNECT api.githubcopilot.com:443--> GatewayProxy --TLS--> stub MCP server
 *
 * Covers per-tool policy (tools/call as virtual POST /tools/<name>), tools/list
 * filtering (JSON and SSE, with pagination), batches, approvals, leases, auth
 * challenge stripping, the endpoint-only host, audit rows (tool name and
 * argument hash, never arguments) and fail-closed upstream handling. No real
 * network: `upstreamLookup` routes every dial to the stub.
 */

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import zlib from "node:zlib";
import { startHarness, viaProxy, type Harness } from "./proxy-harness.js";
import { github } from "../src/integrations/github.js";
import { sha256Canonical } from "../src/mcp-gateway.js";
import type { Agent } from "../src/types.js";
import type http from "node:http";

const MCP_HOST = "api.githubcopilot.com";
const PAT = "ghp_stored_secret_value";
const MCP_HEADERS = {
  "content-type": "application/json",
  accept: "application/json, text/event-stream",
  authorization: "Bearer agent-side-placeholder",
};

const PAGE1 = [
  { name: "get_me", description: "me", inputSchema: { type: "object" } },
  { name: "merge_pull_request", description: "merge", inputSchema: { type: "object" } },
  { name: "list_issues", description: "issues", inputSchema: { type: "object" } },
  { name: "bad name!", description: "invalid name", inputSchema: { type: "object" } },
];
const PAGE2 = [
  { name: "create_issue", description: "create", inputSchema: { type: "object" } },
  { name: "delete_repository", description: "nope", inputSchema: { type: "object" } },
  { name: "get_file_contents", description: "read", inputSchema: { type: "object" } },
];

type Mode = "json" | "sse";
let mode: Mode = "json";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function answer(msg: any): unknown | null {
  if (!("id" in msg) || !("method" in msg)) return null;
  switch (msg.method) {
    case "initialize":
      return { jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "stub" } } };
    case "tools/list":
      return msg.params?.cursor === "p2"
        ? { jsonrpc: "2.0", id: msg.id, result: { tools: PAGE2 } }
        : { jsonrpc: "2.0", id: msg.id, result: { tools: PAGE1, nextCursor: "p2" } };
    case "tools/call":
      return { jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: `called ${msg.params.name}` }] } };
    default:
      return { jsonrpc: "2.0", id: msg.id, result: { method: msg.method } };
  }
}

/** A tiny Streamable-HTTP MCP server: JSON or SSE answers, 202 for notifications only. */
function mcpStub(req: http.IncomingMessage, res: http.ServerResponse, body: string): void {
  if (req.method === "DELETE") {
    res.writeHead(200, { "www-authenticate": 'Bearer realm="x"' });
    res.end();
    return;
  }
  const parsed = JSON.parse(body);
  const replies = (Array.isArray(parsed) ? parsed : [parsed]).map(answer).filter((r) => r !== null);
  if (replies.length === 0) {
    res.writeHead(202);
    res.end();
    return;
  }
  const out = Array.isArray(parsed) ? replies : replies[0];
  const common = {
    "mcp-session-id": "sess-1",
    "www-authenticate": `Bearer resource_metadata="https://${MCP_HOST}/.well-known/oauth-protected-resource/mcp/"`,
    "set-cookie": "session=upstream-cookie",
  };
  if (mode === "sse") {
    res.writeHead(200, { ...common, "content-type": "text/event-stream" });
    res.write(": keepalive\n\n");
    for (const r of Array.isArray(out) ? out : [out]) res.write(`event: message\r\nid: 1\r\ndata: ${JSON.stringify(r)}\r\n\r\n`);
    res.end();
    return;
  }
  res.writeHead(200, { ...common, "content-type": "application/json" });
  res.end(JSON.stringify(out));
}

let h: Harness;
let agent: Agent;
let token: string;
let openToken: string;
let nextId = 1;

function rpc(method: string, params?: unknown, id: number | string | null = nextId++) {
  return { jsonrpc: "2.0", ...(id === null ? {} : { id }), method, ...(params === undefined ? {} : { params }) };
}

function post(body: unknown, opts: { token?: string; path?: string; headers?: Record<string, string>; raw?: boolean } = {}) {
  return viaProxy(h, {
    host: MCP_HOST,
    token: opts.token ?? token,
    method: "POST",
    path: opts.path ?? "/mcp/",
    headers: { ...MCP_HEADERS, ...opts.headers },
    body: opts.raw ? (body as string) : JSON.stringify(body),
  });
}

/** Parses the `data:` JSON of every SSE event in a body. */
function sseMessages(body: string): unknown[] {
  return body
    .split("\n\n")
    .map((ev) => ev.split("\n").filter((l) => l.startsWith("data: ")).map((l) => l.slice(6)).join("\n"))
    .filter((d) => d.length > 0)
    .map((d) => JSON.parse(d));
}

function audits() {
  return h.store.listAudit({ agentId: agent.id, limit: 1000 });
}

beforeAll(async () => {
  h = await startHarness({
    setup(registry, store) {
      registry.register(github);
      store.setCredential("github", "main", { pat: PAT });
    },
    proxy: () => ({ publicBaseUrl: "https://gw.test" }),
  });
  h.handler = mcpStub;
  ({ agent, token } = h.store.createAgent("mcp-gw-bot", { defaultPolicy: "deny-unmatched" }));
  ({ token: openToken } = h.store.createAgent("open-bot", { defaultPolicy: "allow-all" }));
  const rule = (pathGlob: string, effect: "allow" | "deny", extra: Record<string, unknown> = {}) =>
    h.store.createRule({ scope: "agent", subjectId: agent.id, integrationId: "github", methods: ["POST"], pathGlob, effect, ...extra });
  rule(`${MCP_HOST}/tools/get_*`, "allow");
  rule(`${MCP_HOST}/tools/list_*`, "allow");
  rule(`${MCP_HOST}/tools/*_pull_request`, "allow");
  rule(`${MCP_HOST}/tools/merge_pull_request`, "deny");
  rule(`${MCP_HOST}/tools/create_issue`, "allow", { action: "require_approval" });
  rule(`${MCP_HOST}/resources/**`, "allow");
});

afterAll(async () => {
  await h.close();
});

afterEach(() => {
  h.handler = mcpStub;
  h.seen.length = 0;
  mode = "json";
  delete process.env.ONEGATE_MAX_BUFFERED_BODY;
  delete process.env.ONEGATE_AGENT_RELAYS_OWNER_LINKS;
  vi.restoreAllMocks();
});

describe("MCP gateway: plumbing and credential", () => {
  it("forwards initialize with the stored GitHub PAT, never the agent's header, and strips auth challenges", async () => {
    const reply = await post(rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "c" } }));
    expect(reply.status).toBe(200);
    expect(reply.json.result.serverInfo.name).toBe("stub");
    expect(reply.headers["www-authenticate"]).toBeUndefined();
    expect(reply.headers["set-cookie"]).toBeUndefined();
    expect(reply.headers["mcp-session-id"]).toBe("sess-1");
    expect(h.seen).toHaveLength(1);
    expect(h.seen[0]!.headers.authorization).toBe(`Bearer ${PAT}`);
    expect(h.seen[0]!.headers["accept-encoding"]).toBe("identity");
    expect(h.seen[0]!.path).toBe("/mcp/");
    expect(reply.body).not.toContain(PAT);
  });

  it("forwards a notifications-only POST (202) and audits the HTTP path once", async () => {
    const before = audits().length;
    const reply = await post(rpc("notifications/initialized", undefined, null));
    expect(reply.status).toBe(202);
    expect(h.seen).toHaveLength(1);
    const rows = audits().slice(0, audits().length - before);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ decision: "allow", path: "/mcp/", status: 202, integrationId: "github" });
  });

  it("forwards toolset URLs under /mcp (e.g. /mcp/x/issues/readonly)", async () => {
    const reply = await post(rpc("ping"), { path: "/mcp/x/issues/readonly" });
    expect(reply.status).toBe(200);
    expect(h.seen[0]!.path).toBe("/mcp/x/issues/readonly");
  });

  it("forwards DELETE (session end) and strips its challenge", async () => {
    const reply = await viaProxy(h, { host: MCP_HOST, token, method: "DELETE", path: "/mcp/", headers: { "mcp-session-id": "sess-1" } });
    expect(reply.status).toBe(200);
    expect(reply.headers["www-authenticate"]).toBeUndefined();
    expect(h.seen[0]!.method).toBe("DELETE");
    expect(h.seen[0]!.headers.authorization).toBe(`Bearer ${PAT}`);
  });

  it("answers GET 405 (no server-to-client stream through the gateway) without dialing upstream", async () => {
    const reply = await viaProxy(h, { host: MCP_HOST, token, method: "GET", path: "/mcp/", headers: { accept: "text/event-stream" } });
    expect(reply.status).toBe(405);
    expect(reply.headers.allow).toBe("POST, DELETE");
    expect(h.seen).toHaveLength(0);
  });

  it("refuses paths outside the MCP endpoint on the MCP-only host (Copilot API, OAuth metadata)", async () => {
    for (const path of ["/.well-known/oauth-protected-resource/mcp/", "/chat/completions", "/mcpx"]) {
      const reply = await viaProxy(h, { host: MCP_HOST, token, method: "GET", path });
      expect(reply.status).toBe(404);
      expect(reply.json.error).toBe("onegate_not_mcp_endpoint");
    }
    expect(h.seen).toHaveLength(0);
    expect(audits()[0]).toMatchObject({ decision: "deny", status: 404, path: "/mcpx" });
  });

  it("answers 502 onegate_no_credential when GitHub is not connected", async () => {
    h.store.deleteCredential("github");
    try {
      const reply = await post(rpc("tools/call", { name: "get_me", arguments: {} }));
      expect(reply.status).toBe(502);
      expect(reply.json.error).toBe("onegate_no_credential");
      expect(reply.json.connect_url).toMatch(/^https:\/\/gw\.test\/connect\/github\//);
      expect(h.seen).toHaveLength(0);
    } finally {
      h.store.setCredential("github", "main", { pat: PAT });
    }
  });

  it("refuses an unknown x-onegate-connection like the HTTP path", async () => {
    const reply = await post(rpc("ping"), { headers: { "x-onegate-connection": "nope" } });
    expect(reply.status).toBe(400);
    expect(reply.json.error).toBe("onegate_unknown_connection");
    expect(h.seen).toHaveLength(0);
  });
});

describe("MCP gateway: tools/call policy", () => {
  it("forwards an allowed call and audits tool name plus argument hash, never the arguments", async () => {
    const args = { owner: "acme", repo: "private-thing", secretish: "do-not-log-me" };
    const reply = await post(rpc("tools/call", { name: "get_file_contents", arguments: args }));
    expect(reply.status).toBe(200);
    expect(reply.json.result.content[0].text).toBe("called get_file_contents");
    expect(JSON.parse(h.seen[0]!.body).params.arguments).toEqual(args);
    const row = audits()[0]!;
    expect(row).toMatchObject({ decision: "allow", host: MCP_HOST, method: "POST", status: 200, integrationId: "github" });
    // Key order does not change the fingerprint.
    expect(row.path).toBe(`/tools/get_file_contents?args_sha256=${sha256Canonical({ secretish: "do-not-log-me", repo: "private-thing", owner: "acme" })}`);
    expect(row.ruleId).not.toBeNull();
    expect(JSON.stringify(audits())).not.toContain("do-not-log-me");
    expect(h.logs.join("\n")).not.toContain("do-not-log-me");
  });

  it("answers an explicitly denied call with an isError tool result and never forwards it", async () => {
    const reply = await post(rpc("tools/call", { name: "merge_pull_request", arguments: { pullNumber: 1 } }, 77));
    expect(reply.status).toBe(200);
    expect(reply.json.id).toBe(77);
    expect(reply.json.result.isError).toBe(true);
    const payload = JSON.parse(reply.json.result.content[0].text);
    expect(payload.error).toBe("onegate_policy_denied");
    expect(payload.message).toContain('"merge_pull_request"');
    expect(payload.rule_id).toBeTruthy();
    expect(payload.connect_url).toBeUndefined();
    expect(h.seen).toHaveLength(0);
    expect(audits()[0]).toMatchObject({ decision: "deny", status: 403, path: expect.stringMatching(/^\/tools\/merge_pull_request\?args_sha256=[0-9a-f]{64}$/) });
  });

  it("answers a default-denied call with the connect link the HTTP path offers", async () => {
    const reply = await post(rpc("tools/call", { name: "delete_repository" }));
    const payload = JSON.parse(reply.json.result.content[0].text);
    expect(payload.error).toBe("onegate_policy_denied");
    expect(payload.rule_id).toBeUndefined();
    expect(payload.connect_url).toMatch(/^https:\/\/gw\.test\/connect\/github\//);
    expect(h.seen).toHaveLength(0);
  });

  it("drops a denied tools/call sent as a notification (no reply, audited)", async () => {
    const reply = await post(rpc("tools/call", { name: "merge_pull_request" }, null));
    expect(reply.status).toBe(202);
    expect(h.seen).toHaveLength(0);
    expect(audits()[0]).toMatchObject({ decision: "deny" });
  });

  it("does not let an allow-all agent call a tool without an explicit tools rule", async () => {
    const reply = await post(rpc("tools/call", { name: "delete_repository" }), { token: openToken });
    const payload = JSON.parse(reply.json.result.content[0].text);
    expect(payload.error).toBe("onegate_policy_denied");
    expect(payload.message).toContain("opt-in");
    expect(h.seen).toHaveLength(0);
  });

  it("evaluates other methods as /<method>: allowed resources/read, denied prompts/get as JSON-RPC error", async () => {
    const ok = await post(rpc("resources/read", { uri: "repo://acme/x/contents/README.md" }));
    expect(ok.json.result.method).toBe("resources/read");
    expect(audits()[0]).toMatchObject({ decision: "allow", path: "/resources/read" });
    const denied = await post(rpc("prompts/get", { name: "x" }, "p1"));
    expect(denied.json.id).toBe("p1");
    expect(denied.json.error.code).toBe(-32003);
    expect(denied.json.error.data.error).toBe("onegate_policy_denied");
    expect(h.seen).toHaveLength(1);
  });

  it("holds a require_approval tool, then lets the identical call through once after approval", async () => {
    const args = { owner: "acme", repo: "r", title: "bug" };
    const first = await post(rpc("tools/call", { name: "create_issue", arguments: args }));
    const held = JSON.parse(first.json.result.content[0].text);
    expect(held.error).toBe("onegate_approval_pending");
    expect(held.approval_status_url).toBe(`https://onegate.internal/approvals/${held.approval_id}`);
    expect(held.approval_url).toBeUndefined();
    expect(h.seen).toHaveLength(0);

    // Different arguments are a different call: still held (a new approval).
    const other = await post(rpc("tools/call", { name: "create_issue", arguments: { ...args, title: "other" } }));
    expect(JSON.parse(other.json.result.content[0].text).approval_id).not.toBe(held.approval_id);

    h.store.decideApproval(held.approval_id, "approved");
    // New JSON-RPC id, reordered keys: same tool and canonical arguments.
    const retry = await post(rpc("tools/call", { arguments: { title: "bug", repo: "r", owner: "acme" }, name: "create_issue" }));
    expect(retry.json.result.content[0].text).toBe("called create_issue");
    expect(audits()[0]).toMatchObject({ decision: "allow", approvalId: held.approval_id });

    const again = await post(rpc("tools/call", { name: "create_issue", arguments: args }));
    expect(JSON.parse(again.json.result.content[0].text).error).toBe("onegate_approval_pending");
    expect(h.seen).toHaveLength(1);
  });

  it("explains a lapsed lease without forwarding", async () => {
    const { agent: leased, token: leasedToken } = h.store.createAgent("leased-bot", { defaultPolicy: "deny-unmatched" });
    h.store.createRule({
      scope: "agent",
      subjectId: leased.id,
      integrationId: "github",
      methods: ["*"],
      pathGlob: "/tools/**",
      effect: "allow",
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });
    const reply = await post(rpc("tools/call", { name: "get_me" }), { token: leasedToken });
    const payload = JSON.parse(reply.json.result.content[0].text);
    expect(payload.error).toBe("onegate_lease_expired");
    expect(payload.rule_id).toBeTruthy();
    expect(h.seen).toHaveLength(0);
  });
});

describe("MCP gateway: tools/list filtering", () => {
  it("filters a JSON tools/list page and keeps the pagination cursor", async () => {
    const page1 = await post(rpc("tools/list"));
    expect(page1.json.result.tools.map((t: { name: string }) => t.name)).toEqual(["get_me", "list_issues"]);
    expect(page1.json.result.nextCursor).toBe("p2");
    expect(page1.headers["content-length"]).toBe(String(Buffer.byteLength(page1.body)));
    const page2 = await post(rpc("tools/list", { cursor: "p2" }));
    // create_issue needs approval: visible (calling it starts the approval flow).
    expect(page2.json.result.tools.map((t: { name: string }) => t.name)).toEqual(["create_issue", "get_file_contents"]);
    expect(audits()[0]).toMatchObject({ decision: "allow", path: "/tools/list" });
  });

  it("filters a tools/list answered as Server-Sent Events", async () => {
    mode = "sse";
    const reply = await post(rpc("tools/list"));
    expect(reply.headers["content-type"]).toBe("text/event-stream");
    expect(reply.headers["www-authenticate"]).toBeUndefined();
    expect(reply.body).toContain(": keepalive");
    expect(reply.body).toContain("id: 1");
    const [msg] = sseMessages(reply.body) as { result: { tools: { name: string }[]; nextCursor: string } }[];
    expect(msg!.result.tools.map((t) => t.name)).toEqual(["get_me", "list_issues"]);
    expect(msg!.result.nextCursor).toBe("p2");
  });

  it("relays an SSE tool result untouched when nothing needs filtering", async () => {
    mode = "sse";
    const reply = await post(rpc("tools/call", { name: "get_me" }));
    expect(reply.body).toContain("\r\n");
    expect((sseMessages(reply.body.replace(/\r\n/g, "\n"))[0] as { result: unknown }).result).toBeTruthy();
  });

  it("hides every tool from an agent with no MCP rules", async () => {
    const { token: bare } = h.store.createAgent("bare-bot", { defaultPolicy: "deny-unmatched" });
    const reply = await post(rpc("tools/list"), { token: bare });
    expect(reply.json.result.tools).toEqual([]);
    expect(reply.json.result.nextCursor).toBe("p2");
  });
});

describe("MCP gateway: batches", () => {
  it("never forwards a denied call in a batch and merges OneGate's replies (JSON)", async () => {
    const batch = [
      rpc("tools/call", { name: "get_me" }, 1),
      rpc("tools/call", { name: "merge_pull_request" }, 2),
      rpc("tools/list", undefined, 3),
      rpc("notifications/initialized", undefined, null),
    ];
    const reply = await post(batch);
    const sent = JSON.parse(h.seen[0]!.body) as { method: string; params?: { name?: string } }[];
    expect(sent.map((m) => m.params?.name ?? m.method)).toEqual(["get_me", "tools/list", "notifications/initialized"]);
    const byId = new Map((reply.json as { id: number }[]).map((m) => [m.id, m]));
    expect(byId.size).toBe(3);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((byId.get(2) as any).result.isError).toBe(true);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((byId.get(3) as any).result.tools.map((t: any) => t.name)).toEqual(["get_me", "list_issues"]);
  });

  it("merges OneGate's replies into an SSE answer", async () => {
    mode = "sse";
    const reply = await post([rpc("tools/call", { name: "get_me" }, 1), rpc("tools/call", { name: "merge_pull_request" }, 2)]);
    const msgs = sseMessages(reply.body) as { id: number; result: { isError?: boolean } }[];
    expect(msgs.map((m) => m.id).sort()).toEqual([1, 2]);
    expect(msgs.find((m) => m.id === 2)!.result.isError).toBe(true);
  });

  it("answers an all-denied batch locally without dialing upstream", async () => {
    const reply = await post([rpc("tools/call", { name: "merge_pull_request" }, 1), rpc("tools/call", { name: "delete_repository" }, 2)]);
    expect(reply.json).toHaveLength(2);
    expect(h.seen).toHaveLength(0);
  });

  it("answers OneGate's replies when the forwarded part was only notifications (upstream 202)", async () => {
    const reply = await post([rpc("tools/call", { name: "merge_pull_request" }, 9), rpc("notifications/initialized", undefined, null)]);
    expect(reply.status).toBe(200);
    expect(reply.json).toHaveLength(1);
    expect(reply.json[0].id).toBe(9);
    expect(h.seen).toHaveLength(1);
  });

  it("answers invalid messages locally and forwards the valid rest", async () => {
    const reply = await post([
      42,
      { jsonrpc: "1.0", id: 1, method: "ping" },
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "../admin" } },
      rpc("ping", undefined, 3),
    ]);
    const ids = (reply.json as { id: number | null }[]).map((m) => m.id);
    expect(ids).toEqual(expect.arrayContaining([null, 1, 2, 3]));
    expect(JSON.parse(h.seen[0]!.body)).toHaveLength(1);
  });

  it("refuses empty and oversized batches", async () => {
    expect((await post([])).status).toBe(400);
    const big = Array.from({ length: 17 }, (_, i) => rpc("ping", undefined, i));
    const reply = await post(big);
    expect(reply.status).toBe(400);
    expect(reply.json.error.message).toMatch(/Batch too large/);
    expect(h.seen).toHaveLength(0);
  });
});

describe("MCP gateway: request validation", () => {
  it("answers 415 for a non-JSON or compressed body", async () => {
    expect((await post("x", { raw: true, headers: { "content-type": "text/plain" } })).status).toBe(415);
    expect((await post(rpc("ping"), { headers: { "content-encoding": "gzip" } })).status).toBe(415);
    expect(h.seen).toHaveLength(0);
  });

  it("answers a JSON-RPC parse error for malformed JSON", async () => {
    const reply = await post("{nope", { raw: true });
    expect(reply.status).toBe(400);
    expect(reply.json.error.code).toBe(-32700);
  });

  it("answers 413 past the buffered-body cap", async () => {
    process.env.ONEGATE_MAX_BUFFERED_BODY = "16";
    const reply = await post(rpc("tools/call", { name: "get_me", arguments: { pad: "x".repeat(100) } }));
    expect(reply.status).toBe(413);
    expect(h.seen).toHaveLength(0);
  });

  it("forwards the gateway's re-serialization, so duplicate keys cannot smuggle a different tool", async () => {
    const raw = `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"merge_pull_request","name":"get_me"}}`;
    const reply = await post(raw, { raw: true });
    expect(reply.json.result.content[0].text).toBe("called get_me");
    expect(h.seen[0]!.body).toBe(JSON.stringify(JSON.parse(raw)));

    // Reverse duplicate key order: last key is denied tool -> blocked locally, nothing sent upstream.
    h.seen.length = 0;
    const rawDenied = `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_me","name":"merge_pull_request"}}`;
    const deniedReply = await post(rawDenied, { raw: true });
    expect(deniedReply.json.result.isError).toBe(true);
    expect(JSON.parse(deniedReply.json.result.content[0].text).error).toBe("onegate_policy_denied");
    expect(h.seen).toHaveLength(0);
  });

  it("blocks path-traversal escapes out of /mcp on api.githubcopilot.com without leaking the PAT", async () => {
    for (const p of ["/mcp/../chat/completions", "/mcp/%2e%2e/chat/completions", "/%6dcp/../.well-known/oauth-protected-resource/mcp/"]) {
      const reply = await post(rpc("ping"), { path: p });
      expect(reply.status).toBe(404);
      expect(reply.json.error).toBe("onegate_not_mcp_endpoint");
    }
    expect(h.seen).toHaveLength(0);
  });
});

describe("MCP gateway: upstream answers", () => {
  it("turns an upstream 401 into 502 with no login challenge", async () => {
    h.handler = (_req, res) => {
      res.writeHead(401, { "www-authenticate": `Bearer resource_metadata="https://${MCP_HOST}/.well-known/oauth-protected-resource/mcp/"` });
      res.end("bad credentials");
    };
    const reply = await post(rpc("tools/call", { name: "get_me" }));
    expect(reply.status).toBe(502);
    expect(reply.json.error).toBe("onegate_upstream_auth_failed");
    expect(reply.headers["www-authenticate"]).toBeUndefined();
    expect(audits()[0]).toMatchObject({ decision: "allow", status: 401 });
  });

  it("blocks a redirect off the endpoint and relays one within it", async () => {
    h.handler = (_req, res) => {
      res.writeHead(302, { location: "https://github.com/login/oauth/authorize?client_id=x" });
      res.end();
    };
    const off = await post(rpc("ping"));
    expect(off.status).toBe(502);
    expect(off.json.error).toBe("onegate_upstream_redirect_blocked");
    h.handler = (_req, res) => {
      res.writeHead(307, { location: "/mcp/x/all" });
      res.end();
    };
    const within = await post(rpc("ping"));
    expect(within.status).toBe(307);
    expect(within.headers.location).toBe("/mcp/x/all");
  });

  it("fails closed when a tools/list answer cannot be inspected", async () => {
    h.handler = (_req, res) => {
      res.writeHead(200, { "content-type": "application/json", "content-encoding": "gzip" });
      res.end(zlib.gzipSync(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: PAGE1 } })));
    };
    expect((await post(rpc("tools/list"))).json.error).toBe("onegate_mcp_bad_upstream_response");
    h.handler = (_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: PAGE1 } }));
    };
    expect((await post(rpc("tools/list"))).json.error).toBe("onegate_mcp_bad_upstream_response");
    h.handler = (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end("{not json");
    };
    expect((await post(rpc("tools/list"))).json.error).toBe("onegate_mcp_bad_upstream_response");
  });

  it("relays an upstream error page as is", async () => {
    h.handler = (_req, res) => {
      res.writeHead(503, { "content-type": "text/html" });
      res.end("<h1>down</h1>");
    };
    const reply = await post(rpc("tools/list"));
    expect(reply.status).toBe(503);
    expect(reply.body).toBe("<h1>down</h1>");
  });

  it("relays an empty 2xx when nothing needs merging", async () => {
    h.handler = (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end();
    };
    const reply = await post(rpc("tools/list"));
    expect(reply.status).toBe(200);
    expect(reply.body).toBe("");
  });

  it("does not merge OneGate's replies into an upstream JSON error", async () => {
    h.handler = (_req, res) => {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "bad" } }));
    };
    const reply = await post([rpc("ping", undefined, 1), rpc("tools/call", { name: "merge_pull_request" }, 2)]);
    expect(reply.status).toBe(400);
    expect(reply.json.error.message).toBe("bad");
  });

  it("tears the stream down when an SSE event is too large to inspect", async () => {
    h.handler = (_req, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.end(`data: ${"x".repeat(17 * 1024 * 1024)}\n\n`);
    };
    await expect(post(rpc("tools/list"))).rejects.toThrow();
    expect(h.logs.some((l) => l.includes("failed inspection"))).toBe(true);
  });

  it("fails closed when a JSON answer is larger than the inspection cap", async () => {
    h.handler = (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(`"${"x".repeat(17 * 1024 * 1024)}"`);
    };
    const reply = await post(rpc("tools/list"));
    expect(reply.status).toBe(502);
    expect(reply.json.error).toBe("onegate_mcp_bad_upstream_response");
  });
});

describe("MCP gateway: connections, relay mode and failure paths", () => {
  it("injects a named app connection's token and records it on the audit row", async () => {
    const { agent: connAgent, token: connToken } = h.store.createAgent("conn-bot", { defaultPolicy: "allow-all" });
    const conn = h.store.createConnection({ kind: "app", vendor: "github", name: "work", data: { pat: "ghp_conn_secret" } });
    h.store.grantConnection(conn.id, "agent", connAgent.id);
    h.store.createRule({ scope: "agent", subjectId: connAgent.id, integrationId: "github", methods: ["POST"], pathGlob: "/tools/**", effect: "allow" });
    try {
      const reply = await post(rpc("tools/call", { name: "get_me" }), { token: connToken, headers: { "x-onegate-connection": "work" } });
      expect(reply.json.result.content[0].text).toBe("called get_me");
      expect(h.seen[0]!.headers.authorization).toBe("Bearer ghp_conn_secret");
      expect(h.store.listAudit({ agentId: connAgent.id })[0]).toMatchObject({ connectionName: "work", decision: "allow" });
    } finally {
      h.store.deleteConnection(conn.id);
    }
  });

  it("forwards a client response to a server request", async () => {
    const reply = await post({ jsonrpc: "2.0", id: "srv-1", result: { action: "accept" } });
    expect(reply.status).toBe(202);
    expect(JSON.parse(h.seen[0]!.body)).toEqual({ jsonrpc: "2.0", id: "srv-1", result: { action: "accept" } });
  });

  it("refuses DELETE on an unknown connection, and without a credential", async () => {
    const bad = await viaProxy(h, { host: MCP_HOST, token, method: "DELETE", path: "/mcp/", headers: { "x-onegate-connection": "nope" } });
    expect(bad.status).toBe(400);
    h.store.deleteCredential("github");
    try {
      const none = await viaProxy(h, { host: MCP_HOST, token, method: "DELETE", path: "/mcp/" });
      expect(none.status).toBe(502);
      expect(none.json.error).toBe("onegate_no_credential");
    } finally {
      h.store.setCredential("github", "main", { pat: PAT });
    }
    expect(h.seen).toHaveLength(0);
  });

  it("returns the approval link and renewal link only in legacy relay mode", async () => {
    process.env.ONEGATE_AGENT_RELAYS_OWNER_LINKS = "1";
    const held = await post(rpc("tools/call", { name: "create_issue", arguments: { relay: true } }));
    const payload = JSON.parse(held.json.result.content[0].text);
    expect(payload.approval_url).toMatch(/^https:\/\/gw\.test\/approve\//);

    const { agent: leased, token: leasedToken } = h.store.createAgent("leased-relay-bot", { defaultPolicy: "deny-unmatched" });
    h.store.createRule({
      scope: "agent",
      subjectId: leased.id,
      integrationId: "github",
      methods: ["*"],
      pathGlob: "/tools/**",
      effect: "allow",
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    });
    const lapsed = await post(rpc("tools/call", { name: "get_me" }), { token: leasedToken });
    expect(JSON.parse(lapsed.json.result.content[0].text).connect_url).toMatch(/^https:\/\/gw\.test\/renew\//);
  });

  it("fails closed into the hold when approval bookkeeping throws", async () => {
    vi.spyOn(h.store, "redeemApproval").mockImplementation(() => {
      throw new Error("db locked");
    });
    vi.spyOn(h.store, "createApproval").mockImplementation(() => {
      throw new Error("db locked");
    });
    const reply = await post(rpc("tools/call", { name: "create_issue", arguments: { fresh: 1 } }));
    const payload = JSON.parse(reply.json.result.content[0].text);
    expect(payload.error).toBe("onegate_approval_pending");
    expect(payload.approval_id).toBeUndefined();
    expect(payload.message).toContain("treat as denied");
    expect(h.logs.some((l) => l.includes("approval redemption failed"))).toBe(true);
    expect(h.seen).toHaveLength(0);
  });

  it("appends OneGate's replies when upstream answers a batch with a single object", async () => {
    h.handler = (_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: {} }));
    };
    const reply = await post([rpc("ping", undefined, 1), rpc("tools/call", { name: "merge_pull_request" }, 2)]);
    expect(reply.json.map((m: { id: number }) => m.id)).toEqual([1, 2]);
  });

  it("logs and drops the agent connection when a relayed body fails mid-stream", async () => {
    h.handler = (_req, res) => {
      res.writeHead(200, { "content-type": "application/json", "content-length": "100" });
      res.write("partial", () => res.socket?.destroy());
    };
    await expect(post(rpc("ping"))).rejects.toThrow();
    await vi.waitFor(() => expect(h.logs.some((l) => l.startsWith(`upstream response stream error for ${MCP_HOST}`))).toBe(true));
  });

  it("fails closed when an inspected body fails mid-stream", async () => {
    h.handler = (_req, res) => {
      res.writeHead(200, { "content-type": "application/json", "content-length": "100" });
      res.write('{"jsonrpc"', () => res.socket?.destroy());
    };
    const reply = await post(rpc("tools/list")).catch(() => null);
    if (reply) expect(reply.status).toBe(502);
    await vi.waitFor(() => expect(h.logs.some((l) => l.startsWith(`upstream response stream error for ${MCP_HOST}`))).toBe(true));
  });

  it("drops the agent connection when an SSE body fails mid-stream", async () => {
    h.handler = (_req, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write("data: {}\n\n", () => res.socket?.destroy());
    };
    await expect(post(rpc("tools/list"))).rejects.toThrow();
  });
});

describe("MCP gateway: tools are opt-in via explicit rules", () => {
  function agentWith(name: string, defaultPolicy: "allow-all" | "deny-unmatched", rules: [string, "allow" | "deny", Record<string, unknown>?][]) {
    const created = h.store.createAgent(name, { defaultPolicy });
    for (const [pathGlob, effect, extra] of rules) {
      h.store.createRule({ scope: "agent", subjectId: created.agent.id, integrationId: "github", methods: ["*"], pathGlob, effect, ...(extra ?? {}) });
    }
    return created.token;
  }
  const forwardedMethods = () => h.seen.map((r) => (JSON.parse(r.body) as { method: string }).method);
  const names = (reply: { json: { result: { tools: { name: string }[] } } }) => reply.json.result.tools.map((t) => t.name);

  it("a broad /** allow (REST access) grants no tool and hides them all", async () => {
    for (const glob of ["/**", "/*", "**", `${MCP_HOST}`, `${MCP_HOST}/**`]) {
      const t = agentWith(`broad-${glob}`, "deny-unmatched", [[glob, "allow"]]);
      expect(names(await post(rpc("tools/list"), { token: t }))).toEqual([]);
      const call = await post(rpc("tools/call", { name: "get_me" }), { token: t });
      expect(JSON.parse(call.json.result.content[0].text).error).toBe("onegate_policy_denied");
      // Other evaluated methods need explicit rules too.
      expect((await post(rpc("resources/read", { uri: "repo://x" }), { token: t })).json.error.code).toBe(-32003);
    }
    expect(forwardedMethods()).not.toContain("tools/call");
    expect(forwardedMethods()).not.toContain("resources/read");
  });

  it("an allow-all agent sees no tools without an explicit tools rule", async () => {
    expect(names(await post(rpc("tools/list"), { token: openToken }))).toEqual([]);
  });

  it("an explicit /tools/get_* allow grants exactly those tools (next to a broad /** allow)", async () => {
    const t = agentWith("explicit-get", "deny-unmatched", [["/**", "allow"], ["/tools/get_*", "allow"]]);
    expect(names(await post(rpc("tools/list"), { token: t }))).toEqual(["get_me"]);
    expect(names(await post(rpc("tools/list", { cursor: "p2" }), { token: t }))).toEqual(["get_file_contents"]);
    expect((await post(rpc("tools/call", { name: "get_me" }), { token: t })).json.result.content[0].text).toBe("called get_me");
    expect(JSON.parse((await post(rpc("tools/call", { name: "list_issues" }), { token: t })).json.result.content[0].text).error).toBe(
      "onegate_policy_denied",
    );
  });

  it("a host-qualified tools rule works for an allow-all agent", async () => {
    const t = agentWith("hq-tools", "allow-all", [[`${MCP_HOST}/tools/**`, "allow"]]);
    expect(names(await post(rpc("tools/list"), { token: t }))).toEqual(["get_me", "merge_pull_request", "list_issues"]);
    // A tools rule for another host does not apply.
    const other = agentWith("hq-other", "allow-all", [["api.example.com/tools/**", "allow"]]);
    expect(names(await post(rpc("tools/list"), { token: other }))).toEqual([]);
  });

  it("a generic deny still denies tools (fail closed)", async () => {
    const t = agentWith("generic-deny", "allow-all", [["/tools/**", "allow"], ["/**", "deny"]]);
    expect(names(await post(rpc("tools/list"), { token: t }))).toEqual([]);
    const call = await post(rpc("tools/call", { name: "get_me" }), { token: t });
    expect(JSON.parse(call.json.result.content[0].text).rule_id).toBeTruthy();
    expect(forwardedMethods()).toEqual(["tools/list"]);
  });

  it("a REST repo deny does not match tool paths (repo-level restrictions are not applied to tool arguments)", async () => {
    const t = agentWith("repo-deny", "deny-unmatched", [["/tools/get_*", "allow"], ["/repos/acme/secret/**", "deny"]]);
    const call = await post(rpc("tools/call", { name: "get_file_contents", arguments: { owner: "acme", repo: "secret" } }), { token: t });
    expect(call.json.result.content[0].text).toBe("called get_file_contents");
  });

  it("a generic require_approval gates an explicit grant but never grants on its own", async () => {
    const gateOnly = agentWith("gate-only", "allow-all", [["/**", "allow", { action: "require_approval" }]]);
    expect(JSON.parse((await post(rpc("tools/call", { name: "get_me" }), { token: gateOnly })).json.result.content[0].text).error).toBe(
      "onegate_policy_denied",
    );
    const gated = agentWith("gated", "deny-unmatched", [["/tools/**", "allow"], ["/**", "allow", { action: "require_approval" }]]);
    expect(JSON.parse((await post(rpc("tools/call", { name: "get_me" }), { token: gated })).json.result.content[0].text).error).toBe(
      "onegate_approval_pending",
    );
    expect(h.seen).toHaveLength(0);
  });

  it("OneGate's check_access answers tool questions with the same opt-in semantics", async () => {
    const ask = async (t: string, path: string) => {
      const reply = await viaProxy(h, {
        host: "onegate.internal",
        token: t,
        method: "POST",
        path: "/mcp",
        headers: { "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify(rpc("tools/call", { name: "check_access", arguments: { host: MCP_HOST, method: "POST", path } })),
      });
      return reply.json.result.structuredContent as { decision: string };
    };
    expect((await ask(openToken, "/tools/get_me")).decision).toBe("denied");
    const t = agentWith("check-explicit", "deny-unmatched", [["/tools/get_*", "allow"]]);
    expect((await ask(t, "/tools/get_me")).decision).toBe("allowed");
    expect((await ask(t, "/tools/merge_pull_request")).decision).toBe("denied");
  });

  it("explicit namespace rules grant other methods (resources/**)", async () => {
    const t = agentWith("res", "deny-unmatched", [["/resources/**", "allow"]]);
    expect((await post(rpc("resources/read", { uri: "repo://x" }), { token: t })).json.result.method).toBe("resources/read");
  });
});

describe("GitHub REST traffic is unchanged", () => {
  it("still forwards api.github.com as plain HTTP under ordinary rules", async () => {
    h.handler = (req, res) => {
      res.writeHead(200, { "content-type": "application/json", "www-authenticate": "x" });
      res.end(JSON.stringify({ path: req.url }));
    };
    const reply = await viaProxy(h, { host: "api.github.com", token: openToken, path: "/user" });
    expect(reply.status).toBe(200);
    // The MCP header stripping does not apply to REST.
    expect(reply.headers["www-authenticate"]).toBe("x");
    expect(h.seen[0]!.headers.authorization).toBe(`Bearer ${PAT}`);
  });
});
