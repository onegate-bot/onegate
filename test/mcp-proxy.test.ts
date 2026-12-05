/**
 * The MCP endpoint end to end, over a real GatewayProxy:
 *
 *   client --CONNECT onegate.internal:443--> GatewayProxy --POST /mcp (served locally)
 *   client --POST http://gateway:<proxy port>/mcp, Authorization: Bearer og_...
 *
 * The direct entry point is opt-in (ONEGATE_MCP_DIRECT); this suite enables
 * it, and the last block checks a default proxy answers it 501 like main.
 *
 * Covers both entry points, agent authentication, the self-mint limits shared
 * with POST /connect-links, agent scoping of approvals, and that nothing is
 * ever forwarded upstream.
 */

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import { startHarness, viaProxy, type Harness } from "./proxy-harness.js";
import { SELF_MINT_PER_HOUR } from "../src/proxy/server.js";
import { MCP_MAX_BODY_BYTES } from "../src/mcp.js";
import type { Agent } from "../src/types.js";

const VENDOR = "api.vendor.example";

let h: Harness;
let agent: Agent;
let token: string;
let otherToken: string;
let otherAgent: Agent;

const MCP_HEADERS = { "content-type": "application/json", accept: "application/json, text/event-stream" };

beforeAll(async () => {
  h = await startHarness({
    setup(registry, store) {
      registry.register({
        id: "vendor",
        title: "Vendor",
        hosts: [VENDOR],
        credentialFields: [{ key: "apiKey", label: "API key", secret: true }],
        inject(ctx) {
          ctx.headers.authorization = `Bearer ${ctx.credential.data.apiKey}`;
        },
      });
      store.setCredential("vendor", "main", { apiKey: "real-vendor-key" });
    },
    proxy: () => ({ publicBaseUrl: "https://gw.test", version: "1.2.3", mcpDirect: true }),
  });
  ({ agent, token } = h.store.createAgent("mcp-bot", { defaultPolicy: "deny-unmatched" }));
  ({ agent: otherAgent, token: otherToken } = h.store.createAgent("other-bot"));
  h.store.createRule({
    scope: "agent",
    subjectId: agent.id,
    integrationId: "vendor",
    methods: ["GET"],
    pathGlob: "/**",
    effect: "allow",
  });
  h.store.createRule({
    scope: "agent",
    subjectId: agent.id,
    integrationId: "vendor",
    methods: ["POST"],
    pathGlob: "/issues/**",
    effect: "allow",
    action: "require_approval",
  });
});

afterAll(async () => {
  await h.close();
});

let nextId = 1;
function rpc(method: string, params?: unknown) {
  return JSON.stringify({ jsonrpc: "2.0", id: nextId++, method, ...(params === undefined ? {} : { params }) });
}

/** POST /mcp inside a CONNECT tunnel to onegate.internal. */
function viaTunnel(body: string, opts: { token?: string | null; method?: string; headers?: Record<string, string> } = {}) {
  return viaProxy(h, {
    host: "onegate.internal",
    token: opts.token === undefined ? token : opts.token,
    method: opts.method ?? "POST",
    path: "/mcp",
    body,
    headers: { ...MCP_HEADERS, ...(opts.headers ?? {}) },
  });
}

/** POST /mcp straight to the proxy listener (no CONNECT). */
function direct(
  body: string | Buffer | null,
  opts: { auth?: string; method?: string; path?: string; headers?: Record<string, string> } = {},
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string; json: any }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port: h.proxyPort,
        method: opts.method ?? "POST",
        path: opts.path ?? "/mcp",
        headers: {
          ...MCP_HEADERS,
          ...(opts.auth !== undefined ? { authorization: opts.auth } : {}),
          ...(opts.headers ?? {}),
        },
        agent: false,
      },
      (res) => {
        let raw = "";
        res.on("data", (c) => (raw += c));
        res.on("end", () => {
          let json: unknown = null;
          try {
            json = JSON.parse(raw);
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, body: raw, json });
        });
      },
    );
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

const call = (name: string, args: Record<string, unknown> = {}) => rpc("tools/call", { name, arguments: args });

describe("MCP inside the onegate.internal tunnel", () => {
  it("is refused at CONNECT without a valid token", async () => {
    const r = await viaTunnel(rpc("ping"), { token: "og_wrong" });
    expect(r.connectStatus).toBe(407);
  });

  it("initializes, lists tools and answers a ping", async () => {
    const init = await viaTunnel(
      rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } }),
    );
    expect(init.status).toBe(200);
    expect(init.headers["content-type"]).toContain("application/json");
    expect(init.json.result).toMatchObject({
      protocolVersion: "2025-06-18",
      serverInfo: { name: "onegate", version: "1.2.3" },
    });
    const initialized = await viaTunnel(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }), {
      headers: { "mcp-protocol-version": "2025-06-18" },
    });
    expect(initialized.status).toBe(202);
    expect(initialized.body).toBe("");

    const list = await viaTunnel(rpc("tools/list"), { headers: { "mcp-protocol-version": "2025-06-18" } });
    expect(list.json.result.tools).toHaveLength(4);
  });

  it("answers GET with 405", async () => {
    const r = await viaProxy(h, { host: "onegate.internal", token, method: "GET", path: "/mcp" });
    expect(r.status).toBe(405);
    expect(r.headers.allow).toBe("POST");
  });

  it("discover_integrations matches the discovery endpoint and carries no secrets", async () => {
    const r = await viaTunnel(call("discover_integrations"));
    const discovery = await viaProxy(h, { host: "onegate.internal", token, path: "/" });
    expect(r.json.result.structuredContent).toEqual(discovery.json);
    expect(r.body).not.toContain("real-vendor-key");
  });

  it("check_access agrees with what the proxy then does, without side effects", async () => {
    const before = h.seen.length;
    const allowed = await viaTunnel(call("check_access", { host: VENDOR, method: "GET", path: "/repos" }));
    expect(allowed.json.result.structuredContent).toMatchObject({ decision: "allowed", integrationId: "vendor" });
    const held = await viaTunnel(call("check_access", { host: VENDOR, method: "POST", path: "/issues/1" }));
    expect(held.json.result.structuredContent).toMatchObject({ decision: "needs_approval" });
    const denied = await viaTunnel(call("check_access", { host: VENDOR, method: "DELETE", path: "/repos" }));
    expect(denied.json.result.structuredContent).toMatchObject({ decision: "denied", reason: "default_deny" });
    // Nothing went upstream and no approval was recorded.
    expect(h.seen.length).toBe(before);
    expect(h.store.listApprovals(agent.id)).toHaveLength(0);

    // And the real calls agree.
    expect((await viaProxy(h, { host: VENDOR, token, path: "/repos" })).status).toBe(200);
    expect((await viaProxy(h, { host: VENDOR, token, method: "DELETE", path: "/repos" })).status).toBe(403);
  });

  it("check_approval_status follows a real held call, for its own agent only", async () => {
    const held = await viaProxy(h, { host: VENDOR, token, method: "POST", path: "/issues/7", body: "{}" });
    expect(held.status).toBe(403);
    const approvalId = held.json.approval_id as string;

    const mine = await viaTunnel(call("check_approval_status", { approvalId }));
    expect(mine.json.result.structuredContent).toMatchObject({ id: approvalId, status: "pending", used: false });

    const theirs = await viaTunnel(call("check_approval_status", { approvalId }), { token: otherToken });
    expect(theirs.json.result).toMatchObject({ isError: true, structuredContent: { error: "unknown_approval" } });

    h.store.decideApproval(approvalId, "approved");
    const after = await viaTunnel(call("check_approval_status", { approvalId }));
    expect(after.json.result.structuredContent.status).toBe("approved");
  });

  it("audits each tool call under the agent with the tool name only", async () => {
    await viaTunnel(call("check_access", { host: VENDOR, path: "/private/path-marker" }));
    const rows = h.store.listAudit({ agentId: agent.id }).filter((r) => r.decision === "mcp_tool");
    expect(rows.length).toBeGreaterThan(0);
    expect(rows[0]).toMatchObject({ host: "onegate.internal", path: "/mcp/tools/check_access", agentName: "mcp-bot" });
    expect(JSON.stringify(rows)).not.toContain("path-marker");
  });

  it("rejects an oversized body with 413", async () => {
    const r = await viaTunnel("x".repeat(MCP_MAX_BODY_BYTES + 1));
    expect(r.status).toBe(413);
  });
});

describe("MCP directly on the proxy listener", () => {
  it("requires the agent token: 401 with a JSON-RPC error and an audit row", async () => {
    for (const auth of [undefined, "Bearer og_nope", "Basic " + Buffer.from("agent:og_nope").toString("base64"), "Digest x"]) {
      const r = await direct(rpc("ping"), { auth });
      expect(r.status).toBe(401);
      expect(r.headers["www-authenticate"]).toBe('Bearer realm="onegate"');
      expect(r.json).toMatchObject({ jsonrpc: "2.0", id: null, error: { code: -32001 } });
    }
    const failures = h.store.listAudit({}).filter((row) => row.decision === "auth_failed" && row.path === "/mcp");
    expect(failures.length).toBeGreaterThanOrEqual(4);
  });

  it("serves the same tools with a Bearer or Basic token", async () => {
    const bearer = await direct(call("discover_integrations"), { auth: `Bearer ${token}` });
    expect(bearer.status).toBe(200);
    expect(bearer.json.result.structuredContent.agent.id).toBe(agent.id);

    const basic = await direct(rpc("ping"), { auth: "Basic " + Buffer.from(`agent:${otherToken}`).toString("base64") });
    expect(basic.json).toMatchObject({ result: {} });
  });

  it("supports JSON-RPC batches", async () => {
    const batch = `[${rpc("ping")},${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })},${rpc("tools/list")}]`;
    const r = await direct(batch, { auth: `Bearer ${token}` });
    expect(r.status).toBe(200);
    expect(r.json).toHaveLength(2);
  });

  it("answers malformed JSON and unknown methods with JSON-RPC errors", async () => {
    const bad = await direct("{oops", { auth: `Bearer ${token}` });
    expect(bad.status).toBe(400);
    expect(bad.json.error.code).toBe(-32700);
    const unknown = await direct(rpc("sampling/createMessage"), { auth: `Bearer ${token}` });
    expect(unknown.json.error.code).toBe(-32601);
  });

  it("rejects an oversized body with 413", async () => {
    const r = await direct(Buffer.alloc(MCP_MAX_BODY_BYTES + 1, 0x20), { auth: `Bearer ${token}` });
    expect(r.status).toBe(413);
  });

  it("leaves every other plain request refused (501)", async () => {
    const r = await direct(null, { method: "GET", path: "/" });
    expect(r.status).toBe(501);
    const abs = await direct(null, { method: "GET", path: "http://onegate.internal/mcp" });
    expect(abs.status).toBe(501);
  });
});

describe("request_connect_link", () => {
  it("mints through the self-mint path, scoped to the calling agent", async () => {
    const r = await direct(call("request_connect_link", { integrationId: "vendor", connectionName: "Work" }), {
      auth: `Bearer ${otherToken}`,
    });
    const out = r.json.result.structuredContent;
    expect(r.json.result.isError).toBe(false);
    expect(out.url).toMatch(/^https:\/\/gw\.test\/connect\/vendor\/[0-9a-f]+$/);
    const tokenPart = out.url.split("/").pop();
    const link = h.store.getOnboardingLink(tokenPart);
    expect(link?.agentId).toBe(otherAgent.id);
    expect(link?.mintedBy).toBe("agent");
    expect(h.store.countOutstandingSelfMintedLinks(otherAgent.id)).toBe(1);
  });

  it("refuses an integration with no connect flow and bad ttlDays", async () => {
    const r = await direct(call("request_connect_link", { integrationId: "nope" }), { auth: `Bearer ${token}` });
    expect(r.json.result.structuredContent.error).toBe("integration_not_connectable");
    const ttl = await direct(call("request_connect_link", { integrationId: "vendor", ttlDays: 999 }), {
      auth: `Bearer ${token}`,
    });
    expect(ttl.json.result.structuredContent.error).toBe("invalid_ttl_days");
  });

  it("shares the self-mint cap with POST /connect-links", async () => {
    const { token: t, agent: a } = h.store.createAgent("capped-bot");
    let refused: any = null;
    for (let i = 0; i < SELF_MINT_PER_HOUR + 1 && !refused; i++) {
      // Alternate the two entry points: they draw from one budget.
      if (i % 2 === 0) {
        const r = await viaProxy(h, {
          host: "onegate.internal",
          token: t,
          method: "POST",
          path: "/connect-links",
          body: JSON.stringify({ integrationId: "vendor" }),
          headers: { "content-type": "application/json" },
        });
        if (r.status === 429) refused = r.json;
      } else {
        const r = await direct(call("request_connect_link", { integrationId: "vendor" }), { auth: `Bearer ${t}` });
        if (r.json.result.isError) refused = r.json.result.structuredContent;
      }
    }
    expect(refused).not.toBeNull();
    expect(["too_many_outstanding_links", "rate_limited"]).toContain(refused.error);
    expect(h.store.countOutstandingSelfMintedLinks(a.id)).toBeLessThanOrEqual(5);
  });
});

describe("direct endpoint is off by default", () => {
  let off: Harness;
  beforeAll(async () => {
    off = await startHarness();
  });
  afterAll(async () => {
    await off.close();
  });

  it("answers a plain POST /mcp with the usual 501, no JSON-RPC and no audit row", async () => {
    const { token: t } = off.store.createAgent("off-bot");
    const res = await new Promise<{ status: number; body: string }>((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: off.proxyPort,
          method: "POST",
          path: "/mcp",
          headers: { ...MCP_HEADERS, authorization: `Bearer ${t}` },
          agent: false,
        },
        (r) => {
          let raw = "";
          r.on("data", (c) => (raw += c));
          r.on("end", () => resolve({ status: r.statusCode ?? 0, body: raw }));
        },
      );
      req.on("error", reject);
      req.end(rpc("ping"));
    });
    expect(res.status).toBe(501);
    expect(JSON.parse(res.body)).toEqual({ error: "OneGate only proxies HTTPS (CONNECT)" });
    expect(off.store.listAudit({})).toHaveLength(0);
  });

  it("keeps the in-tunnel endpoint on", async () => {
    const { token: t } = off.store.createAgent("tunnel-bot");
    const r = await viaProxy(off, {
      host: "onegate.internal",
      token: t,
      method: "POST",
      path: "/mcp",
      body: rpc("ping"),
      headers: MCP_HEADERS,
    });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ result: {} });
  });
});
