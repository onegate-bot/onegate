/**
 * End-to-end tests for DeepSeek as a routed LLM vendor, using the real
 * built-in integration. A stub https server answers for api.deepseek.com and
 * its response is driven by the injected Bearer key: "ds-503" is overloaded,
 * anything else returns an OpenAI-shaped chat completion (usage.prompt_tokens/
 * completion_tokens). Vendor-agnostic routing behavior (429 cooldowns, 401
 * benching) is covered in llm-proxy and inactive-connections.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import { initCa } from "../src/ca.js";
import { Store } from "../src/store/db.js";
import { Registry } from "../src/integrations/types.js";
import { deepseek } from "../src/integrations/deepseek.js";
import { GatewayProxy } from "../src/proxy/server.js";
import type { Connection } from "../src/types.js";

const HOST = "api.deepseek.com";
const VENDOR = "deepseek";

const CHAT_REQUEST = JSON.stringify({
  model: "deepseek-chat",
  messages: [{ role: "user", content: "Say hi." }],
});

let dir: string;
let store: Store;
let proxy: GatewayProxy;
let proxyPort: number;
let stub: https.Server;
let caPem: string;
/** Authorization headers the stub saw, in order. */
let seen: string[] = [];
/** x-api-key headers the stub saw, in order (undefined when absent). */
let seenApiKeys: (string | undefined)[] = [];
let seenBodies: string[] = [];

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "onegate-deepseek-"));
  const ca = initCa(dir);
  caPem = ca.rootPem;
  store = new Store(":memory:");

  stub = https.createServer(
    {
      SNICallback: (servername, cb) => {
        const leaf = ca.leafFor(servername);
        cb(null, tls.createSecureContext({ key: leaf.key, cert: leaf.cert }));
      },
    },
    (req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const auth = String(req.headers.authorization ?? "");
        seen.push(auth);
        seenApiKeys.push(req.headers["x-api-key"] as string | undefined);
        seenBodies.push(body);
        const fail = (status: number, type: string) => {
          res.writeHead(status, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: { type } }));
        };
        if (auth === "Bearer ds-503") return fail(503, "server_overloaded");
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            model: "deepseek-chat",
            choices: [{ index: 0, message: { role: "assistant", content: "hi" }, finish_reason: "stop" }],
            usage: { prompt_tokens: 11, completion_tokens: 3, total_tokens: 14 },
            auth,
          }),
        );
      });
    },
  );
  await new Promise<void>((r) => stub.listen(0, "127.0.0.1", r));
  const stubPort = (stub.address() as { port: number }).port;

  const registry = new Registry();
  registry.register(deepseek);

  proxy = new GatewayProxy({
    ca,
    store,
    registry,
    upstreamTls: { ca: caPem },
    upstreamLookup: () => ({ host: "127.0.0.1", port: stubPort }),
  });
  proxyPort = await proxy.listen(0, "127.0.0.1");
});

afterAll(async () => {
  await proxy.close();
  stub.closeAllConnections();
  stub.close();
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
  seen = [];
  seenApiKeys = [];
  seenBodies = [];
});

/** An agent allowed to POST chat completions (both wire formats) and list models. */
function newAgent(name: string): { id: string; token: string } {
  const { agent, token } = store.createAgent(name, { defaultPolicy: "deny-unmatched" });
  for (const pathGlob of ["/chat/completions", "/anthropic/v1/messages", "/models"]) {
    store.createRule({
      scope: "agent",
      subjectId: agent.id,
      integrationId: VENDOR,
      methods: pathGlob === "/models" ? ["GET"] : ["POST"],
      pathGlob,
      effect: "allow",
    });
  }
  return { id: agent.id, token };
}

function conn(name: string, apiKey: string): Connection {
  return store.createConnection({ kind: "llm", vendor: VENDOR, name, data: { apiKey } });
}

function viaProxy(
  token: string,
  opts: { method?: string; path?: string; body?: string; headers?: Record<string, string> } = {},
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const connectReq = http.request({
      host: "127.0.0.1",
      port: proxyPort,
      method: "CONNECT",
      path: `${HOST}:443`,
      headers: {
        "proxy-authorization": "Basic " + Buffer.from(`agent:${token}`).toString("base64"),
      },
      agent: false,
    });
    connectReq.on("connect", (connectRes, socket) => {
      if (connectRes.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`CONNECT ${connectRes.statusCode}`));
        return;
      }
      const tlsSocket = tls.connect({ socket, servername: HOST, ca: caPem }, () => {
        const body = opts.method === "GET" ? undefined : (opts.body ?? CHAT_REQUEST);
        const req = https.request(
          {
            createConnection: () => tlsSocket,
            host: HOST,
            method: opts.method ?? "POST",
            path: opts.path ?? "/chat/completions",
            // The agent only ever holds a placeholder key; the gateway swaps in
            // the real one.
            headers: { "content-type": "application/json", authorization: "Bearer placeholder", ...opts.headers },
          },
          (res) => {
            let text = "";
            res.on("data", (c) => (text += c));
            res.on("end", () => {
              resolve({ status: res.statusCode ?? 0, body: text });
              tlsSocket.end();
            });
          },
        );
        req.on("error", reject);
        if (body) req.write(body);
        req.end();
      });
      tlsSocket.on("error", reject);
    });
    connectReq.on("error", reject);
    connectReq.end();
  });
}

describe("deepseek app credential path", () => {
  it("replaces the agent's placeholder with the real Bearer key", async () => {
    store.setCredential(VENDOR, "app key", { apiKey: "ds-app-key" });
    try {
      const agent = newAgent("ds-legacy");
      const r = await viaProxy(agent.token);
      expect(r.status).toBe(200);
      expect(seen).toEqual(["Bearer ds-app-key"]);
      expect(seenApiKeys).toEqual([undefined]);
      expect(JSON.parse(r.body).choices[0].message.content).toBe("hi");
    } finally {
      store.deleteCredential(VENDOR);
    }
  });

  it("returns 502 onegate_no_credential and never contacts DeepSeek when nothing is stored", async () => {
    const agent = newAgent("ds-nocred");
    const r = await viaProxy(agent.token);
    expect(r.status).toBe(502);
    expect(r.body).toContain("onegate_no_credential");
    expect(seen).toEqual([]);
  });

  it("denies a path the agent has no rule for", async () => {
    store.setCredential(VENDOR, "app key", { apiKey: "ds-app-key" });
    try {
      const agent = newAgent("ds-denied");
      const r = await viaProxy(agent.token, { path: "/user/balance", method: "GET" });
      expect(r.status).toBe(403);
      expect(seen).toEqual([]);
    } finally {
      store.deleteCredential(VENDOR);
    }
  });
});

describe("deepseek strategy-routed requests", () => {
  it("injects the selected connection's key and records OpenAI-shaped token usage", async () => {
    const agent = newAgent("ds-routed");
    const primary = conn("ds-primary", "ds-key-a");
    const backup = conn("ds-backup", "ds-key-b");
    store.setAgentLlmConfig(agent.id, {
      enabled: true,
      strategy: "fallback",
      connectionIds: [primary.id, backup.id],
    });

    const r = await viaProxy(agent.token);
    expect(r.status).toBe(200);
    expect(seen).toEqual(["Bearer ds-key-a"]);
    expect(seenBodies).toEqual([CHAT_REQUEST]);

    const row = store.listLlmUsage({ connectionId: primary.id })[0];
    expect(row.vendor).toBe(VENDOR);
    expect(row.errors).toBe(0);
    expect(row.inputTokens).toBe(11);
    expect(row.outputTokens).toBe(3);

    const entry = store.listAudit({ agentId: agent.id, limit: 1 })[0];
    expect(entry.llmVendor).toBe(VENDOR);
    expect(entry.connectionName).toBe("ds-primary");
  });

  it("GET /models is routed too", async () => {
    const agent = newAgent("ds-models");
    const c = conn("ds-models", "ds-key-m");
    store.setAgentLlmConfig(agent.id, { enabled: true, strategy: "fallback", connectionIds: [c.id] });
    const r = await viaProxy(agent.token, { method: "GET", path: "/models" });
    expect(r.status).toBe(200);
    expect(seen).toEqual(["Bearer ds-key-m"]);
  });

  it("rewrites a client-sent x-api-key on the Anthropic-compatible endpoint", async () => {
    const agent = newAgent("ds-anthropic");
    const c = conn("ds-anthropic", "ds-key-x");
    store.setAgentLlmConfig(agent.id, { enabled: true, strategy: "fallback", connectionIds: [c.id] });
    const r = await viaProxy(agent.token, {
      path: "/anthropic/v1/messages",
      headers: { "x-api-key": "placeholder" },
    });
    expect(r.status).toBe(200);
    expect(seen).toEqual(["Bearer ds-key-x"]);
    expect(seenApiKeys).toEqual(["ds-key-x"]);
  });

  it("fails over in-request on a 503 (overloaded), replaying the buffered body", async () => {
    const agent = newAgent("ds-503");
    const overloaded = conn("ds-overloaded", "ds-503");
    const healthy = conn("ds-healthy", "ds-key-h");
    store.setAgentLlmConfig(agent.id, {
      enabled: true,
      strategy: "fallback",
      connectionIds: [overloaded.id, healthy.id],
    });

    const r = await viaProxy(agent.token);
    expect(r.status).toBe(200);
    expect(JSON.parse(r.body).auth).toBe("Bearer ds-key-h");
    expect(seen).toEqual(["Bearer ds-503", "Bearer ds-key-h"]);
    expect(seenBodies).toEqual([CHAT_REQUEST, CHAT_REQUEST]);

    const served = store.listLlmUsage({ connectionId: healthy.id })[0];
    expect(served.failover).toBe(true);
    expect(served.inputTokens).toBe(11);
    // 503 is transient, not an auth failure: the key stays in rotation.
    expect(store.getConnection(overloaded.id)!.inactiveAt).toBeUndefined();
  });
});
