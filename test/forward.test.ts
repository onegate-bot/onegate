/**
 * Unit tests for `forwardUpstream` (src/proxy/forward.ts), the "forward an
 * already-allowed request upstream with the credential injected, stream back,
 * audit" step that GatewayProxy runs after policy.
 *
 * The function is driven directly, without a CONNECT tunnel or the policy
 * engine: a plain local HTTP server supplies the agent-side req/res pair and a
 * local HTTPS stub (leaf minted from a test CA) stands in for the vendor.
 */

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import { initCa, type Ca } from "../src/ca.js";
import type { Store } from "../src/store/db.js";
import type { Agent, Connection, Credential } from "../src/types.js";
import type { InjectionContext, Integration } from "../src/integrations/types.js";
import {
  BodyTooLargeError,
  forwardUpstream,
  readBody,
  type UpstreamForwardDeps,
  type UpstreamForwardRequest,
} from "../src/proxy/forward.js";

interface Seen {
  method?: string;
  path?: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

type StubHandler = (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void;

const echo: StubHandler = (req, res) => {
  res.writeHead(201, { "content-type": "application/json", "keep-alive": "timeout=5", "x-vendor": "v" });
  res.end(JSON.stringify({ path: req.url }));
};

let dir: string;
let ca: Ca;
let stub: https.Server;
let stubPort: number;
let handler: StubHandler = echo;
const seen: Seen[] = [];
let agentSide: http.Server;
let agentPort: number;
let upstreamAgent: https.Agent;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "onegate-forward-"));
  ca = initCa(dir);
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
        seen.push({ method: req.method, path: req.url, headers: req.headers, body });
        handler(req, res, body);
      });
    },
  );
  await new Promise<void>((r) => stub.listen(0, "127.0.0.1", r));
  stubPort = (stub.address() as net.AddressInfo).port;
  agentSide = http.createServer();
  await new Promise<void>((r) => agentSide.listen(0, "127.0.0.1", r));
  agentPort = (agentSide.address() as net.AddressInfo).port;
  upstreamAgent = new https.Agent({ keepAlive: true });
});

afterEach(() => {
  handler = echo;
  seen.length = 0;
  delete process.env.ONEGATE_MAX_BUFFERED_BODY;
});

afterAll(async () => {
  upstreamAgent.destroy();
  stub.closeAllConnections();
  stub.close();
  agentSide.closeAllConnections();
  await new Promise<void>((r) => agentSide.close(() => r()));
  rmSync(dir, { recursive: true, force: true });
});

const agent = { id: "agt_1", name: "bot" } as Agent;
const credential: Credential = {
  id: "cred_1",
  integrationId: "acme",
  name: "acme",
  data: { token: "real-secret" },
  createdAt: "2026-01-01T00:00:00.000Z",
};

function integration(overrides: Partial<Integration> = {}): Integration {
  return {
    id: "acme",
    name: "Acme",
    hosts: ["api.acme.test"],
    inject: (ctx: InjectionContext) => {
      ctx.headers.authorization = `Bearer ${ctx.credential.data.token}`;
    },
    ...overrides,
  } as Integration;
}

function deps(overrides: Partial<UpstreamForwardDeps> = {}) {
  const audit = vi.fn();
  const logs: string[] = [];
  const noteCredentialOutcome = vi.fn();
  const d: UpstreamForwardDeps = {
    store: { audit } as unknown as Store,
    log: (line) => logs.push(line),
    upstreamAgent,
    upstreamTls: { ca: ca.rootPem },
    upstreamLookup: () => ({ host: "127.0.0.1", port: stubPort }),
    noteCredentialOutcome,
    ...overrides,
  };
  return { d, audit, logs, noteCredentialOutcome };
}

interface Reply {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
  /** Set when the agent-side connection was torn down mid-response. */
  error?: string;
}

/**
 * Sends one request to the agent-side server and runs `forwardUpstream` on it.
 * `request` supplies everything but req/res.
 */
async function run(
  d: UpstreamForwardDeps,
  request: Partial<Omit<UpstreamForwardRequest, "req" | "res">>,
  client: { method?: string; path?: string; headers?: http.OutgoingHttpHeaders; body?: string } = {},
): Promise<Reply> {
  const done = new Promise<void>((resolve, reject) => {
    agentSide.once("request", (req: http.IncomingMessage, res: http.ServerResponse) => {
      forwardUpstream(d, {
        req,
        res,
        agent,
        integration: integration(),
        host: "api.acme.test",
        port: 443,
        method: (req.method ?? "GET").toUpperCase(),
        path: req.url ?? "/",
        forwardPath: req.url ?? "/",
        credential,
        ruleId: "rule_1",
        selectedConnection: null,
        approvedBy: null,
        ...request,
      }).then(resolve, reject);
    });
  });
  const reply = await new Promise<Reply>((resolve) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port: agentPort,
        method: client.method ?? "GET",
        path: client.path ?? "/v1/things",
        headers: client.headers,
        agent: false,
      },
      (res) => {
        let body = "";
        res.on("data", (c) => (body += c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
        res.on("error", (err) => resolve({ status: res.statusCode ?? 0, headers: res.headers, body, error: err.message }));
      },
    );
    req.on("error", (err) => resolve({ status: 0, headers: {}, body: "", error: err.message }));
    req.end(client.body);
  });
  await done;
  return reply;
}

describe("forwardUpstream", () => {
  it("streams an allowed request upstream with the credential injected and audits it", async () => {
    const { d, audit, noteCredentialOutcome } = deps();
    const reply = await run(
      d,
      { method: "POST", path: "/v1/a b", forwardPath: "/v1/a%20b" },
      {
        method: "POST",
        path: "/v1/a%20b",
        headers: {
          authorization: "Bearer agent-placeholder",
          "x-onegate-connection": "conn_x",
          "content-type": "text/plain",
          "transfer-encoding": "chunked",
        },
        body: "hello",
      },
    );

    expect(reply.status).toBe(201);
    expect(JSON.parse(reply.body)).toEqual({ path: "/v1/a%20b" });
    expect(reply.headers["x-vendor"]).toBe("v");
    // Hop-by-hop response headers from the vendor are not relayed.
    expect(reply.headers["keep-alive"]).not.toBe("timeout=5");

    expect(seen).toHaveLength(1);
    const up = seen[0]!;
    expect(up.method).toBe("POST");
    expect(up.path).toBe("/v1/a%20b");
    expect(up.body).toBe("hello");
    expect(up.headers.host).toBe("api.acme.test");
    expect(up.headers.authorization).toBe("Bearer real-secret");
    expect(up.headers["x-onegate-connection"]).toBeUndefined();
    expect(up.headers["content-type"]).toBe("text/plain");

    expect(audit).toHaveBeenCalledTimes(1);
    expect(audit).toHaveBeenCalledWith({
      agentId: "agt_1",
      agentName: "bot",
      integrationId: "acme",
      host: "api.acme.test",
      method: "POST",
      // Audit keeps the canonical (policy) path, not the wire form.
      path: "/v1/a b",
      decision: "allow",
      ruleId: "rule_1",
      status: 201,
      connectionId: null,
      connectionName: null,
      approvalId: null,
    });
    expect(noteCredentialOutcome).not.toHaveBeenCalled();
  });

  it("sends the path the integration rewrote, while audit keeps the original", async () => {
    const { d, audit } = deps();
    await run(d, {
      integration: integration({
        inject: (ctx: InjectionContext) => {
          ctx.path = `/bot${ctx.credential.data.token}${ctx.path}`;
        },
      }),
    });
    expect(seen[0]!.path).toBe("/botreal-secret/v1/things");
    expect(audit.mock.calls[0]![0].path).toBe("/v1/things");
  });

  it("buffers the body for needsBody integrations and replays it with an exact content-length", async () => {
    const { d } = deps();
    let injectedBody: Buffer | undefined;
    await run(
      d,
      {
        method: "PUT",
        integration: integration({
          needsBody: true,
          inject: (ctx: InjectionContext) => {
            injectedBody = ctx.body;
          },
        }),
      },
      { method: "PUT", headers: { "transfer-encoding": "chunked" }, body: "signed-payload" },
    );
    expect(injectedBody?.toString()).toBe("signed-payload");
    expect(seen[0]!.body).toBe("signed-payload");
    expect(seen[0]!.headers["content-length"]).toBe(String("signed-payload".length));
    expect(seen[0]!.headers["transfer-encoding"]).toBeUndefined();
  });

  it("replays a redeemed approval's buffered body and records the approval id", async () => {
    const { d, audit } = deps();
    let injectedBody: Buffer | undefined;
    await run(
      d,
      {
        method: "POST",
        approvedBy: { id: "apr_1", body: Buffer.from("approved-body") },
        integration: integration({
          inject: (ctx: InjectionContext) => {
            injectedBody = ctx.body;
          },
        }),
      },
      // The approval path already consumed the agent's body before forwarding.
      { method: "POST" },
    );
    expect(injectedBody?.toString()).toBe("approved-body");
    expect(seen[0]!.body).toBe("approved-body");
    expect(seen[0]!.headers["content-length"]).toBe(String("approved-body".length));
    expect(audit.mock.calls[0]![0].approvalId).toBe("apr_1");
  });

  it("answers 413 and audits body_too_large when a buffered body exceeds the cap", async () => {
    process.env.ONEGATE_MAX_BUFFERED_BODY = "4";
    const { d, audit } = deps();
    const inject = vi.fn();
    const reply = await run(
      d,
      { method: "POST", integration: integration({ needsBody: true, inject }) },
      { method: "POST", body: "way too long" },
    );
    expect(reply.status).toBe(413);
    expect(JSON.parse(reply.body)).toEqual({
      error: "onegate_body_too_large",
      message: "Request body exceeds the gateway's 4 byte signing buffer",
    });
    expect(audit).toHaveBeenCalledWith({
      agentId: "agt_1",
      agentName: "bot",
      integrationId: "acme",
      host: "api.acme.test",
      method: "POST",
      path: "/v1/things",
      decision: "body_too_large",
      status: 413,
    });
    expect(inject).not.toHaveBeenCalled();
    expect(seen).toHaveLength(0);
  });

  it("answers 502 onegate_inject_failed when inject throws, without dialing upstream", async () => {
    const { d, audit, logs } = deps();
    const reply = await run(d, {
      integration: integration({
        inject: async () => {
          throw new Error("token refresh failed");
        },
      }),
    });
    expect(reply.status).toBe(502);
    expect(JSON.parse(reply.body)).toEqual({ error: "onegate_inject_failed", message: "token refresh failed" });
    expect(logs).toContain("inject failed for acme: token refresh failed");
    expect(audit).not.toHaveBeenCalled();
    expect(seen).toHaveLength(0);
  });

  it("answers 502 onegate_upstream_error when the vendor cannot be reached", async () => {
    const closed = net.createServer();
    await new Promise<void>((r) => closed.listen(0, "127.0.0.1", r));
    const deadPort = (closed.address() as net.AddressInfo).port;
    await new Promise<void>((r) => closed.close(() => r()));

    const { d, audit, logs } = deps({ upstreamLookup: () => ({ host: "127.0.0.1", port: deadPort }) });
    const reply = await run(d, {});
    expect(reply.status).toBe(502);
    expect(JSON.parse(reply.body).error).toBe("onegate_upstream_error");
    expect(logs.some((l) => l.startsWith("upstream error for api.acme.test:"))).toBe(true);
    expect(audit).not.toHaveBeenCalled();
  });

  it("dials the request host and port directly when there is no upstreamLookup", async () => {
    const { d, audit } = deps({ upstreamLookup: undefined });
    const reply = await run(d, { host: "localhost", port: stubPort });
    expect(reply.status).toBe(201);
    expect(seen[0]!.headers.host).toBe("localhost");
    expect(audit.mock.calls[0]![0].host).toBe("localhost");
  });

  it("feeds the upstream status of a named connection into noteCredentialOutcome and audits it", async () => {
    handler = (_req, res) => {
      res.writeHead(401, { "content-type": "application/json" });
      res.end("{}");
    };
    const { d, audit, noteCredentialOutcome } = deps();
    const conn = { id: "conn_1", name: "work" } as Connection;
    const reply = await run(d, { selectedConnection: conn });
    expect(reply.status).toBe(401);
    expect(noteCredentialOutcome).toHaveBeenCalledWith(
      conn,
      401,
      agent,
      expect.objectContaining({ id: "acme" }),
      "api.acme.test",
      "GET",
      "/v1/things",
    );
    // The allow row is written before the credential outcome is recorded.
    expect(audit.mock.invocationCallOrder[0]!).toBeLessThan(noteCredentialOutcome.mock.invocationCallOrder[0]!);
    expect(audit.mock.calls[0]![0]).toMatchObject({ connectionId: "conn_1", connectionName: "work", status: 401 });
  });

  it("logs and tears down the agent response when the vendor body fails mid-stream", async () => {
    handler = (_req, res) => {
      res.writeHead(200, { "content-type": "text/plain", "content-length": "100" });
      res.write("partial", () => res.socket?.destroy());
    };
    const { d, audit, logs } = deps();
    const reply = await run(d, {});
    expect(reply.status).toBe(200);
    expect(reply.error).toBeDefined();
    expect(audit.mock.calls[0]![0]).toMatchObject({ decision: "allow", status: 200 });
    await vi.waitFor(() =>
      expect(logs.some((l) => l.startsWith("upstream response stream error for api.acme.test:"))).toBe(true),
    );
  });
});

describe("forwardUpstream caller hooks (body, audit, respond)", () => {
  it("sends an already-buffered body instead of reading req, with an exact content-length", async () => {
    const { d } = deps();
    let injectedBody: Buffer | undefined;
    await run(
      d,
      {
        method: "POST",
        body: Buffer.from("rewritten"),
        integration: integration({
          inject: (ctx: InjectionContext) => {
            injectedBody = ctx.body;
            ctx.headers.authorization = "Bearer real-secret";
          },
        }),
      },
      // The caller already consumed the agent's body.
      { method: "POST", headers: { "transfer-encoding": "chunked" } },
    );
    expect(injectedBody?.toString()).toBe("rewritten");
    expect(seen[0]!.body).toBe("rewritten");
    expect(seen[0]!.headers["content-length"]).toBe("9");
    expect(seen[0]!.headers["transfer-encoding"]).toBeUndefined();
  });

  it("prefers a redeemed approval's body over a caller body", async () => {
    const { d } = deps();
    await run(d, { method: "POST", body: Buffer.from("caller"), approvedBy: { id: "apr_2", body: Buffer.from("approved") } }, { method: "POST" });
    expect(seen[0]!.body).toBe("approved");
  });

  it("calls the audit hook with the upstream status instead of writing the allow row", async () => {
    const { d, audit } = deps();
    const hook = vi.fn();
    await run(d, { audit: hook });
    expect(hook).toHaveBeenCalledWith(201);
    expect(audit).not.toHaveBeenCalled();
  });

  it("hands the upstream response to the respond hook after bookkeeping", async () => {
    const { d, audit, noteCredentialOutcome } = deps();
    const conn = { id: "conn_1", name: "work" } as Connection;
    const reply = await run(d, {
      selectedConnection: conn,
      respond: (upRes, res) => {
        upRes.resume();
        res.writeHead(299, { "x-hooked": String(upRes.statusCode) });
        res.end("hooked");
      },
    });
    expect(reply.status).toBe(299);
    expect(reply.headers["x-hooked"]).toBe("201");
    expect(reply.body).toBe("hooked");
    expect(audit).toHaveBeenCalledTimes(1);
    expect(noteCredentialOutcome).toHaveBeenCalledTimes(1);
  });
});

describe("readBody", () => {
  it("rejects with BodyTooLargeError past the limit", async () => {
    const req = new http.IncomingMessage(null as never);
    const p = readBody(req, 3);
    req.push("abcd");
    req.push(null);
    await expect(p).rejects.toBeInstanceOf(BodyTooLargeError);
  });
});
