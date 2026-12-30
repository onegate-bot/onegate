/**
 * End-to-end tests for model-conditioned rules through a real GatewayProxy:
 *
 *   client --CONNECT--> GatewayProxy --TLS--> stub "vendor" https server
 *
 * using the real built-in integrations for one vendor that names the model in
 * the URL path (Gemini) and one that names it in the JSON body (Anthropic),
 * plus a non-LLM integration. What is asserted from the outside: which
 * requests reach the vendor (and that their body arrives byte for byte), which
 * are refused before any byte is forwarded, and how the refusal is audited.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach } from "vitest";
import { anthropic } from "../src/integrations/anthropic.js";
import { gemini } from "../src/integrations/gemini.js";
import type { Integration } from "../src/integrations/types.js";
import type { Rule } from "../src/types.js";
import { startHarness, viaProxy, type Harness } from "./proxy-harness.js";

const GEMINI_HOST = "generativelanguage.googleapis.com";
const ANTHROPIC_HOST = "api.anthropic.com";
const TOOLS_HOST = "api.tools.example";

/** A plain (non-LLM) integration that streams bodies through. */
const tools: Integration = {
  id: "tools",
  title: "Tools",
  hosts: [TOOLS_HOST],
  credentialFields: [{ key: "apiKey", label: "API key", secret: true }],
  inject(ctx) {
    ctx.headers.authorization = `Bearer ${ctx.credential.data.apiKey}`;
  },
};

let h: Harness;
let agentSeq = 0;

beforeAll(async () => {
  h = await startHarness({
    setup(registry, store) {
      registry.register(gemini);
      registry.register(anthropic);
      registry.register(tools);
      store.setCredential("gemini", "shared gemini key", { apiKey: "gemini-secret" });
      store.setCredential("anthropic", "shared anthropic key", { apiKey: "anthropic-secret" });
      store.setCredential("tools", "shared tools key", { apiKey: "tools-secret" });
    },
  });
});

afterAll(async () => {
  await h.close();
});

beforeEach(() => {
  h.resetStub();
});

afterEach(() => {
  delete process.env.ONEGATE_MAX_BUFFERED_BODY;
  delete process.env.ONEGATE_CONNECTION_SCOPED_RULES;
});

type RuleSpec = Partial<Pick<Rule, "methods" | "pathGlob" | "effect" | "action" | "models" | "expiresAt" | "leaseTtlSeconds">> & {
  integrationId: string;
  connectionId?: string;
  connectionScope?: "only" | "except";
};

/** A fresh agent with exactly the given rules. */
function newAgent(rules: RuleSpec[], defaultPolicy: "deny-unmatched" | "allow-all" = "deny-unmatched") {
  const { agent, token } = h.store.createAgent(`agent-${++agentSeq}`, { defaultPolicy });
  const ids = rules.map(
    (r) =>
      h.store.createRule({
        scope: "agent",
        subjectId: agent.id,
        methods: ["*"],
        pathGlob: "/**",
        effect: "allow",
        ...r,
      }).id,
  );
  return { id: agent.id, name: agent.name, token, ruleIds: ids };
}

const geminiPath = (model: string, method = "generateContent") => `/v1beta/models/${model}:${method}`;
const GEMINI_BODY = JSON.stringify({ contents: [{ role: "user", parts: [{ text: "Say hi." }] }] });

function callGemini(token: string, model: string, opts: { body?: string; path?: string; method?: string } = {}) {
  return viaProxy(h, {
    host: GEMINI_HOST,
    token,
    method: opts.method ?? "POST",
    path: opts.path ?? geminiPath(model),
    body: opts.method === "GET" ? undefined : (opts.body ?? GEMINI_BODY),
    headers: { "content-type": "application/json" },
  });
}

const anthropicBody = (model: string, extra: Record<string, unknown> = {}) =>
  JSON.stringify({ model, max_tokens: 16, messages: [{ role: "user", content: "Say hi." }], ...extra });

function callAnthropic(token: string, body: string | Buffer | undefined, opts: { path?: string; method?: string } = {}) {
  return viaProxy(h, {
    host: ANTHROPIC_HOST,
    token,
    method: opts.method ?? "POST",
    path: opts.path ?? "/v1/messages",
    body,
    headers: { "content-type": "application/json", "anthropic-version": "2023-06-01" },
  });
}

/** The newest audit row for an agent. */
const lastAudit = (agentId: string) => h.store.listAudit({ agentId, limit: 1 })[0];

describe("Gemini (model in the URL path): an agent limited to flash models", () => {
  it("forwards a flash model with the body intact and the key injected", async () => {
    const a = newAgent([{ integrationId: "gemini", models: ["gemini-*-flash*"] }]);
    const res = await callGemini(a.token, "gemini-2.5-flash");
    expect(res.status).toBe(200);
    expect(h.seen).toHaveLength(1);
    expect(h.seen[0].path).toBe(geminiPath("gemini-2.5-flash"));
    expect(h.seen[0].body).toBe(GEMINI_BODY);
    expect(h.seen[0].headers["x-goog-api-key"]).toBe("gemini-secret");
    expect(h.seen[0].headers["content-length"]).toBe(String(Buffer.byteLength(GEMINI_BODY)));
    expect(lastAudit(a.id)).toMatchObject({ decision: "allow", ruleId: a.ruleIds[0], status: 200, policyModel: null });
  });

  it("matches the glob case-insensitively and across the streaming method and a query", async () => {
    const a = newAgent([{ integrationId: "gemini", models: ["gemini-*-flash*"] }]);
    expect((await callGemini(a.token, "Gemini-2.5-Flash-Lite")).status).toBe(200);
    const stream = await callGemini(a.token, "", { path: `${geminiPath("gemini-3-flash-preview", "streamGenerateContent")}?alt=sse` });
    expect(stream.status).toBe(200);
    expect(h.seen).toHaveLength(2);
  });

  it("refuses a pro model before forwarding anything, and audits the model", async () => {
    const a = newAgent([{ integrationId: "gemini", models: ["gemini-*-flash*"] }]);
    const res = await callGemini(a.token, "gemini-2.5-pro");
    expect(res.status).toBe(403);
    expect(res.json.error).toBe("onegate_policy_denied");
    expect(res.json.model).toBe("gemini-2.5-pro");
    expect(res.json.message).toContain('model "gemini-2.5-pro" is not permitted');
    // The integration is wired, just not for this model: no connect link.
    expect(res.json.connect_url).toBeUndefined();
    expect(h.seen).toHaveLength(0);
    const row = lastAudit(a.id);
    expect(row).toMatchObject({ decision: "deny", ruleId: null, status: 403, policyModel: "gemini-2.5-pro" });
    expect(row.reason).toContain('no allow rule covers the requested model "gemini-2.5-pro"');
  });

  it("fails closed on a request that names no model", async () => {
    const a = newAgent([{ integrationId: "gemini", models: ["gemini-*-flash*"] }]);
    const res = await callGemini(a.token, "", { path: "/v1beta/models", method: "GET" });
    expect(res.status).toBe(403);
    expect(res.json.model).toBeNull();
    expect(res.json.message).toContain("could not be determined");
    expect(h.seen).toHaveLength(0);
    expect(lastAudit(a.id)).toMatchObject({ decision: "deny", policyModel: "" });
  });

  it("fails closed when the body names a different model than the path", async () => {
    const a = newAgent([{ integrationId: "gemini", models: ["gemini-*-flash*"] }]);
    const body = JSON.stringify({ model: "models/gemini-2.5-pro", contents: [] });
    const res = await callGemini(a.token, "gemini-2.5-flash", { body });
    expect(res.status).toBe(403);
    expect(res.json.model).toBeNull();
    expect(h.seen).toHaveLength(0);
    // The same model in both places is fine.
    const same = JSON.stringify({ model: "models/gemini-2.5-flash", contents: [] });
    expect((await callGemini(a.token, "gemini-2.5-flash", { body: same })).status).toBe(200);
  });

  it("reads the model from the body on the OpenAI-compatible endpoint", async () => {
    const a = newAgent([{ integrationId: "gemini", models: ["gemini-*-flash*"] }]);
    const path = "/v1beta/openai/chat/completions";
    const chat = (model: string) => JSON.stringify({ model, messages: [{ role: "user", content: "hi" }] });
    expect((await callGemini(a.token, "", { path, body: chat("gemini-2.5-flash") })).status).toBe(200);
    expect((await callGemini(a.token, "", { path, body: chat("gemini-2.5-pro") })).status).toBe(403);
    expect(h.seen).toHaveLength(1);
  });

  it("does not let a model named only in the query string satisfy the rule", async () => {
    const a = newAgent([{ integrationId: "gemini", models: ["gemini-*-flash*"] }]);
    const res = await callGemini(a.token, "", { path: "/v1beta/cachedContents?x=/models/gemini-2.5-flash", body: "{}" });
    expect(res.status).toBe(403);
    expect(h.seen).toHaveLength(0);
  });

  it("leaves another agent with a plain allow free to use any model on the same credential", async () => {
    newAgent([{ integrationId: "gemini", models: ["gemini-*-flash*"] }]);
    const free = newAgent([{ integrationId: "gemini" }]);
    const res = await callGemini(free.token, "gemini-2.5-pro");
    expect(res.status).toBe(200);
    expect(h.seen[0].headers["x-goog-api-key"]).toBe("gemini-secret");
    expect(lastAudit(free.id).policyModel).toBeNull();
  });

  it("an allow-all agent is not narrowed by a model-limited allow, but is by a model-limited deny", async () => {
    const open = newAgent([{ integrationId: "gemini", models: ["gemini-*-flash*"] }], "allow-all");
    expect((await callGemini(open.token, "gemini-2.5-pro")).status).toBe(200);

    const fenced = newAgent([{ integrationId: "gemini", effect: "deny", models: ["gemini-*-pro*"] }], "allow-all");
    expect((await callGemini(fenced.token, "gemini-2.5-flash")).status).toBe(200);
    const denied = await callGemini(fenced.token, "gemini-2.5-pro");
    expect(denied.status).toBe(403);
    expect(lastAudit(fenced.id)).toMatchObject({ decision: "deny", ruleId: fenced.ruleIds[0], policyModel: "gemini-2.5-pro" });
    expect(lastAudit(fenced.id).reason).toBe(
      `Blocked by OneGate: rule ${fenced.ruleIds[0]} refuses the requested model "gemini-2.5-pro".`,
    );
    // Unknown model: the deny applies.
    expect((await callGemini(fenced.token, "", { path: "/v1beta/models", method: "GET" })).status).toBe(403);
    expect(h.seen).toHaveLength(2);
  });

  it("a model-limited rule scoped to a path leaves other paths alone", async () => {
    const a = newAgent([
      { integrationId: "gemini", methods: ["POST"], pathGlob: "/v1beta/models/**", models: ["gemini-*-flash*"] },
      { integrationId: "gemini", methods: ["GET"], pathGlob: "/v1beta/models" },
    ]);
    expect((await callGemini(a.token, "", { path: "/v1beta/models", method: "GET" })).status).toBe(200);
    expect(lastAudit(a.id)).toMatchObject({ decision: "allow", ruleId: a.ruleIds[1] });
    expect((await callGemini(a.token, "gemini-2.5-flash")).status).toBe(200);
    expect((await callGemini(a.token, "gemini-2.5-pro")).status).toBe(403);
  });
});

describe("Anthropic (model in the JSON body): an agent denied the fable models", () => {
  const fenced = () =>
    newAgent([{ integrationId: "anthropic" }, { integrationId: "anthropic", effect: "deny", models: ["claude-fable-*"] }]);

  it("forwards any other model with the body byte for byte", async () => {
    const a = fenced();
    const body = anthropicBody("claude-haiku-5-5");
    const res = await callAnthropic(a.token, body);
    expect(res.status).toBe(200);
    expect(h.seen).toHaveLength(1);
    expect(h.seen[0].body).toBe(body);
    expect(h.seen[0].headers["x-api-key"]).toBe("anthropic-secret");
    expect(h.seen[0].headers["anthropic-version"]).toBe("2023-06-01");
    expect(lastAudit(a.id)).toMatchObject({ decision: "allow", ruleId: a.ruleIds[0], status: 200 });
  });

  it("refuses a fable model, in any letter case, without forwarding", async () => {
    const a = fenced();
    for (const model of ["claude-fable-5", "Claude-Fable-5-2"]) {
      const res = await callAnthropic(a.token, anthropicBody(model));
      expect(res.status).toBe(403);
      expect(res.json.error).toBe("onegate_policy_denied");
      expect(res.json.model).toBe(model);
      expect(lastAudit(a.id)).toMatchObject({ decision: "deny", ruleId: a.ruleIds[1], policyModel: model });
    }
    expect(h.seen).toHaveLength(0);
  });

  it("fails closed when the model cannot be read: the deny applies", async () => {
    const a = fenced();
    const unreadable: Array<string | undefined> = [
      undefined, // no body at all
      "not json",
      JSON.stringify({ messages: [] }), // no model field
      JSON.stringify({ model: 5, messages: [] }),
      JSON.stringify([{ model: "claude-haiku-5-5" }]),
      '{"model":"claude-haiku-5-5","model":"claude-fable-5","messages":[]}', // duplicate key
      '{"model":"claude-haiku-5-5","Model":"claude-fable-5","messages":[]}', // case variant
      '{"Model":"claude-haiku-5-5","messages":[]}', // only a case variant: a case-sensitive vendor ignores it
      '{"model":"claude-haiku-5-5","models":["claude-fable-5"],"messages":[]}', // fallback list
      '{"model":"models/models/claude-haiku-5-5","messages":[]}', // repeated prefix
    ];
    for (const body of unreadable) {
      const res = await callAnthropic(a.token, body);
      expect(res.status).toBe(403);
      expect(res.json.error).toBe("onegate_policy_denied");
      expect(res.json.model).toBeNull();
      expect(res.json.message).toContain("could not be determined");
      expect(lastAudit(a.id)).toMatchObject({ decision: "deny", ruleId: a.ruleIds[1], policyModel: "" });
    }
    expect(h.seen).toHaveLength(0);
  });

  it("still reads the model of a body far larger than the usage scanner's cap", async () => {
    const a = fenced();
    const filler = "lorem ipsum ".repeat(60_000); // ~720 KiB
    const ok = anthropicBody("claude-haiku-5-5", { system: filler });
    const res = await callAnthropic(a.token, ok);
    expect(res.status).toBe(200);
    expect(h.seen[0].body.length).toBe(ok.length);
    expect(h.seen[0].body).toBe(ok);
    expect((await callAnthropic(a.token, anthropicBody("claude-fable-5", { system: filler }))).status).toBe(403);
    expect(h.seen).toHaveLength(1);
  });

  it("leaves a second agent on the same credential free to use the fable models", async () => {
    fenced();
    const free = newAgent([{ integrationId: "anthropic" }]);
    const body = anthropicBody("claude-fable-5");
    const res = await callAnthropic(free.token, body);
    expect(res.status).toBe(200);
    expect(h.seen[0].body).toBe(body);
    expect(h.seen[0].headers["x-api-key"]).toBe("anthropic-secret");
  });

  it("does not change anything for an agent without model-conditioned rules", async () => {
    const plain = newAgent([{ integrationId: "anthropic" }]);
    // Unreadable bodies are not the gateway's business when no rule asks.
    for (const body of ["not json", '{"model":"a","model":"b"}']) {
      const res = await callAnthropic(plain.token, body);
      expect(res.status).toBe(200);
    }
    expect(h.seen.map((s) => s.body)).toEqual(["not json", '{"model":"a","model":"b"}']);
    const row = lastAudit(plain.id);
    expect(row).toMatchObject({ decision: "allow", policyModel: null });

    const none = newAgent([]);
    const denied = await callAnthropic(none.token, anthropicBody("claude-haiku-5-5"));
    expect(denied.status).toBe(403);
    expect(denied.json.message).toBe(`Policy denies POST ${ANTHROPIC_HOST}/v1/messages for agent "${none.name}"`);
    expect(denied.json).not.toHaveProperty("model");
    expect(lastAudit(none.id)).toMatchObject({ decision: "deny", ruleId: null, policyModel: null });
    expect(lastAudit(none.id).reason).toMatch(/no allow rule matches this agent/);
  });

  it("an allow list on a body-model vendor: only the listed models pass", async () => {
    const a = newAgent([{ integrationId: "anthropic", models: ["claude-haiku-*", "claude-sonnet-5-6"] }]);
    expect((await callAnthropic(a.token, anthropicBody("claude-haiku-5-5"))).status).toBe(200);
    expect((await callAnthropic(a.token, anthropicBody("claude-sonnet-5-6"))).status).toBe(200);
    expect((await callAnthropic(a.token, anthropicBody("claude-sonnet-5-6-latest"))).status).toBe(403);
    expect((await callAnthropic(a.token, anthropicBody("claude-opus-5-6"))).status).toBe(403);
    expect((await callAnthropic(a.token, "not json")).status).toBe(403);
    expect((await callAnthropic(a.token, undefined, { path: "/v1/models", method: "GET" })).status).toBe(403);
    expect(h.seen).toHaveLength(2);
  });
});

describe("a body over the buffering cap", () => {
  it("is an unknown model: a model-limited deny refuses it", async () => {
    const a = newAgent([{ integrationId: "anthropic" }, { integrationId: "anthropic", effect: "deny", models: ["claude-fable-*"] }]);
    process.env.ONEGATE_MAX_BUFFERED_BODY = "64";
    const res = await callAnthropic(a.token, anthropicBody("claude-haiku-5-5", { system: "x".repeat(500) }));
    expect(res.status).toBe(403);
    expect(res.json.error).toBe("onegate_policy_denied");
    expect(res.json.model).toBeNull();
    expect(h.seen).toHaveLength(0);
    expect(lastAudit(a.id)).toMatchObject({ decision: "deny", ruleId: a.ruleIds[1], policyModel: "" });
  });

  it("is refused as too large when policy allows it on a rule that ignores the model", async () => {
    const a = newAgent([{ integrationId: "anthropic" }, { integrationId: "anthropic", models: ["claude-haiku-*"] }]);
    process.env.ONEGATE_MAX_BUFFERED_BODY = "64";
    const res = await callAnthropic(a.token, anthropicBody("claude-opus-5-6", { system: "x".repeat(500) }));
    expect(res.status).toBe(413);
    expect(h.seen).toHaveLength(0);
    expect(lastAudit(a.id)).toMatchObject({ decision: "body_too_large", status: 413 });
  });

  it("is refused as too large on an approval gate that had to read it", async () => {
    const a = newAgent([
      { integrationId: "anthropic" },
      { integrationId: "anthropic", effect: "deny", action: "require_approval", models: ["claude-opus-*"] },
    ]);
    process.env.ONEGATE_MAX_BUFFERED_BODY = "64";
    const res = await callAnthropic(a.token, anthropicBody("claude-opus-5-6", { system: "x".repeat(500) }));
    expect(res.status).toBe(413);
    expect(h.seen).toHaveLength(0);
  });
});

describe("require_approval limited to some models", () => {
  it("holds those models, lets an approved retry through once, and never holds the others", async () => {
    const a = newAgent([
      { integrationId: "anthropic" },
      { integrationId: "anthropic", effect: "deny", action: "require_approval", models: ["claude-opus-*"] },
    ]);
    expect((await callAnthropic(a.token, anthropicBody("claude-haiku-5-5"))).status).toBe(200);

    const body = anthropicBody("claude-opus-5-6");
    const held = await callAnthropic(a.token, body);
    expect(held.status).toBe(403);
    expect(held.json.error).toBe("onegate_approval_pending");
    expect(h.seen).toHaveLength(1);

    h.store.decideApproval(held.json.approval_id, "approved");
    const retried = await callAnthropic(a.token, body);
    expect(retried.status).toBe(200);
    expect(h.seen).toHaveLength(2);
    expect(h.seen[1].body).toBe(body);
    expect(lastAudit(a.id)).toMatchObject({ decision: "allow", ruleId: a.ruleIds[1], approvalId: held.json.approval_id });

    // Spent: the same request is held again.
    expect((await callAnthropic(a.token, body)).json.error).toBe("onegate_approval_pending");
    // An approval for one body does not cover another model.
    expect((await callAnthropic(a.token, anthropicBody("claude-opus-5-6-latest"))).json.error).toBe("onegate_approval_pending");
    expect(h.seen).toHaveLength(2);
  });

  it("holds a request whose model cannot be read, rather than letting it past the gate", async () => {
    const a = newAgent([
      { integrationId: "anthropic" },
      { integrationId: "anthropic", effect: "deny", action: "require_approval", models: ["claude-opus-*"] },
    ]);
    const res = await callAnthropic(a.token, '{"model":"claude-haiku-5-5","model":"claude-opus-5-6"}');
    expect(res.status).toBe(403);
    expect(res.json.error).toBe("onegate_approval_pending");
    expect(h.seen).toHaveLength(0);
  });
});

describe("a leased allow limited to some models", () => {
  it("offers a renewal only for a model the lapsed rule covered", async () => {
    const a = newAgent([
      {
        integrationId: "gemini",
        models: ["gemini-*-flash*"],
        leaseTtlSeconds: 3600,
        expiresAt: new Date(Date.now() - 60_000).toISOString(),
      },
    ]);
    const lapsed = await callGemini(a.token, "gemini-2.5-flash");
    expect(lapsed.status).toBe(403);
    expect(lapsed.json.error).toBe("onegate_lease_expired");
    expect(lapsed.json.rule_id).toBe(a.ruleIds[0]);

    const other = await callGemini(a.token, "gemini-2.5-pro");
    expect(other.status).toBe(403);
    expect(other.json.error).toBe("onegate_policy_denied");

    h.store.renewRule(a.ruleIds[0]);
    expect((await callGemini(a.token, "gemini-2.5-flash")).status).toBe(200);
    expect((await callGemini(a.token, "gemini-2.5-pro")).status).toBe(403);
    expect(h.seen).toHaveLength(1);
  });
});

describe("LLM routing (managed connections) with model-conditioned rules", () => {
  function routed(rules: RuleSpec[], vendor: "anthropic" | "gemini" = "anthropic") {
    const a = newAgent(rules);
    const conn = h.store.createConnection({ kind: "llm", vendor, name: `${vendor}-pool-${agentSeq}`, data: { apiKey: `${vendor}-pool-key` } });
    h.store.setAgentLlmConfig(a.id, { enabled: true, strategy: "fallback", connectionIds: [conn.id] });
    return { ...a, conn };
  }

  it("applies the model rule before routing, replays the buffered body and records usage", async () => {
    const a = routed([{ integrationId: "anthropic", models: ["claude-haiku-*"] }]);
    const body = anthropicBody("claude-haiku-5-5");
    const res = await callAnthropic(a.token, body);
    expect(res.status).toBe(200);
    expect(h.seen).toHaveLength(1);
    expect(h.seen[0].body).toBe(body);
    expect(h.seen[0].headers["x-api-key"]).toBe("anthropic-pool-key");
    expect(lastAudit(a.id)).toMatchObject({ decision: "allow", connectionId: a.conn.id, llmVendor: "anthropic" });
    expect(h.store.listLlmUsage({ agentId: a.id })[0]).toMatchObject({ connectionId: a.conn.id });
    expect(h.store.llmUsageByModel().find((r) => r.vendor === "anthropic")).toMatchObject({ model: "claude-haiku-5-5", requests: 1 });

    const denied = await callAnthropic(a.token, anthropicBody("claude-opus-5-6"));
    expect(denied.status).toBe(403);
    expect(denied.json.model).toBe("claude-opus-5-6");
    expect(h.seen).toHaveLength(1);
    expect(h.store.listLlmUsage({ agentId: a.id })).toHaveLength(1);
  });

  it("works for a path-model vendor too", async () => {
    const a = routed([{ integrationId: "gemini", models: ["gemini-*-flash*"] }], "gemini");
    expect((await callGemini(a.token, "gemini-2.5-flash")).status).toBe(200);
    expect(h.seen[0].headers["x-goog-api-key"]).toBe("gemini-pool-key");
    expect(h.seen[0].body).toBe(GEMINI_BODY);
    expect((await callGemini(a.token, "gemini-2.5-pro")).status).toBe(403);
    expect(h.seen).toHaveLength(1);
  });

  it("carries the model into the per-connection (phase 2) check", async () => {
    process.env.ONEGATE_CONNECTION_SCOPED_RULES = "1";
    const a = routed([{ integrationId: "anthropic" }]);
    // Deny the fable models on this connection only.
    const deny = h.store.createRule({
      scope: "agent",
      subjectId: a.id,
      integrationId: "anthropic",
      methods: ["*"],
      pathGlob: "/**",
      effect: "deny",
      models: ["claude-fable-*"],
      connectionId: a.conn.id,
      connectionScope: "only",
    });
    expect((await callAnthropic(a.token, anthropicBody("claude-haiku-5-5"))).status).toBe(200);
    const res = await callAnthropic(a.token, anthropicBody("claude-fable-5"));
    expect(res.status).toBe(403);
    expect(res.json.message).toContain("on the selected connection");
    expect(lastAudit(a.id)).toMatchObject({ decision: "deny", ruleId: deny.id, policyModel: "claude-fable-5" });
    expect(h.seen).toHaveLength(1);
  });
});

describe("a non-LLM integration", () => {
  it("never knows a model: a stored model-limited allow grants nothing, a deny refuses", async () => {
    const allowed = newAgent([{ integrationId: "tools", models: ["some-model-*"] }]);
    const res = await viaProxy(h, { host: TOOLS_HOST, token: allowed.token, method: "POST", path: "/v1/run", body: '{"model":"some-model-1"}' });
    expect(res.status).toBe(403);
    expect(res.json.model).toBeNull();
    expect(lastAudit(allowed.id)).toMatchObject({ decision: "deny", ruleId: null, policyModel: "" });

    const denied = newAgent([{ integrationId: "tools" }, { integrationId: "tools", effect: "deny", models: ["some-model-*"] }]);
    const res2 = await viaProxy(h, { host: TOOLS_HOST, token: denied.token, method: "POST", path: "/v1/run", body: '{"model":"other"}' });
    expect(res2.status).toBe(403);
    expect(lastAudit(denied.id)).toMatchObject({ decision: "deny", ruleId: denied.ruleIds[1], policyModel: "" });
    expect(h.seen).toHaveLength(0);
  });

  it("is untouched when its rules carry no model condition", async () => {
    const plain = newAgent([{ integrationId: "tools" }]);
    const res = await viaProxy(h, { host: TOOLS_HOST, token: plain.token, method: "POST", path: "/v1/run", body: '{"model":"anything"}' });
    expect(res.status).toBe(200);
    expect(h.seen[0].body).toBe('{"model":"anything"}');
    expect(h.seen[0].headers.authorization).toBe("Bearer tools-secret");
  });
});

describe("connection-scoped model rules on the non-routed path", () => {
  it("re-evaluates with the model once the connection is known", async () => {
    process.env.ONEGATE_CONNECTION_SCOPED_RULES = "1";
    const a = newAgent([{ integrationId: "tools" }]);
    const conn = h.store.createConnection({ kind: "app", vendor: "tools", name: `tools-${agentSeq}`, data: { apiKey: "tools-conn-key" } });
    h.store.grantConnection(conn.id, "agent", a.id);
    // A stored model condition on a non-LLM integration (the admin API refuses
    // to create one): the model is never known there, so the deny applies.
    const deny = h.store.createRule({
      scope: "agent",
      subjectId: a.id,
      integrationId: "tools",
      methods: ["*"],
      pathGlob: "/**",
      effect: "deny",
      models: ["some-model-*"],
      connectionId: conn.id,
      connectionScope: "only",
    });
    const res = await viaProxy(h, { host: TOOLS_HOST, token: a.token, method: "POST", path: "/v1/run", body: '{"model":"other"}' });
    expect(res.status).toBe(403);
    expect(res.json.message).toContain("on the selected connection");
    expect(lastAudit(a.id)).toMatchObject({ decision: "deny", ruleId: deny.id, policyModel: "" });
    expect(h.seen).toHaveLength(0);
  });

  it("lets a connection-scoped, model-limited allow grant exactly its models", async () => {
    process.env.ONEGATE_CONNECTION_SCOPED_RULES = "1";
    const a = newAgent([]);
    const conn = h.store.createConnection({ kind: "app", vendor: "anthropic", name: `anthropic-app-${agentSeq}`, data: { apiKey: "anthropic-app-key" } });
    h.store.grantConnection(conn.id, "agent", a.id);
    h.store.createRule({
      scope: "agent",
      subjectId: a.id,
      integrationId: "anthropic",
      methods: ["*"],
      pathGlob: "/**",
      effect: "allow",
      models: ["claude-haiku-*"],
      connectionId: conn.id,
      connectionScope: "only",
    });
    const body = anthropicBody("claude-haiku-5-5");
    const ok = await callAnthropic(a.token, body);
    expect(ok.status).toBe(200);
    expect(h.seen[0].headers["x-api-key"]).toBe("anthropic-app-key");
    expect(h.seen[0].body).toBe(body);
    expect((await callAnthropic(a.token, anthropicBody("claude-opus-5-6"))).status).toBe(403);
    expect(h.seen).toHaveLength(1);
  });
});
