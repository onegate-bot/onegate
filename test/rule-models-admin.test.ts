/**
 * A rule's model condition on the operator and agent surfaces: the admin API
 * (create, list, validation), the `onegate rules` CLI (--models, the MODELS
 * column), the agent-facing check_access tool and discovery payload, and the
 * LLM-mode badge.
 */

import { describe, it, expect, beforeAll, afterAll, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startAdmin, type AdminHarness } from "./admin-harness.js";
import { setJsonMode } from "../src/cli/output.js";
import { main } from "../src/cli.js";
import { TOOLS_BY_NAME, checkAccess } from "../src/mcp-tools.js";
import { buildDiscovery } from "../src/discovery.js";
import type { Agent } from "../src/types.js";

const GEMINI_HOST = "generativelanguage.googleapis.com";
const ANTHROPIC_HOST = "api.anthropic.com";

let h: AdminHarness;
let dir: string;
let agent: Agent;
let logs: string[];
let errs: string[];
let spies: Array<{ mockRestore(): void }>;

beforeAll(async () => {
  h = await startAdmin();
  agent = h.store.createAgent("research-agent", { defaultPolicy: "deny-unmatched" }).agent;

  // The CLI talks to the same admin server.
  dir = mkdtempSync(join(tmpdir(), "og-rule-models-cli-"));
  process.env.ONEGATE_DATA = dir;
  process.env.ONEGATE_ADMIN_URL = h.base;
  process.env.ONEGATE_ADMIN_TOKEN = h.token;
  logs = [];
  errs = [];
  spies = [
    vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => void logs.push(a.join(" "))),
    vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => void errs.push(a.join(" "))),
    vi.spyOn(process.stdout, "write").mockImplementation(((chunk: unknown) => {
      logs.push(String(chunk));
      return true;
    }) as never),
    vi.spyOn(process, "exit").mockImplementation((() => {
      throw new Error("__exit__");
    }) as never),
  ];
});

afterAll(async () => {
  for (const s of spies) s.mockRestore();
  await h.close();
  delete process.env.ONEGATE_DATA;
  delete process.env.ONEGATE_ADMIN_URL;
  delete process.env.ONEGATE_ADMIN_TOKEN;
  rmSync(dir, { recursive: true, force: true });
});

async function cli(...argv: string[]): Promise<{ out: string; err: string }> {
  logs = [];
  errs = [];
  setJsonMode(false);
  try {
    await main(argv);
  } catch (e) {
    if ((e as Error).message !== "__exit__") throw e;
  }
  return { out: logs.join("\n"), err: errs.join("\n") };
}

const base = (extra: Record<string, unknown> = {}) => ({
  scope: "agent",
  subjectId: agent.id,
  integrationId: "gemini",
  effect: "allow",
  ...extra,
});

/** Runs `fn` against a store holding only the given rules, then removes them. */
async function withRules<T>(bodies: Array<Record<string, unknown>>, fn: (ids: string[]) => T | Promise<T>): Promise<T> {
  const ids: string[] = [];
  for (const body of bodies) {
    const r = await h.api("POST", "/api/rules", body);
    expect(r.status).toBe(201);
    ids.push(r.json.id);
  }
  try {
    return await fn(ids);
  } finally {
    for (const id of ids) await h.api("DELETE", `/api/rules/${id}`);
  }
}

describe("POST /api/rules with models", () => {
  it("creates a model-conditioned rule, canonicalized, and lists it", async () => {
    const r = await h.api("POST", "/api/rules", base({ models: [" Gemini-*-Flash* ", "gemini-*-flash*", "gemini-embedding-001"] }));
    expect(r.status).toBe(201);
    expect(r.json.models).toEqual(["gemini-*-flash*", "gemini-embedding-001"]);
    expect(r.json.effect).toBe("allow");

    const listed = (await h.api("GET", "/api/rules")).json as Array<{ id: string; models: string[] | null }>;
    expect(listed.find((x) => x.id === r.json.id)?.models).toEqual(["gemini-*-flash*", "gemini-embedding-001"]);
    await h.api("DELETE", `/api/rules/${r.json.id}`);
  });

  it("leaves models null when it is omitted or null", async () => {
    for (const extra of [{}, { models: null }]) {
      const r = await h.api("POST", "/api/rules", base(extra));
      expect(r.status).toBe(201);
      expect(r.json.models).toBeNull();
      await h.api("DELETE", `/api/rules/${r.json.id}`);
    }
  });

  it("combines with deny, require_approval, a lease, methods and a path", async () => {
    const deny = await h.api("POST", "/api/rules", base({ integrationId: "anthropic", effect: "deny", models: ["claude-fable-*"] }));
    expect(deny.status).toBe(201);
    expect(deny.json).toMatchObject({ effect: "deny", models: ["claude-fable-*"], action: null });

    const gate = await h.api(
      "POST",
      "/api/rules",
      base({ effect: "deny", action: "require_approval", models: ["gemini-*-pro*"], methods: ["post"], pathGlob: "/v1beta/**" }),
    );
    expect(gate.status).toBe(201);
    expect(gate.json).toMatchObject({ effect: "deny", action: "require_approval", models: ["gemini-*-pro*"], methods: ["POST"] });

    const leased = await h.api("POST", "/api/rules", base({ models: ["gemini-*-flash*"], ttlSeconds: 3600 }));
    expect(leased.status).toBe(201);
    expect(leased.json.leaseTtlSeconds).toBe(3600);
    expect(leased.json.models).toEqual(["gemini-*-flash*"]);

    for (const r of [deny, gate, leased]) await h.api("DELETE", `/api/rules/${r.json.id}`);
  });

  it("refuses a malformed list with 400 invalid_models and stores nothing", async () => {
    const before = h.store.listRules().length;
    const bad: unknown[] = [
      [],
      "gemini-*",
      [""],
      ["  "],
      ["ok", 5],
      ["has space"],
      ["bad?char"],
      ["a".repeat(129)],
      Array.from({ length: 33 }, (_, i) => `m-${i}`),
      {},
    ];
    for (const models of bad) {
      const r = await h.api("POST", "/api/rules", base({ models }));
      expect(r.status).toBe(400);
      expect(r.json.error).toBe("invalid_models");
      expect(typeof r.json.message).toBe("string");
    }
    expect(h.store.listRules().length).toBe(before);
  });

  it("refuses models on the * wildcard and on a non-LLM integration", async () => {
    const before = h.store.listRules().length;
    const star = await h.api("POST", "/api/rules", base({ integrationId: "*", effect: "deny", models: ["claude-fable-*"] }));
    expect(star.status).toBe(400);
    expect(star.json.error).toBe("invalid_models");
    expect(star.json.message).toMatch(/specific LLM integration/);

    const app = await h.api("POST", "/api/rules", base({ integrationId: "github", models: ["gpt-*"] }));
    expect(app.status).toBe(400);
    expect(app.json.error).toBe("invalid_models");
    expect(app.json.message).toMatch(/"github" is not one/);
    expect(h.store.listRules().length).toBe(before);
  });

  it("still reports an unknown integration before looking at models", async () => {
    const r = await h.api("POST", "/api/rules", base({ integrationId: "nope", models: ["x-*"] }));
    expect(r.status).toBe(400);
    expect(r.json.error).toBe("unknown_integration");
  });

  it("accepts models on every built-in LLM vendor", async () => {
    for (const integrationId of ["anthropic", "openai", "gemini", "openrouter", "deepseek", "typesafe"]) {
      const r = await h.api("POST", "/api/rules", base({ integrationId, models: ["some-model-*"] }));
      expect(r.status).toBe(201);
      await h.api("DELETE", `/api/rules/${r.json.id}`);
    }
  });
});

describe("onegate rules --models", () => {
  const addArgs = (...extra: string[]) => [
    "rules",
    "add",
    "--scope",
    "agent",
    "--subject",
    agent.id,
    "--integration",
    "gemini",
    "--effect",
    "allow",
    ...extra,
  ];

  it("creates a model-conditioned rule and prints the condition", async () => {
    const { out, err } = await cli(...addArgs("--models", "Gemini-*-Flash*, gemini-embedding-001"));
    expect(err).toBe("");
    expect(out).toMatch(/^Rule rl_\w+: allow agent:\S+ -> gemini \* \/\*\* \[models gemini-\*-flash\*,gemini-embedding-001\]$/);
    const created = h.store.listRules().at(-1)!;
    expect(created.models).toEqual(["gemini-*-flash*", "gemini-embedding-001"]);
    h.store.deleteRule(created.id);
  });

  it("returns models in --json output, null for a rule without them", async () => {
    const limited = JSON.parse((await cli("--json", ...addArgs("--models", "gemini-*-flash*"))).out);
    expect(limited.models).toEqual(["gemini-*-flash*"]);
    const plain = JSON.parse((await cli("--json", ...addArgs())).out);
    expect(plain.models).toBeNull();
    const listed = JSON.parse((await cli("--json", "rules", "list")).out) as Array<{ id: string; models: string[] | null }>;
    expect(listed.find((r) => r.id === limited.id)?.models).toEqual(["gemini-*-flash*"]);
    h.store.deleteRule(limited.id);
    h.store.deleteRule(plain.id);
  });

  it("prints no models suffix for a rule without them", async () => {
    const { out } = await cli(...addArgs());
    expect(out).not.toContain("[models");
    h.store.deleteRule(h.store.listRules().at(-1)!.id);
  });

  it("shows a MODELS column just before LEASE, with - for a rule without a condition", async () => {
    const limited = JSON.parse((await cli("--json", ...addArgs("--models", "gemini-*-flash*,gemini-embedding-001"))).out);
    const plain = JSON.parse((await cli("--json", ...addArgs("--path", "/v1beta/files/**"))).out);
    const { out } = await cli("rules", "list");
    const [header, ...rows] = out.split("\n");
    expect(header.trim().split(/\s+/)).toEqual([
      "ID",
      "SCOPE",
      "SUBJECT",
      "INTEGRATION",
      "METHODS",
      "PATH",
      "EFFECT",
      "ACTION",
      "CONNECTION",
      "ORIGIN",
      "MODELS",
      "LEASE",
    ]);
    const cells = (id: string) => rows.find((l) => l.startsWith(id))!.trim().split(/\s+/);
    expect(cells(limited.id)[10]).toBe("gemini-*-flash*,gemini-embedding-001");
    expect(cells(plain.id)[10]).toBe("-");
    expect(cells(plain.id)[5]).toBe("/v1beta/files/**");
    h.store.deleteRule(limited.id);
    h.store.deleteRule(plain.id);
  });

  it("marks a rule whose stored condition is unreadable instead of showing it as unconditioned", async () => {
    const rule = h.store.createRule({
      scope: "agent",
      subjectId: agent.id,
      integrationId: "gemini",
      methods: ["*"],
      pathGlob: "/**",
      effect: "allow",
      models: ["gemini-*-flash*"],
    });
    h.store.clusterInternals().db.prepare("UPDATE rules SET models = 'oops' WHERE id = ?").run(rule.id);
    const { out } = await cli("rules", "list");
    expect(out.split("\n").find((l) => l.startsWith(rule.id))).toContain("(none match)");
    h.store.deleteRule(rule.id);
  });

  it("rejects a malformed --models locally, before calling the API", async () => {
    const before = h.store.listRules().length;
    for (const bad of ["", "gemini flash", "a,,b", "bad?glob"]) {
      const { err } = await cli(...addArgs("--models", bad));
      expect(err).toMatch(/invalid --models/);
    }
    expect(h.store.listRules().length).toBe(before);
  });

  it("surfaces the server's refusal for a non-LLM integration", async () => {
    const { err } = await cli(
      "rules",
      "add",
      "--scope",
      "agent",
      "--subject",
      agent.id,
      "--integration",
      "github",
      "--effect",
      "deny",
      "--models",
      "gpt-*",
    );
    expect(err).toMatch(/models only applies to LLM integrations/);
  });

  it("documents --models in the usage text", async () => {
    const { err } = await cli("rules", "add");
    expect(err).toContain("[--models <glob,glob>]");
  });
});

describe("check_access with model-conditioned rules", () => {
  const check = (input: { host?: string; method?: string; path?: string; model?: string }) =>
    checkAccess(h.store, h.registry, agent, {
      host: GEMINI_HOST,
      port: 443,
      method: "POST",
      path: "/v1beta/models/gemini-2.5-flash:generateContent",
      ...input,
    });

  it("never reports a model-limited allow as access when no model is known", async () => {
    await withRules([base({ models: ["gemini-*-flash*"] })], () => {
      const r = check({ path: "/v1beta/openai/chat/completions" });
      expect(r).toMatchObject({ decision: "denied", reason: "default_deny", ruleId: null, modelConditioned: true, model: null });
      expect(r.modelHint).toMatch(/Pass "model"/);
    });
  });

  it("answers for the model given, or the one in a Gemini path", async () => {
    await withRules([base({ models: ["gemini-*-flash*"] })], ([id]) => {
      expect(check({})).toMatchObject({ decision: "allowed", reason: "rule_allow", ruleId: id, model: "gemini-2.5-flash", modelConditioned: true });
      expect(check({}).modelHint).toBeUndefined();
      expect(check({ path: "/v1beta/models/gemini-2.5-pro:generateContent" })).toMatchObject({
        decision: "denied",
        reason: "default_deny",
        model: "gemini-2.5-pro",
      });
      expect(check({ path: "/v1beta/openai/chat/completions", model: "gemini-2.5-flash-lite" })).toMatchObject({
        decision: "allowed",
        ruleId: id,
        model: "gemini-2.5-flash-lite",
      });
      expect(check({ path: "/v1beta/openai/chat/completions", model: "gemini-2.5-pro" })).toMatchObject({ decision: "denied" });
    });
  });

  it("resolves the given model like the proxy resolves a body (models/ prefix, ambiguity)", async () => {
    await withRules([base({ models: ["gemini-*-flash*"] })], ([id]) => {
      // Same answer as the proxy gives a body of {"model":"models/gemini-2.5-flash"}.
      expect(check({ model: "models/gemini-2.5-flash" })).toMatchObject({ decision: "allowed", ruleId: id, model: "gemini-2.5-flash" });
      expect(check({ path: "/v1beta/cachedContents", model: "models/gemini-2.5-flash" })).toMatchObject({
        decision: "allowed",
        ruleId: id,
        model: "gemini-2.5-flash",
      });
      expect(check({ path: "/v1beta/cachedContents", model: "models/models/gemini-2.5-flash" })).toMatchObject({
        decision: "denied",
        model: null,
      });
      expect(check({ path: "/v1beta/cachedContents", model: "has space" })).toMatchObject({ decision: "denied", model: null });
    });
  });

  it("treats a model that contradicts the path as unknown", async () => {
    await withRules([base({ models: ["gemini-*-flash*"] })], () => {
      const r = check({ path: "/v1beta/models/gemini-2.5-pro:generateContent", model: "gemini-2.5-flash" });
      expect(r).toMatchObject({ decision: "denied", model: null });
      expect(r.modelHint).toBeDefined();
    });
  });

  it("reports a model-limited deny, and fails closed without a model", async () => {
    const rules = [
      base({ integrationId: "anthropic" }),
      base({ integrationId: "anthropic", effect: "deny", models: ["claude-fable-*"] }),
    ];
    await withRules(rules, ([allowId, denyId]) => {
      const at = { host: ANTHROPIC_HOST, path: "/v1/messages" };
      expect(check({ ...at, model: "claude-fable-5" })).toMatchObject({ decision: "denied", reason: "rule_deny", ruleId: denyId });
      expect(check({ ...at, model: "claude-haiku-5-5" })).toMatchObject({ decision: "allowed", ruleId: allowId, modelConditioned: true });
      expect(check(at)).toMatchObject({ decision: "denied", reason: "rule_deny", ruleId: denyId, model: null });
    });
  });

  it("reports a model-limited approval gate", async () => {
    const rules = [base(), base({ effect: "deny", action: "require_approval", models: ["gemini-*-pro*"] })];
    await withRules(rules, ([, gateId]) => {
      expect(check({ path: "/v1beta/models/gemini-2.5-pro:generateContent" })).toMatchObject({
        decision: "needs_approval",
        reason: "requires_approval",
        ruleId: gateId,
        model: "gemini-2.5-pro",
      });
      expect(check({})).toMatchObject({ decision: "allowed" });
    });
  });

  it("adds nothing to the answer when no model-conditioned rule applies", async () => {
    await withRules([base()], ([id]) => {
      const r = check({ model: "gemini-2.5-pro" });
      expect(r).toMatchObject({ decision: "allowed", ruleId: id });
      expect(r).not.toHaveProperty("modelConditioned");
      expect(r).not.toHaveProperty("model");
      expect(r).not.toHaveProperty("modelHint");
    });
  });

  it("validates the tool's model argument and passes it through", async () => {
    const tool = TOOLS_BY_NAME.get("check_access")!;
    const ctx = { store: h.store, registry: h.registry, agent, mintConnectLink: () => ({ status: 500, payload: {} }) };
    for (const model of [5, "has space", "x".repeat(257), "line\nbreak"]) {
      const r = tool.run(ctx, { host: GEMINI_HOST, model });
      expect(r.isError).toBe(true);
      expect(r.structured.error).toBe("invalid_arguments");
    }
    await withRules([base({ models: ["gemini-*-flash*"] })], () => {
      const args = { host: GEMINI_HOST, method: "POST", path: "/v1beta/openai/chat/completions" };
      expect(tool.run(ctx, { ...args, model: "gemini-2.5-flash" }).structured).toMatchObject({ decision: "allowed" });
      expect(tool.run(ctx, { ...args, model: "gemini-2.5-pro" }).structured).toMatchObject({ decision: "denied" });
      expect(tool.run(ctx, args).structured).toMatchObject({ decision: "denied", modelConditioned: true });
    });
    expect((tool.inputSchema as { properties: Record<string, unknown> }).properties).toHaveProperty("model");
  });
});

describe("discovery with model-conditioned rules", () => {
  it("does not advertise a model-limited allow as plain access, and flags the integration", async () => {
    h.store.setCredential("gemini", "Gemini key", { apiKey: "test-key" });
    const entry = () => buildDiscovery(h.store, h.registry, agent).integrations.find((i) => i.id === "gemini")!;

    await withRules([base({ models: ["gemini-*-flash*"] })], () => {
      expect(entry()).toMatchObject({ access: "denied", modelRestricted: true });
    });
    await withRules([base(), base({ effect: "deny", models: ["gemini-*-pro*"] })], () => {
      expect(entry()).toMatchObject({ access: "denied", modelRestricted: true });
    });
    await withRules([base()], () => {
      expect(entry().access).toBe("allowed");
      expect(entry()).not.toHaveProperty("modelRestricted");
    });
    h.store.deleteCredential("gemini");
  });
});

describe("LLM-mode badge on /api/agents", () => {
  it("does not read a model-limited deny as blocking the vendor", async () => {
    const conn = h.store.createConnection({ kind: "llm", vendor: "anthropic", name: "claude-key", data: { apiKey: "test-key" } });
    h.store.setAgentLlmConfig(agent.id, { enabled: true, strategy: "fallback", connectionIds: [conn.id] });
    const mode = async () =>
      ((await h.api("GET", "/api/agents")).json as Array<{ id: string; llmMode: string }>).find((a) => a.id === agent.id)!.llmMode;

    await withRules(
      [base({ integrationId: "anthropic" }), base({ integrationId: "anthropic", effect: "deny", models: ["claude-fable-*"] })],
      async () => expect(await mode()).toBe("managed"),
    );
    await withRules([base({ integrationId: "anthropic" }), base({ integrationId: "anthropic", effect: "deny" })], async () =>
      expect(await mode()).toBe("blocked"),
    );
  });
});
