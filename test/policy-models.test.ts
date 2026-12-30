/**
 * Unit tests for model-conditioned rules in the policy engine (Rule.models):
 * ruleModelMatch / ruleMatches / evaluate / rulesConsultModel, the strict
 * model resolver the proxy feeds them (resolvePolicyModel), and the derived
 * surfaces that read a rule's model condition (LLM-mode badge, audit reason).
 */

import { describe, it, expect } from "vitest";
import {
  evaluate,
  passthroughDenyRule,
  ruleHasModelCondition,
  ruleMatches,
  ruleModelMatch,
  rulesConsultModel,
  type PolicyRequest,
} from "../src/policy.js";
import { evaluateMcpVirtual } from "../src/mcp-gateway.js";
import { POLICY_MODEL_MAX_LENGTH, extractRequestModel, resolvePolicyModel } from "../src/llm/usage.js";
import { deriveLlmMode, vendorAllowed } from "../src/llm/mode.js";
import { auditReason } from "../src/audit-meta.js";
import type { Agent, Rule } from "../src/types.js";

function agent(defaultPolicy: Agent["defaultPolicy"] = "deny-unmatched"): Agent {
  return { id: "ag_1", name: "test", tokenHash: "x", projectId: null, defaultPolicy, createdAt: "" };
}

let seq = 0;
function rule(partial: Partial<Rule>): Rule {
  return {
    id: `rl_${++seq}`,
    scope: "agent",
    subjectId: "ag_1",
    integrationId: "gemini",
    methods: ["*"],
    pathGlob: "/**",
    effect: "allow",
    createdAt: "",
    ...partial,
  };
}

const req = (model?: string | null, extra: Partial<PolicyRequest> = {}): PolicyRequest => ({
  integrationId: "gemini",
  method: "POST",
  path: "/v1beta/models/x:generateContent",
  ...(model === undefined ? {} : { model }),
  ...extra,
});

const FLASH_ONLY = ["gemini-*-flash*"];
const HOUR = 3600 * 1000;

describe("ruleModelMatch", () => {
  it("always passes for a rule without a model condition", () => {
    for (const effect of ["allow", "deny"] as const) {
      expect(ruleModelMatch({ effect }, undefined)).toBe(true);
      expect(ruleModelMatch({ effect, models: null }, null)).toBe(true);
      expect(ruleModelMatch({ effect, models: null }, "anything")).toBe(true);
    }
  });

  it("matches a known model against the globs, case-insensitively, for either effect", () => {
    for (const effect of ["allow", "deny"] as const) {
      expect(ruleModelMatch({ effect, models: FLASH_ONLY }, "gemini-2.5-flash")).toBe(true);
      expect(ruleModelMatch({ effect, models: FLASH_ONLY }, "Gemini-2.5-Flash-Lite")).toBe(true);
      expect(ruleModelMatch({ effect, models: FLASH_ONLY }, "gemini-2.5-pro")).toBe(false);
    }
  });

  it("fails closed on an unknown model: an allow does not match, a deny does", () => {
    for (const unknown of [undefined, null, ""]) {
      expect(ruleModelMatch({ effect: "allow", models: FLASH_ONLY }, unknown)).toBe(false);
      expect(ruleModelMatch({ effect: "deny", models: FLASH_ONLY }, unknown)).toBe(true);
    }
  });

  it("treats an empty (unreadable) condition as one no model satisfies", () => {
    expect(ruleHasModelCondition({ models: [] })).toBe(true);
    expect(ruleHasModelCondition({ models: null })).toBe(false);
    expect(ruleHasModelCondition({})).toBe(false);
    expect(ruleModelMatch({ effect: "allow", models: [] }, "gemini-2.5-flash")).toBe(false);
    expect(ruleModelMatch({ effect: "allow", models: [] }, undefined)).toBe(false);
    expect(ruleModelMatch({ effect: "deny", models: [] }, undefined)).toBe(true);
  });

  it("fails closed for a restricting rule whose stored globs are unreadable, even with a known model", () => {
    // [] only ever means "could not be read back": a deny or approval gate must
    // then cover every model instead of matching none.
    expect(ruleModelMatch({ effect: "deny", models: [] }, "claude-fable-5")).toBe(true);
    const req = { integrationId: "anthropic", method: "POST", path: "/v1/messages", model: "claude-fable-5" };
    const allowAll = rule({ integrationId: "anthropic" });
    const brokenDeny = rule({ integrationId: "anthropic", effect: "deny", models: [] });
    expect(evaluate(agent(), [allowAll, brokenDeny], req)).toMatchObject({ effect: "deny", ruleId: brokenDeny.id });
    const brokenGate = rule({ integrationId: "anthropic", effect: "deny", action: "require_approval", models: [] });
    const held = evaluate(agent(), [allowAll, brokenGate], req);
    expect(held.effect).toBe("deny");
    expect(held.ruleId).toBe(brokenGate.id);
    // And an unreadable allow still grants nothing.
    expect(evaluate(agent(), [rule({ integrationId: "anthropic", models: [] })], req).effect).toBe("deny");
  });
});

describe("ruleMatches with a model condition", () => {
  it("still requires integration, method and path to match", () => {
    const r = rule({ methods: ["POST"], pathGlob: "/v1beta/**", models: FLASH_ONLY });
    expect(ruleMatches(r, req("gemini-2.5-flash"))).toBe(true);
    expect(ruleMatches(r, req("gemini-2.5-flash", { method: "GET" }))).toBe(false);
    expect(ruleMatches(r, req("gemini-2.5-flash", { path: "/v1/other" }))).toBe(false);
    expect(ruleMatches(r, req("gemini-2.5-flash", { integrationId: "openai" }))).toBe(false);
    expect(ruleMatches(r, req("gemini-2.5-pro"))).toBe(false);
  });

  it("leaves a rule without models matching whatever the model is", () => {
    const r = rule({});
    expect(ruleMatches(r, req())).toBe(true);
    expect(ruleMatches(r, req(null))).toBe(true);
    expect(ruleMatches(r, req("gemini-2.5-pro"))).toBe(true);
  });

  it("combines with a host-qualified glob", () => {
    const r = rule({ pathGlob: "generativelanguage.googleapis.com/**", models: FLASH_ONLY });
    const host = "generativelanguage.googleapis.com";
    expect(ruleMatches(r, req("gemini-2.5-flash", { host }))).toBe(true);
    expect(ruleMatches(r, req("gemini-2.5-flash", { host: "other.example.com" }))).toBe(false);
    expect(ruleMatches(r, req("gemini-2.5-flash"))).toBe(false);
  });
});

describe("evaluate: allow with models", () => {
  const rules = [rule({ id: "flash", models: FLASH_ONLY })];

  it("allows a matching model and reports the verdict as model-conditioned", () => {
    expect(evaluate(agent(), rules, req("gemini-2.5-flash"))).toEqual({
      effect: "allow",
      ruleId: "flash",
      modelConditioned: true,
    });
  });

  it("falls to the default policy for another model (deny-unmatched)", () => {
    expect(evaluate(agent(), rules, req("gemini-2.5-pro"))).toEqual({
      effect: "deny",
      ruleId: null,
      modelConditioned: true,
    });
  });

  it("does not grant when the model is unknown (fail closed)", () => {
    for (const r of [req(), req(null)]) {
      expect(evaluate(agent(), rules, r)).toEqual({ effect: "deny", ruleId: null, modelConditioned: true });
    }
  });

  it("an allow-all agent is not restricted by an allow list: the default still allows", () => {
    expect(evaluate(agent("allow-all"), rules, req("gemini-2.5-pro"))).toEqual({
      effect: "allow",
      ruleId: null,
      modelConditioned: true,
    });
    expect(evaluate(agent("allow-all"), rules, req())).toMatchObject({ effect: "allow", ruleId: null });
  });

  it("a second, unconditioned allow still covers every model", () => {
    const both = [...rules, rule({ id: "any" })];
    expect(evaluate(agent(), both, req("gemini-2.5-pro"))).toMatchObject({ effect: "allow", ruleId: "any" });
    expect(evaluate(agent(), both, req())).toMatchObject({ effect: "allow", ruleId: "any" });
    expect(evaluate(agent(), both, req("gemini-2.5-flash"))).toMatchObject({ effect: "allow", ruleId: "flash" });
  });

  it("several globs are alternatives", () => {
    const multi = [rule({ id: "m", models: ["gemini-*-flash*", "gemini-embedding-*"] })];
    expect(evaluate(agent(), multi, req("gemini-embedding-001")).effect).toBe("allow");
    expect(evaluate(agent(), multi, req("gemini-2.5-pro")).effect).toBe("deny");
  });
});

describe("evaluate: deny with models", () => {
  const anthropicReq = (model?: string | null): PolicyRequest => ({
    integrationId: "anthropic",
    method: "POST",
    path: "/v1/messages",
    ...(model === undefined ? {} : { model }),
  });
  const rules = [
    rule({ id: "all", integrationId: "anthropic" }),
    rule({ id: "no-fable", integrationId: "anthropic", effect: "deny", models: ["claude-fable-*"] }),
  ];

  it("denies the named models and lets the rest through the allow", () => {
    expect(evaluate(agent(), rules, anthropicReq("claude-fable-5"))).toEqual({
      effect: "deny",
      ruleId: "no-fable",
      modelConditioned: true,
    });
    expect(evaluate(agent(), rules, anthropicReq("CLAUDE-FABLE-5-2"))).toMatchObject({ effect: "deny", ruleId: "no-fable" });
    expect(evaluate(agent(), rules, anthropicReq("claude-haiku-5-5"))).toEqual({
      effect: "allow",
      ruleId: "all",
      modelConditioned: true,
    });
  });

  it("denies when the model is unknown (fail closed), even for an allow-all agent", () => {
    expect(evaluate(agent(), rules, anthropicReq())).toMatchObject({ effect: "deny", ruleId: "no-fable" });
    expect(evaluate(agent("allow-all"), [rules[1]], anthropicReq(null))).toMatchObject({
      effect: "deny",
      ruleId: "no-fable",
    });
  });

  it("an allow-all agent keeps every other model", () => {
    expect(evaluate(agent("allow-all"), [rules[1]], anthropicReq("claude-opus-5-6"))).toEqual({
      effect: "allow",
      ruleId: null,
      modelConditioned: true,
    });
  });

  it("deny still beats a model-conditioned allow for the same model, in either order", () => {
    const a = rule({ id: "a", integrationId: "anthropic", models: ["claude-*"] });
    const d = rule({ id: "d", integrationId: "anthropic", effect: "deny", models: ["claude-fable-*"] });
    for (const order of [[a, d], [d, a]]) {
      expect(evaluate(agent(), order, anthropicReq("claude-fable-5"))).toMatchObject({ effect: "deny", ruleId: "d" });
      expect(evaluate(agent(), order, anthropicReq("claude-sonnet-5-6"))).toMatchObject({ effect: "allow", ruleId: "a" });
    }
  });

  it("does not touch another integration or a non-matching path", () => {
    expect(evaluate(agent("allow-all"), [rules[1]], { integrationId: "github", method: "GET", path: "/user" })).toEqual({
      effect: "allow",
      ruleId: null,
    });
    const scoped = rule({ id: "s", integrationId: "anthropic", pathGlob: "/v1/messages", effect: "deny", models: ["claude-fable-*"] });
    expect(
      evaluate(agent("allow-all"), [scoped], { integrationId: "anthropic", method: "GET", path: "/v1/models" }),
    ).toEqual({ effect: "allow", ruleId: null });
  });
});

describe("evaluate: require_approval with models", () => {
  const gate = rule({ id: "gate", effect: "deny", action: "require_approval", models: ["gemini-*-pro*"] });
  const base = rule({ id: "base" });

  it("holds the named models and lets the rest through", () => {
    expect(evaluate(agent(), [base, gate], req("gemini-2.5-pro"))).toEqual({
      effect: "deny",
      ruleId: "gate",
      requiresApproval: true,
      modelConditioned: true,
    });
    expect(evaluate(agent(), [base, gate], req("gemini-2.5-flash"))).toEqual({
      effect: "allow",
      ruleId: "base",
      modelConditioned: true,
    });
  });

  it("holds when the model is unknown: the gate is a restriction and cannot be dodged", () => {
    expect(evaluate(agent(), [base, gate], req())).toMatchObject({
      effect: "deny",
      ruleId: "gate",
      requiresApproval: true,
    });
  });

  it("an explicit deny still wins over the gate", () => {
    const deny = rule({ id: "deny", effect: "deny", models: ["gemini-2.5-pro"] });
    const v = evaluate(agent(), [gate, base, deny], req("gemini-2.5-pro"));
    expect(v).toMatchObject({ effect: "deny", ruleId: "deny" });
    expect(v.requiresApproval).toBeUndefined();
  });

  it("on its own grants nothing for another model", () => {
    expect(evaluate(agent(), [gate], req("gemini-2.5-flash"))).toEqual({
      effect: "deny",
      ruleId: null,
      modelConditioned: true,
    });
  });
});

describe("evaluate: leases with models", () => {
  const now = 1_000_000_000;
  const expired = new Date(now - HOUR).toISOString();
  const live = new Date(now + HOUR).toISOString();

  it("a live leased allow grants its models only", () => {
    const rules = [rule({ id: "leased", models: FLASH_ONLY, expiresAt: live, leaseTtlSeconds: 3600 })];
    expect(evaluate(agent(), rules, req("gemini-2.5-flash"), now)).toMatchObject({ effect: "allow", ruleId: "leased" });
    expect(evaluate(agent(), rules, req("gemini-2.5-pro"), now)).toMatchObject({ effect: "deny", ruleId: null });
  });

  it("a lapsed leased allow reports the lapse only for a model it covers", () => {
    const rules = [rule({ id: "leased", models: FLASH_ONLY, expiresAt: expired, leaseTtlSeconds: 3600 })];
    expect(evaluate(agent(), rules, req("gemini-2.5-flash"), now)).toEqual({
      effect: "deny",
      ruleId: null,
      lapsed: true,
      lapsedRuleId: "leased",
      lapsedExpiresAt: expired,
      modelConditioned: true,
    });
    const other = evaluate(agent(), rules, req("gemini-2.5-pro"), now);
    expect(other).toEqual({ effect: "deny", ruleId: null, modelConditioned: true });
    // Unknown model: the allow does not match, so there is nothing to renew.
    expect(evaluate(agent(), rules, req(), now).lapsed).toBeUndefined();
  });

  it("a live allow for the model wins over a lapsed one", () => {
    const rules = [
      rule({ id: "old", models: FLASH_ONLY, expiresAt: expired, leaseTtlSeconds: 3600 }),
      rule({ id: "new", models: ["gemini-2.5-flash"] }),
    ];
    expect(evaluate(agent(), rules, req("gemini-2.5-flash"), now)).toMatchObject({ effect: "allow", ruleId: "new" });
  });
});

describe("evaluate: connection scoping with models", () => {
  const on = { connectionScoping: true };

  it("a connection-scoped rule whose model does not match never holds the connection pending", () => {
    const rules = [rule({ id: "c", models: FLASH_ONLY, connectionId: "conn_a", connectionScope: "only" })];
    expect(evaluate(agent(), rules, req("gemini-2.5-pro"), Date.now(), on)).toEqual({
      effect: "deny",
      ruleId: null,
      modelConditioned: true,
    });
    expect(evaluate(agent(), rules, req("gemini-2.5-flash"), Date.now(), on)).toEqual({
      effect: "deny",
      ruleId: null,
      needsConnection: true,
      modelConditioned: true,
    });
    expect(
      evaluate(agent(), rules, req("gemini-2.5-flash", { connectionId: "conn_a" }), Date.now(), on),
    ).toMatchObject({ effect: "allow", ruleId: "c" });
    expect(
      evaluate(agent(), rules, req("gemini-2.5-flash", { connectionId: "conn_b" }), Date.now(), on),
    ).toEqual({ effect: "deny", ruleId: null });
  });

  it("an inert (flag off) connection-scoped rule does not make the verdict model-conditioned", () => {
    const rules = [rule({ id: "c", models: FLASH_ONLY, connectionId: "conn_a", connectionScope: "only" })];
    const off = { connectionScoping: false };
    expect(evaluate(agent(), rules, req("gemini-2.5-flash"), Date.now(), off)).toEqual({ effect: "deny", ruleId: null });
    expect(rulesConsultModel(rules, req(), off)).toBe(false);
    expect(rulesConsultModel(rules, req(), on)).toBe(true);
  });
});

describe("rulesConsultModel", () => {
  it("is false when no rule has a model condition", () => {
    expect(rulesConsultModel([], req())).toBe(false);
    expect(rulesConsultModel([rule({}), rule({ effect: "deny", pathGlob: "/admin/**" })], req())).toBe(false);
  });

  it("is true only when a model-conditioned rule applies to this integration, method and path", () => {
    const rules = [rule({ methods: ["POST"], pathGlob: "/v1beta/**", models: FLASH_ONLY })];
    expect(rulesConsultModel(rules, req())).toBe(true);
    expect(rulesConsultModel(rules, req(undefined, { method: "GET" }))).toBe(false);
    expect(rulesConsultModel(rules, req(undefined, { path: "/upload/v1beta/files" }))).toBe(false);
    expect(rulesConsultModel(rules, req(undefined, { integrationId: "github" }))).toBe(false);
  });
});

describe("callers that never know a model", () => {
  it("an MCP virtual path is not granted by a model-conditioned allow and is refused by a model-conditioned deny", () => {
    const mcpReq = { integrationId: "github", method: "POST", path: "/tools/get_me" };
    const grant = rule({ id: "g", integrationId: "github", pathGlob: "/tools/**", models: ["x-*"] });
    expect(evaluateMcpVirtual(agent(), [grant], mcpReq).effect).toBe("deny");
    const plain = rule({ id: "p", integrationId: "github", pathGlob: "/tools/**" });
    const deny = rule({ id: "d", integrationId: "github", effect: "deny", models: ["x-*"] });
    expect(evaluateMcpVirtual(agent(), [plain], mcpReq)).toMatchObject({ effect: "allow", ruleId: "p" });
    expect(evaluateMcpVirtual(agent(), [plain, deny], mcpReq)).toMatchObject({ effect: "deny", ruleId: "d" });
  });

  it("a host-qualified deny with models still refuses an opaque tunnel to that host", () => {
    const deny = rule({ id: "d", integrationId: "*", effect: "deny", pathGlob: "llm.example.com/**", models: ["x-*"] });
    expect(passthroughDenyRule([deny], "llm.example.com")?.id).toBe("d");
  });
});

describe("resolvePolicyModel", () => {
  const body = (v: unknown) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v));

  it("reads the bare model from a Gemini path, ignoring the :method suffix and the query", () => {
    expect(resolvePolicyModel("/v1beta/models/gemini-2.5-flash:generateContent", body({ contents: [] }))).toBe("gemini-2.5-flash");
    expect(resolvePolicyModel("/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse", body({ contents: [] }))).toBe(
      "gemini-2.5-flash",
    );
    expect(resolvePolicyModel("/v1beta/models/gemini-2.5-pro", undefined)).toBe("gemini-2.5-pro");
    // extractRequestModel (analytics) agrees on the bare name for the same path.
    expect(extractRequestModel("/v1beta/models/gemini-2.5-flash:generateContent", undefined)).toBe("gemini-2.5-flash");
  });

  it("reads the top-level model from a JSON body", () => {
    expect(resolvePolicyModel("/v1/messages", body({ model: "claude-sonnet-5-6", messages: [] }))).toBe("claude-sonnet-5-6");
    expect(resolvePolicyModel("/v1/chat/completions", body({ messages: [], model: " gpt-5-mini " }))).toBe("gpt-5-mini");
  });

  it("is not capped at the analytics scan size: a large body still yields its model", () => {
    const big = body({ model: "claude-sonnet-5-6", messages: [{ role: "user", content: "x".repeat(600 * 1024) }] });
    expect(extractRequestModel("/v1/messages", big)).toBeNull();
    expect(resolvePolicyModel("/v1/messages", big)).toBe("claude-sonnet-5-6");
  });

  it("drops Gemini's models/ resource prefix from a body model", () => {
    expect(resolvePolicyModel("/v1beta/cachedContents", body({ model: "models/gemini-2.5-flash" }))).toBe("gemini-2.5-flash");
    expect(resolvePolicyModel("/v1beta/models/gemini-embedding-001:embedContent", body({ model: "models/Gemini-Embedding-001" }))).toBe(
      "gemini-embedding-001",
    );
  });

  it("is null when the request names no model", () => {
    expect(resolvePolicyModel("/v1/models", undefined)).toBeNull();
    expect(resolvePolicyModel("/v1/messages", Buffer.alloc(0))).toBeNull();
    expect(resolvePolicyModel("/v1/messages", body({ messages: [] }))).toBeNull();
    expect(resolvePolicyModel("/v1/messages", body({ nested: { model: "x" }, tools: [{ model: "y" }], note: "model" }))).toBeNull();
    expect(resolvePolicyModel("/v1beta/tunedModels/mine:generateContent", body({ contents: [] }))).toBeNull();
  });

  it("is null for a body that is not a JSON object", () => {
    for (const raw of ["not json", '{"model": "a"', "[1,2]", '"claude"', "null", "42"]) {
      expect(resolvePolicyModel("/v1/messages", body(raw))).toBeNull();
    }
    // Even when the path names a model: the body is what an LLM vendor reads.
    expect(resolvePolicyModel("/v1beta/models/gemini-2.5-flash:generateContent", body("not json"))).toBeNull();
  });

  it("is null for a model that is not a usable string", () => {
    for (const model of [5, null, true, ["a"], { id: "a" }, "", "   ", "has space", "line\nbreak", "ünïcode", "models/"]) {
      expect(resolvePolicyModel("/v1/messages", body({ model }))).toBeNull();
    }
    expect(resolvePolicyModel("/v1/messages", body({ model: "m".repeat(POLICY_MODEL_MAX_LENGTH + 1) }))).toBeNull();
    expect(resolvePolicyModel("/v1/messages", body({ model: "m".repeat(POLICY_MODEL_MAX_LENGTH) }))).toHaveLength(
      POLICY_MODEL_MAX_LENGTH,
    );
  });

  it("is null when the body spells the model key more than once", () => {
    const dupes = [
      '{"model":"claude-haiku-5-5","model":"claude-fable-5"}',
      '{"model":"claude-haiku-5-5","messages":[],"Model":"claude-fable-5"}',
      '{"MODEL":"a","model":"a"}',
      '{"model":"claude-haiku-5-5","\\u006dodel":"claude-fable-5"}',
      '{ "model" : "a" , "x": {"k": "\\"}"}, "model"\n:\t"b" }',
    ];
    for (const raw of dupes) expect(resolvePolicyModel("/v1/messages", body(raw))).toBeNull();
  });

  it("is null for a model key in any other letter case, even alone (a case-sensitive vendor ignores it)", () => {
    const spoofs = [
      '{"Model":"claude-fable-5"}',
      '{"MODEL":"gpt-5-mini","prompt":{"id":"pmpt_1"}}',
      '{"\\u004dodel":"gpt-5-mini"}',
    ];
    for (const raw of spoofs) expect(resolvePolicyModel("/v1/messages", body(raw))).toBeNull();
  });

  it("is null when a top-level models key is present, in any letter case", () => {
    const withFallbacks = [
      { model: "google/gemini-2.5-flash", models: ["anthropic/claude-fable-5"], provider: { only: ["Anthropic"] } },
      { model: "google/gemini-2.5-flash", Models: ["anthropic/claude-fable-5"] },
      { model: "google/gemini-2.5-flash", MODELS: [] },
      { models: ["anthropic/claude-fable-5"] },
    ];
    for (const b of withFallbacks) expect(resolvePolicyModel("/api/v1/chat/completions", body(b))).toBeNull();
    // A nested `models` is not a top-level selector.
    expect(resolvePolicyModel("/api/v1/chat/completions", body({ model: "a/b", extra: { models: ["x"] } }))).toBe("a/b");
  });

  it("is null for a repeated models/ prefix, and reads a single one", () => {
    expect(resolvePolicyModel("/v1/chat/completions", body({ model: "models/gemini-2.5-flash" }))).toBe("gemini-2.5-flash");
    expect(resolvePolicyModel("/v1/chat/completions", body({ model: "models/models/gemini-2.5-flash" }))).toBeNull();
    expect(resolvePolicyModel("/v1/chat/completions", body({ model: "Models/MODELS/gemini-2.5-flash" }))).toBeNull();
  });

  it("reads the path model whatever the letter case of /models/", () => {
    expect(resolvePolicyModel("/v1beta/Models/gemini-2.5-pro:generateContent", body({ contents: [] }))).toBe("gemini-2.5-pro");
    // So a body cannot name a different model on a case-variant path.
    expect(resolvePolicyModel("/v1beta/MODELS/gemini-2.5-pro:generateContent", body({ model: "gemini-2.5-flash" }))).toBeNull();
  });

  it("is not fooled by model-looking text inside strings, nested values or escapes", () => {
    const raw = JSON.stringify({
      system: 'the "model": "claude-fable-5" is quoted here \\',
      metadata: { model: "nested" },
      list: ["model", { model: 1 }],
      "a long key that is certainly more than thirty characters": 1,
      model: "claude-haiku-5-5",
    });
    expect(resolvePolicyModel("/v1/messages", body(raw))).toBe("claude-haiku-5-5");
  });

  it("is null when the path and the body disagree", () => {
    expect(
      resolvePolicyModel("/v1beta/models/gemini-2.5-flash:generateContent", body({ model: "gemini-2.5-pro" })),
    ).toBeNull();
  });

  it("is null when the path names two different models, or an unusable one", () => {
    expect(resolvePolicyModel("/v1/projects/models/locations/x/models/gemini-2.5-pro:generateContent", undefined)).toBeNull();
    expect(resolvePolicyModel("/v1beta/models/gemini-2.5-flash/models/gemini-2.5-flash:x", undefined)).toBe("gemini-2.5-flash");
    expect(resolvePolicyModel("/v1beta/models/:generateContent", undefined)).toBeNull();
    expect(resolvePolicyModel("/v1beta/models/has space:generateContent", undefined)).toBeNull();
  });

  it("never takes a model from the query string", () => {
    expect(resolvePolicyModel("/v1/chat/completions?next=/models/gpt-5-mini", undefined)).toBeNull();
    expect(resolvePolicyModel("/v1/chat/completions?next=/models/gpt-5-mini", body({ model: "gpt-5" }))).toBe("gpt-5");
  });

  it("does not percent-decode the path a second time", () => {
    // The canonical path is already decoded once; a literal %2D stays literal.
    expect(resolvePolicyModel("/v1beta/models/gemini%2Dpro:generateContent", undefined)).toBe("gemini%2Dpro");
  });
});

describe("LLM-mode badge with model conditions", () => {
  it("a deny limited to some models does not block the vendor", () => {
    const rules = [
      { integrationId: "anthropic", effect: "allow" as const },
      { integrationId: "anthropic", effect: "deny" as const, models: ["claude-fable-*"] },
    ];
    expect(vendorAllowed("anthropic", rules, false)).toBe(true);
    expect(vendorAllowed("anthropic", [rules[1]], true)).toBe(true);
    expect(vendorAllowed("anthropic", [rules[1]], false)).toBe(false);
  });

  it("an allow limited to some models still makes the vendor usable", () => {
    const rules = [{ integrationId: "gemini", effect: "allow" as const, models: FLASH_ONLY }];
    expect(vendorAllowed("gemini", rules, false)).toBe(true);
    expect(deriveLlmMode({ enabled: true, connectionVendors: ["gemini"], rules, defaultAllow: false })).toBe("managed");
  });

  it("a deny with no model condition (null) still blocks", () => {
    expect(vendorAllowed("gemini", [{ integrationId: "gemini", effect: "deny" as const, models: null }], true)).toBe(false);
  });
});

describe("auditReason for a model-conditioned deny", () => {
  it("names the model an explicit rule refused", () => {
    expect(auditReason({ decision: "deny", ruleId: "rl_x", status: 403, policyModel: "claude-fable-5" })).toBe(
      'Blocked by OneGate: rule rl_x refuses the requested model "claude-fable-5".',
    );
  });

  it("names the model no allow rule covered", () => {
    expect(auditReason({ decision: "deny", ruleId: null, status: 403, policyModel: "gemini-2.5-pro" })).toMatch(
      /no allow rule covers the requested model "gemini-2.5-pro".*limited to specific models/,
    );
  });

  it("says so when the model could not be determined", () => {
    expect(auditReason({ decision: "deny", ruleId: "rl_x", status: 403, policyModel: "" })).toMatch(
      /rule rl_x refuses a request whose model could not be determined \(model-restricted rules fail closed\)/,
    );
    expect(auditReason({ decision: "deny", ruleId: null, status: 403, policyModel: "" })).toMatch(
      /no allow rule covers a request whose model could not be determined/,
    );
  });

  it("is unchanged when no model-conditioned rule took part", () => {
    expect(auditReason({ decision: "deny", ruleId: "rl_x", status: 403, policyModel: null })).toBe(
      "Blocked by OneGate: an explicit deny rule matched (rule rl_x).",
    );
    expect(auditReason({ decision: "deny", ruleId: null, status: 403 })).toMatch(/no allow rule matches this agent/);
  });
});
