/**
 * Unit tests for the MCP tools (src/mcp-tools.ts): the read-only access check
 * against the same policy engine the proxy uses, argument validation, and the
 * agent scoping of every tool.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { Store } from "../src/store/db.js";
import { Registry } from "../src/integrations/types.js";
import { TOOLS_BY_NAME, checkAccess, parseHostArg, type SelfMintOutcome, type ToolContext } from "../src/mcp-tools.js";
import type { Agent } from "../src/types.js";

const VENDOR = "api.vendor.example";
const SELF_HOSTED = "git.self.example";

let store: Store;
let registry: Registry;
let agent: Agent;
let mints: Array<Record<string, unknown>>;
let mintOutcome: SelfMintOutcome;

function ctx(a: Agent = agent): ToolContext {
  return {
    store,
    registry,
    agent: a,
    mintConnectLink: (input) => {
      mints.push(input);
      return mintOutcome;
    },
  };
}

function run(name: string, args: Record<string, unknown> = {}, a: Agent = agent) {
  const tool = TOOLS_BY_NAME.get(name);
  if (!tool) throw new Error(`no tool ${name}`);
  return tool.run(ctx(a), args);
}

function access(input: Partial<{ host: string; port: number; method: string; path: string; connection: string }>, a = agent) {
  return checkAccess(store, registry, a, { host: VENDOR, port: 443, method: "GET", path: "/", ...input });
}

function allow(integrationId = "vendor", extra: Record<string, unknown> = {}) {
  return store.createRule({
    scope: "agent",
    subjectId: agent.id,
    integrationId,
    methods: ["*"],
    pathGlob: "/**",
    effect: "allow",
    ...extra,
  });
}

beforeEach(() => {
  store = new Store(":memory:");
  registry = new Registry();
  registry.register({
    id: "vendor",
    title: "Vendor",
    hosts: [VENDOR],
    credentialFields: [{ key: "apiKey", label: "API key", secret: true }],
    inject() {},
  });
  registry.register({
    id: "llmvendor",
    title: "LLM Vendor",
    hosts: ["api.llm.example"],
    credentialFields: [{ key: "apiKey", label: "API key", secret: true }],
    llm: { vendor: "llmvendor", inject() {} },
    inject() {},
  });
  registry.register({
    id: "selfhost",
    title: "Self-hosted",
    hosts: ["selfhost.example.com"],
    credentialFields: [{ key: "token", label: "Token", secret: true }],
    supportsInstanceOrigin: true,
    inject() {},
  });
  registry.setInstanceOriginLookup((host) => store.instanceOriginClaimFor(host));
  agent = store.createAgent("bot", { defaultPolicy: "deny-unmatched" }).agent;
  mints = [];
  mintOutcome = { status: 201, payload: { token: "t", url: "https://gw.example/connect/vendor/t", expiresAt: "2030-01-01T00:00:00.000Z" } };
});

afterEach(() => {
  store.close();
  delete process.env.ONEGATE_CONNECTION_SCOPED_RULES;
});

describe("parseHostArg", () => {
  it("accepts a host, a host:port and a trailing dot, case-insensitively", () => {
    expect(parseHostArg("API.Vendor.Example")).toEqual({ host: VENDOR, port: 443 });
    expect(parseHostArg(" api.vendor.example:8443 ")).toEqual({ host: VENDOR, port: 8443 });
    expect(parseHostArg("api.vendor.example.")).toEqual({ host: VENDOR, port: 443 });
  });
  it("rejects bad ports, traversal, odd characters and empty hosts", () => {
    for (const bad of ["a.example:0", "a.example:99999", "a.example:x", "../etc", "a b", "", ":443", "a/b", "x".repeat(254)]) {
      expect(parseHostArg(bad)).toBeNull();
    }
  });
});

describe("checkAccess", () => {
  it("reports OneGate's own endpoint as allowed and local", () => {
    const r = access({ host: "onegate.internal" });
    expect(r).toMatchObject({ decision: "allowed", reason: "onegate_self_service", interception: "local" });
  });

  it("refuses a target that does not canonicalize to an absolute path", () => {
    expect(access({ path: "*" })).toMatchObject({ decision: "denied", reason: "invalid_path" });
  });

  it("reports an unclaimed host as an opaque passthrough, or denied by a host rule", () => {
    expect(access({ host: "unclaimed.example" })).toMatchObject({
      decision: "allowed",
      reason: "passthrough",
      interception: "passthrough",
      integrationId: null,
    });
    const deny = store.createRule({
      scope: "agent",
      subjectId: agent.id,
      integrationId: "*",
      methods: ["*"],
      pathGlob: "unclaimed.example/**",
      effect: "deny",
    });
    expect(access({ host: "unclaimed.example" })).toMatchObject({
      decision: "denied",
      reason: "passthrough_denied",
      ruleId: deny.id,
    });
  });

  it("treats a claimed host on a non-443 port as passthrough, like the proxy", () => {
    expect(access({ port: 8443 })).toMatchObject({ reason: "passthrough", interception: "passthrough" });
  });

  it("denies by default, by explicit rule, and holds require_approval", () => {
    expect(access({})).toMatchObject({ decision: "denied", reason: "default_deny", integrationId: "vendor", ruleId: null });

    store.setCredential("vendor", "main", { apiKey: "k" });
    allow();
    const deny = store.createRule({
      scope: "agent",
      subjectId: agent.id,
      integrationId: "vendor",
      methods: ["DELETE"],
      pathGlob: "/**",
      effect: "deny",
    });
    expect(access({ method: "DELETE", path: "/x" })).toMatchObject({ decision: "denied", reason: "rule_deny", ruleId: deny.id });

    const gate = store.createRule({
      scope: "agent",
      subjectId: agent.id,
      integrationId: "vendor",
      methods: ["POST"],
      pathGlob: "/issues/**",
      effect: "allow",
      action: "require_approval",
    });
    const held = access({ method: "POST", path: "/issues/1" });
    expect(held).toMatchObject({ decision: "needs_approval", reason: "requires_approval", ruleId: gate.id });
    // Read-only: no approval was recorded.
    expect(store.listApprovals(agent.id)).toHaveLength(0);
  });

  it("reports a lapsed access lease", () => {
    store.setCredential("vendor", "main", { apiKey: "k" });
    allow("vendor", { expiresAt: new Date(Date.now() - 1000).toISOString(), leaseTtlSeconds: 60 });
    expect(access({})).toMatchObject({ decision: "denied", reason: "lease_expired" });
  });

  it("allows with the legacy credential, and says when no credential is connected", () => {
    const rule = allow();
    expect(access({ path: "/a/%2e%2e/b?q=1" })).toMatchObject({
      decision: "denied",
      reason: "no_credential",
      ruleId: rule.id,
      path: "/b?q=1",
    });
    store.setCredential("vendor", "main", { apiKey: "k" });
    expect(access({})).toMatchObject({ decision: "allowed", reason: "rule_allow", ruleId: rule.id });
  });

  it("reports default_allow for an allow-all agent", () => {
    const open = store.createAgent("open", { defaultPolicy: "allow-all" }).agent;
    store.setCredential("vendor", "main", { apiKey: "k" });
    expect(access({}, open)).toMatchObject({ decision: "allowed", reason: "default_allow", ruleId: null });
  });

  it("names the app connection the proxy would use, and refuses bad selections", () => {
    allow();
    const mine = store.createConnection({ kind: "app", vendor: "vendor", name: "Mine", data: { apiKey: "a" } });
    store.grantConnection(mine.id, "agent", agent.id);
    const other = store.createConnection({ kind: "app", vendor: "vendor", name: "Other", data: { apiKey: "b" } });

    expect(access({})).toMatchObject({ decision: "allowed", connection: { id: mine.id, name: "Mine" } });
    expect(access({ connection: "Mine" })).toMatchObject({ decision: "allowed", connection: { id: mine.id } });
    expect(access({ connection: "nope" })).toMatchObject({ decision: "denied", reason: "unknown_connection" });
    expect(access({ connection: other.id })).toMatchObject({ decision: "denied", reason: "connection_not_granted" });

    store.setConnectionActive(mine.id, false, "test");
    expect(access({})).toMatchObject({ decision: "denied", reason: "connection_inactive" });
  });

  it("reports connection_not_granted when named connections exist but none is granted", () => {
    allow();
    store.createConnection({ kind: "app", vendor: "vendor", name: "Someone else", data: { apiKey: "b" } });
    expect(access({})).toMatchObject({ decision: "denied", reason: "connection_not_granted" });
  });

  it("runs phase 2 for a connect-wizard rule pinned to one connection", () => {
    const pinned = store.createConnection({ kind: "app", vendor: "vendor", name: "Pinned", data: { apiKey: "a" } });
    const second = store.createConnection({ kind: "app", vendor: "vendor", name: "Second", data: { apiKey: "b" } });
    store.grantConnection(pinned.id, "agent", agent.id);
    store.grantConnection(second.id, "agent", agent.id);
    const wizardRule = allow("vendor", { connectionId: pinned.id, connectionScope: "only", connectionScopeEnforced: true });

    expect(access({ connection: "Pinned" })).toMatchObject({
      decision: "allowed",
      ruleId: wizardRule.id,
      connection: { id: pinned.id },
    });
    // The pinned rule never reaches another connection.
    expect(access({ connection: "Second" })).toMatchObject({ decision: "denied", reason: "default_deny" });
    // A resolution failure during phase 2 is reported as such.
    expect(access({ connection: "ghost" })).toMatchObject({ decision: "denied", reason: "unknown_connection" });
  });

  it("applies a connection-scoped deny after an allow (final phase-2 check)", () => {
    const conn = store.createConnection({ kind: "app", vendor: "vendor", name: "Prod", data: { apiKey: "a" } });
    store.grantConnection(conn.id, "agent", agent.id);
    allow();
    const deny = store.createRule({
      scope: "agent",
      subjectId: agent.id,
      integrationId: "vendor",
      methods: ["*"],
      pathGlob: "/admin/**",
      effect: "deny",
      connectionId: conn.id,
      connectionScope: "only",
      connectionScopeEnforced: true,
    });
    expect(access({ path: "/admin/x" })).toMatchObject({ decision: "denied", reason: "rule_deny", ruleId: deny.id });
    expect(access({ path: "/ok" })).toMatchObject({ decision: "allowed" });
    // Resolution failure on the final check path.
    expect(access({ path: "/admin/x", connection: "ghost" })).toMatchObject({ reason: "unknown_connection" });
  });

  it("answers from the policy verdict alone for LLM vendors", () => {
    allow("llmvendor");
    expect(access({ host: "api.llm.example" })).toMatchObject({
      decision: "allowed",
      integrationId: "llmvendor",
      reason: "rule_allow",
    });
  });

  it("resolves a self-managed instance origin to its own connection", () => {
    allow("selfhost");
    const conn = store.createConnection({
      kind: "app",
      vendor: "selfhost",
      name: "Self",
      data: { token: "t" },
      instanceOrigin: `https://${SELF_HOSTED}`,
    });
    expect(access({ host: SELF_HOSTED })).toMatchObject({ decision: "denied", reason: "connection_not_granted" });
    store.grantConnection(conn.id, "agent", agent.id);
    expect(access({ host: SELF_HOSTED })).toMatchObject({
      decision: "allowed",
      integrationId: "selfhost",
      connection: { id: conn.id },
    });
  });

  it("writes nothing: no audit rows, approvals or links", () => {
    allow();
    access({});
    access({ host: "unclaimed.example" });
    expect(store.listAudit({ limit: 10 })).toHaveLength(0);
  });
});

describe("tool argument validation", () => {
  it("check_access validates every argument", () => {
    const bad: Array<Record<string, unknown>> = [
      {},
      { host: 5 },
      { host: "bad host" },
      { host: VENDOR, method: "G ET" },
      { host: VENDOR, method: 7 },
      { host: VENDOR, path: "no-slash" },
      { host: VENDOR, path: 3 },
      { host: VENDOR, path: "/" + "a".repeat(9000) },
      { host: VENDOR, connection: 1 },
    ];
    for (const args of bad) {
      const r = run("check_access", args);
      expect(r.isError, JSON.stringify(args)).toBe(true);
      expect(r.structured.error).toBe("invalid_arguments");
    }
    const okRes = run("check_access", { host: VENDOR, method: "post", path: "/x", connection: "" });
    expect(okRes.isError).toBe(false);
    expect(okRes.structured).toMatchObject({ method: "POST", decision: "denied" });
  });

  it("discover_integrations returns the agent's discovery payload", () => {
    store.setCredential("vendor", "main", { apiKey: "super-secret" });
    allow();
    const r = run("discover_integrations");
    expect(r.isError).toBe(false);
    expect(r.structured).toMatchObject({ agent: { id: agent.id } });
    expect(JSON.stringify(r.structured)).not.toContain("super-secret");
  });

  it("request_connect_link passes validated input to the self-mint path", () => {
    const r = run("request_connect_link", { integrationId: "vendor", connectionName: "Work", scopes: ["a"], ttlDays: 3 });
    expect(r.isError).toBe(false);
    expect(r.structured).toMatchObject({ integrationId: "vendor", url: "https://gw.example/connect/vendor/t" });
    // The plain token is not repeated outside the url.
    expect(r.structured.token).toBeUndefined();
    expect(mints).toEqual([{ integrationId: "vendor", connectionName: "Work", scopes: ["a"], ttlDays: 3 }]);
  });

  it("request_connect_link rejects bad arguments before minting", () => {
    for (const args of [
      {},
      { integrationId: 1 },
      { integrationId: "vendor", connectionName: 2 },
      { integrationId: "vendor", scopes: "a" },
      { integrationId: "vendor", scopes: [1] },
      { integrationId: "vendor", scopes: Array.from({ length: 51 }, () => "s") },
    ]) {
      expect(run("request_connect_link", args).structured.error).toBe("invalid_arguments");
    }
    expect(mints).toHaveLength(0);
  });

  it("request_connect_link surfaces self-mint refusals as tool errors", () => {
    mintOutcome = {
      status: 429,
      payload: { error: "rate_limited", message: "slow down" },
      retryAfterSeconds: 30,
    };
    expect(run("request_connect_link", { integrationId: "vendor" })).toEqual({
      isError: true,
      structured: { error: "rate_limited", message: "slow down", retryAfterSeconds: 30 },
    });
    mintOutcome = { status: 400, payload: {} };
    expect(run("request_connect_link", { integrationId: "vendor" })).toEqual({
      isError: true,
      structured: { error: "request_failed", message: "The connect link was not minted." },
    });
  });

  it("check_approval_status only shows the agent's own approvals", () => {
    const rule = allow("vendor", { action: "require_approval" });
    const mine = store.createApproval({ agentId: agent.id, integrationId: "vendor", ruleId: rule.id, method: "POST", path: "/x", host: VENDOR });
    const other = store.createAgent("other").agent;
    const theirs = store.createApproval({ agentId: other.id, integrationId: "vendor", ruleId: rule.id, method: "POST", path: "/y" });

    const r = run("check_approval_status", { approvalId: mine.id });
    expect(r.isError).toBe(false);
    expect(r.structured).toMatchObject({ id: mine.id, status: "pending", used: false, host: VENDOR });
    expect(JSON.stringify(r.structured)).not.toContain(mine.token);

    expect(run("check_approval_status", { approvalId: theirs.id }).structured.error).toBe("unknown_approval");
    expect(run("check_approval_status", { approvalId: "apr_missing" }).structured.error).toBe("unknown_approval");
    expect(run("check_approval_status", { approvalId: "../x" }).structured.error).toBe("invalid_arguments");
    expect(run("check_approval_status", {}).structured.error).toBe("invalid_arguments");
  });

  it("check_approval_status reports a pending approval past its expiry as expired", () => {
    const rule = allow("vendor", { action: "require_approval" });
    const a = store.createApproval({ agentId: agent.id, integrationId: "vendor", ruleId: rule.id, method: "GET", path: "/", ttlSeconds: 1 });
    const realNow = Date.now;
    Date.now = () => realNow() + 5000;
    try {
      expect(run("check_approval_status", { approvalId: a.id }).structured.status).toBe("expired");
    } finally {
      Date.now = realNow;
    }
  });
});
