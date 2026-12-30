/**
 * Store tests for a rule's model condition: the `rules.models` column on a
 * fresh database, the in-place upgrade of a database created before it
 * existed, validation at the write boundary, the audit column that records
 * the model of a model-conditioned deny, and cluster replication.
 */

import { describe, it, expect, afterEach } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Store } from "../src/store/db.js";
import { evaluate } from "../src/policy.js";
import { InvalidModelGlobError } from "../src/util/model-globs.js";
import { cleanupDirs, makeCluster, stopAll, syncAll, type TestNode } from "./cluster-harness.js";

const dirs: string[] = [];
let nodes: TestNode[] = [];

function tempDb(): string {
  const dir = mkdtempSync(join(tmpdir(), "og-rule-models-"));
  dirs.push(dir);
  return join(dir, "onegate.db");
}

afterEach(async () => {
  await stopAll(nodes);
  nodes = [];
  cleanupDirs();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function columns(file: string, table: string): string[] {
  const db = new DatabaseSync(file);
  const cols = (db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map((r) => r.name);
  db.close();
  return cols;
}

describe("rules.models on a fresh database", () => {
  it("stores canonical globs and reads them back, null when absent", () => {
    const file = tempDb();
    const store = new Store(file);
    const { agent } = store.createAgent("worker");
    const base = { scope: "agent" as const, subjectId: agent.id, integrationId: "gemini", methods: ["*"], pathGlob: "/**" };
    const limited = store.createRule({ ...base, effect: "allow", models: [" Gemini-*-Flash* ", "gemini-*-flash*", "gemini-embedding-**"] });
    const plain = store.createRule({ ...base, effect: "allow" });
    const explicitNull = store.createRule({ ...base, effect: "deny", pathGlob: "/admin/**", models: null });

    expect(limited.models).toEqual(["gemini-*-flash*", "gemini-embedding-*"]);
    expect(plain.models).toBeNull();
    expect(explicitNull.models).toBeNull();
    store.close();

    // Survives a restart, and what was returned equals what is stored.
    const reopened = new Store(file);
    expect(reopened.getRule(limited.id)).toEqual(limited);
    expect(reopened.getRule(plain.id)?.models).toBeNull();
    expect(reopened.listRules().map((r) => r.models)).toEqual([["gemini-*-flash*", "gemini-embedding-*"], null, null]);
    expect(reopened.rulesForAgent(agent).find((r) => r.id === limited.id)?.models).toEqual(limited.models);
    reopened.close();
  });

  it("refuses an invalid list at the write boundary and stores nothing", () => {
    const store = new Store(":memory:");
    const { agent } = store.createAgent("worker");
    const base = { scope: "agent" as const, subjectId: agent.id, integrationId: "gemini", methods: ["*"], pathGlob: "/**", effect: "allow" as const };
    for (const models of [[], [""], ["has space"], ["a", 5], "gemini-*"]) {
      expect(() => store.createRule({ ...base, models: models as string[] })).toThrow(InvalidModelGlobError);
    }
    expect(store.listRules()).toHaveLength(0);
    store.close();
  });

  it("keeps the model condition through a lease stamp and a renewal", () => {
    const store = new Store(":memory:");
    const { agent } = store.createAgent("worker");
    const rule = store.createRule({
      scope: "agent",
      subjectId: agent.id,
      integrationId: "gemini",
      methods: ["*"],
      pathGlob: "/**",
      effect: "allow",
      models: ["gemini-*-flash*"],
      leaseTtlSeconds: 3600,
      expiresAt: new Date(Date.now() - 1000).toISOString(),
    });
    expect(store.renewRule(rule.id)?.models).toEqual(["gemini-*-flash*"]);
    store.stampRuleLease(rule.id, null, null);
    expect(store.getRule(rule.id)?.models).toEqual(["gemini-*-flash*"]);
    store.close();
  });

  it("reads an unusable stored value as a condition nothing satisfies, never as no condition", () => {
    const file = tempDb();
    const store = new Store(file);
    const { agent } = store.createAgent("worker");
    const rule = store.createRule({
      scope: "agent",
      subjectId: agent.id,
      integrationId: "gemini",
      methods: ["*"],
      pathGlob: "/**",
      effect: "allow",
      models: ["gemini-*-flash*"],
    });
    store.close();
    const db = new DatabaseSync(file);
    db.prepare("UPDATE rules SET models = ? WHERE id = ?").run("{corrupt", rule.id);
    db.close();

    const reopened = new Store(file);
    const read = reopened.getRule(rule.id)!;
    expect(read.models).toEqual([]);
    const request = { integrationId: "gemini", method: "POST", path: "/v1beta/models/gemini-2.5-flash:generateContent" };
    expect(evaluate(agent, [read], { ...request, model: "gemini-2.5-flash" }).effect).toBe("deny");
    expect(evaluate(agent, [read], request).effect).toBe("deny");
    reopened.close();
  });

  it("keeps a deny and an approval gate in force when their stored models are corrupt", () => {
    const dir = mkdtempSync(join(tmpdir(), "onegate-models-corrupt-"));
    dirs.push(dir);
    const file = join(dir, "onegate.db");
    const store = new Store(file);
    const { agent } = store.createAgent("corrupt-deny", { defaultPolicy: "deny-unmatched" });
    const common = { scope: "agent" as const, subjectId: agent.id, integrationId: "anthropic", methods: ["*"], pathGlob: "/**" };
    const allow = store.createRule({ ...common, effect: "allow" });
    const deny = store.createRule({ ...common, effect: "deny", models: ["claude-fable-*"] });
    const gate = store.createRule({ ...common, effect: "deny", action: "require_approval", models: ["claude-opus-*"] });
    store.close();
    const db = new DatabaseSync(file);
    db.prepare("UPDATE rules SET models = ? WHERE id IN (?, ?)").run('{"v":2,"globs":["x"]}', deny.id, gate.id);
    db.close();

    const reopened = new Store(file);
    const request = { integrationId: "anthropic", method: "POST", path: "/v1/messages", model: "claude-haiku-5-5" };
    const readAllow = reopened.getRule(allow.id)!;
    const readDeny = reopened.getRule(deny.id)!;
    const readGate = reopened.getRule(gate.id)!;
    expect(readDeny.models).toEqual([]);
    expect(readGate.models).toEqual([]);
    // A model neither rule named is still blocked / held: unreadable globs cover every model.
    expect(evaluate(agent, [readAllow, readDeny], request)).toMatchObject({ effect: "deny", ruleId: deny.id });
    expect(evaluate(agent, [readAllow, readGate], request)).toMatchObject({ effect: "deny", ruleId: gate.id });
    reopened.close();
  });
});

describe("upgrading a database created before rules.models", () => {
  /** The rules and audit tables as they were before this feature. */
  function legacyDb(): string {
    const file = tempDb();
    const legacy = new DatabaseSync(file);
    legacy.exec(`
      CREATE TABLE rules (
        id TEXT PRIMARY KEY,
        scope TEXT NOT NULL CHECK (scope IN ('agent','project')),
        subject_id TEXT NOT NULL,
        integration_id TEXT NOT NULL,
        methods TEXT NOT NULL,
        path_glob TEXT NOT NULL,
        effect TEXT NOT NULL CHECK (effect IN ('allow','deny')),
        created_at TEXT NOT NULL,
        expires_at TEXT,
        lease_ttl_seconds INTEGER,
        connection_id TEXT,
        connection_scope TEXT CHECK (connection_scope IN ('only','except')),
        created_by TEXT CHECK (created_by IN ('operator','grant')),
        action TEXT CHECK (action IN ('require_approval')),
        connection_scope_enforced INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        agent_id TEXT,
        agent_name TEXT,
        integration_id TEXT,
        host TEXT NOT NULL,
        method TEXT,
        path TEXT,
        decision TEXT NOT NULL,
        rule_id TEXT,
        status INTEGER,
        connection_id TEXT,
        connection_name TEXT,
        llm_vendor TEXT,
        llm_strategy TEXT,
        llm_failover INTEGER,
        approval_id TEXT
      );`);
    const now = new Date().toISOString();
    legacy
      .prepare(
        "INSERT INTO rules (id, scope, subject_id, integration_id, methods, path_glob, effect, created_at, action) VALUES (?, 'agent', 'ag_old', ?, ?, ?, ?, ?, ?)",
      )
      .run("rl_allow", "gemini", '["*"]', "/**", "allow", now, null);
    legacy
      .prepare(
        "INSERT INTO rules (id, scope, subject_id, integration_id, methods, path_glob, effect, created_at, action) VALUES (?, 'agent', 'ag_old', ?, ?, ?, ?, ?, ?)",
      )
      .run("rl_gate", "gemini", '["POST"]', "/v1beta/**", "deny", now, "require_approval");
    legacy
      .prepare("INSERT INTO audit (ts, agent_id, host, method, path, decision, rule_id, status) VALUES (?, 'ag_old', 'h.example', 'GET', '/x', 'deny', NULL, 403)")
      .run(now);
    legacy.close();
    return file;
  }

  it("adds the columns in place and leaves every existing rule without a model condition", () => {
    const file = legacyDb();
    expect(columns(file, "rules")).not.toContain("models");
    expect(columns(file, "audit")).not.toContain("policy_model");

    const store = new Store(file);
    expect(columns(file, "rules")).toContain("models");
    expect(columns(file, "audit")).toContain("policy_model");

    const [allow, gate] = store.listRules();
    expect(allow).toMatchObject({ id: "rl_allow", effect: "allow", models: null, methods: ["*"], pathGlob: "/**" });
    expect(gate).toMatchObject({ id: "rl_gate", effect: "deny", action: "require_approval", models: null });

    // The old rule behaves exactly as before: it matches whatever the model is.
    const agent = { id: "ag_old", name: "old", tokenHash: "x", projectId: null, defaultPolicy: "deny-unmatched" as const, createdAt: "" };
    const request = { integrationId: "gemini", method: "GET", path: "/v1beta/models" };
    expect(evaluate(agent, [allow], request)).toEqual({ effect: "allow", ruleId: "rl_allow" });
    expect(evaluate(agent, [allow], { ...request, model: "gemini-2.5-pro" })).toEqual({ effect: "allow", ruleId: "rl_allow" });

    // The old audit row reads back with no policy model and its old reason.
    const [row] = store.listAudit();
    expect(row.policyModel).toBeNull();
    expect(row.reason).toMatch(/no allow rule matches this agent/);
    store.close();
  });

  it("accepts model-conditioned rules after the upgrade, and reopening is idempotent", () => {
    const file = legacyDb();
    let store = new Store(file);
    const created = store.createRule({
      scope: "agent",
      subjectId: "ag_old",
      integrationId: "anthropic",
      methods: ["*"],
      pathGlob: "/**",
      effect: "deny",
      models: ["claude-fable-*"],
    });
    store.close();
    store = new Store(file);
    expect(columns(file, "rules").filter((c) => c === "models")).toHaveLength(1);
    expect(store.getRule(created.id)?.models).toEqual(["claude-fable-*"]);
    expect(store.getRule("rl_allow")?.models).toBeNull();
    store.close();
  });
});

describe("audit.policy_model", () => {
  it("is recorded only when given, and drives the reason", () => {
    const store = new Store(":memory:");
    const base = { agentId: "ag_1", agentName: "worker", integrationId: "gemini", host: "h.example", method: "POST", path: "/x", status: 403 };
    store.audit({ ...base, decision: "deny", ruleId: null });
    store.audit({ ...base, decision: "deny", ruleId: null, policyModel: "gemini-2.5-pro" });
    store.audit({ ...base, decision: "deny", ruleId: "rl_1", policyModel: "" });
    const [unknown, named, plain] = store.listAudit();
    expect(plain.policyModel).toBeNull();
    expect(plain.reason).toMatch(/no allow rule matches this agent/);
    expect(named.policyModel).toBe("gemini-2.5-pro");
    expect(named.reason).toContain('the requested model "gemini-2.5-pro"');
    expect(unknown.policyModel).toBe("");
    expect(unknown.reason).toContain("model could not be determined");
    store.close();
  });
});

describe("cluster replication", () => {
  it("a model-conditioned rule made on one node carries its condition to the other", async () => {
    nodes = await makeCluster(2);
    const [a, b] = nodes;
    const { agent } = a.store.createAgent("worker");
    const limited = a.store.createRule({
      scope: "agent",
      subjectId: agent.id,
      integrationId: "gemini",
      methods: ["*"],
      pathGlob: "/**",
      effect: "allow",
      models: ["gemini-*-flash*"],
    });
    const plain = a.store.createRule({ scope: "agent", subjectId: agent.id, integrationId: "github", methods: ["GET"], pathGlob: "/**", effect: "allow" });
    await syncAll(nodes);
    expect(b.store.getRule(limited.id)?.models).toEqual(["gemini-*-flash*"]);
    expect(b.store.getRule(plain.id)?.models).toBeNull();
  });
});
