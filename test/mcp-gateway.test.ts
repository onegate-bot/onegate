/**
 * Unit tests for the protocol half of the MCP gateway (src/mcp-gateway.ts) and
 * the endpoint classifier (src/proxy/mcp-gateway.ts mcpEndpointFor): message
 * classification and virtual paths, argument hashing, tools/list filtering,
 * the hand-written SSE rewriter, header sanitizing and redirect checks.
 */

import { describe, it, expect } from "vitest";
import { Readable } from "node:stream";
import {
  MCP_GATEWAY_MAX_BATCH,
  SseEventTooLargeError,
  SseRewriter,
  canonicalJson,
  classifyMessage,
  evaluateMcpVirtual,
  filterToolsList,
  isExplicitMcpRule,
  mcpNamespace,
  idKey,
  isSafeMcpRedirect,
  planMcpBody,
  sanitizeMcpResponseHeaders,
  sha256Canonical,
  sseEvent,
  toolErrorResult,
  toolsListSseRewrite,
} from "../src/mcp-gateway.js";
import { mcpEndpointFor } from "../src/proxy/mcp-gateway.js";
import { github } from "../src/integrations/github.js";
import type { Integration } from "../src/integrations/types.js";
import type { Agent, Rule } from "../src/types.js";

describe("canonicalJson / sha256Canonical", () => {
  it("sorts keys recursively and ignores formatting", () => {
    expect(canonicalJson({ b: [1, { d: null, c: "x" }], a: true })).toBe('{"a":true,"b":[1,{"c":"x","d":null}]}');
    expect(sha256Canonical(JSON.parse('{ "b": 1, "a": 2 }'))).toBe(sha256Canonical({ a: 2, b: 1 }));
    expect(sha256Canonical({ a: 1 })).not.toBe(sha256Canonical({ a: "1" }));
    expect(sha256Canonical({})).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("classifyMessage", () => {
  it("maps tools/call to /tools/<name> with an argument hash", () => {
    const item = classifyMessage({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_me", arguments: { a: 1 } } });
    expect(item).toMatchObject({ kind: "evaluated", vpath: "/tools/get_me", tool: "get_me", id: 1, paramsHash: sha256Canonical({ a: 1 }) });
    const noArgs = classifyMessage({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "x.y-z_1" } });
    expect(noArgs).toMatchObject({ kind: "evaluated", paramsHash: sha256Canonical({}) });
  });

  it("treats a tools/call notification as evaluated without an id", () => {
    const item = classifyMessage({ jsonrpc: "2.0", method: "tools/call", params: { name: "get_me" } });
    expect(item.kind).toBe("evaluated");
    expect("id" in item).toBe(false);
  });

  it("maps other methods to /<method>", () => {
    expect(classifyMessage({ jsonrpc: "2.0", id: "a", method: "resources/read", params: { uri: "x" } })).toMatchObject({
      kind: "evaluated",
      vpath: "/resources/read",
      tool: null,
      paramsHash: sha256Canonical({ uri: "x" }),
    });
    expect(classifyMessage({ jsonrpc: "2.0", id: "b", method: "prompts/list" })).toMatchObject({ vpath: "/prompts/list" });
  });

  it("treats protocol plumbing as forward-only", () => {
    for (const method of ["initialize", "ping", "logging/setLevel", "notifications/initialized", "notifications/cancelled"]) {
      expect(classifyMessage({ jsonrpc: "2.0", id: 1, method }).kind).toBe("plumbing");
    }
    expect(classifyMessage({ jsonrpc: "2.0", method: "notifications/progress" })).toEqual({
      kind: "plumbing",
      msg: { jsonrpc: "2.0", method: "notifications/progress" },
      method: "notifications/progress",
    });
    // A tools/list notification expects no answer: nothing to filter.
    expect(classifyMessage({ jsonrpc: "2.0", method: "tools/list" }).kind).toBe("plumbing");
    expect(classifyMessage({ jsonrpc: "2.0", id: 4, method: "tools/list" })).toMatchObject({ kind: "list_tools", id: 4 });
  });

  it("forwards client responses to server requests", () => {
    expect(classifyMessage({ jsonrpc: "2.0", id: 9, result: {} }).kind).toBe("response");
    expect(classifyMessage({ jsonrpc: "2.0", id: 9, error: { code: 1, message: "x" } }).kind).toBe("response");
  });

  it("answers malformed messages locally", () => {
    const reply = (m: unknown) => (classifyMessage(m) as { kind: string; reply: { id: unknown; error: { code: number } } | null });
    expect(reply("x").reply!.error.code).toBe(-32600);
    expect(reply({ jsonrpc: "1.0", id: 1, method: "ping" }).reply).toMatchObject({ id: 1, error: { code: -32600 } });
    expect(reply({ jsonrpc: "2.0", id: null, method: "ping" }).reply).toMatchObject({ id: null });
    expect(reply({ jsonrpc: "2.0", id: 1 }).reply!.error.code).toBe(-32600);
    expect(reply({ jsonrpc: "2.0", id: 1, method: 7 }).reply!.error.code).toBe(-32600);
    expect(reply({ jsonrpc: "2.0", id: 1, method: "a//b" }).reply!.error.code).toBe(-32600);
    expect(reply({ jsonrpc: "2.0", method: "../x" }).reply).toBeNull();
    expect(reply({ jsonrpc: "2.0", id: 1, method: "ping", params: [1] }).reply!.error.code).toBe(-32602);
    expect(reply({ jsonrpc: "2.0", method: "ping", params: "x" }).reply).toBeNull();
    for (const name of ["..", ".hidden", "a/b", "a*", "", 5, "x".repeat(129)]) {
      expect(reply({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name } }).reply!.error.code).toBe(-32602);
    }
    expect(reply({ jsonrpc: "2.0", method: "tools/call", params: { name: "a/b" } }).reply).toBeNull();
    expect(reply({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "ok", arguments: [1] } }).reply!.error.code).toBe(-32602);
    expect(reply({ jsonrpc: "2.0", method: "tools/call", params: { name: "ok", arguments: "x" } }).reply).toBeNull();
  });
});

describe("planMcpBody", () => {
  it("plans single messages and batches", () => {
    const single = planMcpBody(Buffer.from('{"jsonrpc":"2.0","id":1,"method":"ping"}'));
    expect("plan" in single && single.plan.batch).toBe(false);
    const batch = planMcpBody(Buffer.from('[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]'));
    expect("plan" in batch && batch.plan.items.map((i) => i.kind)).toEqual(["plumbing", "plumbing"]);
  });

  it("rejects bad JSON, empty and oversized batches, and pathological nesting", () => {
    expect(planMcpBody(Buffer.from("{"))).toMatchObject({ error: { status: 400, code: -32700 } });
    expect(planMcpBody(Buffer.from("[]"))).toMatchObject({ error: { code: -32600 } });
    const big = JSON.stringify(Array.from({ length: MCP_GATEWAY_MAX_BATCH + 1 }, (_, i) => ({ jsonrpc: "2.0", id: i, method: "ping" })));
    expect(planMcpBody(Buffer.from(big))).toMatchObject({ error: { code: -32600 } });
    const deep = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":${"[".repeat(200000)}${"]".repeat(200000)}}}}`;
    const r = planMcpBody(Buffer.from(deep));
    expect("error" in r || "plan" in r).toBe(true);
  });
});

describe("filterToolsList", () => {
  const tools = [{ name: "a" }, { name: "b" }, { name: "bad name" }, "junk", { name: 3 }];
  const visible = (n: string) => n === "a";

  it("filters only responses to tools/list ids, keeping other fields", () => {
    const ids = new Set([idKey(1)]);
    const { value, changed } = filterToolsList({ jsonrpc: "2.0", id: 1, result: { tools, nextCursor: "c" } }, ids, visible);
    expect(changed).toBe(true);
    expect(value).toEqual({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "a" }], nextCursor: "c" } });
    // "1" is not 1.
    expect(filterToolsList({ jsonrpc: "2.0", id: "1", result: { tools } }, ids, visible).changed).toBe(false);
  });

  it("handles batch arrays and leaves non-matching shapes alone", () => {
    const ids = new Set([idKey("x")]);
    const msg = [
      { jsonrpc: "2.0", id: "x", result: { tools } },
      { jsonrpc: "2.0", id: "y", result: { tools } },
      { jsonrpc: "2.0", id: "x", error: { code: 1 } },
      { jsonrpc: "2.0", id: "x", result: { tools: "nope" } },
      null,
    ];
    const { value } = filterToolsList(msg, ids, visible);
    expect((value as { result?: { tools: unknown[] } }[])[0]!.result!.tools).toEqual([{ name: "a" }]);
    expect((value as { result?: { tools: unknown[] } }[])[1]!.result!.tools).toBe(tools);
  });
});

async function runSse(chunks: (string | Buffer)[], rewrite: (d: string) => string | null, max?: number): Promise<string> {
  const out: string[] = [];
  const rw = new SseRewriter(rewrite, max);
  rw.on("data", (c: Buffer | string) => out.push(c.toString()));
  await new Promise<void>((resolve, reject) => {
    rw.on("end", resolve);
    rw.on("error", reject);
    Readable.from(chunks.map((c) => (typeof c === "string" ? Buffer.from(c) : c))).pipe(rw);
  });
  return out.join("");
}

describe("SseRewriter", () => {
  it("rewrites data and keeps event/id/comment lines, across CRLF, CR and LF endings", async () => {
    const out = await runSse(
      [": hi\r\nevent: message\r\nid: 7\r", "\ndata: {\"a\":\r\ndata: 1}\r\n\r\n", "data: keep\r\rdata:x\n\n"],
      (d) => (d.startsWith("{") ? JSON.stringify({ seen: JSON.parse(d) }) : null),
    );
    expect(out).toBe(': hi\nevent: message\nid: 7\ndata: {"seen":{"a":1}}\n\ndata: keep\n\ndata:x\n\n');
  });

  it("passes events without data and data-less field names", async () => {
    const out = await runSse(["retry: 10\n\n", "data\n\n", "\n\n"], () => "never-for-empty");
    expect(out).toBe("retry: 10\n\ndata: never-for-empty\n\n");
  });

  it("does not split multi-byte characters across chunks", async () => {
    const buf = Buffer.from('data: {"t":"é"}\n\n');
    const idx = buf.indexOf(0xc3) + 1;
    const out = await runSse([buf.subarray(0, idx), buf.subarray(idx)], (d) => JSON.stringify(JSON.parse(d)));
    expect(out).toBe('data: {"t":"é"}\n\n');
  });

  it("discards an incomplete trailing event", async () => {
    expect(await runSse(["data: a\n\ndata: partial"], () => null)).toBe("data: a\n\n");
    expect(await runSse(["data: a\n\ndata: b\n"], () => null)).toBe("data: a\n\n");
  });

  it("fails on an oversized event or unterminated line", async () => {
    await expect(runSse(["data: " + "x".repeat(100) + "\n\n"], () => null, 50)).rejects.toBeInstanceOf(SseEventTooLargeError);
    await expect(runSse(["data: " + "x".repeat(100)], () => null, 50)).rejects.toBeInstanceOf(SseEventTooLargeError);
    await expect(runSse(["data: 1\n".repeat(20)], () => null, 50)).rejects.toBeInstanceOf(SseEventTooLargeError);
  });

  it("fails the stream when a rewrite throws, or the flush overflows the cap", async () => {
    await expect(
      runSse(["data: x\n", "\n"], () => {
        throw new Error("boom");
      }),
    ).rejects.toThrow("boom");
    // A dangling partial UTF-8 sequence is decoded at flush and pushes the line past the cap.
    await expect(runSse(["data: abcd", Buffer.from([0xc3])], () => null, 10)).rejects.toBeInstanceOf(SseEventTooLargeError);
  });
});

describe("toolsListSseRewrite", () => {
  it("filters JSON data and leaves other data alone", () => {
    const rw = toolsListSseRewrite(new Set([idKey(1)]), (n) => n === "a");
    expect(rw("not json")).toBeNull();
    expect(rw(JSON.stringify({ jsonrpc: "2.0", id: 2, result: {} }))).toBeNull();
    expect(JSON.parse(rw(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "a" }, { name: "b" }] } }))!)).toEqual({
      jsonrpc: "2.0",
      id: 1,
      result: { tools: [{ name: "a" }] },
    });
  });
});

describe("helpers", () => {
  it("builds tool error results and SSE events", () => {
    const r = toolErrorResult(3, { error: "x" });
    expect(r).toEqual({ jsonrpc: "2.0", id: 3, result: { content: [{ type: "text", text: '{"error":"x"}' }], isError: true } });
    expect(sseEvent({ a: 1 })).toBe('event: message\ndata: {"a":1}\n\n');
  });

  it("strips auth challenges, cookies and hop-by-hop headers", () => {
    const h = sanitizeMcpResponseHeaders(
      { "www-authenticate": "Bearer", "set-cookie": ["a=b"], connection: "keep-alive", "content-length": "5", "mcp-session-id": "s" },
      false,
    );
    expect(h).toEqual({ "content-length": "5", "mcp-session-id": "s" });
    expect(sanitizeMcpResponseHeaders({ "content-length": "5", "x-a": "1" }, true)).toEqual({ "x-a": "1" });
  });

  it("allows redirects only within the endpoint on the same https host", () => {
    const ok = (l: string) => isSafeMcpRedirect(l, "api.githubcopilot.com", "/mcp");
    expect(ok("/mcp/")).toBe(true);
    expect(ok("/mcp")).toBe(true);
    expect(ok("x/all")).toBe(true);
    expect(ok("https://API.githubcopilot.com/mcp/x")).toBe(true);
    expect(ok("https://github.com/login")).toBe(false);
    expect(ok("http://api.githubcopilot.com/mcp/")).toBe(false);
    expect(ok("https://u:p@api.githubcopilot.com/mcp/")).toBe(false);
    expect(ok("/.well-known/oauth-protected-resource/mcp/")).toBe(false);
    expect(ok("/mcpx")).toBe(false);
    expect(ok("https://[::1")).toBe(false);
    expect(isSafeMcpRedirect("/mcp/a", "h.example", "/mcp/")).toBe(true);
  });
});

describe("mcpEndpointFor", () => {
  it("classifies GitHub hosts and paths", () => {
    expect(mcpEndpointFor(github, "api.githubcopilot.com", "/mcp/")).toMatchObject({ kind: "endpoint", endpoint: { path: "/mcp" } });
    expect(mcpEndpointFor(github, "API.githubcopilot.com", "/mcp")).toMatchObject({ kind: "endpoint" });
    expect(mcpEndpointFor(github, "api.githubcopilot.com", "/chat/completions")).toEqual({ kind: "outside" });
    expect(mcpEndpointFor(github, "api.github.com", "/mcp/")).toBeNull();
  });

  it("leaves a host the integration also claims bare to the HTTP path", () => {
    const both = { id: "x", hosts: ["mcp.example", { host: "mcp.example", path: "/mcp" }], mcp: { endpoints: [{ host: "mcp.example", path: "/mcp" }] } } as unknown as Integration;
    expect(mcpEndpointFor(both, "mcp.example", "/other")).toBeNull();
    expect(mcpEndpointFor({ id: "y", hosts: [] } as unknown as Integration, "mcp.example", "/mcp")).toBeNull();
  });
});

describe("evaluateMcpVirtual (opt-in MCP policy)", () => {
  const agent = { id: "a1", name: "bot", defaultPolicy: "allow-all" } as Agent;
  let n = 0;
  const rule = (pathGlob: string, effect: "allow" | "deny", extra: Partial<Rule> = {}): Rule =>
    ({ id: `r${++n}`, scope: "agent", subjectId: "a1", integrationId: "github", methods: ["*"], pathGlob, effect, ...extra }) as Rule;
  const req = (path: string) => ({ integrationId: "github", method: "POST", path, host: "api.githubcopilot.com", connectionId: null });

  it("recognizes explicit namespace rules", () => {
    expect(mcpNamespace("/tools/get_me")).toBe("/tools/");
    expect(mcpNamespace("/resources/read")).toBe("/resources/");
    expect(isExplicitMcpRule({ pathGlob: "/tools/get_*" }, "/tools/")).toBe(true);
    expect(isExplicitMcpRule({ pathGlob: "api.githubcopilot.com/tools/**" }, "/tools/")).toBe(true);
    for (const g of ["/**", "/*", "**", "/tools", "/tools*", "api.githubcopilot.com", "api.githubcopilot.com/**", "/resources/**"]) {
      expect(isExplicitMcpRule({ pathGlob: g }, "/tools/")).toBe(false);
    }
  });

  it("denies by default even for allow-all agents, and ignores generic allows", () => {
    expect(evaluateMcpVirtual(agent, [], req("/tools/get_me"))).toMatchObject({ effect: "deny", ruleId: null });
    expect(evaluateMcpVirtual(agent, [rule("/**", "allow")], req("/tools/get_me")).effect).toBe("deny");
  });

  it("grants on an explicit allow, and generic or explicit denies still win", () => {
    const allow = rule("/tools/get_*", "allow");
    expect(evaluateMcpVirtual(agent, [allow], req("/tools/get_me"))).toMatchObject({ effect: "allow", ruleId: allow.id });
    expect(evaluateMcpVirtual(agent, [allow], req("/tools/list_issues")).effect).toBe("deny");
    const deny = rule("/**", "deny");
    expect(evaluateMcpVirtual(agent, [allow, deny], req("/tools/get_me"))).toMatchObject({ effect: "deny", ruleId: deny.id });
  });

  it("applies generic approval gates only on top of an explicit grant", () => {
    const gate = rule("/**", "deny", { action: "require_approval" });
    expect(evaluateMcpVirtual(agent, [gate], req("/tools/get_me")).requiresApproval).toBeUndefined();
    const v = evaluateMcpVirtual(agent, [rule("/tools/**", "allow"), gate], req("/tools/get_me"));
    expect(v).toMatchObject({ effect: "deny", requiresApproval: true, ruleId: gate.id });
    const explicitGate = rule("/tools/create_issue", "deny", { action: "require_approval" });
    expect(evaluateMcpVirtual(agent, [explicitGate], req("/tools/create_issue")).requiresApproval).toBe(true);
  });

  it("reports a lapsed explicit lease", () => {
    const lapsed = rule("/tools/**", "allow", { expiresAt: new Date(Date.now() - 1000).toISOString() });
    expect(evaluateMcpVirtual(agent, [lapsed], req("/tools/get_me"))).toMatchObject({ effect: "deny", lapsed: true, lapsedRuleId: lapsed.id });
  });

  it("refuses wildcard-prefixed globs and enforces case-asymmetric allow/deny", () => {
    const trickyGlobs = [
      "**/tools/**",
      "/**/tools/**",
      "/*/tools/**",
      "/tools*",
      "/tools",
      "/TOOLS/**",
      "*.githubcopilot.com/**",
      "**.githubcopilot.com/**",
      "api.githubcopilot.com/*",
      "api.githubcopilot.com/**/tools/**",
    ];
    for (const g of trickyGlobs) {
      expect(isExplicitMcpRule({ pathGlob: g }, "/tools/")).toBe(false);
      expect(evaluateMcpVirtual(agent, [rule(g, "allow")], req("/tools/get_me")).effect).toBe("deny");
    }
    // Allow is case-sensitive: /tools/GET_* does not grant /tools/get_me.
    expect(evaluateMcpVirtual(agent, [rule("/tools/GET_*", "allow")], req("/tools/get_me")).effect).toBe("deny");
    // Deny is case-insensitive (fail-closed): /TOOLS/GET_* still blocks /tools/get_me.
    expect(
      evaluateMcpVirtual(agent, [rule("/tools/get_*", "allow"), rule("/TOOLS/GET_ME", "deny")], req("/tools/get_me")),
    ).toMatchObject({ effect: "deny" });
  });

  it("rejects percent-encoded, traversal, and delimiter characters in tool and method names", () => {
    for (const badTool of ["get%5fme", "%2e%2e", "get_me/../merge_pull_request", "get_me\\x", "get_me;x", "get_me?x=1", "get_me#x"]) {
      const item = classifyMessage({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: badTool } });
      expect(item).toMatchObject({ kind: "invalid", reply: { error: { code: -32602 } } });
    }
    for (const badMethod of ["tools/%63all", "tools/../resources/read", "tools/call;x", "tools\\call"]) {
      const item = classifyMessage({ jsonrpc: "2.0", id: 1, method: badMethod });
      expect(item).toMatchObject({ kind: "invalid", reply: { error: { code: -32600 } } });
    }
  });
});
