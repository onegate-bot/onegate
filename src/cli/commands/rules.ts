/**
 * M2: policy rules CRUD over the admin API.
 *
 *   onegate rules list
 *   onegate rules add --scope agent|project --subject <id> --integration <id>
 *                     --effect allow|deny [--methods GET,POST] [--path /**]
 *                     [--action require_approval] [--models <glob,glob>]
 *
 *   --models limits the rule to requests for matching LLM models, e.g.
 *   "gemini-*-flash*" or "claude-fable-*" (`*` = any run of characters,
 *   case-insensitive). It needs an LLM integration. When the model of a
 *   request cannot be determined, an allow with --models does not match and a
 *   deny (or require_approval) with --models does. See docs/SECURITY.md.
 *
 *   --path is a path glob starting with "/" (`*` = one segment, `**` = any),
 *   or a host-qualified glob "<host>[/<path>]" such as "api.example.com/**",
 *   "*.example.com" or "**.example.com/v1/**".
 *   onegate rules rm <id>
 */

import { parseArgs } from "node:util";
import { emit, table } from "../output.js";
import { normalizeMethods } from "../../util/methods.js";
import { validatePathGlob } from "../../policy.js";
import { normalizeModelGlobs } from "../../util/model-globs.js";
import type { CliContext } from "../context.js";

interface Rule {
  id: string;
  scope: string;
  subjectId: string;
  integrationId: string;
  methods: string[];
  pathGlob: string;
  effect: string;
  action?: string | null;
  expiresAt?: string | null;
  leaseTtlSeconds?: number | null;
  connectionId?: string | null;
  connectionScope?: "only" | "except";
  createdBy?: "operator" | "grant" | null;
  models?: string[] | null;
}

/** The MODELS cell / suffix: the rule's model globs, or "-" when it has none. */
function modelsCell(r: Rule): string {
  return Array.isArray(r.models) ? r.models.join(",") || "(none match)" : "-";
}

/** Human summary of a rule's access lease for the LEASE column. */
function leaseCell(r: Rule): string {
  if (!r.leaseTtlSeconds) return "-";
  const hrs = r.leaseTtlSeconds % 3600 === 0 ? `${r.leaseTtlSeconds / 3600}h` : `${r.leaseTtlSeconds}s`;
  if (!r.expiresAt) return hrs;
  const expired = Date.parse(r.expiresAt) <= Date.now();
  return `${hrs} ${expired ? "(expired)" : "until " + r.expiresAt}`;
}

async function list(ctx: CliContext): Promise<void> {
  const rules = (await ctx.client().get("/api/rules")) as Rule[];
  emit(rules, () => {
    if (!rules.length) {
      console.log("no rules.");
      return;
    }
    const withLease = rules.map((r) => ({
      ...r,
      lease: leaseCell(r),
      connection: r.connectionScope ? `${r.connectionScope} ${r.connectionId}` : "-",
      // A require_approval rule is stored with effect "deny", so EFFECT alone
      // would read as a flat block. ACTION is what tells them apart.
      action: r.action ?? "-",
      // "grant" marks a rule auto-created alongside a connection grant, so an
      // operator can tell it apart from one they wrote by hand.
      origin: r.createdBy === "grant" ? "grant" : "operator",
      // The model condition. "-" = none: the rule applies to every model.
      models: modelsCell(r),
    }));
    console.log(
      table(withLease as unknown as Array<Record<string, unknown>>, [
        ["ID", "id"],
        ["SCOPE", "scope"],
        ["SUBJECT", "subjectId"],
        ["INTEGRATION", "integrationId"],
        ["METHODS", "methods"],
        ["PATH", "pathGlob"],
        ["EFFECT", "effect"],
        ["ACTION", "action"],
        ["CONNECTION", "connection"],
        ["ORIGIN", "origin"],
        // Placed before LEASE: every column to its left keeps its position, and
        // LEASE (whose value contains spaces) stays the trailing column.
        ["MODELS", "models"],
        ["LEASE", "lease"],
      ]),
    );
  });
}

async function add(ctx: CliContext, args: string[]): Promise<void> {
  const { values } = parseArgs({
    args,
    options: {
      scope: { type: "string" },
      subject: { type: "string" },
      integration: { type: "string" },
      effect: { type: "string" },
      methods: { type: "string", default: "*" },
      path: { type: "string", default: "/**" },
      ttl: { type: "string" },
      connection: { type: "string" },
      "connection-scope": { type: "string" },
      action: { type: "string" },
      models: { type: "string" },
    },
  });
  if (!values.scope || !values.subject || !values.integration || !values.effect) {
    throw new Error(
      "usage: onegate rules add --scope agent|project --subject <id> --integration <id> --effect allow|deny [--methods GET,POST] [--path /**|<host>[/<path>]] [--ttl <seconds|Nh>] [--connection <conn-id> --connection-scope only|except] [--action require_approval] [--models <glob,glob>]",
    );
  }
  // Rejected here as well as server-side: a typo must never fall through and
  // leave a rule that silently behaves as whatever --effect said.
  const action = values.action as string | undefined;
  if (action != null && action !== "require_approval") {
    throw new Error(`invalid --action "${action}" (only "require_approval" is supported)`);
  }
  const connectionScope = values["connection-scope"] as string | undefined;
  if (connectionScope != null && connectionScope !== "only" && connectionScope !== "except") {
    throw new Error(`invalid --connection-scope "${connectionScope}" (use "only" or "except")`);
  }
  if (connectionScope != null && !values.connection) {
    throw new Error("--connection-scope requires --connection <conn-id>");
  }
  if (values.connection && connectionScope == null) {
    throw new Error("--connection requires --connection-scope only|except");
  }
  // Normalize locally too (the server does the same), so a typo like
  // `--methods GTE` fails here with a clear message instead of travelling to
  // the API. Without this a lowercase verb would reach the matcher in a form
  // that can never match, leaving the rule silently inert.
  let methods: string[];
  try {
    methods = normalizeMethods((values.methods as string).split(","));
  } catch (err) {
    throw new Error(`invalid --methods "${values.methods as string}": ${(err as Error).message}`);
  }
  // Checked locally too (the server does the same): a glob that is neither a
  // path nor a host-qualified glob would be stored and never match.
  const pathGlob = (values.path as string).trim() || "/**";
  try {
    validatePathGlob(pathGlob);
  } catch (err) {
    throw new Error(`invalid --path: ${(err as Error).message}`);
  }
  // Checked locally too (the server does the same, and also requires an LLM
  // integration): a malformed list must fail here, not become a rule that
  // silently has no model condition.
  let models: string[] | null = null;
  if (values.models != null) {
    try {
      models = normalizeModelGlobs((values.models as string).split(","));
    } catch (err) {
      throw new Error(`invalid --models "${values.models as string}": ${(err as Error).message}`);
    }
  }
  const ttlSeconds = values.ttl != null ? parseTtl(values.ttl as string) : undefined;
  const rule = (await ctx.client().post("/api/rules", {
    scope: values.scope,
    subjectId: values.subject,
    integrationId: values.integration,
    effect: values.effect,
    methods,
    pathGlob,
    ...(ttlSeconds != null ? { ttlSeconds } : {}),
    ...(values.connection ? { connectionId: values.connection, connectionScope } : {}),
    ...(action ? { action } : {}),
    ...(models ? { models } : {}),
  })) as Rule;
  emit(rule, () =>
    console.log(
      `Rule ${rule.id}: ${rule.action ?? rule.effect} ${rule.scope}:${rule.subjectId} -> ${rule.integrationId} ${rule.methods.join(",")} ${rule.pathGlob}${rule.connectionScope ? ` [connection ${rule.connectionScope} ${rule.connectionId}]` : ""}${rule.leaseTtlSeconds ? ` [lease ${leaseCell(rule)}]` : ""}${Array.isArray(rule.models) ? ` [models ${modelsCell(rule)}]` : ""}`,
    ),
  );
}

/** Parses a TTL flag: bare seconds, or an "Nh"/"Nm" shorthand. */
function parseTtl(v: string): number {
  const m = v.trim().match(/^(\d+)\s*(h|m|s)?$/i);
  if (!m) throw new Error(`invalid --ttl "${v}" (use seconds, or "8h" / "30m")`);
  const n = Number(m[1]);
  const unit = (m[2] ?? "s").toLowerCase();
  return unit === "h" ? n * 3600 : unit === "m" ? n * 60 : n;
}

async function renew(ctx: CliContext, args: string[]): Promise<void> {
  const id = args[0];
  if (!id) throw new Error("usage: onegate rules renew <id>");
  const rule = (await ctx.client().post(`/api/rules/${encodeURIComponent(id)}/renew`, {})) as Rule;
  emit(rule, () => console.log(`Renewed rule ${rule.id}: lease ${leaseCell(rule)}`));
}

async function remove(ctx: CliContext, args: string[]): Promise<void> {
  const id = args[0];
  if (!id) throw new Error("usage: onegate rules rm <id>");
  await ctx.client().del(`/api/rules/${encodeURIComponent(id)}`);
  emit({ removed: id }, () => console.log(`Removed rule ${id}.`));
}

export async function rulesCommand(ctx: CliContext, sub: string, args: string[]): Promise<void> {
  if (sub === "list" || sub === "ls") return list(ctx);
  if (sub === "add") return add(ctx, args);
  if (sub === "renew") return renew(ctx, args);
  if (sub === "rm" || sub === "remove" || sub === "delete") return remove(ctx, args);
  throw new Error(`unknown rules command "${sub ?? ""}". Try: list, add, renew, rm`);
}
