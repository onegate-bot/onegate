/**
 * Model globs: the optional model condition on a policy rule.
 *
 * A rule may carry `models`, a list of globs over the LLM model name a request
 * asks for (`gemini-*-flash*`, `claude-fable-*`). The rule then only
 * participates for requests whose model matches one of them. See ruleMatches
 * in src/policy.ts for how an undeterminable model is handled (fail closed).
 *
 * Syntax, deliberately smaller than a path glob:
 *   - `*` matches any run of characters (including none). A model name is not
 *     a path, so there is no `**` and `/` is an ordinary character
 *     (`anthropic/claude-*` on an aggregator).
 *   - everything else is literal;
 *   - matching is anchored (the whole model name) and case-insensitive.
 *
 * Both write paths (admin API and CLI) and the store funnel through
 * normalizeModelGlobs, so a list that could never mean what it reads as is not
 * stored in the first place.
 */

/** Most globs one rule may carry. */
export const MAX_MODEL_GLOBS = 32;

/** Longest single glob, in characters. */
export const MAX_MODEL_GLOB_LENGTH = 128;

/**
 * Characters a glob may contain: what vendor model ids are made of (letters,
 * digits, `.`, `_`, `-`, `:`, `/`, `@`, `+`) plus the `*` wildcard.
 */
const MODEL_GLOB_CHARS = /^[a-z0-9._:/@+*-]+$/;

/** Thrown when a rule's model list could never mean what it reads as. */
export class InvalidModelGlobError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidModelGlobError";
  }
}

/**
 * Validates and canonicalizes a rule's model globs: each entry trimmed and
 * lowercased (matching is case-insensitive anyway), runs of `*` collapsed,
 * duplicates dropped. `null`/`undefined` means "no model condition" and
 * returns null. Throws `InvalidModelGlobError` for a non-array, an empty list,
 * more than {@link MAX_MODEL_GLOBS} entries, a non-string or empty entry, an
 * entry over {@link MAX_MODEL_GLOB_LENGTH} characters, or one with a character
 * outside the allowed set.
 */
export function normalizeModelGlobs(models: unknown): string[] | null {
  if (models == null) return null;
  if (!Array.isArray(models)) {
    throw new InvalidModelGlobError("models must be an array of model globs");
  }
  if (models.length === 0) {
    throw new InvalidModelGlobError("models must not be empty: omit it (or pass null) for a rule with no model condition");
  }
  if (models.length > MAX_MODEL_GLOBS) {
    throw new InvalidModelGlobError(`models accepts at most ${MAX_MODEL_GLOBS} globs, received ${models.length}`);
  }
  const out: string[] = [];
  for (const raw of models) {
    if (typeof raw !== "string") {
      throw new InvalidModelGlobError(`models must be strings, received ${raw === null ? "null" : typeof raw}`);
    }
    const glob = raw.trim().toLowerCase().replace(/\*{2,}/g, "*");
    if (!glob) throw new InvalidModelGlobError("models must not contain an empty glob");
    if (glob.length > MAX_MODEL_GLOB_LENGTH) {
      throw new InvalidModelGlobError(`model glob is longer than ${MAX_MODEL_GLOB_LENGTH} characters`);
    }
    if (!MODEL_GLOB_CHARS.test(glob)) {
      throw new InvalidModelGlobError(
        `invalid model glob "${raw.trim()}": use letters, digits and . _ - : / @ +, with * as the wildcard (e.g. "gemini-*-flash*")`,
      );
    }
    if (!out.includes(glob)) out.push(glob);
  }
  return out;
}

/**
 * Reads a stored `models` column back. NULL is "no model condition". Anything
 * that is not a valid glob list (a corrupt row, or one written by a newer
 * build) reads as the EMPTY list: a model condition no model satisfies, so an
 * allow rule carrying it grants nothing rather than degrading to a blanket
 * allow.
 */
export function parseStoredModelGlobs(raw: unknown): string[] | null {
  if (raw == null) return null;
  try {
    return normalizeModelGlobs(JSON.parse(String(raw))) ?? [];
  } catch {
    return [];
  }
}

/**
 * Anchored, case-insensitive wildcard match of one glob against a model name.
 * Iterative with single-star backtracking, so it is O(glob * model) whatever
 * the glob looks like (no regex, hence no catastrophic backtracking on a glob
 * with many stars).
 */
export function modelGlobMatches(glob: string, model: string): boolean {
  const g = glob.toLowerCase();
  const s = model.toLowerCase();
  let gi = 0;
  let si = 0;
  let star = -1;
  let mark = 0;
  while (si < s.length) {
    if (gi < g.length && g[gi] === "*") {
      star = gi++;
      mark = si;
    } else if (gi < g.length && g[gi] === s[si]) {
      gi++;
      si++;
    } else if (star !== -1) {
      gi = star + 1;
      si = ++mark;
    } else {
      return false;
    }
  }
  while (gi < g.length && g[gi] === "*") gi++;
  return gi === g.length;
}

/** True when `model` matches at least one of `globs`. */
export function modelMatchesAny(globs: readonly string[], model: string): boolean {
  return globs.some((g) => modelGlobMatches(g, model));
}
