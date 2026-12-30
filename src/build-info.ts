/**
 * Which commit this build was made from. `pnpm build` writes
 * `dist/build-info.json` (scripts/write-build-info.mjs); this reads it back so
 * the admin UI and /api/health can show the commit next to the package
 * version, which on its own does not change between deployments.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/** Normalizes a commit id to its 7-character short form, or null when it is not one. */
export function shortCommit(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const v = value.trim();
  return /^[0-9a-f]{7,40}$/i.test(v) ? v.slice(0, 7).toLowerCase() : null;
}

/**
 * The short commit recorded at build time, or null when there is no build
 * info (running from source with tsx, or a build made without git and without
 * ONEGATE_COMMIT). `file` is overridable for tests.
 */
export function buildCommit(
  file: string = join(dirname(fileURLToPath(import.meta.url)), "build-info.json"),
): string | null {
  try {
    const info = JSON.parse(readFileSync(file, "utf8")) as { commit?: unknown };
    return shortCommit(info?.commit);
  } catch {
    return null;
  }
}
