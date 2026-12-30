/**
 * Build info: the commit recorded at build time (dist/build-info.json), how it
 * is read back, and how /api/health reports it.
 */

import { describe, it, expect, afterAll } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import http from "node:http";
import { buildCommit, shortCommit } from "../src/build-info.js";
import { initCa } from "../src/ca.js";
import { Store } from "../src/store/db.js";
import { Registry } from "../src/integrations/types.js";
import { createAdminApp } from "../src/admin/api.js";

const dirs: string[] = [];
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), "onegate-build-info-"));
  dirs.push(d);
  return d;
};
afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

describe("shortCommit", () => {
  it("shortens a commit id to 7 lowercase characters", () => {
    expect(shortCommit("6CA3D2D796F1E5D2802A6C73CBCAD4649A21DB5E")).toBe("6ca3d2d");
    expect(shortCommit(" 05f9fac\n")).toBe("05f9fac");
  });

  it("rejects anything that is not a commit id", () => {
    for (const v of [undefined, null, 5, "", "abc", "not-a-sha", "zzzzzzz", "a".repeat(41), "<b>abcdef1</b>"]) {
      expect(shortCommit(v)).toBeNull();
    }
  });
});

describe("buildCommit", () => {
  it("reads the commit from a build-info file", () => {
    const file = join(tmp(), "build-info.json");
    writeFileSync(file, JSON.stringify({ commit: "6ca3d2d" }));
    expect(buildCommit(file)).toBe("6ca3d2d");
  });

  it("is null when the file is missing, unreadable or has no usable commit", () => {
    const dir = tmp();
    expect(buildCommit(join(dir, "absent.json"))).toBeNull();
    for (const [name, content] of [
      ["bad.json", "{not json"],
      ["null.json", "null"],
      ["nocommit.json", "{}"],
      ["nullcommit.json", '{"commit":null}'],
      ["junk.json", '{"commit":"<script>"}'],
    ]) {
      const file = join(dir, name);
      writeFileSync(file, content);
      expect(buildCommit(file)).toBeNull();
    }
  });

  it("is null when running from source (no build-info next to the module)", () => {
    expect(buildCommit()).toBeNull();
  });
});

describe("scripts/write-build-info.mjs", () => {
  const script = resolve("scripts/write-build-info.mjs");
  const run = (env: Record<string, string>): { commit: string | null } => {
    const cwd = tmp();
    // GIT_DIR points nowhere so the git fallback finds no repository.
    execFileSync(process.execPath, [script], { cwd, env: { PATH: process.env.PATH ?? "", GIT_DIR: join(cwd, "no-git"), ...env } });
    return JSON.parse(readFileSync(join(cwd, "dist", "build-info.json"), "utf8"));
  };

  it("records ONEGATE_COMMIT in short form", () => {
    expect(run({ ONEGATE_COMMIT: "6CA3D2D796F1E5D2802A6C73CBCAD4649A21DB5E" })).toEqual({ commit: "6ca3d2d" });
  });

  it("records null when there is no commit to be had, or it is not a commit id", () => {
    expect(run({})).toEqual({ commit: null });
    expect(run({ ONEGATE_COMMIT: "latest; rm -rf /" })).toEqual({ commit: null });
  });
});

describe("/api/health", () => {
  async function health(commit: string | null | undefined): Promise<unknown> {
    const dir = tmp();
    const store = new Store(":memory:");
    const app = createAdminApp({ store, registry: new Registry(), ca: initCa(dir), version: "9.9.9", commit });
    const server = http.createServer(app);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    try {
      const port = (server.address() as { port: number }).port;
      return await (await fetch(`http://127.0.0.1:${port}/api/health`)).json();
    } finally {
      server.close();
    }
  }

  it("includes the commit when the build knows it", async () => {
    expect(await health("6ca3d2d")).toEqual({ ok: true, version: "9.9.9", commit: "6ca3d2d" });
  });

  it("omits the commit when it is unknown", async () => {
    expect(await health(null)).toEqual({ ok: true, version: "9.9.9" });
    expect(await health(undefined)).toEqual({ ok: true, version: "9.9.9" });
  });
});
