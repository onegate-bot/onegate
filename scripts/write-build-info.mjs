// Build step: records which commit this build was made from in
// dist/build-info.json, so the admin UI and /api/health can show it next to
// the package version. The commit comes from ONEGATE_COMMIT when set (Docker
// builds have no .git in their context: pass --build-arg ONEGATE_COMMIT=<sha>),
// otherwise from git. When neither is available the file records null and the
// UI shows the version alone. Run by `pnpm build`.
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";

function fromGit() {
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim();
  } catch {
    return "";
  }
}

const raw = (process.env.ONEGATE_COMMIT ?? "").trim() || fromGit();
const commit = /^[0-9a-f]{7,40}$/i.test(raw) ? raw.slice(0, 7).toLowerCase() : null;
mkdirSync("dist", { recursive: true });
writeFileSync("dist/build-info.json", JSON.stringify({ commit }) + "\n");
console.log(`build-info: commit ${commit ?? "unknown"}`);
