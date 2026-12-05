/**
 * GitHub integration. One stored personal access token (classic or
 * fine-grained) covers both the REST API and git-over-HTTPS:
 *
 *  - api.github.com / uploads.github.com → `Authorization: Bearer <pat>`
 *  - github.com / codeload.github.com (git smart HTTP, archive downloads)
 *    → `Authorization: Basic x-access-token:<pat>`
 *  - api.githubcopilot.com/mcp (GitHub's remote MCP server)
 *    → `Authorization: Bearer <pat>`. Only the `/mcp` prefix is claimed and it
 *    is handled by the MCP gateway (per-tool policy, filtered tools/list, see
 *    docs/MCP.md). The rest of that host (the Copilot API) is refused, never
 *    forwarded with the PAT.
 */

import type { Integration, InjectionContext } from "./types.js";

const GIT_HOSTS = new Set(["github.com", "codeload.github.com"]);

/** GitHub's remote MCP server: https://api.githubcopilot.com/mcp/ (and /mcp/x/<toolset>, /mcp/readonly, ...). */
export const GITHUB_MCP_ENDPOINT = { host: "api.githubcopilot.com", path: "/mcp" };

export const github: Integration = {
  id: "github",
  title: "GitHub",
  hosts: ["api.github.com", "uploads.github.com", "github.com", "codeload.github.com", GITHUB_MCP_ENDPOINT],
  mcp: { endpoints: [GITHUB_MCP_ENDPOINT] },
  category: "Developer",
  credentialFields: [{ key: "pat", label: "Personal access token", secret: true }],
  connect: {
    method: "api_key",
    hint: "A GitHub personal access token. A classic token with the repo scope, or a fine-grained token with Contents, Issues, Pull requests and Metadata, both work.",
  },
  connectGuide: {
    consoleUrl: "https://github.com/settings/tokens",
    steps: [
      "Open GitHub token settings at https://github.com/settings/tokens (Settings, then Developer settings, then Personal access tokens).",
      "Pick a token type. A classic token is simplest: click Generate new token (classic). For tighter scoping choose Fine-grained tokens instead.",
      "Classic token: tick the repo scope, which covers code, issues, pull requests and releases on private repositories. Add read:org for organization data, and workflow only if the agent edits GitHub Actions files.",
      "Fine-grained token: under Repository access pick the repositories the agent should reach, then under Permissions grant Contents (read and write), Issues, Pull requests and Metadata.",
      "Set an expiration, click Generate token, and copy the value. GitHub shows it only once.",
      "Paste the token into the field below and click Connect GitHub.",
    ],
  },
  llmHelp: {
    credentialType:
      "A GitHub personal access token (PAT). Either a fine-grained token or a classic token works. OneGate sends it as a Bearer token to the REST API and as Basic auth (user x-access-token) for git over HTTPS and archive downloads.",
    whereToCreate:
      "https://github.com/settings/tokens (on github.com go to Settings, then Developer settings, then Personal access tokens, and pick fine-grained or classic).",
    scopes: [
      'Classic token: the "repo" scope covers code, issues, pull requests and releases on private repositories. Add "read:org" for organization data and "workflow" only if the agent edits GitHub Actions workflow files.',
      "Fine-grained token: select the repositories the agent should reach, then grant Contents (read and write), Issues, Pull requests and Metadata. Add more permissions only if the agent needs them.",
    ],
    notes:
      'In OneGate\'s connect form, paste the token into the single field labeled "Personal access token". The "Credential name" field is just a display label, any name works.',
  },
  inject(ctx: InjectionContext): void {
    const pat = ctx.credential.data.pat;
    if (!pat) throw new Error("GitHub credential has no \"pat\" field");
    if (GIT_HOSTS.has(ctx.host)) {
      const basic = Buffer.from(`x-access-token:${pat}`).toString("base64");
      ctx.headers.authorization = `Basic ${basic}`;
    } else {
      ctx.headers.authorization = `Bearer ${pat}`;
    }
    // GitHub rejects requests without a User-Agent.
    if (!ctx.headers["user-agent"]) ctx.headers["user-agent"] = "onegate";
  },
};
