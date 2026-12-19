/**
 * DeepSeek integration. DeepSeek's API is OpenAI-compatible at
 * https://api.deepseek.com (also under /v1) and Anthropic-compatible at
 * https://api.deepseek.com/anthropic. Both authenticate with the same API key.
 * The stored key is sent as a Bearer token. A client speaking the Anthropic
 * wire format may also send its placeholder key as `x-api-key`; that header is
 * rewritten to the real key too, so the placeholder never reaches DeepSeek.
 */

import type { Integration, InjectionContext } from "./types.js";

function injectKey(ctx: InjectionContext, what: string): void {
  const apiKey = ctx.credential.data.apiKey;
  if (!apiKey) throw new Error(`DeepSeek ${what} has no "apiKey" field`);
  ctx.headers.authorization = `Bearer ${apiKey}`;
  if (ctx.headers["x-api-key"] !== undefined) ctx.headers["x-api-key"] = apiKey;
}

export const deepseek: Integration = {
  id: "deepseek",
  title: "DeepSeek",
  hosts: ["api.deepseek.com"],
  category: "AI",
  credentialFields: [{ key: "apiKey", label: "API key", secret: true }],
  llmHelp: {
    credentialType:
      "A DeepSeek API key (starts with sk-). OneGate sends it as a Bearer token in the Authorization header.",
    whereToCreate: "https://platform.deepseek.com/api_keys (sign in, then create a new API key).",
    scopes: [
      "Keys are account-wide: one key reaches every DeepSeek model and is billed against the account's prepaid balance, so scope access with OneGate rules and limit spend with the balance you top up.",
    ],
    notes:
      'Paste the key into the "API key" field. The API is OpenAI-compatible at https://api.deepseek.com (or https://api.deepseek.com/v1), so point the client\'s OpenAI base URL there and use DeepSeek model ids (e.g. deepseek-chat, deepseek-reasoner). An Anthropic-compatible endpoint lives at https://api.deepseek.com/anthropic.',
  },
  // LLM calls are POSTs with a body. Buffering it (bounded) lets the proxy
  // replay the request once when the strategy engine fails over mid-request.
  needsBody: true,
  llm: {
    vendor: "deepseek",
    inject(ctx: InjectionContext): void {
      injectKey(ctx, "LLM connection");
    },
  },
  inject(ctx: InjectionContext): void {
    injectKey(ctx, "credential");
  },
};
