/**
 * The gateway proxy.
 *
 * Agents point HTTPS_PROXY at this server with their token as the proxy
 * password (http://agent:og_xxx@gateway:port) and trust the OneGate root CA.
 *
 * CONNECT handling:
 *  - host owned by an integration → TLS-terminate with a minted leaf cert,
 *    parse the inner HTTP, enforce policy, inject credentials, bridge to the
 *    real vendor over fresh TLS, stream the response back.
 *  - any other host → opaque passthrough tunnel (no MITM, no inspection). The
 *    only rules that bite there are host-qualified DENY rules (see
 *    passthroughDenyRule in policy.ts), which refuse the whole host.
 */

import { createHash } from "node:crypto";
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import type { Duplex } from "node:stream";
import type { Ca, LeafCert } from "../ca.js";
import { MAX_ONBOARDING_LINK_TTL_DAYS, parseOnboardingTtlDays, type Store } from "../store/db.js";
import { canonicalizeRequestTarget, evaluate, passthroughDenyRule } from "../policy.js";
import type { Agent, Approval, Connection, LlmStrategy, OwnerNotification, Rule } from "../types.js";
import { connectFlowKind, type Integration, type Registry } from "../integrations/types.js";
import { onSelectionError, selectConnection } from "../llm/strategy.js";
import { createUsageScanner, extractRequestModel, type TokenUsage } from "../llm/usage.js";
import { DISCOVERY_HOST, approvalStatusFor, buildDiscovery, pickIntegrationCandidate } from "../discovery.js";
import { MCP_PATH, serveMcp, unauthorizedResponse, writeMcpResponse, type McpDeps } from "../mcp.js";
import type { SelfMintOutcome } from "../mcp-tools.js";
import { publicBaseUrlFromEnv } from "../util/public-url.js";
import { agentRelaysOwnerLinksFromEnv } from "../util/owner-links.js";

interface SocketCtx {
  kind?: "integration";
  agent: Agent;
  host: string;
  port: number;
  integration: Integration;
}

/** Inner-request context for the agent-facing discovery endpoint. */
interface DiscoveryCtx {
  kind: "discovery";
  agent: Agent;
  host: string;
}

type InnerCtx = SocketCtx | DiscoveryCtx;

/** A resolved LLM routing decision for one inner request. */
interface LlmRoute {
  vendor: string;
  strategy: LlmStrategy;
  /** The agent's ACTIVE connections of this vendor, in configured order. */
  connections: Connection[];
  /** Configured connections of this vendor that are inactive (skipped). */
  inactive: Connection[];
}

/** One upstream LLM attempt: the response plus the request that produced it. */
interface UpstreamAttempt {
  upRes: http.IncomingMessage;
  upstream: http.ClientRequest;
}

/** Statuses that trigger strategy error handling and the failover retry. */
function isRetryableStatus(status: number | undefined): boolean {
  return status === 429 || (status !== undefined && status >= 500);
}

/**
 * A 401 means the injected credential was rejected: another connection may
 * well succeed, so the LLM path fails over on it, and consecutive 401s take the
 * connection out of rotation (see AUTH_FAILURE_DEACTIVATE_AFTER). 403 is left
 * out on purpose: vendors use it for permission and policy refusals that a
 * different key would not fix.
 */
function isAuthFailureStatus(status: number | undefined): boolean {
  return status === 401;
}

/** Dedup window for proactive owner deny-notifications: 24 hours in ms. */
export const OWNER_NOTIFY_DEDUP_MS = 24 * 60 * 60 * 1000;

/**
 * Agent self-mint limits for POST https://onegate.internal/connect-links. A
 * connect link is a bearer capability the bot can hand to anyone, so a bot may
 * mint at most SELF_MINT_PER_HOUR per rolling hour (in-memory, per node) and
 * hold at most SELF_MINT_MAX_OUTSTANDING unused, unexpired self-minted links at
 * once (persisted, so it survives restarts). Over either limit: 429.
 */
export const SELF_MINT_PER_HOUR = 10;
export const SELF_MINT_MAX_OUTSTANDING = 5;
const SELF_MINT_WINDOW_MS = 60 * 60 * 1000;

export interface ProxyOptions {
  ca: Ca;
  store: Store;
  registry: Registry;
  /** Extra TLS options for upstream connections (test hook: custom ca). */
  upstreamTls?: tls.ConnectionOptions;
  /** Override upstream target, e.g. route to a stub in tests. */
  upstreamLookup?: (host: string, port: number) => { host: string; port: number };
  log?: (line: string) => void;
  /**
   * fetch implementation used by the owner-notify dispatcher. Defaults to
   * globalThis.fetch. Override in tests to stub the HTTP POST and avoid real
   * network calls.
   */
  notifyFetch?: typeof fetch;
  /**
   * Base URL for owner-facing links (approve, connect, renew), already
   * validated and without a trailing slash. `onegate start` resolves it once
   * (see src/util/public-url.ts). When omitted it is resolved from the
   * environment on each use.
   */
  publicBaseUrl?: string;
  /**
   * Legacy relay mode (ONEGATE_AGENT_RELAYS_OWNER_LINKS): put approve and
   * renew links back into the agent's 403 so a chat bot can forward them to
   * its owner. The admin app must then require the owner PIN on those links
   * (see src/util/owner-links.ts). When omitted it is read from the
   * environment. Off by default: an agent must never hold a link that
   * approves its own held call or renews its own lease.
   */
  agentRelaysOwnerLinks?: boolean;
  /** Version reported as MCP serverInfo.version. Defaults to "dev". */
  version?: string;
  /**
   * Serve the MCP endpoint directly on the proxy listener (plain-HTTP
   * `POST /mcp` with a Bearer og_ token). Off by default; `onegate start`
   * sets it from ONEGATE_MCP_DIRECT. When off, such a request gets the same
   * 501 as any other plain request. The in-tunnel
   * https://onegate.internal/mcp endpoint is always on.
   */
  mcpDirect?: boolean;
}

const HOP_BY_HOP = new Set([
  "connection",
  "proxy-connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

/**
 * Request headers that must never reach an upstream vendor, on top of the
 * hop-by-hop set.
 *
 * - `authorization`: the caller's client-side auth is replaced by the injected
 *   credential; forwarding it would leak the agent's own token upstream.
 * - `x-onegate-connection`: a OneGate-internal routing control that selects
 *   which stored connection to use. It is consumed entirely by
 *   `resolveConnectionForRequest` / the LLM route resolver and is meaningless
 *   to the vendor, but it carries operator-meaningful connection ids and names
 *   that would otherwise land in third-party request logs.
 */
const STRIPPED_REQUEST_HEADERS = new Set(["authorization", "x-onegate-connection"]);

/**
 * Headers a client may never remove by naming them in `Connection`.
 *
 * RFC 7230 lets a sender scope arbitrary headers to the current hop, but a
 * caller must not be able to use that to strip fields the gateway's own
 * correctness depends on. `host` and `content-length` are both reassigned by
 * the forward paths after this function returns, so dropping them here would
 * be harmless today; keeping them explicitly protected means a future caller
 * that stops reassigning them does not silently inherit a client-controlled
 * hole. `authorization` / `x-onegate-connection` are unconditionally removed
 * by STRIPPED_REQUEST_HEADERS either way, so naming them changes nothing.
 */
const CONNECTION_STRIP_EXEMPT = new Set(["host", "content-length"]);

/**
 * Parses the hop-scoped header names a client declared in its `Connection`
 * header (RFC 7230 §6.1). The value is a comma-separated token list; node
 * joins repeated `Connection` headers into one string, but the type also
 * admits string[], so both shapes are handled.
 *
 * Tokens naming a header in CONNECTION_STRIP_EXEMPT are ignored, so a hostile
 * `Connection: host` cannot break the forwarded request.
 */
function connectionScopedHeaders(value: string | string[] | undefined): Set<string> {
  const names = new Set<string>();
  if (value === undefined) return names;
  for (const part of (Array.isArray(value) ? value : [value]).join(",").split(",")) {
    const name = part.trim().toLowerCase();
    if (name && !CONNECTION_STRIP_EXEMPT.has(name)) names.add(name);
  }
  return names;
}

/**
 * Builds the upstream request headers for a forwarded request: everything the
 * client sent, minus hop-by-hop headers and the OneGate-internal headers above.
 *
 * The hop-by-hop set is both the fixed HOP_BY_HOP list and, per RFC 7230 §6.1,
 * every field name the client itself listed in its `Connection` header. Those
 * were declared meaningful only to the previous hop, so relaying them to the
 * vendor is a conformance defect in an intermediary.
 *
 * Shared by both forward paths (the normal integration path and the LLM-routed
 * path) so the two can never drift apart on what they leak upstream.
 */
export function forwardHeaders(reqHeaders: http.IncomingHttpHeaders): http.IncomingHttpHeaders {
  const clientScoped = connectionScopedHeaders(reqHeaders.connection);
  const headers: http.IncomingHttpHeaders = {};
  for (const [k, v] of Object.entries(reqHeaders)) {
    if (HOP_BY_HOP.has(k) || STRIPPED_REQUEST_HEADERS.has(k) || clientScoped.has(k)) continue;
    headers[k] = v;
  }
  return headers;
}

/** Cap for buffered bodies (integrations with `needsBody`). */
function maxBufferedBody(): number {
  const fromEnv = Number(process.env.ONEGATE_MAX_BUFFERED_BODY);
  return Number.isFinite(fromEnv) && fromEnv > 0 ? fromEnv : 32 * 1024 * 1024;
}

class BodyTooLargeError extends Error {
  constructor(limit: number) {
    super(`Request body exceeds the gateway's ${limit} byte signing buffer`);
  }
}

/** A CONNECT passthrough destination that resolves somewhere internal. */
class BlockedDestinationError extends Error {
  constructor(target: string) {
    super(`Passthrough to internal destination refused: ${target}`);
  }
}

function readBody(req: http.IncomingMessage, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > limit) {
        // Reject but keep draining so the 413 response can still be
        // written back over the (kept-alive) TLS socket.
        chunks.length = 0;
        reject(new BodyTooLargeError(limit));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

/** A request header may arrive as a string or string[]; take the first value. */
function singleHeader(value: string | string[] | undefined): string | null {
  if (value === undefined) return null;
  return Array.isArray(value) ? (value[0] ?? null) : value;
}

function parseProxyAuth(header: string | undefined): string | null {
  if (!header) return null;
  const [scheme, value] = header.split(" ");
  if (!scheme || !value) return null;
  if (scheme.toLowerCase() === "basic") {
    const decoded = Buffer.from(value, "base64").toString("utf8");
    const idx = decoded.indexOf(":");
    return idx === -1 ? decoded : decoded.slice(idx + 1);
  }
  if (scheme.toLowerCase() === "bearer") return value;
  return null;
}

/**
 * Validates the host parsed from a CONNECT authority before it is used for
 * integration resolution or leaf-cert minting. A well-formed DNS host contains
 * only letters, digits, dots and hyphens; anything else (path separators, `..`,
 * control chars, whitespace) is rejected. This blocks a crafted CONNECT host
 * such as `../../../tmp/evil.amazonaws.com` from reaching `ca.leafFor`, where it
 * would otherwise write a cert + private key outside the certs directory. The
 * sanitization in `Ca.leafFor` is the backstop; this is the front door.
 *
 * Beyond the charset, we reject any host that is or contains a bare `..`
 * traversal token (e.g. `..` or `a..b`), which the charset alone would admit.
 */
export function isValidConnectHost(host: string): boolean {
  if (!/^[a-z0-9.-]+$/i.test(host)) return false;
  if (host.includes("..")) return false;
  return true;
}

/**

 * Pipes an upstream response body back to the agent, with both ends' failures
 * handled.
 *
 * Response headers are already sent by the time the body flows, so a mid-body
 * failure cannot be turned into a clean 502. The only correct move is to tear
 * the other side down so the agent sees a truncated response rather than a
 * silently short one.
 *
 * Without the `upRes` listener a mid-body upstream failure (RST, premature
 * close, TLS teardown) emits an 'error' with no handler, which Node escalates
 * to an uncaught exception. There is no process-level `uncaughtException`
 * handler, so that kills the single shared proxy process and drops every
 * agent's traffic at once.
 *
 * The `res` listener covers the reverse direction: when the agent goes away
 * mid-body the upstream request is destroyed, instead of being left streaming
 * into a dead socket and leaking its connection.
 */

/**
 * Hostnames that always name the local machine regardless of what the resolver
 * says. `localhost` is normally a loopback A/AAAA record and would be caught by
 * the resolved-address check below, but a poisoned or unusual resolver could
 * map it elsewhere; either way an agent has no business tunnelling to it.
 */
const LOCAL_HOSTNAMES = new Set(["localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"]);

/**
 * True when `ip` is a literal address OneGate must never open a passthrough
 * tunnel to. The gateway runs alongside private infrastructure (in the fleet
 * deployment the OneGate admin API itself binds 172.17.0.1:8080), so an
 * unrestricted CONNECT tunnel turns any authenticated agent into an SSRF pivot
 * onto the admin plane, the docker bridge, and cloud metadata.
 *
 * Blocked: loopback (127/8, ::1), link-local (169.254/16, fe80::/10, which
 * covers cloud metadata at 169.254.169.254), RFC1918 private (10/8, 172.16/12,
 * 192.168/16), IPv6 unique-local (fc00::/7), CGNAT (100.64/10) and the
 * unspecified addresses (0.0.0.0, ::). IPv4-mapped IPv6 forms
 * (`::ffff:127.0.0.1`) are unwrapped first so they cannot smuggle a blocked v4
 * address past the v6 checks.
 *
 * A non-address string returns false: this helper only judges IPs. Hostnames
 * are handled by resolving them and re-checking the result (see resolveTarget).
 */
export function isBlockedDestination(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 0) return false;

  if (family === 6) {
    const v6 = ip.toLowerCase().split("%")[0]; // strip any zone index
    // Unwrap IPv4-mapped/compatible forms (::ffff:127.0.0.1, ::127.0.0.1) and
    // re-judge as IPv4, otherwise ::ffff:169.254.169.254 would sail through.
    const mapped = /^::(?:ffff:)?(\d+\.\d+\.\d+\.\d+)$/.exec(v6);
    if (mapped) return isBlockedDestination(mapped[1]);
    if (v6 === "::1" || v6 === "::") return true;
    if (/^fe[89ab]/.test(v6)) return true; // fe80::/10 link-local
    if (/^f[cd]/.test(v6)) return true; // fc00::/7 unique-local
    return false;
  }

  const octets = ip.split(".").map(Number);
  if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o))) return false;
  const [a, b] = octets;
  if (a === 0) return true; // 0.0.0.0/8 unspecified ("this network")
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 10) return true; // 10.0.0.0/8 private
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local + metadata
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  return false;
}

/**
 * Operator escape hatch. Some deployments genuinely need agents to tunnel to an
 * internal host (a self-hosted vendor on the same LAN, for example). Blocked by
 * default; set ONEGATE_ALLOW_INTERNAL_PASSTHROUGH=1 to opt back in to the old
 * unrestricted behaviour.
 */
function internalPassthroughAllowed(): boolean {
  const raw = process.env.ONEGATE_ALLOW_INTERNAL_PASSTHROUGH?.trim().toLowerCase();
  return raw === "1" || raw === "true";
}

export function pipeUpstreamResponse(
  upRes: http.IncomingMessage,
  res: http.ServerResponse,
  upstream: { destroy: (err?: Error) => void },
  onError?: (err: Error) => void,
): void {
  upRes.on("error", (err: Error) => {
    onError?.(err);
    res.destroy();
  });
  res.on("error", () => upstream.destroy());
  upRes.pipe(res);

}

export class GatewayProxy {
  private server: http.Server;
  /** Inner HTTP parser for MITM'd TLS sockets. */
  private inner: http.Server;
  private ctxBySocket = new WeakMap<Duplex, InnerCtx>();
  /** Per-agent timestamps (ms) of recent connect-link self-mints. */
  private selfMintLog = new Map<string, number[]>();
  private opts: ProxyOptions;
  private log: (line: string) => void;
  /**
   * Dedicated upstream agent. The default globalAgent may have captured an
   * ambient corporate proxy via NODE_USE_ENV_PROXY at process start; the
   * gateway must always dial vendors directly.
   */
  private upstreamAgent: https.Agent;
  /**
   * Every live CONNECT tunnel socket. Once a socket is hijacked by the
   * 'connect' handler it is no longer tracked by `this.server`, so
   * `server.closeAllConnections()` cannot reach it and `server.close()`'s
   * callback would otherwise wait forever for the tunnel to drain (a
   * persistent agent tunnel never drains on its own). Tracking them lets
   * `close()` destroy them deterministically for a prompt shutdown.
   */
  private tunnels = new Set<Duplex>();

  constructor(opts: ProxyOptions) {
    this.opts = opts;
    this.log = opts.log ?? (() => {});
    // Teach host resolution about owner-supplied instance origins. Wired here
    // (rather than at each call site) so every proxy, including in tests, sees
    // the same host view as the store it was constructed with.
    opts.registry.setInstanceOriginLookup((host) => opts.store.instanceOriginClaimFor(host));
    this.upstreamAgent = new https.Agent({ keepAlive: true, ...opts.upstreamTls });
    this.server = http.createServer((req, res) => {
      // One opt-in plain-HTTP route: the MCP endpoint for clients that cannot
      // be pointed through the proxy (see src/mcp.ts). Origin-form only, so an
      // absolute-form proxy request (`GET http://host/mcp`) is still refused.
      if (this.opts.mcpDirect === true && (req.url ?? "").split("?")[0] === MCP_PATH) {
        this.onDirectMcp(req, res);
        return;
      }
      // Plain (non-CONNECT) proxy requests are not supported: the gateway
      // only mediates HTTPS traffic.
      res.writeHead(501, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "OneGate only proxies HTTPS (CONNECT)" }));
    });
    this.server.on("connect", (req, socket, head) => this.onConnect(req, socket, head));
    this.inner = http.createServer((req, res) => {
      // onInnerRequest is async: anything that throws inside it (a bug, a
      // store error, Node rejecting a request option) becomes a rejected
      // promise. Unhandled, that terminates the whole gateway for every agent,
      // so it is caught here and fails ONLY this request.
      this.onInnerRequest(req, res).catch((err: unknown) => this.failInnerRequest(req, res, err));
    });
    this.inner.on("clientError", (_err, socket) => socket.destroy());
  }

  listen(port: number, host = "0.0.0.0"): Promise<number> {
    return new Promise((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(port, host, () => {
        resolve((this.server.address() as net.AddressInfo).port);
      });
    });
  }

  close(): Promise<void> {
    return new Promise((resolve) => {
      this.upstreamAgent.destroy();
      // Destroy every live tunnel socket: hijacked CONNECT sockets are not
      // tracked by the servers, so without this `server.close()` would hang
      // until a tunnel happens to drain (a persistent agent tunnel never does).
      for (const sock of this.tunnels) sock.destroy();
      this.tunnels.clear();
      this.inner.close();
      this.inner.closeAllConnections();
      this.server.close(() => resolve());
      this.server.closeAllConnections();
      // The listeners are closed and all sockets destroyed above; resolve
      // promptly rather than depending solely on the close callback, which can
      // still be delayed by edge-case socket states.
      resolve();
    });
  }

  /** Dependencies of the MCP endpoint, bound to this proxy. */
  private mcpDeps(): McpDeps {
    return {
      store: this.opts.store,
      registry: this.opts.registry,
      mintConnectLink: (agent, input) => this.selfMintConnectLink(agent, input),
      log: this.log,
      serverVersion: this.opts.version ?? "dev",
    };
  }

  /**
   * The MCP endpoint addressed directly on the proxy listener. Authenticated
   * with the agent's og_ token in `Authorization` (Bearer, or Basic with the
   * token as password, as in Proxy-Authorization). A missing or unknown token
   * gets a 401 with a JSON-RPC error body and an `auth_failed` audit row.
   */
  private onDirectMcp(req: http.IncomingMessage, res: http.ServerResponse): void {
    const token = parseProxyAuth(singleHeader(req.headers.authorization) ?? undefined);
    const agent = token ? this.opts.store.getAgentByToken(token) : null;
    if (!agent) {
      this.opts.store.audit({
        host: DISCOVERY_HOST,
        method: req.method ?? null,
        path: MCP_PATH,
        decision: "auth_failed",
        status: 401,
      });
      writeMcpResponse(res, unauthorizedResponse());
      // The body (if any) is not read: close once the 401 is flushed.
      res.on("finish", () => req.destroy());
      return;
    }
    void serveMcp(this.mcpDeps(), agent, DISCOVERY_HOST, req, res);
  }

  private onConnect(req: http.IncomingMessage, socket: Duplex, head: Buffer): void {
    // Attach the error listener BEFORE any write. A hijacked CONNECT socket has
    // no other 'error' listener, so a write that races a client reset (EPIPE,
    // ECONNRESET) on, e.g., the 400 below would be an unhandled 'error' event
    // and crash the whole gateway, pre-authentication.
    socket.on("error", () => socket.destroy());
    const [host, portStr] = (req.url ?? "").split(":");
    const port = Number(portStr) || 443;
    // Reject an empty or malformed host up front. Without a strict charset guard
    // a crafted host containing `/` or `..` flows into ca.leafFor and writes a
    // cert + private key to an arbitrary path (leaf-cert path traversal).
    if (!host || !isValidConnectHost(host)) {
      socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
      return;
    }
    // Track the tunnel so close() can tear it down deterministically.
    this.tunnels.add(socket);
    socket.once("close", () => this.tunnels.delete(socket));

    const token = parseProxyAuth(req.headers["proxy-authorization"]);
    const agent = token ? this.opts.store.getAgentByToken(token) : null;
    if (!agent) {
      this.opts.store.audit({ host, decision: "auth_failed" });
      socket.end(
        'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="onegate"\r\n\r\n',
      );
      return;
    }

    // Agent-facing discovery: a bot CONNECTs to the sentinel host to learn
    // which accounts and URLs it can reach (see #5438, #5450). It is served
    // locally over a MITM leaf, never forwarded upstream.
    if (host.toLowerCase() === DISCOVERY_HOST && port === 443) {
      // Fire and forget: the TLS-terminating paths are async because the leaf
      // keygen runs off the event loop, and they own their own failure handling
      // (see leafOrDestroy), so there is nothing for onConnect to await on.
      void this.terminateDiscovery(agent, host, socket, head);
      return;
    }

    // A host may be claimed by several integrations (api.github.com belongs
    // to both the github PAT integration and github-app). Candidates arrive
    // most-specific-first, so a broad dot-suffix claim can never outrank an
    // exact owner here. The connected one wins; with none or several
    // connected, the most specific candidate does.
    //
    // No path is known at CONNECT time, so this is the host-only view: it only
    // decides whether to MITM-terminate the host (every candidate terminates
    // identically). When a path-scoped claim is in play, the integration is
    // re-resolved per inner request in onInnerRequest, where the path is known.
    const integration = this.pickCandidate(this.opts.registry.resolveHostCandidates(host));
    if (!integration || port !== 443) {
      this.passthrough(agent, host, port, socket, head);
      return;
    }
    void this.terminate(agent, integration, host, port, socket, head);
  }

  /**
   * Picks one integration from an ordered candidate list: the first with a
   * connected credential, else the first candidate. The list is already sorted
   * most-specific-first by the registry, so a path-scoped claim outranks a bare
   * host claim, and a connected credential then breaks ties among equals.
   */
  private pickCandidate(candidates: Integration[]): Integration | null {
    return pickIntegrationCandidate(this.opts.store, candidates);
  }

  /**
   * Opaque tunnel for hosts we have no integration for.
   *
   * Because this path is a raw byte pipe there is no policy inspection of the
   * inner protocol at all, so the destination address is the only thing we can
   * enforce on. Everything internal is refused before net.connect (see
   * isBlockedDestination); without that, an authenticated agent could CONNECT
   * to 172.17.0.1:8080 (the admin API) or 169.254.169.254 (cloud metadata) and
   * use the gateway as an SSRF pivot past the network segmentation that is
   * supposed to keep agents off the admin plane.
   *
   * Hostnames are resolved and the resolved address is both checked and then
   * dialled directly ("pinning"), so a DNS entry that flips between the check
   * and the connect cannot land us on a blocked address (DNS rebinding).
   */
  private passthrough(agent: Agent, host: string, port: number, socket: Duplex, head: Buffer): void {
    // Host-qualified DENY rules (`<host>[/<path>]` globs) are the one piece of
    // policy that can apply to an opaque tunnel: the CONNECT host is the only
    // thing visible. Checked before the upstreamLookup override and before DNS
    // resolution, so a denied host is never resolved or dialled. The path part
    // and methods of the rule cannot be seen through the tunnel, so a match
    // refuses the whole host (fail-closed). Allow rules are not consulted:
    // passthrough stays default-open for hosts no deny names.
    const denyRule = passthroughDenyRule(this.opts.store.rulesForAgent(agent), host);
    if (denyRule) {
      this.opts.store.audit({
        agentId: agent.id,
        agentName: agent.name,
        host,
        decision: "deny",
        ruleId: denyRule.id,
        status: 403,
      });
      this.log(`passthrough denied ${agent.name} -> ${host}:${port} (rule ${denyRule.id})`);
      socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      return;
    }
    const override = this.opts.upstreamLookup?.(host, port);
    if (override) {
      // An upstreamLookup target is operator-sanctioned (it is how tests and
      // operators deliberately redirect upstream to a local fixture), so it is
      // dialled as given. The guard applies to agent-chosen destinations.
      this.openTunnel(agent, host, override, socket, head);
      return;
    }
    void this.resolveTarget(host, port).then(
      (target) => this.openTunnel(agent, host, target, socket, head),
      (err: Error) => {
        if (err instanceof BlockedDestinationError) {
          this.opts.store.audit({
            agentId: agent.id,
            agentName: agent.name,
            host,
            // The Decision union has no dedicated "blocked" value, so a
            // gateway-side refusal is recorded as a deny (audit-meta already
            // renders a null ruleId deny as "Blocked by OneGate").
            decision: "deny",
            status: 403,
          });
          this.log(`passthrough blocked ${agent.name} -> ${host}:${port} (${err.message})`);
          socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
          return;
        }
        socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
      },
    );
  }

  /**
   * Resolves a CONNECT destination to a concrete address to dial, rejecting
   * with BlockedDestinationError when it points anywhere internal. An IP
   * literal is judged directly; a hostname is resolved first and the resolved
   * address is what we both judge and return, so the caller dials the exact
   * address that passed the check.
   */
  private async resolveTarget(host: string, port: number): Promise<{ host: string; port: number }> {
    if (internalPassthroughAllowed()) return { host, port };

    if (net.isIP(host) !== 0) {
      if (isBlockedDestination(host)) throw new BlockedDestinationError(host);
      return { host, port };
    }

    if (LOCAL_HOSTNAMES.has(host.toLowerCase())) throw new BlockedDestinationError(host);

    const { address } = await dns.promises.lookup(host);
    if (isBlockedDestination(address)) throw new BlockedDestinationError(`${host} -> ${address}`);
    return { host: address, port };
  }

  /** Dials an already-vetted destination and bridges the two sockets. */
  private openTunnel(
    agent: Agent,
    host: string,
    target: { host: string; port: number },
    socket: Duplex,
    head: Buffer,
  ): void {
    if (socket.destroyed) return;
    const upstream = net.connect(target.port, target.host, () => {
      this.opts.store.audit({
        agentId: agent.id,
        agentName: agent.name,
        host,
        decision: "passthrough",
      });
      socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    upstream.on("error", () => {
      socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
    });
    socket.on("close", () => upstream.destroy());
  }

  /** MITM path: terminate TLS with our leaf cert and parse the inner HTTP. */
  private async terminate(
    agent: Agent,
    integration: Integration,
    host: string,
    port: number,
    socket: Duplex,
    head: Buffer,
  ): Promise<void> {
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    const leaf = await this.leafOrDestroy(host, socket);
    if (!leaf) return;
    // Bytes the client pipelined after the CONNECT head (typically its TLS
    // ClientHello) are CIPHERTEXT: they belong on the raw socket, ahead of
    // whatever arrives next, so the TLS layer reads them first. Unshifting them
    // onto the TLSSocket would inject them on the decrypted side and break the
    // handshake.
    if (head.length) socket.unshift(head);
    const tlsSocket = new tls.TLSSocket(socket as net.Socket, {
      isServer: true,
      key: leaf.key,
      cert: leaf.cert,
    });

    tlsSocket.on("error", () => tlsSocket.destroy());
    this.ctxBySocket.set(tlsSocket, { kind: "integration", agent, host, port, integration });
    this.inner.emit("connection", tlsSocket);
  }

  /**
   * Resolves the leaf for an already-accepted CONNECT, or tears the tunnel down.
   *
   * Minting is asynchronous (the RSA keygen runs off the event loop), so the
   * client may go away, or the mint may fail, between the 200 and the TLS
   * handshake. In either case there is no way to signal an error in-band -- the
   * success line is already on the wire and the client is waiting to speak TLS
   * -- so the only correct move is to destroy the socket rather than leave a
   * half-open tunnel hanging until it times out.
   */
  private async leafOrDestroy(host: string, socket: Duplex): Promise<LeafCert | null> {
    try {
      const leaf = await this.opts.ca.leafForAsync(host);
      // The client may have hung up while the key was being generated; using a
      // destroyed socket would throw inside the TLSSocket constructor.
      if (socket.destroyed) return null;
      return leaf;
    } catch {
      socket.destroy();
      return null;
    }
  }

  /**
   * MITM path for the agent-facing discovery endpoint. Same TLS termination
   * as terminate(), but the inner request is served locally (no upstream) by
   * handleDiscovery(). The bot trusts our root CA, so the leaf for the
   * sentinel host validates.
   */
  private async terminateDiscovery(
    agent: Agent,
    host: string,
    socket: Duplex,
    head: Buffer,
  ): Promise<void> {
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    const leaf = await this.leafOrDestroy(host, socket);
    if (!leaf) return;
    // Bytes the client pipelined after the CONNECT head (typically its TLS
    // ClientHello) are CIPHERTEXT: they belong on the raw socket, ahead of
    // whatever arrives next, so the TLS layer reads them first. Unshifting them
    // onto the TLSSocket would inject them on the decrypted side and break the
    // handshake.
    if (head.length) socket.unshift(head);
    const tlsSocket = new tls.TLSSocket(socket as net.Socket, {
      isServer: true,
      key: leaf.key,
      cert: leaf.cert,
    });

    tlsSocket.on("error", () => tlsSocket.destroy());
    this.ctxBySocket.set(tlsSocket, { kind: "discovery", agent, host });
    this.inner.emit("connection", tlsSocket);
  }

  /**
   * The agent-facing OneGate self-service surface on the onegate.internal
   * sentinel host. Served locally (never forwarded upstream), secret-free.
   *
   *  - GET  /              -> discovery JSON for the authenticated agent.
   *  - POST /connect-links -> mint a single-use OAuth connect link scoped to
   *    the authenticated agent, so the bot can hand it straight to its owner
   *    without the operator having to mint it.
   *  - GET  /approvals/:id -> status of one of the agent's own held calls
   *    (pending/approved/rejected/expired). Never carries the decision token.
   *  - POST /mcp           -> the same self-service as MCP tools (src/mcp.ts).
   */
  private handleDiscovery(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    ctx: DiscoveryCtx,
  ): void {
    const method = (req.method ?? "GET").toUpperCase();
    const path = (req.url ?? "/").split("?")[0];

    if (method === "GET" && path === "/") {
      const result = buildDiscovery(this.opts.store, this.opts.registry, ctx.agent);
      this.log(`discovery ${ctx.agent.name} -> ${result.integrations.length} integration(s)`);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(result));
      return;
    }

    // Token-free status of one of the calling agent's held calls, so a bot can
    // poll for its owner's decision without ever holding the decision link.
    const statusMatch = /^\/approvals\/([A-Za-z0-9_-]+)$/.exec(path);
    if (statusMatch) {
      if (method !== "GET") {
        res.writeHead(405, { "content-type": "application/json", allow: "GET" });
        res.end(JSON.stringify({ error: "method_not_allowed" }));
        return;
      }
      const view = approvalStatusFor(this.opts.store, ctx.agent.id, statusMatch[1]);
      // Another agent's approval is reported exactly like a missing one.
      if (!view) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "unknown_approval" }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(view));
      return;
    }

    if (path === MCP_PATH) {
      void serveMcp(this.mcpDeps(), ctx.agent, ctx.host, req, res);
      return;
    }

    if (path === "/connect-links") {
      if (method !== "POST") {
        res.writeHead(405, { "content-type": "application/json", allow: "POST" });
        res.end(JSON.stringify({ error: "method_not_allowed" }));
        return;
      }
      this.handleSelfMintConnectLink(req, res, ctx);
      return;
    }

    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
  }

  /**
   * Enforces the self-mint limits (see SELF_MINT_PER_HOUR). Returns null and
   * records the mint when allowed, else the 429 reason.
   */
  private selfMintLimited(
    agentId: string,
  ): { error: string; message: string; retryAfterSeconds: number } | null {
    const nowMs = Date.now();
    const recent = (this.selfMintLog.get(agentId) ?? []).filter(
      (t) => nowMs - t < SELF_MINT_WINDOW_MS,
    );
    if (recent.length >= SELF_MINT_PER_HOUR) {
      this.selfMintLog.set(agentId, recent);
      return {
        error: "rate_limited",
        message: `At most ${SELF_MINT_PER_HOUR} connect links per hour can be self-minted. Retry later.`,
        retryAfterSeconds: Math.max(1, Math.ceil((recent[0] + SELF_MINT_WINDOW_MS - nowMs) / 1000)),
      };
    }
    if (this.opts.store.countOutstandingSelfMintedLinks(agentId) >= SELF_MINT_MAX_OUTSTANDING) {
      this.selfMintLog.set(agentId, recent);
      return {
        error: "too_many_outstanding_links",
        message: `At most ${SELF_MINT_MAX_OUTSTANDING} unused self-minted connect links may be outstanding. Use or let one expire first.`,
        retryAfterSeconds: 60,
      };
    }
    recent.push(nowMs);
    this.selfMintLog.set(agentId, recent);
    return null;
  }

  /**
   * Mints an onboarding link for the CALLING agent only. The agent is taken
   * from the authenticated proxy token (ctx.agent), never from the request
   * body, so a bot can only ever mint a link scoped to itself. Secret-free:
   * the owner enters their OAuth client id/secret on the wizard page, not here.
   */
  private handleSelfMintConnectLink(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    ctx: DiscoveryCtx,
  ): void {
    const chunks: Buffer[] = [];
    let tooBig = false;
    req.on("data", (c: Buffer) => {
      if (tooBig) return;
      chunks.push(c);
      if (chunks.reduce((n, b) => n + b.length, 0) > 64 * 1024) {
        tooBig = true;
        res.writeHead(413, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "body_too_large" }));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (tooBig) return;
      // This runs in an event listener: an uncaught throw here would be an
      // uncaughtException and take the whole gateway down. Fail this request.
      try {
        this.finishSelfMintConnectLink(chunks, res, ctx);
      } catch (err) {
        this.log(`connect-link self-mint failed for ${ctx.agent.name}: ${(err as Error)?.message ?? String(err)}`);
        if (!res.headersSent) {
          res.writeHead(500, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "internal_error" }));
        } else {
          res.destroy();
        }
      }
    });
    req.on("error", () => {
      if (tooBig) return;
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "bad_request" }));
    });
  }

  /** Parses a self-mint request body and answers it. May throw. */
  private finishSelfMintConnectLink(chunks: Buffer[], res: http.ServerResponse, ctx: DiscoveryCtx): void {
    let body: Record<string, unknown> = {};
    const raw = Buffer.concat(chunks).toString("utf8").trim();
    if (raw) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch {
        parsed = undefined;
      }
      // `null`, arrays and scalars are valid JSON but not a request body.
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "invalid_json" }));
        return;
      }
      body = parsed as Record<string, unknown>;
    }
    const outcome = this.selfMintConnectLink(ctx.agent, body);
    res.writeHead(outcome.status, {
      "content-type": "application/json",
      ...(outcome.retryAfterSeconds ? { "retry-after": String(outcome.retryAfterSeconds) } : {}),
    });
    res.end(JSON.stringify(outcome.payload));
  }

  /**
   * Validates a self-mint request and mints a connect link for `agent` (never
   * an agent named in the input). The single self-mint path, shared by
   * POST https://onegate.internal/connect-links and the MCP
   * request_connect_link tool, so both are bound by the same limits. May throw.
   */
  private selfMintConnectLink(agent: Agent, body: Record<string, unknown>): SelfMintOutcome {
    const integrationId = body.integrationId;
    if (!integrationId || typeof integrationId !== "string") {
      return { status: 400, payload: { error: "integrationId is required" } };
    }
    const integration = this.opts.registry.get(integrationId);
    if (!integration || !connectFlowKind(integration)) {
      return { status: 400, payload: { error: "integration_not_connectable" } };
    }
    const ttlDays = parseOnboardingTtlDays(body.ttlDays);
    if (ttlDays === null) {
      return {
        status: 400,
        payload: {
          error: "invalid_ttl_days",
          message: `ttlDays must be an integer from 1 to ${MAX_ONBOARDING_LINK_TTL_DAYS}.`,
        },
      };
    }
    const limited = this.selfMintLimited(agent.id);
    if (limited) {
      this.log(`connect-link self-mint ${agent.name} refused: ${limited.error}`);
      return {
        status: 429,
        payload: { error: limited.error, message: limited.message },
        retryAfterSeconds: limited.retryAfterSeconds,
      };
    }
    const link = this.opts.store.createOnboardingLink({
      mintedBy: "agent",
      agentId: agent.id,
      integrationId: integration.id,
      scopes: Array.isArray(body.scopes) ? body.scopes.map(String) : undefined,
      connectionName:
        typeof body.connectionName === "string" && body.connectionName.trim()
          ? body.connectionName.trim()
          : undefined,
      ttlDays,
    });
    const base = this.publicBase();
    this.log(`connect-link self-mint ${agent.name} -> ${integration.id}`);
    return {
      status: 201,
      payload: {
        token: link.token,
        url: `${base}/connect/${integration.id}/${link.token}`,
        expiresAt: link.expiresAt,
      },
    };
  }

  /** Base URL for owner-facing links. */
  private publicBase(): string {
    return this.opts.publicBaseUrl ?? publicBaseUrlFromEnv().url;
  }

  /** Whether approve/renew links may be returned to the agent (legacy relay mode). */
  private agentRelaysOwnerLinks(): boolean {
    return this.opts.agentRelaysOwnerLinks ?? agentRelaysOwnerLinksFromEnv();
  }

  /**
   * Fire-and-forget: dispatches an owner notification webhook POST.
   * Marks the row delivered on 2xx or failed otherwise. Never throws.
   */
  private dispatchOwnerNotification(
    row: OwnerNotification,
    payload: {
      agentId: string;
      agentName: string;
      integrationId: string;
      integrationTitle: string;
      connectUrl: string | null;
      connectExpiresAt: string | null;
      reason: string;
      /** Set for approval_required: the held call's id (the link's subject). */
      approvalId?: string;
    },
    webhookUrl: string,
  ): void {
    const notifyFetch = this.opts.notifyFetch ?? globalThis.fetch;
    const body = JSON.stringify({
      type: "onegate.owner_notify",
      agentId: payload.agentId,
      agentName: payload.agentName,
      integrationId: payload.integrationId,
      integrationTitle: payload.integrationTitle,
      connectUrl: payload.connectUrl,
      connectExpiresAt: payload.connectExpiresAt,
      reason: payload.reason,
      ...(payload.approvalId ? { approvalId: payload.approvalId } : {}),
      ts: new Date().toISOString(),
    });
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 10_000);
    notifyFetch(webhookUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
      signal: controller.signal,
    })
      .then((resp) => {
        clearTimeout(timeout);
        if (resp.ok) {
          this.opts.store.markOwnerNotification(row.id, {
            status: "delivered",
            deliveredAt: new Date().toISOString(),
            incrementAttempt: true,
          });
        } else {
          this.opts.store.markOwnerNotification(row.id, {
            status: "failed",
            error: `HTTP ${resp.status}`,
            incrementAttempt: true,
          });
          this.log(`owner-notify failed for agent ${payload.agentId} / ${payload.integrationId}: HTTP ${resp.status}`);
        }
      })
      .catch((err: unknown) => {
        clearTimeout(timeout);
        const msg = err instanceof Error ? err.message : String(err);
        this.opts.store.markOwnerNotification(row.id, {
          status: "failed",
          error: msg,
          incrementAttempt: true,
        });
        this.log(`owner-notify error for agent ${payload.agentId} / ${payload.integrationId}: ${msg}`);
      });
  }

  /**
   * Checks dedup and, if the agent has a notify webhook configured and the
   * (agent, integration) pair has not been notified within OWNER_NOTIFY_DEDUP_MS,
   * enqueues an owner_notification row and fires the webhook dispatcher
   * asynchronously (non-blocking). Only call this for KNOWN CREDENTIAL
   * integrations (non-LLM, has connect flow). Only call for default-deny
   * (ruleId === null) on the policy branch; always call for
   * connection_not_granted and no_credential branches (those are always
   * "not connected yet" states, regardless of ruleId).
   */
  private maybeNotifyOwner(
    agent: Agent,
    integration: Integration,
    reason: string,
    opts: {
      /**
       * A lapsed access lease: notify with a one-tap RENEWAL link (re-stamps the
       * rule, no credential re-entry) and dedup on `dedupKey` (per lapse) instead
       * of the (agent, integration) time window, so each new lapse always
       * reaches the owner but repeated requests within one lapse do not spam.
       */
      lease?: { ruleId: string; dedupKey: string };
    } = {},
  ): void {
    // LLM vendor integrations have no owner-notify concept.
    if (!connectFlowKind(integration)) return;
    // Only fire if the agent has a webhook configured.
    const webhookUrl = this.opts.store.getAgentNotify(agent.id);
    if (!webhookUrl) return;
    // Dedup: lease lapses dedup per-lapse (dedupKey); everything else dedups on
    // the (agent, integration) time window.
    if (opts.lease) {
      if (this.opts.store.findOwnerNotificationByDedupKey(opts.lease.dedupKey)) return;
    } else {
      const sinceIso = new Date(Date.now() - OWNER_NOTIFY_DEDUP_MS).toISOString();
      if (this.opts.store.findRecentOwnerNotification(agent.id, integration.id, sinceIso)) return;
    }
    // Mint/reuse the right link: a renewal link for a lapsed lease, else connect.
    const base = this.publicBase();
    let link;
    let url: string;
    if (opts.lease) {
      link =
        this.opts.store.activeRenewalLinkFor(opts.lease.ruleId) ??
        this.opts.store.createOnboardingLink({
          agentId: agent.id,
          integrationId: integration.id,
          ruleId: opts.lease.ruleId,
        });
      url = `${base}/renew/${link.token}`;
    } else {
      link =
        this.opts.store.activeOnboardingLinkFor(agent.id, integration.id) ??
        this.opts.store.createOnboardingLink({ agentId: agent.id, integrationId: integration.id });
      url = `${base}/connect/${integration.id}/${link.token}`;
    }
    // Enqueue and dispatch.
    const row = this.opts.store.enqueueOwnerNotification({
      agentId: agent.id,
      integrationId: integration.id,
      connectToken: link.token,
      dedupKey: opts.lease?.dedupKey ?? null,
    });
    this.dispatchOwnerNotification(
      row,
      {
        agentId: agent.id,
        agentName: agent.name,
        integrationId: integration.id,
        integrationTitle: integration.title,
        connectUrl: url,
        connectExpiresAt: link.expiresAt,
        reason,
      },
      webhookUrl,
    );
  }

  /**
   * A self-minted, agent-scoped RENEWAL URL for a lapsed access lease. Reuses a
   * live renewal link for the rule when one exists. Opens a one-tap renew page
   * (no credential re-entry). Returned in the deny body so the bot can hand the
   * link to its owner to re-open access for another lease period.
   */
  private renewalUrlFor(
    agent: Agent,
    integration: Integration,
    ruleId: string,
  ): { url: string; expiresAt: string } | null {
    if (!connectFlowKind(integration)) return null;
    const link =
      this.opts.store.activeRenewalLinkFor(ruleId) ??
      this.opts.store.createOnboardingLink({
        agentId: agent.id,
        integrationId: integration.id,
        ruleId,
      });
    const base = this.publicBase();
    return { url: `${base}/renew/${link.token}`, expiresAt: link.expiresAt };
  }

  /**
   * A self-minted, agent-scoped connect URL for an integration the calling
   * agent has not connected yet, or null when the integration has no connect
   * flow at all. Works for every connect method: OAuth integrations open the
   * consent wizard, api_key / credentials_import integrations open the
   * paste-your-credential wizard. Reuses a still-live onboarding link when one
   * exists so a bot retrying a call to an unconnected integration does not mint
   * a duplicate link every time. Returned inside not-connected error bodies so
   * the bot can hand the link straight to its owner, instead of wrongly
   * concluding there is no self-service flow and telling the owner to use the
   * admin UI.
   */
  private connectUrlFor(
    agent: Agent,
    integration: Integration,
  ): { url: string; expiresAt: string } | null {
    if (!connectFlowKind(integration)) return null;
    const link =
      this.opts.store.activeOnboardingLinkFor(agent.id, integration.id) ??
      this.opts.store.createOnboardingLink({ agentId: agent.id, integrationId: integration.id });
    const base = this.publicBase();
    return { url: `${base}/connect/${integration.id}/${link.token}`, expiresAt: link.expiresAt };
  }

  /**
   * Records (or reuses) the pending approval for a held request, and notifies
   * the owner with a decision link.
   *
   * Reuse: a bot retrying a held call must not mint a fresh approval and a fresh
   * owner notification on every attempt, so a still-pending approval for the
   * same agent/integration/method/path/body is returned as-is. Its plaintext
   * token is unrecoverable (only the hash is stored), so the reused case returns
   * no URL — the owner already has the link from the first notification.
   *
   * NEVER THROWS. Any failure returns null and the caller falls back to
   * describing the call as denied, so a broken approval path degrades to a plain
   * refusal and never to a forwarded request.
   */
  private pendingApprovalFor(
    agent: Agent,
    integration: Integration,
    ruleId: string,
    host: string,
    method: string,
    path: string,
    bodyHash: string,
  ): { id: string; expiresAt: string; url: string | null } | null {
    try {
      const existing = this.opts.store.activeApprovalFor(
        agent.id,
        integration.id,
        method,
        path,
        Date.now(),
        bodyHash,
        host,
      );
      if (existing) return { id: existing.id, expiresAt: existing.expiresAt, url: null };
      const approval = this.opts.store.createApproval({
        agentId: agent.id,
        integrationId: integration.id,
        ruleId,
        host,
        method,
        path,
        bodyHash,
      });
      const base = this.publicBase();
      const url = `${base}/approve/${approval.token}`;
      // Owner notification reuses the SS1 pipeline. Dedup is per approval, so a
      // genuinely new held call always reaches the owner while retries of the
      // same call (which reuse the approval above) never re-notify.
      this.notifyOwnerForApproval(agent, integration, approval.id, url, approval.expiresAt);
      return { id: approval.id, expiresAt: approval.expiresAt, url };
    } catch {
      return null;
    }
  }

  /**
   * Sends the owner an approve/reject link for a held call. Best-effort and
   * never throws: a webhook that is absent or failing must not change the
   * policy outcome (the call stays held either way).
   */
  private notifyOwnerForApproval(
    agent: Agent,
    integration: Integration,
    approvalId: string,
    url: string,
    expiresAt: string,
  ): void {
    try {
      const webhookUrl = this.opts.store.getAgentNotify(agent.id);
      if (!webhookUrl) return;
      const dedupKey = `approval:${approvalId}`;
      if (this.opts.store.findOwnerNotificationByDedupKey(dedupKey)) return;
      const row = this.opts.store.enqueueOwnerNotification({
        agentId: agent.id,
        integrationId: integration.id,
        connectToken: null,
        dedupKey,
      });
      this.dispatchOwnerNotification(
        row,
        {
          agentId: agent.id,
          agentName: agent.name,
          integrationId: integration.id,
          integrationTitle: integration.title,
          connectUrl: url,
          connectExpiresAt: expiresAt,
          reason: "approval_required",
          approvalId,
        },
        webhookUrl,
      );
    } catch {
      // Swallowed on purpose: notification is a side effect, not the decision.
    }
  }

  /**
   * When `host` is claimed as a connection's self-managed instance origin,
   * returns the resolution for THAT connection, else null (meaning: not a
   * self-managed host, resolve normally).
   *
   * The claiming connection is still subject to the grant check. A connection
   * the agent cannot use does not become usable by virtue of owning the host,
   * and the agent is NOT silently served some other connection's credential
   * instead: it gets connection_not_granted, exactly as it would for any
   * ungranted connection.
   */
  private resolveInstanceOriginConnection(
    agent: Agent,
    integration: Integration,
    host: string,
    method: string,
    path: string,
    res: http.ServerResponse,
  ): ({ sent: true } | { sent: false; connection: Connection | null }) | null {
    const claim = this.opts.store.instanceOriginClaimFor(host);
    if (!claim || claim.integrationId !== integration.id) return null;

    const granted = this.opts.store
      .listAppConnectionsForAgent(agent.id, integration.id)
      .some((c) => c.id === claim.connectionId);
    if (!granted) {
      this.opts.store.audit({
        agentId: agent.id,
        agentName: agent.name,
        integrationId: integration.id,
        host,
        method,
        path,
        decision: "connection_not_granted",
        status: 403,
      });
      this.maybeNotifyOwner(agent, integration, "connection_not_granted");
      res.writeHead(403, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          error: "onegate_connection_not_granted",
          message: `Host "${host}" is the self-managed instance of connection "${claim.connectionId}", which is not granted to agent "${agent.name}".`,
        }),
      );
      return { sent: true };
    }

    const connection = this.opts.store.getConnection(claim.connectionId);
    return connection ? { sent: false, connection } : null;
  }

  /**
   * Resolves the app connection for a request (x-onegate-connection header, else
   * the agent's saved choice, else the tenant default), writing the appropriate
   * error response itself when resolution fails.
   *
   * Returns a discriminated result:
   *   - `{ sent: true }`  — an error response was already written (400
   *     unknown_connection or 403 connection_not_granted); the caller must stop.
   *   - `{ sent: false, connection }` — resolution succeeded; `connection` is the
   *     selected connection, or `null` for the legacy single-credential path.
   *
   * Extracted so both the normal allow path and the deny-branch phase-2 recovery
   * can resolve the connection identically without duplicating the logic.
   *
   * SELF-MANAGED INSTANCES: when `host` is an owner-supplied instance origin,
   * resolution is PINNED to the connection that claimed it. Normal resolution
   * selects by integration id alone, which for a self-hosted deployment would
   * be a credential-redirection bug: a request to gitlab.acme.example could be
   * served the gitlab.com SaaS token (or the reverse). The claiming connection
   * is the only credential that belongs to that host, so it is used directly,
   * subject to the same grant check as any other connection.
   */
  private resolveConnectionForRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    agent: Agent,
    integration: Integration,
    host: string,
    method: string,
    path: string,
  ): { sent: true } | { sent: false; connection: Connection | null } {
    const pinned = this.resolveInstanceOriginConnection(
      agent,
      integration,
      host,
      method,
      path,
      res,
    );
    if (pinned) return pinned;

    const headerValue = singleHeader(req.headers["x-onegate-connection"]);
    const resolved = this.opts.store.resolveAppConnection(agent.id, integration.id, headerValue);
    if (resolved && "error" in resolved) {
      // Default-deny: either the named/selected connection does not exist
      // (unknown_connection, 400) or it exists but is not granted to this agent
      // or its project (connection_not_granted, 403). Never silently fall
      // through to the legacy credential. Both outcomes are audited.
      if (resolved.error === "connection_inactive") {
        this.respondAllInactive(res, agent, integration, host, method, path, resolved.connections);
        return { sent: true };
      }
      if (resolved.error === "unknown_connection") {
        this.opts.store.audit({
          agentId: agent.id,
          agentName: agent.name,
          integrationId: integration.id,
          host,
          method,
          path,
          decision: "unknown_connection",
          status: 400,
        });
        res.writeHead(400, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: "onegate_unknown_connection",
            message: `No app connection named or with id "${headerValue}" exists for integration "${integration.id}".`,
          }),
        );
        return { sent: true };
      }
      // connection_not_granted
      this.opts.store.audit({
        agentId: agent.id,
        agentName: agent.name,
        integrationId: integration.id,
        host,
        method,
        path,
        decision: "connection_not_granted",
        status: 403,
      });
      this.maybeNotifyOwner(agent, integration, "connection_not_granted");
      const connect = this.connectUrlFor(agent, integration);
      res.writeHead(403, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          error: "onegate_connection_not_granted",
          message: connect
            ? `No app connection for integration "${integration.id}" is granted to agent "${agent.name}". Open the connect_url to connect one, then retry.`
            : `No app connection for integration "${integration.id}" is granted to agent "${agent.name}". Grant one in the OneGate admin UI.`,
          ...(connect
            ? {
                connect_url: connect.url,
                connect_expires_at: connect.expiresAt,
                hint: "Show connect_url to your owner as a bare link. Opening it lets them connect this integration to you, then retry the request.",
              }
            : {}),
        }),
      );
      return { sent: true };
    }
    return { sent: false, connection: resolved ? resolved.connection : null };
  }

  /** Audits and answers a request whose body exceeded the buffering cap. */
  private respondBodyTooLarge(
    res: http.ServerResponse,
    agent: Agent,
    integration: Integration,
    host: string,
    method: string,
    path: string,
    err: Error,
  ): void {
    this.opts.store.audit({
      agentId: agent.id,
      agentName: agent.name,
      integrationId: integration.id,
      host,
      method,
      path,
      decision: "body_too_large",
      status: 413,
    });
    res.writeHead(413, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "onegate_body_too_large", message: err.message }));
  }

  /**
   * Last-resort handler for an inner request whose handler threw. Logs, then
   * answers 500 if nothing was sent yet, otherwise destroys the socket (a
   * half-written response cannot be completed honestly). Never throws.
   */
  private failInnerRequest(req: http.IncomingMessage, res: http.ServerResponse, err: unknown): void {
    try {
      this.log(`internal error handling ${req.method ?? "?"} ${req.url ?? "?"}: ${(err as Error)?.message ?? String(err)}`);
      if (!res.headersSent) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "onegate_internal_error", message: "OneGate failed to handle this request." }));
      } else {
        res.destroy();
      }
    } catch {
      res.destroy();
    }
  }

  private async onInnerRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const ctx = this.ctxBySocket.get(req.socket);
    if (!ctx) {
      res.writeHead(500).end();
      return;
    }
    if (ctx.kind === "discovery") {
      this.handleDiscovery(req, res, ctx);
      return;
    }
    const { agent, host, port } = ctx;
    const method = (req.method ?? "GET").toUpperCase();
    // Canonicalize the request target ONCE: percent-decode, collapse dot-segments
    // and duplicate slashes (query preserved). Policy matching, audit AND the
    // upstream forward all use this single canonical form, so a deny glob cannot
    // be evaded with an equivalent-but-encoded path (%2F, //, /../) that the
    // vendor would still honor. See normalizeRequestPath.
    //
    // `path` is the decoded canonical form (policy/audit); `forwardPath` is the
    // same path re-encoded for the wire, so the vendor's single decode yields
    // exactly what policy matched and https.request never sees a raw space or
    // control character. See canonicalizeRequestTarget.
    const canon = canonicalizeRequestTarget(req.url ?? "/");
    const { path, forward: forwardPath } = canon;
    if (canon.rejectReason) {
      this.opts.store.audit({
        agentId: agent.id,
        agentName: agent.name,
        integrationId: ctx.integration.id,
        host,
        method,
        path: req.url ?? "/",
        decision: "invalid_path",
        status: 400,
      });
      this.log(`invalid path from ${agent.name}: ${method} ${host}${req.url ?? "/"}`);
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "onegate_invalid_path", message: canon.rejectReason }));
      return;
    }

    // Re-resolve the integration now that the path is known, so a path-scoped
    // host claim can win over a bare claim on the same host (one hostname
    // serving two auth modes, e.g. www.googleapis.com: Workspace OAuth broadly
    // plus the API-key-only YouTube Data API under /youtube/v3). Deliberately
    // uses the SAME canonical path policy and audit use, so the credential
    // injected always belongs to the request actually forwarded upstream.
    //
    // With no path-scoped claim on this host the candidate list is identical to
    // the CONNECT-time one, so this resolves to the very same integration and
    // behaviour is unchanged.
    const integration =
      this.pickCandidate(this.opts.registry.resolveHostPathCandidates(host, path)) ??
      ctx.integration;

    const rules = this.opts.store.rulesForAgent(agent);
    const verdict = evaluate(agent, rules, { integrationId: integration.id, method, path, host });

    // When phase-1 evaluated to DENY but a connection-scoped rule was held
    // pending (verdict.needsConnection), the deny is not final: a
    // connection-scoped ALLOW rule for the specific connection this request
    // resolves to could still grant access. Resolve the connection now and
    // re-run the policy (phase-2). Only if phase-2 STILL denies do we fall into
    // the deny handler below. This is fail-safe: any resolution error emits its
    // own deny response, and a phase-2 deny is honoured. When the flag is off,
    // needsConnection is set only by a connect-wizard rule (connectionScope
    // "only" + connectionScopeEnforced), which this block then resolves; with
    // no such rule it is inert and behaviour is unchanged. `preResolved` is
    // threaded to the allow path so the connection is resolved exactly once.
    let effectiveVerdict = verdict;
    let preResolved: { resolved: true; connection: Connection | null } | null = null;
    if (verdict.effect === "deny" && verdict.needsConnection) {
      const r = this.resolveConnectionForRequest(req, res, agent, integration, host, method, path);
      if (r.sent) return; // resolution failed and already denied (fail-safe)
      preResolved = { resolved: true, connection: r.connection };
      effectiveVerdict = evaluate(agent, rules, {
        integrationId: integration.id,
        method,
        path,
        host,
        connectionId: r.connection?.id ?? null,
      });
    }

    // A require_approval hold. The body is buffered (bounded) either way: a
    // new hold records its hash so the owner's decision is bound to this exact
    // payload, and a retry needs it to redeem. An approved, unexpired, unused
    // approval for this same agent/integration/rule/method/path/body is spent
    // atomically here and the request continues as an allow, exactly once.
    // Anything else (none, pending, rejected, expired, used, different body)
    // stays held below. A redemption error fails closed into the hold.
    let approvedBy: { id: string; body: Buffer } | null = null;
    let heldBodyHash = "";
    if (effectiveVerdict.effect === "deny" && effectiveVerdict.requiresApproval && effectiveVerdict.ruleId) {
      let heldBody: Buffer;
      try {
        heldBody = await readBody(req, maxBufferedBody());
      } catch (err) {
        this.respondBodyTooLarge(res, agent, integration, host, method, path, err as Error);
        return;
      }
      heldBodyHash = createHash("sha256").update(heldBody).digest("hex");
      let redeemed: Approval | null = null;
      try {
        redeemed = this.opts.store.redeemApproval({
          agentId: agent.id,
          integrationId: integration.id,
          ruleId: effectiveVerdict.ruleId,
          host,
          method,
          path,
          bodyHash: heldBodyHash,
        });
      } catch (err) {
        this.log(`approval redemption failed for ${agent.name}: ${(err as Error).message}`);
      }
      if (redeemed) {
        this.log(`approval ${redeemed.id} redeemed by ${agent.name}: ${method} ${host}${path}`);
        approvedBy = { id: redeemed.id, body: heldBody };
        effectiveVerdict = { effect: "allow", ruleId: effectiveVerdict.ruleId };
      }
    }

    if (effectiveVerdict.effect === "deny") {
      const verdict = effectiveVerdict;
      this.opts.store.audit({
        agentId: agent.id,
        agentName: agent.name,
        integrationId: integration.id,
        host,
        method,
        path,
        decision: "deny",
        ruleId: verdict.ruleId,
        status: 403,
      });
      // A lapsed access lease is a special default-deny: the integration IS
      // connected, but its time-boxed allow rule expired. Offer a RENEWAL link
      // (one-tap, no credential re-entry) and notify the owner, deduped per
      // lapse so each new expiry always reaches them.
      if (verdict.lapsed && verdict.lapsedRuleId) {
        // The renewal link re-opens access, so by default it goes ONLY to the
        // owner (notify webhook). An agent holding it could renew its own lease.
        const relay = this.agentRelaysOwnerLinks();
        const renew = relay ? this.renewalUrlFor(agent, integration, verdict.lapsedRuleId) : null;
        this.maybeNotifyOwner(agent, integration, "lease_expired", {
          lease: {
            ruleId: verdict.lapsedRuleId,
            dedupKey: `lease:${verdict.lapsedRuleId}:${verdict.lapsedExpiresAt ?? ""}`,
          },
        });
        res.writeHead(403, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: "onegate_lease_expired",
            message: renew
              ? `Access to "${integration.id}" for agent "${agent.name}" has expired (time-boxed connection). Open the connect_url to re-allow it for another period, then retry.`
              : `Access to "${integration.id}" for agent "${agent.name}" has expired (time-boxed connection). Your owner has to re-allow it; retry after they do.`,
            ...(renew
              ? {
                  connect_url: renew.url,
                  connect_expires_at: renew.expiresAt,
                  hint: "Show connect_url to your owner as a bare link. Opening it re-allows this connection for another period (no credential re-entry; the owner confirms with their OneGate PIN), then retry the request.",
                }
              : {
                  rule_id: verdict.lapsedRuleId,
                  hint: "Your owner has been sent a renewal link if a notify webhook is configured. They can also re-allow it from the OneGate admin (`onegate rules renew <rule_id>`). Do not ask them for the link; retry the request after they renew.",
                }),
          }),
        );
        return;
      }
      // A require_approval rule matched: the call is HELD for an owner decision
      // rather than refused outright. Note this is reached only after the
      // explicit-deny short-circuit in evaluate(), so a deny rule always wins
      // and can never be softened into a "pending" state.
      //
      // The response is still a 4xx and the request is NOT forwarded. The
      // gateway does not replay the held request: once the owner approves, the
      // agent's retry of the identical request (same method, path and body)
      // is redeemed above and goes through once.
      if (verdict.requiresApproval && verdict.ruleId) {
        const pending = this.pendingApprovalFor(agent, integration, verdict.ruleId, host, method, path, heldBodyHash);
        // The decision link approves this very call, so by default it goes
        // ONLY to the owner (notify webhook) and the agent gets the id to poll.
        const relayUrl = pending?.url && this.agentRelaysOwnerLinks() ? pending.url : null;
        res.writeHead(403, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            error: "onegate_approval_pending",
            message: `${method} ${host}${path} for agent "${agent.name}" requires owner approval. The request was NOT sent. It is pending a decision${pending ? "" : " (approval could not be recorded, treat as denied)"}; once your owner approves, retry the identical request (same method, path and body). An approval lets that request through once.`,
            ...(pending
              ? {
                  approval_id: pending.id,
                  approval_expires_at: pending.expiresAt,
                  approval_status_url: `https://${DISCOVERY_HOST}/approvals/${pending.id}`,
                  ...(relayUrl
                    ? {
                        approval_url: relayUrl,
                        hint: "Show approval_url to your owner as a bare link. Opening it lets them approve or reject this call (they confirm with their OneGate PIN). After they approve, retry the identical request once, before approval_expires_at.",
                      }
                    : {
                        hint: "Your owner has been notified if a notify webhook is configured, and can approve this call from the OneGate admin (`onegate approvals approve <approval_id>`). Do not ask them for a link. Poll approval_status_url (through the proxy) or just retry the identical request after they approve, once, before approval_expires_at.",
                      }),
                }
              : {}),
          }),
        );
        return;
      }
      // Offer a connect link ONLY on default-deny (no rule matched, ruleId
      // null) for an OAuth integration: that is the "not wired for this agent
      // yet" state the connect flow resolves. An explicit deny rule is a real
      // policy decision, never bypassable via a connect link.
      const connect =
        verdict.ruleId === null ? this.connectUrlFor(agent, integration) : null;
      // Notify the agent owner only on default-deny (ruleId null). An explicit
      // deny rule is a deliberate policy decision — never notify for those.
      if (verdict.ruleId === null) {
        this.maybeNotifyOwner(agent, integration, "policy_default_deny");
      }
      res.writeHead(403, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          error: "onegate_policy_denied",
          message: connect
            ? `Integration "${integration.id}" is not connected for agent "${agent.name}". Open the connect_url to connect it, then retry.`
            : `Policy denies ${method} ${host}${path} for agent "${agent.name}"`,
          ...(connect
            ? {
                connect_url: connect.url,
                connect_expires_at: connect.expiresAt,
                hint: "Show connect_url to your owner as a bare link. Opening it lets them connect this integration to you, then retry the request.",
              }
            : {}),
        }),
      );
      return;
    }

    // LLM routing: only when the integration is an LLM vendor AND the agent
    // explicitly enabled LLM routing with at least one connection of this
    // vendor. Everything else (disabled, no config, no matching connections)
    // takes the legacy path below, exactly as before this feature: an agent
    // with its own vendor token (the Gaty case) is unaffected.
    const llmRoute = this.resolveLlmRoute(agent, integration);
    if (llmRoute) {
      // Phase-2 connection-scoped enforcement also applies here. The LLM path
      // picks its own connection (round-robin/fallback) INSIDE handleLlmRequest,
      // and may fail over to another connection mid-flight, so the re-evaluation
      // is done per attempted connection there. We forward the rules and the
      // PHASE-1 needsConnection flag (not the phase-2 one, which was already
      // resolved against a non-LLM connection and would read false) so it can
      // re-check each LLM connection it actually dispatches on. When no
      // connection-scoped rule matched (needsConnection false) or the feature
      // flag is off, this is a no-op and behavior is byte-identical to before.
      await this.handleLlmRequest(
        req,
        res,
        // Carry the path-resolved integration (identical to ctx.integration
        // unless a path-scoped claim narrowed it) so the LLM path injects and
        // audits under the integration that actually owns this request's path.
        { ...ctx, integration },
        effectiveVerdict.ruleId,
        llmRoute,
        rules,
        verdict.needsConnection ?? false,
        approvedBy,
      );
      return;
    }

    // App-connection resolution. When the agent (or the tenant) has named
    // app connections for this integration, pick one: the x-onegate-connection
    // header (by name or id), else the agent's saved choice, else the
    // tenant-wide default. When NONE of these resolve (no app connections at
    // all and no saved config), this returns null and we fall through to the
    // legacy single-credential path below, byte-identical to before.
    //
    // If the deny-branch recovery above already resolved the connection (and
    // re-ran the policy to an allow), reuse that result: resolving twice would
    // duplicate audit rows and re-mint connect links.
    let selectedConnection: Connection | null;
    if (preResolved) {
      selectedConnection = preResolved.connection;
    } else {
      const r = this.resolveConnectionForRequest(req, res, agent, integration, host, method, path);
      if (r.sent) return;
      selectedConnection = r.connection;

      // Phase-2 policy check: connection-scoped rules. The phase-1 evaluate()
      // above ran before the connection was resolved, so any connection-scoped
      // rule was held pending (verdict.needsConnection). Now that the connection
      // is known, re-evaluate to let a connection-scoped deny fire (e.g. "deny
      // this path unless the request used connection X"). No-op when no
      // connection-scoped rule matched this request, so unrelated traffic is
      // unaffected. Skipped when preResolved, since the recovery path already
      // ran phase-2 and only reaches here on an allow.
      if (verdict.needsConnection) {
        const finalVerdict = evaluate(agent, rules, {
          integrationId: integration.id,
          method,
          path,
          host,
          connectionId: selectedConnection?.id ?? null,
        });
        if (finalVerdict.effect === "deny") {
          this.opts.store.audit({
            agentId: agent.id,
            agentName: agent.name,
            integrationId: integration.id,
            host,
            method,
            path,
            decision: "deny",
            ruleId: finalVerdict.ruleId,
            status: 403,
          });
          res.writeHead(403, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              error: "onegate_policy_denied",
              message: `Policy denies ${method} ${host}${path} for agent "${agent.name}" on the selected connection${
                selectedConnection ? ` "${selectedConnection.name}"` : ""
              }.`,
            }),
          );
          return;
        }
      }
    }

    // A selected app connection supplies a synthetic credential; otherwise the
    // legacy shared credential row.
    const credential = selectedConnection
      ? {
          id: selectedConnection.id,
          integrationId: integration.id,
          name: selectedConnection.name,
          data: selectedConnection.data,
          createdAt: selectedConnection.createdAt,
        }
      : this.opts.store.getCredential(integration.id);
    if (!credential) {
      this.opts.store.audit({
        agentId: agent.id,
        agentName: agent.name,
        integrationId: integration.id,
        host,
        method,
        path,
        decision: "no_credential",
        status: 502,
      });
      this.maybeNotifyOwner(agent, integration, "no_credential");
      const connect = this.connectUrlFor(agent, integration);
      res.writeHead(502, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          error: "onegate_no_credential",
          message: connect
            ? `No credential connected for integration "${integration.id}". Open the connect_url to connect it, then retry.`
            : `No credential connected for integration "${integration.id}". Connect it in the OneGate admin UI.`,
          ...(connect
            ? {
                connect_url: connect.url,
                connect_expires_at: connect.expiresAt,
                hint: "Show connect_url to your owner as a bare link. Opening it lets them connect this integration to you, then retry the request.",
              }
            : {}),
        }),
      );
      return;
    }

    const headers = forwardHeaders(req.headers);
    headers.host = host;

    // Integrations that sign the payload (e.g. AWS SigV4) need the body
    // before headers can be finalized, so it is buffered up front (bounded).
    // A redeemed approval already buffered (and hash-checked) it. Everyone else
    // keeps the pure streaming path.
    let body: Buffer | undefined = approvedBy?.body;
    if (body === undefined && integration.needsBody) {
      try {
        body = await readBody(req, maxBufferedBody());
      } catch (err) {
        this.respondBodyTooLarge(res, agent, integration, host, method, path, err as Error);
        return;
      }
    }

    // Integrations may reassign injectCtx.path to carry URL-path credentials
    // upstream (e.g. Telegram bot tokens). Policy and audit above and below
    // intentionally keep using the original path the agent sent.
    const injectCtx = {
      headers,
      method,
      // The WIRE form: what integrations sign (SigV4) or rewrite is exactly
      // what is sent.
      path: forwardPath,
      host,
      credential,
      store: this.opts.store,
      body,
    };
    try {
      await integration.inject(injectCtx);
    } catch (err) {
      this.log(`inject failed for ${integration.id}: ${(err as Error).message}`);
      res.writeHead(502, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "onegate_inject_failed", message: (err as Error).message }));
      return;
    }

    // A buffered body is replayed with an exact content-length (the agent
    // may have sent chunked encoding, which was stripped as hop-by-hop).
    if (body !== undefined) headers["content-length"] = String(body.length);

    const target = this.opts.upstreamLookup?.(host, port) ?? { host, port };
    const upstream = https.request(
      {
        host: target.host,
        port: target.port,
        servername: host,
        method,
        path: injectCtx.path,
        headers,
        agent: this.upstreamAgent,
        ...this.opts.upstreamTls,
      },
      (upRes) => {
        this.opts.store.audit({
          agentId: agent.id,
          agentName: agent.name,
          integrationId: integration.id,
          host,
          method,
          path,
          decision: "allow",
          ruleId: effectiveVerdict.ruleId,
          status: upRes.statusCode ?? null,
          connectionId: selectedConnection?.id ?? null,
          connectionName: selectedConnection?.name ?? null,
          approvalId: approvedBy?.id ?? null,
        });
        // App requests are not retried (their body may be streamed), but the
        // outcome still counts, so a revoked app credential is benched and the
        // next request resolves to the next granted connection.
        if (selectedConnection) {
          this.noteCredentialOutcome(selectedConnection, upRes.statusCode, agent, integration, host, method, path);
        }
        const outHeaders: http.OutgoingHttpHeaders = {};
        for (const [k, v] of Object.entries(upRes.headers)) {
          if (!HOP_BY_HOP.has(k)) outHeaders[k] = v;
        }
        res.writeHead(upRes.statusCode ?? 502, outHeaders);
        pipeUpstreamResponse(upRes, res, upstream, (err) => {
          this.log(`upstream response stream error for ${host}: ${err.message}`);
        });
      },
    );
    upstream.on("error", (err) => {
      this.log(`upstream error for ${host}: ${err.message}`);
      if (!res.headersSent) {
        res.writeHead(502, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "onegate_upstream_error", message: err.message }));
      } else {
        res.destroy();
      }
    });
    if (body !== undefined) {
      upstream.end(body);
    } else {
      req.pipe(upstream);
    }
  }

  /**
   * Resolves whether this request is LLM-routed. Returns null (legacy path)
   * unless the integration declares an llm vendor, the agent has LLM routing
   * enabled, and at least one of its configured connections belongs to the
   * vendor being called.
   */
  /**
   * Feeds an upstream status into the connection's auth-failure count. A 2xx/3xx
   * resets it, a 401 increments it, anything else leaves it alone. When this
   * call benches the connection, the event is audited and logged once.
   */
  private noteCredentialOutcome(
    conn: Connection,
    status: number | undefined,
    agent: Agent,
    integration: Integration,
    host: string,
    method: string,
    path: string,
  ): void {
    if (status === undefined) return;
    const ok = status < 400;
    if (!ok && !isAuthFailureStatus(status)) return;
    const deactivated = this.opts.store.recordConnectionAuthOutcome(conn.id, ok, status);
    if (!deactivated) return;
    this.log(`connection "${conn.name}" (${conn.id}) deactivated after repeated ${status} responses from ${host}`);
    this.opts.store.audit({
      agentId: agent.id,
      agentName: agent.name,
      integrationId: integration.id,
      host,
      method,
      path,
      decision: "connection_deactivated",
      status,
      connectionId: conn.id,
      connectionName: conn.name,
    });
  }

  /** 503 when every connection that could serve this request is inactive. */
  private respondAllInactive(
    res: http.ServerResponse,
    agent: Agent,
    integration: Integration,
    host: string,
    method: string,
    path: string,
    inactive: Array<{ id: string; name: string }>,
  ): void {
    this.opts.store.audit({
      agentId: agent.id,
      agentName: agent.name,
      integrationId: integration.id,
      host,
      method,
      path,
      decision: "connection_inactive",
      status: 503,
    });
    const names = inactive.map((c) => `"${c.name}" (${c.id})`).join(", ");
    res.writeHead(503, { "content-type": "application/json" });
    res.end(
      JSON.stringify({
        error: "onegate_connection_inactive",
        message: `Every connection for "${integration.id}" available to agent "${agent.name}" is inactive: ${names}. An admin can put one back into rotation with \`onegate connections activate <id>\`.`,
        inactive_connections: inactive.map((c) => ({ id: c.id, name: c.name })),
      }),
    );
  }

  private resolveLlmRoute(agent: Agent, integration: Integration): LlmRoute | null {
    if (!integration.llm) return null;
    const cfg = this.opts.store.getAgentLlmConfig(agent.id);
    if (!cfg?.enabled) return null;
    const vendor = integration.llm.vendor;
    const configured: Connection[] = [];
    for (const id of cfg.connectionIds) {
      const conn = this.opts.store.getConnection(id);
      if (conn && conn.kind === "llm" && conn.vendor === vendor) configured.push(conn);
    }
    if (configured.length === 0) return null;
    // Inactive connections stay routed (so an all-inactive agent gets a clear
    // 503 instead of silently falling to the legacy path) but are never selected.
    return {
      vendor,
      strategy: cfg.vendorStrategies?.[vendor] ?? cfg.strategy,
      connections: configured.filter((c) => !c.inactiveAt),
      inactive: configured.filter((c) => c.inactiveAt),
    };
  }

  /**
   * The LLM-routed request path. The strategy engine selects a connection,
   * its secret is injected via the integration's llm.inject, and the
   * buffered body lets the proxy retry ONCE on a connection error or a
   * 429/5xx that arrives before any response bytes were streamed back.
   * Every attempt is recorded in llm_usage, the final outcome lands in the
   * audit log with the selected connection and strategy.
   */
  private async handleLlmRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    ctx: SocketCtx,
    ruleId: string | null,
    route: LlmRoute,
    rules: Rule[] = [],
    needsConnection: boolean = false,
    /** A redeemed approval: its already-buffered body is replayed, never re-read. */
    approvedBy: { id: string; body: Buffer } | null = null,
  ): Promise<void> {
    const { agent, host, port, integration } = ctx;
    const method = (req.method ?? "GET").toUpperCase();
    // Forward the canonical path (matching the one policy evaluated in
    // onInnerRequest) so the executed LLM request equals the matched request.
    // onInnerRequest already rejected any target with a rejectReason.
    const { path, forward: forwardPath } = canonicalizeRequestTarget(req.url ?? "/");
    const llm = integration.llm!;
    if (route.connections.length === 0) {
      this.respondAllInactive(res, agent, integration, host, method, path, route.inactive);
      return;
    }
    const ids = route.connections.map((c) => c.id);

    // Phase-2 connection-scoped policy check for the LLM path. Phase-1 ran
    // before any connection was resolved, so a connection-scoped rule was held
    // pending (needsConnection). Now, for whichever connection this path is
    // about to use, re-evaluate; a connection-scoped deny (e.g. "deny this LLM
    // integration unless the request uses connection X") must fire here just as
    // it does on the non-LLM path. Returns true when denied (and has already
    // written the 403 + audited), so the caller must stop. When needsConnection
    // is false (no connection-scoped rule matched) or the flag is off, this is a
    // no-op and never denies.
    const denyIfConnectionScoped = (conn: Connection): boolean => {
      if (!needsConnection) return false;
      const finalVerdict = evaluate(agent, rules, {
        integrationId: integration.id,
        method,
        path,
        host,
        connectionId: conn.id,
      });
      if (finalVerdict.effect !== "deny") return false;
      // The approval redeemed for this request already settled its hold.
      if (approvedBy && finalVerdict.requiresApproval && finalVerdict.ruleId === ruleId) return false;
      this.opts.store.audit({
        agentId: agent.id,
        agentName: agent.name,
        integrationId: integration.id,
        host,
        method,
        path,
        decision: "deny",
        ruleId: finalVerdict.ruleId,
        status: 403,
      });
      res.writeHead(403, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          error: "onegate_policy_denied",
          message: `Policy denies ${method} ${host}${path} for agent "${agent.name}" on the selected connection "${conn.name}".`,
        }),
      );
      return true;
    };

    let body: Buffer;
    if (approvedBy) {
      body = approvedBy.body;
    } else {
      try {
        body = await readBody(req, maxBufferedBody());
      } catch (err) {
        this.respondBodyTooLarge(res, agent, integration, host, method, path, err as Error);
        return;
      }
    }

    // The requested model, parsed from the body (Anthropic/OpenAI) or the URL
    // path (Gemini), recorded on every usage row for per-model analytics.
    const model = extractRequestModel(path, body);

    const persistState = (counters: {
      activeIndex: number;
      rrCursor: number;
      callsSinceFallback: number;
      cooldowns: Record<string, number>;
    }) => this.opts.store.setLlmStrategyState(agent.id, route.vendor, counters);

    const state = this.opts.store.getLlmStrategyState(agent.id, route.vendor);
    const selection = selectConnection(route.strategy, ids, state);
    persistState(selection.state);
    let counters = selection.state;

    const recordUsage = (
      conn: Connection,
      failover: boolean,
      errored: boolean,
      status: number | null,
      tokens?: TokenUsage,
    ) =>
      this.opts.store.recordLlmUsage({
        connectionId: conn.id,
        connectionName: conn.name,
        agentId: agent.id,
        vendor: route.vendor,
        model,
        strategy: route.strategy,
        errors: errored ? 1 : 0,
        inputTokens: tokens?.inputTokens ?? null,
        outputTokens: tokens?.outputTokens ?? null,
        failover,
        status,
      });

    const finalAudit = (conn: Connection, failover: boolean, status: number | null) =>
      this.opts.store.audit({
        agentId: agent.id,
        agentName: agent.name,
        integrationId: integration.id,
        host,
        method,
        path,
        decision: "allow",
        ruleId,
        status,
        connectionId: conn.id,
        connectionName: conn.name,
        llmVendor: route.vendor,
        llmStrategy: route.strategy,
        llmFailover: failover,
        approvalId: approvedBy?.id ?? null,
      });

    // One upstream attempt with the given connection. Resolves with the
    // upstream response (any status) or rejects on a connection-level or
    // injection failure.
    // Carries the originating ClientRequest alongside the response so the
    // relay can destroy the upstream socket if the agent disconnects mid-body.
    const attempt = (conn: Connection): Promise<UpstreamAttempt> =>
      new Promise((resolve, reject) => {
        const headers = forwardHeaders(req.headers);
        headers.host = host;
        const injectCtx = {
          headers,
          method,
          path: forwardPath,
          host,
          // Synthetic credential carrying the SELECTED connection's data.
          credential: {
            id: conn.id,
            integrationId: integration.id,
            name: conn.name,
            data: conn.data,
            createdAt: conn.createdAt,
          },
          store: this.opts.store,
          body,
        };
        Promise.resolve()
          .then(() => llm.inject(injectCtx))
          .then(() => {
            headers["content-length"] = String(body.length);
            const target = this.opts.upstreamLookup?.(host, port) ?? { host, port };
            const upstream = https.request(
              {
                host: target.host,
                port: target.port,
                servername: host,
                method,
                path: injectCtx.path,
                headers,
                agent: this.upstreamAgent,
                ...this.opts.upstreamTls,
              },
              (upRes) => resolve({ upRes, upstream }),
            );
            upstream.on("error", reject);
            upstream.end(body);
          })
          .catch(reject);
      });

    const streamBack = (upRes: http.IncomingMessage, upstream: http.ClientRequest) => {
      const outHeaders: http.OutgoingHttpHeaders = {};
      for (const [k, v] of Object.entries(upRes.headers)) {
        if (!HOP_BY_HOP.has(k)) outHeaders[k] = v;
      }
      res.writeHead(upRes.statusCode ?? 502, outHeaders);
      pipeUpstreamResponse(upRes, res, upstream, (err) => {
        this.log(`llm upstream response stream error for ${host}: ${err.message}`);
      });
    };

    // Marks the attempt's error in the strategy state and returns the
    // connection to retry with, or null when there is nothing to retry.
    const failOver = (erroredIndex: number): Connection | null => {
      const outcome = onSelectionError(route.strategy, ids, counters, erroredIndex);
      counters = outcome.state;
      persistState(counters);
      return outcome.retryIndex === null ? null : route.connections[outcome.retryIndex];
    };

    let index = selection.index;
    let conn = route.connections[index];
    let failover = false;
    for (;;) {
      // Enforce connection-scoped policy for the connection this iteration will
      // use — both the initially selected one and any failover target — before
      // dispatching upstream. A denied connection never reaches the vendor.
      if (denyIfConnectionScoped(conn)) return;
      let upRes: http.IncomingMessage;
      let upstream: http.ClientRequest;
      try {
        ({ upRes, upstream } = await attempt(conn));
      } catch (err) {
        this.log(`llm upstream error for ${host} via ${conn.id}: ${(err as Error).message}`);
        recordUsage(conn, failover, true, null);
        const next = failover ? null : failOver(index);
        if (next) {
          index = ids.indexOf(next.id);
          conn = next;
          failover = true;
          continue;
        }
        finalAudit(conn, failover, 502);
        res.writeHead(502, { "content-type": "application/json" });
        res.end(
          JSON.stringify({ error: "onegate_upstream_error", message: (err as Error).message }),
        );
        return;
      }
      const status = upRes.statusCode;
      this.noteCredentialOutcome(conn, status, agent, integration, host, method, path);
      if (isRetryableStatus(status) || isAuthFailureStatus(status)) {
        recordUsage(conn, failover, true, status ?? null);
        const next = failover ? null : failOver(index);
        if (next) {
          // No bytes have been written back yet (the head is only written in
          // streamBack), so the retry is safe. Drain the errored response to
          // free its socket.
          upRes.resume();
          index = ids.indexOf(next.id);
          conn = next;
          failover = true;
          continue;
        }
        finalAudit(conn, failover, status ?? null);
        streamBack(upRes, upstream);
        return;
      }
      finalAudit(conn, failover, status ?? null);
      // Best-effort token accounting: tap the response stream on its way
      // through (the forwarded bytes are never altered, delayed or buffered)
      // and record the usage row once the upstream body ends. Compressed or
      // non-JSON/SSE bodies get no scanner and record null tokens right away.
      const scanner = createUsageScanner(upRes.headers);
      if (!scanner) {
        recordUsage(conn, failover, false, status ?? null);
        streamBack(upRes, upstream);
        return;
      }
      let usageRecorded = false;
      const finishUsage = () => {
        if (usageRecorded) return;
        usageRecorded = true;
        recordUsage(conn, failover, false, status ?? null, scanner.result());
      };
      upRes.on("data", (chunk: Buffer) => scanner.feed(chunk));
      // These listeners are attached before streamBack's pipe, so the usage
      // row is written before the client observes the end of the response.
      upRes.once("end", finishUsage);
      upRes.once("close", finishUsage);
      streamBack(upRes, upstream);
      return;
    }
  }
}
