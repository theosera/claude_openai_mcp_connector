import http from "node:http";
import { createMcpHandler, validateHostHeader, type McpHttpHandler } from "@modelcontextprotocol/server";
import type { HttpConfig } from "./config.js";
import { isAuthorizedHeader, parseBearer } from "./httpAuth.js";
import type { VaultStore } from "./types.js";
import type { AuditStore } from "./auditStore.js";
import type { SkillStore } from "./skillStore.js";
import type { OAuthHttpResponse } from "./oauth/provider.js";
import { OAuthProvider, SCOPE_READ, SCOPE_WRITE } from "./oauth/provider.js";
import type { ClientConsent } from "./oauth/store.js";
import { RateLimiter } from "./oauth/rateLimiter.js";
import { buildMcpServer, type BuildServerOptions } from "./server.js";
import type { TypeRules } from "./typeRules.js";
import { sendWebResponse, toWebRequest } from "./webBridge.js";

const MCP_PATH = "/mcp";
const MAX_BODY_BYTES = 4 * 1024 * 1024; // 4 MiB — bound request memory.

interface OAuthLimiters {
  /** Wrong passwords, counted per registered client. */
  authorize: RateLimiter;
  /** Registrations, counted per socket peer. */
  register: RateLimiter;
  /** Successful refresh rotations, counted per client. */
  token: RateLimiter;
  /** The same rotations over all clients, counted per socket peer: the backstop. */
  tokenTotal: RateLimiter;
}

interface Principal {
  scopes: string[];
}

/** Everything the two protocol eras share for one endpoint. */
interface Endpoint {
  store: VaultStore;
  config: HttpConfig;
  /** Operator type weights for `get_context`. Threaded from `loadConfig` rather
   *  than re-read from env here: one setting, one reader — the shape
   *  `loadAllowLegacyCreateDocument` is shared for. */
  contextTypeRules: TypeRules | undefined;
  /** Frontmatter tag naming a project's state documents. Threaded, not re-read. */
  projectStateTag: string | undefined;
  oauth: OAuthProvider | undefined;
  limiters: OAuthLimiters | undefined;
  skillStore: SkillStore | undefined;
  auditStore: AuditStore | undefined;
  /**
   * The single MCP handler, serving BOTH protocol eras with no sessions at all:
   * 2026-07-28 natively, and 2025 through the stateless legacy fallback. Every
   * request gets a fresh instance from the factory, so there is no session id to
   * invalidate on restart and nothing to reap when a client vanishes.
   */
  handler: McpHttpHandler;
  /**
   * The authenticated principal for one in-flight request, keyed by the exact
   * `Request` object handed to `handler.fetch`. `McpRequestContext` carries that
   * same object back as `requestInfo` — on both legs — which is how the
   * per-request factory recovers the scopes that decide its tool surface. Weak
   * so a disconnected request is collected with its entry.
   */
  principals: WeakMap<Request, Principal>;
}

/**
 * Start the remote Streamable HTTP MCP endpoint for Chat connectors
 * (ChatGPT / Claude.ai). Hardening applied here, on top of the in-process
 * path/frontmatter/two-step guards:
 *  - Bearer auth on every request (fail-closed; see httpAuth).
 *  - Bind to 127.0.0.1 by default (expose only via an explicit tunnel).
 *  - DNS-rebinding protection: Host (and, when configured, Origin) are
 *    validated at this boundary, before either protocol era is dispatched.
 *  - Read-only tool surface unless MCP_HTTP_ALLOW_WRITE is set.
 *
 * Both protocol eras are served from one endpoint, one tool factory, and NO
 * sessions: 2026-07-28 natively, 2025 through `createMcpHandler`'s stateless
 * legacy fallback. The tool surface is therefore resolved from the presented
 * token on every single request rather than fixed once per session — which is
 * both what removes the `404 unknown_session` restart failure and what keeps
 * INV-6/INV-7 true without a session to hang them on.
 */
export async function startHttpServer(
  store: VaultStore,
  config: HttpConfig,
  skillStore?: SkillStore,
  auditStore?: AuditStore,
  contextTypeRules?: TypeRules,
  projectStateTag?: string
): Promise<http.Server & { registrationCounts?: Record<ClientConsent, number> }> {
  // OAuth 2.1 authorization server (only when configured). ChatGPT / Claude.ai
  // web require it; Desktop / Code / API keep using the static bearer.
  const oauth = config.oauth ? new OAuthProvider(config.oauth) : undefined;
  // Coarse rate limits on the public, unauthenticated OAuth endpoints
  // (defense-in-depth against brute force / DCR flooding over a public tunnel).
  //
  // `/authorize` counts WRONG PASSWORDS, per registered client. Behind a tunnel
  // every caller has the same socket peer, so a budget keyed on the peer is one
  // budget for everybody, and it must not be spendable by a request that never
  // reached the password check. The number of keys is what keeps guessing
  // bounded without a shared budget: a caller can only use registrations that
  // exist, and an anonymous one can hold at most MAX_UNCONSENTED_CLIENTS (20)
  // of those a day. That is 100 guesses per window, at two scrypt runs each
  // (about 38 ms a run where this was measured): some 8 s of work in 300.
  //
  // `/token` is bounded on a shorter window than its siblings because what it has
  // to stop is a *rate*, not a total. A refresh rotation nets one entry in the
  // token map — the presented record survives its own grace window while its
  // successor is inserted — so an unthrottled caller can drive `enforceCap` until
  // it evicts the root record that reuse detection reads, and the replay that was
  // supposed to revoke a stolen family returns `invalid_grant` instead. That is
  // only useful inside ROTATION_GRACE_MS (60 s); past it the root is dead anyway,
  // so the bound that matters is per-minute.
  //
  // The quota is derived rather than fixed, because `MCP_OAUTH_ACCESS_TTL` is
  // configurable and a client honouring a short `expires_in` refreshes exactly as
  // often as the TTL tells it to: a flat 30/min would answer 429 to that client's
  // *valid* refreshes. Deriving keeps the guard effective across the range, and
  // the headroom against the ~1999 rotations the eviction needs is:
  //
  //   TTL     quota   headroom   across a window boundary
  //   3600 s     30      66x                 33x
  //      1 s    240       8x                  4x
  //
  // That quota is per client, so one client's rotations cannot refuse another
  // client's refresh. The map the eviction works on is shared, though, so the
  // sum over all clients needs a bound as well: `tokenTotal`, 240 at the default
  // TTL (eight clients at their full quota) and 480 at one second. Two full
  // windows of the larger one are 960 rotations, still under the ~1999.
  //
  // The second column halves at a boundary because the window is fixed rather
  // than sliding, and two full quotas can land either side of one (measured:
  // 30 + 30 inside a millisecond). Comfortable at every TTL, and nowhere near
  // the "two orders of magnitude" the first version of this comment claimed:
  // that needed 100x and the default gives 66x, so it was wrong at the default
  // and not only at the one-second edge it went out of its way to name. The
  // numbers above were measured; the sentence they replace was not.
  const refreshesPerWindowPerClient = Math.ceil(60 / Math.max(1, config.oauth?.accessTokenTtlSec ?? 3600));
  const rotationsPerClient = Math.max(30, refreshesPerWindowPerClient * 4);
  const limiters: OAuthLimiters | undefined = oauth
    ? {
        authorize: new RateLimiter({ limit: 5, windowMs: 5 * 60_000 }),
        register: new RateLimiter({ limit: 20, windowMs: 10 * 60_000 }),
        token: new RateLimiter({ limit: rotationsPerClient, windowMs: 60_000 }),
        tokenTotal: new RateLimiter({ limit: Math.max(240, rotationsPerClient * 2), windowMs: 60_000 })
      }
    : undefined;

  const principals = new WeakMap<Request, Principal>();
  const endpoint: Endpoint = {
    store,
    config,
    contextTypeRules,
    projectStateTag,
    oauth,
    limiters,
    skillStore,
    auditStore,
    principals,
    // `legacy: 'stateless'` — 2025-era requests are each answered by a fresh
    // instance from this same factory. That is the whole of the session removal:
    // there is no `Mcp-Session-Id` to issue, none to look up, and none to lose
    // on restart. GET / DELETE (the 2025 session operations) answer 405.
    handler: createMcpHandler(
      (ctx) => {
        const principal = ctx.requestInfo ? principals.get(ctx.requestInfo) : undefined;
        if (!principal) {
          // Fail closed. There is no safe default surface to fall back to: the
          // default would be the full one.
          throw new Error("unresolved_principal");
        }
        return buildMcpServer(
          store,
          surfaceFor(principal, config, skillStore, auditStore, contextTypeRules, projectStateTag)
        );
      },
      { legacy: "stateless" }
    )
  };

  const httpServer = http.createServer((req, res) => {
    handleRequest(req, res, endpoint).catch((error) => {
      if (!res.headersSent) {
        res.writeHead(500, { "content-type": "application/json" });
      }
      if (!res.writableEnded) {
        res.end(JSON.stringify({ error: "internal_error", message: (error as Error).message }));
      }
    });
  });
  httpServer.on("close", () => {
    void endpoint.handler.close().catch(() => {});
  });

  await new Promise<void>((resolve) => httpServer.listen(config.port, config.host, resolve));
  // Taken once, after the state file was loaded, for the start-up line only.
  return Object.assign(httpServer, { registrationCounts: oauth?.store.registrationCounts() });
}

/**
 * Derive the tool surface from the presented scopes and the server policy.
 *
 * Single point of truth for INV-6 item 4 / INV-7 item 5, and now the ONLY point:
 * with no sessions, this runs on every request for both eras. Writes require
 * BOTH the server policy (allow* flags) AND a token carrying `vault.write`. A
 * read-scoped token never sees write tools because they are never registered for
 * the instance serving that request, so it cannot invoke them.
 */
function surfaceFor(
  principal: Principal,
  config: HttpConfig,
  skillStore: SkillStore | undefined,
  auditStore: AuditStore | undefined,
  contextTypeRules: TypeRules | undefined,
  projectStateTag: string | undefined
): BuildServerOptions {
  // Defensive: `authorizeScope` refuses a principal without vault.read at the
  // gate, so reaching here without it means the gate was bypassed. Registering
  // the read tools regardless would silently restore the very hole this node
  // closes, so fail closed instead of trusting the caller.
  if (!principal.scopes.includes(SCOPE_READ)) {
    throw new Error("insufficient_scope");
  }
  const write = principal.scopes.includes(SCOPE_WRITE);
  return {
    allowWrite: config.allowWrite && write,
    allowLegacyCreateDocument: config.allowLegacyCreateDocument && write,
    allowSkillWrite: config.allowSkillWrite && write,
    skillStore,
    allowAuditWrite: config.allowAuditWrite && write,
    auditStore,
    includeChatgptCompat: true,
    chatgptUrlBase: config.chatgptUrlBase,
    // Not gated on scope: `get_context` is read-only, and the weights only
    // change the ORDER of documents a `vault.read` principal may already fetch.
    contextTypeRules,
    projectStateTag
  };
}

async function handleRequest(req: http.IncomingMessage, res: http.ServerResponse, endpoint: Endpoint): Promise<void> {
  const { config, oauth, limiters } = endpoint;
  const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);

  // Unauthenticated liveness probe — returns no vault information.
  if (req.method === "GET" && url.pathname === "/healthz") {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ status: "ok" }));
    return;
  }

  // OAuth 2.1 endpoints are unauthenticated by design (discovery / login /
  // token). Handled before the bearer gate.
  if (oauth && (await handleOAuthRoute(req, res, url, oauth, limiters))) {
    return;
  }

  if (url.pathname !== MCP_PATH) {
    res.writeHead(404, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "not_found" }));
    return;
  }

  // Auth gate: accept either the static bearer (Desktop / Code / API) or a
  // valid OAuth access token (ChatGPT / Claude.ai web). The principal carries
  // the effective scopes that decide the tool surface for THIS request.
  const principal = authenticate(req.headers.authorization, config, oauth);
  if (!principal) {
    const headers: Record<string, string> = {
      "content-type": "application/json",
      "www-authenticate": oauth ? oauth.wwwAuthenticate() : 'Bearer realm="mcp"'
    };
    res.writeHead(401, headers);
    res.end(JSON.stringify({ error: "unauthorized" }));
    return;
  }

  // Scope gate. `vault.read` is now ENFORCED, closing the read half of
  // INV-7 item 5: a token whose grant is empty (a client that requested only
  // scopes this server will not grant, e.g. `vault.write` while writes are off)
  // used to authenticate successfully and read the entire vault, because
  // `{scopes: []}` is non-null and the read tools were registered
  // unconditionally.
  //
  // Refused rather than served an empty tool list: 403 with the RFC 6750 §3.1
  // `insufficient_scope` challenge naming the missing scope is what lets a
  // client re-authorize for it. An empty 200 is indistinguishable from an empty
  // vault, so it would send the operator looking in the wrong place.
  if (!principal.scopes.includes(SCOPE_READ)) {
    const headers: Record<string, string> = { "content-type": "application/json" };
    if (oauth) {
      headers["www-authenticate"] = oauth.insufficientScope(SCOPE_READ);
    }
    res.writeHead(403, headers);
    res.end(JSON.stringify({ error: "insufficient_scope", scope: SCOPE_READ }));
    return;
  }

  // DNS-rebinding protection (INV-6 item 3). Enforced here rather than through
  // the transport's deprecated `enableDnsRebindingProtection` options, so ONE
  // check covers both protocol eras — the modern handler has no such option at
  // all. `allowedHosts` is read per request (not snapshotted at listen time)
  // because the ephemeral-port case fills it in after the server is bound.
  const rebinding = rejectRebinding(req, config);
  if (rebinding) {
    res.writeHead(403, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: rebinding }));
    return;
  }

  const raw = await readBody(req, res);
  if (raw === BODY_ERROR) {
    return;
  }
  let body: unknown;
  if (raw.length > 0) {
    try {
      body = JSON.parse(raw.toString("utf8"));
    } catch {
      res.writeHead(400, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "invalid_json" }));
      return;
    }
  }

  const request = toWebRequest(req, raw);

  // One handler, both eras, no sessions. The principal is bound to this exact
  // Request; the factory reads it back through `ctx.requestInfo` and builds the
  // tool surface from it. Nothing is carried between requests, so there is no
  // session whose scopes could drift from the token now being presented.
  //
  // `parsedBody` is load-bearing on the 2025 leg, not an optimisation: measured,
  // the same request WITHOUT it reaches the factory as a different `Request`
  // instance — equal field for field — which this WeakMap lookup misses. The
  // modern leg preserves identity either way. Removing it fails a dozen tests
  // across both eras; the one that names the property rather than a symptom is
  // "...the same Request instance on the 2025 leg" in tests/httpServer.test.ts.
  endpoint.principals.set(request, principal);
  await sendWebResponse(res, await endpoint.handler.fetch(request, { parsedBody: body }));
}

/**
 * Authenticate an /mcp request. Returns the effective principal, or null.
 *  - Static bearer (MCP_AUTH_TOKEN): scopes come from `config.authTokenScopes`
 *    (`MCP_AUTH_TOKEN_SCOPES`), defaulting to the full set.
 *  - OAuth access token: must be valid AND audience-bound to this server's
 *    canonical resource (RFC 8707); scopes come from the token grant.
 *
 * GAP-4: this used to return the literal `{scopes: [SCOPE_READ, SCOPE_WRITE]}`,
 * which made the static bearer the one principal whose authority was NOT derived
 * from what it presented — `surfaceFor`'s two conditions collapsed to one (the
 * server flag) on that path, and a read-only bearer could not exist. The default
 * is unchanged, so nothing an existing deployment sees moves; what changes is
 * that the scopes are now a value an operator can narrow rather than a constant.
 */
function authenticate(
  authHeader: string | string[] | undefined,
  config: HttpConfig,
  oauth: OAuthProvider | undefined
): Principal | null {
  const header = headerValue(authHeader);
  if (isAuthorizedHeader(header, config.authToken)) {
    // Copied, not aliased: a Principal is handed to `surfaceFor` per request and
    // the config's array must not be reachable for mutation through it.
    return { scopes: [...config.authTokenScopes] };
  }
  if (oauth) {
    const record = oauth.store.validateAccessToken(parseBearer(header));
    if (record && record.resource === oauth.canonicalResource) {
      return { scopes: record.scope.split(/\s+/).filter(Boolean) };
    }
  }
  return null;
}

/**
 * DNS-rebinding check. Returns an error code when the request must be refused,
 * or undefined when it may proceed.
 *
 * Host: validated with the SDK's `validateHostHeader`, which compares HOSTNAMES
 * and ignores the port (it also understands IPv6 brackets). `allowedHosts`
 * entries historically carry `host:port`, so the port is stripped here — the
 * env contract keeps working, and a bare hostname works too. Dropping the port
 * from the comparison costs nothing: the server listens on exactly one port, so
 * a browser can only ever reach it with that port in the Host header anyway.
 *
 * Origin: deliberately NOT delegated to the SDK's `validateOriginHeader`, which
 * also compares hostnames only and would therefore stop distinguishing
 * `https://x` from `http://x`. The existing exact full-origin comparison is
 * kept instead, unchanged: unset `MCP_HTTP_ALLOWED_ORIGINS` skips the check, and
 * a request with NO Origin header passes (D-M1-ORIGIN-ABSENT — non-browser MCP
 * clients send none; only a present-but-unlisted value is refused).
 */
function rejectRebinding(req: http.IncomingMessage, config: HttpConfig): string | undefined {
  const host = headerValue(req.headers.host);
  // `Host = uri-host [ ":" port ]` (RFC 9110 §7.2) — userinfo is not part of this
  // header, so an "@" can only be an attempt to make a parser read a different
  // authority than a reader does. It has to be refused HERE because
  // `validateHostHeader` compares the PARSED hostname: `evil.example@127.0.0.1`
  // reads as `127.0.0.1` and passes the allowlist. The v1 transport compared the
  // header verbatim and refused the shape; keep that.
  //
  // Nothing downstream should be relied on to catch it. Today it does not get
  // far — `toWebRequest` builds this request's URL from the same raw header and
  // `new Request()` throws on a URL carrying credentials — but that is the Fetch
  // spec declining to construct an object, two steps past the gate that should
  // have said no, surfacing as a 500 rather than a refusal. Same reasoning as
  // D-SCAN1-NOT-VULN: an incidental guard is not the guard.
  if (host !== undefined && host.includes("@")) {
    return "forbidden_host";
  }
  const allowedHostnames = config.allowedHosts.map(hostnameOf).filter((item) => item.length > 0);
  if (allowedHostnames.length > 0 && !validateHostHeader(host, allowedHostnames).ok) {
    return "forbidden_host";
  }
  const origin = headerValue(req.headers.origin);
  if (config.allowedOrigins.length > 0 && origin !== undefined && origin !== "") {
    if (!config.allowedOrigins.includes(origin)) {
      return "forbidden_origin";
    }
  }
  return undefined;
}

/** Strip an optional `:port` from an allowlist entry, keeping IPv6 bracketed. */
export function hostnameOf(entry: string): string {
  const value = entry.trim();
  if (value.startsWith("[")) {
    const end = value.indexOf("]");
    return end === -1 ? value : value.slice(0, end + 1);
  }
  const colon = value.indexOf(":");
  if (colon === -1) {
    return value;
  }
  // More than one colon and no brackets: a bare IPv6 literal, where a trailing
  // group is indistinguishable from a port. Bracket it rather than truncate it.
  if (value.indexOf(":", colon + 1) !== -1) {
    return `[${value}]`;
  }
  return value.slice(0, colon);
}

/**
 * Route OAuth 2.1 endpoints. Returns true if the request was handled.
 * Endpoints: AS/PR metadata discovery, dynamic client registration, the
 * authorize login page (GET/POST), and the token endpoint.
 */
async function handleOAuthRoute(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  url: URL,
  oauth: OAuthProvider,
  limiters: OAuthLimiters | undefined
): Promise<boolean> {
  const { pathname } = url;
  const method = req.method ?? "GET";

  if (method === "GET" && pathname === "/.well-known/oauth-authorization-server") {
    return sendOAuth(res, oauth.authorizationServerMetadata());
  }
  if (method === "GET" && pathname === "/.well-known/oauth-protected-resource") {
    return sendOAuth(res, oauth.protectedResourceMetadata());
  }
  if (method === "POST" && pathname === "/register") {
    if (limiters && rateLimited(req, res, limiters.register)) {
      return true;
    }
    const body = await readJsonBody(req, res);
    if (body === BODY_ERROR) {
      return true;
    }
    return sendOAuth(res, oauth.register(body));
  }
  if (pathname === "/authorize") {
    if (method === "GET") {
      return sendOAuth(res, oauth.authorizeGet(url.searchParams));
    }
    if (method === "POST") {
      const form = await readFormBody(req, res);
      if (form === BODY_ERROR) {
        return true;
      }
      // Undefined when the request would fail before the password is looked at:
      // it is answered with its 400 and spends nothing.
      const client = oauth.passwordAttemptClient(form);
      if (client !== undefined && limiters) {
        const verdict = limiters.authorize.check(client);
        if (!verdict.allowed) {
          // Refused before the password is checked, a correct one included:
          // answering differently for it would make this an unlimited oracle.
          return sendRateLimited(res, verdict.retryAfterSec);
        }
      }
      const response = oauth.authorizePost(form);
      // Past the checks above, 200 is the login page shown again: a wrong
      // password. A granted request is a 302, a failed save a 503.
      if (client !== undefined && limiters && response.status === 200) {
        limiters.authorize.consume(client);
      }
      return sendOAuth(res, response);
    }
  }
  if (method === "POST" && pathname === "/token") {
    const form = await readFormBody(req, res);
    if (form === BODY_ERROR) {
      return true;
    }
    // Only a *successful refresh rotation* grows the token map, so only that
    // outcome is charged for. The two halves are deliberate:
    //
    //  - checking before the grant runs is what stops a full bucket from minting
    //    anything, which is the point of the bound;
    //  - charging only after it succeeds is what stops the gate from becoming the
    //    denial of service it was added to prevent. Behind a tunnel every caller
    //    shares one socket peer, so a gate placed in front of validation would let
    //    an unauthenticated stranger spend the whole quota on junk and lock the
    //    real client out of *every* grant — including the authorization-code
    //    exchange that reauthorization needs to recover, which would make the
    //    lockout unrecoverable rather than merely annoying.
    //
    // The quota belongs to the client the presented token is bound to, and only
    // a token that can rotate names one. `client_id` alone is unauthenticated
    // here: keyed on it, made-up ids would fill the limiter's capped table and
    // push out the buckets that are counting. A presentation that cannot rotate
    // mints nothing, so it passes the gate and gets its `invalid_grant` from the
    // store.
    //
    // What the refusal must NOT do is swallow the presentation. Replay
    // detection lives behind `oauth.token(form)` and nowhere else, so a 429
    // returned here is also the one case where re-presenting a rotated token
    // revokes nothing — and an interceptor can arrange it, because their own
    // valid rotations are what fill the client's bucket. The victim's replay then
    // arrives inside a full window, is refused, and the stolen family survives
    // the window and the tombstone both. So the store is shown the presentation
    // first, on a path that can revoke but cannot mint, and only then is the
    // same 429 sent. The gate is unmoved: same check, same charge, same reply.
    const client = oauth.rotatingClient(form);
    const peer = limiterKey(req);
    if (client !== undefined && limiters) {
      const own = limiters.token.check(client);
      const verdict = own.allowed ? limiters.tokenTotal.check(peer) : own;
      if (!verdict.allowed) {
        oauth.observeRefreshReplay(form);
        return sendRateLimited(res, verdict.retryAfterSec);
      }
    }
    const response = oauth.token(form);
    if (client !== undefined && limiters && response.status === 200) {
      limiters.token.consume(client);
      limiters.tokenTotal.consume(peer);
    }
    return sendOAuth(res, response);
  }
  return false;
}

/**
 * Apply a rate limit keyed by the socket peer; writes a 429 + Retry-After and
 * returns true when the request should be rejected. We deliberately do NOT trust
 * `X-Forwarded-For`: every proxy only *appends* to it, so the left-most token is
 * fully client-controlled. Keying on it let a public caller bypass the limit
 * outright (a fresh spoofed IP per request) and even lock out the legitimate user
 * by forging *their* IP. The socket address cannot be spoofed. Behind a tunnel
 * every request shares the tunnel's local address, so this becomes a coarse
 * *global* cap — correct for a single-user connector; a direct multi-client bind
 * is naturally per-client. This is defense-in-depth over the scrypt password gate.
 */
function rateLimited(req: http.IncomingMessage, res: http.ServerResponse, limiter: RateLimiter): boolean {
  const result = limiter.hit(limiterKey(req));
  if (result.allowed) {
    return false;
  }
  return sendRateLimited(res, result.retryAfterSec);
}

/** The bucket key for a budget shared by everyone behind one socket peer. */
function limiterKey(req: http.IncomingMessage): string {
  return (req.socket.remoteAddress || "unknown").toLowerCase();
}

/** The 429 shape every limited route answers with. */
function sendRateLimited(res: http.ServerResponse, retryAfterSec: number): true {
  res.writeHead(429, {
    "content-type": "application/json",
    "retry-after": String(retryAfterSec)
  });
  res.end(JSON.stringify({ error: "rate_limited" }));
  return true;
}

function sendOAuth(res: http.ServerResponse, response: OAuthHttpResponse): true {
  res.writeHead(response.status, response.headers);
  res.end(response.body);
  return true;
}

function headerValue(value: string | string[] | undefined): string | undefined {
  if (Array.isArray(value)) {
    return value[0];
  }
  return value;
}

const BODY_ERROR = Symbol("body_error");

/**
 * Read the request body with a hard size cap (INV-6 item 5). On an oversize
 * payload it writes the 413 and returns BODY_ERROR so the caller stops.
 */
async function readBody(req: http.IncomingMessage, res: http.ServerResponse): Promise<Buffer | typeof BODY_ERROR> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) {
      res.writeHead(413, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "payload_too_large" }));
      return BODY_ERROR;
    }
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks);
}

/**
 * Read and JSON-parse the request body with a hard size cap. On malformed JSON
 * or oversize payloads it writes the error response and returns BODY_ERROR so
 * the caller stops processing.
 */
async function readJsonBody(req: http.IncomingMessage, res: http.ServerResponse): Promise<unknown | typeof BODY_ERROR> {
  const raw = await readBody(req, res);
  if (raw === BODY_ERROR) {
    return BODY_ERROR;
  }
  if (raw.length === 0) {
    return undefined;
  }
  try {
    return JSON.parse(raw.toString("utf8"));
  } catch {
    res.writeHead(400, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: "invalid_json" }));
    return BODY_ERROR;
  }
}

/** Read an application/x-www-form-urlencoded body (size-capped) as params. */
async function readFormBody(
  req: http.IncomingMessage,
  res: http.ServerResponse
): Promise<URLSearchParams | typeof BODY_ERROR> {
  const raw = await readBody(req, res);
  if (raw === BODY_ERROR) {
    return BODY_ERROR;
  }
  return new URLSearchParams(raw.toString("utf8"));
}
