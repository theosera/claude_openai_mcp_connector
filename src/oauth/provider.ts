import { verifyLoginPassword } from "../httpAuth.js";
import { verifyPkceS256 } from "./pkce.js";
import { OAuthStore, REGISTRATION_CONSENT_DEADLINE_MS, type RegisteredClient } from "./store.js";

// Minimal single-user OAuth 2.1 authorization server, just enough for the MCP
// authorization spec so ChatGPT / Claude.ai web can connect to the private
// vault (neither accepts a user-pasted static bearer; both require OAuth 2.1 +
// PKCE + dynamic client registration + metadata discovery). The vault access
// gate is a single shared login password; on success we mint opaque tokens that
// the resource server (`/mcp`) validates exactly like the static bearer.
//
// INV-7 (see SKILL.md): PKCE S256 mandatory; auth codes single-use + short TTL +
// bound to client/redirect_uri/challenge; redirect_uri exact-match against a
// registered https/loopback URI (no open redirect); login password constant-time
// + fail-closed; tokens are 256-bit opaque; no secrets logged.

export interface OAuthConfig {
  /** Public issuer base URL (e.g. https://xxxx.trycloudflare.com). No trailing slash. */
  issuer: string;
  /** Shared login password gating vault access. Required, env-only. */
  loginPassword: string;
  accessTokenTtlSec: number;
  refreshTokenTtlSec: number;
  codeTtlSec: number;
  /** How long one login lasts, however often its tokens are refreshed (default 90 days). */
  grantTtlSec?: number;
  /** Whether the server may grant the vault.write scope (mirrors allowWrite). */
  allowWrite: boolean;
  /**
   * Optional absolute path of the OAuth state file. When set, registered
   * clients and (hashed) tokens survive restarts, so a supervisor restart no
   * longer forces every web client to re-authorize. Off by default.
   */
  stateFile?: string;
}

export interface OAuthHttpResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

const MCP_RESOURCE_PATH = "/mcp";

export const SCOPE_READ = "vault.read";
export const SCOPE_WRITE = "vault.write";

// Dynamic Client Registration input caps (DoS / abuse bound).
const MAX_REDIRECT_URIS = 5;
const MAX_REDIRECT_URI_LENGTH = 2048;
const MAX_CLIENT_NAME_LENGTH = 256;
/** How much of a redirect URI's path and query the consent page prints. */
const MAX_SHOWN_REDIRECT_REST = 300;

export class OAuthProvider {
  readonly store: OAuthStore;

  constructor(
    private readonly config: OAuthConfig,
    store?: OAuthStore
  ) {
    this.store =
      store ??
      new OAuthStore({
        accessTokenTtlSec: config.accessTokenTtlSec,
        refreshTokenTtlSec: config.refreshTokenTtlSec,
        codeTtlSec: config.codeTtlSec,
        grantTtlSec: config.grantTtlSec,
        // Persistence is opt-in; the state-file HMAC key is derived from the
        // login password, so a state file written under another password does
        // not verify (#263).
        persistPath: config.stateFile,
        persistSecret: config.stateFile ? config.loginPassword : undefined
      });
    // Before anything is served, and for a store that was passed in too: a
    // state file that could not be read or did not verify stops the server
    // here instead of running on an empty state (#258, #263).
    this.store.assertUsable();
  }

  get issuer(): string {
    return this.config.issuer;
  }

  get protectedResourceMetadataUrl(): string {
    return `${this.config.issuer}/.well-known/oauth-protected-resource`;
  }

  /** The single RFC 8707 resource (audience) this AS issues tokens for. */
  get canonicalResource(): string {
    return `${this.config.issuer}${MCP_RESOURCE_PATH}`;
  }

  /** Scopes the server is willing to grant, given the write policy. */
  private get grantableScopes(): string[] {
    return this.config.allowWrite ? [SCOPE_READ, SCOPE_WRITE] : [SCOPE_READ];
  }

  /**
   * Granted scope = requested ∩ grantable. Defaulting to read applies ONLY when
   * the client omits `scope` entirely; a non-empty but disjoint request (e.g.
   * `vault.write` while writes are off, or an unrelated `openid`) yields no
   * granted scope rather than silently handing back read it never asked for.
   */
  private grantScope(requested: string): string {
    const wanted = requested.split(/\s+/).filter(Boolean);
    if (wanted.length === 0) {
      return SCOPE_READ;
    }
    return this.grantableScopes.filter((s) => wanted.includes(s)).join(" ");
  }

  /** RFC 8414 — Authorization Server Metadata. */
  authorizationServerMetadata(): OAuthHttpResponse {
    return json(200, {
      issuer: this.config.issuer,
      authorization_endpoint: `${this.config.issuer}/authorize`,
      token_endpoint: `${this.config.issuer}/token`,
      registration_endpoint: `${this.config.issuer}/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      // RFC 9207: emitted iss MUST be advertised (paired with authorizePost).
      authorization_response_iss_parameter_supported: true,
      scopes_supported: this.grantableScopes
    });
  }

  /** RFC 9728 — Protected Resource Metadata. */
  protectedResourceMetadata(): OAuthHttpResponse {
    return json(200, {
      resource: this.canonicalResource,
      authorization_servers: [this.config.issuer],
      bearer_methods_supported: ["header"],
      scopes_supported: this.grantableScopes
    });
  }

  /** WWW-Authenticate value pointing unauthenticated clients at discovery. */
  wwwAuthenticate(): string {
    return `Bearer resource_metadata="${this.protectedResourceMetadataUrl}"`;
  }

  /**
   * RFC 6750 §3.1 challenge for a token that authenticates but does not carry
   * the scope the request needs. Distinct from `wwwAuthenticate()` (401, "who
   * are you"): this accompanies a 403 and names the missing scope, which is
   * what lets a client re-authorize for it instead of treating the refusal as
   * a dead end.
   */
  insufficientScope(required: string): string {
    return (
      `Bearer error="insufficient_scope", error_description="requires ${required}", ` +
      `scope="${required}", resource_metadata="${this.protectedResourceMetadataUrl}"`
    );
  }

  /** RFC 7591 — Dynamic Client Registration (public client, PKCE). */
  register(body: unknown): OAuthHttpResponse {
    const record = (body ?? {}) as Record<string, unknown>;
    const redirectUris = Array.isArray(record.redirect_uris) ? record.redirect_uris.map(String) : [];
    if (redirectUris.length === 0) {
      return json(400, { error: "invalid_redirect_uri", error_description: "redirect_uris is required" });
    }
    if (redirectUris.length > MAX_REDIRECT_URIS) {
      return json(400, {
        error: "invalid_redirect_uri",
        error_description: `at most ${MAX_REDIRECT_URIS} redirect_uris are allowed`
      });
    }
    for (const uri of redirectUris) {
      if (uri.length > MAX_REDIRECT_URI_LENGTH) {
        return json(400, { error: "invalid_redirect_uri", error_description: "redirect_uri is too long" });
      }
      if (!isAllowedRedirectUri(uri)) {
        return json(400, {
          error: "invalid_redirect_uri",
          error_description: "redirect_uris must be https or loopback http"
        });
      }
    }
    if (typeof record.client_name === "string" && record.client_name.length > MAX_CLIENT_NAME_LENGTH) {
      return json(400, { error: "invalid_client_metadata", error_description: "client_name is too long" });
    }
    const clientName = typeof record.client_name === "string" ? record.client_name : undefined;
    // Both refusals below are 503 with `temporarily_unavailable`. That pairing
    // is this endpoint's own contract for "cannot take a registration now";
    // RFC 7591 §3.2.2 defines neither for registration, and no client was
    // measured reacting to it. Nothing the caller changes in the request fixes
    // either one, so neither is a 400.
    let client: RegisteredClient | undefined;
    try {
      client = this.store.registerClient(redirectUris, clientName);
    } catch {
      return json(503, {
        error: "temporarily_unavailable",
        error_description: "The registration could not be saved. Try again."
      });
    }
    if (!client) {
      // No room, and existing registrations are never evicted to make some
      // (#184). Unconsented ones free their slot at their deadline; the
      // consented ones only when an operator removes them.
      return json(503, {
        error: "temporarily_unavailable",
        error_description: `The client registration limit has been reached. Registrations nobody authorizes are released after ${REGISTRATION_CONSENT_DEADLINE_MS / 3_600_000} hours; otherwise an operator must remove one.`
      });
    }
    return json(201, {
      client_id: client.clientId,
      client_id_issued_at: Math.floor(client.createdAt / 1000),
      redirect_uris: client.redirectUris,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      ...(clientName ? { client_name: clientName } : {})
    });
  }

  /**
   * GET /authorize — validate the request, then render the login page. We never
   * redirect on an invalid client/redirect_uri (that would be an open redirect);
   * those fail with a 400 page instead.
   */
  authorizeGet(query: URLSearchParams): OAuthHttpResponse {
    const check = this.validateAuthorizeParams(query);
    if (!check.ok) {
      return htmlPage(check.status, "Authorization error", `<p>${escapeHtml(check.message)}</p>`);
    }
    return this.renderLoginForm(check.params, undefined);
  }

  /**
   * POST /authorize — re-validate, check the login password, then issue an auth
   * code and redirect back to the client's registered redirect_uri.
   */
  authorizePost(form: URLSearchParams): OAuthHttpResponse {
    const check = this.validateAuthorizeParams(form);
    if (!check.ok) {
      return htmlPage(check.status, "Authorization error", `<p>${escapeHtml(check.message)}</p>`);
    }
    const password = form.get("password") ?? "";
    if (!verifyLoginPassword(password, this.config.loginPassword)) {
      return this.renderLoginForm(check.params, "Incorrect password.");
    }
    // Consent is recorded, and saved, before any code exists (#184). A
    // registration the owner consented to is never reclaimed, so from here on
    // no code can outlive its registration. If the save fails, no code is
    // issued: the disk would still say `pending`, and a restart past the
    // deadline would reclaim a registration the client was told was authorized.
    if (!this.store.recordConsent(check.params.clientId)) {
      return htmlPage(503, "Authorization error", "<p>The authorization could not be saved. Try again.</p>");
    }
    const code = this.store.createAuthorizationCode({
      clientId: check.params.clientId,
      redirectUri: check.params.redirectUri,
      codeChallenge: check.params.codeChallenge,
      scope: this.grantScope(check.params.scope),
      resource: check.params.resource
    });
    const location = new URL(check.params.redirectUri);
    location.searchParams.set("code", code);
    if (check.params.state) {
      location.searchParams.set("state", check.params.state);
    }
    // RFC 9207 (MCP SEP-2468): bind the response to this AS so a client talking
    // to several servers cannot be mix-up-attacked into redeeming the code at
    // the wrong one. Advertising support in the metadata is mandatory once iss
    // is emitted — the two must change together. Error paths never redirect
    // (they render a 400 page), so this is the only response carrying iss.
    location.searchParams.set("iss", this.config.issuer);
    return { status: 302, headers: { location: location.toString() }, body: "" };
  }

  /**
   * The client a POST /authorize would check a password for, or undefined when
   * the request is refused before that. The endpoint counts wrong passwords
   * under it, so it uses the same validation as `authorizePost`.
   */
  passwordAttemptClient(form: URLSearchParams): string | undefined {
    const check = this.validateAuthorizeParams(form);
    return check.ok ? check.params.clientId : undefined;
  }

  /** POST /token — authorization_code (with PKCE) and refresh_token grants. */
  token(form: URLSearchParams): OAuthHttpResponse {
    const grantType = form.get("grant_type");
    if (grantType === "authorization_code") {
      return this.tokenFromCode(form);
    }
    if (grantType === "refresh_token") {
      return this.tokenFromRefresh(form);
    }
    return json(400, { error: "unsupported_grant_type" });
  }

  private tokenFromCode(form: URLSearchParams): OAuthHttpResponse {
    const code = form.get("code") ?? "";
    const clientId = form.get("client_id") ?? "";
    const redirectUri = form.get("redirect_uri") ?? "";
    const codeVerifier = form.get("code_verifier") ?? "";

    const record = this.store.consumeAuthorizationCode(code);
    if (!record) {
      return json(400, { error: "invalid_grant", error_description: "code is invalid or expired" });
    }
    if (record.clientId !== clientId || record.redirectUri !== redirectUri) {
      return json(400, { error: "invalid_grant", error_description: "client/redirect mismatch" });
    }
    if (!verifyPkceS256(codeVerifier, record.codeChallenge)) {
      return json(400, { error: "invalid_grant", error_description: "PKCE verification failed" });
    }
    // The code outlives nothing by itself: a registration removed after the
    // code was issued must not end up holding live tokens (#184). Consent
    // before the code makes this unreachable today; an operator removal path
    // will not be.
    if (!this.store.getClient(record.clientId)) {
      return json(400, { error: "invalid_grant", error_description: "client is no longer registered" });
    }
    const tokens = this.store.issueTokens(record.clientId, record.scope, record.resource);
    return tokenResponse(tokens);
  }

  /**
   * Let the store see a refresh presentation that will NOT be granted.
   *
   * The endpoint calls this on the one path that answers without reaching
   * `token()` — the rate-limited refusal — so that a replay still trips the
   * family revocation it is the sole trigger for. It reads the same two form
   * fields `tokenFromRefresh` reads, which is why it lives beside it: the
   * refused presentation and the granted one must never disagree about which
   * bytes were presented, or the observation would be of a different token than
   * the one the caller sent.
   *
   * Returns nothing on purpose. There is no response to shape here; the caller
   * has already decided what it is sending back.
   */
  observeRefreshReplay(form: URLSearchParams): void {
    this.store.observeRotationReplay(form.get("refresh_token") ?? "", form.get("client_id") ?? "");
  }

  /**
   * The client whose rotation quota a POST /token spends, or undefined when it
   * is not a refresh grant or cannot rotate anything. Reads the same two form
   * fields as `tokenFromRefresh` and changes no state.
   */
  rotatingClient(form: URLSearchParams): string | undefined {
    if (form.get("grant_type") !== "refresh_token") {
      return undefined;
    }
    const clientId = form.get("client_id") ?? "";
    return this.store.canRotate(form.get("refresh_token") ?? "", clientId) ? clientId : undefined;
  }

  private tokenFromRefresh(form: URLSearchParams): OAuthHttpResponse {
    const refreshToken = form.get("refresh_token") ?? "";
    const clientId = form.get("client_id") ?? "";
    const tokens = this.store.rotateRefreshToken(refreshToken, clientId);
    if (!tokens) {
      return json(400, { error: "invalid_grant", error_description: "refresh_token is invalid or expired" });
    }
    return tokenResponse(tokens);
  }

  private validateAuthorizeParams(
    params: URLSearchParams
  ): { ok: true; params: AuthorizeParams } | { ok: false; status: number; message: string } {
    const clientId = params.get("client_id") ?? "";
    const redirectUri = params.get("redirect_uri") ?? "";
    const client = this.store.getClient(clientId);
    if (!client) {
      return { ok: false, status: 400, message: "Unknown client_id." };
    }
    if (!redirectUri || !client.redirectUris.includes(redirectUri)) {
      return { ok: false, status: 400, message: "redirect_uri does not match a registered value." };
    }
    // Past this point a failure could be safely redirected, but for a single-user
    // connector we keep it simple and surface errors on-page.
    if ((params.get("response_type") ?? "") !== "code") {
      return { ok: false, status: 400, message: "Only response_type=code is supported." };
    }
    if ((params.get("code_challenge_method") ?? "") !== "S256") {
      return { ok: false, status: 400, message: "PKCE with code_challenge_method=S256 is required." };
    }
    const codeChallenge = params.get("code_challenge") ?? "";
    if (!codeChallenge) {
      return { ok: false, status: 400, message: "code_challenge is required." };
    }
    // RFC 8707 resource indicator. If the client sends one it must match the
    // single resource this AS serves; otherwise we bind to the canonical
    // resource so the resulting token is always audience-scoped to /mcp.
    const requestedResource = params.get("resource");
    if (requestedResource && requestedResource !== this.canonicalResource) {
      return { ok: false, status: 400, message: "resource does not match this server." };
    }
    return {
      ok: true,
      params: {
        clientId,
        clientName: client.clientName ?? "",
        redirectUri,
        codeChallenge,
        scope: params.get("scope") ?? "",
        state: params.get("state") ?? "",
        resource: this.canonicalResource
      }
    };
  }

  private renderLoginForm(params: AuthorizeParams, error: string | undefined): OAuthHttpResponse {
    // The consent form POSTs to /authorize (self), which on success answers with
    // a 302 back to the client's registered redirect_uri (a different origin,
    // e.g. https://claude.ai). Browsers enforce `form-action` against that
    // redirect target too, so a `form-action 'self'`-only policy silently blocks
    // the whole submission. Allow exactly this client's redirect origin — it is
    // already exact-match + scheme validated (INV-7.3), so this stays tight.
    //
    // Everything this page SAYS about the redirect is derived from this parse —
    // the same one `authorizePost` builds its 302 from — and never from the
    // registered string. A string and the URL parsed from it can name different
    // hosts, so a page quoting the raw value could name a host that never
    // receives the code. Deriving both from `new URL(...)` makes the statement
    // and the navigation one fact rather than two that must be kept in step.
    const redirect = new URL(params.redirectUri);
    const redirectOrigin = redirect.origin;
    // On a host many people publish on, the origin says nothing about whose page
    // it is; the path does. So the rest of the address is shown as well, cut only
    // where it is longer than any real callback.
    const rest = redirect.pathname + redirect.search + redirect.hash;
    const shownRest =
      rest.length > MAX_SHOWN_REDIRECT_REST
        ? `${escapeHtml(rest.slice(0, MAX_SHOWN_REDIRECT_REST))}… (${rest.length - MAX_SHOWN_REDIRECT_REST} more characters)`
        : escapeHtml(rest);
    const hidden = (name: string, value: string) =>
      `<input type="hidden" name="${escapeHtml(name)}" value="${escapeHtml(value)}" />`;
    const errorHtml = error ? `<p style="color:#b00">${escapeHtml(error)}</p>` : "";
    // The client name is whatever the client sent to /register. Showing it helps
    // the operator recognise a request, but it is self-asserted, so it is
    // labelled as such and the destination is what the decision rests on.
    const clientRow = params.clientName
      ? `<p>Client name: <strong>${escapeHtml(params.clientName)}</strong><br />` +
        `<small>Chosen by the client at registration and not verified — judge this ` +
        `request by the destination below.</small></p>`
      : "";
    // Granted scope, now that it is true. It was deliberately withheld until
    // `vault.read` was enforced (ROADMAP 2b): while the read tools were
    // registered unconditionally, a scope line would have stated a restriction
    // the server did not apply, which is worse than no line at all.
    //
    // What is shown is the scope that will actually be GRANTED — requested ∩
    // grantable — not what the client asked for, because the grant is what the
    // token carries and what the endpoint then enforces per request. An empty
    // grant is called out explicitly: such a token authenticates but is refused
    // at `/mcp` with `insufficient_scope`, so approving it accomplishes nothing.
    const granted = this.grantScope(params.scope);
    const scopeRow = granted
      ? `<p>This grants: <strong>${escapeHtml(granted)}</strong>` +
        (granted.includes(SCOPE_WRITE)
          ? ` — including <strong>writing to the vault</strong>.</p>`
          : ` — read only.</p>`)
      : `<p style="color:#b00">This client asked for no scope this server can grant, so approving ` +
        `would issue a token that cannot read anything. Nothing is exposed either way.</p>`;
    const body = `
      <h1>Connect to private vault</h1>
      <p>Authorize this client to access your Markdown vault (read-only unless writes are enabled).</p>
      ${clientRow}
      ${scopeRow}
      <p>On approval this browser is sent to <strong>${escapeHtml(redirectOrigin)}</strong>,
         which receives the authorization code. Stop if you do not recognise it.</p>
      <p>Full address: <code>${escapeHtml(redirectOrigin)}${shownRest}</code><br />
         <small>On a site that hosts many people's pages, the part after the site name says whose this is.</small></p>
      ${errorHtml}
      <form method="POST" action="/authorize">
        ${hidden("client_id", params.clientId)}
        ${hidden("redirect_uri", params.redirectUri)}
        ${hidden("code_challenge", params.codeChallenge)}
        <input type="hidden" name="code_challenge_method" value="S256" />
        <input type="hidden" name="response_type" value="code" />
        ${hidden("scope", params.scope)}
        ${hidden("state", params.state)}
        ${hidden("resource", params.resource)}
        <label>Password <input type="password" name="password" autofocus required /></label>
        <button type="submit">Authorize</button>
      </form>`;
    return htmlPage(200, "Authorize", body, redirectOrigin);
  }
}

interface AuthorizeParams {
  clientId: string;
  /** Self-reported at registration. Displayed as such; never an authorization input. */
  clientName: string;
  redirectUri: string;
  codeChallenge: string;
  scope: string;
  state: string;
  resource: string;
}

/** Only https, or http on loopback (for local testing), may be a redirect target. */
export function isAllowedRedirectUri(uri: string): boolean {
  // Checked before parsing, because the WHATWG parser *removes* tab / CR / LF
  // from anywhere in the input rather than failing: `https://claude.ai<TAB>.evil
  // .example/cb` registers as one string and resolves to a different host. The
  // consent page names the redirect target, and that can only be honest if no
  // character is able to move the host between the string we store and the URL
  // we later build from it. No control character belongs in a redirect_uri.
  for (let i = 0; i < uri.length; i += 1) {
    const code = uri.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return false;
    }
  }
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }
  // Userinfo puts a plausible prefix in front of the real host
  // (`https://claude.ai@evil.example/cb` resolves to evil.example) and survives
  // normalization byte-for-byte, so comparing the input against its own
  // round-trip would not catch it — only refusing userinfo does. Credentials
  // have no legitimate use in a redirect target.
  if (parsed.username || parsed.password) {
    return false;
  }
  // A registered redirect_uri must resolve to a concrete host. Reject wildcard
  // hosts (e.g. https://*/cb or https://*.example.com/cb): they are never a
  // legitimate exact redirect target, and their origin (`https://*`) would, when
  // echoed into the consent page's `form-action` CSP, match every https origin —
  // broadening the form-exfiltration guard far beyond the intended client origin.
  if (parsed.hostname.includes("*")) {
    return false;
  }
  if (parsed.protocol === "https:") {
    return true;
  }
  if (parsed.protocol === "http:" && (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost")) {
    return true;
  }
  return false;
}

function tokenResponse(tokens: {
  accessToken: string;
  refreshToken: string;
  expiresInSec: number;
  scope: string;
}): OAuthHttpResponse {
  return json(
    200,
    {
      access_token: tokens.accessToken,
      token_type: "Bearer",
      expires_in: tokens.expiresInSec,
      refresh_token: tokens.refreshToken,
      scope: tokens.scope
    },
    { "cache-control": "no-store", pragma: "no-cache" }
  );
}

function json(status: number, payload: unknown, extraHeaders: Record<string, string> = {}): OAuthHttpResponse {
  return {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
    body: JSON.stringify(payload)
  };
}

function htmlPage(status: number, title: string, inner: string, formActionOrigin?: string): OAuthHttpResponse {
  // form-action must also list the post-submit redirect target (the client's
  // redirect_uri origin); otherwise the browser blocks the OAuth redirect. Only
  // the login form passes one — error pages have no form.
  const formAction = formActionOrigin ? `form-action 'self' ${formActionOrigin}` : "form-action 'self'";
  const body =
    `<!doctype html><html><head><meta charset="utf-8" />` +
    `<meta name="viewport" content="width=device-width,initial-scale=1" />` +
    `<title>${escapeHtml(title)}</title>` +
    // `overflow-wrap`: a long host or name has no space to break at, and without
    // this its end — where the domain that matters is — runs out of the page.
    `<style>body{font-family:system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem;overflow-wrap:anywhere}` +
    `label{display:block;margin:1rem 0}input{font-size:1rem;padding:.4rem;width:100%}` +
    `button{font-size:1rem;padding:.5rem 1rem;cursor:pointer}</style></head>` +
    `<body>${inner}</body></html>`;
  return {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      // Consent-UI hardening (clickjacking / leakage). The page needs only its
      // own inline <style> and to POST back to /authorize.
      "content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; ${formAction}; base-uri 'none'; frame-ancestors 'none'`,
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
      "cache-control": "no-store"
    },
    body
  };
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
