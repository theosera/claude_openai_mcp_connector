import crypto from "node:crypto";
import fs from "node:fs/promises";
import type http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startHttpServer } from "../src/httpServer.js";
import { KnowledgeStore } from "../src/knowledgeStore.js";
import { computeS256Challenge } from "../src/oauth/pkce.js";
import { OAuthProvider, SCOPE_READ, SCOPE_WRITE } from "../src/oauth/provider.js";
import { MAX_UNCONSENTED_CLIENTS, ROTATION_GRACE_MS } from "../src/oauth/store.js";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PASSWORD = "correct horse";
const REDIRECT = "http://127.0.0.1:9999/cb";
/** The limits set in `startHttpServer`, at the default access-token TTL. */
const WRONG_PASSWORDS_PER_CLIENT = 5;
const ROTATIONS_PER_CLIENT = 30;
const ROTATIONS_TOTAL = 240;

// Every request here comes from 127.0.0.1, which is also what the server sees
// behind a tunnel: all callers share one socket peer.
describe("OAuth rate limits keep one caller from spending another's budget", () => {
  let server: http.Server;
  let issuer: string;
  const dirs: string[] = [];
  /** Added to the clock the server reads, so a test can pass a window without waiting. */
  let skew = 0;

  beforeEach(async () => {
    // Before the server starts: the store and the limiters keep the function they find then.
    skew = 0;
    const now = Date.now;
    vi.spyOn(Date, "now").mockImplementation(() => now() + skew);
    const root = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-oauth-limits-vault-"));
    const patchStateDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-oauth-limits-patches-"));
    dirs.push(root, patchStateDir);
    await fs.cp(path.join(repoRoot, "fixtures", "synthetic-vault"), root, { recursive: true });
    const store = new KnowledgeStore({ knowledgeRoot: root, writeMode: "two_step", patchStateDir });
    await store.init();
    const port = await freePort();
    issuer = `http://127.0.0.1:${port}`;
    server = await startHttpServer(store, {
      host: "127.0.0.1",
      port,
      authToken: "static-bearer-unused-here",
      authTokenScopes: [SCOPE_READ, SCOPE_WRITE],
      allowWrite: false,
      allowSkillWrite: false,
      allowAuditWrite: false,
      allowLegacyCreateDocument: false,
      allowedHosts: [`127.0.0.1:${port}`],
      allowedOrigins: [],
      oauth: {
        issuer,
        loginPassword: PASSWORD,
        accessTokenTtlSec: 3600,
        refreshTokenTtlSec: 86_400,
        codeTtlSec: 60,
        allowWrite: false
      }
    });
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    for (const dir of dirs.splice(0)) {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  const post = (route: string, fields: Record<string, string>) =>
    fetch(`${issuer}${route}`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(fields).toString(),
      redirect: "manual"
    });

  async function register(): Promise<string> {
    const res = await fetch(`${issuer}/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: [REDIRECT] })
    });
    expect(res.status).toBe(201);
    return ((await res.json()) as { client_id: string }).client_id;
  }

  const verifier = crypto.randomBytes(32).toString("base64url");
  const login = (clientId: string, password: string) =>
    post("/authorize", {
      response_type: "code",
      client_id: clientId,
      redirect_uri: REDIRECT,
      code_challenge: computeS256Challenge(verifier),
      code_challenge_method: "S256",
      state: "s",
      scope: SCOPE_READ,
      password
    });

  async function connect(): Promise<{ clientId: string; refreshToken: string }> {
    const clientId = await register();
    const granted = await login(clientId, PASSWORD);
    expect(granted.status).toBe(302);
    const res = await post("/token", {
      grant_type: "authorization_code",
      code: new URL(granted.headers.get("location")!).searchParams.get("code")!,
      client_id: clientId,
      redirect_uri: REDIRECT,
      code_verifier: verifier
    });
    return { clientId, refreshToken: ((await res.json()) as { refresh_token: string }).refresh_token };
  }

  const refresh = (clientId: string, refreshToken: string) =>
    post("/token", { grant_type: "refresh_token", refresh_token: refreshToken, client_id: clientId });

  /** Rotate until refused or `max` rotations are done; returns the count and the last token. */
  async function rotate(clientId: string, refreshToken: string, max: number) {
    let current = refreshToken;
    for (let done = 0; done < max; done++) {
      const res = await refresh(clientId, current);
      if (res.status !== 200) {
        return { done, current, status: res.status };
      }
      current = ((await res.json()) as { refresh_token: string }).refresh_token;
    }
    return { done: max, current, status: 200 };
  }

  it("does not charge a login that never reaches the password check", async () => {
    const clientId = await register();
    for (let i = 0; i < 40; i++) {
      expect((await post("/authorize", {})).status).toBe(400);
      expect((await login("client_unknown", "wrong")).status).toBe(400);
    }
    expect((await login(clientId, PASSWORD)).status).toBe(302);
  });

  it("refuses a client after its wrong passwords, even with the correct one, and no other client", async () => {
    const guessed = await register();
    const other = await register();
    for (let i = 0; i < WRONG_PASSWORDS_PER_CLIENT; i++) {
      expect((await login(guessed, "wrong")).status).toBe(200);
    }
    const refused = await login(guessed, "wrong");
    expect(refused.status).toBe(429);
    expect(Number(refused.headers.get("retry-after"))).toBeGreaterThan(0);
    // Answering a correct password here would make the limit useless for guessing.
    expect((await login(guessed, PASSWORD)).status).toBe(429);

    expect((await login(other, PASSWORD)).status).toBe(302);
  });

  it("does not charge a correct password", async () => {
    const clientId = await register();
    for (let i = 0; i < WRONG_PASSWORDS_PER_CLIENT * 2; i++) {
      expect((await login(clientId, PASSWORD)).status).toBe(302);
    }
  });

  it("bounds the guesses an anonymous caller gets by the registrations it can hold", async () => {
    // With no budget shared by all callers, the number of usable client ids is
    // what bounds guessing. If anonymous registration ever admits more of them,
    // the bound stated in `startHttpServer` changes with it.
    expect(MAX_UNCONSENTED_CLIENTS * WRONG_PASSWORDS_PER_CLIENT).toBe(100);
  });

  it("lets one client's rotations refuse only that client", async () => {
    const busy = await connect();
    const other = await connect();
    const spent = await rotate(busy.clientId, busy.refreshToken, ROTATIONS_PER_CLIENT + 5);
    expect(spent).toMatchObject({ done: ROTATIONS_PER_CLIENT, status: 429 });

    expect((await refresh(other.clientId, other.refreshToken)).status).toBe(200);
  });

  it("does not let a stranger spend a client's rotation quota by naming its client_id", async () => {
    const named = await connect();
    for (let i = 0; i < ROTATIONS_PER_CLIENT * 2; i++) {
      expect((await refresh(named.clientId, `junk-${i}`)).status).toBe(400);
    }
    expect((await refresh(named.clientId, named.refreshToken)).status).toBe(200);
  });

  it("ends a reused connection even when its client has no rotation left", async () => {
    // A spent token past its replay window cannot rotate, so it names no client,
    // passes the gate and reaches the store, whatever the quota says.
    vi.spyOn(console, "error").mockImplementation(() => {});
    const { clientId, refreshToken: spent } = await connect();
    const first = await rotate(clientId, spent, 1);
    skew += ROTATION_GRACE_MS + 1000;
    const held = await rotate(clientId, first.current, ROTATIONS_PER_CLIENT + 1);
    expect(held).toMatchObject({ done: ROTATIONS_PER_CLIENT, status: 429 }); // control: over quota, still connected

    expect((await refresh(clientId, spent)).status).toBe(400);
    // No longer 429: the token it holds is gone with the connection.
    expect((await refresh(clientId, held.current)).status).toBe(400);
    skew += 60_000;
    expect((await refresh(clientId, held.current)).status).toBe(400);
  });

  it("opens a bucket only for a client the request proved, never for a made-up id", () => {
    const provider = new OAuthProvider({
      issuer: "https://vault.example.com",
      loginPassword: PASSWORD,
      accessTokenTtlSec: 3600,
      refreshTokenTtlSec: 86_400,
      codeTtlSec: 60,
      allowWrite: false
    });
    const pair = provider.store.issueTokens("client_a", SCOPE_READ, provider.canonicalResource);
    const form = (grant: string, token: string, clientId: string) =>
      new URLSearchParams({ grant_type: grant, refresh_token: token, client_id: clientId });
    expect(provider.rotatingClient(form("refresh_token", pair.refreshToken, "client_a"))).toBe("client_a");
    expect(provider.rotatingClient(form("refresh_token", pair.refreshToken, "client_b"))).toBeUndefined();
    expect(provider.rotatingClient(form("refresh_token", "junk", "client_a"))).toBeUndefined();
    expect(provider.rotatingClient(form("authorization_code", pair.refreshToken, "client_a"))).toBeUndefined();
    expect(provider.passwordAttemptClient(new URLSearchParams({ client_id: "client_a" }))).toBeUndefined();
  });

  it("still bounds the rotations of all clients together", async () => {
    const last = await connect();
    for (let i = 0; i < ROTATIONS_TOTAL / ROTATIONS_PER_CLIENT; i++) {
      const { clientId, refreshToken } = await connect();
      expect((await rotate(clientId, refreshToken, ROTATIONS_PER_CLIENT)).done).toBe(ROTATIONS_PER_CLIENT);
    }
    expect((await refresh(last.clientId, last.refreshToken)).status).toBe(429);
  });
});

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close(() => resolve(typeof addr === "object" && addr ? addr.port : 0));
    });
  });
}
