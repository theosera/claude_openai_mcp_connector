import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_GRANT_TTL_SEC, OAuthStore, ROTATION_GRACE_MS } from "../src/oauth/store.js";

const HOUR = 60 * 60 * 1000;
const opts = { accessTokenTtlSec: 3600, refreshTokenTtlSec: 30 * 24 * 3600, codeTtlSec: 60 };

type TokenMaps = {
  accessTokens: Map<string, { clientId: string }>;
  refreshTokens: Map<string, { clientId: string; expiresAt: number }>;
  rotatedTombstones: Map<string, unknown>;
};
const mapsOf = (store: OAuthStore) => store as unknown as TokenMaps;
const hash = (token: string) => crypto.createHash("sha256").update(token).digest("hex");

let t: number;
let logged: ReturnType<typeof vi.spyOn>;
const make = (extra: Partial<ConstructorParameters<typeof OAuthStore>[0]> = {}) =>
  new OAuthStore({ ...opts, ...extra, now: () => t });

beforeEach(() => {
  t = 1_800_000_000_000;
  logged = vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  logged.mockRestore();
});

describe("a spent refresh token presented after its window ends its family", () => {
  it("ends every generation, however many rotations and sweeps later", () => {
    const store = make();
    const spent = store.issueTokens("c", "vault.read", "r");
    let held = store.rotateRefreshToken(spent.refreshToken, "c")!;
    // Ten hourly refreshes: the spent record and its tombstone are long swept.
    for (let i = 0; i < 10; i++) {
      t += HOUR;
      held = store.rotateRefreshToken(held.refreshToken, "c")!;
    }
    expect(mapsOf(store).refreshTokens.has(hash(spent.refreshToken))).toBe(false);
    expect(mapsOf(store).rotatedTombstones.has(hash(spent.refreshToken))).toBe(false);
    expect(store.validateAccessToken(held.accessToken)?.clientId).toBe("c"); // control: alive

    expect(store.rotateRefreshToken(spent.refreshToken, "c")).toBeNull();
    expect(store.validateAccessToken(held.accessToken)).toBeNull();
    expect(store.rotateRefreshToken(held.refreshToken, "c")).toBeNull();
  });

  it("does the same on the path the rate limit refuses", () => {
    const store = make();
    const spent = store.issueTokens("c", "vault.read", "r");
    const first = store.rotateRefreshToken(spent.refreshToken, "c")!;
    t += HOUR;
    const held = store.rotateRefreshToken(first.refreshToken, "c")!;
    store.observeRotationReplay(spent.refreshToken, "c");
    expect(store.validateAccessToken(held.accessToken)).toBeNull();
  });

  it("leaves another login of the same client alone", () => {
    const store = make();
    const spent = store.issueTokens("c", "vault.read", "r");
    store.rotateRefreshToken(spent.refreshToken, "c");
    const other = store.issueTokens("c", "vault.read", "r");
    t += ROTATION_GRACE_MS + 1;
    expect(store.rotateRefreshToken(spent.refreshToken, "c")).toBeNull();
    expect(store.validateAccessToken(other.accessToken)?.clientId).toBe("c");
    expect(store.rotateRefreshToken(other.refreshToken, "c")).not.toBeNull();
  });

  it("ends nothing for another client_id, a made-up secret under no family, or a family-less token", () => {
    const store = make();
    const spent = store.issueTokens("c", "vault.read", "r");
    const held = store.rotateRefreshToken(spent.refreshToken, "c")!;
    t += ROTATION_GRACE_MS + 1;
    store.rotateRefreshToken(spent.refreshToken, "other"); // drops the expired record
    store.rotateRefreshToken(spent.refreshToken, "other"); // and again, with no record left
    store.rotateRefreshToken("unknown-family.secret", "c");
    store.rotateRefreshToken("an-older-token-without-a-family", "c");
    expect(store.validateAccessToken(held.accessToken)?.clientId).toBe("c");
    expect(logged).not.toHaveBeenCalled();
    // Control: those presentations did not disarm it.
    expect(store.rotateRefreshToken(spent.refreshToken, "c")).toBeNull();
    expect(store.validateAccessToken(held.accessToken)).toBeNull();
  });

  it("still lets a lost response be retried inside the window", () => {
    const store = make();
    const root = store.issueTokens("c", "vault.read", "r");
    store.rotateRefreshToken(root.refreshToken, "c"); // response lost
    t += ROTATION_GRACE_MS - 1;
    const retried = store.rotateRefreshToken(root.refreshToken, "c");
    expect(retried).not.toBeNull();
    expect(store.validateAccessToken(retried!.accessToken)?.clientId).toBe("c");
    expect(logged).not.toHaveBeenCalled();
  });

  it("does not end the retry when the pair it replaced is presented late", () => {
    // Two refreshes sent at once: the second is a replay, so the first one's
    // pair is revoked. Its holder then tries to use it. That token was revoked,
    // not spent, and must not take the live pair down.
    const store = make();
    const root = store.issueTokens("c", "vault.read", "r");
    const loser = store.rotateRefreshToken(root.refreshToken, "c")!;
    const winner = store.rotateRefreshToken(root.refreshToken, "c")!;
    expect(store.validateAccessToken(loser.accessToken)).toBeNull(); // control: revoked
    for (const wait of [0, ROTATION_GRACE_MS + 1]) {
      t += wait;
      expect(store.rotateRefreshToken(loser.refreshToken, "c")).toBeNull();
      store.observeRotationReplay(loser.refreshToken, "c");
    }
    expect(logged).not.toHaveBeenCalled();
    expect(store.validateAccessToken(winner.accessToken)?.clientId).toBe("c");
    expect(store.rotateRefreshToken(winner.refreshToken, "c")).not.toBeNull();
  });

  it("still tells a revoked pair from a spent one after the retry has moved on", () => {
    const store = make();
    const root = store.issueTokens("c", "vault.read", "r");
    const loser = store.rotateRefreshToken(root.refreshToken, "c")!;
    const deeper = store.rotateRefreshToken(loser.refreshToken, "c")!; // whoever caught it rotated on
    const winner = store.rotateRefreshToken(root.refreshToken, "c")!;
    let held = store.rotateRefreshToken(winner.refreshToken, "c")!;
    for (const wait of [0, ROTATION_GRACE_MS + 1, HOUR / 2]) {
      t += wait;
      held = store.rotateRefreshToken(held.refreshToken, "c")!;
      for (const revoked of [loser, deeper]) {
        expect(store.rotateRefreshToken(revoked.refreshToken, "c")).toBeNull();
        store.observeRotationReplay(revoked.refreshToken, "c");
      }
      expect(store.validateAccessToken(held.accessToken)?.clientId).toBe("c");
    }
    expect(logged).not.toHaveBeenCalled();
    // Control: the retry's own first token was spent, not revoked, and still counts.
    expect(store.rotateRefreshToken(winner.refreshToken, "c")).toBeNull();
    expect(store.validateAccessToken(held.accessToken)).toBeNull();
  });

  it("remembers what a replay revoked when only the over-quota path saw it, and across a restart", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-oauth-grant-"));
    try {
      const file = { persistPath: path.join(dir, "state", "oauth.json"), persistSecret: "pw" };
      const store = make(file);
      const root = store.issueTokens("c", "vault.read", "r");
      const loser = store.rotateRefreshToken(root.refreshToken, "c")!;
      store.observeRotationReplay(root.refreshToken, "c"); // revokes the pair, mints nothing
      const winner = make(file).rotateRefreshToken(root.refreshToken, "c")!;
      const later = make(file);
      const held = later.rotateRefreshToken(winner.refreshToken, "c")!;
      t += ROTATION_GRACE_MS + 1;
      expect(make(file).rotateRefreshToken(loser.refreshToken, "c")).toBeNull();
      expect(make(file).validateAccessToken(held.accessToken)?.clientId).toBe("c");
      // Control: a spent token is still recognized by a store that only loaded the file.
      expect(make(file).rotateRefreshToken(winner.refreshToken, "c")).toBeNull();
      expect(make(file).validateAccessToken(held.accessToken)).toBeNull();
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  it("starts a retry above what an earlier replay further down had already revoked", () => {
    const store = make();
    const root = store.issueTokens("c", "vault.read", "r");
    const middle = store.rotateRefreshToken(root.refreshToken, "c")!;
    const loser = store.rotateRefreshToken(middle.refreshToken, "c")!;
    store.observeRotationReplay(middle.refreshToken, "c"); // revokes `loser`, mints nothing
    const winner = store.rotateRefreshToken(root.refreshToken, "c")!; // revokes `middle`, and its note with it
    const held = store.rotateRefreshToken(winner.refreshToken, "c")!;
    t += ROTATION_GRACE_MS + 1;
    expect(store.rotateRefreshToken(loser.refreshToken, "c")).toBeNull();
    expect(store.validateAccessToken(held.accessToken)?.clientId).toBe("c");
    // Control: the retry's own spent token still ends the connection.
    expect(store.rotateRefreshToken(winner.refreshToken, "c")).toBeNull();
    expect(store.validateAccessToken(held.accessToken)).toBeNull();
  });

  it("keeps a bounded note of what was revoked, the latest first to stay", () => {
    const store = make();
    let held = store.issueTokens("c", "vault.read", "r");
    const losers: string[] = [];
    for (let i = 0; i < 20; i++) {
      losers.push(store.rotateRefreshToken(held.refreshToken, "c")!.refreshToken); // response lost
      held = store.rotateRefreshToken(held.refreshToken, "c")!; // retried
    }
    held = store.rotateRefreshToken(held.refreshToken, "c")!;
    const live = mapsOf(store).refreshTokens.get(hash(held.refreshToken)) as { revokedGenerations?: unknown[] };
    expect(live.revokedGenerations).toHaveLength(16);
    t += ROTATION_GRACE_MS + 1;
    for (const loser of losers.slice(-16)) store.rotateRefreshToken(loser, "c");
    expect(store.validateAccessToken(held.accessToken)?.clientId).toBe("c");
  });

  it("believes a lineage only from a token this store issued", () => {
    const store = make();
    const spent = store.issueTokens("c", "vault.read", "r");
    let held = store.rotateRefreshToken(spent.refreshToken, "c")!;
    t += ROTATION_GRACE_MS + 1;
    held = store.rotateRefreshToken(held.refreshToken, "c")!;
    const [family, generation, secret, proof] = spent.refreshToken.split(".");
    const other = store.issueTokens("c", "vault.read", "r").refreshToken.split(".");
    for (const forged of [
      `${family}.0.not-a-real-secret`,
      `${family}.0.${secret}`,
      `${family}.0.${secret}.`,
      `${family}.0.${other[2]}.${proof}`,
      `${family}.0.${other[2]}.${other[3]}`,
      `${family}.${generation}.${secret}.${other[3]}`,
      `${spent.refreshToken}.x`
    ]) {
      expect(store.rotateRefreshToken(forged, "c")).toBeNull();
      store.observeRotationReplay(forged, "c");
    }
    // The held token's own secret and proof do not vouch for an older generation.
    const [, , heldSecret, heldProof] = held.refreshToken.split(".");
    store.rotateRefreshToken(`${family}.0.${heldSecret}.${heldProof}`, "c");
    expect(logged).not.toHaveBeenCalled();
    expect(store.validateAccessToken(held.accessToken)?.clientId).toBe("c");
    // Control: the genuine spent token does end it.
    expect(store.rotateRefreshToken(spent.refreshToken, "c")).toBeNull();
    expect(store.validateAccessToken(held.accessToken)).toBeNull();
  });

  it("logs one line, without an id or a token", () => {
    const store = make();
    const spent = store.issueTokens("client_abc", "vault.read", "r");
    const held = store.rotateRefreshToken(spent.refreshToken, "client_abc")!;
    t += ROTATION_GRACE_MS + 1;
    store.rotateRefreshToken(spent.refreshToken, "client_abc");
    store.rotateRefreshToken(spent.refreshToken, "client_abc");
    expect(logged).toHaveBeenCalledTimes(1);
    const line = String(logged.mock.calls[0]);
    for (const token of [spent.refreshToken, held.refreshToken]) {
      const [family, , secret] = token.split(".");
      expect(line).not.toContain(family);
      expect(line).not.toContain(secret);
    }
    expect(line).not.toContain("client_abc");
  });
});

describe("one login lasts at most the grant lifetime", () => {
  it("rejects a lifetime that is not a positive safe integer", () => {
    for (const grantTtlSec of [0, -1, 1.5, NaN, Infinity]) {
      expect(() => make({ grantTtlSec })).toThrow(RangeError);
    }
  });

  it("ends a grant that is refreshed all the time, at 90 days by default", () => {
    const store = make();
    const end = t + DEFAULT_GRANT_TTL_SEC * 1000;
    let held = store.issueTokens("c", "vault.read", "r");
    while (t + 24 * HOUR < end) {
      t += 24 * HOUR;
      const next = store.rotateRefreshToken(held.refreshToken, "c");
      expect(next).not.toBeNull();
      held = next!;
    }
    // The last pair before the end is cut to it, and says so.
    t = end - HOUR / 2;
    held = store.rotateRefreshToken(held.refreshToken, "c")!;
    expect(held.expiresInSec).toBe(1800);
    expect(mapsOf(store).refreshTokens.get(hash(held.refreshToken))?.expiresAt).toBe(end);
    expect(store.validateAccessToken(held.accessToken)?.clientId).toBe("c");
    t = end;
    expect(store.validateAccessToken(held.accessToken)).toBeNull();
    expect(store.rotateRefreshToken(held.refreshToken, "c")).toBeNull();
  });

  it("applies a lifetime the operator shortened to grants already open", async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-oauth-grant-"));
    try {
      const file = { persistPath: path.join(dir, "state", "oauth.json"), persistSecret: "pw" };
      const held = make(file).issueTokens("c", "vault.read", "r");
      t += 2 * HOUR;
      const kept = make(file).rotateRefreshToken(held.refreshToken, "c")!; // control: the start survives a restart
      expect(kept).not.toBeNull();
      const shortened = make({ ...file, grantTtlSec: 3600 });
      expect(shortened.validateAccessToken(kept.accessToken)).toBeNull();
      expect(shortened.rotateRefreshToken(kept.refreshToken, "c")).toBeNull();
    } finally {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });
});

it("cuts a loaded token to a shortened lifetime that has not run out yet", async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-oauth-grant-"));
  try {
    const file = { persistPath: path.join(dir, "state", "oauth.json"), persistSecret: "pw" };
    const start = t;
    const held = make(file).issueTokens("c", "vault.read", "r");
    t = start + HOUR / 4;
    const store = make({ ...file, grantTtlSec: 1800 });
    expect(store.validateAccessToken(held.accessToken)?.clientId).toBe("c"); // control: loaded, and alive
    expect(mapsOf(store).refreshTokens.get(hash(held.refreshToken))?.expiresAt).toBe(start + HOUR / 2);
    t = start + HOUR / 2;
    expect(store.validateAccessToken(held.accessToken)).toBeNull();
    expect(store.rotateRefreshToken(held.refreshToken, "c")).toBeNull();
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe("the token cap is shared fairly between clients", () => {
  it("evicts from the client that holds the most, not the oldest entry of all", () => {
    const store = make({ maxTokens: 4 });
    const quiet = store.issueTokens("quiet", "vault.read", "r"); // the oldest entry
    let busy = store.issueTokens("busy", "vault.read", "r");
    for (let i = 0; i < 20; i++) {
      busy = store.rotateRefreshToken(busy.refreshToken, "busy")!;
    }
    expect(mapsOf(store).accessTokens.size).toBe(4); // the cap still holds
    expect(mapsOf(store).refreshTokens.size).toBe(4);
    expect(store.validateAccessToken(quiet.accessToken)?.clientId).toBe("quiet");
    expect(store.rotateRefreshToken(quiet.refreshToken, "quiet")).not.toBeNull();
    expect(store.validateAccessToken(busy.accessToken)?.clientId).toBe("busy");
  });

  it("keeps the record being rotated when its own client holds the most", () => {
    const store = make({ maxTokens: 2 });
    const other = store.issueTokens("other", "vault.read", "r");
    const root = store.issueTokens("c", "vault.read", "r");
    store.rotateRefreshToken(root.refreshToken, "c"); // response lost
    const retried = store.rotateRefreshToken(root.refreshToken, "c")!;
    expect(store.validateAccessToken(retried.accessToken)?.clientId).toBe("c");
    // Something still had to go: the one entry that was not part of the rotation.
    expect(store.rotateRefreshToken(other.refreshToken, "other")).toBeNull();
  });

  it("never evicts the refresh token it is about to return", () => {
    for (const maxTokens of [1, 2]) {
      const store = make({ maxTokens });
      if (maxTokens > 1) store.issueTokens("other", "vault.read", "r");
      const root = store.issueTokens("c", "vault.read", "r");
      // The client that holds the most now holds the rotated record and its successor only.
      const next = store.rotateRefreshToken(root.refreshToken, "c")!;
      expect(mapsOf(store).refreshTokens.size).toBe(maxTokens); // the cap still holds
      expect(store.rotateRefreshToken(next.refreshToken, "c")).not.toBeNull();
    }
  });
});
