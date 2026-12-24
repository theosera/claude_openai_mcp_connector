import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { compareBounded, hasLongCombiningRun, MAX_COMBINING_RUN, normalizeBounded } from "../src/boundedNormalize.js";
import { normalizeForMatch, normalizeWithMap } from "../src/searchText.js";

const ACUTE = "\u0301"; // class 230
const DOT_BELOW = "\u0323"; // class 220, so it sorts before ACUTE

describe("normalizeBounded", () => {
  it("keeps a bounded number of marks from a run in the slow order", () => {
    const hostile = "a" + ACUTE.repeat(5_000) + DOT_BELOW.repeat(5_000) + "b";
    expect(normalizeBounded(hostile, "NFC").length).toBeLessThanOrEqual(MAX_COMBINING_RUN + 2);
    expect(normalizeForMatch(hostile).length).toBeLessThanOrEqual(MAX_COMBINING_RUN + 2);
    expect(normalizeForMatch(hostile).endsWith("b")).toBe(true);
    expect(hasLongCombiningRun(hostile)).toBe(true);
  });

  it("counts characters that only become marks under NFKC", () => {
    // Alternating them with real marks would otherwise restart the count each time.
    const hostile = "a" + ("\uff9e" + ACUTE).repeat(5_000);
    expect(normalizeBounded(hostile, "NFKC").length).toBeLessThanOrEqual(MAX_COMBINING_RUN + 1);
  });

  it("covers every character whose compatibility form starts with a reordering mark", () => {
    const missed: string[] = [];
    for (let code = 0; code <= 0x10ffff; code += 1) {
      if (code >= 0xd800 && code <= 0xdfff) {
        continue;
      }
      const character = String.fromCodePoint(code);
      const first = [...character.normalize("NFKD")][0];
      // Marks of class 0 never move, so a run of them costs nothing.
      const reorders = (first + "\u0334").normalize("NFD") !== first + "\u0334" || /[\u3099\u309a]/u.test(first);
      if (reorders && !hasLongCombiningRun(character.repeat(MAX_COMBINING_RUN + 1))) {
        missed.push(code.toString(16));
      }
    }
    expect(missed).toEqual([]);
  });

  it("changes nothing in text whose runs are within the limit", () => {
    const samples = [
      "",
      "plain ASCII",
      "か\u3099き\u3099 ｶﾞ ＭＣＰ",
      "e\u0301\u0323 / \u1100\u1161\u11a8",
      "a" + DOT_BELOW.repeat(MAX_COMBINING_RUN),
      "👩‍👩‍👧 ❤️"
    ];
    for (const sample of samples) {
      expect(normalizeBounded(sample, "NFC")).toBe(sample.normalize("NFC"));
      expect(normalizeBounded(sample, "NFKC")).toBe(sample.normalize("NFKC"));
      expect(hasLongCombiningRun(sample)).toBe(false);
    }
  });

  it("folds a snippet the same way scoring does when a run is cut", () => {
    const body = "x" + ACUTE.repeat(40) + "\uff9e" + DOT_BELOW.repeat(40) + " needle";
    expect(normalizeWithMap(body).text).toBe(normalizeForMatch(body));
  });

  it("is the only way src/ normalizes text that is not a real path", () => {
    // A new `.normalize("NFC")` on note or client text reopens the slow path, and
    // nothing else here would notice. Each entry names a value something already
    // bounds: a path past the length cap, a configured root, a directory entry,
    // or a body `hasLongCombiningRun` has just cleared.
    const allowed: Record<string, number> = {
      "boundedNormalize.ts": 1,
      "config.ts": 2,
      "contextEngine.ts": 1,
      "knowledgeStore.ts": 1,
      "patchState.ts": 2,
      "pathSafety.ts": 3
    };
    const src = fileURLToPath(new URL("../src/", import.meta.url));
    const found: Record<string, number> = {};
    for (const name of readdirSync(src, { recursive: true, encoding: "utf8" })) {
      if (!name.endsWith(".ts")) {
        continue;
      }
      const code = readFileSync(join(src, name), "utf8").replace(/^\s*(?:\*|\/\/|\/\*).*$/gm, "");
      const calls = code.match(/\.normalize\((?:"NFK?[CD]"|form)?\)/g)?.length ?? 0;
      if (calls > 0) {
        found[name] = calls;
      }
    }
    expect(found).toEqual(allowed);
  });

  it("is the only way src/ orders text that is not a path or a timestamp", () => {
    // `localeCompare` reorders marks inside, so sorting raw note text is as slow
    // as normalizing it.
    const bounded = new Set(["relativePath", "key", "path", "modifiedAt"]);
    const src = fileURLToPath(new URL("../src/", import.meta.url));
    const direct: string[] = [];
    for (const name of readdirSync(src, { recursive: true, encoding: "utf8" })) {
      if (!name.endsWith(".ts") || name === "boundedNormalize.ts") {
        continue;
      }
      const code = readFileSync(join(src, name), "utf8").replace(/^\s*(?:\*|\/\/|\/\*).*$/gm, "");
      for (const match of code.matchAll(/(\w+|\W)\.localeCompare\(/g)) {
        if (!bounded.has(match[1])) {
          direct.push(`${name}: ${match[0]}`);
        }
      }
    }
    expect(direct).toEqual([]);
  });

  it("orders ordinary text as localeCompare does, and ignores marks past the limit", () => {
    const pairs = [
      ["a", "b"],
      ["é", "e"],
      ["B", "a"],
      ["が", "か"],
      ["", "x"],
      ["n10", "n9"]
    ];
    for (const [a, b] of pairs) {
      expect(Math.sign(compareBounded(a, b))).toBe(Math.sign(a.localeCompare(b)));
    }
    const run = "a" + ACUTE.repeat(MAX_COMBINING_RUN);
    expect(compareBounded(run + DOT_BELOW, run + ACUTE.repeat(9))).toBe(0);
  });
});
