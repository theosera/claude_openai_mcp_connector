import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import {
  compareBounded,
  hasLongCombiningRun,
  MAX_COMBINING_RUN,
  normalizeBounded,
  normalizeFilePath
} from "../src/boundedNormalize.js";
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

  it("covers every character that can join to, or move past, the one before it", () => {
    const characters: string[] = [];
    // The later parts of every canonical composition, from the data Node carries.
    const joins = new Set<string>();
    for (let code = 0; code <= 0x10ffff; code += 1) {
      if (code >= 0xd800 && code <= 0xdfff) {
        continue;
      }
      const character = String.fromCodePoint(code);
      characters.push(character);
      const parts = [...character.normalize("NFD")];
      if (parts.length > 1 && character.normalize("NFC") === character) {
        parts.slice(1).forEach((part) => joins.add(part));
      }
    }
    // Hangul, a letter that is no mark, and an ordinary mark: the set is not empty by accident.
    expect(["\u1161", "\u{16d67}", ACUTE].every((character) => joins.has(character))).toBe(true);

    const missed = characters.filter((character) => {
      const first = [...character.normalize("NFKD")][0];
      const reorders = (first + "\u0334").normalize("NFD") !== first + "\u0334";
      return (reorders || joins.has(first)) && !hasLongCombiningRun(character.repeat(MAX_COMBINING_RUN + 1));
    });
    expect(missed.map((character) => character.codePointAt(0)?.toString(16))).toEqual([]);
  });

  it("counts a run through letters that join, alone or between marks", () => {
    for (const unit of ["\u{16d67}", "\u{16d67}\u{16d67}\u1161", "\u{16d67}\u{16d67}\u3160", ACUTE + "\uffc2"]) {
      const hostile = "a" + unit.repeat(5_000) + "b";
      for (const form of ["NFC", "NFKC"] as const) {
        const bounded = normalizeBounded(hostile, form);
        expect([...bounded].length).toBeLessThanOrEqual(MAX_COMBINING_RUN + 2);
        expect(bounded.endsWith("b")).toBe(true);
      }
    }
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

    const parts = ["x", " ", "か", "\u3099", ACUTE, "\uff9e", "\u110b", "\u1161", "ㅇ", "ㅠ", "\u{16d63}", "\u{16d67}"];
    let seed = 11;
    for (let round = 0; round < 300; round += 1) {
      let text = "";
      for (let index = 0; index < 12; index += 1) {
        seed = (seed * 1103515245 + 12345) % 2147483648;
        text += parts[(seed >> 8) % parts.length].repeat((seed >> 16) % 7 === 0 ? 35 : 1);
      }
      expect({ text, folded: normalizeWithMap(text).text }).toEqual({ text, folded: normalizeForMatch(text) });
    }
  });

  it("keeps every character of text that names a file, and refuses what no name can hold", () => {
    const name = "x" + DOT_BELOW.repeat(MAX_COMBINING_RUN) + ".md";
    const longer = "x" + DOT_BELOW.repeat(MAX_COMBINING_RUN + 1) + ".md";
    expect(normalizeFilePath(name)).not.toBe(normalizeFilePath(longer));
    expect(normalizeFilePath("か\u3099/e\u0301.md")).toBe("が/é.md");
    // Marks reorder, so both spellings of one name meet.
    expect(normalizeFilePath("a" + ACUTE + DOT_BELOW)).toBe(normalizeFilePath("a" + DOT_BELOW + ACUTE));

    expect(normalizeFilePath("x" + ACUTE.repeat(255))).toBe(("x" + ACUTE.repeat(255)).normalize("NFC"));
    expect(normalizeFilePath("x" + ACUTE.repeat(256))).toBeUndefined();
    // The run is what counts, not the length of the path.
    expect(normalizeFilePath(("a" + ACUTE.repeat(40) + "/").repeat(50))).toHaveLength(50 * 41);
  });

  it("is the only way src/ normalizes text that is not a real path", () => {
    // A new `.normalize("NFC")` on note or client text reopens the slow path, and
    // nothing else here would notice. Each entry names a value something already
    // bounds: a path past the length cap, a configured root, a directory entry,
    // or a body `hasLongCombiningRun` has just cleared.
    const allowed: Record<string, number> = {
      "boundedNormalize.ts": 2,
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
