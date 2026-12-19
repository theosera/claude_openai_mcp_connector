import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { nonBashInput } from "./tools/f2Renderer.js";
import { withoutMainLayers } from "./tools/mainLayers.js";
import { broken, readable } from "./tools/redactionJudge.js";
import { AX7_SHAPE_CASES, type Case, LEGACY_RESIDUE_CASES, REGRESSION_CASES } from "./tools/s1Cases.js";
import { execFileSyncBounded } from "./tools/syncChild.js";

// The S1 hook tests check what S1 does once main's three legacy sed layers are
// taken out (tests/tools/mainLayers.ts). This file scores the mask() the hooks
// actually ship, layers kept, on the same inputs: every corpus row, the S1
// regression shapes, the A-X7 shapes, the legacy residue shapes and the input
// the archive's own renderer builds for F2. Secrets and public words are scored
// separately.
//
// Rows the shipped mask() is known to leave readable are not named here. The
// checks are: no secret the shipped mask() leaves readable may be one that
// main's pre-S1 mask hides (no new leak), and the number of rows that leak or
// lose public words may not grow past what was measured when this was written.

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const COPIES = [".claude/skills/ops-logging/capture-command.sh", ".claude/skills/session-archive/archive-session.sh"];
function extracted(file: string): string {
  const lines = readFileSync(join(ROOT, file), "utf8").split("\n");
  const start = lines.indexOf("mask() {");
  const end = lines.findIndex((line, i) => i > start && line === "}");
  if (start < 0 || end < 0) throw new Error(`mask extraction failed: ${file}`);
  return lines.slice(start, end + 1).join("\n");
}
function run(source: string, input: string): string {
  return execFileSyncBounded("bash", ["-c", `set -o pipefail\n${source}\nmask`], {
    input,
    encoding: "utf8",
    timeout: 10_000,
    maxBuffer: 4 * 1024 * 1024
  });
}

const corpus = readFileSync(join(ROOT, "tests/fixtures/redaction-corpus/corpus.jsonl"), "utf8")
  .trim()
  .split("\n")
  .map((line) => JSON.parse(line) as Case);
const mainMask = readFileSync(join(ROOT, "tests/fixtures/log-redaction-s1-base-mask.sh"), "utf8");

type Score = { id: string; leaked: string[]; lost: string[] };
function score(source: string, cases: readonly Case[]): Score[] {
  return cases.map(({ id, input, secrets, preserve }) => {
    const output = run(source, input);
    return { id, leaked: readable(output, secrets), lost: broken(input, output, preserve) };
  });
}
const count = (scores: Score[], key: "leaked" | "lost") => scores.filter((s) => s[key].length > 0).length;

// Upper bounds measured on both copies at integration 33575682 (2026-12-08); the
// corpus and residue leak bounds were lowered to 0 as measured on the branch head
// dd16ee6 (base 94c43a50).
// Lower is fine; higher fails, and so does any new leak below.
const BOUNDS = {
  corpus: { leaking: 0, losing: 21 },
  regression: { leaking: 0, losing: 2 },
  ax7: { leaking: 0, losing: 0 },
  residue: { leaking: 0, losing: 0 },
  renderer: { leaking: 0, losing: 0 }
} as const;

const mainScores = score(mainMask, corpus);

describe.each(COPIES)("shipped mask() of %s", (file) => {
  const shipped = extracted(file);
  const layerless = withoutMainLayers(shipped);

  it("leaves no corpus secret readable that main's pre-S1 mask hides", { timeout: 180_000 }, () => {
    const scores = score(shipped, corpus);
    const newLeaks = scores.filter((s, row) => s.leaked.some((word) => !mainScores[row]!.leaked.includes(word)));
    expect(newLeaks.length, "corpus rows with a new readable secret").toBe(0);
    expect(count(scores, "leaked")).toBeLessThanOrEqual(BOUNDS.corpus.leaking);
    expect(count(scores, "lost")).toBeLessThanOrEqual(BOUNDS.corpus.losing);
  });

  it("loses public corpus words only where main's pre-S1 mask or main's kept layers do", { timeout: 180_000 }, () => {
    const scores = score(shipped, corpus);
    const layerlessScores = score(layerless, corpus);
    // A lost word is explained when main's pre-S1 mask loses it too, or when S1
    // alone keeps it (main's kept layers took it). J-A2 and J-A3 are the two
    // public-word allowances the S1 corpus floor test already grants S1.
    const unexplained = scores.filter(
      (s, row) =>
        !["J-A2", "J-A3"].includes(s.id) &&
        s.lost.some((word) => !mainScores[row]!.lost.includes(word) && layerlessScores[row]!.lost.includes(word))
    );
    expect(unexplained.length, "corpus rows losing a public word that neither main nor the layers explain").toBe(0);
  });

  it("hides every S1 regression and A-X7 secret, within the public-word bounds", () => {
    const regression = score(shipped, REGRESSION_CASES);
    const ax7 = score(shipped, AX7_SHAPE_CASES);
    expect(count(regression, "leaked")).toBe(BOUNDS.regression.leaking);
    expect(count(ax7, "leaked")).toBe(BOUNDS.ax7.leaking);
    expect(count(regression, "lost")).toBeLessThanOrEqual(BOUNDS.regression.losing);
    expect(count(ax7, "lost")).toBeLessThanOrEqual(BOUNDS.ax7.losing);
  });

  it("keeps the public words of the legacy residue shapes and does not leak more of them", () => {
    const residue = score(shipped, LEGACY_RESIDUE_CASES);
    expect(count(residue, "leaked")).toBeLessThanOrEqual(BOUNDS.residue.leaking);
    expect(count(residue, "lost")).toBe(BOUNDS.residue.losing);
  });

  it("hides the F2 secrets of the archive renderer's own output", () => {
    const renderer = score(shipped, [nonBashInput(ROOT)]);
    expect(count(renderer, "leaked")).toBe(BOUNDS.renderer.leaking);
    expect(count(renderer, "lost")).toBe(BOUNDS.renderer.losing);
  });
});

// Detection power: dropping one S1 guard from the shipped mask() must surface as
// a new readable secret in the inputs above, so the checks are not vacuous.
it("reports a new leak when an S1 guard is removed from the shipped mask()", { timeout: 180_000 }, () => {
  const guard =
    '          if (original_bytes[last + 1] == "(" && s1_parens[last + 1]) s1_range(last + 2, s1_parens[last + 1] - 1)';
  const shipped = extracted(COPIES[0]!);
  expect(shipped.split(guard), "guard present once").toHaveLength(2);
  const mutant = shipped.replace(guard, "");
  const inputs = [...corpus, ...REGRESSION_CASES, ...AX7_SHAPE_CASES];
  const before = score(shipped, inputs);
  const after = score(mutant, inputs);
  const newlyReadable = after.filter((s, i) => s.leaked.length > before[i]!.leaked.length).length;
  expect(newlyReadable).toBeGreaterThan(0);
});
