import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { masksOnlyMore, withoutMainLayers } from "./tools/mainLayers.js";

// The checks the S1 hook tests lean on (tests/tools/mainLayers.ts), tested on
// their own: what the layer removal accepts and refuses, and where the
// "main's layers only mask more" comparison stops being able to tell.

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const COPIES = [".claude/skills/ops-logging/capture-command.sh", ".claude/skills/session-archive/archive-session.sh"];
function extracted(file: string): string {
  const lines = readFileSync(join(ROOT, file), "utf8").split("\n");
  const start = lines.indexOf("mask() {");
  const end = lines.findIndex((line, i) => i > start && line === "}");
  if (start < 0 || end < 0) throw new Error(`mask extraction failed: ${file}`);
  return lines.slice(start, end + 1).join("\n");
}

const LOOP_START = "    -e ':m' \\";
const MYSQL_JUMP = "    -e 'tm' \\";
const REDIS_JUMP = "    -e 'tr' \\";

function lineAfter(source: string, marker: string, offset: number): string {
  const lines = source.split("\n");
  const at = lines.indexOf(marker);
  expect(at, `marker present: ${marker}`).toBeGreaterThan(-1);
  return lines[at + offset]!;
}
function withLines(source: string, edit: (lines: string[]) => void): string {
  const lines = source.split("\n");
  edit(lines);
  return lines.join("\n");
}

describe.each(COPIES)("withoutMainLayers on %s", (file) => {
  const source = extracted(file);

  it("removes exactly the twelve lines of main's three layers", () => {
    const before = source.split("\n");
    const after = withoutMainLayers(source).split("\n");
    expect(before.length - after.length).toBe(12);
    const removed = before.filter((line) => !after.includes(line));
    expect(removed).toHaveLength(12);
    expect(removed).toContain(LOOP_START);
    expect(removed).toContain(MYSQL_JUMP);
    expect(removed).toContain(REDIS_JUMP);
  });

  it("refuses a line added inside the mysql/redis-cli block", () => {
    const mutant = withLines(source, (lines) => lines.splice(lines.indexOf(LOOP_START) + 1, 0, "    -e 's/x/y/' \\"));
    expect(() => withoutMainLayers(mutant)).toThrow("line 2 is not the mysql rule");
  });

  it("refuses the block with one of its lines dropped", () => {
    const mutant = withLines(source, (lines) => lines.splice(lines.indexOf(MYSQL_JUMP), 1));
    expect(() => withoutMainLayers(mutant)).toThrow("line 4 is not the mysql loop jump");
  });

  it("refuses the block with a rule repeated", () => {
    const redisRule = lineAfter(source, REDIS_JUMP, -1);
    const mutant = withLines(source, (lines) => lines.splice(lines.indexOf(REDIS_JUMP), 0, redisRule));
    expect(() => withoutMainLayers(mutant)).toThrow();
  });

  it("refuses the block with its last line moved out", () => {
    const cleanup = lineAfter(source, REDIS_JUMP, 1);
    const mutant = withLines(source, (lines) => {
      lines.splice(lines.indexOf(cleanup), 1);
      lines.splice(lines.indexOf(LOOP_START), 0, cleanup);
    });
    expect(() => withoutMainLayers(mutant)).toThrow("line 9 is not the loop marker cleanup");
  });

  it("refuses a second copy of a layer rule outside the block", () => {
    // A near copy (a different repeat bound) so the removal itself still finds
    // one copy of each block line, and only the leftover check can refuse it.
    const mysqlRule = lineAfter(source, LOOP_START, 1);
    expect(mysqlRule.split("{0,12}")).toHaveLength(2);
    const nearCopy = mysqlRule.replace("{0,12}", "{0,13}");
    const mutant = withLines(source, (lines) => lines.splice(lines.indexOf(LOOP_START), 0, nearCopy));
    expect(() => withoutMainLayers(mutant)).toThrow("a mysql rule is still in mask() after the removal");
  });
});

describe("masksOnlyMore", () => {
  const M = "***MASKED***";

  it("accepts a layer that masks a further span and keeps the rest in place", () => {
    expect(masksOnlyMore(`u=bob:${M} KEEP`, "u=bob:pw KEEP")).toBe(true);
    expect(masksOnlyMore(`pw=${M} KEEP`, `pw=${M} KEEP`)).toBe(true);
    expect(masksOnlyMore(`pw=${M} KEEP`, `pw=x${M} KEEP`)).toBe(true);
  });

  it("refuses reordered public text", () => {
    expect(masksOnlyMore(`B ${M} A`, `A ${M} B`)).toBe(false);
  });

  it("refuses a mask that stands for nothing", () => {
    expect(masksOnlyMore(`A${M}B`, "AB")).toBe(false);
  });

  it("refuses a mask explained by the letters of another mask", () => {
    expect(masksOnlyMore(`${M}MASKED${M}`, `A${M}Z`)).toBe(false);
  });

  it("accepts adjacent masks when some alignment meets every condition", () => {
    expect(masksOnlyMore(`${M}${M}`, `${M}${M}`)).toBe(true);
    expect(masksOnlyMore(`a ${M}${M} b`, `a x${M}y b`)).toBe(true);
    expect(masksOnlyMore(`a ${M}${M} b`, "a x b")).toBe(false);
  });

  it("refuses a span that starts inside a mask, and one that ends inside a mask, each on its own", () => {
    // The kept text before the mask ends inside an existing mask: only the start check refuses it.
    expect(masksOnlyMore(`A***MA${M}Z`, `A${M}Z`)).toBe(false);
    // The mask's span ends inside an existing mask: only the end check refuses it.
    expect(masksOnlyMore(`A${M}ED***Z`, `A${M}Z`)).toBe(false);
  });

  // Limits of this check, pinned so a change to them is seen. The shipped
  // mask()'s own output is scored directly (readable/broken) for these.
  it("cannot see a full mask, nor which of two equal words was kept", () => {
    expect(masksOnlyMore(M, `KEEP ${M} END`)).toBe(true);
    expect(masksOnlyMore(`${M} X`, "X a X")).toBe(true);
  });
});
