import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { MASK } from "../packages/log-redaction/src/core.mjs";
import { execFileSyncBounded } from "./tools/syncChild.js";

// Header cases run through the mask() that each hook copy ships, so the two
// copies are held to the same result. Every value below is a synthetic
// placeholder.
const hooks = [
  ["capture", ".claude/skills/ops-logging/capture-command.sh"],
  ["archive", ".claude/skills/session-archive/archive-session.sh"]
] as const;

function maskFunction(path: string): string {
  const lines = readFileSync(path, "utf8").split("\n");
  const start = lines.indexOf("mask() {");
  const end = lines.findIndex((line, index) => index > start && line === "}");
  if (start === -1 || end === -1) throw new Error(`mask() extraction failed: ${path}`);
  return lines.slice(start, end + 1).join("\n");
}

function runMask(path: string, input: string): string {
  return execFileSyncBounded("bash", ["-c", `${maskFunction(path)}\nmask`], {
    input: `${input}\n`,
    encoding: "utf8"
  });
}

const masked = [
  {
    name: "the header case 1",
    input: '{"Authorization":"Bearer",PLACEHOLDER-VALUE-0001:x}',
    hidden: "PLACEHOLDER-VALUE-0001",
    shown: `",${MASK}:x}`
  },
  {
    name: "the header case 2",
    input: '{"Authorization":"Bearer",PLACEHOLDER-VALUE-0002=x}',
    hidden: "PLACEHOLDER-VALUE-0002",
    shown: `",${MASK}=x}`
  },
  {
    name: "the header case 3",
    input: '{"Authorization":"Bearer","PLACEHOLDER-VALUE-0003"}',
    hidden: "PLACEHOLDER-VALUE-0003",
    shown: `","${MASK}"}`
  },
  {
    name: "the header case 4",
    input: '{"Authorization":"Bearer"}PLACEHOLDER-VALUE-0004=x',
    hidden: "PLACEHOLDER-VALUE-0004",
    shown: `"}${MASK}=x`
  }
] as const;

const kept = [
  {
    name: "the kept header case 1",
    input: '{"Authorization": "Bearer", "KEEPRX0005": 30}',
    keep: '"KEEPRX0005": 30}'
  },
  {
    name: "the kept header case 2",
    input: '{"Authorization": "Bearer"} KEEPRX0006',
    keep: "} KEEPRX0006"
  }
] as const;

describe.each(hooks)("%s hook mask() header cases", (_label, path) => {
  it.each(masked)("hides $name", ({ input, hidden, shown }) => {
    const out = runMask(path, input);
    expect(out).not.toContain(hidden);
    expect(out).toContain(shown);
  });

  it.each(kept)("keeps $name", ({ input, keep }) => {
    expect(runMask(path, input)).toContain(keep);
  });
});
