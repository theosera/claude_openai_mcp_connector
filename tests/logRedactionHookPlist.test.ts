import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { MASK } from "../packages/log-redaction/src/core.mjs";
import { execFileSyncBounded } from "./tools/syncChild.js";

// A plist <key> whose text holds a label word names the next element's text as
// a value to hide. The shared engine's tests pin this rule; these run the same
// shape through the mask() that each hook copy ships, so the two copies are held
// to it too. Every value below is a synthetic placeholder.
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
    name: "the element right after a labelled key",
    input: "<key>token</key><string>FKRX0001</string> KEEPRX01",
    hidden: "FKRX0001",
    shown: `</key><string>${MASK}</string> KEEPRX01`
  },
  {
    name: "a blank between the key and the element",
    input: "<key>password</key> <string>FKRX0002</string> KEEPRX02",
    hidden: "FKRX0002",
    shown: `</key> <string>${MASK}</string> KEEPRX02`
  },
  {
    name: "a label inside a longer mixed-case key name",
    input: "<key>GitHubAccessToken</key><string>FKRX0003</string> KEEPRX03",
    hidden: "FKRX0003",
    shown: `</key><string>${MASK}</string> KEEPRX03`
  },
  {
    name: "the element on the line after the key",
    input: "<key>secret</key>\n<string>FKRX0004</string> KEEPRX04",
    hidden: "FKRX0004",
    shown: `</key>\n<string>${MASK}</string> KEEPRX04`
  }
] as const;

const kept = [
  {
    name: "the element after a key without a label",
    input: "<key>CFBundleName</key><string>KEEPRX05</string>"
  },
  {
    name: "a second element after a labelled key's value",
    input: "<key>token</key><string>FKRX0006</string><string>KEEPRX06</string>"
  }
] as const;

describe.each(hooks)("%s hook mask() and plist keys", (_label, path) => {
  it.each(masked)("hides $name", ({ input, hidden, shown }) => {
    const out = runMask(path, input);
    expect(out).not.toContain(hidden);
    expect(out).toContain(shown);
  });

  it.each(kept)("keeps $name", ({ input }) => {
    const out = runMask(path, input);
    const keep = input.match(/KEEPRX\d\d/)?.[0];
    expect(keep).toBeDefined();
    expect(out).toContain(`${keep}</string>`);
  });
});
