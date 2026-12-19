import { readFileSync } from "node:fs";
import { join } from "node:path";

import { execFileSyncBounded } from "./syncChild.js";

/**
 * The F2 input built by the archive hook's real non-Bash renderer (its jq
 * program, run on a synthetic transcript). Shared by the Findings hook tests
 * and the shipped-mask tests. Moved from tests/logRedactionHookFindings.test.ts;
 * its checks now throw instead of calling expect().
 */

const ARCHIVE = ".claude/skills/session-archive/archive-session.sh";

export type F2RendererCase = {
  id: string;
  family: string;
  input: string;
  secrets: string[];
  preserve: string[];
};

export function nonBashInput(root: string): F2RendererCase {
  const script = readFileSync(join(root, ARCHIVE), "utf8").split("\n");
  const part = (anchor: string) => {
    const start = script.indexOf(anchor);
    const end = script.findIndex((line, i) => i > start && line === "'");
    if (start < 0 || end <= start) throw new Error(`renderer part not found: ${anchor}`);
    return script.slice(start + 1, end).join("\n");
  };
  const program = part("fence_jq='") + "\n" + part('body_jq="$fence_jq"\'');
  const command =
    "echo KEEP_ROUTE\ncurl -u user:FSCAN_ROUTE_CURL9 https://example.invalid/\nmysql -pFSCAN_ROUTE_MYSQL9 db\nredis-cli -a FSCAN_ROUTE_REDIS9 ping KEEP_ROUTE_END";
  const transcript = [
    { type: "assistant", message: { content: [{ type: "tool_use", name: "SyntheticTool", input: { command } }] } }
  ];
  const input = execFileSyncBounded("jq", ["-r", program], {
    input: JSON.stringify(transcript),
    encoding: "utf8",
    timeout: 4000,
    maxBuffer: 64 * 1024
  });
  if (!input.includes("\\ncurl")) throw new Error("renderer output lost the escaped newline before curl");
  return {
    id: "F2-actual-non-Bash-renderer",
    family: "F2-renderer",
    input,
    secrets: ["FSCAN_ROUTE_CURL9", "FSCAN_ROUTE_MYSQL9", "FSCAN_ROUTE_REDIS9"],
    preserve: ["SyntheticTool", "KEEP_ROUTE", "KEEP_ROUTE_END"]
  };
}
