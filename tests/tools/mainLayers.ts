/**
 * main's legacy sed layers inside the shipped mask(), and a way to take them out.
 *
 * main's r3 mask() (#371) kept three of its older sed layers after the S1
 * original-input collector, so the hooks mask at least what main masked before:
 *   - the -u/--user NAME:VALUE rule,
 *   - the mysql and redis-cli loops (nine lines from `:m`, each checked for its role),
 *   - the two quoted passwd/passphrase rules.
 * tests/sessionArchive.test.ts already takes these out one at a time to watch a
 * single layer. The S1 hook tests below check what S1 alone does, so they take
 * all three out at once with withoutMainLayers(). Each target must be found
 * exactly as often as main ships it; otherwise this throws, so a test cannot
 * pass on a mask() the removal never touched.
 */

const USER_RULE_MARK = "(-u|--user)(=|[[:space:]]+)";
const CLIENT_LOOPS_FIRST = "    -e ':m' \\";
const MYSQL_RULE_MARK = "(mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)";
const REDIS_RULE_MARK = "redis-cli([[:space:]]+";
const QUOTED_PASSWD_LABEL = String.raw`(passwd|passphrase)['\"]?[=:[:space:]]+`;

/**
 * The mysql/redis-cli block, one role per line, in the order main ships it.
 * Each line of the block must play its role, so a line added, dropped,
 * repeated or moved inside the block makes the removal throw instead of
 * silently cutting nine lines that are no longer the loops.
 */
const isSedRule = (line: string) => line.trim().startsWith("-e ") && line.endsWith(" \\");
const CLIENT_LOOP_ROLES: readonly { role: string; plays: (line: string) => boolean }[] = [
  { role: "mysql loop label", plays: (line) => line === CLIENT_LOOPS_FIRST },
  { role: "mysql rule", plays: (line) => isSedRule(line) && line.includes(MYSQL_RULE_MARK) },
  { role: "mysql rule", plays: (line) => isSedRule(line) && line.includes(MYSQL_RULE_MARK) },
  { role: "mysql loop jump", plays: (line) => line === "    -e 'tm' \\" },
  { role: "redis-cli loop label", plays: (line) => line === "    -e ':r' \\" },
  { role: "redis-cli rule", plays: (line) => isSedRule(line) && line.includes(REDIS_RULE_MARK) },
  { role: "redis-cli rule", plays: (line) => isSedRule(line) && line.includes(REDIS_RULE_MARK) },
  { role: "redis-cli loop jump", plays: (line) => line === "    -e 'tr' \\" },
  {
    role: "loop marker cleanup",
    plays: (line) => isSedRule(line) && line.includes("MASKEDP") && !line.includes(MYSQL_RULE_MARK)
  }
];

function dropLines(source: string, drop: readonly string[], what: string): string {
  let out = source;
  for (const line of drop) {
    const needle = `${line}\n`;
    if (out.split(needle).length !== 2) throw new Error(`${what}: expected one copy of a line to remove`);
    out = out.replace(needle, "");
  }
  return out;
}

export function withoutMainLayers(source: string): string {
  const lines = source.split("\n");

  const user = lines.filter((line) => line.includes(USER_RULE_MARK));
  if (user.length !== 1) throw new Error(`expected one -u/--user rule line in mask(), found ${user.length}`);

  const at = lines.indexOf(CLIENT_LOOPS_FIRST);
  if (at === -1 || lines.indexOf(CLIENT_LOOPS_FIRST, at + 1) !== -1) {
    throw new Error("expected one mysql/redis-cli loop block in mask()");
  }
  const loops = lines.slice(at, at + CLIENT_LOOP_ROLES.length);
  CLIENT_LOOP_ROLES.forEach(({ role, plays }, offset) => {
    if (loops[offset] === undefined || !plays(loops[offset]!)) {
      throw new Error(`mysql/redis-cli loop block: line ${offset + 1} is not the ${role}`);
    }
  });

  const passwd = lines.filter((line) => line.trim().startsWith("-e") && line.includes(QUOTED_PASSWD_LABEL));
  if (passwd.length !== 2)
    throw new Error(`expected main's two quoted passwd/passphrase rules in mask(), found ${passwd.length}`);

  const out = dropLines(source, [...user, ...loops, ...passwd], "main's legacy layers");
  // Nothing of the three layers may survive the removal (a rule moved outside
  // the block, or a second copy, would otherwise keep masking).
  for (const [what, mark] of [
    ["-u/--user rule", USER_RULE_MARK],
    ["mysql rule", MYSQL_RULE_MARK],
    ["redis-cli rule", REDIS_RULE_MARK],
    ["quoted passwd/passphrase rule", QUOTED_PASSWD_LABEL]
  ] as const) {
    if (out.split("\n").some((line) => isSedRule(line) && line.includes(mark))) {
      throw new Error(`main's legacy layers: a ${what} is still in mask() after the removal`);
    }
  }
  return out;
}

const MASK = "***MASKED***";

/**
 * True when `full` is `layerless` with some spans replaced by the mask: main's
 * layers may hide more, but they must not change, reorder or drop public text
 * outside the spans they mask.
 *
 * Each mask in `full` must stand for a non-empty span of `layerless`, and no
 * span may start or end inside a mask `layerless` already has (so a mask
 * cannot be "explained" by the letters of another mask).
 *
 * Limits, kept on purpose and covered elsewhere: this only checks that the
 * text `full` keeps is laid out the way `layerless` has it. It cannot tell
 * which of two equal words was kept, and a `full` that masks everything passes.
 * Whether the shipped mask() keeps the public words and hides the secrets is
 * scored directly on its own output (readable/broken), not through this check.
 */
export function masksOnlyMore(full: string, layerless: string): boolean {
  const parts = full.split(MASK);
  if (parts.length === 1) return full === layerless;
  const markers: [number, number][] = [];
  for (let at = layerless.indexOf(MASK); at !== -1; at = layerless.indexOf(MASK, at + 1)) {
    markers.push([at, at + MASK.length]);
  }
  const inside = (point: number) => markers.some(([start, end]) => start < point && point < end);

  // Every alignment is tried, not only the first one a lazy match would pick:
  // with adjacent masks the first alignment can end a span inside a mask while
  // another alignment meets every condition. A failed (mask, start) is not
  // tried twice, so this stays polynomial in the length of `layerless`.
  const failed = new Set<string>();
  const fits = (mask: number, start: number): boolean => {
    if (mask === parts.length) return start === layerless.length;
    const key = `${mask}:${start}`;
    if (failed.has(key) || inside(start)) return false;
    const kept = parts[mask]!;
    for (let end = start + 1; end <= layerless.length; end++) {
      end = layerless.indexOf(kept, end);
      if (end === -1) break;
      if (!inside(end) && fits(mask + 1, end + kept.length)) return true;
    }
    failed.add(key);
    return false;
  };
  return layerless.startsWith(parts[0]!) && fits(1, parts[0]!.length);
}
