/**
 * main's legacy sed layers inside the shipped mask(), and a way to take them out.
 *
 * main's r3 mask() (#371) kept three of its older sed layers after the S1
 * original-input collector, so the hooks mask at least what main masked before:
 *   - the -u/--user NAME:VALUE rule,
 *   - the mysql and redis-cli loops (nine lines from `:m`),
 *   - the two quoted passwd/passphrase rules.
 * tests/sessionArchive.test.ts already takes these out one at a time to watch a
 * single layer. The S1 hook tests below check what S1 alone does, so they take
 * all three out at once with withoutMainLayers(). Each target must be found
 * exactly as often as main ships it; otherwise this throws, so a test cannot
 * pass on a mask() the removal never touched.
 */

const USER_RULE_MARK = "(-u|--user)(=|[[:space:]]+)";
const CLIENT_LOOPS_FIRST = "    -e ':m' \\";
const CLIENT_LOOPS_LENGTH = 9;
const QUOTED_PASSWD_LABEL = String.raw`(passwd|passphrase)['\"]?[=:[:space:]]+`;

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
  const loops = lines.slice(at, at + CLIENT_LOOPS_LENGTH);

  const passwd = lines.filter((line) => line.trim().startsWith("-e") && line.includes(QUOTED_PASSWD_LABEL));
  if (passwd.length !== 2)
    throw new Error(`expected main's two quoted passwd/passphrase rules in mask(), found ${passwd.length}`);

  return dropLines(source, [...user, ...loops, ...passwd], "main's legacy layers");
}

const MASK = "***MASKED***";

/**
 * True when `full` is `layerless` with some spans replaced by the mask: main's
 * layers may hide more, but they must not change, reorder or drop public text
 * outside the spans they mask.
 */
export function masksOnlyMore(full: string, layerless: string): boolean {
  const parts = full.split(MASK).map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  return new RegExp(`^${parts.join("[\\s\\S]*?")}$`).test(layerless);
}
