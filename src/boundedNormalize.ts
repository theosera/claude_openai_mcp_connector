/**
 * Unicode normalization with a bound on the one input that makes it slow.
 *
 * Normalizing puts combining marks into canonical order by insertion, so a run
 * of N marks written in the wrong order costs O(N^2), and vault text and tool
 * arguments may hold a run of any length. Measured (Node 26): 80,000 marks took
 * 4.0 s, and four times that for each doubling; ordinary text of that length
 * takes under a millisecond. `localeCompare` does the same reordering inside, so
 * a sort over such text is as slow; `compareBounded` is the way to order it.
 *
 * Use this for text that is compared or searched. NOT for a value that names a
 * file: `pathSafety.ts` has its own length cap and must keep identity exactly.
 */

/**
 * Marks kept after a base character, the limit Unicode's Stream-Safe Text Format
 * sets (UAX #15). No language needs that many.
 */
export const MAX_COMBINING_RUN = 30;

// U+FF9E and U+FF9F are letters by category, but NFKC turns them into combining
// marks, so they extend a run like any other.
const COMBINING = "[\\p{M}\\uFF9E\\uFF9F]";
const LONG_COMBINING_RUN = new RegExp(`(${COMBINING}{${MAX_COMBINING_RUN}})${COMBINING}+`, "gu");

function boundRuns(value: string): string {
  return value.replace(LONG_COMBINING_RUN, "$1");
}

/** `value.normalize(form)`, keeping at most MAX_COMBINING_RUN marks in a row. */
export function normalizeBounded(value: string, form: "NFC" | "NFKC"): string {
  return boundRuns(value).normalize(form);
}

/** `a.localeCompare(b)` for note and client text, seeing at most MAX_COMBINING_RUN marks in a row. */
export function compareBounded(a: string, b: string): number {
  return boundRuns(a).localeCompare(boundRuns(b));
}

/** True when `normalizeBounded` would drop marks, so its result is not the whole text. */
export function hasLongCombiningRun(value: string): boolean {
  return value.search(LONG_COMBINING_RUN) !== -1;
}
