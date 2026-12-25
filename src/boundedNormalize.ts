/**
 * Unicode normalization with a bound on the one input that makes it slow.
 *
 * Normalizing works on a run of characters that may join or pass each other. It
 * puts marks into canonical order by insertion, and closes the gap each time two
 * characters join, so a run of N costs up to O(N^2), and vault text and tool
 * arguments may hold a run of any length. Measured (Node 26): 80,000 marks took
 * 4.0 s, and four times that for each doubling; ordinary text of that length
 * takes under a millisecond. `localeCompare` does the same reordering inside, so
 * a sort over such text is as slow; `compareBounded` is the way to order it.
 *
 * Use `normalizeBounded` for text that is compared or searched. NOT for a value
 * that names a file: two names may differ only in what it drops. A link or a
 * prefix compared with file paths goes through `normalizeFilePath`, and a path
 * that reaches `fs` through `pathSafety.ts`, which has its own length cap.
 */

/**
 * Marks kept after a base character, the limit Unicode's Stream-Safe Text Format
 * sets (UAX #15). No language needs that many.
 */
export const MAX_COMBINING_RUN = 30;

// Every character that normalizing may join to, or move past, the one before it.
// A run ends only at a character outside this class, so the class has to hold all
// of them: leaving one out lets it link two runs into one that is not counted.
// Marks are most of it. The rest are letters by category: the Hangul vowels and
// final consonants, the compatibility and half-width forms that NFKC turns into
// those or into marks, and two Kirat Rai vowel signs. The test derives the set
// from the Unicode data Node carries, so a newer version cannot add one unseen.
const COMBINING =
  "[\\p{M}\\u1161-\\u1175\\u11A8-\\u11C2\\u3133\\u3135\\u3136\\u313A-\\u313F\\u314F-\\u3163" +
  "\\uFF9E\\uFF9F\\uFFA3\\uFFA5\\uFFA6\\uFFAA-\\uFFAF\\uFFC2-\\uFFC7\\uFFCA-\\uFFCF\\uFFD2-\\uFFD7\\uFFDA-\\uFFDC" +
  "\\u{16D67}\\u{16D68}]";
const LONG_COMBINING_RUN = new RegExp(`(${COMBINING}{${MAX_COMBINING_RUN}})${COMBINING}+`, "gu");
const COMBINING_RUN = new RegExp(`${COMBINING}+`, "gu");
const STARTS_COMBINING = new RegExp(`^${COMBINING}`, "u");

/** Longest file name the common file systems store, so no name holds a longer run. */
const MAX_FILE_NAME_LENGTH = 255;

function boundRuns(value: string): string {
  return value.replace(LONG_COMBINING_RUN, "$1");
}

/** `value.normalize(form)`, keeping at most MAX_COMBINING_RUN marks in a row. */
export function normalizeBounded(value: string, form: "NFC" | "NFKC"): string {
  return boundRuns(value).normalize(form);
}

/**
 * NFC for text compared with file paths, with every character kept, so two
 * different names never become one. `undefined` when the text holds a run longer
 * than a file name can be: it names no file, and normalizing it is the slow case.
 */
export function normalizeFilePath(value: string): string | undefined {
  for (const [run] of value.matchAll(COMBINING_RUN)) {
    if (run.length > MAX_FILE_NAME_LENGTH) {
      return undefined;
    }
  }
  return value.normalize("NFC");
}

/** `a.localeCompare(b)` for note and client text, seeing at most MAX_COMBINING_RUN marks in a row. */
export function compareBounded(a: string, b: string): number {
  return boundRuns(a).localeCompare(boundRuns(b));
}

/** True when normalizing may join the start of `value` to the text before it. */
export function continuesRun(value: string): boolean {
  return STARTS_COMBINING.test(value);
}

/** True when `normalizeBounded` would drop marks, so its result is not the whole text. */
export function hasLongCombiningRun(value: string): boolean {
  return value.search(LONG_COMBINING_RUN) !== -1;
}
