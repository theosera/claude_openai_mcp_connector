/**
 * Heading-level splitting for the context packer (D-3, stage 4).
 *
 * A megabyte-scale session archive and a two-paragraph note are both "one
 * document" to the store, and packing at document granularity means the archive
 * either consumes the whole budget or is dropped whole. Splitting on headings
 * gives the packer something to choose between, and gives the caller a
 * `heading_path` saying which part of the note it received — the provenance
 * half of the same change.
 *
 * ⚠️ **A `## ` inside a fenced code block is not a heading.** Notes in this
 * vault routinely quote Markdown, shell prompts and diff hunks, so a splitter
 * that scans for `^##` cuts documents at lines that are content. The fence
 * tracking here is the same rule `tokenEstimate` uses, for the same reason: the
 * two would otherwise disagree about where a block starts, and a chunk would be
 * priced under one reading and cut under another.
 *
 * Splitting is by heading only. There is no fixed-size fallback: a section with
 * no headings inside it comes back whole and the packer truncates it, which
 * keeps every cut this module makes explicable as "a heading was here".
 */

import { normalizeBounded } from "./boundedNormalize.js";
import { fenceCloses, fenceOpening, joinLines, splitLines, type OpenFence, type SplitLines } from "./codeFence.js";
import { cutHeadingTitle } from "./frontmatter.js";
import { estimateTokens } from "./tokenEstimate.js";

/**
 * Only documents longer than this are split. Below it, a document is one chunk
 * and carries an empty `headingPath`.
 *
 * Characters, not bytes — the packer's budget is in tokens, which this module's
 * sibling estimates from characters, and a byte threshold would make the same
 * note splittable or not depending on how much of it is CJK.
 */
export const SECTION_SPLIT_THRESHOLD_CHARS = 6000;

export interface MarkdownSection {
  /** Ancestor headings, outermost first. Empty for a document's preamble. */
  headingPath: string[];
  /** Position in document order, starting at 0. */
  index: number;
  /** The section's text, including its own heading line. */
  text: string;
}

export interface HeadingLine {
  level: number;
  title: string;
  lineIndex: number;
}

/** One entry of a document's table of contents. */
export interface OutlineEntry {
  heading: string;
  level: number;
  /** Ancestor headings including this one, outermost first. */
  heading_path: string[];
  /** 1-based line the heading sits on. */
  start_line: number;
  /** Characters from this heading up to the next one at the same level or above. */
  chars: number;
  est_tokens: number;
}

/**
 * ATX headings outside fenced code blocks, in document order.
 *
 * Setext headings (`Title` over `====`) are deliberately not recognized: they
 * are rare in this vault, and a lookahead rule that fires on a line of `-`
 * characters would cut on horizontal rules and on table separators.
 */
/**
 * Drop a closed ATX heading's trailing hash run: `## Setup ##` is a heading
 * called `Setup`.
 *
 * ⚠️ Keeping them was two compounding failures, not one. The outline displayed
 * `Setup ##` — the wrong name — and `sections: ["Setup"]`, which is the name a
 * caller would naturally type after reading that outline, then matched nothing.
 * The outline is where the selector comes from, so a wrong name there produces
 * a miss that looks like the caller's own mistake.
 *
 * The run must be preceded by whitespace or be the entire content, which is
 * what keeps `## C#` a heading called `C#`.
 *
 * ⚠️ Scanned by hand rather than with `/(?:^|\s+)#+$/`: that regex retries the
 * unanchored `\s+` from every position of an interior whitespace run that is not
 * followed by hashes, so `## a` + W spaces + `b` cost O(W²) — measured 63 ms at
 * 10k spaces, 972 ms at 40k — and the heading comes from an untrusted note read
 * whole, so one line could hold the event loop for minutes. This walk is linear
 * and returns the same title: the regex's leftmost match starts at the
 * whitespace run touching the final hash run, and `trim()` removes the rest.
 */
function closeHashes(title: string): string {
  let end = title.length;
  while (end > 0 && title[end - 1] === "#") {
    end -= 1;
  }
  if (end === title.length) {
    return title.trim();
  }
  if (end > 0 && !/\s/.test(title[end - 1])) {
    return title.trim();
  }
  return title.slice(0, end).trim();
}

function findHeadings(lines: readonly string[]): HeadingLine[] {
  const headings: HeadingLine[] = [];
  let fence: OpenFence | undefined;

  lines.forEach((line, lineIndex) => {
    // Fences are decided by `codeFence.ts`, the same way the session-archive
    // renderer sizes them: 0–3 real spaces before the run, and a run closes a
    // block only when nothing but whitespace follows it. This parser used to
    // accept `\s{0,3}` and close on any long-enough run, so `~~~~~~ x`, a tab
    // or a no-break space before six tildes closed a block here that stayed
    // open for CommonMark and for the reading view -- and a forged
    // `## 👤 User — …` planted after such a line was a heading on the MCP side
    // only. A change-scan finding on the branch that narrowed the separator
    // class below while leaving this rule one line above it.
    if (fence !== undefined) {
      if (fenceCloses(line, fence)) {
        fence = undefined;
      }
      return;
    }
    const opened = fenceOpening(line);
    if (opened) {
      fence = opened;
      return;
    }
    // `[ \t]` and not `\s`: CommonMark requires a space or tab after the hashes,
    // and JavaScript's `\s` is wider -- U+00A0, U+3000, U+2000-200A, U+FEFF,
    // \f and \v all satisfied it. The session-archive renderer escapes a forged
    // turn heading with `#{1,6}[ \t]`, so every separator in the gap between the
    // two classes produced a line that the renderer left alone and this parser
    // read as a heading.
    //
    // That gap is worse than an ordinary mismatch because of which side is
    // wider. A reading view follows CommonMark, so `##<NBSP>👤 User — …` is plain
    // text to the operator looking at the note, and a heading only here -- in
    // `outlineOf`, `selectSections` and the context package. A forged operator
    // turn was therefore invisible on the one surface where a human would catch
    // it. Measured: seven separators passed the renderer and were read as
    // headings here.
    //
    // Narrowing this side rather than widening the renderer's is the choice that
    // does not depend on which branch lands: three branches are rewriting that
    // renderer, and this is the single consumer they all feed.
    //
    // `s`, as on codeFence's OPENER: without it `.` stops at U+2028 / U+2029 (a
    // line splitLines does not end there), `$` fails, and the engine retries
    // every split of `[ \t]+` against `.*` -- `#` + W spaces + U+2028 measured
    // 57 / 222 / 891 ms at W = 10k / 20k / 40k, from one line of an untrusted
    // note (2026-09-25 change scan, CWE-1333).
    const heading = /^(#{1,6})[ \t]+(.*)$/s.exec(line);
    if (heading) {
      headings.push({ level: heading[1].length, title: cutHeadingTitle(closeHashes(heading[2].trim())), lineIndex });
    }
  });

  return headings;
}

/**
 * Index of each heading's parent, or -1: the nearest earlier heading of a
 * shallower level. One pass with a stack, because walking back from every
 * heading is quadratic in a note that puts thousands of them under one parent.
 */
function parentsOf(headings: readonly HeadingLine[]): number[] {
  const open: number[] = [];
  return headings.map((heading, position) => {
    while (open.length > 0 && headings[open[open.length - 1]].level >= heading.level) {
      open.pop();
    }
    const parent = open.length > 0 ? open[open.length - 1] : -1;
    open.push(position);
    return parent;
  });
}

/** Ancestry of the heading at `position`, outermost first, including itself. */
function ancestryOf(headings: readonly HeadingLine[], parents: readonly number[], position: number): string[] {
  const path: string[] = [];
  for (let index = position; index >= 0; index = parents[index]) {
    path.unshift(headings[index].title);
  }
  return path;
}

/**
 * A document's table of contents — headings only, never the body.
 *
 * This is what makes a megabyte-scale session archive answerable without
 * fetching it: `search` already reports `size_bytes`, and this says what is
 * inside so a caller can ask for one section instead of the whole file. Each
 * entry carries the cost of its own section, so the decision can be made
 * against a budget rather than against a guess.
 */
export function outlineOf(body: string): OutlineEntry[] {
  const split = splitLines(body);
  const { lines } = split;
  const headings = findHeadings(lines);
  const parents = parentsOf(headings);

  return headings.map((heading, position) => {
    // A section runs until the next heading at the same level or shallower —
    // its subsections belong to it, which is why a nested `###` does not end a
    // `##`. Counting to the next heading of ANY level would report every parent
    // as the length of its own first paragraph.
    let end = lines.length;
    for (let next = position + 1; next < headings.length; next += 1) {
      if (headings[next].level <= heading.level) {
        end = headings[next].lineIndex;
        break;
      }
    }
    const text = joinLines(split, heading.lineIndex, end);
    return {
      heading: heading.title,
      level: heading.level,
      heading_path: ancestryOf(headings, parents, position),
      start_line: heading.lineIndex + 1,
      chars: text.length,
      est_tokens: estimateTokens(text)
    };
  });
}

/**
 * Most characters of headings and heading paths one response lists. Every entry
 * repeats the titles above it, so the list can be thousands of times larger than
 * the note; thousands of ordinary headings fit.
 */
export const MAX_OUTLINE_CHARS = 1_000_000;
/** Charged for each entry besides its titles: the field names and the numbers. */
const OUTLINE_ENTRY_CHARS = 60;

/** `outlineOf` for a response: from the top until the limit, with `outline_total` when headings are left out. */
export function boundedOutline(body: string): { outline: OutlineEntry[]; outline_total?: number } {
  const all = outlineOf(body);
  let room = MAX_OUTLINE_CHARS;
  const listed = all.findIndex((entry) => {
    room -= entry.heading_path.reduce((sum, title) => sum + title.length, OUTLINE_ENTRY_CHARS + entry.heading.length);
    return room < 0;
  });
  return listed === -1 ? { outline: all } : { outline: all.slice(0, listed), outline_total: all.length };
}

/** Most `sections` one call may name, and the longest name. An outline is quoted by name, so both are generous. */
export const MAX_SECTION_REQUESTS = 64;
export const MAX_SECTION_REQUEST_LENGTH = 1000;

/** A request matched here, by this heading or by one above it. */
const MATCHED = -1;
/** The heading path has already diverged from the request. */
const DIVERGED = -2;

/**
 * How far into `key` the path ending in `title` reaches, given how far its
 * parent's path reached. Equivalent to rebuilding the whole path and testing
 * `path === key || path.startsWith(key + "/")`, without rebuilding it: the path
 * holds every ancestor title, so one long title would be copied and normalized
 * again for each heading beneath it.
 */
function advance(key: string, consumed: number, title: string): number {
  if (consumed < 0) {
    return consumed;
  }
  const rest = key.length - consumed;
  if (title.length >= rest) {
    const ends = title.length === rest || title[rest] === "/";
    return ends && title.startsWith(key.slice(consumed)) ? MATCHED : DIVERGED;
  }
  return key[consumed + title.length] === "/" && key.startsWith(title, consumed)
    ? consumed + title.length + 1
    : DIVERGED;
}

/**
 * The parts of `body` under the requested headings, in document order.
 *
 * A request matches a heading when it equals the heading text, or when it is a
 * `/`-joined prefix of that heading's path — so `Design` takes the section and
 * everything nested under it, and `Design/Rejected` takes just the subsection.
 * Comparison is NFC-normalized and case-insensitive, because the caller is
 * quoting a heading it read out of an `outline`, possibly through a client that
 * re-normalized it on the way.
 *
 * Returns which requests matched, so a caller that mistyped one gets told
 * rather than quietly receiving less than it asked for.
 */
export function selectSections(body: string, wanted: readonly string[]): { text: string; matched: string[] } {
  if (wanted.length > MAX_SECTION_REQUESTS || wanted.some((name) => name.length > MAX_SECTION_REQUEST_LENGTH)) {
    throw new Error(
      `sections accepts at most ${MAX_SECTION_REQUESTS} names of at most ${MAX_SECTION_REQUEST_LENGTH} characters.`
    );
  }
  const normalize = (value: string): string => normalizeBounded(value, "NFC").toLocaleLowerCase();
  const requests = wanted.map((request) => ({ raw: request, key: normalize(request) }));
  const split = splitLines(body);
  const { lines } = split;
  const headings = findHeadings(lines);
  // The headings still open above the current one, with how much of each request
  // their paths consumed. Closed ones are dropped: keeping every heading's would
  // hold (headings) x (requests) numbers at once.
  const open: { level: number; reached: number[] }[] = [];
  const matched = new Set<string>();
  const ranges: { start: number; end: number }[] = [];

  headings.forEach((heading, position) => {
    const title = normalize(heading.title);
    while (open.length > 0 && open[open.length - 1].level >= heading.level) {
      open.pop();
    }
    const above = open.at(-1)?.reached;
    const progress = requests.map((request, index) => advance(request.key, above?.[index] ?? 0, title));
    open.push({ level: heading.level, reached: progress });
    // ⚠️ Every matching request, not the first one. Overlapping selectors —
    // `["Design", "Doc/Design"]` — both match this heading, and recording only
    // the first reported the other as a miss. `sections_matched` exists so a
    // caller can tell a hit from a typo, so a false miss sends it to re-request
    // a selector that already worked.
    const hits = requests.filter((request, index) => progress[index] === MATCHED || request.key === title);
    if (hits.length === 0) {
      return;
    }
    for (const hit of hits) {
      matched.add(hit.raw);
    }

    // The whole section, subsections included — so a nested heading does not
    // end its parent.
    let end = lines.length;
    for (let next = position + 1; next < headings.length; next += 1) {
      if (headings[next].level <= heading.level) {
        end = headings[next].lineIndex;
        break;
      }
    }
    ranges.push({ start: heading.lineIndex, end });
  });

  // ⚠️ Merge overlaps. A parent and one of its children can both match — the
  // parent by name, the child by path prefix — and emitting each range on its
  // own would return the child's text twice, which reads as duplicated content
  // in the note rather than as an artifact of the request.
  const merged: { start: number; end: number }[] = [];
  for (const range of [...ranges].sort((a, b) => a.start - b.start || a.end - b.end)) {
    const previous = merged[merged.length - 1];
    if (previous && range.start <= previous.end) {
      previous.end = Math.max(previous.end, range.end);
    } else {
      merged.push({ ...range });
    }
  }

  return {
    text: merged.map((range) => joinLines(split, range.start, range.end)).join("\n\n"),
    matched: [...matched]
  };
}

/** Cut `lines` at the given heading positions, carrying each heading's ancestry. */
function cutAt(split: SplitLines, cuts: readonly HeadingLine[], ancestry: readonly string[]): MarkdownSection[] {
  const sections: MarkdownSection[] = [];
  const boundaries = [...cuts.map((cut) => cut.lineIndex), split.lines.length];

  // Everything before the first cut is the preamble — it belongs to the parent
  // heading, so it keeps the ancestry it was handed and adds nothing.
  if (boundaries[0] > 0) {
    sections.push({ headingPath: [...ancestry], index: 0, text: joinLines(split, 0, boundaries[0]) });
  }
  cuts.forEach((cut, position) => {
    sections.push({
      headingPath: [...ancestry, cut.title],
      index: sections.length,
      text: joinLines(split, boundaries[position], boundaries[position + 1])
    });
  });

  return sections;
}

/**
 * Split a document body into packable sections.
 *
 * Documents at or under `SECTION_SPLIT_THRESHOLD_CHARS` come back as a single
 * section. Longer ones are cut at their shallowest heading level; any resulting
 * section that is itself still over the threshold is cut again at the next
 * level down, and so on. A section with no deeper heading is left whole.
 */
export function splitIntoSections(body: string, thresholdChars = SECTION_SPLIT_THRESHOLD_CHARS): MarkdownSection[] {
  if (body.length <= thresholdChars) {
    return [{ headingPath: [], index: 0, text: body }];
  }

  const split = (text: string, ancestry: readonly string[], minLevel: number): MarkdownSection[] => {
    if (text.length <= thresholdChars) {
      return [{ headingPath: [...ancestry], index: 0, text }];
    }
    const cut = splitLines(text);
    const { lines } = cut;
    const headings = findHeadings(lines).filter((heading) => heading.level >= minLevel);
    if (headings.length === 0) {
      // No heading to cut at. Returning it whole is the honest answer: the
      // packer truncates and says so, rather than this module inventing a
      // boundary the document does not have.
      return [{ headingPath: [...ancestry], index: 0, text }];
    }
    // Not `Math.min(...levels)`: every spread argument takes stack, and a note
    // can hold more headings than one call can take.
    const level = headings.reduce((lowest, heading) => Math.min(lowest, heading.level), headings[0].level);
    const cuts = headings.filter((heading) => heading.level === level);
    // A single cut at position 0 would recurse on the same text forever: the
    // whole document IS that one section. Descend a level instead.
    if (cuts.length === 1 && cuts[0].lineIndex === 0) {
      const inner = split(joinLines(cut, 1, lines.length), [...ancestry, cuts[0].title], level + 1);
      return inner.map((section, index) => ({
        ...section,
        index,
        text: index === 0 ? `${lines[0]}${cut.endings[0]}${section.text}` : section.text
      }));
    }
    return cutAt(cut, cuts, ancestry).flatMap((section) =>
      split(section.text, section.headingPath, level + 1).map((deeper) => ({
        headingPath: deeper.headingPath,
        index: 0,
        text: deeper.text
      }))
    );
  };

  return split(body, [], 1).map((section, index) => ({ ...section, index }));
}
