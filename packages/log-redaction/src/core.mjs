/**
 * The redaction core: every span is decided against the ORIGINAL text, and
 * substitution happens once, at the end.
 *
 * Step 2-3 of #249. The span machinery, the armor collector, the token shapes
 * and the URL rule are carried over from `.claude/skills/_shared/redact-log.mjs`;
 * that file's comments hold the history of each rule and are not repeated here.
 * What differs:
 *
 * - The vocabulary comes from `policy.mjs`, not from a shell script read at run
 *   time. The core reads no file, runs no shell and does not depend on the cwd.
 * - Every fragment carries a `kind` from `KINDS`, and an unknown kind is
 *   omitted rather than read as some other kind.
 * - Labelled values are read through one reading of the quotes per kind
 *   (`lexQuotes`): shell quoting for a `command`, YAML-style scalars for `text`.
 *   `passwd` and `passphrase` are labels like the others.
 *
 * Named clients' credential flags are read as words too, including commands
 * quoted in JSON or `sh -c`, repeated flags and continued physical lines.
 *
 * The shared file is left as it is: the hooks and their mirrors keep it until
 * the adapter step switches them over.
 */

import { Buffer } from "node:buffer";

import { KEYWORDS, KINDS, SCHEME_WORDS, SECRET_LABELS, SHAPES } from "./policy.mjs";

/** What a redacted span is replaced with. Matches the previous hooks' token. */
export const MASK = "***MASKED***";

/**
 * Used when a fragment cannot be analysed to completion -- an unterminated
 * armor block, a parse failure, an over-size input. Fence-bearing fragments
 * retain fence syntax and line separators; other text is omitted and the reason
 * recorded. Deliberately NOT the same token as MASK: a reader has to be able to
 * tell "this was redacted" from "this could not be stored".
 */
export function omitted(reason) {
  return `***LOG_CONTENT_OMITTED: ${reason}***`;
}

/**
 * Per-fragment ceiling for credential and armor analysis. Fence discovery still
 * scans first so an over-limit omission can retain the fragment's structure.
 */
export const DEFAULT_MAX_BYTES = 8 * 1024 * 1024;

/**
 * @typedef {{ start: number, end: number, kind: string }} Span
 * @typedef {{ text: string, status: "ok" | "omitted", reason?: string }} RedactionResult
 */

/**
 * Spans are half-open `[start, end)` over JavaScript string indices -- never
 * UTF-8 byte offsets. Mixing the two is the kind of error that shows up only on
 * non-ASCII input, so the unit is fixed here and asserted rather than assumed.
 */
function assertSpan(span, length) {
  const { start, end, kind } = span;
  if (!Number.isInteger(start) || !Number.isInteger(end)) {
    throw new TypeError(`span bounds must be integers: ${JSON.stringify(span)}`);
  }
  if (typeof kind !== "string" || kind.length === 0) {
    throw new TypeError(`span needs a kind: ${JSON.stringify(span)}`);
  }
  if (start < 0 || end > length) {
    throw new RangeError(`span out of range for a ${length}-char input: ${JSON.stringify(span)}`);
  }
  if (end <= start) {
    throw new RangeError(`span must be non-empty and forward: ${JSON.stringify(span)}`);
  }
}

/**
 * Sorts by start and folds overlapping or touching spans together. Touching
 * spans are merged as well: `[0,4)` and `[4,8)` describe one run, and leaving
 * them apart would emit two adjacent masks where one belongs.
 *
 * @param {Span[]} spans
 * @param {number} length
 * @returns {Span[]}
 */
export function mergeOverlaps(spans, length) {
  for (const span of spans) assertSpan(span, length);
  const sorted = [...spans].sort((a, b) => a.start - b.start || a.end - b.end);
  const out = [];
  for (const span of sorted) {
    const last = out[out.length - 1];
    if (last && span.start <= last.end) {
      // Keep both kinds visible: which collector claimed a run is the first
      // thing anyone debugging a wrong mask will want.
      last.end = Math.max(last.end, span.end);
      if (!last.kind.split("+").includes(span.kind)) last.kind = `${last.kind}+${span.kind}`;
      continue;
    }
    out.push({ ...span });
  }
  return out;
}

/**
 * Rebuilds the text with each merged span replaced once. The original is never
 * mutated and never re-scanned, which is the whole point of the design.
 *
 * @param {string} original
 * @param {Span[]} merged
 * @returns {string}
 */
export function applySpansOnce(original, merged) {
  let out = "";
  let at = 0;
  for (const span of merged) {
    out += original.slice(at, span.start) + MASK;
    at = span.end;
  }
  return out + original.slice(at);
}

/**
 * Thrown when a fragment cannot be analysed to completion. `collectArmorSpans`
 * returns spans, so it has no way to say "omit this body" in its return value --
 * and guessing a span would be worse than saying so. `redactText` catches this
 * and emits the omission token.
 */
export class RedactionOmitted extends Error {
  constructor(reason) {
    super(reason);
    this.name = "RedactionOmitted";
    this.reason = reason;
  }
}

/**
 * The armor forms, each with its OWN begin/end spelling.
 *
 * One widened regex was tried and rejected twice. `[A-Z0-9 ]*PRIVATE KEY` admits
 * `SSH2 ENCRYPTED PRIVATE KEY` but not the delimiters ssh-keygen actually writes
 * (`---- BEGIN ... ----`: four dashes and a space, per SSH_COM_PRIVATE_BEGIN),
 * and it rejects `PGP PRIVATE KEY BLOCK` outright because the label continues
 * past `PRIVATE KEY`. Widening it further to admit ` BLOCK` then made the
 * negated address on the quoted rules skip those lines, which lost coverage the
 * narrow version had. Separate forms have no such coupling.
 *
 * Public armor is deliberately absent. An opened span removes its whole body, so
 * treating a certificate as secret destroys readable data for no gain; the
 * marker-less base64 catch-all is where a stray key body is caught instead.
 */
const ARMOR_FORMS = [
  {
    kind: "armor:pem",
    // Any prefix modifier, digits included, as long as the label ENDS at
    // `PRIVATE KEY`. Covers PRIVATE KEY, RSA, EC, DSA, ENCRYPTED, OPENSSH and
    // SSH2 when written with PEM delimiters.
    begin: /-{5}BEGIN ([A-Z0-9][A-Z0-9 ]*PRIVATE KEY|PRIVATE KEY)-{5}/g,
    end: (label) => `-----END ${label}-----`
  },
  {
    kind: "armor:ssh2",
    // `---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----`. The five-dash spelling of
    // the same label is covered by the PEM form above; this one exists because
    // the four-dash form leaked 3 of 3 body lines under every earlier version.
    begin: /-{4} BEGIN ([A-Z0-9][A-Z0-9 ]*PRIVATE KEY) -{4}/g,
    end: (label) => `---- END ${label} ----`
  },
  {
    kind: "armor:pgp",
    // `PGP PRIVATE KEY BLOCK` continues past `PRIVATE KEY`, and `PGP MESSAGE`
    // never says it at all. Neither is reachable by widening the PEM label.
    begin: /-{5}BEGIN (PGP PRIVATE KEY BLOCK|PGP MESSAGE)-{5}/g,
    end: (label) => `-----END ${label}-----`
  }
];

/**
 * Collects the span of every recognised private-key block, decided against the
 * original text.
 *
 * No length floor anywhere. The previous design masked runs of 12+ inside the
 * range and whole lines of 32+ outside it, so rewrapping a key body at eight
 * characters per line slipped under both and the key survived whole -- an
 * adversarial review reconstructed a working key that way, through the real
 * renderer, with the outer fence intact. A recognised block's body belongs to
 * the span whatever its lines look like.
 *
 * The span runs from the first character of the BEGIN delimiter to the last
 * character of the matching END, so anything after END on the same line -- a
 * commit sha, a path -- survives. Line breaks inside the span are preserved:
 * each line contributes its own span, which keeps the note's line count and
 * therefore the renderer's fence measurement unchanged. Replacing whole lines,
 * newlines included, is what once let a collapsed line close a fence early and
 * promote tool output into prose; that shape is not coming back.
 *
 * @param {string} original
 * @returns {Span[]}
 */
export function collectArmorSpans(original) {
  const spans = [];
  for (const form of ARMOR_FORMS) {
    const begin = new RegExp(form.begin.source, "g");
    let match;
    while ((match = begin.exec(original)) !== null) {
      const label = match[1];
      const closing = form.end(label);
      const from = match.index + match[0].length;
      const at = original.indexOf(closing, from);
      if (at < 0) {
        // BEGIN with no matching END of the same form. A span to end-of-input
        // would swallow later fragments' worth of text on a guess, and leaving
        // it open is how prefixed bodies leaked before. Omit the body instead
        // and say why.
        throw new RedactionOmitted("unterminated_private_armor");
      }
      // A nested BEGIN of the same form before the END means the input does not
      // describe one block, and picking an interpretation here would be a guess.
      const nested = original.slice(from, at).search(new RegExp(form.begin.source));
      if (nested >= 0) throw new RedactionOmitted("nested_private_armor");

      const start = match.index;
      const end = at + closing.length;
      // Split on line boundaries so the newlines themselves stay in the output.
      let lineStart = start;
      for (let index = start; index < end; index += 1) {
        const ch = original[index];
        if (ch !== "\n" && ch !== "\r") continue;
        if (index > lineStart) spans.push({ start: lineStart, end: index, kind: form.kind });
        lineStart = index + 1;
      }
      if (end > lineStart) spans.push({ start: lineStart, end, kind: form.kind });
      begin.lastIndex = end;
    }
  }
  return spans;
}

/**
 * @typedef {{ anchor: RegExp, scheme: RegExp | null, schemeWords: readonly string[], shapes: readonly { kind: string, source: string }[], labels?: readonly string[] }} Vocabulary
 */

/**
 * The vocabulary, built from `policy.mjs`. `tests/logRedactionPolicy.test.ts`
 * pins those lists to what the shared file lifts from the shell, so this
 * builds the same anchor and scheme patterns that `vocabularyFrom` returns.
 *
 * `anchor` and `scheme` are kept for that comparison only: the core finds labels
 * with `labels` and reads what follows them with the quote lexer below, not with
 * the anchor pattern.
 *
 * @type {Vocabulary}
 */
export const POLICY_VOCABULARY = Object.freeze({
  anchor: new RegExp(`(${KEYWORDS.join("|")})(['"]?)([=:>\\s]+)`, "gi"),
  scheme: new RegExp(`^(${SCHEME_WORDS.join("|")})(\\s+)`, "i"),
  schemeWords: SCHEME_WORDS,
  shapes: SHAPES,
  labels: SECRET_LABELS
});

/**
 * Quotes, read once from the start of the original, per kind.
 *
 * Every label and every value below is decided against this one reading. The
 * sed `mask()` had no such reading: each quoted-value rule found its own pair of
 * quotes, and a rule added for one shape paired quotes differently from the
 * rules around it. The change scans caught that four times from the same root
 * (#249). Here a quote is either an opening quote, a closing quote or a plain
 * character, and every rule agrees on which.
 *
 * - `command` reads shell quoting. A single-quoted segment has no escapes; a
 *   double-quoted one takes a backslash escape; outside quotes, a backslash
 *   escapes the next character, which is how `'\''` puts a quote inside a
 *   single-quoted word.
 * - `text` reads YAML-style scalars. A doubled `''` inside a single-quoted
 *   segment is an escaped quote, and so is `\'`; a double-quoted segment takes
 *   a backslash escape. A single quote right after a letter or digit opens
 *   nothing (an apostrophe: `won't`, `it's`), nor does a double quote right after
 *   a digit (an inch mark: `27"`). Prose is the common case in `text`, and
 *   reading those as quotes turns the rest of the line inside out.
 *
 * A segment never crosses a line end. Every line starts outside quotes, so one
 * stray quote cannot invert the rest of a long fragment.
 *
 * @typedef {{ open: number, close: number, closed: boolean }} Segment
 */

/** In `text`, a single quote right after one of these is an apostrophe (`won't`), not an opening quote. */
const WORD_CHAR = /[A-Za-z0-9_]/;

/**
 * Characters that end a shell word outside quotes: blanks and the shell's
 * control characters. Not `<`, `>` or a backquote: a logged value is often a
 * placeholder or an expression (`TOKEN=<value>`, ``TOKEN=`cat f` ``), and
 * stopping there masked nothing of it.
 */
const COMMAND_STOP = /[\s;&|)]/;

/**
 * Characters that end a shell word only right after a closing quote and before
 * another key: a label (`']token v`) or a word followed by `:` or `=`. A value in a flow mapping (`{password: 'v',token: …}`)
 * stops at the next key there; an unquoted value may hold them (`PASSWORD=a,b`),
 * and so may a quoted one followed by more of itself (`'a',b`).
 */
const AFTER_QUOTE_STOP = /[,}\]]/;

/** Whether `ch` may start a key that ends a word after a closing quote: a letter or `_`. */
function isKeyStart(ch) {
  return (ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z") || ch === "_";
}

/** Whether `ch` may go on in such a key: also a digit, `.` or `-`. */
function isKeyChar(ch) {
  return isKeyStart(ch) || (ch >= "0" && ch <= "9") || ch === "." || ch === "-";
}

/**
 * Blanks other than line ends. The sed `mask()`'s `[[:space:]]` covers the
 * ideographic space and the no-break space under a UTF-8 locale, and a label
 * typed with a Japanese input method is followed by the first.
 */
const BLANK = /[^\S\r\n]/;

/** In `text`, what may follow a label's closing quote and still be its value (`"token: "v`). */
const TEXT_GLUE = /[A-Za-z0-9_$'"+/=.~-]/;

function isLineEnd(ch) {
  return ch === "\n" || ch === "\r";
}

/** CRLF is one physical separator; a bare CR or LF is one too. */
function startsLineBreak(original, index) {
  return original[index] === "\r" || (original[index] === "\n" && original[index - 1] !== "\r");
}

/** Physical line extents without retaining an array of every line. */
function* physicalLines(original) {
  let start = 0;
  while (start < original.length) {
    let contentEnd = start;
    while (contentEnd < original.length && !isLineEnd(original[contentEnd])) contentEnd += 1;
    let end = contentEnd;
    if (original[end] === "\r") end += 1;
    if (original[end] === "\n") end += 1;
    yield { start, contentEnd, end };
    start = end;
  }
}

/** Layout whitespace accepted by the renderer, including its MVS edge case. */
function fenceBlank(ch) {
  return ch !== undefined && (/\s/.test(ch) || ch === "\u180e");
}

/** Only indentation, blockquote and list syntax may precede a protected run. */
function fencePrefix(original, from, to) {
  let at = from;
  let container = false;
  const ordinals = [];
  while (at < to) {
    if (fenceBlank(original[at])) {
      at += 1;
      continue;
    }
    if (original[at] === ">") {
      container = true;
      at += 1;
      continue;
    }
    if ("-+*".includes(original[at]) && fenceBlank(original[at + 1])) {
      container = true;
      at += 1;
      continue;
    }
    const digits = at;
    while (at < to && /[0-9]/.test(original[at]) && at - digits < 9) at += 1;
    if (at > digits && (original[at] === "." || original[at] === ")") && fenceBlank(original[at + 1])) {
      container = true;
      ordinals.push({ start: digits, end: at });
      at += 1;
      continue;
    }
    return null;
  }
  return container || /^ {0,3}$/.test(original.slice(from, to)) ? ordinals : null;
}

/**
 * Protect only structural fence syntax, never whole lines or arbitrary inline
 * markers. Prefixes must consist of indentation/container/list tokens. Invalid
 * backtick info keeps the existing masking behavior; the archive renderer
 * handles any resulting re-fencing. Each line and maximal run is walked once.
 */
function collectFenceSyntaxSpans(original) {
  const spans = [];
  const ordinals = [];
  for (const line of physicalLines(original)) {
    let first = -1;
    let runEnd = -1;
    let marker = "";
    let at = line.start;
    while (at < line.contentEnd) {
      marker = original[at];
      if (marker !== "`" && marker !== "~") {
        at += 1;
        continue;
      }
      let end = at + 1;
      while (end < line.contentEnd && original[end] === marker) end += 1;
      if (end - at >= 3) {
        first = at;
        runEnd = end;
        break;
      }
      at = end;
    }
    if (first < 0) continue;
    const prefixOrdinals = fencePrefix(original, line.start, first);
    if (prefixOrdinals === null) continue;
    // A later backtick makes this invalid info, not a structural fence. Do not
    // preserve its delimiters: #228 relies on ordinary masking plus re-fencing.
    if (marker === "`" && original.slice(runEnd, line.contentEnd).includes("`")) continue;
    for (const ordinal of prefixOrdinals) ordinals.push(ordinal);
    spans.push({ start: line.start, end: runEnd, kind: "protected:fence-syntax" });
    let trailing = line.contentEnd;
    // NEL is also closing whitespace for the archive renderer, although JS \s
    // excludes it. It is not added to the conservative prefix grammar above.
    while (trailing > runEnd && (fenceBlank(original[trailing - 1]) || original[trailing - 1] === "\u0085"))
      trailing -= 1;
    if (line.end > trailing) spans.push({ start: trailing, end: line.end, kind: "protected:fence-syntax" });
  }
  return { syntax: spans, ordinals };
}

/** Ordered-list digits can themselves be secrets; retain width using fixed zeroes. */
function normalizeFenceOrdinals(original, ordinals) {
  if (ordinals.length === 0) return original;
  const parts = [];
  let at = 0;
  for (const ordinal of ordinals) {
    parts.push(original.slice(at, ordinal.start), "0".repeat(ordinal.end - ordinal.start));
    at = ordinal.end;
  }
  parts.push(original.slice(at));
  return parts.join("");
}

/** On failure retain syntax/separators only; fence info is still omitted. */
function omissionWithSyntax(original, reason, syntax) {
  if (syntax.length === 0) return omitted(reason);
  const bodies = [];
  for (const line of physicalLines(original)) {
    if (line.contentEnd > line.start) bodies.push({ start: line.start, end: line.contentEnd, kind: "omitted:body" });
  }
  const parts = [];
  let at = 0;
  for (const span of withoutProtected(bodies, syntax)) {
    parts.push(original.slice(at, span.start), omitted(reason));
    at = span.end;
  }
  parts.push(original.slice(at));
  return parts.join("");
}

/**
 * Whether `\'` in a `text` single quote is an escaped quote, `from` being the
 * index after it. Before a non-blank it is (`'it\'s'`). Before a blank it is
 * too (`'rock n\' roll'`), unless a label comes before the next quote on the
 * line: in `'C:\' and token: 'v'` the quote after the backslash closes, and
 * reading it as escaped ran the value over the next label and left that one's
 * value out. Closing before every blank instead left the rest of a value like
 * `'rock n\' roll'` in the clear.
 */
function escapedBeforeBlank(original, from, labelAt) {
  if (!/\s/.test(original[from])) return true;
  for (
    let index = from;
    index < original.length && original[index] !== "'" && !isLineEnd(original[index]);
    index += 1
  ) {
    labelAt.lastIndex = index;
    if (labelAt.test(original)) return false;
  }
  return true;
}

/**
 * Finds the quote that closes the segment opened at `open`. Returns its index,
 * or the index of the line end (or of the end of input) when there is none.
 * Argument-only reading follows escaped physical continuations inside double
 * quotes; the label reading keeps its existing physical-line boundary.
 */
function closingQuote(original, open, kind, labelAt, argument = false) {
  const quote = original[open];
  for (let index = open + 1; index < original.length; index += 1) {
    const ch = original[index];
    if (isLineEnd(ch)) return { at: index, closed: false };
    // A backslash escapes a quote in a double-quoted segment, and in `text` in a
    // single-quoted one too: YAML does not, but a repr or a JSON-ish log line
    // does (`'it\'s'`), and closing there left the rest of the value in the clear.
    // In `text` it escapes a backslash as well, so `'v\\'` closes: reading only
    // `\'` as a pair made the second backslash escape the closing quote, and the
    // next label's value was read as outside every quote and left in the clear.
    if (ch === "\\") {
      const next = original[index + 1];
      const escapes =
        quote === '"' ||
        (kind === "text" &&
          (next === "\\" ||
            (next === "'" && index + 2 < original.length && escapedBeforeBlank(original, index + 2, labelAt))));
      if (escapes) {
        if (index + 1 >= original.length) return { at: original.length, closed: false };
        if (argument && quote === '"' && isLineEnd(next)) {
          index += next === "\r" && original[index + 2] === "\n" ? 2 : 1;
          continue;
        }
        if (isLineEnd(original[index + 1])) return { at: index + 1, closed: false };
        index += 1;
        continue;
      }
    }
    if (ch !== quote) continue;
    if (kind === "text" && quote === "'" && original[index + 1] === "'") {
      index += 1;
      continue;
    }
    return { at: index, closed: true };
  }
  return { at: original.length, closed: false };
}

/**
 * Reads every quoted segment of the original, in order. Segments do not overlap.
 *
 * Two readings are chosen here, one per kind:
 *
 * - An unclosed quote is a plain character, in both kinds. The shell would keep
 *   reading onto the next line; a log line has no next line to wait for, and
 *   reading the rest of the line as quoted made a trailing `'\''` swallow the
 *   words after it (fuzz family shell-quote-join). In `text`, reading it to the
 *   line end took every word after an unclosed value, where the sed `mask()`
 *   stops at the next blank.
 * - In a `command`, a quote that reopens right after the same quote closed is
 *   read as the second half of a doubled quote at the END of the value when its
 *   segment starts with a blank and its closing quote looks like the opening
 *   quote of a later word: a blank before it, a word character after it. Read
 *   the shell's way, `--password='v'' -h host -e 'x'` makes ` -h host -e ` part
 *   of the password and runs on into `x` (corpus J-A3). Every other reopened
 *   segment keeps the shell's reading, so a doubled quote followed by more of
 *   the value is still one value.
 *
 * @param {string} original
 * @param {"command" | "text"} kind
 * @param {RegExp} labelAt a sticky regex of the labels (see `escapedBeforeBlank`)
 * @returns {Segment[]}
 */
function lexQuotes(original, kind, labelAt, argument = false) {
  const segments = [];
  let lastClose = -2;
  let wordStart = 0;
  let previousWord = "";
  let joinedQuote = false;
  let valueWord = false;
  // Where the last unclosed scan of each quote ended (its line end). A later quote
  // of the same kind before that point is read as a plain character without being
  // scanned again: a line of `a\"a\"…` rescanned to the line end from every quote
  // (measured, 1.8 s at 64 KiB, four times as long per doubling). Every quote that
  // scan passed was escaped or paired, except the first of a doubled `''`, which a
  // fresh scan reads as an empty segment; here the pair is two plain characters,
  // and that can move where a value starts. Measured on 90,000 random lines rich
  // in quotes and backslashes, each in both kinds (#249, third review): 50 of
  // 180,000 outputs differ from a fresh scan, 29 only by where a mask starts, and
  // in one a secret the fresh scan left readable is masked.
  const unclosedUntil = { '"': -1, "'": -1 };
  let index = 0;
  while (index < original.length) {
    const ch = original[index];
    if (kind === "command" && ch === "\\") {
      if (argument && index === wordStart && isLineEnd(original[index + 1])) {
        index += original[index + 1] === "\r" && original[index + 2] === "\n" ? 3 : 2;
        wordStart = index;
        continue;
      }
      index += 2;
      continue;
    }
    if (argument) {
      if (COMMAND_STOP.test(ch)) {
        if (index > wordStart) previousWord = original.slice(wordStart, index);
        if (!BLANK.test(ch)) previousWord = "";
        wordStart = index + 1;
        joinedQuote = false;
        valueWord = false;
      } else if (ch === ":" || ch === "=") valueWord = true;
      // Command-like prose has contractions too. Keep shell joins inside
      // credential-shaped words, while `won't ... here's` opens no quote.
      if (
        ch === "'" &&
        WORD_CHAR.test(original[index - 1] ?? "") &&
        WORD_CHAR.test(original[index + 1] ?? "") &&
        !joinedQuote &&
        !valueWord &&
        !["-p", "-a", "--pass", "-u", "--user", "-e", "--execute", "--where"].includes(previousWord) &&
        original[wordStart] !== "-"
      ) {
        index += 1;
        continue;
      }
    }
    if (ch !== "'" && ch !== '"') {
      index += 1;
      continue;
    }
    // In `text`, a single quote after a letter or digit is an apostrophe, and a
    // double quote after a digit is an inch mark. A double quote after a letter
    // still opens a string: `f"…"`, `r"…"`, `-p"…"`.
    const before = index > 0 ? original[index - 1] : "";
    if (kind === "text" && (ch === "'" ? WORD_CHAR.test(before) : /[0-9]/.test(before))) {
      index += 1;
      continue;
    }
    if (index < unclosedUntil[ch]) {
      index += 1;
      continue;
    }
    const { at, closed } = closingQuote(original, index, kind, labelAt, argument);
    if (!closed) {
      unclosedUntil[ch] = at;
      // A truncated argument owns the rest of its physical line, even when
      // the quote starts after a bare password prefix or before curl's user.
      if (argument) segments.push({ open: index, close: at, closed: false });
      index = argument ? at : index + 1;
      continue;
    }
    if (kind === "command") {
      const reopened = lastClose === index - 1 && original[lastClose] === ch;
      const boundary =
        reopened &&
        (original[index + 1] === " " || original[index + 1] === "\t") &&
        (original[at - 1] === " " || original[at - 1] === "\t") &&
        WORD_CHAR.test(original[at + 1] ?? "");
      if (boundary) {
        index += 1;
        continue;
      }
    }
    segments.push({ open: index, close: at, closed: true });
    lastClose = at;
    joinedQuote = true;
    index = at + 1;
  }
  return segments;
}

/** The segment whose inside holds `position`, or null. `segments` is sorted by `open`. */
function segmentAt(segments, position) {
  let lo = 0;
  let hi = segments.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (segments[mid].open < position) lo = mid + 1;
    else hi = mid;
  }
  const segment = segments[lo - 1];
  return segment && position < segment.close ? segment : null;
}

function escapeRegExp(word) {
  return word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Permit ordinary wrapped tags while bounding how far malformed markup can
// claim later log text. The start, direct body and closing tail share this cap.
const MAX_MARKUP_LINES = 32;

/**
 * #295's markup forms have their own quote-aware reading. The shell/text quote
 * lexers deliberately reset at line ends and cannot read a multiline start tag.
 * This claims compound/namespaced labels, password inputs, and simple labels
 * with multiline starts or an angle in a later attribute. Other single-line
 * simple labels keep their elementAt and word readings; the attributes and
 * body found here only add to those readings.
 *
 * Each start tag is scanned once to its unquoted `>` (or next unquoted `<`),
 * then once for attributes. A failed quoted tag stops at the physical-line cap
 * or end of input; the next candidate starts no earlier than that stop. Direct
 * text and the closing tail share the remaining line budget. Thus these walks
 * cost O(n), with O(n) spans/ranges; collectLabelSpans consumes ordered ranges
 * monotonically. The old readers handle any text outside a bounded new claim.
 */
function collectMarkupLabelSpans(original, labels) {
  const spans = [];
  const ranges = [];
  const bodies = [];
  const labelNames = new Set(labels.map((label) => label.toLowerCase()));
  // Retain line separators inside selected values. The entry point clips only
  // structural fence syntax out of the final spans, without resetting context.
  const addSpan = (start, end) => {
    let from = start;
    for (let index = start; index < end; index += 1) {
      if (!isLineEnd(original[index])) continue;
      if (index > from) spans.push({ start: from, end: index, kind: "credential:label" });
      from = index + 1;
    }
    if (end > from) spans.push({ start: from, end, kind: "credential:label" });
  };
  // The closing tags of each name, in order, found in one walk the first time
  // one is needed. Elements are read left to right, so each list is used up once.
  let closing = null;
  const closingAfter = (name, from) => {
    if (!closing) {
      closing = new Map();
      for (const tag of original.matchAll(/<\/([A-Za-z0-9_.:-]+)\s*>/g)) {
        const key = tag[1].toLowerCase();
        const list = closing.get(key) ?? { next: 0, starts: [] };
        list.starts.push(tag.index);
        closing.set(key, list);
      }
    }
    const list = closing.get(name);
    if (!list) return -1;
    while (list.next < list.starts.length && list.starts[list.next] < from) list.next += 1;
    return list.starts[list.next] ?? -1;
  };
  let at = 0;
  while (at < original.length) {
    const start = original.indexOf("<", at);
    if (start < 0) break;
    let nameEnd = start + 1;
    while (nameEnd < original.length && /[A-Za-z0-9_.:-]/.test(original[nameEnd])) nameEnd += 1;
    if (nameEnd === start + 1) {
      at = nameEnd;
      continue;
    }
    const name = original.slice(start + 1, nameEnd).toLowerCase();
    let openEnd = nameEnd;
    let quote = "";
    let multiline = false;
    let lines = 1;
    while (openEnd < original.length) {
      const ch = original[openEnd];
      if (isLineEnd(ch)) multiline = true;
      if (startsLineBreak(original, openEnd) && ++lines > MAX_MARKUP_LINES) break;
      if (quote) {
        if (ch === quote) quote = "";
      } else if (ch === "'" || ch === '"') quote = ch;
      else if (ch === ">" || ch === "<") break;
      openEnd += 1;
    }
    at = openEnd;
    if (original[openEnd] !== ">") continue;
    at += 1;

    const attributes = [];
    let passwordInput = false;
    let laterAngle = false;
    let cursor = nameEnd;
    while (cursor < openEnd) {
      while (cursor < openEnd && /\s/.test(original[cursor])) cursor += 1;
      const keyStart = cursor;
      while (cursor < openEnd && !/[\s='"/]/.test(original[cursor])) cursor += 1;
      const key = original.slice(keyStart, cursor).toLowerCase();
      while (cursor < openEnd && /\s/.test(original[cursor])) cursor += 1;
      if (original[cursor] !== "=") {
        if (cursor === keyStart) cursor += 1;
        continue;
      }
      cursor += 1;
      while (cursor < openEnd && /\s/.test(original[cursor])) cursor += 1;
      const delimiter = original[cursor] === "'" || original[cursor] === '"' ? original[cursor++] : "";
      const valueStart = cursor;
      while (cursor < openEnd && (delimiter ? original[cursor] !== delimiter : !/\s/.test(original[cursor])))
        cursor += 1;
      const valueEnd = cursor;
      const value = original.slice(valueStart, valueEnd);
      if (attributes.length > 0 && /[<>]/.test(value)) laterAngle = true;
      // Accept only this terminal XML-like log spelling. A slash in a quoted
      // type, a nonterminal type, or any other attribute remains value data.
      const selfClosingPasswordType =
        name === "input" && key === "type" && !delimiter && cursor === openEnd && value.toLowerCase() === "password/";
      if (key === "type" && (value.toLowerCase() === "password" || selfClosingPasswordType)) passwordInput = true;
      attributes.push({
        start: valueStart,
        end: selfClosingPasswordType ? valueEnd - 1 : valueEnd,
        kind: "credential:label"
      });
      if (delimiter) cursor += 1;
    }
    const simple = labelNames.has(name);
    const localName = name.slice(name.lastIndexOf(":") + 1);
    const compound = !simple && attributes.length > 0 && localName.split(/[_.-]/).some((part) => labelNames.has(part));
    const input = name === "input" && passwordInput;
    const multiple = attributes.length > 1;
    const suffix = multiple && !simple && labels.some((label) => name.endsWith(label.toLowerCase()));
    if (!compound && !input && !(simple && (multiline || laterAngle))) {
      // Keep the original name and word readings. Supplement only the
      // attributes and body of names that are, or end in, a label.
      if (simple || suffix) {
        for (const attribute of attributes) addSpan(attribute.start, attribute.end);
        if (multiple && original[openEnd - 1] !== "/") {
          // Text up to this element's own closing tag is its content, on this
          // line or later ones. Anything else is read as a value, up to that tag.
          const body = openEnd + 1;
          const close = closingAfter(name, body);
          let textEnd = body;
          while (textEnd < original.length && original[textEnd] !== "<") {
            if (startsLineBreak(original, textEnd) && ++lines > MAX_MARKUP_LINES) break;
            textEnd += 1;
          }
          if (textEnd === close) addSpan(body, close);
          else bodies.push({ at: body, close });
        }
      }
      continue;
    }

    for (const attribute of attributes) addSpan(attribute.start, attribute.end);
    // Suppress element names and values already fully claimed here. Other
    // labels still use the old reader, including a label followed by a quoted
    // value without =. An unquoted type=password must not eat the next word.
    const opening = { start: start + 1, end: nameEnd, element: null };
    ranges.push(opening);
    for (const attribute of attributes) {
      if (attribute.end > attribute.start) ranges.push({ ...attribute, element: null });
    }
    // Inputs are void elements. For labels, claim direct text only when the
    // very next tag closes this name, so prose after an unclosed start survives.
    if (!input) {
      const textStart = openEnd + 1;
      let textEnd = textStart;
      // The direct body shares the opening tag's 32-line budget. An overlong
      // body falls back to the old readers; already bounded attributes stay
      // masked. Even a body without another '<' stops at this finite boundary.
      while (textEnd < original.length && original[textEnd] !== "<") {
        if (startsLineBreak(original, textEnd) && ++lines > MAX_MARKUP_LINES) break;
        textEnd += 1;
      }
      if (
        original[textEnd] === "<" &&
        original.slice(textEnd, textEnd + name.length + 2).toLowerCase() === `</${name}`
      ) {
        let closeEnd = textEnd + name.length + 2;
        while (closeEnd < original.length && /\s/.test(original[closeEnd])) {
          if (startsLineBreak(original, closeEnd) && ++lines > MAX_MARKUP_LINES) break;
          closeEnd += 1;
        }
        if (original[closeEnd] === ">") {
          addSpan(textStart, textEnd);
          ranges.push({ start: textEnd + 2, end: textEnd + 2 + name.length, element: null });
          // A non-bare <key> can also label the following plist <string>. Keep
          // that existing handoff in elementValues rather than duplicating it.
          if (name === "key") {
            opening.element = { name, bare: false, start: textStart, end: textEnd, closeEnd: closeEnd + 1 };
          }
          at = closeEnd + 1;
          continue;
        }
      }
      if ((simple || suffix) && attributes.length && original[openEnd - 1] !== "/" && lines <= MAX_MARKUP_LINES) {
        bodies.push({ at: textStart, close: -1 });
      }
    }
  }
  return { spans, ranges, bodies };
}

/**
 * Collects the value after every label, per kind.
 *
 * A label is found wherever it occurs, and what follows it depends on where the
 * quote reading puts it:
 *
 * - Outside quotes: a separator (`=`, `:`, blanks), then the value. In a
 *   `command` the value is the shell word that starts there, however its quoted
 *   and unquoted pieces are joined (`'a'\''b'`, `"a"'!'"b"`). In `text` it is one
 *   quoted scalar, or an unquoted run up to a blank.
 * - As a quoted key (`{"token": …}`, `{'password': …}`): the label ends where
 *   its segment closes. A `:` or `=` must follow, or blanks and a quoted value;
 *   then the value is read as outside quotes. A quoted word followed by an
 *   unquoted one is a search term, not a key (`grep -rn "password" docs/`).
 * - Inside a quoted segment:
 *   - As a key quoted inside it (JSON in `curl -d '{"password": …}'`, a dict in
 *     `python3 -c "…{'secret': …}"`): the inner quote after the label belongs to
 *     the key, a `:` or `=` (or a quoted value) must follow, and a value in inner
 *     quotes ends at its own closing inner quote. The shell sees one single-quoted argument there,
 *     so without this the value was never read.
 *   - With `:` or `=` after it (`echo "token: v"`): the value is the rest of the
 *     segment, and whatever the word joins on after the segment closes.
 *   - With blanks only after it: one word, as outside quotes. Prose in a quoted
 *     argument (a commit subject) otherwise lost everything after the label.
 *   - A label whose segment closes right after the separator has no value in it
 *     (`echo "Enter passphrase: "`). Reading that closing quote as the value's
 *     opening quote is the #232 fault.
 *
 * A label inside a quoted value already collected is part of that value and is
 * skipped. A label inside an unquoted value is read again (`--passphrase --key
 * v`, `passwd=secret: v`): the word it heads is a label, not the value.
 *
 * @param {string} original
 * @param {"command" | "text"} kind
 * @param {Vocabulary} vocabulary
 * @returns {Span[]}
 */
function collectLabelSpans(original, kind, vocabulary, segments) {
  const labels = vocabulary.labels ?? SECRET_LABELS;
  if (labels.length === 0) return [];
  const markup = collectMarkupLabelSpans(original, labels);
  const spans = markup.spans;
  const labelSource = [...labels]
    .sort((a, b) => b.length - a.length)
    .map(escapeRegExp)
    .join("|");
  const labelAt = new RegExp(`(?:${labelSource})`, "iy");
  const opened = new Map(segments.map((segment) => [segment.open, segment]));
  const closes = new Set(segments.filter((segment) => segment.closed).map((segment) => segment.close));
  const schemeWords = vocabulary.schemeWords ?? [];
  const scheme =
    schemeWords.length > 0 ? new RegExp(`(?:${schemeWords.map(escapeRegExp).join("|")})[^\\S\\r\\n]+`, "iy") : null;
  // A label word with what separates it from a value right after it: `=`, `:` or
  // a blank. Not a label inside a longer word (`path`, `keychain`), and not one
  // before a quote: stopping a value before `token'v'` left `v` in the clear.
  const labelKey = new RegExp(`(?:${labelSource})(?=[=:]|[^\\S\\r\\n])`, "iy");
  const labelWord = new RegExp(`(?:${labelSource})`, "i");
  const labelAtEnd = new RegExp(`(?:${labelSource})$`, "i");
  const label = new RegExp(
    [...labels]
      .sort((a, b) => b.length - a.length)
      .map(escapeRegExp)
      .join("|"),
    "gi"
  );

  // The end of the last word measured. Labels nested in one word are read again,
  // and every one of them ends where that word ends: remembering it keeps a line
  // of `k:k:k:…` linear instead of re-walking the word per label. A start equal to
  // the last one hits too: labels inside one quoted string all ask for the word
  // after its closing quote, and missing that made `echo "k=k=k=…"` quadratic.
  // Remember an empty word too: a delimiter followed by blanks and another label
  // ends at its start, and repeating that lookahead would re-read all the blanks.
  let wordFrom = -1;
  let wordTo = -1;
  // The same for one blank-delimited word inside a quoted segment.
  let innerFrom = -1;
  let innerTo = -1;

  /**
   * Whether a label whose value this loop will read starts at `at`, after blanks
   * (`token v`, `token=v`). Inside an unquoted value only this ends the value: a
   * value cut before any other `word=` left the rest in the clear, and a list of
   * keys is one (`FERNET_KEY=new,old=`, a key ending in `=`).
   */
  const labelKeyAt = (at) => {
    let index = at;
    while (index < original.length && BLANK.test(original[index])) index += 1;
    labelKey.lastIndex = index;
    return labelKey.test(original);
  };

  /**
   * What must follow `,` `}` `]` after a closing quote for the word to end there:
   * a word followed by `:` or `=`, after blanks (`token:`, `user =`). Before
   * anything else they are part of the value (`'a',b`), and ending there left the
   * rest of the value in the clear. A walk over the characters, not a pattern:
   * three adjacent quantifiers read as polynomial to a static check, even anchored.
   */
  const wordKeyAt = (at) => {
    let index = at;
    while (index < original.length && BLANK.test(original[index])) index += 1;
    if (!isKeyStart(original[index])) return false;
    index += 1;
    while (index < original.length && isKeyChar(original[index])) index += 1;
    while (index < original.length && BLANK.test(original[index])) index += 1;
    return original[index] === ":" || original[index] === "=";
  };

  /** Whether a key starts at `at`, after blanks: a label as above, or a word followed by `:` or `=`. */
  const keyAt = (at) => labelKeyAt(at) || wordKeyAt(at);

  /** End of the shell word that starts at `from`; `from` itself when nothing starts there. */
  const wordEnd = (from) => {
    if (from === wordFrom || (from >= wordFrom && from < wordTo)) return wordTo;
    let index = from;
    while (index < original.length) {
      const segment = opened.get(index);
      if (segment) {
        index = segment.close + 1;
        if (index < original.length && AFTER_QUOTE_STOP.test(original[index]) && keyAt(index + 1)) break;
        continue;
      }
      const ch = original[index];
      if (ch === "\\") {
        if (index + 1 >= original.length || isLineEnd(original[index + 1])) break;
        index += 2;
        continue;
      }
      if (COMMAND_STOP.test(ch)) break;
      // A list separator or closing bracket before another label ends the word
      // (`PASSWORD=a,token v`, `{password=a}Bearer v`). Without a label after
      // it the bracket belongs to the value, just as the comma does.
      if ((ch === "," || ch === "}" || ch === "]") && labelKeyAt(index + 1)) break;
      index += 1;
    }
    const end = Math.min(index, original.length);
    wordFrom = from;
    wordTo = end;
    return end;
  };

  /**
   * End of an unquoted `text` value: the next blank or line end, or a list
   * separator / closing bracket before another label (`password: a,token v`,
   * `{password=a}Bearer v`). Otherwise they are part of the value (`password: a}b`).
   */
  const runEnd = (from) => {
    if (from >= wordFrom && from < wordTo) return wordTo;
    let end = from;
    while (end < original.length && !/\s/.test(original[end])) {
      const ch = original[end];
      if ((ch === "," || ch === ";" || ch === "&" || ch === "}" || ch === "]" || ch === ")") && labelKeyAt(end + 1))
        break;
      end += 1;
    }
    wordFrom = from;
    wordTo = end;
    return end;
  };

  /** End of one blank-delimited word inside a segment, before `limit`. */
  const innerWordEnd = (from, limit) => {
    if (from >= innerFrom && from < innerTo) return innerTo;
    let stop = from;
    while (stop < limit && !/\s/.test(original[stop])) stop += 1;
    innerFrom = from;
    innerTo = stop;
    return stop;
  };

  /**
   * The separator after a label: `=`, `:` and blanks, `=>` (Perl, Ruby and PHP
   * hashes), and in a `command` a backslash-newline. A `>` on its own is not one:
   * `./gen_token > out.txt` is a redirection, and the file name is not a secret.
   */
  const separatorEnd = (from, limit, arrowAfterLabel = true) => {
    let index = from;
    while (index < limit) {
      const ch = original[index];
      // `>` separates only right after the label (`password> v`, a prompt) or
      // after `=` (`=>`). After a blank it is a redirection (`gen_token > out`).
      const arrow = ch === ">" && ((index === from && arrowAfterLabel) || original[index - 1] === "=");
      if (ch === "=" || ch === ":" || BLANK.test(ch) || arrow) {
        index += 1;
        continue;
      }
      if (kind === "command" && ch === "\\" && isLineEnd(original[index + 1])) {
        index += original[index + 1] === "\r" && original[index + 2] === "\n" ? 3 : 2;
        continue;
      }
      break;
    }
    return index;
  };

  const assigns = (from, to) => {
    for (let index = from; index < to; index += 1) {
      if (original[index] === ":" || original[index] === "=") return true;
    }
    return false;
  };

  /**
   * Skips an auth-scheme word, also one behind a bracket (`[Bearer v]`, as Java
   * and Go print a header map), a quote (`"Bearer v` left open, or a quoted list
   * item), or both (`["Bearer v"]`), and one behind `<` or a backquote
   * (`<Bearer v>`, a placeholder; `` `Token v` ``, Markdown code).
   */
  const skipScheme = (from, limit) => {
    if (!scheme) return from;
    // Up to two characters may stand before the scheme word: a bracket, a quote,
    // or a bracket or `$` and then a quote (`["Bearer v"]`, a header map printed
    // as JSON; `$'Bearer v'`, a shell ANSI-C string).
    let at = from;
    for (let step = 0; step <= 2 && at < limit; step += 1) {
      scheme.lastIndex = at;
      const match = scheme.exec(original);
      if (match && at + match[0].length < limit) return at + match[0].length;
      const ch = original[at];
      const lead = "[({$<`".includes(ch) && step === 0;
      if (!lead && ch !== '"' && ch !== "'") break;
      at += 1;
    }
    return from;
  };

  /** Length of an inner quote at `at` inside a segment (`"`, `'`, or escaped `\"` `\'`), or 0. */
  const innerQuote = (at, segment) => {
    if (at >= segment.close) return 0;
    const ch = original[at];
    if ((ch === '"' || ch === "'") && ch !== original[segment.open]) return 1;
    if (ch === "\\" && (original[at + 1] === '"' || original[at + 1] === "'")) return 2;
    return 0;
  };

  /** Where the inner quote opened at `from` closes, before `limit`; -1 if it does not. */
  const innerClose = (from, length, limit) => {
    const quote = original[from + length - 1];
    for (let index = from + length; index < limit; index += 1) {
      const ch = original[index];
      if (length === 2) {
        if (ch === "\\" && original[index + 1] === quote) return index;
        if (ch === "\\") index += 1;
        continue;
      }
      if (ch === "\\" && quote === '"') {
        index += 1;
        continue;
      }
      if (ch === quote) return index;
    }
    return -1;
  };

  // The line end found for the last quote left open. Later starts on that line reuse it.
  let openLine = { start: 0, end: 0 };

  /** The value that starts at `from`, outside quotes. */
  const valueAt = (from) => {
    if (from >= original.length || isLineEnd(original[from])) return null;
    if (kind === "command") {
      const end = wordEnd(from);
      const start = opened.has(from) ? from + 1 : from;
      const stop = end - 1 > start && closes.has(end - 1) ? end - 1 : end;
      return stop > start ? { start, end: stop, next: end } : null;
    }
    // A scalar ends at its closing quote. A word glued to that quote is still the
    // value when the scalar is one word too (`'a'b''`), as the sed `mask()` reads
    // up to the next blank. After a scalar of several words, a glued word starts
    // something else (corpus J-A2: `'v'' ; … ; echo 'KEEP'`).
    const segment = opened.get(from);
    if (segment) {
      const glued =
        segment.close + 1 < original.length &&
        TEXT_GLUE.test(original[segment.close + 1]) &&
        !/\s/.test(original.slice(from + 1, segment.close));
      const end = glued ? runEnd(segment.close + 1) : segment.close;
      return end > from + 1 ? { start: from + 1, end, next: glued ? end : segment.close + 1 } : null;
    }
    // An empty pair of quotes at the start (`''v`) is not a quote left open: the
    // value is the word after it.
    const q = original[from];
    if ((q === "'" || q === '"') && original[from + 1] === q && !opened.has(from)) {
      const end = runEnd(from + 2);
      return end > from + 2 ? { start: from + 2, end, next: end } : null;
    }
    // A value that opens a quote and never closes it runs to the line end: its
    // words after the first are as likely to be the secret as the first is.
    if ((original[from] === "'" || original[from] === '"') && !opened.has(from)) {
      if (from < openLine.start || from >= openLine.end) {
        let end = from + 1;
        while (end < original.length && !isLineEnd(original[end])) end += 1;
        openLine = { start: from, end };
      }
      const lineEnd = openLine.end;
      return lineEnd > from + 1 ? { start: from + 1, end: lineEnd, next: lineEnd } : null;
    }
    const end = runEnd(from);
    return end > from ? { start: from, end, next: end } : null;
  };

  /** What joins on after a segment closes at `close`: the rest of the shell word, or a glued `text` run. */
  const joinedEnd = (segment) => {
    const after = segment.close + 1;
    if (!segment.closed) return after;
    if (kind === "command") return wordEnd(after);
    return after < original.length && TEXT_GLUE.test(original[after]) ? runEnd(after) : after;
  };

  /** The value of a label inside `segment`, the label ending at `end`. */
  const valueInside = (segment, end) => {
    const keyQuote = innerQuote(end, segment);
    const keyEnd = end + keyQuote;
    const after = separatorEnd(keyEnd, segment.close);
    if (after === keyEnd) return null;
    const assigned = assigns(keyEnd, after);
    const from = skipScheme(after, segment.close);
    const valueQuote = innerQuote(from, segment);
    // An inner-quoted word with blanks only after it is a search term
    // (`bash -c 'grep "password" docs/'`), unless a quoted value comes next.
    if (keyQuote > 0 && !assigned && valueQuote === 0) return null;

    if (valueQuote > 0) {
      const close = innerClose(from, valueQuote, segment.close);
      const stop = close < 0 ? segment.close : close;
      return stop > from + valueQuote
        ? { start: from + valueQuote, end: stop, next: close < 0 ? segment.close : close + valueQuote }
        : null;
    }
    if (!assigned && from < segment.close) {
      const stop = innerWordEnd(from, segment.close);
      return { start: from, end: stop, next: stop };
    }
    const joined = joinedEnd(segment);
    const continues = joined > segment.close + 1;
    if (from < segment.close) {
      const stop = continues ? joined : segment.close;
      return { start: from, end: stop, next: stop };
    }
    return continues ? { start: segment.close + 1, end: joined, next: joined } : null;
  };

  /** Where a run with no blank, `<` or line end that starts at `from` ends. */
  const tagTextEnd = (from) => {
    let stop = from;
    while (stop < original.length && original[stop] !== "<" && !isLineEnd(original[stop])) stop += 1;
    return stop;
  };

  // Where the last search for a CDATA section's end started, and what it found
  // (-1 for none before the line end): CDATA openings with no end on one line
  // each searched to the line end, and the line took quadratic time.
  let cdataFrom = -1;
  let cdataStop = -1;
  let cdataFound = false;
  /** Where the `]]>` that ends a CDATA section whose content starts at `from` is, or -1. */
  const cdataEnd = (from) => {
    if (cdataFrom >= 0 && from >= cdataFrom && from <= cdataStop) return cdataFound ? cdataStop : -1;
    let at = from;
    while (at < original.length && !isLineEnd(original[at]) && !original.startsWith("]]>", at)) at += 1;
    cdataFrom = from;
    cdataStop = at;
    cdataFound = original.startsWith("]]>", at);
    return cdataFound ? at : -1;
  };

  /**
   * The element the label at `start`..`end` names, when `<label>` opens one that
   * closes on the same line (`</label>`, blanks allowed before its `>`): its text,
   * a CDATA section's content if it holds one, and where its closing tag ends.
   * Attributes may stand before the opening tag's `>` (`<password type="plain">`).
   * Null otherwise. The text runs to the next `<`, so each is walked once.
   */
  const elementAt = (start, end) => {
    if (original[start - 1] !== "<") return null;
    let open = end;
    if (original[open] !== ">") {
      if (!BLANK.test(original[open] ?? "")) return null;
      while (open < original.length && original[open] !== ">" && original[open] !== "<" && !isLineEnd(original[open]))
        open += 1;
      if (original[open] !== ">") return null;
    }
    let textStart = open + 1;
    let textEnd;
    let after;
    if (original.startsWith("<![CDATA[", textStart)) {
      textStart += 9;
      textEnd = cdataEnd(textStart);
      if (textEnd < 0) return null;
      after = textEnd + 3;
    } else {
      textEnd = tagTextEnd(textStart);
      after = textEnd;
    }
    const name = original.slice(start, end).toLowerCase();
    if (original.slice(after, after + 2 + name.length).toLowerCase() !== `</${name}`) return null;
    let close = after + 2 + name.length;
    while (close < original.length && BLANK.test(original[close])) close += 1;
    if (original[close] !== ">") return null;
    return {
      name,
      bare: open === end,
      attributesStart: end,
      openEnd: open,
      start: textStart,
      end: textEnd,
      closeEnd: close + 1
    };
  };

  /**
   * Every attribute value of a label element, whether or not it also has text.
   * Attribute names are not an allowlist: `type`, `id` and `name` are deliberately
   * masked too, since any of them can hold the value the old mask() hid.
   */
  const maskElementAttributes = (element) => {
    let at = element.attributesStart;
    while (at < element.openEnd) {
      if (original[at] !== "=") {
        at += 1;
        continue;
      }
      at += 1;
      while (at < element.openEnd && BLANK.test(original[at])) at += 1;
      const segment = opened.get(at);
      if (segment && segment.close <= element.openEnd) {
        if (segment.close > at + 1) spans.push({ start: at + 1, end: segment.close, kind: "credential:label" });
        at = segment.close + 1;
      } else {
        const start = at;
        while (at < element.openEnd && !BLANK.test(original[at])) at += 1;
        if (at > start) spans.push({ start, end: at, kind: "credential:label" });
      }
    }
  };

  // Where the last walk over glued opening tags started, where it stopped, and
  // where the text after them starts (-1 for none): labels nested as element
  // names (`<password><password>…`) each ask from inside the same walk, and
  // remembering it keeps a line of them linear.
  let tagsFrom = -1;
  let tagsTo = -1;
  let tagsText = -1;
  /**
   * Where the text after the opening tags glued on from `at` starts (`<value>v`,
   * `<a><b>v`, `<br/>v`), or the `<![CDATA[` that holds it, also with no tag
   * before it (`<password><![CDATA[v]]>` with no closing tag on the line). -1 when
   * neither starts at `at`, or a closing tag, a blank or a line end comes first.
   */
  const textAfterTags = (at) => {
    if (at >= tagsFrom && at < tagsTo) return tagsText;
    let index = at;
    while (original[index] === "<" && !original.startsWith("<![CDATA[", index)) {
      let name = index + 1;
      while (name < original.length && /[A-Za-z0-9_.:-]/.test(original[name])) name += 1;
      if (name === index + 1) break;
      let close = name;
      while (
        close < original.length &&
        original[close] !== ">" &&
        original[close] !== "<" &&
        !isLineEnd(original[close])
      )
        close += 1;
      if (original[close] !== ">") break;
      index = close + 1;
    }
    const ch = original[index];
    const cdata = original.startsWith("<![CDATA[", index);
    const text = (index > at || cdata) && ch !== undefined && (ch !== "<" || cdata) && !/\s/.test(ch) ? index : -1;
    tagsFrom = at;
    tagsTo = index;
    tagsText = text;
    return text;
  };

  // The text the last child value was read from, and that value: the labels
  // nested inside one walk all reach the same text, and reading its value each
  // time walked a quote that never closes to the line end once per label.
  let childText = -1;
  let childRead = null;
  /**
   * The value an element holds in the elements it starts with
   * (`<password><value>v</value>`, as a settings file nests one): the text after
   * them, read as a value so that what is glued on is too (`<a>v1</a><b>v2</b>`),
   * or a CDATA section's content.
   */
  const childValue = (at) => {
    const text = original[at] === "<" ? textAfterTags(at) : -1;
    if (text < 0) return null;
    let value;
    if (text === childText) value = childRead;
    else {
      if (!original.startsWith("<![CDATA[", text)) value = valueAt(text);
      else {
        const start = text + 9;
        const stop = cdataEnd(start);
        value = stop < 0 ? valueAt(start) : stop > start ? { start, end: stop, next: stop + 3 } : null;
      }
      childText = text;
      childRead = value;
    }
    // Labels after the tag are read again, as they were before the value was
    // read: it runs on over the tags after the text (`v</value></password><token>`).
    return value && { ...value, next: at };
  };

  /**
   * The values an element holds, in order: its text. A plist writes a key and its
   * value as two elements (`<key>token</key><string>v</string>`): a bare `<key>`
   * followed by another element holds no value itself, and that element's text is
   * the value when the key holds a label. A `<key>` with attributes, a blank before
   * its `>` or no element after it is an ordinary element (`<key id="x">v</key>`,
   * `<key>v</key>`): plists write none of those, and the text may be the secret.
   * When such a `<key>` holds a label and another element follows, that element's
   * text is a value too (`<key id="x">token</key><string>v</string>`).
   */
  const elementValues = (element) => {
    const text = element.end > element.start ? { start: element.start, end: element.end, next: element.end } : null;
    if (element.name !== "key") return [text];
    let at = element.closeEnd;
    while (at < original.length && BLANK.test(original[at])) at += 1;
    if (original[at] !== "<") return [text];
    let name = at + 1;
    while (name < original.length && /[A-Za-z0-9_.:-]/.test(original[name])) name += 1;
    if (name === at + 1 || original[name] !== ">") return [text];
    const stop = tagTextEnd(name + 1);
    const next = stop > name + 1 ? { start: name + 1, end: stop, next: stop } : null;
    if (!labelWord.test(original.slice(element.start, element.end))) return element.bare ? [] : [text];
    return element.bare ? [next] : [text, next];
  };

  /**
   * The value after a separator, past a scheme word. When the scheme word sits
   * inside a closed quote (`"Bearer a b"`), the value is the rest of that quote:
   * reading one word there left the rest of the credential in the clear. What is
   * glued after the closing quote belongs to it too (`"Bearer a"b`, one shell
   * word; `"Basic "v`, a quote that holds only the scheme word). Labels are read
   * again from the closing quote on, as they were when the value ended there: a
   * label in the glued part names a value of its own (`"Bearer a"--password "v"`).
   */
  const valueAfter = (after, header = false) => {
    const from = skipScheme(after, original.length);
    for (let at = after; at < from; at += 1) {
      const segment = opened.get(at);
      if (segment && segment.closed && segment.close >= from) {
        const tail = segment.close + 1;
        const joined =
          header && kind === "text" && AFTER_QUOTE_STOP.test(original[tail]) ? runEnd(tail) : joinedEnd(segment);
        const start = from < segment.close ? from : segment.close + 1;
        const end = joined > segment.close + 1 ? joined : segment.close;
        return end > start ? { start, end, next: segment.close + 1 } : null;
      }
    }
    return valueAt(from);
  };

  /**
   * Whether an option named by a label starts at `at`: the label right after one
   * or two dashes (`-token`, `--token`), or a long option whose name ends in a
   * label (`--api-token`, `--client-secret`). Not a short option that merely
   * holds one (`-my_token`).
   */
  const labelOptionAt = (at) => {
    let index = at;
    while (original[index] === "-") index += 1;
    const dashes = index - at;
    if (dashes === 0) return false;
    labelAt.lastIndex = index;
    if (dashes <= 2 && labelAt.test(original)) return true;
    if (dashes < 2) return false;
    let stop = index;
    while (stop < original.length && /[A-Za-z0-9_-]/.test(original[stop])) stop += 1;
    return labelAtEnd.test(original.slice(index, stop));
  };

  // Where the list separators are, found once on first use. Walking back from
  // each value's end was linear while the next value started after the last
  // one's end; a label element's child value now has the scan read again from
  // the tag (#275), so the values of a line of label elements whose CDATA never
  // ends each end at the line end, and the walks took quadratic time. Only the
  // separators' positions are kept, so the memory follows how many there are,
  // not the fragment's length.
  let separators = null;
  /** The last list separator in `from`..`to`, or -1. */
  const lastListSeparator = (from, to) => {
    if (!separators) {
      separators = [];
      for (let at = 0; at < original.length; at += 1) {
        if (original[at] === "," || original[at] === ";" || original[at] === "&") separators.push(at);
      }
    }
    // The first separator at or after `to`, by halving; the one before it is the last before `to`.
    let low = 0;
    let high = separators.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (separators[middle] < to) low = middle + 1;
      else high = middle;
    }
    const at = low > 0 ? separators[low - 1] : -1;
    return at >= from ? at : -1;
  };

  // Only a complete JSON object gives a quoted authorization field an
  // independent string value. Validate once, even for repeated fields.
  let jsonObject;
  const isJsonObject = () => {
    if (jsonObject === undefined) {
      try {
        jsonObject = original.trimStart().startsWith("{") && JSON.parse(original) !== null;
      } catch {
        jsonObject = false;
      }
    }
    return jsonObject;
  };

  let match;
  let markupIndex = 0;
  while ((match = label.exec(original)) !== null) {
    const start = match.index;
    while (markupIndex < markup.ranges.length && markup.ranges[markupIndex].end <= start) markupIndex += 1;
    const claimed = markup.ranges[markupIndex];
    if (claimed && claimed.start <= start) {
      if (claimed.element) {
        for (const value of elementValues(claimed.element).slice(1)) {
          if (value && value.end > value.start)
            spans.push({ start: value.start, end: value.end, kind: "credential:label" });
        }
      }
      label.lastIndex = claimed.end;
      continue;
    }
    const end = start + match[0].length;
    const segment = segmentAt(segments, start);
    let value = null;

    if (segment && end === segment.close && segment.closed) {
      // A quoted key with blanks only after it is a key when a quoted value comes
      // next (`set "secret"\t"v"`); before an unquoted word it is a search term.
      const after = separatorEnd(segment.close + 1, original.length);
      if (assigns(segment.close + 1, after) || (after > segment.close + 1 && opened.has(after))) {
        const scalar = opened.get(after);
        if (
          kind === "command" &&
          start === segment.open + 1 &&
          match[0].toLowerCase() === "authorization" &&
          scalar &&
          isJsonObject()
        ) {
          const from = skipScheme(after, scalar.close + 1);
          if (from > after) {
            if (from < scalar.close) spans.push({ start: from, end: scalar.close, kind: "credential:label" });
            label.lastIndex = scalar.close + 1;
            continue;
          }
        }
        value = valueAfter(after);
      }
    } else if (segment) {
      value = valueInside(segment, end);
    } else {
      // A label as an element name (`<password>v</password>`, as Maven's
      // settings.xml writes one) takes the element's text.
      const element = elementAt(start, end);
      const closingTag = original[start - 1] === "/" && original[start - 2] === "<";
      const tag = (original[start - 1] === "<" && original[end] === ">") || closingTag;
      if (element) {
        maskElementAttributes(element);
        const values = elementValues(element).filter(Boolean);
        for (const before of values.slice(0, -1)) {
          spans.push({ start: before.start, end: before.end, kind: "credential:label" });
        }
        value = values.at(-1) ?? null;
      } else if (tag) {
        // A tag that opens no element on this line, or a closing tag: what is glued
        // after its `>` is a value (`<password>v`, `<token>=v`, `Enter <password>:
        // v`), as step 2-3 read it. A blank after the `>` is not (`-p<password> -h
        // host`, `Optional<Secret> s`), and a closing tag's name takes nothing else.
        // An opening tag followed by other opening tags holds its value in them
        // (`<password><value>v</value>`).
        const glued = original[end] === ">" && end + 1 < original.length && !/[\s<]/.test(original[end + 1]);
        if (glued) value = valueAfter(separatorEnd(end + 1, original.length, false));
        else if (!closingTag && original[end] === ">") value = childValue(end + 1);
      } else {
        // A quote right after the label that opens nothing -- an apostrophe-like
        // quote in `text` -- belongs to the label, as the anchor's `['"]?` allowed.
        const quoted = (original[end] === "'" || original[end] === '"') && !opened.has(end) ? end + 1 : end;
        // A `>` right after the label is a prompt (`mysql/password> v`), also where
        // it could be a redirection (`cat /etc/password> f`): the two cannot be told
        // apart, and step 2-3 masked both.
        const after = separatorEnd(quoted, original.length);
        if (after > quoted) {
          const header = match[0].toLowerCase() === "authorization" && (start === 0 || /\s/.test(original[start - 1]));
          value = valueAfter(after, header);
        }
      }
    }

    if (value && value.end > value.start) {
      spans.push({ start: value.start, end: value.end, kind: "credential:label" });
      // A label inside a value is read again only when the value is shaped like a
      // label itself: an option (`--key`), a word ending in `:` or `=`, quoted parts
      // or not (`'x'secret:`), or a quoted part with an option named by a label
      // glued after it (`'x'--token`). A plain word that happens to contain a label
      // (`=secret`, `=my_token`, `'x'-my_token`) is the value, and reading it again
      // masked the word after it.
      const last = original[value.end - 1];
      const leadingQuote = opened.get(value.start - 1);
      const optionAfterQuote = leadingQuote !== undefined && labelOptionAt(leadingQuote.close + 1);
      const labelLike = original[value.start] === "-" || last === ":" || last === "=" || optionAfterQuote;
      // A list value is read again from its last item: an item that ends in a
      // label (`S1,secret_key S2`, `S1;keytoken S2`) names the value after it.
      // Never from further on than the value says, though: a label element's
      // child value is read again from the tag, and a separator in the text
      // must not skip the labels in the tags before it
      // (`<password><a token="S">v,x</a>`).
      let separator = labelLike ? -1 : lastListSeparator(value.start, value.end);
      // A quoted item can extend beyond the first blank of a text run.
      // Resume at the item's own separator, outside the quoted scalar.
      if (kind === "text" && separator >= 0) {
        const scalar = segmentAt(segments, separator);
        if (scalar && scalar.open > value.start && scalar.close >= value.end) {
          const previous = lastListSeparator(value.start, scalar.open);
          if (previous >= 0) separator = previous;
        }
      }
      if (!labelLike) {
        const from = separator >= 0 ? Math.min(separator + 1, value.next) : value.next;
        label.lastIndex = Math.max(label.lastIndex, from);
      }
    }
  }
  // Read glued content just as for an ordinary opening label. Do this
  // independently so child tags and subsequent labels still get their turn.
  for (const { at, close } of markup.bodies) {
    if (at >= original.length || /\s/.test(original[at])) continue;
    let from = original[at] === "<" ? textAfterTags(at) : at;
    if (from < 0) continue;
    if (original.startsWith("<![CDATA[", from)) from += 9;
    // A quote that closes here belongs to the text around the element.
    if (closes.has(from)) continue;
    const body = original[at] === "<" ? childValue(at) : valueAt(at);
    if (!body) continue;
    // Stop at the element's closing tag, and where a quote around it closes.
    const around = segmentAt(segments, at);
    let end = close >= 0 ? Math.min(body.end, close) : body.end;
    if (around && around.closed && around.open < at) end = Math.min(end, around.close);
    if (end > body.start) spans.push({ start: body.start, end, kind: "credential:label" });
  }
  return spans;
}

/**
 * Argument values from named clients. This pass only ADDS spans; labels, token
 * shapes and armor still read the original independently. A quoted SQL argument
 * is one word, so `-price` in it cannot become another mysql password flag.
 *
 * Each outer quote is also inspected as a logged command (JSON / `sh -c`). Its
 * inner quote reading is bounded by that outer quote. Encoded quote delimiters
 * are decoded in that view only; boundary offsets map every decision back to
 * the untouched source. Nested logged commands share a budget of four input
 * lengths (UTF-16 units). Exceeding it omits the fragment explicitly, instead
 * of allowing repeated quote decoding to make analysis quadratic.
 *
 * Text can describe a command too (`the mysql client won't ... -pVALUE`), but
 * an unrelated `mkdir -p`, `ssh -p2222` or `sort -u` has no matching client.
 */
function collectArgumentSpans(original, segments, labelAt) {
  const spans = [];
  const client = /(?:^|\/)(mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|redis-cli|curl)$/;
  const embeddedClient = /\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|redis-cli|curl)\b/;
  const ordinaryOptions = {
    curl: new Set([
      "-o",
      "--output",
      "-x",
      "--proxy",
      "-H",
      "--header",
      "-A",
      "--user-agent",
      "-e",
      "--referer",
      "-X",
      "--request",
      "-d",
      "--data",
      "--data-raw",
      "--data-binary",
      "--data-urlencode",
      "--url",
      "-T",
      "--upload-file"
    ]),
    redis: new Set(["-h", "--host", "-p", "--port", "-n", "--dbnum", "-s", "--socket", "--user"]),
    mysql: new Set(["-h", "--host", "-u", "--user", "-P", "--port", "-S", "--socket", "-D", "--database"])
  };

  // Match direct substitutions in one forward walk. Each substitution has its
  // own quote context; an inner quote or ')' cannot close its enclosing quote.
  // JSON/logged quote bodies are visited after decoding below, rather than
  // interpreting their serialization quotes as shell double quotes here.
  const substitutions = (text, reading) => {
    const opened = new Map(reading.map((segment) => [segment.open, segment]));
    const ranges = [];
    const stack = [];
    let quote = "";
    for (let at = 0; at < text.length; at += 1) {
      const ch = text[at];
      if (ch === "\\" && quote !== "'") {
        at += 1;
        continue;
      }
      if (quote === "'") {
        if (ch === quote) quote = "";
        else if (isLineEnd(ch)) quote = "";
        continue;
      }
      if (ch === "$" && text[at + 1] === "(" && text[at + 2] !== "(") {
        stack.push({ open: at, quote, parentheses: 0 });
        quote = "";
        at += 1;
        continue;
      }
      if (quote === '"') {
        if (ch === quote || isLineEnd(ch)) quote = "";
        continue;
      }
      if (ch === "'" || ch === '"') {
        const segment = opened.get(at);
        // Retain the argument lexer's apostrophe treatment in the outer view.
        if (!stack.length && !segment) continue;
        if (!stack.length && ch === '"') {
          let before = at - 1;
          while (before >= 0 && /\s/.test(text[before])) before -= 1;
          if (before < 0 || ":[,".includes(text[before])) {
            at = segment.close - Number(!segment.closed);
            continue;
          }
        }
        quote = ch;
      } else if (stack.length && ch === "(") stack[stack.length - 1].parentheses += 1;
      else if (stack.length && ch === ")") {
        const frame = stack[stack.length - 1];
        if (frame.parentheses) frame.parentheses -= 1;
        else {
          stack.pop();
          quote = frame.quote;
          if (!stack.length) ranges.push({ open: frame.open, close: at });
        }
      }
    }
    return ranges;
  };

  const scan = (text, reading, sourceAt, optionValues = false, shell = null) => {
    const opened = new Map(reading.map((segment) => [segment.open, segment]));
    const closes = new Set(reading.filter((segment) => segment.closed).map((segment) => segment.close));
    const opaque = new Set();
    const add = (from, to) => {
      if (from >= to) return;
      if (opened.has(from) || text[from] === "'" || text[from] === '"') from += 1;
      if (closes.has(to - 1)) to -= 1;
      let start = sourceAt(from);
      const end = sourceAt(to);
      // A continued value must not remove a physical separator from a log.
      for (let index = start; index < end; index += 1) {
        if (!isLineEnd(original[index])) continue;
        if (index > start) spans.push({ start, end: index, kind: "credential:argument" });
        start = index + 1;
      }
      if (end > start) spans.push({ start, end, kind: "credential:argument" });
    };
    const continuationEnd = (at) =>
      text[at] === "\\" && isLineEnd(text[at + 1]) ? at + (text[at + 1] === "\r" && text[at + 2] === "\n" ? 3 : 2) : at;
    const wordQuotes = [];
    const wordEnd = (from) => {
      wordQuotes.length = 0;
      let at = from;
      while (at < text.length) {
        const substitution = shell?.get(at);
        if (substitution !== undefined) {
          at = substitution;
          continue;
        }
        const segment = opened.get(at);
        if (segment) {
          wordQuotes.push(at);
          at = segment.close + Number(segment.closed);
          continue;
        }
        if (text[at] === "\\" && at + 1 < text.length) {
          at = Math.max(at + 2, continuationEnd(at));
          continue;
        }
        if (COMMAND_STOP.test(text[at])) break;
        at += 1;
      }
      return at;
    };
    const credentialFlagAt = (at, active) => {
      const flag = (word) =>
        text.startsWith(word, at) && (at + word.length === text.length || COMMAND_STOP.test(text[at + word.length]));
      // Adjacent-line reading is limited to curl's credential flags. Other
      // clients retain their existing unescaped physical-line boundary.
      if (active === "curl") return flag("-u") || flag("--user") || text.startsWith("--user=", at);
      return false;
    };
    let active = "";
    let pending = "";
    let queryNext = false;
    let ordinaryNext = false;
    let at = 0;
    while (at < text.length) {
      const continued = continuationEnd(at);
      if (continued > at) {
        at = continued;
        continue;
      }
      if (COMMAND_STOP.test(text[at])) {
        if (shell && active && isLineEnd(text[at])) {
          let next = at + (text[at] === "\r" && text[at + 1] === "\n" ? 2 : 1);
          while (text[next] === " " || text[next] === "\t") next += 1;
          if (!credentialFlagAt(next, active)) active = "";
          pending = "";
          queryNext = false;
          ordinaryNext = false;
          at = next;
          continue;
        }
        if (active && !BLANK.test(text[at])) {
          active = "";
          pending = "";
          queryNext = false;
          ordinaryNext = false;
        }
        at += 1;
        continue;
      }
      const from = at;
      const end = wordEnd(from);
      if (ordinaryNext) {
        ordinaryNext = false;
        at = end;
        continue;
      }
      if (pending) {
        let start = from;
        if (pending === "curl") {
          const colon = text.slice(from, end).indexOf(":");
          start = colon >= 0 ? from + colon + 1 : end;
        }
        add(start, end);
        pending = "";
        at = end;
        continue;
      }
      const word = text.slice(from, end);
      // A mysql query is data even when it names mysql itself. Do not inspect
      // its quoted body later as a second command (`SELECT mysql -price ...`).
      // A shell word can join a bare prefix and several quoted segments.
      if (queryNext) {
        for (const open of wordQuotes) opaque.add(open);
        queryNext = false;
        at = end;
        continue;
      }
      const name = client.exec(word.replace(/^(['"])(.*)\1$/, "$2"));
      if (name) active = name[1];
      else if (
        optionValues &&
        active &&
        ordinaryOptions[active === "curl" ? "curl" : active === "redis-cli" ? "redis" : "mysql"].has(word)
      )
        ordinaryNext = true;
      else if (active === "curl" && (word === "-u" || word === "--user")) pending = "curl";
      else if (active === "curl" && word.startsWith("--user=")) {
        const colon = word.indexOf(":", 7);
        if (colon >= 7) {
          add(from + colon + 1, end);
        }
      } else if (active === "redis-cli" && (word === "-a" || word === "--pass")) pending = "redis";
      else if (active && active !== "redis-cli" && active !== "curl" && word.startsWith("-p")) {
        if (word.length === 2) pending = "mysql";
        else {
          add(from + 2, end);
        }
      } else if (active && active !== "redis-cli" && active !== "curl") {
        if (word === "-e" || word === "--execute" || word === "--where") queryNext = true;
        else {
          const prefix = word.startsWith("-e")
            ? 2
            : word.startsWith("--execute=")
              ? 10
              : word.startsWith("--where=")
                ? 8
                : 0;
          if (prefix) for (const open of wordQuotes) opaque.add(open);
        }
      }
      at = end;
    }
    return opaque;
  };

  let remaining = original.length * 4;
  const visitedSubstitutions = new Set();
  const visit = (text, reading, sourceAt) => {
    remaining -= text.length;
    if (remaining < 0) throw new RedactionOmitted("argument_nesting_limit");
    reading ??= lexQuotes(text, "command", labelAt, true);
    const opaque = scan(text, reading, sourceAt);
    // An ordinary option value can itself name another client (`curl -o mysql`).
    // Add a reading that consumes known ordinary option values without replacing
    // the existing reading: prose and nested commands can name further clients.
    // Only the original reading controls recursion/SQL opacity, so this extra
    // pass cannot withdraw its spans or open a previously opaque SQL argument.
    scan(text, reading, sourceAt, true);
    const ranges = text.includes("$(") ? substitutions(text, reading) : [];
    if (ranges.length || /[\r\n]/.test(text)) {
      const shell = new Map(ranges.map((range) => [range.open, range.close + 1]));
      // Hide substitution bodies only from the supplemental quote reading.
      // Offsets and the scanner's input remain those of the untouched source.
      const parts = [];
      let end = 0;
      for (const range of ranges) {
        parts.push(text.slice(end, range.open), "x".repeat(range.close + 1 - range.open));
        end = range.close + 1;
      }
      parts.push(text.slice(end));
      const shellReading = ranges.length ? lexQuotes(parts.join(""), "command", labelAt, true) : reading;
      scan(text, shellReading, sourceAt, true, shell);
      for (const range of ranges) {
        const key = `${sourceAt(range.open)}:${sourceAt(range.close)}`;
        if (visitedSubstitutions.has(key)) continue;
        visitedSubstitutions.add(key);
        const body = text.slice(range.open + 2, range.close);
        if (embeddedClient.test(body)) visit(body, null, (at) => sourceAt(range.open + 2 + at));
      }
    }
    for (const segment of reading) {
      if (opaque.has(segment.open)) continue;
      const body = text.slice(segment.open + 1, segment.close);
      if (!embeddedClient.test(body)) continue;
      // Most quoted commands need no decoding or per-character offset array.
      if (!body.includes("\\")) {
        visit(body, null, (at) => sourceAt(segment.open + 1 + at));
        continue;
      }
      const chars = [];
      const offsets = [];
      // A quoted JSON value (or a whole quoted fragment) has JSON line escapes.
      // A shell's double-quoted string leaves those two-character runs literal.
      let before = segment.open - 1;
      while (before >= 0 && /\s/.test(text[before])) before -= 1;
      const json = text[segment.open] === '"' && (before < 0 || ":[,".includes(text[before]));
      for (let at = segment.open + 1; at < segment.close; at += 1) {
        offsets.push(at);
        const next = text[at + 1];
        if (text[at] === "\\" && (next === "\\" || next === '"' || next === "'")) {
          chars.push(next);
          at += 1;
        } else if (json && text[at] === "\\" && (next === "n" || next === "r" || next === "t")) {
          chars.push(next === "n" ? "\n" : next === "r" ? "\r" : "\t");
          at += 1;
        } else {
          chars.push(text[at]);
        }
      }
      offsets.push(segment.close);
      const inner = chars.join("");
      visit(inner, null, (at) => sourceAt(offsets[at]));
    }
  };
  visit(original, segments, (at) => at);
  return spans;
}

/**
 * The value inside a URL's authority section -- the part after the separator
 * that follows the user name, up to the host boundary. Written as a pattern
 * only; an illustrative example would itself be a literal secret shape, which is
 * what stopped the fifth attempt at this file.
 */
// The slashes are escaped because a bare `/` outside a character class ENDS a
// regex literal: unescaped, this read as the two-character pattern `(:` and
// threw on module evaluation. Loud, and the only reason it was caught.
const URL_AUTHORITY_VALUE = /(:\/\/[^/:@\s]+:)([^/@\s]+)(@)/g;

/**
 * A whole line of base64 with no armor delimiter in sight: a key body pasted
 * without its opening line. This is the only guard covering that shape, so it is
 * not narrowed for public armor's sake -- a certificate body going with it is
 * deliberate over-masking, not a defect.
 *
 * The line may carry one of the prefixes a tool puts in front of a file's lines,
 * the same ones the sed `mask()`'s prefixed catch-all admits: a line number
 * (`cat -n`, `nl`, an editor gutter), `> ` or `| `, `file:12:` from `grep -n`,
 * or a diff's `-`. The prefix stays; only the base64 run is masked. Without it,
 * a key body printed by `cat -n` came through whole.
 *
 * A line number needs a blank or `|`, `:`, `>` after it. Digits are base64
 * characters too, and a prefix that could end anywhere inside a run of digits
 * made a long line of digits that fails the match take quadratic time to fail
 * (measured, 3.6 s at 32,000 characters), and left the leading digits of a
 * base64 line unmasked as if they were a line number. The blanks after the
 * number are read by one quantifier: two adjacent ones (`[ ]+[|:>]?[ ]*`) could
 * split a run of blanks either way, and a line of a number, blanks and no base64
 * took quadratic time to fail (measured, 7.5 s at 32,768 blanks).
 *
 * A blank here is any whitespace that does not end a line for this regex: not CR
 * or LF, and not U+2028 or U+2029 either, because the multiline `^` and `$` treat
 * those two as line ends too. With them counted as blanks, `^` matched after each
 * one in a run of them and every start walked the rest of the run before failing:
 * quadratic (#270, measured 1.4 s at 21,845 characters and 9.4 s at twice that).
 */
const BARE_BASE64_LINE =
  /^([^\S\r\n\u2028\u2029]*(?:[0-9]+(?:[^\S\r\n\u2028\u2029]+(?:[|:>][^\S\r\n\u2028\u2029]*)?|[|:>][^\S\r\n\u2028\u2029]*)|[>|]+[^\S\r\n\u2028\u2029]*|[^\s:]+:[0-9]+:[^\S\r\n\u2028\u2029]*|-)?)([A-Za-z0-9+/=]{32,})[^\S\r\n\u2028\u2029]*$/gm;

/**
 * Collects the span of every credential value, decided against the original.
 *
 * Nothing here consumes text another collector needs: both read the same
 * untouched string, so an armor delimiter cannot be eaten before the range that
 * depends on it, and an anchor word cannot be eaten before the rule that depends
 * on it. Those were two separate leaks with one cause.
 *
 * @param {string} original
 * @param {{ vocabulary?: Vocabulary, kind?: "command" | "text" }} [options]
 * @returns {Span[]}
 */
export function collectCredentialSpans(original, options = {}) {
  // The kind is checked first and the vocabulary defaults to the policy's: a
  // caller that left either out got an empty label pass back, not an error.
  if (!KINDS.includes(options.kind)) {
    throw new TypeError(`collectCredentialSpans needs a kind from KINDS: ${options.kind}`);
  }
  const spans = [];
  const vocabulary = options.vocabulary ?? POLICY_VOCABULARY;

  for (const { kind, source } of vocabulary?.shapes ?? []) {
    // A pattern the caller did not validate is a wiring fault. Skipping it here
    // was wrong: it dropped one rule's worth of coverage with no signal at all,
    // and the count assertion cannot see it because the shape was still lifted.
    // `defaultVocabulary` now compiles every shape up front and refuses, so this
    // throw is the seam for a caller supplying its own vocabulary.
    const shape = new RegExp(source, "g");
    let match;
    while ((match = shape.exec(original)) !== null) {
      if (match[0].length === 0) break;
      spans.push({ start: match.index, end: match.index + match[0].length, kind });
    }
  }

  const url = new RegExp(URL_AUTHORITY_VALUE.source, "g");
  let urlMatch;
  while ((urlMatch = url.exec(original)) !== null) {
    const start = urlMatch.index + urlMatch[1].length;
    spans.push({ start, end: start + urlMatch[2].length, kind: "credential:url" });
  }

  const bare = new RegExp(BARE_BASE64_LINE.source, "gm");
  let bareMatch;
  while ((bareMatch = bare.exec(original)) !== null) {
    const start = bareMatch.index + bareMatch[1].length;
    spans.push({ start, end: start + bareMatch[2].length, kind: "credential:base64-line" });
  }

  // An unclosed quote is NOT a reason to omit the fragment. The shapes that reach
  // it are overwhelmingly benign -- a search for a keyword with a trailing space,
  // a comment describing a rule -- and omitting them blanked 7% of the tracked
  // text files in an earlier measurement, and handed anyone who can place text
  // in a tool result a way to drop the record. The quote lexer reads an unclosed
  // quote instead (see `lexQuotes`).
  // One at a time, not `push(...spans)`: spreading passes every span as an
  // argument, and at about 130,000 of them (1 MiB of short labelled values) the
  // call overflowed the stack, so the whole fragment came back omitted.
  const labels = vocabulary.labels ?? SECRET_LABELS;
  const labelAt = new RegExp(
    labels.length
      ? [...labels]
          .sort((a, b) => b.length - a.length)
          .map(escapeRegExp)
          .join("|")
      : "(?!)",
    "iy"
  );
  const segments = lexQuotes(original, options.kind, labelAt);
  for (const span of collectLabelSpans(original, options.kind, vocabulary, segments)) spans.push(span);
  // Named command snippets keep shell quoting even in prose; the label reader
  // above still uses the fragment kind's YAML/shell distinction unchanged.
  const argumentQuotes = lexQuotes(original, "command", labelAt, true);
  for (const span of collectArgumentSpans(original, argumentQuotes, labelAt)) spans.push(span);
  return spans;
}

/**
 * Every armor delimiter this file can recognise, secret or not.
 *
 * A label is PROTECTED: no credential span may overlap one. This exists because
 * `KEY` is a credential keyword and a space is a separator, so
 * `BEGIN PGP PUBLIC KEY BLOCK` reads as keyword + separator + value `BLOCK-----`
 * to the anchor rule, which masked the label off a public block. Nothing about
 * that depended on the block being secret -- and it is the general form of the
 * PGP private-key finding, which is why widening the armor label to admit
 * ` BLOCK` never reached it: the label was already gone by then.
 *
 * Preserving public formats is therefore a SEPARATE acceptance condition from
 * leaving no secret residue, not a side effect of one. The two are decided from
 * the same original and cannot consume each other.
 *
 * Only the delimiter's own extent is protected, never the line it sits on. A
 * line guard would exempt `-----BEGIN FOO----- token=<secret>`; this does not.
 */
const ARMOR_DELIMITER = /-{4,5} ?(?:BEGIN|END) [A-Z0-9][A-Z0-9 ]*? ?-{4,5}/g;

/**
 * Spans that credential rules must not touch.
 *
 * @param {string} original
 * @returns {Span[]}
 */
export function collectProtectedSpans(original) {
  const spans = [];
  const delimiter = new RegExp(ARMOR_DELIMITER.source, "g");
  let match;
  while ((match = delimiter.exec(original)) !== null) {
    if (match[0].length === 0) break;
    spans.push({ start: match.index, end: match.index + match[0].length, kind: "protected:armor-label" });
  }
  return spans;
}

/**
 * Clips every span back out of the protected regions, rather than discarding it.
 *
 * Dropping the whole span was a leak, and a larger one than the guard was worth.
 * Six classes were measured emitting credential bytes in the clear here while
 * the shipped `sed` masked all of them: a keyword-anchored value butted directly
 * against a begin delimiter (with and without a following body), a value glued
 * to the right of a delimiter whose label ends in a space, two provider shapes
 * whose character class admits a dash so the span runs into the delimiter's own
 * dashes, an all-uppercase provider shape sitting wholly inside a label, and a
 * quoted value holding a delimiter. Every class needs only that the credential
 * touch a delimiter -- and the drop then finished what the walk had started.
 *
 * The comment that used to sit here claimed a delimiter followed by a keyword
 * value was safe. That was true only because of the space between them.
 *
 * Clipping keeps both halves of the decision: the label survives intact, and the
 * credential bytes on either side of it still go.
 *
 * Armor spans are NOT passed through here. A private block's own delimiters sit
 * inside its armor span and are meant to go, so a secret block still loses its
 * label because it was RECOGNISED, not because a keyword ate it.
 *
 * @param {Span[]} spans
 * @param {Span[]} guards
 * @returns {Span[]}
 */
export function withoutProtected(spans, guards) {
  if (guards.length === 0 || spans.length === 0) return spans;
  // Sorted once, then entered by binary search per span. The previous shape
  // asked `guards.some(...)` for every span, which is fine until an input
  // carries many of both: measured at 4.6 s for 1 MiB, 12.2 s for 2 MiB and
  // 48.3 s for 4 MiB of alternating labels and anchors -- roughly 190 s
  // extrapolated to the 8 MiB fragment ceiling, per fragment, with no hook
  // timeout anywhere above it. Everything else in this module measured linear.
  const sorted = [...guards].sort((a, b) => a.start - b.start || a.end - b.end);
  const starts = sorted.map((guard) => guard.start);
  const out = [];

  for (const span of spans) {
    // First guard that could reach into this span. Guards are sorted by start,
    // so the search targets `start` -- but an earlier guard can still extend
    // into the span, so the walk steps back while that is true.
    let lo = 0;
    let hi = starts.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (starts[mid] < span.start) lo = mid + 1;
      else hi = mid;
    }
    let from = lo;
    while (from > 0 && sorted[from - 1].end > span.start) from -= 1;

    // One pass, with a monotone cursor. The previous shape rebuilt the whole
    // `pieces` array once per intersecting guard, so a single span covering G
    // guards cost O(G^2) -- measured at 6.9 s for one quoted value enclosing
    // 50,000 armor delimiters (900 KB), against 0.09 s for the same labels with
    // no enclosing quote. The binary search above fixed only the span-to-first-
    // guard lookup; this is the other half, and it was still quadratic with that
    // half in place.
    //
    // Guards arrive sorted by start and may overlap each other, which the cursor
    // handles: it only ever moves forward, so an overlapping pair contributes one
    // hole rather than two.
    let cursor = span.start;
    for (let index = from; index < sorted.length && sorted[index].start < span.end; index += 1) {
      const guard = sorted[index];
      if (guard.end <= cursor) continue;
      if (guard.start > cursor) {
        out.push({ start: cursor, end: Math.min(guard.start, span.end), kind: span.kind });
      }
      cursor = Math.max(cursor, guard.end);
      if (cursor >= span.end) break;
    }
    if (cursor < span.end) out.push({ start: cursor, end: span.end, kind: span.kind });
  }
  return out;
}

/**
 * @typedef {{ text: string, kind: string }} Fragment
 */

/**
 * Redacts one fragment. The fragment's `kind` must be one of `KINDS`; anything
 * else is omitted, never read as a kind it did not name.
 *
 * @param {Fragment} fragment
 * @param {{ maxBytes?: number, vocabulary?: Vocabulary }} [options]
 * @returns {RedactionResult}
 */
export function redactFragment(fragment, options = {}) {
  if (fragment === null || typeof fragment !== "object" || typeof fragment.text !== "string") {
    return { text: omitted("non_string_input"), status: "omitted", reason: "non_string_input" };
  }
  const original = fragment.text;
  const { syntax, ordinals } = collectFenceSyntaxSpans(original);
  // Credential readers use the untouched original; only rendering normalizes
  // list ordinals, without changing any span index or structural width.
  const rendering = normalizeFenceOrdinals(original, ordinals);
  const omitResult = (reason) => ({ text: omissionWithSyntax(rendering, reason, syntax), status: "omitted", reason });
  if (!KINDS.includes(fragment.kind)) return omitResult("unknown_kind");
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  if (Buffer.byteLength(original, "utf8") > maxBytes) return omitResult("fragment_over_limit");

  try {
    const vocabulary = options.vocabulary ?? POLICY_VOCABULARY;
    const guards = collectProtectedSpans(original);
    // The credential spans are merged before they are clipped. Labels nested in
    // one label-like word each give a span to the same word end, and clipping each
    // of N such spans against the G guards inside them made N x G pieces: quadratic
    // in time and in memory (#270: 2.2 s at 64 KiB, 24 s at 128 KiB, and the process
    // aborted at 256 KiB; a heap that runs out is something no try/catch here can
    // turn into an omission). Clipping is set subtraction,
    // so clipping the union removes exactly what clipping each span removed, and
    // the masked text is the same.
    // Read the full original once per rule. Fence syntax must not suppress
    // credentials on that line or reset a value continuing across the marker.
    const credentials = mergeOverlaps(
      collectCredentialSpans(original, { vocabulary, kind: fragment.kind }),
      original.length
    );
    const spans = [...collectArmorSpans(original), ...withoutProtected(credentials, guards)];
    const merged = mergeOverlaps(spans, original.length);
    // Merge before clipping: N overlapping values crossing G syntax intervals
    // must not create N x G fragments. Only normalized syntax bytes are exempt;
    // info strings and inline/continuation secrets remain eligible for masking.
    return { text: applySpansOnce(rendering, withoutProtected(merged, syntax)), status: "ok" };
  } catch (error) {
    // No fallback to the original text.
    const reason =
      error instanceof RedactionOmitted
        ? error.reason
        : error instanceof RangeError || error instanceof TypeError
          ? "span_contract_violated"
          : "redaction_failed";
    return omitResult(reason);
  }
}
