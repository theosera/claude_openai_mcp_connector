#!/usr/bin/env bash
# ops-logging PostToolUse hook.
# Append "command + intent" of a git / shell / GitHub(MCP) action to the
# terminal-ops-logs repo. Records COMMAND + INTENT ONLY — stdout is never read,
# and token/credential patterns in the command string are masked by mask()
# below (see its comments for the shapes it names and the ones it does not).
# Never blocks the originating tool: always exits 0.
set -euo pipefail

LOG_REPO="${OPS_LOG_REPO:-$HOME/terminal-ops-logs}"
# Log repo not cloned (e.g. out-of-scope web session) → no-op, do not block.
[ -d "$LOG_REPO/.git" ] || exit 0
command -v jq >/dev/null 2>&1 || exit 0

payload="$(cat)"
tool="$(printf '%s' "$payload" | jq -r '.tool_name // empty')"
cwd="$(printf '%s' "$payload" | jq -r '.cwd // empty')"

# --- command + intent per tool kind --------------------------------------
case "$tool" in
  Bash)
    cmd="$(printf '%s' "$payload"  | jq -r '.tool_input.command // empty')"
    intent="$(printf '%s' "$payload" | jq -r '.tool_input.description // ""')"
    ;;
  mcp__github__*)
    # MCP GitHub call has no shell command. Record the tool + a SMALL ALLOWLIST
    # of structural metadata only — never bodies / titles / comments / file
    # contents, which can carry private text or secrets the regex mask cannot
    # catch (keeps the "command + intent only" guarantee).
    safe="$(printf '%s' "$payload" | jq -c '
      (.tool_input // {})
      | {owner, repo, pullNumber, issue_number, branch, base, head, ref, sha,
         path, method, name, tag, state, mergeMethod}
      | with_entries(select(.value != null))' 2>/dev/null || printf '{}')"
    cmd="$tool $safe"
    intent="GitHub MCP operation (args redacted to safe metadata)"
    ;;
  *) exit 0 ;;
esac
[ -n "$cmd" ] || exit 0

# --- secret masking (command string is the only free-text we store) ------
mask() {
  # Every original record runs through all masking rules. A separate F frame
  # carries only a pre-masked syntax skeleton, never original credential text.
  # Final weaving preserves structural fence prefixes/runs while replacing all
  # fence info with MASK. Inline marker runs receive ordinary masking throughout.
  # When CR counts survive, only structural physical segments use the skeleton;
  # if a legacy rule consumed CRs, use the full skeleton to restore structure.
  # That fallback also masks neighboring non-fence segments on the same LF record.
  # Probe a fixed nonsecret whitespace set with the same ambient sed class
  # used by the old cleanup. The C-byte scanner then preserves that locale
  # classification with bounded UTF-8 lookahead instead of widening the class.
  # The same fixed probe preserves ambient case folds for the Unicode letters
  # equivalent to ASCII s/i/k on some supported locales; N input stays untouched.
  local legacy_profile
  legacy_profile="$(printf 'w\302\205\nw\302\240\nw\341\232\200\nw\341\240\216\nw\342\200\200\nw\342\200\201\nw\342\200\202\nw\342\200\203\nw\342\200\204\nw\342\200\205\nw\342\200\206\nw\342\200\207\nw\342\200\210\nw\342\200\211\nw\342\200\212\nw\342\200\250\nw\342\200\251\nw\342\200\257\nw\342\201\237\nw\343\200\200\nw\357\273\277\ns:\305\277\ni:\304\261\ni:\304\260\nk:\342\204\252\n' | sed -En -e 's/^w([[:space:]])$/w\1/p' -e 's/^s:(s)$/s:\1/Ip' -e 's/^i:(i)$/i:\1/Ip' -e 's/^k:(k)$/k:\1/Ip')"
  local CON295_S1_PAREN_PROFILE="$legacy_profile"
  export CON295_S1_PAREN_PROFILE
  # A credential in tool output is usually QUOTED ("access_token": "…",
  # {'api_key':'…'}), and the keyword rule at the bottom cannot see it: it ends
  # the value at whitespace, and a JSON line has none, so it never even starts —
  # the character after the keyword is a quote, not one of `=:` or a space.
  # The two rules below mask the quoted run instead, one per quote character so
  # the closing quote can be required without a back-reference (POSIX ERE has
  # none). The value is escape-aware, or `password: "p@ss\"word"` would end at
  # the ESCAPED quote and leave `word"` in the clear.
  #
  # A closing quote is REQUIRED, and that bound is the point. Without it the
  # value runs to end of line, which is F12's failure in a new place — a rule
  # that runs past its intended end. It bites here because these two hooks mask
  # whole Bash command strings and whole note bodies: `grep -n "token: " src/*.ts`
  # offers the string's CLOSING quote as an opening one, and everything after it
  # would be blanked. Requiring the close costs nothing, because an unterminated
  # value still falls through to the keyword rule below and is masked to
  # whitespace there, exactly as it was before these rules existed.
  #
  # That keyword rule is the fallback that keeps this change from ever masking
  # less than before. (It has changed once since this paragraph was first
  # written: its value class is dash-bounded now, for the marker reason below.
  # The test pins its SHIPPED spelling, not identity with an older one.)
  #
  # `Authorization: <scheme> <credential>` is TWO tokens, and that keyword rule
  # ends its value at the first whitespace: it eats the SCHEME word and leaves
  # the credential in the clear one space to the right of a `***MASKED***`
  # marker, which reads as a successful redaction. `Bearer` was the only shape
  # that escaped, because the dedicated rule above takes the token AFTER the
  # scheme -- which is also why `Bearer` is absent from the scheme list below:
  # that rule fires first, so nothing bearer-shaped ever reaches this one. The
  # rule takes the CREDENTIAL and leaves the scheme word standing, even though
  # the keyword rule below then masks that word too and the note ends up
  # carrying two markers side by side. Consuming the scheme here would read
  # better and measures WORSE: that rule ends its value at whitespace, so
  # `***MASKED***"` is a single token to it and the closing quote of a
  # `curl -H "<header>" <url>` goes with it. The value stops at a quote or a
  # comma as well as at whitespace, so that command keeps its closing quote and
  # its URL -- the same bound, and the same reason, as the quoted-run rules
  # above.
  #
  # The scheme is an ALLOWLIST, not `[A-Za-z][A-Za-z0-9-]*`. A general scheme
  # word turns this into "mask the second word after any keyword", which reaches
  # this note's own UNQUOTED frontmatter (`project:` / `repos: [...]` /
  # `tags: [...]`, masked value by value further down) and leaves the note
  # unparseable for a checkout named after a mask keyword. The list holds the
  # single-opaque-token schemes; an unlisted scheme is left exactly where the
  # keyword rule had it.
  #
  # What keeps the marker intact for the range is the VALUE CLASS, not an
  # address: the scheme rule below carries none. sed applies each `-e` in order
  # to the pattern space AS IT STANDS, so a substitution here can destroy the
  # text a LATER rule's ADDRESS is matched against -- and the PEM range below
  # is addressed on the BEGIN marker. A value class that can cross a five-dash
  # run takes `token: Basic <PEM BEGIN marker>` whole, the range never opens,
  # and the body lines that follow behind a `cat -n` / `> ` / `grep -n` prefix
  # are written out VERBATIM (the prefixed catch-all further down now takes
  # those lines too, which is why the tests silence it when they measure this
  # rule alone). Measured at 54 of 54 (6 scheme spellings x 3 prefixes x 3
  # marker placements) with the plain class, and 0 of 54 with the dash-bounded
  # one. Two things that do NOT fix it: excluding a leading `-` from the value
  # class closes only that one spelling, since a value of `X<PEM BEGIN marker>`
  # starts at `X` and swallows the marker anyway; and moving this rule below
  # the PEM rules disables it outright, because the keyword rule below has
  # already replaced the scheme word with `***MASKED***` by the time it would
  # run. A class that cannot cross `-----` is what holds, and it costs nothing:
  # on such a line the rule still masks the credential up to the dashes.
  #
  # The negated marker address survives on exactly TWO rules: the UNBOUNDED
  # double- and single-quoted halves above, whose value must run to the closing
  # quote and so cannot be dash-bounded -- they skip marker lines instead, and
  # their bounded twins cover those lines. (An earlier version of this
  # paragraph said the address sat on this rule; the tests that count the
  # addressed rules say two, and they are right.)
  #
  # RESIDUE, recorded here rather than left for the next reader to discover: a
  # PARAMETER-LIST scheme closes only PARTLY. A Digest header carries
  # `username=`, `realm=` and `response=` parameters with QUOTED values, and the
  # value class ends at the first `"`, so the `response=` hash stays readable
  # beside the marker -- the very shape this rule closes for the opaque schemes.
  # Dropping `,` from the value class does not help; what stops it is the quote.
  # OAuth 1.0a headers have the same shape. It is unchanged ground rather than
  # new ground (the keyword rule alone masked the scheme word and stopped in the
  # same place), and a test pins it so the marker is never read as more than it
  # is.
  #
  # A PEM key body often arrives with a LINE PREFIX, and the whole-line rule
  # at the bottom sees none of them: `cat -n` writes a line number and a TAB,
  # a quoted transcript writes `> `, `grep -n` writes `file:12:`. (A diff `+` is
  # NOT one of those: `+` is in the base64 alphabet, so a `+`-prefixed body line
  # was already whole-line base64 and was already masked. The tests pin both
  # halves of that, because the wrong half is easy to assume.) So the body is
  # masked INSIDE the marker range, where a long base64 run is key material
  # whatever precedes it on the line.
  #
  # That range SUBSTITUTES runs -- it never blanks a line, and that is the whole
  # design. The session-archive copy of this function masks an ASSEMBLED note
  # that already carries that hook's `~~~~~~` fences (the ops-logging copy masks
  # a command string and folds it to one line afterwards, so no fence of its own
  # is at stake there), and a range that replaces whole lines deletes a CLOSING
  # fence along with the key: blank an odd number of fence lines and the parity
  # of everything after them inverts, and the next tool result is read as
  # top-level prose -- untrusted output promoted to something the operator said.
  # A run substitution cannot reach a fence line at all (no `~` is in the run
  # class), so the note's structure survives whatever the range covers. That is
  # also what makes the bound below safe: with a blanking action, ANY bound -- a
  # line ceiling, a blank line, the very tilde run this range ends at -- can blank
  # a fence line somewhere other than the END marker, and invert the parity of
  # everything after it.
  #
  # The range ends at the END marker, or 100 lines after the BEGIN marker,
  # whichever comes first (2026-09-17; before that it also ended at the next
  # column-0 `~~~` run). The cap is the whole of the bound, and it is worth
  # saying what each half of the old bound did and why it went:
  #
  #   - The cap is a line count, not a fence. The renderer fences tool
  #     results, thinking and tool inputs, and writes assistant and user TEXT
  #     turns at top level; a marker planted in EITHER kind of turn now runs
  #     on through whatever follows -- the next fenced block included -- for
  #     up to 100 lines, substituting every 12+ character run on the way. That
  #     run class is NOT base64: it is every alphanumeric plus `+ / = \`, and
  #     `/` is a member, so a run does not stop at a path separator. It
  #     consumes ordinary twelve-letter words, whole hashes, and a whole
  #     absolute path as a SINGLE run (`/home/runner/work/repo/checkout`).
  #     What replaces them is `***MASKED***`, the same token a genuine
  #     redaction produces, so content destroyed this way reads as routine
  #     hygiene rather than as damage and prompts no one to look at it.
  #     Measured on a note of 30 synthetic `git log` lines and 3 repeated
  #     absolute paths: clean, 0 tokens masked and 30/30 SHAs and 3/3 paths
  #     kept; with ONE 31-byte marker planted, 91 masked and 0/30 and 0/3
  #     kept. That is the cost, taken deliberately -- this range is what masks
  #     a prefixed key body at all -- and the cap is what bounds it: a planted
  #     marker can spoil at most the 100 lines after it, not the rest of the
  #     note. It cannot cost structure, because a substitution never deletes a
  #     line. Tests pin both the reach and the cap.
  #   - The `~~~` terminator is gone because it was content-controlled. Content
  #     is fenced but emitted VERBATIM, so a column-0 tilde run in a tool
  #     result's OWN body closed the range early, and the address was `^~{3,}`,
  #     unanchored at its right end, so even a `~~~ label` the renderer scores
  #     as closing nothing closed it. Plant one between a key's own BEGIN line
  #     and its body and the range closed before the body started: 6 of 6 body
  #     lines leaked behind a `cat -n` prefix -- the construction an attacker
  #     picks, and a Critical review finding on the branch that shipped it.
  #     Removing it fails closed: a key's body is masked whatever the content
  #     around it says, and the prefixed catch-all below takes prefixed body
  #     lines outside any range besides. What was traded for that is the
  #     availability failure the terminator had bounded, and the cap bounds it
  #     instead -- at 100 lines rather than at a line the attacker chooses.
  #   - Why 100: an RSA-4096 key body is about 50 lines and an ed25519 key
  #     under 10, prefix or not, so a real key sits inside the cap with room.
  #     Armor that runs longer (a PGP MESSAGE carrying a file) is base64-only
  #     line by line, and the two whole-line catch-alls below take those lines
  #     with no range at all, so the cap costs it nothing THERE. It does cost
  #     one shape, and a test measures it rather than rounding it away: a
  #     single body longer than the cap behind a prefix the catch-alls do not
  #     admit (a diff `-`, an RSA-8192 body of about 107 lines) keeps its tail.
  #   - How the cap counts, and why it is not a sed range. The first spelling
  #     was nested, `/BEGIN/,+100{ /BEGIN/,/END/ {...} }`, and sed does not
  #     re-check a range's first address while the range is open: a BEGIN
  #     that fell inside a window already open -- the second of two keys in
  #     one `git diff`, or a real key after a bare marker the model quoted --
  #     did not restart the count, the window closed in the middle of that
  #     body, and its remaining `-`-prefixed lines were written out in the
  #     clear (change-scan F1 / F5 on this change, 2026-09-17). So the window
  #     is a COUNTER in the hold space instead: a BEGIN line sets it to `o`,
  #     unconditionally; while it reads `o` plus at most 100 `x`, the line is
  #     masked and one `x` is appended; an END line empties it. Every BEGIN
  #     restarts the 100 lines, and END still closes early, so the cap stays
  #     a ceiling on the reach and not a floor. The `x` command swaps pattern
  #     and hold space, which is why the rule below reads as a dance of
  #     swaps: the counter has to be in the pattern space to be tested, and
  #     the line has to be back there to be masked. Only POSIX sed is used --
  #     hold space, `{}` blocks and interval expressions -- and the CI runner
  #     (GNU) and the operator's shell (BSD) both run the tests, including a
  #     mutation that makes the reset conditional on a closed counter and
  #     watches the planted shape leak exactly the ten lines the scan named.
  #
  # Read the two copies separately here, because this rule replaces something
  # different in each. `archive-session.sh` gains it outright: no input it
  # masked before is masked less. `capture-command.sh` had a whole-line
  # BLANKING range over the same markers, and this trades in both directions
  # at once. It masks LESS inside a block: base64 runs shorter than 12
  # characters -- a final body line of 4 or 8, where roughly one key size in
  # eight lands, at most 6 bytes of the trailing DER field -- plus non-base64
  # header text such as `Proc-Type:` (the whole-line short-run rule below
  # takes the final line since 2026-09-17, so that residue is now runs UNDER
  # 12 that share a line with other text). It also masks MORE,
  # in two ways that are not small: it gains the whole-line base64 catch-all
  # it never had, and it removes an UNBOUNDED failure. The old range had no
  # terminator but the END marker, so under POSIX sed an unterminated marker
  # anywhere in a multi-line command blanked every REMAINING line of the
  # logged command -- a `grep` for the marker text destroyed all 501 lines of
  # a command carrying no key material at all. A run substitution cannot do
  # that, and the line cap gives the range a second way to close. That failure
  # was this copy's alone; the archive copy never had the mode, which is why
  # it is recorded here and not as a general note.
  #
  # The range deliberately does NOT end at a blank line: an RFC 1421 encrypted
  # key writes `Proc-Type:` / `DEK-Info:` headers, then a BLANK LINE, and only
  # then its body -- a blank-line bound would stop exactly where the key material
  # starts.
  #
  # The whole-line rule below stays LAST: it is the catch-all for a body
  # pasted without its markers. `archive-session.sh` already carried it and
  # it is byte-identical there; `capture-command.sh` gains it here. Nothing
  # added above can make it MASK less than before. It does FIRE less often --
  # the in-range rule pre-empts it on lines it would have blanked -- and a
  # pre-empted line is masked just as completely, though not byte-for-byte:
  # this rule replaces the WHOLE line and so drops any surrounding
  # whitespace, where a run substitution keeps it, leaving `  ***MASKED***  `
  # rather than `***MASKED***`. Measured across every whitespace shape this
  # rule accepts, that retained whitespace is the ONLY residue, and no key
  # material survives on either path. The distinction is drawn here rather
  # than left for a reader to trip over.
  #
  # Two rules were added on 2026-09-17 for the two residues measured behind a
  # PREFIX (a `cat -n` number and TAB, a `> ` quote, a `grep -n` file:12:):
  #   * in range, a line that is NOTHING but an optional prefix and a run of 1-11
  #     characters is masked whole. That is a key body's short final line
  #     (`Zg==`), which the 12+ rule leaves as residue. The rule is deliberately
  #     WHOLE-LINE: a run of 1-11 characters embedded in prose stays, because the
  #     range also reaches prose when a marker is planted in an unfenced turn,
  #     and masking the last word of every reached line is the availability
  #     failure this file spent its history avoiding.
  #   * outside any range, a line that is only a prefix and a 32+ run has the
  #     run masked -- the prefixed twin of the bare catch-all below it. This is
  #     what closes the tilde construction above: a `~~~` planted between BEGIN
  #     and the body closes the range, and the body lines then fall to this rule
  #     instead of surviving behind their prefix. Its cost is the prefixed
  #     64-hex line (a `cat -n` over a shasum listing), masked like the bare one.
  #     The action is ANCHORED to the captured prefix, not `s/<run>/.../`:
  #     `/` is in the run class, so a `grep -n` path that is itself a 32+
  #     run of the class (`/home/runner/work/vaultkeys/vaultkeys/id:12:...`)
  #     would be the leftmost match, and the body after `:12:` would be
  #     written out in the clear while the line reads as masked (change-scan
  #     finding on this change, 2026-09-17; pinned with the anchoring taken out).
  #
  # S1 (#230/#232/#234/#249): collect quoted, keyword and credential-argument
  # spans from the original bytes before the legacy substitutions. The byte
  # scanner below unions overlapping ranges, recognizes complete shell words,
  # and carries client/flag context only over backslash-LF continuations. It
  # does not remove physical newlines: PEM counters and archive refence retain
  # their existing record boundaries. There is no client-distance, quote-piece
  # or sentinel-prefix exclusion. Curl -u is scoped to curl; quoted SQL remains
  # one argument and cannot introduce a MySQL -p flag.
  #
  # Unclosed values use the existing whitespace/five-dash fallback extent. They
  # are masked before the compatibility quoted sed rules see them, removing the
  # unclosed escaped-quote input responsible for GNU quadratic behavior. Quote
  # lookup tables also memoize failed closes instead of rescanning suffixes.
  # Armor delimiters are protected during this initial weave so the existing
  # PEM counter still opens/closes. Structural fence metadata is taken BEFORE
  # any S1 changes, and the final weave/refence retain their existing duties.
  #
  # This changes newly written logs only. Historical logs and the separate core
  # are not covered, and copies in other repositories require separate work.
  # #295: after the existing value/armor rules, a streaming tag pass precedes
  # #291s final physical-line substitution. Only a quote after an attribute =
  # opens a quoted value: earlier keyword rules may remove an entire first
  # attribute, including its opening quote. Quoted angles therefore remain in
  # the start tag. This stage retains LF/CR, including inside a value; the
  # final legacy fallback can remove CR within its own bounded match. The
  # syntax weave restores structural separators if that changes segment counts.
  # Each byte enters/leaves the tag array once. Name/attribute/value lookahead
  # strings have fixed maximum lengths; no suffix search or growing tag string
  # is repeated. A new unquoted < abandons an unfinished tag before restarting.
  # Fence metadata never resets markup or credential context. The final weave
  # restores syntax only after every rule has processed the complete input.
  # A start tag may span at most 32 physical lines including its opening line;
  # LF and bare CR advance the count, while CRLF advances it only once. At the
  # attempted 33rd line, emit the candidate unchanged and resume ordinary scans.
  # Buffer a candidate tag, plus direct body text only to its physical line
  # end or next <. A matching close is required before masking that body text.
  # An unrelated next tag or an unclosed element therefore keeps following prose.
  # A tag without > is
  # emitted unchanged; the retained #291 final rule still covers malformed
  # quoted tags that it masked before. Earlier sed rules keep their order.
  # As in #291, all attribute names/values (including lang/class) are masked.
  # XML-like prose in a matching element is also masked. Its following word
  # stays intact. Appending one LF lets awk preserve the preceding sed
  # streams separators, including its final LF choice. C locale scans bytes.
  # Split each physical record once. BSD awk can rescan a complete string inside
  # every substr($0, i, 1), even when length($0) is cached, making long lines
  # quadratic. Empty-separator split is supported by the required GNU/macOS
  # awk implementations (and mawk); no broader POSIX portability is assumed.
  # Normalize NUL before any awk can truncate the rest of its input record.
  # A visible non-whitespace ? keeps both sides without joining fields or
  # turning fence info into closing whitespace. The archive renderer and
  # refence comparisons apply the same mapping before measuring structure.
  # Claude Code session ids: three rules mask a UUID (8-4-4-4-12 hex, the
  # shape of a session id, which also names transcript, scratchpad and
  # background-task output paths), the 8-hex job directory under
  # `/.claude/jobs/` (the id's first eight characters), and the `session_…` id
  # of a session URL. An id is not a credential, but it names one session and
  # must not leave the machine in a log. They are the LAST step of mask():
  # id_rule() in the cleanup awk applies them to what render() writes, after
  # the markup pass and legacy_cleanup(), so no other rule or pass sees their
  # `***MASKED***`. `session_id`, `session_archive` and other short words stay
  # readable.
  { LC_ALL=C tr '\000' '?'; printf '\n'; } | LC_ALL=C awk '
    # S1 takes ranges from original bytes. No rewritten value can erase a later
    # label. Quote and word-end tables are built once, including failed quotes.
    function r2_line_width(at, last,    c, pair, triple) {
      c = original_bytes[at]
      if (c == "\r" || c == "\013" || c == "\014") return 1
      if (at + 1 > last) return 0
      pair = c original_bytes[at + 1]
      if (pair == "\302\205") return 2
      if (at + 2 > last) return 0
      triple = pair original_bytes[at + 2]
      return triple == "\342\200\250" || triple == "\342\200\251" ? 3 : 0
    }
    function r2_tag_tail(at,    end) {
      end = s1_parens[at]
      if (end) s1_range(at + 1, end - 1)
      s1_quoted_paren_tail(at)
    }
    function s1_at(at, text,    j) {
      for (j = 1; j <= length(text); j++) if (original_bytes[at + j - 1] != substr(text, j, 1)) return 0
      return 1
    }
    function s1_range(first, last, suppress) {
      if (first <= last) {
        s1_has_ranges = 1
        if (last == n && !s1_probe_only) s1_tail_start = first
        s1_marks[first]++; s1_marks[last + 1]--
        if (suppress) { s1_suppressed[first]++; s1_suppressed[last + 1]-- }
      }
    }
    function s1_blank_after(at,    j) {
      # Calls advance within each collection pass. Cache the whole nonblank
      # suffix instead of storing a next-blank entry for every input byte.
      if (at >= s1_blank_first && at <= s1_blank_last) return s1_blank_last
      j = at
      while (j <= n && original_bytes[j] !~ /[[:space:]]/) j++
      s1_blank_first = at; s1_blank_last = j
      return j
    }
    BEGIN {
      s1_paren_profile_count = split(ENVIRON["CON295_S1_PAREN_PROFILE"], s1_paren_profile, "\n")
      for (s1_paren_profile_index = 1; s1_paren_profile_index <= s1_paren_profile_count; s1_paren_profile_index++) {
        if (substr(s1_paren_profile[s1_paren_profile_index], 2, 1) == ":") {
          spelling = substr(s1_paren_profile[s1_paren_profile_index], 3)
          s1_keyword_folds[spelling] = substr(s1_paren_profile[s1_paren_profile_index], 1, 1)
          s1_keyword_fold_leads[substr(spelling, 1, 1)] = 1
        }
        if (substr(s1_paren_profile[s1_paren_profile_index], 1, 1) != "w") continue
        s1_paren_blank = substr(s1_paren_profile[s1_paren_profile_index], 2)
        s1_paren_blanks[s1_paren_blank] = 1
        s1_paren_blank_leads[substr(s1_paren_blank, 1, 1)] = 1
      }
    }
    function s1_keyword_blank(at,    c, text) {
      if (at > n) return 0
      c = original_bytes[at]
      if (c ~ /[[:space:]]/) return 1
      # The keyword grammar also accepts these two separators on every host.
      if (c == "\302" && original_bytes[at + 1] == "\240") return 2
      if (c == "\343" && s1_at(at, "\343\200\200")) return 3
      if (!(c in s1_paren_blank_leads)) return 0
      text = c original_bytes[at + 1]
      if (text in s1_paren_blanks) return 2
      text = text original_bytes[at + 2]
      return (text in s1_paren_blanks) ? 3 : 0
    }
    function s1_field_separator(c) {
      return c ~ /^[][(){}<>,;|&=:]$/
    }
    function s1_index_delimited_fields(    i, end, separated) {
      # Index only complete fields in this record. Earlier boundaries share the same word end.
      for (i = n; i >= 1; i--) {
        if (i in s1_field_open) {
          end = s1_words[i]
          separated = 0
        } else if (end && (i in s1_shell_closing)) {
          if (separated && (s1_keyword_blank(i + 1) || s1_field_separator(original_bytes[i + 1])))
            s1_field_end[i] = end
        } else if (end && !separated && !(i in s1_escaped) && s1_field_separator(original_bytes[i])) {
          separated = 1
        }
      }
      s1_fields_indexed = 1
    }
    function s1_keyword_word(at, limit,    c, spelling, word) {
      while (at <= n && length(word) < limit) {
        c = original_bytes[at]
        if (c ~ /^[A-Za-z]$/) { word = word tolower(c); at++; continue }
        if (!(c in s1_keyword_fold_leads)) break
        spelling = c original_bytes[at + 1]
        if (!(spelling in s1_keyword_folds)) spelling = spelling original_bytes[at + 2]
        if (!(spelling in s1_keyword_folds)) break
        word = word s1_keyword_folds[spelling]
        at += length(spelling)
      }
      s1_keyword_word_end = at
      return word
    }
    function s1_paren_blank_after(at,    j, c, width, text) {
      if (at >= s1_paren_blank_first && at <= s1_paren_blank_last) return s1_paren_blank_last
      j = at
      while (j <= n) {
        c = original_bytes[j]
        if (c ~ /[[:space:]]/) break
        if (c in s1_paren_blank_leads) {
          width = blank_width(j, n)
          if (width > 1) {
            text = c original_bytes[j + 1]
            if (width == 3) text = text original_bytes[j + 2]
            if (text in s1_paren_blanks) break
          }
        }
        j++
      }
      s1_paren_blank_first = at; s1_paren_blank_last = j
      return j
    }
    function s1_quoted_paren_tail(at,    end, wordend, first, limit) {
      if (s1_paren_tails[at]) return
      limit = s1_paren_blank_after(at + 1) - 1
      if (s1_has_dash && s1_dash[at + 1] && s1_dash[at + 1] <= limit) limit = s1_dash[at + 1] - 1
      first = 1
      while (at <= limit && original_bytes[at] == "(") {
        end = s1_parens[at]
        if (!end) {
          end = limit
          s1_range(at + 1, end)
          s1_paren_tails[at] = 1
          return
        }
        if (!first) s1_range(at + 1, end - 1 < limit ? end - 1 : limit)
        # Completed suffixes need no second walk when original labels overlap.
        if (s1_paren_tails[at]) return
        s1_paren_tails[at] = 1
        if (end >= limit) return
        first = 0
        at = end + 1
        wordend = s1_words[at]
        if (wordend >= at) {
          if (wordend > limit) wordend = limit
          s1_range(at, wordend)
          at = wordend + 1
        }
      }
    }
    function s1_quoted(at) {
      if (original_bytes[at] != "\"") return s1_single[at + 1]
      if (!s1_fast_tag) return s1_double[at]
      if (s1_raw_quote_record != NR) {
        s1_index_raw_quotes()
        s1_raw_quote_record = NR
      }
      return s1_raw_double[at]
    }
    # Shell single quotes treat backslashes literally; keyword/YAML ranges
    # keep their separate escape-aware/doubled-apostrophe lookup.
    function s1_word_quoted(at) {
      if (at in s1_shell_closing) return 0
      if (original_bytes[at] == "\"") return (at in s1_shell_double) ? s1_shell_double[at] : s1_double[at]
      return s1_shell_single[at]
    }
    function s1_value(first, last,    q) {
      q = original_bytes[first]
      if ((q == "\"" || q == s1_apostrophe) && s1_quoted(first) == last) { first++; last-- }
      else if (q != "\"" && q != s1_apostrophe) {
        while (last >= first && (original_bytes[last] == "\"" || original_bytes[last] == s1_apostrophe)) last--
      }
      s1_range(first, last)
    }
    function s1_fixed(at, kind, prefix, minimum, alphabet, exact,    first, end) {
      if (!s1_at(at, prefix)) return
      first = at + length(prefix)
      end = s1_runend[kind]
      if (end < first) {
        end = first
        while (end <= n && original_bytes[end] ~ alphabet) end++
        s1_runend[kind] = end
      }
      if (end - first >= minimum) s1_range(at, exact ? first + minimum - 1 : end - 1, kind == "gh" || kind == "pat")
    }
    function s1_original_needed() {
      return index($0, "://") || $0 ~ /gh[pousr]_|github_pat_|sk-|AKIA|AIza|xox[baprs]-|[Bb][Ee][Aa][Rr][Ee][Rr][[:space:]]/
    }
    function s1_original_shapes(    i, j, first, end, c, prefix) {
      # This precheck includes every prefix recognized below. An absent prefix
      # skips only this full-record scan, never keyword or client collection.
      if (!s1_original_needed()) return
      split("", s1_runend)
      for (i = 1; i <= n; i++) {
        c = original_bytes[i]
        if (c == "g") {
          if (s1_at(i, "gh") && original_bytes[i + 2] ~ /^[pousr]$/ && original_bytes[i + 3] == "_") {
            prefix = "gh" original_bytes[i + 2] "_"
            s1_fixed(i, "gh", prefix, 20, "[A-Za-z0-9]", 0)
          }
          s1_fixed(i, "pat", "github_pat_", 20, "[A-Za-z0-9_]", 0)
        } else if (c == "s" && original_bytes[i + 1] == "k") s1_fixed(i, "sk", "sk-", 20, "[A-Za-z0-9_-]", 0)
        else if (c == "A") {
          s1_fixed(i, "aws", "AKIA", 16, "[0-9A-Z]", 1)
          s1_fixed(i, "google", "AIza", 35, "[0-9A-Za-z_-]", 1)
        } else if (c == "x" && s1_at(i, "xox") && original_bytes[i + 3] ~ /^[baprs]$/ && original_bytes[i + 4] == "-") {
          prefix = "xox" original_bytes[i + 3] "-"
          s1_fixed(i, "slack", prefix, 10, "[A-Za-z0-9-]", 0)
        }
        if (c == "B" || c == "b") {
          prefix = ""
          for (j = i; j < i + 6; j++) prefix = prefix tolower(original_bytes[j])
          if (prefix == "bearer" && original_bytes[i + 6] ~ /[[:space:]]/) {
            j = i + 6
            while (j <= n && original_bytes[j] ~ /[[:space:]]/) j++
            end = s1_blank_after(j) - 1
            if (s1_has_dash && s1_dash[j] && s1_dash[j] <= end) end = s1_dash[j] - 1
            s1_range(j, end)
          }
        }
        # Read URL userinfo before a keyword substitution can remove its @.
        if (c != ":" || !s1_at(i, "://")) continue
        j = i + 3
        while (j <= n && original_bytes[j] !~ /[\/:@[:space:]]/) j++
        if (original_bytes[j] != ":") continue
        first = ++j
        while (j <= n && original_bytes[j] !~ /[\/@[:space:]]/) j++
        if (j > first && original_bytes[j] == "@") s1_range(first, j - 1, 1)
      }
    }
    # Each newly visited value byte is indexed once for this record.
    function s1_scheme_end(at,    end, stop, i) {
      end = at
      while (end <= n && !(end in s1_scheme_ends) && original_bytes[end] !~ /[[:space:],"\047]/ && !s1_at(end, "-----")) end++
      stop = (end in s1_scheme_ends) ? s1_scheme_ends[end] : end
      for (i = at; i < end; i++) s1_scheme_ends[i] = stop
      return stop
    }
    function s1_plist_text(first, last,    text, i, width) {
      if (first > last || !s1_plist_mode) return
      if (s1_plist_mode == "value") {
        for (i = first; i <= last; i++) {
          if (original_bytes[i] !~ /[\r\013\014\302\342]/ || !(width = r2_line_width(i, last))) continue
          s1_range(first, i - 1)
          i += width - 1; first = i + 1
        }
        s1_range(first, last)
        return
      }
      text = substr($0, first, last - first + 1)
      if (s1_plist_mode == "key" && tolower(text) ~ /token|key|secret|password|passwd|passphrase|pat|authorization|bearer/)
        s1_plist_secret = 1
      else if (s1_plist_mode == "next" && text ~ /[^[:space:]]/) s1_plist_mode = ""
    }
    function s1_plist_tag_done(empty) {
      if (s1_plist_name == "key" && !s1_plist_close && !empty) {
        s1_plist_mode = "key"; s1_plist_secret = 0
      } else if (s1_plist_mode == "key" && s1_plist_close && s1_plist_name == "key") {
        s1_plist_mode = s1_plist_secret ? "next" : ""
      } else if (s1_plist_mode == "next" && !s1_plist_close && !empty) s1_plist_mode = "value"
      else s1_plist_mode = ""
      s1_plist_name = ""
    }
    function s1_plist_escaped_open(at,    first) {
      if (original_bytes[at + 1] != "<") return 0
      first = at
      while (at - first < 3 && original_bytes[first - 1] == " ") first--
      return first == 1 || original_bytes[first - 1] == "\r"
    }
    function s1_plist_ranges(    at, first, c) {
      at = 1
      while (at <= n) {
        if (s1_plist_delimiter != "") {
          first = at
          while (at <= n && !s1_at(at, s1_plist_delimiter)) at++
          if (s1_plist_delimiter == "]]>") s1_plist_text(first, at - 1)
          if (at > n) return
          at += length(s1_plist_delimiter); s1_plist_delimiter = ""
        } else if (s1_plist_name != "") {
          c = original_bytes[at++]
          if (s1_plist_quote != "") {
            if (c == s1_plist_quote) s1_plist_quote = ""
          } else if (c == "\"" || c == s1_apostrophe) s1_plist_quote = c
          else if (c == ">") s1_plist_tag_done(s1_plist_last == "/")
          else if (c == "<") { s1_plist_mode = s1_plist_name = ""; at-- }
          if (c !~ /[[:space:]]/) s1_plist_last = c
        } else if (original_bytes[at] != "<" && !(original_bytes[at] == "\\" && s1_plist_escaped_open(at))) {
          first = at
          while (at <= n && original_bytes[at] != "<" &&
                 !(original_bytes[at] == "\\" && s1_plist_escaped_open(at))) at++
          s1_plist_text(first, at - 1)
        } else {
          if (original_bytes[at] == "\\") at++
          if (s1_at(at, "<![CDATA[")) { s1_plist_delimiter = "]]>"; at += 9; continue }
          if (s1_at(at, "<!--")) { s1_plist_delimiter = "-->"; at += 4; continue }
          at++; s1_plist_close = original_bytes[at] == "/"
          if (s1_plist_close) at++
          first = at
          while (at <= n && original_bytes[at] ~ /[A-Za-z0-9_.:-]/) at++
          s1_plist_name = tolower(substr($0, first, at - first))
          s1_plist_last = s1_plist_quote = ""
          if (s1_plist_name == "") s1_plist_mode = ""
        }
      }
    }

    function s1_keyword_bare_end(at,    end) {
      end = s1_blank_after(at) - 1
      if (s1_has_dash && s1_dash[at] && s1_dash[at] <= end) end = s1_dash[at] - 1
      return end
    }
    function s1_header_tail(at,    quote_end, word, first, last, after, width) {
      quote_end = s1_quoted(at)
      if (!quote_end || original_bytes[quote_end + 1] !~ /^[,}]$/) return
      first = at + 1
      while ((width = s1_keyword_blank(first))) first += width
      word = s1_keyword_word(first, 7)
      if (word !~ /^(basic|bearer|digest|token|apikey|oauth|ssws)$/) return
      first = s1_keyword_word_end
      while ((width = s1_keyword_blank(first))) first += width
      if (first != quote_end) return
      first = quote_end + 2
      while ((width = s1_keyword_blank(first))) first += width
      if (original_bytes[first] == "\"" || original_bytes[first] == s1_apostrophe) {
        last = s1_quoted(first)
        if (last <= first + 1) return
        after = last + 1
        while ((width = s1_keyword_blank(after))) after += width
        if (original_bytes[after] != ":") s1_range(first + 1, last - 1)
      } else {
        last = first
        while (original_bytes[last] ~ /^[A-Za-z0-9_.~+\/-]$/) last++
        if (last > first && original_bytes[last] ~ /^[:=]$/ && !s1_at(last, "://"))
          s1_range(first, last - 1)
      }
    }
    function s1_encoded_keyword(at, after,    first, last, width) {
      if (!s1_at(at - 2, "\\\"") || !s1_at(after, "\\\"")) return
      first = after + 2
      while ((width = s1_keyword_blank(first))) first += width
      if (original_bytes[first] !~ /^[:=]$/) return
      first++
      while ((width = s1_keyword_blank(first))) first += width
      if ((last = s1_encoded_double[first])) s1_range(first + 2, last - 1)
    }
    function s1_keyword(at, in_tag,    j, word, after, first, last, q, scheme, nextword, explicit, assigned, width, last_separator, ambiguous) {
      # Reject non-keyword prefixes before walking a bounded suffix. In
      # particular, a long ordinary word must not repeat fourteen case folds
      # and concatenations at every byte on native BSD awk.
      word = tolower(original_bytes[at] original_bytes[at + 1] original_bytes[at + 2])
      if (word !~ /^(tok|key|sec|pas|pat|aut|bea)$/ && !(original_bytes[at] in s1_keyword_fold_leads) &&
          !(original_bytes[at + 1] in s1_keyword_fold_leads) && !(original_bytes[at + 2] in s1_keyword_fold_leads)) return
      # Preserve the legacy suffix-label coverage too; overlapping ranges are
      # unioned, so an inner label cannot expose part of an outer passphrase.
      word = s1_keyword_word(at, 14)
      j = s1_keyword_word_end
      if (word !~ /^(token|key|secret|password|passwd|passphrase|pat|authorization|bearer)$/) return
      if (!s1_probe_only && original_bytes[j] == "\\") s1_encoded_keyword(at, j)
      if (original_bytes[j] == "\"" || original_bytes[j] == s1_apostrophe) j++
      after = j
      while (j <= n) {
        if (original_bytes[j] == "=" || original_bytes[j] == ":") {
          if (explicit) {
            ambiguous = 1
            if (s1_probe_only) { s1_probe_needed = 1; s1_probe_complex = 1 }
            else s1_range(j, j)
          }
          explicit = 1
          if (original_bytes[j] == "=") assigned = 1
          last_separator = j++
        } else if ((width = s1_keyword_blank(j))) j += width
        else break
      }
      if (j == after) return
      if (j > n || s1_at(j, "-----")) {
        if (last_separator > after && original_bytes[after - 1] != "\"" && original_bytes[after - 1] != s1_apostrophe) {
          if (s1_probe_only) { s1_probe_needed = 1; s1_probe_complex = 1 }
          else s1_range(last_separator, last_separator)
        }
        if (j > n) return
      }
      first = j; q = original_bytes[j]
      if (ambiguous && !s1_probe_only && q != "\"" && q != s1_apostrophe) s1_range(j, s1_keyword_bare_end(j))
      # A keyword that is itself an attribute value (type="password") is
      # not a label for the following attribute. Keep that structural label.
      if (in_tag && s1_keyword_tag_quote && !explicit && (original_bytes[after - 1] == "\"" || original_bytes[after - 1] == s1_apostrophe)) return
      scheme = s1_keyword_word(j, 7)
      nextword = s1_keyword_word_end
      if (scheme ~ /^(basic|digest|token|apikey|oauth|ssws)$/ && s1_keyword_blank(nextword)) {
        if (in_tag && s1_keyword_tag_quote && !s1_probe_only) { s1_tag_quoted_tail(s1_keyword_tag_start, s1_keyword_tag_start); return }
        if (s1_probe_only) { s1_probe_needed = 1; s1_probe_complex = 1; return }
        while ((width = s1_keyword_blank(nextword))) nextword += width
        last = s1_scheme_end(nextword)
        s1_range(nextword, last - 1)
        s1_bare_start = nextword; s1_bare_end = last - 1
        return
      }
      # Probe only the metadata-independent prefix. Any potentially active
      # quoted/outside-tag value keeps the full collector and its guards.
      if (s1_probe_only) {
        if (!in_tag || q == "\"" || q == s1_apostrophe) { s1_probe_needed = 1; s1_probe_complex = 1 }
        else if (!s1_keyword_tag_quote) s1_tag_value_start = j
        else { s1_probe_needed = 1; s1_probe_complex = 1 }
        return
      }
      if (q == "\"" || q == s1_apostrophe) {
        if (!in_tag && word == "authorization") s1_header_tail(j)
        if (s1_shell_closing[j] && word != "passwd" && word != "passphrase") {
          if (!s1_fields_indexed) s1_index_delimited_fields()
          if (j in s1_field_end) s1_range(j, s1_field_end[j])
          # These blank runs are disjoint. The shell-word ends are already indexed.
          nextword = j + 1
          while ((width = s1_keyword_blank(nextword))) nextword += width
          if (nextword > j + 1 || original_bytes[j + 1] ~ /^[;|&)}]$/) {
            # Reuse the quoted-value boundary when the next field is farther along.
            if (original_bytes[nextword] != "\"" && original_bytes[nextword] != s1_apostrophe) nextword = s1_quoted(j)
            if (nextword && s1_word_quoted(nextword)) s1_range(j, s1_words[nextword])
          }
        }
        if (s1_shell_closing[j] && (j == n || original_bytes[j + 1] ~ /^[[:space:];|&)}]$/)) {
          # Only complete label arguments can belong to an empty trailing group.
          if ((word == "passwd" || word == "passphrase") && original_bytes[at - 1] == q &&
              (at == 2 || original_bytes[at - 2] ~ /^[[:space:];|&(]$/) &&
              (q == "\"" ? s1_shell_double[at - 1] : s1_shell_single[at - 1]) == j) {
            s1_empty_label_start[j] = at - 1
            s1_has_empty_label = 1
          }
          return
        }
        last = s1_quoted(j)
        if (last) {
          if (in_tag && original_bytes[last + 1] == "(") r2_tag_tail(last + 1)
          if (in_tag) { s1_tag_quoted_tail(j, j); return }
          # Collect the adjacent closed suffix without changing shell word ends.
          if (original_bytes[last + 1] == "(" && s1_parens[last + 1]) s1_range(last + 2, s1_parens[last + 1] - 1)
          if (original_bytes[last + 1] == "(") s1_quoted_paren_tail(last + 1)
          # Shell values can glue quoted/unquoted pieces and substitutions.
          # JSON/YAML separators end the value instead of joining the next key.
          if (!in_tag && s1_words[j] > last && original_bytes[last + 1] !~ /^[<>]$/ && !s1_at(last + 1, "/>") && (assigned || original_bytes[last + 1] !~ /^[[:space:],;:}\]]$/)) s1_range(j, s1_words[j])
          else s1_range(j + 1, last - 1)
          return
        }
        if (in_tag) { s1_range(j + 1, s1_tag_end(j) - 1); return }
      }
      if (in_tag && q != "\"" && q != s1_apostrophe) {
        if (!s1_keyword_tag_quote) s1_tag_value_start = j
        else s1_tag_quoted_tail(s1_keyword_tag_start, s1_keyword_tag_start)
        return
      }
      # The original bare rule took the leftmost value, then skipped any
      # keyword-looking suffix inside that value. Closing-key quotes belong
      # require a quoted value, including its unmatched-quote fallback.
      if ((at <= s1_bare_end && !explicit && (at == s1_bare_start || original_bytes[at - 1] ~ /[A-Za-z0-9]/)) || ((original_bytes[after - 1] == "\"" || original_bytes[after - 1] == s1_apostrophe) && q != "\"" && q != s1_apostrophe)) return
      # Same fallback extent as the shipped bare rule: whitespace and a run
      # of five dashes stop it. All labels are read before any range is woven.
      last = s1_keyword_bare_end(j)
      s1_range(first, last)
      if (word != "passwd" && word != "passphrase") { s1_bare_start = first; s1_bare_end = last }
    }
    # A trailing label has no value in this command. Keep its closing quote
    # out of the later compatibility match. All other boundaries stay intact.
    function s1_finish_empty_labels(    i, c, empty) {
      if (!s1_has_empty_label) return
      empty = 1
      for (i = n; i >= 1; i--) {
        if (empty && (i in s1_empty_label_start)) {
          s1_range(i, i)
          i = s1_empty_label_start[i]
        } else {
          c = original_bytes[i]
          if (c !~ /[[:space:]]/) empty = c ~ /^[;|&]$/
        }
      }
    }
    function s1_curl_alias(first, last,    j, c, name, suffix) {
      # The final path component may have an image tag or executable suffix.
      # Keep only a bounded basename; walk a long suffix once without a cap.
      s1_alias_name = ""
      for (j = first; j <= last; j++) {
        c = original_bytes[j]
        if (c == "\"" || c == s1_apostrophe) continue
        if (c == "\\" && j < last) c = original_bytes[++j]
        if (c == "/") { name = ""; suffix = 0; continue }
        if (suffix) { if (c !~ /^[A-Za-z0-9_.:@+-]$/) return 0; continue }
        if (name == "curl" && (c == "." || c == ":")) { suffix = c == ":" ? 2 : 1; continue }
        if (length(name) < 8) name = name c
      }
      s1_alias_name = name
      return name == "curl" ? suffix : 0
    }
    function s1_h0_name(first, last,    j, c, word, quote, nextc) {
      # Only literal public command names qualify. Shell single quotes keep
      # backslashes; double quotes remove them only before shell-special bytes.
      for (j = first; j <= last && length(word) < 16; j++) {
        c = original_bytes[j]
        if (quote && c == quote) { quote = ""; continue }
        if (!quote && (c == "\"" || c == s1_apostrophe)) { quote = c; continue }
        if (c == "\\" && quote != s1_apostrophe && j < last) {
          nextc = original_bytes[j + 1]
          if (quote != "\"" || nextc == "$" || nextc == "`" || nextc == "\"" || nextc == "\\") c = original_bytes[++j]
        }
        word = word c
      }
      return quote || j <= last ? "" : word
    }
    function s1_entry_client(first, last,    j, c, name, alias, path) {
      alias = s1_curl_alias(first, last)
      if (alias || s1_alias_name == "curl") return "curl"
      for (j = first; j <= last; j++) {
        c = original_bytes[j]
        if (c == "\"" || c == s1_apostrophe) continue
        if (c == "\\" && j < last) c = original_bytes[++j]
        if (c == "/") { name = ""; path = 1 }
        else if (length(name) < 32) name = name c
      }
      if (name ~ /^(mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)$/) return "mysql"
      if (name == "redis-cli") return name
      if (first > last || (last - first == 1 && (s1_at(first, "\"\"") || s1_at(first, s1_apostrophe s1_apostrophe)))) return "empty"
      return name == "sort" && !path && s1_h0_name(first, last) == "sort" ? "-" : "default-u"
    }
    function s1_container_value_option(option) {
      # Explicit arities: an option operand must never become an image/client.
      # Keep attached operands in their own token and booleans such as --rm free
      # to precede the image. This is a maintained grammar, not CLI discovery.
      return option ~ /^(--add-host|--annotation|--attach|--blkio-weight|--blkio-weight-device|--cap-add|--cap-drop|--cgroup-parent|--cgroupns|--cidfile|--cpu-count|--cpu-percent|--cpu-period|--cpu-quota|--cpu-rt-period|--cpu-rt-runtime|--cpu-shares|--cpus|--cpuset-cpus|--cpuset-mems|--device|--device-cgroup-rule|--device-read-bps|--device-read-iops|--device-write-bps|--device-write-iops|--detach-keys|--dns|--dns-option|--dns-search|--domainname|--entrypoint|--env|--env-file|--expose|--gpus|--group-add|--health-cmd|--health-interval|--health-retries|--health-start-interval|--health-start-period|--health-timeout|--hostname|--io-maxbandwidth|--io-maxiops|--ip|--ip6|--ipc|--isolation|--kernel-memory|--label|--label-file|--link|--link-local-ip|--log-driver|--log-opt|--mac-address|--memory|--memory-reservation|--memory-swap|--memory-swappiness|--mount|--name|--net|--network|--network-alias|--oom-score-adj|--pid|--pids-limit|--platform|--publish|--pull|--restart|--runtime|--security-opt|--shm-size|--stop-signal|--stop-timeout|--storage-opt|--sysctl|--tmpfs|--ulimit|--user|--userns|--uts|--volume|--volume-driver|--volumes-from|--workdir)$/
    }
    function s1_container_short_pending(first, last,    j, c, started, value) {
      # Walk the actual token, not the capped option-name spelling. A long
      # boolean cluster can put its value-taking flag beyond that prefix.
      for (j = first; j <= last; j++) {
        c = original_bytes[j]
        if (c == "\"" || c == s1_apostrophe) continue
        if (c == "\\" && j < last) c = original_bytes[++j]
        if (!started) { started = 1; continue }
        if (value) return 0
        if (c ~ /^[acehlmpuvw]$/) value = 1
      }
      return value
    }
    function s1_container_token(first, last, level,    j, c, word, equal, alias) {
      # Defer entrypoint activation until after the image: container -u/-p
      # still refer to its user/ports, not the entrypoint credentials.
      if (s1_container[level] == 3) { s1_container[level] = 2; return 1 }
      if (s1_container[level] == 4) {
        s1_entrypoint[level] = s1_entry_client(first, last)
        s1_container[level] = 2; return 1
      }
      for (j = first; j <= last && length(word) < 32; j++) {
        c = original_bytes[j]
        if (c == "\"" || c == s1_apostrophe) continue
        if (c == "\\" && j < last) c = original_bytes[++j]
        if (c == "=") { equal = j; break }
        word = word c
      }
      if (s1_container[level] != 5 && substr(word, 1, 1) == "-") {
        if (word == "--") { s1_container[level] = 5; return 1 }
        if (word == "--entrypoint") {
          if (equal) s1_entrypoint[level] = s1_entry_client(equal + 1, last)
          else s1_container[level] = 4
        } else if (s1_container_value_option(word)) {
          if (!equal) s1_container[level] = 3
        } else if (substr(word, 1, 2) != "--") {
          # A value-taking short option consumes the cluster suffix, or one
          # next word when it is last. Earlier boolean flags consume no value.
          if (s1_container_short_pending(first, last)) s1_container[level] = 3
        }
        return 1
      }
      # Explicit nonclient/empty entrypoints override client-looking images.
      # Leave handled false so nested substitutions in operands still run.
      if (s1_entrypoint[level]) {
        s1_h0_public[level] = s1_entrypoint[level] == "-" || s1_entrypoint[level] == "empty"
        s1_h0_image_command[level] = s1_entrypoint[level] == "empty"
        if (!s1_h0_public[level]) s1_clients[level, s1_entrypoint[level]] = 1
        s1_container[level] = 0; delete s1_entrypoint[level]; return 1
      }
      alias = s1_curl_alias(first, last)
      if (alias == 2) { s1_container[level] = 2; return 0 }
      s1_container[level] = 0
      s1_h0_image_command[level] = 1
      return 0
    }
    function s1_curl_value(first, last, colon, redis_url,    j, end) {
      # Redis -u takes a URL, unlike curl -u username:password. Keep only
      # that existing URL host control, and consume a quoted userinfo value
      # through @ even when its password includes whitespace.
      if (redis_url && s1_at(colon, "://")) {
        j = colon + 3
        while (j <= last && original_bytes[j] !~ /[\/:@]/) j++
        if (original_bytes[j] == ":") {
          first = j + 1; end = first
          while (end <= last && original_bytes[end] !~ /[\/@]/) end++
          if (original_bytes[end] == "@") { s1_value(first, end - 1); return }
        }
      }
      s1_value(colon + 1, last)
    }
    function s1_h0_default(level) {
      return s1_h0_active && !s1_h0_public[level]
    }
    function s1_h0_command(first, last, level,    j, c, word) {
      if (!s1_command_start[level] && !s1_h0_image_command[level]) return
      # An explicitly empty entrypoint with only option operands is an
      # existing public control. An actual command is classified afresh.
      if (s1_h0_image_command[level] == 2) { s1_h0_image_command[level] = 1; return }
      if (s1_h0_image_command[level] && s1_h0_public[level]) {
        if (last - first == 1 && s1_at(first, "-u")) { s1_h0_image_command[level] = 2; return }
        if (last - first > 1 && s1_at(first, "-p")) return
      }
      s1_h0_image_command[level] = 0
      word = s1_h0_name(first, last)
      s1_h0_public[level] = word == "sort" || word == "date"
      s1_h0_text[level] = word == "echo" || word == "printf"
    }
    function s1_token(first, last, level,    j, c, word, count, start, finish, colon, client, probe, probe_count, alias, r2_width) {
      # Names have bounded cooked spellings; values keep their full extent.
      word = ""; client = ""; count = 0; s1_handled = 0
      # A container option operand is not its image or an executable. Keep
      # handled false so substitutions inside the operand are still inspected.
      if (s1_container[level] >= 2) {
        if (s1_container_token(first, last, level)) return
        if (s1_h0_image_command[level]) return
      }
      s1_h0_command(first, last, level)
      if (s1_expected[level]) {
        if (s1_expected[level] == "curl") {
          colon = first
          while (colon <= last && original_bytes[colon] != ":") colon++
          if (colon <= last) {
            finish = last
            if (original_bytes[colon + 1] != "\"" && original_bytes[colon + 1] != s1_apostrophe) {
              while (finish > colon && (original_bytes[finish] == "\"" || original_bytes[finish] == s1_apostrophe)) finish--
            }
            s1_curl_value(first, finish, colon, s1_clients[level, "redis-cli"] && !s1_clients[level, "curl"])
          }
        } else s1_value(first, last)
        s1_expected[level] = ""; s1_handled = 1; return
      }
      # The common plain client needs no quote cooking or position table.
      # Expected values above still take priority over a client-shaped value.
      if (last - first == 4 && s1_at(first, "mysql")) {
        s1_clients[level, "mysql"] = 1; s1_handled = 1; return
      }
      # Every flag begins with a cooked dash; every client ends in one of
      # these names. Removing all quotes/backslashes can only add candidates.
      # Probe bounded byte-array ends, never a per-token slice of the record.
      for (j = first; j <= last; j++) {
        c = original_bytes[j]
        if (c != "\"" && c != s1_apostrophe && c != "\\") break
      }
      # An expanded command/command array can name a credential client. An
      # expansion used as an argument to a literal command does not opt it in.
      if (s1_command_start[level] && original_bytes[j] == "$" && original_bytes[j + 1] != "(") {
        s1_clients[level, "curl"] = 1; s1_handled = 1; return
      }
      if (original_bytes[j] != "-" && (s1_command_start[level] || s1_container[level])) {
        alias = s1_curl_alias(first, last)
        if (s1_command_start[level] && s1_alias_name ~ /^(docker|podman)$/) { s1_container[level] = 1; s1_handled = 1; return }
        if (s1_container[level] == 1 && s1_alias_name == "run") { s1_container[level] = 2; s1_handled = 1; return }
        if (alias && (s1_command_start[level] || (alias == 2 && s1_container[level] == 2))) {
          s1_container[level] = 0
          s1_clients[level, "curl"] = 1; s1_handled = 1; return
        }
        if (s1_container[level] == 2) s1_container[level] = 0
      }
      if (j > last || original_bytes[j] != "-") {
        probe = ""; probe_count = 0
        for (j = last; j >= first && probe_count < 12; j--) {
          c = original_bytes[j]
          if (c == "\"" || c == s1_apostrophe || c == "\\") continue
          probe = c probe; probe_count++
        }
        # Keep handled false so nested commands and the depth floor still run.
        if (probe !~ /(curl|mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|redis-cli)$/) return
      }
      for (j = first; j <= last; j++) {
        c = original_bytes[j]
        if (c == "\"" || c == s1_apostrophe) continue
        if (c == "\\" && j < last) c = original_bytes[++j]
        if (c == "\"" || c == s1_apostrophe) continue
        if (count < 32) { s1_positions[++count] = j; word = word c }
        # Preserve the existing word/quote extent while recognizing a client
        # suffix after scalar separators or a complete logical line separator.
        r2_width = r2_line_width(j, last)
        if (r2_width) { client = ""; j += r2_width - 1 }
        else if (c ~ /^[\/<>:{}\[\],=]$/) client = ""
        else if (length(client) <= 32) client = client c
      }
      if (client ~ /^(curl|mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|redis-cli)$/) {
        if (client ~ /^(mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)$/) client = "mysql"
        s1_clients[level, client] = 1; s1_handled = 1; return
      }
      if (word == "--passphrase" || word == "--passwd") { s1_expected[level] = "keyword"; return }
      if (!s1_h0_public[level] && (s1_clients[level, "curl"] || s1_h0_default(level)) && (word == "-u" || word == "-su" || word == "--user")) { s1_expected[level] = "curl"; return }
      # curl -u consumes an attached value; -s is a boolean short option and
      # may precede it in the same word. Other short-option grammars are not
      # guessed here, since an earlier option may itself consume the suffix.
      if (!s1_h0_public[level] && (s1_clients[level, "curl"] || s1_h0_default(level)) && (word ~ /^--user=/ || word ~ /^-s?u./)) {
        start = word ~ /^--user=/ ? s1_positions[7] + 1 : s1_positions[word ~ /^-su/ ? 3 : 2] + 1
        colon = start
        while (colon <= last && original_bytes[colon] != ":") colon++
        if (colon <= last) s1_curl_value(start, last, colon, s1_clients[level, "redis-cli"] && !s1_clients[level, "curl"])
        s1_handled = 1
      }
      if (s1_clients[level, "mysql"] && word ~ /^-p./) {
        s1_value(s1_positions[2] + 1, last); s1_handled = 1
      }
      if (s1_clients[level, "redis-cli"] && (word == "-a" || word == "--pass")) s1_expected[level] = "redis"
    }
    function s1_json_continuation(at) {
      return s1_json_continuations[at]
    }
    function s1_json_separator(at) {
      return s1_json_record && original_bytes[at] == "\\" && !(at in s1_escaped) && original_bytes[at + 1] ~ /^[nrt]$/
    }
    function s1_option_array(first, last,    j) {
      if (original_bytes[first] !~ /^[A-Za-z_]$/ || original_bytes[last] != "=") return 0
      for (j = first + 1; j < last; j++) {
        if (original_bytes[j] == "+" && j == last - 1) continue
        if (original_bytes[j] !~ /^[A-Za-z0-9_]$/) return 0
      }
      return 1
    }
    function s1_argv(at,    first, last, client, option, pending, options_done, used, i, starts, ends) {
      first = at + 1
      while (original_bytes[first] ~ /^[ \t\r]$/) first++
      if (original_bytes[first] != "\"" || !(last = s1_double[first])) return
      client = s1_entry_client(first + 1, last - 1)
      if (client != "mysql" && client != "redis-cli") return
      for (;;) {
        first = last + 1
        while (original_bytes[first] ~ /^[ \t\r]$/) first++
        if (original_bytes[first] == "]") break
        if (original_bytes[first++] != ",") return
        while (original_bytes[first] ~ /^[ \t\r]$/) first++
        if (original_bytes[first] != "\"" || !(last = s1_double[first])) return
        if (options_done) continue
        if (pending) {
          starts[++used] = first + 1; ends[used] = last - 1
          pending = 0
        } else if (last - first == 3 && s1_at(first + 1, "--")) options_done = 1
        else if (client == "mysql" && last - first > 3 && s1_at(first + 1, "-p")) {
          starts[++used] = first + 3; ends[used] = last - 1
        } else if (client == "redis-cli") {
          option = last - first
          pending = (option == 3 && s1_at(first + 1, "-a")) ||
                    (option == 7 && s1_at(first + 1, "--pass"))
        }
      }
      for (i = 1; i <= used; i++) s1_range(starts[i], ends[i])
    }
    function s1_argv_ranges(    i, last) {
      for (i = 1; i <= n; i++) {
        if (original_bytes[i] == "\"" && (last = s1_double[i])) i = last
        else if (original_bytes[i] == "[") s1_argv(i)
      }
    }
    function s1_encoded_password(at, last,    first, close_at, width, tail, word_end) {
      first = at + 2
      while (original_bytes[first] ~ /^[ \t]$/ || s1_at(first, "\\t"))
        first += original_bytes[first] == "\\" ? 2 : 1
      close_at = s1_encoded_double[first]
      width = 2
      if (!close_at) { close_at = s1_encoded_triple[first]; width = 4 }
      if (!close_at || close_at + width - 1 > last) return 0
      s1_range(first + width, close_at - 1)
      tail = close_at + width
      word_end = s1_words[tail]
      if (s1_words[at] > word_end) word_end = s1_words[at]
      if (word_end > last) word_end = last
      if (word_end < tail) return tail - 1
      s1_range(tail, word_end)
      return word_end
    }
    function s1_scan(first, last, level, array_value,    i, j, c, end, qend) {
      # Nested command text (bash -c, ssh, JSON, substitutions) is inspected in
      # its own client context. A credential word is masked whole, including
      # glued shell substitutions. At depth 32, mask the remaining word rather
      # than dropping coverage or allowing unbounded recursive rescanning.
      if (level >= 32) { s1_range(first, last); return }
      if (level) {
        s1_clients[level, "mysql"] = s1_clients[level, "curl"] = s1_clients[level, "redis-cli"] = 0
        s1_expected[level] = ""; s1_command_start[level] = 1; s1_container[level] = 0; delete s1_entrypoint[level]; s1_h0_public[level] = 0; s1_h0_image_command[level] = 0; s1_h0_text[level] = 0
      }
      if (array_value) s1_clients[level, "curl"] = 1
      for (i = first; i <= last; i++) {
        c = original_bytes[i]
        if (s1_json_record && (qend = s1_json_continuation(i))) { i += qend - 1; continue }
        if (s1_json_record && s1_json_separator(i)) {
          if (original_bytes[i + 1] != "t") {
            s1_clients[level, "mysql"] = s1_clients[level, "curl"] = s1_clients[level, "redis-cli"] = 0
            s1_expected[level] = ""; s1_command_start[level] = 1; s1_container[level] = 0; delete s1_entrypoint[level]; s1_h0_public[level] = 0; s1_h0_image_command[level] = 0; s1_h0_text[level] = 0
          }
          i++; continue
        }
        if (c ~ /[[:space:]]/) continue
        if (c ~ /[|;&()]/ || (c ~ /[{}]/ && s1_command_start[level] && (i == last || original_bytes[i + 1] ~ /[[:space:]|;&()]/))) {
          s1_clients[level, "mysql"] = s1_clients[level, "curl"] = s1_clients[level, "redis-cli"] = 0
          s1_expected[level] = ""; s1_command_start[level] = 1; s1_container[level] = 0; delete s1_entrypoint[level]; s1_h0_public[level] = 0; s1_h0_image_command[level] = 0; s1_h0_text[level] = 0; continue
        }
        if (s1_simple) {
          end = i
          while (end < last && original_bytes[end + 1] !~ /[[:space:]|;&()]/) end++
        } else { end = s1_words[i]; if (end > last) end = last }
        # An option array has no executable name to anchor -u to. Give only
        # its body a potential credential-client context, never the next command.
        if (s1_command_start[level] && original_bytes[end + 1] == "(" && s1_option_array(i, end)) {
          qend = s1_parens[end + 1]
          if (!qend) { s1_array_depth = s1_unclosed_parens[end + 1]; s1_array_quote = s1_record_quote }
          s1_scan(end + 2, qend ? qend - 1 : last, level + 1, 1)
          if (!qend) s1_array_expected = s1_expected[level + 1]
          i = qend ? qend : last; s1_command_start[level] = 0; continue
        }
        if (s1_encoded_command && s1_clients[level, "mysql"] && s1_at(i, "-p") &&
            (qend = s1_encoded_password(i, last))) {
          i = qend; s1_command_start[level] = 0
          continue
        }
        s1_token(i, end, level)
        if (!s1_handled && !s1_simple) {
          for (j = i; j <= end; j++) {
            c = original_bytes[j]; qend = 0
            if ((c == "\"" || c == s1_apostrophe) && !(j in s1_escaped)) {
              qend = s1_word_quoted(j)
              if (qend && qend <= end) s1_scan(j + 1, qend - 1, level + 1)
              else if (qend > end && j < end) { s1_scan(j + 1, end, level + 1); j = end }
            } else if (c == "{" && (qend = s1_braces[j])) {
              if (qend <= end) s1_scan(j + 1, qend - 1, level + 1)
            } else if (c == "`" && !(j in s1_escaped)) {
              qend = s1_ticks[j]
              if (qend && qend <= end) s1_scan(j + 1, qend - 1, level + 1)
            } else if (c == "$" && original_bytes[j + 1] == "(" && (!(j in s1_escaped) || s1_literal_substitution[j + 1])) {
              qend = s1_parens[j + 1]
              if (qend && qend <= end) s1_scan(j + 2, qend - 1, level + 1)
              else if (!qend && (s1_unclosed_parens[j + 1] || s1_literal_substitution[j + 1]) && j + 2 <= end) { s1_scan(j + 2, end, level + 1); j = end }
            }
            if (qend && qend <= end) j = qend
          }
        }
        i = end; s1_command_start[level] = 0
      }
    }
    function s1_tag_end(at,    j, qend) {
      if (at >= s1_tag_end_first && at <= s1_tag_end_last) return s1_tag_end_last
      j = at
      while (j <= n) {
        if (original_bytes[j] == ">") break
        if ((original_bytes[j] == "\"" || original_bytes[j] == s1_apostrophe) && (qend = s1_quoted(j))) j = qend
        j++
      }
      s1_tag_end_first = at; s1_tag_end_last = j
      return j
    }
    function s1_tag_word_end(first, limit,    j, qend) {
      if (first >= s1_tag_word_first && first <= s1_tag_word_last) return s1_tag_word_last
      j = first
      while (j < limit) {
        if (original_bytes[j] ~ /[[:space:]|;&()]/) break
        if (original_bytes[j] == "\"" && (qend = s1_quoted(j))) j = qend
        j++
      }
      s1_tag_word_first = first; s1_tag_word_last = j - 1
      return j - 1
    }
    function s1_tag_dash(first, last,    i, c, qend, cap) {
      # Reuse a whole word result for labels inside its quoted pieces. Each
      # new uncached walk stops at the next bare boundary, and jumps quotes
      # with the existing close table instead of rescanning their contents.
      if (first >= s1_tag_dash_first && last <= s1_tag_dash_last && (!s1_tag_dash_cap || s1_tag_dash_cap >= first)) return s1_tag_dash_cap
      i = first
      while (i <= last) {
        c = original_bytes[i]
        if (c == "\"" || c == s1_apostrophe) {
          qend = s1_quoted(i)
          if (!qend || qend > last) break
          i = qend + 1; continue
        }
        if (c == "-" && s1_at(i, "-----")) { cap = i; break }
        i++
      }
      s1_tag_dash_first = first; s1_tag_dash_last = last; s1_tag_dash_cap = cap
      return cap
    }
    function s1_tag_quoted_tail(first, quote,    last, tag_end, qend, cap) {
      # Cover every glued quoted/unquoted piece while retaining the tag end
      # needed by later HTML input rules. Boundaries are cached/table lookups.
      tag_end = s1_tag_end(first); qend = s1_quoted(quote)
      last = !qend ? tag_end - 1 : (s1_fast_tag ? s1_tag_word_end(first, tag_end) : s1_words[first])
      if (last >= tag_end) last = tag_end - 1
      # A bare boundary cannot cut any glued quoted piece. Conversely a later
      # outside boundary still keeps its public suffix. Armor is protected
      # separately before keyword collection.
      cap = s1_has_dash ? s1_tag_dash(first, last) : 0
      if (cap && cap <= last) last = cap - 1
      # The compatibility keyword pass must retain its quote boundary rather
      # than treating the replacement plus the closing angle as one bare value.
      if (!s1_fast_tag) {
        s1_protect[quote]++; s1_protect[quote + 1]--
        if (qend && qend <= last) { s1_protect[qend]++; s1_protect[qend + 1]-- }
      }
      if (s1_fast_tag) {
        if (first <= last) {
          if (s1_fast_count && first < s1_fast_first[s1_fast_count]) s1_fast_ordered = 0
          s1_has_ranges = 1
          s1_fast_first[++s1_fast_count] = first; s1_fast_last[s1_fast_count] = last; s1_fast_compact[s1_fast_count] = tag_end > n
        }
        if (s1_fast_quotes && quote < s1_fast_quote[s1_fast_quotes]) s1_fast_ordered = 0
        s1_fast_quote[++s1_fast_quotes] = quote
        if (qend && qend <= last) s1_fast_quote[++s1_fast_quotes] = qend
      }
      if (!s1_fast_tag) s1_range(first, last)
    }
    function s1_keywords(probe,    i, c, covered, in_tag, tag_quote, tag_quote_start) {
      s1_probe_only = probe; s1_probe_needed = 0; s1_tag_value_start = 0
      if (probe) { s1_probe_tag = 0; s1_probe_complex = 0 }
      s1_tag_end_first = n + 1; s1_tag_end_last = 0
      s1_tag_dash_first = n + 1; s1_tag_dash_last = 0; s1_tag_dash_cap = 0
      for (i = 1; i <= n; i++) {
        c = original_bytes[i]
        # Retain the legacy bare-value quote coverage only inside a tag.
        # Observe the next quote in this same streaming pass: plain attribute
        # records keep the fast path, with no repeated suffix lookahead.
        if (s1_tag_value_start && i >= s1_tag_value_start) {
          if (!in_tag || c == ">" || c ~ /[[:space:]]/ || (c == "-" && s1_at(i, "-----"))) s1_tag_value_start = 0
          else if (c == "\"" || c == s1_apostrophe) {
            if (probe) { s1_probe_needed = 1; s1_probe_tag = 1 }
            if (!probe || probe == 2) s1_tag_quoted_tail(s1_tag_value_start, i)
            s1_tag_value_start = 0
          }
        }
        if (in_tag) {
          if (tag_quote) { if (c == tag_quote) tag_quote = "" }
          else if (c == "\"" || c == s1_apostrophe) { tag_quote = c; tag_quote_start = i }
          else if (c == ">") in_tag = 0
        } else if (c == "<" && original_bytes[i + 1] ~ /[A-Za-z\/!?]/) in_tag = 1
        if (i in s1_suppressed) covered += s1_suppressed[i]
        if (!covered && ((c ~ /[tTkKsSpPaAbB]/ && (tolower(c original_bytes[i + 1]) ~ /^(to|ke|se|pa|au|be)$/ ||
            (original_bytes[i + 1] in s1_keyword_fold_leads))) || (c in s1_keyword_fold_leads))) { s1_keyword_tag_quote = tag_quote; s1_keyword_tag_start = tag_quote_start; s1_keyword(i, in_tag) }
        if (probe && s1_probe_complex) break
      }
      s1_probe_only = 0
      if (probe) s1_fast_tag = s1_probe_tag && !s1_probe_complex
      return s1_probe_needed
    }
    function s1_prepare_bytes() {
      if (!s1_bytes_ready) {
        split($0, original_bytes, "")
        s1_bytes_ready = 1
      }
    }
    function s1_index_raw_quotes(    count, fields, i, at, previous) {
      split("", s1_raw_double)
      count = split($0, fields, /"/)
      for (i = 1; i < count; i++) {
        at += length(fields[i]) + 1
        if (previous) s1_raw_double[previous] = at
        previous = at
      }
    }
    function s1_can_skip_collection(    probe, needed) {
      # Quote-only records have no recursion beyond one double-quoted span.
      # Exclude live continuation state and every possible token/flag family.
      if (s1_h0_active || s1_continued || s1_array_depth || s1_container[0] || s1_has_single || index($0, "\\") || $0 ~ /[`$(){}]/ || s1_original_needed() || s1_expected[0] || s1_clients[0, "mysql"] || s1_clients[0, "curl"] || s1_clients[0, "redis-cli"]) return 0
      if (index($0, "----")) return 0
      probe = $0
      gsub(/"/, "", probe)
      if (probe ~ /curl|mysql|mariadb|redis-cli|--passphrase|--passwd|--?u/) return 0
      # A keyword must start with one of these prefixes or a locale-folded byte.
      if ($0 !~ /[^\001-\177]|[tT][oO][kK]|[kK][eE][yY]|[sS][eE][cC]|[pP][aA][sStT]|[aA][uU][tT]|[bB][eE][aA]/) return 1
      # Provisional ranges are committed only after the complete probe.
      s1_prepare_bytes()
      s1_fast_tag = 1
      s1_tag_word_first = n + 1; s1_tag_word_last = 0
      needed = s1_keywords(2)
      if (!s1_fast_tag) {
        split("", s1_marks); split("", s1_protect); s1_has_ranges = 0
      }
      return !needed
    }
    function s1_emit(    i, active, protected, masked, chunk, range, first, last, cursor, point, nextquote, at, compact) {
      # With no selected range, weaving would emit the unchanged record.
      # Keep every scan/state update above and every downstream masker intact.
      if (!s1_has_ranges) { printf "%s", $0; return }
      if (s1_fast_tag && s1_fast_ordered) {
        # F6 starts and protected quotes are recorded in stream order. Merge
        # their ranges and skip masked bytes; use the original byte array for
        # literal output, never repeated substr() calls over the whole record.
        # Reuse one marker across protected quotes only in a tag that has
        # no terminator on this physical record; retain every original quote.
        cursor = 1; nextquote = 1
        for (range = 1; range <= s1_fast_count; range++) {
          first = s1_fast_first[range]; last = s1_fast_last[range]; compact = s1_fast_compact[range]
          while (range < s1_fast_count && s1_fast_first[range + 1] <= last + 1) {
            range++
            compact = compact && s1_fast_compact[range]
            if (s1_fast_last[range] > last) last = s1_fast_last[range]
          }
          for (i = cursor; i < first; i++) {
            chunk = chunk original_bytes[i]
            if (length(chunk) >= 256) { printf "%s", chunk; chunk = "" }
          }
          at = first; masked = 0
          while (nextquote <= s1_fast_quotes && s1_fast_quote[nextquote] <= last) {
            point = s1_fast_quote[nextquote++]
            if (point < at) continue
            if (point > at && (!compact || !masked)) { chunk = chunk "***MASKED***"; masked = 1 }
            chunk = chunk original_bytes[point]; at = point + 1
            if (length(chunk) >= 256) { printf "%s", chunk; chunk = "" }
          }
          if (at <= last && (!compact || !masked)) chunk = chunk "***MASKED***"
          cursor = last + 1
          if (length(chunk) >= 256) { printf "%s", chunk; chunk = "" }
        }
        for (i = cursor; i <= n; i++) {
          chunk = chunk original_bytes[i]
          if (length(chunk) >= 256) { printf "%s", chunk; chunk = "" }
        }
        printf "%s", chunk
        return
      }
      if (s1_fast_tag) {
        for (range = 1; range <= s1_fast_count; range++) {
          first = s1_fast_first[range]; last = s1_fast_last[range]
          s1_marks[first]++; s1_marks[last + 1]--
        }
        for (range = 1; range <= s1_fast_quotes; range++) {
          point = s1_fast_quote[range]
          s1_protect[point]++; s1_protect[point + 1]--
        }
      }
      # A range covering the rest of the record needs just one marker.
      # Protected bytes still require the complete weave.
      if (s1_tail_start) for (point in s1_protect) { s1_tail_start = 0; break }
      for (i = 1; i <= n; i++) {
        if (i in s1_marks) active += s1_marks[i]
        if (i in s1_protect) protected += s1_protect[i]
        if (active && !protected) {
          if (!masked) chunk = chunk "***MASKED***"
          if (i == s1_tail_start) break
          masked = 1
        } else { chunk = chunk original_bytes[i]; masked = 0 }
        if (length(chunk) >= 256) { printf "%s", chunk; chunk = "" }
      }
      printf "%s", chunk
    }
    function s1_collect(    i, j, c, q, slash, ending, active, masked, protected, chunk, size, last, label, previous, tick, top, open, brace_top, shell_next, group_quote, group_quote_start, next_double, array_record, slash_run, slash_first, next_encoded_double, next_encoded_triple) {
      s1_has_ranges = s1_tail_start = 0
      s1_probe_only = 0; s1_fast_tag = 0
      split("", s1_fast_first); split("", s1_fast_last); split("", s1_fast_quote); split("", s1_fast_compact)
      s1_fast_count = 0; s1_fast_quotes = 0; s1_fast_ordered = 1
      s1_json_record = $0 ~ /^[[:space:]]*[{][[:space:]]*"/
      s1_encoded_command = index($0, "-p") && index($0, "\\\"") &&
                           (s1_json_record || $0 ~ /^[[:space:]]*(\[[[:space:]]*)?"/)
      array_record = s1_array_depth
      split("", s1_marks); split("", s1_protect); split("", s1_suppressed)
      split("", s1_double); split("", s1_encoded_double); split("", s1_encoded_triple); split("", s1_single); split("", s1_words)
      split("", s1_empty_label_start); s1_has_empty_label = 0
      split("", s1_paren_tails); split("", s1_scheme_ends)
      s1_paren_blank_first = n + 1; s1_paren_blank_last = 0
      split("", s1_escaped); split("", s1_dash); split("", s1_json_continuations); split("", s1_literal_newlines)
      s1_h0_active = index($0, "-u") || index($0, "-su")
      split("", s1_ticks); split("", s1_parens); split("", s1_stack)
      split("", s1_unclosed_parens); split("", s1_literal_substitution)
      split("", s1_field_open); split("", s1_field_end); s1_fields_indexed = 0
      split("", s1_shell_single); split("", s1_shell_double)
      split("", s1_group_quotes); split("", s1_group_quote_starts); split("", s1_shell_closing)
      split("", s1_braces); split("", s1_brace_stack); s1_bare_end = 0
      s1_apostrophe = sprintf("%c", 39)
      s1_has_dash = index($0, "-----")
      s1_has_single = index($0, s1_apostrophe)
      s1_plist_needed = s1_plist_mode != "" || s1_plist_name != "" || s1_plist_delimiter != "" || (s1_has_angle && $0 ~ /<[kK][eE][yY]([[:space:]>]|$)/)
      # Without quote/escape/group bytes, forward word boundaries need no
      # dense end table, and there can be no nested command to discover.
      s1_simple = !s1_has_single && $0 !~ /["\\`$(){}]/
      # Continuation carries context without removing LF (archive refence and
      # PEM counters still see the same physical records). Ordinary LF resets.
      if (!s1_continued) { split("", s1_clients); split("", s1_expected); split("", s1_container); split("", s1_entrypoint); split("", s1_h0_public); split("", s1_h0_image_command); split("", s1_h0_text); s1_command_start[0] = 1 }
      if (array_record) { s1_clients[0, "curl"] = 1; s1_expected[0] = s1_array_expected }
      # Proven inactive S1 records still pass through all downstream maskers.
      if (!s1_plist_needed && s1_can_skip_collection()) { s1_continued = 0; printf "%s", $0; return }
      # This preflight proved that only unquoted tag tails need S1 work.
      # Keep the same keyword/range guards, with sparse quote metadata only.
      if (s1_fast_tag) {
        s1_continued = 0
        s1_emit()
        return
      }
      s1_prepare_bytes()
      if (index($0, "\\")) for (i = 1; i <= n; i++) {
        if (slash) s1_escaped[i] = 1
        if (original_bytes[i] == "\\") {
          if (!slash_run) slash_first = i
          slash_run++; slash = !slash
        } else {
          # tojson encodes a shell continuation as 3 (mod 4) backslashes
          # followed by n, or r+\n. Classify the run only once at its start.
          if (s1_json_record && slash_run % 4 == 3 && original_bytes[i] ~ /^[nr]$/) {
            if (original_bytes[i] == "n") s1_json_continuations[slash_first] = slash_run + 1
            else if (original_bytes[i + 1] == "\\" && original_bytes[i + 2] == "n") s1_json_continuations[slash_first] = slash_run + 3
          } else if (slash_run && original_bytes[i] == "n" && s1_at(i + 1, "curl")) s1_literal_newlines[i] = 1
          slash_run = 0; slash = 0
        }
      }
      ending = n
      if (ending && original_bytes[ending] == "\r") ending--
      s1_continued = ending && original_bytes[ending] == "\\" && !(ending in s1_escaped)
      if (s1_continued) ending--
      # Only encoded commands and labels with a separator consult the
      # encoded quote table. Ordinary quote matching is independent of it.
      s1_need_encoded = s1_encoded_command || $0 ~ /[:=]/
      if (s1_has_dash || s1_has_single || index($0, "\"") || index($0, "`")) for (i = n; i >= 1; i--) {
        c = original_bytes[i]
        if (s1_has_dash) s1_dash[i] = c == "-" && s1_at(i, "-----") ? i : s1_dash[i + 1]
        if (c == s1_apostrophe) { s1_shell_single[i] = shell_next; shell_next = i }
        if (c == "`" && !(i in s1_escaped)) { s1_ticks[i] = tick; tick = i }
        # Both consumers query actual quote positions. Keep their next close
        # only there, including escaped quotes, and memoize a missing close as 0.
        if (c == "\"") {
          s1_double[i] = next_double
          if (!(i in s1_escaped)) { next_double = i; next_encoded_double = next_encoded_triple = 0 }
          else if (s1_need_encoded && original_bytes[i - 2] != "\\") {
            s1_encoded_double[i - 1] = next_encoded_double
            next_encoded_double = i - 1
          } else if (s1_encoded_command && original_bytes[i - 4] != "\\") {
            s1_encoded_triple[i - 3] = next_encoded_triple
            next_encoded_triple = i - 3
          }
        }
        if (s1_has_single) {
          if (c == s1_apostrophe && !(i in s1_escaped)) {
            s1_single[i] = original_bytes[i + 1] == s1_apostrophe ? s1_single[i + 2] : i
          } else s1_single[i] = s1_single[i + 1]
        }
      }
      # Build group ends with shell quote state. $() starts a command even
      # inside double quotes; single quotes and escaped bytes remain literal.
      if (array_record) group_quote = s1_array_quote
      if (!s1_simple) for (i = 1; i <= ending; i++) {
        c = original_bytes[i]
        if (group_quote_start && c == group_quote) s1_field_open[group_quote_start] = 1
        if (group_quote == s1_apostrophe) {
          if (c == "$" && original_bytes[i + 1] == "(") s1_literal_substitution[i + 1] = 1
          if (c == s1_apostrophe) { s1_shell_single[group_quote_start] = i; s1_shell_closing[i] = 1; group_quote = ""; group_quote_start = 0 }
          continue
        }
        if (c == "\\") { i++; continue }
        if (c == "$" && original_bytes[i + 1] == "(") {
          s1_stack[++top] = i + 1; s1_group_quotes[top] = group_quote
          s1_group_quote_starts[top] = group_quote_start
          group_quote = ""; group_quote_start = 0; i++; continue
        }
        if (group_quote == "\"") {
          if (c == "\"") { s1_shell_double[group_quote_start] = i; s1_shell_closing[i] = 1; group_quote = ""; group_quote_start = 0 }
          continue
        }
        if (c == "\"" || c == s1_apostrophe) { group_quote = c; group_quote_start = i; continue }
        if (c == "(") { s1_stack[++top] = i; s1_group_quotes[top] = ""; s1_group_quote_starts[top] = 0 }
        else if (c == ")") {
          if (top) {
            open = s1_stack[top]; group_quote = s1_group_quotes[top]
            group_quote_start = s1_group_quote_starts[top--]; s1_parens[open] = i
          } else if (array_record && s1_array_depth) s1_array_depth--
        }
        if (c == "{") s1_brace_stack[++brace_top] = i
        else if (c == "}" && brace_top) { open = s1_brace_stack[brace_top--]; s1_braces[open] = i }
      }
      if (array_record && s1_array_depth) s1_array_depth += top
      s1_record_quote = group_quote
      if (array_record) s1_array_quote = s1_array_depth ? group_quote : ""
      for (i = 1; i <= top; i++) s1_unclosed_parens[s1_stack[i]] = top - i + 1
      if (!s1_simple) s1_words[ending + 1] = ending
      if (!s1_simple) for (i = ending; i >= 1; i--) {
        c = original_bytes[i]
        if (c == "$" && original_bytes[i + 1] == "(" && !(i in s1_escaped)) {
          j = s1_parens[i + 1]; s1_words[i] = j ? s1_words[j + 1] : ending
        } else if (c == "{" && (j = s1_braces[i])) s1_words[i] = s1_words[j + 1]
        else if (c == "`" && !(i in s1_escaped) && (j = s1_ticks[i])) s1_words[i] = s1_words[j + 1]
        else if (c ~ /[[:space:]|;&()]/) s1_words[i] = i - 1
        else if (s1_json_record && (s1_json_separator(i) || s1_json_continuation(i))) s1_words[i] = i - 1
        else if (c == "\\" && i < ending) s1_words[i] = s1_words[i + 2]
        else if ((c == "\"" || c == s1_apostrophe) && (j = s1_word_quoted(i)) && j <= ending) s1_words[i] = s1_words[j + 1]
        else s1_words[i] = s1_words[i + 1]
      }
      # Keep armor syntax available to the existing bounded PEM counter, even
      # when a labelled quoted value includes its opening/closing delimiter.
      # Four dashes retain the RFC4716 spelling as well as five-dash armor.
      if (index($0, "----")) for (i = 1; i <= n; i++) {
        if (original_bytes[i] != "-") continue
        if (s1_at(i, "-----BEGIN ") || s1_at(i, "-----END ")) {
          j = i + (s1_at(i, "-----BEGIN ") ? 11 : 9); label = ""
          while (j <= n && original_bytes[j] ~ /[A-Z0-9 ]/) {
            label = label original_bytes[j]; if (length(label) > 21) label = substr(label, 2); j++
          }
          if (s1_at(j, "-----") && (label ~ /PRIVATE KEY$/ || label == "PGP MESSAGE" || label == "PGP PRIVATE KEY BLOCK")) {
            s1_protect[i]++; s1_protect[j + 5]--; i = j + 4
          }
        } else if (s1_at(i, "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----") || s1_at(i, "---- END SSH2 ENCRYPTED PRIVATE KEY ----")) {
          last = i + (s1_at(i, "---- BEGIN") ? 42 : 40)
          s1_protect[i]++; s1_protect[last]--; i = last - 1
        }
      }
      s1_blank_first = n + 1; s1_blank_last = 0
      s1_original_shapes()
      s1_scan(1, ending, 0)
      if (index($0, "[") && $0 ~ /mysql|mariadb|redis-cli/) s1_argv_ranges()
      if (array_record) s1_array_expected = s1_array_depth ? s1_expected[0] : ""
      # Renderer fences end a shell fragment even when its array was unclosed.
      # Do not let that fragment opt later ordinary commands into -u masking.
      if (any_fence && (array_record || s1_array_depth)) {
        s1_array_depth = 0; s1_array_quote = ""; s1_array_expected = ""
        split("", s1_clients); split("", s1_expected); split("", s1_container); split("", s1_entrypoint); split("", s1_h0_public); split("", s1_h0_image_command); split("", s1_h0_text)
        s1_continued = 0; s1_command_start[0] = 1
      }
      s1_blank_first = n + 1; s1_blank_last = 0
      if (s1_plist_needed) s1_plist_ranges()
      s1_keywords(0)
      s1_finish_empty_labels()
      s1_emit()
    }
    # Byte widths for the renderer closing-whitespace union. Only a wholly
    # whitespace suffix is structural; a partial UTF-8 sequence never matches.
    function blank_width(at, last,    c, pair, triple) {
      if (at > last) return 0
      c = original_bytes[at]
      if (c == " " || c == "\t" || c == "\013" || c == "\014") return 1
      if (at + 1 > last) return 0
      pair = c original_bytes[at + 1]
      if (pair == "\302\205" || pair == "\302\240") return 2
      if (at + 2 > last) return 0
      triple = pair original_bytes[at + 2]
      if (triple == "\341\232\200" || triple == "\341\240\216" || triple == "\342\200\250" || triple == "\342\200\251" || triple == "\342\200\257" || triple == "\342\201\237" || triple == "\343\200\200" || triple == "\357\273\277") return 3
      if (pair == "\342\200" && index("\200\201\202\203\204\205\206\207\210\211\212", original_bytes[at + 2])) return 3
      return 0
    }
    function structural(first, last,    j, c, count, container, spaces, end, width, k) {
      j = first
      while (j <= last) {
        c = original_bytes[j]
        width = blank_width(j, last)
        if (width) {
          if (!container) { if (c != " ") spaces = 4; else spaces++ }
          j += width; continue
        }
        if (c == ">") { container = 1; j++; continue }
        if (c ~ /^[-+*]$/ && blank_width(j + 1, last)) {
          container = 1; j++; continue
        }
        if (c ~ /^[0-9]$/) {
          end = j
          while (end <= last && end - j < 10 && original_bytes[end] ~ /^[0-9]$/) end++
          if (end - j <= 9 && original_bytes[end] ~ /^[.)]$/ && blank_width(end + 1, last)) {
            container = 1; j = end + 1; continue
          }
        }
        if (c != "`" && c != "~") return 0
        end = j
        while (end <= last && original_bytes[end] == c) end++
        if (end - j < 3 || (!container && spaces > 3)) return 0
        # Invalid backtick info is ordinary text. Legacy masking and the
        # archive refence pass must still process any newly valid result.
        if (c == "`") {
          for (k = end; k <= last; k++) if (original_bytes[k] == "`") return 0
        }
        prefix_end = end - 1
        marker = c
        return 1
      }
      return 0
    }
    # Classify original local names using the components in secret_component().
    # An optional S record carries two flags independently of fence syntax:
    # a label and possible continuation. Start tag and nested body span up to
    # 32 lines, sharing one line. Bound retained names to one such window;
    # carry only the remaining deadline when an unresolved window expires.
    function name_scope(    parts, count, j, part, name, closing, found, rest) {
      if (open_names && NR > names_until) {
        uncertain_until = last_open + 62
        split("", names); open_names = 0
      }
      if (s1_has_angle) {
        count = split(tolower($0), parts, "<")
        for (j = 2; j <= count; j++) {
          part = parts[j]
          closing = substr(part, 1, 1) == "/"
          if (closing) part = substr(part, 2)
          if (!match(part, /^[a-z0-9_.:-]+/)) continue
          name = substr(part, 1, RLENGTH)
          if (name !~ /(^|[_.:-])(token|key|secret|password|passwd|passphrase|pat|authorization|bearer)([_.-][a-z0-9_.-]*)?$/) continue
          found = 1
          rest = substr(part, length(name) + 1)
          if (closing) {
            if (rest ~ /^[[:space:]]*>/ && (name in names) && --names[name] == 0) {
              delete names[name]; open_names--
            }
          } else if (substr(rest, 1, 2) != "/>") {
            # An incomplete header can still be inside a quoted attribute.
            # In doubt, retain the full bound regardless of later delimiters.
            if (rest !~ /^([^"\047>]|"[^"]*"|\047[^\047]*\047)*>/) uncertain_until = NR + 62
            if (!open_names) names_until = NR + 62
            if (!(name in names)) open_names++
            names[name]++; last_open = NR
          }
        }
      }
      if (found || open_names || NR <= uncertain_until)
        printf "\nS%d%d", (found ? 1 : 0), ((open_names || NR <= uncertain_until) ? 1 : 0)
    }
    function skeleton(first, last, protected, end, tick,    j, marked, closing, width) {
      printf "%s", protected ? "P" : "N"
      closing = protected
      for (j = end + 1; protected && j <= last; j += width) {
        width = blank_width(j, last)
        if (!width) { closing = 0; break }
      }
      for (j = first; j <= last; j++) {
        if (protected && (j <= end || closing)) {
          # Ordered-list ordinals may themselves be credential digits. Emit
          # constant zeroes of the same width, never those original digits.
          printf "%s", (j <= end && original_bytes[j] ~ /^[0-9]$/ ? "0" : original_bytes[j])
          marked = 0
        } else if (!marked) { printf "%s", "***MASKED***"; marked = 1 }
      }
    }
    {
      n = length($0); s1_bytes_ready = 0
      segments = 0; any_fence = 0; first = 1
      s1_fence_possible = index($0, "```") || index($0, "~~~")
      if (s1_fence_possible) s1_prepare_bytes()
      for (i = 1; s1_fence_possible && i <= n + 1; i++) {
        c = original_bytes[i]
        if (i <= n && c != "\r") continue
        segments++
        starts[segments] = first; ends[segments] = i - 1
        prefix_end = first - 1; marker = ""
        selected[segments] = structural(first, i - 1)
        prefixes[segments] = prefix_end; markers[segments] = marker
        any_fence = any_fence || selected[segments]
        first = i + 1
      }
      printf "F%d", any_fence
      if (any_fence) {
        for (i = 1; i <= segments; i++) {
          if (i > 1) printf "\r"
          skeleton(starts[i], ends[i], selected[i], prefixes[i], markers[i])
        }
      }
      # Share the opener check with the plist reader. Pending names and
      # deadlines still advance on records without markup.
      s1_has_angle = index($0, "<")
      if (s1_has_angle || open_names || NR <= uncertain_until) name_scope()
      # Terminate every framed record; BSD sed must not create an extra record
      # by completing a missing final LF. The input sentinel tracks EOF instead.
      printf "\nN"
      s1_collect()
      printf "\n"
    }
  ' |
  sed -E \
    -e '/^F/b' \
    -e '/^S/b' \
    -e 's/^N//' \
    -e '/-----BEGIN PGP PRIVATE KEY BLOCK-----|---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----/{x;s/.*/o/;x;}' \
    -e 's/gh[pousr]_[A-Za-z0-9]{20,}/***MASKED***/g' \
    -e 's/github_pat_[A-Za-z0-9_]{20,}/***MASKED***/g' \
    -e 's#(://[^/:@[:space:]]+):[^/@[:space:]]+@#\1:***MASKED***@#g' \
    -e 's/([Bb][Ee][Aa][Rr][Ee][Rr][[:space:]]+)([^[:space:]-]|-{1,4}[^[:space:]-])+/\1***MASKED***/g' \
    -e "/-----(BEGIN|END) ([A-Z0-9 ]*PRIVATE KEY|PGP MESSAGE)-----/!s/((token|key|secret|password|pat|authorization|bearer)['\"]?[=:[:space:]]+\")([^\"\\\\]|\\\\.)*\"/\1***MASKED***\"/Ig" \
    -e "s/((token|key|secret|password|pat|authorization|bearer)['\"]?[=:[:space:]]+\")([^\"\\\\-]|\\\\.|-{1,4}([^\"\\\\-]|\\\\.))*-{0,4}\"/\1***MASKED***\"/Ig" \
    -e "/-----(BEGIN|END) ([A-Z0-9 ]*PRIVATE KEY|PGP MESSAGE)-----/!s/((token|key|secret|password|pat|authorization|bearer)['\"]?[=:[:space:]]+')([^'\\\\]|\\\\.)*'/\1***MASKED***'/Ig" \
    -e "s/((token|key|secret|password|pat|authorization|bearer)['\"]?[=:[:space:]]+')([^'\\\\-]|\\\\.|-{1,4}([^'\\\\-]|\\\\.))*-{0,4}'/\1***MASKED***'/Ig" \
    -e "s/((token|key|secret|password|pat|authorization|bearer)[=:[:space:]]+(Basic|Digest|Token|ApiKey|OAuth|SSWS)[[:space:]]+)([^[:space:],\"'-]|-{1,4}[^[:space:],\"'-])+/\1***MASKED***/Ig" \
    -e "s/((token|key|secret|password|pat|authorization|bearer)[=:[:space:]]+)([^[:space:]\"'-]|-{1,4}[^[:space:]\"'-])+/\\1***MASKED***/Ig" \
    -e "/\`\`\`|~~~/!s/((passwd|passphrase)[=:[:space:]]+)([^[:space:]\"'-]|-{1,4}[^[:space:]\"'-])+/\1***MASKED***/Ig" \
    -e '/-----BEGIN ([A-Z0-9 ]*PRIVATE KEY|PGP MESSAGE)-----/{x;s/.*/o/;x;}' \
    -e 'x;/^ox{0,100}$/{s/$/x/;x;s/[A-Za-z0-9+\/=]{12,}/***MASKED***/g;s/^([[:space:]]*([0-9]+[[:space:]]*[|:>]?[[:space:]]*|[>|]+[[:space:]]*|[^[:space:]:]+:[0-9]+:[[:space:]]*)?)[A-Za-z0-9+\/=]{1,11}[[:space:]]*$/\1***MASKED***/;/-----END ([A-Z0-9 ]*PRIVATE KEY|PGP MESSAGE)-----/{x;s/.*//;x;};x;};x' \
    -e '/-----END PGP PRIVATE KEY (BLOCK|\*\*\*MASKED\*\*\*)-----|---- END SSH2 ENCRYPTED PRIVATE KEY ----/{x;s/.*//;x;}' \
    -e 's/-----BEGIN ([A-Z0-9 ]*PRIVATE KEY|PGP MESSAGE)-----/***MASKED***/g' \
    -e 's/-----END ([A-Z0-9 ]*PRIVATE KEY|PGP MESSAGE)-----/***MASKED***/g' \
    -e 's/AKIA[0-9A-Z]{16}/***MASKED***/g' \
    -e 's/sk-[A-Za-z0-9_-]{20,}/***MASKED***/g' \
    -e 's/AIza[0-9A-Za-z_-]{35}/***MASKED***/g' \
    -e 's/xox[baprs]-[A-Za-z0-9-]{10,}/***MASKED***/g' \
    -e "/\`\`\`|~~~/!s/((^|[[:space:]])(-u|--user)(=|[[:space:]]+)[\"']?[^[:space:]:\"'/%+]+:)([^[:space:]\"'-]|-{1,4}[^[:space:]\"'-])+/\1***MASKED***/g" \
    -e ':m' \
    -e "/\`\`\`|~~~/!s/((mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)([[:space:]]+[^[:space:]|;&]+){0,12}[[:space:]]+-p[\"']?)([^[:space:]\"'*-]|\\*[^[:space:]\"'*-]|\\*-{1,4}[^[:space:]\"'-]|\\*\\*[^[:space:]\"'*-]|\\*\\*-{1,4}[^[:space:]\"'-]|\\*\\*\\*[^[:space:]\"'M-]|\\*\\*\\*-{1,4}[^[:space:]\"'-]|\\*\\*\\*M[^[:space:]\"'A-]|\\*\\*\\*M-{1,4}[^[:space:]\"'-]|\\*\\*\\*MA[^[:space:]\"'S-]|\\*\\*\\*MA-{1,4}[^[:space:]\"'-]|\\*\\*\\*MAS[^[:space:]\"'K-]|\\*\\*\\*MAS-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASK[^[:space:]\"'E-]|\\*\\*\\*MASK-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASKE[^[:space:]\"'D-]|\\*\\*\\*MASKE-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASKED[^[:space:]\"'P-]|\\*\\*\\*MASKED-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASKEDP[^[:space:]\"'*-]|\\*\\*\\*MASKEDP-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASKEDP\\*[^[:space:]\"'*-]|\\*\\*\\*MASKEDP\\*-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASKEDP\\*\\*[^[:space:]\"'*-]|\\*\\*\\*MASKEDP\\*\\*-{1,4}[^[:space:]\"'-]|-{1,4}[^[:space:]\"'-])([^[:space:]\"'-]|-{1,4}[^[:space:]\"'-])*/\1***MASKEDP***/g" \
    -e "/\`\`\`|~~~/!s/((mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)([[:space:]]+[^[:space:]|;&]+){0,12}[[:space:]]+-p[\"']?)(\\*|\\*\\*|\\*\\*\\*|\\*\\*\\*M|\\*\\*\\*MA|\\*\\*\\*MAS|\\*\\*\\*MASK|\\*\\*\\*MASKE|\\*\\*\\*MASKED|\\*\\*\\*MASKEDP|\\*\\*\\*MASKEDP\\*|\\*\\*\\*MASKEDP\\*\\*)-{0,4}([[:space:]\"'|;&]|-----|$)/\1***MASKEDP***\5/g" \
    -e 'tm' \
    -e ':r' \
    -e "/\`\`\`|~~~/!s/(redis-cli([[:space:]]+[^[:space:]|;&]+){0,12}[[:space:]]+(-a|--pass)[[:space:]]+[\"']?)([^[:space:]\"'*-]|\\*[^[:space:]\"'*-]|\\*-{1,4}[^[:space:]\"'-]|\\*\\*[^[:space:]\"'*-]|\\*\\*-{1,4}[^[:space:]\"'-]|\\*\\*\\*[^[:space:]\"'M-]|\\*\\*\\*-{1,4}[^[:space:]\"'-]|\\*\\*\\*M[^[:space:]\"'A-]|\\*\\*\\*M-{1,4}[^[:space:]\"'-]|\\*\\*\\*MA[^[:space:]\"'S-]|\\*\\*\\*MA-{1,4}[^[:space:]\"'-]|\\*\\*\\*MAS[^[:space:]\"'K-]|\\*\\*\\*MAS-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASK[^[:space:]\"'E-]|\\*\\*\\*MASK-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASKE[^[:space:]\"'D-]|\\*\\*\\*MASKE-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASKED[^[:space:]\"'P-]|\\*\\*\\*MASKED-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASKEDP[^[:space:]\"'*-]|\\*\\*\\*MASKEDP-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASKEDP\\*[^[:space:]\"'*-]|\\*\\*\\*MASKEDP\\*-{1,4}[^[:space:]\"'-]|\\*\\*\\*MASKEDP\\*\\*[^[:space:]\"'*-]|\\*\\*\\*MASKEDP\\*\\*-{1,4}[^[:space:]\"'-]|-{1,4}[^[:space:]\"'-])([^[:space:]\"'-]|-{1,4}[^[:space:]\"'-])*/\1***MASKEDP***/g" \
    -e "/\`\`\`|~~~/!s/(redis-cli([[:space:]]+[^[:space:]|;&]+){0,12}[[:space:]]+(-a|--pass)[[:space:]]+[\"']?)(\\*|\\*\\*|\\*\\*\\*|\\*\\*\\*M|\\*\\*\\*MA|\\*\\*\\*MAS|\\*\\*\\*MASK|\\*\\*\\*MASKE|\\*\\*\\*MASKED|\\*\\*\\*MASKEDP|\\*\\*\\*MASKEDP\\*|\\*\\*\\*MASKEDP\\*\\*)-{0,4}([[:space:]\"'|;&]|-----|$)/\1***MASKEDP***\5/g" \
    -e 'tr' \
    -e 's#\*\*\*MASKEDP\*\*\*#***MASKED***#g' \
    -e "/\`\`\`|~~~/!s/((passwd|passphrase)['\"]?[=:[:space:]]+\")([^\"\\\\-]|\\\\.|-{1,4}([^\"\\\\-]|\\\\.))*-{0,4}\"/\1***MASKED***\"/Ig" \
    -e "/\`\`\`|~~~/!s/((passwd|passphrase)['\"]?[=:[:space:]]+')([^'\\\\-]|\\\\.|-{1,4}([^'\\\\-]|\\\\.))*-{0,4}'/\1***MASKED***'/Ig" \
    -e "/\`\`\`|~~~/!s/'\\*\\*\\*MASKED\\*\\*\\*''([^']|'')*'/'***MASKED***'/g" \
    -e '/^[[:space:]]*[A-Za-z0-9+\/=]{32,}[[:space:]]*$/s/.*/***MASKED***/' \
    -e '/^[[:space:]]*([0-9]+[[:space:]]*[|:>]?[[:space:]]*|[>|]+[[:space:]]*|[^[:space:]:]+:[0-9]+:[[:space:]]*|-)[A-Za-z0-9+\/=]{32,}[[:space:]]*$/s/^([[:space:]]*([0-9]+[[:space:]]*[|:>]?[[:space:]]*|[>|]+[[:space:]]*|[^[:space:]:]+:[0-9]+:[[:space:]]*|-))[A-Za-z0-9+\/=]{32,}([[:space:]]*)$/\1***MASKED***\3/' \
    -e 's/^/N/' | LC_ALL=C awk '
    # Buffer one output record so its safe metadata stays paired even when a
    # multiline tag delays output. Bytewise output uses bounded chunks;
    # a complete literal record can be stored whole.
    function flush_output(newline,    j) {
      if (output_chunk_size) output_bytes[++output_used] = output_chunk
      output_chunk = ""; output_chunk_size = 0
      printf "F%s\n", frames[output_record]
      if (output_record in protected_record) printf "G\n"
      printf "N"
      delete protected_record[output_record]
      delete frames[output_record++]
      for (j = 1; j <= output_used; j++) { printf "%s", output_bytes[j]; delete output_bytes[j] }
      output_used = 0
      if (newline) printf "\n"
    }
    function emit(s) {
      if (s == "\n") flush_output(1)
      else {
        output_chunk = output_chunk s
        output_chunk_size += length(s)
        if (output_chunk_size >= 256) {
          output_bytes[++output_used] = output_chunk
          output_chunk = ""; output_chunk_size = 0
        }
      }
    }
    function flush_tag(    j) {
      for (j = 1; j <= used; j++) emit(tag[j])
      clear_tag()
    }
    function clear_tag(    j) {
      split("", tag)
      used = 0
      state = 0
    }
    function finish_value() {
      if (!label && attr == "type" && value == "password") password_input = 1
      attr = value = ""
      attribute = 0
    }
    # A keyword-labelled tag is masked independently of attribute spelling.
    # Keep all quote/state transitions, but fold type/value names only for input.
    function attribute_byte(c) {
      if (quote != "") {
        if (c == quote) { quote = ""; finish_value() }
        else if (!label && length(value) <= 8) value = value tolower(c)
        return
      }
      if (attribute == 3) {
        if (c ~ /[[:space:]]/) return
        value = ""
        if (c == "\042" || c == "\047") { quote = c; value_start = used + 1; return }
        attribute = 4
      }
      if (attribute == 4) {
        if (c ~ /[[:space:]]/) finish_value()
        # Keep one byte past password/ so longer slash-bearing types cannot
        # truncate to the terminal form recognized by close_tag().
        else if (!label && length(value) <= 9) value = value tolower(c)
        return
      }
      if (c == "=" && (attribute == 1 || attribute == 2)) { attribute = 3; return }
      if (c ~ /[[:space:]]/) { if (attribute == 1) attribute = 2; return }
      if (attribute != 1) { attr = ""; attribute = 1 }
      if (!label && length(attr) <= 4) attr = attr tolower(c)
    }
    function close_tag(    j, marked) {
      # This function sees > itself. Only an unfinished bare type can treat
      # its final slash as />; quoted or whitespace-terminated values cannot.
      if (!label && attribute == 4 && attr == "type" && value == "password/") password_input = 1
      if (attribute == 4) finish_value()
      if (!label && !password_input) { flush_tag(); return }
      for (j = 1; j <= name_end; j++) emit(tag[j])
      for (j = name_end + 1; j < used; j++) {
        if (tag[j] == "\n" || tag[j] == "\r") { emit(tag[j]); marked = 0 }
        else if (!marked && tag[j] ~ /[[:space:]]/) emit(tag[j])
        else if (!marked) { emit("***MASKED***"); marked = 1 }
      }
      emit(">")
      body = label && tag[used - 1] != "/"
      if (body) {
        body_name_length = name_end - 1
        for (j = 2; j <= name_end; j++) body_name[j - 1] = tolower(tag[j])
      }
      clear_tag()
    }
    function secret_component(s) {
      return s ~ /^(token|key|secret|password|passwd|passphrase|pat|authorization|bearer)$/
    }
    function finish_body(mask,    j, marked) {
      for (j = 1; j <= body_used; j++) {
        if (!mask || body_text[j] ~ /[[:space:]]/) emit(body_text[j])
        else if (!marked) { emit("***MASKED***"); marked = 1 }
        delete body_text[j]
      }
      for (j = 1; j <= body_name_length; j++) delete body_name[j]
      body_used = body_name_length = body = 0
    }
    # Completed spans keep their boundaries when the enclosing element is
    # incomplete. Replay markup through the existing attribute scanner.
    function element_finish(mask,    i, c, literal, marked, line, cr, first, confirmed) {
      if (!mask && element_mode == "cdata") {
        # A truncated field must not absorb the rest of the record.
        first = element_cdata_first
        while (first <= element_used && element_bytes[first] ~ /^[ \t]$/) first++
        i = first
        while (i <= element_used && element_bytes[i] !~ /[[:space:]]/) i++
        if (i > first) element_confirmed[first] = i - 1
      }
      finish_body(mask)
      line = logical_line; cr = previous_cr
      logical_line = element_line; previous_cr = 0
      element_replay = 1
      for (i = 1; i <= element_used; i++) {
        c = element_bytes[i]
        if (i in element_markup) literal = element_markup[i]
        if ((i in element_confirmed) && element_confirmed[i] > confirmed) confirmed = element_confirmed[i]
        if ((!mask && i > confirmed) || i <= literal || c ~ /[[:space:]]/) {
          feed(c)
          if ((!mask && i > confirmed) || i <= literal || c == "\n" || c == "\r") marked = 0
        } else if (!marked) { feed("***MASKED***"); marked = 1 }
      }
      element_replay = 0; element_used = 0
      logical_line = line; previous_cr = cr
      split("", element_bytes); split("", element_markup); split("", element_names)
      split("", element_body_start); split("", element_confirmed)
    }
    function element_byte(c,    i, prior) {
      element_bytes[++element_used] = c
      i = element_used
      if (i > 1048576 || logical_line - element_line >= 32) { element_finish(0); return }
      if (element_mode == "text") {
        if (c == "<") {
          element_tag = element_bytes[i - 1] == "\\" ? i - 1 : i
          element_mode = "open"
        }
        return
      }
      if (element_mode == "cdata" || element_mode == "comment") {
        prior = element_mode == "cdata" ? "]" : "-"
        if (c == ">" && element_bytes[i - 1] == prior && element_bytes[i - 2] == prior) {
          element_markup[element_mode == "cdata" ? i - 2 : element_tag] = i
          if (element_mode == "cdata" && element_cdata_first <= i - 3)
            element_confirmed[element_cdata_first] = i - 3
          element_mode = "text"
        }
        return
      }
      if (element_mode == "declaration") {
        element_prefix = element_prefix c
        if (element_prefix == "<!--") element_mode = "comment"
        else if (element_prefix == "<![CDATA[") {
          element_markup[element_tag] = i; element_mode = "cdata"; element_cdata_first = i + 1
        }
        else if (index("<!--", element_prefix) != 1 && index("<![CDATA[", element_prefix) != 1) element_finish(0)
        return
      }
      if (element_mode == "open") {
        if (c == "!") { element_prefix = "<!"; element_mode = "declaration"; return }
        if (c !~ /^[A-Za-z_:\/]$/) { element_finish(0); return }
        element_close = c == "/"
        element_mode = "name"; element_name = element_quote = ""
        if (element_close) return
      }
      if (element_mode == "name") {
        if (c ~ /^[A-Za-z0-9_.:-]$/ && length(element_name) < 128) {
          element_name = element_name tolower(c); return
        }
        if (element_name == "" || c !~ /^[[:space:]\/>]$/) { element_finish(0); return }
        element_mode = "attrs"
      }
      if (element_quote != "") {
        if (c == element_quote) element_quote = ""
        return
      }
      if (c == ">") {
        element_markup[element_tag] = i
        if (element_close) {
          if (element_name != element_names[element_depth]) { element_finish(0); return }
          if (element_depth > 1 && element_body_start[element_depth] < element_tag)
            element_confirmed[element_body_start[element_depth]] = element_tag - 1
          delete element_body_start[element_depth]
          delete element_names[element_depth--]
          if (!element_depth) { element_finish(1); return }
        } else if (element_bytes[i - 1] != "/") {
          element_names[++element_depth] = element_name
          element_body_start[element_depth] = i + 1
        }
        element_mode = "text"
      } else if (c == "<" || (element_close && c !~ /[[:space:]]/)) element_finish(0)
      else if (c == "\042" || c == "\047") element_quote = c
    }
    function closing_byte(c,    j, ok, root) {
      closing[++closing_used] = c
      if (closing_used == 2 && !element_replay && c ~ /^[A-Za-z_:!]$/ && body_name_length <= 128) {
        for (j = 1; j <= body_name_length; j++) root = root body_name[j]
        element_names[1] = root; element_depth = 1
        element_tag = 1; element_used = 0
        if (body_used && body_text[body_used] == "\\") {
          element_bytes[++element_used] = body_text[body_used]
          delete body_text[body_used--]
        }
        element_bytes[++element_used] = "<"
        element_line = logical_line; element_mode = "open"; body = 3
        delete closing[1]; delete closing[2]; closing_used = 0
        element_byte(c)
        return
      }
      if (closing_used == 2) ok = c == "/"
      else if (closing_used <= body_name_length + 2) ok = tolower(c) == body_name[closing_used - 2]
      else if (c == ">") {
        finish_body(1)
        for (j = 1; j <= closing_used; j++) { emit(closing[j]); delete closing[j] }
        closing_used = 0
        return
      }
      else ok = c ~ /[[:space:]]/ && c != "\n" && c != "\r"
      if (ok) return
      finish_body(0)
      for (j = 1; j <= closing_used; j++) { byte(closing[j]); delete closing[j] }
      closing_used = 0
    }
    function byte(c) {
      if (body >= 2) {
        if (body == 2) closing_byte(c)
        else element_byte(c)
        return
      }
      if (body == 1) {
        if (c == "<") { body = 2; closing_used = 1; closing[1] = c; return }
        if (c == "\n" || c == "\r") finish_body(0)
        else { body_text[++body_used] = c; return }
      }
      if (state == 0) {
        if (c != "<") { emit(c); return }
        state = 1; used = 1; tag[used] = c; tag_line = logical_line
        tail = component = ""; namespaced = local_secret = 0
        return
      }
      if (state == 1) {
        if (c ~ /[A-Za-z0-9_.:-]/) {
          tag[++used] = c
          if (c == ":") { tail = component = ""; namespaced = 1; local_secret = 0 }
          else {
            if (length(tail) <= 13) tail = tail tolower(c)
            if (c ~ /[_.-]/) { local_secret = local_secret || secret_component(component); component = "" }
            else if (length(component) <= 13) component = component tolower(c)
          }
          return
        }
        label = local_secret || secret_component(component)
        if ((!label && (tail != "input" || namespaced)) || c !~ /[[:space:]\/>]/) {
          flush_tag()
          byte(c)
          return
        }
        name_end = used
        state = 2; quote = attr = value = ""; attribute = password_input = 0
      }
      if (quote == "" && c == "<") {
        flush_tag()
        byte(c)
        return
      }
      tag[++used] = c
      if (quote == "" && c == ">") { close_tag(); return }
      attribute_byte(c)
    }
    function flush_unfinished_tag(    j, marked) {
      if (!password_input || attr != "value" || quote == "") { flush_tag(); return }
      for (j = 1; j < value_start; j++) emit(tag[j])
      for (; j <= used; j++) {
        if (tag[j] == "\n" || tag[j] == "\r") { emit(tag[j]); marked = 0 }
        else if (!marked) { emit("***MASKED***"); marked = 1 }
      }
      clear_tag()
    }
    function flush_pending(    j) {
      if (body == 3) element_finish(0)
      finish_body(0)
      for (j = 1; j <= closing_used; j++) { emit(closing[j]); delete closing[j] }
      closing_used = 0
      flush_unfinished_tag()
    }
    function feed(c) {
      if (c == "\r" || (c == "\n" && !previous_cr)) {
        logical_line++
        if (state && logical_line - tag_line >= 32) flush_unfinished_tag()
      }
      previous_cr = c == "\r"
      byte(c)
    }
    BEGIN { output_record = 1 }
    /^F/ {
      frames[++input_record] = substr($0, 2)
      named = still_open = 0
      next
    }
    /^S/ {
      named = substr($0, 2, 1) == "1"
      still_open = substr($0, 3, 1) == "1"
      next
    }
    /^N/ {
      # An opaque name on a labelled record selects the safe rendering.
      # Include any pending nested body. No bytes in the ordinary stream
      # change, so all following rules still see the same input.
      if (named && $0 ~ /<\/?[a-zA-Z0-9_.:-]*\*\*\*MASKED\*\*\*/) {
        guarded_until = input_record + 62
        if (body == 3) for (j = output_record; j < input_record; j++) protected_record[j] = 1
      }
      if (input_record <= guarded_until) protected_record[input_record] = 1
      if (!still_open) guarded_until = 0
      if (normal_records++) feed("\n")
      # Outside markup, a record without an opener or CR carries only literal bytes.
      if (!state && !body && $0 !~ /[<\r]/) {
        emit(substr($0, 2))
        next
      }
      line_length = split($0, line_bytes, "")
      for (i = 2; i <= line_length; i++) feed(line_bytes[i])
    }
    END { flush_pending(); if (output_used || output_chunk_size) flush_output(0) }
  ' | sed -e '' | { cat; printf '\n'; } | LC_ALL=C CON295_R2_LEGACY_PROFILE="$legacy_profile" awk -v r2_mask="***MASKED***" '
    # Run after compatibility substitutions, so already-masked complete lines
    # cannot lose coverage when a scalar separator also belongs to the alphabet.
    # Byte arrays and bounded output chunks keep every pass linear on BSD awk.
    # Leave complete records covered by the old catch-alls to those rules.
    # This adds position coverage without duplicating their existing guards.
    # Prefix parsing has a fixed number of monotone byte walks, including the
    # ambient whitespace profile already measured by the surrounding function.
    BEGIN {
      r2_run = "[A-Za-z0-9+/=]"
      for (i = 2; i <= 32; i++) r2_run = r2_run "[A-Za-z0-9+/=]"
      count = split(ENVIRON["CON295_R2_LEGACY_PROFILE"], profile, "\n")
      for (i = 1; i <= count; i++) if (substr(profile[i], 1, 1) == "w") {
        blanks[substr(profile[i], 2)] = 1
        blank_leads[substr(profile[i], 2, 1)] = 1
      }
    }
    function r2_blank(at, last,    c, pair, triple) {
      if (at > last) return 0
      c = bytes[at]
      if (c ~ /^[ \t\r\013\014]$/) return 1
      if (!(c in blank_leads) || at + 1 > last) return 0
      pair = c bytes[at + 1]
      if (pair in blanks) return 2
      if (at + 2 > last) return 0
      triple = pair bytes[at + 2]
      return (triple in blanks) ? 3 : 0
    }
    function r2_body(first, last,    start, width) {
      start = first
      while (first <= last && bytes[first] ~ /^[A-Za-z0-9+\/=]$/) first++
      if (first - start < 32) return 0
      while ((width = r2_blank(first, last))) first += width
      return first > last
    }
    function r2_legacy(first, last,    at, width, start) {
      while ((width = r2_blank(first, last))) first += width
      if (r2_body(first, last)) return 1
      at = first
      while (at <= last && bytes[at] ~ /^[0-9]$/) at++
      if (at > first) {
        while ((width = r2_blank(at, last))) at += width
        if (bytes[at] ~ /^[|:>]$/) at++
        while ((width = r2_blank(at, last))) at += width
        if (r2_body(at, last)) return 1
      }
      at = first
      while (at <= last && bytes[at] ~ /^[>|]$/) at++
      if (at > first) {
        while ((width = r2_blank(at, last))) at += width
        if (r2_body(at, last)) return 1
      }
      if (bytes[first] == "-" && r2_body(first + 1, last)) return 1
      if (!index($0, ":")) return 0
      at = first
      while (at <= last && bytes[at] != ":" && !r2_blank(at, last)) at++
      if (at == first || bytes[at] != ":") return 0
      start = ++at
      while (at <= last && bytes[at] ~ /^[0-9]$/) at++
      if (at == start || bytes[at] != ":") return 0
      at++
      while ((width = r2_blank(at, last))) at += width
      return r2_body(at, last)
    }
    function r2_line(at,    pair, triple) {
      if (bytes[at] == "\r" || bytes[at] == "\013" || bytes[at] == "\014") return 1
      if (bytes[at] != "\302" && bytes[at] != "\342") return 0
      pair = bytes[at] bytes[at + 1]
      if (pair == "\302\205") return 2
      triple = pair bytes[at + 2]
      return triple == "\342\200\250" || triple == "\342\200\251" ? 3 : 0
    }
    function r2_scalar(first, last,    i, start, number) {
      while (first <= last && bytes[first] ~ /^[ \t]$/) first++
      while (last >= first && bytes[last] ~ /^[ \t]$/) last--
      start = first
      if (bytes[first] == "-") first++
      else {
        number = first
        while (first <= last && bytes[first] ~ /^[0-9]$/) first++
        if (first == number || bytes[first] !~ /^[ \t]$/) first = start
        else while (first <= last && bytes[first] ~ /^[ \t]$/) first++
      }
      if (last - first + 1 < 32) return
      for (i = first; i <= last; i++) if (bytes[i] !~ /^[A-Za-z0-9+\/=]$/) return
      r2_marked = 1
      marks[first]++; marks[last + 1]--
    }
    function r2_opaque(first, last,    at, start, width, end, after, parts, count, i, point) {
      # Include all scalar delimiters and all bytes that can start a line separator.
      count = split($0, parts, /[][&(),:;<=>{}|\r\013\014\302\342]/)
      at = start = first
      for (i = 1; i < count; i++) {
        point += length(parts[i]) + 1
        if (point < at) continue
        if (point > last) break
        at = point
        width = r2_line(at)
        if (!width && bytes[at] !~ /^[&(),:;<=>\[\]{}|]$/) continue
        # An ending padding run belongs to the preceding scalar, including
        # every padding byte; an assignment separator starts the next scalar.
        if (!width && bytes[at] == "=") {
          end = at
          while (end <= last && bytes[end] == "=") end++
          after = end
          while (after <= last && bytes[after] ~ /^[ \t]$/) after++
          if (after > last || r2_line(after) || bytes[after] ~ /^[&(),:;<>\[\]{}|]$/) { at = end; continue }
          width = end - at
        }
        if (start > first) r2_scalar(start, at - 1)
        at += width ? width : 1
        start = at
      }
      if (start > first) r2_scalar(start, last)
    }
    /^N/ {
      # r2_scalar marks only a run of at least 32 alphabet bytes, so a record
      # without such a run prints unchanged: skip the byte walk for it.
      if ($0 !~ r2_run) { print; next }
      n = split($0, bytes, "")
      if (r2_legacy(2, n)) { print; next }
      split("", marks); r2_marked = 0
      r2_opaque(2, n)
      if (!r2_marked) { print; next }
      active = masked = 0; chunk = ""
      for (i = 1; i <= n; i++) {
        if (i in marks) active += marks[i]
        if (active) { if (!masked) chunk = chunk r2_mask; masked = 1 }
        else { chunk = chunk bytes[i]; masked = 0 }
        if (length(chunk) >= 256) { printf "%s", chunk; chunk = "" }
      }
      printf "%s\n", chunk
      next
    }
    { print }
  ' | LC_ALL=C CON295_LEGACY_PROFILE="$legacy_profile" awk '
    # Equivalent to the final legacy label cleanup, with a match-local budget.
    # Quotes are ordinary bytes here, just as in its old [^<>]* body.
    # Seal bounded chunks before CR segment indexes or the record end advance.
    # The same 256-byte threshold bounds concatenation independently of input.
    function seal_clean_chunk() {
      if (clean_chunk_size) clean_parts[++clean_used] = clean_chunk
      clean_chunk = ""; clean_chunk_size = 0
    }
    function legacy_emit(c) {
      if (c == "\r") {
        seal_clean_chunk()
        clean_ends[clean_segments] = clean_used
        clean_starts[++clean_segments] = clean_used + 1
      } else {
        clean_chunk = clean_chunk c
        clean_chunk_size += length(c)
        if (clean_chunk_size >= 256) seal_clean_chunk()
      }
    }
    function legacy_clear(    j) {
      split("", legacy_tag)
      legacy_used = legacy_state = legacy_cr = 0
      legacy_word = ""
    }
    function legacy_flush(    j) {
      for (j = 1; j <= legacy_used; j++) legacy_emit(legacy_tag[j])
      legacy_clear()
    }
    # Beyond 32 physical lines, stop parsing/buffering this legacy candidate.
    # Keep masking opaquely to <, > or record end, preserving CR separators.
    # An unclosed overbound candidate therefore loses the rest of that record.
    function legacy_opaque(    j) {
      for (j = 1; j <= legacy_prefix; j++) legacy_emit(legacy_tag[j])
      opaque_marked = 0
      for (j = legacy_prefix + 1; j <= legacy_used; j++) {
        if (legacy_tag[j] == "\r") { legacy_emit("\r"); opaque_marked = 0 }
        else if (!opaque_marked) { legacy_emit("***MASKED***"); opaque_marked = 1 }
      }
      legacy_clear()
      legacy_state = 4
    }
    function legacy_width(at, last,    c, pair, triple) {
      c = value_bytes[at]
      if (c ~ /^[[:space:]]$/) return 1
      if (at + 1 > last) return 0
      pair = c value_bytes[at + 1]
      if (pair in legacy_blanks) return 2
      if (at + 2 > last) return 0
      triple = pair value_bytes[at + 2]
      return (triple in legacy_blanks) ? 3 : 0
    }
    function legacy_letter(at, last,    c, pair, triple) {
      c = value_bytes[at]
      if (c ~ /^[A-Za-z]$/) { folded_letter = tolower(c); return 1 }
      if (at + 1 > last) return 0
      pair = c value_bytes[at + 1]
      if (pair in legacy_folds) { folded_letter = legacy_folds[pair]; return 2 }
      if (at + 2 > last) return 0
      triple = pair value_bytes[at + 2]
      if (triple in legacy_folds) { folded_letter = legacy_folds[triple]; return 3 }
      return 0
    }
    function legacy_cleanup(    i, j, c, n, width) {
      for (j = 1; j <= clean_used; j++) delete clean_parts[j]
      for (j = 1; j <= clean_segments; j++) { delete clean_starts[j]; delete clean_ends[j] }
      clean_used = 0; clean_segments = 1; clean_starts[1] = 1
      clean_chunk = ""; clean_chunk_size = 0
      n = split(value, value_bytes, "")
      for (i = 1; i <= n; i++) {
        c = value_bytes[i]
        if (legacy_state && legacy_state != 4 && c == "\r" && ++legacy_cr >= 32) legacy_opaque()
        if (c == "<") {
          legacy_flush()
          legacy_state = 1; legacy_used = 1; legacy_tag[1] = c
          continue
        }
        if (!legacy_state) { legacy_emit(c); continue }
        if (legacy_state == 4) {
          if (c == ">") { legacy_emit(c); legacy_clear() }
          else if (c == "\r") { legacy_emit(c); opaque_marked = 0 }
          else if (!opaque_marked) { legacy_emit("***MASKED***"); opaque_marked = 1 }
          continue
        }
        if (legacy_state == 1) {
          width = legacy_letter(i, n)
          if (width && length(legacy_word) < 13) {
            legacy_word = legacy_word folded_letter
            for (j = 0; j < width; j++) legacy_tag[++legacy_used] = value_bytes[i + j]
            i += width - 1
            continue
          }
          width = legacy_width(i, n)
          if (legacy_word !~ /^(token|key|secret|password|passwd|passphrase|pat|authorization|bearer)$/ || !width) {
            legacy_flush(); legacy_emit(c); continue
          }
          legacy_state = 2
        }
        if (legacy_state == 2) {
          width = legacy_width(i, n)
          if (width) {
            for (j = 0; j < width; j++) legacy_tag[++legacy_used] = value_bytes[i + j]
            legacy_prefix = legacy_used
            i += width - 1
            continue
          }
          legacy_state = 3
        }
        if (c == ">") {
          for (j = 1; j <= legacy_prefix; j++) legacy_emit(legacy_tag[j])
          legacy_emit("***MASKED***"); legacy_emit(">")
          legacy_clear()
        } else legacy_tag[++legacy_used] = c
      }
      legacy_flush()
      seal_clean_chunk()
      clean_ends[clean_segments] = clean_used
    }
    # The session-id rules (see the comment above the first awk), applied to
    # what render() writes for one record. Rule k is one former sed rule, in
    # the same order and with the same leftmost, longest matches; each rule
    # reads the output of the rule before it, as sed rules read a line. A rule
    # holds back its last id_hold[k] bytes, one fewer than its shortest match,
    # since a match there may still need bytes that have not arrived. A
    # session_ match that reaches the end of what has arrived is replaced at
    # once, and id_skip drops the letters and digits that continue it, as the
    # sed rule took them all. A string here is at most one 256-byte batch from
    # id_put() plus that hold, so each rule pass reads a bounded string.
    function id_rule(k, s, last,    out) {
      if (k > 3) { printf "%s", s; return }
      s = id_held[k] s
      if (k == 3 && id_skip) {
        if (match(s, /[^0-9A-Za-z]/)) { s = substr(s, RSTART); id_skip = 0 }
        else s = ""
      }
      out = ""
      while (match(s, id_re[k])) {
        out = out substr(s, 1, RSTART - 1) id_mark[k]
        s = substr(s, RSTART + RLENGTH)
        if (k == 3 && s == "" && !last) id_skip = 1
      }
      if (last) { out = out s; s = "" }
      else if (length(s) > id_hold[k]) {
        out = out substr(s, 1, length(s) - id_hold[k])
        s = substr(s, length(s) - id_hold[k] + 1)
      }
      id_held[k] = s
      id_rule(k + 1, out, last)
    }
    # render() writes through id_put(), which hands the rules 256 bytes at a
    # time however long or short the pieces are; skip drops that many bytes
    # from the front of s.
    function id_put(s, skip,    size, byte_at, i) {
      size = length(s)
      if (size <= skip) return
      if (id_text_size + size - skip < 256) {
        id_text = id_text (skip ? substr(s, skip + 1) : s)
        id_text_size += size - skip
        return
      }
      split(s, byte_at, "")
      for (i = skip + 1; i <= size; i++) {
        id_text = id_text byte_at[i]
        if (++id_text_size == 256) {
          id_rule(1, id_text, 0)
          id_text = ""; id_text_size = 0
        }
      }
    }
    # A record end ends every match, so each rule lets go of what it holds
    # before the caller writes the LF.
    function id_end() {
      id_rule(1, id_text, 1)
      id_text = ""; id_text_size = 0; id_skip = 0
    }
    function clean_segment(segment,    j) {
      for (j = clean_starts[segment]; j <= clean_ends[segment]; j++) id_put(clean_parts[j])
    }
    function render(    j, raw_count) {
      # This is additive: emit only the already protected fence skeleton
      # or a marker per nonempty CR segment. ID masking remains last.
      if (guarded) {
        if (selected) {
          for (j = 1; j <= skeleton_count; j++) {
            if (j > 1) id_put("\r")
            id_put(skeleton_segments[j], 1)
          }
        } else {
          gsub(/[^\r]+/, "***MASKED***", value)
          id_put(value)
        }
        id_end()
        return
      }
      # ASCII cleanup rewrites only a complete keyword followed by whitespace.
      # Any non-ASCII byte keeps the ambient Unicode fold/blank profile path.
      if (!legacy_state && (!index(value, "<") || (value !~ /[^[:print:][:space:]]/ && tolower(value) !~ /<(token|key|secret|password|passwd|passphrase|pat|authorization|bearer)[[:space:]]/))) {
        if (!selected) { id_put(value); id_end(); return }
        # With no rewrite, cleanup would preserve every CR and value byte.
        # Retain the same skeleton decision, including its mismatch fallback.
        raw_count = split(value, raw_segments, "\r")
        if (!raw_count) { raw_count = 1; raw_segments[1] = "" }
        for (j = 1; j <= skeleton_count; j++) {
          if (j > 1) id_put("\r")
          if (raw_count == skeleton_count && substr(skeleton_segments[j], 1, 1) == "N") id_put(raw_segments[j])
          else id_put(skeleton_segments[j], 1)
        }
        id_end()
        return
      }
      legacy_cleanup()
      if (!selected) {
        for (j = 1; j <= clean_segments; j++) {
          if (j > 1) id_put("\r")
          clean_segment(j)
        }
        id_end()
        return
      }
      for (j = 1; j <= skeleton_count; j++) {
        if (j > 1) id_put("\r")
        if (clean_segments == skeleton_count && substr(skeleton_segments[j], 1, 1) == "N") clean_segment(j)
        else id_put(skeleton_segments[j], 1)
      }
      id_end()
    }
    BEGIN {
      # The id_rule() shapes. Classes are written out: not every supported awk
      # reads an interval expression.
      id_h = "[0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f][0-9A-Fa-f]"
      id_a = "[0-9A-Za-z][0-9A-Za-z][0-9A-Za-z][0-9A-Za-z]"
      id_re[1] = id_h id_h "-" id_h "-" id_h "-" id_h "-" id_h id_h id_h
      id_re[2] = "/[.]claude/jobs/" id_h id_h
      id_re[3] = "session_" id_a id_a id_a id_a id_a "[0-9A-Za-z]*"
      id_mark[1] = "***MASKED***"; id_hold[1] = 35
      id_mark[2] = "/.claude/jobs/***MASKED***"; id_hold[2] = 21
      id_mark[3] = "session_***MASKED***"; id_hold[3] = 27
      profile_count = split(ENVIRON["CON295_LEGACY_PROFILE"], accepted_profile, "\n")
      for (i = 1; i <= profile_count; i++) {
        if (substr(accepted_profile[i], 1, 1) == "w") legacy_blanks[substr(accepted_profile[i], 2)] = 1
        else if (substr(accepted_profile[i], 2, 1) == ":") legacy_folds[substr(accepted_profile[i], 3)] = substr(accepted_profile[i], 1, 1)
      }
    }
    /^F/ {
      if (pending) { render(); printf "\n"; pending = 0 }
      guarded = 0
      selected = substr($0, 2, 1) == "1"
      if (selected) skeleton_count = split(substr($0, 3), skeleton_segments, "\r")
      next
    }
    /^G$/ { guarded = 1; next }
    /^N/ { value = substr($0, 2); pending = 1; next }
    /^$/ { final_lf = 1 }
    END { if (pending) { render(); if (final_lf) printf "\n" } }
  '
}
# ⭐ 1 行の byte 上限。⛔ 上限が要る理由は可読性ではなく【リポの成長】である:
#    実測 2026-09-09 — 5,004 行のうち 2,000 B を超えるのは 357 行 (7.1%) だけだが、
#    その 357 行が全体 3,350,112 B の 43% を占めていた。日付ファイルはコミットの
#    たびに丸ごと新しい blob として積まれるので、長い行は二次的に効く。
#    ⇒ 2,000 B で切ると 3,350,112 B → 約 2,622,773 B (22% 減)。中央値は 322 B
#      なので、⭕ ほとんどの行は無傷のまま通る。
# ⛔ byte で切ると UTF-8 の途中で切れる。⭐ iconv -c で末尾の不完全な列を落とすので、
#    この関数は locale に依存しない (実測: C / en_US.UTF-8 / ja_JP.UTF-8 の 3 つで
#    同じ出力・いずれも妥当な UTF-8)。⛔ ${s:0:N} は locale で文字/byte が入れ替わる。
# ⚠️ 失うもの: 長いコマンドの末尾。⭐ 省略した byte 数を必ず書き残すので、
#    「短いコマンドだった」と「切られた」を後から区別できる。
CLIP_BYTES="${OPS_LOG_CLIP_BYTES:-2000}"
# ⭐ intent の取り分は予算の 1/4 まで。⛔ 先に intent を丸ごと確保すると、実測で
#    9,154 B の intent が在るため cmd が潰れる — コマンドが主記録なので本末転倒。
#    実測 2026-09-09 (6,056 行): intent の中央値 24 B / 90%点 86 B ⇒ ⭕ 実運用では
#    ほぼ全額が cmd に回る。
INTENT_BYTES=$(( CLIP_BYTES / 4 ))
clip() {
  s=$1; max=$2
  n=$(printf '%s' "$s" | wc -c | tr -d ' ')
  [ "$n" -le "$max" ] && { printf '%s' "$s"; return; }
  # ⛔ iconv は末尾が不完全な列だと rc=1 を返す (実測)。この hook は `set -euo pipefail`
  #    の下で走るので、許容しないと【代入ごと】落ちて行が無音で消える。head -c が
  #    早くパイプを閉じると printf が SIGPIPE で 141 になるのも同じ。⇒ 明示的に飲む。
  #    ⭕ 「hook はツール実行をブロックしない」は ops-logging のハードルール。
  head=$(printf '%s' "$s" | head -c "$max" | iconv -f UTF-8 -t UTF-8 -c 2>/dev/null || true)
  printf '%s …(%s B 省略)' "$head" "$((n - max))"
}

# ⭐ 予算は【行 1 本】に対して掛ける。⛔ フィールドごとに掛けると、両方が上限に
#    達した行が上限の 2 倍になる (実測: 2,000 B を超える intent が 26 行 実在)。
# ⭐ 畳むのは LF と【単独の CR】の両方 (#246)。CommonMark は CR も行末とみなすので、
#    LF だけを畳むと、コマンドや intent の中の CR で表の行が終わり、残りが表の外の
#    地の文として描画された。⛔ U+2028 / U+2029 / 改ページは CommonMark の行末ではない
#    ので畳まない (畳むと、読み手が 1 行と見るものを書き手が変えることになる)。
intent_masked="$(clip "$(printf '%s' "$intent" | mask | tr '\r\n' '  ')" "$INTENT_BYTES")"
intent_n=$(printf '%s' "$intent_masked" | wc -c | tr -d ' ')
cmd_masked="$(clip "$(printf '%s' "$cmd"    | mask | tr '\r\n' '  ')" "$(( CLIP_BYTES - intent_n ))")"

# --- route to <origin_repo>/<date>.md ------------------------------------
# Every repo logs into its OWN folder, named after the origin repo — created
# on first command. Prefer the git repository root's name (correct even when
# cwd is a subdirectory); fall back to the cwd basename. No catch-all bucket.
repo_root="$(git -C "${cwd:-.}" rev-parse --show-toplevel 2>/dev/null || true)"
repo="$(basename "${repo_root:-${cwd:-}}" 2>/dev/null || true)"
# Sanitize to a single safe path segment: keep [A-Za-z0-9._-], everything else
# becomes '-'. Strip leading '-'/'.' so the name can't look like a git flag or
# resolve to '.'/'..'; empty result falls back to a fixed bucket.
repo="$(printf '%s' "$repo" | tr -c 'A-Za-z0-9._-' '-')"
while [ "${repo#[-.]}" != "$repo" ]; do repo="${repo#[-.]}"; done
[ -n "$repo" ] || repo='unknown'
branch="$(git -C "${cwd:-.}" branch --show-current 2>/dev/null || echo '-')"
[ -n "$branch" ] || branch='-'
date="$(date +%Y-%m-%d)"
dir="$LOG_REPO/$repo"
file="$dir/$date.md"
mkdir -p "$dir"

# Frontmatter + table header once per file.
if [ ! -f "$file" ]; then
  {
    printf -- '---\n'
    printf 'date: %s\n' "$date"
    printf 'target_repo: %s\n' "$repo"
    printf 'branch: %s\n' "$branch"
    printf 'tags: [git, gh, shell]\n'
    printf -- '---\n\n'
    printf '# %s — %s command log\n\n' "$date" "$repo"
    printf '| time | branch | command | intent |\n'
    printf '|---|---|---|---|\n'
  } >> "$file"
fi

esc() { printf '%s' "$1" | sed 's/|/\\|/g'; }   # escape pipes for the md table
printf '| %s | %s | `%s` | %s |\n' \
  "$(date +%H:%M:%S)" "$(esc "$branch")" "$(esc "$cmd_masked")" "$(esc "$intent_masked")" \
  >> "$file"

exit 0
