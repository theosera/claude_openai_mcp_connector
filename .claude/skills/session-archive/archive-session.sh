#!/usr/bin/env bash
# session-archive Stop / SessionEnd / PreCompact hook.
# Render the FULL session transcript (user + assistant text, thinking, tool
# calls, tool results) into ONE Markdown note per session inside the private
# Obsidian vault clone, then commit & push. The note is regenerated from the
# transcript on every turn (idempotent overwrite of the same file), so an
# ephemeral container (Claude Code on the web) always leaves the latest state
# behind even if the session never ends cleanly.
# On PreCompact (before Claude Code auto-compacts and prunes the transcript) a
# point-in-time snapshot is written under <subdir>/_precompact/ so pre-compact
# detail is never lost; Stop/SessionEnd keep maintaining the single latest note.
#
# Privacy / safety:
#   - This script ships in a PUBLIC repo too, so the vault repo is NEVER named
#     here. It is located via $SESSION_VAULT_REPO, or by scanning $HOME/*/ for
#     a `.claude-session-vault` marker file committed at the vault clone root.
#     That marker only LOCATES a candidate; it travels inside a clone, so it
#     cannot authorize one. Authorization is $SESSION_VAULT_ORIGIN, or the
#     ~/.config/session-archive/vault-origin file — an out-of-band pin naming
#     the git remote this transcript may be pushed to.
#   - The destination folder inside the vault comes from $SESSION_LOG_SUBDIR,
#     else the first non-comment line of the marker file, else `claude-sessions`.
#   - Secret patterns are masked with the SAME rules as ops-logging
#     capture-command.sh (keep the two mask() functions in sync).
#   - No authorized vault clone -> no-op. Never blocks the turn: always exits 0.
set -euo pipefail

# Escape hatch for sessions that must not be archived.
[ "${SESSION_ARCHIVE_DISABLE:-0}" = "1" ] && exit 0
command -v jq >/dev/null 2>&1 || exit 0

# --- the out-of-band vault pin ---------------------------------------------
# `.claude-session-vault` is committed at the vault clone root, which means it
# is also committable by anyone who can land a file in a repo this machine
# checks out. A value carried inside a clone therefore cannot decide where the
# full transcript goes: the marker locates a candidate, and this pin authorizes
# it. The pin names the REMOTE, not the directory, because `git push` is what
# takes the transcript off the machine -- authorizing a directory whose origin
# was never looked at leaves the transcript going wherever that origin points.
# Both sources are out of band: an env var, and a file under the user's config
# dir, which is outside every checkout and so cannot arrive in a clone.
# Trim the way git_url_id does, because the emptiness test below decides
# whether the pin file is read at all. Untrimmed, a stray space in the env
# var is non-empty, the file is skipped, and every candidate is then judged
# against a pin that resolves to nothing -- the operator is told their
# clones are wrong when the environment is.
VAULT_ORIGIN_PIN="$(printf '%s' "${SESSION_VAULT_ORIGIN:-}" \
  | sed -E -e 's/^[[:space:]]+//' -e 's/[[:space:]]+$//')"
# Remember WHY there is no pin, so the message below can tell the operator
# something they can act on. "No pin" and "a pin file you already wrote that
# yields nothing" need different fixes, and until now they printed the same
# line -- which told the operator to create the file they had just created.
pin_file_state=absent
if [ -z "$VAULT_ORIGIN_PIN" ]; then
  pin_file="${XDG_CONFIG_HOME:-$HOME/.config}/session-archive/vault-origin"
  if [ -f "$pin_file" ]; then
    if [ -r "$pin_file" ]; then
      VAULT_ORIGIN_PIN="$(grep -v '^[[:space:]]*#' "$pin_file" 2>/dev/null \
        | grep -m1 -v '^[[:space:]]*$' || true)"
      VAULT_ORIGIN_PIN="$(printf '%s' "$VAULT_ORIGIN_PIN" \
        | sed -E -e 's/^[[:space:]]+//' -e 's/[[:space:]]+$//')"
      if [ -n "$VAULT_ORIGIN_PIN" ]; then pin_file_state=ok
      else pin_file_state=empty; fi
    else
      pin_file_state=unreadable
    fi
  fi
fi

# Compare remotes by identity, not by spelling: one repository is written
# `git@host:owner/name.git`, `https://host/owner/name`, and -- inside a hosted
# container -- `https://x-access-token:<token>@host/owner/name.git`. Reduce all
# of them to `host/owner/name`, so a pin written once keeps matching and the
# comparison never handles the credential embedded in a URL.
#
# Only the HOST is case-folded. The path keeps its case: a case-sensitive git
# server serves `Owner/Vault` and `owner/vault` as two repositories, and folding
# the path made the pin accept the one the operator never named (#188). A port
# is part of the host, never of the path: in `ssh://host:22/owner/name` the
# `22` is a port, while in scp-style `host:22/owner/name` everything after the
# colon is the path -- the old rule read both as `host/22/owner/name` and so
# judged two different remotes equal. An explicit port stays in the identity
# exactly as written, even a scheme's default one: an unported SSH URL goes to
# whatever port `~/.ssh/config` assigns the host, while `ssh://host:22/` forces
# 22, so the two can reach different servers and must not compare equal. A pin
# is therefore written with the same port the remote carries, or none.
#
# The host is found the way git finds it BEFORE anything is stripped as
# userinfo. Without a scheme, git reads `[user@]host:path` as an SSH remote
# only when the first colon comes before any slash, and everything else as a
# local path; the identity splits at that same colon first. Stripping
# `^[^/@]*@` from the whole string before that split read
# `evil.example:x@github.com/owner/vault` as userinfo plus the pinned
# `github.com/owner/vault`, while git handed `evil.example` to ssh with
# `x@github.com/owner/vault` as the path -- the pin matched and the transcript
# went to the other host (#207 change scan, F4/F6).
#
# Two more spellings of the same defect, found by the scan of this change:
# git percent-decodes a URL before it looks for the host, so
# `ssh://evil.example%2Fx@github.com/owner/vault` is `evil.example` to git;
# and git reads a leading `[...]` group as the whole host whatever follows the
# `]`, so `[evil.example]@github.com:owner/vault` is `evil.example` to git
# while a userinfo rule sees `github.com`. So the identity is derived only
# from a host segment of one plain shape, and any other spelling gets none.
git_url_id() {
  local url scheme seg host rest
  url="$(printf '%s' "${1:-}" | sed -E -e 's/^[[:space:]]+//' -e 's/[[:space:]]+$//')"
  scheme=""
  case "$url" in
    *://*) scheme="$(printf '%s' "${url%%://*}" | tr 'A-Z' 'a-z')"; url="${url#*://}" ;;
  esac
  if [ -n "$scheme" ]; then
    # The authority ends at the first slash. Only the authority is
    # percent-decoded -- the way git decodes a URL before it looks for the
    # host -- and a decoded control character is no remote at all. The path
    # stays as spelled: the http transport sends it encoded, so
    # `/owner/vault%2F` and `/owner/vault/` are two resources to the server
    # and must stay two identities.
    seg="${url%%/*}"
    rest="${url#"$seg"}"
    case "$seg" in
      *%[01][0-9A-Fa-f]*|*%7[Ff]*) return 0 ;;
    esac
    seg="$(printf '%b' "$(printf '%s' "$seg" \
      | sed -E -e 's/\\/\\\\/g' -e 's/%([0-9A-Fa-f]{2})/\\x\1/g')")"
  else
    seg="${url%%:*}"
    if [ "$seg" = "$url" ] || [ "${seg#*/}" != "$seg" ]; then
      # No colon, or a slash before the first one: a local path, no host.
      seg=""
      rest="$url"
    else
      # scp-style: everything after the first colon is the path -- except
      # that a bracketed IPv6 host keeps its own colons, so for
      # `[user@][2001:db8::1]:path` the path starts after the `]:`. `:path`
      # names no host at all.
      case "$url" in
        \[*\]:*|*@\[*\]:*) seg="${url%%\]:*}]"; rest="/${url#*\]:}" ;;
        *) rest="/${url#*:}" ;;
      esac
      [ -n "$seg" ] || return 0
    fi
  fi
  host=""
  if [ -n "$seg" ]; then
    # `[user@]host[:port]`, with a plain host: a name or IPv4 address, or a
    # bracketed IPv6 literal. Userinfo may carry only the characters RFC 3986
    # allows there -- in particular not `?` or `#`, where libcurl ends the
    # host (`https://evil.example?@github.com/` connects to evil.example), and
    # not `@`, `[`, `]` or `/`. Anything else -- a bracket group that is not
    # that literal, a second at-sign, `user@:path` with no host -- gets no
    # identity and so can never equal a pin.
    printf '%s' "$seg" \
      | grep -Eq '^([A-Za-z0-9._~%!$&()*+,;=:-]*@)?([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?$' \
      || return 0
    host="${seg#*@}"
  fi
  rest="$(printf '%s' "$rest" | sed -E -e 's#/+$##' -e 's#\.git$##')"
  printf '%s%s' "$(printf '%s' "$host" | tr 'A-Z' 'a-z')" "$rest"
}

# True when $1 is a clone whose `origin` is the pinned vault. EVERY URL the
# remote carries must match: `git push` sends to all of a remote's push URLs,
# and `get-url --push` without `--all` prints only the first, so a second push
# URL on the same remote was never compared against the pin (#187). The fetch
# URLs are checked too, because the rebase below takes commits from there
# before pushing them on. A remote that lists no URL at all is not the vault.
origin_is_pinned_vault() {
  local pin_id url seen
  [ -n "$VAULT_ORIGIN_PIN" ] || return 1
  pin_id="$(git_url_id "$VAULT_ORIGIN_PIN")"
  [ -n "$pin_id" ] || return 1
  seen=0
  while IFS= read -r url; do
    [ -n "$url" ] || continue
    seen=$((seen + 1))
    [ "$(git_url_id "$url")" = "$pin_id" ] || return 1
  done <<EOF
$(git -C "$1" remote get-url --all origin 2>/dev/null || true)
$(git -C "$1" remote get-url --push --all origin 2>/dev/null || true)
EOF
  [ "$seen" -gt 0 ]
}

# --- locate the vault clone (env first, then marker-file scan) -------------
# The scan decides where the FULL transcript is pushed, so it must never resolve
# an ambiguous match: taking the first hit lets anyone who can drop a marked
# clone under $HOME win the glob order and receive every future session. Env
# still wins outright; the scan resolves only on exactly one candidate and
# otherwise archives nothing -- the same no-op the "no vault found" case takes.
VAULT_REPO="${SESSION_VAULT_REPO:-}"
if [ -z "$VAULT_REPO" ]; then
  scan_hit=""
  scan_count=0
  marked_count=0
  for candidate in "$HOME"/*/; do
    if [ -f "${candidate}.claude-session-vault" ] && [ -d "${candidate}.git" ]; then
      marked_count=$((marked_count + 1))
      # The marker says "I am a vault"; only the pin says the operator chose
      # this one. Without this line the sole credential needed to receive every
      # future transcript is a file committed inside a clone.
      origin_is_pinned_vault "${candidate%/}" || continue
      scan_hit="${candidate%/}"
      scan_count=$((scan_count + 1))
    fi
  done
  # Say that archiving stopped, but never name the candidates or the pin: this
  # script ships in a public repo, those strings are the vault location, and a
  # container's origin URL can carry a token. The count is what the operator
  # acts on, and silence here would look like a working archive that quietly
  # stopped writing.
  if [ "$scan_count" -eq 1 ]; then
    VAULT_REPO="$scan_hit"
  elif [ "$scan_count" -gt 1 ]; then
    printf 'session-archive: %s marked vault clones under $HOME; set SESSION_VAULT_REPO to choose one. Not archiving.\n' \
      "$scan_count" >&2
  elif [ -n "$VAULT_ORIGIN_PIN" ] && [ "$marked_count" -gt 0 ]; then
    printf 'session-archive: %s marked vault clone(s) under $HOME, none with the pinned origin. Not archiving.\n' \
      "$marked_count" >&2
  elif [ "$marked_count" -gt 0 ] && [ "$pin_file_state" = empty ]; then
    printf 'session-archive: %s marked vault clone(s) under $HOME, and the vault pin file exists but holds no non-comment line. Add the vault remote to it, or set SESSION_VAULT_ORIGIN. Not archiving.\n' \
      "$marked_count" >&2
  elif [ "$marked_count" -gt 0 ] && [ "$pin_file_state" = unreadable ]; then
    printf 'session-archive: %s marked vault clone(s) under $HOME, and the vault pin file exists but could not be read. Check its permissions. Not archiving.\n' \
      "$marked_count" >&2
  elif [ "$marked_count" -gt 0 ]; then
    printf 'session-archive: %s marked vault clone(s) under $HOME but no vault pin, and a marker committed inside a clone cannot authorize a push destination. Set SESSION_VAULT_REPO, or pin the vault remote in SESSION_VAULT_ORIGIN or ~/.config/session-archive/vault-origin. Not archiving.\n' \
      "$marked_count" >&2
  fi
fi
{ [ -n "$VAULT_REPO" ] && [ -d "$VAULT_REPO/.git" ]; } || exit 0
# A configured pin constrains the explicitly selected vault too, and it is
# checked here -- before anything is rendered, written, committed or pushed.
if [ -n "$VAULT_ORIGIN_PIN" ] && ! origin_is_pinned_vault "$VAULT_REPO"; then
  printf 'session-archive: the selected vault clone does not have the pinned origin. Not archiving.\n' >&2
  exit 0
fi

# --- destination subdir: env > marker first line > default -----------------
SUBDIR="${SESSION_LOG_SUBDIR:-}"
if [ -z "$SUBDIR" ] && [ -f "$VAULT_REPO/.claude-session-vault" ]; then
  SUBDIR="$(grep -v '^[[:space:]]*#' "$VAULT_REPO/.claude-session-vault" 2>/dev/null \
    | grep -m1 -v '^[[:space:]]*$' || true)"
fi
SUBDIR="${SUBDIR:-claude-sessions}"
# Containment: the subdir must stay inside the vault clone.
case "$SUBDIR" in
  /*|*..*) exit 0 ;;
esac

# --- hook payload -----------------------------------------------------------
payload="$(cat)"
transcript="$(jq -r '.transcript_path // empty' <<<"$payload")"
session_id="$(jq -r '.session_id // empty' <<<"$payload")"
cwd="$(jq -r '.cwd // empty' <<<"$payload")"
[ -n "$session_id" ] || session_id="unknown-session"
sid8="${session_id:0:8}"

# Hook event decides what we do: Stop / SessionEnd render+overwrite the single
# "latest" note; PreCompact writes a point-in-time snapshot BEFORE compaction
# prunes the transcript. Mode from an explicit arg, else the payload event.
event="$(jq -r '.hook_event_name // empty' <<<"$payload")"
mode="${1:-}"
if [ -z "$mode" ]; then
  case "$event" in
    PreCompact) mode="precompact" ;;
    *) mode="latest" ;;
  esac
fi

# Claude Code flushes the transcript JSONL after the Stop hook starts, so wait
# before reading (empirical value from the local session-log-to-obsidian hook).
# PreCompact fires with the transcript already complete and must be quick so it
# does not delay compaction — skip the wait there.
[ "$mode" = "precompact" ] || sleep 3

# Resume sessions can hand the hook a transcript_path that no longer exists —
# fall back to locating the JSONL by session id under ~/.claude/projects.
if [ -z "$transcript" ] || [ ! -f "$transcript" ]; then
  transcript="$(find "$HOME/.claude/projects" -type f -name "${session_id}.jsonl" 2>/dev/null | head -1 || true)"
fi
{ [ -n "$transcript" ] && [ -f "$transcript" ]; } || exit 0

# --- repos touched this session ---------------------------------------------
# Multi-repo web sessions run with cwd at the PARENT of the checkouts, so the
# payload cwd alone cannot say which repos were worked on. Detect them from
# the transcript itself: (a) every distinct per-line cwd that lies inside a
# git repo (covers CLI + cd), (b) sibling $HOME-level checkouts whose absolute
# path appears in tool_use INPUTS (Edit/Write/Bash paths — tool results are
# deliberately ignored to avoid false positives from mere mentions).
vault_real="$(realpath "$VAULT_REPO" 2>/dev/null || printf '%s' "$VAULT_REPO")"
repos=""
add_repo() { case " $repos " in *" $1 "*) ;; *) repos="${repos:+$repos }$1" ;; esac; }
while IFS= read -r wd; do
  [ -n "$wd" ] && [ -d "$wd" ] || continue
  top="$(git -C "$wd" rev-parse --show-toplevel 2>/dev/null || true)"
  [ -n "$top" ] || continue
  [ "$(realpath "$top" 2>/dev/null || printf '%s' "$top")" = "$vault_real" ] && continue
  add_repo "$(basename "$top")"
done < <(jq -rs '[ .[] | .cwd // empty | select(length > 0) ] | unique | .[]' "$transcript")
tool_inputs="$(jq -rs '[ .[] | (.message.content? // empty)
  | if type == "array" then .[] else empty end
  | select(.type == "tool_use") | .input | tostring ] | join("\n")' "$transcript")"
for candidate_dir in "$HOME"/*/; do
  candidate="${candidate_dir%/}"
  name="$(basename "$candidate")"
  [ -d "$candidate/.git" ] || continue
  [ "$(realpath "$candidate" 2>/dev/null || printf '%s' "$candidate")" = "$vault_real" ] && continue
  case "$tool_inputs" in *"$HOME/$name"*) add_repo "$name" ;; esac
done

# Primary repo for `project`: the payload cwd when it is itself a checkout,
# else the first detected repo, else the cwd basename (old behavior).
primary_top="$(git -C "${cwd:-.}" rev-parse --show-toplevel 2>/dev/null || true)"
if [ -n "$primary_top" ] \
  && [ "$(realpath "$primary_top" 2>/dev/null || printf '%s' "$primary_top")" != "$vault_real" ]; then
  repo="$(basename "$primary_top")"
elif [ -n "$repos" ]; then
  repo="${repos%% *}"
else
  repo="$(basename "${cwd:-unknown}")"
fi
[ -n "$repos" ] || repos="$repo"

branch="$(git -C "${cwd:-.}" branch --show-current 2>/dev/null || echo '-')"
if { [ -z "$branch" ] || [ "$branch" = "-" ]; } && [ -d "$HOME/$repo/.git" ]; then
  branch="$(git -C "$HOME/$repo" branch --show-current 2>/dev/null || echo '-')"
fi
[ -n "$branch" ] || branch='-'

# --- session date + title (jq slices are codepoint-safe for Japanese) ------
date_start="$(jq -rs '[ .[] | .timestamp // empty | select(length > 0) ] | first // empty | .[0:10]' "$transcript")"
[ -n "$date_start" ] || date_start="$(date +%Y-%m-%d)"

# mask() is defined here, not further down, because safe_title (below) must
# be built from a MASKED title: the filename is committed and pushed, so a
# credential in the title would leave the machine in cleartext even though
# the body copy is redacted. It reads no variables, so moving it is inert.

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

# Title priority: aiTitle (the session title Claude Code generates and keeps
# updating — take the LAST value), then the latest summary entry, then the
# first real user message, then the session id.
title="$(jq -rs '[ .[] | .aiTitle // empty | select(type == "string" and length > 0) ] | last // empty | .[0:80]' "$transcript")"
if [ -z "$title" ]; then
  title="$(jq -rs '[ .[] | select(.type == "summary") | .summary // empty | select(length > 0) ] | last // empty | .[0:80]' "$transcript")"
fi
if [ -z "$title" ]; then
  title="$(jq -rs '[ .[]
      | select(.type == "user" and ((.isMeta // false) | not))
      | .message.content
      | if type == "string" then .
        elif type == "array" then ([ .[] | select(.type == "text") | .text // "" ] | join(" "))
        else "" end
      | gsub("<(?:local-command-caveat|local-command-stdout|local-command-stderr|command-name|command-message|command-args|system-reminder|user-prompt-submit-hook|bash-input|bash-stdout|bash-stderr)[^>]*>.*?</[^>]+>"; ""; "s")
      | gsub("[[:space:]]+"; " ") | select(length > 0)
    ] | first // empty | .[0:80]' "$transcript")"
fi
[ -n "$title" ] || title="Claude Code session $sid8"

# Filename-safe title: separators become spaces (keeps word boundaries, same
# convention as the local session-log hook), decoration/link chars are dropped.
# All affected chars are ASCII, so this is byte-safe for UTF-8 titles.
safe_title="$(printf '%s' "$title" | mask | tr '/\\:|<>' '      ' | tr -d '*?"#^[]' | tr -d '\000-\037' \
  | sed 's/[[:space:]]\{1,\}/ /g; s/^[ .-]*//; s/[ .-]*$//')"
[ -n "$safe_title" ] || safe_title="session"
# Destination path (relative to the vault) differs by mode:
#   latest     -> <subdir>/<date>_<title>_<sid8>.md              (one note/session, overwritten each turn)
#   precompact -> <subdir>/_precompact/..precompact-<stamp>.md   (additive point-in-time snapshots)
old_rel=""
if [ "$mode" = "precompact" ]; then
  rel_path="$SUBDIR/_precompact/${date_start}_${safe_title}_${sid8}.precompact-$(date -u +%Y%m%d-%H%M%S).md"
else
  rel_path="$SUBDIR/${date_start}_${safe_title}_${sid8}.md"
fi
dest="$VAULT_REPO/$rel_path"
dest_dir="$(dirname "$dest")"
mkdir -p "$dest_dir"

# One note per session (latest mode only): the session-id suffix is the stable
# key. If an earlier turn archived this session under a different title-derived
# name (the summary title can appear or change mid-session), move that note to
# the current name instead of leaving a stale duplicate with the same id.
if [ "$mode" != "precompact" ]; then
  for existing in "$dest_dir"/*"_${sid8}.md"; do
    [ -f "$existing" ] || continue
    [ "$existing" = "$dest" ] && continue
    mv -f "$existing" "$dest"
    old_rel="$SUBDIR/$(basename "$existing")"
    break
  done
fi

# --- secret masking (same rules as ops-logging capture-command.sh) ---------

# --- render the transcript to Markdown --------------------------------------
# Full raw log: user/assistant text verbatim, thinking blocks, tool calls with
# inputs, tool results with outputs. Fences are sized to their own content (see
# fence below) so embedded ``` / ~~~ cannot break out of a block.
#
# fence_jq holds what a fence run is, what is not one, and how a line is
# escaped. Both jq programs read it: defang in the renderer, which decides each
# text turn's fence parity, and refence_jq below, which re-checks the note
# after mask(). One definition, so the two cannot disagree about it (#228).
fence_jq='
  # Normalize before fence sizing and before either side of the post-mask
  # comparison. BWK awk can truncate a record at NUL; replacing that byte with
  # a visible non-whitespace character preserves the tail and cannot create a
  # closing fence. Keep this mapping equal to the byte-mode tr pass in mask().
  # Dense NULs make both gsub and join rebuild the growing output repeatedly.
  # A no-NUL fast path preserves ordinary text without allocation; a codepoint
  # array plus implode bounds replacement work to the input length.
  def normalize_nul:
    if contains("\u0000")
    then explode | map(if . == 0 then 63 else . end) | implode else . end;
  def may_end_fence: test("^[[:space:]\u180e\ufeff]*$");
  def fence_m: if test("^ {0,3}(~{3,}|`{3,})") then capture("^(?<pad> {0,3})(?<run>~{3,}|`{3,})(?<info>.*)$") else null end;
  # A backtick fence info string cannot hold a backtick (CommonMark), so such a
  # line opens nothing.
  def not_a_fence($m): ($m.run[0:1]) == "`" and ($m.info | test("`"));
  def esc_bs: sub("^(?<s> {0,3})"; "\(.s)\\");
'
body_jq="$fence_jq"'
  def ts: (.timestamp // "") | sub("T"; " ") | .[0:19];
  # Remove `ESC[...m` / `ESC[...K` -- the same sequences strip_ansi removes, and
  # the same non-rescanning result as gsub("\u001b\\[[0-9;]*[mK]"; ""): a
  # sequence cannot contain ESC, so every match starts a fragment of
  # split("\u001b") and each fragment is decided alone. Do NOT use gsub here.
  # It rebuilds the string once per match, O(matches x length), and splitting
  # on LF first bounds that only by the LONGEST line: one SGR-dense line in one
  # tool result measured 16 / 64 / 128 KB -> 0.19 / 2.87 / 11.0 s, on the fenced
  # path and the text-turn path alike (2026-09-24, jq 1.8.2). No hook sets a
  # timeout, so that is a renderer killed before its single write -- the record
  # of its own arrival erased. \A is the start of the fragment; a fragment can
  # hold LF, and jq ^ measured the same (it does not match after an LF), so the
  # anchor states the intent rather than guarding a difference.
  def strip_sgr:
    split("\u001b")
    | .[0] + ([ .[1:][]
                | if test("\\A\\[[0-9;]*[mK]")
                  then .[(match("\\A\\[[0-9;]*[mK]").length):]
                  else "\u001b" + . end ] | join(""));
  # Whether a closing-fence trailer ends the fence for SOME reader: [[:space:]]
  # plus U+FEFF (trim drops it, jq does not) and U+180E (White_Space until
  # Unicode 6.3, so an older reader drops it) -- a superset of every reader rule
  # measured in defang below. Both the fence sizer and the parity machine in
  # defang read THIS definition, so they cannot disagree about which runs close.
  # may_end_fence is shared with refence in fence_jq above.
  # A tilde run inside the content CLOSES a fixed-length fence (CommonMark: a
  # closing fence is the same character, at least as many, indented <= 3), so
  # the untrusted text escapes the block and becomes top-level Markdown -- a
  # forged "## User" turn in a note that is committed, pushed, and later served
  # back over MCP as a faithful record of the session. Six tildes were not a
  # bound, only a longer guess than the content usually makes.
  #
  # Size the fence to the content instead: longer than any tilde run the content
  # could close the block with, so no line in it can end the block whatever it
  # holds. Tool results are the reachable source (fetched pages, file reads,
  # vault bodies); thinking / Bash / tool-input blocks share this helper and are
  # covered by the same change.
  #
  # Only runs that could ACTUALLY close count: at a line start, indented at most
  # three, and followed by nothing that some reader does not trim (may_end_fence,
  # above -- the sizer once tested [[:space:]] alone while defang had widened its
  # own rule, so a U+FEFF trailer closed the fence for a trim() reader and scored
  # 0 here). A run mid-line, or one trailed
  # by text (`~~~~~~ label`), closes nothing, so widening for it would rewrite
  # notes that were never at risk -- ordinary prose still renders at six.
  #
  # "A line start" means the line model the READER uses, not the one jq uses.
  # CommonMark ends a line on LF, on CRLF, and on a BARE CR (U+000D) too, but
  # split("\n") only knows LF, so `~~~~~~<CR>## User` arrives as ONE jq line
  # whose rest is non-whitespace: it scores 0, the fence opens at six, and the
  # reader then sees a six-tilde line that closes it. (CRLF already scored,
  # because the leftover CR is [[:space:]] -- only the BARE CR was invisible.)
  # Split on CR as well, so both models cut the text into the same lines.
  #
  # Split on it, do NOT fold it with a regex. One-argument split is a plain
  # string split; gsub("\r\n?"; "\n") walks the WHOLE text and measured
  # QUADRATIC (CR-dense tool output, 32 -> 128 KB: 1.31s -> 19.19s, ~3.9x per
  # doubling, against a flat 0.01s before). This renders the ENTIRE transcript
  # on every turn and no hook in settings.json sets a timeout, so one poisoned
  # tool result would get the renderer killed before the single write below --
  # silently erasing the record of its own arrival and of every turn after it.
  #
  # The startswith filter is what keeps cutting more lines from costing more: a
  # line beginning with neither `~` nor a space cannot be a closing fence (with
  # no leading space `^ {0,3}` takes nothing, so `~*` captures an EMPTY run and
  # the line scores 0 whatever follows), so dropping it before the per-line
  # regex discards a contribution that was already 0. Measured at 128 KB, the
  # ordinary shapes get faster and CR-dense text gets slower: CRLF 0.028s ->
  # 0.009s, LF 0.028s -> 0.008s, CR-dense 0.009s -> 0.021s. Every shape stays
  # linear in size, and the WORST case over inputs falls (9.0 -> 4.9 s/MB), so
  # the CR-dense cost does not raise the bound an attacker can reach.
  #
  # Splitting is measurement-only: $t is still emitted byte-for-byte, so the
  # ONLY thing the splitting can change is the fence length, and CR that content
  # legitimately carries (Windows-authored files, curl progress redraws)
  # survives it intact. $t is not the text as it ARRIVED, though: it is bound
  # from $text with `ESC[...m` and `ESC[...K` already removed, and that is the
  # removal the fenced body gets (text turns get the same removal in defang,
  # below): the assembled note no longer passes through
  # strip_ansi, which now covers the frontmatter and title alone. A second pass
  # ran AFTER this measurement and could collapse a nested sequence into a bare
  # closing fence, so it was moved off the body. Other terminal controls remain
  # untouched apart from NUL normalization. Line splitting stops at U+000D: U+2028 /
  # U+2029 / U+0085 / form feed are not CommonMark line endings, so folding them
  # would widen fences that no reader could have closed.
  def fence($lang; $text):
    # 採寸の【前】に正規化する。採寸後に文字を削除しうるフィルタは、封じ込めの
    # 問いを開け直す（F2）。パターンは strip_ansi と同一に保つこと — あちらで
    # 剥がれてこちらで剥がれない列が 1 つでもあると、穴がそのまま戻る。
    # strip_sgr, not gsub: see its definition at the top of this program.
    (($text // "") | normalize_nul | strip_sgr) as $t
    | ([ $t
         | split("\n")[] | split("\r")[]
         | select(startswith("~") or startswith(" "))
         | capture("^ {0,3}(?<run>~*)(?<rest>.*)$")
         | (.rest | may_end_fence) as $closes
         | if $closes then (.run | length) else 0 end ] | max // 0) as $longest
    | (if $longest >= 6 then $longest + 1 else 6 end) as $n
    | ("~" * $n) as $f
    | $f + $lang + "\n" + $t + "\n" + $f;
  # Strip harness-injected wrapper tags from USER text only (command echoes,
  # system reminders, hook output). Actual user words stay verbatim.
  # Text turns are written at TOP LEVEL, unfenced, so a line the model echoed can
  # become real note structure -- a forged User heading with a plausible timestamp,
  # read back over MCP as what the operator said. The first rule escaped only the
  # ATX heading run: over this conversation it is 3,982 lines of 58,507 (6.8%),
  # while also escaping tilde and backtick runs would add 7,336 more, nearly all
  # backticks in code the operator wrote. Tilde-fence lines occurred 0 times in
  # two independent samples. Three more shapes forge a turn and are escaped now,
  # each only in the narrow form that forges (a setext underline under a non-blank
  # line, a line-start HTML opener, a fence run the turn leaves open) -- the
  # counts and the reasons are inside defang. Blockquotes stay untouched: they
  # cannot forge the heading-plus-timestamp shape a turn is written as.
  # This runs where the turn is assembled and nothing measures a text turn, so no
  # later pass can undo it -- the fence sizer never sees these lines.
  def defang:
    # A "line" here has to mean what def fence means by it. fence sizes over
    # split("\n")[] | split("\r")[], so a bare CR already ends a line for the
    # measurement -- and CommonMark agrees: LF, CR and CRLF are all line
    # endings. Splitting on "\n" alone let "text\r## Fake" through, measured as
    # one line and rendered as two, the second an unescaped ATX heading in
    # top-level prose. Do NOT fold CR into LF to close this: the whole-text
    # gsub("\r\n?"; "\n") is the quadratic pass rejected at the top of this
    # renderer. split/join is linear and restores every byte it did not escape.
    # ATX is not the only shape that forges a turn; three more reach top-level
    # prose, and an ATX-only rule let all three through (F5 / F3 of the
    # 2026-09-09 scan):
    #   - a setext underline (=== / ---) makes a HEADING of the line above it;
    #   - a raw HTML block opener, which a reading view renders, so <h2> forges
    #     exactly the shape ATX does -- and so does any other tag, see below;
    #   - a fence run at column 0 that the turn never closes. That flips fence
    #     parity for the REST of the note: the opening fence of the next tool
    #     result closes the one the turn opened, and the result body lands at
    #     top level as prose. Nothing downstream measures a text turn, so nothing catches it.
    # Each is escaped only in the shape that actually forges, because the broad
    # form costs too much. Measured over two transcripts, 729 text turns /
    # 8,024 lines: ATX 694 lines (already escaped before this change); a setext
    # underline preceded by a NON-BLANK line, 1 -- every setext-shaped line
    # would be 16 and would also escape thematic breaks, which forge nothing;
    # "non-blank" is the word CommonMark uses: a line of spaces and tabs only. It is NOT
    # the jq [[:space:]] class, which is Unicode White_Space here (see the fence rules
    # below), so a predecessor holding only U+3000, U+00A0 or a form feed read as
    # blank to this rule and as a paragraph to every reader, and `---` under it
    # made that paragraph a heading unescaped (change-scan finding on this change,
    # 2026-09-18, 3/3 verifiers). The test is spelled [^ \t] for that reason; the
    # shape occurs 0 times in the 5,387-turn corpus above.
    # the narrowed HTML opener, 0 -- that 0 was the count of the NINE-NAME rule
    # this file shipped first, and it is why that rule looked free; the rule is
    # no longer name-based and its count is no longer 0 (see RAW HTML below);
    # a leading fence run, 861 -- but a run in a
    # turn that LEAVES A FENCE OPEN, 0 (also 0 over 2,885 turns of a third
    # transcript). Escaping all 861 is the "7,336 more lines" this renderer rejected
    # above; escaping only the unbalanced ones costs nothing and fires on
    # exactly the attack. Old-vs-new over those 729 turns differs by 1 line.
    # The fence state is computed over the whole turn BEFORE any line is
    # escaped, so the escaping cannot change the decision that drives it.
    # The state has NO CONTAINER MODEL, and one container matters: a fence opened
    # INSIDE a list item (`- x` / `  ```` / ```` ``` ````) is closed by CommonMark
    # when the item ends -- and the item ends at the first non-blank line indented
    # below its content column, a fence never being a lazy continuation -- so the
    # column-0 run is not a closer for the item but a NEW opener at document level.
    # Line for line this turn is balanced to a state machine that cannot see the
    # item, and open for every reader; the ``` line of the next tool result closes it
    # and that body lands at top level (change-scan finding on this change,
    # 2026-09-18, 3/3 verifiers). Rather than model list items -- content columns,
    # nesting, lazy continuation, the very parsing this renderer refuses to do --
    # an opener carrying ANY leading indent (1-3 spaces; 4 is an indented code
    # block and matches nothing here) is scored as the same absorbing marker an
    # ambiguous close gets, so every run in the turn is escaped. Fail toward
    # escaping where the container is unknown: the same direction as the marker.
    # Cost, measured over the three largest local transcripts (5,387 text turns,
    # 81,422 lines): a 1-3 space indented fence run occurs in 3 turns, 6 lines;
    # a column-0 run in 1,608 turns, none of which this widens.
    # The same state machine has to agree with the reader this repository ITSELF
    # serves the note through, and that reader (src/markdownSections.ts with
    # src/codeFence.ts) splits on "\n" alone and matches fence runs with
    # patterns whose `.` and `$` stop at a JavaScript line terminator. A run
    # this machine sees because the LF segment was split on a bare CR, a run
    # whose LF segment ends in CR (the CRLF spelling pasted Windows text
    # carries), or an opener whose info string holds U+2028 / U+2029, is a fence
    # to CommonMark and to this machine and PLAIN TEXT to that reader: the turn
    # is balanced here and left unescaped, the reader is left inside an open
    # fence, and the own run of the next tool result -- or a ``` line planted in it
    # -- closes it there, so a forged `## 👤 User` line in that result becomes
    # a heading in the outline, the section list and get_context while the
    # reading view shows fenced code (change-scan findings on this change,
    # 2026-09-19, four of one family, each 3/3 verifiers). So a run on such a
    # line takes the absorbing marker, whatever the state was: every run in the
    # turn is escaped, which is balanced for every reader. The line model of that reader
    # is a separate change; this rule holds whether or not it lands.
    # Cost: in the 5,417 text turns of the three largest local transcripts, 0
    # contain a CR at all, and 0 fence runs carry U+2028 / U+2029.
    # The reconstruction at the bottom is a foreach with a NUMBER for state,
    # collected into one array, and that is deliberate: the first form was a
    # reduce whose state object held the output array and appended to it, and
    # jq copies an array on append while the state still references it, so the
    # pass was quadratic in the line count of the turn -- on this box (jq 1.8.2) a
    # turn of 5,000 / 10,000 / 20,000 / 40,000 newline-only lines rendered in
    # 0.16 / 0.43 / 1.24 / 4.08 s, tripling per doubling, against 0.11 / 0.23 /
    # 0.45 / 0.95 s for this form (2.08 s at 80,000 and 4.42 s at 160,000). A
    # 100,000-line text turn is one steered reply away, and the hook re-renders
    # every turn of the session on every Stop, so the quadratic form was the
    # availability failure the sizer above was rewritten to avoid, re-opened on
    # the text-turn path (change-scan finding, 2026-09-19, 3/3 verifiers; an
    # earlier panel had rejected the same candidate 0/3). The test pins the
    # growth at two sizes, as costGrowth does for the sizer.
    # split("\r") on an empty string returns [] in jq, not [""], so a blank line
    # would contribute zero entries; normalise it back to [""] or the "line
    # above" test silently skips blanks and reads the paragraph before them.
    # That defect was caught by the thematic-break control, not by review.
    # The SAME flattening has a second artifact, in the other direction: an LF
    # segment that ENDS in CR (a CRLF ending) splits to a trailing "", so the
    # "line above" test read that empty string instead of the real predecessor
    # and the setext escape was skipped for every CRLF payload -- the spelling
    # pasted web content and Windows-authored notes carry. Drop that one tail
    # entry per segment and carry it in $tails, restoring it during
    # reconstruction, so $L holds the lines a reader sees and the round trip is
    # still byte-for-byte. Only the LAST entry is an artifact: an inner ""
    # between two CRs is a real blank line, and a segment of exactly [""] is the
    # blank line normalised above. What is dropped is always "", which matches
    # no guard pattern and is null to fence_m, so the raw-HTML and
    # unbalanced-fence guards decide on exactly what they decided on before --
    # only the setext predecessor moves.
    # Measured over 28,150 LF/CRLF/CR permutations against a reader oracle (a
    # run underlines the line above iff that line is non-blank): the old
    # flattening under-escaped 4,224 and over-escaped 0; this one matches on all
    # 28,150. With the setext guard disabled the two are byte-identical, so that
    # guard is the whole delta. $L is also half as long on CRLF-dense text.
    # RAW HTML -- what the opener rule covers, what it does NOT, and what it cost.
    #
    # COVERS. The rule tests the START of a line for the CommonMark start
    # condition rather than for a list of tag names: after at most 3 spaces, a
    # "<" followed by "!" or "?", or by an optional "/" and a letter. That is
    # every HTML block type, 1 through 7, when the block opens at the line start.
    # Type 7 is the one that matters and the one NO tag-name list can ever
    # reach, because a type-7 opener is a complete tag and nothing else, with
    # any name at all. Corpus, as of 2026-09-14 11:34 JST -- live transcripts,
    # so these counts move by the hour: 29 session transcripts on this machine,
    # 152,451 non-blank text-turn lines, the unfenced channel. The nine-name
    # rule that shipped here first fired on 0 lines. This rule fires on 1,970,
    # in 27 of the 29. Classified by the test file oracle opensRawHtmlBlock,
    # which tests each start condition, type 7 included, and cross-checked line
    # by line against markdown-it-py 4.2.0 (1,970 of 1,970 agree): 1,428 (72.5%)
    # open a raw HTML block on their own -- 1,343 type 7 (<teammate-message ...>
    # 1,166; <task-notification> and its close, 164), 83 type 6 (summary 82,
    # ul 1 -- neither was in the nine), 2 type 2 (<!--). The other 542 (27.5%)
    # are a tag with content after it on the same line (<task-id>...</task-id>,
    # <output-file>..., <status>completed</status>): they open no block but
    # render as inline raw HTML, and the rule escapes them too. Those are
    # counts of each line ON ITS OWN. In a note the line has neighbours, and a
    # type-7 opener cannot interrupt a paragraph, so the same corpus parsed
    # turn by turn (markdown-it-py 4.2.0, 2026-09-14 12:01 JST, 1,985 hits)
    # opens a block on 380 of the hits, has 719 sitting inside a block an
    # earlier line opened, and leaves 871 as inline raw HTML in a paragraph.
    # A lone-line count is not a note count; the rule escapes all of them
    # either way. Ordinary harness traffic was already putting raw HTML into
    # archived notes and nothing here caught any of it. A type-7 count is only a type-7 count if
    # the classifier tests the type-7 condition; one that labels type 7 by
    # elimination after types 1 to 6 counts "not types 1 to 6" instead.
    # It is a strict superset, not a trade: over 20,287 generated line shapes
    # (name x case x leading slash x indent x container prefix x suffix) the
    # nine-name rule escaped 1,344 and this one 7,824, with "the old rule
    # escaped AND this one did not" = 0. A control narrowed to drop uppercase
    # loses 5,184 of them, so that census can in fact detect a narrowing.
    #
    # DOES NOT COVER -- residual, stated, not fixed. Any raw tag the line-start
    # test does not see. The plain form is a block-forging tag LATER on the same
    # line, e.g.  text <span style=...>...</span>  : not escaped, here or
    # before, it renders as inline raw HTML, and a browser still turns that into
    # the block the tag names (a raw <h2> inside <p> renders as a heading). The
    # same residual in forms that example does not show: a tag preceded by a
    # non-indentation space (NBSP, U+3000, ZWSP, a BOM) at the line start; a
    # tag after 4 or more spaces, or a tab, on a line that continues a paragraph
    # -- inline raw HTML, not indented code, because indented code cannot
    # interrupt a paragraph (10 such lines in the corpus above: 5 inside a
    # fenced block, where they are code, and 5 continuing a paragraph after a
    # non-blank line); and, under a list item, a tag on the FOLLOWING line
    # indented to the item content column plus at most 3 (4 to 5 spaces under
    # "- ", 4 to 7 under "10. "), which opens a real block at that column. All
    # of these were live before this change too.
    # Escaping anywhere on a line needs a pass over the whole line, and the
    # obvious one is unaffordable: jq gsub costs O(matches x length) on one
    # string, so one line of N openers costs, for N of 4,000 / 8,000 / 16,000 /
    # 32,000, about 0.5 / 1.8 / 7.2 / 28.3 s against 0.007 to 0.012 s for the
    # rule above. That is not cosmetic: this script runs under set -e, so a
    # jq killed by a signal aborts the hook with the jq status and a
    # Terminated line on stderr; nothing is written, the previous note stands,
    # and nothing reaches the NOTE. If a harness timeout kills the shell
    # instead, set -e never runs and jq is orphaned -- same outcome, different
    # mechanism; which one the harness does was not determined. (The exit-0
    # path just below the jq call is for a jq that SUCCEEDS with an empty
    # body.)
    # Do NOT read that as "no anywhere-on-the-line pass is affordable". A
    # split/join reformulation was built here and measured LIKE FOR LIKE, as an
    # extra step inside this same defang: 0.268 s at 32,000 openers on one line
    # and 1.375 s at 128,000, and 1.00x to 1.25x of this rule on ordinary shapes
    # (N lines with one opener, and prose with no tag at all). On cost it is
    # affordable. It is not shipped because this change was scoped to the line
    # start, and because only its COST was measured: backslash parity before a
    # "<", the mid-line backslash it would insert into text that mask() has to
    # match afterwards, and escape-set monotonicity were NOT checked, and those
    # are where the two earlier attempts at this actually died.
    #
    # ALSO RESIDUAL: a block opens at a container content column too --
    # "- <span>", "> <span>", "1. <span>" -- so the line start is not the only
    # place a block can open. Do not restate this rule as covering every opener.
    # And a block such an opener opens runs to the next blank line as raw HTML,
    # so the backslashes this rule puts on the lines inside it are literal text
    # there: one uncovered opener exposes a run, not a line (the nine-name rule
    # had the same property).
    # Frequency is no argument here, only structure: 0 such lines in the corpus
    # above, and 43 lines carrying an h1-h6 tag away from the line start. Read
    # one by one, all 43 are text that mentions or counts a tag -- notes about
    # this rule, tallies over a generated file, a line of Python -- not a forged
    # turn; the shape is live in every one of them all the same.
    #
    # mask() INTERACTION: ARGUED, NOT MEASURED. mask() is untouched, and this
    # rule inserts one backslash at column 0 to 3 immediately before a "<" --
    # the position the nine-name rule already used, so no new insertion
    # position exists. None of the mask rules anchors on "<"; the PEM rules
    # match their -----BEGIN / -----END markers wherever they sit on a line;
    # and the two line-anchored patterns, the ~~~ terminator of the PEM range
    # and the whole-line base64 catch-all, cannot match a line whose first
    # non-space byte is "<" or a backslash. A differential with
    # credential-shaped fixtures was attempted by three reviewers in this
    # series (at least five attempts) and the secret guards blocked every one,
    # so this is an argument from the insertion position and the rule text,
    # still open. Do not upgrade it to a measurement without running one.
    #
    # COST, along these axes and only these. Matches per line: one line of N
    # openers, N from 4,000 to 32,000 -- 0.007 s to 0.012 s, flat, and equal to
    # the nine-name rule. Backslash-run length before a non-matching "<": N from
    # 16,000 to 128,000 -- 0.008 s to 0.019 s, flat, equal. Line count: N lines
    # of one opener each, N from 4,000 to 32,000, in two shapes (2026-09-14, min
    # of 5 to 9 interleaved runs). On a line BOTH rules escape (<p>x) this one
    # is cheaper, 0.83x to 0.95x, because its test is cheaper than the nine-way
    # alternation; on prose with no tag likewise, 0.79x to 0.91x. On a line only
    # THIS rule escapes (<aside>x) it pays the sub the nine-name rule skipped:
    # roughly 1.0x to 1.25x -- tenths of a second at 32,000 lines. The ratio
    # reproduced across three measurers; the absolute delta did not, run to
    # run on a shared machine, so none is stated. Both arms grew about 2.1x to
    # 3.4x per doubling in that measurement; the upper end of that was the
    # quadratic reconstruction described below, since replaced, not per-line
    # cost -- the per-line rules themselves grow about 2.1x per doubling.
    # Output: one byte per escaped LINE, never per match,
    # so at most one byte per line of input; on four real transcripts of 3 MB
    # to 78 MB it added 20 to 392 bytes. Peak RSS on those four, both arms:
    # about 22 / 199 / 428 MB, and 1.2 to 1.3 GB on the largest, where one arm
    # scatters by about 100 MB run to run and the two arms overlap -- no
    # increase measured, and no decrease claimed.
    # Fidelity, not cost: these per-line rules run on EVERY line of a text
    # turn, inside a fence or not -- only the fence-run rule below reads
    # $unbalanced. So a tag line inside a balanced code block the model wrote in
    # prose (an HTML sample: <html>, <ul>, <li>) gets the backslash as well, and
    # a reader sees it literally there. The nine-name rule did this for its nine
    # names; this rule does it for every tag line -- 15 of the 1,970 hits above
    # sit inside a fence. A line-start autolink (<https://...>, <user@host>) is
    # escaped too and renders as literal text instead of a link: 0 such lines in
    # the corpus.
    # Those are the axes that WERE varied. Two earlier attempts at this line
    # each shipped a sentence claiming the search for a costly shape was
    # finished, and both sentences were false, the second one measured over a
    # corpus in which every line had exactly one match. So: no such sentence
    # here. If you add a pass, vary an axis this list does not name.
    # fence_m, not_a_fence and esc_bs come from fence_jq above.
    # WHICH runs close is reader-dependent, and closing TOGGLES parity, so the
    # question cannot be settled on the rule of any one reader. CommonMark ends a
    # fence on spaces and tabs after the closing run and nothing else, while the
    # readers Markdown tooling is written with simply trim the rest of the line --
    # and those are not even ordered against each other (measured 2026-09-13):
    # jq [[:space:]] HERE, like Python str.isspace, is Unicode White_Space and ends
    # a fence on NEL, which ECMA-262 trim() does not; trim(), which the test oracle
    # for this renderer uses, ends one on U+FEFF, which jq does not. They disagree
    # in BOTH directions.
    # Scoring such a run CLOSED leaves a turn the strict reader still has OPEN: the
    # opening run of the next tool result closes it and that untrusted body lands at
    # top level. But scoring it OPEN is not the fix either, because closing toggles
    # parity -- three runs whose middle one carries a form feed then end BALANCED
    # for the strict reader, nothing is escaped, and the LENIENT reader is the one
    # left open. Narrowing this rule is not monotone. The sizer above is -- counting
    # more runs only makes a fence LONGER -- which is why the same leniency is safe
    # there and settles nothing here.
    # So close only on what EVERY reader closes on, and when a run is one that only
    # SOME reader closes on, stop tracking parity instead of guessing: leave the
    # fence open under a marker no run can match (fence_m yields only ~ or `), so it
    # stays open to the end of the turn and every run in the turn is escaped. With
    # no such run all readers agree run for run, so this parity is theirs; with one,
    # the escaped turn carries no fence at all, which is balanced for all of them.
    # Either way this escapes a SUPERSET of what the single [[:space:]] rule escaped,
    # so no turn it contained can leak now.
    # Measured over 27 transcripts -- 14,219 text turns, 142,777 lines, 18,587 of
    # them a fence run: 0 carry such a trailer. This widens the escaping on the
    # attack shape and on nothing else.
    def ends_fence: test("^[ \t]*$");
    # may_end_fence is defined at the top of this program, shared with the fence
    # sizer: [[:space:]] plus U+FEFF and U+180E, a superset of every set above,
    # which is what makes no-ambiguous-run mean every reader agrees.
    # ANSI colour and line-clear sequences are removed here, per line and BEFORE
    # every escape below, for the same reason fence removes them: the assembled
    # note no longer passes through strip_ansi, and a text turn is the one body
    # path that did not go through fence. Left in, `ESC[0m## User` is not an ATX
    # heading to the rule below (the line does not START with `#`) but IS one to
    # a renderer that discards the sequence first -- an unescaped, forged turn.
    # Same sequences as fence and strip_ansi (strip_sgr); keep them in step.
    (normalize_nul | split("\n")
     | map(strip_sgr | split("\r")
           | if length == 0 then [""] else . end
           | if length > 1 and .[-1] == "" then {l: (.[0:-1]), cr: "\r"} else {l: ., cr: ""} end)) as $g
    | ([$g[] | .l | length]) as $sizes
    | ([$g[] | .cr]) as $tails
    | ([$g[] | .l[]]) as $L
    | ([$g[] | ((.cr != "") or ((.l | length) > 1)) as $c | .l[] | $c]) as $crL
    | ((reduce range(0; $L|length) as $i ({o:null, n:0};
          ($L[$i] | fence_m) as $m
          | if $m == null then .
            elif $crL[$i] or ($m.info | test("[\u2028\u2029]")) then {o:"?", n:0}
            elif .o == null then
              (if not_a_fence($m) then .
               elif ($m.pad | length) > 0 then {o:"?", n:0}
               else {o:($m.run[0:1]), n:($m.run|length)} end)
            elif ($m.run[0:1]) == .o and (($m.run|length) >= .n) and ($m.info | may_end_fence) then
              (if ($m.info | ends_fence) then {o:null, n:0} else {o:"?", n:0} end)
            else . end)) | .o != null) as $unbalanced
    | [ range(0; $L|length) as $i
        | $L[$i]
        | sub("^(?<s> {0,3})(?<h>#{1,6}[ \t])"; "\(.s)\\\(.h)")
        | if ($i > 0) and ($L[$i-1] | test("[^ \t]")) and test("^ {0,3}(=+|-+)[[:space:]]*$") then esc_bs else . end
        | if test("^ {0,3}<(?:[!?]|/?[A-Za-z])") then esc_bs else . end
        | if $unbalanced and ((fence_m) != null) then esc_bs else . end ] as $E
    | [ foreach range(0; $sizes|length) as $k (0; . + $sizes[$k];
          . as $end | ($E[($end - $sizes[$k]) : $end] | join("\r")) + $tails[$k]) ]
    | join("\n");
  def clean_user:
    gsub("<(?:local-command-caveat|local-command-stdout|local-command-stderr|command-name|command-message|command-args|system-reminder|user-prompt-submit-hook|bash-input|bash-stdout|bash-stderr)[^>]*>.*?</[^>]+>"; ""; "s")
    | gsub("^[[:space:]]+|[[:space:]]+$"; "");
  def tool_result_text:
    if type == "string" then .
    elif type == "array" then
      ([ .[] | if .type == "text" then (.text // "") else "[" + (.type // "block") + "]" end ] | join("\n"))
    elif . == null then ""
    else tojson end;
  [ .[]
    | select((.type == "user" or .type == "assistant") and ((.isMeta // false) | not))
    | . as $line
    | (.message.content // []) as $content
    | if .type == "user" then
        (if ($content | type) == "string" then
           (($content | clean_user | defang) as $cleaned
            | if ($cleaned | length) > 0
              then [ "## 👤 User — " + ($line | ts) + "\n\n" + $cleaned ] else [] end)
         else
           [ $content[]
             | if .type == "text" then
                 (((.text // "") | clean_user | defang) as $cleaned
                  | if ($cleaned | length) > 0
                    then "## 👤 User — " + ($line | ts) + "\n\n" + $cleaned else empty end)
               elif .type == "tool_result" then "#### 📥 Tool result\n\n" + fence(""; (.content | tool_result_text))
               else empty end ]
         end)
      else
        [ $content[]
          | if .type == "text" then "## 🤖 Assistant — " + ($line | ts) + "\n\n" + ((.text // "") | defang)
            elif .type == "thinking" then "#### 💭 Thinking\n\n" + fence(""; (.thinking // ""))
            elif .type == "tool_use" then
              (if .name == "Bash" then
                 "#### 🔧 Bash — " + ((.input.description // "") | strip_sgr | gsub("[[:space:]]+"; " ")) + "\n\n" + fence("bash"; (.input.command // ""))
               else
                 "#### 🔧 Tool use: " + (.name // "unknown") + "\n\n" + fence("json"; ((.input // {}) | tojson))
               end)
            else empty end ]
      end
    | .[]
  ] | join("\n\n")
'

yaml_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
# `project` / `repos` / `tags` carry basenames of the checkouts worked in, and
# `mask` can replace one outright with `***MASKED***`. Emitted BARE, a scalar
# starting with `*` is a YAML alias, so the whole frontmatter throws and
# parseMarkdownSafe degrades the note to NO frontmatter — no id, no title, no
# project, `tags: []` — for every reader on the MCP side. Quote them the way
# `title` and `branch` already are.
#
# yaml_seq quotes each ELEMENT, never the whole flow sequence: `repos: "a, b"`
# parses, but the list silently becomes a string, and `tags` is on the server's
# frontmatter allowlist, so that type change would travel into the read path.
# Escaping runs BEFORE the space split, so a `"` or `\` inside a name cannot
# close its own element and open a frontmatter key of its own.
#
# Empty fragments (a name with a leading, trailing or doubled space) are
# DROPPED rather than quoted. Bare, `[a, , b]` parsed to a null that the read
# path's `item != null` filter (src/frontmatter.ts, toStringArray) took back out
# of `tags`, whereas a quoted `""` would PASS that filter and add a member. So
# dropping is what keeps `tags` exactly the array the bare emitter delivered,
# and it leaves `repos` — which `toPublicDocument` (src/server.ts) returns
# wholesale, so it DOES reach every client's `fetch_document` payload — those
# same names without the bare null between them.
#
# What quoting does change, for the names YAML used to auto-type: a checkout
# named `null` reached the read path with `project` DELETED and its tag
# filtered out, and one named `2026-01-01` as a Date that `String(value)`
# renders differently per timezone and locale — both are now the literal name.
# `project` also keeps edge whitespace that a bare scalar was trimmed of
# (`repos`/`tags` do not, per the paragraph above). All pinned in
# tests/sessionArchive.test.ts.
yaml_seq() {
  local escaped
  escaped="$(yaml_escape "$1" | sed 's/  */ /g; s/^ //; s/ $//')"
  [ -n "$escaped" ] || return 0
  printf '"%s"' "$(printf '%s' "$escaped" | sed 's/ /", "/g')"
}
# mask() runs on the assembled note AFTER defang has decided each text turn's
# fence parity, and it can delete a backtick from a run's info string: a line
# at column 0 that opened nothing becomes an opener, the note's parity flips,
# and the next tool result's body lands at top level (#228). This pass compares
# normalized lines before and after mask() and escapes newly counted runs AND
# runs whose closing ability changes (#295 F1). A tilde run with nonempty info
# already counts as an opener, but deleting its info makes it a closer too:
# count and parity alone cannot detect that escape. Compare the exact run and
# closing trailer: different readers trim different whitespace subsets, so
# even a change between two may_end_fence trailers must fail closed. Unchanged
# renderer fences keep their syntax. Segments split on CR are compared the way
# defang reads them; if their number differs, every
# counting segment is escaped. mask() can
# also take one away: a keyword rule's separator matches CR, so a run that
# follows `key:` and a CR can be masked as the value. That is harmless only
# because defang gives a run on a line split by a bare CR the absorbing
# marker, so every run in that text turn is already escaped, and in a tool
# result the run is content. A change to that defang rule has to re-check
# this pass. Lines are emitted one at a time, not joined: a join over every
# line of a note is quadratic in jq 1.8.2 (0.30 / 0.98 / 4.30 s for 20,000 /
# 40,000 / 80,000 lines). mask() never adds or removes a line; if the counts
# differ, the program halts with status 9 and the note is not written
# (below).
refence_jq="$fence_jq"'
  def counts: fence_m as $m | $m != null and (not_a_fence($m) | not);
  def closing_role:
    # NEL + FEFF becoming FEFF changes trim-based closing but not strict or
    # union closing. Preserve the exact trailer to cover every reader subset.
    fence_m as $m
    | if $m != null and ($m.info | may_end_fence)
      then [$m.run, $m.info] else null end;
  def newly_closes($before):
    closing_role as $after | $after != null and $after != ($before | closing_role);
  ($a | normalize_nul | split("\n")) as $A | ($b | normalize_nul | split("\n")) as $B | ($B | length) as $n
  | if ($A | length) != $n then "mask() changed the line count" | halt_error(9)
    else range(0; $n) as $i
      | (($A[$i] | split("\r")) as $x | ($B[$i] | split("\r")) as $y
         | [ range(0; $y | length) as $j
             | $y[$j]
             | if counts and ((($x | length) != ($y | length)) or (($x[$j] | counts) | not) or newly_closes($x[$j])) then esc_bs else . end ]
         | join("\r"))
        + (if $i < $n - 1 then "\n" else "" end)
    end
'

# ANSI escape sequences (colors, line clears) leak into raw tool output and
# make the note unreadable in Obsidian — strip them everywhere.
ESC_CHAR="$(printf '\033')"
strip_ansi() { sed -E "s/${ESC_CHAR}\[[0-9;]*[mK]//g"; }
now_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
tmp="$(mktemp)"
body_tmp="$(mktemp)"
masked_tmp="$(mktemp)"
fenced_tmp="$(mktemp)"
trap 'rm -f "$tmp" "$body_tmp" "$masked_tmp" "$fenced_tmp"' EXIT

jq -rs "$body_jq" "$transcript" > "$body_tmp"
# No real conversation turns -> write nothing (no orphan stubs, and never
# overwrite a good note with an empty regeneration).
grep -q '[^[:space:]]' "$body_tmp" || exit 0

# Mask every free-text / path-derived frontmatter value INDIVIDUALLY, before
# assembling the note. Previously the whole block was piped through `mask`, but
# that let the value pattern consume the closing quote of a quoted value
# containing a `key=…`/`token=…` substring (a branch or title), reintroducing
# malformed YAML. Masking each value up front — and the body separately below —
# preserves the full masking coverage (title / branch / project / repos / tags /
# body; project & repos are basenames derived from cwd / tool-input paths, so a
# checkout literally named `token=…` must still be masked) while leaving the YAML
# quotes intact. The remaining fields are a literal, a UUID, and timestamps,
# which cannot carry secrets.
# The hook masks the body plus one newline, and refence_jq compares exactly
# that input with mask()'s output. A note whose lines no longer line up cannot
# be re-checked, so it is not written: the previous note stays, and the hook
# still exits 0 so the turn is not blocked. The same holds when jq fails for
# any other reason. Only jq's status is read: its message is never shown,
# because an error from jq can quote its input, and the input here is the
# note before masking.
printf '\n' >> "$body_tmp"
mask < "$body_tmp" > "$masked_tmp"
refence_status=0
jq -jn --rawfile a "$body_tmp" --rawfile b "$masked_tmp" "$refence_jq" > "$fenced_tmp" 2>/dev/null || refence_status=$?
if [ "$refence_status" -eq 9 ]; then
  printf 'session-archive: masking changed the line count of the note, so its fences could not be re-checked. Not archiving this turn.\n' >&2
  exit 0
elif [ "$refence_status" -ne 0 ]; then
  printf 'session-archive: the fence re-check after masking failed (jq exit %s). Not archiving this turn.\n' "$refence_status" >&2
  exit 0
fi

title_masked="$(printf '%s' "$title" | mask)"
branch_masked="$(printf '%s' "$branch" | mask)"
project_masked="$(printf '%s' "$repo" | mask)"
repos_masked="$(printf '%s' "$repos" | mask)"
{
  {
    printf -- '---\n'
    printf 'id: cc-session-%s\n' "$session_id"
    printf 'title: "%s"\n' "$(yaml_escape "$title_masked")"
    printf 'client: claude-code\n'
    printf 'project: "%s"\n' "$(yaml_escape "$project_masked")"
    printf 'date: %s\n' "$date_start"
    printf 'branch: "%s"\n' "$(yaml_escape "$branch_masked")"
    printf 'session_id: %s\n' "$session_id"
    printf 'repos: [%s]\n' "$(yaml_seq "$repos_masked")"
    printf 'tags: [%s]\n' "$(yaml_seq "claude-code-session $repos_masked")"
    printf 'updated_at: %s\n' "$now_iso"
    printf -- '---\n\n'
    printf '# %s\n\n' "$title_masked"
  } | strip_ansi
  cat "$fenced_tmp"
} > "$tmp"

# Idempotence: skip the rewrite if nothing changed apart from the updated_at
# stamp. Do NOT exit here — a commit from a previous turn may still be
# unpushed (transient push failure), and the git block below must retry it.
if [ -f "$dest" ] && diff -q \
  <(grep -v '^updated_at: ' "$dest") <(grep -v '^updated_at: ' "$tmp") >/dev/null 2>&1; then
  rm -f "$tmp"
else
  mv "$tmp" "$dest"
fi
rm -f "$body_tmp" "$masked_tmp" "$fenced_tmp"
trap - EXIT

# --- commit & push (only the generated note; never `git add -A`) -----------
(
  cd "$VAULT_REPO" || exit 0
  git add -- "$rel_path" || exit 0
  if [ -n "$old_rel" ]; then
    git add -- "$old_rel" || true # records the deletion side of the rename
  fi
  if ! git diff --cached --quiet; then
    if [ "$mode" = "precompact" ]; then
      git commit -q -m "claude session: precompact snapshot $date_start $project_masked ($sid8)" || exit 0
    else
      git commit -q -m "claude session: $date_start $project_masked ($sid8)" || exit 0
    fi
  fi
  # Push whenever unpushed session commits remain — including one committed on
  # a previous turn whose push failed (an ephemeral container must not end with
  # the archive stranded in a local commit). Turns that carry only someone
  # else's local commits are never pushed.
  if upstream="$(git rev-parse --abbrev-ref '@{u}' 2>/dev/null)"; then
    git log "$upstream"..HEAD --format=%s 2>/dev/null | grep -q '^claude session:' || exit 0
  fi
  for delay in 0 2 4 8 16; do
    [ "$delay" -gt 0 ] && sleep "$delay"
    if git push -u origin HEAD >/dev/null 2>&1; then
      exit 0
    fi
    # Non-fast-forward (another session pushed first): rebase and retry.
    git pull --rebase --autostash origin "$(git branch --show-current)" >/dev/null 2>&1 \
      || git rebase --abort >/dev/null 2>&1 || true
  done
) || true
exit 0
