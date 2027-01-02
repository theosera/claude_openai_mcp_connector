# Operations — running the connector reliably

This guide is for keeping the **HTTP (web) connector** up so that ChatGPT /
Claude.ai stay connected. Local stdio clients (Claude Code / Codex / Claude
Desktop) launch the process themselves and have nothing to keep alive — if you
only use those, you can skip this document, with one exception:
[§6](#6-sandboxing-the-local-stdio-server-bwrap-optional) is an optional
sandbox recipe for that locally-spawned stdio server.

> TL;DR — two things still cause "the connection dropped" (a third used to, and
> no longer does — see [§1.C](#c-mcp-sessions-in-process-memory--removed-no-longer-a-cause)):
>
> 1. **The tunnel URL changes.** A Cloudflare _quick_ tunnel
>    (`trycloudflare.com`) gets a new random hostname every restart, and that
>    hostname is the OAuth issuer + token audience, so a change breaks the
>    registered connector. → Use a **named tunnel with a fixed domain**.
> 2. **OAuth state is in memory by default.** Tokens and dynamically-registered
>    clients live in process memory and are dropped on restart, forcing a
>    re-auth. → **Persist that state** with `MCP_OAUTH_STATE_FILE` and/or **keep
>    the process alive** under a supervisor (systemd/launchd) with auto-restart
>    (§1.B).

---

## 1. Why connections drop (and the fix)

### A. Ephemeral tunnel URL — the biggest pitfall

`cloudflared tunnel --url http://127.0.0.1:8787` opens a **quick tunnel** whose
`https://<random>.trycloudflare.com` hostname is **regenerated on every
restart**. That URL is used as:

- the OAuth **issuer** (`MCP_HTTP_PUBLIC_URL`), and
- the token **audience** (RFC 8707 binding), and
- the DNS-rebinding allowlist host.

So when it changes, every issued token and the client's saved server URL become
invalid at once — the connector simply stops working.

**Fix: use a named tunnel bound to a domain you control.** The hostname then
never changes:

```bash
cloudflared tunnel login
cloudflared tunnel create vault
cloudflared tunnel route dns vault vault.example.com   # your domain
cloudflared tunnel run vault                            # always https://vault.example.com
```

> **Prerequisites for a named tunnel:** unlike the quick tunnel (which needs no
> account), `cloudflared tunnel login` / `route dns` require a **Cloudflare
> account** (the free plan is enough) **and a domain managed in Cloudflare**.
>
> **Cloudflare is not mandatory** — the only real requirement is a **stable
> HTTPS URL that reaches `127.0.0.1:<port>`**. Equivalent options:
>
> - **Tailscale Funnel** — account required, but no domain to buy (you get a
>   stable `*.ts.net` URL). See
>   [§2 · macOS: Tailscale Funnel + launchd](#macos-tailscale-funnel--launchd)
>   for the concrete `tailscale funnel` + launchd runbook.
> - **ngrok** — a stable domain on a paid plan.
> - **Your own server + reverse proxy** (nginx / Caddy + Let's Encrypt) with a
>   domain you already own — no Cloudflare needed.
> - Staying on the **quick tunnel** works without any account, but the URL
>   changes on restart (you must update `MCP_HTTP_PUBLIC_URL` and re-auth each
>   time), so it is not recommended for regular use.
>
> Whichever you pick, set `MCP_HTTP_PUBLIC_URL` to that stable URL and register
> `<stable-url>/mcp` in the client.

### B. OAuth state — in-memory by default, persistable via a state file

By default (`src/oauth/store.ts`) the OAuth **access tokens, refresh tokens,
and dynamically-registered clients are ephemeral process state**, which means:

- Restarting the server **invalidates all tokens**; web clients must run the
  OAuth flow again (re-enter `MCP_OAUTH_PASSWORD`).
- Access-token TTL defaults to 1h and refresh to 30d (`MCP_OAUTH_ACCESS_TTL` /
  `MCP_OAUTH_REFRESH_TTL`), but the refresh token is also in memory, so a
  restart drops it too.
- One login lasts at most 90 days (`MCP_OAUTH_GRANT_TTL`, in seconds), however
  often its tokens are refreshed. After that the client has to go through the
  login page again. Its registration stays, so ChatGPT does not have to recreate
  its app. A connection carried over from a state file written before this limit
  existed starts counting when that file is first loaded. A shorter value takes
  effect at the next start, for access tokens already issued as well.

**Fix 1: persist the OAuth state.** ("OAuth session" below means the
authorization a web client already completed — its registration and tokens. The
MCP **protocol** session is a different thing and no longer exists at all; the
endpoint is stateless on both protocol eras.) Set
`MCP_OAUTH_STATE_FILE=/abs/path/to/oauth-state.json` and registered clients and
tokens survive restarts — ChatGPT and Claude.ai stay authorized (both share the
same store, so one file covers every web client). Security properties:

- Tokens are stored **as sha256 hashes** — the file never contains a
  recoverable credential (hash-at-rest, not just encryption).
- The file is written atomically with mode `0600` and carries an **HMAC keyed
  from `MCP_OAUTH_PASSWORD`** (scrypt-derived), so the server trusts nothing in
  a file that was changed, damaged, written by another version, or written
  under another password. Such a file is never used and never overwritten: the
  server refuses to start on it (the next points).
- A state file that exists but **cannot be read** is one case: the server
  **refuses to start** (#258). This happens when the file itself cannot be
  read: its owner or mode changed, the path is a directory, or the disk
  returns an I/O error. The log shows
  `MCP_OAUTH_STATE_FILE is set but the state file could not be read (<code>)`,
  with the error code only. (A parent directory that cannot be entered is
  refused earlier, by the configuration check, with its own message.) For an
  unreadable file, starting empty instead would let the next save replace it,
  which needs write permission on the directory only, and every registration
  in it would be lost. Under launchd with `KeepAlive`, the
  agent is restarted and refused again until the file is fixed, so that line
  repeats in its `StandardErrorPath` log. **Fix the file's ownership and
  permissions:** it should be mode `0600` and owned by the account the server
  runs as. The next restart then loads it. Do not delete the file to get the
  server up again: that loses every registration, and ChatGPT has to delete and
  recreate its app.
- **A symbolic link at the path** stops the server too, whether or not its
  target is there (#263): `MCP_OAUTH_STATE_FILE is set but the path is a
  symbolic link.` A save writes a temporary file beside the path and renames it
  over, which replaces the link itself: with the target there, the server would
  read it once and from then on write beside it, leaving the target with the
  old state; with the target missing (an unmounted volume), the first save
  would take the link's place. **Set `MCP_OAUTH_STATE_FILE` to the path of the
  file itself** (mount its volume first if it is on one), and start again.
  A directory above the file may still be a link; only the last component is
  checked. ⚠️ **This changes an upgrade:** a deployment whose
  `MCP_OAUTH_STATE_FILE` is still a link does not start after it. Nothing is
  lost — point the variable at the file the link names, and it loads. (If a save
  by an earlier build already replaced the link, the path is now a regular
  file holding the current state, it starts as before, and the file the link
  named holds an older one.)
- A state file that reads but **does not verify** stops the server as well
  (#263). The log
  shows `MCP_OAUTH_STATE_FILE is set but the state file did not verify: …`. A
  wrong password, a damaged file and an edited one look the same to the
  server, so the message names no single cause, and it carries no path, no
  password and nothing from the file. The file is left exactly as it was.
  (Before #263 the server started empty instead, and its next save replaced
  the file: every registration in it was lost.)
  - **If `MCP_OAUTH_PASSWORD` is wrong** — a typo, or an old value — set the
    one that wrote the file and start again. Every registration and every live
    token comes back, and no connector has to do anything.
  - **If the file was damaged or edited**, what it held cannot be read back
    from it. Restore it from a backup if you have one. Otherwise move it aside
    as in the steps below and start without it: every connector must connect
    again, and ChatGPT has to delete and recreate its app.
- **Changing `MCP_OAUTH_PASSWORD` on purpose** revokes every persisted session
  at once, and it now takes one step it did not take before (#263): the old
  state file has to be moved aside, because the server will not start on a
  file written under another password.
  1. Stop the server and keep it stopped: under launchd with `KeepAlive`,
     `launchctl bootout`; under systemd, `systemctl stop`.
  2. Check which environment file and which `MCP_OAUTH_STATE_FILE` it uses.
  3. Move the state file aside, outside the vault (a knowledge root is a read
     surface), to a name that does not exist yet; do not overwrite an earlier
     one. If the move fails, stop here. For example, with the variable set to
     the path from step 2 and a directory of your own outside the vault:

     ```bash
     aside="$HOME/oauth-state-backups/oauth-state.$(date +%Y%m%d-%H%M%S).json"
     mkdir -p -m 700 "$(dirname "$aside")"
     mv -n "$MCP_OAUTH_STATE_FILE" "$aside"   # -n: never replace an existing file
     test ! -e "$MCP_OAUTH_STATE_FILE" && test -f "$aside" && echo moved || echo "NOT moved: stop"
     ```
  4. Change the password and start the server. It starts as a first run.
  5. Connect a client, restart, and check that its registration is still
     there.

  Every connector must connect again, and ChatGPT has to delete and recreate
  its app. Do not undo the change by moving the old file back with the old
  password: every token in it that has not expired would work again.
- Authorization codes are never persisted; they are single-use with a TTL of
  60 seconds by default, configurable via `MCP_OAUTH_CODE_TTL`.
- A rotated refresh token is **not** invalidated immediately — it is
  deliberately kept, on disk as well, for a replay-grace window
  (`ROTATION_GRACE_MS`, 60 s), so a client that lost the response can present
  it again: that presentation revokes everything minted above it and issues a
  fresh pair. **That window is an upper bound, not a guarantee** — the record
  can stop being usable earlier, and being refused is not the same as being
  gone. A later mint can evict it under the token cap, a replay of an ancestor
  revokes it as part of that family, and a presentation under the wrong
  `client_id` is refused while leaving it in place. Read
  `src/oauth/store.ts::rotateRefreshToken` for which arm does which;
  enumerating them here is how a list ends up one short.
- Presented again **after** that window, a spent refresh token ends its whole
  connection: the client has to log in again, and the server logs
  `[oauth] a spent refresh token was presented again; its connection was ended
  and must log in again`. A client that simply came back with an old token
  causes the same line. If it repeats, or you cannot tell which client it was,
  stop the server, remove the registration (`oauth:registrations`) and connect
  again.
- The cap case is narrower than "the map filled up". `enforceCap` runs during a
  mint, and only while the map is **over** `maxTokens` — sitting at the cap
  sweeps nothing. It then takes the oldest entry of the client that holds the
  most, other than the record the current rotation is standing on, so one
  client's own mints do not push out another's.
- What bounds the cap case in a deployment is not this window at all. `POST
  /token` is rate-limited, charged **only on a successful `refresh_token`
  grant**, twice: against the client the token is bound to, and against a total
  keyed on `req.socket.remoteAddress`. Both derive from `accessTokenTtlSec` and
  are 30 and 240 per 60-second window at the default TTL, so the thousands of
  rotations an eviction needs are not available to one client or to one peer.
  In the supported deployment, a loopback bind behind a tunnel or a same-host
  proxy, that peer is the local tunnel or proxy process. **Every remote caller
  therefore shares the total.** This was measured through Tailscale Funnel
  (#205); other tunnels and proxies work the same way but were not measured.
  A direct bind reachable from many hosts gives each source IP its own bucket,
  and this bound then does not hold as stated.
- Persistence is narrower than "deletions reach disk". The three arms of
  `rotateRefreshToken` — expiry, a never-rotated `client_id` mismatch, and a
  successful rotation — each write through as they happen. Other paths do not:
  `validateAccessToken` and `evictExpired` remove records without calling
  `save()`. And for tokens, a failed save is reported as a warning without
  failing the request, so on those arms "written" means attempted rather than
  confirmed. Two registration steps are the exception (next bullet): they are
  not answered unless they reached the file. So is the registration command
  below, which reports a failed write as a failure.
- What none of this buys you any more is single use across a restart.
- **A client registration is removed automatically only if nobody ever
  consented to it (#184).** What decides is whether the owner has entered the
  password for it, not whether it holds a token:
  - A new registration waits for its first consent. If nobody consents within
    **24 hours of its creation**, it is removed the next time anything
    registers, or at the next start. Opening the consent page does not extend
    the 24 hours.
  - Once the password has been entered for it, a registration is kept, even
    after every token it held has expired. Nothing removes it automatically.
  - A registration read from a state file written before this change is kept
    the same way, because such a file cannot tell a used registration from an
    unused one.
  - **Rolling back and forward again.** An older build does not record
    consent, so a registration created by this version and authorized on the
    older one is still saved as waiting. On the way forward it is recognized
    by its live tokens and kept. If every token it held expired before you
    moved forward again, nothing shows that it was authorized, and it is
    removed like any registration nobody consented to.
  - At most 20 registrations may be waiting for consent at once, and at most
    100 may exist in all. When either is reached, `/register` answers
    `503 temporarily_unavailable` and removes nothing. Connectors that are
    already registered keep working. The 503 is this endpoint's own way of
    saying "not now"; RFC 7591 does not define it for registration, and how
    ChatGPT and Claude.ai display it has not been measured.
  - 24 hours and 20 are provisional values. Nothing was measured to choose them.
  - A registration, or a consent, that could not be written to the state file
    is not answered as a success: `/register` answers 503 and the consent page
    asks to try again. Every password entry records consent, so while saves
    keep failing this also stops an already-authorized connector from signing
    in again, not only new ones. Tokens themselves are still issued when their
    save fails.
  - Anyone who can reach `/register` can fill the 20 waiting slots, and can
    keep them full for as long as they keep registering. It takes little:
    20 registrations every 24 hours are enough. The rate limit (20 per 10
    minutes) does not stand in the way of that; it is keyed on the socket peer,
    so behind a tunnel a flood also uses up the requests a genuine new
    connector needs. Once the flood stops, the slots come back within 24 hours.
    The connectors you have authorized are never affected.
  - Every registration is also lost in two other ways. One is running without
    a state file and restarting. The other is moving the state file aside,
    which changing `MCP_OAUTH_PASSWORD` on purpose requires (above). After
    either, ChatGPT needs the recovery below. (A state file that does not
    verify no longer loses anything: the server refuses to start and leaves the
    file as it was, #263.)
- **When all 100 slots are taken by authorized registrations** — or by
  registrations carried over from a state file written before this change,
  which are kept the same way. A build before this one removed a registration
  without a token only at its next `/register` or start, so its file can hold
  any number of them, an anonymous caller's included, and they all count from
  the first start after the upgrade. How many a real file holds has not been
  measured. Remove the ones you no longer want with the registration command
  below (stop the server first):
  - **Read the counts at start-up.** With OAuth on, the startup line ends in
    `registrations=given:N,pending:N,unknown:N` — how many registrations the
    owner has authorized, how many are waiting for consent, and how many were
    carried over. Counts only; no client_id or redirect URI is printed. Check
    `unknown` on the first start after an upgrade.
  - **All three at 0 means there was no state file at the path yet**, or it was
    moved aside. A file that could not be read or did not verify does not get
    this far: the server refuses to start (#258, #263).
  - **Do not edit the state file by hand.** It is protected by an HMAC, so an
    edited file does not verify, and the server refuses to start on it until
    it is restored or moved aside — and moving it aside loses every
    registration, the same as deleting it.
  - Deleting the state file remains a last resort, not a procedure: every
    connector must connect again, and ChatGPT has to delete and recreate its
    app.
- **ChatGPT shows `400 Unknown client_id.` on every consent attempt.** Its
  registration is gone from this server: nobody consented to it within 24 hours
  (or an older build swept it after one hour), or the state file was deleted or
  moved aside (or, before #263, failed its integrity check and was replaced).
  ChatGPT keeps the `client_id` with the app and
  does not register again. Uninstalling and reinstalling the app keeps the same
  `client_id`. **Delete the app and create it again**; the new app registers
  afresh. Claude.ai recovers by pressing connect once more.

**Listing and removing a client registration** (`pnpm oauth:registrations`,
#184). It reads and writes the state file through the same code as the server,
so the file keeps its HMAC.

- ⚠️ **Stop the server first. The command cannot fully check that you did.** A
  running server holds the registrations in memory and writes them back on its
  next save, so a registration removed underneath it **silently comes back**.
  `--apply` refuses while anything answers on `MCP_HTTP_HOST`:`MCP_HTTP_PORT`,
  and, just before it writes, unless the file still has the bytes it read, is
  still the same file (device and inode) and still belongs to this account.
  But a server on another port, or one started a moment later, is not seen,
  and **the last check is not a compare-and-swap**: a save that lands between
  it and the write is lost. Stopping the server is the precaution; the checks
  are a backstop. Under launchd with `KeepAlive`, stopping means
  `launchctl bootout`, and `launchctl bootstrap` brings it back.
- Steps, after `pnpm build`:
  1. Stop the server.
  2. `pnpm oauth:registrations list` — one row per registration: its
     `client_id`, its state (`given`, `pending` with the time it will be
     removed, or `unknown`), when it was created and how many live tokens it
     holds. Indented under it are its name and, for each redirect URI, the site
     it leads to (`to=`) and the URI as registered. Rows start at the left
     edge; nothing a caller sent does. The first line says it is a
     snapshot of the file. A registration the file holds as `pending` but
     that has live tokens is shown as `given`, the way the server reads it.
     The name and the redirect URIs are whatever the caller of `/register`
     sent, so each is quoted, cut after six lines, and characters a terminal
     would act on or hide (control and format characters, runs of blanks, and
     `\` itself) are printed as escapes.
  3. `pnpm oauth:registrations remove <client_id>...` — shows what would be
     removed and writes nothing.
  4. The same with `--apply` — removes the named registrations together with
     their access and refresh tokens and rotation records.
  5. Start the server again.
- **Run it as the account the server runs as.** It reads its configuration the
  way the server does (`MCP_ENV_FILE`, then the environment), so it finds the
  same file with the same password. A write replaces the file with one owned
  by whoever ran the command, so `--apply` refuses a file another account
  owns, and a file it cannot read is reported as unreadable, not as missing.
- It refuses, and writes nothing, when the state file does not verify (writing
  would replace it with an empty state and lose every registration), when a
  named `client_id` is not registered, when no `client_id` is named, and when
  it cannot tell whether something answers on the server's address. There is
  no option to remove everything, or everything in some state.
- Loading applies what the server applies at start, so it can drop entries the
  file still holds. The dry run says how many, and `--apply` writes that too.
- Removing a registration ends that registration and its sessions, not the
  client: under dynamic registration it can register again and come back under
  a new `client_id`. ChatGPT does not register again on its own; after its
  registration is removed, it has to delete and recreate its app.
- **Do not edit the state file by hand.** An edited file does not verify, and
  the server refuses to start on it (#263). Deleting the state file remains the
  last resort, not a procedure.

**Fix 2: don't let the process die.** Run it supervised with auto-restart
(below). With the state file, a restart costs nothing. Without it, a restart
drops every registration. Claude.ai then re-authorizes. ChatGPT has to delete
and recreate its app, because it does not register again on its own (#184,
see above). The connector URL stays the same either way.

### C. MCP sessions in process memory — removed, no longer a cause

This one is listed because it **was** a real third cause and you may still see
its symptom described elsewhere. It no longer applies to this server.

The 2025-era Streamable HTTP transport keeps a per-connection **session** in
process memory, keyed by the `Mcp-Session-Id` header the `initialize` handshake
returns. That state is not persistable the way OAuth state is (A/B above): a
restart, a redeploy, or an OOM kill invalidates every session id at once, and
the server answers the client's next request with `404` `unknown_session`,
forcing it to re-initialize. So a supervised process that restarted cleanly
could still surface as "the connection dropped".

**The HTTP endpoint no longer has sessions at all.** Both protocol eras are
served without session state, so there is no session id to invalidate and no
`404 unknown_session` to hit — a restart is transparent to the MCP layer, and
only the OAuth state in §1.B is affected by it. Two consequences worth knowing:

- **A restart now costs nothing at the protocol layer.** With
  `MCP_OAUTH_STATE_FILE` set (§1.B), a restart costs nothing at all.
- **`GET` and `DELETE` on `/mcp` return `405`.** Those are the 2025 session
  operations (server-initiated stream, session teardown). Clients that need
  neither are unaffected; a client that treats `405` on `GET /mcp` as fatal is
  assuming a session model this server does not have.

If you are reading a runbook (including older revisions of this one) that tells
you to capture `mcp-session-id` from the handshake and send it back on
subsequent calls, that step is obsolete — see the manual snippet in
[§9 Step 5](#step-5--verify-each-endpoints-surface).

---

## 2. Stable web deployment

Run **both** the connector and the tunnel as supervised, always-on services on a
host that does not sleep (a small VPS, a home server, or a Raspberry Pi — not a
laptop that suspends).

### systemd (Linux)

```ini
# /etc/systemd/system/vault-mcp.service
[Unit]
Description=Private Vault MCP Connector (HTTP + OAuth)
After=network-online.target
Wants=network-online.target

[Service]
# --- transport / endpoint ---
Environment=MCP_TRANSPORT=http
Environment=MCP_HTTP_PORT=8787
Environment=MCP_HTTP_PUBLIC_URL=https://vault.example.com
# --- OAuth (for ChatGPT / Claude.ai web) ---
Environment=MCP_OAUTH_ENABLED=1
Environment=MCP_OAUTH_PASSWORD=replace-with-a-strong-passphrase
# Persist OAuth clients + tokens across restarts (hashed tokens only; see §1.B):
# Environment=MCP_OAUTH_STATE_FILE=/abs/path/to/state/oauth-state.json
# --- static bearer (for Claude Desktop / Code remote / API) ---
Environment=MCP_AUTH_TOKEN=replace-with-openssl-rand-hex-32
# --- vault ---
Environment=KNOWLEDGE_ROOT=/abs/path/to/vault
# Two-step write patch state. Only used when writes are enabled, but set it
# explicitly to an ABSOLUTE path, for two reasons. Left unset the default lands
# under $HOME (~/.mcp-state/patches-<hash>), which the hardening drop-in below
# hides with ProtectHome= — the directory cannot then be created and the service
# fails at start-up. And a RELATIVE value you set is resolved against the process
# cwd (src/config.ts), which under ProtectSystem=strict may not be covered by
# ReadWritePaths — causing plan_document_update to fail.
Environment=MCP_PATCH_STATE_DIR=/abs/path/to/state/patches
# Writes stay OFF unless you explicitly need them:
# Environment=MCP_HTTP_ALLOW_WRITE=1
# To expose only constrained, create-only Skill writes instead:
# Environment=MCP_SKILLS_SUBDIR=path/to/skills
# Environment=MCP_HTTP_ALLOW_SKILL_WRITE=1
# Pin the cwd so an explicitly RELATIVE setting still resolves predictably
# (the patch-state default is absolute and does not depend on this):
WorkingDirectory=/abs/path/to/claude_openai_mcp_connector
ExecStart=/usr/bin/node /abs/path/to/claude_openai_mcp_connector/dist/index.js
Restart=always
RestartSec=2
# Sandbox hardening lives in a separate drop-in so this base unit stays easy to
# read — see "Sandbox hardening (systemd)" below before you enable the service.

[Install]
WantedBy=multi-user.target
```

Prefer storing secrets in `EnvironmentFile=/etc/vault-mcp.env` (mode `600`)
instead of inline `Environment=` lines, so they don't appear in
`systemctl show`.

#### DNS-rebinding allowlist (`MCP_HTTP_ALLOWED_HOSTS` / `MCP_HTTP_ALLOWED_ORIGINS`)

Neither variable is needed for the unit above — `MCP_HTTP_PUBLIC_URL`'s host is
added to the Host allowlist automatically, and unset defaults to the bind
address plus `localhost`. Set them only to add a second entry (a LAN name, a
second tunnel). What each one compares:

| Variable                   | Compared as                                      | Unset means                                                               |
| -------------------------- | ------------------------------------------------ | ------------------------------------------------------------------------- |
| `MCP_HTTP_ALLOWED_HOSTS`   | **hostname**, port ignored (`vault.example.com`) | `<bind host>:<port>` + `localhost:<port>` (+ the `MCP_HTTP_PUBLIC_URL` host) |
| `MCP_HTTP_ALLOWED_ORIGINS` | **full origin**, exact, scheme included          | the Origin check is skipped entirely                                        |

- A `:port` suffix on a Host entry is accepted and ignored, so entries written
  for older releases keep working unchanged. The port was never a useful
  discriminator: the server listens on exactly one port, which is therefore the
  only port a browser could reach it on whatever the allowlist says. IPv6
  literals work with or without brackets (`[::1]:8787`, `::1`).
- Origins stay an **exact** comparison including the scheme, so
  `http://x.example` is not accepted by an allowlist holding `https://x.example`.
- A request carrying **no** `Origin` header passes even when the list is set:
  non-browser MCP clients (CLI, SDKs) send none, and this check exists to
  constrain browsers. Only a present-but-unlisted value is refused.
- Both checks run at the endpoint boundary, before either protocol era is
  dispatched, so they apply identically to 2025 and 2026-07-28 traffic.

Install the tunnel as a service too:

```bash
sudo cloudflared service install   # runs `cloudflared tunnel run` on boot
sudo systemctl enable --now vault-mcp cloudflared
```

### Sandbox hardening (systemd)

This is **layer 1** of the "sandbox isolation" plan in
[`ROADMAP.md`](./ROADMAP.md#sandbox-isolation--intended-layering): limit the
blast radius **if the server process itself is compromised**. It is
defense-in-depth _on top of_ the app-level path containment (the server already
confines file access to `KNOWLEDGE_ROOT`) — systemd's namespacing now also stops
a compromised process from touching the rest of the host.

Keep it as a **drop-in** so the base unit above stays readable. Create
`/etc/systemd/system/vault-mcp.service.d/hardening.conf`:

```ini
# /etc/systemd/system/vault-mcp.service.d/hardening.conf
[Service]
# No process started by this unit can ever gain new privileges (setuid/setgid
# binaries, file capabilities). Also a precondition for SystemCallFilter below.
NoNewPrivileges=true

# Hide /home, /root, /run/user entirely — keeps a compromised process away from
# ~/.ssh, ~/.aws, shell history, and any stray .env. See the caveat below if the
# vault or EnvironmentFile lives under a home directory.
ProtectHome=true

# Private /tmp and /var/tmp, unshared from the host and wiped on stop — no
# leaking temp files to or from other processes.
PrivateTmp=true

# Mount the entire filesystem (incl. /usr, /etc, /boot) read-only; only the
# paths in ReadWritePaths stay writable. The vault stays *readable* under this
# even with no RW grant.
ProtectSystem=strict
# Grant write access to ONLY what the connector must write:
#   - the two-step patch-state dir (MCP_PATCH_STATE_DIR), needed when writes are on;
#   - the vault itself ONLY if you enabled document or Skill writes.
# In the read-only default (no writes), you can drop this line entirely — the
# vault is still readable under ProtectSystem=strict.
ReadWritePaths=/abs/path/to/state/patches

# Drop ALL Linux capabilities. The connector binds 8787 (>1024), so it needs no
# CAP_NET_BIND_SERVICE or anything else. An empty bounding set means none can be
# acquired even if something tried.
CapabilityBoundingSet=

# Allow only the socket families the HTTP listener + local logging use. Blocks
# AF_NETLINK, AF_PACKET, etc. (raw sockets / kernel-interface families).
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

# Allowlist the "system-service" syscall set; deny the dangerous groups
# (@reboot, @swap, @mount, @debug, @module, @raw-io, …) with EPERM.
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
# Pin to the native ABI so the syscall filter can't be bypassed by issuing
# syscalls through a secondary (e.g. x86 on x86-64) ABI.
SystemCallArchitectures=native

# Forbid memory mappings that are writable AND executable at the same time
# (blocks classic inject-then-execute shellcode). ⚠️ See the Node/V8 caveat below
# — test that the service actually starts with this on.
MemoryDenyWriteExecute=true
```

Apply and verify:

```bash
sudo systemctl daemon-reload
sudo systemctl restart vault-mcp
systemctl status vault-mcp                 # confirm it actually started
systemd-analyze security vault-mcp.service # exposure score; lower is better
```

`systemd-analyze security` scores each directive and flags what is still open —
use it to confirm the drop-in took effect and to find easy further wins
(`ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`,
`RestrictNamespaces`, `LockPersonality`, `RestrictSUIDSGID` are all cheap adds
for this daemon).

**Caveats — read before enabling:**

- **`ProtectHome=true` vs a vault under `/home`.** If `KNOWLEDGE_ROOT`, the
  patch-state dir, or your `EnvironmentFile` lives under a home directory,
  `ProtectHome` makes them invisible and the service fails to read the vault.
  **The patch-state directory is the easy one to miss: left unset it now defaults
  to `~/.mcp-state/patches-<hash>`, so it is under a home directory by default
  even if nothing you wrote put it there** — which is why the base unit above
  sets `MCP_PATCH_STATE_DIR` explicitly rather than leaving it out.
  Prefer moving the vault and state **out of `/home`** (e.g. `/srv/vault`,
  `/var/lib/vault-mcp/state`) for a daemon. If you must keep them under `/home`,
  re-expose just those paths with `BindReadOnlyPaths=`/`BindPaths=`, or relax to
  `ProtectHome=tmpfs`.
- **`MemoryDenyWriteExecute=true` vs Node/V8 JIT.** V8's JIT has historically
  needed W+X pages, and MDWE can make Node crash on start on some versions. Test
  it: if `systemctl status` shows the process dying immediately, either drop this
  one line, or run Node with `--jitless` (no JIT — a performance cost, but it
  keeps MDWE on). Everything else in this drop-in is safe for Node as-is.
- **stdio is a different shape.** The stdio transport has **no network listener**
  and is spawned by the local client (Claude Code / Codex / Claude Desktop), so
  this unit is HTTP-specific. If you ever wrap a stdio invocation in its own unit,
  add **`PrivateNetwork=true`** (it needs zero network) and you can narrow
  `RestrictAddressFamilies=` to just `AF_UNIX`. For the more common case — the
  client spawning the stdio server directly — use the **bwrap recipe in
  [§6](#6-sandboxing-the-local-stdio-server-bwrap-optional)** instead.

### macOS: Tailscale Funnel + launchd

A laptop is **not** the ideal host — macOS sleep pauses the process (see the
caveats) — but this is a working, no-domain-required setup: **Tailscale Funnel**
provides a stable `*.ts.net` HTTPS URL, and a **launchd** LaunchAgent keeps
`node` alive with auto-restart.

**1. Stable URL via Tailscale Funnel.** With Tailscale installed and signed in,
expose the local port. The `*.ts.net` hostname is stable across restarts, so it
works as the OAuth issuer/audience (unlike a Cloudflare quick tunnel):

```bash
tailscale funnel --bg 8787   # serves https://<machine>.<tailnet>.ts.net → 127.0.0.1:8787
tailscale funnel status      # confirm the mapping is up
```

`--bg` runs it in the background and persists across reboots. Set
`MCP_HTTP_PUBLIC_URL=https://<machine>.<tailnet>.ts.net` and register
`https://<machine>.<tailnet>.ts.net/mcp` in the client.

**2. Keep `node` alive via a LaunchAgent.** Create
`~/Library/LaunchAgents/<label>.plist` (e.g. `local.mcp-connector`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.mcp-connector</string>
  <key>ProgramArguments</key>
  <array>
    <string>/abs/path/to/node</string>
    <string>/abs/path/to/claude_openai_mcp_connector/dist/index.js</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>MCP_TRANSPORT</key><string>http</string>
    <key>MCP_HTTP_PORT</key><string>8787</string>
    <key>MCP_HTTP_PUBLIC_URL</key><string>https://<machine>.<tailnet>.ts.net</string>
    <key>MCP_OAUTH_ENABLED</key><string>1</string>
    <key>MCP_OAUTH_STATE_FILE</key><string>/abs/path/to/state/oauth-state.json</string>
    <key>KNOWLEDGE_ROOT</key><string>/abs/path/to/vault</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/abs/path/to/logs/mcp-connector.out.log</string>
  <key>StandardErrorPath</key><string>/abs/path/to/logs/mcp-connector.err.log</string>
</dict>
</plist>
```

Load and start it:

```bash
launchctl load -w ~/Library/LaunchAgents/local.mcp-connector.plist
```

> **Secrets:** don't inline `MCP_OAUTH_PASSWORD` / `MCP_AUTH_TOKEN` in the plist
> (it is readable and shows up in `launchctl print`). Keep them in a mode-`600`
> file and name it with **`MCP_ENV_FILE`** (an absolute path, in
> `EnvironmentVariables`) — the launchd analogue of the systemd `EnvironmentFile`
> advice above. The connector reads that file and nothing else; it does **not**
> read a `.env` from its working directory. **Put it outside every knowledge
> root**: the server refuses to start if it resolves inside one, since a root is
> walked, indexed and readable through `search` / `fetch`. That check can only
> run after the file has been read, so if it fires on a running deployment,
> rotate the secrets rather than moving the file and reusing them. With a state
> file, changing `MCP_OAUTH_PASSWORD` means moving the old one aside first (see
> "Changing `MCP_OAUTH_PASSWORD` on purpose", §1.B).

> **Use a STABLE `node` path.** Version-manager shims are often **per-shell** and
> disappear after a reboot, which breaks `KeepAlive` (launchd can no longer find
> `node`). Resolve the real binary once and hardcode _that_ absolute path:
>
> ```bash
> node -e 'console.log(require("fs").realpathSync(process.execPath))'
> ```
>
> For `fnm` this is the versioned install path
> (`…/node-versions/vX.Y.Z/installation/bin/node`), **not** a transient
> per-shell multishell path.

**3. Keep the Funnel ingress alive (watchdog).** After a sleep/offline window
the Funnel **ingress** (public edge → tailscaled) can stay dead while
`tailscale funnel status` keeps printing "Funnel on" — status reads the stored
serve config, **not** the live ingress (observed 2026-08-30: every remote
client got 502/connection errors for hours while the origin was healthy and
status said on). Two things follow. First, **do not use `funnel status`, or a
local curl of the public URL, as a liveness check** — MagicDNS resolves the
public name to the machine itself, so a local curl never traverses the public
edge; only a probe from outside the tailnet tests it. Second, re-running
`tailscale funnel --bg <port>` is cheap, idempotent while healthy, and restores
a dead ingress (both externally verified) — so simply re-assert it on a timer:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.mcp-funnel-watchdog</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string>
    <string>/abs/path/to/claude_openai_mcp_connector/scripts/funnel-watchdog.sh</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>MCP_FUNNEL_PORT</key><string>8787</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>300</integer>
  <key>StandardOutPath</key><string>/abs/path/to/logs/funnel-watchdog.out.log</string>
  <key>StandardErrorPath</key><string>/abs/path/to/logs/funnel-watchdog.err.log</string>
</dict>
</plist>
```

```bash
launchctl load -w ~/Library/LaunchAgents/local.mcp-funnel-watchdog.plist
```

`RunAtLoad` covers the boot/wake-adjacent case (launchd fires missed
`StartInterval` ticks after wake, so a separate sleep-watcher is not needed);
five minutes bounds the outage window at negligible cost. The script skips
quietly (exit 0) while tailscaled is down or logged out, and reads no secrets.
After loading it, verify **once from outside the tailnet** (phone on cellular,
or any external host) that the public URL answers.

**Finding the `tailscale` binary.** launchd does not give a job your login
shell's `PATH`; the agent above runs with `/usr/bin:/bin:/usr/sbin:/sbin`, which
contains neither `/usr/local/bin` nor `/opt/homebrew/bin`. The script therefore
resolves the CLI in three steps: `TAILSCALE_BIN` if set, then whatever
`command -v tailscale` finds on that minimal `PATH`, then the macOS app bundle
at `/Applications/Tailscale.app/Contents/MacOS/Tailscale`. An App Store or
standalone install is covered by the third step and needs no configuration.
**A Homebrew-only install is not** — there is no app bundle, and the binary sits
on a `PATH` launchd will not have — so add `TAILSCALE_BIN` to the
`EnvironmentVariables` dict above, set to the output of `command -v tailscale`:

```xml
    <key>TAILSCALE_BIN</key><string>/opt/homebrew/bin/tailscale</string>
```

Set it only when you need it, and only to a path that exists: an override
pointing at a missing or non-executable file fails the job (exit 1) rather than
falling through to the other two steps, because a wrong path is a configuration
error and the quiet-skip path is reserved for a daemon that is merely down. A
job that skips forever on a typo is the failure this whole section exists to
avoid.

⚠️ **Scope of the watchdog — the re-assert does not heal every dead ingress**
(learned on the third occurrence, 2026-08-31; the two verifications above were
both the sleep variant). When the machine's **network path changes under
tailscaled** — a VPN toggled on or off, a Wi-Fi/gateway switch — the edge keeps
holding the stale path while every local signal stays green: `tailscale status`
shows the node online, `netcheck` reaches DERP, funnel says "on", and the
re-assert is a no-op. The tell in the logs is `portmap: … gateway and self IP
changed` and a different public IPv4 between two `tailscale netcheck` runs.
Recovery for that variant is re-joining the tailnet, then re-asserting:

```bash
tailscale down && sleep 2 && tailscale up
bash /abs/path/to/scripts/funnel-watchdog.sh   # or wait ≤5 min for the timer
```

Then verify from outside the tailnet again. Automating the `down && up` inside
the watchdog was considered and deliberately left out — it drops every live
tailnet connection on the machine, too large a side effect for an unattended
timer to take on a guess. If you toggle a VPN routinely, run the two lines
above as part of the toggle.

**Caveats.**

- **macOS sleep pauses the process.** When the Mac sleeps, `node` is suspended
  and in-memory OAuth tokens effectively drop, so the connector goes quiet until
  wake + re-auth. A dedicated always-on host is better; `caffeinate` (e.g.
  running the connector under `caffeinate -s`) mitigates it while on power.
- **Sleep also kills the Funnel ingress, silently** — see the watchdog in
  step 3 above; without it the connector can be unreachable for hours while
  every local signal looks green.
- **A VPN toggle / network switch kills it differently** — the watchdog's
  re-assert does NOT recover that variant; it needs `tailscale down && up`
  first (see the scope warning in step 3).
- **Restart = re-Authorize, not re-register.** Because the `*.ts.net` URL is
  fixed, after a restart you only press **Authorize** in the client to mint fresh
  tokens — no need to delete and re-add the connector. To skip even that
  re-Authorize, set `MCP_OAUTH_STATE_FILE` so sessions persist across restarts
  (§1.B).

---

## 3. Pre-flight checks (before registering a web client)

```bash
# 1. Protected-resource metadata is served (JSON)
curl https://vault.example.com/.well-known/oauth-protected-resource

# 2. Unauthenticated POST is rejected with the OAuth challenge
curl -i -X POST https://vault.example.com/mcp
#    expect: HTTP/1.1 401 ... WWW-Authenticate: Bearer resource_metadata="…"
```

The `401` + `WWW-Authenticate` header is what makes ChatGPT / Claude.ai start
the OAuth flow. The URL to register in the client is
`https://vault.example.com/mcp`.

---

## 4. Recovery checklist (if it ever drops)

1. **Process up?** `systemctl status vault-mcp cloudflared`
2. **Reachable?** run the two `curl` checks above.
3. **Re-connect** in the web client → OAuth screen → re-enter
   `MCP_OAUTH_PASSWORD`. The connector URL is unchanged, so you re-authenticate
   only — no need to re-add the connector.
4. **Logs:** `journalctl -u vault-mcp -n 100` (connector),
   `journalctl -u cloudflared -n 100` (tunnel).

---

## 5. Operational security checklist

- [ ] `MCP_HTTP_ALLOW_WRITE` is **unset** unless you have a specific, audited
      need. ⚠️ **Unsetting it makes the endpoint read-only only if the other
      three write flags are unset too.** `surfaceFor` AND-s `vault.write`
      separately with `allowWrite` (document plan/apply),
      `allowLegacyCreateDocument`, `allowSkillWrite` and `allowAuditWrite`, so
      **this flag closes the general document-write surface and nothing else** —
      the Skill and audit surfaces have their own checklist items below, and
      `MCP_ALLOW_LEGACY_CREATE_DOCUMENT` has its own further down.
      Writes also require a `vault.write`-scoped token.
      ⚠️ **That second condition is real for OAuth clients, and for the static
      bearer it is only as narrow as you made it.** The bearer carries
      `vault.read vault.write` by DEFAULT (`authenticate()` in
      `src/httpServer.ts` reads `MCP_AUTH_TOKEN_SCOPES`), so unless that variable
      is set **the surface's own flag** is the **only** thing standing between a
      caller and a write on that surface — treat it as a single gate, not two.
- [ ] `MCP_AUTH_TOKEN_SCOPES=vault.read` on any endpoint whose static bearer
      should not be able to write — e.g. a write-enabled endpoint whose writes
      are meant for the OAuth web client only. The variable can only **narrow**
      the default; an unknown scope, an empty value, or a set without
      `vault.read` refuses to start. Analysed in
      [`policy-provenance.md`](./policy-provenance.md) (GAP-4).
- [ ] `MCP_HTTP_ALLOW_SKILL_WRITE` **and `MCP_STDIO_ALLOW_SKILL_WRITE`** are unset
      unless constrained Skill creation is needed on that transport; when enabled,
      `MCP_SKILLS_SUBDIR` is the narrow intended directory and general
      `MCP_HTTP_ALLOW_WRITE` remains unset unless separately needed. Setting the
      subdir alone is the intended state for a session you type into: it reserves
      the subtree without registering the tools.
- [ ] `MCP_OAUTH_PASSWORD` is a strong, unique passphrase; secrets are in an
      `EnvironmentFile` (mode `600`), not committed anywhere.
- [ ] `MCP_AUTH_TOKEN` is a 32-byte random value (`openssl rand -hex 32`).
- [ ] The server binds to `127.0.0.1` (default) and is reached **only** through
      the HTTPS tunnel — never bind it directly to a public interface.
- [ ] `KNOWLEDGE_ROOT` points at the vault and nothing wider; the vault is not
      committed to the public repo.
- [ ] You can recover via the checklist above (re-auth is enough; URL is stable).

---

## 6. Sandboxing the local stdio server (bwrap, optional)

This is **layer 3** of the "sandbox isolation" plan in
[`ROADMAP.md`](./ROADMAP.md#sandbox-isolation--intended-layering) — the stdio
counterpart of the [systemd hardening](#sandbox-hardening-systemd) above. Same
goal: limit blast radius **if the server process is compromised**, as
defense-in-depth on top of the app-level path containment.

The stdio transport is the shape `bwrap` (bubblewrap) is best at: the MCP
client (Claude Code / Codex / Claude Desktop) spawns `node dist/index.js` per
session, and bwrap wraps exactly that one process. The sandbox filesystem is
built **only from explicit binds**, so everything you don't list — `~/.ssh`,
`~/.aws`, the rest of `/home`, stray `.env` files — simply does not exist
inside, and `--unshare-all` removes the network entirely (stdio needs none).

Create a wrapper script, e.g. `/usr/local/bin/vault-mcp-sandboxed`:

```bash
#!/usr/bin/env bash
# Sandbox the stdio MCP server with bubblewrap. Point your MCP client's
# "command" at this script instead of node.
set -euo pipefail

APP=/abs/path/to/claude_openai_mcp_connector
VAULT=/abs/path/to/vault

exec bwrap \
  `# Minimal OS image: read-only /usr + merged-usr symlinks, fresh /proc,` \
  `# /dev, /tmp. NOTHING else from the host exists inside the sandbox.` \
  --ro-bind /usr /usr \
  --symlink usr/bin /bin \
  --symlink usr/lib /lib \
  --symlink usr/lib64 /lib64 \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  `# The app (read-only) and the vault. Read-only deployment = read-only` \
  `# vault bind; for writes switch the vault to --bind and add a writable` \
  `# state dir: --bind "$VAULT" /vault --bind /abs/path/to/state /state` \
  --ro-bind "$APP" /app \
  --ro-bind "$VAULT" /vault \
  `# Deterministic cwd: the client may spawn this from ~ or the checkout,` \
  `# neither of which exists inside. Without --chdir, bwrap falls back to /` \
  `# (read-only), where any RELATIVE MCP_PATCH_STATE_DIR you set would fail to` \
  `# write. /tmp is the writable tmpfs. Note --clearenv below leaves no HOME,` \
  `# so the default patch-state location cannot be derived and the server exits` \
  `# with a message: when writes are on here, set MCP_PATCH_STATE_DIR (below).` \
  --chdir /tmp \
  `# Unshare every namespace, including network — stdio talks over pipes.` \
  --unshare-all \
  `# Kill the sandbox when the client (parent) exits; detach from the` \
  `# terminal so a compromised child cannot inject keystrokes (TIOCSTI).` \
  --die-with-parent \
  --new-session \
  `# Start from an EMPTY environment; pass only what the server reads —` \
  `# no inherited API keys, tokens, or proxy settings leak in.` \
  --clearenv \
  --setenv KNOWLEDGE_ROOT /vault \
  `# --setenv MCP_PATCH_STATE_DIR /state/patches  # only when writes are on` \
  /usr/bin/node /app/dist/index.js
```

Then point the client at the wrapper — for example in an MCP server config:

```jsonc
{ "mcpServers": { "vault": { "command": "/usr/local/bin/vault-mcp-sandboxed" } } }
```

Quick verification that the walls are real: temporarily replace the last line
of the script (`/usr/bin/node /app/dist/index.js`) with `/bin/sh` and look
around from inside:

```
ls /        # → only app, vault, usr, bin, lib(64), proc, dev, tmp
ls /home    # → No such file or directory — host home isn't hidden, it does not exist
ls ~/.ssh   # → same: nothing to steal
```

**Caveats — read before relying on it:**

- **Unprivileged user namespaces are restricted on Ubuntu 23.10+/24.04** via
  AppArmor (`kernel.apparmor_restrict_unprivileged_userns=1`). Install bwrap
  from the distro package (`apt install bubblewrap`) — it ships the AppArmor
  profile that permits this. If a self-built or copied `bwrap` binary fails
  with `Creating new namespace failed: Permission denied`, add an AppArmor
  profile for it; do **not** flip the sysctl off system-wide, as that weakens
  every other confinement on the host.
- **Node may want a few more read-only files.** If startup complains, the
  usual additions are `--ro-bind /etc/ld.so.cache /etc/ld.so.cache` (faster
  library loading) and, only if you see TLS/locale errors, selective
  `--ro-bind`s under `/etc`. Bind individual files, not all of `/etc` (it can
  contain host keys and credentials).
- **Daemons are better served by systemd.** For the long-running HTTP
  connector you would have to keep the network (drop `--unshare-net`) and add
  writable state — at which point the
  [systemd drop-in](#sandbox-hardening-systemd) gives equivalent isolation
  with better supervision and no userns caveats. Use bwrap for the
  client-spawned stdio case; use systemd for the daemon.

---

## 7. Creating a document at an exact vault path

Use this flow when the note must land in an existing vault folder. The legacy
`create_document` tool deliberately maps `client`, `project`, and `title` into
`projects/<client>/<project>/<slug>.md`; it does not preserve an arbitrary path.
It is also **off by default now, on every transport** — it is the only document
write with no plan/apply pair, so the vault changed on the tool call itself,
before any diff existed to approve. Re-enable it with
`MCP_ALLOW_LEGACY_CREATE_DOCUMENT=1` only if you still depend on that capture
route; the flow below replaces it.

The exact-path tools share the normal document-write boundary. For HTTP, enable
`MCP_HTTP_ALLOW_WRITE=1` and restart the service. What that leaves depends on
the credential the caller presents. A **static bearer** carries
`vault.read vault.write` by default (`authenticate()` in `src/httpServer.ts`
returns `MCP_AUTH_TOKEN_SCOPES`), so unless that variable narrows it the flag
alone opens the write — there is no scope to authorize, and none to withhold.
Setting `MCP_AUTH_TOKEN_SCOPES=vault.read` is what withholds it. An **OAuth client needs a token that already
carries `vault.write`**, and usually it will not have one. The scope is
*grantable* whenever any of the three HTTP write flags is set (`loadHttpConfig`
passes `allowWrite || allowSkillWrite || allowAuditWrite`), and `surfaceFor`
gates all three surfaces on that one generic scope — but grantable is not
granted. Three things all have to have gone right for an existing token to
carry it: the client **asked** for `vault.write`, the scope was **grantable at
that moment** — `grantScope` intersects the request with what the flags then in
force permitted, so a client that authorized while every write flag was off
holds `vault.read` whatever it requested — and the credential **outlived the
restart** this section just told you to perform, which needs
`MCP_OAUTH_STATE_FILE` (without it every token is dropped, §1.B) and something
unexpired to restore. On that last point the defaults matter: an access token
lives an hour and a refresh token thirty days, so after any real interval it is
the refresh token that survives — and a live one is enough, since rotating it
mints a new access token carrying the same recorded scope.

**Do not reconstruct that history — ask the endpoint.** With the flag set and
the service back up, list that credential's tools
([§9 Step 5](#step-5--verify-each-endpoints-surface)). If the document-write
tools are there, nothing further is needed. If they are absent, the token does
not carry `vault.write` and the client must **re-authorize, requesting
`vault.read vault.write`** — both of them, because a token without `vault.read`
is refused with `insufficient_scope` before any tool surface is computed, so
asking for the write scope alone yields a credential that cannot even read.
Turning a flag on never widens a token that already exists. Either way, no
additional flag is required — the asymmetry is the one the checklist in
[§5](#5-operational-security-checklist) flags, and it is analysed in
[`policy-provenance.md`](./policy-provenance.md).

### Plan without touching the target

Call `plan_document_create` with a vault-relative `.md` path:

```json
{
  "relative_path": "notes/reports/e2e-result.md",
  "title": "E2E result",
  "body": "# E2E result\n\nSynthetic body.",
  "tags": ["e2e"],
  "reason": "record the verified result"
}
```

The result contains a UUID `patch_id`, `target_path`, complete-file `diff`, and:

```json
{
  "confirmation": {
    "question": "保存先は「notes/reports/e2e-result.md」でよろしいですか？",
    "options": [{ "label": "はい", "value": "confirm" }],
    "allow_free_text": true
  }
}
```

Planning writes only the patch-state file. It does **not** create the target
note or missing target directories.

### Confirm the path, then apply

Before apply, the client must show the returned question. If it supports an
AskUserQuestion-style UI, show **はい** plus a free-text field. Interpret the
responses as follows:

- **はい** — call `apply_planned_document_create` with the returned
  `target_path` copied exactly into `confirmed_target_path`.
- **Free-text correction** — do not apply. Call `plan_document_create` again
  with the corrected path, show the new diff and question, and obtain a fresh
  confirmation.

```json
{
  "patch_id": "00000000-0000-4000-8000-000000000000",
  "confirmed_target_path": "notes/reports/e2e-result.md"
}
```

Apply fails closed if the confirmed path differs, the patch content was
changed, the path traverses or crosses a symlink, the target appeared after
planning, or the request addresses a non-primary root. On success it creates
parent directories safely, performs one exclusive `wx` write, removes the
consumed patch, and returns the created document for read-back verification.

## 8. Enabling and using constrained Skill creation

`plan_skill_create` → `apply_planned_skill_create` let a client author an
**instruction-only Skill bundle** into the vault **without** being granted
general document writes. The surface is deliberately narrow: create-only, a fixed
file allowlist, and an atomic publish that reuses the same path-containment guard
chain as every other file access.

### Prerequisite: a pre-existing Skills directory

Set `MCP_SKILLS_SUBDIR` to a **vault-relative path inside the primary knowledge
root that already exists** — the server does **not** create it, and it rejects
absolute paths, `..`, or anything resolving outside the root. If Skill writes are
enabled but `MCP_SKILLS_SUBDIR` is unset, the server **refuses to start**.

It must also be **disjoint from `projects/`** — the root `create_document`
writes into — and from `MCP_AUDIT_SUBDIR`. Both are checked at start-up, so
`projects`, anything beneath it, and `./` (which would reserve the entire vault)
are refused with a message naming the setting. The reason is not tidiness: the
Skills subtree is reserved against the general write surface, so an overlap
leaves every document create failing that reservation, once per call and far
from the cause. If an existing deployment points `MCP_SKILLS_SUBDIR` at
`projects/...`, move it to a sibling directory (e.g. `_skills`) before
upgrading; nothing already written is touched by the move.

```bash
# relative to KNOWLEDGE_ROOT (the primary root); create the directory first
MCP_SKILLS_SUBDIR=path/to/skills
```

### Enabling the surface

- **stdio (local Claude Code / Codex / Claude Desktop):** additionally set
  `MCP_STDIO_ALLOW_SKILL_WRITE=1`. Setting `MCP_SKILLS_SUBDIR` alone **reserves**
  the subtree against general document writes (INV-8) and registers nothing —
  which is what you want on a session you type into, since a Skill is loaded by
  later sessions as instructions. This used to be a single decision, and the
  guidance above ("set the subdir on every write-capable process") therefore
  armed every interactive session with the write tools; the audit surface had
  already been split the same way. Setting the flag without the subdir refuses to
  boot.
- **HTTP (ChatGPT / Claude.ai web):** additionally set
  `MCP_HTTP_ALLOW_SKILL_WRITE=1`. This is **independent** of
  `MCP_HTTP_ALLOW_WRITE` (general document writes): a connector can be allowed to
  author Skills while document writes stay off. Over HTTP the tools are also
  **OAuth scope-gated** — the session registers only the write surface(s) that
  are actually enabled.

Keep it unset unless you need it (see the §5 checklist).

### The two-step flow

1. **Plan.** `plan_skill_create` stages the bundle and returns a `patch_id` plus
   the full file diff — **nothing is written yet**:

   ```jsonc
   {
     "skill_name": "my-skill",
     "skill_md": "---\nname: my-skill\n...\n---\n# instructions ...",
     "references": [{ "filename": "notes.md", "content": "..." }], // optional, ≤20, flat
     "openai_yaml": "...", // optional
     "reason": "why this skill is being created"
   }
   ```

   Only three kinds of file are accepted — `SKILL.md`, flat `references/*.md`, and
   a single `agents/openai.yaml`. Scripts, binary assets, nested/arbitrary paths,
   and unknown `SKILL.md` frontmatter keys are rejected, and per-file / count /
   size caps are enforced.

2. **Review, then apply.** After you approve the diff,
   `apply_planned_skill_create { "patch_id": "<from step 1>" }` builds the
   complete bundle in a **same-filesystem temporary directory** and **atomically**
   renames it into `<MCP_SKILLS_SUBDIR>/<skill_name>/`. It is **create-only**: if
   that Skill directory already exists (or a symlink tries to escape), apply
   **fails closed** and nothing is published — existing Skills are never
   overwritten.

### Verifying a publish

The bundle lands at `<MCP_SKILLS_SUBDIR>/<skill_name>/SKILL.md` inside the vault.
Over HTTP you can confirm it through the read tools without shell access — e.g.
`search_documents` for the skill name, then `fetch_document` on the returned
`SKILL.md`. Because apply is atomic, a partially-written bundle is never visible.

## 9. Two-endpoint deployment: interactive + unattended audit scan

The constrained **audit write surface** (`append_audit_report` /
`compare_and_swap_audit_state`, scoped to `MCP_AUDIT_SUBDIR`) lets an *unattended*
vault scan persist its reports and state **without** holding the general
document-write tools. The security win is not the tool itself — it is running the
scan on a **separate endpoint that never registers the general write tools**, so a
scan steered by a malicious note has nothing to write with (a confused deputy with
no hands). Run **two** connector processes:

|                          | Interactive endpoint                          | Scan endpoint                                                       |
| ------------------------ | --------------------------------------------- | ------------------------------------------------------------------ |
| Who connects             | you (ChatGPT / Claude.ai / Claude Code)       | the unattended scanner (e.g. a Cowork task)                        |
| General document write   | `MCP_HTTP_ALLOW_WRITE=1` (optional)           | **off** (unset)                                                    |
| Skill write              | `MCP_HTTP_ALLOW_SKILL_WRITE=1` (optional)     | **off** (unset)                                                    |
| Audit write              | off                                           | `MCP_HTTP_ALLOW_AUDIT_WRITE=1`                                      |
| Registered write tools   | create / plan / apply document (+ Skill)      | **only** `append_audit_report` / `compare_and_swap_audit_state`    |

> **INV-9 operating condition.** The audit-subtree reservation (general writes
> can't touch `MCP_AUDIT_SUBDIR`) only takes effect in a process that *sets*
> `MCP_AUDIT_SUBDIR`. Set the **same** `MCP_AUDIT_SUBDIR` on **both** endpoints —
> and on any local **stdio** server that can write the vault. A write-capable
> process that omits it can still edit audit files through a general write.
>
> **Setting it reserves the subtree; it does not hand out the audit tools.**
> Registering `append_audit_report` / `compare_and_swap_audit_state` takes a
> second, independent opt-in on every transport — `MCP_HTTP_ALLOW_AUDIT_WRITE`
> on HTTP, `MCP_STDIO_ALLOW_AUDIT_WRITE` on stdio. So the interactive endpoint
> and your local stdio server get the reservation and nothing else, while the
> scan endpoint gets both. This split matters because those two tools are
> single-call writes with no plan/apply step and no confirmation: a session that
> holds them can forge a report or clobber `state.md` regardless of the
> reservation. Until 0.7.x a stdio server took `MCP_AUDIT_SUBDIR` alone as
> permission for both, so following the advice above also armed every local
> session; the stdio startup line now distinguishes the two states
> (`audit=reserved-only` vs `audit=on`).
>
> **The same split now applies to `MCP_SKILLS_SUBDIR` / `MCP_STDIO_ALLOW_SKILL_WRITE`**,
> and `skills=` reports the same three states. That half was left conflated for a
> release after the audit half was fixed. Skill creation is two-step, so it was
> never the single-call exposure described above — but a Skill is loaded by later
> sessions **as instructions**, so an interactive session should hold those tools
> even less readily than an audit writer.
>
> **Since the working-directory `.env` was removed, "sets it" means: in the
> process's real environment, or in its own `MCP_ENV_FILE`** (Step 2). This
> includes every **stdio client registration**. A stdio server is always
> write-capable, so a registration that names neither
> `MCP_AUDIT_SUBDIR`/`MCP_SKILLS_SUBDIR` nor an `MCP_ENV_FILE` that does starts
> **normally, with writes on and the reservation off** — which is why the `env`
> blocks in [`README.md`](../README.md#client-registration) all carry
> `MCP_ENV_FILE`. A missing `MCP_AUDIT_SUBDIR` is deliberately *not* a startup
> error (it is optional), so check the startup line the server writes to
> **stderr**:
>
> ```text
> MCP stdio transport ready (write=on, documents=on, skills=off, audit=off)
> ```
>
> `audit=off` on a write-capable process means the reservation is not in effect
> there. The HTTP branch prints the same four fields (plus `oauth=`).
>
> A client-spawned server writes that line into whatever debug log the client
> keeps, so read it the client-independent way instead — run the registration's
> own command and env with stdin closed, which prints the line and exits 0:
>
> ```bash
> MCP_ENV_FILE=/abs/path/.mcp-state/vault-stdio.env KNOWLEDGE_ROOT=/abs/path/to/vault \
>   node /abs/path/to/claude_openai_mcp_connector/dist/index.js \
>   </dev/null 2>&1 >/dev/null | head -1
> ```
>
> Name a **third** file there, not one of the two in Step 2: an
> `MCP_TRANSPORT=http` line inside an endpoint's file fills exactly the gap the
> stdio registration left, so the process serves HTTP instead of stdio — it
> prints `MCP HTTP transport listening on …`, writes nothing to stdout, never
> exits, and takes that endpoint's port.
> [`README.md`](../README.md#the-env-file-the-stdio-registrations-name) has the
> file's contents.
>
> Pinned by `tests/config.test.ts` (all three states of the line, plus the boot
> refusal when the write flag names no subtree) and `tests/stdio.test.ts` (that a
> `reserved-only` process withholds the audit write tools **and** still refuses a
> general write into the subtree, on the wire — the two halves that could
> otherwise diverge, driven by one environment).

### Step 1 — create the audit subtree

`MCP_AUDIT_SUBDIR` is vault-relative, must already exist, must be **disjoint from
`projects/` and from `MCP_SKILLS_SUBDIR`** (both enforced at startup), and its
`reports/` must be a real directory (symlinks are rejected):

```bash
mkdir -p "$KNOWLEDGE_ROOT/90_Audit/vault-scan/reports"
```

### Step 2 — two env files, each named by `MCP_ENV_FILE`

Give each process **its own env file** and point the process at it with the
**absolute** path in `MCP_ENV_FILE`. Keep the shared settings identical; differ
only on the marked lines. **The OAuth state file must NOT be shared between the
two processes** — give each its own.

**Put both env files outside every knowledge root.** The server checks this at
startup and refuses to run if either resolves inside one — the same rule that
already applies to `MCP_OAUTH_STATE_FILE`, `MCP_PATCH_STATE_DIR` and
`MCP_CONTEXT_TYPE_RULES`, and for the same reason: a root is walked, indexed and
readable through `search` / `fetch`. Unlike those three, this check can only run
*after* the file has been read, because the file is one of the things that can
supply the roots. **If it fires on a deployment that was previously running,
rotate `MCP_AUTH_TOKEN` and `MCP_OAUTH_PASSWORD`** rather than moving the file
and restarting with the same values. With an OAuth state file, the new password
also means moving the old state file aside first, or the server will not start
(see "Changing `MCP_OAUTH_PASSWORD` on purpose", §1.B).

> 🚨 **MIGRATION — REQUIRED BEFORE YOU RESTART EITHER ENDPOINT.** Up to v0.7.0
> the connector loaded `.env` from its **working directory** (`dotenv.config()`
> at import time), so a plist could carry the whole configuration in
> `WorkingDirectory` alone. **That is gone** — the working directory is chosen
> by whoever spawns the process (for stdio, the MCP client), so an untrusted
> directory could otherwise pick the bearer token, the transport, the bind
> address and the write opt-ins. The connector now reads an env file **only**
> from the absolute path in `MCP_ENV_FILE` (`loadEnvFile`, `src/config.ts`) —
> there is no working-directory fallback and no search.
>
> **This is a hard stop, not a warning.** A process whose configuration lived in
> a working-directory `.env` and that now gets no `MCP_ENV_FILE` **exits 1 at
> startup** with `KNOWLEDGE_ROOT (or KNOWLEDGE_ROOTS) is required`, and under
> `KeepAlive` launchd will **crash-loop** it. `pnpm run check:http` fails for the
> same reason (the endpoint never comes up). So:
>
> 1. add `MCP_ENV_FILE` to **BOTH** plists — interactive *and* scan (Step 4) —
>    **before** you deploy this version and restart;
> 2. deploy, then **reload** each plist with `launchctl bootout` +
>    `launchctl bootstrap` (Step 4). `launchctl kickstart -k` restarts the
>    process **without** re-reading the plist, so on its own it crash-loops with
>    exactly the error above even though the key is in the file;
> 3. confirm the key reached the running job —
>    `launchctl print gui/$(id -u)/<label> | grep MCP_ENV_FILE` — then verify
>    with `pnpm run check:http` (Step 5).
>
> Migrating fully **restores the previous behaviour exactly**: same parsing
> (dotenv), same precedence (a value already in the real environment still wins
> over the file), same settings. Pointing each endpoint at **its own** file also
> preserves the `MCP_AUDIT_SUBDIR` matching invariant between them (the INV-9
> note above) — the two files simply have to keep naming the same subtree.

Interactive env file — e.g. `…/claude_openai_mcp_connector/.env` (any absolute
path works now; it no longer has to sit in a working directory):

```text
KNOWLEDGE_ROOT="/abs/path/to/vault"
MCP_TRANSPORT=http
MCP_WRITE_MODE=two_step
MCP_AUDIT_SUBDIR=90_Audit/vault-scan            # reserve the subtree (INV-9)
MCP_OAUTH_ENABLED=1
MCP_OAUTH_PASSWORD=<vault login password>
# --- differs per endpoint ---
MCP_HTTP_PORT=8787
MCP_HTTP_PUBLIC_URL=https://<machine>.<tailnet>.ts.net
MCP_AUTH_TOKEN=<interactive bearer>
MCP_OAUTH_STATE_FILE=/abs/path/.mcp-state/oauth/oauth-state.json
MCP_PATCH_STATE_DIR=/abs/path/.mcp-state/patches
MCP_HTTP_ALLOW_WRITE=1                            # general writes ON (your call)
# Optional Skill writes: uncomment BOTH lines. The flag without the subdir refuses
# to start, and the directory must already exist inside the vault.
# MCP_SKILLS_SUBDIR=path/to/skills
# MCP_HTTP_ALLOW_SKILL_WRITE=1
# MCP_HTTP_ALLOW_AUDIT_WRITE stays UNSET here
```

Scan env file — its own file, e.g. next to your scan scripts
(`…/_cowork/.env`):

```text
KNOWLEDGE_ROOT="/abs/path/to/vault"
MCP_TRANSPORT=http
MCP_WRITE_MODE=two_step
MCP_AUDIT_SUBDIR=90_Audit/vault-scan            # same subtree — enables audit tools here
MCP_OAUTH_ENABLED=1
MCP_OAUTH_PASSWORD=<same vault login password>   # same human, so may match
# --- differs per endpoint ---
MCP_HTTP_PORT=8788
MCP_HTTP_PUBLIC_URL=https://<machine>.<tailnet>.ts.net:8443
MCP_AUTH_TOKEN=<a DIFFERENT scan-only bearer>
MCP_OAUTH_STATE_FILE=/abs/path/.mcp-state/oauth/oauth-state-scan.json   # NOT shared
MCP_PATCH_STATE_DIR=/abs/path/.mcp-state/patches # absolute, so no stray .mcp-state in the scan cwd
MCP_HTTP_ALLOW_AUDIT_WRITE=1                      # audit tools ONLY
# MCP_HTTP_ALLOW_WRITE and MCP_HTTP_ALLOW_SKILL_WRITE stay UNSET
```

Different `MCP_HTTP_PUBLIC_URL` values give the two endpoints **different OAuth
audiences** (a token minted for one is rejected on the other, RFC 8707), and the
different bearer means a scan token can't be replayed against the interactive
endpoint.

Each file must now be **complete on its own**: nothing is inherited from a
working directory any more, so a setting missing from a file is simply unset for
that process (the flip side is that the old "the scan process picks up the
interactive `.env`" hazard is gone by construction). Keep the files mode `600`.

Neither file is reusable by a **stdio** registration: both begin
`MCP_TRANSPORT=http`, and because the file fills whatever the registration left
unset, that line turns the stdio server into an HTTP listener on the endpoint's
own port — it never speaks stdio and never exits. A local stdio server gets its
own third file, carrying the same `MCP_AUDIT_SUBDIR` and nothing about a
transport, port, or credential
([`README.md`](../README.md#the-env-file-the-stdio-registrations-name)).

### Step 3 — two Tailscale Funnels

Funnel exposes the machine's `*.ts.net` hostname on one of three ports — `443`,
`8443`, `10000` — each mapped to a local port. Use two of them:

```bash
tailscale funnel --bg --https=443  8787   # interactive → https://<machine>.<tailnet>.ts.net
tailscale funnel --bg --https=8443 8788   # scan        → https://<machine>.<tailnet>.ts.net:8443
tailscale funnel status
```

### Step 4 — two launchd agents

Run two LaunchAgents (two labels, e.g. `com.you.mcp-connector` and
`com.you.mcp-connector-scan`). The key is **`MCP_ENV_FILE`**: it selects which
env file each process loads, keeping secrets in the mode-`600` files instead of
the plist (where `launchctl print` would expose them). It is now the **only**
thing that selects an env *file* — `WorkingDirectory` no longer does — so a
plist that neither names a file nor carries the settings inline will crash-loop
under `KeepAlive`. Settings placed directly in `EnvironmentVariables` still
work, and still win over the file. `WorkingDirectory` also still decides one
thing: a **relative** `MCP_PATCH_STATE_DIR` is resolved against it
(`src/config.ts`), so if you set that one, give it an absolute path. Left unset
it now defaults to `~/.mcp-state/patches-<hash of the vault path>`, which
`WorkingDirectory` cannot move.
**Add `MCP_ENV_FILE` to both plists before restarting.** The scan agent runs the **same**
`dist/index.js`, pointed at the scan file:

```xml
<!-- scan agent: ~/Library/LaunchAgents/com.you.mcp-connector-scan.plist -->
<key>ProgramArguments</key>
<array>
  <string>/abs/path/to/node</string>
  <string>/abs/path/to/claude_openai_mcp_connector/dist/index.js</string>
</array>
<key>EnvironmentVariables</key>
<dict>
  <!-- REQUIRED: absolute path; the interactive agent names its own file -->
  <key>MCP_ENV_FILE</key><string>/abs/path/to/scan-dir/.env</string>
</dict>
<key>WorkingDirectory</key><string>/abs/path/to/scan-dir</string>   <!-- cwd only; selects no config -->
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>/abs/path/to/logs/mcp-scan.out.log</string>
<key>StandardErrorPath</key><string>/abs/path/to/logs/mcp-scan.err.log</string>
```

The interactive agent is identical except that its `MCP_ENV_FILE` points at the
interactive file (e.g. `/abs/path/to/claude_openai_mcp_connector/.env`). Use a
**stable** `node` path (version-manager shims disappear per-shell and break
`KeepAlive`).

**Which restart you need depends on what you changed**, and getting this wrong
is the likeliest way to fail the `MCP_ENV_FILE` migration:

```bash
# First load:
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/<label>.plist

# Code only (after a rebuild) — the job definition did not change:
launchctl kickstart -k gui/$(id -u)/<label>

# The PLIST changed — adding MCP_ENV_FILE is exactly this:
launchctl bootout   gui/$(id -u)/<label>
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/<label>.plist
```

`kickstart -k` restarts the process but does **not** re-read the plist: launchd
keeps the job definition it was handed at bootstrap, so an edited
`EnvironmentVariables` dict never reaches the process. It is the launchd
counterpart of the `systemctl daemon-reload` in [§2 systemd](#systemd-linux) —
except launchd has no separate reload verb, so you unload and load. Verify
against the environment launchd actually holds rather than the file on disk:

```bash
launchctl print gui/$(id -u)/<label> | grep MCP_ENV_FILE   # no output = not reloaded
```

One `bootstrap` failure is expected and is **not** a plist problem: if that
agent was previously turned off with `launchctl disable`, `bootstrap` answers
`5: Input/output error` and the job stays down. That is the disable working as
intended — run `launchctl enable gui/$(id -u)/<label>` first if you really do
mean to bring it back. Worth stating because everything else in this section
trains you to suspect the plist.

The `audit=…` flag on the connector's stderr startup line tells you which
surface came up on each endpoint. If an agent is instead crash-looping, its
`StandardErrorPath` log shows `KNOWLEDGE_ROOT (or KNOWLEDGE_ROOTS) is required`,
repeated once per `KeepAlive` respawn. That means the **running job** has no
`MCP_ENV_FILE` — which is either a plist that still lacks the key, or a plist
that has it and was never reloaded. Compare the two directly to tell them apart:
`plutil -extract EnvironmentVariables.MCP_ENV_FILE raw <plist>` reads the file,
the `launchctl print` above reads the job. File yes / job no means `bootout` +
`bootstrap`.

> After (re)starting either agent, verify its surface with `pnpm run check:http`
> (Step 5) — it confirms the scan endpoint never exposes the general write tools.

### Step 5 — verify each endpoint's surface

The whole point is that the **scan** endpoint exposes the audit tools and **no**
general/skill write tools, so an injected scanner has nothing to write with. The
repo ships an authenticated check that runs the full MCP handshake against each
endpoint's local `/mcp` and compares the live tool surface with that endpoint's
`MCP_HTTP_ALLOW_*` flags. The bearer comes from the `.env` file and, when a single
endpoint is checked (one `--env`, or none and the default `./.env`), from the
environment as well, which wins over the file as it does for the server; with
two or more `--env`, each endpoint uses only its own file. The bearer is never printed — each endpoint's block says only where it
came from (`bearer: from environment` or the file's path), and a `WARN` line
names the file when the environment and the file both hold a value and they
differ. Where an endpoint's reply quotes the bearer back, the line shows
`[bearer hidden]` in its place:

```bash
pnpm run check:http --env ./.env --env /abs/path/to/scan-dir/.env
```

For each endpoint it prints the server info, protocol, and tool counts
(read-only vs write-capable), then asserts the surface. It **fails** (non-zero
exit) if any endpoint's live surface is **wider** than its declared flags — e.g.
the scan endpoint exposing `create_document` — which is exactly the
confused-deputy regression this split prevents. A surface **narrower** than
declared (a flag on but the tool missing) is a warning, not a failure. With no
`--env`, it checks `./.env` (the interactive endpoint) alone.

The surface follows the bearer the check sends. If the static bearer's scopes are
narrowed to reading (`MCP_AUTH_TOKEN_SCOPES=vault.read`), an endpoint whose flags
declare write tools reports them as narrower than declared — a warning, not a
failure.

The check reads each file from the path you pass and never from a working
directory, so it is unaffected by the `MCP_ENV_FILE` change — but it **fails
while an endpoint is down**, which is what a plist that still lacks
`MCP_ENV_FILE` looks like from here (`no response` / connection refused).

**The stdio counterpart** answers the same question for a local client
registration, where there is no listening endpoint to interrogate:

```bash
pnpm run check:stdio --env ./.env
```

It **spawns the real entrypoint** with that file's variables (plus a minimal
`PATH`/`HOME` base, so a stray `MCP_*` in your shell cannot make the declared and
live halves describe different configurations), runs the handshake over
stdin/stdout, and classifies `tools/list` against what the file declares:
general document write is always on for stdio, `MCP_ALLOW_LEGACY_CREATE_DOCUMENT`
gates `create_document`, and the two `MCP_STDIO_ALLOW_*_WRITE` flags gate the
Skill and audit tools (each reported as `off` / `reserved-only` / `on`, the three
states INV-8 / INV-9 distinguish). Same verdicts as the HTTP check: wider than
declared fails, narrower warns.

It runs `dist/index.js` by default — build first, or pass
`--entry src/index.ts` to check a development checkout. ⚠️ It reads
**`tools/list`, never the startup line**: the startup line is the server's own
claim about its surface, and the two have disagreed before (#113), so a check
built on the claim would reproduce the gap it exists to close.

<details>
<summary>Manual equivalent (curl)</summary>

```bash
# scan endpoint (8788): expect append_audit_report + compare_and_swap_audit_state,
# and NO create_document / plan_document_update / apply_planned_update in tools/list.
curl -s -X POST http://127.0.0.1:8788/mcp \
  -H "Authorization: Bearer $SCAN_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"0"}}}'

# The endpoint is sessionless (§1.C), so there is no mcp-session-id to carry
# over: send tools/list as its own POST with the same headers.
curl -s -X POST http://127.0.0.1:8788/mcp \
  -H "Authorization: Bearer $SCAN_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
```

</details>

The scanner must use a `run_id` with **no colons or slashes** (e.g.
`20260718T010203Z--<uuid>`); a raw ISO timestamp with `:` is rejected.

See [`SECURITY.md`](../SECURITY.md) (T11 + operating-conditions note) for the
threat model behind the subtree split above.

A report or state file may declare **only `title` and `tags`** in its
frontmatter. Audit files land in the vault as ordinary `.md` documents, and the
read side takes `project` / `client` / `target_repo` / `source_refs` as saying
what a document *belongs to* — a report declaring `project` plus the state tag
would come back from `get_project_state` as a note the owner designated. So the
subtree reservation is matched by a rule about what the bytes may claim
(`INV-9`): an audit file describes itself and cannot attribute itself **in its
frontmatter** to anything. A scanner that stamps its own metadata (`scanner:`,
`severity:`, …) puts it in the body instead.

⚠️ **The body is still untrusted content, and this rule does not reach it.**
Markdown links and wikilinks in a report produce ordinary graph edges, so a
report whose body links a project's note comes back as that note's backlink
under `trace_sources` and as a `linked:*` neighbour in `get_context`. Bounded
the way every retrieval is (INV-5), and not designation — but "attributes
itself to nothing" would be the wrong thing to carry away.

⚠️ `tags` is allowed and is **not inert**. It designates nothing (a file that
cannot name a `project` cannot become that project's state), and that is the
whole of what the rule buys. Beyond it, a tag is a retrieval signal the report
itself authors:

- a **filter the caller selects** — `search_documents(tags)`,
  `list_projects(tags)`, `get_context(tags)`, the last returning matching
  sections as text;
- a **ranking term no caller asked for** — free-text search scores a document up
  for every query term matching one of its tags, so a tagged report can surface,
  body snippet and all, in a query that never named the tag;
- and, where you have configured a tag rule, a **`type` label with a weight** in
  `get_context`.

So tagging your scanner's reports is not free. It is the deliberate cost of
letting an audit file describe itself, and it is worth picking tags that will
not collide with the vocabulary your own notes are searched by. See
`docs/threat-model.md` (the row on promoting audit content into a project's
designated state) and `CHANGELOG.md` `[Unreleased]` for what shipped.

### A report cut off part way, and the hard-link requirement

`append_audit_report` writes a report in full to a temporary file in `reports/`
(`.report-<uuid>.tmp`) and only then places it under `reports/<run_id>.md` with
a hard link. A write that stops part way — a full disk, an I/O error, a killed
process — therefore leaves nothing under the final name. The next start of the
process that registers the audit write tools removes any temporary file a
killed writer left behind. A process that only reserves the subtree leaves
them, because it can start while the writer is part way through an append;
their names do not end in `.md`, so nothing indexes them.

Earlier versions wrote the final name directly, so a report cut off part way
stayed under its `run_id`. Reports are never overwritten, so that file refuses
every re-send of the `run_id` as different content, and it is indexed like any
other note. Upgrading does not repair such a file. If the scanner keeps getting
"different content" for one `run_id`:

1. Read `reports/<run_id>.md`. A report that was cut off stops part way — the
   frontmatter is not closed, or the body ends mid-sentence — and is shorter
   than what the scanner is sending.
2. Stop the scan endpoint, so nothing writes the subtree while you change it.
3. Remove that one file by hand, and nothing else.
4. Start the endpoint again and let the scanner re-send the report.

A report that is complete but different is not this case: two runs used the
same `run_id`, and removing the file loses the earlier run's record.

The hard link is a requirement on the filesystem that holds `MCP_AUDIT_SUBDIR`.
A process that registers the audit write tools (`MCP_HTTP_ALLOW_AUDIT_WRITE=1`
or `MCP_STDIO_ALLOW_AUDIT_WRITE=1`; startup line `audit=on`) makes one hard link
in `reports/` at startup and refuses to start if it cannot, naming the variable
and the error code. A process that only reserves the subtree
(`audit=reserved-only`) does not try, because it never appends. If a link fails
later, while the process runs, that one append fails; it never falls back to
writing the final name directly.
