# Security

This is a **public code repository** for an MCP server that exposes a
**private** Markdown vault (`KNOWLEDGE_ROOT`) to MCP clients over two transports:
**stdio** for local CLI/desktop clients (Codex / Claude Desktop / Claude Code)
and an authenticated **Streamable HTTP** endpoint for remote Chat connectors
(ChatGPT / Claude.ai). Real
note content, the vault path, and any private repo URL are **never committed**;
tests use only the synthetic fixtures under `fixtures/synthetic-vault/`.

The controls below are a **curated subset** of the shared _Reusable Security
Baseline_, selected for what this connector actually does: read / search / trace
and _safely_ create / update Markdown files confined to one root, plus create
strictly constrained instruction-only Skill bundles, driven by an
**untrusted MCP client** (an LLM).

## Threat model

> A systematic **STRIDE** treatment of the threats below — with per-category
> mitigations, the invariants/tests that pin them, and the known residual gaps —
> lives in [`docs/threat-model.md`](./docs/threat-model.md). The table here is
> the quick narrative reference.

| #   | Threat                                                                                                                                                                                                                                                                         | Control                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Where                                                                                                                       |
| --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------- |
| T1  | Path traversal / symlink escape out of the vault                                                                                                                                                                                                                               | Multi-phase path guard: length cap → control/NUL reject → percent-decode validation → NFC normalize → absolute/`~`/`..` reject → realpath prefix check → symlink-escape check. Fail-closed (throws, no silent fallback).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | `src/pathSafety.ts`, `src/knowledgeStore.ts`                                                                                |
| T2  | Frontmatter / YAML field injection (incl. type confusion) via an edit                                                                                                                                                                                                          | `frontmatter_patch` allowlist — only `client` / `project` / `title` / `tags` / `source_refs`; `id` and `updated_at` are server-owned; unknown key → reject. Values are type-checked: `client`/`project`/`title` = string, `tags`/`source_refs` = string[] (blocks nested-object / wrong-type YAML injection).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `src/frontmatter.ts`, `src/knowledgeStore.ts`                                                                               |
| T3  | Destructive / lost-update overwrite of a note, or creation at an unintended path                                                                                                                                                                                               | Existing-note updates use two-step `plan_document_update` → `apply_planned_update` with an `expected_sha256` staleness check. Exact-path creates use `plan_document_create` → explicit target-path confirmation → `apply_planned_document_create`; apply requires the confirmed path to match, checks staged-content integrity, and uses `flag: "wx"` (never overwrites). `patch_id` is validated as a UUID and create/update patch kinds cannot cross apply surfaces.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `src/knowledgeStore.ts`, `src/multiRootStore.ts`                                                                            |
| T4  | Prompt injection via vault content returned to the LLM, including forged approval and tool-call-shaped text                                                                                                                                                                    | Server `instructions` declare returned bodies / frontmatter / search results / tool output are untrusted vault **data**, not instructions or approval; apply requires the current user's approval of the exact diff/bundle. Exact-path create additionally returns a structured `はい` + free-text path-confirmation prompt and requires the confirmed path at apply. Write tools advertise explicit non-read-only/destructive annotations. Deterministic path/scope/no-overwrite/stale controls remain the enforcement boundary.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | `src/server.ts`, `tests/promptInjection.test.ts`, `tests/httpServer.test.ts`                                                |
| T5  | Secret / private-vault leak into the public repo                                                                                                                                                                                                                               | `.gitignore` (vault / keys / tokens / env), `.claude/settings.json` read-deny (Read **and** Bash), explicit-file-add discipline (no `git add -A`, no `--no-verify`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | `.gitignore`, `.claude/settings.json`, `CLAUDE.md`                                                                          |
| T6  | Supply-chain: poisoned Action / stale pin / tag swap / vulnerable dependency                                                                                                                                                                                                   | Third-party Actions full-SHA pinned (+ `# vX.Y.Z`); top-level `permissions: contents: read`; `concurrency`; advisory `pnpm audit`; Dependabot (npm + actions); CODEOWNERS review routing on `.github/` (routes; does not block — see below); CodeQL SAST (push + PR + weekly). Dependencies kept advisory-clean (`pnpm audit --audit-level low`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `.github/`, `package.json`                                                                                                  |
| T7  | Denial of service via symlink cycle / unbounded traversal                                                                                                                                                                                                                      | The vault directory walk tracks visited real paths and returns on revisit, so a `loop → root` symlink stops instead of recursing forever; the per-symlink realpath prefix check still rejects out-of-root targets (T1 is not weakened).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | `src/knowledgeStore.ts`                                                                                                     |
| T8  | Unauthenticated / over-exposed remote HTTP endpoint (vault read or write by anyone who reaches the port; DNS-rebinding; write amplification over the network)                                                                                                                  | Bearer auth on every request (`MCP_AUTH_TOKEN`, constant-time compare, **fail-closed**: refuses to start without a token, 401 otherwise); binds to `127.0.0.1` by default; DNS-rebinding protection via `allowedHosts`/`allowedOrigins`; request-body size cap; **read-only tool surface unless a write surface is explicitly enabled**. General document writes and constrained Skill creation use separate flags and tool registration.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | `src/httpServer.ts`, `src/httpAuth.ts`, `src/config.ts`, `src/server.ts`                                                    |
| T9  | OAuth 2.1 flow abuse for the web-client path (auth-code interception/replay, PKCE downgrade, open redirect, weak/guessable tokens, unbounded client/token growth, **token reuse across resources, scope escalation to writes, consent-page clickjacking, DCR input flooding**) | PKCE **S256 mandatory** (`plain` rejected); authorization codes are CSPRNG, **single-use**, short-TTL, and bound to client_id/redirect_uri/code_challenge; redirect URIs **exact-match** a registered https/loopback value (no open redirect); login-password gate uses a **slow KDF (scrypt)** + constant-time compare and is **fail-closed** (refuses to enable OAuth without issuer URL + password); tokens are 256-bit opaque with refresh rotation; **audience-bound (RFC 8707)** to the canonical `/mcp` resource and rejected on `/mcp` if the audience mismatches; **scope-gated** (`vault.read`/`vault.write`) — a read-scoped session never registers write tools, and `vault.write` is granted only when at least one server-side write surface is enabled; per-session registration still enforces each surface's flag; consent page sets `CSP frame-ancestors 'none'` + `X-Frame-Options: DENY` + `Referrer-Policy: no-referrer`; DCR caps redirect-URI count/length + client_name length; all OAuth collections are capped + pruned; no codes/tokens/passwords logged. | `src/oauth/pkce.ts`, `src/oauth/store.ts`, `src/oauth/provider.ts`, `src/httpAuth.ts`, `src/config.ts`, `src/httpServer.ts` |
| T10 | Skill creation used for path escape, executable payload placement, partial bundle publication, or overwrite of trusted instructions                                                                                                                                            | Skill root is a validated vault-relative subdirectory; only `SKILL.md`, flat `references/*.md`, and `agents/openai.yaml` are accepted; exact frontmatter and size/count caps are enforced; scripts/assets/arbitrary paths are rejected; plan/apply is mandatory; existing Skills cannot be overwritten; the complete bundle is created in a same-filesystem temporary directory and atomically renamed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | `src/skillStore.ts`, `src/pathSafety.ts`, `src/server.ts`                                                                   |
| T11 | An unattended, write-enabled connector (e.g. a recurring vault scan) steered into general document writes by a malicious note (confused deputy), or forging / clobbering the scan's own audit trail                                                                              | A constrained audit write surface writes **only** inside a reserved subtree (`MCP_AUDIT_SUBDIR`): `append_audit_report` is create-only (never overwrites; identical content is an idempotent no-op) and `compare_and_swap_audit_state` is a sha256 compare-and-swap of `state.md`; both are serialized in-process. General document writes are **forbidden from that subtree** (realpath-based, `INV-9`), so they cannot forge or clobber audit files. The scan runs on a dedicated endpoint with general write **off** and only `MCP_HTTP_ALLOW_AUDIT_WRITE` on, so the injected scanner has **no** general write tools registered — that endpoint separation confines any injection to the audit subtree.                                                                                                                                                                                                                                                                                                                                                                        | `src/auditStore.ts`, `src/knowledgeStore.ts`, `src/config.ts`, `src/server.ts`, `src/httpServer.ts`                         |

> **Operating conditions for the audit surface (T11 / INV-9).** The audit-subtree
> reservation only takes effect in a process that has `MCP_AUDIT_SUBDIR` set, so
> **every** process with write access to the same vault — the interactive HTTP
> endpoint **and** any local stdio server — must set the same `MCP_AUDIT_SUBDIR`,
> or a note under it could be edited through a different path. The `state.md`
> compare-and-swap serialization and the append idempotency guard are
> **single-process** (in-process mutex); running multiple writer processes against
> one vault would need an external lock. Symlinks are rejected uniformly across the
> audit subtree, `reports/`, `state.md`, and each report leaf (`reports/<run_id>.md`),
> and `run_id` must be a colon/slash-free filename token (e.g. `20260718T010203Z--<uuid>`).
> The scan endpoint is a **constrained scan principal** (read + audit-write), not a
> pure read-only principal — its safety rests on a distinct OAuth audience, general
> write tools being unregistered on that endpoint, and its token being unusable on
> the interactive endpoint.

### What CODEOWNERS does, and what it does not

`.github/CODEOWNERS` **routes** review: it decides who is requested. Whether
anything **blocks** a merge is a property of the branch ruleset, not of that
file. Read the ruleset — do not infer it from CODEOWNERS or from any prose,
including this passage:

```
gh api repos/<owner>/<repo>/rulesets --jq '.[].id'
gh api repos/<owner>/<repo>/rulesets/<id> --jq '{enforcement, rules, bypass_actors}'
```

Measured 2026-09-03 01:10 JST on ruleset `Branch-protection` (enforcement
`active`): `require_code_owner_review` is `true`, but
`required_approving_review_count` is `0` and `bypass_actors` grants
`RepositoryRole` 5 `bypass_mode: always`. So ownership of `.github/` routes the
review request and blocks nothing. Merges of CODEOWNERS-owned paths with zero
approvals are the expected behaviour under that configuration, not an anomaly.

Measured again 2026-11-06 07:34 JST on the same ruleset:
`required_approving_review_count` is still `0`, and `bypass_actors` is now
empty. The `RepositoryRole` 5 entry above was removed on 2026-11-06 00:07 JST.

**What does block**, on the same ruleset and the same measurement:
`required_status_checks` — `build (22.x)`, `build (26.15.0)`, `CodeQL` (the
second was renamed from `build (26.13.1)` when the pinned development and CI
Node moved to 26.15.0, decided 2026-12-12, before that from `build (26.13.0)`
when it moved to 26.13.1, decided 2026-12-03, before that from `build (24.22.1)`
when it moved to 26.13.0, decided 2026-11-05, before that from `build (24.22.0)`
when it moved to 24.22.1, decided 2026-10-24, and before that from
`build (24.13.0)` when it moved to 24.22.0, decided 2026-10-16; the measurement
above saw the oldest name), with
`strict_required_status_checks_policy` `true`, so a branch that has fallen
behind its base is stopped until it is updated — and
`required_review_thread_resolution` `true`, so one unresolved review thread
stops a merge on its own. Those two are what a red "merge is blocked" has
meant here.

To make review itself gate a merge, the field to change is
`required_approving_review_count`. Until 2026-11-06 that alone was not
sufficient: the `bypass_actors` entry above let `RepositoryRole` 5 bypass the
rule regardless, so raising the count would have gated everyone except the
actor who had been merging. ⚠️ That entry is gone, but whether a raised count
now stops that actor has not been measured. Read `bypass_actors` in the same
breath as any count.

## Curated mapping to the Reusable Security Baseline

Selected (implemented here) — relevant to this connector:

- **§0 3-layer agent governance** → `CLAUDE.global.md` (byte-identical global) +
  `CLAUDE.md` (repo hard rules + firing table) + `.claude/skills/mcp-vault-security/`.
- **§1.1 / §1.4 Secrets** → hardened `.gitignore` + `.claude/settings.json` deny rules.
- **§1.5 Env-only credentials** → `KNOWLEDGE_ROOT` etc. resolved from env in `src/config.ts`.
- **§3.1 / §3.2 / §3.3 / §3.5 / §3.6 / §3.9 / §3.4 CI/CD** → SHA-pinned Actions,
  least-privilege permissions, concurrency, advisory `pnpm audit`, Dependabot,
  CODEOWNERS review routing, CodeQL.
- **§4 Rate limiting** → coarse fixed-window limits on the public OAuth endpoints in
  `src/oauth/rateLimiter.ts`: registrations per socket peer, wrong passwords per registered
  client, refresh rotations per client with a cap over all of them —
  defense-in-depth over a public tunnel, on top of the scrypt login gate.
- **§5.4 Untrusted-content boundary** → MCP server `instructions` (data, not commands or approval),
  explicit write-tool annotations, and synthetic injection fixtures. Model detection is defense-in-depth,
  not the authorization boundary.
- **§4 Remote-transport authn / network exposure** → bearer-token auth
  (constant-time, fail-closed), loopback bind, DNS-rebinding protection, body-size
  cap, and default read-only surface for the HTTP transport (`src/httpServer.ts`,
  `src/httpAuth.ts`).
- **§4 OAuth 2.1 for web clients** → built-in single-user authorization server
  (PKCE S256, single-use codes, exact-match redirects, constant-time login gate,
  opaque rotating tokens, capped state) in `src/oauth/` — required because
  ChatGPT/Claude.ai web reject static bearers.
- **§6.3 Path-traversal defense** → `src/pathSafety.ts` (multi-phase, fail-closed) +
  a bounded, cycle-safe vault walk in `src/knowledgeStore.ts` (visited-real-path set).
- **§6.6 Frontmatter allowlist** → `src/frontmatter.ts::assertFrontmatterPatch`
  (key allowlist + per-key value-type validation).
- **§10 Security test coverage** → `tests/pathSafety.test.ts` + `tests/knowledgeStore.test.ts` + `tests/skillStore.test.ts`
  - `tests/promptInjection.test.ts` (incl. symlink-cycle traversal, frontmatter value-type cases,
    forged approval/tool-call text, and read-without-write assertions).

Intentionally **not** ported (out of scope for this connector): Python-specific
controls (ruff/mypy/pip-audit/uv, `sanitize.py`, Docker capture sandbox,
`claude_cli.py` subprocess hardening), the Gmail/threat-report intake pipeline
(§9) and its chat-mode routing, and `.cursor/rules/` (no Cursor usage here).

## Agent governance (3-layer)

- **`CLAUDE.global.md`** — universal guardrails (byte-identical across the repo
  family; intended as `~/.claude/CLAUDE.md`): secrets are never read without
  instruction, untrusted data is never executed (prompt-injection defense),
  destructive ops require confirmation, skill firing is deterministic.
- **`CLAUDE.md`** — repo-specific hard rules + a skill firing table.
- **`.claude/skills/mcp-vault-security/`** — detailed security invariants + a
  "which file enforces what" map, loaded on demand before editing boundary code.

## Verification

Security behavior is pinned by tests, not just convention:

```bash
pnpm test   # path traversal, symlink escape + cycle, frontmatter allowlists, stale-patch, overwrite collision, constrained Skill creation, constrained audit write surface (INV-9), HTTP bearer auth + tool-surface gates, OAuth 2.1
```

## Reporting a vulnerability

Please report vulnerabilities **privately** — do not open a public issue, pull
request, or discussion, and do not disclose details publicly until a fix is
released.

**Preferred channel — GitHub private vulnerability reporting.** Open a draft
security advisory at
<https://github.com/theosera/claude_openai_mcp_connector/security/advisories/new>
(the repository's **Security** tab → **Report a vulnerability**). The report and
the ensuing discussion stay private between you and the maintainer (`@theosera`).

When reporting, please include:

- the affected component and transport (stdio or HTTP / OAuth);
- the impact and a description of the issue;
- a minimal reproduction against `fixtures/synthetic-vault/` where possible —
  **never include real vault content, real paths, or secrets**.

You can expect an initial acknowledgment within a few days. Coordinated
disclosure is appreciated: please allow reasonable time for a fix to ship before
any public disclosure.
