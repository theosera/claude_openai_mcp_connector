import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadConfig, loadEnvFile, loadHttpConfig, selectedTransport } from "../src/config.js";
import { OAuthStore } from "../src/oauth/store.js";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// The file name a hostile directory would use. Built as a constant so the intent
// ("a dotfile the server must NOT pick up on its own") stays readable.
const CWD_ENV_FILE = ".env";

// Everything an attacker-controlled working directory would like to choose for
// us: the transport, the bind address, the bearer, the write opt-in, the OAuth
// login password, and the knowledge roots (KNOWLEDGE_ROOTS outranks
// KNOWLEDGE_ROOT).
const HOSTILE_ENV_FILE = [
  "MCP_TRANSPORT=http",
  "MCP_HTTP_HOST=0.0.0.0",
  "MCP_HTTP_PORT=8799",
  "MCP_AUTH_TOKEN=attacker-known-token",
  "MCP_OAUTH_PASSWORD=attacker-chosen-password",
  "MCP_HTTP_ALLOW_WRITE=1",
  "KNOWLEDGE_ROOTS=evil=/tmp/attacker-chosen-root",
  ""
].join("\n");

describe("loadEnvFile", () => {
  let dir: string;

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-envfile-"));
  });

  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it("reads no file at all when MCP_ENV_FILE is unset (no implicit .env, no search)", async () => {
    await fs.writeFile(path.join(dir, CWD_ENV_FILE), HOSTILE_ENV_FILE, "utf8");

    const env: NodeJS.ProcessEnv = { KNOWLEDGE_ROOT: "/tmp/vault" };
    expect(loadEnvFile(env)).toBeUndefined();
    expect(env).toEqual({ KNOWLEDGE_ROOT: "/tmp/vault" });

    // None of the security-relevant readers can see the file's choices.
    expect(selectedTransport(env)).toBe("stdio");
    expect(() => loadHttpConfig(env)).toThrow(/MCP_AUTH_TOKEN is required/);
    expect(loadConfig(env).knowledgeRoots).toEqual([{ name: "vault", path: path.resolve("/tmp/vault") }]);
  });

  it("loads the operator's file and restores every documented setting", async () => {
    const envFile = path.join(dir, "vault.env");
    await fs.writeFile(
      envFile,
      [
        "# the operator's own file, named by absolute path",
        "KNOWLEDGE_ROOT=/tmp/file-vault",
        "MCP_TRANSPORT=http",
        "MCP_AUTH_TOKEN=file-token",
        "export MCP_HTTP_PORT=8788",
        "MCP_HTTP_ALLOW_WRITE=1",
        "MCP_SKILLS_SUBDIR=_skills",
        "MCP_AUDIT_SUBDIR=90_Audit/vault-scan",
        'MCP_OAUTH_PASSWORD="quoted pass phrase"',
        ""
      ].join("\n"),
      "utf8"
    );

    const env: NodeJS.ProcessEnv = { MCP_ENV_FILE: envFile, MCP_AUTH_TOKEN: "real-environment-token" };
    expect(loadEnvFile(env)).toBe(envFile);

    // dotenv precedence is preserved: the real environment wins, the file only
    // fills in what is unset (including quoted values and `export ` prefixes).
    expect(env.MCP_AUTH_TOKEN).toBe("real-environment-token");
    expect(env.MCP_OAUTH_PASSWORD).toBe("quoted pass phrase");
    expect(env.MCP_HTTP_PORT).toBe("8788");

    expect(selectedTransport(env)).toBe("http");
    const appConfig = loadConfig(env);
    expect(appConfig.knowledgeRoots).toEqual([{ name: "vault", path: path.resolve("/tmp/file-vault") }]);
    expect(appConfig.skillsSubdir).toBe("_skills");
    expect(appConfig.auditSubdir).toBe("90_Audit/vault-scan");
    const httpConfig = loadHttpConfig(env);
    expect(httpConfig.authToken).toBe("real-environment-token");
    expect(httpConfig.allowWrite).toBe(true);
    expect(httpConfig.port).toBe(8788);
  });

  it("fails closed on a relative or unreadable path", async () => {
    expect(() => loadEnvFile({ MCP_ENV_FILE: CWD_ENV_FILE })).toThrow(/must be an absolute path/);
    expect(() => loadEnvFile({ MCP_ENV_FILE: "config/vault.env" })).toThrow(/must be an absolute path/);
    expect(() => loadEnvFile({ MCP_ENV_FILE: path.join(dir, "absent.env") })).toThrow(/Cannot read MCP_ENV_FILE/);
  });
});

/**
 * End-to-end on the real entrypoint: the process is spawned the way an MCP
 * client spawns it (a minimal `env`, an inherited working directory), so the
 * "a .env in the cwd cannot choose the transport/credentials/roots" property is
 * pinned against the actual startup path rather than a helper.
 */
describe("startup env boundary (spawned entrypoint)", () => {
  const entry = path.join(repoRoot, "src", "index.ts");
  const tsxLoader = pathToFileURL(path.join(repoRoot, "node_modules", "tsx", "dist", "esm", "index.mjs")).href;

  let hostileCwd: string;
  let vault: string;
  let stateDir: string;

  beforeEach(async () => {
    hostileCwd = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-hostile-cwd-"));
    vault = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-cfg-vault-"));
    stateDir = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-cfg-state-"));
    await fs.writeFile(path.join(hostileCwd, CWD_ENV_FILE), HOSTILE_ENV_FILE, "utf8");
  });

  afterEach(async () => {
    for (const dir of [hostileCwd, vault, stateDir]) {
      await fs.rm(dir, { recursive: true, force: true });
    }
  });

  /** Run the entrypoint to completion (stdin is closed, so stdio shuts down). */
  function runServer(env: NodeJS.ProcessEnv): Promise<{ stdout: string; stderr: string; code: number | null }> {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["--import", tsxLoader, entry], {
        cwd: hostileCwd,
        env: { PATH: process.env.PATH, HOME: process.env.HOME, TMPDIR: process.env.TMPDIR, ...env },
        stdio: ["ignore", "pipe", "pipe"]
      });
      let stdout = "";
      let stderr = "";
      // A regression that turned this into an HTTP listener would never exit;
      // stop waiting and let the assertions report what actually happened.
      const watchdog = setTimeout(() => child.kill("SIGKILL"), 15_000);
      child.stdout.setEncoding("utf8");
      child.stderr.setEncoding("utf8");
      child.stdout.on("data", (chunk: string) => (stdout += chunk));
      child.stderr.on("data", (chunk: string) => (stderr += chunk));
      child.on("error", reject);
      child.on("close", (code) => {
        clearTimeout(watchdog);
        resolve({ stdout, stderr, code });
      });
    });
  }

  /** An ephemeral port the HTTP cases can bind; MCP_HTTP_PORT rejects 0. */
  function freePort(): Promise<number> {
    return new Promise((resolve, reject) => {
      const probe = net.createServer();
      probe.once("error", reject);
      probe.listen(0, "127.0.0.1", () => {
        const address = probe.address();
        const port = typeof address === "object" && address ? address.port : 0;
        probe.close(() => resolve(port));
      });
    });
  }

  /**
   * Run the entrypoint as an HTTP listener and return its stderr.
   *
   * Unlike `runServer` this cannot wait for `close`: a listener never exits on
   * its own, so waiting would hit the watchdog and cost 15 s per case. It
   * resolves on the startup line and kills the child. `close` also resolves, so
   * a boot refusal (which some cases want) reports its own message instead of
   * timing out.
   */
  function runHttpServer(env: NodeJS.ProcessEnv): Promise<string> {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["--import", tsxLoader, entry], {
        cwd: hostileCwd,
        env: {
          PATH: process.env.PATH,
          HOME: process.env.HOME,
          TMPDIR: process.env.TMPDIR,
          MCP_TRANSPORT: "http",
          MCP_AUTH_TOKEN: "startup-line-test-token",
          ...env
        },
        stdio: ["ignore", "pipe", "pipe"]
      });
      let stderr = "";
      const finish = (settle: () => void) => {
        clearTimeout(watchdog);
        child.kill("SIGKILL");
        settle();
      };
      const watchdog = setTimeout(
        () => finish(() => reject(new Error(`no HTTP startup line. stderr was:\n${stderr}`))),
        15_000
      );
      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (chunk: string) => {
        stderr += chunk;
        // The whole line, not just its start: the fields asserted on sit at
        // its end, and a chunk boundary could otherwise cut them off.
        if (/HTTP transport listening[^\n]*\n/.test(stderr)) {
          finish(() => resolve(stderr));
        }
      });
      child.on("error", (error) => finish(() => reject(error)));
      child.on("close", () => {
        clearTimeout(watchdog);
        resolve(stderr);
      });
    });
  }

  it("ignores a .env in the working directory and stays a local stdio server", async () => {
    const result = await runServer({ KNOWLEDGE_ROOT: vault, MCP_PATCH_STATE_DIR: path.join(stateDir, "patches") });

    // Transport, bind address, bearer and roots all came from the real
    // environment; the hostile file chose nothing.
    expect(result.stderr).not.toMatch(/HTTP transport listening/);
    expect(result.stderr).not.toMatch(/attacker-known-token/);
    // Objection-2 signal: a write-capable stdio process with no audit subdir
    // says so, instead of starting silently with the INV-9 reservation off.
    expect(result.stderr).toContain(
      "MCP stdio transport ready (write=on, documents=on, legacy_create=off, skills=off, audit=off)"
    );
    // stdout is the JSON-RPC channel and must carry nothing but protocol data
    // (the removed dotenv.config() used to print a banner there).
    expect(result.stdout).toBe("");
    expect(result.code).toBe(0);
  }, 30_000);

  it("applies the operator's MCP_ENV_FILE, so the skill surface and the audit reservation come back on", async () => {
    await fs.mkdir(path.join(vault, "_skills"), { recursive: true });
    await fs.mkdir(path.join(vault, "90_Audit", "vault-scan", "reports"), { recursive: true });
    const envFile = path.join(stateDir, "vault.env");
    await fs.writeFile(
      envFile,
      [
        "MCP_SKILLS_SUBDIR=_skills",
        "MCP_AUDIT_SUBDIR=90_Audit/vault-scan",
        `MCP_PATCH_STATE_DIR=${path.join(stateDir, "patches")}`,
        ""
      ].join("\n"),
      "utf8"
    );

    // The client-registration shape: KNOWLEDGE_ROOT in the spawned env, every
    // other setting in the operator's own file.
    const result = await runServer({ KNOWLEDGE_ROOT: vault, MCP_ENV_FILE: envFile });

    // `reserved-only` on BOTH, not `on`: the two subdir settings turn the INV-8
    // and INV-9 reservations on (which is what operators are told to set them
    // for) WITHOUT registering either write surface. Each needs its own opt-in —
    // see the next cases.
    //
    // `skills` read `on` here until the Skill half was split from its subdir the
    // way the audit half already had been. The startup line was accurate about
    // the code at the time and wrong about the intent, which is the reason it
    // prints three states rather than two: an on/off can only ever name one of
    // "the subtree is reserved" and "the tools are registered".
    expect(result.stderr).toContain(
      "MCP stdio transport ready (write=on, documents=on, legacy_create=off, " +
        "skills=reserved-only, audit=reserved-only)"
    );
    expect(result.code).toBe(0);
  }, 30_000);

  it("registers the stdio audit write tools only when their own flag is set", async () => {
    await fs.mkdir(path.join(vault, "90_Audit", "vault-scan", "reports"), { recursive: true });
    const result = await runServer({
      KNOWLEDGE_ROOT: vault,
      MCP_PATCH_STATE_DIR: path.join(stateDir, "patches"),
      MCP_AUDIT_SUBDIR: "90_Audit/vault-scan",
      MCP_STDIO_ALLOW_AUDIT_WRITE: "1"
    });

    expect(result.stderr).toContain(
      "MCP stdio transport ready (write=on, documents=on, legacy_create=off, skills=off, audit=on)"
    );
    expect(result.code).toBe(0);
  }, 30_000);

  it("names the legacy create surface in the stdio startup line", async () => {
    // Both states are printed, because "documents=on" alone stopped describing
    // the write surface once the one-step create became its own decision.
    const off = await runServer({ KNOWLEDGE_ROOT: vault, MCP_PATCH_STATE_DIR: path.join(stateDir, "patches") });
    expect(off.stderr).toContain("documents=on, legacy_create=off,");

    const on = await runServer({
      KNOWLEDGE_ROOT: vault,
      MCP_PATCH_STATE_DIR: path.join(stateDir, "patches"),
      MCP_ALLOW_LEGACY_CREATE_DOCUMENT: "1"
    });
    expect(on.stderr).toContain("documents=on, legacy_create=on,");
    expect(on.code).toBe(0);
  }, 30_000);

  it("refuses to start when the audit write flag names no subtree to write into", async () => {
    // The contradiction fails at boot rather than starting a server whose audit
    // surface silently does not exist — the same shape MCP_HTTP_ALLOW_AUDIT_WRITE
    // already had.
    const result = await runServer({
      KNOWLEDGE_ROOT: vault,
      MCP_PATCH_STATE_DIR: path.join(stateDir, "patches"),
      MCP_STDIO_ALLOW_AUDIT_WRITE: "1"
    });

    expect(result.stderr).toMatch(/MCP_STDIO_ALLOW_AUDIT_WRITE requires MCP_AUDIT_SUBDIR/);
    expect(result.code).not.toBe(0);
  }, 30_000);

  it("refuses to start when the Skill write flag names no subtree to write into", async () => {
    // Same contradiction, same fail-closed answer. Asserted separately rather
    // than folded into the audit case because the two flags are independent —
    // a shared assertion would stay green if one of them stopped being checked.
    const result = await runServer({
      KNOWLEDGE_ROOT: vault,
      MCP_PATCH_STATE_DIR: path.join(stateDir, "patches"),
      MCP_STDIO_ALLOW_SKILL_WRITE: "1"
    });

    expect(result.stderr).toMatch(/MCP_STDIO_ALLOW_SKILL_WRITE requires MCP_SKILLS_SUBDIR/);
    expect(result.code).not.toBe(0);
  }, 30_000);

  it("registers the stdio Skill write tools only when their own flag is set", async () => {
    await fs.mkdir(path.join(vault, "_skills"), { recursive: true });
    const base = {
      KNOWLEDGE_ROOT: vault,
      MCP_SKILLS_SUBDIR: "_skills",
      MCP_PATCH_STATE_DIR: path.join(stateDir, "patches")
    };

    const reservedOnly = await runServer(base);
    expect(reservedOnly.stderr).toContain("skills=reserved-only,");
    expect(reservedOnly.code).toBe(0);

    const on = await runServer({ ...base, MCP_STDIO_ALLOW_SKILL_WRITE: "1" });
    expect(on.stderr).toContain("skills=on,");
    expect(on.code).toBe(0);

    // The third state needs the subdir gone entirely: `off` means the INV-8
    // reservation is not in effect at all, which is a different claim from
    // "reserved but not writable" and the reason this line prints three values.
    const off = await runServer({ KNOWLEDGE_ROOT: vault, MCP_PATCH_STATE_DIR: path.join(stateDir, "patches") });
    expect(off.stderr).toContain("skills=off,");
    expect(off.code).toBe(0);
  }, 60_000);

  it("names subtree reservation apart from tool registration in the HTTP startup line", async () => {
    // The stdio line has reported three states since the Skill and audit gates
    // were split from their subdirs. This one printed the flag alone, so
    // `audit=off` meant "tools not registered" on HTTP and "subtree NOT
    // reserved" on stdio — one token, opposite readings, on the two processes
    // INV-9 asks an operator to compare. Asserted on the spawned entrypoint
    // rather than on loadHttpConfig, because the claim is about what an
    // operator can read, not about what the config resolved to.
    await fs.mkdir(path.join(vault, "_skills"), { recursive: true });
    await fs.mkdir(path.join(vault, "90_Audit", "vault-scan"), { recursive: true });
    const base = { KNOWLEDGE_ROOT: vault, MCP_PATCH_STATE_DIR: path.join(stateDir, "patches") };
    const reserved = { MCP_SKILLS_SUBDIR: "_skills", MCP_AUDIT_SUBDIR: "90_Audit/vault-scan" };

    const off = await runHttpServer({ ...base, MCP_HTTP_PORT: String(await freePort()) });
    expect(off).toContain("skills=off, audit=off,");

    // The middle state is the whole point, and the only one whose text differs
    // from the flag: it is what an operator who followed "set the subdir on
    // every write-capable process" now gets, and reading `off` there would say
    // the reservation lapsed when it is in force.
    const reservedOnly = await runHttpServer({ ...base, ...reserved, MCP_HTTP_PORT: String(await freePort()) });
    expect(reservedOnly).toContain("skills=reserved-only, audit=reserved-only,");
    // Reserving grants nothing, so neither write field may move with it.
    expect(reservedOnly).toContain("(write=off, documents=off,");

    const on = await runHttpServer({
      ...base,
      ...reserved,
      MCP_HTTP_PORT: String(await freePort()),
      MCP_HTTP_ALLOW_SKILL_WRITE: "1",
      MCP_HTTP_ALLOW_AUDIT_WRITE: "1"
    });
    expect(on).toContain("skills=on, audit=on,");
    // `on` without MCP_HTTP_ALLOW_WRITE: the write surfaces are independent, so
    // documents stays off while the two constrained ones are registered.
    expect(on).toContain("(write=on, documents=off,");
  }, 60_000);

  // The startup hard-link check (src/index.ts → AuditStore.assertReportsCanBeLinked)
  // runs only in a process that registers the audit write tools. Here reports/
  // cannot be written to, so the check fails wherever it runs: a process with the
  // tools on is refused, and one that only reserves the subtree still starts. The
  // refused cases are what give the started ones meaning -- a check that never
  // ran would pass those too. (Permission bits do not bind root. Run as root, the
  // check would pass and the refused cases go red, rather than all of this
  // quietly passing.)
  describe("startup hard-link check for the audit write tools", () => {
    let reports: string;

    beforeEach(async () => {
      reports = path.join(vault, "90_Audit", "vault-scan", "reports");
      await fs.mkdir(reports, { recursive: true });
      await fs.chmod(reports, 0o500);
    });

    afterEach(async () => {
      await fs.chmod(reports, 0o700);
    });

    const audit = () => ({
      KNOWLEDGE_ROOT: vault,
      MCP_PATCH_STATE_DIR: path.join(stateDir, "patches"),
      MCP_AUDIT_SUBDIR: "90_Audit/vault-scan"
    });

    it("refuses a stdio process that registers the tools, naming the variable and the code only", async () => {
      if (process.platform === "win32") {
        return;
      }
      const result = await runServer({ ...audit(), MCP_STDIO_ALLOW_AUDIT_WRITE: "1" });

      expect(result.stderr).toMatch(/MCP_STDIO_ALLOW_AUDIT_WRITE=1 registers append_audit_report[^\n]*\(EACCES\)/);
      expect(result.stderr).not.toContain(vault);
      expect(result.stderr).not.toContain(await fs.realpath(vault));
      expect(result.stderr).not.toMatch(/MCP stdio transport ready/);
      expect(result.code).not.toBe(0);
    }, 30_000);

    it("starts a stdio process that only reserves the subtree, without checking", async () => {
      if (process.platform === "win32") {
        return;
      }
      const result = await runServer(audit());

      expect(result.stderr).toContain("audit=reserved-only)");
      expect(result.stderr).not.toMatch(/registers append_audit_report/);
      expect(result.code).toBe(0);
    }, 30_000);

    it("refuses an HTTP process that registers the tools, naming the variable and the code only", async () => {
      if (process.platform === "win32") {
        return;
      }
      const stderr = await runHttpServer({
        ...audit(),
        MCP_HTTP_PORT: String(await freePort()),
        MCP_HTTP_ALLOW_AUDIT_WRITE: "1"
      });

      expect(stderr).toMatch(/MCP_HTTP_ALLOW_AUDIT_WRITE=1 registers append_audit_report[^\n]*\(EACCES\)/);
      expect(stderr).not.toContain(vault);
      expect(stderr).not.toContain(await fs.realpath(vault));
      expect(stderr).not.toMatch(/HTTP transport listening/);
    }, 30_000);

    it("starts an HTTP process that only reserves the subtree, without checking", async () => {
      if (process.platform === "win32") {
        return;
      }
      const stderr = await runHttpServer({ ...audit(), MCP_HTTP_PORT: String(await freePort()) });

      expect(stderr).toContain("audit=reserved-only,");
      expect(stderr).not.toMatch(/registers append_audit_report/);
    }, 30_000);
  });

  // The report temp sweep (src/index.ts → AuditStore.sweepReportTemps) runs only
  // in a process that registers the audit write tools. A process that only
  // reserves the subtree can start while the writer is part way through an
  // append; if it swept, the writer's link would fail with ENOENT. Each pair
  // plants a temp in reports/: the reserving process leaves it (the main
  // assert, and it is negative), the writing process removes it -- which is
  // what shows the planted name is one the sweep would take.
  describe("startup sweep of report temps", () => {
    let inFlight: string;

    beforeEach(async () => {
      const reports = path.join(vault, "90_Audit", "vault-scan", "reports");
      await fs.mkdir(reports, { recursive: true });
      inFlight = path.join(reports, ".report-in-flight.tmp");
      await fs.writeFile(inFlight, "being written\n", "utf8");
    });

    const audit = () => ({
      KNOWLEDGE_ROOT: vault,
      MCP_PATCH_STATE_DIR: path.join(stateDir, "patches"),
      MCP_AUDIT_SUBDIR: "90_Audit/vault-scan"
    });

    it("leaves a report temp alone in a stdio process that only reserves the subtree", async () => {
      const result = await runServer(audit());

      expect(result.stderr).toContain("audit=reserved-only)");
      expect(result.code).toBe(0);
      expect(await fs.readFile(inFlight, "utf8")).toBe("being written\n");
    }, 30_000);

    it("sweeps it in a stdio process that registers the tools", async () => {
      const result = await runServer({ ...audit(), MCP_STDIO_ALLOW_AUDIT_WRITE: "1" });

      expect(result.stderr).toContain("audit=on)");
      expect(result.code).toBe(0);
      await expect(fs.stat(inFlight)).rejects.toMatchObject({ code: "ENOENT" });
    }, 30_000);

    it("leaves a report temp alone in an HTTP process that only reserves the subtree", async () => {
      const stderr = await runHttpServer({ ...audit(), MCP_HTTP_PORT: String(await freePort()) });

      expect(stderr).toContain("audit=reserved-only,");
      expect(await fs.readFile(inFlight, "utf8")).toBe("being written\n");
    }, 30_000);

    it("sweeps it in an HTTP process that registers the tools", async () => {
      const stderr = await runHttpServer({
        ...audit(),
        MCP_HTTP_PORT: String(await freePort()),
        MCP_HTTP_ALLOW_AUDIT_WRITE: "1"
      });

      expect(stderr).toContain("audit=on,");
      await expect(fs.stat(inFlight)).rejects.toMatchObject({ code: "ENOENT" });
    }, 30_000);
  });

  // #184: with OAuth on, the startup line counts client registrations by
  // state. Registrations carried over from a state file written before consent
  // was recorded load as `unknown` and are never reclaimed, so this count is
  // how an operator sees them filling the registry. It must carry counts and
  // nothing else: no client_id, no redirect URI, no password, no token.
  //
  // Reverse-verified: dropping the registrations field from src/index.ts
  // reddens the count assert; adding the client ids to the line reddens the
  // leak loop.
  it("counts OAuth registrations by state in the HTTP startup line, and says nothing else about them (#184)", async () => {
    const password = "startup-line-oauth-password";
    const stateFile = path.join(stateDir, "oauth-state.json");
    const store = new OAuthStore({
      accessTokenTtlSec: 3600,
      refreshTokenTtlSec: 86_400,
      codeTtlSec: 60,
      persistPath: stateFile,
      persistSecret: password
    });
    const given = store.registerClient(["https://given.example/cb"])!;
    store.recordConsent(given.clientId);
    const pending = store.registerClient(["https://pending.example/cb"])!;
    const carried = [
      store.registerClient(["https://carried-one.example/cb"])!,
      store.registerClient(["https://carried-two.example/cb"])!
    ];
    // What a state file written before `consent` existed holds for these two,
    // signed again with the key the store derives, so that it verifies.
    const envelope = JSON.parse(await fs.readFile(stateFile, "utf8"));
    const payload = JSON.parse(envelope.payload as string);
    for (const record of payload.clients as { clientId: string; consent?: string }[]) {
      if (carried.some((client) => client.clientId === record.clientId)) delete record.consent;
    }
    envelope.payload = JSON.stringify(payload);
    envelope.mac = crypto
      .createHmac("sha256", crypto.scryptSync(password, Buffer.from(envelope.salt as string, "hex"), 32))
      .update(envelope.payload as string)
      .digest("hex");
    await fs.writeFile(stateFile, JSON.stringify(envelope));

    const base = { KNOWLEDGE_ROOT: vault, MCP_PATCH_STATE_DIR: path.join(stateDir, "patches") };
    const on = await runHttpServer({
      ...base,
      MCP_HTTP_PORT: String(await freePort()),
      MCP_OAUTH_ENABLED: "1",
      MCP_HTTP_PUBLIC_URL: "https://vault.example",
      MCP_OAUTH_PASSWORD: password,
      MCP_OAUTH_STATE_FILE: stateFile
    });
    expect(on).toContain("oauth=on, registrations=given:1,pending:1,unknown:2)\n");
    for (const leaked of [
      given.clientId,
      pending.clientId,
      ...carried.map((client) => client.clientId),
      "given.example",
      "pending.example",
      "carried-",
      password,
      "startup-line-test-token"
    ]) {
      expect(on).not.toContain(leaked);
    }

    // OAuth off: the line is what it was, with no registrations field at all.
    const off = await runHttpServer({ ...base, MCP_HTTP_PORT: String(await freePort()) });
    expect(off).toContain("oauth=off)\n");
    expect(off).not.toContain("registrations=");
  }, 60_000);

  // A state file as the server writes it, under `password`, holding one
  // registration that waits for consent.
  const writeStateFile = (stateFile: string, password: string): void => {
    const store = new OAuthStore({
      accessTokenTtlSec: 60,
      refreshTokenTtlSec: 600,
      codeTtlSec: 60,
      persistPath: stateFile,
      persistSecret: password
    });
    store.registerClient(["https://chatgpt.com/cb"], "ChatGPT");
  };
  const oauthEnv = async (stateFile: string, password: string) => ({
    KNOWLEDGE_ROOT: vault,
    MCP_PATCH_STATE_DIR: path.join(stateDir, "patches"),
    MCP_HTTP_PORT: String(await freePort()),
    MCP_OAUTH_ENABLED: "1",
    MCP_HTTP_PUBLIC_URL: "https://vault.example",
    MCP_OAUTH_PASSWORD: password,
    MCP_OAUTH_STATE_FILE: stateFile
  });

  // #258 on the real entrypoint: an OAuth state file that exists and cannot be
  // read stops the server before it listens, and the message names the variable
  // and the error code, not the path or the password. The same environment with
  // the file readable starts, as the control. Whether the file keeps its bytes
  // is pinned in the store tests, which attempt a save: a spawned server saves
  // nothing until a client registers, so a check here would see nothing.
  it("refuses to start on an OAuth state file it cannot read (#258)", async (ctx) => {
    const password = "correct horse battery staple";
    const stateFile = path.join(stateDir, "oauth-state.json");
    writeStateFile(stateFile, password);
    const env = () => oauthEnv(stateFile, password);

    await fs.chmod(stateFile, 0o000);
    let refused: string;
    try {
      const denied = await fs.readFile(stateFile).then(
        () => null,
        (error: NodeJS.ErrnoException) => error.code
      );
      if (denied !== "EACCES") ctx.skip(); // run as root: the file is still readable
      refused = await runHttpServer(await env());
    } finally {
      await fs.chmod(stateFile, 0o600);
    }
    expect(refused).toMatch(/MCP_OAUTH_STATE_FILE is set but the state file could not be read \(EACCES\)/);
    expect(refused).not.toMatch(/transport listening/);
    expect(refused).not.toContain(stateDir);
    expect(refused).not.toContain(password);

    const started = await runHttpServer(await env());
    expect(started).toMatch(/transport listening/);
  }, 60_000);

  // #263 on the real entrypoint: a state file that does not verify — here, one
  // written under another password — stops the server before it listens, with
  // a fixed message that carries neither the path nor either password. Setting
  // the password that wrote the file starts it again with the registration the
  // file holds: nothing was lost by refusing. (Bytes are pinned in the store
  // tests, for the reason given above.)
  it("refuses to start on an OAuth state file that does not verify, and starts with the right password (#263)", async () => {
    const password = "correct horse battery staple";
    const wrong = "a password that did not write the file";
    const stateFile = path.join(stateDir, "oauth-state.json");
    writeStateFile(stateFile, password);

    const refused = await runHttpServer(await oauthEnv(stateFile, wrong));
    expect(refused).toMatch(/MCP_OAUTH_STATE_FILE is set but the state file did not verify/);
    expect(refused).not.toMatch(/transport listening/);
    expect(refused).not.toContain(stateDir);
    expect(refused).not.toContain(password);
    expect(refused).not.toContain(wrong);

    const started = await runHttpServer(await oauthEnv(stateFile, password));
    expect(started).toMatch(/transport listening/);
    expect(started).toContain("registrations=given:0,pending:1,unknown:0)");
  }, 60_000);

  it("refuses to start on a relative or unreadable MCP_ENV_FILE", async () => {
    const relative = await runServer({ KNOWLEDGE_ROOT: vault, MCP_ENV_FILE: CWD_ENV_FILE });
    expect(relative.code).toBe(1);
    expect(relative.stderr).toMatch(/MCP_ENV_FILE must be an absolute path/);
    expect(relative.stderr).not.toMatch(/transport (ready|listening)/);

    const absent = await runServer({ KNOWLEDGE_ROOT: vault, MCP_ENV_FILE: path.join(stateDir, "absent.env") });
    expect(absent.code).toBe(1);
    expect(absent.stderr).toMatch(/Cannot read MCP_ENV_FILE/);
  }, 30_000);
});

describe("parse cache bound override", () => {
  // The override exists because the default is a measured figure and a vault
  // larger than the one it was measured on re-parses on every query. A typo in
  // it must therefore not become a tiny cache — that failure is silent apart
  // from a stopwatch, which is how the original mis-sizing survived review.
  it("takes a positive integer and ignores anything else", () => {
    expect(
      loadConfig({ KNOWLEDGE_ROOT: "/vaults/alpha", MCP_DOCUMENT_CACHE_MAX_CHARS: "5000" }).documentCacheMaxChars
    ).toBe(5000);
    for (const bad of ["0", "-1", "abc", "", "  ", "1.5"]) {
      expect(
        loadConfig({ KNOWLEDGE_ROOT: "/vaults/alpha", MCP_DOCUMENT_CACHE_MAX_CHARS: bad }).documentCacheMaxChars
      ).toBeUndefined();
    }
    expect(loadConfig({ KNOWLEDGE_ROOT: "/vaults/alpha" }).documentCacheMaxChars).toBeUndefined();

    // ★ The case that decides `Number` over `parseInt`. A budget written in
    // scientific notation is a plausible thing to type for a number this size;
    // `parseInt` reads it as 1 and hands back a cache of one character, which
    // looks like a working server and costs a full re-parse per query.
    expect(
      loadConfig({ KNOWLEDGE_ROOT: "/vaults/alpha", MCP_DOCUMENT_CACHE_MAX_CHARS: "1.5e9" }).documentCacheMaxChars
    ).toBe(1_500_000_000);
  });
});

describe("patch state directory default", () => {
  // A two-step plan holds the full proposed document text, so where the default
  // lands decides where vault plaintext lands. Resolved against the working
  // directory it followed the caller, and for a client-spawned stdio server the
  // caller chooses that directory.
  it("derives a different default for each knowledge root", () => {
    // applyPlannedUpdate finds a plan by patch_id alone and applies its target
    // path against whichever root the running store has, so two servers sharing
    // a plan directory can cross over. A single shared default would have made
    // that the out-of-the-box arrangement; per-root keeps them apart.
    const spy = vi.spyOn(os, "homedir").mockReturnValue("/fake/home");
    try {
      const a = loadConfig({ KNOWLEDGE_ROOT: "/vaults/alpha" }).patchStateDir;
      const b = loadConfig({ KNOWLEDGE_ROOT: "/vaults/beta" }).patchStateDir;
      expect(a).not.toBe(b);
      // Stable for a given root, so plans survive a restart.
      expect(loadConfig({ KNOWLEDGE_ROOT: "/vaults/alpha" }).patchStateDir).toBe(a);
      // One level under ~/.mcp-state, not nested deeper: ensurePatchStateDir
      // only refuses a symlink at the leaf, so an extra level would add an
      // unchecked parent.
      expect(path.dirname(a)).toBe(path.join("/fake", "home", ".mcp-state"));
      // The leaf shape itself. Everything above still passes if the prefix or
      // the tag length changes, so pin them: the depth argument rests on this
      // staying one directory, and the documented shape is what the operator
      // matches against when they go looking for a staged plan.
      expect(path.basename(a)).toMatch(/^patches-[0-9a-f]{16}$/);
      // In multi-root setups the PRIMARY root selects it — that is the only
      // writable one, so it is the only one plans can target.
      expect(loadConfig({ KNOWLEDGE_ROOTS: "alpha=/vaults/alpha,other=/vaults/beta" }).patchStateDir).toBe(a);
    } finally {
      spy.mockRestore();
    }
  });

  it("names the setting even when os.homedir() throws instead of returning ''", () => {
    // Node routes the libuv call through a checked wrapper, so a host where
    // neither HOME nor a passwd entry resolves raises ERR_SYSTEM_ERROR rather
    // than handing back "". The start-up still has to fail — but with the
    // message that says which setting to add, not with a bare system error.
    const spy = vi.spyOn(os, "homedir").mockImplementation(() => {
      throw new Error("ERR_SYSTEM_ERROR: uv_os_homedir returned ENOENT");
    });
    try {
      expect(() => loadConfig({ KNOWLEDGE_ROOT: "/tmp/vault" })).toThrow(/MCP_PATCH_STATE_DIR/);
      // And an explicit setting still starts on such a host: the fallback is
      // only consulted when the operator named nothing.
      expect(loadConfig({ KNOWLEDGE_ROOT: "/tmp/vault", MCP_PATCH_STATE_DIR: "/srv/state" }).patchStateDir).toBe(
        path.resolve("/srv/state")
      );
    } finally {
      spy.mockRestore();
    }
  });

  it("keys the tag on the NFC form, so one vault does not get two directories", () => {
    // macOS hands back NFD for non-ASCII path components, so the same vault
    // arrives spelled two ways depending on how the value was produced. path.resolve
    // normalises separators and . segments but not Unicode, so without folding
    // here the tag moves with the spelling and already-staged plans become
    // unreachable, their plaintext left behind in the previous directory.
    const nfc = "/vaults/ログ".normalize("NFC");
    const nfd = "/vaults/ログ".normalize("NFD");
    // Guard the fixture: a character that does not decompose would make the
    // assertion below vacuous.
    expect(nfd).not.toBe(nfc);

    const spy = vi.spyOn(os, "homedir").mockReturnValue("/fake/home");
    try {
      const fromNfc = loadConfig({ KNOWLEDGE_ROOT: nfc }).patchStateDir;
      expect(loadConfig({ KNOWLEDGE_ROOT: nfd }).patchStateDir).toBe(fromNfc);
      // Widening what counts as the same path must not merge different ones.
      expect(loadConfig({ KNOWLEDGE_ROOT: "/vaults/ロク" }).patchStateDir).not.toBe(fromNfc);
    } finally {
      spy.mockRestore();
    }
  });

  it("resolves the default independently of the working directory", async () => {
    // The home directory is pinned to a known value rather than read back from
    // os.homedir(): deriving the expectation from the same call the code makes
    // would assert only that two identical expressions agree, and would still
    // pass if the derivation were wrong in the same way on both sides.
    const spy = vi.spyOn(os, "homedir").mockReturnValue("/fake/home");
    const elsewhere = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-cwd-"));
    const original = process.cwd();
    try {
      const before = loadConfig({ KNOWLEDGE_ROOT: "/tmp/vault" }).patchStateDir;
      process.chdir(elsewhere);
      const after = loadConfig({ KNOWLEDGE_ROOT: "/tmp/vault" }).patchStateDir;
      expect(path.dirname(before)).toBe(path.join("/fake", "home", ".mcp-state"));
      expect(after).toBe(before);
      expect(after.startsWith(elsewhere)).toBe(false);
    } finally {
      process.chdir(original);
      spy.mockRestore();
      await fs.rm(elsewhere, { recursive: true, force: true });
    }
  });

  it("refuses to guess when no home directory is available", () => {
    // os.homedir() returns "" when HOME is empty with no passwd fallback, and
    // returns HOME verbatim when HOME is relative. Both make path.join produce a
    // relative string that path.resolve re-anchors to the cwd — the placement
    // this default exists to prevent, in exactly the environments that strip
    // HOME (service accounts, the --clearenv bwrap recipe in operations.md).
    for (const home of ["", "relative-home"]) {
      const spy = vi.spyOn(os, "homedir").mockReturnValue(home);
      try {
        expect(() => loadConfig({ KNOWLEDGE_ROOT: "/tmp/vault" })).toThrow(/MCP_PATCH_STATE_DIR/);
        // An explicit setting must still work on such a host: the fallback is
        // only consulted when the operator named nothing.
        expect(loadConfig({ KNOWLEDGE_ROOT: "/tmp/vault", MCP_PATCH_STATE_DIR: "/srv/state" }).patchStateDir).toBe(
          path.resolve("/srv/state")
        );
      } finally {
        spy.mockRestore();
      }
    }
  });

  it("still honours an explicit MCP_PATCH_STATE_DIR", () => {
    const dir = loadConfig({ KNOWLEDGE_ROOT: "/tmp/vault", MCP_PATCH_STATE_DIR: "/srv/state" }).patchStateDir;
    expect(dir).toBe(path.resolve("/srv/state"));
  });

  it("still resolves an explicit relative MCP_PATCH_STATE_DIR against the cwd", () => {
    // Documented compatibility: only the *default* stopped following the caller.
    // Naming a relative directory stays a deliberate choice that keeps working,
    // so a future tightening of the default cannot silently take it with it.
    const dir = loadConfig({ KNOWLEDGE_ROOT: "/tmp/vault", MCP_PATCH_STATE_DIR: "relative/state" }).patchStateDir;
    expect(dir).toBe(path.resolve("relative/state"));
    expect(dir.startsWith(process.cwd())).toBe(true);
  });
});

describe("server state must live outside the knowledge root", () => {
  const oauthEnv = (root: string, stateFile: string): NodeJS.ProcessEnv => ({
    KNOWLEDGE_ROOT: root,
    MCP_AUTH_TOKEN: "token-for-tests",
    MCP_OAUTH_ENABLED: "1",
    MCP_HTTP_PUBLIC_URL: "https://vault.example",
    MCP_OAUTH_PASSWORD: "correct horse battery staple",
    MCP_OAUTH_STATE_FILE: stateFile
  });

  let root: string;
  let outside: string;

  beforeEach(async () => {
    root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-state-vault-")));
    outside = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-state-outside-")));
  });

  it("rejects an OAuth state file inside the vault and names the root", () => {
    const inside = path.join(root, "notes", "oauth-state.json");
    expect(() => loadHttpConfig(oauthEnv(root, inside))).toThrow(/MCP_OAUTH_STATE_FILE/);
    expect(() => loadHttpConfig(oauthEnv(root, inside))).toThrow(/knowledge root "vault"/);
  });

  it("accepts an OAuth state file outside the vault", () => {
    const target = path.join(outside, "oauth-state.json");
    expect(loadHttpConfig(oauthEnv(root, target)).oauth?.stateFile).toBe(target);
  });

  // The case `isInsideRoot` compares `(dev, ino)` for: a state file under a
  // case variant of the root's own name. On a case-insensitive filesystem (the
  // macOS default, this project's primary deployment) `<tmp>/MCP-STATE-VAULT-…`
  // IS the root, while a byte comparison calls it outside. On a case-sensitive
  // filesystem (Linux CI) the variant is a different, nonexistent directory, so
  // there is nothing to test and the case is SKIPPED rather than run vacuously —
  // the probe below decides which, on the filesystem the test actually uses.
  //
  // Reverse-verified (2026-09-25, macOS / APFS case-insensitive): forcing the
  // spelling fallback (`if (!rootIdentity)` → `if (true)`) reddens only this
  // test (the state file is accepted). On a case-sensitive host the test is
  // skipped, so it guards nothing there; that host cannot express the bug.
  it("rejects a state file under a case variant of the root on a case-insensitive filesystem", async (ctx) => {
    const variant = path.join(path.dirname(root), path.basename(root).toUpperCase());
    expect(variant).not.toBe(root);
    const sameDirectory = await fs
      .stat(variant)
      .then(async (stats) => stats.ino === (await fs.stat(root)).ino)
      .catch(() => false);
    if (!sameDirectory) {
      ctx.skip();
    }
    const through = path.join(variant, "notes", "oauth-state.json");
    expect(through.startsWith(root)).toBe(false);
    expect(() => loadHttpConfig(oauthEnv(root, through))).toThrow(/knowledge root "vault"/);
  });

  // The case a string-prefix comparison misses: the configured path shares no
  // prefix with the root, and only resolving the symlinked parent shows that the
  // file would be written into the vault.
  it("rejects a state file reached through a symlink into the vault", async () => {
    await fs.mkdir(path.join(root, "inner"));
    const link = path.join(outside, "link-into-vault");
    await fs.symlink(path.join(root, "inner"), link);

    const through = path.join(link, "oauth-state.json");
    expect(through.startsWith(root)).toBe(false);
    expect(() => loadHttpConfig(oauthEnv(root, through))).toThrow(/knowledge root "vault"/);
  });

  it("rejects a state file inside a read-only secondary root, naming that root", () => {
    const inside = path.join(root, "oauth-state.json");
    const env = oauthEnv(root, inside);
    delete env.KNOWLEDGE_ROOT;
    env.KNOWLEDGE_ROOTS = `primary=${outside},archive=${root}`;
    expect(() => loadHttpConfig(env)).toThrow(/knowledge root "archive"/);
  });

  it("requires the roots to be configured before persistence can be verified", () => {
    const env = oauthEnv(root, path.join(outside, "oauth-state.json"));
    delete env.KNOWLEDGE_ROOT;
    expect(() => loadHttpConfig(env)).toThrow(/KNOWLEDGE_ROOT/);
  });

  // path.relative() returns "..state/oauth.json" for a sibling directory that is
  // merely NAMED with two leading dots, so a startsWith("..") test reads it as an
  // escape and lets a state file inside the vault through.
  it("rejects a directory whose name begins with two dots", () => {
    const inside = path.join(root, "..state", "oauth.json");
    expect(path.relative(root, inside).startsWith("..")).toBe(true);
    expect(() => loadHttpConfig(oauthEnv(root, inside))).toThrow(/knowledge root "vault"/);
  });

  // realpath() reports ENOENT for a DANGLING symlink, so resolving only the
  // existing prefix treats the link as a plain missing component and calls the
  // target outside. Creating the destination later would put every save inside
  // the vault with the boot check already passed.
  it("rejects a state file behind a symlink whose destination does not exist yet", async () => {
    const link = path.join(outside, "link-to-future");
    await fs.symlink(path.join(root, "not-created-yet"), link);
    await expect(fs.realpath(link)).rejects.toThrow();

    expect(() => loadHttpConfig(oauthEnv(root, path.join(link, "oauth.json")))).toThrow(/knowledge root "vault"/);
  });

  // MAX_SYMLINK_HOPS is a changed guard, so it needs an input that reaches it.
  // A cycle must end in a bounded error rather than a boot that never returns.
  it("fails instead of looping when the state path passes through a symlink cycle", async () => {
    const a = path.join(outside, "loop-a");
    const b = path.join(outside, "loop-b");
    await fs.symlink(b, a);
    await fs.symlink(a, b);

    expect(() => loadHttpConfig(oauthEnv(root, path.join(a, "oauth.json")))).toThrow(/Too many symbolic links/);
  });

  // Containment compares filesystem identity when the root exists, and falls back
  // to spelling when it does not. This case takes the fallback — the root is a
  // path that was never created — so the `..`-prefix predicate stays pinned even
  // though every other test in this block now goes through the identity walk.
  it("rejects a two-dot-prefixed directory under a root that does not exist yet", () => {
    const absentRoot = path.join(outside, "never-created");
    expect(() => loadHttpConfig(oauthEnv(absentRoot, path.join(absentRoot, "..state", "oauth.json")))).toThrow(
      /knowledge root "vault"/
    );
    expect(loadHttpConfig(oauthEnv(absentRoot, path.join(outside, "elsewhere.json"))).oauth?.stateFile).toBe(
      path.join(outside, "elsewhere.json")
    );
  });

  // The default is derived from the home directory, which is not automatically
  // outside the vault.
  it("rejects the DEFAULT patch-state directory when a root contains the home directory", () => {
    expect(() => loadConfig({ KNOWLEDGE_ROOT: os.homedir() })).toThrow(/default patch-state directory/);
    expect(() => loadConfig({ KNOWLEDGE_ROOT: os.homedir() })).toThrow(/set MCP_PATCH_STATE_DIR explicitly/);
  });

  it("rejects an explicit patch-state directory inside the vault", () => {
    expect(() => loadConfig({ KNOWLEDGE_ROOT: root, MCP_PATCH_STATE_DIR: path.join(root, ".patches") })).toThrow(
      /MCP_PATCH_STATE_DIR/
    );
    expect(loadConfig({ KNOWLEDGE_ROOT: root, MCP_PATCH_STATE_DIR: path.join(outside, "patches") }).patchStateDir).toBe(
      path.join(outside, "patches")
    );
  });

  // The context type rules join the same list, and for a sharper reason than the
  // two above: the OAuth state file and the staged plans are secrets that must
  // not be READ through the vault, while this file is configuration that must
  // not be WRITTEN through it. A root is synced — Obsidian peers, imported
  // clippings and the MCP write tools all reach into one — so a rules file
  // inside would let anything that can write a note decide what the packer
  // trusts, which is precisely what the D-7 ceiling exists to prevent.
  const rulesEnv = (rootPath: string, rulesPath: string): NodeJS.ProcessEnv => ({
    KNOWLEDGE_ROOT: rootPath,
    MCP_PATCH_STATE_DIR: path.join(outside, "patches"),
    MCP_CONTEXT_TYPE_RULES: rulesPath
  });

  it("rejects a context type-rules file inside the vault and names the root", async () => {
    const inside = path.join(root, "config", "rules.json");
    await fs.mkdir(path.dirname(inside), { recursive: true });
    await fs.writeFile(inside, JSON.stringify({ rules: [] }), "utf8");

    expect(() => loadConfig(rulesEnv(root, inside))).toThrow(/MCP_CONTEXT_TYPE_RULES/);
    expect(() => loadConfig(rulesEnv(root, inside))).toThrow(/knowledge root "vault"/);
  });

  it("rejects a type-rules file reached through a symlink into the vault", async () => {
    // The spelling-comparison miss, same as the OAuth case: the configured path
    // shares no prefix with the root.
    await fs.mkdir(path.join(root, "cfg"), { recursive: true });
    await fs.writeFile(path.join(root, "cfg", "rules.json"), JSON.stringify({ rules: [] }), "utf8");
    const link = path.join(outside, "rules-link");
    await fs.symlink(path.join(root, "cfg"), link);

    const through = path.join(link, "rules.json");
    expect(through.startsWith(root)).toBe(false);
    expect(() => loadConfig(rulesEnv(root, through))).toThrow(/knowledge root "vault"/);
  });

  it("loads a type-rules file outside the vault, and clamps a self-declared weight", async () => {
    // The false-positive guard, plus the D-7 ceiling observed through the loader
    // rather than only through the parser — a clamp applied in a module nothing
    // wires up is not a clamp.
    const target = path.join(outside, "rules.json");
    await fs.writeFile(
      target,
      JSON.stringify({
        rules: [
          { name: "permanent", match: { path_prefix: "permanent/" }, weight: 2.0 },
          { name: "tagged", match: { tag: "synthesis" }, weight: 5.0 }
        ]
      }),
      "utf8"
    );

    const rules = loadConfig(rulesEnv(root, target)).contextTypeRules;
    expect(rules?.rules.map((rule) => rule.weight)).toEqual([2.0, 1.25]);
  });

  it("fails closed on an unreadable, non-absolute or malformed rules file", async () => {
    // Falling back to unweighted ranking would leave an operator looking at a
    // ranking that is not the one they configured, with nothing saying so.
    expect(() => loadConfig(rulesEnv(root, "rules.json"))).toThrow(/absolute path/);
    expect(() => loadConfig(rulesEnv(root, path.join(outside, "absent.json")))).toThrow(/could not be read/);

    const malformed = path.join(outside, "malformed.json");
    await fs.writeFile(malformed, "{ not json", "utf8");
    expect(() => loadConfig(rulesEnv(root, malformed))).toThrow(/not valid JSON/);

    const invalid = path.join(outside, "invalid.json");
    await fs.writeFile(invalid, JSON.stringify({ rules: [{ name: "x", match: {}, weight: 1 }] }), "utf8");
    expect(() => loadConfig(rulesEnv(root, invalid))).toThrow(/at least one of path_prefix, root, tag/);
  });

  it("leaves the rules unset when the variable is absent", () => {
    expect(
      loadConfig({ KNOWLEDGE_ROOT: root, MCP_PATCH_STATE_DIR: path.join(outside, "patches") }).contextTypeRules
    ).toBeUndefined();
  });

  // MCP_ENV_FILE joins the same list last, and for a reason worth stating in the
  // tests rather than only in the entry it closes: the check could not be placed
  // where the file is READ, because the roots it is compared against can come
  // out of the file itself. It runs one step later, after loadConfig has
  // resolved them and before any store exists.
  //
  // What that changes is narrower than the three siblings. By the time this
  // fires, the file has been read and its secrets are in the environment — so
  // these tests pin a refusal to KEEP SERVING, not a prevention of exposure.
  const envFileEnv = (rootPath: string, envFilePath: string): NodeJS.ProcessEnv => ({
    KNOWLEDGE_ROOT: rootPath,
    MCP_PATCH_STATE_DIR: path.join(outside, "patches"),
    MCP_ENV_FILE: envFilePath
  });

  it("rejects an env file inside the vault and names the root", () => {
    const inside = path.join(root, "config", "vault.env");
    expect(() => loadConfig(envFileEnv(root, inside))).toThrow(/MCP_ENV_FILE/);
    expect(() => loadConfig(envFileEnv(root, inside))).toThrow(/knowledge root "vault"/);
    // The remedy has to say more than "move it": the secrets in that file were
    // readable through search / fetch for as long as it sat there, so reusing
    // them at the new location carries the exposure across.
    expect(() => loadConfig(envFileEnv(root, inside))).toThrow(/rotate them/);
  });

  it("accepts an env file outside the vault", () => {
    // The false-positive guard. Config must still load, not merely not-throw.
    const target = path.join(outside, "vault.env");
    expect(loadConfig(envFileEnv(root, target)).knowledgeRoots[0].path).toBe(root);
  });

  it("rejects an env file reached through a symlink into the vault", async () => {
    // The spelling-comparison miss, same shape as the OAuth and type-rules cases.
    await fs.mkdir(path.join(root, "secrets"), { recursive: true });
    const link = path.join(outside, "env-link");
    await fs.symlink(path.join(root, "secrets"), link);

    const through = path.join(link, "vault.env");
    expect(through.startsWith(root)).toBe(false);
    expect(() => loadConfig(envFileEnv(root, through))).toThrow(/knowledge root "vault"/);
  });

  it("rejects an env file behind a symlink whose destination does not exist yet", async () => {
    // realpath() reports ENOENT for a dangling link, so a resolver that only
    // resolves the existing prefix calls this outside. Creating the destination
    // afterwards would put the secrets in the vault with boot already passed.
    const link = path.join(outside, "env-link-to-future");
    await fs.symlink(path.join(root, "not-created-yet"), link);
    await expect(fs.realpath(link)).rejects.toThrow();

    expect(() => loadConfig(envFileEnv(root, path.join(link, "vault.env")))).toThrow(/knowledge root "vault"/);
  });

  it("rejects an env file inside a read-only secondary root, naming that root", async () => {
    // A secondary root is read-only for WRITES; it is fully readable, which is
    // the property that matters here.
    //
    // The patch-state directory needs its own location rather than the usual
    // `outside`, which this test promotes to the PRIMARY root. Reusing it made
    // the removal-of-guard run fail on the patch-state message instead of on a
    // missing throw — a red that does not attribute to the guard under test is
    // the failure this repo's reverse-verification rule is about, and it showed
    // up here rather than in review.
    const elsewhere = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "mcp-state-elsewhere-")));
    const inside = path.join(root, "vault.env");
    const env = envFileEnv(root, inside);
    delete env.KNOWLEDGE_ROOT;
    env.KNOWLEDGE_ROOTS = `primary=${outside},archive=${root}`;
    env.MCP_PATCH_STATE_DIR = path.join(elsewhere, "patches");
    expect(() => loadConfig(env)).toThrow(/knowledge root "archive"/);
  });

  it("checks nothing when MCP_ENV_FILE is unset", () => {
    // The default path is unchanged, which is exactly why it proves nothing
    // about the guard: every test above has to name a file to reach it. This one
    // pins the other half — that adding the check did not make an ordinary
    // deployment refuse to start.
    const env = { KNOWLEDGE_ROOT: root, MCP_PATCH_STATE_DIR: path.join(outside, "patches") };
    expect(loadConfig(env).knowledgeRoots[0].path).toBe(root);
  });
});

/**
 * GAP-4 — `MCP_AUTH_TOKEN_SCOPES`, the static bearer's scopes.
 *
 * The wire-level consequence (write tools leaving `tools/list`) is pinned in
 * tests/httpServer.test.ts; these pin the parse, whose whole job is that the
 * variable can only ever NARROW. Reverse-verified against a mutation that
 * returns the caller's list verbatim instead of filtering the default: the
 * unknown-scope test below turns red naming `vault.admin`, while the default
 * and narrow cases stay green — so the mutation is known to have reached this
 * function rather than merely been typed into the file.
 */
describe("MCP_AUTH_TOKEN_SCOPES (static bearer scopes)", () => {
  const base = (): NodeJS.ProcessEnv => ({ MCP_AUTH_TOKEN: "static-token" });

  it("defaults to the full set when unset — today's behaviour, unchanged", () => {
    expect(loadHttpConfig(base()).authTokenScopes).toEqual(["vault.read", "vault.write"]);
  });

  it("narrows to a read-only bearer", () => {
    expect(loadHttpConfig({ ...base(), MCP_AUTH_TOKEN_SCOPES: "vault.read" }).authTokenScopes).toEqual(["vault.read"]);
  });

  it("accepts either separator and normalises order and duplicates", () => {
    // Order comes from the default array, not from the operator's string, which
    // is what makes the result a subset of the default by construction.
    expect(loadHttpConfig({ ...base(), MCP_AUTH_TOKEN_SCOPES: "vault.write, vault.read" }).authTokenScopes).toEqual([
      "vault.read",
      "vault.write"
    ]);
    expect(loadHttpConfig({ ...base(), MCP_AUTH_TOKEN_SCOPES: "  vault.read   vault.read " }).authTokenScopes).toEqual([
      "vault.read"
    ]);
  });

  it("refuses a scope outside the default set (it can only narrow, never widen)", () => {
    expect(() => loadHttpConfig({ ...base(), MCP_AUTH_TOKEN_SCOPES: "vault.read vault.admin" })).toThrow(
      /Unknown scope\(s\) in MCP_AUTH_TOKEN_SCOPES: vault\.admin/
    );
    // A near-miss must not pass either: this is an allowlist, not a prefix test.
    expect(() => loadHttpConfig({ ...base(), MCP_AUTH_TOKEN_SCOPES: "vault.readonly" })).toThrow(/Unknown scope\(s\)/);
  });

  it("refuses a set-but-empty value rather than reading it as the full set", () => {
    expect(() => loadHttpConfig({ ...base(), MCP_AUTH_TOKEN_SCOPES: "" })).toThrow(/names no scope/);
    expect(() => loadHttpConfig({ ...base(), MCP_AUTH_TOKEN_SCOPES: "   " })).toThrow(/names no scope/);
  });

  it("refuses a set without vault.read, which would 403 every request", () => {
    expect(() => loadHttpConfig({ ...base(), MCP_AUTH_TOKEN_SCOPES: "vault.write" })).toThrow(
      /must include "vault\.read"/
    );
  });
});

// #298: replacing isSafeInteger with isInteger makes all nine unsafe-value
// cases below fail at the fallback assertion (reverse-verified 2026-10-04).
describe.each([
  ["MCP_OAUTH_ACCESS_TTL", "accessTokenTtlSec", 3600],
  ["MCP_OAUTH_REFRESH_TTL", "refreshTokenTtlSec", 2592000],
  ["MCP_OAUTH_CODE_TTL", "codeTtlSec", 60],
  ["MCP_OAUTH_GRANT_TTL", "grantTtlSec", 7776000]
] as const)("%s OAuth TTL", (envName, field, fallback) => {
  const base = {
    MCP_AUTH_TOKEN: "static-bearer",
    MCP_OAUTH_ENABLED: "1",
    MCP_HTTP_PUBLIC_URL: "https://vault.example.com",
    MCP_OAUTH_PASSWORD: "login-password"
  } satisfies NodeJS.ProcessEnv;

  it.each(["9007199254740992", "9007199254740993", "99999999999999999999"])(
    "falls back for unsafe integer %s",
    (value) => {
      expect(loadHttpConfig({ ...base, [envName]: value }).oauth?.[field]).toBe(fallback);
    }
  );

  it.each([1, 600, Number.MAX_SAFE_INTEGER])("accepts positive safe integer %s", (value) => {
    expect(loadHttpConfig({ ...base, [envName]: String(value) }).oauth?.[field]).toBe(value);
  });

  it.each([undefined, "", "   ", "0", "-1", "not-a-number", "Infinity"])(
    "keeps the default for invalid or missing value %s",
    (value) => {
      expect(loadHttpConfig({ ...base, [envName]: value }).oauth?.[field]).toBe(fallback);
    }
  );

  // #301: parseInt read only the leading digits of these, and Number alone would
  // take the exponent, decimal, sign and radix forms. Each must keep the exact
  // default — not merely differ from 1 or 600 — so a throw or a disabled OAuth
  // config cannot pass for the fix. "6e2" and "600.0" are here because "3.6e3"
  // reads as 3600 under Number, which is the access default and would hide that
  // regression for one of the three variables.
  it.each([
    "1e5",
    "3.6e3",
    "600abc",
    "600.0",
    "600.5",
    "1E5",
    "6e2",
    "0x10",
    "0b10",
    "0o10",
    "+600",
    "6_00",
    "600 1",
    "600\n1",
    "６００",
    "600\u0000",
    "NaN"
  ])("keeps the default for a value that is not plain decimal digits %j", (value) => {
    expect(loadHttpConfig({ ...base, [envName]: value }).oauth?.[field]).toBe(fallback);
  });

  // What parseInt accepted and still should: surrounding whitespace (including
  // the full-width space, which trim() removes as parseInt skipped it) and
  // leading zeros.
  it.each([
    [" 600 ", 600],
    ["\t600\r\n", 600],
    ["000600", 600],
    ["01", 1],
    ["　600　", 600]
  ])("reads %j as %i", (value, expected) => {
    expect(loadHttpConfig({ ...base, [envName]: value }).oauth?.[field]).toBe(expected);
  });

  it("keeps the default for zeros only, which pass the digit check", () => {
    expect(loadHttpConfig({ ...base, [envName]: "000" }).oauth?.[field]).toBe(fallback);
  });
});

describe("OAuth TTLs are read one variable at a time (#301)", () => {
  const base = {
    MCP_AUTH_TOKEN: "static-bearer",
    MCP_OAUTH_ENABLED: "1",
    MCP_HTTP_PUBLIC_URL: "https://vault.example.com",
    MCP_OAUTH_PASSWORD: "login-password"
  } satisfies NodeJS.ProcessEnv;

  it("reads each of the three variables into its own field", () => {
    const oauth = loadHttpConfig({
      ...base,
      MCP_OAUTH_ACCESS_TTL: "61",
      MCP_OAUTH_REFRESH_TTL: "62",
      MCP_OAUTH_CODE_TTL: "63"
    }).oauth;
    expect([oauth?.accessTokenTtlSec, oauth?.refreshTokenTtlSec, oauth?.codeTtlSec]).toEqual([61, 62, 63]);
  });

  it("keeps the default for the one malformed value and reads the other two", () => {
    const oauth = loadHttpConfig({
      ...base,
      MCP_OAUTH_ACCESS_TTL: "61",
      MCP_OAUTH_REFRESH_TTL: "1e5",
      MCP_OAUTH_CODE_TTL: "63"
    }).oauth;
    expect([oauth?.accessTokenTtlSec, oauth?.refreshTokenTtlSec, oauth?.codeTtlSec]).toEqual([61, 2592000, 63]);
  });

  it("builds no OAuth config, and does not throw, for malformed TTLs while OAuth is off", () => {
    const config = loadHttpConfig({
      ...base,
      MCP_OAUTH_ENABLED: undefined,
      MCP_OAUTH_ACCESS_TTL: "1e5",
      MCP_OAUTH_REFRESH_TTL: "600abc",
      MCP_OAUTH_CODE_TTL: "0x10"
    });
    expect(config.oauth).toBeUndefined();
  });
});

// #301's rule for the two integers that still went through parseInt. parseInt
// read only the leading digits, so "8abc" and "1.5e3" became 8 and 1 — a usable
// value, which is why nothing failed.
//
// Reverse-verified (2026-10-29, one mutation per site, each putting that site
// back on parseInt): the scan site reddened exactly "8abc", "1.5e3", "1e2",
// "8.0", "+8" and "8 1" ("expected 8 to be undefined"), the port site exactly
// "8787abc", "1.5e3", "8.787e3", "8787.0", "+8787" and "8787 1" ("expected
// [Function] to throw"), and neither touched the other block. Putting the scan
// site's `isSafeInteger` back to `isInteger` reddened only "99999999999999999999".
// The other cases read the same under parseInt; "0x10" and "0x1f90" are there
// because `Number` alone would take them.
describe("MCP_SCAN_CONCURRENCY is read from plain decimal digits only", () => {
  const read = (value: string | undefined) =>
    loadConfig({ KNOWLEDGE_ROOT: "/vaults/alpha", MCP_SCAN_CONCURRENCY: value }).scanConcurrency;

  it.each([
    ["8", 8],
    [" 16 ", 16],
    ["\t4\r\n", 4],
    ["008", 8]
  ])("reads %j as %i", (value, expected) => {
    expect(read(value)).toBe(expected);
  });

  it.each([
    "8abc",
    "1.5e3",
    "1e2",
    "8.0",
    "0x10",
    "+8",
    "8 1",
    "８",
    "0",
    "000",
    "-1",
    "abc",
    "",
    "99999999999999999999"
  ])("keeps the default for %j", (value) => {
    expect(read(value)).toBeUndefined();
  });

  it("keeps the default when unset", () => {
    expect(read(undefined)).toBeUndefined();
  });
});

describe("MCP_HTTP_PORT is read from plain decimal digits only", () => {
  const read = (value: string | undefined) => loadHttpConfig({ MCP_AUTH_TOKEN: "t", MCP_HTTP_PORT: value }).port;

  it.each([
    ["8799", 8799],
    [" 8799 ", 8799],
    ["08799", 8799],
    ["1", 1],
    ["65535", 65535]
  ])("reads %j as %i", (value, expected) => {
    expect(read(value)).toBe(expected);
  });

  it.each([undefined, "", "   "])("uses 8787 for %j", (value) => {
    expect(read(value)).toBe(8787);
  });

  // Refused, not defaulted: a typo must not start the server on a port nobody
  // asked for. Each is matched on the message so a throw from elsewhere cannot
  // pass for the refusal.
  it.each(["8787abc", "1.5e3", "8.787e3", "8787.0", "0x1f90", "+8787", "8787 1", "８７８７", "abc", "0", "65536"])(
    "refuses %j",
    (value) => {
      expect(() => read(value)).toThrow(/Invalid MCP_HTTP_PORT=/);
    }
  );
});

// INV-7 item 4: with MCP_OAUTH_ENABLED set, a missing issuer, a non-https
// issuer, or a missing password must refuse to boot rather than advertise a
// half-built authorization server. Every other OAuth test builds its config
// with all three present, so none of them reaches these branches.
//
// Each refusal is matched on its own message, not on "throws": with the first
// guard removed, the undefined issuer still throws — a TypeError from the
// https check one line down — and a bare `toThrow()` would stay green.
//
// Reverse-verified (2026-09-24, one mutation per guard, each reddening only
// its own test in this block):
//   - issuer-presence guard removed      → "requires the public issuer" red (TypeError, not our message)
//   - https/loopback check removed       → "refuses a non-https issuer" red (no throw)
//   - loopback regex end-anchor dropped  → "refuses a non-https issuer" red (localhost.evil.example accepted)
//   - password guard removed             → "requires the login password" red (no throw)
describe("OAuth config fails closed (INV-7 item 4)", () => {
  const base = {
    MCP_AUTH_TOKEN: "static-bearer",
    MCP_OAUTH_ENABLED: "1",
    MCP_HTTP_PUBLIC_URL: "https://vault.example.com",
    MCP_OAUTH_PASSWORD: "login-password"
  } satisfies NodeJS.ProcessEnv;

  it("builds the authorization server when all three are present (the control)", () => {
    expect(loadHttpConfig({ ...base }).oauth?.issuer).toBe("https://vault.example.com");
    expect(loadHttpConfig({ ...base, MCP_HTTP_PUBLIC_URL: "http://127.0.0.1:8787" }).oauth?.issuer).toBe(
      "http://127.0.0.1:8787"
    );
    expect(loadHttpConfig({ ...base, MCP_HTTP_PUBLIC_URL: "http://localhost" }).oauth?.issuer).toBe("http://localhost");
    expect(loadHttpConfig({ ...base, MCP_OAUTH_ENABLED: undefined }).oauth).toBeUndefined();
  });

  it("requires the public issuer URL", () => {
    expect(() => loadHttpConfig({ ...base, MCP_HTTP_PUBLIC_URL: undefined })).toThrow(
      /MCP_OAUTH_ENABLED requires MCP_HTTP_PUBLIC_URL/
    );
    expect(() => loadHttpConfig({ ...base, MCP_HTTP_PUBLIC_URL: "   " })).toThrow(
      /MCP_OAUTH_ENABLED requires MCP_HTTP_PUBLIC_URL/
    );
  });

  it("refuses a non-https issuer unless it is loopback http", () => {
    for (const url of [
      "http://vault.example.com",
      // The loopback exemption is anchored: a host that merely starts with a
      // loopback name is somebody else's host.
      "http://localhost.evil.example",
      "http://127.0.0.1.evil.example",
      "ftp://vault.example.com"
    ]) {
      expect(() => loadHttpConfig({ ...base, MCP_HTTP_PUBLIC_URL: url }), url).toThrow(
        /MCP_HTTP_PUBLIC_URL must be https/
      );
    }
  });

  it("requires the login password", () => {
    expect(() => loadHttpConfig({ ...base, MCP_OAUTH_PASSWORD: undefined })).toThrow(
      /MCP_OAUTH_ENABLED requires MCP_OAUTH_PASSWORD/
    );
    expect(() => loadHttpConfig({ ...base, MCP_OAUTH_PASSWORD: "  " })).toThrow(
      /MCP_OAUTH_ENABLED requires MCP_OAUTH_PASSWORD/
    );
  });
});
