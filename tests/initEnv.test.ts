import { spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";
import dotenv from "dotenv";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadConfig, loadEnvFile, loadHttpConfig } from "../src/config.js";
import {
  assertEnvSafeValue,
  assertRoundTrip,
  assertTrustedDirectory,
  canonicalTarget,
  checkLoginPassword,
  checkPublicUrl,
  checkStateFile,
  defaultStateFile,
  main,
  renderEnvFile,
  shellQuote,
  systemdQuote,
  writeEnvFileExclusive,
  type InitIO
} from "../src/initEnv.js";

// `pnpm run init:env` (ROADMAP Onboarding: a guided init that writes the file
// MCP_ENV_FILE names). Each describe block is one guard from the design (G1-G14
// for the first part; the OAuth questions add G6, G6b, G7, G13a and G15-G17 at
// the end). Cases that depend on the real process — the umask, the real
// stdout / stderr, real signals, the working directory — spawn the entrypoint;
// the rest drive `main` in-process with injected streams.

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const entry = path.join(repoRoot, "src", "initEnv.ts");
const tsxLoader = pathToFileURL(path.join(repoRoot, "node_modules", "tsx", "dist", "esm", "index.mjs")).href;
const APP = "claude-openai-mcp-connector";
const FILE = "server.env";
const CTRL_C = String.fromCharCode(3);

let root: string;
let home: string;
let vault: string;

beforeEach(() => {
  // realpath: macOS hands out /var/... for a directory that lives at /private/var/...
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "mcp-init-")));
  home = path.join(root, "home");
  vault = path.join(root, "vault");
  fs.mkdirSync(home, { mode: 0o700 });
  fs.mkdirSync(vault, { mode: 0o700 });
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(root, { recursive: true, force: true });
});

function defaultTarget(): string {
  return path.join(home, ".config", APP, FILE);
}

function modeOf(target: string): number {
  return fs.statSync(target).mode & 0o777;
}

/** Every entry under `dir`, so a test can say "nothing else was created". */
function listTree(dir: string): string[] {
  return fs.readdirSync(dir, { recursive: true, withFileTypes: false }).map(String).sort();
}

function inProcess(
  lines: string[] | null,
  options: { env?: Record<string, string | undefined>; signals?: EventEmitter; isTTY?: boolean } = {}
) {
  const input = new PassThrough();
  const output = new PassThrough();
  const error = new PassThrough();
  const out: string[] = [];
  const err: string[] = [];
  output.on("data", (chunk) => out.push(String(chunk)));
  error.on("data", (chunk) => err.push(String(chunk)));
  if (lines) {
    input.end(lines.map((line) => `${line}\n`).join(""));
  }
  const io: InitIO = {
    input,
    output,
    error,
    isTTY: options.isTTY ?? false,
    env: options.env ?? { HOME: home },
    signals: options.signals
  };
  return { io, input, stdout: () => out.join(""), stderr: () => err.join("") };
}

async function runInProcess(
  args: string[],
  lines: string[] | null,
  options: { env?: Record<string, string | undefined> } = {}
) {
  const harness = inProcess(lines, options);
  const code = await main(args, harness.io);
  return { code, stdout: harness.stdout(), stderr: harness.stderr() };
}

interface ChildResult {
  code: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
}

function runChild(
  args: string[],
  answers: string | null,
  options: {
    env?: Record<string, string | undefined>;
    umask?: string;
    cwd?: string;
    onStdout?: (stdout: string, kill: (signal: NodeJS.Signals) => void) => void;
  } = {}
): Promise<ChildResult> {
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: home, TMPDIR: process.env.TMPDIR, ...options.env };
  for (const [key, value] of Object.entries(env)) {
    if (value === undefined) delete env[key];
  }
  // spawn has no umask option. Rather than a shell, a data: URL preload sets it
  // inside the child before the entrypoint loads (no command string is built).
  // That it takes effect is shown by the mutations that drop the chmod calls:
  // only the 0277 case turns red, which it could not if the umask were not set.
  const umaskPreload = options.umask ? ["--import", `data:text/javascript,process.umask(0o${options.umask})`] : [];
  const nodeArgs = ["--import", tsxLoader, ...umaskPreload, entry, ...args];
  const child = spawn(process.execPath, nodeArgs, { cwd: options.cwd ?? root, env, stdio: ["pipe", "pipe", "pipe"] });
  return new Promise((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    const watchdog = setTimeout(() => child.kill("SIGKILL"), 20_000);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
      options.onStdout?.(stdout, (signal) => child.kill(signal));
    });
    child.stderr.on("data", (chunk: string) => (stderr += chunk));
    child.on("error", reject);
    child.on("close", (code, signal) => {
      clearTimeout(watchdog);
      resolve({ code, signal, stdout, stderr });
    });
    if (answers !== null) {
      child.stdin.end(answers);
    }
  });
}

function readBack(target: string) {
  const env: NodeJS.ProcessEnv = { MCP_ENV_FILE: target };
  loadEnvFile(env);
  return { env, config: loadConfig(env) };
}

describe("init:env — the file it writes (G10)", () => {
  it("writes a stdio file at the default location that the server reads back", async () => {
    const result = await runInProcess([], [vault, "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    const target = defaultTarget();
    expect(dotenv.parse(fs.readFileSync(target, "utf8"))).toEqual({ KNOWLEDGE_ROOT: vault });
    expect(readBack(target).config.knowledgeRoots).toEqual([{ name: "vault", path: vault }]);
    expect(modeOf(target)).toBe(0o600);
    expect(modeOf(path.dirname(target))).toBe(0o700);
    expect(modeOf(path.join(home, ".config"))).toBe(0o700);
    expect(listTree(path.dirname(target))).toEqual([FILE]);
  });

  it("http: writes a generated bearer token that loadHttpConfig accepts, and never prints it", async () => {
    const result = await runInProcess([], [vault, "http", "", "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    const target = defaultTarget();
    const parsed = dotenv.parse(fs.readFileSync(target, "utf8"));
    expect(Object.keys(parsed).sort()).toEqual(["KNOWLEDGE_ROOT", "MCP_AUTH_TOKEN", "MCP_HTTP_PORT", "MCP_TRANSPORT"]);
    expect(parsed.MCP_AUTH_TOKEN).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const { env } = readBack(target);
    const http = loadHttpConfig(env);
    expect(http.authToken).toBe(parsed.MCP_AUTH_TOKEN);
    expect(http.port).toBe(8787);
    expect(http.allowWrite).toBe(false);
    expect(result.stdout).toContain("MCP_AUTH_TOKEN=(generated; not shown)");
    expect(result.stdout + result.stderr).not.toContain(parsed.MCP_AUTH_TOKEN);
  });

  it("a stdio file passes check:stdio (the live tool surface matches what the file declares)", async () => {
    const result = await runInProcess([], [vault, "stdio", "y"]);
    expect(result.code, result.stderr).toBe(0);
    const check = await new Promise<{ code: number | null; output: string }>((resolve, reject) => {
      const child = spawn(
        process.execPath,
        [
          path.join(repoRoot, "scripts", "check-stdio.mjs"),
          "--env",
          defaultTarget(),
          "--entry",
          path.join(repoRoot, "src", "index.ts")
        ],
        {
          cwd: repoRoot,
          env: { PATH: process.env.PATH, HOME: home, TMPDIR: process.env.TMPDIR },
          stdio: ["ignore", "pipe", "pipe"]
        }
      );
      let output = "";
      const watchdog = setTimeout(() => child.kill("SIGKILL"), 30_000);
      child.stdout.on("data", (chunk) => (output += String(chunk)));
      child.stderr.on("data", (chunk) => (output += String(chunk)));
      child.on("error", reject);
      child.on("close", (code) => {
        clearTimeout(watchdog);
        resolve({ code, output });
      });
    });
    expect(check.code, check.output).toBe(0);
    // The verdict itself, so an exit status from an earlier failure cannot pass for it.
    expect(check.output).toContain("live surface matches declared flags");
    expect(check.output).toContain("declared: documents=on legacy_create=off skills=off audit=off");
  }, 40_000);
});

describe("init:env — never overwrites (G1)", () => {
  const shapes = ["a file", "a symlink", "a dangling symlink"] as const;

  function plant(target: string, shape: (typeof shapes)[number]): Buffer | string {
    fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
    if (shape === "a file") {
      fs.writeFileSync(target, "KNOWLEDGE_ROOT=/somewhere/else\n", { mode: 0o600 });
      return fs.readFileSync(target);
    }
    const destination = path.join(root, shape === "a symlink" ? "elsewhere.txt" : "not-there-yet.txt");
    if (shape === "a symlink") fs.writeFileSync(destination, "untouched\n");
    fs.symlinkSync(destination, target);
    return fs.readlinkSync(target);
  }

  it.each(shapes)("the command stops before asking when %s is at the target", async (shape) => {
    const target = path.join(root, "out", FILE);
    const before = plant(target, shape);
    const result = await runInProcess(["--out", target], [vault, "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("already exists");
    expect(result.stdout).not.toContain("Vault location");
    expect(shape === "a file" ? fs.readFileSync(target) : fs.readlinkSync(target)).toEqual(before);
    expect(listTree(path.dirname(target))).toEqual([FILE]);
  });

  it.each(shapes)("the link step refuses %s that appears after the early check", (shape) => {
    const target = path.join(root, "out", FILE);
    const before = plant(target, shape);
    expect(() => writeEnvFileExclusive(target, renderEnvFile([["KNOWLEDGE_ROOT", vault]]))).toThrow(/already exists/);
    expect(shape === "a file" ? fs.readFileSync(target) : fs.readlinkSync(target)).toEqual(before);
    if (shape === "a symlink") {
      expect(fs.readFileSync(path.join(root, "elsewhere.txt"), "utf8")).toBe("untouched\n");
    }
    if (shape === "a dangling symlink") {
      expect(fs.existsSync(path.join(root, "not-there-yet.txt"))).toBe(false);
    }
    expect(listTree(path.dirname(target))).toEqual([FILE]);
  });
});

describe("init:env — permissions (G2)", () => {
  // The open and mkdir modes can only be narrowed by the umask, so only a umask
  // narrower than 0600 / 0700 (0277) shows whether the exact chmod through the
  // descriptor happens; 000 and 022 show that nothing wider gets through.
  it.each(["000", "022", "0277"])(
    "umask %s: the file is 0600 and the directories it creates are 0700",
    async (umask) => {
      const result = await runChild([], `${vault}\nstdio\ny\n`, { umask });
      expect(result.code, result.stderr).toBe(0);
      const target = defaultTarget();
      expect(modeOf(target)).toBe(0o600);
      expect(modeOf(path.dirname(target))).toBe(0o700);
      expect(modeOf(path.join(home, ".config"))).toBe(0o700);
    },
    30_000
  );
});

describe("init:env — paths (G3, G4)", () => {
  it("refuses a relative --out and creates nothing in the working directory", async () => {
    const cwd = path.join(root, "cwd");
    fs.mkdirSync(cwd, { mode: 0o700 });
    const result = await runChild(["--out", path.join("relative", FILE)], `${vault}\nstdio\ny\n`, { cwd });
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("--out must be an absolute path");
    expect(listTree(cwd)).toEqual([]);
  }, 30_000);

  it("refuses a target inside the vault, and writes nothing there", async () => {
    const before = listTree(vault);
    const result = await runInProcess(["--out", path.join(vault, "config", FILE)], [vault, "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain('resolves inside the knowledge root "vault"');
    expect(listTree(vault)).toEqual(before);
  });

  it("refuses a target under a symlink that points into the vault", async () => {
    fs.symlinkSync(vault, path.join(root, "looks-outside"));
    const result = await runInProcess(["--out", path.join(root, "looks-outside", "sub", FILE)], [vault, "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain('resolves inside the knowledge root "vault"');
    expect(listTree(vault)).toEqual([]);
  });

  it("refuses a case variant of the vault on a case-insensitive filesystem (macOS)", async (context) => {
    const upper = path.join(root, "CaseVault");
    fs.mkdirSync(upper, { mode: 0o700 });
    if (!fs.existsSync(path.join(root, "casevault"))) {
      // Linux CI: the variant is another directory, so the case is not reachable here. Skipped, not passed.
      context.skip();
    }
    const result = await runInProcess(["--out", path.join(root, "casevault", FILE)], [upper, "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("resolves inside the knowledge root");
    expect(listTree(upper)).toEqual([]);
  });
});

describe("init:env — secrets (G5, F5)", () => {
  it("never prints the token, does not take one from its environment, and keeps the readback error free of it", async () => {
    const fromEnvironment = "token-from-the-environment-0123456789abcdef";
    const result = await runChild([], `${vault}\nhttp\n\n\ny\n`, { env: { MCP_AUTH_TOKEN: fromEnvironment } });
    expect(result.code, result.stderr).toBe(0);
    const token = dotenv.parse(fs.readFileSync(defaultTarget(), "utf8")).MCP_AUTH_TOKEN;
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(token).not.toBe(fromEnvironment);
    expect(result.stdout + result.stderr).not.toContain(token);

    // The failure path: HOME inside the vault puts the default plan directory
    // inside it, so the server (and so the read-back) refuses the file.
    const insideHome = path.join(vault, "home");
    fs.mkdirSync(insideHome, { mode: 0o700 });
    const out = path.join(root, "second", FILE);
    const failed = await runChild(["--out", out], `${vault}\nhttp\n\n\ny\n`, { env: { HOME: insideHome } });
    expect(failed.code).toBe(1);
    expect(failed.stderr).toContain("the server would not start with this file");
    expect(failed.stderr).toContain("MCP_PATCH_STATE_DIR");
    const secondToken = dotenv.parse(fs.readFileSync(out, "utf8")).MCP_AUTH_TOKEN;
    expect(failed.stdout + failed.stderr).not.toContain(secondToken);
  }, 40_000);

  it("takes no secret as an argument: unknown options stop, and a positional argument is not echoed", async () => {
    const unknown = await runInProcess(["--token", "abc"], [vault, "", "y"]);
    expect(unknown.code).toBe(2);
    expect(unknown.stderr).toContain('unknown option "--token"');
    const positional = await runInProcess(["s3cr3t-looking-value"], [vault, "", "y"]);
    expect(positional.code).toBe(2);
    expect(positional.stderr).not.toContain("s3cr3t-looking-value");
    expect(fs.existsSync(defaultTarget())).toBe(false);
  });
});

describe("init:env — values that read back as written (G8)", () => {
  it.each([
    ["a double quote", 'a"b'],
    ["a backslash", "a\\b"],
    ["a line break", "a\nb"],
    ["a NUL", `a${String.fromCharCode(0)}b`],
    ["a DEL", `a${String.fromCharCode(0x7f)}b`],
    ["leading whitespace", " /vault"],
    ["trailing whitespace", "/vault "],
    ["nothing", ""]
  ])("assertEnvSafeValue refuses %s", (_name, value) => {
    expect(() => assertEnvSafeValue("KNOWLEDGE_ROOT", value)).toThrow(/KNOWLEDGE_ROOT/);
  });

  it("assertRoundTrip refuses bytes that do not parse back to exactly the values", () => {
    const values = [["KNOWLEDGE_ROOT", "/a/b"]] as const;
    expect(() => assertRoundTrip(renderEnvFile(values), values)).not.toThrow();
    expect(() => assertRoundTrip('KNOWLEDGE_ROOT="/a/c"\n', values)).toThrow(/would not read back/);
    expect(() => assertRoundTrip('KNOWLEDGE_ROOT="/a/b"\nEXTRA="1"\n', values)).toThrow(/would not read back/);
  });

  it("a vault path with spaces is written quoted and reads back unchanged", async () => {
    const spaced = path.join(root, "My Vault #1");
    fs.mkdirSync(spaced, { mode: 0o700 });
    const result = await runInProcess([], [spaced, "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    expect(dotenv.parse(fs.readFileSync(defaultTarget(), "utf8"))).toEqual({ KNOWLEDGE_ROOT: spaced });
  });

  it("a vault path with a double quote is refused by the character check, and nothing is written", async () => {
    const quoted = path.join(root, 'odd"name');
    fs.mkdirSync(quoted, { mode: 0o700 });
    const result = await runInProcess([], [quoted]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("cannot carry safely");
    expect(fs.existsSync(path.join(home, ".config"))).toBe(false);
  });
});

describe("init:env — failures leave nothing behind (G9, G11)", () => {
  it("a failed write removes the temporary file and publishes nothing", () => {
    const dir = path.join(root, "out");
    fs.mkdirSync(dir, { mode: 0o700 });
    const target = path.join(dir, FILE);
    const original = fs.writeFileSync;
    vi.spyOn(fs, "writeFileSync").mockImplementation(((file: fs.PathOrFileDescriptor, ...rest: unknown[]) => {
      if (typeof file === "number") throw Object.assign(new Error("disk full"), { code: "ENOSPC" });
      return (original as (...args: unknown[]) => void)(file, ...rest);
    }) as typeof fs.writeFileSync);
    expect(() => writeEnvFileExclusive(target, 'KNOWLEDGE_ROOT="/x"\n')).toThrow();
    expect(listTree(dir)).toEqual([]);
  });

  it("a link failure other than EEXIST stops, never falls back to rename or a plain write, and cleans up", async () => {
    const link = vi.spyOn(fs, "linkSync").mockImplementation(() => {
      throw Object.assign(new Error("operation not permitted"), { code: "EPERM" });
    });
    const rename = vi.spyOn(fs, "renameSync");
    const write = vi.spyOn(fs, "writeFileSync");
    const result = await runInProcess([], [vault, "", "y"]);
    expect(link).toHaveBeenCalledTimes(1);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("could not publish");
    expect(result.stderr).toContain("EPERM");
    expect(rename).not.toHaveBeenCalled();
    expect(write.mock.calls.every(([file]) => typeof file === "number")).toBe(true);
    // The directories it created for the file are removed again, and no temporary file is left.
    expect(fs.existsSync(path.join(home, ".config"))).toBe(false);
    expect(listTree(home)).toEqual([]);
  });

  it.each([
    ["the write", "write"],
    ["link()", "link"]
  ])("a failure at %s removes the directories it created and nothing else", async (_stage, at) => {
    const base = path.join(root, "base");
    fs.mkdirSync(base, { mode: 0o700 });
    fs.writeFileSync(path.join(base, "keep.txt"), "keep\n");
    if (at === "write") {
      const original = fs.writeFileSync;
      vi.spyOn(fs, "writeFileSync").mockImplementation(((file: fs.PathOrFileDescriptor, ...rest: unknown[]) => {
        if (typeof file === "number") throw Object.assign(new Error("disk full"), { code: "ENOSPC" });
        return (original as (...args: unknown[]) => void)(file, ...rest);
      }) as typeof fs.writeFileSync);
    } else {
      vi.spyOn(fs, "linkSync").mockImplementation(() => {
        throw Object.assign(new Error("operation not permitted"), { code: "EPERM" });
      });
    }
    const result = await runInProcess(["--out", path.join(base, "new1", "new2", FILE)], [vault, "", "y"]);
    expect(result.code).toBe(1);
    expect(listTree(base)).toEqual(["keep.txt"]);
    expect(fs.readFileSync(path.join(base, "keep.txt"), "utf8")).toBe("keep\n");
  });

  it("an entry that appears in a directory it created is left alone, and so is that directory", async () => {
    const base = path.join(root, "base");
    fs.mkdirSync(base, { mode: 0o700 });
    vi.spyOn(fs, "linkSync").mockImplementation(((_existing: fs.PathLike, newPath: fs.PathLike) => {
      fs.writeFileSync(path.join(path.dirname(String(newPath)), "peer.txt"), "peer\n");
      throw Object.assign(new Error("operation not permitted"), { code: "EPERM" });
    }) as typeof fs.linkSync);
    const result = await runInProcess(["--out", path.join(base, "new", FILE)], [vault, "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("could not publish");
    // Its own temporary file is gone; the directory stays because it is not empty.
    expect(listTree(base)).toEqual(["new", path.join("new", "peer.txt")]);
    expect(fs.readFileSync(path.join(base, "new", "peer.txt"), "utf8")).toBe("peer\n");
  });
});

describe("init:env — the directory that holds the file (G12)", () => {
  it("a symbolic link on the path is resolved once: the file goes to the real directory, which is what it names", async () => {
    const real = path.join(root, "real");
    fs.mkdirSync(real, { mode: 0o700 });
    fs.symlinkSync(real, path.join(root, "linked"));
    const result = await runInProcess(["--out", path.join(root, "linked", "new", FILE)], [vault, "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    expect(listTree(real)).toEqual(["new", path.join("new", FILE)]);
    expect(result.stdout).toContain("resolves to that path");
    expect(result.stdout).toContain(`"MCP_ENV_FILE": ${JSON.stringify(path.join(real, "new", FILE))}`);
  });

  it("an --out whose own directory is a symbolic link is written into the real directory it points at", async () => {
    // The shape the first version refused ("linked/server.env"); it is now
    // resolved once, and the file and the printed path are the real ones.
    const real = path.join(root, "real");
    fs.mkdirSync(real, { mode: 0o700 });
    fs.symlinkSync(real, path.join(root, "linked"));
    const result = await runInProcess(["--out", path.join(root, "linked", FILE)], [vault, "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    expect(listTree(real)).toEqual([FILE]);
    expect(result.stdout).toContain("resolves to that path");
    expect(result.stdout).toContain(`"MCP_ENV_FILE": ${JSON.stringify(path.join(real, FILE))}`);
  });

  it("the directory check itself refuses a symbolic link (reachable only through a race once the path is resolved)", () => {
    const real = path.join(root, "real");
    fs.mkdirSync(real, { mode: 0o700 });
    fs.symlinkSync(real, path.join(root, "linked"));
    expect(() => assertTrustedDirectory(path.join(root, "linked"), "The directory")).toThrow(
      /is a symbolic link or not a directory/
    );
    expect(() => assertTrustedDirectory(real, "The directory")).not.toThrow();
  });

  it.each([
    ["group-writable", 0o775],
    ["other-writable", 0o757]
  ])("refuses an existing %s directory and leaves its mode alone", async (_name, mode) => {
    const dir = path.join(root, "shared");
    fs.mkdirSync(dir);
    fs.chmodSync(dir, mode);
    const result = await runInProcess(["--out", path.join(dir, FILE)], [vault, "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("is writable by group or others");
    expect(modeOf(dir)).toBe(mode);
    expect(listTree(dir)).toEqual([]);
  });

  it.each([
    ["group-writable", 0o775],
    ["other-writable", 0o757]
  ])("refuses to create under a %s nearest existing directory", async (_name, mode) => {
    const dir = path.join(root, "shared");
    fs.mkdirSync(dir);
    fs.chmodSync(dir, mode);
    const result = await runInProcess(["--out", path.join(dir, "new", FILE)], [vault, "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("The nearest existing directory");
    expect(result.stderr).toContain("is writable by group or others");
    expect(modeOf(dir)).toBe(mode);
    expect(listTree(dir)).toEqual([]);
  });

  it("refuses a directory owned by another account", async () => {
    // Another uid cannot be created in a test, so the descriptor's stat reports one.
    const original = fs.fstatSync;
    vi.spyOn(fs, "fstatSync").mockImplementation(((fd: number) => {
      const stats = original(fd);
      return Object.assign(Object.create(Object.getPrototypeOf(stats)), stats, { uid: stats.uid + 1 });
    }) as typeof fs.fstatSync);
    const dir = path.join(root, "theirs");
    fs.mkdirSync(dir, { mode: 0o700 });
    const result = await runInProcess(["--out", path.join(dir, FILE)], [vault, "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("not to this account");
    expect(listTree(dir)).toEqual([]);
  });
});

describe("init:env — interruption (G13b)", () => {
  it.each([
    ["SIGINT", 130],
    ["SIGTERM", 143],
    ["SIGHUP", 129]
  ])("%s at a prompt ends the run with %i and writes nothing", async (signal, code) => {
    const signals = new EventEmitter();
    const harness = inProcess(null, { signals });
    const pending = main([], harness.io);
    await vi.waitFor(() => expect(harness.stdout()).toContain("Vault location"));
    signals.emit(signal);
    expect(await pending).toBe(code);
    expect(harness.stderr()).toContain(`interrupted (${signal})`);
    expect(listTree(home)).toEqual([]);
    expect(signals.listenerCount(signal)).toBe(0);
  });

  it("Ctrl-C typed at a terminal prompt (a byte, not a signal, in raw mode) ends the run", async () => {
    const harness = inProcess(null, { isTTY: true });
    const pending = main([], harness.io);
    await vi.waitFor(() => expect(harness.stdout()).toContain("Vault location"));
    harness.input.write(CTRL_C);
    expect(await pending).toBe(130);
    expect(listTree(home)).toEqual([]);
  });

  it("a real SIGTERM to the process is handled, not fatal", async () => {
    let sent = false;
    const result = await runChild([], null, {
      onStdout: (stdout, kill) => {
        if (!sent && stdout.includes("Vault location")) {
          sent = true;
          kill("SIGTERM");
        }
      }
    });
    expect(result.signal).toBeNull();
    expect(result.code).toBe(143);
    expect(result.stderr).toContain("interrupted (SIGTERM)");
    expect(listTree(home)).toEqual([]);
  }, 30_000);
});

describe("init:env — what it tells the operator (G14)", () => {
  it("stdio: the subdir reservation and the check:stdio line", async () => {
    const result = await runInProcess([], [vault, "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    expect(result.stdout).toContain(`"MCP_ENV_FILE": ${JSON.stringify(defaultTarget())}`);
    expect(result.stdout).toContain('Values already in that "env" block win over the file');
    expect(result.stdout).toContain("MCP_AUDIT_SUBDIR or");
    expect(result.stdout).toContain("skills=off or audit=off");
    // Without `--`: pnpm 10 passes the separator through, and check-stdio.mjs
    // stops on it ("Unknown argument: --", measured with pnpm 10.33.0).
    expect(result.stdout).toContain(`pnpm run check:stdio --env '${defaultTarget()}'`);
    expect(result.stdout).not.toContain("check:stdio -- --env");
  });

  it("http: the launchd reload, the check:http line, and the read-only default", async () => {
    const result = await runInProcess([], [vault, "http", "", "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    expect(result.stdout).toContain("launchctl bootout gui/$(id -u)/<label>");
    expect(result.stdout).toContain("launchctl bootstrap gui/$(id -u) <plist>");
    // check-http.mjs reads a file in the checkout unless --env names one, and
    // never reads MCP_ENV_FILE: the line must name the file just written.
    // Reverse-verified (2026-11-03, each mutation confirmed applied and the source
    // restored byte-identical): dropping `--env` and the path from the line, or
    // leaving the path unquoted, reddened only this case and the quoted-path case.
    expect(result.stdout).toContain(`pnpm run check:http --env '${defaultTarget()}'\n`);
    expect(result.stdout).not.toContain("check:http -- --env");
    expect(result.stdout).toContain("The endpoint is read-only");
  });
});

describe("init:env — guidance quoted for where it is pasted (PR#308 thread 3)", () => {
  it("systemdQuote and shellQuote", () => {
    expect(systemdQuote('MCP_ENV_FILE=/a b/%h/"x"/\\y')).toBe('"MCP_ENV_FILE=/a b/%%h/\\"x\\"/\\\\y"');
    expect(shellQuote("/a b/$(id)/`x`/it's")).toBe("'/a b/$(id)/`x`/it'\\''s'");
  });

  it("http: the systemd line and the check:http line keep a path with spaces, % and quotes whole", async () => {
    const dir = path.join(root, 'a b %h "q" \\s');
    fs.mkdirSync(dir, { mode: 0o700 });
    const out = path.join(dir, FILE);
    const result = await runInProcess(["--out", out], [vault, "http", "", "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    // Written out by hand, not built with systemdQuote / shellQuote: an
    // expectation made by the function under test turns with it when it breaks
    // (the % and quote mutations stayed green here until this was spelled out).
    // `root` comes from mkdtemp and holds none of the characters being escaped.
    expect(result.stdout).toContain(`   systemd: Environment="MCP_ENV_FILE=${root}/a b %%h \\"q\\" \\\\s/${FILE}"\n`);
    expect(result.stdout).toContain(
      `Give the server MCP_ENV_FILE='${root}/a b %h "q" \\s/${FILE}' in its real environment`
    );
    expect(result.stdout).toContain(`pnpm run check:http --env '${root}/a b %h "q" \\s/${FILE}'\n`);
  });

  it("stdio: the check:stdio line is one shell word even with $(...), backticks and a quote in the path", async () => {
    const dir = path.join(root, "c d $(id) `x` it's");
    fs.mkdirSync(dir, { mode: 0o700 });
    const out = path.join(dir, FILE);
    const result = await runInProcess(["--out", out], [vault, "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    // Spelled out by hand for the same reason as the systemd case above.
    expect(result.stdout).toContain(`pnpm run check:stdio --env '${root}/c d $(id) \`x\` it'\\''s/${FILE}'\n`);
    expect(result.stdout).toContain(`"MCP_ENV_FILE": ${JSON.stringify(out)}`);
  });

  it("refuses an output path with a control character, and creates nothing", async () => {
    const out = path.join(root, `bad${String.fromCharCode(10)}name`, FILE);
    const result = await runInProcess(["--out", out], [vault, "", "y"]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("contains a control character");
    expect(listTree(root).sort()).toEqual(["home", "vault"]);
  });

  it.each([
    ["a space", " "],
    ["a no-break space", String.fromCharCode(0xa0)]
  ])(
    "refuses an output path that ends with %s (the server trims MCP_ENV_FILE), and creates nothing",
    async (_name, ws) => {
      const out = path.join(root, "trail", `${FILE}${ws}`);
      const result = await runInProcess(["--out", out], [vault, "", "y"]);
      expect(result.code).toBe(2);
      expect(result.stderr).toContain("starts or ends with whitespace");
      expect(listTree(root).sort()).toEqual(["home", "vault"]);
    }
  );
});

describe("init:env — the checked path is the written path (PR#308 thread 2)", () => {
  /** Answer each prompt only once it is shown, running `before` first, so a test can change the filesystem between answers. */
  async function runStepwise(args: string[], steps: Array<{ after: string; answer: string; before?: () => void }>) {
    const harness = inProcess(null);
    const pending = main(args, harness.io);
    for (const step of steps) {
      await vi.waitFor(() => expect(harness.stdout()).toContain(step.after));
      step.before?.();
      harness.input.write(`${step.answer}\n`);
    }
    harness.input.end();
    const code = await pending;
    return { code, stdout: harness.stdout(), stderr: harness.stderr() };
  }

  it("canonicalTarget follows links in the existing part and keeps the names that do not exist yet", () => {
    const real = path.join(root, "real");
    fs.mkdirSync(real, { mode: 0o700 });
    fs.symlinkSync(real, path.join(root, "linked"));
    expect(canonicalTarget(path.join(root, "linked", "a", "b", FILE))).toBe(path.join(real, "a", "b", FILE));
  });

  it("repointing a link on --out into the vault after the vault check does not move the write", async () => {
    const outside = path.join(root, "outside");
    fs.mkdirSync(outside, { mode: 0o700 });
    fs.mkdirSync(path.join(outside, "sub"), { mode: 0o700 });
    fs.mkdirSync(path.join(vault, "sub"), { mode: 0o700 });
    const link = path.join(root, "link");
    fs.symlinkSync(outside, link);
    const result = await runStepwise(
      ["--out", path.join(link, "sub", FILE)],
      [
        { after: "Vault location", answer: vault },
        { after: "Transport", answer: "http" },
        { after: "HTTP port", answer: "" },
        { after: "Web connectors", answer: "" },
        {
          after: "Write ",
          answer: "y",
          before: () => {
            fs.unlinkSync(link);
            fs.symlinkSync(vault, link);
          }
        }
      ]
    );
    expect(result.code, result.stderr).toBe(0);
    expect(fs.existsSync(path.join(outside, "sub", FILE))).toBe(true);
    expect(listTree(vault)).toEqual(["sub"]);
  });

  it.each([
    ["after the directory's descriptor check", "fstat"],
    ["right before the temporary file is opened", "open"],
    ["right before link()", "link"]
  ])("repointing a link on --out into the vault %s does not move the write", async (_when, at) => {
    const outside = path.join(root, "outside");
    fs.mkdirSync(outside, { mode: 0o700 });
    fs.mkdirSync(path.join(outside, "sub"), { mode: 0o700 });
    fs.mkdirSync(path.join(vault, "sub"), { mode: 0o700 });
    const link = path.join(root, "link");
    fs.symlinkSync(outside, link);
    let repointed = false;
    const repoint = () => {
      if (repointed) return;
      repointed = true;
      fs.unlinkSync(link);
      fs.symlinkSync(vault, link);
    };
    if (at === "fstat") {
      const original = fs.fstatSync;
      vi.spyOn(fs, "fstatSync").mockImplementation(((fd: number, ...rest: unknown[]) => {
        const stats = (original as (...args: unknown[]) => fs.Stats)(fd, ...rest);
        if (stats.isDirectory()) repoint();
        return stats;
      }) as typeof fs.fstatSync);
    } else if (at === "open") {
      const original = fs.openSync;
      vi.spyOn(fs, "openSync").mockImplementation(((file: fs.PathLike, ...rest: unknown[]) => {
        if (String(file).endsWith(".tmp")) repoint();
        return (original as (...args: unknown[]) => number)(file, ...rest);
      }) as typeof fs.openSync);
    } else {
      const original = fs.linkSync;
      vi.spyOn(fs, "linkSync").mockImplementation(((...args: unknown[]) => {
        repoint();
        return (original as (...a: unknown[]) => void)(...args);
      }) as typeof fs.linkSync);
    }
    const result = await runInProcess(["--out", path.join(link, "sub", FILE)], [vault, "", "y"]);
    // The race was really injected at that point, and the write stayed where it was checked.
    expect(repointed).toBe(true);
    expect(result.code, result.stderr).toBe(0);
    expect(fs.existsSync(path.join(outside, "sub", FILE))).toBe(true);
    expect(listTree(vault)).toEqual(["sub"]);
  });

  it("the vault check runs again right before the write", async () => {
    const vaultA = path.join(root, "vaultA");
    fs.mkdirSync(vaultA, { mode: 0o700 });
    const vaultLink = path.join(root, "vault-link");
    fs.symlinkSync(vaultA, vaultLink);
    const outDir = path.join(root, "outdir");
    fs.mkdirSync(outDir, { mode: 0o700 });
    const result = await runStepwise(
      ["--out", path.join(outDir, FILE)],
      [
        { after: "Vault location", answer: vaultLink },
        { after: "Transport", answer: "" },
        {
          after: "Write ",
          answer: "y",
          before: () => {
            fs.unlinkSync(vaultLink);
            fs.symlinkSync(root, vaultLink);
          }
        }
      ]
    );
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("resolves inside the knowledge root");
    // Nothing written: the read-back would also catch it, but only after the write.
    expect(result.stdout).not.toContain("Wrote ");
    expect(listTree(outDir)).toEqual([]);
  });

  it("refuses an ancestor that group or others can write without the sticky bit", async () => {
    const shared = path.join(root, "shared");
    fs.mkdirSync(shared);
    fs.chmodSync(shared, 0o777);
    const mine = path.join(shared, "mine");
    fs.mkdirSync(mine, { mode: 0o700 });
    const result = await runInProcess(["--out", path.join(mine, FILE)], [vault, "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("without the sticky bit");
    expect(listTree(mine)).toEqual([]);
  });

  it("accepts a sticky ancestor (like /tmp) that this account owns", async () => {
    const shared = path.join(root, "shared");
    fs.mkdirSync(shared);
    fs.chmodSync(shared, 0o1777);
    const mine = path.join(shared, "mine");
    fs.mkdirSync(mine, { mode: 0o700 });
    const result = await runInProcess(["--out", path.join(mine, FILE)], [vault, "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    expect(listTree(mine)).toEqual([FILE]);
  });

  it("refuses a sticky ancestor owned by another account (its owner can rename anything in it)", async () => {
    // Another uid cannot be created in a test, so the ancestor's lstat reports one.
    const shared = path.join(root, "shared");
    fs.mkdirSync(shared);
    fs.chmodSync(shared, 0o1777);
    const mine = path.join(shared, "mine");
    fs.mkdirSync(mine, { mode: 0o700 });
    const original = fs.lstatSync;
    vi.spyOn(fs, "lstatSync").mockImplementation(((target: fs.PathLike, options?: unknown) => {
      const stats = (original as (...args: unknown[]) => fs.Stats)(target, options);
      if (target !== shared) return stats;
      return Object.assign(Object.create(Object.getPrototypeOf(stats)), stats, { uid: stats.uid + 1 });
    }) as typeof fs.lstatSync);
    const result = await runInProcess(["--out", path.join(mine, FILE)], [vault, "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("neither root nor this account");
    expect(listTree(mine)).toEqual([]);
  });

  it("after publishing, the file at the path must be the one just written, or init stops and says not to use it", async () => {
    // A directory swapped between the checks and link() makes the path lead
    // elsewhere; the test makes the path's lstat report another inode.
    const outDir = path.join(root, "outdir");
    fs.mkdirSync(outDir, { mode: 0o700 });
    const out = path.join(outDir, FILE);
    const original = fs.lstatSync;
    vi.spyOn(fs, "lstatSync").mockImplementation(((target: fs.PathLike, options?: unknown) => {
      const stats = (original as (...args: unknown[]) => fs.Stats)(target, options);
      if (target !== out) return stats;
      return Object.assign(Object.create(Object.getPrototypeOf(stats)), stats, { ino: stats.ino + 1 });
    }) as typeof fs.lstatSync);
    const result = await runInProcess(["--out", out], [vault, "http", "", "", "y"]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("Do not use the token in it");
    // Not removed: removing by path could hit another file.
    expect(fs.existsSync(out)).toBe(true);
  });

  it("the read-back reads the file just written: another inode there stops it, and not as a configuration error", async () => {
    // Once the file is published, the read-back descriptor's stat reports another inode.
    const outDir = path.join(root, "outdir");
    fs.mkdirSync(outDir, { mode: 0o700 });
    const out = path.join(outDir, FILE);
    let linked = false;
    const originalLink = fs.linkSync;
    vi.spyOn(fs, "linkSync").mockImplementation(((...args: unknown[]) => {
      (originalLink as (...a: unknown[]) => void)(...args);
      linked = true;
    }) as typeof fs.linkSync);
    const originalFstat = fs.fstatSync;
    vi.spyOn(fs, "fstatSync").mockImplementation(((fd: number, ...rest: unknown[]) => {
      const stats = (originalFstat as (...a: unknown[]) => fs.Stats)(fd, ...rest);
      if (!linked) return stats;
      return Object.assign(Object.create(Object.getPrototypeOf(stats)), stats, { ino: stats.ino + 1 });
    }) as typeof fs.fstatSync);
    const result = await runInProcess(["--out", out], [vault, "http", "", "", "y"]);
    expect(linked).toBe(true);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("is not the file init:env just wrote");
    expect(result.stderr).toContain("Do not use the token in it");
    expect(result.stderr).not.toContain("would not start");
    expect(result.stdout).not.toContain("Next steps");
  });

  it("a direct call resolves the directory first, so a link repointed at link() time cannot misdirect the clean-up", () => {
    // The caller passes a path through a link. When link() runs, the link is
    // repointed into the vault, where an entry with the temporary file's name
    // waits; the clean-up must remove only its own temporary file.
    const outside = path.join(root, "outside");
    fs.mkdirSync(outside, { mode: 0o700 });
    const vaultSub = path.join(vault, "sub");
    fs.mkdirSync(vaultSub, { mode: 0o700 });
    const alias = path.join(root, "alias");
    fs.symlinkSync(outside, alias);
    let sentinel = "";
    vi.spyOn(fs, "linkSync").mockImplementation(((existing: fs.PathLike) => {
      sentinel = path.join(vaultSub, path.basename(String(existing)));
      fs.writeFileSync(sentinel, "vault note\n");
      fs.unlinkSync(alias);
      fs.symlinkSync(vaultSub, alias);
      throw Object.assign(new Error("operation not permitted"), { code: "EPERM" });
    }) as typeof fs.linkSync);
    expect(() => writeEnvFileExclusive(path.join(alias, FILE), 'KNOWLEDGE_ROOT="/x"\n')).toThrow(/could not publish/);
    expect(sentinel).not.toBe("");
    expect(fs.readFileSync(sentinel, "utf8")).toBe("vault note\n");
    expect(listTree(outside)).toEqual([]);
  });
});

describe("init:env — the rest of the command", () => {
  it("--help prints the usage and writes nothing", async () => {
    const result = await runInProcess(["--help"], null);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("Usage: pnpm run init:env");
    expect(fs.existsSync(path.join(home, ".config"))).toBe(false);
  });

  it("accepts the `--` that pnpm 10 passes through from `pnpm run init:env -- …`", async () => {
    const out = path.join(root, "via-separator", FILE);
    const result = await runInProcess(["--", "--out", out], [vault, "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    expect(fs.existsSync(out)).toBe(true);
  });

  it("--out twice is refused", async () => {
    const result = await runInProcess(["--out", path.join(root, "a"), "--out", path.join(root, "b")], null);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("--out was given twice");
  });

  it("answering no writes nothing and creates no directory", async () => {
    const result = await runInProcess([], [vault, "", "n"]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain("Nothing was written.");
    expect(listTree(home)).toEqual([]);
  });

  it("re-asks for a vault that is not an existing absolute directory", async () => {
    const result = await runInProcess([], ["relative/vault", path.join(root, "missing"), vault, "", "y"]);
    expect(result.code, result.stderr).toBe(0);
    expect(result.stderr).toContain("must be an absolute path");
    expect(result.stderr).toContain("must be an existing directory");
    expect(dotenv.parse(fs.readFileSync(defaultTarget(), "utf8")).KNOWLEDGE_ROOT).toBe(vault);
  });

  it("stops when input ends before the questions are answered", async () => {
    const result = await runInProcess([], [vault]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("input ended");
    expect(listTree(home)).toEqual([]);
  });

  it("refuses to run on Windows, where the file's permissions cannot be enforced", async () => {
    const platform = Object.getOwnPropertyDescriptor(process, "platform")!;
    Object.defineProperty(process, "platform", { value: "win32", configurable: true, enumerable: true });
    try {
      const result = await runInProcess([], [vault, "", "y"]);
      expect(result.code).toBe(1);
      expect(result.stderr).toContain("Windows is not supported");
    } finally {
      Object.defineProperty(process, "platform", platform);
    }
    expect(listTree(home)).toEqual([]);
  });

  it("without --out, needs an absolute XDG_CONFIG_HOME or HOME", async () => {
    // No answers: if the relative value were accepted, the run would stop at the
    // first question instead of writing under the working directory.
    const result = await runInProcess([], [], { env: { XDG_CONFIG_HOME: "relative", HOME: undefined } });
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("Pass --out <absolute path>");
  });

  it("reads the file back without this shell's environment, which would otherwise win over it", async () => {
    // A broken KNOWLEDGE_ROOTS here would outrank the file's KNOWLEDGE_ROOT if
    // the read-back used process.env; the server will not see this shell's value.
    vi.stubEnv("KNOWLEDGE_ROOTS", "not a valid entry");
    try {
      const result = await runInProcess([], [vault, "", "y"]);
      expect(result.code, result.stderr).toBe(0);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("an absolute XDG_CONFIG_HOME is used instead of ~/.config", async () => {
    const xdg = path.join(root, "xdg");
    fs.mkdirSync(xdg, { mode: 0o700 });
    const result = await runInProcess([], [vault, "", "y"], { env: { XDG_CONFIG_HOME: xdg, HOME: home } });
    expect(result.code, result.stderr).toBe(0);
    expect(fs.existsSync(path.join(xdg, APP, FILE))).toBe(true);
    expect(fs.existsSync(path.join(home, ".config"))).toBe(false);
  });
});

// The OAuth questions. The login password is read only in a terminal, so the
// flows drive `main` with `isTTY: true`: readline then edits the line itself and
// writes its echo through init's output, which is where the password must not show.
//
// Reverse-verified (2026-10-30, one mutation per guard, each confirmed applied
// and the source restored byte-identical afterwards): dropping the terminal
// check reddened only G7; dropping the https, user-name and query/fragment
// checks each reddened only its own G15 cases (the literal "https://" start,
// added for the review's URL finding, reddened its two); dropping the length floor
// reddened G17's two short cases; dropping the "already there" check reddened
// G16's three cases and the vault check its one; comparing the state file with
// the env file as typed instead of resolved (2026-10-31, the review's alias
// finding) reddened only the linked-directory case; showing values in the summary
// reddened the token tests and G6, G17, G5.
// The password's own interface (after the change scan's F1 and the review's
// kill-ring finding, the same day, the same way): giving it the terminal as its
// output, or not closing the visible interface before it, each reddened every
// flow that looks for the password (G6, both type-ahead cases, the kill-ring
// case, G17, G5, and G13a's line end), on the password being drawn; not closing
// it after the answer reddened only G13a (raw mode left on); the visible
// interface's `historySize: 0` reddened nothing on its own, as the password
// never enters that interface, and G6b with the visible interface left open;
// the source before this form (one shared, muted interface) reddened only the
// kill-ring case, on the password being drawn.
describe("init:env — the OAuth questions (G6, G6b, G7, G13a, G15-G17)", () => {
  const PUBLIC_URL = "https://vault.example.com";
  const LOGIN = "violet-lantern-orchard-42";
  const UP = "\x1b[A";
  const CLEAR_LINE = "\x15";
  const LINE_END = "\x05";
  const YANK = "\x19";

  function count(text: string, part: string): number {
    return text.split(part).length - 1;
  }

  /** Types each answer once its prompt is on screen; a repeated prompt is answered on its n-th showing. */
  async function runTerminal(
    steps: Array<{ after: string; answer: string }>,
    harness = inProcess(null, { isTTY: true })
  ) {
    const pending = main([], harness.io);
    const shown = new Map<string, number>();
    for (const step of steps) {
      const n = (shown.get(step.after) ?? 0) + 1;
      shown.set(step.after, n);
      await vi.waitFor(() => expect(count(harness.stdout(), step.after)).toBeGreaterThanOrEqual(n));
      harness.input.write(step.answer);
    }
    const code = await pending;
    return { code, stdout: harness.stdout(), stderr: harness.stderr() };
  }

  function stepsToPassword(url = PUBLIC_URL) {
    return [
      { after: "Vault location", answer: `${vault}\r` },
      { after: "Transport", answer: "http\r" },
      { after: "HTTP port", answer: "\r" },
      { after: "Web connectors", answer: "y\r" },
      { after: "Public https URL", answer: `${url}\r` }
    ];
  }

  it("writes the OAuth settings the server accepts, and never draws the password as it is typed (G6, G10)", async () => {
    const result = await runTerminal([
      // Typed with two trailing slashes: only readline's echo of the typing can
      // put that form on screen (the summary and the guidance drop them).
      ...stepsToPassword(`${PUBLIC_URL}//`),
      { after: "Login password: ", answer: `${LOGIN}\r` },
      { after: "Login password again: ", answer: `${LOGIN}\r` },
      { after: "Keep web sign-ins", answer: "\r" },
      { after: "State file (", answer: "\r" },
      { after: "Write ", answer: "y\r" }
    ]);
    expect(result.code, result.stderr).toBe(0);
    const target = defaultTarget();
    const written = dotenv.parse(fs.readFileSync(target, "utf8"));
    // Positive controls: the password was typed and reached the file, and an
    // answer typed the same way is drawn — so its absence below is the muting,
    // not a harness that draws nothing.
    expect(written.MCP_OAUTH_PASSWORD).toBe(LOGIN);
    expect(result.stdout).toContain(`${PUBLIC_URL}//`);
    expect(result.stdout + result.stderr).not.toContain(LOGIN);
    expect(result.stdout).toContain("(entered; not shown)");

    expect(written.MCP_OAUTH_ENABLED).toBe("1");
    expect(written.MCP_HTTP_PUBLIC_URL).toBe(PUBLIC_URL);
    expect(written.MCP_OAUTH_STATE_FILE).toBe(path.join(path.dirname(target), "server.oauth-state.json"));
    const env: NodeJS.ProcessEnv = { MCP_ENV_FILE: target };
    loadEnvFile(env);
    const oauth = loadHttpConfig(env).oauth;
    expect(oauth?.issuer).toBe(PUBLIC_URL);
    expect(oauth?.stateFile).toBe(written.MCP_OAUTH_STATE_FILE);

    expect(result.stdout).toContain(`${PUBLIC_URL}/mcp`);
    expect(result.stdout).toContain("the server itself enforces no minimum");
  });

  it("keeps no history, so the up arrow at a later prompt cannot bring the password back (G6b)", async () => {
    const result = await runTerminal([
      ...stepsToPassword(),
      { after: "Login password: ", answer: `${LOGIN}\r` },
      { after: "Login password again: ", answer: `${LOGIN}\r` },
      { after: "Keep web sign-ins", answer: "n\r" },
      // Three steps back would reach the password: the state answer, then the
      // second entry. The line is cleared before answering.
      { after: "Write ", answer: `${UP}${UP}${UP}${CLEAR_LINE}y\r` }
    ]);
    expect(result.code, result.stderr).toBe(0);
    // Only the output from the confirmation on: the typing itself is G6's case.
    expect(result.stdout.slice(result.stdout.indexOf("Write "))).not.toContain(LOGIN);
    expect(dotenv.parse(fs.readFileSync(defaultTarget(), "utf8")).MCP_OAUTH_STATE_FILE).toBeUndefined();
  });

  // Type-ahead: one read carries an entry, its Enter and the next entry, as a
  // paste or an auto-typer can, and the next Enter comes later. Each prompt is
  // answered after clearing the line (from its end: a prompt puts the cursor at
  // the start), so the flow is the same whether or not the type-ahead was
  // dropped, and only the drawing can fail these.
  it("does not draw the second entry typed behind the first at the next hidden prompt (G6)", async () => {
    const result = await runTerminal([
      ...stepsToPassword(),
      { after: "Login password: ", answer: `${LOGIN}\r${LOGIN}` },
      { after: "Login password again: ", answer: `${LINE_END}${CLEAR_LINE}${LOGIN}\r` },
      { after: "Keep web sign-ins", answer: "n\r" },
      { after: "Write ", answer: "y\r" }
    ]);
    expect(result.code, result.stderr).toBe(0);
    expect(result.stdout + result.stderr).not.toContain(LOGIN);
    expect(dotenv.parse(fs.readFileSync(defaultTarget(), "utf8")).MCP_OAUTH_PASSWORD).toBe(LOGIN);
  });

  it("does not draw what was typed behind the last hidden entry at the next question (G6)", async () => {
    const result = await runTerminal([
      ...stepsToPassword(),
      { after: "Login password: ", answer: `${LOGIN}\r` },
      { after: "Login password again: ", answer: `${LOGIN}\r${LOGIN}` },
      { after: "Keep web sign-ins", answer: `${LINE_END}${CLEAR_LINE}n\r` },
      { after: "Write ", answer: "y\r" }
    ]);
    expect(result.code, result.stderr).toBe(0);
    expect(result.stdout + result.stderr).not.toContain(LOGIN);
    expect(dotenv.parse(fs.readFileSync(defaultTarget(), "utf8")).MCP_OAUTH_PASSWORD).toBe(LOGIN);
  });

  it("keeps no text erased while the password was typed, so Ctrl-Y at a later prompt cannot draw it (G6)", async () => {
    // Typed, erased with Ctrl-U (which puts it in readline's kill ring), typed
    // again. Ctrl-Y at the next question pastes the kill ring into the line.
    const result = await runTerminal([
      ...stepsToPassword(),
      { after: "Login password: ", answer: `${LOGIN}${CLEAR_LINE}${LOGIN}\r` },
      { after: "Login password again: ", answer: `${LOGIN}\r` },
      { after: "Keep web sign-ins", answer: `${YANK}${LINE_END}${CLEAR_LINE}n\r` },
      { after: "Write ", answer: "y\r" }
    ]);
    expect(result.code, result.stderr).toBe(0);
    expect(result.stdout + result.stderr).not.toContain(LOGIN);
    expect(dotenv.parse(fs.readFileSync(defaultTarget(), "utf8")).MCP_OAUTH_PASSWORD).toBe(LOGIN);
  });

  it("does not read the password from piped input (G7)", async () => {
    const result = await runInProcess([], [vault, "http", "", "y", PUBLIC_URL, LOGIN, LOGIN]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("asked only in a terminal");
    expect(listTree(home)).toEqual([]);
    expect(result.stdout + result.stderr).not.toContain(LOGIN);
  });

  it("Ctrl-C while the password is typed ends the run, writes nothing and leaves raw mode (G13a)", async () => {
    const rawModes: boolean[] = [];
    const harness = inProcess(null, { isTTY: true });
    Object.assign(harness.input, {
      setRawMode: (mode: boolean) => {
        rawModes.push(mode);
        return harness.input;
      }
    });
    const pending = runTerminal(
      [...stepsToPassword(), { after: "Login password: ", answer: `${LOGIN.slice(0, 6)}${CTRL_C}` }],
      harness
    );
    const result = await pending;
    expect(result.code).toBe(130);
    expect(listTree(home)).toEqual([]);
    expect(rawModes).toContain(true);
    expect(rawModes.at(-1)).toBe(false);
    // The prompt's line was ended (askSecret's finally ran) and the typing never
    // drawn. readline follows the prompt with a cursor-position sequence, so
    // control sequences are dropped before looking.
    const tail = result.stdout
      .slice(result.stdout.lastIndexOf("Login password: ") + "Login password: ".length)
      // eslint-disable-next-line no-control-regex -- readline's cursor sequences start with ESC
      .replace(/\x1b\[[0-9;]*[A-Za-z]/g, "");
    expect(tail.startsWith("\n")).toBe(true);
    expect(tail).not.toContain(LOGIN.slice(0, 6));
  });

  it("Ctrl-D on an empty password line ends the run and writes nothing (G13a)", async () => {
    const result = await runTerminal([...stepsToPassword(), { after: "Login password: ", answer: "\x04" }]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("input ended");
    expect(listTree(home)).toEqual([]);
  });

  it("asks again when the two entries differ or the password is too short, and shows neither (G17)", async () => {
    const result = await runTerminal([
      ...stepsToPassword(),
      { after: "Login password: ", answer: "eleven-char\r" },
      { after: "Login password: ", answer: `${LOGIN}\r` },
      { after: "Login password again: ", answer: `${LOGIN}-other\r` },
      { after: "Login password: ", answer: `${LOGIN}\r` },
      { after: "Login password again: ", answer: `${LOGIN}\r` },
      { after: "Keep web sign-ins", answer: "n\r" },
      { after: "Write ", answer: "y\r" }
    ]);
    expect(result.code, result.stderr).toBe(0);
    expect(result.stderr).toContain("at least 12 characters");
    expect(result.stderr).toContain("the two entries differ");
    expect(result.stdout + result.stderr).not.toContain("eleven-char");
    expect(result.stdout + result.stderr).not.toContain(LOGIN);
    expect(dotenv.parse(fs.readFileSync(defaultTarget(), "utf8")).MCP_OAUTH_PASSWORD).toBe(LOGIN);
  });

  it("keeps the password out of a read-back failure (G5)", async () => {
    // HOME inside the vault puts the default plan directory inside it, so the
    // server — and so the read-back — refuses the file. No guard is removed.
    const insideHome = path.join(vault, "home");
    fs.mkdirSync(insideHome, { mode: 0o700 });
    vi.spyOn(os, "homedir").mockReturnValue(insideHome);
    const result = await runTerminal([
      ...stepsToPassword(),
      { after: "Login password: ", answer: `${LOGIN}\r` },
      { after: "Login password again: ", answer: `${LOGIN}\r` },
      { after: "Keep web sign-ins", answer: "n\r" },
      { after: "Write ", answer: "y\r" }
    ]);
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("the server would not start with this file");
    expect(result.stderr).toContain("MCP_PATCH_STATE_DIR");
    expect(dotenv.parse(fs.readFileSync(defaultTarget(), "utf8")).MCP_OAUTH_PASSWORD).toBe(LOGIN);
    expect(result.stdout + result.stderr).not.toContain(LOGIN);
  });

  it("drops trailing slashes and keeps a path (G15)", () => {
    expect(checkPublicUrl(`${PUBLIC_URL}/`)).toBe(PUBLIC_URL);
    expect(checkPublicUrl(`${PUBLIC_URL}/prefix//`)).toBe(`${PUBLIC_URL}/prefix`);
  });

  it.each([
    ["http://vault.example.com", /must be https/],
    // Read as https by new URL, refused by the server's literal check.
    ["HTTPS://vault.example.com", /must start with "https:\/\/"/],
    ["https:vault.example.com", /must start with "https:\/\/"/],
    ["https://operator@vault.example.com", /user name or password/],
    ["https://vault.example.com?x=1", /query or a fragment/],
    ["https://vault.example.com?", /query or a fragment/],
    ["https://vault.example.com#top", /query or a fragment/],
    ["not a url", /not a URL/],
    [" https://vault.example.com", /whitespace/]
  ])("refuses the public URL %j without quoting it (G15)", (value, message) => {
    let text = "";
    try {
      checkPublicUrl(value);
    } catch (error) {
      text = (error as Error).message;
    }
    expect(text).toMatch(message);
    expect(text).not.toContain(value.trim());
  });

  it.each([
    ["eleven-char", /at least 12 characters/],
    ['twelve"chars', /cannot carry/],
    ["twelve\\chars", /cannot carry/],
    [" twelve-chars", /whitespace/],
    ["", /empty/]
  ])("refuses the login password %j (G17)", (value, message) => {
    expect(() => checkLoginPassword(value)).toThrow(message);
  });

  it("takes a login password of exactly 12 characters (G17)", () => {
    expect(() => checkLoginPassword("twelve-chars")).not.toThrow();
  });

  it("names the state file after the env file, beside it (G16)", () => {
    expect(defaultStateFile(path.join(root, "conf", FILE))).toBe(path.join(root, "conf", "server.oauth-state.json"));
  });

  it.each(["file", "link", "dangling link"])("refuses a state file path where a %s already is (G16)", (kind) => {
    const conf = path.join(root, "conf");
    fs.mkdirSync(conf, { mode: 0o700 });
    const state = path.join(conf, "server.oauth-state.json");
    if (kind === "file") fs.writeFileSync(state, "{}");
    if (kind === "link") {
      fs.writeFileSync(path.join(root, "real.json"), "{}");
      fs.symlinkSync(path.join(root, "real.json"), state);
    }
    if (kind === "dangling link") fs.symlinkSync(path.join(root, "missing.json"), state);
    expect(() => checkStateFile(state, path.join(conf, FILE), vault)).toThrow(/already exists/);
  });

  it("refuses a state file inside the vault, a relative one, or the env file itself (G16)", () => {
    const target = path.join(root, "conf", FILE);
    expect(() => checkStateFile(path.join(vault, "state.json"), target, vault)).toThrow(
      /resolves inside the knowledge root/
    );
    expect(() => checkStateFile("state.json", target, vault)).toThrow(/absolute/);
    expect(() => checkStateFile(target, target, vault)).toThrow(/env file itself/);
  });

  it("refuses the env file named through a linked directory (G16, PR#334 thread 3)", () => {
    // --out went through the link and was made canonical; the answer names the
    // same file through the link, and the env file is not written yet.
    fs.mkdirSync(path.join(root, "conf"), { mode: 0o700 });
    fs.symlinkSync(path.join(root, "conf"), path.join(root, "conf-link"));
    const target = canonicalTarget(path.join(root, "conf-link", FILE));
    expect(target).toBe(path.join(root, "conf", FILE));
    expect(() => checkStateFile(path.join(root, "conf-link", FILE), target, vault)).toThrow(/env file itself/);
    // A directory that does not exist yet, below the link, resolves the same way.
    const deeper = canonicalTarget(path.join(root, "conf-link", "new", FILE));
    expect(() => checkStateFile(path.join(root, "conf-link", "new", FILE), deeper, vault)).toThrow(/env file itself/);
  });

  it("takes an absolute state file path outside the vault with nothing there (G16)", () => {
    const state = path.join(root, "conf", "s.json");
    expect(checkStateFile(state, path.join(root, "conf", FILE), vault)).toBe(state);
  });

  it("holds the state file's directory to the env file's rule", () => {
    const target = path.join(root, "conf", FILE);
    const open = path.join(root, "open");
    fs.mkdirSync(path.join(open, "state"), { recursive: true, mode: 0o700 });
    fs.chmodSync(open, 0o775);
    // Writable by the group: as the directory itself, as the nearest one that
    // exists, and above a private one.
    for (const state of ["s.json", "new/s.json", "state/s.json"]) {
      expect(() => checkStateFile(path.join(open, state), target, vault)).toThrow(
        /writable by group or others.*Answer another path\./s
      );
    }
    fs.chmodSync(open, 0o755); // control: the mode is what refused them
    for (const state of ["s.json", "new/s.json", "state/s.json"]) {
      expect(checkStateFile(path.join(open, state), target, vault)).toBe(path.join(open, state));
    }
  });

  it("returns the state file's path with links resolved, so the checked path is the written one", () => {
    fs.mkdirSync(path.join(root, "real"), { mode: 0o700 });
    fs.symlinkSync(path.join(root, "real"), path.join(root, "link"));
    expect(checkStateFile(path.join(root, "link", "s.json"), path.join(root, "conf", FILE), vault)).toBe(
      path.join(root, "real", "s.json")
    );
  });
});
