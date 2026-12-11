import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { request } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseUpstreams, serveCommand } from "../../../src/cli/commands/serve.js";
import type { ParsedOptions } from "../../../src/cli/main.js";
import { CLIError } from "../../../src/cli/utils/errors.js";
import { setNoColor } from "../../../src/cli/utils/color.js";

const TOKEN = "serve-command-token-0123456789";

function options(overrides: Partial<ParsedOptions> = {}): ParsedOptions {
  return {
    format: "text",
    ner: "disabled",
    "pii-map": ".rehydra-pii-map.json",
    mode: "pseudonymize",
    secrets: false,
    verbose: false,
    quiet: false,
    ...overrides,
  };
}

function randomPort(): string {
  return String(20000 + Math.floor(Math.random() * 20000));
}

let stderr: string;
let dir: string;

beforeEach(() => {
  setNoColor(true);
  stderr = "";
  vi.spyOn(process.stderr, "write").mockImplementation((chunk: string | Uint8Array) => {
    stderr += chunk.toString();
    return true;
  });
  dir = mkdtempSync(join(tmpdir(), "rehydra-serve-cmd-"));
});

afterEach(() => {
  vi.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true });
});

/** Starts serveCommand, waits for its banner, and returns a stop function. */
async function start(opts: ParsedOptions): Promise<() => Promise<number>> {
  const running = serveCommand(opts);
  for (let i = 0; i < 200 && !stderr.includes("Ctrl+C to stop"); i++) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  expect(stderr).toContain("Ctrl+C to stop");
  return async () => {
    process.emit("SIGTERM");
    return running;
  };
}

function overSocket(socketPath: string, path: string): Promise<number> {
  return new Promise((resolve, reject) => {
    request({ socketPath, path, method: "GET" }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    }).on("error", reject).end();
  });
}

// Each test starts a server; slow CI runners need more than the 5 s default.
describe("parseUpstreams", () => {
  it("should read names, formats and URLs", () => {
    expect(parseUpstreams("claude=anthropic@https://api.anthropic.com, gateway=http://127.0.0.1:8080/v1", undefined)).toEqual({
      claude: { url: "https://api.anthropic.com", provider: "anthropic" },
      gateway: { url: "http://127.0.0.1:8080/v1" },
    });
  });

  it("should apply --forward-headers to every upstream", () => {
    expect(parseUpstreams("a=https://a.example", "all")).toEqual({ a: { url: "https://a.example", forwardHeaders: "all" } });
    expect(parseUpstreams("a=https://a.example", "Authorization, X-App")).toEqual({
      a: { url: "https://a.example", forwardHeaders: ["authorization", "x-app"] },
    });
  });

  it("should give nothing when no upstream is named", () => {
    expect(parseUpstreams(undefined, undefined)).toBeUndefined();
  });

  it("should refuse what it cannot read", () => {
    expect(() => parseUpstreams("https://api.anthropic.com", undefined)).toThrow(CLIError);
    expect(() => parseUpstreams("claude=api.anthropic.com", undefined)).toThrow("absolute http(s) URL");
    expect(() => parseUpstreams("a=https://a.example,a=https://b.example", undefined)).toThrow("given twice");
    expect(() => parseUpstreams(undefined, "all")).toThrow("--forward-headers needs --upstream");
  });
});

describe("serveCommand", { timeout: 20000 }, () => {
  it("should serve on a port, log requests and credential use, and stop on SIGTERM", async () => {
    const port = randomPort();
    const credentials = join(dir, "credentials.json");
    writeFileSync(credentials, JSON.stringify({ deploy: { password: "deploy-Secret-pw", tools: ["shell"] } }));
    const stop = await start(options({ port, token: TOKEN, verbose: true, credentials, "redact-tools": "web_*, ," }));
    const base = `http://127.0.0.1:${port}`;
    const headers = { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" };

    expect((await fetch(`${base}/healthz`)).status).toBe(200);
    const anonymized = await fetch(`${base}/v1/sessions/s/anonymize`, {
      method: "POST",
      headers,
      body: JSON.stringify({ text: "Mail jane@example.com" }),
    });
    expect(await anonymized.json()).toMatchObject({ text: 'Mail <PII type="EMAIL" id="1"/>' });
    for (const tool of ["shell", "mail"]) {
      await fetch(`${base}/v1/sessions/s/rehydrate`, {
        method: "POST",
        headers,
        body: JSON.stringify({ text: '<PII type="PASSWORD" id="deploy"/>', caller: "tool", tool }),
      });
    }
    await fetch(`${base}/v1/sessions/s/nope`, { headers });

    expect(await stop()).toBe(0);
    expect(stderr).toContain(`Listening   http://127.0.0.1:${port}`);
    expect(stderr).toContain("Credentials deploy");
    expect(stderr).toContain("Token       configured");
    expect(stderr).toContain("POST anonymize → 200 1 EMAIL");
    expect(stderr).toContain("GET unknown → 404");
    expect(stderr).toContain("credential deploy → filled in for shell");
    expect(stderr).toContain("credential deploy → kept placeholder for mail (tool not allowed)");
    expect(stderr).not.toContain("deploy-Secret-pw");
    expect(stderr).not.toContain("jane");
  });

  it("should listen on a Unix socket and print a generated token", async () => {
    const socket = join(dir, "rehydra.sock");
    writeFileSync(socket, "stale");
    const stop = await start(options({ socket }));

    expect(await overSocket(socket, "/healthz")).toBe(200);
    expect(await overSocket(socket, "/v1/sessions/s/instruction")).toBe(401);

    expect(await stop()).toBe(0);
    expect(stderr).toContain(`Listening   ${socket}`);
    expect(stderr).toMatch(/Token {7}\S{20,} \(generated/);
  });

  it("should keep session maps in SQLite with --db and --key", async () => {
    const db = join(dir, "pii.db");
    const port = randomPort();
    const stop = await start(options({ port, token: TOKEN, db, key: Buffer.alloc(32, 7).toString("base64") }));

    await fetch(`http://127.0.0.1:${port}/v1/sessions/s/anonymize`, {
      method: "POST",
      headers: { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Mail jane@example.com" }),
    });

    expect(await stop()).toBe(0);
    expect(stderr).toContain(`Storage     ${db}`);
    expect(existsSync(db)).toBe(true);
  });

  it("should put a person's gender in placeholders with --semantic, from data it does not fetch", async () => {
    const cache = join(dir, "cache");
    const data = join(cache, "rehydra", "semantic-data");
    mkdirSync(data, { recursive: true });
    writeFileSync(join(data, "nam_dict.txt"), "# names\nM  Kristof                            5 1\nF  Anna                               7\n");
    writeFileSync(
      join(data, "cities15000.txt"),
      "2950159\tBerlin\tBerlin\tBerlino\t52.52\t13.41\tP\tPPLC\tDE\t\t16\t00\t11000\t11000000\t3426354\t\t74\tEurope/Berlin\t2024-01-01\n",
    );
    writeFileSync(join(data, "countryInfo.txt"), "#ISO\nDE\tDEU\t276\tGM\tGermany\tBerlin\t357021\t82927922\tEU\n");
    const before = process.env["XDG_CACHE_HOME"];
    process.env["XDG_CACHE_HOME"] = cache;
    try {
      const port = randomPort();
      const stop = await start(options({ port, token: TOKEN, semantic: true }));
      const base = `http://127.0.0.1:${port}/v1/sessions/semantic`;
      const headers = {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/json",
        "X-Rehydra-Policy": JSON.stringify({ dictionaries: [{ type: "PERSON", terms: ["Kristof", "Amir Khan"] }] }),
      };
      const answer = (await (
        await fetch(`${base}/anonymize`, { method: "POST", headers, body: JSON.stringify({ text: "Kristof called Amir Khan." }) })
      ).json()) as { text: string };
      // Titles stay in the placeholder: Amir is on the title list as well.
      expect(answer.text).toBe('<PII type="PERSON" gender="male" id="1"/> called <PII type="PERSON" id="2"/>.');
      const restored = (await (
        await fetch(`${base}/rehydrate`, { method: "POST", headers, body: JSON.stringify({ text: answer.text, caller: "display" }) })
      ).json()) as { text: string };
      expect(restored.text).toBe("Kristof called Amir Khan.");
      const instruction = (await (await fetch(`${base}/instruction`, { headers })).json()) as { instruction: string };
      expect(instruction.instruction).toContain("a guess from the name, for grammar only");

      expect(await stop()).toBe(0);
      expect(stderr).toContain("Semantic    gender and scope in placeholders");
    } finally {
      if (before === undefined) delete process.env["XDG_CACHE_HOME"];
      else process.env["XDG_CACHE_HOME"] = before;
    }
  });

  it("should refuse to start with --semantic when the data is not there", async () => {
    const before = process.env["XDG_CACHE_HOME"];
    process.env["XDG_CACHE_HOME"] = join(dir, "empty");
    try {
      await expect(serveCommand(options({ port: randomPort(), token: TOKEN, semantic: true, quiet: true }))).rejects.toThrow(
        /Semantic masking is enabled but data files are not available/,
      );
    } finally {
      if (before === undefined) delete process.env["XDG_CACHE_HOME"];
      else process.env["XDG_CACHE_HOME"] = before;
    }
  });

  it("should print nothing with --quiet", async () => {
    const port = randomPort();
    const running = serveCommand(options({ port, token: TOKEN, quiet: true }));
    // Once it answers, its signal handlers are registered.
    for (let i = 0; i < 200; i++) {
      const ok = await fetch(`http://127.0.0.1:${port}/healthz`).then((r) => r.ok, () => false);
      if (ok) break;
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    process.emit("SIGTERM");

    expect(await running).toBe(0);
    expect(stderr).toBe("");
  });

  it.each([
    ["an invalid port", { port: "99999" }, "Invalid port"],
    ["an invalid NER mode", { port: randomPort(), ner: "huge" }, "Invalid NER mode"],
    ["--db without a key", { db: "/tmp/never.db" }, "needs a fixed key"],
    ["a short token", { port: randomPort(), token: "short" }, "at least 16"],
  ])("should refuse %s", async (_label, overrides, message) => {
    const previousKey = process.env["REHYDRA_KEY"];
    delete process.env["REHYDRA_KEY"];
    try {
      const error = await serveCommand(options(overrides)).catch((e: unknown) => e);
      expect(error).toBeInstanceOf(CLIError);
      expect((error as Error).message).toContain(message);
    } finally {
      if (previousKey !== undefined) process.env["REHYDRA_KEY"] = previousKey;
    }
  });
});
