import { setFlagsFromString } from "node:v8";
import { describe, it, expect, beforeAll } from "vitest";
import { createRehydraServer, type RehydraServer } from "../../src/server/index.js";
import { POLICY_LIMITS, linearRegExpAvailable } from "../../src/server/handler.js";
import { InMemoryKeyProvider } from "../../src/crypto/index.js";
import { InMemoryPIIStorageProvider } from "../../src/storage/in-memory.js";

const TOKEN = "test-token-0123456789abcdef";
let server: RehydraServer;

beforeAll(async () => {
  setFlagsFromString("--enable-experimental-regexp-engine");
  server = createRehydraServer({
    token: TOKEN,
    keyProvider: new InMemoryKeyProvider(),
    piiStorageProvider: new InMemoryPIIStorageProvider(),
    anonymizer: { ner: { mode: "disabled" } },
  });
  await server.initialize();
});

let n = 0;

/** The policy as a header carries it: ASCII, the rest as \\u escapes. */
function ascii(policy: Record<string, unknown>): string {
  return JSON.stringify(policy).replace(/[^\x00-\x7f]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

async function anonymize(text: string, policy: Record<string, unknown>, where: "header" | "body" = "header"): Promise<Response> {
  return server.handle(
    new Request(`http://rehydra/v1/sessions/rules-${++n}/anonymize`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/json",
        ...(where === "header" ? { "X-Rehydra-Policy": ascii(policy) } : {}),
      },
      body: JSON.stringify(where === "body" ? { text, ...policy } : { text }),
    }),
  );
}

async function masked(text: string, policy: Record<string, unknown>, where: "header" | "body" = "header"): Promise<string> {
  const response = await anonymize(text, policy, where);
  const body = (await response.json()) as any;
  expect(response.status, JSON.stringify(body)).toBe(200);
  return body.text;
}

async function refusal(text: string, policy: Record<string, unknown>): Promise<{ status: number; message: string }> {
  const response = await anonymize(text, policy);
  return { status: response.status, message: ((await response.json()) as any).error?.message ?? "" };
}

describe("server mode: an org's own rules", () => {
  it("runs on the linear engine", () => {
    expect(linearRegExpAvailable()).toBe(true);
  });

  it("hides what a rule finds, as the rule's type", async () => {
    const text = await masked("Akte MV-2024-00017 liegt vor", {
      rules: [{ name: "Aktenzeichen", pattern: "MV-[0-9]{4}-[0-9]{5}", type: "CASE_ID" }],
    });
    expect(text).toBe('Akte <PII type="CASE_ID" id="1"/> liegt vor');
  });

  it("finds a type the server otherwise leaves to name detection", async () => {
    // Name detection is off here: only the rule can find the person.
    const text = await masked("Gutachter Dr. Quenstedt kommt", {
      rules: [{ name: "Gutachter", pattern: "Dr\\. Quenstedt", type: "PERSON" }],
    });
    expect(text).toBe('Gutachter <PII type="PERSON" id="1"/> kommt');
  });

  it("finds nothing for a type the policy skips", async () => {
    const text = await masked("Akte MV-2024-00017", {
      skipTypes: ["CASE_ID"],
      rules: [{ name: "Aktenzeichen", pattern: "MV-[0-9]{4}-[0-9]{5}", type: "CASE_ID" }],
    });
    expect(text).toBe("Akte MV-2024-00017");
  });

  it("takes rules from the body too", async () => {
    const text = await masked(
      "Akte MV-2024-00017",
      { rules: [{ name: "Aktenzeichen", pattern: "MV-[0-9]{4}-[0-9]{5}", type: "CASE_ID" }] },
      "body",
    );
    expect(text).toContain('type="CASE_ID"');
  });

  it("refuses what the linear engine can't run, naming the rule", async () => {
    for (const pattern of ["(a)\\1", "(?=a)b", "(?<!a)b", "(a+)+{1,100}"]) {
      const { status, message } = await refusal("x", { rules: [{ name: "Kaputt", pattern, type: "CASE_ID" }] });
      expect(status, pattern).toBe(400);
      expect(message, pattern).toContain("Kaputt");
    }
  });

  it("runs a pattern that backtracks badly in linear time", async () => {
    const started = Date.now();
    const text = await masked("a".repeat(30_000) + "!", {
      rules: [{ name: "Langsam", pattern: "(a|a)*b", type: "CASE_ID" }],
    });
    expect(text.endsWith("!")).toBe(true);
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it("refuses a pattern that matches empty text", async () => {
    const { status, message } = await refusal("x", { rules: [{ name: "Leer", pattern: "a*", type: "CASE_ID" }] });
    expect(status).toBe(400);
    expect(message).toContain("Leer");
  });

  it("refuses unknown types, unknown keys and too many rules", async () => {
    expect((await refusal("x", { rules: [{ name: "r", pattern: "x", type: "NOPE" }] })).status).toBe(400);
    expect((await refusal("x", { rulez: [] })).status).toBe(400);
    const many = Array.from({ length: POLICY_LIMITS.rules + 1 }, (_, i) => ({ pattern: `x${i}`, type: "CASE_ID" }));
    expect((await refusal("x", { rules: many })).status).toBe(400);
  });
});

describe("server mode: dictionaries", () => {
  const clients = { name: "Mandanten", type: "ORG", terms: ["Hofbräu Werke", "Quax", "C++ Gilde"] };

  it("hides each term regardless of case, as whole words", async () => {
    const text = await masked("hofbräu werke und QUAX, nicht Quaxi, und die C++ Gilde.", { dictionaries: [clients] });
    expect(text).toBe(
      '<PII type="ORG" id="1"/> und <PII type="ORG" id="2"/>, nicht Quaxi, und die <PII type="ORG" id="3"/>.',
    );
  });

  it("matches terms literally, never as patterns", async () => {
    const text = await masked("a.b und axb", { dictionaries: [{ type: "CUSTOMER_ID", terms: ["a.b"] }] });
    expect(text).toBe('<PII type="CUSTOMER_ID" id="1"/> und axb');
  });

  it("takes the longest term that matches, whatever case each is written in", async () => {
    const terms = ["Ahorn", "ahorn zweig", "c/o", "Straße"];
    const text = await masked("AHORN ZWEIG, Ahorn Zweige, xc/oy, c/o Bern, strasse", {
      dictionaries: [{ type: "ORG", terms }],
    });
    expect(text).toMatch(/^<PII type="ORG" id="\d+"\/>, <PII type="ORG" id="\d+"\/> Zweige, xc\/oy, <PII type="ORG" id="\d+"\/> Bern, strasse$/);
  });

  it("checks a full word list against a long text well within the time limit", async () => {
    const first = ["Anna", "Bernd", "Clara", "Dieter", "Eva", "Frank", "Greta", "Hans", "Ida", "Jörg"];
    const terms = Array.from({ length: POLICY_LIMITS.terms }, (_, i) => `${first[i % 10]} Müller${i.toString(36)}`);
    const words = "der die und ist nicht mit für Vertrag Kunde Rechnung Termin Montag bitte danke Anna Bernd Bericht".split(" ");
    let text = "";
    for (let i = 0; text.length < 100_000; i++) text += words[(i * 7) % words.length] + " ";
    text += "Jörg Müller9";
    const started = performance.now();
    expect(await masked(text, { dictionaries: [{ type: "PERSON", terms }] })).toMatch(/<PII type="PERSON" id="\d+"\/>$/);
    expect(performance.now() - started).toBeLessThan(4_000);
  });

  it("caps the terms", async () => {
    const terms = Array.from({ length: POLICY_LIMITS.terms + 1 }, (_, i) => `t${i}`);
    expect((await refusal("x", { dictionaries: [{ type: "ORG", terms }] })).status).toBe(400);
  });
});

describe("server mode: allowed terms", () => {
  it("leaves a value it names as it is, whole and regardless of case", async () => {
    const text = await masked("info@zwrm.eu und anna@example.com", { allowTerms: ["INFO@zwrm.eu"] });
    expect(text).toBe('info@zwrm.eu und <PII type="EMAIL" id="1"/>');
  });

  it("leaves what a dictionary would hide", async () => {
    const text = await masked("Quax", { dictionaries: [{ type: "ORG", terms: ["Quax"] }], allowTerms: ["quax"] });
    expect(text).toBe("Quax");
  });

  it("reads terms beyond ASCII from \\u escapes, and refuses raw bytes in the header", async () => {
    expect(await masked("Herr Müller und Frau Schröder", { dictionaries: [{ name: "Leute", type: "PERSON", terms: ["Müller", "Schröder"] }] })).toBe(
      'Herr <PII type="PERSON" id="1"/> und Frau <PII type="PERSON" id="2"/>',
    );
    // What a client sending UTF-8 bytes looks like here.
    const latin1 = Buffer.from(JSON.stringify({ allowTerms: ["Zürich"] }), "utf8").toString("latin1");
    const raw = await server.handle(
      new Request(`http://rehydra/v1/sessions/rules-${++n}/anonymize`, {
        method: "POST",
        headers: { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json", "X-Rehydra-Policy": latin1 },
        body: JSON.stringify({ text: "Zürich" }),
      }),
    );
    expect(raw.status).toBe(400);
    expect(((await raw.json()) as any).error.message).toBe("X-Rehydra-Policy must be ASCII: write other characters as \\u escapes");
  });

  it("refuses a request whose rules run out of time, and serves the next", async () => {
    const slow = createRehydraServer({
      token: TOKEN,
      keyProvider: new InMemoryKeyProvider(),
      piiStorageProvider: new InMemoryPIIStorageProvider(),
      anonymizer: { ner: { mode: "disabled" } },
      rulesBudgetMs: 200,
    });
    await slow.initialize();
    const call = (text: string, policy: Record<string, unknown>) =>
      slow.handle(
        new Request(`http://rehydra/v1/sessions/budget-${++n}/anonymize`, {
          method: "POST",
          headers: { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json", "X-Rehydra-Policy": ascii(policy) },
          body: JSON.stringify({ text }),
        }),
      );
    // Every x is a match of its own after a search to the end of the line.
    const quadratic = { rules: [{ name: "Langsam", pattern: "x(?:[^\\n]*b)?", type: "CASE_ID" }] };
    const started = performance.now();
    const response = await call("x".repeat(40000), quadratic);
    const body = (await response.json()) as any;
    expect(response.status).toBe(422);
    expect(body.error.message).toBe("Langsam: the patterns took more than 0.2 s on this text");
    expect(performance.now() - started).toBeLessThan(2000);
    // Each request has its own time.
    const fine = await call("Akte MV-2024-00017 liegt vor", { rules: [{ name: "Az", pattern: "MV-[0-9]{4}-[0-9]{5}", type: "CASE_ID" }] });
    expect(fine.status).toBe(200);
    await slow.dispose();
  });
});
