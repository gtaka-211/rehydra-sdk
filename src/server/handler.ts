/**
 * Server mode: anonymize and rehydrate as a service at the boundary of a
 * sandboxed agent. The platform calls the service to anonymize data entering
 * the sandbox and to rehydrate what leaves it. The PII map, the key and
 * credential values stay with the service; the sandbox only sees placeholders.
 *
 * The handler takes and returns web-standard Request/Response objects, so it
 * runs under Node's http module (see `rehydra serve`), Bun, Deno or a worker.
 */

import type { AnonymizerConfig } from "../core/anonymizer.js";
import { CredentialStore, type CredentialConfig, type CredentialUseEvent } from "../core/credentials.js";
import type { KeyProvider } from "../crypto/index.js";
import { AnonymizerSessionImpl } from "../storage/session-base.js";
import type { PIIStorageProvider } from "../storage/types.js";
import { DEFAULT_TAG_FORMAT, NER_PII_TYPES, PIIType, type AnonymizationPolicy, type CustomIdPattern } from "../types/index.js";
import { buildPIISystemInstruction } from "../proxy/system-instruction.js";
import { createRehydraFetch } from "../proxy/rehydra-fetch.js";
import { DEFAULT_FORWARD_HEADERS } from "../proxy/rehydra-proxy.js";
import { walkJson } from "../utils/json-walk.js";
import { PatternBudgetError } from "../recognizers/custom-id.js";

/** A model provider the server forwards a session's requests to. */
export interface ProxyUpstream {
  /** Base URL. The path after `/proxy/{name}` and the query are appended to it. */
  url: string;
  /**
   * The provider's API format. "auto" tells by URL and headers and falls back
   * to OpenAI's.
   * @default "auto"
   */
  provider?: "openai" | "anthropic" | "auto";
  /**
   * Request headers passed on to the provider: a list of names, or "all" for
   * every header except the hop-by-hop ones and the server's own token.
   * Default: authorization, content-type, x-api-key, anthropic-version,
   * anthropic-beta, openai-organization, openai-project.
   */
  forwardHeaders?: string[] | "all";
}

export interface RehydraServerConfig {
  /**
   * Token every /v1 request must send, as `Authorization: Bearer` or in
   * `X-Rehydra-Token`. The proxy routes take it only in `X-Rehydra-Token`:
   * there `Authorization` belongs to the provider.
   */
  token: string;
  /**
   * Providers reachable under `/v1/sessions/{id}/proxy/{name}/…`, by name.
   * A request sent there is anonymized with the session's map on the way out
   * and rehydrated on the way back, so the model traffic of a session shares
   * its placeholders with the anonymize and rehydrate calls.
   */
  upstreams?: Record<string, ProxyUpstream>;
  keyProvider: KeyProvider;
  /**
   * Where session PII maps live. Calls for one session are serialized within
   * this process; don't point several server processes at the same store.
   */
  piiStorageProvider: PIIStorageProvider;
  /** Anonymizer options: NER, secrets, server-wide credentials, tag format, ... */
  anonymizer?: Omit<AnonymizerConfig, "keyProvider" | "piiStorageProvider">;
  /** Default locale for anonymize calls that don't send one. */
  locale?: string;
  /** Tools whose outbound arguments keep their placeholders. `*` matches any characters. */
  redactTools?: string[];
  /** Largest accepted request body in bytes (default: 8 MiB). */
  maxBodyBytes?: number;
  /**
   * Milliseconds a request's own rules and dictionaries may take in all its
   * texts (default: 5000). Past that it is refused with a 422 naming the
   * rule that ran out, since one org's patterns would otherwise hold up
   * every request behind them.
   */
  rulesBudgetMs?: number;
  /** Called after each request. Carries types and counts, never values. */
  onRequest?: (info: ServerRequestInfo) => void;
}

export interface ServerRequestInfo {
  method: string;
  route:
    | "healthz" | "instruction" | "anonymize" | "rehydrate" | "credentials" | "delete"
    | "proxy" | "stats" | "forget" | "unknown";
  status: number;
  countsByType?: Record<string, number>;
}

export interface RehydraServer {
  /** Loads the NER model and credentials. Call before serving to fail at startup. */
  initialize(): Promise<void>;
  handle(request: Request): Promise<Response>;
  dispose(): Promise<void>;
}

class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

const SESSION_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const UPSTREAM_NAME = /^[A-Za-z0-9._-]{1,64}$/;
const PROXY_PATH = /^\/v1\/sessions\/([^/]+)\/proxy\/([^/]+)(\/.*)?$/;
const TOKEN_HEADER = "x-rehydra-token";
const POLICY_HEADER = "x-rehydra-policy";
/** Never passed on: they describe this hop. So is every `x-rehydra-` header, which is ours. */
const HOP_HEADERS = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
  "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding",
]);
const notForwarded = (header: string): boolean => {
  const name = header.toLowerCase();
  return HOP_HEADERS.has(name) || name.startsWith("x-rehydra-");
};
const ALL_TYPES = new Set<string>(Object.values(PIIType));

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function toolPattern(pattern: string): RegExp {
  const source = pattern.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*");
  return new RegExp(`^${source}$`, "i");
}

async function digest(value: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
}

/** Compares hashes so the time taken doesn't depend on where the strings differ. */
async function tokenMatches(given: string, expected: string): Promise<boolean> {
  const [a, b] = await Promise.all([digest(given), digest(expected)]);
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i]! ^ b[i]!;
  return difference === 0;
}

async function readJson(request: Request, maxBytes: number): Promise<Record<string, unknown>> {
  const contentType = request.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    throw new HttpError(415, "Send a JSON body with Content-Type: application/json");
  }
  const reader = request.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (reader !== undefined) {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel();
        throw new HttpError(413, `Request body is larger than ${maxBytes} bytes`);
      }
      chunks.push(value);
    }
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  let body: unknown;
  try {
    body = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new HttpError(400, "Request body is not valid JSON");
  }
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new HttpError(400, "Request body must be a JSON object");
  }
  return body as Record<string, unknown>;
}

/** Exactly one of `text` (a string) or `json` (any JSON value). */
function payload(body: Record<string, unknown>): { text: string } | { json: unknown } {
  const hasText = "text" in body;
  const hasJson = "json" in body;
  if (hasText === hasJson) throw new HttpError(400, "Send exactly one of text or json");
  if (hasText) {
    if (typeof body.text !== "string") throw new HttpError(400, "text must be a string");
    return { text: body.text };
  }
  return { json: body.json };
}

function optionalString(body: Record<string, unknown>, key: string): string | undefined {
  const value = body[key];
  if (value === undefined) return undefined;
  if (typeof value !== "string") throw new HttpError(400, `${key} must be a string`);
  return value;
}

function stringList(value: unknown, key: string): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new HttpError(400, `${key} must be an array of strings`);
  }
  return value;
}

function knownTypes(types: string[]): PIIType[] {
  const unknown = types.filter((type) => !ALL_TYPES.has(type));
  if (unknown.length > 0) throw new HttpError(400, `Unknown PII types: ${unknown.join(", ")}`);
  return types as PIIType[];
}

/**
 * A per-call policy (credentials are always on): only the listed `types`, or
 * everything the server detects by default except `skipTypes`.
 */
function typesPolicy(
  types: string[] | undefined,
  skipTypes: string[] | undefined,
  defaults: AnonymizationPolicy,
): Partial<AnonymizationPolicy> | undefined {
  if (types !== undefined && skipTypes !== undefined) {
    throw new HttpError(400, "Send types or skipTypes, not both");
  }
  if (types !== undefined) {
    const selected = new Set(knownTypes(types));
    return {
      enabledTypes: selected,
      regexEnabledTypes: selected,
      nerEnabledTypes: new Set(NER_PII_TYPES.filter((type) => selected.has(type))),
    };
  }
  if (skipTypes !== undefined) {
    const skipped = new Set(knownTypes(skipTypes));
    const without = (set: Set<PIIType>): Set<PIIType> => new Set([...set].filter((type) => !skipped.has(type)));
    return {
      enabledTypes: without(defaults.enabledTypes),
      regexEnabledTypes: without(defaults.regexEnabledTypes),
      nerEnabledTypes: without(defaults.nerEnabledTypes),
    };
  }
  return undefined;
}

/** Limits on what one policy may carry: it is read for every request. */
export const POLICY_LIMITS = {
  rules: 100,
  patternLength: 4_096,
  nameLength: 100,
  dictionaries: 50,
  terms: 5_000,
  termLength: 200,
  allowTerms: 1_000,
};

/** Whether this process runs V8's linear-time regexp engine, RegExp's `l` flag. */
export function linearRegExpAvailable(): boolean {
  try {
    // eslint-disable-next-line no-invalid-regexp -- `l` is V8's linear engine, which serve turns on
    new RegExp("a", "l");
    return true;
  } catch {
    return false;
  }
}

function policyObjects(value: unknown, key: string, limit: number): Record<string, unknown>[] {
  if (!Array.isArray(value) || !value.every((item) => item !== null && typeof item === "object" && !Array.isArray(item))) {
    throw new HttpError(400, `${key} must be an array of objects`);
  }
  if (value.length > limit) throw new HttpError(400, `At most ${limit} ${key}`);
  return value as Record<string, unknown>[];
}

function policyName(item: Record<string, unknown>, key: string, index: number): string {
  const name = item.name;
  if (name === undefined) return `${key} ${index + 1}`;
  if (typeof name !== "string" || name === "" || name.length > POLICY_LIMITS.nameLength) {
    throw new HttpError(400, `${key} ${index + 1}: name must be a string of 1 to ${POLICY_LIMITS.nameLength} characters`);
  }
  return name;
}

function policyType(item: Record<string, unknown>, name: string): PIIType {
  if (typeof item.type !== "string") throw new HttpError(400, `${name}: type must be a string`);
  return knownTypes([item.type])[0]!;
}

/**
 * Rules are regular expressions an org's admins write. They run on the linear
 * engine only, so no pattern can take longer than linear time on any text;
 * one the engine can't run (backreferences, lookarounds, the `i` and `u`
 * flags, large counted repetitions) is refused, naming the rule.
 */
function compileRules(value: unknown): CustomIdPattern[] {
  const rules = policyObjects(value, "rules", POLICY_LIMITS.rules);
  if (rules.length > 0 && !linearRegExpAvailable()) {
    throw new HttpError(501, "Rules need V8's linear regexp engine (--enable-experimental-regexp-engine), which this process doesn't run");
  }
  return rules.map((rule, index) => {
    const name = policyName(rule, "rule", index);
    const type = policyType(rule, name);
    const source = rule.pattern;
    if (typeof source !== "string" || source === "" || source.length > POLICY_LIMITS.patternLength) {
      throw new HttpError(400, `${name}: pattern must be a string of 1 to ${POLICY_LIMITS.patternLength} characters`);
    }
    let pattern: RegExp;
    try {
      // eslint-disable-next-line no-invalid-regexp -- `l` is V8's linear engine, which serve turns on
      pattern = new RegExp(source, "gl");
    } catch (error) {
      throw new HttpError(400, `${name}: ${error instanceof Error ? error.message : String(error)}`);
    }
    // eslint-disable-next-line no-invalid-regexp -- `l` is V8's linear engine, which serve turns on
    if (new RegExp(source, "l").test("")) throw new HttpError(400, `${name}: the pattern matches empty text`);
    return { name, pattern, type };
  });
}

const SYNTAX = /[\\^$.*+?()[\]{}|/]/g;
const WORD = /^[\p{L}\p{M}\p{N}_]$/u;
const NOT_WORD_BEFORE = "(?<![\\p{L}\\p{M}\\p{N}_])";
const NOT_WORD_AFTER = "(?![\\p{L}\\p{M}\\p{N}_])";

/**
 * A dictionary is a list of terms of one type, matched as they are written
 * except for case, and only as whole words where a term starts or ends with a
 * letter or digit. The expression is built here from escaped literals, so it
 * runs on the ordinary engine (which knows Unicode case and letters) without
 * any repetition an admin could write.
 *
 * The terms are written as a tree of their shared beginnings (`termTree`):
 * a flat alternation with a lookaround around each term tries every term at
 * every position, which for a few thousand terms takes seconds on a long text.
 */
function compileDictionaries(value: unknown): CustomIdPattern[] {
  const dictionaries = policyObjects(value, "dictionaries", POLICY_LIMITS.dictionaries);
  let total = 0;
  const patterns: CustomIdPattern[] = [];
  dictionaries.forEach((dictionary, index) => {
    const name = policyName(dictionary, "dictionary", index);
    const type = policyType(dictionary, name);
    const given = stringList(dictionary.terms, `${name}: terms`) ?? [];
    const terms = [...new Set(given.map((term) => term.trim()).filter((term) => term !== ""))];
    for (const term of terms) {
      if (term.length > POLICY_LIMITS.termLength) {
        throw new HttpError(400, `${name}: terms are at most ${POLICY_LIMITS.termLength} characters`);
      }
    }
    total += terms.length;
    if (total > POLICY_LIMITS.terms) throw new HttpError(400, `At most ${POLICY_LIMITS.terms} terms in all dictionaries`);
    if (terms.length === 0) return;
    patterns.push({ name, pattern: new RegExp(termTree(terms), "giu"), type });
  });
  return patterns;
}

interface TermNode {
  char: string;
  end: boolean;
  next: Map<string, TermNode>;
}

/**
 * The expression for a set of terms, as a tree of their characters: at each
 * point the longer terms are tried before one that ends there, so the longest
 * term that matches wins, as it would in an alternation sorted longest first.
 * Characters that differ only in case share a branch where lower case maps
 * them to one character, so a shorter term written in other case doesn't win
 * over a longer one.
 */
function termTree(terms: readonly string[]): string {
  const root: TermNode = { char: "", end: false, next: new Map() };
  for (const term of terms) {
    let node = root;
    for (const char of term) {
      const key = caseKey(char);
      let next = node.next.get(key);
      if (next === undefined) {
        next = { char, end: false, next: new Map() };
        node.next.set(key, next);
      }
      node = next;
    }
    node.end = true;
  }
  const branch = (node: TermNode): string => node.char.replace(SYNTAX, "\\$&") + rest(node);
  const rest = (node: TermNode): string => {
    const longer = [...node.next.values()].map(branch);
    const ends = WORD.test(node.char) ? NOT_WORD_AFTER : "";
    if (longer.length === 0) return ends;
    const on = longer.length === 1 ? longer[0]! : `(?:${longer.join("|")})`;
    return node.end ? `(?:${on}|${ends})` : on;
  };
  const words: string[] = [];
  const others: string[] = [];
  for (const node of root.next.values()) (WORD.test(node.char) ? words : others).push(branch(node));
  const starts = [...others];
  if (words.length > 0) starts.unshift(NOT_WORD_BEFORE + (words.length === 1 ? words[0]! : `(?:${words.join("|")})`));
  return `(?:${starts.join("|")})`;
}

/** One character's key in the tree: its lower case when that is one character and maps back. */
function caseKey(char: string): string {
  const lower = char.toLowerCase();
  return [...lower].length === 1 && char.toUpperCase().toLowerCase() === lower ? lower : char;
}

/** Compiled rules and dictionaries by what was sent: the same policy comes with every request of an org. */
const compiled = new Map<string, CustomIdPattern[]>();
const COMPILED_KEPT = 64;

function compilePatterns(rules: unknown, dictionaries: unknown): CustomIdPattern[] {
  const key = JSON.stringify([rules ?? null, dictionaries ?? null]);
  const known = compiled.get(key);
  if (known !== undefined) return known;
  const patterns = [
    ...(rules === undefined ? [] : compileRules(rules)),
    ...(dictionaries === undefined ? [] : compileDictionaries(dictionaries)),
  ];
  if (compiled.size >= COMPILED_KEPT) compiled.delete(compiled.keys().next().value!);
  compiled.set(key, patterns);
  return patterns;
}

const POLICY_KEYS = new Set(["types", "skipTypes", "rules", "dictionaries", "allowTerms"]);

/**
 * The policy an object names: `types` or `skipTypes`, plus an org's own
 * `rules` (`[{name, pattern, type}]`), `dictionaries` (`[{name, type,
 * terms}]`) and `allowTerms` (values never hidden, compared whole and
 * regardless of case). Undefined when it names none of them.
 */
function requestPolicy(
  body: Record<string, unknown>,
  defaults: AnonymizationPolicy,
  rulesBudgetMs: number,
): Partial<AnonymizationPolicy> | undefined {
  if (![...POLICY_KEYS].some((key) => body[key] !== undefined)) return undefined;
  const policy: Partial<AnonymizationPolicy> =
    typesPolicy(stringList(body.types, "types"), stringList(body.skipTypes, "skipTypes"), defaults) ?? {};
  if (body.rules !== undefined || body.dictionaries !== undefined) {
    const patterns = compilePatterns(body.rules, body.dictionaries);
    // A rule's type is found by these patterns even where the server finds
    // it only by name detection (people, organizations, places), unless the
    // policy leaves the type out altogether.
    const enabled = policy.enabledTypes ?? defaults.enabledTypes;
    const regex = new Set(policy.regexEnabledTypes ?? defaults.regexEnabledTypes);
    for (const { type } of patterns) if (enabled.has(type)) regex.add(type);
    policy.regexEnabledTypes = regex;
    policy.customIdPatterns = [...defaults.customIdPatterns, ...patterns];
    policy.customIdBudget = { remainingMs: rulesBudgetMs, totalMs: rulesBudgetMs };
  }
  if (body.allowTerms !== undefined) {
    const terms = stringList(body.allowTerms, "allowTerms")!;
    if (terms.length > POLICY_LIMITS.allowTerms) throw new HttpError(400, `At most ${POLICY_LIMITS.allowTerms} allowTerms`);
    if (terms.some((term) => term.length > POLICY_LIMITS.termLength)) {
      throw new HttpError(400, `allowTerms are at most ${POLICY_LIMITS.termLength} characters`);
    }
    policy.allowlistTerms = new Set([
      ...defaults.allowlistTerms,
      ...terms.map((term) => term.toLowerCase().trim()).filter((term) => term !== ""),
    ]);
  }
  return policy;
}

/** The policy a request names in its `X-Rehydra-Policy` header (see requestPolicy). */
function headerPolicy(
  request: Request,
  defaults: AnonymizationPolicy,
  rulesBudgetMs: number,
): Partial<AnonymizationPolicy> | undefined {
  const header = request.headers.get(POLICY_HEADER);
  if (header === null) return undefined;
  // A header's bytes are read as Latin-1, so UTF-8 in it arrives as other
  // characters ("Müller" as "MÃ¼ller") and a term in it would never match.
  // JSON's \u escapes say any character in ASCII.
  if (/[^\t -~]/.test(header)) {
    throw new HttpError(400, "X-Rehydra-Policy must be ASCII: write other characters as \\u escapes");
  }
  let value: unknown;
  try {
    value = JSON.parse(header);
  } catch {
    throw new HttpError(400, "X-Rehydra-Policy must be JSON");
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new HttpError(400, "X-Rehydra-Policy must be a JSON object");
  }
  const body = value as Record<string, unknown>;
  // A key this server doesn't know is refused, never ignored: a policy that
  // asks for more hidden than it gets must not pass quietly.
  const unknown = Object.keys(body).filter((key) => !POLICY_KEYS.has(key));
  if (unknown.length > 0) throw new HttpError(400, `X-Rehydra-Policy: unknown keys ${unknown.join(", ")}`);
  return requestPolicy(body, defaults, rulesBudgetMs);
}

function addCounts(target: Record<string, number>, counts: Record<string, number>): void {
  for (const [type, count] of Object.entries(counts)) {
    if (count > 0) target[type] = (target[type] ?? 0) + count;
  }
}

/**
 * Creates the server-mode request handler.
 *
 * | Route | Purpose |
 * |---|---|
 * | `GET /healthz` | 200 once initialized (no token needed) |
 * | `GET /v1/sessions/{id}/instruction` | System instruction for the sandboxed model, listing its credentials |
 * | `POST /v1/sessions/{id}/anonymize` | `{ text } \| { json }`, optional `locale`, `types` |
 * | `POST /v1/sessions/{id}/rehydrate` | `{ text } \| { json }` with `caller: "display"` or `caller: "tool"`, `tool`, optional `target` |
 * | `PUT /v1/sessions/{id}/credentials/{name}` | Adds a credential for one session; write-only |
 * | `DELETE /v1/sessions/{id}` | Drops the session's PII map and credentials |
 * | `GET /v1/sessions/{id}/stats` | How many different values the session holds, by type. Never values |
 * | `POST /v1/sessions/{id}/forget` | `{ values, contains? }`: removes these values from the session's map |
 * | `* /v1/sessions/{id}/proxy/{upstream}/…` | Forwards to a configured provider: anonymized out, rehydrated back |
 */
export function createRehydraServer(config: RehydraServerConfig): RehydraServer {
  if (config.token.length < 16) {
    throw new Error("Server token must be at least 16 characters");
  }
  const maxBodyBytes = config.maxBodyBytes ?? 8 * 1024 * 1024;
  const rulesBudgetMs = config.rulesBudgetMs ?? 5000;
  const tagFormat = config.anonymizer?.tagFormat ?? DEFAULT_TAG_FORMAT;
  const redactTools = (config.redactTools ?? []).map(toolPattern);
  const onCredentialUse = config.anonymizer?.onCredentialUse;
  const upstreams = new Map<string, ProxyUpstream & { base: URL }>();
  for (const [name, upstream] of Object.entries(config.upstreams ?? {})) {
    if (!UPSTREAM_NAME.test(name)) {
      throw new Error(`Upstream names use letters, digits, '.', '_' and '-' (at most 64): ${name}`);
    }
    let base: URL;
    try {
      base = new URL(upstream.url);
    } catch {
      throw new Error(`Upstream ${name} needs an absolute URL`);
    }
    if (base.protocol !== "http:" && base.protocol !== "https:") {
      throw new Error(`Upstream ${name} must be an http or https URL`);
    }
    upstreams.set(name, { ...upstream, base });
  }
  // The proxy routes and the anonymize and rehydrate calls share one
  // anonymizer, and with it one name model and one set of credentials.
  const rehydraFetch = createRehydraFetch({
    anonymizer: config.anonymizer,
    keyProvider: config.keyProvider,
    piiStorageProvider: config.piiStorageProvider,
    locale: config.locale,
  });
  const anonymizer = rehydraFetch.anonymizer;
  const sessionCredentials = new Map<string, { configs: Record<string, CredentialConfig>; store: CredentialStore }>();
  let initialized = false;

  function session(id: string): AnonymizerSessionImpl {
    return new AnonymizerSessionImpl(anonymizer, id, config.piiStorageProvider, config.keyProvider);
  }

  async function putCredential(id: string, name: string, body: Record<string, unknown>): Promise<void> {
    if (anonymizer.credentialStore?.has(name) === true) {
      throw new HttpError(409, `A server-wide credential is already named ${name}`);
    }
    // Only inline values: an HTTP client must not make the server read its env or files.
    const password = body.password;
    if (typeof password !== "string" || password === "") throw new HttpError(400, "password must be a non-empty string");
    const credential: CredentialConfig = { password };
    const username = optionalString(body, "username");
    const description = optionalString(body, "description");
    const tools = stringList(body.tools, "tools");
    const hosts = stringList(body.hosts, "hosts");
    if (username !== undefined) credential.username = username;
    if (description !== undefined) credential.description = description;
    if (tools !== undefined) credential.tools = tools;
    if (hosts !== undefined) credential.hosts = hosts;

    const configs = { ...sessionCredentials.get(id)?.configs, [name]: credential };
    let store: CredentialStore;
    try {
      store = new CredentialStore(configs, { tagFormat, onUse: onCredentialUse });
      await store.load(() => Promise.reject(new Error("files are not allowed")));
    } catch (error) {
      throw new HttpError(400, error instanceof Error ? error.message : String(error));
    }
    sessionCredentials.set(id, { configs, store });
  }

  async function anonymize(
    id: string,
    body: Record<string, unknown>,
    fromHeader: Partial<AnonymizationPolicy> | undefined,
  ): Promise<{ response: unknown; countsByType: Record<string, number> }> {
    const input = payload(body);
    const locale = optionalString(body, "locale") ?? config.locale;
    // What the body says wins over the header
    const policy = requestPolicy(body, anonymizer.getDefaultPolicy(), rulesBudgetMs) ?? fromHeader;
    const store = sessionCredentials.get(id)?.store;
    const target = session(id);
    const countsByType: Record<string, number> = {};
    const one = async (text: string): Promise<string> => {
      let value = text;
      if (store !== undefined) {
        const masked = store.mask(value);
        value = masked.text;
        addCounts(countsByType, masked.countsByType);
      }
      // The anonymizer is the proxy routes' too, which mask placeholders
      // already in a request. Here the text can hold the session's own
      // credential placeholders, just put in by the store above.
      const result = await target.anonymize(value, locale, { ...policy, maskExistingTags: false });
      addCounts(countsByType, result.stats.countsByType);
      return result.anonymizedText;
    };
    const response = "text" in input
      ? { text: await one(input.text), countsByType }
      : { json: await walkJson(input.json, one), countsByType };
    return { response, countsByType };
  }

  async function rehydrate(id: string, body: Record<string, unknown>): Promise<unknown> {
    const input = payload(body);
    const caller = body.caller;
    const target = session(id);

    if (caller === "display") {
      // Credentials are never shown; ordinary PII is restored for display.
      if (!(await target.exists())) return input;
      return "text" in input
        ? { text: await target.rehydrate(input.text) }
        : { json: await target.rehydrateJson(input.json) };
    }

    if (caller !== "tool") throw new HttpError(400, 'caller must be "display" or "tool"');
    const tool = optionalString(body, "tool");
    if (tool === undefined || tool === "") throw new HttpError(400, 'caller "tool" needs a tool name');
    const destination = optionalString(body, "target");
    if (redactTools.some((pattern) => pattern.test(tool))) return input;

    const argumentsText = "text" in input ? input.text : JSON.stringify(input.json) ?? "";
    const store = sessionCredentials.get(id)?.store;
    const restore = await target.toolCallRehydrator(
      {
        name: tool,
        // The target counts as a host the call goes to.
        arguments: destination === undefined ? argumentsText : `${argumentsText}\n${destination}`,
      },
      { credentials: store === undefined ? [] : [store] },
    );
    return "text" in input
      ? { text: restore(input.text) }
      : { json: await walkJson(input.json, (s) => Promise.resolve(restore(s))) };
  }

  /** Forwards a session's request to a provider: anonymized out, rehydrated back. */
  async function proxy(id: string, name: string, rest: string, url: URL, request: Request): Promise<Response> {
    const upstream = upstreams.get(name);
    if (upstream === undefined) throw new HttpError(404, `No upstream is named ${name}`);

    const target = new URL(upstream.base.href.replace(/\/+$/, "") + rest + url.search);
    // The path a caller sends can't lead away from the configured provider
    if (target.origin !== upstream.base.origin || !target.pathname.startsWith(upstream.base.pathname.replace(/\/+$/, ""))) {
      throw new HttpError(400, "The path leaves the upstream");
    }

    const headers = new Headers();
    if (upstream.forwardHeaders === "all") {
      request.headers.forEach((value, header) => {
        if (!notForwarded(header)) headers.set(header, value);
      });
    } else {
      for (const header of upstream.forwardHeaders ?? DEFAULT_FORWARD_HEADERS) {
        const value = request.headers.get(header);
        if (value !== null && !notForwarded(header)) headers.set(header, value);
      }
    }
    // The body is read and changed on the way back, so it must come uncompressed
    headers.set("accept-encoding", "identity");

    const hasBody = request.method !== "GET" && request.method !== "HEAD" && request.body !== null;
    return rehydraFetch(target, {
      method: request.method,
      headers,
      signal: request.signal,
      ...(hasBody ? { body: request.body, duplex: "half" } : {}),
      rehydra: {
        sessionId: id,
        provider: upstream.provider ?? "auto",
        policy: headerPolicy(request, anonymizer.getDefaultPolicy(), rulesBudgetMs),
      },
    } as Parameters<typeof rehydraFetch>[1]);
  }

  async function route(request: Request): Promise<{ response: Response; info: Omit<ServerRequestInfo, "status" | "method"> }> {
    const url = new URL(request.url);
    const parts = url.pathname.split("/").filter((part) => part !== "");

    if (parts.length === 1 && parts[0] === "healthz") {
      if (request.method !== "GET") throw new HttpError(405, "Use GET");
      return {
        response: initialized ? json(200, { status: "ok" }) : json(503, { status: "starting" }),
        info: { route: "healthz" },
      };
    }

    if (parts[0] !== "v1" || parts[1] !== "sessions" || parts.length < 3) {
      throw new HttpError(404, "Not found");
    }
    // On a proxy route Authorization is the provider's, so the server's token
    // comes in its own header there; elsewhere either works.
    const proxied = PROXY_PATH.exec(url.pathname);
    const authorization = request.headers.get("authorization") ?? "";
    const given =
      request.headers.get(TOKEN_HEADER) ??
      (proxied === null && authorization.startsWith("Bearer ") ? authorization.slice(7) : "");
    if (!(await tokenMatches(given, config.token))) {
      throw new HttpError(401, proxied === null ? "Missing or wrong bearer token" : "Missing or wrong X-Rehydra-Token");
    }
    if (!initialized) await server.initialize();

    const id = decodeURIComponent(parts[2]!);
    if (!SESSION_ID.test(id)) throw new HttpError(400, "Session IDs use letters, digits, '.', '_', ':' and '-' (at most 128)");
    const action = parts[3];

    if (proxied !== null) {
      const response = await proxy(id, decodeURIComponent(proxied[2]!), proxied[3] ?? "", url, request);
      return { response, info: { route: "proxy" } };
    }

    if (parts.length === 3) {
      if (request.method !== "DELETE") throw new HttpError(405, "Use DELETE");
      await session(id).delete();
      sessionCredentials.delete(id);
      return { response: new Response(null, { status: 204 }), info: { route: "delete" } };
    }
    if (parts.length === 4 && action === "instruction") {
      if (request.method !== "GET") throw new HttpError(405, "Use GET");
      const credentials = [
        ...(anonymizer.credentialStore?.describe() ?? []),
        ...(sessionCredentials.get(id)?.store.describe() ?? []),
      ];
      return {
        response: json(200, {
          instruction: buildPIISystemInstruction(tagFormat, credentials, { semantic: anonymizer.semanticMasking }),
        }),
        info: { route: "instruction" },
      };
    }
    if (parts.length === 4 && action === "anonymize") {
      if (request.method !== "POST") throw new HttpError(405, "Use POST");
      const { response, countsByType } = await anonymize(
        id,
        await readJson(request, maxBodyBytes),
        headerPolicy(request, anonymizer.getDefaultPolicy(), rulesBudgetMs),
      );
      return { response: json(200, response), info: { route: "anonymize", countsByType } };
    }
    if (parts.length === 4 && action === "rehydrate") {
      if (request.method !== "POST") throw new HttpError(405, "Use POST");
      return { response: json(200, await rehydrate(id, await readJson(request, maxBodyBytes))), info: { route: "rehydrate" } };
    }
    if (parts.length === 4 && action === "stats") {
      if (request.method !== "GET") throw new HttpError(405, "Use GET");
      const values = await session(id).valueCounts();
      const total = Object.values(values).reduce((sum, count) => sum + count, 0);
      return { response: json(200, { values, total }), info: { route: "stats" } };
    }
    if (parts.length === 4 && action === "forget") {
      if (request.method !== "POST") throw new HttpError(405, "Use POST");
      const body = await readJson(request, maxBodyBytes);
      const values = stringList(body.values, "values");
      if (values === undefined || values.length === 0) throw new HttpError(400, "values must be a non-empty array of strings");
      if (body.contains !== undefined && typeof body.contains !== "boolean") throw new HttpError(400, "contains must be a boolean");
      const forgotten = await session(id).forget(values, { contains: body.contains === true });
      return { response: json(200, { forgotten }), info: { route: "forget" } };
    }
    if (parts.length === 5 && action === "credentials") {
      if (request.method !== "PUT") throw new HttpError(405, "Use PUT");
      await putCredential(id, decodeURIComponent(parts[4]!), await readJson(request, maxBodyBytes));
      return { response: new Response(null, { status: 204 }), info: { route: "credentials" } };
    }
    throw new HttpError(404, "Not found");
  }

  const server: RehydraServer = {
    async initialize(): Promise<void> {
      if (initialized) return;
      await anonymizer.initialize();
      initialized = true;
    },

    async handle(request: Request): Promise<Response> {
      let response: Response;
      let info: Omit<ServerRequestInfo, "status" | "method"> = { route: "unknown" };
      try {
        ({ response, info } = await route(request));
      } catch (error) {
        const status = error instanceof HttpError ? error.status : error instanceof PatternBudgetError ? 422 : 500;
        const message = error instanceof Error ? error.message : "Internal error";
        response = json(status, { error: { message } });
      }
      config.onRequest?.({ method: request.method, status: response.status, ...info });
      return response;
    },

    async dispose(): Promise<void> {
      sessionCredentials.clear();
      await anonymizer.dispose();
      initialized = false;
    },
  };
  return server;
}

export type { CredentialUseEvent };
