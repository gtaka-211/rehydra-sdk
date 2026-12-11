/**
 * Default system instruction for PII placeholder handling.
 *
 * Injected into the system prompt when anonymization produces PII replacements,
 * telling the model to treat PII placeholders as opaque pass-through values.
 *
 * Shared between the proxy layer and the OpenCode plugin.
 */

import type { TagFormat } from "../types/index.js";
import { DEFAULT_TAG_FORMAT, PIIType } from "../types/index.js";
import type { CredentialDescription } from "../core/credentials.js";
import { generateTag } from "../pipeline/tagger.js";

/** How the client treats what the model writes. */
export interface PIISystemInstructionOptions {
  /**
   * Whether the model's replies are rehydrated before anyone reads them, as
   * the proxy and the server do. Default true. OpenCode 2 has no hook for
   * the text of a reply, so its plugin sets false and placeholders stay in
   * replies.
   */
  repliesRehydrated?: boolean;
  /**
   * Whether placeholders carry semantic attributes (a person's gender, a
   * place's scope), which the instruction then explains. Default false.
   */
  semantic?: boolean;
}

/**
 * Builds a system instruction string using the configured tag format.
 * When credentials are given, the instruction also lists them by name.
 */
export function buildPIISystemInstruction(
  tagFormat: TagFormat = DEFAULT_TAG_FORMAT,
  credentials: readonly CredentialDescription[] = [],
  options: PIISystemInstructionOptions = {},
): string {
  const replies = options.repliesRehydrated ?? true;
  const keyword = tagFormat.keyword ?? "PII";
  const exampleTag = `${tagFormat.open}${keyword} type="..." id="..."${tagFormat.close}`;
  const emailTag = `${tagFormat.open}${keyword} type="EMAIL" id="1"${tagFormat.close}`;

  const instruction = [
    `Some values in this conversation have been replaced with PII placeholders like ${exampleTag}.`,
    "These are real values that have been masked for privacy during transit.",
    replies
      ? "They are rehydrated (replaced with the original values) in commands and tool calls before they run locally, and in your replies before anyone reads them."
      : "They will be automatically rehydrated (replaced with the original values) before any command is executed locally.",
    "IMPORTANT: Treat these placeholders exactly like real values.",
    "Do NOT try to resolve, decode, remove, or work around them.",
    replies ? "Use them as-is in commands, code, tool calls and replies." : "Use them as-is in commands, code, and tool calls.",
    `For example, if a user message contains ${emailTag}, pass that exact placeholder as the email argument in any tool call.`,
    // A model that takes the gender for a fact writes "Frau" to a man whose
    // name is usually a woman's; one that reorders the attributes breaks the
    // placeholder.
    ...(options.semantic === true
      ? [
          "Some placeholders also carry a gender or scope attribute: a guess from the name, for grammar only, so a form of address or pronoun in the conversation wins over it. Copy a placeholder whole, its attributes in the same order.",
        ]
      : []),
    // Without the next lines a model takes the quotes inside a placeholder for
    // a broken JSON string, re-reads the correct file it just wrote and tries
    // to repair it, for many turns.
    "A placeholder is a single token: the quotes and brackets inside it are part of it, not of the JSON, shell command or code around it.",
    "Write it unchanged wherever the value belongs, also inside a quoted string, and never escape it.",
    "What you write with placeholders is stored with the real values, correctly escaped where a tool call needs it.",
    "Do not re-read, validate or repair a file or command only because it contains placeholders.",
    // Without the next line a model asked for a value it holds as a
    // placeholder (an account number in a document it just read, a place the
    // user named) answers that the value is masked, or asks for it again,
    // instead of writing the placeholder its reader would see restored. It
    // speaks only of values that appear as placeholders: a value nobody gave
    // must not be answered with the placeholder of another one.
    ...(replies
      ? [
          "Whoever reads your reply sees the real values: when you are asked for a value that appears here as a placeholder, or refer to one, write that placeholder where the value belongs instead of saying that the value is masked, hidden or unavailable, or asking for it again.",
        ]
      : []),
    "You cannot see the value behind a placeholder, so do not guess it, and never write a placeholder for a value other than the one it stands for; if a task needs its content (its spelling, a part of it, a calculation), say that the value is masked.",
    "The rehydration layer handles the rest.",
  ].join(" ");

  const credentialSection = buildCredentialInstruction(tagFormat, credentials, options);
  return credentialSection === "" ? instruction : `${instruction}\n\n${credentialSection}`;
}

/**
 * Lists configured credentials by name, description and placeholder. Never
 * includes values. Returns an empty string when there are none.
 */
export function buildCredentialInstruction(
  tagFormat: TagFormat = DEFAULT_TAG_FORMAT,
  credentials: readonly CredentialDescription[] = [],
  options: PIISystemInstructionOptions = {},
): string {
  if (credentials.length === 0) return "";
  const lines = credentials.map((credential) => {
    const parts = [`- ${credential.name}`];
    if (credential.description !== undefined) parts.push(`(${credential.description})`);
    const placeholders: string[] = [];
    if (credential.hasUsername) {
      placeholders.push(`username ${generateTag(PIIType.USERNAME, credential.name, undefined, tagFormat)}`);
    }
    placeholders.push(`password ${generateTag(PIIType.PASSWORD, credential.name, undefined, tagFormat)}`);
    parts.push(`: ${placeholders.join(", ")}.`);
    if (credential.tools !== undefined) parts.push(`Only works in these tools: ${credential.tools.join(", ")}.`);
    if (credential.hosts !== undefined) parts.push(`Only works for these hosts: ${credential.hosts.join(", ")}.`);
    return parts.join(" ").replace(" :", ":");
  });
  return [
    "Credentials you can use in tool calls:",
    ...lines,
    "Put these placeholders exactly as written wherever the username or password belongs in a tool call.",
    (options.repliesRehydrated ?? true)
      ? "Unlike other placeholders, their real values are filled in only inside tool calls; they never appear in your replies or in tool output."
      : "The real values are filled in only inside tool calls; they never appear in your replies or in tool output.",
  ].join("\n");
}

/**
 * Default system instruction using XML-style tag format.
 * Kept for backwards compatibility.
 */
export const DEFAULT_PII_SYSTEM_INSTRUCTION = buildPIISystemInstruction();
