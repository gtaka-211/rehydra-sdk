/**
 * Custom ID Recognizer
 * Configurable recognizer for domain-specific identifiers
 * (Case IDs, Customer IDs, File References, etc.)
 */

import { PIIType, SpanMatch, DetectionSource, CustomIdPattern, PatternBudget } from '../types/index.js';
import type { Recognizer } from './base.js';

/**
 * Matching ran out of the time its request had (PatternBudget). Each search
 * is linear on the linear engine, but a pattern that finds many short
 * matches after scanning far (x(.*b)? on a long line) searches again from
 * each, and a server reads every request in one thread.
 */
export class PatternBudgetError extends Error {
  constructor(readonly pattern: string, readonly totalMs: number) {
    super(`${pattern}: the patterns took more than ${totalMs / 1000} s on this text`);
    this.name = 'PatternBudgetError';
  }
}

/**
 * Creates a custom ID recognizer from patterns defined in policy.
 * It registers under its first pattern's type; each match keeps its
 * pattern's type, and the registry checks that type against the policy.
 */
export function createCustomIdRecognizer(patterns: CustomIdPattern[], budget?: PatternBudget): Recognizer {
  return {
    type: patterns[0]?.type ?? PIIType.CASE_ID,
    name: 'Custom ID',
    defaultConfidence: 0.9,

    find(text: string): SpanMatch[] {
      const matches: SpanMatch[] = [];
      const seen = new Set<string>();
      const started = performance.now();
      // Checked before each search, so one search past the end is the most
      // it overruns by.
      const check = (name: string): void => {
        if (budget !== undefined && performance.now() - started > budget.remainingMs) {
          budget.remainingMs = 0;
          throw new PatternBudgetError(name, budget.totalMs);
        }
      };

      for (const patternConfig of patterns) {
        const { pattern, type, validate } = patternConfig;
        check(patternConfig.name);

        // Ensure pattern has global flag
        const globalPattern = pattern.global
          ? pattern
          : new RegExp(pattern.source, pattern.flags + 'g');

        for (const match of text.matchAll(globalPattern)) {
          check(patternConfig.name);
          if (match.index === undefined) continue;

          const idText = match[0];
          // A pattern that can match empty text finds nothing to hide there.
          if (idText === '') continue;
          const key = `${match.index}:${match.index + idText.length}`;

          if (seen.has(key)) continue;

          // Run custom validation if provided
          if (validate !== undefined && !validate(idText)) {
            continue;
          }

          seen.add(key);
          matches.push({
            type,
            start: match.index,
            end: match.index + idText.length,
            confidence: 0.9,
            source: DetectionSource.REGEX,
            text: idText,
          });
        }
      }

      if (budget !== undefined) budget.remainingMs = Math.max(0, budget.remainingMs - (performance.now() - started));
      return matches;
    },
  };
}

/**
 * Common patterns for banking/government IDs that can be used as templates
 */
export const COMMON_ID_PATTERNS: Record<string, RegExp> = {
  // German case/file reference patterns
  germanCaseId: /\b[A-Z]{2,3}[\s-]?[0-9]{4,10}[\s-]?[A-Z0-9]{0,4}\b/g,

  // Generic case number (e.g., CASE-12345, CASE-2024-001, REF-2024/00123).
  // Every segment must contain a digit so words such as "reference",
  // "filesystem" or "case-study" stay untouched.
  genericCaseNumber:
    /\b(?:CASE|FILE|REF|TICKET)[\s-]?(?=[A-Z]*\d)[A-Z0-9]{4,12}(?:[-/](?=[A-Z]*\d)[A-Z0-9]{1,12}){0,4}\b/gi,

  // Customer number patterns
  customerNumber: /\b(?:CUST|CUSTOMER|KD|KUNDEN)[\s-]?(?:NR|NO|NUM|NUMBER)?[\s-]?[0-9]{4,12}\b/gi,

  // Account reference (non-IBAN)
  accountReference: /\b(?:ACC|ACCT|KONTO)[\s-]?[0-9]{6,12}\b/gi,

  // Invoice/Order numbers
  invoiceNumber: /\b(?:INV|INVOICE|RG|RECHNUNG)[\s-]?[A-Z0-9]{4,12}\b/gi,
  orderNumber: /\b(?:ORD|ORDER|BESTELLUNG)[\s-]?[A-Z0-9]{4,12}\b/gi,

  // Policy/Contract numbers
  policyNumber: /\b(?:POL|POLICY|VERTRAG)[\s-]?[A-Z0-9]{6,15}\b/gi,

  // Social Security / Tax ID patterns (generic)
  taxIdGeneric: /\b[0-9]{2,3}[\s/-]?[0-9]{2,4}[\s/-]?[0-9]{2,4}[\s/-]?[0-9]{1,4}\b/g,
};

/**
 * Creates a standard case ID recognizer
 */
export function createCaseIdRecognizer(): Recognizer {
  return createCustomIdRecognizer([
    {
      name: 'German Case ID',
      pattern: COMMON_ID_PATTERNS['germanCaseId']!,
      type: PIIType.CASE_ID,
    },
    {
      name: 'Generic Case Number',
      pattern: COMMON_ID_PATTERNS['genericCaseNumber']!,
      type: PIIType.CASE_ID,
    },
  ]);
}

/**
 * Creates a standard customer ID recognizer
 */
export function createCustomerIdRecognizer(): Recognizer {
  return createCustomIdRecognizer([
    {
      name: 'Customer Number',
      pattern: COMMON_ID_PATTERNS['customerNumber']!,
      type: PIIType.CUSTOMER_ID,
    },
  ]);
}

/**
 * Validates that a string looks like a structured ID (not just random text)
 */
export function isStructuredId(text: string): boolean {
  // Should have at least some digits
  const digitCount = (text.match(/\d/g) ?? []).length;
  if (digitCount < 3) return false;

  // Should not be all letters or all digits
  const letterCount = (text.match(/[a-zA-Z]/g) ?? []).length;
  const totalAlphanumeric = digitCount + letterCount;

  // Most of the characters should be alphanumeric
  const cleanText = text.replace(/[\s\-_]/g, '');
  if (totalAlphanumeric / cleanText.length < 0.9) return false;

  return true;
}

