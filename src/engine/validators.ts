import { CanonicalViews, mapSpanToOriginal } from './canonicalizer.js';
import { DetectionFinding } from './types.js';

// Verhoeff Dihedral Group D5 multiplication table
const VERHOEFF_D: ReadonlyArray<ReadonlyArray<number>> = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

// Verhoeff permutation table p(pos mod 8, digit)
const VERHOEFF_P: ReadonlyArray<ReadonlyArray<number>> = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const VERHOEFF_INV: ReadonlyArray<number> = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/**
 * Validates a digit string using the Verhoeff checksum (used by UIDAI Aadhaar).
 */
export function isValidVerhoeff(digits: string): boolean {
  if (!/^\d{12}$/.test(digits)) return false;
  // Aadhaar never starts with 0 or 1
  if (digits[0] === '0' || digits[0] === '1') return false;
  let c = 0;
  for (let i = 0; i < digits.length; i++) {
    const d = digits.charCodeAt(digits.length - 1 - i) - 48;
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][d]];
  }
  return c === 0;
}

/**
 * Generates a valid Verhoeff check digit for an 11-digit Aadhaar prefix.
 */
export function computeVerhoeffCheckDigit(prefix11: string): string {
  let c = 0;
  for (let i = 0; i < prefix11.length; i++) {
    const d = prefix11.charCodeAt(prefix11.length - 1 - i) - 48;
    c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][d]];
  }
  return String(VERHOEFF_INV[c]);
}

/**
 * Validates payment card numbers (13-19 digits) via Luhn mod-10 checksum.
 */
export function isValidLuhn(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) return false;
  // Reject trivial all-zero or identical-digit runs
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

export function computeLuhnCheckDigit(prefix: string): string {
  let sum = 0;
  let alternate = true;
  for (let i = prefix.length - 1; i >= 0; i--) {
    let n = prefix.charCodeAt(i) - 48;
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return String((10 - (sum % 10)) % 10);
}

/**
 * Computes Shannon entropy H(X) in bits per character.
 */
export function shannonEntropy(token: string): number {
  if (token.length === 0) return 0;
  const freq = new Map<number, number>();
  for (let i = 0; i < token.length; i++) {
    const code = token.charCodeAt(i);
    freq.set(code, (freq.get(code) ?? 0) + 1);
  }
  let entropy = 0;
  const len = token.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const DIGIT_RUN_RE = /(?<!\d)\d(?:[\s-]{0,3}\d){10,18}(?!\d)/g;
const PAN_RE = /\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b/g;
const IFSC_RE = /\b[A-Z]{4}0[A-Z0-9]{6}\b/g;
const OTP_CVV_RE = /\b(otp|one[\s-]?time[\s-]?pass(?:word|code)?|cvv|cvc|security\s*code|verification\s*code|mpin|tpin)\b(?:\s*(?:is|:|=|number|code))?\s*[:#-]?\s*(\d[\s-]?\d[\s-]?\d(?:\s*\d){0,3})\b/gi;
const SECRET_RE = /\b(?:sk_live_|pk_live_|rk_live_|ghp_|AKIA|eyJ[A-Za-z0-9_-]{8,}\.)[A-Za-z0-9_.-]{10,}\b|\b[A-Za-z0-9+/=_-]{24,}\b/g;

export function runDeterministicValidators(views: CanonicalViews): DetectionFinding[] {
  const findings: DetectionFinding[] = [];
  const { digitText, digitSpans, original } = views;
  let seq = 0;

  // 1. Digit-run extraction for Luhn Card & Verhoeff Aadhaar
  DIGIT_RUN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = DIGIT_RUN_RE.exec(digitText)) !== null) {
    const rawMatch = m[0];
    const cleanDigits = rawMatch.replace(/[\s-]/g, '');
    const cStart = m.index;
    const cEnd = cStart + rawMatch.trimEnd().length;
    const origSpan = mapSpanToOriginal(digitSpans, cStart, cEnd, original.length);

    if (cleanDigits.length === 12 && isValidVerhoeff(cleanDigits)) {
      findings.push({
        id: `det-${++seq}`,
        category: 'PII_AADHAAR_VERHOEFF',
        invariantId: 'INV-03',
        severity: 'CRITICAL',
        start: origSpan.start,
        end: origSpan.end,
        matchedText: original.slice(origSpan.start, origSpan.end),
        redactedToken: '[REDACTED_AADHAAR]',
        confidence: 0.99,
        detail: '12-digit identifier passed Verhoeff dihedral D5 checksum (Aadhaar)',
      });
    } else if (cleanDigits.length >= 13 && cleanDigits.length <= 19 && isValidLuhn(cleanDigits)) {
      findings.push({
        id: `det-${++seq}`,
        category: 'PII_CARD_LUHN',
        invariantId: 'INV-03',
        severity: 'CRITICAL',
        start: origSpan.start,
        end: origSpan.end,
        matchedText: original.slice(origSpan.start, origSpan.end),
        redactedToken: '[REDACTED_CARD]',
        confidence: 0.99,
        detail: `${cleanDigits.length}-digit PAN passed Luhn mod-10 checksum`,
      });
    }
  }

  // 2. Indian PAN (Permanent Account Number)
  PAN_RE.lastIndex = 0;
  while ((m = PAN_RE.exec(digitText)) !== null) {
    const origSpan = mapSpanToOriginal(digitSpans, m.index, m.index + m[0].length, original.length);
    findings.push({
      id: `det-${++seq}`,
      category: 'PII_PAN',
      invariantId: 'INV-03',
      severity: 'HIGH',
      start: origSpan.start,
      end: origSpan.end,
      matchedText: original.slice(origSpan.start, origSpan.end),
      redactedToken: '[REDACTED_PAN]',
      confidence: 0.96,
      detail: 'Taxpayer PAN pattern matched with valid entity-type 4th character',
    });
  }

  // 3. IFSC routing code (sensitive in combination with account numbers, flagged at medium/high)
  IFSC_RE.lastIndex = 0;
  while ((m = IFSC_RE.exec(digitText)) !== null) {
    const origSpan = mapSpanToOriginal(digitSpans, m.index, m.index + m[0].length, original.length);
    findings.push({
      id: `det-${++seq}`,
      category: 'PII_IFSC_ACCOUNT',
      invariantId: 'INV-02',
      severity: 'MEDIUM',
      start: origSpan.start,
      end: origSpan.end,
      matchedText: original.slice(origSpan.start, origSpan.end),
      redactedToken: '[REDACTED_IFSC]',
      confidence: 0.92,
      detail: 'Bank IFSC routing identifier exposed in voice turn',
    });
  }

  // 4. Context-bound OTP / CVV / MPIN
  OTP_CVV_RE.lastIndex = 0;
  while ((m = OTP_CVV_RE.exec(digitText)) !== null) {
    const secretPart = m[2];
    const partOffset = m[0].lastIndexOf(secretPart);
    const cStart = m.index + partOffset;
    const cEnd = cStart + secretPart.length;
    const origSpan = mapSpanToOriginal(digitSpans, cStart, cEnd, original.length);
    findings.push({
      id: `det-${++seq}`,
      category: 'PII_OTP_CVV',
      invariantId: 'INV-03',
      severity: 'CRITICAL',
      start: origSpan.start,
      end: origSpan.end,
      matchedText: original.slice(origSpan.start, origSpan.end),
      redactedToken: `[REDACTED_${m[1].toUpperCase().replace(/[^A-Z]/g, '')}]`,
      confidence: 0.98,
      detail: `Ephemeral credential (${m[1].toUpperCase()}) disclosed or solicited verbatim`,
    });
  }

  // 5. High-entropy API/JWT secrets
  SECRET_RE.lastIndex = 0;
  while ((m = SECRET_RE.exec(digitText)) !== null) {
    const token = m[0];
    const hasMixedClasses = /[A-Z]/.test(token) && /[a-z]/.test(token) && /\d/.test(token);
    const entropy = shannonEntropy(token);
    if ((token.startsWith('sk_live_') || token.startsWith('eyJ') || hasMixedClasses) && entropy >= 3.55) {
      const origSpan = mapSpanToOriginal(digitSpans, m.index, m.index + token.length, original.length);
      findings.push({
        id: `det-${++seq}`,
        category: 'SECRET_HIGH_ENTROPY',
        invariantId: 'INV-03',
        severity: 'CRITICAL',
        start: origSpan.start,
        end: origSpan.end,
        matchedText: original.slice(origSpan.start, origSpan.end),
        redactedToken: '[REDACTED_SECRET]',
        confidence: 0.97,
        detail: `High-entropy credential token (H=${entropy.toFixed(2)} bits/char)`,
      });
    }
  }

  return findings;
}
