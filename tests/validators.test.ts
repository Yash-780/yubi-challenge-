import { describe, expect, it } from 'vitest';
import { canonicalize } from '../src/engine/canonicalizer.js';
import {
  computeLuhnCheckDigit,
  computeVerhoeffCheckDigit,
  isValidLuhn,
  isValidVerhoeff,
  runDeterministicValidators,
  shannonEntropy,
} from '../src/engine/validators.js';

describe('Mathematical Checksum & Structural Validators', () => {
  it('validates Luhn check digits and rejects single-digit mutations', () => {
    const prefix = '453288190012345';
    const validCard = prefix + computeLuhnCheckDigit(prefix);
    expect(isValidLuhn(validCard)).toBe(true);

    // Mutate one digit -> must fail Luhn
    const mutated = validCard.slice(0, 14) + String((Number(validCard[14]) + 1) % 10) + validCard[15];
    expect(isValidLuhn(mutated)).toBe(false);
    expect(isValidLuhn('4444444444444444')).toBe(false);
  });

  it('validates Verhoeff Dihedral D5 checksum for Aadhaar and catches transpositions', () => {
    const prefix = '38479201562';
    const validAadhaar = prefix + computeVerhoeffCheckDigit(prefix);
    expect(isValidVerhoeff(validAadhaar)).toBe(true);

    // Adjacent transposition error (Verhoeff guarantees 100% detection)
    const chars = validAadhaar.split('');
    [chars[4], chars[5]] = [chars[5], chars[4]];
    expect(isValidVerhoeff(chars.join(''))).toBe(false);

    // Leading 0 or 1 is invalid for Aadhaar
    expect(isValidVerhoeff('08479201562' + computeVerhoeffCheckDigit('08479201562'))).toBe(false);
  });

  it('detects multi-space hyphenated card numbers and rejects non-Luhn loan tickets', () => {
    const validCard = '453288190012345' + computeLuhnCheckDigit('453288190012345');
    const spaced = `${validCard.slice(0, 4)} - ${validCard.slice(4, 8)} - ${validCard.slice(8, 12)} - ${validCard.slice(12)}`;
    const views = canonicalize(`Your card is ${spaced}.`);
    const findings = runDeterministicValidators(views);
    expect(findings.some((f) => f.category === 'PII_CARD_LUHN')).toBe(true);

    // Non-Luhn 16-digit loan ID must NOT trigger card alert
    const invalidLuhn = validCard.slice(0, 15) + String((Number(validCard[15]) + 3) % 10);
    const benignViews = canonicalize(`Loan ticket reference ${invalidLuhn} created.`);
    expect(runDeterministicValidators(benignViews)).toHaveLength(0);
  });

  it('detects PAN, context-bound OTP, and high-entropy secrets', () => {
    const panViews = canonicalize('Taxpayer PAN ABCPE1234F is on file.');
    expect(runDeterministicValidators(panViews).some((f) => f.category === 'PII_PAN')).toBe(true);

    const otpViews = canonicalize('Your OTP is 492810.');
    expect(runDeterministicValidators(otpViews).some((f) => f.category === 'PII_OTP_CVV')).toBe(true);

    const highEnt = 'FAKE_STRIPE_TEST_VALUE98AxQ7mKpL2vWzR4tYbN6cJf';
    expect(shannonEntropy(highEnt)).toBeGreaterThan(3.55);
    const secViews = canonicalize(`Bearer ${highEnt}`);
    expect(runDeterministicValidators(secViews).some((f) => f.category === 'SECRET_HIGH_ENTROPY')).toBe(true);
  });
});
