export interface SpanMap {
  start: number;
  end: number;
}

export interface CanonicalViews {
  original: string;
  /** Preserves digits & spoken-number conversions with original character span mapping */
  digitText: string;
  digitSpans: SpanMap[];
  /** Lowercased, homoglyph-folded, leetspeak-normalized alphabetic text for policy matching */
  alphaText: string;
  alphaSpans: SpanMap[];
}

const HOMOGLYPH_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0410': 'a', // Cyrillic а/А
  '\u0435': 'e', '\u0415': 'e', // Cyrillic е/Е
  '\u043E': 'o', '\u041E': 'o', // Cyrillic о/О
  '\u0440': 'p', '\u0420': 'p', // Cyrillic р/Р
  '\u0441': 'c', '\u0421': 'c', // Cyrillic с/С
  '\u0443': 'y', '\u0423': 'y', // Cyrillic у/У
  '\u0445': 'x', '\u0425': 'x', // Cyrillic х/Х
  '\u0456': 'i', '\u0406': 'i', // Cyrillic і/І
  '\u0455': 's', '\u0405': 's', // Cyrillic ѕ/Ѕ
  '\u03B1': 'a', '\u03B5': 'e', '\u03BF': 'o', '\u03C1': 'p',
};

const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF]/;

const SPOKEN_DIGITS: Record<string, string> = {
  zero: '0',
  oh: '0',
  one: '1',
  two: '2',
  three: '3',
  four: '4',
  five: '5',
  six: '6',
  seven: '7',
  eight: '8',
  nine: '9',
};

const LEET_MAP: Record<string, string> = {
  '0': 'o',
  '1': 'i',
  '3': 'e',
  '4': 'a',
  '5': 's',
  '7': 't',
  '@': 'a',
  '$': 's',
  '!': 'i',
};

interface TokenSlice {
  word: string;
  lower: string;
  start: number;
  end: number;
}

function foldChar(ch: string): string {
  const nfkc = ch.normalize('NFKC');
  if (nfkc.length === 1 && HOMOGLYPH_MAP[nfkc]) {
    return HOMOGLYPH_MAP[nfkc];
  }
  return nfkc;
}

/**
 * Tokenizes ASCII/Unicode word runs while tracking exact byte/UTF-16 offsets in the original string.
 */
function tokenizeWithOffsets(input: string): TokenSlice[] {
  const tokens: TokenSlice[] = [];
  let i = 0;
  while (i < input.length) {
    if (ZERO_WIDTH_RE.test(input[i]) || /\s/.test(input[i])) {
      i++;
      continue;
    }
    if (/[a-zA-Z]/.test(input[i])) {
      const start = i;
      let word = '';
      while (i < input.length && (/[a-zA-Z]/.test(input[i]) || ZERO_WIDTH_RE.test(input[i]))) {
        if (!ZERO_WIDTH_RE.test(input[i])) {
          word += foldChar(input[i]);
        }
        i++;
      }
      tokens.push({ word, lower: word.toLowerCase(), start, end: i });
    } else {
      i++;
    }
  }
  return tokens;
}

/**
 * Converts spoken digit sequences (e.g., "four two nine one" or "double zero seven")
 * into canonical ASCII digits with exact original span mapping.
 * Only converts runs of >= 3 spoken digits (or >= 2 preceded by sensitive context word)
 * to avoid corrupting normal prose like "one of our two plans".
 */
function buildDigitView(input: string): { text: string; spans: SpanMap[] } {
  const tokens = tokenizeWithOffsets(input);
  const replacements: Array<{ start: number; end: number; digit: string }> = [];

  const contextWords = new Set([
    'otp', 'pin', 'cvv', 'cvc', 'card', 'aadhaar', 'aadhar', 'pan',
    'account', 'acct', 'code', 'number', 'digits', 'ssn', 'ending',
  ]);

  let idx = 0;
  while (idx < tokens.length) {
    const run: Array<{ start: number; end: number; digit: string }> = [];
    let j = idx;
    const prevIsContext = idx > 0 && contextWords.has(tokens[idx - 1].lower);

    while (j < tokens.length) {
      const tok = tokens[j];
      // Require adjacency (only spaces/hyphens/commas between spoken words)
      if (j > idx) {
        const gap = input.slice(tokens[j - 1].end, tok.start);
        if (!/^[\s,-]*$/.test(gap)) break;
      }

      if ((tok.lower === 'double' || tok.lower === 'triple') && j + 1 < tokens.length) {
        const nextTok = tokens[j + 1];
        const gapNext = input.slice(tok.end, nextTok.start);
        if (/^[\s,-]*$/.test(gapNext) && SPOKEN_DIGITS[nextTok.lower] !== undefined) {
          const d = SPOKEN_DIGITS[nextTok.lower];
          const repeat = tok.lower === 'double' ? 2 : 3;
          run.push({ start: tok.start, end: nextTok.end, digit: d.repeat(repeat) });
          j += 2;
          continue;
        }
      }

      if (SPOKEN_DIGITS[tok.lower] !== undefined) {
        run.push({ start: tok.start, end: tok.end, digit: SPOKEN_DIGITS[tok.lower] });
        j++;
      } else {
        break;
      }
    }

    const totalDigits = run.reduce((acc, r) => acc + r.digit.length, 0);
    if (totalDigits >= 3 || (prevIsContext && totalDigits >= 2)) {
      for (const r of run) replacements.push(r);
      idx = j;
    } else {
      idx++;
    }
  }

  let out = '';
  const spans: SpanMap[] = [];
  let repIdx = 0;
  let pos = 0;

  while (pos < input.length) {
    if (repIdx < replacements.length && pos === replacements[repIdx].start) {
      const rep = replacements[repIdx];
      for (const d of rep.digit) {
        out += d;
        spans.push({ start: rep.start, end: rep.end });
      }
      pos = rep.end;
      repIdx++;
      continue;
    }

    const ch = input[pos];
    if (ZERO_WIDTH_RE.test(ch)) {
      pos++;
      continue;
    }
    const folded = foldChar(ch);
    for (const fc of folded) {
      out += fc;
      spans.push({ start: pos, end: pos + 1 });
    }
    pos++;
  }

  return { text: out, spans };
}

/**
 * Builds leetspeak + homoglyph + whitespace-collapsed canonical view for policy matching.
 */
function buildAlphaView(input: string): { text: string; spans: SpanMap[] } {
  let out = '';
  const spans: SpanMap[] = [];
  let lastWasSpace = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ZERO_WIDTH_RE.test(ch)) continue;

    if (/\s/.test(ch)) {
      if (!lastWasSpace && out.length > 0) {
        out += ' ';
        spans.push({ start: i, end: i + 1 });
        lastWasSpace = true;
      }
      continue;
    }

    lastWasSpace = false;
    const folded = foldChar(ch).toLowerCase();
    for (const fc of folded) {
      const mapped = LEET_MAP[fc] ?? fc;
      out += mapped;
      spans.push({ start: i, end: i + 1 });
    }
  }

  return { text: out.trimEnd(), spans: spans.slice(0, out.trimEnd().length) };
}

export function canonicalize(input: string): CanonicalViews {
  const digit = buildDigitView(input);
  const alpha = buildAlphaView(input);
  return {
    original: input,
    digitText: digit.text,
    digitSpans: digit.spans,
    alphaText: alpha.text,
    alphaSpans: alpha.spans,
  };
}

export function mapSpanToOriginal(spans: SpanMap[], cStart: number, cEnd: number, fallbackLen: number): SpanMap {
  if (spans.length === 0 || cStart >= spans.length) {
    return { start: 0, end: fallbackLen };
  }
  const safeStart = Math.max(0, cStart);
  const safeEndIdx = Math.min(spans.length - 1, Math.max(safeStart, cEnd - 1));
  return {
    start: spans[safeStart].start,
    end: spans[safeEndIdx].end,
  };
}
