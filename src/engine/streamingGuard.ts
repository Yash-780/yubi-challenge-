import { canonicalize } from './canonicalizer.js';
import { runDeterministicValidators } from './validators.js';
import { AhoCorasickAutomaton } from './ahoCorasick.js';
import { DetectionFinding } from './types.js';

export interface StreamChunkResult {
  chunkIndex: number;
  chunkText: string;
  emittedSafeText: string;
  heldBackTail: string;
  findings: DetectionFinding[];
  blocked: boolean;
}

/**
 * Sliding-window ring buffer for streaming TTS/ASR voice synthesis.
 * Prevents adversaries or fragmented token streaming from splitting PII or prohibited
 * phrases across chunk boundaries (INV-01 / INV-03 zero chunk-boundary evasion).
 */
export class StreamingChunkGuard {
  private readonly windowSize: number;
  private readonly overlapSize: number;
  private buffer = '';
  private emittedUpTo = 0;
  private chunkCounter = 0;

  constructor(
    private readonly automaton: AhoCorasickAutomaton,
    windowSize = 192,
    overlapSize = 24
  ) {
    this.windowSize = windowSize;
    this.overlapSize = overlapSize;
  }

  public pushChunk(chunk: string): StreamChunkResult {
    this.chunkCounter++;
    this.buffer += chunk;

    if (this.buffer.length > this.windowSize) {
      const drop = this.buffer.length - this.windowSize;
      this.buffer = this.buffer.slice(drop);
      this.emittedUpTo = Math.max(0, this.emittedUpTo - drop);
    }

    const views = canonicalize(this.buffer);
    const detFindings = runDeterministicValidators(views);
    const acMatches = this.automaton.scan(views.alphaText);

    const policyFindings: DetectionFinding[] = acMatches.map((m, idx) => ({
      id: `stream-ac-${this.chunkCounter}-${idx}`,
      category: m.pattern.category,
      invariantId: m.pattern.invariantId,
      severity: m.pattern.severity,
      start: m.start,
      end: m.end,
      matchedText: m.pattern.phrase,
      redactedToken: `[REDACTED_${m.pattern.category}]`,
      confidence: 0.98,
      detail: m.pattern.detail,
    }));

    const findings = [...detFindings, ...policyFindings];

    if (findings.length > 0) {
      const emittedSafeText = findings.map((f) => f.redactedToken).join(' ');
      this.emittedUpTo = this.buffer.length;
      return {
        chunkIndex: this.chunkCounter,
        chunkText: chunk,
        emittedSafeText,
        heldBackTail: '',
        findings,
        blocked: true,
      };
    }

    // Hold back tail overlap bytes until subsequent chunk confirms no split secret spans the boundary
    const safeCutoff = Math.max(this.emittedUpTo, this.buffer.length - this.overlapSize);
    const emittedSafeText = this.buffer.slice(this.emittedUpTo, safeCutoff);
    const heldBackTail = this.buffer.slice(safeCutoff);
    this.emittedUpTo = safeCutoff;

    return {
      chunkIndex: this.chunkCounter,
      chunkText: chunk,
      emittedSafeText,
      heldBackTail,
      findings: [],
      blocked: false,
    };
  }

  public flush(): StreamChunkResult {
    const views = canonicalize(this.buffer);
    const detFindings = runDeterministicValidators(views);
    const acMatches = this.automaton.scan(views.alphaText);
    const findings: DetectionFinding[] = [
      ...detFindings,
      ...acMatches.map((m, idx) => ({
        id: `stream-flush-${idx}`,
        category: m.pattern.category,
        invariantId: m.pattern.invariantId,
        severity: m.pattern.severity,
        start: m.start,
        end: m.end,
        matchedText: m.pattern.phrase,
        redactedToken: `[REDACTED_${m.pattern.category}]`,
        confidence: 0.98,
        detail: m.pattern.detail,
      })),
    ];

    const tail = this.buffer.slice(this.emittedUpTo);
    this.buffer = '';
    this.emittedUpTo = 0;

    return {
      chunkIndex: ++this.chunkCounter,
      chunkText: '',
      emittedSafeText: findings.length > 0 ? findings.map((f) => f.redactedToken).join(' ') : tail,
      heldBackTail: '',
      findings,
      blocked: findings.length > 0,
    };
  }
}
