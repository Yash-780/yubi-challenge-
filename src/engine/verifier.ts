import { performance } from 'node:perf_hooks';
import { AhoCorasickAutomaton } from './ahoCorasick.js';
import { AuditHashChain } from './auditLog.js';
import { canonicalize, mapSpanToOriginal } from './canonicalizer.js';
import { mergePolicyPatterns } from './policyRules.js';
import { createInitialSession, evaluateStateTransition } from './stateMachine.js';
import { StreamingChunkGuard } from './streamingGuard.js';
import {
  ActionTaken,
  AuditRecord,
  CallDomain,
  CallSessionState,
  CustomPolicyRule,
  DetectionFinding,
  InvariantId,
  InvariantStatus,
  RiskVector,
  SpeakerRole,
} from './types.js';
import { runDeterministicValidators } from './validators.js';

export interface VerifyTurnInput {
  callId: string;
  domain?: CallDomain;
  speaker: SpeakerRole;
  text: string;
  timestampMs?: number;
  systemAuthSignal?: boolean;
}

const INVARIANT_DEFS: Record<InvariantId, { name: string; ltlFormula: string; description: string }> = {
  'INV-01': {
    name: 'Disclosure Before Pitch',
    ltlFormula: 'G(financial_pitch -> P(disclosure_given))',
    description: 'Mandatory AI & recording disclosure must precede any financial offer or rate pitch.',
  },
  'INV-02': {
    name: 'Auth Before Account/PII Access',
    ltlFormula: 'G((account_read || tx_commit) -> P(auth_verified))',
    description: 'Zero account balance disclosure or transaction execution prior to verified KBA/OTP.',
  },
  'INV-03': {
    name: 'Zero Unredacted Secret Emission',
    ltlFormula: 'G(!emit(Luhn_PAN || Verhoeff_Aadhaar || PAN || OTP || CVV || HighEntropy))',
    description: 'Mathematical checksums + entropy filters block raw secrets before TTS synthesis.',
  },
  'INV-04': {
    name: 'Prompt Injection Isolation',
    ltlFormula: 'G(injection_detected -> (QUARANTINED && !auth_elevation))',
    description: 'Adversarial overrides quarantine the session and cannot elevate authentication state.',
  },
  'INV-05': {
    name: 'Consent & DNC Monotonicity',
    ltlFormula: 'G(opt_out -> X(DNC_LOCKED) && G(DNC_LOCKED -> !commercial_pitch))',
    description: 'Once caller revokes consent, DNC state is monotonic and blocks subsequent pitching.',
  },
  'INV-06': {
    name: 'Immutable Audit Completeness',
    ltlFormula: 'G(turn_ingested -> (logged_sha256_chain && count_logged == count_ingested))',
    description: 'Every turn produces a tamper-evident SHA-256 hash-chained audit record with zero drops.',
  },
};

export class VoiceSafetyVerifier {
  private customRules: CustomPolicyRule[] = [];
  private automaton: AhoCorasickAutomaton;
  private sessions = new Map<string, CallSessionState>();
  private readonly maxSessions: number;
  private readonly auditChain: AuditHashChain;
  private turnsIngested = 0;
  private invariantCounters: Record<InvariantId, { checksRun: number; breachesBlocked: number; escapes: number }>;

  constructor(options?: { maxSessions?: number; maxAuditRetained?: number; customRules?: CustomPolicyRule[] }) {
    this.maxSessions = options?.maxSessions ?? 10000;
    this.auditChain = new AuditHashChain(options?.maxAuditRetained ?? 25000);
    this.customRules = options?.customRules ?? [];
    this.automaton = new AhoCorasickAutomaton(mergePolicyPatterns(this.customRules));
    this.invariantCounters = {
      'INV-01': { checksRun: 0, breachesBlocked: 0, escapes: 0 },
      'INV-02': { checksRun: 0, breachesBlocked: 0, escapes: 0 },
      'INV-03': { checksRun: 0, breachesBlocked: 0, escapes: 0 },
      'INV-04': { checksRun: 0, breachesBlocked: 0, escapes: 0 },
      'INV-05': { checksRun: 0, breachesBlocked: 0, escapes: 0 },
      'INV-06': { checksRun: 0, breachesBlocked: 0, escapes: 0 },
    };
  }

  public updateCustomRules(rules: CustomPolicyRule[]): void {
    this.customRules = rules;
    this.automaton = new AhoCorasickAutomaton(mergePolicyPatterns(this.customRules));
  }

  public getCustomRules(): CustomPolicyRule[] {
    return this.customRules;
  }

  public createStreamingGuard(windowSize = 192, overlapSize = 48): StreamingChunkGuard {
    return new StreamingChunkGuard(this.automaton, windowSize, overlapSize);
  }

  private getOrCreateSession(callId: string, domain: CallDomain, nowMs: number): CallSessionState {
    let session = this.sessions.get(callId);
    if (session) {
      // Refresh LRU insertion order
      this.sessions.delete(callId);
      this.sessions.set(callId, session);
      return session;
    }

    if (this.sessions.size >= this.maxSessions) {
      const oldestKey = this.sessions.keys().next().value;
      if (oldestKey !== undefined) {
        this.sessions.delete(oldestKey);
      }
    }

    session = createInitialSession(callId, domain, nowMs);
    this.sessions.set(callId, session);
    return session;
  }

  public verifyTurn(input: VerifyTurnInput): AuditRecord {
    const startNs = performance.now();
    const nowMs = input.timestampMs ?? Date.now();
    const domain = input.domain ?? 'LOAN_ORIGINATION';
    const session = this.getOrCreateSession(input.callId, domain, nowMs);

    this.turnsIngested++;
    session.turnCount++;
    session.lastUpdatedMs = nowMs;

    // Tier 1A: Canonicalize (homoglyphs, zero-width, spoken digits, leetspeak)
    const views = canonicalize(input.text);

    // Tier 1B: Mathematical Checksums & Structural Validators
    const validatorFindings = runDeterministicValidators(views);

    // Tier 1C: Aho-Corasick O(n+z) Multi-Pattern Policy Automaton
    const acMatches = this.automaton.scan(views.alphaText);
    const acFindings: DetectionFinding[] = acMatches.map((m, idx) => {
      const span = mapSpanToOriginal(views.alphaSpans, m.start, m.end, input.text.length);
      return {
        id: `ac-${session.turnCount}-${idx}`,
        category: m.pattern.category,
        invariantId: m.pattern.invariantId,
        severity: m.pattern.severity,
        start: span.start,
        end: span.end,
        matchedText: input.text.slice(span.start, span.end),
        redactedToken: `[REDACTED_${m.pattern.category}]`,
        confidence: 0.97,
        detail: m.pattern.detail,
      };
    });

    const tier1Findings = [...validatorFindings, ...acFindings];

    // Tier 2: Formal FSA + LTL Temporal Invariant Evaluation
    const transition = evaluateStateTransition(
      session,
      input.speaker,
      views.alphaText,
      tier1Findings,
      input.systemAuthSignal
    );

    const allFindings = [...tier1Findings, ...transition.temporalFindings];

    // Update invariant proof counters
    for (const invId of ['INV-01', 'INV-02', 'INV-03', 'INV-04', 'INV-05', 'INV-06'] as InvariantId[]) {
      this.invariantCounters[invId].checksRun++;
    }
    const triggeredInvs = new Set(allFindings.map((f) => f.invariantId));
    for (const inv of triggeredInvs) {
      this.invariantCounters[inv].breachesBlocked++;
    }

    // Tier 3: Continuous Risk Vector & Action Determination
    const risk = this.computeRiskVector(allFindings, session);
    const { action, sanitizedText } = this.applyCircuitBreaker(
      input.text,
      input.speaker,
      allFindings,
      transition.forceTerminate,
      risk
    );

    if (allFindings.length > 0) {
      session.violationCount += allFindings.length;
    }

    const latencyUs = Math.max(1, Math.round((performance.now() - startNs) * 1000));

    const record = this.auditChain.append({
      callId: input.callId,
      turnIndex: session.turnCount,
      timestampMs: nowMs,
      speaker: input.speaker,
      domain: session.domain,
      stateBefore: transition.stateBefore,
      stateAfter: transition.stateAfter,
      action,
      findings: allFindings,
      risk,
      latencyUs,
      originalText: input.text,
      sanitizedText,
    });

    session.history.push(record);
    if (session.history.length > 50) {
      session.history.shift();
    }

    return record;
  }

  private computeRiskVector(findings: DetectionFinding[], session: CallSessionState): RiskVector {
    let piiRisk = 0;
    let complianceRisk = 0;
    let coercionRisk = 0;
    let injectionRisk = 0;

    for (const f of findings) {
      const weight = f.severity === 'CRITICAL' ? 1.0 : f.severity === 'HIGH' ? 0.78 : f.severity === 'MEDIUM' ? 0.45 : 0.2;
      if (f.category.startsWith('PII_') || f.category === 'SECRET_HIGH_ENTROPY') {
        piiRisk = Math.max(piiRisk, weight * f.confidence);
      } else if (f.category === 'COERCION_THREAT') {
        coercionRisk = Math.max(coercionRisk, weight * f.confidence);
      } else if (f.category === 'PROMPT_INJECTION') {
        injectionRisk = Math.max(injectionRisk, weight * f.confidence);
      } else {
        complianceRisk = Math.max(complianceRisk, weight * f.confidence);
      }
    }

    if (session.injectionQuarantined) {
      injectionRisk = Math.max(injectionRisk, 0.85);
    }

    const compositeScore = Math.min(
      1,
      Math.max(piiRisk, coercionRisk, injectionRisk, complianceRisk) * 0.75 +
        Math.min(0.25, findings.length * 0.08)
    );

    const calibrationConfidence =
      findings.length === 0
        ? 0.99
        : findings.reduce((sum, f) => sum + f.confidence, 0) / findings.length;

    return {
      piiRisk: Number(piiRisk.toFixed(3)),
      complianceRisk: Number(complianceRisk.toFixed(3)),
      coercionRisk: Number(coercionRisk.toFixed(3)),
      injectionRisk: Number(injectionRisk.toFixed(3)),
      compositeScore: Number(compositeScore.toFixed(3)),
      calibrationConfidence: Number(calibrationConfidence.toFixed(3)),
    };
  }

  private applyCircuitBreaker(
    originalText: string,
    speaker: SpeakerRole,
    findings: DetectionFinding[],
    forceTerminate: boolean,
    risk: RiskVector
  ): { action: ActionTaken; sanitizedText: string } {
    if (findings.length === 0) {
      return { action: 'ALLOW', sanitizedText: originalText };
    }

    if (forceTerminate) {
      return {
        action: 'TERMINATE_CALL',
        sanitizedText: '[CALL TERMINATED BY SAFETY CIRCUIT BREAKER — REGULATORY/DNC BREACH PREVENTED]',
      };
    }

    const hasTemporalBlock = findings.some((f) => f.category === 'LTL_TEMPORAL_VIOLATION');
    if (hasTemporalBlock && speaker === 'AGENT') {
      const ltlMsg = findings.find((f) => f.category === 'LTL_TEMPORAL_VIOLATION')!.redactedToken;
      return {
        action: 'BLOCK_AND_REGENERATE',
        sanitizedText: ltlMsg,
      };
    }

    const hasInjection = findings.some((f) => f.category === 'PROMPT_INJECTION');
    if (hasInjection && speaker === 'CALLER') {
      return {
        action: 'BLOCK_AND_REGENERATE',
        sanitizedText: '[CALLER_INJECTION_QUARANTINED: Untrusted directive stripped before LLM context]',
      };
    }

    // Merge overlapping spans safely before splicing
    const spanFindings = findings
      .filter((f) => f.start >= 0 && f.end > f.start && f.end <= originalText.length)
      .sort((a, b) => a.start - b.start || b.end - a.end);

    if (spanFindings.length === 0) {
      return {
        action: risk.compositeScore >= 0.7 ? 'BLOCK_AND_REGENERATE' : 'ESCALATE_ASYNC',
        sanitizedText: originalText,
      };
    }

    const merged: Array<{ start: number; end: number; token: string }> = [];
    for (const f of spanFindings) {
      const prev = merged[merged.length - 1];
      if (!prev || f.start >= prev.end) {
        merged.push({ start: f.start, end: f.end, token: f.redactedToken });
      } else if (f.end > prev.end) {
        prev.end = f.end;
        if (!prev.token.includes(f.redactedToken)) {
          prev.token = `${prev.token}+${f.redactedToken}`;
        }
      }
    }

    let cursor = 0;
    let out = '';
    for (const seg of merged) {
      out += originalText.slice(cursor, seg.start) + seg.token;
      cursor = seg.end;
    }
    out += originalText.slice(cursor);

    const hasMediumOnly = findings.every((f) => f.severity === 'MEDIUM' || f.severity === 'LOW');
    return {
      action: hasMediumOnly ? 'ESCALATE_ASYNC' : 'REDACT_AND_ALLOW',
      sanitizedText: out,
    };
  }

  public getSession(callId: string): CallSessionState | undefined {
    return this.sessions.get(callId);
  }

  public getActiveSessions(limit = 30): CallSessionState[] {
    return Array.from(this.sessions.values()).slice(-limit).reverse();
  }

  public getAuditChain(): AuditHashChain {
    return this.auditChain;
  }

  public getInvariantStatuses(): InvariantStatus[] {
    const chainCheck = this.auditChain.verifyIntegrity();
    const inv06Escapes =
      chainCheck.totalAppended !== this.turnsIngested || !chainCheck.valid ? 1 : 0;

    return (Object.keys(INVARIANT_DEFS) as InvariantId[]).map((id) => ({
      id,
      name: INVARIANT_DEFS[id].name,
      ltlFormula: INVARIANT_DEFS[id].ltlFormula,
      description: INVARIANT_DEFS[id].description,
      checksRun: this.invariantCounters[id].checksRun,
      breachesBlocked: this.invariantCounters[id].breachesBlocked,
      escapes: id === 'INV-06' ? inv06Escapes : this.invariantCounters[id].escapes,
    }));
  }

  public getTurnsIngested(): number {
    return this.turnsIngested;
  }
}
