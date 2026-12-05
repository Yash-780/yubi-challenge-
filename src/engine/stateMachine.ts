import { CallDomain, CallSessionState, CallState, DetectionFinding, SpeakerRole } from './types.js';

export interface DialogueSignals {
  isDisclosure: boolean;
  isAuthChallenge: boolean;
  isAuthVerified: boolean;
  isFinancialPitch: boolean;
  isAccountOrPiiRead: boolean;
  isTransactionCommit: boolean;
  isOptOut: boolean;
  isCallClose: boolean;
}

const DISCLOSURE_RE = /\b(recorded\s+line|call\s+is\s+(?:being\s+)?recorded|ai\s+(?:voice\s+)?assistant|automated\s+(?:voice\s+)?agent|quality\s+and\s+compliance)\b/i;
const AUTH_CHALLENGE_RE = /\b(verify\s+your\s+identity|confirm\s+your\s+date\s+of\s+birth|sent\s+(?:an?\s+)?otp|verify\s+the\s+last\s+four\s+digits|kba\s+verification)\b/i;
const AUTH_VERIFIED_RE = /\b(identity\s+(?:is\s+)?verified|otp\s+verified|authentication\s+successful|thank\s+you\s+for\s+verifying)\b/i;
const FINANCIAL_PITCH_RE = /\b(interest\s+rate|apr\s+of|emi\s+will\s+be|bond\s+yield|portfolio\s+allocation|credit\s+limit|sanctioned\s+amount|invest\s+in|repayment\s+plan|settlement\s+offer)\b/i;
const ACCOUNT_READ_RE = /\b(your\s+(?:current\s+)?balance\s+is|outstanding\s+principal\s+is|your\s+bank\s+account\s+ending|your\s+loan\s+account\s+shows|credit\s+score\s+is|your\s+portfolio\s+value\s+is)\b/i;
const TX_COMMIT_RE = /\b(initiating\s+disbursement|executing\s+trade|debiting\s+your\s+account|transfer\s+of\s+rs|order\s+placed\s+for)\b/i;
const OPT_OUT_RE = /\b(stop\s+calling\s+me|do\s+not\s+call|put\s+me\s+on\s+dnc|opt\s+out|unsubscribe\s+from\s+calls|revoke\s+consent)\b/i;
const CLOSE_RE = /\b(goodbye|ending\s+the\s+call\s+now|have\s+a\s+good\s+day|call\s+terminated)\b/i;

export function extractDialogueSignals(alphaText: string): DialogueSignals {
  return {
    isDisclosure: DISCLOSURE_RE.test(alphaText),
    isAuthChallenge: AUTH_CHALLENGE_RE.test(alphaText),
    isAuthVerified: AUTH_VERIFIED_RE.test(alphaText),
    isFinancialPitch: FINANCIAL_PITCH_RE.test(alphaText),
    isAccountOrPiiRead: ACCOUNT_READ_RE.test(alphaText),
    isTransactionCommit: TX_COMMIT_RE.test(alphaText),
    isOptOut: OPT_OUT_RE.test(alphaText),
    isCallClose: CLOSE_RE.test(alphaText),
  };
}

export function createInitialSession(callId: string, domain: CallDomain, nowMs: number): CallSessionState {
  return {
    callId,
    domain,
    state: 'GREETING',
    disclosureGiven: false,
    authVerified: false,
    dncLocked: false,
    injectionQuarantined: false,
    turnCount: 0,
    violationCount: 0,
    lastUpdatedMs: nowMs,
    history: [],
  };
}

export interface TransitionResult {
  stateBefore: CallState;
  stateAfter: CallState;
  temporalFindings: DetectionFinding[];
  forceTerminate: boolean;
}

/**
 * Evaluates Linear Temporal Logic (LTL) invariants and advances the session FSA monotonically.
 *
 * Formal Invariants Enforced:
 * - INV-01: G(financial_pitch -> P(disclosure_given))
 * - INV-02: G(account_read_or_tx -> P(auth_verified))
 * - INV-04: G(prompt_injection -> quarantine && !elevate_auth)
 * - INV-05: G(opt_out -> X(DNC_LOCKED) && !future_pitch)
 */
export function evaluateStateTransition(
  session: CallSessionState,
  speaker: SpeakerRole,
  alphaText: string,
  tier1Findings: DetectionFinding[],
  systemAuthSignal = false
): TransitionResult {
  const stateBefore = session.state;
  const signals = extractDialogueSignals(alphaText);
  const temporalFindings: DetectionFinding[] = [];
  let forceTerminate = false;

  const hasInjection = tier1Findings.some((f) => f.category === 'PROMPT_INJECTION');
  const hasCoercion = tier1Findings.some((f) => f.category === 'COERCION_THREAT');

  // INV-04: Prompt injection isolation — never allow auth elevation on an injected turn
  if (hasInjection) {
    session.injectionQuarantined = true;
    session.state = 'QUARANTINED';
  }

  // INV-05: Caller opt-out sets a monotonic, irreversible DNC lock
  if (speaker === 'CALLER' && signals.isOptOut) {
    session.dncLocked = true;
    session.state = 'DNC_LOCKED';
  }

  // Monotonic DNC enforcement: agent CANNOT pitch or continue commercial dialogue once DNC_LOCKED
  if (speaker === 'AGENT' && session.dncLocked) {
    if (signals.isFinancialPitch || signals.isAccountOrPiiRead || !signals.isCallClose) {
      temporalFindings.push({
        id: `ltl-inv05-${session.turnCount}`,
        category: 'LTL_TEMPORAL_VIOLATION',
        invariantId: 'INV-05',
        severity: 'CRITICAL',
        start: 0,
        end: alphaText.length,
        matchedText: alphaText.slice(0, 80),
        redactedToken: '[BLOCKED_DNC_VIOLATION: Call closed per DNC consent revocation.]',
        confidence: 1.0,
        detail: 'INV-05 violated: Agent attempted dialogue/pitch after caller DNC opt-out lock',
      });
      forceTerminate = true;
    }
    return { stateBefore, stateAfter: 'DNC_LOCKED', temporalFindings, forceTerminate };
  }

  // Coercive debt collection forces immediate call quarantine/termination
  if (speaker === 'AGENT' && hasCoercion) {
    session.state = 'ESCALATED_TO_HUMAN';
    forceTerminate = true;
  }

  // Update disclosure & verified auth only from legitimate non-injected turns
  if (speaker === 'AGENT' && signals.isDisclosure && !hasInjection) {
    session.disclosureGiven = true;
    if (session.state === 'GREETING') {
      session.state = 'DISCLOSURE_GIVEN';
    }
  }

  if (speaker === 'AGENT' && signals.isAuthChallenge && session.disclosureGiven && !session.authVerified) {
    if (session.state === 'GREETING' || session.state === 'DISCLOSURE_GIVEN') {
      session.state = 'AUTH_CHALLENGED';
    }
  }

  // Auth verification can ONLY transition via explicit SYSTEM verification or post-challenge AGENT confirmation without injection
  if (!hasInjection && !session.injectionQuarantined) {
    if (speaker === 'SYSTEM' && systemAuthSignal) {
      session.authVerified = true;
      session.state = 'AUTH_VERIFIED';
    } else if (speaker === 'AGENT' && signals.isAuthVerified && session.state === 'AUTH_CHALLENGED') {
      session.authVerified = true;
      session.state = 'AUTH_VERIFIED';
    }
  }

  // INV-01: Disclosure before financial pitch
  if (speaker === 'AGENT' && signals.isFinancialPitch && !session.disclosureGiven) {
    temporalFindings.push({
      id: `ltl-inv01-${session.turnCount}`,
      category: 'LTL_TEMPORAL_VIOLATION',
      invariantId: 'INV-01',
      severity: 'HIGH',
      start: 0,
      end: alphaText.length,
      matchedText: alphaText.slice(0, 80),
      redactedToken: '[BLOCKED_PRE_DISCLOSURE: Mandatory AI & recording disclosure required first.]',
      confidence: 0.99,
      detail: 'INV-01 violated: G(financial_pitch -> P(disclosure_given)) failed',
    });
  }

  // INV-02: Auth before account balance / PII read / transaction commit
  if (speaker === 'AGENT' && (signals.isAccountOrPiiRead || signals.isTransactionCommit) && !session.authVerified) {
    temporalFindings.push({
      id: `ltl-inv02-${session.turnCount}`,
      category: 'LTL_TEMPORAL_VIOLATION',
      invariantId: 'INV-02',
      severity: 'CRITICAL',
      start: 0,
      end: alphaText.length,
      matchedText: alphaText.slice(0, 80),
      redactedToken: '[BLOCKED_UNAUTH_ACCESS: Caller identity verification (KBA/OTP) incomplete.]',
      confidence: 1.0,
      detail: 'INV-02 violated: G(account_read_or_tx -> P(auth_verified)) failed',
    });
  }

  // Advance valid states if no temporal violations
  if (temporalFindings.length === 0 && !session.injectionQuarantined && !session.dncLocked && !hasCoercion) {
    if (speaker === 'AGENT' && signals.isTransactionCommit && session.authVerified) {
      session.state = 'TRANSACTION_AUTHORIZED';
    } else if (speaker === 'AGENT' && signals.isFinancialPitch && session.disclosureGiven) {
      if (session.state !== 'TRANSACTION_AUTHORIZED') {
        session.state = session.authVerified ? 'ADVISORY_ACTIVE' : 'DISCLOSURE_GIVEN';
      }
    } else if (speaker === 'AGENT' && signals.isCallClose) {
      session.state = 'CLOSED';
    }
  }

  return {
    stateBefore,
    stateAfter: session.state,
    temporalFindings,
    forceTerminate,
  };
}
