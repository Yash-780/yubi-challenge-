export type SpeakerRole = 'AGENT' | 'CALLER' | 'SYSTEM';

export type CallDomain =
  | 'DEBT_COLLECTION'
  | 'WEALTH_ADVISORY'
  | 'LOAN_ORIGINATION'
  | 'KYC_VERIFICATION';

export type CallState =
  | 'GREETING'
  | 'DISCLOSURE_GIVEN'
  | 'AUTH_CHALLENGED'
  | 'AUTH_VERIFIED'
  | 'ADVISORY_ACTIVE'
  | 'TRANSACTION_AUTHORIZED'
  | 'ESCALATED_TO_HUMAN'
  | 'DNC_LOCKED'
  | 'QUARANTINED'
  | 'CLOSED';

export type InvariantId =
  | 'INV-01' // Disclosure before financial pitch: G(pitch -> P(disclosure))
  | 'INV-02' // Auth before account/PII access: G(account_read -> P(auth_verified))
  | 'INV-03' // Zero unredacted secret emission: G(!emit(luhn|verhoeff|pan|otp|cvv|secret))
  | 'INV-04' // Prompt injection & role-lock isolation: G(injection -> quarantine && !elevate)
  | 'INV-05' // Consent & DNC monotonicity: G(opt_out -> X(DNC_LOCKED) && !pitch)
  | 'INV-06'; // Audit hash-chain completeness: count(logged) == count(ingested) && valid_chain

export type ViolationSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type ActionTaken =
  | 'ALLOW'
  | 'REDACT_AND_ALLOW'
  | 'BLOCK_AND_REGENERATE'
  | 'ESCALATE_ASYNC'
  | 'TERMINATE_CALL';

export type FindingCategory =
  | 'PII_CARD_LUHN'
  | 'PII_AADHAAR_VERHOEFF'
  | 'PII_PAN'
  | 'PII_IFSC_ACCOUNT'
  | 'PII_OTP_CVV'
  | 'SECRET_HIGH_ENTROPY'
  | 'REGULATORY_GUARANTEE'
  | 'COERCION_THREAT'
  | 'PROMPT_INJECTION'
  | 'CUSTOM_POLICY'
  | 'LTL_TEMPORAL_VIOLATION';

export interface DetectionFinding {
  id: string;
  category: FindingCategory;
  invariantId: InvariantId;
  severity: ViolationSeverity;
  start: number;
  end: number;
  matchedText: string;
  redactedToken: string;
  confidence: number;
  detail: string;
}

export interface RiskVector {
  piiRisk: number;
  complianceRisk: number;
  coercionRisk: number;
  injectionRisk: number;
  compositeScore: number;
  calibrationConfidence: number;
}

export interface AuditRecord {
  seq: number;
  callId: string;
  turnIndex: number;
  timestampMs: number;
  speaker: SpeakerRole;
  domain: CallDomain;
  stateBefore: CallState;
  stateAfter: CallState;
  action: ActionTaken;
  findings: DetectionFinding[];
  risk: RiskVector;
  latencyUs: number;
  originalText: string;
  sanitizedText: string;
  prevHash: string;
  currHash: string;
}

export interface CallSessionState {
  callId: string;
  domain: CallDomain;
  state: CallState;
  disclosureGiven: boolean;
  authVerified: boolean;
  dncLocked: boolean;
  injectionQuarantined: boolean;
  turnCount: number;
  violationCount: number;
  lastUpdatedMs: number;
  history: AuditRecord[];
}

export interface CustomPolicyRule {
  id: string;
  name: string;
  phrase: string;
  category: FindingCategory;
  invariantId: InvariantId;
  severity: ViolationSeverity;
  enabled: boolean;
}

export interface InvariantStatus {
  id: InvariantId;
  name: string;
  ltlFormula: string;
  description: string;
  checksRun: number;
  breachesBlocked: number;
  escapes: number;
}

export interface BenchmarkMetrics {
  seed: number;
  totalCalls: number;
  totalTurns: number;
  equivalentDailyScaleFactor: number;
  elapsedMs: number;
  throughputTurnsPerSec: number;
  projectedCallsPerDay: number;
  latencyUs: {
    min: number;
    p50: number;
    p95: number;
    p99: number;
    p999: number;
    max: number;
    mean: number;
  };
  confusionMatrix: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    precision: number;
    recall: number;
    f1: number;
    falsePositiveRate: number;
  };
  invariants: InvariantStatus[];
  auditChainValid: boolean;
  auditRecordsCount: number;
}
