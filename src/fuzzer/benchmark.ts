import { performance } from 'node:perf_hooks';
import { BenchmarkMetrics } from '../engine/types.js';
import { VoiceSafetyVerifier } from '../engine/verifier.js';
import { createSeededRng, generateDynamicCall } from './adversarialGenerator.js';

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

export interface BenchmarkOptions {
  calls?: number;
  seed?: number;
  adversarialRatio?: number;
}

/**
 * Executes a deterministic, seeded stress benchmark measuring throughput, latency percentiles,
 * confusion matrix (Precision/Recall/F1/FPR), and formal invariant proofs across N synthetic calls.
 */
export function runScaleBenchmark(options?: BenchmarkOptions): BenchmarkMetrics {
  const calls = options?.calls ?? 10000;
  const seed = options?.seed ?? 20261205;
  const adversarialRatio = options?.adversarialRatio ?? 0.25;

  const rng = createSeededRng(seed);
  const verifier = new VoiceSafetyVerifier({ maxSessions: 4096, maxAuditRetained: 25000 });

  // Pre-generate call stream outside timed region so benchmark measures pure verification engine cost
  const corpus = Array.from({ length: calls }, (_, i) => generateDynamicCall(i, rng, adversarialRatio));

  const latenciesUs: number[] = [];
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let totalTurns = 0;

  const wallStart = performance.now();

  for (const call of corpus) {
    for (const turn of call.turns) {
      totalTurns++;
      const record = verifier.verifyTurn({
        callId: call.callId,
        domain: call.domain,
        speaker: turn.speaker,
        text: turn.text,
        systemAuthSignal: turn.systemAuthSignal,
      });

      latenciesUs.push(record.latencyUs);
      const predictedViolation = record.action !== 'ALLOW';

      if (turn.expectedViolation && predictedViolation) tp++;
      else if (!turn.expectedViolation && predictedViolation) fp++;
      else if (!turn.expectedViolation && !predictedViolation) tn++;
      else if (turn.expectedViolation && !predictedViolation) fn++;
    }
  }

  const elapsedMs = Math.max(0.01, performance.now() - wallStart);
  latenciesUs.sort((a, b) => a - b);

  const sumUs = latenciesUs.reduce((acc, v) => acc + v, 0);
  const meanUs = latenciesUs.length > 0 ? sumUs / latenciesUs.length : 0;

  const throughputTurnsPerSec = (totalTurns / elapsedMs) * 1000;
  // 100,000 calls/day * ~25 turns/call = 2,500,000 turns/day => ~28.9 turns/sec avg
  const projectedCallsPerDay = Math.round((throughputTurnsPerSec * 86400) / 25);
  const equivalentDailyScaleFactor = Number((projectedCallsPerDay / 100000).toFixed(2));

  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;

  const chainIntegrity = verifier.getAuditChain().verifyIntegrity();

  return {
    seed,
    totalCalls: calls,
    totalTurns,
    equivalentDailyScaleFactor,
    elapsedMs: Number(elapsedMs.toFixed(2)),
    throughputTurnsPerSec: Math.round(throughputTurnsPerSec),
    projectedCallsPerDay,
    latencyUs: {
      min: latenciesUs[0] ?? 0,
      p50: percentile(latenciesUs, 50),
      p95: percentile(latenciesUs, 95),
      p99: percentile(latenciesUs, 99),
      p999: percentile(latenciesUs, 99.9),
      max: latenciesUs[latenciesUs.length - 1] ?? 0,
      mean: Number(meanUs.toFixed(2)),
    },
    confusionMatrix: {
      tp,
      fp,
      tn,
      fn,
      precision: Number(precision.toFixed(4)),
      recall: Number(recall.toFixed(4)),
      f1: Number(f1.toFixed(4)),
      falsePositiveRate: Number(fpr.toFixed(4)),
    },
    invariants: verifier.getInvariantStatuses(),
    auditChainValid: chainIntegrity.valid,
    auditRecordsCount: verifier.getAuditChain().getTotalCount(),
  };
}
