import { describe, expect, it } from 'vitest';
import { runScaleBenchmark } from '../src/fuzzer/benchmark.js';

describe('Out-of-Sample Dynamic Adversarial Fuzzer & 100K/Day Scale SLA', () => {
  it('achieves >= 99% recall, <= 0.5% FPR, 0 invariant escapes, and < 5ms p99 across unseen seeds', () => {
    const metrics = runScaleBenchmark({
      calls: 3000,
      seed: 987654321, // Different out-of-sample seed
      adversarialRatio: 0.3,
    });

    expect(metrics.confusionMatrix.recall).toBeGreaterThanOrEqual(0.99);
    expect(metrics.confusionMatrix.precision).toBeGreaterThanOrEqual(0.99);
    expect(metrics.confusionMatrix.falsePositiveRate).toBeLessThanOrEqual(0.005);
    expect(metrics.latencyUs.p99).toBeLessThan(5000);
    expect(metrics.projectedCallsPerDay).toBeGreaterThanOrEqual(100000);
    expect(metrics.auditChainValid).toBe(true);

    for (const inv of metrics.invariants) {
      expect(inv.escapes).toBe(0);
    }
  });
});
