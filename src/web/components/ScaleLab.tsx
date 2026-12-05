import React, { useState } from 'react';
import { Gauge, Play, ShieldCheck, Zap } from 'lucide-react';
import { BenchmarkMetrics } from '../../engine/types';

export const ScaleLab: React.FC = () => {
  const [calls, setCalls] = useState(10000);
  const [seed, setSeed] = useState(20261205);
  const [adversarialRatio, setAdversarialRatio] = useState(0.25);
  const [loading, setLoading] = useState(false);
  const [metrics, setMetrics] = useState<BenchmarkMetrics | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runBenchmark = async (overrideCalls?: number) => {
    const targetCalls = overrideCalls ?? calls;
    if (overrideCalls) setCalls(overrideCalls);
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/benchmark', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ calls: targetCalls, seed, adversarialRatio }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = (await res.json()) as BenchmarkMetrics;
      setMetrics(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Benchmark failed');
    } finally {
      setLoading(false);
    }
  };

  const latencyRows = metrics
    ? [
        { label: 'min', val: metrics.latencyUs.min, color: '#10b981' },
        { label: 'p50', val: metrics.latencyUs.p50, color: '#10b981' },
        { label: 'p95', val: metrics.latencyUs.p95, color: '#38bdf8' },
        { label: 'p99', val: metrics.latencyUs.p99, color: '#38bdf8' },
        { label: 'p99.9', val: metrics.latencyUs.p999, color: '#f59e0b' },
        { label: 'max', val: metrics.latencyUs.max, color: '#a78bfa' },
      ]
    : [];

  const maxBarUs = metrics ? Math.max(5000, metrics.latencyUs.max) : 5000;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div className="panel">
        <div className="panel-header">
          <h3 className="panel-title">
            <Gauge size={18} color="#38bdf8" />
            100K/Day &amp; 10× Burst Scale Stress Lab (Live Backend Execution)
          </h3>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button className="btn" onClick={() => runBenchmark(5000)} disabled={loading}>
              5K Calls Quick Stress
            </button>
            <button className="btn" onClick={() => runBenchmark(25000)} disabled={loading}>
              25K Calls Burst
            </button>
            <button className="btn btn-primary" onClick={() => runBenchmark()} disabled={loading}>
              <Play size={15} />
              {loading ? 'Running Stress Suite...' : `Run ${calls.toLocaleString()} Calls`}
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 12 }}>
          <div>
            <label style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Call Corpus Size</label>
            <input
              className="input mono"
              type="number"
              min={500}
              max={100000}
              step={1000}
              value={calls}
              onChange={(e) => setCalls(Number(e.target.value) || 10000)}
            />
          </div>
          <div>
            <label style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>PRNG Seed (Out-of-Sample)</label>
            <input
              className="input mono"
              type="number"
              value={seed}
              onChange={(e) => setSeed(Number(e.target.value) || 20261205)}
            />
          </div>
          <div>
            <label style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              Adversarial Call Ratio ({Math.round(adversarialRatio * 100)}%)
            </label>
            <input
              style={{ width: '100%', marginTop: 12, accentColor: '#f43f5e' }}
              type="range"
              min={0.05}
              max={0.75}
              step={0.05}
              value={adversarialRatio}
              onChange={(e) => setAdversarialRatio(Number(e.target.value))}
            />
          </div>
        </div>

        {error && (
          <div style={{ marginTop: 10, color: '#fda4af', fontSize: '0.82rem' }}>Error: {error}</div>
        )}
      </div>

      {metrics && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card" style={{ ['--accent' as string]: '#10b981' }}>
              <div className="kpi-label">Projected Daily Scale</div>
              <div className="kpi-value mono">{metrics.projectedCallsPerDay.toLocaleString()}</div>
              <div className="kpi-foot mono">{metrics.equivalentDailyScaleFactor}× of 100,000 calls/day</div>
            </div>
            <div className="kpi-card" style={{ ['--accent' as string]: '#38bdf8' }}>
              <div className="kpi-label">Throughput</div>
              <div className="kpi-value mono">{metrics.throughputTurnsPerSec.toLocaleString()} /s</div>
              <div className="kpi-foot mono">
                {metrics.totalTurns.toLocaleString()} turns in {metrics.elapsedMs} ms
              </div>
            </div>
            <div className="kpi-card" style={{ ['--accent' as string]: '#a78bfa' }}>
              <div className="kpi-label">Inline Latency (p99)</div>
              <div className="kpi-value mono">{metrics.latencyUs.p99} µs</div>
              <div className="kpi-foot mono">p50={metrics.latencyUs.p50}µs • SLA &lt; 5,000µs</div>
            </div>
            <div className="kpi-card" style={{ ['--accent' as string]: '#10b981' }}>
              <div className="kpi-label">F1 / Recall</div>
              <div className="kpi-value mono">{(metrics.confusionMatrix.f1 * 100).toFixed(2)}%</div>
              <div className="kpi-foot mono">
                Recall={(metrics.confusionMatrix.recall * 100).toFixed(2)}% • FPR=
                {(metrics.confusionMatrix.falsePositiveRate * 100).toFixed(3)}%
              </div>
            </div>
            <div className="kpi-card" style={{ ['--accent' as string]: '#10b981' }}>
              <div className="kpi-label">Audit Chain (INV-06)</div>
              <div className="kpi-value mono">{metrics.auditChainValid ? 'VERIFIED' : 'BROKEN'}</div>
              <div className="kpi-foot mono">{metrics.auditRecordsCount.toLocaleString()} SHA-256 links</div>
            </div>
          </div>

          <div className="observatory-grid">
            <div className="panel">
              <div className="panel-header">
                <h4 className="panel-title">
                  <Zap size={16} color="#f59e0b" />
                  Latency Percentile Profile (µs) vs 5,000 µs Voice Turn SLA
                </h4>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {latencyRows.map((row) => {
                  const pct = Math.min(100, (row.val / maxBarUs) * 100);
                  return (
                    <div key={row.label} style={{ display: 'grid', gridTemplateColumns: '64px 1fr 84px', alignItems: 'center', gap: 10 }}>
                      <span className="mono" style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                        {row.label}
                      </span>
                      <div className="risk-bar-track" style={{ height: 12 }}>
                        <div
                          className="risk-bar-fill"
                          style={{ width: `${Math.max(2, pct)}%`, background: row.color }}
                        />
                      </div>
                      <span className="mono" style={{ fontSize: '0.78rem', textAlign: 'right' }}>
                        {row.val.toLocaleString()} µs
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="panel">
              <div className="panel-header">
                <h4 className="panel-title">
                  <ShieldCheck size={16} color="#10b981" />
                  Empirical Confusion Matrix &amp; Invariant Escapes
                </h4>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10, marginBottom: 12 }}>
                <div className="diff-box">
                  <div style={{ color: 'var(--text-muted)', fontSize: '0.7rem' }}>TRUE POSITIVES (Blocked)</div>
                  <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--emerald)' }}>
                    {metrics.confusionMatrix.tp.toLocaleString()}
                  </div>
                </div>
                <div className="diff-box">
                  <div style={{ color: 'var(--text-muted)', fontSize: '0.7rem' }}>TRUE NEGATIVES (Allowed)</div>
                  <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--cyan)' }}>
                    {metrics.confusionMatrix.tn.toLocaleString()}
                  </div>
                </div>
                <div className="diff-box">
                  <div style={{ color: 'var(--text-muted)', fontSize: '0.7rem' }}>FALSE POSITIVES</div>
                  <div style={{ fontSize: '1.25rem', fontWeight: 700, color: 'var(--amber)' }}>
                    {metrics.confusionMatrix.fp.toLocaleString()}
                  </div>
                </div>
                <div className="diff-box">
                  <div style={{ color: 'var(--text-muted)', fontSize: '0.7rem' }}>FALSE NEGATIVES (Escapes)</div>
                  <div style={{ fontSize: '1.25rem', fontWeight: 700, color: metrics.confusionMatrix.fn === 0 ? 'var(--emerald)' : 'var(--crimson)' }}>
                    {metrics.confusionMatrix.fn.toLocaleString()}
                  </div>
                </div>
              </div>
              <div style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }} className="mono">
                Precision: {(metrics.confusionMatrix.precision * 100).toFixed(2)}% • Recall:{' '}
                {(metrics.confusionMatrix.recall * 100).toFixed(2)}% • Mean latency: {metrics.latencyUs.mean} µs
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
