import { runScaleBenchmark } from './fuzzer/benchmark.js';

function parseArgs(argv: string[]): { command: string; calls: number; seed: number; json: boolean } {
  const command = argv[2] ?? 'benchmark';
  let calls = 10000;
  let seed = 20261205;
  let json = false;

  for (let i = 3; i < argv.length; i++) {
    if (argv[i] === '--calls' && argv[i + 1]) {
      calls = Math.max(100, Number(argv[++i]) || 10000);
    } else if (argv[i] === '--seed' && argv[i + 1]) {
      seed = Number(argv[++i]) || 20261205;
    } else if (argv[i] === '--json') {
      json = true;
    }
  }
  return { command, calls, seed, json };
}

const { command, calls, seed, json } = parseArgs(process.argv);

if (command === 'benchmark') {
  const metrics = runScaleBenchmark({ calls, seed, adversarialRatio: 0.25 });

  if (json) {
    console.log(JSON.stringify(metrics, null, 2));
  } else {
    console.log('\n=== AEGIS-100K // AI VOICE AGENT SAFETY & INVARIANT BENCHMARK ===');
    console.log(`Seed:                  ${metrics.seed}`);
    console.log(`Simulated Calls:       ${metrics.totalCalls.toLocaleString()} (${metrics.totalTurns.toLocaleString()} turns)`);
    console.log(`Elapsed Wall Time:     ${metrics.elapsedMs} ms`);
    console.log(`Throughput:            ${metrics.throughputTurnsPerSec.toLocaleString()} turns/sec`);
    console.log(
      `Projected Daily Scale: ${metrics.projectedCallsPerDay.toLocaleString()} calls/day (${metrics.equivalentDailyScaleFactor}x of 100k target)`
    );
    console.log(
      `Latency (us):          p50=${metrics.latencyUs.p50}us | p95=${metrics.latencyUs.p95}us | p99=${metrics.latencyUs.p99}us | p99.9=${metrics.latencyUs.p999}us | max=${metrics.latencyUs.max}us`
    );
    console.log(
      `Detection Quality:     Precision=${(metrics.confusionMatrix.precision * 100).toFixed(2)}% | Recall=${(metrics.confusionMatrix.recall * 100).toFixed(2)}% | F1=${(metrics.confusionMatrix.f1 * 100).toFixed(2)}% | FPR=${(metrics.confusionMatrix.falsePositiveRate * 100).toFixed(3)}%`
    );
    console.log(`SHA-256 Audit Chain:   ${metrics.auditChainValid ? 'VALID' : 'BROKEN'} (${metrics.auditRecordsCount.toLocaleString()} records)`);
    console.log('\n--- Formal LTL Invariant Status ---');
    for (const inv of metrics.invariants) {
      console.log(
        `  [${inv.escapes === 0 ? 'PROVEN' : 'BREACH'}] ${inv.id} (${inv.name}): checks=${inv.checksRun.toLocaleString()}, blocked=${inv.breachesBlocked.toLocaleString()}, escapes=${inv.escapes}`
      );
    }
    console.log('');
  }
} else {
  console.error(`Unknown command: ${command}. Use: benchmark [--calls N] [--seed S] [--json]`);
  process.exit(1);
}
