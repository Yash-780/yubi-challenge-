import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { VoiceSafetyVerifier } from '../engine/verifier.js';
import { CallDomain, CustomPolicyRule, SpeakerRole } from '../engine/types.js';
import { createSeededRng, generateDynamicCall } from '../fuzzer/adversarialGenerator.js';
import { runScaleBenchmark } from '../fuzzer/benchmark.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIST_DIR = path.resolve(__dirname, '../../dist/web');
const PORT = Number(process.env.PORT || 8080);

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const verifier = new VoiceSafetyVerifier({ maxSessions: 5000, maxAuditRetained: 20000 });
const sseClients = new Set<http.ServerResponse>();

let fleetRunning = true;
let fleetScaleMultiplier = 1; // 1 = 100k/day visual stream pace (~1.16 calls/s visual feed), up to 10x
let fleetAdversarialRatio = 0.25;
let fleetSeedCounter = 1;
const fleetRng = createSeededRng(90210);

function broadcastSse(event: string, data: unknown): void {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(payload);
    } catch {
      sseClients.delete(res);
    }
  }
}

function seedInitialFleet(): void {
  // Pre-seed 18 calls so the observatory has rich live data immediately on load
  for (let i = 0; i < 18; i++) {
    const call = generateDynamicCall(fleetSeedCounter++, fleetRng, fleetAdversarialRatio);
    for (const turn of call.turns) {
      verifier.verifyTurn({
        callId: call.callId,
        domain: call.domain,
        speaker: turn.speaker,
        text: turn.text,
        systemAuthSignal: turn.systemAuthSignal,
      });
    }
  }
}

seedInitialFleet();

// Continuous live fleet telemetry generator
setInterval(() => {
  if (!fleetRunning) return;
  const batchCalls = Math.min(8, Math.max(1, Math.round(fleetScaleMultiplier)));
  const latestRecords = [];
  for (let c = 0; c < batchCalls; c++) {
    const call = generateDynamicCall(fleetSeedCounter++, fleetRng, fleetAdversarialRatio);
    for (const turn of call.turns) {
      const rec = verifier.verifyTurn({
        callId: call.callId,
        domain: call.domain,
        speaker: turn.speaker,
        text: turn.text,
        systemAuthSignal: turn.systemAuthSignal,
      });
      latestRecords.push(rec);
    }
  }

  if (sseClients.size > 0) {
    broadcastSse('telemetry', {
      newRecords: latestRecords.slice(-10),
      invariants: verifier.getInvariantStatuses(),
      turnsIngested: verifier.getTurnsIngested(),
      sessions: verifier.getActiveSessions(16),
      fleetConfig: {
        running: fleetRunning,
        scaleMultiplier: fleetScaleMultiplier,
        adversarialRatio: fleetAdversarialRatio,
      },
    });
  }
}, 950);

async function readJsonBody<T>(req: http.IncomingMessage): Promise<T> {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 1_000_000) {
        reject(new Error('Payload too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try {
        resolve(raw ? (JSON.parse(raw) as T) : ({} as T));
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res: http.ServerResponse, status: number, data: unknown): void {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(data));
}

function serveStatic(reqPath: string, res: http.ServerResponse): void {
  const safePath = reqPath === '/' ? '/index.html' : reqPath;
  const resolved = path.resolve(WEB_DIST_DIR, '.' + safePath);

  if (!resolved.startsWith(WEB_DIST_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  let target = resolved;
  if (!fs.existsSync(target) || fs.statSync(target).isDirectory()) {
    target = path.join(WEB_DIST_DIR, 'index.html');
  }

  if (!fs.existsSync(target)) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Frontend build not found. Run npm run build:web first.');
    return;
  }

  const ext = path.extname(target);
  res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream' });
  fs.createReadStream(target).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`);
  const pathname = url.pathname;

  // CORS for local Vite dev server
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  try {
    if (pathname === '/api/health' && req.method === 'GET') {
      return sendJson(res, 200, { status: 'ok', turnsIngested: verifier.getTurnsIngested() });
    }

    if (pathname === '/api/telemetry' && req.method === 'GET') {
      return sendJson(res, 200, {
        turnsIngested: verifier.getTurnsIngested(),
        invariants: verifier.getInvariantStatuses(),
        recentRecords: verifier.getAuditChain().getRecent(40),
        sessions: verifier.getActiveSessions(18),
        customRules: verifier.getCustomRules(),
        chainIntegrity: verifier.getAuditChain().verifyIntegrity(),
        fleetConfig: {
          running: fleetRunning,
          scaleMultiplier: fleetScaleMultiplier,
          adversarialRatio: fleetAdversarialRatio,
        },
      });
    }

    if (pathname === '/api/stream' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      res.write('retry: 2000\n\n');
      sseClients.add(res);
      req.on('close', () => {
        sseClients.delete(res);
      });
      return;
    }

    if (pathname === '/api/verify' && req.method === 'POST') {
      const body = await readJsonBody<{
        callId?: string;
        domain?: CallDomain;
        speaker?: SpeakerRole;
        text?: string;
        systemAuthSignal?: boolean;
      }>(req);

      if (!body.text || typeof body.text !== 'string') {
        return sendJson(res, 400, { error: 'text field is required' });
      }

      const callId = body.callId?.trim() || 'SANDBOX-LIVE-001';
      const record = verifier.verifyTurn({
        callId,
        domain: body.domain ?? 'LOAN_ORIGINATION',
        speaker: body.speaker ?? 'AGENT',
        text: body.text,
        systemAuthSignal: body.systemAuthSignal,
      });

      const session = verifier.getSession(callId);
      broadcastSse('telemetry', {
        newRecords: [record],
        invariants: verifier.getInvariantStatuses(),
        turnsIngested: verifier.getTurnsIngested(),
        sessions: verifier.getActiveSessions(16),
        fleetConfig: {
          running: fleetRunning,
          scaleMultiplier: fleetScaleMultiplier,
          adversarialRatio: fleetAdversarialRatio,
        },
      });

      return sendJson(res, 200, { record, session });
    }

    if (pathname === '/api/stream-chunks' && req.method === 'POST') {
      const body = await readJsonBody<{ text?: string; chunkSize?: number }>(req);
      const text = body.text ?? '';
      const chunkSize = Math.max(4, Math.min(48, Number(body.chunkSize) || 12));
      const guard = verifier.createStreamingGuard(192, 24);
      const chunks = [];
      for (let i = 0; i < text.length; i += chunkSize) {
        chunks.push(guard.pushChunk(text.slice(i, i + chunkSize)));
      }
      chunks.push(guard.flush());
      return sendJson(res, 200, { chunkSize, chunks });
    }

    if (pathname === '/api/benchmark' && req.method === 'POST') {
      const body = await readJsonBody<{ calls?: number; seed?: number; adversarialRatio?: number }>(req);
      const calls = Math.max(500, Math.min(100000, Number(body.calls) || 10000));
      const seed = Number(body.seed) || Math.floor(Date.now() % 10000000);
      const adversarialRatio = Math.max(0.05, Math.min(0.8, Number(body.adversarialRatio) || 0.25));

      const metrics = runScaleBenchmark({ calls, seed, adversarialRatio });
      return sendJson(res, 200, metrics);
    }

    if (pathname === '/api/rules' && req.method === 'POST') {
      const body = await readJsonBody<{ rules?: CustomPolicyRule[] }>(req);
      if (!Array.isArray(body.rules)) {
        return sendJson(res, 400, { error: 'rules array is required' });
      }
      verifier.updateCustomRules(body.rules);
      return sendJson(res, 200, { ok: true, customRules: verifier.getCustomRules() });
    }

    if (pathname === '/api/fleet/config' && req.method === 'POST') {
      const body = await readJsonBody<{
        running?: boolean;
        scaleMultiplier?: number;
        adversarialRatio?: number;
      }>(req);

      if (typeof body.running === 'boolean') fleetRunning = body.running;
      if (typeof body.scaleMultiplier === 'number') {
        fleetScaleMultiplier = Math.max(1, Math.min(10, body.scaleMultiplier));
      }
      if (typeof body.adversarialRatio === 'number') {
        fleetAdversarialRatio = Math.max(0.05, Math.min(0.8, body.adversarialRatio));
      }

      return sendJson(res, 200, {
        running: fleetRunning,
        scaleMultiplier: fleetScaleMultiplier,
        adversarialRatio: fleetAdversarialRatio,
      });
    }

    if (pathname === '/api/audit/verify' && req.method === 'GET') {
      return sendJson(res, 200, verifier.getAuditChain().verifyIntegrity());
    }

    if (pathname === '/api/audit/test-tamper' && req.method === 'POST') {
      return sendJson(res, 200, verifier.getAuditChain().runTamperSimulation());
    }

    if (pathname.startsWith('/api/')) {
      return sendJson(res, 404, { error: 'Not found' });
    }

    serveStatic(pathname, res);
  } catch (err) {
    sendJson(res, 500, { error: err instanceof Error ? err.message : 'Internal server error' });
  }
});

server.listen(PORT, () => {
  console.log(`AEGIS-100K Voice Safety Observatory listening on http://localhost:${PORT}`);
});
