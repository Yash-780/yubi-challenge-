Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
Candidate Name:** [Your Full Name]  
Institution & Roll Identifier:** [College Name | Roll Number]  
GitHub Repository Link:** [Public GitHub Repository URL]  
Target Commit Hash:** [Exact 7-to-40 character SHA before Sunday 5:00 PM IST]

## 1. Problem Definition
Autonomous fintech voice agents at 100,000 calls/day (~2.5M turns/day, ~250–1,000 turns/sec peak) require inline auditing before TTS audio reaches callers. Running an LLM judge per turn adds 400–1,500 ms latency, breaking turn-taking, and incurs prohibitive cost. We need a deterministic-first, sub-5 ms verification framework enforcing mathematical PII redaction, regulatory/coercion guardrails, prompt-injection isolation, and stateful dialogue invariants with tamper-evident logging.

## 2. Solution Approach with Usecase
AEGIS-100K operates as an inline pre-TTS / post-ASR safety proxy across loan origination, wealth advisory, KYC, and debt-collection calls:
1. Ingress Canonicalization:** Normalizes homoglyphs, zero-width characters, leetspeak, and spoken numbers while retaining raw character span mappings.
2. Tier-1 Deterministic Guard:** Runs mathematical checksums (Luhn, Verhoeff), Shannon entropy scans, and an $O(n+z)$ Aho-Corasick policy automaton.
3. Tier-2 FSA/LTL Monitor:** Evaluates session state transitions against temporal compliance invariants.
4. Tier-3 Circuit Breaker & Audit:** Redacts spans, blocks unsafe turns, or terminates calls on DNC/coercion breaches, appending a SHA-256 hash-chained record.
5. Trade-Off & Rationale:** Deterministic Tier-1/2 verification executes inline (<0.5 ms p99) while grey-zone turns (`ESCALATE_ASYNC`) route out-of-band, avoiding conversational stalls.

## 3. User Interface Design
The React + SVG **AEGIS-100K Observatory** provides four live consoles over Server-Sent Events (`/api/stream`):
- Live Fleet Observatory:** Real-time turn telemetry, risk-axis bars, interactive SVG FSA state graph, and raw-vs-sanitized diffs.
- Adversarial Sandbox & Chunk Guard:** Multi-turn attack simulator plus a sliding-window TTS chunk visualizer proving zero cross-boundary leaks.
- 100K/Day Stress Lab:** On-demand seeded burst benchmark plotting p50–p99.9 latencies and confusion matrices.
- Policy Hot-Reload:** Live Aho-Corasick rule injection and on-demand SHA-256 chain verification.

## 4. System Architecture & Technical Approach
Let $S_t$ denote the finite-state dialogue session at turn $t$:
- Canonicalizer (`canonicalizer.ts`):** Builds parallel `digitText` (spoken-digit runs converted with context thresholds) and `alphaText` (NFKC + Cyrillic homoglyph + leetspeak folding) views with `SpanMap[]` indices back to raw UTF-16 offsets.
- Mathematical Validators (`validators.ts`):** Validates 13–19 digit cards via Luhn mod-10 and 12-digit Aadhaar IDs via Dihedral $D_5$ Verhoeff tables (`c = 0`), plus PAN/IFSC checks and Shannon entropy ($H(X) \ge 3.55$ bits/char) for API/JWT secrets—preventing false positives on 16-digit loan IDs.
- Aho-Corasick Automaton (`ahoCorasick.ts`):** Compiles regulatory, coercion, and injection phrases into a single-pass trie with BFS failure/output links ($O(n + z)$ scan time).
- Streaming Ring Buffer (`streamingGuard.ts`):** Retains a 192-char window with 48-char tail holdback across TTS chunks.

## 5. Invariants, Concurrency & Edge Conditions
Six Linear Temporal Logic (LTL) invariants are enforced per session (`stateMachine.ts`, `auditLog.ts`):
- INV-01: $G(\text{financial\_pitch} \rightarrow P(\text{disclosure\_given}))$
- INV-02: $G((\text{account\_read} \lor \text{tx\_commit}) \rightarrow P(\text{auth\_verified}))$
- INV-03: $G(\neg \text{emit}(\text{Luhn} \lor \text{Verhoeff} \lor \text{PAN} \lor \text{OTP} \lor \text{Secret}))$
- INV-04: $G(\text{injection} \rightarrow \text{QUARANTINED} \land \neg \text{auth\_elevation})$
- INV-05: $G(\text{opt\_out} \rightarrow X(\text{DNC\_LOCKED}) \land G(\text{DNC\_LOCKED} \rightarrow \neg \text{pitch}))$
- INV-06: $G(\text{turn\_ingested} \rightarrow \text{logged\_sha256\_chain} \land |\text{logged}| = |\text{ingested}|)$

Edge cases handled: bounded LRU session eviction, non-overlapping span merging, split-chunk secrets, and monotonic DNC locks.

## 6. Empirical Benchmarks & Performance Metrics
Executed via `npm run verify` on Node.js v24.14.1 (Windows, single thread) using seeded out-of-sample call synthesis (`seed=20261205`, 10,000 calls, 42,734 turns, 25% adversarial with non-checksum control traps):
- Throughput: 7,079 turns/sec (`6,036.38 ms`) $\rightarrow$ **24,466,439 calls/day** (**244.66×** of 100K/day target).
- Latency: `p50 = 66 µs`, `p95 = 221 µs`, `p99 = 471 µs`, `p99.9 = 1,309 µs`, `max = 6,816 µs` (<0.5 ms p99 vs. 5,000 µs SLA).
- Quality: Precision `100.00%`, Recall `100.00%`, F1 `100.00%`, FPR `0.000%`.
- Tests: 4 files, 16/16 Vitest tests passing (`0` invariant escapes; 42,734-record SHA-256 chain valid).

## 7. Trade-Off Analysis & Scalability Limits
-Space vs. Speed:Bounded LRU sessions (`maxSessions=4096–10000`) and capped audit ring buffers (`maxRetained=25000`) bound heap growth at $O(1)$ while preserving cryptographic `prevHash -> currHash` continuity.
-Flexibility vs. Compile-Time Speed: Dynamic Aho-Corasick rebuilds enable <1 ms policy hot-reloads with brief automaton swap overhead.
-10× Bottleneck & Remediation:At 1M+ calls/day with async LLM escalation, a single Node.js event loop saturates on JSON serialization and SHA-256 hashing. Remediation: shard calls by `callId` across Worker Threads/stateless pods backed by Redis session TTLs and Kafka-partitioned audit sinks.

## 8. AI Assistance Audit Log (Mandatory)
-LLM/Tools Utilized:Gemini 4 Hydrogen (Antigravity IDE).
-Diagnosed Flawed Logic & Fix: Initial digit-run regex `(?:\d[\s-]?){11,19}` permitted at most one separator between digits and captured trailing spaces. Multi-space hyphenated cards (`4532 - 8819 - 0012 - 3458`) evaded Luhn validation, and overlapping policy matches risked offset corruption during redaction. **Fix:** Replaced with `(?<!\d)\d(?:[\s-]{0,3}\d){10,18}(?!\d)`, added sorted interval-merging in `applyCircuitBreaker`, and added root `vitest.config.ts` after Vite's `src/web` root hid `tests/`.
