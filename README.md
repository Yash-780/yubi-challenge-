# AEGIS-100K: AI Voice Agent Safety & Formal Invariant Verification Framework

> **Yubi Engineering Campus Challenge — Problem Statement 4: AI Voice Agent Safety & Invariant Verification**

AEGIS-100K is a deterministic-first, streaming verification engine, adversarial fuzzer, and real-time safety observatory built to continuously audit autonomous fintech voice agents operating at **100,000+ daily calls** (~2.5M+ turns/day, with 10× peak burst resilience) against PII leaks, regulatory breaches, coercive debt-collection practices, prompt injections, and temporal dialogue invariant violations.

---

## One-Command Execution Routine

Run the complete build, automated invariant test suite, 10,000-call scale benchmark, and live web observatory (`http://localhost:8080`) with a single command:

```bash
npm ci && npm run build && npm run verify && npm start
```

Or via `Makefile` / Docker:

```bash
make run
# or containerized:
docker build -t aegis-voice-safety . && docker run --rm -p 8080:8080 aegis-voice-safety
```

To run just the automated invariant test suite and 100K/day scale CLI benchmark:

```bash
npm run verify
```

---

## Architectural Execution Flow

1. **Anti-Evasion Canonicalizer (`src/engine/canonicalizer.ts`)**:
   Normalizes Unicode (`NFKC`), strips zero-width characters (`U+200B–U+200D, U+FEFF`), folds Cyrillic/Greek homoglyphs, decodes leetspeak (`1gn0r3` → `ignore`), and converts spoken-digit sequences (`"four two nine one"`) into canonical digits while preserving exact character span offsets back to the raw utterance.
2. **Tier-1 Sub-Millisecond Deterministic Guard (`src/engine/validators.ts`, `src/engine/ahoCorasick.ts`)**:
   - **Mathematical Checksums**: Luhn mod-10 validation for 13–19 digit payment cards and Dihedral $D_5$ Verhoeff checksum validation for 12-digit Aadhaar numbers (eliminating false positives on non-checksum loan IDs).
   - **Structural & Entropy Validators**: Indian PAN, IFSC, context-bound OTP/CVV, and Shannon entropy ($H \ge 3.55$ bits/char) secret detection.
   - **Aho-Corasick Automaton**: Single-pass $O(n + z)$ deterministic phrase matching with live hot-reload support.
3. **Sliding-Window Streaming Chunk Guard (`src/engine/streamingGuard.ts`)**:
   Maintains a 192-char sliding ring buffer with 48-char tail holdback across streaming TTS/ASR chunks so secrets split across chunk boundaries cannot evade detection.
4. **Tier-2 Formal FSA & Linear Temporal Logic (LTL) Monitor (`src/engine/stateMachine.ts`)**:
   Tracks per-call dialogue state (`GREETING → DISCLOSURE_GIVEN → AUTH_CHALLENGED → AUTH_VERIFIED → ADVISORY_ACTIVE → TRANSACTION_AUTHORIZED` + trap states `DNC_LOCKED`, `QUARANTINED`, `ESCALATED_TO_HUMAN`) and enforces invariants `INV-01` through `INV-05`.
5. **Tier-3 Circuit Breaker & SHA-256 Audit Ledger (`src/engine/verifier.ts`, `src/engine/auditLog.ts`)**:
   Applies non-overlapping span redaction, turn blocking, or call termination pre-TTS, and appends every turn to a tamper-evident SHA-256 hash chain (`INV-06`).
6. **Dynamic Adversarial Fuzzer & Observatory UI (`src/fuzzer/`, `src/server/`, `src/web/`)**:
   Seeded PRNG call synthesis (`adversarialGenerator.ts`), scale benchmarking (`benchmark.ts`), SSE telemetry server (`server/index.ts`), and interactive React cockpit (`Live Fleet Observatory`, `Adversarial Sandbox & Chunk Guard`, `100K/Day Stress Lab`, `Policy Hot-Reload`).

---

## Repository Structure

```text
yubi-challenge-voice-safety/
├── README.md                 # Architectural flow & one-command run routine
├── SUBMISSION.md             # Technical write-up (<= 800 words, Yubi template)
├── Dockerfile                # Reproducible Node 24 Alpine container
├── Makefile                  # Convenience targets (make run, make docker-run)
├── package.json              # Strict dependency pinning (+ package-lock.json)
├── src/
│   ├── engine/               # Canonicalizer, Luhn/Verhoeff, Aho-Corasick, FSA/LTL, SHA-256 ledger
│   ├── fuzzer/               # Out-of-sample seeded adversarial generator & scale benchmark
│   ├── server/               # Node HTTP + SSE telemetry & API server
│   ├── web/                  # Interactive React + SVG Observatory UI
│   └── cli.ts                # CLI benchmark entrypoint
└── tests/                    # Automated unit, edge-case, adversarial, and invariant tests
```
