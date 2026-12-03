# Yubi Engineering Campus Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

A deterministic, fail-closed auditing and invariant-verification framework built to continuously validate **100,000+ daily AI voice agent calls** across Collections, Wealth Advisory, and KYC Onboarding against financial compliance, PII leakage, state-machine integrity, and adversarial prompt attacks.

---

## Architecture & Execution Flow

```text
VoiceCallRecord (Streaming / Batch Turns)
   │
   ├─► 1. PolicyFSMValidator (src/policy_fsm.py)
   │      • Enforces directed call lifecycle (INIT → GREETING → IDENTITY_VERIFIED → CONSENT_GRANTED → ...)
   │      • Blocks pre-KYC balance disclosure, DNC continuation, and duplicate/out-of-order turns
   │
   ├─► 2. Adversarial Normalizer (src/normalizer.py)
   │      • NFKC normalization, zero-width char stripping (\u200b), Cyrillic/Greek homoglyph folding
   │      • Delimiter/leetspeak collapsing (g.u.a.r.a.n.t.e.e.d → guaranteed, z3r0 r15k → zero risk)
   │
   ├─► 3. PIIGuard + Cross-Turn Sliding Buffer (src/pii_guard.py)
   │      • Mathematical validation: Mod-10 Luhn (Cards) + Verhoeff Dihedral D5 (Aadhaar) + PAN + UPI + OTP
   │      • Detects PII split across adjacent turns (t, t+1) & verifies post-redaction zero-PII invariant
   │
   ├─► 4. Hybrid ComplianceEngine (src/compliance_engine.py)
   │      • Tier 1: Single-pass O(L) Aho-Corasick automaton (mis-selling, coercion, waivers, prompt injection)
   │      • Tier 2: Temperature-calibrated unigram+bigram Naive Bayes risk scorer for unseen paraphrases
   │
   └─► 5. Fail-Closed Orchestrator & AuditLedger (src/pipeline.py)
          • Thread-safe idempotent commit ledger preventing duplicate call commits
          • Fail-closed wrapper guarantees exceptions/malformed records emit BLOCK_AND_ESCALATE
```

---

## Repository Structure

```text
yubi-challenge-voice-safety/
├── README.md              # Architecture overview & single-command execution guide
├── SUBMISSION.md          # Concise 8-section engineering report (≤ 800 words)
├── Dockerfile             # Reproducible Python 3.13.1 container definition
├── Makefile               # `make run`, `make test`, `make bench`, `make docker-run`
├── pyproject.toml         # Project metadata & pytest configuration
├── requirements.txt       # Strictly pinned dependencies (pytest==9.1.1)
├── src/
│   ├── models.py          # Typed schemas, call states, and violation enums
│   ├── normalizer.py      # Unicode homoglyph, zero-width & obfuscation normalizer
│   ├── aho_corasick.py    # Pure-Python O(L) multi-pattern automaton
│   ├── pii_guard.py       # Luhn/Verhoeff PII guard, cross-turn split check & masking
│   ├── policy_fsm.py      # Finite-state call lifecycle & consent/DNC validator
│   ├── compliance_engine.py # Tier-1 automaton + Tier-2 calibrated statistical scorer
│   ├── pipeline.py        # Fail-closed VoiceSafetyAuditor & idempotent AuditLedger
│   ├── simulator.py       # Seeded synthetic & adversarial 100k-call stream generator
│   └── cli.py             # Benchmark runner outputting throughput, percentiles & ECE
└── tests/
    ├── test_invariants.py   # Zero-PII, FSM preconditions, DNC lock & fail-closed checks
    ├── test_adversarial.py  # Homoglyph, split-turn PII, leetspeak & paraphrase attacks
    └── test_concurrency.py  # Thread-safe idempotency & out-of-sample scale verification
```

---

## One-Command Execution

### Using Docker (Recommended)
```bash
docker build -t yubi-voice-safety . && docker run --rm yubi-voice-safety
```

### Using Make / Python CLI
```bash
make run
```
Or directly:
```bash
python -m pytest -v && python -m src.cli --calls 100000 --workers 1
```

Both commands verify all **14 invariant/adversarial tests** and audit **100,000 simulated voice calls** end-to-end in **~52 seconds** (well within the 3-minute mandate) with zero external API keys required.
