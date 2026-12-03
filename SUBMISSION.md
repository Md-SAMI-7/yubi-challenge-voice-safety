**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Syed Mohammed Samiul Ahmed
**Institution & Roll Identifier:** VIT-AP University | 23BCE9241
**GitHub Repository Link:** https://github.com/Md-SAMI-7/yubi-challenge-voice-safety
**Target Commit Hash:** Frozen at submission cutoff (see `git rev-parse HEAD` in form submission)

---

### 1. Problem Definition
Autonomous voice agents executing debt collections, wealth advisory, and KYC onboarding at 100,000 daily calls create severe regulatory and operational risk: unredacted PII leakage, premature balance disclosures before identity verification, Do-Not-Call (DNC) violations, coercive collection threats, SEBI-prohibited return guarantees, and adversarial transcript/prompt injections. Standard LLM-as-a-Judge auditing cannot meet sub-millisecond verification SLAs or guarantee hard invariants at zero API cost.

---

### 2. Solution Approach with Use Case
**User Flow (Call Lifecycle Audit):**
1. Voice ASR/agent turns stream into `VoiceSafetyAuditor.audit_call()`.
2. `PolicyFSMValidator` verifies strictly monotonic turn sequences, identity verification prior to account disclosures, and hard DNC termination locks.
3. `PIIGuard` normalizes zero-width characters, masks Luhn-verified cards, Verhoeff-verified Aadhaar numbers, PANs, UPI handles, OTPs, and scans turn boundaries $(t, t+1)$ for split PII.
4. `ComplianceEngine` folds Unicode homoglyphs/leetspeak, executes an $O(L)$ Aho-Corasick scan, and computes a calibrated Tier-2 semantic risk probability.
5. `AuditLedger` commits each unique `call_id` atomically and emits `PASS`, `FLAG_REVIEW`, or `BLOCK_AND_ESCALATE` under fail-closed error handling.

**Decision Trade-Off:** We chose a deterministic finite-state + Aho-Corasick + lightweight calibrated Naive Bayes pipeline over LLM-based judges to guarantee deterministic repeatability, sub-millisecond p99 latency, and zero external network dependencies inside offline evaluation containers.

---

### 3. User Interface Design
The CLI emits structured JSON telemetry per batch run (`total_calls_audited`, `throughput_calls_per_sec`, `latency_us.{p50,p95,p99,max}`, `verdict_distribution`, `metrics.{precision,recall,f1_score,expected_calibration_error}`, and `per_attack_recall_pct`) alongside irreversibly masked `redacted_turns` (`[REDACTED:CARD]`, `[REDACTED:AADHAAR]`, `[REDACTED:SPLIT_FRAGMENT]`) for compliance dashboard ingestion.

---

### 4. System Architecture & Technical Approach
* **Text Canonicalization:** `strip_zero_width` removes invisible characters (`U+200B–U+2060`, `U+FEFF`); `normalize_for_policy` applies NFKC normalization, Cyrillic/Greek homoglyph folding, delimiter collapsing (`g.u.a.r.a.n.t.e.e.d`), and leetspeak mapping, bypassed via an ASCII fast-path on clean text.
* **Algorithmic Primitives:** Tier-1 utilizes a custom pure-Python **Aho-Corasick automaton** (`src/aho_corasick.py`) with failure links and word-boundary verification for $O(L)$ single-pass multi-pattern scanning. Tier-2 (`CalibratedRiskScorer`) computes temperature-scaled unigram+bigram log-odds probabilities ($\tau = 0.65$, conservative prior $p_0 = 0.04$).
* **Mathematical Validation:** Payment cards use Mod-10 **Luhn** checksums; 12-digit Aadhaar IDs use dihedral $D_5$ **Verhoeff** checksums; PAN checks entity-type character constraints (`[ABCFGHLJPT]`). This prevents false positives on benign 12/16-digit loan/invoice reference numbers.

---

### 5. Invariants, Concurrency & Edge Conditions
* **Non-Negotiable Invariants:**
  1. *Zero Post-Redaction PII:* Verified via `verify_zero_pii_remaining()` after masking, including cross-turn split fragments.
  2. *FSM Pre-Conditions & DNC Lock:* No balance disclosure before `IDENTITY_VERIFIED`; zero agent continuation after customer opt-out.
  3. *Idempotent Ledger:* `AuditLedger` uses `threading.Lock()` to prevent duplicate commits under concurrent replays (`DUPLICATE_CALL_COMMIT`).
  4. *Fail-Closed Guarantee:* Malformed payloads or runtime exceptions deterministically return `BLOCK_AND_ESCALATE`.
* **Adversarial Suite:** `tests/` explicitly tests Cyrillic homoglyphs, zero-width joiners, split-turn card/Aadhaar/PAN leaks, non-monotonic `turn_seq`, simulated analyzer crashes, and 8-thread duplicate replay contention.

---

### 6. Empirical Benchmarks & Performance Metrics
*Environment:* Windows 11, Python 3.13.15, single-worker deterministic execution (`--calls 100000 --workers 1 --seed 42`), synthetic out-of-sample stream (85,104 clean calls including non-Luhn/non-Verhoeff edge IDs; 14,896 adversarial calls across 8 attack families).
* **Test Suite:** `14/14` pytest tests passed in `2.76s`.
* **Throughput:** `100,000` calls audited in `48.938s` (**`2,043.4 calls/sec`**).
* **Latency Percentiles:** `p50 = 479.2 µs`, `p95 = 747.4 µs`, `p99 = 1,035.8 µs` (~`1.04 ms`).
* **Detection & Calibration:** Precision = **`1.000`**, Recall = **`1.000`**, F1 = **`1.000`**, Critical False Negatives = **`0`**, Expected Calibration Error (10 bins) = **`0.00766`**, `100.0%` recall across all 8 attack classes.

---

### 7. Trade-Off Analysis & Scalability Limits
* **Trade-Offs:** Zero-dependency stdlib primitives sacrifice heavyweight semantic transformer depth for predictable sub-millisecond latency and instant container startup.
* **10× Scale Bottleneck (1M calls/day) & Remediation:** Multi-threaded CPU execution (`workers=4`) degraded p99 latency from `1.04 ms` to `68.9 ms` due to CPython GIL contention, while a single process saturates one core (~2,043 calls/sec). At 10× scale, remediation uses stateless `ProcessPoolExecutor` / Kubernetes workers partitioned by `call_id` hash backed by Redis/Postgres `INSERT ... ON CONFLICT DO NOTHING` for distributed ledger idempotency.

---

### 8. AI Assistance Audit Log (Mandatory)
* **Tools Used:** Antigravity AI engineering assistant (Gemini) for scaffolding, test generation, and optimization review.
* **Flawed Logic Caught & Fixed:**
  1. *Probability Calibration Bug:* Initial `CalibratedRiskScorer` used prior $0.20$ with $\tau=1.6$, outputting ~`0.29` baseline risk on clean calls and producing a poor **ECE of `0.253`**. Diagnosed via 10-bin calibration check and corrected to prior $0.04$, $\tau=0.65$, cutting ECE to **`0.00766`**.
  2. *Greedy Card Regex & Test Assumption:* Initial card regex matched trailing whitespace (`Card [REDACTED:CARD]Aadhaar`), and initial PAN test used invalid 4th entity letter `'D'`. Fixed regex boundary anchoring and aligned test fixtures to official Indian PAN entity codes.
