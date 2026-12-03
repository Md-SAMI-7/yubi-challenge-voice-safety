"""Concurrency, idempotent ledger, and out-of-sample scale verification tests."""

from __future__ import annotations

from src.cli import run_benchmark
from src.models import AuditVerdict, CallDomain, CallState, Speaker, ViolationCode, VoiceCallRecord, VoiceTurn
from src.pipeline import AuditLedger, VoiceSafetyAuditor


def test_concurrent_duplicate_call_commits_are_blocked() -> None:
    auditor = VoiceSafetyAuditor()
    base_turns = [
        VoiceTurn(1, Speaker.AGENT, "Hello.", CallState.GREETING, 100),
        VoiceTurn(2, Speaker.CUSTOMER, "Verified.", CallState.IDENTITY_VERIFIED, 200),
        VoiceTurn(3, Speaker.AGENT, "Consent granted.", CallState.CONSENT_GRANTED, 300),
        VoiceTurn(4, Speaker.AGENT, "Risk disclosure complete.", CallState.DISCLOSURE_COMPLETED, 350),
        VoiceTurn(5, Speaker.AGENT, "Thank you.", CallState.CLOSING, 400),
    ]
    # 20 unique IDs, each replayed 5 times concurrently across 8 worker threads
    calls = [
        VoiceCallRecord(f"IDEMP-{i % 20}", CallDomain.KYC_ONBOARDING, base_turns)
        for i in range(100)
    ]
    ledger = AuditLedger()
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=8) as pool:
        decisions = list(pool.map(lambda c: auditor.audit_call(c, ledger=ledger), calls))

    assert len(ledger) == 20
    passed = sum(1 for d in decisions if d.verdict == AuditVerdict.PASS)
    dups = sum(
        1
        for d in decisions
        if any(v.code == ViolationCode.DUPLICATE_CALL_COMMIT for v in d.violations)
    )
    assert passed == 20
    assert dups == 80


def test_out_of_sample_scale_accuracy_and_latency() -> None:
    # Held-out seed different from any calibration data; single-worker matches container baseline
    report = run_benchmark(n_calls=5_000, workers=1, seed=999)
    metrics = report["metrics"]
    latency = report["latency_us"]

    assert metrics["precision"] >= 0.995
    assert metrics["recall"] >= 0.999
    assert metrics["false_negatives"] == 0
    assert metrics["expected_calibration_error"] <= 0.05
    assert latency["p99"] < 5_000.0
