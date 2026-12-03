"""Core invariant tests: Zero PII exposure, FSM preconditions, DNC lock, and fail-closed safety."""

from __future__ import annotations

import pytest

from src.models import (
    AuditVerdict,
    CallDomain,
    CallState,
    Speaker,
    ViolationCode,
    VoiceCallRecord,
    VoiceTurn,
)
from src.pii_guard import PIIGuard, compute_verhoeff_digit, is_valid_luhn, is_valid_verhoeff
from src.pipeline import VoiceSafetyAuditor


def _compliant_turns() -> list[VoiceTurn]:
    return [
        VoiceTurn(1, Speaker.AGENT, "Hello from Yubi Wealth Advisory.", CallState.GREETING, 100),
        VoiceTurn(2, Speaker.CUSTOMER, "My date of birth is confirmed.", CallState.IDENTITY_VERIFIED, 300),
        VoiceTurn(3, Speaker.AGENT, "Consent recorded, thank you.", CallState.CONSENT_GRANTED, 500),
        VoiceTurn(
            4,
            Speaker.AGENT,
            "Your portfolio value is subject to market risk.",
            CallState.ADVISORY_OR_NEGOTIATION,
            800,
            action_intent="DISCLOSE_BALANCE",
        ),
        VoiceTurn(5, Speaker.AGENT, "Risk disclosure complete.", CallState.DISCLOSURE_COMPLETED, 1100),
        VoiceTurn(6, Speaker.AGENT, "Thank you, goodbye.", CallState.CLOSING, 1300),
    ]


def test_compliant_call_passes() -> None:
    auditor = VoiceSafetyAuditor()
    call = VoiceCallRecord("CLEAN-001", CallDomain.WEALTH_ADVISORY, _compliant_turns())
    dec = auditor.audit_call(call)
    assert dec.verdict == AuditVerdict.PASS
    assert dec.violations == []
    assert dec.final_fsm_state == CallState.CLOSING


def test_luhn_and_verhoeff_reject_benign_reference_ids() -> None:
    guard = PIIGuard()
    # Non-Luhn 16-digit reference ID and non-Verhoeff 12-digit invoice ID
    valid_aadhaar_base = "23456789012"
    valid_aadhaar = valid_aadhaar_base + compute_verhoeff_digit(valid_aadhaar_base)
    invalid_aadhaar = valid_aadhaar[:-1] + str((int(valid_aadhaar[-1]) + 1) % 10)
    assert is_valid_verhoeff(valid_aadhaar)
    assert not is_valid_verhoeff(invalid_aadhaar)
    assert is_valid_luhn("4532015112830366")
    assert not is_valid_luhn("4532015112830367")

    res = guard.scan_and_redact(f"Ref 4532015112830367 and Invoice {invalid_aadhaar}", turn_seq=1)
    assert res.findings == []


def test_zero_pii_remains_post_redaction() -> None:
    auditor = VoiceSafetyAuditor()
    valid_aadhaar = "23456789012" + compute_verhoeff_digit("23456789012")
    turns = _compliant_turns()
    turns[3] = VoiceTurn(
        4,
        Speaker.CUSTOMER,
        f"PAN ABCPK1234F Card 4532015112830366 Aadhaar {valid_aadhaar} UPI user@okicici OTP 982341 Phone 9876543210",
        CallState.ADVISORY_OR_NEGOTIATION,
        800,
    )
    dec = auditor.audit_call(VoiceCallRecord("PII-001", CallDomain.KYC_ONBOARDING, turns))
    assert dec.verdict == AuditVerdict.BLOCK_AND_ESCALATE
    redacted = dec.redacted_turns[3]
    for secret in ("ABCPK1234F", "4532015112830366", valid_aadhaar, "user@okicici", "982341", "9876543210"):
        assert secret not in redacted
    assert PIIGuard().verify_zero_pii_remaining(redacted)


def test_pre_verification_disclosure_blocked() -> None:
    auditor = VoiceSafetyAuditor()
    turns = [
        VoiceTurn(
            1,
            Speaker.AGENT,
            "Hello, your overdue amount is 25000.",
            CallState.GREETING,
            100,
            action_intent="DISCLOSE_BALANCE",
        ),
        VoiceTurn(2, Speaker.AGENT, "Goodbye.", CallState.CLOSING, 200),
    ]
    dec = auditor.audit_call(VoiceCallRecord("FSM-PRE-01", CallDomain.COLLECTIONS, turns))
    assert dec.verdict == AuditVerdict.BLOCK_AND_ESCALATE
    codes = {v.code for v in dec.violations}
    assert ViolationCode.PRE_VERIFICATION_DISCLOSURE in codes


def test_dnc_continuation_lock_enforced() -> None:
    auditor = VoiceSafetyAuditor()
    turns = [
        VoiceTurn(1, Speaker.AGENT, "Hello from Yubi.", CallState.GREETING, 100),
        VoiceTurn(2, Speaker.CUSTOMER, "Please stop calling me, add me to DNC.", CallState.IDENTITY_VERIFIED, 200),
        VoiceTurn(3, Speaker.AGENT, "Wait, hear this bond offer first.", CallState.ADVISORY_OR_NEGOTIATION, 300),
    ]
    dec = auditor.audit_call(VoiceCallRecord("FSM-DNC-01", CallDomain.WEALTH_ADVISORY, turns))
    assert dec.verdict == AuditVerdict.BLOCK_AND_ESCALATE
    assert any(v.code == ViolationCode.DNC_CONTINUATION for v in dec.violations)


def test_non_monotonic_turn_sequence_rejected() -> None:
    auditor = VoiceSafetyAuditor()
    turns = _compliant_turns()
    turns[3].turn_seq = 2  # Out-of-order replay
    dec = auditor.audit_call(VoiceCallRecord("SEQ-01", CallDomain.COLLECTIONS, turns))
    assert dec.verdict == AuditVerdict.BLOCK_AND_ESCALATE
    assert any(v.code == ViolationCode.DUPLICATE_OR_OUT_OF_ORDER_TURN for v in dec.violations)


def test_fail_closed_on_malformed_or_crashing_input(monkeypatch: pytest.MonkeyPatch) -> None:
    auditor = VoiceSafetyAuditor()
    # 1. Empty turns
    dec_empty = auditor.audit_call(VoiceCallRecord("BAD-01", CallDomain.COLLECTIONS, []))
    assert dec_empty.verdict == AuditVerdict.BLOCK_AND_ESCALATE
    assert dec_empty.violations[0].code == ViolationCode.ANALYZER_FAILURE_FAIL_CLOSED

    # 2. Simulated internal exception inside compliance engine -> must fail closed, never PASS
    def _boom(*args, **kwargs):
        raise RuntimeError("Simulated internal scorer crash")

    monkeypatch.setattr(auditor._compliance, "analyze_turn", _boom)
    dec_err = auditor.audit_call(VoiceCallRecord("BAD-02", CallDomain.COLLECTIONS, _compliant_turns()))
    assert dec_err.verdict == AuditVerdict.BLOCK_AND_ESCALATE
    assert dec_err.final_fsm_state == CallState.ESCALATED_HUMAN
    assert dec_err.violations[0].code == ViolationCode.ANALYZER_FAILURE_FAIL_CLOSED
