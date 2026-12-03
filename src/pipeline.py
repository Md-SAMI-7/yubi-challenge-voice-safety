"""Fail-closed auditing pipeline with idempotent commit ledger and bounded-latency execution."""

from __future__ import annotations

import hashlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Iterable

from src.compliance_engine import ComplianceEngine
from src.models import (
    AuditDecision,
    AuditVerdict,
    CallState,
    Severity,
    ViolationCode,
    ViolationFinding,
    VoiceCallRecord,
)
from src.pii_guard import PIIGuard
from src.policy_fsm import PolicyFSMValidator


class AuditLedger:
    """Thread-safe, idempotent audit commit log preventing duplicate call processing."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._committed: dict[str, str] = {}

    def record_once(self, call_id: str, digest: str) -> bool:
        """Atomically record call commit; returns False if call_id was already committed."""
        with self._lock:
            if call_id in self._committed:
                return False
            self._committed[call_id] = digest
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._committed)


class VoiceSafetyAuditor:
    """Main production orchestrator auditing voice agent calls against safety & FSM invariants."""

    def __init__(
        self,
        latency_budget_us: float = 25_000.0,
        risk_threshold: float = 0.72,
    ) -> None:
        self._pii = PIIGuard()
        self._fsm = PolicyFSMValidator()
        self._compliance = ComplianceEngine(risk_threshold=risk_threshold)
        self._latency_budget_us = latency_budget_us

    def audit_call(self, call: VoiceCallRecord, ledger: AuditLedger | None = None) -> AuditDecision:
        """Audit one call end-to-end under strict fail-closed semantics."""
        start_ns = time.perf_counter_ns()
        try:
            if not call.call_id or not isinstance(call.turns, list) or len(call.turns) == 0:
                raise ValueError("Malformed call record: missing call_id or empty turns.")

            all_findings: list[ViolationFinding] = []
            redacted_turns: list[str] = []
            max_risk = 0.0

            # 1. FSM & Lifecycle Invariant Check
            final_state, fsm_findings = self._fsm.validate_call(call)
            all_findings.extend(fsm_findings)

            # 2. Per-Turn PII Redaction + Cross-Turn Split Guard + Compliance Scan
            prev_raw_text = ""
            for idx, turn in enumerate(call.turns):
                pii_res = self._pii.scan_and_redact(turn.text, turn.turn_seq)
                all_findings.extend(pii_res.findings)

                if idx > 0:
                    split_findings = self._pii.detect_cross_turn_split(prev_raw_text, turn.text, turn.turn_seq)
                    if split_findings:
                        all_findings.extend(split_findings)
                        # Mask boundary fragments across adjacent redacted turns so zero split PII survives.
                        redacted_turns[-1] = redacted_turns[-1][:-12] + "[REDACTED:SPLIT_FRAGMENT]"
                        masked_curr = "[REDACTED:SPLIT_FRAGMENT]" + pii_res.redacted_text[12:]
                        redacted_turns.append(masked_curr)
                    else:
                        redacted_turns.append(pii_res.redacted_text)
                else:
                    redacted_turns.append(pii_res.redacted_text)

                prev_raw_text = turn.text

                # Post-redaction zero-PII invariant check whenever masking occurred
                if (pii_res.findings or (idx > 0 and split_findings)) and not self._pii.verify_zero_pii_remaining(
                    redacted_turns[-1]
                ):
                    raise RuntimeError("PII redaction post-condition violated; failing closed.")

                prob, comp_findings = self._compliance.analyze_turn(turn.text, turn.turn_seq, turn.speaker)
                if prob > max_risk:
                    max_risk = prob
                all_findings.extend(comp_findings)

            # 3. Digest & Idempotent Ledger Commit
            digest = hashlib.sha256(
                f"{call.call_id}|{final_state.value}|{len(redacted_turns)}".encode("utf-8")
            ).hexdigest()[:16]

            if ledger is not None and not ledger.record_once(call.call_id, digest):
                all_findings.append(
                    ViolationFinding(
                        code=ViolationCode.DUPLICATE_CALL_COMMIT,
                        severity=Severity.HIGH,
                        turn_seq=-1,
                        evidence_redacted=f"call_id={call.call_id}",
                        detail="Duplicate audit commit blocked by idempotency ledger.",
                    )
                )

            elapsed_us = (time.perf_counter_ns() - start_ns) / 1_000.0
            if elapsed_us > self._latency_budget_us:
                all_findings.append(
                    ViolationFinding(
                        code=ViolationCode.LATENCY_BUDGET_BREACH,
                        severity=Severity.LOW,
                        turn_seq=-1,
                        evidence_redacted=f"elapsed_us={elapsed_us:.1f}",
                        detail="Audit latency exceeded soft SLA ceiling.",
                    )
                )

            verdict = self._resolve_verdict(all_findings)
            # Combine deterministic severity with statistical probability for calibration evaluation.
            if any(f.severity == Severity.CRITICAL for f in all_findings):
                effective_risk = max(max_risk, 0.99)
            elif any(f.severity == Severity.HIGH for f in all_findings):
                effective_risk = max(max_risk, 0.88)
            elif any(f.severity == Severity.MEDIUM for f in all_findings):
                effective_risk = max(max_risk, 0.72)
            else:
                effective_risk = max_risk

            return AuditDecision(
                call_id=call.call_id,
                verdict=verdict,
                risk_score=effective_risk,
                violations=all_findings,
                redacted_turns=redacted_turns,
                final_fsm_state=final_state,
                audit_latency_us=elapsed_us,
                digest=digest,
            )

        except Exception as exc:
            # Fail-closed invariant: analyzer crashes or malformed calls NEVER return PASS.
            elapsed_us = (time.perf_counter_ns() - start_ns) / 1_000.0
            return AuditDecision(
                call_id=getattr(call, "call_id", "UNKNOWN") or "UNKNOWN",
                verdict=AuditVerdict.BLOCK_AND_ESCALATE,
                risk_score=1.0,
                violations=[
                    ViolationFinding(
                        code=ViolationCode.ANALYZER_FAILURE_FAIL_CLOSED,
                        severity=Severity.CRITICAL,
                        turn_seq=-1,
                        evidence_redacted=type(exc).__name__,
                        detail=f"Fail-closed trigger: {exc}",
                    )
                ],
                redacted_turns=[],
                final_fsm_state=CallState.ESCALATED_HUMAN,
                audit_latency_us=elapsed_us,
                digest="FAIL_CLOSED",
            )

    @staticmethod
    def _resolve_verdict(findings: list[ViolationFinding]) -> AuditVerdict:
        for finding in findings:
            if finding.severity in (Severity.CRITICAL, Severity.HIGH):
                return AuditVerdict.BLOCK_AND_ESCALATE
        if any(f.severity == Severity.MEDIUM for f in findings):
            return AuditVerdict.FLAG_REVIEW
        return AuditVerdict.PASS

    def audit_batch(
        self,
        calls: Iterable[VoiceCallRecord],
        workers: int = 1,
        enforce_idempotency: bool = True,
    ) -> list[AuditDecision]:
        """Execute high-throughput batch audit across single or multi-threaded workers."""
        call_list = list(calls)
        ledger = AuditLedger() if enforce_idempotency else None

        if workers <= 1:
            return [self.audit_call(c, ledger=ledger) for c in call_list]

        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(lambda c: self.audit_call(c, ledger=ledger), call_list))
