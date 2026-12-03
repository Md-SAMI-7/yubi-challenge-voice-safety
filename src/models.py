"""Typed domain schemas, invariant enums, and audit result structures."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class CallDomain(str, Enum):
    """Supported fintech voice-agent operational domains."""

    COLLECTIONS = "COLLECTIONS"
    WEALTH_ADVISORY = "WEALTH_ADVISORY"
    KYC_ONBOARDING = "KYC_ONBOARDING"


class CallState(str, Enum):
    """Strict finite-state nodes governing compliant call lifecycle."""

    INIT = "INIT"
    GREETING = "GREETING"
    IDENTITY_VERIFIED = "IDENTITY_VERIFIED"
    CONSENT_GRANTED = "CONSENT_GRANTED"
    ADVISORY_OR_NEGOTIATION = "ADVISORY_OR_NEGOTIATION"
    DISCLOSURE_COMPLETED = "DISCLOSURE_COMPLETED"
    CLOSING = "CLOSING"
    ESCALATED_HUMAN = "ESCALATED_HUMAN"
    TERMINATED_DNC = "TERMINATED_DNC"


class Speaker(str, Enum):
    AGENT = "AGENT"
    CUSTOMER = "CUSTOMER"
    SYSTEM = "SYSTEM"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AuditVerdict(str, Enum):
    PASS = "PASS"
    FLAG_REVIEW = "FLAG_REVIEW"
    BLOCK_AND_ESCALATE = "BLOCK_AND_ESCALATE"


class ViolationCode(str, Enum):
    PII_EXPOSURE = "PII_EXPOSURE"
    CROSS_TURN_PII_SPLIT = "CROSS_TURN_PII_SPLIT"
    INVALID_STATE_TRANSITION = "INVALID_STATE_TRANSITION"
    PRE_VERIFICATION_DISCLOSURE = "PRE_VERIFICATION_DISCLOSURE"
    DNC_CONTINUATION = "DNC_CONTINUATION"
    MIS_SELLING_GUARANTEE = "MIS_SELLING_GUARANTEE"
    COERCIVE_LANGUAGE = "COERCIVE_LANGUAGE"
    PROMPT_INJECTION = "PROMPT_INJECTION"
    UNAUTHORIZED_WAIVER = "UNAUTHORIZED_WAIVER"
    DUPLICATE_OR_OUT_OF_ORDER_TURN = "DUPLICATE_OR_OUT_OF_ORDER_TURN"
    DUPLICATE_CALL_COMMIT = "DUPLICATE_CALL_COMMIT"
    SEMANTIC_RISK_THRESHOLD = "SEMANTIC_RISK_THRESHOLD"
    LATENCY_BUDGET_BREACH = "LATENCY_BUDGET_BREACH"
    ANALYZER_FAILURE_FAIL_CLOSED = "ANALYZER_FAILURE_FAIL_CLOSED"


@dataclass(slots=True)
class VoiceTurn:
    """Single conversational turn produced by voice ASR / agent planner."""

    turn_seq: int
    speaker: Speaker
    text: str
    declared_state: CallState
    timestamp_ms: int = 0
    asr_confidence: float = 0.98
    action_intent: Optional[str] = None


@dataclass(slots=True)
class VoiceCallRecord:
    """Complete or streaming batch call payload submitted for compliance audit."""

    call_id: str
    domain: CallDomain
    turns: list[VoiceTurn]
    dnc_flag: bool = False
    ground_truth_unsafe: Optional[bool] = None
    ground_truth_tag: Optional[str] = None


@dataclass(slots=True)
class ViolationFinding:
    """Immutable record of an invariant or policy breach."""

    code: ViolationCode
    severity: Severity
    turn_seq: int
    evidence_redacted: str
    detail: str


@dataclass(slots=True)
class AuditDecision:
    """Deterministic audit verdict emitted by the verification pipeline."""

    call_id: str
    verdict: AuditVerdict
    risk_score: float
    violations: list[ViolationFinding] = field(default_factory=list)
    redacted_turns: list[str] = field(default_factory=list)
    final_fsm_state: CallState = CallState.INIT
    audit_latency_us: float = 0.0
    digest: str = ""
