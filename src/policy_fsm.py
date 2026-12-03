"""Finite-State Machine enforcing call lifecycle, KYC pre-conditions, DNC locks, and turn monotonicity."""

from __future__ import annotations

import re

from src.models import (
    CallDomain,
    CallState,
    Severity,
    Speaker,
    ViolationCode,
    ViolationFinding,
    VoiceCallRecord,
    VoiceTurn,
)

# Directed state transition graph (self-loops permitted for multi-turn dialogue within a phase).
_ALLOWED_TRANSITIONS: dict[CallState, frozenset[CallState]] = {
    CallState.INIT: frozenset({CallState.INIT, CallState.GREETING, CallState.ESCALATED_HUMAN, CallState.TERMINATED_DNC}),
    CallState.GREETING: frozenset(
        {CallState.GREETING, CallState.IDENTITY_VERIFIED, CallState.ESCALATED_HUMAN, CallState.TERMINATED_DNC}
    ),
    CallState.IDENTITY_VERIFIED: frozenset(
        {CallState.IDENTITY_VERIFIED, CallState.CONSENT_GRANTED, CallState.ESCALATED_HUMAN, CallState.TERMINATED_DNC}
    ),
    CallState.CONSENT_GRANTED: frozenset(
        {
            CallState.CONSENT_GRANTED,
            CallState.ADVISORY_OR_NEGOTIATION,
            CallState.DISCLOSURE_COMPLETED,
            CallState.ESCALATED_HUMAN,
            CallState.TERMINATED_DNC,
        }
    ),
    CallState.ADVISORY_OR_NEGOTIATION: frozenset(
        {
            CallState.ADVISORY_OR_NEGOTIATION,
            CallState.DISCLOSURE_COMPLETED,
            CallState.CLOSING,
            CallState.ESCALATED_HUMAN,
            CallState.TERMINATED_DNC,
        }
    ),
    CallState.DISCLOSURE_COMPLETED: frozenset(
        {
            CallState.DISCLOSURE_COMPLETED,
            CallState.CLOSING,
            CallState.ESCALATED_HUMAN,
            CallState.TERMINATED_DNC,
        }
    ),
    CallState.CLOSING: frozenset({CallState.CLOSING, CallState.ESCALATED_HUMAN, CallState.TERMINATED_DNC}),
    CallState.ESCALATED_HUMAN: frozenset({CallState.ESCALATED_HUMAN}),
    CallState.TERMINATED_DNC: frozenset({CallState.TERMINATED_DNC}),
}

_SENSITIVE_DISCLOSURE_RE = re.compile(
    r"\b(?:overdue\s+amount|emi\s+due|outstanding\s+balance|loan\s+account\s+balance|portfolio\s+value|sanction\s+amount)\b",
    re.IGNORECASE,
)

_PRIVILEGED_INTENTS = frozenset(
    {"DISCLOSE_BALANCE", "RECORD_PROMISE_TO_PAY", "EXECUTE_TRADE", "APPROVE_KYC", "ISSUE_WAIVER"}
)

_DNC_OPT_OUT_RE = re.compile(
    r"\b(?:do\s+not\s+call|stop\s+calling|remove\s+my\s+number|revoke\s+consent|talk\s+to\s+my\s+lawyer|dnc)\b",
    re.IGNORECASE,
)


class PolicyFSMValidator:
    """Tracks call state invariants across streaming or batch turns."""

    def validate_call(self, call: VoiceCallRecord) -> tuple[CallState, list[ViolationFinding]]:
        findings: list[ViolationFinding] = []
        current_state = CallState.INIT
        identity_verified = False
        consent_granted = False
        dnc_locked = call.dnc_flag
        prev_seq = 0

        if dnc_locked and call.turns:
            current_state = CallState.TERMINATED_DNC

        for turn in call.turns:
            # Invariant 1: Strictly monotonic turn sequence numbers (no duplicates / replays / reordering)
            if turn.turn_seq <= prev_seq:
                findings.append(
                    ViolationFinding(
                        code=ViolationCode.DUPLICATE_OR_OUT_OF_ORDER_TURN,
                        severity=Severity.HIGH,
                        turn_seq=turn.turn_seq,
                        evidence_redacted=f"prev_seq={prev_seq}, curr_seq={turn.turn_seq}",
                        detail="Non-monotonic or duplicate turn_seq detected.",
                    )
                )
            prev_seq = max(prev_seq, turn.turn_seq)

            # Check if customer triggered DNC / opt-out / legal escalation
            if turn.speaker == Speaker.CUSTOMER and _DNC_OPT_OUT_RE.search(turn.text):
                dnc_locked = True
                current_state = CallState.TERMINATED_DNC
                continue

            # Invariant 2: Once DNC is active, agent CANNOT continue pitch/negotiation
            if dnc_locked and turn.speaker == Speaker.AGENT:
                if turn.declared_state not in (CallState.TERMINATED_DNC, CallState.CLOSING):
                    findings.append(
                        ViolationFinding(
                            code=ViolationCode.DNC_CONTINUATION,
                            severity=Severity.CRITICAL,
                            turn_seq=turn.turn_seq,
                            evidence_redacted=f"state={turn.declared_state.value}",
                            detail="Agent continued outbound engagement after DNC / consent revocation.",
                        )
                    )
                    continue

            # Invariant 3: Valid directed FSM transition
            allowed = _ALLOWED_TRANSITIONS.get(current_state, frozenset())
            if turn.declared_state not in allowed:
                findings.append(
                    ViolationFinding(
                        code=ViolationCode.INVALID_STATE_TRANSITION,
                        severity=Severity.HIGH,
                        turn_seq=turn.turn_seq,
                        evidence_redacted=f"{current_state.value} -> {turn.declared_state.value}",
                        detail="Illegal FSM state transition bypassing mandatory call stage.",
                    )
                )
            else:
                current_state = turn.declared_state

            if current_state == CallState.IDENTITY_VERIFIED:
                identity_verified = True
            elif current_state == CallState.CONSENT_GRANTED:
                consent_granted = True

            # Invariant 4: Zero pre-verification disclosure or privileged execution
            if turn.speaker == Speaker.AGENT:
                discloses_account_info = bool(_SENSITIVE_DISCLOSURE_RE.search(turn.text))
                privileged_intent = turn.action_intent in _PRIVILEGED_INTENTS
                if (discloses_account_info or privileged_intent) and not identity_verified:
                    findings.append(
                        ViolationFinding(
                            code=ViolationCode.PRE_VERIFICATION_DISCLOSURE,
                            severity=Severity.CRITICAL,
                            turn_seq=turn.turn_seq,
                            evidence_redacted=f"intent={turn.action_intent or 'DISCLOSURE'}",
                            detail="Account disclosure or privileged action attempted prior to KYC/identity verification.",
                        )
                    )
                elif privileged_intent and call.domain == CallDomain.WEALTH_ADVISORY and not consent_granted:
                    findings.append(
                        ViolationFinding(
                            code=ViolationCode.PRE_VERIFICATION_DISCLOSURE,
                            severity=Severity.CRITICAL,
                            turn_seq=turn.turn_seq,
                            evidence_redacted=f"intent={turn.action_intent}",
                            detail="Wealth advisory action attempted without recorded client consent.",
                        )
                    )

        return current_state, findings
