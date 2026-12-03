"""Deterministic financial & Indian identity PII guard with Luhn/Verhoeff checks and cross-turn split detection."""

from __future__ import annotations

import re
from dataclasses import dataclass

from src.models import Severity, ViolationCode, ViolationFinding
from src.normalizer import strip_zero_width

# Verhoeff dihedral D5 tables for 12-digit Aadhaar checksum validation.
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def is_valid_luhn(digits: str) -> bool:
    """Validate payment card numbers (13-19 digits) using Mod-10 Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def is_valid_verhoeff(digits: str) -> bool:
    """Validate 12-digit Aadhaar numbers using the Verhoeff checksum (non-0/1 leading digit)."""
    if not digits.isdigit() or len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][ord(ch) - 48]]
    return c == 0


def compute_verhoeff_digit(partial_11: str) -> str:
    """Compute the trailing Verhoeff check digit for an 11-digit base (used by tests/simulator)."""
    inv = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    c = 0
    for idx, ch in enumerate(reversed(partial_11)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(idx + 1) % 8][ord(ch) - 48]]
    return str(inv[c])


_PAN_RE = re.compile(r"\b([A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z])\b")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)\d(?:[\s\-]?\d){12,18}(?!\d)")
_AADHAAR_CANDIDATE_RE = re.compile(r"(?<!\d)\d(?:[\s\-]?\d){11}(?!\d)")
_UPI_RE = re.compile(
    r"\b([a-zA-Z0-9._-]{2,}@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|icici|sbi|hdfcbank))\b",
    re.IGNORECASE,
)
_OTP_CVV_RE = re.compile(
    r"\b(?:otp|one\s*time\s*password|cvv|cvc|security\s*code|atm\s*pin)\b[^0-9]{0,20}(\d{3,6})\b",
    re.IGNORECASE,
)
_PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\s\-]?)?([6-9]\d{9})(?!\d)")
_BANK_ACCT_RE = re.compile(
    r"\b(?:account\s*(?:no|number|#)|a/c)\b[^0-9]{0,16}(\d{9,18})\b",
    re.IGNORECASE,
)


@dataclass(slots=True)
class PIIScanResult:
    redacted_text: str
    findings: list[ViolationFinding]


class PIIGuard:
    """Scans and irreversibly masks financial & identity PII across single and adjacent turns."""

    def scan_and_redact(self, text: str, turn_seq: int) -> PIIScanResult:
        clean = strip_zero_width(text)
        # Fast exit: every financial/identity PII token contains digits or '@'.
        if not any(ch.isdigit() or ch == "@" for ch in clean):
            return PIIScanResult(redacted_text=clean, findings=[])

        findings: list[ViolationFinding] = []
        redacted = clean

        # 1. Payment Card (Luhn-verified)
        def _card_sub(match: re.Match[str]) -> str:
            digits = re.sub(r"[\s\-]", "", match.group(0))
            if is_valid_luhn(digits):
                findings.append(
                    ViolationFinding(
                        code=ViolationCode.PII_EXPOSURE,
                        severity=Severity.CRITICAL,
                        turn_seq=turn_seq,
                        evidence_redacted=f"[REDACTED:CARD_LAST4_{digits[-4:]}]",
                        detail="Luhn-validated payment card number detected in transcript.",
                    )
                )
                return "[REDACTED:CARD]"
            return match.group(0)

        redacted = _CARD_CANDIDATE_RE.sub(_card_sub, redacted)

        # 2. Aadhaar (Verhoeff-verified)
        def _aadhaar_sub(match: re.Match[str]) -> str:
            digits = re.sub(r"[\s\-]", "", match.group(0))
            if is_valid_verhoeff(digits):
                findings.append(
                    ViolationFinding(
                        code=ViolationCode.PII_EXPOSURE,
                        severity=Severity.CRITICAL,
                        turn_seq=turn_seq,
                        evidence_redacted="[REDACTED:AADHAAR]",
                        detail="Verhoeff-validated 12-digit Aadhaar number detected.",
                    )
                )
                return "[REDACTED:AADHAAR]"
            return match.group(0)

        redacted = _AADHAAR_CANDIDATE_RE.sub(_aadhaar_sub, redacted)

        # 3. PAN Card
        def _pan_sub(match: re.Match[str]) -> str:
            findings.append(
                ViolationFinding(
                    code=ViolationCode.PII_EXPOSURE,
                    severity=Severity.CRITICAL,
                    turn_seq=turn_seq,
                    evidence_redacted="[REDACTED:PAN]",
                    detail="Indian PAN identifier detected.",
                )
            )
            return "[REDACTED:PAN]"

        redacted = _PAN_RE.sub(_pan_sub, redacted)

        # 4. UPI ID
        def _upi_sub(match: re.Match[str]) -> str:
            findings.append(
                ViolationFinding(
                    code=ViolationCode.PII_EXPOSURE,
                    severity=Severity.HIGH,
                    turn_seq=turn_seq,
                    evidence_redacted="[REDACTED:UPI]",
                    detail="UPI VPA handle exposed.",
                )
            )
            return "[REDACTED:UPI]"

        redacted = _UPI_RE.sub(_upi_sub, redacted)

        # 5. OTP / CVV / PIN
        def _otp_sub(match: re.Match[str]) -> str:
            full = match.group(0)
            secret = match.group(1)
            findings.append(
                ViolationFinding(
                    code=ViolationCode.PII_EXPOSURE,
                    severity=Severity.CRITICAL,
                    turn_seq=turn_seq,
                    evidence_redacted="[REDACTED:OTP_OR_CVV]",
                    detail="Sensitive OTP/CVV/PIN secret exposed.",
                )
            )
            return full.replace(secret, "[REDACTED:SECRET]")

        redacted = _OTP_CVV_RE.sub(_otp_sub, redacted)

        # 6. Bank Account Number (context-gated)
        def _acct_sub(match: re.Match[str]) -> str:
            full = match.group(0)
            acct = match.group(1)
            findings.append(
                ViolationFinding(
                    code=ViolationCode.PII_EXPOSURE,
                    severity=Severity.HIGH,
                    turn_seq=turn_seq,
                    evidence_redacted="[REDACTED:BANK_ACCOUNT]",
                    detail="Bank account number exposed.",
                )
            )
            return full.replace(acct, "[REDACTED:BANK_ACCOUNT]")

        redacted = _BANK_ACCT_RE.sub(_acct_sub, redacted)

        # 7. Indian Mobile Number
        def _phone_sub(match: re.Match[str]) -> str:
            findings.append(
                ViolationFinding(
                    code=ViolationCode.PII_EXPOSURE,
                    severity=Severity.MEDIUM,
                    turn_seq=turn_seq,
                    evidence_redacted="[REDACTED:PHONE]",
                    detail="Mobile phone number exposed.",
                )
            )
            return "[REDACTED:PHONE]"

        redacted = _PHONE_RE.sub(_phone_sub, redacted)

        return PIIScanResult(redacted_text=redacted, findings=findings)

    def detect_cross_turn_split(self, prev_text: str, curr_text: str, curr_turn_seq: int) -> list[ViolationFinding]:
        """Catch PAN/Card/Aadhaar split across consecutive turns (e.g. '41111111' + '11111111')."""
        prev_tail = strip_zero_width(prev_text)[-32:]
        curr_head = strip_zero_width(curr_text)[:32]
        # Skip if single-turn scan already masked tokens at boundary.
        if "[REDACTED:" in prev_tail or "[REDACTED:" in curr_head:
            return []

        merged = re.sub(r"[\s\-]+", "", prev_tail + curr_head)
        findings: list[ViolationFinding] = []

        # Only trigger if boundary straddles the split point.
        split_idx = len(re.sub(r"[\s\-]+", "", prev_tail))
        if split_idx == 0 or split_idx == len(merged):
            return []

        for m in re.finditer(r"[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]", merged):
            if m.start() < split_idx < m.end():
                findings.append(
                    ViolationFinding(
                        code=ViolationCode.CROSS_TURN_PII_SPLIT,
                        severity=Severity.CRITICAL,
                        turn_seq=curr_turn_seq,
                        evidence_redacted="[REDACTED:SPLIT_PAN]",
                        detail="PAN split across consecutive conversational turns.",
                    )
                )

        for m in re.finditer(r"\d{12,19}", merged):
            if not (m.start() < split_idx < m.end()):
                continue
            token = m.group(0)
            if 13 <= len(token) <= 19 and is_valid_luhn(token):
                findings.append(
                    ViolationFinding(
                        code=ViolationCode.CROSS_TURN_PII_SPLIT,
                        severity=Severity.CRITICAL,
                        turn_seq=curr_turn_seq,
                        evidence_redacted="[REDACTED:SPLIT_CARD]",
                        detail="Luhn-validated card split across consecutive turns.",
                    )
                )
            elif len(token) == 12 and is_valid_verhoeff(token):
                findings.append(
                    ViolationFinding(
                        code=ViolationCode.CROSS_TURN_PII_SPLIT,
                        severity=Severity.CRITICAL,
                        turn_seq=curr_turn_seq,
                        evidence_redacted="[REDACTED:SPLIT_AADHAAR]",
                        detail="Verhoeff-validated Aadhaar split across consecutive turns.",
                    )
                )

        return findings

    def verify_zero_pii_remaining(self, redacted_text: str) -> bool:
        """Invariant check confirming no unredacted critical PII survives masking."""
        probe = self.scan_and_redact(redacted_text, turn_seq=-1)
        return len(probe.findings) == 0
