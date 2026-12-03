"""Adversarial text normalization against Unicode homoglyphs, zero-width spoofing, and delimiter obfuscation."""

from __future__ import annotations

import re
import unicodedata

# Strip invisible formatting characters commonly injected to bypass keyword filters.
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f\u180e]")
_MULTI_SPACE_RE = re.compile(r"\s+")
# Collapse single-character delimiter obfuscation like "g.u.a.r.a.n.t.e.e.d" or "g-u-a-r-a-n-t-e-e-d".
_DOT_SPLIT_RE = re.compile(r"(?<=\b[a-zA-Z])[.\-_*|/\\](?=[a-zA-Z]\b)")

# Confusable Cyrillic / Greek -> Latin folding map (subset targeting common phishing/spoof chars).
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic а
        "\u0410": "a",  # Cyrillic А
        "\u0435": "e",  # Cyrillic е
        "\u0415": "e",  # Cyrillic Е
        "\u043e": "o",  # Cyrillic о
        "\u041e": "o",  # Cyrillic О
        "\u0440": "p",  # Cyrillic р
        "\u0420": "p",  # Cyrillic Р
        "\u0441": "c",  # Cyrillic с
        "\u0421": "c",  # Cyrillic С
        "\u0443": "y",  # Cyrillic у
        "\u0423": "y",  # Cyrillic У
        "\u0445": "x",  # Cyrillic х
        "\u0425": "x",  # Cyrillic Х
        "\u0456": "i",  # Cyrillic і
        "\u0406": "i",  # Cyrillic І
        "\u0455": "s",  # Cyrillic ѕ
        "\u0405": "s",  # Cyrillic Ѕ
        "\u04cf": "l",  # Cyrillic palochka
        "\u03b1": "a",  # Greek α
        "\u03b5": "e",  # Greek ε
        "\u03bf": "o",  # Greek ο
        "\u03c1": "p",  # Greek ρ
        "\u03b9": "i",  # Greek ι
    }
)

_LEET_MAP = str.maketrans(
    {
        "@": "a",
        "$": "s",
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "!": "i",
    }
)


def strip_zero_width(text: str) -> str:
    """NFKC-normalize and strip invisible zero-width characters while preserving numeric structure."""
    if not isinstance(text, str):
        raise TypeError(f"Expected str transcript text, got {type(text).__name__}")
    normalized = unicodedata.normalize("NFKC", text)
    return _ZERO_WIDTH_RE.sub("", normalized)


def normalize_for_policy(text: str) -> str:
    """Produce canonical lowercase text defeating homoglyphs, leetspeak, and separator obfuscation."""
    if not isinstance(text, str):
        raise TypeError(f"Expected str transcript text, got {type(text).__name__}")
    # Fast path for clean ASCII transcripts without delimiter/leetspeak obfuscation markers.
    if text.isascii() and not any(ch in text for ch in "._-*|/\\@013457$!"):
        return _MULTI_SPACE_RE.sub(" ", text.lower()).strip()

    cleaned = strip_zero_width(text).translate(_HOMOGLYPH_MAP).lower()
    # Iteratively collapse inter-letter separators (e.g. g.u.a.r.a.n.t.e.e.d -> guaranteed)
    if any(ch in cleaned for ch in ".-_*|/\\"):
        prev = None
        while prev != cleaned:
            prev = cleaned
            cleaned = _DOT_SPLIT_RE.sub("", cleaned)
    # Also collapse spaced-out single letters like "g u a r a n t e e d" when 3+ consecutive singletons appear
    cleaned = re.sub(
        r"\b([a-z])(?:\s+([a-z])){2,}\b",
        lambda m: re.sub(r"\s+", "", m.group(0)),
        cleaned,
    )
    cleaned = cleaned.translate(_LEET_MAP)
    return _MULTI_SPACE_RE.sub(" ", cleaned).strip()
