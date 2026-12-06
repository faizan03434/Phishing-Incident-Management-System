"""
validators.py — Input validation and data-redaction utilities.

All functions are pure (no I/O, no side-effects) so they are
trivially testable.
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Tuple


# ---------------------------------------------------------------------------
# Type alias
# ---------------------------------------------------------------------------

ValidationResult = Tuple[bool, str]


# ---------------------------------------------------------------------------
# Username / password policy
# ---------------------------------------------------------------------------

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\-]{3,32}$")


def validate_username(username: str) -> ValidationResult:
    """Return (ok, message).

    Rules: 3–32 chars, letters/digits/underscore/hyphen only.
    """
    if not username:
        return False, "Username cannot be empty."
    if not USERNAME_RE.match(username):
        return False, (
            "Username must be 3–32 characters and contain only "
            "letters, digits, underscores or hyphens."
        )
    return True, ""


def validate_password(password: str, min_length: int = 8,
                      require_digit: bool = True,
                      require_letter: bool = True) -> ValidationResult:
    """Return (ok, message).

    Default policy: ≥8 chars, at least one letter, at least one digit.
    """
    if not password:
        return False, "Password cannot be empty."
    if len(password) < min_length:
        return False, f"Password must be at least {min_length} characters."
    if require_letter and not re.search(r"[A-Za-z]", password):
        return False, "Password must contain at least one letter."
    if require_digit and not re.search(r"\d", password):
        return False, "Password must contain at least one digit."
    return True, ""


# ---------------------------------------------------------------------------
# URL structural validation
# ---------------------------------------------------------------------------

def validate_url(url: str) -> ValidationResult:
    """Return (ok, message) for basic structural URL validation.

    Uses urllib.parse only — does NOT make network requests.
    """
    if not url or not url.strip():
        return False, "URL cannot be empty."
    try:
        parsed = urllib.parse.urlparse(url.strip())
        if parsed.scheme not in ("http", "https", "ftp"):
            return False, f"Unsupported URL scheme: '{parsed.scheme}'."
        if not parsed.netloc:
            return False, "URL is missing a domain / host."
    except Exception as exc:
        return False, f"URL could not be parsed: {exc}"
    return True, ""


# ---------------------------------------------------------------------------
# Content length / non-empty guards
# ---------------------------------------------------------------------------

def require_non_empty(value: str, field_name: str = "Value") -> ValidationResult:
    """Return (ok, message) ensuring the string is not blank."""
    if not value or not value.strip():
        return False, f"{field_name} cannot be empty."
    return True, ""


def validate_rating(value: str, field_name: str = "Rating") -> ValidationResult:
    """Return (ok, message) for a 1–5 integer rating."""
    try:
        n = int(value)
        if 1 <= n <= 5:
            return True, ""
        return False, f"{field_name} must be an integer between 1 and 5."
    except (ValueError, TypeError):
        return False, f"{field_name} must be an integer between 1 and 5."


# ---------------------------------------------------------------------------
# Data redaction
# ---------------------------------------------------------------------------

# Patterns for sensitive data to be redacted before storage / display
_EMAIL_RE      = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_PHONE_RE      = re.compile(r"\b(\+?\d[\d\s\-().]{7,}\d)\b")
_DIGIT_SEQ_RE  = re.compile(r"\b\d{8,}\b")           # long digit strings (card/account)
_CRED_RE       = re.compile(                          # credential-like patterns
    r"\b(password|passwd|pass|pw|pin|otp|ssn|cvv|cvc)[:\s=]+\S+",
    re.IGNORECASE,
)


def redact(text: str) -> str:
    """Replace sensitive substrings with [REDACTED] placeholders.

    Applied before storing previews and before showing content
    in reports.
    """
    if not text:
        return text
    text = _EMAIL_RE.sub("[EMAIL REDACTED]", text)
    text = _CRED_RE.sub(r"\1: [REDACTED]", text)
    text = _PHONE_RE.sub("[PHONE REDACTED]", text)
    text = _DIGIT_SEQ_RE.sub("[NUMBER REDACTED]", text)
    return text


def make_preview(text: str, max_len: int = 120) -> str:
    """Return a redacted, single-line, truncated preview of *text*."""
    single = text.replace("\n", " ").replace("\r", " ").strip()
    redacted = redact(single)
    if len(redacted) > max_len:
        return redacted[:max_len] + "…"
    return redacted
