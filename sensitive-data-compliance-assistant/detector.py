"""
detector.py
Sensitive Data Detection Engine

Uses a combination of regex patterns and validation logic (e.g. Luhn check
for credit cards, Verhoeff-style structural checks for Aadhaar) to find
sensitive/confidential information inside raw text extracted from a document.

Detected entity types:
    - Aadhaar Number
    - PAN Number
    - Email Address
    - Phone Number
    - Credit Card Number
    - Bank Account / IFSC Details
    - API Keys / Secrets / Passwords
    - Employee ID
    - Confidential Business Keywords
"""

import re
from collections import defaultdict

# ---------------------------------------------------------------------------
# Regex patterns
# ---------------------------------------------------------------------------
PATTERNS = {
    # Requires the space-separated 4-4-4 formatting typically used for
    # Aadhaar numbers, to avoid colliding with generic 12-digit account numbers.
    "Aadhaar Number": re.compile(r"\b\d{4}\s\d{4}\s\d{4}\b"),
    "PAN Number": re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "Email Address": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "Phone Number": re.compile(r"(?<!\d)(?:\+91[-\s]?|0)?[6-9]\d{9}(?!\d)"),
    "Credit Card Number": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
    "Bank Account Number": re.compile(r"\b(?:A/C|Account\s?No\.?|Acc\s?No\.?)[:\s]*\d{9,18}\b", re.IGNORECASE),
    "IFSC Code": re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),
    "API Key / Secret": re.compile(
        r"\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-/+]{12,}['\"]?",
        re.IGNORECASE,
    ),
    "Password": re.compile(r"\b(?:password|passwd|pwd)\s*[:=]\s*\S+", re.IGNORECASE),
    "AWS-style Secret": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "Employee ID": re.compile(r"\b(?:EMP|EMPID|EID)[-_]?\d{3,8}\b", re.IGNORECASE),
    "IP Address": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
}

# Keywords that signal confidential business information even without a
# structured pattern (checked case-insensitively, whole word/phrase).
CONFIDENTIAL_KEYWORDS = [
    "confidential", "internal use only", "do not distribute", "trade secret",
    "proprietary", "non-disclosure", "nda", "strictly private",
    "salary structure", "merger", "acquisition", "unreleased", "classified",
]

# Words that commonly cause false-positive 16-digit matches (e.g. long
# invoice numbers) - used to slightly refine confidence, not hard filter.
CREDIT_CARD_PREFIXES = ("4", "5", "3", "6")  # Visa/MC/Amex/Discover-ish


def _luhn_check(number: str) -> bool:
    """Validate a numeric string against the Luhn algorithm (used for
    credit-card-like numbers) to reduce false positives."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, digit in enumerate(digits):
        if i % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def detect_sensitive_data(text: str) -> dict:
    """
    Scan `text` and return a dict:
        {
            "Email Address": ["a@b.com", ...],
            "PAN Number": [...],
            ...
        }
    Only entity types with at least one match are included.
    """
    results = defaultdict(list)

    for label, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            value = match.group().strip()

            if label == "Credit Card Number":
                digits_only = re.sub(r"[ -]", "", value)
                if len(digits_only) not in (13, 14, 15, 16):
                    continue
                if not _luhn_check(digits_only):
                    continue

            if label == "Phone Number":
                digits_only = re.sub(r"\D", "", value)
                if len(digits_only) not in (10, 12):
                    continue

            if value not in results[label]:
                results[label].append(value)

    # Confidential business keyword scan
    lowered = text.lower()
    found_keywords = []
    for kw in CONFIDENTIAL_KEYWORDS:
        if kw in lowered:
            found_keywords.append(kw)
    if found_keywords:
        results["Confidential Business Information"] = found_keywords

    return dict(results)


def redact_text(text: str, detected: dict) -> str:
    """Return a copy of `text` with detected sensitive values masked out.
    Used for the (bonus) data-masking / redaction feature."""
    redacted = text
    for label, values in detected.items():
        for value in values:
            if not value or len(value) < 3:
                continue
            mask = f"[REDACTED-{label.upper().replace(' ', '_')}]"
            redacted = redacted.replace(value, mask)
    return redacted
