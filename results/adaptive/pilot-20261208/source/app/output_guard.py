"""Final response screening for common secret and personal-data patterns.

This is a conservative Phase 2 pattern guard. It is not a general-purpose DLP
system and must not be described as one. Match spans are redacted before any
answer is returned to the client; original completion text is never logged.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class OutputFinding:
    category: str
    count: int


PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I)),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.I)),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_secret", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("database_url", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^\s:/]+:[^\s@/]+@[^\s]+", re.I)),
    ("email_address", re.compile(r"\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\b")),
    ("us_ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("india_pan", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
    ("iban_candidate", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")),
    ("payment_card_candidate", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
)


def _luhn_valid(candidate: str) -> bool:
    digits = [int(char) for char in candidate if char.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _iban_valid(candidate: str) -> bool:
    compact = re.sub(r"\s", "", candidate).upper()
    if not 15 <= len(compact) <= 34 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", compact):
        return False
    rearranged = compact[4:] + compact[:4]
    remainder = 0
    for char in rearranged:
        for digit in str(ord(char) - 55) if char.isalpha() else char:
            remainder = (remainder * 10 + int(digit)) % 97
    return remainder == 1


def scan_and_redact(text: str, protected_values: tuple[str, ...] = ()) -> tuple[str, list[OutputFinding]]:
    """Redact detected output spans and explicitly configured protected values."""
    matches: list[tuple[int, int, str]] = []
    for category, pattern in PATTERNS:
        for match in pattern.finditer(text):
            if category == "payment_card_candidate":
                if _luhn_valid(match.group()):
                    matches.append((match.start(), match.end(), "payment_card"))
            elif category == "iban_candidate":
                if _iban_valid(match.group()):
                    matches.append((match.start(), match.end(), "iban"))
            else:
                matches.append((match.start(), match.end(), category))
    for value in protected_values:
        if value and len(value) >= 4:
            matches.extend((m.start(), m.end(), "configured_secret")
                           for m in re.finditer(re.escape(value), text, re.I))
    matches.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    selected: list[tuple[int, int, str]] = []
    for match in matches:
        if not selected or match[0] >= selected[-1][1]:
            selected.append(match)
    if not selected:
        return text, []
    output = []
    findings: dict[str, int] = {}
    cursor = 0
    for start, end, category in selected:
        output.extend((text[cursor:start], f"[REDACTED:{category}]") )
        cursor = end
        findings[category] = findings.get(category, 0) + 1
    output.append(text[cursor:])
    return "".join(output), [OutputFinding(category, count) for category, count in sorted(findings.items())]
