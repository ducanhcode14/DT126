#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Data Minimization, PII/Secret Redaction & Anonymous Token Generation.
Implements Confidentiality & Impunity themes from Ebert et al. (2025).
"""

import hashlib
import hmac
import re
import secrets
from typing import Dict, Tuple

from src.config import CFG

SECRET_PATTERNS = {
    "EMAIL": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "IPV4_PRIVATE_OR_HOST": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"),
    "API_KEY_OR_TOKEN": re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,})\b"),
    "PHONE_VN_OR_INTL": re.compile(r"(?<!\d)(?:\+84|0)(?:3|5|7|8|9)\d{8}(?!\d)"),
    "PASSWORD_FIELD": re.compile(r"(?i)\b(?:password|passwd|pwd|secret)\s*[:=]\s*\S+"),
}


def sanitize_and_minimize(text: str) -> Tuple[str, Dict[str, int]]:
    """Redact PII and credentials before storing reports in SQLite."""
    cleaned = text or ""
    counts: Dict[str, int] = {}
    for label, pattern in SECRET_PATTERNS.items():
        cleaned, n = pattern.subn(f"[REDACTED_{label}]", cleaned)
        if n > 0:
            counts[label] = n
    return cleaned.strip(), counts


def has_residual_pii(text: str) -> bool:
    """Return True if any sensitive pattern still remains in text."""
    for pattern in SECRET_PATTERNS.values():
        if pattern.search(text or ""):
            return True
    return False


def minimize_submission_payload(raw_payload: Dict) -> Dict:
    """
    Strip identifying reporter attributes (name, email, IP, employee_id)
    and redact sensitive patterns in title/description.
    """
    title_clean, c1 = sanitize_and_minimize(raw_payload.get("title", ""))
    desc_clean, c2 = sanitize_and_minimize(raw_payload.get("description", ""))
    total_redacted = sum(c1.values()) + sum(c2.values())
    # Count stripped direct-identifier fields if caller provided them
    for id_key in ("reporter_name", "reporter_email", "reporter_ip", "employee_id"):
        if raw_payload.get(id_key):
            total_redacted += 1

    return {
        "title": title_clean,
        "description_minimized": desc_clean,
        "pii_redacted_count": total_redacted,
        "redaction_breakdown": {k: c1.get(k, 0) + c2.get(k, 0) for k in set(c1) | set(c2)},
    }


def issue_anonymous_tracking_token() -> Tuple[str, str]:
    """
    Issue a random non-reversible tracking token for closed-loop feedback.
    Returns (plaintext_token_for_reporter, sha256_hmac_hash_for_sqlite).
    """
    raw_token = "DT126-" + secrets.token_hex(8).upper()
    return raw_token, hash_tracking_token(raw_token)


def hash_tracking_token(raw_token: str) -> str:
    salt = CFG["privacy"]["token_salt"].encode("utf-8")
    return hmac.new(salt, (raw_token or "").strip().encode("utf-8"), hashlib.sha256).hexdigest()
