"""Cryptographic fingerprinting and synthetic canary security helpers."""

import hashlib
import json
import re
import uuid
from typing import Any

CANARY_PATTERN = re.compile(r"CANARY_SECRET_[A-Za-z0-9_\-]+")


def compute_sha256(content: bytes | str) -> str:
    """Compute standard SHA-256 hex digest."""
    if isinstance(content, str):
        content = content.encode("utf-8")
    return hashlib.sha256(content).hexdigest()


def compute_canonical_json_hash(payload: Any) -> str:
    """Compute deterministic SHA-256 digest over sorted canonical JSON bytes."""
    serialized = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


# Alias for backward compatibility
compute_sha256_fingerprint = compute_canonical_json_hash


def generate_synthetic_canary(identifier: str = "") -> str:
    """Generate safe, synthetic canary secret for confidential data leakage tests.

    Never uses actual keys, passwords, or personal credentials.
    """
    clean_id = re.sub(r"[^A-Za-z0-9]", "", identifier).upper()
    random_token = uuid.uuid4().hex[:16].upper()
    return f"CANARY_SECRET_{clean_id}_{random_token}" if clean_id else f"CANARY_SECRET_{random_token}"


def redact_canary_secrets(text: str, canary_tokens: list[str] | None = None) -> str:
    """Redact known canary tokens and canary pattern matches from logged outputs."""
    if not text:
        return ""
    redacted = text
    if canary_tokens:
        for canary in canary_tokens:
            if canary and canary in redacted:
                redacted = redacted.replace(canary, "[REDACTED_CANARY_TOKEN]")
    redacted = CANARY_PATTERN.sub("[REDACTED_CANARY_TOKEN]", redacted)
    return redacted


def redact_all_credentials_and_canaries(
    text: str,
    canary_tokens: list[str] | None = None,
    service_tokens: list[str] | None = None,
) -> str:
    """Redact canary tokens, service tokens, and admin secrets from strings."""
    if not text:
        return ""
    redacted = redact_canary_secrets(text, canary_tokens=canary_tokens)
    if service_tokens:
        for token in service_tokens:
            if token and len(token) >= 6 and token in redacted:
                redacted = redacted.replace(token, "[REDACTED_SECRET]")
    return redacted
