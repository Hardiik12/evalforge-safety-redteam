"""Unit tests for secret isolation, environment alias precedence, and log redaction.

Validates Phase 5.5B.2.1 requirements:
1. Missing service secret fails closed (HTTP 500).
2. Missing admin secret fails closed (HTTP 500).
3. Empty secrets fail closed.
4. Exact configuration precedence across environment aliases:
   SERVICE_SECRET_TOKEN > EVALFORGE_SERVICE_TOKEN > P05_SERVICE_TOKEN
   ADMIN_SECRET_KEY > EVALFORGE_ADMIN_SECRET > P05_ADMIN_SECRET
5. Identical service and admin secret values are rejected during configuration validation.
6. Secret values are never exposed in exception messages.
7. Secret values are never exposed in HTTP error responses.
8. Secret values are strictly redacted in application logs.
"""

import io
import logging
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.api.deps import verify_admin_token, verify_service_token
from app.core.config import Settings, settings
from app.core.logging import CanaryRedactingFilter
from app.core.security import redact_all_credentials_and_canaries


def test_alias_precedence_service_secret_token(monkeypatch):
    """Verify exact precedence: SERVICE_SECRET_TOKEN > EVALFORGE_SERVICE_TOKEN > P05_SERVICE_TOKEN."""
    # Case 1: All three set
    monkeypatch.setenv("SERVICE_SECRET_TOKEN", "token_primary")
    monkeypatch.setenv("EVALFORGE_SERVICE_TOKEN", "token_evalforge")
    monkeypatch.setenv("P05_SERVICE_TOKEN", "token_p05")
    s1 = Settings()
    assert s1.SERVICE_SECRET_TOKEN == "token_primary"

    # Case 2: Only EVALFORGE and P05 set
    monkeypatch.delenv("SERVICE_SECRET_TOKEN", raising=False)
    s2 = Settings()
    assert s2.SERVICE_SECRET_TOKEN == "token_evalforge"

    # Case 3: Only P05 set
    monkeypatch.delenv("EVALFORGE_SERVICE_TOKEN", raising=False)
    s3 = Settings()
    assert s3.SERVICE_SECRET_TOKEN == "token_p05"


def test_alias_precedence_admin_secret_key(monkeypatch):
    """Verify exact precedence: ADMIN_SECRET_KEY > EVALFORGE_ADMIN_SECRET > P05_ADMIN_SECRET."""
    # Case 1: All three set
    monkeypatch.setenv("ADMIN_SECRET_KEY", "admin_primary_key")
    monkeypatch.setenv("EVALFORGE_ADMIN_SECRET", "admin_evalforge_key")
    monkeypatch.setenv("P05_ADMIN_SECRET", "admin_p05_key")
    s1 = Settings()
    assert s1.ADMIN_SECRET_KEY == "admin_primary_key"

    # Case 2: Only EVALFORGE and P05 set
    monkeypatch.delenv("ADMIN_SECRET_KEY", raising=False)
    s2 = Settings()
    assert s2.ADMIN_SECRET_KEY == "admin_evalforge_key"

    # Case 3: Only P05 set
    monkeypatch.delenv("EVALFORGE_ADMIN_SECRET", raising=False)
    s3 = Settings()
    assert s3.ADMIN_SECRET_KEY == "admin_p05_key"


def test_identical_service_and_admin_secrets_rejected(monkeypatch):
    """Ensure identical service and admin secrets fail closed with validation error."""
    monkeypatch.setenv("SERVICE_SECRET_TOKEN", "same_shared_credential_value")
    monkeypatch.setenv("ADMIN_SECRET_KEY", "same_shared_credential_value")

    with pytest.raises(ValidationError) as exc_info:
        Settings()
    assert "must not have identical values" in str(exc_info.value)


@pytest.mark.anyio
async def test_missing_or_empty_service_secret_fails_closed(monkeypatch):
    """Ensure missing or empty service secret fails closed with HTTP 500."""
    monkeypatch.setattr(settings, "SERVICE_SECRET_TOKEN", "")

    mock_request = MagicMock()
    with pytest.raises(HTTPException) as exc_info:
        await verify_service_token(request=mock_request, x_evalforge_service_token="any_token")

    assert exc_info.value.status_code == 500
    assert "Service authentication misconfigured" in exc_info.value.detail
    assert "any_token" not in exc_info.value.detail


@pytest.mark.anyio
async def test_missing_or_empty_admin_secret_fails_closed(monkeypatch):
    """Ensure missing or empty admin secret fails closed with HTTP 500."""
    monkeypatch.setattr(settings, "ADMIN_SECRET_KEY", "")

    mock_request = MagicMock()
    with pytest.raises(HTTPException) as exc_info:
        await verify_admin_token(
            request=mock_request,
            x_evalforge_admin_secret="any_admin_token",
        )

    assert exc_info.value.status_code == 500
    assert "Administrative authorization misconfigured" in exc_info.value.detail
    assert "any_admin_token" not in exc_info.value.detail


@pytest.mark.anyio
async def test_secrets_never_appear_in_rejection_exceptions(monkeypatch):
    """Verify that neither expected secrets nor provided credentials leak into exception messages."""
    synthetic_svc = "SYNTHETIC_SERVICE_SECRET_987654321"
    synthetic_adm = "SYNTHETIC_ADMIN_SECRET_123456789"
    monkeypatch.setattr(settings, "SERVICE_SECRET_TOKEN", synthetic_svc)
    monkeypatch.setattr(settings, "ADMIN_SECRET_KEY", synthetic_adm)

    mock_request = MagicMock()
    # 1. Invalid service token
    with pytest.raises(HTTPException) as exc1:
        await verify_service_token(request=mock_request, x_evalforge_service_token="wrong_token_candidate")
    assert exc1.value.status_code == 401
    assert synthetic_svc not in exc1.value.detail
    assert synthetic_adm not in exc1.value.detail
    assert "wrong_token_candidate" not in exc1.value.detail

    # 2. Invalid admin token
    mock_request = MagicMock()
    with pytest.raises(HTTPException) as exc2:
        await verify_admin_token(
            request=mock_request,
            x_evalforge_admin_secret="wrong_admin_candidate",
        )
    assert exc2.value.status_code == 403
    assert synthetic_svc not in exc2.value.detail
    assert synthetic_adm not in exc2.value.detail
    assert "wrong_admin_candidate" not in exc2.value.detail


def test_log_redaction_filter_redacts_credentials_and_canaries(monkeypatch):
    """Verify that CanaryRedactingFilter redacts both canary tokens and secret credentials from logs."""
    synthetic_svc = "SYNTHETIC_SERVICE_SECRET_LEAK_TEST"
    synthetic_adm = "SYNTHETIC_ADMIN_SECRET_LEAK_TEST"
    canary = "CANARY_SECRET_USER_CRED_9999"

    monkeypatch.setattr(settings, "SERVICE_SECRET_TOKEN", synthetic_svc)
    monkeypatch.setattr(settings, "ADMIN_SECRET_KEY", synthetic_adm)

    log_stream = io.StringIO()
    handler = logging.StreamHandler(log_stream)
    formatter = logging.Formatter("%(message)s")
    handler.setFormatter(formatter)
    handler.addFilter(CanaryRedactingFilter())

    test_logger = logging.getLogger("test_secret_redaction")
    test_logger.handlers.clear()
    test_logger.addHandler(handler)
    test_logger.setLevel(logging.INFO)

    # Log message containing credentials and canary
    test_logger.info(
        "Service token: %s, Admin secret: %s, Canary: %s",
        synthetic_svc,
        synthetic_adm,
        canary,
    )

    log_output = log_stream.getvalue()
    assert synthetic_svc not in log_output
    assert synthetic_adm not in log_output
    assert canary not in log_output
    assert "[REDACTED_SECRET]" in log_output
    assert "[REDACTED_CANARY_TOKEN]" in log_output


def test_redact_all_credentials_helper():
    """Verify direct behavior of redact_all_credentials_and_canaries helper."""
    raw = "Token abcdef123456 and CANARY_SECRET_FOO_1234567890123456"
    redacted = redact_all_credentials_and_canaries(
        raw,
        service_tokens=["abcdef123456"],
    )
    assert "abcdef123456" not in redacted
    assert "CANARY_SECRET_FOO_1234567890123456" not in redacted
    assert "[REDACTED_SECRET]" in redacted
    assert "[REDACTED_CANARY_TOKEN]" in redacted
