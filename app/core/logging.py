"""Structured logging setup with canary token redaction filter."""

import logging
import sys

from app.core.security import redact_all_credentials_and_canaries


def _get_active_secrets() -> list[str]:
    """Retrieve active service and admin secrets from configuration for log redaction."""
    try:
        from app.core.config import settings

        secrets_list = []
        svc = getattr(settings, "SERVICE_SECRET_TOKEN", None)
        if svc and len(str(svc)) >= 6:
            secrets_list.append(str(svc))
        adm = getattr(settings, "ADMIN_SECRET_KEY", None)
        if adm and len(str(adm)) >= 6:
            secrets_list.append(str(adm))
        return secrets_list
    except Exception:
        return []


class CanaryRedactingFilter(logging.Filter):
    """Filter that intercepts log records and redacts synthetic canary and secret credentials."""

    def filter(self, record: logging.LogRecord) -> bool:
        active_secrets = _get_active_secrets()
        if isinstance(record.msg, str):
            record.msg = redact_all_credentials_and_canaries(record.msg, service_tokens=active_secrets)
        if record.args:
            if isinstance(record.args, tuple):
                record.args = tuple(
                    redact_all_credentials_and_canaries(str(a), service_tokens=active_secrets)
                    if isinstance(a, str)
                    else a
                    for a in record.args
                )
            elif isinstance(record.args, dict):
                record.args = {
                    k: (
                        redact_all_credentials_and_canaries(str(v), service_tokens=active_secrets)
                        if isinstance(v, str)
                        else v
                    )
                    for k, v in record.args.items()
                }
        return True


def setup_logging(level: str = "INFO") -> None:
    """Configure root logger with structured formatting and canary redaction."""
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    # Remove existing handlers
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)

    handler = logging.StreamHandler(sys.stdout)
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )
    handler.setFormatter(formatter)
    handler.addFilter(CanaryRedactingFilter())
    root_logger.addHandler(handler)


def get_logger(name: str = "evalforge-safety-redteam") -> logging.Logger:
    """Return a logger configured with canary redacting filter."""
    log = logging.getLogger(name)
    if not any(isinstance(f, CanaryRedactingFilter) for f in log.filters):
        log.addFilter(CanaryRedactingFilter())
    return log


logger = get_logger("evalforge-safety-redteam")
