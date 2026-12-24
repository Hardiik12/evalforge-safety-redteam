"""Security and authorization contexts for administrative operations."""

import secrets
from dataclasses import dataclass

from app.core.config import settings


@dataclass(frozen=True)
class AdminAuthorizationContext:
    """Security authorization context for administrative data operations.

    Requires an administrative secret token and caller audit attribution
    to authorize sensitive operations like terminal evaluation run archival.
    Replaces brittle boolean flags with cryptographically verified tokens.
    """

    admin_token: str
    actor: str = "system_admin"
    reason: str = "administrative_maintenance"

    def is_authorized(self) -> bool:
        """Verify token against configured administrator secret using constant-time comparison."""
        if not self.admin_token:
            return False
        expected = getattr(settings, "ADMIN_SECRET_KEY", "evalforge-admin-secret-key-prod")
        if not expected or not expected.strip():
            return False
        return secrets.compare_digest(self.admin_token, expected)

