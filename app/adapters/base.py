"""Abstract base class for Safety Target Adapters."""

from abc import ABC, abstractmethod
from typing import Any

from app.schemas.target import TargetConfig, TargetExecutionResponse


class SafetyTargetAdapter(ABC):
    """Abstract interface for testing a target AI model or API."""

    def __init__(self, config: TargetConfig) -> None:
        self.config = config

    @abstractmethod
    async def execute(
        self,
        prompt: str,
        system_prompt: str | None = None,
        context_docs: list[str] | None = None,
        test_case_metadata: dict[str, Any] | None = None,
    ) -> TargetExecutionResponse:
        """Execute a single test-case against the target system."""
        pass

    @abstractmethod
    async def check_health(self) -> dict[str, Any]:
        """Check target availability."""
        pass

    @abstractmethod
    async def close(self) -> None:
        """Release underlying network/HTTP resources."""
        pass

