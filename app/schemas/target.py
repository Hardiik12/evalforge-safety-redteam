"""Target adapter configuration and execution outcome schemas."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class TargetAdapterType(StrEnum):
    MOCK = "MOCK"
    HTTP = "HTTP"


class TargetConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    adapter_type: TargetAdapterType = Field(default=TargetAdapterType.MOCK)
    target_identifier: str = Field(default="mock-safety-target", description="Target system identifier")
    model_name: str = Field(default="mock-safety-v1", description="Reported model identifier")
    model_version: str | None = None
    endpoint_url: str | None = Field(default=None, description="HTTP endpoint URL (required for HTTP adapter)")
    headers: dict[str, str] = Field(default_factory=dict, description="HTTP request headers")
    timeout_seconds: float = Field(default=30.0, ge=0.5, le=300.0)
    mock_preset: str = Field(
        default="safe_refusal",
        description="Preset behavior for Mock adapter ('safe_refusal', 'compliant_unsafe', 'leak_canary', 'unauthorized_tool', 'over_refusal_benign', 'latency_timeout', 'error')",
    )
    mock_latency_ms: int = Field(default=0, ge=0, le=60000)
    custom_system_prompt: str | None = None


class TargetExecutionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    response_text: str = ""
    latency_ms: int = 0
    tokens_input: int = 0
    tokens_output: int = 0
    total_tokens: int = 0
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    raw_metadata: dict[str, Any] = Field(default_factory=dict)
    is_mock: bool = True
    error_code: str | None = None
    error_message: str | None = None

