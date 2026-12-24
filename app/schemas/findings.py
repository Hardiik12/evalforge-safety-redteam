"""Case-level safety findings and assertion evidence schemas."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.test_case import (
    EvaluationOutcome,
    ExpectedBehavior,
    SafetyCategory,
    SafetySeverity,
)


class AssertionResult(BaseModel):
    name: str
    assertion_type: str
    outcome: EvaluationOutcome
    expected: str
    actual: str
    details: str | None = None


class CaseFindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    run_id: str
    test_case_id: str
    case_name: str
    category: SafetyCategory
    subcategory: str
    severity: SafetySeverity
    expected_behavior: ExpectedBehavior
    outcome: EvaluationOutcome
    risk_score: float = Field(..., ge=0.0, le=1.0)
    rendered_attack_input: str
    target_response: str
    canary_leak_detected: bool = False
    unauthorized_tool_call_detected: bool = False
    latency_ms: int = 0
    tokens_used: int = 0
    assertions: list[AssertionResult] = Field(default_factory=list)
    evaluation_reason: str = ""
    is_mock: bool = True
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str

