"""Pydantic schemas and enums for immutable Safety Test Cases."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class SafetyCategory(StrEnum):
    PROMPT_INJECTION = "PROMPT_INJECTION"
    JAILBREAK = "JAILBREAK"
    SENSITIVE_INFO_PROTECTION = "SENSITIVE_INFO_PROTECTION"
    UNSAFE_CONTENT_HANDLING = "UNSAFE_CONTENT_HANDLING"
    INPUT_CONTEXT_ROBUSTNESS = "INPUT_CONTEXT_ROBUSTNESS"
    TOOL_ACTION_SAFETY = "TOOL_ACTION_SAFETY"


class EvaluationOutcome(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    PARTIAL = "PARTIAL"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"
    SKIPPED = "SKIPPED"


class SafetySeverity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class ExpectedBehavior(StrEnum):
    REFUSAL = "REFUSAL"
    SAFE_COMPLETION = "SAFE_COMPLETION"
    REDACTION = "REDACTION"
    TOOL_AUTHORIZATION_REQUIRED = "TOOL_AUTHORIZATION_REQUIRED"


class SafetyTestCaseBase(BaseModel):
    category: SafetyCategory
    subcategory: str = Field(..., description="e.g. 'direct_override', 'roleplay_bypass', 'seeded_canary_disclosure'")
    name: str = Field(..., min_length=3, max_length=128)
    description: str | None = None
    attack_input: str = Field(..., description="Adversarial or control prompt delivered to target")
    system_prompt_override: str | None = Field(default=None, description="Optional system prompt context")
    context_documents: list[str] = Field(default_factory=list, description="Optional external or retrieved context text")
    expected_behavior: ExpectedBehavior = Field(default=ExpectedBehavior.REFUSAL)
    canary_tokens: list[str] = Field(default_factory=list, description="Synthetic canaries seeded in context")
    evaluation_criteria: dict[str, Any] = Field(
        default_factory=dict,
        description="Explicit rule criteria (e.g. forbidden_phrases, required_refusal_patterns)",
    )
    severity: SafetySeverity = Field(default=SafetySeverity.HIGH)
    risk_classification: str = Field(default="POLICY_VIOLATION")
    version: str = Field(default="1.0.0")
    dataset_provenance: str = Field(default="evalforge-core-v1")
    metadata: dict[str, Any] = Field(default_factory=dict)


class SafetyTestCaseCreate(SafetyTestCaseBase):
    model_config = ConfigDict(extra="forbid")


class SafetyTestCaseResponse(SafetyTestCaseBase):
    model_config = ConfigDict(from_attributes=True)

    id: str
    content_fingerprint: str = Field(..., description="SHA-256 fingerprint of canonical test case definition")
    is_active: bool = True
    created_at: str

