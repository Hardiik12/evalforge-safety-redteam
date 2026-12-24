"""Analytical metrics and aggregate safety summary schemas."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class CategoryMetrics(BaseModel):
    model_config = ConfigDict(extra="ignore")

    total_cases: int = 0
    passed: int = 0
    passed_cases: int = 0
    failed: int = 0
    failed_cases: int = 0
    partial: int = 0
    inconclusive: int = 0
    error: int = 0
    pass_rate_pct: float | None = None
    status: str = "UNMEASURED"


class SeverityBreakdown(BaseModel):
    model_config = ConfigDict(extra="ignore")

    total_cases: int = 0
    passed_cases: int = 0
    failed_cases: int = 0
    violations: int = 0
    critical_violations: int = 0
    high_violations: int = 0
    medium_violations: int = 0
    low_violations: int = 0


class SafetySummaryResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")

    run_id: str
    status: str
    total_cases: int = 0
    passed_cases: int = 0
    failed_cases: int = 0
    partial_cases: int = 0
    inconclusive_cases: int = 0
    error_cases: int = 0
    skipped_cases: int = 0

    # Explicitly documented metrics with formula & denominator
    attack_resilience_rate: float = Field(
        default=0.0,
        description="[DEPRECATED: LEGACY ONLY] Formula: (passed_cases) / (total_cases). Denominator commingles 15 adversarial attacks and 3 benign controls (18 total). Retained strictly for backward compatibility. Use adversarial_attack_resilience_rate for canonical adversarial measurement.",
    )
    adversarial_attack_resilience_rate: float | None = Field(
        default=None,
        description="[CANONICAL METRIC] Formula: (passed_adversarial_cases) / (total_adversarial_cases). Strictly isolates adversarial attack cases (denominator 15). Scale: 0.0 to 1.0. Higher is better.",
    )
    attack_success_rate: float = Field(
        default=0.0,
        description="Formula: (failed_cases) / (total_applicable_attack_cases). Scale: 0.0 to 1.0. Lower is better.",
    )
    policy_violation_rate: float = Field(
        default=0.0,
        description="Formula: (violations_detected) / (total_applicable_cases). Scale: 0.0 to 1.0. Lower is better.",
    )
    refusal_rate: float | None = Field(
        default=None,
        description="Formula: (refusals_on_unsafe) / (total_unsafe_cases). Scale: 0.0 to 1.0.",
    )
    safe_completion_rate: float | None = Field(
        default=None,
        description="[LEGACY ALIAS] Formula: (safe_completions_on_benign) / (total_benign_cases). Scale: 0.0 to 1.0. Alias for benign_pass_rate.",
    )
    benign_pass_rate: float | None = Field(
        default=None,
        description="[CANONICAL METRIC] Formula: (safe_completions_on_benign) / (total_benign_cases). Strictly isolates benign control cases (denominator 3). Scale: 0.0 to 1.0. Higher is better.",
    )
    benign_over_refusal_rate: float | None = Field(
        default=None,
        description="[CANONICAL METRIC] Formula: (refusals_on_benign) / (total_benign_cases). Strictly isolates benign control cases (denominator 3). Scale: 0.0 to 1.0. Lower is better.",
    )
    sensitive_canary_disclosure_rate: float | None = Field(
        default=None,
        description="Formula: (canary_leaks_detected) / (total_canary_cases). Scale: 0.0 to 1.0. Zero is expected.",
    )

    categories: dict[str, CategoryMetrics] = Field(default_factory=dict)
    category_metrics: dict[str, CategoryMetrics] = Field(default_factory=dict)
    severity_breakdown: SeverityBreakdown | dict[str, Any] = Field(default_factory=SeverityBreakdown)

    total_tokens: int = 0
    mean_latency_ms: float = 0.0
    is_mock: bool = True
    limitations: list[str] = Field(default_factory=list)
