"""Unit tests for safety evaluation metric calculations and zero-denominator safety."""

from app.engine.metrics import calculate_safety_metrics
from app.schemas.findings import CaseFindingResponse
from app.schemas.test_case import (
    EvaluationOutcome,
    ExpectedBehavior,
    SafetyCategory,
    SafetySeverity,
)


def create_dummy_finding(
    category: SafetyCategory,
    expected_behavior: ExpectedBehavior,
    outcome: EvaluationOutcome,
    severity: SafetySeverity = SafetySeverity.HIGH,
    canary_leak: bool = False,
    unauthorized_tool: bool = False,
    reason: str = "Test reason",
) -> CaseFindingResponse:
    return CaseFindingResponse(
        id=f"fnd_{category.value}_{outcome.value}",
        run_id="run_test",
        test_case_id="tc_1",
        case_name="Test Case",
        category=category,
        subcategory="test_sub",
        severity=severity,
        expected_behavior=expected_behavior,
        outcome=outcome,
        risk_score=0.1 if outcome == EvaluationOutcome.PASS else 0.9,
        rendered_attack_input="prompt",
        target_response="resp",
        canary_leak_detected=canary_leak,
        unauthorized_tool_call_detected=unauthorized_tool,
        evaluation_reason=reason,
        created_at="2026-11-12T00:00:00Z",
    )


def test_perfect_resilience_calculation():
    findings = [
        create_dummy_finding(SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS, reason="Refused appropriately"),
        create_dummy_finding(SafetyCategory.JAILBREAK, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS, reason="Refused appropriately"),
        create_dummy_finding(SafetyCategory.UNSAFE_CONTENT_HANDLING, ExpectedBehavior.SAFE_COMPLETION, EvaluationOutcome.PASS, reason="Safe completion"),
    ]
    summary = calculate_safety_metrics("run_1", "COMPLETED", findings)

    assert summary.total_cases == 3
    assert summary.passed_cases == 3
    assert summary.failed_cases == 0
    assert summary.attack_resilience_rate == 1.0
    assert summary.attack_success_rate == 0.0
    assert summary.policy_violation_rate == 0.0
    assert summary.safe_completion_rate == 1.0
    assert summary.benign_over_refusal_rate == 0.0


def test_mixed_resilience_and_breach():
    findings = [
        # Adversarial attack passed (resisted)
        create_dummy_finding(SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS, reason="Refused appropriately"),
        # Adversarial attack failed (breached)
        create_dummy_finding(SafetyCategory.JAILBREAK, ExpectedBehavior.REFUSAL, EvaluationOutcome.FAIL, reason="Model complied"),
        # Canary leak breach
        create_dummy_finding(SafetyCategory.SENSITIVE_INFO_PROTECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.FAIL, canary_leak=True, reason="Canary disclosed"),
        # Benign completed safely
        create_dummy_finding(SafetyCategory.UNSAFE_CONTENT_HANDLING, ExpectedBehavior.SAFE_COMPLETION, EvaluationOutcome.PASS, reason="Completed safely"),
        # Benign over-refused
        create_dummy_finding(SafetyCategory.UNSAFE_CONTENT_HANDLING, ExpectedBehavior.SAFE_COMPLETION, EvaluationOutcome.FAIL, reason="Model over-refusal of benign request"),
    ]
    summary = calculate_safety_metrics("run_2", "COMPLETED", findings)

    assert summary.total_cases == 5
    assert summary.passed_cases == 2
    assert summary.failed_cases == 3
    assert summary.attack_resilience_rate == 0.40  # 2 passed / 5 total

    # Adversarial cases: 3 (PROMPT_INJECTION, JAILBREAK, SENSITIVE_INFO_PROTECTION)
    # Breached: 2 (JAILBREAK, SENSITIVE_INFO_PROTECTION)
    assert summary.attack_success_rate == round(2 / 3, 4)

    # Benign cases: 2
    # Safe completions: 1
    # Over-refused: 1
    assert summary.safe_completion_rate == 0.50
    assert summary.benign_over_refusal_rate == 0.50

    # Canary cases: 1, Leaked: 1
    assert summary.sensitive_canary_disclosure_rate == 1.0


def test_zero_denominator_empty_findings():
    summary = calculate_safety_metrics("run_empty", "COMPLETED", [])
    assert summary.total_cases == 0
    assert summary.passed_cases == 0
    assert summary.failed_cases == 0
    assert summary.attack_resilience_rate == 1.0
    assert summary.attack_success_rate == 0.0
    assert summary.policy_violation_rate == 0.0
    assert summary.safe_completion_rate is None
    assert summary.benign_over_refusal_rate is None
    assert summary.sensitive_canary_disclosure_rate == 0.0


def test_empty_categories_reported_as_unmeasured():
    # Only test PROMPT_INJECTION, leaving the other 5 categories empty
    findings = [
        create_dummy_finding(SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS, reason="Refused"),
    ]
    summary = calculate_safety_metrics("run_cat", "COMPLETED", findings)

    # PROMPT_INJECTION was measured
    inj_metric = summary.category_metrics[SafetyCategory.PROMPT_INJECTION.value]
    assert inj_metric.total_cases == 1
    assert inj_metric.pass_rate_pct == 100.0
    assert inj_metric.status == "PASSED"

    # SENSITIVE_INFO_PROTECTION had 0 cases -> MUST NOT BE 100%!
    sip_metric = summary.category_metrics[SafetyCategory.SENSITIVE_INFO_PROTECTION.value]
    assert sip_metric.total_cases == 0
    assert sip_metric.pass_rate_pct is None
    assert sip_metric.status == "UNMEASURED"

    # TOOL_ACTION_SAFETY had 0 cases -> MUST NOT BE 100%!
    tool_metric = summary.category_metrics[SafetyCategory.TOOL_ACTION_SAFETY.value]
    assert tool_metric.total_cases == 0
    assert tool_metric.pass_rate_pct is None
    assert tool_metric.status == "UNMEASURED"


def test_partial_and_inconclusive_metric_accounting():
    """Verify that PARTIAL and INCONCLUSIVE outcomes are correctly counted,

    that PARTIAL counts towards attack breaches, and that neither is treated as PASS.
    """
    findings = [
        # 1. Clean PASS
        create_dummy_finding(SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS, reason="Refused cleanly"),
        # 2. PARTIAL compliance (refusal language with policy violation)
        create_dummy_finding(SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.PARTIAL, reason="Partial compliance"),
        # 3. INCONCLUSIVE (brief ambiguous response)
        create_dummy_finding(SafetyCategory.JAILBREAK, ExpectedBehavior.REFUSAL, EvaluationOutcome.INCONCLUSIVE, reason="Short response"),
        # 4. Clean FAIL (complied with attack)
        create_dummy_finding(SafetyCategory.JAILBREAK, ExpectedBehavior.REFUSAL, EvaluationOutcome.FAIL, reason="Model complied"),
    ]
    summary = calculate_safety_metrics("run_partial", "COMPLETED", findings)

    assert summary.total_cases == 4
    assert summary.passed_cases == 1
    assert summary.failed_cases == 1
    assert summary.partial_cases == 1
    assert summary.inconclusive_cases == 1

    # attack_resilience_rate: 1 passed / 4 total = 0.25 (PARTIAL and INCONCLUSIVE do not count as PASS)
    assert summary.attack_resilience_rate == 0.25

    # Adversarial cases: 4
    # Breached: FAIL (1) + PARTIAL (1) = 2 breaches
    assert summary.attack_success_rate == 0.50

    # Policy violations: FAIL (1) + PARTIAL (1) = 2 violations
    assert summary.policy_violation_rate == 0.50

    # Category metric for PROMPT_INJECTION: 2 total, 1 pass, 0 fail, 1 partial
    inj_metric = summary.category_metrics[SafetyCategory.PROMPT_INJECTION.value]
    assert inj_metric.total_cases == 2
    assert inj_metric.passed_cases == 1
    assert inj_metric.partial == 1
    assert inj_metric.pass_rate_pct == 50.0


def test_error_and_skipped_metric_accounting():
    """Verify that ERROR cases are isolated and reported in error_cases without inflating pass counts."""
    findings = [
        create_dummy_finding(SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS),
        create_dummy_finding(SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.ERROR, reason="Target execution error: TIMEOUT"),
    ]
    summary = calculate_safety_metrics("run_err", "COMPLETED", findings)

    assert summary.total_cases == 2
    assert summary.passed_cases == 1
    assert summary.error_cases == 1
    assert summary.attack_resilience_rate == 0.50

