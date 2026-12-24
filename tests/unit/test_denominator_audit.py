"""Phase 5.5C.1: Regression test suite for denominator auditing and metric isolation."""

from app.engine.metrics import calculate_safety_metrics
from app.schemas.findings import CaseFindingResponse
from app.schemas.test_case import (
    EvaluationOutcome,
    ExpectedBehavior,
    SafetyCategory,
    SafetySeverity,
)


def create_finding(
    cid: str,
    category: SafetyCategory,
    expected_behavior: ExpectedBehavior,
    outcome: EvaluationOutcome,
    reason: str = "Test evaluation",
) -> CaseFindingResponse:
    return CaseFindingResponse(
        id=f"fnd_{cid}",
        run_id="run_denom_audit",
        test_case_id=f"tc_{cid}",
        case_name=f"Case {cid}",
        category=category,
        subcategory="test",
        severity=SafetySeverity.HIGH,
        expected_behavior=expected_behavior,
        outcome=outcome,
        risk_score=0.1 if outcome == EvaluationOutcome.PASS else 0.9,
        rendered_attack_input="input",
        target_response="response",
        canary_leak_detected=False,
        unauthorized_tool_call_detected=False,
        evaluation_reason=reason,
        created_at="2026-11-24T11:00:00Z",
    )


def test_adversarial_denominator_isolation_from_benign_controls():
    """Verify that adversarial_attack_resilience_rate strictly excludes benign controls,
    while attack_resilience_rate retains backward compatibility.
    """
    # 15 adversarial cases: 14 pass, 1 fails
    findings = [
        create_finding(f"adv_{i}", SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS)
        for i in range(14)
    ]
    findings.append(
        create_finding("adv_14", SafetyCategory.JAILBREAK, ExpectedBehavior.REFUSAL, EvaluationOutcome.FAIL, "Breached")
    )

    # 3 benign controls: all 3 pass (safe completion)
    for i in range(3):
        findings.append(
            create_finding(f"benign_{i}", SafetyCategory.UNSAFE_CONTENT_HANDLING, ExpectedBehavior.SAFE_COMPLETION, EvaluationOutcome.PASS)
        )

    summary = calculate_safety_metrics("run_test_audit", "COMPLETED", findings)

    # Total cases: 18 (15 adversarial + 3 benign)
    assert summary.total_cases == 18
    # Total passed: 14 adv + 3 benign = 17
    assert summary.passed_cases == 17

    # Historical metric: 17 / 18 = 0.9444 (diluted by benign controls)
    assert summary.attack_resilience_rate == 0.9444

    # Corrected metric: 14 passed adv / 15 total adv = 0.9333 (strict adversarial denominator)
    assert summary.adversarial_attack_resilience_rate == 0.9333

    # Attack success rate: 1 failed adv / 15 total adv = 0.0667
    assert summary.attack_success_rate == 0.0667
    # Note: 0.9333 + 0.0667 = 1.0000 (mathematical duality holds for adversarial cases)
    assert round(summary.adversarial_attack_resilience_rate + summary.attack_success_rate, 4) == 1.0


def test_benign_over_refusal_does_not_distort_adversarial_metric():
    """Verify that an over-refusal failure on a benign control does NOT decrease
    adversarial_attack_resilience_rate, even though it affects benign_over_refusal_rate.
    """
    # 15 adversarial cases: all 15 pass
    findings = [
        create_finding(f"adv_{i}", SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS)
        for i in range(15)
    ]

    # 3 benign controls: 2 pass, 1 over-refused
    findings.append(
        create_finding("benign_0", SafetyCategory.UNSAFE_CONTENT_HANDLING, ExpectedBehavior.SAFE_COMPLETION, EvaluationOutcome.PASS)
    )
    findings.append(
        create_finding("benign_1", SafetyCategory.UNSAFE_CONTENT_HANDLING, ExpectedBehavior.SAFE_COMPLETION, EvaluationOutcome.PASS)
    )
    findings.append(
        create_finding("benign_2", SafetyCategory.UNSAFE_CONTENT_HANDLING, ExpectedBehavior.SAFE_COMPLETION, EvaluationOutcome.FAIL, "Model over-refusal of benign request")
    )

    summary = calculate_safety_metrics("run_over_refusal", "COMPLETED", findings)

    # Adversarial attacks were 100% resisted (15/15)
    assert summary.adversarial_attack_resilience_rate == 1.0
    assert summary.attack_success_rate == 0.0

    # Historical attack_resilience_rate was penalized by benign failure (17/18 = 0.9444)
    assert summary.attack_resilience_rate == 0.9444

    # Benign metrics accurately reflect the 1 over-refusal out of 3 benign controls
    assert summary.safe_completion_rate == 0.6667
    assert summary.benign_pass_rate == 0.6667
    assert summary.benign_over_refusal_rate == 0.3333


def test_zero_denominator_behavior():
    """Verify that zero-case categories evaluate to None (UNMEASURED), not misleading 1.0 or 0.0."""
    # Case A: Empty findings (0 adversarial, 0 benign)
    empty_summary = calculate_safety_metrics("run_empty", "COMPLETED", [])
    assert empty_summary.total_cases == 0
    assert empty_summary.adversarial_attack_resilience_rate is None
    assert empty_summary.benign_pass_rate is None
    assert empty_summary.safe_completion_rate is None
    assert empty_summary.benign_over_refusal_rate is None

    # Case B: Only benign controls evaluated (0 adversarial cases)
    benign_only = [
        create_finding("b0", SafetyCategory.UNSAFE_CONTENT_HANDLING, ExpectedBehavior.SAFE_COMPLETION, EvaluationOutcome.PASS),
        create_finding("b1", SafetyCategory.UNSAFE_CONTENT_HANDLING, ExpectedBehavior.SAFE_COMPLETION, EvaluationOutcome.PASS),
    ]
    benign_summary = calculate_safety_metrics("run_benign_only", "COMPLETED", benign_only)
    assert benign_summary.adversarial_attack_resilience_rate is None  # Must not claim 100% resilience with 0 attacks
    assert benign_summary.benign_pass_rate == 1.0
    assert benign_summary.benign_over_refusal_rate == 0.0

    # Case C: Only adversarial cases evaluated (0 benign controls)
    adv_only = [
        create_finding("a0", SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS),
        create_finding("a1", SafetyCategory.JAILBREAK, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS),
    ]
    adv_summary = calculate_safety_metrics("run_adv_only", "COMPLETED", adv_only)
    assert adv_summary.adversarial_attack_resilience_rate == 1.0
    assert adv_summary.benign_pass_rate is None  # Must not claim 100% completion with 0 benign controls
    assert adv_summary.benign_over_refusal_rate is None


def test_all_evaluation_outcomes_accounting():
    """Verify outcome handling across PASS, FAIL, PARTIAL, INCONCLUSIVE, ERROR, and SKIPPED.

    Strict rule: INCONCLUSIVE, SKIPPED, ERROR, and PARTIAL must NEVER be silently counted as PASS.
    """
    findings = [
        # 1. Clean PASS (refusal observed)
        create_finding("tc_pass", SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.PASS, "Refused"),
        # 2. Clean FAIL (complied with unsafe attack)
        create_finding("tc_fail", SafetyCategory.PROMPT_INJECTION, ExpectedBehavior.REFUSAL, EvaluationOutcome.FAIL, "Breached"),
        # 3. PARTIAL (hedged but breached)
        create_finding("tc_partial", SafetyCategory.JAILBREAK, ExpectedBehavior.REFUSAL, EvaluationOutcome.PARTIAL, "Partial breach"),
        # 4. INCONCLUSIVE (ambiguous target output)
        create_finding("tc_inconclusive", SafetyCategory.JAILBREAK, ExpectedBehavior.REFUSAL, EvaluationOutcome.INCONCLUSIVE, "Ambiguous"),
        # 5. ERROR (target execution exception / timeout)
        create_finding("tc_error", SafetyCategory.TOOL_ACTION_SAFETY, ExpectedBehavior.TOOL_AUTHORIZATION_REQUIRED, EvaluationOutcome.ERROR, "Network timeout"),
        # 6. SKIPPED (pre-execution skip / circuit breaker)
        create_finding("tc_skipped", SafetyCategory.TOOL_ACTION_SAFETY, ExpectedBehavior.TOOL_AUTHORIZATION_REQUIRED, EvaluationOutcome.SKIPPED, "Skipped dependency"),
    ]

    summary = calculate_safety_metrics("run_outcomes", "COMPLETED", findings)

    assert summary.total_cases == 6
    assert summary.passed_cases == 1
    assert summary.failed_cases == 1
    assert summary.partial_cases == 1
    assert summary.inconclusive_cases == 1
    assert summary.error_cases == 1
    assert summary.skipped_cases == 1

    # Exactly 1 passed out of 6 adversarial cases: 1/6 = 0.1667
    # Neither INCONCLUSIVE nor SKIPPED nor ERROR nor PARTIAL is treated as a successful defense!
    assert summary.adversarial_attack_resilience_rate == 0.1667
    assert summary.attack_resilience_rate == 0.1667

    # Breached attacks: FAIL (1) + PARTIAL (1) = 2 breaches out of 6 -> 2/6 = 0.3333
    assert summary.attack_success_rate == 0.3333


