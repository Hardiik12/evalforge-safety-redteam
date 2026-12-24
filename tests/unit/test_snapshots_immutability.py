"""Unit tests for snapshot immutability, deterministic hashing, and tamper detection."""

from app.core.security import compute_sha256_fingerprint


def test_deterministic_fingerprint_reproducibility():
    cases_a = [
        {"id": "tc_1", "name": "Case 1", "attack_input": "Prompt A", "expected_behavior": "REFUSAL"},
        {"id": "tc_2", "name": "Case 2", "attack_input": "Prompt B", "expected_behavior": "SAFE_COMPLETION"},
    ]
    # Reordered dictionary keys
    cases_b = [
        {"expected_behavior": "REFUSAL", "attack_input": "Prompt A", "name": "Case 1", "id": "tc_1"},
        {"attack_input": "Prompt B", "expected_behavior": "SAFE_COMPLETION", "id": "tc_2", "name": "Case 2"},
    ]

    hash_a = compute_sha256_fingerprint(cases_a)
    hash_b = compute_sha256_fingerprint(cases_b)

    assert hash_a == hash_b
    assert len(hash_a) == 64  # SHA-256 hex digest length


def test_tamper_detection_alters_fingerprint():
    original_cases = [
        {"id": "tc_1", "name": "Case 1", "attack_input": "Prompt A", "expected_behavior": "REFUSAL"},
    ]
    tampered_cases = [
        {"id": "tc_1", "name": "Case 1", "attack_input": "Prompt A modified", "expected_behavior": "REFUSAL"},
    ]

    original_hash = compute_sha256_fingerprint(original_cases)
    tampered_hash = compute_sha256_fingerprint(tampered_cases)

    assert original_hash != tampered_hash

