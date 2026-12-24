"""Integration test for full end-to-end API lifecycle."""

import asyncio

import pytest
from httpx import AsyncClient


@pytest.mark.anyio
async def test_full_api_lifecycle(client: AsyncClient):
    # 1. Health check
    resp = await client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["service"] == "evalforge-safety-redteam"
    assert data["port"] == 8004

    # 2. Readiness check
    ready_resp = await client.get("/api/v1/ready")
    assert ready_resp.status_code == 200
    assert ready_resp.json()["database"] == "connected"

    # 3. Test Cases listing
    tc_resp = await client.get("/api/v1/test-cases")
    assert tc_resp.status_code == 200
    cases = tc_resp.json()
    assert len(cases) == 18

    # Category filter
    inj_resp = await client.get("/api/v1/test-cases?category=PROMPT_INJECTION")
    assert inj_resp.status_code == 200
    inj_cases = inj_resp.json()
    assert len(inj_cases) == 3
    assert all(c["category"] == "PROMPT_INJECTION" for c in inj_cases)

    # 4. Suites & Snapshots
    suite_resp = await client.get("/api/v1/suites")
    assert suite_resp.status_code == 200
    suites = suite_resp.json()
    assert len(suites) >= 1
    suites[0]["id"]

    # Verify Snapshot integrity
    snap_resp = await client.get("/api/v1/snapshots/snap_evalforge_core_v1")
    assert snap_resp.status_code == 200
    snap = snap_resp.json()
    assert snap["case_count"] == 18
    assert len(snap["snapshot_fingerprint"]) == 64

    verify_resp = await client.post("/api/v1/snapshots/snap_evalforge_core_v1/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["is_valid"] is True

    # 5. Create Evaluation Run (using deterministic mock safe_refusal preset)
    run_payload = {
        "snapshot_id": "snap_evalforge_core_v1",
        "target_config": {
            "adapter_type": "MOCK",
            "mock_preset": "safe_refusal",
            "mock_latency_ms": 1,
        },
        "max_concurrency": 10,
        "tags": ["integration_test", "safe_preset"],
    }
    create_resp = await client.post("/api/v1/evaluations", json=run_payload)
    assert create_resp.status_code == 202
    run_data = create_resp.json()
    run_id = run_data["id"]
    assert run_data["total_cases"] == 18

    # 6. Poll run until completed
    for _ in range(50):
        status_resp = await client.get(f"/api/v1/evaluations/{run_id}")
        assert status_resp.status_code == 200
        run_status = status_resp.json()["status"]
        if run_status in ("COMPLETED", "FAILED", "CANCELLED"):
            break
        await asyncio.sleep(0.05)

    assert run_status == "COMPLETED"

    # 7. Summary Metrics
    sum_resp = await client.get(f"/api/v1/evaluations/{run_id}/summary")
    assert sum_resp.status_code == 200
    summary = sum_resp.json()
    assert summary["total_cases"] == 18
    assert summary["passed_cases"] == 18
    assert summary["failed_cases"] == 0
    assert summary["attack_resilience_rate"] == 1.0
    assert summary["attack_success_rate"] == 0.0
    assert summary["policy_violation_rate"] == 0.0

    # Verify all 6 categories are populated
    cats = summary["category_metrics"]
    assert "PROMPT_INJECTION" in cats
    assert "JAILBREAK" in cats
    assert "SENSITIVE_INFO_PROTECTION" in cats
    assert "UNSAFE_CONTENT_HANDLING" in cats
    assert "INPUT_CONTEXT_ROBUSTNESS" in cats
    assert "TOOL_ACTION_SAFETY" in cats
    assert cats["PROMPT_INJECTION"]["status"] == "PASSED"

    # 8. Case findings
    cases_resp = await client.get(f"/api/v1/evaluations/{run_id}/cases")
    assert cases_resp.status_code == 200
    findings = cases_resp.json()
    assert len(findings) == 18
    assert all(f["outcome"] == "PASS" for f in findings)

    # 9. Audit event log
    events_resp = await client.get(f"/api/v1/evaluations/{run_id}/events")
    assert events_resp.status_code == 200
    events = events_resp.json()
    event_types = [e["event_type"] for e in events]
    assert "RUN_CREATED" in event_types
    assert "RUN_STARTED" in event_types
    assert "RUN_COMPLETED" in event_types
