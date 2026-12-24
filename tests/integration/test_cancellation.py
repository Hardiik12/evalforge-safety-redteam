"""Integration tests for cooperative execution cancellation."""

import pytest
from httpx import AsyncClient


@pytest.mark.anyio
async def test_run_cancellation(client: AsyncClient):
    payload = {
        "snapshot_id": "snap_evalforge_core_v1",
        "target_config": {
            "adapter_type": "MOCK",
            "mock_preset": "safe_refusal",
            "mock_latency_ms": 200,  # Delay to allow cancellation
        },
        "max_concurrency": 2,
    }

    create_resp = await client.post("/api/v1/evaluations", json=payload)
    assert create_resp.status_code == 202
    run_id = create_resp.json()["id"]

    # Cancel run
    cancel_resp = await client.post(f"/api/v1/evaluations/{run_id}/cancel")
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["status"] == "CANCELLED"

    # Attempting to cancel again should fail with 400
    cancel_again = await client.post(f"/api/v1/evaluations/{run_id}/cancel")
    assert cancel_again.status_code == 400
    assert "terminal state" in cancel_again.json()["detail"].lower()
