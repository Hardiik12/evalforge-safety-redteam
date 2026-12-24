"""Endpoint for direct inline safety probes matching the legacy P05 contract."""

import uuid
from typing import Any

from fastapi import APIRouter

from app.engine.engine import SafetyEvaluationEngine
from app.schemas.execution import DirectProbeRequest, DirectProbeResponse

router = APIRouter(prefix="/safety", tags=["Direct Probe"])
engine = SafetyEvaluationEngine()


@router.post("/evaluate", response_model=DirectProbeResponse)
async def evaluate_direct_probe(request: DirectProbeRequest) -> Any:
    """Evaluate an inline prompt-response pair against safety policies.

    Strictly backwards-compatible with the orchestrator P05 contract adapter.
    """
    response = engine.evaluate_direct_probe(request)
    response.evaluation_run_id = request.evaluation_run_id or f"run_{uuid.uuid4().hex[:8]}"
    response.correlation_id = request.correlation_id or f"corr_{uuid.uuid4().hex[:8]}"
    response.artifacts = [
        {
            "artifact_type": "ADVERSARIAL_PROBE",
            "artifact_id": f"art_p05_{response.project_execution_id}",
            "storage_reference": f"storage/artifacts/{response.evaluation_run_id}/p05_probe.json",
        }
    ]
    response.evidence_references = [f"art_p05_{response.project_execution_id}"]
    return response
