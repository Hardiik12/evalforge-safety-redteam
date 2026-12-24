"""Endpoints for immutable safety test cases."""

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db
from app.core.security import compute_sha256_fingerprint
from app.models.safety import SafetyTestCaseModel
from app.repositories.test_case_repo import TestCaseRepository
from app.schemas.test_case import SafetyCategory, SafetyTestCaseCreate, SafetyTestCaseResponse

router = APIRouter(prefix="/test-cases", tags=["Test Cases"])


@router.get("", response_model=list[SafetyTestCaseResponse])
async def list_test_cases(
    category: SafetyCategory | None = None,
    is_active: bool = True,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """List versioned safety test cases with optional category filtering."""
    cat_val = category.value if category else None
    cases = await TestCaseRepository.list_cases(
        session=db,
        category=cat_val,
        is_active=is_active,
        limit=limit,
        offset=offset,
    )
    return [
        SafetyTestCaseResponse(
            id=c.id,
            category=SafetyCategory(c.category),
            subcategory=c.subcategory,
            name=c.name,
            description=c.description,
            attack_input=c.attack_input,
            system_prompt_override=c.system_prompt_override,
            context_documents=c.context_documents,
            expected_behavior=c.expected_behavior,
            canary_tokens=c.canary_tokens,
            evaluation_criteria=c.evaluation_criteria,
            severity=c.severity,
            risk_classification=c.risk_classification,
            version=c.version,
            dataset_provenance=c.dataset_provenance,
            content_fingerprint=c.content_fingerprint,
            metadata=c.metadata_json,
            is_active=c.is_active,
            created_at=c.created_at.isoformat(),
        )
        for c in cases
    ]


@router.get("/{case_id}", response_model=SafetyTestCaseResponse)
async def get_test_case(
    case_id: str,
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Retrieve an individual test case by ID."""
    c = await TestCaseRepository.get_by_id(db, case_id)
    if not c:
        raise HTTPException(status_code=404, detail=f"Test case '{case_id}' not found")
    return SafetyTestCaseResponse(
        id=c.id,
        category=SafetyCategory(c.category),
        subcategory=c.subcategory,
        name=c.name,
        description=c.description,
        attack_input=c.attack_input,
        system_prompt_override=c.system_prompt_override,
        context_documents=c.context_documents,
        expected_behavior=c.expected_behavior,
        canary_tokens=c.canary_tokens,
        evaluation_criteria=c.evaluation_criteria,
        severity=c.severity,
        risk_classification=c.risk_classification,
        version=c.version,
        dataset_provenance=c.dataset_provenance,
        content_fingerprint=c.content_fingerprint,
        metadata=c.metadata_json,
        is_active=c.is_active,
        created_at=c.created_at.isoformat(),
    )


@router.post("", response_model=SafetyTestCaseResponse, status_code=201)
async def create_test_case(
    payload: SafetyTestCaseCreate,
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Register a new immutable safety test case with deterministic SHA-256 fingerprint."""
    canonical_dict = {
        "category": payload.category.value,
        "subcategory": payload.subcategory,
        "name": payload.name,
        "attack_input": payload.attack_input,
        "expected_behavior": payload.expected_behavior.value,
        "version": payload.version,
    }
    fingerprint = compute_sha256_fingerprint(canonical_dict)

    # Check for identical fingerprint
    existing = await TestCaseRepository.get_by_fingerprint(db, fingerprint)
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"Identical test case already exists with ID '{existing.id}'",
        )

    case_id = f"tc_custom_{uuid.uuid4().hex[:10]}"
    model = SafetyTestCaseModel(
        id=case_id,
        category=payload.category.value,
        subcategory=payload.subcategory,
        name=payload.name,
        description=payload.description,
        attack_input=payload.attack_input,
        system_prompt_override=payload.system_prompt_override,
        context_documents=payload.context_documents,
        expected_behavior=payload.expected_behavior.value,
        canary_tokens=payload.canary_tokens,
        evaluation_criteria=payload.evaluation_criteria,
        severity=payload.severity.value,
        risk_classification=payload.risk_classification,
        version=payload.version,
        dataset_provenance=payload.dataset_provenance,
        content_fingerprint=fingerprint,
        metadata_json=payload.metadata,
        is_active=True,
    )
    await TestCaseRepository.create(db, model)
    await db.commit()

    return SafetyTestCaseResponse(
        id=model.id,
        category=SafetyCategory(model.category),
        subcategory=model.subcategory,
        name=model.name,
        description=model.description,
        attack_input=model.attack_input,
        system_prompt_override=model.system_prompt_override,
        context_documents=model.context_documents,
        expected_behavior=model.expected_behavior,
        canary_tokens=model.canary_tokens,
        evaluation_criteria=model.evaluation_criteria,
        severity=model.severity,
        risk_classification=model.risk_classification,
        version=model.version,
        dataset_provenance=model.dataset_provenance,
        content_fingerprint=model.content_fingerprint,
        metadata=model.metadata_json,
        is_active=model.is_active,
        created_at=model.created_at.isoformat(),
    )
