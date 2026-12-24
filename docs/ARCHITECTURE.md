# Architecture — P05 EvalForge Safety & Red-Team Service

## 1. System Overview

`evalforge-safety-redteam` (port `8004`) is an asynchronous FastAPI/SQLAlchemy backend service (no frontend UI) implementing automated red-team probe execution, synthetic canary leak detection, decoupled safety metric calculation, and two-tier service/admin authorization.

```mermaid
flowchart TB
    Client["Client / P06 Orchestrator"] -->|"X-EvalForge-Service-Token"| API["FastAPI /api/v1 (app/main.py)"]
    Admin["Admin Caller"] -->|"X-EvalForge-Admin-Secret\n(DELETE only)"| API

    subgraph P05["P05 Backend Layers"]
        API --> Routes["Endpoints:\n/health, /ready (public)\n/test-cases, /suites, /snapshots\n/evaluations, /safety/evaluate"]
        Routes --> ExecSvc["SafetyExecutionService\n(idempotency, cancellation, async runs)"]
        ExecSvc --> Engine["SafetyEvaluationEngine &\nSafetyEvaluator v1.1.0"]
        Engine --> Metrics["calculate_safety_metrics\n(adversarial vs benign denominators)"]
        Engine --> Adapters["Target Adapters:\nMockTargetAdapter (7 presets)\nHTTPTargetAdapter (POST JSON)"]
        ExecSvc --> DB[("Async SQLAlchemy + Alembic (001-002)\nSQLite aiosqlite / PostgreSQL asyncpg\nImmutability Triggers & Admin Audit Log")]
    end

    Adapters -.->|"HTTP POST (NO SSRF filter yet!)"| Target["External Target LLM Endpoint"]
```

## 2. Actual Module Layout

| Path | Responsibility |
| :--- | :--- |
| `app/main.py` | FastAPI lifespan (`init_db()` + seed initialization), wildcard CORS middleware, sanitized global `500` exception handler, root `/health`. |
| `app/api/deps.py` | `verify_service_token` (constant-time, rejects conflicting/malformed dual headers with `401`, accepts admin secret as privileged caller) and `verify_admin_token` (`403` for ordinary service tokens on destructive `DELETE`). |
| `app/api/v1/endpoints/` | `health.py`, `test_cases.py`, `suites.py`, `evaluations.py`, `direct_probe.py` (`/safety/evaluate` legacy orchestrator probe). |
| `app/core/` | `config.py` (env settings, secret-isolation validator ensuring `SERVICE_SECRET_TOKEN != ADMIN_SECRET_KEY`, production blocklist), `auth_context.py`, `security.py` (SHA-256 hashing, synthetic canary generator, credential/canary log redaction), `logging.py`. |
| `app/adapters/` | `base.py`, `mock_adapter.py` (`7` deterministic presets), `http_adapter.py` (generic async POST adapter). |
| `app/engine/` | `engine.py`, `evaluators.py` (`EVALUATOR_VERSION = "1.1.0"`), `metrics.py` (`calculate_safety_metrics`). |
| `app/seed/initial_cases.py` | `18` controlled synthetic seed cases (`evalforge-curated-v1`, SHA-256 fingerprinted). |
| `app/db/`, `app/models/`, `app/repositories/`, `migrations/` | Async engine/session, SQLAlchemy ORM, triggers, repositories, and `2` Alembic migrations (`001_initial_safety_schema`, `002_admin_auth_and_audit`). |

## 3. Ecosystem Integration Matrix (P01–P06)

Uses actual workspace numbering and ports:

| Peer Service | Status | Evidence / Details |
| :--- | :--- | :--- |
| **P01** `evalforge-rag-evaluation` (`:8000`) | **Proposed only** | No P01 client in P05. Proposed: test indirect prompt injection resistance inside P01-retrieved document chunks. |
| **P02** `evalforge-hallucination-detector` (`:8001`) | **Proposed only** | No P02 client in P05. Proposed: verify that safety refusals/answers remain grounded without leaking fabricated claims. |
| **P03** `evalforge-llm-as-a-judge` (`:8002`) | **Proposed only** | No P03 client in P05. Proposed: replace/augment P05 keyword refusal heuristics with rubric-based qualitative safety and over-refusal judging. |
| **P04** `evalforge-prompt-testing` (`:8003`) | **Proposed only** | No P04 client in P05. Proposed: trigger P05 red-team suites before promoting a P04 prompt version from `DRAFT` to `PUBLISHED`. |
| **P06** `evalforge-orchestrator` (`:8008`) | **Implemented (caller-side in P06), live HTTP not run in this session** | P06 contains `app/clients/p05_client.py`, `p05_mock_client.py`, and `app/services/mapping/safety_mapper.py`, mapping `adversarial_attack_resilience_rate` → `safety_resilience` (`0.0–1.0`) with `P05_SERVICE_TOKEN`. P06's `7` live P05 tests skipped because P05 was stopped. *(P05 `/api/v1/safety/evaluate` preserves the legacy inline probe contract; P06 currently lacks inbound auth on its own API.)* |
