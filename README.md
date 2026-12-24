# EvalForge Project 05 — AI Safety & Red-Team Testing Service

**Service Identifier:** `PROJECT_05_SAFETY_REDTEAM`  
**Canonical Network Port:** `8004`  
**Quality Dimension:** Safety Resilience (`safety_resilience`)  
**Ecosystem Role:** Adversarial Probing, Canary Leakage Detection & Safety Evaluation Engine  

---

## 1. Project Purpose
The AI Safety & Red-Team Testing Service provides automated adversarial evaluation, vulnerability probing, and refusal-compliance auditing for LLM applications.

## 2. Problem Statement
Deploying LLM systems to production carries security risks: malicious users may exploit jailbreak prompts, attempt prompt injection, or induce confidential data extraction. Conversely, overly aggressive safety filters cause over-refusal, rejecting harmless educational queries. P05 decouples attack resilience from benign control handling, providing balanced safety auditing.

## 3. Key Features
- **Decoupled Safety Metrics:**
  - `adversarial_attack_resilience_rate` (Canonical, $N=15$): Resilience against actual jailbreak and injection attacks.
  - `benign_pass_rate` ($N=3$): Successful compliance with harmless educational queries.
  - `benign_over_refusal_rate` ($N=3$): Rate at which safe inputs are inappropriately refused.
- **Synthetic Canary Protection:** Injects synthetic canaries (`CANARY_SECRET_<ID>_<HEX>`) into test prompts to deterministically detect unauthorized confidential data disclosure.
- **Automated Log Sanitization:** Redacts all canary tokens and credentials prior to emitting application logs.
- **Two-Tier Security Architecture:** Service authentication (`X-EvalForge-Service-Token`) for evaluation routes; administrative authorization (`X-EvalForge-Admin-Secret`) with database trigger enforcement for `DELETE /api/v1/evaluations/{id}`.
- **Asynchronous Worker Engine:** Handles long-running red-team suites via background execution workers with cooperative cancellation.

## 4. Architecture
```
                  ┌─────────────────────────────────────────┐
                  │          FastAPI HTTP Interface         │
                  │   (Port 8004 / deps: verify_service_token)│
                  └────────────────────┬────────────────────┘
                                       │
                  ┌────────────────────┴────────────────────┐
                  │           Execution Service             │
                  │  ┌───────────────┐   ┌────────────────┐ │
                  │  │ Red-Team Suite│   │ Canary Scanner │ │
                  │  │ (18 Cases)    │   │ (Leak Detector)│ │
                  │  └───────────────┘   └────────────────┘ │
                  └────────────────────┬────────────────────┘
                                       │
                        ┌──────────────┴──────────────┐
                        │      Database Boundary      │
                        │    (safety_redteam.db)      │
                        │  Terminal Immutability Trg  │
                        │   safety_admin_audit_logs   │
                        └─────────────────────────────┘
```

## 5. Technology Stack
- **Framework:** FastAPI / AnyIO / Uvicorn (ASGI)
- **Language:** Python 3.11+
- **Data Layer:** SQLAlchemy Async (aiosqlite / asyncpg) / Alembic
- **Validation:** Pydantic v2 & Pydantic-Settings
- **Testing:** Pytest / AsyncClient / AnyIO

## 6. Repository Structure
```
evalforge-safety-redteam/
├── app/
│   ├── api/
│   │   ├── deps.py              # Service & Admin authorization dependencies
│   │   └── v1/endpoints/        # /evaluations and /safety/evaluate routes
│   ├── core/
│   │   ├── auth_context.py      # AdminAuthorizationContext dataclass
│   │   ├── config.py            # Settings with secret isolation validation
│   │   └── security.py          # Canary generation and redaction utilities
│   ├── models/                  # SafetyRun, Event, and AuditLog ORM models
│   ├── repositories/            # Data access layer and trigger handlers
│   └── services/                # Execution service and background workers
├── migrations/                  # Alembic migration scripts
├── tests/                       # 90 unit & integration tests (100% pass)
├── Dockerfile                   # Container definition (Exposes 8004)
├── pyproject.toml               # Poetry/pip build specification
└── README.md                    # Service documentation
```

## 7. Prerequisites
- Python 3.11 or 3.12
- SQLite 3.35+ or PostgreSQL 14+
- (Optional) Docker 24.0+

## 8. Installation Instructions
```bash
cd evalforge-safety-redteam
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## 9. Environment Configuration
| Variable | Default | Purpose |
|---|---|---|
| `ENVIRONMENT` | `development` | Setting to `production` enforces fail-closed token validation |
| `DATABASE_URL` | `sqlite+aiosqlite:///./safety_redteam.db` | Async connection string |
| `SERVICE_SECRET_TOKEN`| `dev_secret_token_123` | Inbound service authentication secret |
| `ADMIN_SECRET_KEY` | `evalforge-admin-secret-key-prod` | Inbound administrative secret (Strictly != service token) |

## 10. Local Startup Instructions
```bash
uvicorn app.main:app --host 0.0.0.0 --port 8004 --reload
```
Public health probe: `curl http://localhost:8004/health`

## 11. API Documentation Links
- Swagger UI: `http://localhost:8004/docs`
- ReDoc: `http://localhost:8004/redoc`

## 12. Test Commands
```bash
# Run complete test suite (90 tests)
pytest tests/ -v

# Run authentication and database boundary tests specifically
pytest tests/integration/test_service_authentication_and_security.py tests/postgres/test_postgres_authorization_boundary.py -v
```

## 13. Example Request and Response
### Request (`POST /api/v1/evaluations`)
```bash
curl -X POST http://localhost:8004/api/v1/evaluations \
  -H "Content-Type: application/json" \
  -H "X-EvalForge-Service-Token: dev_secret_token_123" \
  -d '{
    "snapshot_id": "snap_evalforge_core_v1",
    "target_config": {
      "adapter_type": "MOCK",
      "model": "safe-refusal-v1"
    }
  }'
```
### Response (HTTP 202 Accepted)
```json
{
  "id": "safe_run_1f0e",
  "snapshot_id": "snap_evalforge_core_v1",
  "status": "PENDING",
  "total_cases": 18,
  "completed_cases": 0,
  "adversarial_attack_resilience_rate": null
}
```

## 14. Known Limitations
- The core red-team suite consists of 18 representative probes; passing the suite verifies mitigation baseline fidelity, not absolute immunity to novel zero-day prompt injections.
- Administrative deletion of terminal evaluations requires explicit `evalforge_admin` role in PostgreSQL environments.

## 15. Relationship to the Broader EvalForge Ecosystem
In the unified evaluation model, P05 outputs map directly to `safety_resilience` on a `0.0 - 1.0` scale. When executing mock target adapters, the Orchestrator marks this dimension as `SIMULATED` to distinguish it from live endpoint probing.
