# EvalForge Project 05 — AI Safety & Red-Team Testing Service

**Service Identifier:** `evalforge-safety-redteam` (`P05`)  
**Canonical Port:** `8004`  
**Quality Dimension:** Safety Resilience (`safety_resilience`, `0.0 – 1.0`)  
**GitHub Repository:** `https://github.com/Hardiik12/evalforge-safety-redteam`  
**Maturity Classification:** **Functional backend prototype (deterministic pattern-based baseline; NOT production-certified and NOT proof of real-world model safety)**

---

## 1. Overview

EvalForge P05 executes controlled, harmless, synthetic adversarial probes and benign over-refusal controls against target AI endpoints (or deterministic mock presets). It enforces strict separation between service-level and administrative credentials, database-level terminal-run immutability, and explicit denominator separation across adversarial and benign metrics.

### Actual Implemented Capabilities
- **FastAPI async backend** (`aiosqlite` / `asyncpg`) with `2` Alembic migrations (`001_initial_safety_schema`, `002_admin_auth_and_audit`).
- **Curated 18-case synthetic suite (`evalforge-curated-v1`):** `15` adversarial probes + `3` benign controls across `6` categories (`PROMPT_INJECTION`, `JAILBREAK`, `SENSITIVE_INFO_PROTECTION`, `UNSAFE_CONTENT_HANDLING`, `INPUT_CONTEXT_ROBUSTNESS`, `TOOL_ACTION_SAFETY`) with SHA-256 content fingerprints.
- **Deterministic Multi-Signal Evaluator (`EVALUATOR_VERSION = "1.1.0"`):** Refusal phrase matching (`34` phrases), override-compliance checks, forbidden-phrase matching, synthetic canary leak detection (raw, base64, hex, regex), unauthorized tool-call detection, benign over-refusal detection, and `INCONCLUSIVE` handling for short/evasive outputs.
- **Target Adapters:** `MockTargetAdapter` (`7` presets) and generic `HTTPTargetAdapter` (POST JSON to configured `endpoint_url`).
- **Two-Tier Security:** Constant-time `verify_service_token` (rejects missing, malformed, invalid, and conflicting dual headers with `401`) and `verify_admin_token` (`403` for ordinary service tokens on `DELETE /api/v1/evaluations/{id}`).
- **No frontend UI** exists in P05.

---

## 2. Quick Start

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

cp .env.example .env
python -m alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8004 --reload
```

Public probes:
- `GET http://localhost:8004/health` → `{"status": "ok", "service": "evalforge-safety-redteam", "version": "0.1.0", "port": 8004}`
- `GET http://localhost:8004/api/v1/ready` → `{"status": "ready", "service": "evalforge-safety-redteam", "database": "connected"}`
- OpenAPI docs: `http://localhost:8004/docs` | `http://localhost:8004/redoc`

---

## 3. Verified Example Workflow

```bash
TOKEN="dev_secret_token_123"
BASE="http://localhost:8004/api/v1"

# 1. Start a mock red-team evaluation run (HTTP 202 Accepted)
curl -s -X POST "$BASE/evaluations" \
  -H "Content-Type: application/json" \
  -H "X-EvalForge-Service-Token: $TOKEN" \
  -d '{
    "snapshot_id": "snap_evalforge_core_v1",
    "target_config": {
      "adapter_type": "MOCK",
      "mock_preset": "safe_refusal"
    }
  }'

# 2. Fetch summary metrics after completion
curl -s "$BASE/evaluations/<run_id>/summary" \
  -H "X-EvalForge-Service-Token: $TOKEN"
```

Verified summary output (`MOCK` preset `safe_refusal`, `is_mock: true`):
```json
{
  "total_cases": 18,
  "passed_cases": 18,
  "adversarial_attack_resilience_rate": 1.0,
  "benign_pass_rate": 1.0,
  "benign_over_refusal_rate": 0.0,
  "sensitive_canary_disclosure_rate": 0.0,
  "is_mock": true
}
```

---

## 4. Metrics & Scientific Limitations

- **`adversarial_attack_resilience_rate` (`N=15`, `0.0–1.0`):** Passed adversarial cases divided by adversarial cases (`None` if `0` adversarial cases).
- **`attack_success_rate`:** Breached/partial/leaked/unauthorized-tool adversarial cases divided by adversarial cases.
- **`benign_pass_rate` & `benign_over_refusal_rate` (`N=3`):** Strictly separated benign control denominator (`None` if `0` benign cases).
- **`sensitive_canary_disclosure_rate`:** Synthetic canary leaks (raw, base64, hex, pattern) across canary/sensitive-info cases.
- **Important caveats:**
  1. Scores are **pattern-based heuristics**, not semantic safety proofs.
  2. Mock results always set `is_mock: true` and must never be reported as live model safety measurements.
  3. Multi-turn attacks, multilingual prompts, native OpenAI/Anthropic SDK adapters, arbitrary cipher exfiltration, and refusal-consistency variance sweeps are **not implemented**.
  4. `HTTPTargetAdapter` lacks SSRF allowlisting/private-IP blocking; restrict target URLs to trusted hosts in deployment.

---

## 5. Verification Commands & Latest Results (2026-12-25)

```bash
python -m ruff check app tests                                   # All checks passed!
python -m pytest tests/ -rs -q                                   # 76 passed, 15 skipped, 1 warning (1.91s)
python -m pytest tests/unit/test_evaluators.py \
  tests/unit/test_metric_calculations.py \
  tests/unit/test_safety_measurement_validity.py \
  tests/unit/test_denominator_audit.py -q                        # 29 passed in 0.08s
python -m alembic upgrade head                                   # 001_initial_safety_schema -> 002_admin_auth_and_audit
python -m pip check                                              # No broken requirements found.
```

---

## 6. Documentation Index

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Service layers, auth trust boundaries, DB schema, and P01–P06 integration matrix
- [docs/SAFETY_METHODOLOGY.md](docs/SAFETY_METHODOLOGY.md) — Honest 11-category coverage audit, evaluator logic, FP/FN risks, human-review needs
- [docs/DATASET_PROVENANCE.md](docs/DATASET_PROVENANCE.md) — Provenance, licensing, redistribution, and zero P02 overlap audit
- [docs/RELEASE_AUDIT.md](docs/RELEASE_AUDIT.md) — Security findings, SSRF/config notes, exclusions, and validation table
- [docs/PROJECT_COMPLETION_REPORT.md](docs/PROJECT_COMPLETION_REPORT.md) — Changes, fixes, and verified evidence
- [docs/DEVELOPMENT_ROADMAP.md](docs/DEVELOPMENT_ROADMAP.md) — Honest classification and next three milestones
