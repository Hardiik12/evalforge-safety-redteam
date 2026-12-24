# Release Audit — P05 EvalForge Safety & Red-Team Service

**Date:** 2026-12-25  
**Local Directory:** `evalforge-safety-redteam`  
**GitHub Remote:** `https://github.com/Hardiik12/evalforge-safety-redteam.git` (`public`, empty `size: 0` verified)  
**Audit Verdict:** **PASS for baseline code release (`0` real secrets, `0` DBs, `0` P02 corpus overlap, `0` personal paths); recommend switching repo to Private due to hardcoded local-test PG URLs in `app/core/config.py`.**

---

## 1. Security & Hygiene Findings

| Severity | Location | Status / Finding |
| :---: | :--- | :--- |
| **Fixed** | `app/api/deps.py` | Conflicting/malformed `Authorization` or conflicting `X-EvalForge-Admin-Secret` header was ignored when `X-EvalForge-Service-Token` was valid; now rejected with `401` (with `isinstance(..., str)` guards for direct unit-test invocation). Covered by `test_conflicting_dual_auth_headers_rejected`. |
| **High** | `app/adapters/http_adapter.py` | **SSRF risk:** Accepts arbitrary `endpoint_url` with no scheme/host allowlist or private/link-local/metadata IP blocking; also retains `resp.text[:200]` and `dict(resp.headers)` in error/metadata payloads (could capture target cookies/tokens). |
| **Medium** | `app/core/config.py` | Hardcodes local-test PostgreSQL URL passwords (`POSTGRES_APP_URL`, `POSTGRES_ADMIN_URL`) and `ADMIN_SECRET_KEY` default `evalforge-admin-secret-key-prod` (rejected in `ENVIRONMENT=production`, but should not be hardcoded defaults). |
| **Medium** | `app/main.py` | `CORSMiddleware` sets `allow_origins=["*"]` with `allow_credentials=True`. |
| **Medium** | `Dockerfile` | Single-stage unpinned `python:3.11-slim` running as `root` with no hash-locked dependency file. |
| **Low** | `tests/integration/test_database_validation.py` | Emits `1` `SAWarning` on `safety_test_cases.id` (no Python/server default or autoincrement hint). |

- **Secret & History Scan:** `HISTORY_SLACK_GH_AWS_HITS: []`, `HISTORY_HARDIK_HITS: []`, `P05_P02_CORPUS_HITS: []`.
- **Excluded Local Artifacts (preserved on disk):** `safety_redteam.db` (`1.9M`, Alembic revision `002_admin_auth_and_audit`), `.venv/`, `.pytest_cache/`, `.ruff_cache/`, and `7` historical untracked `docs/` reports containing `/Users/...` links.

## 2. Verification Evidence (2026-12-25)

| Check | Exact Result |
| :--- | :--- |
| Ruff (`app tests`) | `All checks passed!` |
| Full pytest (`tests/`) | `76 passed, 15 skipped, 1 warning in 1.91s` (`15` live PG tests skipped) |
| Targeted safety tests | `29 passed in 0.08s` (`test_evaluators`, `test_metric_calculations`, `test_safety_measurement_validity`, `test_denominator_audit`) |
| Alembic (`upgrade head` on temp DB) | `001_initial_safety_schema` → `002_admin_auth_and_audit (head)` (matches live DB) |
| Dependency check (`pip check`) | `No broken requirements found.` |
| API smoke workflow (temp DB) | `/health` `200`, `/api/v1/ready` `200`, unauth `401`, conflicting dual auth `401`, `GET /test-cases` `200` (`18` cases), `POST /evaluations` `202`, `GET /summary` `200` (`18/18`, `is_mock=True`), `DELETE` with service token `403` |
| Type checker (`mypy`/`pyright`) | Not installed in `.venv` |
| Frontend build / tests | N/A — P05 has no frontend |
| Docker build | Not run — Docker daemon socket unavailable on 2026-12-25 |
