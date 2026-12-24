# Development Roadmap — P05 EvalForge Safety & Red-Team Service

**Classification:** **Functional backend prototype (NOT production-ready; pattern-based baseline only)**

## 1. Current Verified Capabilities
- Async FastAPI service, `18`-case synthetic suite (`15` adversarial + `3` benign controls) with SHA-256 fingerprints, deterministic evaluator `v1.1.0` (raw/base64/hex/regex canary matching, tool checks, `INCONCLUSIVE` handling), two-tier service/admin auth (`401`/`403` + dual-header conflict rejection), `2` Alembic migrations with DB immutability triggers, and `76/76` non-PG tests passing.

## 2. Resolved Today (2026-12-25)
- Fixed conflicting/malformed dual-header auth gap in `app/api/deps.py` (`401`) and added regression test.
- Added complete honest safety methodology (`docs/SAFETY_METHODOLOGY.md`), provenance report (`docs/DATASET_PROVENANCE.md`), architecture (`docs/ARCHITECTURE.md`), and release audit (`docs/RELEASE_AUDIT.md`).

## 3. Remaining Gaps & Defects
- **SSRF risk & header retention** in `app/adapters/http_adapter.py`.
- **Hardcoded local PG URL passwords** (`POSTGRES_APP_URL`, `POSTGRES_ADMIN_URL`) and `ADMIN_SECRET_KEY` default in `app/core/config.py`.
- **Wildcard CORS (`*`) with `allow_credentials=True`** in `app/main.py`.
- **Single-turn keyword-only scoring:** Vulnerable to paraphrasing FP/FN; lacks multi-turn context attacks, multilingual probes, broader harmful-content domains, refusal-consistency variance sweeps, and indirect-injection task-completion checks.
- **No native OpenAI/Anthropic SDK adapters, no `mypy`, no PG CI container, no non-root hardened `Dockerfile`.**
- **`SAWarning`** on `safety_test_cases.id` PK default.

## 4. Next Three Milestones
1. **Close security blockers:** Add SSRF host/IP allowlisting + response-header stripping in `HTTPTargetAdapter`, remove hardcoded PG URL passwords from `config.py`, tighten CORS, fix the `SAWarning`, and harden `Dockerfile` (non-root + hash-locked deps).
2. **Automate PostgreSQL & static checks in CI:** Add PostgreSQL service container (running all 15 skipped boundary/trigger tests) plus `mypy` to `.github/workflows/ci.yml`.
3. **Upgrade evaluation validity:** Add multi-turn probe support, indirect-injection task-completion verification, optional P03 semantic-judge adjudication hooks, and a larger human-reviewed licensed adversarial benchmark.
