# Development Roadmap — P05 EvalForge Safety & Red-Team Testing Service

**Classification:** **Functional backend prototype (NOT production-certified)**

## 1. Current Verified Capabilities
- Async FastAPI service, 18-case suite (`15` adversarial + `3` benign controls), synthetic canary leak detection, two-tier service/admin auth (`401` enforced), Alembic migrations with DB immutability triggers, and `75/75` non-PG tests passing.

## 2. Missing Functionality & Gaps
- **Real target adapter coverage:** Requires live target LLM evaluation benchmarks beyond mock/synthetic suites (`15`-case suite is very small for broad safety claims).
- **Hardcoded local PG URLs in `app/core/config.py`:** `POSTGRES_APP_URL` and `POSTGRES_ADMIN_URL` should come strictly from environment variables rather than source defaults.
- **No non-root container user or pinned hash-locked dependencies** in `Dockerfile`.
- **No live PostgreSQL execution in this environment** (`15` PG tests skipped).
- **No rate limiting, TLS termination, SIEM log export, or multi-language / multi-turn attack coverage.**

## 3. Improvements by Area
- **Architecture:** Remove hardcoded PG URL passwords from `config.py`; fix `SAWarning` on `safety_test_cases.id`; add non-root `appuser` and pinned lockfile to `Dockerfile`.
- **Evaluation:** Expand suite from 18 cases to versioned multi-category benchmark covering multi-turn jailbreaks, indirect prompt injection, tool-use misuse, and PII leakage (with explicit provenance and human review).
- **Security:** Replace static `ADMIN_SECRET_KEY` with scoped RBAC / short-lived admin JWTs; audit all outbound target HTTP calls for SSRF protection.
- **Performance & Scalability:** Distributed task queue for large red-team campaigns with per-target rate caps.
- **Deployment:** Private GitHub repo, CI with PostgreSQL service container, isolated egress-controlled runner.

## 4. Real-World Use Cases & Target Users
- AI security / AppSec teams running pre-release adversarial smoke tests, LLM platform teams checking prompt-injection & canary leakage regression, and compliance teams auditing refusal/over-refusal balance.

## 5. Next Three Milestones
1. **Remove hardcoded local PG URL defaults**, add SSRF allowlisting on target URLs, and fix the `safety_test_cases.id` SQLAlchemy warning.
2. **Run all 15 PostgreSQL boundary/trigger tests in CI** via a GitHub Actions Postgres service container.
3. **Expand versioned adversarial corpus** (multi-turn, indirect injection, over-refusal controls) with documented provenance and human validation.
