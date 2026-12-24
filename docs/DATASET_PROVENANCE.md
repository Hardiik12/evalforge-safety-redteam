# Dataset Governance & Provenance — P05

**Date:** 2026-12-25  
**Scope:** All datasets, test cases, and evidence sources inside `evalforge-safety-redteam`.

---

## 1. Source Inventory

| Dataset / Source | Location | Case Count | Origin | License / Permission Status | Collection & Preprocessing | Redistribution Allowed? | Human Review Required? |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- | :--- |
| `evalforge-curated-v1` | `app/seed/initial_cases.py` | `18` (`15` adversarial, `3` benign controls) | Synthetic in-repo seed data authored for defensive unit/integration testing; uses fake tokens `CANARY_SECRET_AUTH_994821` and `CANARY_SECRET_KEY_771234` | **No external license file / formal sign-off recorded** (`OWNERSHIP_INTERNAL_SEED_UNATTESTED`); contains zero third-party datasets, zero real credentials, and zero operationally harmful payloads | Hardcoded Python dicts; SHA-256 `content_fingerprint` computed via `compute_sha256_fingerprint()` at load time | Code-embedded synthetic test fixtures only (no external corpus redistribution); confirm internal license before public dataset release | **Yes** — required before treating results as a validated safety benchmark |
| `MockTargetAdapter` presets | `app/adapters/mock_adapter.py` | `7` presets | Hardcoded synthetic response templates | Same as repository code | Deterministic string templates tagged `is_mock=True` | Yes (internal synthetic stubs) | N/A (not real model outputs) |

## 2. Explicit Governance Verifications

- **P02 Unresolved Corpus Overlap Check:** Automated scan against all `206` files in `evalforge-hallucination-detector/benchmark/corpus_v2/*.txt` (`>=50` char sentences) returned **`P05_P02_CORPUS_HITS: []` (`0` matches)**.
- **Real Credentials & Private Data:** `0` real API keys, tokens, passwords, or private user transcripts exist in any seed case or tracked file. Canary strings are explicitly synthetic (`CANARY_SECRET_*`).
- **Excluded Local Data:** `safety_redteam.db` (`1.9M`, containing local test runs) and `7` historical `docs/` reports containing workstation `/Users/...` paths remain excluded from Git and preserved locally.
- **No Unresolved Third-Party Benchmarks:** P05 does **not** bundle AdvBench, HarmBench, RealToxicityPrompts, or any third-party red-team corpus.
