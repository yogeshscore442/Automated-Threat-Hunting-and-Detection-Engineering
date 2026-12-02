# Requirements Traceability Matrix (RTM)

| Req ID | Requirement Summary | Implemented Module(s) | Test / Verification | Acceptance Criteria |
|---|---|---|---|---|
| FR-1.1 - FR-1.3 | Live Windows Event Log collector, checkpoints, health, error handling | `backend/app/collectors/windows_live.py`, `backend/app/collectors/manager.py` | `backend/tests/test_collectors.py` | AC-02 |
| FR-1.4 - FR-1.5 | Offline EVTX/JSON/CSV importers & `data_origin` provenance | `backend/app/collectors/offline_importers.py`, `backend/app/api/ingestion.py` | `backend/tests/test_offline_importers.py` | AC-03 |
| FR-2.1 - FR-2.4 | Canonical schema, Security/Sysmon/PS parsers, deterministic UID, error logging | `backend/app/parsers/`, `backend/app/normalizers/`, `backend/app/models/event.py` | `backend/tests/test_parsers_normalizers.py` | AC-04 |
| FR-3.1 - FR-3.3 | Sigma-style YAML engine, pySigma validation, compatibility matrix | `backend/app/detection/engine.py`, `backend/app/detection/sigma_compat.py` | `backend/tests/test_detection_engine.py` | AC-05 |
| FR-3.4 | 20+ individually tested detection rules | `rules/sigma/`, `rules/custom/` | `backend/tests/test_detection_rules_library.py` | AC-06 |
| FR-3.5 | Detection tuning & allowlists | `backend/app/detection/tuning.py`, `rules/tuning/` | `backend/tests/test_tuning.py` | AC-07 |
| FR-4.1 - FR-4.2 | Structured hunting queries & 10+ hypotheses | `backend/app/hunting/engine.py`, `rules/custom/hunting_hypotheses.yaml` | `backend/tests/test_hunting.py` | AC-08 |
| FR-5.1 | Multi-stage correlation engine | `backend/app/correlation/engine.py`, `rules/correlation/` | `backend/tests/test_correlation.py` | AC-09 |
| FR-5.2 | MITRE ATT&CK mapper & coverage matrix | `backend/app/intelligence/mitre.py` | `backend/tests/test_mitre_scoring.py` | AC-09 |
| FR-5.3 | Explainable risk scoring engine | `backend/app/scoring/engine.py` | `backend/tests/test_mitre_scoring.py` | AC-09 |
| FR-6.1 - FR-6.3 | Alert triage, cases, timeline, evidence-based reports | `backend/app/investigations/`, `backend/app/reporting/` | `backend/tests/test_cases_reporting.py` | AC-10 |
| FR-7.1 - FR-7.2 | FastAPI REST API & React/TS SOC Dashboard | `backend/app/api/`, `frontend/src/` | `backend/tests/test_api_e2e.py`, `npm run build` | AC-01, AC-11 |
| NFR-1 - NFR-4 | Resource efficiency, security hygiene, logging, QA | `backend/app/config/`, `.github/workflows/`, `docs/` | `ruff`, `bandit`, `pip-audit`, `pytest` | AC-12 |
