# Acceptance Criteria

Every criterion below must be verified by automated tests or reproducible execution evidence before the project is considered complete.

| ID | Category | Acceptance Criterion | Verification Method |
|---|---|---|---|
| AC-01 | Environment & Setup | Backend starts cleanly on configured port (`8001`, avoiding `8000` conflict) and frontend builds/serves cleanly without errors. | Live server startup + `/api/health` + `npm run build` |
| AC-02 | Live Collector | Live collector reads accessible channels (`Microsoft-Windows-PowerShell/Operational`), checkpoints `EventRecordID`, avoids duplicates on re-poll, and accurately reports `permission_denied` for restricted channels (`Security`, `Sysmon`) without crashing. | Unit tests + live non-admin collector probe |
| AC-03 | Offline Ingestion | Offline importers ingest `.evtx`, `.json`/`.jsonl`, and `.csv` datasets, assign deterministic `event_uid`, tag `data_origin` accurately, and record malformed rows in `ingestion_errors` without halting valid rows. | Pytest suite + sample EVTX/JSON/CSV files |
| AC-04 | Normalization | Normalized events satisfy canonical schema for Windows Security (13 target IDs), Sysmon (15 target IDs), and PowerShell (4103, 4104), converting timestamps to UTC ISO-8601 and preserving `raw_event`. | Pytest parser/normalizer test suite |
| AC-05 | Detection Engine | Sigma-style engine validates YAML rules, explicitly rejects unsupported syntax/modifiers, supports string modifiers, regex, wildcards, boolean logic, and temporal aggregation (`timeframe` + `count()`). | Pytest detection engine & compatibility tests |
| AC-06 | Detection Library | All 20+ detection rules include complete metadata and pass positive, negative, and boundary test fixtures. | Automated per-rule fixture test suite |
| AC-07 | Tuning & FP Reduction | Tuning/allowlist rules suppress matching benign activity and record suppression audit metadata. | Pytest tuning tests |
| AC-08 | Threat Hunting | Hunting engine executes safe parameterized queries across all 14 filter fields and runs all 10+ prebuilt hunting hypotheses with logged execution history. | Pytest hunting tests + API verification |
| AC-09 | Correlation & Scoring | Correlation engine links multi-stage alerts into attack chains; Risk Scoring Engine computes deterministic `0-100` score with itemized explanation factors; MITRE mapper enriches techniques/tactics. | Pytest correlation, MITRE, and scoring tests |
| AC-10 | Case & Reporting | Analysts can triage alerts, open cases, build chronological timelines, and export evidence-based Markdown/HTML/JSON investigation reports. | Pytest case/reporting tests + generated report artifact |
| AC-11 | Frontend UI | All SOC dashboard views render real backend data, support filtering, ingestion, rule management, hunting, case timelines, and report download with zero TypeScript/build errors. | `tsc --noEmit`, ESLint, Vite build, and live API integration verification |
| AC-12 | Code Quality & Security | `ruff`, `bandit`, `pip-audit`, and `pytest` run cleanly with zero unresolved critical issues. | CLI tool execution logs saved in `evidence/` |
