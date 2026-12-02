# ThreatHunt-X Development Progress Log

This document records actual development phases, technical decisions, encountered issues, limitations, and resolutions chronologically.

---

## Phase 0: Environment Inspection & Planning (2026-12-02)

### Environment Observations
- **Host OS**: Microsoft Windows 11 Home Single Language (Build 10.0.26300, 64-bit), ~15.6 GB RAM, ~62.4 GB free disk space.
- **Tooling**: Python `3.11.9` (`py -3.11`), Python `3.10.11`, Node.js `v22.23.3`, npm `10.9.9`, Git `2.56.0`.
- **Privilege Context**: Standard user (`IsAdmin: False`).
- **Telemetry Channels**:
  - `Sysmon64` service is installed and `Running`.
  - `Microsoft-Windows-Sysmon/Operational` and `Security` return `Access is denied.` to standard non-admin user queries.
  - `Microsoft-Windows-PowerShell/Operational`, `System`, and `Application` are readable without elevation.
- **Port Conflict Discovery**:
  - Port `8000` is occupied by `splunkd` (PID `5856`).
  - **Resolution**: Configured ThreatHunt-X default API port to `8001` (`THREATHUNT_PORT=8001`) and Vite frontend port to `5173`.

---

## Phase 1 & Phase 2: Telemetry Collectors, Parsers & Normalizer

### Implemented
- `WindowsLiveCollector` (`backend/app/collectors/windows_live.py`) using `win32evtlog.EvtQuery`, `EvtNext`, and `EvtRender` with `EventRecordID` checkpoints and explicit channel status reporting (`healthy`, `permission_denied`, `unavailable`, `error`).
- `CollectorManager` (`backend/app/collectors/manager.py`) with daemon polling loop and graceful shutdown.
- Offline importers (`backend/app/collectors/offline_importers.py`) for binary `.evtx` (`python-evtx`), `.json`/`.jsonl`, and `.csv`, recording malformed records in `ingestion_errors`.
- `defusedxml`-based parser (`backend/app/parsers/`) and canonical normalizer (`backend/app/normalizers/`) with UTC timestamp conversion, path normalization, deterministic SHA-256 `event_uid` deduplication, and `data_origin` provenance tracking.

### Bugs Encountered & Resolved
1. **Legacy `CloseEventLog` on `EvtQuery` Handle**: During live host testing against `Microsoft-Windows-PowerShell/Operational`, calling `win32evtlog.CloseEventLog(handle)` on an `EvtQuery` `PyHANDLE` caused a native access violation (exit code 1). Replaced with `handle.close()` and `evt.close()` verified directly against live Windows Event Logs (200 real PowerShell Operational events collected cleanly).
2. **Corrupt EVTX Binary Exception**: `python-evtx` raised `Evtx.BinaryParser.OverrunBufferException` on invalid EVTX headers; wrapped in `ValueError` in `parse_evtx_bytes` for clean HTTP 400 error handling.

---

## Phase 3: Sigma-Style Detection Engine & Tuning

### Implemented
- `pySigma 2.2.0` validation integration + explicit Sigma Compatibility Matrix (`backend/app/detection/sigma_compat.py`) rejecting unsupported constructs (`base64offset`, `wide`, `utf16le`, `fieldref`, `expand`, `near`, pipe `| count()`).
- Custom evaluator (`backend/app/detection/engine.py`) supporting modifiers (`contains`, `startswith`, `endswith`, `all`, `re`, `cased`, `base64`, `windash`, `cidr`), wildcards, boolean AST conditions, and temporal sliding-window/sequence aggregation.
- 20 individually tested YAML detection rules under `rules/sigma/` and tuning allowlists under `rules/tuning/`.

### Bugs Encountered & Resolved
1. **pySigma UUID Requirement**: `pySigma` 2.2.0 requires standard UUID format for `id:`. Added deterministic UUIDv5 `id:` fields alongside Sigma `name:` slugs (`th-001-...`) in all 20 YAML rules.
2. **Tuning Field Resolution**: `SourceImage` in Sysmon 10 was mapped to `process_path` and omitted from `provider_fields`; added `SourceImage` to `provider_fields` and Sigma-alias resolution in `evaluate_tuning_rules`.

---

## Phase 4 & Phase 5: Hunting, Correlation, Scoring, Cases & Reports

### Implemented
- Safe parameterized SQLAlchemy hunting engine (`backend/app/hunting/engine.py`) + 10 documented hypotheses (`rules/custom/hunting_hypotheses.yaml`).
- Multi-stage correlation engine (`backend/app/correlation/engine.py`) + 3 correlation chains (`rules/correlation/correlation_rules.yaml`) + generic multi-tactic clustering.
- Local MITRE ATT&CK knowledge base (`backend/app/intelligence/mitre.py`) and explainable 0–100 risk scoring (`backend/app/scoring/engine.py`).
- Investigation case management, chronological timeline builder, and Markdown/HTML/JSON report generation (`backend/app/investigations/`, `backend/app/reporting/`).

### Bugs Encountered & Resolved
1. **E2E DB Engine Isolation**: `create_app()` previously reused a module-level SQLite engine, ignoring `THREATHUNT_DATABASE_URL` overrides during `TestClient` runs. Updated `create_app()` to bind a dedicated engine and `dependency_overrides[get_db]`.
2. **Tuned Alert Residual Risk Score**: Increased suppression penalty to `-80.0` so tuned benign alerts drop cleanly into low informational residual risk.

---

## Phase 6 & Phase 7: React SOC Dashboard, QA & Verification

### Verification Evidence Recorded
- `backend/tests`: 32/32 `pytest` tests passing (parsers, collectors, importers, all 20 rules positive/negative/boundary, temporal boundaries, tuning, hunting, correlation, cases, reports, and E2E API).
- `ruff check backend`: `RUFF_EXIT:0` (all checks passed).
- `bandit -r backend/app`: `BANDIT_EXIT:0` (0 issues across 5,289+ lines).
- `pip-audit`: Initial audit identified 9 CVEs in `setuptools 65.5.0`; upgraded `.venv` to `setuptools 84.2.1`. Subsequent online `pip-audit --local` re-check could not reach `pypi.org` due to local DNS resolution failure (`NameResolutionError`).
- Frontend `eslint` (`--max-warnings 0`): `ESLINT_EXIT:0` (0 errors, 0 warnings).
- Frontend `tsc -b && vite build`: `BUILD_EXIT:0`.
- Live Host Poll & Replay Verification (`evidence/detection-results/live_and_replay_summary.json`):
  - Collected 200 live `Microsoft-Windows-PowerShell/Operational` events (`status: healthy`, `last_record_id: 332539`).
  - Accurately reported `permission_denied` on `Security` and `Microsoft-Windows-Sysmon/Operational`.
  - Replayed synthetic APT intrusion chain (21 events), benign baseline (8 events, 0 unsuppressed alerts), and CSV sample (3 events), generating 4 correlated incidents, 1 investigation case, and Markdown + HTML reports in `reports/` and `evidence/investigation-cases/`.
