# ThreatHunt-X: Automated Threat Hunting & Detection Engineering Platform

ThreatHunt-X is a full-stack Blue Team, SOC Operations, and Detection Engineering platform built for Windows 11 endpoints and cybersecurity labs. It collects and normalizes Windows Security, Sysmon, and PowerShell telemetry (live and offline EVTX/JSON/CSV), evaluates Sigma-style detection rules with `pySigma` validation, performs parameterized threat hunting, correlates multi-stage attack chains, computes explainable risk scores, and generates evidence-based investigation reports.

## Key Capabilities

- **Telemetry Collection & Provenance**: Incremental Windows Event Log live collector (`EvtQuery` with `EventRecordID` checkpoints and per-channel health diagnostics) + offline `.evtx`, `.json`/`.jsonl`, and `.csv` importers. Every record is tagged with its exact `data_origin` (`live_windows`, `offline_evtx`, `replayed_dataset`, `synthetic`).
- **Canonical Normalization**: `defusedxml` XML parsing, UTC timestamp normalization, Windows path normalization (preserving originals), deterministic SHA-256 `event_uid` deduplication, and separate `ingestion_errors` tracking.
- **Sigma-Style Detection Engine**: 20 individually tested YAML detection rules validated by `pySigma`, supporting field modifiers (`contains`, `startswith`, `endswith`, `all`, `re`, `cased`, `base64`, `windash`, `cidr`), wildcards, boolean AST conditions, temporal sliding-window/sequence aggregations, false-positive tuning allowlists, and an explicit Sigma compatibility matrix.
- **Proactive Threat Hunting**: Safe, parameterized SQLAlchemy query builder across 14+ attributes + 10 prebuilt hunting hypotheses with logged execution history.
- **Correlation, MITRE ATT&CK & Explainable Risk Scoring**: Multi-stage kill-chain correlation rules, local MITRE ATT&CK coverage matrix, and itemized 0–100 risk score breakdowns.
- **Case Management, Timelines & Reports**: Analyst triage workflow, auto-populated chronological timelines, and Markdown/HTML/JSON investigation report exports.
- **SOC Web Dashboard**: React + TypeScript + Vite + Tailwind CSS + Recharts UI.

## Quick Start

1. **Backend (`127.0.0.1:8001`)**:
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
   $env:PYTHONPATH = "backend"
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8001
   ```
2. **Frontend (`http://localhost:5173`)**:
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```
3. **Run Tests**:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest backend\tests -v
   ```

## Documentation Index

- [Environment Assessment](docs/environment-assessment.md)
- [Requirements](docs/requirements.md) & [Acceptance Criteria](docs/acceptance-criteria.md)
- [Architecture](docs/architecture.md) & [Design Decisions](docs/decisions.md)
- [Detection Engineering](docs/detection-engineering.md) & [Threat Hunting](docs/threat-hunting.md)
- [Installation](docs/installation.md), [User Guide](docs/user-guide.md), [Troubleshooting](docs/troubleshooting.md)
- [Security](docs/security.md), [Testing](docs/testing.md), [Limitations](docs/limitations.md)
- [Development Progress](DEVELOPMENT_PROGRESS.md)
