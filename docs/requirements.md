# ThreatHunt-X System Requirements Specification

## 1. Purpose

ThreatHunt-X is an Automated Threat Hunting and Detection Engineering platform designed for SOC Analysts, Blue Team practitioners, and Junior Detection Engineers on Windows 11 endpoints and lab environments.

## 2. Functional Requirements

### FR-1: Telemetry Collection & Ingestion
- **FR-1.1**: Live Windows Event Log collector supporting `Security`, `Microsoft-Windows-Sysmon/Operational`, and `Microsoft-Windows-PowerShell/Operational` channels via Windows Event Log API (`pywin32`/`wevtutil` fallback).
- **FR-1.2**: Incremental checkpointing (`EventRecordID` + timestamp) persisted in SQLite to survive restarts without duplicate ingestion.
- **FR-1.3**: Granular collector health status (`healthy`, `permission_denied`, `unavailable`, `error`, `stopped`) per channel, retry handling, configurable polling interval, batch limits, and graceful shutdown.
- **FR-1.4**: Offline dataset ingestion for binary `.evtx`, `.json`/`.jsonl`, and `.csv` files.
- **FR-1.5**: Explicit `data_origin` provenance tracking (`live_windows`, `offline_evtx`, `replayed_dataset`, `synthetic`) across all storage, API responses, detections, and UI views.

### FR-2: Event Parsing & Normalization
- **FR-2.1**: Unified canonical event schema preserving `raw_event` JSON and provider-specific metadata.
- **FR-2.2**: Support for target Windows Security Event IDs (`4624`, `4625`, `4648`, `4672`, `4688`, `4697`, `4698`, `4719`, `4720`, `4726`, `4732`, `4740`, `1102`), Sysmon Event IDs (`1, 3, 5, 7, 8, 10, 11, 12, 13, 14, 15, 22, 23, 25, 26`), and PowerShell Event IDs (`4103`, `4104`).
- **FR-2.3**: Deterministic `event_uid` generation for deduplication, UTC ISO-8601 timestamp normalization, and safe Windows path normalization without altering original fields.
- **FR-2.4**: Malformed event handling with separate `ingestion_errors` persistence so bad records do not abort batch processing.

### FR-3: Sigma-Style Detection Engineering Engine
- **FR-3.1**: Load, validate, version, enable/disable, and execute YAML Sigma-style rules using `pyyaml` and `pysigma` validation integration.
- **FR-3.2**: Support exact, case-insensitive, `contains`, `startswith`, `endswith`, wildcard (`*`, `?`), `re` (regex), `all`, `base64`, `windash`, `cidr`, boolean conditions (`and`, `or`, `not`, parentheses, `1 of`, `all of`), and temporal aggregation rules (`timeframe` + `count() >= N` grouped by field).
- **FR-3.3**: Explicit rejection of unsupported rule modifiers or condition syntax during validation with clear error diagnostics and a documented Sigma compatibility matrix.
- **FR-3.4**: Minimum 20 individually tested detection rules covering authentication abuse, privilege escalation, persistence, PowerShell abuse, process anomalies, network/DNS indicators, LSASS/process access, audit tampering, and process tampering.
- **FR-3.5**: Tuning / allowlist rules (`rules/tuning/`) to suppress verified benign administrative activity while preserving auditability.

### FR-4: Automated Threat Hunting Engine
- **FR-4.1**: Parameterized structured search across 14+ event attributes (host, user, event ID, process, parent process, hash, file path, registry path, DNS, source IP, destination IP, time range, MITRE technique, source, origin).
- **FR-4.2**: At least 10 prebuilt, documented threat hunting hypotheses executable on demand with hunt execution history.

### FR-5: Correlation, MITRE ATT&CK Mapping & Explainable Risk Scoring
- **FR-5.1**: Correlation engine grouping related alerts/events by host, user, or session within configurable time windows into multi-stage attack chains.
- **FR-5.2**: Local MITRE ATT&CK Enterprise mapping for tactics, techniques, sub-techniques, and detection coverage matrices.
- **FR-5.3**: Explainable risk scoring producing a `0-100` score and itemized factor breakdown (severity weight, tactic criticality, correlation bonus, host/user recurrence, tuning modifier).

### FR-6: Alert/Case Management, Timelines & Reporting
- **FR-6.1**: Alert triage workflow (`open`, `investigating`, `true_positive`, `false_positive`, `benign_admin`, `closed`) with analyst notes and one-click tuning draft support.
- **FR-6.2**: Investigation Case workspace linking alerts, events, analyst conclusions, and chronological incident timelines.
- **FR-6.3**: Evidence-based investigation report generator exporting Markdown, JSON, and printable HTML reports containing executive summary, MITRE mapping, timeline, IOCs, raw evidence references, and recommendations.

### FR-7: SOC Dashboard & API
- **FR-7.1**: REST API built with FastAPI + OpenAPI docs on configurable localhost port (`8001` default).
- **FR-7.2**: Modern SOC web UI built with React, TypeScript, Vite, Tailwind CSS, Recharts, and Lucide icons.

## 3. Non-Functional Requirements
- **NFR-1 (Resource Efficiency)**: Runs comfortably on a 16 GB RAM Windows 11 laptop using SQLite without external services.
- **NFR-2 (Security)**: Parameterized queries only, `yaml.safe_load`, no hardcoded secrets, input validation, localhost default binding.
- **NFR-3 (Observability)**: Structured Python logging across backend services and persisted detection/hunt/ingestion execution logs.
- **NFR-4 (Testability & Quality)**: Automated `pytest` coverage across all modules and all 20+ rules (positive, negative, boundary), plus `ruff`, `bandit`, `pip-audit`, and frontend typecheck/lint/build.
