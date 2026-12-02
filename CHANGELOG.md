# Changelog

## [1.0.0] - 2026-12-02

### Added
- Phase 0: Environment assessment, system requirements, acceptance criteria, and RTM.
- Phase 1: Windows Live Event Log collector (`pywin32` `EvtQuery`) with checkpointing/health + offline EVTX (`python-evtx`), JSON/NDJSON, and CSV importers.
- Phase 2: Safe XML parser (`defusedxml`), Security/Sysmon/PowerShell extractors, UTC & Windows path normalizer, deterministic `event_uid` deduplication, and `ingestion_errors` isolation.
- Phase 3: `pySigma`-validated Sigma-style YAML detection engine, compatibility matrix, temporal aggregation engine, tuning allowlist engine, and 20 individually tested detection rules.
- Phase 4: Parameterized threat hunting engine with 10 documented hunting hypotheses, multi-stage correlation engine, MITRE ATT&CK mapper, and explainable 0–100 risk scoring.
- Phase 5: Investigation case lifecycle, chronological timeline builder, and Markdown/HTML/JSON report generator.
- Phase 6: React + TypeScript + Vite + Tailwind CSS + Recharts SOC Dashboard.
- Phase 7: Automated pytest suite, CI workflow, synthetic & benign datasets, and harmless PowerShell simulation script.
