# ThreatHunt-X System Architecture

## 1. Overview

ThreatHunt-X is designed as a modular, loosely coupled Blue Team & Detection Engineering platform optimized for Windows 11 endpoints (~16 GB RAM, SQLite storage, no external infrastructure dependencies).

## 2. Logical Pipeline (Mermaid)

```mermaid
flowchart TD
    A["Windows Event Logs (PowerShell / Security / Sysmon)"] --> C["Telemetry Collector (WindowsLiveCollector)"]
    B["Offline Files (EVTX / JSON / CSV)"] --> D["Offline Importers (python-evtx / JSON / CSV)"]
    C --> E["Parser & Normalizer (defusedxml + Canonical Schema)"]
    D --> E
    E -->|"Valid Events"| F[("SQLite: normalized_events")]
    E -->|"Malformed Records"| G[("SQLite: ingestion_errors")]
    F --> H["Sigma-Style Detection Engine (pySigma Validator + Evaluator)"]
    F --> I["Threat Hunting Engine (Parameterized SQLAlchemy Queries)"]
    H --> J["Tuning / Allowlist Engine"]
    J --> K["Explainable Risk Scoring Engine (0-100 Factors)"]
    K --> L[("SQLite: detection_alerts")]
    L --> M["Correlation Engine (Multi-Stage Chains)"]
    M --> N["MITRE ATT&CK Mapper"]
    N --> O["Investigation Cases & Chronological Timelines"]
    O --> P["Evidence-Based Reports (Markdown / HTML / JSON)"]
    L --> Q["React + TypeScript SOC Dashboard (Vite :5173 -> FastAPI :8001)"]
    O --> Q
    I --> Q
```

## 3. Data Provenance Isolation

Every ingested event and generated alert carries a mandatory `data_origin` label:
- `live_windows`: Collected directly from the local host's Windows Event Log API (`EvtQuery`).
- `offline_evtx`: Parsed from binary `.evtx` forensic captures via `python-evtx`.
- `replayed_dataset`: Ingested from replayed JSON/CSV datasets or benign baseline captures.
- `synthetic`: Labeled synthetic attack-chain fixtures used for detection validation.

## 4. Component Boundaries

- `backend/app/collectors/`: Incremental checkpointing, channel health diagnostics, and offline importers.
- `backend/app/parsers/` & `normalizers/`: Safe XML parsing (`defusedxml`), provider extractors, UTC timestamp conversion, path normalization, deterministic SHA-256 `event_uid`.
- `backend/app/detection/`: `pySigma`-backed rule validation, compatibility matrix enforcement, evaluator, temporal aggregation, and tuning rules.
- `backend/app/hunting/`: Safe parameterized search across 14+ telemetry attributes and 10 prebuilt hypotheses.
- `backend/app/correlation/`, `intelligence/`, `scoring/`: Multi-stage kill-chain correlation, local ATT&CK knowledge base, and transparent weighted scoring.
- `backend/app/investigations/` & `reporting/`: Case lifecycle, chronological timelines, and Markdown/HTML/JSON report generation.
