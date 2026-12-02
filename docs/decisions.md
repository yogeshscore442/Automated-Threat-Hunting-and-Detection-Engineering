# Architecture & Engineering Decisions

| Decision | Choice | Rationale |
|---|---|---|
| **ADR-01: Default Backend Port** | `8001` (`THREATHUNT_PORT`) | Environment inspection discovered `splunkd` (PID 5856) listening on `0.0.0.0:8000`. Selecting `8001` avoids port collision out of the box. |
| **ADR-02: Storage Engine** | SQLite (WAL mode) + SQLAlchemy 2.x | Satisfies 16 GB RAM constraint with zero external server overhead (no Redis/Elasticsearch/Docker required). |
| **ADR-03: Detection Engine** | `pySigma` validation + deterministic Python evaluator | Leverages `pySigma` for genuine Sigma rule parsing while executing rules deterministically against canonical SQLite-backed events without needing a SIEM backend. |
| **ADR-04: Sigma Rule Identifiers** | Standard UUID `id:` + readable `name:` slug | `pySigma` 2.2.0 enforces UUID format on `id:`; pairing UUID `id` with Sigma `name` preserves human-readable rule IDs across correlations, tuning, and tests. |
| **ADR-05: Telemetry Provenance** | Explicit `data_origin` column | Strictly separates `live_windows`, `offline_evtx`, `replayed_dataset`, and `synthetic` records so lab simulations are never confused with live compromises. |
