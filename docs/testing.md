# Testing & Verification Strategy

## Automated Test Suite (`backend/tests/`)

1. **Parsers & Normalizers (`test_parsers_normalizers.py`)**: Validates Windows Event XML parsing (`defusedxml`), UTC timestamp conversion, Windows path normalization preserving original values, deterministic `event_uid` deduplication, and explicit failures on malformed records.
2. **Live Collector & Offline Importers (`test_collectors_and_importers.py`)**: Validates incremental `EventRecordID` checkpointing, `ChannelAccessDeniedError` (`permission_denied`) and `ChannelUnavailableError` (`unavailable`) handling, JSON/NDJSON/CSV imports, `IngestionError` isolation, and corrupt EVTX rejection.
3. **Sigma Compatibility & Tuning (`test_sigma_compat_and_tuning.py`)**: Confirms explicit rejection of unsupported modifiers/pipes and tests allowlist suppression + risk score adjustment.
4. **Detection Rules Library (`test_detection_rules_library.py`)**: Tests all 20 detection rules individually with positive, negative, and boundary fixtures, including temporal sliding-window and sequence boundaries.
5. **Hunting, Correlation, Scoring, Cases & Reports (`test_hunting_correlation_scoring_cases_reports.py`)**: End-to-end validation of the synthetic intrusion dataset, benign baseline low-FP control, all 10 hunting hypotheses, 3 correlation chains, case timelines, and Markdown/HTML/JSON report generation.
6. **API End-to-End (`test_api_e2e.py`)**: Full FastAPI `TestClient` workflow across isolated SQLite state.

## Quality & Security Checks

- Python lint: `ruff check backend`
- Python security static analysis: `bandit -r backend/app`
- Dependency vulnerability audit: `pip-audit -r backend/requirements.txt`
- Frontend typecheck, lint & production build: `npm run build` and `npm run lint`
