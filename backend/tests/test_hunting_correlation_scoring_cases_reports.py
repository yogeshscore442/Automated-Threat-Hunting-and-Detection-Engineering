"""Tests for Threat Hunting (10 hypotheses), Correlation, Explainable Risk Scoring, Cases & Reports."""

from __future__ import annotations

import json
from pathlib import Path

from app.collectors import parse_json_bytes, persist_ingestion_batch
from app.correlation import CorrelationEngine
from app.detection import DetectionEngine, sync_tuning_files_to_db
from app.hunting import ThreatHuntingEngine
from app.investigations import add_case_note, create_investigation_case
from app.reporting import generate_investigation_report
from app.schemas.hunting import HuntQueryRequest
from app.schemas.investigation import CaseCreateRequest
from sqlalchemy.orm import Session

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_full_pipeline_synthetic_dataset_to_report(db_session: Session, tmp_path: Path) -> None:
    rules_dir = PROJECT_ROOT / "rules"
    dataset_path = PROJECT_ROOT / "datasets" / "synthetic" / "apt_intrusion_chain.json"

    det_engine = DetectionEngine(rules_dir)
    det_engine.load_rules(db_session)
    sync_tuning_files_to_db(db_session, rules_dir / "tuning")

    parsed = parse_json_bytes(
        dataset_path.read_bytes(), data_origin="synthetic", dataset_label="apt_intrusion_chain.json"
    )
    batch, new_events = persist_ingestion_batch(
        db_session,
        source_type="dataset",
        source_name="synthetic/apt_intrusion_chain.json",
        data_origin="synthetic",
        parsed=parsed,
    )
    assert batch.ingested_count == 21

    det_res = det_engine.evaluate_events(db_session, new_events)
    assert det_res["alerts_generated"] >= 15
    for alert in det_res["alerts"]:
        assert 0.0 <= alert.risk_score <= 100.0
        assert len(alert.risk_breakdown.get("factors", [])) >= 1

    # Correlation engine
    corr_engine = CorrelationEngine(rules_dir / "correlation")
    incidents = corr_engine.correlate_alerts(db_session)
    assert len(incidents) >= 3
    assert any("Credential Abuse" in i.rule_name for i in incidents)
    assert any("Initial Execution" in i.rule_name for i in incidents)

    # Threat hunting engine & all 10 hypotheses
    hunt_engine = ThreatHuntingEngine(rules_dir / "custom" / "hunting_hypotheses.yaml")
    hypotheses = hunt_engine.load_hypotheses()
    assert len(hypotheses) == 10

    for hyp in hypotheses:
        res = hunt_engine.execute_hunt(
            db_session,
            HuntQueryRequest(title=hyp.title, hypothesis_id=hyp.hypothesis_id, **hyp.query_params),
        )
        assert res["hunt_uid"].startswith("HUNT-")

    # Verify parameterized filter search by hostname and hash
    hash_hunt = hunt_engine.execute_hunt(
        db_session,
        HuntQueryRequest(
            hostname="WS-FINANCE-04",
            file_hash="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        ),
    )
    assert hash_hunt["matched_count"] == 1

    # Case creation & timeline
    case = create_investigation_case(
        db_session,
        CaseCreateRequest(
            title="WS-FINANCE-04 Multi-Stage Intrusion",
            description="Investigating correlated brute force, macro PowerShell, persistence, and LSASS dump.",
            severity="critical",
            correlation_uid=incidents[0].correlation_uid,
        ),
    )
    assert case.case_uid.startswith("CASE-")
    assert len(case.timeline_entries) >= 3
    # Verify chronological ordering
    times = [t.event_time for t in case.timeline_entries]
    assert times == sorted(times)

    add_case_note(db_session, case, author="Lead Analyst", content="Verified synthetic attack chain.")

    # Generate Markdown, HTML, and JSON reports
    for fmt in ("markdown", "html", "json"):
        rpt = generate_investigation_report(
            db_session, case=case, reports_dir=tmp_path, report_format=fmt
        )
        rpt_file = Path(rpt.file_path)
        assert rpt_file.exists()
        content = rpt_file.read_text(encoding="utf-8")
        assert case.case_uid in content
        if fmt == "json":
            loaded = json.loads(content)
            assert loaded["case"]["case_uid"] == case.case_uid
            assert len(loaded["timeline"]) >= 3


def test_benign_baseline_low_false_positives(db_session: Session) -> None:
    rules_dir = PROJECT_ROOT / "rules"
    benign_path = PROJECT_ROOT / "datasets" / "benign" / "normal_admin_baseline.json"

    det_engine = DetectionEngine(rules_dir)
    det_engine.load_rules(db_session)
    sync_tuning_files_to_db(db_session, rules_dir / "tuning")

    parsed = parse_json_bytes(
        benign_path.read_bytes(), data_origin="replayed_dataset", dataset_label="normal_admin_baseline.json"
    )
    _, events = persist_ingestion_batch(
        db_session,
        source_type="dataset",
        source_name="benign/normal_admin_baseline.json",
        data_origin="replayed_dataset",
        parsed=parsed,
    )
    res = det_engine.evaluate_events(db_session, events)
    unsuppressed = [a for a in res["alerts"] if not a.suppressed]
    # OneDrive Run key alert is suppressed by tune-002-onedrive-autorun, leaving 0 unsuppressed alerts!
    assert unsuppressed == []
