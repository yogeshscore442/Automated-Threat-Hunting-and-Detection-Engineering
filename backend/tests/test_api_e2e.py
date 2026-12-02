"""End-to-end FastAPI integration tests via TestClient."""

from __future__ import annotations

from pathlib import Path

from app.config.settings import get_settings
from app.main import create_app
from fastapi.testclient import TestClient


def test_api_end_to_end_workflow(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "e2e_threathunt.db"
    reports_dir = tmp_path / "reports"
    monkeypatch.setenv("THREATHUNT_DATABASE_URL", f"sqlite:///{db_path.as_posix()}")
    monkeypatch.setenv("THREATHUNT_REPORTS_DIR", str(reports_dir))
    monkeypatch.setenv("THREATHUNT_COLLECTOR_ENABLED", "false")
    get_settings.cache_clear()

    app = create_app()
    with TestClient(app) as client:
        # 1. Health
        h = client.get("/api/health")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"

        # 2. Rules & Sigma compatibility
        rules_res = client.get("/api/rules")
        assert rules_res.status_code == 200
        assert len(rules_res.json()) >= 20

        compat = client.get("/api/rules/compatibility")
        assert compat.status_code == 200
        assert "supported_features" in compat.json()

        # 3. List and replay synthetic dataset
        ds = client.get("/api/ingestion/datasets")
        assert ds.status_code == 200
        names = [d["dataset_name"] for d in ds.json()]
        assert "synthetic/apt_intrusion_chain.json" in names

        replay = client.post(
            "/api/ingestion/replay",
            json={"dataset_name": "synthetic/apt_intrusion_chain.json", "run_detection": True, "run_correlation": True},
        )
        assert replay.status_code == 200
        assert replay.json()["batch"]["ingested_count"] == 21
        assert replay.json()["detection"]["alerts_generated"] >= 15

        # 4. Alerts & correlations
        alerts = client.get("/api/alerts").json()
        assert len(alerts) >= 15
        corrs = client.get("/api/correlations").json()
        assert len(corrs) >= 3

        # 5. Triage first alert
        first_uid = alerts[0]["alert_uid"]
        patch_res = client.patch(
            f"/api/alerts/{first_uid}",
            json={"status": "true_positive", "analyst_notes": "Confirmed in E2E test"},
        )
        assert patch_res.status_code == 200
        assert patch_res.json()["status"] == "true_positive"

        # 6. Hunting
        hyps = client.get("/api/hunting/hypotheses").json()
        assert len(hyps) == 10
        run_h = client.post(f"/api/hunting/hypotheses/{hyps[0]['hypothesis_id']}/run")
        assert run_h.status_code == 200
        assert run_h.json()["matched_count"] >= 1

        # 7. Case creation + report generation + download
        case_res = client.post(
            "/api/cases",
            json={
                "title": "E2E Incident Case",
                "description": "Created during API verification",
                "severity": "critical",
                "correlation_uid": corrs[0]["correlation_uid"],
            },
        )
        assert case_res.status_code == 200
        case_id = case_res.json()["id"]

        rpt_res = client.post(
            "/api/reports/generate",
            json={"case_id": case_id, "report_format": "markdown"},
        )
        assert rpt_res.status_code == 200
        rpt_uid = rpt_res.json()["report_uid"]

        dl = client.get(f"/api/reports/{rpt_uid}/download")
        assert dl.status_code == 200
        assert "E2E Incident Case" in dl.text

        # 8. Dashboard & MITRE matrix
        dash = client.get("/api/dashboard/summary")
        assert dash.status_code == 200
        assert dash.json()["kpis"]["total_events"] == 21

        mitre = client.get("/api/mitre/matrix")
        assert mitre.status_code == 200
        assert mitre.json()["summary"]["covered_techniques"] >= 15

    get_settings.cache_clear()
