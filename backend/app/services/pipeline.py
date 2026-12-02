"""Core ThreatHunt-X orchestration services tying ingestion, detection, and correlation together."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config.settings import get_settings
from app.correlation import CorrelationEngine
from app.detection import DetectionEngine, sync_tuning_files_to_db
from app.hunting import ThreatHuntingEngine
from app.models.telemetry import NormalizedEvent


class PlatformServices:
    """Singleton-friendly service registry initialized from Settings."""

    def __init__(self) -> None:
        settings = get_settings()
        rules_dir = settings.resolved_rules_dir
        self.detection_engine = DetectionEngine(rules_dir)
        self.hunting_engine = ThreatHuntingEngine(rules_dir / "custom" / "hunting_hypotheses.yaml")
        self.correlation_engine = CorrelationEngine(rules_dir / "correlation")
        self.tuning_dir: Path = rules_dir / "tuning"

    def bootstrap(self, db: Session) -> None:
        self.detection_engine.load_rules(db)
        sync_tuning_files_to_db(db, self.tuning_dir)

    def process_new_events(
        self,
        db: Session,
        events: list[NormalizedEvent],
        *,
        run_detection: bool = True,
        run_correlation: bool = True,
        trigger_source: str = "ingestion",
    ) -> dict[str, object]:
        if not run_detection or not events:
            return {
                "events_evaluated": 0,
                "rules_evaluated": 0,
                "alerts_generated": 0,
                "alerts_suppressed": 0,
                "correlations_created": 0,
                "duration_ms": 0.0,
            }

        det_result = self.detection_engine.evaluate_events(
            db, events, trigger_source=trigger_source
        )
        correlations = (
            self.correlation_engine.correlate_alerts(db)
            if run_correlation
            else []
        )
        return {
            "events_evaluated": det_result["events_evaluated"],
            "rules_evaluated": det_result["rules_evaluated"],
            "alerts_generated": det_result["alerts_generated"],
            "alerts_suppressed": det_result["alerts_suppressed"],
            "correlations_created": len(correlations),
            "duration_ms": det_result["duration_ms"],
        }

    def run_detection_on_all_events(self, db: Session) -> dict[str, object]:
        events = list(
            db.scalars(select(NormalizedEvent).order_by(NormalizedEvent.timestamp.asc())).all()
        )
        return self.process_new_events(
            db, events, run_detection=True, run_correlation=True, trigger_source="manual_full_scan"
        )
