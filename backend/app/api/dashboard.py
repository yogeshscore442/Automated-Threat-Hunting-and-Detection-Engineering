"""SOC Dashboard aggregation metrics endpoint."""

from __future__ import annotations

from collections import Counter
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.detection import DetectionAlert, DetectionRuleRecord
from app.models.investigation import CorrelationIncident, HuntExecution, InvestigationCase
from app.models.telemetry import NormalizedEvent

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/summary")
def dashboard_summary(db: Session = Depends(get_db)) -> dict[str, Any]:
    total_events = db.scalar(select(func.count(NormalizedEvent.id))) or 0
    open_alerts = (
        db.scalar(
            select(func.count(DetectionAlert.id)).where(
                DetectionAlert.suppressed.is_(False),
                DetectionAlert.status.in_(["open", "investigating"]),
            )
        )
        or 0
    )
    suppressed_alerts = (
        db.scalar(
            select(func.count(DetectionAlert.id)).where(DetectionAlert.suppressed.is_(True))
        )
        or 0
    )
    total_correlations = db.scalar(select(func.count(CorrelationIncident.id))) or 0
    open_cases = (
        db.scalar(
            select(func.count(InvestigationCase.id)).where(InvestigationCase.status != "closed")
        )
        or 0
    )
    total_hunts = db.scalar(select(func.count(HuntExecution.id))) or 0
    active_rules = (
        db.scalar(
            select(func.count(DetectionRuleRecord.id)).where(
                DetectionRuleRecord.enabled.is_(True), DetectionRuleRecord.is_valid.is_(True)
            )
        )
        or 0
    )
    total_rules = db.scalar(select(func.count(DetectionRuleRecord.id))) or 0

    events = list(db.scalars(select(NormalizedEvent)).all())
    alerts = list(
        db.scalars(select(DetectionAlert).where(DetectionAlert.suppressed.is_(False))).all()
    )

    origin_counts = dict(Counter(e.data_origin for e in events))
    source_counts = dict(Counter(e.source for e in events))
    host_counts = Counter(e.hostname for e in events).most_common(6)

    severity_counts = dict(Counter(a.severity for a in alerts))
    top_rules = Counter(a.rule_title for a in alerts).most_common(6)

    # Bucket events by timestamp hour (UTC) for telemetry timeline chart
    time_buckets: Counter[str] = Counter()
    alert_buckets: Counter[str] = Counter()
    for e in events:
        bucket = e.timestamp.strftime("%Y-%m-%d %H:00")
        time_buckets[bucket] += 1
    for a in alerts:
        bucket = a.event_timestamp.strftime("%Y-%m-%d %H:00")
        alert_buckets[bucket] += 1

    all_buckets = sorted(set(time_buckets.keys()) | set(alert_buckets.keys()))[-24:]
    timeline = [
        {
            "bucket": b,
            "events": time_buckets.get(b, 0),
            "alerts": alert_buckets.get(b, 0),
        }
        for b in all_buckets
    ]

    return {
        "kpis": {
            "total_events": total_events,
            "open_alerts": open_alerts,
            "suppressed_alerts": suppressed_alerts,
            "correlations": total_correlations,
            "open_cases": open_cases,
            "hunts_executed": total_hunts,
            "active_rules": active_rules,
            "total_rules": total_rules,
        },
        "events_by_origin": origin_counts,
        "events_by_source": source_counts,
        "alerts_by_severity": severity_counts,
        "top_hosts": [{"hostname": h, "count": c} for h, c in host_counts],
        "top_rules": [{"rule_title": r, "count": c} for r, c in top_rules],
        "timeline": timeline,
    }
